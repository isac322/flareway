/*
Copyright 2026 Byeonghoon Yoo.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

package controller

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	cloudflaresdk "github.com/cloudflare/cloudflare-go/v7"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	fakeclient "sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"

	v1alpha1 "github.com/isac322/flareway/api/v1alpha1"
	flarecloudflare "github.com/isac322/flareway/internal/cloudflare"
)

// serviceTokenFakeAPI implements only the service-token surface the reconciler
// uses; missing tokens report a typed Cloudflare 404. Remote state is scoped —
// account tokens key by bare ID, zone tokens by "zone:<zoneID>/<id>" — and IDs
// are monotonic so a deletion never recycles one. The bare counters record
// committed mutations (deletes keeps its original attempt-count semantics);
// calls journals every attempted remote operation in order.
type serviceTokenFakeAPI struct {
	flarecloudflare.AccessAPI
	now     func() time.Time
	next    int
	tokens  map[string]flarecloudflare.ServiceToken
	secrets map[string]string
	calls          []string
	rotateExpiries []time.Time

	createCalls int
	creates     int
	updates     int
	rotates     int
	refreshes   int
	lists       int
	deletes     int

	getErr    error
	onGet     func()
	updateErr error
	deleteErr error
	createErr error
	rotateErr error
	listErr   error

	// failCreateAt fails the Nth create call before commit;
	// commitThenFailCreateAt commits the Nth create and then reports an error
	// (a lost create response). createNameOverride rewrites the committed
	// token's name (provider divergence). rejectDuplicateName answers a
	// committed 409 when the requested name already exists in scope.
	failCreateAt           int
	commitThenFailCreateAt int
	createNameOverride     string
	rejectDuplicateName    bool
}

// serviceTokenInScope reports whether a scoped storage key belongs to the
// account endpoint (no ZoneID) or the given zone endpoint.
func serviceTokenInScope(scope flarecloudflare.AccessScope, key string) bool {
	if scope.ZoneID == "" {
		return !strings.HasPrefix(key, "zone:")
	}
	return strings.HasPrefix(key, "zone:"+scope.ZoneID+"/")
}

// mutations counts committed remote mutations; reads are excluded.
func (f *serviceTokenFakeAPI) mutations() int {
	return f.creates + f.updates + f.rotates + f.refreshes + f.deletes
}

func (f *serviceTokenFakeAPI) CreateServiceToken(_ context.Context, scope flarecloudflare.AccessScope, input flarecloudflare.ServiceTokenInput) (flarecloudflare.ServiceTokenSecret, error) {
	f.createCalls++
	f.calls = append(f.calls, "create:"+input.Name)
	if f.createErr != nil {
		return flarecloudflare.ServiceTokenSecret{}, f.createErr
	}
	if f.failCreateAt > 0 && f.createCalls == f.failCreateAt {
		return flarecloudflare.ServiceTokenSecret{}, fmt.Errorf("injected service token create failure")
	}
	if f.rejectDuplicateName {
		for key, remote := range f.tokens {
			if remote.Name == input.Name && serviceTokenInScope(scope, key) {
				return flarecloudflare.ServiceTokenSecret{}, cloudflareAPIError(http.StatusConflict)
			}
		}
	}
	f.next++
	id := fmt.Sprintf("token-%d", f.next)
	remote := flarecloudflare.ServiceToken{
		ID:        id,
		ClientID:  "client-" + id,
		Name:      input.Name,
		Duration:  input.Duration,
		Enabled:   input.Enabled,
		ExpiresAt: f.now().Add(24 * time.Hour),
	}
	if f.createNameOverride != "" {
		remote.Name = f.createNameOverride
	}
	key := parityServiceTokenKey(scope, id)
	if f.tokens == nil {
		f.tokens = make(map[string]flarecloudflare.ServiceToken)
	}
	if f.secrets == nil {
		f.secrets = make(map[string]string)
	}
	f.tokens[key] = remote
	f.secrets[key] = "secret-" + id
	f.creates++
	if f.commitThenFailCreateAt > 0 && f.createCalls == f.commitThenFailCreateAt {
		return flarecloudflare.ServiceTokenSecret{}, fmt.Errorf("injected service token create response loss")
	}
	return flarecloudflare.ServiceTokenSecret{ServiceToken: remote, ClientSecret: f.secrets[key]}, nil
}

func (f *serviceTokenFakeAPI) GetServiceToken(_ context.Context, scope flarecloudflare.AccessScope, id string) (flarecloudflare.ServiceToken, error) {
	f.calls = append(f.calls, "get:"+id)
	if f.onGet != nil {
		f.onGet()
	}
	if f.getErr != nil {
		return flarecloudflare.ServiceToken{}, f.getErr
	}
	remote, found := f.tokens[parityServiceTokenKey(scope, id)]
	if !found {
		return flarecloudflare.ServiceToken{}, cloudflareAPIError(http.StatusNotFound)
	}
	return remote, nil
}

func (f *serviceTokenFakeAPI) ListServiceTokens(_ context.Context, scope flarecloudflare.AccessScope) ([]flarecloudflare.ServiceToken, error) {
	f.calls = append(f.calls, "list")
	f.lists++
	if f.listErr != nil {
		return nil, f.listErr
	}
	result := make([]flarecloudflare.ServiceToken, 0)
	for key, remote := range f.tokens {
		if serviceTokenInScope(scope, key) {
			result = append(result, remote)
		}
	}
	return result, nil
}

func (f *serviceTokenFakeAPI) UpdateServiceToken(_ context.Context, scope flarecloudflare.AccessScope, id string, input flarecloudflare.ServiceTokenInput) (flarecloudflare.ServiceToken, error) {
	f.calls = append(f.calls, "update:"+id)
	if f.updateErr != nil {
		return flarecloudflare.ServiceToken{}, f.updateErr
	}
	key := parityServiceTokenKey(scope, id)
	remote, found := f.tokens[key]
	if !found {
		return flarecloudflare.ServiceToken{}, cloudflareAPIError(http.StatusNotFound)
	}
	remote.Name = input.Name
	remote.Enabled = input.Enabled
	if input.Duration != "" {
		remote.Duration = input.Duration
	}
	f.tokens[key] = remote
	f.updates++
	return remote, nil
}

func (f *serviceTokenFakeAPI) DeleteServiceToken(_ context.Context, scope flarecloudflare.AccessScope, id string) error {
	f.calls = append(f.calls, "delete:"+id)
	f.deletes++
	if f.deleteErr != nil {
		return f.deleteErr
	}
	key := parityServiceTokenKey(scope, id)
	if _, found := f.tokens[key]; !found {
		return cloudflareAPIError(http.StatusNotFound)
	}
	delete(f.tokens, key)
	delete(f.secrets, key)
	return nil
}

// RotateServiceToken is account-scoped only, like the real API surface: zone
// tokens are unreachable here and report a typed 404.
func (f *serviceTokenFakeAPI) RotateServiceToken(_ context.Context, id string, previousExpiresAt time.Time) (flarecloudflare.ServiceTokenSecret, error) {
	f.calls = append(f.calls, "rotate:"+id)
	f.rotateExpiries = append(f.rotateExpiries, previousExpiresAt)
	if f.rotateErr != nil {
		return flarecloudflare.ServiceTokenSecret{}, f.rotateErr
	}
	remote, found := f.tokens[id]
	if !found {
		return flarecloudflare.ServiceTokenSecret{}, cloudflareAPIError(http.StatusNotFound)
	}
	f.rotates++
	f.secrets[id] = fmt.Sprintf("rotated-%d", f.rotates)
	return flarecloudflare.ServiceTokenSecret{ServiceToken: remote, ClientSecret: f.secrets[id]}, nil
}

func (f *serviceTokenFakeAPI) RefreshServiceToken(_ context.Context, id string) (flarecloudflare.ServiceToken, error) {
	f.calls = append(f.calls, "refresh:"+id)
	remote, found := f.tokens[id]
	if !found {
		return flarecloudflare.ServiceToken{}, cloudflareAPIError(http.StatusNotFound)
	}
	f.refreshes++
	remote.ExpiresAt = f.now().Add(24 * time.Hour)
	f.tokens[id] = remote
	return remote, nil
}

type serviceTokenWorld struct {
	kube       client.Client
	scheme     *runtime.Scheme
	api        *serviceTokenFakeAPI
	clock      time.Time
	reconciler *ServiceTokenReconciler
	account    *v1alpha1.CloudflareAccount
	request    ctrl.Request
}

// restart swaps in a fresh reconciler over the same world — the controller
// restart the recovery tests simulate. A nil client reuses the world client;
// APIReader always reads the authoritative store directly.
func (w *serviceTokenWorld) restart(kubeClient client.Client) {
	if kubeClient == nil {
		kubeClient = w.kube
	}
	w.reconciler = &ServiceTokenReconciler{
		Client:              kubeClient,
		APIReader:           w.kube,
		Scheme:              w.scheme,
		NewCloudflareClient: func(string, string) (flarecloudflare.AccessAPI, error) { return w.api, nil },
		Now:                 func() time.Time { return w.clock },
	}
}

func newServiceTokenWorld(t *testing.T, api *serviceTokenFakeAPI, clock time.Time) *serviceTokenWorld {
	t.Helper()
	scheme := runtime.NewScheme()
	if err := corev1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	if err := v1alpha1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	account := &v1alpha1.CloudflareAccount{
		ObjectMeta: metav1.ObjectMeta{Name: "account"},
		Spec: v1alpha1.CloudflareAccountSpec{
			AccountID: "0123456789abcdef0123456789abcdef",
			Credentials: v1alpha1.CloudflareAccountCredentials{
				APITokenSecretRef: v1alpha1.NamespacedSecretKeyReference{Namespace: "tenant", Name: "api-token", Key: "token"},
			},
			Grants: []v1alpha1.CloudflareAccountGrant{{
				NamespaceSelector: metav1.LabelSelector{MatchLabels: map[string]string{"tenant": "true"}},
				PlatformObjects:   v1alpha1.GrantPermissionAllowed,
				AccessPolicyRefs:  v1alpha1.GrantPermissionAllowed,
			}},
		},
		Status: v1alpha1.CloudflareAccountStatus{
			Conditions: []metav1.Condition{
				{Type: v1alpha1.CloudflareAccountConditionAccepted, Status: metav1.ConditionTrue, Reason: "Accepted", LastTransitionTime: metav1.NewTime(clock)},
				{Type: v1alpha1.CloudflareAccountConditionCredentialsValid, Status: metav1.ConditionTrue, Reason: "Valid", LastTransitionTime: metav1.NewTime(clock)},
			},
		},
	}
	token := &v1alpha1.ServiceToken{
		ObjectMeta: metav1.ObjectMeta{
			Namespace:  "tenant",
			Name:       "token",
			UID:        types.UID("token-uid"),
			Generation: 1,
			Finalizers: []string{v1alpha1.ServiceTokenFinalizer},
		},
		Spec: v1alpha1.ServiceTokenSpec{
			AccountRef:       corev1.LocalObjectReference{Name: account.Name},
			Name:             "token",
			Enabled:          true,
			Duration:         "8760h",
			SecretRef:        corev1.LocalObjectReference{Name: "token-credentials"},
			Rotation:         v1alpha1.ServiceTokenRotationSpec{Mode: v1alpha1.ServiceTokenRotationManual, GraceDuration: "1h"},
			ManagementPolicy: v1alpha1.ManagementPolicyManaged,
			DeletionPolicy:   v1alpha1.DeletionPolicyDelete,
		},
	}
	kube := fakeclient.NewClientBuilder().WithScheme(scheme).
		WithStatusSubresource(&v1alpha1.ServiceToken{}).
		WithObjects(
			&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "kube-system", UID: types.UID("cluster-id")}},
			&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "tenant", Labels: map[string]string{"tenant": "true"}}},
			&corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: "tenant", Name: "api-token"}, Data: map[string][]byte{"token": []byte("api-token")}},
			account, token,
		).Build()
	world := &serviceTokenWorld{
		kube:    kube,
		scheme:  scheme,
		api:     api,
		clock:   clock,
		account: account,
		request: ctrl.Request{NamespacedName: client.ObjectKeyFromObject(token)},
	}
	world.restart(nil)
	return world
}

func serviceTokenCondition(conditions []metav1.Condition, conditionType string) *metav1.Condition {
	for index := range conditions {
		if conditions[index].Type == conditionType {
			return &conditions[index]
		}
	}
	return nil
}

// cloudflareAPIError builds a Cloudflare API error whose Error() is safe to
// call: apierror.Error.Error dereferences Request and Response.
func cloudflareAPIError(statusCode int) error {
	return &cloudflaresdk.Error{
		StatusCode: statusCode,
		Request:    httptest.NewRequest(http.MethodGet, "https://api.cloudflare.test/client/v4", nil),
		Response:   &http.Response{StatusCode: statusCode},
	}
}

func (w *serviceTokenWorld) issueToken(ctx context.Context, t *testing.T) v1alpha1.ServiceToken {
	t.Helper()
	if _, err := w.reconciler.Reconcile(ctx, w.request); err != nil {
		t.Fatalf("initial reconcile: %v", err)
	}
	var issued v1alpha1.ServiceToken
	if err := w.kube.Get(ctx, w.request.NamespacedName, &issued); err != nil {
		t.Fatal(err)
	}
	if issued.Status.TokenID == "" || !issued.Status.OwnershipVerified {
		t.Fatalf("service token was not issued: %#v", issued.Status)
	}
	if ready := serviceTokenCondition(issued.Status.Conditions, "Ready"); ready == nil || ready.Status != metav1.ConditionTrue {
		t.Fatalf("issued service token is not Ready: %#v", issued.Status.Conditions)
	}
	return issued
}

func (w *serviceTokenWorld) resolveTokenID(ctx context.Context, t *testing.T, api flarecloudflare.AccessAPI, name string) (string, error) {
	t.Helper()
	var account v1alpha1.CloudflareAccount
	if err := w.kube.Get(ctx, types.NamespacedName{Name: w.account.Name}, &account); err != nil {
		t.Fatal(err)
	}
	return resolveServiceTokenID(ctx, w.kube, "tenant", &account, api,
		v1alpha1.AccessObjectReference{Name: name})
}

// A typed remote 404 revokes acceptance so consumers stop resolving the stale
// token ID, while the recorded identifiers stay for diagnosis. Restoring the
// remote token returns the object to Ready.
func TestServiceTokenRemoteLossRevokesAccepted(t *testing.T) {
	ctx := context.Background()
	clock := time.Date(2026, time.January, 2, 3, 4, 5, 0, time.UTC)
	api := &serviceTokenFakeAPI{now: func() time.Time { return clock }, tokens: make(map[string]flarecloudflare.ServiceToken)}
	world := newServiceTokenWorld(t, api, clock)
	issued := world.issueToken(ctx, t)

	// The remote Cloudflare service token disappears out of band.
	remote := api.tokens[issued.Status.TokenID]
	delete(api.tokens, issued.Status.TokenID)

	if _, err := world.reconciler.Reconcile(ctx, world.request); err == nil {
		t.Fatal("reconcile after remote loss unexpectedly succeeded")
	}
	var lost v1alpha1.ServiceToken
	if err := world.kube.Get(ctx, world.request.NamespacedName, &lost); err != nil {
		t.Fatal(err)
	}
	if accepted := serviceTokenCondition(lost.Status.Conditions, "Accepted"); accepted == nil || accepted.Status != metav1.ConditionFalse {
		t.Fatalf("ServiceToken does not report Accepted=False after its remote token vanished: %#v", accepted)
	}
	if ready := serviceTokenCondition(lost.Status.Conditions, "Ready"); ready == nil || ready.Status != metav1.ConditionFalse {
		t.Fatalf("ServiceToken does not report Ready=False after its remote token vanished: %#v", ready)
	}
	if lost.Status.TokenID != issued.Status.TokenID || lost.Status.ClientID != issued.Status.ClientID {
		t.Fatalf("remote loss rewrote recorded identifiers: %#v", lost.Status)
	}
	if resolved, resolveErr := world.resolveTokenID(ctx, t, api, lost.Name); resolveErr == nil {
		t.Errorf("Access rule resolution still hands out the deleted service token ID %q to policy compilation", resolved)
	}

	// The remote token reappears; the next reconcile converges back to Ready.
	api.tokens[remote.ID] = remote
	if _, err := world.reconciler.Reconcile(ctx, world.request); err != nil {
		t.Fatalf("reconcile after remote recovery: %v", err)
	}
	var recovered v1alpha1.ServiceToken
	if err := world.kube.Get(ctx, world.request.NamespacedName, &recovered); err != nil {
		t.Fatal(err)
	}
	if ready := serviceTokenCondition(recovered.Status.Conditions, "Ready"); ready == nil || ready.Status != metav1.ConditionTrue {
		t.Fatalf("ServiceToken did not return to Ready after the remote token reappeared: %#v", recovered.Status.Conditions)
	}
}

// A transient remote failure keeps the token Accepted and resolvable — the
// remote object may still exist — while Ready reports the error.
func TestServiceTokenTransientRemoteErrorPreservesAccepted(t *testing.T) {
	ctx := context.Background()
	clock := time.Date(2026, time.January, 2, 3, 4, 5, 0, time.UTC)
	api := &serviceTokenFakeAPI{now: func() time.Time { return clock }, tokens: make(map[string]flarecloudflare.ServiceToken)}
	world := newServiceTokenWorld(t, api, clock)
	issued := world.issueToken(ctx, t)

	api.getErr = fmt.Errorf("cloudflare returned 500 for service token read")
	if _, err := world.reconciler.Reconcile(ctx, world.request); err == nil {
		t.Fatal("reconcile during a transient remote error unexpectedly succeeded")
	}
	var degraded v1alpha1.ServiceToken
	if err := world.kube.Get(ctx, world.request.NamespacedName, &degraded); err != nil {
		t.Fatal(err)
	}
	if accepted := serviceTokenCondition(degraded.Status.Conditions, "Accepted"); accepted == nil || accepted.Status != metav1.ConditionTrue {
		t.Fatalf("transient remote error revoked acceptance: %#v", accepted)
	}
	if ready := serviceTokenCondition(degraded.Status.Conditions, "Ready"); ready == nil || ready.Status != metav1.ConditionFalse {
		t.Fatalf("transient remote error left no Ready=False marker: %#v", ready)
	}
	if degraded.Status.TokenID != issued.Status.TokenID {
		t.Fatalf("transient remote error rewrote the recorded token ID: %#v", degraded.Status)
	}
	if resolved, resolveErr := world.resolveTokenID(ctx, t, api, degraded.Name); resolveErr != nil || resolved != issued.Status.TokenID {
		t.Errorf("transient remote error blocked resolution of the still-valid token ID: resolved=%q err=%v", resolved, resolveErr)
	}

	api.getErr = nil
	if _, err := world.reconciler.Reconcile(ctx, world.request); err != nil {
		t.Fatalf("reconcile after the transient error cleared: %v", err)
	}
	var healthy v1alpha1.ServiceToken
	if err := world.kube.Get(ctx, world.request.NamespacedName, &healthy); err != nil {
		t.Fatal(err)
	}
	if ready := serviceTokenCondition(healthy.Status.Conditions, "Ready"); ready == nil || ready.Status != metav1.ConditionTrue {
		t.Fatalf("ServiceToken did not return to Ready after the transient error cleared: %#v", healthy.Status.Conditions)
	}
}

// A typed 404 from UpdateServiceToken — the remote token vanished between the
// read and the write — revokes acceptance the same way a failed read does.
func TestServiceTokenUpdateRemoteLossRevokesAccepted(t *testing.T) {
	ctx := context.Background()
	clock := time.Date(2026, time.January, 2, 3, 4, 5, 0, time.UTC)
	api := &serviceTokenFakeAPI{now: func() time.Time { return clock }, tokens: make(map[string]flarecloudflare.ServiceToken)}
	world := newServiceTokenWorld(t, api, clock)
	issued := world.issueToken(ctx, t)

	// The remote token drifted out of band, so the next reconcile must update it.
	drifted := api.tokens[issued.Status.TokenID]
	drifted.Enabled = false
	api.tokens[issued.Status.TokenID] = drifted
	api.updateErr = cloudflareAPIError(http.StatusNotFound)

	if _, err := world.reconciler.Reconcile(ctx, world.request); err == nil {
		t.Fatal("reconcile with a failing remote update unexpectedly succeeded")
	}
	var lost v1alpha1.ServiceToken
	if err := world.kube.Get(ctx, world.request.NamespacedName, &lost); err != nil {
		t.Fatal(err)
	}
	if accepted := serviceTokenCondition(lost.Status.Conditions, "Accepted"); accepted == nil || accepted.Status != metav1.ConditionFalse {
		t.Fatalf("ServiceToken does not report Accepted=False after the remote update returned 404: %#v", accepted)
	}
	if ready := serviceTokenCondition(lost.Status.Conditions, "Ready"); ready == nil || ready.Status != metav1.ConditionFalse {
		t.Fatalf("ServiceToken does not report Ready=False after the remote update returned 404: %#v", ready)
	}
	if resolved, resolveErr := world.resolveTokenID(ctx, t, api, lost.Name); resolveErr == nil {
		t.Errorf("Access rule resolution still hands out the lost service token ID %q to policy compilation", resolved)
	}

	api.updateErr = nil
	if _, err := world.reconciler.Reconcile(ctx, world.request); err != nil {
		t.Fatalf("reconcile after the remote update recovered: %v", err)
	}
	var healthy v1alpha1.ServiceToken
	if err := world.kube.Get(ctx, world.request.NamespacedName, &healthy); err != nil {
		t.Fatal(err)
	}
	if ready := serviceTokenCondition(healthy.Status.Conditions, "Ready"); ready == nil || ready.Status != metav1.ConditionTrue {
		t.Fatalf("ServiceToken did not return to Ready after the remote update recovered: %#v", healthy.Status.Conditions)
	}
}

// A failing remote deletion keeps the finalizer and reports CleanupBlocked
// instead of leaving the terminating object on its stale Ready=True.
func TestServiceTokenDeletionFailureReportsCleanupBlocked(t *testing.T) {
	ctx := context.Background()
	clock := time.Date(2026, time.January, 2, 3, 4, 5, 0, time.UTC)
	api := &serviceTokenFakeAPI{now: func() time.Time { return clock }, tokens: make(map[string]flarecloudflare.ServiceToken)}
	world := newServiceTokenWorld(t, api, clock)
	issued := world.issueToken(ctx, t)

	api.deleteErr = fmt.Errorf("cloudflare returned 500 for service token deletion")
	if err := world.kube.Delete(ctx, &issued); err != nil {
		t.Fatal(err)
	}
	if _, err := world.reconciler.Reconcile(ctx, world.request); err == nil {
		t.Fatal("finalization unexpectedly succeeded while remote deletion fails")
	}
	var terminating v1alpha1.ServiceToken
	if err := world.kube.Get(ctx, world.request.NamespacedName, &terminating); err != nil {
		t.Fatalf("terminating ServiceToken disappeared despite the failed remote deletion: %v", err)
	}
	if terminating.DeletionTimestamp.IsZero() {
		t.Fatal("ServiceToken is not terminating")
	}
	if api.deletes == 0 {
		t.Fatal("remote deletion was never attempted")
	}
	if !controllerutil.ContainsFinalizer(&terminating, v1alpha1.ServiceTokenFinalizer) {
		t.Fatal("finalizer was removed while the remote deletion still fails")
	}
	blocked := serviceTokenCondition(terminating.Status.Conditions, "CleanupBlocked")
	if blocked == nil || blocked.Status != metav1.ConditionTrue {
		t.Fatalf("terminating ServiceToken does not report CleanupBlocked: %#v", terminating.Status.Conditions)
	}
	if ready := serviceTokenCondition(terminating.Status.Conditions, "Ready"); ready == nil || ready.Status != metav1.ConditionFalse {
		t.Fatalf("terminating ServiceToken still reports Ready=True while remote deletion fails: %#v", ready)
	}

	// Once the remote deletion succeeds the finalizer is released.
	api.deleteErr = nil
	if _, err := world.reconciler.Reconcile(ctx, world.request); err != nil {
		t.Fatalf("finalization after the remote deletion recovered: %v", err)
	}
	var gone v1alpha1.ServiceToken
	if err := world.kube.Get(ctx, world.request.NamespacedName, &gone); !apierrors.IsNotFound(err) {
		t.Fatalf("ServiceToken still exists after successful remote deletion: %v", err)
	}
}

func TestServiceTokenRecordedZoneDelete(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	clock := time.Date(2026, time.January, 2, 3, 4, 5, 0, time.UTC)

	setupWorld := func(t *testing.T, initialZone string) *serviceTokenWorld {
		t.Helper()
		api := &serviceTokenFakeAPI{now: func() time.Time { return clock }, tokens: make(map[string]flarecloudflare.ServiceToken)}
		world := newServiceTokenWorld(t, api, clock)
		var account v1alpha1.CloudflareAccount
		if err := world.kube.Get(ctx, types.NamespacedName{Name: world.account.Name}, &account); err != nil {
			t.Fatal(err)
		}
		account.Spec.Grants[0].Zones = []string{"*"}
		account.Status.Verified.Zones = []v1alpha1.CloudflareVerifiedZone{
			{ID: "zone-a", Name: "a.example.com"},
			{ID: "zone-b", Name: "b.example.com"},
		}
		if err := world.kube.Update(ctx, &account); err != nil {
			t.Fatal(err)
		}
		var tok v1alpha1.ServiceToken
		if err := world.kube.Get(ctx, world.request.NamespacedName, &tok); err != nil {
			t.Fatal(err)
		}
		tok.Spec.Zone = initialZone
		if err := world.kube.Update(ctx, &tok); err != nil {
			t.Fatal(err)
		}
		return world
	}

	for _, tc := range []struct {
		name               string
		initialZone        string
		nextZone           string
		wantScope          flarecloudflare.AccessScope
		lingeringJournal   bool
	}{
		{name: "healthy_control_zone_a_unchanged", initialZone: "a.example.com", nextZone: "a.example.com", wantScope: flarecloudflare.AccessScope{ZoneID: "zone-a"}},
		{name: "healthy_control_account_unchanged", initialZone: "", nextZone: "", wantScope: flarecloudflare.AccessScope{}},
		{name: "zone_a_to_zone_b", initialZone: "a.example.com", nextZone: "b.example.com", wantScope: flarecloudflare.AccessScope{ZoneID: "zone-a"}},
		{name: "zone_a_to_account", initialZone: "a.example.com", nextZone: "", wantScope: flarecloudflare.AccessScope{ZoneID: "zone-a"}},
		{name: "zone_a_to_unverified", initialZone: "a.example.com", nextZone: "unverified.example.com", wantScope: flarecloudflare.AccessScope{ZoneID: "zone-a"}},
		{name: "account_to_zone_b", initialZone: "", nextZone: "b.example.com", wantScope: flarecloudflare.AccessScope{}},
		{name: "zone_a_to_zone_b_with_reap_only_journal", initialZone: "a.example.com", nextZone: "b.example.com", wantScope: flarecloudflare.AccessScope{ZoneID: "zone-a"}, lingeringJournal: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			world := setupWorld(t, tc.initialZone)
			issued := world.issueToken(ctx, t)
			if issued.Status.ZoneID != tc.wantScope.ZoneID {
				t.Fatalf("Status.ZoneID = %q, want %q", issued.Status.ZoneID, tc.wantScope.ZoneID)
			}
			// Seed an unrelated token in zone-b to prove zone-b is untouched.
			world.api.tokens[parityServiceTokenKey(flarecloudflare.AccessScope{ZoneID: "zone-b"}, "other-tok")] = flarecloudflare.ServiceToken{ID: "other-tok", Name: "other"}

			if tc.lingeringJournal {
				journal := &corev1.Secret{
					ObjectMeta: metav1.ObjectMeta{Namespace: issued.Namespace, Name: serviceTokenJournalName(&issued)},
					Data: map[string][]byte{
						"phase":       []byte("dispatched"),
						"crUID":       []byte(issued.UID),
						"clusterUID":  []byte("cluster-id"),
						"accountName": []byte(world.account.Name),
						"accountID":   []byte(world.account.Spec.AccountID),
						"specZone":    []byte(tc.initialZone),
						"zoneID":      []byte(tc.wantScope.ZoneID),
						"specName":    []byte(issued.Spec.Name),
						"destination": []byte(issued.Spec.SecretRef.Name),
						"issuedID":    []byte(issued.Status.TokenID),
					},
				}
				if err := controllerutil.SetControllerReference(&issued, journal, world.scheme); err != nil {
					t.Fatal(err)
				}
				if err := world.kube.Create(ctx, journal); err != nil {
					t.Fatal(err)
				}
				issued.Finalizers = append(issued.Finalizers, serviceTokenAttemptFinalizer)
			}

			if tc.nextZone != tc.initialZone {
				issued.Spec.Zone = tc.nextZone
				issued.Generation++
			}
			if tc.lingeringJournal || tc.nextZone != tc.initialZone {
				if err := world.kube.Update(ctx, &issued); err != nil {
					t.Fatal(err)
				}
			}
			if err := world.kube.Delete(ctx, &issued); err != nil {
				t.Fatal(err)
			}
			if _, err := world.reconciler.Reconcile(ctx, world.request); err != nil {
				t.Fatalf("delete reconcile failed: %v", err)
			}
			var gone v1alpha1.ServiceToken
			if err := world.kube.Get(ctx, world.request.NamespacedName, &gone); !apierrors.IsNotFound(err) {
				t.Fatalf("expected ServiceToken deleted, got err=%v conditions=%#v", err, gone.Status.Conditions)
			}
			key := parityServiceTokenKey(tc.wantScope, issued.Status.TokenID)
			if _, ok := world.api.tokens[key]; ok {
				t.Fatalf("remote token %q orphaned after delete", key)
			}
			if _, ok := world.api.tokens[parityServiceTokenKey(flarecloudflare.AccessScope{ZoneID: "zone-b"}, "other-tok")]; !ok {
				t.Fatal("unrelated token in zone-b was unexpectedly deleted")
			}
			if tc.lingeringJournal {
				var staleJournal corev1.Secret
				if err := world.kube.Get(ctx, types.NamespacedName{Namespace: issued.Namespace, Name: serviceTokenJournalName(&issued)}, &staleJournal); !apierrors.IsNotFound(err) {
					t.Fatalf("expected lingering reap-only journal deleted, got err=%v", err)
				}
			}
		})
	}

	for _, tc := range []struct {
		name               string
		clearAppliedAcctID bool
		nextZone           string
		wantErr            error
		wantCalls          int
	}{
		{
			name:               "account_scoped_account_ref_and_zone_edited_blocks_mismatch",
			clearAppliedAcctID: false,
			nextZone:           "unverified.example.com",
			wantErr:            errRecordedAccountMismatch,
			wantCalls:          0,
		},
		{
			name:               "account_scoped_legacy_unrecorded_account_and_zone_edited_preserves_finalizer_on_404",
			clearAppliedAcctID: true,
			nextZone:           "unverified.example.com",
			wantErr:            errAmbiguousAccountScoped404,
			wantCalls:          1,
		},
		{
			name:               "account_scoped_legacy_unrecorded_account_and_whitespace_zone_preserves_finalizer_on_404",
			clearAppliedAcctID: true,
			nextZone:           " ",
			wantErr:            errAmbiguousAccountScoped404,
			wantCalls:          1,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			world := setupWorld(t, "")
			issued := world.issueToken(ctx, t)
			if issued.Status.ZoneID != "" || issued.Status.AppliedAccountID != world.account.Spec.AccountID {
				t.Fatalf("unexpected converged status: %+v", issued.Status)
			}
			remoteID := issued.Status.TokenID
			if tc.clearAppliedAcctID {
				issued.Status.AppliedAccountID = ""
				if err := world.kube.Status().Update(ctx, &issued); err != nil {
					t.Fatal(err)
				}
			}

			otherAccount := world.account.DeepCopy()
			otherAccount.ObjectMeta = metav1.ObjectMeta{Name: "other-account"}
			otherAccount.Spec.AccountID = "fedcba9876543210fedcba9876543210"
			otherAccount.Spec.Grants[0].Zones = []string{"other.example.com"}
			otherAccount.Status.Verified = v1alpha1.CloudflareAccountVerifiedStatus{
				AccountID: otherAccount.Spec.AccountID,
				Zones:     []v1alpha1.CloudflareVerifiedZone{{ID: "zone-other", Name: "other.example.com"}},
			}
			if err := world.kube.Create(ctx, otherAccount); err != nil {
				t.Fatal(err)
			}

			issued.Spec.AccountRef = corev1.LocalObjectReference{Name: "other-account"}
			issued.Spec.Zone = tc.nextZone
			issued.Generation++
			if err := world.kube.Update(ctx, &issued); err != nil {
				t.Fatal(err)
			}
			if err := world.kube.Delete(ctx, &issued); err != nil {
				t.Fatal(err)
			}

			otherAPI := &serviceTokenFakeAPI{now: func() time.Time { return clock }, tokens: map[string]flarecloudflare.ServiceToken{}}
			clientCalls := 0
			world.reconciler.NewCloudflareClient = func(string, string) (flarecloudflare.AccessAPI, error) {
				clientCalls++
				return otherAPI, nil
			}
			res, err := world.reconciler.Reconcile(ctx, world.request)
			if errors.Is(tc.wantErr, errRecordedAccountMismatch) {
				if err != nil || res.RequeueAfter != 0 {
					t.Fatalf("res = %+v, err = %v; want Result{} nil (no backoff on recorded account mismatch)", res, err)
				}
			} else if !errors.Is(err, tc.wantErr) {
				t.Fatalf("err = %v, want %v", err, tc.wantErr)
			}
			if clientCalls != tc.wantCalls {
				t.Fatalf("clientCalls = %d, want %d", clientCalls, tc.wantCalls)
			}
			if _, ok := world.api.tokens[remoteID]; !ok {
				t.Fatal("remote token in original account was unexpectedly deleted")
			}
			var retained v1alpha1.ServiceToken
			if err := world.kube.Get(ctx, world.request.NamespacedName, &retained); err != nil || !controllerutil.ContainsFinalizer(&retained, v1alpha1.ServiceTokenFinalizer) {
				t.Fatalf("expected finalizer retained, err=%v finalizers=%v", err, retained.Finalizers)
			}
			blocked := serviceTokenCondition(retained.Status.Conditions, "CleanupBlocked")
			if blocked == nil || blocked.Status != metav1.ConditionTrue || blocked.Reason != "Conflict" || !strings.Contains(blocked.Message, tc.wantErr.Error()) {
				t.Fatalf("CleanupBlocked = %#v, want True/Conflict containing %q", blocked, tc.wantErr.Error())
			}
		})
	}

	t.Run("account_scoped_legacy_delete_persists_account_and_retries_after_finalizer_patch_failure", func(t *testing.T) {
		t.Parallel()
		world := setupWorld(t, "")
		issued := world.issueToken(ctx, t)
		remoteID := issued.Status.TokenID
		issued.Status.AppliedAccountID = ""
		if err := world.kube.Status().Update(ctx, &issued); err != nil {
			t.Fatal(err)
		}
		issued.Spec.Zone = "b.example.com"
		issued.Generation++
		if err := world.kube.Update(ctx, &issued); err != nil {
			t.Fatal(err)
		}
		if err := world.kube.Delete(ctx, &issued); err != nil {
			t.Fatal(err)
		}

		withWatch, ok := world.kube.(client.WithWatch)
		if !ok {
			t.Fatal("world.kube does not implement client.WithWatch")
		}
		failFinalizerPatch := true
		wrappedClient := interceptor.NewClient(withWatch, interceptor.Funcs{
			Patch: func(ctx context.Context, c client.WithWatch, obj client.Object, patch client.Patch, opts ...client.PatchOption) error {
				if _, isToken := obj.(*v1alpha1.ServiceToken); isToken && len(obj.GetFinalizers()) == 0 && failFinalizerPatch {
					failFinalizerPatch = false
					return errors.New("transient finalizer patch error")
				}
				return c.Patch(ctx, obj, patch, opts...)
			},
		})
		world.reconciler.Client = wrappedClient
		world.reconciler.APIReader = wrappedClient

		if _, err := world.reconciler.Reconcile(ctx, world.request); err == nil || !strings.Contains(err.Error(), "transient finalizer patch error") {
			t.Fatalf("expected transient finalizer patch error, got %v", err)
		}
		if _, ok := world.api.tokens[remoteID]; ok {
			t.Fatal("expected remote token deleted before finalizer patch failure")
		}
		var persisted v1alpha1.ServiceToken
		if err := world.kube.Get(ctx, world.request.NamespacedName, &persisted); err != nil || persisted.Status.AppliedAccountID != world.account.Spec.AccountID || !controllerutil.ContainsFinalizer(&persisted, v1alpha1.ServiceTokenFinalizer) {
			t.Fatalf("expected AppliedAccountID persisted and finalizer retained, err=%v status=%+v finalizers=%v", err, persisted.Status, persisted.Finalizers)
		}
		if _, err := world.reconciler.Reconcile(ctx, world.request); err != nil {
			t.Fatalf("expected retry after remote delete to succeed, got %v", err)
		}
		if err := world.kube.Get(ctx, world.request.NamespacedName, &v1alpha1.ServiceToken{}); !apierrors.IsNotFound(err) {
			t.Fatalf("expected ServiceToken deleted on retry, got err=%v", err)
		}
	})

	t.Run("account_scoped_legacy_preflight_empty_remote_id_rejected", func(t *testing.T) {
		t.Parallel()
		world := setupWorld(t, "")
		issued := world.issueToken(ctx, t)
		remoteID := issued.Status.TokenID
		world.api.tokens[remoteID] = flarecloudflare.ServiceToken{Name: issued.Spec.Name} // empty ID
		issued.Status.AppliedAccountID = ""
		if err := world.kube.Status().Update(ctx, &issued); err != nil {
			t.Fatal(err)
		}
		issued.Spec.Zone = "b.example.com"
		issued.Generation++
		if err := world.kube.Update(ctx, &issued); err != nil {
			t.Fatal(err)
		}
		if err := world.kube.Delete(ctx, &issued); err != nil {
			t.Fatal(err)
		}
		if _, err := world.reconciler.Reconcile(ctx, world.request); !errors.Is(err, errAmbiguousAccountScoped404) {
			t.Fatalf("expected errAmbiguousAccountScoped404 on empty remote ID, got %v", err)
		}
		if world.api.deletes != 0 {
			t.Fatalf("expected 0 deletes, got %d", world.api.deletes)
		}
		var retained v1alpha1.ServiceToken
		if err := world.kube.Get(ctx, world.request.NamespacedName, &retained); err != nil || retained.Status.AppliedAccountID != "" || !controllerutil.ContainsFinalizer(&retained, v1alpha1.ServiceTokenFinalizer) {
			t.Fatalf("expected empty AppliedAccountID and finalizer retained, err=%v status=%+v", err, retained.Status)
		}
		blocked := serviceTokenCondition(retained.Status.Conditions, "CleanupBlocked")
		if blocked == nil || blocked.Status != metav1.ConditionTrue || blocked.Reason != "Conflict" {
			t.Fatalf("CleanupBlocked = %#v, want True/Conflict", blocked)
		}
	})

	t.Run("account_scoped_legacy_concurrent_orphan_edit_aborts_before_delete", func(t *testing.T) {
		t.Parallel()
		world := setupWorld(t, "")
		issued := world.issueToken(ctx, t)
		remoteID := issued.Status.TokenID
		issued.Status.AppliedAccountID = ""
		if err := world.kube.Status().Update(ctx, &issued); err != nil {
			t.Fatal(err)
		}
		issued.Spec.Zone = "b.example.com"
		issued.Generation++
		if err := world.kube.Update(ctx, &issued); err != nil {
			t.Fatal(err)
		}
		if err := world.kube.Delete(ctx, &issued); err != nil {
			t.Fatal(err)
		}
		world.api.onGet = func() {
			var latest v1alpha1.ServiceToken
			if err := world.kube.Get(ctx, world.request.NamespacedName, &latest); err != nil {
				t.Fatal(err)
			}
			latest.Spec.DeletionPolicy = v1alpha1.DeletionPolicyOrphan
			latest.Generation++
			if err := world.kube.Update(ctx, &latest); err != nil {
				t.Fatal(err)
			}
		}
		_, err := world.reconciler.Reconcile(ctx, world.request)
		if !apierrors.IsConflict(err) {
			t.Fatalf("expected optimistic-lock Conflict error on concurrent Orphan edit, got %v", err)
		}
		if world.api.deletes != 0 {
			t.Fatalf("expected 0 deletes after conflict, got %d", world.api.deletes)
		}
		if _, ok := world.api.tokens[remoteID]; !ok {
			t.Fatal("remote token was unexpectedly deleted")
		}
		world.api.onGet = nil
		if _, err := world.reconciler.Reconcile(ctx, world.request); err != nil {
			t.Fatalf("expected follow-up Orphan reconcile to finish, got %v", err)
		}
		if world.api.deletes != 0 {
			t.Fatalf("expected 0 deletes under Orphan, got %d", world.api.deletes)
		}
		if err := world.kube.Get(ctx, world.request.NamespacedName, &v1alpha1.ServiceToken{}); !apierrors.IsNotFound(err) {
			t.Fatalf("expected ServiceToken finalized cleanly under Orphan, got err=%v", err)
		}
	})
}

func TestServiceTokenEmergencyRotationBypassesGraceAndRotatesFirst(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	api := &serviceTokenFakeAPI{
		now:     func() time.Time { return now },
		tokens:  make(map[string]flarecloudflare.ServiceToken),
		secrets: make(map[string]string),
	}
	world := newServiceTokenWorld(t, api, now)

	const remoteID = "tok-leaked-1"
	api.tokens[remoteID] = flarecloudflare.ServiceToken{
		ID:       remoteID,
		Name:     "token",
		ClientID: "cid-1",
		Duration: "8760h",
		Enabled:  true,
	}
	api.secrets[remoteID] = "initial-secret"

	// Converge generation 1 with Secret containing initial credentials.
	var stored v1alpha1.ServiceToken
	if err := world.kube.Get(ctx, world.request.NamespacedName, &stored); err != nil {
		t.Fatal(err)
	}
	stored.Status.TokenID = remoteID
	stored.Status.OwnershipVerified = true
	stored.Status.ObservedGeneration = 1
	stored.Status.AppliedGeneration = 1
	stored.Status.AppliedAccountID = world.account.Spec.AccountID
	if err := world.kube.Status().Update(ctx, &stored); err != nil {
		t.Fatal(err)
	}
	activeGrace := now.Add(30 * time.Minute)
	if err := world.kube.Create(ctx, &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: "tenant",
			Name:      "token-credentials",
			OwnerReferences: []metav1.OwnerReference{{
				APIVersion:         v1alpha1.GroupVersion.String(),
				Kind:               "ServiceToken",
				Name:               stored.Name,
				UID:                stored.UID,
				Controller:         new(true),
				BlockOwnerDeletion: new(true),
			}},
			Annotations: map[string]string{
				v1alpha1.ServiceTokenIDAnnotation:                              remoteID,
				v1alpha1.ServiceTokenPreviousClientSecretExpiresAtAnnotation: activeGrace.UTC().Format(time.RFC3339Nano),
			},
		},
		Data: map[string][]byte{
			v1alpha1.ServiceTokenClientIDKey:              []byte("cid-1"),
			v1alpha1.ServiceTokenClientSecretKey:          []byte("initial-secret"),
			v1alpha1.ServiceTokenPreviousClientIDKey:      []byte("cid-0"),
			v1alpha1.ServiceTokenPreviousClientSecretKey:  []byte("older-secret"),
		},
	}); err != nil {
		t.Fatal(err)
	}

	// Simulate Cloudflare disabling the leaked remote token while operator requests rotation
	// even though an earlier previous-credential grace window is still active and graceDuration=1h.
	rem := api.tokens[remoteID]
	rem.Enabled = false
	api.tokens[remoteID] = rem
	requestedAt := metav1.NewTime(now)
	stored.Generation = 2
	stored.Spec.Rotation.RequestedAt = &requestedAt
	if err := world.kube.Update(ctx, &stored); err != nil {
		t.Fatal(err)
	}

	api.calls = nil
	world.restart(nil)
	if _, err := world.reconciler.Reconcile(ctx, world.request); err != nil {
		t.Fatalf("emergency Reconcile error = %v", err)
	}
	if api.rotates != 1 {
		t.Fatalf("expected immediate emergency RotateServiceToken without waiting for grace, got rotates=%d calls=%v", api.rotates, api.calls)
	}
	if !api.rotateExpiries[0].IsZero() {
		t.Fatalf("expected zero previousExpiresAt on emergency rotation, got %v", api.rotateExpiries[0])
	}
	rotateIdx, updateIdx := -1, -1
	for i, call := range api.calls {
		if call == "rotate:"+remoteID && rotateIdx == -1 {
			rotateIdx = i
		}
		if call == "update:"+remoteID && updateIdx == -1 {
			updateIdx = i
		}
	}
	if rotateIdx < 0 || updateIdx < 0 || rotateIdx > updateIdx {
		t.Fatalf("expected RotateServiceToken before UpdateServiceToken so leaked secret is never re-enabled first; calls=%v", api.calls)
	}

	var rotatedSecret corev1.Secret
	if err := world.kube.Get(ctx, types.NamespacedName{Namespace: "tenant", Name: "token-credentials"}, &rotatedSecret); err != nil {
		t.Fatal(err)
	}
	if _, found := rotatedSecret.Data[v1alpha1.ServiceTokenPreviousClientIDKey]; found {
		t.Fatalf("unexpected previous client ID retained on emergency rotation")
	}
	if _, found := rotatedSecret.Annotations[v1alpha1.ServiceTokenPreviousClientSecretExpiresAtAnnotation]; found {
		t.Fatalf("unexpected previous secret expiry annotation retained on emergency rotation")
	}
}

func TestServiceTokenEmergencyRotationRecoveryKeepsDisabledTokenDisabled(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	api := &serviceTokenFakeAPI{
		now:     func() time.Time { return now },
		tokens:  make(map[string]flarecloudflare.ServiceToken),
		secrets: make(map[string]string),
	}
	world := newServiceTokenWorld(t, api, now)

	const remoteID = "tok-leaked-recover"
	api.tokens[remoteID] = flarecloudflare.ServiceToken{
		ID:       remoteID,
		Name:     "token",
		ClientID: "cid-1",
		Duration: "8760h",
		Enabled:  false,
	}
	api.secrets[remoteID] = "leaked-secret"

	var stored v1alpha1.ServiceToken
	if err := world.kube.Get(ctx, world.request.NamespacedName, &stored); err != nil {
		t.Fatal(err)
	}
	stored.Status.TokenID = remoteID
	stored.Status.OwnershipVerified = true
	stored.Status.ObservedGeneration = 1
	stored.Status.AppliedGeneration = 1
	stored.Status.AppliedAccountID = world.account.Spec.AccountID
	if err := world.kube.Status().Update(ctx, &stored); err != nil {
		t.Fatal(err)
	}
	if err := world.kube.Create(ctx, &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: "tenant",
			Name:      "token-credentials",
			OwnerReferences: []metav1.OwnerReference{{
				APIVersion:         v1alpha1.GroupVersion.String(),
				Kind:               "ServiceToken",
				Name:               stored.Name,
				UID:                stored.UID,
				Controller:         new(true),
				BlockOwnerDeletion: new(true),
			}},
			Annotations: map[string]string{
				v1alpha1.ServiceTokenIDAnnotation: remoteID,
			},
		},
		Data: map[string][]byte{
			v1alpha1.ServiceTokenClientIDKey:     []byte("cid-1"),
			v1alpha1.ServiceTokenClientSecretKey: []byte("leaked-secret"),
		},
	}); err != nil {
		t.Fatal(err)
	}

	requestedAt := metav1.NewTime(now)
	stored.Generation = 2
	stored.Spec.Rotation.RequestedAt = &requestedAt
	if err := world.kube.Update(ctx, &stored); err != nil {
		t.Fatal(err)
	}

	// Pass 1: RotateServiceToken fails ambiguously (503). Journal must be preserved and UpdateServiceToken not called.
	api.rotateErr = cloudflareAPIError(http.StatusServiceUnavailable)
	api.calls = nil
	world.restart(nil)
	if _, err := world.reconciler.Reconcile(ctx, world.request); err == nil {
		t.Fatal("expected error from failing RotateServiceToken")
	}
	if api.updates != 0 {
		t.Fatalf("Pass 1 updates = %d, want 0 (must not re-enable disabled token before rotate)", api.updates)
	}

	// Pass 2: Retrying while the rotating journal for requestedAt is unresolved must halt in RotationRecoveryRequired
	// and keep the leaked remote token disabled without calling UpdateServiceToken.
	api.rotateErr = nil
	api.calls = nil
	world.restart(nil)
	if _, err := world.reconciler.Reconcile(ctx, world.request); err != nil {
		t.Fatalf("Pass 2 recovery Reconcile error = %v", err)
	}
	if api.updates != 0 || api.rotates != 0 {
		t.Fatalf("Pass 2 must neither re-enable leaked token nor double-rotate: updates=%d rotates=%d calls=%v", api.updates, api.rotates, api.calls)
	}
	if api.tokens[remoteID].Enabled {
		t.Fatal("leaked remote ServiceToken was re-enabled while rotation remained unconfirmed")
	}
	var current v1alpha1.ServiceToken
	if err := world.kube.Get(ctx, world.request.NamespacedName, &current); err != nil {
		t.Fatal(err)
	}
	ready := serviceTokenCondition(current.Status.Conditions, "Ready")
	if ready == nil || ready.Status != metav1.ConditionFalse || ready.Reason != "RotationRecoveryRequired" {
		t.Fatalf("Ready = %+v, want False/RotationRecoveryRequired", ready)
	}
}
