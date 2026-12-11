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
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	cloudflaresdk "github.com/cloudflare/cloudflare-go/v7"
	"github.com/go-logr/logr"
	"golang.org/x/time/rate"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	fakeclient "sigs.k8s.io/controller-runtime/pkg/client/fake"

	v1alpha1 "github.com/isac322/flareway/api/v1alpha1"
	"github.com/isac322/flareway/internal/authz"
	flarecloudflare "github.com/isac322/flareway/internal/cloudflare"
)

// accessPolicyTestFixture seeds a tenant namespace, the kube-system namespace
// carrying the cluster UID used by the ownership-marker name, the credential
// Secret, and an accepted CloudflareAccount whose grant matches the tenant and
// applies the given platformObjects permission.
func accessPolicyTestFixture(t *testing.T, platformObjects v1alpha1.GrantPermission, objects ...client.Object) (client.Client, *runtime.Scheme) {
	t.Helper()
	scheme := runtime.NewScheme()
	if err := corev1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	if err := v1alpha1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	labels := map[string]string{"access-policy-tenant": "true"}
	seed := []client.Object{
		&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "tenant-a", Labels: labels}},
		&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "kube-system", UID: types.UID("cluster-id")}},
		&corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{Name: "api-token", Namespace: "tenant-a"},
			Data:       map[string][]byte{"token": []byte("value")},
		},
		&v1alpha1.CloudflareAccount{
			ObjectMeta: metav1.ObjectMeta{Name: "account"},
			Spec: v1alpha1.CloudflareAccountSpec{
				AccountID: "0123456789abcdef0123456789abcdef",
				Credentials: v1alpha1.CloudflareAccountCredentials{APITokenSecretRef: v1alpha1.NamespacedSecretKeyReference{
					Name: "api-token", Namespace: "tenant-a", Key: "token",
				}},
				Grants: []v1alpha1.CloudflareAccountGrant{{
					NamespaceSelector: metav1.LabelSelector{MatchLabels: labels},
					Hostnames:         []string{"*"},
					Zones:             []string{"*"},
					Exposures:         []v1alpha1.Exposure{v1alpha1.ExposurePublic, v1alpha1.ExposurePrivate},
					AccessPolicyRefs:  v1alpha1.GrantPermissionAllowed,
					PlatformObjects:   platformObjects,
				}},
			},
			Status: v1alpha1.CloudflareAccountStatus{Conditions: []metav1.Condition{
				{Type: v1alpha1.CloudflareAccountConditionAccepted, Status: metav1.ConditionTrue, Reason: "Accepted", LastTransitionTime: metav1.Now()},
				{Type: v1alpha1.CloudflareAccountConditionCredentialsValid, Status: metav1.ConditionTrue, Reason: "Valid", LastTransitionTime: metav1.Now()},
			}},
		},
	}
	seed = append(seed, objects...)
	kube := fakeclient.NewClientBuilder().WithScheme(scheme).
		WithStatusSubresource(&v1alpha1.AccessPolicy{}).
		WithObjects(seed...).Build()
	return kube, scheme
}

func accessPolicyTestObject(name string) *v1alpha1.AccessPolicy {
	return &v1alpha1.AccessPolicy{
		ObjectMeta: metav1.ObjectMeta{
			Name: name, Namespace: "tenant-a",
			Finalizers: []string{v1alpha1.AccessPolicyFinalizer},
		},
		Spec: v1alpha1.AccessPolicySpec{
			AccountRef: corev1.LocalObjectReference{Name: "account"},
			Name:       name,
			Decision:   v1alpha1.AccessPolicyDecisionAllow,
			Include:    []v1alpha1.AccessRule{{Everyone: &v1alpha1.AccessEveryoneRule{}}},
		},
	}
}

// accessPolicyFakeCloudflare is a stateful fake of the reusable-policy surface.
// Like the real Cloudflare API it permits duplicate policy names, which is what
// makes an orphaned policy observable.
type accessPolicyFakeCloudflare struct {
	flarecloudflare.AccessAPI
	policies    map[string]flarecloudflare.AccessPolicy
	getGroupErr error
	creates     int
	updates     int
	next        int
}

func (f *accessPolicyFakeCloudflare) GetAccessGroup(_ context.Context, _ flarecloudflare.AccessScope, id string) (flarecloudflare.AccessGroup, error) {
	if f.getGroupErr != nil {
		return flarecloudflare.AccessGroup{}, f.getGroupErr
	}
	return flarecloudflare.AccessGroup{ID: id, Name: "ext-grp"}, nil
}

func (f *accessPolicyFakeCloudflare) CreateAccessPolicy(_ context.Context, input flarecloudflare.AccessPolicyInput) (flarecloudflare.AccessPolicy, error) {
	f.next++
	f.creates++
	policy := flarecloudflare.AccessPolicy{
		ID: fmt.Sprintf("remote-policy-%d", f.next), Name: input.Name,
		Decision: input.Decision, Include: input.Include, Require: input.Require, Exclude: input.Exclude,
	}
	f.policies[policy.ID] = policy
	return policy, nil
}

func (f *accessPolicyFakeCloudflare) UpdateAccessPolicy(_ context.Context, id string, input flarecloudflare.AccessPolicyInput) (flarecloudflare.AccessPolicy, error) {
	f.updates++
	policy := flarecloudflare.AccessPolicy{
		ID: id, Name: input.Name,
		Decision: input.Decision, Include: input.Include, Require: input.Require, Exclude: input.Exclude,
	}
	f.policies[id] = policy
	return policy, nil
}

func (f *accessPolicyFakeCloudflare) GetAccessPolicy(_ context.Context, id string) (flarecloudflare.AccessPolicy, error) {
	policy, found := f.policies[id]
	if !found {
		return flarecloudflare.AccessPolicy{}, fmt.Errorf("fake: policy %q not found", id)
	}
	return policy, nil
}

func (f *accessPolicyFakeCloudflare) ListAccessPolicies(context.Context) ([]flarecloudflare.AccessPolicy, error) {
	out := make([]flarecloudflare.AccessPolicy, 0, len(f.policies))
	for _, policy := range f.policies {
		out = append(out, policy)
	}
	return out, nil
}

func (f *accessPolicyFakeCloudflare) DeleteAccessPolicy(_ context.Context, id string) error {
	delete(f.policies, id)
	return nil
}

func accessPolicyReadyCondition(t *testing.T, kube client.Client, key client.ObjectKey) *metav1.Condition {
	t.Helper()
	current := new(v1alpha1.AccessPolicy)
	if err := kube.Get(context.Background(), key, current); err != nil {
		t.Fatal(err)
	}
	return meta.FindStatusCondition(current.Status.Conditions, "Ready")
}

// A grant that matches the namespace but denies platformObjects must stop the
// reconciler before any Cloudflare mutation.
func TestAccessPolicyReconcileDeniedWithoutPlatformObjectsGrant(t *testing.T) {
	ctx := context.Background()
	policy := accessPolicyTestObject("denied-policy")
	kube, scheme := accessPolicyTestFixture(t, v1alpha1.GrantPermissionDenied, policy)

	// Fixture controls: the grant matches the namespace but denies platform
	// objects, so the gate under test is the PlatformObject request flag.
	var account v1alpha1.CloudflareAccount
	if err := kube.Get(ctx, types.NamespacedName{Name: "account"}, &account); err != nil {
		t.Fatal(err)
	}
	var tenant corev1.Namespace
	if err := kube.Get(ctx, types.NamespacedName{Name: "tenant-a"}, &tenant); err != nil {
		t.Fatal(err)
	}
	if decision := authz.Evaluate(&account, &tenant, authz.Request{PlatformObject: true}); decision.Allowed {
		t.Fatalf("fixture grant unexpectedly permits platform objects: %#v", decision)
	}
	if decision := authz.Evaluate(&account, &tenant, authz.Request{}); !decision.Allowed {
		t.Fatalf("fixture grant must still match the namespace: %#v", decision)
	}

	api := &accessPolicyFakeCloudflare{policies: map[string]flarecloudflare.AccessPolicy{}}
	reconciler := &AccessPolicyReconciler{
		Client: kube, Scheme: scheme,
		NewCloudflareClient: func(string, string) (flarecloudflare.AccessAPI, error) { return api, nil },
	}
	res, err := reconciler.Reconcile(ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(policy)})
	if err != nil || res.RequeueAfter != 0 {
		t.Fatalf("reconcile result = %+v, err = %v; want Result{} nil (no backoff on terminal RefNotPermitted)", res, err)
	}
	if api.creates != 0 || len(api.policies) != 0 {
		t.Fatalf("denied reconcile mutated the remote: creates=%d policies=%d", api.creates, len(api.policies))
	}
	var updated v1alpha1.AccessPolicy
	if err := kube.Get(ctx, client.ObjectKeyFromObject(policy), &updated); err != nil {
		t.Fatal(err)
	}
	accepted := meta.FindStatusCondition(updated.Status.Conditions, accessApplicationConditionAccepted)
	if accepted == nil || accepted.Status != metav1.ConditionFalse || accepted.Reason != authz.ReasonRefNotPermitted || !strings.Contains(accepted.Message, "spec.grants[].platformObjects") {
		t.Fatalf("Accepted condition = %#v, want False/RefNotPermitted naming spec.grants[].platformObjects", accepted)
	}
	if condition := accessPolicyReadyCondition(t, kube, client.ObjectKeyFromObject(policy)); condition == nil || condition.Status == metav1.ConditionTrue || condition.Reason != authz.ReasonRefNotPermitted {
		t.Errorf("Ready condition = %#v, want False/RefNotPermitted under a denied platformObjects grant", condition)
	}
}

// A lost status.policyId checkpoint must recover the existing remote policy by
// its ownership-marker name instead of creating a duplicate.
func TestAccessPolicyReconcileRecoversRemotePolicyAfterCheckpointLoss(t *testing.T) {
	ctx := context.Background()
	policy := accessPolicyTestObject("checkpoint-loss")
	kube, scheme := accessPolicyTestFixture(t, v1alpha1.GrantPermissionAllowed, policy)
	api := &accessPolicyFakeCloudflare{policies: map[string]flarecloudflare.AccessPolicy{}}
	reconciler := &AccessPolicyReconciler{
		Client: kube, Scheme: scheme,
		NewCloudflareClient: func(string, string) (flarecloudflare.AccessAPI, error) { return api, nil },
	}
	key := client.ObjectKeyFromObject(policy)
	if _, err := reconciler.Reconcile(ctx, ctrl.Request{NamespacedName: key}); err != nil {
		t.Fatalf("first reconcile: %v", err)
	}
	if api.creates != 1 {
		t.Fatalf("CreateAccessPolicy calls after the first reconcile = %d, want 1", api.creates)
	}
	current := new(v1alpha1.AccessPolicy)
	if err := kube.Get(ctx, key, current); err != nil {
		t.Fatal(err)
	}
	firstID := current.Status.PolicyID
	if firstID == "" {
		t.Fatal("the first reconcile did not record status.policyId")
	}

	// Inject the checkpoint loss: the status write that recorded policyId
	// never landed (apiserver error, conflict, or controller restart between
	// the remote create and the status patch).
	current.Status.PolicyID = ""
	current.Status.OwnershipVerified = false
	if err := kube.Status().Update(ctx, current); err != nil {
		t.Fatal(err)
	}

	if _, err := reconciler.Reconcile(ctx, ctrl.Request{NamespacedName: key}); err != nil {
		t.Fatalf("second reconcile: %v", err)
	}
	if len(api.policies) != 1 {
		t.Fatalf("remote policies after checkpoint loss = %d, want exactly 1 (the original must be recovered, not duplicated)", len(api.policies))
	}
	if api.creates != 1 {
		t.Fatalf("CreateAccessPolicy calls after checkpoint loss = %d, want 1", api.creates)
	}
	if api.updates != 0 {
		t.Fatalf("recovering a converged remote policy performed %d updates, want 0", api.updates)
	}
	if err := kube.Get(ctx, key, current); err != nil {
		t.Fatal(err)
	}
	if current.Status.PolicyID != firstID || !current.Status.OwnershipVerified {
		t.Fatalf("recovered status = policyId %q ownershipVerified %t, want the original id %q verified", current.Status.PolicyID, current.Status.OwnershipVerified, firstID)
	}
	if condition := meta.FindStatusCondition(current.Status.Conditions, "Ready"); condition == nil || condition.Status != metav1.ConditionTrue {
		t.Fatalf("Ready condition after recovery = %#v, want Ready=True", condition)
	}
}

// Two remote policies carrying the same ownership-marker name are ambiguous:
// the reconciler must fail closed rather than adopt one or create a third.
func TestAccessPolicyReconcileFailsClosedOnDuplicateMarkerName(t *testing.T) {
	ctx := context.Background()
	policy := accessPolicyTestObject("ambiguous")
	kube, scheme := accessPolicyTestFixture(t, v1alpha1.GrantPermissionAllowed, policy)
	marker := "flareway/cluster-id/tenant-a/ambiguous"
	api := &accessPolicyFakeCloudflare{policies: map[string]flarecloudflare.AccessPolicy{
		"remote-a": {ID: "remote-a", Name: marker, Decision: string(v1alpha1.AccessPolicyDecisionAllow), Include: []flarecloudflare.ResolvedAccessRule{{Kind: "everyone"}}},
		"remote-b": {ID: "remote-b", Name: marker, Decision: string(v1alpha1.AccessPolicyDecisionAllow), Include: []flarecloudflare.ResolvedAccessRule{{Kind: "everyone"}}},
	}}
	reconciler := &AccessPolicyReconciler{
		Client: kube, Scheme: scheme,
		NewCloudflareClient: func(string, string) (flarecloudflare.AccessAPI, error) { return api, nil },
	}
	key := client.ObjectKeyFromObject(policy)
	if _, err := reconciler.Reconcile(ctx, ctrl.Request{NamespacedName: key}); err == nil {
		t.Fatal("reconcile succeeded despite an ambiguous ownership-marker name")
	}
	if api.creates != 0 || api.updates != 0 || len(api.policies) != 2 {
		t.Fatalf("ambiguous marker name mutated the remote: creates=%d updates=%d policies=%d", api.creates, api.updates, len(api.policies))
	}
	current := new(v1alpha1.AccessPolicy)
	if err := kube.Get(ctx, key, current); err != nil {
		t.Fatal(err)
	}
	if current.Status.PolicyID != "" || current.Status.OwnershipVerified {
		t.Fatalf("ambiguous recovery recorded identity policyId %q ownershipVerified %t, want neither", current.Status.PolicyID, current.Status.OwnershipVerified)
	}
	if condition := meta.FindStatusCondition(current.Status.Conditions, "Ready"); condition != nil && condition.Status == metav1.ConditionTrue {
		t.Errorf("Ready condition = %#v, want no Ready=True for an ambiguous remote", condition)
	}
}

// A dependency change must enqueue referenced dependents across namespaces
// without broadcasting to unrelated policies.
func TestAccessPolicyDependencyWatchEnqueuesCrossNamespaceDependents(t *testing.T) {
	ctx := context.Background()
	scheme := runtime.NewScheme()
	if err := corev1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	if err := v1alpha1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	crossDep := &v1alpha1.DevicePostureRule{ObjectMeta: metav1.ObjectMeta{Name: "posture-rule", Namespace: "platform"}}
	localDep := &v1alpha1.DevicePostureRule{ObjectMeta: metav1.ObjectMeta{Name: "posture-rule", Namespace: "tenant-a"}}
	dependent := &v1alpha1.AccessPolicy{
		ObjectMeta: metav1.ObjectMeta{Name: "dependent-policy", Namespace: "tenant-a"},
		Spec: v1alpha1.AccessPolicySpec{
			Include: []v1alpha1.AccessRule{
				{DevicePosture: &v1alpha1.AccessDevicePostureRuleReference{RuleRef: v1alpha1.AccessObjectReference{Name: crossDep.Name, Namespace: crossDep.Namespace}}},
				{DevicePosture: &v1alpha1.AccessDevicePostureRuleReference{RuleRef: v1alpha1.AccessObjectReference{Name: localDep.Name}}},
			},
		},
	}
	unrelated := &v1alpha1.AccessPolicy{
		ObjectMeta: metav1.ObjectMeta{Name: "unrelated-policy", Namespace: "tenant-b"},
		Spec:       v1alpha1.AccessPolicySpec{Include: []v1alpha1.AccessRule{{Everyone: &v1alpha1.AccessEveryoneRule{}}}},
	}
	kube := fakeclient.NewClientBuilder().WithScheme(scheme).
		WithIndex(&v1alpha1.AccessPolicy{}, accessPolicyDependencyIndex, func(object client.Object) []string {
			policy := object.(*v1alpha1.AccessPolicy)
			return accessRuleDependencyKeys(policy.Namespace, policy.Spec.Include, policy.Spec.Require, policy.Spec.Exclude)
		}).
		WithObjects(dependent, unrelated, crossDep, localDep).Build()
	reconciler := &AccessPolicyReconciler{Client: kube, Scheme: scheme}
	want := types.NamespacedName{Namespace: "tenant-a", Name: "dependent-policy"}

	requests := reconciler.policiesForDependency(ctx, crossDep)
	if len(requests) != 1 || requests[0].NamespacedName != want {
		t.Fatalf("policiesForDependency(cross-namespace dependency) = %v, want [%v]", requests, want)
	}
	requests = reconciler.policiesForDependency(ctx, localDep)
	if len(requests) != 1 || requests[0].NamespacedName != want {
		t.Fatalf("policiesForDependency(same-namespace dependency) = %v, want [%v]", requests, want)
	}
}

func TestAccessPolicyCloudflareErrorRequeuesUncheckpointedHijackBlockedAndPeerWatch(t *testing.T) {
	ctx := context.Background()

	// (1) Uncheckpointed pre-existing remote name must Conflict instead of silently hijacking without AdoptById.
	hijackPolicy := accessPolicyTestObject("preexisting")
	kube, scheme := accessPolicyTestFixture(t, v1alpha1.GrantPermissionAllowed, hijackPolicy)
	marker := "flareway/cluster-id/tenant-a/preexisting"
	api := &accessPolicyFakeCloudflare{policies: map[string]flarecloudflare.AccessPolicy{
		"foreign-1": {ID: "foreign-1", Name: marker, Decision: string(v1alpha1.AccessPolicyDecisionAllow), Include: []flarecloudflare.ResolvedAccessRule{{Kind: "everyone"}}},
	}}
	reconciler := &AccessPolicyReconciler{
		Client: kube, Scheme: scheme,
		NewCloudflareClient: func(string, string) (flarecloudflare.AccessAPI, error) { return api, nil },
	}
	key := client.ObjectKeyFromObject(hijackPolicy)
	if _, err := reconciler.Reconcile(ctx, ctrl.Request{NamespacedName: key}); err != nil {
		t.Fatalf("unexpected error on uncheckpointed hijack check: %v", err)
	}
	if api.updates != 0 || api.creates != 0 {
		t.Fatalf("uncheckpointed remote policy was mutated: creates=%d updates=%d", api.creates, api.updates)
	}
	var current v1alpha1.AccessPolicy
	if err := kube.Get(ctx, key, &current); err != nil {
		t.Fatal(err)
	}
	if ready := meta.FindStatusCondition(current.Status.Conditions, "Ready"); ready == nil || ready.Status != metav1.ConditionFalse || ready.Reason != "Conflict" {
		t.Fatalf("Ready = %#v, want False/Conflict", ready)
	}

	// (2) Transient 503 during external rule resolution preserves Accepted=True and returns error for retry.
	convPolicy := accessPolicyTestObject("transient-rule")
	convPolicy.Spec.Include = []v1alpha1.AccessRule{{Group: &v1alpha1.AccessGroupRule{GroupRef: v1alpha1.AccessObjectReference{ExternalID: "ext-grp"}}}}
	convPolicy.Status.PolicyID = "conv-id"
	convPolicy.Status.OwnershipVerified = true
	convPolicy.Status.AppliedGeneration = 1
	convPolicy.Generation = 1
	convPolicy.Status.Conditions = []metav1.Condition{
		{Type: "Accepted", Status: metav1.ConditionTrue, Reason: "Ready", ObservedGeneration: 1},
		{Type: "Ready", Status: metav1.ConditionTrue, Reason: "Ready", ObservedGeneration: 1},
	}
	kube2, scheme2 := accessPolicyTestFixture(t, v1alpha1.GrantPermissionAllowed, convPolicy)
	api2 := &accessPolicyFakeCloudflare{
		policies:    map[string]flarecloudflare.AccessPolicy{},
		getGroupErr: &cloudflaresdk.Error{StatusCode: http.StatusServiceUnavailable},
	}
	reconciler2 := &AccessPolicyReconciler{
		Client: kube2, Scheme: scheme2,
		NewCloudflareClient: func(string, string) (flarecloudflare.AccessAPI, error) { return api2, nil },
	}
	if _, err := reconciler2.Reconcile(ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(convPolicy)}); err == nil {
		t.Fatal("expected error return for transient CloudflareError rule resolution")
	}
	var afterTransient v1alpha1.AccessPolicy
	if err := kube2.Get(ctx, client.ObjectKeyFromObject(convPolicy), &afterTransient); err != nil {
		t.Fatal(err)
	}
	if acc := meta.FindStatusCondition(afterTransient.Status.Conditions, "Accepted"); acc == nil || acc.Status != metav1.ConditionTrue {
		t.Fatalf("transient rule error demoted Accepted: %#v", acc)
	}
	if rdy := meta.FindStatusCondition(afterTransient.Status.Conditions, "Ready"); rdy == nil || rdy.Status != metav1.ConditionFalse || rdy.Reason != "CloudflareError" {
		t.Fatalf("Ready = %#v, want False/CloudflareError", rdy)
	}

	// (3) policiesForPeer wakes same-namespace peers without enqueueing self.
	sibling := accessPolicyTestObject("sibling")
	kube3, scheme3 := accessPolicyTestFixture(t, v1alpha1.GrantPermissionAllowed, hijackPolicy, sibling)
	r3 := &AccessPolicyReconciler{Client: kube3, Scheme: scheme3}
	reqs := r3.policiesForPeer(ctx, hijackPolicy)
	if len(reqs) != 1 || reqs[0].NamespacedName != client.ObjectKeyFromObject(sibling) {
		t.Fatalf("policiesForPeer = %v, want [%v]", reqs, client.ObjectKeyFromObject(sibling))
	}
}

func TestAccessPolicyRecoveryStopsOnUndecodableMatchingStub(t *testing.T) {
	ctx := context.Background()
	policy := accessPolicyTestObject("recover-pol")
	remoteName := "flareway/cluster-id/tenant-a/" + policy.Spec.Name

	var postCalls, putCalls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.Method {
		case http.MethodPost:
			postCalls.Add(1)
			t.Fatalf("unexpected duplicate POST %s", r.URL.Path)
		case http.MethodPut:
			putCalls.Add(1)
			t.Fatalf("unexpected blind PUT %s", r.URL.Path)
		case http.MethodGet:
			if strings.HasSuffix(r.URL.Path, "/access/policies") {
				_, _ = w.Write([]byte(`{
					"success": true,
					"result": [{"id":"pol-undecodable","name":"` + remoteName + `","decision":"allow","include":[{"user_risk_score":{"user_risk_score":["critical"]}}]}],
					"result_info":{"page":1,"per_page":100,"total_pages":1}
				}`))
				return
			}
		}
		t.Fatalf("unexpected request %s %s", r.Method, r.URL.Path)
	}))
	defer srv.Close()

	cfClient := flarecloudflare.New("test-token", "0123456789abcdef0123456789abcdef", logr.Discard(),
		flarecloudflare.WithBaseURL(srv.URL), flarecloudflare.WithLimiter(rate.NewLimiter(rate.Inf, 0)),
	)

	// (1) Without CreateAttemptName checkpoint -> Conflict without POST/PUT.
	kube1, scheme1 := accessPolicyTestFixture(t, v1alpha1.GrantPermissionAllowed, policy.DeepCopy())
	r1 := &AccessPolicyReconciler{
		Client: kube1, Scheme: scheme1,
		NewCloudflareClient: func(string, string) (flarecloudflare.AccessAPI, error) { return cfClient, nil },
	}
	if _, err := r1.Reconcile(ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(policy)}); err != nil {
		t.Fatalf("unexpected err on Conflict: %v", err)
	}
	var current1 v1alpha1.AccessPolicy
	if err := kube1.Get(ctx, client.ObjectKeyFromObject(policy), &current1); err != nil {
		t.Fatal(err)
	}
	if ready := meta.FindStatusCondition(current1.Status.Conditions, "Ready"); ready == nil || ready.Status != metav1.ConditionFalse || ready.Reason != "Conflict" {
		t.Fatalf("Ready = %+v, want False/Conflict", ready)
	}

	// (2) With matching CreateAttemptName checkpoint -> stops recovery without blind PUT or duplicate POST.
	checkpointed := policy.DeepCopy()
	checkpointed.Status.CreateAttemptName = remoteName
	checkpointed.Status.CreateAttemptAccountID = "0123456789abcdef0123456789abcdef"
	kube2, scheme2 := accessPolicyTestFixture(t, v1alpha1.GrantPermissionAllowed, checkpointed)
	r2 := &AccessPolicyReconciler{
		Client: kube2, Scheme: scheme2,
		NewCloudflareClient: func(string, string) (flarecloudflare.AccessAPI, error) { return cfClient, nil },
	}
	if _, err := r2.Reconcile(ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(checkpointed)}); err == nil {
		t.Fatal("expected error when recovered matching policy is undecodable")
	}
	if postCalls.Load() != 0 || putCalls.Load() != 0 {
		t.Fatalf("unexpected mutations on undecodable recovery: posts=%d puts=%d", postCalls.Load(), putCalls.Load())
	}
}
