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
	"sync"
	"sync/atomic"
	"testing"
	"time"

	cloudflaresdk "github.com/cloudflare/cloudflare-go/v7"
	"github.com/go-logr/logr"
	"golang.org/x/time/rate"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	fakeclient "sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"

	v1alpha1 "github.com/isac322/flareway/api/v1alpha1"
	flarecloudflare "github.com/isac322/flareway/internal/cloudflare"
	"github.com/isac322/flareway/test/cfstub"
)

// serviceTokenFaultClient injects failures at the Secret-write and
// status-patch boundaries so tests can stop the reconciler between durable
// steps. A "credential write" is a Secret write that carries the
// CF-Access-Client-Secret data key; a "journal write" is any other Secret
// write to an object that is not the credential destination. Both are
// detected by content, never by the journal's private name.
type serviceTokenFaultClient struct {
	client.Client
	credentialName string

	secretWrites     int
	credentialWrites int
	journalWrites    int
	statusPatches    int

	failSecretWriteAt     int
	failCredentialWriteAt int
	failJournalWriteAt    int
	commitCredentialAt    int
	failStatusPatchAt     int
}

func serviceTokenSecretCarriesCredential(secret *corev1.Secret) bool {
	return len(secret.Data[v1alpha1.ServiceTokenClientSecretKey]) > 0
}

func (c *serviceTokenFaultClient) failSecretWrite(secret *corev1.Secret) error {
	c.secretWrites++
	credential := serviceTokenSecretCarriesCredential(secret)
	if credential {
		c.credentialWrites++
	} else if secret.Name != c.credentialName {
		c.journalWrites++
	}
	if c.failSecretWriteAt > 0 && c.secretWrites == c.failSecretWriteAt {
		return fmt.Errorf("injected Secret write failure")
	}
	if credential && c.failCredentialWriteAt > 0 && c.credentialWrites == c.failCredentialWriteAt {
		return fmt.Errorf("injected credential Secret write failure")
	}
	if !credential && secret.Name != c.credentialName && c.failJournalWriteAt > 0 && c.journalWrites == c.failJournalWriteAt {
		return fmt.Errorf("injected journal Secret write failure")
	}
	return nil
}

func (c *serviceTokenFaultClient) Create(ctx context.Context, object client.Object, options ...client.CreateOption) error {
	secret, ok := object.(*corev1.Secret)
	if !ok {
		return c.Client.Create(ctx, object, options...)
	}
	if err := c.failSecretWrite(secret); err != nil {
		return err
	}
	if err := c.Client.Create(ctx, object, options...); err != nil {
		return err
	}
	if serviceTokenSecretCarriesCredential(secret) && c.commitCredentialAt > 0 && c.credentialWrites == c.commitCredentialAt {
		return fmt.Errorf("injected credential Secret write timeout after commit")
	}
	return nil
}

func (c *serviceTokenFaultClient) Update(ctx context.Context, object client.Object, options ...client.UpdateOption) error {
	secret, ok := object.(*corev1.Secret)
	if !ok {
		return c.Client.Update(ctx, object, options...)
	}
	if err := c.failSecretWrite(secret); err != nil {
		return err
	}
	if err := c.Client.Update(ctx, object, options...); err != nil {
		return err
	}
	if serviceTokenSecretCarriesCredential(secret) && c.commitCredentialAt > 0 && c.credentialWrites == c.commitCredentialAt {
		return fmt.Errorf("injected credential Secret write timeout after commit")
	}
	return nil
}

func (c *serviceTokenFaultClient) Patch(ctx context.Context, object client.Object, patch client.Patch, options ...client.PatchOption) error {
	secret, ok := object.(*corev1.Secret)
	if !ok {
		return c.Client.Patch(ctx, object, patch, options...)
	}
	if err := c.failSecretWrite(secret); err != nil {
		return err
	}
	return c.Client.Patch(ctx, object, patch, options...)
}

func (c *serviceTokenFaultClient) Status() client.SubResourceWriter {
	return &serviceTokenFaultStatusWriter{SubResourceWriter: c.Client.Status(), client: c}
}

type serviceTokenFaultStatusWriter struct {
	client.SubResourceWriter
	client *serviceTokenFaultClient
}

func (w *serviceTokenFaultStatusWriter) Patch(ctx context.Context, object client.Object, patch client.Patch, options ...client.SubResourcePatchOption) error {
	if _, ok := object.(*v1alpha1.ServiceToken); ok {
		w.client.statusPatches++
		if w.client.failStatusPatchAt > 0 && w.client.statusPatches == w.client.failStatusPatchAt {
			return fmt.Errorf("injected ServiceToken status patch failure")
		}
	}
	return w.SubResourceWriter.Patch(ctx, object, patch, options...)
}

// serviceTokenStaleSecretClient simulates an informer cache that has not yet
// observed the credential Secret: reads for it report NotFound while every
// other operation — including writes — reaches the real store. APIReader
// stays authoritative.
type serviceTokenStaleSecretClient struct {
	client.Client
	credentialKey types.NamespacedName
}

func (c *serviceTokenStaleSecretClient) Get(ctx context.Context, key types.NamespacedName, object client.Object, options ...client.GetOption) error {
	if _, ok := object.(*corev1.Secret); ok && key == c.credentialKey {
		return apierrors.NewNotFound(corev1.Resource("secrets"), key.Name)
	}
	return c.Client.Get(ctx, key, object, options...)
}

// serviceTokenJournalSecrets returns the Secrets in the object's namespace
// that are neither the API-token Secret nor the credential destination — the
// controller-owned recovery journal, without pinning its private name.
func serviceTokenJournalSecrets(ctx context.Context, kube client.Client, object *v1alpha1.ServiceToken) ([]corev1.Secret, error) {
	var secrets corev1.SecretList
	if err := kube.List(ctx, &secrets, client.InNamespace(object.Namespace)); err != nil {
		return nil, err
	}
	var journals []corev1.Secret
	for i := range secrets.Items {
		secret := &secrets.Items[i]
		if secret.Name == object.Spec.SecretRef.Name || secret.Name == "api-token" {
			continue
		}
		journals = append(journals, *secret)
	}
	return journals, nil
}

// newZoneServiceTokenWorld rebuilds the world with the ServiceToken scoped to
// a zone the account has verified.
func newZoneServiceTokenWorld(t *testing.T, api *serviceTokenFakeAPI, clock time.Time) *serviceTokenWorld {
	t.Helper()
	world := newServiceTokenWorld(t, api, clock)
	ctx := context.Background()

	var account v1alpha1.CloudflareAccount
	if err := world.kube.Get(ctx, types.NamespacedName{Name: world.account.Name}, &account); err != nil {
		t.Fatal(err)
	}
	account.Spec.Grants[0].Zones = []string{"*"}
	account.Status.Verified.Zones = []v1alpha1.CloudflareVerifiedZone{{ID: "zone-1", Name: "example.test"}}
	if err := world.kube.Update(ctx, &account); err != nil {
		t.Fatal(err)
	}
	world.account = &account

	var token v1alpha1.ServiceToken
	if err := world.kube.Get(ctx, world.request.NamespacedName, &token); err != nil {
		t.Fatal(err)
	}
	token.Spec.Zone = "example.test"
	if err := world.kube.Update(ctx, &token); err != nil {
		t.Fatal(err)
	}
	return world
}

func serviceTokenReady(ctx context.Context, t *testing.T, world *serviceTokenWorld) v1alpha1.ServiceToken {
	t.Helper()
	var current v1alpha1.ServiceToken
	if err := world.kube.Get(ctx, world.request.NamespacedName, &current); err != nil {
		t.Fatal(err)
	}
	if ready := serviceTokenCondition(current.Status.Conditions, "Ready"); ready == nil || ready.Status != metav1.ConditionTrue {
		t.Fatalf("ServiceToken is not Ready: %#v", current.Status.Conditions)
	}
	return current
}

func serviceTokenCredentialSecret(ctx context.Context, t *testing.T, world *serviceTokenWorld) corev1.Secret {
	t.Helper()
	var secret corev1.Secret
	key := types.NamespacedName{Namespace: "tenant", Name: "token-credentials"}
	if err := world.kube.Get(ctx, key, &secret); err != nil {
		t.Fatalf("credential Secret missing: %v", err)
	}
	return secret
}

// serviceTokenConverge reconciles until the ServiceToken reports Ready or the
// pass bound is exhausted. Recovery spans multiple reconcile passes — a zone
// retirement deletes, requeues, and only then re-creates — so tests assert the
// converged outcome, not a pass count. Every pass must return a nil error.
func serviceTokenConverge(ctx context.Context, t *testing.T, world *serviceTokenWorld, passes int) v1alpha1.ServiceToken {
	t.Helper()
	var current v1alpha1.ServiceToken
	for i := range passes {
		if _, err := world.reconciler.Reconcile(ctx, world.request); err != nil {
			t.Fatalf("recovery reconcile %d: %v", i+1, err)
		}
		if err := world.kube.Get(ctx, world.request.NamespacedName, &current); err != nil {
			t.Fatal(err)
		}
		if ready := serviceTokenCondition(current.Status.Conditions, "Ready"); ready != nil && ready.Status == metav1.ConditionTrue {
			return current
		}
	}
	t.Fatalf("ServiceToken did not converge to Ready within %d reconciles: %#v", passes, current.Status.Conditions)
	return current
}

// ST-QA-01: the earliest durable Secret write fails before any remote call —
// no remote mutation may have happened, and nothing may be stranded.
func TestServiceTokenEarlySecretWriteFailureLeavesNoRemoteMutation(t *testing.T) {
	ctx := context.Background()
	clock := time.Date(2026, time.January, 2, 3, 4, 5, 0, time.UTC)
	api := &serviceTokenFakeAPI{now: func() time.Time { return clock }, tokens: make(map[string]flarecloudflare.ServiceToken), secrets: make(map[string]string)}
	world := newServiceTokenWorld(t, api, clock)
	world.restart(&serviceTokenFaultClient{Client: world.kube, credentialName: "token-credentials", failSecretWriteAt: 1})

	if _, err := world.reconciler.Reconcile(ctx, world.request); err == nil {
		t.Fatal("reconcile unexpectedly succeeded while the first Secret write fails")
	}
	if api.mutations() != 0 || len(api.tokens) != 0 {
		t.Fatalf("remote mutation happened before the first durable Secret write: calls=%v tokens=%v", api.calls, api.tokens)
	}
}

// ST-QA-02 + ST-QA-07: the credential-bearing Secret write fails after the
// remote create committed. The next reconcile must recover the same remote
// token — account scope rotates fresh credentials onto it — instead of
// blindly creating a second token. This is the issue-94 invariant restated
// as "no stranded tokens": exactly one remote token ever exists.
func TestServiceTokenCredentialWriteFailureRecoversSameToken(t *testing.T) {
	ctx := context.Background()
	clock := time.Date(2026, time.January, 2, 3, 4, 5, 0, time.UTC)
	api := &serviceTokenFakeAPI{now: func() time.Time { return clock }, tokens: make(map[string]flarecloudflare.ServiceToken), secrets: make(map[string]string)}
	world := newServiceTokenWorld(t, api, clock)
	faults := &serviceTokenFaultClient{Client: world.kube, credentialName: "token-credentials", failCredentialWriteAt: 1}
	world.restart(faults)

	if _, err := world.reconciler.Reconcile(ctx, world.request); err == nil {
		t.Fatal("reconcile unexpectedly succeeded while the credential Secret write fails")
	}
	if api.creates != 1 || len(api.tokens) != 1 {
		t.Fatalf("expected exactly one committed remote token after the failed credential write: creates=%d tokens=%v", api.creates, api.tokens)
	}
	tokenID := api.tokens["token-1"].ID

	// A fresh reconciler — the process restarted — resumes the recorded
	// attempt instead of issuing a blind create.
	world.restart(nil)
	if _, err := world.reconciler.Reconcile(ctx, world.request); err != nil {
		t.Fatalf("recovery reconcile: %v", err)
	}
	current := serviceTokenReady(ctx, t, world)
	if api.creates != 1 {
		t.Fatalf("recovery created a duplicate remote token: creates=%d calls=%v", api.creates, api.calls)
	}
	if api.rotates != 1 {
		t.Fatalf("account-scope recovery did not rotate fresh credentials onto the recovered token: rotates=%d calls=%v", api.rotates, api.calls)
	}
	if api.deletes != 0 {
		t.Fatalf("account-scope recovery deleted a token: deletes=%d calls=%v", api.deletes, api.calls)
	}
	if current.Status.TokenID != tokenID {
		t.Fatalf("recovery rebound to a different token: before=%q after=%q", tokenID, current.Status.TokenID)
	}
	secret := serviceTokenCredentialSecret(ctx, t, world)
	if string(secret.Data[v1alpha1.ServiceTokenClientSecretKey]) != api.secrets[tokenID] {
		t.Fatalf("published credential does not match the recovered token's committed secret")
	}
	if secret.Annotations[v1alpha1.ServiceTokenIDAnnotation] != tokenID {
		t.Fatalf("credential Secret does not record the recovered token ID: %#v", secret.Annotations)
	}
}

// ST-QA-03: the same credential-write failure on a zone-scoped token recovers
// through verified delete + create — zone scope never rotates.
func TestServiceTokenZoneCredentialWriteFailureDeletesAndRecreates(t *testing.T) {
	ctx := context.Background()
	clock := time.Date(2026, time.January, 2, 3, 4, 5, 0, time.UTC)
	api := &serviceTokenFakeAPI{now: func() time.Time { return clock }, tokens: make(map[string]flarecloudflare.ServiceToken), secrets: make(map[string]string)}
	world := newZoneServiceTokenWorld(t, api, clock)
	faults := &serviceTokenFaultClient{Client: world.kube, credentialName: "token-credentials", failCredentialWriteAt: 1}
	world.restart(faults)

	if _, err := world.reconciler.Reconcile(ctx, world.request); err == nil {
		t.Fatal("reconcile unexpectedly succeeded while the credential Secret write fails")
	}
	if api.creates != 1 || len(api.tokens) != 1 {
		t.Fatalf("expected exactly one committed zone token after the failed credential write: creates=%d tokens=%v", api.creates, api.tokens)
	}
	var strandedKey, strandedID string
	for key, remote := range api.tokens {
		strandedKey, strandedID = key, remote.ID
	}

	world.restart(nil)
	// Zone recovery spans passes: the retiring token is deleted and requeued,
	// then the next pass confirms the deletion and re-creates.
	current := serviceTokenConverge(ctx, t, world, 3)
	if api.rotates != 0 {
		t.Fatalf("zone-scope recovery attempted a rotate, which zone scope does not support: calls=%v", api.calls)
	}
	if api.deletes == 0 {
		t.Fatalf("zone-scope recovery never deleted the stranded token: calls=%v", api.calls)
	}
	if api.creates != 2 || len(api.tokens) != 1 {
		t.Fatalf("zone-scope recovery did not converge to exactly one recreated token: creates=%d tokens=%v calls=%v", api.creates, api.tokens, api.calls)
	}
	if _, stranded := api.tokens[strandedKey]; stranded {
		t.Fatalf("stranded zone token %q survived recovery", strandedKey)
	}
	if current.Status.TokenID == "" || current.Status.TokenID == strandedID {
		t.Fatalf("status still records the stranded zone token: %#v", current.Status)
	}
	secret := serviceTokenCredentialSecret(ctx, t, world)
	if string(secret.Data[v1alpha1.ServiceTokenClientSecretKey]) != api.secrets[parityServiceTokenKey(flarecloudflare.AccessScope{ZoneID: "zone-1"}, current.Status.TokenID)] {
		t.Fatal("published credential does not match the recreated zone token's committed secret")
	}
}

// ST-QA-04 + ST-QA-25: the remote create committed but its response — and the
// returned token ID — was lost. Resume must find the recorded attempt through
// the scoped list and rotate fresh credentials onto it, not create again.
func TestServiceTokenCreateResponseLossResumesAttempt(t *testing.T) {
	ctx := context.Background()
	clock := time.Date(2026, time.January, 2, 3, 4, 5, 0, time.UTC)
	api := &serviceTokenFakeAPI{now: func() time.Time { return clock }, tokens: make(map[string]flarecloudflare.ServiceToken), secrets: make(map[string]string), commitThenFailCreateAt: 1}
	world := newServiceTokenWorld(t, api, clock)

	if _, err := world.reconciler.Reconcile(ctx, world.request); err == nil {
		t.Fatal("reconcile unexpectedly succeeded after the create response was lost")
	}
	if api.creates != 1 || len(api.tokens) != 1 {
		t.Fatalf("expected exactly one committed remote token after the lost create response: creates=%d tokens=%v", api.creates, api.tokens)
	}
	tokenID := api.tokens["token-1"].ID

	world.restart(nil)
	if _, err := world.reconciler.Reconcile(ctx, world.request); err != nil {
		t.Fatalf("recovery reconcile: %v", err)
	}
	current := serviceTokenReady(ctx, t, world)
	if api.creates != 1 {
		t.Fatalf("recovery created a duplicate remote token: creates=%d calls=%v", api.creates, api.calls)
	}
	if api.rotates != 1 {
		t.Fatalf("recovery did not rotate fresh credentials onto the resumed token: rotates=%d calls=%v", api.rotates, api.calls)
	}
	if current.Status.TokenID != tokenID {
		t.Fatalf("recovery rebound to a different token: before=%q after=%q", tokenID, current.Status.TokenID)
	}
	secret := serviceTokenCredentialSecret(ctx, t, world)
	if string(secret.Data[v1alpha1.ServiceTokenClientSecretKey]) != api.secrets[tokenID] {
		t.Fatal("published credential does not match the resumed token's committed secret")
	}
}

// ST-QA-05: the credential Secret write committed but the client observed a
// timeout. The authoritative readback must find the committed credential and
// finish without rotating or recreating.
func TestServiceTokenCommittedCredentialWriteTimeoutKeepsCredential(t *testing.T) {
	ctx := context.Background()
	clock := time.Date(2026, time.January, 2, 3, 4, 5, 0, time.UTC)
	api := &serviceTokenFakeAPI{now: func() time.Time { return clock }, tokens: make(map[string]flarecloudflare.ServiceToken), secrets: make(map[string]string)}
	world := newServiceTokenWorld(t, api, clock)
	faults := &serviceTokenFaultClient{Client: world.kube, credentialName: "token-credentials", commitCredentialAt: 1}
	world.restart(faults)

	if _, err := world.reconciler.Reconcile(ctx, world.request); err == nil {
		t.Fatal("reconcile unexpectedly succeeded while the credential write reported a timeout")
	}
	committed := serviceTokenCredentialSecret(ctx, t, world)
	if len(committed.Data[v1alpha1.ServiceTokenClientSecretKey]) == 0 {
		t.Fatal("credential Secret write did not actually commit")
	}
	tokenID := api.tokens["token-1"].ID

	world.restart(nil)
	if _, err := world.reconciler.Reconcile(ctx, world.request); err != nil {
		t.Fatalf("recovery reconcile: %v", err)
	}
	current := serviceTokenReady(ctx, t, world)
	if api.creates != 1 || api.rotates != 0 || api.deletes != 0 {
		t.Fatalf("committed credential was not honored — recovery mutated remote state: creates=%d rotates=%d deletes=%d calls=%v", api.creates, api.rotates, api.deletes, api.calls)
	}
	if current.Status.TokenID != tokenID {
		t.Fatalf("recovery rebound to a different token: before=%q after=%q", tokenID, current.Status.TokenID)
	}
	secret := serviceTokenCredentialSecret(ctx, t, world)
	if string(secret.Data[v1alpha1.ServiceTokenClientSecretKey]) != string(committed.Data[v1alpha1.ServiceTokenClientSecretKey]) {
		t.Fatal("recovery rewrote the committed credential")
	}
}

// ST-QA-06: the provider rejects duplicate names with a committed 409. A
// blind re-create can never succeed, so recovery must resume the recorded
// attempt instead.
func TestServiceTokenDuplicateNameConflictForcesJournalRecovery(t *testing.T) {
	ctx := context.Background()
	clock := time.Date(2026, time.January, 2, 3, 4, 5, 0, time.UTC)
	api := &serviceTokenFakeAPI{now: func() time.Time { return clock }, tokens: make(map[string]flarecloudflare.ServiceToken), secrets: make(map[string]string), rejectDuplicateName: true}
	world := newServiceTokenWorld(t, api, clock)
	faults := &serviceTokenFaultClient{Client: world.kube, credentialName: "token-credentials", failCredentialWriteAt: 1}
	world.restart(faults)

	if _, err := world.reconciler.Reconcile(ctx, world.request); err == nil {
		t.Fatal("reconcile unexpectedly succeeded while the credential Secret write fails")
	}
	tokenID := api.tokens["token-1"].ID

	world.restart(nil)
	if _, err := world.reconciler.Reconcile(ctx, world.request); err != nil {
		t.Fatalf("recovery reconcile under duplicate-name rejection: %v", err)
	}
	current := serviceTokenReady(ctx, t, world)
	if api.creates != 1 || len(api.tokens) != 1 {
		t.Fatalf("recovery under duplicate-name rejection did not converge to the single recorded token: creates=%d tokens=%v calls=%v", api.creates, api.tokens, api.calls)
	}
	if current.Status.TokenID != tokenID {
		t.Fatalf("recovery rebound to a different token: before=%q after=%q", tokenID, current.Status.TokenID)
	}
}

// ST-QA-21 + ST-QA-22: a healthy issue leaves no journal behind — only the
// credential destination Secret remains — and a steady-state reconcile
// performs no remote mutation.
func TestServiceTokenHealthyIssueReapsJournalAndStaysIdle(t *testing.T) {
	ctx := context.Background()
	clock := time.Date(2026, time.January, 2, 3, 4, 5, 0, time.UTC)
	api := &serviceTokenFakeAPI{now: func() time.Time { return clock }, tokens: make(map[string]flarecloudflare.ServiceToken), secrets: make(map[string]string)}
	world := newServiceTokenWorld(t, api, clock)
	issued := world.issueToken(ctx, t)

	journals, err := serviceTokenJournalSecrets(ctx, world.kube, &issued)
	if err != nil {
		t.Fatal(err)
	}
	if len(journals) != 0 {
		names := make([]string, 0, len(journals))
		for i := range journals {
			names = append(names, journals[i].Name)
		}
		t.Fatalf("recovery journal was not reaped after the status checkpoint: %v", names)
	}

	mutations := api.mutations()
	if _, err := world.reconciler.Reconcile(ctx, world.request); err != nil {
		t.Fatalf("steady-state reconcile: %v", err)
	}
	if api.mutations() != mutations {
		t.Fatalf("steady-state reconcile mutated remote state: calls=%v", api.calls)
	}
	serviceTokenReady(ctx, t, world)
}

// ST-QA-23: a rotate failure during account-scope recovery is retried on the
// next reconcile — there is no delete fallback and no blind create.
func TestServiceTokenRecoveryRotateFailureRetriesWithoutDelete(t *testing.T) {
	ctx := context.Background()
	clock := time.Date(2026, time.January, 2, 3, 4, 5, 0, time.UTC)
	api := &serviceTokenFakeAPI{now: func() time.Time { return clock }, tokens: make(map[string]flarecloudflare.ServiceToken), secrets: make(map[string]string)}
	world := newServiceTokenWorld(t, api, clock)
	faults := &serviceTokenFaultClient{Client: world.kube, credentialName: "token-credentials", failCredentialWriteAt: 1}
	world.restart(faults)

	if _, err := world.reconciler.Reconcile(ctx, world.request); err == nil {
		t.Fatal("reconcile unexpectedly succeeded while the credential Secret write fails")
	}
	tokenID := api.tokens["token-1"].ID

	world.restart(nil)
	api.rotateErr = fmt.Errorf("cloudflare returned 500 for service token rotation")
	if _, err := world.reconciler.Reconcile(ctx, world.request); err == nil {
		t.Fatal("recovery reconcile unexpectedly succeeded while rotation fails")
	}
	if api.deletes != 0 {
		t.Fatalf("rotate failure fell back to deleting the remote token: calls=%v", api.calls)
	}
	if _, found := api.tokens[tokenID]; !found {
		t.Fatalf("rotate failure lost the remote token %q", tokenID)
	}

	api.rotateErr = nil
	if _, err := world.reconciler.Reconcile(ctx, world.request); err != nil {
		t.Fatalf("recovery reconcile after rotation recovered: %v", err)
	}
	current := serviceTokenReady(ctx, t, world)
	if api.creates != 1 || api.rotates != 1 || api.deletes != 0 {
		t.Fatalf("recovery did not converge through exactly one create and one rotate: creates=%d rotates=%d deletes=%d calls=%v", api.creates, api.rotates, api.deletes, api.calls)
	}
	if current.Status.TokenID != tokenID {
		t.Fatalf("recovery rebound to a different token: before=%q after=%q", tokenID, current.Status.TokenID)
	}
}

// ST-QA-24a: a zone-scope recovery whose delete of the stranded token fails
// must not create a replacement until the delete is confirmed — even across a
// controller restart.
func TestServiceTokenZoneRecoveryDeleteFailureBlocksReplacement(t *testing.T) {
	ctx := context.Background()
	clock := time.Date(2026, time.January, 2, 3, 4, 5, 0, time.UTC)
	api := &serviceTokenFakeAPI{now: func() time.Time { return clock }, tokens: make(map[string]flarecloudflare.ServiceToken), secrets: make(map[string]string)}
	world := newZoneServiceTokenWorld(t, api, clock)
	faults := &serviceTokenFaultClient{Client: world.kube, credentialName: "token-credentials", failCredentialWriteAt: 1}
	world.restart(faults)

	if _, err := world.reconciler.Reconcile(ctx, world.request); err == nil {
		t.Fatal("reconcile unexpectedly succeeded while the credential Secret write fails")
	}
	if len(api.tokens) != 1 {
		t.Fatalf("expected exactly one committed zone token: %v", api.tokens)
	}

	world.restart(nil)
	api.deleteErr = fmt.Errorf("cloudflare returned 500 for service token deletion")
	if _, err := world.reconciler.Reconcile(ctx, world.request); err == nil {
		t.Fatal("zone recovery unexpectedly succeeded while the remote deletion fails")
	}
	if api.creates != 1 {
		t.Fatalf("zone recovery created a replacement before the old token deletion was confirmed: creates=%d calls=%v", api.creates, api.calls)
	}
	if len(api.tokens) != 1 {
		t.Fatalf("zone recovery lost the stranded token while deletion fails: %v", api.tokens)
	}

	// The controller restarts with the deletion still unconfirmed; the
	// durable checkpoint must keep blocking the replacement create.
	world.restart(nil)
	if _, err := world.reconciler.Reconcile(ctx, world.request); err == nil {
		t.Fatal("zone recovery after restart unexpectedly succeeded while the remote deletion fails")
	}
	if api.creates != 1 {
		t.Fatalf("zone recovery after restart created a replacement before the old token deletion was confirmed: creates=%d calls=%v", api.creates, api.calls)
	}

	api.deleteErr = nil
	serviceTokenConverge(ctx, t, world, 3)
	if api.creates != 2 || len(api.tokens) != 1 {
		t.Fatalf("zone recovery did not converge to exactly one recreated token: creates=%d tokens=%v calls=%v", api.creates, api.tokens, api.calls)
	}
}

// ST-QA-24b: a zone-scope recovery interrupted after the old token's deletion
// but before the replacement create resumes from the checkpoint and creates
// the replacement — it never re-creates blindly.
func TestServiceTokenZoneRecoveryResumesCreateAfterDelete(t *testing.T) {
	ctx := context.Background()
	clock := time.Date(2026, time.January, 2, 3, 4, 5, 0, time.UTC)
	api := &serviceTokenFakeAPI{now: func() time.Time { return clock }, tokens: make(map[string]flarecloudflare.ServiceToken), secrets: make(map[string]string)}
	world := newZoneServiceTokenWorld(t, api, clock)
	faults := &serviceTokenFaultClient{Client: world.kube, credentialName: "token-credentials", failCredentialWriteAt: 1}
	world.restart(faults)

	if _, err := world.reconciler.Reconcile(ctx, world.request); err == nil {
		t.Fatal("reconcile unexpectedly succeeded while the credential Secret write fails")
	}
	var strandedKey string
	for key := range api.tokens {
		strandedKey = key
	}

	// The recovery reconcile deletes the stranded token and records the
	// checkpoint before replacement creation resumes.
	world.restart(nil)
	if _, err := world.reconciler.Reconcile(ctx, world.request); err != nil {
		t.Fatalf("zone recovery unexpectedly failed while deleting the stranded token: %v", err)
	}
	if _, stranded := api.tokens[strandedKey]; stranded {
		t.Fatalf("stranded zone token %q was not deleted before replacement create", strandedKey)
	}
	if len(api.tokens) != 0 {
		t.Fatalf("unexpected remote tokens between delete and replacement create: %v", api.tokens)
	}

	world.restart(nil)
	current := serviceTokenConverge(ctx, t, world, 3)
	if api.creates != 2 || len(api.tokens) != 1 {
		t.Fatalf("zone recovery resume did not converge to exactly one recreated token: creates=%d tokens=%v calls=%v", api.creates, api.tokens, api.calls)
	}
	if current.Status.TokenID == "" {
		t.Fatal("status does not record the recreated zone token")
	}
	secret := serviceTokenCredentialSecret(ctx, t, world)
	if string(secret.Data[v1alpha1.ServiceTokenClientSecretKey]) != api.secrets[parityServiceTokenKey(flarecloudflare.AccessScope{ZoneID: "zone-1"}, current.Status.TokenID)] {
		t.Fatal("published credential does not match the recreated zone token's committed secret")
	}
}

// ST-QA-26: a remote update failure after the credential was captured retries
// the update on the next reconcile — the committed credential is read back
// durably, so no second rotation happens and no credential is exposed.
func TestServiceTokenRecoveryUpdateFailureRetriesWithoutRotation(t *testing.T) {
	ctx := context.Background()
	clock := time.Date(2026, time.January, 2, 3, 4, 5, 0, time.UTC)
	api := &serviceTokenFakeAPI{now: func() time.Time { return clock }, tokens: make(map[string]flarecloudflare.ServiceToken), secrets: make(map[string]string)}
	world := newServiceTokenWorld(t, api, clock)
	faults := &serviceTokenFaultClient{Client: world.kube, credentialName: "token-credentials", failCredentialWriteAt: 1}
	world.restart(faults)

	if _, err := world.reconciler.Reconcile(ctx, world.request); err == nil {
		t.Fatal("reconcile unexpectedly succeeded while the credential Secret write fails")
	}
	tokenID := api.tokens["token-1"].ID

	// The resumed token drifted out of band, so recovery must normalize it
	// with an update — which fails once.
	drifted := api.tokens[tokenID]
	drifted.Enabled = false
	api.tokens[tokenID] = drifted

	world.restart(nil)
	api.updateErr = fmt.Errorf("cloudflare returned 500 for service token update")
	if _, err := world.reconciler.Reconcile(ctx, world.request); err == nil {
		t.Fatal("recovery reconcile unexpectedly succeeded while the remote update fails")
	}
	api.updateErr = nil
	if _, err := world.reconciler.Reconcile(ctx, world.request); err != nil {
		t.Fatalf("recovery reconcile after the remote update recovered: %v", err)
	}
	current := serviceTokenReady(ctx, t, world)
	if api.creates != 1 || api.rotates != 1 || api.deletes != 0 {
		t.Fatalf("recovery mutated remote state beyond the single create and rotate: creates=%d rotates=%d deletes=%d calls=%v", api.creates, api.rotates, api.deletes, api.calls)
	}
	if !api.tokens[tokenID].Enabled {
		t.Fatalf("recovery never normalized the drifted remote token: %#v", api.tokens[tokenID])
	}
	if current.Status.TokenID != tokenID {
		t.Fatalf("recovery rebound to a different token: before=%q after=%q", tokenID, current.Status.TokenID)
	}
	secret := serviceTokenCredentialSecret(ctx, t, world)
	if string(secret.Data[v1alpha1.ServiceTokenClientSecretKey]) != api.secrets[tokenID] {
		t.Fatal("published credential does not match the recovered token's committed secret")
	}
}

// ST-QA-27: a status-patch failure after credential capture leaves the
// journal behind; the next reconcile reaps it through the delayed checkpoint
// instead of rotating again.
func TestServiceTokenStatusPatchFailureReapsJournalOnRetry(t *testing.T) {
	ctx := context.Background()
	clock := time.Date(2026, time.January, 2, 3, 4, 5, 0, time.UTC)
	api := &serviceTokenFakeAPI{now: func() time.Time { return clock }, tokens: make(map[string]flarecloudflare.ServiceToken), secrets: make(map[string]string)}
	world := newServiceTokenWorld(t, api, clock)
	faults := &serviceTokenFaultClient{Client: world.kube, credentialName: "token-credentials", failCredentialWriteAt: 1}
	world.restart(faults)

	if _, err := world.reconciler.Reconcile(ctx, world.request); err == nil {
		t.Fatal("reconcile unexpectedly succeeded while the credential Secret write fails")
	}
	tokenID := api.tokens["token-1"].ID

	faults.failCredentialWriteAt = 0
	faults.failStatusPatchAt = 1
	if _, err := world.reconciler.Reconcile(ctx, world.request); err == nil {
		t.Fatal("recovery reconcile unexpectedly succeeded while the status patch fails")
	}
	var object v1alpha1.ServiceToken
	if err := world.kube.Get(ctx, world.request.NamespacedName, &object); err != nil {
		t.Fatal(err)
	}
	journals, err := serviceTokenJournalSecrets(ctx, world.kube, &object)
	if err != nil {
		t.Fatal(err)
	}
	if len(journals) == 0 {
		t.Fatal("recovery journal disappeared before the status checkpoint committed")
	}

	faults.failStatusPatchAt = 0
	if _, err := world.reconciler.Reconcile(ctx, world.request); err != nil {
		t.Fatalf("recovery reconcile after the status patch recovered: %v", err)
	}
	current := serviceTokenReady(ctx, t, world)
	if api.rotates != 1 {
		t.Fatalf("delayed checkpoint rotated the recovered token again: rotates=%d calls=%v", api.rotates, api.calls)
	}
	if current.Status.TokenID != tokenID {
		t.Fatalf("recovery rebound to a different token: before=%q after=%q", tokenID, current.Status.TokenID)
	}
	journals, err = serviceTokenJournalSecrets(ctx, world.kube, &object)
	if err != nil {
		t.Fatal(err)
	}
	if len(journals) != 0 {
		t.Fatalf("recovery journal was not reaped after the delayed status checkpoint: %v", journals)
	}
}

// ST-QA-35: a crash between the journal's prepared write and its dispatched
// write leaves a prepared journal; the next reconcile proceeds with the
// create because nothing was ever dispatched.
func TestServiceTokenPreparedJournalRetriesCreate(t *testing.T) {
	ctx := context.Background()
	clock := time.Date(2026, time.January, 2, 3, 4, 5, 0, time.UTC)
	api := &serviceTokenFakeAPI{now: func() time.Time { return clock }, tokens: make(map[string]flarecloudflare.ServiceToken), secrets: make(map[string]string)}
	world := newServiceTokenWorld(t, api, clock)
	faults := &serviceTokenFaultClient{Client: world.kube, credentialName: "token-credentials", failJournalWriteAt: 2}
	world.restart(faults)

	if _, err := world.reconciler.Reconcile(ctx, world.request); err == nil {
		t.Fatal("reconcile unexpectedly succeeded while the journal dispatch write fails")
	}
	if api.mutations() != 0 || len(api.tokens) != 0 {
		t.Fatalf("a remote mutation happened before the journal recorded the dispatch: calls=%v tokens=%v", api.calls, api.tokens)
	}

	world.restart(nil)
	if _, err := world.reconciler.Reconcile(ctx, world.request); err != nil {
		t.Fatalf("reconcile after the prepared journal survived: %v", err)
	}
	current := serviceTokenReady(ctx, t, world)
	if api.creates != 1 || len(api.tokens) != 1 {
		t.Fatalf("prepared journal did not converge to exactly one created token: creates=%d tokens=%v calls=%v", api.creates, api.tokens, api.calls)
	}
	if current.Status.TokenID == "" {
		t.Fatal("status does not record the created token")
	}
}

// ST-QA-36: a dispatched journal whose scoped list finds zero remote matches
// is "unknown", not "absent" — the reconciler fails closed and never issues a
// blind create.
func TestServiceTokenDispatchedJournalWithZeroRemoteBlocks(t *testing.T) {
	ctx := context.Background()
	clock := time.Date(2026, time.January, 2, 3, 4, 5, 0, time.UTC)
	api := &serviceTokenFakeAPI{now: func() time.Time { return clock }, tokens: make(map[string]flarecloudflare.ServiceToken), secrets: make(map[string]string), createErr: fmt.Errorf("cloudflare returned 500 for service token create")}
	world := newServiceTokenWorld(t, api, clock)

	// The journal records the dispatch, then the remote create fails before
	// commit — the remote may or may not have the token.
	if _, err := world.reconciler.Reconcile(ctx, world.request); err == nil {
		t.Fatal("reconcile unexpectedly succeeded while the remote create fails")
	}
	if len(api.tokens) != 0 {
		t.Fatalf("remote create unexpectedly committed: %v", api.tokens)
	}

	api.createErr = nil
	world.restart(nil)
	for i := 0; i < 2; i++ {
		_, _ = world.reconciler.Reconcile(ctx, world.request)
	}
	if api.creates != 0 {
		t.Fatalf("dispatched journal with zero remote matches issued a blind create: creates=%d calls=%v", api.creates, api.calls)
	}
	var current v1alpha1.ServiceToken
	if err := world.kube.Get(ctx, world.request.NamespacedName, &current); err != nil {
		t.Fatal(err)
	}
	if ready := serviceTokenCondition(current.Status.Conditions, "Ready"); ready != nil && ready.Status == metav1.ConditionTrue {
		t.Fatalf("dispatched journal with zero remote matches reported Ready: %#v", current.Status.Conditions)
	}
}

// ST-QA-37: an informer cache that has not yet observed the committed
// credential Secret must not trigger a rotation or recreate — the
// authoritative APIReader read finds the committed credential.
func TestServiceTokenStaleCacheMissKeepsCommittedCredential(t *testing.T) {
	ctx := context.Background()
	clock := time.Date(2026, time.January, 2, 3, 4, 5, 0, time.UTC)
	api := &serviceTokenFakeAPI{now: func() time.Time { return clock }, tokens: make(map[string]flarecloudflare.ServiceToken), secrets: make(map[string]string)}
	world := newServiceTokenWorld(t, api, clock)
	issued := world.issueToken(ctx, t)

	stale := &serviceTokenStaleSecretClient{
		Client:        world.kube,
		credentialKey: types.NamespacedName{Namespace: "tenant", Name: "token-credentials"},
	}
	world.restart(stale)

	mutations := api.mutations()
	if _, err := world.reconciler.Reconcile(ctx, world.request); err != nil {
		t.Fatalf("reconcile with a stale credential cache: %v", err)
	}
	current := serviceTokenReady(ctx, t, world)
	if api.mutations() != mutations {
		t.Fatalf("stale credential cache triggered a remote mutation: calls=%v", api.calls)
	}
	if current.Status.TokenID != issued.Status.TokenID {
		t.Fatalf("stale credential cache rebound the token: before=%q after=%q", issued.Status.TokenID, current.Status.TokenID)
	}
	secret := serviceTokenCredentialSecret(ctx, t, world)
	if string(secret.Data[v1alpha1.ServiceTokenClientSecretKey]) != api.secrets[issued.Status.TokenID] {
		t.Fatal("stale credential cache rewrote the committed credential")
	}
}

// ST-QA-40: a provider that commits the create under a different name than
// the recorded attempt is divergence — the reconciler blocks instead of
// silently adopting the diverged token or looping creates.
func TestServiceTokenCreateNameDivergenceBlocks(t *testing.T) {
	ctx := context.Background()
	clock := time.Date(2026, time.January, 2, 3, 4, 5, 0, time.UTC)
	api := &serviceTokenFakeAPI{now: func() time.Time { return clock }, tokens: make(map[string]flarecloudflare.ServiceToken), secrets: make(map[string]string), createNameOverride: "diverged-remote-name"}
	world := newServiceTokenWorld(t, api, clock)

	if _, err := world.reconciler.Reconcile(ctx, world.request); err != nil {
		t.Fatalf("reconcile returned an unexpected error for create-name divergence: %v", err)
	}
	var firstPass v1alpha1.ServiceToken
	if err := world.kube.Get(ctx, world.request.NamespacedName, &firstPass); err != nil {
		t.Fatal(err)
	}
	if ready := serviceTokenCondition(firstPass.Status.Conditions, "Ready"); ready != nil && ready.Status == metav1.ConditionTrue {
		t.Fatalf("create-name divergence reported Ready on first pass: %#v", firstPass.Status.Conditions)
	}
	initialSecret := serviceTokenCredentialSecret(ctx, t, world)
	initialClientSecret := string(initialSecret.Data[v1alpha1.ServiceTokenClientSecretKey])
	for range 2 {
		_, _ = world.reconciler.Reconcile(ctx, world.request)
	}
	if api.creates != 1 {
		t.Fatalf("create-name divergence triggered a create loop: creates=%d calls=%v", api.creates, api.calls)
	}
	if api.rotates != 0 {
		t.Fatalf("create-name divergence triggered credential rotation: rotates=%d calls=%v", api.rotates, api.calls)
	}
	var current v1alpha1.ServiceToken
	if err := world.kube.Get(ctx, world.request.NamespacedName, &current); err != nil {
		t.Fatal(err)
	}
	if ready := serviceTokenCondition(current.Status.Conditions, "Ready"); ready != nil && ready.Status == metav1.ConditionTrue {
		t.Fatalf("create-name divergence reported Ready: %#v", current.Status.Conditions)
	}
	secret := serviceTokenCredentialSecret(ctx, t, world)
	if string(secret.Data[v1alpha1.ServiceTokenClientSecretKey]) != initialClientSecret {
		t.Fatal("create-name divergence changed the captured credential")
	}
}

func cloudflareStatusError(status int) error {
	return &cloudflaresdk.Error{
		StatusCode: status,
		Request:    httptest.NewRequest(http.MethodPost, "https://api.cloudflare.com/client/v4/accounts/acct-1/access/service_tokens", nil),
		Response:   &http.Response{StatusCode: status},
	}
}

func TestServiceTokenDefinite4xxCreateRollsBackJournalAndAllowsDelete(t *testing.T) {
	for _, status := range []int{http.StatusForbidden, http.StatusBadRequest, http.StatusUnprocessableEntity} {
		t.Run(fmt.Sprintf("http_%d", status), func(t *testing.T) {
			ctx := context.Background()
			clock := time.Date(2026, time.January, 2, 3, 4, 5, 0, time.UTC)
			api := &serviceTokenFakeAPI{
				now:       func() time.Time { return clock },
				tokens:    make(map[string]flarecloudflare.ServiceToken),
				secrets:   make(map[string]string),
				createErr: cloudflareStatusError(status),
			}
			world := newServiceTokenWorld(t, api, clock)

			res, err := world.reconciler.Reconcile(ctx, world.request)
			if err != nil {
				t.Fatalf("reconcile returned unexpected error on backed-off HTTP %d: %v", status, err)
			}
			if res.RequeueAfter != serviceTokenCreateBackoffBase {
				t.Fatalf("RequeueAfter = %v, want %v on HTTP %d", res.RequeueAfter, serviceTokenCreateBackoffBase, status)
			}

			var current v1alpha1.ServiceToken
			if err := world.kube.Get(ctx, world.request.NamespacedName, &current); err != nil {
				t.Fatal(err)
			}
			if controllerutil.ContainsFinalizer(&current, serviceTokenAttemptFinalizer) {
				t.Fatalf("attempt finalizer still present after definite HTTP %d rollback", status)
			}
			ready := serviceTokenCondition(current.Status.Conditions, "Ready")
			if ready == nil || ready.Status != metav1.ConditionFalse || ready.Reason != "RemoteError" {
				t.Fatalf("Ready condition = %#v, want False (RemoteError)", ready)
			}
			journals, err := serviceTokenJournalSecrets(ctx, world.kube, &current)
			if err != nil {
				t.Fatal(err)
			}
			if len(journals) != 0 {
				t.Fatalf("expected journal Secrets deleted on HTTP %d rollback, found %d", status, len(journals))
			}
			var dest corev1.Secret
			if err := world.kube.Get(ctx, types.NamespacedName{Namespace: "tenant", Name: "token-credentials"}, &dest); !apierrors.IsNotFound(err) {
				t.Fatalf("expected empty reserved destination Secret deleted, got err=%v", err)
			}

			// Reconciling again immediately must stay backed off (no remote calls, not RecoveryPending).
			callsBefore := len(api.calls)
			res2, err := world.reconciler.Reconcile(ctx, world.request)
			if err != nil {
				t.Fatalf("second reconcile returned unexpected error on HTTP %d: %v", status, err)
			}
			if res2.RequeueAfter != serviceTokenCreateBackoffBase {
				t.Fatalf("second reconcile RequeueAfter = %v, want %v", res2.RequeueAfter, serviceTokenCreateBackoffBase)
			}
			if len(api.calls) != callsBefore {
				t.Fatalf("second reconcile during backoff made remote calls: before=%v after=%v", api.calls[:callsBefore], api.calls)
			}
			if err := world.kube.Get(ctx, world.request.NamespacedName, &current); err != nil {
				t.Fatal(err)
			}
			if ready := serviceTokenCondition(current.Status.Conditions, "Ready"); ready == nil || ready.Reason != "RemoteError" {
				t.Fatalf("second reconcile Ready condition = %#v, want RemoteError (not RecoveryPending)", ready)
			}

			// Deleting the ServiceToken must remove finalizers cleanly without CleanupBlocked.
			if err := world.kube.Delete(ctx, &current); err != nil {
				t.Fatal(err)
			}
			if _, err := world.reconciler.Reconcile(ctx, world.request); err != nil {
				t.Fatalf("delete reconcile blocked after HTTP %d rollback: %v", status, err)
			}
			err = world.kube.Get(ctx, world.request.NamespacedName, &current)
			if !apierrors.IsNotFound(err) {
				t.Fatalf("ServiceToken still present after delete reconcile: err=%v conditions=%#v", err, current.Status.Conditions)
			}
		})
	}
}

func TestServiceTokenDefinite4xxRollbackPreservesPopulatedOrForeignDestinationSecret(t *testing.T) {
	ctx := context.Background()
	clock := time.Date(2026, time.January, 2, 3, 4, 5, 0, time.UTC)
	api := &serviceTokenFakeAPI{
		now:       func() time.Time { return clock },
		tokens:    make(map[string]flarecloudflare.ServiceToken),
		secrets:   make(map[string]string),
		createErr: cloudflareStatusError(http.StatusForbidden),
	}
	world := newServiceTokenWorld(t, api, clock)

	var object v1alpha1.ServiceToken
	if err := world.kube.Get(ctx, world.request.NamespacedName, &object); err != nil {
		t.Fatal(err)
	}
	populated := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{
			Namespace:   "tenant",
			Name:        "token-credentials",
			Annotations: map[string]string{serviceTokenReservedForAnnotation: string(object.UID)},
		},
		Data: map[string][]byte{v1alpha1.ServiceTokenClientSecretKey: []byte("do-not-delete")},
	}
	if err := controllerutil.SetControllerReference(&object, populated, world.kube.Scheme()); err != nil {
		t.Fatal(err)
	}
	if err := world.kube.Create(ctx, populated); err != nil {
		t.Fatal(err)
	}

	res, err := world.reconciler.Reconcile(ctx, world.request)
	if err != nil {
		t.Fatalf("reconcile returned unexpected error on HTTP 403: %v", err)
	}
	if res.RequeueAfter != serviceTokenCreateBackoffBase {
		t.Fatalf("RequeueAfter = %v, want %v", res.RequeueAfter, serviceTokenCreateBackoffBase)
	}
	var current v1alpha1.ServiceToken
	if err := world.kube.Get(ctx, world.request.NamespacedName, &current); err != nil {
		t.Fatal(err)
	}
	if ready := serviceTokenCondition(current.Status.Conditions, "Ready"); ready == nil || ready.Status != metav1.ConditionFalse || ready.Reason != "RemoteError" {
		t.Fatalf("Ready condition = %#v, want False (RemoteError)", ready)
	}
	var kept corev1.Secret
	if err := world.kube.Get(ctx, types.NamespacedName{Namespace: "tenant", Name: "token-credentials"}, &kept); err != nil {
		t.Fatalf("rollback deleted destination Secret holding data: %v", err)
	}
	if string(kept.Data[v1alpha1.ServiceTokenClientSecretKey]) != "do-not-delete" {
		t.Fatalf("destination Secret data altered: %#v", kept.Data)
	}
}

type serviceTokenJournalDeleteProbeClient struct {
	client.Client
	journalName string
	sawPrecond  bool
	gotUID      types.UID
	gotRV       string
	injectErr   error
}

func (c *serviceTokenJournalDeleteProbeClient) Delete(ctx context.Context, obj client.Object, opts ...client.DeleteOption) error {
	if secret, ok := obj.(*corev1.Secret); ok && secret.Name == c.journalName {
		var delOpts client.DeleteOptions
		for _, opt := range opts {
			opt.ApplyToDelete(&delOpts)
		}
		if delOpts.Preconditions != nil {
			c.sawPrecond = true
			if delOpts.Preconditions.UID != nil {
				c.gotUID = *delOpts.Preconditions.UID
			}
			if delOpts.Preconditions.ResourceVersion != nil {
				c.gotRV = *delOpts.Preconditions.ResourceVersion
			}
		}
		if c.injectErr != nil {
			return c.injectErr
		}
	}
	return c.Client.Delete(ctx, obj, opts...)
}

func seedRejectedServiceTokenAttempt(ctx context.Context, t *testing.T, world *serviceTokenWorld, destName string) *corev1.Secret {
	t.Helper()
	var object v1alpha1.ServiceToken
	if err := world.kube.Get(ctx, world.request.NamespacedName, &object); err != nil {
		t.Fatal(err)
	}
	controllerutil.AddFinalizer(&object, v1alpha1.ServiceTokenFinalizer)
	controllerutil.AddFinalizer(&object, serviceTokenAttemptFinalizer)
	if err := world.kube.Update(ctx, &object); err != nil {
		t.Fatal(err)
	}

	dest := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{
			Namespace:   "tenant",
			Name:        destName,
			Annotations: map[string]string{serviceTokenReservedForAnnotation: string(object.UID)},
		},
	}
	if err := controllerutil.SetControllerReference(&object, dest, world.kube.Scheme()); err != nil {
		t.Fatal(err)
	}
	if err := world.kube.Create(ctx, dest); err != nil {
		t.Fatal(err)
	}

	journal := &serviceTokenJournal{
		phase:       serviceTokenJournalPhaseRejected,
		crUID:       string(object.UID),
		clusterUID:  "cluster-id",
		accountName: object.Spec.AccountRef.Name,
		accountUID:  string(world.account.UID),
		accountID:   world.account.Spec.AccountID,
		specZone:    object.Spec.Zone,
		specName:    object.Spec.Name,
		destination: destName,
		nonce:       "deadbeef",
		attemptName: serviceTokenAttemptName("cluster-id", &object, "deadbeef"),
	}
	journalSecret := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: "tenant",
			Name:      serviceTokenJournalName(&object),
		},
		Type: corev1.SecretTypeOpaque,
		Data: journal.data(),
	}
	if err := controllerutil.SetControllerReference(&object, journalSecret, world.kube.Scheme()); err != nil {
		t.Fatal(err)
	}
	if err := world.kube.Create(ctx, journalSecret); err != nil {
		t.Fatal(err)
	}
	return journalSecret
}

func TestServiceTokenRejectedPhaseResumesCleanupWithoutRemoteCalls(t *testing.T) {
	t.Run("resume_reconcile", func(t *testing.T) {
		ctx := context.Background()
		clock := time.Date(2026, time.January, 2, 3, 4, 5, 0, time.UTC)
		api := &serviceTokenFakeAPI{
			now:       func() time.Time { return clock },
			tokens:    make(map[string]flarecloudflare.ServiceToken),
			secrets:   make(map[string]string),
			listErr:   errors.New("should not call Cloudflare"),
			createErr: errors.New("should not call Cloudflare"),
		}
		world := newServiceTokenWorld(t, api, clock)
		journalSecret := seedRejectedServiceTokenAttempt(ctx, t, world, "old-reserved-secret")

		var obj v1alpha1.ServiceToken
		if err := world.kube.Get(ctx, world.request.NamespacedName, &obj); err != nil {
			t.Fatal(err)
		}
		// Even if secretRef and zone changed, cleanup must still reap the journaled reservation without remote calls or Conflict.
		obj.Spec.SecretRef.Name = "new-secret"
		obj.Spec.Zone = "unverified.zone.test"
		obj.Generation++
		if err := world.kube.Update(ctx, &obj); err != nil {
			t.Fatal(err)
		}

		res, err := world.reconciler.Reconcile(ctx, world.request)
		if err != nil {
			t.Fatalf("resume rejected journal failed: %v", err)
		}
		if res.RequeueAfter != time.Millisecond {
			t.Fatalf("expected RequeueAfter=1ms after finishing rejected journal cleanup, got %#v", res)
		}
		if len(api.calls) != 0 {
			t.Fatalf("rejected journal resume must make zero remote calls, got %v", api.calls)
		}
		if err := world.kube.Get(ctx, world.request.NamespacedName, &obj); err != nil {
			t.Fatal(err)
		}
		if controllerutil.ContainsFinalizer(&obj, serviceTokenAttemptFinalizer) {
			t.Fatal("attempt finalizer still present after rejected journal cleanup")
		}
		if err := world.kube.Get(ctx, types.NamespacedName{Namespace: "tenant", Name: "old-reserved-secret"}, &corev1.Secret{}); !apierrors.IsNotFound(err) {
			t.Fatalf("old reserved destination Secret still exists: %v", err)
		}
		if err := world.kube.Get(ctx, client.ObjectKeyFromObject(journalSecret), &corev1.Secret{}); !apierrors.IsNotFound(err) {
			t.Fatalf("journal Secret still exists: %v", err)
		}
	})

	t.Run("delete_reconcile", func(t *testing.T) {
		ctx := context.Background()
		clock := time.Date(2026, time.January, 2, 3, 4, 5, 0, time.UTC)
		api := &serviceTokenFakeAPI{
			now:     func() time.Time { return clock },
			tokens:  make(map[string]flarecloudflare.ServiceToken),
			secrets: make(map[string]string),
			listErr: errors.New("should not call Cloudflare"),
		}
		world := newServiceTokenWorld(t, api, clock)
		journalSecret := seedRejectedServiceTokenAttempt(ctx, t, world, "token-credentials")

		var obj v1alpha1.ServiceToken
		if err := world.kube.Get(ctx, world.request.NamespacedName, &obj); err != nil {
			t.Fatal(err)
		}
		if err := world.kube.Delete(ctx, &obj); err != nil {
			t.Fatal(err)
		}
		if _, err := world.reconciler.Reconcile(ctx, world.request); err != nil {
			t.Fatalf("delete reconcile blocked on rejected journal: %v", err)
		}
		if len(api.calls) != 0 {
			t.Fatalf("rejected journal delete must make zero remote calls, got %v", api.calls)
		}
		if err := world.kube.Get(ctx, world.request.NamespacedName, &obj); !apierrors.IsNotFound(err) {
			t.Fatalf("ServiceToken not deleted: err=%v conditions=%#v", err, obj.Status.Conditions)
		}
		if err := world.kube.Get(ctx, client.ObjectKeyFromObject(journalSecret), &corev1.Secret{}); !apierrors.IsNotFound(err) {
			t.Fatalf("journal Secret not deleted: %v", err)
		}
	})
}

func TestServiceTokenJournalDeleteEnforcesUIDAndRVPrecondition(t *testing.T) {
	ctx := context.Background()
	clock := time.Date(2026, time.January, 2, 3, 4, 5, 0, time.UTC)
	api := &serviceTokenFakeAPI{
		now:       func() time.Time { return clock },
		tokens:    make(map[string]flarecloudflare.ServiceToken),
		secrets:   make(map[string]string),
		createErr: cloudflareStatusError(http.StatusForbidden),
	}
	world := newServiceTokenWorld(t, api, clock)
	journalSecret := seedRejectedServiceTokenAttempt(ctx, t, world, "token-credentials")

	probe := &serviceTokenJournalDeleteProbeClient{
		Client:      world.kube,
		journalName: journalSecret.Name,
	}
	world.restart(probe)

	if _, err := world.reconciler.Reconcile(ctx, world.request); err != nil {
		t.Fatalf("reconcile failed: %v", err)
	}
	if !probe.sawPrecond {
		t.Fatal("journal Secret delete did not pass client.Preconditions")
	}
	if probe.gotUID != journalSecret.UID || probe.gotRV != journalSecret.ResourceVersion {
		t.Fatalf("journal Secret delete preconditions = (uid=%q rv=%q), want (uid=%q rv=%q)", probe.gotUID, probe.gotRV, journalSecret.UID, journalSecret.ResourceVersion)
	}
}

func TestServiceTokenDefinite4xxBackoffEscalatesAndResets(t *testing.T) {
	ctx := context.Background()
	clock := time.Date(2026, time.January, 2, 3, 4, 5, 0, time.UTC)
	api := &serviceTokenFakeAPI{
		now:       func() time.Time { return clock },
		tokens:    make(map[string]flarecloudflare.ServiceToken),
		secrets:   make(map[string]string),
		createErr: cloudflareStatusError(http.StatusForbidden),
	}
	world := newServiceTokenWorld(t, api, clock)
	world.reconciler.Now = func() time.Time { return clock }

	// Attempt 1 -> 5s backoff.
	res, err := world.reconciler.Reconcile(ctx, world.request)
	if err != nil || res.RequeueAfter != 5*time.Second {
		t.Fatalf("attempt 1 = (%v, %v), want (RequeueAfter=5s, nil)", res, err)
	}
	if api.createCalls != 1 {
		t.Fatalf("createCalls = %d, want 1", api.createCalls)
	}

	// Self-inflicted watch event 2s later -> zero Cloudflare calls, remaining 3s.
	clock = clock.Add(2 * time.Second)
	callsBefore := len(api.calls)
	res, err = world.reconciler.Reconcile(ctx, world.request)
	if err != nil || res.RequeueAfter != 3*time.Second {
		t.Fatalf("during backoff = (%v, %v), want (RequeueAfter=3s, nil)", res, err)
	}
	if len(api.calls) != callsBefore {
		t.Fatalf("backoff allowed remote calls: %v", api.calls[callsBefore:])
	}

	// After 5s total elapsed -> Attempt 2 runs and escalates to 10s.
	clock = clock.Add(3 * time.Second)
	res, err = world.reconciler.Reconcile(ctx, world.request)
	if err != nil || res.RequeueAfter != 10*time.Second {
		t.Fatalf("attempt 2 = (%v, %v), want (RequeueAfter=10s, nil)", res, err)
	}
	if api.createCalls != 2 {
		t.Fatalf("createCalls = %d, want 2", api.createCalls)
	}

	// Spec generation bump resets backoff immediately even before 10s elapses.
	var obj v1alpha1.ServiceToken
	if err := world.kube.Get(ctx, world.request.NamespacedName, &obj); err != nil {
		t.Fatal(err)
	}
	obj.Spec.Duration = "48h"
	obj.Generation++
	if err := world.kube.Update(ctx, &obj); err != nil {
		t.Fatal(err)
	}
	res, err = world.reconciler.Reconcile(ctx, world.request)
	if err != nil || res.RequeueAfter != 5*time.Second {
		t.Fatalf("after generation bump = (%v, %v), want reset (RequeueAfter=5s, nil)", res, err)
	}
	if api.createCalls != 3 {
		t.Fatalf("createCalls = %d, want 3", api.createCalls)
	}

	// CloudflareAccount update (new ResourceVersion) resets backoff and allows immediate retry.
	var acct v1alpha1.CloudflareAccount
	if err := world.kube.Get(ctx, client.ObjectKeyFromObject(world.account), &acct); err != nil {
		t.Fatal(err)
	}
	acct.Annotations = map[string]string{"recheck": "1"}
	if err := world.kube.Update(ctx, &acct); err != nil {
		t.Fatal(err)
	}
	api.createErr = nil
	if _, err := world.reconciler.Reconcile(ctx, world.request); err != nil {
		t.Fatalf("recovery after account RV bump failed: %v", err)
	}
	if api.createCalls != 4 {
		t.Fatalf("createCalls = %d, want 4", api.createCalls)
	}
	serviceTokenReady(ctx, t, world)
}

type serviceTokenRejectWriteFaultClient struct {
	client.Client
	journalName string
	failUpdates int
	updatesSeen int
}

func (c *serviceTokenRejectWriteFaultClient) Update(ctx context.Context, obj client.Object, opts ...client.UpdateOption) error {
	if secret, ok := obj.(*corev1.Secret); ok && secret.Name == c.journalName &&
		string(secret.Data[serviceTokenJournalKeyPhase]) == serviceTokenJournalPhaseRejected {
		c.updatesSeen++
		if c.updatesSeen <= c.failUpdates {
			return errors.New("transient apiserver connection reset")
		}
	}
	return c.Client.Update(ctx, obj, opts...)
}

func TestServiceTokenRejectedCheckpointRetriesRecoverableFailures(t *testing.T) {
	t.Run("transient_write_failure_recovers_on_retry", func(t *testing.T) {
		ctx := context.Background()
		clock := time.Date(2026, time.January, 2, 3, 4, 5, 0, time.UTC)
		api := &serviceTokenFakeAPI{
			now:       func() time.Time { return clock },
			tokens:    make(map[string]flarecloudflare.ServiceToken),
			secrets:   make(map[string]string),
			createErr: cloudflareStatusError(http.StatusForbidden),
		}
		world := newServiceTokenWorld(t, api, clock)
		var token v1alpha1.ServiceToken
		if err := world.kube.Get(ctx, world.request.NamespacedName, &token); err != nil {
			t.Fatal(err)
		}
		fault := &serviceTokenRejectWriteFaultClient{
			Client:      world.kube,
			journalName: serviceTokenJournalName(&token),
			failUpdates: 2,
		}
		world.restart(fault)
		world.reconciler.Now = func() time.Time { return clock }

		res, err := world.reconciler.Reconcile(ctx, world.request)
		if err != nil {
			t.Fatalf("reconcile failed despite recoverable checkpoint retry: %v", err)
		}
		if res.RequeueAfter != serviceTokenCreateBackoffBase {
			t.Fatalf("RequeueAfter = %v, want %v", res.RequeueAfter, serviceTokenCreateBackoffBase)
		}
		if fault.updatesSeen != 3 {
			t.Fatalf("expected 3 rejected journal update attempts (2 failures + 1 retry), got %d", fault.updatesSeen)
		}
		journals, err := serviceTokenJournalSecrets(ctx, world.kube, &token)
		if err != nil {
			t.Fatal(err)
		}
		if len(journals) != 0 {
			t.Fatalf("expected journal cleaned up after retry, found %d", len(journals))
		}
	})

	t.Run("exhausted_checkpoint_retries_preserve_dispatched_fail_closed", func(t *testing.T) {
		ctx := context.Background()
		clock := time.Date(2026, time.January, 2, 3, 4, 5, 0, time.UTC)
		api := &serviceTokenFakeAPI{
			now:       func() time.Time { return clock },
			tokens:    make(map[string]flarecloudflare.ServiceToken),
			secrets:   make(map[string]string),
			createErr: cloudflareStatusError(http.StatusForbidden),
		}
		world := newServiceTokenWorld(t, api, clock)
		var token v1alpha1.ServiceToken
		if err := world.kube.Get(ctx, world.request.NamespacedName, &token); err != nil {
			t.Fatal(err)
		}
		fault := &serviceTokenRejectWriteFaultClient{
			Client:      world.kube,
			journalName: serviceTokenJournalName(&token),
			failUpdates: 10,
		}
		world.restart(fault)

		if _, err := world.reconciler.Reconcile(ctx, world.request); err == nil {
			t.Fatal("expected error when rejected checkpoint retries are exhausted")
		}
		journals, err := serviceTokenJournalSecrets(ctx, world.kube, &token)
		if err != nil {
			t.Fatal(err)
		}
		if len(journals) != 1 || string(journals[0].Data[serviceTokenJournalKeyPhase]) != serviceTokenJournalPhaseDispatched {
			t.Fatalf("expected fail-closed dispatched journal retained, got %#v", journals)
		}
	})
}

type serviceTokenFinalizerFaultClient struct {
	client.Client
	targetName       string
	failNextRemoval  bool
	addFinalizerOnce string
}

func (c *serviceTokenFinalizerFaultClient) Patch(ctx context.Context, obj client.Object, patch client.Patch, opts ...client.PatchOption) error {
	if token, ok := obj.(*v1alpha1.ServiceToken); ok && token.Name == c.targetName && !controllerutil.ContainsFinalizer(token, serviceTokenAttemptFinalizer) {
		if c.failNextRemoval {
			c.failNextRemoval = false
			return errors.New("injected finalizer patch failure")
		}
		if c.addFinalizerOnce != "" {
			extra := c.addFinalizerOnce
			c.addFinalizerOnce = ""
			var latest v1alpha1.ServiceToken
			if err := c.Get(ctx, client.ObjectKeyFromObject(token), &latest); err == nil {
				base := client.MergeFrom(latest.DeepCopy())
				controllerutil.AddFinalizer(&latest, extra)
				_ = c.Client.Patch(ctx, &latest, base)
			}
		}
	}
	return c.Client.Patch(ctx, obj, patch, opts...)
}

func TestServiceTokenInterruptedCleanupRetainsCreateBackoff(t *testing.T) {
	ctx := context.Background()
	clock := time.Date(2026, time.January, 2, 3, 4, 5, 0, time.UTC)
	api := &serviceTokenFakeAPI{
		now:       func() time.Time { return clock },
		tokens:    make(map[string]flarecloudflare.ServiceToken),
		secrets:   make(map[string]string),
		createErr: cloudflareStatusError(http.StatusForbidden),
	}
	world := newServiceTokenWorld(t, api, clock)
	fault := &serviceTokenFinalizerFaultClient{
		Client:          world.kube,
		targetName:      "token",
		failNextRemoval: true,
	}
	world.restart(fault)
	world.reconciler.Now = func() time.Time { return clock }

	if _, err := world.reconciler.Reconcile(ctx, world.request); err == nil {
		t.Fatal("expected first reconcile error when finalizer removal fails")
	}
	if api.createCalls != 1 {
		t.Fatalf("createCalls = %d, want 1", api.createCalls)
	}

	// Second reconcile finishes the interrupted rejected cleanup and requeues after 1ms with zero remote calls.
	callsBefore := len(api.calls)
	res, err := world.reconciler.Reconcile(ctx, world.request)
	if err != nil || res.RequeueAfter != time.Millisecond {
		t.Fatalf("cleanup resume = (%v, %v), want (1ms, nil)", res, err)
	}
	if len(api.calls) != callsBefore {
		t.Fatalf("cleanup resume made remote calls: %v", api.calls[callsBefore:])
	}

	// Third reconcile on the 1ms wakeup must still honor the create backoff recorded before cleanup failed.
	res, err = world.reconciler.Reconcile(ctx, world.request)
	if err != nil || res.RequeueAfter != serviceTokenCreateBackoffBase {
		t.Fatalf("post-cleanup reconcile = (%v, %v), want (%v, nil)", res, err, serviceTokenCreateBackoffBase)
	}
	if api.createCalls != 1 {
		t.Fatalf("interrupted cleanup bypassed create backoff: createCalls=%d, want 1", api.createCalls)
	}
}

func TestServiceTokenAttemptFinalizerRemovalPreservesConcurrentFinalizer(t *testing.T) {
	ctx := context.Background()
	clock := time.Date(2026, time.January, 2, 3, 4, 5, 0, time.UTC)
	api := &serviceTokenFakeAPI{
		now:       func() time.Time { return clock },
		tokens:    make(map[string]flarecloudflare.ServiceToken),
		secrets:   make(map[string]string),
		createErr: cloudflareStatusError(http.StatusForbidden),
	}
	world := newServiceTokenWorld(t, api, clock)
	fault := &serviceTokenFinalizerFaultClient{
		Client:           world.kube,
		targetName:       "token",
		addFinalizerOnce: "example.com/concurrent-owner",
	}
	world.restart(fault)

	if _, err := world.reconciler.Reconcile(ctx, world.request); err != nil {
		t.Fatalf("reconcile failed on concurrent finalizer conflict retry: %v", err)
	}
	var current v1alpha1.ServiceToken
	if err := world.kube.Get(ctx, world.request.NamespacedName, &current); err != nil {
		t.Fatal(err)
	}
	if controllerutil.ContainsFinalizer(&current, serviceTokenAttemptFinalizer) {
		t.Fatal("attempt finalizer still present")
	}
	if !controllerutil.ContainsFinalizer(&current, "example.com/concurrent-owner") {
		t.Fatalf("concurrently added finalizer was clobbered: finalizers=%v", current.Finalizers)
	}
}

type serviceTokenForbidDestDeleteClient struct {
	client.Client
	destName string
}

func (c *serviceTokenForbidDestDeleteClient) Delete(ctx context.Context, obj client.Object, opts ...client.DeleteOption) error {
	if secret, ok := obj.(*corev1.Secret); ok && secret.Name == c.destName {
		return fmt.Errorf("unexpected delete of destination Secret %s under ObserveOnly", c.destName)
	}
	return c.Client.Delete(ctx, obj, opts...)
}

func TestServiceTokenObserveOnlyDeleteSkipsDestinationSecretCleanup(t *testing.T) {
	ctx := context.Background()
	clock := time.Date(2026, time.January, 2, 3, 4, 5, 0, time.UTC)
	api := &serviceTokenFakeAPI{now: func() time.Time { return clock }, tokens: make(map[string]flarecloudflare.ServiceToken), secrets: make(map[string]string)}
	world := newServiceTokenWorld(t, api, clock)
	journalSecret := seedRejectedServiceTokenAttempt(ctx, t, world, "token-credentials")

	var obj v1alpha1.ServiceToken
	if err := world.kube.Get(ctx, world.request.NamespacedName, &obj); err != nil {
		t.Fatal(err)
	}
	obj.Spec.ManagementPolicy = v1alpha1.ManagementPolicyObserveOnly
	obj.Spec.ExternalRef = &v1alpha1.ServiceTokenExternalReference{TokenID: "ext-1"}
	if err := world.kube.Update(ctx, &obj); err != nil {
		t.Fatal(err)
	}
	if err := world.kube.Delete(ctx, &obj); err != nil {
		t.Fatal(err)
	}

	world.restart(&serviceTokenForbidDestDeleteClient{Client: world.kube, destName: "token-credentials"})
	if _, err := world.reconciler.Reconcile(ctx, world.request); err != nil {
		t.Fatalf("ObserveOnly delete reconcile failed: %v", err)
	}
	if err := world.kube.Get(ctx, client.ObjectKeyFromObject(journalSecret), &corev1.Secret{}); !apierrors.IsNotFound(err) {
		t.Fatalf("journal Secret still exists: %v", err)
	}
	if err := world.kube.Get(ctx, types.NamespacedName{Namespace: "tenant", Name: "token-credentials"}, &corev1.Secret{}); err != nil {
		t.Fatalf("destination Secret should remain untouched under ObserveOnly delete: %v", err)
	}
}

func TestServiceTokenContradictoryRejectedJournalFailsClosed(t *testing.T) {
	for _, mode := range []string{"reconcile", "delete"} {
		t.Run(mode, func(t *testing.T) {
			ctx := context.Background()
			clock := time.Date(2026, time.January, 2, 3, 4, 5, 0, time.UTC)
			api := &serviceTokenFakeAPI{now: func() time.Time { return clock }, tokens: make(map[string]flarecloudflare.ServiceToken), secrets: make(map[string]string)}
			world := newServiceTokenWorld(t, api, clock)
			journalSecret := seedRejectedServiceTokenAttempt(ctx, t, world, "token-credentials")
			journalSecret.Data[serviceTokenJournalKeyIssuedID] = []byte("remote-issued-1")
			if err := world.kube.Update(ctx, journalSecret); err != nil {
				t.Fatal(err)
			}

			var obj v1alpha1.ServiceToken
			if err := world.kube.Get(ctx, world.request.NamespacedName, &obj); err != nil {
				t.Fatal(err)
			}
			if mode == "delete" {
				if err := world.kube.Delete(ctx, &obj); err != nil {
					t.Fatal(err)
				}
				if _, err := world.reconciler.Reconcile(ctx, world.request); err == nil {
					t.Fatal("expected CleanupBlocked error on contradictory rejected journal delete")
				}
				if err := world.kube.Get(ctx, world.request.NamespacedName, &obj); err != nil {
					t.Fatal(err)
				}
				if blocked := serviceTokenCondition(obj.Status.Conditions, "CleanupBlocked"); blocked == nil || blocked.Status != metav1.ConditionTrue {
					t.Fatalf("expected CleanupBlocked=True, got %#v", obj.Status.Conditions)
				}
			} else {
				if _, err := world.reconciler.Reconcile(ctx, world.request); err != nil {
					t.Fatalf("reconcile returned unexpected error on Conflict status patch: %v", err)
				}
				if err := world.kube.Get(ctx, world.request.NamespacedName, &obj); err != nil {
					t.Fatal(err)
				}
				if ready := serviceTokenCondition(obj.Status.Conditions, "Ready"); ready == nil || ready.Reason != "Conflict" {
					t.Fatalf("expected Ready=False (Conflict), got %#v", ready)
				}
			}
			if err := world.kube.Get(ctx, client.ObjectKeyFromObject(journalSecret), &corev1.Secret{}); err != nil {
				t.Fatalf("contradictory rejected journal must be preserved, got %v", err)
			}
			if len(api.calls) != 0 {
				t.Fatalf("contradictory rejected journal made unexpected remote calls: %v", api.calls)
			}
		})
	}
}

type serviceTokenReplaceJournalFaultClient struct {
	client.Client
	journalName string
	object      *v1alpha1.ServiceToken
	replaced    bool
	replacedUID types.UID
}

func (c *serviceTokenReplaceJournalFaultClient) Update(ctx context.Context, obj client.Object, opts ...client.UpdateOption) error {
	if secret, ok := obj.(*corev1.Secret); ok && secret.Name == c.journalName &&
		string(secret.Data[serviceTokenJournalKeyPhase]) == serviceTokenJournalPhaseRejected && !c.replaced {
		c.replaced = true
		if err := c.Delete(ctx, secret); err != nil {
			return err
		}
		replacement := secret.DeepCopy()
		replacement.ResourceVersion = ""
		replacement.UID = types.UID("replacement-journal-uid")
		replacement.Data[serviceTokenJournalKeyPhase] = []byte(serviceTokenJournalPhaseDispatched)
		if err := c.Create(ctx, replacement); err != nil {
			return err
		}
		c.replacedUID = replacement.UID
		return apierrors.NewConflict(corev1.Resource("secrets"), secret.Name, errors.New("replaced concurrently"))
	}
	return c.Client.Update(ctx, obj, opts...)
}

func TestServiceTokenRejectedCheckpointRejectsReplacedJournalSecret(t *testing.T) {
	ctx := context.Background()
	clock := time.Date(2026, time.January, 2, 3, 4, 5, 0, time.UTC)
	api := &serviceTokenFakeAPI{
		now:       func() time.Time { return clock },
		tokens:    make(map[string]flarecloudflare.ServiceToken),
		secrets:   make(map[string]string),
		createErr: cloudflareStatusError(http.StatusForbidden),
	}
	world := newServiceTokenWorld(t, api, clock)
	var token v1alpha1.ServiceToken
	if err := world.kube.Get(ctx, world.request.NamespacedName, &token); err != nil {
		t.Fatal(err)
	}
	fault := &serviceTokenReplaceJournalFaultClient{
		Client:      world.kube,
		journalName: serviceTokenJournalName(&token),
		object:      &token,
	}
	world.restart(fault)

	if _, err := world.reconciler.Reconcile(ctx, world.request); err == nil {
		t.Fatal("expected error when journal Secret UID changed mid-retry")
	}
	journals, err := serviceTokenJournalSecrets(ctx, world.kube, &token)
	if err != nil {
		t.Fatal(err)
	}
	if len(journals) != 1 || journals[0].UID != fault.replacedUID {
		t.Fatalf("replacement journal Secret must not be modified or deleted, got %#v", journals)
	}
}

type serviceTokenBumpGenerationOnRemoveClient struct {
	client.Client
	targetName string
	bumped     bool
}

func (c *serviceTokenBumpGenerationOnRemoveClient) Patch(ctx context.Context, obj client.Object, patch client.Patch, opts ...client.PatchOption) error {
	if token, ok := obj.(*v1alpha1.ServiceToken); ok && token.Name == c.targetName && !controllerutil.ContainsFinalizer(token, serviceTokenAttemptFinalizer) && !c.bumped {
		c.bumped = true
		var latest v1alpha1.ServiceToken
		if err := c.Get(ctx, client.ObjectKeyFromObject(token), &latest); err == nil {
			base := client.MergeFrom(latest.DeepCopy())
			latest.Spec.Duration = "24h"
			latest.Generation = 2
			_ = c.Client.Patch(ctx, &latest, base)
		}
	}
	return c.Client.Patch(ctx, obj, patch, opts...)
}

func TestServiceTokenDefinite4xxSkipsStaleGenerationStatusPatch(t *testing.T) {
	ctx := context.Background()
	clock := time.Date(2026, time.January, 2, 3, 4, 5, 0, time.UTC)
	api := &serviceTokenFakeAPI{
		now:       func() time.Time { return clock },
		tokens:    make(map[string]flarecloudflare.ServiceToken),
		secrets:   make(map[string]string),
		createErr: cloudflareStatusError(http.StatusForbidden),
	}
	world := newServiceTokenWorld(t, api, clock)
	world.restart(&serviceTokenBumpGenerationOnRemoveClient{Client: world.kube, targetName: "token"})

	if _, err := world.reconciler.Reconcile(ctx, world.request); err != nil {
		t.Fatalf("reconcile failed on concurrent spec edit: %v", err)
	}
	var updated v1alpha1.ServiceToken
	if err := world.kube.Get(ctx, world.request.NamespacedName, &updated); err != nil {
		t.Fatal(err)
	}
	if updated.Generation != 2 {
		t.Fatalf("Generation = %d, want 2", updated.Generation)
	}
	if updated.Status.ObservedGeneration != 0 || serviceTokenCondition(updated.Status.Conditions, "Ready") != nil {
		t.Fatalf("old generation 4xx error polluted generation 2 status: observedGeneration=%d conditions=%#v", updated.Status.ObservedGeneration, updated.Status.Conditions)
	}
}

func TestServiceTokenObserveOnlyObservesWithValidRejectedJournal(t *testing.T) {
	ctx := context.Background()
	clock := time.Date(2026, time.January, 2, 3, 4, 5, 0, time.UTC)
	api := &serviceTokenFakeAPI{
		now: func() time.Time { return clock },
		tokens: map[string]flarecloudflare.ServiceToken{
			"ext-tok-1": {ID: "ext-tok-1", ClientID: "cid-1", Name: "external-token", Duration: "8760h", Enabled: true},
		},
		secrets: make(map[string]string),
	}
	world := newServiceTokenWorld(t, api, clock)
	journalSecret := seedRejectedServiceTokenAttempt(ctx, t, world, "token-credentials")

	var obj v1alpha1.ServiceToken
	if err := world.kube.Get(ctx, world.request.NamespacedName, &obj); err != nil {
		t.Fatal(err)
	}
	obj.Spec.ManagementPolicy = v1alpha1.ManagementPolicyObserveOnly
	obj.Spec.ExternalRef = &v1alpha1.ServiceTokenExternalReference{TokenID: "ext-tok-1"}
	obj.Generation++
	if err := world.kube.Update(ctx, &obj); err != nil {
		t.Fatal(err)
	}

	if _, err := world.reconciler.Reconcile(ctx, world.request); err != nil {
		t.Fatalf("ObserveOnly reconcile with valid rejected journal failed: %v", err)
	}
	if err := world.kube.Get(ctx, world.request.NamespacedName, &obj); err != nil {
		t.Fatal(err)
	}
	if ready := serviceTokenCondition(obj.Status.Conditions, "Ready"); ready == nil || ready.Status != metav1.ConditionTrue {
		t.Fatalf("expected ObserveOnly to become Ready=True with valid rejected journal, got %#v", ready)
	}
	if obj.Status.TokenID != "ext-tok-1" {
		t.Fatalf("Status.TokenID = %q, want ext-tok-1", obj.Status.TokenID)
	}
	if err := world.kube.Get(ctx, client.ObjectKeyFromObject(journalSecret), &corev1.Secret{}); err != nil {
		t.Fatalf("expected valid rejected journal untouched during active ObserveOnly, got %v", err)
	}
	if err := world.kube.Get(ctx, types.NamespacedName{Namespace: "tenant", Name: "token-credentials"}, &corev1.Secret{}); err != nil {
		t.Fatalf("expected destination Secret untouched during active ObserveOnly, got %v", err)
	}
}

type serviceTokenSpecEditBeforeFinalizerAPI struct {
	*serviceTokenFakeAPI
	onList func()
}

func (f *serviceTokenSpecEditBeforeFinalizerAPI) ListServiceTokens(ctx context.Context, scope flarecloudflare.AccessScope) ([]flarecloudflare.ServiceToken, error) {
	if f.onList != nil {
		f.onList()
		f.onList = nil
	}
	return f.serviceTokenFakeAPI.ListServiceTokens(ctx, scope)
}

func TestServiceTokenSpecEditDuringInitialListRestartsWithoutStaleDispatchOrBackoff(t *testing.T) {
	ctx := context.Background()
	clock := time.Date(2026, time.January, 2, 3, 4, 5, 0, time.UTC)
	baseAPI := &serviceTokenFakeAPI{
		now:       func() time.Time { return clock },
		tokens:    make(map[string]flarecloudflare.ServiceToken),
		secrets:   make(map[string]string),
		createErr: cloudflareStatusError(http.StatusForbidden),
	}
	var world *serviceTokenWorld
	api := &serviceTokenSpecEditBeforeFinalizerAPI{
		serviceTokenFakeAPI: baseAPI,
		onList: func() {
			var obj v1alpha1.ServiceToken
			if err := world.kube.Get(ctx, world.request.NamespacedName, &obj); err != nil {
				t.Fatal(err)
			}
			base := client.MergeFrom(obj.DeepCopy())
			obj.Spec.Duration = "24h"
			obj.Generation = 2
			if err := world.kube.Patch(ctx, &obj, base); err != nil {
				t.Fatal(err)
			}
		},
	}
	world = newServiceTokenWorld(t, baseAPI, clock)
	world.reconciler.NewCloudflareClient = func(string, string) (flarecloudflare.AccessAPI, error) { return api, nil }

	res, err := world.reconciler.Reconcile(ctx, world.request)
	if err != nil || res.RequeueAfter != time.Millisecond {
		t.Fatalf("reconcile on mid-list spec edit = (%v, %v), want (1ms, nil)", res, err)
	}
	if baseAPI.createCalls != 0 {
		t.Fatalf("expected zero CreateServiceToken calls with stale duration, got %d", baseAPI.createCalls)
	}
	var current v1alpha1.ServiceToken
	if err := world.kube.Get(ctx, world.request.NamespacedName, &current); err != nil {
		t.Fatal(err)
	}
	if controllerutil.ContainsFinalizer(&current, serviceTokenAttemptFinalizer) {
		t.Fatal("attempt finalizer should not be added to generation 2 before restart")
	}
	journals, err := serviceTokenJournalSecrets(ctx, world.kube, &current)
	if err != nil {
		t.Fatal(err)
	}
	if len(journals) != 0 {
		t.Fatalf("expected zero journals created on restart, found %d", len(journals))
	}
	if ready := serviceTokenCondition(current.Status.Conditions, "Ready"); ready != nil {
		t.Fatalf("expected no stale error status on generation 2, got %#v", ready)
	}

	// Next reconcile runs with generation 2's 24h duration cleanly without backoff from gen 1.
	baseAPI.createErr = nil
	if _, err := world.reconciler.Reconcile(ctx, world.request); err != nil {
		t.Fatalf("reconcile on generation 2 failed: %v", err)
	}
	if baseAPI.createCalls != 1 {
		t.Fatalf("expected generation 2 to dispatch immediately without backoff, createCalls=%d", baseAPI.createCalls)
	}
	ready := serviceTokenReady(ctx, t, world)
	if ready.Status.ObservedDuration != "24h" {
		t.Fatalf("ObservedDuration = %q, want 24h from generation 2", ready.Status.ObservedDuration)
	}
}

type serviceTokenObserveOnlyDuringPostAPI struct {
	*serviceTokenFakeAPI
	onCreate func()
}

func (f *serviceTokenObserveOnlyDuringPostAPI) CreateServiceToken(ctx context.Context, scope flarecloudflare.AccessScope, input flarecloudflare.ServiceTokenInput) (flarecloudflare.ServiceTokenSecret, error) {
	if f.onCreate != nil {
		f.onCreate()
		f.onCreate = nil
	}
	return f.serviceTokenFakeAPI.CreateServiceToken(ctx, scope, input)
}

func TestServiceTokenObserveOnlySwitchDuringPostLeavesDestinationUntouched(t *testing.T) {
	ctx := context.Background()
	clock := time.Date(2026, time.January, 2, 3, 4, 5, 0, time.UTC)
	baseAPI := &serviceTokenFakeAPI{
		now:       func() time.Time { return clock },
		tokens:    make(map[string]flarecloudflare.ServiceToken),
		secrets:   make(map[string]string),
		createErr: cloudflareStatusError(http.StatusForbidden),
	}
	var world *serviceTokenWorld
	api := &serviceTokenObserveOnlyDuringPostAPI{
		serviceTokenFakeAPI: baseAPI,
		onCreate: func() {
			var obj v1alpha1.ServiceToken
			if err := world.kube.Get(ctx, world.request.NamespacedName, &obj); err != nil {
				t.Fatal(err)
			}
			base := client.MergeFrom(obj.DeepCopy())
			obj.Spec.ManagementPolicy = v1alpha1.ManagementPolicyObserveOnly
			obj.Spec.ExternalRef = &v1alpha1.ServiceTokenExternalReference{TokenID: "ext-1"}
			obj.Generation = 2
			if err := world.kube.Patch(ctx, &obj, base); err != nil {
				t.Fatal(err)
			}
		},
	}
	world = newServiceTokenWorld(t, baseAPI, clock)
	world.reconciler.NewCloudflareClient = func(string, string) (flarecloudflare.AccessAPI, error) { return api, nil }

	if _, err := world.reconciler.Reconcile(ctx, world.request); err != nil {
		t.Fatalf("reconcile failed when switched to ObserveOnly mid-POST: %v", err)
	}
	if err := world.kube.Get(ctx, types.NamespacedName{Namespace: "tenant", Name: "token-credentials"}, &corev1.Secret{}); err != nil {
		t.Fatalf("destination Secret should remain untouched after switching to ObserveOnly mid-POST: %v", err)
	}
	var current v1alpha1.ServiceToken
	if err := world.kube.Get(ctx, world.request.NamespacedName, &current); err != nil {
		t.Fatal(err)
	}
	if controllerutil.ContainsFinalizer(&current, serviceTokenAttemptFinalizer) {
		t.Fatal("attempt finalizer still present after rejected POST rollback")
	}
	journals, err := serviceTokenJournalSecrets(ctx, world.kube, &current)
	if err != nil {
		t.Fatal(err)
	}
	if len(journals) != 0 {
		t.Fatalf("expected journal cleaned up after rollback, found %d", len(journals))
	}
}

func TestServiceTokenAmbiguousCreateErrorsRetainRecoveryPending(t *testing.T) {
	for _, tc := range []struct {
		name      string
		createErr error
	}{
		{name: "http_408", createErr: cloudflareStatusError(http.StatusRequestTimeout)},
		{name: "http_409", createErr: cloudflareStatusError(http.StatusConflict)},
		{name: "http_429", createErr: cloudflareStatusError(http.StatusTooManyRequests)},
		{name: "http_500", createErr: cloudflareStatusError(http.StatusInternalServerError)},
		{name: "transport", createErr: errors.New("dial tcp: i/o timeout")},
		{name: "bare_deadline_exceeded", createErr: context.DeadlineExceeded},
		{name: "bare_canceled", createErr: context.Canceled},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			clock := time.Date(2026, time.January, 2, 3, 4, 5, 0, time.UTC)
			api := &serviceTokenFakeAPI{
				now:       func() time.Time { return clock },
				tokens:    make(map[string]flarecloudflare.ServiceToken),
				secrets:   make(map[string]string),
				createErr: tc.createErr,
			}
			world := newServiceTokenWorld(t, api, clock)

			if _, err := world.reconciler.Reconcile(ctx, world.request); err == nil {
				t.Fatalf("reconcile unexpectedly succeeded on %s", tc.name)
			}
			var current v1alpha1.ServiceToken
			if err := world.kube.Get(ctx, world.request.NamespacedName, &current); err != nil {
				t.Fatal(err)
			}
			if !controllerutil.ContainsFinalizer(&current, serviceTokenAttemptFinalizer) {
				t.Fatalf("attempt finalizer removed on ambiguous %s failure", tc.name)
			}
			journals, err := serviceTokenJournalSecrets(ctx, world.kube, &current)
			if err != nil {
				t.Fatal(err)
			}
			if len(journals) != 1 {
				t.Fatalf("expected 1 retained journal on ambiguous %s failure, got %d", tc.name, len(journals))
			}

			// Next reconcile must enter RecoveryPending without blindly re-creating.
			api.createErr = nil
			if _, err := world.reconciler.Reconcile(ctx, world.request); err != nil {
				t.Fatalf("recovery reconcile failed: %v", err)
			}
			if api.creates != 0 {
				t.Fatalf("ambiguous %s failure allowed a blind create on recovery: creates=%d calls=%v", tc.name, api.creates, api.calls)
			}
			if err := world.kube.Get(ctx, world.request.NamespacedName, &current); err != nil {
				t.Fatal(err)
			}
			ready := serviceTokenCondition(current.Status.Conditions, "Ready")
			if ready == nil || ready.Status != metav1.ConditionFalse || ready.Reason != "RecoveryPending" {
				t.Fatalf("Ready condition on %s recovery = %#v, want False (RecoveryPending)", tc.name, ready)
			}
		})
	}
}

func TestServiceTokenErrRateLimitWaitRollsBackJournalAndAllowsDelete(t *testing.T) {
	for _, revokeGrantOnDelete := range []bool{false, true} {
		name := "delete_granted"
		if revokeGrantOnDelete {
			name = "delete_grant_revoked"
		}
		t.Run(name, func(t *testing.T) {
			stub := cfstub.New(t)
			// Burst 1: createServiceToken's single ListServiceTokens consumes the 1 token
			// (proving ListServiceTokens returns non-nil empty slice and does not double-list),
			// then CreateServiceToken hits ErrRateLimitWait with 0 POSTs.
			limiter := rate.NewLimiter(rate.Limit(1e-9), 1)
			clock := time.Date(2026, time.January, 2, 3, 4, 5, 0, time.UTC)

			scheme := runtime.NewScheme()
			if err := corev1.AddToScheme(scheme); err != nil {
				t.Fatal(err)
			}
			if err := v1alpha1.AddToScheme(scheme); err != nil {
				t.Fatal(err)
			}
			account := &v1alpha1.CloudflareAccount{
				ObjectMeta: metav1.ObjectMeta{Name: "account", ResourceVersion: "1"},
				Spec: v1alpha1.CloudflareAccountSpec{
					AccountID:   "0123456789abcdef0123456789abcdef",
					Credentials: v1alpha1.CloudflareAccountCredentials{APITokenSecretRef: v1alpha1.NamespacedSecretKeyReference{Namespace: "tenant", Name: "api-token", Key: "token"}},
					Grants: []v1alpha1.CloudflareAccountGrant{{
						NamespaceSelector: metav1.LabelSelector{MatchLabels: map[string]string{"tenant": "true"}},
						PlatformObjects:   v1alpha1.GrantPermissionAllowed,
						AccessPolicyRefs:  v1alpha1.GrantPermissionAllowed,
					}},
				},
				Status: v1alpha1.CloudflareAccountStatus{Conditions: []metav1.Condition{
					{Type: v1alpha1.CloudflareAccountConditionAccepted, Status: metav1.ConditionTrue, Reason: "Accepted", LastTransitionTime: metav1.NewTime(clock)},
					{Type: v1alpha1.CloudflareAccountConditionCredentialsValid, Status: metav1.ConditionTrue, Reason: "Valid", LastTransitionTime: metav1.NewTime(clock)},
				}},
			}
			tenantNS := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "tenant", Labels: map[string]string{"tenant": "true"}}}
			token := &v1alpha1.ServiceToken{
				ObjectMeta: metav1.ObjectMeta{
					Namespace:  "tenant",
					Name:       "token",
					UID:        types.UID("token-uid-rlw"),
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
					tenantNS,
					&corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: "tenant", Name: "api-token"}, Data: map[string][]byte{"token": []byte("api-token")}},
					account, token,
				).Build()

			reconciler := &ServiceTokenReconciler{
				Client:    kube,
				APIReader: kube,
				Scheme:    scheme,
				Now:       func() time.Time { return clock },
				NewCloudflareClient: func(tok, acct string) (flarecloudflare.AccessAPI, error) {
					return flarecloudflare.New(tok, acct, logr.Discard(),
						flarecloudflare.WithBaseURL(stub.URL),
						flarecloudflare.WithLimiter(limiter),
					), nil
				},
			}
			req := ctrl.Request{NamespacedName: client.ObjectKeyFromObject(token)}

			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			res, err := reconciler.Reconcile(ctx, req)
			if err != nil {
				t.Fatalf("reconcile returned unexpected error on ErrRateLimitWait rollback: %v", err)
			}
			if res.RequeueAfter != serviceTokenCreateBackoffBase {
				t.Fatalf("RequeueAfter = %v, want %v", res.RequeueAfter, serviceTokenCreateBackoffBase)
			}
			listCalls := 0
			for _, call := range stub.Journal() {
				if call.Method == http.MethodPost {
					t.Fatalf("expected 0 POST calls on ErrRateLimitWait, got %#v", call)
				}
				if call.Method == http.MethodGet && strings.Contains(call.Path, "/service_tokens") {
					listCalls++
				}
			}
			if listCalls != 1 {
				t.Fatalf("expected exactly 1 ListServiceTokens call (no nil-slice re-list), got %d", listCalls)
			}

			var current v1alpha1.ServiceToken
			if err := kube.Get(context.Background(), req.NamespacedName, &current); err != nil {
				t.Fatal(err)
			}
			if controllerutil.ContainsFinalizer(&current, serviceTokenAttemptFinalizer) {
				t.Fatal("attempt finalizer still present after ErrRateLimitWait rollback")
			}
			ready := serviceTokenCondition(current.Status.Conditions, "Ready")
			if ready == nil || ready.Status != metav1.ConditionFalse || ready.Reason != "RemoteError" {
				t.Fatalf("Ready condition = %#v, want False (RemoteError)", ready)
			}
			journals, err := serviceTokenJournalSecrets(context.Background(), kube, &current)
			if err != nil {
				t.Fatal(err)
			}
			if len(journals) != 0 {
				t.Fatalf("expected 0 journals after ErrRateLimitWait rollback, got %d", len(journals))
			}
			var dest corev1.Secret
			if err := kube.Get(context.Background(), types.NamespacedName{Namespace: "tenant", Name: "token-credentials"}, &dest); !apierrors.IsNotFound(err) {
				t.Fatalf("expected empty reserved destination Secret deleted, got err=%v", err)
			}

			// Immediate re-reconcile during backoff makes 0 remote calls and keeps RemoteError.
			limiter = rate.NewLimiter(rate.Inf, 0)
			callsBefore := len(stub.Journal())
			res2, err2 := reconciler.Reconcile(context.Background(), req)
			if err2 != nil || res2.RequeueAfter != serviceTokenCreateBackoffBase {
				t.Fatalf("reconcile during backoff = (%v, %v), want (%v, nil)", res2, err2, serviceTokenCreateBackoffBase)
			}
			if len(stub.Journal()) != callsBefore {
				t.Fatalf("reconcile during backoff made remote calls: before=%d after=%d", callsBefore, len(stub.Journal()))
			}

			if revokeGrantOnDelete {
				if err := kube.Get(context.Background(), types.NamespacedName{Name: "tenant"}, tenantNS); err != nil {
					t.Fatal(err)
				}
				tenantNS.Labels = map[string]string{}
				if err := kube.Update(context.Background(), tenantNS); err != nil {
					t.Fatal(err)
				}
			}

			if !revokeGrantOnDelete {
				// Advancing clock past backoff lets healthy reconcile succeed.
				clock = clock.Add(serviceTokenCreateBackoffBase)
				if _, err := reconciler.Reconcile(context.Background(), req); err != nil {
					t.Fatalf("healthy recovery reconcile failed: %v", err)
				}
				if err := kube.Get(context.Background(), req.NamespacedName, &current); err != nil {
					t.Fatal(err)
				}
				if ready := serviceTokenCondition(current.Status.Conditions, "Ready"); ready == nil || ready.Status != metav1.ConditionTrue {
					t.Fatalf("expected Ready=True after backoff recovery, got %#v", ready)
				}
				return
			}

			// Deleting during backoff with revoked grant completes cleanly with 0 additional remote calls.
			callsBeforeDelete := len(stub.Journal())
			if err := kube.Delete(context.Background(), &current); err != nil {
				t.Fatal(err)
			}
			if _, err := reconciler.Reconcile(context.Background(), req); err != nil {
				t.Fatalf("delete reconcile failed with revoked grant after ErrRateLimitWait rollback: %v", err)
			}
			if len(stub.Journal()) != callsBeforeDelete {
				t.Fatalf("delete made remote calls after ErrRateLimitWait rollback: %v", stub.Journal()[callsBeforeDelete:])
			}
			if err := kube.Get(context.Background(), req.NamespacedName, &current); !apierrors.IsNotFound(err) {
				t.Fatalf("expected ServiceToken deleted, got err=%v conditions=%#v", err, current.Status.Conditions)
			}
		})
	}
}

type serviceTokenErrCallbackAPI struct {
	*serviceTokenFakeAPI
	onCreate func()
}

func (a *serviceTokenErrCallbackAPI) CreateServiceToken(ctx context.Context, scope flarecloudflare.AccessScope, input flarecloudflare.ServiceTokenInput) (flarecloudflare.ServiceTokenSecret, error) {
	if a.onCreate != nil {
		a.onCreate()
	}
	return a.serviceTokenFakeAPI.CreateServiceToken(ctx, scope, input)
}

func TestServiceTokenErrRateLimitWaitTightDeadlineAndCanceledContext(t *testing.T) {
	t.Run("expired_deadline_still_rolls_back", func(t *testing.T) {
		clock := time.Date(2026, time.January, 2, 3, 4, 5, 0, time.UTC)
		// Deterministically expire the caller deadline inside CreateServiceToken
		// so rollback sees ctx.Err() == context.DeadlineExceeded without timer races.
		ctx := &manualDeadlineContext{
			parent:   context.Background(),
			deadline: time.Now().Add(time.Minute),
			done:     make(chan struct{}),
		}

		baseAPI := &serviceTokenFakeAPI{
			now:       func() time.Time { return clock },
			tokens:    make(map[string]flarecloudflare.ServiceToken),
			secrets:   make(map[string]string),
			createErr: fmt.Errorf("create: %w: rate: Wait(n=1) would exceed context deadline", flarecloudflare.ErrRateLimitWait),
		}
		api := &serviceTokenErrCallbackAPI{
			serviceTokenFakeAPI: baseAPI,
			onCreate: func() {
				ctx.expire()
			},
		}
		world := newServiceTokenWorld(t, baseAPI, clock)
		// Wrap client so K8s mutations honor ctx.Err() (controller-runtime fake ignores ctx.Err()).
		checkingKube := &contextCheckingClient{Client: world.kube}
		world.reconciler.Client = checkingKube
		world.reconciler.APIReader = checkingKube
		world.reconciler.NewCloudflareClient = func(string, string) (flarecloudflare.AccessAPI, error) { return api, nil }

		res, err := world.reconciler.Reconcile(ctx, world.request)
		if err != nil {
			t.Fatalf("reconcile failed when deadline expired after ErrRateLimitWait: %v", err)
		}
		if !errors.Is(ctx.Err(), context.DeadlineExceeded) {
			t.Fatalf("expected manualDeadlineContext to be DeadlineExceeded after CreateServiceToken, got %v", ctx.Err())
		}
		if res.RequeueAfter != serviceTokenCreateBackoffBase {
			t.Fatalf("RequeueAfter = %v, want %v", res.RequeueAfter, serviceTokenCreateBackoffBase)
		}
		var current v1alpha1.ServiceToken
		if err := world.kube.Get(context.Background(), world.request.NamespacedName, &current); err != nil {
			t.Fatal(err)
		}
		if controllerutil.ContainsFinalizer(&current, serviceTokenAttemptFinalizer) {
			t.Fatal("attempt finalizer survived tight-deadline ErrRateLimitWait rollback")
		}
		journals, err := serviceTokenJournalSecrets(context.Background(), world.kube, &current)
		if err != nil {
			t.Fatal(err)
		}
		if len(journals) != 0 {
			t.Fatalf("expected journal deleted after tight-deadline ErrRateLimitWait rollback, got %d", len(journals))
		}
	})

	t.Run("canceled_context_not_swallowed", func(t *testing.T) {
		clock := time.Date(2026, time.January, 2, 3, 4, 5, 0, time.UTC)
		ctx, cancel := context.WithCancel(context.Background())

		baseAPI := &serviceTokenFakeAPI{
			now:       func() time.Time { return clock },
			tokens:    make(map[string]flarecloudflare.ServiceToken),
			secrets:   make(map[string]string),
			createErr: fmt.Errorf("create: %w: %w", flarecloudflare.ErrRateLimitWait, context.Canceled),
		}
		api := &serviceTokenErrCallbackAPI{
			serviceTokenFakeAPI: baseAPI,
			onCreate: func() {
				cancel()
			},
		}
		// Wrap client so K8s writes honor ctx.Err() == context.Canceled (controller-runtime fake ignores ctx.Err() unless checked).
		world := newServiceTokenWorld(t, baseAPI, clock)
		canceledKube := &contextCheckingClient{Client: world.kube}
		world.reconciler.Client = canceledKube
		world.reconciler.APIReader = canceledKube
		world.reconciler.NewCloudflareClient = func(string, string) (flarecloudflare.AccessAPI, error) { return api, nil }

		_, err := world.reconciler.Reconcile(ctx, world.request)
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("expected context.Canceled not swallowed on shutdown, got %v", err)
		}
	})
}

type manualDeadlineContext struct {
	parent   context.Context
	deadline time.Time
	done     chan struct{}
	expired  atomic.Bool
	once     sync.Once
}

func (c *manualDeadlineContext) Deadline() (time.Time, bool) { return c.deadline, true }
func (c *manualDeadlineContext) Done() <-chan struct{}       { return c.done }
func (c *manualDeadlineContext) Err() error {
	if c.expired.Load() {
		return context.DeadlineExceeded
	}
	return nil
}
func (c *manualDeadlineContext) Value(key any) any { return c.parent.Value(key) }
func (c *manualDeadlineContext) expire() {
	c.expired.Store(true)
	c.once.Do(func() { close(c.done) })
}

type contextCheckingClient struct {
	client.Client
}

func (c *contextCheckingClient) Update(ctx context.Context, obj client.Object, opts ...client.UpdateOption) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	return c.Client.Update(ctx, obj, opts...)
}

func (c *contextCheckingClient) Delete(ctx context.Context, obj client.Object, opts ...client.DeleteOption) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	return c.Client.Delete(ctx, obj, opts...)
}

func (c *contextCheckingClient) Patch(ctx context.Context, obj client.Object, patch client.Patch, opts ...client.PatchOption) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	return c.Client.Patch(ctx, obj, patch, opts...)
}

func TestServiceTokenZoneRetiringReplacementErrRateLimitWaitRollsBack(t *testing.T) {
	ctx := context.Background()
	clock := time.Date(2026, time.January, 2, 3, 4, 5, 0, time.UTC)
	api := &serviceTokenFakeAPI{now: func() time.Time { return clock }, tokens: make(map[string]flarecloudflare.ServiceToken), secrets: make(map[string]string)}
	world := newZoneServiceTokenWorld(t, api, clock)
	faults := &serviceTokenFaultClient{Client: world.kube, credentialName: "token-credentials", failCredentialWriteAt: 1}
	world.restart(faults)

	if _, err := world.reconciler.Reconcile(ctx, world.request); err == nil {
		t.Fatal("reconcile unexpectedly succeeded while credential Secret write failed")
	}

	// Pass 2: enters retiring and deletes the stranded token.
	world.restart(nil)
	if _, err := world.reconciler.Reconcile(ctx, world.request); err != nil {
		t.Fatalf("retiring delete reconcile failed: %v", err)
	}

	// Pass 3: replacement CreateServiceToken hits ErrRateLimitWait -> must roll back cleanly (no RecoveryPending).
	api.createErr = fmt.Errorf("create: %w: rate: Wait(n=1) would exceed context deadline", flarecloudflare.ErrRateLimitWait)
	res, err := world.reconciler.Reconcile(ctx, world.request)
	if err != nil {
		t.Fatalf("replacement ErrRateLimitWait reconcile returned unexpected error: %v", err)
	}
	if res.RequeueAfter != serviceTokenCreateBackoffBase {
		t.Fatalf("RequeueAfter = %v, want %v", res.RequeueAfter, serviceTokenCreateBackoffBase)
	}
	var current v1alpha1.ServiceToken
	if err := world.kube.Get(ctx, world.request.NamespacedName, &current); err != nil {
		t.Fatal(err)
	}
	ready := serviceTokenCondition(current.Status.Conditions, "Ready")
	if ready == nil || ready.Reason != "RemoteError" {
		t.Fatalf("Ready condition = %#v, want RemoteError (not RecoveryPending)", ready)
	}
	journals, err := serviceTokenJournalSecrets(ctx, world.kube, &current)
	if err != nil {
		t.Fatal(err)
	}
	if len(journals) != 0 {
		t.Fatalf("expected 0 journals after replacement ErrRateLimitWait rollback, got %d", len(journals))
	}

	// Pass 4: after backoff clears, healthy reconcile creates replacement and reaches Ready.
	api.createErr = nil
	world.clock = clock.Add(serviceTokenCreateBackoffBase)
	if _, err := world.reconciler.Reconcile(ctx, world.request); err != nil {
		t.Fatalf("healthy recovery after zone replacement rollback failed: %v", err)
	}
	serviceTokenReady(ctx, t, world)
}
