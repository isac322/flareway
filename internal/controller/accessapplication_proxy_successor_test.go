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
	"encoding/json"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"

	cloudflaresdk "github.com/cloudflare/cloudflare-go/v7"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	controllerfake "sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"

	v1alpha1 "github.com/isac322/flareway/api/v1alpha1"
	flarecloudflare "github.com/isac322/flareway/internal/cloudflare"
	"github.com/isac322/flareway/internal/ownership"
)

const (
	testProxyAccountID  = "test-account"
	lostProxyEndpointID = "lost-app"
	proxyZoneA          = "zone-a"
	proxyZoneB          = "zone-b"
)

// zonedAccessCloudflare keeps one fake per zone, so a lookup in the wrong
// zone returns 404 as Cloudflare does. The embedded fake is the account scope.
type zonedAccessCloudflare struct {
	*fakeAccessApplicationCloudflare
	zones map[string]*fakeAccessApplicationCloudflare
	// failCreates fails this many upcoming creates with a 503 before they
	// reach Cloudflare; the attempt name differs per attempt, so the fake's
	// per-operation failures cannot target it.
	failCreates atomic.Int32
}

func newZonedAccessCloudflare() *zonedAccessCloudflare {
	base := newFakeAccessApplicationCloudflare()
	return &zonedAccessCloudflare{fakeAccessApplicationCloudflare: base, zones: map[string]*fakeAccessApplicationCloudflare{
		"":         base,
		proxyZoneA: newFakeAccessApplicationCloudflare(),
		proxyZoneB: newFakeAccessApplicationCloudflare(),
	}}
}

func (z *zonedAccessCloudflare) in(zone string) *fakeAccessApplicationCloudflare {
	return z.zones[zone]
}

func (z *zonedAccessCloudflare) CreateAccessApplication(ctx context.Context, scope flarecloudflare.AccessScope, input flarecloudflare.AccessApplicationInput) (flarecloudflare.AccessApplicationCreateResult, error) {
	if z.failCreates.Load() > 0 {
		z.failCreates.Add(-1)
		return flarecloudflare.AccessApplicationCreateResult{}, &cloudflaresdk.Error{StatusCode: http.StatusServiceUnavailable}
	}
	return z.in(scope.ZoneID).CreateAccessApplication(ctx, scope, input)
}

func (z *zonedAccessCloudflare) UpdateAccessApplication(ctx context.Context, scope flarecloudflare.AccessScope, id string, input flarecloudflare.AccessApplicationInput) (flarecloudflare.AccessApplication, error) {
	return z.in(scope.ZoneID).UpdateAccessApplication(ctx, scope, id, input)
}

func (z *zonedAccessCloudflare) GetAccessApplication(ctx context.Context, scope flarecloudflare.AccessScope, id string) (flarecloudflare.AccessApplication, error) {
	return z.in(scope.ZoneID).GetAccessApplication(ctx, scope, id)
}

func (z *zonedAccessCloudflare) ListAccessApplications(ctx context.Context, scope flarecloudflare.AccessScope) ([]flarecloudflare.AccessApplication, error) {
	return z.in(scope.ZoneID).ListAccessApplications(ctx, scope)
}

func (z *zonedAccessCloudflare) RevokeAccessApplicationTokens(ctx context.Context, scope flarecloudflare.AccessScope, id string) error {
	fake := z.in(scope.ZoneID)
	if fake == nil {
		return &cloudflaresdk.Error{StatusCode: http.StatusNotFound}
	}
	if err := fake.RevokeAccessApplicationTokens(ctx, scope, id); err != nil {
		return err
	}
	if !fake.Has(id) {
		return &cloudflaresdk.Error{StatusCode: http.StatusNotFound}
	}
	return nil
}

func (z *zonedAccessCloudflare) DeleteAccessApplication(ctx context.Context, scope flarecloudflare.AccessScope, id string) error {
	return z.in(scope.ZoneID).DeleteAccessApplication(ctx, scope, id)
}

func (z *zonedAccessCloudflare) CreateAccessTag(ctx context.Context, name string) (flarecloudflare.AccessTag, error) {
	tag, err := z.fakeAccessApplicationCloudflare.CreateAccessTag(ctx, name)
	if err != nil {
		return tag, err
	}
	for zone, fake := range z.zones {
		if zone != "" {
			fake.PutTag(name)
		}
	}
	return tag, nil
}

// proxyFixture is a managed ProxyEndpoint AccessApplication with a fake API
// server and a zone-aware fake Cloudflare.
type proxyFixture struct {
	kube        client.Client
	reconciler  *AccessApplicationReconciler
	remote      *zonedAccessCloudflare
	application *v1alpha1.AccessApplication
	input       flarecloudflare.AccessApplicationInput
	accountID   string
	scope       flarecloudflare.AccessScope

	// failCheckpointWrite fails the checkpoint Secret write with this
	// 1-based ordinal (Create or Patch), once. Zero disables it.
	failCheckpointWrite atomic.Int32
	checkpointWrites    atomic.Int32
	keyUnavailable      atomic.Bool
}

func newProxyFixture(t *testing.T) *proxyFixture {
	t.Helper()
	scheme := runtime.NewScheme()
	if err := corev1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	if err := v1alpha1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	fixture := &proxyFixture{
		application: &v1alpha1.AccessApplication{
			ObjectMeta: metav1.ObjectMeta{Name: "proxy", Namespace: "tenant", UID: types.UID("proxy-uid")},
			Spec: v1alpha1.AccessApplicationSpec{
				Type:             v1alpha1.AccessApplicationTypeProxyEndpoint,
				ProxyEndpoint:    &v1alpha1.AccessProxyEndpointApplicationSpec{},
				ManagementPolicy: v1alpha1.ManagementPolicyManaged,
			},
		},
		input: flarecloudflare.AccessApplicationInput{
			Type:   flarecloudflare.AccessApplicationTypeProxyEndpoint,
			Name:   "proxy-endpoint",
			Domain: "proxy.example.test",
		},
		accountID: testProxyAccountID,
		remote:    newZonedAccessCloudflare(),
	}
	checkpointWrite := func(obj client.Object) error {
		if _, ok := obj.(*corev1.Secret); !ok || !strings.HasPrefix(obj.GetName(), "access-proxy-identity-") {
			return nil
		}
		if fixture.checkpointWrites.Add(1) == fixture.failCheckpointWrite.Load() {
			return apierrors.NewServiceUnavailable("injected transient checkpoint write failure")
		}
		return nil
	}
	fixture.kube = controllerfake.NewClientBuilder().WithScheme(scheme).WithObjects(fixture.application).WithStatusSubresource(fixture.application).
		WithInterceptorFuncs(interceptor.Funcs{
			Get: func(ctx context.Context, c client.WithWatch, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
				if key.Name == ownership.SecretName && fixture.keyUnavailable.Load() {
					return apierrors.NewServiceUnavailable("injected ownership key outage")
				}
				return c.Get(ctx, key, obj, opts...)
			},
			Create: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.CreateOption) error {
				if err := checkpointWrite(obj); err != nil {
					return err
				}
				return c.Create(ctx, obj, opts...)
			},
			Patch: func(ctx context.Context, c client.WithWatch, obj client.Object, patch client.Patch, opts ...client.PatchOption) error {
				if err := checkpointWrite(obj); err != nil {
					return err
				}
				return c.Patch(ctx, obj, patch, opts...)
			},
		}).Build()
	fixture.reconciler = &AccessApplicationReconciler{Client: fixture.kube, Scheme: scheme}
	return fixture
}

// newLostLegacyProxyFixture is the #233 state: a checkpoint written before
// checkpoints were signed and status both bind an application that Cloudflare
// has since deleted.
func newLostLegacyProxyFixture(t *testing.T) *proxyFixture {
	t.Helper()
	fixture := newProxyFixture(t)
	fixture.writeUnsignedCheckpoint(t, accessApplicationProxyCheckpoint{
		ApplicationID: lostProxyEndpointID,
		Type:          fixture.input.Type,
		Domain:        fixture.input.Domain,
	})
	fixture.setStatus(lostProxyEndpointID, "")
	return fixture
}

func (f *proxyFixture) setStatus(id, zone string) {
	f.application.Status.ApplicationID = id
	f.application.Status.ZoneID = zone
	f.application.Status.Type = v1alpha1.AccessApplicationTypeProxyEndpoint
	f.application.Status.Domain = f.input.Domain
}

// writeUnsignedCheckpoint stores a checkpoint the way releases before signing
// did, or the way a tenant with Secret write access could.
func (f *proxyFixture) writeUnsignedCheckpoint(t *testing.T, checkpoint accessApplicationProxyCheckpoint) {
	t.Helper()
	payload, err := json.Marshal(checkpoint)
	if err != nil {
		t.Fatal(err)
	}
	f.writeCheckpointData(t, map[string][]byte{accessApplicationProxyIdentityKey: payload})
}

func (f *proxyFixture) writeCheckpointData(t *testing.T, data map[string][]byte) {
	t.Helper()
	ctx := context.Background()
	secret := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: f.application.Namespace, Name: proxyEndpointCheckpointName(f.application.UID)}}
	if err := f.kube.Get(ctx, client.ObjectKeyFromObject(secret), secret); err == nil {
		secret.Data = data
		if err := f.kube.Update(ctx, secret); err != nil {
			t.Fatal(err)
		}
		return
	}
	if err := controllerutil.SetControllerReference(f.application, secret, f.reconciler.Scheme); err != nil {
		t.Fatal(err)
	}
	secret.Type = corev1.SecretTypeOpaque
	secret.Data = data
	if err := f.kube.Create(ctx, secret); err != nil {
		t.Fatal(err)
	}
}

func (f *proxyFixture) checkpointData(t *testing.T) map[string][]byte {
	t.Helper()
	var secret corev1.Secret
	if err := f.kube.Get(context.Background(), types.NamespacedName{Namespace: f.application.Namespace, Name: proxyEndpointCheckpointName(f.application.UID)}, &secret); err != nil {
		t.Fatal(err)
	}
	return secret.Data
}

func (f *proxyFixture) checkpoint(t *testing.T) *accessApplicationProxyCheckpoint {
	t.Helper()
	checkpoint, err := f.reconciler.proxyEndpointCheckpoint(context.Background(), f.application)
	if err != nil {
		t.Fatal(err)
	}
	return checkpoint
}

func (f *proxyFixture) signCheckpoint(t *testing.T, id, zone string) {
	t.Helper()
	checkpoint := proxyEndpointCheckpointFromInput(id, f.accountID, flarecloudflare.AccessScope{ZoneID: zone}, f.input)
	if err := f.reconciler.persistProxyEndpointCheckpoint(context.Background(), f.application, checkpoint); err != nil {
		t.Fatal(err)
	}
}

func (f *proxyFixture) putRemote(zone, id string) {
	f.remote.in(zone).Put(flarecloudflare.AccessApplication{
		ID: id, Type: f.input.Type, Name: f.input.Name, Domain: f.input.Domain,
	})
}

func (f *proxyFixture) reconcile(ctx context.Context) (flarecloudflare.AccessApplication, error) {
	return f.reconciler.reconcileRemoteApplication(ctx, f.remote, f.accountID, f.scope, f.application, f.input, "unused-owner-tag")
}

// converge reconciles and then records the result in status the way the
// controller does after reconcileRemoteApplication returns.
func (f *proxyFixture) converge(ctx context.Context, t *testing.T) flarecloudflare.AccessApplication {
	t.Helper()
	observed, err := f.reconcile(ctx)
	if err != nil {
		t.Fatalf("reconcile: %v (calls %#v)", err, f.remote.in(f.scope.ZoneID).Calls())
	}
	f.setStatus(observed.ID, f.scope.ZoneID)
	return observed
}

func (f *proxyFixture) deleteGranted(ctx context.Context) error {
	return f.reconciler.deleteManagedProxyEndpointApplicationWithFallback(ctx, f.remote, f.accountID, f.scope, f.application, true)
}

// requireBound asserts the zone holds exactly one application created by the
// controller and that an authenticated checkpoint binds it in that zone.
func (f *proxyFixture) requireBound(t *testing.T, observed flarecloudflare.AccessApplication, zone string) {
	t.Helper()
	remote := f.remote.in(zone)
	if observed.ID == "" || observed.ID == lostProxyEndpointID || !remote.Has(observed.ID) {
		t.Fatalf("bound application = %#v, remote calls %#v", observed, remote.Calls())
	}
	if observed.Name != f.input.Name {
		t.Fatalf("bound application kept its attempt name %q, want %q", observed.Name, f.input.Name)
	}
	if count := remote.ApplicationCount(); count != 1 {
		t.Fatalf("zone %q holds %d applications: %#v", zone, count, remote.Calls())
	}
	checkpoint := f.checkpoint(t)
	if checkpoint == nil || !checkpoint.authenticated || checkpoint.ApplicationID != observed.ID ||
		checkpoint.AccountID != f.accountID || checkpoint.ZoneID != zone {
		t.Fatalf("checkpoint = %#v, want an authenticated binding of %q in zone %q", checkpoint, observed.ID, zone)
	}
}

func TestProxyEndpointReplacesLostApplicationAfterTransientCheckpointWriteFailure(t *testing.T) {
	// The writes on the replacement path, in order: sign the legacy binding,
	// record the create intent over it, complete the intent.
	for ordinal, step := range []string{"sign legacy binding", "record create intent", "complete create intent"} {
		t.Run(step, func(t *testing.T) {
			ctx := context.Background()
			fixture := newLostLegacyProxyFixture(t)
			fixture.failCheckpointWrite.Store(fixture.checkpointWrites.Load() + int32(ordinal) + 1)
			if _, err := fixture.reconcile(ctx); err == nil {
				t.Fatalf("pass with a failing checkpoint write succeeded")
			}
			if checkpoint := fixture.checkpoint(t); checkpoint == nil {
				t.Fatal("a failed replacement step dropped the checkpoint")
			}
			observed := fixture.converge(ctx, t)
			fixture.requireBound(t, observed, "")
		})
	}
}

func TestProxyEndpointReplacesLostApplicationAfterTransientRemoteCreateFailure(t *testing.T) {
	ctx := context.Background()
	fixture := newLostLegacyProxyFixture(t)
	fixture.remote.failCreates.Store(1)
	if _, err := fixture.reconcile(ctx); err == nil {
		t.Fatal("pass with a failing remote create succeeded")
	}
	observed := fixture.converge(ctx, t)
	fixture.requireBound(t, observed, "")
}

func TestProxyEndpointRecoversAmbiguousReplacementCreateWithoutDuplicate(t *testing.T) {
	ctx := context.Background()
	fixture := newLostLegacyProxyFixture(t)
	fixture.remote.AmbiguousCreates(1)
	if _, err := fixture.reconcile(ctx); err == nil {
		t.Fatal("pass with an ambiguous remote create succeeded")
	}
	observed := fixture.converge(ctx, t)
	fixture.requireBound(t, observed, "")
}

func TestProxyEndpointHealsObjectStrandedWithoutCheckpoint(t *testing.T) {
	// The state earlier releases could leave behind: the checkpoint is gone
	// and only status still names the deleted application.
	ctx := context.Background()
	fixture := newProxyFixture(t)
	fixture.setStatus(lostProxyEndpointID, "")
	observed := fixture.converge(ctx, t)
	fixture.requireBound(t, observed, "")
}

func TestProxyEndpointStatusLookupFailureFailsClosed(t *testing.T) {
	ctx := context.Background()
	fixture := newProxyFixture(t)
	fixture.setStatus(lostProxyEndpointID, "")
	fixture.remote.Fail("Get:"+lostProxyEndpointID, &cloudflaresdk.Error{StatusCode: http.StatusServiceUnavailable})
	if _, err := fixture.reconcile(ctx); err == nil {
		t.Fatal("pass with a failing status lookup succeeded")
	}
	if fixture.checkpoint(t) != nil || countAccessCallsWithPrefix(fixture.remote.Calls(), "Create:") != 0 {
		t.Fatalf("failing status lookup wrote state: calls %#v", fixture.remote.Calls())
	}
}

func TestProxyEndpointSignedCheckpointToleratesStaleStatus(t *testing.T) {
	// A replacement whose status write had not landed: status still names the
	// lost application, and the signed checkpoint names its successor.
	ctx := context.Background()
	fixture := newProxyFixture(t)
	fixture.putRemote("", "successor")
	fixture.setStatus(lostProxyEndpointID, "")
	fixture.signCheckpoint(t, "successor", "")
	observed, err := fixture.reconcile(ctx)
	if err != nil || observed.ID != "successor" {
		t.Fatalf("reconcile over a stale status = %#v, %v", observed, err)
	}
	if countAccessCallsWithPrefix(fixture.remote.Calls(), "Create:") != 0 {
		t.Fatalf("stale status caused a create: %#v", fixture.remote.Calls())
	}
}

func TestProxyEndpointUnsignedCheckpointKeepsStrictRules(t *testing.T) {
	foreign := func(t *testing.T, fixture *proxyFixture) {
		t.Helper()
		fixture.putRemote("", "foreign-app")
		fixture.setStatus(lostProxyEndpointID, "")
	}
	cases := []struct {
		name  string
		write func(t *testing.T, fixture *proxyFixture)
	}{
		{name: "unsigned", write: func(t *testing.T, fixture *proxyFixture) {
			fixture.writeUnsignedCheckpoint(t, proxyEndpointCheckpointFromInput("foreign-app", testProxyAccountID, flarecloudflare.AccessScope{}, fixture.input))
		}},
		{name: "tampered", write: func(t *testing.T, fixture *proxyFixture) {
			fixture.signCheckpoint(t, lostProxyEndpointID, "")
			data := fixture.checkpointData(t)
			data[accessApplicationProxyIdentityKey] = []byte(strings.Replace(string(data[accessApplicationProxyIdentityKey]), lostProxyEndpointID, "foreign-app", 1))
			fixture.writeCheckpointData(t, data)
		}},
		{name: "replayed from another object", write: func(t *testing.T, fixture *proxyFixture) {
			key, err := fixture.reconciler.accessOwnershipKey(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			payload, err := json.Marshal(proxyEndpointCheckpointFromInput("foreign-app", testProxyAccountID, flarecloudflare.AccessScope{}, fixture.input))
			if err != nil {
				t.Fatal(err)
			}
			fixture.writeCheckpointData(t, map[string][]byte{
				accessApplicationProxyIdentityKey:  payload,
				accessApplicationProxySignatureKey: proxyEndpointCheckpointSignature(key, "other-uid", payload),
			})
		}},
		{name: "pending intent with status", write: func(t *testing.T, fixture *proxyFixture) {
			fixture.writeUnsignedCheckpoint(t, proxyEndpointCheckpointFromInput("", testProxyAccountID, flarecloudflare.AccessScope{}, fixture.input))
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			fixture := newProxyFixture(t)
			foreign(t, fixture)
			tc.write(t, fixture)
			before := fixture.checkpointData(t)
			if _, err := fixture.reconcile(ctx); err == nil || !strings.Contains(err.Error(), "ownership conflict") {
				t.Fatalf("reconcile over a %s checkpoint error = %v", tc.name, err)
			}
			if err := fixture.deleteGranted(ctx); err == nil || !strings.Contains(err.Error(), "ownership conflict") {
				t.Fatalf("delete over a %s checkpoint error = %v", tc.name, err)
			}
			if !fixture.remote.Has("foreign-app") || fixture.remote.ApplicationCount() != 1 {
				t.Fatalf("%s checkpoint changed remote state: %#v", tc.name, fixture.remote.Calls())
			}
			if after := fixture.checkpointData(t); string(after[accessApplicationProxyIdentityKey]) != string(before[accessApplicationProxyIdentityKey]) {
				t.Fatalf("%s checkpoint was rewritten: %s", tc.name, after[accessApplicationProxyIdentityKey])
			}
		})
	}
}

func TestProxyEndpointCleanupWaitsForOwnershipKey(t *testing.T) {
	// A signed pending intent whose create reached Cloudflare: during a key
	// outage the checkpoint cannot be verified, and cleanup must wait rather
	// than treat it as unsigned and release the finalizer.
	ctx := context.Background()
	fixture := newProxyFixture(t)
	fixture.remote.AmbiguousCreates(1)
	if _, err := fixture.reconcile(ctx); err == nil {
		t.Fatal("pass with an ambiguous remote create succeeded")
	}
	now := metav1.Now()
	fixture.application.DeletionTimestamp = &now
	fixture.keyUnavailable.Store(true)
	if err := fixture.deleteGranted(ctx); err == nil || !strings.Contains(err.Error(), "ownership key unavailable") {
		t.Fatalf("cleanup during a key outage error = %v", err)
	}
	if fixture.remote.ApplicationCount() != 1 {
		t.Fatalf("cleanup during a key outage changed remote state: %#v", fixture.remote.Calls())
	}
	fixture.keyUnavailable.Store(false)
	if err := fixture.deleteGranted(ctx); err != nil {
		t.Fatalf("cleanup after the key returned: %v", err)
	}
	if fixture.remote.ApplicationCount() != 0 {
		t.Fatalf("cleanup left the application behind: %#v", fixture.remote.Calls())
	}
}

func TestProxyEndpointFailsClosedWithoutOwnershipKey(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		name    string
		fixture func(t *testing.T) *proxyFixture
	}{
		{name: "lost legacy binding", fixture: newLostLegacyProxyFixture},
		{name: "first create", fixture: newProxyFixture},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fixture := tc.fixture(t)
			fixture.keyUnavailable.Store(true)
			writes := fixture.checkpointWrites.Load()
			if _, err := fixture.reconcile(ctx); err == nil || !strings.Contains(err.Error(), "ownership key unavailable") {
				t.Fatalf("reconcile without the ownership key error = %v", err)
			}
			if countAccessCallsWithPrefix(fixture.remote.Calls(), "Create:") != 0 || fixture.checkpointWrites.Load() != writes {
				t.Fatalf("reconcile without the ownership key wrote state: calls %#v, checkpoint writes %d", fixture.remote.Calls(), fixture.checkpointWrites.Load())
			}
			fixture.keyUnavailable.Store(false)
			observed := fixture.converge(ctx, t)
			fixture.requireBound(t, observed, "")
		})
	}
}

func TestProxyEndpointZoneChangeKeepsLiveBinding(t *testing.T) {
	// #238: a zone change must not forget a live application in the old zone.
	// Moving it would bypass the teardown order, so the binding stays and the
	// change reports an ownership conflict until spec.zone is restored or the
	// object is deleted, which then cleans up in the recorded zone.
	const old = "old-app"
	for _, tc := range []struct {
		name string
		bind func(t *testing.T, fixture *proxyFixture)
	}{
		{name: "signed checkpoint", bind: func(t *testing.T, fixture *proxyFixture) {
			fixture.setStatus(old, proxyZoneA)
			fixture.signCheckpoint(t, old, proxyZoneA)
		}},
		{name: "unsigned checkpoint with status in the old zone", bind: func(t *testing.T, fixture *proxyFixture) {
			fixture.writeUnsignedCheckpoint(t, accessApplicationProxyCheckpoint{ApplicationID: old, Type: fixture.input.Type, Domain: fixture.input.Domain})
			fixture.setStatus(old, proxyZoneA)
		}},
		{name: "status zone not yet recorded", bind: func(t *testing.T, fixture *proxyFixture) {
			fixture.writeUnsignedCheckpoint(t, accessApplicationProxyCheckpoint{ApplicationID: old, Type: fixture.input.Type, Domain: fixture.input.Domain})
			fixture.setStatus(old, "")
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			fixture := newProxyFixture(t)
			fixture.putRemote(proxyZoneA, old)
			tc.bind(t, fixture)
			fixture.scope = flarecloudflare.AccessScope{ZoneID: proxyZoneA}
			if tc.name == "status zone not yet recorded" {
				// The application was created in zone-a, and status
				// recorded its ID but not yet its zone.
				fixture.converge(ctx, t)
				if checkpoint := fixture.checkpoint(t); checkpoint.ZoneID != proxyZoneA || checkpoint.ApplicationID != old {
					t.Fatalf("legacy binding signed in the wrong zone: %#v", checkpoint)
				}
			}
			fixture.scope = flarecloudflare.AccessScope{ZoneID: proxyZoneB}
			if _, err := fixture.reconcile(ctx); err == nil || !strings.Contains(err.Error(), "ownership conflict") {
				t.Fatalf("zone change over a live application error = %v", err)
			}
			if !fixture.remote.in(proxyZoneA).Has(old) || len(fixture.remote.in(proxyZoneB).Calls()) != 0 {
				t.Fatalf("zone change reached Cloudflare: zone-a %#v, zone-b %#v", fixture.remote.in(proxyZoneA).Calls(), fixture.remote.in(proxyZoneB).Calls())
			}
			if checkpoint := fixture.checkpoint(t); checkpoint.ApplicationID != old || checkpoint.ZoneID != proxyZoneA {
				t.Fatalf("zone change dropped the binding: %#v", checkpoint)
			}
			if err := fixture.deleteGranted(ctx); err != nil {
				t.Fatalf("granted delete after a zone change: %v", err)
			}
			if fixture.remote.in(proxyZoneA).Has(old) {
				t.Fatalf("delete missed the recorded zone: %#v", fixture.remote.in(proxyZoneA).Calls())
			}
		})
	}
}

func TestProxyEndpointZoneChangeReplacesApplicationGoneFromOldZone(t *testing.T) {
	ctx := context.Background()
	fixture := newProxyFixture(t)
	fixture.setStatus("old-app", proxyZoneA)
	fixture.signCheckpoint(t, "old-app", proxyZoneA)
	fixture.scope = flarecloudflare.AccessScope{ZoneID: proxyZoneB}
	observed := fixture.converge(ctx, t)
	fixture.requireBound(t, observed, proxyZoneB)
}

func TestProxyEndpointRefusesReplayedSignedCheckpoint(t *testing.T) {
	ctx := context.Background()
	fixture := newProxyFixture(t)
	first := fixture.converge(ctx, t)
	replayed := fixture.checkpointData(t)
	if err := fixture.remote.DeleteAccessApplication(ctx, flarecloudflare.AccessScope{}, first.ID); err != nil {
		t.Fatal(err)
	}
	second := fixture.converge(ctx, t)
	fixture.writeCheckpointData(t, replayed)
	if _, err := fixture.reconcile(ctx); err == nil || !strings.Contains(err.Error(), "ownership conflict") {
		t.Fatalf("reconcile over a replayed checkpoint error = %v", err)
	}
	if err := fixture.deleteGranted(ctx); err == nil || !strings.Contains(err.Error(), "ownership conflict") {
		t.Fatalf("delete over a replayed checkpoint error = %v", err)
	}
	if !fixture.remote.Has(second.ID) || fixture.remote.ApplicationCount() != 1 {
		t.Fatalf("replayed checkpoint changed remote state: %#v", fixture.remote.Calls())
	}
}

func TestProxyEndpointUnverifiableCheckpointClaimsNothing(t *testing.T) {
	// Anyone who can write Secrets in the namespace can write an unsigned or
	// badly signed checkpoint. It must not let Flareway claim, update, or
	// delete the application it names, and cleanup keeps the finalizer.
	for _, tc := range []struct {
		name   string
		id     string
		forged bool
	}{
		{name: "pending intent", id: ""},
		{name: "completed binding", id: "victim"},
		{name: "pending intent with a forged signature", id: "", forged: true},
		{name: "completed binding with a forged signature", id: "victim", forged: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			fixture := newProxyFixture(t)
			fixture.putRemote("", "victim")
			// A signed write creates the ownership key, as a real cluster has.
			if _, err := fixture.reconciler.accessOwnershipKey(ctx); err != nil {
				t.Fatal(err)
			}
			record := accessApplicationProxyCheckpoint{ApplicationID: tc.id, Type: fixture.input.Type, Domain: fixture.input.Domain, AttemptName: "victim"}
			if tc.forged {
				record.AccountID = testProxyAccountID
				payload, err := json.Marshal(record)
				if err != nil {
					t.Fatal(err)
				}
				fixture.writeCheckpointData(t, map[string][]byte{
					accessApplicationProxyIdentityKey:  payload,
					accessApplicationProxySignatureKey: []byte(strings.Repeat("0", 64)),
				})
			} else {
				fixture.writeUnsignedCheckpoint(t, record)
			}
			fixture.input.Name = "renamed"
			if _, err := fixture.reconcile(ctx); err == nil || !strings.Contains(err.Error(), "ownership conflict") {
				t.Fatalf("reconcile over an unverifiable checkpoint error = %v", err)
			}
			if err := fixture.deleteGranted(ctx); err == nil || !strings.Contains(err.Error(), "ownership conflict") {
				t.Fatalf("granted delete over an unverifiable checkpoint error = %v", err)
			}
			if len(fixture.remote.Calls()) != 0 || !fixture.remote.Has("victim") {
				t.Fatalf("unverifiable checkpoint reached Cloudflare: %#v", fixture.remote.Calls())
			}
		})
	}
}

func TestProxyEndpointTamperedSignedCheckpointIsAConflict(t *testing.T) {
	// Status still agrees with the ID, but the recorded zone was edited. A
	// signature that no longer verifies must not fall back to the unsigned
	// rule, which would accept the record because status matches.
	ctx := context.Background()
	fixture := newProxyFixture(t)
	fixture.putRemote(proxyZoneA, "owned")
	fixture.setStatus("owned", proxyZoneA)
	fixture.signCheckpoint(t, "owned", proxyZoneA)
	data := fixture.checkpointData(t)
	data[accessApplicationProxyIdentityKey] = []byte(strings.Replace(string(data[accessApplicationProxyIdentityKey]), proxyZoneA, proxyZoneB, 1))
	fixture.writeCheckpointData(t, data)
	fixture.scope = flarecloudflare.AccessScope{ZoneID: proxyZoneA}
	if _, err := fixture.reconcile(ctx); err == nil || !strings.Contains(err.Error(), "does not verify") {
		t.Fatalf("reconcile over a tampered checkpoint error = %v", err)
	}
	if err := fixture.deleteGranted(ctx); err == nil || !strings.Contains(err.Error(), "does not verify") {
		t.Fatalf("delete over a tampered checkpoint error = %v", err)
	}
	if len(fixture.remote.in(proxyZoneA).Calls()) != 0 || len(fixture.remote.in(proxyZoneB).Calls()) != 0 {
		t.Fatalf("tampered checkpoint reached Cloudflare: zone-a %#v, zone-b %#v", fixture.remote.in(proxyZoneA).Calls(), fixture.remote.in(proxyZoneB).Calls())
	}
}

func TestProxyEndpointRecoveryClaimsOnlyItsOwnAttempt(t *testing.T) {
	// Another writer creates an application with the same type and domain
	// while a create intent is pending. Only the attempt-named application
	// may complete the intent.
	ctx := context.Background()
	fixture := newLostLegacyProxyFixture(t)
	fixture.remote.failCreates.Store(1)
	if _, err := fixture.reconcile(ctx); err == nil {
		t.Fatal("pass with a failing remote create succeeded")
	}
	intent := fixture.checkpoint(t)
	if intent.ApplicationID != "" || !strings.HasPrefix(intent.AttemptName, fixture.input.Name+" [") {
		t.Fatalf("pending intent = %#v", intent)
	}
	fixture.putRemote("", "intruder")
	observed := fixture.converge(ctx, t)
	if observed.ID == "intruder" || !fixture.remote.Has("intruder") || fixture.remote.ApplicationCount() != 2 {
		t.Fatalf("recovery claimed another writer's application: %#v, calls %#v", observed, fixture.remote.Calls())
	}
	if checkpoint := fixture.checkpoint(t); checkpoint.ApplicationID != observed.ID {
		t.Fatalf("checkpoint = %#v, want %q", checkpoint, observed.ID)
	}
}

func TestProxyEndpointCreateRenamesAttemptName(t *testing.T) {
	ctx := context.Background()
	fixture := newProxyFixture(t)
	fixture.remote.Fail("Update:access-app-1", &cloudflaresdk.Error{StatusCode: http.StatusServiceUnavailable})
	if _, err := fixture.reconcile(ctx); err == nil {
		t.Fatal("pass with a failing rename succeeded")
	}
	applications, err := fixture.remote.ListAccessApplications(ctx, flarecloudflare.AccessScope{})
	if err != nil || len(applications) != 1 || !strings.HasPrefix(applications[0].Name, fixture.input.Name+" [") {
		t.Fatalf("created application = %#v, %v", applications, err)
	}
	fixture.remote.ClearFailure("Update:access-app-1")
	observed := fixture.converge(ctx, t)
	fixture.requireBound(t, observed, "")
}

func TestProxyEndpointRevocationCoversPendingSuccessor(t *testing.T) {
	// The create reached Cloudflare but the intent never completed: the
	// attempt-named application already exists and must lose its sessions.
	ctx := context.Background()
	fixture := newProxyFixture(t)
	fixture.remote.AmbiguousCreates(1)
	if _, err := fixture.reconcile(ctx); err == nil {
		t.Fatal("pass with an ambiguous remote create succeeded")
	}
	if err := fixture.reconciler.revokeProxyEndpointCheckpointTokens(ctx, fixture.remote, fixture.accountID, fixture.application); err != nil {
		t.Fatalf("revoke: %v", err)
	}
	if !containsAccessCall(fixture.remote.Calls(), "Revoke:access-app-1") {
		t.Fatalf("revocation missed the pending successor: %#v", fixture.remote.Calls())
	}
}

func TestProxyEndpointUnknownLegacyZoneKeepsBinding(t *testing.T) {
	// Status recorded the ID but not the zone, and spec.zone changed before
	// the zone was recorded. The application is in neither the new zone nor
	// the account scope, so its zone is unknown and the binding stays.
	ctx := context.Background()
	fixture := newProxyFixture(t)
	fixture.putRemote(proxyZoneA, "old-app")
	fixture.writeUnsignedCheckpoint(t, accessApplicationProxyCheckpoint{ApplicationID: "old-app", Type: fixture.input.Type, Domain: fixture.input.Domain})
	fixture.setStatus("old-app", "")
	fixture.scope = flarecloudflare.AccessScope{ZoneID: proxyZoneB}
	if _, err := fixture.reconcile(ctx); err == nil || !strings.Contains(err.Error(), "without recording its zone") {
		t.Fatalf("reconcile with an unknown legacy zone error = %v", err)
	}
	if err := fixture.deleteGranted(ctx); err == nil || !strings.Contains(err.Error(), "without recording its zone") {
		t.Fatalf("delete with an unknown legacy zone error = %v", err)
	}
	if countAccessCallsWithPrefix(fixture.remote.in(proxyZoneB).Calls(), "Create:") != 0 || !fixture.remote.in(proxyZoneA).Has("old-app") {
		t.Fatalf("unknown legacy zone changed remote state: zone-b %#v", fixture.remote.in(proxyZoneB).Calls())
	}
	if checkpoint := fixture.checkpoint(t); checkpoint == nil || checkpoint.ApplicationID != "old-app" {
		t.Fatalf("unknown legacy zone dropped the binding: %#v", checkpoint)
	}
}

func TestProxyEndpointRevocationCoversCheckpointSuccessor(t *testing.T) {
	// The checkpoint names a successor in zone-a that status has not recorded
	// yet; revocation must reach it in its zone, not only status's ID.
	ctx := context.Background()
	fixture := newProxyFixture(t)
	fixture.putRemote(proxyZoneA, "successor")
	fixture.setStatus(lostProxyEndpointID, "")
	fixture.signCheckpoint(t, "successor", proxyZoneA)
	if err := fixture.reconciler.revokeProxyEndpointCheckpointTokens(ctx, fixture.remote, fixture.accountID, fixture.application); err != nil {
		t.Fatalf("revoke: %v", err)
	}
	if !containsAccessCall(fixture.remote.in(proxyZoneA).Calls(), "Revoke:successor") {
		t.Fatalf("revocation missed the checkpoint successor: %#v", fixture.remote.in(proxyZoneA).Calls())
	}
}

func TestProxyEndpointDeletesInTheRecordedZone(t *testing.T) {
	ctx := context.Background()
	fixture := newProxyFixture(t)
	fixture.putRemote(proxyZoneA, "owned")
	fixture.setStatus("owned", proxyZoneB)
	fixture.signCheckpoint(t, "owned", proxyZoneA)
	fixture.scope = flarecloudflare.AccessScope{ZoneID: proxyZoneB}
	if err := fixture.deleteGranted(ctx); err != nil {
		t.Fatalf("granted delete: %v", err)
	}
	if fixture.remote.in(proxyZoneA).Has("owned") || len(fixture.remote.in(proxyZoneB).Calls()) != 0 {
		t.Fatalf("delete missed the recorded zone: zone-a %#v, zone-b %#v", fixture.remote.in(proxyZoneA).Calls(), fixture.remote.in(proxyZoneB).Calls())
	}
}

func TestProxyEndpointAccountChangeFailsClosed(t *testing.T) {
	ctx := context.Background()
	fixture := newProxyFixture(t)
	fixture.putRemote("", "owned")
	fixture.signCheckpoint(t, "owned", "")
	fixture.setStatus("owned", "")
	fixture.accountID = "other-account"
	if _, err := fixture.reconcile(ctx); err == nil || !strings.Contains(err.Error(), "ownership conflict") {
		t.Fatalf("reconcile in another account error = %v", err)
	}
	if err := fixture.deleteGranted(ctx); err == nil || !strings.Contains(err.Error(), "ownership conflict") {
		t.Fatalf("delete in another account error = %v", err)
	}
	if len(fixture.remote.Calls()) != 0 || !fixture.remote.Has("owned") {
		t.Fatalf("account change reached Cloudflare: %#v", fixture.remote.Calls())
	}
}

// replacementStates leaves a lost ProxyEndpoint in each state a failed
// replacement can stop in.
var replacementStates = []struct {
	name         string
	hasSuccessor bool
	setup        func(ctx context.Context, t *testing.T, fixture *proxyFixture)
}{
	{name: "pending without remote successor", setup: func(ctx context.Context, t *testing.T, fixture *proxyFixture) {
		fixture.remote.failCreates.Store(1)
		if _, err := fixture.reconcile(ctx); err == nil {
			t.Fatal("pass with a failing remote create succeeded")
		}
	}},
	{name: "pending with ambiguous remote successor", hasSuccessor: true, setup: func(ctx context.Context, t *testing.T, fixture *proxyFixture) {
		fixture.remote.AmbiguousCreates(1)
		if _, err := fixture.reconcile(ctx); err == nil {
			t.Fatal("pass with an ambiguous remote create succeeded")
		}
	}},
	{name: "pending after a failed intent completion", hasSuccessor: true, setup: func(ctx context.Context, t *testing.T, fixture *proxyFixture) {
		fixture.failCheckpointWrite.Store(fixture.checkpointWrites.Load() + 3)
		if _, err := fixture.reconcile(ctx); err == nil {
			t.Fatal("pass with a failing checkpoint completion succeeded")
		}
	}},
}

func TestProxyEndpointGrantedDeletionDuringReplacement(t *testing.T) {
	ctx := context.Background()
	for _, state := range replacementStates {
		t.Run(state.name, func(t *testing.T) {
			fixture := newLostLegacyProxyFixture(t)
			state.setup(ctx, t, fixture)
			if err := fixture.deleteGranted(ctx); err != nil {
				t.Fatalf("granted delete during replacement: %v", err)
			}
			if fixture.remote.ApplicationCount() != 0 {
				t.Fatalf("granted delete left the replacement behind: %#v", fixture.remote.Calls())
			}
		})
	}
}

func TestProxyEndpointGrantedFinalizerKeepsOneDeletionTarget(t *testing.T) {
	ctx := context.Background()
	for _, state := range replacementStates {
		if !state.hasSuccessor {
			continue
		}
		t.Run(state.name, func(t *testing.T) {
			fixture := newLostLegacyProxyFixture(t)
			state.setup(ctx, t, fixture)
			applications, err := fixture.remote.ListAccessApplications(ctx, flarecloudflare.AccessScope{})
			if err != nil || len(applications) != 1 {
				t.Fatalf("remote successor = %#v, %v", applications, err)
			}
			successor := applications[0].ID
			now := metav1.Now()
			fixture.application.DeletionTimestamp = &now
			fixture.remote.Fail("Delete:"+successor, &cloudflaresdk.Error{StatusCode: http.StatusServiceUnavailable})
			if err := fixture.deleteGranted(ctx); err == nil {
				t.Fatal("finalizer pass with a failing remote delete succeeded")
			}
			fixture.remote.ClearFailure("Delete:" + successor)
			if err := fixture.deleteGranted(ctx); err != nil {
				t.Fatalf("finalizer retry after a failed remote delete: %v", err)
			}
			// The finalizer patch failed after the delete; meanwhile another
			// application matching the intent appeared. The retry must not
			// pick it up as a new target.
			fixture.putRemote("", "unrelated-match")
			if err := fixture.deleteGranted(ctx); err != nil {
				t.Fatalf("finalizer retry after a completed delete: %v", err)
			}
			if fixture.remote.Has(successor) || !fixture.remote.Has("unrelated-match") {
				t.Fatalf("finalizer deleted the wrong target: %#v", fixture.remote.Calls())
			}
		})
	}
}

func TestProxyEndpointStatusOnlyCleanupRetriesAfterGrantRevoked(t *testing.T) {
	// Status alone names the application (no checkpoint, as on v0.6.1). A
	// granted delete that fails at Cloudflare must leave a binding that
	// grant-exempt cleanup can finish after the grant is revoked.
	ctx := context.Background()
	fixture := newProxyFixture(t)
	fixture.putRemote(proxyZoneA, "owned")
	fixture.setStatus("owned", proxyZoneA)
	fixture.scope = flarecloudflare.AccessScope{ZoneID: proxyZoneA}
	fixture.remote.in(proxyZoneA).Fail("Delete:owned", &cloudflaresdk.Error{StatusCode: http.StatusServiceUnavailable})
	if err := fixture.deleteGranted(ctx); err == nil {
		t.Fatal("granted delete with a failing remote delete succeeded")
	}
	fixture.remote.in(proxyZoneA).ClearFailure("Delete:owned")
	if checkpoint := fixture.checkpoint(t); checkpoint == nil || !checkpoint.authenticated || checkpoint.ApplicationID != "owned" || checkpoint.ZoneID != proxyZoneA {
		t.Fatalf("verified status-only binding was not kept: %#v", checkpoint)
	}
	if err := fixture.reconciler.deleteManagedProxyEndpointApplicationWithFallback(ctx, fixture.remote, fixture.accountID, fixture.scope, fixture.application, false); err != nil {
		t.Fatalf("grant-exempt retry: %v", err)
	}
	if fixture.remote.in(proxyZoneA).Has("owned") {
		t.Fatalf("grant-exempt retry left the application behind: %#v", fixture.remote.in(proxyZoneA).Calls())
	}
}

func TestProxyEndpointStatusOnlyFinalizerKeepsConfirmedAbsence(t *testing.T) {
	// Status alone names an application already gone from its recorded zone.
	// While finalizing, the granted pass must keep that binding so a retry
	// after a failed finalizer patch and a revoked grant still completes.
	ctx := context.Background()
	fixture := newProxyFixture(t)
	fixture.setStatus("gone", proxyZoneA)
	fixture.scope = flarecloudflare.AccessScope{ZoneID: proxyZoneA}
	now := metav1.Now()
	fixture.application.DeletionTimestamp = &now
	if err := fixture.deleteGranted(ctx); err != nil {
		t.Fatalf("granted delete of an absent application: %v", err)
	}
	if checkpoint := fixture.checkpoint(t); checkpoint == nil || !checkpoint.authenticated || checkpoint.ApplicationID != "gone" || checkpoint.ZoneID != proxyZoneA {
		t.Fatalf("confirmed absence left no binding: %#v", checkpoint)
	}
	if err := fixture.reconciler.deleteManagedProxyEndpointApplicationWithFallback(ctx, fixture.remote, fixture.accountID, fixture.scope, fixture.application, false); err != nil {
		t.Fatalf("grant-exempt retry: %v", err)
	}
}

func TestProxyEndpointGrantExemptCleanupTrustsSignedCheckpointOnly(t *testing.T) {
	ctx := context.Background()
	t.Run("signed checkpoint in its own zone", func(t *testing.T) {
		fixture := newProxyFixture(t)
		fixture.putRemote(proxyZoneA, "owned")
		fixture.setStatus(lostProxyEndpointID, proxyZoneB)
		fixture.signCheckpoint(t, "owned", proxyZoneA)
		ids, scope, err := fixture.reconciler.verifiedAccessApplicationIDs(ctx, fixture.remote, fixture.accountID, flarecloudflare.AccessScope{ZoneID: proxyZoneB}, fixture.application)
		if err != nil || len(ids) != 1 || ids[0] != "owned" || scope.ZoneID != proxyZoneA {
			t.Fatalf("grant-exempt targets = %v in %#v, %v", ids, scope, err)
		}
	})
	t.Run("signed pending intent", func(t *testing.T) {
		fixture := newProxyFixture(t)
		fixture.remote.AmbiguousCreates(1)
		if _, err := fixture.reconcile(ctx); err == nil {
			t.Fatal("pass with an ambiguous remote create succeeded")
		}
		before := len(fixture.remote.Calls())
		if ids, _, err := fixture.reconciler.verifiedAccessApplicationIDs(ctx, fixture.remote, fixture.accountID, flarecloudflare.AccessScope{}, fixture.application); err == nil || len(ids) != 0 {
			t.Fatalf("grant-exempt cleanup acted on a pending intent: %v, %v", ids, err)
		}
		if calls := fixture.remote.Calls()[before:]; len(calls) != 0 {
			t.Fatalf("grant-exempt cleanup reached Cloudflare: %#v", calls)
		}
	})
	t.Run("unsigned checkpoint with a mismatched status", func(t *testing.T) {
		fixture := newProxyFixture(t)
		fixture.putRemote("", "owned")
		fixture.writeUnsignedCheckpoint(t, proxyEndpointCheckpointFromInput("owned", testProxyAccountID, flarecloudflare.AccessScope{}, fixture.input))
		fixture.setStatus(lostProxyEndpointID, "")
		if ids, _, err := fixture.reconciler.verifiedAccessApplicationIDs(ctx, fixture.remote, fixture.accountID, flarecloudflare.AccessScope{}, fixture.application); err == nil || len(ids) != 0 {
			t.Fatalf("grant-exempt cleanup trusted an unsigned checkpoint: %v, %v", ids, err)
		}
		if len(fixture.remote.Calls()) != 0 {
			t.Fatalf("grant-exempt cleanup reached Cloudflare: %#v", fixture.remote.Calls())
		}
	})
}

func TestProxyEndpointSteadyStateWritesNoCheckpoint(t *testing.T) {
	ctx := context.Background()
	fixture := newProxyFixture(t)
	fixture.converge(ctx, t)
	writes := fixture.checkpointWrites.Load()
	fixture.converge(ctx, t)
	if got := fixture.checkpointWrites.Load(); got != writes {
		t.Fatalf("converged pass wrote the checkpoint %d times", got-writes)
	}
}

func TestProxyEndpointPendingReplacementKeepsCheckpointWhenSpecChanges(t *testing.T) {
	ctx := context.Background()
	fixture := newLostLegacyProxyFixture(t)
	fixture.remote.AmbiguousCreates(1)
	if _, err := fixture.reconcile(ctx); err == nil {
		t.Fatal("pass with an ambiguous remote create succeeded")
	}
	before := fixture.checkpoint(t)
	fixture.input.Domain = "changed.example.test"
	if _, err := fixture.reconcile(ctx); err == nil || !strings.Contains(err.Error(), "ownership conflict") {
		t.Fatalf("spec change over a pending replacement error = %v", err)
	}
	if after := fixture.checkpoint(t); after.ApplicationID != "" || after.Domain != before.Domain {
		t.Fatalf("spec change rewrote the pending checkpoint: %#v", after)
	}
	if countAccessCallsWithPrefix(fixture.remote.Calls(), "Create:") != 1 || fixture.remote.ApplicationCount() != 1 {
		t.Fatalf("spec change dropped or duplicated the successor: %#v", fixture.remote.Calls())
	}
}
