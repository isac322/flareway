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

	v1alpha1 "github.com/isac322/flareway/api/v1alpha1"
	flarecloudflare "github.com/isac322/flareway/internal/cloudflare"
)

const lostProxyEndpointID = "lost-app"

// checkpointWriteFault fails the next write of one verb on the ProxyEndpoint
// checkpoint Secret once it is armed.
type checkpointWriteFault struct {
	verb  string
	armed atomic.Bool
	fired atomic.Bool
}

func (f *checkpointWriteFault) fail(verb string, obj client.Object) error {
	if _, ok := obj.(*corev1.Secret); !ok || verb != f.verb || !f.armed.Load() || f.fired.Load() {
		return nil
	}
	if !strings.HasPrefix(obj.GetName(), "access-proxy-identity-") {
		return nil
	}
	f.fired.Store(true)
	return apierrors.NewServiceUnavailable("injected transient checkpoint write failure")
}

type lostProxyEndpointFixture struct {
	kube        client.Client
	reconciler  *AccessApplicationReconciler
	remote      *fakeAccessApplicationCloudflare
	application *v1alpha1.AccessApplication
	input       flarecloudflare.AccessApplicationInput
}

// newLostProxyEndpointFixture builds a managed ProxyEndpoint whose status and
// checkpoint are bound to an Access application that no longer exists remotely.
func newLostProxyEndpointFixture(t *testing.T, fault *checkpointWriteFault) lostProxyEndpointFixture {
	t.Helper()
	scheme := runtime.NewScheme()
	if err := corev1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	if err := v1alpha1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	application := &v1alpha1.AccessApplication{
		ObjectMeta: metav1.ObjectMeta{Name: "proxy", Namespace: "tenant", UID: types.UID("proxy-successor-uid")},
		Spec: v1alpha1.AccessApplicationSpec{
			Type:             v1alpha1.AccessApplicationTypeProxyEndpoint,
			ProxyEndpoint:    &v1alpha1.AccessProxyEndpointApplicationSpec{},
			ManagementPolicy: v1alpha1.ManagementPolicyManaged,
		},
		Status: v1alpha1.AccessApplicationStatus{
			ApplicationID: lostProxyEndpointID,
			Type:          v1alpha1.AccessApplicationTypeProxyEndpoint,
			Domain:        "proxy.example.test",
		},
	}
	builder := controllerfake.NewClientBuilder().WithScheme(scheme).WithObjects(application).WithStatusSubresource(application)
	if fault != nil {
		builder = builder.WithInterceptorFuncs(interceptor.Funcs{
			Create: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.CreateOption) error {
				if err := fault.fail("Create", obj); err != nil {
					return err
				}
				return c.Create(ctx, obj, opts...)
			},
			Patch: func(ctx context.Context, c client.WithWatch, obj client.Object, patch client.Patch, opts ...client.PatchOption) error {
				if err := fault.fail("Patch", obj); err != nil {
					return err
				}
				return c.Patch(ctx, obj, patch, opts...)
			},
			Delete: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.DeleteOption) error {
				if err := fault.fail("Delete", obj); err != nil {
					return err
				}
				return c.Delete(ctx, obj, opts...)
			},
		})
	}
	kube := builder.Build()
	reconciler := &AccessApplicationReconciler{Client: kube, Scheme: scheme}
	input := flarecloudflare.AccessApplicationInput{
		Type:   flarecloudflare.AccessApplicationTypeProxyEndpoint,
		Name:   "proxy-endpoint",
		Domain: "proxy.example.test",
	}
	if err := reconciler.persistProxyEndpointCheckpoint(context.Background(), application, proxyEndpointCheckpointFromInput(lostProxyEndpointID, input)); err != nil {
		t.Fatal(err)
	}
	return lostProxyEndpointFixture{
		kube:        kube,
		reconciler:  reconciler,
		remote:      newFakeAccessApplicationCloudflare(),
		application: application,
		input:       input,
	}
}

func (f lostProxyEndpointFixture) reconcile(ctx context.Context) (flarecloudflare.AccessApplication, error) {
	return f.reconciler.reconcileRemoteApplication(ctx, f.remote, flarecloudflare.AccessScope{}, f.application, f.input, "unused-owner-tag")
}

// requireReplacement asserts that the ProxyEndpoint converged on exactly one
// replacement and that the checkpoint binds it.
func (f lostProxyEndpointFixture) requireReplacement(ctx context.Context, t *testing.T, observed flarecloudflare.AccessApplication) {
	t.Helper()
	if observed.ID == "" || observed.ID == lostProxyEndpointID || !f.remote.Has(observed.ID) {
		t.Fatalf("replacement ProxyEndpoint = %#v, remote calls %#v", observed, f.remote.Calls())
	}
	if creates := countAccessCallsWithPrefix(f.remote.Calls(), "Create:"); creates != 1 {
		t.Fatalf("replacement issued %d creates: %#v", creates, f.remote.Calls())
	}
	if f.remote.ApplicationCount() != 1 {
		t.Fatalf("remote holds %d applications, want exactly the replacement", f.remote.ApplicationCount())
	}
	checkpoint := readProxyEndpointCheckpointForTest(ctx, t, f.kube, f.application)
	if checkpoint.ApplicationID != observed.ID || !proxyEndpointCheckpointMatchesInput(checkpoint, f.input) {
		t.Fatalf("checkpoint after replacement = %#v", checkpoint)
	}
}

// commitStatus mirrors the reconciler recording the converged ID in status.
func (f lostProxyEndpointFixture) commitStatus(ctx context.Context, t *testing.T, id string) {
	t.Helper()
	if err := f.reconciler.persistParentID(ctx, f.application, id); err != nil {
		t.Fatal(err)
	}
	f.application.Status.ApplicationID = id
}

func TestProxyEndpointReplacesLostApplicationAfterTransientCheckpointWriteFailure(t *testing.T) {
	for _, verb := range []string{"Create", "Patch", "Delete"} {
		t.Run(verb, func(t *testing.T) {
			ctx := context.Background()
			fault := &checkpointWriteFault{verb: verb}
			fixture := newLostProxyEndpointFixture(t, fault)
			fault.armed.Store(true)

			if _, err := fixture.reconcile(ctx); err == nil || !fault.fired.Load() {
				t.Fatalf("pass with an injected checkpoint %s failure: fired=%t, err=%v", verb, fault.fired.Load(), err)
			}
			observed, err := fixture.reconcile(ctx)
			if err != nil {
				t.Fatalf("retry after transient checkpoint %s failure: %v", verb, err)
			}
			fixture.requireReplacement(ctx, t, observed)

			fixture.commitStatus(ctx, t, observed.ID)
			again, err := fixture.reconcile(ctx)
			if err != nil || again.ID != observed.ID {
				t.Fatalf("steady pass after replacement = %#v, %v", again, err)
			}
			fixture.requireReplacement(ctx, t, again)
		})
	}
}

func TestProxyEndpointReplacesLostApplicationAfterTransientRemoteCreateFailure(t *testing.T) {
	ctx := context.Background()
	fixture := newLostProxyEndpointFixture(t, nil)
	fixture.remote.Fail("Create:proxy-endpoint", &cloudflaresdk.Error{StatusCode: http.StatusServiceUnavailable})
	if _, err := fixture.reconcile(ctx); err == nil {
		t.Fatal("pass with a failing remote create succeeded")
	}
	fixture.remote.ClearFailure("Create:proxy-endpoint")

	observed, err := fixture.reconcile(ctx)
	if err != nil {
		t.Fatalf("retry after transient remote create failure: %v", err)
	}
	if creates := countAccessCallsWithPrefix(fixture.remote.Calls(), "Create:"); creates != 2 {
		t.Fatalf("want one failed and one successful create, got %#v", fixture.remote.Calls())
	}
	if observed.ID == "" || observed.ID == lostProxyEndpointID || fixture.remote.ApplicationCount() != 1 {
		t.Fatalf("replacement ProxyEndpoint = %#v", observed)
	}
	checkpoint := readProxyEndpointCheckpointForTest(ctx, t, fixture.kube, fixture.application)
	if checkpoint.ApplicationID != observed.ID {
		t.Fatalf("checkpoint after replacement = %#v", checkpoint)
	}
}

func TestProxyEndpointRecoversAmbiguousReplacementCreateWithoutDuplicate(t *testing.T) {
	ctx := context.Background()
	fixture := newLostProxyEndpointFixture(t, nil)
	fixture.remote.AmbiguousCreates(1)
	if _, err := fixture.reconcile(ctx); err == nil {
		t.Fatal("pass with an ambiguous remote create succeeded")
	}

	observed, err := fixture.reconcile(ctx)
	if err != nil {
		t.Fatalf("retry after ambiguous replacement create: %v", err)
	}
	fixture.requireReplacement(ctx, t, observed)
}

func TestProxyEndpointToleratesStatusLagAfterReplacement(t *testing.T) {
	ctx := context.Background()
	fixture := newLostProxyEndpointFixture(t, nil)
	observed, err := fixture.reconcile(ctx)
	if err != nil {
		t.Fatal(err)
	}
	// The status write that records the replacement failed: status still
	// names the lost application while the checkpoint binds its successor.
	again, err := fixture.reconcile(ctx)
	if err != nil || again.ID != observed.ID {
		t.Fatalf("pass with lagging status = %#v, %v", again, err)
	}
	fixture.requireReplacement(ctx, t, again)
}

func TestProxyEndpointHealsObjectStrandedWithoutCheckpoint(t *testing.T) {
	ctx := context.Background()
	fixture := newLostProxyEndpointFixture(t, nil)
	// The state an earlier release left behind: the checkpoint was deleted
	// and only status still names the lost application.
	if err := fixture.reconciler.deleteProxyEndpointCheckpoint(ctx, fixture.application); err != nil {
		t.Fatal(err)
	}
	observed, err := fixture.reconcile(ctx)
	if err != nil {
		t.Fatalf("pass over a stranded ProxyEndpoint: %v", err)
	}
	fixture.requireReplacement(ctx, t, observed)
}

func TestProxyEndpointReplacesSuccessorLostBeforeStatusCaughtUp(t *testing.T) {
	ctx := context.Background()
	fixture := newLostProxyEndpointFixture(t, nil)
	first, err := fixture.reconcile(ctx)
	if err != nil {
		t.Fatal(err)
	}
	// Status still names the first lost application when the successor is
	// deleted too.
	if err := fixture.remote.DeleteAccessApplication(ctx, flarecloudflare.AccessScope{}, first.ID); err != nil {
		t.Fatal(err)
	}
	second, err := fixture.reconcile(ctx)
	if err != nil {
		t.Fatalf("pass after the successor was lost too: %v", err)
	}
	if second.ID == first.ID || second.ID == lostProxyEndpointID || fixture.remote.ApplicationCount() != 1 || !fixture.remote.Has(second.ID) {
		t.Fatalf("second replacement = %#v, calls %#v", second, fixture.remote.Calls())
	}
	if checkpoint := readProxyEndpointCheckpointForTest(ctx, t, fixture.kube, fixture.application); checkpoint.ApplicationID != second.ID {
		t.Fatalf("checkpoint after second replacement = %#v", checkpoint)
	}
}

func TestProxyEndpointReplacementStillRejectsExistingForeignStatus(t *testing.T) {
	ctx := context.Background()
	foreign := flarecloudflare.AccessApplication{ID: "foreign-app", Type: flarecloudflare.AccessApplicationTypeProxyEndpoint, Domain: "foreign.example.test"}
	requireForeignUntouched := func(t *testing.T, fixture lostProxyEndpointFixture) {
		t.Helper()
		calls := fixture.remote.Calls()
		if !fixture.remote.Has(foreign.ID) || containsAccessCall(calls, "Update:"+foreign.ID) || containsAccessCall(calls, "Delete:"+foreign.ID) {
			t.Fatalf("foreign status application was mutated: %#v", calls)
		}
	}

	t.Run("pending replacement", func(t *testing.T) {
		fixture := newLostProxyEndpointFixture(t, nil)
		fixture.remote.Fail("Create:proxy-endpoint", &cloudflaresdk.Error{StatusCode: http.StatusServiceUnavailable})
		if _, err := fixture.reconcile(ctx); err == nil {
			t.Fatal("pass with a failing remote create succeeded")
		}
		fixture.remote.ClearFailure("Create:proxy-endpoint")
		fixture.remote.Put(foreign)
		fixture.application.Status.ApplicationID = foreign.ID
		before := countAccessCallsWithPrefix(fixture.remote.Calls(), "Create:")
		if _, err := fixture.reconcile(ctx); err == nil || !strings.Contains(err.Error(), "ownership conflict") {
			t.Fatalf("foreign status over a pending replacement error = %v", err)
		}
		if err := fixture.reconciler.deleteManagedProxyEndpointApplicationWithFallback(ctx, fixture.remote, flarecloudflare.AccessScope{}, fixture.application, true); err == nil || !strings.Contains(err.Error(), "ownership conflict") {
			t.Fatalf("deletion with foreign status over a pending replacement error = %v", err)
		}
		if countAccessCallsWithPrefix(fixture.remote.Calls(), "Create:") != before {
			t.Fatalf("foreign status triggered a create: %#v", fixture.remote.Calls())
		}
		requireForeignUntouched(t, fixture)
	})

	t.Run("completed replacement", func(t *testing.T) {
		fixture := newLostProxyEndpointFixture(t, nil)
		observed, err := fixture.reconcile(ctx)
		if err != nil {
			t.Fatal(err)
		}
		fixture.remote.Put(foreign)
		fixture.application.Status.ApplicationID = foreign.ID
		if _, err := fixture.reconcile(ctx); err == nil || !strings.Contains(err.Error(), "ownership conflict") {
			t.Fatalf("foreign status over a completed replacement error = %v", err)
		}
		if err := fixture.reconciler.deleteManagedProxyEndpointApplicationWithFallback(ctx, fixture.remote, flarecloudflare.AccessScope{}, fixture.application, true); err == nil || !strings.Contains(err.Error(), "ownership conflict") {
			t.Fatalf("deletion with foreign status over a completed replacement error = %v", err)
		}
		if !fixture.remote.Has(observed.ID) {
			t.Fatalf("conflicting deletion removed the replacement: %#v", fixture.remote.Calls())
		}
		requireForeignUntouched(t, fixture)
	})
}

func TestProxyEndpointStatusLookupFailureFailsClosed(t *testing.T) {
	ctx := context.Background()
	fixture := newLostProxyEndpointFixture(t, nil)
	observed, err := fixture.reconcile(ctx)
	if err != nil {
		t.Fatal(err)
	}
	fixture.remote.Fail("Get:"+lostProxyEndpointID, &cloudflaresdk.Error{StatusCode: http.StatusServiceUnavailable})
	before := len(fixture.remote.Calls())
	if _, err := fixture.reconcile(ctx); err == nil {
		t.Fatal("pass with a failing status lookup succeeded")
	}
	if err := fixture.reconciler.deleteManagedProxyEndpointApplicationWithFallback(ctx, fixture.remote, flarecloudflare.AccessScope{}, fixture.application, true); err == nil {
		t.Fatal("deletion with a failing status lookup succeeded")
	}
	for _, call := range fixture.remote.Calls()[before:] {
		if call != "Get:"+lostProxyEndpointID {
			t.Fatalf("failing status lookup was followed by %q: %#v", call, fixture.remote.Calls())
		}
	}
	if !fixture.remote.Has(observed.ID) {
		t.Fatal("failing status lookup deleted the replacement")
	}
	if checkpoint := readProxyEndpointCheckpointForTest(ctx, t, fixture.kube, fixture.application); checkpoint.ApplicationID != observed.ID {
		t.Fatalf("failing status lookup changed the checkpoint: %#v", checkpoint)
	}
}

// replacementStates drives a lost ProxyEndpoint into each state a failed
// replacement can leave behind, with status still naming the lost application.
var replacementStates = []struct {
	name  string
	setup func(ctx context.Context, t *testing.T, fixture lostProxyEndpointFixture)
}{
	{name: "pending without remote successor", setup: func(ctx context.Context, t *testing.T, fixture lostProxyEndpointFixture) {
		fixture.remote.Fail("Create:proxy-endpoint", &cloudflaresdk.Error{StatusCode: http.StatusServiceUnavailable})
		if _, err := fixture.reconcile(ctx); err == nil {
			t.Fatal("pass with a failing remote create succeeded")
		}
	}},
	{name: "pending with ambiguous remote successor", setup: func(ctx context.Context, t *testing.T, fixture lostProxyEndpointFixture) {
		fixture.remote.AmbiguousCreates(1)
		if _, err := fixture.reconcile(ctx); err == nil {
			t.Fatal("pass with an ambiguous remote create succeeded")
		}
	}},
	{name: "completed with lagging status", setup: func(ctx context.Context, t *testing.T, fixture lostProxyEndpointFixture) {
		if _, err := fixture.reconcile(ctx); err != nil {
			t.Fatal(err)
		}
	}},
}

func TestProxyEndpointGrantedDeletionDuringReplacement(t *testing.T) {
	ctx := context.Background()
	for _, state := range replacementStates {
		t.Run(state.name, func(t *testing.T) {
			fixture := newLostProxyEndpointFixture(t, nil)
			state.setup(ctx, t, fixture)
			before := len(fixture.remote.Calls())
			if err := fixture.reconciler.deleteManagedProxyEndpointApplicationWithFallback(ctx, fixture.remote, flarecloudflare.AccessScope{}, fixture.application, true); err != nil {
				t.Fatalf("granted delete during replacement: %v", err)
			}
			if fixture.remote.ApplicationCount() != 0 {
				t.Fatalf("granted delete left the replacement behind: %#v", fixture.remote.Calls())
			}
			if lookups := countAccessCallsWithPrefix(fixture.remote.Calls()[before:], "Get:"+lostProxyEndpointID); lookups != 1 {
				t.Fatalf("granted delete looked up the stale status %d times: %#v", lookups, fixture.remote.Calls())
			}
		})
	}
}

func TestProxyEndpointGrantExemptCleanupRequiresMatchingStatus(t *testing.T) {
	ctx := context.Background()
	for _, state := range replacementStates {
		t.Run(state.name, func(t *testing.T) {
			fixture := newLostProxyEndpointFixture(t, nil)
			state.setup(ctx, t, fixture)
			remaining := fixture.remote.ApplicationCount()
			before := len(fixture.remote.Calls())
			if err := fixture.reconciler.deleteManagedProxyEndpointApplicationWithFallback(ctx, fixture.remote, flarecloudflare.AccessScope{}, fixture.application, false); err == nil || !strings.Contains(err.Error(), "ownership conflict") {
				t.Fatalf("grant-exempt delete with a mismatched status error = %v", err)
			}
			if ids, err := fixture.reconciler.verifiedAccessApplicationIDs(ctx, fixture.remote, flarecloudflare.AccessScope{}, fixture.application); err == nil || len(ids) != 0 {
				t.Fatalf("grant-exempt token revocation targets = %v, %v", ids, err)
			}
			if calls := fixture.remote.Calls()[before:]; len(calls) != 0 {
				t.Fatalf("grant-exempt cleanup with a mismatched status called Cloudflare: %#v", calls)
			}
			if fixture.remote.ApplicationCount() != remaining {
				t.Fatal("grant-exempt cleanup with a mismatched status deleted an application")
			}
		})
	}
}
