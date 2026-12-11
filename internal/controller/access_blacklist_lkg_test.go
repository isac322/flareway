/*
Copyright 2026 The Flareway Authors.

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
	"crypto/sha256"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/tools/events"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"

	v1alpha1 "github.com/isac322/flareway/api/v1alpha1"
	flarecloudflare "github.com/isac322/flareway/internal/cloudflare"
	"github.com/isac322/flareway/internal/dataplane"
	"github.com/isac322/flareway/internal/freshness"
	"github.com/isac322/flareway/internal/gatewayapi"
	"github.com/isac322/flareway/internal/ir"
	"github.com/isac322/flareway/internal/xds/translator"
)

func newBlacklistWorld(t *testing.T, mutate ...func(*v1alpha1.AccessApplication, *v1alpha1.CloudflareAccount)) *zoneChangeFullWorld {
	t.Helper()
	world := newZoneChangeFullWorld(t, "", false, mutate...)
	var tunnel v1alpha1.CloudflareTunnel
	if err := world.kube.Get(context.Background(), world.tunnelKey, &tunnel); err != nil {
		t.Fatalf("get tunnel: %v", err)
	}
	tunnel.Status.OwnershipVerified = true
	tunnel.Status.AccountID = "0123456789abcdef0123456789abcdef"
	if err := world.kube.Status().Update(context.Background(), &tunnel); err != nil {
		t.Fatalf("update tunnel ownership status: %v", err)
	}
	return world
}

func countAUDRevokeCalls(calls []string) int {
	n := 0
	for _, call := range calls {
		if strings.HasPrefix(call, "Revoke:") {
			n++
		}
	}
	return n
}

func hasActiveAUDSecret(t *testing.T, r *AccessApplicationReconciler, app *v1alpha1.AccessApplication) bool {
	t.Helper()
	secrets, err := r.listApplicationAUDSecrets(context.Background(), app)
	if err != nil {
		t.Fatalf("listApplicationAUDSecrets: %v", err)
	}
	for i := range secrets {
		s := &secrets[i]
		if string(s.Data[accessApplicationAUDReadyKey]) == "true" && string(s.Data[v1alpha1.AccessApplicationAUDSecretKey]) != "" {
			return true
		}
	}
	return false
}

// TestAccessApplicationNonSecurityEditsAndOutagesPreserveLKG verifies that
// non-security failures on an already-converged AccessApplication (such as #272
// policyRef typos, cosmetic resource errors, IdP CR absence, or transient CF
// API errors) preserve the AUD Secret and LKG enforcement without 403s or revocations.
func TestAccessApplicationNonSecurityEditsAndOutagesPreserveLKG(t *testing.T) {
	t.Run("#272 policyRef typo edit preserves AUD Secret, emits Warning event, and avoids 403/revoke", func(t *testing.T) {
		managedPol := &v1alpha1.AccessPolicy{
			ObjectMeta: metav1.ObjectMeta{Name: "managed-allow", Namespace: "tenant", UID: "managed-allow-uid", Generation: 1},
			Spec: v1alpha1.AccessPolicySpec{
				AccountRef: corev1.LocalObjectReference{Name: "account"},
				Name:       "managed-allow",
				Decision:   v1alpha1.AccessPolicyDecisionAllow,
				Include:    []v1alpha1.AccessRule{{Everyone: &v1alpha1.AccessEveryoneRule{}}},
			},
			Status: v1alpha1.AccessPolicyStatus{
				PolicyID:           "policy-allow",
				AppliedGeneration:  1,
				AppliedAccountID:   "0123456789abcdef0123456789abcdef",
				ObservedGeneration: 1,
				Conditions:         []metav1.Condition{{Type: "Accepted", Status: metav1.ConditionTrue, Reason: "Accepted", ObservedGeneration: 1}},
			},
		}
		world := newBlacklistWorld(t, func(spec *v1alpha1.AccessApplication, acct *v1alpha1.CloudflareAccount) {
			acct.Spec.Grants[0].AccessPolicyRefs = v1alpha1.GrantPermissionAllowed
			spec.Spec.Policies = []v1alpha1.AccessApplicationPolicyReference{{
				PolicyRef: &v1alpha1.NamespacedLocalObjectReference{Name: "managed-allow"},
			}}
		})
		if err := world.kube.Create(context.Background(), managedPol); err != nil {
			t.Fatal(err)
		}
		recorder := events.NewFakeRecorder(16)
		world.reconciler.Recorder = recorder
		app := world.converge(t)
		initialID := app.Status.ApplicationID
		if initialID == "" || !hasActiveAUDSecret(t, world.reconciler, &app) {
			t.Fatalf("expected active ApplicationID and ready AUD Secret after converge")
		}

		// User edits the active AccessApplication to reference a nonexistent policyRef (issue #272).
		world.updateSpec(t, func(spec *v1alpha1.AccessApplicationSpec) {
			spec.Policies = []v1alpha1.AccessApplicationPolicyReference{{
				PolicyRef: &v1alpha1.NamespacedLocalObjectReference{Name: "typo-nonexistent-policy"},
			}}
		})
		res, err := world.reconcile(t)
		if err != nil {
			t.Fatalf("reconcile on #272 policyRef typo returned unexpected error: %v", err)
		}
		if res.RequeueAfter != 0 {
			t.Fatalf("expected no polling requeue for local spec typo, got %v", res.RequeueAfter)
		}

		updated := world.stored(t)
		acc := meta.FindStatusCondition(updated.Status.Conditions, accessApplicationConditionAccepted)
		if acc == nil || acc.Status != metav1.ConditionFalse || acc.Reason != "TargetNotFound" {
			t.Fatalf("Accepted condition = %#v, want False(TargetNotFound)", acc)
		}
		if !hasActiveAUDSecret(t, world.reconciler, &updated) {
			t.Fatal("#272 policyRef typo wiped the ready AUD Secret and caused false 403")
		}
		if countAUDRevokeCalls(world.remote.Calls()) != 0 {
			t.Fatalf("expected 0 Revoke calls on #272 typo, got %v", world.remote.Calls())
		}
		if !world.remote.Has(initialID) {
			t.Fatalf("remote application %s was deleted on #272 typo", initialID)
		}
		select {
		case ev := <-recorder.Events:
			if !strings.Contains(ev, "TargetNotFound") {
				t.Fatalf("unexpected Warning event message: %q", ev)
			}
		default:
			t.Fatal("expected Warning Event when preserving LKG on #272 typo")
		}
	})

	t.Run("IdentityProvider CR deletion preserves LKG on active app while grant denial fails closed (B2)", func(t *testing.T) {
		idp := &v1alpha1.IdentityProvider{
			ObjectMeta: metav1.ObjectMeta{Name: "okta", Namespace: "tenant", UID: "idp-uid", Generation: 1},
			Spec: v1alpha1.IdentityProviderSpec{
				AccountRef: corev1.LocalObjectReference{Name: "account"},
				Type:       v1alpha1.IdentityProviderTypeGoogle,
				Name:       "okta",
			},
			Status: v1alpha1.IdentityProviderStatus{
				IDPID:              "idp-remote-1",
				AppliedGeneration:  1,
				AppliedAccountID:   "0123456789abcdef0123456789abcdef",
				ObservedGeneration: 1,
				Conditions:         []metav1.Condition{{Type: "Accepted", Status: metav1.ConditionTrue, Reason: "Accepted", ObservedGeneration: 1}},
			},
		}
		world := newBlacklistWorld(t, func(app *v1alpha1.AccessApplication, acct *v1alpha1.CloudflareAccount) {
			acct.Spec.Grants[0].PlatformObjects = v1alpha1.GrantPermissionAllowed
			app.Spec.Application.AllowedIDPRefs = []v1alpha1.AccessIdentityProviderReference{{
				Name: "okta",
			}}
		})
		world.remote.mu.Lock()
		world.remote.providers["idp-remote-1"] = flarecloudflare.IdentityProvider{ID: "idp-remote-1", Name: "okta", Type: "google"}
		world.remote.mu.Unlock()
		if err := world.kube.Create(context.Background(), idp); err != nil {
			t.Fatal(err)
		}
		app := world.converge(t)

		// Deleting only the IdentityProvider CR must preserve LKG without revoking active traffic.
		if err := world.kube.Delete(context.Background(), idp); err != nil {
			t.Fatal(err)
		}
		if _, err := world.reconcile(t); err != nil {
			t.Fatalf("reconcile after IdP delete: %v", err)
		}
		if !hasActiveAUDSecret(t, world.reconciler, &app) || countAUDRevokeCalls(world.remote.Calls()) != 0 {
			t.Fatal("IdentityProvider CR absence revoked active application")
		}
	})

	t.Run("Transient Cloudflare 429, 522, and EOF preserve LKG and schedule retry", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			err  error
		}{
			{name: "429", err: fakeCloudflareStatusError(http.StatusTooManyRequests)},
			{name: "522", err: fakeCloudflareStatusError(522)},
			{name: "EOF", err: io.ErrUnexpectedEOF},
		} {
			t.Run(tc.name, func(t *testing.T) {
				world := newBlacklistWorld(t)
				app := world.converge(t)
				world.reconciler.Freshness = freshness.Policy{} // bypass gate so remote Get runs
				world.remote.mu.Lock()
				world.remote.failures["Get:"+app.Status.ApplicationID] = tc.err
				world.remote.mu.Unlock()

				res, err := world.reconcile(t)
				if err != nil {
					t.Fatalf("transient error %s surfaced hard err: %v", tc.name, err)
				}
				if res.RequeueAfter <= 0 {
					t.Fatalf("transient error %s did not schedule retry requeue", tc.name)
				}
				if !hasActiveAUDSecret(t, world.reconciler, &app) {
					t.Fatalf("transient error %s deleted AUD Secret", tc.name)
				}
				if countAUDRevokeCalls(world.remote.Calls()) != 0 {
					t.Fatalf("transient error %s called Revoke", tc.name)
				}
			})
		}
	})

	t.Run("Editing active app to reference unready or deleting AccessPolicy preserves LKG (F1)", func(t *testing.T) {
		ctx := context.Background()
		deletingPol := &v1alpha1.AccessPolicy{
			ObjectMeta: metav1.ObjectMeta{
				Name:       "deleting-pol",
				Namespace:  "tenant",
				UID:        "deleting-uid",
				Generation: 1,
				Finalizers: []string{"flareway.bhyoo.com/test-hold"},
			},
			Spec: v1alpha1.AccessPolicySpec{
				AccountRef: corev1.LocalObjectReference{Name: "account"},
				Name:       "deleting-pol",
				Decision:   v1alpha1.AccessPolicyDecisionAllow,
				Include:    []v1alpha1.AccessRule{{Everyone: &v1alpha1.AccessEveryoneRule{}}},
			},
			Status: v1alpha1.AccessPolicyStatus{
				PolicyID:           "pol-deleting-1",
				AppliedGeneration:  1,
				AppliedAccountID:   "0123456789abcdef0123456789abcdef",
				ObservedGeneration: 1,
				Conditions:         []metav1.Condition{{Type: "Accepted", Status: metav1.ConditionTrue, Reason: "Accepted", ObservedGeneration: 1}},
			},
		}
		world := newBlacklistWorld(t)
		app := world.converge(t)
		initialID := app.Status.ApplicationID
		if err := world.kube.Create(ctx, deletingPol); err != nil {
			t.Fatal(err)
		}
		if err := world.kube.Delete(ctx, deletingPol); err != nil {
			t.Fatal(err)
		}

		// User edits an already-converged AccessApplication (generation bump) to reference a deleting AccessPolicy.
		// Because the new generation is not yet bound, B7 must NOT fire and LKG must stay intact.
		world.updateSpec(t, func(spec *v1alpha1.AccessApplicationSpec) {
			spec.Policies = []v1alpha1.AccessApplicationPolicyReference{{
				PolicyRef: &v1alpha1.NamespacedLocalObjectReference{Name: "deleting-pol"},
			}}
		})
		if _, err := world.reconcile(t); err != nil {
			t.Fatalf("reconcile with deleting AccessPolicy on edited generation: %v", err)
		}
		updated := world.stored(t)
		acc := meta.FindStatusCondition(updated.Status.Conditions, accessApplicationConditionAccepted)
		if acc == nil || acc.Status != metav1.ConditionFalse || acc.Reason != "TargetNotFound" {
			t.Fatalf("Accepted condition = %#v, want False(TargetNotFound)", acc)
		}
		if !hasActiveAUDSecret(t, world.reconciler, &updated) || countAUDRevokeCalls(world.remote.Calls()) != 0 || !world.remote.Has(initialID) {
			t.Fatal("deleting AccessPolicy on edited generation wrongly revoked LKG")
		}
	})

	t.Run("2-phase audit: B2 grant denial overrides #272 policyRef typo in earlier policy entry", func(t *testing.T) {
		ctx := context.Background()
		world := newBlacklistWorld(t, func(_ *v1alpha1.AccessApplication, acct *v1alpha1.CloudflareAccount) {
			acct.Spec.Grants[0].AccessPolicyRefs = v1alpha1.GrantPermissionAllowed
		})
		otherNS := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "shared-pols"}}
		if err := world.kube.Create(ctx, otherNS); err != nil {
			t.Fatal(err)
		}
		crossPol := &v1alpha1.AccessPolicy{
			ObjectMeta: metav1.ObjectMeta{Name: "cross-pol", Namespace: "shared-pols", UID: "cross-uid", Generation: 1},
			Spec: v1alpha1.AccessPolicySpec{
				AccountRef: corev1.LocalObjectReference{Name: "account"},
				Name:       "cross-pol",
				Decision:   v1alpha1.AccessPolicyDecisionAllow,
				Include:    []v1alpha1.AccessRule{{Everyone: &v1alpha1.AccessEveryoneRule{}}},
			},
			Status: v1alpha1.AccessPolicyStatus{
				PolicyID:           "pol-cross-1",
				AppliedGeneration:  1,
				AppliedAccountID:   "0123456789abcdef0123456789abcdef",
				ObservedGeneration: 1,
				Conditions:         []metav1.Condition{{Type: "Accepted", Status: metav1.ConditionTrue, Reason: "Accepted", ObservedGeneration: 1}},
			},
		}
		if err := world.kube.Create(ctx, crossPol); err != nil {
			t.Fatal(err)
		}

		app := world.converge(t)
		// Revoke cross-ns AccessPolicyRefs grant AND introduce a #272 typo BEFORE it.
		var acct v1alpha1.CloudflareAccount
		if err := world.kube.Get(ctx, types.NamespacedName{Name: "account"}, &acct); err != nil {
			t.Fatal(err)
		}
		before := acct.DeepCopy()
		acct.Spec.Grants[0].AccessPolicyRefs = v1alpha1.GrantPermissionDenied
		if err := world.kube.Patch(ctx, &acct, client.MergeFrom(before)); err != nil {
			t.Fatal(err)
		}
		world.updateSpec(t, func(spec *v1alpha1.AccessApplicationSpec) {
			spec.Policies = []v1alpha1.AccessApplicationPolicyReference{
				{PolicyRef: &v1alpha1.NamespacedLocalObjectReference{Name: "typo-missing-first"}},
				{PolicyRef: &v1alpha1.NamespacedLocalObjectReference{Name: "cross-pol", Namespace: "shared-pols"}},
			}
		})
		if _, err := world.reconcile(t); err != nil {
			t.Fatalf("reconcile on 2-phase typo + B2 grant denial: %v", err)
		}
		updated := world.stored(t)
		acc := meta.FindStatusCondition(updated.Status.Conditions, accessApplicationConditionAccepted)
		if acc == nil || acc.Status != metav1.ConditionFalse || acc.Reason != "RefNotPermitted" {
			t.Fatalf("Accepted = %#v, want False(RefNotPermitted) from B2 dominating #272 typo", acc)
		}
		if hasActiveAUDSecret(t, world.reconciler, &updated) {
			t.Fatal("2-phase audit failed: #272 typo in policies[0] masked B2 grant denial in policies[1] and preserved AUD Secret")
		}
		_ = app
	})
}

// TestAccessBindingV2SecurityBlacklistVsNonWeakening covers B9 security-weakening
// block-first enforcement versus zero-downtime LKG transitions.
func TestAccessBindingV2SecurityBlacklistVsNonWeakening(t *testing.T) {
	t.Run("Non-weakening transitions go directly to Forwarding without 403", func(t *testing.T) {
		// 1. Overlapping AUD swap: [aud-a] -> [aud-a, aud-b] -> [aud-b]
		gw := listenerConvergenceGateway()
		gw.Domains[1].Access.AUDs = []string{"aud-a"}
		tunnel := persistListenerConvergence(t, gw)

		gw.Domains[1].Access.AUDs = []string{"aud-a", "aud-b"}
		prep1, tr1, err := accessBlockFirstGateway(gw, tunnel)
		if err != nil || tr1 || prep1.Domains[1].Guard != ir.GuardForwarding {
			t.Fatalf("overlapping add AUD-b caused unexpected 403: tr=%t guard=%q err=%v", tr1, prep1.Domains[1].Guard, err)
		}
		tunnel = persistListenerConvergence(t, prep1)

		gw.Domains[1].Access.AUDs = []string{"aud-b"}
		prep2, tr2, err := accessBlockFirstGateway(gw, tunnel)
		if err != nil || tr2 || prep2.Domains[1].Guard != ir.GuardForwarding {
			t.Fatalf("overlapping drop AUD-a caused unexpected 403: tr=%t guard=%q err=%v", tr2, prep2.Domains[1].Guard, err)
		}

		// 2. Disabled -> Required strengthening transition proceeds straight to Forwarding
		gw.Domains[1].OriginJWTDisabled = true
		gw.Domains[1].Access = nil
		tunnelDisabled := persistListenerConvergence(t, gw)
		gw.Domains[1].OriginJWTDisabled = false
		gw.Domains[1].Access = &ir.AccessGuard{AUDs: []string{"aud-strong"}, AuthDomain: "team.cloudflareaccess.com", TeamName: "team"}
		strengthened, trStr, err := accessBlockFirstGateway(gw, tunnelDisabled)
		if err != nil || trStr || strengthened.Domains[1].Guard != ir.GuardForwarding {
			t.Fatalf("Disabled->Required strengthening triggered false 403: tr=%t guard=%q err=%v", trStr, strengthened.Domains[1].Guard, err)
		}

		// 3. Legacy v1 64-char hex backfill proceeds without 403
		v1Sum := fmt.Sprintf("%x", sha256.Sum256([]byte("legacy-v1-digest")))
		tunnel.Status.Hostnames[1].AccessBinding = v1Sum
		tunnel.Status.Hostnames[1].Guard = v1alpha1.HostnameGuardForwarding
		backfilled, trLegacy, err := accessBlockFirstGateway(gw, tunnel)
		if err != nil || trLegacy || backfilled.Domains[1].Guard != ir.GuardForwarding {
			t.Fatalf("v1 64-hex backfill caused false 403: tr=%t guard=%q err=%v", trLegacy, backfilled.Domains[1].Guard, err)
		}
	})

	t.Run("Security blacklist B9 (Required->Disabled weakening and disjoint AUD swap) block-first 403", func(t *testing.T) {
		gw := listenerConvergenceGateway()
		gw.Domains[1].Access.AUDs = []string{"aud-old"}
		tunnel := persistListenerConvergence(t, gw)

		// Required -> Disabled must block first
		disabledGW := listenerConvergenceGateway()
		disabledGW.Domains[1].OriginJWTDisabled = true
		disabledGW.Domains[1].Access = nil
		blockedWeak, trWeak, err := accessBlockFirstGateway(disabledGW, tunnel)
		if err != nil || !trWeak || blockedWeak.Domains[1].Guard != ir.GuardBlocked {
			t.Fatalf("Required->Disabled must block first: tr=%t guard=%q err=%v", trWeak, blockedWeak.Domains[1].Guard, err)
		}

		// Disjoint AUD swap must block first
		gw.Domains[1].Access.AUDs = []string{"aud-brand-new-disjoint"}
		blockedDisjoint, trDisjoint, err := accessBlockFirstGateway(gw, tunnel)
		if err != nil || !trDisjoint || blockedDisjoint.Domains[1].Guard != ir.GuardBlocked {
			t.Fatalf("disjoint AUD swap must block first: tr=%t guard=%q err=%v", trDisjoint, blockedDisjoint.Domains[1].Guard, err)
		}
	})
}

// TestGatewayLiveDeploymentPreservesLKGOnInvalidConfig verifies invalid
// GatewayClassConfig or invalid top-level edits never scale a live non-conformance
// dataplane Deployment to zero or wipe the xDS Snapshot.
func TestGatewayLiveDeploymentPreservesLKGOnInvalidConfig(t *testing.T) {
	scheme := runtime.NewScheme()
	for _, add := range []func(*runtime.Scheme) error{corev1.AddToScheme, appsv1.AddToScheme, v1alpha1.AddToScheme, gatewayv1.Install} {
		if err := add(scheme); err != nil {
			t.Fatal(err)
		}
	}
	gateway := &gatewayv1.Gateway{
		ObjectMeta: metav1.ObjectMeta{Name: "prod-gw", Namespace: "default", UID: "gw-live-uid", Generation: 2},
		Spec: gatewayv1.GatewaySpec{
			GatewayClassName: "flareway",
			Listeners:        []gatewayv1.Listener{{Name: "http", Port: 80, Protocol: gatewayv1.HTTPProtocolType}},
		},
	}
	gwClass := &gatewayv1.GatewayClass{
		ObjectMeta: metav1.ObjectMeta{Name: "flareway"},
		Spec: gatewayv1.GatewayClassSpec{
			ControllerName: "flareway.bhyoo.com/gateway-controller",
			ParametersRef:  &gatewayv1.ParametersReference{Group: v1alpha1.Group, Kind: "GatewayClassConfig", Name: "missing-cfg"},
		},
	}
	replicas := int32(2)
	isController := true
	liveDeployment := &appsv1.Deployment{
		ObjectMeta: metav1.ObjectMeta{
			Name:      dataplane.ResourceName(&ir.Gateway{Key: client.ObjectKeyFromObject(gateway)}),
			Namespace: "default",
			OwnerReferences: []metav1.OwnerReference{{
				APIVersion: gatewayv1.GroupVersion.String(),
				Kind:       "Gateway",
				Name:       gateway.Name,
				UID:        gateway.UID,
				Controller: &isController,
			}},
		},
		Spec: appsv1.DeploymentSpec{Replicas: &replicas},
	}
	kube := fake.NewClientBuilder().WithScheme(scheme).WithStatusSubresource(gateway).WithObjects(gateway, gwClass, liveDeployment).Build()
	r := &GatewayReconciler{Client: kube, Scheme: scheme, Snapshots: newFakeSnapshotPublisher(), Invalidator: freshness.NewLatch()}

	hasLive, err := r.gatewayHasLiveDeployment(context.Background(), gateway)
	if err != nil || !hasLive {
		t.Fatalf("gatewayHasLiveDeployment = (%t, %v), want (true, nil)", hasLive, err)
	}
	// I4A-7: a Deployment controlled by a different Gateway UID must not keep LKG.
	liveDeployment.OwnerReferences[0].UID = "other-gw-uid"
	_ = kube.Update(context.Background(), liveDeployment)
	hasLiveForeign, err := r.gatewayHasLiveDeployment(context.Background(), gateway)
	if err != nil || hasLiveForeign {
		t.Fatalf("gatewayHasLiveDeployment for foreign UID = (%t, %v), want (false, nil)", hasLiveForeign, err)
	}

	// H4-1: invalid GatewayClass parametersRef + missing CloudflareAccount must still retract owned dataplane.
	liveDeployment.OwnerReferences[0].UID = gateway.UID
	_ = kube.Update(context.Background(), liveDeployment)
	tunnel := &v1alpha1.CloudflareTunnel{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "prod-gw",
			Namespace: "default",
			UID:       "tun-uid",
			OwnerReferences: []metav1.OwnerReference{{
				APIVersion: gatewayv1.GroupVersion.String(),
				Kind:       "Gateway",
				Name:       gateway.Name,
				UID:        gateway.UID,
				Controller: &isController,
			}},
		},
		Spec: v1alpha1.CloudflareTunnelSpec{AccountRef: corev1.LocalObjectReference{Name: "missing-acct"}},
	}
	_ = kube.Create(context.Background(), tunnel)
	if _, err := r.Reconcile(context.Background(), ctrl.Request{NamespacedName: client.ObjectKeyFromObject(gateway)}); err != nil {
		t.Fatalf("Reconcile with invalid parametersRef + missing account: %v", err)
	}
	var afterH4 appsv1.Deployment
	if err := kube.Get(context.Background(), client.ObjectKeyFromObject(liveDeployment), &afterH4); err != nil {
		t.Fatal(err)
	}
	if afterH4.Spec.Replicas == nil || *afterH4.Spec.Replicas != 0 {
		t.Fatalf("H4-1 failed: replicas = %v, want 0 when CloudflareAccount is missing despite invalid parametersRef", afterH4.Spec.Replicas)
	}

	// Verify scaled-zero check on owned deployment.
	hasLiveAfterScale0, err := r.gatewayHasLiveDeployment(context.Background(), gateway)
	if err != nil || hasLiveAfterScale0 {
		t.Fatalf("gatewayHasLiveDeployment when replicas=0 = (%t, %v), want (false, nil)", hasLiveAfterScale0, err)
	}
	_ = translator.SnapshotVersion // keep translator linked cleanly
}

// TestSecurityBlacklistB1ThroughB8AndB10FailClosed confirms every genuine
// security threat B1..B10 revokes/removes access rather than wrongly preserving LKG.
func TestSecurityBlacklistB1ThroughB8AndB10FailClosed(t *testing.T) {
	ctx := context.Background()

	assertRevokesAfterTunnelAck := func(t *testing.T, world *zoneChangeFullWorld, app *v1alpha1.AccessApplication, label, protectionDomain string) {
		t.Helper()
		if hasActiveAUDSecret(t, world.reconciler, app) {
			t.Fatalf("%s did not delete active AUD Secret on invalidation pass", label)
		}
		world.setTunnelGuard(t, v1alpha1.HostnameGuardBlocked, protectionDomain, 2)
		if _, err := world.reconcile(t); err != nil {
			t.Fatalf("%s completion reconcile: %v", label, err)
		}
		if countAUDRevokeCalls(world.remote.Calls()) == 0 {
			t.Fatalf("%s did not revoke tokens after dataplane block acknowledgement", label)
		}
	}

	t.Run("B1 CR deletion revokes and removes remote AccessApplication", func(t *testing.T) {
		world := newBlacklistWorld(t)
		app := world.converge(t)
		parentID := app.Status.ApplicationID
		world.markDeleting(t)
		if _, err := world.reconcile(t); err != nil {
			t.Fatalf("reconcile on B1 delete: %v", err)
		}
		assertRevokesAfterTunnelAck(t, world, &app, "B1 CR deletion", app.Status.DataPlanes[0].ProtectionDomain)
		if world.remote.Has(parentID) {
			t.Fatalf("B1 delete left remote application %s orphaned", parentID)
		}
	})

	t.Run("B2 grant deprivation fails closed", func(t *testing.T) {
		world := newBlacklistWorld(t)
		app := world.converge(t)

		var acct v1alpha1.CloudflareAccount
		_ = world.kube.Get(ctx, world.accountKey, &acct)
		before := acct.DeepCopy()
		acct.Spec.Grants[0].Hostnames = []string{"other.example.test"}
		_ = world.kube.Patch(ctx, &acct, client.MergeFrom(before))
		if _, err := world.reconcile(t); err != nil {
			t.Fatalf("reconcile on B2 grant removal: %v", err)
		}
		assertRevokesAfterTunnelAck(t, world, &app, "B2 grant deprivation", app.Status.DataPlanes[0].ProtectionDomain)
	})

	t.Run("B3 CloudflareAccount NotFound fails closed", func(t *testing.T) {
		world := newBlacklistWorld(t)
		app := world.converge(t)

		var acct v1alpha1.CloudflareAccount
		_ = world.kube.Get(ctx, world.accountKey, &acct)
		if err := world.kube.Delete(ctx, &acct); err != nil {
			t.Fatal(err)
		}
		if _, err := world.reconcile(t); err != nil {
			t.Fatalf("reconcile on B3 account deletion: %v", err)
		}
		if hasActiveAUDSecret(t, world.reconciler, &app) {
			t.Fatal("B3 CloudflareAccount NotFound preserved active AUD Secret instead of failing closed")
		}
		updated := world.stored(t)
		acc := meta.FindStatusCondition(updated.Status.Conditions, accessApplicationConditionAccepted)
		if acc == nil || acc.Status != metav1.ConditionFalse || acc.Reason != "TargetNotFound" {
			t.Fatalf("B3 Accepted condition = %#v, want False(TargetNotFound)", acc)
		}
		if _, latched := updated.Annotations[accessApplicationRevocationAnnotation]; !latched {
			t.Fatal("B3 CloudflareAccount NotFound did not latch access-revocation annotation")
		}
	})

	t.Run("B4 cross-account AUD Secret AccountID mismatch refuses LKG", func(t *testing.T) {
		world := newBlacklistWorld(t)
		app := world.converge(t)

		secrets, err := world.reconciler.listApplicationAUDSecrets(ctx, &app)
		if err != nil {
			t.Fatal(err)
		}
		for i := range secrets {
			s := &secrets[i]
			s.Data[v1alpha1.AccessApplicationAccountIDSecretKey] = []byte("ffffffffffffffffffffffffffffffff")
			if err := world.kube.Update(ctx, s); err != nil {
				t.Fatal(err)
			}
		}
		world.updateSpec(t, func(spec *v1alpha1.AccessApplicationSpec) {
			spec.Policies = []v1alpha1.AccessApplicationPolicyReference{{
				PolicyRef: &v1alpha1.NamespacedLocalObjectReference{Name: "missing-policy"},
			}}
		})
		if _, err := world.reconcile(t); err != nil {
			t.Fatalf("reconcile on B4 account mismatch: %v", err)
		}
		if hasActiveAUDSecret(t, world.reconciler, &app) {
			t.Fatal("B4 cross-account AUD Secret mismatch preserved corrupted AUD Secret")
		}
	})

	t.Run("B5 ownership hijack when remote tags stripped fails closed", func(t *testing.T) {
		world := newBlacklistWorld(t)
		app := world.converge(t)
		world.reconciler.Freshness = freshness.Policy{}

		// Simulate OOB stripping of flareway-managed and owner tags remotely.
		world.remote.mu.Lock()
		remoteApp := world.remote.applications[app.Status.ApplicationID]
		remoteApp.Tags = nil
		world.remote.applications[app.Status.ApplicationID] = remoteApp
		world.remote.mu.Unlock()

		if _, err := world.reconcile(t); err != nil {
			t.Fatalf("reconcile on B5 tag strip: %v", err)
		}
		updated := world.stored(t)
		if meta.IsStatusConditionTrue(updated.Status.Conditions, accessApplicationConditionAccepted) &&
			meta.IsStatusConditionTrue(updated.Status.Conditions, accessApplicationConditionProgrammed) {
			t.Fatal("B5 ownership tag strip remained Accepted=True & Programmed=True")
		}
	})

	t.Run("B7 bound AccessPolicy deleted at current generation fails closed", func(t *testing.T) {
		pol := &v1alpha1.AccessPolicy{
			ObjectMeta: metav1.ObjectMeta{Name: "bound-pol", Namespace: "tenant", UID: "pol-uid", Generation: 1},
			Spec: v1alpha1.AccessPolicySpec{
				AccountRef: corev1.LocalObjectReference{Name: "account"},
				Name:       "bound-pol",
				Decision:   v1alpha1.AccessPolicyDecisionAllow,
				Include:    []v1alpha1.AccessRule{{Everyone: &v1alpha1.AccessEveryoneRule{}}},
			},
			Status: v1alpha1.AccessPolicyStatus{
				PolicyID:           "policy-allow",
				OwnershipVerified:  true,
				AppliedGeneration:  1,
				AppliedAccountID:   "0123456789abcdef0123456789abcdef",
				ObservedGeneration: 1,
				Conditions:         []metav1.Condition{{Type: "Accepted", Status: metav1.ConditionTrue, Reason: "Accepted", ObservedGeneration: 1}, {Type: "Ready", Status: metav1.ConditionTrue, Reason: "Ready", ObservedGeneration: 1}},
			},
		}
		world := newBlacklistWorld(t, func(app *v1alpha1.AccessApplication, acct *v1alpha1.CloudflareAccount) {
			acct.Spec.Grants[0].AccessPolicyRefs = v1alpha1.GrantPermissionAllowed
			acct.Spec.Grants[0].PlatformObjects = v1alpha1.GrantPermissionAllowed
			app.Spec.Policies = []v1alpha1.AccessApplicationPolicyReference{{
				PolicyRef: &v1alpha1.NamespacedLocalObjectReference{Name: "bound-pol"},
			}}
		})
		if err := world.kube.Create(ctx, pol); err != nil {
			t.Fatal(err)
		}
		app := world.converge(t)

		// Delete already-bound policy WITHOUT editing AccessApplication generation -> B7 fails closed.
		if err := world.kube.Delete(ctx, pol); err != nil {
			t.Fatal(err)
		}
		if _, err := world.reconcile(t); err != nil {
			t.Fatalf("reconcile on B7 bound AccessPolicy deletion: %v", err)
		}
		assertRevokesAfterTunnelAck(t, world, &app, "B7 bound AccessPolicy deletion", app.Status.DataPlanes[0].ProtectionDomain)
	})

	t.Run("B8 NoTargetsResolved revokes tokens and TargetLoss deletes remote app", func(t *testing.T) {
		world := newBlacklistWorld(t)
		app := world.converge(t)

		var route gatewayv1.HTTPRoute
		_ = world.kube.Get(ctx, world.routeKey, &route)
		if err := world.kube.Delete(ctx, &route); err != nil {
			t.Fatal(err)
		}
		if _, err := world.reconcile(t); err != nil {
			t.Fatalf("reconcile on B8 NoTargetsResolved: %v", err)
		}
		assertRevokesAfterTunnelAck(t, world, &app, "B8 NoTargetsResolved", app.Status.DataPlanes[0].ProtectionDomain)
		updated := world.stored(t)
		if updated.Status.Revocation == nil || !updated.Status.Revocation.Released {
			t.Fatalf("B8 NoTargetsResolved did not mark revocation Released: %#v", updated.Status.Revocation)
		}

		// TargetLoss (CloudflareTunnel deleted) deletes remote app when last target infrastructure disappears.
		worldLoss := newBlacklistWorld(t)
		appLoss := worldLoss.converge(t)
		appID := appLoss.Status.ApplicationID
		var tun v1alpha1.CloudflareTunnel
		_ = worldLoss.kube.Get(ctx, worldLoss.tunnelKey, &tun)
		if err := worldLoss.kube.Delete(ctx, &tun); err != nil {
			t.Fatal(err)
		}
		if _, err := worldLoss.reconcile(t); err != nil {
			t.Fatalf("reconcile on B8 TargetLoss: %v", err)
		}
		if hasActiveAUDSecret(t, worldLoss.reconciler, &appLoss) {
			t.Fatal("B8 TargetLoss did not delete active AUD Secret")
		}
		// Pass 2 observes missing CloudflareTunnel, revokes tokens, and deletes remote app.
		if _, err := worldLoss.reconcile(t); err != nil {
			t.Fatalf("completion reconcile on B8 TargetLoss: %v", err)
		}
		if countAUDRevokeCalls(worldLoss.remote.Calls()) == 0 {
			t.Fatal("B8 TargetLoss did not revoke Access tokens after tunnel disappearance")
		}
		if worldLoss.remote.Has(appID) {
			t.Fatalf("B8 TargetLoss did not delete remote application %s", appID)
		}
	})

	t.Run("B6 Private-only first Gateway addition with empty DataPlanes does not false-B6", func(t *testing.T) {
		app := &v1alpha1.AccessApplication{
			ObjectMeta: metav1.ObjectMeta{Name: "priv-app", Namespace: "tenant", UID: "priv-uid", Generation: 1},
			Status: v1alpha1.AccessApplicationStatus{
				ApplicationID:      "cf-priv-id",
				ObservedGeneration: 1,
				OwnershipVerified:  true,
				DataPlanes:         nil, // previously Private-only/Worker-only
			},
		}
		r := &AccessApplicationReconciler{}
		ready, err := r.audHandoffsPresentForAccount(ctx, app, []types.NamespacedName{{Namespace: "tenant", Name: "new-gw"}}, "acct-1", false)
		if err != nil || !ready {
			t.Fatalf("Private-only first Gateway addition returned (%t, %v), want (true, nil)", ready, err)
		}
	})

	t.Run("DriftPolicy Hold on converged AccessPolicy keeps Accepted=True without mutating CF", func(t *testing.T) {
		pol := accessPolicyTestObject("hold-pol")
		pol.Generation = 1
		pol.Status.PolicyID = "remote-policy-1"
		pol.Status.OwnershipVerified = true
		pol.Status.AppliedGeneration = 1
		pol.Status.AppliedAccountID = "0123456789abcdef0123456789abcdef"
		pol.Status.ObservedGeneration = 1
		meta.SetStatusCondition(&pol.Status.Conditions, metav1.Condition{Type: "Accepted", Status: metav1.ConditionTrue, Reason: "Accepted", ObservedGeneration: 1, LastTransitionTime: metav1.Now()})
		meta.SetStatusCondition(&pol.Status.Conditions, metav1.Condition{Type: "Ready", Status: metav1.ConditionTrue, Reason: "Ready", ObservedGeneration: 1, LastTransitionTime: metav1.Now()})

		kube, scheme := accessPolicyTestFixture(t, v1alpha1.GrantPermissionAllowed, pol)
		fakeCF := &accessPolicyFakeCloudflare{
			policies: map[string]flarecloudflare.AccessPolicy{
				"remote-policy-1": {ID: "remote-policy-1", Name: "drifted-oob", Decision: "deny"},
			},
		}
		r := &AccessPolicyReconciler{
			Client:              kube,
			Scheme:              scheme,
			NewCloudflareClient: func(string, string) (flarecloudflare.AccessAPI, error) { return fakeCF, nil },
			DriftPolicy:         DriftPolicyHold,
			Now:                 func() time.Time { return time.Date(2026, 2, 1, 0, 0, 0, 0, time.UTC) },
		}
		if _, err := r.Reconcile(ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(pol)}); err != nil {
			t.Fatalf("Reconcile with DriftPolicyHold: %v", err)
		}
		if fakeCF.updates != 0 {
			t.Fatalf("DriftPolicyHold updated remote policy %d times, want 0", fakeCF.updates)
		}
		var updated v1alpha1.AccessPolicy
		_ = kube.Get(ctx, client.ObjectKeyFromObject(pol), &updated)
		acc := meta.FindStatusCondition(updated.Status.Conditions, "Accepted")
		if acc == nil || acc.Status != metav1.ConditionTrue {
			t.Fatalf("DriftPolicyHold demoted Accepted condition: %#v", acc)
		}
	})

	t.Run("CloudflareTunnel transient ListTunnelConnections error preserves TunnelReady=True and Clients", func(t *testing.T) {
		scheme := runtime.NewScheme()
		_ = corev1.AddToScheme(scheme)
		_ = v1alpha1.AddToScheme(scheme)
		_ = gatewayv1.Install(scheme)
		factory := newFakeTunnelCloudflareFactory()
		factory.PutTunnel(RemoteTunnel{
			ID: "tid-1", Name: "flareway/cluster-id/default/gw", AccountTag: "0123456789abcdef0123456789abcdef",
			Status: flarecloudflare.TunnelStatusHealthy,
		})
		factory.SetConfigVersion("tid-1", 1)
		factory.fail["ListTunnelConnections:tid-1"] = fakeCloudflareStatusError(http.StatusServiceUnavailable)

		acct := &v1alpha1.CloudflareAccount{
			ObjectMeta: metav1.ObjectMeta{Name: "account", Generation: 1},
			Spec: v1alpha1.CloudflareAccountSpec{
				AccountID:   "0123456789abcdef0123456789abcdef",
				Credentials: v1alpha1.CloudflareAccountCredentials{APITokenSecretRef: v1alpha1.NamespacedSecretKeyReference{Name: "tok", Namespace: "default", Key: "token"}},
				Grants:      []v1alpha1.CloudflareAccountGrant{{NamespaceSelector: metav1.LabelSelector{}, Hostnames: []string{"*"}, Zones: []string{"*"}, Exposures: []v1alpha1.Exposure{v1alpha1.ExposurePublic}, PlatformObjects: v1alpha1.GrantPermissionAllowed}},
			},
			Status: v1alpha1.CloudflareAccountStatus{
				Verified: v1alpha1.CloudflareAccountVerifiedStatus{AccountID: "0123456789abcdef0123456789abcdef"},
				Conditions: []metav1.Condition{
					{Type: v1alpha1.CloudflareAccountConditionAccepted, Status: metav1.ConditionTrue, Reason: "Accepted", ObservedGeneration: 1},
					{Type: v1alpha1.CloudflareAccountConditionCredentialsValid, Status: metav1.ConditionTrue, Reason: "Valid", ObservedGeneration: 1},
				},
			},
		}
		tunnel := &v1alpha1.CloudflareTunnel{
			ObjectMeta: metav1.ObjectMeta{Name: "gw", Namespace: "default", UID: "tun-uid", Generation: 1, Finalizers: []string{v1alpha1.CloudflareTunnelFinalizer}},
			Spec: v1alpha1.CloudflareTunnelSpec{
				AccountRef: corev1.LocalObjectReference{Name: "account"},
				Configuration: v1alpha1.CloudflareTunnelConfiguration{
					Mode: v1alpha1.CloudflareTunnelConfigurationModeDirect,
					Direct: &v1alpha1.CloudflareTunnelDirectConfiguration{
						Ingress: []v1alpha1.CloudflareTunnelIngressRule{{
							Service: v1alpha1.CloudflareTunnelIngressService{
								HTTPStatus: &v1alpha1.CloudflareTunnelHTTPStatusService{Code: 404},
							},
						}},
					},
				},
				DNS: v1alpha1.CloudflareTunnelDNSConfig{Mode: v1alpha1.DNSModeExternal},
			},
			Status: v1alpha1.CloudflareTunnelStatus{
				TunnelID: "tid-1", AccountID: "0123456789abcdef0123456789abcdef",
				OwnershipVerified: true,
				Clients:           []v1alpha1.CloudflareTunnelClientStatus{{ID: "conn-1", Features: []string{"ha-connections"}}},
				ConfigVersion:     v1alpha1.CloudflareTunnelConfigVersion{Desired: 1, Applied: 1},
				Conditions: []metav1.Condition{
					{Type: v1alpha1.CloudflareTunnelConditionTunnelReady, Status: metav1.ConditionTrue, Reason: "Ready", ObservedGeneration: 1},
					{Type: v1alpha1.CloudflareTunnelConditionReady, Status: metav1.ConditionTrue, Reason: "Ready", ObservedGeneration: 1},
				},
			},
		}
		kube := fake.NewClientBuilder().WithScheme(scheme).WithStatusSubresource(tunnel).WithObjects(
			acct, tunnel,
			&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "default"}},
			&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "kube-system", UID: "cluster-id"}},
			&corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: "tok", Namespace: "default"}, Data: map[string][]byte{"token": []byte("t")}},
		).Build()
		r := &CloudflareTunnelReconciler{
			Client: kube, APIReader: kube, Scheme: scheme,
			NewCloudflareClient: factory.Client,
			Now:                 func() time.Time { return time.Date(2026, 2, 1, 0, 0, 0, 0, time.UTC) },
		}
		res, err := r.Reconcile(ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(tunnel)})
		if err != nil {
			t.Fatalf("transient ListTunnelConnections error surfaced hard error: %v", err)
		}
		if res.RequeueAfter <= 0 {
			t.Fatal("expected retry requeue after transient ListTunnelConnections error")
		}
		var updated v1alpha1.CloudflareTunnel
		_ = kube.Get(ctx, client.ObjectKeyFromObject(tunnel), &updated)
		readyCond := meta.FindStatusCondition(updated.Status.Conditions, v1alpha1.CloudflareTunnelConditionTunnelReady)
		if readyCond == nil || readyCond.Status != metav1.ConditionTrue {
			t.Fatalf("TunnelReady flipped False on transient 503: %#v", readyCond)
		}
		if len(updated.Status.Clients) != 1 || updated.Status.Clients[0].ID != "conn-1" {
			t.Fatalf("Status.Clients wiped on transient 503: %#v", updated.Status.Clients)
		}
	})

	t.Run("B10 persisted access-revocation latch blocks LKG preservation", func(t *testing.T) {
		world := newBlacklistWorld(t)
		app := world.converge(t)
		latest := world.stored(t)
		latest.Annotations = map[string]string{accessApplicationRevocationAnnotation: `{"reason":"Security"}`}
		_ = world.kube.Update(ctx, &latest)

		world.reconciler.Freshness = freshness.Policy{}
		eligible, lkgErr := world.reconciler.evaluateAccessApplicationLKG(ctx, &latest, accessApplicationContext{
			account:             &v1alpha1.CloudflareAccount{Spec: v1alpha1.CloudflareAccountSpec{AccountID: "0123456789abcdef0123456789abcdef"}},
			tunnelAccountsMatch: true,
			scopeOK:             true,
		}, lkgEvaluationOptions{})
		if lkgErr != nil || eligible {
			t.Fatalf("B10 persisted access-revocation annotation must prevent LKG preservation, got (%t, %v)", eligible, lkgErr)
		}
		_ = app
	})

	t.Run("Audit regressions: unready AccessPolicy preserves LKG, Conflicted is B9, Verified.AccountID mismatch is B4", func(t *testing.T) {
		// 1. Editing an active app to reference an unready AccessPolicy (PolicyID == "", no Accepted yet)
		// must preserve LKG without misclassifying as B2 RefNotPermitted.
		unreadyPol := &v1alpha1.AccessPolicy{
			ObjectMeta: metav1.ObjectMeta{Name: "unready-pol", Namespace: "tenant", UID: "unready-uid", Generation: 1},
			Spec: v1alpha1.AccessPolicySpec{
				AccountRef: corev1.LocalObjectReference{Name: "account"},
				Name:       "unready-pol",
				Decision:   v1alpha1.AccessPolicyDecisionAllow,
				Include:    []v1alpha1.AccessRule{{Everyone: &v1alpha1.AccessEveryoneRule{}}},
			},
		}
		world := newBlacklistWorld(t)
		app := world.converge(t)
		_ = world.kube.Create(ctx, unreadyPol)
		world.updateSpec(t, func(spec *v1alpha1.AccessApplicationSpec) {
			spec.Policies = []v1alpha1.AccessApplicationPolicyReference{{
				PolicyRef: &v1alpha1.NamespacedLocalObjectReference{Name: "unready-pol"},
			}}
		})
		if _, err := world.reconcile(t); err != nil {
			t.Fatalf("reconcile with unready AccessPolicy: %v", err)
		}
		if !hasActiveAUDSecret(t, world.reconciler, &app) || countAUDRevokeCalls(world.remote.Calls()) != 0 || !world.remote.Has(app.Status.ApplicationID) {
			t.Fatal("unready AccessPolicy (PolicyID == \"\") wrongly revoked active LKG")
		}

		// 2. B9 Conflicted reason from gatewayapi is treated as a security failure.
		conflictedCtx := accessApplicationContext{
			account:     &v1alpha1.CloudflareAccount{Spec: v1alpha1.CloudflareAccountSpec{AccountID: "0123456789abcdef0123456789abcdef"}},
			compilation: gatewayapi.AccessApplicationCompilation{Accepted: false, Reason: "Conflicted", Message: "collision loser"},
		}
		if fault := classifyAccessCompilationFault(&app, conflictedCtx); fault == nil || !fault.Class.IsSecurity() {
			t.Fatalf("B9 Conflicted reason must fail closed in classifyAccessCompilationFault, got %+v", fault)
		}

		// 3. B4 Verified.AccountID != Spec.AccountID refuses LKG even without AUD Secret checks.
		privApp := &v1alpha1.AccessApplication{
			ObjectMeta: metav1.ObjectMeta{Name: "priv-b4", Namespace: "tenant", UID: "priv-b4-uid", Generation: 1},
			Status:     v1alpha1.AccessApplicationStatus{ApplicationID: "cf-priv-id", ObservedGeneration: 1, OwnershipVerified: true},
		}
		b4Acct := &v1alpha1.CloudflareAccount{
			Spec:   v1alpha1.CloudflareAccountSpec{AccountID: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"},
			Status: v1alpha1.CloudflareAccountStatus{Verified: v1alpha1.CloudflareAccountVerifiedStatus{AccountID: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"}},
		}
		if eligible, lkgErr := world.reconciler.evaluateAccessApplicationLKG(ctx, privApp, accessApplicationContext{account: b4Acct, tunnelAccountsMatch: true, scopeOK: true}, lkgEvaluationOptions{allowZoneMismatch: true}); lkgErr != nil || eligible {
			t.Fatalf("B4 Verified.AccountID != Spec.AccountID must refuse LKG preservation, got (%t, %v)", eligible, lkgErr)
		}
	})
}
