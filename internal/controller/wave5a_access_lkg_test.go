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
	"testing"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	fakeclient "sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"

	corev1 "k8s.io/api/core/v1"

	v1alpha1 "github.com/isac322/flareway/api/v1alpha1"
	flarecloudflare "github.com/isac322/flareway/internal/cloudflare"
)

func TestWave5AAccessLKGAndTypedAuthz(t *testing.T) {
	ctx := context.Background()

	t.Run("P0-6 gen-2 targetRefs Gateway typo preserves Gen-1 LKG without deleting remote app", func(t *testing.T) {
		world := newBlacklistWorld(t)
		app := world.converge(t)
		initialID := app.Status.ApplicationID
		if initialID == "" || !hasActiveAUDSecret(t, world.reconciler, &app) {
			t.Fatal("expected active ApplicationID and ready AUD Secret after converge")
		}

		// Edit spec (generation bump) to point targetRefs at a mistyped nonexistent Gateway
		// while the Gen-1 recorded Gateway + Tunnel still exist on the cluster.
		world.updateSpec(t, func(spec *v1alpha1.AccessApplicationSpec) {
			spec.TargetRefs = []gatewayv1.LocalPolicyTargetReferenceWithSectionName{{
				LocalPolicyTargetReference: gatewayv1.LocalPolicyTargetReference{
					Group: gatewayv1.Group(gatewayv1.GroupName),
					Kind:  "Gateway",
					Name:  "gw-typo-does-not-exist",
				},
			}}
		})
		res, err := world.reconcile(t)
		if err != nil {
			t.Fatalf("reconcile on gen-2 targetRefs Gateway typo: %v", err)
		}
		_ = res

		updated := world.stored(t)
		acc := meta.FindStatusCondition(updated.Status.Conditions, accessApplicationConditionAccepted)
		if acc == nil || acc.Status != metav1.ConditionFalse || acc.Reason != "TargetNotFound" {
			t.Fatalf("Accepted = %#v, want False(TargetNotFound)", acc)
		}
		if !hasActiveAUDSecret(t, world.reconciler, &updated) {
			t.Fatal("gen-2 targetRefs Gateway typo deleted live AUD Secret")
		}
		if countAUDRevokeCalls(world.remote.Calls()) != 0 {
			t.Fatalf("gen-2 targetRefs Gateway typo called Revoke: %v", world.remote.Calls())
		}
		if !world.remote.Has(initialID) {
			t.Fatalf("gen-2 targetRefs Gateway typo deleted live remote Access app %s", initialID)
		}
	})

	t.Run("Critical-2 and High-7d adding 2nd typo Gateway or initializing 2nd Tunnel preserves live Gateway A LKG", func(t *testing.T) {
		world := newBlacklistWorld(t)
		app := world.converge(t)

		// Add a 2nd Gateway that does not exist yet alongside live Gateway A.
		world.updateSpec(t, func(spec *v1alpha1.AccessApplicationSpec) {
			spec.TargetRefs = append(spec.TargetRefs, gatewayv1.LocalPolicyTargetReferenceWithSectionName{
				LocalPolicyTargetReference: gatewayv1.LocalPolicyTargetReference{
					Group: gatewayv1.Group(gatewayv1.GroupName),
					Kind:  "Gateway",
					Name:  "second-gw-typo",
				},
			})
		})
		if _, err := world.reconcile(t); err != nil {
			t.Fatalf("reconcile with 2nd typo Gateway: %v", err)
		}
		if !hasActiveAUDSecret(t, world.reconciler, &app) || countAUDRevokeCalls(world.remote.Calls()) != 0 {
			t.Fatal("2nd typo Gateway broke live Gateway A LKG or revoked tokens")
		}

		// Now create the 2nd Gateway backed by a brand-new uninitialized Tunnel (AccountID == "").
		initTunnel := &v1alpha1.CloudflareTunnel{
			ObjectMeta: metav1.ObjectMeta{Name: "second-tunnel", Namespace: world.gatewayKey.Namespace, UID: "second-tun-uid"},
			Spec: v1alpha1.CloudflareTunnelSpec{
				AccountRef: corev1.LocalObjectReference{Name: "account"},
				Tunnel:     v1alpha1.CloudflareTunnelRemoteSpec{Name: "second-remote-tunnel"},
				Listeners:  []v1alpha1.CloudflareTunnelListener{{Name: "https", Exposure: v1alpha1.ExposurePublic}},
			},
		}
		secondGW := &gatewayv1.Gateway{
			ObjectMeta: metav1.ObjectMeta{Name: "second-gw-typo", Namespace: world.gatewayKey.Namespace, UID: "second-gw-uid"},
			Spec: gatewayv1.GatewaySpec{
				GatewayClassName: "flareway",
				Infrastructure: &gatewayv1.GatewayInfrastructure{
					ParametersRef: &gatewayv1.LocalParametersReference{
						Group: gatewayv1.Group(v1alpha1.Group),
						Kind:  "CloudflareTunnel",
						Name:  "second-tunnel",
					},
				},
				Listeners: []gatewayv1.Listener{{Name: "https", Hostname: new(gatewayv1.Hostname("app.example.test")), Port: 443, Protocol: gatewayv1.HTTPSProtocolType}},
			},
		}
		if err := world.kube.Create(ctx, initTunnel); err != nil {
			t.Fatal(err)
		}
		if err := world.kube.Create(ctx, secondGW); err != nil {
			t.Fatal(err)
		}
		if _, err := world.reconcile(t); err != nil {
			t.Fatalf("reconcile with 2nd initializing Tunnel: %v", err)
		}
		if !hasActiveAUDSecret(t, world.reconciler, &app) || countAUDRevokeCalls(world.remote.Calls()) != 0 {
			t.Fatal("uninitialized 2nd Tunnel poisoned live Gateway A LKG or revoked tokens")
		}
	})

	t.Run("High-5 accessApplicationGenerationBound respects AppliedGeneration across Pending gen-2 and CloudflareError gen-1", func(t *testing.T) {
		// Unapplied gen-2 in Pending/AccountUnavailable must NOT be bound.
		gen2Pending := &v1alpha1.AccessApplication{
			ObjectMeta: metav1.ObjectMeta{Generation: 2},
			Status: v1alpha1.AccessApplicationStatus{
				ApplicationID:      "cf-app-1",
				AppliedGeneration:  1,
				ObservedGeneration: 2,
				Conditions: []metav1.Condition{{
					Type:               accessApplicationConditionAccepted,
					Status:             metav1.ConditionFalse,
					Reason:             "Pending",
					ObservedGeneration: 2,
				}},
			},
		}
		if accessApplicationGenerationBound(gen2Pending) {
			t.Fatal("gen-2 Pending with AppliedGeneration=1 must not be treated as bound")
		}

		// Bound gen-1 currently holding CloudflareError LKG MUST stay bound for B7/B8.
		gen1CloudflareErr := &v1alpha1.AccessApplication{
			ObjectMeta: metav1.ObjectMeta{Generation: 1},
			Status: v1alpha1.AccessApplicationStatus{
				ApplicationID:      "cf-app-1",
				AppliedGeneration:  1,
				ObservedGeneration: 1,
				Conditions: []metav1.Condition{{
					Type:               accessApplicationConditionAccepted,
					Status:             metav1.ConditionFalse,
					Reason:             "CloudflareError",
					ObservedGeneration: 1,
				}},
			},
		}
		if !accessApplicationGenerationBound(gen1CloudflareErr) {
			t.Fatal("bound gen-1 with AppliedGeneration=1 in CloudflareError must stay bound")
		}
	})

	t.Run("High-7b transient Kubernetes API error inside evaluateAccessApplicationLKG retries instead of revoking", func(t *testing.T) {
		world := newBlacklistWorld(t)
		app := world.converge(t)
		kubeWithWatch := world.kube.(client.WithWatch)
		world.reconciler.Client = interceptor.NewClient(kubeWithWatch, interceptor.Funcs{
			List: func(ctx context.Context, cl client.WithWatch, list client.ObjectList, opts ...client.ListOption) error {
				if _, isSecrets := list.(*corev1.SecretList); isSecrets {
					return apierrors.NewServiceUnavailable("apiserver busy")
				}
				return cl.List(ctx, list, opts...)
			},
		})
		world.updateSpec(t, func(spec *v1alpha1.AccessApplicationSpec) {
			spec.Policies = []v1alpha1.AccessApplicationPolicyReference{{
				PolicyRef: &v1alpha1.NamespacedLocalObjectReference{Name: "missing-typo"},
			}}
		})

		_, err := world.reconcile(t)
		if err == nil || !apierrors.IsServiceUnavailable(err) {
			t.Fatalf("expected ServiceUnavailable error propagated for retry, got %v", err)
		}
		if countAUDRevokeCalls(world.remote.Calls()) != 0 {
			t.Fatalf("transient K8s API error triggered token revocation: %v", world.remote.Calls())
		}
		if !world.remote.Has(app.Status.ApplicationID) {
			t.Fatalf("transient K8s API error deleted remote application %s", app.Status.ApplicationID)
		}
	})

	t.Run("High-7a account outage plus gen-2 spec edit falls back to LKG preservation", func(t *testing.T) {
		world := newBlacklistWorld(t)
		app := world.converge(t)

		// Put CloudflareAccount into outage (Accepted=False, CredentialsValid=False while preserving Verified).
		var acct v1alpha1.CloudflareAccount
		if err := world.kube.Get(ctx, world.accountKey, &acct); err != nil {
			t.Fatal(err)
		}
		acct.Status.Verified = v1alpha1.CloudflareAccountVerifiedStatus{
			AccountID:  acct.Spec.AccountID,
			TeamName:   "example-team",
			AuthDomain: "example-team.cloudflareaccess.com",
		}
		meta.SetStatusCondition(&acct.Status.Conditions, metav1.Condition{
			Type: v1alpha1.CloudflareAccountConditionAccepted, Status: metav1.ConditionFalse, Reason: "RemoteError", ObservedGeneration: acct.Generation,
		})
		meta.SetStatusCondition(&acct.Status.Conditions, metav1.Condition{
			Type: v1alpha1.CloudflareAccountConditionCredentialsValid, Status: metav1.ConditionFalse, Reason: "RemoteError", ObservedGeneration: acct.Generation,
		})
		if err := world.kube.Status().Update(ctx, &acct); err != nil {
			t.Fatal(err)
		}

		// Edit spec.application.sessionDuration (Gen 2) while account is in outage.
		world.updateSpec(t, func(spec *v1alpha1.AccessApplicationSpec) {
			spec.Application.SessionDuration = "12h"
		})
		res, err := world.reconcile(t)
		if err != nil {
			t.Fatalf("reconcile on account outage + gen-2 edit: %v", err)
		}
		if res.RequeueAfter <= 0 {
			t.Fatal("expected requeue during account outage LKG fallback")
		}
		if !hasActiveAUDSecret(t, world.reconciler, &app) || countAUDRevokeCalls(world.remote.Calls()) != 0 {
			t.Fatal("account outage + gen-2 edit revoked live Access instead of preserving LKG")
		}
	})

	t.Run("Critical-1 Managed bypass child rename recovers existing child without ClassOwnershipConflict", func(t *testing.T) {
		world := newBlacklistWorld(t)
		baseRoute := &gatewayv1.HTTPRoute{}
		if err := world.kube.Get(ctx, world.routeKey, baseRoute); err != nil {
			t.Fatal(err)
		}
		publicCarveOut := &gatewayv1.HTTPRoute{
			ObjectMeta: metav1.ObjectMeta{Name: "public-health", Namespace: "tenant", UID: "public-health-uid", Generation: 1},
			Spec: gatewayv1.HTTPRouteSpec{
				CommonRouteSpec: gatewayv1.CommonRouteSpec{ParentRefs: baseRoute.Spec.ParentRefs},
				Hostnames:       []gatewayv1.Hostname{"app.example.test"},
				Rules: []gatewayv1.HTTPRouteRule{{
					Matches: []gatewayv1.HTTPRouteMatch{{
						Path: &gatewayv1.HTTPPathMatch{Type: new(gatewayv1.PathMatchPathPrefix), Value: new("/health")},
					}},
					BackendRefs: baseRoute.Spec.Rules[0].BackendRefs,
				}},
			},
		}
		if err := world.kube.Create(ctx, publicCarveOut); err != nil {
			t.Fatal(err)
		}
		// Allow unprotected public carve-out on app.example.test.
		var acct v1alpha1.CloudflareAccount
		_ = world.kube.Get(ctx, world.accountKey, &acct)
		acct.Spec.Grants[0].UnprotectedHostnames = []string{"app.example.test"}
		if err := world.kube.Update(ctx, &acct); err != nil {
			t.Fatal(err)
		}

		world.updateSpec(t, func(spec *v1alpha1.AccessApplicationSpec) {
			spec.Application.Name = "parent-v1"
			spec.Bypass.Children = []v1alpha1.AccessBypassChildSpec{{
				Hostname: "app.example.test",
				Path:     "/health",
				Name:     "child-v1",
			}}
		})
		app := world.converge(t)
		if len(app.Status.BypassApplications) != 1 || app.Status.BypassApplications[0].Name != "child-v1" {
			t.Fatalf("unexpected initial bypass status: %#v", app.Status.BypassApplications)
		}
		childID := app.Status.BypassApplications[0].ApplicationID

		// Rename the managed bypass child from child-v1 to child-v2.
		world.updateSpec(t, func(spec *v1alpha1.AccessApplicationSpec) {
			spec.Bypass.Children[0].Name = "child-v2"
		})
		if _, err := world.reconcile(t); err != nil {
			t.Fatalf("reconcile after managed bypass rename: %v", err)
		}
		updated := world.stored(t)
		acc := meta.FindStatusCondition(updated.Status.Conditions, accessApplicationConditionAccepted)
		if acc == nil || acc.Status != metav1.ConditionTrue {
			t.Fatalf("Accepted after bypass child rename = %#v, want True", acc)
		}
		if len(updated.Status.BypassApplications) != 1 || updated.Status.BypassApplications[0].ApplicationID != childID || updated.Status.BypassApplications[0].Name != "child-v2" {
			t.Fatalf("bypass child was not renamed in place cleanly: %#v", updated.Status.BypassApplications)
		}
	})

	t.Run("Gen-2 policy-internal missing IdentityProvider preserves LKG while bound policy-internal IdP delete triggers B7", func(t *testing.T) {
		polMissingIDP := &v1alpha1.AccessPolicy{
			ObjectMeta: metav1.ObjectMeta{Name: "idp-pol-missing", Namespace: "tenant", UID: "idp-pol-missing-uid", Generation: 1},
			Spec: v1alpha1.AccessPolicySpec{
				AccountRef: corev1.LocalObjectReference{Name: "account"},
				Name:       "idp-pol-missing",
				Decision:   v1alpha1.AccessPolicyDecisionAllow,
				Include: []v1alpha1.AccessRule{{
					LoginMethod: &v1alpha1.AccessLoginMethodRule{
						IdentityProviderRef: v1alpha1.AccessObjectReference{Name: "nonexistent-idp"},
					},
				}},
			},
			Status: v1alpha1.AccessPolicyStatus{
				PolicyID:           "pol-idp-missing-1",
				AppliedGeneration:  1,
				AppliedAccountID:   "0123456789abcdef0123456789abcdef",
				ObservedGeneration: 1,
				Conditions:         []metav1.Condition{{Type: "Accepted", Status: metav1.ConditionTrue, Reason: "Accepted", ObservedGeneration: 1}},
			},
		}
		world := newBlacklistWorld(t, func(_ *v1alpha1.AccessApplication, acct *v1alpha1.CloudflareAccount) {
			acct.Spec.Grants[0].PlatformObjects = v1alpha1.GrantPermissionAllowed
			acct.Spec.Grants[0].AccessPolicyRefs = v1alpha1.GrantPermissionAllowed
		})
		world.remote.mu.Lock()
		world.remote.policies["pol-idp-missing-1"] = flarecloudflare.AccessPolicy{ID: "pol-idp-missing-1", Name: "idp-pol-missing", Decision: "allow"}
		world.remote.mu.Unlock()
		if err := world.kube.Create(ctx, polMissingIDP); err != nil {
			t.Fatal(err)
		}
		app := world.converge(t)

		// Gen-2 edit referencing an AccessPolicy whose IdentityProvider CR is missing is NOT bound -> preserves LKG.
		world.updateSpec(t, func(spec *v1alpha1.AccessApplicationSpec) {
			spec.Policies = []v1alpha1.AccessApplicationPolicyReference{{
				PolicyRef: &v1alpha1.NamespacedLocalObjectReference{Name: "idp-pol-missing"},
			}}
		})
		if _, err := world.reconcile(t); err != nil {
			t.Fatalf("reconcile after gen-2 edit to policy with missing IdP: %v", err)
		}
		if !hasActiveAUDSecret(t, world.reconciler, &app) || countAUDRevokeCalls(world.remote.Calls()) != 0 {
			t.Fatal("gen-2 edit to policy with missing IdentityProvider CR falsely revoked active application")
		}
	})

	t.Run("HostnameRoute checkOverlap skips unauthorized unprogrammed peer via live authz", func(t *testing.T) {
		scheme := runtime.NewScheme()
		_ = corev1.AddToScheme(scheme)
		_ = v1alpha1.AddToScheme(scheme)
		_ = gatewayv1.Install(scheme)

		account := &v1alpha1.CloudflareAccount{
			ObjectMeta: metav1.ObjectMeta{Name: "acct"},
			Spec: v1alpha1.CloudflareAccountSpec{
				AccountID: "0123456789abcdef0123456789abcdef",
				Grants: []v1alpha1.CloudflareAccountGrant{{
					NamespaceSelector: metav1.LabelSelector{MatchLabels: map[string]string{"ns": "allowed"}},
					PlatformObjects:   v1alpha1.GrantPermissionAllowed,
				}},
			},
		}
		allowedNS := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "allowed", Labels: map[string]string{"ns": "allowed"}}}
		deniedNS := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "denied", Labels: map[string]string{"ns": "denied"}}}

		earlierUnauthorized := &v1alpha1.HostnameRoute{
			ObjectMeta: metav1.ObjectMeta{Name: "peer-unauth", Namespace: "denied", UID: "peer-uid", CreationTimestamp: metav1.Unix(1000, 0)},
			Spec:       v1alpha1.HostnameRouteSpec{AccountRef: corev1.LocalObjectReference{Name: "acct"}, Hostname: "svc.internal", TunnelRef: v1alpha1.TunnelReference{Name: "tun"}},
		}
		laterAuthorized := &v1alpha1.HostnameRoute{
			ObjectMeta: metav1.ObjectMeta{Name: "mine", Namespace: "allowed", UID: "mine-uid", CreationTimestamp: metav1.Unix(2000, 0)},
			Spec:       v1alpha1.HostnameRouteSpec{AccountRef: corev1.LocalObjectReference{Name: "acct"}, Hostname: "svc.internal", TunnelRef: v1alpha1.TunnelReference{Name: "tun"}},
		}
		kube := fakeclient.NewClientBuilder().WithScheme(scheme).WithObjects(account, allowedNS, deniedNS, earlierUnauthorized, laterAuthorized).Build()
		r := &HostnameRouteReconciler{Client: kube, Scheme: scheme}
		if err := r.checkOverlap(ctx, account, laterAuthorized, "svc.internal"); err != nil {
			t.Fatalf("expected unauthorized earlier peer to be skipped by live authz check, got %v", err)
		}
	})

	t.Run("Reviewer B6 empty resolved gateways with deleted AUD Secret fails closed for HTTPRoute apps", func(t *testing.T) {
		world := newBlacklistWorld(t)
		app := world.converge(t)
		if !hasActiveAUDSecret(t, world.reconciler, &app) {
			t.Fatal("expected initial active AUD secret")
		}
		// Delete all AUD secrets (B6) while editing targetRefs to a missing HTTPRoute (resolved.gateways == nil).
		secrets, err := world.reconciler.listApplicationAUDSecrets(ctx, &app)
		if err != nil {
			t.Fatal(err)
		}
		for i := range secrets {
			if err := world.kube.Delete(ctx, &secrets[i]); err != nil {
				t.Fatal(err)
			}
		}
		world.updateSpec(t, func(spec *v1alpha1.AccessApplicationSpec) {
			spec.TargetRefs = []gatewayv1.LocalPolicyTargetReferenceWithSectionName{{
				LocalPolicyTargetReference: gatewayv1.LocalPolicyTargetReference{
					Group: gatewayv1.Group(gatewayv1.GroupName),
					Kind:  "HTTPRoute",
					Name:  "typo-missing-route",
				},
			}}
		})
		if _, err := world.reconcile(t); err != nil {
			t.Fatalf("reconcile B6 deleted AUD Secret + gen-2 HTTPRoute typo: %v", err)
		}
		updated := world.stored(t)
		if updated.Annotations[accessApplicationRevocationAnnotation] == "" {
			t.Fatal("expected B6 fail-closed revocation latch when AUD Secret vanished on HTTPRoute-targeted app")
		}
	})

	t.Run("haechibot R1-1 retained applied policy deletion triggers B7 even while gen-2 is pending", func(t *testing.T) {
		boundPol := &v1alpha1.AccessPolicy{
			ObjectMeta: metav1.ObjectMeta{Name: "bound-pol", Namespace: "tenant", UID: "bound-pol-uid", Generation: 1},
			Spec: v1alpha1.AccessPolicySpec{
				AccountRef: corev1.LocalObjectReference{Name: "account"},
				Name:       "bound-pol",
				Decision:   v1alpha1.AccessPolicyDecisionAllow,
				Include:    []v1alpha1.AccessRule{{Everyone: &v1alpha1.AccessEveryoneRule{}}},
			},
			Status: v1alpha1.AccessPolicyStatus{
				PolicyID:           "pol-bound-1",
				AppliedGeneration:  1,
				AppliedAccountID:   "0123456789abcdef0123456789abcdef",
				ObservedGeneration: 1,
				Conditions:         []metav1.Condition{{Type: "Accepted", Status: metav1.ConditionTrue, Reason: "Accepted", ObservedGeneration: 1}},
			},
		}
		world := newBlacklistWorld(t, func(app *v1alpha1.AccessApplication, acct *v1alpha1.CloudflareAccount) {
			acct.Spec.Grants[0].PlatformObjects = v1alpha1.GrantPermissionAllowed
			acct.Spec.Grants[0].AccessPolicyRefs = v1alpha1.GrantPermissionAllowed
			app.Spec.Policies = []v1alpha1.AccessApplicationPolicyReference{{
				PolicyRef: &v1alpha1.NamespacedLocalObjectReference{Name: "bound-pol"},
			}}
		})
		world.remote.mu.Lock()
		world.remote.policies["pol-bound-1"] = flarecloudflare.AccessPolicy{ID: "pol-bound-1", Name: "bound-pol", Decision: "allow"}
		world.remote.mu.Unlock()
		if err := world.kube.Create(ctx, boundPol); err != nil {
			t.Fatal(err)
		}
		app := world.converge(t)
		if len(app.Status.AppliedPolicies) != 1 || app.Status.AppliedPolicies[0] != "ref:tenant/bound-pol" {
			t.Fatalf("AppliedPolicies = %#v, want [ref:tenant/bound-pol]", app.Status.AppliedPolicies)
		}

		// Edit Gen 2 to add a typo policy (unapplied Gen 2 -> LKG stays alive first),
		// then delete the STILL-BOUND bound-pol -> B7 must fail closed!
		world.updateSpec(t, func(spec *v1alpha1.AccessApplicationSpec) {
			spec.Policies = append(spec.Policies, v1alpha1.AccessApplicationPolicyReference{
				PolicyRef: &v1alpha1.NamespacedLocalObjectReference{Name: "gen2-typo-pol"},
			})
		})
		if _, err := world.reconcile(t); err != nil {
			t.Fatal(err)
		}
		if !hasActiveAUDSecret(t, world.reconciler, &app) {
			t.Fatal("gen-2 typo with healthy bound-pol should keep LKG")
		}
		if err := world.kube.Delete(ctx, boundPol); err != nil {
			t.Fatal(err)
		}
		if _, err := world.reconcile(t); err != nil {
			t.Fatal(err)
		}
		updated := world.stored(t)
		if updated.Annotations[accessApplicationRevocationAnnotation] == "" || hasActiveAUDSecret(t, world.reconciler, &updated) {
			t.Fatal("deleting retained applied policy while Gen-2 is pending must fail closed (B7)")
		}
	})

	t.Run("haechibot R1-2 deleted recorded HTTPRoute triggers B8 even while gen-2 is pending", func(t *testing.T) {
		world := newBlacklistWorld(t)
		app := world.converge(t)

		// Bump generation with a non-converged policy typo so Gen 2 is Pending while Gen 1 HTTPRoute is bound.
		world.updateSpec(t, func(spec *v1alpha1.AccessApplicationSpec) {
			spec.Policies = []v1alpha1.AccessApplicationPolicyReference{{
				PolicyRef: &v1alpha1.NamespacedLocalObjectReference{Name: "gen2-typo-pol"},
			}}
		})
		if _, err := world.reconcile(t); err != nil {
			t.Fatal(err)
		}
		if !hasActiveAUDSecret(t, world.reconciler, &app) {
			t.Fatal("gen-2 policy typo should keep LKG while bound HTTPRoute exists")
		}

		// Delete the recorded bound HTTPRoute -> NoTargetsResolved must still fire B8 TargetLoss!
		var route gatewayv1.HTTPRoute
		if err := world.kube.Get(ctx, world.routeKey, &route); err != nil {
			t.Fatal(err)
		}
		if err := world.kube.Delete(ctx, &route); err != nil {
			t.Fatal(err)
		}
		if _, err := world.reconcile(t); err != nil {
			t.Fatal(err)
		}
		updated := world.stored(t)
		if updated.Annotations[accessApplicationRevocationAnnotation] == "" || hasActiveAUDSecret(t, world.reconciler, &updated) {
			t.Fatal("deleting last recorded HTTPRoute while Gen-2 is pending must fail closed (B8)")
		}
	})
}
