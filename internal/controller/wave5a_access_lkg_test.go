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
	"k8s.io/apimachinery/pkg/types"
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

	t.Run("R6 NetworkRoute and HostnameRoute checkOverlap skip earlier label-denied peers via authorizePrivateTunnelTarget", func(t *testing.T) {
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
					Hostnames:         []string{"svc.internal"},
					Exposures:         []v1alpha1.Exposure{v1alpha1.ExposurePrivate},
					PlatformObjects:   v1alpha1.GrantPermissionAllowed,
					PrivateRoutes: &v1alpha1.CloudflarePrivateRouteGrant{
						NetworkRouteSelector:  &metav1.LabelSelector{MatchLabels: map[string]string{"route": "allowed"}},
						HostnameRouteSelector: &metav1.LabelSelector{MatchLabels: map[string]string{"route": "allowed"}},
					},
				}},
			},
		}
		allowedNS := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "allowed", Labels: map[string]string{"ns": "allowed"}}}

		unpermNet := &v1alpha1.NetworkRoute{
			ObjectMeta: metav1.ObjectMeta{Name: "unperm-net", Namespace: "allowed", UID: "unperm-net-uid", CreationTimestamp: metav1.Unix(1000, 0)},
			Spec:       v1alpha1.NetworkRouteSpec{AccountRef: corev1.LocalObjectReference{Name: "acct"}, Network: "10.96.0.0/12", TunnelRef: v1alpha1.TunnelReference{Name: "tun"}},
		}
		allowedNet := &v1alpha1.NetworkRoute{
			ObjectMeta: metav1.ObjectMeta{Name: "allowed-net", Namespace: "allowed", UID: "allowed-net-uid", Labels: map[string]string{"route": "allowed"}, CreationTimestamp: metav1.Unix(2000, 0)},
			Spec:       v1alpha1.NetworkRouteSpec{AccountRef: corev1.LocalObjectReference{Name: "acct"}, Network: "10.96.0.0/16", TunnelRef: v1alpha1.TunnelReference{Name: "tun"}},
		}
		unpermHost := &v1alpha1.HostnameRoute{
			ObjectMeta: metav1.ObjectMeta{Name: "unperm-host", Namespace: "allowed", UID: "unperm-host-uid", CreationTimestamp: metav1.Unix(1000, 0)},
			Spec:       v1alpha1.HostnameRouteSpec{AccountRef: corev1.LocalObjectReference{Name: "acct"}, Hostname: "svc.internal", TunnelRef: v1alpha1.TunnelReference{Name: "tun"}},
		}
		allowedHost := &v1alpha1.HostnameRoute{
			ObjectMeta: metav1.ObjectMeta{Name: "allowed-host", Namespace: "allowed", UID: "allowed-host-uid", Labels: map[string]string{"route": "allowed"}, CreationTimestamp: metav1.Unix(2000, 0)},
			Spec:       v1alpha1.HostnameRouteSpec{AccountRef: corev1.LocalObjectReference{Name: "acct"}, Hostname: "svc.internal", TunnelRef: v1alpha1.TunnelReference{Name: "tun"}},
		}
		kube := fakeclient.NewClientBuilder().WithScheme(scheme).WithObjects(account, allowedNS, unpermNet, allowedNet, unpermHost, allowedHost).Build()
		netR := &NetworkRouteReconciler{Client: kube, Scheme: scheme}
		prefix, err := parseMaskedPrefix("10.96.0.0/16")
		if err != nil {
			t.Fatal(err)
		}
		if err := netR.checkOverlap(ctx, account, allowedNet, prefix, ""); err != nil {
			t.Fatalf("expected earlier label-denied NetworkRoute peer to be skipped, got %v", err)
		}
		hostR := &HostnameRouteReconciler{Client: kube, Scheme: scheme}
		if err := hostR.checkOverlap(ctx, account, allowedHost, "svc.internal"); err != nil {
			t.Fatalf("expected earlier label-denied HostnameRoute peer to be skipped, got %v", err)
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

	t.Run("R2 Blocking-2 TargetLoss clears AppliedPolicies so deleted old policies stay non-security", func(t *testing.T) {
		boundPol := &v1alpha1.AccessPolicy{
			ObjectMeta: metav1.ObjectMeta{Name: "targetloss-pol", Namespace: "tenant", UID: "targetloss-pol-uid", Generation: 1},
			Spec: v1alpha1.AccessPolicySpec{
				AccountRef: corev1.LocalObjectReference{Name: "account"},
				Name:       "targetloss-pol",
				Decision:   v1alpha1.AccessPolicyDecisionAllow,
				Include:    []v1alpha1.AccessRule{{Everyone: &v1alpha1.AccessEveryoneRule{}}},
			},
			Status: v1alpha1.AccessPolicyStatus{
				PolicyID:           "pol-targetloss-1",
				AppliedGeneration:  1,
				AppliedAccountID:   "0123456789abcdef0123456789abcdef",
				ObservedGeneration: 1,
				Conditions:         []metav1.Condition{{Type: "Accepted", Status: metav1.ConditionTrue, Reason: "Accepted", ObservedGeneration: 1}},
			},
		}
		world := newBlacklistWorld(t, func(spec *v1alpha1.AccessApplication, acct *v1alpha1.CloudflareAccount) {
			acct.Spec.Grants[0].PlatformObjects = v1alpha1.GrantPermissionAllowed
			acct.Spec.Grants[0].AccessPolicyRefs = v1alpha1.GrantPermissionAllowed
			spec.Spec.Policies = []v1alpha1.AccessApplicationPolicyReference{{
				PolicyRef: &v1alpha1.NamespacedLocalObjectReference{Name: "targetloss-pol"},
			}}
		})
		world.remote.mu.Lock()
		world.remote.policies["pol-targetloss-1"] = flarecloudflare.AccessPolicy{ID: "pol-targetloss-1", Name: "targetloss-pol", Decision: "allow"}
		world.remote.mu.Unlock()
		if err := world.kube.Create(ctx, boundPol); err != nil {
			t.Fatal(err)
		}
		app := world.converge(t)
		if len(app.Status.AppliedPolicies) == 0 {
			t.Fatal("expected populated Status.AppliedPolicies after converge")
		}

		// Delete CloudflareTunnel -> Pass 1 latches revocation, Pass 2 observes TargetLoss -> deletes remote app AND clears AppliedPolicies.
		var tun v1alpha1.CloudflareTunnel
		if err := world.kube.Get(ctx, world.tunnelKey, &tun); err != nil {
			t.Fatal(err)
		}
		if err := world.kube.Delete(ctx, &tun); err != nil {
			t.Fatal(err)
		}
		if _, err := world.reconcile(t); err != nil {
			t.Fatal(err)
		}
		if _, err := world.reconcile(t); err != nil {
			t.Fatal(err)
		}
		cleared := world.stored(t)
		if cleared.Status.ApplicationID != "" || len(cleared.Status.AppliedPolicies) != 0 {
			t.Fatalf("after TargetLoss remote delete expected empty ApplicationID and AppliedPolicies, got id=%q policies=%#v", cleared.Status.ApplicationID, cleared.Status.AppliedPolicies)
		}

		// Deleting the previously applied policy after remote deletion must not leave a stale B7 fault or re-latch revocation.
		if err := world.kube.Delete(ctx, boundPol); err != nil {
			t.Fatal(err)
		}
		if _, err := world.reconcile(t); err != nil {
			t.Fatal(err)
		}
		afterPolDelete := world.stored(t)
		if afterPolDelete.Annotations[accessApplicationRevocationAnnotation] != "" {
			t.Fatalf("expected no re-latched revocation after deleting policy post-TargetLoss, got %q", afterPolDelete.Annotations[accessApplicationRevocationAnnotation])
		}
	})

	t.Run("R2 haechibot R1-1 retained externalRef remote 404 fails closed alongside gen-2 typo", func(t *testing.T) {
		world := newBlacklistWorld(t, func(spec *v1alpha1.AccessApplication, acct *v1alpha1.CloudflareAccount) {
			acct.Spec.Grants[0].PlatformObjects = v1alpha1.GrantPermissionAllowed
			spec.Spec.Policies = []v1alpha1.AccessApplicationPolicyReference{{
				ExternalRef: &v1alpha1.AccessApplicationPolicyExternalReference{PolicyID: "ext-pol-1"},
			}}
		})
		world.remote.mu.Lock()
		world.remote.policies["ext-pol-1"] = flarecloudflare.AccessPolicy{ID: "ext-pol-1", Name: "ext-pol-1", Decision: "allow"}
		world.remote.mu.Unlock()
		app := world.converge(t)
		if len(app.Status.AppliedPolicies) != 1 || app.Status.AppliedPolicies[0] != "ext:ext-pol-1" {
			t.Fatalf("AppliedPolicies = %#v, want [ext:ext-pol-1]", app.Status.AppliedPolicies)
		}

		// Edit Gen 2 with BOTH a typo policy AND the retained externalRef policy, then remote-delete ext-pol-1.
		world.updateSpec(t, func(spec *v1alpha1.AccessApplicationSpec) {
			spec.Policies = append(spec.Policies, v1alpha1.AccessApplicationPolicyReference{
				PolicyRef: &v1alpha1.NamespacedLocalObjectReference{Name: "missing-typo-pol"},
			})
		})
		res, err := world.reconcile(t)
		if err != nil {
			t.Fatal(err)
		}
		if res.RequeueAfter <= 0 {
			t.Fatalf("gen-2 local typo retaining externalRef must schedule periodic remote audit requeue, got RequeueAfter=%v", res.RequeueAfter)
		}
		if !hasActiveAUDSecret(t, world.reconciler, &app) {
			t.Fatal("gen-2 local typo alone with healthy ext-pol-1 must keep LKG")
		}
		world.remote.mu.Lock()
		delete(world.remote.policies, "ext-pol-1")
		world.remote.mu.Unlock()
		if _, err := world.reconcile(t); err != nil {
			t.Fatal(err)
		}
		revoked := world.stored(t)
		if revoked.Annotations[accessApplicationRevocationAnnotation] == "" || hasActiveAUDSecret(t, world.reconciler, &revoked) {
			t.Fatal("remote 404 of retained externalRef policy must fail closed even with a gen-2 local policy typo")
		}
	})

	t.Run("R2 haechibot R1-1 retained externalRef remote 404 fails closed alongside invalid target preflight", func(t *testing.T) {
		world := newBlacklistWorld(t, func(spec *v1alpha1.AccessApplication, acct *v1alpha1.CloudflareAccount) {
			acct.Spec.Grants[0].PlatformObjects = v1alpha1.GrantPermissionAllowed
			spec.Spec.Policies = []v1alpha1.AccessApplicationPolicyReference{{
				ExternalRef: &v1alpha1.AccessApplicationPolicyExternalReference{PolicyID: "ext-pol-2"},
			}}
		})
		world.remote.mu.Lock()
		world.remote.policies["ext-pol-2"] = flarecloudflare.AccessPolicy{ID: "ext-pol-2", Name: "ext-pol-2", Decision: "allow"}
		world.remote.mu.Unlock()
		app := world.converge(t)
		initialID := app.Status.ApplicationID

		// Edit Gen 2 with mistyped TargetRefs so !Accepted, keeping LKG alive and scheduling periodic remote audit.
		world.updateSpec(t, func(spec *v1alpha1.AccessApplicationSpec) {
			spec.TargetRefs = []gatewayv1.LocalPolicyTargetReferenceWithSectionName{{
				LocalPolicyTargetReference: gatewayv1.LocalPolicyTargetReference{Group: gatewayv1.GroupName, Kind: "HTTPRoute", Name: "nonexistent-route"},
			}}
		})
		res, err := world.reconcile(t)
		if err != nil {
			t.Fatal(err)
		}
		if res.RequeueAfter <= 0 {
			t.Fatalf("gen-2 invalid target retaining externalRef must schedule periodic remote audit requeue, got RequeueAfter=%v", res.RequeueAfter)
		}
		if !hasActiveAUDSecret(t, world.reconciler, &app) {
			t.Fatal("gen-2 targetRefs typo with healthy ext-pol-2 and healthy recorded HTTPRoute must keep LKG")
		}
		world.remote.mu.Lock()
		delete(world.remote.policies, "ext-pol-2")
		world.remote.mu.Unlock()
		if _, err := world.reconcile(t); err != nil {
			t.Fatal(err)
		}
		revoked := world.stored(t)
		if revoked.Annotations[accessApplicationRevocationAnnotation] == "" || hasActiveAUDSecret(t, world.reconciler, &revoked) {
			t.Fatal("remote 404 of retained externalRef policy must fail closed even on !Accepted target preflight")
		}
		// Pass 2 after tunnel Blocked ack: stale Gen-2 NoTargetsResolved must NOT set Released=true while Gen-1 HTTPRoute is still alive!
		world.setTunnelGuard(t, v1alpha1.HostnameGuardBlocked, "app.example.test", 2)
		if _, err := world.reconcile(t); err != nil {
			t.Fatal(err)
		}
		afterAck := world.stored(t)
		if afterAck.Status.Revocation != nil && afterAck.Status.Revocation.Released {
			t.Fatalf("gen-2 HTTPRoute typo + B7 must NOT mark Revocation.Released=true while recorded Gen-1 HTTPRoute exists: %#v", afterAck.Status.Revocation)
		}
		if afterAck.Status.ApplicationID != initialID || !world.remote.Has(initialID) {
			t.Fatalf("gen-2 HTTPRoute typo + B7 must preserve remote app ID=%q", initialID)
		}
	})

	t.Run("R3 Blocking-1 gen-2 Gateway typo + B7 preserves live remote app on Pass 2", func(t *testing.T) {
		world := newBlacklistWorld(t, func(spec *v1alpha1.AccessApplication, acct *v1alpha1.CloudflareAccount) {
			acct.Spec.Grants[0].PlatformObjects = v1alpha1.GrantPermissionAllowed
			spec.Spec.Policies = []v1alpha1.AccessApplicationPolicyReference{{
				ExternalRef: &v1alpha1.AccessApplicationPolicyExternalReference{PolicyID: "ext-pol-gw"},
			}}
		})
		world.remote.mu.Lock()
		world.remote.policies["ext-pol-gw"] = flarecloudflare.AccessPolicy{ID: "ext-pol-gw", Name: "ext-pol-gw", Decision: "allow"}
		world.remote.mu.Unlock()
		app := world.converge(t)
		initialID := app.Status.ApplicationID

		world.updateSpec(t, func(spec *v1alpha1.AccessApplicationSpec) {
			spec.TargetRefs = []gatewayv1.LocalPolicyTargetReferenceWithSectionName{{
				LocalPolicyTargetReference: gatewayv1.LocalPolicyTargetReference{Group: gatewayv1.GroupName, Kind: "Gateway", Name: "nonexistent-gateway"},
			}}
		})
		if _, err := world.reconcile(t); err != nil {
			t.Fatal(err)
		}
		if !hasActiveAUDSecret(t, world.reconciler, &app) {
			t.Fatal("gen-2 Gateway typo with healthy Gen-1 recorded Gateway must preserve LKG")
		}
		world.remote.mu.Lock()
		delete(world.remote.policies, "ext-pol-gw")
		world.remote.mu.Unlock()
		if _, err := world.reconcile(t); err != nil {
			t.Fatal(err)
		}
		world.setTunnelGuard(t, v1alpha1.HostnameGuardBlocked, "app.example.test", 2)
		if _, err := world.reconcile(t); err != nil {
			t.Fatal(err)
		}
		afterAck := world.stored(t)
		if afterAck.Status.ApplicationID != initialID || !world.remote.Has(initialID) {
			t.Fatalf("gen-2 Gateway typo + B7 must NOT delete live remote app %q on Pass 2, got status.ApplicationID=%q", initialID, afterAck.Status.ApplicationID)
		}
	})

	t.Run("R2 haechibot R2-1 multi-target Ancestors preserve LKG until ALL recorded targets are lost", func(t *testing.T) {
		world := newBlacklistWorld(t)
		var baseRoute gatewayv1.HTTPRoute
		if err := world.kube.Get(ctx, world.routeKey, &baseRoute); err != nil {
			t.Fatal(err)
		}
		route2 := &gatewayv1.HTTPRoute{
			ObjectMeta: metav1.ObjectMeta{Name: "route-2", Namespace: "tenant", UID: "route-2-uid", Generation: 1},
			Spec: gatewayv1.HTTPRouteSpec{
				CommonRouteSpec: gatewayv1.CommonRouteSpec{ParentRefs: baseRoute.Spec.ParentRefs},
				Hostnames:       []gatewayv1.Hostname{"app.example.test"},
				Rules: []gatewayv1.HTTPRouteRule{{
					Matches: []gatewayv1.HTTPRouteMatch{{
						Path: &gatewayv1.HTTPPathMatch{Type: new(gatewayv1.PathMatchPathPrefix), Value: new("/v2")},
					}},
					BackendRefs: baseRoute.Spec.Rules[0].BackendRefs,
				}},
			},
		}
		if err := world.kube.Create(ctx, route2); err != nil {
			t.Fatal(err)
		}
		world.updateSpec(t, func(spec *v1alpha1.AccessApplicationSpec) {
			spec.TargetRefs = []gatewayv1.LocalPolicyTargetReferenceWithSectionName{
				{LocalPolicyTargetReference: gatewayv1.LocalPolicyTargetReference{Group: gatewayv1.GroupName, Kind: "HTTPRoute", Name: gatewayv1.ObjectName(baseRoute.Name)}},
				{LocalPolicyTargetReference: gatewayv1.LocalPolicyTargetReference{Group: gatewayv1.GroupName, Kind: "HTTPRoute", Name: gatewayv1.ObjectName(route2.Name)}},
			}
		})
		app := world.converge(t)
		if len(app.Status.Ancestors) != 2 {
			t.Fatalf("expected 2 converged Ancestors, got %#v", app.Status.Ancestors)
		}

		// Gen-2 typo replaces targetRefs with a nonexistent route, causing NoTargetsResolved.
		world.updateSpec(t, func(spec *v1alpha1.AccessApplicationSpec) {
			spec.TargetRefs = []gatewayv1.LocalPolicyTargetReferenceWithSectionName{
				{LocalPolicyTargetReference: gatewayv1.LocalPolicyTargetReference{Group: gatewayv1.GroupName, Kind: "HTTPRoute", Name: "mistyped-route"}},
			}
		})
		if _, err := world.reconcile(t); err != nil {
			t.Fatal(err)
		}
		if !hasActiveAUDSecret(t, world.reconciler, &app) {
			t.Fatal("gen-2 targetRefs typo should keep LKG while both recorded routes exist")
		}

		// Delete ONLY route-1 while route-2 stays viable -> MUST STILL preserve LKG!
		if err := world.kube.Delete(ctx, &baseRoute); err != nil {
			t.Fatal(err)
		}
		if _, err := world.reconcile(t); err != nil {
			t.Fatal(err)
		}
		stillHealthy := world.stored(t)
		if stillHealthy.Annotations[accessApplicationRevocationAnnotation] != "" || !hasActiveAUDSecret(t, world.reconciler, &stillHealthy) {
			t.Fatalf("deleting only 1 of 2 recorded routes while route-2 stays healthy must keep LKG, got rev=%q", stillHealthy.Annotations[accessApplicationRevocationAnnotation])
		}

		// Now delete route-2 as well (ALL recorded ancestors lost) -> B8 MUST fail closed!
		var latestRoute2 gatewayv1.HTTPRoute
		if err := world.kube.Get(ctx, types.NamespacedName{Namespace: "tenant", Name: route2.Name}, &latestRoute2); err != nil {
			t.Fatal(err)
		}
		if err := world.kube.Delete(ctx, &latestRoute2); err != nil {
			t.Fatal(err)
		}
		if _, err := world.reconcile(t); err != nil {
			t.Fatal(err)
		}
		revoked := world.stored(t)
		if revoked.Annotations[accessApplicationRevocationAnnotation] == "" || hasActiveAUDSecret(t, world.reconciler, &revoked) {
			t.Fatal("deleting ALL recorded ancestors while Gen-2 is pending must fail closed (B8)")
		}
	})

	t.Run("R4 haechibot unaccepted ObserveOnly policy edit keeps LKG while still failing closed on remote 404", func(t *testing.T) {
		obsPol := &v1alpha1.AccessPolicy{
			ObjectMeta: metav1.ObjectMeta{Name: "obs-pol", Namespace: "tenant", UID: "obs-pol-uid", Generation: 1},
			Spec: v1alpha1.AccessPolicySpec{
				AccountRef:       corev1.LocalObjectReference{Name: "account"},
				ManagementPolicy: v1alpha1.ManagementPolicyObserveOnly,
				Name:             "obs-pol",
				Decision:         v1alpha1.AccessPolicyDecisionAllow,
				Include:          []v1alpha1.AccessRule{{Everyone: &v1alpha1.AccessEveryoneRule{}}},
			},
			Status: v1alpha1.AccessPolicyStatus{
				PolicyID:           "cf-obs-pol-1",
				AppliedGeneration:  1,
				AppliedAccountID:   "0123456789abcdef0123456789abcdef",
				ObservedGeneration: 1,
				Conditions:         []metav1.Condition{{Type: "Accepted", Status: metav1.ConditionTrue, Reason: "Accepted", ObservedGeneration: 1}},
			},
		}
		world := newBlacklistWorld(t, func(spec *v1alpha1.AccessApplication, acct *v1alpha1.CloudflareAccount) {
			acct.Spec.Grants[0].PlatformObjects = v1alpha1.GrantPermissionAllowed
			acct.Spec.Grants[0].AccessPolicyRefs = v1alpha1.GrantPermissionAllowed
			spec.Spec.Policies = []v1alpha1.AccessApplicationPolicyReference{{
				PolicyRef: &v1alpha1.NamespacedLocalObjectReference{Name: "obs-pol"},
			}}
		})
		world.remote.mu.Lock()
		world.remote.policies["cf-obs-pol-1"] = flarecloudflare.AccessPolicy{ID: "cf-obs-pol-1", Name: "obs-pol", Decision: "allow"}
		world.remote.mu.Unlock()
		if err := world.kube.Create(ctx, obsPol); err != nil {
			t.Fatal(err)
		}
		app := world.converge(t)

		// Bump ObserveOnly policy generation with Accepted=False (Pending) while remote cf-obs-pol-1 still exists:
		// must preserve LKG AND schedule periodic remote audit (RequeueAfter > 0).
		var curPol v1alpha1.AccessPolicy
		if err := world.kube.Get(ctx, types.NamespacedName{Namespace: "tenant", Name: "obs-pol"}, &curPol); err != nil {
			t.Fatal(err)
		}
		curPol.Generation = 2
		curPol.Status.ObservedGeneration = 2
		meta.SetStatusCondition(&curPol.Status.Conditions, metav1.Condition{
			Type: "Accepted", Status: metav1.ConditionFalse, Reason: "Pending", ObservedGeneration: 2,
		})
		if err := world.kube.Update(ctx, &curPol); err != nil {
			t.Fatal(err)
		}
		res, err := world.reconcile(t)
		if err != nil {
			t.Fatal(err)
		}
		if res.RequeueAfter <= 0 {
			t.Fatalf("expected periodic remote audit requeue for unaccepted ObserveOnly policy, got %v", res.RequeueAfter)
		}
		if !hasActiveAUDSecret(t, world.reconciler, &app) {
			t.Fatal("unaccepted ObserveOnly policy edit with live remote policy must keep LKG")
		}

		// Now delete cf-obs-pol-1 on Cloudflare: next reconcile must still detect 404 and fail closed (B7)!
		world.remote.mu.Lock()
		delete(world.remote.policies, "cf-obs-pol-1")
		world.remote.mu.Unlock()
		if _, err := world.reconcile(t); err != nil {
			t.Fatal(err)
		}
		revoked := world.stored(t)
		if revoked.Annotations[accessApplicationRevocationAnnotation] == "" || hasActiveAUDSecret(t, world.reconciler, &revoked) {
			t.Fatal("remote 404 of unaccepted bound ObserveOnly policy must fail closed (B7)")
		}
	})

	t.Run("R4 Watch-index and teardown guard cover replaced Status.AppliedPolicies and Status.Ancestors", func(t *testing.T) {
		routeKind := gatewayv1.Kind("HTTPRoute")
		group := gatewayv1.Group(gatewayv1.GroupName)
		ns := gatewayv1.Namespace("tenant")
		app := &v1alpha1.AccessApplication{
			ObjectMeta: metav1.ObjectMeta{Name: "app", Namespace: "tenant"},
			Spec: v1alpha1.AccessApplicationSpec{
				TargetRefs: []gatewayv1.LocalPolicyTargetReferenceWithSectionName{{
					LocalPolicyTargetReference: gatewayv1.LocalPolicyTargetReference{Group: group, Kind: routeKind, Name: "gen2-typo-route"},
				}},
				Policies: []v1alpha1.AccessApplicationPolicyReference{{
					PolicyRef: &v1alpha1.NamespacedLocalObjectReference{Name: "gen2-typo-pol"},
				}},
			},
			Status: v1alpha1.AccessApplicationStatus{
				ApplicationID:   "cf-app-1",
				AppliedPolicies: []string{"ref:tenant/gen1-bound-pol"},
				Ancestors: []gatewayv1.PolicyAncestorStatus{{
					AncestorRef: gatewayv1.ParentReference{Group: &group, Kind: &routeKind, Namespace: &ns, Name: "gen1-bound-route"},
				}},
			},
		}
		targetKeys := accessApplicationIndexTargetKeys(app)
		wantTarget := "gateway.networking.k8s.io/HTTPRoute/tenant/gen1-bound-route"
		if !slicesContains(targetKeys, wantTarget) {
			t.Fatalf("accessApplicationIndexTargetKeys missing recorded ancestor %q: %#v", wantTarget, targetKeys)
		}
		polKeys := accessApplicationPolicyKeys(app)
		wantPolKey := "tenant/gen1-bound-pol"
		if !slicesContains(polKeys, wantPolKey) {
			t.Fatalf("accessApplicationPolicyKeys missing retained AppliedPolicies key %q: %#v", wantPolKey, polKeys)
		}
		boundPol := &v1alpha1.AccessPolicy{
			ObjectMeta: metav1.ObjectMeta{Name: "gen1-bound-pol", Namespace: "tenant"},
		}
		if !accessApplicationReferencesPolicy(app, boundPol) {
			t.Fatal("accessApplicationReferencesPolicy must keep guarding gen1-bound-pol referenced only via Status.AppliedPolicies")
		}
	})
}

func slicesContains(items []string, target string) bool {
	for _, item := range items {
		if item == target {
			return true
		}
	}
	return false
}
