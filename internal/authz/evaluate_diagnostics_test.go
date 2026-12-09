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

package authz

import (
	"fmt"
	"strings"
	"sync"
	"testing"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	v1alpha1 "github.com/isac322/flareway/api/v1alpha1"
)

func TestEvaluateDiagnosticsIncludeAccountNamespaceAndGrantField(t *testing.T) {
	namespace := &corev1.Namespace{
		ObjectMeta: metav1.ObjectMeta{
			Name:   "tenant-a",
			Labels: map[string]string{"tenant": "a"},
		},
	}
	otherNamespace := &corev1.Namespace{
		ObjectMeta: metav1.ObjectMeta{
			Name:   "other-ns",
			Labels: map[string]string{"tenant": "other"},
		},
	}

	fullGrant := func() v1alpha1.CloudflareAccountGrant {
		return v1alpha1.CloudflareAccountGrant{
			NamespaceSelector:            metav1.LabelSelector{MatchLabels: map[string]string{"tenant": "a"}},
			Hostnames:                    []string{"app.example.com"},
			Zones:                        []string{"example.com"},
			Exposures:                    []v1alpha1.Exposure{v1alpha1.ExposurePublic},
			UnprotectedHostnames:         []string{"public.example.com"},
			AccessPolicyRefs:             v1alpha1.GrantPermissionAllowed,
			AccessCustomPageRefs:         v1alpha1.GrantPermissionAllowed,
			DevicePostureIntegrationRefs: v1alpha1.GrantPermissionAllowed,
			PlatformObjects:              v1alpha1.GrantPermissionAllowed,
			PrivateRoutes: &v1alpha1.CloudflarePrivateRouteGrant{
				NetworkRouteSelector:  &metav1.LabelSelector{MatchLabels: map[string]string{"route": "ok"}},
				HostnameRouteSelector: &metav1.LabelSelector{MatchLabels: map[string]string{"route": "ok"}},
			},
			Backends: &v1alpha1.CloudflareBackendGrant{
				Namespaces: v1alpha1.BackendNamespaceSame,
				Kinds:      []v1alpha1.BackendKind{v1alpha1.BackendKindService},
			},
		}
	}

	tests := []struct {
		name               string
		mutate             func(*v1alpha1.CloudflareAccountGrant)
		request            Request
		wantReason         string
		wantSubstrings     []string
		wantNotGrantedText bool
	}{
		{
			name: "no matching namespace grant",
			mutate: func(g *v1alpha1.CloudflareAccountGrant) {
				g.NamespaceSelector = metav1.LabelSelector{MatchLabels: map[string]string{"tenant": "other"}}
			},
			request:        Request{PlatformObject: true},
			wantReason:     ReasonRefNotPermitted,
			wantSubstrings: []string{"prod-account", "tenant-a", "spec.grants"},
		},
		{
			name: "hostname denied",
			mutate: func(g *v1alpha1.CloudflareAccountGrant) {
				g.Hostnames = []string{"other.example.com"}
			},
			request:            Request{Hostname: "app.example.com"},
			wantReason:         ReasonUnsupportedValue,
			wantSubstrings:     []string{"prod-account", "tenant-a", "spec.grants[].hostnames", "not granted"},
			wantNotGrantedText: true,
		},
		{
			name: "zone denied",
			mutate: func(g *v1alpha1.CloudflareAccountGrant) {
				g.Zones = []string{"other.example"}
			},
			request:            Request{Zone: "example.com"},
			wantReason:         ReasonUnsupportedValue,
			wantSubstrings:     []string{"prod-account", "tenant-a", "spec.grants[].zones", "not granted"},
			wantNotGrantedText: true,
		},
		{
			name: "exposure denied",
			mutate: func(g *v1alpha1.CloudflareAccountGrant) {
				g.Exposures = []v1alpha1.Exposure{v1alpha1.ExposurePublic}
			},
			request:            Request{Exposure: v1alpha1.ExposurePrivate},
			wantReason:         ReasonUnsupportedValue,
			wantSubstrings:     []string{"prod-account", "tenant-a", "spec.grants[].exposures", "not granted"},
			wantNotGrantedText: true,
		},
		{
			name: "unprotected hostname denied",
			mutate: func(g *v1alpha1.CloudflareAccountGrant) {
				g.UnprotectedHostnames = nil
			},
			request:        Request{Hostname: "app.example.com", Unprotected: true},
			wantReason:     ReasonRefNotPermitted,
			wantSubstrings: []string{"prod-account", "tenant-a", "spec.grants[].unprotectedHostnames", "not granted"},
		},
		{
			name: "accessPolicyRefs denied",
			mutate: func(g *v1alpha1.CloudflareAccountGrant) {
				g.AccessPolicyRefs = v1alpha1.GrantPermissionDenied
			},
			request:        Request{AccessPolicyRef: true},
			wantReason:     ReasonRefNotPermitted,
			wantSubstrings: []string{"prod-account", "tenant-a", "spec.grants[].accessPolicyRefs", "not granted"},
		},
		{
			name: "accessCustomPageRefs denied",
			mutate: func(g *v1alpha1.CloudflareAccountGrant) {
				g.AccessCustomPageRefs = v1alpha1.GrantPermissionDenied
			},
			request:        Request{AccessCustomPageRef: true},
			wantReason:     ReasonRefNotPermitted,
			wantSubstrings: []string{"prod-account", "tenant-a", "spec.grants[].accessCustomPageRefs", "not granted"},
		},
		{
			name: "devicePostureIntegrationRefs denied",
			mutate: func(g *v1alpha1.CloudflareAccountGrant) {
				g.DevicePostureIntegrationRefs = v1alpha1.GrantPermissionDenied
			},
			request:        Request{DevicePostureIntegrationRef: true},
			wantReason:     ReasonRefNotPermitted,
			wantSubstrings: []string{"prod-account", "tenant-a", "spec.grants[].devicePostureIntegrationRefs", "not granted"},
		},
		{
			name: "platformObjects denied",
			mutate: func(g *v1alpha1.CloudflareAccountGrant) {
				g.PlatformObjects = v1alpha1.GrantPermissionDenied
			},
			request:        Request{PlatformObject: true},
			wantReason:     ReasonRefNotPermitted,
			wantSubstrings: []string{"prod-account", "tenant-a", "spec.grants[].platformObjects", "not granted"},
		},
		{
			name: "privateRoutes nil",
			mutate: func(g *v1alpha1.CloudflareAccountGrant) {
				g.PrivateRoutes = nil
			},
			request:        Request{PrivateRoute: &PrivateRouteRequest{Kind: PrivateRouteNetwork}},
			wantReason:     ReasonRefNotPermitted,
			wantSubstrings: []string{"prod-account", "tenant-a", "spec.grants[].privateRoutes", "not granted"},
		},
		{
			name: "privateRoutes selector nil",
			mutate: func(g *v1alpha1.CloudflareAccountGrant) {
				g.PrivateRoutes.HostnameRouteSelector = nil
			},
			request:        Request{PrivateRoute: &PrivateRouteRequest{Kind: PrivateRouteHostname}},
			wantReason:     ReasonRefNotPermitted,
			wantSubstrings: []string{"prod-account", "tenant-a", "spec.grants[].privateRoutes.hostnameRouteSelector", "not granted"},
		},
		{
			name: "privateRoutes labels mismatch",
			mutate: func(g *v1alpha1.CloudflareAccountGrant) {
				g.PrivateRoutes.NetworkRouteSelector = &metav1.LabelSelector{MatchLabels: map[string]string{"route": "other"}}
			},
			request:        Request{PrivateRoute: &PrivateRouteRequest{Kind: PrivateRouteNetwork, Labels: map[string]string{"route": "ok"}}},
			wantReason:     ReasonRefNotPermitted,
			wantSubstrings: []string{"prod-account", "tenant-a", "spec.grants[].privateRoutes.networkRouteSelector", "labels are not granted"},
		},
		{
			name: "backends nil",
			mutate: func(g *v1alpha1.CloudflareAccountGrant) {
				g.Backends = nil
			},
			request:        Request{Backend: &BackendRequest{Namespace: namespace, Kind: v1alpha1.BackendKindService}},
			wantReason:     ReasonRefNotPermitted,
			wantSubstrings: []string{"prod-account", "tenant-a", "spec.grants[].backends", "not granted"},
		},
		{
			name: "backends kind mismatch",
			mutate: func(g *v1alpha1.CloudflareAccountGrant) {
				g.Backends.Kinds = nil
			},
			request:        Request{Backend: &BackendRequest{Namespace: namespace, Kind: v1alpha1.BackendKindService}},
			wantReason:     ReasonRefNotPermitted,
			wantSubstrings: []string{"prod-account", "tenant-a", "spec.grants[].backends.kinds", "not granted"},
		},
		{
			name: "backends same namespace mismatch",
			mutate: func(g *v1alpha1.CloudflareAccountGrant) {
				g.Backends.Namespaces = v1alpha1.BackendNamespaceSame
			},
			request:        Request{Backend: &BackendRequest{Namespace: otherNamespace, Kind: v1alpha1.BackendKindService}},
			wantReason:     ReasonRefNotPermitted,
			wantSubstrings: []string{"prod-account", "tenant-a", "other-ns", "spec.grants[].backends.namespaces"},
		},
		{
			name: "backends selector mismatch",
			mutate: func(g *v1alpha1.CloudflareAccountGrant) {
				g.Backends.Namespaces = v1alpha1.BackendNamespaceSelector
				g.Backends.Selector = &metav1.LabelSelector{MatchLabels: map[string]string{"backend": "allowed"}}
			},
			request:        Request{Backend: &BackendRequest{Namespace: otherNamespace, Kind: v1alpha1.BackendKindService}},
			wantReason:     ReasonRefNotPermitted,
			wantSubstrings: []string{"prod-account", "tenant-a", "other-ns", "spec.grants[].backends.selector", "not granted"},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			grant := fullGrant()
			tc.mutate(&grant)
			account := &v1alpha1.CloudflareAccount{
				ObjectMeta: metav1.ObjectMeta{Name: "prod-account"},
				Spec:       v1alpha1.CloudflareAccountSpec{Grants: []v1alpha1.CloudflareAccountGrant{grant}},
			}

			decision := Evaluate(account, namespace, tc.request)
			if decision.Allowed {
				t.Fatalf("expected denial, got allowed: %#v", decision)
			}
			if decision.Reason != tc.wantReason {
				t.Fatalf("Reason = %q, want %q (message=%q)", decision.Reason, tc.wantReason, decision.Message)
			}
			for _, sub := range tc.wantSubstrings {
				if !strings.Contains(decision.Message, sub) {
					t.Errorf("Message %q missing substring %q", decision.Message, sub)
				}
			}
			if tc.wantNotGrantedText && !strings.Contains(strings.ToLower(decision.Message), "not granted") {
				t.Errorf("UnsupportedValue message %q must preserve 'not granted' for SecurityBlocked events", decision.Message)
			}
			for _, prefix := range []string{"the NetworkRoute ", "the HostnameRoute ", "the AccessApplication ", "the VirtualNetwork ", "the CloudflareAccount "} {
				if strings.HasPrefix(decision.Message, prefix) {
					t.Errorf("Message %q must not start with %q", decision.Message, prefix)
				}
			}
		})
	}

	// Healthy control: valid grant succeeds on baseline and patched code.
	healthyAccount := &v1alpha1.CloudflareAccount{
		ObjectMeta: metav1.ObjectMeta{Name: "prod-account"},
		Spec:       v1alpha1.CloudflareAccountSpec{Grants: []v1alpha1.CloudflareAccountGrant{fullGrant()}},
	}
	healthy := Evaluate(healthyAccount, namespace, Request{
		Hostname:       "app.example.com",
		Zone:           "example.com",
		Exposure:       v1alpha1.ExposurePublic,
		PlatformObject: true,
		Backend:        &BackendRequest{Namespace: namespace, Kind: v1alpha1.BackendKindService},
	})
	if !healthy.Allowed {
		t.Fatalf("healthy control denied unexpectedly: %#v", healthy)
	}
}

func TestEvaluateDecisionMessageNoCrossTenantLeakage(t *testing.T) {
	tenantA := &corev1.Namespace{
		ObjectMeta: metav1.ObjectMeta{Name: "tenant-a", Labels: map[string]string{"tenant": "a"}},
	}
	account := &v1alpha1.CloudflareAccount{
		ObjectMeta: metav1.ObjectMeta{Name: "shared-account"},
		Spec: v1alpha1.CloudflareAccountSpec{
			Grants: []v1alpha1.CloudflareAccountGrant{
				{
					NamespaceSelector: metav1.LabelSelector{MatchLabels: map[string]string{"tenant": "a"}},
					Hostnames:         []string{"canary-allowed-a.secret.test"},
					Zones:             []string{"canary-zone-a.secret.test"},
					Exposures:         []v1alpha1.Exposure{v1alpha1.ExposurePublic},
					PlatformObjects:   v1alpha1.GrantPermissionDenied,
				},
				{
					NamespaceSelector: metav1.LabelSelector{
						MatchExpressions: []metav1.LabelSelectorRequirement{{
							Key:      "canary-secret-tenant-b-label",
							Operator: metav1.LabelSelectorOperator("BogusOperator"),
							Values:   []string{"canary-b-val"},
						}},
					},
					Hostnames:       []string{"canary-b.secret.test"},
					Zones:           []string{"canary-zone-b.secret.test"},
					Exposures:       []v1alpha1.Exposure{v1alpha1.ExposurePrivate},
					PlatformObjects: v1alpha1.GrantPermissionAllowed,
				},
			},
		},
		Status: v1alpha1.CloudflareAccountStatus{
			Verified: v1alpha1.CloudflareAccountVerifiedStatus{
				Zones: []v1alpha1.CloudflareVerifiedZone{{ID: "zone-id-canary", Name: "canary-verified-zone.secret.test"}},
			},
		},
	}

	decision := Evaluate(account, tenantA, Request{PlatformObject: true})
	if decision.Allowed || decision.Reason != ReasonRefNotPermitted {
		t.Fatalf("expected RefNotPermitted denial, got %#v", decision)
	}
	if !strings.Contains(decision.Message, "spec.grants[].platformObjects") {
		t.Fatalf("invalid unrelated grant[1] selector must not mask grant[0]'s platformObjects denial; got %q", decision.Message)
	}
	canaries := []string{
		"grant 0",
		"grant 1",
		"grants[0]",
		"grants[1]",
		"canary-allowed-a.secret.test",
		"canary-zone-a.secret.test",
		"canary-secret-tenant-b-label",
		"canary-b-val",
		"canary-b.secret.test",
		"canary-zone-b.secret.test",
		"canary-verified-zone.secret.test",
		"BogusOperator",
	}
	for _, canary := range canaries {
		if strings.Contains(decision.Message, canary) {
			t.Errorf("Decision.Message leaked canary %q: %q", canary, decision.Message)
		}
	}
}

func TestEvaluateClosestGrantSelectionAndAllFailedGates(t *testing.T) {
	namespace := &corev1.Namespace{
		ObjectMeta: metav1.ObjectMeta{Name: "tenant-a", Labels: map[string]string{"tenant": "a"}},
	}
	// Grant closer: fails ONLY platformObjects.
	closer := v1alpha1.CloudflareAccountGrant{
		NamespaceSelector: metav1.LabelSelector{MatchLabels: map[string]string{"tenant": "a"}},
		Hostnames:         []string{"app.example.com"},
		Zones:             []string{"example.com"},
		Exposures:         []v1alpha1.Exposure{v1alpha1.ExposurePublic},
		PlatformObjects:   v1alpha1.GrantPermissionDenied,
	}
	// Grant farther: fails hostname, zone, exposure, AND accessPolicyRefs (but allows platformObjects).
	farther := v1alpha1.CloudflareAccountGrant{
		NamespaceSelector: metav1.LabelSelector{MatchLabels: map[string]string{"tenant": "a"}},
		Hostnames:         []string{"other.example.com"},
		Zones:             []string{"other.example"},
		Exposures:         []v1alpha1.Exposure{v1alpha1.ExposurePrivate},
		PlatformObjects:   v1alpha1.GrantPermissionAllowed,
	}

	req := Request{
		Hostname:        "app.example.com",
		Zone:            "example.com",
		Exposure:        v1alpha1.ExposurePublic,
		PlatformObject:  true,
		AccessPolicyRef: true,
	}
	// closer misses 2 gates (AccessPolicyRef, PlatformObject).
	// farther misses 4 gates (Hostname, Zone, Exposure, AccessPolicyRef).
	acctForward := &v1alpha1.CloudflareAccount{
		ObjectMeta: metav1.ObjectMeta{Name: "shared"},
		Spec:       v1alpha1.CloudflareAccountSpec{Grants: []v1alpha1.CloudflareAccountGrant{closer, farther}},
	}
	acctReversed := &v1alpha1.CloudflareAccount{
		ObjectMeta: metav1.ObjectMeta{Name: "shared"},
		Spec:       v1alpha1.CloudflareAccountSpec{Grants: []v1alpha1.CloudflareAccountGrant{farther, closer}},
	}

	dForward := Evaluate(acctForward, namespace, req)
	dReversed := Evaluate(acctReversed, namespace, req)
	if dForward.Allowed || dReversed.Allowed {
		t.Fatalf("split grants must remain denied (no union): forward=%#v reversed=%#v", dForward, dReversed)
	}
	if dForward.Reason != dReversed.Reason || dForward.Message != dReversed.Message {
		t.Fatalf("order-dependent closest grant selection:\nforward:  reason=%s msg=%s\nreversed: reason=%s msg=%s",
			dForward.Reason, dForward.Message, dReversed.Reason, dReversed.Message)
	}
	for _, want := range []string{
		"shared",
		"tenant-a",
		"cannot be combined",
		"spec.grants[].accessPolicyRefs",
		"spec.grants[].platformObjects",
	} {
		if !strings.Contains(dForward.Message, want) {
			t.Errorf("closest-grant message %q missing %q", dForward.Message, want)
		}
	}

	t.Run("equal_failure_count_prefers_RefNotPermitted_order_independently", func(t *testing.T) {
		grantA := v1alpha1.CloudflareAccountGrant{
			NamespaceSelector: metav1.LabelSelector{MatchLabels: map[string]string{"tenant": "a"}},
			PlatformObjects:   v1alpha1.GrantPermissionAllowed,
			Zones:             []string{"b.example.com"},
		}
		grantB := v1alpha1.CloudflareAccountGrant{
			NamespaceSelector: metav1.LabelSelector{MatchLabels: map[string]string{"tenant": "a"}},
			PlatformObjects:   v1alpha1.GrantPermissionDenied,
			Zones:             []string{"a.example.com"},
		}
		tieReq := Request{Zone: "a.example.com", PlatformObject: true}
		forwardAcct := &v1alpha1.CloudflareAccount{
			ObjectMeta: metav1.ObjectMeta{Name: "account"},
			Spec:       v1alpha1.CloudflareAccountSpec{Grants: []v1alpha1.CloudflareAccountGrant{grantA, grantB}},
		}
		reversedAcct := &v1alpha1.CloudflareAccount{
			ObjectMeta: metav1.ObjectMeta{Name: "account"},
			Spec:       v1alpha1.CloudflareAccountSpec{Grants: []v1alpha1.CloudflareAccountGrant{grantB, grantA}},
		}
		tieForward := Evaluate(forwardAcct, namespace, tieReq)
		tieReversed := Evaluate(reversedAcct, namespace, tieReq)
		if tieForward.Allowed || tieReversed.Allowed {
			t.Fatalf("split grants must remain denied: forward=%#v reversed=%#v", tieForward, tieReversed)
		}
		if tieForward.Reason != ReasonRefNotPermitted || tieReversed.Reason != ReasonRefNotPermitted {
			t.Fatalf("expected %s regardless of grant order, got forward=%q reversed=%q",
				ReasonRefNotPermitted, tieForward.Reason, tieReversed.Reason)
		}
		if tieForward.Message != tieReversed.Message {
			t.Fatalf("order-dependent tie-break message:\nforward:  %s\nreversed: %s", tieForward.Message, tieReversed.Message)
		}
	})
}

func TestEvaluateConcurrentSafety(t *testing.T) {
	namespace := &corev1.Namespace{
		ObjectMeta: metav1.ObjectMeta{Name: "tenant-a", Labels: map[string]string{"tenant": "a"}},
	}
	account := &v1alpha1.CloudflareAccount{
		ObjectMeta: metav1.ObjectMeta{Name: "concurrent-account"},
		Spec: v1alpha1.CloudflareAccountSpec{
			Grants: []v1alpha1.CloudflareAccountGrant{
				{
					NamespaceSelector: metav1.LabelSelector{MatchLabels: map[string]string{"tenant": "a"}},
					Hostnames:         []string{"app.example.com"},
					Zones:             []string{"example.com"},
					Exposures:         []v1alpha1.Exposure{v1alpha1.ExposurePublic},
				},
				{
					NamespaceSelector: metav1.LabelSelector{MatchLabels: map[string]string{"tenant": "a"}},
					Hostnames:         []string{"other.example.com"},
					Zones:             []string{"example.com"},
					Exposures:         []v1alpha1.Exposure{v1alpha1.ExposurePublic},
					PlatformObjects:   v1alpha1.GrantPermissionAllowed,
				},
			},
		},
	}

	req := Request{Hostname: "app.example.com", Zone: "example.com", Exposure: v1alpha1.ExposurePublic, PlatformObject: true}
	expected := Evaluate(account, namespace, req)
	if expected.Allowed {
		t.Fatalf("expected denial, got allowed")
	}

	const workers = 16
	const iters = 50
	var wg sync.WaitGroup
	errs := make(chan string, workers)
	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range iters {
				got := Evaluate(account, namespace, req)
				if got.Allowed != expected.Allowed || got.Reason != expected.Reason || got.Message != expected.Message {
					errs <- fmt.Sprintf("mismatch: got %#v, want %#v", got, expected)
					return
				}
			}
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}
}
