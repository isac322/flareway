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

package gatewayapi

import (
	"testing"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"

	v1alpha1 "github.com/isac322/flareway/api/v1alpha1"
	"github.com/isac322/flareway/internal/ir"
)

const orgOutageAccountID = "acct-new"

// orgOutageAccount returns an Accepted, credential-valid account. org is the
// OrganizationObserved condition (nil = legacy status without the condition).
func orgOutageAccount(org *metav1.Condition, retainVerified bool) *v1alpha1.CloudflareAccount {
	acct := &v1alpha1.CloudflareAccount{
		ObjectMeta: metav1.ObjectMeta{Name: "acct", Generation: 1},
		Spec: v1alpha1.CloudflareAccountSpec{
			AccountID: orgOutageAccountID,
			Grants: []v1alpha1.CloudflareAccountGrant{{
				NamespaceSelector:    metav1.LabelSelector{MatchLabels: map[string]string{"kubernetes.io/metadata.name": "apps"}},
				Hostnames:            []string{"*.example.com"},
				Zones:                []string{"example.com"},
				Exposures:            []v1alpha1.Exposure{v1alpha1.ExposurePublic},
				UnprotectedHostnames: []string{"*.example.com"},
			}},
		},
		Status: v1alpha1.CloudflareAccountStatus{
			Verified: v1alpha1.CloudflareAccountVerifiedStatus{AccountID: orgOutageAccountID},
			Conditions: []metav1.Condition{
				{Type: v1alpha1.CloudflareAccountConditionAccepted, Status: metav1.ConditionTrue, Reason: "Accepted", ObservedGeneration: 1},
				{Type: v1alpha1.CloudflareAccountConditionCredentialsValid, Status: metav1.ConditionTrue, Reason: "Valid", ObservedGeneration: 1},
			},
		},
	}
	if retainVerified {
		acct.Status.Verified.TeamName = "team"
		acct.Status.Verified.AuthDomain = "team.cloudflareaccess.com"
	}
	if org != nil {
		c := *org
		c.Type = v1alpha1.CloudflareAccountConditionOrganizationObserved
		c.ObservedGeneration = 1
		acct.Status.Conditions = append(acct.Status.Conditions, c)
	}
	return acct
}

func orgOutageApp() v1alpha1.AccessApplication {
	sec := gatewayv1.SectionName("web")
	return v1alpha1.AccessApplication{
		ObjectMeta: metav1.ObjectMeta{Name: "app", Namespace: "apps"},
		Spec: v1alpha1.AccessApplicationSpec{
			AccountRef: corev1.LocalObjectReference{Name: "acct"},
			Type:       v1alpha1.AccessApplicationTypeSelfHosted,
			SelfHosted: &v1alpha1.AccessSelfHostedApplicationSpec{},
			TargetRefs: []gatewayv1.LocalPolicyTargetReferenceWithSectionName{{Group: "gateway.networking.k8s.io", Kind: "Gateway", Name: "edge", SectionName: &sec}},
		},
	}
}

func TestAccessHandoffOrganizationObservationOutage(t *testing.T) {
	appKey := types.NamespacedName{Namespace: "apps", Name: "app"}
	matching := AUDSecret{AUD: "aud-1", ApplicationID: "cf-app-1", AccountID: orgOutageAccountID, Ready: true}
	legacy := AUDSecret{AUD: "aud-1", ApplicationID: "cf-app-1", Ready: true}

	for _, tc := range []struct {
		name          string
		org           *metav1.Condition
		legacyMatches bool
	}{
		{name: "false-permission-denied-is-outage", org: &metav1.Condition{Status: metav1.ConditionFalse, Reason: "PermissionDenied"}, legacyMatches: false},
		{name: "unknown-controllers-disabled-is-not-outage", org: &metav1.Condition{Status: metav1.ConditionUnknown, Reason: "ControllersDisabled"}, legacyMatches: true},
		{name: "absent-legacy-status-is-not-outage", org: nil, legacyMatches: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			acct := orgOutageAccount(tc.org, true)
			in := testOutageGatewayInputs(acct, []v1alpha1.AccessApplication{orgOutageApp()}, nil)
			if !accessHandoffMatchesAccount(in, appKey, matching) {
				t.Fatal("handoff carrying the current accountId must match")
			}
			if got := accessHandoffMatchesAccount(in, appKey, legacy); got != tc.legacyMatches {
				t.Fatalf("legacy empty-accountId handoff match = %v, want %v", got, tc.legacyMatches)
			}

			for _, h := range []struct {
				name    string
				handoff AUDSecret
				forward bool
			}{
				{name: "matching", handoff: matching, forward: true},
				{name: "legacy", handoff: legacy, forward: tc.legacyMatches},
			} {
				in := testOutageGatewayInputs(acct, []v1alpha1.AccessApplication{orgOutageApp()},
					map[types.NamespacedName]AUDSecret{appKey: h.handoff})
				gw, _ := Translate(in)
				if len(gw.Domains) == 0 {
					t.Fatalf("%s: expected a compiled domain", h.name)
				}
				d := gw.Domains[0]
				if h.forward {
					if d.Guard != ir.GuardForwarding || d.Access == nil || d.Access.AuthDomain != "team.cloudflareaccess.com" {
						t.Fatalf("%s: expected LKG GuardForwarding with retained AuthDomain, got %#v", h.name, d)
					}
				} else if d.Guard != ir.GuardBlocked {
					t.Fatalf("%s: expected GuardBlocked, got %#v", h.name, d)
				}
			}
		})
	}
}

// P2 #5: an organization outage cannot prove that a candidate-only handoff
// was ever applied, so it stays blocked while a committed handoff for the
// same account keeps forwarding its LKG. Only this application's applied
// Forwarding entry for the candidate generation proves prior application.
func TestAccessHandoffOrganizationOutageRejectsUncommittedCandidate(t *testing.T) {
	appKey := types.NamespacedName{Namespace: "apps", Name: "app"}
	committed := &CommittedAccessHandoff{Generation: 1, AccountRefName: "acct"}
	candidateOnly := AUDSecret{AUD: "aud-1", ApplicationID: "cf-app-1", AccountID: orgOutageAccountID, Ready: true,
		Candidate: &CommittedAccessHandoff{Generation: 2, AccountRefName: "acct"}}
	committedLKG := AUDSecret{AUD: "aud-1", ApplicationID: "cf-app-1", AccountID: orgOutageAccountID, Ready: true,
		Committed: committed, Candidate: &CommittedAccessHandoff{Generation: 2, AccountRefName: "acct"}}

	healthy := orgOutageAccount(&metav1.Condition{Status: metav1.ConditionTrue, Reason: "Observed"}, true)
	if !accessHandoffMatchesAccount(testOutageGatewayInputs(healthy, nil, nil), appKey, candidateOnly) {
		t.Fatal("candidate-only handoff must match while the organization is observed")
	}

	outage := orgOutageAccount(&metav1.Condition{Status: metav1.ConditionFalse, Reason: "PermissionDenied"}, true)
	in := testOutageGatewayInputs(outage, nil, nil)
	if accessHandoffMatchesAccount(in, appKey, candidateOnly) {
		t.Fatal("candidate-only handoff must be rejected during an organization outage")
	}
	if !accessHandoffMatchesAccount(in, appKey, committedLKG) {
		t.Fatal("committed account-matching handoff must preserve LKG during an organization outage")
	}

	forwardingProof := v1alpha1.CloudflareTunnelHostnameStatus{
		Hostname: "app.example.com", AccessApplication: appKey.String(), Guard: v1alpha1.HostnameGuardForwarding,
		AppliedVersion: 2, AccessBinding: "v2:required:binding-hash", AccessApplicationGeneration: 2,
	}
	liveApp := orgOutageApp()
	liveApp.Generation = 2
	for _, tc := range []struct {
		name           string
		appliedVersion int64
		appGen         int64
		mutate         func(*v1alpha1.CloudflareTunnelHostnameStatus)
		admit          bool
	}{
		{name: "another-app-forwarding", appliedVersion: 2, appGen: 2, mutate: func(e *v1alpha1.CloudflareTunnelHostnameStatus) {
			e.Hostname, e.AccessApplication = "other.example.com", "apps/other-app"
		}},
		{name: "own-blocked-applied", appliedVersion: 2, appGen: 2, mutate: func(e *v1alpha1.CloudflareTunnelHostnameStatus) { e.Guard = v1alpha1.HostnameGuardBlocked }},
		{name: "own-forwarding-older-generation", appliedVersion: 2, appGen: 2, mutate: func(e *v1alpha1.CloudflareTunnelHostnameStatus) { e.AccessApplicationGeneration = 1 }},
		{name: "live-spec-edited-past-candidate", appliedVersion: 2, appGen: 3, mutate: func(*v1alpha1.CloudflareTunnelHostnameStatus) {}},
		{name: "tunnel-has-no-applied-version", appliedVersion: 0, appGen: 2, mutate: func(*v1alpha1.CloudflareTunnelHostnameStatus) {}},
		{name: "entry-stale-applied-version", appliedVersion: 3, appGen: 2, mutate: func(*v1alpha1.CloudflareTunnelHostnameStatus) {}},
		{name: "own-forwarding-unapplied", appliedVersion: 2, appGen: 2, mutate: func(e *v1alpha1.CloudflareTunnelHostnameStatus) { e.AppliedVersion = 0 }},
		{name: "own-forwarding-without-binding", appliedVersion: 2, appGen: 2, mutate: func(e *v1alpha1.CloudflareTunnelHostnameStatus) { e.AccessBinding = "" }},
		{name: "own-forwarding-for-candidate", appliedVersion: 2, appGen: 2, mutate: func(*v1alpha1.CloudflareTunnelHostnameStatus) {}, admit: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			entry := forwardingProof
			tc.mutate(&entry)
			app := liveApp
			app.Generation = tc.appGen
			mixed := testOutageGatewayInputs(outage, []v1alpha1.AccessApplication{app}, nil)
			mixed.CloudflareTunnel.Status.ConfigVersion.Applied = tc.appliedVersion
			mixed.CloudflareTunnel.Status.Hostnames = []v1alpha1.CloudflareTunnelHostnameStatus{entry}
			if got := accessHandoffMatchesAccount(mixed, appKey, candidateOnly); got != tc.admit {
				t.Fatalf("candidate-only handoff admitted = %v, want %v for tunnel entry %+v (applied=%d appGen=%d)", got, tc.admit, entry, tc.appliedVersion, tc.appGen)
			}
		})
	}

	// The organization cannot be (re-)observed while Access controllers are
	// disabled or while the True observation predates the account's current
	// generation, so a candidate without forwarding proof stays rejected.
	controllersDisabled := orgOutageAccount(&metav1.Condition{Status: metav1.ConditionUnknown, Reason: "ControllersDisabled"}, true)
	staleObserved := orgOutageAccount(&metav1.Condition{Status: metav1.ConditionTrue, Reason: "Observed"}, true)
	staleObserved.Generation = 2
	for name, acct := range map[string]*v1alpha1.CloudflareAccount{
		"controllers-disabled": controllersDisabled,
		"stale-observed-true":  staleObserved,
	} {
		t.Run(name, func(t *testing.T) {
			in := testOutageGatewayInputs(acct, []v1alpha1.AccessApplication{liveApp}, nil)
			if accessHandoffMatchesAccount(in, appKey, candidateOnly) {
				t.Fatal("candidate-only handoff without forwarding proof must be rejected")
			}
			if !accessHandoffMatchesAccount(in, appKey, committedLKG) {
				t.Fatal("committed account-matching handoff must preserve LKG")
			}
			in.CloudflareTunnel.Status.ConfigVersion.Applied = 2
			in.CloudflareTunnel.Status.Hostnames = []v1alpha1.CloudflareTunnelHostnameStatus{forwardingProof}
			if !accessHandoffMatchesAccount(in, appKey, candidateOnly) {
				t.Fatal("candidate-only handoff already forwarding for its generation must preserve LKG")
			}
		})
	}

	// Wildcard / multi-hostname protection: an already-forwarding hostname
	// checkpoint for app.example.com must not admit a newly added hostname
	// (new.example.com) for the same candidate-only AccessApplication during an
	// organization outage.
	t.Run("wildcard-new-hostname-stays-blocked", func(t *testing.T) {
		in := testOutageGatewayInputs(outage, []v1alpha1.AccessApplication{liveApp}, map[types.NamespacedName]AUDSecret{appKey: candidateOnly})
		wild := gatewayv1.Hostname("*.example.com")
		in.Gateway.Spec.Listeners[0].Hostname = &wild
		route2 := in.HTTPRoutes[0].DeepCopy()
		route2.Name = "route-b"
		route2.Spec.Hostnames = []gatewayv1.Hostname{"new.example.com"}
		in.HTTPRoutes = append(in.HTTPRoutes, *route2)
		in.CloudflareTunnel.Status.ConfigVersion.Applied = 2
		canonicalBinding := AccessBindingDigest(ir.ProtectionDomain{
			AccessApplication: appKey.String(),
			Access:            &ir.AccessGuard{AUDs: []string{"aud-1"}, TeamName: "team", AuthDomain: "team.cloudflareaccess.com"},
		})
		in.CloudflareTunnel.Status.Hostnames = []v1alpha1.CloudflareTunnelHostnameStatus{{
			Hostname:                    "app.example.com",
			ProtectionDomain:            "web-access-apps-app-" + accessHostSuffix(appKey.String(), "app.example.com"),
			AccessApplication:           appKey.String(),
			Guard:                       v1alpha1.HostnameGuardForwarding,
			AppliedVersion:              2,
			AccessBinding:               canonicalBinding,
			AccessApplicationGeneration: 2,
		}}
		gw, _ := Translate(in)
		guards := make(map[string]string)
		for _, d := range gw.Domains {
			for _, vh := range d.VirtualHosts {
				guards[vh.Hostname] = d.Guard
			}
		}
		if guards["app.example.com"] != ir.GuardForwarding {
			t.Fatalf("already-forwarding hostname must retain LKG, got guards=%+v", guards)
		}
		if guards["new.example.com"] != ir.GuardBlocked {
			t.Fatalf("newly added hostname during outage must stay blocked, got guards=%+v", guards)
		}

		// Overlapping but unequal AUD binding (e.g. ["aud-1","aud-2"] vs applied ["aud-1"])
		// must NOT be admitted for a candidate-only handoff during an outage.
		overlappingBinding := AccessBindingDigest(ir.ProtectionDomain{
			AccessApplication: appKey.String(),
			Access:            &ir.AccessGuard{AUDs: []string{"aud-1", "aud-2"}, TeamName: "team", AuthDomain: "team.cloudflareaccess.com"},
		})
		in.CloudflareTunnel.Status.Hostnames[0].AccessBinding = overlappingBinding
		gw, _ = Translate(in)
		for _, d := range gw.Domains {
			for _, vh := range d.VirtualHosts {
				if vh.Hostname == "app.example.com" && d.Guard != ir.GuardBlocked {
					t.Fatalf("overlapping unequal AccessBinding must stay blocked during outage, got %+v", d)
				}
			}
		}
	})

	// Hostname-scoped committed owner must keep forwarding during an
	// organization outage without admitting an unapplied candidate-only
	// sibling's AUD.
	t.Run("committed-hostname-owner-excludes-unapplied-candidate-sibling-aud", func(t *testing.T) {
		ownerApp := liveApp
		ownerApp.Spec.OriginJWT.AudienceScope = v1alpha1.AccessOriginJWTAudienceScopeHostname
		siblingKey := types.NamespacedName{Namespace: "apps", Name: "sibling"}
		siblingApp := liveApp
		siblingApp.Name = "sibling"
		siblingApp.UID = "sibling-uid"
		siblingApp.Spec.PathScope = &v1alpha1.AccessTargetPath{Type: gatewayv1.PathMatchPathPrefix, Value: "/admin"}
		siblingHandoff := AUDSecret{
			AUD: "aud-sibling-unapplied", ApplicationID: "cf-app-sibling", AccountID: orgOutageAccountID, Ready: true,
			Candidate: &CommittedAccessHandoff{Generation: 2},
		}
		in := testOutageGatewayInputs(outage, []v1alpha1.AccessApplication{ownerApp, siblingApp}, map[types.NamespacedName]AUDSecret{
			appKey:     committedLKG,
			siblingKey: siblingHandoff,
		})
		adminPath := "/admin"
		adminMatch := gatewayv1.PathMatchPathPrefix
		adminRoute := in.HTTPRoutes[0].DeepCopy()
		adminRoute.Name = "route-admin"
		adminRoute.Spec.Rules[0].Matches = []gatewayv1.HTTPRouteMatch{{Path: &gatewayv1.HTTPPathMatch{Type: &adminMatch, Value: &adminPath}}}
		in.HTTPRoutes = append(in.HTTPRoutes, *adminRoute)
		in.CloudflareTunnel.Status.ConfigVersion.Applied = 2
		in.CloudflareTunnel.Status.Hostnames = []v1alpha1.CloudflareTunnelHostnameStatus{
			{
				Hostname:                    "app.example.com",
				ProtectionDomain:            "web-access-apps-app-" + accessHostSuffix(appKey.String(), "app.example.com"),
				AccessApplication:           appKey.String(),
				Guard:                       v1alpha1.HostnameGuardForwarding,
				AppliedVersion:              2,
				AccessBinding:               AccessBindingDigest(ir.ProtectionDomain{AccessApplication: appKey.String(), Access: &ir.AccessGuard{AUDs: []string{"aud-1"}, TeamName: "team", AuthDomain: "team.cloudflareaccess.com"}}),
				AccessApplicationGeneration: 2,
			},
			{
				Hostname:                    "app.example.com",
				ProtectionDomain:            "web-access-apps-sibling-" + accessHostSuffix(siblingKey.String(), "app.example.com"),
				AccessApplication:           siblingKey.String(),
				Guard:                       v1alpha1.HostnameGuardForwarding,
				AppliedVersion:              2,
				AccessBinding:               AccessBindingDigest(ir.ProtectionDomain{AccessApplication: siblingKey.String(), Access: &ir.AccessGuard{AUDs: []string{"aud-sibling-unapplied"}, TeamName: "team", AuthDomain: "team.cloudflareaccess.com"}}),
				AccessApplicationGeneration: 2,
			},
		}
		gw, _ := Translate(in)
		foundOwner := false
		for _, d := range gw.Domains {
			if d.AccessApplication == appKey.String() {
				foundOwner = true
				if d.Guard != ir.GuardForwarding || d.Access == nil {
					t.Fatalf("committed owner must keep LKG forwarding, got %+v", d)
				}
				if len(d.Access.AUDs) != 1 || d.Access.AUDs[0] != "aud-1" {
					t.Fatalf("unapplied candidate sibling AUD must not be admitted, got AUDs=%v", d.Access.AUDs)
				}
			}
		}
		if !foundOwner {
			t.Fatalf("expected committed owner domain in %+v", gw.Domains)
		}
	})

	for _, h := range []struct {
		name    string
		handoff AUDSecret
		forward bool
	}{
		{name: "candidate-only", handoff: candidateOnly, forward: false},
		{name: "committed", handoff: committedLKG, forward: true},
	} {
		gw, _ := Translate(testOutageGatewayInputs(outage, []v1alpha1.AccessApplication{orgOutageApp()},
			map[types.NamespacedName]AUDSecret{appKey: h.handoff}))
		if len(gw.Domains) == 0 {
			t.Fatalf("%s: expected a compiled domain", h.name)
		}
		if d := gw.Domains[0]; h.forward && d.Guard != ir.GuardForwarding {
			t.Fatalf("%s: expected LKG GuardForwarding, got %#v", h.name, d)
		} else if !h.forward && d.Guard != ir.GuardBlocked {
			t.Fatalf("%s: expected GuardBlocked, got %#v", h.name, d)
		}
	}
}

// A fresh Gateway-only token never observed an organization: unprotected
// routes still compile, Access-protected routes fail closed (G3).
func TestTranslateFreshGatewayOnlyTokenFailsClosedForAccess(t *testing.T) {
	org := &metav1.Condition{Status: metav1.ConditionFalse, Reason: "PermissionDenied"}

	gw, _ := Translate(testOutageGatewayInputs(orgOutageAccount(org, false), nil, nil))
	if len(gw.Domains) == 0 || gw.Domains[0].Guard != ir.GuardUnprotected || gw.Domains[0].Access != nil {
		t.Fatalf("expected unprotected route to forward without Access, got %#v", gw.Domains)
	}

	appKey := types.NamespacedName{Namespace: "apps", Name: "app"}
	auds := map[types.NamespacedName]AUDSecret{appKey: {AUD: "aud-1", ApplicationID: "cf-app-1", AccountID: orgOutageAccountID, Ready: true}}
	for name, handoffs := range map[string]map[types.NamespacedName]AUDSecret{"no-handoff": nil, "with-handoff": auds} {
		gw, _ = Translate(testOutageGatewayInputs(orgOutageAccount(org, false), []v1alpha1.AccessApplication{orgOutageApp()}, handoffs))
		if len(gw.Domains) == 0 || gw.Domains[0].Guard != ir.GuardBlocked || gw.Domains[0].BlockReason != ir.BlockReasonAccessNotReady {
			t.Fatalf("%s: expected protected route GuardBlocked/AccessNotReady, got %#v", name, gw.Domains)
		}
	}
}
