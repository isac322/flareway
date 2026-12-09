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

func testOutageGatewayInputs(acct *v1alpha1.CloudflareAccount, apps []v1alpha1.AccessApplication, auds map[types.NamespacedName]AUDSecret) Inputs {
	host := gatewayv1.Hostname("app.example.com")
	sec := gatewayv1.SectionName("web")
	p80 := gatewayv1.PortNumber(80)
	return Inputs{
		GatewayClass: &gatewayv1.GatewayClass{
			ObjectMeta: metav1.ObjectMeta{Name: "flareway"},
			Spec:       gatewayv1.GatewayClassSpec{ControllerName: ControllerName},
		},
		Gateway: &gatewayv1.Gateway{
			ObjectMeta: metav1.ObjectMeta{Name: "edge", Namespace: "apps", UID: "gw-uid", Generation: 1},
			Spec: gatewayv1.GatewaySpec{
				GatewayClassName: "flareway",
				Infrastructure: &gatewayv1.GatewayInfrastructure{ParametersRef: &gatewayv1.LocalParametersReference{
					Group: v1alpha1.Group, Kind: "CloudflareTunnel", Name: "edge",
				}},
				Listeners: []gatewayv1.Listener{{Name: sec, Hostname: &host, Port: 443, Protocol: gatewayv1.HTTPSProtocolType}},
			},
		},
		HTTPRoutes: []gatewayv1.HTTPRoute{{
			ObjectMeta: metav1.ObjectMeta{Name: "route-a", Namespace: "apps", Generation: 1},
			Spec: gatewayv1.HTTPRouteSpec{
				CommonRouteSpec: gatewayv1.CommonRouteSpec{ParentRefs: []gatewayv1.ParentReference{{Name: "edge", SectionName: &sec}}},
				Hostnames:       []gatewayv1.Hostname{host},
				Rules: []gatewayv1.HTTPRouteRule{{
					Matches:     []gatewayv1.HTTPRouteMatch{{Path: &gatewayv1.HTTPPathMatch{Type: ptrTo(gatewayv1.PathMatchPathPrefix), Value: ptrTo("/a")}}},
					BackendRefs: []gatewayv1.HTTPBackendRef{{BackendRef: gatewayv1.BackendRef{BackendObjectReference: gatewayv1.BackendObjectReference{Name: "svc", Port: &p80}}}},
				}},
			},
		}},
		Namespaces: []corev1.Namespace{{
			ObjectMeta: metav1.ObjectMeta{Name: "apps", Labels: map[string]string{"kubernetes.io/metadata.name": "apps"}},
		}},
		CloudflareAccount: acct,
		CloudflareTunnel: &v1alpha1.CloudflareTunnel{
			ObjectMeta: metav1.ObjectMeta{Name: "edge", Namespace: "apps", Generation: 1},
			Spec:       v1alpha1.CloudflareTunnelSpec{AccountRef: corev1.LocalObjectReference{Name: acct.Name}, ManagementPolicy: v1alpha1.ManagementPolicyManaged},
			Status: v1alpha1.CloudflareTunnelStatus{
				TunnelID: "tid", AccountID: acct.Spec.AccountID, OwnershipVerified: true,
				ConnectorTokenSecretRef: &corev1.LocalObjectReference{Name: "ctok"},
				GatewayRef:              &corev1.LocalObjectReference{Name: "edge"},
				GatewayUID:              "gw-uid",
			},
		},
		AccessApplications: apps,
		AUDSecrets:         auds,
	}
}

func ptrTo[T any](v T) *T { return &v }

// QA-04 & QA-05: Translate rejects mismatched Status.Verified.AccountID (including OriginJWTDisabled)
// while allowing legacy v0.6.0 objects where Verified.AccountID is empty.
func TestTranslateRejectsMismatchedVerifiedAccountID(t *testing.T) {
	sec := gatewayv1.SectionName("web")
	acct := func(verifiedAccountID string) *v1alpha1.CloudflareAccount {
		return &v1alpha1.CloudflareAccount{
			ObjectMeta: metav1.ObjectMeta{Name: "acct", Generation: 1},
			Spec: v1alpha1.CloudflareAccountSpec{
				AccountID: "acct-new",
				Grants: []v1alpha1.CloudflareAccountGrant{{
					NamespaceSelector:    metav1.LabelSelector{MatchLabels: map[string]string{"kubernetes.io/metadata.name": "apps"}},
					Hostnames:            []string{"*.example.com"},
					Zones:                []string{"example.com"},
					Exposures:            []v1alpha1.Exposure{v1alpha1.ExposurePublic},
					UnprotectedHostnames: []string{"*.example.com"},
				}},
			},
			Status: v1alpha1.CloudflareAccountStatus{
				Verified: v1alpha1.CloudflareAccountVerifiedStatus{
					AccountID: verifiedAccountID, TeamName: "team", AuthDomain: "team.cloudflareaccess.com",
				},
				Conditions: []metav1.Condition{
					{Type: v1alpha1.CloudflareAccountConditionAccepted, Status: metav1.ConditionFalse, Reason: "CredentialsInvalid", ObservedGeneration: 1},
					{Type: v1alpha1.CloudflareAccountConditionCredentialsValid, Status: metav1.ConditionFalse, Reason: "CredentialsInvalid", ObservedGeneration: 1},
				},
			},
		}
	}

	appKey := types.NamespacedName{Namespace: "apps", Name: "app"}
	auds := map[types.NamespacedName]AUDSecret{
		appKey: {AUD: "aud-1", ApplicationID: "cf-app-1", AccountID: "acct-new", Ready: true},
	}

	requiredApp := v1alpha1.AccessApplication{
		ObjectMeta: metav1.ObjectMeta{Name: "app", Namespace: "apps"},
		Spec: v1alpha1.AccessApplicationSpec{
			AccountRef: corev1.LocalObjectReference{Name: "acct"},
			Type:       v1alpha1.AccessApplicationTypeSelfHosted,
			SelfHosted: &v1alpha1.AccessSelfHostedApplicationSpec{},
			TargetRefs: []gatewayv1.LocalPolicyTargetReferenceWithSectionName{{Group: "gateway.networking.k8s.io", Kind: "Gateway", Name: "edge", SectionName: &sec}},
		},
	}
	disabledApp := requiredApp
	disabledApp.Spec.OriginJWT = v1alpha1.AccessOriginJWTSpec{Mode: v1alpha1.AccessOriginJWTModeDisabled}

	// Mismatched AccountID fails closed (GuardBlocked) for both Required and Disabled OriginJWT.
	for _, tc := range []struct {
		name               string
		app                v1alpha1.AccessApplication
		allowDisabledLabel bool
	}{
		{name: "origin-jwt-required", app: requiredApp},
		{name: "origin-jwt-disabled", app: disabledApp, allowDisabledLabel: true},
	} {
		t.Run(tc.name+"/mismatched", func(t *testing.T) {
			in := testOutageGatewayInputs(acct("acct-old"), []v1alpha1.AccessApplication{tc.app}, auds)
			if tc.allowDisabledLabel {
				in.Namespaces[0].Labels[allowOriginJWTDisableLabel] = "true"
			}
			gw, _ := Translate(in)
			if len(gw.Domains) == 0 || gw.Domains[0].Guard != ir.GuardBlocked {
				t.Fatalf("expected GuardBlocked on Verified.AccountID mismatch, got %#v", gw.Domains)
			}
		})
		t.Run(tc.name+"/cleared-verified", func(t *testing.T) {
			cleared := acct("")
			cleared.Status.Verified = v1alpha1.CloudflareAccountVerifiedStatus{}
			in := testOutageGatewayInputs(cleared, []v1alpha1.AccessApplication{tc.app}, auds)
			if tc.allowDisabledLabel {
				in.Namespaces[0].Labels[allowOriginJWTDisableLabel] = "true"
			}
			gw, _ := Translate(in)
			if len(gw.Domains) == 0 || gw.Domains[0].Guard != ir.GuardBlocked {
				t.Fatalf("expected GuardBlocked when Status.Verified is cleared, got %#v", gw.Domains)
			}
		})
		t.Run(tc.name+"/legacy-stale-generation", func(t *testing.T) {
			staleLegacy := acct("")
			staleLegacy.Generation = 2
			staleLegacy.Status.Conditions[0].ObservedGeneration = 1
			in := testOutageGatewayInputs(staleLegacy, []v1alpha1.AccessApplication{tc.app}, auds)
			if tc.allowDisabledLabel {
				in.Namespaces[0].Labels[allowOriginJWTDisableLabel] = "true"
			}
			gw, _ := Translate(in)
			if len(gw.Domains) == 0 || gw.Domains[0].Guard != ir.GuardBlocked {
				t.Fatalf("expected GuardBlocked for legacy empty Verified.AccountID when Accepted.ObservedGeneration lags Spec.Generation, got %#v", gw.Domains)
			}
		})
		t.Run(tc.name+"/handoff-old-account", func(t *testing.T) {
			oldAUDs := map[types.NamespacedName]AUDSecret{
				appKey: {AUD: "aud-1", ApplicationID: "cf-app-1", AccountID: "acct-old", Ready: true},
			}
			in := testOutageGatewayInputs(acct("acct-new"), []v1alpha1.AccessApplication{tc.app}, oldAUDs)
			in.CloudflareTunnel.Status.AccountID = "acct-old"
			if tc.allowDisabledLabel {
				in.Namespaces[0].Labels[allowOriginJWTDisableLabel] = "true"
			}
			gw, _ := Translate(in)
			if len(gw.Domains) == 0 || gw.Domains[0].Guard != ir.GuardBlocked {
				t.Fatalf("expected GuardBlocked when AUD handoff / tunnel carry old AccountID, got %#v", gw.Domains)
			}
		})
	}

	// Matching AccountID and legacy empty AccountID both allow LKG forwarding during outage.
	for _, verifiedID := range []string{"acct-new", ""} {
		gw, _ := Translate(testOutageGatewayInputs(acct(verifiedID), []v1alpha1.AccessApplication{requiredApp}, auds))
		if len(gw.Domains) == 0 || gw.Domains[0].Guard != ir.GuardForwarding || gw.Domains[0].Access == nil || gw.Domains[0].Access.AuthDomain != "team.cloudflareaccess.com" {
			t.Fatalf("expected GuardForwarding for verifiedID=%q, got %#v", verifiedID, gw.Domains)
		}
	}
}

// QA-06 & QA-10: Mixed active + unprovisioned AccessApplications and converged Pending private routes under outage.
func TestTranslateMixedAndPrivateAccountOutageLKG(t *testing.T) {
	acct := &v1alpha1.CloudflareAccount{
		ObjectMeta: metav1.ObjectMeta{Name: "acct", Generation: 1},
		Spec: v1alpha1.CloudflareAccountSpec{
			AccountID: "0123456789abcdef0123456789abcdef",
			Grants: []v1alpha1.CloudflareAccountGrant{{
				NamespaceSelector: metav1.LabelSelector{},
				Hostnames:         []string{"*.example.com"},
				Zones:             []string{"example.com"},
				Exposures:         []v1alpha1.Exposure{v1alpha1.ExposurePublic, v1alpha1.ExposurePrivate},
				PlatformObjects:   v1alpha1.GrantPermissionAllowed,
				PrivateRoutes: &v1alpha1.CloudflarePrivateRouteGrant{
					NetworkRouteSelector:  &metav1.LabelSelector{},
					HostnameRouteSelector: &metav1.LabelSelector{},
				},
			}},
		},
		Status: v1alpha1.CloudflareAccountStatus{
			Verified: v1alpha1.CloudflareAccountVerifiedStatus{
				AccountID: "0123456789abcdef0123456789abcdef", TeamName: "team", AuthDomain: "team.cloudflareaccess.com",
			},
			Conditions: []metav1.Condition{
				{Type: v1alpha1.CloudflareAccountConditionAccepted, Status: metav1.ConditionFalse, Reason: "CredentialsInvalid"},
				{Type: v1alpha1.CloudflareAccountConditionCredentialsValid, Status: metav1.ConditionFalse, Reason: "CredentialsInvalid"},
			},
		},
	}

	// Converged VirtualNetwork + NetworkRoute + HostnameRoute with Accepted=False(Pending) under outage.
	inputs := privateAccessInputs()
	inputs.CloudflareAccount = acct
	inputs.Namespaces = append(inputs.Namespaces, corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "apps", Labels: map[string]string{"kubernetes.io/metadata.name": "apps"}}})
	inputs.CloudflareTunnel = &v1alpha1.CloudflareTunnel{
		ObjectMeta: metav1.ObjectMeta{Name: "edge", Namespace: "tenant"},
		Spec: v1alpha1.CloudflareTunnelSpec{
			AccountRef: corev1.LocalObjectReference{Name: "acct"}, ManagementPolicy: v1alpha1.ManagementPolicyManaged,
			Listeners: []v1alpha1.CloudflareTunnelListener{{Name: "private", Exposure: v1alpha1.ExposurePrivate, VirtualNetworkRef: &corev1.LocalObjectReference{Name: "prod"}}},
		},
		Status: v1alpha1.CloudflareTunnelStatus{TunnelID: "tunnel", AccountID: acct.Spec.AccountID, OwnershipVerified: true},
	}
	inputs.CloudflareTunnels = []v1alpha1.CloudflareTunnel{*inputs.CloudflareTunnel}
	inputs.VirtualNetworks = []v1alpha1.VirtualNetwork{{
		ObjectMeta: metav1.ObjectMeta{Name: "prod", Namespace: "tenant", Generation: 1},
		Spec:       v1alpha1.VirtualNetworkSpec{AccountRef: corev1.LocalObjectReference{Name: "acct"}},
		Status: v1alpha1.VirtualNetworkStatus{
			VirtualNetworkID: "vnet-prod", ObservedGeneration: 1,
			AppliedGeneration: 1, AppliedAccountID: acct.Spec.AccountID,
			Conditions: []metav1.Condition{{Type: v1alpha1.PrivateNetworkConditionAccepted, Status: metav1.ConditionFalse, Reason: "Pending", ObservedGeneration: 1}},
		},
	}}
	for i := range inputs.NetworkRoutes {
		inputs.NetworkRoutes[i].Spec.AccountRef.Name = "acct"
		inputs.NetworkRoutes[i].Spec.TunnelRef = v1alpha1.TunnelReference{Name: "edge"}
		inputs.NetworkRoutes[i].Generation = 1
		inputs.NetworkRoutes[i].Status.ObservedGeneration = 1
		inputs.NetworkRoutes[i].Status.Applied.ObservedGeneration = 1
		inputs.NetworkRoutes[i].Status.Applied.AccountID = acct.Spec.AccountID
		inputs.NetworkRoutes[i].Status.Conditions = []metav1.Condition{{Type: v1alpha1.PrivateNetworkConditionAccepted, Status: metav1.ConditionFalse, Reason: "Pending", ObservedGeneration: 1}}
	}
	if got := privateListenerVNetID(inputs, "private"); got != "vnet-prod" {
		t.Fatalf("expected Pending LKG VirtualNetwork ID during account outage, got %q", got)
	}
	if !privateRoutesRequireWARP(inputs) {
		t.Fatal("expected Pending LKG NetworkRoute to keep WARP routing active during account outage")
	}

	app := &v1alpha1.AccessApplication{
		ObjectMeta: metav1.ObjectMeta{Name: "db", Namespace: "tenant"},
		Spec: v1alpha1.AccessApplicationSpec{
			AccountRef: corev1.LocalObjectReference{Name: "acct"},
			Type:       v1alpha1.AccessApplicationTypeSelfHosted,
			SelfHosted: &v1alpha1.AccessSelfHostedApplicationSpec{},
			Destinations: []v1alpha1.AccessApplicationDestinationSpec{privateDestination(v1alpha1.AccessPrivateDestinationSpec{
				NetworkRouteRef: &corev1.LocalObjectReference{Name: "services"}, PortRange: "5432",
			})},
		},
	}
	compiled := CompilePrivateDestinations(inputs, app)
	if !compiled.Accepted {
		t.Fatalf("expected converged Pending private route to stay accepted during outage, got %#v", compiled)
	}

	// Dependency recovery race: CloudflareAccount just recovered to Accepted=True while
	// VirtualNetwork and NetworkRoute are still Pending from the outage.
	inputs.CloudflareAccount.Status.Conditions = []metav1.Condition{
		{Type: v1alpha1.CloudflareAccountConditionAccepted, Status: metav1.ConditionTrue, Reason: "Accepted", ObservedGeneration: 1},
		{Type: v1alpha1.CloudflareAccountConditionCredentialsValid, Status: metav1.ConditionTrue, Reason: "Verified", ObservedGeneration: 1},
	}
	if got := privateListenerVNetID(inputs, "private"); got != "vnet-prod" {
		t.Fatalf("expected Pending VirtualNetwork LKG to hold during account recovery race, got %q", got)
	}
	if compiled := CompilePrivateDestinations(inputs, app); !compiled.Accepted {
		t.Fatalf("expected Pending NetworkRoute LKG to stay accepted during account recovery race, got %#v", compiled)
	}

	// Withdrawing the namespace grant must reject Pending VirtualNetwork and NetworkRoute even during account outage.
	revokedAcct := acct.DeepCopy()
	revokedAcct.Status.Conditions = []metav1.Condition{
		{Type: v1alpha1.CloudflareAccountConditionAccepted, Status: metav1.ConditionFalse, Reason: "CredentialsInvalid", ObservedGeneration: 1},
	}
	revokedAcct.Spec.Grants = nil
	revokedInputs := inputs
	revokedInputs.CloudflareAccount = revokedAcct
	if got := privateListenerVNetID(revokedInputs, "private"); got != "" {
		t.Fatalf("expected Pending VirtualNetwork LKG to fail closed when grant is withdrawn, got %q", got)
	}
	if compiled := CompilePrivateDestinations(revokedInputs, app); compiled.Accepted {
		t.Fatalf("expected Pending NetworkRoute LKG to fail closed when grant is withdrawn, got %#v", compiled)
	}

	// Unapplied spec edit on VirtualNetwork (AppliedGeneration lags Generation) must fail closed.
	inputs.VirtualNetworks[0].Generation = 2
	inputs.VirtualNetworks[0].Status.ObservedGeneration = 2
	inputs.VirtualNetworks[0].Status.Conditions[0].ObservedGeneration = 2
	if got := privateListenerVNetID(inputs, "private"); got != "" {
		t.Fatalf("expected VirtualNetwork with unapplied spec edit (AppliedGeneration=1, Generation=2) to be rejected, got %q", got)
	}

	// Non-Pending rejection on NetworkRoute must still fail closed even during account outage.
	inputs.NetworkRoutes[0].Status.Conditions[0].Reason = "RefNotPermitted"
	rejected := CompilePrivateDestinations(inputs, app)
	if rejected.Accepted {
		t.Fatalf("expected rejected NetworkRoute to fail closed during account outage, got %#v", rejected)
	}

	// Mixed active + unprovisioned AccessApplications on the same Gateway host:
	// Application audience scope keeps active app forwarding and blocks unprovisioned;
	// Hostname audience scope blocks the host fail-closed.
	sec := gatewayv1.SectionName("web")
	routeA := gatewayv1.ObjectName("route-a")
	routeB := gatewayv1.ObjectName("route-b")
	activeApp := v1alpha1.AccessApplication{
		ObjectMeta: metav1.ObjectMeta{Name: "app-a", Namespace: "apps"},
		Spec: v1alpha1.AccessApplicationSpec{
			AccountRef: corev1.LocalObjectReference{Name: "acct"},
			Type:       v1alpha1.AccessApplicationTypeSelfHosted,
			SelfHosted: &v1alpha1.AccessSelfHostedApplicationSpec{},
			TargetRefs: []gatewayv1.LocalPolicyTargetReferenceWithSectionName{{Group: "gateway.networking.k8s.io", Kind: "HTTPRoute", Name: routeA}},
		},
	}
	newApp := v1alpha1.AccessApplication{
		ObjectMeta: metav1.ObjectMeta{Name: "app-b", Namespace: "apps"},
		Spec: v1alpha1.AccessApplicationSpec{
			AccountRef: corev1.LocalObjectReference{Name: "acct"},
			Type:       v1alpha1.AccessApplicationTypeSelfHosted,
			SelfHosted: &v1alpha1.AccessSelfHostedApplicationSpec{},
			TargetRefs: []gatewayv1.LocalPolicyTargetReferenceWithSectionName{{Group: "gateway.networking.k8s.io", Kind: "HTTPRoute", Name: routeB}},
		},
	}
	mixedInputs := testOutageGatewayInputs(acct, []v1alpha1.AccessApplication{activeApp, newApp}, map[types.NamespacedName]AUDSecret{
		{Namespace: "apps", Name: "app-a"}: {AUD: "aud-a", ApplicationID: "cf-a", AccountID: acct.Spec.AccountID, Ready: true},
	})
	p80 := gatewayv1.PortNumber(80)
	mixedInputs.HTTPRoutes = append(mixedInputs.HTTPRoutes, gatewayv1.HTTPRoute{
		ObjectMeta: metav1.ObjectMeta{Name: "route-b", Namespace: "apps", Generation: 1},
		Spec: gatewayv1.HTTPRouteSpec{
			CommonRouteSpec: gatewayv1.CommonRouteSpec{ParentRefs: []gatewayv1.ParentReference{{Name: "edge", SectionName: &sec}}},
			Hostnames:       []gatewayv1.Hostname{"app.example.com"},
			Rules: []gatewayv1.HTTPRouteRule{{
				Matches:     []gatewayv1.HTTPRouteMatch{{Path: &gatewayv1.HTTPPathMatch{Type: ptrTo(gatewayv1.PathMatchPathPrefix), Value: ptrTo("/b")}}},
				BackendRefs: []gatewayv1.HTTPBackendRef{{BackendRef: gatewayv1.BackendRef{BackendObjectReference: gatewayv1.BackendObjectReference{Name: "svc", Port: &p80}}}},
			}},
		},
	})
	gwAppScope, _ := Translate(mixedInputs)
	var activeGuard, newGuard string
	for _, d := range gwAppScope.Domains {
		if d.AccessApplication == "apps/app-a" {
			activeGuard = d.Guard
		}
		if d.AccessApplication == "apps/app-b" {
			newGuard = d.Guard
		}
	}
	if activeGuard != ir.GuardForwarding || newGuard != ir.GuardBlocked {
		t.Fatalf("Application scope mixed domains = (active=%v, new=%v), want (Forwarding, Blocked)", activeGuard, newGuard)
	}

	mixedInputs.AccessApplications[0].Spec.OriginJWT.AudienceScope = v1alpha1.AccessOriginJWTAudienceScopeHostname
	gwHostScope, _ := Translate(mixedInputs)
	var hostScopeActiveGuard, hostScopeNewGuard string
	for _, d := range gwHostScope.Domains {
		if d.AccessApplication == "apps/app-a" {
			hostScopeActiveGuard = d.Guard
		}
		if d.AccessApplication == "apps/app-b" {
			hostScopeNewGuard = d.Guard
		}
	}
	if hostScopeActiveGuard != ir.GuardForwarding || hostScopeNewGuard != ir.GuardBlocked {
		t.Fatalf("Hostname scope with unprovisioned peer = (active=%v, new=%v), want (Forwarding, Blocked)", hostScopeActiveGuard, hostScopeNewGuard)
	}
}

func TestOutageLegacyV061AUDHandoffAndPrivateRouteTargetAuthz(t *testing.T) {
	const acctID = "0123456789abcdef0123456789abcdef"

	// Legacy v0.6.1 account without status.verified.accountId and AUD handoff without accountId.
	legacyAcct := &v1alpha1.CloudflareAccount{
		ObjectMeta: metav1.ObjectMeta{Name: "acct", Generation: 1},
		Spec: v1alpha1.CloudflareAccountSpec{
			AccountID: acctID,
			Grants: []v1alpha1.CloudflareAccountGrant{{
				NamespaceSelector: metav1.LabelSelector{},
				Hostnames:         []string{"*"},
				Zones:             []string{"*"},
				Exposures:         []v1alpha1.Exposure{v1alpha1.ExposurePublic},
				PlatformObjects:   v1alpha1.GrantPermissionAllowed,
			}},
		},
		Status: v1alpha1.CloudflareAccountStatus{
			Verified: v1alpha1.CloudflareAccountVerifiedStatus{
				TeamName:   "team",
				AuthDomain: "team.cloudflareaccess.com",
				Zones:      []v1alpha1.CloudflareVerifiedZone{{ID: "zone-1", Name: "example.com"}},
			},
			Conditions: []metav1.Condition{
				{Type: v1alpha1.CloudflareAccountConditionAccepted, Status: metav1.ConditionFalse, Reason: "CredentialsInvalid", ObservedGeneration: 1},
				{Type: v1alpha1.CloudflareAccountConditionCredentialsValid, Status: metav1.ConditionFalse, Reason: "CredentialsInvalid", ObservedGeneration: 1},
			},
		},
	}
	legacyApp := []v1alpha1.AccessApplication{{
		ObjectMeta: metav1.ObjectMeta{Name: "app-a", Namespace: "apps"},
		Spec: v1alpha1.AccessApplicationSpec{
			AccountRef: corev1.LocalObjectReference{Name: "acct"},
			Type:       v1alpha1.AccessApplicationTypeSelfHosted,
			SelfHosted: &v1alpha1.AccessSelfHostedApplicationSpec{},
			TargetRefs: []gatewayv1.LocalPolicyTargetReferenceWithSectionName{{Group: "gateway.networking.k8s.io", Kind: "HTTPRoute", Name: "route-a"}},
		},
	}}
	in := testOutageGatewayInputs(legacyAcct, legacyApp, map[types.NamespacedName]AUDSecret{
		{Namespace: "apps", Name: "app-a"}: {AUD: "aud-a", ApplicationID: "cf-a", AccountID: "", Ready: true},
	})
	guardForApp := func(gw *ir.Gateway, appKey string) string {
		for _, d := range gw.Domains {
			if d.AccessApplication == appKey {
				return d.Guard
			}
		}
		return ""
	}
	gwLegacy, _ := Translate(in)
	if guardForApp(gwLegacy, "apps/app-a") != ir.GuardBlocked {
		t.Fatalf("empty-accountId AUD handoff during outage must fail closed, got %#v", gwLegacy.Domains)
	}

	// Once status.verified.accountId and handoff accountId match, outage stays Forwarding.
	boundIn := in
	boundAcct := legacyAcct.DeepCopy()
	boundAcct.Status.Verified.AccountID = acctID
	boundIn.CloudflareAccount = boundAcct
	boundIn.AUDSecrets = map[types.NamespacedName]AUDSecret{
		{Namespace: "apps", Name: "app-a"}: {AUD: "aud-a", ApplicationID: "cf-a", AccountID: acctID, Ready: true},
	}
	gwBound, _ := Translate(boundIn)
	if guardForApp(gwBound, "apps/app-a") != ir.GuardForwarding {
		t.Fatalf("account-bound AUD handoff during outage should stay Forwarding, got %#v", gwBound.Domains)
	}

	// Mismatched tunnel account during outage must fail closed even when AUD handoff matches accountID.
	badTunnel := boundIn.CloudflareTunnel.DeepCopy()
	badTunnel.Status.AccountID = "99999999999999999999999999999999"
	badTunnelIn := boundIn
	badTunnelIn.CloudflareTunnel = badTunnel
	gwBadTunnel, _ := Translate(badTunnelIn)
	if guardForApp(gwBadTunnel, "apps/app-a") != ir.GuardBlocked {
		t.Fatalf("mismatched tunnel account must fail closed during outage, got %#v", gwBadTunnel.Domains)
	}

	// Pending HostnameRoute/NetworkRoute target namespace grant and allowedNamespaces checks.
	privAcct := &v1alpha1.CloudflareAccount{
		ObjectMeta: metav1.ObjectMeta{Name: "acct", Generation: 1},
		Spec: v1alpha1.CloudflareAccountSpec{
			AccountID: acctID,
			Grants: []v1alpha1.CloudflareAccountGrant{
				{
					NamespaceSelector: metav1.LabelSelector{MatchLabels: map[string]string{"role": "source"}},
					PlatformObjects:   v1alpha1.GrantPermissionAllowed,
				},
				{
					NamespaceSelector: metav1.LabelSelector{MatchLabels: map[string]string{"role": "target"}},
					Exposures:         []v1alpha1.Exposure{v1alpha1.ExposurePrivate},
					Hostnames:         []string{"db.internal.example"},
					PrivateRoutes: &v1alpha1.CloudflarePrivateRouteGrant{
						NetworkRouteSelector:  &metav1.LabelSelector{},
						HostnameRouteSelector: &metav1.LabelSelector{},
					},
				},
			},
		},
		Status: v1alpha1.CloudflareAccountStatus{
			Verified: v1alpha1.CloudflareAccountVerifiedStatus{AccountID: acctID},
			Conditions: []metav1.Condition{
				{Type: v1alpha1.CloudflareAccountConditionAccepted, Status: metav1.ConditionFalse, Reason: "CredentialsInvalid", ObservedGeneration: 1},
			},
		},
	}
	nsSource := corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "source-ns", Labels: map[string]string{"role": "source"}}}
	nsTarget := corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "target-ns", Labels: map[string]string{"role": "target"}}}
	nr := v1alpha1.NetworkRoute{
		ObjectMeta: metav1.ObjectMeta{Name: "nr-cross", Namespace: "source-ns", Generation: 1},
		Spec: v1alpha1.NetworkRouteSpec{
			AccountRef:        corev1.LocalObjectReference{Name: "acct"},
			Network:           "10.10.0.0/24",
			TunnelRef:         v1alpha1.TunnelReference{Name: "edge", Namespace: "target-ns"},
			AllowedNamespaces: v1alpha1.AllowedNamespaces{From: v1alpha1.AllowedNamespaceFromAll},
		},
		Status: v1alpha1.NetworkRouteStatus{
			RouteID:            "nr-1",
			ObservedGeneration: 1,
			Applied: v1alpha1.NetworkRouteAppliedStatus{
				ObservedGeneration: 1, AccountID: acctID, Network: "10.10.0.0/24", TunnelID: "tunnel", VirtualNetworkID: "vnet-prod",
			},
			Conditions: []metav1.Condition{{Type: v1alpha1.PrivateNetworkConditionAccepted, Status: metav1.ConditionFalse, Reason: "Pending", ObservedGeneration: 1}},
		},
	}
	hr := v1alpha1.HostnameRoute{
		ObjectMeta: metav1.ObjectMeta{Name: "hr-cross", Namespace: "source-ns", Generation: 1},
		Spec: v1alpha1.HostnameRouteSpec{
			AccountRef:        corev1.LocalObjectReference{Name: "acct"},
			Hostname:          "db.internal.example",
			TunnelRef:         v1alpha1.TunnelReference{Name: "edge", Namespace: "target-ns"},
			AllowedNamespaces: v1alpha1.AllowedNamespaces{From: v1alpha1.AllowedNamespaceFromAll},
		},
		Status: v1alpha1.HostnameRouteStatus{
			RouteID:            "hr-1",
			ObservedGeneration: 1,
			Applied: v1alpha1.HostnameRouteAppliedStatus{
				ObservedGeneration: 1, AccountID: acctID, Hostname: "db.internal.example", TunnelID: "tunnel",
			},
			Conditions: []metav1.Condition{{Type: v1alpha1.PrivateNetworkConditionAccepted, Status: metav1.ConditionFalse, Reason: "Pending", ObservedGeneration: 1}},
		},
	}
	edgeTunnel := v1alpha1.CloudflareTunnel{
		ObjectMeta: metav1.ObjectMeta{Name: "edge", Namespace: "target-ns"},
		Spec: v1alpha1.CloudflareTunnelSpec{
			AccountRef:       corev1.LocalObjectReference{Name: "acct"},
			ManagementPolicy: v1alpha1.ManagementPolicyManaged,
		},
		Status: v1alpha1.CloudflareTunnelStatus{
			TunnelID: "tunnel", AccountID: acctID, OwnershipVerified: true,
		},
	}
	routeInputs := Inputs{
		CloudflareAccount: privAcct,
		Namespaces:        []corev1.Namespace{nsSource, nsTarget},
		CloudflareTunnels: []v1alpha1.CloudflareTunnel{edgeTunnel},
	}
	if !networkRouteAppliedCurrentForInputs(&nr, routeInputs, true) {
		t.Fatal("expected Pending NetworkRoute with permitted target namespace and PrivateRoutes grant to stay LKG")
	}
	if !hostnameRouteAppliedCurrentForInputs(&hr, routeInputs, true) {
		t.Fatal("expected Pending HostnameRoute with permitted target namespace and PrivateRoutes grant to stay LKG")
	}

	// Deleting or missing target CloudflareTunnel / WARPConnector must fail closed for Pending routes.
	deletingTunnel := edgeTunnel
	now := metav1.Now()
	deletingTunnel.DeletionTimestamp = &now
	deletingIn := routeInputs
	deletingIn.CloudflareTunnels = []v1alpha1.CloudflareTunnel{deletingTunnel}
	if networkRouteAppliedCurrentForInputs(&nr, deletingIn, true) {
		t.Fatal("expected Pending NetworkRoute to fail closed when target CloudflareTunnel is deleting")
	}
	if hostnameRouteAppliedCurrentForInputs(&hr, deletingIn, true) {
		t.Fatal("expected Pending HostnameRoute to fail closed when target CloudflareTunnel is deleting")
	}
	missingTunnelIn := routeInputs
	missingTunnelIn.CloudflareTunnels = nil
	if networkRouteAppliedCurrentForInputs(&nr, missingTunnelIn, true) || hostnameRouteAppliedCurrentForInputs(&hr, missingTunnelIn, true) {
		t.Fatal("expected Pending private routes to fail closed when target CloudflareTunnel is missing")
	}

	warpConn := v1alpha1.WARPConnector{
		ObjectMeta: metav1.ObjectMeta{Name: "warp-edge", Namespace: "target-ns"},
		Spec:       v1alpha1.WARPConnectorSpec{AccountRef: corev1.LocalObjectReference{Name: "acct"}},
		Status: v1alpha1.WARPConnectorStatus{
			TunnelID: "warp-tunnel", AccountID: acctID, OwnershipVerified: true,
			Conditions: []metav1.Condition{{Type: v1alpha1.WARPConnectorConditionAccepted, Status: metav1.ConditionFalse, Reason: "Pending"}},
		},
	}
	warpNR := nr
	warpNR.Spec.TunnelRef = v1alpha1.TunnelReference{Kind: v1alpha1.TunnelReferenceKindWARPConnector, Name: "warp-edge", Namespace: "target-ns"}
	warpNR.Status.Applied.TunnelID = "warp-tunnel"
	warpHR := hr
	warpHR.Spec.TunnelRef = v1alpha1.TunnelReference{Kind: v1alpha1.TunnelReferenceKindWARPConnector, Name: "warp-edge", Namespace: "target-ns"}
	warpHR.Status.Applied.TunnelID = "warp-tunnel"
	warpAcct := privAcct.DeepCopy()
	warpAcct.Spec.Grants[1].PlatformObjects = v1alpha1.GrantPermissionAllowed
	warpIn := Inputs{
		CloudflareAccount: warpAcct,
		Namespaces:        []corev1.Namespace{nsSource, nsTarget},
		WARPConnectors:    []v1alpha1.WARPConnector{warpConn},
	}
	if !networkRouteAppliedCurrentForInputs(&warpNR, warpIn, true) || !hostnameRouteAppliedCurrentForInputs(&warpHR, warpIn, true) {
		t.Fatal("expected Pending routes targeting authorized credential-waiting WARPConnector to stay LKG")
	}
	revokedWarpIn := warpIn
	revokedWarpIn.CloudflareAccount = privAcct
	if networkRouteAppliedCurrentForInputs(&warpNR, revokedWarpIn, true) || hostnameRouteAppliedCurrentForInputs(&warpHR, revokedWarpIn, true) {
		t.Fatal("expected Pending routes to fail closed when target WARPConnector namespace lacks PlatformObjects grant")
	}
	rejectedWarp := warpConn
	rejectedWarp.Status.Conditions = []metav1.Condition{{Type: v1alpha1.WARPConnectorConditionAccepted, Status: metav1.ConditionFalse, Reason: "RefNotPermitted"}}
	rejectedWarpIn := warpIn
	rejectedWarpIn.WARPConnectors = []v1alpha1.WARPConnector{rejectedWarp}
	if networkRouteAppliedCurrentForInputs(&warpNR, rejectedWarpIn, true) || hostnameRouteAppliedCurrentForInputs(&warpHR, rejectedWarpIn, true) {
		t.Fatal("expected Pending routes to fail closed when target WARPConnector reports hard RefNotPermitted rejection")
	}
	deletingWarp := warpConn
	deletingWarp.DeletionTimestamp = &now
	warpIn.WARPConnectors = []v1alpha1.WARPConnector{deletingWarp}
	if networkRouteAppliedCurrentForInputs(&warpNR, warpIn, true) || hostnameRouteAppliedCurrentForInputs(&warpHR, warpIn, true) {
		t.Fatal("expected Pending routes to fail closed when target WARPConnector is deleting")
	}

	// Revoking target PrivateRoutes grant must fail closed for both Pending NetworkRoute and HostnameRoute.
	noTargetGrantAcct := privAcct.DeepCopy()
	noTargetGrantAcct.Spec.Grants[1].PrivateRoutes = nil
	noTargetIn := routeInputs
	noTargetIn.CloudflareAccount = noTargetGrantAcct
	if networkRouteAppliedCurrentForInputs(&nr, noTargetIn, true) {
		t.Fatal("expected Pending NetworkRoute to fail closed when target PrivateRoutes grant is missing")
	}
	if hostnameRouteAppliedCurrentForInputs(&hr, noTargetIn, true) {
		t.Fatal("expected Pending HostnameRoute to fail closed when target PrivateRoutes grant is missing")
	}

	// Restricting AllowedNamespaces to Same excludes cross-namespace target tunnel.
	sameNR := nr
	sameNR.Spec.AllowedNamespaces = v1alpha1.AllowedNamespaces{From: v1alpha1.AllowedNamespaceFromSame}
	if networkRouteAppliedCurrentForInputs(&sameNR, routeInputs, true) {
		t.Fatal("expected Pending NetworkRoute to fail closed when allowedNamespaces excludes target namespace")
	}
	sameHR := hr
	sameHR.Spec.AllowedNamespaces = v1alpha1.AllowedNamespaces{From: v1alpha1.AllowedNamespaceFromSame}
	if hostnameRouteAppliedCurrentForInputs(&sameHR, routeInputs, true) {
		t.Fatal("expected Pending HostnameRoute to fail closed when allowedNamespaces excludes target namespace")
	}
}
