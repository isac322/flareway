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
	discoveryv1 "k8s.io/api/discovery/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"

	v1alpha1 "github.com/isac322/flareway/api/v1alpha1"
	"github.com/isac322/flareway/internal/authz"
	"github.com/isac322/flareway/internal/ir"
)

func TestCrossNamespaceHTTPRouteAccountGrantDecision2A(t *testing.T) {
	allNamespaces := gatewayv1.NamespacesFromAll
	gwHost := gatewayv1.Hostname("*.example.test")
	routeHost := gatewayv1.Hostname("route.example.test")
	gwNS := gatewayv1.Namespace("gw-ns")
	p80 := gatewayv1.PortNumber(80)
	epPort := int32(8080)
	ready := true

	baseInputs := func(routeNSGrant *v1alpha1.CloudflareAccountGrant, conformance bool) Inputs {
		grants := []v1alpha1.CloudflareAccountGrant{{
			NamespaceSelector:    metav1.LabelSelector{MatchLabels: map[string]string{"ns": "gw-ns"}},
			Hostnames:            []string{"*.example.test"},
			Zones:                []string{"example.test"},
			Exposures:            []v1alpha1.Exposure{v1alpha1.ExposurePublic},
			UnprotectedHostnames: []string{"route.example.test"},
		}}
		if routeNSGrant != nil {
			grants = append(grants, *routeNSGrant)
		}
		cfg := &v1alpha1.GatewayClassConfig{
			ObjectMeta: metav1.ObjectMeta{Name: "cfg"},
			Spec: v1alpha1.GatewayClassConfigSpec{
				AccountRef:      &corev1.LocalObjectReference{Name: "acct"},
				ConformanceMode: conformance,
			},
		}
		acct := &v1alpha1.CloudflareAccount{
			ObjectMeta: metav1.ObjectMeta{Name: "acct"},
			Spec:       v1alpha1.CloudflareAccountSpec{AccountID: "acct-1", Grants: grants},
			Status: v1alpha1.CloudflareAccountStatus{
				Verified: v1alpha1.CloudflareAccountVerifiedStatus{
					AccountID: "acct-1",
					Zones:     []v1alpha1.CloudflareVerifiedZone{{ID: "z1", Name: "example.test"}},
				},
			},
		}
		tun := &v1alpha1.CloudflareTunnel{
			ObjectMeta: metav1.ObjectMeta{Name: "gw", Namespace: "gw-ns"},
			Spec:       v1alpha1.CloudflareTunnelSpec{AccountRef: corev1.LocalObjectReference{Name: "acct"}},
			Status:     v1alpha1.CloudflareTunnelStatus{TunnelID: "tid"},
		}
		return Inputs{
			Gateway: &gatewayv1.Gateway{
				ObjectMeta: metav1.ObjectMeta{Name: "gw", Namespace: "gw-ns", Generation: 1},
				Spec: gatewayv1.GatewaySpec{
					GatewayClassName: "flareway",
					Listeners: []gatewayv1.Listener{{
						Name:          "http",
						Hostname:      &gwHost,
						Port:          80,
						Protocol:      gatewayv1.HTTPProtocolType,
						AllowedRoutes: &gatewayv1.AllowedRoutes{Namespaces: &gatewayv1.RouteNamespaces{From: &allNamespaces}},
					}},
				},
			},
			GatewayClass: &gatewayv1.GatewayClass{
				ObjectMeta: metav1.ObjectMeta{Name: "flareway"},
				Spec:       gatewayv1.GatewayClassSpec{ControllerName: ControllerName},
			},
			GatewayClassConfig: cfg,
			CloudflareAccount:  acct,
			CloudflareTunnel:   tun,
			Namespaces: []corev1.Namespace{
				{ObjectMeta: metav1.ObjectMeta{Name: "gw-ns", Labels: map[string]string{"ns": "gw-ns"}}},
				{ObjectMeta: metav1.ObjectMeta{Name: "route-ns", Labels: map[string]string{"ns": "route-ns"}}},
			},
			HTTPRoutes: []gatewayv1.HTTPRoute{{
				ObjectMeta: metav1.ObjectMeta{Name: "r", Namespace: "route-ns", Generation: 1},
				Spec: gatewayv1.HTTPRouteSpec{
					CommonRouteSpec: gatewayv1.CommonRouteSpec{ParentRefs: []gatewayv1.ParentReference{{Name: "gw", Namespace: &gwNS}}},
					Hostnames:       []gatewayv1.Hostname{routeHost},
					Rules:           []gatewayv1.HTTPRouteRule{{BackendRefs: []gatewayv1.HTTPBackendRef{{BackendRef: gatewayv1.BackendRef{BackendObjectReference: gatewayv1.BackendObjectReference{Name: "svc", Port: &p80}}}}}},
				},
			}},
			Services: []corev1.Service{{
				ObjectMeta: metav1.ObjectMeta{Name: "svc", Namespace: "route-ns"},
				Spec:       corev1.ServiceSpec{ClusterIP: "10.96.0.10", Ports: []corev1.ServicePort{{Port: 80}}},
			}},
			EndpointSlices: []discoveryv1.EndpointSlice{{
				ObjectMeta:  metav1.ObjectMeta{Name: "svc-1", Namespace: "route-ns", Labels: map[string]string{discoveryv1.LabelServiceName: "svc"}},
				AddressType: discoveryv1.AddressTypeIPv4,
				Ports:       []discoveryv1.EndpointPort{{Port: &epPort}},
				Endpoints:   []discoveryv1.Endpoint{{Addresses: []string{"10.244.0.10"}, Conditions: discoveryv1.EndpointConditions{Ready: &ready}}},
			}},
		}
	}

	t.Run("denied when route namespace lacks CloudflareAccount hostname grant and does not inherit GuardUnprotected from Gateway namespace", func(t *testing.T) {
		gw, statuses := Translate(baseInputs(nil, false))
		if len(statuses.Gateway.Listeners) != 1 || statuses.Gateway.Listeners[0].AttachedRoutes != 0 {
			t.Fatalf("AttachedRoutes = %d, want 0", statuses.Gateway.Listeners[0].AttachedRoutes)
		}
		routeKey := types.NamespacedName{Namespace: "route-ns", Name: "r"}
		acc := meta.FindStatusCondition(statuses.HTTPRoutes[routeKey].Parents[0].Conditions, string(gatewayv1.RouteConditionAccepted))
		if acc == nil || acc.Status != metav1.ConditionFalse || acc.Reason != string(gatewayv1.RouteReasonNotAllowedByListeners) {
			t.Fatalf("HTTPRoute Accepted = %+v, want False/NotAllowedByListeners", acc)
		}
		for _, d := range gw.Domains {
			for _, vh := range d.VirtualHosts {
				if vh.Hostname == "route.example.test" && d.Guard == ir.GuardUnprotected {
					t.Fatalf("denied cross-ns route leaked into GuardUnprotected: %+v", d)
				}
			}
		}
	})

	t.Run("permitted when route namespace has hostname and exposure grant, but GuardUnprotected still requires route namespace unprotectedHostnames", func(t *testing.T) {
		gw, statuses := Translate(baseInputs(&v1alpha1.CloudflareAccountGrant{
			NamespaceSelector: metav1.LabelSelector{MatchLabels: map[string]string{"ns": "route-ns"}},
			Hostnames:         []string{"route.example.test"},
			Zones:             []string{"example.test"},
			Exposures:         []v1alpha1.Exposure{v1alpha1.ExposurePublic},
		}, false))
		if statuses.Gateway.Listeners[0].AttachedRoutes != 1 {
			t.Fatalf("AttachedRoutes = %d, want 1", statuses.Gateway.Listeners[0].AttachedRoutes)
		}
		routeKey := types.NamespacedName{Namespace: "route-ns", Name: "r"}
		acc := meta.FindStatusCondition(statuses.HTTPRoutes[routeKey].Parents[0].Conditions, string(gatewayv1.RouteConditionAccepted))
		if acc == nil || acc.Status != metav1.ConditionTrue {
			t.Fatalf("HTTPRoute Accepted = %+v, want True", acc)
		}
		// gw-ns had unprotectedHostnames for route.example.test, but route-ns did not; route must stay GuardBlocked.
		for _, d := range gw.Domains {
			if d.Guard == ir.GuardUnprotected {
				t.Fatalf("cross-ns HTTPRoute wrongly inherited GuardUnprotected from Gateway namespace: %+v", d)
			}
		}
	})

	t.Run("ConformanceMode keeps AllowedRoutes pure without CloudflareAccount grant checks", func(t *testing.T) {
		gw, statuses := Translate(baseInputs(nil, true))
		if !gw.ConformanceMode {
			t.Fatal("expected ConformanceMode=true")
		}
		if statuses.Gateway.Listeners[0].AttachedRoutes != 1 {
			t.Fatalf("ConformanceMode AttachedRoutes = %d, want 1", statuses.Gateway.Listeners[0].AttachedRoutes)
		}
		routeKey := types.NamespacedName{Namespace: "route-ns", Name: "r"}
		acc := meta.FindStatusCondition(statuses.HTTPRoutes[routeKey].Parents[0].Conditions, string(gatewayv1.RouteConditionAccepted))
		if acc == nil || acc.Status != metav1.ConditionTrue {
			t.Fatalf("ConformanceMode HTTPRoute Accepted = %+v, want True", acc)
		}
	})
}

func TestAccessPlatformDestinationsAndEmptyWildcardSkip(t *testing.T) {
	acct := &v1alpha1.CloudflareAccount{
		ObjectMeta: metav1.ObjectMeta{Name: "acct"},
		Spec: v1alpha1.CloudflareAccountSpec{
			AccountID: "acct-1",
			Grants: []v1alpha1.CloudflareAccountGrant{{
				NamespaceSelector: metav1.LabelSelector{MatchLabels: map[string]string{"ns": "tenant"}},
				Hostnames:         []string{"*.example.test"},
				Zones:             []string{"example.test"},
				Exposures:         []v1alpha1.Exposure{v1alpha1.ExposurePublic},
				PlatformObjects:   v1alpha1.GrantPermissionDenied,
			}},
		},
		Status: v1alpha1.CloudflareAccountStatus{
			Verified: v1alpha1.CloudflareAccountVerifiedStatus{
				AccountID:  "acct-1",
				TeamName:   "team",
				AuthDomain: "team.cloudflareaccess.com",
				Zones:      []v1alpha1.CloudflareVerifiedZone{{ID: "z1", Name: "example.test"}},
			},
		},
	}

	makeApp := func(dest v1alpha1.AccessApplicationDestinationSpec) *v1alpha1.AccessApplication {
		return &v1alpha1.AccessApplication{
			ObjectMeta: metav1.ObjectMeta{Name: "app", Namespace: "tenant", UID: "app-uid", Generation: 1},
			Spec: v1alpha1.AccessApplicationSpec{
				AccountRef:   corev1.LocalObjectReference{Name: "acct"},
				Type:         v1alpha1.AccessApplicationTypeSelfHosted,
				Application:  v1alpha1.AccessApplicationSettings{Name: "tenant/app"},
				Destinations: []v1alpha1.AccessApplicationDestinationSpec{dest},
			},
		}
	}

	// I2C-6: Worker, AllWorkers, and MCPServerPortal destinations require PlatformObjects=Allowed.
	for _, tc := range []struct {
		name string
		dest v1alpha1.AccessApplicationDestinationSpec
	}{
		{name: "Worker", dest: v1alpha1.AccessApplicationDestinationSpec{Type: v1alpha1.AccessApplicationDestinationWorker, Worker: &v1alpha1.AccessWorkerDestinationSpec{WorkerID: "w1"}}},
		{name: "AllWorkers", dest: v1alpha1.AccessApplicationDestinationSpec{Type: v1alpha1.AccessApplicationDestinationAllWorkers, AllWorkers: &v1alpha1.AccessAllWorkersDestinationSpec{}}},
		{name: "MCP", dest: v1alpha1.AccessApplicationDestinationSpec{Type: v1alpha1.AccessApplicationDestinationViaMCPServerPortal, ViaMCPServerPortal: &v1alpha1.AccessMCPServerPortalDestinationSpec{MCPServerID: "m1"}}},
	} {
		t.Run("denied_"+tc.name, func(t *testing.T) {
			app := makeApp(tc.dest)
			in := Inputs{
				CloudflareAccount: acct.DeepCopy(),
				Namespaces:        []corev1.Namespace{{ObjectMeta: metav1.ObjectMeta{Name: "tenant", Labels: map[string]string{"ns": "tenant"}}}},
			}
			comp := CompileAccessApplication(in, app)
			if comp.Accepted || comp.Reason != authz.ReasonRefNotPermitted {
				t.Fatalf("%s compilation = (%t, %q, %s), want (false, RefNotPermitted)", tc.name, comp.Accepted, comp.Reason, comp.Message)
			}
		})
	}

	// P4-F7: Gateway targeting wildcard/empty listener skips "*"/""; does not panic or emit "*" destination.
	p80 := gatewayv1.PortNumber(80)
	in := Inputs{
		Gateway: &gatewayv1.Gateway{
			ObjectMeta: metav1.ObjectMeta{Name: "gw", Namespace: "tenant", Generation: 1},
			Spec: gatewayv1.GatewaySpec{
				GatewayClassName: "flareway",
				Listeners:        []gatewayv1.Listener{{Name: "http", Port: 80, Protocol: gatewayv1.HTTPProtocolType}},
			},
		},
		GatewayClass: &gatewayv1.GatewayClass{ObjectMeta: metav1.ObjectMeta{Name: "flareway"}, Spec: gatewayv1.GatewayClassSpec{ControllerName: ControllerName}},
		CloudflareAccount: func() *v1alpha1.CloudflareAccount {
			a := acct.DeepCopy()
			a.Spec.Grants[0].Hostnames = []string{"*"}
			a.Spec.Grants[0].PlatformObjects = v1alpha1.GrantPermissionAllowed
			return a
		}(),
		Namespaces: []corev1.Namespace{{ObjectMeta: metav1.ObjectMeta{Name: "tenant", Labels: map[string]string{"ns": "tenant"}}}},
		HTTPRoutes: []gatewayv1.HTTPRoute{{
			ObjectMeta: metav1.ObjectMeta{Name: "r", Namespace: "tenant", Generation: 1},
			Spec: gatewayv1.HTTPRouteSpec{
				CommonRouteSpec: gatewayv1.CommonRouteSpec{ParentRefs: []gatewayv1.ParentReference{{Name: "gw"}}},
				Hostnames:       []gatewayv1.Hostname{"exact.example.test"},
				Rules:           []gatewayv1.HTTPRouteRule{{BackendRefs: []gatewayv1.HTTPBackendRef{{BackendRef: gatewayv1.BackendRef{BackendObjectReference: gatewayv1.BackendObjectReference{Name: "svc", Port: &p80}}}}}},
			},
		}},
		AccessApplications: []v1alpha1.AccessApplication{{
			ObjectMeta: metav1.ObjectMeta{Name: "app", Namespace: "tenant", UID: "app-uid", Generation: 1},
			Spec: v1alpha1.AccessApplicationSpec{
				AccountRef:  corev1.LocalObjectReference{Name: "acct"},
				Type:        v1alpha1.AccessApplicationTypeSelfHosted,
				SelfHosted:  &v1alpha1.AccessSelfHostedApplicationSpec{},
				Application: v1alpha1.AccessApplicationSettings{Name: "tenant/app"},
				TargetRefs:  []gatewayv1.LocalPolicyTargetReferenceWithSectionName{{LocalPolicyTargetReference: gatewayv1.LocalPolicyTargetReference{Group: gatewayv1.GroupName, Kind: "HTTPRoute", Name: "r"}}},
			},
		}},
	}
	gw, _ := Translate(in)
	for _, d := range gw.Domains {
		for _, vh := range d.VirtualHosts {
			if vh.Hostname == "*" || vh.Hostname == "" {
				t.Fatalf("unexpected empty/wildcard virtualHost in Access domain: %+v", d)
			}
		}
	}
}

func TestCrossNamespaceUnprotectedMixedHostDoesNotCollide(t *testing.T) {
	allNamespaces := gatewayv1.NamespacesFromAll
	gwNS := gatewayv1.Namespace("gw-ns")
	p80 := gatewayv1.PortNumber(80)
	p443 := gatewayv1.PortNumber(443)
	epPort := int32(8080)
	ready := true
	prefix := gatewayv1.PathMatchPathPrefix

	t.Run("public non-wildcard listener emits single GuardUnprotected domain with in-place 403 and updates dropped status", func(t *testing.T) {
		exactHost := gatewayv1.Hostname("shared.example.test")
		in := Inputs{
			Gateway: &gatewayv1.Gateway{
				ObjectMeta: metav1.ObjectMeta{Name: "gw", Namespace: "gw-ns", Generation: 1},
				Spec: gatewayv1.GatewaySpec{
					GatewayClassName: "flareway",
					Listeners: []gatewayv1.Listener{{
						Name:          "http",
						Hostname:      &exactHost,
						Port:          80,
						Protocol:      gatewayv1.HTTPProtocolType,
						AllowedRoutes: &gatewayv1.AllowedRoutes{Namespaces: &gatewayv1.RouteNamespaces{From: &allNamespaces}},
					}},
				},
			},
			GatewayClass:       &gatewayv1.GatewayClass{ObjectMeta: metav1.ObjectMeta{Name: "flareway"}, Spec: gatewayv1.GatewayClassSpec{ControllerName: ControllerName}},
			GatewayClassConfig: &v1alpha1.GatewayClassConfig{ObjectMeta: metav1.ObjectMeta{Name: "cfg"}, Spec: v1alpha1.GatewayClassConfigSpec{AccountRef: &corev1.LocalObjectReference{Name: "acct"}}},
			CloudflareAccount: &v1alpha1.CloudflareAccount{
				ObjectMeta: metav1.ObjectMeta{Name: "acct"},
				Spec: v1alpha1.CloudflareAccountSpec{
					AccountID: "acct-1",
					Grants: []v1alpha1.CloudflareAccountGrant{
						{
							NamespaceSelector:    metav1.LabelSelector{MatchLabels: map[string]string{"ns": "gw-ns"}},
							Hostnames:            []string{"shared.example.test"},
							Zones:                []string{"example.test"},
							Exposures:            []v1alpha1.Exposure{v1alpha1.ExposurePublic},
							UnprotectedHostnames: []string{"shared.example.test"},
						},
						{
							NamespaceSelector: metav1.LabelSelector{MatchLabels: map[string]string{"ns": "route-ns"}},
							Hostnames:         []string{"shared.example.test"},
							Zones:             []string{"example.test"},
							Exposures:         []v1alpha1.Exposure{v1alpha1.ExposurePublic},
							// No UnprotectedHostnames grant: cross-ns unprotected route must fail closed.
						},
					},
				},
				Status: v1alpha1.CloudflareAccountStatus{
					Verified: v1alpha1.CloudflareAccountVerifiedStatus{
						AccountID: "acct-1",
						Zones:     []v1alpha1.CloudflareVerifiedZone{{ID: "z1", Name: "example.test"}},
					},
				},
			},
			CloudflareTunnel: &v1alpha1.CloudflareTunnel{
				ObjectMeta: metav1.ObjectMeta{Name: "gw", Namespace: "gw-ns"},
				Spec:       v1alpha1.CloudflareTunnelSpec{AccountRef: corev1.LocalObjectReference{Name: "acct"}},
				Status:     v1alpha1.CloudflareTunnelStatus{TunnelID: "tid"},
			},
			Namespaces: []corev1.Namespace{
				{ObjectMeta: metav1.ObjectMeta{Name: "gw-ns", Labels: map[string]string{"ns": "gw-ns"}}},
				{ObjectMeta: metav1.ObjectMeta{Name: "route-ns", Labels: map[string]string{"ns": "route-ns"}}},
			},
			HTTPRoutes: []gatewayv1.HTTPRoute{
				{
					ObjectMeta: metav1.ObjectMeta{Name: "same", Namespace: "gw-ns", Generation: 1},
					Spec: gatewayv1.HTTPRouteSpec{
						CommonRouteSpec: gatewayv1.CommonRouteSpec{ParentRefs: []gatewayv1.ParentReference{{Name: "gw"}}},
						Hostnames:       []gatewayv1.Hostname{exactHost},
						Rules: []gatewayv1.HTTPRouteRule{{
							Matches:     []gatewayv1.HTTPRouteMatch{{Path: &gatewayv1.HTTPPathMatch{Type: &prefix, Value: new("/public")}}},
							BackendRefs: []gatewayv1.HTTPBackendRef{{BackendRef: gatewayv1.BackendRef{BackendObjectReference: gatewayv1.BackendObjectReference{Name: "svc-gw", Port: &p80}}}},
						}},
					},
				},
				{
					ObjectMeta: metav1.ObjectMeta{Name: "cross", Namespace: "route-ns", Generation: 1},
					Spec: gatewayv1.HTTPRouteSpec{
						CommonRouteSpec: gatewayv1.CommonRouteSpec{ParentRefs: []gatewayv1.ParentReference{{Name: "gw", Namespace: &gwNS}}},
						Hostnames:       []gatewayv1.Hostname{exactHost},
						Rules: []gatewayv1.HTTPRouteRule{{
							Matches:     []gatewayv1.HTTPRouteMatch{{Path: &gatewayv1.HTTPPathMatch{Type: &prefix, Value: new("/admin")}}},
							BackendRefs: []gatewayv1.HTTPBackendRef{{BackendRef: gatewayv1.BackendRef{BackendObjectReference: gatewayv1.BackendObjectReference{Name: "svc-route", Port: &p80}}}},
						}},
					},
				},
			},
			Services: []corev1.Service{
				{ObjectMeta: metav1.ObjectMeta{Name: "svc-gw", Namespace: "gw-ns"}, Spec: corev1.ServiceSpec{ClusterIP: "10.96.0.10", Ports: []corev1.ServicePort{{Port: 80}}}},
				{ObjectMeta: metav1.ObjectMeta{Name: "svc-route", Namespace: "route-ns"}, Spec: corev1.ServiceSpec{ClusterIP: "10.96.0.11", Ports: []corev1.ServicePort{{Port: 80}}}},
			},
			EndpointSlices: []discoveryv1.EndpointSlice{
				{
					ObjectMeta:  metav1.ObjectMeta{Name: "svc-gw-1", Namespace: "gw-ns", Labels: map[string]string{discoveryv1.LabelServiceName: "svc-gw"}},
					AddressType: discoveryv1.AddressTypeIPv4,
					Ports:       []discoveryv1.EndpointPort{{Port: &epPort}},
					Endpoints:   []discoveryv1.Endpoint{{Addresses: []string{"10.244.0.10"}, Conditions: discoveryv1.EndpointConditions{Ready: &ready}}},
				},
				{
					ObjectMeta:  metav1.ObjectMeta{Name: "svc-route-1", Namespace: "route-ns", Labels: map[string]string{discoveryv1.LabelServiceName: "svc-route"}},
					AddressType: discoveryv1.AddressTypeIPv4,
					Ports:       []discoveryv1.EndpointPort{{Port: &epPort}},
					Endpoints:   []discoveryv1.Endpoint{{Addresses: []string{"10.244.0.11"}, Conditions: discoveryv1.EndpointConditions{Ready: &ready}}},
				},
			},
		}

		gw, statuses := Translate(in)
		if len(gw.Domains) != 1 {
			t.Fatalf("Domains = %d (%+v), want 1 non-colliding domain", len(gw.Domains), gw.Domains)
		}
		if gw.Domains[0].Guard != ir.GuardUnprotected {
			t.Fatalf("Guard = %q, want GuardUnprotected", gw.Domains[0].Guard)
		}
		routes := gw.Domains[0].VirtualHosts[0].Routes
		if len(routes) != 2 {
			t.Fatalf("Routes = %d, want 2 (/public + in-place 403 /admin)", len(routes))
		}
		var sawAllowed, sawDenied bool
		for _, r := range routes {
			switch r.Match.Value {
			case "/public":
				sawAllowed = !r.AccessDenied && len(r.Backends) == 1
			case "/admin":
				sawDenied = r.AccessDenied && len(r.Backends) == 0
			}
		}
		if !sawAllowed || !sawDenied {
			t.Fatalf("routes mismatch: sawAllowed=%t, sawDenied=%t, routes=%+v", sawAllowed, sawDenied, routes)
		}
		if statuses.Gateway.Listeners[0].AttachedRoutes != 1 {
			t.Fatalf("AttachedRoutes = %d, want 1", statuses.Gateway.Listeners[0].AttachedRoutes)
		}
		crossKey := types.NamespacedName{Namespace: "route-ns", Name: "cross"}
		if cond := meta.FindStatusCondition(statuses.HTTPRoutes[crossKey].Parents[0].Conditions, string(gatewayv1.RouteConditionAccepted)); cond == nil || cond.Status != metav1.ConditionFalse {
			t.Fatalf("dropped cross-ns HTTPRoute Accepted = %+v, want False", cond)
		}
	})

	t.Run("private HTTPS listener emits single GuardUnprotected domain without port/TLS collision", func(t *testing.T) {
		exactHost := gatewayv1.Hostname("priv.example.test")
		in := Inputs{
			Gateway: &gatewayv1.Gateway{
				ObjectMeta: metav1.ObjectMeta{Name: "gw", Namespace: "gw-ns", Generation: 1},
				Spec: gatewayv1.GatewaySpec{
					GatewayClassName: "flareway",
					Listeners: []gatewayv1.Listener{{
						Name:          "https",
						Hostname:      &exactHost,
						Port:          443,
						Protocol:      gatewayv1.HTTPSProtocolType,
						TLS:           &gatewayv1.ListenerTLSConfig{CertificateRefs: []gatewayv1.SecretObjectReference{{Name: "tls-cert"}}},
						AllowedRoutes: &gatewayv1.AllowedRoutes{Namespaces: &gatewayv1.RouteNamespaces{From: &allNamespaces}},
					}},
				},
			},
			GatewayClass:       &gatewayv1.GatewayClass{ObjectMeta: metav1.ObjectMeta{Name: "flareway"}, Spec: gatewayv1.GatewayClassSpec{ControllerName: ControllerName}},
			GatewayClassConfig: &v1alpha1.GatewayClassConfig{ObjectMeta: metav1.ObjectMeta{Name: "cfg"}, Spec: v1alpha1.GatewayClassConfigSpec{AccountRef: &corev1.LocalObjectReference{Name: "acct"}}},
			CloudflareAccount: &v1alpha1.CloudflareAccount{
				ObjectMeta: metav1.ObjectMeta{Name: "acct"},
				Spec: v1alpha1.CloudflareAccountSpec{
					AccountID: "acct-1",
					Grants: []v1alpha1.CloudflareAccountGrant{
						{
							NamespaceSelector:    metav1.LabelSelector{MatchLabels: map[string]string{"ns": "gw-ns"}},
							Hostnames:            []string{"priv.example.test"},
							Zones:                []string{"example.test"},
							Exposures:            []v1alpha1.Exposure{v1alpha1.ExposurePrivate},
							UnprotectedHostnames: []string{"priv.example.test"},
						},
						{
							NamespaceSelector: metav1.LabelSelector{MatchLabels: map[string]string{"ns": "route-ns"}},
							Hostnames:         []string{"priv.example.test"},
							Zones:             []string{"example.test"},
							Exposures:         []v1alpha1.Exposure{v1alpha1.ExposurePrivate},
						},
					},
				},
				Status: v1alpha1.CloudflareAccountStatus{
					Verified: v1alpha1.CloudflareAccountVerifiedStatus{
						AccountID: "acct-1",
						Zones:     []v1alpha1.CloudflareVerifiedZone{{ID: "z1", Name: "example.test"}},
					},
				},
			},
			CloudflareTunnel: &v1alpha1.CloudflareTunnel{
				ObjectMeta: metav1.ObjectMeta{Name: "gw", Namespace: "gw-ns"},
				Spec: v1alpha1.CloudflareTunnelSpec{
					AccountRef: corev1.LocalObjectReference{Name: "acct"},
					Listeners:  []v1alpha1.CloudflareTunnelListener{{Name: "https", Exposure: v1alpha1.ExposurePrivate, VirtualNetworkRef: &corev1.LocalObjectReference{Name: "vnet"}}},
				},
				Status: v1alpha1.CloudflareTunnelStatus{TunnelID: "tid"},
			},
			VirtualNetworks: []v1alpha1.VirtualNetwork{{
				ObjectMeta: metav1.ObjectMeta{Name: "vnet", Namespace: "gw-ns"},
				Spec:       v1alpha1.VirtualNetworkSpec{AccountRef: corev1.LocalObjectReference{Name: "acct"}},
				Status: v1alpha1.VirtualNetworkStatus{
					VirtualNetworkID: "vnet-1",
					Conditions:       []metav1.Condition{{Type: v1alpha1.PrivateNetworkConditionAccepted, Status: metav1.ConditionTrue}},
				},
			}},
			Secrets: []corev1.Secret{{
				ObjectMeta: metav1.ObjectMeta{Name: "tls-cert", Namespace: "gw-ns"},
				Type:       corev1.SecretTypeTLS,
				Data:       validTLSSecretData(t),
			}},
			Namespaces: []corev1.Namespace{
				{ObjectMeta: metav1.ObjectMeta{Name: "gw-ns", Labels: map[string]string{"ns": "gw-ns"}}},
				{ObjectMeta: metav1.ObjectMeta{Name: "route-ns", Labels: map[string]string{"ns": "route-ns"}}},
			},
			HTTPRoutes: []gatewayv1.HTTPRoute{
				{
					ObjectMeta: metav1.ObjectMeta{Name: "same", Namespace: "gw-ns", Generation: 1},
					Spec: gatewayv1.HTTPRouteSpec{
						CommonRouteSpec: gatewayv1.CommonRouteSpec{ParentRefs: []gatewayv1.ParentReference{{Name: "gw", SectionName: new(gatewayv1.SectionName("https"))}}},
						Hostnames:       []gatewayv1.Hostname{exactHost},
						Rules: []gatewayv1.HTTPRouteRule{{
							Matches:     []gatewayv1.HTTPRouteMatch{{Path: &gatewayv1.HTTPPathMatch{Type: &prefix, Value: new("/")}}},
							BackendRefs: []gatewayv1.HTTPBackendRef{{BackendRef: gatewayv1.BackendRef{BackendObjectReference: gatewayv1.BackendObjectReference{Name: "svc-gw", Port: &p443}}}},
						}},
					},
				},
				{
					ObjectMeta: metav1.ObjectMeta{Name: "cross", Namespace: "route-ns", Generation: 1},
					Spec: gatewayv1.HTTPRouteSpec{
						CommonRouteSpec: gatewayv1.CommonRouteSpec{ParentRefs: []gatewayv1.ParentReference{{Name: "gw", Namespace: &gwNS, SectionName: new(gatewayv1.SectionName("https"))}}},
						Hostnames:       []gatewayv1.Hostname{exactHost},
						Rules: []gatewayv1.HTTPRouteRule{{
							Matches:     []gatewayv1.HTTPRouteMatch{{Path: &gatewayv1.HTTPPathMatch{Type: &prefix, Value: new("/admin")}}},
							BackendRefs: []gatewayv1.HTTPBackendRef{{BackendRef: gatewayv1.BackendRef{BackendObjectReference: gatewayv1.BackendObjectReference{Name: "svc-route", Port: &p443}}}},
						}},
					},
				},
			},
			Services: []corev1.Service{
				{ObjectMeta: metav1.ObjectMeta{Name: "svc-gw", Namespace: "gw-ns"}, Spec: corev1.ServiceSpec{ClusterIP: "10.96.0.10", Ports: []corev1.ServicePort{{Port: 443}}}},
				{ObjectMeta: metav1.ObjectMeta{Name: "svc-route", Namespace: "route-ns"}, Spec: corev1.ServiceSpec{ClusterIP: "10.96.0.11", Ports: []corev1.ServicePort{{Port: 443}}}},
			},
			EndpointSlices: []discoveryv1.EndpointSlice{
				{
					ObjectMeta:  metav1.ObjectMeta{Name: "svc-gw-1", Namespace: "gw-ns", Labels: map[string]string{discoveryv1.LabelServiceName: "svc-gw"}},
					AddressType: discoveryv1.AddressTypeIPv4,
					Ports:       []discoveryv1.EndpointPort{{Port: &epPort}},
					Endpoints:   []discoveryv1.Endpoint{{Addresses: []string{"10.244.0.10"}, Conditions: discoveryv1.EndpointConditions{Ready: &ready}}},
				},
				{
					ObjectMeta:  metav1.ObjectMeta{Name: "svc-route-1", Namespace: "route-ns", Labels: map[string]string{discoveryv1.LabelServiceName: "svc-route"}},
					AddressType: discoveryv1.AddressTypeIPv4,
					Ports:       []discoveryv1.EndpointPort{{Port: &epPort}},
					Endpoints:   []discoveryv1.Endpoint{{Addresses: []string{"10.244.0.11"}, Conditions: discoveryv1.EndpointConditions{Ready: &ready}}},
				},
			},
		}

		gw, statuses := Translate(in)
		if len(gw.Domains) != 1 {
			t.Fatalf("Private HTTPS Domains = %d (%+v), want 1 non-colliding domain", len(gw.Domains), gw.Domains)
		}
		if gw.Domains[0].Guard != ir.GuardUnprotected {
			t.Fatalf("Guard = %q, want GuardUnprotected", gw.Domains[0].Guard)
		}
		var sawRoot, sawAdminDenied bool
		for _, r := range gw.Domains[0].VirtualHosts[0].Routes {
			if r.Match.Value == "/" && !r.AccessDenied && len(r.Backends) == 1 {
				sawRoot = true
			}
			if r.Match.Value == "/admin" && r.AccessDenied && len(r.Backends) == 0 {
				sawAdminDenied = true
			}
		}
		if !sawRoot || !sawAdminDenied {
			t.Fatalf("private HTTPS routes = %+v, want allowed / and denied /admin", gw.Domains[0].VirtualHosts[0].Routes)
		}
		crossKey := types.NamespacedName{Namespace: "route-ns", Name: "cross"}
		if cond := meta.FindStatusCondition(statuses.HTTPRoutes[crossKey].Parents[0].Conditions, string(gatewayv1.RouteConditionAccepted)); cond == nil || cond.Status != metav1.ConditionFalse {
			t.Fatalf("dropped cross-ns Private HTTPS HTTPRoute Accepted = %+v, want False", cond)
		}
	})

	t.Run("wildcard listener disambiguates blocked cross-ns host from sibling unprotected host", func(t *testing.T) {
		wildHost := gatewayv1.Hostname("*.example.test")
		in := Inputs{
			Gateway: &gatewayv1.Gateway{
				ObjectMeta: metav1.ObjectMeta{Name: "gw", Namespace: "gw-ns", Generation: 1},
				Spec: gatewayv1.GatewaySpec{
					GatewayClassName: "flareway",
					Listeners: []gatewayv1.Listener{{
						Name:          "http",
						Hostname:      &wildHost,
						Port:          80,
						Protocol:      gatewayv1.HTTPProtocolType,
						AllowedRoutes: &gatewayv1.AllowedRoutes{Namespaces: &gatewayv1.RouteNamespaces{From: &allNamespaces}},
					}},
				},
			},
			GatewayClass:       &gatewayv1.GatewayClass{ObjectMeta: metav1.ObjectMeta{Name: "flareway"}, Spec: gatewayv1.GatewayClassSpec{ControllerName: ControllerName}},
			GatewayClassConfig: &v1alpha1.GatewayClassConfig{ObjectMeta: metav1.ObjectMeta{Name: "cfg"}, Spec: v1alpha1.GatewayClassConfigSpec{AccountRef: &corev1.LocalObjectReference{Name: "acct"}}},
			CloudflareAccount: &v1alpha1.CloudflareAccount{
				ObjectMeta: metav1.ObjectMeta{Name: "acct"},
				Spec: v1alpha1.CloudflareAccountSpec{
					AccountID: "acct-1",
					Grants: []v1alpha1.CloudflareAccountGrant{
						{
							NamespaceSelector:    metav1.LabelSelector{MatchLabels: map[string]string{"ns": "gw-ns"}},
							Hostnames:            []string{"*.example.test"},
							Zones:                []string{"example.test"},
							Exposures:            []v1alpha1.Exposure{v1alpha1.ExposurePublic},
							UnprotectedHostnames: []string{"*.example.test"},
						},
						{
							NamespaceSelector: metav1.LabelSelector{MatchLabels: map[string]string{"ns": "route-ns"}},
							Hostnames:         []string{"*.example.test"},
							Zones:             []string{"example.test"},
							Exposures:         []v1alpha1.Exposure{v1alpha1.ExposurePublic},
						},
					},
				},
				Status: v1alpha1.CloudflareAccountStatus{
					Verified: v1alpha1.CloudflareAccountVerifiedStatus{
						AccountID: "acct-1",
						Zones:     []v1alpha1.CloudflareVerifiedZone{{ID: "z1", Name: "example.test"}},
					},
				},
			},
			CloudflareTunnel: &v1alpha1.CloudflareTunnel{
				ObjectMeta: metav1.ObjectMeta{Name: "gw", Namespace: "gw-ns"},
				Spec:       v1alpha1.CloudflareTunnelSpec{AccountRef: corev1.LocalObjectReference{Name: "acct"}},
				Status:     v1alpha1.CloudflareTunnelStatus{TunnelID: "tid"},
			},
			Namespaces: []corev1.Namespace{
				{ObjectMeta: metav1.ObjectMeta{Name: "gw-ns", Labels: map[string]string{"ns": "gw-ns"}}},
				{ObjectMeta: metav1.ObjectMeta{Name: "route-ns", Labels: map[string]string{"ns": "route-ns"}}},
			},
			HTTPRoutes: []gatewayv1.HTTPRoute{
				{
					ObjectMeta: metav1.ObjectMeta{Name: "same", Namespace: "gw-ns", Generation: 1},
					Spec: gatewayv1.HTTPRouteSpec{
						CommonRouteSpec: gatewayv1.CommonRouteSpec{ParentRefs: []gatewayv1.ParentReference{{Name: "gw"}}},
						Hostnames:       []gatewayv1.Hostname{"open.example.test"},
						Rules:           []gatewayv1.HTTPRouteRule{{BackendRefs: []gatewayv1.HTTPBackendRef{{BackendRef: gatewayv1.BackendRef{BackendObjectReference: gatewayv1.BackendObjectReference{Name: "svc-gw", Port: &p80}}}}}},
					},
				},
				{
					ObjectMeta: metav1.ObjectMeta{Name: "cross-only", Namespace: "route-ns", Generation: 1},
					Spec: gatewayv1.HTTPRouteSpec{
						CommonRouteSpec: gatewayv1.CommonRouteSpec{ParentRefs: []gatewayv1.ParentReference{{Name: "gw", Namespace: &gwNS}}},
						Hostnames:       []gatewayv1.Hostname{"blocked.example.test"},
						Rules:           []gatewayv1.HTTPRouteRule{{BackendRefs: []gatewayv1.HTTPBackendRef{{BackendRef: gatewayv1.BackendRef{BackendObjectReference: gatewayv1.BackendObjectReference{Name: "svc-route", Port: &p80}}}}}},
					},
				},
			},
			Services: []corev1.Service{
				{ObjectMeta: metav1.ObjectMeta{Name: "svc-gw", Namespace: "gw-ns"}, Spec: corev1.ServiceSpec{ClusterIP: "10.96.0.10", Ports: []corev1.ServicePort{{Port: 80}}}},
				{ObjectMeta: metav1.ObjectMeta{Name: "svc-route", Namespace: "route-ns"}, Spec: corev1.ServiceSpec{ClusterIP: "10.96.0.11", Ports: []corev1.ServicePort{{Port: 80}}}},
			},
			EndpointSlices: []discoveryv1.EndpointSlice{
				{
					ObjectMeta:  metav1.ObjectMeta{Name: "svc-gw-1", Namespace: "gw-ns", Labels: map[string]string{discoveryv1.LabelServiceName: "svc-gw"}},
					AddressType: discoveryv1.AddressTypeIPv4,
					Ports:       []discoveryv1.EndpointPort{{Port: &epPort}},
					Endpoints:   []discoveryv1.Endpoint{{Addresses: []string{"10.244.0.10"}, Conditions: discoveryv1.EndpointConditions{Ready: &ready}}},
				},
				{
					ObjectMeta:  metav1.ObjectMeta{Name: "svc-route-1", Namespace: "route-ns", Labels: map[string]string{discoveryv1.LabelServiceName: "svc-route"}},
					AddressType: discoveryv1.AddressTypeIPv4,
					Ports:       []discoveryv1.EndpointPort{{Port: &epPort}},
					Endpoints:   []discoveryv1.Endpoint{{Addresses: []string{"10.244.0.11"}, Conditions: discoveryv1.EndpointConditions{Ready: &ready}}},
				},
			},
		}

		gw, _ := Translate(in)
		portByName := map[string]int32{}
		nameByPort := map[int32]string{}
		var openDomain, blockedDomain *ir.ProtectionDomain
		for i := range gw.Domains {
			d := &gw.Domains[i]
			if prevPort, ok := portByName[d.Name]; ok && prevPort != d.EnvoyPort {
				t.Fatalf("ProtectionDomain name %q used on conflicting ports %d and %d: %+v", d.Name, prevPort, d.EnvoyPort, gw.Domains)
			}
			portByName[d.Name] = d.EnvoyPort
			if d.EnvoyPort != 0 {
				if prevName, ok := nameByPort[d.EnvoyPort]; ok && prevName != d.Name {
					t.Fatalf("EnvoyPort %d shared by conflicting domain names %q and %q: %+v", d.EnvoyPort, prevName, d.Name, gw.Domains)
				}
				nameByPort[d.EnvoyPort] = d.Name
			}
			for _, vh := range d.VirtualHosts {
				switch vh.Hostname {
				case "open.example.test":
					openDomain = d
				case "blocked.example.test":
					blockedDomain = d
				}
			}
		}
		if openDomain == nil || openDomain.Guard != ir.GuardUnprotected {
			t.Fatalf("open.example.test domain = %+v, want GuardUnprotected", openDomain)
		}
		if blockedDomain == nil || blockedDomain.Guard != ir.GuardBlocked {
			t.Fatalf("blocked.example.test domain = %+v, want GuardBlocked", blockedDomain)
		}
		if blockedDomain.Name == openDomain.Name || blockedDomain.EnvoyPort == openDomain.EnvoyPort {
			t.Fatalf("blocked cross-ns domain (%s:%d) collides with open domain (%s:%d)", blockedDomain.Name, blockedDomain.EnvoyPort, openDomain.Name, openDomain.EnvoyPort)
		}
	})
}
