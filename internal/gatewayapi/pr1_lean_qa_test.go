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

package gatewayapi

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"

	routev3 "github.com/envoyproxy/go-control-plane/envoy/config/route/v3"
	resourcev3 "github.com/envoyproxy/go-control-plane/pkg/resource/v3"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"

	v1alpha1 "github.com/isac322/flareway/api/v1alpha1"
	"github.com/isac322/flareway/internal/cloudflared"
	"github.com/isac322/flareway/internal/ir"
	"github.com/isac322/flareway/internal/xds/translator"
)

func TestQA1A1_WildcardPublicPerPathAccessDistinctEnvoyPorts(t *testing.T) {
	in := accessInputs(true)
	wildcard := gatewayv1.Hostname("*.example.com")
	in.Gateway.Spec.Listeners = []gatewayv1.Listener{{
		Name: "web", Hostname: &wildcard, Port: 80, Protocol: gatewayv1.HTTPProtocolType,
	}}
	in.CloudflareAccount.Spec.Grants[0].Hostnames = []string{"*.example.com"}
	in.CloudflareAccount.Spec.Grants[0].UnprotectedHostnames = []string{"*.example.com", "app1.example.com", "app2.example.com"}

	route1 := gatewayv1.HTTPRoute{
		ObjectMeta: metav1.ObjectMeta{Name: "app1", Namespace: "default", Generation: 1, CreationTimestamp: metav1.NewTime(time.Unix(1, 0))},
		Spec: gatewayv1.HTTPRouteSpec{
			CommonRouteSpec: gatewayv1.CommonRouteSpec{ParentRefs: []gatewayv1.ParentReference{{Name: "gateway"}}},
			Hostnames:       []gatewayv1.Hostname{"app1.example.com"},
			Rules: []gatewayv1.HTTPRouteRule{
				namedRouteRule("admin", "/admin", "backend"),
				namedRouteRule("public", "/public", "backend"),
			},
		},
	}
	route2 := gatewayv1.HTTPRoute{
		ObjectMeta: metav1.ObjectMeta{Name: "app2", Namespace: "default", Generation: 1, CreationTimestamp: metav1.NewTime(time.Unix(2, 0))},
		Spec: gatewayv1.HTTPRouteSpec{
			CommonRouteSpec: gatewayv1.CommonRouteSpec{ParentRefs: []gatewayv1.ParentReference{{Name: "gateway"}}},
			Hostnames:       []gatewayv1.Hostname{"app2.example.com"},
			Rules: []gatewayv1.HTTPRouteRule{
				namedRouteRule("admin", "/admin", "backend"),
				namedRouteRule("public", "/public", "backend"),
			},
		},
	}
	other := routeWithBackend("other", "backend", 8080)
	other.Spec.Hostnames = []gatewayv1.Hostname{"other.example.com"}
	in.HTTPRoutes = []gatewayv1.HTTPRoute{route1, route2, other}

	app1 := accessApplication("app1-admin", "HTTPRoute", "app1", "admin")
	app2 := accessApplication("app2-admin", "HTTPRoute", "app2", "admin")
	in.AccessApplications = []v1alpha1.AccessApplication{app1, app2}
	in.AUDSecrets = map[types.NamespacedName]AUDSecret{
		{Namespace: "default", Name: "app1-admin"}: {AUD: "aud-1", ApplicationID: "id-1", Ready: true},
		{Namespace: "default", Name: "app2-admin"}: {AUD: "aud-2", ApplicationID: "id-2", Ready: true},
	}

	gateway, statuses := Translate(in)
	for _, name := range []string{"app1-admin", "app2-admin"} {
		if c := statuses.AccessApplications[types.NamespacedName{Namespace: "default", Name: name}]; !c.Accepted {
			t.Fatalf("%s rejected: %#v", name, c)
		}
	}

	// Distinct non-base domains must have distinct EnvoyPorts and distinct Names.
	seenPorts := map[int32]string{}
	seenNames := map[string]int32{}
	for _, domain := range gateway.Domains {
		if prev, ok := seenPorts[domain.EnvoyPort]; ok && prev != domain.Name {
			t.Fatalf("EnvoyPort %d shared by domains %q and %q", domain.EnvoyPort, prev, domain.Name)
		}
		seenPorts[domain.EnvoyPort] = domain.Name
		if prevPort, ok := seenNames[domain.Name]; ok && prevPort != domain.EnvoyPort {
			t.Fatalf("domain Name %q has conflicting EnvoyPorts %d and %d", domain.Name, prevPort, domain.EnvoyPort)
		}
		seenNames[domain.Name] = domain.EnvoyPort
	}

	snapshot, err := translator.Build(gateway, nil)
	if err != nil {
		t.Fatalf("translator.Build failed on wildcard per-path Access split: %v", err)
	}
	portHosts := routedHostsByPort(t, snapshot.GetResources(resourcev3.ListenerType), snapshot.GetResources(resourcev3.RouteType))
	for _, domain := range gateway.Domains {
		if domain.Guard != ir.GuardUnprotected || len(domain.VirtualHosts) == 0 {
			continue
		}
		host := domain.VirtualHosts[0].Hostname
		if isWildcardHostname(host) {
			continue
		}
		if !slices.Contains(portHosts[domain.EnvoyPort], host) {
			t.Fatalf("unprotected domain %q (port %d) routes %v, want %s", domain.Name, domain.EnvoyPort, portHosts[domain.EnvoyPort], host)
		}
	}
}

func TestQA1A2_WildcardPublicPerPathAccessBlockedRemainderDistinctPorts(t *testing.T) {
	in := accessInputs(false)
	wildcard := gatewayv1.Hostname("*.example.com")
	in.Gateway.Spec.Listeners = []gatewayv1.Listener{{
		Name: "web", Hostname: &wildcard, Port: 80, Protocol: gatewayv1.HTTPProtocolType,
	}}
	in.CloudflareAccount.Spec.Grants[0].Hostnames = []string{"*.example.com"}
	// UnprotectedHostnames intentionally omits app.example.com and *.example.com
	// so the split host produces a carved-out blocked remainder alongside base.
	route := gatewayv1.HTTPRoute{
		ObjectMeta: metav1.ObjectMeta{Name: "app", Namespace: "default", Generation: 1, CreationTimestamp: metav1.NewTime(time.Unix(1, 0))},
		Spec: gatewayv1.HTTPRouteSpec{
			CommonRouteSpec: gatewayv1.CommonRouteSpec{ParentRefs: []gatewayv1.ParentReference{{Name: "gateway"}}},
			Hostnames:       []gatewayv1.Hostname{"app.example.com"},
			Rules:           []gatewayv1.HTTPRouteRule{namedRouteRule("admin", "/admin", "backend")},
		},
	}
	in.HTTPRoutes = []gatewayv1.HTTPRoute{route}
	app := accessApplication("app-admin", "HTTPRoute", "app", "admin")
	in.AccessApplications = []v1alpha1.AccessApplication{app}
	in.AUDSecrets = map[types.NamespacedName]AUDSecret{
		{Namespace: "default", Name: "app-admin"}: {AUD: "aud-1", ApplicationID: "id-1", Ready: true},
	}

	gateway, _ := Translate(in)
	var basePort, blockedPort, protectedPort int32
	for _, domain := range gateway.Domains {
		switch {
		case domain.Name == "web":
			basePort = domain.EnvoyPort
		case domain.Guard == ir.GuardBlocked && !domain.Protected:
			blockedPort = domain.EnvoyPort
		case domain.Protected && domain.AccessApplication == "default/app-admin":
			protectedPort = domain.EnvoyPort
		}
	}
	if basePort == 0 || blockedPort == 0 || protectedPort == 0 {
		t.Fatalf("missing expected domains in %#v", gateway.Domains)
	}
	if blockedPort == basePort || blockedPort == protectedPort {
		t.Fatalf("blocked remainder port %d collides with base=%d or protected=%d", blockedPort, basePort, protectedPort)
	}
	if _, err := translator.Build(gateway, nil); err != nil {
		t.Fatalf("translator.Build failed on wildcard blocked remainder: %v", err)
	}
}

func TestQA1REG1_SplitPublicAndBlockedDomainPortsRemainStable(t *testing.T) {
	in := accessInputs(true)
	wildcard := gatewayv1.Hostname("*.example.com")
	in.Gateway.Spec.Listeners = []gatewayv1.Listener{{
		Name: "web", Hostname: &wildcard, Port: 80, Protocol: gatewayv1.HTTPProtocolType,
	}}
	in.CloudflareAccount.Spec.Grants[0].Hostnames = []string{"*.example.com"}
	in.CloudflareAccount.Spec.Grants[0].UnprotectedHostnames = []string{"open.example.com"}

	openRoute := gatewayv1.HTTPRoute{
		ObjectMeta: metav1.ObjectMeta{Name: "open", Namespace: "default", Generation: 1, CreationTimestamp: metav1.NewTime(time.Unix(1, 0))},
		Spec: gatewayv1.HTTPRouteSpec{
			CommonRouteSpec: gatewayv1.CommonRouteSpec{ParentRefs: []gatewayv1.ParentReference{{Name: "gateway"}}},
			Hostnames:       []gatewayv1.Hostname{"open.example.com"},
			Rules: []gatewayv1.HTTPRouteRule{
				namedRouteRule("admin", "/admin", "backend"),
				namedRouteRule("public", "/public", "backend"),
			},
		},
	}
	lockedRoute := gatewayv1.HTTPRoute{
		ObjectMeta: metav1.ObjectMeta{Name: "locked", Namespace: "default", Generation: 1, CreationTimestamp: metav1.NewTime(time.Unix(2, 0))},
		Spec: gatewayv1.HTTPRouteSpec{
			CommonRouteSpec: gatewayv1.CommonRouteSpec{ParentRefs: []gatewayv1.ParentReference{{Name: "gateway"}}},
			Hostnames:       []gatewayv1.Hostname{"locked.example.com"},
			Rules:           []gatewayv1.HTTPRouteRule{namedRouteRule("admin", "/admin", "backend")},
		},
	}
	in.HTTPRoutes = []gatewayv1.HTTPRoute{openRoute, lockedRoute}
	in.AccessApplications = []v1alpha1.AccessApplication{
		accessApplication("open-admin", "HTTPRoute", "open", "admin"),
		accessApplication("locked-admin", "HTTPRoute", "locked", "admin"),
	}
	in.AUDSecrets = map[types.NamespacedName]AUDSecret{
		{Namespace: "default", Name: "open-admin"}:   {AUD: "aud-open", ApplicationID: "id-open", Ready: true},
		{Namespace: "default", Name: "locked-admin"}: {AUD: "aud-locked", ApplicationID: "id-locked", Ready: true},
	}

	initial, _ := Translate(in)
	recorded := make([]v1alpha1.CloudflareProtectionDomainStatus, 0)
	portsByName := make(map[string]int32)
	for _, domain := range initial.Domains {
		if prev, ok := portsByName[domain.Name]; ok && prev != domain.EnvoyPort {
			t.Fatalf("duplicate domain %q had differing ports %d vs %d", domain.Name, prev, domain.EnvoyPort)
		}
		if _, ok := portsByName[domain.Name]; ok {
			continue
		}
		portsByName[domain.Name] = domain.EnvoyPort
		recorded = append(recorded, v1alpha1.CloudflareProtectionDomainStatus{
			Name: domain.Name, EnvoyPort: domain.EnvoyPort, Protected: domain.Protected,
		})
	}
	in.CloudflareTunnel.Status.Listeners = []v1alpha1.CloudflareTunnelListenerStatus{{
		Name: "web", Exposure: v1alpha1.ExposurePublic, ProtectionDomains: recorded,
	}}

	// Re-translate with persisted status AND an added sibling listener: all split domain ports must stay identical.
	in.CloudflareAccount.Spec.Grants[0].Hostnames = []string{"*.example.com", "extra.example.com"}
	in.CloudflareAccount.Spec.Grants[0].UnprotectedHostnames = []string{"open.example.com", "extra.example.com"}
	in.Gateway.Spec.Listeners = append([]gatewayv1.Listener{{
		Name: "extra", Hostname: new(gatewayv1.Hostname("extra.example.com")), Port: 80, Protocol: gatewayv1.HTTPProtocolType,
	}}, in.Gateway.Spec.Listeners...)
	afterAdd, _ := Translate(in)
	for _, domain := range afterAdd.Domains {
		if domain.ListenerName != "web" {
			continue
		}
		if want, ok := portsByName[domain.Name]; !ok || domain.EnvoyPort != want {
			t.Fatalf("split domain %q shifted port: got %d, want %d (ok=%t)", domain.Name, domain.EnvoyPort, want, ok)
		}
	}
}

func TestQA1B1_PrivateHTTPSRejectsSameHostPerPathAndMultiAccess(t *testing.T) {
	t.Run("per-path PathScope rejected while sibling stays routable", func(t *testing.T) {
		in := privateWildcardInputs(t)
		// Add a healthy sibling public listener.
		in.Gateway.Spec.Listeners = append(in.Gateway.Spec.Listeners, gatewayv1.Listener{
			Name: "public", Hostname: new(gatewayv1.Hostname("edge.example.com")), Port: 80, Protocol: gatewayv1.HTTPProtocolType,
		})
		in.CloudflareAccount.Spec.Grants[0].Exposures = []v1alpha1.Exposure{v1alpha1.ExposurePrivate, v1alpha1.ExposurePublic}
		in.CloudflareAccount.Spec.Grants[0].Hostnames = []string{"*.example.com", "edge.example.com"}
		in.CloudflareAccount.Spec.Grants[0].UnprotectedHostnames = []string{"edge.example.com"}

		privRoute := privateWildcardRoute("priv-route", "priv", "api.example.com")
		privRoute.Spec.ParentRefs[0].SectionName = new(gatewayv1.SectionName("https"))
		pubRoute := routeWithBackend("pub-route", "backend", 8080)
		pubRoute.Spec.Hostnames = []gatewayv1.Hostname{"edge.example.com"}
		pubRoute.Spec.ParentRefs[0].SectionName = new(gatewayv1.SectionName("public"))
		in.HTTPRoutes = []gatewayv1.HTTPRoute{privRoute, pubRoute}

		key := types.NamespacedName{Namespace: "default", Name: "priv-path"}
		app := accessApplicationTargeting(key.Name, "HTTPRoute", "priv-route", "")
		app.Spec.PathScope = &v1alpha1.AccessTargetPath{Type: gatewayv1.PathMatchPathPrefix, Value: "/admin"}
		in.AccessApplications = []v1alpha1.AccessApplication{app}
		in.AUDSecrets = map[types.NamespacedName]AUDSecret{key: {AUD: "aud-priv", ApplicationID: "id-priv", Ready: true}}

		compiledStandalone := CompileAccessApplication(in, &app)
		if compiledStandalone.Accepted {
			t.Fatalf("CompileAccessApplication accepted per-path PathScope on Private HTTPS: %#v", compiledStandalone)
		}

		gateway, statuses := Translate(in)
		if compiled := statuses.AccessApplications[key]; compiled.Accepted {
			t.Fatalf("Translate accepted per-path PathScope on Private HTTPS: %#v", compiled)
		}
		if _, err := translator.Build(gateway, nil); err != nil {
			t.Fatalf("translator.Build failed and broke sibling listener: %v", err)
		}
	})

	t.Run("per-path rule split on Private HTTPS rejected while sibling stays routable", func(t *testing.T) {
		in := privateWildcardInputs(t)
		in.CloudflareAccount.Spec.Grants[0].UnprotectedHostnames = []string{"api.example.com"}
		route := gatewayv1.HTTPRoute{
			ObjectMeta: metav1.ObjectMeta{Name: "priv-split", Namespace: "default", Generation: 1, CreationTimestamp: metav1.NewTime(time.Unix(1, 0))},
			Spec: gatewayv1.HTTPRouteSpec{
				CommonRouteSpec: gatewayv1.CommonRouteSpec{ParentRefs: []gatewayv1.ParentReference{{Name: "gateway", SectionName: new(gatewayv1.SectionName("https"))}}},
				Hostnames:       []gatewayv1.Hostname{"api.example.com"},
				Rules: []gatewayv1.HTTPRouteRule{
					namedRouteRule("admin", "/admin", "backend"),
					namedRouteRule("public", "/public", "backend"),
				},
			},
		}
		in.HTTPRoutes = []gatewayv1.HTTPRoute{route}
		key := types.NamespacedName{Namespace: "default", Name: "priv-rule"}
		app := accessApplicationTargeting(key.Name, "HTTPRoute", "priv-split", "admin")
		app.Spec.TargetRefs[0].SectionName = new(gatewayv1.SectionName("admin"))
		in.AccessApplications = []v1alpha1.AccessApplication{app}
		in.AUDSecrets = map[types.NamespacedName]AUDSecret{key: {AUD: "aud-priv", ApplicationID: "id-priv", Ready: true}}

		gateway, statuses := Translate(in)
		if compiled := statuses.AccessApplications[key]; compiled.Accepted {
			t.Fatalf("Translate accepted per-path rule split on Private HTTPS: %#v", compiled)
		}
		if _, err := translator.Build(gateway, nil); err != nil {
			t.Fatalf("translator.Build failed on rejected rule split: %v", err)
		}
	})

	t.Run("multiple AccessApplications on same Private HTTPS host rejected cleanly", func(t *testing.T) {
		in := privateWildcardInputs(t)
		route := privateWildcardRoute("priv-route", "root", "api.example.com")
		in.HTTPRoutes = []gatewayv1.HTTPRoute{route}
		key1 := types.NamespacedName{Namespace: "default", Name: "app-first"}
		key2 := types.NamespacedName{Namespace: "default", Name: "app-second"}
		app1 := accessApplicationTargeting(key1.Name, "Gateway", "gateway", "https")
		app1.CreationTimestamp = metav1.NewTime(time.Unix(1, 0))
		app2 := accessApplicationTargeting(key2.Name, "HTTPRoute", "priv-route", "")
		app2.CreationTimestamp = metav1.NewTime(time.Unix(2, 0))
		in.AccessApplications = []v1alpha1.AccessApplication{app2, app1}
		in.AUDSecrets = map[types.NamespacedName]AUDSecret{
			key1: {AUD: "aud-1", ApplicationID: "id-1", Ready: true},
			key2: {AUD: "aud-2", ApplicationID: "id-2", Ready: true},
		}

		gateway, statuses := Translate(in)
		if !statuses.AccessApplications[key1].Accepted {
			t.Fatalf("older whole-host Private HTTPS app-first rejected: %#v", statuses.AccessApplications[key1])
		}
		if statuses.AccessApplications[key2].Accepted {
			t.Fatalf("conflicting same-host Private HTTPS app-second was accepted: %#v", statuses.AccessApplications[key2])
		}
		if _, err := translator.Build(gateway, nil); err != nil {
			t.Fatalf("translator.Build failed on conflicting Private HTTPS AccessApplications: %v", err)
		}
	})
}

func TestQA1B2_PrivateHTTPSDistinctHostsKeepWorking(t *testing.T) {
	in := privateWildcardInputs(t)
	in.HTTPRoutes = []gatewayv1.HTTPRoute{
		privateWildcardRoute("route-b", "rule-b", "b.example.com"),
		privateWildcardRoute("route-c", "rule-c", "c.example.com"),
	}
	keyB := types.NamespacedName{Namespace: "default", Name: "app-b"}
	keyC := types.NamespacedName{Namespace: "default", Name: "app-c"}
	in.AccessApplications = []v1alpha1.AccessApplication{
		accessApplicationTargeting(keyB.Name, "HTTPRoute", "route-b", ""),
		accessApplicationTargeting(keyC.Name, "HTTPRoute", "route-c", ""),
	}
	in.AUDSecrets = map[types.NamespacedName]AUDSecret{
		keyB: {AUD: "aud-b", ApplicationID: "id-b", Ready: true},
		keyC: {AUD: "aud-c", ApplicationID: "id-c", Ready: true},
	}

	gateway, statuses := Translate(in)
	if !statuses.AccessApplications[keyB].Accepted || !statuses.AccessApplications[keyC].Accepted {
		t.Fatalf("distinct-host Private HTTPS apps rejected: %#v", statuses.AccessApplications)
	}
	if _, err := translator.Build(gateway, nil); err != nil {
		t.Fatalf("translator.Build failed for distinct-host Private HTTPS: %v", err)
	}
}

func TestQA1B3_PrivateHTTPSRejectedPerPathFailsClosedWithUnprotectedGrant(t *testing.T) {
	in := privateWildcardInputs(t)
	in.CloudflareAccount.Spec.Grants[0].UnprotectedHostnames = []string{"*.example.com", "api.example.com", "open.example.com"}

	apiRoute := privateWildcardRoute("api-route", "admin", "api.example.com")
	apiRoute.Spec.ParentRefs[0].SectionName = new(gatewayv1.SectionName("https"))
	openRoute := privateWildcardRoute("open-route", "open", "open.example.com")
	openRoute.Spec.ParentRefs[0].SectionName = new(gatewayv1.SectionName("https"))
	in.HTTPRoutes = []gatewayv1.HTTPRoute{apiRoute, openRoute}

	key := types.NamespacedName{Namespace: "default", Name: "api-path"}
	app := accessApplicationTargeting(key.Name, "HTTPRoute", "api-route", "")
	app.Spec.PathScope = &v1alpha1.AccessTargetPath{Type: gatewayv1.PathMatchPathPrefix, Value: "/admin"}
	in.AccessApplications = []v1alpha1.AccessApplication{app}
	in.AUDSecrets = map[types.NamespacedName]AUDSecret{key: {AUD: "aud-api", ApplicationID: "id-api", Ready: true}}

	gateway, statuses := Translate(in)
	if compiled := statuses.AccessApplications[key]; compiled.Accepted {
		t.Fatalf("expected per-path PathScope on Private HTTPS to be rejected: %#v", compiled)
	}

	snapshot, err := translator.Build(gateway, nil)
	if err != nil {
		t.Fatalf("translator.Build failed: %v", err)
	}
	var apiVHost, openVHost *routev3.VirtualHost
	for _, resource := range snapshot.GetResources(resourcev3.RouteType) {
		routeConfig := resource.(*routev3.RouteConfiguration)
		for _, vhost := range routeConfig.VirtualHosts {
			for _, domain := range vhost.Domains {
				switch domain {
				case "api.example.com":
					apiVHost = vhost
				case "open.example.com":
					openVHost = vhost
				}
			}
		}
	}
	if apiVHost == nil || len(apiVHost.Routes) == 0 || apiVHost.Routes[0].GetDirectResponse().GetStatus() != 403 {
		t.Fatalf("api.example.com failed open instead of blocking 403 (G3): %#v", apiVHost)
	}
	if openVHost == nil || len(openVHost.Routes) == 0 || openVHost.Routes[0].GetRoute() == nil {
		t.Fatalf("untargeted sibling open.example.com did not stay forwarding: %#v", openVHost)
	}
}

func TestQA1B4_MultiHostRejectedAccessFailsClosedOnSiblingTarget(t *testing.T) {
	in := privateWildcardInputs(t)
	in.CloudflareAccount.Spec.Grants[0].UnprotectedHostnames = []string{"*.example.com", "a.example.com", "b.example.com", "open.example.com"}

	routeA := privateWildcardRoute("route-a", "a", "a.example.com")
	routeA.Spec.ParentRefs[0].SectionName = new(gatewayv1.SectionName("https"))
	routeB := privateWildcardRoute("route-b", "b", "b.example.com")
	routeB.Spec.ParentRefs[0].SectionName = new(gatewayv1.SectionName("https"))
	routeOpen := privateWildcardRoute("route-open", "open", "open.example.com")
	routeOpen.Spec.ParentRefs[0].SectionName = new(gatewayv1.SectionName("https"))
	in.HTTPRoutes = []gatewayv1.HTTPRoute{routeA, routeB, routeOpen}

	key1 := types.NamespacedName{Namespace: "default", Name: "app-a"}
	app1 := accessApplicationTargeting(key1.Name, "HTTPRoute", "route-a", "")
	app1.CreationTimestamp = metav1.NewTime(time.Unix(1, 0))

	// app2 targets BOTH route-a (conflicts with app1) and route-b (otherwise unclaimed).
	key2 := types.NamespacedName{Namespace: "default", Name: "app-multi"}
	app2 := accessApplicationTargeting(key2.Name, "HTTPRoute", "route-a", "")
	app2.Spec.TargetRefs = append(app2.Spec.TargetRefs, gatewayv1.LocalPolicyTargetReferenceWithSectionName{
		LocalPolicyTargetReference: gatewayv1.LocalPolicyTargetReference{Group: gatewayv1.GroupName, Kind: "HTTPRoute", Name: "route-b"},
	})
	app2.CreationTimestamp = metav1.NewTime(time.Unix(2, 0))

	in.AccessApplications = []v1alpha1.AccessApplication{app2, app1}
	in.AUDSecrets = map[types.NamespacedName]AUDSecret{
		key1: {AUD: "aud-a", ApplicationID: "id-a", Ready: true},
		key2: {AUD: "aud-multi", ApplicationID: "id-multi", Ready: true},
	}

	gateway, statuses := Translate(in)
	if !statuses.AccessApplications[key1].Accepted {
		t.Fatalf("app-a unexpectedly rejected: %#v", statuses.AccessApplications[key1])
	}
	if statuses.AccessApplications[key2].Accepted {
		t.Fatalf("conflicting app-multi unexpectedly accepted: %#v", statuses.AccessApplications[key2])
	}

	snapshot, err := translator.Build(gateway, nil)
	if err != nil {
		t.Fatalf("translator.Build failed: %v", err)
	}
	var aVHost, bVHost, openVHost *routev3.VirtualHost
	for _, resource := range snapshot.GetResources(resourcev3.RouteType) {
		routeConfig := resource.(*routev3.RouteConfiguration)
		for _, vhost := range routeConfig.VirtualHosts {
			for _, domain := range vhost.Domains {
				switch domain {
				case "a.example.com":
					aVHost = vhost
				case "b.example.com":
					bVHost = vhost
				case "open.example.com":
					openVHost = vhost
				}
			}
		}
	}
	if aVHost == nil || len(aVHost.Routes) == 0 || aVHost.Routes[0].GetRoute() == nil {
		t.Fatalf("a.example.com lost its valid app-a protection: %#v", aVHost)
	}
	if bVHost == nil || len(bVHost.Routes) == 0 || bVHost.Routes[0].GetDirectResponse().GetStatus() != 403 {
		t.Fatalf("b.example.com failed open instead of blocking 403 after app-multi conflict (G3): %#v", bVHost)
	}
	if openVHost == nil || len(openVHost.Routes) == 0 || openVHost.Routes[0].GetRoute() == nil {
		t.Fatalf("untargeted sibling open.example.com did not stay forwarding: %#v", openVHost)
	}
}

func TestQA1B5_MixedPrivateAndPublicRejectedAccessFailsClosedOnBoth(t *testing.T) {
	in := privateWildcardInputs(t)
	in.Gateway.Spec.Listeners = append(in.Gateway.Spec.Listeners,
		gatewayv1.Listener{Name: "public", Hostname: new(gatewayv1.Hostname("pub.example.com")), Port: 80, Protocol: gatewayv1.HTTPProtocolType},
		gatewayv1.Listener{Name: "other", Hostname: new(gatewayv1.Hostname("other.example.com")), Port: 80, Protocol: gatewayv1.HTTPProtocolType},
	)
	in.CloudflareAccount.Spec.Grants[0].Exposures = []v1alpha1.Exposure{v1alpha1.ExposurePrivate, v1alpha1.ExposurePublic}
	in.CloudflareAccount.Spec.Grants[0].Hostnames = []string{"*.example.com", "pub.example.com", "other.example.com"}
	in.CloudflareAccount.Spec.Grants[0].UnprotectedHostnames = []string{"*.example.com", "priv.example.com", "pub.example.com", "other.example.com"}

	privRoute := privateWildcardRoute("priv-route", "priv", "priv.example.com")
	privRoute.Spec.ParentRefs[0].SectionName = new(gatewayv1.SectionName("https"))
	pubRoute := gatewayv1.HTTPRoute{
		ObjectMeta: metav1.ObjectMeta{Name: "pub-route", Namespace: "default", Generation: 1, CreationTimestamp: metav1.NewTime(time.Unix(2, 0))},
		Spec: gatewayv1.HTTPRouteSpec{
			CommonRouteSpec: gatewayv1.CommonRouteSpec{ParentRefs: []gatewayv1.ParentReference{{Name: "gateway", SectionName: new(gatewayv1.SectionName("public"))}}},
			Hostnames:       []gatewayv1.Hostname{"pub.example.com"},
			Rules: []gatewayv1.HTTPRouteRule{
				namedRouteRule("admin", "/admin", "backend"),
				namedRouteRule("open", "/open", "backend"),
			},
		},
	}
	otherRoute := routeWithBackend("other-route", "backend", 8080)
	otherRoute.Spec.Hostnames = []gatewayv1.Hostname{"other.example.com"}
	otherRoute.Spec.ParentRefs[0].SectionName = new(gatewayv1.SectionName("other"))
	in.HTTPRoutes = []gatewayv1.HTTPRoute{privRoute, pubRoute, otherRoute}

	// Mixed-target AccessApplication targeting both Private HTTPS and Public pub-route/admin,
	// rejected due to PathScope on Private HTTPS.
	key := types.NamespacedName{Namespace: "default", Name: "mixed-app"}
	app := accessApplicationTargeting(key.Name, "HTTPRoute", "priv-route", "")
	app.Spec.TargetRefs = append(app.Spec.TargetRefs, gatewayv1.LocalPolicyTargetReferenceWithSectionName{
		LocalPolicyTargetReference: gatewayv1.LocalPolicyTargetReference{Group: gatewayv1.GroupName, Kind: "HTTPRoute", Name: "pub-route"},
		SectionName:                new(gatewayv1.SectionName("admin")),
	})
	app.Spec.PathScope = &v1alpha1.AccessTargetPath{Type: gatewayv1.PathMatchPathPrefix, Value: "/admin"}
	in.AccessApplications = []v1alpha1.AccessApplication{app}
	in.AUDSecrets = map[types.NamespacedName]AUDSecret{key: {AUD: "aud-mixed", ApplicationID: "id-mixed", Ready: true}}

	gateway, statuses := Translate(in)
	if statuses.AccessApplications[key].Accepted {
		t.Fatalf("expected mixed-target AccessApplication with PathScope on Private HTTPS to be rejected")
	}

	var privBlocked, pubBlocked, pubOpen, otherOpen *ir.ProtectionDomain
	for i := range gateway.Domains {
		d := &gateway.Domains[i]
		for _, vh := range d.VirtualHosts {
			switch vh.Hostname {
			case "priv.example.com":
				privBlocked = d
			case "pub.example.com":
				switch d.Guard {
				case ir.GuardBlocked:
					pubBlocked = d
				case ir.GuardUnprotected:
					pubOpen = d
				}
			case "other.example.com":
				otherOpen = d
			}
		}
	}
	if privBlocked == nil || privBlocked.Guard != ir.GuardBlocked {
		t.Fatalf("priv.example.com did not fail closed (GuardBlocked): %#v", privBlocked)
	}
	if pubBlocked == nil || pubBlocked.Guard != ir.GuardBlocked {
		t.Fatalf("pub.example.com targeted rule failed open instead of blocking (G3): pubBlocked=%#v pubOpen=%#v", pubBlocked, pubOpen)
	}
	if pubOpen == nil {
		t.Fatalf("pub.example.com unclaimed /open rule did not keep forwarding: %#v", pubOpen)
	}
	var hasOpenRoute, hasDeniedAdmin bool
	for _, r := range pubOpen.VirtualHosts[0].Routes {
		if r.Source.RuleName == "open" && !r.AccessDenied {
			hasOpenRoute = true
		}
		if r.AccessDenied && r.Match.Value == "/admin" {
			hasDeniedAdmin = true
		}
	}
	if !hasOpenRoute || !hasDeniedAdmin {
		t.Fatalf("pub.example.com public domain expected /open forwarding and /admin AccessDenied: %#v", pubOpen.VirtualHosts[0].Routes)
	}
	if otherOpen == nil || otherOpen.Guard != ir.GuardUnprotected || len(otherOpen.VirtualHosts[0].Routes) != 1 {
		t.Fatalf("unrelated other.example.com was disrupted: %#v", otherOpen)
	}
	if _, err := translator.Build(gateway, nil); err != nil {
		t.Fatalf("translator.Build failed: %v", err)
	}
}

func TestQA1B6_MixedTargetRejectedPathScopePublicSlashCloudflaredOrders403BeforeForwarding(t *testing.T) {
	in := privateWildcardInputs(t)
	in.CloudflareTunnel.Status = v1alpha1.CloudflareTunnelStatus{
		TunnelID:                "11111111-1111-1111-1111-111111111111",
		OwnershipVerified:       true,
		ConnectorTokenSecretRef: &corev1.LocalObjectReference{Name: "flareway-tunnel-edge"},
		GatewayRef:              &corev1.LocalObjectReference{Name: in.Gateway.Name},
		GatewayUID:              in.Gateway.UID,
	}
	in.Gateway.Spec.Listeners = append(in.Gateway.Spec.Listeners,
		gatewayv1.Listener{Name: "public", Hostname: new(gatewayv1.Hostname("pub.example.com")), Port: 80, Protocol: gatewayv1.HTTPProtocolType},
	)
	in.CloudflareAccount.Spec.Grants[0].Exposures = []v1alpha1.Exposure{v1alpha1.ExposurePrivate, v1alpha1.ExposurePublic}
	in.CloudflareAccount.Spec.Grants[0].Hostnames = []string{"*.example.com", "pub.example.com"}
	in.CloudflareAccount.Spec.Grants[0].UnprotectedHostnames = []string{"*.example.com", "priv.example.com", "pub.example.com"}

	privRoute := privateWildcardRoute("priv-route", "priv", "priv.example.com")
	privRoute.Spec.ParentRefs[0].SectionName = new(gatewayv1.SectionName("https"))
	pubRoute := gatewayv1.HTTPRoute{
		ObjectMeta: metav1.ObjectMeta{Name: "pub-route", Namespace: "default", Generation: 1, CreationTimestamp: metav1.NewTime(time.Unix(2, 0))},
		Spec: gatewayv1.HTTPRouteSpec{
			CommonRouteSpec: gatewayv1.CommonRouteSpec{ParentRefs: []gatewayv1.ParentReference{{Name: "gateway", SectionName: new(gatewayv1.SectionName("public"))}}},
			Hostnames:       []gatewayv1.Hostname{"pub.example.com"},
			Rules: []gatewayv1.HTTPRouteRule{
				namedRouteRule("admin", "/admin", "backend"),
				namedRouteRule("open", "/", "backend"),
			},
		},
	}
	in.HTTPRoutes = []gatewayv1.HTTPRoute{privRoute, pubRoute}

	key := types.NamespacedName{Namespace: "default", Name: "mixed-app"}
	app := accessApplicationTargeting(key.Name, "HTTPRoute", "priv-route", "")
	app.Spec.TargetRefs = append(app.Spec.TargetRefs, gatewayv1.LocalPolicyTargetReferenceWithSectionName{
		LocalPolicyTargetReference: gatewayv1.LocalPolicyTargetReference{Group: gatewayv1.GroupName, Kind: "HTTPRoute", Name: "pub-route"},
		SectionName:                new(gatewayv1.SectionName("admin")),
	})
	app.Spec.PathScope = &v1alpha1.AccessTargetPath{Type: gatewayv1.PathMatchPathPrefix, Value: "/admin"}
	in.AccessApplications = []v1alpha1.AccessApplication{app}
	in.AUDSecrets = map[types.NamespacedName]AUDSecret{key: {AUD: "aud-mixed", ApplicationID: "id-mixed", Ready: true}}

	gateway, statuses := Translate(in)
	if statuses.AccessApplications[key].Accepted {
		t.Fatalf("expected mixed-target AccessApplication with PathScope on Private HTTPS to be rejected")
	}

	params, _, err := cloudflared.Compile(gateway)
	if err != nil {
		t.Fatalf("cloudflared.Compile failed: %v", err)
	}
	raw, err := json.Marshal(params)
	if err != nil {
		t.Fatalf("marshal cloudflared params: %v", err)
	}
	var req struct {
		Config struct {
			Ingress []struct {
				Hostname string `json:"hostname"`
				Path     string `json:"path"`
				Service  string `json:"service"`
			} `json:"ingress"`
		} `json:"config"`
	}
	if err := json.Unmarshal(raw, &req); err != nil {
		t.Fatalf("unmarshal cloudflared params: %v", err)
	}
	var pubRules []struct {
		Path    string
		Service string
	}
	for _, rule := range req.Config.Ingress {
		if rule.Hostname == "pub.example.com" {
			pubRules = append(pubRules, struct {
				Path    string
				Service string
			}{Path: rule.Path, Service: rule.Service})
		}
	}
	if len(pubRules) < 2 || pubRules[0].Path != "^/admin(/|$)" || pubRules[0].Service != "http_status:403" {
		t.Fatalf("cloudflared pub.example.com ingress did not put ^/admin(/|$) -> 403 first: %#v", pubRules)
	}
	if pubRules[1].Path != "" || !strings.HasPrefix(pubRules[1].Service, "http://127.0.0.1:") {
		t.Fatalf("cloudflared pub.example.com ingress did not keep unclaimed / forwarding after 403 rule: %#v", pubRules)
	}
}

func TestQA1B7_RejectedPathScopeDoesNotBlockDisjointSiblingRuleOnSameHTTPRoute(t *testing.T) {
	in := privateWildcardInputs(t)
	in.Gateway.Spec.Listeners = append(in.Gateway.Spec.Listeners,
		gatewayv1.Listener{Name: "public", Hostname: new(gatewayv1.Hostname("pub.example.com")), Port: 80, Protocol: gatewayv1.HTTPProtocolType},
	)
	in.CloudflareAccount.Spec.Grants[0].Exposures = []v1alpha1.Exposure{v1alpha1.ExposurePrivate, v1alpha1.ExposurePublic}
	in.CloudflareAccount.Spec.Grants[0].Hostnames = []string{"*.example.com", "pub.example.com"}
	in.CloudflareAccount.Spec.Grants[0].UnprotectedHostnames = []string{"*.example.com", "priv.example.com", "pub.example.com"}

	privRoute := privateWildcardRoute("priv-route", "priv", "priv.example.com")
	privRoute.Spec.ParentRefs[0].SectionName = new(gatewayv1.SectionName("https"))
	pubRoute := gatewayv1.HTTPRoute{
		ObjectMeta: metav1.ObjectMeta{Name: "pub-route", Namespace: "default", Generation: 1, CreationTimestamp: metav1.NewTime(time.Unix(2, 0))},
		Spec: gatewayv1.HTTPRouteSpec{
			CommonRouteSpec: gatewayv1.CommonRouteSpec{ParentRefs: []gatewayv1.ParentReference{{Name: "gateway", SectionName: new(gatewayv1.SectionName("public"))}}},
			Hostnames:       []gatewayv1.Hostname{"pub.example.com"},
			Rules: []gatewayv1.HTTPRouteRule{
				namedRouteRule("admin", "/admin", "backend"),
				namedRouteRule("open", "/open", "backend"),
			},
		},
	}
	in.HTTPRoutes = []gatewayv1.HTTPRoute{privRoute, pubRoute}

	// Target the whole HTTPRoute (no SectionName) with PathScope /admin; the
	// disjoint /open rule on the same HTTPRoute must keep forwarding publicly.
	key := types.NamespacedName{Namespace: "default", Name: "mixed-app"}
	app := accessApplicationTargeting(key.Name, "HTTPRoute", "priv-route", "")
	app.Spec.TargetRefs = append(app.Spec.TargetRefs, gatewayv1.LocalPolicyTargetReferenceWithSectionName{
		LocalPolicyTargetReference: gatewayv1.LocalPolicyTargetReference{Group: gatewayv1.GroupName, Kind: "HTTPRoute", Name: "pub-route"},
	})
	app.Spec.PathScope = &v1alpha1.AccessTargetPath{Type: gatewayv1.PathMatchPathPrefix, Value: "/admin"}
	in.AccessApplications = []v1alpha1.AccessApplication{app}
	in.AUDSecrets = map[types.NamespacedName]AUDSecret{key: {AUD: "aud-mixed", ApplicationID: "id-mixed", Ready: true}}

	gateway, statuses := Translate(in)
	if statuses.AccessApplications[key].Accepted {
		t.Fatalf("expected mixed-target AccessApplication with PathScope on Private HTTPS to be rejected")
	}

	var pubBlocked, pubOpen *ir.ProtectionDomain
	for i := range gateway.Domains {
		d := &gateway.Domains[i]
		for _, vh := range d.VirtualHosts {
			if vh.Hostname != "pub.example.com" {
				continue
			}
			switch d.Guard {
			case ir.GuardBlocked:
				pubBlocked = d
			case ir.GuardUnprotected:
				pubOpen = d
			}
		}
	}
	if pubBlocked == nil || pubBlocked.Guard != ir.GuardBlocked ||
		len(pubBlocked.IngressPaths) != 1 || pubBlocked.IngressPaths[0].Value != "/admin" {
		t.Fatalf("pub.example.com /admin was not blocked fail-closed: %#v", pubBlocked)
	}
	if pubOpen == nil || !pubOpen.StripAccessHeaders || len(pubOpen.VirtualHosts) != 1 {
		t.Fatalf("disjoint /open rule on same HTTPRoute was wrongly blocked instead of forwarding: %#v", pubOpen)
	}
	var hasOpenRoute, hasDeniedAdmin bool
	for _, r := range pubOpen.VirtualHosts[0].Routes {
		if r.Source.RuleName == "open" && !r.AccessDenied {
			hasOpenRoute = true
		}
		if r.AccessDenied && r.Match.Value == "/admin" {
			hasDeniedAdmin = true
		}
	}
	if !hasOpenRoute || !hasDeniedAdmin {
		t.Fatalf("disjoint /open rule expected forwarding + /admin AccessDenied: %#v", pubOpen.VirtualHosts[0].Routes)
	}
	if _, err := translator.Build(gateway, nil); err != nil {
		t.Fatalf("translator.Build failed: %v", err)
	}
}

func findEnvoyPublicRouteConfig(t *testing.T, gateway *ir.Gateway, host string) *routev3.VirtualHost {
	t.Helper()
	snapshot, err := translator.Build(gateway, nil)
	if err != nil {
		t.Fatalf("translator.Build failed: %v", err)
	}
	var routeName string
	for _, d := range gateway.Domains {
		if d.Guard == ir.GuardUnprotected && len(d.VirtualHosts) > 0 && d.VirtualHosts[0].Hostname == host {
			routeName = d.Name
			break
		}
	}
	if routeName == "" {
		t.Fatalf("missing GuardUnprotected domain for %s: %#v", host, gateway.Domains)
	}
	for _, res := range snapshot.GetResources(resourcev3.RouteType) {
		rc, ok := res.(*routev3.RouteConfiguration)
		if !ok || rc.GetName() != routeName {
			continue
		}
		for _, vh := range rc.GetVirtualHosts() {
			for _, dom := range vh.GetDomains() {
				if dom == host {
					return vh
				}
			}
		}
	}
	t.Fatalf("missing Envoy VirtualHost %q for %s", routeName, host)
	return nil
}

func TestQA1B8_EnvoyPublicVirtualHostBlocksPendingAUDPathAndPreservesCarveOut(t *testing.T) {
	in := accessInputs(true)
	in.HTTPRoutes = []gatewayv1.HTTPRoute{{
		ObjectMeta: metav1.ObjectMeta{Name: "app", Namespace: "default", Generation: 1, CreationTimestamp: metav1.NewTime(time.Unix(1, 0))},
		Spec: gatewayv1.HTTPRouteSpec{
			CommonRouteSpec: gatewayv1.CommonRouteSpec{ParentRefs: []gatewayv1.ParentReference{{Name: "gateway"}}},
			Hostnames:       []gatewayv1.Hostname{"api.example.com"},
			Rules: []gatewayv1.HTTPRouteRule{
				namedRouteRule("admin", "/admin", "backend"),
				namedRouteRule("health", "/admin/health", "backend"),
				namedRouteRule("open", "/open", "backend"),
			},
		},
	}}
	// Accepted AccessApplication protecting /admin without AUD secret yet (waiting-AUD -> GuardBlocked).
	in.AccessApplications = []v1alpha1.AccessApplication{accessApplication("admin-app", "HTTPRoute", "app", "admin")}

	gateway, statuses := Translate(in)
	key := types.NamespacedName{Namespace: "default", Name: "admin-app"}
	if !statuses.AccessApplications[key].Accepted {
		t.Fatalf("expected admin-app to be accepted: %#v", statuses.AccessApplications[key])
	}

	vh := findEnvoyPublicRouteConfig(t, gateway, "api.example.com")
	var healthIdx, denyIdx, openIdx = -1, -1, -1
	for i, r := range vh.GetRoutes() {
		if r.GetMatch().GetPathSeparatedPrefix() == "/admin/health" && r.GetRoute() != nil {
			healthIdx = i
		}
		if r.GetMatch().GetPathSeparatedPrefix() == "/admin" && r.GetDirectResponse().GetStatus() == 403 {
			denyIdx = i
		}
		if r.GetMatch().GetPathSeparatedPrefix() == "/open" && r.GetRoute() != nil {
			openIdx = i
		}
	}
	if healthIdx < 0 || denyIdx < 0 || openIdx < 0 || healthIdx > denyIdx {
		t.Fatalf("expected /admin/health (200) before /admin (403) and /open (200) in Envoy public vhost, got healthIdx=%d denyIdx=%d openIdx=%d routes=%#v",
			healthIdx, denyIdx, openIdx, vh.GetRoutes())
	}
}

func TestQA1B9_BroadPublicRootWithNarrowerRejectedAccessKeepsOpenAndBlocksAdminInCloudflaredAndEnvoy(t *testing.T) {
	in := privateWildcardInputs(t)
	in.CloudflareTunnel.Status = v1alpha1.CloudflareTunnelStatus{
		TunnelID:                "11111111-1111-1111-1111-111111111111",
		OwnershipVerified:       true,
		ConnectorTokenSecretRef: &corev1.LocalObjectReference{Name: "flareway-tunnel-edge"},
		GatewayRef:              &corev1.LocalObjectReference{Name: in.Gateway.Name},
		GatewayUID:              in.Gateway.UID,
	}
	in.Gateway.Spec.Listeners = append(in.Gateway.Spec.Listeners,
		gatewayv1.Listener{Name: "public", Hostname: new(gatewayv1.Hostname("pub.example.com")), Port: 80, Protocol: gatewayv1.HTTPProtocolType},
	)
	in.CloudflareAccount.Spec.Grants[0].Exposures = []v1alpha1.Exposure{v1alpha1.ExposurePrivate, v1alpha1.ExposurePublic}
	in.CloudflareAccount.Spec.Grants[0].Hostnames = []string{"*.example.com", "pub.example.com"}
	in.CloudflareAccount.Spec.Grants[0].UnprotectedHostnames = []string{"*.example.com", "priv.example.com", "pub.example.com"}

	privRoute := privateWildcardRoute("priv-route", "priv", "priv.example.com")
	privRoute.Spec.ParentRefs[0].SectionName = new(gatewayv1.SectionName("https"))
	pubRoute := gatewayv1.HTTPRoute{
		ObjectMeta: metav1.ObjectMeta{Name: "pub-route", Namespace: "default", Generation: 1, CreationTimestamp: metav1.NewTime(time.Unix(2, 0))},
		Spec: gatewayv1.HTTPRouteSpec{
			CommonRouteSpec: gatewayv1.CommonRouteSpec{ParentRefs: []gatewayv1.ParentReference{{Name: "gateway", SectionName: new(gatewayv1.SectionName("public"))}}},
			Hostnames:       []gatewayv1.Hostname{"pub.example.com"},
			Rules: []gatewayv1.HTTPRouteRule{
				namedRouteRule("root", "/", "backend"),
			},
		},
	}
	in.HTTPRoutes = []gatewayv1.HTTPRoute{privRoute, pubRoute}

	// Gateway-wide target with PathScope /admin fails on Private HTTPS, leaving broad "/" route
	// strictly containing /admin on pub.example.com.
	key := types.NamespacedName{Namespace: "default", Name: "mixed-app"}
	app := accessApplicationTargeting(key.Name, "Gateway", "gateway", "")
	app.Spec.TargetRefs[0].SectionName = nil
	app.Spec.PathScope = &v1alpha1.AccessTargetPath{Type: gatewayv1.PathMatchPathPrefix, Value: "/admin"}
	in.AccessApplications = []v1alpha1.AccessApplication{app}
	in.AUDSecrets = map[types.NamespacedName]AUDSecret{key: {AUD: "aud-mixed", ApplicationID: "id-mixed", Ready: true}}

	gateway, statuses := Translate(in)
	if statuses.AccessApplications[key].Accepted {
		t.Fatalf("expected mixed-target AccessApplication with PathScope on Private HTTPS to be rejected")
	}

	vh := findEnvoyPublicRouteConfig(t, gateway, "pub.example.com")
	if len(vh.GetRoutes()) < 3 ||
		vh.GetRoutes()[0].GetMatch().GetPathSeparatedPrefix() != "/admin" ||
		vh.GetRoutes()[0].GetDirectResponse().GetStatus() != 403 ||
		vh.GetRoutes()[1].GetMatch().GetPrefix() != "/" ||
		vh.GetRoutes()[1].GetRoute() == nil {
		t.Fatalf("Envoy public vhost must place /admin (403) ahead of / forwarding: %#v", vh.GetRoutes())
	}

	params, _, err := cloudflared.Compile(gateway)
	if err != nil {
		t.Fatalf("cloudflared.Compile failed: %v", err)
	}
	raw, err := json.Marshal(params)
	if err != nil {
		t.Fatalf("marshal cloudflared params: %v", err)
	}
	var req struct {
		Config struct {
			Ingress []struct {
				Hostname string `json:"hostname"`
				Path     string `json:"path"`
				Service  string `json:"service"`
			} `json:"ingress"`
		} `json:"config"`
	}
	if err := json.Unmarshal(raw, &req); err != nil {
		t.Fatalf("unmarshal cloudflared params: %v", err)
	}
	var pubRules []struct{ Path, Service string }
	for _, r := range req.Config.Ingress {
		if r.Hostname == "pub.example.com" {
			pubRules = append(pubRules, struct{ Path, Service string }{r.Path, r.Service})
		}
	}
	if len(pubRules) < 2 || pubRules[0].Path != "^/admin(/|$)" || pubRules[0].Service != "http_status:403" ||
		pubRules[1].Path != "" || !strings.HasPrefix(pubRules[1].Service, "http://127.0.0.1:") {
		t.Fatalf("cloudflared pub.example.com ingress = %#v, want ^/admin(/|$) -> 403 before / forwarding", pubRules)
	}
}

func TestQA1B10_ExplicitNarrowerRouteOverlappingRejectedClaimFailsClosed(t *testing.T) {
	in := privateWildcardInputs(t)
	in.Gateway.Spec.Listeners = append(in.Gateway.Spec.Listeners,
		gatewayv1.Listener{Name: "public", Hostname: new(gatewayv1.Hostname("pub.example.com")), Port: 80, Protocol: gatewayv1.HTTPProtocolType},
	)
	in.CloudflareAccount.Spec.Grants[0].Exposures = []v1alpha1.Exposure{v1alpha1.ExposurePrivate, v1alpha1.ExposurePublic}
	in.CloudflareAccount.Spec.Grants[0].Hostnames = []string{"*.example.com", "pub.example.com"}
	in.CloudflareAccount.Spec.Grants[0].UnprotectedHostnames = []string{"*.example.com", "priv.example.com", "pub.example.com"}

	privRoute := privateWildcardRoute("priv-route", "priv", "priv.example.com")
	privRoute.Spec.ParentRefs[0].SectionName = new(gatewayv1.SectionName("https"))
	pubRoute := gatewayv1.HTTPRoute{
		ObjectMeta: metav1.ObjectMeta{Name: "pub-route", Namespace: "default", Generation: 1, CreationTimestamp: metav1.NewTime(time.Unix(2, 0))},
		Spec: gatewayv1.HTTPRouteSpec{
			CommonRouteSpec: gatewayv1.CommonRouteSpec{ParentRefs: []gatewayv1.ParentReference{{Name: "gateway", SectionName: new(gatewayv1.SectionName("public"))}}},
			Hostnames:       []gatewayv1.Hostname{"pub.example.com"},
			Rules: []gatewayv1.HTTPRouteRule{
				namedRouteRule("admin", "/admin", "backend"),
				namedRouteRule("health", "/admin/health", "backend"),
			},
		},
	}
	in.HTTPRoutes = []gatewayv1.HTTPRoute{privRoute, pubRoute}

	key := types.NamespacedName{Namespace: "default", Name: "mixed-app"}
	app := accessApplicationTargeting(key.Name, "HTTPRoute", "priv-route", "")
	app.Spec.TargetRefs = append(app.Spec.TargetRefs, gatewayv1.LocalPolicyTargetReferenceWithSectionName{
		LocalPolicyTargetReference: gatewayv1.LocalPolicyTargetReference{Group: gatewayv1.GroupName, Kind: "HTTPRoute", Name: "pub-route"},
		SectionName:                new(gatewayv1.SectionName("admin")),
	})
	app.Spec.PathScope = &v1alpha1.AccessTargetPath{Type: gatewayv1.PathMatchPathPrefix, Value: "/admin"}
	in.AccessApplications = []v1alpha1.AccessApplication{app}
	in.AUDSecrets = map[types.NamespacedName]AUDSecret{key: {AUD: "aud-mixed", ApplicationID: "id-mixed", Ready: true}}

	gateway, _ := Translate(in)
	for _, d := range gateway.Domains {
		if d.Guard == ir.GuardUnprotected {
			for _, vh := range d.VirtualHosts {
				if vh.Hostname == "pub.example.com" {
					t.Fatalf("explicit /admin/health route overlapping rejected /admin claim leaked into GuardUnprotected: %#v", d)
				}
			}
		}
	}
}

func TestQA1B11_InjectAccessDeniedRoutesPreservesGatewayAPIHostnamePrecedence(t *testing.T) {
	in := accessInputs(true)
	in.Gateway.Spec.Listeners = []gatewayv1.Listener{{
		Name: "http", Hostname: new(gatewayv1.Hostname("app.example.com")), Port: 80, Protocol: gatewayv1.HTTPProtocolType,
	}}
	in.CloudflareAccount.Spec.Grants[0].Hostnames = []string{"app.example.com"}
	in.CloudflareAccount.Spec.Grants[0].UnprotectedHostnames = []string{"app.example.com"}
	in.Services = []corev1.Service{
		service("default", "backend-exact", 8080, nil),
		service("default", "backend-wild", 8080, nil),
	}

	exactRoute := gatewayv1.HTTPRoute{
		ObjectMeta: metav1.ObjectMeta{Name: "exact-route", Namespace: "default", Generation: 1, CreationTimestamp: metav1.NewTime(time.Unix(1, 0))},
		Spec: gatewayv1.HTTPRouteSpec{
			CommonRouteSpec: gatewayv1.CommonRouteSpec{ParentRefs: []gatewayv1.ParentReference{{Name: "gateway"}}},
			Hostnames:       []gatewayv1.Hostname{"app.example.com"},
			Rules: []gatewayv1.HTTPRouteRule{
				namedRouteRule("admin", "/admin", "backend-exact"),
				namedRouteRule("health", "/admin/health", "backend-exact"),
				namedRouteRule("open", "/open", "backend-exact"),
			},
		},
	}
	exactRoute.Spec.Rules[0].BackendRefs[0].Name = "backend-exact"
	exactRoute.Spec.Rules[1].BackendRefs[0].Name = "backend-exact"
	exactRoute.Spec.Rules[2].BackendRefs[0].Name = "backend-exact"

	wildRoute := gatewayv1.HTTPRoute{
		ObjectMeta: metav1.ObjectMeta{Name: "wild-route", Namespace: "default", Generation: 1, CreationTimestamp: metav1.NewTime(time.Unix(2, 0))},
		Spec: gatewayv1.HTTPRouteSpec{
			CommonRouteSpec: gatewayv1.CommonRouteSpec{ParentRefs: []gatewayv1.ParentReference{{Name: "gateway"}}},
			Hostnames:       []gatewayv1.Hostname{"*.example.com"},
			Rules: []gatewayv1.HTTPRouteRule{
				namedRouteRule("special", "/open/special", "backend-wild"),
			},
		},
	}
	wildRoute.Spec.Rules[0].BackendRefs[0].Name = "backend-wild"
	in.HTTPRoutes = []gatewayv1.HTTPRoute{exactRoute, wildRoute}
	// Waiting-AUD AccessApplication targeting exact host /admin.
	in.AccessApplications = []v1alpha1.AccessApplication{accessApplication("admin-app", "HTTPRoute", "exact-route", "admin")}

	gateway, _ := Translate(in)
	vh := findEnvoyPublicRouteConfig(t, gateway, "app.example.com")
	var healthIdx, denyAdminIdx, exactOpenIdx, wildSpecialIdx = -1, -1, -1, -1
	for i, r := range vh.GetRoutes() {
		switch {
		case r.GetMatch().GetPathSeparatedPrefix() == "/admin/health" && r.GetRoute() != nil:
			healthIdx = i
		case r.GetMatch().GetPathSeparatedPrefix() == "/admin" && r.GetDirectResponse().GetStatus() == 403:
			denyAdminIdx = i
		case r.GetMatch().GetPathSeparatedPrefix() == "/open" && r.GetRoute() != nil:
			exactOpenIdx = i
		case r.GetMatch().GetPathSeparatedPrefix() == "/open/special" && r.GetRoute() != nil:
			wildSpecialIdx = i
		}
	}
	if healthIdx < 0 || denyAdminIdx < 0 || exactOpenIdx < 0 || wildSpecialIdx < 0 {
		t.Fatalf("missing expected routes in Envoy vhost: health=%d denyAdmin=%d exactOpen=%d wildSpecial=%d routes=%#v",
			healthIdx, denyAdminIdx, exactOpenIdx, wildSpecialIdx, vh.GetRoutes())
	}
	if healthIdx > denyAdminIdx {
		t.Fatalf("expected /admin/health (%d) < /admin 403 (%d)", healthIdx, denyAdminIdx)
	}
	if exactOpenIdx > wildSpecialIdx {
		t.Fatalf("wildcard longer path /open/special (%d) jumped ahead of exact-host /open (%d)!", wildSpecialIdx, exactOpenIdx)
	}
}

func TestQA1B12_InjectAccessDeniedRoutesPreservesWildcardApprovedCarveOut(t *testing.T) {
	t.Run("waiting-AUD exact /admin does not shadow wildcard /admin/health carve-out", func(t *testing.T) {
		in := accessInputs(true)
		in.Gateway.Spec.Listeners = []gatewayv1.Listener{{
			Name: "http", Hostname: new(gatewayv1.Hostname("app.example.com")), Port: 80, Protocol: gatewayv1.HTTPProtocolType,
		}}
		in.CloudflareAccount.Spec.Grants[0].Hostnames = []string{"app.example.com"}
		in.CloudflareAccount.Spec.Grants[0].UnprotectedHostnames = []string{"app.example.com"}
		in.Services = []corev1.Service{
			service("default", "backend-exact", 8080, nil),
			service("default", "backend-wild", 8080, nil),
		}

		exactRoute := gatewayv1.HTTPRoute{
			ObjectMeta: metav1.ObjectMeta{Name: "exact-route", Namespace: "default", Generation: 1, CreationTimestamp: metav1.NewTime(time.Unix(1, 0))},
			Spec: gatewayv1.HTTPRouteSpec{
				CommonRouteSpec: gatewayv1.CommonRouteSpec{ParentRefs: []gatewayv1.ParentReference{{Name: "gateway"}}},
				Hostnames:       []gatewayv1.Hostname{"app.example.com"},
				Rules: []gatewayv1.HTTPRouteRule{
					namedRouteRule("admin", "/admin", "backend-exact"),
					namedRouteRule("open", "/open", "backend-exact"),
				},
			},
		}
		exactRoute.Spec.Rules[0].BackendRefs[0].Name = "backend-exact"
		exactRoute.Spec.Rules[1].BackendRefs[0].Name = "backend-exact"

		wildRoute := gatewayv1.HTTPRoute{
			ObjectMeta: metav1.ObjectMeta{Name: "wild-route", Namespace: "default", Generation: 1, CreationTimestamp: metav1.NewTime(time.Unix(2, 0))},
			Spec: gatewayv1.HTTPRouteSpec{
				CommonRouteSpec: gatewayv1.CommonRouteSpec{ParentRefs: []gatewayv1.ParentReference{{Name: "gateway"}}},
				Hostnames:       []gatewayv1.Hostname{"*.example.com"},
				Rules: []gatewayv1.HTTPRouteRule{
					namedRouteRule("health", "/admin/health", "backend-wild"),
					namedRouteRule("special", "/open/special", "backend-wild"),
				},
			},
		}
		wildRoute.Spec.Rules[0].BackendRefs[0].Name = "backend-wild"
		wildRoute.Spec.Rules[1].BackendRefs[0].Name = "backend-wild"
		in.HTTPRoutes = []gatewayv1.HTTPRoute{exactRoute, wildRoute}
		in.AccessApplications = []v1alpha1.AccessApplication{accessApplication("admin-app", "HTTPRoute", "exact-route", "admin")}

		gateway, _ := Translate(in)
		vh := findEnvoyPublicRouteConfig(t, gateway, "app.example.com")
		var exactOpenIdx, wildHealthIdx, wildSpecialIdx, denyAdminIdx = -1, -1, -1, -1
		for i, r := range vh.GetRoutes() {
			switch {
			case r.GetMatch().GetPathSeparatedPrefix() == "/open" && r.GetRoute() != nil:
				exactOpenIdx = i
			case r.GetMatch().GetPathSeparatedPrefix() == "/admin/health" && r.GetRoute() != nil:
				wildHealthIdx = i
			case r.GetMatch().GetPathSeparatedPrefix() == "/open/special" && r.GetRoute() != nil:
				wildSpecialIdx = i
			case r.GetMatch().GetPathSeparatedPrefix() == "/admin" && r.GetDirectResponse().GetStatus() == 403:
				denyAdminIdx = i
			}
		}
		if exactOpenIdx < 0 || wildHealthIdx < 0 || wildSpecialIdx < 0 || denyAdminIdx < 0 {
			t.Fatalf("missing expected routes: exactOpen=%d wildHealth=%d wildSpecial=%d denyAdmin=%d routes=%#v",
				exactOpenIdx, wildHealthIdx, wildSpecialIdx, denyAdminIdx, vh.GetRoutes())
		}
		if wildHealthIdx > denyAdminIdx {
			t.Fatalf("approved wildcard carve-out /admin/health (%d) is shadowed by /admin 403 (%d)!", wildHealthIdx, denyAdminIdx)
		}
		if exactOpenIdx > wildSpecialIdx {
			t.Fatalf("exact /open (%d) lost precedence over wildcard /open/special (%d)", exactOpenIdx, wildSpecialIdx)
		}
	})

	t.Run("rejected /admin skips disjoint exact /open and blocks before wildcard /", func(t *testing.T) {
		in := privateWildcardInputs(t)
		in.Gateway.Spec.Listeners = append(in.Gateway.Spec.Listeners,
			gatewayv1.Listener{Name: "public", Hostname: new(gatewayv1.Hostname("pub.example.com")), Port: 80, Protocol: gatewayv1.HTTPProtocolType},
		)
		in.CloudflareAccount.Spec.Grants[0].Exposures = []v1alpha1.Exposure{v1alpha1.ExposurePrivate, v1alpha1.ExposurePublic}
		in.CloudflareAccount.Spec.Grants[0].Hostnames = []string{"*.example.com", "pub.example.com"}
		in.CloudflareAccount.Spec.Grants[0].UnprotectedHostnames = []string{"*.example.com", "priv.example.com", "pub.example.com"}

		privRoute := privateWildcardRoute("priv-route", "priv", "priv.example.com")
		privRoute.Spec.ParentRefs[0].SectionName = new(gatewayv1.SectionName("https"))
		exactOpen := gatewayv1.HTTPRoute{
			ObjectMeta: metav1.ObjectMeta{Name: "exact-open", Namespace: "default", Generation: 1, CreationTimestamp: metav1.NewTime(time.Unix(2, 0))},
			Spec: gatewayv1.HTTPRouteSpec{
				CommonRouteSpec: gatewayv1.CommonRouteSpec{ParentRefs: []gatewayv1.ParentReference{{Name: "gateway", SectionName: new(gatewayv1.SectionName("public"))}}},
				Hostnames:       []gatewayv1.Hostname{"pub.example.com"},
				Rules:           []gatewayv1.HTTPRouteRule{namedRouteRule("open", "/open", "backend")},
			},
		}
		wildRoot := gatewayv1.HTTPRoute{
			ObjectMeta: metav1.ObjectMeta{Name: "wild-root", Namespace: "default", Generation: 1, CreationTimestamp: metav1.NewTime(time.Unix(3, 0))},
			Spec: gatewayv1.HTTPRouteSpec{
				CommonRouteSpec: gatewayv1.CommonRouteSpec{ParentRefs: []gatewayv1.ParentReference{{Name: "gateway", SectionName: new(gatewayv1.SectionName("public"))}}},
				Hostnames:       []gatewayv1.Hostname{"*.example.com"},
				Rules:           []gatewayv1.HTTPRouteRule{namedRouteRule("root", "/", "backend")},
			},
		}
		in.HTTPRoutes = []gatewayv1.HTTPRoute{privRoute, exactOpen, wildRoot}

		key := types.NamespacedName{Namespace: "default", Name: "mixed-app"}
		app := accessApplicationTargeting(key.Name, "Gateway", "gateway", "")
		app.Spec.TargetRefs[0].SectionName = nil
		app.Spec.PathScope = &v1alpha1.AccessTargetPath{Type: gatewayv1.PathMatchPathPrefix, Value: "/admin"}
		in.AccessApplications = []v1alpha1.AccessApplication{app}
		in.AUDSecrets = map[types.NamespacedName]AUDSecret{key: {AUD: "aud-mixed", ApplicationID: "id-mixed", Ready: true}}

		gateway, _ := Translate(in)
		vh := findEnvoyPublicRouteConfig(t, gateway, "pub.example.com")
		var exactOpenIdx, denyAdminIdx, wildRootIdx = -1, -1, -1
		for i, r := range vh.GetRoutes() {
			switch {
			case r.GetMatch().GetPathSeparatedPrefix() == "/open" && r.GetRoute() != nil:
				exactOpenIdx = i
			case r.GetMatch().GetPathSeparatedPrefix() == "/admin" && r.GetDirectResponse().GetStatus() == 403:
				denyAdminIdx = i
			case r.GetMatch().GetPrefix() == "/" && r.GetRoute() != nil:
				wildRootIdx = i
			}
		}
		if exactOpenIdx < 0 || denyAdminIdx < 0 || wildRootIdx < 0 || exactOpenIdx > denyAdminIdx || denyAdminIdx > wildRootIdx {
			t.Fatalf("expected exact /open (%d) < /admin 403 (%d) < wildcard / (%d)", exactOpenIdx, denyAdminIdx, wildRootIdx)
		}
	})
}

func TestQA1E1_PrivateUnprotectedGrantUsesPrivateExposure(t *testing.T) {
	buildPrivateIR := func(allowPrivateUnprotected, allowPublicUnprotected bool) (*ir.Gateway, Statuses) {
		in := accessInputs(false)
		in.Gateway.Spec.Listeners = []gatewayv1.Listener{{
			Name: "priv", Hostname: new(gatewayv1.Hostname("internal.example.com")), Port: 8443, Protocol: gatewayv1.HTTPProtocolType,
		}}
		in.CloudflareTunnel.Spec.Listeners = []v1alpha1.CloudflareTunnelListener{{
			Name: "priv", Exposure: v1alpha1.ExposurePrivate, VirtualNetworkRef: &corev1.LocalObjectReference{Name: "private"},
		}}
		in.CloudflareTunnel.Spec.AccountRef = corev1.LocalObjectReference{Name: "account"}
		in.VirtualNetworks = []v1alpha1.VirtualNetwork{{
			ObjectMeta: metav1.ObjectMeta{Name: "private", Namespace: "default"},
			Spec:       v1alpha1.VirtualNetworkSpec{AccountRef: corev1.LocalObjectReference{Name: "account"}},
			Status: v1alpha1.VirtualNetworkStatus{
				VirtualNetworkID: "vnet-private",
				Conditions:       []metav1.Condition{{Type: v1alpha1.PrivateNetworkConditionAccepted, Status: metav1.ConditionTrue}},
			},
		}}
		grants := []v1alpha1.CloudflareAccountGrant{{
			NamespaceSelector: metav1.LabelSelector{},
			Hostnames:         []string{"internal.example.com"},
			Zones:             []string{"example.com"},
			Exposures:         []v1alpha1.Exposure{v1alpha1.ExposurePrivate},
			Backends:          &v1alpha1.CloudflareBackendGrant{Namespaces: v1alpha1.BackendNamespaceSame, Kinds: []v1alpha1.BackendKind{v1alpha1.BackendKindService}},
		}}
		if allowPrivateUnprotected {
			grants[0].UnprotectedHostnames = []string{"internal.example.com"}
		}
		if allowPublicUnprotected {
			grants = append(grants, v1alpha1.CloudflareAccountGrant{
				NamespaceSelector:    metav1.LabelSelector{},
				Hostnames:            []string{"internal.example.com"},
				Zones:                []string{"example.com"},
				Exposures:            []v1alpha1.Exposure{v1alpha1.ExposurePublic},
				UnprotectedHostnames: []string{"internal.example.com"},
			})
		}
		in.CloudflareAccount.Spec.Grants = grants

		gw := &ir.Gateway{
			Key: types.NamespacedName{Namespace: "default", Name: "gateway"},
			Listeners: []ir.Listener{{
				Name: "priv", Hostname: "internal.example.com", Port: 8443, EnvoyPort: 8443, Protocol: "HTTP", Exposure: ir.ExposurePrivate,
			}},
			Domains: []ir.ProtectionDomain{{
				Name: "priv", ListenerName: "priv", EnvoyPort: 8443, Guard: ir.GuardBlocked,
				VirtualHosts: []ir.VirtualHost{{
					Name: "priv-vh", Hostname: "internal.example.com",
					Routes: []ir.Route{
						{Name: "admin", Match: ir.PathMatch{Type: ir.PathMatchPathPrefix, Value: "/admin"}, Source: ir.RouteSource{Namespace: "default", Name: "r", RuleName: "admin"}},
						{Name: "open", Match: ir.PathMatch{Type: ir.PathMatchPathPrefix, Value: "/open"}, Source: ir.RouteSource{Namespace: "default", Name: "r", RuleName: "open"}},
					},
				}},
			}},
		}
		statuses := Statuses{
			HTTPRoutes: map[types.NamespacedName]gatewayv1.HTTPRouteStatus{
				{Namespace: "default", Name: "r"}: {Parents: []gatewayv1.RouteParentStatus{{ControllerName: ControllerName}}},
			},
		}
		in.HTTPRoutes = []gatewayv1.HTTPRoute{{ObjectMeta: metav1.ObjectMeta{Name: "r", Namespace: "default"}}}
		in.AccessApplications = []v1alpha1.AccessApplication{accessApplication("priv-app", "HTTPRoute", "r", "admin")}
		in.AUDSecrets = map[types.NamespacedName]AUDSecret{{Namespace: "default", Name: "priv-app"}: {AUD: "aud", ApplicationID: "app", Ready: true}}
		applyAccessApplications(in, gw, &statuses, metav1.NewTime(time.Unix(100, 0)), nil, nil)
		return gw, statuses
	}

	// Private unprotected grant (without Public grant) MUST allow the private unprotected carve-out.
	gwAllowed, _ := buildPrivateIR(true, false)
	if findDomain(gwAllowed.Domains, false, ir.GuardUnprotected) == nil {
		t.Fatalf("private unprotected grant denied private carve-out: %#v", gwAllowed.Domains)
	}
	// Public-only unprotected grant (without Private unprotected grant) MUST deny the private unprotected carve-out.
	gwDenied, _ := buildPrivateIR(false, true)
	if findDomain(gwDenied.Domains, false, ir.GuardUnprotected) != nil {
		t.Fatalf("public-only unprotected grant leaked to private carve-out: %#v", gwDenied.Domains)
	}
}

func TestQA1E2_AccessHeaderSanitizationAppliesToAllUnprotectedRoutesEvenWithAccessApps(t *testing.T) {
	in := privateWildcardInputs(t)
	in.CloudflareAccount.Spec.Grants[0].Exposures = []v1alpha1.Exposure{v1alpha1.ExposurePrivate, v1alpha1.ExposurePublic}
	in.CloudflareAccount.Spec.Grants[0].Hostnames = []string{"*.example.com", "protected.example.com", "open.example.com", "priv-open.example.com"}
	in.CloudflareAccount.Spec.Grants[0].UnprotectedHostnames = []string{"open.example.com", "priv-open.example.com"}

	in.Gateway.Spec.Listeners = []gatewayv1.Listener{
		{Name: "protected", Hostname: new(gatewayv1.Hostname("protected.example.com")), Port: 80, Protocol: gatewayv1.HTTPProtocolType},
		{Name: "pub-open", Hostname: new(gatewayv1.Hostname("open.example.com")), Port: 80, Protocol: gatewayv1.HTTPProtocolType},
		{
			Name: "priv-open", Hostname: new(gatewayv1.Hostname("priv-open.example.com")), Port: 443, Protocol: gatewayv1.HTTPSProtocolType,
			TLS: &gatewayv1.ListenerTLSConfig{CertificateRefs: []gatewayv1.SecretObjectReference{{Name: "private-cert"}}},
		},
	}
	in.CloudflareTunnel.Spec.Listeners = []v1alpha1.CloudflareTunnelListener{{
		Name: "priv-open", Exposure: v1alpha1.ExposurePrivate, VirtualNetworkRef: &corev1.LocalObjectReference{Name: "private"},
	}}

	spoofFilters := []gatewayv1.HTTPRouteFilter{{
		Type: gatewayv1.HTTPRouteFilterRequestHeaderModifier,
		RequestHeaderModifier: &gatewayv1.HTTPHeaderFilter{
			Set: []gatewayv1.HTTPHeader{
				{Name: "Cf-Access-Authenticated-User-Email", Value: "spoof@example.com"},
				{Name: "Cf-Access-Custom-Claim", Value: "forged"},
				{Name: "X-Safe-Header", Value: "keep"},
			},
			Add: []gatewayv1.HTTPHeader{
				{Name: "cf-access-jwt-assertion", Value: "forged-jwt"},
			},
		},
	}}

	rProtected := routeWithBackend("r-protected", "backend", 8080)
	rProtected.Spec.Hostnames = []gatewayv1.Hostname{"protected.example.com"}
	rProtected.Spec.ParentRefs[0].SectionName = new(gatewayv1.SectionName("protected"))
	rProtected.Spec.Rules[0].Filters = spoofFilters

	rPubOpen := routeWithBackend("r-pub-open", "backend", 8080)
	rPubOpen.Spec.Hostnames = []gatewayv1.Hostname{"open.example.com"}
	rPubOpen.Spec.ParentRefs[0].SectionName = new(gatewayv1.SectionName("pub-open"))
	rPubOpen.Spec.Rules[0].Filters = spoofFilters

	rPrivOpen := routeWithBackend("r-priv-open", "backend", 8080)
	rPrivOpen.Spec.Hostnames = []gatewayv1.Hostname{"priv-open.example.com"}
	rPrivOpen.Spec.ParentRefs[0].SectionName = new(gatewayv1.SectionName("priv-open"))
	rPrivOpen.Spec.Rules[0].Filters = spoofFilters

	in.HTTPRoutes = []gatewayv1.HTTPRoute{rProtected, rPubOpen, rPrivOpen}
	key := types.NamespacedName{Namespace: "default", Name: "prot"}
	in.AccessApplications = []v1alpha1.AccessApplication{accessApplication("prot", "Gateway", "gateway", "protected")}
	in.AUDSecrets = map[types.NamespacedName]AUDSecret{key: {AUD: "aud-prot", ApplicationID: "id-prot", Ready: true}}

	gateway, _ := Translate(in)
	for _, listener := range []string{"pub-open", "priv-open"} {
		var found *ir.ProtectionDomain
		for i := range gateway.Domains {
			if gateway.Domains[i].ListenerName == listener {
				found = &gateway.Domains[i]
				break
			}
		}
		if found == nil || !found.StripAccessHeaders {
			t.Fatalf("unprotected listener %q domain = %#v, want StripAccessHeaders=true", listener, found)
		}
		headers := found.VirtualHosts[0].Routes[0].Filters.RequestHeaders
		if headers == nil {
			t.Fatalf("listener %q missing RequestHeaders modifier", listener)
		}
		for _, h := range headers.Set {
			if strings.HasPrefix(strings.ToLower(h.Name), "cf-access-") {
				t.Fatalf("listener %q failed to strip Set header %q", listener, h.Name)
			}
		}
		for _, h := range headers.Add {
			if strings.HasPrefix(strings.ToLower(h.Name), "cf-access-") {
				t.Fatalf("listener %q failed to strip Add header %q", listener, h.Name)
			}
		}
		if !containsStringFold(headers.Remove, "cf-access-authenticated-user-email") {
			t.Fatalf("listener %q missing reserved Access header removal: %#v", listener, headers.Remove)
		}
	}
}

func TestQA1REG3_ProtectedAndConformancePreserveAccessHeaders(t *testing.T) {
	in := accessInputs(false)
	route := routeWithBackend("r-prot", "backend", 8080)
	route.Spec.Rules[0].Filters = []gatewayv1.HTTPRouteFilter{{
		Type: gatewayv1.HTTPRouteFilterRequestHeaderModifier,
		RequestHeaderModifier: &gatewayv1.HTTPHeaderFilter{
			Set: []gatewayv1.HTTPHeader{{Name: "Cf-Access-Authenticated-User-Email", Value: "kept@example.com"}},
		},
	}}
	in.HTTPRoutes = []gatewayv1.HTTPRoute{route}
	key := types.NamespacedName{Namespace: "default", Name: "prot"}
	in.AccessApplications = []v1alpha1.AccessApplication{accessApplication("prot", "Gateway", "gateway", "http")}
	in.AUDSecrets = map[types.NamespacedName]AUDSecret{key: {AUD: "aud-prot", ApplicationID: "id-prot", Ready: true}}

	gateway, _ := Translate(in)
	protected := findAccessDomain(gateway.Domains, key.String())
	if protected == nil || protected.StripAccessHeaders {
		t.Fatalf("protected domain unexpectedly strips Access headers: %#v", protected)
	}
	if len(protected.VirtualHosts[0].Routes[0].Filters.RequestHeaders.Set) != 1 {
		t.Fatalf("protected route headers stripped: %#v", protected.VirtualHosts[0].Routes[0].Filters.RequestHeaders)
	}

	// ConformanceMode=true must leave RequestHeaderModifier untouched.
	conf := baseInputs()
	conf.GatewayClassConfig.Spec.ConformanceMode = true
	conf.Services = []corev1.Service{service("default", "backend", 8080, nil)}
	conf.HTTPRoutes = []gatewayv1.HTTPRoute{route}
	confGateway, _ := Translate(conf)
	if confGateway.Domains[0].StripAccessHeaders {
		t.Fatalf("conformance mode enabled StripAccessHeaders")
	}
	if len(confGateway.Domains[0].VirtualHosts[0].Routes[0].Filters.RequestHeaders.Set) != 1 {
		t.Fatalf("conformance mode stripped RequestHeaderModifier headers")
	}
}

func TestQA1F1_AttachedRoutesExcludesFullyDroppedPreservesPartialDrop(t *testing.T) {
	t.Run("fully dropped HTTPRoute excluded from AttachedRoutes", func(t *testing.T) {
		in := accessInputs(false)
		regexType := gatewayv1.PathMatchRegularExpression
		badRule := namedRouteRule("only-regex", "/unused", "backend")
		badRule.Matches[0].Path = &gatewayv1.HTTPPathMatch{Type: &regexType, Value: new("^/v1/.*$")}
		droppedRoute := gatewayv1.HTTPRoute{
			ObjectMeta: metav1.ObjectMeta{Name: "dropped-route", Namespace: "default", Generation: 1, CreationTimestamp: metav1.NewTime(time.Unix(1, 0))},
			Spec: gatewayv1.HTTPRouteSpec{
				CommonRouteSpec: gatewayv1.CommonRouteSpec{ParentRefs: []gatewayv1.ParentReference{{Name: "gateway"}}},
				Rules:           []gatewayv1.HTTPRouteRule{badRule},
			},
		}
		keptRoute := gatewayv1.HTTPRoute{
			ObjectMeta: metav1.ObjectMeta{Name: "kept-route", Namespace: "default", Generation: 1, CreationTimestamp: metav1.NewTime(time.Unix(2, 0))},
			Spec: gatewayv1.HTTPRouteSpec{
				CommonRouteSpec: gatewayv1.CommonRouteSpec{ParentRefs: []gatewayv1.ParentReference{{Name: "gateway"}}},
				Rules:           []gatewayv1.HTTPRouteRule{namedRouteRule("dashboard", "/", "backend")},
			},
		}
		in.HTTPRoutes = []gatewayv1.HTTPRoute{droppedRoute, keptRoute}
		app := accessApplication("dashboard", "HTTPRoute", "kept-route", "dashboard")
		in.AccessApplications = []v1alpha1.AccessApplication{app}
		in.AUDSecrets = map[types.NamespacedName]AUDSecret{
			{Namespace: "default", Name: "dashboard"}: {AUD: "aud", ApplicationID: "app", Ready: true},
		}

		_, statuses := Translate(in)
		droppedStatus := statuses.HTTPRoutes[types.NamespacedName{Namespace: "default", Name: "dropped-route"}]
		accepted := findRouteCondition(droppedStatus, gatewayv1.RouteConditionAccepted)
		if accepted == nil || accepted.Status != metav1.ConditionFalse {
			t.Fatalf("dropped-route Accepted = %#v, want False", accepted)
		}
		if got := statuses.Gateway.Listeners[0].AttachedRoutes; got != 1 {
			t.Fatalf("Listener AttachedRoutes = %d, want 1 (excluding fully-dropped route)", got)
		}
	})

	t.Run("partial rule drop keeps HTTPRoute in AttachedRoutes", func(t *testing.T) {
		in := accessInputs(false)
		regexType := gatewayv1.PathMatchRegularExpression
		badRule := namedRouteRule("bad-regex", "/unused", "backend")
		badRule.Matches[0].Path = &gatewayv1.HTTPPathMatch{Type: &regexType, Value: new("^/v1/.*$")}
		mixedRoute := gatewayv1.HTTPRoute{
			ObjectMeta: metav1.ObjectMeta{Name: "mixed-route", Namespace: "default", Generation: 1, CreationTimestamp: metav1.NewTime(time.Unix(1, 0))},
			Spec: gatewayv1.HTTPRouteSpec{
				CommonRouteSpec: gatewayv1.CommonRouteSpec{ParentRefs: []gatewayv1.ParentReference{{Name: "gateway"}}},
				Rules: []gatewayv1.HTTPRouteRule{
					namedRouteRule("dashboard", "/", "backend"),
					badRule,
				},
			},
		}
		in.HTTPRoutes = []gatewayv1.HTTPRoute{mixedRoute}
		app := accessApplication("dashboard", "HTTPRoute", "mixed-route", "dashboard")
		in.AccessApplications = []v1alpha1.AccessApplication{app}
		in.AUDSecrets = map[types.NamespacedName]AUDSecret{
			{Namespace: "default", Name: "dashboard"}: {AUD: "aud", ApplicationID: "app", Ready: true},
		}

		_, statuses := Translate(in)
		mixedStatus := statuses.HTTPRoutes[types.NamespacedName{Namespace: "default", Name: "mixed-route"}]
		accepted := findRouteCondition(mixedStatus, gatewayv1.RouteConditionAccepted)
		if accepted == nil || accepted.Status != metav1.ConditionTrue {
			t.Fatalf("mixed-route Accepted = %#v, want True", accepted)
		}
		if got := statuses.Gateway.Listeners[0].AttachedRoutes; got != 1 {
			t.Fatalf("Listener AttachedRoutes = %d, want 1 for partial drop", got)
		}
	})
}

func TestQA1G1_PrivateListenerRejectsReservedPodInternalPorts(t *testing.T) {
	reservedPorts := []gatewayv1.PortNumber{2000, 8181, 18000, 18053, 19000, 19001}
	for _, port := range reservedPorts {
		in := privateWildcardInputs(t)
		in.CloudflareAccount.Spec.Grants[0].Exposures = []v1alpha1.Exposure{v1alpha1.ExposurePrivate, v1alpha1.ExposurePublic}
		in.CloudflareAccount.Spec.Grants[0].Hostnames = []string{"*.example.com", "edge.example.com"}
		in.Gateway.Spec.Listeners = []gatewayv1.Listener{
			{
				Name: "https", Hostname: new(gatewayv1.Hostname("*.example.com")), Port: port, Protocol: gatewayv1.HTTPSProtocolType,
				TLS: &gatewayv1.ListenerTLSConfig{CertificateRefs: []gatewayv1.SecretObjectReference{{Name: "private-cert"}}},
			},
			{
				Name: "public", Hostname: new(gatewayv1.Hostname("edge.example.com")), Port: 80, Protocol: gatewayv1.HTTPProtocolType,
			},
		}

		gateway, statuses := Translate(in)
		accepted := findListenerCondition(statuses.Gateway, "https", gatewayv1.ListenerConditionAccepted)
		if accepted == nil || accepted.Status != metav1.ConditionFalse || accepted.Reason != string(gatewayv1.ListenerReasonPortUnavailable) {
			t.Fatalf("port %d Accepted = %#v, want False/PortUnavailable", port, accepted)
		}
		for _, listener := range gateway.Listeners {
			if listener.Name == "https" {
				t.Fatalf("reserved port %d leaked into IR listeners: %#v", port, listener)
			}
		}
		pubAccepted := findListenerCondition(statuses.Gateway, "public", gatewayv1.ListenerConditionAccepted)
		if pubAccepted == nil || pubAccepted.Status != metav1.ConditionTrue {
			t.Fatalf("sibling listener rejected alongside port %d: %#v", port, pubAccepted)
		}
		if _, err := translator.Build(gateway, nil); err != nil {
			t.Fatalf("translator.Build failed with reserved port %d listener excluded: %v", port, err)
		}
	}
}

func TestQA1REG4_PrivateListenerAllows18080AndConformanceModePreservesReservedPorts(t *testing.T) {
	in := privateWildcardInputs(t)
	in.Gateway.Spec.Listeners[0].Port = 18080
	gateway, statuses := Translate(in)
	accepted := findListenerCondition(statuses.Gateway, "https", gatewayv1.ListenerConditionAccepted)
	if accepted == nil || accepted.Status != metav1.ConditionTrue {
		t.Fatalf("Private listener port 18080 rejected: %#v", accepted)
	}
	if len(gateway.Listeners) != 1 || gateway.Listeners[0].EnvoyPort != 18080 {
		t.Fatalf("Private listener port 18080 IR = %#v", gateway.Listeners)
	}

	// Port 53 is no longer reserved now that CoreDNS runs unprivileged on 18053.
	in53 := privateWildcardInputs(t)
	in53.Gateway.Spec.Listeners[0].Port = 53
	gw53, statuses53 := Translate(in53)
	accepted53 := findListenerCondition(statuses53.Gateway, "https", gatewayv1.ListenerConditionAccepted)
	if accepted53 == nil || accepted53.Status != metav1.ConditionTrue {
		t.Fatalf("Private listener port 53 rejected: %#v", accepted53)
	}
	if len(gw53.Listeners) != 1 || gw53.Listeners[0].EnvoyPort != 53 {
		t.Fatalf("Private listener port 53 IR = %#v", gw53.Listeners)
	}

	for _, port := range []gatewayv1.PortNumber{2000, 8181, 18000, 18053, 19000, 19001} {
		conf := baseInputs()
		conf.GatewayClassConfig.Spec.ConformanceMode = true
		conf.Gateway.Spec.Listeners = []gatewayv1.Listener{{
			Name: "http", Port: port, Protocol: gatewayv1.HTTPProtocolType,
		}}
		confGW, confStatuses := Translate(conf)
		confAccepted := findListenerCondition(confStatuses.Gateway, "http", gatewayv1.ListenerConditionAccepted)
		if confAccepted == nil || confAccepted.Status != metav1.ConditionTrue {
			t.Fatalf("conformanceMode=true rejected port %d: %#v", port, confAccepted)
		}
		if len(confGW.Listeners) != 1 || confGW.Listeners[0].EnvoyPort != int32(port)+10000 {
			t.Fatalf("conformanceMode=true EnvoyPort for %d = %#v", port, confGW.Listeners)
		}
	}
}
