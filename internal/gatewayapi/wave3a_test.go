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
	"slices"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"

	v1alpha1 "github.com/isac322/flareway/api/v1alpha1"
	"github.com/isac322/flareway/internal/ir"
)

func TestWave3A_Stage1RouteAndListenerHardening(t *testing.T) {
	t.Run("invalid RFC9110 header name, CTL value, invalid method, bad regex, ReplacePrefixMatch non-prefix, bad timeout", func(t *testing.T) {
		in := accessInputs(true)
		in.Services = []corev1.Service{service("default", "backend", 8080, nil)}
		exact := gatewayv1.PathMatchExact
		regex := gatewayv1.PathMatchRegularExpression
		headerRegex := gatewayv1.HeaderMatchRegularExpression
		badHeaderRule := namedRouteRule("bad-hdr", "/h", "backend")
		badHeaderRule.Matches[0].Headers = []gatewayv1.HTTPHeaderMatch{{Name: "Bad Header", Value: "v"}}
		badRegexRule := namedRouteRule("bad-re", "/r", "backend")
		badRegexRule.Matches[0].Path = &gatewayv1.HTTPPathMatch{Type: &regex, Value: new("[unclosed")}
		badHeaderRegexRule := namedRouteRule("bad-hre", "/hr", "backend")
		badHeaderRegexRule.Matches[0].Headers = []gatewayv1.HTTPHeaderMatch{{Name: "X-Test", Type: &headerRegex, Value: "("}}
		badMethodRule := namedRouteRule("bad-method", "/m", "backend")
		badMethod := gatewayv1.HTTPMethod("BAD\r\nGET")
		badMethodRule.Matches[0].Method = &badMethod
		badPrefixRewrite := namedRouteRule("bad-rw", "/exact", "backend")
		badPrefixRewrite.Matches[0].Path = &gatewayv1.HTTPPathMatch{Type: &exact, Value: new("/exact")}
		badPrefixRewrite.Filters = []gatewayv1.HTTPRouteFilter{{
			Type: gatewayv1.HTTPRouteFilterURLRewrite,
			URLRewrite: &gatewayv1.HTTPURLRewriteFilter{
				Path: &gatewayv1.HTTPPathModifier{Type: gatewayv1.PrefixMatchHTTPPathModifier, ReplacePrefixMatch: new("/new")},
			},
		}}
		badTimeoutRule := namedRouteRule("bad-to", "/t", "backend")
		reqTO := gatewayv1.Duration("1s")
		beTO := gatewayv1.Duration("2s")
		badTimeoutRule.Timeouts = &gatewayv1.HTTPRouteTimeouts{Request: &reqTO, BackendRequest: &beTO}

		in.HTTPRoutes = []gatewayv1.HTTPRoute{{
			ObjectMeta: metav1.ObjectMeta{Name: "invalid-rules", Namespace: "default", Generation: 1, CreationTimestamp: metav1.NewTime(time.Unix(1, 0))},
			Spec: gatewayv1.HTTPRouteSpec{
				CommonRouteSpec: gatewayv1.CommonRouteSpec{ParentRefs: []gatewayv1.ParentReference{{Name: "gateway"}}},
				Rules: []gatewayv1.HTTPRouteRule{
					badHeaderRule, badRegexRule, badHeaderRegexRule, badMethodRule, badPrefixRewrite, badTimeoutRule,
					namedRouteRule("valid", "/ok/", "backend"),
				},
			},
		}}

		gw, statuses := Translate(in)
		rtStatus := statuses.HTTPRoutes[types.NamespacedName{Namespace: "default", Name: "invalid-rules"}]
		accepted := meta.FindStatusCondition(rtStatus.Parents[0].Conditions, string(gatewayv1.RouteConditionAccepted))
		partiallyInvalid := meta.FindStatusCondition(rtStatus.Parents[0].Conditions, string(gatewayv1.RouteConditionPartiallyInvalid))
		if accepted == nil || accepted.Status != metav1.ConditionTrue ||
			partiallyInvalid == nil || partiallyInvalid.Status != metav1.ConditionTrue {
			t.Fatalf("expected Accepted=True and PartiallyInvalid=True, got %#v", rtStatus)
		}
		routes := gw.Domains[0].VirtualHosts[0].Routes
		if len(routes) != 1 || routes[0].Match.Value != "/ok" {
			t.Fatalf("expected normalized PathPrefix route /ok, got %#v", routes)
		}
	})

	t.Run("exact listener trailing dot and uppercase preempt wildcard listener on same port", func(t *testing.T) {
		in := accessInputs(true)
		in.Services = []corev1.Service{service("default", "backend", 8080, nil)}
		in.CloudflareAccount.Spec.Grants[0].Hostnames = []string{"api.example.com", "*.example.com"}
		in.CloudflareAccount.Spec.Grants[0].UnprotectedHostnames = []string{"api.example.com", "*.example.com"}
		in.Gateway.Spec.Listeners = []gatewayv1.Listener{
			{Name: "wild", Hostname: new(gatewayv1.Hostname("*.example.com")), Port: 80, Protocol: gatewayv1.HTTPProtocolType},
			{Name: "exact", Hostname: new(gatewayv1.Hostname("API.example.com.")), Port: 80, Protocol: gatewayv1.HTTPProtocolType},
		}
		wildRoute := gatewayv1.HTTPRoute{
			ObjectMeta: metav1.ObjectMeta{Name: "wild-rt", Namespace: "default", Generation: 1, CreationTimestamp: metav1.NewTime(time.Unix(1, 0))},
			Spec: gatewayv1.HTTPRouteSpec{
				CommonRouteSpec: gatewayv1.CommonRouteSpec{ParentRefs: []gatewayv1.ParentReference{{Name: "gateway", SectionName: new(gatewayv1.SectionName("wild"))}}},
				Hostnames:       []gatewayv1.Hostname{"api.example.com"},
				Rules:           []gatewayv1.HTTPRouteRule{namedRouteRule("w", "/wild", "backend")},
			},
		}
		exactRoute := gatewayv1.HTTPRoute{
			ObjectMeta: metav1.ObjectMeta{Name: "exact-rt", Namespace: "default", Generation: 1, CreationTimestamp: metav1.NewTime(time.Unix(2, 0))},
			Spec: gatewayv1.HTTPRouteSpec{
				CommonRouteSpec: gatewayv1.CommonRouteSpec{ParentRefs: []gatewayv1.ParentReference{{Name: "gateway", SectionName: new(gatewayv1.SectionName("exact"))}}},
				Hostnames:       []gatewayv1.Hostname{"api.example.com"},
				Rules:           []gatewayv1.HTTPRouteRule{namedRouteRule("e", "/exact", "backend")},
			},
		}
		in.HTTPRoutes = []gatewayv1.HTTPRoute{wildRoute, exactRoute}
		gw, _ := Translate(in)
		for _, d := range gw.Domains {
			if d.ListenerName == "wild" && len(d.VirtualHosts) > 0 && len(d.VirtualHosts[0].Routes) > 0 {
				t.Fatalf("wildcard listener claimed api.example.com despite exact API.example.com. listener: %#v", d.VirtualHosts)
			}
		}
	})

	t.Run("non-conformance public HTTP and HTTPS sharing same normalized hostname conflict", func(t *testing.T) {
		in := accessInputs(true)
		in.Gateway.Spec.Listeners = []gatewayv1.Listener{
			{Name: "http", Hostname: new(gatewayv1.Hostname("API.example.com.")), Port: 80, Protocol: gatewayv1.HTTPProtocolType},
			{Name: "https", Hostname: new(gatewayv1.Hostname("api.example.com")), Port: 443, Protocol: gatewayv1.HTTPSProtocolType},
		}
		_, statuses := Translate(in)
		for i, l := range statuses.Gateway.Listeners {
			conflicted := meta.FindStatusCondition(l.Conditions, string(gatewayv1.ListenerConditionConflicted))
			if conflicted == nil || conflicted.Status != metav1.ConditionTrue || conflicted.Reason != string(gatewayv1.ListenerReasonHostnameConflict) {
				t.Fatalf("listener[%d] conflicted = %#v, want HostnameConflict", i, l.Conditions)
			}
		}
	})
}

func TestWave3A_PathScopeConsumesContainedRoutesAndNormalizesDots(t *testing.T) {
	t.Run("normalizeAccessPath decodes %2e without decoding %20", func(t *testing.T) {
		p1, err := normalizeAccessPath("/public/%2e%2e/admin", false)
		if err != nil || p1 != "/admin" {
			t.Fatalf("normalizeAccessPath %q, %v", p1, err)
		}
		p2, err := normalizeAccessPath("/a%20b/sub/", false)
		if err != nil || p2 != "/a%20b/sub" {
			t.Fatalf("normalizeAccessPath %q, %v (must preserve %%20 and trim PathPrefix trailing slash)", p2, err)
		}
		p3, err := normalizeAccessPath("/a%20b/sub/", true)
		if err != nil || p3 != "/a%20b/sub/" {
			t.Fatalf("normalizeAccessPath Exact %q, %v", p3, err)
		}
	})

	t.Run("single broader public / route kept with /admin AccessDenied when GuardForwarding or GuardBlocked pathScope shadows it", func(t *testing.T) {
		for _, ready := range []bool{true, false} {
			in := accessInputs(true)
			in.Services = []corev1.Service{service("default", "backend", 8080, nil)}
			in.HTTPRoutes = []gatewayv1.HTTPRoute{{
				ObjectMeta: metav1.ObjectMeta{Name: "routes", Namespace: "default", Generation: 1, CreationTimestamp: metav1.NewTime(time.Unix(1, 0))},
				Spec: gatewayv1.HTTPRouteSpec{
					CommonRouteSpec: gatewayv1.CommonRouteSpec{ParentRefs: []gatewayv1.ParentReference{{Name: "gateway"}}},
					Rules:           []gatewayv1.HTTPRouteRule{namedRouteRule("root", "/", "backend")},
				},
			}}
			app := accessApplication("admin-scope", "Gateway", "gateway", "http")
			app.Spec.PathScope = &v1alpha1.AccessTargetPath{Type: gatewayv1.PathMatchPathPrefix, Value: "/admin/"}
			in.AccessApplications = []v1alpha1.AccessApplication{app}
			if ready {
				in.AUDSecrets = map[types.NamespacedName]AUDSecret{
					{Namespace: "default", Name: "admin-scope"}: {AUD: "aud-admin", ApplicationID: "app-admin", Ready: true},
				}
			}

			gw, _ := Translate(in)
			scopedDomain := findAccessDomain(gw.Domains, "default/admin-scope")
			publicDomain := findDomain(gw.Domains, false, ir.GuardUnprotected)
			if scopedDomain == nil || publicDomain == nil {
				t.Fatalf("ready=%t missing scoped or public domain: %#v", ready, gw.Domains)
			}
			pubRoutes := publicDomain.VirtualHosts[0].Routes
			if len(pubRoutes) != 2 || !pubRoutes[0].AccessDenied || pubRoutes[0].Match.Value != "/admin" || pubRoutes[1].Match.Value != "/" {
				t.Fatalf("ready=%t public routes = %#v, want [AccessDenied /admin, root /]", ready, pubRoutes)
			}
			if len(scopedDomain.VirtualHosts[0].Routes) != 1 || scopedDomain.VirtualHosts[0].Routes[0].Match.Value != "/" {
				t.Fatalf("ready=%t scoped routes = %#v", ready, scopedDomain.VirtualHosts[0].Routes)
			}
		}
	})

	t.Run("scoped pathScope consumes strictly contained routes instead of leaving in unclaimed", func(t *testing.T) {
		in := accessInputs(true)
		in.Services = []corev1.Service{service("default", "backend", 8080, nil)}
		exact := gatewayv1.PathMatchExact
		secretRule := namedRouteRule("secret", "/admin/secret", "backend")
		secretRule.Matches[0].Path = &gatewayv1.HTTPPathMatch{Type: &exact, Value: new("/admin/secret")}
		in.HTTPRoutes = []gatewayv1.HTTPRoute{{
			ObjectMeta: metav1.ObjectMeta{Name: "routes", Namespace: "default", Generation: 1, CreationTimestamp: metav1.NewTime(time.Unix(1, 0))},
			Spec: gatewayv1.HTTPRouteSpec{
				CommonRouteSpec: gatewayv1.CommonRouteSpec{ParentRefs: []gatewayv1.ParentReference{{Name: "gateway"}}},
				Rules: []gatewayv1.HTTPRouteRule{
					namedRouteRule("open", "/open", "backend"),
					secretRule,
				},
			},
		}}
		app := accessApplication("admin-scope", "Gateway", "gateway", "http")
		app.Spec.PathScope = &v1alpha1.AccessTargetPath{Type: gatewayv1.PathMatchPathPrefix, Value: "/admin"}
		in.AccessApplications = []v1alpha1.AccessApplication{app}
		in.AUDSecrets = map[types.NamespacedName]AUDSecret{
			{Namespace: "default", Name: "admin-scope"}: {AUD: "aud-admin", ApplicationID: "app-admin", Ready: true},
		}

		gw, _ := Translate(in)
		scopedDomain := findAccessDomain(gw.Domains, "default/admin-scope")
		if scopedDomain == nil {
			t.Fatalf("missing admin-scope domain: %#v", gw.Domains)
		}
		var publicDomain *ir.ProtectionDomain
		for i := range gw.Domains {
			if !gw.Domains[i].Protected {
				publicDomain = &gw.Domains[i]
				break
			}
		}
		if publicDomain == nil {
			t.Fatalf("missing public domain for unclaimed /open route: %#v", gw.Domains)
		}
		for _, r := range publicDomain.VirtualHosts[0].Routes {
			if r.Match.Value == "/admin/secret" && !r.AccessDenied {
				t.Fatalf("contained route /admin/secret leaked into public domain: %#v", publicDomain.VirtualHosts[0].Routes)
			}
		}
		if !slices.ContainsFunc(scopedDomain.VirtualHosts[0].Routes, func(r ir.Route) bool { return r.Match.Value == "/admin/secret" }) {
			t.Fatalf("contained route /admin/secret missing from scoped domain: %#v", scopedDomain.VirtualHosts[0].Routes)
		}
	})
}

func TestWave3A_InjectBlockedPathGuardsMirrorsPostTranslationBlocks(t *testing.T) {
	gw := &ir.Gateway{
		Domains: []ir.ProtectionDomain{
			{
				Name:         "public",
				ListenerName: "https",
				Guard:        ir.GuardUnprotected,
				VirtualHosts: []ir.VirtualHost{{
					Name:     "app",
					Hostname: "App.Example.COM.",
					Routes: []ir.Route{{
						Name:  "root",
						Match: ir.PathMatch{Type: ir.PathMatchPathPrefix, Value: "/"},
					}},
				}},
			},
			{
				Name:         "transition-blocked",
				ListenerName: "https",
				Protected:    true,
				Guard:        ir.GuardBlocked,
				BlockReason:  ir.BlockReasonAccessTransition,
				IngressPaths: []ir.PathMatch{{Type: ir.PathMatchPathPrefix, Value: "/admin"}},
				VirtualHosts: []ir.VirtualHost{{Name: "admin", Hostname: "app.example.com"}},
			},
		},
	}

	InjectBlockedPathGuards(gw)
	// Calling twice must be idempotent.
	InjectBlockedPathGuards(gw)

	routes := gw.Domains[0].VirtualHosts[0].Routes
	if len(routes) != 2 || !routes[0].AccessDenied || routes[0].Match.Value != "/admin" || routes[1].Name != "root" {
		t.Fatalf("routes after InjectBlockedPathGuards = %#v", routes)
	}
	if !strings.HasPrefix(routes[0].Name, "public-access-denied-") {
		t.Fatalf("unexpected guard route name %q", routes[0].Name)
	}

	t.Run("InjectBlockedPathGuards mirrors GuardForwarding child /api into parent / without self-injecting / into child", func(t *testing.T) {
		nested := &ir.Gateway{
			Domains: []ir.ProtectionDomain{
				{
					Name:         "parent",
					ListenerName: "https",
					Protected:    true,
					Guard:        ir.GuardForwarding,
					IngressPaths: []ir.PathMatch{{Type: ir.PathMatchPathPrefix, Value: "/"}},
					VirtualHosts: []ir.VirtualHost{{
						Name:     "app",
						Hostname: "app.example.com",
						Routes:   []ir.Route{{Name: "root", Match: ir.PathMatch{Type: ir.PathMatchPathPrefix, Value: "/"}}},
					}},
				},
				{
					Name:         "overlay",
					ListenerName: "https",
					Protected:    true,
					Guard:        ir.GuardForwarding,
					IngressPaths: []ir.PathMatch{{Type: ir.PathMatchPathPrefix, Value: "/api"}},
					VirtualHosts: []ir.VirtualHost{{
						Name:     "app-api",
						Hostname: "app.example.com",
						Routes:   []ir.Route{{Name: "root", Match: ir.PathMatch{Type: ir.PathMatchPathPrefix, Value: "/"}}},
					}},
				},
			},
		}
		InjectBlockedPathGuards(nested)
		parentRoutes := nested.Domains[0].VirtualHosts[0].Routes
		overlayRoutes := nested.Domains[1].VirtualHosts[0].Routes
		if len(parentRoutes) != 2 || !parentRoutes[0].AccessDenied || parentRoutes[0].Match.Value != "/api" || parentRoutes[1].Name != "root" {
			t.Fatalf("parent routes = %#v, want [AccessDenied /api, root]", parentRoutes)
		}
		if len(overlayRoutes) != 1 || overlayRoutes[0].AccessDenied || overlayRoutes[0].Name != "root" {
			t.Fatalf("overlay routes should not receive parent /: %#v", overlayRoutes)
		}
	})

	t.Run("InjectBlockedPathGuards still guards parent with both / and contained /admin/health against child /admin", func(t *testing.T) {
		nested := &ir.Gateway{
			Domains: []ir.ProtectionDomain{
				{
					Name:         "parent",
					ListenerName: "https",
					Protected:    true,
					Guard:        ir.GuardForwarding,
					IngressPaths: []ir.PathMatch{
						{Type: ir.PathMatchPathPrefix, Value: "/"},
						{Type: ir.PathMatchPathPrefix, Value: "/admin/health"},
					},
					VirtualHosts: []ir.VirtualHost{{
						Name:     "app",
						Hostname: "app.example.com",
						Routes: []ir.Route{
							{Name: "health", Match: ir.PathMatch{Type: ir.PathMatchPathPrefix, Value: "/admin/health"}},
							{Name: "root", Match: ir.PathMatch{Type: ir.PathMatchPathPrefix, Value: "/"}},
						},
					}},
				},
				{
					Name:         "child",
					ListenerName: "https",
					Protected:    true,
					Guard:        ir.GuardForwarding,
					IngressPaths: []ir.PathMatch{{Type: ir.PathMatchPathPrefix, Value: "/admin"}},
					VirtualHosts: []ir.VirtualHost{{
						Name:     "app-admin",
						Hostname: "app.example.com",
						Routes:   []ir.Route{{Name: "admin", Match: ir.PathMatch{Type: ir.PathMatchPathPrefix, Value: "/admin"}}},
					}},
				},
			},
		}
		InjectBlockedPathGuards(nested)
		parentRoutes := nested.Domains[0].VirtualHosts[0].Routes
		if len(parentRoutes) != 3 ||
			parentRoutes[0].Name != "health" || parentRoutes[0].AccessDenied ||
			!parentRoutes[1].AccessDenied || parentRoutes[1].Match.Value != "/admin" ||
			parentRoutes[2].Name != "root" {
			t.Fatalf("parent routes = %#v, want [health, AccessDenied /admin, root]", parentRoutes)
		}
	})

	t.Run("parent / and scoped child /admin sharing RegularExpression route keeps child accessible", func(t *testing.T) {
		in := accessInputs(false)
		regexType := gatewayv1.PathMatchRegularExpression
		regexRule := namedRouteRule("regex-all", "/unused", "backend")
		regexRule.Matches[0].Path = &gatewayv1.HTTPPathMatch{Type: &regexType, Value: new("^/.*$")}
		in.HTTPRoutes = []gatewayv1.HTTPRoute{{
			ObjectMeta: metav1.ObjectMeta{Name: "routes", Namespace: "default", Generation: 1, CreationTimestamp: metav1.NewTime(time.Unix(1, 0))},
			Spec: gatewayv1.HTTPRouteSpec{
				CommonRouteSpec: gatewayv1.CommonRouteSpec{ParentRefs: []gatewayv1.ParentReference{{Name: "gateway"}}},
				Rules:           []gatewayv1.HTTPRouteRule{regexRule},
			},
		}}
		parent := accessApplication("parent", "Gateway", "gateway", "http")
		parent.CreationTimestamp = metav1.NewTime(time.Unix(1, 0))
		child := accessApplication("child", "HTTPRoute", "routes", "regex-all")
		child.CreationTimestamp = metav1.NewTime(time.Unix(2, 0))
		child.Spec.PathScope = &v1alpha1.AccessTargetPath{Type: gatewayv1.PathMatchPathPrefix, Value: "/admin"}
		in.AccessApplications = []v1alpha1.AccessApplication{parent, child}
		in.AUDSecrets = map[types.NamespacedName]AUDSecret{
			{Namespace: "default", Name: "parent"}: {AUD: "aud-parent", ApplicationID: "app-parent", Ready: true},
			{Namespace: "default", Name: "child"}:  {AUD: "aud-child", ApplicationID: "app-child", Ready: true},
		}

		gw, statuses := Translate(in)
		if !statuses.AccessApplications[types.NamespacedName{Namespace: "default", Name: "parent"}].Accepted ||
			!statuses.AccessApplications[types.NamespacedName{Namespace: "default", Name: "child"}].Accepted {
			t.Fatalf("unexpected rejection: %#v", statuses.AccessApplications)
		}
		parentDomain := findAccessDomain(gw.Domains, "default/parent")
		childDomain := findAccessDomain(gw.Domains, "default/child")
		if parentDomain == nil || childDomain == nil {
			t.Fatalf("missing parent/child domains: %#v", gw.Domains)
		}
		pRoutes := parentDomain.VirtualHosts[0].Routes
		if len(pRoutes) != 2 || !pRoutes[0].AccessDenied || pRoutes[0].Match.Value != "/admin" || pRoutes[1].Match.Type != ir.PathMatchRegularExpression {
			t.Fatalf("parent routes = %#v, want [AccessDenied /admin, regex]", pRoutes)
		}
		cRoutes := childDomain.VirtualHosts[0].Routes
		if len(cRoutes) != 1 || cRoutes[0].AccessDenied || cRoutes[0].Match.Type != ir.PathMatchRegularExpression {
			t.Fatalf("child routes should forward regex without AccessDenied /: %#v", cRoutes)
		}
	})

	t.Run("InjectBlockedPathGuards still guards non-enclosing sibling protected domains sharing regex route", func(t *testing.T) {
		sharedRegex := ir.PathMatch{Type: ir.PathMatchRegularExpression, Value: "^/.*$"}
		nested := &ir.Gateway{
			Domains: []ir.ProtectionDomain{
				{
					Name:         "child-api",
					ListenerName: "https",
					Protected:    true,
					Guard:        ir.GuardForwarding,
					IngressPaths: []ir.PathMatch{{Type: ir.PathMatchPathPrefix, Value: "/api"}},
					VirtualHosts: []ir.VirtualHost{{
						Name:     "app-api",
						Hostname: "app.example.com",
						Routes:   []ir.Route{{Name: "regex", Match: sharedRegex}},
					}},
				},
				{
					Name:         "child-admin",
					ListenerName: "https",
					Protected:    true,
					Guard:        ir.GuardForwarding,
					IngressPaths: []ir.PathMatch{{Type: ir.PathMatchPathPrefix, Value: "/admin"}},
					VirtualHosts: []ir.VirtualHost{{
						Name:     "app-admin",
						Hostname: "app.example.com",
						Routes:   []ir.Route{{Name: "regex", Match: sharedRegex}},
					}},
				},
			},
		}
		InjectBlockedPathGuards(nested)
		apiRoutes := nested.Domains[0].VirtualHosts[0].Routes
		adminRoutes := nested.Domains[1].VirtualHosts[0].Routes
		if len(apiRoutes) != 2 || !apiRoutes[0].AccessDenied || apiRoutes[0].Match.Value != "/admin" || apiRoutes[1].Name != "regex" {
			t.Fatalf("child-api routes = %#v, want [AccessDenied /admin, regex]", apiRoutes)
		}
		if len(adminRoutes) != 2 || !adminRoutes[0].AccessDenied || adminRoutes[0].Match.Value != "/api" || adminRoutes[1].Name != "regex" {
			t.Fatalf("child-admin routes = %#v, want [AccessDenied /api, regex]", adminRoutes)
		}
	})
}
