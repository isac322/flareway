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

package translator

import (
	"slices"
	"strings"
	"testing"
	"time"

	clusterv3 "github.com/envoyproxy/go-control-plane/envoy/config/cluster/v3"
	corev3 "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	listenerv3 "github.com/envoyproxy/go-control-plane/envoy/config/listener/v3"
	routev3 "github.com/envoyproxy/go-control-plane/envoy/config/route/v3"
	httprbacv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/http/rbac/v3"
	hcmv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/network/http_connection_manager/v3"
	resourcev3 "github.com/envoyproxy/go-control-plane/pkg/resource/v3"

	"github.com/isac322/flareway/internal/ir"
)

func TestWave3A_RoutePrefixTrailingSlashAndRewriteRedirectSafety(t *testing.T) {
	t.Run("non-root PathPrefix normalizes trailing slash to PathSeparatedPrefix", func(t *testing.T) {
		routes, err := buildRoutes(ir.Route{
			Name:     "v2-slash",
			Match:    ir.PathMatch{Type: ir.PathMatchPathPrefix, Value: "/v2/"},
			Backends: []ir.BackendRef{{ClusterName: "backend", Weight: 1}},
		})
		if err != nil {
			t.Fatalf("buildRoutes() error = %v", err)
		}
		if got := routes[0].GetMatch().GetPathSeparatedPrefix(); got != "/v2" {
			t.Fatalf("match PathSeparatedPrefix = %q, want /v2", got)
		}
	})

	t.Run("prefix rewrites and redirects stay slash-safe and backslash-escaped", func(t *testing.T) {
		cases := []struct {
			name         string
			match        ir.PathMatch
			replace      string
			wantPrefix   string
			wantRegexPat string
			wantRegexSub string
		}{
			{
				name:         "no double slash on /v2 -> /v3/",
				match:        ir.PathMatch{Type: ir.PathMatchPathPrefix, Value: "/v2"},
				replace:      "/v3/",
				wantRegexPat: "^/v2/?(.*)$",
				wantRegexSub: "/v3/\\1",
			},
			{
				name:       "normalized /v2/ -> /v3 uses PrefixRewrite on PathSeparatedPrefix /v2",
				match:      ir.PathMatch{Type: ir.PathMatchPathPrefix, Value: "/v2/"},
				replace:    "/v3",
				wantPrefix: "/v3",
			},
			{
				name:         "empty replacement becomes root rewrite",
				match:        ir.PathMatch{Type: ir.PathMatchPathPrefix, Value: "/v2"},
				replace:      "",
				wantRegexPat: "^/v2/?(.*)$",
				wantRegexSub: "/\\1",
			},
			{
				name:         "backslashes in replacement are escaped in regex substitution",
				match:        ir.PathMatch{Type: ir.PathMatchPathPrefix, Value: "/v2"},
				replace:      `/new\1/`,
				wantRegexPat: "^/v2/?(.*)$",
				wantRegexSub: `/new\\1/\1`,
			},
			{
				name:       "exact segment without trailing slash keeps PrefixRewrite",
				match:      ir.PathMatch{Type: ir.PathMatchPathPrefix, Value: "/old"},
				replace:    "/new",
				wantPrefix: "/new",
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				rewriteRoutes, err := buildRoutes(ir.Route{
					Name:     "rewrite",
					Match:    tc.match,
					Filters:  ir.Filters{URLRewrite: &ir.URLRewrite{Path: &ir.PathModifier{Type: ir.PathModifierReplacePrefixMatch, Replace: tc.replace}}},
					Backends: []ir.BackendRef{{ClusterName: "backend", Weight: 1}},
				})
				if err != nil {
					t.Fatalf("URLRewrite buildRoutes() error = %v", err)
				}
				action := rewriteRoutes[0].GetRoute()
				if tc.wantPrefix != "" {
					if action.GetPrefixRewrite() != tc.wantPrefix || action.GetRegexRewrite() != nil {
						t.Fatalf("URLRewrite action = %+v, want PrefixRewrite %q", action, tc.wantPrefix)
					}
				} else if rr := action.GetRegexRewrite(); rr == nil || rr.GetPattern().GetRegex() != tc.wantRegexPat || rr.GetSubstitution() != tc.wantRegexSub {
					t.Fatalf("URLRewrite RegexRewrite = %+v, want %q -> %q", rr, tc.wantRegexPat, tc.wantRegexSub)
				}

				redirectRoutes, err := buildRoutes(ir.Route{
					Name:    "redirect",
					Match:   tc.match,
					Filters: ir.Filters{Redirect: &ir.Redirect{StatusCode: 302, Path: &ir.PathModifier{Type: ir.PathModifierReplacePrefixMatch, Replace: tc.replace}}},
				})
				if err != nil {
					t.Fatalf("Redirect buildRoutes() error = %v", err)
				}
				redir := redirectRoutes[0].GetRedirect()
				if tc.wantPrefix != "" {
					if redir.GetPrefixRewrite() != tc.wantPrefix || redir.GetRegexRewrite() != nil {
						t.Fatalf("Redirect = %+v, want PrefixRewrite %q", redir, tc.wantPrefix)
					}
				} else if rr := redir.GetRegexRewrite(); rr == nil || rr.GetPattern().GetRegex() != tc.wantRegexPat || rr.GetSubstitution() != tc.wantRegexSub {
					t.Fatalf("Redirect RegexRewrite = %+v, want %q -> %q", rr, tc.wantRegexPat, tc.wantRegexSub)
				}
			})
		}
	})

	t.Run("invalid and empty RE2 regex rejected", func(t *testing.T) {
		if _, err := regexMatcher(""); err == nil {
			t.Fatal("expected error for empty regex")
		}
		if _, err := regexMatcher("[unclosed"); err == nil {
			t.Fatal("expected error for invalid RE2 regex")
		}
	})
}

func TestWave3A_TranslatorHardening(t *testing.T) {
	t.Run("public edge-terminated HTTPS defaults empty redirect scheme to https", func(t *testing.T) {
		gw := &ir.Gateway{
			Listeners: []ir.Listener{{
				Name:      "https",
				Hostname:  "app.example.com",
				Port:      443,
				EnvoyPort: 18080,
				Protocol:  "HTTPS",
				Exposure:  ir.ExposurePublic,
			}},
			Domains: []ir.ProtectionDomain{{
				Name:         "https-public",
				ListenerName: "https",
				EnvoyPort:    18080,
				Guard:        ir.GuardUnprotected,
				VirtualHosts: []ir.VirtualHost{{
					Name:     "app",
					Hostname: "app.example.com",
					Routes: []ir.Route{{
						Name:    "redir",
						Match:   ir.PathMatch{Type: ir.PathMatchPathPrefix, Value: "/"},
						Filters: ir.Filters{Redirect: &ir.Redirect{Hostname: "other.example.com", StatusCode: 301}},
					}},
				}},
			}},
		}
		snap, err := Build(gw, nil)
		if err != nil {
			t.Fatalf("Build() error = %v", err)
		}
		rc := snap.GetResources(resourcev3.RouteType)["https-public"].(*routev3.RouteConfiguration)
		if got := rc.VirtualHosts[0].Routes[0].GetRedirect().GetSchemeRedirect(); got != "https" {
			t.Fatalf("redirect scheme = %q, want https", got)
		}
	})

	t.Run("0.0.0.0 and 127.0.0.1 bind on same port is rejected", func(t *testing.T) {
		gw := &ir.Gateway{
			Listeners: []ir.Listener{
				{Name: "priv-pod", Hostname: "a.example.com", Port: 8443, Protocol: "HTTPS", Exposure: ir.ExposurePrivate, Binding: ir.ListenerBindingPodIP, TLS: &ir.TLSRef{Secret: "tls-a"}},
				{Name: "priv-loop", Hostname: "b.example.com", Port: 8443, Protocol: "HTTPS", Exposure: ir.ExposurePrivate, Binding: ir.ListenerBindingLoopback, TLS: &ir.TLSRef{Secret: "tls-b"}},
			},
			Domains: []ir.ProtectionDomain{
				{Name: "dom-a", ListenerName: "priv-pod", EnvoyPort: 8443, Guard: ir.GuardUnprotected, VirtualHosts: []ir.VirtualHost{{Name: "a", Hostname: "a.example.com"}}},
				{Name: "dom-b", ListenerName: "priv-loop", EnvoyPort: 8443, Guard: ir.GuardUnprotected, VirtualHosts: []ir.VirtualHost{{Name: "b", Hostname: "b.example.com"}}},
			},
			Secrets: []ir.TLSSecret{
				{Name: "tls-a", Certificate: []byte("cert"), PrivateKey: []byte("key")},
				{Name: "tls-b", Certificate: []byte("cert"), PrivateKey: []byte("key")},
			},
		}
		if _, err := Build(gw, nil); err == nil || !strings.Contains(err.Error(), "EADDRINUSE") {
			t.Fatalf("expected EADDRINUSE port bind conflict, got %v", err)
		}
	})

	t.Run("mergeVirtualHosts preserves AccessDenied carve-out ordering", func(t *testing.T) {
		group := &routeGroup{virtualHostIndex: make(map[string]int)}
		mergeVirtualHosts(group, []ir.VirtualHost{{
			Hostname: "app.example.com",
			Routes: []ir.Route{
				{Name: "deny-admin", Match: ir.PathMatch{Type: ir.PathMatchPathPrefix, Value: "/admin"}, AccessDenied: true},
				{Name: "root", Source: ir.RouteSource{RouteHostname: "*.example.com"}, Match: ir.PathMatch{Type: ir.PathMatchPathPrefix, Value: "/"}},
			},
		}})
		mergeVirtualHosts(group, []ir.VirtualHost{{
			Hostname: "APP.example.com.",
			Routes: []ir.Route{
				{Name: "wild-health", Source: ir.RouteSource{RouteHostname: "*.example.com"}, Match: ir.PathMatch{Type: ir.PathMatchPathPrefix, Value: "/admin/health"}},
			},
		}})
		if len(group.virtualHosts) != 1 {
			t.Fatalf("expected normalized merge into 1 vhost, got %d", len(group.virtualHosts))
		}
		got := group.virtualHosts[0].Routes
		want := []string{"wild-health", "deny-admin", "root"}
		for i, w := range want {
			if got[i].Name != w {
				t.Fatalf("merged route[%d] = %q, want %q (all=%#v)", i, got[i].Name, w, got)
			}
		}
	})

	t.Run("newCORSPreflightRoute strips RequestHeadersToAdd cf-access headers", func(t *testing.T) {
		orig := &routev3.Route{
			Name:  "protected-route",
			Match: &routev3.RouteMatch{},
			RequestHeadersToAdd: []*corev3.HeaderValueOption{
				{Header: &corev3.HeaderValue{Key: "Cf-Access-Jwt-Assertion", Value: "forged"}},
				{Header: &corev3.HeaderValue{Key: "X-Keep", Value: "yes"}},
			},
		}
		preflight, err := newCORSPreflightRoute(orig, true, false)
		if err != nil {
			t.Fatalf("newCORSPreflightRoute() error = %v", err)
		}
		if len(preflight.RequestHeadersToAdd) != 1 || preflight.RequestHeadersToAdd[0].GetHeader().GetKey() != "X-Keep" {
			t.Fatalf("preflight RequestHeadersToAdd = %#v, want only X-Keep", preflight.RequestHeadersToAdd)
		}
		for _, h := range ir.ReservedAccessHeaders {
			if !slices.Contains(preflight.RequestHeadersToRemove, h) {
				t.Fatalf("missing %q in RequestHeadersToRemove", h)
			}
		}
	})

	t.Run("JWKS cluster uses Dual-Stack Cluster_ALL", func(t *testing.T) {
		cluster, err := buildJWKCluster("team.cloudflareaccess.com", "jwks")
		if err != nil {
			t.Fatalf("buildJWKCluster() error = %v", err)
		}
		if cluster.GetDnsLookupFamily() != clusterv3.Cluster_ALL {
			t.Fatalf("DnsLookupFamily = %v, want ALL", cluster.GetDnsLookupFamily())
		}
	})

	t.Run("scoped protected domain enforces ingressPaths via HTTP RBAC filter after jwt_authn", func(t *testing.T) {
		gw := &ir.Gateway{
			Listeners: []ir.Listener{{
				Name: "http", Hostname: "app.example.com", Port: 80, EnvoyPort: 18080, Protocol: "HTTP", Exposure: ir.ExposurePublic,
			}},
			Domains: []ir.ProtectionDomain{
				{
					Name: "scoped-admin", ListenerName: "http", EnvoyPort: 18080, Protected: true, Guard: ir.GuardForwarding,
					Access:       &ir.AccessGuard{AUDs: []string{"aud-admin"}, TeamName: "team", AuthDomain: "team.cloudflareaccess.com"},
					IngressPaths: []ir.PathMatch{{Type: ir.PathMatchPathPrefix, Value: "/admin"}},
					VirtualHosts: []ir.VirtualHost{{
						Name: "app", Hostname: "app.example.com",
						Routes: []ir.Route{{
							Name: "regex-all", Match: ir.PathMatch{Type: ir.PathMatchRegularExpression, Value: "^/.*$"},
							Backends: []ir.BackendRef{{ClusterName: "backend", Weight: 1}},
						}},
					}},
				},
				{
					Name: "whole-host", ListenerName: "http", EnvoyPort: 18081, Protected: true, Guard: ir.GuardForwarding,
					Access:       &ir.AccessGuard{AUDs: []string{"aud-root"}, TeamName: "team", AuthDomain: "team.cloudflareaccess.com"},
					IngressPaths: []ir.PathMatch{{Type: ir.PathMatchPathPrefix, Value: "/"}},
					VirtualHosts: []ir.VirtualHost{{Name: "root", Hostname: "root.example.com"}},
				},
			},
			Clusters: []ir.Cluster{{Name: "backend", Port: 8080}},
		}
		snap, err := Build(gw, nil)
		if err != nil {
			t.Fatalf("Build() error = %v", err)
		}
		scopedListener := snap.GetResources(resourcev3.ListenerType)["127.0.0.1-18080"].(*listenerv3.Listener)
		hcm := &hcmv3.HttpConnectionManager{}
		if err := scopedListener.FilterChains[0].Filters[0].GetTypedConfig().UnmarshalTo(hcm); err != nil {
			t.Fatal(err)
		}
		if len(hcm.HttpFilters) != 4 ||
			hcm.HttpFilters[0].Name != jwtFilterName ||
			hcm.HttpFilters[1].Name != rbacFilterName ||
			hcm.HttpFilters[2].Name != corsFilterName ||
			hcm.HttpFilters[3].Name != routerFilterName {
			t.Fatalf("scoped HTTP filters = %#v, want [jwt, rbac, cors, router]", hcm.HttpFilters)
		}
		rbacCfg := &httprbacv3.RBAC{}
		if err := hcm.HttpFilters[1].GetTypedConfig().UnmarshalTo(rbacCfg); err != nil {
			t.Fatal(err)
		}
		pat := rbacCfg.GetRules().GetPolicies()["ingress-scope"].GetPermissions()[0].GetUrlPath().GetPath().GetSafeRegex().GetRegex()
		if pat != "^/admin(/.*|$)" {
			t.Fatalf("RBAC ingress scope regex = %q, want ^/admin(/.*|$)", pat)
		}

		wholeListener := snap.GetResources(resourcev3.ListenerType)["127.0.0.1-18081"].(*listenerv3.Listener)
		wholeHCM := &hcmv3.HttpConnectionManager{}
		if err := wholeListener.FilterChains[0].Filters[0].GetTypedConfig().UnmarshalTo(wholeHCM); err != nil {
			t.Fatal(err)
		}
		if len(wholeHCM.HttpFilters) != 3 {
			t.Fatalf("whole-host protected domain should keep 3 HTTP filters, got %d", len(wholeHCM.HttpFilters))
		}
	})

	t.Run("root PathPrefix ReplacePrefixMatch /api splits Exact / and Prefix /", func(t *testing.T) {
		rwRoutes, err := buildRoutes(ir.Route{
			Name:     "root-rw",
			Match:    ir.PathMatch{Type: ir.PathMatchPathPrefix, Value: "/"},
			Filters:  ir.Filters{URLRewrite: &ir.URLRewrite{Path: &ir.PathModifier{Type: ir.PathModifierReplacePrefixMatch, Replace: "/api"}}},
			Backends: []ir.BackendRef{{ClusterName: "backend", Weight: 1}},
		})
		if err != nil {
			t.Fatalf("URLRewrite buildRoutes error = %v", err)
		}
		if len(rwRoutes) != 2 ||
			rwRoutes[0].GetMatch().GetPath() != "/" ||
			rwRoutes[0].GetRoute().GetRegexRewrite().GetPattern().GetRegex() != "^/$" ||
			rwRoutes[0].GetRoute().GetRegexRewrite().GetSubstitution() != "/api" ||
			rwRoutes[1].GetRoute().GetRegexRewrite().GetPattern().GetRegex() != "^/(.+)$" ||
			rwRoutes[1].GetRoute().GetRegexRewrite().GetSubstitution() != `/api/\1` {
			t.Fatalf("root URLRewrite split = %+v", rwRoutes)
		}

		rdRoutes, err := buildRoutesWithScheme(ir.Route{
			Name:  "root-rd",
			Match: ir.PathMatch{Type: ir.PathMatchPathPrefix, Value: "/"},
			Filters: ir.Filters{Redirect: &ir.Redirect{
				Scheme:     "https",
				StatusCode: 302,
				Path:       &ir.PathModifier{Type: ir.PathModifierReplacePrefixMatch, Replace: "/api"},
			}},
		}, "")
		if err != nil {
			t.Fatalf("Redirect buildRoutesWithScheme error = %v", err)
		}
		if len(rdRoutes) != 2 ||
			rdRoutes[0].GetMatch().GetPath() != "/" ||
			rdRoutes[0].GetRedirect().GetPathRedirect() != "/api" ||
			rdRoutes[0].GetRedirect().GetPortRedirect() != 443 ||
			rdRoutes[1].GetRedirect().GetRegexRewrite().GetPattern().GetRegex() != "^/(.+)$" ||
			rdRoutes[1].GetRedirect().GetRegexRewrite().GetSubstitution() != `/api/\1` ||
			rdRoutes[1].GetRedirect().GetPortRedirect() != 443 {
			t.Fatalf("root Redirect split = %+v", rdRoutes)
		}
	})

	t.Run("IPv6 wildcard :: bind on same port is rejected", func(t *testing.T) {
		gw := &ir.Gateway{
			Listeners: []ir.Listener{
				{Name: "priv-loop", Hostname: "a.example.com", Port: 8443, Protocol: "HTTPS", Exposure: ir.ExposurePrivate, Binding: ir.ListenerBindingLoopback, TLS: &ir.TLSRef{Secret: "tls-a"}},
			},
			Domains: []ir.ProtectionDomain{
				{Name: "dom-v6-wild", ListenerName: "priv-loop", EnvoyPort: 8443, Guard: ir.GuardUnprotected, VirtualHosts: []ir.VirtualHost{{Name: "a", Hostname: "a.example.com"}}},
				{Name: "dom-v4-loop", ListenerName: "priv-loop", EnvoyPort: 8443, Guard: ir.GuardUnprotected, VirtualHosts: []ir.VirtualHost{{Name: "b", Hostname: "b.example.com"}}},
			},
			Secrets: []ir.TLSSecret{
				{Name: "tls-a", Certificate: []byte("cert"), PrivateKey: []byte("key")},
			},
		}
		// Force distinct addresses via group list by setting first listener PodIP -> AddressType/bind address directly:
		_ = gw
		_, _, _, err := buildListeners([]routeGroup{
			{name: "g1", address: "::", port: 8443, routeName: "r1"},
			{name: "g2", address: "127.0.0.1", port: 8443, routeName: "r2"},
		}, time.Hour)
		if err == nil || !strings.Contains(err.Error(), "EADDRINUSE") {
			t.Fatalf("expected EADDRINUSE conflict between :: and 127.0.0.1, got %v", err)
		}
	})
}
