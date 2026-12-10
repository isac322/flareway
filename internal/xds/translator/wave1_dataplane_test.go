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

package translator

import (
	"strings"
	"testing"

	listenerv3 "github.com/envoyproxy/go-control-plane/envoy/config/listener/v3"
	routev3 "github.com/envoyproxy/go-control-plane/envoy/config/route/v3"
	hcmv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/network/http_connection_manager/v3"
	tlsv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/transport_sockets/tls/v3"
	resourcev3 "github.com/envoyproxy/go-control-plane/pkg/resource/v3"
	"k8s.io/apimachinery/pkg/types"

	"github.com/isac322/flareway/internal/ir"
)

func TestWave1DataPlaneRoutesXFFBlockedValidateAll(t *testing.T) {
	t.Run("routes.go: % escaping, PathRedirect, ReplaceFullPath RegexRewrite, and default 0s timeout", func(t *testing.T) {
		gw := &ir.Gateway{
			Key:             types.NamespacedName{Namespace: "default", Name: "gw"},
			ConformanceMode: true,
			Listeners:       []ir.Listener{{Name: "http", Hostname: "app.example.test", Port: 8080, EnvoyPort: 8080, Protocol: "HTTP", Exposure: ir.ExposurePublic}},
			Domains: []ir.ProtectionDomain{{
				Name:         "public",
				ListenerName: "http",
				EnvoyPort:    8080,
				VirtualHosts: []ir.VirtualHost{{
					Name:     "vh",
					Hostname: "app.example.test",
					Routes: []ir.Route{
						{
							Name:  "rewrite-and-headers",
							Match: ir.PathMatch{Type: ir.PathMatchPathPrefix, Value: "/v1"},
							Filters: ir.Filters{
								RequestHeaders: &ir.HeaderModifier{Set: []ir.HeaderValue{{Name: "x-fmt", Value: "100%_%START_TIME%"}}},
								URLRewrite:     &ir.URLRewrite{Path: &ir.PathModifier{Type: ir.PathModifierReplaceFullPath, Replace: `/new\1`}},
							},
							Backends: []ir.BackendRef{{Name: "b", ClusterName: "svc", Weight: 100}},
						},
						{
							Name:  "redirect-full",
							Match: ir.PathMatch{Type: ir.PathMatchPathPrefix, Value: "/old"},
							Filters: ir.Filters{
								Redirect: &ir.Redirect{StatusCode: 302, Path: &ir.PathModifier{Type: ir.PathModifierReplaceFullPath, Replace: "/dest"}},
							},
						},
						{
							Name:     "retry-default-timeout",
							Match:    ir.PathMatch{Type: ir.PathMatchExact, Value: "/retry"},
							Retry:    &ir.Retry{Attempts: 2},
							Backends: []ir.BackendRef{{Name: "b", ClusterName: "svc", Weight: 100}},
						},
					},
				}},
			}},
			Clusters: []ir.Cluster{{Name: "svc", Port: 80, Endpoints: []ir.Endpoint{{Address: "10.0.0.1", Port: 80}}}},
		}
		snap, err := Build(gw, nil)
		if err != nil {
			t.Fatalf("Build() error = %v", err)
		}
		rc := snap.GetResources(resourcev3.RouteType)["public"].(*routev3.RouteConfiguration)
		routes := rc.VirtualHosts[0].Routes

		// 1. % escaped as %%, ReplaceFullPath becomes RegexRewrite ^.*$ -> /new\\1, nil timeout becomes 0s.
		r0 := routes[0]
		if got := r0.RequestHeadersToAdd[0].Header.Value; got != "100%%_%%START_TIME%%" {
			t.Fatalf("header Value = %q, want %q", got, "100%%_%%START_TIME%%")
		}
		if r0.RequestHeadersToAdd[0].Header.RawValue != nil {
			t.Fatalf("RawValue must stay nil when Value is %%-escaped")
		}
		rr := r0.GetRoute().GetRegexRewrite()
		if rr == nil || rr.GetPattern().GetRegex() != "^.*$" || rr.GetSubstitution() != `/new\\1` {
			t.Fatalf("RegexRewrite = %+v, want ^.*$ -> /new\\\\1", rr)
		}
		if r0.GetRoute().GetTimeout().AsDuration() != 0 || r0.GetRoute().GetIdleTimeout() != nil {
			t.Fatalf("default timeout = %v, idleTimeout = %v, want (0s, nil)", r0.GetRoute().GetTimeout(), r0.GetRoute().GetIdleTimeout())
		}

		// 2. ReplaceFullPath redirect uses RedirectAction_PathRedirect.
		if got := routes[1].GetRedirect().GetPathRedirect(); got != "/dest" {
			t.Fatalf("Redirect PathRedirect = %q, want /dest", got)
		}

		// 3. Retry-enabled route with nil timeout also disables 15s default timeout (0s).
		if got := routes[2].GetRoute().GetTimeout().AsDuration(); got != 0 {
			t.Fatalf("retry route default timeout = %v, want 0s", got)
		}
	})

	t.Run("H2-5: Public XFF trusted hops=1 vs Private/Conformance trusted hops=0", func(t *testing.T) {
		for _, tc := range []struct {
			name        string
			conformance bool
			exposure    string
			wantHops    uint32
			wantSkipXFF bool
		}{
			{name: "public_cloudflare", conformance: false, exposure: ir.ExposurePublic, wantHops: 1, wantSkipXFF: true},
			{name: "private_cloudflare", conformance: false, exposure: ir.ExposurePrivate, wantHops: 0, wantSkipXFF: false},
			{name: "public_conformance", conformance: true, exposure: ir.ExposurePublic, wantHops: 0, wantSkipXFF: false},
		} {
			t.Run(tc.name, func(t *testing.T) {
				gw := &ir.Gateway{
					Key:             types.NamespacedName{Namespace: "default", Name: "gw"},
					ConformanceMode: tc.conformance,
					Listeners:       []ir.Listener{{Name: "l", Hostname: "app.example.test", Port: 8080, EnvoyPort: 8080, Protocol: "HTTP", Exposure: tc.exposure}},
					Domains: []ir.ProtectionDomain{{
						Name:               "dom",
						ListenerName:       "l",
						EnvoyPort:          8080,
						StripAccessHeaders: !tc.conformance,
						VirtualHosts: []ir.VirtualHost{{
							Name:     "vh",
							Hostname: "app.example.test",
							Routes: []ir.Route{{
								Name:     "r",
								Match:    ir.PathMatch{Type: ir.PathMatchPathPrefix, Value: "/"},
								Backends: []ir.BackendRef{{Name: "b", ClusterName: "svc", Weight: 100}},
							}},
						}},
					}},
					Clusters: []ir.Cluster{{Name: "svc", Port: 80, Endpoints: []ir.Endpoint{{Address: "10.0.0.1", Port: 80}}}},
				}
				snap, err := Build(gw, nil)
				if err != nil {
					t.Fatalf("Build() error = %v", err)
				}
				for _, res := range snap.GetResources(resourcev3.ListenerType) {
					for _, fc := range res.(*listenerv3.Listener).FilterChains {
						hcm := &hcmv3.HttpConnectionManager{}
						if err := fc.Filters[0].GetTypedConfig().UnmarshalTo(hcm); err != nil {
							t.Fatal(err)
						}
						if !hcm.GetUseRemoteAddress().GetValue() || hcm.GetInternalAddressConfig() != nil ||
							hcm.XffNumTrustedHops != tc.wantHops || hcm.SkipXffAppend != tc.wantSkipXFF {
							t.Fatalf("HCM XFF = (useRemote=%v, internal=%v, hops=%d, skip=%v), want (true, nil, %d, %v)",
								hcm.GetUseRemoteAddress(), hcm.GetInternalAddressConfig(), hcm.XffNumTrustedHops, hcm.SkipXffAppend, tc.wantHops, tc.wantSkipXFF)
						}
					}
				}
			})
		}
	})

	t.Run("I2B-1: blockedDomains never receive duplicate protected-host VirtualHost", func(t *testing.T) {
		members := []routeGroup{{
			key:                "k1",
			name:               "wildcard-unprotected",
			routeName:          "chain",
			exposure:           ir.ExposurePublic,
			address:            "127.0.0.1",
			port:               18080,
			tlsSecret:          "cert",
			stripAccessHeaders: true,
			virtualHosts:       []ir.VirtualHost{{Name: "wild", Hostname: "*.example.test"}},
			virtualHostIndex:   map[string]int{"*.example.test": 0},
		}}
		otherProtected := routeGroup{
			key:       "k2",
			name:      "protected-exact",
			routeName: "other",
			exposure:  ir.ExposurePublic,
			address:   "127.0.0.1",
			port:      18443,
			tlsSecret: "other-cert",
			protected: true,
			access:    &ir.AccessGuard{AUDs: []string{"aud-1"}, AuthDomain: "team.cloudflareaccess.com"},
			virtualHosts: []ir.VirtualHost{{
				Name:     "exact",
				Hostname: "app.example.test",
			}},
			virtualHostIndex: map[string]int{"app.example.test": 0},
		}
		rc, err := buildChainRouteConfig(members, []routeGroup{members[0], otherProtected}, nil)
		if err != nil {
			t.Fatalf("buildChainRouteConfig() error = %v", err)
		}
		count := 0
		for _, vh := range rc.VirtualHosts {
			for _, d := range vh.Domains {
				if d == "app.example.test" {
					count++
				}
			}
		}
		if count != 1 {
			t.Fatalf("VirtualHosts for blocked exact domain app.example.test count = %d, want 1", count)
		}
	})

	t.Run("ValidateAll rejects invalid proto before snapshot publication", func(t *testing.T) {
		if _, err := marshalValidatedAny(&tlsv3.DownstreamTlsContext{}, "test"); err != nil {
			// Sanity check valid proto passes.
			t.Fatalf("valid proto rejected: %v", err)
		}
		// Out-of-range SocketAddress port (>65535) must fail ValidateAll before snapshot publication.
		invalidGW := &ir.Gateway{
			Key:       types.NamespacedName{Namespace: "default", Name: "gw"},
			Listeners: []ir.Listener{{Name: "l", Hostname: "a.example", Port: 8080, EnvoyPort: 8080, Protocol: "HTTP"}},
			Clusters:  []ir.Cluster{{Name: "bad-cluster", Port: 70000, Endpoints: []ir.Endpoint{{Address: "10.0.0.1", Port: 70000}}}},
		}
		if _, err := Build(invalidGW, nil); err == nil || !strings.Contains(err.Error(), "invalid xDS") {
			t.Fatalf("Build with out-of-range port = %v, want invalid xDS error from ValidateAll", err)
		}
	})

	t.Run("mixed GuardUnprotected single domain with AccessDenied route compiles via Build without collisions", func(t *testing.T) {
		gw := &ir.Gateway{
			Key: types.NamespacedName{Namespace: "gw-ns", Name: "gw"},
			Listeners: []ir.Listener{{
				Name: "http", Hostname: "shared.example.test", Port: 80, EnvoyPort: 18080, Protocol: "HTTP", Exposure: ir.ExposurePublic,
			}},
			Domains: []ir.ProtectionDomain{{
				Name:               "http",
				ListenerName:       "http",
				EnvoyPort:          18080,
				Guard:              ir.GuardUnprotected,
				StripAccessHeaders: true,
				VirtualHosts: []ir.VirtualHost{{
					Name:     "vh",
					Hostname: "shared.example.test",
					Routes: []ir.Route{
						{
							Name:         "cross-denied",
							Match:        ir.PathMatch{Type: ir.PathMatchPathPrefix, Value: "/admin"},
							AccessDenied: true,
						},
						{
							Name:     "same-allowed",
							Match:    ir.PathMatch{Type: ir.PathMatchPathPrefix, Value: "/"},
							Backends: []ir.BackendRef{{ClusterName: "svc", Weight: 1}},
						},
					},
				}},
			}},
			Clusters: []ir.Cluster{{Name: "svc", Port: 80, Endpoints: []ir.Endpoint{{Address: "10.0.0.1", Port: 80}}}},
		}
		snap, err := Build(gw, nil)
		if err != nil {
			t.Fatalf("Build() error = %v", err)
		}
		routes := snap.GetResources(resourcev3.RouteType)["http"].(*routev3.RouteConfiguration)
		if len(routes.VirtualHosts) != 1 || len(routes.VirtualHosts[0].Routes) < 2 {
			t.Fatalf("VirtualHosts = %+v", routes.VirtualHosts)
		}
		if got := routes.VirtualHosts[0].Routes[0].GetDirectResponse().GetStatus(); got != 403 {
			t.Fatalf("denied cross-ns route status = %d, want 403", got)
		}
		if routes.VirtualHosts[0].Routes[1].GetRoute() == nil {
			t.Fatalf("allowed same-ns route action = %+v, want route", routes.VirtualHosts[0].Routes[1].Action)
		}
	})

	t.Run("corsPreflightRoutes keeps JWT-enforcing original OPTIONS route alongside CORS preflight twin", func(t *testing.T) {
		options := "OPTIONS"
		gw := &ir.Gateway{
			Key: types.NamespacedName{Namespace: "default", Name: "gw"},
			Listeners: []ir.Listener{{
				Name: "http", Hostname: "api.example.test", Port: 80, EnvoyPort: 18080, Protocol: "HTTP", Exposure: ir.ExposurePublic,
			}},
			Domains: []ir.ProtectionDomain{{
				Name:         "api",
				ListenerName: "http",
				EnvoyPort:    18080,
				Protected:    true,
				Guard:        ir.GuardForwarding,
				Access: &ir.AccessGuard{
					AUDs:                  []string{"aud-1"},
					AuthDomain:            "team.cloudflareaccess.com",
					OptionsPreflightBypass: true,
				},
				VirtualHosts: []ir.VirtualHost{{
					Name:     "vh",
					Hostname: "api.example.test",
					Routes: []ir.Route{{
						Name:     "explicit-options",
						Match:    ir.PathMatch{Type: ir.PathMatchPathPrefix, Value: "/v1"},
						Method:   &options,
						Backends: []ir.BackendRef{{ClusterName: "svc", Weight: 1}},
					}},
				}},
			}},
			Clusters: []ir.Cluster{{Name: "svc", Port: 80, Endpoints: []ir.Endpoint{{Address: "10.0.0.1", Port: 80}}}},
		}
		snap, err := Build(gw, nil)
		if err != nil {
			t.Fatalf("Build() error = %v", err)
		}
		rc := snap.GetResources(resourcev3.RouteType)["api"].(*routev3.RouteConfiguration)
		if len(rc.VirtualHosts) != 1 || len(rc.VirtualHosts[0].Routes) != 4 {
			t.Fatalf("routes = %d, want 4 (preflight twin + original JWT OPTIONS + 404 fallback preflight/original)", len(rc.VirtualHosts[0].Routes))
		}
		preflight := rc.VirtualHosts[0].Routes[0]
		original := rc.VirtualHosts[0].Routes[1]
		if !strings.HasSuffix(preflight.Name, "-options-preflight") || strings.HasSuffix(original.Name, "-options-preflight") {
			t.Fatalf("unexpected route ordering: preflight=%q original=%q", preflight.Name, original.Name)
		}
		hasMatchHeader := func(r *routev3.Route, name string) bool {
			for _, h := range r.GetMatch().GetHeaders() {
				if h.Name == name {
					return true
				}
			}
			return false
		}
		if !hasMatchHeader(preflight, "origin") || !hasMatchHeader(preflight, "access-control-request-method") {
			t.Fatalf("preflight twin missing CORS headers: %+v", preflight.GetMatch().GetHeaders())
		}
		if hasMatchHeader(original, "origin") || hasMatchHeader(original, "access-control-request-method") {
			t.Fatalf("original explicit OPTIONS route should not add CORS header requirements: %+v", original.GetMatch().GetHeaders())
		}
		// Shared-chain mode (setPerRouteDisable=true) must disable JWT only on preflight, never on original OPTIONS.
		shared, err := corsPreflightRoutes([]*routev3.Route{original}, true)
		if err != nil {
			t.Fatalf("corsPreflightRoutes() error = %v", err)
		}
		if len(shared) != 2 {
			t.Fatalf("shared routes = %d, want 2", len(shared))
		}
		if !jwtPerRoute(t, shared[0].TypedPerFilterConfig).GetDisabled() {
			t.Fatalf("shared preflight route must disable JWT")
		}
		if _, ok := shared[1].TypedPerFilterConfig[jwtFilterName]; ok {
			t.Fatalf("shared original explicit OPTIONS route must remain JWT-protected")
		}
	})
}
