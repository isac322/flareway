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
	"net/http"
	"testing"
	"time"

	clusterv3 "github.com/envoyproxy/go-control-plane/envoy/config/cluster/v3"
	listenerv3 "github.com/envoyproxy/go-control-plane/envoy/config/listener/v3"
	routev3 "github.com/envoyproxy/go-control-plane/envoy/config/route/v3"
	jwtauthnv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/http/jwt_authn/v3"
	hcmv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/network/http_connection_manager/v3"
	upstreamhttpv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/upstreams/http/v3"
	resourcev3 "github.com/envoyproxy/go-control-plane/pkg/resource/v3"
	"k8s.io/apimachinery/pkg/types"

	"github.com/isac322/flareway/internal/ir"
)

func TestTranslatorCloudflareAccessSpecs(t *testing.T) {
	t.Parallel()

	t.Run("JWKS cluster uses LOGICAL_DNS, 60s idle timeout, AsyncFetch, and RetryPolicy", func(t *testing.T) {
		gw := &ir.Gateway{
			Key:             types.NamespacedName{Namespace: "default", Name: "jwks-resilience"},
			ConformanceMode: true,
			Listeners: []ir.Listener{{
				Name: "http", Hostname: "app.example.com", Port: 80, EnvoyPort: 18080,
				Protocol: "HTTP", Exposure: ir.ExposurePrivate,
			}},
			Domains: []ir.ProtectionDomain{{
				Name: "protected", ListenerName: "http", EnvoyPort: 18080, Protected: true, Guard: ir.GuardForwarding,
				Access: &ir.AccessGuard{AUDs: []string{"aud-1"}, AuthDomain: "team.fed.cloudflareaccess.com"},
				VirtualHosts: []ir.VirtualHost{{
					Name: "app", Hostname: "app.example.com",
					Routes: []ir.Route{{Name: "root", Match: ir.PathMatch{Type: ir.PathMatchPathPrefix, Value: "/"}}},
				}},
			}},
		}
		snap, err := Build(gw, nil)
		if err != nil {
			t.Fatalf("Build: %v", err)
		}
		var jwksCluster *clusterv3.Cluster
		for _, res := range snap.GetResources(resourcev3.ClusterType) {
			jwksCluster = res.(*clusterv3.Cluster)
		}
		if jwksCluster == nil || jwksCluster.GetType() != clusterv3.Cluster_LOGICAL_DNS {
			t.Fatalf("JWKS cluster = %#v, want Cluster_LOGICAL_DNS", jwksCluster)
		}
		var opts upstreamhttpv3.HttpProtocolOptions
		if err := jwksCluster.TypedExtensionProtocolOptions[httpProtocolOptionsKey].UnmarshalTo(&opts); err != nil {
			t.Fatal(err)
		}
		if opts.GetCommonHttpProtocolOptions().GetIdleTimeout().AsDuration() != 60*time.Second {
			t.Fatalf("JWKS cluster IdleTimeout = %v, want 60s", opts.GetCommonHttpProtocolOptions().GetIdleTimeout().AsDuration())
		}

		listener := snap.GetResources(resourcev3.ListenerType)["0.0.0.0-80"].(*listenerv3.Listener)
		var hcm hcmv3.HttpConnectionManager
		if err := listener.FilterChains[0].Filters[0].GetTypedConfig().UnmarshalTo(&hcm); err != nil {
			t.Fatal(err)
		}
		var jwt jwtauthnv3.JwtAuthentication
		if err := hcm.HttpFilters[0].GetTypedConfig().UnmarshalTo(&jwt); err != nil {
			t.Fatal(err)
		}
		for name, p := range jwt.Providers {
			remote := p.GetRemoteJwks()
			if remote == nil || remote.AsyncFetch == nil || !remote.AsyncFetch.FastListener {
				t.Fatalf("provider %s missing AsyncFetch FastListener: %#v", name, remote)
			}
			if remote.RetryPolicy == nil || remote.RetryPolicy.GetNumRetries().GetValue() != 2 {
				t.Fatalf("provider %s missing RetryPolicy: %#v", name, remote)
			}
		}
	})

	t.Run("Single blocked domain omits JWT filter and cluster", func(t *testing.T) {
		gw := &ir.Gateway{
			Key: types.NamespacedName{Namespace: "default", Name: "blocked-only"},
			Listeners: []ir.Listener{{
				Name: "http", Hostname: "blocked.example.com", Port: 80, EnvoyPort: 18080,
				Protocol: "HTTP", Exposure: ir.ExposurePublic,
			}},
			Domains: []ir.ProtectionDomain{{
				Name: "blocked", ListenerName: "http", EnvoyPort: 18080, Protected: true, Guard: ir.GuardBlocked,
				Access:       &ir.AccessGuard{AUDs: []string{"aud-1"}, AuthDomain: "team.cloudflareaccess.com"},
				VirtualHosts: []ir.VirtualHost{{Name: "blocked", Hostname: "blocked.example.com"}},
			}},
		}
		snap, err := Build(gw, nil)
		if err != nil {
			t.Fatalf("Build: %v", err)
		}
		if len(snap.GetResources(resourcev3.ClusterType)) != 0 {
			t.Fatalf("expected 0 clusters on blocked-only domain, got %d", len(snap.GetResources(resourcev3.ClusterType)))
		}
		listener := snap.GetResources(resourcev3.ListenerType)["127.0.0.1-18080"].(*listenerv3.Listener)
		var hcm hcmv3.HttpConnectionManager
		if err := listener.FilterChains[0].Filters[0].GetTypedConfig().UnmarshalTo(&hcm); err != nil {
			t.Fatal(err)
		}
		if hcm.HttpFilters[0].Name == jwtFilterName {
			t.Fatal("blocked-only domain unexpectedly attached jwt_authn filter")
		}
	})

	t.Run("protectedExactClaims isolates different exposures and disjoint paths", func(t *testing.T) {
		publicWildcard := routeGroup{
			name: "pub-wc", exposure: ir.ExposurePublic, protected: false, stripAccessHeaders: true,
			virtualHosts: []ir.VirtualHost{{
				Name: "wc", Hostname: "*.example.com",
				Routes: []ir.Route{{Name: "pub", Match: ir.PathMatch{Type: ir.PathMatchPathPrefix, Value: "/public"}}},
			}},
		}
		privateExact := routeGroup{
			name: "priv-api", exposure: ir.ExposurePrivate, protected: true,
			virtualHosts: []ir.VirtualHost{{
				Name: "api", Hostname: "api.example.com",
				Routes: []ir.Route{{Name: "priv", Match: ir.PathMatch{Type: ir.PathMatchPathPrefix, Value: "/"}}},
			}},
		}
		publicDisjointAdmin := routeGroup{
			name: "pub-admin", exposure: ir.ExposurePublic, protected: true,
			virtualHosts: []ir.VirtualHost{{
				Name: "admin", Hostname: "admin.example.com",
				Routes: []ir.Route{{Name: "admin", Match: ir.PathMatch{Type: ir.PathMatchPathPrefix, Value: "/admin"}}},
			}},
		}
		claims := protectedExactClaims(publicWildcard, []routeGroup{publicWildcard, privateExact, publicDisjointAdmin})
		if len(claims) != 0 {
			t.Fatalf("protectedExactClaims across exposure or disjoint path = %v, want empty", claims)
		}
	})

	t.Run("chainGuards enforce handles explicit method routes without duplicate :method matchers", func(t *testing.T) {
		getMethod := http.MethodGet
		optMethod := http.MethodOptions
		gw := &ir.Gateway{
			Key: types.NamespacedName{Namespace: "default", Name: "method-preflight"},
			Listeners: []ir.Listener{{
				Name: "https", Hostname: "*.example.com", Port: 443, Protocol: "HTTPS", Exposure: ir.ExposurePrivate,
				TLS: &ir.TLSRef{Secret: "tls-cert"},
			}},
			Secrets: []ir.TLSSecret{{Name: "tls-cert", Certificate: []byte("cert"), PrivateKey: []byte("key")}},
			Domains: []ir.ProtectionDomain{
				{
					Name: "wc", ListenerName: "https", Guard: ir.GuardUnprotected, StripAccessHeaders: true,
					VirtualHosts: []ir.VirtualHost{{Name: "wc", Hostname: "pub.example.com"}},
				},
				{
					Name: "prot", ListenerName: "https", Protected: true, Guard: ir.GuardForwarding,
					Access: &ir.AccessGuard{AUDs: []string{"aud-1"}, AuthDomain: "team.cloudflareaccess.com", OptionsPreflightBypass: true},
					VirtualHosts: []ir.VirtualHost{{
						Name: "prot", Hostname: "app.example.com",
						Routes: []ir.Route{
							{Name: "get-only", Method: &getMethod, Match: ir.PathMatch{Type: ir.PathMatchPathPrefix, Value: "/api"}},
							{Name: "opt-only", Method: &optMethod, Match: ir.PathMatch{Type: ir.PathMatchPathPrefix, Value: "/api"}},
						},
					}},
				},
			},
		}
		snap, err := Build(gw, nil)
		if err != nil {
			t.Fatalf("Build: %v", err)
		}
		for _, res := range snap.GetResources(resourcev3.RouteType) {
			routes := res.(*routev3.RouteConfiguration)
			for _, vh := range routes.VirtualHosts {
				if vh.Domains[0] != "app.example.com" {
					continue
				}
				for _, route := range vh.Routes {
					methodCount := 0
					for _, h := range route.Match.Headers {
						if h.Name == ":method" {
							methodCount++
						}
					}
					if methodCount > 1 {
						t.Fatalf("route %s has duplicate :method matchers: %#v", route.Name, route.Match.Headers)
					}
				}
			}
		}
	})
}
