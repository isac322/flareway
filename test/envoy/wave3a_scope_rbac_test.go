//go:build envoy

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

package envoy_test

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"net/http"
	"strings"
	"testing"
	"time"

	listenerv3 "github.com/envoyproxy/go-control-plane/envoy/config/listener/v3"
	jwtauthnv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/http/jwt_authn/v3"
	hcmv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/network/http_connection_manager/v3"
	"google.golang.org/protobuf/types/known/anypb"
	"google.golang.org/protobuf/types/known/durationpb"

	"github.com/isac322/flareway/internal/ir"
	"github.com/isac322/flareway/internal/xds/translator"
)

// TestEnvoyWave3AScopedRBACEnforcesIngressScopeWithRegexRoute proves with real
// Envoy v1.40 that a scoped protected domain serving a broader shadowed
// RegularExpression route forwards valid requests within its IngressPaths
// (/admin, /admin?q=1, /admin/sub/item) while rejecting normalized traversal
// outside its scope (/admin/../secret, /admin/%2e%2e/secret, /admin2) with 403
// instead of matching the regex route.
func TestEnvoyWave3AScopedRBACEnforcesIngressScopeWithRegexRoute(t *testing.T) {
	t.Parallel()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate RSA key: %v", err)
	}
	originPort, hits := startJWTOrigin(t, &key.PublicKey)

	const scopedPort = 18080
	gateway := &ir.Gateway{
		Listeners: []ir.Listener{{
			Name: "http", Hostname: "app.example.com", Port: 80, EnvoyPort: scopedPort, Protocol: "HTTP", Exposure: ir.ExposurePublic,
		}},
		Domains: []ir.ProtectionDomain{{
			Name:              "admin-scope",
			ListenerName:      "http",
			EnvoyPort:         scopedPort,
			Protected:         true,
			AccessApplication: "envoy-test/admin-scope",
			Guard:             ir.GuardForwarding,
			Access:            &ir.AccessGuard{AUDs: []string{jwtAudience}, AuthDomain: "access.test"},
			IngressPaths:      []ir.PathMatch{{Type: ir.PathMatchPathPrefix, Value: "/admin"}},
			VirtualHosts: []ir.VirtualHost{{
				Name:     "admin-vh",
				Hostname: "app.example.com",
				Routes: []ir.Route{{
					Name:     "shadowed-regex",
					Match:    ir.PathMatch{Type: ir.PathMatchRegularExpression, Value: "^/.*$"},
					Backends: []ir.BackendRef{{Name: "origin", ClusterName: "origin", Weight: 1}},
				}},
			}},
		}},
		Clusters: []ir.Cluster{{Name: "origin", Port: 8080}},
	}

	snapshot, err := translator.Build(gateway, nil)
	if err != nil {
		t.Fatalf("Build() error = %v", err)
	}
	bootstrap, err := staticBootstrap(snapshot)
	if err != nil {
		t.Fatalf("staticBootstrap: %v", err)
	}
	uri := localOriginURI(originPort)
	for _, listener := range bootstrap.StaticResources.Listeners {
		listener.GetAddress().GetSocketAddress().Address = "0.0.0.0"
		_ = rewriteJWTFilter(listener, uri)
		for _, chain := range listener.FilterChains {
			for _, filter := range chain.Filters {
				if filter.Name != "envoy.filters.network.http_connection_manager" {
					continue
				}
				hcm := &hcmv3.HttpConnectionManager{}
				if err := filter.GetTypedConfig().UnmarshalTo(hcm); err != nil {
					continue
				}
				for _, hf := range hcm.HttpFilters {
					if hf.Name != "envoy.filters.http.jwt_authn" {
						continue
					}
					jwt := &jwtauthnv3.JwtAuthentication{}
					if err := hf.GetTypedConfig().UnmarshalTo(jwt); err != nil {
						continue
					}
					for _, p := range jwt.Providers {
						if r := p.GetRemoteJwks(); r != nil {
							r.CacheDuration = durationpb.New(time.Second)
						}
					}
					if anyJWT, err := anypb.New(jwt); err == nil {
						hf.ConfigType = &hcmv3.HttpFilter_TypedConfig{TypedConfig: anyJWT}
					}
				}
				if anyHCM, err := anypb.New(hcm); err == nil {
					filter.ConfigType = &listenerv3.Filter_TypedConfig{TypedConfig: anyHCM}
				}
			}
		}
	}
	for _, cluster := range bootstrap.StaticResources.Clusters {
		setClusterEndpoint(cluster, "host.docker.internal", originPort)
		if strings.HasPrefix(cluster.Name, "flareway-jwks-") {
			cluster.TransportSocket = nil
		}
	}

	envoy := startEnvoy(t, writeBootstrap(t, bootstrap), scopedPort)
	addr := envoy.listenerURLs[scopedPort]
	validToken := signJWT(t, key, jwtAudience, time.Now().Add(time.Hour))
	authHeader := http.Header{"Cf-Access-Jwt-Assertion": {validToken}}

	readyCtx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	if err := waitForHTTP(readyCtx, 250*time.Millisecond, func() (int, string, error) {
		st, _, body, reqErr := doHostRequest(http.MethodGet, addr+"/admin", "app.example.com", authHeader)
		return st, body, reqErr
	}, http.StatusOK); err != nil {
		t.Fatalf("Envoy JWKS never converged: %v", err)
	}

	// Valid requests within /admin scope succeed with valid JWT.
	for _, allowedPath := range []string{"/admin", "/admin?foo=bar", "/admin/sub/item"} {
		st, _, body, reqErr := doHostRequest(http.MethodGet, addr+allowedPath, "app.example.com", authHeader)
		if reqErr != nil || st != http.StatusOK {
			t.Fatalf("GET %s = status=%d body=%q err=%v, want 200", allowedPath, st, body, reqErr)
		}
	}

	// Requests normalized outside /admin scope must be denied (403) before matching shadowed regex.
	hitsBefore := hits.Load()
	for _, blockedPath := range []string{"/admin/../secret", "/admin/%2e%2e/secret", "/admin2", "/secret"} {
		st, _, _, reqErr := doHostRequest(http.MethodGet, addr+blockedPath, "app.example.com", authHeader)
		if reqErr != nil {
			t.Fatalf("GET %s request failed: %v", blockedPath, reqErr)
		}
		if st != http.StatusForbidden {
			t.Fatalf("GET %s = status=%d, want 403", blockedPath, st)
		}
	}
	if hits.Load() != hitsBefore {
		t.Fatalf("out-of-scope normalized request reached origin: before=%d after=%d", hitsBefore, hits.Load())
	}

	// Unauthenticated request to /admin is still rejected by jwt_authn before RBAC.
	unauthStatus, _, _, reqErr := doHostRequest(http.MethodGet, addr+"/admin", "app.example.com", nil)
	if reqErr != nil || unauthStatus != http.StatusUnauthorized {
		t.Fatalf("unauthenticated GET /admin = status=%d err=%v, want 401", unauthStatus, reqErr)
	}
}
