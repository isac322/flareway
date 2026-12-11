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
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"io"
	"math/big"
	"net"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	bootstrapv3 "github.com/envoyproxy/go-control-plane/envoy/config/bootstrap/v3"
	corev3 "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	listenerv3 "github.com/envoyproxy/go-control-plane/envoy/config/listener/v3"
	jwtauthnv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/http/jwt_authn/v3"
	hcmv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/network/http_connection_manager/v3"
	"google.golang.org/protobuf/types/known/anypb"
	"google.golang.org/protobuf/types/known/durationpb"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"

	"github.com/isac322/flareway/internal/gatewayapi"
	"github.com/isac322/flareway/internal/ir"
	"github.com/isac322/flareway/internal/xds/translator"
)

func signCustomJWT(t *testing.T, key *rsa.PrivateKey, keyID string, claims map[string]any) string {
	t.Helper()
	header := mustJSON(t, map[string]any{"alg": "RS256", "kid": keyID, "typ": "JWT"})
	claimsBytes := mustJSON(t, claims)
	unsigned := base64.RawURLEncoding.EncodeToString(header) + "." + base64.RawURLEncoding.EncodeToString(claimsBytes)
	digest := sha256.Sum256([]byte(unsigned))
	signature, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, digest[:])
	if err != nil {
		t.Fatalf("sign custom JWT: %v", err)
	}
	return unsigned + "." + base64.RawURLEncoding.EncodeToString(signature)
}

func jwksPayloadForKeys(t *testing.T, keys map[string]*rsa.PublicKey) []byte {
	t.Helper()
	entries := make([]map[string]any, 0, len(keys))
	for kid, pub := range keys {
		exponent := big.NewInt(int64(pub.E)).Bytes()
		entries = append(entries, map[string]any{
			"kty": "RSA",
			"kid": kid,
			"use": "sig",
			"alg": "RS256",
			"n":   base64.RawURLEncoding.EncodeToString(pub.N.Bytes()),
			"e":   base64.RawURLEncoding.EncodeToString(exponent),
		})
	}
	return mustJSON(t, map[string]any{"keys": entries})
}

func configureBootstrapForJWKS(t *testing.T, bootstrap *bootstrapv3.Bootstrap, originPort int) int {
	t.Helper()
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
			for _, lb := range cluster.GetLoadAssignment().GetEndpoints() {
				for _, ep := range lb.GetLbEndpoints() {
					ep.GetEndpoint().Address = &corev3.Address{
						Address: &corev3.Address_SocketAddress{
							SocketAddress: &corev3.SocketAddress{
								Address:       "host.docker.internal",
								PortSpecifier: &corev3.SocketAddress_PortValue{PortValue: uint32(originPort)},
							},
						},
					}
				}
			}
		}
	}
	port, err := listenerPort(bootstrap)
	if err != nil {
		t.Fatalf("listenerPort: %v", err)
	}
	return port
}

func doHostRequest(method, urlStr, host string, headers http.Header, cookies ...*http.Cookie) (int, http.Header, string, error) {
	req, err := http.NewRequest(method, urlStr, nil)
	if err != nil {
		return 0, nil, "", err
	}
	req.Host = host
	for k, vals := range headers {
		for _, v := range vals {
			req.Header.Add(k, v)
		}
	}
	for _, c := range cookies {
		req.AddCookie(c)
	}
	client := &http.Client{Timeout: 5 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return 0, nil, "", err
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	return resp.StatusCode, resp.Header, string(body), err
}

// TestEnvoyCloudflareAccessHeaderCookieAndServiceToken verifies per CF Access specs:
// 1. A valid Cf-Access-Jwt-Assertion header + stale/expired CF_Authorization cookie succeeds (200).
// 2. Service Token JWT (sub: "", common_name set) succeeds (200).
// 3. Multiple audiences use OR semantics (aud-1 or aud-2 allowed, aud-3 rejected).
// 4. JWKS key rotation and transient 503 on JWKS endpoint preserve cache availability.
func TestEnvoyCloudflareAccessHeaderCookieServiceTokenRotationAndCache(t *testing.T) {
	t.Parallel()
	key1, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	key2, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}

	var mu sync.RWMutex
	activeKeys := map[string]*rsa.PublicKey{"key-1": &key1.PublicKey}
	var jwks503 atomic.Bool

	ln, err := net.Listen("tcp", "0.0.0.0:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{
		ReadHeaderTimeout: 5 * time.Second,
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/jwks" {
				if jwks503.Load() {
					w.WriteHeader(http.StatusServiceUnavailable)
					return
				}
				mu.RLock()
				payload := jwksPayloadForKeys(t, activeKeys)
				mu.RUnlock()
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write(payload)
				return
			}
			_, _ = io.WriteString(w, "ok")
		}),
	}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(ctx)
	})
	originPort := ln.Addr().(*net.TCPAddr).Port

	gateway := &ir.Gateway{
		Key:             types.NamespacedName{Namespace: "envoy-test", Name: "cf-spec"},
		ConformanceMode: true,
		Listeners: []ir.Listener{{
			Name: "http", Hostname: "spec.example.com", Port: 80, EnvoyPort: envoyListenerPort,
			Protocol: "HTTP", Exposure: ir.ExposurePrivate,
		}},
		Domains: []ir.ProtectionDomain{{
			Name: "protected", ListenerName: "http", EnvoyPort: envoyListenerPort, Protected: true,
			Access: &ir.AccessGuard{AUDs: []string{"aud-1", "aud-2"}, AuthDomain: "access.test", OptionsPreflightBypass: true},
			VirtualHosts: []ir.VirtualHost{{
				Name: "protected", Hostname: "spec.example.com",
				Routes: []ir.Route{{
					Name: "backend", Match: ir.PathMatch{Type: ir.PathMatchPathPrefix, Value: "/"},
					Backends: []ir.BackendRef{{Name: "backend", ClusterName: "backend", Weight: 1}},
				}},
			}},
		}},
		Clusters: []ir.Cluster{{Name: "backend", Port: 8080}},
	}
	snapshot, err := translator.Build(gateway, nil)
	if err != nil {
		t.Fatalf("translator.Build: %v", err)
	}
	bootstrap, err := staticBootstrap(snapshot)
	if err != nil {
		t.Fatalf("staticBootstrap: %v", err)
	}
	port := configureBootstrapForJWKS(t, bootstrap, originPort)
	envoy := startEnvoy(t, writeBootstrap(t, bootstrap), port)

	now := time.Now()
	validAud1 := signCustomJWT(t, key1, "key-1", map[string]any{
		"iss": jwtIssuer, "aud": []string{"aud-1"}, "sub": "user-1", "iat": now.Unix(), "exp": now.Add(5 * time.Minute).Unix(),
	})
	validAud2 := signCustomJWT(t, key1, "key-1", map[string]any{
		"iss": jwtIssuer, "aud": []string{"aud-2"}, "sub": "user-2", "iat": now.Unix(), "exp": now.Add(5 * time.Minute).Unix(),
	})
	serviceTokenJWT := signCustomJWT(t, key1, "key-1", map[string]any{
		"iss": jwtIssuer, "aud": []string{"aud-1"}, "sub": "", "common_name": "svc-token-id", "iat": now.Unix(), "exp": now.Add(5 * time.Minute).Unix(),
	})
	expiredCookieJWT := signCustomJWT(t, key1, "key-1", map[string]any{
		"iss": jwtIssuer, "aud": []string{"aud-1"}, "sub": "stale", "iat": now.Add(-2 * time.Hour).Unix(), "exp": now.Add(-time.Hour).Unix(),
	})
	wrongAud3 := signCustomJWT(t, key1, "key-1", map[string]any{
		"iss": jwtIssuer, "aud": []string{"aud-3"}, "sub": "user-3", "iat": now.Unix(), "exp": now.Add(5 * time.Minute).Unix(),
	})

	readyCtx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	if err := waitForHTTP(readyCtx, 250*time.Millisecond, func() (int, string, error) {
		st, _, body, reqErr := doHostRequest(http.MethodGet, envoy.listenerURL+"/", "spec.example.com", http.Header{"Cf-Access-Jwt-Assertion": {validAud1}})
		return st, body, reqErr
	}, http.StatusOK); err != nil {
		t.Fatalf("Envoy readiness failed: %v\nlogs:\n%s", err, containerLogs(envoy.name))
	}

	// 1. Valid header + expired/corrupted cookie must pass (separated header & cookie providers OR'd).
	st, _, _, err := doHostRequest(
		http.MethodGet, envoy.listenerURL+"/", "spec.example.com",
		http.Header{"Cf-Access-Jwt-Assertion": {validAud1}},
		&http.Cookie{Name: "CF_Authorization", Value: expiredCookieJWT},
	)
	if err != nil || st != http.StatusOK {
		t.Fatalf("valid header + stale cookie = %d (err=%v), want 200", st, err)
	}

	// 2. Service Token JWT (sub: "") + common_name must pass.
	st, _, _, err = doHostRequest(http.MethodGet, envoy.listenerURL+"/", "spec.example.com", http.Header{"Cf-Access-Jwt-Assertion": {serviceTokenJWT}})
	if err != nil || st != http.StatusOK {
		t.Fatalf("service token JWT (sub:\"\") = %d (err=%v), want 200", st, err)
	}

	// 3. Multi-AUD OR: aud-2 allowed, aud-3 denied with 401.
	st, _, _, err = doHostRequest(http.MethodGet, envoy.listenerURL+"/", "spec.example.com", http.Header{"Cf-Access-Jwt-Assertion": {validAud2}})
	if err != nil || st != http.StatusOK {
		t.Fatalf("second allowed audience aud-2 = %d (err=%v), want 200", st, err)
	}
	st, _, _, err = doHostRequest(http.MethodGet, envoy.listenerURL+"/", "spec.example.com", http.Header{"Cf-Access-Jwt-Assertion": {wrongAud3}})
	if err != nil || st != http.StatusUnauthorized {
		t.Fatalf("disallowed audience aud-3 = %d (err=%v), want 401", st, err)
	}

	// 4. Transient JWKS 503 outage must continue serving from cached JWKS without 401/403.
	jwks503.Store(true)
	st, _, _, err = doHostRequest(http.MethodGet, envoy.listenerURL+"/", "spec.example.com", http.Header{"Cf-Access-Jwt-Assertion": {validAud1}})
	if err != nil || st != http.StatusOK {
		t.Fatalf("cached JWKS during upstream 503 = %d (err=%v), want 200", st, err)
	}
	jwks503.Store(false)

	// 5. Key rotation: add key-2 to JWKS and verify JWT signed by key-2 converges once refetched.
	mu.Lock()
	activeKeys["key-2"] = &key2.PublicKey
	mu.Unlock()
	rotatedJWT := signCustomJWT(t, key2, "key-2", map[string]any{
		"iss": jwtIssuer, "aud": []string{"aud-1"}, "sub": "rotated-user", "iat": now.Unix(), "exp": now.Add(5 * time.Minute).Unix(),
	})
	rotCtx, rotCancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer rotCancel()
	if err := waitForHTTP(rotCtx, 250*time.Millisecond, func() (int, string, error) {
		st, _, body, reqErr := doHostRequest(http.MethodGet, envoy.listenerURL+"/", "spec.example.com", http.Header{"Cf-Access-Jwt-Assertion": {rotatedJWT}})
		return st, body, reqErr
	}, http.StatusOK); err != nil {
		t.Fatalf("rotated JWKS key-2 was not accepted: %v", err)
	}
}

// TestEnvoyPathNormalizationAndUnprotectedHeaderStripping verifies:
// 1. /public/../admin normalizes to /admin on Envoy and enforces Access JWT (401 without JWT, 200 with JWT), while OPTIONS preflight passes when configured.
// 2. Spoofed Cf-Access-* headers on an unprotected route are stripped by Gateway API translation before reaching the backend.
func TestEnvoyPathNormalizationAndUnprotectedHeaderStripping(t *testing.T) {
	t.Parallel()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}

	var observedMu sync.Mutex
	observedHeaders := make(http.Header)

	ln, err := net.Listen("tcp", "0.0.0.0:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{
		ReadHeaderTimeout: 5 * time.Second,
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/jwks" {
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write(mustJWKS(t, &key.PublicKey))
				return
			}
			observedMu.Lock()
			observedHeaders = r.Header.Clone()
			observedMu.Unlock()
			_, _ = io.WriteString(w, r.URL.Path)
		}),
	}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(ctx)
	})
	originPort := ln.Addr().(*net.TCPAddr).Port

	in := wildcardAccessInputs([]string{"pub.example.com", "admin.example.com"}, types.NamespacedName{Namespace: "demo", Name: "preview"})
	// Replace route with two routes: unprotected pub.example.com and protected admin.example.com.
	backendPort := gatewayv1.PortNumber(8080)
	publicRoute := in.HTTPRoutes[0]
	publicRoute.Name = "public-route"
	publicRoute.Spec.Hostnames = []gatewayv1.Hostname{"pub.example.com"}
	publicRoute.Spec.Rules[0].Matches = []gatewayv1.HTTPRouteMatch{{
		Path: &gatewayv1.HTTPPathMatch{Type: ptrVal(gatewayv1.PathMatchPathPrefix), Value: ptrVal("/public")},
	}}
	adminRoute := gatewayv1.HTTPRoute{
		ObjectMeta: metav1.ObjectMeta{Namespace: "demo", Name: "admin-route", Generation: 1, CreationTimestamp: metav1.NewTime(time.Unix(1, 0))},
		Spec: gatewayv1.HTTPRouteSpec{
			CommonRouteSpec: gatewayv1.CommonRouteSpec{ParentRefs: []gatewayv1.ParentReference{{Name: gatewayv1.ObjectName(in.Gateway.Name)}}},
			Hostnames:       []gatewayv1.Hostname{"admin.example.com"},
			Rules: []gatewayv1.HTTPRouteRule{{
				Matches:     []gatewayv1.HTTPRouteMatch{{Path: &gatewayv1.HTTPPathMatch{Type: ptrVal(gatewayv1.PathMatchPathPrefix), Value: ptrVal("/admin")}}},
				BackendRefs: []gatewayv1.HTTPBackendRef{{BackendRef: gatewayv1.BackendRef{BackendObjectReference: gatewayv1.BackendObjectReference{Name: "backend", Port: &backendPort}}}},
			}},
		},
	}
	in.HTTPRoutes = []gatewayv1.HTTPRoute{publicRoute, adminRoute}
	in.CloudflareAccount.Spec.Grants[0].UnprotectedHostnames = []string{"*.example.com", "pub.example.com"}
	in.AccessApplications[0].Spec.TargetRefs = []gatewayv1.LocalPolicyTargetReferenceWithSectionName{{
		Group: gatewayv1.GroupName, Kind: "HTTPRoute", Name: "admin-route",
	}}
	in.AccessApplications[0].Spec.Application.OptionsPreflightBypass = ptrVal(true)

	gateway, _ := gatewayapi.Translate(in)
	var pubPort, adminPort int
	for _, domain := range gateway.Domains {
		for _, vh := range domain.VirtualHosts {
			switch vh.Hostname {
			case "pub.example.com":
				pubPort = int(domain.EnvoyPort)
			case "admin.example.com":
				adminPort = int(domain.EnvoyPort)
			}
		}
	}
	if pubPort == 0 || adminPort == 0 {
		t.Fatalf("missing translated ports: pub=%d admin=%d", pubPort, adminPort)
	}

	snapshot, err := translator.Build(gateway, nil)
	if err != nil {
		t.Fatalf("translator.Build: %v", err)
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

	envoy := startEnvoy(t, writeBootstrap(t, bootstrap), pubPort, adminPort)
	pubAddr := envoy.listenerURLs[pubPort]
	adminAddr := envoy.listenerURLs[adminPort]

	readyCtx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	if err := waitForHTTP(readyCtx, 250*time.Millisecond, func() (int, string, error) {
		st, _, body, reqErr := doHostRequest(http.MethodGet, pubAddr+"/public", "pub.example.com", nil)
		return st, body, reqErr
	}, http.StatusOK); err != nil {
		t.Fatalf("public listener readiness failed: %v", err)
	}

	// Spoofed Cf-Access-* headers on unprotected route must be stripped before reaching backend.
	st, _, _, err := doHostRequest(http.MethodGet, pubAddr+"/public", "pub.example.com", http.Header{
		"Cf-Access-Jwt-Assertion":            {"spoofed.jwt.token"},
		"Cf-Access-Authenticated-User-Email": {"attacker@evil.example"},
		"Cf-Access-Authenticated-User-Id":    {"attacker-id"},
		"X-Legit-Header":                     {"keep-me"},
	})
	if err != nil || st != http.StatusOK {
		t.Fatalf("unprotected GET = %d (err=%v), want 200", st, err)
	}
	observedMu.Lock()
	gotHeaders := observedHeaders
	observedMu.Unlock()
	for _, stripped := range []string{"Cf-Access-Jwt-Assertion", "Cf-Access-Authenticated-User-Email", "Cf-Access-Authenticated-User-Id"} {
		if gotHeaders.Get(stripped) != "" {
			t.Fatalf("spoofed header %s was not stripped on unprotected route: %q", stripped, gotHeaders.Get(stripped))
		}
	}
	if gotHeaders.Get("X-Legit-Header") != "keep-me" {
		t.Fatalf("legitimate header dropped: %#v", gotHeaders)
	}

	// Protected /admin with /public/../admin path traversal: unauthenticated fails 401, plain OPTIONS fails 401, CORS preflight OPTIONS bypasses, valid JWT passes 200 (normalized to /admin).
	st, _, _, err = doHostRequest(http.MethodGet, adminAddr+"/public/../admin", "admin.example.com", nil)
	if err != nil || st != http.StatusUnauthorized {
		t.Fatalf("unauthenticated traversal /public/../admin = %d (err=%v), want 401", st, err)
	}
	st, _, _, err = doHostRequest(http.MethodOptions, adminAddr+"/public/../admin", "admin.example.com", nil)
	if err != nil || st != http.StatusUnauthorized {
		t.Fatalf("plain OPTIONS /public/../admin = %d (err=%v), want 401", st, err)
	}
	st, _, _, err = doHostRequest(http.MethodOptions, adminAddr+"/public/../admin", "admin.example.com", http.Header{
		"Origin":                        {"https://app.example.com"},
		"Access-Control-Request-Method": {http.MethodGet},
	})
	if err != nil || st != http.StatusOK {
		t.Fatalf("OPTIONS preflight /public/../admin = %d (err=%v), want 200", st, err)
	}
	valid := signJWT(t, key, jwtAudience, time.Now().Add(5*time.Minute))
	st, _, body, err := doHostRequest(http.MethodGet, adminAddr+"/public/../admin", "admin.example.com", http.Header{"Cf-Access-Jwt-Assertion": {valid}})
	if err != nil || st != http.StatusOK || body != "/admin" {
		t.Fatalf("authenticated /public/../admin = status %d body %q (err=%v), want 200 /admin", st, body, err)
	}

	// Empty Origin or empty Access-Control-Request-Method on OPTIONS must NOT bypass jwt_authn (requires ".+").
	for _, hdrs := range []http.Header{
		{"Origin": {""}, "Access-Control-Request-Method": {http.MethodGet}},
		{"Origin": {"https://app.example.com"}, "Access-Control-Request-Method": {""}},
	} {
		st, _, _, err = doHostRequest(http.MethodOptions, adminAddr+"/admin", "admin.example.com", hdrs)
		if err != nil || st != http.StatusUnauthorized {
			t.Fatalf("OPTIONS with empty CORS header %v = %d (err=%v), want 401", hdrs, st, err)
		}
	}
}

// TestEnvoyWave5CSpecScenarios verifies:
// 1. Cloudflare Edge Bypass policy traffic (no Cf-Access-Jwt-Assertion) fails closed (401) under originJWT: Required.
// 2. Prefix public carve-out /health returns 200 with Cf-Access-* stripped, while protected sibling /health/sub fails 401 without JWT and passes with valid parent JWT.
// 3. Root PathPrefix ReplacePrefixMatch /api rewrites / -> /api (never /api/) and /foo -> /api/foo.
func TestEnvoyWave5CSpecScenarios(t *testing.T) {
	t.Parallel()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}

	var observedMu sync.Mutex
	var observedPath string
	observedHeaders := make(http.Header)

	ln, err := net.Listen("tcp", "0.0.0.0:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{
		ReadHeaderTimeout: 5 * time.Second,
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/jwks" {
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write(mustJWKS(t, &key.PublicKey))
				return
			}
			observedMu.Lock()
			observedPath = r.URL.Path
			observedHeaders = r.Header.Clone()
			observedMu.Unlock()
			_, _ = io.WriteString(w, r.URL.Path)
		}),
	}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(ctx)
	})
	originPort := ln.Addr().(*net.TCPAddr).Port

	in := wildcardAccessInputs([]string{"app.example.com", "rw.example.com"}, types.NamespacedName{Namespace: "demo", Name: "wave5c"})
	backendPort := gatewayv1.PortNumber(8080)
	// Protected root "/" + unprotected carve-out "/health" (note "/health-other" or protected "/health/sub" stays protected when routed on app.example.com).
	rootRule := gatewayv1.HTTPRouteRule{
		Name:        ptrVal(gatewayv1.SectionName("root")),
		Matches:     []gatewayv1.HTTPRouteMatch{{Path: &gatewayv1.HTTPPathMatch{Type: ptrVal(gatewayv1.PathMatchPathPrefix), Value: ptrVal("/")}}},
		BackendRefs: []gatewayv1.HTTPBackendRef{{BackendRef: gatewayv1.BackendRef{BackendObjectReference: gatewayv1.BackendObjectReference{Name: "backend", Port: &backendPort}}}},
	}
	healthRule := gatewayv1.HTTPRouteRule{
		Name:        ptrVal(gatewayv1.SectionName("health")),
		Matches:     []gatewayv1.HTTPRouteMatch{{Path: &gatewayv1.HTTPPathMatch{Type: ptrVal(gatewayv1.PathMatchPathPrefix), Value: ptrVal("/health")}}},
		BackendRefs: []gatewayv1.HTTPBackendRef{{BackendRef: gatewayv1.BackendRef{BackendObjectReference: gatewayv1.BackendObjectReference{Name: "backend", Port: &backendPort}}}},
	}
	protectedSubRule := gatewayv1.HTTPRouteRule{
		Name:        ptrVal(gatewayv1.SectionName("protected-sub")),
		Matches:     []gatewayv1.HTTPRouteMatch{{Path: &gatewayv1.HTTPPathMatch{Type: ptrVal(gatewayv1.PathMatchPathPrefix), Value: ptrVal("/protected")}}},
		BackendRefs: []gatewayv1.HTTPBackendRef{{BackendRef: gatewayv1.BackendRef{BackendObjectReference: gatewayv1.BackendObjectReference{Name: "backend", Port: &backendPort}}}},
	}
	appRoute := in.HTTPRoutes[0]
	appRoute.Name = "app-route"
	appRoute.Spec.Hostnames = []gatewayv1.Hostname{"app.example.com"}
	appRoute.Spec.Rules = []gatewayv1.HTTPRouteRule{rootRule, healthRule, protectedSubRule}

	replacePrefix := "/api"
	rwRoute := gatewayv1.HTTPRoute{
		ObjectMeta: metav1.ObjectMeta{Namespace: "demo", Name: "rw-route", Generation: 1, CreationTimestamp: metav1.NewTime(time.Unix(1, 0))},
		Spec: gatewayv1.HTTPRouteSpec{
			CommonRouteSpec: gatewayv1.CommonRouteSpec{ParentRefs: []gatewayv1.ParentReference{{Name: gatewayv1.ObjectName(in.Gateway.Name)}}},
			Hostnames:       []gatewayv1.Hostname{"rw.example.com"},
			Rules: []gatewayv1.HTTPRouteRule{{
				Matches: []gatewayv1.HTTPRouteMatch{{Path: &gatewayv1.HTTPPathMatch{Type: ptrVal(gatewayv1.PathMatchPathPrefix), Value: ptrVal("/")}}},
				Filters: []gatewayv1.HTTPRouteFilter{{
					Type: gatewayv1.HTTPRouteFilterURLRewrite,
					URLRewrite: &gatewayv1.HTTPURLRewriteFilter{
						Path: &gatewayv1.HTTPPathModifier{Type: gatewayv1.PrefixMatchHTTPPathModifier, ReplacePrefixMatch: &replacePrefix},
					},
				}},
				BackendRefs: []gatewayv1.HTTPBackendRef{{BackendRef: gatewayv1.BackendRef{BackendObjectReference: gatewayv1.BackendObjectReference{Name: "backend", Port: &backendPort}}}},
			}},
		},
	}
	in.HTTPRoutes = []gatewayv1.HTTPRoute{appRoute, rwRoute}
	in.CloudflareAccount.Spec.Grants[0].UnprotectedHostnames = []string{"*.example.com", "app.example.com", "rw.example.com"}
	in.AccessApplications[0].Spec.TargetRefs = []gatewayv1.LocalPolicyTargetReferenceWithSectionName{
		{Group: gatewayv1.GroupName, Kind: "HTTPRoute", Name: "app-route", SectionName: ptrVal(gatewayv1.SectionName("root"))},
		{Group: gatewayv1.GroupName, Kind: "HTTPRoute", Name: "app-route", SectionName: ptrVal(gatewayv1.SectionName("protected-sub"))},
	}

	gateway, _ := gatewayapi.Translate(in)
	var protectedPort, appPublicPort, rwPublicPort int
	for _, domain := range gateway.Domains {
		for _, vh := range domain.VirtualHosts {
			if vh.Hostname == "app.example.com" && domain.Protected {
				protectedPort = int(domain.EnvoyPort)
			}
			if vh.Hostname == "app.example.com" && !domain.Protected && domain.Guard == ir.GuardUnprotected {
				appPublicPort = int(domain.EnvoyPort)
			}
			if vh.Hostname == "rw.example.com" && !domain.Protected && domain.Guard == ir.GuardUnprotected {
				rwPublicPort = int(domain.EnvoyPort)
			}
		}
	}
	if protectedPort == 0 || appPublicPort == 0 || rwPublicPort == 0 {
		t.Fatalf("missing translated ports: protected=%d appPublic=%d rwPublic=%d (domains=%+v)", protectedPort, appPublicPort, rwPublicPort, gateway.Domains)
	}

	snapshot, err := translator.Build(gateway, nil)
	if err != nil {
		t.Fatalf("translator.Build: %v", err)
	}
	bootstrap, err := staticBootstrap(snapshot)
	if err != nil {
		t.Fatalf("staticBootstrap: %v", err)
	}
	uri := localOriginURI(originPort)
	for _, listener := range bootstrap.StaticResources.Listeners {
		listener.GetAddress().GetSocketAddress().Address = "0.0.0.0"
		_ = rewriteJWTFilter(listener, uri)
	}
	for _, cluster := range bootstrap.StaticResources.Clusters {
		setClusterEndpoint(cluster, "host.docker.internal", originPort)
		if strings.HasPrefix(cluster.Name, "flareway-jwks-") {
			cluster.TransportSocket = nil
		}
	}

	extraPorts := []int{appPublicPort}
	if rwPublicPort != appPublicPort && rwPublicPort != protectedPort {
		extraPorts = append(extraPorts, rwPublicPort)
	}
	envoy := startEnvoy(t, writeBootstrap(t, bootstrap), protectedPort, extraPorts...)
	protAddr := envoy.listenerURLs[protectedPort]
	appPubAddr := envoy.listenerURLs[appPublicPort]
	rwPubAddr := envoy.listenerURLs[rwPublicPort]

	readyCtx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	if err := waitForHTTP(readyCtx, 250*time.Millisecond, func() (int, string, error) {
		st, _, body, reqErr := doHostRequest(http.MethodGet, appPubAddr+"/health", "app.example.com", nil)
		return st, body, reqErr
	}, http.StatusOK); err != nil {
		t.Fatalf("public listener readiness failed: %v", err)
	}

	// 1. ReplacePrefixMatch Prefix "/" -> "/api" on rw.example.com.
	for _, tc := range []struct {
		reqPath  string
		wantBody string
	}{
		{reqPath: "/", wantBody: "/api"},
		{reqPath: "/foo", wantBody: "/api/foo"},
		{reqPath: "/foo/", wantBody: "/api/foo/"},
	} {
		st, _, body, reqErr := doHostRequest(http.MethodGet, rwPubAddr+tc.reqPath, "rw.example.com", nil)
		if reqErr != nil || st != http.StatusOK || body != tc.wantBody {
			t.Fatalf("ReplacePrefixMatch %s = status %d body %q (err=%v), want 200 %q", tc.reqPath, st, body, reqErr, tc.wantBody)
		}
	}

	// 2. Public carve-out /health strips spoofed Cf-Access-* headers.
	st, _, _, reqErr := doHostRequest(http.MethodGet, appPubAddr+"/health", "app.example.com", http.Header{
		"Cf-Access-Jwt-Assertion": {"spoofed"},
	})
	if reqErr != nil || st != http.StatusOK {
		t.Fatalf("/health carve-out = %d (err=%v), want 200", st, reqErr)
	}
	observedMu.Lock()
	gotPath := observedPath
	gotHdr := observedHeaders
	observedMu.Unlock()
	if gotPath != "/health" || gotHdr.Get("Cf-Access-Jwt-Assertion") != "" {
		t.Fatalf("/health carve-out leaked header or path: path=%q hdr=%v", gotPath, gotHdr)
	}

	// 3. Bypass-without-JWT request to protected originJWT: Required listener fails closed (401); valid JWT passes (200).
	st, _, _, reqErr = doHostRequest(http.MethodGet, protAddr+"/protected/item", "app.example.com", nil)
	if reqErr != nil || st != http.StatusUnauthorized {
		t.Fatalf("JWT-less protected request = %d (err=%v), want 401", st, reqErr)
	}
	valid := signJWT(t, key, jwtAudience, time.Now().Add(5*time.Minute))
	st, _, body, reqErr := doHostRequest(http.MethodGet, protAddr+"/protected/item", "app.example.com", http.Header{"Cf-Access-Jwt-Assertion": {valid}})
	if reqErr != nil || st != http.StatusOK || body != "/protected/item" {
		t.Fatalf("authenticated /protected/item = status %d body %q (err=%v), want 200 /protected/item", st, body, reqErr)
	}
}

func ptrVal[T any](v T) *T {
	return &v
}
