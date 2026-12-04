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
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"

	v1alpha1 "github.com/isac322/flareway/api/v1alpha1"
	"github.com/isac322/flareway/internal/gatewayapi"
	"github.com/isac322/flareway/internal/ir"
	"github.com/isac322/flareway/internal/xds/translator"
)

func TestEnvoyQA1A_WildcardPublicPerPathAccessAndBlockedRemainder(t *testing.T) {
	t.Parallel()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate RSA key: %v", err)
	}
	originPort, _ := startJWTOrigin(t, &key.PublicKey)

	wildcard := gatewayv1.Hostname("*.example.com")
	port := gatewayv1.PortNumber(8080)
	pathType := gatewayv1.PathMatchPathPrefix
	adminPath, publicPath, rootPath := "/admin", "/public", "/"
	adminRule := gatewayv1.SectionName("admin")
	app1 := types.NamespacedName{Namespace: "demo", Name: "app1-admin"}

	in := wildcardAccessInputs([]string{"other.example.com"}, app1)
	in.Gateway.Spec.Listeners = []gatewayv1.Listener{{
		Name: "web", Hostname: &wildcard, Port: 80, Protocol: gatewayv1.HTTPProtocolType,
	}}
	in.CloudflareAccount.Spec.Grants[0].UnprotectedHostnames = []string{"open.example.com", "other.example.com"}
	in.HTTPRoutes = []gatewayv1.HTTPRoute{
		{
			ObjectMeta: metav1.ObjectMeta{Name: "open", Namespace: "demo", Generation: 1, CreationTimestamp: metav1.NewTime(time.Unix(1, 0))},
			Spec: gatewayv1.HTTPRouteSpec{
				CommonRouteSpec: gatewayv1.CommonRouteSpec{ParentRefs: []gatewayv1.ParentReference{{Name: "gateway"}}},
				Hostnames:       []gatewayv1.Hostname{"open.example.com"},
				Rules: []gatewayv1.HTTPRouteRule{
					{
						Name:        &adminRule,
						Matches:     []gatewayv1.HTTPRouteMatch{{Path: &gatewayv1.HTTPPathMatch{Type: &pathType, Value: &adminPath}}},
						BackendRefs: []gatewayv1.HTTPBackendRef{{BackendRef: gatewayv1.BackendRef{BackendObjectReference: gatewayv1.BackendObjectReference{Name: "backend", Port: &port}}}},
					},
					{
						Matches:     []gatewayv1.HTTPRouteMatch{{Path: &gatewayv1.HTTPPathMatch{Type: &pathType, Value: &publicPath}}},
						BackendRefs: []gatewayv1.HTTPBackendRef{{BackendRef: gatewayv1.BackendRef{BackendObjectReference: gatewayv1.BackendObjectReference{Name: "backend", Port: &port}}}},
					},
				},
			},
		},
		{
			ObjectMeta: metav1.ObjectMeta{Name: "other", Namespace: "demo", Generation: 1, CreationTimestamp: metav1.NewTime(time.Unix(2, 0))},
			Spec: gatewayv1.HTTPRouteSpec{
				CommonRouteSpec: gatewayv1.CommonRouteSpec{ParentRefs: []gatewayv1.ParentReference{{Name: "gateway"}}},
				Hostnames:       []gatewayv1.Hostname{"other.example.com"},
				Rules: []gatewayv1.HTTPRouteRule{{
					Matches:     []gatewayv1.HTTPRouteMatch{{Path: &gatewayv1.HTTPPathMatch{Type: &pathType, Value: &rootPath}}},
					BackendRefs: []gatewayv1.HTTPBackendRef{{BackendRef: gatewayv1.BackendRef{BackendObjectReference: gatewayv1.BackendObjectReference{Name: "backend", Port: &port}}}},
				}},
			},
		},
	}
	in.AccessApplications = []v1alpha1.AccessApplication{{
		ObjectMeta: metav1.ObjectMeta{Name: app1.Name, Namespace: "demo", UID: types.UID("app1-uid"), CreationTimestamp: metav1.NewTime(time.Unix(10, 0))},
		Spec: v1alpha1.AccessApplicationSpec{
			AccountRef: corev1.LocalObjectReference{Name: "account"},
			Type:       v1alpha1.AccessApplicationTypeSelfHosted,
			SelfHosted: &v1alpha1.AccessSelfHostedApplicationSpec{},
			TargetRefs: []gatewayv1.LocalPolicyTargetReferenceWithSectionName{{
				LocalPolicyTargetReference: gatewayv1.LocalPolicyTargetReference{Group: gatewayv1.GroupName, Kind: "HTTPRoute", Name: "open"},
				SectionName:                &adminRule,
			}},
			OriginJWT: v1alpha1.AccessOriginJWTSpec{Mode: v1alpha1.AccessOriginJWTModeRequired},
		},
	}}

	gateway, _ := gatewayapi.Translate(in)
	snapshot, err := translator.Build(gateway, nil)
	if err != nil {
		t.Fatalf("translator.Build failed: %v", err)
	}
	bootstrap, err := staticBootstrap(snapshot)
	if err != nil {
		t.Fatalf("staticBootstrap: %v", err)
	}
	uri := localOriginURI(originPort)
	for _, listener := range bootstrap.StaticResources.Listeners {
		listener.GetAddress().GetSocketAddress().Address = "0.0.0.0"
		if err := rewriteJWTFilter(listener, uri); err != nil && !strings.Contains(err.Error(), "not found") {
			t.Fatal(err)
		}
	}
	for _, cluster := range bootstrap.StaticResources.Clusters {
		setClusterEndpoint(cluster, "host.docker.internal", originPort)
		if strings.HasPrefix(cluster.Name, "flareway-jwks-") {
			cluster.TransportSocket = nil
		}
	}

	var basePort, openPublicPort, openAdminPort int
	for _, domain := range gateway.Domains {
		switch {
		case domain.Name == "web":
			basePort = int(domain.EnvoyPort)
		case domain.Guard == ir.GuardUnprotected && len(domain.VirtualHosts) > 0 && domain.VirtualHosts[0].Hostname == "open.example.com":
			openPublicPort = int(domain.EnvoyPort)
		case domain.AccessApplication == app1.String():
			openAdminPort = int(domain.EnvoyPort)
		}
	}
	if basePort == 0 || openPublicPort == 0 || openAdminPort == 0 ||
		basePort == openPublicPort || basePort == openAdminPort || openPublicPort == openAdminPort {
		t.Fatalf("expected 3 distinct ports, got base=%d openPublic=%d openAdmin=%d", basePort, openPublicPort, openAdminPort)
	}

	envoy := startEnvoy(t, writeBootstrap(t, bootstrap), basePort, openPublicPort, openAdminPort)
	token := signJWT(t, key, jwtAudience, time.Now().Add(5*time.Minute))
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	if err := waitForHTTP(ctx, 250*time.Millisecond, func() (int, string, error) {
		return hostRequest(envoy.listenerURLs[openPublicPort], "open.example.com", "")
	}, http.StatusNotFound); err != nil {
		t.Fatalf("Envoy did not become ready: %v\n%s", err, containerLogs(envoy.name))
	}

	reqPath := func(baseURL, host, path, tok string) (int, string, error) {
		req, err := http.NewRequest(http.MethodGet, baseURL+path, nil)
		if err != nil {
			return 0, "", err
		}
		req.Host = host
		if tok != "" {
			req.Header.Set("Cf-Access-Jwt-Assertion", tok)
		}
		return doEnvoyRequest(req)
	}

	if st, body, err := reqPath(envoy.listenerURLs[openPublicPort], "open.example.com", "/public", ""); err != nil || st != http.StatusOK || body != "backend-ok" {
		t.Fatalf("open.example.com /public = %d %q err=%v, want 200 backend-ok", st, body, err)
	}
	if st, _, err := reqPath(envoy.listenerURLs[openAdminPort], "open.example.com", "/admin", ""); err != nil || st != http.StatusUnauthorized {
		t.Fatalf("open.example.com /admin unauthenticated = %d err=%v, want 401", st, err)
	}
	if st, body, err := reqPath(envoy.listenerURLs[openAdminPort], "open.example.com", "/admin", token); err != nil || st != http.StatusOK || body != "backend-ok" {
		t.Fatalf("open.example.com /admin authenticated = %d %q err=%v, want 200 backend-ok", st, body, err)
	}
	if st, _, err := reqPath(envoy.listenerURLs[basePort], "other.example.com", "/", ""); err != nil || st != http.StatusForbidden {
		t.Fatalf("other.example.com / = %d err=%v, want 403", st, err)
	}
}

func TestEnvoyQA1E_UnprotectedStripsSpoofedAccessHeadersWithAccessAppPresent(t *testing.T) {
	t.Parallel()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate RSA key: %v", err)
	}
	jwksJSON := mustJWKS(t, &key.PublicKey)

	originListener, err := net.Listen("tcp", "0.0.0.0:0")
	if err != nil {
		t.Fatalf("listen for local JWKS/header-echo server: %v", err)
	}
	originServer := &http.Server{
		ReadHeaderTimeout: 5 * time.Second,
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/jwks" {
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write(jwksJSON)
				return
			}
			headers := map[string]string{}
			for k, v := range r.Header {
				headers[strings.ToLower(k)] = strings.Join(v, ",")
			}
			_ = json.NewEncoder(w).Encode(headers)
		}),
	}
	go func() {
		_ = originServer.Serve(originListener)
	}()
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = originServer.Shutdown(ctx)
	})
	originPort := originListener.Addr().(*net.TCPAddr).Port

	app := types.NamespacedName{Namespace: "demo", Name: "prot"}
	in := wildcardAccessInputs([]string{"protected.example.com"}, app)
	in.CloudflareAccount.Spec.Grants[0].UnprotectedHostnames = []string{"open.example.com"}
	in.Gateway.Spec.Listeners = []gatewayv1.Listener{
		{Name: "protected", Hostname: new(gatewayv1.Hostname("protected.example.com")), Port: 80, Protocol: gatewayv1.HTTPProtocolType},
		{Name: "open", Hostname: new(gatewayv1.Hostname("open.example.com")), Port: 80, Protocol: gatewayv1.HTTPProtocolType},
	}
	port := gatewayv1.PortNumber(8080)
	pathType := gatewayv1.PathMatchPathPrefix
	root := "/"
	spoofFilter := []gatewayv1.HTTPRouteFilter{{
		Type: gatewayv1.HTTPRouteFilterRequestHeaderModifier,
		RequestHeaderModifier: &gatewayv1.HTTPHeaderFilter{
			Set: []gatewayv1.HTTPHeader{
				{Name: "Cf-Access-Authenticated-User-Email", Value: "spoofed@example.com"},
				{Name: "Cf-Access-Custom-Header", Value: "forged"},
				{Name: "X-Safe", Value: "yes"},
			},
		},
	}}
	protSection := gatewayv1.SectionName("protected")
	openSection := gatewayv1.SectionName("open")
	in.HTTPRoutes = []gatewayv1.HTTPRoute{
		{
			ObjectMeta: metav1.ObjectMeta{Name: "prot", Namespace: "demo", Generation: 1, CreationTimestamp: metav1.NewTime(time.Unix(1, 0))},
			Spec: gatewayv1.HTTPRouteSpec{
				CommonRouteSpec: gatewayv1.CommonRouteSpec{ParentRefs: []gatewayv1.ParentReference{{Name: "gateway", SectionName: &protSection}}},
				Hostnames:       []gatewayv1.Hostname{"protected.example.com"},
				Rules: []gatewayv1.HTTPRouteRule{{
					Matches:     []gatewayv1.HTTPRouteMatch{{Path: &gatewayv1.HTTPPathMatch{Type: &pathType, Value: &root}}},
					BackendRefs: []gatewayv1.HTTPBackendRef{{BackendRef: gatewayv1.BackendRef{BackendObjectReference: gatewayv1.BackendObjectReference{Name: "backend", Port: &port}}}},
				}},
			},
		},
		{
			ObjectMeta: metav1.ObjectMeta{Name: "open", Namespace: "demo", Generation: 1, CreationTimestamp: metav1.NewTime(time.Unix(2, 0))},
			Spec: gatewayv1.HTTPRouteSpec{
				CommonRouteSpec: gatewayv1.CommonRouteSpec{ParentRefs: []gatewayv1.ParentReference{{Name: "gateway", SectionName: &openSection}}},
				Hostnames:       []gatewayv1.Hostname{"open.example.com"},
				Rules: []gatewayv1.HTTPRouteRule{{
					Matches:     []gatewayv1.HTTPRouteMatch{{Path: &gatewayv1.HTTPPathMatch{Type: &pathType, Value: &root}}},
					Filters:     spoofFilter,
					BackendRefs: []gatewayv1.HTTPBackendRef{{BackendRef: gatewayv1.BackendRef{BackendObjectReference: gatewayv1.BackendObjectReference{Name: "backend", Port: &port}}}},
				}},
			},
		},
	}
	in.AccessApplications[0].Spec.TargetRefs[0].SectionName = &protSection

	gateway, _ := gatewayapi.Translate(in)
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
		if err := rewriteJWTFilter(listener, uri); err != nil && !strings.Contains(err.Error(), "not found") {
			t.Fatal(err)
		}
	}
	for _, cluster := range bootstrap.StaticResources.Clusters {
		setClusterEndpoint(cluster, "host.docker.internal", originPort)
		if strings.HasPrefix(cluster.Name, "flareway-jwks-") {
			cluster.TransportSocket = nil
		}
	}

	var protPort, openPort int
	for _, domain := range gateway.Domains {
		if domain.ListenerName == "protected" {
			protPort = int(domain.EnvoyPort)
		} else if domain.ListenerName == "open" {
			openPort = int(domain.EnvoyPort)
		}
	}
	envoy := startEnvoy(t, writeBootstrap(t, bootstrap), protPort, openPort)
	token := signJWT(t, key, jwtAudience, time.Now().Add(5*time.Minute))
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	if err := waitForHTTP(ctx, 250*time.Millisecond, func() (int, string, error) {
		return hostRequest(envoy.listenerURLs[protPort], "protected.example.com", token)
	}, http.StatusOK); err != nil {
		t.Fatalf("Envoy protected route not ready: %v\n%s", err, containerLogs(envoy.name))
	}

	req, _ := http.NewRequest(http.MethodGet, envoy.listenerURLs[openPort]+"/", nil)
	req.Host = "open.example.com"
	req.Header.Set("Cf-Access-Authenticated-User-Email", "client-spoof@example.com")
	req.Header.Set("Cf-Access-Jwt-Assertion", "client-forged-jwt")
	status, body, err := doEnvoyRequest(req)
	if err != nil || status != http.StatusOK {
		t.Fatalf("open.example.com status=%d body=%q err=%v", status, body, err)
	}
	var gotHeaders map[string]string
	if err := json.Unmarshal([]byte(body), &gotHeaders); err != nil {
		t.Fatalf("unmarshal echoed headers %q: %v", body, err)
	}
	for k := range gotHeaders {
		if strings.HasPrefix(k, "cf-access-") {
			t.Fatalf("unprotected route leaked %s=%q to upstream: %v", k, gotHeaders[k], gotHeaders)
		}
	}
	if gotHeaders["x-safe"] != "yes" {
		t.Fatalf("unprotected route dropped safe header: %v", gotHeaders)
	}

	// Protected route MUST still forward the validated Access JWT header.
	_, protBody, err := hostRequest(envoy.listenerURLs[protPort], "protected.example.com", token)
	if err != nil {
		t.Fatalf("protected request err: %v", err)
	}
	var protHeaders map[string]string
	if err := json.Unmarshal([]byte(protBody), &protHeaders); err != nil {
		t.Fatalf("unmarshal protected headers %q: %v", protBody, err)
	}
	if protHeaders["cf-access-jwt-assertion"] != token {
		t.Fatalf("protected route stripped Access JWT header: %v", protHeaders)
	}
}

func TestEnvoyQA1B_PublicPathNormalizationBlocksRejectedAndPendingAUDBeforeRoot(t *testing.T) {
	t.Parallel()
	originListener, err := net.Listen("tcp", "0.0.0.0:0")
	if err != nil {
		t.Fatalf("listen for echo origin: %v", err)
	}
	originServer := &http.Server{
		ReadHeaderTimeout: 5 * time.Second,
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write([]byte("ok:" + r.URL.Path))
		}),
	}
	go func() { _ = originServer.Serve(originListener) }()
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = originServer.Shutdown(ctx)
	})
	originPort := originListener.Addr().(*net.TCPAddr).Port

	pathType := gatewayv1.PathMatchPathPrefix
	port := gatewayv1.PortNumber(8080)
	rootPath, adminPath, healthPath := "/", "/admin", "/admin/health"
	adminRule, healthRule := gatewayv1.SectionName("admin"), gatewayv1.SectionName("health")
	privCert := gatewayv1.SecretObjectReference{Name: "private-cert"}

	in := wildcardAccessInputs(nil, types.NamespacedName{Namespace: "demo", Name: "mixed-rej"})
	in.Gateway.Spec.Listeners = []gatewayv1.Listener{
		{
			Name: "https", Hostname: new(gatewayv1.Hostname("*.example.com")), Port: 443, Protocol: gatewayv1.HTTPSProtocolType,
			TLS: &gatewayv1.ListenerTLSConfig{CertificateRefs: []gatewayv1.SecretObjectReference{privCert}},
		},
		{Name: "rej-pub", Hostname: new(gatewayv1.Hostname("rej.example.com")), Port: 80, Protocol: gatewayv1.HTTPProtocolType},
		{Name: "wait-pub", Hostname: new(gatewayv1.Hostname("wait.example.com")), Port: 80, Protocol: gatewayv1.HTTPProtocolType},
	}
	in.Secrets = []corev1.Secret{{
		ObjectMeta: metav1.ObjectMeta{Name: "private-cert", Namespace: "demo"},
		Type:       corev1.SecretTypeTLS,
		Data:       mustTestTLSSecretData(t),
	}}
	in.CloudflareTunnel.Spec.AccountRef = corev1.LocalObjectReference{Name: "account"}
	in.CloudflareTunnel.Spec.Listeners = []v1alpha1.CloudflareTunnelListener{{
		Name: "https", Exposure: v1alpha1.ExposurePrivate, VirtualNetworkRef: &corev1.LocalObjectReference{Name: "vnet"},
	}}
	in.VirtualNetworks = []v1alpha1.VirtualNetwork{{
		ObjectMeta: metav1.ObjectMeta{Name: "vnet", Namespace: "demo"},
		Spec:       v1alpha1.VirtualNetworkSpec{AccountRef: corev1.LocalObjectReference{Name: "account"}},
		Status: v1alpha1.VirtualNetworkStatus{
			VirtualNetworkID: "vnet-1",
			Conditions:       []metav1.Condition{{Type: v1alpha1.PrivateNetworkConditionAccepted, Status: metav1.ConditionTrue}},
		},
	}}
	in.CloudflareAccount.Spec.Grants[0].Exposures = []v1alpha1.Exposure{v1alpha1.ExposurePrivate, v1alpha1.ExposurePublic}
	in.CloudflareAccount.Spec.Grants[0].Hostnames = []string{"*.example.com", "rej.example.com", "wait.example.com"}
	in.CloudflareAccount.Spec.Grants[0].UnprotectedHostnames = []string{"rej.example.com", "wait.example.com"}

	in.HTTPRoutes = []gatewayv1.HTTPRoute{
		{
			ObjectMeta: metav1.ObjectMeta{Name: "priv-route", Namespace: "demo", Generation: 1, CreationTimestamp: metav1.NewTime(time.Unix(1, 0))},
			Spec: gatewayv1.HTTPRouteSpec{
				CommonRouteSpec: gatewayv1.CommonRouteSpec{ParentRefs: []gatewayv1.ParentReference{{Name: "gateway", SectionName: new(gatewayv1.SectionName("https"))}}},
				Hostnames:       []gatewayv1.Hostname{"priv.example.com"},
				Rules: []gatewayv1.HTTPRouteRule{{
					Matches:     []gatewayv1.HTTPRouteMatch{{Path: &gatewayv1.HTTPPathMatch{Type: &pathType, Value: &rootPath}}},
					BackendRefs: []gatewayv1.HTTPBackendRef{{BackendRef: gatewayv1.BackendRef{BackendObjectReference: gatewayv1.BackendObjectReference{Name: "backend", Port: &port}}}},
				}},
			},
		},
		{
			ObjectMeta: metav1.ObjectMeta{Name: "rej-route", Namespace: "demo", Generation: 1, CreationTimestamp: metav1.NewTime(time.Unix(2, 0))},
			Spec: gatewayv1.HTTPRouteSpec{
				CommonRouteSpec: gatewayv1.CommonRouteSpec{ParentRefs: []gatewayv1.ParentReference{{Name: "gateway", SectionName: new(gatewayv1.SectionName("rej-pub"))}}},
				Hostnames:       []gatewayv1.Hostname{"rej.example.com"},
				Rules: []gatewayv1.HTTPRouteRule{
					{
						Name:        &adminRule,
						Matches:     []gatewayv1.HTTPRouteMatch{{Path: &gatewayv1.HTTPPathMatch{Type: &pathType, Value: &adminPath}}},
						BackendRefs: []gatewayv1.HTTPBackendRef{{BackendRef: gatewayv1.BackendRef{BackendObjectReference: gatewayv1.BackendObjectReference{Name: "backend", Port: &port}}}},
					},
					{
						Matches:     []gatewayv1.HTTPRouteMatch{{Path: &gatewayv1.HTTPPathMatch{Type: &pathType, Value: &rootPath}}},
						BackendRefs: []gatewayv1.HTTPBackendRef{{BackendRef: gatewayv1.BackendRef{BackendObjectReference: gatewayv1.BackendObjectReference{Name: "backend", Port: &port}}}},
					},
				},
			},
		},
		{
			ObjectMeta: metav1.ObjectMeta{Name: "wait-route", Namespace: "demo", Generation: 1, CreationTimestamp: metav1.NewTime(time.Unix(3, 0))},
			Spec: gatewayv1.HTTPRouteSpec{
				CommonRouteSpec: gatewayv1.CommonRouteSpec{ParentRefs: []gatewayv1.ParentReference{{Name: "gateway", SectionName: new(gatewayv1.SectionName("wait-pub"))}}},
				Hostnames:       []gatewayv1.Hostname{"wait.example.com"},
				Rules: []gatewayv1.HTTPRouteRule{
					{
						Name:        &adminRule,
						Matches:     []gatewayv1.HTTPRouteMatch{{Path: &gatewayv1.HTTPPathMatch{Type: &pathType, Value: &adminPath}}},
						BackendRefs: []gatewayv1.HTTPBackendRef{{BackendRef: gatewayv1.BackendRef{BackendObjectReference: gatewayv1.BackendObjectReference{Name: "backend", Port: &port}}}},
					},
					{
						Name:        &healthRule,
						Matches:     []gatewayv1.HTTPRouteMatch{{Path: &gatewayv1.HTTPPathMatch{Type: &pathType, Value: &healthPath}}},
						BackendRefs: []gatewayv1.HTTPBackendRef{{BackendRef: gatewayv1.BackendRef{BackendObjectReference: gatewayv1.BackendObjectReference{Name: "backend", Port: &port}}}},
					},
				},
			},
		},
	}

	// Rejected mixed-target app scoping /admin across rej-pub's broad "/" route;
	// Accepted pending-AUD app protecting /admin on wait-pub while /admin/health stays carved out.
	in.AccessApplications = []v1alpha1.AccessApplication{
		{
			ObjectMeta: metav1.ObjectMeta{Name: "mixed-rej", Namespace: "demo", UID: types.UID("mixed-rej-uid"), CreationTimestamp: metav1.NewTime(time.Unix(10, 0))},
			Spec: v1alpha1.AccessApplicationSpec{
				AccountRef: corev1.LocalObjectReference{Name: "account"},
				Type:       v1alpha1.AccessApplicationTypeSelfHosted,
				SelfHosted: &v1alpha1.AccessSelfHostedApplicationSpec{},
				PathScope:  &v1alpha1.AccessTargetPath{Type: gatewayv1.PathMatchPathPrefix, Value: "/admin"},
				TargetRefs: []gatewayv1.LocalPolicyTargetReferenceWithSectionName{
					{LocalPolicyTargetReference: gatewayv1.LocalPolicyTargetReference{Group: gatewayv1.GroupName, Kind: "HTTPRoute", Name: "priv-route"}},
					{
						LocalPolicyTargetReference: gatewayv1.LocalPolicyTargetReference{Group: gatewayv1.GroupName, Kind: "HTTPRoute", Name: "rej-route"},
						SectionName:                &adminRule,
					},
				},
				OriginJWT: v1alpha1.AccessOriginJWTSpec{Mode: v1alpha1.AccessOriginJWTModeRequired, AssumeGatewayTLSDecryption: true},
			},
		},
		{
			ObjectMeta: metav1.ObjectMeta{Name: "wait-app", Namespace: "demo", UID: types.UID("wait-app-uid"), CreationTimestamp: metav1.NewTime(time.Unix(11, 0))},
			Spec: v1alpha1.AccessApplicationSpec{
				AccountRef: corev1.LocalObjectReference{Name: "account"},
				Type:       v1alpha1.AccessApplicationTypeSelfHosted,
				SelfHosted: &v1alpha1.AccessSelfHostedApplicationSpec{},
				TargetRefs: []gatewayv1.LocalPolicyTargetReferenceWithSectionName{{
					LocalPolicyTargetReference: gatewayv1.LocalPolicyTargetReference{Group: gatewayv1.GroupName, Kind: "HTTPRoute", Name: "wait-route"},
					SectionName:                &adminRule,
				}},
				OriginJWT: v1alpha1.AccessOriginJWTSpec{Mode: v1alpha1.AccessOriginJWTModeRequired, AssumeGatewayTLSDecryption: true},
			},
		},
	}
	in.AUDSecrets = map[types.NamespacedName]gatewayapi.AUDSecret{
		{Namespace: "demo", Name: "mixed-rej"}: {AUD: jwtAudience, ApplicationID: "app-mixed", Ready: true},
	}

	gateway, statuses := gatewayapi.Translate(in)
	if st := statuses.AccessApplications[types.NamespacedName{Namespace: "demo", Name: "mixed-rej"}]; st.Accepted {
		t.Fatalf("expected mixed-rej to be rejected, got %#v", st)
	}
	if st := statuses.AccessApplications[types.NamespacedName{Namespace: "demo", Name: "wait-app"}]; !st.Accepted {
		t.Fatalf("expected wait-app to be accepted, got %#v", st)
	}
	snapshot, err := translator.Build(gateway, nil)
	if err != nil {
		t.Fatalf("translator.Build failed: %v", err)
	}
	bootstrap, err := staticBootstrap(snapshot)
	if err != nil {
		t.Fatalf("staticBootstrap: %v", err)
	}
	for _, listener := range bootstrap.StaticResources.Listeners {
		listener.GetAddress().GetSocketAddress().Address = "0.0.0.0"
	}
	for _, cluster := range bootstrap.StaticResources.Clusters {
		setClusterEndpoint(cluster, "host.docker.internal", originPort)
	}

	var rejPort, waitPort int
	for _, d := range gateway.Domains {
		if d.Guard == ir.GuardUnprotected && len(d.VirtualHosts) > 0 {
			switch d.VirtualHosts[0].Hostname {
			case "rej.example.com":
				rejPort = int(d.EnvoyPort)
			case "wait.example.com":
				waitPort = int(d.EnvoyPort)
			}
		}
	}
	if rejPort == 0 || waitPort == 0 {
		t.Fatalf("expected unprotected Envoy ports for rej (%d) and wait (%d)", rejPort, waitPort)
	}

	envoy := startEnvoy(t, writeBootstrap(t, bootstrap), rejPort, waitPort)
	reqPath := func(port int, host, path string) (int, string, error) {
		req, err := http.NewRequest(http.MethodGet, envoy.listenerURLs[port]+path, nil)
		if err != nil {
			return 0, "", err
		}
		req.Host = host
		return doEnvoyRequest(req)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	if err := waitForHTTP(ctx, 250*time.Millisecond, func() (int, string, error) {
		return reqPath(rejPort, "rej.example.com", "/open")
	}, http.StatusOK); err != nil {
		t.Fatalf("Envoy did not become ready: %v\n%s", err, containerLogs(envoy.name))
	}

	for _, blocked := range []string{"/admin", "/admin/secret", "/admin/../admin/secret", "/admin//secret"} {
		if st, body, err := reqPath(rejPort, "rej.example.com", blocked); err != nil || st != http.StatusForbidden {
			t.Fatalf("rej.example.com %s = %d %q err=%v, want 403", blocked, st, body, err)
		}
	}
	if st, body, err := reqPath(rejPort, "rej.example.com", "/open"); err != nil || st != http.StatusOK || body != "ok:/open" {
		t.Fatalf("rej.example.com /open = %d %q err=%v, want 200 ok:/open", st, body, err)
	}

	if st, body, err := reqPath(waitPort, "wait.example.com", "/admin/health"); err != nil || st != http.StatusOK || body != "ok:/admin/health" {
		t.Fatalf("wait.example.com /admin/health = %d %q err=%v, want 200 ok:/admin/health", st, body, err)
	}
	for _, blocked := range []string{"/admin", "/admin/secret", "/admin/../admin/secret", "/admin//secret", "/admin/health/../secret"} {
		if st, body, err := reqPath(waitPort, "wait.example.com", blocked); err != nil || st != http.StatusForbidden {
			t.Fatalf("wait.example.com %s = %d %q err=%v, want 403", blocked, st, body, err)
		}
	}
}

func mustTestTLSSecretData(t *testing.T) map[string][]byte {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate ECDSA key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		DNSNames:     []string{"*.example.com"},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("create self-signed cert: %v", err)
	}
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		t.Fatalf("marshal EC key: %v", err)
	}
	return map[string][]byte{
		corev1.TLSCertKey:       pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		corev1.TLSPrivateKeyKey: pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}),
	}
}

func TestEnvoyQA1B_WildcardLongerPathDoesNotBeatExactHostWhenAccessDeniedInjected(t *testing.T) {
	t.Parallel()
	startTagServer := func(tag string) int {
		ln, err := net.Listen("tcp", "0.0.0.0:0")
		if err != nil {
			t.Fatalf("listen %s: %v", tag, err)
		}
		srv := &http.Server{
			ReadHeaderTimeout: 5 * time.Second,
			Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				_, _ = w.Write([]byte(tag + ":" + r.URL.Path))
			}),
		}
		go func() { _ = srv.Serve(ln) }()
		t.Cleanup(func() {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			_ = srv.Shutdown(ctx)
		})
		return ln.Addr().(*net.TCPAddr).Port
	}
	exactOriginPort := startTagServer("exact")
	wildOriginPort := startTagServer("wild")

	pathType := gatewayv1.PathMatchPathPrefix
	port := gatewayv1.PortNumber(8080)
	adminPath, healthPath, openPath, specialPath := "/admin", "/admin/health", "/open", "/open/special"
	adminRule, healthRule, openRule := gatewayv1.SectionName("admin"), gatewayv1.SectionName("health"), gatewayv1.SectionName("open")

	in := wildcardAccessInputs(nil, types.NamespacedName{Namespace: "demo", Name: "wait-admin"})
	in.Gateway.Spec.Listeners = []gatewayv1.Listener{{
		Name: "web", Hostname: new(gatewayv1.Hostname("app.example.com")), Port: 80, Protocol: gatewayv1.HTTPProtocolType,
	}}
	in.CloudflareAccount.Spec.Grants[0].Hostnames = []string{"app.example.com"}
	in.CloudflareAccount.Spec.Grants[0].UnprotectedHostnames = []string{"app.example.com"}
	in.Services = []corev1.Service{
		{ObjectMeta: metav1.ObjectMeta{Name: "backend-exact", Namespace: "demo"}, Spec: corev1.ServiceSpec{Ports: []corev1.ServicePort{{Name: "http", Port: 8080}}}},
		{ObjectMeta: metav1.ObjectMeta{Name: "backend-wild", Namespace: "demo"}, Spec: corev1.ServiceSpec{Ports: []corev1.ServicePort{{Name: "http", Port: 8080}}}},
	}
	in.HTTPRoutes = []gatewayv1.HTTPRoute{
		{
			ObjectMeta: metav1.ObjectMeta{Name: "exact-app", Namespace: "demo", Generation: 1, CreationTimestamp: metav1.NewTime(time.Unix(1, 0))},
			Spec: gatewayv1.HTTPRouteSpec{
				CommonRouteSpec: gatewayv1.CommonRouteSpec{ParentRefs: []gatewayv1.ParentReference{{Name: "gateway"}}},
				Hostnames:       []gatewayv1.Hostname{"app.example.com"},
				Rules: []gatewayv1.HTTPRouteRule{
					{
						Name:        &adminRule,
						Matches:     []gatewayv1.HTTPRouteMatch{{Path: &gatewayv1.HTTPPathMatch{Type: &pathType, Value: &adminPath}}},
						BackendRefs: []gatewayv1.HTTPBackendRef{{BackendRef: gatewayv1.BackendRef{BackendObjectReference: gatewayv1.BackendObjectReference{Name: "backend-exact", Port: &port}}}},
					},
					{
						Name:        &healthRule,
						Matches:     []gatewayv1.HTTPRouteMatch{{Path: &gatewayv1.HTTPPathMatch{Type: &pathType, Value: &healthPath}}},
						BackendRefs: []gatewayv1.HTTPBackendRef{{BackendRef: gatewayv1.BackendRef{BackendObjectReference: gatewayv1.BackendObjectReference{Name: "backend-exact", Port: &port}}}},
					},
					{
						Name:        &openRule,
						Matches:     []gatewayv1.HTTPRouteMatch{{Path: &gatewayv1.HTTPPathMatch{Type: &pathType, Value: &openPath}}},
						BackendRefs: []gatewayv1.HTTPBackendRef{{BackendRef: gatewayv1.BackendRef{BackendObjectReference: gatewayv1.BackendObjectReference{Name: "backend-exact", Port: &port}}}},
					},
				},
			},
		},
		{
			ObjectMeta: metav1.ObjectMeta{Name: "wild-app", Namespace: "demo", Generation: 1, CreationTimestamp: metav1.NewTime(time.Unix(2, 0))},
			Spec: gatewayv1.HTTPRouteSpec{
				CommonRouteSpec: gatewayv1.CommonRouteSpec{ParentRefs: []gatewayv1.ParentReference{{Name: "gateway"}}},
				Hostnames:       []gatewayv1.Hostname{"*.example.com"},
				Rules: []gatewayv1.HTTPRouteRule{{
					Matches:     []gatewayv1.HTTPRouteMatch{{Path: &gatewayv1.HTTPPathMatch{Type: &pathType, Value: &specialPath}}},
					BackendRefs: []gatewayv1.HTTPBackendRef{{BackendRef: gatewayv1.BackendRef{BackendObjectReference: gatewayv1.BackendObjectReference{Name: "backend-wild", Port: &port}}}},
				}},
			},
		},
	}
	in.AccessApplications = []v1alpha1.AccessApplication{{
		ObjectMeta: metav1.ObjectMeta{Name: "wait-admin", Namespace: "demo", UID: types.UID("wait-admin-uid"), CreationTimestamp: metav1.NewTime(time.Unix(10, 0))},
		Spec: v1alpha1.AccessApplicationSpec{
			AccountRef: corev1.LocalObjectReference{Name: "account"},
			Type:       v1alpha1.AccessApplicationTypeSelfHosted,
			SelfHosted: &v1alpha1.AccessSelfHostedApplicationSpec{},
			TargetRefs: []gatewayv1.LocalPolicyTargetReferenceWithSectionName{{
				LocalPolicyTargetReference: gatewayv1.LocalPolicyTargetReference{Group: gatewayv1.GroupName, Kind: "HTTPRoute", Name: "exact-app"},
				SectionName:                &adminRule,
			}},
			OriginJWT: v1alpha1.AccessOriginJWTSpec{Mode: v1alpha1.AccessOriginJWTModeRequired},
		},
	}}
	in.AUDSecrets = nil

	gateway, _ := gatewayapi.Translate(in)
	snapshot, err := translator.Build(gateway, nil)
	if err != nil {
		t.Fatalf("translator.Build failed: %v", err)
	}
	bootstrap, err := staticBootstrap(snapshot)
	if err != nil {
		t.Fatalf("staticBootstrap: %v", err)
	}
	for _, listener := range bootstrap.StaticResources.Listeners {
		listener.GetAddress().GetSocketAddress().Address = "0.0.0.0"
	}
	for _, cluster := range bootstrap.StaticResources.Clusters {
		if strings.Contains(cluster.Name, "backend-wild") {
			setClusterEndpoint(cluster, "host.docker.internal", wildOriginPort)
		} else {
			setClusterEndpoint(cluster, "host.docker.internal", exactOriginPort)
		}
	}

	var pubPort int
	for _, d := range gateway.Domains {
		if d.Guard == ir.GuardUnprotected && len(d.VirtualHosts) > 0 && d.VirtualHosts[0].Hostname == "app.example.com" {
			pubPort = int(d.EnvoyPort)
			break
		}
	}
	if pubPort == 0 {
		t.Fatalf("missing unprotected Envoy port for app.example.com: %#v", gateway.Domains)
	}

	envoy := startEnvoy(t, writeBootstrap(t, bootstrap), pubPort)
	reqPath := func(path string) (int, string, error) {
		req, err := http.NewRequest(http.MethodGet, envoy.listenerURLs[pubPort]+path, nil)
		if err != nil {
			return 0, "", err
		}
		req.Host = "app.example.com"
		return doEnvoyRequest(req)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	if err := waitForHTTP(ctx, 250*time.Millisecond, func() (int, string, error) {
		return reqPath("/admin/health")
	}, http.StatusOK); err != nil {
		t.Fatalf("Envoy did not become ready: %v\n%s", err, containerLogs(envoy.name))
	}

	if st, body, err := reqPath("/open/special"); err != nil || st != http.StatusOK || body != "exact:/open/special" {
		t.Fatalf("app.example.com /open/special = %d %q err=%v, want 200 exact:/open/special", st, body, err)
	}
	if st, body, err := reqPath("/admin/health"); err != nil || st != http.StatusOK || body != "exact:/admin/health" {
		t.Fatalf("app.example.com /admin/health = %d %q err=%v, want 200 exact:/admin/health", st, body, err)
	}
	for _, blocked := range []string{"/admin", "/admin/../admin/secret", "/admin//secret"} {
		if st, body, err := reqPath(blocked); err != nil || st != http.StatusForbidden {
			t.Fatalf("app.example.com %s = %d %q err=%v, want 403", blocked, st, body, err)
		}
	}
}

func TestEnvoyQA1B_WaitingAUDExactDoesNotShadowWildcardApprovedCarveOut(t *testing.T) {
	t.Parallel()
	startTagServer := func(tag string) int {
		ln, err := net.Listen("tcp", "0.0.0.0:0")
		if err != nil {
			t.Fatalf("listen %s: %v", tag, err)
		}
		srv := &http.Server{
			ReadHeaderTimeout: 5 * time.Second,
			Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				_, _ = w.Write([]byte(tag + ":" + r.URL.Path))
			}),
		}
		go func() { _ = srv.Serve(ln) }()
		t.Cleanup(func() {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			_ = srv.Shutdown(ctx)
		})
		return ln.Addr().(*net.TCPAddr).Port
	}
	exactOriginPort := startTagServer("exact")
	wildOriginPort := startTagServer("wild")

	pathType := gatewayv1.PathMatchPathPrefix
	port := gatewayv1.PortNumber(8080)
	adminPath, healthPath, openPath, specialPath := "/admin", "/admin/health", "/open", "/open/special"
	adminRule, healthRule, openRule := gatewayv1.SectionName("admin"), gatewayv1.SectionName("health"), gatewayv1.SectionName("open")

	in := wildcardAccessInputs(nil, types.NamespacedName{Namespace: "demo", Name: "wait-admin"})
	in.Gateway.Spec.Listeners = []gatewayv1.Listener{{
		Name: "web", Hostname: new(gatewayv1.Hostname("app.example.com")), Port: 80, Protocol: gatewayv1.HTTPProtocolType,
	}}
	in.CloudflareAccount.Spec.Grants[0].Hostnames = []string{"app.example.com"}
	in.CloudflareAccount.Spec.Grants[0].UnprotectedHostnames = []string{"app.example.com"}
	in.Services = []corev1.Service{
		{ObjectMeta: metav1.ObjectMeta{Name: "backend-exact", Namespace: "demo"}, Spec: corev1.ServiceSpec{Ports: []corev1.ServicePort{{Name: "http", Port: 8080}}}},
		{ObjectMeta: metav1.ObjectMeta{Name: "backend-wild", Namespace: "demo"}, Spec: corev1.ServiceSpec{Ports: []corev1.ServicePort{{Name: "http", Port: 8080}}}},
	}
	in.HTTPRoutes = []gatewayv1.HTTPRoute{
		{
			ObjectMeta: metav1.ObjectMeta{Name: "exact-app", Namespace: "demo", Generation: 1, CreationTimestamp: metav1.NewTime(time.Unix(1, 0))},
			Spec: gatewayv1.HTTPRouteSpec{
				CommonRouteSpec: gatewayv1.CommonRouteSpec{ParentRefs: []gatewayv1.ParentReference{{Name: "gateway"}}},
				Hostnames:       []gatewayv1.Hostname{"app.example.com"},
				Rules: []gatewayv1.HTTPRouteRule{
					{
						Name:        &adminRule,
						Matches:     []gatewayv1.HTTPRouteMatch{{Path: &gatewayv1.HTTPPathMatch{Type: &pathType, Value: &adminPath}}},
						BackendRefs: []gatewayv1.HTTPBackendRef{{BackendRef: gatewayv1.BackendRef{BackendObjectReference: gatewayv1.BackendObjectReference{Name: "backend-exact", Port: &port}}}},
					},
					{
						Name:        &openRule,
						Matches:     []gatewayv1.HTTPRouteMatch{{Path: &gatewayv1.HTTPPathMatch{Type: &pathType, Value: &openPath}}},
						BackendRefs: []gatewayv1.HTTPBackendRef{{BackendRef: gatewayv1.BackendRef{BackendObjectReference: gatewayv1.BackendObjectReference{Name: "backend-exact", Port: &port}}}},
					},
				},
			},
		},
		{
			ObjectMeta: metav1.ObjectMeta{Name: "wild-app", Namespace: "demo", Generation: 1, CreationTimestamp: metav1.NewTime(time.Unix(2, 0))},
			Spec: gatewayv1.HTTPRouteSpec{
				CommonRouteSpec: gatewayv1.CommonRouteSpec{ParentRefs: []gatewayv1.ParentReference{{Name: "gateway"}}},
				Hostnames:       []gatewayv1.Hostname{"*.example.com"},
				Rules: []gatewayv1.HTTPRouteRule{
					{
						Name:        &healthRule,
						Matches:     []gatewayv1.HTTPRouteMatch{{Path: &gatewayv1.HTTPPathMatch{Type: &pathType, Value: &healthPath}}},
						BackendRefs: []gatewayv1.HTTPBackendRef{{BackendRef: gatewayv1.BackendRef{BackendObjectReference: gatewayv1.BackendObjectReference{Name: "backend-wild", Port: &port}}}},
					},
					{
						Matches:     []gatewayv1.HTTPRouteMatch{{Path: &gatewayv1.HTTPPathMatch{Type: &pathType, Value: &specialPath}}},
						BackendRefs: []gatewayv1.HTTPBackendRef{{BackendRef: gatewayv1.BackendRef{BackendObjectReference: gatewayv1.BackendObjectReference{Name: "backend-wild", Port: &port}}}},
					},
				},
			},
		},
	}
	in.AccessApplications = []v1alpha1.AccessApplication{{
		ObjectMeta: metav1.ObjectMeta{Name: "wait-admin", Namespace: "demo", UID: types.UID("wait-admin-uid"), CreationTimestamp: metav1.NewTime(time.Unix(10, 0))},
		Spec: v1alpha1.AccessApplicationSpec{
			AccountRef: corev1.LocalObjectReference{Name: "account"},
			Type:       v1alpha1.AccessApplicationTypeSelfHosted,
			SelfHosted: &v1alpha1.AccessSelfHostedApplicationSpec{},
			TargetRefs: []gatewayv1.LocalPolicyTargetReferenceWithSectionName{{
				LocalPolicyTargetReference: gatewayv1.LocalPolicyTargetReference{Group: gatewayv1.GroupName, Kind: "HTTPRoute", Name: "exact-app"},
				SectionName:                &adminRule,
			}},
			OriginJWT: v1alpha1.AccessOriginJWTSpec{Mode: v1alpha1.AccessOriginJWTModeRequired},
		},
	}}
	in.AUDSecrets = nil

	gateway, _ := gatewayapi.Translate(in)
	snapshot, err := translator.Build(gateway, nil)
	if err != nil {
		t.Fatalf("translator.Build failed: %v", err)
	}
	bootstrap, err := staticBootstrap(snapshot)
	if err != nil {
		t.Fatalf("staticBootstrap: %v", err)
	}
	for _, listener := range bootstrap.StaticResources.Listeners {
		listener.GetAddress().GetSocketAddress().Address = "0.0.0.0"
	}
	for _, cluster := range bootstrap.StaticResources.Clusters {
		if strings.Contains(cluster.Name, "backend-wild") {
			setClusterEndpoint(cluster, "host.docker.internal", wildOriginPort)
		} else {
			setClusterEndpoint(cluster, "host.docker.internal", exactOriginPort)
		}
	}

	var pubPort int
	for _, d := range gateway.Domains {
		if d.Guard == ir.GuardUnprotected && len(d.VirtualHosts) > 0 && d.VirtualHosts[0].Hostname == "app.example.com" {
			pubPort = int(d.EnvoyPort)
			break
		}
	}
	if pubPort == 0 {
		t.Fatalf("missing unprotected Envoy port for app.example.com: %#v", gateway.Domains)
	}

	envoy := startEnvoy(t, writeBootstrap(t, bootstrap), pubPort)
	reqPath := func(path string) (int, string, error) {
		req, err := http.NewRequest(http.MethodGet, envoy.listenerURLs[pubPort]+path, nil)
		if err != nil {
			return 0, "", err
		}
		req.Host = "app.example.com"
		return doEnvoyRequest(req)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	if err := waitForHTTP(ctx, 250*time.Millisecond, func() (int, string, error) {
		return reqPath("/open")
	}, http.StatusOK); err != nil {
		t.Fatalf("Envoy did not become ready: %v\n%s", err, containerLogs(envoy.name))
	}

	if st, body, err := reqPath("/admin/health"); err != nil || st != http.StatusOK || body != "wild:/admin/health" {
		t.Fatalf("app.example.com /admin/health = %d %q err=%v, want 200 wild:/admin/health", st, body, err)
	}
	if st, body, err := reqPath("/open/special"); err != nil || st != http.StatusOK || body != "exact:/open/special" {
		t.Fatalf("app.example.com /open/special = %d %q err=%v, want 200 exact:/open/special", st, body, err)
	}
	for _, blocked := range []string{"/admin", "/admin/../admin/secret", "/admin//secret", "/admin/health/../secret"} {
		if st, body, err := reqPath(blocked); err != nil || st != http.StatusForbidden {
			t.Fatalf("app.example.com %s = %d %q err=%v, want 403", blocked, st, body, err)
		}
	}
}
