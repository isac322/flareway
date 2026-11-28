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
	"crypto/tls"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/cloudflare/cloudflare-go/v7/zero_trust"
	clusterv3 "github.com/envoyproxy/go-control-plane/envoy/config/cluster/v3"
	listenerv3 "github.com/envoyproxy/go-control-plane/envoy/config/listener/v3"
	typesv3 "github.com/envoyproxy/go-control-plane/pkg/cache/types"
	cachev3 "github.com/envoyproxy/go-control-plane/pkg/cache/v3"
	resourcev3 "github.com/envoyproxy/go-control-plane/pkg/resource/v3"
	"google.golang.org/protobuf/proto"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"

	v1alpha1 "github.com/isac322/flareway/api/v1alpha1"
	"github.com/isac322/flareway/internal/cloudflared"
	"github.com/isac322/flareway/internal/dataplane"
	"github.com/isac322/flareway/internal/gatewayapi"
	"github.com/isac322/flareway/internal/ir"
	"github.com/isac322/flareway/internal/xds/bootstrap"
	"github.com/isac322/flareway/internal/xds/pki"
	xdsserver "github.com/isac322/flareway/internal/xds/server"
	"github.com/isac322/flareway/internal/xds/translator"
)

// QA-1A-1 & QA-1A-2: A Public wildcard listener with two hosts having
// AccessApplications on /admin and unprotected carve-outs (/health, /status)
// allocates distinct loopback ports for web-public and protected domains rather
// than copying base.EnvoyPort (avoiding bindCollisionError in translator.Build),
// matches cloudflared ingress rules in order, strips cf-access-* headers on
// carve-out paths, and rejects unauthenticated or non-carve-out paths.
func TestEnvoyPublicWildcardCarveOutDoesNotCollideWithBasePort(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate RSA key: %v", err)
	}
	echoPort := startHeaderEchoOrigin(t, mustJWKS(t, &key.PublicKey))

	app1Key := types.NamespacedName{Namespace: "demo", Name: "admin-1"}
	app2Key := types.NamespacedName{Namespace: "demo", Name: "admin-2"}
	in := wildcardAccessInputs([]string{"app1.example.com", "app2.example.com"}, app1Key)
	in.CloudflareAccount.Spec.Grants[0].UnprotectedHostnames = []string{"app1.example.com", "app2.example.com"}

	pathType := gatewayv1.PathMatchPathPrefix
	adminRule := gatewayv1.SectionName("admin")
	healthRule := gatewayv1.SectionName("health")
	statusRule := gatewayv1.SectionName("status")
	port := gatewayv1.PortNumber(8080)
	in.HTTPRoutes = []gatewayv1.HTTPRoute{
		{
			ObjectMeta: metav1.ObjectMeta{Name: "app1", Namespace: app1Key.Namespace, Generation: 1, CreationTimestamp: metav1.NewTime(time.Unix(1, 0))},
			Spec: gatewayv1.HTTPRouteSpec{
				CommonRouteSpec: gatewayv1.CommonRouteSpec{ParentRefs: []gatewayv1.ParentReference{{Name: "gateway"}}},
				Hostnames:       []gatewayv1.Hostname{"app1.example.com"},
				Rules: []gatewayv1.HTTPRouteRule{
					{
						Name:        &adminRule,
						Matches:     []gatewayv1.HTTPRouteMatch{{Path: &gatewayv1.HTTPPathMatch{Type: &pathType, Value: new("/admin")}}},
						BackendRefs: []gatewayv1.HTTPBackendRef{{BackendRef: gatewayv1.BackendRef{BackendObjectReference: gatewayv1.BackendObjectReference{Name: "backend", Port: &port}}}},
					},
					{
						Name:        &healthRule,
						Matches:     []gatewayv1.HTTPRouteMatch{{Path: &gatewayv1.HTTPPathMatch{Type: &pathType, Value: new("/health")}}},
						BackendRefs: []gatewayv1.HTTPBackendRef{{BackendRef: gatewayv1.BackendRef{BackendObjectReference: gatewayv1.BackendObjectReference{Name: "backend", Port: &port}}}},
					},
				},
			},
		},
		{
			ObjectMeta: metav1.ObjectMeta{Name: "app2", Namespace: app2Key.Namespace, Generation: 2, CreationTimestamp: metav1.NewTime(time.Unix(2, 0))},
			Spec: gatewayv1.HTTPRouteSpec{
				CommonRouteSpec: gatewayv1.CommonRouteSpec{ParentRefs: []gatewayv1.ParentReference{{Name: "gateway"}}},
				Hostnames:       []gatewayv1.Hostname{"app2.example.com"},
				Rules: []gatewayv1.HTTPRouteRule{
					{
						Name:        &adminRule,
						Matches:     []gatewayv1.HTTPRouteMatch{{Path: &gatewayv1.HTTPPathMatch{Type: &pathType, Value: new("/admin")}}},
						BackendRefs: []gatewayv1.HTTPBackendRef{{BackendRef: gatewayv1.BackendRef{BackendObjectReference: gatewayv1.BackendObjectReference{Name: "backend", Port: &port}}}},
					},
					{
						Name:        &statusRule,
						Matches:     []gatewayv1.HTTPRouteMatch{{Path: &gatewayv1.HTTPPathMatch{Type: &pathType, Value: new("/status")}}},
						BackendRefs: []gatewayv1.HTTPBackendRef{{BackendRef: gatewayv1.BackendRef{BackendObjectReference: gatewayv1.BackendObjectReference{Name: "backend", Port: &port}}}},
					},
				},
			},
		},
	}
	app1 := in.AccessApplications[0]
	app1.Spec.TargetRefs = []gatewayv1.LocalPolicyTargetReferenceWithSectionName{{
		LocalPolicyTargetReference: gatewayv1.LocalPolicyTargetReference{Group: gatewayv1.GroupName, Kind: "HTTPRoute", Name: "app1"},
		SectionName:                &adminRule,
	}}
	app2 := *app1.DeepCopy()
	app2.Name = app2Key.Name
	app2.UID = types.UID("app2-uid")
	app2.CreationTimestamp = metav1.NewTime(time.Unix(20, 0))
	app2.Spec.TargetRefs = []gatewayv1.LocalPolicyTargetReferenceWithSectionName{{
		LocalPolicyTargetReference: gatewayv1.LocalPolicyTargetReference{Group: gatewayv1.GroupName, Kind: "HTTPRoute", Name: "app2"},
		SectionName:                &adminRule,
	}}
	in.AccessApplications = []v1alpha1.AccessApplication{app1, app2}
	in.AUDSecrets[app2Key] = in.AUDSecrets[app1Key]

	gw, statuses := gatewayapi.Translate(in)
	for _, key := range []types.NamespacedName{app1Key, app2Key} {
		if !statuses.AccessApplications[key].Accepted {
			t.Fatalf("AccessApplication %s rejected: %#v", key, statuses.AccessApplications[key])
		}
	}
	var basePort, protected1Port, protected2Port int
	publicPorts := map[string]int{}
	for _, domain := range gw.Domains {
		switch {
		case domain.Name == "preview":
			basePort = int(domain.EnvoyPort)
		case domain.Guard == ir.GuardUnprotected && !domain.Protected && len(domain.VirtualHosts) > 0:
			publicPorts[domain.VirtualHosts[0].Hostname] = int(domain.EnvoyPort)
		case domain.AccessApplication == app1Key.String():
			protected1Port = int(domain.EnvoyPort)
		case domain.AccessApplication == app2Key.String():
			protected2Port = int(domain.EnvoyPort)
		}
	}
	public1Port := publicPorts["app1.example.com"]
	public2Port := publicPorts["app2.example.com"]
	if basePort == 0 || public1Port == 0 || public2Port == 0 || protected1Port == 0 || protected2Port == 0 {
		t.Fatalf("missing expected domains: %#v", gw.Domains)
	}
	ports := []int{basePort, public1Port, public2Port, protected1Port, protected2Port}
	slices.Sort(ports)
	if len(slices.Compact(ports)) != 5 {
		t.Fatalf("ports must all be distinct: base=%d pub1=%d pub2=%d prot1=%d prot2=%d", basePort, public1Port, public2Port, protected1Port, protected2Port)
	}

	// Verify compiled cloudflared first-matching ingress rules route each host/path
	// to its exact intended Envoy port or 403 block.
	if gw.Cloudflare == nil {
		gw.Cloudflare = &ir.Cloudflare{AccountID: in.CloudflareAccount.Spec.AccountID}
	}
	cfParams, _, err := cloudflared.Compile(gw)
	if err != nil {
		t.Fatalf("cloudflared.Compile failed: %v", err)
	}
	if got := firstMatchingIngressService(t, cfParams, "app1.example.com", "/admin"); got != fmt.Sprintf("http://127.0.0.1:%d", protected1Port) {
		t.Fatalf("app1 /admin ingress = %s, want protected1Port %d", got, protected1Port)
	}
	if got := firstMatchingIngressService(t, cfParams, "app1.example.com", "/health"); got != fmt.Sprintf("http://127.0.0.1:%d", public1Port) {
		t.Fatalf("app1 /health ingress = %s, want public1Port %d", got, public1Port)
	}
	if got := firstMatchingIngressService(t, cfParams, "app2.example.com", "/admin"); got != fmt.Sprintf("http://127.0.0.1:%d", protected2Port) {
		t.Fatalf("app2 /admin ingress = %s, want protected2Port %d", got, protected2Port)
	}
	if got := firstMatchingIngressService(t, cfParams, "app2.example.com", "/status"); got != fmt.Sprintf("http://127.0.0.1:%d", public2Port) {
		t.Fatalf("app2 /status ingress = %s, want public2Port %d", got, public2Port)
	}
	if got := firstMatchingIngressService(t, cfParams, "app1.example.com", "/other"); got != "http_status:403" {
		t.Fatalf("app1 /other ingress = %s, want http_status:403", got)
	}
	if got := firstMatchingIngressService(t, cfParams, "unknown.example.com", "/"); got != "http_status:403" {
		t.Fatalf("unknown.example.com ingress = %s, want http_status:403", got)
	}

	snapshot, err := translator.Build(gw, nil)
	if err != nil {
		t.Fatalf("translator.Build failed: %v", err)
	}
	bootstrap, err := staticBootstrap(snapshot)
	if err != nil {
		t.Fatalf("staticBootstrap failed: %v", err)
	}
	uri := localOriginURI(echoPort)
	for _, listener := range bootstrap.StaticResources.Listeners {
		listener.GetAddress().GetSocketAddress().Address = "0.0.0.0"
		if err := rewriteJWTFilter(listener, uri); err != nil && !strings.Contains(err.Error(), "not found") {
			t.Fatal(err)
		}
	}
	for _, cluster := range bootstrap.StaticResources.Clusters {
		setClusterEndpoint(cluster, "host.docker.internal", echoPort)
		if strings.HasPrefix(cluster.Name, "flareway-jwks-") {
			cluster.TransportSocket = nil
		}
	}

	envoy := startEnvoy(t, writeBootstrap(t, bootstrap), basePort, public1Port, public2Port, protected1Port, protected2Port)
	token := signJWT(t, key, jwtAudience, time.Now().Add(5*time.Minute))
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()

	// Both hosts' unprotected carve-outs serve 200 without JWT and strip cf-access-* headers.
	for _, tc := range []struct {
		host, path string
		port       int
	}{
		{"app1.example.com", "/health", public1Port},
		{"app2.example.com", "/status", public2Port},
	} {
		var body string
		if err := waitForHTTP(ctx, 250*time.Millisecond, func() (int, string, error) {
			req, _ := http.NewRequest(http.MethodGet, envoy.listenerURLs[tc.port]+tc.path, nil)
			req.Host = tc.host
			req.Header.Set("Cf-Access-Jwt-Assertion", "spoofed-jwt")
			req.Header.Set("Cf-Access-Authenticated-User-Email", "spoofed@attacker.test")
			status, respBody, err := doEnvoyRequest(req)
			if err == nil && status == http.StatusOK {
				body = respBody
			}
			return status, respBody, err
		}, http.StatusOK); err != nil {
			t.Fatalf("carve-out %s%s failed: %v\n%s", tc.host, tc.path, err, containerLogs(envoy.name))
		}
		received := map[string][]string{}
		if err := json.Unmarshal([]byte(body), &received); err != nil {
			t.Fatalf("decode headers %q: %v", body, err)
		}
		for k := range received {
			if strings.HasPrefix(strings.ToLower(k), "cf-access-") {
				t.Fatalf("carve-out %s%s forwarded cf-access-* header %q: %v", tc.host, tc.path, k, received)
			}
		}
		// Non-carve-out paths on publicPort must NOT forward (404).
		nonCarveReq, _ := http.NewRequest(http.MethodGet, envoy.listenerURLs[tc.port]+"/admin", nil)
		nonCarveReq.Host = tc.host
		if status, _, err := doEnvoyRequest(nonCarveReq); err != nil || status != http.StatusNotFound {
			t.Fatalf("non-carve-out %s/admin on public port %d = %d err=%v, want 404", tc.host, tc.port, status, err)
		}
	}

	// Both protected /admin endpoints require JWT (200 with JWT, 401 without).
	for _, tc := range []struct {
		host string
		port int
	}{
		{"app1.example.com", protected1Port},
		{"app2.example.com", protected2Port},
	} {
		if err := waitForHTTP(ctx, 250*time.Millisecond, func() (int, string, error) {
			req, _ := http.NewRequest(http.MethodGet, envoy.listenerURLs[tc.port]+"/admin", nil)
			req.Host = tc.host
			req.Header.Set("Cf-Access-Jwt-Assertion", token)
			return doEnvoyRequest(req)
		}, http.StatusOK); err != nil {
			t.Fatalf("protected %s port %d failed with valid JWT: %v\n%s", tc.host, tc.port, err, containerLogs(envoy.name))
		}
		unauthReq, _ := http.NewRequest(http.MethodGet, envoy.listenerURLs[tc.port]+"/admin", nil)
		unauthReq.Host = tc.host
		if status, _, err := doEnvoyRequest(unauthReq); err != nil || status != http.StatusUnauthorized {
			t.Fatalf("protected %s without JWT = %d err=%v, want 401", tc.host, status, err)
		}
	}

	// Base wildcard domain returns 403 for unknown hosts.
	baseReq, _ := http.NewRequest(http.MethodGet, envoy.listenerURLs[basePort]+"/", nil)
	baseReq.Host = "unknown.example.com"
	if status, _, err := doEnvoyRequest(baseReq); err != nil || status != http.StatusForbidden {
		t.Fatalf("base wildcard port = %d err=%v, want 403", status, err)
	}
}

// QA-1A-1 (blocked carve-out matrix): A Public wildcard listener with an
// AccessApplication on /admin and no unprotected grant allocates a distinct
// loopback port for web-blocked rather than copying base.EnvoyPort, and Envoy +
// cloudflared enforce 200 (JWT), 401 (no JWT), 403 (same-host non-/admin fallback
// and unknown wildcard host).
func TestEnvoyPublicWildcardBlockedDomainDoesNotCollideWithBasePort(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate RSA key: %v", err)
	}
	originPort, _ := startJWTOrigin(t, &key.PublicKey)

	appKey := types.NamespacedName{Namespace: "demo", Name: "admin"}
	in := wildcardAccessInputs([]string{"app1.example.com"}, appKey)
	pathType := gatewayv1.PathMatchPathPrefix
	adminRule := gatewayv1.SectionName("admin")
	port := gatewayv1.PortNumber(8080)
	in.HTTPRoutes = []gatewayv1.HTTPRoute{{
		ObjectMeta: metav1.ObjectMeta{Name: "app1", Namespace: appKey.Namespace, Generation: 1, CreationTimestamp: metav1.NewTime(time.Unix(1, 0))},
		Spec: gatewayv1.HTTPRouteSpec{
			CommonRouteSpec: gatewayv1.CommonRouteSpec{ParentRefs: []gatewayv1.ParentReference{{Name: "gateway"}}},
			Hostnames:       []gatewayv1.Hostname{"app1.example.com"},
			Rules: []gatewayv1.HTTPRouteRule{{
				Name:        &adminRule,
				Matches:     []gatewayv1.HTTPRouteMatch{{Path: &gatewayv1.HTTPPathMatch{Type: &pathType, Value: new("/admin")}}},
				BackendRefs: []gatewayv1.HTTPBackendRef{{BackendRef: gatewayv1.BackendRef{BackendObjectReference: gatewayv1.BackendObjectReference{Name: "backend", Port: &port}}}},
			}},
		},
	}}
	in.AccessApplications[0].Spec.TargetRefs = []gatewayv1.LocalPolicyTargetReferenceWithSectionName{{
		LocalPolicyTargetReference: gatewayv1.LocalPolicyTargetReference{Group: gatewayv1.GroupName, Kind: "HTTPRoute", Name: "app1"},
		SectionName:                &adminRule,
	}}

	gw, statuses := gatewayapi.Translate(in)
	if !statuses.AccessApplications[appKey].Accepted {
		t.Fatalf("AccessApplication rejected: %#v", statuses.AccessApplications[appKey])
	}
	var basePort, blockedPort, protectedPort int
	for _, domain := range gw.Domains {
		switch {
		case domain.Name == "preview":
			basePort = int(domain.EnvoyPort)
		case domain.Guard == ir.GuardBlocked && !domain.Protected && domain.ListenerName == "preview":
			blockedPort = int(domain.EnvoyPort)
		case domain.AccessApplication == appKey.String():
			protectedPort = int(domain.EnvoyPort)
		}
	}
	if basePort == 0 || blockedPort == 0 || protectedPort == 0 {
		t.Fatalf("missing expected domains: %#v", gw.Domains)
	}
	if blockedPort == basePort || blockedPort == protectedPort || basePort == protectedPort {
		t.Fatalf("ports must all be distinct: base=%d blocked=%d protected=%d", basePort, blockedPort, protectedPort)
	}

	// Assert cloudflared first matching ingress rule order.
	if gw.Cloudflare == nil {
		gw.Cloudflare = &ir.Cloudflare{AccountID: in.CloudflareAccount.Spec.AccountID}
	}
	cfParams, _, err := cloudflared.Compile(gw)
	if err != nil {
		t.Fatalf("cloudflared.Compile failed: %v", err)
	}
	if got := firstMatchingIngressService(t, cfParams, "app1.example.com", "/admin"); got != fmt.Sprintf("http://127.0.0.1:%d", protectedPort) {
		t.Fatalf("app1 /admin ingress = %s, want protectedPort %d", got, protectedPort)
	}
	if got := firstMatchingIngressService(t, cfParams, "app1.example.com", "/other"); got != "http_status:403" {
		t.Fatalf("app1 /other ingress = %s, want http_status:403", got)
	}
	if got := firstMatchingIngressService(t, cfParams, "unknown.example.com", "/"); got != "http_status:403" {
		t.Fatalf("unknown.example.com ingress = %s, want http_status:403", got)
	}

	snapshot, err := translator.Build(gw, nil)
	if err != nil {
		t.Fatalf("translator.Build failed: %v", err)
	}
	bootstrap, err := staticBootstrap(snapshot)
	if err != nil {
		t.Fatalf("staticBootstrap failed: %v", err)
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

	envoy := startEnvoy(t, writeBootstrap(t, bootstrap), basePort, blockedPort, protectedPort)
	token := signJWT(t, key, jwtAudience, time.Now().Add(5*time.Minute))
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()

	if err := waitForHTTP(ctx, 250*time.Millisecond, func() (int, string, error) {
		req, err := http.NewRequest(http.MethodGet, envoy.listenerURLs[protectedPort]+"/admin", nil)
		if err != nil {
			return 0, "", err
		}
		req.Host = "app1.example.com"
		req.Header.Set("Cf-Access-Jwt-Assertion", token)
		return doEnvoyRequest(req)
	}, http.StatusOK); err != nil {
		t.Fatalf("protected port %d failed: %v\n%s", protectedPort, err, containerLogs(envoy.name))
	}

	unauthReq, _ := http.NewRequest(http.MethodGet, envoy.listenerURLs[protectedPort]+"/admin", nil)
	unauthReq.Host = "app1.example.com"
	if status, _, err := doEnvoyRequest(unauthReq); err != nil || status != http.StatusUnauthorized {
		t.Fatalf("protected port without JWT = %d err=%v, want 401", status, err)
	}

	blockedReq, _ := http.NewRequest(http.MethodGet, envoy.listenerURLs[blockedPort]+"/", nil)
	blockedReq.Host = "app1.example.com"
	if status, _, err := doEnvoyRequest(blockedReq); err != nil || status != http.StatusForbidden {
		t.Fatalf("blocked port = %d err=%v, want 403", status, err)
	}
	baseReq, _ := http.NewRequest(http.MethodGet, envoy.listenerURLs[basePort]+"/", nil)
	baseReq.Host = "unknown.example.com"
	if status, _, err := doEnvoyRequest(baseReq); err != nil || status != http.StatusForbidden {
		t.Fatalf("base wildcard port = %d err=%v, want 403", status, err)
	}
}

// QA-1E-2 & QA-1-REG-3: Unclaimed unprotected routes alongside sibling
// AccessApplications strip all cf-access-* headers (from both incoming client
// requests and Route/Backend RequestHeaderModifier Set/Add filters) in real
// Envoy, while Protected Forwarding routes preserve Cf-Access-* headers and
// Conformance mode leaves RequestHeaderModifier headers intact.
func TestEnvoyUnprotectedAndProtectedHeaderStrippingEndToEnd(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate RSA key: %v", err)
	}
	jwksJSON := mustJWKS(t, &key.PublicKey)
	echoPort := startHeaderEchoOrigin(t, jwksJSON)
	certPEM, keyPEM := selfSignedCertificate(t)

	buildInputs := func(conformance bool) gatewayapi.Inputs {
		namespace := "demo"
		port := gatewayv1.PortNumber(8080)
		pathType := gatewayv1.PathMatchPathPrefix
		path := "/"
		protectedSection := gatewayv1.SectionName("protected")
		unprotectedSection := gatewayv1.SectionName("unprotected")
		privUnprotectedSection := gatewayv1.SectionName("priv-unprot")
		protectedHost := gatewayv1.Hostname("protected.example.com")
		unprotectedHost := gatewayv1.Hostname("unprotected.example.com")
		privUnprotectedHost := gatewayv1.Hostname("priv-unprot.example.com")

		headerFilters := func() ([]gatewayv1.HTTPRouteFilter, []gatewayv1.HTTPRouteFilter) {
			return []gatewayv1.HTTPRouteFilter{{
				Type: gatewayv1.HTTPRouteFilterRequestHeaderModifier,
				RequestHeaderModifier: &gatewayv1.HTTPHeaderFilter{
					Set: []gatewayv1.HTTPHeader{
						{Name: "Cf-Access-Authenticated-User-Email", Value: "spoofed@attacker.test"},
						{Name: "X-Keep-Route", Value: "route-ok"},
					},
					Add: []gatewayv1.HTTPHeader{
						{Name: "cf-access-custom-role", Value: "superadmin"},
					},
				},
			}}, []gatewayv1.HTTPRouteFilter{{
				Type: gatewayv1.HTTPRouteFilterRequestHeaderModifier,
				RequestHeaderModifier: &gatewayv1.HTTPHeaderFilter{
					Set: []gatewayv1.HTTPHeader{
						{Name: "Cf-Access-Jwt-Assertion", Value: "forged-backend-jwt"},
						{Name: "X-Keep-Backend", Value: "backend-ok"},
					},
					Add: []gatewayv1.HTTPHeader{
						{Name: "cf-access-custom-group", Value: "root"},
					},
				},
			}}
		}
		routeFilters, backendFilters := headerFilters()
		privRouteFilters, privBackendFilters := headerFilters()

		unprotectedRoute := gatewayv1.HTTPRoute{
			ObjectMeta: metav1.ObjectMeta{Name: "unprotected", Namespace: namespace, Generation: 1, CreationTimestamp: metav1.NewTime(time.Unix(2, 0))},
			Spec: gatewayv1.HTTPRouteSpec{
				CommonRouteSpec: gatewayv1.CommonRouteSpec{ParentRefs: []gatewayv1.ParentReference{{Name: "gateway", SectionName: &unprotectedSection}}},
				Hostnames:       []gatewayv1.Hostname{unprotectedHost},
				Rules: []gatewayv1.HTTPRouteRule{{
					Matches: []gatewayv1.HTTPRouteMatch{{Path: &gatewayv1.HTTPPathMatch{Type: &pathType, Value: &path}}},
					Filters: routeFilters,
					BackendRefs: []gatewayv1.HTTPBackendRef{{
						BackendRef: gatewayv1.BackendRef{BackendObjectReference: gatewayv1.BackendObjectReference{Name: "backend", Port: &port}},
						Filters:    backendFilters,
					}},
				}},
			},
		}
		privUnprotectedRoute := gatewayv1.HTTPRoute{
			ObjectMeta: metav1.ObjectMeta{Name: "priv-unprotected", Namespace: namespace, Generation: 1, CreationTimestamp: metav1.NewTime(time.Unix(3, 0))},
			Spec: gatewayv1.HTTPRouteSpec{
				CommonRouteSpec: gatewayv1.CommonRouteSpec{ParentRefs: []gatewayv1.ParentReference{{Name: "gateway", SectionName: &privUnprotectedSection}}},
				Hostnames:       []gatewayv1.Hostname{privUnprotectedHost},
				Rules: []gatewayv1.HTTPRouteRule{{
					Matches: []gatewayv1.HTTPRouteMatch{{Path: &gatewayv1.HTTPPathMatch{Type: &pathType, Value: &path}}},
					Filters: privRouteFilters,
					BackendRefs: []gatewayv1.HTTPBackendRef{{
						BackendRef: gatewayv1.BackendRef{BackendObjectReference: gatewayv1.BackendObjectReference{Name: "backend", Port: &port}},
						Filters:    privBackendFilters,
					}},
				}},
			},
		}
		protectedRoute := gatewayv1.HTTPRoute{
			ObjectMeta: metav1.ObjectMeta{Name: "protected", Namespace: namespace, Generation: 1, CreationTimestamp: metav1.NewTime(time.Unix(1, 0))},
			Spec: gatewayv1.HTTPRouteSpec{
				CommonRouteSpec: gatewayv1.CommonRouteSpec{ParentRefs: []gatewayv1.ParentReference{{Name: "gateway", SectionName: &protectedSection}}},
				Hostnames:       []gatewayv1.Hostname{protectedHost},
				Rules: []gatewayv1.HTTPRouteRule{{
					Matches:     []gatewayv1.HTTPRouteMatch{{Path: &gatewayv1.HTTPPathMatch{Type: &pathType, Value: &path}}},
					BackendRefs: []gatewayv1.HTTPBackendRef{{BackendRef: gatewayv1.BackendRef{BackendObjectReference: gatewayv1.BackendObjectReference{Name: "backend", Port: &port}}}},
				}},
			},
		}
		appKey := types.NamespacedName{Namespace: namespace, Name: "protected-app"}
		in := gatewayapi.Inputs{
			Gateway: &gatewayv1.Gateway{
				ObjectMeta: metav1.ObjectMeta{Name: "gateway", Namespace: namespace, UID: types.UID("gw-uid"), Generation: 1},
				Spec: gatewayv1.GatewaySpec{
					GatewayClassName: "flareway",
					Listeners: []gatewayv1.Listener{
						{Name: protectedSection, Hostname: &protectedHost, Port: 80, Protocol: gatewayv1.HTTPProtocolType},
						{Name: unprotectedSection, Hostname: &unprotectedHost, Port: 80, Protocol: gatewayv1.HTTPProtocolType},
						{
							Name: privUnprotectedSection, Hostname: &privUnprotectedHost, Port: 10443, Protocol: gatewayv1.HTTPSProtocolType,
							TLS: &gatewayv1.ListenerTLSConfig{CertificateRefs: []gatewayv1.SecretObjectReference{{Name: "priv-cert"}}},
						},
					},
				},
			},
			GatewayClass:       &gatewayv1.GatewayClass{ObjectMeta: metav1.ObjectMeta{Name: "flareway"}, Spec: gatewayv1.GatewayClassSpec{ControllerName: gatewayapi.ControllerName}},
			GatewayClassConfig: &v1alpha1.GatewayClassConfig{Spec: v1alpha1.GatewayClassConfigSpec{ConformanceMode: conformance}},
			Now:                metav1.NewTime(time.Unix(100, 0).UTC()),
			Namespaces:         []corev1.Namespace{{ObjectMeta: metav1.ObjectMeta{Name: namespace}}},
			Services: []corev1.Service{{
				ObjectMeta: metav1.ObjectMeta{Name: "backend", Namespace: namespace},
				Spec:       corev1.ServiceSpec{Ports: []corev1.ServicePort{{Name: "http", Port: 8080}}},
			}},
			Secrets: []corev1.Secret{{
				ObjectMeta: metav1.ObjectMeta{Name: "priv-cert", Namespace: namespace},
				Type:       corev1.SecretTypeTLS,
				Data:       map[string][]byte{corev1.TLSCertKey: certPEM, corev1.TLSPrivateKeyKey: keyPEM},
			}},
			VirtualNetworks: []v1alpha1.VirtualNetwork{{
				ObjectMeta: metav1.ObjectMeta{Name: "vnet-priv", Namespace: namespace},
				Spec:       v1alpha1.VirtualNetworkSpec{Name: "vnet-priv", AccountRef: corev1.LocalObjectReference{Name: "account"}},
				Status: v1alpha1.VirtualNetworkStatus{
					VirtualNetworkID: "vnet-id",
					Conditions:       []metav1.Condition{{Type: v1alpha1.PrivateNetworkConditionAccepted, Status: metav1.ConditionTrue}},
				},
			}},
			CloudflareTunnel: &v1alpha1.CloudflareTunnel{
				ObjectMeta: metav1.ObjectMeta{Name: "gateway", Namespace: namespace},
				Spec: v1alpha1.CloudflareTunnelSpec{Listeners: []v1alpha1.CloudflareTunnelListener{{
					Name: privUnprotectedSection, Exposure: v1alpha1.ExposurePrivate, VirtualNetworkRef: &corev1.LocalObjectReference{Name: "vnet-priv"},
				}}},
			},
			CloudflareAccount: &v1alpha1.CloudflareAccount{
				ObjectMeta: metav1.ObjectMeta{Name: "account"},
				Spec: v1alpha1.CloudflareAccountSpec{AccountID: "0123456789abcdef0123456789abcdef", Grants: []v1alpha1.CloudflareAccountGrant{{
					Hostnames:            []string{"protected.example.com", "unprotected.example.com", "priv-unprot.example.com"},
					UnprotectedHostnames: []string{"unprotected.example.com", "priv-unprot.example.com"},
					Zones:                []string{"example.com"},
					Exposures:            []v1alpha1.Exposure{v1alpha1.ExposurePublic, v1alpha1.ExposurePrivate},
					Backends:             &v1alpha1.CloudflareBackendGrant{Namespaces: v1alpha1.BackendNamespaceSame, Kinds: []v1alpha1.BackendKind{v1alpha1.BackendKindService}},
				}}},
				Status: v1alpha1.CloudflareAccountStatus{Verified: v1alpha1.CloudflareAccountVerifiedStatus{
					TeamName: "team", AuthDomain: strings.TrimPrefix(jwtIssuer, "https://"),
				}},
			},
			HTTPRoutes: []gatewayv1.HTTPRoute{protectedRoute, unprotectedRoute, privUnprotectedRoute},
		}
		if !conformance {
			in.AccessApplications = []v1alpha1.AccessApplication{{
				ObjectMeta: metav1.ObjectMeta{Name: appKey.Name, Namespace: namespace, UID: types.UID("app-uid"), CreationTimestamp: metav1.NewTime(time.Unix(10, 0))},
				Spec: v1alpha1.AccessApplicationSpec{
					AccountRef: corev1.LocalObjectReference{Name: "account"},
					Type:       v1alpha1.AccessApplicationTypeSelfHosted,
					SelfHosted: &v1alpha1.AccessSelfHostedApplicationSpec{},
					TargetRefs: []gatewayv1.LocalPolicyTargetReferenceWithSectionName{{
						LocalPolicyTargetReference: gatewayv1.LocalPolicyTargetReference{Group: gatewayv1.GroupName, Kind: "Gateway", Name: "gateway"},
						SectionName:                &protectedSection,
					}},
					OriginJWT: v1alpha1.AccessOriginJWTSpec{Mode: v1alpha1.AccessOriginJWTModeRequired},
				},
			}}
			in.AUDSecrets = map[types.NamespacedName]gatewayapi.AUDSecret{
				appKey: {AUD: jwtAudience, ApplicationID: "app-protected", Ready: true},
			}
		}
		return in
	}

	t.Run("non-conformance strips cf-access-* on Public HTTP and Private HTTPS unprotected while preserving on protected", func(t *testing.T) {
		gw, _ := gatewayapi.Translate(buildInputs(false))
		var protectedPort, unprotectedPort, privUnprotectedPort int
		for _, d := range gw.Domains {
			switch d.ListenerName {
			case "protected":
				protectedPort = int(d.EnvoyPort)
			case "unprotected":
				unprotectedPort = int(d.EnvoyPort)
			case "priv-unprot":
				privUnprotectedPort = 10443
			}
		}
		snapshot, err := translator.Build(gw, nil)
		if err != nil {
			t.Fatalf("translator.Build: %v", err)
		}
		bootstrap, err := staticBootstrap(snapshot)
		if err != nil {
			t.Fatalf("staticBootstrap: %v", err)
		}
		uri := localOriginURI(echoPort)
		for _, listener := range bootstrap.StaticResources.Listeners {
			listener.GetAddress().GetSocketAddress().Address = "0.0.0.0"
			if err := rewriteJWTFilter(listener, uri); err != nil && !strings.Contains(err.Error(), "not found") {
				t.Fatal(err)
			}
		}
		for _, cluster := range bootstrap.StaticResources.Clusters {
			setClusterEndpoint(cluster, "host.docker.internal", echoPort)
			if strings.HasPrefix(cluster.Name, "flareway-jwks-") {
				cluster.TransportSocket = nil
			}
		}

		envoy := startEnvoy(t, writeBootstrap(t, bootstrap), unprotectedPort, protectedPort, privUnprotectedPort)
		token := signJWT(t, key, jwtAudience, time.Now().Add(5*time.Minute))
		ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
		defer cancel()

		var unprotBody string
		if err := waitForHTTP(ctx, 250*time.Millisecond, func() (int, string, error) {
			req, _ := http.NewRequest(http.MethodGet, envoy.listenerURLs[unprotectedPort]+"/", nil)
			req.Host = "unprotected.example.com"
			req.Header.Set("Cf-Access-Jwt-Assertion", "client-forged-jwt")
			req.Header.Set("Cf-Access-Authenticated-User-Email", "client-forged@attacker.test")
			status, body, err := doEnvoyRequest(req)
			if err == nil && status == http.StatusOK {
				unprotBody = body
			}
			return status, body, err
		}, http.StatusOK); err != nil {
			t.Fatalf("unprotected public request failed: %v\n%s", err, containerLogs(envoy.name))
		}
		assertStrippedAccessHeaders(t, unprotBody, "public unprotected")

		// Verify Private HTTPS unprotected route also strips client + Route + Backend cf-access-* headers.
		tlsClient := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{
			TLSClientConfig: &tls.Config{ServerName: "priv-unprot.example.com", InsecureSkipVerify: true}, //nolint:gosec
		}}
		privURL := "https://" + strings.TrimPrefix(envoy.listenerURLs[privUnprotectedPort], "http://") + "/"
		var privBody string
		if err := waitForHTTP(ctx, 250*time.Millisecond, func() (int, string, error) {
			req, _ := http.NewRequest(http.MethodGet, privURL, nil)
			req.Host = "priv-unprot.example.com"
			req.Header.Set("Cf-Access-Jwt-Assertion", "client-forged-jwt")
			req.Header.Set("Cf-Access-Authenticated-User-Email", "client-forged@attacker.test")
			resp, err := tlsClient.Do(req)
			if err != nil {
				return 0, "", err
			}
			defer func() { _ = resp.Body.Close() }()
			b, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
			if resp.StatusCode == http.StatusOK {
				privBody = string(b)
			}
			return resp.StatusCode, string(b), nil
		}, http.StatusOK); err != nil {
			t.Fatalf("unprotected private HTTPS request failed: %v\n%s", err, containerLogs(envoy.name))
		}
		assertStrippedAccessHeaders(t, privBody, "private HTTPS unprotected")

		var protBody string
		if err := waitForHTTP(ctx, 250*time.Millisecond, func() (int, string, error) {
			req, _ := http.NewRequest(http.MethodGet, envoy.listenerURLs[protectedPort]+"/", nil)
			req.Host = "protected.example.com"
			req.Header.Set("Cf-Access-Jwt-Assertion", token)
			status, body, err := doEnvoyRequest(req)
			if err == nil && status == http.StatusOK {
				protBody = body
			}
			return status, body, err
		}, http.StatusOK); err != nil {
			t.Fatalf("protected request failed: %v\n%s", err, containerLogs(envoy.name))
		}
		protHeaders := map[string][]string{}
		if err := json.Unmarshal([]byte(protBody), &protHeaders); err != nil {
			t.Fatalf("decode protected echoed headers %q: %v", protBody, err)
		}
		if !slices.Equal(protHeaders["Cf-Access-Jwt-Assertion"], []string{token}) {
			t.Fatalf("protected backend did not receive Cf-Access-Jwt-Assertion: %v", protHeaders)
		}
	})

	t.Run("QA-1-REG-3: Conformance mode skips header stripping", func(t *testing.T) {
		gw, _ := gatewayapi.Translate(buildInputs(true))
		var unprotPort int
		for _, d := range gw.Domains {
			if d.ListenerName == "unprotected" {
				unprotPort = int(d.EnvoyPort)
			}
		}
		snapshot, err := translator.Build(gw, nil)
		if err != nil {
			t.Fatalf("translator.Build: %v", err)
		}
		bootstrap, err := staticBootstrap(snapshot)
		if err != nil {
			t.Fatalf("staticBootstrap: %v", err)
		}
		for _, listener := range bootstrap.StaticResources.Listeners {
			listener.GetAddress().GetSocketAddress().Address = "0.0.0.0"
		}
		for _, cluster := range bootstrap.StaticResources.Clusters {
			setClusterEndpoint(cluster, "host.docker.internal", echoPort)
		}
		envoy := startEnvoy(t, writeBootstrap(t, bootstrap), unprotPort)
		ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
		defer cancel()
		var body string
		if err := waitForHTTP(ctx, 250*time.Millisecond, func() (int, string, error) {
			req, _ := http.NewRequest(http.MethodGet, envoy.listenerURLs[unprotPort]+"/", nil)
			req.Host = "unprotected.example.com"
			status, respBody, err := doEnvoyRequest(req)
			if err == nil && status == http.StatusOK {
				body = respBody
			}
			return status, respBody, err
		}, http.StatusOK); err != nil {
			t.Fatalf("conformance request failed: %v", err)
		}
		received := map[string][]string{}
		if err := json.Unmarshal([]byte(body), &received); err != nil {
			t.Fatalf("decode conformance headers %q: %v", body, err)
		}
		if !slices.Equal(received["Cf-Access-Authenticated-User-Email"], []string{"spoofed@attacker.test"}) {
			t.Fatalf("conformance mode stripped RequestHeaderModifier header: %v", received)
		}
	})
}

// QA-1D-1 & QA-1-REG-5 (CoreDNS runtime precedence, AAAA, & HTTPS/TYPE65): Real
// CoreDNS 1.15.0 answers exact hostnames ahead of overlapping wildcards
// regardless of PodIP vs Loopback binding order, prefers 127.0.0.1 for
// duplicate exact hostnames, returns authoritative NOERROR with zero answers
// for exact Private non-A queries (AAAA and HTTPS/TYPE65) in both mixed and
// homogeneous modes, and still forwards wildcard and unrelated AAAA/HTTPS
// queries upstream.
func TestCoreDNSPrivateMixedExactAndWildcardPrecedence(t *testing.T) {
	requireDocker(t)
	upstreamPort := startMockDNSUpstream(t, net.ParseIP("2001:db8::7"))
	upstreamAddr := net.JoinHostPort(resolveDockerHostGatewayIP(t), strconv.Itoa(upstreamPort))

	startCoreDNS := func(t *testing.T, listeners []ir.Listener) (string, string, string) {
		t.Helper()
		gw := &ir.Gateway{
			Key:       types.NamespacedName{Namespace: "demo", Name: "dns"},
			Listeners: listeners,
		}
		cm := dataplane.BuildPrivateDNSConfigMap(gw)
		if cm == nil {
			t.Fatal("BuildPrivateDNSConfigMap returned nil")
		}
		corefile := strings.ReplaceAll(cm.Data["Corefile"], ".:53 {", ".:5353 {")
		// Bind wildcard inside the container so host UDP port forwarding can reach CoreDNS.
		corefile = strings.ReplaceAll(corefile, "    bind 127.0.0.1\n", "")
		corefile = strings.ReplaceAll(corefile, "    forward . /etc/resolv.conf\n", fmt.Sprintf("    forward . %s\n", upstreamAddr))
		dir := t.TempDir()
		if err := os.Chmod(dir, 0o755); err != nil {
			t.Fatalf("make Corefile directory container-readable: %v", err)
		}
		corefilePath := filepath.Join(dir, "Corefile")
		if err := os.WriteFile(corefilePath, []byte(corefile), 0o644); err != nil {
			t.Fatalf("write Corefile: %v", err)
		}
		if err := os.Chmod(corefilePath, 0o644); err != nil {
			t.Fatalf("make Corefile container-readable: %v", err)
		}

		name := "flareway-coredns-" + strconv.Itoa(os.Getpid()) + "-" + strconv.FormatInt(time.Now().UnixNano(), 36)
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
		defer cancel()
		args := []string{
			"run", "-d", "--name", name,
			"-e", "POD_IP=192.0.2.7",
			"-p", "127.0.0.1::5353/udp",
			"-v", corefilePath + ":/Corefile:ro",
			"coredns/coredns:1.15.0@sha256:0a9d8c8ddf34347eb59aad9a8784f0710de88d6d112726d11d271f9bc6daca26",
			"-conf", "/Corefile",
		}
		if out, err := exec.CommandContext(ctx, "docker", args...).CombinedOutput(); err != nil {
			t.Fatalf("start CoreDNS container: %v\n%s", err, out)
		}
		t.Cleanup(func() {
			cCtx, cCancel := context.WithTimeout(context.Background(), 20*time.Second)
			defer cCancel()
			_ = exec.CommandContext(cCtx, "docker", "rm", "-f", name).Run()
		})

		addrOut, err := exec.CommandContext(ctx, "docker", "port", name, "5353/udp").CombinedOutput()
		if err != nil {
			t.Fatalf("docker port 5353/udp: %v\n%s", err, addrOut)
		}
		dnsAddr := strings.TrimSpace(strings.Split(string(addrOut), "\n")[0])
		if h, p, err := net.SplitHostPort(dnsAddr); err == nil && (h == "0.0.0.0" || h == "::") {
			dnsAddr = net.JoinHostPort("127.0.0.1", p)
		}
		return dnsAddr, corefile, name
	}

	assertQueries := func(t *testing.T, dnsAddr, corefile, containerName string, cases []struct {
		host         string
		wantA        string
		wantANY      string
		wantAAAA     string
		wantHTTPSAns int
	}) {
		t.Helper()
		for _, tc := range cases {
			if tc.wantA != "" {
				var got string
				deadline := time.Now().Add(15 * time.Second)
				for time.Now().Before(deadline) {
					ip, _, err := queryDNS(dnsAddr, tc.host, 1)
					if err == nil && ip != "" {
						got = ip
						break
					}
					time.Sleep(200 * time.Millisecond)
				}
				if got != tc.wantA {
					t.Fatalf("CoreDNS A(%s) = %q, want %q\nCorefile:\n%s\nLogs:\n%s", tc.host, got, tc.wantA, corefile, containerLogs(containerName))
				}
			}
			if tc.wantANY != "" {
				var gotANY string
				var gotANYAns int
				var anyErr error
				deadline := time.Now().Add(15 * time.Second)
				for time.Now().Before(deadline) {
					ip, ancount, err := queryDNS(dnsAddr, tc.host, 255)
					if err == nil && ancount == 1 {
						gotANY = ip
						gotANYAns = ancount
						anyErr = nil
						break
					}
					anyErr = err
					time.Sleep(200 * time.Millisecond)
				}
				if anyErr != nil || gotANYAns != 1 || gotANY != tc.wantANY {
					t.Fatalf("CoreDNS ANY(%s) = (%q, ancount=%d, err=%v), want (%q, 1, nil)\nCorefile:\n%s\nLogs:\n%s", tc.host, gotANY, gotANYAns, anyErr, tc.wantANY, corefile, containerLogs(containerName))
				}
			}
			var gotAAAA string
			var gotErr error
			deadline := time.Now().Add(15 * time.Second)
			for time.Now().Before(deadline) {
				ip, _, err := queryDNS(dnsAddr, tc.host, 28)
				if err == nil {
					gotAAAA = ip
					gotErr = nil
					break
				}
				gotErr = err
				time.Sleep(200 * time.Millisecond)
			}
			if gotErr != nil || gotAAAA != tc.wantAAAA {
				t.Fatalf("CoreDNS AAAA(%s) = (%q, err=%v), want (%q, nil)\nCorefile:\n%s\nLogs:\n%s", tc.host, gotAAAA, gotErr, tc.wantAAAA, corefile, containerLogs(containerName))
			}

			var gotHTTPSAns int
			var httpsErr error
			deadline = time.Now().Add(15 * time.Second)
			for time.Now().Before(deadline) {
				_, ancount, err := queryDNS(dnsAddr, tc.host, 65)
				if err == nil {
					gotHTTPSAns = ancount
					httpsErr = nil
					break
				}
				httpsErr = err
				time.Sleep(200 * time.Millisecond)
			}
			if httpsErr != nil || gotHTTPSAns != tc.wantHTTPSAns {
				t.Fatalf("CoreDNS HTTPS/TYPE65(%s) = (ancount=%d, err=%v), want (ancount=%d, nil)\nCorefile:\n%s\nLogs:\n%s", tc.host, gotHTTPSAns, httpsErr, tc.wantHTTPSAns, corefile, containerLogs(containerName))
			}
		}
	}

	t.Run("mixed bindings", func(t *testing.T) {
		dnsAddr, corefile, containerName := startCoreDNS(t, []ir.Listener{
			{Name: "wild-pod", Hostname: "*.internal.example", Port: 9443, Exposure: ir.ExposurePrivate, Binding: ir.ListenerBindingPodIP},
			{Name: "exact-loop", Hostname: "api.internal.example", Port: 8443, Exposure: ir.ExposurePrivate, Binding: ir.ListenerBindingLoopback},
			{Name: "exact-disjoint", Hostname: "disjoint.example", Port: 8443, Exposure: ir.ExposurePrivate, Binding: ir.ListenerBindingLoopback},
			{Name: "wild-loop", Hostname: "*.loop.example", Port: 8444, Exposure: ir.ExposurePrivate, Binding: ir.ListenerBindingLoopback},
			{Name: "exact-pod", Hostname: "podexact.loop.example", Port: 9444, Exposure: ir.ExposurePrivate, Binding: ir.ListenerBindingPodIP},
			{Name: "dup-pod", Hostname: "dup.internal.example", Port: 9445, Exposure: ir.ExposurePrivate, Binding: ir.ListenerBindingPodIP},
			{Name: "dup-loop", Hostname: "dup.internal.example", Port: 8445, Exposure: ir.ExposurePrivate, Binding: ir.ListenerBindingLoopback},
		})
		assertQueries(t, dnsAddr, corefile, containerName, []struct {
			host         string
			wantA        string
			wantANY      string
			wantAAAA     string
			wantHTTPSAns int
		}{
			{"api.internal.example", "127.0.0.1", "127.0.0.1", "", 0},
			{"disjoint.example", "127.0.0.1", "127.0.0.1", "", 0},
			{"other.internal.example", "192.0.2.7", "192.0.2.7", "2001:db8::7", 1},
			{"podexact.loop.example", "192.0.2.7", "192.0.2.7", "", 0},
			{"other.loop.example", "127.0.0.1", "127.0.0.1", "2001:db8::7", 1},
			{"dup.internal.example", "127.0.0.1", "127.0.0.1", "", 0},
			{"unrelated.example", "", "", "2001:db8::7", 1},
		})
	})

	t.Run("QA-1-REG-5 homogeneous all-Loopback and all-PodIP", func(t *testing.T) {
		for _, tc := range []struct {
			name    string
			binding string
			wantIP  string
		}{
			{"all-loopback", ir.ListenerBindingLoopback, "127.0.0.1"},
			{"all-podip", ir.ListenerBindingPodIP, "192.0.2.7"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				dnsAddr, corefile, containerName := startCoreDNS(t, []ir.Listener{
					{Name: "exact", Hostname: "api.homo.example", Port: 8443, Exposure: ir.ExposurePrivate, Binding: tc.binding},
					{Name: "wild", Hostname: "*.wild.homo.example", Port: 8444, Exposure: ir.ExposurePrivate, Binding: tc.binding},
				})
				assertQueries(t, dnsAddr, corefile, containerName, []struct {
					host         string
					wantA        string
					wantANY      string
					wantAAAA     string
					wantHTTPSAns int
				}{
					{"api.homo.example", tc.wantIP, tc.wantIP, "", 0},
					{"app.wild.homo.example", tc.wantIP, tc.wantIP, "2001:db8::7", 1},
					{"unrelated.example", "", "", "2001:db8::7", 1},
				})
			})
		}
	})
}

func assertStrippedAccessHeaders(t *testing.T, body, label string) {
	t.Helper()
	received := map[string][]string{}
	if err := json.Unmarshal([]byte(body), &received); err != nil {
		t.Fatalf("decode %s headers %q: %v", label, body, err)
	}
	for k := range received {
		if strings.HasPrefix(strings.ToLower(k), "cf-access-") {
			t.Fatalf("%s backend received cf-access-* header %q: %v", label, k, received)
		}
	}
	if !slices.Equal(received["X-Keep-Route"], []string{"route-ok"}) || !slices.Equal(received["X-Keep-Backend"], []string{"backend-ok"}) {
		t.Fatalf("%s did not preserve non-access headers: %v", label, received)
	}
}

func firstMatchingIngressService(t *testing.T, params zero_trust.TunnelCloudflaredConfigurationUpdateParams, host, path string) string {
	t.Helper()
	raw, err := json.Marshal(params.Config.Raw)
	if err != nil {
		t.Fatalf("marshal cloudflared config: %v", err)
	}
	var decoded struct {
		Ingress []struct {
			Hostname string `json:"hostname"`
			Path     string `json:"path"`
			Service  string `json:"service"`
		} `json:"ingress"`
	}
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatalf("unmarshal cloudflared config: %v", err)
	}
	for _, rule := range decoded.Ingress {
		matchedHost := rule.Hostname == "" || strings.EqualFold(rule.Hostname, host) ||
			(strings.HasPrefix(rule.Hostname, "*.") && strings.HasSuffix(strings.ToLower(host), strings.ToLower(rule.Hostname[1:])))
		if !matchedHost {
			continue
		}
		if rule.Path != "" {
			re, err := regexp.Compile(rule.Path)
			if err != nil {
				t.Fatalf("invalid cloudflared path regex %q: %v", rule.Path, err)
			}
			if !re.MatchString(path) {
				continue
			}
		}
		return rule.Service
	}
	return ""
}

func queryDNS(serverAddr, host string, qtype uint16) (string, int, error) {
	conn, err := net.DialTimeout("udp", serverAddr, 2*time.Second)
	if err != nil {
		return "", 0, err
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))

	pkt := make([]byte, 12, 64)
	binary.BigEndian.PutUint16(pkt[0:2], 0x1234)
	binary.BigEndian.PutUint16(pkt[2:4], 0x0100) // RD=1
	binary.BigEndian.PutUint16(pkt[4:6], 1)      // QDCOUNT=1
	for _, label := range strings.Split(strings.TrimSuffix(host, "."), ".") {
		pkt = append(pkt, byte(len(label)))
		pkt = append(pkt, label...)
	}
	pkt = append(pkt, 0)
	pkt = binary.BigEndian.AppendUint16(pkt, qtype)
	pkt = binary.BigEndian.AppendUint16(pkt, 1) // QCLASS=IN
	if _, err := conn.Write(pkt); err != nil {
		return "", 0, err
	}
	resp := make([]byte, 512)
	n, err := conn.Read(resp)
	if err != nil {
		return "", 0, err
	}
	if n < 12 {
		return "", 0, fmt.Errorf("short DNS response %d", n)
	}
	if rcode := resp[3] & 0x0F; rcode != 0 {
		return "", 0, fmt.Errorf("DNS RCODE=%d", rcode)
	}
	qd := int(binary.BigEndian.Uint16(resp[4:6]))
	an := int(binary.BigEndian.Uint16(resp[6:8]))
	off := 12
	skipName := func() error {
		for off < n {
			l := int(resp[off])
			if l == 0 {
				off++
				return nil
			}
			if l&0xC0 == 0xC0 {
				off += 2
				return nil
			}
			off += 1 + l
		}
		return fmt.Errorf("truncated DNS name")
	}
	for range qd {
		if err := skipName(); err != nil {
			return "", an, err
		}
		off += 4
	}
	for range an {
		if err := skipName(); err != nil {
			return "", an, err
		}
		if off+10 > n {
			return "", an, fmt.Errorf("truncated RR header")
		}
		rrType := binary.BigEndian.Uint16(resp[off : off+2])
		rdLen := int(binary.BigEndian.Uint16(resp[off+8 : off+10]))
		off += 10
		if off+rdLen > n {
			return "", an, fmt.Errorf("truncated RR data")
		}
		if (rrType == qtype || (qtype == 255 && rrType == 1)) && ((rrType == 1 && rdLen == 4) || (rrType == 28 && rdLen == 16)) {
			return net.IP(resp[off : off+rdLen]).String(), an, nil
		}
		off += rdLen
	}
	return "", an, nil
}

func startMockDNSUpstream(t *testing.T, ipv6 net.IP) int {
	t.Helper()
	pc, err := net.ListenPacket("udp", "0.0.0.0:0")
	if err != nil {
		t.Fatalf("listen mock upstream UDP: %v", err)
	}
	t.Cleanup(func() { _ = pc.Close() })
	go func() {
		buf := make([]byte, 512)
		for {
			n, addr, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			if n < 12 {
				continue
			}
			off := 12
			for off < n && buf[off] != 0 {
				off += 1 + int(buf[off])
			}
			if off+5 > n {
				continue
			}
			qend := off + 5
			qtype := binary.BigEndian.Uint16(buf[off+1 : off+3])
			resp := make([]byte, qend, qend+32)
			copy(resp, buf[:qend])
			resp[2] = 0x81
			resp[3] = 0x80 // QR=1, RA=1, NOERROR
			binary.BigEndian.PutUint16(resp[4:6], 1)
			binary.BigEndian.PutUint16(resp[8:12], 0)
			switch qtype {
			case 28: // AAAA
				binary.BigEndian.PutUint16(resp[6:8], 1)
				resp = append(resp, 0xC0, 0x0C, 0, 28, 0, 1, 0, 0, 0, 30, 0, 16)
				resp = append(resp, ipv6.To16()...)
			case 65: // HTTPS (SvcPriority=1, TargetName=".")
				binary.BigEndian.PutUint16(resp[6:8], 1)
				resp = append(resp, 0xC0, 0x0C, 0, 65, 0, 1, 0, 0, 0, 30, 0, 3, 0, 1, 0)
			default:
				binary.BigEndian.PutUint16(resp[6:8], 0)
			}
			_, _ = pc.WriteTo(resp, addr)
		}
	}()
	return pc.LocalAddr().(*net.UDPAddr).Port
}

func startHeaderEchoOrigin(t *testing.T, jwks []byte) int {
	t.Helper()
	listener, err := net.Listen("tcp", "0.0.0.0:0")
	if err != nil {
		t.Fatalf("listen echo origin: %v", err)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/jwks", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(jwks)
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(r.Header)
	})
	server := &http.Server{Handler: mux, ReadHeaderTimeout: 5 * time.Second}
	go func() { _ = server.Serve(listener) }()
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = server.Shutdown(ctx)
	})
	return listener.Addr().(*net.TCPAddr).Port
}

// #4723566864: In real Envoy connected to a live ADS xDS server, keep
// app.example.com /health returning 200 OK (and /admin returning 404, not
// falling through to the wildcard backend) on legacy port 18080 during v0.5.0
// upgrade rollout while the dedicated new port also serves 200 OK; once the
// connector ACKs and ShadowOnly disappears in the follow-up xDS push, port
// 18080 immediately shifts to 403 for app.example.com /health while the new
// port keeps serving 200 OK.
func TestEnvoyPublicWildcardLegacyCarveOutShadowTransition(t *testing.T) {
	requireDocker(t)

	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate RSA key: %v", err)
	}
	echoPort := startHeaderEchoOrigin(t, mustJWKS(t, &key.PublicKey))

	appKey := types.NamespacedName{Namespace: "demo", Name: "admin-app"}
	in := wildcardAccessInputs([]string{"app.example.com", "other.example.com"}, appKey)
	in.Gateway.Spec.Listeners = []gatewayv1.Listener{{
		Name: "web", Hostname: new(gatewayv1.Hostname("*.example.com")), Port: 80, Protocol: gatewayv1.HTTPProtocolType,
	}}
	in.CloudflareAccount.Spec.Grants[0].Hostnames = []string{"*.example.com"}
	in.CloudflareAccount.Spec.Grants[0].UnprotectedHostnames = []string{"*.example.com"}

	pathType := gatewayv1.PathMatchPathPrefix
	adminRule := gatewayv1.SectionName("admin")
	healthRule := gatewayv1.SectionName("health")
	homeRule := gatewayv1.SectionName("home")
	port := gatewayv1.PortNumber(8080)
	in.HTTPRoutes = []gatewayv1.HTTPRoute{
		{
			ObjectMeta: metav1.ObjectMeta{Name: "app", Namespace: appKey.Namespace, Generation: 1, CreationTimestamp: metav1.NewTime(time.Unix(1, 0))},
			Spec: gatewayv1.HTTPRouteSpec{
				CommonRouteSpec: gatewayv1.CommonRouteSpec{ParentRefs: []gatewayv1.ParentReference{{Name: "gateway"}}},
				Hostnames:       []gatewayv1.Hostname{"app.example.com"},
				Rules: []gatewayv1.HTTPRouteRule{
					{
						Name:    &adminRule,
						Matches: []gatewayv1.HTTPRouteMatch{{Path: &gatewayv1.HTTPPathMatch{Type: &pathType, Value: new("/admin")}}},
						Filters: []gatewayv1.HTTPRouteFilter{{
							Type: gatewayv1.HTTPRouteFilterRequestHeaderModifier,
							RequestHeaderModifier: &gatewayv1.HTTPHeaderFilter{
								Set: []gatewayv1.HTTPHeader{{Name: "X-Keep-Route", Value: "route-ok"}},
							},
						}},
						BackendRefs: []gatewayv1.HTTPBackendRef{{BackendRef: gatewayv1.BackendRef{BackendObjectReference: gatewayv1.BackendObjectReference{Name: "backend", Port: &port}}}},
					},
					{
						Name:    &healthRule,
						Matches: []gatewayv1.HTTPRouteMatch{{Path: &gatewayv1.HTTPPathMatch{Type: &pathType, Value: new("/health")}}},
						Filters: []gatewayv1.HTTPRouteFilter{{
							Type: gatewayv1.HTTPRouteFilterRequestHeaderModifier,
							RequestHeaderModifier: &gatewayv1.HTTPHeaderFilter{
								Set: []gatewayv1.HTTPHeader{
									{Name: "Cf-Access-Authenticated-User-Email", Value: "spoofed@attacker.test"},
									{Name: "X-Keep-Route", Value: "route-ok"},
								},
							},
						}},
						BackendRefs: []gatewayv1.HTTPBackendRef{{
							BackendRef: gatewayv1.BackendRef{BackendObjectReference: gatewayv1.BackendObjectReference{Name: "backend", Port: &port}},
							Filters: []gatewayv1.HTTPRouteFilter{{
								Type: gatewayv1.HTTPRouteFilterRequestHeaderModifier,
								RequestHeaderModifier: &gatewayv1.HTTPHeaderFilter{
									Set: []gatewayv1.HTTPHeader{
										{Name: "Cf-Access-Jwt-Assertion", Value: "forged-backend-jwt"},
										{Name: "X-Keep-Backend", Value: "backend-ok"},
									},
								},
							}},
						}},
					},
				},
			},
		},
		{
			ObjectMeta: metav1.ObjectMeta{Name: "base", Namespace: appKey.Namespace, Generation: 2, CreationTimestamp: metav1.NewTime(time.Unix(2, 0))},
			Spec: gatewayv1.HTTPRouteSpec{
				CommonRouteSpec: gatewayv1.CommonRouteSpec{ParentRefs: []gatewayv1.ParentReference{{Name: "gateway"}}},
				Hostnames:       []gatewayv1.Hostname{"other.example.com"},
				Rules: []gatewayv1.HTTPRouteRule{{
					Name:        &homeRule,
					Matches:     []gatewayv1.HTTPRouteMatch{{Path: &gatewayv1.HTTPPathMatch{Type: &pathType, Value: new("/")}}},
					BackendRefs: []gatewayv1.HTTPBackendRef{{BackendRef: gatewayv1.BackendRef{BackendObjectReference: gatewayv1.BackendObjectReference{Name: "backend", Port: &port}}}},
				}},
			},
		},
	}
	app := in.AccessApplications[0]
	app.Spec.TargetRefs = []gatewayv1.LocalPolicyTargetReferenceWithSectionName{{
		LocalPolicyTargetReference: gatewayv1.LocalPolicyTargetReference{Group: gatewayv1.GroupName, Kind: "HTTPRoute", Name: "app"},
		SectionName:                &adminRule,
	}}
	in.AccessApplications = []v1alpha1.AccessApplication{app}
	in.CloudflareTunnel.Status.Listeners = []v1alpha1.CloudflareTunnelListenerStatus{{
		Name:     "web",
		Exposure: v1alpha1.ExposurePublic,
		ProtectionDomains: []v1alpha1.CloudflareProtectionDomainStatus{
			{Name: "web", EnvoyPort: 18080},
			{Name: "web-public", EnvoyPort: 18080},
		},
	}}
	in.CloudflareTunnel.Status.Hostnames = []v1alpha1.CloudflareTunnelHostnameStatus{
		{Hostname: "app.example.com", ProtectionDomain: "web-public", Guard: v1alpha1.HostnameGuardUnprotected, AppliedVersion: 1},
		{Hostname: "app.example.com", ProtectionDomain: "web-access-demo-admin-app", AccessApplication: appKey.String(), Guard: v1alpha1.HostnameGuardForwarding, AppliedVersion: 1},
		{Hostname: "other.example.com", ProtectionDomain: "web", Guard: v1alpha1.HostnameGuardUnprotected, AppliedVersion: 1},
	}

	buildDockerDynamicSnap := func(gw *ir.Gateway) (*cachev3.Snapshot, string) {
		raw, err := translator.Build(gw, nil)
		if err != nil {
			t.Fatalf("translator.Build: %v", err)
		}
		version := raw.GetVersion(resourcev3.ListenerType)
		jwksURI := localOriginURI(echoPort)
		var listeners, routes, clusters []typesv3.Resource
		for _, res := range raw.GetResources(resourcev3.ListenerType) {
			cloned := proto.Clone(res).(*listenerv3.Listener)
			cloned.GetAddress().GetSocketAddress().Address = "0.0.0.0"
			if err := rewriteJWTFilter(cloned, jwksURI); err != nil && !strings.Contains(err.Error(), "not found") {
				t.Fatalf("rewriteJWTFilter: %v", err)
			}
			listeners = append(listeners, cloned)
		}
		for _, res := range raw.GetResources(resourcev3.RouteType) {
			routes = append(routes, res)
		}
		for _, res := range raw.GetResources(resourcev3.ClusterType) {
			cloned := proto.Clone(res).(*clusterv3.Cluster)
			setClusterEndpoint(cloned, "host.docker.internal", echoPort)
			if strings.HasPrefix(cloned.Name, "flareway-jwks-") {
				cloned.TransportSocket = nil
			}
			clusters = append(clusters, cloned)
		}
		snap, err := cachev3.NewSnapshot(version, map[resourcev3.Type][]typesv3.Resource{
			resourcev3.ListenerType: listeners,
			resourcev3.RouteType:    routes,
			resourcev3.ClusterType:  clusters,
		})
		if err != nil {
			t.Fatalf("cachev3.NewSnapshot: %v", err)
		}
		if err := snap.ConstructVersionMap(); err != nil {
			t.Fatalf("ConstructVersionMap: %v", err)
		}
		return snap, version
	}

	gw1, statuses1 := gatewayapi.Translate(in)
	if !statuses1.AccessApplications[appKey].Accepted {
		t.Fatalf("AccessApplication rejected: %#v", statuses1.AccessApplications[appKey])
	}
	var basePort, newPubPort, protPort int
	var newPubDomainName string
	for _, d := range gw1.Domains {
		switch {
		case d.Name == "web":
			basePort = int(d.EnvoyPort)
		case d.AccessApplication == appKey.String():
			protPort = int(d.EnvoyPort)
		case d.Guard == ir.GuardUnprotected && !d.Protected && d.EnvoyPort != 18080 && len(d.VirtualHosts) > 0 && d.VirtualHosts[0].Hostname == "app.example.com":
			newPubPort = int(d.EnvoyPort)
			newPubDomainName = d.Name
		}
	}
	if basePort != 18080 || newPubPort == 0 || protPort == 0 {
		t.Fatalf("unexpected ports base=%d newPub=%d prot=%d domains=%#v", basePort, newPubPort, protPort, gw1.Domains)
	}

	gwKey := types.NamespacedName{Namespace: "demo", Name: "gateway"}
	caSecret, _ := buildRenderedXDSDir(t, gwKey, bootstrap.Options{NodeCluster: gwKey.String()})
	serverTLS, err := pki.ServerTLSConfig(caSecret)
	if err != nil {
		t.Fatalf("ServerTLSConfig: %v", err)
	}
	xdsAddr := reserveLoopbackAddr(t)
	srv, err := xdsserver.New(xdsserver.Options{Address: xdsAddr, TLSConfig: serverTLS})
	if err != nil {
		t.Fatalf("xdsserver.New: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	srvErr := make(chan error, 1)
	go func() { srvErr <- srv.Start(ctx) }()

	proxy := startBlackholeProxy(t, xdsAddr)
	_, proxyPort, err := net.SplitHostPort(proxy.addr)
	if err != nil {
		t.Fatal(err)
	}

	xdsDir := writeRenderedXDSMaterial(t, gwKey, caSecret, bootstrap.Options{
		NodeCluster: gwKey.String(),
		XDSAddress:  "flareway-xds.flareway-system.svc.cluster.local:" + proxyPort,
	})
	snap1, ver1 := buildDockerDynamicSnap(gw1)
	if err := srv.SetSnapshot(ctx, gwKey.String(), snap1); err != nil {
		t.Fatalf("SetSnapshot v1: %v", err)
	}

	podID := dataplane.EnvoyNodeID(gwKey.Namespace, gwKey.Name, "upgrade-pod-1")
	containerName := "flareway-envoy-upgrade-" + strconv.Itoa(os.Getpid()) + "-" + strconv.FormatInt(time.Now().UnixNano(), 36)
	if out, err := exec.CommandContext(ctx,
		"docker", "run", "-d", "--name", containerName,
		"--dns", "127.0.0.1",
		"--add-host", "host.docker.internal:host-gateway",
		"--add-host", "flareway-xds.flareway-system.svc.cluster.local:host-gateway",
		"-p", "127.0.0.1::"+strconv.Itoa(basePort),
		"-p", "127.0.0.1::"+strconv.Itoa(newPubPort),
		"-p", "127.0.0.1::"+strconv.Itoa(protPort),
		"-v", xdsDir+":/etc/flareway/xds:ro",
		envoyImage,
		"envoy",
		"-c", "/etc/flareway/xds/bootstrap.yaml",
		"--service-node", podID,
		"--service-cluster", gwKey.String(),
		"--concurrency", "1",
		"--disable-hot-restart",
	).CombinedOutput(); err != nil {
		t.Fatalf("start Envoy container: %v\n%s", err, out)
	}
	t.Cleanup(func() {
		cleanupCtx, cleanupCancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cleanupCancel()
		_ = exec.CommandContext(cleanupCtx, "docker", "rm", "-f", containerName).Run()
	})

	addr18080 := "http://" + dockerPort(t, containerName, basePort)
	addrNewPub := "http://" + dockerPort(t, containerName, newPubPort)

	// Wait for v1 ACK and verify transition-phase Envoy behavior.
	checkServerAlive := func(cancelWait context.CancelFunc) error {
		select {
		case err := <-srvErr:
			srvErr <- err
			cancelWait()
			if err == nil {
				return errors.New("xDS server exited unexpectedly")
			}
			return fmt.Errorf("xDS server exited: %w", err)
		default:
			return nil
		}
	}
	wait1Ctx, wait1Cancel := context.WithTimeout(ctx, 15*time.Second)
	defer wait1Cancel()
	if err := waitForHTTP(wait1Ctx, 200*time.Millisecond, func() (int, string, error) {
		if err := checkServerAlive(wait1Cancel); err != nil {
			return 0, "", err
		}
		if !srv.IsACKedForNodes(gwKey.String(), ver1, []string{podID}) {
			return 0, "", fmt.Errorf("waiting for v1 ACK")
		}
		req, _ := http.NewRequest(http.MethodGet, addr18080+"/health", nil)
		req.Host = "app.example.com"
		req.Header.Set("Cf-Access-Jwt-Assertion", "spoofed-jwt")
		return doEnvoyRequest(req)
	}, http.StatusOK); err != nil {
		t.Fatalf("during upgrade transition, 18080 app.example.com /health must return 200 OK: %v\n%s", err, containerLogs(containerName))
	}
	reqHealth18080, _ := http.NewRequest(http.MethodGet, addr18080+"/health", nil)
	reqHealth18080.Host = "app.example.com"
	reqHealth18080.Header.Set("Cf-Access-Jwt-Assertion", "spoofed-jwt")
	status, body, err := doEnvoyRequest(reqHealth18080)
	if err != nil || status != http.StatusOK {
		t.Fatalf("18080 app.example.com /health = (%d, %v), want 200", status, err)
	}
	assertStrippedAccessHeaders(t, body, "legacy-shadow-18080")

	reqAdmin18080, _ := http.NewRequest(http.MethodGet, addr18080+"/admin", nil)
	reqAdmin18080.Host = "app.example.com"
	if status, _, err := doEnvoyRequest(reqAdmin18080); err != nil || status != http.StatusNotFound {
		t.Fatalf("18080 app.example.com /admin = (%d, %v), want 404 (must not fall through to wildcard backend)", status, err)
	}

	reqOther18080, _ := http.NewRequest(http.MethodGet, addr18080+"/", nil)
	reqOther18080.Host = "other.example.com"
	if status, _, err := doEnvoyRequest(reqOther18080); err != nil || status != http.StatusOK {
		t.Fatalf("18080 other.example.com / = (%d, %v), want 200", status, err)
	}

	reqHealthNew, _ := http.NewRequest(http.MethodGet, addrNewPub+"/health", nil)
	reqHealthNew.Host = "app.example.com"
	if status, _, err := doEnvoyRequest(reqHealthNew); err != nil || status != http.StatusOK {
		t.Fatalf("newPubPort (%d) app.example.com /health = (%d, %v), want 200", newPubPort, status, err)
	}

	// Simulate post-ACK re-translation (Status.Hostnames dropped legacy web-public) and push v2 to same Envoy.
	in.CloudflareTunnel.Status.Hostnames[0].ProtectionDomain = newPubDomainName
	in.CloudflareTunnel.Status.Hostnames[0].AppliedVersion = 2
	gw2, _ := gatewayapi.Translate(in)
	snap2, ver2 := buildDockerDynamicSnap(gw2)
	if err := srv.SetSnapshot(ctx, gwKey.String(), snap2); err != nil {
		t.Fatalf("SetSnapshot v2: %v", err)
	}

	wait2Ctx, wait2Cancel := context.WithTimeout(ctx, 15*time.Second)
	defer wait2Cancel()
	if err := waitForHTTP(wait2Ctx, 200*time.Millisecond, func() (int, string, error) {
		if err := checkServerAlive(wait2Cancel); err != nil {
			return 0, "", err
		}
		if !srv.IsACKedForNodes(gwKey.String(), ver2, []string{podID}) {
			return 0, "", fmt.Errorf("waiting for v2 ACK")
		}
		req, _ := http.NewRequest(http.MethodGet, addr18080+"/health", nil)
		req.Host = "app.example.com"
		return doFreshEnvoyRequest(req)
	}, http.StatusForbidden); err != nil {
		t.Fatalf("post-ACK 18080 app.example.com /health must return 403 Forbidden: %v\n%s", err, containerLogs(containerName))
	}

	if status, _, err := doFreshEnvoyRequest(reqHealthNew); err != nil || status != http.StatusOK {
		t.Fatalf("post-ACK newPubPort (%d) app.example.com /health = (%d, %v), want 200", newPubPort, status, err)
	}
	if status, _, err := doFreshEnvoyRequest(reqOther18080); err != nil || status != http.StatusOK {
		t.Fatalf("post-ACK 18080 other.example.com / = (%d, %v), want 200", status, err)
	}

	cancel()
	proxy.close()
	select {
	case err := <-srvErr:
		if err != nil && !errors.Is(err, context.Canceled) && !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("xds server exited with error: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("timed out waiting for xds server shutdown")
	}
}

// Finding 1 Envoy test: newly declared sibling listener literally named "web-public"
// in Gateway.Spec.Listeners while persisted status still uses "web-public" on wildcard "web"
// must preserve 200 /health on 18080 until post-ACK cleanup.
func TestEnvoyPublicWildcardLegacyCarveOutWithNewSiblingSpecListener(t *testing.T) {
	requireDocker(t)

	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate RSA key: %v", err)
	}
	echoPort := startHeaderEchoOrigin(t, mustJWKS(t, &key.PublicKey))

	appKey := types.NamespacedName{Namespace: "demo", Name: "admin-app"}
	in := wildcardAccessInputs([]string{"app.example.com", "other.example.com", "new-sibling.example.com"}, appKey)
	in.CloudflareAccount.Spec.Grants[0].Hostnames = []string{"*.example.com"}
	in.CloudflareAccount.Spec.Grants[0].UnprotectedHostnames = []string{"*.example.com"}
	in.Gateway.Spec.Listeners = []gatewayv1.Listener{
		{Name: "web", Hostname: new(gatewayv1.Hostname("*.example.com")), Port: 80, Protocol: gatewayv1.HTTPProtocolType},
		{Name: "web-public", Hostname: new(gatewayv1.Hostname("new-sibling.example.com")), Port: 80, Protocol: gatewayv1.HTTPProtocolType},
	}

	adminRule := gatewayv1.SectionName("admin")
	healthRule := gatewayv1.SectionName("health")
	siblingRule := gatewayv1.SectionName("sibling")
	pathType := gatewayv1.PathMatchPathPrefix
	port := gatewayv1.PortNumber(8080)
	in.HTTPRoutes = []gatewayv1.HTTPRoute{
		{
			ObjectMeta: metav1.ObjectMeta{Name: "route-app", Namespace: "demo", Generation: 1, CreationTimestamp: metav1.NewTime(time.Unix(1, 0))},
			Spec: gatewayv1.HTTPRouteSpec{
				CommonRouteSpec: gatewayv1.CommonRouteSpec{ParentRefs: []gatewayv1.ParentReference{{Name: "gateway", SectionName: new(gatewayv1.SectionName("web"))}}},
				Hostnames:       []gatewayv1.Hostname{"app.example.com"},
				Rules: []gatewayv1.HTTPRouteRule{
					{
						Name:        &adminRule,
						Matches:     []gatewayv1.HTTPRouteMatch{{Path: &gatewayv1.HTTPPathMatch{Type: &pathType, Value: new("/admin")}}},
						BackendRefs: []gatewayv1.HTTPBackendRef{{BackendRef: gatewayv1.BackendRef{BackendObjectReference: gatewayv1.BackendObjectReference{Name: "backend", Port: &port}}}},
					},
					{
						Name:        &healthRule,
						Matches:     []gatewayv1.HTTPRouteMatch{{Path: &gatewayv1.HTTPPathMatch{Type: &pathType, Value: new("/health")}}},
						BackendRefs: []gatewayv1.HTTPBackendRef{{BackendRef: gatewayv1.BackendRef{BackendObjectReference: gatewayv1.BackendObjectReference{Name: "backend", Port: &port}}}},
					},
				},
			},
		},
		{
			ObjectMeta: metav1.ObjectMeta{Name: "route-sibling", Namespace: "demo", Generation: 1, CreationTimestamp: metav1.NewTime(time.Unix(2, 0))},
			Spec: gatewayv1.HTTPRouteSpec{
				CommonRouteSpec: gatewayv1.CommonRouteSpec{ParentRefs: []gatewayv1.ParentReference{{Name: "gateway", SectionName: new(gatewayv1.SectionName("web-public"))}}},
				Hostnames:       []gatewayv1.Hostname{"new-sibling.example.com"},
				Rules: []gatewayv1.HTTPRouteRule{{
					Name:        &siblingRule,
					Matches:     []gatewayv1.HTTPRouteMatch{{Path: &gatewayv1.HTTPPathMatch{Type: &pathType, Value: new("/")}}},
					BackendRefs: []gatewayv1.HTTPBackendRef{{BackendRef: gatewayv1.BackendRef{BackendObjectReference: gatewayv1.BackendObjectReference{Name: "backend", Port: &port}}}},
				}},
			},
		},
	}

	app := in.AccessApplications[0]
	app.Spec.TargetRefs = []gatewayv1.LocalPolicyTargetReferenceWithSectionName{{
		LocalPolicyTargetReference: gatewayv1.LocalPolicyTargetReference{Group: gatewayv1.GroupName, Kind: "HTTPRoute", Name: "route-app"},
		SectionName:                &adminRule,
	}}
	in.AccessApplications = []v1alpha1.AccessApplication{app}
	in.CloudflareTunnel.Status.Listeners = []v1alpha1.CloudflareTunnelListenerStatus{{
		Name:     "web",
		Exposure: v1alpha1.ExposurePublic,
		ProtectionDomains: []v1alpha1.CloudflareProtectionDomainStatus{
			{Name: "web", EnvoyPort: 18080},
			{Name: "web-public", EnvoyPort: 18080},
		},
	}}
	in.CloudflareTunnel.Status.Hostnames = []v1alpha1.CloudflareTunnelHostnameStatus{
		{Hostname: "app.example.com", ProtectionDomain: "web-public", Guard: v1alpha1.HostnameGuardUnprotected, AppliedVersion: 1},
		{Hostname: "app.example.com", ProtectionDomain: "web-access-demo-admin-app", AccessApplication: appKey.String(), Guard: v1alpha1.HostnameGuardForwarding, AppliedVersion: 1},
	}

	gw1, _ := gatewayapi.Translate(in)
	var basePort, newPubPort int
	var newPubDomainName string
	for _, d := range gw1.Domains {
		switch {
		case d.Name == "web":
			basePort = int(d.EnvoyPort)
		case d.ListenerName == "web" && !d.ShadowOnly && d.Guard == ir.GuardUnprotected && !d.Protected && d.EnvoyPort != 18080 && len(d.VirtualHosts) > 0 && d.VirtualHosts[0].Hostname == "app.example.com":
			newPubPort = int(d.EnvoyPort)
			newPubDomainName = d.Name
		}
	}
	if basePort != 18080 || newPubPort == 0 {
		t.Fatalf("unexpected ports base=%d newPub=%d domains=%#v", basePort, newPubPort, gw1.Domains)
	}

	buildDockerDynamicSnap := func(gw *ir.Gateway) (*cachev3.Snapshot, string) {
		raw, err := translator.Build(gw, nil)
		if err != nil {
			t.Fatalf("translator.Build: %v", err)
		}
		version := raw.GetVersion(resourcev3.ListenerType)
		jwksURI := localOriginURI(echoPort)
		var listeners, routes, clusters []typesv3.Resource
		for _, res := range raw.GetResources(resourcev3.ListenerType) {
			cloned := proto.Clone(res).(*listenerv3.Listener)
			cloned.GetAddress().GetSocketAddress().Address = "0.0.0.0"
			if err := rewriteJWTFilter(cloned, jwksURI); err != nil && !strings.Contains(err.Error(), "not found") {
				t.Fatalf("rewriteJWTFilter: %v", err)
			}
			listeners = append(listeners, cloned)
		}
		for _, res := range raw.GetResources(resourcev3.RouteType) {
			routes = append(routes, res)
		}
		for _, res := range raw.GetResources(resourcev3.ClusterType) {
			cloned := proto.Clone(res).(*clusterv3.Cluster)
			setClusterEndpoint(cloned, "host.docker.internal", echoPort)
			if strings.HasPrefix(cloned.Name, "flareway-jwks-") {
				cloned.TransportSocket = nil
			}
			clusters = append(clusters, cloned)
		}
		snap, err := cachev3.NewSnapshot(version, map[resourcev3.Type][]typesv3.Resource{
			resourcev3.ListenerType: listeners,
			resourcev3.RouteType:    routes,
			resourcev3.ClusterType:  clusters,
		})
		if err != nil {
			t.Fatalf("cachev3.NewSnapshot: %v", err)
		}
		if err := snap.ConstructVersionMap(); err != nil {
			t.Fatalf("ConstructVersionMap: %v", err)
		}
		return snap, version
	}

	gwKey := types.NamespacedName{Namespace: "demo", Name: "gateway"}
	caSecret, _ := buildRenderedXDSDir(t, gwKey, bootstrap.Options{NodeCluster: gwKey.String()})
	serverTLS, err := pki.ServerTLSConfig(caSecret)
	if err != nil {
		t.Fatalf("ServerTLSConfig: %v", err)
	}
	xdsAddr := reserveLoopbackAddr(t)
	srv, err := xdsserver.New(xdsserver.Options{Address: xdsAddr, TLSConfig: serverTLS})
	if err != nil {
		t.Fatalf("xdsserver.New: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	srvErr := make(chan error, 1)
	go func() { srvErr <- srv.Start(ctx) }()

	proxy := startBlackholeProxy(t, xdsAddr)
	_, proxyPort, err := net.SplitHostPort(proxy.addr)
	if err != nil {
		t.Fatal(err)
	}

	xdsDir := writeRenderedXDSMaterial(t, gwKey, caSecret, bootstrap.Options{
		NodeCluster: gwKey.String(),
		XDSAddress:  "flareway-xds.flareway-system.svc.cluster.local:" + proxyPort,
	})
	snap1, ver1 := buildDockerDynamicSnap(gw1)
	if err := srv.SetSnapshot(ctx, gwKey.String(), snap1); err != nil {
		t.Fatalf("SetSnapshot v1: %v", err)
	}

	podID := dataplane.EnvoyNodeID(gwKey.Namespace, gwKey.Name, "upgrade-sibling-pod-1")
	containerName := "flareway-envoy-sibling-" + strconv.Itoa(os.Getpid()) + "-" + strconv.FormatInt(time.Now().UnixNano(), 36)
	if out, err := exec.CommandContext(ctx,
		"docker", "run", "-d", "--name", containerName,
		"--dns", "127.0.0.1",
		"--add-host", "host.docker.internal:host-gateway",
		"--add-host", "flareway-xds.flareway-system.svc.cluster.local:host-gateway",
		"-p", "127.0.0.1::"+strconv.Itoa(basePort),
		"-p", "127.0.0.1::"+strconv.Itoa(newPubPort),
		"-v", xdsDir+":/etc/flareway/xds:ro",
		envoyImage,
		"envoy",
		"-c", "/etc/flareway/xds/bootstrap.yaml",
		"--service-node", podID,
		"--service-cluster", gwKey.String(),
		"--concurrency", "1",
		"--disable-hot-restart",
	).CombinedOutput(); err != nil {
		t.Fatalf("start Envoy container: %v\n%s", err, out)
	}
	t.Cleanup(func() {
		cleanupCtx, cleanupCancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cleanupCancel()
		_ = exec.CommandContext(cleanupCtx, "docker", "rm", "-f", containerName).Run()
	})

	addr18080 := "http://" + dockerPort(t, containerName, basePort)
	checkServerAlive := func(cancelWait context.CancelFunc) error {
		select {
		case err := <-srvErr:
			srvErr <- err
			cancelWait()
			if err == nil {
				return errors.New("xDS server exited unexpectedly")
			}
			return fmt.Errorf("xDS server exited: %w", err)
		default:
			return nil
		}
	}
	wait1Ctx, wait1Cancel := context.WithTimeout(ctx, 15*time.Second)
	defer wait1Cancel()
	if err := waitForHTTP(wait1Ctx, 200*time.Millisecond, func() (int, string, error) {
		if err := checkServerAlive(wait1Cancel); err != nil {
			return 0, "", err
		}
		if !srv.IsACKedForNodes(gwKey.String(), ver1, []string{podID}) {
			return 0, "", fmt.Errorf("waiting for v1 ACK")
		}
		req, _ := http.NewRequest(http.MethodGet, addr18080+"/health", nil)
		req.Host = "app.example.com"
		return doEnvoyRequest(req)
	}, http.StatusOK); err != nil {
		t.Fatalf("with newly declared spec sibling web-public, 18080 app.example.com /health must return 200 OK: %v\n%s", err, containerLogs(containerName))
	}

	// Simulate post-PUT Reconcile 2 while connector is STILL on v1:
	// Status.Listeners now includes both "web" and newly persisted sibling "web-public",
	// ConfigApplied=False/Pending (Desired=2, Applied=1), and Status.LegacyCarveOuts
	// retains (web, app.example.com) -> web-public:18080. Envoy MUST keep 200 OK on 18080.
	in.CloudflareTunnel.Status.ConfigVersion = v1alpha1.CloudflareTunnelConfigVersion{Desired: 2, Applied: 1}
	in.CloudflareTunnel.Status.Conditions = []metav1.Condition{{
		Type:   v1alpha1.CloudflareTunnelConditionConfigApplied,
		Status: metav1.ConditionFalse,
		Reason: "Pending",
	}}
	in.CloudflareTunnel.Status.Listeners = []v1alpha1.CloudflareTunnelListenerStatus{
		{
			Name:     "web",
			Exposure: v1alpha1.ExposurePublic,
			ProtectionDomains: []v1alpha1.CloudflareProtectionDomainStatus{
				{Name: "web", EnvoyPort: 18080},
				{Name: newPubDomainName, EnvoyPort: int32(newPubPort)},
			},
		},
		{
			Name:     "web-public",
			Exposure: v1alpha1.ExposurePublic,
			ProtectionDomains: []v1alpha1.CloudflareProtectionDomainStatus{
				{Name: "web-public", EnvoyPort: 18081},
			},
		},
	}
	in.CloudflareTunnel.Status.LegacyCarveOuts = []v1alpha1.CloudflareTunnelLegacyCarveOutStatus{{
		Hostname:         "app.example.com",
		Listener:         "web",
		ProtectionDomain: "web-public",
		EnvoyPort:        18080,
	}}
	gwPostPUT, _ := gatewayapi.Translate(in)
	hasShadowPostPUT := false
	for _, d := range gwPostPUT.Domains {
		if d.ShadowOnly && d.ListenerName == "web" && d.LegacyProtectionDomain == "web-public" && d.EnvoyPort == int32(basePort) {
			hasShadowPostPUT = true
			break
		}
	}
	if !hasShadowPostPUT {
		t.Fatalf("post-PUT Reconcile 2 (connector still v1) must retain ShadowOnly domain for web-public on port %d; domains=%#v", basePort, gwPostPUT.Domains)
	}
	snapPostPUT, verPostPUT := buildDockerDynamicSnap(gwPostPUT)
	if err := srv.SetSnapshot(ctx, gwKey.String(), snapPostPUT); err != nil {
		t.Fatalf("SetSnapshot post-PUT v1: %v", err)
	}
	waitPostPUTCtx, waitPostPUTCancel := context.WithTimeout(ctx, 15*time.Second)
	defer waitPostPUTCancel()
	if err := waitForHTTP(waitPostPUTCtx, 200*time.Millisecond, func() (int, string, error) {
		if err := checkServerAlive(waitPostPUTCancel); err != nil {
			return 0, "", err
		}
		if !srv.IsACKedForNodes(gwKey.String(), verPostPUT, []string{podID}) {
			return 0, "", fmt.Errorf("waiting for post-PUT v1 ACK")
		}
		req, _ := http.NewRequest(http.MethodGet, addr18080+"/health", nil)
		req.Host = "app.example.com"
		return doFreshEnvoyRequest(req)
	}, http.StatusOK); err != nil {
		t.Fatalf("post-PUT Reconcile 2 (connector still v1) 18080 app.example.com /health must remain 200 OK: %v\n%s", err, containerLogs(containerName))
	}
	// Verify worker threads finished applying verPostPUT and still serve 200 OK consistently.
	for range 3 {
		time.Sleep(100 * time.Millisecond)
		req, _ := http.NewRequest(http.MethodGet, addr18080+"/health", nil)
		req.Host = "app.example.com"
		if status, body, err := doFreshEnvoyRequest(req); err != nil || status != http.StatusOK {
			t.Fatalf("post-PUT Reconcile 2 settled 18080 app.example.com /health = (%d, %q, %v), want 200", status, body, err)
		}
	}

	in.CloudflareTunnel.Status.ConfigVersion.Applied = 2
	in.CloudflareTunnel.Status.Conditions[0].Status = metav1.ConditionTrue
	in.CloudflareTunnel.Status.Conditions[0].Reason = "Applied"
	in.CloudflareTunnel.Status.LegacyCarveOuts = nil
	in.CloudflareTunnel.Status.Hostnames[0].ProtectionDomain = newPubDomainName
	in.CloudflareTunnel.Status.Hostnames[0].AppliedVersion = 2
	gw2, _ := gatewayapi.Translate(in)
	for _, d := range gw2.Domains {
		if d.ShadowOnly {
			t.Fatalf("post-ACK v2 must not retain ShadowOnly domain %#v", d)
		}
	}
	snap2, ver2 := buildDockerDynamicSnap(gw2)
	if err := srv.SetSnapshot(ctx, gwKey.String(), snap2); err != nil {
		t.Fatalf("SetSnapshot v2: %v", err)
	}
	wait2Ctx, wait2Cancel := context.WithTimeout(ctx, 15*time.Second)
	defer wait2Cancel()
	if err := waitForHTTP(wait2Ctx, 200*time.Millisecond, func() (int, string, error) {
		if err := checkServerAlive(wait2Cancel); err != nil {
			return 0, "", err
		}
		if !srv.IsACKedForNodes(gwKey.String(), ver2, []string{podID}) {
			return 0, "", fmt.Errorf("waiting for v2 ACK")
		}
		req, _ := http.NewRequest(http.MethodGet, addr18080+"/health", nil)
		req.Host = "app.example.com"
		return doFreshEnvoyRequest(req)
	}, http.StatusForbidden); err != nil {
		t.Fatalf("post-ACK 18080 app.example.com /health must return 403 Forbidden: %v\n%s", err, containerLogs(containerName))
	}

	cancel()
	proxy.close()
	select {
	case err := <-srvErr:
		if err != nil && !errors.Is(err, context.Canceled) && !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("xds server exited with error: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("timed out waiting for xds server shutdown")
	}
}

func doFreshEnvoyRequest(request *http.Request) (int, string, error) {
	transport := &http.Transport{DisableKeepAlives: true}
	defer transport.CloseIdleConnections()
	client := &http.Client{Timeout: 5 * time.Second, Transport: transport}
	response, err := client.Do(request)
	if err != nil {
		return 0, "", err
	}
	defer func() { _ = response.Body.Close() }()
	body, err := io.ReadAll(io.LimitReader(response.Body, 64<<10))
	if err != nil {
		return response.StatusCode, "", err
	}
	return response.StatusCode, string(body), nil
}
