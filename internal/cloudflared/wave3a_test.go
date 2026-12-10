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

package cloudflared

import (
	"strings"
	"testing"

	"github.com/isac322/flareway/internal/ir"
)

func TestWave3A_GatewayCompileHardening(t *testing.T) {
	t.Run("anchorCloudflaredRegex always wraps alternation safely", func(t *testing.T) {
		got := anchorCloudflaredRegex("(?:a)|(?:b)")
		if got != "^(?:(?:a)|(?:b))$" {
			t.Fatalf("anchorCloudflaredRegex = %q", got)
		}
		if got2 := anchorCloudflaredRegex("^(?:a)|(?:b)$"); got2 != "^(?:^(?:a)|(?:b)$)$" {
			t.Fatalf("anchorCloudflaredRegex bypassed wrapper: %q", got2)
		}
	})

	t.Run("normalized PathPrefix trailing slash, AccessDenied skip, and empty Type", func(t *testing.T) {
		paths, err := forwardingPaths([]ir.Route{
			{Match: ir.PathMatch{Type: ir.PathMatchPathPrefix, Value: "/v2/"}},
			{Match: ir.PathMatch{Type: "", Value: "/v1"}},
			{Match: ir.PathMatch{Type: ir.PathMatchPathPrefix, Value: "/admin"}, AccessDenied: true},
		})
		if err != nil {
			t.Fatalf("forwardingPaths() error = %v", err)
		}
		if len(paths) != 2 || paths[0].pattern != "^/v2(/|$)" || paths[1].pattern != "^/v1(/|$)" {
			t.Fatalf("patterns = %#v", paths)
		}
	})

	t.Run("invalid or empty RE2 regex returns compile error", func(t *testing.T) {
		gw := &ir.Gateway{
			Cloudflare: &ir.Cloudflare{AccountID: "acct"},
			Listeners:  []ir.Listener{{Name: "public", Exposure: ir.ExposurePublic}},
			Domains: []ir.ProtectionDomain{{
				Name:         "bad-regex",
				ListenerName: "public",
				EnvoyPort:    18080,
				Guard:        ir.GuardUnprotected,
				IngressPaths: []ir.PathMatch{{Type: ir.PathMatchRegularExpression, Value: "[unclosed"}},
				VirtualHosts: []ir.VirtualHost{{Hostname: "app.example.com"}},
			}},
		}
		if _, _, err := Compile(gw); err == nil {
			t.Fatal("expected invalid RE2 compile error")
		}
		gw.Domains[0].IngressPaths[0].Value = ""
		if _, _, err := Compile(gw); err == nil {
			t.Fatal("expected empty RE2 compile error")
		}
	})

	t.Run("normalized hostnames and shadowed (hostname, path) deduplication", func(t *testing.T) {
		gw := &ir.Gateway{
			Cloudflare: &ir.Cloudflare{AccountID: "acct"},
			Listeners:  []ir.Listener{{Name: "public", Exposure: ir.ExposurePublic}},
			Domains: []ir.ProtectionDomain{
				{
					Name: "public-v2", ListenerName: "public", EnvoyPort: 18080, Guard: ir.GuardUnprotected,
					IngressPaths: []ir.PathMatch{{Type: ir.PathMatchPathPrefix, Value: "/v2"}},
					VirtualHosts: []ir.VirtualHost{{Hostname: "API.example.com."}},
				},
				{
					Name: "blocked-v2", ListenerName: "public", EnvoyPort: 18081, Protected: true, Guard: ir.GuardBlocked,
					IngressPaths: []ir.PathMatch{{Type: ir.PathMatchPathPrefix, Value: "/v2"}},
					VirtualHosts: []ir.VirtualHost{{Hostname: "api.example.com"}},
				},
			},
		}
		cfg := mustCompileConfig(t, gw)
		var count int
		for _, r := range cfg.Ingress {
			if r.Hostname == "api.example.com" && r.Path == "^/v2(/|$)" {
				count++
				if r.Service != "http_status:403" {
					t.Fatalf("surviving rule service = %q, want http_status:403", r.Service)
				}
			}
		}
		if count != 1 {
			t.Fatalf("shadowed rule count = %d, want 1", count)
		}
	})
}

func TestWave3A_DirectConfigValidationHardening(t *testing.T) {
	status404 := ir.TunnelIngressService{HTTPStatus: &ir.TunnelHTTPStatusService{Code: 404}}
	validHTTP := ir.TunnelIngressService{HTTP: &ir.TunnelAddressService{Address: "origin.internal:8080"}}

	cases := []struct {
		name string
		cfg  ir.TunnelConfiguration
		want string
	}{
		{
			name: "address host rejects whitespace/injection characters",
			cfg: ir.TunnelConfiguration{Ingress: []ir.TunnelIngress{
				{Hostname: "a.example.com", Service: ir.TunnelIngressService{HTTP: &ir.TunnelAddressService{Address: "bad host/path:80"}}},
				{Service: status404},
			}},
			want: "host",
		},
		{
			name: "unix rejects CRLF and root path",
			cfg: ir.TunnelConfiguration{Ingress: []ir.TunnelIngress{
				{Hostname: "a.example.com", Service: ir.TunnelIngressService{Unix: &ir.TunnelUnixService{Path: "/"}}},
				{Service: status404},
			}},
			want: "non-root absolute path",
		},
		{
			name: "unixTLS rejects control character",
			cfg: ir.TunnelConfiguration{Ingress: []ir.TunnelIngress{
				{Hostname: "a.example.com", Service: ir.TunnelIngressService{UnixTLS: &ir.TunnelUnixService{Path: "/var/run/app.sock\n"}}},
				{Service: status404},
			}},
			want: "non-root absolute path",
		},
		{
			name: "non-last wildcard catch-all rejected",
			cfg: ir.TunnelConfiguration{Ingress: []ir.TunnelIngress{
				{Hostname: "*", Service: validHTTP},
				{Service: status404},
			}},
			want: "wildcard catch-all",
		},
		{
			name: "hostname exceeding 253 chars rejected",
			cfg: ir.TunnelConfiguration{Ingress: []ir.TunnelIngress{
				{Hostname: strings.Repeat("a.", 126) + "ab", Service: validHTTP},
				{Service: status404},
			}},
			want: "253",
		},
		{
			name: "top-level ipRules requires SOCKS5",
			cfg: ir.TunnelConfiguration{
				OriginRequest: &ir.OriginRequest{IPRules: []ir.OriginIPRule{{Prefix: "10.0.0.0/8", Allow: true}}},
				Ingress:       []ir.TunnelIngress{{Hostname: "a.example.com", Service: validHTTP}, {Service: status404}},
			},
			want: "ipRules requires",
		},
		{
			name: "httpHostHeader rejects CRLF",
			cfg: ir.TunnelConfiguration{Ingress: []ir.TunnelIngress{
				{Hostname: "a.example.com", Service: validHTTP, OriginRequest: &ir.OriginRequest{HTTPHostHeader: new("a.example.com\r\nX-Injected: 1")}},
				{Service: status404},
			}},
			want: "httpHostHeader",
		},
		{
			name: "originServerName rejects space",
			cfg: ir.TunnelConfiguration{Ingress: []ir.TunnelIngress{
				{Hostname: "a.example.com", Service: validHTTP, OriginRequest: &ir.OriginRequest{OriginServerName: new("tls example.com")}},
				{Service: status404},
			}},
			want: "originServerName",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, _, err := CompileDirect("acct", tc.cfg); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("CompileDirect error = %v, want substring %q", err, tc.want)
			}
		})
	}
}
