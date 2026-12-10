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

package ir

import (
	"testing"
)

func TestNormalizeAndCompareHostnames(t *testing.T) {
	if got := NormalizeHostname("API.Example.COM."); got != "api.example.com" {
		t.Fatalf("NormalizeHostname = %q, want api.example.com", got)
	}
	if !WildcardMatches("*.Example.COM.", "a.b.example.com.") {
		t.Fatal("expected multi-label normalized wildcard match")
	}
	if WildcardMatches("*.example.com", "example.com") {
		t.Fatal("wildcard must not match apex")
	}
	if CompareHostnames("API.example.com.", "*.example.com") >= 0 {
		t.Fatal("exact hostname must sort before wildcard regardless of case/trailing dot")
	}
	if CompareRouteHostnameSpecificity("*.a.example.com", "*.example.com.") >= 0 {
		t.Fatal("longer wildcard suffix must sort first")
	}
}

func TestPathMatchContainsAndOverlapsTrailingSlash(t *testing.T) {
	v2Slash := PathMatch{Type: PathMatchPathPrefix, Value: "/v2/"}
	exactV2 := PathMatch{Type: PathMatchExact, Value: "/v2"}
	exactV2Foo := PathMatch{Type: PathMatchExact, Value: "/v2/foo"}

	if v2Slash.Contains(exactV2) || v2Slash.Overlaps(exactV2) {
		t.Fatalf("/v2/ must not contain or overlap Exact /v2")
	}
	if !v2Slash.Contains(exactV2Foo) || !v2Slash.Overlaps(exactV2Foo) {
		t.Fatalf("/v2/ must contain and overlap Exact /v2/foo")
	}
	regex := PathMatch{Type: PathMatchRegularExpression, Value: "^/api/.*$"}
	if !regex.Overlaps(exactV2) {
		t.Fatal("regular expression path match conservatively overlaps sibling paths")
	}
}

func TestCompareRoutesHandlesEmptyMatchTypeAndTransitivity(t *testing.T) {
	defaultRoot := Route{Name: "root", Match: PathMatch{Type: "", Value: ""}}
	prefixAPI := Route{Name: "api", Match: PathMatch{Type: PathMatchPathPrefix, Value: "/api"}}
	if CompareRoutes(prefixAPI, defaultRoot) >= 0 {
		t.Fatal("/api prefix must precede implicit / prefix")
	}
	if CompareRoutes(defaultRoot, prefixAPI) <= 0 {
		t.Fatal("CompareRoutes must be antisymmetric between /api and implicit /")
	}
}

func TestInsertAccessDeniedRoutesPreservesWildcardCarveOut(t *testing.T) {
	existing := []Route{
		{
			Name:   "exact-open",
			Source: RouteSource{RouteHostname: "app.example.com"},
			Match:  PathMatch{Type: PathMatchPathPrefix, Value: "/open"},
		},
		{
			Name:   "wild-health",
			Source: RouteSource{RouteHostname: "*.example.com"},
			Match:  PathMatch{Type: PathMatchPathPrefix, Value: "/admin/health"},
		},
		{
			Name:   "wild-root",
			Source: RouteSource{RouteHostname: "*.example.com"},
			Match:  PathMatch{Type: PathMatchPathPrefix, Value: "/"},
		},
	}
	denied := []Route{
		{
			Name:         "deny-admin",
			Match:        PathMatch{Type: PathMatchPathPrefix, Value: "/admin"},
			AccessDenied: true,
		},
	}

	merged := InsertAccessDeniedRoutes(existing, denied)
	if len(merged) != 4 {
		t.Fatalf("merged length = %d, want 4: %#v", len(merged), merged)
	}
	// Must skip disjoint /open and more-specific /admin/health carve-out,
	// landing immediately ahead of wildcard catch-all /.
	wantOrder := []string{"exact-open", "wild-health", "deny-admin", "wild-root"}
	for i, want := range wantOrder {
		if merged[i].Name != want {
			t.Fatalf("merged[%d].Name = %q, want %q (all=%#v)", i, merged[i].Name, want, merged)
		}
	}
}

func TestIsAccessHeader(t *testing.T) {
	for _, h := range ReservedAccessHeaders {
		if !IsAccessHeader(h) {
			t.Fatalf("expected ReservedAccessHeader %q to satisfy IsAccessHeader", h)
		}
	}
	if !IsAccessHeader("CF-Access-Custom-Claim") {
		t.Fatal("expected arbitrary cf-access-* header to match IsAccessHeader")
	}
	if IsAccessHeader("Authorization") {
		t.Fatal("unexpected match for non-Access header")
	}
}
