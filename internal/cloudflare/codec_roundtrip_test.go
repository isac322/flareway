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

package cloudflare

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/cloudflare/cloudflare-go/v7/packages/pagination"
	"github.com/go-logr/logr"
	"golang.org/x/time/rate"
	"pgregory.net/rapid"

	v1alpha1 "github.com/isac322/flareway/api/v1alpha1"
)

func TestWave5CRapidAccessApplicationCodecRoundTrip(t *testing.T) {
	t.Parallel()

	sameSiteValues := []v1alpha1.AccessSameSiteCookieAttribute{
		"",
		v1alpha1.AccessSameSiteCookieLax,
		v1alpha1.AccessSameSiteCookieStrict,
		v1alpha1.AccessSameSiteCookieNone,
	}

	rapid.Check(t, func(rt *rapid.T) {
		domain := ""
		if rapid.Bool().Draw(rt, "hasDomain") {
			domain = rapid.SampledFrom([]string{"app.example.com", "sub.example.com/path"}).Draw(rt, "domain")
		}
		input := AccessApplicationInput{
			Type:                     AccessApplicationTypeSelfHosted,
			Name:                     rapid.StringMatching(`[a-z][a-z0-9-]{2,15}`).Draw(rt, "name"),
			Domain:                   domain,
			SessionDuration:          rapid.SampledFrom([]string{"1h", "24h"}).Draw(rt, "sessionDuration"),
			AllowedIDPs:              rapid.SliceOfDistinct(rapid.SampledFrom([]string{"idp-a", "idp-b", "idp-c"}), func(s string) string { return s }).Draw(rt, "idps"),
			CustomPages:              rapid.SliceOfDistinct(rapid.SampledFrom([]string{"page-1", "page-2"}), func(s string) string { return s }).Draw(rt, "pages"),
			Tags:                     rapid.SliceOfDistinct(rapid.SampledFrom([]string{"tag-a", "tag-b"}), func(s string) string { return s }).Draw(rt, "tags"),
			CustomDenyMessage:        rapid.SampledFrom([]string{"", "Access denied"}).Draw(rt, "denyMsg"),
			CustomDenyURL:            rapid.SampledFrom([]string{"", "https://deny.example.com"}).Draw(rt, "denyURL"),
			CustomNonIdentityDenyURL: rapid.SampledFrom([]string{"", "https://nonid.example.com"}).Draw(rt, "nonIDDenyURL"),
			SameSiteCookieAttribute:  rapid.SampledFrom(sameSiteValues).Draw(rt, "sameSite"),
			SkipInterstitial:         new(rapid.Bool().Draw(rt, "skipInterstitial")),
			EnableBindingCookie:      new(rapid.Bool().Draw(rt, "bindingCookie")),
			AppLauncherVisible:       new(rapid.Bool().Draw(rt, "launcher")),
			HTTPOnlyCookieAttribute:  new(rapid.Bool().Draw(rt, "httpOnly")),
			AutoRedirectToIdentity:   new(rapid.Bool().Draw(rt, "autoRedirect")),
			OptionsPreflightBypass:   new(false),
			AllowAuthenticateViaWARP: new(rapid.Bool().Draw(rt, "warpAuth")),
		}

		values, err := accessApplicationRequestValuesForMode(input, true)
		if err != nil {
			rt.Fatalf("accessApplicationRequestValuesForMode() error = %v", err)
		}
		wireType, err := accessApplicationTypeToWire(input.Type)
		if err != nil {
			rt.Fatalf("accessApplicationTypeToWire() error = %v", err)
		}
		values["id"] = "app-roundtrip"
		values["aud"] = "aud-roundtrip"
		values["type"] = wireType
		raw, err := json.Marshal(values)
		if err != nil {
			rt.Fatalf("json.Marshal() error = %v", err)
		}
		decoded, err := decodeAccessApplication(string(raw))
		if err != nil {
			rt.Fatalf("decodeAccessApplication(%s) error = %v", string(raw), err)
		}
		if !AccessApplicationMatchesInput(decoded, input) {
			rt.Fatalf("AccessApplicationMatchesInput returned false after JSON roundtrip:\ninput=%#v\ndecoded=%#v", input, decoded)
		}
	})
}

func TestWave5CPUTClearingAndEmptyDomainOmission(t *testing.T) {
	t.Parallel()

	const accountID = "0123456789abcdef0123456789abcdef"
	var mu sync.Mutex
	var captured []map[string]any
	var lastMethod string

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		bodyBytes, err := io.ReadAll(r.Body)
		if err != nil {
			t.Fatalf("read body: %v", err)
		}
		var body map[string]any
		if len(bodyBytes) > 0 {
			if err := json.Unmarshal(bodyBytes, &body); err != nil {
				t.Fatalf("unmarshal body: %v", err)
			}
		}
		mu.Lock()
		lastMethod = r.Method
		captured = append(captured, body)
		mu.Unlock()

		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/accounts/" + accountID + "/access/apps", "/accounts/" + accountID + "/access/apps/app-1":
			resp := map[string]any{"id": "app-1", "aud": "aud-1", "type": "self_hosted", "name": "app"}
			for k, v := range body {
				resp[k] = v
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"success": true, "result": resp})
		case "/accounts/" + accountID + "/access/policies", "/accounts/" + accountID + "/access/policies/pol-1":
			resp := map[string]any{"id": "pol-1", "name": "pol", "decision": "allow", "include": []any{map[string]any{"everyone": map[string]any{}}}}
			for k, v := range body {
				resp[k] = v
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"success": true, "result": resp})
		default:
			t.Fatalf("unexpected request: %s %s", r.Method, r.URL.Path)
		}
	}))
	t.Cleanup(srv.Close)

	client := New("test-token", accountID, logr.Discard(), WithBaseURL(srv.URL), WithLimiter(rate.NewLimiter(rate.Inf, 0)))
	ctx := context.Background()

	// Empty Domain must stay omitted on POST for SelfHosted without domain.
	if _, err := client.CreateAccessApplication(ctx, AccessScope{}, AccessApplicationInput{
		Type: AccessApplicationTypeSelfHosted,
		Name: "app-no-domain",
	}); err != nil {
		t.Fatalf("CreateAccessApplication(empty domain) error = %v", err)
	}
	mu.Lock()
	createBody := captured[len(captured)-1]
	mu.Unlock()
	if _, hasDomain := createBody["domain"]; hasDomain {
		t.Fatalf("POST unexpectedly included empty domain key: %#v", createBody)
	}

	// Clearing allowed_idps, custom_pages, and custom_deny_* must serialize explicit empties on PUT.
	clearInput := AccessApplicationInput{
		Type: AccessApplicationTypeSelfHosted,
		Name: "app",
	}
	staleObserved := AccessApplication{
		ID:                       "app-1",
		Type:                     AccessApplicationTypeSelfHosted,
		Name:                     "app",
		AllowedIDPs:              []string{"idp-old"},
		CustomPages:              []string{"page-old"},
		CustomDenyMessage:        "old deny",
		CustomDenyURL:            "https://old.example/deny",
		CustomNonIdentityDenyURL: "https://old.example/nonid",
	}
	if AccessApplicationMatchesInput(staleObserved, clearInput) {
		t.Fatal("AccessApplicationMatchesInput missed stale allowed_idps/custom_pages/custom_deny_* before PUT")
	}
	updated, err := client.UpdateAccessApplication(ctx, AccessScope{}, "app-1", clearInput)
	if err != nil {
		t.Fatalf("UpdateAccessApplication(clear) error = %v", err)
	}
	mu.Lock()
	updateBody := captured[len(captured)-1]
	method := lastMethod
	mu.Unlock()
	if method != http.MethodPut {
		t.Fatalf("expected PUT method, got %s", method)
	}
	if _, hasDomain := updateBody["domain"]; hasDomain {
		t.Fatalf("PUT unexpectedly included empty domain key: %#v", updateBody)
	}
	for _, sliceKey := range []string{"allowed_idps", "custom_pages"} {
		val, ok := updateBody[sliceKey].([]any)
		if !ok || len(val) != 0 {
			t.Fatalf("PUT %s = %#v, want explicit empty array []", sliceKey, updateBody[sliceKey])
		}
	}
	for _, strKey := range []string{"custom_deny_message", "custom_deny_url", "custom_non_identity_deny_url"} {
		val, ok := updateBody[strKey].(string)
		if !ok || val != "" {
			t.Fatalf("PUT %s = %#v, want explicit empty string", strKey, updateBody[strKey])
		}
	}
	if !AccessApplicationMatchesInput(updated, clearInput) {
		t.Fatalf("AccessApplicationMatchesInput failed after clearing PUT: %#v", updated)
	}

	// AccessPolicy PUT clears SessionDuration with explicit JSON null when empty; POST omits it.
	if _, err := client.CreateAccessPolicy(ctx, AccessPolicyInput{
		Name: "pol", Decision: "Allow", Include: []ResolvedAccessRule{{Kind: "everyone"}},
	}); err != nil {
		t.Fatalf("CreateAccessPolicy error = %v", err)
	}
	mu.Lock()
	polCreate := captured[len(captured)-1]
	mu.Unlock()
	if _, has := polCreate["session_duration"]; has {
		t.Fatalf("AccessPolicy POST unexpectedly serialized session_duration: %#v", polCreate)
	}
	if _, err := client.UpdateAccessPolicy(ctx, "pol-1", AccessPolicyInput{
		Name: "pol", Decision: "Allow", Include: []ResolvedAccessRule{{Kind: "everyone"}},
	}); err != nil {
		t.Fatalf("UpdateAccessPolicy error = %v", err)
	}
	mu.Lock()
	polUpdate := captured[len(captured)-1]
	mu.Unlock()
	if rawVal, exists := polUpdate["session_duration"]; !exists || rawVal != nil {
		t.Fatalf("AccessPolicy PUT session_duration = exists:%v val:%#v, want explicit null", exists, rawVal)
	}
}

func TestWave5CEnumBijectionsAndTolerantPagination(t *testing.T) {
	t.Parallel()

	for _, appType := range []AccessApplicationType{
		AccessApplicationTypeSelfHosted, AccessApplicationTypeSaaS, AccessApplicationTypeSSH,
		AccessApplicationTypeVNC, AccessApplicationTypeRDP, AccessApplicationTypeMCP,
		AccessApplicationTypeMCPPortal, AccessApplicationTypeBookmark,
		AccessApplicationTypeAppLauncher, AccessApplicationTypeWARP,
		AccessApplicationTypeBISO, AccessApplicationTypeDashSSO,
		AccessApplicationTypeProxyEndpoint, AccessApplicationTypeInfrastructure,
	} {
		wire, err := accessApplicationTypeToWire(appType)
		if err != nil {
			t.Fatalf("accessApplicationTypeToWire(%q) error = %v", appType, err)
		}
		if back := accessApplicationTypeFromWire(wire); back != appType {
			t.Fatalf("type bijection %q -> %q -> %q", appType, wire, back)
		}
	}
	for _, sameSite := range []v1alpha1.AccessSameSiteCookieAttribute{
		v1alpha1.AccessSameSiteCookieLax,
		v1alpha1.AccessSameSiteCookieStrict,
		v1alpha1.AccessSameSiteCookieNone,
	} {
		wire := accessSameSiteCookieToWire(sameSite)
		if back := accessSameSiteCookieFromWire(wire); back != sameSite {
			t.Fatalf("sameSite bijection %q -> %q -> %q", sameSite, wire, back)
		}
	}
	for _, nameFmt := range []AccessSaaSNameIDFormat{
		AccessSaaSNameIDFormatID, AccessSaaSNameIDFormatEmail,
	} {
		wire := accessSaaSNameIDFormatToWire(nameFmt)
		if back := accessSaaSNameIDFormatFromWire(wire); back != nameFmt {
			t.Fatalf("nameIDFormat bijection %q -> %q -> %q", nameFmt, wire, back)
		}
	}
	for _, attrFmt := range []AccessSaaSAttributeNameFormat{
		AccessSaaSAttributeNameFormatUnspecified, AccessSaaSAttributeNameFormatBasic, AccessSaaSAttributeNameFormatURI,
	} {
		wire := accessSaaSAttributeNameFormatToWire(attrFmt)
		if back := accessSaaSAttributeNameFormatFromWire(wire); back != attrFmt {
			t.Fatalf("attrFormat bijection %q -> %q -> %q", attrFmt, wire, back)
		}
	}
	for _, proto := range []AccessApplicationTargetProtocol{
		AccessApplicationTargetProtocolRDP, AccessApplicationTargetProtocolTCP, AccessApplicationTargetProtocolSSH,
	} {
		wire := accessTargetProtocolToWire(proto)
		if back := accessTargetProtocolFromWire(wire); back != proto {
			t.Fatalf("targetProtocol bijection %q -> %q -> %q", proto, wire, back)
		}
	}
	for _, dec := range []string{"Allow", "Deny", "NonIdentity", "Bypass"} {
		wire, err := accessReusablePolicyDecisionToWire(dec)
		if err != nil {
			t.Fatalf("accessReusablePolicyDecisionToWire(%q) error = %v", dec, err)
		}
		back, err := accessReusablePolicyDecisionFromWire(wire)
		if err != nil || back != dec {
			t.Fatalf("policy decision bijection %q -> %q -> %q (err=%v)", dec, wire, back, err)
		}
	}

	// Tolerant pagination skips undecodable items yet catches stalls when repeated pages contain only undecodable items.
	const accountID = "0123456789abcdef0123456789abcdef"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/accounts/"+accountID+"/access/policies" {
			_, _ = w.Write([]byte(`{
				"success": true,
				"result": [
					{"id":"pol-foreign","name":"foreign-unknown-rule","decision":"allow","include":[{"future_cf_rule":{}}]},
					{"id":"pol-bypass","name":"flareway-bypass","decision":"bypass","include":[{"everyone":{}}]}
				],
				"result_info":{"page":1,"per_page":100,"total_pages":1}
			}`))
			return
		}
		t.Fatalf("unexpected path %s", r.URL.Path)
	}))
	t.Cleanup(srv.Close)

	client := New("test-token", accountID, logr.Discard(), WithBaseURL(srv.URL), WithLimiter(rate.NewLimiter(rate.Inf, 0)))
	bypass, err := client.EnsureBypassPolicy(context.Background(), "flareway-bypass")
	if err != nil {
		t.Fatalf("EnsureBypassPolicy failed with brownfield undecodable policy: %v", err)
	}
	if bypass.ID != "pol-bypass" {
		t.Fatalf("EnsureBypassPolicy ID = %q, want pol-bypass", bypass.ID)
	}

	// Stall detection even when 100% of items are skipped/ignored.
	var stalled pagination.V4PagePaginationArray[string]
	if err := json.Unmarshal([]byte(`{"success":true,"result":["bad-1"],"result_info":{"page":1,"per_page":1,"total_pages":3}}`), &stalled); err != nil {
		t.Fatal(err)
	}
	if _, err := paginateV4Pages[string, string](
		context.Background(),
		"stall-test",
		1,
		func(_ context.Context, _ int64) (*pagination.V4PagePaginationArray[string], error) {
			return &stalled, nil
		},
		func(s string) string { return s },
		func(string) (string, bool, error) { return "", false, nil },
	); err == nil || !strings.Contains(err.Error(), "did not advance") {
		t.Fatalf("expected pagination stall error on repeated skipped page, got %v", err)
	}

	// Preserve identity-only Undecodable stubs only when both ID and Name (or Hostname)
	// are non-empty; partial or blank identities must fail closed so create recovery
	// and collision checks never miss an undecodable entry.
	var listMode string
	listSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/accounts/" + accountID + "/access/identity_providers":
			switch listMode {
			case "blank":
				_, _ = w.Write([]byte(`{"success":true,"result":[{"id":"","name":"","type":"future_idp","config":{}}],"result_info":{"page":1,"per_page":100,"total_pages":1}}`))
			case "id-only":
				_, _ = w.Write([]byte(`{"success":true,"result":[{"id":"idp-id-only","name":"","type":"future_idp","config":{}}],"result_info":{"page":1,"per_page":100,"total_pages":1}}`))
			case "name-only":
				_, _ = w.Write([]byte(`{"success":true,"result":[{"id":"","name":"idp-name-only","type":"future_idp","config":{}}],"result_info":{"page":1,"per_page":100,"total_pages":1}}`))
			default:
				_, _ = w.Write([]byte(`{"success":true,"result":[{"id":"idp-bad","name":"flareway-scim-pending-marker","type":"future_idp","config":{}},{"id":"idp-otp","name":"One-time PIN","type":"onetimepin","config":{}}],"result_info":{"page":1,"per_page":100,"total_pages":1}}`))
			}
		case "/accounts/" + accountID + "/access/policies":
			switch listMode {
			case "blank":
				_, _ = w.Write([]byte(`{"success":true,"result":[{"id":"","name":"","decision":"allow","include":[{"user_risk_score":{"user_risk_score":["critical"]}}]}],"result_info":{"page":1,"per_page":100,"total_pages":1}}`))
			case "id-only":
				_, _ = w.Write([]byte(`{"success":true,"result":[{"id":"pol-id-only","name":"","decision":"allow","include":[{"user_risk_score":{"user_risk_score":["critical"]}}]}],"result_info":{"page":1,"per_page":100,"total_pages":1}}`))
			case "name-only":
				_, _ = w.Write([]byte(`{"success":true,"result":[{"id":"","name":"pol-name-only","decision":"allow","include":[{"user_risk_score":{"user_risk_score":["critical"]}}]}],"result_info":{"page":1,"per_page":100,"total_pages":1}}`))
			case "undecodable-bypass":
				_, _ = w.Write([]byte(`{"success":true,"result":[{"id":"pol-bypass-bad","name":"flareway-bypass","decision":"bypass","include":[{"user_risk_score":{"user_risk_score":["critical"]}}]}],"result_info":{"page":1,"per_page":100,"total_pages":1}}`))
			default:
				_, _ = w.Write([]byte(`{"success":true,"result":[{"id":"pol-foreign","name":"foreign-unknown-rule","decision":"allow","include":[{"user_risk_score":{"user_risk_score":["critical"]}}]},{"id":"pol-bypass","name":"flareway-bypass","decision":"bypass","include":[{"everyone":{}}]}],"result_info":{"page":1,"per_page":100,"total_pages":1}}`))
			}
		case "/accounts/" + accountID + "/access/groups":
			switch listMode {
			case "blank":
				_, _ = w.Write([]byte(`{"success":true,"result":[{"id":"","name":"","include":[{"user_risk_score":{"user_risk_score":["critical"]}}]}],"result_info":{"page":1,"per_page":100,"total_pages":1}}`))
			case "id-only":
				_, _ = w.Write([]byte(`{"success":true,"result":[{"id":"grp-id-only","name":"","include":[{"user_risk_score":{"user_risk_score":["critical"]}}]}],"result_info":{"page":1,"per_page":100,"total_pages":1}}`))
			case "name-only":
				_, _ = w.Write([]byte(`{"success":true,"result":[{"id":"","name":"grp-name-only","include":[{"user_risk_score":{"user_risk_score":["critical"]}}]}],"result_info":{"page":1,"per_page":100,"total_pages":1}}`))
			default:
				_, _ = w.Write([]byte(`{"success":true,"result":[{"id":"grp-bad","name":"flareway-grp-pending","include":[{"user_risk_score":{"user_risk_score":["critical"]}}]}],"result_info":{"page":1,"per_page":100,"total_pages":1}}`))
			}
		case "/accounts/" + accountID + "/access/custom_pages":
			if listMode == "blank" {
				_, _ = w.Write([]byte(`{"success":true,"result":[{"uid":"","name":"","type":"forbidden"}],"result_info":{"page":1,"per_page":100,"total_pages":1}}`))
				return
			}
			_, _ = w.Write([]byte(`{"success":true,"result":[{"uid":"cp-bad","name":"flareway-cp","type":"identity_denied","custom_html":1}],"result_info":{"page":1,"per_page":100,"total_pages":1}}`))
		case "/accounts/" + accountID + "/infrastructure/targets":
			switch listMode {
			case "blank", "name-only":
				_, _ = w.Write([]byte(`{"success":true,"result":[{"id":"","hostname":"db.internal","ip":{}}],"result_info":{"page":1,"per_page":100,"total_pages":1}}`))
			default:
				_, _ = w.Write([]byte(`{"success":true,"result":[{"id":"tgt-ok","hostname":"db.internal","ip":{}}],"result_info":{"page":1,"per_page":100,"total_pages":1}}`))
			}
		default:
			t.Fatalf("unexpected path %s", r.URL.Path)
		}
	}))
	t.Cleanup(listSrv.Close)

	listClient := New("test-token", accountID, logr.Discard(), WithBaseURL(listSrv.URL), WithLimiter(rate.NewLimiter(rate.Inf, 0)))

	providers, err := listClient.ListIdentityProviders(context.Background())
	if err != nil {
		t.Fatalf("ListIdentityProviders failed on named brownfield IdP: %v", err)
	}
	if len(providers) != 2 || providers[0].ID != "idp-bad" || !providers[0].ReadOnly || providers[1].ID != "idp-otp" {
		t.Fatalf("unexpected ListIdentityProviders result = %+v", providers)
	}

	policies, err := listClient.ListAccessPolicies(context.Background())
	if err != nil {
		t.Fatalf("ListAccessPolicies failed on named undecodable policy: %v", err)
	}
	if len(policies) != 2 || policies[0].ID != "pol-foreign" || !policies[0].Undecodable || policies[1].ID != "pol-bypass" || policies[1].Undecodable {
		t.Fatalf("unexpected ListAccessPolicies result = %+v", policies)
	}
	if AccessPolicyMatchesInput(policies[0], AccessPolicyInput{Name: policies[0].Name, Decision: "Allow"}) {
		t.Fatal("AccessPolicyMatchesInput must return false for Undecodable policy stub")
	}

	listMode = "undecodable-bypass"
	if _, err := listClient.EnsureBypassPolicy(context.Background(), "flareway-bypass"); err == nil {
		t.Fatal("expected EnsureBypassPolicy to refuse overwriting undecodable bypass policy")
	}
	listMode = ""

	groups, err := listClient.ListAccessGroups(context.Background(), AccessGroupListOptions{})
	if err != nil || len(groups) != 1 || groups[0].ID != "grp-bad" || !groups[0].Undecodable {
		t.Fatalf("unexpected ListAccessGroups result = %+v, err=%v", groups, err)
	}
	// ListAccessCustomPages has empty decode err unless SDK JSON unmarshal failed; verify valid list + error paths cleanly.
	if pages, err := listClient.ListAccessCustomPages(context.Background()); err != nil || len(pages) != 1 || pages[0].ID != "cp-bad" {
		t.Fatalf("unexpected ListAccessCustomPages result = %+v, err=%v", pages, err)
	}
	targets, err := listClient.ListAccessInfrastructureTargets(context.Background())
	if err != nil || len(targets) != 1 || targets[0].ID != "tgt-ok" || targets[0].Hostname != "db.internal" || targets[0].Undecodable {
		t.Fatalf("unexpected ListAccessInfrastructureTargets result = %+v, err=%v", targets, err)
	}

	for _, partialMode := range []string{"blank", "id-only", "name-only"} {
		listMode = partialMode
		if _, err := listClient.ListIdentityProviders(context.Background()); err == nil {
			t.Fatalf("expected strict failure for undecodable identity provider in mode %s", partialMode)
		}
		if _, err := listClient.ListAccessPolicies(context.Background()); err == nil {
			t.Fatalf("expected strict failure for undecodable AccessPolicy in mode %s", partialMode)
		}
		if _, err := listClient.ListAccessGroups(context.Background(), AccessGroupListOptions{}); err == nil {
			t.Fatalf("expected strict failure for undecodable AccessGroup in mode %s", partialMode)
		}
		if partialMode == "blank" || partialMode == "name-only" {
			if _, err := listClient.ListAccessInfrastructureTargets(context.Background()); err == nil {
				t.Fatalf("expected strict failure for undecodable AccessInfrastructureTarget in mode %s", partialMode)
			}
		}
	}
}
