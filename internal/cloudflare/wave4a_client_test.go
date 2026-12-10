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
	"net/http"
	"testing"

	"github.com/go-logr/logr"
	"golang.org/x/time/rate"

	"github.com/isac322/flareway/test/cfstub"
)

func TestSweepClientDisablesSDKRetries(t *testing.T) {
	t.Parallel()

	stub := cfstub.New(t)
	stub.Fault(http.MethodGet, `^/accounts/[^/]+/cfd_tunnel$`, cfstub.Fault{Status: http.StatusServiceUnavailable, Times: 3})
	factory := NewFactory(logr.Discard(), WithBaseURL(stub.URL))
	client := factory.SweepClient("token", "account-1", rate.NewLimiter(rate.Inf, 0))

	if _, err := client.ListTunnels(context.Background(), TunnelListOptions{}); err == nil {
		t.Fatal("ListTunnels() unexpectedly succeeded on 503 fault")
	}
	if got := len(stub.Journal()); got != 1 {
		t.Fatalf("SweepClient request count on 503 = %d, want 1 (SDK retries disabled)", got)
	}
}

func TestAccessInfrastructurePolicyValuesNormalizesRulesViaAccessRulesForSDK(t *testing.T) {
	t.Parallel()

	policies, err := accessInfrastructurePolicyValues([]AccessInfrastructurePolicyInput{{
		Name:     "infra-allow",
		Decision: "allow",
		Include: []ResolvedAccessRule{
			{Kind: "userRiskScore", Values: []string{"Low", "High"}},
			{Kind: "githubOrganization", Value: "acme-org", IdentityProviderID: "idp-1"},
		},
	}})
	if err != nil {
		t.Fatalf("accessInfrastructurePolicyValues: %v", err)
	}
	raw, err := json.Marshal(policies)
	if err != nil {
		t.Fatalf("json.Marshal: %v", err)
	}
	var decoded []map[string]any
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatalf("json.Unmarshal: %v", err)
	}
	includes := decoded[0]["include"].([]any)
	risk := includes[0].(map[string]any)["user_risk_score"].(map[string]any)["user_risk_score"].([]any)
	if len(risk) != 2 || risk[0] != "low" || risk[1] != "high" {
		t.Fatalf("user_risk_score = %#v, want [\"low\", \"high\"]", risk)
	}
	gh := includes[1].(map[string]any)["github-organization"].(map[string]any)
	if gh["name"] != "acme-org" || gh["identity_provider_id"] != "idp-1" {
		t.Fatalf("github-organization = %#v", gh)
	}
	if _, hasTeam := gh["team"]; hasTeam {
		t.Fatalf("github-organization unexpectedly serialized empty team field: %#v", gh)
	}
}
