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
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/go-logr/logr"
	"golang.org/x/time/rate"
)

// bypassPolicyServer lists no policies for the first emptyLists list calls,
// then lists policy. Every create is rejected with 409, as if a concurrent
// reconcile had already won.
func bypassPolicyServer(t *testing.T, emptyLists int32, policy string) (*Client, *atomic.Int32) {
	t.Helper()
	var lists, creates atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		if request.URL.Path != "/accounts/account/access/policies" {
			http.NotFound(response, request)
			return
		}
		response.Header().Set("Content-Type", "application/json")
		switch request.Method {
		case http.MethodGet:
			result := "[]"
			if page := request.URL.Query().Get("page"); (page == "" || page == "1") && lists.Add(1) > emptyLists {
				result = "[" + policy + "]"
			}
			_, _ = fmt.Fprintf(response, `{"success":true,"errors":[],"messages":[],"result":%s,"result_info":{"page":1,"per_page":50,"count":1,"total_count":1,"total_pages":1}}`, result)
		case http.MethodPost:
			creates.Add(1)
			response.WriteHeader(http.StatusConflict)
			_, _ = fmt.Fprint(response, `{"success":false,"errors":[{"code":12130,"message":"access.api.error.conflict"}],"messages":[],"result":null}`)
		default:
			http.Error(response, "unexpected method", http.StatusMethodNotAllowed)
		}
	}))
	t.Cleanup(server.Close)
	return New("token", "account", logr.Discard(), WithBaseURL(server.URL), WithLimiter(rate.NewLimiter(rate.Inf, 0))), &creates
}

const operatorBypassPolicyName = "flareway/cluster/bypass-everyone"

func operatorBypassPolicyJSON(id string) string {
	return `{"id":"` + id + `","name":"` + operatorBypassPolicyName + `","decision":"bypass","include":[{"everyone":{}}]}`
}

func TestEnsureBypassPolicyAdoptsConcurrentlyCreatedPolicyOnConflict(t *testing.T) {
	const name = operatorBypassPolicyName
	client, creates := bypassPolicyServer(t, 1, operatorBypassPolicyJSON("winner"))
	policy, err := client.EnsureBypassPolicy(context.Background(), name)
	if err != nil {
		t.Fatalf("EnsureBypassPolicy() error = %v", err)
	}
	if policy.ID != "winner" || policy.Decision != "Bypass" {
		t.Fatalf("EnsureBypassPolicy() = %#v, want adopted winner", policy)
	}
	if creates.Load() == 0 {
		t.Fatal("create was not attempted, so the conflict path was not exercised")
	}
}

func TestEnsureBypassPolicyReusesListedOperatorPolicyWithoutCreate(t *testing.T) {
	client, creates := bypassPolicyServer(t, 0, operatorBypassPolicyJSON("existing"))
	policy, err := client.EnsureBypassPolicy(context.Background(), operatorBypassPolicyName)
	if err != nil {
		t.Fatalf("EnsureBypassPolicy() error = %v", err)
	}
	if policy.ID != "existing" || policy.Decision != "Bypass" {
		t.Fatalf("EnsureBypassPolicy() = %#v, want listed operator policy", policy)
	}
	if got := creates.Load(); got != 0 {
		t.Fatalf("creates = %d, want 0 when the operator policy is already listed", got)
	}
}

// unexpectedBypassPolicies are same-name policies the operator never creates.
// Adopting any of them would attach a policy with unreviewed semantics.
var unexpectedBypassPolicies = map[string]string{
	"allow decision":   `{"id":"winner","name":"` + operatorBypassPolicyName + `","decision":"allow","include":[{"everyone":{}}]}`,
	"narrowed include": `{"id":"winner","name":"` + operatorBypassPolicyName + `","decision":"bypass","include":[{"email":{"email":"a@example.com"}}]}`,
	"extra require":    `{"id":"winner","name":"` + operatorBypassPolicyName + `","decision":"bypass","include":[{"everyone":{}}],"require":[{"everyone":{}}]}`,
	"extra exclude":    `{"id":"winner","name":"` + operatorBypassPolicyName + `","decision":"bypass","include":[{"everyone":{}}],"exclude":[{"email":{"email":"a@example.com"}}]}`,
}

func TestEnsureBypassPolicyInitialListFailsClosedOnUnexpectedShape(t *testing.T) {
	for label, listed := range unexpectedBypassPolicies {
		t.Run(label, func(t *testing.T) {
			client, creates := bypassPolicyServer(t, 0, listed)
			if policy, err := client.EnsureBypassPolicy(context.Background(), operatorBypassPolicyName); err == nil {
				t.Fatalf("EnsureBypassPolicy() = %#v, want error", policy)
			}
			if got := creates.Load(); got != 0 {
				t.Fatalf("creates = %d, want 0 for a same-name policy with an unexpected shape", got)
			}
		})
	}
}

// TestEnsureBypassPolicyConflictFailsClosedOnUnexpectedShape covers the
// conflict path and the immediate retry: once the conflict path rejects a
// policy, the next pass finds it in the initial list and must reject it too.
func TestEnsureBypassPolicyConflictFailsClosedOnUnexpectedShape(t *testing.T) {
	for label, winner := range unexpectedBypassPolicies {
		t.Run(label, func(t *testing.T) {
			client, creates := bypassPolicyServer(t, 1, winner)
			if policy, err := client.EnsureBypassPolicy(context.Background(), operatorBypassPolicyName); err == nil {
				t.Fatalf("EnsureBypassPolicy() = %#v, want error", policy)
			}
			firstPassCreates := creates.Load()
			if policy, err := client.EnsureBypassPolicy(context.Background(), operatorBypassPolicyName); err == nil {
				t.Fatalf("retry EnsureBypassPolicy() = %#v, want error", policy)
			}
			if got := creates.Load(); firstPassCreates == 0 || got != firstPassCreates {
				t.Fatalf("creates = %d after retry, %d after first pass; want the conflict path exercised and no retry create", got, firstPassCreates)
			}
		})
	}
	t.Run("policy disappears", func(t *testing.T) {
		client, _ := bypassPolicyServer(t, 1, `{"id":"other","name":"unrelated","decision":"bypass","include":[{"everyone":{}}]}`)
		if policy, err := client.EnsureBypassPolicy(context.Background(), operatorBypassPolicyName); err == nil {
			t.Fatalf("EnsureBypassPolicy() = %#v, want error", policy)
		}
	})
}

func TestEnsureBypassPolicyFindBypassPolicyIsReadOnly(t *testing.T) {
	t.Run("exact shape", func(t *testing.T) {
		client, creates := bypassPolicyServer(t, 0, operatorBypassPolicyJSON("existing"))
		policy, found, err := client.FindBypassPolicy(context.Background(), operatorBypassPolicyName)
		if err != nil || !found || policy.ID != "existing" || policy.Decision != "Bypass" {
			t.Fatalf("FindBypassPolicy() = %#v, %v, %v; want the listed operator policy", policy, found, err)
		}
		if got := creates.Load(); got != 0 {
			t.Fatalf("creates = %d, want 0", got)
		}
	})
	t.Run("absent", func(t *testing.T) {
		client, creates := bypassPolicyServer(t, 0, `{"id":"other","name":"unrelated","decision":"bypass","include":[{"everyone":{}}]}`)
		policy, found, err := client.FindBypassPolicy(context.Background(), operatorBypassPolicyName)
		if err != nil || found {
			t.Fatalf("FindBypassPolicy() = %#v, %v, %v; want not found", policy, found, err)
		}
		if got := creates.Load(); got != 0 {
			t.Fatalf("creates = %d, want 0", got)
		}
	})
	for label, listed := range unexpectedBypassPolicies {
		t.Run(label, func(t *testing.T) {
			client, creates := bypassPolicyServer(t, 0, listed)
			if policy, found, err := client.FindBypassPolicy(context.Background(), operatorBypassPolicyName); err == nil || found {
				t.Fatalf("FindBypassPolicy() = %#v, %v, %v; want error", policy, found, err)
			}
			if got := creates.Load(); got != 0 {
				t.Fatalf("creates = %d, want 0", got)
			}
		})
	}
}
