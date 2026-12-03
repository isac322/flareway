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

// bypassConflictServer lists no policies first, rejects the create with 409
// (a concurrent reconcile won), then lists the winner's policy.
func bypassConflictServer(t *testing.T, winner string) (*Client, *atomic.Int32) {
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
			if page := request.URL.Query().Get("page"); (page == "" || page == "1") && lists.Add(1) > 1 {
				result = "[" + winner + "]"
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

func TestEnsureBypassPolicyAdoptsConcurrentlyCreatedPolicyOnConflict(t *testing.T) {
	const name = "flareway/cluster/bypass-everyone"
	client, creates := bypassConflictServer(t, `{"id":"winner","name":"`+name+`","decision":"bypass","include":[{"everyone":{}}]}`)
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

func TestEnsureBypassPolicyConflictFailsClosedOnUnexpectedShape(t *testing.T) {
	const name = "flareway/cluster/bypass-everyone"
	for label, winner := range map[string]string{
		"allow decision":    `{"id":"winner","name":"` + name + `","decision":"allow","include":[{"everyone":{}}]}`,
		"narrowed include":  `{"id":"winner","name":"` + name + `","decision":"bypass","include":[{"email":{"email":"a@example.com"}}]}`,
		"extra require":     `{"id":"winner","name":"` + name + `","decision":"bypass","include":[{"everyone":{}}],"require":[{"everyone":{}}]}`,
		"policy disappears": `{"id":"other","name":"unrelated","decision":"bypass","include":[{"everyone":{}}]}`,
	} {
		t.Run(label, func(t *testing.T) {
			client, _ := bypassConflictServer(t, winner)
			if policy, err := client.EnsureBypassPolicy(context.Background(), name); err == nil {
				t.Fatalf("EnsureBypassPolicy() = %#v, want error", policy)
			}
		})
	}
}
