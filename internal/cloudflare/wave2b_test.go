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
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cloudflare/cloudflare-go/v7/option"
	"github.com/cloudflare/cloudflare-go/v7/packages/pagination"
	"github.com/cloudflare/cloudflare-go/v7/zero_trust"
	"github.com/go-logr/logr"
	"github.com/google/go-cmp/cmp"
	"golang.org/x/time/rate"

	v1alpha1 "github.com/isac322/flareway/api/v1alpha1"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(req *http.Request) (*http.Response, error) {
	return f(req)
}

type failingReadCloser struct {
	err error
}

func (f failingReadCloser) Read(_ []byte) (int, error) {
	return 0, f.err
}

func (f failingReadCloser) Close() error {
	return nil
}

func TestWave2BHTTPClientTimeoutsAndRetryAfterCap(t *testing.T) {
	t.Parallel()

	httpClient := newDefaultHTTPClient()
	if httpClient.Timeout != DefaultHTTPTimeout {
		t.Fatalf("Timeout = %v, want %v", httpClient.Timeout, DefaultHTTPTimeout)
	}
	ht, ok := httpClient.Transport.(*hardenedTransport)
	if !ok {
		t.Fatalf("Transport = %T, want *hardenedTransport", httpClient.Transport)
	}
	base, ok := ht.base.(*http.Transport)
	if !ok {
		t.Fatalf("base transport = %T, want *http.Transport", ht.base)
	}
	if base.TLSHandshakeTimeout != DefaultTLSHandshakeTimeout {
		t.Fatalf("TLSHandshakeTimeout = %v, want %v", base.TLSHandshakeTimeout, DefaultTLSHandshakeTimeout)
	}
	if base.ResponseHeaderTimeout != DefaultResponseHeaderTimeout {
		t.Fatalf("ResponseHeaderTimeout = %v, want %v", base.ResponseHeaderTimeout, DefaultResponseHeaderTimeout)
	}
	if base.IdleConnTimeout != DefaultIdleConnTimeout {
		t.Fatalf("IdleConnTimeout = %v, want %v", base.IdleConnTimeout, DefaultIdleConnTimeout)
	}

	fixedNow := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	cappedTransport := &hardenedTransport{
		now: func() time.Time { return fixedNow },
		base: roundTripFunc(func(_ *http.Request) (*http.Response, error) {
			hdr := make(http.Header)
			hdr.Set("Retry-After-Ms", "95000")
			hdr.Set("Retry-After", fixedNow.Add(10*time.Minute).Format(http.TimeFormat))
			return &http.Response{StatusCode: http.StatusTooManyRequests, Header: hdr, Body: io.NopCloser(http.NoBody)}, nil
		}),
	}
	resp, err := cappedTransport.RoundTrip(httptest.NewRequest(http.MethodGet, "https://api.example.com", nil))
	if err != nil {
		t.Fatalf("RoundTrip error: %v", err)
	}
	if got := resp.Header.Get("Retry-After-Ms"); got != "30000" {
		t.Fatalf("Retry-After-Ms = %q, want 30000", got)
	}
	wantDate := fixedNow.Add(DefaultMaxRetryAfter).Format(http.TimeFormat)
	if got := resp.Header.Get("Retry-After"); got != wantDate {
		t.Fatalf("Retry-After = %q, want %q", got, wantDate)
	}

	numericTransport := &hardenedTransport{
		now: func() time.Time { return fixedNow },
		base: roundTripFunc(func(_ *http.Request) (*http.Response, error) {
			hdr := make(http.Header)
			hdr.Set("Retry-After", "120")
			hdr.Set("Retry-After-Ms", "5000")
			return &http.Response{StatusCode: http.StatusTooManyRequests, Header: hdr, Body: io.NopCloser(http.NoBody)}, nil
		}),
	}
	resp, err = numericTransport.RoundTrip(httptest.NewRequest(http.MethodGet, "https://api.example.com", nil))
	if err != nil {
		t.Fatalf("RoundTrip error: %v", err)
	}
	if got := resp.Header.Get("Retry-After"); got != "30" {
		t.Fatalf("numeric Retry-After = %q, want 30", got)
	}
	if got := resp.Header.Get("Retry-After-Ms"); got != "5000" {
		t.Fatalf("short Retry-After-Ms = %q, want 5000", got)
	}
}

func TestWave2BTransientBodyReadErrorAndGatewayWaitRateLimit(t *testing.T) {
	t.Parallel()

	transport := &hardenedTransport{
		base: roundTripFunc(func(_ *http.Request) (*http.Response, error) {
			return &http.Response{
				StatusCode: http.StatusOK,
				Header:     make(http.Header),
				Body:       failingReadCloser{err: io.ErrUnexpectedEOF},
			}, nil
		}),
	}
	resp, err := transport.RoundTrip(httptest.NewRequest(http.MethodGet, "https://api.example.com", nil))
	if err != nil {
		t.Fatalf("RoundTrip error: %v", err)
	}
	_, readErr := io.ReadAll(resp.Body)
	if readErr == nil {
		t.Fatal("expected read error, got nil")
	}
	var transientErr *TransientTransportError
	if !errors.As(readErr, &transientErr) {
		t.Fatalf("expected *TransientTransportError, got %T (%v)", readErr, readErr)
	}
	if !IsTransient(readErr) {
		t.Fatalf("IsTransient(%v) = false, want true", readErr)
	}

	limiter := rate.NewLimiter(rate.Every(time.Hour), 1)
	_ = limiter.Allow()
	client := New("test-token", "0123456789abcdef0123456789abcdef", logr.Discard(), WithListLimiter(limiter))
	canceledCtx, cancel := context.WithCancel(context.Background())
	cancel()
	if waitErr := client.waitGatewayList(canceledCtx); !errors.Is(waitErr, ErrRateLimitWait) {
		t.Fatalf("waitGatewayList() error = %v, want ErrRateLimitWait", waitErr)
	}
}

func TestWave2BCreateOperationsDisableRetries(t *testing.T) {
	t.Parallel()

	const accountID = "0123456789abcdef0123456789abcdef"
	const zoneID = "fedcba9876543210fedcba9876543210"
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte(`{"success":false,"errors":[{"code":500,"message":"transient failure"}]}`))
	}))
	t.Cleanup(srv.Close)

	client := New("test-token", accountID, logr.Discard(), WithBaseURL(srv.URL), WithRequestOptions(option.WithMaxRetries(3)))

	cases := []struct {
		name string
		call func(context.Context) error
	}{
		{
			name: "CreateCNAME",
			call: func(ctx context.Context) error {
				_, err := client.CreateCNAME(ctx, zoneID, DNSRecordInput{Name: "app.example.com", Content: "target.cfargotunnel.com"})
				return err
			},
		},
		{
			name: "CreateAccessGroup",
			call: func(ctx context.Context) error {
				_, err := client.CreateAccessGroup(ctx, AccessScope{}, AccessGroupInput{
					Name:    "grp",
					Include: []ResolvedAccessRule{{Kind: "email", Value: "user@example.com"}},
				})
				return err
			},
		},
		{
			name: "CreateAccessPolicy",
			call: func(ctx context.Context) error {
				_, err := client.CreateAccessPolicy(ctx, AccessPolicyInput{
					Name:     "pol",
					Decision: "Allow",
					Include:  []ResolvedAccessRule{{Kind: "email", Value: "user@example.com"}},
				})
				return err
			},
		},
		{
			name: "CreateTunnel",
			call: func(ctx context.Context) error {
				_, err := client.CreateTunnel(ctx, "tun")
				return err
			},
		},
		{
			name: "CreateNetworkRoute",
			call: func(ctx context.Context) error {
				_, err := client.CreateNetworkRoute(ctx, NetworkRouteInput{Network: "10.0.0.0/8", TunnelID: "t1"})
				return err
			},
		},
		{
			name: "CreateGatewayRule",
			call: func(ctx context.Context) error {
				_, err := client.CreateGatewayRule(ctx, GatewayRuleInput{
					Name:    "rule",
					Action:  "block",
					Filters: []GatewayRuleFilter{GatewayRuleFilterDNS},
					Traffic: `any(dns.domains[*] == "bad.example")`,
				})
				return err
			},
		},
		{
			name: "CreateAccessCustomPage",
			call: func(ctx context.Context) error {
				_, err := client.CreateAccessCustomPage(ctx, AccessCustomPageInput{
					Name: "page", Type: v1alpha1.AccessCustomPageTypeForbidden, HTML: "<p>denied</p>",
				})
				return err
			},
		},
		{
			name: "CreateDevicePostureRule",
			call: func(ctx context.Context) error {
				_, err := client.CreateDevicePostureRule(ctx, DevicePostureRuleInput{
					Name: "posture",
					Type: v1alpha1.DevicePostureRuleTypeFile,
				})
				return err
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			hits.Store(0)
			err := tc.call(context.Background())
			if err == nil {
				t.Fatalf("%s unexpectedly succeeded", tc.name)
			}
			if got := hits.Load(); got != 1 {
				t.Fatalf("%s made %d HTTP attempts on 500, want 1 (WithMaxRetries(0))", tc.name, got)
			}
		})
	}
}

func TestWave2BPaginateV4Pages(t *testing.T) {
	t.Parallel()

	t.Run("multi page with capped per_page stops cleanly at total_pages", func(t *testing.T) {
		var pagesRequested []int64
		items, err := paginateV4Pages[string, string](
			context.Background(),
			logr.Discard(),
			"test paginate",
			1,
			func(_ context.Context, page int64) (*pagination.V4PagePaginationArray[string], error) {
				pagesRequested = append(pagesRequested, page)
				var resp pagination.V4PagePaginationArray[string]
				switch page {
				case 1:
					_ = json.Unmarshal([]byte(`{
						"result":["a","b"],
						"result_info":{"page":1,"per_page":2,"total_pages":2}
					}`), &resp)
				case 2:
					_ = json.Unmarshal([]byte(`{
						"result":["c","d"],
						"result_info":{"page":2,"per_page":2,"total_pages":2}
					}`), &resp)
				default:
					t.Fatalf("unexpected request for page %d after total_pages=2", page)
				}
				return &resp, nil
			},
			func(s string) string { return s },
			func(s string) (string, bool, error) { return s, true, nil },
		)
		if err != nil {
			t.Fatalf("paginateV4Pages error: %v", err)
		}
		if diff := cmp.Diff([]string{"a", "b", "c", "d"}, items); diff != "" {
			t.Fatalf("items mismatch (-want +got):\n%s", diff)
		}
		if diff := cmp.Diff([]int64{1, 2}, pagesRequested); diff != "" {
			t.Fatalf("pages requested mismatch (-want +got):\n%s", diff)
		}
	})

	t.Run("propagates caller context cancellation", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		var calls int
		_, err := paginateV4Pages[string, string](
			ctx,
			logr.Discard(),
			"test cancel",
			1,
			func(_ context.Context, _ int64) (*pagination.V4PagePaginationArray[string], error) {
				calls++
				cancel()
				var resp pagination.V4PagePaginationArray[string]
				_ = json.Unmarshal([]byte(`{
					"result":["a"],
					"result_info":{"page":1,"per_page":1000,"total_pages":5}
				}`), &resp)
				return &resp, nil
			},
			func(s string) string { return s },
			func(s string) (string, bool, error) { return s, true, nil },
		)
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("err = %v, want context.Canceled", err)
		}
		if calls != 1 {
			t.Fatalf("calls = %d, want 1", calls)
		}
	})

	t.Run("stops on non-advancing page identities", func(t *testing.T) {
		var calls int
		_, err := paginateV4Pages[string, string](
			context.Background(),
			logr.Discard(),
			"test loop guard",
			1,
			func(_ context.Context, _ int64) (*pagination.V4PagePaginationArray[string], error) {
				calls++
				var resp pagination.V4PagePaginationArray[string]
				_ = json.Unmarshal([]byte(`{
					"result":["same-1","same-2"],
					"result_info":{"page":0,"per_page":0,"total_pages":0}
				}`), &resp)
				return &resp, nil
			},
			func(s string) string { return s },
			func(s string) (string, bool, error) { return s, true, nil },
		)
		if err == nil {
			t.Fatal("expected non-advancing pagination guard error, got nil")
		}
		if calls != 2 {
			t.Fatalf("calls = %d, want 2 (stop once repeated page detected)", calls)
		}
	})

	t.Run("omitted result_info stops cleanly after page 1", func(t *testing.T) {
		var calls int
		items, err := paginateV4Pages[string, string](
			context.Background(),
			logr.Discard(),
			"test omitted result_info",
			1,
			func(_ context.Context, _ int64) (*pagination.V4PagePaginationArray[string], error) {
				calls++
				var resp pagination.V4PagePaginationArray[string]
				_ = json.Unmarshal([]byte(`{"result":["only-one"]}`), &resp)
				return &resp, nil
			},
			func(s string) string { return s },
			func(s string) (string, bool, error) { return s, true, nil },
		)
		if err != nil {
			t.Fatalf("paginateV4Pages error: %v", err)
		}
		if calls != 1 {
			t.Fatalf("calls = %d, want 1", calls)
		}
		if diff := cmp.Diff([]string{"only-one"}, items); diff != "" {
			t.Fatalf("items mismatch (-want +got):\n%s", diff)
		}
	})
}

func TestWave2BGatewayListItemsMultiPage(t *testing.T) {
	t.Parallel()

	const accountID = "0123456789abcdef0123456789abcdef"
	var requestedPages []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		page := r.URL.Query().Get("page")
		requestedPages = append(requestedPages, page)
		w.Header().Set("Content-Type", "application/json")
		switch page {
		case "1":
			_, _ = w.Write([]byte(`{
				"success":true,
				"result":[{"value":"a.example","description":"first"}],
				"result_info":{"page":1,"per_page":1,"total_pages":2}
			}`))
		case "2":
			_, _ = w.Write([]byte(`{
				"success":true,
				"result":[{"value":"b.example","description":"second"}],
				"result_info":{"page":2,"per_page":1,"total_pages":2}
			}`))
		default:
			t.Fatalf("unexpected page %q", page)
		}
	}))
	t.Cleanup(srv.Close)

	client := New("test-token", accountID, logr.Discard(), WithBaseURL(srv.URL))
	items, err := client.listGatewayListItems(context.Background(), "list-1")
	if err != nil {
		t.Fatalf("listGatewayListItems error: %v", err)
	}
	want := []GatewayListItem{
		{Value: "a.example", Description: "first"},
		{Value: "b.example", Description: "second"},
	}
	if diff := cmp.Diff(want, items); diff != "" {
		t.Fatalf("items mismatch (-want +got):\n%s", diff)
	}
	if diff := cmp.Diff([]string{"1", "2"}, requestedPages); diff != "" {
		t.Fatalf("requestedPages mismatch (-want +got):\n%s", diff)
	}
}

func TestWave2BBrownfieldListPartialDecodeTolerance(t *testing.T) {
	t.Parallel()

	const accountID = "0123456789abcdef0123456789abcdef"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/accounts/" + accountID + "/access/apps":
			_, _ = w.Write([]byte(`{
				"success":true,
				"result":[
					{"id":"good-app","type":"self_hosted","name":"Good App","domain":"good.example.com"},
					{"id":"bad-app","type":12345,"name":"Corrupt Brownfield App"}
				],
				"result_info":{"page":1,"per_page":1000,"total_pages":1}
			}`))
		case "/accounts/" + accountID + "/cfd_tunnel/11111111-1111-1111-1111-111111111111/connections":
			_, _ = w.Write([]byte(`{
				"success":true,
				"result":[
					{"id":"conn-good","version":"2026.1.0","conns":[{"id":"c1","client_id":"conn-good","uuid":"11111111-1111-1111-1111-111111111111"}]},
					{"id":""}
				]
			}`))
		case "/accounts/" + accountID + "/warp_connector/wc-1/connections":
			_, _ = w.Write([]byte(`{
				"success":true,
				"result":[
					{"id":"client-good","ha_status":"active"},
					{"id":"client-unknown","ha_status":"future_state"}
				]
			}`))
		default:
			t.Fatalf("unexpected request path %q", r.URL.Path)
		}
	}))
	t.Cleanup(srv.Close)

	client := New("test-token", accountID, logr.Discard(), WithBaseURL(srv.URL))

	apps, err := client.ListAccessApplications(context.Background(), AccessScope{})
	if err != nil {
		t.Fatalf("ListAccessApplications error: %v", err)
	}
	if len(apps) != 1 || apps[0].ID != "good-app" {
		t.Fatalf("apps = %#v, want 1 decoded app (good-app)", apps)
	}

	conns, truncated, err := client.ListTunnelConnections(context.Background(), "11111111-1111-1111-1111-111111111111", 10)
	if err != nil {
		t.Fatalf("ListTunnelConnections error: %v", err)
	}
	if truncated || len(conns) != 1 || conns[0].ID != "conn-good" {
		t.Fatalf("conns = %#v, truncated=%v, want [conn-good]", conns, truncated)
	}

	clients, err := client.ListWARPConnectorClients(context.Background(), "wc-1")
	if err != nil {
		t.Fatalf("ListWARPConnectorClients error: %v", err)
	}
	if len(clients) != 1 || clients[0].ID != "client-good" {
		t.Fatalf("clients = %#v, want [client-good]", clients)
	}
}

func TestWave2BBidirectionalCodecsAndClearing(t *testing.T) {
	t.Parallel()

	const accountID = "0123456789abcdef0123456789abcdef"
	const zoneID = "fedcba9876543210fedcba9876543210"

	t.Run("AccessSCIMConfig RemoteURI roundtrip and drift detection", func(t *testing.T) {
		input := AccessApplicationInput{
			Type:   AccessApplicationTypeSelfHosted,
			Domain: "app.example.com",
			Name:   "app",
			SCIMConfig: &AccessSCIMConfigInput{
				IdentityProviderUID: "idp-1",
				RemoteURI:           "https://scim.example.com/v2",
				Enabled:             new(true),
			},
		}
		observed := AccessApplication{
			Type:   AccessApplicationTypeSelfHosted,
			Domain: "app.example.com",
			Name:   "app",
			SCIMConfig: &AccessSCIMConfig{
				IdentityProviderUID: "idp-1",
				RemoteURI:           "https://scim.example.com/v2",
				Enabled:             new(true),
			},
		}
		if !AccessApplicationMatchesInput(observed, input) {
			t.Fatal("matching SCIM RemoteURI reported drift")
		}
		observed.SCIMConfig.RemoteURI = "https://other.example.com/v2"
		if AccessApplicationMatchesInput(observed, input) {
			t.Fatal("different SCIM RemoteURI did not report drift")
		}
	})

	t.Run("UpdateCNAME explicitly clears ipv4_only and ipv6_only", func(t *testing.T) {
		var capturedBodies []map[string]any
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			capturedBodies = append(capturedBodies, body)
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"success":true,"result":{"id":"rec-1","name":"app.example.com","type":"CNAME","content":"t.cfargotunnel.com","proxied":true,"ttl":1}}`))
		}))
		t.Cleanup(srv.Close)

		client := New("test-token", accountID, logr.Discard(), WithBaseURL(srv.URL))
		proxied := true
		ttl := int64(1)
		if _, err := client.UpdateCNAME(context.Background(), zoneID, "rec-1", DNSRecordInput{
			Name: "app.example.com", Content: "t.cfargotunnel.com", Proxied: &proxied, TTL: &ttl, Settings: nil,
		}); err != nil {
			t.Fatalf("UpdateCNAME (clear settings) error: %v", err)
		}
		if _, err := client.UpdateCNAME(context.Background(), zoneID, "rec-1", DNSRecordInput{
			Name: "app.example.com", Content: "t.cfargotunnel.com", Proxied: &proxied, TTL: &ttl,
			Settings: &DNSRecordSettings{IPv6Only: new(true)},
		}); err != nil {
			t.Fatalf("UpdateCNAME (ipv6Only) error: %v", err)
		}
		settings0 := capturedBodies[0]["settings"].(map[string]any)
		if settings0["ipv4_only"] != false || settings0["ipv6_only"] != false {
			t.Fatalf("cleared settings payload = %#v, want ipv4_only=false ipv6_only=false", settings0)
		}
		settings1 := capturedBodies[1]["settings"].(map[string]any)
		if settings1["ipv4_only"] != false || settings1["ipv6_only"] != true {
			t.Fatalf("toggled settings payload = %#v, want ipv4_only=false ipv6_only=true", settings1)
		}
	})

	t.Run("UpdateDevicePostureRule unconditionally clears Description Expiration Match", func(t *testing.T) {
		var body map[string]any
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_ = json.NewDecoder(r.Body).Decode(&body)
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"success":true,"result":{"id":"dp-1","name":"disk","type":"file","description":"","expiration":"","schedule":"5m","match":[]}}`))
		}))
		t.Cleanup(srv.Close)

		client := New("test-token", accountID, logr.Discard(), WithBaseURL(srv.URL))
		if _, err := client.UpdateDevicePostureRule(context.Background(), "dp-1", DevicePostureRuleInput{
			Name: "disk", Type: v1alpha1.DevicePostureRuleTypeFile,
		}); err != nil {
			t.Fatalf("UpdateDevicePostureRule error: %v", err)
		}
		for _, field := range []string{"description", "expiration", "match"} {
			if _, ok := body[field]; !ok {
				t.Fatalf("UpdateDevicePostureRule omitted cleared field %q: %#v", field, body)
			}
		}
	})

	t.Run("UpdateGatewayRule clears optional fields and IncludeContext decodes cleanly", func(t *testing.T) {
		var body map[string]any
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_ = json.NewDecoder(r.Body).Decode(&body)
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"success":true,"result":{"id":"gr-1","name":"rule","action":"block","filters":["dns"],"traffic":"any(dns.domains[*] == \"a.example\")","rule_settings":{"notification_settings":{"include_context":true}}}}`))
		}))
		t.Cleanup(srv.Close)

		client := New("test-token", accountID, logr.Discard(), WithBaseURL(srv.URL))
		rule, err := client.UpdateGatewayRule(context.Background(), "gr-1", GatewayRuleInput{
			Name:    "rule",
			Action:  "block",
			Filters: []GatewayRuleFilter{GatewayRuleFilterDNS},
			Traffic: `any(dns.domains[*] == "a.example")`,
		})
		if err != nil {
			t.Fatalf("UpdateGatewayRule error: %v", err)
		}
		for _, field := range []string{"description", "identity", "device_posture", "rule_settings"} {
			if _, ok := body[field]; !ok {
				t.Fatalf("UpdateGatewayRule omitted cleared field %q: %#v", field, body)
			}
		}
		if rule.RuleSettings.Notification == nil || rule.RuleSettings.Notification.IncludeContext == nil || !*rule.RuleSettings.Notification.IncludeContext {
			t.Fatalf("decoded Notification = %#v, want IncludeContext=true", rule.RuleSettings.Notification)
		}
	})

	t.Run("CreateAccessOrganization follows POST with full PUT and Update clears custom_pages", func(t *testing.T) {
		var requests []string
		var putBody map[string]any
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			requests = append(requests, r.Method)
			if r.Method == http.MethodPut {
				_ = json.NewDecoder(r.Body).Decode(&putBody)
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"success":true,"result":{"auth_domain":"example.cloudflareaccess.com","name":"Example Org"}}`))
		}))
		t.Cleanup(srv.Close)

		client := New("test-token", accountID, logr.Discard(), WithBaseURL(srv.URL))
		if _, err := client.CreateAccessOrganization(context.Background(), AccessScope{}, OrganizationCreateInput{
			AuthDomain: "example.cloudflareaccess.com",
			OrganizationInput: OrganizationInput{
				Name:        new("Example Org"),
				CustomPages: &OrganizationCustomPagesInput{},
			},
		}); err != nil {
			t.Fatalf("CreateAccessOrganization error: %v", err)
		}
		if !slices.Equal(requests, []string{http.MethodPost, http.MethodPut}) {
			t.Fatalf("CreateAccessOrganization HTTP methods = %v, want [POST PUT]", requests)
		}
		cp, ok := putBody["custom_pages"].(map[string]any)
		if !ok {
			t.Fatalf("PUT custom_pages missing: %#v", putBody)
		}
		if v, exists := cp["forbidden"]; !exists || v != nil {
			t.Fatalf("PUT custom_pages.forbidden = %v (exists=%v), want explicit null", v, exists)
		}
		if v, exists := cp["identity_denied"]; !exists || v != nil {
			t.Fatalf("PUT custom_pages.identity_denied = %v (exists=%v), want explicit null", v, exists)
		}
	})

	t.Run("ServiceToken Create and Rotate parse expires_at from RawJSON", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{
				"success":true,
				"result":{"id":"st-1","client_id":"cid","client_secret":"sec","name":"svc","duration":"8760h","expires_at":"2027-01-02T03:04:05Z"}
			}`))
		}))
		t.Cleanup(srv.Close)

		client := New("test-token", accountID, logr.Discard(), WithBaseURL(srv.URL))
		wantTime := time.Date(2027, 1, 2, 3, 4, 5, 0, time.UTC)

		created, err := client.CreateServiceToken(context.Background(), AccessScope{}, ServiceTokenInput{Name: "svc", Enabled: true})
		if err != nil {
			t.Fatalf("CreateServiceToken error: %v", err)
		}
		if !created.ExpiresAt.Equal(wantTime) {
			t.Fatalf("CreateServiceToken ExpiresAt = %v, want %v", created.ExpiresAt, wantTime)
		}

		rotated, err := client.RotateServiceToken(context.Background(), "st-1", wantTime)
		if err != nil {
			t.Fatalf("RotateServiceToken error: %v", err)
		}
		if !rotated.ExpiresAt.Equal(wantTime) {
			t.Fatalf("RotateServiceToken ExpiresAt = %v, want %v", rotated.ExpiresAt, wantTime)
		}
	})

	t.Run("NetworkRoute Update clears VirtualNetworkID and DefaultDeviceProfile omits LANAllow", func(t *testing.T) {
		var routeBody, vnetBody map[string]any
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			switch {
			case r.Method == http.MethodPatch && r.URL.Path == "/accounts/"+accountID+"/teamnet/routes/rt-1":
				_ = json.NewDecoder(r.Body).Decode(&routeBody)
				_, _ = w.Write([]byte(`{"success":true,"result":{"id":"rt-1","network":"10.0.0.0/8","tunnel_id":"t1"}}`))
			case r.Method == http.MethodGet && r.URL.Path == "/accounts/"+accountID+"/teamnet/routes/rt-1":
				_, _ = w.Write([]byte(`{"success":true,"result":{"id":"rt-1","network":"10.0.0.0/8","tunnel_id":"t1"}}`))
			case r.Method == http.MethodGet && r.URL.Path == "/accounts/"+accountID+"/teamnet/routes":
				_, _ = w.Write([]byte(`{"success":true,"result":[{"id":"rt-1","network":"10.0.0.0/8","tunnel_id":"t1"}],"result_info":{"page":1,"per_page":1000,"total_pages":1}}`))
			case r.Method == http.MethodPost && r.URL.Path == "/accounts/"+accountID+"/teamnet/virtual_networks":
				_ = json.NewDecoder(r.Body).Decode(&vnetBody)
				_, _ = w.Write([]byte(`{"success":true,"result":{"id":"vn-1","name":"default","is_default_network":true,"comment":"primary"}}`))
			default:
				t.Fatalf("unexpected request %s %s", r.Method, r.URL.Path)
			}
		}))
		t.Cleanup(srv.Close)

		client := New("test-token", accountID, logr.Discard(), WithBaseURL(srv.URL))
		if _, err := client.UpdateNetworkRoute(context.Background(), "rt-1", NetworkRouteInput{
			Network: "10.0.0.0/8", TunnelID: "t1", VirtualNetworkID: "",
		}); err != nil {
			t.Fatalf("UpdateNetworkRoute error: %v", err)
		}
		if val, ok := routeBody["virtual_network_id"]; !ok || val != "" {
			t.Fatalf("UpdateNetworkRoute virtual_network_id = %v (exists=%v), want empty string", val, ok)
		}

		if _, err := client.CreateVirtualNetwork(context.Background(), VirtualNetworkInput{
			Name: "default", IsDefault: true, Comment: "primary",
		}); err != nil {
			t.Fatalf("CreateVirtualNetwork error: %v", err)
		}
		if vnetBody["comment"] != "primary" || vnetBody["is_default_network"] != true {
			t.Fatalf("CreateVirtualNetwork payload = %#v, want comment & is_default_network", vnetBody)
		}

		lanMin := int64(15)
		lanSub := int32(24)
		var params zero_trust.DevicePolicyDefaultEditParams
		setDefaultDeviceProfileParams(&params, DeviceProfileInput{
			SwitchLocked:       new(true),
			LANAllowMinutes:    &lanMin,
			LANAllowSubnetSize: &lanSub,
		})
		raw, err := json.Marshal(params)
		if err != nil {
			t.Fatalf("marshal default profile params: %v", err)
		}
		var defaultProfileBody map[string]any
		_ = json.Unmarshal(raw, &defaultProfileBody)
		if _, exists := defaultProfileBody["lan_allow_minutes"]; exists {
			t.Fatalf("setDefaultDeviceProfileParams unexpectedly included lan_allow_minutes: %#v", defaultProfileBody)
		}
		if _, exists := defaultProfileBody["lan_allow_subnet_size"]; exists {
			t.Fatalf("setDefaultDeviceProfileParams unexpectedly included lan_allow_subnet_size: %#v", defaultProfileBody)
		}
	})

	t.Run("AccessPolicyMatchesInput order-independence and cleared fields", func(t *testing.T) {
		input := AccessPolicyInput{
			Name:     "pol",
			Decision: "Allow",
			Include: []ResolvedAccessRule{
				{Kind: "email", Value: "b@example.com"},
				{Kind: "email", Value: "a@example.com"},
			},
			ApprovalRequired: new(true),
			ApprovalGroups: []AccessApprovalGroup{
				{ApprovalsNeeded: 1, EmailAddresses: []string{"z@example.com", "a@example.com"}},
				{ApprovalsNeeded: 2, EmailListID: "list-1"},
			},
		}
		remote := AccessPolicy{
			Name:     "pol",
			Decision: "Allow",
			Include: []ResolvedAccessRule{
				{Kind: "email", Value: "a@example.com"},
				{Kind: "email", Value: "b@example.com"},
			},
			ApprovalRequired: true,
			ApprovalGroups: []AccessApprovalGroup{
				{ApprovalsNeeded: 2, EmailListID: "list-1"},
				{ApprovalsNeeded: 1, EmailAddresses: []string{"a@example.com", "z@example.com"}},
			},
		}
		if !AccessPolicyMatchesInput(remote, input) {
			t.Fatal("reordered Include and ApprovalGroups reported drift")
		}
		remote.SessionDuration = "12h"
		if AccessPolicyMatchesInput(remote, input) {
			t.Fatal("cleared SessionDuration did not report drift")
		}
		remote.SessionDuration = ""
		remote.IsolationRequired = true
		if AccessPolicyMatchesInput(remote, input) {
			t.Fatal("cleared IsolationRequired did not report drift")
		}
	})
}
