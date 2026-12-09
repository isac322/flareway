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
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	cloudflaresdk "github.com/cloudflare/cloudflare-go/v7"
	"github.com/cloudflare/cloudflare-go/v7/option"
	"github.com/go-logr/logr"
	"golang.org/x/time/rate"

	v1alpha1 "github.com/isac322/flareway/api/v1alpha1"
	"github.com/isac322/flareway/test/cfstub"
)

func sdkError(status int) error {
	return &cloudflaresdk.Error{
		StatusCode: status,
		Request:    httptest.NewRequest(http.MethodPost, "https://api.cloudflare.com/client/v4/test", nil),
		Response:   &http.Response{StatusCode: status},
	}
}

func TestIsDefiniteNonCreationClientError(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name string
		err  error
		want bool
	}{
		{name: "nil error", err: nil, want: false},
		{name: "non cloudflare error", err: errors.New("connection reset"), want: false},
		{name: "400 bad request", err: sdkError(http.StatusBadRequest), want: true},
		{name: "401 unauthorized", err: sdkError(http.StatusUnauthorized), want: true},
		{name: "403 forbidden", err: fmt.Errorf("wrapped: %w", sdkError(http.StatusForbidden)), want: true},
		{name: "404 not found", err: sdkError(http.StatusNotFound), want: true},
		{name: "422 unprocessable", err: sdkError(http.StatusUnprocessableEntity), want: true},
		{name: "408 timeout is ambiguous", err: sdkError(http.StatusRequestTimeout), want: false},
		{name: "409 conflict is ambiguous", err: sdkError(http.StatusConflict), want: false},
		{name: "429 rate limited is ambiguous", err: sdkError(http.StatusTooManyRequests), want: false},
		{name: "500 server error is ambiguous", err: sdkError(http.StatusInternalServerError), want: false},
		{name: "503 unavailable is ambiguous", err: sdkError(http.StatusServiceUnavailable), want: false},
		{name: "ErrRateLimitWait is not HTTP 4xx", err: ErrRateLimitWait, want: false},
		{name: "wrapped ErrRateLimitWait is not HTTP 4xx", err: fmt.Errorf("create: %w: rate: Wait(n=1) would exceed context deadline", ErrRateLimitWait), want: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if got := IsDefiniteNonCreationClientError(tc.err); got != tc.want {
				t.Fatalf("IsDefiniteNonCreationClientError(%v) = %t, want %t", tc.err, got, tc.want)
			}
		})
	}
}

func TestCreateServiceTokenNeverRetriesTransient5xx(t *testing.T) {
	t.Parallel()

	var attempts atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		n := attempts.Add(1)
		w.Header().Set("Content-Type", "application/json")
		if n == 1 {
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = w.Write([]byte(`{"success":false,"errors":[{"code":500,"message":"internal error"}],"messages":[],"result":null}`))
			return
		}
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte(`{"success":false,"errors":[{"code":403,"message":"forbidden"}],"messages":[],"result":null}`))
	}))
	defer server.Close()

	client := New("token", "acct-1", logr.Discard(), WithBaseURL(server.URL), WithLimiter(rate.NewLimiter(rate.Inf, 0)))
	_, err := client.CreateServiceToken(context.Background(), AccessScope{}, ServiceTokenInput{Name: "attempt-1", Enabled: true})
	if err == nil {
		t.Fatal("CreateServiceToken unexpectedly succeeded on HTTP 500")
	}
	if got, ok := StatusCode(err); !ok || got != http.StatusInternalServerError {
		t.Fatalf("StatusCode(err) = (%d, %t), want (%d, true) (err=%v)", got, ok, http.StatusInternalServerError, err)
	}
	if IsDefiniteNonCreationClientError(err) {
		t.Fatalf("HTTP 500 was misclassified as definite non-creation 4xx: %v", err)
	}
	if got := attempts.Load(); got != 1 {
		t.Fatalf("CreateServiceToken sent %d HTTP requests, want 1 (retries must be disabled on non-idempotent POST)", got)
	}
}

func TestCreateServiceTokenPreSendErrRateLimitWaitSendsZeroPosts(t *testing.T) {
	t.Parallel()

	var attempts atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		attempts.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	limiter := rate.NewLimiter(rate.Limit(1e-9), 1)
	if !limiter.Allow() {
		t.Fatal("fresh limiter must admit burst token")
	}
	client := New("token", "acct-1", logr.Discard(),
		WithBaseURL(server.URL),
		WithLimiter(limiter),
		WithRequestOptions(option.WithMaxRetries(3)),
	)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	_, err := client.CreateServiceToken(ctx, AccessScope{}, ServiceTokenInput{Name: "attempt-1", Enabled: true})
	if !errors.Is(err, ErrRateLimitWait) {
		t.Fatalf("CreateServiceToken err = %v, want ErrRateLimitWait", err)
	}
	if got := attempts.Load(); got != 0 {
		t.Fatalf("CreateServiceToken sent %d HTTP requests, want 0", got)
	}
}

func TestCreateIdentityProviderNeverRetriesTransient5xx(t *testing.T) {
	t.Parallel()

	var attempts atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		n := attempts.Add(1)
		w.Header().Set("Content-Type", "application/json")
		if n == 1 {
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = w.Write([]byte(`{"success":false,"errors":[{"code":500,"message":"internal error"}],"messages":[],"result":null}`))
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"success":true,"errors":[],"messages":[],"result":{"id":"idp-dup","name":"idp","type":"onetimepin","config":{}}}`))
	}))
	defer server.Close()

	client := New("token", "acct-1", logr.Discard(),
		WithBaseURL(server.URL),
		WithLimiter(rate.NewLimiter(rate.Inf, 0)),
		WithRequestOptions(option.WithMaxRetries(3)),
	)
	_, err := client.CreateIdentityProvider(context.Background(), IdentityProviderInput{
		Name: "idp",
		Type: v1alpha1.IdentityProviderTypeOneTimePIN,
	})
	if err == nil {
		t.Fatal("CreateIdentityProvider unexpectedly succeeded on HTTP 500")
	}
	if got, ok := StatusCode(err); !ok || got != http.StatusInternalServerError {
		t.Fatalf("StatusCode(err) = (%d, %t), want (%d, true) (err=%v)", got, ok, http.StatusInternalServerError, err)
	}
	if got := attempts.Load(); got != 1 {
		t.Fatalf("CreateIdentityProvider sent %d HTTP requests, want 1 (retries must be disabled on non-idempotent POST)", got)
	}
}

func TestCreateIdentityProviderPreSendErrRateLimitWaitSendsZeroPosts(t *testing.T) {
	t.Parallel()

	var attempts atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		attempts.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	limiter := rate.NewLimiter(rate.Limit(1e-9), 1)
	if !limiter.Allow() {
		t.Fatal("fresh limiter must admit burst token")
	}
	client := New("token", "acct-1", logr.Discard(),
		WithBaseURL(server.URL),
		WithLimiter(limiter),
		WithRequestOptions(option.WithMaxRetries(3)),
	)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	_, err := client.CreateIdentityProvider(ctx, IdentityProviderInput{
		Name: "idp",
		Type: v1alpha1.IdentityProviderTypeOneTimePIN,
	})
	if !errors.Is(err, ErrRateLimitWait) {
		t.Fatalf("CreateIdentityProvider err = %v, want ErrRateLimitWait", err)
	}
	if got := attempts.Load(); got != 0 {
		t.Fatalf("CreateIdentityProvider sent %d HTTP requests, want 0", got)
	}
}

func TestListServiceTokensEmptyReturnsNonNilSlice(t *testing.T) {
	t.Parallel()

	stub := cfstub.New(t)
	client := New("token", "acct-1", logr.Discard(),
		WithBaseURL(stub.URL),
		WithLimiter(rate.NewLimiter(rate.Inf, 0)),
	)
	tokens, err := client.ListServiceTokens(context.Background(), AccessScope{})
	if err != nil {
		t.Fatalf("ListServiceTokens err = %v", err)
	}
	if tokens == nil || len(tokens) != 0 {
		t.Fatalf("ListServiceTokens = %#v (nil=%t), want non-nil empty slice", tokens, tokens == nil)
	}
}

func TestCreateIdentityProviderPreSendAndDecodeErrors(t *testing.T) {
	t.Parallel()

	var attempts atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		attempts.Add(1)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"success":true,"errors":[],"messages":[],"result":{"id":"idp-1","name":"idp","type":"unsupported_unknown_type","config":{}}}`))
	}))
	defer server.Close()

	client := New("token", "acct-1", logr.Discard(), WithBaseURL(server.URL), WithLimiter(rate.NewLimiter(rate.Inf, 0)))

	// Invalid local request body fails before any HTTP request and wraps ErrIdentityProviderPreSend.
	_, preErr := client.CreateIdentityProvider(context.Background(), IdentityProviderInput{
		Name: "idp",
		Type: v1alpha1.IdentityProviderTypeGoogleApps,
		Config: v1alpha1.IdentityProviderConfig{
			AppsDomain: "example.com",
			Prompt:     v1alpha1.IdentityProviderPromptLogin,
		},
	})
	if !errors.Is(preErr, ErrIdentityProviderPreSend) {
		t.Fatalf("CreateIdentityProvider pre-send err = %v, want ErrIdentityProviderPreSend", preErr)
	}
	if got := attempts.Load(); got != 0 {
		t.Fatalf("CreateIdentityProvider pre-send failure sent %d HTTP requests, want 0", got)
	}

	// Post-HTTP decode error must NOT wrap ErrIdentityProviderPreSend.
	_, decodeErr := client.CreateIdentityProvider(context.Background(), IdentityProviderInput{
		Name: "idp",
		Type: v1alpha1.IdentityProviderTypeOneTimePIN,
	})
	if decodeErr == nil {
		t.Fatal("expected decode error on unknown remote IdP type")
	}
	if errors.Is(decodeErr, ErrIdentityProviderPreSend) {
		t.Fatalf("post-HTTP decode error must not wrap ErrIdentityProviderPreSend: %v", decodeErr)
	}
	if got := attempts.Load(); got != 1 {
		t.Fatalf("CreateIdentityProvider decode error sent %d HTTP requests, want 1", got)
	}
}

func TestCreateAccessApplicationNeverRetries(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name       string
		statusCode int
		scope      AccessScope
		body       string
	}{
		{
			name:       "account scope 500",
			statusCode: http.StatusInternalServerError,
			body:       `{"success":false,"errors":[{"code":500,"message":"internal error"}],"messages":[],"result":null}`,
		},
		{
			name:       "zone scope 429",
			statusCode: http.StatusTooManyRequests,
			scope:      AccessScope{ZoneID: "zone-1"},
			body:       `{"success":false,"errors":[{"code":429,"message":"rate limited"}],"messages":[],"result":null}`,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			var attempts atomic.Int32
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				attempts.Add(1)
				w.Header().Set("Content-Type", "application/json")
				if tc.statusCode == http.StatusTooManyRequests {
					w.Header().Set("Retry-After", "0")
				}
				w.WriteHeader(tc.statusCode)
				_, _ = w.Write([]byte(tc.body))
			}))
			defer server.Close()

			client := New("token", "acct-1", logr.Discard(), WithBaseURL(server.URL), WithLimiter(rate.NewLimiter(rate.Inf, 0)))
			_, err := client.CreateAccessApplication(context.Background(), tc.scope, AccessApplicationInput{
				Type:   AccessApplicationTypeProxyEndpoint,
				Name:   "proxy-endpoint",
				Domain: "proxy.example.test",
			})
			if err == nil {
				t.Fatalf("CreateAccessApplication unexpectedly succeeded on HTTP %d", tc.statusCode)
			}
			if got, ok := StatusCode(err); !ok || got != tc.statusCode {
				t.Fatalf("StatusCode(err) = (%d, %t), want (%d, true) (err=%v)", got, ok, tc.statusCode, err)
			}
			if got := attempts.Load(); got != 1 {
				t.Fatalf("CreateAccessApplication sent %d HTTP requests, want 1", got)
			}
		})
	}

	t.Run("attempt 0 500 with saturated limiter does not return ErrRateLimitWait", func(t *testing.T) {
		t.Parallel()

		var attempts atomic.Int32
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			attempts.Add(1)
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = w.Write([]byte(`{"success":false,"errors":[{"code":500,"message":"internal error"}],"messages":[],"result":null}`))
		}))
		defer server.Close()

		limiter := rate.NewLimiter(rate.Every(time.Minute), 1)
		client := New("token", "acct-1", logr.Discard(), WithBaseURL(server.URL), WithLimiter(limiter))
		ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
		defer cancel()

		_, err := client.CreateAccessApplication(ctx, AccessScope{}, AccessApplicationInput{
			Type:   AccessApplicationTypeProxyEndpoint,
			Name:   "proxy-endpoint",
			Domain: "proxy.example.test",
		})
		if err == nil {
			t.Fatal("CreateAccessApplication unexpectedly succeeded on HTTP 500")
		}
		if errors.Is(err, ErrRateLimitWait) {
			t.Fatalf("CreateAccessApplication retried after attempt 0 POST and returned ErrRateLimitWait: %v", err)
		}
		if got, ok := StatusCode(err); !ok || got != http.StatusInternalServerError {
			t.Fatalf("StatusCode(err) = (%d, %t), want (500, true) (err=%v)", got, ok, err)
		}
		if got := attempts.Load(); got != 1 {
			t.Fatalf("CreateAccessApplication sent %d HTTP requests, want 1", got)
		}
	})

	t.Run("saturated limiter before attempt 0 sends 0 POSTs and returns ErrRateLimitWait", func(t *testing.T) {
		t.Parallel()

		stub := cfstub.New(t)
		limiter := rate.NewLimiter(rate.Every(time.Minute), 1)
		if !limiter.Allow() {
			t.Fatal("failed to consume initial limiter burst")
		}
		client := New("token", "acct-1", logr.Discard(), WithBaseURL(stub.URL), WithLimiter(limiter))
		ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
		defer cancel()

		_, err := client.CreateAccessApplication(ctx, AccessScope{}, AccessApplicationInput{
			Type:   AccessApplicationTypeProxyEndpoint,
			Name:   "proxy-endpoint",
			Domain: "proxy.example.test",
		})
		if !errors.Is(err, ErrRateLimitWait) {
			t.Fatalf("err = %v, want ErrRateLimitWait", err)
		}
		if calls := stub.Journal(); len(calls) != 0 {
			t.Fatalf("expected 0 HTTP calls on pre-send ErrRateLimitWait, got %#v", calls)
		}

		canceledCtx, cancelNow := context.WithCancel(context.Background())
		cancelNow()
		_, cancelErr := client.CreateAccessApplication(canceledCtx, AccessScope{}, AccessApplicationInput{
			Type:   AccessApplicationTypeProxyEndpoint,
			Name:   "proxy-endpoint",
			Domain: "proxy.example.test",
		})
		// cloudflare-go's Execute replaces any middleware error with ctx.Err() when ctx.Err() != nil.
		if !errors.Is(cancelErr, context.Canceled) {
			t.Fatalf("canceledErr = %v, want context.Canceled", cancelErr)
		}
		if calls := stub.Journal(); len(calls) != 0 {
			t.Fatalf("expected 0 HTTP calls on canceled CreateAccessApplication, got %#v", calls)
		}
	})
}

func TestErrorClassificationAndAccessPreflightSpec(t *testing.T) {
	t.Parallel()

	t.Run("IsTransient and IsDefinitiveClientError classify HTTP and transport errors accurately", func(t *testing.T) {
		transient := []error{
			ErrRateLimitWait,
			context.DeadlineExceeded,
			context.Canceled,
			io.EOF,
			io.ErrUnexpectedEOF,
			&cloudflaresdk.Error{StatusCode: http.StatusRequestTimeout},
			&cloudflaresdk.Error{StatusCode: http.StatusTooManyRequests},
			&cloudflaresdk.Error{StatusCode: 499},
			&cloudflaresdk.Error{StatusCode: http.StatusInternalServerError},
			&cloudflaresdk.Error{StatusCode: 522},
			&cloudflaresdk.Error{StatusCode: 530},
			&json.SyntaxError{},
		}
		for _, err := range transient {
			if !IsTransient(err) {
				t.Fatalf("IsTransient(%T %v) = false, want true", err, err)
			}
			if IsDefinitiveClientError(err) {
				t.Fatalf("IsDefinitiveClientError(%T %v) = true, want false", err, err)
			}
		}

		nonTransient := []error{
			ErrIdentityProviderPreSend,
			&UnsupportedAccessPolicyFieldError{Field: "unsupported", Value: "test"},
			&cloudflaresdk.Error{StatusCode: http.StatusBadRequest},
			&cloudflaresdk.Error{StatusCode: http.StatusUnauthorized},
			&cloudflaresdk.Error{StatusCode: http.StatusForbidden},
			&cloudflaresdk.Error{StatusCode: http.StatusNotFound},
			&cloudflaresdk.Error{StatusCode: http.StatusUnprocessableEntity},
		}
		for _, err := range nonTransient {
			if IsTransient(err) {
				t.Fatalf("IsTransient(%T %v) = true, want false", err, err)
			}
		}
		for _, code := range []int{http.StatusBadRequest, http.StatusForbidden, http.StatusNotFound, http.StatusConflict} {
			if !IsDefinitiveClientError(&cloudflaresdk.Error{StatusCode: code}) {
				t.Fatalf("IsDefinitiveClientError(%d) = false, want true", code)
			}
		}
	})

	t.Run("AccessApplicationMatchesInput defaults omitted options_preflight_bypass to false", func(t *testing.T) {
		input := AccessApplicationInput{
			Type:   AccessApplicationTypeSelfHosted,
			Name:   "app",
			Domain: "app.example.test",
		}
		observed := AccessApplication{
			Type:   AccessApplicationTypeSelfHosted,
			Name:   "app",
			Domain: "app.example.test",
		}
		if !AccessApplicationMatchesInput(observed, input) {
			t.Fatal("expected omitted observed options_preflight_bypass to match nil input")
		}
		enable := true
		input.OptionsPreflightBypass = &enable
		if AccessApplicationMatchesInput(observed, input) {
			t.Fatal("expected omitted observed options_preflight_bypass not to match true input")
		}
	})
}
