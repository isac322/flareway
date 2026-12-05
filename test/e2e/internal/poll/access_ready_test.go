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

package poll

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"
)

func accessChallengeHeader(location string) http.Header {
	headers := http.Header{}
	if location != "" {
		headers.Set("Location", location)
	}
	return headers
}

func TestValidateAccessChallenge(t *testing.T) {
	t.Parallel()

	validCases := []struct {
		name     string
		location string
	}{
		{
			name:     "standard login redirect",
			location: "https://team.cloudflareaccess.com/cdn-cgi/access/login/app.example.com?kid=abc&meta=secretjwt",
		},
		{
			name:     "nested team subdomain",
			location: "https://org.team.cloudflareaccess.com/cdn-cgi/access/sso",
		},
		{
			name:     "uppercase scheme and team host",
			location: "HTTPS://TEAM.CLOUDFLAREACCESS.COM/cdn-cgi/access/login",
		},
	}
	for _, tc := range validCases {
		t.Run("accepts "+tc.name, func(t *testing.T) {
			t.Parallel()
			if err := ValidateAccessChallenge(accessChallengeHeader(tc.location), "test"); err != nil {
				t.Fatalf("expected valid Access challenge for %q, got error: %v", tc.location, err)
			}
		})
	}

	invalidCases := []struct {
		name       string
		headers    http.Header
		mustRedact []string
	}{
		{
			name:    "nil headers",
			headers: nil,
		},
		{
			name:    "empty Location header",
			headers: http.Header{},
		},
		{
			name:       "unparseable Location redacts raw URL and userinfo",
			headers:    accessChallengeHeader("https://leaked-user:leaked-pass@[::1/cdn-cgi/access/login?kid=secret-kid&meta=secret-jwt#frag-secret"),
			mustRedact: []string{"leaked-user", "leaked-pass", "secret-kid", "secret-jwt", "frag-secret", "::1"},
		},
		{
			name:       "opaque malformed Location without double-slash redacts userinfo",
			headers:    accessChallengeHeader("https:leaked-user:leaked-pass@[::1]/cdn-cgi/access/login?meta=secret-jwt"),
			mustRedact: []string{"leaked-user", "leaked-pass", "secret-jwt", "::1"},
		},
		{
			name:       "userinfo smuggling rejected and redacted",
			headers:    accessChallengeHeader("https://leaked-user:leaked-pass@team.cloudflareaccess.com/cdn-cgi/access/login?kid=secret-kid"),
			mustRedact: []string{"leaked-user", "leaked-pass", "secret-kid"},
		},
		{
			name:       "http scheme rejected",
			headers:    accessChallengeHeader("http://team.cloudflareaccess.com/cdn-cgi/access/login?meta=secret-jwt"),
			mustRedact: []string{"secret-jwt"},
		},
		{
			name:    "scheme-relative URL rejected",
			headers: accessChallengeHeader("//team.cloudflareaccess.com/cdn-cgi/access/login"),
		},
		{
			name:    "explicit port rejected",
			headers: accessChallengeHeader("https://team.cloudflareaccess.com:8443/cdn-cgi/access/login"),
		},
		{
			name:    "lookalike domain rejected",
			headers: accessChallengeHeader("https://evil-cloudflareaccess.com/cdn-cgi/access/login"),
		},
		{
			name:    "bare apex domain rejected",
			headers: accessChallengeHeader("https://cloudflareaccess.com/cdn-cgi/access/login"),
		},
		{
			name:    "leading dot empty team label rejected",
			headers: accessChallengeHeader("https://.cloudflareaccess.com/cdn-cgi/access/login"),
		},
		{
			name:    "double dot team label rejected",
			headers: accessChallengeHeader("https://foo..cloudflareaccess.com/cdn-cgi/access/login"),
		},
		{
			name:       "non-access path rejected without leaking query",
			headers:    accessChallengeHeader("https://team.cloudflareaccess.com/not-access?meta=secret-jwt#frag-secret"),
			mustRedact: []string{"secret-jwt", "frag-secret"},
		},
	}

	for _, tc := range invalidCases {
		t.Run("rejects "+tc.name, func(t *testing.T) {
			t.Parallel()
			err := ValidateAccessChallenge(tc.headers, "scenario-x")
			if err == nil {
				t.Fatalf("expected error for invalid Access challenge %s, got nil", tc.name)
			}
			for _, secret := range tc.mustRedact {
				if strings.Contains(err.Error(), secret) {
					t.Fatalf("error %q leaked sensitive substring %q", err.Error(), secret)
				}
			}
		})
	}
}

func TestWaitForAccessChallenge(t *testing.T) {
	t.Parallel()

	t.Run("QA-1 waits through 403 propagation until consecutive valid 302s", func(t *testing.T) {
		t.Parallel()
		responses := []struct {
			status  int
			headers http.Header
			err     error
		}{
			{status: http.StatusForbidden, headers: http.Header{}},
			{status: http.StatusForbidden, headers: http.Header{}},
			{status: http.StatusFound, headers: accessChallengeHeader("https://team.cloudflareaccess.com/cdn-cgi/access/login?kid=k1")},
			{status: http.StatusFound, headers: accessChallengeHeader("https://team.cloudflareaccess.com/cdn-cgi/access/login?kid=k2")},
			{status: http.StatusFound, headers: accessChallengeHeader("https://team.cloudflareaccess.com/cdn-cgi/access/login?kid=k3")},
		}
		calls := 0
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		defer cancel()
		_, lastStatus, _, err := WaitForAccessChallenge(ctx, time.Millisecond, 3, func(context.Context) (int, http.Header, error) {
			resp := responses[calls]
			calls++
			return resp.status, resp.headers, resp.err
		})
		if err != nil {
			t.Fatalf("expected success after 403s and 3 consecutive 302s, got err=%v", err)
		}
		if calls != len(responses) {
			t.Fatalf("expected %d probe calls (waiting through 403s and requiring 3 consecutive 302s), got %d", len(responses), calls)
		}
		if lastStatus != http.StatusFound {
			t.Fatalf("expected lastStatus=302, got %d", lastStatus)
		}
	})

	t.Run("QA-2 fails immediately on 2xx without retrying", func(t *testing.T) {
		t.Parallel()
		for _, okStatus := range []int{http.StatusOK, http.StatusNoContent, 299} {
			calls := 0
			ctx, cancel := context.WithTimeout(t.Context(), time.Second)
			defer cancel()
			_, lastStatus, _, err := WaitForAccessChallenge(ctx, time.Millisecond, 3, func(context.Context) (int, http.Header, error) {
				calls++
				return okStatus, http.Header{}, nil
			})
			if err == nil {
				t.Fatalf("expected deterministic failure on HTTP %d, got nil", okStatus)
			}
			if calls != 1 {
				t.Fatalf("expected immediate abort on HTTP %d (1 call), got %d calls", okStatus, calls)
			}
			if lastStatus != okStatus {
				t.Fatalf("expected lastStatus=%d, got %d", okStatus, lastStatus)
			}
		}
	})

	t.Run("QA-2b fails immediately when 2xx is paired with a read error", func(t *testing.T) {
		t.Parallel()
		calls := 0
		valid := accessChallengeHeader("https://team.cloudflareaccess.com/cdn-cgi/access/login")
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		defer cancel()
		_, lastStatus, _, err := WaitForAccessChallenge(ctx, time.Millisecond, 3, func(context.Context) (int, http.Header, error) {
			calls++
			if calls == 1 {
				return http.StatusOK, http.Header{}, io.ErrUnexpectedEOF
			}
			return http.StatusFound, valid, nil
		})
		if err == nil {
			t.Fatal("expected deterministic failure when 200 headers are followed by a body read error, got nil")
		}
		if calls != 1 {
			t.Fatalf("expected immediate abort after 200+error (1 call), got %d calls", calls)
		}
		if lastStatus != http.StatusOK {
			t.Fatalf("expected lastStatus=200, got %d", lastStatus)
		}
	})

	t.Run("QA-3 resets consecutive counter on 403, error, 5xx, and non-Access 302", func(t *testing.T) {
		t.Parallel()
		valid := accessChallengeHeader("https://team.cloudflareaccess.com/cdn-cgi/access/login")
		responses := []struct {
			status  int
			headers http.Header
			err     error
		}{
			{status: http.StatusFound, headers: valid},
			{status: http.StatusFound, headers: valid},
			{status: http.StatusForbidden, headers: http.Header{}},
			{status: http.StatusFound, headers: valid},
			{status: http.StatusFound, headers: valid},
			{err: errors.New("transient tls reset")},
			{status: http.StatusFound, headers: valid},
			{status: http.StatusFound, headers: valid},
			{status: http.StatusFound, headers: accessChallengeHeader("https://example.com/login")},
			{status: http.StatusMovedPermanently, headers: http.Header{}},
			{status: http.StatusUnauthorized, headers: http.Header{}},
			{status: http.StatusNotFound, headers: http.Header{}},
			{status: http.StatusBadGateway, headers: http.Header{}},
			{status: http.StatusFound, headers: valid},
			{status: http.StatusFound, headers: valid},
			{status: http.StatusFound, headers: valid},
		}
		calls := 0
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		defer cancel()
		_, _, _, err := WaitForAccessChallenge(ctx, time.Millisecond, 3, func(context.Context) (int, http.Header, error) {
			resp := responses[calls]
			calls++
			return resp.status, resp.headers, resp.err
		})
		if err != nil {
			t.Fatalf("expected convergence after resets, got err=%v", err)
		}
		if calls != len(responses) {
			t.Fatalf("expected all %d responses to be consumed after streak resets, got %d", len(responses), calls)
		}
	})

	t.Run("QA-6 validates arguments upfront", func(t *testing.T) {
		t.Parallel()
		noop := func(context.Context) (int, http.Header, error) {
			t.Fatal("probe must not be called when arguments are invalid")
			return 0, nil, nil
		}
		if _, _, _, err := WaitForAccessChallenge(t.Context(), 0, 3, noop); err == nil {
			t.Fatal("expected error for non-positive interval")
		}
		if _, _, _, err := WaitForAccessChallenge(t.Context(), time.Millisecond, 0, noop); err == nil {
			t.Fatal("expected error for non-positive consecutiveRequired")
		}
		if _, _, _, err := WaitForAccessChallenge(t.Context(), time.Millisecond, 3, nil); err == nil {
			t.Fatal("expected error for nil probe")
		}
	})

	t.Run("QA-6 preserves last HTTP 403 and redacted detail on deadline exceeded", func(t *testing.T) {
		t.Parallel()
		calls := 0
		ctx, cancel := context.WithTimeout(t.Context(), 25*time.Millisecond)
		defer cancel()
		_, lastStatus, _, err := WaitForAccessChallenge(ctx, 5*time.Millisecond, 3, func(context.Context) (int, http.Header, error) {
			calls++
			if calls == 1 {
				return http.StatusForbidden, http.Header{}, nil
			}
			return 0, nil, context.DeadlineExceeded
		})
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("expected context.DeadlineExceeded, got %v", err)
		}
		if lastStatus != http.StatusForbidden {
			t.Fatalf("expected preserved last HTTP status 403 when later attempt errored with status=0, got %d", lastStatus)
		}
	})

	t.Run("QA-5 redacts query from non-Access 302 error on deadline", func(t *testing.T) {
		t.Parallel()
		ctx, cancel := context.WithTimeout(t.Context(), 20*time.Millisecond)
		defer cancel()
		_, lastStatus, _, err := WaitForAccessChallenge(ctx, 5*time.Millisecond, 3, func(context.Context) (int, http.Header, error) {
			return http.StatusFound, accessChallengeHeader("https://origin.example.com/login?meta=secret-jwt#frag-secret"), nil
		})
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("expected context.DeadlineExceeded, got %v", err)
		}
		if lastStatus != http.StatusFound {
			t.Fatalf("expected lastStatus=302, got %d", lastStatus)
		}
		if strings.Contains(err.Error(), "secret-jwt") || strings.Contains(err.Error(), "frag-secret") {
			t.Fatalf("deadline error %q leaked query or fragment", err.Error())
		}
	})
}
