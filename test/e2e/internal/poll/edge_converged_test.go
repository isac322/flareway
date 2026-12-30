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

type edgeResponse struct {
	status int
	err    error
}

// scriptedProbe replays responses in order and then repeats the last one.
func scriptedProbe(calls *int, responses ...edgeResponse) func(context.Context) (int, http.Header, error) {
	return func(context.Context) (int, http.Header, error) {
		response := responses[min(*calls, len(responses)-1)]
		*calls++
		headers := http.Header{}
		if response.status == http.StatusFound {
			headers = accessChallengeHeader("https://team.cloudflareaccess.com/cdn-cgi/access/login")
		}
		return response.status, headers, response.err
	}
}

func TestWaitForEdge(t *testing.T) {
	t.Parallel()

	wait := func(t *testing.T, timeout time.Duration, consecutive int, unauthenticated, token []edgeResponse) (int, int, error) {
		t.Helper()
		ctx, cancel := context.WithTimeout(t.Context(), timeout)
		defer cancel()
		var unauthenticatedCalls, tokenCalls int
		_, err := WaitForEdge(
			ctx, time.Millisecond, consecutive,
			EdgeCheck{Name: "unauthenticated", Probe: scriptedProbe(&unauthenticatedCalls, unauthenticated...), Want: WantAccessChallenge, Protected: true},
			EdgeCheck{Name: "service token", Probe: scriptedProbe(&tokenCalls, token...), Want: WantOK},
		)
		return unauthenticatedCalls, tokenCalls, err
	}

	t.Run("rides out servers that converge at different times", func(t *testing.T) {
		t.Parallel()
		unauthenticated := []edgeResponse{{status: 302}, {status: 302}, {status: 403}, {status: 302}}
		token := []edgeResponse{{status: 403}, {status: 200}, {status: 200}, {err: errors.New("reset")}, {status: 200}}
		_, calls, err := wait(t, 10*time.Second, 2, unauthenticated, token)
		if err != nil {
			t.Fatalf("expected convergence, got %v", err)
		}
		if calls != 6 {
			t.Fatalf("expected each mismatch to reset the streak and success in round 6, got round %d", calls)
		}
	})

	t.Run("aborts when a protected request reaches the origin", func(t *testing.T) {
		t.Parallel()
		for _, leak := range []edgeResponse{{status: 200}, {status: 204}, {status: 200, err: io.ErrUnexpectedEOF}} {
			calls, _, err := wait(t, 10*time.Second, 3,
				[]edgeResponse{{status: 302}, leak, {status: 302}}, []edgeResponse{{status: 403}})
			if err == nil || !strings.Contains(err.Error(), "unauthenticated reached the origin") {
				t.Fatalf("expected a breach error for %+v, got %v", leak, err)
			}
			if calls != 2 {
				t.Fatalf("expected no retry after the leak, got %d rounds", calls)
			}
		}
	})

	t.Run("samples protected requests after an earlier check mismatched", func(t *testing.T) {
		t.Parallel()
		ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
		defer cancel()
		var tokenCalls, protectedCalls int
		_, err := WaitForEdge(
			ctx, time.Millisecond, 1,
			EdgeCheck{Name: "service token", Probe: scriptedProbe(&tokenCalls, edgeResponse{status: 403}), Want: WantOK},
			EdgeCheck{Name: "unauthenticated", Probe: scriptedProbe(&protectedCalls, edgeResponse{status: 200}), Want: WantAccessChallenge, Protected: true},
		)
		if err == nil || protectedCalls != 1 {
			t.Fatalf("expected the first round to report the leak, got rounds=%d err=%v", protectedCalls, err)
		}
	})

	t.Run("a service token that never works times out with the mismatch", func(t *testing.T) {
		t.Parallel()
		_, _, err := wait(t, 30*time.Millisecond, 1, []edgeResponse{{status: 302}}, []edgeResponse{{status: 403}})
		if !errors.Is(err, context.DeadlineExceeded) || !strings.Contains(err.Error(), "service token: HTTP 403") {
			t.Fatalf("expected a deadline error naming the mismatch, got %v", err)
		}
	})

	t.Run("a probe cut short by the deadline keeps the edge mismatch", func(t *testing.T) {
		t.Parallel()
		ctx, cancel := context.WithTimeout(t.Context(), 30*time.Millisecond)
		defer cancel()
		first := true
		_, err := WaitForEdge(ctx, time.Millisecond, 1, EdgeCheck{
			Name: "service token",
			Probe: func(probeCtx context.Context) (int, http.Header, error) {
				if first {
					first = false
					return http.StatusForbidden, nil, nil
				}
				<-probeCtx.Done()
				return 0, nil, probeCtx.Err()
			},
			Want: WantOK,
		})
		if err == nil || !strings.Contains(err.Error(), "HTTP 403") {
			t.Fatalf("expected the last real edge response in the error, got %v", err)
		}
	})
}
