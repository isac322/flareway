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
	"fmt"
	"net/http"
	"time"
)

// EdgeCheck is one edge request together with the response it must converge to.
type EdgeCheck struct {
	Name  string
	Probe func(context.Context) (int, http.Header, error)
	// Want returns nil when the response is the converged one.
	Want func(status int, headers http.Header) error
	// Protected marks a request that must never reach the origin, not even
	// while the edge converges: any 2xx aborts the wait.
	Protected bool
}

// WantOK accepts only HTTP 200.
func WantOK(status int, _ http.Header) error {
	if status != http.StatusOK {
		return fmt.Errorf("HTTP %d, want 200", status)
	}
	return nil
}

// WantAccessChallenge accepts only a redirect into the Access login flow.
func WantAccessChallenge(status int, headers http.Header) error {
	if status != http.StatusFound {
		return fmt.Errorf("HTTP %d, want 302", status)
	}
	return ValidateAccessChallenge(headers, "response")
}

// WaitForEdge probes every check each round until all of them match in
// consecutiveRequired rounds in a row.
//
// Cloudflare edge servers pick up new configuration independently, so matching
// rounds do not prove that the next request lands on a converged server.
// Callers must not repeat a check as a single-shot assertion afterwards.
func WaitForEdge(ctx context.Context, interval time.Duration, consecutiveRequired int, checks ...EdgeCheck) (time.Duration, error) {
	if consecutiveRequired <= 0 {
		return 0, fmt.Errorf("consecutiveRequired must be positive")
	}
	if len(checks) == 0 {
		return 0, fmt.Errorf("at least one edge check is required")
	}
	consecutive := 0
	var lastMismatch, breach error
	elapsed, err := Until(ctx, interval, func(checkCtx context.Context) (bool, error) {
		var mismatch error
		// Probe every check even after a mismatch so that protected requests
		// are sampled in every round.
		for _, check := range checks {
			status, headers, probeErr := check.Probe(checkCtx)
			if check.Protected && status >= http.StatusOK && status < http.StatusMultipleChoices {
				breach = fmt.Errorf("%s reached the origin while the edge converged: HTTP %d", check.Name, status)
				return false, breach
			}
			if probeErr == nil {
				probeErr = check.Want(status, headers)
			}
			if probeErr != nil && mismatch == nil {
				mismatch = fmt.Errorf("%s: %w", check.Name, probeErr)
			}
		}
		if mismatch != nil {
			consecutive = 0
			// A probe cut short by the deadline says nothing about the edge.
			if checkCtx.Err() == nil || lastMismatch == nil {
				lastMismatch = mismatch
			}
			return false, nil
		}
		consecutive++
		return consecutive >= consecutiveRequired, nil
	})
	if err != nil && breach == nil && lastMismatch != nil {
		return elapsed, fmt.Errorf("%w (last mismatch: %w)", err, lastMismatch)
	}
	return elapsed, err
}
