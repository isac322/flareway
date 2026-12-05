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
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const accessDomainSuffix = ".cloudflareaccess.com"

// ValidateAccessChallenge checks that headers redirect to a Cloudflare Access
// team login flow over HTTPS without leaking query tokens or userinfo in errors.
func ValidateAccessChallenge(headers http.Header, scenario string) error {
	if headers == nil {
		return fmt.Errorf("%s did not return response headers", scenario)
	}
	location := headers.Get("Location")
	if location == "" {
		return fmt.Errorf("%s must redirect to the Access login flow", scenario)
	}
	target, err := url.Parse(location)
	if err != nil {
		reason := err.Error()
		var urlErr *url.Error
		if errors.As(err, &urlErr) && urlErr.Err != nil {
			reason = urlErr.Err.Error()
		}
		return fmt.Errorf("%s redirect Location must parse (%s): %s", scenario, redactRawLocation(location), reason)
	}
	if target.User != nil {
		return fmt.Errorf("%s redirect Location must not include userinfo: %q", scenario, sanitizedParsedLocation(target))
	}
	if !strings.EqualFold(target.Scheme, "https") {
		return fmt.Errorf("%s must use HTTPS for the Access login redirect, got %q", scenario, sanitizedParsedLocation(target))
	}
	if target.Port() != "" || strings.Contains(target.Host, ":") {
		return fmt.Errorf("%s must not include an explicit port in the Access redirect, got %q", scenario, sanitizedParsedLocation(target))
	}
	if !isValidAccessTeamHost(target.Hostname()) {
		return fmt.Errorf("%s must redirect to a Cloudflare Access team domain, got %q", scenario, sanitizedParsedLocation(target))
	}
	if !strings.HasPrefix(target.Path, "/cdn-cgi/access/") {
		return fmt.Errorf("%s must use the Access login path, got %q", scenario, sanitizedParsedLocation(target))
	}
	return nil
}

// WaitForAccessChallenge polls probe until it observes consecutiveRequired valid
// Cloudflare Access 302 login challenges in a row. Any 2xx response aborts
// immediately so fail-closed protection regressions cannot hide behind retries.
func WaitForAccessChallenge(
	ctx context.Context,
	interval time.Duration,
	consecutiveRequired int,
	probe func(context.Context) (int, http.Header, error),
) (time.Duration, int, http.Header, error) {
	if interval <= 0 {
		return 0, 0, nil, fmt.Errorf("poll interval must be positive")
	}
	if consecutiveRequired <= 0 {
		return 0, 0, nil, fmt.Errorf("consecutiveRequired must be positive")
	}
	if probe == nil {
		return 0, 0, nil, fmt.Errorf("probe function must not be nil")
	}

	var lastStatus int
	var lastHeaders http.Header
	var lastDetail string
	var deterministicFailure bool
	consecutive := 0

	elapsed, err := Until(ctx, interval, func(checkCtx context.Context) (bool, error) {
		status, headers, probeErr := probe(checkCtx)
		if status != 0 {
			lastStatus = status
		}
		if headers != nil {
			lastHeaders = headers
		}
		if probeErr != nil {
			consecutive = 0
			lastDetail = probeErr.Error()
			return false, nil
		}
		if status >= http.StatusOK && status < http.StatusMultipleChoices {
			deterministicFailure = true
			return false, fmt.Errorf("protected hostname became public while waiting for Access challenge: HTTP %d", status)
		}
		if status == http.StatusFound {
			if validateErr := ValidateAccessChallenge(headers, "Access readiness"); validateErr != nil {
				consecutive = 0
				lastDetail = validateErr.Error()
				return false, nil
			}
			lastDetail = ""
			consecutive++
			return consecutive >= consecutiveRequired, nil
		}
		consecutive = 0
		lastDetail = fmt.Sprintf("HTTP %d", status)
		return false, nil
	})
	if err != nil && !deterministicFailure && lastDetail != "" {
		return elapsed, lastStatus, lastHeaders, fmt.Errorf("%w (last observation: %s)", err, lastDetail)
	}
	return elapsed, lastStatus, lastHeaders, err
}

func isValidAccessTeamHost(host string) bool {
	lowerHost := strings.ToLower(host)
	if !strings.HasSuffix(lowerHost, accessDomainSuffix) {
		return false
	}
	team := strings.TrimSuffix(lowerHost, accessDomainSuffix)
	if team == "" || strings.HasPrefix(team, ".") || strings.HasSuffix(team, ".") || strings.Contains(team, "..") {
		return false
	}
	return true
}

func sanitizedParsedLocation(target *url.URL) string {
	host := strings.ToLower(target.Hostname())
	scheme := strings.ToLower(target.Scheme)
	if scheme == "" {
		return "//" + host + target.Path
	}
	return scheme + "://" + host + target.Path
}

func redactRawLocation(raw string) string {
	trimmed := raw
	if idx := strings.IndexAny(trimmed, "?#"); idx >= 0 {
		trimmed = trimmed[:idx]
	}
	if schemeEnd := strings.Index(trimmed, "://"); schemeEnd >= 0 {
		rest := trimmed[schemeEnd+3:]
		if at := strings.Index(rest, "@"); at >= 0 {
			rest = "<redacted>@" + rest[at+1:]
		}
		return trimmed[:schemeEnd+3] + rest
	}
	return trimmed
}
