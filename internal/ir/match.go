/*
Copyright 2026 The Flareway Authors.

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

package ir

import (
	"slices"
	"strings"
)

// ReservedAccessHeaders lists the Cloudflare Access identity headers injected
// at the edge and stripped before reaching untrusted/unprotected upstreams.
var ReservedAccessHeaders = []string{
	"cf-access-jwt-assertion",
	"cf-access-authenticated-user-email",
	"cf-access-authenticated-user-id",
	"cf-access-authenticated-user-name",
	"cf-access-device-posture",
	"cf-access-client-id",
	"cf-access-client-secret",
}

// IsAccessHeader reports whether name is a reserved Cloudflare Access header.
func IsAccessHeader(name string) bool {
	return strings.HasPrefix(strings.ToLower(name), "cf-access-")
}

// NormalizeHostname canonicalizes a DNS or route hostname for comparison and
// map indexing (lowercase with any trailing dot removed).
func NormalizeHostname(hostname string) string {
	return strings.ToLower(strings.TrimSuffix(hostname, "."))
}

// WildcardMatches reports whether wildcard contains hostname according to
// Gateway API wildcard semantics (case-insensitive, trailing-dot normalized).
// Unlike RFC 2818, a Gateway wildcard may cover multiple labels:
// *.example.com matches foo.example.com and bar.foo.example.com, but not example.com.
func WildcardMatches(wildcard, hostname string) bool {
	wildcard = NormalizeHostname(wildcard)
	hostname = NormalizeHostname(hostname)
	if wildcard == "" || hostname == "" {
		return false
	}
	if wildcard == hostname {
		return true
	}
	if wildcard == "*" {
		return true
	}
	if !strings.HasPrefix(wildcard, "*.") {
		return false
	}
	wildcardSuffix := strings.TrimPrefix(wildcard, "*")
	if !strings.HasPrefix(hostname, "*") {
		return strings.HasSuffix(hostname, wildcardSuffix) && strings.TrimSuffix(hostname, wildcardSuffix) != ""
	}
	hostnameSuffix := strings.TrimPrefix(hostname, "*")
	if !strings.HasSuffix(hostnameSuffix, wildcardSuffix) {
		return false
	}
	remaining := strings.TrimSuffix(hostnameSuffix, wildcardSuffix)
	return remaining != "" && strings.HasPrefix(remaining, ".")
}

// CompareHostnames orders exact hostnames before wildcards, then by descending
// length, then lexicographically after normalization.
func CompareHostnames(a, b string) int {
	a = NormalizeHostname(a)
	b = NormalizeHostname(b)
	aWildcard := strings.HasPrefix(a, "*.")
	bWildcard := strings.HasPrefix(b, "*.")
	if aWildcard != bWildcard {
		if aWildcard {
			return 1
		}
		return -1
	}
	if len(a) != len(b) {
		return len(b) - len(a)
	}
	return strings.Compare(a, b)
}

func routeHostnameRank(hostname string) int {
	hostname = NormalizeHostname(hostname)
	if hostname == "" || hostname == "*" {
		return 2
	}
	if strings.HasPrefix(hostname, "*.") {
		return 1
	}
	return 0
}

// CompareRouteHostnameSpecificity orders exact hostnames before wildcard
// hostnames (longer suffix first), then catch-all/empty hostnames.
func CompareRouteHostnameSpecificity(a, b string) int {
	a = NormalizeHostname(a)
	b = NormalizeHostname(b)
	aRank, bRank := routeHostnameRank(a), routeHostnameRank(b)
	if aRank != bRank {
		return aRank - bRank
	}
	if aRank == 1 && len(a) != len(b) {
		return len(b) - len(a)
	}
	return 0
}

// Contains reports whether every concrete path matched by other is also matched
// by m. Trailing slashes on Exact values are preserved; non-root PathPrefix
// trailing slashes are normalized per Gateway API PathPrefix semantics.
func (match PathMatch) Contains(other PathMatch) bool {
	if match.Type == PathMatchRegularExpression || other.Type == PathMatchRegularExpression {
		return match.Type == PathMatchRegularExpression && other.Type == PathMatchRegularExpression && match.Value == other.Value
	}
	mVal := match.Value
	if match.Type == PathMatchPathPrefix || match.Type == "" {
		mVal = strings.TrimRight(mVal, "/")
	}
	if mVal == "" {
		mVal = "/"
	}
	oVal := other.Value
	if other.Type == PathMatchPathPrefix || other.Type == "" {
		oVal = strings.TrimRight(oVal, "/")
	}
	if oVal == "" {
		oVal = "/"
	}
	if match.Type == PathMatchExact {
		return other.Type == PathMatchExact && mVal == oVal
	}
	if mVal == "/" {
		return true
	}
	return oVal == mVal || strings.HasPrefix(oVal, mVal+"/")
}

// Overlaps reports whether m and other can match a common concrete URL path.
func (match PathMatch) Overlaps(other PathMatch) bool {
	if match.Type == PathMatchRegularExpression || other.Type == PathMatchRegularExpression {
		return true
	}
	return match.Contains(other) || other.Contains(match)
}

func precedencePathRank(matchType string) int {
	switch matchType {
	case PathMatchExact:
		return 0
	case PathMatchRegularExpression:
		return 1
	default:
		return 2
	}
}

func effectiveRouteHostnameSpecificity(route Route) (rank, suffixLen int) {
	h := NormalizeHostname(route.Source.RouteHostname)
	r := routeHostnameRank(h)
	return r, len(h)
}

// InsertAccessDeniedRoutes sorts denied routes by descending path specificity
// and inserts each immediately ahead of the first existing route whose match
// overlaps d.Match and is no more specific than d.Match.
func InsertAccessDeniedRoutes(existing, denied []Route) []Route {
	if len(denied) == 0 {
		return existing
	}
	orderedDenied := slices.Clone(denied)
	slices.SortStableFunc(orderedDenied, func(a, b Route) int {
		aLen, aRank := a.Match.Specificity()
		bLen, bRank := b.Match.Specificity()
		if aRank != bRank {
			return bRank - aRank
		}
		return bLen - aLen
	})
	before := make([][]Route, len(existing)+1)
	for _, d := range orderedDenied {
		dLen, dRank := d.Match.Specificity()
		slot := len(existing)
		for i, route := range existing {
			if !d.Match.Overlaps(route.Match) {
				continue
			}
			rLen, rRank := route.Match.Specificity()
			if route.Match.Type == PathMatchRegularExpression || dRank > rRank || (dRank == rRank && dLen >= rLen) {
				slot = i
				break
			}
		}
		before[slot] = append(before[slot], d)
	}
	merged := make([]Route, 0, len(existing)+len(orderedDenied))
	for i, route := range existing {
		merged = append(merged, before[i]...)
		merged = append(merged, route)
	}
	merged = append(merged, before[len(existing)]...)
	return merged
}

// CompareRoutes orders IR routes in deterministic Gateway API precedence order
// (shared by gatewayapi translation and Envoy xDS translation).
func CompareRoutes(left, right Route) int {
	lRank, lLen := effectiveRouteHostnameSpecificity(left)
	rRank, rLen := effectiveRouteHostnameSpecificity(right)
	if lRank != rRank {
		return lRank - rRank
	}
	if lRank == 1 && lLen != rLen {
		return rLen - lLen
	}
	leftPathRank := precedencePathRank(left.Match.Type)
	rightPathRank := precedencePathRank(right.Match.Type)
	if leftPathRank != rightPathRank {
		return leftPathRank - rightPathRank
	}
	if leftPathRank == 2 {
		lVal := left.Match.Value
		if lVal == "" {
			lVal = "/"
		}
		rVal := right.Match.Value
		if rVal == "" {
			rVal = "/"
		}
		if len(lVal) != len(rVal) {
			return len(rVal) - len(lVal)
		}
	}
	if (left.Method != nil) != (right.Method != nil) {
		if left.Method != nil {
			return -1
		}
		return 1
	}
	if len(left.Headers) != len(right.Headers) {
		return len(right.Headers) - len(left.Headers)
	}
	if len(left.Query) != len(right.Query) {
		return len(right.Query) - len(left.Query)
	}
	if left.AccessDenied != right.AccessDenied {
		if left.AccessDenied {
			return -1
		}
		return 1
	}
	if left.Source.CreationTimestamp != right.Source.CreationTimestamp {
		if left.Source.CreationTimestamp < right.Source.CreationTimestamp {
			return -1
		}
		return 1
	}
	leftKey := left.Source.Namespace + "/" + left.Source.Name
	rightKey := right.Source.Namespace + "/" + right.Source.Name
	if cmp := strings.Compare(leftKey, rightKey); cmp != 0 {
		return cmp
	}
	if left.Source.RuleIndex != right.Source.RuleIndex {
		return left.Source.RuleIndex - right.Source.RuleIndex
	}
	if left.Source.MatchIndex != right.Source.MatchIndex {
		return left.Source.MatchIndex - right.Source.MatchIndex
	}
	return strings.Compare(left.Name, right.Name)
}
