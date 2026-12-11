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

package gatewayapi

import (
	"fmt"
	"net"
	"regexp"
	"regexp/syntax"
	"slices"
	"strings"
	"time"

	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"

	"github.com/isac322/flareway/internal/ir"
)

func compileRules(in Inputs, route *gatewayv1.HTTPRoute) ([]compiledRoute, gatewayv1.RouteConditionReason, string, []string, gatewayv1.RouteConditionReason) {
	compiled := make([]compiledRoute, 0)
	resolvedReason := gatewayv1.RouteReasonResolvedRefs
	resolvedMessage := "references resolved"
	dropped := make([]string, 0)
	dropReason := gatewayv1.RouteReasonUnsupportedValue
	seenRuleNames := make(map[string]struct{})

	for ruleIndex := range route.Spec.Rules {
		rule := &route.Spec.Rules[ruleIndex]
		ruleID := fmt.Sprintf("rule %d", ruleIndex)
		ruleName := ""
		if rule.Name != nil {
			ruleName = string(*rule.Name)
			ruleID = fmt.Sprintf("rule %q", *rule.Name)
			if ruleName != "" {
				if _, duplicate := seenRuleNames[ruleName]; duplicate {
					dropped = append(dropped, ruleID+": duplicate rule name")
					dropReason = gatewayv1.RouteReasonUnsupportedValue
					continue
				}
				seenRuleNames[ruleName] = struct{}{}
			}
		}
		retryIR, retryInvalid := compileRetry(rule.Retry)
		if retryInvalid != nil {
			dropped = append(dropped, ruleID+" "+retryInvalid.Message)
			dropReason = gatewayv1.RouteReasonUnsupportedValue
			continue
		}
		//nolint:staticcheck // SA1019: SessionPersistence is deprecated in v1.7.0 but still rejected when set on experimental CRDs.
		if rule.SessionPersistence != nil {
			dropped = append(dropped, ruleID+" uses unsupported sessionPersistence")
			dropReason = gatewayv1.RouteReasonUnsupportedValue
			continue
		}

		filters, filterInvalid, filterReason, filterMessage := compileFilters(in, route, rule.Filters)
		if filterInvalid != nil && filterInvalid.Code != string(gatewayv1.RouteReasonInvalidKind) {
			dropped = append(dropped, ruleID+" "+filterInvalid.Message)
			if filterInvalid.Code == string(gatewayv1.RouteReasonIncompatibleFilters) {
				dropReason = gatewayv1.RouteReasonIncompatibleFilters
			} else {
				dropReason = gatewayv1.RouteReasonUnsupportedValue
			}
			continue
		}
		if filterReason != gatewayv1.RouteReasonResolvedRefs && resolvedReason == gatewayv1.RouteReasonResolvedRefs {
			resolvedReason = filterReason
			resolvedMessage = filterMessage
		}

		backends := make([]ir.BackendRef, 0, len(rule.BackendRefs))
		for backendIndex := range rule.BackendRefs {
			backend, reason, message := compileHTTPBackendRef(in, route, rule.BackendRefs[backendIndex])
			backends = append(backends, backend)
			if reason != gatewayv1.RouteReasonResolvedRefs && resolvedReason == gatewayv1.RouteReasonResolvedRefs {
				resolvedReason = reason
				resolvedMessage = message
			}
		}
		hasBackendRewrite := false
		hasBackendPathRewrite := false
		for _, ref := range rule.BackendRefs {
			for _, filter := range ref.Filters {
				if filter.Type == gatewayv1.HTTPRouteFilterURLRewrite && filter.URLRewrite != nil {
					hasBackendRewrite = true
					if filter.URLRewrite.Path != nil {
						hasBackendPathRewrite = true
					}
				}
			}
		}
		if filters.URLRewrite != nil && hasBackendRewrite {
			dropped = append(dropped, ruleID+": combines rule and backend URLRewrite")
			dropReason = gatewayv1.RouteReasonIncompatibleFilters
			continue
		}
		if len(rule.BackendRefs) > 1 && hasBackendPathRewrite {
			dropped = append(dropped, ruleID+": per-backend path rewrite requires a single backend")
			dropReason = gatewayv1.RouteReasonUnsupportedValue
			continue
		}
		timeoutsIR, timeoutsInvalid := compileTimeouts(rule.Timeouts)
		if timeoutsInvalid != nil {
			dropped = append(dropped, ruleID+" "+timeoutsInvalid.Message)
			dropReason = gatewayv1.RouteReasonUnsupportedValue
			continue
		}
		if hasPrefixMatchRewrite(filters, rule.BackendRefs) && !allMatchesArePathPrefix(rule.Matches) {
			dropped = append(dropped, ruleID+": ReplacePrefixMatch requires PathPrefix matches")
			dropReason = gatewayv1.RouteReasonIncompatibleFilters
			continue
		}

		if len(backends) == 0 && len(rule.Filters) == 0 && filterInvalid == nil {
			filterInvalid = &ir.Reason{Code: string(gatewayv1.RouteReasonBackendNotFound), Message: "rule has no backendRefs or terminal filter"}
		}

		matches := rule.Matches
		if len(matches) == 0 {
			matches = []gatewayv1.HTTPRouteMatch{{}}
		}
		ruleCompiled := make([]compiledRoute, 0, len(matches))
		ruleValid := true
		for matchIndex := range matches {
			match, reason := compileMatch(matches[matchIndex])
			if reason != nil {
				dropped = append(dropped, ruleID+" "+reason.Message)
				dropReason = gatewayv1.RouteReasonUnsupportedValue
				ruleValid = false
				break
			}
			name := route.Namespace + "/" + route.Name + "/" + fmt.Sprint(ruleIndex) + "/" + fmt.Sprint(matchIndex)
			if rule.Name != nil {
				name = route.Namespace + "/" + route.Name + "/" + string(*rule.Name) + "/" + fmt.Sprint(matchIndex)
			}
			ruleCompiled = append(ruleCompiled, compiledRoute{
				route: ir.Route{
					Name: name,
					Source: ir.RouteSource{
						Namespace:         route.Namespace,
						Name:              route.Name,
						RuleIndex:         ruleIndex,
						MatchIndex:        matchIndex,
						PathExplicit:      matches[matchIndex].Path != nil,
						RouteHostname:     "",
						CreationTimestamp: route.CreationTimestamp.UnixNano(),
						RuleName:          ruleName,
					},
					Match:    match.path,
					Headers:  match.headers,
					Query:    match.query,
					Method:   match.method,
					Filters:  filters,
					Backends: slices.Clone(backends),
					Timeouts: timeoutsIR,
					Retry:    retryIR,
					Invalid:  filterInvalid,
				},
				creation:   route.CreationTimestamp,
				objectKey:  route.Namespace + "/" + route.Name,
				ruleIndex:  ruleIndex,
				matchIndex: matchIndex,
			})
		}
		if ruleValid {
			compiled = append(compiled, ruleCompiled...)
		}
	}
	return compiled, resolvedReason, resolvedMessage, dropped, dropReason
}

type compiledMatch struct {
	path    ir.PathMatch
	headers []ir.HeaderMatch
	query   []ir.QueryMatch
	method  *string
}

func compileMatch(match gatewayv1.HTTPRouteMatch) (compiledMatch, *ir.Reason) {
	result := compiledMatch{path: ir.PathMatch{Type: ir.PathMatchPathPrefix, Value: "/"}}
	if match.Path != nil {
		pathType := gatewayv1.PathMatchPathPrefix
		if match.Path.Type != nil {
			pathType = *match.Path.Type
		}
		value := "/"
		if match.Path.Value != nil {
			value = *match.Path.Value
		}
		switch pathType {
		case gatewayv1.PathMatchExact:
			if value == "" {
				value = "/"
			}
			if err := validateHTTPPath(value); err != nil {
				return result, &ir.Reason{Code: string(gatewayv1.RouteReasonUnsupportedValue), Message: err.Error()}
			}
			result.path = ir.PathMatch{Type: string(pathType), Value: value}
		case gatewayv1.PathMatchPathPrefix:
			if err := validateHTTPPath(value); err != nil {
				return result, &ir.Reason{Code: string(gatewayv1.RouteReasonUnsupportedValue), Message: err.Error()}
			}
			if value != "/" {
				value = strings.TrimRight(value, "/")
			}
			if value == "" {
				value = "/"
			}
			result.path = ir.PathMatch{Type: string(pathType), Value: value}
		case gatewayv1.PathMatchRegularExpression:
			if err := validateRE2Pattern("path regular expression", value); err != nil {
				return result, unsupportedFilter(err.Error())
			}
			result.path = ir.PathMatch{Type: string(pathType), Value: value}
		default:
			return result, &ir.Reason{Code: string(gatewayv1.RouteReasonUnsupportedValue), Message: fmt.Sprintf("uses unsupported path match type %q", pathType)}
		}
	}
	seenHeaders := make(map[string]struct{}, len(match.Headers))
	for _, header := range match.Headers {
		name := strings.ToLower(string(header.Name))
		if err := validateTokenHeaderName("header match", name); err != nil {
			return result, unsupportedFilter(err.Error())
		}
		if err := validateHeaderValue(name, header.Value); err != nil {
			return result, unsupportedFilter(err.Error())
		}
		if _, found := seenHeaders[name]; found {
			continue
		}
		seenHeaders[name] = struct{}{}
		matchType := gatewayv1.HeaderMatchExact
		if header.Type != nil {
			matchType = *header.Type
		}
		switch matchType {
		case gatewayv1.HeaderMatchExact:
		case gatewayv1.HeaderMatchRegularExpression:
			if err := validateRE2Pattern("header regular expression", header.Value); err != nil {
				return result, unsupportedFilter(err.Error())
			}
		default:
			return result, &ir.Reason{Code: string(gatewayv1.RouteReasonUnsupportedValue), Message: fmt.Sprintf("uses unsupported header match type %q", matchType)}
		}
		result.headers = append(result.headers, ir.HeaderMatch{Name: name, Type: string(matchType), Value: header.Value})
	}
	seenQuery := make(map[string]struct{}, len(match.QueryParams))
	for _, query := range match.QueryParams {
		name := string(query.Name)
		if name == "" || hasForbiddenCTL(name) || hasForbiddenCTL(query.Value) {
			return result, unsupportedFilter(fmt.Sprintf("query match parameter %q has invalid name or value", name))
		}
		if _, found := seenQuery[name]; found {
			continue
		}
		seenQuery[name] = struct{}{}
		matchType := gatewayv1.QueryParamMatchExact
		if query.Type != nil {
			matchType = *query.Type
		}
		switch matchType {
		case gatewayv1.QueryParamMatchExact:
		case gatewayv1.QueryParamMatchRegularExpression:
			if err := validateRE2Pattern("query regular expression", query.Value); err != nil {
				return result, unsupportedFilter(err.Error())
			}
		default:
			return result, &ir.Reason{Code: string(gatewayv1.RouteReasonUnsupportedValue), Message: fmt.Sprintf("uses unsupported query match type %q", matchType)}
		}
		result.query = append(result.query, ir.QueryMatch{Name: name, Type: string(matchType), Value: query.Value})
	}
	slices.SortFunc(result.headers, func(a, b ir.HeaderMatch) int {
		if cmp := strings.Compare(a.Name, b.Name); cmp != 0 {
			return cmp
		}
		if cmp := strings.Compare(a.Type, b.Type); cmp != 0 {
			return cmp
		}
		return strings.Compare(a.Value, b.Value)
	})
	slices.SortFunc(result.query, func(a, b ir.QueryMatch) int {
		if cmp := strings.Compare(a.Name, b.Name); cmp != 0 {
			return cmp
		}
		if cmp := strings.Compare(a.Type, b.Type); cmp != 0 {
			return cmp
		}
		return strings.Compare(a.Value, b.Value)
	})
	if match.Method != nil {
		method := string(*match.Method)
		if method == "" || !isHTTPToken(method) {
			return result, unsupportedFilter(fmt.Sprintf("uses invalid HTTP method matcher %q", method))
		}
		result.method = &method
	}
	return result, nil
}

func compileFilters(in Inputs, route *gatewayv1.HTTPRoute, filters []gatewayv1.HTTPRouteFilter) (ir.Filters, *ir.Reason, gatewayv1.RouteConditionReason, string) {
	result := ir.Filters{}
	resolvedReason := gatewayv1.RouteReasonResolvedRefs
	resolvedMessage := "references resolved"
	hasRedirect := false
	hasRewrite := false
	for _, filter := range filters {
		switch filter.Type {
		case gatewayv1.HTTPRouteFilterRequestHeaderModifier:
			if filter.RequestHeaderModifier == nil {
				return result, unsupportedFilter("RequestHeaderModifier has no configuration"), resolvedReason, resolvedMessage
			}
			mod, reason := compileHeaderModifier(*filter.RequestHeaderModifier)
			if reason != nil {
				return result, reason, resolvedReason, resolvedMessage
			}
			result.RequestHeaders = mod
		case gatewayv1.HTTPRouteFilterResponseHeaderModifier:
			if filter.ResponseHeaderModifier == nil {
				return result, unsupportedFilter("ResponseHeaderModifier has no configuration"), resolvedReason, resolvedMessage
			}
			mod, reason := compileHeaderModifier(*filter.ResponseHeaderModifier)
			if reason != nil {
				return result, reason, resolvedReason, resolvedMessage
			}
			result.ResponseHeaders = mod
		case gatewayv1.HTTPRouteFilterRequestRedirect:
			hasRedirect = true
			if filter.RequestRedirect == nil {
				return result, unsupportedFilter("RequestRedirect has no configuration"), resolvedReason, resolvedMessage
			}
			redirect, reason := compileRedirect(*filter.RequestRedirect)
			if reason != nil {
				return result, reason, resolvedReason, resolvedMessage
			}
			result.Redirect = redirect
		case gatewayv1.HTTPRouteFilterURLRewrite:
			hasRewrite = true
			if filter.URLRewrite == nil {
				return result, unsupportedFilter("URLRewrite has no configuration"), resolvedReason, resolvedMessage
			}
			rewrite, reason := compileURLRewrite(*filter.URLRewrite)
			if reason != nil {
				return result, reason, resolvedReason, resolvedMessage
			}
			result.URLRewrite = rewrite
		case gatewayv1.HTTPRouteFilterRequestMirror:
			if filter.RequestMirror == nil {
				return result, unsupportedFilter("RequestMirror has no configuration"), resolvedReason, resolvedMessage
			}
			backend, reason, message := compileBackendObjectRef(in, route, filter.RequestMirror.BackendRef, nil, nil)
			if backend.Invalid != nil {
				if resolvedReason == gatewayv1.RouteReasonResolvedRefs {
					resolvedReason, resolvedMessage = reason, message
				}
				continue
			}
			result.Mirrors = append(result.Mirrors, ir.Mirror{Backend: backend, Percent: mirrorPercent(*filter.RequestMirror)})
		case gatewayv1.HTTPRouteFilterCORS:
			if filter.CORS == nil {
				return result, unsupportedFilter("CORS has no configuration"), resolvedReason, resolvedMessage
			}
			cors, reason := compileCORS(*filter.CORS)
			if reason != nil {
				return result, reason, resolvedReason, resolvedMessage
			}
			result.CORS = cors
		case gatewayv1.HTTPRouteFilterExtensionRef:
			resolvedReason = gatewayv1.RouteReasonInvalidKind
			resolvedMessage = "ExtensionRef filters are not supported"
			return result, &ir.Reason{Code: string(gatewayv1.RouteReasonInvalidKind), Message: resolvedMessage}, resolvedReason, resolvedMessage
		default:
			return result, unsupportedFilter(fmt.Sprintf("uses unsupported filter type %q", filter.Type)), resolvedReason, resolvedMessage
		}
	}
	if hasRedirect && hasRewrite {
		return result, &ir.Reason{Code: string(gatewayv1.RouteReasonIncompatibleFilters), Message: "combines RequestRedirect and URLRewrite"}, resolvedReason, resolvedMessage
	}
	return result, nil, resolvedReason, resolvedMessage
}

func compileHeaderModifier(filter gatewayv1.HTTPHeaderFilter) (*ir.HeaderModifier, *ir.Reason) {
	result := &ir.HeaderModifier{}
	for _, header := range filter.Set {
		name := strings.ToLower(string(header.Name))
		if err := validateHeaderName(name); err != nil {
			return nil, unsupportedFilter(err.Error())
		}
		if err := validateHeaderValue(name, header.Value); err != nil {
			return nil, unsupportedFilter(err.Error())
		}
		result.Set = append(result.Set, ir.HeaderValue{Name: name, Value: header.Value})
	}
	for _, header := range filter.Add {
		name := strings.ToLower(string(header.Name))
		if err := validateHeaderName(name); err != nil {
			return nil, unsupportedFilter(err.Error())
		}
		if err := validateHeaderValue(name, header.Value); err != nil {
			return nil, unsupportedFilter(err.Error())
		}
		result.Add = append(result.Add, ir.HeaderValue{Name: name, Value: header.Value})
	}
	for _, header := range filter.Remove {
		name := strings.ToLower(header)
		if err := validateHeaderName(name); err != nil {
			return nil, unsupportedFilter(err.Error())
		}
		result.Remove = append(result.Remove, name)
	}
	slices.SortFunc(result.Set, compareHeaderValues)
	slices.SortFunc(result.Add, compareHeaderValues)
	slices.Sort(result.Remove)
	return result, nil
}

func validateTokenHeaderName(contextLabel, name string) error {
	if name == "" {
		return fmt.Errorf("%s has empty header name", contextLabel)
	}
	if name == "host" || strings.HasPrefix(name, ":") {
		return fmt.Errorf("%s cannot match or modify %q", contextLabel, name)
	}
	if !isHTTPToken(name) {
		return fmt.Errorf("%s header name %q contains invalid token characters", contextLabel, name)
	}
	return nil
}

func validateHeaderName(name string) error {
	return validateTokenHeaderName("header modifier", name)
}

func validateHeaderValue(name, value string) error {
	if hasForbiddenCTL(value) {
		return fmt.Errorf("header modifier value for %q contains forbidden control characters", name)
	}
	return nil
}

func hasForbiddenCTL(value string) bool {
	for i := 0; i < len(value); i++ {
		b := value[i]
		if (b < 0x20 && b != '\t') || b == 0x7f {
			return true
		}
	}
	return false
}

func isHTTPToken(value string) bool {
	if value == "" {
		return false
	}
	for i := 0; i < len(value); i++ {
		b := value[i]
		if (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') {
			continue
		}
		switch b {
		case '!', '#', '$', '%', '&', '\'', '*', '+', '-', '.', '^', '_', '`', '|', '~':
			continue
		default:
			return false
		}
	}
	return true
}

func validateRE2Pattern(label, pattern string) error {
	if pattern == "" {
		return fmt.Errorf("uses empty %s", label)
	}
	if hasForbiddenCTL(pattern) {
		return fmt.Errorf("%s %q contains forbidden control characters", label, pattern)
	}
	if _, err := syntax.Parse(pattern, syntax.Perl); err != nil {
		return fmt.Errorf("uses invalid %s %q: %v", label, pattern, err)
	}
	if _, err := regexp.Compile(pattern); err != nil {
		return fmt.Errorf("uses invalid %s %q: %v", label, pattern, err)
	}
	return nil
}

func validateFilterHostname(filterName, hostname string) error {
	if hostname == "" {
		return nil
	}
	if strings.TrimSpace(hostname) != hostname || hasForbiddenCTL(hostname) || strings.ContainsAny(hostname, "/?#@:\\[]") {
		if ip := net.ParseIP(strings.Trim(hostname, "[]")); ip != nil {
			return nil
		}
		return fmt.Errorf("%s hostname %q is invalid", filterName, hostname)
	}
	return nil
}

func compareHeaderValues(a, b ir.HeaderValue) int {
	if cmp := strings.Compare(a.Name, b.Name); cmp != 0 {
		return cmp
	}
	return strings.Compare(a.Value, b.Value)
}

func compileRedirect(filter gatewayv1.HTTPRequestRedirectFilter) (*ir.Redirect, *ir.Reason) {
	result := &ir.Redirect{StatusCode: 302}
	if filter.Scheme != nil {
		scheme := strings.ToLower(*filter.Scheme)
		if scheme != "http" && scheme != "https" {
			return nil, unsupportedFilter(fmt.Sprintf("uses unsupported redirect scheme %q", *filter.Scheme))
		}
		result.Scheme = scheme
	}
	if filter.Hostname != nil {
		host := string(*filter.Hostname)
		if err := validateFilterHostname("RequestRedirect", host); err != nil {
			return nil, unsupportedFilter(err.Error())
		}
		result.Hostname = host
	}
	if filter.Port != nil {
		if *filter.Port < 1 || *filter.Port > 65535 {
			return nil, unsupportedFilter(fmt.Sprintf("uses invalid redirect port %d", *filter.Port))
		}
		result.Port = new(int32(*filter.Port))
	}
	if filter.StatusCode != nil {
		switch *filter.StatusCode {
		case 301, 302, 303, 307, 308:
			result.StatusCode = *filter.StatusCode
		default:
			return nil, unsupportedFilter(fmt.Sprintf("uses unsupported redirect status code %d", *filter.StatusCode))
		}
	}
	pathMod, reason := compilePathModifier(filter.Path)
	if reason != nil {
		return nil, reason
	}
	result.Path = pathMod
	return result, nil
}

func compileURLRewrite(filter gatewayv1.HTTPURLRewriteFilter) (*ir.URLRewrite, *ir.Reason) {
	result := &ir.URLRewrite{}
	if filter.Hostname != nil {
		host := string(*filter.Hostname)
		if err := validateFilterHostname("URLRewrite", host); err != nil {
			return nil, unsupportedFilter(err.Error())
		}
		result.Hostname = host
	}
	pathMod, reason := compilePathModifier(filter.Path)
	if reason != nil {
		return nil, reason
	}
	result.Path = pathMod
	return result, nil
}

func compilePathModifier(path *gatewayv1.HTTPPathModifier) (*ir.PathModifier, *ir.Reason) {
	if path == nil {
		return nil, nil
	}
	switch path.Type {
	case gatewayv1.FullPathHTTPPathModifier:
		if path.ReplaceFullPath == nil {
			return nil, unsupportedFilter("ReplaceFullPath path modifier requires replaceFullPath")
		}
		value := *path.ReplaceFullPath
		if hasForbiddenCTL(value) || !strings.HasPrefix(value, "/") {
			return nil, unsupportedFilter(fmt.Sprintf("replaceFullPath %q must start with '/' and have no control characters", value))
		}
		return &ir.PathModifier{Type: string(path.Type), Replace: value}, nil
	case gatewayv1.PrefixMatchHTTPPathModifier:
		if path.ReplacePrefixMatch == nil {
			return nil, unsupportedFilter("ReplacePrefixMatch path modifier requires replacePrefixMatch")
		}
		value := *path.ReplacePrefixMatch
		if hasForbiddenCTL(value) || (value != "" && !strings.HasPrefix(value, "/")) {
			return nil, unsupportedFilter(fmt.Sprintf("replacePrefixMatch %q must be empty or start with '/' and have no control characters", value))
		}
		return &ir.PathModifier{Type: string(path.Type), Replace: value}, nil
	default:
		return nil, unsupportedFilter(fmt.Sprintf("uses unsupported path modifier type %q", path.Type))
	}
}

func hasPrefixMatchRewrite(filters ir.Filters, backends []gatewayv1.HTTPBackendRef) bool {
	if filters.Redirect != nil && filters.Redirect.Path != nil && filters.Redirect.Path.Type == ir.PathModifierReplacePrefixMatch {
		return true
	}
	if filters.URLRewrite != nil && filters.URLRewrite.Path != nil && filters.URLRewrite.Path.Type == ir.PathModifierReplacePrefixMatch {
		return true
	}
	for _, ref := range backends {
		for _, f := range ref.Filters {
			if f.Type == gatewayv1.HTTPRouteFilterURLRewrite && f.URLRewrite != nil && f.URLRewrite.Path != nil &&
				f.URLRewrite.Path.Type == gatewayv1.PrefixMatchHTTPPathModifier {
				return true
			}
		}
	}
	return false
}

func allMatchesArePathPrefix(matches []gatewayv1.HTTPRouteMatch) bool {
	for _, match := range matches {
		if match.Path != nil && match.Path.Type != nil && *match.Path.Type != gatewayv1.PathMatchPathPrefix {
			return false
		}
	}
	return true
}

func compileCORS(filter gatewayv1.HTTPCORSFilter) (*ir.CORS, *ir.Reason) {
	if filter.MaxAge < 0 {
		return nil, unsupportedFilter("CORS maxAge must be non-negative")
	}
	result := &ir.CORS{MaxAge: new(int32(5))}
	if filter.MaxAge > 0 {
		result.MaxAge = new(filter.MaxAge)
	}
	for _, value := range filter.AllowOrigins {
		origin := string(value)
		if origin == "" || hasForbiddenCTL(origin) || strings.ContainsAny(origin, " \t") {
			return nil, unsupportedFilter(fmt.Sprintf("CORS allowOrigin %q is invalid", origin))
		}
		result.AllowOrigins = append(result.AllowOrigins, origin)
	}
	for _, value := range filter.AllowMethods {
		method := string(value)
		if method == "" || (method != "*" && !isHTTPToken(method)) {
			return nil, unsupportedFilter(fmt.Sprintf("CORS allowMethod %q is invalid", method))
		}
		result.AllowMethods = append(result.AllowMethods, method)
	}
	for _, value := range filter.AllowHeaders {
		header := strings.ToLower(string(value))
		if header != "*" && !isHTTPToken(header) {
			return nil, unsupportedFilter(fmt.Sprintf("CORS allowHeader %q is invalid", string(value)))
		}
		result.AllowHeaders = append(result.AllowHeaders, header)
	}
	for _, value := range filter.ExposeHeaders {
		header := strings.ToLower(string(value))
		if header != "*" && !isHTTPToken(header) {
			return nil, unsupportedFilter(fmt.Sprintf("CORS exposeHeader %q is invalid", string(value)))
		}
		result.ExposeHeaders = append(result.ExposeHeaders, header)
	}
	if filter.AllowCredentials != nil {
		result.AllowCredentials = *filter.AllowCredentials
	}
	slices.Sort(result.AllowOrigins)
	slices.Sort(result.AllowMethods)
	slices.Sort(result.AllowHeaders)
	slices.Sort(result.ExposeHeaders)
	return result, nil
}

func mirrorPercent(filter gatewayv1.HTTPRequestMirrorFilter) float64 {
	if filter.Percent != nil {
		return float64(*filter.Percent)
	}
	if filter.Fraction != nil {
		denominator := int32(100)
		if filter.Fraction.Denominator != nil {
			denominator = *filter.Fraction.Denominator
		}
		return float64(filter.Fraction.Numerator) * 100 / float64(denominator)
	}
	return 100
}

func compileTimeouts(timeouts *gatewayv1.HTTPRouteTimeouts) (ir.Timeouts, *ir.Reason) {
	if timeouts == nil {
		return ir.Timeouts{}, nil
	}
	req, err := parseNonNegativeDuration("timeouts.request", timeouts.Request)
	if err != nil {
		return ir.Timeouts{}, unsupportedFilter(err.Error())
	}
	backendReq, err := parseNonNegativeDuration("timeouts.backendRequest", timeouts.BackendRequest)
	if err != nil {
		return ir.Timeouts{}, unsupportedFilter(err.Error())
	}
	if req != nil && backendReq != nil && *req > 0 && *backendReq > *req {
		return ir.Timeouts{}, unsupportedFilter("timeouts.backendRequest exceeds timeouts.request")
	}
	return ir.Timeouts{Request: req, BackendRequest: backendReq}, nil
}

func parseNonNegativeDuration(field string, value *gatewayv1.Duration) (*time.Duration, error) {
	if value == nil {
		return nil, nil
	}
	duration, err := time.ParseDuration(string(*value))
	if err != nil {
		return nil, fmt.Errorf("uses invalid %s %q: %v", field, *value, err)
	}
	if duration < 0 {
		return nil, fmt.Errorf("uses negative %s %q", field, *value)
	}
	return new(duration), nil
}

func parseDuration(value *gatewayv1.Duration) *time.Duration {
	if value == nil {
		return nil
	}
	duration, err := time.ParseDuration(string(*value))
	if err != nil {
		return nil
	}
	return new(duration)
}

func unsupportedFilter(message string) *ir.Reason {
	return &ir.Reason{Code: string(gatewayv1.RouteReasonUnsupportedValue), Message: message}
}

func compileRetry(retry *gatewayv1.HTTPRouteRetry) (*ir.Retry, *ir.Reason) {
	if retry == nil {
		return nil, nil
	}
	attempts := int32(1)
	if retry.Attempts != nil {
		attempts = int32(*retry.Attempts)
	}
	if attempts < 0 {
		return nil, unsupportedFilter("retry attempts must be non-negative")
	}
	var backoff *time.Duration
	if retry.Backoff != nil {
		backoff = parseDuration(retry.Backoff)
		if backoff == nil || *backoff < 0 {
			return nil, unsupportedFilter("invalid retry backoff duration")
		}
	}
	codes := make([]uint32, 0, len(retry.Codes))
	for _, code := range retry.Codes {
		value := uint32(code)
		if value < 400 || value > 599 {
			return nil, unsupportedFilter(fmt.Sprintf("retry status code %d must be between 400 and 599", code))
		}
		codes = append(codes, value)
	}
	slices.Sort(codes)
	codes = slices.Compact(codes)
	return &ir.Retry{Attempts: attempts, Codes: codes, Backoff: backoff}, nil
}

func validateHTTPPath(value string) error {
	if value == "" {
		return nil
	}
	if !strings.HasPrefix(value, "/") {
		return fmt.Errorf("path %q must start with '/'", value)
	}
	if strings.Contains(value, "//") {
		return fmt.Errorf("path %q must not contain empty segments ('//')", value)
	}
	if strings.Contains(value, "/./") || strings.HasSuffix(value, "/.") ||
		strings.Contains(value, "/../") || strings.HasSuffix(value, "/..") {
		return fmt.Errorf("path %q must not contain dot segments", value)
	}
	if strings.ContainsAny(value, "#?") {
		return fmt.Errorf("path %q must not contain query or fragment delimiters", value)
	}
	if strings.Contains(strings.ToLower(value), "%2f") {
		return fmt.Errorf("path %q must not contain percent-encoded slash '%%2f'", value)
	}
	return nil
}
