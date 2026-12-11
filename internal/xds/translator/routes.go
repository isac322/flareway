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

package translator

import (
	"errors"
	"fmt"
	"math"
	"regexp"
	"slices"
	"strconv"
	"strings"

	corev3 "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	routev3 "github.com/envoyproxy/go-control-plane/envoy/config/route/v3"
	corsv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/http/cors/v3"
	matcherv3 "github.com/envoyproxy/go-control-plane/envoy/type/matcher/v3"
	typev3 "github.com/envoyproxy/go-control-plane/envoy/type/v3"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/anypb"
	"google.golang.org/protobuf/types/known/durationpb"
	"google.golang.org/protobuf/types/known/wrapperspb"

	"github.com/isac322/flareway/internal/ir"
)

const corsFilterName = "envoy.filters.http.cors"

func buildDomainVirtualHost(in ir.VirtualHost, guard string, stripAccessHeaders bool) (*routev3.VirtualHost, error) {
	return buildDomainVirtualHostWithScheme(in, guard, stripAccessHeaders, "")
}

func buildDomainVirtualHostWithScheme(in ir.VirtualHost, guard string, stripAccessHeaders bool, defaultRedirectScheme string) (*routev3.VirtualHost, error) {
	if guard == ir.GuardBlocked {
		hostname := ir.NormalizeHostname(in.Hostname)
		if hostname == "" {
			hostname = "*"
		}
		return &routev3.VirtualHost{
			Name:    resourceName(in.Name, "virtual-host"),
			Domains: []string{hostname},
			Routes: []*routev3.Route{{
				Name:  resourceName(in.Name+"-access-blocked", "access-blocked"),
				Match: &routev3.RouteMatch{PathSpecifier: &routev3.RouteMatch_Prefix{Prefix: "/"}},
				Action: &routev3.Route_DirectResponse{DirectResponse: &routev3.DirectResponseAction{
					Status: 403,
				}},
			}},
		}, nil
	}
	out, err := buildVirtualHostWithScheme(in, defaultRedirectScheme)
	if err != nil {
		return nil, err
	}
	if stripAccessHeaders {
		out.RequestHeadersToRemove = append(out.RequestHeadersToRemove, ir.ReservedAccessHeaders...)
		stripRouteAccessHeaders(out)
	}
	return out, nil
}

func stripRouteAccessHeaders(vhost *routev3.VirtualHost) {
	for _, route := range vhost.Routes {
		stripRouteEntryAccessHeaders(route)
	}
}

func stripRouteEntryAccessHeaders(route *routev3.Route) {
	if route == nil {
		return
	}
	route.RequestHeadersToAdd = filterNonAccessHeaders(route.RequestHeadersToAdd)
	action, ok := route.Action.(*routev3.Route_Route)
	if !ok || action.Route == nil {
		return
	}
	weighted, ok := action.Route.ClusterSpecifier.(*routev3.RouteAction_WeightedClusters)
	if !ok || weighted.WeightedClusters == nil {
		return
	}
	for _, cluster := range weighted.WeightedClusters.Clusters {
		cluster.RequestHeadersToAdd = filterNonAccessHeaders(cluster.RequestHeadersToAdd)
	}
}

func filterNonAccessHeaders(headers []*corev3.HeaderValueOption) []*corev3.HeaderValueOption {
	if len(headers) == 0 {
		return headers
	}
	out := headers[:0]
	for _, option := range headers {
		if option.GetHeader() != nil && ir.IsAccessHeader(option.GetHeader().GetKey()) {
			continue
		}
		out = append(out, option)
	}
	return out
}

func buildVirtualHostWithScheme(in ir.VirtualHost, defaultRedirectScheme string) (*routev3.VirtualHost, error) {
	hostname := ir.NormalizeHostname(in.Hostname)
	if hostname == "" {
		hostname = "*"
	}
	out := &routev3.VirtualHost{
		Name:    resourceName(in.Name, "virtual-host"),
		Domains: []string{hostname},
	}
	for _, route := range in.Routes {
		translated, err := buildRoutesWithScheme(route, defaultRedirectScheme)
		if err != nil {
			return nil, fmt.Errorf("translate route %q: %w", route.Name, err)
		}
		out.Routes = append(out.Routes, translated...)
	}
	out.Routes = append(out.Routes, &routev3.Route{
		Name:  out.Name + "-not-found",
		Match: &routev3.RouteMatch{PathSpecifier: &routev3.RouteMatch_Prefix{Prefix: "/"}},
		Action: &routev3.Route_DirectResponse{DirectResponse: &routev3.DirectResponseAction{
			Status: 404,
		}},
	})
	return out, nil
}

func buildRoutes(in ir.Route) ([]*routev3.Route, error) {
	return buildRoutesWithScheme(in, "")
}

func buildRoutesWithScheme(in ir.Route, defaultRedirectScheme string) ([]*routev3.Route, error) {
	match, err := buildRouteMatch(in)
	if err != nil {
		return nil, err
	}
	base := &routev3.Route{Name: resourceName(in.Name, "route"), Match: match}
	applyHeaderModifier(base, in.Filters.RequestHeaders, true)
	applyHeaderModifier(base, in.Filters.ResponseHeaders, false)
	if in.Filters.CORS != nil {
		cors, err := buildCORS(in.Filters.CORS)
		if err != nil {
			return nil, err
		}
		base.TypedPerFilterConfig = map[string]*anypb.Any{corsFilterName: cors}
	}
	if in.AccessDenied {
		base.Action = directResponse(403)
		return []*routev3.Route{base}, nil
	}
	if in.Invalid != nil {
		base.Action = directResponse(500)
		return []*routev3.Route{base}, nil
	}
	if in.Filters.Redirect != nil {
		if replace, ok := needsRootPrefixSplit(in.Match, in.Filters.Redirect.Path); ok {
			exact := proto.Clone(base).(*routev3.Route)
			exact.Name += "-root-exact"
			exact.Match.PathSpecifier = &routev3.RouteMatch_Path{Path: "/"}
			exactRedirectInput := *in.Filters.Redirect
			exactRedirectInput.Path = &ir.PathModifier{Type: ir.PathModifierReplaceFullPath, Replace: replace}
			exactRedirect, err := buildRedirectWithScheme(&exactRedirectInput, in.Match, defaultRedirectScheme)
			if err != nil {
				return nil, err
			}
			exact.Action = &routev3.Route_Redirect{Redirect: exactRedirect}

			prefixRegex, err := rootPrefixNonEmptyRegexRewrite(replace)
			if err != nil {
				return nil, err
			}
			prefixRedirect, err := buildRedirectWithSchemeAndPrefixRegex(in.Filters.Redirect, in.Match, defaultRedirectScheme, prefixRegex, nil)
			if err != nil {
				return nil, err
			}
			base.Action = &routev3.Route_Redirect{Redirect: prefixRedirect}
			return []*routev3.Route{exact, base}, nil
		}
		redirect, err := buildRedirectWithScheme(in.Filters.Redirect, in.Match, defaultRedirectScheme)
		if err != nil {
			return nil, err
		}
		base.Action = &routev3.Route_Redirect{Redirect: redirect}
		return []*routev3.Route{base}, nil
	}

	valid := make([]ir.BackendRef, 0, len(in.Backends))
	var validWeight, invalidWeight uint64
	for _, backend := range in.Backends {
		weight := backendWeight(backend.Weight)
		if weight == 0 {
			continue
		}
		if backend.Invalid != nil || backend.ClusterName == "" {
			invalidWeight += uint64(weight)
			continue
		}
		valid = append(valid, backend)
		validWeight += uint64(weight)
	}
	totalWeight := validWeight + invalidWeight
	if totalWeight == 0 || len(valid) == 0 {
		base.Action = directResponse(500)
		return []*routev3.Route{base}, nil
	}

	var compiled []*routev3.Route
	var rewritePath *ir.PathModifier
	if in.Filters.URLRewrite != nil {
		rewritePath = in.Filters.URLRewrite.Path
	} else if len(valid) == 1 && valid[0].Filters.URLRewrite != nil {
		rewritePath = valid[0].Filters.URLRewrite.Path
	}
	if replace, ok := needsRootPrefixSplit(in.Match, rewritePath); ok {
		exactRewrite, err := rootExactRegexRewrite(replace)
		if err != nil {
			return nil, err
		}
		exactAction, err := buildRouteActionWithPathOverride(in, valid, exactRewrite)
		if err != nil {
			return nil, err
		}
		exact := proto.Clone(base).(*routev3.Route)
		exact.Name += "-root-exact"
		exact.Match.PathSpecifier = &routev3.RouteMatch_Path{Path: "/"}
		exact.Action = &routev3.Route_Route{Route: exactAction}

		prefixRewrite, err := rootPrefixNonEmptyRegexRewrite(replace)
		if err != nil {
			return nil, err
		}
		prefixAction, err := buildRouteActionWithPathOverride(in, valid, prefixRewrite)
		if err != nil {
			return nil, err
		}
		base.Action = &routev3.Route_Route{Route: prefixAction}
		compiled = []*routev3.Route{exact, base}
	} else {
		action, err := buildRouteAction(in, valid)
		if err != nil {
			return nil, err
		}
		base.Action = &routev3.Route_Route{Route: action}
		compiled = []*routev3.Route{base}
	}
	if invalidWeight == 0 {
		return compiled, nil
	}
	out := make([]*routev3.Route, 0, len(compiled)*2)
	for _, route := range compiled {
		failure := proto.Clone(route).(*routev3.Route)
		failure.Name += "-invalid-backend"
		failure.Action = directResponse(500)
		failure.Match.RuntimeFraction = fractionalPercent(float64(invalidWeight) * 100 / float64(totalWeight))
		route.Name += "-valid-backend"
		out = append(out, failure, route)
	}
	return out, nil
}

func buildRouteMatch(in ir.Route) (*routev3.RouteMatch, error) {
	out := &routev3.RouteMatch{CaseSensitive: wrapperspb.Bool(true)}
	switch in.Match.Type {
	case ir.PathMatchExact:
		out.PathSpecifier = &routev3.RouteMatch_Path{Path: in.Match.Value}
	case ir.PathMatchRegularExpression:
		safeRegex, err := regexMatcher(in.Match.Value)
		if err != nil {
			return nil, fmt.Errorf("path regex: %w", err)
		}
		out.PathSpecifier = &routev3.RouteMatch_SafeRegex{SafeRegex: safeRegex}
	case ir.PathMatchPathPrefix, "":
		trimmed := strings.TrimRight(in.Match.Value, "/")
		if trimmed == "" {
			out.PathSpecifier = &routev3.RouteMatch_Prefix{Prefix: "/"}
		} else {
			out.PathSpecifier = &routev3.RouteMatch_PathSeparatedPrefix{PathSeparatedPrefix: trimmed}
		}
	default:
		return nil, fmt.Errorf("unsupported path match type %q", in.Match.Type)
	}
	if in.Method != nil {
		out.Headers = append(out.Headers, &routev3.HeaderMatcher{
			Name: ":method",
			HeaderMatchSpecifier: &routev3.HeaderMatcher_StringMatch{
				StringMatch: exactStringMatcher(*in.Method),
			},
		})
	}
	for _, header := range in.Headers {
		matcher, err := stringMatcher(header.Type, header.Value)
		if err != nil {
			return nil, fmt.Errorf("header %q: %w", header.Name, err)
		}
		out.Headers = append(out.Headers, &routev3.HeaderMatcher{
			Name: header.Name,
			HeaderMatchSpecifier: &routev3.HeaderMatcher_StringMatch{
				StringMatch: matcher,
			},
		})
	}
	for _, query := range in.Query {
		matcher, err := stringMatcher(query.Type, query.Value)
		if err != nil {
			return nil, fmt.Errorf("query parameter %q: %w", query.Name, err)
		}
		out.QueryParameters = append(out.QueryParameters, &routev3.QueryParameterMatcher{
			Name: query.Name,
			QueryParameterMatchSpecifier: &routev3.QueryParameterMatcher_StringMatch{
				StringMatch: matcher,
			},
		})
	}
	return out, nil
}

func buildRouteAction(in ir.Route, valid []ir.BackendRef) (*routev3.RouteAction, error) {
	return buildRouteActionWithPathOverride(in, valid, nil)
}

func buildRouteActionWithPathOverride(in ir.Route, valid []ir.BackendRef, overrideRegexRewrite *matcherv3.RegexMatchAndSubstitute) (*routev3.RouteAction, error) {
	if in.Filters.URLRewrite != nil {
		for _, backend := range valid {
			if backend.Filters.URLRewrite != nil {
				return nil, fmt.Errorf("rule and backend URLRewrite filters cannot be combined")
			}
		}
	}
	if len(valid) > 1 {
		for _, backend := range valid {
			if backend.Filters.URLRewrite != nil && backend.Filters.URLRewrite.Path != nil {
				return nil, fmt.Errorf("per-backend path rewrite requires a single backend")
			}
		}
	}
	weighted := &routev3.WeightedCluster{
		Clusters: make([]*routev3.WeightedCluster_ClusterWeight, 0, len(valid)),
	}
	for _, backend := range valid {
		cluster := &routev3.WeightedCluster_ClusterWeight{
			Name:   backend.ClusterName,
			Weight: wrapperspb.UInt32(backendWeight(backend.Weight)),
		}
		applyBackendHeaderModifier(cluster, backend.Filters.RequestHeaders, true)
		applyBackendHeaderModifier(cluster, backend.Filters.ResponseHeaders, false)
		if backend.Filters.URLRewrite != nil && backend.Filters.URLRewrite.Hostname != "" {
			cluster.HostRewriteSpecifier = &routev3.WeightedCluster_ClusterWeight_HostRewriteLiteral{
				HostRewriteLiteral: backend.Filters.URLRewrite.Hostname,
			}
		}
		weighted.Clusters = append(weighted.Clusters, cluster)
	}
	action := &routev3.RouteAction{
		ClusterSpecifier:      &routev3.RouteAction_WeightedClusters{WeightedClusters: weighted},
		RequestMirrorPolicies: buildMirrors(in.Filters.Mirrors),
	}
	applyRetry(action, in.Retry, in.Timeouts)
	applyTimeouts(action, in.Timeouts, in.Retry)
	if in.Filters.URLRewrite != nil {
		if err := applyURLRewrite(action, in.Filters.URLRewrite, in.Match); err != nil {
			return nil, err
		}
	} else if len(valid) == 1 && valid[0].Filters.URLRewrite != nil {
		if err := applyURLRewrite(action, valid[0].Filters.URLRewrite, in.Match); err != nil {
			return nil, err
		}
	}
	if overrideRegexRewrite != nil {
		action.PrefixRewrite = ""
		action.RegexRewrite = overrideRegexRewrite
	}
	return action, nil
}

func buildRedirectWithScheme(in *ir.Redirect, match ir.PathMatch, defaultScheme string) (*routev3.RedirectAction, error) {
	return buildRedirectWithSchemeAndPrefixRegex(in, match, defaultScheme, nil, nil)
}

func buildRedirectWithSchemeAndPrefixRegex(in *ir.Redirect, match ir.PathMatch, defaultScheme string, overrideRegexRewrite *matcherv3.RegexMatchAndSubstitute, overrideErr error) (*routev3.RedirectAction, error) {
	if overrideErr != nil {
		return nil, overrideErr
	}
	out := &routev3.RedirectAction{
		HostRedirect: in.Hostname,
		ResponseCode: redirectCode(in.StatusCode),
	}
	scheme := in.Scheme
	if scheme == "" {
		scheme = defaultScheme
	}
	if scheme != "" {
		out.SchemeRewriteSpecifier = &routev3.RedirectAction_SchemeRedirect{SchemeRedirect: scheme}
	}
	if in.Port != nil {
		out.PortRedirect = uint32(*in.Port)
	} else if scheme != "" {
		switch strings.ToLower(scheme) {
		case "https":
			out.PortRedirect = 443
		case "http":
			out.PortRedirect = 80
		}
	}
	if overrideRegexRewrite != nil {
		out.PathRewriteSpecifier = &routev3.RedirectAction_RegexRewrite{RegexRewrite: overrideRegexRewrite}
		return out, nil
	}
	if in.Path != nil {
		switch in.Path.Type {
		case ir.PathModifierReplaceFullPath:
			replace := in.Path.Replace
			if replace == "" {
				replace = "/"
			}
			out.PathRewriteSpecifier = &routev3.RedirectAction_PathRedirect{PathRedirect: replace}
		case ir.PathModifierReplacePrefixMatch:
			regexRewrite, prefixRewrite, err := buildPrefixRewriteSpec(match, in.Path.Replace)
			if err != nil {
				return nil, err
			}
			if regexRewrite != nil {
				out.PathRewriteSpecifier = &routev3.RedirectAction_RegexRewrite{RegexRewrite: regexRewrite}
			} else {
				out.PathRewriteSpecifier = &routev3.RedirectAction_PrefixRewrite{PrefixRewrite: prefixRewrite}
			}
		default:
			return nil, fmt.Errorf("unsupported redirect path modifier %q", in.Path.Type)
		}
	}
	return out, nil
}

func applyURLRewrite(action *routev3.RouteAction, rewrite *ir.URLRewrite, match ir.PathMatch) error {
	if rewrite == nil {
		return nil
	}
	if rewrite.Hostname != "" {
		action.HostRewriteSpecifier = &routev3.RouteAction_HostRewriteLiteral{HostRewriteLiteral: rewrite.Hostname}
	}
	if rewrite.Path == nil {
		return nil
	}
	switch rewrite.Path.Type {
	case ir.PathModifierReplaceFullPath:
		pattern, err := regexMatcher("^.*$")
		if err != nil {
			return err
		}
		replace := rewrite.Path.Replace
		if replace == "" {
			replace = "/"
		}
		action.RegexRewrite = &matcherv3.RegexMatchAndSubstitute{
			Pattern:      pattern,
			Substitution: strings.ReplaceAll(replace, "\\", "\\\\"),
		}
	case ir.PathModifierReplacePrefixMatch:
		regexRewrite, prefixRewrite, err := buildPrefixRewriteSpec(match, rewrite.Path.Replace)
		if err != nil {
			return err
		}
		if regexRewrite != nil {
			action.RegexRewrite = regexRewrite
		} else {
			action.PrefixRewrite = prefixRewrite
		}
	}
	return nil
}

func buildPrefixRewriteSpec(match ir.PathMatch, replace string) (*matcherv3.RegexMatchAndSubstitute, string, error) {
	if replace == "" {
		replace = "/"
	}
	if match.Type != ir.PathMatchPathPrefix && match.Type != "" {
		return nil, replace, nil
	}
	prefix := strings.TrimRight(match.Value, "/")
	if prefix == "" {
		prefix = "/"
	}
	escapedReplace := strings.ReplaceAll(replace, "\\", "\\\\")
	if prefix == "/" {
		if replace == "/" {
			return nil, "/", nil
		}
		pattern, err := regexMatcher("^/(.*)$")
		if err != nil {
			return nil, "", err
		}
		sub := escapedReplace + "\\1"
		if !strings.HasSuffix(replace, "/") {
			sub = escapedReplace + "/\\1"
		}
		return &matcherv3.RegexMatchAndSubstitute{
			Pattern:      pattern,
			Substitution: sub,
		}, "", nil
	}
	if strings.HasSuffix(prefix, "/") {
		pattern, err := regexMatcher("^" + regexp.QuoteMeta(prefix) + "(.*)$")
		if err != nil {
			return nil, "", err
		}
		sub := escapedReplace + "\\1"
		if !strings.HasSuffix(replace, "/") {
			sub = escapedReplace + "/\\1"
		}
		return &matcherv3.RegexMatchAndSubstitute{
			Pattern:      pattern,
			Substitution: sub,
		}, "", nil
	}
	if strings.HasSuffix(replace, "/") {
		pattern, err := regexMatcher("^" + regexp.QuoteMeta(prefix) + "/?(.*)$")
		if err != nil {
			return nil, "", err
		}
		return &matcherv3.RegexMatchAndSubstitute{
			Pattern:      pattern,
			Substitution: escapedReplace + "\\1",
		}, "", nil
	}
	return nil, replace, nil
}

func needsRootPrefixSplit(match ir.PathMatch, pathMod *ir.PathModifier) (string, bool) {
	if pathMod == nil || pathMod.Type != ir.PathModifierReplacePrefixMatch {
		return "", false
	}
	if match.Type != ir.PathMatchPathPrefix && match.Type != "" {
		return "", false
	}
	prefix := strings.TrimRight(match.Value, "/")
	if prefix == "" {
		prefix = "/"
	}
	if prefix != "/" {
		return "", false
	}
	replace := pathMod.Replace
	if replace == "" {
		replace = "/"
	}
	if replace == "/" || strings.HasSuffix(replace, "/") {
		return "", false
	}
	return replace, true
}

func rootExactRegexRewrite(replace string) (*matcherv3.RegexMatchAndSubstitute, error) {
	pattern, err := regexMatcher("^/$")
	if err != nil {
		return nil, err
	}
	return &matcherv3.RegexMatchAndSubstitute{
		Pattern:      pattern,
		Substitution: strings.ReplaceAll(replace, "\\", "\\\\"),
	}, nil
}

func rootPrefixNonEmptyRegexRewrite(replace string) (*matcherv3.RegexMatchAndSubstitute, error) {
	pattern, err := regexMatcher("^/(.+)$")
	if err != nil {
		return nil, err
	}
	return &matcherv3.RegexMatchAndSubstitute{
		Pattern:      pattern,
		Substitution: strings.ReplaceAll(replace, "\\", "\\\\") + "/\\1",
	}, nil
}

func buildMirrors(in []ir.Mirror) []*routev3.RouteAction_RequestMirrorPolicy {
	out := make([]*routev3.RouteAction_RequestMirrorPolicy, 0, len(in))
	for _, mirror := range in {
		if mirror.Backend.Invalid != nil || mirror.Backend.ClusterName == "" || mirror.Percent <= 0 {
			continue
		}
		percent := mirror.Percent
		if percent > 100 {
			percent = 100
		}
		out = append(out, &routev3.RouteAction_RequestMirrorPolicy{
			Cluster:         mirror.Backend.ClusterName,
			RuntimeFraction: fractionalPercent(percent),
		})
	}
	return out
}

func applyRetry(action *routev3.RouteAction, retry *ir.Retry, timeouts ir.Timeouts) {
	if retry == nil || retry.Attempts <= 0 {
		return
	}
	retryOn := "connect-failure,refused-stream"
	if len(retry.Codes) > 0 {
		retryOn += ",retriable-status-codes"
	}
	policy := &routev3.RetryPolicy{
		RetryOn:              retryOn,
		NumRetries:           wrapperspb.UInt32(uint32(retry.Attempts)),
		RetriableStatusCodes: slices.Clone(retry.Codes),
	}
	if retry.Backoff != nil && *retry.Backoff > 0 {
		policy.RetryBackOff = &routev3.RetryPolicy_RetryBackOff{
			BaseInterval: durationpb.New(*retry.Backoff),
		}
	}
	if timeouts.BackendRequest != nil && *timeouts.BackendRequest > 0 {
		policy.PerTryTimeout = durationpb.New(*timeouts.BackendRequest)
	}
	action.RetryPolicy = policy
}

func applyTimeouts(action *routev3.RouteAction, timeouts ir.Timeouts, retries ...*ir.Retry) {
	var retry *ir.Retry
	if len(retries) > 0 {
		retry = retries[0]
	}
	if retry == nil || retry.Attempts <= 0 {
		switch {
		case timeouts.Request != nil && timeouts.BackendRequest != nil:
			action.Timeout = durationpb.New(*timeouts.BackendRequest)
			action.MaxStreamDuration = &routev3.RouteAction_MaxStreamDuration{
				MaxStreamDuration: durationpb.New(*timeouts.Request),
			}
		case timeouts.Request != nil:
			action.Timeout = durationpb.New(*timeouts.Request)
			if *timeouts.Request == 0 {
				action.MaxStreamDuration = &routev3.RouteAction_MaxStreamDuration{
					MaxStreamDuration: durationpb.New(0),
				}
			}
		case timeouts.BackendRequest != nil:
			action.Timeout = durationpb.New(*timeouts.BackendRequest)
		default:
			action.Timeout = durationpb.New(0)
		}
		if (timeouts.Request != nil && *timeouts.Request == 0) ||
			(timeouts.BackendRequest != nil && *timeouts.BackendRequest == 0) {
			action.IdleTimeout = durationpb.New(0)
		}
		return
	}
	switch {
	case timeouts.Request != nil:
		action.Timeout = durationpb.New(*timeouts.Request)
		if *timeouts.Request == 0 {
			action.MaxStreamDuration = &routev3.RouteAction_MaxStreamDuration{
				MaxStreamDuration: durationpb.New(0),
			}
			action.IdleTimeout = durationpb.New(0)
		}
	case timeouts.BackendRequest != nil:
		action.Timeout = durationpb.New(0)
		if *timeouts.BackendRequest == 0 {
			action.IdleTimeout = durationpb.New(0)
		}
	default:
		action.Timeout = durationpb.New(0)
	}
}

func buildCORS(in *ir.CORS) (*anypb.Any, error) {
	policy := &corsv3.CorsPolicy{
		AllowMethods:                 strings.Join(in.AllowMethods, ","),
		AllowHeaders:                 strings.Join(in.AllowHeaders, ","),
		ExposeHeaders:                strings.Join(in.ExposeHeaders, ","),
		AllowCredentials:             wrapperspb.Bool(in.AllowCredentials),
		ForwardNotMatchingPreflights: wrapperspb.Bool(false),
	}
	for _, origin := range in.AllowOrigins {
		if strings.Contains(origin, "*") {
			safeRegex, err := regexMatcher(globToRegex(origin))
			if err != nil {
				return nil, fmt.Errorf("CORS allowOrigin %q: %w", origin, err)
			}
			policy.AllowOriginStringMatch = append(policy.AllowOriginStringMatch, &matcherv3.StringMatcher{
				MatchPattern: &matcherv3.StringMatcher_SafeRegex{SafeRegex: safeRegex},
			})
		} else {
			policy.AllowOriginStringMatch = append(policy.AllowOriginStringMatch, exactStringMatcher(origin))
		}
	}
	if in.MaxAge != nil {
		policy.MaxAge = strconv.FormatInt(int64(*in.MaxAge), 10)
	}
	return marshalValidatedAny(policy, "CORS filter config")
}

func applyHeaderModifier(route *routev3.Route, modifier *ir.HeaderModifier, request bool) {
	if modifier == nil {
		return
	}
	set := headerOptions(modifier.Set, corev3.HeaderValueOption_OVERWRITE_IF_EXISTS_OR_ADD)
	add := headerOptions(modifier.Add, corev3.HeaderValueOption_APPEND_IF_EXISTS_OR_ADD)
	if request {
		route.RequestHeadersToAdd = append(route.RequestHeadersToAdd, set...)
		route.RequestHeadersToAdd = append(route.RequestHeadersToAdd, add...)
		route.RequestHeadersToRemove = append(route.RequestHeadersToRemove, modifier.Remove...)
	} else {
		route.ResponseHeadersToAdd = append(route.ResponseHeadersToAdd, set...)
		route.ResponseHeadersToAdd = append(route.ResponseHeadersToAdd, add...)
		route.ResponseHeadersToRemove = append(route.ResponseHeadersToRemove, modifier.Remove...)
	}
}

func applyBackendHeaderModifier(cluster *routev3.WeightedCluster_ClusterWeight, modifier *ir.HeaderModifier, request bool) {
	if modifier == nil {
		return
	}
	set := headerOptions(modifier.Set, corev3.HeaderValueOption_OVERWRITE_IF_EXISTS_OR_ADD)
	add := headerOptions(modifier.Add, corev3.HeaderValueOption_APPEND_IF_EXISTS_OR_ADD)
	if request {
		cluster.RequestHeadersToAdd = append(cluster.RequestHeadersToAdd, set...)
		cluster.RequestHeadersToAdd = append(cluster.RequestHeadersToAdd, add...)
		cluster.RequestHeadersToRemove = append(cluster.RequestHeadersToRemove, modifier.Remove...)
	} else {
		cluster.ResponseHeadersToAdd = append(cluster.ResponseHeadersToAdd, set...)
		cluster.ResponseHeadersToAdd = append(cluster.ResponseHeadersToAdd, add...)
		cluster.ResponseHeadersToRemove = append(cluster.ResponseHeadersToRemove, modifier.Remove...)
	}
}

func headerOptions(values []ir.HeaderValue, action corev3.HeaderValueOption_HeaderAppendAction) []*corev3.HeaderValueOption {
	out := make([]*corev3.HeaderValueOption, 0, len(values))
	for _, value := range values {
		out = append(out, &corev3.HeaderValueOption{
			Header:       &corev3.HeaderValue{Key: value.Name, Value: strings.ReplaceAll(value.Value, "%", "%%")},
			AppendAction: action,
		})
	}
	return out
}

func stringMatcher(matchType, value string) (*matcherv3.StringMatcher, error) {
	switch matchType {
	case ir.StringMatchExact, "":
		return exactStringMatcher(value), nil
	case ir.StringMatchRegularExpression:
		safeRegex, err := regexMatcher(value)
		if err != nil {
			return nil, err
		}
		return &matcherv3.StringMatcher{MatchPattern: &matcherv3.StringMatcher_SafeRegex{SafeRegex: safeRegex}}, nil
	default:
		return nil, fmt.Errorf("unsupported string match type %q", matchType)
	}
}

func exactStringMatcher(value string) *matcherv3.StringMatcher {
	return &matcherv3.StringMatcher{MatchPattern: &matcherv3.StringMatcher_Exact{Exact: value}}
}

func regexMatcher(value string) (*matcherv3.RegexMatcher, error) {
	if value == "" {
		return nil, errors.New("regular expression must not be empty")
	}
	if _, err := regexp.Compile(value); err != nil {
		return nil, fmt.Errorf("invalid RE2 regular expression %q: %w", value, err)
	}
	return &matcherv3.RegexMatcher{Regex: value}, nil
}

func fractionalPercent(percent float64) *corev3.RuntimeFractionalPercent {
	if percent < 0 {
		percent = 0
	}
	if percent > 100 {
		percent = 100
	}
	return &corev3.RuntimeFractionalPercent{DefaultValue: &typev3.FractionalPercent{
		Numerator:   uint32(math.Round(percent * 10_000)),
		Denominator: typev3.FractionalPercent_MILLION,
	}}
}

func backendWeight(weight int32) uint32 {
	if weight <= 0 {
		return 0
	}
	return uint32(weight)
}

func redirectCode(code int) routev3.RedirectAction_RedirectResponseCode {
	switch code {
	case 302:
		return routev3.RedirectAction_FOUND
	case 303:
		return routev3.RedirectAction_SEE_OTHER
	case 307:
		return routev3.RedirectAction_TEMPORARY_REDIRECT
	case 308:
		return routev3.RedirectAction_PERMANENT_REDIRECT
	default:
		return routev3.RedirectAction_MOVED_PERMANENTLY
	}
}

func directResponse(status uint32) *routev3.Route_DirectResponse {
	return &routev3.Route_DirectResponse{DirectResponse: &routev3.DirectResponseAction{Status: status}}
}

func globToRegex(value string) string {
	var out strings.Builder
	out.WriteByte('^')
	for _, char := range value {
		switch char {
		case '*':
			out.WriteString(".*")
		case '.', '+', '(', ')', '|', '{', '}', '[', ']', '?', '^', '$', '\\':
			out.WriteByte('\\')
			out.WriteRune(char)
		default:
			out.WriteRune(char)
		}
	}
	out.WriteByte('$')
	return out.String()
}
