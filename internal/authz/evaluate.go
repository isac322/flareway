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

// Package authz evaluates CloudflareAccount grants before credentials are read
// or remote Cloudflare APIs are called.
package authz

import (
	"fmt"
	"strings"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"

	v1alpha1 "github.com/isac322/flareway/api/v1alpha1"
)

// Authorization result reasons.
const (
	ReasonAllowed          = "Allowed"
	ReasonRefNotPermitted  = "RefNotPermitted"
	ReasonUnsupportedValue = "UnsupportedValue"
)

// PrivateRouteKind identifies the platform route selector to evaluate.
type PrivateRouteKind string

// Private route kinds.
const (
	PrivateRouteNetwork  PrivateRouteKind = "NetworkRoute"
	PrivateRouteHostname PrivateRouteKind = "HostnameRoute"
)

// PrivateRouteRequest describes a platform route object being referenced.
type PrivateRouteRequest struct {
	Kind   PrivateRouteKind
	Labels map[string]string
}

// BackendRequest describes a Kubernetes backend subject to the SSRF boundary.
type BackendRequest struct {
	Namespace *corev1.Namespace
	Kind      v1alpha1.BackendKind
}

// Capability identifies a specific authorization gate evaluated on a CloudflareAccount grant.
type Capability uint16

// Capability bits enforced by CloudflareAccount grant rules.
const (
	CapabilityHostname Capability = 1 << iota
	CapabilityZone
	CapabilityExposure
	CapabilityUnprotected
	CapabilityAccessPolicyRef
	CapabilityAccessCustomPageRef
	CapabilityDevicePostureIntegrationRef
	CapabilityPlatformObject
	CapabilityPrivateRoute
	CapabilityBackend
)

// Has reports whether c contains every capability bit in required.
func (c Capability) Has(required Capability) bool {
	return c&required == required
}

// Grant is an unforgeable authorization token emitted by Evaluate only when the
// requested capabilities are permitted by a single account grant.
type Grant struct {
	allowed    bool
	grantIndex int
	granted    Capability
}

// Allowed reports whether authorization succeeded.
func (g Grant) Allowed() bool { return g.allowed }

// GrantIndex returns the matched spec.grants index when Allowed is true.
func (g Grant) GrantIndex() int { return g.grantIndex }

// Permits reports whether g authorizes every bit in required.
func (g Grant) Permits(required Capability) bool {
	return g.allowed && g.granted.Has(required)
}

// Request describes every grant gate needed for one proposed operation. Empty
// scalar fields and nil nested requests do not activate their corresponding gate.
type Request struct {
	Hostname string
	Zone     string
	Exposure v1alpha1.Exposure

	Unprotected                 bool
	AccessPolicyRef             bool
	AccessCustomPageRef         bool
	DevicePostureIntegrationRef bool
	PlatformObject              bool
	PrivateRoute                *PrivateRouteRequest
	Backend                     *BackendRequest
}

// Capabilities returns the exact Capability mask activated by r.
func (r Request) Capabilities() Capability {
	var caps Capability
	if r.Hostname != "" {
		caps |= CapabilityHostname
	}
	if r.Zone != "" {
		caps |= CapabilityZone
	}
	if r.Exposure != "" {
		caps |= CapabilityExposure
	}
	if r.Unprotected {
		caps |= CapabilityUnprotected
	}
	if r.AccessPolicyRef {
		caps |= CapabilityAccessPolicyRef
	}
	if r.AccessCustomPageRef {
		caps |= CapabilityAccessCustomPageRef
	}
	if r.DevicePostureIntegrationRef {
		caps |= CapabilityDevicePostureIntegrationRef
	}
	if r.PlatformObject {
		caps |= CapabilityPlatformObject
	}
	if r.PrivateRoute != nil {
		caps |= CapabilityPrivateRoute
	}
	if r.Backend != nil {
		caps |= CapabilityBackend
	}
	return caps
}

// PlatformObjectRequest constructs an authorization request for managing
// platform-scoped Cloudflare resources in a namespace.
func PlatformObjectRequest() Request {
	return Request{PlatformObject: true}
}

// AccessPolicyRefRequest constructs an authorization request for referencing a
// platform AccessPolicy across namespaces.
func AccessPolicyRefRequest() Request {
	return Request{AccessPolicyRef: true}
}

// AccessCustomPageRefRequest constructs an authorization request for
// referencing a platform AccessCustomPage across namespaces.
func AccessCustomPageRefRequest() Request {
	return Request{AccessCustomPageRef: true}
}

// DevicePostureIntegrationRefRequest constructs an authorization request for
// referencing a platform DevicePostureIntegration across namespaces.
func DevicePostureIntegrationRefRequest() Request {
	return Request{DevicePostureIntegrationRef: true}
}

// UnprotectedRequest constructs an authorization request for serving traffic
// without a managing AccessApplication on a given hostname and exposure.
func UnprotectedRequest(hostname string, exposure v1alpha1.Exposure) Request {
	return Request{Hostname: hostname, Exposure: exposure, Unprotected: true}
}

// Decision is the deterministic result of evaluating account grants.
type Decision struct {
	Allowed    bool
	Reason     string
	Message    string
	GrantIndex int
	granted    Capability
}

// Capability returns the verified Grant token associated with this decision.
func (d Decision) Capability() Grant {
	if !d.Allowed {
		return Grant{}
	}
	return Grant{
		allowed:    true,
		grantIndex: d.GrantIndex,
		granted:    d.granted,
	}
}

type gateFailure struct {
	order   int
	reason  string
	message string
}

// Evaluate always requires a namespace-matching grant, including when no
// operation-specific gates are activated. One matching grant must permit every
// activated gate; combining permissions across grants is forbidden.
func Evaluate(account *v1alpha1.CloudflareAccount, namespace *corev1.Namespace, request Request) Decision {
	if account == nil {
		return denied(ReasonRefNotPermitted, "CloudflareAccount is required")
	}
	if namespace == nil {
		return denied(ReasonRefNotPermitted, "request namespace is required")
	}

	var matchedFailures [][]gateFailure
	for index := range account.Spec.Grants {
		grant := &account.Spec.Grants[index]
		matches, err := selectorMatches(grant.NamespaceSelector, namespace.Labels)
		if err != nil || !matches {
			// Invalid selectors fail closed as non-matching without overwriting
			// real denials or leaking grant indices across tenant namespaces.
			continue
		}

		failures := evaluateGrant(grant, namespace, request)
		if len(failures) == 0 {
			return Decision{
				Allowed:    true,
				Reason:     ReasonAllowed,
				Message:    "request is allowed",
				GrantIndex: index,
				granted:    request.Capabilities(),
			}
		}
		matchedFailures = append(matchedFailures, failures)
	}

	if len(matchedFailures) == 0 {
		return denied(ReasonRefNotPermitted, fmt.Sprintf(
			"namespace %q is not granted by CloudflareAccount %q (requires a matching entry in spec.grants)",
			namespace.Name, account.Name,
		))
	}

	closest := selectClosestGrantFailure(matchedFailures)
	detail := joinGateFailureMessages(closest)
	if len(matchedFailures) == 1 {
		return denied(closest[0].reason, fmt.Sprintf("%s for namespace %q on CloudflareAccount %q", detail, namespace.Name, account.Name))
	}
	return denied(closest[0].reason, fmt.Sprintf(
		"no single grant in CloudflareAccount %q for namespace %q permits all required gates (grants cannot be combined); closest matching grant: %s",
		account.Name, namespace.Name, detail,
	))
}

func evaluateGrant(grant *v1alpha1.CloudflareAccountGrant, namespace *corev1.Namespace, request Request) []gateFailure {
	var failures []gateFailure
	if request.Hostname != "" && !matchesHostnameSet(grant.Hostnames, request.Hostname) {
		failures = append(failures, gateFailure{
			order:   0,
			reason:  ReasonUnsupportedValue,
			message: fmt.Sprintf("hostname %q is not granted (requires spec.grants[].hostnames)", request.Hostname),
		})
	}
	if request.Zone != "" && !ZoneMatches(grant.Zones, request.Zone) {
		failures = append(failures, gateFailure{
			order:   1,
			reason:  ReasonUnsupportedValue,
			message: fmt.Sprintf("zone %q is not granted (requires spec.grants[].zones)", request.Zone),
		})
	}
	if request.Exposure != "" && !containsExposure(grant.Exposures, request.Exposure) {
		failures = append(failures, gateFailure{
			order:   2,
			reason:  ReasonUnsupportedValue,
			message: fmt.Sprintf("exposure %q is not granted (requires spec.grants[].exposures)", request.Exposure),
		})
	}
	if request.Unprotected && !matchesHostnameSet(grant.UnprotectedHostnames, request.Hostname) {
		failures = append(failures, gateFailure{
			order:   3,
			reason:  ReasonRefNotPermitted,
			message: fmt.Sprintf("unprotected hostname %q is not granted (requires spec.grants[].unprotectedHostnames)", request.Hostname),
		})
	}
	if request.AccessPolicyRef && grant.AccessPolicyRefs != v1alpha1.GrantPermissionAllowed {
		failures = append(failures, gateFailure{
			order:   4,
			reason:  ReasonRefNotPermitted,
			message: "platform Access policy references are not granted (requires spec.grants[].accessPolicyRefs: Allowed)",
		})
	}
	if request.AccessCustomPageRef && grant.AccessCustomPageRefs != v1alpha1.GrantPermissionAllowed {
		failures = append(failures, gateFailure{
			order:   5,
			reason:  ReasonRefNotPermitted,
			message: "managed Access custom page references are not granted (requires spec.grants[].accessCustomPageRefs: Allowed)",
		})
	}
	if request.DevicePostureIntegrationRef && grant.DevicePostureIntegrationRefs != v1alpha1.GrantPermissionAllowed {
		failures = append(failures, gateFailure{
			order:   6,
			reason:  ReasonRefNotPermitted,
			message: "managed device posture integration references are not granted (requires spec.grants[].devicePostureIntegrationRefs: Allowed)",
		})
	}
	if request.PlatformObject && grant.PlatformObjects != v1alpha1.GrantPermissionAllowed {
		failures = append(failures, gateFailure{
			order:   7,
			reason:  ReasonRefNotPermitted,
			message: "platform object management is not granted (requires spec.grants[].platformObjects: Allowed)",
		})
	}
	if request.PrivateRoute != nil {
		if decision := evaluatePrivateRoute(grant.PrivateRoutes, request.PrivateRoute); !decision.Allowed {
			failures = append(failures, gateFailure{order: 8, reason: decision.Reason, message: decision.Message})
		}
	}
	if request.Backend != nil {
		if decision := evaluateBackend(grant.Backends, namespace, request.Backend); !decision.Allowed {
			failures = append(failures, gateFailure{order: 9, reason: decision.Reason, message: decision.Message})
		}
	}
	return failures
}

func selectClosestGrantFailure(candidates [][]gateFailure) []gateFailure {
	best := candidates[0]
	for _, candidate := range candidates[1:] {
		if compareGateFailureSlices(candidate, best) < 0 {
			best = candidate
		}
	}
	return best
}

func compareGateFailureSlices(left, right []gateFailure) int {
	if len(left) != len(right) {
		if len(left) < len(right) {
			return -1
		}
		return 1
	}
	if len(left) > 0 {
		leftRank, rightRank := denialReasonRank(left[0].reason), denialReasonRank(right[0].reason)
		if leftRank != rightRank {
			if leftRank < rightRank {
				return -1
			}
			return 1
		}
	}
	for i := range left {
		if left[i].order != right[i].order {
			if left[i].order < right[i].order {
				return -1
			}
			return 1
		}
	}
	return strings.Compare(joinGateFailureMessages(left), joinGateFailureMessages(right))
}

func denialReasonRank(reason string) int {
	switch reason {
	case ReasonRefNotPermitted:
		return 0
	case ReasonUnsupportedValue:
		return 1
	default:
		return 2
	}
}

func joinGateFailureMessages(failures []gateFailure) string {
	messages := make([]string, len(failures))
	for i, failure := range failures {
		messages[i] = failure.message
	}
	return strings.Join(messages, "; ")
}

func evaluatePrivateRoute(grant *v1alpha1.CloudflarePrivateRouteGrant, request *PrivateRouteRequest) Decision {
	if grant == nil {
		return denied(ReasonRefNotPermitted, fmt.Sprintf("%s references are not granted (requires spec.grants[].privateRoutes)", request.Kind))
	}

	var selector *metav1.LabelSelector
	var selectorField string
	switch request.Kind {
	case PrivateRouteNetwork:
		selector = grant.NetworkRouteSelector
		selectorField = "networkRouteSelector"
	case PrivateRouteHostname:
		selector = grant.HostnameRouteSelector
		selectorField = "hostnameRouteSelector"
	default:
		return denied(ReasonRefNotPermitted, fmt.Sprintf("private route kind %q is not supported", request.Kind))
	}
	if selector == nil {
		return denied(ReasonRefNotPermitted, fmt.Sprintf("%s references are not granted (requires spec.grants[].privateRoutes.%s)", request.Kind, selectorField))
	}
	matches, err := selectorMatches(*selector, request.Labels)
	if err != nil {
		return denied(ReasonRefNotPermitted, fmt.Sprintf("%s selector is not granted (invalid spec.grants[].privateRoutes.%s)", request.Kind, selectorField))
	}
	if !matches {
		return denied(ReasonRefNotPermitted, fmt.Sprintf("%s labels are not granted (requires spec.grants[].privateRoutes.%s)", request.Kind, selectorField))
	}
	return Decision{Allowed: true}
}

func evaluateBackend(grant *v1alpha1.CloudflareBackendGrant, sourceNamespace *corev1.Namespace, request *BackendRequest) Decision {
	if grant == nil || request.Namespace == nil {
		return denied(ReasonRefNotPermitted, "backend namespace is not granted (requires spec.grants[].backends)")
	}
	if !containsBackendKind(grant.Kinds, request.Kind) {
		return denied(ReasonRefNotPermitted, fmt.Sprintf("backend kind %q is not granted (requires spec.grants[].backends.kinds)", request.Kind))
	}

	switch grant.Namespaces {
	case "", v1alpha1.BackendNamespaceSame:
		if request.Namespace.Name != sourceNamespace.Name {
			return denied(ReasonRefNotPermitted, fmt.Sprintf("backend namespace %q is not the source namespace (requires spec.grants[].backends.namespaces: Selector)", request.Namespace.Name))
		}
	case v1alpha1.BackendNamespaceSelector:
		if grant.Selector == nil {
			return denied(ReasonRefNotPermitted, "backend namespace selector is required (requires spec.grants[].backends.selector)")
		}
		matches, err := selectorMatches(*grant.Selector, request.Namespace.Labels)
		if err != nil {
			return denied(ReasonRefNotPermitted, "backend namespace selector is not granted (invalid spec.grants[].backends.selector)")
		}
		if !matches {
			return denied(ReasonRefNotPermitted, fmt.Sprintf("backend namespace %q is not granted (requires spec.grants[].backends.selector)", request.Namespace.Name))
		}
	default:
		return denied(ReasonRefNotPermitted, fmt.Sprintf("backend namespace mode %q is not supported (requires spec.grants[].backends.namespaces)", grant.Namespaces))
	}
	return Decision{Allowed: true}
}

func selectorMatches(selector metav1.LabelSelector, objectLabels map[string]string) (bool, error) {
	compiled, err := metav1.LabelSelectorAsSelector(&selector)
	if err != nil {
		return false, err
	}
	return compiled.Matches(labels.Set(objectLabels)), nil
}

func matchesHostnameSet(patterns []string, hostname string) bool {
	for _, pattern := range patterns {
		if HostnameMatches(pattern, hostname) {
			return true
		}
	}
	return false
}

// HostnameMatches reports whether a grant pattern contains a requested exact or
// wildcard hostname. Wildcards match exactly one DNS label and never the apex.
func HostnameMatches(pattern, hostname string) bool {
	pattern = normalizeDNSName(pattern)
	hostname = normalizeDNSName(hostname)
	if pattern == "*" {
		return hostname != ""
	}
	if pattern == hostname {
		return pattern != ""
	}
	if !strings.HasPrefix(pattern, "*.") || strings.HasPrefix(hostname, "*.") {
		return false
	}
	suffix := strings.TrimPrefix(pattern, "*")
	if !strings.HasSuffix(hostname, suffix) {
		return false
	}
	prefix := strings.TrimSuffix(hostname, suffix)
	return prefix != "" && !strings.Contains(prefix, ".")
}

// ZoneMatches reports whether a grant's zones list contains zone: an exact
// zone name or "*", compared after DNS name normalization. It is the single
// zone rule shared by grant evaluation and the DNS drift sweep's scan set.
func ZoneMatches(patterns []string, value string) bool {
	value = normalizeDNSName(value)
	for _, pattern := range patterns {
		pattern = normalizeDNSName(pattern)
		if pattern == "*" || pattern == value {
			return true
		}
	}
	return false
}

func normalizeDNSName(value string) string {
	return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(value)), ".")
}

func containsExposure(exposures []v1alpha1.Exposure, exposure v1alpha1.Exposure) bool {
	for _, candidate := range exposures {
		if candidate == exposure {
			return true
		}
	}
	return false
}

func containsBackendKind(kinds []v1alpha1.BackendKind, kind v1alpha1.BackendKind) bool {
	for _, candidate := range kinds {
		if candidate == kind {
			return true
		}
	}
	return false
}

func denied(reason, message string) Decision {
	return Decision{Reason: reason, Message: message, GrantIndex: -1}
}
