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

// Package gatewayapi translates Kubernetes Gateway API resources into Flareway's intermediate representation.
package gatewayapi

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	pathpkg "path"
	"slices"
	"strings"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"

	v1alpha1 "github.com/isac322/flareway/api/v1alpha1"
	"github.com/isac322/flareway/internal/authz"
	gatewaystatus "github.com/isac322/flareway/internal/gatewayapi/status"
	"github.com/isac322/flareway/internal/ir"
)

const allowOriginJWTDisableLabel = "flareway.bhyoo.com/allow-origin-jwt-disable"

// CommittedAccessHandoff stores the subset of AccessApplication.Spec
// committed upon Cloudflare convergence inside the controller-owned AUD handoff
// Secret. GatewayReconciler overlays it onto post-convergence AccessApplications
// so uncommitted Spec edits never leak into cloudflared/Envoy while preserving LKG.
type CommittedAccessHandoff struct {
	Generation             int64                                              `json:"generation"`
	AccountRefName         string                                             `json:"accountRefName,omitempty"`
	TargetRefs             []gatewayv1.LocalPolicyTargetReferenceWithSectionName `json:"targetRefs,omitempty"`
	Destinations           []v1alpha1.AccessApplicationDestinationSpec        `json:"destinations,omitempty"`
	PathScope              *v1alpha1.AccessTargetPath                         `json:"pathScope,omitempty"`
	OriginJWT              v1alpha1.AccessOriginJWTSpec                       `json:"originJWT,omitempty"`
	OptionsPreflightBypass *bool                                              `json:"optionsPreflightBypass,omitempty"`
}

// AUDSecret is the non-public handoff from the AccessApplication controller to
// the Gateway translator. Its values must never be copied to status or events.
type AUDSecret struct {
	AUD           string
	ApplicationID string
	AccountID     string
	Ready         bool
	Committed     *CommittedAccessHandoff
	Candidate     *CommittedAccessHandoff
}

// AccessDestination is a Cloudflare Access destination compiled from a target.
type AccessDestination struct {
	Type        v1alpha1.AccessApplicationDestinationType
	URI         string
	Hostname    string
	CIDR        string
	PortRange   string
	L4Protocol  *v1alpha1.AccessL4Protocol
	VNetID      string
	MCPServerID string
	WorkerID    string
}

// AccessDataPlane identifies one isolated protection domain used by an app.
type AccessDataPlane struct {
	Tunnel           string
	Listener         string
	ProtectionDomain string
	EnvoyPort        int32
}

// AccessBypass describes an operator-owned child application for a public path
// nested beneath a protected destination.
type AccessBypass struct {
	Hostname string
	Path     string
}

// AccessAncestor identifies an object to which policy status is attached.
type AccessAncestor struct {
	Group     string
	Kind      string
	Namespace string
	Name      string
}

// AccessApplicationCompilation is the pure result consumed by both the
// AccessApplication and Gateway controllers.
type AccessApplicationCompilation struct {
	Accepted          bool
	Reason            string
	Message           string
	Destinations      []AccessDestination
	DataPlanes        []AccessDataPlane
	Bypass            []AccessBypass
	Ancestors         []AccessAncestor
	OriginJWTEnforced bool

	// TargetLoss names the platform object whose loss made the remote Access
	// application permanently unreachable. It is empty for configuration or
	// authorization rejections that must only block, never delete, the remote
	// application.
	TargetLoss AccessTargetLoss

	// NoTargetsResolved reports that no route or concrete host resolved to
	// the application's targetRefs or declared destinations (for example, a
	// wildcard Gateway listener with zero attached HTTPRoutes). Because no
	// live route remains to forward traffic, completed revocation tombstones
	// may be released once Blocked is acknowledged and tokens are revoked.
	NoTargetsResolved bool

	// HasResolvedTargets reports that at least one route or declared
	// destination resolved, even when another target or destination failed
	// compilation.
	HasResolvedTargets bool

	// GrantDenied records that compilation failed because a CloudflareAccount
	// grant (or namespace disable-JWT opt-in) denied access, distinguishing B2
	// security denials from non-security UnsupportedValue configuration errors.
	GrantDenied bool

	claims         []accessClaim
	rejectedClaims []accessClaim
}

// AccessTargetLoss identifies the platform object whose loss permanently
// removes an Access application's data-plane target.
type AccessTargetLoss string

const (
	// AccessTargetLossNone marks rejections that are not caused by a lost
	// target, such as invalid configuration or denied references.
	AccessTargetLossNone AccessTargetLoss = ""
	// AccessTargetLossGateway marks a lost or unmanaged target Gateway.
	AccessTargetLossGateway AccessTargetLoss = "Gateway"
	// AccessTargetLossGatewayClass marks a lost or unmanaged GatewayClass.
	AccessTargetLossGatewayClass AccessTargetLoss = "GatewayClass"
	// AccessTargetLossTunnel marks a lost or remotely deleted CloudflareTunnel.
	AccessTargetLossTunnel AccessTargetLoss = "CloudflareTunnel"
	// AccessTargetLossNetworkRoute marks a lost or unready NetworkRoute.
	AccessTargetLossNetworkRoute AccessTargetLoss = "NetworkRoute"
	// AccessTargetLossHostnameRoute marks a lost or unready HostnameRoute.
	AccessTargetLossHostnameRoute AccessTargetLoss = "HostnameRoute"
)

type accessClaim struct {
	listener    string
	hostname    string
	routeName   string
	region      accessRegion
	wholeHost   bool
	shadow      bool
	specificity int
}

type accessRegion struct {
	kind string
	path string
}

const (
	accessRegionExact  = "Exact"
	accessRegionPrefix = "Prefix"
)

// CompileAccessApplication resolves one application against the same pure
// Gateway inputs used by Translate. It performs no Kubernetes or Cloudflare IO.
func CompileAccessApplication(in Inputs, application *v1alpha1.AccessApplication) AccessApplicationCompilation {
	if application == nil {
		return accessFailure("Invalid", "AccessApplication is nil")
	}
	base := in
	base.AccessApplications = nil
	base.AUDSecrets = nil
	gateway, baseStatuses := Translate(base)
	if gateway == nil {
		if len(application.Spec.TargetRefs) > 0 {
			return accessLossFailure("Gateway target was not found", AccessTargetLossGateway)
		}
		return CompileDeclaredAccessDestinations(in, application)
	}
	compiled := compileAccessApplicationAgainstIR(in, gateway, application)
	if !compiled.Accepted && compiled.Reason == "TargetNotFound" {
		if msg := targetGrantDenialMessage(in, application); msg != "" {
			return accessGrantFailure(authz.ReasonRefNotPermitted, msg)
		}
	}
	if compiled.NoTargetsResolved && targetAttachmentRejected(in, gateway, &baseStatuses, application) {
		compiled.NoTargetsResolved = false
	}
	return compiled
}

// isWildcardHostname reports whether a virtual host stands for a pattern
// rather than one concrete host.
//
// Translate gives every listener a virtual host carrying the listener's own
// hostname, so that a listener with no matching route still has somewhere to
// serve its fail-closed response. On a wildcard listener that host is the
// pattern itself, for example "*.example.com", and it is a catch-all, not a
// site anyone reaches.
//
// An Access application must never turn one into a destination. Cloudflare
// Access matches an application by domain, so an application created for
// "*.example.com" guards every host in the zone, including hosts served by
// other listeners that were deliberately left public. A webhook endpoint that
// answered its caller then starts answering a login redirect instead, and the
// application that caused it names only the one listener it was attached to.
//
// The bare "*" catch-all, which ComputeHosts returns when neither the route
// nor the listener sets a hostname, has always been skipped here. A wildcard
// listener hostname is the same kind of object and is skipped for the same
// reason.
func isWildcardHostname(hostname string) bool {
	return hostname == "*" || strings.HasPrefix(hostname, "*.")
}

func compileAccessApplicationAgainstIR(in Inputs, gateway *ir.Gateway, application *v1alpha1.AccessApplication) AccessApplicationCompilation {
	result := AccessApplicationCompilation{
		Accepted: true,
		Reason:   "Accepted",
		Message:  "Access application targets are valid",
	}
	if application.Namespace != gateway.Key.Namespace {
		return accessGrantFailure("RefNotPermitted", "AccessApplication targets must be in the Gateway namespace")
	}
	if in.CloudflareAccount != nil && application.Spec.AccountRef.Name != in.CloudflareAccount.Name {
		return accessGrantFailure("RefNotPermitted", fmt.Sprintf("AccessApplication accountRef %q does not match Gateway account %q", application.Spec.AccountRef.Name, in.CloudflareAccount.Name))
	}
	if effectiveOriginJWTMode(application) == v1alpha1.AccessOriginJWTModeDisabled {
		namespace := namespaceByName(in.Namespaces, application.Namespace)
		if namespace == nil || namespace.Labels[allowOriginJWTDisableLabel] != "true" {
			return accessGrantFailure("RefNotPermitted", "originJWT Disabled requires namespace label flareway.bhyoo.com/allow-origin-jwt-disable=true")
		}
	}

	pathScope, scoped, err := accessApplicationPathScope(application)
	if err != nil {
		return accessFailure("Invalid", err.Error())
	}
	seenDestination := make(map[string]struct{})
	seenAncestor := make(map[string]struct{})
	seenClaim := make(map[string]struct{})
	for _, target := range application.Spec.TargetRefs {
		group := string(target.Group)
		if group == "" {
			group = gatewayGroup
		}
		kind := string(target.Kind)
		if kind == "" {
			kind = "Gateway"
		}
		switch {
		case group == gatewayGroup && kind == "Gateway":
			if string(target.Name) != gateway.Key.Name {
				continue
			}
			matched := false
			specificity := 10
			if target.SectionName != nil {
				specificity = 15
			}
			region := accessRegion{kind: accessRegionPrefix, path: "/"}
			wholeHost := true
			if scoped {
				region = pathScope
				wholeHost = false
				specificity += 5
			}
			for _, domain := range gateway.Domains {
				if target.SectionName != nil && string(*target.SectionName) != domain.ListenerName {
					continue
				}
				for _, virtualHost := range domain.VirtualHosts {
					if virtualHost.Hostname == "" || isWildcardHostname(virtualHost.Hostname) {
						continue
					}
					matched = true
					if err := appendAccessDestination(&result, seenDestination, in, gateway, domain.ListenerName, virtualHost.Hostname, region); err != nil {
						return accessFailure("TargetNotFound", err.Error())
					}
					if len(virtualHost.Routes) == 0 {
						appendAccessClaim(&result, seenClaim, accessClaim{listener: domain.ListenerName, hostname: virtualHost.Hostname, region: region, wholeHost: wholeHost, shadow: scoped, specificity: specificity})
					}
					for _, route := range virtualHost.Routes {
						routeShadow := scoped
						if scoped {
							routeRegion, routeErr := accessRegionForRoute(route)
							if routeErr != nil || !accessRegionsOverlap(routeRegion, pathScope) {
								continue
							}
							routeShadow = !accessRegionContains(pathScope, routeRegion)
						}
						appendAccessClaim(&result, seenClaim, accessClaim{listener: domain.ListenerName, hostname: virtualHost.Hostname, routeName: route.Name, region: region, wholeHost: wholeHost, shadow: routeShadow, specificity: specificity})
					}
				}
			}
			if matched {
				appendAccessAncestor(&result, seenAncestor, AccessAncestor{Group: gatewayGroup, Kind: "Gateway", Namespace: gateway.Key.Namespace, Name: gateway.Key.Name})
			}
		case group == gatewayGroup && kind == "HTTPRoute":
			matched := false
			for _, domain := range gateway.Domains {
				for _, virtualHost := range domain.VirtualHosts {
					if virtualHost.Hostname == "" || isWildcardHostname(virtualHost.Hostname) {
						continue
					}
					for _, route := range virtualHost.Routes {
						if route.Source.Namespace != application.Namespace || route.Source.Name != string(target.Name) {
							continue
						}
						if target.SectionName != nil && route.Source.RuleName != string(*target.SectionName) {
							continue
						}
						matched = true
						region, err := accessRegionForRoute(route)
						if err != nil {
							return accessFailure("Invalid", err.Error())
						}
						specificity := 20
						if target.SectionName != nil {
							specificity = 25
						}
						routeShadow := scoped
						if scoped {
							if !accessRegionsOverlap(region, pathScope) {
								continue
							}
							routeShadow = !accessRegionContains(pathScope, region)
							region = pathScope
							specificity += 5
						}
						if err := appendAccessDestination(&result, seenDestination, in, gateway, domain.ListenerName, virtualHost.Hostname, region); err != nil {
							return accessFailure("TargetNotFound", err.Error())
						}
						appendAccessClaim(&result, seenClaim, accessClaim{listener: domain.ListenerName, hostname: virtualHost.Hostname, routeName: route.Name, region: region, shadow: routeShadow, specificity: specificity})
					}
				}
			}
			if matched {
				appendAccessAncestor(&result, seenAncestor, AccessAncestor{Group: gatewayGroup, Kind: "HTTPRoute", Namespace: application.Namespace, Name: string(target.Name)})
			}
		default:
			return accessFailure("Invalid", fmt.Sprintf("unsupported targetRef %s/%s", group, kind))
		}
	}
	if failure := validatePrivateHTTPSAccessClaims(gateway, result.claims, scoped); failure != nil {
		failure.rejectedClaims = slices.Clone(result.claims)
		return *failure
	}

	declared := CompileDeclaredAccessDestinations(in, application)
	if !declared.Accepted {
		hasResolved := declared.HasResolvedTargets || len(result.Destinations) > 0 || len(result.DataPlanes) > 0
		declared.HasResolvedTargets = hasResolved
		declared.NoTargetsResolved = false
		if hasResolved {
			declared.TargetLoss = AccessTargetLossNone
		}
		declared.rejectedClaims = slices.Clone(result.claims)
		return declared
	}
	for _, destination := range declared.Destinations {
		appendCompiledDestination(&result, seenDestination, destination)
	}
	result.Ancestors = append(result.Ancestors, declared.Ancestors...)
	if len(result.claims) == 0 && len(result.Destinations) == 0 {
		failure := accessFailure("TargetNotFound", "no targetRef or destination resolves to this Gateway")
		failure.NoTargetsResolved = true
		return failure
	}
	result.HasResolvedTargets = true
	result.OriginJWTEnforced = len(result.claims) > 0 && effectiveOriginJWTMode(application) == v1alpha1.AccessOriginJWTModeRequired
	sortAccessCompilation(&result)
	return result
}

func accessApplicationPathScope(application *v1alpha1.AccessApplication) (accessRegion, bool, error) {
	if application.Spec.PathScope == nil {
		return accessRegion{}, false, nil
	}
	matchType := application.Spec.PathScope.Type
	if matchType == "" {
		matchType = gatewayv1.PathMatchPathPrefix
	}
	rawVal := application.Spec.PathScope.Value
	preserveTrailing := matchType == gatewayv1.PathMatchExact
	path, err := normalizeAccessPath(rawVal, preserveTrailing)
	if err != nil {
		return accessRegion{}, false, fmt.Errorf("normalize pathScope: %w", err)
	}
	switch matchType {
	case gatewayv1.PathMatchExact:
		return accessRegion{kind: accessRegionExact, path: path}, true, nil
	case gatewayv1.PathMatchPathPrefix:
		return accessRegion{kind: accessRegionPrefix, path: path}, true, nil
	default:
		return accessRegion{}, false, fmt.Errorf("pathScope uses unsupported match type %q", matchType)
	}
}

// CompileDeclaredAccessDestinations compiles explicit spec.destinations entries
// independent of Gateway route targets.
func CompileDeclaredAccessDestinations(in Inputs, application *v1alpha1.AccessApplication) AccessApplicationCompilation {
	result := AccessApplicationCompilation{Accepted: true, Reason: "Accepted", Message: "Declared destinations are valid"}
	if application == nil {
		return result
	}
	priv := CompilePrivateDestinations(in, application)
	var (
		nonLossFailure    *AccessApplicationCompilation
		targetLossFailure *AccessApplicationCompilation
		hasResolved       = priv.HasResolvedTargets || (priv.Accepted && len(priv.Destinations) > 0)
	)
	recordFailure := func(candidate AccessApplicationCompilation) {
		copied := candidate
		if copied.TargetLoss != AccessTargetLossNone {
			if targetLossFailure == nil {
				targetLossFailure = &copied
			}
			return
		}
		if nonLossFailure == nil {
			nonLossFailure = &copied
		}
	}
	if priv.Accepted {
		result = priv
	} else {
		recordFailure(priv)
	}
	seen := make(map[string]struct{}, len(result.Destinations))
	for _, destination := range result.Destinations {
		seen[accessDestinationKey(destination)] = struct{}{}
	}
	for index, destination := range application.Spec.Destinations {
		switch destination.Type {
		case v1alpha1.AccessApplicationDestinationPrivate:
			continue
		case v1alpha1.AccessApplicationDestinationPublic:
			recordFailure(accessFailure("Invalid", fmt.Sprintf("destinations[%d] cannot declare a public destination", index)))
		case v1alpha1.AccessApplicationDestinationViaMCPServerPortal:
			if failure := authorizePlatformDestination(in, application.Namespace); failure != nil {
				recordFailure(*failure)
				continue
			}
			if destination.ViaMCPServerPortal == nil {
				recordFailure(accessFailure("Invalid", fmt.Sprintf("destinations[%d].viaMcpServerPortal is required", index)))
				continue
			}
			hasResolved = true
			appendCompiledDestination(&result, seen, AccessDestination{
				Type: v1alpha1.AccessApplicationDestinationViaMCPServerPortal, MCPServerID: destination.ViaMCPServerPortal.MCPServerID,
			})
		case v1alpha1.AccessApplicationDestinationWorker:
			if failure := authorizePlatformDestination(in, application.Namespace); failure != nil {
				recordFailure(*failure)
				continue
			}
			if destination.Worker == nil {
				recordFailure(accessFailure("Invalid", fmt.Sprintf("destinations[%d].worker is required", index)))
				continue
			}
			hasResolved = true
			appendCompiledDestination(&result, seen, AccessDestination{
				Type: v1alpha1.AccessApplicationDestinationWorker, WorkerID: destination.Worker.WorkerID,
			})
		case v1alpha1.AccessApplicationDestinationPreviewWorker:
			if failure := authorizePlatformDestination(in, application.Namespace); failure != nil {
				recordFailure(*failure)
				continue
			}
			if destination.PreviewWorker == nil {
				recordFailure(accessFailure("Invalid", fmt.Sprintf("destinations[%d].previewWorker is required", index)))
				continue
			}
			hasResolved = true
			appendCompiledDestination(&result, seen, AccessDestination{
				Type: v1alpha1.AccessApplicationDestinationPreviewWorker, WorkerID: destination.PreviewWorker.WorkerID,
			})
		case v1alpha1.AccessApplicationDestinationAllWorkers:
			if failure := authorizePlatformDestination(in, application.Namespace); failure != nil {
				recordFailure(*failure)
				continue
			}
			hasResolved = true
			appendCompiledDestination(&result, seen, AccessDestination{Type: v1alpha1.AccessApplicationDestinationAllWorkers})
		case v1alpha1.AccessApplicationDestinationAllPreviewWorkers:
			if failure := authorizePlatformDestination(in, application.Namespace); failure != nil {
				recordFailure(*failure)
				continue
			}
			hasResolved = true
			appendCompiledDestination(&result, seen, AccessDestination{Type: v1alpha1.AccessApplicationDestinationAllPreviewWorkers})
		default:
			recordFailure(accessFailure("Invalid", fmt.Sprintf("destinations[%d] uses unsupported type %q", index, destination.Type)))
		}
	}
	if nonLossFailure != nil {
		failure := *nonLossFailure
		failure.NoTargetsResolved = false
		failure.TargetLoss = AccessTargetLossNone
		failure.HasResolvedTargets = hasResolved
		return failure
	}
	if targetLossFailure != nil {
		failure := *targetLossFailure
		failure.NoTargetsResolved = false
		failure.HasResolvedTargets = hasResolved
		if hasResolved {
			failure.TargetLoss = AccessTargetLossNone
		}
		return failure
	}
	result.HasResolvedTargets = hasResolved || len(result.Destinations) > 0
	sortAccessCompilation(&result)
	return result
}

func applyAccessApplications(in Inputs, gateway *ir.Gateway, statuses *Statuses, now metav1.Time, holds *accessRevocationHolds, publicPorts *publicEnvoyPorts) (map[types.NamespacedName]struct{}, map[string]map[types.NamespacedName]struct{}) {
	statuses.AccessApplications = make(map[types.NamespacedName]AccessApplicationCompilation)
	if gateway == nil || gateway.ConformanceMode || (len(in.AccessApplications) == 0 && in.CloudflareAccount == nil) {
		markPublicDomainsForHeaderStripping(gateway)
		return nil, nil
	}

	applications := slices.Clone(in.AccessApplications)
	slices.SortFunc(applications, func(left, right v1alpha1.AccessApplication) int {
		if compared := left.CreationTimestamp.Compare(right.CreationTimestamp.Time); compared != 0 {
			return compared
		}
		return strings.Compare(left.Namespace+"/"+left.Name, right.Namespace+"/"+right.Name)
	})
	acceptedClaims := make(map[string][]accessClaim)
	var rejectedClaims []accessClaim
	for index := range applications {
		application := &applications[index]
		key := types.NamespacedName{Namespace: application.Namespace, Name: application.Name}
		compiled := compileAccessApplicationAgainstIR(in, gateway, application)
		if !compiled.Accepted && compiled.Reason == "TargetNotFound" {
			if msg := targetGrantDenialMessage(in, application); msg != "" {
				compiled = rejectedAccessCompilation(compiled, authz.ReasonRefNotPermitted, msg)
				compiled.GrantDenied = true
			}
		}
		rejectedClaims = append(rejectedClaims, compiled.rejectedClaims...)
		if compiled.NoTargetsResolved && targetAttachmentRejected(in, gateway, statuses, application) {
			compiled.NoTargetsResolved = false
		}
		if compiled.Accepted {
			priorClaims := compiled.claims
			for _, claim := range compiled.claims {
				for _, existing := range acceptedClaims[claim.hostname] {
					if existing.listener == claim.listener && isPrivateHTTPSListener(gateway, claim.listener) {
						compiled = rejectedAccessCompilation(compiled, "Conflicted", fmt.Sprintf("Private HTTPS listener %q does not support multiple AccessApplications on hostname %s", claim.listener, claim.hostname))
						break
					}
					if existing.specificity == claim.specificity && accessRegionsOverlap(existing.region, claim.region) {
						compiled = rejectedAccessCompilation(compiled, "Conflicted", fmt.Sprintf("another equally specific AccessApplication already protects an overlapping path on %s", claim.hostname))
						break
					}
				}
				if !compiled.Accepted {
					break
				}
			}
			if !compiled.Accepted {
				for _, claim := range priorClaims {
					if compiled.Reason == "Conflicted" && claimCoveredByAccepted(acceptedClaims, gateway, claim) {
						continue
					}
					rejectedClaims = append(rejectedClaims, claim)
				}
			}
		}
		if compiled.Accepted {
			for _, claim := range compiled.claims {
				acceptedClaims[claim.hostname] = append(acceptedClaims[claim.hostname], claim)
			}
			if note := holds.describe(in, compiled.claims, key.String()); note != "" {
				compiled.Message += "; " + note
			}
		}
		statuses.AccessApplications[key] = compiled
	}

	original := slices.Clone(gateway.Domains)
	gateway.Domains = nil
	if publicPorts == nil {
		publicPorts = newPublicEnvoyPorts(in, holds.reservedPorts(), gateway.ConformanceMode)
	}
	dropped := make(map[types.NamespacedName][]string)
	remaining := make(map[types.NamespacedName]int)
	droppedOnListener := make(map[string]map[types.NamespacedName]struct{})
	remainingByListener := make(map[string]map[types.NamespacedName]int)
	for _, domain := range original {
		if remainingByListener[domain.ListenerName] == nil {
			remainingByListener[domain.ListenerName] = make(map[types.NamespacedName]int)
		}
		for _, virtualHost := range domain.VirtualHosts {
			for _, route := range virtualHost.Routes {
				key := types.NamespacedName{Namespace: route.Source.Namespace, Name: route.Source.Name}
				remaining[key]++
				remainingByListener[domain.ListenerName][key]++
			}
		}
	}

	for _, domain := range original {
		for _, virtualHost := range domain.VirtualHosts {
			partitionAccessVirtualHost(in, gateway, statuses, domain, virtualHost, publicPorts, rejectedClaims, dropped, remaining, droppedOnListener, remainingByListener)
		}
	}
	disambiguateDerivedDomainNames(gateway, statuses)
	// Names are settled first so holding a host never renames another domain.
	holds.apply(gateway)
	applyAccessRouteDrops(statuses, in, dropped, remaining, now)
	for key, compiled := range statuses.AccessApplications {
		sortAccessCompilation(&compiled)
		statuses.AccessApplications[key] = compiled
	}

	droppedAll := make(map[types.NamespacedName]struct{})
	for key := range dropped {
		if remaining[key] <= 0 {
			droppedAll[key] = struct{}{}
		}
	}
	droppedListenerRoutes := make(map[string]map[types.NamespacedName]struct{})
	for listenerName, keys := range droppedOnListener {
		for key := range keys {
			if remainingByListener[listenerName][key] <= 0 {
				if droppedListenerRoutes[listenerName] == nil {
					droppedListenerRoutes[listenerName] = make(map[types.NamespacedName]struct{})
				}
				droppedListenerRoutes[listenerName][key] = struct{}{}
			}
		}
	}
	return droppedAll, droppedListenerRoutes
}

// disambiguateDerivedDomainNames keeps protection domain names unique across
// listeners. A derived domain is named after its listener plus a suffix
// ("-public", "-blocked", "-access-..."), so it can spell the same name as
// another listener ("web" + "-public" and a listener named "web-public").
// Envoy names each route table after its domain, and the translator refuses
// two route tables with one name, so a derived name that another listener
// also uses gets a suffix derived from its own listener. Names that do not
// collide stay unchanged.
func disambiguateDerivedDomainNames(gateway *ir.Gateway, statuses *Statuses) {
	listenersByName := make(map[string]map[string]struct{}, len(gateway.Domains))
	for _, domain := range gateway.Domains {
		listeners := listenersByName[domain.Name]
		if listeners == nil {
			listeners = make(map[string]struct{}, 1)
			listenersByName[domain.Name] = listeners
		}
		listeners[domain.ListenerName] = struct{}{}
	}
	renamed := make(map[[2]string]string)
	for index := range gateway.Domains {
		domain := &gateway.Domains[index]
		if domain.Name == domain.ListenerName || len(listenersByName[domain.Name]) < 2 {
			continue
		}
		sum := sha256.Sum256([]byte(domain.ListenerName))
		name := domain.Name + "-" + hex.EncodeToString(sum[:4])
		renamed[[2]string{domain.ListenerName, domain.Name}] = name
		domain.Name = name
	}
	if len(renamed) == 0 {
		return
	}
	for key, compilation := range statuses.AccessApplications {
		for index := range compilation.DataPlanes {
			dataPlane := &compilation.DataPlanes[index]
			if name, ok := renamed[[2]string{dataPlane.Listener, dataPlane.ProtectionDomain}]; ok {
				dataPlane.ProtectionDomain = name
			}
		}
		statuses.AccessApplications[key] = compilation
	}
}

func partitionAccessVirtualHost(
	in Inputs,
	gateway *ir.Gateway,
	statuses *Statuses,
	base ir.ProtectionDomain,
	host ir.VirtualHost,
	publicPorts *publicEnvoyPorts,
	rejectedClaims []accessClaim,
	dropped map[types.NamespacedName][]string,
	remaining map[types.NamespacedName]int,
	droppedOnListener map[string]map[types.NamespacedName]struct{},
	remainingByListener map[string]map[types.NamespacedName]int,
) {
	normalizedHost := strings.ToLower(strings.TrimSuffix(host.Hostname, "."))
	claimed := make(map[string][]ir.Route)
	unclaimed := make([]ir.Route, 0, len(host.Routes))
	wholeHost := make(map[string]bool)
	regions := make(map[string][]accessRegion)
	for _, route := range host.Routes {
		selectedByOwner := make(map[string]accessClaim)
		for key, compilation := range statuses.AccessApplications {
			if !compilation.Accepted {
				continue
			}
			owner := key.String()
			for _, claim := range compilation.claims {
				if claim.listener != base.ListenerName || strings.ToLower(strings.TrimSuffix(claim.hostname, ".")) != normalizedHost ||
					claim.routeName != route.Name && !claim.wholeHost {
					continue
				}
				selected, found := selectedByOwner[owner]
				if !found || claim.specificity > selected.specificity {
					selectedByOwner[owner] = claim
				}
			}
		}
		if len(selectedByOwner) == 0 {
			unclaimed = append(unclaimed, route)
			continue
		}
		consumingSpecificity := -1
		for _, selected := range selectedByOwner {
			if !selected.shadow && selected.specificity > consumingSpecificity {
				consumingSpecificity = selected.specificity
			}
		}
		if consumingSpecificity < 0 {
			// Shadow-only pathScope claims do not consume routes unless a broader
			// whole-route AccessApplication covers the non-scoped subpaths.
			unclaimed = append(unclaimed, route)
		}
		for owner, selected := range selectedByOwner {
			if !selected.shadow && selected.specificity < consumingSpecificity {
				continue
			}
			wholeHost[owner] = wholeHost[owner] || selected.wholeHost
			regions[owner] = appendUniqueAccessRegion(regions[owner], selected.region)
			claimed[owner] = append(claimed[owner], route)
		}
	}
	if len(host.Routes) == 0 {
		for key, compilation := range statuses.AccessApplications {
			if !compilation.Accepted {
				continue
			}
			for _, claim := range compilation.claims {
				if claim.listener == base.ListenerName && strings.ToLower(strings.TrimSuffix(claim.hostname, ".")) == normalizedHost && claim.wholeHost {
					owner := key.String()
					wholeHost[owner] = true
					regions[owner] = appendUniqueAccessRegion(regions[owner], claim.region)
				}
			}
		}
	}

	listener := listenerByName(gateway.Listeners, base.ListenerName)
	isPrivate := listener != nil && listener.Exposure == ir.ExposurePrivate
	isWildcardListener := listener == nil || listener.Hostname == "" || isWildcardHostname(listener.Hostname)

	// Partition unclaimed routes against claims from rejected AccessApplications
	// so targeted paths/hosts fail closed (G3) while unrelated routes stay served.
	public := make([]ir.Route, 0, len(unclaimed))
	var rejectedRoutes []ir.Route
	var rejectedRegions []accessRegion
	rejectedWholeHost := false
	if isPrivate && isPrivateHTTPSListener(gateway, base.ListenerName) && len(claimed) == 0 && len(wholeHost) == 0 {
		for _, claim := range rejectedClaims {
			if claim.listener == base.ListenerName && claim.hostname == normalizedHost {
				rejectedWholeHost = true
				break
			}
		}
	} else {
		for _, route := range unclaimed {
			denied, wholeHostClaim, regionsForRoute := partitionRejectedRoute(route, base.ListenerName, normalizedHost, rejectedClaims)
			for _, region := range regionsForRoute {
				rejectedRegions = appendUniqueAccessRegion(rejectedRegions, region)
			}
			if wholeHostClaim {
				rejectedWholeHost = true
			}
			if denied {
				rejectedRoutes = append(rejectedRoutes, route)
			} else {
				public = append(public, route)
			}
		}
		if len(host.Routes) == 0 && len(claimed) == 0 && len(wholeHost) == 0 {
			for _, claim := range rejectedClaims {
				if claim.listener == base.ListenerName && claim.hostname == normalizedHost && claim.wholeHost {
					rejectedWholeHost = true
					rejectedRegions = appendUniqueAccessRegion(rejectedRegions, claim.region)
				}
			}
		}
	}

	exposure := v1alpha1.ExposurePublic
	if isPrivate {
		exposure = v1alpha1.ExposurePrivate
	}

	recordDroppedRoute := func(route ir.Route, message string) {
		key := types.NamespacedName{Namespace: route.Source.Namespace, Name: route.Source.Name}
		dropped[key] = append(dropped[key], routeRuleLabel(route)+" "+message)
		remaining[key]--
		if droppedOnListener != nil {
			if droppedOnListener[base.ListenerName] == nil {
				droppedOnListener[base.ListenerName] = make(map[types.NamespacedName]struct{})
			}
			droppedOnListener[base.ListenerName][key] = struct{}{}
		}
		if remainingByListener != nil && remainingByListener[base.ListenerName] != nil {
			remainingByListener[base.ListenerName][key]--
		}
	}

	if len(claimed) == 0 && len(wholeHost) == 0 && len(rejectedRoutes) == 0 && !rejectedWholeHost && len(rejectedRegions) == 0 {
		base.StripAccessHeaders = base.Guard == ir.GuardUnprotected
		if base.Guard == ir.GuardUnprotected && in.CloudflareAccount != nil && !gateway.ConformanceMode {
			filteredRoutes, allowedCount, drops := partitionCrossNamespaceUnprotectedRoutes(in, gateway.Key.Namespace, host.Hostname, exposure, host.Routes)
			if len(drops) > 0 {
				for _, drop := range drops {
					recordDroppedRoute(drop.route, drop.message)
				}
				if allowedCount > 0 {
					// Keep a single GuardUnprotected ProtectionDomain so non-wildcard
					// Public and Private HTTPS listeners never emit colliding chains;
					// denied cross-namespace routes become in-place direct 403 responses.
					base.StripAccessHeaders = true
					host.Routes = filteredRoutes
					base.VirtualHosts = []ir.VirtualHost{host}
					gateway.Domains = append(gateway.Domains, base)
					return
				}
				blocked := base
				if isPrivate {
					blocked.Name = base.Name + "-blocked-" + accessHostSuffix("blocked", host.Hostname)
					blocked.EnvoyPort = listener.Port
				} else if isWildcardListener {
					blocked.Name = base.Name + "-blocked-" + accessHostSuffix("blocked", host.Hostname)
					blocked.EnvoyPort = publicPorts.takeDomain(base.ListenerName, blocked.Name)
				}
				blocked.Protected = false
				blocked.Access = nil
				blocked.Guard = ir.GuardBlocked
				blocked.StripAccessHeaders = true
				blocked.VirtualHosts = []ir.VirtualHost{{Name: host.Name + "-blocked", Hostname: host.Hostname}}
				gateway.Domains = append(gateway.Domains, blocked)
				return
			}
		}
		if base.StripAccessHeaders {
			routes := slices.Clone(host.Routes)
			for i := range routes {
				routes[i] = sanitizeUnprotectedRoute(routes[i])
			}
			host.Routes = routes
		}
		base.VirtualHosts = []ir.VirtualHost{host}
		gateway.Domains = append(gateway.Domains, base)
		return
	}

	if isPrivate && isPrivateHTTPSListener(gateway, base.ListenerName) && rejectedWholeHost && len(claimed) == 0 && len(wholeHost) == 0 {
		// Fail closed (G3): never fall back to GuardUnprotected when an
		// unsupported per-path or conflicting AccessApplication targeted this host.
		blockedDomain := base
		blockedDomain.Name = base.Name + "-blocked-" + accessHostSuffix("blocked", host.Hostname)
		blockedDomain.EnvoyPort = listener.Port
		blockedDomain.Protected = true
		blockedDomain.Access = nil
		blockedDomain.AccessApplication = ""
		blockedDomain.Guard = ir.GuardBlocked
		blockedDomain.BlockReason = ir.BlockReasonAccessNotReady
		blockedDomain.StripAccessHeaders = false
		blockedDomain.VirtualHosts = []ir.VirtualHost{{Name: host.Name + "-blocked", Hostname: host.Hostname}}
		gateway.Domains = append(gateway.Domains, blockedDomain)
		return
	}

	protectedRegions := make(map[string][]accessRegion)
	for owner, ownerRegions := range regions {
		for _, region := range ownerRegions {
			protectedRegions[owner] = appendUniqueAccessRegion(protectedRegions[owner], region)
		}
	}
	publicDecision := authz.Evaluate(in.CloudflareAccount, namespaceByName(in.Namespaces, gateway.Key.Namespace), authz.Request{
		Hostname: host.Hostname, Exposure: exposure, Unprotected: true,
	})
	keptPublic := make([]ir.Route, 0, len(public))
	publicIngress := make([]ir.PathMatch, 0, len(public))
	for _, route := range public {
		q, err := accessRegionForRoute(route)
		routePublicDecision := publicDecision
		if route.Source.Namespace != "" && route.Source.Namespace != gateway.Key.Namespace && in.CloudflareAccount != nil {
			routePublicDecision = authz.Evaluate(in.CloudflareAccount, namespaceByName(in.Namespaces, route.Source.Namespace), authz.Request{
				Hostname: host.Hostname, Exposure: exposure, Unprotected: true,
			})
		}
		message := ""
		switch {
		case route.Match.Type == ir.PathMatchRegularExpression || err != nil || q.kind != accessRegionExact && q.kind != accessRegionPrefix:
			message = "split hostname: public carve-outs must use Exact or PathPrefix matches"
		case !routePublicDecision.Allowed:
			message = fmt.Sprintf("public carve-out for %s requires unprotected grant: %s", host.Hostname, routePublicDecision.Message)
		default:
			rejectedOverlap := false
			for _, p := range rejectedRegions {
				if accessRegionContains(p, q) || (accessRegionsOverlap(p, q) && !accessRegionContains(q, p)) {
					rejectedOverlap = true
					break
				}
			}
			containers := make([]string, 0)
			hasContainedParent := false
			partialOverlap := false
			bestSpecificity := -1
			for owner, ownerRegions := range protectedRegions {
				for _, p := range ownerRegions {
					if !accessRegionsOverlap(p, q) {
						continue
					}
					if !accessRegionContains(p, q) {
						if !accessRegionContains(q, p) {
							partialOverlap = true
						}
						continue
					}
					hasContainedParent = true
					specificity := accessClaimSpecificity(statuses.AccessApplications[parseNamespacedName(owner)], base.ListenerName, host.Hostname, p)
					if specificity > bestSpecificity {
						bestSpecificity = specificity
						containers = []string{owner}
					} else if specificity == bestSpecificity {
						containers = append(containers, owner)
					}
				}
			}
			containers = uniqueStrings(containers)
			switch {
			case rejectedOverlap || partialOverlap || (hasContainedParent && len(containers) != 1):
				message = "split hostname: use separate hostnames"
			case len(containers) == 1 && q.kind == accessRegionExact:
				message = "split hostname: public carve-outs beneath a protected AccessApplication must use PathPrefix matches because Cloudflare Access Bypass rules match prefixes"
			case len(containers) == 1:
				key := parseNamespacedName(containers[0])
				compiled := statuses.AccessApplications[key]
				compiled.Bypass = appendUniqueBypass(compiled.Bypass, AccessBypass{Hostname: host.Hostname, Path: q.path})
				statuses.AccessApplications[key] = compiled
			}
		}
		if message != "" {
			recordDroppedRoute(route, message)
			continue
		}
		keptPublic = append(keptPublic, sanitizeUnprotectedRoute(route))
		publicIngress = append(publicIngress, accessRegionsToMatches([]accessRegion{q})...)
	}

	if len(keptPublic) > 0 {
		publicDomain := base
		publicDomain.Name = base.Name + "-public"
		switch {
		case isPrivate:
			publicDomain.EnvoyPort = listener.Port
		case isWildcardListener:
			publicDomain.Name += "-" + accessHostSuffix("public", host.Hostname)
			publicDomain.EnvoyPort = publicPorts.takeDomain(base.ListenerName, publicDomain.Name)
		default:
			publicDomain.EnvoyPort = base.EnvoyPort
		}
		publicDomain.Protected = false
		publicDomain.Access = nil
		publicDomain.AccessApplication = ""
		publicDomain.Guard = ir.GuardUnprotected
		publicDomain.StripAccessHeaders = true
		publicDomain.IngressPaths = publicIngress
		publicDomain.VirtualHosts = []ir.VirtualHost{{Name: host.Name + "-public", Hostname: host.Hostname, Routes: keptPublic}}
		gateway.Domains = append(gateway.Domains, publicDomain)
	} else if !publicDecision.Allowed && !accessRegionsCoverWholeHost(protectedRegions) && len(rejectedRoutes) == 0 && !rejectedWholeHost && len(rejectedRegions) == 0 {
		blocked := base
		blocked.Name = base.Name + "-blocked"
		switch {
		case isPrivate:
			blocked.EnvoyPort = listener.Port
		case isWildcardListener:
			blocked.Name += "-" + accessHostSuffix("blocked", host.Hostname)
			blocked.EnvoyPort = publicPorts.takeDomain(base.ListenerName, blocked.Name)
		default:
			blocked.EnvoyPort = base.EnvoyPort
		}
		blocked.Protected = false
		blocked.Access = nil
		blocked.Guard = ir.GuardBlocked
		blocked.StripAccessHeaders = true
		blocked.VirtualHosts = []ir.VirtualHost{{Name: host.Name + "-blocked", Hostname: host.Hostname}}
		gateway.Domains = append(gateway.Domains, blocked)
	}
	if len(rejectedRoutes) > 0 || rejectedWholeHost || len(rejectedRegions) > 0 {
		blockedRejected := base
		blockedRejected.Name = base.Name + "-blocked-" + accessHostSuffix("rejected", host.Hostname)
		if isPrivate {
			blockedRejected.EnvoyPort = listener.Port
		} else {
			blockedRejected.EnvoyPort = publicPorts.takeDomain(base.ListenerName, blockedRejected.Name)
		}
		blockedRejected.Protected = true
		blockedRejected.Access = nil
		blockedRejected.AccessApplication = ""
		blockedRejected.Guard = ir.GuardBlocked
		blockedRejected.BlockReason = ir.BlockReasonAccessNotReady
		blockedRejected.StripAccessHeaders = false
		blockedRejected.IngressPaths = accessRegionsToMatches(rejectedRegions)
		blockedRejected.VirtualHosts = []ir.VirtualHost{{Name: host.Name + "-rejected", Hostname: host.Hostname, Routes: rejectedRoutes}}
		gateway.Domains = append(gateway.Domains, blockedRejected)
	}

	owners := make([]string, 0, len(regions))
	for owner := range regions {
		owners = append(owners, owner)
	}
	slices.Sort(owners)
	for _, owner := range owners {
		key := parseNamespacedName(owner)
		compilation := statuses.AccessApplications[key]
		if !compilation.Accepted {
			continue
		}
		protected := base
		protected.Name = base.Name + "-access-" + strings.ReplaceAll(owner, "/", "-")
		if isPrivate {
			// Private hosts share the listener port and its SNI filter chain,
			// so every host an application claims stays in one route table.
			protected.EnvoyPort = listener.Port
		} else {
			// Each public host gets its own Envoy port, and so its own route
			// table. The name identifies that table in xDS and status, so it
			// must differ per host too.
			protected.Name += "-" + accessHostSuffix(owner, host.Hostname)
			protected.EnvoyPort = publicPorts.takeDomain(base.ListenerName, protected.Name)
		}
		protected.Protected = true
		protected.AccessApplication = owner
		protected.StripAccessHeaders = false
		protected.IngressPaths = accessRegionsToMatches(regions[owner])
		protected.VirtualHosts = []ir.VirtualHost{{Name: host.Name + "-access-" + strings.ReplaceAll(owner, "/", "-"), Hostname: host.Hostname, Routes: claimed[owner]}}
		application := accessApplicationByKey(in.AccessApplications, key)
		mode := v1alpha1.AccessOriginJWTModeRequired
		if application != nil {
			protected.AccessApplicationGeneration = application.Generation
			mode = effectiveOriginJWTMode(application)
		}
		switch mode {
		case v1alpha1.AccessOriginJWTModeDisabled:
			protected.OriginJWTDisabled = true
			protected.Access = nil
			expectedBinding := AccessBindingDigest(protected)
			if cloudflareAccountVerifiedForAccess(in.CloudflareAccount) && accessApplicationReadyForDomain(in, key, host.Hostname, protected.Name, expectedBinding) {
				protected.Guard = ir.GuardForwarding
			} else {
				protected.Guard = ir.GuardBlocked
				protected.BlockReason = ir.BlockReasonAccessNotReady
			}
		default:
			audiences, ready := accessAudiencesForDomain(in, statuses, key, base.ListenerName, host.Hostname, protected.Name)
			if ready && cloudflareAccountVerifiedForAccess(in.CloudflareAccount) {
				protected.Access = &ir.AccessGuard{
					AUDs: audiences, TeamName: in.CloudflareAccount.Status.Verified.TeamName, AuthDomain: in.CloudflareAccount.Status.Verified.AuthDomain,
				}
				if !accessApplicationReadyForDomain(in, key, host.Hostname, protected.Name, AccessBindingDigest(protected)) {
					protected.Access = nil
					protected.Guard = ir.GuardBlocked
					protected.BlockReason = ir.BlockReasonAccessNotReady
				} else {
					if application != nil && application.Spec.Application.OptionsPreflightBypass != nil {
						protected.Access.OptionsPreflightBypass = *application.Spec.Application.OptionsPreflightBypass
					}
					protected.Guard = ir.GuardForwarding
				}
			} else {
				protected.Access = nil
				protected.Guard = ir.GuardBlocked
				protected.BlockReason = ir.BlockReasonAccessNotReady
			}
		}
		gateway.Domains = append(gateway.Domains, protected)
		compilation.DataPlanes = append(compilation.DataPlanes, AccessDataPlane{
			Tunnel: func() string {
				if in.CloudflareTunnel == nil {
					return ""
				}
				return in.CloudflareTunnel.Name
			}(),
			Listener: base.ListenerName, ProtectionDomain: protected.Name, EnvoyPort: protected.EnvoyPort,
		})
		statuses.AccessApplications[key] = compilation
	}
}

// partitionRejectedRoute evaluates route against claims from rejected
// AccessApplications on (listener, normalizedHost). Routes contained in a
// claim (or matching a whole-host / unanalyzable claim) are removed from
// public forwarding (`denied = true`). Broader routes (such as "/") that
// overlap a narrower scoped claim without being contained stay publicly served,
// while returning claim.region so cloudflared and Envoy still return 403 for
// the claimed subpath.
func partitionRejectedRoute(route ir.Route, listener, normalizedHost string, rejectedClaims []accessClaim) (denied, wholeHost bool, regions []accessRegion) {
	routeRegion, routeErr := accessRegionForRoute(route)
	for _, claim := range rejectedClaims {
		if claim.listener != listener || claim.hostname != normalizedHost {
			continue
		}
		if claim.wholeHost {
			denied = true
			wholeHost = true
			regions = appendUniqueAccessRegion(regions, claim.region)
			continue
		}
		if claim.routeName != route.Name {
			continue
		}
		if routeErr != nil || accessRegionContains(claim.region, routeRegion) {
			denied = true
			regions = appendUniqueAccessRegion(regions, claim.region)
			continue
		}
		if accessRegionsOverlap(routeRegion, claim.region) {
			regions = appendUniqueAccessRegion(regions, claim.region)
		}
	}
	return denied, wholeHost, regions
}

// injectAccessDeniedRoutesToVHost mirrors path-scoped protection paths into a
// VirtualHost so Envoy path normalization cannot bypass edge routing into a
// broader domain.
func injectAccessDeniedRoutesToVHost(domainName string, vhost *ir.VirtualHost, blockedMatches []ir.PathMatch) {
	if vhost == nil || len(blockedMatches) == 0 {
		return
	}
	seen := make(map[ir.PathMatch]struct{}, len(blockedMatches))
	usedNames := make(map[string]struct{}, len(vhost.Routes))
	for _, r := range vhost.Routes {
		usedNames[r.Name] = struct{}{}
		if r.AccessDenied {
			seen[r.Match] = struct{}{}
		}
	}
	denied := make([]ir.Route, 0, len(blockedMatches))
	nextSuffix := 0
	for _, match := range blockedMatches {
		if _, exists := seen[match]; exists {
			continue
		}
		seen[match] = struct{}{}
		var name string
		for {
			candidate := fmt.Sprintf("%s-access-denied-%d", domainName, nextSuffix)
			nextSuffix++
			if _, taken := usedNames[candidate]; !taken {
				usedNames[candidate] = struct{}{}
				name = candidate
				break
			}
		}
		denied = append(denied, ir.Route{
			Name:         name,
			Match:        match,
			AccessDenied: true,
		})
	}
	if len(denied) == 0 {
		return
	}
	// Preserve existing Gateway API route precedence (hostname > path > header/method/timestamp)
	// while inserting each denied route immediately ahead of the first existing route
	// that overlaps its claimed path and is no more specific than it.
	vhost.Routes = ir.InsertAccessDeniedRoutes(vhost.Routes, denied)
}

// accessHostSuffix distinguishes one application's per-host protection
// domains on a public listener. It hashes the owner as well as the host
// because the owner's "namespace-name" spelling alone is ambiguous.
func accessHostSuffix(owner, hostname string) string {
	sum := sha256.Sum256([]byte(owner + "\x00" + strings.ToLower(hostname)))
	return hex.EncodeToString(sum[:4])
}

func isPrivateHTTPSListener(gateway *ir.Gateway, listenerName string) bool {
	if gateway == nil {
		return false
	}
	listener := listenerByName(gateway.Listeners, listenerName)
	return listener != nil && listener.Exposure == ir.ExposurePrivate && listener.Protocol == "HTTPS"
}

type privateHostKey struct {
	listener string
	hostname string
}

// validatePrivateHTTPSAccessClaims enforces Decision D1 (Option A): on a
// Private HTTPS listener, every host on the listener shares one TLS filter
// chain, so a single hostname cannot split into per-path Access or multiple
// guards. Whole-host claims on distinct hostnames remain permitted.
func validatePrivateHTTPSAccessClaims(gateway *ir.Gateway, claims []accessClaim, scoped bool) *AccessApplicationCompilation {
	if gateway == nil || len(claims) == 0 {
		return nil
	}
	totalRoutes := make(map[privateHostKey]int)
	for _, domain := range gateway.Domains {
		if !isPrivateHTTPSListener(gateway, domain.ListenerName) {
			continue
		}
		for _, virtualHost := range domain.VirtualHosts {
			host := strings.ToLower(strings.TrimSuffix(virtualHost.Hostname, "."))
			if host == "" || isWildcardHostname(host) {
				continue
			}
			totalRoutes[privateHostKey{listener: domain.ListenerName, hostname: host}] += len(virtualHost.Routes)
		}
	}

	wholeHostCovered := make(map[privateHostKey]bool)
	claimedRoutes := make(map[privateHostKey]map[string]struct{})
	for _, claim := range claims {
		if !isPrivateHTTPSListener(gateway, claim.listener) {
			continue
		}
		if scoped {
			failure := accessFailure("Invalid", fmt.Sprintf("Private HTTPS listener %q does not support per-path Access (pathScope) on hostname %s; use separate hostnames", claim.listener, claim.hostname))
			return &failure
		}
		key := privateHostKey{listener: claim.listener, hostname: claim.hostname}
		if claim.wholeHost || (claim.region.kind == accessRegionPrefix && claim.region.path == "/") {
			wholeHostCovered[key] = true
		}
		if claimedRoutes[key] == nil {
			claimedRoutes[key] = make(map[string]struct{})
		}
		if claim.routeName != "" {
			claimedRoutes[key][claim.routeName] = struct{}{}
		}
	}
	for key, routes := range claimedRoutes {
		if !wholeHostCovered[key] || len(routes) < totalRoutes[key] {
			failure := accessFailure("Invalid", fmt.Sprintf("Private HTTPS listener %q does not support per-path Access on hostname %s; use separate hostnames", key.listener, key.hostname))
			return &failure
		}
	}
	return nil
}

func legacyVerifiedAccountUnchanged(account *v1alpha1.CloudflareAccount) bool {
	if account == nil || account.Status.Verified.AccountID != "" ||
		account.Status.Verified.TeamName == "" || account.Status.Verified.AuthDomain == "" {
		return false
	}
	if account.Generation > 0 {
		for i := range account.Status.Conditions {
			if account.Status.Conditions[i].Type == v1alpha1.CloudflareAccountConditionAccepted {
				return account.Status.Conditions[i].ObservedGeneration == account.Generation
			}
		}
		return false
	}
	return true
}

func cloudflareAccountVerifiedForAccess(account *v1alpha1.CloudflareAccount) bool {
	if account == nil || account.Status.Verified.TeamName == "" || account.Status.Verified.AuthDomain == "" {
		return false
	}
	if account.Status.Verified.AccountID != "" {
		return account.Status.Verified.AccountID == account.Spec.AccountID
	}
	return legacyVerifiedAccountUnchanged(account)
}

// AccessBindingDigest returns a non-secret v2 binding identity string:
// v2:<mode>:<appHash16>:<tenantHash16>:<sorted-sha256(aud)[:12]-csv>
// Non-security attributes such as OptionsPreflightBypass are intentionally
// excluded so toggling them never forces a false 403 transition.
func AccessBindingDigest(domain ir.ProtectionDomain) string {
	appSum := sha256.Sum256([]byte(domain.AccessApplication))
	appHash := fmt.Sprintf("%x", appSum[:8])
	if domain.Access == nil {
		if domain.OriginJWTDisabled {
			return fmt.Sprintf("v2:disabled:%s:-:", appHash)
		}
		if domain.AccessBinding != "" {
			return domain.AccessBinding
		}
		return ""
	}
	mode := "required"
	if domain.OriginJWTDisabled {
		mode = "disabled"
	}
	tenantSum := sha256.Sum256([]byte(domain.Access.AuthDomain + "\x00" + domain.Access.TeamName))
	tenantHash := fmt.Sprintf("%x", tenantSum[:8])
	if domain.OriginJWTDisabled {
		return fmt.Sprintf("v2:disabled:%s:-:", appHash)
	}
	canonicalAUDs := domain.Access.CanonicalAUDs()
	audHashes := make([]string, 0, len(canonicalAUDs))
	seen := make(map[string]struct{}, len(canonicalAUDs))
	for _, aud := range canonicalAUDs {
		sum := sha256.Sum256([]byte(aud))
		h := fmt.Sprintf("%x", sum[:6])
		if _, exists := seen[h]; !exists {
			seen[h] = struct{}{}
			audHashes = append(audHashes, h)
		}
	}
	slices.Sort(audHashes)
	return fmt.Sprintf("v2:%s:%s:%s:%s", mode, appHash, tenantHash, strings.Join(audHashes, ","))
}

func accessHandoffMatchesAccount(in Inputs, applicationKey types.NamespacedName, handoff AUDSecret) bool {
	return accessHandoffMatchesAccountForDomain(in, applicationKey, handoff, "", "", "")
}

func accessHandoffMatchesAccountForDomain(in Inputs, applicationKey types.NamespacedName, handoff AUDSecret, hostname, protectionDomain, expectedBinding string) bool {
	if !handoff.Ready || handoff.ApplicationID == "" || in.CloudflareAccount == nil {
		return false
	}
	accountID := in.CloudflareAccount.Spec.AccountID
	if handoff.AccountID != "" && accountID != "" && handoff.AccountID != accountID {
		return false
	}
	if in.CloudflareTunnel != nil && in.CloudflareTunnel.Status.AccountID != "" && accountID != "" &&
		in.CloudflareTunnel.Status.AccountID != accountID {
		return false
	}
	accountOutage := conditionFalse(in.CloudflareAccount.Status.Conditions, v1alpha1.CloudflareAccountConditionAccepted) ||
		conditionFalse(in.CloudflareAccount.Status.Conditions, v1alpha1.CloudflareAccountConditionCredentialsValid) ||
		organizationObservationOutage(in.CloudflareAccount)
	if accountOutage {
		if accountID == "" || handoff.AccountID != accountID {
			return false
		}
		if in.CloudflareTunnel != nil && in.CloudflareTunnel.Status.AccountID != accountID {
			return false
		}
	}
	// A candidate-only handoff that has neither been committed nor applied to
	// this application's forwarding state cannot be admitted for the first
	// time while the organization cannot be observed: during an outage, or
	// while Access controllers are disabled and nothing can re-verify it.
	// Committed handoffs, legacy handoffs without a candidate, and candidates
	// already forwarding for this exact generation retain LKG.
	if (accountOutage || organizationControllersDisabled(in.CloudflareAccount)) &&
		handoff.Committed == nil && handoff.Candidate != nil &&
		!tunnelHasAppliedForwardingForCandidate(in, applicationKey, handoff.Candidate, hostname, protectionDomain, expectedBinding) {
		return false
	}
	return true
}

// tunnelHasAppliedForwardingForCandidate reports whether the tunnel status
// proves that this application's live spec, candidate generation, and exact
// canonical binding were applied as a forwarding Access guard for the
// requested hostname and protection domain at the tunnel's current applied
// config version.
func tunnelHasAppliedForwardingForCandidate(in Inputs, applicationKey types.NamespacedName, candidate *CommittedAccessHandoff, hostname, protectionDomain, expectedBinding string) bool {
	tunnel := in.CloudflareTunnel
	if tunnel == nil || candidate == nil || tunnel.Status.ConfigVersion.Applied <= 0 {
		return false
	}
	if app := accessApplicationByKey(in.AccessApplications, applicationKey); app != nil &&
		candidate.Generation > 0 && app.Generation > 0 && app.Generation != candidate.Generation {
		return false
	}
	key := applicationKey.String()
	wantHost := ir.NormalizeHostname(hostname)
	for i := range tunnel.Status.Hostnames {
		entry := &tunnel.Status.Hostnames[i]
		if wantHost != "" && ir.NormalizeHostname(entry.Hostname) != wantHost {
			continue
		}
		if protectionDomain != "" && entry.ProtectionDomain != protectionDomain {
			continue
		}
		if expectedBinding != "" && entry.AccessBinding != expectedBinding {
			continue
		}
		if entry.AccessApplication == key &&
			entry.Guard == v1alpha1.HostnameGuardForwarding &&
			entry.AppliedVersion == tunnel.Status.ConfigVersion.Applied &&
			entry.AccessBinding != "" &&
			(candidate.Generation <= 0 || entry.AccessApplicationGeneration == candidate.Generation) {
			return true
		}
	}
	return false
}

func accessApplicationReadyForDomain(in Inputs, applicationKey types.NamespacedName, hostname, protectionDomain, expectedBinding string) bool {
	return accessHandoffMatchesAccountForDomain(in, applicationKey, in.AUDSecrets[applicationKey], hostname, protectionDomain, expectedBinding)
}

func accessAudiencesForDomain(in Inputs, statuses *Statuses, applicationKey types.NamespacedName, listener, hostname, protectionDomain string) ([]string, bool) {
	application := accessApplicationByKey(in.AccessApplications, applicationKey)
	if application == nil || effectiveOriginJWTAudienceScope(application) == v1alpha1.AccessOriginJWTAudienceScopeApplication {
		handoff := in.AUDSecrets[applicationKey]
		if !accessApplicationReadyForDomain(in, applicationKey, hostname, protectionDomain, "") || handoff.AUD == "" {
			return nil, false
		}
		return []string{handoff.AUD}, true
	}
	ownHandoff := in.AUDSecrets[applicationKey]
	if !accessApplicationReadyForDomain(in, applicationKey, hostname, protectionDomain, "") || ownHandoff.AUD == "" {
		return nil, false
	}
	audiences := []string{ownHandoff.AUD}
	outageOrDisabled := in.CloudflareAccount != nil &&
		(conditionFalse(in.CloudflareAccount.Status.Conditions, v1alpha1.CloudflareAccountConditionAccepted) ||
			conditionFalse(in.CloudflareAccount.Status.Conditions, v1alpha1.CloudflareAccountConditionCredentialsValid) ||
			organizationObservationOutage(in.CloudflareAccount) ||
			organizationControllersDisabled(in.CloudflareAccount))
	for key, compilation := range statuses.AccessApplications {
		if !compilation.Accepted || !compilationClaimsHostname(compilation, listener, hostname) {
			continue
		}
		handoff := in.AUDSecrets[key]
		if !accessApplicationReadyForDomain(in, key, hostname, "", "") || handoff.AUD == "" {
			continue
		}
		if key != applicationKey && outageOrDisabled && handoff.Committed == nil && handoff.Candidate != nil &&
			!tunnelAppliedBindingIncludesAUD(in.CloudflareTunnel, applicationKey, hostname, protectionDomain, handoff.AUD) {
			continue
		}
		audiences = append(audiences, handoff.AUD)
	}
	slices.Sort(audiences)
	audiences = slices.Compact(audiences)
	return audiences, len(audiences) > 0
}

// tunnelAppliedBindingIncludesAUD reports whether the owner's applied
// forwarding binding for (applicationKey, hostname, protectionDomain) already
// contains the given AUD hash at the tunnel's current applied config version.
func tunnelAppliedBindingIncludesAUD(tunnel *v1alpha1.CloudflareTunnel, ownerKey types.NamespacedName, hostname, protectionDomain, aud string) bool {
	if tunnel == nil || tunnel.Status.ConfigVersion.Applied <= 0 || aud == "" {
		return false
	}
	sum := sha256.Sum256([]byte(aud))
	audHash := fmt.Sprintf("%x", sum[:6])
	owner := ownerKey.String()
	wantHost := ir.NormalizeHostname(hostname)
	for i := range tunnel.Status.Hostnames {
		entry := &tunnel.Status.Hostnames[i]
		if entry.AccessApplication != owner ||
			entry.Guard != v1alpha1.HostnameGuardForwarding ||
			entry.AppliedVersion != tunnel.Status.ConfigVersion.Applied ||
			ir.NormalizeHostname(entry.Hostname) != wantHost ||
			(protectionDomain != "" && entry.ProtectionDomain != protectionDomain) {
			continue
		}
		parts := strings.SplitN(entry.AccessBinding, ":", 5)
		if len(parts) == 5 && slices.Contains(strings.Split(parts[4], ","), audHash) {
			return true
		}
	}
	return false
}

func claimCoveredByAccepted(acceptedClaims map[string][]accessClaim, gateway *ir.Gateway, claim accessClaim) bool {
	normalizedHost := strings.ToLower(strings.TrimSuffix(claim.hostname, "."))
	for _, key := range []string{claim.hostname, normalizedHost} {
		for _, existing := range acceptedClaims[key] {
			if existing.listener != claim.listener {
				continue
			}
			routeOwned := existing.wholeHost || (!claim.wholeHost && existing.routeName != "" && existing.routeName == claim.routeName)
			if isPrivateHTTPSListener(gateway, claim.listener) {
				if routeOwned {
					return true
				}
				continue
			}
			if routeOwned && accessRegionContains(existing.region, claim.region) {
				return true
			}
		}
		if normalizedHost == claim.hostname {
			break
		}
	}
	return false
}

func compilationClaimsHostname(compilation AccessApplicationCompilation, listener, hostname string) bool {
	normalizedHost := strings.ToLower(strings.TrimSuffix(hostname, "."))
	for _, claim := range compilation.claims {
		if claim.listener == listener && strings.ToLower(strings.TrimSuffix(claim.hostname, ".")) == normalizedHost {
			return true
		}
	}
	return false
}

func sanitizeUnprotectedRoute(route ir.Route) ir.Route {
	route.Filters.RequestHeaders = sanitizeAccessHeaderModifier(route.Filters.RequestHeaders)
	route.Backends = slices.Clone(route.Backends)
	for index := range route.Backends {
		route.Backends[index].Filters.RequestHeaders = sanitizeAccessHeaderModifier(route.Backends[index].Filters.RequestHeaders)
	}
	return route
}

func sanitizeAccessHeaderModifier(modifier *ir.HeaderModifier) *ir.HeaderModifier {
	if modifier == nil {
		return nil
	}
	out := &ir.HeaderModifier{Remove: slices.Clone(modifier.Remove)}
	for _, value := range modifier.Set {
		if !ir.IsAccessHeader(value.Name) {
			out.Set = append(out.Set, value)
		}
	}
	for _, value := range modifier.Add {
		if !ir.IsAccessHeader(value.Name) {
			out.Add = append(out.Add, value)
		}
	}
	for _, header := range ir.ReservedAccessHeaders {
		present := false
		for _, removed := range out.Remove {
			if strings.EqualFold(removed, header) {
				present = true
				break
			}
		}
		if !present {
			out.Remove = append(out.Remove, header)
		}
	}
	slices.Sort(out.Remove)
	return out
}

func markPublicDomainsForHeaderStripping(gateway *ir.Gateway) {
	if gateway == nil || gateway.ConformanceMode {
		return
	}
	for index := range gateway.Domains {
		domain := &gateway.Domains[index]
		if domain.Protected || domain.Guard != ir.GuardUnprotected {
			continue
		}
		domain.StripAccessHeaders = true
		for hostIndex := range domain.VirtualHosts {
			for routeIndex := range domain.VirtualHosts[hostIndex].Routes {
				domain.VirtualHosts[hostIndex].Routes[routeIndex] = sanitizeUnprotectedRoute(domain.VirtualHosts[hostIndex].Routes[routeIndex])
			}
		}
	}
}

func applyAccessRouteDrops(statuses *Statuses, in Inputs, dropped map[types.NamespacedName][]string, remaining map[types.NamespacedName]int, now metav1.Time) {
	for key, messages := range dropped {
		routeStatus, exists := statuses.HTTPRoutes[key]
		if !exists {
			continue
		}
		generation := int64(0)
		for index := range in.HTTPRoutes {
			if in.HTTPRoutes[index].Namespace == key.Namespace && in.HTTPRoutes[index].Name == key.Name {
				generation = in.HTTPRoutes[index].Generation
				break
			}
		}
		for index := range routeStatus.Parents {
			parent := &routeStatus.Parents[index]
			if parent.ControllerName != ControllerName {
				continue
			}
			if remaining[key] <= 0 {
				parent.Conditions = gatewaystatus.SetCondition(parent.Conditions, now, gatewaystatus.NewCondition(
					string(gatewayv1.RouteConditionAccepted), metav1.ConditionFalse, string(gatewayv1.RouteReasonUnsupportedValue), "all Route rules were dropped", generation, now,
				))
			}
			parent.Conditions = gatewaystatus.SetCondition(parent.Conditions, now, gatewaystatus.NewCondition(
				string(gatewayv1.RouteConditionPartiallyInvalid), metav1.ConditionTrue, string(gatewayv1.RouteReasonUnsupportedValue), "Dropped Rule: "+strings.Join(uniqueStrings(messages), "; "), generation, now,
			))
		}
		statuses.HTTPRoutes[key] = routeStatus
	}
}

func accessRegionForRoute(route ir.Route) (accessRegion, error) {
	if route.Match.Type == ir.PathMatchRegularExpression || !route.Source.PathExplicit && (route.Method != nil || len(route.Headers) > 0 || len(route.Query) > 0) {
		return accessRegion{kind: accessRegionPrefix, path: "/"}, nil
	}
	preserveTrailing := route.Match.Type == ir.PathMatchExact
	normalized, err := normalizeAccessPath(route.Match.Value, preserveTrailing)
	if err != nil {
		return accessRegion{}, fmt.Errorf("normalize route %s path: %w", route.Name, err)
	}
	if route.Match.Type == ir.PathMatchExact {
		return accessRegion{kind: accessRegionExact, path: normalized}, nil
	}
	if route.Match.Type == ir.PathMatchPathPrefix {
		return accessRegion{kind: accessRegionPrefix, path: normalized}, nil
	}
	return accessRegion{}, fmt.Errorf("route %s uses unsupported access path match %q", route.Name, route.Match.Type)
}

// decodePercentDots normalizes percent-encoded dot segments (%2e / %2E) so
// path traversal like /public/%2e%2e/admin is canonicalized without mutating
// unrelated percent-escapes such as %20 or %2F.
func decodePercentDots(value string) string {
	var b strings.Builder
	for i := 0; i < len(value); i++ {
		if value[i] == '%' && i+2 < len(value) && value[i+1] == '2' && (value[i+2] == 'e' || value[i+2] == 'E') {
			b.WriteByte('.')
			i += 2
			continue
		}
		b.WriteByte(value[i])
	}
	return b.String()
}

func normalizeAccessPath(value string, preserveTrailingSlash bool) (string, error) {
	if value == "" {
		return "/", nil
	}
	decoded := decodePercentDots(value)
	if !strings.HasPrefix(decoded, "/") {
		decoded = "/" + decoded
	}
	hasTrailingSlash := strings.HasSuffix(decoded, "/")

	normalized := pathpkg.Clean(decoded)
	if normalized == "." || normalized == "" {
		return "/", nil
	}
	if preserveTrailingSlash && hasTrailingSlash && normalized != "/" {
		normalized += "/"
	}
	return normalized, nil
}
func accessClaimSpecificity(compilation AccessApplicationCompilation, listener, hostname string, region accessRegion) int {
	best := -1
	for _, claim := range compilation.claims {
		if claim.listener == listener && claim.hostname == hostname && claim.region == region && claim.specificity > best {
			best = claim.specificity
		}
	}
	return best
}

func (r accessRegion) toIRPathMatch() ir.PathMatch {
	if r.kind == accessRegionExact {
		return ir.PathMatch{Type: ir.PathMatchExact, Value: r.path}
	}
	return ir.PathMatch{Type: ir.PathMatchPathPrefix, Value: r.path}
}

func accessRegionsOverlap(left, right accessRegion) bool {
	return left.toIRPathMatch().Overlaps(right.toIRPathMatch())
}

func accessRegionContains(container, candidate accessRegion) bool {
	return container.toIRPathMatch().Contains(candidate.toIRPathMatch())
}

func accessRegionsCoverWholeHost(regions map[string][]accessRegion) bool {
	for _, ownerRegions := range regions {
		for _, region := range ownerRegions {
			if region.kind == accessRegionPrefix && region.path == "/" {
				return true
			}
		}
	}
	return false
}

func appendAccessDestination(result *AccessApplicationCompilation, seen map[string]struct{}, in Inputs, gateway *ir.Gateway, listenerName, hostname string, region accessRegion) error {
	hostname = strings.ToLower(strings.TrimSuffix(hostname, "."))
	if listener := listenerByName(gateway.Listeners, listenerName); listener != nil && listener.Exposure == ir.ExposurePrivate {
		vnetID := privateListenerVNetID(in, listenerName)
		if vnetID == "" {
			return fmt.Errorf("private listener %q has no ready VirtualNetwork", listenerName)
		}
		protocol := v1alpha1.AccessL4ProtocolTCP
		appendCompiledDestination(result, seen, AccessDestination{
			Type: v1alpha1.AccessApplicationDestinationPrivate, Hostname: hostname, PortRange: fmt.Sprint(listener.Port),
			L4Protocol: &protocol, VNetID: vnetID,
		})
		return nil
	}
	uri := hostname
	if region.path != "" && region.path != "/" {
		uri += region.path
	}
	appendCompiledDestination(result, seen, AccessDestination{Type: v1alpha1.AccessApplicationDestinationPublic, URI: uri})
	return nil
}
func appendCompiledDestination(result *AccessApplicationCompilation, seen map[string]struct{}, destination AccessDestination) {
	key := accessDestinationKey(destination)
	if _, exists := seen[key]; exists {
		return
	}
	seen[key] = struct{}{}
	result.Destinations = append(result.Destinations, destination)
}

func accessDestinationKey(destination AccessDestination) string {
	protocol := ""
	if destination.L4Protocol != nil {
		protocol = string(*destination.L4Protocol)
	}
	return strings.Join([]string{
		string(destination.Type), destination.URI, destination.Hostname, destination.CIDR, destination.PortRange,
		protocol, destination.VNetID, destination.MCPServerID, destination.WorkerID,
	}, "\x00")
}
func appendAccessClaim(result *AccessApplicationCompilation, seen map[string]struct{}, claim accessClaim) {
	claim.hostname = strings.ToLower(strings.TrimSuffix(claim.hostname, "."))
	key := strings.Join([]string{claim.listener, claim.hostname, claim.routeName, claim.region.kind, claim.region.path, fmt.Sprint(claim.wholeHost), fmt.Sprint(claim.shadow)}, "\x00")
	if _, exists := seen[key]; exists {
		return
	}
	seen[key] = struct{}{}
	result.claims = append(result.claims, claim)
}

func appendAccessAncestor(result *AccessApplicationCompilation, seen map[string]struct{}, ancestor AccessAncestor) {
	key := strings.Join([]string{ancestor.Group, ancestor.Kind, ancestor.Namespace, ancestor.Name}, "\x00")
	if _, exists := seen[key]; exists {
		return
	}
	seen[key] = struct{}{}
	result.Ancestors = append(result.Ancestors, ancestor)
}

func appendUniqueAccessRegion(regions []accessRegion, candidate accessRegion) []accessRegion {
	for _, region := range regions {
		if region == candidate {
			return regions
		}
	}
	return append(regions, candidate)
}

func appendUniqueBypass(values []AccessBypass, candidate AccessBypass) []AccessBypass {
	for _, value := range values {
		if value == candidate {
			return values
		}
	}
	return append(values, candidate)
}

func rejectedAccessCompilation(compilation AccessApplicationCompilation, reason, message string) AccessApplicationCompilation {
	compilation.Accepted = false
	compilation.Reason = reason
	compilation.Message = message
	compilation.claims = nil
	return compilation
}

func accessFailure(reason, message string) AccessApplicationCompilation {
	return AccessApplicationCompilation{Accepted: false, Reason: reason, Message: message}
}

func accessGrantFailure(reason, message string) AccessApplicationCompilation {
	return AccessApplicationCompilation{Accepted: false, Reason: reason, Message: message, GrantDenied: true}
}

// accessLossFailure rejects because a platform target object is gone or
// permanently unusable; TargetLoss carries the structured discriminator.
func accessLossFailure(message string, loss AccessTargetLoss) AccessApplicationCompilation {
	return AccessApplicationCompilation{Accepted: false, Reason: "TargetNotFound", Message: message, TargetLoss: loss}
}

func targetGrantDenialMessage(in Inputs, application *v1alpha1.AccessApplication) string {
	if in.CloudflareAccount == nil || in.Gateway == nil || application == nil {
		return ""
	}
	gwNS := namespaceByName(in.Namespaces, in.Gateway.Namespace)
	checkListener := func(listener gatewayv1.Listener) string {
		if listener.Hostname == nil || *listener.Hostname == "" {
			return ""
		}
		decision := authz.Evaluate(in.CloudflareAccount, gwNS, authz.Request{
			Hostname: string(*listener.Hostname),
			Exposure: listenerExposure(in.CloudflareTunnel, listener.Name),
		})
		if !decision.Allowed {
			return decision.Message
		}
		return ""
	}
	for _, target := range application.Spec.TargetRefs {
		group := string(target.Group)
		if group == "" {
			group = gatewayGroup
		}
		kind := string(target.Kind)
		if kind == "" {
			kind = "Gateway"
		}
		switch {
		case group == gatewayGroup && kind == "Gateway":
			if string(target.Name) != in.Gateway.Name {
				continue
			}
			for _, listener := range in.Gateway.Spec.Listeners {
				if target.SectionName != nil && listener.Name != *target.SectionName {
					continue
				}
				if msg := checkListener(listener); msg != "" {
					return msg
				}
			}
		case group == gatewayGroup && kind == "HTTPRoute":
			for i := range in.HTTPRoutes {
				route := &in.HTTPRoutes[i]
				if route.Namespace != application.Namespace || route.Name != string(target.Name) {
					continue
				}
				for _, parentRef := range route.Spec.ParentRefs {
					if !parentTargetsGateway(parentRef, route.Namespace, in.Gateway) {
						continue
					}
					for _, listener := range in.Gateway.Spec.Listeners {
						if parentRef.SectionName != nil && listener.Name != *parentRef.SectionName {
							continue
						}
						if parentRef.Port != nil && listener.Port != *parentRef.Port {
							continue
						}
						if msg := checkListener(listener); msg != "" {
							return msg
						}
					}
				}
			}
		}
	}
	return ""
}

func targetAttachmentRejected(in Inputs, gateway *ir.Gateway, statuses *Statuses, application *v1alpha1.AccessApplication) bool {
	if gateway == nil || statuses == nil || application == nil {
		return false
	}
	for _, target := range application.Spec.TargetRefs {
		group := string(target.Group)
		if group == "" {
			group = gatewayGroup
		}
		kind := string(target.Kind)
		if kind == "" {
			kind = "Gateway"
		}
		switch {
		case group == gatewayGroup && kind == "Gateway":
			if string(target.Name) != gateway.Key.Name {
				continue
			}
			if gatewayTargetAttachmentRejected(in, gateway, statuses, target.SectionName) {
				return true
			}
		case group == gatewayGroup && kind == "HTTPRoute":
			key := types.NamespacedName{Namespace: application.Namespace, Name: string(target.Name)}
			routeStatus, ok := statuses.HTTPRoutes[key]
			if !ok {
				continue
			}
			for _, parentStatus := range routeStatus.Parents {
				if parentStatus.ControllerName != ControllerName ||
					!parentTargetsGateway(parentStatus.ParentRef, application.Namespace, in.Gateway) {
					continue
				}
				for _, cond := range parentStatus.Conditions {
					if cond.Type == string(gatewayv1.RouteConditionAccepted) &&
						cond.Status == metav1.ConditionFalse {
						return true
					}
				}
			}
		}
	}
	return false
}

func gatewayTargetAttachmentRejected(in Inputs, gateway *ir.Gateway, statuses *Statuses, sectionName *gatewayv1.SectionName) bool {
	var (
		targetPort      *gatewayv1.PortNumber
		targetListeners []gatewayv1.Listener
	)
	if in.Gateway != nil {
		var activeListeners map[string]struct{}
		if gateway != nil {
			activeListeners = make(map[string]struct{}, len(gateway.Listeners))
			for _, listener := range gateway.Listeners {
				activeListeners[listener.Name] = struct{}{}
			}
		}
		for _, listener := range in.Gateway.Spec.Listeners {
			if sectionName != nil && listener.Name != *sectionName {
				continue
			}
			if gateway != nil {
				if _, active := activeListeners[string(listener.Name)]; !active {
					return true
				}
			}
			if sectionName != nil && targetPort == nil {
				port := listener.Port
				targetPort = &port
			}
			targetListeners = append(targetListeners, listener)
		}
	}
	for index := range in.HTTPRoutes {
		route := &in.HTTPRoutes[index]
		routeStatus, ok := statuses.HTTPRoutes[types.NamespacedName{Namespace: route.Namespace, Name: route.Name}]
		if !ok {
			continue
		}
		for _, parentStatus := range routeStatus.Parents {
			if parentStatus.ControllerName != ControllerName ||
				!parentTargetsGateway(parentStatus.ParentRef, route.Namespace, in.Gateway) {
				continue
			}
			if sectionName != nil && parentStatus.ParentRef.SectionName != nil &&
				*parentStatus.ParentRef.SectionName != *sectionName {
				continue
			}
			if targetPort != nil && parentStatus.ParentRef.Port != nil &&
				*parentStatus.ParentRef.Port != *targetPort {
				continue
			}
			if parentStatus.ParentRef.SectionName == nil {
				applicable := false
				for _, listener := range targetListeners {
					if parentStatus.ParentRef.Port != nil && *parentStatus.ParentRef.Port != listener.Port {
						continue
					}
					if len(ComputeHosts(route.Spec.Hostnames, listener.Hostname, nil)) > 0 {
						applicable = true
						break
					}
				}
				if !applicable {
					continue
				}
			}
			for _, cond := range parentStatus.Conditions {
				if cond.Type == string(gatewayv1.RouteConditionAccepted) &&
					cond.Status == metav1.ConditionFalse {
					return true
				}
			}
		}
	}
	return false
}

func accessRegionsToMatches(regions []accessRegion) []ir.PathMatch {
	result := make([]ir.PathMatch, 0, len(regions))
	for _, region := range regions {
		matchType := ir.PathMatchPathPrefix
		if region.kind == accessRegionExact {
			matchType = ir.PathMatchExact
		}
		result = append(result, ir.PathMatch{Type: matchType, Value: region.path})
	}
	return result
}

func effectiveOriginJWTMode(application *v1alpha1.AccessApplication) v1alpha1.AccessOriginJWTMode {
	if application.Spec.OriginJWT.Mode == "" {
		return v1alpha1.AccessOriginJWTModeRequired
	}
	return application.Spec.OriginJWT.Mode
}

func effectiveOriginJWTAudienceScope(application *v1alpha1.AccessApplication) v1alpha1.AccessOriginJWTAudienceScope {
	if application.Spec.OriginJWT.AudienceScope == "" {
		return v1alpha1.AccessOriginJWTAudienceScopeApplication
	}
	return application.Spec.OriginJWT.AudienceScope
}

func accessApplicationByKey(applications []v1alpha1.AccessApplication, key types.NamespacedName) *v1alpha1.AccessApplication {
	for index := range applications {
		if applications[index].Namespace == key.Namespace && applications[index].Name == key.Name {
			return &applications[index]
		}
	}
	return nil
}

func parseNamespacedName(value string) types.NamespacedName {
	namespace, name, _ := strings.Cut(value, "/")
	return types.NamespacedName{Namespace: namespace, Name: name}
}

func routeRuleLabel(route ir.Route) string {
	if route.Source.RuleName != "" {
		return fmt.Sprintf("rule %q", route.Source.RuleName)
	}
	return fmt.Sprintf("rule %d", route.Source.RuleIndex)
}

func uniqueStrings(values []string) []string {
	seen := make(map[string]struct{}, len(values))
	result := make([]string, 0, len(values))
	for _, value := range values {
		if _, exists := seen[value]; exists {
			continue
		}
		seen[value] = struct{}{}
		result = append(result, value)
	}
	return result
}

func sortAccessCompilation(result *AccessApplicationCompilation) {
	result.Destinations = minimizeAccessDestinations(result.Destinations)
	slices.SortFunc(result.Destinations, func(left, right AccessDestination) int {
		return strings.Compare(accessDestinationKey(left), accessDestinationKey(right))
	})
	result.Destinations = compactAccessDestinations(result.Destinations)
	slices.SortFunc(result.DataPlanes, func(left, right AccessDataPlane) int {
		return strings.Compare(strings.Join([]string{left.Tunnel, left.Listener, left.ProtectionDomain, fmt.Sprint(left.EnvoyPort)}, "\x00"), strings.Join([]string{right.Tunnel, right.Listener, right.ProtectionDomain, fmt.Sprint(right.EnvoyPort)}, "\x00"))
	})
	slices.SortFunc(result.Bypass, func(left, right AccessBypass) int {
		return strings.Compare(left.Hostname+"\x00"+left.Path, right.Hostname+"\x00"+right.Path)
	})
	slices.SortFunc(result.Ancestors, func(left, right AccessAncestor) int {
		return strings.Compare(strings.Join([]string{left.Group, left.Kind, left.Namespace, left.Name}, "\x00"), strings.Join([]string{right.Group, right.Kind, right.Namespace, right.Name}, "\x00"))
	})
}

func compactAccessDestinations(values []AccessDestination) []AccessDestination {
	if len(values) < 2 {
		return values
	}
	result := values[:0]
	lastKey := ""
	for index, value := range values {
		key := accessDestinationKey(value)
		if index == 0 || key != lastKey {
			result = append(result, value)
			lastKey = key
		}
	}
	return result
}

func minimizeAccessDestinations(destinations []AccessDestination) []AccessDestination {
	public := make([]AccessDestination, 0, len(destinations))
	result := make([]AccessDestination, 0, len(destinations))
	for _, destination := range destinations {
		if destination.Type == v1alpha1.AccessApplicationDestinationPublic {
			public = append(public, destination)
		} else {
			result = append(result, destination)
		}
	}
	slices.SortFunc(public, func(left, right AccessDestination) int {
		if len(left.URI) != len(right.URI) {
			return len(left.URI) - len(right.URI)
		}
		return strings.Compare(left.URI, right.URI)
	})
	for _, candidate := range public {
		covered := false
		for _, existing := range result {
			if existing.Type == v1alpha1.AccessApplicationDestinationPublic && accessURIContains(existing.URI, candidate.URI) {
				covered = true
				break
			}
		}
		if !covered {
			result = append(result, candidate)
		}
	}
	return result
}

func accessURIContains(container, candidate string) bool {
	containerHost, containerPath, _ := strings.Cut(container, "/")
	candidateHost, candidatePath, _ := strings.Cut(candidate, "/")
	if ir.NormalizeHostname(containerHost) != ir.NormalizeHostname(candidateHost) {
		return false
	}
	containerMatch := ir.PathMatch{Type: ir.PathMatchPathPrefix, Value: "/" + strings.TrimPrefix(containerPath, "/")}
	candidateMatch := ir.PathMatch{Type: ir.PathMatchPathPrefix, Value: "/" + strings.TrimPrefix(candidatePath, "/")}
	return containerMatch.Contains(candidateMatch)
}

func authorizePlatformDestination(in Inputs, namespace string) *AccessApplicationCompilation {
	if in.CloudflareAccount == nil {
		return nil
	}
	ns := namespaceByName(in.Namespaces, namespace)
	if ns == nil {
		return nil
	}
	decision := authz.Evaluate(in.CloudflareAccount, ns, authz.Request{PlatformObject: true})
	if !decision.Allowed {
		failure := accessGrantFailure(decision.Reason, decision.Message)
		return &failure
	}
	return nil
}

type unprotectedRouteDrop struct {
	route   ir.Route
	message string
}

func partitionCrossNamespaceUnprotectedRoutes(
	in Inputs,
	gatewayNamespace string,
	host string,
	exposure v1alpha1.Exposure,
	routes []ir.Route,
) ([]ir.Route, int, []unprotectedRouteDrop) {
	if len(routes) == 0 {
		return nil, 0, nil
	}
	partitioned := make([]ir.Route, 0, len(routes))
	allowedCount := 0
	var drops []unprotectedRouteDrop
	for _, route := range routes {
		if route.Source.Namespace == "" || route.Source.Namespace == gatewayNamespace {
			partitioned = append(partitioned, sanitizeUnprotectedRoute(route))
			allowedCount++
			continue
		}
		decision := authz.Evaluate(in.CloudflareAccount, namespaceByName(in.Namespaces, route.Source.Namespace), authz.Request{
			Hostname:    host,
			Exposure:    exposure,
			Unprotected: true,
		})
		if decision.Allowed {
			partitioned = append(partitioned, sanitizeUnprotectedRoute(route))
			allowedCount++
			continue
		}
		drops = append(drops, unprotectedRouteDrop{
			route:   route,
			message: fmt.Sprintf("public carve-out for %s requires unprotected grant: %s", host, decision.Message),
		})
		partitioned = append(partitioned, ir.Route{
			Name:         route.Name,
			Source:       route.Source,
			Match:        route.Match,
			Headers:      route.Headers,
			Query:        route.Query,
			Method:       route.Method,
			AccessDenied: true,
		})
	}
	return partitioned, allowedCount, drops
}

// organizationObservationOutage reports whether the CloudflareAccount's
// independent Zero Trust organization probe marks the organization unusable:
// False, Unknown for any reason other than ControllersDisabled, or a True
// observation left over from an earlier account generation. An absent
// condition (legacy status) is not an outage.
func organizationObservationOutage(account *v1alpha1.CloudflareAccount) bool {
	condition := organizationObservedCondition(account)
	if condition == nil {
		return false
	}
	switch condition.Status {
	case metav1.ConditionFalse:
		return true
	case metav1.ConditionUnknown:
		return condition.Reason != organizationReasonControllersDisabled
	case metav1.ConditionTrue:
		return account.Generation > 0 && condition.ObservedGeneration != account.Generation
	}
	return false
}

// organizationControllersDisabled reports whether the organization probe is
// not running because Access controllers are disabled.
func organizationControllersDisabled(account *v1alpha1.CloudflareAccount) bool {
	condition := organizationObservedCondition(account)
	return condition != nil && condition.Status == metav1.ConditionUnknown &&
		condition.Reason == organizationReasonControllersDisabled
}

const organizationReasonControllersDisabled = "ControllersDisabled"

func organizationObservedCondition(account *v1alpha1.CloudflareAccount) *metav1.Condition {
	if account == nil {
		return nil
	}
	for i := range account.Status.Conditions {
		if account.Status.Conditions[i].Type == v1alpha1.CloudflareAccountConditionOrganizationObserved {
			return &account.Status.Conditions[i]
		}
	}
	return nil
}
