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
	"net/url"
	pathpkg "path"
	"slices"
	"strconv"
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

// AUDSecret is the non-public handoff from the AccessApplication controller to
// the Gateway translator. Its values must never be copied to status or events.
type AUDSecret struct {
	AUD           string
	ApplicationID string
	Ready         bool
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

	claims []accessClaim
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
		return accessFailure("RefNotPermitted", "AccessApplication targets must be in the Gateway namespace")
	}
	if in.CloudflareAccount != nil && application.Spec.AccountRef.Name != in.CloudflareAccount.Name {
		return accessFailure("RefNotPermitted", fmt.Sprintf("AccessApplication accountRef %q does not match Gateway account %q", application.Spec.AccountRef.Name, in.CloudflareAccount.Name))
	}
	if effectiveOriginJWTMode(application) == v1alpha1.AccessOriginJWTModeDisabled {
		namespace := namespaceByName(in.Namespaces, application.Namespace)
		if namespace == nil || namespace.Labels[allowOriginJWTDisableLabel] != "true" {
			return accessFailure("RefNotPermitted", "originJWT Disabled requires namespace label flareway.bhyoo.com/allow-origin-jwt-disable=true")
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
				private := isPrivateListener(gateway, domain.ListenerName)
				for _, virtualHost := range domain.VirtualHosts {
					if virtualHost.Hostname == "" || isWildcardHostname(virtualHost.Hostname) {
						continue
					}
					if private && scoped {
						return accessFailure("Invalid", "pathScope is not supported on Private listeners")
					}
					matched = true
					if err := appendAccessDestination(&result, seenDestination, in, gateway, domain.ListenerName, virtualHost.Hostname, region); err != nil {
						return accessFailure("TargetNotFound", err.Error())
					}
					if len(virtualHost.Routes) == 0 {
						appendAccessClaim(&result, seenClaim, accessClaim{listener: domain.ListenerName, hostname: virtualHost.Hostname, region: region, wholeHost: wholeHost, shadow: scoped, specificity: specificity})
					}
					for _, route := range virtualHost.Routes {
						appendAccessClaim(&result, seenClaim, accessClaim{listener: domain.ListenerName, hostname: virtualHost.Hostname, routeName: route.Name, region: region, wholeHost: wholeHost, shadow: scoped, specificity: specificity})
					}
				}
			}
			if matched {
				appendAccessAncestor(&result, seenAncestor, AccessAncestor{Group: gatewayGroup, Kind: "Gateway", Namespace: gateway.Key.Namespace, Name: gateway.Key.Name})
			}
		case group == gatewayGroup && kind == "HTTPRoute":
			matched := false
			for _, domain := range gateway.Domains {
				private := isPrivateListener(gateway, domain.ListenerName)
				for _, virtualHost := range domain.VirtualHosts {
					for _, route := range virtualHost.Routes {
						if route.Source.Namespace != application.Namespace || route.Source.Name != string(target.Name) {
							continue
						}
						if target.SectionName != nil && route.Source.RuleName != string(*target.SectionName) {
							continue
						}
						if private && scoped {
							return accessFailure("Invalid", "pathScope is not supported on Private listeners")
						}
						if private && target.SectionName != nil {
							return accessFailure("Invalid", "per-rule HTTPRoute targetRefs are not supported on Private listeners")
						}
						matched = true
						region := accessRegion{kind: accessRegionPrefix, path: "/"}
						wholeHost := private
						specificity := 20
						if target.SectionName != nil {
							specificity = 25
						}
						if !private {
							var routeErr error
							region, routeErr = accessRegionForRoute(route)
							if routeErr != nil {
								return accessFailure("Invalid", routeErr.Error())
							}
							if scoped {
								region = pathScope
								specificity += 5
							}
						}
						if err := appendAccessDestination(&result, seenDestination, in, gateway, domain.ListenerName, virtualHost.Hostname, region); err != nil {
							return accessFailure("TargetNotFound", err.Error())
						}
						appendAccessClaim(&result, seenClaim, accessClaim{listener: domain.ListenerName, hostname: virtualHost.Hostname, routeName: route.Name, region: region, wholeHost: wholeHost, shadow: scoped && !private, specificity: specificity})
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
	if err := validatePrivateHostClaimCoverage(gateway, result.claims); err != nil {
		return accessFailure("Invalid", err.Error())
	}

	declared := CompileDeclaredAccessDestinations(in, application)
	if !declared.Accepted {
		hasResolved := declared.HasResolvedTargets || len(result.Destinations) > 0 || len(result.DataPlanes) > 0
		declared.HasResolvedTargets = hasResolved
		declared.NoTargetsResolved = false
		if hasResolved {
			declared.TargetLoss = AccessTargetLossNone
		}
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
	path, err := normalizeAccessPath(application.Spec.PathScope.Value)
	if err != nil {
		return accessRegion{}, false, fmt.Errorf("normalize pathScope: %w", err)
	}
	matchType := application.Spec.PathScope.Type
	if matchType == "" {
		matchType = gatewayv1.PathMatchPathPrefix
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
			if destination.ViaMCPServerPortal == nil {
				recordFailure(accessFailure("Invalid", fmt.Sprintf("destinations[%d].viaMcpServerPortal is required", index)))
				continue
			}
			hasResolved = true
			appendCompiledDestination(&result, seen, AccessDestination{
				Type: v1alpha1.AccessApplicationDestinationViaMCPServerPortal, MCPServerID: destination.ViaMCPServerPortal.MCPServerID,
			})
		case v1alpha1.AccessApplicationDestinationWorker:
			if destination.Worker == nil {
				recordFailure(accessFailure("Invalid", fmt.Sprintf("destinations[%d].worker is required", index)))
				continue
			}
			hasResolved = true
			appendCompiledDestination(&result, seen, AccessDestination{
				Type: v1alpha1.AccessApplicationDestinationWorker, WorkerID: destination.Worker.WorkerID,
			})
		case v1alpha1.AccessApplicationDestinationPreviewWorker:
			if destination.PreviewWorker == nil {
				recordFailure(accessFailure("Invalid", fmt.Sprintf("destinations[%d].previewWorker is required", index)))
				continue
			}
			hasResolved = true
			appendCompiledDestination(&result, seen, AccessDestination{
				Type: v1alpha1.AccessApplicationDestinationPreviewWorker, WorkerID: destination.PreviewWorker.WorkerID,
			})
		case v1alpha1.AccessApplicationDestinationAllWorkers:
			hasResolved = true
			appendCompiledDestination(&result, seen, AccessDestination{Type: v1alpha1.AccessApplicationDestinationAllWorkers})
		case v1alpha1.AccessApplicationDestinationAllPreviewWorkers:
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

func applyAccessApplications(in Inputs, gateway *ir.Gateway, listeners []*listenerTranslation, statuses *Statuses, now metav1.Time, holds *accessRevocationHolds, publicPorts *publicEnvoyPorts) {
	statuses.AccessApplications = make(map[types.NamespacedName]AccessApplicationCompilation)
	if gateway == nil || gateway.ConformanceMode || len(in.AccessApplications) == 0 {
		markPublicDomainsForHeaderStripping(gateway)
		return
	}

	applications := slices.Clone(in.AccessApplications)
	slices.SortFunc(applications, func(left, right v1alpha1.AccessApplication) int {
		if compared := left.CreationTimestamp.Compare(right.CreationTimestamp.Time); compared != 0 {
			return compared
		}
		return strings.Compare(left.Namespace+"/"+left.Name, right.Namespace+"/"+right.Name)
	})
	acceptedClaims := make(map[string][]accessClaim)
	for index := range applications {
		application := &applications[index]
		key := types.NamespacedName{Namespace: application.Namespace, Name: application.Name}
		compiled := compileAccessApplicationAgainstIR(in, gateway, application)
		if compiled.NoTargetsResolved && targetAttachmentRejected(in, gateway, statuses, application) {
			compiled.NoTargetsResolved = false
		}
		if compiled.Accepted {
			for _, claim := range compiled.claims {
				for _, existing := range acceptedClaims[claim.hostname] {
					if isPrivateListener(gateway, claim.listener) {
						if existing.listener == claim.listener {
							compiled = rejectedAccessCompilation(compiled, "Invalid", fmt.Sprintf("another AccessApplication already protects Private hostname %s on listener %s", claim.hostname, claim.listener))
							break
						}
						continue
					}
					if !isPrivateListener(gateway, existing.listener) && existing.specificity == claim.specificity && accessRegionsOverlap(existing.region, claim.region) {
						compiled = rejectedAccessCompilation(compiled, "Conflicted", fmt.Sprintf("another equally specific AccessApplication already protects an overlapping path on %s", claim.hostname))
						break
					}
				}
				if !compiled.Accepted {
					break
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
	dropped := make(map[routeListenerKey][]string)
	remaining := make(map[routeListenerKey]int)
	for _, domain := range original {
		for _, virtualHost := range domain.VirtualHosts {
			for _, route := range virtualHost.Routes {
				remaining[routeListenerKey{
					route:    types.NamespacedName{Namespace: route.Source.Namespace, Name: route.Source.Name},
					listener: domain.ListenerName,
				}]++
			}
		}
	}

	for _, domain := range original {
		for _, virtualHost := range domain.VirtualHosts {
			partitionAccessVirtualHost(in, gateway, statuses, domain, virtualHost, publicPorts, dropped, remaining)
		}
	}
	filterCollidingShadowDomains(gateway)
	disambiguateDerivedDomainNames(gateway, statuses)
	// Names are settled first so holding a host never renames another domain.
	holds.apply(gateway)
	applyAccessRouteDrops(statuses, in, listeners, dropped, remaining, now)
	for key, compiled := range statuses.AccessApplications {
		sortAccessCompilation(&compiled)
		statuses.AccessApplications[key] = compiled
	}
	if gateway.PublicPortSpec != nil && len(gateway.PublicPortSpec.Allocations) > 0 {
		privateListeners := make(map[string]bool, len(gateway.Listeners))
		for _, listener := range gateway.Listeners {
			if listener.Exposure == ir.ExposurePrivate {
				privateListeners[listener.Name] = true
			}
		}
		survivedByListenerPort := make(map[string]map[int32][]string, len(gateway.Listeners))
		for _, domain := range gateway.Domains {
			if domain.ShadowOnly || domain.Exposure == ir.ExposurePrivate || privateListeners[domain.ListenerName] {
				continue
			}
			byPort := survivedByListenerPort[domain.ListenerName]
			if byPort == nil {
				byPort = make(map[int32][]string)
				survivedByListenerPort[domain.ListenerName] = byPort
			}
			byPort[domain.EnvoyPort] = append(byPort[domain.EnvoyPort], domain.Name)
		}
		maxAttempts := len(gateway.Listeners) + len(gateway.Domains) + 16
		for i := range gateway.PublicPortSpec.Allocations {
			alloc := &gateway.PublicPortSpec.Allocations[i]
			for _, survivedName := range survivedByListenerPort[alloc.ListenerName][alloc.WantPort] {
				if matchesDisambiguatedDomainName(alloc.ListenerName, alloc.DomainName, survivedName, maxAttempts) {
					alloc.MustMatch = true
					break
				}
			}
		}
	}
}

// filterCollidingShadowDomains drops any ShadowOnly upgrade domain whose
// EnvoyPort collides with a non-shadow domain that cannot share the same Envoy
// route group (different listener, Protected, non-Unprotected, or
// !StripAccessHeaders), preventing bindCollisionError in translator.Build.
func filterCollidingShadowDomains(gateway *ir.Gateway) {
	kept := gateway.Domains[:0]
	for _, shadow := range gateway.Domains {
		if !shadow.ShadowOnly {
			kept = append(kept, shadow)
			continue
		}
		collides := false
		for _, other := range gateway.Domains {
			if other.ShadowOnly || other.EnvoyPort != shadow.EnvoyPort {
				continue
			}
			if other.ListenerName != shadow.ListenerName || other.Protected || other.Guard != ir.GuardUnprotected || !other.StripAccessHeaders {
				collides = true
				break
			}
		}
		if !collides {
			kept = append(kept, shadow)
		}
	}
	clear(gateway.Domains[len(kept):])
	gateway.Domains = kept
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
	occupied := make(map[string]struct{}, len(gateway.Domains)+len(gateway.Listeners))
	listenersByName := make(map[string]map[string]struct{}, len(gateway.Domains)+len(gateway.Listeners))
	for _, listener := range gateway.Listeners {
		if listener.Name == "" {
			continue
		}
		occupied[listener.Name] = struct{}{}
		listeners := listenersByName[listener.Name]
		if listeners == nil {
			listeners = make(map[string]struct{}, 1)
			listenersByName[listener.Name] = listeners
		}
		listeners[listener.Name] = struct{}{}
	}
	for _, domain := range gateway.Domains {
		occupied[domain.Name] = struct{}{}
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
		key := [2]string{domain.ListenerName, domain.Name}
		if existing, ok := renamed[key]; ok {
			domain.Name = existing
			continue
		}
		name := ""
		for attempt := 0; ; attempt++ {
			suffix := disambiguateListenerHashAttempt(domain.ListenerName, attempt)
			candidate := domain.Name + "-" + suffix
			if _, used := occupied[candidate]; !used {
				name = candidate
				break
			}
		}
		occupied[name] = struct{}{}
		renamed[key] = name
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

func matchesDisambiguatedDomainName(listenerName, rawName, persistedName string, maxAttempts int) bool {
	if persistedName == rawName {
		return true
	}
	prefix := rawName + "-"
	if !strings.HasPrefix(persistedName, prefix) || len(persistedName) != len(prefix)+8 {
		return false
	}
	suffix := persistedName[len(prefix):]
	for attempt := 0; attempt <= maxAttempts; attempt++ {
		if disambiguateListenerHashAttempt(listenerName, attempt) == suffix {
			return true
		}
	}
	return false
}

func disambiguateListenerHashAttempt(listenerName string, attempt int) string {
	if attempt == 0 {
		sum := sha256.Sum256([]byte(listenerName))
		return hex.EncodeToString(sum[:4])
	}
	sum := sha256.Sum256([]byte(listenerName + "\x00" + strconv.Itoa(attempt)))
	return hex.EncodeToString(sum[:4])
}

type routeListenerKey struct {
	route    types.NamespacedName
	listener string
}

func partitionAccessVirtualHost(in Inputs, gateway *ir.Gateway, statuses *Statuses, base ir.ProtectionDomain, host ir.VirtualHost, publicPorts *publicEnvoyPorts, dropped map[routeListenerKey][]string, remaining map[routeListenerKey]int) {
	claimed := make(map[string][]ir.Route)
	public := make([]ir.Route, 0, len(host.Routes))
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
				if claim.listener != base.ListenerName || claim.hostname != host.Hostname ||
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
			public = append(public, route)
			continue
		}
		consumingSpecificity := -1
		for _, selected := range selectedByOwner {
			if !selected.shadow && selected.specificity > consumingSpecificity {
				consumingSpecificity = selected.specificity
			}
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
				if claim.listener == base.ListenerName && claim.hostname == host.Hostname && claim.wholeHost {
					owner := key.String()
					wholeHost[owner] = true
					regions[owner] = appendUniqueAccessRegion(regions[owner], claim.region)
				}
			}
		}
	}

	if len(claimed) == 0 && len(wholeHost) == 0 {
		base.StripAccessHeaders = base.Guard == ir.GuardUnprotected
		if base.StripAccessHeaders {
			sanitizedHost := host
			sanitizedHost.Routes = slices.Clone(host.Routes)
			for routeIndex := range sanitizedHost.Routes {
				sanitizedHost.Routes[routeIndex] = sanitizeUnprotectedRoute(sanitizedHost.Routes[routeIndex])
			}
			host = sanitizedHost
		}
		base.VirtualHosts = []ir.VirtualHost{host}
		gateway.Domains = append(gateway.Domains, base)
		return
	}

	protectedRegions := make(map[string][]accessRegion)
	for owner, ownerRegions := range regions {
		for _, region := range ownerRegions {
			protectedRegions[owner] = appendUniqueAccessRegion(protectedRegions[owner], region)
		}
	}
	exposure := v1alpha1.ExposurePublic
	if isPrivateListener(gateway, base.ListenerName) {
		exposure = v1alpha1.ExposurePrivate
	}
	publicAllowed := authz.Evaluate(in.CloudflareAccount, namespaceByName(in.Namespaces, gateway.Key.Namespace), authz.Request{
		Hostname: host.Hostname, Exposure: exposure, Unprotected: true,
	}).Allowed
	keptPublic := make([]ir.Route, 0, len(public))
	publicIngress := make([]ir.PathMatch, 0, len(public))
	for _, route := range public {
		q, err := accessRegionForRoute(route)
		message := ""
		switch {
		case route.Match.Type == ir.PathMatchRegularExpression || err != nil || q.kind != accessRegionExact && q.kind != accessRegionPrefix:
			message = "split hostname: public carve-outs must use Exact or PathPrefix matches"
		case !publicAllowed:
			message = "public carve-out requires unprotected grant for " + host.Hostname
		default:
			containers := make([]string, 0)
			overlaps := false
			bestSpecificity := -1
			for owner, ownerRegions := range protectedRegions {
				for _, p := range ownerRegions {
					if !accessRegionsOverlap(p, q) {
						continue
					}
					overlaps = true
					if !accessRegionContains(p, q) {
						continue
					}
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
			if overlaps && len(containers) != 1 {
				message = "split hostname: use separate hostnames"
			} else if len(containers) == 1 {
				key := parseNamespacedName(containers[0])
				compiled := statuses.AccessApplications[key]
				compiled.Bypass = appendUniqueBypass(compiled.Bypass, AccessBypass{Hostname: host.Hostname, Path: q.path})
				statuses.AccessApplications[key] = compiled
			}
		}
		if message != "" {
			key := routeListenerKey{
				route:    types.NamespacedName{Namespace: route.Source.Namespace, Name: route.Source.Name},
				listener: base.ListenerName,
			}
			dropped[key] = append(dropped[key], routeRuleLabel(route)+" "+message)
			remaining[key]--
			continue
		}
		keptPublic = append(keptPublic, sanitizeUnprotectedRoute(route))
		publicIngress = append(publicIngress, accessRegionsToMatches([]accessRegion{q})...)
	}

	if len(keptPublic) > 0 {
		publicDomain := base
		assignDerivedDomainPort(gateway, publicPorts, &publicDomain, base.ListenerName, "public", host.Hostname)
		publicDomain.Protected = false
		publicDomain.Access = nil
		publicDomain.AccessApplication = ""
		publicDomain.Guard = ir.GuardUnprotected
		publicDomain.StripAccessHeaders = true
		publicDomain.IngressPaths = publicIngress
		publicDomain.VirtualHosts = []ir.VirtualHost{{Name: host.Name + "-public", Hostname: host.Hostname, Routes: keptPublic}}
		gateway.Domains = append(gateway.Domains, publicDomain)

		listener := listenerByName(gateway.Listeners, base.ListenerName)
		if !gateway.ConformanceMode && listener != nil && listener.Exposure == ir.ExposurePublic && isWildcardHostname(listener.Hostname) {
			if legacyPD, legacyPort, ok := publicPorts.legacyCarveOut(in, base.ListenerName, host.Hostname); ok && legacyPort != publicDomain.EnvoyPort {
				gateway.Domains = append(gateway.Domains, ir.ProtectionDomain{
					Name:                   legacyPD,
					ListenerName:           base.ListenerName,
					Exposure:               ir.ExposurePublic,
					EnvoyPort:              legacyPort,
					Protected:              false,
					AccessApplication:      "",
					Guard:                  ir.GuardUnprotected,
					StripAccessHeaders:     true,
					ShadowOnly:             true,
					LegacyProtectionDomain: legacyPD,
					VirtualHosts:           []ir.VirtualHost{{Name: host.Name + "-public-legacy", Hostname: host.Hostname, Routes: keptPublic}},
				})
			}
		}
	} else if !publicAllowed && !accessRegionsCoverWholeHost(protectedRegions) {
		blocked := base
		assignDerivedDomainPort(gateway, publicPorts, &blocked, base.ListenerName, "blocked", host.Hostname)
		blocked.Protected = false
		blocked.Access = nil
		blocked.Guard = ir.GuardBlocked
		blocked.StripAccessHeaders = true
		blocked.VirtualHosts = []ir.VirtualHost{{Name: host.Name + "-blocked", Hostname: host.Hostname}}
		gateway.Domains = append(gateway.Domains, blocked)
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
		if listener := listenerByName(gateway.Listeners, base.ListenerName); listener != nil && listener.Exposure == ir.ExposurePrivate {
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
			mode = effectiveOriginJWTMode(application)
		}
		switch mode {
		case v1alpha1.AccessOriginJWTModeDisabled:
			protected.OriginJWTDisabled = true
			protected.Access = nil
			if accessApplicationReady(in, key) {
				protected.Guard = ir.GuardForwarding
			} else {
				protected.Guard = ir.GuardBlocked
				protected.BlockReason = ir.BlockReasonAccessNotReady
			}
		default:
			audiences, ready := accessAudiencesForDomain(in, statuses, key, base.ListenerName, host.Hostname)
			if ready && in.CloudflareAccount != nil &&
				in.CloudflareAccount.Status.Verified.TeamName != "" && in.CloudflareAccount.Status.Verified.AuthDomain != "" {
				protected.Access = &ir.AccessGuard{
					AUDs: audiences, TeamName: in.CloudflareAccount.Status.Verified.TeamName, AuthDomain: in.CloudflareAccount.Status.Verified.AuthDomain,
				}
				if application != nil && application.Spec.Application.OptionsPreflightBypass != nil {
					protected.Access.OptionsPreflightBypass = *application.Spec.Application.OptionsPreflightBypass
				}
				protected.Guard = ir.GuardForwarding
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

// accessHostSuffix distinguishes one application's per-host protection
// domains on a public listener. It hashes the owner as well as the host
// because the owner's "namespace-name" spelling alone is ambiguous.
func accessHostSuffix(owner, hostname string) string {
	sum := sha256.Sum256([]byte(owner + "\x00" + strings.ToLower(hostname)))
	return hex.EncodeToString(sum[:4])
}

func isPrivateListener(gateway *ir.Gateway, listenerName string) bool {
	if gateway == nil {
		return false
	}
	listener := listenerByName(gateway.Listeners, listenerName)
	return listener != nil && listener.Exposure == ir.ExposurePrivate
}

func assignDerivedDomainPort(gateway *ir.Gateway, publicPorts *publicEnvoyPorts, domain *ir.ProtectionDomain, listenerName, kind, hostname string) {
	domain.Name += "-" + kind
	listener := listenerByName(gateway.Listeners, listenerName)
	if listener != nil && listener.Exposure == ir.ExposurePrivate {
		domain.EnvoyPort = listener.Port
		return
	}
	if listener != nil && isWildcardHostname(listener.Hostname) {
		domain.Name += "-" + accessHostSuffix(kind, hostname)
		domain.EnvoyPort = publicPorts.takeDomain(listenerName, domain.Name)
		return
	}
	if kind == "public" && listener != nil && listener.Hostname != "" {
		// Exact Public listeners host a single hostname whose base domain is not
		// emitted once split by AccessApplication, so a newly created "-public"
		// carve-out preserves the base port already allocated on base.EnvoyPort.
		domain.EnvoyPort = publicPorts.takeExactPublicCarveOut(listenerName, domain.Name, domain.EnvoyPort)
		return
	}
	domain.EnvoyPort = publicPorts.takeDomain(listenerName, domain.Name)
}

func validatePrivateHostClaimCoverage(gateway *ir.Gateway, claims []accessClaim) error {
	if gateway == nil || len(claims) == 0 {
		return nil
	}
	type hostKey struct {
		listener string
		hostname string
	}
	claimedByHost := make(map[hostKey]map[string]struct{})
	for _, claim := range claims {
		if !isPrivateListener(gateway, claim.listener) {
			continue
		}
		key := hostKey{listener: claim.listener, hostname: strings.ToLower(strings.TrimSuffix(claim.hostname, "."))}
		routes := claimedByHost[key]
		if routes == nil {
			routes = make(map[string]struct{})
			claimedByHost[key] = routes
		}
		if claim.routeName != "" {
			routes[claim.routeName] = struct{}{}
		}
	}
	if len(claimedByHost) == 0 {
		return nil
	}
	for _, domain := range gateway.Domains {
		if !isPrivateListener(gateway, domain.ListenerName) {
			continue
		}
		for _, virtualHost := range domain.VirtualHosts {
			normalized := strings.ToLower(strings.TrimSuffix(virtualHost.Hostname, "."))
			claimedRoutes, claimed := claimedByHost[hostKey{listener: domain.ListenerName, hostname: normalized}]
			if !claimed {
				continue
			}
			for _, route := range virtualHost.Routes {
				if _, ok := claimedRoutes[route.Name]; !ok {
					return fmt.Errorf("AccessApplication must cover all routes for Private hostname %s on listener %s", virtualHost.Hostname, domain.ListenerName)
				}
			}
		}
	}
	return nil
}

func accessApplicationReady(in Inputs, applicationKey types.NamespacedName) bool {
	handoff := in.AUDSecrets[applicationKey]
	return handoff.Ready && handoff.ApplicationID != ""
}

func accessAudiencesForDomain(in Inputs, statuses *Statuses, applicationKey types.NamespacedName, listener, hostname string) ([]string, bool) {
	application := accessApplicationByKey(in.AccessApplications, applicationKey)
	if application == nil || effectiveOriginJWTAudienceScope(application) == v1alpha1.AccessOriginJWTAudienceScopeApplication {
		handoff := in.AUDSecrets[applicationKey]
		if !accessApplicationReady(in, applicationKey) || handoff.AUD == "" {
			return nil, false
		}
		return []string{handoff.AUD}, true
	}
	audiences := make([]string, 0)
	for key, compilation := range statuses.AccessApplications {
		if !compilation.Accepted || !compilationClaimsHostname(compilation, listener, hostname) {
			continue
		}
		handoff := in.AUDSecrets[key]
		if !accessApplicationReady(in, key) || handoff.AUD == "" {
			return nil, false
		}
		audiences = append(audiences, handoff.AUD)
	}
	slices.Sort(audiences)
	audiences = slices.Compact(audiences)
	return audiences, len(audiences) > 0
}

func compilationClaimsHostname(compilation AccessApplicationCompilation, listener, hostname string) bool {
	for _, claim := range compilation.claims {
		if claim.listener == listener && claim.hostname == hostname {
			return true
		}
	}
	return false
}

var reservedAccessHeaders = []string{
	"cf-access-jwt-assertion",
	"cf-access-authenticated-user-email",
	"cf-access-authenticated-user-id",
	"cf-access-authenticated-user-name",
	"cf-access-device-posture",
	"cf-access-client-id",
	"cf-access-client-secret",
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
		if !strings.HasPrefix(strings.ToLower(value.Name), "cf-access-") {
			out.Set = append(out.Set, value)
		}
	}
	for _, value := range modifier.Add {
		if !strings.HasPrefix(strings.ToLower(value.Name), "cf-access-") {
			out.Add = append(out.Add, value)
		}
	}
	for _, header := range reservedAccessHeaders {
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

func applyAccessRouteDrops(statuses *Statuses, in Inputs, listeners []*listenerTranslation, dropped map[routeListenerKey][]string, remaining map[routeListenerKey]int, now metav1.Time) {
	droppedByRoute := make(map[types.NamespacedName]map[string][]string)
	listenersByName := make(map[string]*listenerTranslation, len(listeners))
	for _, listener := range listeners {
		listenersByName[string(listener.spec.Name)] = listener
	}
	for rlKey, messages := range dropped {
		byListener := droppedByRoute[rlKey.route]
		if byListener == nil {
			byListener = make(map[string][]string)
			droppedByRoute[rlKey.route] = byListener
		}
		byListener[rlKey.listener] = append(byListener[rlKey.listener], messages...)
		if remaining[rlKey] <= 0 {
			if listener := listenersByName[rlKey.listener]; listener != nil {
				delete(listener.attachedRoutes, rlKey.route)
			}
		}
	}

	for key, listenerMessages := range droppedByRoute {
		routeStatus, exists := statuses.HTTPRoutes[key]
		if !exists {
			continue
		}
		var route *gatewayv1.HTTPRoute
		for index := range in.HTTPRoutes {
			if in.HTTPRoutes[index].Namespace == key.Namespace && in.HTTPRoutes[index].Name == key.Name {
				route = &in.HTTPRoutes[index]
				break
			}
		}
		generation := int64(0)
		if route != nil {
			generation = route.Generation
		}
		for index := range routeStatus.Parents {
			parent := &routeStatus.Parents[index]
			if parent.ControllerName != ControllerName {
				continue
			}
			var parentMessages []string
			allDropped := false
			if route != nil {
				matched, _ := matchingListeners(in, route, parent.ParentRef, listeners)
				if len(matched) > 0 {
					allDropped = true
					for _, listener := range matched {
						lname := string(listener.spec.Name)
						if msgs := listenerMessages[lname]; len(msgs) > 0 {
							parentMessages = append(parentMessages, msgs...)
						}
						if remaining[routeListenerKey{route: key, listener: lname}] > 0 {
							allDropped = false
						}
					}
				}
			}
			if len(parentMessages) == 0 {
				continue
			}
			if allDropped {
				parent.Conditions = gatewaystatus.SetCondition(parent.Conditions, now, gatewaystatus.NewCondition(
					string(gatewayv1.RouteConditionAccepted), metav1.ConditionFalse, string(gatewayv1.RouteReasonUnsupportedValue), "all Route rules were dropped", generation, now,
				))
			}
			parent.Conditions = gatewaystatus.SetCondition(parent.Conditions, now, gatewaystatus.NewCondition(
				string(gatewayv1.RouteConditionPartiallyInvalid), metav1.ConditionTrue, string(gatewayv1.RouteReasonUnsupportedValue), "Dropped Rule: "+strings.Join(uniqueStrings(parentMessages), "; "), generation, now,
			))
		}
		statuses.HTTPRoutes[key] = routeStatus
	}
}

func accessRegionForRoute(route ir.Route) (accessRegion, error) {
	if route.Match.Type == ir.PathMatchRegularExpression || !route.Source.PathExplicit && (route.Method != nil || len(route.Headers) > 0 || len(route.Query) > 0) {
		return accessRegion{kind: accessRegionPrefix, path: "/"}, nil
	}
	normalized, err := normalizeAccessPath(route.Match.Value)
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

func normalizeAccessPath(value string) (string, error) {
	if value == "" {
		return "/", nil
	}
	decoded, err := url.PathUnescape(value)
	if err != nil {
		return "", err
	}
	if !strings.HasPrefix(decoded, "/") {
		decoded = "/" + decoded
	}

	normalized := pathpkg.Clean(decoded)
	if normalized == "." || normalized == "" {
		return "/", nil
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

func accessRegionsOverlap(left, right accessRegion) bool {
	return accessRegionContains(left, right) || accessRegionContains(right, left)
}

func accessRegionContains(container, candidate accessRegion) bool {
	if container.kind == accessRegionExact {
		return candidate.kind == accessRegionExact && container.path == candidate.path
	}
	if container.path == "/" {
		return true
	}
	if candidate.path == container.path {
		return true
	}
	return strings.HasPrefix(candidate.path, container.path+"/")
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

// accessLossFailure rejects because a platform target object is gone or
// permanently unusable; TargetLoss carries the structured discriminator.
func accessLossFailure(message string, loss AccessTargetLoss) AccessApplicationCompilation {
	return AccessApplicationCompilation{Accepted: false, Reason: "TargetNotFound", Message: message, TargetLoss: loss}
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
	if containerHost != candidateHost {
		return false
	}
	containerPath = strings.Trim(containerPath, "/")
	candidatePath = strings.Trim(candidatePath, "/")
	if containerPath == "" {
		return true
	}
	return candidatePath == containerPath || strings.HasPrefix(candidatePath, containerPath+"/")
}
