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

// Package translator compiles the pure Flareway IR into an internally
// consistent Envoy v3 Delta xDS snapshot.
package translator

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"

	accesslogv3 "github.com/envoyproxy/go-control-plane/envoy/config/accesslog/v3"
	clusterv3 "github.com/envoyproxy/go-control-plane/envoy/config/cluster/v3"
	corev3 "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	endpointv3 "github.com/envoyproxy/go-control-plane/envoy/config/endpoint/v3"
	listenerv3 "github.com/envoyproxy/go-control-plane/envoy/config/listener/v3"
	configrbacv3 "github.com/envoyproxy/go-control-plane/envoy/config/rbac/v3"
	routev3 "github.com/envoyproxy/go-control-plane/envoy/config/route/v3"
	corsv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/http/cors/v3"
	jwtauthnv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/http/jwt_authn/v3"
	httprbacv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/http/rbac/v3"
	routerv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/http/router/v3"
	tlsinspectorv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/listener/tls_inspector/v3"
	hcmv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/network/http_connection_manager/v3"
	tlsv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/transport_sockets/tls/v3"
	matcherv3 "github.com/envoyproxy/go-control-plane/envoy/type/matcher/v3"
	cachetypes "github.com/envoyproxy/go-control-plane/pkg/cache/types"
	cachev3 "github.com/envoyproxy/go-control-plane/pkg/cache/v3"
	resourcev3 "github.com/envoyproxy/go-control-plane/pkg/resource/v3"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/anypb"
	"google.golang.org/protobuf/types/known/durationpb"
	"google.golang.org/protobuf/types/known/wrapperspb"

	v1alpha1 "github.com/isac322/flareway/api/v1alpha1"
	"github.com/isac322/flareway/internal/ir"
)

const (
	jwtFilterName    = "envoy.filters.http.jwt_authn"
	rbacFilterName   = "envoy.filters.http.rbac"
	routerFilterName = "envoy.filters.http.router"
	hcmFilterName    = "envoy.filters.network.http_connection_manager"
)

type routeGroup struct {
	key                   string
	name                  string // first protection domain in the group; names it in bind collision errors
	routeName             string
	exposure              string
	defaultRedirectScheme string
	conformance           bool
	address               string
	port                  int32
	tlsSecret             string
	isolationKey          string
	serverNames           []string
	access                *ir.AccessGuard
	accessKey             string
	protected             bool
	guard                 string
	stripAccessHeaders    bool
	ingressPaths          []ir.PathMatch
	virtualHosts          []ir.VirtualHost
	virtualHostIndex      map[string]int
}

// Build compiles gw into Listener, RouteConfiguration, Cluster,
// ClusterLoadAssignment, and Secret resources. Every resource type uses the
// same deterministic version, and the returned snapshot has a Delta version
// map ready for SnapshotCache publication.
func Build(gw *ir.Gateway, cfg *v1alpha1.GatewayClassConfig) (*cachev3.Snapshot, error) {
	if gw == nil {
		return nil, errors.New("IR Gateway is nil")
	}
	gw = canonicalGateway(gw)
	streamIdleTimeout := time.Hour
	if cfg != nil && cfg.Spec.Proxy.StreamIdleTimeout.Duration != 0 {
		streamIdleTimeout = cfg.Spec.Proxy.StreamIdleTimeout.Duration
	}

	listenersByName := make(map[string]ir.Listener, len(gw.Listeners))
	for _, listener := range gw.Listeners {
		listenersByName[listener.Name] = listener
	}
	groups, err := groupDomains(gw, listenersByName)
	if err != nil {
		return nil, err
	}

	listeners, routes, jwksClusters, err := buildListeners(groups, streamIdleTimeout)
	if err != nil {
		return nil, err
	}
	clusters := make([]*clusterv3.Cluster, 0, len(gw.Clusters)+len(jwksClusters))
	assignments := make([]*endpointv3.ClusterLoadAssignment, 0, len(gw.Clusters))
	for _, cluster := range gw.Clusters {
		translated, assignment, err := buildCluster(cluster)
		if err != nil {
			return nil, err
		}
		clusters = append(clusters, translated)
		assignments = append(assignments, assignment)
	}
	clusters = append(clusters, jwksClusters...)

	secretInputs := make(map[string]ir.TLSSecret, len(gw.Secrets))
	for _, secret := range gw.Secrets {
		if _, exists := secretInputs[secret.Name]; exists {
			return nil, fmt.Errorf("duplicate TLS secret %q", secret.Name)
		}
		secretInputs[secret.Name] = secret
	}
	referencedSecrets := make(map[string]struct{})
	for _, group := range groups {
		if group.tlsSecret != "" {
			referencedSecrets[group.tlsSecret] = struct{}{}
		}
	}
	secrets := make([]*tlsv3.Secret, 0, len(referencedSecrets))
	for name := range referencedSecrets {
		secret, ok := secretInputs[name]
		if !ok {
			return nil, fmt.Errorf("listener TLS secret %q is missing from IR", name)
		}
		translated, err := buildSecret(secret)
		if err != nil {
			return nil, err
		}
		secrets = append(secrets, translated)
	}

	sort.Slice(listeners, func(i, j int) bool { return listeners[i].Name < listeners[j].Name })
	sort.Slice(routes, func(i, j int) bool { return routes[i].Name < routes[j].Name })
	sort.Slice(clusters, func(i, j int) bool { return clusters[i].Name < clusters[j].Name })
	sort.Slice(assignments, func(i, j int) bool { return assignments[i].ClusterName < assignments[j].ClusterName })
	sort.Slice(secrets, func(i, j int) bool { return secrets[i].Name < secrets[j].Name })

	if err := validateEnvoySlice(listeners, "listener"); err != nil {
		return nil, err
	}
	if err := validateEnvoySlice(routes, "route configuration"); err != nil {
		return nil, err
	}
	if err := validateEnvoySlice(clusters, "cluster"); err != nil {
		return nil, err
	}
	if err := validateEnvoySlice(assignments, "cluster load assignment"); err != nil {
		return nil, err
	}
	if err := validateEnvoySlice(secrets, "TLS secret"); err != nil {
		return nil, err
	}

	version, err := desiredVersion(gw, streamIdleTimeout)
	if err != nil {
		return nil, err
	}
	resources := map[resourcev3.Type][]cachetypes.Resource{
		resourcev3.ListenerType: toResources(listeners),
		resourcev3.RouteType:    toResources(routes),
		resourcev3.ClusterType:  toResources(clusters),
		resourcev3.EndpointType: toResources(assignments),
		resourcev3.SecretType:   toResources(secrets),
	}
	if err := rejectDuplicateResourceNames(resources); err != nil {
		return nil, err
	}
	snapshot, err := cachev3.NewSnapshot(version, resources)
	if err != nil {
		return nil, fmt.Errorf("create xDS snapshot: %w", err)
	}
	if err := snapshot.Consistent(); err != nil {
		return nil, fmt.Errorf("create consistent xDS snapshot: %w", err)
	}
	if err := snapshot.ConstructVersionMap(); err != nil {
		return nil, fmt.Errorf("construct Delta xDS version map: %w", err)
	}
	bindEndpointVersionsToClusters(snapshot)
	return snapshot, nil
}

// bindEndpointVersionsToClusters mixes each Cluster's version hash into its
// matching ClusterLoadAssignment version so Cluster updates (such as
// BackendTLSPolicy SAN/CA or AppProtocol changes) with unchanged Pod IPs emit
// a fresh Delta EDS resource instead of stalling warming clusters for Envoy's
// 15s initial_fetch_timeout.
func bindEndpointVersionsToClusters(snapshot *cachev3.Snapshot) {
	if snapshot == nil || snapshot.VersionMap == nil {
		return
	}
	clusterVersions := snapshot.VersionMap[string(resourcev3.ClusterType)]
	endpointVersions := snapshot.VersionMap[string(resourcev3.EndpointType)]
	if len(clusterVersions) == 0 || len(endpointVersions) == 0 {
		return
	}
	for clusterName, endpointVersion := range endpointVersions {
		clusterVersion, ok := clusterVersions[clusterName]
		if !ok {
			continue
		}
		endpointVersions[clusterName] = BindEndpointVersion(endpointVersion, clusterVersion)
	}
}

// BindEndpointVersion mixes a Cluster's version hash into its matching
// ClusterLoadAssignment version so Cluster updates with unchanged Pod IPs emit
// a fresh Delta EDS resource instead of reusing an already-sent version.
func BindEndpointVersion(endpointVersion, clusterVersion string) string {
	sum := sha256.Sum256([]byte(endpointVersion + "\x00" + clusterVersion))
	return hex.EncodeToString(sum[:])
}

// rejectDuplicateResourceNames fails the build when two resources of one type
// share a name. A snapshot indexes resources by name and keeps only the last,
// so a duplicate would silently replace one listener's routes or cluster with
// another's while every reference still resolves.
func rejectDuplicateResourceNames(resources map[resourcev3.Type][]cachetypes.Resource) error {
	for _, typeURL := range []resourcev3.Type{
		resourcev3.ListenerType, resourcev3.RouteType, resourcev3.ClusterType, resourcev3.EndpointType, resourcev3.SecretType,
	} {
		seen := make(map[string]struct{}, len(resources[typeURL]))
		for _, resource := range resources[typeURL] {
			name := cachev3.GetResourceName(resource)
			if _, duplicate := seen[name]; duplicate {
				return fmt.Errorf("xDS resource name %q is used by more than one %s", name, typeURL)
			}
			seen[name] = struct{}{}
		}
	}
	return nil
}

// SnapshotVersion returns the single version shared by every resource type.
// Empty desired configurations are valid and retain their deterministic
// version on the empty Listener resource set.
func SnapshotVersion(snapshot *cachev3.Snapshot) (string, error) {
	if snapshot == nil {
		return "", errors.New("snapshot is nil")
	}
	version := snapshot.GetVersion(resourcev3.ListenerType)
	if version == "" {
		return "", errors.New("snapshot has no version")
	}
	for _, typeURL := range []resourcev3.Type{
		resourcev3.RouteType,
		resourcev3.ClusterType,
		resourcev3.EndpointType,
		resourcev3.SecretType,
	} {
		current := snapshot.GetVersion(typeURL)
		if current != "" && current != version {
			return "", fmt.Errorf("snapshot resource versions differ: %q and %q", version, current)
		}
	}
	return version, nil
}

func domainBindAddress(gw *ir.Gateway, listener ir.Listener, domain ir.ProtectionDomain) (string, int32, string) {
	port := domain.EnvoyPort
	if listener.Exposure == ir.ExposurePrivate {
		port = listener.Port
	} else if port == 0 {
		port = listener.EnvoyPort
	}
	address := "127.0.0.1"
	if gw.ConformanceMode || (listener.Exposure == ir.ExposurePrivate && listener.Binding == ir.ListenerBindingPodIP) {
		address = "0.0.0.0"
	}
	return address, port, net.JoinHostPort(address, strconv.Itoa(int(port)))
}

func groupDomains(gw *ir.Gateway, listeners map[string]ir.Listener) ([]routeGroup, error) {
	livePorts := make(map[int32]bool)
	for _, domain := range gw.Domains {
		listener, ok := listeners[domain.ListenerName]
		if !ok || listener.RevocationTombstone {
			continue
		}
		_, port, _ := domainBindAddress(gw, listener, domain)
		if port > 0 && port <= 65535 {
			livePorts[port] = true
		}
	}

	byKey := make(map[string]*routeGroup)
	for _, domain := range gw.Domains {
		listener, ok := listeners[domain.ListenerName]
		if !ok {
			if domain.Guard == ir.GuardBlocked {
				continue
			}
			return nil, fmt.Errorf("protection domain %q references unknown listener %q", domain.Name, domain.ListenerName)
		}
		if domain.Protected && !domain.OriginJWTDisabled && domain.Guard != ir.GuardBlocked &&
			(domain.Access == nil || len(domain.Access.AUDs) == 0) {
			return nil, fmt.Errorf("protection domain %q requires at least one Access audience", domain.Name)
		}
		address, port, bindAddress := domainBindAddress(gw, listener, domain)
		if port <= 0 || port > 65535 {
			if listener.RevocationTombstone && domain.Guard == ir.GuardBlocked {
				continue
			}
			return nil, fmt.Errorf("protection domain %q has invalid Envoy port %d", domain.Name, port)
		}
		if listener.RevocationTombstone && domain.Guard == ir.GuardBlocked {
			if livePorts[port] || (listener.Exposure == ir.ExposurePrivate && listener.TLS == nil) {
				continue
			}
		}
		tlsSecret := ""
		if listener.TLS != nil {
			tlsSecret = listener.TLS.Secret
		}
		accessKey, err := json.Marshal(domain.Access)
		if err != nil {
			return nil, fmt.Errorf("marshal access guard: %w", err)
		}
		isolationKey := ""
		if tlsSecret != "" {
			isolationKey = listener.Name
		}
		defaultRedirectScheme := ""
		if !gw.ConformanceMode && listener.Exposure != ir.ExposurePrivate && listener.Protocol == "HTTPS" && listener.TLS == nil {
			defaultRedirectScheme = "https"
		}
		var scopedPaths []ir.PathMatch
		var scopeKey string
		if domain.Protected && domain.Guard != ir.GuardBlocked && len(domain.IngressPaths) > 0 && !ingressPathsCoverRoot(domain.IngressPaths) {
			scopedPaths = slices.Clone(domain.IngressPaths)
			encodedScope, err := json.Marshal(scopedPaths)
			if err != nil {
				return nil, fmt.Errorf("marshal ingress scope: %w", err)
			}
			scopeKey = string(encodedScope)
		}
		key := listener.Exposure + "|" + defaultRedirectScheme + "|" + bindAddress + "|" + tlsSecret + "|" + isolationKey + "|" + string(accessKey) + "|" + strconv.FormatBool(domain.Protected) + "|" + domain.Guard + "|" + strconv.FormatBool(domain.StripAccessHeaders)
		if scopeKey != "" {
			key += "|" + scopeKey
		}
		group := byKey[key]
		if group == nil {
			group = &routeGroup{
				key:                   key,
				name:                  domain.Name,
				routeName:             resourceName(domain.Name, "routes"),
				exposure:              listener.Exposure,
				defaultRedirectScheme: defaultRedirectScheme,
				conformance:           gw.ConformanceMode,
				address:               address,
				port:                  port,
				tlsSecret:             tlsSecret,
				isolationKey:          isolationKey,
				access:                domain.Access,
				accessKey:             string(accessKey),
				protected:             domain.Protected,
				guard:                 domain.Guard,
				stripAccessHeaders:    domain.StripAccessHeaders,
				ingressPaths:          scopedPaths,
				virtualHostIndex:      make(map[string]int),
			}
			byKey[key] = group
		}
		if normalized := ir.NormalizeHostname(listener.Hostname); normalized != "" {
			group.serverNames = appendUnique(group.serverNames, normalized)
		}
		mergeVirtualHosts(group, domain.VirtualHosts)
	}

	groups := make([]routeGroup, 0, len(byKey))
	for _, group := range byKey {
		sort.Strings(group.serverNames)
		groups = append(groups, *group)
	}
	sort.Slice(groups, func(i, j int) bool { return groups[i].key < groups[j].key })
	return groups, nil
}

type bindOccupant struct {
	name string
	tls  bool
}

func bindCollisionError(occupant bindOccupant, name string, tls bool, bindKey string) error {
	if !occupant.tls && !tls {
		return fmt.Errorf("cleartext protection domains %q and %q cannot share %s", occupant.name, name, bindKey)
	}
	cleartext, secure := occupant.name, name
	if occupant.tls {
		cleartext, secure = name, occupant.name
	}
	return fmt.Errorf("cleartext protection domain %q and TLS protection domain %q cannot share %s", cleartext, secure, bindKey)
}

func buildListeners(groups []routeGroup, streamIdleTimeout time.Duration) ([]*listenerv3.Listener, []*routev3.RouteConfiguration, []*clusterv3.Cluster, error) {
	listenersByBind := make(map[string]*listenerv3.Listener)
	portAddresses := make(map[int32][]string)
	// occupants records the first group placed on each bind. A cleartext group
	// only lands on an empty bind, so a cleartext occupant is the bind's only
	// chain.
	occupants := make(map[string]bindOccupant)
	tlsNames := make(map[string]map[string]struct{})
	routes := make([]*routev3.RouteConfiguration, 0, len(groups))
	jwksByHost := make(map[string]*clusterv3.Cluster)

	for _, members := range filterChainMembers(groups) {
		group := members[0]
		guards, err := newChainGuards(members)
		if err != nil {
			return nil, nil, nil, err
		}
		routeConfig, err := buildChainRouteConfig(members, groups, guards)
		if err != nil {
			return nil, nil, nil, err
		}
		routes = append(routes, routeConfig)

		var filters []*hcmv3.HttpFilter
		var jwks []jwksSource
		enforcesJWT := false
		if guards == nil {
			var jwksHost, jwksName string
			if group.guard != ir.GuardBlocked {
				var scopeRBAC *httprbacv3.RBAC
				if len(group.ingressPaths) > 0 {
					scopeRBAC, err = buildIngressScopeRBAC(group.ingressPaths)
					if err != nil {
						return nil, nil, nil, err
					}
				}
				filters, jwksHost, jwksName, err = buildHTTPFiltersWithRBAC(group.access, scopeRBAC)
				enforcesJWT = group.access != nil
			} else {
				filters, err = httpFiltersWithJWT(nil)
			}
			if jwksHost != "" {
				jwks = []jwksSource{{host: jwksHost, name: jwksName}}
			}
		} else {
			includePassthroughRBAC := slices.ContainsFunc(members, func(m routeGroup) bool {
				return m.guard != ir.GuardBlocked && len(m.ingressPaths) > 0
			})
			filters, jwks, err = guards.httpFilters(includePassthroughRBAC)
			enforcesJWT = len(guards.providers) > 0
		}
		if err != nil {
			return nil, nil, nil, err
		}
		for _, source := range jwks {
			if _, ok := jwksByHost[source.host]; !ok {
				cluster, err := buildJWKCluster(source.host, source.name)
				if err != nil {
					return nil, nil, nil, err
				}
				jwksByHost[source.host] = cluster
			}
		}

		hcm := &hcmv3.HttpConnectionManager{
			StatPrefix: resourceName(group.routeName, "hcm"),
			RouteSpecifier: &hcmv3.HttpConnectionManager_Rds{Rds: &hcmv3.Rds{
				ConfigSource:    adsConfigSource(),
				RouteConfigName: group.routeName,
			}},
			HttpFilters:                  filters,
			CommonHttpProtocolOptions:    &corev3.HttpProtocolOptions{IdleTimeout: durationpb.New(120 * time.Second)},
			StreamIdleTimeout:            durationpb.New(streamIdleTimeout),
			UseRemoteAddress:             wrapperspb.Bool(true),
			NormalizePath:                wrapperspb.Bool(true),
			MergeSlashes:                 true,
			PathWithEscapedSlashesAction: hcmv3.HttpConnectionManager_UNESCAPE_AND_REDIRECT,
			UpgradeConfigs:               []*hcmv3.HttpConnectionManager_UpgradeConfig{{UpgradeType: "websocket"}},
		}
		if !group.conformance && group.exposure != ir.ExposurePrivate {
			hcm.XffNumTrustedHops = 1
			hcm.SkipXffAppend = true
		}
		if enforcesJWT {
			hcm.LocalReplyConfig = jwtFailureLocalReplyConfig()
		}
		typedHCM, err := marshalValidatedAny(hcm, "HTTP connection manager")
		if err != nil {
			return nil, nil, nil, err
		}
		chain := &listenerv3.FilterChain{
			Name: resourceName(group.routeName, "filter-chain"),
			Filters: []*listenerv3.Filter{{
				Name:       hcmFilterName,
				ConfigType: &listenerv3.Filter_TypedConfig{TypedConfig: typedHCM},
			}},
		}
		if group.tlsSecret != "" {
			if len(group.serverNames) > 0 {
				chain.FilterChainMatch = &listenerv3.FilterChainMatch{ServerNames: group.serverNames}
			}
			tlsContext, err := marshalValidatedAny(&tlsv3.DownstreamTlsContext{CommonTlsContext: &tlsv3.CommonTlsContext{
				TlsCertificateSdsSecretConfigs: []*tlsv3.SdsSecretConfig{{
					Name:      group.tlsSecret,
					SdsConfig: adsConfigSource(),
				}},
				AlpnProtocols: []string{"h2", "http/1.1"},
			}}, "downstream TLS context")
			if err != nil {
				return nil, nil, nil, err
			}
			chain.TransportSocket = &corev3.TransportSocket{
				Name:       "envoy.transport_sockets.tls",
				ConfigType: &corev3.TransportSocket_TypedConfig{TypedConfig: tlsContext},
			}
		}

		bindKey := net.JoinHostPort(group.address, strconv.Itoa(int(group.port)))
		groupAddr, err := netip.ParseAddr(group.address)
		if err != nil {
			return nil, nil, nil, fmt.Errorf("protection domain %q bind address %q: %w", group.name, group.address, err)
		}
		for _, existingStr := range portAddresses[group.port] {
			existingAddr, parseErr := netip.ParseAddr(existingStr)
			if parseErr != nil {
				continue
			}
			if existingAddr != groupAddr && (existingAddr.IsUnspecified() || groupAddr.IsUnspecified()) {
				return nil, nil, nil, fmt.Errorf("protection domain %q on %s conflicts with existing listener on %s:%d (EADDRINUSE)", group.name, bindKey, existingStr, group.port)
			}
		}
		portAddresses[group.port] = append(portAddresses[group.port], group.address)
		listener := listenersByBind[bindKey]
		if listener == nil {
			listener = &listenerv3.Listener{
				Name:    resourceName(group.address+"-"+strconv.Itoa(int(group.port)), "listener"),
				Address: socketAddress(group.address, uint32(group.port)),
			}
			listenersByBind[bindKey] = listener
		}
		isTLS := group.tlsSecret != ""
		occupant, occupied := occupants[bindKey]
		if occupied && (!isTLS || !occupant.tls) {
			return nil, nil, nil, bindCollisionError(occupant, group.name, isTLS, bindKey)
		}
		if !occupied {
			occupants[bindKey] = bindOccupant{name: group.name, tls: isTLS}
		}
		if group.tlsSecret != "" {
			if err := ensureTLSInspector(listener); err != nil {
				return nil, nil, nil, err
			}
		}
		if group.tlsSecret != "" {
			if len(group.serverNames) == 0 {
				if listener.DefaultFilterChain != nil {
					return nil, nil, nil, fmt.Errorf("multiple catch-all TLS filter chains on %s", bindKey)
				}
				listener.DefaultFilterChain = chain
				continue
			}
			names := tlsNames[bindKey]
			if names == nil {
				names = make(map[string]struct{})
				tlsNames[bindKey] = names
			}
			for _, serverName := range group.serverNames {
				if _, exists := names[serverName]; exists {
					return nil, nil, nil, fmt.Errorf("TLS server name %q has multiple filter chains on %s", serverName, bindKey)
				}
				names[serverName] = struct{}{}
			}
		}
		listener.FilterChains = append(listener.FilterChains, chain)
	}

	listeners := make([]*listenerv3.Listener, 0, len(listenersByBind))
	for _, listener := range listenersByBind {
		listeners = append(listeners, listener)
	}
	jwksClusters := make([]*clusterv3.Cluster, 0, len(jwksByHost))
	for _, cluster := range jwksByHost {
		jwksClusters = append(jwksClusters, cluster)
	}
	return listeners, routes, jwksClusters, nil
}

// filterChainMembers partitions groups into the sets that share one filter
// chain. Route groups on one TLS bind with the same listener, certificate, and
// server names are reached by the same handshakes: a private listener's SNI is
// the listener hostname, not the requested host, so Envoy can only tell them
// apart by Host. Such groups share one chain and route table, and each virtual
// host enforces its own group's guard. Every other group has a chain of its
// own.
func filterChainMembers(groups []routeGroup) [][]routeGroup {
	chains := make([][]routeGroup, 0, len(groups))
	byKey := make(map[string]int)
	for _, group := range groups {
		if group.tlsSecret == "" {
			chains = append(chains, []routeGroup{group})
			continue
		}
		key := net.JoinHostPort(group.address, strconv.Itoa(int(group.port))) + "|" + group.tlsSecret + "|" +
			group.isolationKey + "|" + strings.Join(group.serverNames, ",")
		if index, ok := byKey[key]; ok {
			chains[index] = append(chains[index], group)
			continue
		}
		byKey[key] = len(chains)
		chains = append(chains, []routeGroup{group})
	}
	return chains
}

// buildChainRouteConfig builds the route table one filter chain serves.
// Members of a shared chain must serve disjoint hosts: one host has one
// virtual host and so one guard.
func buildChainRouteConfig(members, groups []routeGroup, guards *chainGuards) (*routev3.RouteConfiguration, error) {
	routeConfig := &routev3.RouteConfiguration{
		Name:                     members[0].routeName,
		IgnorePortInHostMatching: true,
	}
	misdirectedNames, misdirectedCatchAll := otherTLSClaims(members, groups)
	blockedDomains := make(map[string]struct{}, len(misdirectedNames)+1)
	for _, hostname := range misdirectedNames {
		blockedDomains[ir.NormalizeHostname(hostname)] = struct{}{}
	}
	if misdirectedCatchAll {
		blockedDomains["*"] = struct{}{}
	}
	servedBy := make(map[string]string)
	for _, member := range members {
		var memberRBACPerRoute *anypb.Any
		if guards != nil && member.guard != ir.GuardBlocked && len(member.ingressPaths) > 0 {
			scopeRBAC, err := buildIngressScopeRBAC(member.ingressPaths)
			if err != nil {
				return nil, err
			}
			memberRBACPerRoute, err = marshalDeterministicAny(&httprbacv3.RBACPerRoute{Rbac: scopeRBAC}, "RBAC per-route filter config")
			if err != nil {
				return nil, err
			}
		}
		for _, virtualHost := range member.virtualHosts {
			hostname := ir.NormalizeHostname(virtualHost.Hostname)
			if hostname == "" {
				hostname = "*"
			}
			if _, blocked := blockedDomains[hostname]; blocked {
				continue
			}
			if other, served := servedBy[hostname]; served {
				return nil, fmt.Errorf("protection domains %q and %q serve host %q with different guards on one TLS filter chain", other, member.name, hostname)
			}
			servedBy[hostname] = member.name
			translated, err := buildDomainVirtualHostWithScheme(virtualHost, member.guard, member.stripAccessHeaders, member.defaultRedirectScheme)
			if err != nil {
				return nil, err
			}
			if guards == nil && member.guard != ir.GuardBlocked && member.access != nil && member.access.OptionsPreflightBypass {
				preflighted, err := corsPreflightRoutes(translated.Routes, false)
				if err != nil {
					return nil, err
				}
				translated.Routes = preflighted
			}
			if err := guards.enforce(translated, member); err != nil {
				return nil, err
			}
			if memberRBACPerRoute != nil {
				if translated.TypedPerFilterConfig == nil {
					translated.TypedPerFilterConfig = make(map[string]*anypb.Any, 1)
				}
				translated.TypedPerFilterConfig[rbacFilterName] = memberRBACPerRoute
			}
			routeConfig.VirtualHosts = append(routeConfig.VirtualHosts, translated)
		}
	}
	claimed := func(hostname string) bool {
		normalized := ir.NormalizeHostname(hostname)
		for _, member := range members {
			if _, ok := member.virtualHostIndex[normalized]; ok {
				return true
			}
		}
		return false
	}
	shadowed := make(map[string]struct{})
	for _, member := range members {
		for _, hostname := range protectedExactClaims(member, groups) {
			if _, blocked := blockedDomains[hostname]; blocked {
				continue
			}
			if _, done := shadowed[hostname]; done || claimed(hostname) {
				continue
			}
			shadowed[hostname] = struct{}{}
			blocked, err := buildDomainVirtualHost(ir.VirtualHost{
				Name: resourceName("protected-"+hostname, "protected-host"), Hostname: hostname,
			}, ir.GuardBlocked, true)
			if err != nil {
				return nil, err
			}
			if err := guards.disable(blocked); err != nil {
				return nil, err
			}
			routeConfig.VirtualHosts = append(routeConfig.VirtualHosts, blocked)
		}
	}
	if misdirectedCatchAll {
		misdirectedNames = append(misdirectedNames, "*")
	}
	for _, hostname := range misdirectedNames {
		misdirected := misdirectedVirtualHost(hostname)
		if err := guards.disable(misdirected); err != nil {
			return nil, err
		}
		routeConfig.VirtualHosts = append(routeConfig.VirtualHosts, misdirected)
	}
	return routeConfig, nil
}

// chainGuards enforces each member's guard per virtual host when route groups
// with different guards share one filter chain. One jwt_authn filter carries a
// requirement per Access guard, and every virtual host names its own: a
// Forwarding Access host requires its JWT, while Blocked, unprotected, and
// misdirected hosts answer locally or forward without one, exactly as they do
// on a chain of their own. A nil *chainGuards is a chain of one group, whose
// filter enforces the group's guard on every host.
type chainGuards struct {
	// providers maps a requirement name to the Access guard it verifies.
	providers map[string]*ir.AccessGuard
	// requirements maps a member key to its requirement name; a member that
	// verifies no JWT has none.
	requirements map[string]string
}

type jwksSource struct {
	host string
	name string
}

func newChainGuards(members []routeGroup) (*chainGuards, error) {
	if len(members) < 2 {
		return nil, nil
	}
	guards := &chainGuards{providers: make(map[string]*ir.AccessGuard), requirements: make(map[string]string)}
	accessKeys := make(map[string]string)
	for _, member := range members {
		if member.guard == ir.GuardBlocked || member.access == nil {
			continue
		}
		name := "cloudflare-access-" + shortHash(member.accessKey)
		if existing, ok := accessKeys[name]; ok && existing != member.accessKey {
			return nil, fmt.Errorf("access guards of protection domain %q collide on JWT requirement %q", member.name, name)
		}
		accessKeys[name] = member.accessKey
		guards.providers[name] = member.access
		guards.requirements[member.key] = name
	}
	return guards, nil
}

// httpFilters returns the shared chain's HTTP filters and the JWKS sources
// its providers fetch.
func (guards *chainGuards) httpFilters(includePassthroughRBAC bool) ([]*hcmv3.HttpFilter, []jwksSource, error) {
	if len(guards.providers) == 0 {
		filters, err := httpFilters(nil, nil, includePassthroughRBAC)
		return filters, nil, err
	}
	names := make([]string, 0, len(guards.providers))
	for name := range guards.providers {
		names = append(names, name)
	}
	sort.Strings(names)
	jwt := &jwtauthnv3.JwtAuthentication{
		Providers:      make(map[string]*jwtauthnv3.JwtProvider, 2*len(names)),
		RequirementMap: make(map[string]*jwtauthnv3.JwtRequirement, len(names)),
		// Every virtual host names its requirement. A request that resolves
		// none still has to present a JWT rather than pass unverified.
		Rules: []*jwtauthnv3.RequirementRule{{
			Match:           &routev3.RouteMatch{PathSpecifier: &routev3.RouteMatch_Prefix{Prefix: "/"}},
			RequirementType: &jwtauthnv3.RequirementRule_Requires{Requires: jwtRequirementAny(names[0], names[0]+"-cookie")},
		}},
	}
	sources := make([]jwksSource, 0, len(names))
	for _, name := range names {
		headerProvider, cookieProvider, jwksHost, jwksName, err := accessJWTProviders(guards.providers[name])
		if err != nil {
			return nil, nil, err
		}
		cookieName := name + "-cookie"
		jwt.Providers[name] = headerProvider
		jwt.Providers[cookieName] = cookieProvider
		jwt.RequirementMap[name] = jwtRequirementAny(name, cookieName)
		sources = append(sources, jwksSource{host: jwksHost, name: jwksName})
	}
	filters, err := httpFilters(jwt, nil, includePassthroughRBAC)
	return filters, sources, err
}

// enforce applies member's guard to its virtual host on a shared chain. An
// OPTIONS preflight bypass becomes an OPTIONS twin ahead of every route that
// skips JWT verification, so preflights route exactly as the original
// requests would.
func (guards *chainGuards) enforce(virtualHost *routev3.VirtualHost, member routeGroup) error {
	if guards == nil || len(guards.providers) == 0 {
		return nil
	}
	requirement := guards.requirements[member.key]
	if err := setJWTRequirement(&virtualHost.TypedPerFilterConfig, requirement); err != nil {
		return err
	}
	if requirement == "" || !member.access.OptionsPreflightBypass {
		return nil
	}
	routes, err := corsPreflightRoutes(virtualHost.Routes, true)
	if err != nil {
		return err
	}
	virtualHost.Routes = routes
	return nil
}

func corsPreflightRoutes(inRoutes []*routev3.Route, setPerRouteDisable bool) ([]*routev3.Route, error) {
	routes := make([]*routev3.Route, 0, 2*len(inRoutes))
	for _, route := range inRoutes {
		if routeHasMethodMatcher(route.Match) {
			if routeMatchesExactMethod(route.Match, "OPTIONS") {
				preflight, err := newCORSPreflightRoute(route, false, setPerRouteDisable)
				if err != nil {
					return nil, err
				}
				routes = append(routes, preflight, route)
			} else {
				routes = append(routes, route)
			}
			continue
		}
		preflight, err := newCORSPreflightRoute(route, true, setPerRouteDisable)
		if err != nil {
			return nil, err
		}
		routes = append(routes, preflight, route)
	}
	return routes, nil
}

func newCORSPreflightRoute(route *routev3.Route, addMethodMatcher, setPerRouteDisable bool) (*routev3.Route, error) {
	preflight := proto.Clone(route).(*routev3.Route)
	preflight.Name = route.Name + "-options-preflight"
	if preflight.Match == nil {
		preflight.Match = &routev3.RouteMatch{}
	}
	if addMethodMatcher {
		preflight.Match.Headers = append(preflight.Match.Headers, &routev3.HeaderMatcher{
			Name:                 ":method",
			HeaderMatchSpecifier: &routev3.HeaderMatcher_StringMatch{StringMatch: exactStringMatcher("OPTIONS")},
		})
	}
	for _, header := range []string{"origin", "access-control-request-method"} {
		if !routeHasHeaderMatcher(preflight.Match, header) {
			preflight.Match.Headers = append(preflight.Match.Headers, nonEmptyHeaderMatcher(header))
		}
	}
	for _, header := range ir.ReservedAccessHeaders {
		preflight.RequestHeadersToRemove = appendUnique(preflight.RequestHeadersToRemove, header)
	}
	stripRouteEntryAccessHeaders(preflight)
	if setPerRouteDisable {
		if err := setJWTRequirement(&preflight.TypedPerFilterConfig, ""); err != nil {
			return nil, err
		}
	}
	return preflight, nil
}

func routeHasHeaderMatcher(match *routev3.RouteMatch, name string) bool {
	if match == nil {
		return false
	}
	for _, header := range match.Headers {
		if strings.EqualFold(header.Name, name) {
			return true
		}
	}
	return false
}

func corsPreflightJWTHeaders() []*routev3.HeaderMatcher {
	return []*routev3.HeaderMatcher{
		{
			Name:                 ":method",
			HeaderMatchSpecifier: &routev3.HeaderMatcher_StringMatch{StringMatch: exactStringMatcher("OPTIONS")},
		},
		nonEmptyHeaderMatcher("origin"),
		nonEmptyHeaderMatcher("access-control-request-method"),
	}
}

func nonEmptyHeaderMatcher(name string) *routev3.HeaderMatcher {
	return &routev3.HeaderMatcher{
		Name: name,
		HeaderMatchSpecifier: &routev3.HeaderMatcher_StringMatch{
			StringMatch: &matcherv3.StringMatcher{
				MatchPattern: &matcherv3.StringMatcher_SafeRegex{
					SafeRegex: &matcherv3.RegexMatcher{Regex: ".+"},
				},
			},
		},
	}
}

func routeHasMethodMatcher(match *routev3.RouteMatch) bool {
	if match == nil {
		return false
	}
	for _, header := range match.Headers {
		if header.Name == ":method" {
			return true
		}
	}
	return false
}

func routeMatchesExactMethod(match *routev3.RouteMatch, method string) bool {
	if match == nil {
		return false
	}
	for _, header := range match.Headers {
		if header.Name == ":method" && header.GetStringMatch().GetExact() == method {
			return true
		}
	}
	return false
}

// disable exempts a locally answered virtual host on a shared chain from JWT
// verification.
func (guards *chainGuards) disable(virtualHost *routev3.VirtualHost) error {
	if guards == nil || len(guards.providers) == 0 {
		return nil
	}
	return setJWTRequirement(&virtualHost.TypedPerFilterConfig, "")
}

// setJWTRequirement sets the jwt_authn per-route config: verify requirement,
// or skip verification when requirement is empty.
func setJWTRequirement(configs *map[string]*anypb.Any, requirement string) error {
	config := &jwtauthnv3.PerRouteConfig{RequirementSpecifier: &jwtauthnv3.PerRouteConfig_Disabled{Disabled: true}}
	if requirement != "" {
		config.RequirementSpecifier = &jwtauthnv3.PerRouteConfig_RequirementName{RequirementName: requirement}
	}
	typed, err := marshalValidatedAny(config, "JWT per-route config")
	if err != nil {
		return err
	}
	if *configs == nil {
		*configs = make(map[string]*anypb.Any, 1)
	}
	(*configs)[jwtFilterName] = typed
	return nil
}

func ensureTLSInspector(listener *listenerv3.Listener) error {
	for _, filter := range listener.ListenerFilters {
		if filter.Name == "envoy.filters.listener.tls_inspector" {
			return nil
		}
	}
	typed, err := marshalValidatedAny(&tlsinspectorv3.TlsInspector{}, "TLS inspector")
	if err != nil {
		return err
	}
	listener.ListenerFilters = append(listener.ListenerFilters, &listenerv3.ListenerFilter{
		Name:       "envoy.filters.listener.tls_inspector",
		ConfigType: &listenerv3.ListenerFilter_TypedConfig{TypedConfig: typed},
	})
	return nil
}

func buildHTTPFiltersWithRBAC(access *ir.AccessGuard, scopeRBAC *httprbacv3.RBAC) ([]*hcmv3.HttpFilter, string, string, error) {
	if access == nil {
		filters, err := httpFilters(nil, scopeRBAC, false)
		return filters, "", "", err
	}
	headerProvider, cookieProvider, jwksHost, jwksName, err := accessJWTProviders(access)
	if err != nil {
		return nil, "", "", err
	}
	jwt := &jwtauthnv3.JwtAuthentication{
		Providers: map[string]*jwtauthnv3.JwtProvider{
			"cloudflare-access":        headerProvider,
			"cloudflare-access-cookie": cookieProvider,
		},
	}
	if access.OptionsPreflightBypass {
		jwt.Rules = append(jwt.Rules, &jwtauthnv3.RequirementRule{Match: &routev3.RouteMatch{
			PathSpecifier: &routev3.RouteMatch_Prefix{Prefix: "/"},
			Headers:       corsPreflightJWTHeaders(),
		}})
	}
	jwt.Rules = append(jwt.Rules, &jwtauthnv3.RequirementRule{
		Match:           &routev3.RouteMatch{PathSpecifier: &routev3.RouteMatch_Prefix{Prefix: "/"}},
		RequirementType: &jwtauthnv3.RequirementRule_Requires{Requires: jwtRequirementAny("cloudflare-access", "cloudflare-access-cookie")},
	})
	filters, err := httpFilters(jwt, scopeRBAC, false)
	if err != nil {
		return nil, "", "", err
	}
	return filters, jwksHost, jwksName, nil
}

func jwtRequirementAny(names ...string) *jwtauthnv3.JwtRequirement {
	reqs := make([]*jwtauthnv3.JwtRequirement, 0, len(names))
	for _, name := range names {
		reqs = append(reqs, &jwtauthnv3.JwtRequirement{
			RequiresType: &jwtauthnv3.JwtRequirement_ProviderName{ProviderName: name},
		})
	}
	return &jwtauthnv3.JwtRequirement{
		RequiresType: &jwtauthnv3.JwtRequirement_RequiresAny{
			RequiresAny: &jwtauthnv3.JwtRequirementOrList{Requirements: reqs},
		},
	}
}

// accessJWTProviders returns separate header and cookie jwt_authn providers
// sharing remote JWKS so a valid Cf-Access-Jwt-Assertion header (including
// Service Token assertions) is never rejected because of an expired/unrelated
// CF_Authorization cookie.
func accessJWTProviders(access *ir.AccessGuard) (*jwtauthnv3.JwtProvider, *jwtauthnv3.JwtProvider, string, string, error) {
	jwksHost := normalizeAuthDomain(access.AuthDomain)
	audiences := access.AUDs
	if jwksHost == "" || len(audiences) == 0 {
		return nil, nil, "", "", errors.New("protected domain requires authDomain and at least one AUD")
	}
	jwksName := "flareway-jwks-" + shortHash(jwksHost)
	newRemoteJWKS := func() *jwtauthnv3.JwtProvider_RemoteJwks {
		return &jwtauthnv3.JwtProvider_RemoteJwks{RemoteJwks: &jwtauthnv3.RemoteJwks{
			HttpUri: &corev3.HttpUri{
				Uri:              "https://" + jwksHost + "/cdn-cgi/access/certs",
				HttpUpstreamType: &corev3.HttpUri_Cluster{Cluster: jwksName},
				Timeout:          durationpb.New(10 * time.Second),
			},
			CacheDuration: durationpb.New(5 * time.Minute),
			AsyncFetch: &jwtauthnv3.JwksAsyncFetch{
				FastListener:          true,
				FailedRefetchDuration: durationpb.New(5 * time.Second),
			},
			RetryPolicy: &corev3.RetryPolicy{
				RetryBackOff: &corev3.BackoffStrategy{
					BaseInterval: durationpb.New(100 * time.Millisecond),
					MaxInterval:  durationpb.New(time.Second),
				},
				NumRetries: wrapperspb.UInt32(2),
			},
		}}
	}
	headerProvider := &jwtauthnv3.JwtProvider{
		Issuer:                 "https://" + jwksHost,
		Audiences:              audiences,
		JwksSourceSpecifier:    newRemoteJWKS(),
		FromHeaders:            []*jwtauthnv3.JwtHeader{{Name: "Cf-Access-Jwt-Assertion"}},
		Forward:                true,
		FailedStatusInMetadata: "flareway_auth_failure",
	}
	cookieProvider := &jwtauthnv3.JwtProvider{
		Issuer:                 "https://" + jwksHost,
		Audiences:              audiences,
		JwksSourceSpecifier:    newRemoteJWKS(),
		FromCookies:            []string{"CF_Authorization"},
		Forward:                true,
		FailedStatusInMetadata: "flareway_auth_failure",
	}
	return headerProvider, cookieProvider, jwksHost, jwksName, nil
}

// httpFiltersWithJWT returns the HTTP filter chain without RBAC scope enforcement.
func httpFiltersWithJWT(jwt *jwtauthnv3.JwtAuthentication) ([]*hcmv3.HttpFilter, error) {
	return httpFilters(jwt, nil, false)
}

// httpFilters returns the HTTP filter chain: jwt_authn when jwt is set,
// optional rbac scope filter (enforced after HCM path normalization), then CORS
// and the router.
func httpFilters(jwt *jwtauthnv3.JwtAuthentication, scopeRBAC *httprbacv3.RBAC, includePassthroughRBAC bool) ([]*hcmv3.HttpFilter, error) {
	filters := make([]*hcmv3.HttpFilter, 0, 4)
	if jwt != nil {
		typedJWT, err := marshalDeterministicAny(jwt, "JWT filter config")
		if err != nil {
			return nil, err
		}
		filters = append(filters, &hcmv3.HttpFilter{
			Name:       jwtFilterName,
			ConfigType: &hcmv3.HttpFilter_TypedConfig{TypedConfig: typedJWT},
		})
	}
	if scopeRBAC != nil || includePassthroughRBAC {
		rbacCfg := scopeRBAC
		if rbacCfg == nil {
			rbacCfg = &httprbacv3.RBAC{}
		}
		typedRBAC, err := marshalDeterministicAny(rbacCfg, "RBAC scope filter")
		if err != nil {
			return nil, err
		}
		filters = append(filters, &hcmv3.HttpFilter{
			Name:       rbacFilterName,
			ConfigType: &hcmv3.HttpFilter_TypedConfig{TypedConfig: typedRBAC},
		})
	}
	typedCORS, err := marshalValidatedAny(&corsv3.Cors{}, "CORS filter")
	if err != nil {
		return nil, err
	}
	filters = append(filters, &hcmv3.HttpFilter{
		Name:       corsFilterName,
		ConfigType: &hcmv3.HttpFilter_TypedConfig{TypedConfig: typedCORS},
	})
	typedRouter, err := marshalValidatedAny(&routerv3.Router{}, "router filter")
	if err != nil {
		return nil, err
	}

	filters = append(filters, &hcmv3.HttpFilter{
		Name:       routerFilterName,
		ConfigType: &hcmv3.HttpFilter_TypedConfig{TypedConfig: typedRouter},
	})
	return filters, nil
}

func ingressPathsCoverRoot(paths []ir.PathMatch) bool {
	for _, p := range paths {
		if (p.Type == ir.PathMatchPathPrefix || p.Type == "") && strings.TrimRight(p.Value, "/") == "" {
			return true
		}
	}
	return false
}

func buildIngressScopeRBAC(paths []ir.PathMatch) (*httprbacv3.RBAC, error) {
	if len(paths) == 0 {
		return nil, nil
	}
	permissions := make([]*configrbacv3.Permission, 0, len(paths))
	for _, p := range paths {
		var perm *configrbacv3.Permission
		switch p.Type {
		case ir.PathMatchExact:
			perm = &configrbacv3.Permission{
				Rule: &configrbacv3.Permission_UrlPath{
					UrlPath: &matcherv3.PathMatcher{
						Rule: &matcherv3.PathMatcher_Path{Path: exactStringMatcher(p.Value)},
					},
				},
			}
		case ir.PathMatchRegularExpression:
			if _, err := regexMatcher(p.Value); err != nil {
				return nil, fmt.Errorf("scope RBAC regex %q: %w", p.Value, err)
			}
			safeRegex, err := regexMatcher("^(?:" + p.Value + ")$")
			if err != nil {
				return nil, fmt.Errorf("scope RBAC regex %q: %w", p.Value, err)
			}
			perm = &configrbacv3.Permission{
				Rule: &configrbacv3.Permission_UrlPath{
					UrlPath: &matcherv3.PathMatcher{
						Rule: &matcherv3.PathMatcher_Path{
							Path: &matcherv3.StringMatcher{MatchPattern: &matcherv3.StringMatcher_SafeRegex{SafeRegex: safeRegex}},
						},
					},
				},
			}
		case ir.PathMatchPathPrefix, "":
			trimmed := strings.TrimRight(p.Value, "/")
			if trimmed == "" {
				perm = &configrbacv3.Permission{Rule: &configrbacv3.Permission_Any{Any: true}}
			} else {
				safeRegex, err := regexMatcher("^" + regexp.QuoteMeta(trimmed) + "(/.*|$)")
				if err != nil {
					return nil, err
				}
				perm = &configrbacv3.Permission{
					Rule: &configrbacv3.Permission_UrlPath{
						UrlPath: &matcherv3.PathMatcher{
							Rule: &matcherv3.PathMatcher_Path{
								Path: &matcherv3.StringMatcher{MatchPattern: &matcherv3.StringMatcher_SafeRegex{SafeRegex: safeRegex}},
							},
						},
					},
				}
			}
		default:
			return nil, fmt.Errorf("unsupported ingress scope path type %q", p.Type)
		}
		permissions = append(permissions, perm)
	}
	return &httprbacv3.RBAC{
		Rules: &configrbacv3.RBAC{
			Action: configrbacv3.RBAC_ALLOW,
			Policies: map[string]*configrbacv3.Policy{
				"ingress-scope": {
					Permissions: permissions,
					Principals:  []*configrbacv3.Principal{{Identifier: &configrbacv3.Principal_Any{Any: true}}},
				},
			},
		},
	}, nil
}
func protectedExactClaims(current routeGroup, groups []routeGroup) []string {
	if current.protected || !current.stripAccessHeaders {
		return nil
	}
	wildcards := make([]string, 0)
	for _, virtualHost := range current.virtualHosts {
		normalized := ir.NormalizeHostname(virtualHost.Hostname)
		if strings.HasPrefix(normalized, "*.") {
			wildcards = append(wildcards, normalized)
		}
	}
	if len(wildcards) == 0 {
		return nil
	}
	claims := make([]string, 0)
	for _, candidate := range groups {
		if !candidate.protected {
			continue
		}
		if current.exposure != "" && candidate.exposure != "" && candidate.exposure != current.exposure {
			continue
		}
		for _, virtualHost := range candidate.virtualHosts {
			hostname := ir.NormalizeHostname(virtualHost.Hostname)
			if hostname == "" || hostname == "*" || strings.HasPrefix(hostname, "*.") {
				continue
			}
			for _, wildcard := range wildcards {
				if ir.WildcardMatches(wildcard, hostname) && virtualHostsOverlapPaths(current.virtualHosts, wildcard, virtualHost) {
					claims = appendUnique(claims, hostname)
					break
				}
			}
		}
	}
	sort.Strings(claims)
	return claims
}

func virtualHostsOverlapPaths(currentHosts []ir.VirtualHost, wildcard string, protectedHost ir.VirtualHost) bool {
	normalizedWildcard := ir.NormalizeHostname(wildcard)
	var currentRoutes []ir.Route
	for _, vh := range currentHosts {
		if ir.NormalizeHostname(vh.Hostname) == normalizedWildcard {
			currentRoutes = append(currentRoutes, vh.Routes...)
		}
	}
	if len(currentRoutes) == 0 || len(protectedHost.Routes) == 0 {
		return true
	}
	for _, a := range currentRoutes {
		for _, b := range protectedHost.Routes {
			if a.Match.Overlaps(b.Match) {
				return true
			}
		}
	}
	return false
}

// otherTLSClaims returns the server names other filter chains on the bind of
// members claim, and whether one of them is the bind's catch-all chain.
func otherTLSClaims(members, groups []routeGroup) ([]string, bool) {
	current := members[0]
	if current.tlsSecret == "" {
		return nil, false
	}
	names := make([]string, 0)
	catchAll := false
	for _, candidate := range groups {
		if candidate.tlsSecret == "" || candidate.address != current.address || candidate.port != current.port ||
			slices.ContainsFunc(members, func(member routeGroup) bool { return member.key == candidate.key }) {
			continue
		}
		if len(candidate.serverNames) == 0 {
			catchAll = true
			continue
		}
		for _, hostname := range candidate.serverNames {
			canonical := ir.NormalizeHostname(hostname)
			if canonical != "" {
				names = appendUnique(names, canonical)
			}
		}
	}
	sort.Strings(names)
	return names, catchAll
}

func misdirectedVirtualHost(hostname string) *routev3.VirtualHost {
	return &routev3.VirtualHost{
		Name:    resourceName("misdirected-"+hostname, "misdirected"),
		Domains: []string{hostname},
		Routes: []*routev3.Route{{
			Name:  resourceName("misdirected-"+hostname, "misdirected"),
			Match: &routev3.RouteMatch{PathSpecifier: &routev3.RouteMatch_Prefix{Prefix: "/"}},
			Action: &routev3.Route_DirectResponse{DirectResponse: &routev3.DirectResponseAction{
				Status: 421,
			}},
		}},
	}
}
func jwtFailureLocalReplyConfig() *hcmv3.LocalReplyConfig {
	status403 := &accesslogv3.AccessLogFilter{
		FilterSpecifier: &accesslogv3.AccessLogFilter_StatusCodeFilter{
			StatusCodeFilter: &accesslogv3.StatusCodeFilter{
				Comparison: &accesslogv3.ComparisonFilter{
					Op:    accesslogv3.ComparisonFilter_EQ,
					Value: &corev3.RuntimeUInt32{DefaultValue: 403},
				},
			},
		},
	}
	jwtFailure := &accesslogv3.AccessLogFilter{
		FilterSpecifier: &accesslogv3.AccessLogFilter_MetadataFilter{
			MetadataFilter: &accesslogv3.MetadataFilter{
				Matcher: &matcherv3.MetadataMatcher{
					Filter: jwtFilterName,
					Path: []*matcherv3.MetadataMatcher_PathSegment{
						{Segment: &matcherv3.MetadataMatcher_PathSegment_Key{Key: "flareway_auth_failure"}},
						{Segment: &matcherv3.MetadataMatcher_PathSegment_Key{Key: "code"}},
					},
					Value: &matcherv3.ValueMatcher{
						MatchPattern: &matcherv3.ValueMatcher_PresentMatch{PresentMatch: true},
					},
				},
				MatchIfKeyNotFound: wrapperspb.Bool(false),
			},
		},
	}
	return &hcmv3.LocalReplyConfig{Mappers: []*hcmv3.ResponseMapper{{
		Filter: &accesslogv3.AccessLogFilter{
			FilterSpecifier: &accesslogv3.AccessLogFilter_AndFilter{
				AndFilter: &accesslogv3.AndFilter{Filters: []*accesslogv3.AccessLogFilter{status403, jwtFailure}},
			},
		},
		StatusCode: wrapperspb.UInt32(401),
	}}}
}

func canonicalGateway(gw *ir.Gateway) *ir.Gateway {
	canonical := *gw
	canonical.Domains = slices.Clone(gw.Domains)
	for i := range canonical.Domains {
		if canonical.Domains[i].Access == nil {
			continue
		}
		access := *canonical.Domains[i].Access
		access.AUDs = access.CanonicalAUDs()
		canonical.Domains[i].Access = &access
	}
	return &canonical
}

func desiredVersion(gw *ir.Gateway, streamIdleTimeout time.Duration) (string, error) {
	payload := struct {
		Gateway           *ir.Gateway `json:"gateway"`
		StreamIdleTimeout string      `json:"streamIdleTimeout"`
	}{Gateway: gw, StreamIdleTimeout: streamIdleTimeout.String()}
	data, err := json.Marshal(payload)
	if err != nil {
		return "", fmt.Errorf("marshal desired xDS state: %w", err)
	}
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:]), nil
}

func toResources[T cachetypes.Resource](values []T) []cachetypes.Resource {
	out := make([]cachetypes.Resource, len(values))
	for i := range values {
		out[i] = values[i]
	}
	return out
}

func normalizeAuthDomain(value string) string {
	value = strings.TrimSpace(value)
	value = strings.TrimPrefix(value, "https://")
	value = strings.TrimPrefix(value, "http://")
	return strings.Trim(value, "/")
}

func resourceName(value, fallback string) string {
	value = strings.TrimSpace(value)
	if value == "" {
		value = fallback
	}
	var out strings.Builder
	lastDash := false
	for _, char := range strings.ToLower(value) {
		if unicode.IsLetter(char) || unicode.IsDigit(char) || char == '.' || char == '_' {
			out.WriteRune(char)
			lastDash = false
			continue
		}
		if !lastDash {
			out.WriteByte('-')
			lastDash = true
		}
	}
	name := strings.Trim(out.String(), "-")
	if name == "" {
		return fallback
	}
	return name
}

func shortHash(value string) string {
	sum := sha256.Sum256([]byte(value))
	return hex.EncodeToString(sum[:4])
}

func mergeVirtualHosts(group *routeGroup, incoming []ir.VirtualHost) {
	for _, virtualHost := range incoming {
		hostname := ir.NormalizeHostname(virtualHost.Hostname)
		if hostname == "" {
			hostname = "*"
		}
		index, exists := group.virtualHostIndex[hostname]
		if !exists {
			group.virtualHostIndex[hostname] = len(group.virtualHosts)
			group.virtualHosts = append(group.virtualHosts, virtualHost)
			continue
		}
		existing := &group.virtualHosts[index]
		seenNames := make(map[string]struct{}, len(existing.Routes))
		forwarding := make([]ir.Route, 0, len(existing.Routes)+len(virtualHost.Routes))
		var denied []ir.Route
		for _, current := range existing.Routes {
			seenNames[current.Name] = struct{}{}
			if current.AccessDenied {
				denied = append(denied, current)
			} else {
				forwarding = append(forwarding, current)
			}
		}
		for _, route := range virtualHost.Routes {
			if _, duplicate := seenNames[route.Name]; duplicate {
				continue
			}
			seenNames[route.Name] = struct{}{}
			if route.AccessDenied {
				denied = append(denied, route)
			} else {
				forwarding = append(forwarding, route)
			}
		}
		sort.SliceStable(forwarding, func(i, j int) bool {
			return ir.CompareRoutes(forwarding[i], forwarding[j]) < 0
		})
		existing.Routes = ir.InsertAccessDeniedRoutes(forwarding, denied)
	}
}

func appendUnique(values []string, value string) []string {
	for _, existing := range values {
		if existing == value {
			return values
		}
	}
	return append(values, value)
}

type validatableProto interface {
	proto.Message
	ValidateAll() error
}

func marshalValidatedAny(msg validatableProto, label string) (*anypb.Any, error) {
	if err := msg.ValidateAll(); err != nil {
		return nil, fmt.Errorf("invalid %s: %w", label, err)
	}
	typed, err := anypb.New(msg)
	if err != nil {
		return nil, fmt.Errorf("marshal %s: %w", label, err)
	}
	return typed, nil
}

// marshalDeterministicAny validates msg and marshals it deterministically so
// protobuf maps yield identical resource versions across reconciliations.
func marshalDeterministicAny(msg validatableProto, label string) (*anypb.Any, error) {
	if err := msg.ValidateAll(); err != nil {
		return nil, fmt.Errorf("invalid %s: %w", label, err)
	}
	typed := &anypb.Any{}
	if err := anypb.MarshalFrom(typed, msg, proto.MarshalOptions{Deterministic: true}); err != nil {
		return nil, fmt.Errorf("marshal %s: %w", label, err)
	}
	return typed, nil
}

func validateEnvoySlice[T validatableProto](items []T, kind string) error {
	for i, item := range items {
		if err := item.ValidateAll(); err != nil {
			return fmt.Errorf("invalid xDS %s[%d]: %w", kind, i, err)
		}
	}
	return nil
}
