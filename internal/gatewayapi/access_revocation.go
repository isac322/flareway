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
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"slices"
	"strings"

	"k8s.io/apimachinery/pkg/api/meta"
	"k8s.io/apimachinery/pkg/types"
	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"

	v1alpha1 "github.com/isac322/flareway/api/v1alpha1"
	"github.com/isac322/flareway/internal/dataplane"
	"github.com/isac322/flareway/internal/ir"
)

// AccessRevocationAnnotation latches an AccessApplication revocation until
// every issued token is revoked and the data plane blocks its hosts.
const AccessRevocationAnnotation = "flareway.bhyoo.com/access-revocation"

// AccessRevocationLatch is the persisted JSON claim set stored in
// AccessRevocationAnnotation across AccessApplication and Gateway reconciles.
type AccessRevocationLatch struct {
	Claims        []AccessRevocationClaim `json:"claims"`
	TokensRevoked bool                    `json:"tokensRevoked,omitempty"`
}

// AccessRevocationClaim records one host/protection-domain pair that must stop
// forwarding before token revocation and latch clearance may finish.
type AccessRevocationClaim struct {
	Tunnel           string `json:"tunnel"`
	ProtectionDomain string `json:"protectionDomain"`
	Hostname         string `json:"hostname"`
	BaselineVersion  int64  `json:"baselineVersion"`
}

// ParseAccessRevocationLatch decodes the JSON latch payload in
// AccessRevocationAnnotation. Non-JSON placeholder strings return (zero, false)
// so callers continue to treat unparsed latches as unreleased.
func ParseAccessRevocationLatch(raw string) (AccessRevocationLatch, bool) {
	if raw == "" {
		return AccessRevocationLatch{}, false
	}
	var latch AccessRevocationLatch
	if err := json.Unmarshal([]byte(raw), &latch); err != nil {
		return AccessRevocationLatch{}, false
	}
	return latch, true
}

// AccessRevocationLatchDigest returns the deterministic SHA-256 hex digest
// binding application UID to canonicalized revocation latch claims. Returns ""
// when uid is empty so callers fail closed.
func AccessRevocationLatchDigest(uid types.UID, claims []AccessRevocationClaim) string {
	if uid == "" {
		return ""
	}
	canonical := slices.Clone(claims)
	slices.SortFunc(canonical, func(left, right AccessRevocationClaim) int {
		return strings.Compare(
			fmt.Sprintf("%s\x00%s\x00%s\x00%d", left.Tunnel, left.ProtectionDomain, left.Hostname, left.BaselineVersion),
			fmt.Sprintf("%s\x00%s\x00%s\x00%d", right.Tunnel, right.ProtectionDomain, right.Hostname, right.BaselineVersion),
		)
	})
	canonical = slices.Compact(canonical)
	if canonical == nil {
		canonical = []AccessRevocationClaim{}
	}
	encoded, err := json.Marshal(canonical)
	if err != nil {
		return ""
	}
	h := sha256.New()
	_, _ = fmt.Fprintf(h, "%s\x00", uid)
	_, _ = h.Write(encoded)
	return hex.EncodeToString(h.Sum(nil))
}

// AccessRevocationTombstone is a data plane of a revoked AccessApplication
// that keeps serving its hosts as a Blocked protection domain. The applied
// tunnel configuration still routes those hosts to EnvoyPort, so the
// tombstone must stay bound there, no live listener or domain may take it, and
// nothing else may serve its hosts except as Blocked: on every public listener
// for a public tombstone, or on its own listener for a private one.
type AccessRevocationTombstone struct {
	// Key identifies the tombstone as ProtectionDomain + "\x00" + Application.
	Key string
	// Application is the AccessApplication key in namespace/name form.
	Application string
	DataPlane   v1alpha1.AccessApplicationDataPlaneStatus
	// Hostnames are the sorted, lower-case hostnames the tombstone blocks.
	Hostnames []string
}

// AccessRevocationTombstones returns the data planes of revoked
// AccessApplications that the Gateway keeps serving as Blocked tombstones on
// tunnel, sorted by Key. A data plane is retained when its application is
// deleting or carries a revocation latch, it records tunnel, it names a
// protection domain, it still has hostnames to block, and live does not
// already compile the same protection domain for the same application.
func AccessRevocationTombstones(tunnel *v1alpha1.CloudflareTunnel, applications []v1alpha1.AccessApplication, live []ir.ProtectionDomain) []AccessRevocationTombstone {
	if tunnel == nil {
		return nil
	}
	existing := make(map[string]struct{}, len(live))
	for _, domain := range live {
		existing[domain.Name+"\x00"+domain.AccessApplication] = struct{}{}
	}
	tombstones := make([]AccessRevocationTombstone, 0)
	for index := range applications {
		application := &applications[index]
		rawLatch := application.Annotations[AccessRevocationAnnotation]
		if application.DeletionTimestamp.IsZero() && rawLatch == "" {
			continue
		}
		released := accessRevocationHoldReleased(application, rawLatch)
		applicationKey := application.Namespace + "/" + application.Name
		for _, dataPlane := range application.Status.DataPlanes {
			if dataPlane.Tunnel != tunnel.Name || dataPlane.ProtectionDomain == "" {
				continue
			}
			if released && !tunnelProtectionDomainForwarding(tunnel, dataPlane.ProtectionDomain, applicationKey) {
				continue
			}
			key := dataPlane.ProtectionDomain + "\x00" + applicationKey
			if _, found := existing[key]; found {
				continue
			}
			hostnames := retainedAccessHostnames(tunnel, application, dataPlane.ProtectionDomain, applicationKey)
			if len(hostnames) == 0 {
				continue
			}
			tombstones = append(tombstones, AccessRevocationTombstone{
				Key: key, Application: applicationKey, DataPlane: dataPlane, Hostnames: hostnames,
			})
			existing[key] = struct{}{}
		}
	}
	slices.SortFunc(tombstones, func(left, right AccessRevocationTombstone) int {
		return strings.Compare(left.Key, right.Key)
	})
	return tombstones
}

func accessRevocationHoldReleased(application *v1alpha1.AccessApplication, rawLatch string) bool {
	if application == nil || !application.DeletionTimestamp.IsZero() || application.UID == "" {
		return false
	}
	latch, ok := ParseAccessRevocationLatch(rawLatch)
	if !ok {
		return false
	}
	rev := application.Status.Revocation
	if rev == nil || !rev.Acknowledged || !rev.Released || rev.ObservedGeneration != application.Generation {
		return false
	}
	digest := AccessRevocationLatchDigest(application.UID, latch.Claims)
	if digest == "" || rev.LatchDigest != digest {
		return false
	}
	return application.Spec.ManagementPolicy == v1alpha1.ManagementPolicyObserveOnly || rev.TokensRevoked
}

func tunnelProtectionDomainForwarding(tunnel *v1alpha1.CloudflareTunnel, protectionDomain, applicationKey string) bool {
	for _, status := range tunnel.Status.Hostnames {
		if status.ProtectionDomain == protectionDomain &&
			status.AccessApplication == applicationKey &&
			status.Guard == v1alpha1.HostnameGuardForwarding {
			return true
		}
	}
	return false
}

// accessRevocationHolds is what the retained revocation tombstones hold in a
// translation: the Envoy ports they stay bound to and the hostnames they keep
// blocked. A nil *accessRevocationHolds holds nothing.
type accessRevocationHolds struct {
	// ports are the Envoy ports no live listener or Access host may bind.
	ports map[int32]struct{}
	// private hosts are held per listener: a private data plane only serves a
	// host inside that listener's virtual network.
	private map[accessRevocationListenerHost][]string
	// public hosts are held on the tunnel's public listeners: a public
	// hostname reaches any of them over the edge's ingress rules, so it cannot
	// be forwarded on one while a tombstone holds it on another. A private
	// domain gated by its own application's JWT never served a public host,
	// so a public hold does not apply there.
	public map[string][]string
}

type accessRevocationListenerHost struct {
	listener string
	hostname string
}

func (holds *accessRevocationHolds) addHost(m *map[string][]string, hostname string, application string) {
	applications := (*m)[hostname]
	if slices.Contains(applications, application) {
		return
	}
	if *m == nil {
		*m = make(map[string][]string)
	}
	(*m)[hostname] = append(applications, application)
	slices.Sort((*m)[hostname])
}

// newAccessRevocationHolds returns what the tombstones retained for
// in.CloudflareTunnel hold, given the live domains a translation produced, or
// nil when no tombstone is retained. Liveness depends only on domain names
// and owners, which neither reserved ports nor blocked guards change, so the
// holds computed from an unreserved translation are exact for the translation
// that applies them. When a tombstone holds a port, the fixed ports of private
// listeners are reserved too, so shifting the positional public sequence past
// the tombstone cannot land a public bind on a private bind.
func newAccessRevocationHolds(in Inputs, live []ir.ProtectionDomain) *accessRevocationHolds {
	tombstones := AccessRevocationTombstones(in.CloudflareTunnel, in.AccessApplications, live)
	if len(tombstones) == 0 {
		return nil
	}
	holds := &accessRevocationHolds{ports: make(map[int32]struct{}, len(tombstones))}
	for _, tombstone := range tombstones {
		if tombstone.DataPlane.EnvoyPort > 0 {
			holds.ports[tombstone.DataPlane.EnvoyPort] = struct{}{}
		}
		private := listenerExposure(in.CloudflareTunnel, tombstone.DataPlane.Listener) == v1alpha1.ExposurePrivate
		for _, hostname := range tombstone.Hostnames {
			if private {
				if holds.private == nil {
					holds.private = make(map[accessRevocationListenerHost][]string)
				}
				key := accessRevocationListenerHost{listener: string(tombstone.DataPlane.Listener), hostname: hostname}
				if !slices.Contains(holds.private[key], tombstone.Application) {
					holds.private[key] = append(holds.private[key], tombstone.Application)
					slices.Sort(holds.private[key])
				}
			} else {
				holds.addHost(&holds.public, hostname, tombstone.Application)
			}
		}
	}
	if len(holds.ports) > 0 {
		for _, listener := range in.Gateway.Spec.Listeners {
			if listenerExposure(in.CloudflareTunnel, listener.Name) == v1alpha1.ExposurePrivate {
				holds.ports[int32(listener.Port)] = struct{}{}
			}
		}
	}
	return holds
}

func (holds *accessRevocationHolds) reservedPorts() map[int32]struct{} {
	if holds == nil {
		return nil
	}
	return holds.ports
}

// holders returns the revoked AccessApplications whose tombstones keep
// hostname blocked on a listener with the given exposure. The holder of a
// public host applies on any public listener, the holder of a private host
// only on its own. A tombstone holding a wildcard holds every host under it:
// the edge and Envoy both resolve an exact host before a matching wildcard,
// so serving one would bypass the wildcard's block.
func (holds *accessRevocationHolds) holders(exposure, listener, hostname string) []string {
	if holds == nil || hostname == "" || hostname == "*" {
		return nil
	}
	hostname = strings.ToLower(strings.TrimSuffix(hostname, "."))
	candidates := []string{hostname}
	labels := strings.Split(strings.TrimPrefix(hostname, "*."), ".")
	for index := 1; index+1 < len(labels); index++ {
		candidates = append(candidates, "*."+strings.Join(labels[index:], "."))
	}
	result := make([]string, 0)
	for _, candidate := range candidates {
		if exposure == ir.ExposurePrivate {
			result = append(result, holds.private[accessRevocationListenerHost{listener: listener, hostname: candidate}]...)
		} else {
			result = append(result, holds.public[candidate]...)
		}
	}
	slices.Sort(result)
	return slices.Compact(result)
}

// held reports whether a tombstone keeps hostname blocked on a listener with
// the given exposure. Until that revocation is acknowledged, nothing else may
// serve the host there.
func (holds *accessRevocationHolds) held(exposure, listener, hostname string) bool {
	return len(holds.holders(exposure, listener, hostname)) > 0
}

// describe explains which of application's claimed hosts another revoked
// application's tombstone keeps blocked, or returns "" when none is.
func (holds *accessRevocationHolds) describe(in Inputs, claims []accessClaim, application string) string {
	notes := make([]string, 0)
	for _, claim := range claims {
		for _, holder := range holds.holders(string(listenerExposure(in.CloudflareTunnel, gatewayv1.SectionName(claim.listener))), claim.listener, claim.hostname) {
			if holder != application {
				notes = append(notes, fmt.Sprintf("%s on listener %s stays blocked until the revocation of AccessApplication %s is acknowledged", claim.hostname, claim.listener, holder))
			}
		}
	}
	slices.Sort(notes)
	return strings.Join(slices.Compact(notes), "; ")
}

// apply reshapes the domains serving a host a tombstone holds so nothing but
// a block serves it until the revocation is acknowledged. Each domain
// applyAccessApplications emits serves one host.
// Listener-level domains (unprotected, public carve-out, or blocked) are
// dropped: they share the listener's Envoy port with the listener's other
// hosts, so changing their guard there would split one bind into two, and the
// tombstone already blocks the host. Access domains take the tombstone's
// Blocked shape, so a private listener merges them into the tombstone's filter
// chain instead of adding a second chain for the same server name. It runs
// after domain names are final, so it never changes a name the tombstone set
// was computed from.
func (holds *accessRevocationHolds) apply(gateway *ir.Gateway) {
	if holds == nil {
		return
	}
	kept := gateway.Domains[:0]
	for _, domain := range gateway.Domains {
		held := false
		exposure := ""
		for _, listener := range gateway.Listeners {
			if listener.Name == domain.ListenerName {
				exposure = listener.Exposure
			}
		}
		for _, virtualHost := range domain.VirtualHosts {
			held = held || holds.held(exposure, domain.ListenerName, virtualHost.Hostname)
		}
		if held {
			if domain.AccessApplication == "" {
				continue
			}
			domain.Protected = true
			domain.Guard = ir.GuardBlocked
			domain.BlockReason = ir.BlockReasonRevocation
			domain.Access = nil
			domain.StripAccessHeaders = false
		}
		kept = append(kept, domain)
	}
	clear(gateway.Domains[len(kept):])
	gateway.Domains = kept
}

const (
	publicPortMin   int32 = 18080
	publicPortMax   int32 = 65535
	publicHashRange int32 = 40000
)

// PublicPortRange returns the inclusive Envoy port range allocated to public
// ProtectionDomains.
func PublicPortRange() (minPort, maxPort int32) {
	return publicPortMin, publicPortMax
}

// PublicDomainHashPort returns the deterministic initial hash port probed by
// public Envoy port allocation for (listenerName, domainName).
func PublicDomainHashPort(listenerName, domainName string) int32 {
	sum := sha256.Sum256([]byte(listenerName + "\x00" + domainName))
	return publicPortMin + int32(binary.BigEndian.Uint32(sum[:4])%uint32(publicHashRange))
}

// publicEnvoyPorts hands out loopback Envoy ports for public listeners and
// public Access domains. Persisted (listener, domain) bindings from
// CloudflareTunnel.Status.Listeners keep their recorded ports across
// reconciles and upgrades so adding or removing unrelated listeners never
// shifts existing ports. Unseen domains receive a deterministic unused port.
type publicEnvoyPorts struct {
	next                  int32
	reserved              map[int32]struct{}
	used                  map[int32]struct{}
	preClaimed            map[int32]struct{}
	stickyDomain          map[string]int32
	stickyByListener      map[string][]string
	stickyBase            map[string]int32
	stickyBaseFallback    map[string]int32
	legacyCarveOutPort    map[string]int32
	maxDisambigAttempts   int
	hasPersistedListeners bool
	allocs                *[]ir.PublicPortAllocation
}

func (ports *publicEnvoyPorts) record(op ir.PublicPortAllocOp, listenerName, domainName string, port int32, mustMatch bool) {
	if ports == nil || ports.allocs == nil {
		return
	}
	*ports.allocs = append(*ports.allocs, ir.PublicPortAllocation{
		Op:           op,
		ListenerName: listenerName,
		DomainName:   domainName,
		WantPort:     port,
		MustMatch:    mustMatch,
	})
}

func buildPublicPortSpec(in Inputs, reserved map[int32]struct{}) *ir.PublicPortSpec {
	spec := &ir.PublicPortSpec{}
	if len(reserved) > 0 {
		spec.HoldReservedPorts = make([]int32, 0, len(reserved))
		for port := range reserved {
			spec.HoldReservedPorts = append(spec.HoldReservedPorts, port)
		}
		slices.Sort(spec.HoldReservedPorts)
	}
	if in.Gateway != nil && len(in.Gateway.Spec.Listeners) > 0 {
		spec.SpecListeners = make([]ir.PublicPortListenerSpec, 0, len(in.Gateway.Spec.Listeners))
		for _, listener := range in.Gateway.Spec.Listeners {
			exposure := string(listenerExposure(in.CloudflareTunnel, listener.Name))
			wildcard := listener.Hostname != nil && *listener.Hostname != "" && isWildcardHostname(string(*listener.Hostname))
			exactPublic := exposure != ir.ExposurePrivate && !wildcard && listener.Hostname != nil && *listener.Hostname != ""
			spec.SpecListeners = append(spec.SpecListeners, ir.PublicPortListenerSpec{
				Name:        string(listener.Name),
				Exposure:    exposure,
				Wildcard:    wildcard,
				ExactPublic: exactPublic,
				Port:        int32(listener.Port),
			})
		}
	}
	if in.CloudflareTunnel != nil && in.CloudflareTunnel.Status.DeletedAt == nil && len(in.CloudflareTunnel.Status.Listeners) > 0 {
		spec.HasPersistedListeners = true
	}
	return spec
}

// TunnelPromotionCommitted reports whether the latest desired Tunnel
// configuration has been durably applied and committed (ConfigApplied=True).
func TunnelPromotionCommitted(tunnel *v1alpha1.CloudflareTunnel) bool {
	if tunnel == nil || tunnel.Status.DeletedAt != nil {
		return false
	}
	return tunnel.Status.ConfigVersion.Desired > 0 &&
		tunnel.Status.ConfigVersion.Applied == tunnel.Status.ConfigVersion.Desired &&
		meta.IsStatusConditionTrue(tunnel.Status.Conditions, v1alpha1.CloudflareTunnelConditionConfigApplied)
}

func newPublicEnvoyPorts(in Inputs, reserved map[int32]struct{}, conformance bool) *publicEnvoyPorts {
	spec := buildPublicPortSpec(in, reserved)
	var persisted []v1alpha1.CloudflareTunnelListenerStatus
	var legacyCarveOuts []v1alpha1.CloudflareTunnelLegacyCarveOutStatus
	if in.CloudflareTunnel != nil && in.CloudflareTunnel.Status.DeletedAt == nil {
		persisted = in.CloudflareTunnel.Status.Listeners
		if !TunnelPromotionCommitted(in.CloudflareTunnel) {
			legacyCarveOuts = in.CloudflareTunnel.Status.LegacyCarveOuts
		}
	}
	return newPublicEnvoyPortsFromProjected(spec, conformance, persisted, legacyCarveOuts...)
}

func newPublicEnvoyPortsFromProjected(spec *ir.PublicPortSpec, conformance bool, projected []v1alpha1.CloudflareTunnelListenerStatus, legacyCarveOuts ...v1alpha1.CloudflareTunnelLegacyCarveOutStatus) *publicEnvoyPorts {
	holdCount := 0
	if spec != nil {
		holdCount = len(spec.HoldReservedPorts)
	}
	projectedDomainCount := 0
	for _, ls := range projected {
		projectedDomainCount += len(ls.ProtectionDomains)
	}
	specListenerCount := 0
	if spec != nil {
		specListenerCount = len(spec.SpecListeners)
	}
	ports := &publicEnvoyPorts{
		next:                publicPortMin,
		reserved:            make(map[int32]struct{}, holdCount+4),
		used:                make(map[int32]struct{}),
		preClaimed:          make(map[int32]struct{}),
		stickyDomain:        make(map[string]int32),
		stickyByListener:    make(map[string][]string),
		stickyBase:          make(map[string]int32),
		stickyBaseFallback:  make(map[string]int32),
		legacyCarveOutPort:  make(map[string]int32),
		maxDisambigAttempts: specListenerCount + projectedDomainCount + len(legacyCarveOuts) + 16,
	}
	if spec != nil {
		for _, port := range spec.HoldReservedPorts {
			ports.reserved[port] = struct{}{}
		}
	}
	for _, internalPort := range dataplane.ReservedPodPorts() {
		ports.reserved[internalPort] = struct{}{}
	}
	if conformance || spec == nil {
		return ports
	}
	livePublic := make(map[string]struct{}, len(spec.SpecListeners))
	liveExactPublic := make(map[string]struct{}, len(spec.SpecListeners))
	liveWildcardPublic := make(map[string]struct{}, len(spec.SpecListeners))
	for _, listener := range spec.SpecListeners {
		if listener.Exposure == ir.ExposurePrivate {
			if listener.Port > 0 && listener.Port <= publicPortMax {
				ports.reserved[listener.Port] = struct{}{}
			}
			continue
		}
		livePublic[listener.Name] = struct{}{}
		if listener.Wildcard {
			liveWildcardPublic[listener.Name] = struct{}{}
		} else if listener.ExactPublic {
			liveExactPublic[listener.Name] = struct{}{}
		}
	}
	if spec.HasPersistedListeners && len(projected) > 0 {
		ports.hasPersistedListeners = true
		// Pass 1 claims literal base entries (pd.Name == listenerName) ahead of any
		// derived/non-base entries so legacy status listing e.g. "web-public" before
		// "web" on the same port never starves stickyBase["web"].
		for _, wantBase := range []bool{true, false} {
			for _, ls := range projected {
				if ls.Exposure == v1alpha1.ExposurePrivate {
					continue
				}
				listenerName := string(ls.Name)
				if _, live := livePublic[listenerName]; !live {
					continue
				}
				for _, pd := range ls.ProtectionDomains {
					isBase := pd.Name == listenerName
					if isBase != wantBase {
						continue
					}
					port := pd.EnvoyPort
					if port < publicPortMin || port > publicPortMax {
						continue
					}
					if _, blocked := ports.reserved[port]; blocked {
						continue
					}
					if !isBase {
						if _, wildcard := liveWildcardPublic[listenerName]; wildcard &&
							matchesDisambiguatedDomainName(listenerName, listenerName+"-public", pd.Name, ports.maxDisambigAttempts) {
							if _, claimed := ports.preClaimed[port]; !claimed || ports.stickyBase[listenerName] == port {
								if _, exists := ports.legacyCarveOutPort[listenerName+"\x00"+pd.Name]; !exists {
									ports.legacyCarveOutPort[listenerName+"\x00"+pd.Name] = port
								}
							}
						}
					}
					if _, claimed := ports.preClaimed[port]; claimed {
						continue
					}
					ports.preClaimed[port] = struct{}{}
					ports.stickyDomain[listenerName+"\x00"+pd.Name] = port
					ports.stickyByListener[listenerName] = append(ports.stickyByListener[listenerName], pd.Name)
					if isBase {
						if _, exists := ports.stickyBase[listenerName]; !exists {
							ports.stickyBase[listenerName] = port
						}
					} else if _, exact := liveExactPublic[listenerName]; exact &&
						matchesDisambiguatedDomainName(listenerName, listenerName+"-public", pd.Name, ports.maxDisambigAttempts) {
						// Record the -public carve-out port as a fallback for exact Public
						// listeners so removing the last AccessApplication restores the base
						// domain onto its previously served Envoy port without shifting.
						if _, exists := ports.stickyBaseFallback[listenerName]; !exists {
							ports.stickyBaseFallback[listenerName] = port
						}
					}
				}
			}
		}
	}
	for _, c := range legacyCarveOuts {
		listenerName := string(c.Listener)
		if _, wildcard := liveWildcardPublic[listenerName]; !wildcard {
			continue
		}
		plainPD := listenerName + "-public"
		if !matchesDisambiguatedDomainName(listenerName, plainPD, c.ProtectionDomain, ports.maxDisambigAttempts) {
			continue
		}
		port := c.EnvoyPort
		if port < publicPortMin || port > publicPortMax {
			continue
		}
		if _, blocked := ports.reserved[port]; blocked {
			continue
		}
		if _, claimed := ports.preClaimed[port]; !claimed || ports.stickyBase[listenerName] == port {
			if _, exists := ports.legacyCarveOutPort[listenerName+"\x00"+c.ProtectionDomain]; !exists {
				ports.legacyCarveOutPort[listenerName+"\x00"+c.ProtectionDomain] = port
			}
			ports.preClaimed[port] = struct{}{}
		}
	}
	return ports
}

func fallbackPublicPortSpec(gateway *ir.Gateway) *ir.PublicPortSpec {
	spec := &ir.PublicPortSpec{
		SpecListeners:         make([]ir.PublicPortListenerSpec, 0, len(gateway.Listeners)),
		HasPersistedListeners: true,
	}
	for _, l := range gateway.Listeners {
		wildcard := isWildcardHostname(l.Hostname)
		exactPublic := l.Exposure != ir.ExposurePrivate && !wildcard && l.Hostname != ""
		port := l.Port
		if port == 0 && l.Exposure == ir.ExposurePrivate {
			port = l.EnvoyPort
		}
		spec.SpecListeners = append(spec.SpecListeners, ir.PublicPortListenerSpec{
			Name:        l.Name,
			Exposure:    l.Exposure,
			Wildcard:    wildcard,
			ExactPublic: exactPublic,
			Port:        port,
		})
	}
	var holds []int32
	for _, d := range gateway.Domains {
		if d.BlockReason == ir.BlockReasonRevocation && d.EnvoyPort > 0 {
			holds = append(holds, d.EnvoyPort)
		}
	}
	if len(holds) > 0 {
		slices.Sort(holds)
		spec.HoldReservedPorts = slices.Compact(holds)
	}
	return spec
}

// CanReconstructPublicPorts reports whether re-translating gateway against
// projected CloudflareTunnel.Status.Listeners reproduces the exact EnvoyPort
// for every live (!ShadowOnly) Public ProtectionDomain without shifting ports.
func CanReconstructPublicPorts(gateway *ir.Gateway, projected []v1alpha1.CloudflareTunnelListenerStatus) bool {
	if gateway == nil || gateway.ConformanceMode || len(gateway.Domains) == 0 {
		return true
	}
	spec := gateway.PublicPortSpec
	if spec == nil {
		spec = fallbackPublicPortSpec(gateway)
	}
	ports := newPublicEnvoyPortsFromProjected(spec, gateway.ConformanceMode, projected)

	if len(spec.Allocations) > 0 {
		basePorts := make(map[string]int32, len(spec.SpecListeners))
		for _, alloc := range spec.Allocations {
			var got int32
			switch alloc.Op {
			case ir.PublicPortAllocBase:
				got = ports.takeBase(alloc.ListenerName)
				basePorts[alloc.ListenerName] = got
			case ir.PublicPortAllocExactPublicCarveOut:
				got = ports.takeExactPublicCarveOut(alloc.ListenerName, alloc.DomainName, basePorts[alloc.ListenerName])
			case ir.PublicPortAllocDomain:
				got = ports.takeDomain(alloc.ListenerName, alloc.DomainName)
			default:
				return false
			}
			if alloc.MustMatch && got != alloc.WantPort {
				return false
			}
		}
		return true
	}

	holdReserved := make(map[int32]struct{}, len(spec.HoldReservedPorts))
	for _, p := range spec.HoldReservedPorts {
		holdReserved[p] = struct{}{}
	}
	basePorts := make(map[string]int32, len(spec.SpecListeners))
	exactPublic := make(map[string]bool, len(spec.SpecListeners))
	privateListeners := make(map[string]bool, len(spec.SpecListeners))
	for _, l := range spec.SpecListeners {
		if l.Exposure == ir.ExposurePrivate {
			privateListeners[l.Name] = true
			continue
		}
		exactPublic[l.Name] = l.ExactPublic
		basePorts[l.Name] = ports.takeBase(l.Name)
	}
	for _, l := range gateway.Listeners {
		if l.Exposure == ir.ExposurePrivate {
			privateListeners[l.Name] = true
		}
	}

	type domainKey struct {
		listener string
		name     string
	}
	seen := make(map[domainKey]struct{}, len(gateway.Domains))
	for _, d := range gateway.Domains {
		if d.ShadowOnly || d.Exposure == ir.ExposurePrivate || privateListeners[d.ListenerName] {
			continue
		}
		key := domainKey{listener: d.ListenerName, name: d.Name}
		if _, dup := seen[key]; dup {
			continue
		}
		seen[key] = struct{}{}
		if _, held := holdReserved[d.EnvoyPort]; d.BlockReason == ir.BlockReasonRevocation && held {
			continue
		}
		if d.Name == d.ListenerName {
			allocated, ok := basePorts[d.ListenerName]
			if !ok || allocated != d.EnvoyPort {
				return false
			}
			continue
		}
		if exactPublic[d.ListenerName] &&
			matchesDisambiguatedDomainName(d.ListenerName, d.ListenerName+"-public", d.Name, ports.maxDisambigAttempts) {
			if port, ok := ports.claimStickyDomain(d.ListenerName, d.Name); ok {
				if port != d.EnvoyPort {
					return false
				}
				continue
			}
			if basePort := basePorts[d.ListenerName]; basePort > 0 {
				if basePort != d.EnvoyPort {
					return false
				}
				continue
			}
			if ports.takeFresh(d.ListenerName, d.Name) != d.EnvoyPort {
				return false
			}
			continue
		}
		if ports.takeDomain(d.ListenerName, d.Name) != d.EnvoyPort {
			return false
		}
	}
	return true
}

func (ports *publicEnvoyPorts) legacyCarveOut(in Inputs, listenerName, hostname string) (string, int32, bool) {
	if ports == nil || in.CloudflareTunnel == nil || in.CloudflareTunnel.Status.DeletedAt != nil {
		return "", 0, false
	}
	plainPD := listenerName + "-public"
	type candidateMatch struct {
		pd   string
		port int32
	}
	if !TunnelPromotionCommitted(in.CloudflareTunnel) && len(in.CloudflareTunnel.Status.LegacyCarveOuts) > 0 {
		matchedDurable := false
		durableCandidates := make([]candidateMatch, 0, 1)
		durableSeen := make(map[candidateMatch]struct{}, 1)
		for _, c := range in.CloudflareTunnel.Status.LegacyCarveOuts {
			if string(c.Listener) != listenerName || !strings.EqualFold(c.Hostname, hostname) {
				continue
			}
			matchedDurable = true
			if !matchesDisambiguatedDomainName(listenerName, plainPD, c.ProtectionDomain, ports.maxDisambigAttempts) {
				continue
			}
			if c.EnvoyPort < publicPortMin || c.EnvoyPort > publicPortMax {
				continue
			}
			if _, blocked := ports.reserved[c.EnvoyPort]; blocked {
				continue
			}
			match := candidateMatch{pd: c.ProtectionDomain, port: c.EnvoyPort}
			if _, dup := durableSeen[match]; !dup {
				durableSeen[match] = struct{}{}
				durableCandidates = append(durableCandidates, match)
			}
		}
		if matchedDurable {
			if len(durableCandidates) != 1 {
				return "", 0, false
			}
			return durableCandidates[0].pd, durableCandidates[0].port, true
		}
	}
	persistedSiblingUsesPD := func(pdName string) bool {
		for _, ls := range in.CloudflareTunnel.Status.Listeners {
			if string(ls.Name) == listenerName {
				continue
			}
			if string(ls.Name) == pdName {
				return true
			}
			for _, pd := range ls.ProtectionDomains {
				if pd.Name == pdName {
					return true
				}
			}
		}
		return false
	}
	persistedListenerHasLegacyCarveOut := func(name string) bool {
		for _, ls := range in.CloudflareTunnel.Status.Listeners {
			if string(ls.Name) != name {
				continue
			}
			for _, pd := range ls.ProtectionDomains {
				if matchesDisambiguatedDomainName(listenerName, plainPD, pd.Name, ports.maxDisambigAttempts) {
					return true
				}
			}
		}
		return false
	}
	hasLegacyCarveOut := persistedListenerHasLegacyCarveOut(listenerName)

	var candidates []candidateMatch
	seen := make(map[candidateMatch]struct{}, 2)
	for _, hs := range in.CloudflareTunnel.Status.Hostnames {
		if !strings.EqualFold(hs.Hostname, hostname) || hs.AccessApplication != "" || hs.Guard != v1alpha1.HostnameGuardUnprotected {
			continue
		}
		pdName := hs.ProtectionDomain
		if !matchesDisambiguatedDomainName(listenerName, plainPD, pdName, ports.maxDisambigAttempts) || persistedSiblingUsesPD(pdName) {
			continue
		}
		port := ports.legacyCarveOutPort[listenerName+"\x00"+pdName]
		if port == 0 && pdName == plainPD && !hasLegacyCarveOut {
			port = ports.stickyBase[listenerName]
		}
		if port < publicPortMin || port > publicPortMax {
			continue
		}
		if _, blocked := ports.reserved[port]; blocked {
			continue
		}
		match := candidateMatch{pd: pdName, port: port}
		if _, dup := seen[match]; !dup {
			seen[match] = struct{}{}
			candidates = append(candidates, match)
		}
	}
	if len(candidates) != 1 {
		return "", 0, false
	}
	return candidates[0].pd, candidates[0].port, true
}

func disambiguateListenerHash(listenerName string) string {
	sum := sha256.Sum256([]byte(listenerName))
	return hex.EncodeToString(sum[:4])
}

func (ports *publicEnvoyPorts) isBlocked(port int32) bool {
	if _, r := ports.reserved[port]; r {
		return true
	}
	if _, u := ports.used[port]; u {
		return true
	}
	_, pc := ports.preClaimed[port]
	return pc
}

func (ports *publicEnvoyPorts) claimUnused(port int32) bool {
	if _, r := ports.reserved[port]; r {
		return false
	}
	if _, u := ports.used[port]; u {
		return false
	}
	ports.used[port] = struct{}{}
	return true
}

func (ports *publicEnvoyPorts) takeBase(listenerName string) int32 {
	var port int32
	switch {
	case ports.hasStickyBase(listenerName):
		port = ports.stickyBase[listenerName]
	case ports.hasStickyBaseFallback(listenerName):
		port = ports.stickyBaseFallback[listenerName]
	default:
		port = ports.takeFresh(listenerName, listenerName)
	}
	ports.record(ir.PublicPortAllocBase, listenerName, listenerName, port, false)
	return port
}

func (ports *publicEnvoyPorts) hasStickyBase(listenerName string) bool {
	port, ok := ports.stickyBase[listenerName]
	return ok && ports.claimUnused(port)
}

func (ports *publicEnvoyPorts) hasStickyBaseFallback(listenerName string) bool {
	port, ok := ports.stickyBaseFallback[listenerName]
	return ok && ports.claimUnused(port)
}

func (ports *publicEnvoyPorts) claimStickyDomain(listenerName, domainName string) (int32, bool) {
	if port, ok := ports.stickyDomain[listenerName+"\x00"+domainName]; ok && ports.claimUnused(port) {
		return port, true
	}
	for _, persistedName := range ports.stickyByListener[listenerName] {
		if matchesDisambiguatedDomainName(listenerName, domainName, persistedName, ports.maxDisambigAttempts) {
			if port, ok := ports.stickyDomain[listenerName+"\x00"+persistedName]; ok && ports.claimUnused(port) {
				return port, true
			}
		}
	}
	return 0, false
}

func (ports *publicEnvoyPorts) takeExactPublicCarveOut(listenerName, domainName string, fallbackBasePort int32) int32 {
	var port int32
	switch sticky, ok := ports.claimStickyDomain(listenerName, domainName); {
	case ok:
		port = sticky
	case fallbackBasePort > 0:
		port = fallbackBasePort
	default:
		port = ports.takeFresh(listenerName, domainName)
	}
	ports.record(ir.PublicPortAllocExactPublicCarveOut, listenerName, domainName, port, false)
	return port
}

func (ports *publicEnvoyPorts) takeDomain(listenerName, domainName string) int32 {
	port, ok := ports.claimStickyDomain(listenerName, domainName)
	if !ok {
		port = ports.takeFresh(listenerName, domainName)
	}
	ports.record(ir.PublicPortAllocDomain, listenerName, domainName, port, false)
	return port
}

func (ports *publicEnvoyPorts) takeFresh(listenerName, domainName string) int32 {
	if !ports.hasPersistedListeners {
		for {
			port := ports.next
			ports.next++
			if !ports.isBlocked(port) {
				ports.used[port] = struct{}{}
				return port
			}
		}
	}
	offset := PublicDomainHashPort(listenerName, domainName) - publicPortMin
	span := publicPortMax - publicPortMin + 1
	for i := int32(0); i < span; i++ {
		port := publicPortMin + ((offset + i) % span)
		if !ports.isBlocked(port) {
			ports.used[port] = struct{}{}
			return port
		}
	}
	// Fallback beyond span is unreachable for bounded Gateway listeners.
	for {
		port := ports.next
		ports.next++
		if !ports.isBlocked(port) {
			ports.used[port] = struct{}{}
			return port
		}
	}
}

// retainedAccessHostnames returns the hostnames a revoked application's data
// plane blocks: the hosts the tunnel reports for its protection domain, or,
// before the tunnel reported any, every destination the application recorded.
// Destinations carry no listener or protection domain, so the fallback cannot
// tell which of them this data plane served; it holds them all rather than
// risk serving one of them before the revocation is acknowledged.
func retainedAccessHostnames(tunnel *v1alpha1.CloudflareTunnel, application *v1alpha1.AccessApplication, protectionDomain, applicationKey string) []string {
	hostnames := make([]string, 0)
	for _, status := range tunnel.Status.Hostnames {
		if status.ProtectionDomain == protectionDomain && status.AccessApplication == applicationKey && status.Hostname != "" {
			hostnames = append(hostnames, strings.ToLower(strings.TrimSuffix(status.Hostname, ".")))
		}
	}
	if len(hostnames) == 0 {
		for _, destination := range application.Status.Destinations {
			hostname := destination.Hostname
			if hostname == "" && destination.URI != "" {
				hostname, _, _ = strings.Cut(destination.URI, "/")
			}
			hostname = strings.ToLower(strings.TrimSuffix(hostname, "."))
			if hostname != "" {
				hostnames = append(hostnames, hostname)
			}
		}
	}
	slices.Sort(hostnames)
	return slices.Compact(hostnames)
}
