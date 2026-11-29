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

package controller

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"sort"
	"strconv"
	"strings"
	"time"

	listenerv3 "github.com/envoyproxy/go-control-plane/envoy/config/listener/v3"
	routev3 "github.com/envoyproxy/go-control-plane/envoy/config/route/v3"
	hcmv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/network/http_connection_manager/v3"
	cachev3 "github.com/envoyproxy/go-control-plane/pkg/cache/v3"
	resourcev3 "github.com/envoyproxy/go-control-plane/pkg/resource/v3"
	"google.golang.org/protobuf/proto"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	apiequality "k8s.io/apimachinery/pkg/api/equality"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/sets"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"
	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"

	v1alpha1 "github.com/isac322/flareway/api/v1alpha1"
	"github.com/isac322/flareway/internal/authz"
	flarecloudflare "github.com/isac322/flareway/internal/cloudflare"
	cloudflaredconfig "github.com/isac322/flareway/internal/cloudflared"
	"github.com/isac322/flareway/internal/dataplane"
	"github.com/isac322/flareway/internal/freshness"
	"github.com/isac322/flareway/internal/gatewayapi"
	"github.com/isac322/flareway/internal/ir"
	"github.com/isac322/flareway/internal/observability"
)

const (
	cloudflareConvergenceTimeout = 30 * time.Second
	// gatewayZeroFreshnessRequeue bounds periodic tunnel configuration drift
	// checks when traffic freshness is disabled (0), while leaving short
	// post-convergence quiescence windows free of immediate timer churn.
	gatewayZeroFreshnessRequeue = 10 * time.Second
)

// errTunnelConvergenceLost marks promotion-guard failures caused by lost
// convergence evidence that is ordinary pending, not a fault: the compiled
// snapshot lost its ACK or the programming gate reopened. Callers demote
// ConfigApplied and requeue rather than surfacing a Go error.
var errTunnelConvergenceLost = errors.New("tunnel convergence evidence lost")

// errTunnelGateObservation marks promotion-guard failures caused by a real
// observation error (Pod list, probe transport, writer revalidation). Callers
// demote ConfigApplied and still surface the error.
var errTunnelGateObservation = errors.New("tunnel gate observation failed")

type cloudflaredConfigCompileError struct {
	err error
}

func (e *cloudflaredConfigCompileError) Error() string {
	return e.err.Error()
}

func (e *cloudflaredConfigCompileError) Unwrap() error {
	return e.err
}

const configFreshnessKind = "CloudflareTunnelConfig"

type cloudflareConfigResult struct {
	hash            string
	version         int64
	remoteVersion   int64
	remoteCreatedAt *metav1.Time
	// appliedAt is set only when this pass freshly confirmed or wrote the
	// remote configuration. The caller stamps it into
	// status.configVersion.appliedAt; an open gate leaves it nil so the
	// recorded freshness timestamp is preserved.
	appliedAt *metav1.Time
	// requeue is the self-expiry delay until the desired-hash gate needs
	// re-evaluation (D10). Zero means no freshness-driven requeue.
	requeue time.Duration
	drift   bool
	message string
	pending string
	// held reports that drift was detected but the configured DriftPolicy
	// suppressed the overwrite.
	held bool
	// remoteChanged reports that this pass issued a remote
	// UpdateTunnelConfiguration and carries the provider-assigned version.
	// The caller checkpoints desired=remote before the convergence gate.
	remoteChanged bool
	// verifiedGateKey, verifiedEpoch, verifiedHash, and verifiedAt carry the
	// remote verify confirmation for the caller to record ONLY after
	// ConfigApplied=True and Gateway Programmed=True durably persist, and only
	// if no newer sweep invalidation superseded verifiedEpoch.
	verifiedGateKey types.NamespacedName
	verifiedUID     types.UID
	verifiedEpoch   uint64
	verifiedTok     freshness.LifetimeToken
	verifiedHash    string
	verifiedAt      time.Time
}

func accessBlockFirstGateway(gateway *ir.Gateway, tunnel *v1alpha1.CloudflareTunnel) (*ir.Gateway, bool, error) {
	if gateway == nil || tunnel == nil || gateway.Cloudflare == nil {
		return gateway, false, nil
	}
	currentGuards := make(map[string]v1alpha1.CloudflareTunnelHostnameStatus, len(tunnel.Status.Hostnames))
	for _, hostname := range tunnel.Status.Hostnames {
		host := strings.ToLower(hostname.Hostname)
		currentGuards[strings.Join([]string{host, hostname.ProtectionDomain, hostname.AccessApplication}, "\x00")] = hostname
	}
	changedDomains := make(map[string]bool)
	for _, domain := range gateway.Domains {
		if !domain.Protected || domain.Guard != ir.GuardForwarding {
			continue
		}
		binding := accessBindingDigest(domain)
		for _, virtualHost := range domain.VirtualHosts {
			host := strings.ToLower(virtualHost.Hostname)
			status, found := currentGuards[strings.Join([]string{host, domain.Name, domain.AccessApplication}, "\x00")]
			if !found || binding == "" || status.AccessBinding != binding ||
				(status.Guard != v1alpha1.HostnameGuardForwarding && status.Guard != v1alpha1.HostnameGuardBlocked) {
				changedDomains[domain.ListenerName+"\x00"+domain.Name] = true
				break
			}
		}
	}
	if len(changedDomains) == 0 {
		return gateway, false, nil
	}
	blocked := *gateway
	blocked.Domains = append([]ir.ProtectionDomain(nil), gateway.Domains...)
	for index := range blocked.Domains {
		domain := &blocked.Domains[index]
		if domain.Protected && changedDomains[domain.ListenerName+"\x00"+domain.Name] {
			// A domain shares one Envoy route table and guard across its hosts.
			// Keep that table intact during the binding handshake.
			blockDomain(domain, ir.BlockReasonAccessTransition)
		}
	}

	return &blocked, true, nil
}

func blockDomain(domain *ir.ProtectionDomain, reason string) {
	domain.AccessBinding = accessBindingDigest(*domain)
	domain.Guard = ir.GuardBlocked
	domain.Access = nil
	if domain.BlockReason == "" {
		domain.BlockReason = reason
	}
}

func blockedAccessListeners(gateway *ir.Gateway) (messages map[string]string, hasTransition bool) {
	if gateway == nil {
		return nil, false
	}
	messages = make(map[string]string)
	for _, domain := range gateway.Domains {
		if domain.Guard != ir.GuardBlocked || domain.ListenerName == "" {
			continue
		}
		switch domain.BlockReason {
		case ir.BlockReasonAccessTransition:
			hasTransition = true
			messages[domain.ListenerName] = "Waiting for Access block-first transition to complete"
		case ir.BlockReasonRevocation:
			if messages[domain.ListenerName] == "" {
				messages[domain.ListenerName] = "Waiting for Access revocation to complete"
			}
		case ir.BlockReasonAccessNotReady:
			if messages[domain.ListenerName] == "" {
				messages[domain.ListenerName] = "Waiting for Access application readiness"
			}
		}
	}
	if len(messages) == 0 {
		return nil, false
	}
	return messages, hasTransition
}

func accessBindingDigest(domain ir.ProtectionDomain) string {
	if domain.Access == nil {
		if domain.AccessBinding != "" || !domain.OriginJWTDisabled {
			return domain.AccessBinding
		}
		// Disabled origin enforcement has no AUD handoff, but still needs
		// binding identity to finish its initial block-first transition.
		return fmt.Sprintf("%x", sha256.Sum256([]byte(domain.AccessApplication+"\x00origin-jwt-disabled")))
	}
	h := sha256.New()
	_, _ = fmt.Fprintf(h, "%s\x00%s\x00%s\x00%t\x00%t", domain.AccessApplication, domain.Access.AuthDomain, domain.Access.TeamName, domain.Access.OptionsPreflightBypass, domain.OriginJWTDisabled)
	for _, aud := range domain.Access.CanonicalAUDs() {
		_, _ = fmt.Fprintf(h, "\x00%s", aud)
	}
	return fmt.Sprintf("%x", h.Sum(nil))
}

func tunnelRecordedPrivateBindings(tunnel *v1alpha1.CloudflareTunnel) map[string]string {
	if tunnel == nil {
		return nil
	}
	bindings := make(map[string]string, len(tunnel.Status.Listeners))
	for _, listener := range tunnel.Status.Listeners {
		if listener.Exposure == v1alpha1.ExposurePrivate && listener.Binding != "" {
			bindings[string(listener.Name)] = string(listener.Binding)
		}
	}
	return bindings
}

func irListenerBindKey(conformanceMode bool, listener ir.Listener) string {
	port := listener.EnvoyPort
	if listener.Exposure == ir.ExposurePrivate && listener.Port > 0 {
		port = listener.Port
	}
	address := "127.0.0.1"
	if conformanceMode || (listener.Exposure == ir.ExposurePrivate && listener.Binding == ir.ListenerBindingPodIP) {
		address = "0.0.0.0"
	}
	return net.JoinHostPort(address, strconv.Itoa(int(port)))
}

func retainAccessRevocationDomains(gateway *ir.Gateway, tunnel *v1alpha1.CloudflareTunnel, applications []v1alpha1.AccessApplication) {
	if gateway == nil || tunnel == nil {
		return
	}
	tombstones := gatewayapi.AccessRevocationTombstones(tunnel, applications, gateway.Domains)
	existingListeners := make(map[string]struct{}, len(gateway.Listeners))
	occupiedSockets := make(map[string]struct{}, len(gateway.Listeners))
	for _, listener := range gateway.Listeners {
		existingListeners[listener.Name] = struct{}{}
		occupiedSockets[irListenerBindKey(gateway.ConformanceMode, listener)] = struct{}{}
	}
	recordedBindings := tunnelRecordedPrivateBindings(tunnel)
	retainedListeners := make(map[string]ir.Listener)
	domains := make([]ir.ProtectionDomain, 0, len(tombstones))
	for _, tombstone := range tombstones {
		dataPlane := tombstone.DataPlane
		virtualHosts := make([]ir.VirtualHost, 0, len(tombstone.Hostnames))
		for _, hostname := range tombstone.Hostnames {
			virtualHosts = append(virtualHosts, ir.VirtualHost{
				Name:     dataPlane.ProtectionDomain + "-revoked-" + strings.ReplaceAll(hostname, "*", "wildcard"),
				Hostname: hostname,
			})
		}
		listenerName := string(dataPlane.Listener)
		exposure := ir.ExposurePublic
		for _, listener := range tunnel.Spec.Listeners {
			if string(listener.Name) == listenerName && listener.Exposure == v1alpha1.ExposurePrivate {
				exposure = ir.ExposurePrivate
				break
			}
		}
		if _, found := existingListeners[listenerName]; !found {
			// Skip synthesizing an Envoy listener when a retained Private
			// tombstone records an invalid or reserved dataplane pod port, or
			// when its socket bind key is already occupied (for example by a
			// healthy TLS sibling sharing the same port): keeping GuardBlocked
			// preserves revocation proof while translator.Build skips the
			// unreferenced domain and keeps healthy siblings publishing.
			if exposure != ir.ExposurePrivate || (dataPlane.EnvoyPort > 0 && !dataplane.IsReservedPodPort(dataPlane.EnvoyPort)) {
				retained := ir.Listener{
					Name: listenerName, Hostname: tombstone.Hostnames[0], EnvoyPort: dataPlane.EnvoyPort,
					Protocol: string(gatewayv1.HTTPProtocolType), Exposure: exposure,
				}
				if exposure == ir.ExposurePrivate {
					retained.Port = dataPlane.EnvoyPort
					retained.Binding = recordedBindings[listenerName]
					if retained.Binding == "" {
						retained.Binding = ir.ListenerBindingLoopback
					}
				}
				bindKey := irListenerBindKey(gateway.ConformanceMode, retained)
				if _, occupied := occupiedSockets[bindKey]; !occupied {
					retainedListeners[listenerName] = retained
					occupiedSockets[bindKey] = struct{}{}
				}
			}
		}
		domains = append(domains, ir.ProtectionDomain{
			Name: dataPlane.ProtectionDomain, ListenerName: listenerName, Exposure: exposure, EnvoyPort: dataPlane.EnvoyPort,
			Protected: true, AccessApplication: tombstone.Application, Guard: ir.GuardBlocked, BlockReason: ir.BlockReasonRevocation, VirtualHosts: virtualHosts,
		})
	}
	listenerNames := make([]string, 0, len(retainedListeners))
	for name := range retainedListeners {
		listenerNames = append(listenerNames, name)
	}
	sort.Strings(listenerNames)
	for _, name := range listenerNames {
		gateway.Listeners = append(gateway.Listeners, retainedListeners[name])
	}
	gateway.Domains = append(gateway.Domains, domains...)
}

// tunnelProgrammingBlock explains why the resolved CloudflareTunnel cannot be
// programmed by this Gateway yet. It never affects admission: the Gateway is
// still translated so Accepted, listener, and route status stay current, but
// nothing is published or written on the tunnel's behalf.
type tunnelProgrammingBlock struct {
	// message is the Programmed=False message.
	message string
	// retractDataplane scales the Gateway's own dataplane to zero. Only a
	// verified owner waiting on connector credentials keeps it running.
	retractDataplane bool
	// terminal stops polling: the block only clears after a spec or grant
	// change, which the CloudflareTunnel and CloudflareAccount watches observe.
	terminal bool
}

func (r *GatewayReconciler) resolveCloudflareContext(
	ctx context.Context,
	gateway *gatewayv1.Gateway,
	cfg *v1alpha1.GatewayClassConfig,
) (*v1alpha1.CloudflareTunnel, *v1alpha1.CloudflareAccount, *v1alpha1.GatewayClassConfig, *tunnelProgrammingBlock, error) {
	return r.resolveCloudflareContextWithOptions(ctx, gateway, cfg, true)
}

func (r *GatewayReconciler) resolveCloudflareContextWithOptions(
	ctx context.Context,
	gateway *gatewayv1.Gateway,
	cfg *v1alpha1.GatewayClassConfig,
	createDefault bool,
) (*v1alpha1.CloudflareTunnel, *v1alpha1.CloudflareAccount, *v1alpha1.GatewayClassConfig, *tunnelProgrammingBlock, error) {
	if cfg.Spec.ConformanceMode {
		return nil, nil, cfg, nil, nil
	}

	tunnelName, explicit, supported := referencedTunnelName(gateway)
	if !supported {
		return nil, nil, cfg, nil, nil
	}
	if tunnelName == "" {
		tunnelName = gateway.Name
	}
	key := types.NamespacedName{Namespace: gateway.Namespace, Name: tunnelName}
	var tunnel v1alpha1.CloudflareTunnel
	if err := r.directReader().Get(ctx, key, &tunnel); err != nil {
		if !apierrors.IsNotFound(err) {
			return nil, nil, cfg, nil, fmt.Errorf("get CloudflareTunnel %s: %w", key, err)
		}
		_, _ = retireTunnelIfConfirmedAbsent(ctx, r.directReader(), r.Invalidator, key, err)
		if explicit {
			return nil, nil, cfg, nil, &missingExplicitTunnelError{key: key}
		}
		if cfg.Spec.AccountRef == nil || cfg.Spec.AccountRef.Name == "" {
			return nil, nil, cfg, nil, errors.New("the GatewayClassConfig accountRef is required in Cloudflare mode")
		}
		if !createDefault {
			var account v1alpha1.CloudflareAccount
			if err := r.Get(ctx, types.NamespacedName{Name: cfg.Spec.AccountRef.Name}, &account); err != nil {
				if apierrors.IsNotFound(err) {
					return nil, nil, cfg, nil, &missingCloudflareAccountError{name: cfg.Spec.AccountRef.Name}
				}
				return nil, nil, cfg, nil, fmt.Errorf("get CloudflareAccount %q: %w", cfg.Spec.AccountRef.Name, err)
			}
			return nil, &account, cfg, nil, nil
		}
		tunnel = v1alpha1.CloudflareTunnel{
			TypeMeta:   metav1.TypeMeta{APIVersion: v1alpha1.GroupVersion.String(), Kind: "CloudflareTunnel"},
			ObjectMeta: metav1.ObjectMeta{Name: tunnelName, Namespace: gateway.Namespace},
			Spec: v1alpha1.CloudflareTunnelSpec{
				AccountRef:       *cfg.Spec.AccountRef.DeepCopy(),
				ManagementPolicy: v1alpha1.ManagementPolicyManaged,
				DeletionPolicy:   v1alpha1.DeletionPolicyDelete,
				DNS: v1alpha1.CloudflareTunnelDNSConfig{
					Mode: cfg.Spec.DNS.Mode, Proxied: cloneBool(cfg.Spec.DNS.Proxied),
					TTL: cloneInt64(cfg.Spec.DNS.TTL), Settings: cloneDNSSettings(cfg.Spec.DNS.Settings),
				},
			},
		}
		if err := controllerutil.SetControllerReference(gateway, &tunnel, r.Scheme); err != nil {
			return nil, nil, cfg, nil, fmt.Errorf("set Gateway owner on default CloudflareTunnel: %w", err)
		}
		if err := r.Create(ctx, &tunnel); err != nil {
			if !apierrors.IsAlreadyExists(err) {
				return nil, nil, cfg, nil, fmt.Errorf("create default CloudflareTunnel %s: %w", key, err)
			}
			if err := r.directReader().Get(ctx, key, &tunnel); err != nil {
				return nil, nil, cfg, nil, fmt.Errorf("get existing default CloudflareTunnel %s: %w", key, err)
			}
		}
		// A just-created tunnel has no ownership checkpoint, so it resolves to
		// a programming block below and the Gateway is still translated.
	}
	var block *tunnelProgrammingBlock
	if tunnelConfigurationMode(&tunnel) == v1alpha1.CloudflareTunnelConfigurationModeGateway {
		selected, _, waitingForDrain, err := selectLiveTunnelGateway(ctx, r.Client, &tunnel)
		if err != nil {
			return &tunnel, nil, effectiveGatewayConfig(cfg, &tunnel), nil, err
		}
		block = gatewayTunnelProgrammingBlock(gateway, &tunnel, selected, waitingForDrain)
	}

	var account v1alpha1.CloudflareAccount
	if tunnel.Spec.AccountRef.Name == "" {
		return &tunnel, nil, effectiveGatewayConfig(cfg, &tunnel), block, errors.New("the CloudflareTunnel accountRef is empty")
	}
	// Reading the account is a cache read with no credential or remote access;
	// the translator needs its grants to report listener authorization even
	// while the tunnel is blocked.
	if err := r.Get(ctx, types.NamespacedName{Name: tunnel.Spec.AccountRef.Name}, &account); err != nil {
		if apierrors.IsNotFound(err) {
			// A missing CloudflareAccount is dependency loss, not a hard
			// failure: the Gateway stays Accepted but unprogrammed while the
			// account is absent. The typed error lets Reconcile stop polling;
			// the CloudflareAccount watch re-enqueues the Gateway when the
			// account is recreated.
			return &tunnel, nil, effectiveGatewayConfig(cfg, &tunnel), block, &missingCloudflareAccountError{name: tunnel.Spec.AccountRef.Name}
		}
		return &tunnel, nil, effectiveGatewayConfig(cfg, &tunnel), block, fmt.Errorf("get CloudflareAccount %q: %w", tunnel.Spec.AccountRef.Name, err)
	}
	return &tunnel, &account, effectiveGatewayConfig(cfg, &tunnel), block, nil
}

// gatewayTunnelProgrammingBlock returns nil only when this exact Gateway UID
// owns the Gateway-mode tunnel and the tunnel holds verified connector
// credentials.
func gatewayTunnelProgrammingBlock(
	gateway *gatewayv1.Gateway,
	tunnel *v1alpha1.CloudflareTunnel,
	selected *gatewayv1.Gateway,
	waitingForDrain bool,
) *tunnelProgrammingBlock {
	key := client.ObjectKeyFromObject(tunnel)
	authorized := sameGatewayIdentity(gateway, selected) && tunnelGatewayStatusIdentityMatches(tunnel, gateway)
	observeOnly := tunnel.Spec.ManagementPolicy == v1alpha1.ManagementPolicyObserveOnly
	credentialsMissing := tunnel.Status.TunnelID == "" || tunnel.Status.ConnectorTokenSecretRef == nil
	if authorized && !observeOnly && tunnel.Status.DeletedAt == nil && tunnel.Status.OwnershipVerified && !credentialsMissing {
		return nil
	}
	block := &tunnelProgrammingBlock{
		message:          fmt.Sprintf("Waiting for exact UID-bound ownership of CloudflareTunnel %s", key),
		retractDataplane: true,
	}
	switch {
	case tunnel.Status.DeletedAt != nil:
		block.message = fmt.Sprintf("CloudflareTunnel %s is remotely deleted and draining its connector dataplane", key)
	case waitingForDrain:
		block.message = fmt.Sprintf("CloudflareTunnel %s is draining its prior Gateway UID dataplane", key)
	case selected != nil && !sameGatewayIdentity(gateway, selected):
		block.message = fmt.Sprintf("CloudflareTunnel %s is owned by Gateway %s/%s UID %s", key, selected.Namespace, selected.Name, selected.UID)
	case observeOnly:
		block.message = fmt.Sprintf("CloudflareTunnel %s is ObserveOnly and cannot authorize a connector dataplane", key)
		block.terminal = true
	default:
		if rejection := currentTunnelRejection(tunnel, gateway); rejection != nil {
			block.message = fmt.Sprintf("CloudflareTunnel %s is not accepted: %s: %s", key, rejection.Reason, rejection.Message)
			block.terminal = terminalTunnelRejectionReasons.Has(rejection.Reason)
		} else if authorized && !tunnel.Status.OwnershipVerified {
			block.message = fmt.Sprintf("CloudflareTunnel %s has not verified remote ownership", key)
		} else if authorized && credentialsMissing {
			block.message = fmt.Sprintf("CloudflareTunnel %s is waiting for verified connector credentials", key)
		}
		if authorized && tunnel.Status.OwnershipVerified && credentialsMissing {
			// A verified owner waiting on connector credentials is a
			// recoverable convergence gap, not dependency loss: the
			// published snapshot is still retracted and the Gateway stays
			// unprogrammed, but the owned dataplane keeps running so a
			// stale or in-flight credential write cannot drop live traffic.
			block.retractDataplane = false
		}
	}
	return block
}

// terminalTunnelRejectionReasons are tunnel Accepted=False verdicts that only
// a spec, grant, or account change can clear. The tunnel controller does not
// requeue them either.
var terminalTunnelRejectionReasons = sets.New(authz.ReasonRefNotPermitted, authz.ReasonUnsupportedValue, "Invalid")

// currentTunnelRejection returns the tunnel's Accepted=False condition when it
// describes the tunnel's current spec and this exact Gateway. The Gateway
// controller only reads it to explain Programmed=False.
func currentTunnelRejection(tunnel *v1alpha1.CloudflareTunnel, gateway *gatewayv1.Gateway) *metav1.Condition {
	if !tunnelGatewayStatusIdentityMatches(tunnel, gateway) {
		return nil
	}
	accepted := meta.FindStatusCondition(tunnel.Status.Conditions, v1alpha1.CloudflareTunnelConditionAccepted)
	if accepted == nil || accepted.Status != metav1.ConditionFalse || accepted.ObservedGeneration != tunnel.Generation {
		return nil
	}
	return accepted
}

// missingExplicitTunnelError reports that a Gateway explicitly referenced a
// CloudflareTunnel that does not exist. Unlike the implicit tunnel named after
// the Gateway, an explicit reference is never auto-provisioned, so the Gateway
// is rejected instead of creating a replacement.
type missingExplicitTunnelError struct {
	key types.NamespacedName
}

func (e *missingExplicitTunnelError) Error() string {
	return fmt.Sprintf("referenced CloudflareTunnel %s was not found", e.key)
}

// missingCloudflareAccountError reports that the CloudflareAccount referenced
// by the resolved CloudflareTunnel is confirmed absent. Unlike a missing
// explicit tunnel this is not an admission rejection: the Gateway stays
// Accepted but unprogrammed, and the typed error lets Reconcile stop polling
// because the CloudflareAccount watch re-enqueues it on recreation.
type missingCloudflareAccountError struct {
	name string
}

func (e *missingCloudflareAccountError) Error() string {
	return fmt.Sprintf("referenced CloudflareAccount %q was not found", e.name)
}

var (
	errGatewayGenerationSuperseded = errors.New("gateway spec generation superseded")
	errTunnelProjectionMoved       = errors.New("tunnel configuration projection moved since observation")
)

func tunnelConfigVersionProjectionEqual(left, right v1alpha1.CloudflareTunnelConfigVersion) bool {
	return left.Desired == right.Desired &&
		left.DesiredHash == right.DesiredHash &&
		left.Applied == right.Applied &&
		left.Remote == right.Remote
}

func validateTunnelProjectionBaseline(observed, live *v1alpha1.CloudflareTunnel) error {
	if observed == nil || live == nil {
		return nil
	}
	if !tunnelConfigVersionProjectionEqual(observed.Status.ConfigVersion, live.Status.ConfigVersion) ||
		gatewayapi.TunnelPromotionCommitted(observed) != gatewayapi.TunnelPromotionCommitted(live) ||
		!apiequality.Semantic.DeepEqual(observed.Status.Hostnames, live.Status.Hostnames) ||
		!apiequality.Semantic.DeepEqual(observed.Status.Listeners, live.Status.Listeners) ||
		!apiequality.Semantic.DeepEqual(observed.Status.LegacyCarveOuts, live.Status.LegacyCarveOuts) {
		return fmt.Errorf("%w: live CloudflareTunnel %s/%s moved since observation", errTunnelProjectionMoved, live.Namespace, live.Name)
	}
	return nil
}

func referencedTunnelName(gateway *gatewayv1.Gateway) (name string, explicit, supported bool) {
	if gateway.Spec.Infrastructure == nil || gateway.Spec.Infrastructure.ParametersRef == nil {
		return "", false, true
	}
	ref := gateway.Spec.Infrastructure.ParametersRef
	if string(ref.Group) != v1alpha1.Group || string(ref.Kind) != "CloudflareTunnel" {
		return "", true, false
	}
	return ref.Name, true, true
}

func sameGatewayIdentity(expected, actual *gatewayv1.Gateway) bool {
	return expected != nil && actual != nil &&
		expected.Namespace == actual.Namespace &&
		expected.Name == actual.Name &&
		expected.UID == actual.UID
}

// directReader returns the uncached reader used for writer revalidation and
// condition-commit bases. APIReader is preferred; tests that never wire it
// fall back to Client, which is still a direct read for envtest/fake clients.
func (r *GatewayReconciler) directReader() client.Reader {
	if r.APIReader != nil {
		return r.APIReader
	}
	return r.Client
}

func (r *GatewayReconciler) validateGatewayTunnelWriter(ctx context.Context, gateway *ir.Gateway, tunnel *v1alpha1.CloudflareTunnel) (*v1alpha1.CloudflareTunnel, error) {
	currentTunnel, _, err := r.validateGatewayTunnelWriterState(ctx, gateway, tunnel)
	return currentTunnel, err
}

func (r *GatewayReconciler) validateGatewayTunnelWriterState(ctx context.Context, gateway *ir.Gateway, tunnel *v1alpha1.CloudflareTunnel) (*v1alpha1.CloudflareTunnel, *gatewayv1.Gateway, error) {
	if gateway == nil || gateway.UID == "" || tunnel == nil {
		return nil, nil, errors.New("gateway Tunnel writer requires non-empty Gateway UID and Tunnel")
	}
	reader := r.directReader()
	var currentGateway gatewayv1.Gateway
	if err := reader.Get(ctx, gateway.Key, &currentGateway); err != nil {
		return nil, nil, fmt.Errorf("revalidate Gateway %s before Tunnel write: %w", gateway.Key, err)
	}
	if currentGateway.UID != gateway.UID || !currentGateway.DeletionTimestamp.IsZero() {
		return nil, nil, fmt.Errorf("gateway %s UID %s is no longer the live writer", gateway.Key, gateway.UID)
	}
	if gateway.Generation > 0 && currentGateway.Generation != gateway.Generation {
		return nil, nil, fmt.Errorf("gateway %s generation changed (%d -> %d): %w", gateway.Key, gateway.Generation, currentGateway.Generation, errGatewayGenerationSuperseded)
	}
	var currentTunnel v1alpha1.CloudflareTunnel
	if err := reader.Get(ctx, client.ObjectKeyFromObject(tunnel), &currentTunnel); err != nil {
		return nil, nil, fmt.Errorf("revalidate CloudflareTunnel %s/%s before Gateway write: %w", tunnel.Namespace, tunnel.Name, err)
	}
	if tunnel.UID != "" && currentTunnel.UID != tunnel.UID {
		return nil, nil, fmt.Errorf("CloudflareTunnel %s/%s was recreated before Gateway write", tunnel.Namespace, tunnel.Name)
	}
	// The fresh read may only replace the observed snapshot when it is the
	// same spec revision and the same remote/owner identity: adopting a
	// newer generation would rebase this pass's stale observations onto the
	// new spec, and adopting a changed tunnelId/accountId/gateway binding
	// would let promotion compare fresh provenance against itself. Other
	// status fields (dnsRecords, conditions) legitimately move mid-pass and
	// are not identity.
	if currentTunnel.Generation != tunnel.Generation ||
		tunnelConfigurationMode(&currentTunnel) != tunnelConfigurationMode(tunnel) {
		return nil, nil, fmt.Errorf("CloudflareTunnel %s/%s spec changed since this pass observed it (generation %d -> %d)", tunnel.Namespace, tunnel.Name, tunnel.Generation, currentTunnel.Generation)
	}
	if currentTunnel.Status.TunnelID != tunnel.Status.TunnelID ||
		currentTunnel.Status.AccountID != tunnel.Status.AccountID ||
		currentTunnel.Status.GatewayUID != tunnel.Status.GatewayUID ||
		localRefName(currentTunnel.Status.GatewayRef) != localRefName(tunnel.Status.GatewayRef) {
		return nil, nil, fmt.Errorf("CloudflareTunnel %s/%s remote or owner identity changed since this pass observed it", tunnel.Namespace, tunnel.Name)
	}
	selected, _, waitingForDrain, err := selectLiveTunnelGateway(ctx, reader, &currentTunnel)
	if err != nil {
		return nil, nil, err
	}
	if waitingForDrain || !sameGatewayIdentity(&currentGateway, selected) || !tunnelGatewayStatusIdentityMatches(&currentTunnel, &currentGateway) {
		return nil, nil, fmt.Errorf("gateway %s UID %s does not hold the current UID-bound Tunnel ownership", gateway.Key, gateway.UID)
	}
	if currentTunnel.Spec.ManagementPolicy == v1alpha1.ManagementPolicyObserveOnly ||
		currentTunnel.Status.DeletedAt != nil ||
		!currentTunnel.Status.OwnershipVerified ||
		currentTunnel.Status.TunnelID == "" ||
		currentTunnel.Status.ConnectorTokenSecretRef == nil {
		return nil, nil, fmt.Errorf("CloudflareTunnel %s/%s is not verified for managed Gateway writes", currentTunnel.Namespace, currentTunnel.Name)
	}
	return &currentTunnel, &currentGateway, nil
}

func localRefName(ref *corev1.LocalObjectReference) string {
	if ref == nil {
		return ""
	}
	return ref.Name
}

func effectiveGatewayConfig(base *v1alpha1.GatewayClassConfig, tunnel *v1alpha1.CloudflareTunnel) *v1alpha1.GatewayClassConfig {
	result := base.DeepCopy()
	result.Spec.OriginRequest = gatewayOriginDefaults(result.Spec.OriginRequest)
	if tunnel == nil {
		return result
	}
	if override := tunnel.Spec.Connector; override != nil {
		if override.Image != "" {
			result.Spec.Connector.Image = override.Image
		}
		if override.Replicas != nil {
			result.Spec.Connector.Replicas = new(*override.Replicas)
		}
		if override.Protocol != "" {
			result.Spec.Connector.Protocol = override.Protocol
		}
		if override.GracePeriod.Duration > 0 {
			result.Spec.Connector.GracePeriod = override.GracePeriod
		}
		if len(override.Resources.Requests) > 0 || len(override.Resources.Limits) > 0 {
			result.Spec.Connector.Resources = *override.Resources.DeepCopy()
		}
	}
	if override := tunnel.Spec.Proxy; override != nil {
		if override.Image != "" {
			result.Spec.Proxy.Image = override.Image
		}
		if override.Concurrency != nil {
			result.Spec.Proxy.Concurrency = new(*override.Concurrency)
		}
		if override.StreamIdleTimeout.Duration > 0 {
			result.Spec.Proxy.StreamIdleTimeout = override.StreamIdleTimeout
		}
		if len(override.Resources.Requests) > 0 || len(override.Resources.Limits) > 0 {
			result.Spec.Proxy.Resources = *override.Resources.DeepCopy()
		}
	}
	if override := tunnel.Spec.PrivateDNS; override != nil {
		if override.Image != "" {
			result.Spec.PrivateDNS.Image = override.Image
		}
		if len(override.Resources.Requests) > 0 || len(override.Resources.Limits) > 0 {
			result.Spec.PrivateDNS.Resources = *override.Resources.DeepCopy()
		}
	}
	if override := tunnel.Spec.OriginRequest; override != nil {
		overlayGatewayOriginRequest(&result.Spec.OriginRequest, override)
	}
	return result
}

func gatewayOriginDefaults(origin v1alpha1.GatewayOriginRequestSpec) v1alpha1.GatewayOriginRequestSpec {
	if origin.ConnectTimeout == nil {
		value := metav1.Duration{Duration: 30 * time.Second}
		origin.ConnectTimeout = &value
	}
	if origin.KeepAliveTimeout == nil {
		value := metav1.Duration{Duration: 90 * time.Second}
		origin.KeepAliveTimeout = &value
	}
	if origin.KeepAliveConnections == nil {
		value := int64(100)
		origin.KeepAliveConnections = &value
	}
	if origin.NoHappyEyeballs == nil {
		value := false
		origin.NoHappyEyeballs = &value
	}
	return origin
}

func overlayGatewayOriginRequest(target *v1alpha1.GatewayOriginRequestSpec, override *v1alpha1.GatewayOriginRequestSpec) {
	if override.ConnectTimeout != nil {
		value := *override.ConnectTimeout
		target.ConnectTimeout = &value
	}
	if override.KeepAliveTimeout != nil {
		value := *override.KeepAliveTimeout
		target.KeepAliveTimeout = &value
	}
	if override.TCPKeepAlive != nil {
		value := *override.TCPKeepAlive
		target.TCPKeepAlive = &value
	}
	if override.KeepAliveConnections != nil {
		target.KeepAliveConnections = cloneInt64(override.KeepAliveConnections)
	}
	if override.NoHappyEyeballs != nil {
		target.NoHappyEyeballs = cloneBool(override.NoHappyEyeballs)
	}
	if override.DisableChunkedEncoding != nil {
		target.DisableChunkedEncoding = cloneBool(override.DisableChunkedEncoding)
	}
	if override.HTTP2Origin != nil {
		target.HTTP2Origin = cloneBool(override.HTTP2Origin)
	}
}

func cloneBool(value *bool) *bool {
	if value == nil {
		return nil
	}
	result := *value
	return &result
}

func cloneInt64(value *int64) *int64 {
	if value == nil {
		return nil
	}
	result := *value
	return &result
}

func cloneDNSSettings(value *v1alpha1.DNSRecordSettings) *v1alpha1.DNSRecordSettings {
	if value == nil {
		return nil
	}
	return &v1alpha1.DNSRecordSettings{IPv4Only: cloneBool(value.IPv4Only), IPv6Only: cloneBool(value.IPv6Only)}
}

func (r *GatewayReconciler) reconcileCloudflaredConfiguration(
	ctx context.Context,
	gateway *ir.Gateway,
	tunnel *v1alpha1.CloudflareTunnel,
	account *v1alpha1.CloudflareAccount,
) (cloudflareConfigResult, error) {
	return r.reconcileCloudflaredConfigurationValidated(ctx, gateway, tunnel, account, nil)
}

func (r *GatewayReconciler) reconcileCloudflaredConfigurationValidated(
	ctx context.Context,
	gateway *ir.Gateway,
	tunnel *v1alpha1.CloudflareTunnel,
	account *v1alpha1.CloudflareAccount,
	prePutGuard func() error,
) (cloudflareConfigResult, error) {
	if tunnelConfigurationMode(tunnel) != v1alpha1.CloudflareTunnelConfigurationModeGateway {
		return cloudflareConfigResult{}, errors.New("the Gateway reconciler cannot write a Direct-mode CloudflareTunnel")
	}
	if tunnel.Spec.ManagementPolicy == v1alpha1.ManagementPolicyObserveOnly {
		return cloudflareConfigResult{
			remoteVersion:   tunnel.Status.ConfigVersion.Remote,
			remoteCreatedAt: tunnel.Status.ConfigVersion.CreatedAt,
			pending:         "tunnel is ObserveOnly; no ingress will be written",
		}, nil
	}
	currentTunnel, currentGateway, err := r.validateGatewayTunnelWriterState(ctx, gateway, tunnel)
	if err != nil {
		return cloudflareConfigResult{}, err
	}
	if err := validateTunnelProjectionBaseline(tunnel, currentTunnel); err != nil {
		return cloudflareConfigResult{}, err
	}
	callerTunnel := tunnel
	tunnel = currentTunnel
	syncCallerTunnel := func() {
		if callerTunnel != nil && callerTunnel != tunnel {
			*callerTunnel = *tunnel
		}
	}
	params, hash, err := cloudflaredconfig.Compile(gateway)
	if err != nil {
		return cloudflareConfigResult{}, &cloudflaredConfigCompileError{err: err}
	}
	if err := validateDesiredTunnelStatusLimits(gateway, tunnel); err != nil {
		return cloudflareConfigResult{}, &cloudflaredConfigCompileError{err: err}
	}
	// Desired-hash gate (D11): evaluated outside the tunnel lock and before
	// the Cloudflare client is built. An open gate skips client creation,
	// GetTunnel, and the lock entirely; the result is reconstructed from the
	// status recorded by the last converged pass so configVersion.remote and
	// createdAt keep their values (C14 #9). A closed gate runs the unchanged
	// remote path below — the lock closure never serves cached state.
	now := r.gatewayNow()
	gateKey := client.ObjectKeyFromObject(tunnel)
	pruneOtherTunnelConfigUIDs(ctx, r.directReader(), r.Invalidator, gateKey, tunnel.UID)
	gate := evaluateGateWithHashForUID(
		r.Freshness,
		r.Invalidator,
		freshness.GradeTraffic,
		configFreshnessKind,
		gateKey,
		tunnel.UID,
		tunnel.Status.ConfigVersion.DesiredHash,
		hash,
		tunnel.Status.ConfigVersion.AppliedAt,
		tunnelConfigConvergedForGate(tunnel, currentGateway),
		now,
	).Gate
	configApplied := meta.FindStatusCondition(tunnel.Status.Conditions, v1alpha1.CloudflareTunnelConditionConfigApplied)
	interruptedRemote := configApplied != nil && configApplied.Status == metav1.ConditionFalse &&
		(configApplied.Reason == "Applying" || configApplied.Reason == "RemoteError")
	if gate.Open && !interruptedRemote {
		if prePutGuard != nil {
			if guardErr := prePutGuard(); guardErr != nil {
				return cloudflareConfigResult{}, guardErr
			}
		}
		return cloudflareConfigResult{
			hash:            hash,
			version:         tunnel.Status.ConfigVersion.Desired,
			remoteVersion:   tunnel.Status.ConfigVersion.Remote,
			remoteCreatedAt: tunnel.Status.ConfigVersion.CreatedAt,
			requeue:         gate.Requeue,
		}, nil
	}
	if prePutGuard != nil {
		if guardErr := prePutGuard(); guardErr != nil {
			return cloudflareConfigResult{}, guardErr
		}
	}
	verifyTok := r.Invalidator.BeginLifetimeForUID(configFreshnessKind, gateKey, tunnel.UID)
	keepVerifyTok := false
	defer func() {
		if !keepVerifyTok {
			r.Invalidator.EndLifetime(verifyTok)
		}
	}()
	configEpoch := r.Invalidator.InvalidationEpochForUID(configFreshnessKind, gateKey, tunnel.UID)
	api, err := r.cloudflareClient(ctx, account)
	if err != nil {
		return cloudflareConfigResult{}, r.remoteConfigFailure(ctx, gateway, tunnel, now, err)
	}
	remoteTunnel, err := api.GetTunnel(ctx, tunnel.Status.TunnelID)
	if err != nil {
		return cloudflareConfigResult{}, r.remoteConfigFailure(ctx, gateway, tunnel, now, fmt.Errorf("get Cloudflare Tunnel before configuration update: %w", err))
	}
	if err := validateRemoteTunnel(remoteTunnel, account.Spec.AccountID); err != nil {
		return cloudflareConfigResult{}, r.remoteConfigFailure(ctx, gateway, tunnel, now, err)
	}
	freshAppliedAt := metav1.NewTime(now)
	result := cloudflareConfigResult{hash: hash, verifiedEpoch: configEpoch}
	err = api.WithTunnelLock(ctx, tunnel.Status.TunnelID, func() error {
		remote, err := api.GetTunnelConfiguration(ctx, tunnel.Status.TunnelID)
		if err != nil {
			return err
		}
		if err := validateRemoteConfiguration(remote, account.Spec.AccountID, tunnel.Status.TunnelID); err != nil {
			return err
		}
		if tunnel.Status.ConfigVersion.Desired > 0 &&
			tunnel.Status.ConfigVersion.DesiredHash == hash &&
			remote.Version == tunnel.Status.ConfigVersion.Desired {
			if prePutGuard != nil {
				if guardErr := prePutGuard(); guardErr != nil {
					return guardErr
				}
			}
			result.version = tunnel.Status.ConfigVersion.Desired
			result.remoteVersion = remote.Version
			result.remoteCreatedAt = timeStatus(remote.CreatedAt)
			// Confirming the recorded version is not an apply: appliedAt
			// keeps the time the configuration was written, and the
			// verify time goes to the latch below.
			result.appliedAt = &freshAppliedAt
			if recorded := tunnel.Status.ConfigVersion.AppliedAt; recorded != nil {
				result.appliedAt = recorded
			}
			return nil
		}
		baseline := tunnel.Status.ConfigVersion.Applied
		if baseline == 0 {
			baseline = tunnel.Status.ConfigVersion.Desired
		}
		if remote.Version != baseline {
			result.drift = true
			action := "overwriting with desired configuration"
			if r.DriftPolicy == DriftPolicyHold {
				result.held = true
				action = "automatic overwrite held by policy"
			}
			result.message = fmt.Sprintf("Cloudflare Tunnel configuration changed out of band: remote version %d, expected %d; %s", remote.Version, baseline, action)
			observability.ObserveDrift("CloudflareTunnel", "version")
		}
		if result.held {
			result.remoteVersion = remote.Version
			result.remoteCreatedAt = timeStatus(remote.CreatedAt)
			return nil
		}
		// Durable invalidation before the remote mutation: ConfigApplied and
		// the derived Ready drop to False so a crash anywhere below leaves a
		// fail-closed record instead of a stale True describing a superseded
		// desired state. The intended hash rides in the message only —
		// status.configVersion.desiredHash stays the hash of the last
		// successful remote write until the checkpoint below records the
		// provider-assigned version.
		if err := r.clearCommittedLegacyCarveOutsVerified(ctx, gateway, tunnel); err != nil {
			return err
		}
		if prePutGuard != nil {
			if guardErr := prePutGuard(); guardErr != nil {
				return guardErr
			}
		}
		if err := r.demoteTunnelConfigApplied(ctx, gateway, tunnel, now, "Applying", fmt.Sprintf("Applying Cloudflare Tunnel configuration with desired hash %s", hash)); err != nil {
			return err
		}
		revalidated, valErr := r.validateGatewayTunnelWriter(ctx, gateway, tunnel)
		if valErr != nil {
			return valErr
		}
		if projErr := validateTunnelProjectionBaseline(tunnel, revalidated); projErr != nil {
			return projErr
		}
		if prePutGuard != nil {
			if guardErr := prePutGuard(); guardErr != nil {
				return guardErr
			}
		}
		r.Invalidator.Invalidate(configFreshnessKind, gateKey, "applying remote tunnel configuration")
		result.verifiedEpoch = r.Invalidator.InvalidationEpochForUID(configFreshnessKind, gateKey, tunnel.UID)
		updated, err := api.UpdateTunnelConfiguration(ctx, tunnel.Status.TunnelID, params)
		if err != nil {
			return err
		}
		if err := validateRemoteConfiguration(updated, account.Spec.AccountID, tunnel.Status.TunnelID); err != nil {
			return err
		}
		result.version = updated.Version
		result.remoteVersion = updated.Version
		result.remoteCreatedAt = timeStatus(updated.CreatedAt)
		result.appliedAt = &freshAppliedAt
		result.remoteChanged = true
		return nil
	})
	if err != nil {
		if errors.Is(err, errGatewayGenerationSuperseded) || errors.Is(err, errTunnelProjectionMoved) {
			syncCallerTunnel()
			return cloudflareConfigResult{}, err
		}
		var shadowWaitErr *shadowDataplaneWaitError
		if errors.As(err, &shadowWaitErr) {
			syncCallerTunnel()
			return cloudflareConfigResult{}, err
		}
		failure := r.remoteConfigFailure(ctx, gateway, tunnel, now, fmt.Errorf("update Cloudflare Tunnel configuration: %w", err))
		syncCallerTunnel()
		return cloudflareConfigResult{}, failure
	}
	if result.remoteChanged {
		// The provider-assigned version checkpoints before the convergence
		// gate: desired=remote records what was actually written so a crash
		// before promotion still describes remote truth. Conditions are
		// untouched — ConfigApplied=False from the demotion persists.
		checkpoint := tunnel.Status.ConfigVersion
		checkpoint.Desired = result.version
		checkpoint.DesiredHash = result.hash
		checkpoint.Remote = result.remoteVersion
		checkpoint.CreatedAt = result.remoteCreatedAt
		checkpoint.AppliedAt = result.appliedAt
		if err := r.patchTunnelGatewayData(ctx, gateway, tunnel, checkpoint, tunnel.Status.Hostnames, desiredTunnelListeners(gateway, tunnel), desiredTunnelLegacyCarveOuts(gateway)); err != nil {
			syncCallerTunnel()
			return cloudflareConfigResult{}, fmt.Errorf("checkpoint Cloudflare Tunnel configuration version: %w", err)
		}
	}
	syncCallerTunnel()
	if result.appliedAt != nil {
		// Carry verify metadata back to GatewayReconciler.Reconcile so the gate
		// is cleared and MarkedVerified ONLY after ConfigApplied=True and
		// Programmed=True durably persist. Keep requeue populated here so any
		// caller-side fallback honors the configured TTL.
		result.verifiedGateKey = gateKey
		result.verifiedUID = tunnel.UID
		result.verifiedTok = verifyTok
		result.verifiedHash = hash
		result.verifiedAt = now
		result.requeue = r.Freshness.TTL(freshness.GradeTraffic)
		keepVerifyTok = true
	}
	return result, nil
}

func (r *GatewayReconciler) clearCommittedLegacyCarveOuts(ctx context.Context, gateway *ir.Gateway, tunnel *v1alpha1.CloudflareTunnel) (*v1alpha1.CloudflareTunnel, error, error) {
	if tunnel == nil || tunnel.Name == "" || (gateway != nil && gateway.ConformanceMode) {
		return nil, nil, nil
	}
	var live v1alpha1.CloudflareTunnel
	if err := r.directReader().Get(ctx, client.ObjectKeyFromObject(tunnel), &live); err != nil {
		return nil, nil, fmt.Errorf("read live CloudflareTunnel %s to clear LegacyCarveOuts: %w", client.ObjectKeyFromObject(tunnel), err)
	}
	preClear := live.DeepCopy()
	baselineErr := validateTunnelProjectionBaseline(tunnel, preClear)
	if len(live.Status.LegacyCarveOuts) == 0 {
		if baselineErr == nil {
			tunnel.Status.LegacyCarveOuts = nil
		}
		return preClear, baselineErr, nil
	}
	if !gatewayapi.TunnelPromotionCommitted(&live) {
		return preClear, baselineErr, nil
	}
	if err := r.patchTunnelGatewayData(ctx, gateway, &live, live.Status.ConfigVersion, live.Status.Hostnames, live.Status.Listeners, nil); err != nil {
		return preClear, baselineErr, err
	}
	if baselineErr == nil {
		tunnel.Status.LegacyCarveOuts = nil
	}
	return preClear, baselineErr, nil
}

func (r *GatewayReconciler) clearCommittedLegacyCarveOutsVerified(ctx context.Context, gateway *ir.Gateway, tunnel *v1alpha1.CloudflareTunnel) error {
	_, baselineErr, err := r.clearCommittedLegacyCarveOuts(ctx, gateway, tunnel)
	if err != nil {
		return err
	}
	return baselineErr
}

func (r *GatewayReconciler) confirmTunnelConfigGate(result cloudflareConfigResult) {
	if result.verifiedAt.IsZero() {
		return
	}
	r.Invalidator.CompleteVerificationWithToken(result.verifiedTok, result.verifiedEpoch, result.verifiedHash, result.verifiedAt, nil)
}

// tunnelConfigConvergedForGate requires affirmative current-generation
// convergence before skipping GetTunnelConfiguration: either ConfigApplied=True
// on tunnel.Generation with Gateway Programmed=True on gateway.Generation, or
// a rejected Public revocation Gateway whose deny-only configuration committed
// ConfigApplied=False/GatewayInvalid on tunnel.Generation with Applied == Desired
// and every hostname Blocked (and Gateway status at gateway.Generation). Any
// other state closes the gate with DecisionClosedUnconverged and forgets stamps.
func tunnelConfigConvergedForGate(tunnel *v1alpha1.CloudflareTunnel, gateway *gatewayv1.Gateway) bool {
	if tunnel == nil || gateway == nil || tunnel.Status.ConfigVersion.Desired == 0 {
		return false
	}
	if conditionTrueForGeneration(tunnel.Status.Conditions, v1alpha1.CloudflareTunnelConditionConfigApplied, tunnel.Generation) {
		return conditionTrueForGeneration(gateway.Status.Conditions, string(gatewayv1.GatewayConditionProgrammed), gateway.Generation)
	}
	configApplied := meta.FindStatusCondition(tunnel.Status.Conditions, v1alpha1.CloudflareTunnelConditionConfigApplied)
	if configApplied == nil || configApplied.ObservedGeneration != tunnel.Generation ||
		configApplied.Status != metav1.ConditionFalse || configApplied.Reason != "GatewayInvalid" {
		return false
	}
	if tunnel.Status.ConfigVersion.Applied != tunnel.Status.ConfigVersion.Desired || len(tunnel.Status.Hostnames) == 0 {
		return false
	}
	for _, host := range tunnel.Status.Hostnames {
		if host.Guard != v1alpha1.HostnameGuardBlocked || host.AppliedVersion != tunnel.Status.ConfigVersion.Desired {
			return false
		}
	}
	programmed := meta.FindStatusCondition(gateway.Status.Conditions, string(gatewayv1.GatewayConditionProgrammed))
	return programmed != nil && programmed.ObservedGeneration == gateway.Generation
}

// forgetTunnelConfigGateIfWriter forgets cached CloudflareTunnelConfig
// freshness when a pre-gate Gateway failure demotes Programmed=False, only
// after confirming this Gateway holds the live UID-bound writer identity for
// the affected tunnel. Never touches the distinct CloudflareTunnel key.
func (r *GatewayReconciler) forgetTunnelConfigGateIfWriter(ctx context.Context, gateway *gatewayv1.Gateway, tunnel *v1alpha1.CloudflareTunnel) {
	if r.Invalidator == nil || gateway == nil || gateway.UID == "" || !gateway.DeletionTimestamp.IsZero() {
		return
	}
	reader := r.directReader()
	var tunnelKey types.NamespacedName
	if tunnel != nil {
		tunnelKey = client.ObjectKeyFromObject(tunnel)
	} else {
		tunnelName, _, supported := referencedTunnelName(gateway)
		if !supported {
			return
		}
		if tunnelName == "" {
			tunnelName = gateway.Name
		}
		tunnelKey = types.NamespacedName{Namespace: gateway.Namespace, Name: tunnelName}
	}
	tokConfig := r.Invalidator.BeginLifetime(configFreshnessKind, tunnelKey)
	defer r.Invalidator.EndLifetime(tokConfig)
	tokTunnel := r.Invalidator.BeginLifetime("CloudflareTunnel", tunnelKey)
	defer r.Invalidator.EndLifetime(tokTunnel)
	var liveTunnel v1alpha1.CloudflareTunnel
	if err := reader.Get(ctx, tunnelKey, &liveTunnel); err != nil {
		if apierrors.IsNotFound(err) {
			r.Invalidator.RemoveIfUntouched(tokTunnel)
			r.Invalidator.RemoveIfUntouched(tokConfig)
		}
		return
	}
	if tunnel != nil && tunnel.UID != "" && liveTunnel.UID != tunnel.UID {
		return
	}
	if tunnelConfigurationMode(&liveTunnel) != v1alpha1.CloudflareTunnelConfigurationModeGateway {
		return
	}
	selected, _, waitingForDrain, err := selectLiveTunnelGateway(ctx, reader, &liveTunnel)
	if err != nil || waitingForDrain {
		return
	}
	if !sameGatewayIdentity(gateway, selected) || !tunnelGatewayStatusIdentityMatches(&liveTunnel, gateway) {
		return
	}
	targetUID := liveTunnel.UID
	if tunnel != nil && tunnel.UID != "" {
		targetUID = tunnel.UID
	}
	tokUID := r.Invalidator.BeginLifetimeForUID(configFreshnessKind, tunnelKey, targetUID)
	defer r.Invalidator.EndLifetime(tokUID)
	forgetGateForLiveTunnelUID(ctx, reader, r.Invalidator, tokUID, targetUID)
}

// remoteConfigFailure records ConfigApplied=False before returning a remote
// path error so a quiet True never masks a real failure. The demotion is
// best-effort: a commit failure is reported alongside the original error, and
// a writer-guard rejection (ownership lost mid-pass) leaves the original
// error authoritative.
func (r *GatewayReconciler) remoteConfigFailure(ctx context.Context, gateway *ir.Gateway, tunnel *v1alpha1.CloudflareTunnel, now time.Time, cause error) error {
	if demoteErr := r.demoteTunnelConfigApplied(ctx, gateway, tunnel, now, "RemoteError", "Cloudflare Tunnel remote operation failed; see controller logs"); demoteErr != nil {
		if errors.Is(demoteErr, errTunnelProjectionMoved) {
			return fmt.Errorf("%w (recording ConfigApplied=False skipped after superseding write: %v)", cause, demoteErr)
		}
		return fmt.Errorf("%w (recording ConfigApplied=False also failed: %v)", cause, demoteErr)
	}
	return cause
}

// demoteTunnelConfigApplied commits ConfigApplied=False through the shared
// conditions transaction (clearing any committed LegacyCarveOuts first so
// retired legacy shadow routes can never revive under ConfigApplied=False, and
// validating live Tunnel UID/generation/mode and Gateway writer ownership on
// every attempt) before updating the config freshness latch. Missing Tunnels
// retire both latch keys; precondition rejections (such as a replacement UID or
// lost writer ownership) leave the replacement object's epoch/invalidation
// intact; transient write errors only latch "demoted" if the same Tunnel UID is
// still live and unretired.
func (r *GatewayReconciler) demoteTunnelConfigApplied(ctx context.Context, gateway *ir.Gateway, tunnel *v1alpha1.CloudflareTunnel, now time.Time, reason, message string) error {
	if tunnel == nil {
		return errors.New("demoteTunnelConfigApplied requires an observed CloudflareTunnel")
	}
	key := client.ObjectKeyFromObject(tunnel)
	tok := r.Invalidator.BeginLifetimeForUID(configFreshnessKind, key, tunnel.UID)
	defer r.Invalidator.EndLifetime(tok)
	err := r.clearCommittedLegacyCarveOutsVerified(ctx, gateway, tunnel)
	if err == nil {
		err = r.patchTunnelGatewayConditions(ctx, gateway, tunnel, metav1.NewTime(now),
			gatewayTunnelCondition(tunnel, v1alpha1.CloudflareTunnelConditionConfigApplied, metav1.ConditionFalse, reason, message, metav1.NewTime(now)))
	}
	switch {
	case err == nil:
		forgetGateForLiveTunnelUID(ctx, r.directReader(), r.Invalidator, tok, tunnel.UID)
		return nil
	case errors.Is(err, errTunnelConditionPrecondition), errors.Is(err, errTunnelProjectionMoved), errors.Is(err, errGatewayGenerationSuperseded):
		// Must precede apierrors.IsNotFound: Gateway NotFound wraps both, and
		// losing the Gateway or seeing a replacement UID must never retire live
		// replacement CloudflareTunnel keys.
		return err
	case apierrors.IsNotFound(err):
		_, _ = retireTunnelIfConfirmedAbsent(ctx, r.directReader(), r.Invalidator, key, err)
		return err
	default:
		forgetGateForLiveTunnelUID(ctx, r.directReader(), r.Invalidator, tok, tunnel.UID)
		return err
	}
}

func (r *GatewayReconciler) cloudflareClient(ctx context.Context, account *v1alpha1.CloudflareAccount) (flarecloudflare.API, error) {
	if r.CloudflareFactory == nil {
		return nil, errors.New("gateway reconciler requires a Cloudflare client factory in Cloudflare mode")
	}
	ref := account.Spec.Credentials.APITokenSecretRef
	key := types.NamespacedName{Namespace: ref.Namespace, Name: ref.Name}
	var secret corev1.Secret
	if err := r.Get(ctx, key, &secret); err != nil {
		return nil, fmt.Errorf("get Cloudflare API token Secret %s: %w", key, err)
	}
	if ref.Key == "" {
		ref.Key = "token"
	}
	token := secret.Data[ref.Key]
	if len(token) == 0 {
		return nil, fmt.Errorf("cloudflare API token Secret %s has no %q key", key, ref.Key)
	}
	api := r.CloudflareFactory.Client(string(token), account.Spec.AccountID)
	if api == nil {
		return nil, errors.New("cloudflare client factory returned nil")
	}
	return api, nil
}

func (r *GatewayReconciler) cloudflareConverged(
	ctx context.Context,
	gateway *ir.Gateway,
	tunnel *v1alpha1.CloudflareTunnel,
	version, snapshotVersion string,
) (ready bool, lagging []string, dnsReady bool, err error) {
	return r.cloudflareConvergedWithReader(ctx, r.Client, gateway, tunnel, version, snapshotVersion)
}

func (r *GatewayReconciler) cloudflareConvergedWithReader(
	ctx context.Context,
	podReader client.Reader,
	gateway *ir.Gateway,
	tunnel *v1alpha1.CloudflareTunnel,
	version, snapshotVersion string,
) (ready bool, lagging []string, dnsReady bool, err error) {
	if _, err := r.validateGatewayTunnelWriter(ctx, gateway, tunnel); err != nil {
		return false, nil, false, err
	}
	if version == "0" || version == "" {
		return false, []string{"remote configuration version is not available"}, false, nil
	}
	wantVersion, err := parseVersion(version)
	if err != nil {
		return false, nil, false, err
	}

	prober := r.Prober
	if prober == nil {
		prober = dataplane.NewHTTPProber(5 * time.Second)
	}

	podItems, err := listDataplanePodsWithReader(ctx, podReader, gateway)
	if err != nil {
		return false, nil, false, err
	}
	activePods := 0
	var nodeIDs []string
	shadowOnly := hasShadowOnlyDomains(gateway)
	for index := range podItems {
		pod := &podItems[index]
		if !isActiveDataplanePod(pod, false) {
			if shadowOnly && isLiveTerminatingDataplanePod(pod) {
				lagging = append(lagging, pod.Name+"(terminating)")
			}
			continue
		}
		activePods++
		nodeIDs = append(nodeIDs, dataplane.EnvoyNodeID(pod.Namespace, gateway.Key.Name, string(pod.UID)))
		if pod.Status.PodIP == "" {
			lagging = append(lagging, pod.Name+"(no Pod IP)")
			continue
		}
		if err := prober.Ready(ctx, pod.Status.PodIP); err != nil {
			lagging = append(lagging, pod.Name+"(not ready)")
			continue
		}
		got, err := prober.ConfigVersion(ctx, pod.Status.PodIP)
		if err != nil {
			lagging = append(lagging, pod.Name+"(config unavailable)")
			continue
		}
		if got != wantVersion {
			lagging = append(lagging, fmt.Sprintf("%s(version %d)", pod.Name, got))
		}
	}
	sort.Strings(nodeIDs)
	if activePods == 0 {
		lagging = append(lagging, "no active dataplane Pods")
	}
	if !r.Snapshots.IsACKedForNodes(gateway.Key.String(), snapshotVersion, nodeIDs) {
		message := "Envoy xDS ACK"
		if diagnostics, ok := r.Snapshots.(interface {
			ACKDetailsForNodes(node, version string, nodeIDs []string) string
		}); ok {
			if details := diagnostics.ACKDetailsForNodes(gateway.Key.String(), snapshotVersion, nodeIDs); details != "" {
				message += " (" + details + ")"
			}
		} else if diagnostics, ok := r.Snapshots.(interface {
			ACKDetails(node, version string) string
		}); ok {
			if details := diagnostics.ACKDetails(gateway.Key.String(), snapshotVersion); details != "" {
				message += " (" + details + ")"
			}
		}
		lagging = append(lagging, message)
	}

	dnsReady = tunnel.Spec.DNS.Mode == v1alpha1.DNSModeExternal || publicDNSReady(gateway, tunnel)
	return len(lagging) == 0, lagging, dnsReady, nil
}

func (r *GatewayReconciler) cloudflareGate(ctx context.Context, gateway *ir.Gateway, tunnel *v1alpha1.CloudflareTunnel, version, snapshot string) (bool, []string, bool, error) {
	ready, lagging, dnsReady, err := r.cloudflareConverged(ctx, gateway, tunnel, version, snapshot)
	if err == nil && version != "" && version != "0" && !dnsReady {
		lagging = append(lagging, "managed DNS records")
	}
	return ready && dnsReady, lagging, dnsReady, err
}

func parseVersion(version string) (int64, error) {
	var value int64
	if _, err := fmt.Sscan(version, &value); err != nil {
		return 0, fmt.Errorf("parse Cloudflare configuration version %q: %w", version, err)
	}
	return value, nil
}

func normalizeManagedDNSHostname(hostname string) (string, bool) {
	normalized, err := flarecloudflare.NormalizeDNSHostname(hostname)
	if err != nil {
		return "", false
	}
	return normalized, true
}

func publicDNSReady(gateway *ir.Gateway, tunnel *v1alpha1.CloudflareTunnel) bool {
	ready := managedDNSReadiness(tunnel.Status.DNSRecords)
	for _, listener := range gateway.Listeners {
		if listener.Exposure == ir.ExposurePublic && listener.Hostname != "" {
			hostname, ok := normalizeManagedDNSHostname(listener.Hostname)
			if !ok || !ready[hostname] {
				return false
			}
		}
	}
	return true
}

// managedDNSReadiness requires an unambiguous, explicitly ready record. A
// duplicate remains unready regardless of its state or position in the list.
func managedDNSReadiness(records []v1alpha1.CloudflareTunnelDNSRecordStatus) map[string]bool {
	ready := make(map[string]bool, len(records))
	for _, record := range records {
		hostname, ok := normalizeManagedDNSHostname(record.Hostname)
		if !ok {
			continue
		}
		_, duplicate := ready[hostname]
		ready[hostname] = !duplicate && record.State == dnsRecordStateReady
	}
	return ready
}

// blockDomainsForUnreadyDNS denies the actual ingress and xDS configuration,
// so the hostname status projection describes what the data plane applies.
func blockDomainsForUnreadyDNS(gateway *ir.Gateway, tunnel *v1alpha1.CloudflareTunnel) {
	if gateway.Cloudflare == nil || tunnel == nil || tunnel.Spec.DNS.Mode == v1alpha1.DNSModeExternal {
		return
	}
	ready := cloudflareListenerReadiness(gateway, tunnel, true)
	for index := range gateway.Domains {
		domain := &gateway.Domains[index]
		if !ready[domain.ListenerName] {
			blockDomain(domain, ir.BlockReasonDNSNotReady)
		}
	}
}

func cloudflareListenerReadiness(gateway *ir.Gateway, tunnel *v1alpha1.CloudflareTunnel, converged bool) map[string]bool {
	ready := make(map[string]bool, len(gateway.Listeners))
	for _, listener := range gateway.Listeners {
		ready[listener.Name] = converged
	}
	if tunnel.Spec.DNS.Mode == v1alpha1.DNSModeExternal {
		return ready
	}
	readyRecords := managedDNSReadiness(tunnel.Status.DNSRecords)
	for _, listener := range gateway.Listeners {
		if listener.Exposure != ir.ExposurePublic || listener.Hostname == "" {
			continue
		}
		hostname, ok := normalizeManagedDNSHostname(listener.Hostname)
		if !ok || !readyRecords[hostname] {
			ready[listener.Name] = false
		}
	}
	return ready
}

func desiredTunnelHostnames(gateway *ir.Gateway, appliedVersion int64) []v1alpha1.CloudflareTunnelHostnameStatus {
	result := make([]v1alpha1.CloudflareTunnelHostnameStatus, 0)
	teardown := gateway.Cloudflare != nil && gateway.Cloudflare.Teardown
	for _, domain := range gateway.Domains {
		if domain.ShadowOnly {
			continue
		}
		for _, host := range domain.VirtualHosts {
			if host.Hostname == "" || host.Hostname == "*" {
				continue
			}
			guard := v1alpha1.HostnameGuard(domain.Guard)
			if teardown {
				guard = v1alpha1.HostnameGuardBlocked
			}
			result = append(result, v1alpha1.CloudflareTunnelHostnameStatus{
				Hostname:          host.Hostname,
				ProtectionDomain:  domain.Name,
				AccessApplication: domain.AccessApplication,
				Guard:             guard,
				AppliedVersion:    appliedVersion,
				AccessBinding:     accessBindingDigest(domain),
			})
		}
	}
	sort.Slice(result, func(i, j int) bool {
		if result[i].Hostname != result[j].Hostname {
			return result[i].Hostname < result[j].Hostname
		}
		if result[i].ProtectionDomain != result[j].ProtectionDomain {
			return result[i].ProtectionDomain < result[j].ProtectionDomain
		}
		return result[i].AccessApplication < result[j].AccessApplication
	})
	return result
}

func desiredTunnelLegacyCarveOuts(gateway *ir.Gateway) []v1alpha1.CloudflareTunnelLegacyCarveOutStatus {
	if gateway == nil || len(gateway.Domains) == 0 {
		return nil
	}
	type legacyCarveOutKey struct {
		listener string
		hostname string
	}
	byKey := make(map[legacyCarveOutKey]v1alpha1.CloudflareTunnelLegacyCarveOutStatus)
	for _, domain := range gateway.Domains {
		if !domain.ShadowOnly || domain.ListenerName == "" || domain.EnvoyPort <= 0 {
			continue
		}
		pd := domain.LegacyProtectionDomain
		if pd == "" {
			pd = domain.Name
		}
		if pd == "" {
			continue
		}
		for _, vh := range domain.VirtualHosts {
			hostname := strings.ToLower(strings.TrimSpace(vh.Hostname))
			if hostname == "" {
				continue
			}
			key := legacyCarveOutKey{listener: domain.ListenerName, hostname: hostname}
			if _, exists := byKey[key]; exists {
				continue
			}
			byKey[key] = v1alpha1.CloudflareTunnelLegacyCarveOutStatus{
				Hostname:         hostname,
				Listener:         gatewayv1.SectionName(domain.ListenerName),
				ProtectionDomain: pd,
				EnvoyPort:        domain.EnvoyPort,
			}
		}
	}
	if len(byKey) == 0 {
		return nil
	}
	result := make([]v1alpha1.CloudflareTunnelLegacyCarveOutStatus, 0, len(byKey))
	for _, item := range byKey {
		result = append(result, item)
	}
	sort.Slice(result, func(i, j int) bool {
		if result[i].Listener != result[j].Listener {
			return result[i].Listener < result[j].Listener
		}
		return result[i].Hostname < result[j].Hostname
	})
	return result
}

type preparedTunnelListenerStatus struct {
	status          v1alpha1.CloudflareTunnelListenerStatus
	liveList        []v1alpha1.CloudflareProtectionDomainStatus
	requiredShadows []v1alpha1.CloudflareProtectionDomainStatus
}

const deferSubsetBudget = 65536

type listenerDomainPortKey struct {
	listener string
	name     string
	port     int32
}

func desiredTunnelListeners(gateway *ir.Gateway, tunnel *v1alpha1.CloudflareTunnel) []v1alpha1.CloudflareTunnelListenerStatus {
	var appliedDomains map[string]struct{}
	var appliedDomainPorts map[listenerDomainPortKey]struct{}
	isTentativeStepA := tunnel != nil &&
		len(tunnel.Status.LegacyCarveOuts) > 0 &&
		tunnel.Status.ConfigVersion.Desired > 0 &&
		tunnel.Status.ConfigVersion.Applied == tunnel.Status.ConfigVersion.Desired &&
		!meta.IsStatusConditionTrue(tunnel.Status.Conditions, v1alpha1.CloudflareTunnelConditionConfigApplied)
	if isTentativeStepA {
		appliedDomainPorts = make(map[listenerDomainPortKey]struct{})
		for _, ls := range tunnel.Status.Listeners {
			for _, pd := range ls.ProtectionDomains {
				if pd.Name != "" && pd.EnvoyPort > 0 {
					appliedDomainPorts[listenerDomainPortKey{
						listener: string(ls.Name),
						name:     pd.Name,
						port:     pd.EnvoyPort,
					}] = struct{}{}
				}
			}
		}
	} else if tunnel != nil && len(tunnel.Status.Hostnames) > 0 {
		appliedDomains = make(map[string]struct{}, len(tunnel.Status.Hostnames))
		for _, hs := range tunnel.Status.Hostnames {
			if hs.ProtectionDomain != "" {
				appliedDomains[hs.ProtectionDomain] = struct{}{}
			}
		}
	}

	prepared := make([]preparedTunnelListenerStatus, 0, len(gateway.Listeners))
	recordedListeners := make(map[string]struct{}, len(gateway.Listeners))
	for _, listener := range gateway.Listeners {
		recordedListeners[listener.Name] = struct{}{}
		prepared = append(prepared, prepareTunnelListenerStatus(listener.Name, listener.Exposure, listener.Binding, gateway.Domains))
	}
	recordedBindings := tunnelRecordedPrivateBindings(tunnel)
	// Preserve listener exposure and binding metadata for retained GuardBlocked
	// tombstones whose Envoy listener was omitted from gateway.Listeners so xDS
	// never binds an invalid, reserved, or socket-colliding listener. Access
	// revocation acknowledgment at an unchanged remote version reads
	// listener.Exposure through listener.ProtectionDomains.
	var retainedNames []string
	retainedExposure := make(map[string]string)
	for _, domain := range gateway.Domains {
		if domain.ListenerName == "" {
			continue
		}
		if _, recorded := recordedListeners[domain.ListenerName]; recorded {
			continue
		}
		if _, seen := retainedExposure[domain.ListenerName]; !seen {
			retainedNames = append(retainedNames, domain.ListenerName)
			exposure := domain.Exposure
			if exposure == "" {
				exposure = ir.ExposurePublic
			}
			retainedExposure[domain.ListenerName] = exposure
		} else if domain.Exposure == ir.ExposurePrivate {
			retainedExposure[domain.ListenerName] = ir.ExposurePrivate
		}
	}
	sort.Strings(retainedNames)
	for _, name := range retainedNames {
		exposure := retainedExposure[name]
		binding := ""
		if exposure == ir.ExposurePrivate {
			binding = recordedBindings[name]
			if binding == "" {
				binding = ir.ListenerBindingLoopback
			}
		}
		prepared = append(prepared, prepareTunnelListenerStatus(name, exposure, binding, gateway.Domains))
	}
	// Preserve recorded Private exposure and binding for listeners temporarily
	// omitted from gateway.Listeners without an Access tombstone (for example,
	// rejected on a reserved port) as long as CloudflareTunnel.Spec.Listeners
	// still configures them as Private, so recovery keeps PodIP intact while
	// listeners removed from Spec.Listeners clear cleanly.
	if tunnel != nil {
		specPrivate := make(map[string]struct{}, len(tunnel.Spec.Listeners))
		for _, listener := range tunnel.Spec.Listeners {
			if listener.Exposure == v1alpha1.ExposurePrivate {
				specPrivate[string(listener.Name)] = struct{}{}
			}
		}
		var preservedNames []string
		seenPreserved := make(map[string]struct{})
		for _, ls := range tunnel.Status.Listeners {
			if ls.Exposure != v1alpha1.ExposurePrivate {
				continue
			}
			name := string(ls.Name)
			if _, recorded := recordedListeners[name]; recorded {
				continue
			}
			if _, retained := retainedExposure[name]; retained {
				continue
			}
			if _, configured := specPrivate[name]; !configured {
				continue
			}
			if _, dup := seenPreserved[name]; dup {
				continue
			}
			seenPreserved[name] = struct{}{}
			preservedNames = append(preservedNames, name)
		}
		sort.Strings(preservedNames)
		for _, name := range preservedNames {
			prepared = append(prepared, prepareTunnelListenerStatus(name, ir.ExposurePrivate, recordedBindings[name], gateway.Domains))
		}
	}

	result := make([]v1alpha1.CloudflareTunnelListenerStatus, len(prepared))
	for i := range prepared {
		result[i] = prepared[i].status
		result[i].ProtectionDomains = buildListenerProtectionDomains(prepared[i].liveList, prepared[i].requiredShadows, nil, maxTunnelListenerProtectionDomains)
	}

	for li := range prepared {
		item := prepared[li]
		if len(item.liveList) > maxTunnelListenerProtectionDomains || len(item.liveList)+len(item.requiredShadows) <= maxTunnelListenerProtectionDomains {
			continue
		}
		deficit := len(item.liveList) + len(item.requiredShadows) - maxTunnelListenerProtectionDomains
		listenerName := string(item.status.Name)
		deferred := selectDeferrableProtectionDomains(gateway, result, li, listenerName, item.liveList, item.requiredShadows, deficit, appliedDomains, appliedDomainPorts)
		if deferred != nil {
			result[li].ProtectionDomains = buildListenerProtectionDomains(item.liveList, item.requiredShadows, deferred, maxTunnelListenerProtectionDomains)
		}
	}
	return result
}

func selectDeferrableProtectionDomains(
	gateway *ir.Gateway,
	baseline []v1alpha1.CloudflareTunnelListenerStatus,
	listenerIdx int,
	listenerName string,
	liveList []v1alpha1.CloudflareProtectionDomainStatus,
	requiredShadows []v1alpha1.CloudflareProtectionDomainStatus,
	deficit int,
	appliedDomains map[string]struct{},
	appliedDomainPorts map[listenerDomainPortKey]struct{},
) map[int]bool {
	trial := make([]v1alpha1.CloudflareTunnelListenerStatus, len(baseline))
	copy(trial, baseline)
	trialWithOmitted := func(omitted map[int]bool) []v1alpha1.CloudflareTunnelListenerStatus {
		trial[listenerIdx].ProtectionDomains = buildListenerProtectionDomains(liveList, requiredShadows, omitted, len(liveList)+len(requiredShadows))
		return trial
	}

	// Pre-filter individually valid candidates in tail-to-head order so deficit == 1
	// keeps tail preference, then prune by downward-closed gateway-wide replay.
	valid := make([]int, 0, len(liveList))
	single := make(map[int]bool, 1)
	for i := len(liveList) - 1; i >= 0; i-- {
		pd := liveList[i]
		if pd.Protected || pd.Name == listenerName {
			continue
		}
		if _, applied := appliedDomains[pd.Name]; applied {
			continue
		}
		if _, applied := appliedDomainPorts[listenerDomainPortKey{listener: listenerName, name: pd.Name, port: pd.EnvoyPort}]; applied {
			continue
		}
		single[i] = true
		if gatewayapi.CanReconstructPublicPorts(gateway, trialWithOmitted(single)) {
			valid = append(valid, i)
		}
		delete(single, i)
	}
	if len(valid) < deficit {
		return nil
	}

	chosen := make(map[int]bool, deficit)
	steps := 0
	var search func(start int) bool
	search = func(start int) bool {
		if len(chosen) == deficit {
			return true
		}
		need := deficit - len(chosen)
		for k := start; k <= len(valid)-need; k++ {
			steps++
			if steps > deferSubsetBudget {
				return false
			}
			idx := valid[k]
			chosen[idx] = true
			if gatewayapi.CanReconstructPublicPorts(gateway, trialWithOmitted(chosen)) {
				if search(k + 1) {
					return true
				}
			}
			delete(chosen, idx)
			if steps > deferSubsetBudget {
				return false
			}
		}
		return false
	}
	if search(0) {
		return chosen
	}
	return nil
}

func buildListenerProtectionDomains(
	liveList []v1alpha1.CloudflareProtectionDomainStatus,
	requiredShadows []v1alpha1.CloudflareProtectionDomainStatus,
	deferred map[int]bool,
	capItems int,
) []v1alpha1.CloudflareProtectionDomainStatus {
	out := make([]v1alpha1.CloudflareProtectionDomainStatus, 0, min(len(liveList)+len(requiredShadows), capItems))
	for i, pd := range liveList {
		if deferred[i] {
			continue
		}
		out = append(out, pd)
	}
	for _, pd := range requiredShadows {
		if len(out) >= capItems {
			break
		}
		out = append(out, pd)
	}
	return out
}

const (
	maxTunnelStatusListeners           = 64
	maxTunnelListenerProtectionDomains = 256
	maxTunnelStatusHostnames           = 256
	maxTunnelStatusLegacyCarveOuts     = 256
)

func validateDesiredGatewayCloudflareConfig(gateway *ir.Gateway, tunnel *v1alpha1.CloudflareTunnel) error {
	if _, _, err := cloudflaredconfig.Compile(gateway); err != nil {
		return &cloudflaredConfigCompileError{err: err}
	}
	if err := validateDesiredTunnelStatusLimits(gateway, tunnel); err != nil {
		return &cloudflaredConfigCompileError{err: err}
	}
	return nil
}

func validateDesiredTunnelStatusLimits(gateway *ir.Gateway, tunnel *v1alpha1.CloudflareTunnel) error {
	if gateway == nil {
		return nil
	}
	listeners := desiredTunnelListeners(gateway, tunnel)
	if len(listeners) > maxTunnelStatusListeners {
		return fmt.Errorf("desired CloudflareTunnel status.listeners count %d exceeds maximum %d", len(listeners), maxTunnelStatusListeners)
	}
	liveByListener := make(map[string]map[string]struct{}, len(listeners))
	for _, domain := range gateway.Domains {
		if domain.ShadowOnly {
			continue
		}
		seen := liveByListener[domain.ListenerName]
		if seen == nil {
			seen = make(map[string]struct{})
			liveByListener[domain.ListenerName] = seen
		}
		seen[domain.Name] = struct{}{}
		if len(seen) > maxTunnelListenerProtectionDomains {
			return fmt.Errorf("desired CloudflareTunnel listener %q live protectionDomains count %d exceeds maximum %d", domain.ListenerName, len(seen), maxTunnelListenerProtectionDomains)
		}
	}
	listenerByName := make(map[string]v1alpha1.CloudflareTunnelListenerStatus, len(listeners))
	for _, listener := range listeners {
		if len(listener.ProtectionDomains) > maxTunnelListenerProtectionDomains {
			return fmt.Errorf("desired CloudflareTunnel listener %q protectionDomains count %d exceeds maximum %d", listener.Name, len(listener.ProtectionDomains), maxTunnelListenerProtectionDomains)
		}
		listenerByName[string(listener.Name)] = listener
	}
	for _, domain := range gateway.Domains {
		if !domain.ShadowOnly {
			continue
		}
		listener, ok := listenerByName[domain.ListenerName]
		if !ok {
			return fmt.Errorf("desired CloudflareTunnel listener %q missing for legacy shadow domain %q (port %d)", domain.ListenerName, domain.Name, domain.EnvoyPort)
		}
		recoverable := false
		for _, pd := range listener.ProtectionDomains {
			if pd.EnvoyPort == domain.EnvoyPort && (pd.Name == domain.Name || pd.Name == domain.ListenerName) {
				recoverable = true
				break
			}
		}
		if !recoverable {
			return fmt.Errorf("desired CloudflareTunnel listener %q cannot retain legacy shadow domain %q (port %d) within %d protectionDomains limit", domain.ListenerName, domain.Name, domain.EnvoyPort, maxTunnelListenerProtectionDomains)
		}
	}
	if hostnames := desiredTunnelHostnames(gateway, 1); len(hostnames) > maxTunnelStatusHostnames {
		return fmt.Errorf("desired CloudflareTunnel status.hostnames count %d exceeds maximum %d", len(hostnames), maxTunnelStatusHostnames)
	}
	if legacy := desiredTunnelLegacyCarveOuts(gateway); len(legacy) > maxTunnelStatusLegacyCarveOuts {
		return fmt.Errorf("desired CloudflareTunnel status.legacyCarveOuts count %d exceeds maximum %d", len(legacy), maxTunnelStatusLegacyCarveOuts)
	}
	return nil
}

func tunnelListenerStatus(name, exposure, binding string, domains []ir.ProtectionDomain) v1alpha1.CloudflareTunnelListenerStatus {
	prepared := prepareTunnelListenerStatus(name, exposure, binding, domains)
	status := prepared.status
	status.ProtectionDomains = buildListenerProtectionDomains(prepared.liveList, prepared.requiredShadows, nil, maxTunnelListenerProtectionDomains)
	return status
}

func prepareTunnelListenerStatus(name, exposure, binding string, domains []ir.ProtectionDomain) preparedTunnelListenerStatus {
	status := v1alpha1.CloudflareTunnelListenerStatus{Name: gatewayv1.SectionName(name), Exposure: v1alpha1.Exposure(exposure)}
	if exposure == ir.ExposurePrivate {
		status.Binding = v1alpha1.ListenerBindingLoopback
		if binding == ir.ListenerBindingPodIP {
			status.Binding = v1alpha1.ListenerBindingPodIP
		}
	}
	// One ir.ProtectionDomain is produced per virtual host. Fragments that
	// share a name are one Envoy route table on one port: hosts with no
	// Access claim reuse the listener's base domain, and private Access
	// hosts share the listener port. translator.Build rejects a name that
	// maps to more than one route table, so the fragments are identical
	// here, and each public Access host carries its own name and port.
	//
	// ProtectionDomains is +listMapKey=name, so emitting fragments
	// one-for-one makes the whole status object unpatchable: server-side
	// apply rejects it with "duplicate entries for key [name=...]" and the
	// Gateway reconcile fails before any route status is written. Report
	// each distinct protection domain once instead.
	//
	// Pass 1 collects distinct live (!ShadowOnly) domains and records basePort
	// when the listener's literal base domain is present. Pass 2 collects
	// distinct ShadowOnly domains that cannot piggyback on basePort (Case B).
	seen := make(map[string]struct{}, len(domains))
	var liveList []v1alpha1.CloudflareProtectionDomainStatus
	var basePort int32
	for _, domain := range domains {
		if domain.ListenerName != name || domain.ShadowOnly {
			continue
		}
		if _, duplicate := seen[domain.Name]; duplicate {
			continue
		}
		seen[domain.Name] = struct{}{}
		if domain.Name == name && domain.EnvoyPort > 0 {
			basePort = domain.EnvoyPort
		}
		liveList = append(liveList, v1alpha1.CloudflareProtectionDomainStatus{Name: domain.Name, EnvoyPort: domain.EnvoyPort, Protected: domain.Protected})
	}
	var requiredShadows []v1alpha1.CloudflareProtectionDomainStatus
	for _, domain := range domains {
		if domain.ListenerName != name || !domain.ShadowOnly {
			continue
		}
		if basePort > 0 && domain.EnvoyPort == basePort {
			continue
		}
		if _, duplicate := seen[domain.Name]; duplicate {
			continue
		}
		seen[domain.Name] = struct{}{}
		requiredShadows = append(requiredShadows, v1alpha1.CloudflareProtectionDomainStatus{Name: domain.Name, EnvoyPort: domain.EnvoyPort, Protected: domain.Protected})
	}
	return preparedTunnelListenerStatus{
		status:          status,
		liveList:        liveList,
		requiredShadows: requiredShadows,
	}
}

func tunnelGatewayAddresses(gateway *ir.Gateway, tunnel *v1alpha1.CloudflareTunnel) []gatewayv1.GatewayStatusAddress {
	if tunnel == nil || tunnel.Spec.ManagementPolicy == v1alpha1.ManagementPolicyObserveOnly ||
		tunnel.Status.DeletedAt != nil || tunnel.Status.TunnelID == "" || !tunnel.Status.OwnershipVerified {
		return nil
	}
	for _, listener := range gateway.Listeners {
		if listener.Exposure == ir.ExposurePublic {
			addressType := gatewayv1.HostnameAddressType
			return []gatewayv1.GatewayStatusAddress{{Type: &addressType, Value: tunnel.Status.TunnelID + ".cfargotunnel.com"}}
		}
	}
	return nil
}

// patchTunnelGatewayStatus is the demotion-shaped write: the conditions
// transaction commits before the data apply so a persisted ConfigApplied=False
// (or a no-change re-authoring) never trails the fields it describes. Callers
// promoting ConfigApplied to True must use patchTunnelGatewayData followed by
// patchTunnelGatewayConditions instead — promotion commits after the
// justifying configVersion is durable.
func (r *GatewayReconciler) patchTunnelGatewayStatus(
	ctx context.Context,
	gateway *ir.Gateway,
	tunnel *v1alpha1.CloudflareTunnel,
	config v1alpha1.CloudflareTunnelConfigVersion,
	hostnames []v1alpha1.CloudflareTunnelHostnameStatus,
	listeners []v1alpha1.CloudflareTunnelListenerStatus,
	legacyCarveOuts []v1alpha1.CloudflareTunnelLegacyCarveOutStatus,
	conditions ...metav1.Condition,
) error {
	if err := r.patchTunnelGatewayConditions(ctx, gateway, tunnel, metav1.NewTime(r.gatewayNow()), conditions...); err != nil {
		return err
	}
	return r.patchTunnelGatewayData(ctx, gateway, tunnel, config, hostnames, listeners, legacyCarveOuts)
}

// patchTunnelGatewayConditions commits the authored Gateway-owned condition
// deltas through the shared flareway-tunnel-status transaction: a fresh read
// supplies the resourceVersion basis, the writer guard re-runs per attempt,
// and Ready is derived in the same document. With no authored deltas the call
// performs only legacy-ownership migration and the Ready clamp — the required
// pre-data stage on promotion passes.
func (r *GatewayReconciler) patchTunnelGatewayConditions(
	ctx context.Context,
	gateway *ir.Gateway,
	tunnel *v1alpha1.CloudflareTunnel,
	now metav1.Time,
	conditions ...metav1.Condition,
) error {
	return r.patchTunnelGatewayConditionsValidated(ctx, gateway, tunnel, now, nil, conditions...)
}

// patchTunnelGatewayConditionsValidated is patchTunnelGatewayConditions with
// an additional caller guard (Tier-2 promotion evidence) evaluated against the
// fresh live object on every commit attempt.
func (r *GatewayReconciler) patchTunnelGatewayConditionsValidated(
	ctx context.Context,
	gateway *ir.Gateway,
	tunnel *v1alpha1.CloudflareTunnel,
	now metav1.Time,
	extraValidate func(*v1alpha1.CloudflareTunnel) error,
	conditions ...metav1.Condition,
) error {
	if tunnelConfigurationMode(tunnel) != v1alpha1.CloudflareTunnelConfigurationModeGateway {
		return fmt.Errorf("%w: the Gateway reconciler cannot own Direct-mode CloudflareTunnel status", errTunnelConditionPrecondition)
	}
	guard := r.gatewayTunnelConditionGuard(ctx, gateway, tunnel)
	validate := func(live *v1alpha1.CloudflareTunnel) error {
		if err := guard(live); err != nil {
			return err
		}
		if extraValidate != nil {
			return extraValidate(live)
		}
		return nil
	}
	var mergedConditions []metav1.Condition
	if err := patchTunnelConditions(ctx, r.Client, r.directReader(), tunnelConditionUpdate{
		Observed:   tunnel,
		Conditions: conditions,
		Now:        now,
		Validate:   validate,
		Merged:     &mergedConditions,
	}); err != nil {
		return err
	}
	if tunnel != nil && mergedConditions != nil {
		tunnel.Status.Conditions = mergedConditions
	}
	return nil
}

// gatewayTunnelConditionGuard revalidates the Gateway-writer preconditions
// against the fresh live Tunnel on every conditions-commit attempt: the live
// Gateway still exists with the observed UID and no deletionTimestamp, the
// Tunnel still names it as its verified UID-bound owner, no drain is pending,
// and the Tunnel is managed and verified. The Tunnel object CAS covers the
// Tunnel revision; the Gateway is a separate object, so a bounded cross-object
// race remains — the Gateway watch requeues a correcting pass.
func (r *GatewayReconciler) gatewayTunnelConditionGuard(ctx context.Context, gateway *ir.Gateway, observed *v1alpha1.CloudflareTunnel) func(*v1alpha1.CloudflareTunnel) error {
	return func(live *v1alpha1.CloudflareTunnel) error {
		if gateway == nil || gateway.UID == "" || live == nil {
			return fmt.Errorf("%w: gateway Tunnel writer requires non-empty Gateway UID and Tunnel", errTunnelConditionPrecondition)
		}
		reader := r.directReader()
		var currentGateway gatewayv1.Gateway
		if err := reader.Get(ctx, gateway.Key, &currentGateway); err != nil {
			if apierrors.IsNotFound(err) {
				return fmt.Errorf("%w: revalidate Gateway %s before Tunnel conditions write: %w", errTunnelConditionPrecondition, gateway.Key, err)
			}
			return fmt.Errorf("revalidate Gateway %s before Tunnel conditions write: %w", gateway.Key, err)
		}
		if currentGateway.UID != gateway.UID || !currentGateway.DeletionTimestamp.IsZero() {
			return fmt.Errorf("%w: gateway %s UID %s is no longer the live writer", errTunnelConditionPrecondition, gateway.Key, gateway.UID)
		}
		if gateway.Generation > 0 && currentGateway.Generation != gateway.Generation {
			return fmt.Errorf("gateway %s generation changed (%d -> %d): %w", gateway.Key, gateway.Generation, currentGateway.Generation, errGatewayGenerationSuperseded)
		}
		if err := validateTunnelProjectionBaseline(observed, live); err != nil {
			return err
		}
		if observed != nil &&
			(live.Status.TunnelID != observed.Status.TunnelID ||
				live.Status.AccountID != observed.Status.AccountID ||
				live.Status.GatewayUID != observed.Status.GatewayUID ||
				localRefName(live.Status.GatewayRef) != localRefName(observed.Status.GatewayRef)) {
			return fmt.Errorf("%w: CloudflareTunnel %s/%s remote or owner identity changed since this pass observed it", errTunnelConditionPrecondition, live.Namespace, live.Name)
		}
		selected, _, waitingForDrain, err := selectLiveTunnelGateway(ctx, reader, live)
		if err != nil {
			return err
		}
		if waitingForDrain || !sameGatewayIdentity(&currentGateway, selected) || !tunnelGatewayStatusIdentityMatches(live, &currentGateway) {
			return fmt.Errorf("%w: gateway %s UID %s does not hold the current UID-bound Tunnel ownership", errTunnelConditionPrecondition, gateway.Key, gateway.UID)
		}
		if live.Spec.ManagementPolicy == v1alpha1.ManagementPolicyObserveOnly ||
			live.Status.DeletedAt != nil ||
			!live.Status.OwnershipVerified ||
			live.Status.TunnelID == "" ||
			live.Status.ConnectorTokenSecretRef == nil {
			return fmt.Errorf("%w: CloudflareTunnel %s/%s is not verified for managed Gateway writes", errTunnelConditionPrecondition, live.Namespace, live.Name)
		}
		return nil
	}
}

// gatewayPromotionGuard returns the Tier-2 evidence check for a
// ConfigApplied=True commit, evaluated against the fresh live Tunnel on every
// commit attempt. The three domains are judged in their own units: the exact
// compiled xDS snapshot identity must be ACKed, the live configVersion must
// still record this pass's desired version/hash and observed remote version,
// and — when requireGate is set — cloudflared Pod versions must still hold.
// DNS readiness is independent of this applied-configuration checkpoint. The xDS string
// identity and the Cloudflare int64 version are never equated.
func (r *GatewayReconciler) gatewayPromotionGuard(
	ctx context.Context,
	gateway *ir.Gateway,
	result cloudflareConfigResult,
	snapshotVersion string,
	requireGate bool,
) func(*v1alpha1.CloudflareTunnel) error {
	return r.gatewayPromotionGuardValidated(ctx, gateway, result, snapshotVersion, requireGate, nil)
}

func (r *GatewayReconciler) gatewayPromotionGuardValidated(
	ctx context.Context,
	gateway *ir.Gateway,
	result cloudflareConfigResult,
	snapshotVersion string,
	requireGate bool,
	classGuard func() error,
) func(*v1alpha1.CloudflareTunnel) error {
	return func(live *v1alpha1.CloudflareTunnel) error {
		if classGuard != nil {
			if err := classGuard(); err != nil {
				return err
			}
		}
		if live.Status.ConfigVersion.Desired != result.version ||
			live.Status.ConfigVersion.DesiredHash != result.hash ||
			live.Status.ConfigVersion.Remote != result.remoteVersion {
			return fmt.Errorf("live CloudflareTunnel %s/%s configVersion no longer records this pass's desired state", live.Namespace, live.Name)
		}
		nodeIDs, err := activeDataplaneEnvoyNodeIDsWithReader(ctx, r.directReader(), gateway, !requireGate)
		if err != nil {
			return fmt.Errorf("%w: %v", errTunnelGateObservation, err)
		}
		if (requireGate || len(nodeIDs) > 0) && !r.Snapshots.IsACKedForNodes(gateway.Key.String(), snapshotVersion, nodeIDs) {
			return fmt.Errorf("%w: compiled xDS snapshot %s is not ACKed", errTunnelConvergenceLost, snapshotVersion)
		}
		if requireGate {
			ready, lagging, _, err := r.cloudflareConvergedWithReader(ctx, r.directReader(), gateway, live, fmt.Sprint(result.version), snapshotVersion)
			if err != nil {
				return fmt.Errorf("%w: %v", errTunnelGateObservation, err)
			}
			if !ready {
				return fmt.Errorf("%w: Cloudflare programming gate no longer holds: %s", errTunnelConvergenceLost, strings.Join(lagging, ", "))
			}
		}
		if classGuard != nil {
			if err := classGuard(); err != nil {
				return err
			}
		}
		return nil
	}
}

func isLiveTerminatingDataplanePod(pod *corev1.Pod) bool {
	return !pod.DeletionTimestamp.IsZero() &&
		pod.Status.Phase != corev1.PodSucceeded &&
		pod.Status.Phase != corev1.PodFailed
}

func isActiveDataplanePod(pod *corev1.Pod, skipUnscheduledPending bool) bool {
	if !pod.DeletionTimestamp.IsZero() || pod.Status.Phase == corev1.PodSucceeded || pod.Status.Phase == corev1.PodFailed {
		return false
	}
	if skipUnscheduledPending && pod.Status.Phase == corev1.PodPending && pod.Status.PodIP == "" {
		return false
	}
	return true
}

func listDataplanePodsWithReader(ctx context.Context, reader client.Reader, gateway *ir.Gateway) ([]corev1.Pod, error) {
	var pods corev1.PodList
	if err := reader.List(ctx, &pods, client.InNamespace(gateway.Key.Namespace), client.MatchingLabels{dataplane.StandardGatewayLabelKey: dataplane.StandardGatewayLabelValue(gateway.Key.Name)}); err != nil {
		return nil, fmt.Errorf("list dataplane Pods: %w", err)
	}
	return pods.Items, nil
}

func (r *GatewayReconciler) dataplaneEnvoyAndTerminatingPods(ctx context.Context, gateway *ir.Gateway) ([]string, []string, error) {
	podItems, err := listDataplanePodsWithReader(ctx, r.directReader(), gateway)
	if err != nil {
		return nil, nil, err
	}
	nodeIDs := make([]string, 0, len(podItems))
	var terminating []string
	for index := range podItems {
		pod := &podItems[index]
		if !isActiveDataplanePod(pod, false) {
			if isLiveTerminatingDataplanePod(pod) {
				terminating = append(terminating, pod.Name)
			}
			continue
		}
		nodeIDs = append(nodeIDs, dataplane.EnvoyNodeID(pod.Namespace, gateway.Key.Name, string(pod.UID)))
	}
	sort.Strings(nodeIDs)
	sort.Strings(terminating)
	return nodeIDs, terminating, nil
}

func (r *GatewayReconciler) activeDataplaneEnvoyNodeIDs(ctx context.Context, gateway *ir.Gateway, skipUnscheduledPending bool) ([]string, error) {
	return activeDataplaneEnvoyNodeIDsWithReader(ctx, r.Client, gateway, skipUnscheduledPending)
}

func activeDataplaneEnvoyNodeIDsWithReader(ctx context.Context, reader client.Reader, gateway *ir.Gateway, skipUnscheduledPending bool) ([]string, error) {
	podItems, err := listDataplanePodsWithReader(ctx, reader, gateway)
	if err != nil {
		return nil, err
	}
	nodeIDs := make([]string, 0, len(podItems))
	for index := range podItems {
		pod := &podItems[index]
		if !isActiveDataplanePod(pod, skipUnscheduledPending) {
			continue
		}
		nodeIDs = append(nodeIDs, dataplane.EnvoyNodeID(pod.Namespace, gateway.Key.Name, string(pod.UID)))
	}
	sort.Strings(nodeIDs)
	return nodeIDs, nil
}

func buildTunnelGatewayDataStatusMap(
	config v1alpha1.CloudflareTunnelConfigVersion,
	hostnames []v1alpha1.CloudflareTunnelHostnameStatus,
	listeners []v1alpha1.CloudflareTunnelListenerStatus,
	legacyCarveOuts []v1alpha1.CloudflareTunnelLegacyCarveOutStatus,
) (map[string]any, error) {
	statusValue := v1alpha1.CloudflareTunnelStatus{
		ConfigVersion:   config,
		Hostnames:       hostnames,
		Listeners:       listeners,
		LegacyCarveOuts: legacyCarveOuts,
	}
	statusMap, err := runtime.DefaultUnstructuredConverter.ToUnstructured(&statusValue)
	if err != nil {
		return nil, fmt.Errorf("convert Gateway-owned CloudflareTunnel status: %w", err)
	}
	// Force empty lists into the apply document so removing the last hostname,
	// listener, or legacy carve-out releases stale status instead of omitting the field.
	if len(hostnames) == 0 {
		statusMap["hostnames"] = []any{}
	}
	if len(listeners) == 0 {
		statusMap["listeners"] = []any{}
	}
	if len(legacyCarveOuts) == 0 {
		statusMap["legacyCarveOuts"] = []any{}
	}
	return statusMap, nil
}

// patchTunnelGatewayData applies the Gateway-owned data fields
// (configVersion, hostnames, listeners, legacyCarveOuts) under the flareway-gateway manager.
// The document deliberately omits status.conditions: they are owned by the
// shared flareway-tunnel-status manager, and every call site must run the
// conditions stage first so legacy ownership has migrated before this apply —
// otherwise the apply would delete old-manager condition entries.
func (r *GatewayReconciler) patchTunnelGatewayData(
	ctx context.Context,
	gateway *ir.Gateway,
	tunnel *v1alpha1.CloudflareTunnel,
	config v1alpha1.CloudflareTunnelConfigVersion,
	hostnames []v1alpha1.CloudflareTunnelHostnameStatus,
	listeners []v1alpha1.CloudflareTunnelListenerStatus,
	legacyCarveOuts []v1alpha1.CloudflareTunnelLegacyCarveOutStatus,
) error {
	return r.patchTunnelGatewayDataValidated(ctx, gateway, tunnel, config, hostnames, listeners, legacyCarveOuts)
}

func (r *GatewayReconciler) patchTunnelGatewayDataValidated(
	ctx context.Context,
	gateway *ir.Gateway,
	tunnel *v1alpha1.CloudflareTunnel,
	config v1alpha1.CloudflareTunnelConfigVersion,
	hostnames []v1alpha1.CloudflareTunnelHostnameStatus,
	listeners []v1alpha1.CloudflareTunnelListenerStatus,
	legacyCarveOuts []v1alpha1.CloudflareTunnelLegacyCarveOutStatus,
	extraValidates ...func(*v1alpha1.CloudflareTunnel) error,
) error {
	if tunnelConfigurationMode(tunnel) != v1alpha1.CloudflareTunnelConfigurationModeGateway {
		return errors.New("the Gateway reconciler cannot own Direct-mode CloudflareTunnel status")
	}
	statusMap, err := buildTunnelGatewayDataStatusMap(config, hostnames, listeners, legacyCarveOuts)
	if err != nil {
		return err
	}
	key := client.ObjectKeyFromObject(tunnel)
	validate := r.gatewayTunnelConditionGuard(ctx, gateway, tunnel)
	var lastErr error
	for range tunnelConditionMaxAttempts {
		// Every attempt re-reads the live object through the direct reader and
		// re-runs the shared identity check plus the writer provenance guard
		// before pinning the apply to that revision — a UID replacement or a
		// generation/mode transition between the caller's snapshot and this
		// write must never receive this pass's data.
		var live v1alpha1.CloudflareTunnel
		if err := r.directReader().Get(ctx, key, &live); err != nil {
			return fmt.Errorf("read live CloudflareTunnel %s for Gateway data: %w", key, err)
		}
		if err := tunnelConditionIdentityCheck(tunnel, &live); err != nil {
			return err
		}
		if err := validate(&live); err != nil {
			return err
		}
		for _, extra := range extraValidates {
			if extra == nil {
				continue
			}
			if err := extra(&live); err != nil {
				return err
			}
		}
		if tunnelGatewayDataUnchangedWithMap(&live, statusMap, config, hostnames, listeners, legacyCarveOuts) {
			if tunnel != nil {
				tunnel.Status.ConfigVersion = config
				tunnel.Status.Hostnames = hostnames
				tunnel.Status.Listeners = listeners
				tunnel.Status.LegacyCarveOuts = legacyCarveOuts
			}
			return nil
		}
		apply := &unstructured.Unstructured{Object: map[string]any{"status": statusMap}}
		apply.SetAPIVersion(v1alpha1.GroupVersion.String())
		apply.SetKind("CloudflareTunnel")
		apply.SetName(live.Name)
		apply.SetNamespace(live.Namespace)
		apply.SetResourceVersion(live.ResourceVersion)
		err = r.Status().Apply(ctx, client.ApplyConfigurationFromUnstructured(apply), client.FieldOwner(gatewayFieldManager), client.ForceOwnership)
		if err == nil {
			if tunnel != nil {
				tunnel.Status.ConfigVersion = config
				tunnel.Status.Hostnames = hostnames
				tunnel.Status.Listeners = listeners
				tunnel.Status.LegacyCarveOuts = legacyCarveOuts
			}
			return nil
		}
		if !apierrors.IsConflict(err) {
			return fmt.Errorf("apply Gateway-owned CloudflareTunnel status: %w", err)
		}
		lastErr = err
	}
	return fmt.Errorf("apply Gateway-owned CloudflareTunnel %s status: conflict after %d attempts: %w", key, tunnelConditionMaxAttempts, lastErr)
}

func tunnelGatewayDataUnchanged(
	live *v1alpha1.CloudflareTunnel,
	config v1alpha1.CloudflareTunnelConfigVersion,
	hostnames []v1alpha1.CloudflareTunnelHostnameStatus,
	listeners []v1alpha1.CloudflareTunnelListenerStatus,
) bool {
	statusMap, err := buildTunnelGatewayDataStatusMap(config, hostnames, listeners, nil)
	if err != nil {
		return false
	}
	return tunnelGatewayDataUnchangedWithMap(live, statusMap, config, hostnames, listeners, nil)
}

func tunnelGatewayDataUnchangedWithMap(
	live *v1alpha1.CloudflareTunnel,
	statusMap map[string]any,
	config v1alpha1.CloudflareTunnelConfigVersion,
	hostnames []v1alpha1.CloudflareTunnelHostnameStatus,
	listeners []v1alpha1.CloudflareTunnelListenerStatus,
	legacyCarveOuts []v1alpha1.CloudflareTunnelLegacyCarveOutStatus,
) bool {
	if live == nil {
		return false
	}
	if !tunnelConfigVersionEqual(live.Status.ConfigVersion, config) {
		return false
	}
	if len(live.Status.Hostnames) != len(hostnames) || (len(hostnames) > 0 && !apiequality.Semantic.DeepEqual(live.Status.Hostnames, hostnames)) {
		return false
	}
	if len(live.Status.Listeners) != len(listeners) || (len(listeners) > 0 && !apiequality.Semantic.DeepEqual(live.Status.Listeners, listeners)) {
		return false
	}
	if len(live.Status.LegacyCarveOuts) != len(legacyCarveOuts) || (len(legacyCarveOuts) > 0 && !apiequality.Semantic.DeepEqual(live.Status.LegacyCarveOuts, legacyCarveOuts)) {
		return false
	}
	return gatewayDataOwnershipPresent(live, statusMap)
}

var tunnelDataListMapKeys = map[string][]string{
	"hostnames":         {"hostname", "protectionDomain", "accessApplication"},
	"listeners":         {"name"},
	"protectionDomains": {"name"},
	"legacyCarveOuts":   {"listener", "hostname"},
}

func gatewayDataOwnershipPresent(live *v1alpha1.CloudflareTunnel, statusMap map[string]any) bool {
	hasCleanApply := false
	for _, mf := range live.ManagedFields {
		// Only status Apply entries matter: SSA Apply cannot shed fields held in
		// a separate Status().Update entry and cannot derive data ownership from
		// Update; ADR 0004 allows a lingering Update co-owner once shared
		// condition ownership is established.
		if mf.Manager != gatewayFieldManager || mf.Subresource != "status" || mf.Operation != metav1.ManagedFieldsOperationApply || mf.FieldsV1 == nil {
			continue
		}
		var fields map[string]any
		if err := json.Unmarshal(mf.FieldsV1.GetRawBytes(), &fields); err != nil {
			continue
		}
		statusFields, _ := fields["f:status"].(map[string]any)
		if statusFields == nil {
			continue
		}
		// Shed legacy Apply co-ownership of status.conditions per ADR 0004 before skipping.
		if _, hasConditions := statusFields["f:conditions"]; hasConditions {
			return false
		}
		if fieldsV1CoversMap(statusFields, statusMap) {
			hasCleanApply = true
		}
	}
	return hasCleanApply
}

func fieldsV1CoversMap(owned map[string]any, desired map[string]any) bool {
	for fieldName, desiredVal := range desired {
		switch typed := desiredVal.(type) {
		case map[string]any:
			if len(typed) == 0 {
				continue
			}
			ownedChild, ok := owned["f:"+fieldName].(map[string]any)
			if !ok || !fieldsV1CoversMap(ownedChild, typed) {
				return false
			}
		case []any:
			if len(typed) == 0 {
				// Real kube-apiserver omits empty associative lists from FieldsV1;
				// live emptiness was already checked by tunnelGatewayDataUnchangedWithMap.
				continue
			}
			ownedList, ok := owned["f:"+fieldName].(map[string]any)
			if !ok {
				return false
			}
			keyFields := tunnelDataListMapKeys[fieldName]
			if len(keyFields) == 0 {
				return false
			}
			for _, elemRaw := range typed {
				elem, ok := elemRaw.(map[string]any)
				if !ok {
					return false
				}
				ownedItem, ok := fieldsV1FindKeyedItem(ownedList, elem, keyFields)
				if !ok || !fieldsV1CoversMap(ownedItem, elem) {
					return false
				}
			}
		default:
			if _, ok := owned["f:"+fieldName]; !ok {
				return false
			}
		}
	}
	return true
}

func fieldsV1FindKeyedItem(ownedList map[string]any, elem map[string]any, keyFields []string) (map[string]any, bool) {
	for mfKey, mfVal := range ownedList {
		if !strings.HasPrefix(mfKey, "k:") {
			continue
		}
		var parsed map[string]any
		if err := json.Unmarshal([]byte(strings.TrimPrefix(mfKey, "k:")), &parsed); err != nil {
			continue
		}
		if len(parsed) != len(keyFields) {
			continue
		}
		matched := true
		for _, kf := range keyFields {
			pStr, pOK := parsed[kf].(string)
			eStr, eOK := elem[kf].(string)
			if !pOK || !eOK || pStr != eStr {
				matched = false
				break
			}
		}
		if !matched {
			continue
		}
		item, ok := mfVal.(map[string]any)
		return item, ok
	}
	return nil, false
}

func tunnelConfigVersionEqual(a, b v1alpha1.CloudflareTunnelConfigVersion) bool {
	return a.Desired == b.Desired &&
		a.DesiredHash == b.DesiredHash &&
		a.Applied == b.Applied &&
		a.Remote == b.Remote &&
		metaTimeSecondEqual(a.CreatedAt, b.CreatedAt) &&
		metaTimeSecondEqual(a.AppliedAt, b.AppliedAt)
}

func metaTimeSecondEqual(a, b *metav1.Time) bool {
	if a == nil || b == nil {
		return a == b
	}
	return a.Truncate(time.Second).Equal(b.Truncate(time.Second))
}

// gatewayTunnelCondition stamps an authored condition with the caller's clock.
// The shared conditions transaction compares against the live entry and keeps
// its lastTransitionTime when the status is unchanged, so this function must
// not inherit timestamps from the caller's pre-pass snapshot — that is what
// made recovered True values regress in time.
func gatewayTunnelCondition(tunnel *v1alpha1.CloudflareTunnel, conditionType string, status metav1.ConditionStatus, reason, message string, now metav1.Time) metav1.Condition {
	return metav1.Condition{Type: conditionType, Status: status, Reason: reason, Message: message, ObservedGeneration: tunnel.Generation, LastTransitionTime: now}
}

func (r *GatewayReconciler) gatewayNow() time.Time {
	if r.Now != nil {
		return r.Now()
	}
	return time.Now()
}

func (r *GatewayReconciler) setCloudflareProgrammedStatus(status *gatewayv1.GatewayStatus, gateway *gatewayv1.Gateway, programmed bool, message string, listenerReady map[string]bool) {
	now := metav1.Now()
	if r.Now != nil {
		now = metav1.NewTime(r.Now())
	}
	conditionStatus := metav1.ConditionFalse
	reason := string(gatewayv1.GatewayReasonPending)
	if programmed {
		conditionStatus = metav1.ConditionTrue
		reason = string(gatewayv1.GatewayReasonProgrammed)
	}
	meta.SetStatusCondition(&status.Conditions, metav1.Condition{Type: string(gatewayv1.GatewayConditionProgrammed), Status: conditionStatus, Reason: reason, Message: message, ObservedGeneration: gateway.Generation, LastTransitionTime: now})
	for index := range status.Listeners {
		listener := &status.Listeners[index]
		accepted := meta.FindStatusCondition(listener.Conditions, string(gatewayv1.ListenerConditionAccepted))
		listenerStatus := conditionStatus
		listenerReason := reason
		listenerMessage := message
		switch {
		case accepted != nil && accepted.Status == metav1.ConditionFalse:
			listenerStatus = metav1.ConditionFalse
			listenerReason = string(gatewayv1.ListenerReasonInvalid)
			listenerMessage = "Listener configuration is invalid"
		case listenerReady != nil && listenerReady[string(listener.Name)] || listenerReady == nil && programmed:
			listenerStatus = metav1.ConditionTrue
			listenerReason = string(gatewayv1.ListenerReasonProgrammed)
			listenerMessage = "Listener configuration is acknowledged, active, and DNS is ready"
		default:
			listenerStatus = metav1.ConditionFalse
			listenerReason = string(gatewayv1.ListenerReasonPending)
		}
		meta.SetStatusCondition(&listener.Conditions, metav1.Condition{Type: string(gatewayv1.ListenerConditionProgrammed), Status: listenerStatus, Reason: listenerReason, Message: listenerMessage, ObservedGeneration: gateway.Generation, LastTransitionTime: now})
	}
}

func (r *GatewayReconciler) setCloudflareDNSProgrammedStatus(status *gatewayv1.GatewayStatus, gateway *gatewayv1.Gateway, compiled *ir.Gateway, tunnel *v1alpha1.CloudflareTunnel, converged bool, message string, privateState privatePrerequisiteResult) {
	readiness := cloudflareListenerReadiness(compiled, tunnel, converged)
	for listener := range privateState.Listeners {
		readiness[listener] = false
	}
	accessPending, _ := blockedAccessListeners(compiled)
	for listener := range accessPending {
		readiness[listener] = false
	}
	allProgrammed := converged && privateState.Pending == "" && len(accessPending) == 0 &&
		(tunnel.Spec.DNS.Mode == v1alpha1.DNSModeExternal || publicDNSReady(compiled, tunnel))
	r.setCloudflareProgrammedStatus(status, gateway, allProgrammed, message, readiness)
	if !converged {
		return
	}
	compiledListeners := make(map[string]ir.Listener, len(compiled.Listeners))
	for _, compiledListener := range compiled.Listeners {
		compiledListeners[compiledListener.Name] = compiledListener
	}
	for index := range status.Listeners {
		listener := &status.Listeners[index]
		condition := meta.FindStatusCondition(listener.Conditions, string(gatewayv1.ListenerConditionProgrammed))
		if condition == nil || condition.Reason == string(gatewayv1.ListenerReasonInvalid) {
			continue
		}
		compiledListener, hasCompiled := compiledListeners[string(listener.Name)]
		if condition.Status == metav1.ConditionTrue {
			if hasCompiled && compiledListener.Exposure == ir.ExposurePrivate {
				condition.Message = "Listener configuration is acknowledged and active"
			}
			continue
		}
		if pending := privateState.Listeners[string(listener.Name)]; pending != "" {
			condition.Message = pending
			continue
		}
		if tunnel.Spec.DNS.Mode != v1alpha1.DNSModeExternal && hasCompiled && compiledListener.Exposure == ir.ExposurePublic {
			desiredHost, hostOK := normalizeManagedDNSHostname(compiledListener.Hostname)
			if !hostOK || !managedDNSReadiness(tunnel.Status.DNSRecords)[desiredHost] {
				condition.Message = "Waiting for the listener's managed DNS record"
				for _, record := range tunnel.Status.DNSRecords {
					recordHost, ok := normalizeManagedDNSHostname(record.Hostname)
					if ok && recordHost == desiredHost && record.State == dnsRecordStateConflict {
						condition.Reason = "DNSConflict"
						condition.Message = "The listener's managed DNS record conflicts with a foreign record"
						break
					}
				}
				continue
			}
		}
		if accessMsg := accessPending[string(listener.Name)]; accessMsg != "" {
			condition.Message = accessMsg
		}
	}
}

func shouldScaleDownTunnel(tunnel *v1alpha1.CloudflareTunnel) bool {
	if tunnel.DeletionTimestamp.IsZero() || tunnel.Annotations[v1alpha1.CloudflareTunnelTeardownAnnotation] != "true" || len(tunnel.Status.DNSRecords) != 0 {
		return false
	}
	for _, hostname := range tunnel.Status.Hostnames {
		if hostname.Guard != v1alpha1.HostnameGuardBlocked {
			return false
		}
	}
	return true
}

func scaleDesiredDeploymentToZero(objects []client.Object) {
	for _, object := range objects {
		if deployment, ok := object.(*appsv1.Deployment); ok {
			zero := int32(0)
			deployment.Spec.Replicas = &zero
		}
	}
}

func (r *GatewayReconciler) mapTunnelToGateways(ctx context.Context, object client.Object) []reconcile.Request {
	if object == nil || object.GetNamespace() == "" || object.GetName() == "" {
		return nil
	}
	tunnelKey := client.ObjectKeyFromObject(object)
	var gateways gatewayv1.GatewayList
	if err := r.List(ctx, &gateways, client.InNamespace(tunnelKey.Namespace)); err != nil {
		ctrl.LoggerFrom(ctx).Error(err, "Unable to list Gateways for CloudflareTunnel", "tunnel", tunnelKey)
		return nil
	}
	requests := make([]reconcile.Request, 0)
	for index := range gateways.Items {
		name, _, supported := referencedTunnelName(&gateways.Items[index])
		if supported && (name == tunnelKey.Name || (name == "" && gateways.Items[index].Name == tunnelKey.Name)) {
			requests = append(requests, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(&gateways.Items[index])})
		}
	}
	return deduplicateRequests(requests)
}

// mapAccountToGateways enqueues every Gateway whose referenced CloudflareTunnel
// uses the changed CloudflareAccount so a recreated account revives Gateways
// that stopped polling while the account was absent.
func (r *GatewayReconciler) mapAccountToGateways(ctx context.Context, object client.Object) []reconcile.Request {
	var tunnels v1alpha1.CloudflareTunnelList
	if err := r.List(ctx, &tunnels); err != nil {
		ctrl.LoggerFrom(ctx).Error(err, "Unable to list CloudflareTunnels for CloudflareAccount", "account", client.ObjectKeyFromObject(object))
		return nil
	}
	requests := make([]reconcile.Request, 0)
	for index := range tunnels.Items {
		if tunnels.Items[index].Spec.AccountRef.Name != object.GetName() {
			continue
		}
		requests = append(requests, r.mapTunnelToGateways(ctx, &tunnels.Items[index])...)
	}
	return deduplicateRequests(requests)
}

func (r *GatewayReconciler) mapPodToGateway(_ context.Context, object client.Object) []reconcile.Request {
	if managed := object.GetAnnotations()[dataplane.ManagedByLabelKey]; managed != "" {
		if namespace, name, ok := strings.Cut(managed, "/"); ok && namespace == object.GetNamespace() && name != "" {
			return []reconcile.Request{{NamespacedName: types.NamespacedName{Namespace: namespace, Name: name}}}
		}
	}
	name := object.GetLabels()[dataplane.StandardGatewayLabelKey]
	if name == "" {
		return nil
	}
	return []reconcile.Request{{NamespacedName: types.NamespacedName{Namespace: object.GetNamespace(), Name: name}}}
}

func hasShadowOnlyDomains(gateway *ir.Gateway) bool {
	if gateway == nil {
		return false
	}
	for _, domain := range gateway.Domains {
		if domain.ShadowOnly {
			return true
		}
	}
	return false
}

type shadowDataplaneWaitError struct {
	message string
}

func (e *shadowDataplaneWaitError) Error() string {
	return e.message
}

func hasBlockedAccessDomain(gateway *ir.Gateway) bool {
	if gateway == nil {
		return false
	}
	for _, domain := range gateway.Domains {
		if !domain.ShadowOnly && domain.Guard == ir.GuardBlocked {
			return true
		}
	}
	return false
}

func hasWithdrawnServedTargets(compiled *ir.Gateway, tunnel *v1alpha1.CloudflareTunnel) bool {
	if tunnel == nil {
		return false
	}
	type hostDomainKey struct {
		hostname         string
		protectionDomain string
	}
	liveHosts := make(map[hostDomainKey]struct{})
	liveListenerDomains := make(map[string]map[string]struct{})
	if compiled != nil {
		for _, domain := range compiled.Domains {
			pds := liveListenerDomains[domain.ListenerName]
			if pds == nil {
				pds = make(map[string]struct{})
				liveListenerDomains[domain.ListenerName] = pds
			}
			pds[domain.Name] = struct{}{}
			if domain.LegacyProtectionDomain != "" {
				pds[domain.LegacyProtectionDomain] = struct{}{}
			}
			for _, host := range domain.VirtualHosts {
				h := strings.ToLower(strings.TrimSpace(host.Hostname))
				if h == "" || h == "*" {
					continue
				}
				liveHosts[hostDomainKey{hostname: h, protectionDomain: domain.Name}] = struct{}{}
				if domain.LegacyProtectionDomain != "" {
					liveHosts[hostDomainKey{hostname: h, protectionDomain: domain.LegacyProtectionDomain}] = struct{}{}
				}
			}
		}
	}
	for _, hs := range tunnel.Status.Hostnames {
		if hs.Guard == v1alpha1.HostnameGuardBlocked {
			continue
		}
		h := strings.ToLower(strings.TrimSpace(hs.Hostname))
		if h == "" {
			continue
		}
		if _, ok := liveHosts[hostDomainKey{hostname: h, protectionDomain: hs.ProtectionDomain}]; !ok {
			return true
		}
	}
	for _, ls := range tunnel.Status.Listeners {
		pds, ok := liveListenerDomains[string(ls.Name)]
		if !ok {
			return true
		}
		for _, pd := range ls.ProtectionDomains {
			if _, ok := pds[pd.Name]; !ok {
				return true
			}
		}
	}
	return false
}

// snapshotForwardingTargetKeys extracts a multiset of canonical keys for every
// VirtualHost containing at least one forwarding route action (Route_Route) in
// an xDS snapshot. Each key hashes:
//  1. the owning Envoy Listener's canonical physical socket (address + port,
//     falling back to pipe path or listener name),
//  2. the sorted VirtualHost domains,
//  3. the ordered route-precedence prefix through the last forwarding route
//     (including preceding Redirect and DirectResponse rules), and
//  4. all overlapping/higher-precedence sibling VirtualHosts sharing that same
//     physical socket (across all FilterChains and RouteConfigurations,
//     including redirect-only, direct-response, local-only, and Access-blocked
//     hosts).
//
// Binding each key to its physical Listener socket keeps unrelated overflow
// listeners on separate ports independent while catching moved/withdrawn
// listener sockets, exact-over-wildcard shadowing, and same-VirtualHost
// precedence withdrawals during capacity errors.
func listenerSocketScope(listener *listenerv3.Listener) string {
	if listener == nil {
		return ""
	}
	if sa := listener.GetAddress().GetSocketAddress(); sa != nil {
		if port := sa.GetPortValue(); port != 0 || sa.GetNamedPort() == "" {
			return "sock:" + net.JoinHostPort(sa.GetAddress(), strconv.FormatUint(uint64(port), 10))
		}
		return "sock:" + net.JoinHostPort(sa.GetAddress(), sa.GetNamedPort())
	}
	if pipe := listener.GetAddress().GetPipe(); pipe != nil && pipe.GetPath() != "" {
		return "pipe:" + pipe.GetPath()
	}
	return "listener:" + listener.GetName()
}

func snapshotForwardingTargetKeys(snapshot *cachev3.Snapshot) map[string]int {
	if snapshot == nil {
		return nil
	}
	routesByName := snapshot.GetResources(resourcev3.RouteType)
	if len(routesByName) == 0 {
		return nil
	}

	canonicalMarshal := proto.MarshalOptions{Deterministic: true}
	var lenBuf [8]byte

	hashRoutes := func(routes []*routev3.Route, vhName string) (string, bool) {
		hasher := sha256.New()
		syntheticSuffix := "-not-found"
		syntheticName := ""
		if vhName != "" {
			syntheticName = vhName + syntheticSuffix
		}
		for _, route := range routes {
			if route == nil {
				continue
			}
			target := route
			if syntheticName != "" && route.GetName() == syntheticName {
				clone := proto.Clone(route).(*routev3.Route)
				clone.Name = syntheticSuffix
				target = clone
			}
			raw, err := canonicalMarshal.Marshal(target)
			if err != nil {
				return "", false
			}
			binary.BigEndian.PutUint64(lenBuf[:], uint64(len(raw)))
			_, _ = hasher.Write(lenBuf[:])
			_, _ = hasher.Write(raw)
		}
		return hex.EncodeToString(hasher.Sum(nil)), true
	}

	type vhEntry struct {
		scope            string
		rcName           string
		vhIdx            int
		domains          []string
		domainKey        string
		prefixDigest     string
		fullRoutesDigest string
		lastFwdIdx       int
	}

	// Map RouteConfigurations to their owning Envoy Listener physical socket so
	// filter chains sharing one socket evaluate cross-VirtualHost shadowing
	// together, while moving or withdrawing a physical listener socket changes
	// the emitted key and RouteConfigurations on separate sockets stay isolated.
	rcScope := make(map[string]string, len(routesByName))
	for _, res := range snapshot.GetResources(resourcev3.ListenerType) {
		listener, ok := res.(*listenerv3.Listener)
		if !ok || listener == nil {
			continue
		}
		scope := listenerSocketScope(listener)
		if scope == "" {
			continue
		}
		chains := append([]*listenerv3.FilterChain(nil), listener.GetFilterChains()...)
		if listener.GetDefaultFilterChain() != nil {
			chains = append(chains, listener.GetDefaultFilterChain())
		}
		for _, chain := range chains {
			if chain == nil {
				continue
			}
			for _, filter := range chain.GetFilters() {
				if filter == nil || filter.GetTypedConfig() == nil {
					continue
				}
				var hcm hcmv3.HttpConnectionManager
				if err := filter.GetTypedConfig().UnmarshalTo(&hcm); err != nil {
					continue
				}
				if rds := hcm.GetRds(); rds != nil && rds.GetRouteConfigName() != "" {
					rcName := rds.GetRouteConfigName()
					if cur, exists := rcScope[rcName]; !exists || scope < cur {
						rcScope[rcName] = scope
					}
				}
			}
		}
	}

	entriesByScope := make(map[string][]vhEntry)
	for rcName, res := range routesByName {
		rc, ok := res.(*routev3.RouteConfiguration)
		if !ok || rc == nil {
			continue
		}
		scope := rcScope[rcName]
		if scope == "" {
			scope = "route:" + rcName
		}
		for vhIdx, vh := range rc.GetVirtualHosts() {
			if vh == nil {
				continue
			}
			domains := make([]string, 0, len(vh.GetDomains()))
			for _, d := range vh.GetDomains() {
				norm := strings.ToLower(strings.TrimSpace(d))
				if norm != "" {
					domains = append(domains, norm)
				}
			}
			sort.Strings(domains)
			domainKey := strings.Join(domains, ",")

			routes := vh.GetRoutes()
			lastFwdIdx := -1
			for idx, route := range routes {
				if route != nil && route.GetRoute() != nil {
					lastFwdIdx = idx
				}
			}
			fullDigest, ok := hashRoutes(routes, vh.GetName())
			if !ok {
				continue
			}
			prefixDigest := ""
			if lastFwdIdx >= 0 {
				var prefixOK bool
				prefixDigest, prefixOK = hashRoutes(routes[:lastFwdIdx+1], vh.GetName())
				if !prefixOK {
					continue
				}
			}
			entriesByScope[scope] = append(entriesByScope[scope], vhEntry{
				scope:            scope,
				rcName:           rcName,
				vhIdx:            vhIdx,
				domains:          domains,
				domainKey:        domainKey,
				prefixDigest:     prefixDigest,
				fullRoutesDigest: fullDigest,
				lastFwdIdx:       lastFwdIdx,
			})
		}
	}

	out := make(map[string]int)
	for _, entries := range entriesByScope {
		for i := range entries {
			fwd := &entries[i]
			if fwd.lastFwdIdx < 0 {
				continue
			}
			var shadowers []string
			for j := range entries {
				other := &entries[j]
				if other.rcName == fwd.rcName && other.vhIdx == fwd.vhIdx {
					continue
				}
				if virtualHostDomainsShadow(other.domains, fwd.domains) {
					shadowers = append(shadowers, other.domainKey+":"+other.fullRoutesDigest)
				}
			}
			sort.Strings(shadowers)
			key := fwd.scope + "|" + fwd.domainKey + "|" + fwd.prefixDigest + "|" + strings.Join(shadowers, ";")
			out[key]++
		}
	}
	return out
}

func virtualHostDomainsShadow(candidateDomains, servedDomains []string) bool {
	for _, served := range servedDomains {
		for _, cand := range candidateDomains {
			if domainCanShadow(cand, served) {
				return true
			}
		}
	}
	return false
}

func domainCanShadow(candidateDomain, servedDomain string) bool {
	if candidateDomain == "" || servedDomain == "" {
		return false
	}
	if servedDomain == "*" {
		return true
	}
	if candidateDomain == servedDomain {
		return true
	}
	if strings.HasPrefix(servedDomain, "*.") {
		suffix := strings.TrimPrefix(servedDomain, "*")
		if strings.HasSuffix(candidateDomain, suffix) && len(candidateDomain) > len(suffix) {
			return true
		}
	}
	return false
}

func buildDenyOnlyGateway(compiled *ir.Gateway) *ir.Gateway {
	deny := *compiled
	deny.Domains = append([]ir.ProtectionDomain(nil), compiled.Domains...)
	for index := range deny.Domains {
		domain := &deny.Domains[index]
		domain.Guard = ir.GuardBlocked
		domain.Protected = true
		domain.Access = nil
	}
	return &deny
}

func desiredCloudflareConfigHash(gateway *ir.Gateway) (string, error) {
	_, hash, err := cloudflaredconfig.Compile(gateway)
	if err != nil {
		return "", &cloudflaredConfigCompileError{err: err}
	}
	return hash, nil
}
