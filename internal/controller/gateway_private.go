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

package controller

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strings"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	apimeta "k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	v1alpha1 "github.com/isac322/flareway/api/v1alpha1"
	"github.com/isac322/flareway/internal/authz"
	flarecloudflare "github.com/isac322/flareway/internal/cloudflare"
	"github.com/isac322/flareway/internal/ir"
)

type privatePrerequisiteResult struct {
	Pending                    string
	Degraded                   bool
	Listeners                  map[string]string
	RouteMutated               bool
	DeviceSettingsFallbackUsed bool
	ObservedDeviceSettings     *v1alpha1.CloudflareObservedDeviceSettings
}

func pendingPrivatePrerequisites(gateway *ir.Gateway, message string) privatePrerequisiteResult {
	state := privatePrerequisiteResult{Pending: message, Listeners: make(map[string]string)}
	for _, listener := range gateway.Listeners {
		if listener.Exposure == ir.ExposurePrivate {
			state.Listeners[listener.Name] = message
		}
	}
	blockPrivateDomains(gateway)
	return state
}

func (r *GatewayReconciler) reconcilePrivatePrerequisites(
	ctx context.Context,
	gateway *ir.Gateway,
	tunnel *v1alpha1.CloudflareTunnel,
	account *v1alpha1.CloudflareAccount,
	inputs gatewayInputsView,
) (privatePrerequisiteResult, error) {
	hasPrivate := hasLivePrivateIRListener(gateway)
	if tunnel != nil && tunnel.Status.DeletedAt != nil {
		if hasPrivate {
			return pendingPrivatePrerequisites(gateway, "Private listeners are blocked while the remotely deleted CloudflareTunnel drains"), nil
		}
		return privatePrerequisiteResult{}, nil
	}
	state := privatePrerequisiteResult{Listeners: make(map[string]string)}
	if tunnel != nil && (!hasPrivate || account != nil) {
		if !tunnel.DeletionTimestamp.IsZero() && tunnel.Annotations[v1alpha1.CloudflareTunnelTeardownAnnotation] == "true" {
			if err := r.deletePlatformHostnameRoutes(ctx, gateway, tunnel, inputs.HostnameRoutes); err != nil {
				return privatePrerequisiteResult{}, err
			}
			return pendingPrivatePrerequisites(gateway, "Private listener teardown is removing platform HostnameRoutes"), nil
		}
		if changed, err := r.reconcileGeneratedHostnameRoutes(ctx, gateway, tunnel, account, inputs.HostnameRoutes); err != nil {
			return privatePrerequisiteResult{}, err
		} else if changed.Changed {
			state.RouteMutated = true
			state.Pending = "Private listener routes are converging after a block-first update"
			for listener := range changed.Listeners {
				state.Listeners[listener] = state.Pending
				blockPrivateListenerDomains(gateway, listener)
			}
		}
	}
	if !hasPrivate {
		return state, nil
	}
	if tunnel == nil || account == nil || tunnel.Spec.ManagementPolicy == v1alpha1.ManagementPolicyObserveOnly ||
		tunnel.Status.DeletedAt != nil || tunnel.Status.TunnelID == "" || !tunnel.Status.OwnershipVerified {
		return pendingPrivatePrerequisites(gateway, "Private listeners require an ownership-verified CloudflareTunnel and CloudflareAccount"), nil
	}

	settings, message, fallbackUsed, fromOutageCache, err := r.privateDeviceSettingsForTunnel(ctx, account, tunnel)
	if err != nil {
		return privatePrerequisiteResult{}, err
	}
	if fallbackUsed && !fromOutageCache && message == "" && account.Spec.AccountID != "" {
		state.ObservedDeviceSettings = &v1alpha1.CloudflareObservedDeviceSettings{
			AccountID:              account.Spec.AccountID,
			GatewayProxyEnabled:    settings.GatewayProxyEnabled,
			GatewayUDPProxyEnabled: settings.GatewayUDPProxyEnabled,
		}
	}
	if message != "" {
		res := pendingPrivatePrerequisites(gateway, message)
		res.DeviceSettingsFallbackUsed = fallbackUsed
		res.ObservedDeviceSettings = state.ObservedDeviceSettings
		res.RouteMutated = state.RouteMutated
		return res, nil
	}
	if !settings.GatewayProxyEnabled || !settings.GatewayUDPProxyEnabled {
		res := pendingPrivatePrerequisites(gateway, "Private listeners require DeviceSettings gatewayProxyEnabled and gatewayUdpProxyEnabled")
		res.DeviceSettingsFallbackUsed = fallbackUsed
		res.ObservedDeviceSettings = state.ObservedDeviceSettings
		res.RouteMutated = state.RouteMutated
		return res, nil
	}

	accountOutage := fromOutageCache || !r.gatewayAccountReady(ctx, account)
	for _, listener := range gateway.Listeners {
		if listener.Exposure != ir.ExposurePrivate || listener.RevocationTombstone {
			continue
		}
		if state.Listeners[listener.Name] != "" {
			continue
		}
		message := ""
		blockedUnconverged := false
		switch {
		case accountOutage:
			hasConverged, partialBlock := enforcePrivateListenerOutageConvergence(gateway, listener, tunnel, account.Spec.AccountID)
			blockedUnconverged = partialBlock
			if !hasConverged {
				message = fmt.Sprintf("Private listener %q has no converged tunnel state while CloudflareAccount %q is not ready", listener.Name, account.Name)
				break
			}
			if !r.privateListenerHasReadyVNetForInputs(listener.Name, tunnel, account, inputs) {
				message = fmt.Sprintf("Private listener %q requires a ready VirtualNetwork in the same account", listener.Name)
				break
			}
			ready, created, err := r.ensurePrivateHostnameRoute(ctx, gateway.UID, listener, tunnel, account, inputs)
			if err != nil {
				return privatePrerequisiteResult{}, err
			}
			if created {
				state.RouteMutated = true
			}
			if !ready {
				message = fmt.Sprintf("Private listener %q requires a ready HostnameRoute targeting this tunnel", listener.Name)
				if created {
					message = fmt.Sprintf("Waiting for the platform HostnameRoute for private listener %q", listener.Name)
				}
			}
		case !r.privateListenerHasReadyVNetForInputs(listener.Name, tunnel, account, inputs):
			message = fmt.Sprintf("Private listener %q requires a ready VirtualNetwork in the same account", listener.Name)
		default:
			ready, created, err := r.ensurePrivateHostnameRoute(ctx, gateway.UID, listener, tunnel, account, inputs)
			if err != nil {
				return privatePrerequisiteResult{}, err
			}
			if created {
				state.RouteMutated = true
			}
			if !ready {
				message = fmt.Sprintf("Private listener %q requires a ready HostnameRoute targeting this tunnel", listener.Name)
				if created {
					message = fmt.Sprintf("Waiting for the platform HostnameRoute for private listener %q", listener.Name)
				}
			}
		}
		if message != "" {
			state.Listeners[listener.Name] = message
			if state.Pending != "" {
				state.Pending += "; "
			}
			state.Pending += message
			blockPrivateListenerDomains(gateway, listener.Name)
		} else if offendingDomains := privateOriginJWTNonStandardPortDomains(gateway, inputs.AccessApplications, listener.Name); len(offendingDomains) > 0 {
			var firstApp string
			for index, application := range offendingDomains {
				blockDomain(&gateway.Domains[index], ir.BlockReasonPrivatePrerequisite)
				if firstApp == "" || application < firstApp {
					firstApp = application
				}
			}
			portMessage := fmt.Sprintf("Private AccessApplication %s on non-standard %s listener port %d requires spec.originJWT.mode=Disabled (Cloudflare Access only injects origin JWTs on ports 80/443)", firstApp, listener.Protocol, listener.Port)
			state.Listeners[listener.Name] = portMessage
			if state.Pending != "" {
				state.Pending += "; "
			}
			state.Pending += portMessage
		} else if offendingDomains := privateOriginJWTWithoutTLSContractDomains(gateway, inputs.AccessApplications, listener.Name); len(offendingDomains) > 0 {
			var firstApp string
			for index, application := range offendingDomains {
				blockDomain(&gateway.Domains[index], ir.BlockReasonPrivatePrerequisite)
				if firstApp == "" || application < firstApp {
					firstApp = application
				}
			}
			tlsMessage := fmt.Sprintf("Private AccessApplication %s requires assumeGatewayTLSDecryption=true before origin JWT enforcement can be programmed", firstApp)
			state.Listeners[listener.Name] = tlsMessage
			if state.Pending != "" {
				state.Pending += "; "
			}
			state.Pending += tlsMessage
		} else if blockedUnconverged {
			pendingMessage := fmt.Sprintf("Private listener %q has unconverged hostnames while CloudflareAccount %q is not ready", listener.Name, account.Name)
			state.Listeners[listener.Name] = pendingMessage
			if state.Pending != "" {
				state.Pending += "; "
			}
			state.Pending += pendingMessage
		}
	}
	state.Degraded = privateActiveUsesPodIPBinding(gateway, state.Listeners)
	return state, nil
}

// gatewayInputsView limits the controller helper to the M4 objects it needs and
// keeps the prerequisite logic independent from translation implementation details.
type gatewayInputsView struct {
	Namespaces         []corev1.Namespace
	VirtualNetworks    []v1alpha1.VirtualNetwork
	NetworkRoutes      []v1alpha1.NetworkRoute
	HostnameRoutes     []v1alpha1.HostnameRoute
	AccessApplications []v1alpha1.AccessApplication
}

func privateInputsView(namespaces []corev1.Namespace, virtualNetworks []v1alpha1.VirtualNetwork, networkRoutes []v1alpha1.NetworkRoute, hostnameRoutes []v1alpha1.HostnameRoute, applications []v1alpha1.AccessApplication) gatewayInputsView {
	return gatewayInputsView{Namespaces: namespaces, VirtualNetworks: virtualNetworks, NetworkRoutes: networkRoutes, HostnameRoutes: hostnameRoutes, AccessApplications: applications}
}

type observedDeviceSettings struct {
	GatewayProxyEnabled    bool
	GatewayUDPProxyEnabled bool
}

type cachedDeviceSettings struct {
	accountID string
	settings  observedDeviceSettings
}

func (r *GatewayReconciler) recordObservedDeviceSettings(accountName, accountID string, settings observedDeviceSettings) {
	if r == nil || accountName == "" || accountID == "" {
		return
	}
	r.deviceSettingsMu.Lock()
	defer r.deviceSettingsMu.Unlock()
	if r.deviceSettingsCache == nil {
		r.deviceSettingsCache = make(map[string]cachedDeviceSettings)
	}
	r.deviceSettingsCache[accountName] = cachedDeviceSettings{accountID: accountID, settings: settings}
}

func (r *GatewayReconciler) cachedObservedDeviceSettings(accountName, accountID string) (observedDeviceSettings, bool) {
	if r == nil || accountName == "" || accountID == "" {
		return observedDeviceSettings{}, false
	}
	r.deviceSettingsMu.RLock()
	defer r.deviceSettingsMu.RUnlock()
	entry, ok := r.deviceSettingsCache[accountName]
	if !ok || entry.accountID != accountID {
		return observedDeviceSettings{}, false
	}
	return entry.settings, true
}

func (r *GatewayReconciler) privateDeviceSettings(ctx context.Context, account *v1alpha1.CloudflareAccount) (observedDeviceSettings, string, bool, error) {
	settings, message, fallbackUsed, _, err := r.privateDeviceSettingsForTunnel(ctx, account, nil)
	return settings, message, fallbackUsed, err
}

func (r *GatewayReconciler) privateDeviceSettingsForTunnel(ctx context.Context, account *v1alpha1.CloudflareAccount, tunnel *v1alpha1.CloudflareTunnel) (observedDeviceSettings, string, bool, bool, error) {
	allowPendingLKG := allowPendingPrivateAccountLKG(account, tunnel)
	var objects v1alpha1.DeviceSettingsList
	if err := r.List(ctx, &objects); err != nil {
		if !apimeta.IsNoMatchError(err) {
			return observedDeviceSettings{}, "", false, false, fmt.Errorf("list DeviceSettings: %w", err)
		}
	} else {
		candidates := make([]v1alpha1.DeviceSettings, 0, len(objects.Items))
		for i := range objects.Items {
			object := &objects.Items[i]
			if object.Name != "default" || !object.DeletionTimestamp.IsZero() ||
				object.Spec.AccountRef.Name != account.Name ||
				effectivePrivateManagementPolicy(object.Spec.ManagementPolicy) != v1alpha1.ManagementPolicyManaged {
				continue
			}
			if object.Status.ObservedGeneration != object.Generation {
				continue
			}
			if conditionTrueForGeneration(object.Status.Conditions, v1alpha1.DeviceSettingsConditionAccepted, object.Generation) {
				if (object.Status.AppliedGeneration != 0 && object.Status.AppliedGeneration != object.Generation) ||
					(object.Status.AppliedAccountID != "" && account.Spec.AccountID != "" && object.Status.AppliedAccountID != account.Spec.AccountID) {
					continue
				}
			} else if !allowPendingLKG ||
				object.Status.AppliedGeneration == 0 ||
				object.Status.AppliedGeneration != object.Generation ||
				object.Status.AppliedAccountID == "" || account.Spec.AccountID == "" ||
				object.Status.AppliedAccountID != account.Spec.AccountID ||
				deviceSettingsSecurityRejected(object.Status.Conditions) {
				continue
			}
			var namespace corev1.Namespace
			if err := r.Get(ctx, types.NamespacedName{Name: object.Namespace}, &namespace); err != nil {
				if apierrors.IsNotFound(err) {
					continue
				}
				return observedDeviceSettings{}, "", false, false, fmt.Errorf("get DeviceSettings namespace %q: %w", object.Namespace, err)
			}
			if !authz.Evaluate(account, &namespace, authz.Request{PlatformObject: true}).Allowed {
				continue
			}
			candidates = append(candidates, *object.DeepCopy())
		}
		slices.SortFunc(candidates, func(left, right v1alpha1.DeviceSettings) int {
			if compared := left.CreationTimestamp.Compare(right.CreationTimestamp.Time); compared != 0 {
				return compared
			}
			return strings.Compare(client.ObjectKeyFromObject(&left).String(), client.ObjectKeyFromObject(&right).String())
		})
		if len(candidates) > 0 {
			object := &candidates[0]
			if object.Status.Observed.GatewayProxyEnabled == nil || object.Status.Observed.GatewayUDPProxyEnabled == nil {
				return observedDeviceSettings{}, "Authorized DeviceSettings/default has not observed the remote account settings yet", false, false, nil
			}
			observed := observedDeviceSettings{
				GatewayProxyEnabled:    *object.Status.Observed.GatewayProxyEnabled,
				GatewayUDPProxyEnabled: *object.Status.Observed.GatewayUDPProxyEnabled,
			}
			return observed, "", false, false, nil
		}
	}
	tryOutageLKG := func() (observedDeviceSettings, string, bool, bool, error) {
		if allowPendingLKG {
			if cached, ok := r.cachedObservedDeviceSettings(account.Name, account.Spec.AccountID); ok {
				return cached, "", true, true, nil
			}
			if tunnel != nil && tunnel.Status.OwnershipVerified &&
				tunnel.Status.AccountID == account.Spec.AccountID &&
				tunnel.Status.ObservedDeviceSettings != nil &&
				tunnel.Status.ObservedDeviceSettings.AccountID == account.Spec.AccountID {
				return observedDeviceSettings{
					GatewayProxyEnabled:    tunnel.Status.ObservedDeviceSettings.GatewayProxyEnabled,
					GatewayUDPProxyEnabled: tunnel.Status.ObservedDeviceSettings.GatewayUDPProxyEnabled,
				}, "", true, true, nil
			}
		}
		return observedDeviceSettings{}, fmt.Sprintf("CloudflareAccount %q is not accepted with valid credentials and no converged DeviceSettings/default was found", account.Name), false, false, nil
	}
	if !r.gatewayAccountReady(ctx, account) {
		return tryOutageLKG()
	}
	api, err := r.cloudflareClient(ctx, account)
	if err != nil {
		if errors.Is(err, errCloudflareAccountUnavailable) {
			return tryOutageLKG()
		}
		if flarecloudflare.IsTransient(err) {
			if lkg, _, _, ok, lkgErr := tryOutageLKG(); lkgErr == nil && ok {
				return lkg, "", true, true, nil
			}
		}
		return observedDeviceSettings{}, "Cloudflare device settings could not be read: " + err.Error(), true, false, nil
	}
	settings, err := api.GetDeviceSettings(ctx)
	if err != nil {
		if flarecloudflare.IsTransient(err) {
			if lkg, _, _, ok, lkgErr := tryOutageLKG(); lkgErr == nil && ok {
				return lkg, "", true, true, nil
			}
		}
		return observedDeviceSettings{}, "Cloudflare device settings could not be read: " + err.Error(), true, false, nil
	}
	observed := observedDeviceSettings{GatewayProxyEnabled: settings.GatewayProxyEnabled, GatewayUDPProxyEnabled: settings.GatewayUDPProxyEnabled}
	r.recordObservedDeviceSettings(account.Name, account.Spec.AccountID, observed)
	return observed, "", true, false, nil
}

func deviceSettingsSecurityRejected(conditions []metav1.Condition) bool {
	cond := apimeta.FindStatusCondition(conditions, v1alpha1.DeviceSettingsConditionAccepted)
	if cond == nil || cond.Status == metav1.ConditionTrue {
		return false
	}
	switch cond.Reason {
	case authz.ReasonRefNotPermitted, authz.ReasonUnsupportedValue, "Conflict", "Conflicted", "RemoteMissing", "TargetLost", "InvalidAccountRef":
		return true
	default:
		return false
	}
}

func allowPendingPrivateAccountLKG(account *v1alpha1.CloudflareAccount, tunnel *v1alpha1.CloudflareTunnel) bool {
	if account == nil || account.Spec.AccountID == "" {
		return false
	}
	verified := account.Status.Verified
	hasFacts := verified.AccountID != "" || verified.AccountName != "" ||
		verified.AuthDomain != "" || verified.TeamName != "" || len(verified.Zones) > 0
	if !hasFacts {
		return false
	}
	if verified.AccountID != "" {
		if verified.AccountID != account.Spec.AccountID {
			return false
		}
	} else if account.Generation > 0 {
		accepted := apimeta.FindStatusCondition(account.Status.Conditions, v1alpha1.CloudflareAccountConditionAccepted)
		if accepted == nil || accepted.ObservedGeneration != account.Generation {
			return false
		}
	}
	if tunnel != nil && (!tunnel.Status.OwnershipVerified || tunnel.Status.AccountID == "" || tunnel.Status.AccountID != account.Spec.AccountID) {
		return false
	}
	return true
}

func conditionPendingAtGeneration(conditions []metav1.Condition, conditionType string, generation int64) bool {
	for _, condition := range conditions {
		if condition.Type == conditionType {
			return condition.ObservedGeneration == generation &&
				condition.Status == metav1.ConditionFalse &&
				condition.Reason == "Pending"
		}
	}
	return false
}

func conditionTrueForGeneration(conditions []metav1.Condition, conditionType string, generation int64) bool {
	for _, condition := range conditions {
		if condition.Type == conditionType {
			return condition.ObservedGeneration == generation && condition.Status == metav1.ConditionTrue
		}
	}
	return false
}

func privateHostnameGuardConverged(guard v1alpha1.HostnameGuard) bool {
	return guard == v1alpha1.HostnameGuardForwarding || guard == v1alpha1.HostnameGuardUnprotected
}

type convergedHostnameKey struct {
	domain string
	host   string
}

func enforcePrivateListenerOutageConvergence(gateway *ir.Gateway, listener ir.Listener, tunnel *v1alpha1.CloudflareTunnel, accountID string) (hasConverged, blockedUnconverged bool) {
	return checkPrivateListenerConvergence(gateway, listener, tunnel, accountID, true)
}

func privateListenerHasConvergenceProof(gateway *ir.Gateway, listener ir.Listener, tunnel *v1alpha1.CloudflareTunnel, accountID string) bool {
	hasConverged, blockedUnconverged := checkPrivateListenerConvergence(gateway, listener, tunnel, accountID, false)
	return hasConverged && !blockedUnconverged
}

func checkPrivateListenerConvergence(gateway *ir.Gateway, listener ir.Listener, tunnel *v1alpha1.CloudflareTunnel, accountID string, blockUnconverged bool) (hasConverged, blockedUnconverged bool) {
	if tunnel == nil || tunnel.Status.DeletedAt != nil || !tunnel.Status.OwnershipVerified ||
		accountID == "" || tunnel.Status.AccountID != accountID || tunnel.Status.ConfigVersion.Applied <= 0 {
		return false, false
	}
	hasListener := false
	for _, statusListener := range tunnel.Status.Listeners {
		if string(statusListener.Name) == listener.Name && statusListener.Exposure == v1alpha1.ExposurePrivate {
			hasListener = true
			break
		}
	}
	if !hasListener {
		return false, false
	}
	converged := make(map[convergedHostnameKey]struct{}, len(tunnel.Status.Hostnames))
	convergedByHost := make(map[string]struct{}, len(tunnel.Status.Hostnames))
	for _, hostname := range tunnel.Status.Hostnames {
		if !privateHostnameGuardConverged(hostname.Guard) || hostname.AppliedVersion <= 0 {
			continue
		}
		normalizedHost := normalizePrivateName(hostname.Hostname)
		converged[convergedHostnameKey{domain: hostname.ProtectionDomain, host: normalizedHost}] = struct{}{}
		convergedByHost[normalizedHost] = struct{}{}
	}
	listenerHost := normalizePrivateName(listener.Hostname)
	if gateway != nil {
		servingDomains := 0
		convergedDomains := 0
		splitDomains := make([]ir.ProtectionDomain, 0, len(gateway.Domains))
		mutated := false
		// Cleartext listeners share one Envoy route table across fragments of the same
		// protection domain, so any unconverged fragment must block all siblings of that name.
		unconvergedCleartextDomains := make(map[string]bool)
		if listener.TLS == nil {
			for index := range gateway.Domains {
				domain := &gateway.Domains[index]
				if domain.ListenerName != listener.Name || domain.Guard == ir.GuardBlocked {
					continue
				}
				if len(domain.VirtualHosts) > 0 {
					for _, vh := range domain.VirtualHosts {
						if _, ok := converged[convergedHostnameKey{domain: domain.Name, host: normalizePrivateName(vh.Hostname)}]; !ok {
							unconvergedCleartextDomains[domain.Name] = true
							break
						}
					}
				} else if listenerHost == "" {
					unconvergedCleartextDomains[domain.Name] = true
				} else if _, ok := converged[convergedHostnameKey{domain: domain.Name, host: listenerHost}]; !ok {
					unconvergedCleartextDomains[domain.Name] = true
				}
			}
		}
		for index := range gateway.Domains {
			domain := gateway.Domains[index]
			if domain.ListenerName != listener.Name || domain.Guard == ir.GuardBlocked {
				splitDomains = append(splitDomains, domain)
				continue
			}
			servingDomains++
			if listener.TLS == nil && unconvergedCleartextDomains[domain.Name] {
				blockedUnconverged = true
				if blockUnconverged {
					blockDomain(&domain, ir.BlockReasonPrivatePrerequisite)
					mutated = true
				}
				splitDomains = append(splitDomains, domain)
				continue
			}
			if len(domain.VirtualHosts) > 0 {
				convergedVHosts := make([]ir.VirtualHost, 0, len(domain.VirtualHosts))
				unconvergedVHosts := make([]ir.VirtualHost, 0, len(domain.VirtualHosts))
				for _, vh := range domain.VirtualHosts {
					if _, ok := converged[convergedHostnameKey{domain: domain.Name, host: normalizePrivateName(vh.Hostname)}]; ok {
						convergedVHosts = append(convergedVHosts, vh)
					} else {
						unconvergedVHosts = append(unconvergedVHosts, vh)
					}
				}
				switch {
				case len(unconvergedVHosts) == 0:
					convergedDomains++
					splitDomains = append(splitDomains, domain)
				case len(convergedVHosts) > 0 && listener.TLS != nil:
					convergedDomains++
					blockedUnconverged = true
					if blockUnconverged {
						mutated = true
						kept := domain
						kept.VirtualHosts = append([]ir.VirtualHost(nil), convergedVHosts...)
						blockedDom := domain
						blockedDom.VirtualHosts = append([]ir.VirtualHost(nil), unconvergedVHosts...)
						blockDomain(&blockedDom, ir.BlockReasonPrivatePrerequisite)
						splitDomains = append(splitDomains, kept, blockedDom)
					} else {
						splitDomains = append(splitDomains, domain)
					}
				default:
					blockedUnconverged = true
					if blockUnconverged {
						blockDomain(&domain, ir.BlockReasonPrivatePrerequisite)
						mutated = true
					}
					splitDomains = append(splitDomains, domain)
				}
				continue
			}
			domainConverged := listenerHost != ""
			if domainConverged {
				_, domainConverged = converged[convergedHostnameKey{domain: domain.Name, host: listenerHost}]
			}
			if domainConverged {
				convergedDomains++
			} else {
				blockedUnconverged = true
				if blockUnconverged {
					blockDomain(&domain, ir.BlockReasonPrivatePrerequisite)
					mutated = true
				}
			}
			splitDomains = append(splitDomains, domain)
		}
		if blockUnconverged && mutated {
			gateway.Domains = splitDomains
		}
		if servingDomains > 0 {
			return convergedDomains > 0, blockedUnconverged
		}
	}
	_, ok := convergedByHost[listenerHost]
	return ok, false
}

func (r *GatewayReconciler) ensurePrivateHostnameRoute(
	ctx context.Context,
	gatewayUID types.UID,
	listener ir.Listener,
	tunnel *v1alpha1.CloudflareTunnel,
	account *v1alpha1.CloudflareAccount,
	inputs gatewayInputsView,
) (ready, created bool, err error) {
	if tunnel.Status.DeletedAt != nil {
		return false, false, nil
	}
	allowPendingLKG := allowPendingPrivateAccountLKG(account, tunnel)
	hasMatchingRoute := false
	for index := range inputs.HostnameRoutes {
		route := &inputs.HostnameRoutes[index]
		if normalizePrivateName(route.Spec.Hostname) != normalizePrivateName(listener.Hostname) ||
			route.Spec.AccountRef.Name != account.Name || !privateRouteTargetsTunnel(route.Spec.TunnelRef, route.Namespace, tunnel) {
			continue
		}
		hasMatchingRoute = true
		if route.DeletionTimestamp.IsZero() &&
			currentHostnameRouteAppliedForAccount(route, account, inputs.Namespaces, r.operatorNamespace(), allowPendingLKG) &&
			route.Status.Applied.TunnelID == tunnel.Status.TunnelID {
			return true, false, nil
		}
	}
	if hasMatchingRoute {
		return false, false, nil
	}

	if !hostnameRouteCreationEnabled(tunnel, listener.Name) {
		return false, false, nil
	}
	gatewayNamespace := namespaceMetadata(inputs.Namespaces, tunnel.Namespace)
	if gatewayNamespace == nil {
		return false, false, nil
	}
	decision := authz.Evaluate(account, gatewayNamespace, authz.Request{
		Hostname: listener.Hostname, Exposure: v1alpha1.ExposurePrivate, PlatformObject: true,
	})
	if !decision.Allowed {
		return false, false, nil
	}
	platformNamespace := r.operatorNamespace()
	name := privateHostnameRouteName(tunnel.Namespace, tunnel.Name, listener.Name)
	route := &v1alpha1.HostnameRoute{
		TypeMeta: metav1.TypeMeta{APIVersion: v1alpha1.GroupVersion.String(), Kind: "HostnameRoute"},
		ObjectMeta: metav1.ObjectMeta{
			Name: name, Namespace: platformNamespace,
			Labels: map[string]string{
				generatedPlatformObjectLabel:  "true",
				generatedGatewayLabel:         namespacedLabelValue(tunnel.Namespace, tunnel.Name),
				generatedSourceNamespaceLabel: tunnel.Namespace,
			},
			Annotations: map[string]string{
				sourceGatewayUIDAnnotation: string(gatewayUID),
			},
		},
		Spec: v1alpha1.HostnameRouteSpec{
			AccountRef: corev1.LocalObjectReference{Name: account.Name},
			Hostname:   listener.Hostname,
			TunnelRef: v1alpha1.TunnelReference{
				Kind:      v1alpha1.TunnelReferenceKindCloudflareTunnel,
				Name:      tunnel.Name,
				Namespace: tunnel.Namespace,
			},
			AllowedNamespaces: v1alpha1.AllowedNamespaces{
				From: v1alpha1.AllowedNamespaceFromSelector,
				Selector: &metav1.LabelSelector{MatchLabels: map[string]string{
					"kubernetes.io/metadata.name": tunnel.Namespace,
				}},
			},
			Comment:          fmt.Sprintf("flareway private listener %s/%s/%s", tunnel.Namespace, tunnel.Name, listener.Name),
			ManagementPolicy: v1alpha1.ManagementPolicyManaged,
			DeletionPolicy:   v1alpha1.DeletionPolicyDelete,
		},
	}
	if err := r.Create(ctx, route); err != nil && !apierrors.IsAlreadyExists(err) {
		return false, false, fmt.Errorf("create platform HostnameRoute %s/%s: %w", platformNamespace, name, err)
	}
	return false, true, nil
}

func (r *GatewayReconciler) deletePlatformHostnameRoutes(ctx context.Context, gateway *ir.Gateway, tunnel *v1alpha1.CloudflareTunnel, routes []v1alpha1.HostnameRoute) error {
	for index := range routes {
		route := &routes[index]
		if route.Labels[generatedPlatformObjectLabel] != "true" ||
			route.Labels[generatedSourceNamespaceLabel] != tunnel.Namespace ||
			!namespacedLabelMatches(route.Labels, generatedGatewayLabel, tunnel.Namespace, tunnel.Name) ||
			!privateRouteTargetsTunnel(route.Spec.TunnelRef, route.Namespace, tunnel) {
			continue
		}
		if route.Annotations[sourceGatewayUIDAnnotation] != string(gateway.UID) {
			before := route.DeepCopy()
			if route.Annotations == nil {
				route.Annotations = map[string]string{}
			}
			route.Annotations[sourceGatewayUIDAnnotation] = string(gateway.UID)
			if err := r.Patch(ctx, route, client.MergeFrom(before)); err != nil {
				return fmt.Errorf("bind platform HostnameRoute %s/%s to current Gateway UID before teardown: %w", route.Namespace, route.Name, err)
			}
		}
		if err := r.Delete(ctx, route); err != nil && !apierrors.IsNotFound(err) {
			return fmt.Errorf("delete platform HostnameRoute %s/%s: %w", route.Namespace, route.Name, err)
		}
	}
	return nil
}

type generatedHostnameRouteChanges struct {
	Changed   bool
	Listeners map[string]bool
}

func (r *GatewayReconciler) reconcileGeneratedHostnameRoutes(ctx context.Context, gateway *ir.Gateway, tunnel *v1alpha1.CloudflareTunnel, account *v1alpha1.CloudflareAccount, routes []v1alpha1.HostnameRoute) (generatedHostnameRouteChanges, error) {
	if tunnel.Status.DeletedAt != nil {
		return generatedHostnameRouteChanges{}, nil
	}
	platformNamespace := r.operatorNamespace()
	desired := make(map[types.NamespacedName]ir.Listener)
	legacyDesired := make(map[types.NamespacedName]ir.Listener)
	for _, listener := range gateway.Listeners {
		if listener.Exposure == ir.ExposurePrivate && !listener.RevocationTombstone && hostnameRouteCreationEnabled(tunnel, listener.Name) {
			desired[types.NamespacedName{Namespace: platformNamespace, Name: privateHostnameRouteName(tunnel.Namespace, tunnel.Name, listener.Name)}] = listener
			legacyDesired[types.NamespacedName{Namespace: platformNamespace, Name: legacyPrivateHostnameRouteName(tunnel.Namespace, tunnel.Name, listener.Name)}] = listener
		}
	}
	hasDesired := make(map[string]bool)
	for index := range routes {
		route := &routes[index]
		if route.Namespace != platformNamespace ||
			route.Labels[generatedPlatformObjectLabel] != "true" ||
			route.Labels[generatedSourceNamespaceLabel] != tunnel.Namespace ||
			!namespacedLabelMatches(route.Labels, generatedGatewayLabel, tunnel.Namespace, tunnel.Name) ||
			!privateRouteTargetsTunnel(route.Spec.TunnelRef, route.Namespace, tunnel) {
			continue
		}
		if listener, ok := desired[client.ObjectKeyFromObject(route)]; ok {
			hasDesired[listener.Name] = true
		}
	}
	changed := generatedHostnameRouteChanges{Listeners: make(map[string]bool)}
	for index := range routes {
		route := &routes[index]
		if route.Namespace != platformNamespace ||
			route.Labels[generatedPlatformObjectLabel] != "true" ||
			route.Labels[generatedSourceNamespaceLabel] != tunnel.Namespace ||
			!namespacedLabelMatches(route.Labels, generatedGatewayLabel, tunnel.Namespace, tunnel.Name) ||
			!privateRouteTargetsTunnel(route.Spec.TunnelRef, route.Namespace, tunnel) {
			continue
		}
		key := client.ObjectKeyFromObject(route)
		listener, retained := desired[key]
		if !retained {
			if legacyListener, isLegacy := legacyDesired[key]; isLegacy && !hasDesired[legacyListener.Name] {
				listener = legacyListener
				retained = true
			}
		}
		if !retained {
			// Prerequisite evaluation still sees this pass's pre-delete inputs.
			// Deny listeners that could otherwise reuse the retiring Applied route.
			for _, active := range gateway.Listeners {
				if active.Exposure == ir.ExposurePrivate &&
					!active.RevocationTombstone &&
					(account == nil || route.Spec.AccountRef.Name == account.Name) &&
					normalizePrivateName(active.Hostname) == normalizePrivateName(route.Spec.Hostname) {
					changed.Listeners[active.Name] = true
				}
			}
			if route.Annotations[sourceGatewayUIDAnnotation] != string(gateway.UID) {
				before := route.DeepCopy()
				if route.Annotations == nil {
					route.Annotations = map[string]string{}
				}
				route.Annotations[sourceGatewayUIDAnnotation] = string(gateway.UID)
				if err := r.Patch(ctx, route, client.MergeFrom(before)); err != nil {
					return generatedHostnameRouteChanges{}, fmt.Errorf("bind obsolete generated HostnameRoute %s to current Gateway UID before deletion: %w", key, err)
				}
				changed.Changed = true
				continue
			}
			if err := r.Delete(ctx, route); err != nil && !apierrors.IsNotFound(err) {
				return generatedHostnameRouteChanges{}, fmt.Errorf("delete obsolete generated HostnameRoute %s: %w", key, err)
			}
			changed.Changed = true
			continue
		}
		before := route.DeepCopy()
		if route.Labels == nil {
			route.Labels = map[string]string{}
		}
		route.Labels[generatedPlatformObjectLabel] = "true"
		if !namespacedLabelMatches(route.Labels, generatedGatewayLabel, tunnel.Namespace, tunnel.Name) {
			route.Labels[generatedGatewayLabel] = namespacedLabelValue(tunnel.Namespace, tunnel.Name)
		}
		route.Labels[generatedSourceNamespaceLabel] = tunnel.Namespace
		if route.Annotations == nil {
			route.Annotations = map[string]string{}
		}
		route.Annotations["flareway.bhyoo.com/source-gateway-uid"] = string(gateway.UID)
		route.Spec.AccountRef = corev1.LocalObjectReference{Name: account.Name}
		route.Spec.Hostname = listener.Hostname
		route.Spec.TunnelRef = v1alpha1.TunnelReference{
			Kind:      v1alpha1.TunnelReferenceKindCloudflareTunnel,
			Name:      tunnel.Name,
			Namespace: tunnel.Namespace,
		}
		route.Spec.AllowedNamespaces = v1alpha1.AllowedNamespaces{From: v1alpha1.AllowedNamespaceFromSelector, Selector: &metav1.LabelSelector{MatchLabels: map[string]string{"kubernetes.io/metadata.name": tunnel.Namespace}}}
		route.Spec.Comment = fmt.Sprintf("flareway private listener %s/%s/%s", tunnel.Namespace, tunnel.Name, listener.Name)
		route.Spec.ManagementPolicy = v1alpha1.ManagementPolicyManaged
		route.Spec.DeletionPolicy = v1alpha1.DeletionPolicyDelete
		if !reflect.DeepEqual(before.Spec, route.Spec) || !reflect.DeepEqual(before.Labels, route.Labels) || !reflect.DeepEqual(before.Annotations, route.Annotations) {
			specChanged := !reflect.DeepEqual(before.Spec, route.Spec)
			if err := r.Patch(ctx, route, client.MergeFrom(before)); err != nil {
				return generatedHostnameRouteChanges{}, fmt.Errorf("repair generated HostnameRoute %s: %w", key, err)
			}
			if specChanged {
				changed.Changed = true
				changed.Listeners[listener.Name] = true
			}
		}
	}
	return changed, nil
}

func privateListenerCondition(gateway *ir.Gateway, state privatePrerequisiteResult, now metav1.Time) metav1.Condition {
	status := metav1.ConditionFalse
	reason := "Loopback"
	message := "Private listeners are isolated on pod loopback"
	switch {
	case !hasLivePrivateIRListener(gateway):
		reason = "NotApplicable"
		message = "Gateway has no private listeners"
	case state.Degraded:
		status = metav1.ConditionTrue
		reason = "PodIPFallback"
		message = "Private listeners use the recorded PodIP fallback and rely on NetworkPolicy isolation"
		if state.Pending != "" {
			message += "; pending listeners: " + state.Pending
		}
	case state.Pending != "":
		reason = "Pending"
		message = state.Pending
	}
	return metav1.Condition{
		Type:               v1alpha1.CloudflareTunnelConditionPrivateListenerDegraded,
		Status:             status,
		Reason:             reason,
		Message:            message,
		LastTransitionTime: now,
	}
}

func hasLivePrivateIRListener(gateway *ir.Gateway) bool {
	for _, listener := range gateway.Listeners {
		if listener.Exposure == ir.ExposurePrivate && !listener.RevocationTombstone {
			return true
		}
	}
	return false
}

func blockPrivateDomains(gateway *ir.Gateway) {
	for _, listener := range gateway.Listeners {
		if listener.Exposure == ir.ExposurePrivate && !listener.RevocationTombstone {
			blockPrivateListenerDomains(gateway, listener.Name)
		}
	}
}

func blockPrivateListenerDomains(gateway *ir.Gateway, listener string) {
	for index := range gateway.Domains {
		if gateway.Domains[index].ListenerName != listener {
			continue
		}
		blockDomain(&gateway.Domains[index], ir.BlockReasonPrivatePrerequisite)
	}
}

func privateActiveUsesPodIPBinding(gateway *ir.Gateway, pendingListeners map[string]string) bool {
	for _, listener := range gateway.Listeners {
		if listener.Exposure != ir.ExposurePrivate || listener.RevocationTombstone || listener.Binding != ir.ListenerBindingPodIP {
			continue
		}
		hasDomains := false
		hasServing := false
		for _, domain := range gateway.Domains {
			if domain.ListenerName != listener.Name {
				continue
			}
			hasDomains = true
			if domain.Guard != ir.GuardBlocked {
				hasServing = true
				break
			}
		}
		if hasDomains {
			if hasServing {
				return true
			}
			continue
		}
		if pendingListeners[listener.Name] == "" {
			return true
		}
	}
	return false
}

func privateOriginJWTWithoutTLSContract(gateway *ir.Gateway, applications []v1alpha1.AccessApplication) string {
	return privateOriginJWTWithoutTLSContractForListener(gateway, applications, "")
}

func privateOriginJWTWithoutTLSContractForListener(gateway *ir.Gateway, applications []v1alpha1.AccessApplication, listener string) string {
	domains := privateOriginJWTWithoutTLSContractDomains(gateway, applications, listener)
	var first string
	for _, application := range domains {
		if first == "" || application < first {
			first = application
		}
	}
	return first
}

// privateOriginJWTWithoutTLSContractDomains returns offending domain indices on
// private TLS listeners (cleartext HTTP private listeners do not need Gateway
// TLS decryption for Cloudflare Access to inject Cf-Access-Jwt-Assertion).
func privateOriginJWTWithoutTLSContractDomains(gateway *ir.Gateway, applications []v1alpha1.AccessApplication, listener string) map[int]string {
	privateTLSListeners := make(map[string]struct{})
	for _, item := range gateway.Listeners {
		if item.Exposure == ir.ExposurePrivate && !item.RevocationTombstone &&
			(item.TLS != nil || strings.EqualFold(item.Protocol, "HTTPS")) {
			privateTLSListeners[item.Name] = struct{}{}
		}
	}
	byKey := make(map[string]*v1alpha1.AccessApplication, len(applications))
	for index := range applications {
		application := &applications[index]
		byKey[application.Namespace+"/"+application.Name] = application
	}
	offending := make(map[int]string)
	for index, domain := range gateway.Domains {
		if listener != "" && domain.ListenerName != listener {
			continue
		}
		if _, tlsPrivate := privateTLSListeners[domain.ListenerName]; !tlsPrivate || domain.AccessApplication == "" {
			continue
		}
		application := byKey[domain.AccessApplication]
		if application == nil || effectivePrivateOriginJWTMode(application) == v1alpha1.AccessOriginJWTModeDisabled {
			continue
		}
		if !application.Spec.OriginJWT.AssumeGatewayTLSDecryption {
			offending[index] = domain.AccessApplication
		}
	}
	return offending
}

// privateOriginJWTNonStandardPortDomains returns offending domain indices on
// private HTTP/HTTPS listeners using non-standard ports (Cloudflare Access
// WARP JWT injection only occurs on standard HTTP :80 and HTTPS :443).
func privateOriginJWTNonStandardPortDomains(gateway *ir.Gateway, applications []v1alpha1.AccessApplication, listener string) map[int]string {
	nonStandardListeners := make(map[string]struct{})
	for _, item := range gateway.Listeners {
		if item.Exposure != ir.ExposurePrivate || item.RevocationTombstone || item.Port <= 0 {
			continue
		}
		isTLS := item.TLS != nil || strings.EqualFold(item.Protocol, "HTTPS")
		if (isTLS && item.Port != 443) || (!isTLS && item.Port != 80) {
			nonStandardListeners[item.Name] = struct{}{}
		}
	}
	byKey := make(map[string]*v1alpha1.AccessApplication, len(applications))
	for index := range applications {
		application := &applications[index]
		byKey[application.Namespace+"/"+application.Name] = application
	}
	offending := make(map[int]string)
	for index, domain := range gateway.Domains {
		if listener != "" && domain.ListenerName != listener {
			continue
		}
		if _, nonStd := nonStandardListeners[domain.ListenerName]; !nonStd || domain.AccessApplication == "" {
			continue
		}
		application := byKey[domain.AccessApplication]
		if application == nil || effectivePrivateOriginJWTMode(application) == v1alpha1.AccessOriginJWTModeDisabled {
			continue
		}
		offending[index] = domain.AccessApplication
	}
	return offending
}

func effectivePrivateOriginJWTMode(application *v1alpha1.AccessApplication) v1alpha1.AccessOriginJWTMode {
	if application.Spec.OriginJWT.Mode == "" {
		return v1alpha1.AccessOriginJWTModeRequired
	}
	return application.Spec.OriginJWT.Mode
}

func (r *GatewayReconciler) privateListenerHasReadyVNetForInputs(listenerName string, tunnel *v1alpha1.CloudflareTunnel, account *v1alpha1.CloudflareAccount, inputs gatewayInputsView) bool {
	if tunnel.Status.DeletedAt != nil {
		return false
	}
	allowPendingLKG := allowPendingPrivateAccountLKG(account, tunnel)
	name := ""
	for _, listener := range tunnel.Spec.Listeners {
		if string(listener.Name) == listenerName && listener.VirtualNetworkRef != nil {
			name = listener.VirtualNetworkRef.Name
			break
		}
	}
	for index := range inputs.VirtualNetworks {
		vnet := &inputs.VirtualNetworks[index]
		if vnet.Namespace != tunnel.Namespace || vnet.Spec.AccountRef.Name != account.Name || vnet.Status.VirtualNetworkID == "" ||
			!vnet.DeletionTimestamp.IsZero() || vnet.Status.DeletedAt != nil ||
			vnet.Status.ObservedGeneration != vnet.Generation {
			continue
		}
		if conditionTrueForGeneration(vnet.Status.Conditions, v1alpha1.PrivateNetworkConditionAccepted, vnet.Generation) {
			if vnet.Status.AppliedAccountID != "" && account.Spec.AccountID != "" && vnet.Status.AppliedAccountID != account.Spec.AccountID {
				continue
			}
		} else {
			if !allowPendingLKG ||
				!conditionPendingAtGeneration(vnet.Status.Conditions, v1alpha1.PrivateNetworkConditionAccepted, vnet.Generation) ||
				vnet.Status.AppliedGeneration != vnet.Generation ||
				(vnet.Generation > 0 && vnet.Status.AppliedGeneration == 0) ||
				vnet.Status.AppliedAccountID == "" || account.Spec.AccountID == "" ||
				vnet.Status.AppliedAccountID != account.Spec.AccountID ||
				vnet.Status.IsDefault != vnet.Spec.IsDefault {
				continue
			}
			ns := namespaceMetadata(inputs.Namespaces, vnet.Namespace)
			if ns == nil || !authz.Evaluate(account, ns, authz.Request{PlatformObject: true}).Allowed {
				continue
			}
		}
		if (name != "" && vnet.Name == name) || (name == "" && vnet.Spec.IsDefault) {
			return true
		}
	}
	return false
}

func privateListenerHasReadyVNet(listenerName string, tunnel *v1alpha1.CloudflareTunnel, account *v1alpha1.CloudflareAccount, vnets []v1alpha1.VirtualNetwork) bool {
	return (&GatewayReconciler{}).privateListenerHasReadyVNetForInputs(listenerName, tunnel, account, gatewayInputsView{VirtualNetworks: vnets})
}

func hostnameRouteCreationEnabled(tunnel *v1alpha1.CloudflareTunnel, listenerName string) bool {
	if tunnel.Status.DeletedAt != nil {
		return false
	}
	for _, listener := range tunnel.Spec.Listeners {
		if string(listener.Name) != listenerName {
			continue
		}
		return listener.HostnameRoute.Create == nil || *listener.HostnameRoute.Create
	}
	return true
}

func privateRouteTargetsTunnel(ref v1alpha1.TunnelReference, routeNamespace string, tunnel *v1alpha1.CloudflareTunnel) bool {
	if !cloudflareTunnelReference(ref) {
		return false
	}
	namespace := ref.Namespace
	if namespace == "" {
		namespace = routeNamespace
	}
	return namespace == tunnel.Namespace && ref.Name == tunnel.Name
}

func cloudflareTunnelReference(ref v1alpha1.TunnelReference) bool {
	return ref.Kind == "" || ref.Kind == v1alpha1.TunnelReferenceKindCloudflareTunnel
}

func normalizePrivateName(value string) string {
	return strings.ToLower(strings.TrimSuffix(strings.TrimSpace(value), "."))
}

func legacyPrivateHostnameRouteName(namespace, tunnel, listener string) string {
	base := sanitizePrivateName(namespace + "-" + tunnel + "-" + listener)
	if len(base) <= 63 {
		return base
	}
	sum := sha256.Sum256([]byte(base))
	return strings.TrimRight(base[:50], "-") + fmt.Sprintf("-%x", sum[:6])
}

func privateHostnameRouteName(namespace, tunnel, listener string) string {
	base := sanitizePrivateName(namespace + "-" + tunnel + "-" + listener)
	sum := sha256.Sum256([]byte(namespace + "\x00" + tunnel + "\x00" + listener))
	suffix := fmt.Sprintf("-%x", sum[:8])
	maxBase := 63 - len(suffix)
	if len(base) > maxBase {
		base = strings.TrimRight(base[:maxBase], "-")
	}
	if base == "" {
		return suffix[1:]
	}
	return base + suffix
}

func (r *GatewayReconciler) mapPrivateRouteToGateways(ctx context.Context, object client.Object) []reconcile.Request {
	var ref v1alpha1.TunnelReference
	switch route := object.(type) {
	case *v1alpha1.NetworkRoute:
		ref = route.Spec.TunnelRef
	case *v1alpha1.HostnameRoute:
		ref = route.Spec.TunnelRef
	default:
		return nil
	}
	if !cloudflareTunnelReference(ref) {
		return nil
	}
	namespace := ref.Namespace
	if namespace == "" {
		namespace = object.GetNamespace()
	}
	return r.mapTunnelToGateways(ctx, &v1alpha1.CloudflareTunnel{
		ObjectMeta: metav1.ObjectMeta{Name: ref.Name, Namespace: namespace},
	})
}

func (r *GatewayReconciler) mapVirtualNetworkToGateways(ctx context.Context, object client.Object) []reconcile.Request {
	vnet, ok := object.(*v1alpha1.VirtualNetwork)
	if !ok {
		return nil
	}
	var tunnels v1alpha1.CloudflareTunnelList
	if err := r.List(ctx, &tunnels, client.InNamespace(vnet.Namespace)); err != nil {
		ctrl.LoggerFrom(ctx).Error(err, "Unable to list CloudflareTunnels for VirtualNetwork", "virtualNetwork", client.ObjectKeyFromObject(vnet))
		return nil
	}
	requests := make([]reconcile.Request, 0)
	for index := range tunnels.Items {
		tunnel := &tunnels.Items[index]
		for _, listener := range tunnel.Spec.Listeners {
			if listener.Exposure != v1alpha1.ExposurePrivate {
				continue
			}
			if listener.VirtualNetworkRef == nil {
				if !vnet.Spec.IsDefault {
					continue
				}
			} else if listener.VirtualNetworkRef.Name != vnet.Name {
				continue
			}
			requests = append(requests, r.mapTunnelToGateways(ctx, tunnel)...)
			break
		}
	}
	return deduplicateRequests(requests)
}

func sanitizePrivateName(value string) string {
	value = strings.ToLower(value)
	var builder strings.Builder
	for _, character := range value {
		if (character >= 'a' && character <= 'z') || (character >= '0' && character <= '9') || character == '-' {
			builder.WriteRune(character)
		} else {
			builder.WriteByte('-')
		}
	}
	return strings.Trim(builder.String(), "-")
}

func namespaceMetadata(namespaces []corev1.Namespace, name string) *corev1.Namespace {
	for index := range namespaces {
		if namespaces[index].Name == name {
			return &namespaces[index]
		}
	}
	return nil
}

func currentHostnameRouteAppliedForAccount(route *v1alpha1.HostnameRoute, account *v1alpha1.CloudflareAccount, namespaces []corev1.Namespace, operatorNamespace string, allowPendingLKG bool) bool {
	if route == nil || !route.DeletionTimestamp.IsZero() || route.Status.RouteID == "" ||
		route.Status.ObservedGeneration != route.Generation ||
		route.Status.Applied.ObservedGeneration != route.Generation ||
		route.Status.Applied.Hostname == "" || route.Status.Applied.TunnelID == "" {
		return false
	}
	accountID := ""
	if account != nil {
		accountID = account.Spec.AccountID
	}
	if conditionTrueForGeneration(route.Status.Conditions, v1alpha1.PrivateNetworkConditionAccepted, route.Generation) {
		return route.Status.Applied.AccountID == "" || accountID == "" || route.Status.Applied.AccountID == accountID
	}
	if !allowPendingLKG || account == nil ||
		!conditionPendingAtGeneration(route.Status.Conditions, v1alpha1.PrivateNetworkConditionAccepted, route.Generation) ||
		route.Status.Applied.AccountID == "" || accountID == "" ||
		route.Status.Applied.AccountID != accountID {
		return false
	}
	hostname := normalizePrivateName(route.Spec.Hostname)
	nsName := route.Namespace
	req := authz.Request{PlatformObject: true}
	if route.Namespace == operatorNamespace && route.Labels[generatedPlatformObjectLabel] == "true" {
		sourceNS := route.Labels[generatedSourceNamespaceLabel]
		if sourceNS == "" {
			return false
		}
		nsName = sourceNS
		req = authz.Request{
			Hostname:       hostname,
			Exposure:       v1alpha1.ExposurePrivate,
			PlatformObject: true,
			PrivateRoute:   &authz.PrivateRouteRequest{Kind: authz.PrivateRouteHostname, Labels: route.Labels},
		}
	}
	ns := namespaceMetadata(namespaces, nsName)
	if ns == nil || !authz.Evaluate(account, ns, req).Allowed {
		return false
	}
	targetNSName := route.Spec.TunnelRef.Namespace
	if targetNSName == "" {
		targetNSName = route.Namespace
	}
	targetNS := namespaceMetadata(namespaces, targetNSName)
	allowedNS, err := privateRouteAllowsNamespace(route.Namespace, route.Spec.AllowedNamespaces, targetNS)
	if err != nil || !allowedNS {
		return false
	}
	return authz.Evaluate(account, targetNS, authz.Request{
		Hostname:     hostname,
		Exposure:     v1alpha1.ExposurePrivate,
		PrivateRoute: &authz.PrivateRouteRequest{Kind: authz.PrivateRouteHostname, Labels: route.Labels},
	}).Allowed
}
