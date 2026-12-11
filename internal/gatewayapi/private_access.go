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
	"net/netip"
	"strings"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/types"

	v1alpha1 "github.com/isac322/flareway/api/v1alpha1"
	"github.com/isac322/flareway/internal/authz"
)

// CompilePrivateDestinations resolves every private destination through a
// platform route object. Caller-provided CIDRs can only narrow a referenced
// NetworkRoute and can never create an independent destination.
func CompilePrivateDestinations(in Inputs, application *v1alpha1.AccessApplication) AccessApplicationCompilation {
	result := AccessApplicationCompilation{Accepted: true, Reason: "Accepted", Message: "Private destinations are valid"}
	if application == nil {
		return result
	}
	hasPrivate := false
	for _, destination := range application.Spec.Destinations {
		hasPrivate = hasPrivate || destination.Type == v1alpha1.AccessApplicationDestinationPrivate
	}
	if !hasPrivate {
		return result
	}
	if in.CloudflareAccount == nil {
		return accessFailure("TargetNotFound", "CloudflareAccount is required for private destinations")
	}
	applicationNamespace := namespaceByName(in.Namespaces, application.Namespace)
	if applicationNamespace == nil {
		return accessFailure("TargetNotFound", fmt.Sprintf("Namespace %q was not found", application.Namespace))
	}
	seenDestination := make(map[string]struct{})
	seenAncestor := make(map[string]struct{})
	var (
		nonLossFailure    *AccessApplicationCompilation
		targetLossFailure *AccessApplicationCompilation
		hasResolved       bool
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
	for index, destination := range application.Spec.Destinations {
		if destination.Type != v1alpha1.AccessApplicationDestinationPrivate {
			continue
		}
		if destination.Private == nil {
			recordFailure(accessFailure("Invalid", fmt.Sprintf("destinations[%d].private is required", index)))
			continue
		}
		private := destination.Private
		if (private.NetworkRouteRef == nil) == (private.HostnameRouteRef == nil) {
			recordFailure(accessFailure("Invalid", fmt.Sprintf("destinations[%d].private must reference exactly one route", index)))
			continue
		}
		if private.PortRange == "" {
			recordFailure(accessFailure("Invalid", fmt.Sprintf("destinations[%d].private.portRange is required", index)))
			continue
		}

		if private.NetworkRouteRef != nil {
			route := networkRouteByName(in.NetworkRoutes, application.Namespace, private.NetworkRouteRef.Name)
			if route == nil {
				recordFailure(accessLossFailure(fmt.Sprintf("NetworkRoute %s/%s was not found", application.Namespace, private.NetworkRouteRef.Name), AccessTargetLossNetworkRoute))
				continue
			}
			if !route.DeletionTimestamp.IsZero() {
				recordFailure(accessLossFailure(fmt.Sprintf("NetworkRoute %s/%s is deleting", route.Namespace, route.Name), AccessTargetLossNetworkRoute))
				continue
			}
			if routeTunnelDeleted(in, route.Namespace, route.Spec.TunnelRef, route.Status.Applied.TunnelID) {
				recordFailure(accessLossFailure("CloudflareTunnel is remotely deleted and private destinations are unavailable while it drains", AccessTargetLossTunnel))
				continue
			}
			if failure := authorizePrivateRoute(in, application, applicationNamespace, route.Namespace, route.Spec.AccountRef.Name, route.Spec.AllowedNamespaces, authz.PrivateRouteNetwork, route.Labels); failure != nil {
				recordFailure(*failure)
				continue
			}
			if !networkRouteAppliedCurrentForInputs(route, in, allowPendingPrivateLKG(in.CloudflareAccount, in.CloudflareTunnel)) {
				recordFailure(accessFailure("Pending", fmt.Sprintf("NetworkRoute %s/%s is not ready", route.Namespace, route.Name)))
				continue
			}
			cidr, err := resolvedPrivateCIDR(route.Status.Applied.Network, private.CIDR)
			if err != nil {
				recordFailure(accessFailure("RefNotPermitted", fmt.Sprintf("NetworkRoute %s/%s: %v", route.Namespace, route.Name, err)))
				continue
			}
			hasResolved = true
			appendCompiledDestination(&result, seenDestination, AccessDestination{
				Type: v1alpha1.AccessApplicationDestinationPrivate, CIDR: cidr, PortRange: private.PortRange,
				L4Protocol: cloneAccessL4Protocol(private.L4Protocol), VNetID: route.Status.Applied.VirtualNetworkID,
			})
			appendAccessAncestor(&result, seenAncestor, AccessAncestor{Group: v1alpha1.Group, Kind: "NetworkRoute", Namespace: route.Namespace, Name: route.Name})
			continue
		}

		route := hostnameRouteByName(in.HostnameRoutes, application.Namespace, private.HostnameRouteRef.Name)
		if route == nil {
			recordFailure(accessLossFailure(fmt.Sprintf("HostnameRoute %s/%s was not found", application.Namespace, private.HostnameRouteRef.Name), AccessTargetLossHostnameRoute))
			continue
		}
		if !route.DeletionTimestamp.IsZero() {
			recordFailure(accessLossFailure(fmt.Sprintf("HostnameRoute %s/%s is deleting", route.Namespace, route.Name), AccessTargetLossHostnameRoute))
			continue
		}
		if routeTunnelDeleted(in, route.Namespace, route.Spec.TunnelRef, route.Status.Applied.TunnelID) {
			recordFailure(accessLossFailure("CloudflareTunnel is remotely deleted and private destinations are unavailable while it drains", AccessTargetLossTunnel))
			continue
		}
		if failure := authorizePrivateRoute(in, application, applicationNamespace, route.Namespace, route.Spec.AccountRef.Name, route.Spec.AllowedNamespaces, authz.PrivateRouteHostname, route.Labels); failure != nil {
			recordFailure(*failure)
			continue
		}
		if !hostnameRouteAppliedCurrentForInputs(route, in, allowPendingPrivateLKG(in.CloudflareAccount, in.CloudflareTunnel)) {
			recordFailure(accessFailure("Pending", fmt.Sprintf("HostnameRoute %s/%s is not ready", route.Namespace, route.Name)))
			continue
		}
		hasResolved = true
		appendCompiledDestination(&result, seenDestination, AccessDestination{
			Type: v1alpha1.AccessApplicationDestinationPrivate, Hostname: normalizePrivateHostname(route.Status.Applied.Hostname), PortRange: private.PortRange,
			L4Protocol: cloneAccessL4Protocol(private.L4Protocol),
		})
		appendAccessAncestor(&result, seenAncestor, AccessAncestor{Group: v1alpha1.Group, Kind: "HostnameRoute", Namespace: route.Namespace, Name: route.Name})
	}
	if nonLossFailure != nil {
		failure := *nonLossFailure
		failure.HasResolvedTargets = hasResolved
		failure.TargetLoss = AccessTargetLossNone
		return failure
	}
	if targetLossFailure != nil {
		failure := *targetLossFailure
		failure.HasResolvedTargets = hasResolved
		if hasResolved {
			failure.TargetLoss = AccessTargetLossNone
		}
		return failure
	}
	result.HasResolvedTargets = hasResolved || len(result.Destinations) > 0
	result.OriginJWTEnforced = false
	sortAccessCompilation(&result)
	return result
}

func cloneAccessL4Protocol(value *v1alpha1.AccessL4Protocol) *v1alpha1.AccessL4Protocol {
	if value == nil {
		return nil
	}
	cloned := *value
	return &cloned
}

func authorizePrivateRoute(
	in Inputs,
	application *v1alpha1.AccessApplication,
	applicationNamespace *corev1.Namespace,
	routeNamespace, routeAccount string,
	allowed v1alpha1.AllowedNamespaces,
	kind authz.PrivateRouteKind,
	routeLabels map[string]string,
) *AccessApplicationCompilation {
	if routeAccount != in.CloudflareAccount.Name {
		failure := accessFailure("RefNotPermitted", fmt.Sprintf("%s accountRef %q does not match AccessApplication account %q", kind, routeAccount, in.CloudflareAccount.Name))
		return &failure
	}
	if application.Spec.AccountRef.Name != routeAccount {
		failure := accessFailure("RefNotPermitted", fmt.Sprintf("AccessApplication accountRef %q does not match %s account %q", application.Spec.AccountRef.Name, kind, routeAccount))
		return &failure
	}
	if !allowedNamespace(routeNamespace, applicationNamespace, allowed) {
		failure := accessFailure("RefNotPermitted", fmt.Sprintf("%s allowedNamespaces does not permit namespace %q", kind, application.Namespace))
		return &failure
	}
	decision := authz.Evaluate(in.CloudflareAccount, applicationNamespace, authz.Request{
		Exposure:     v1alpha1.ExposurePrivate,
		PrivateRoute: &authz.PrivateRouteRequest{Kind: kind, Labels: routeLabels},
	})
	if !decision.Allowed {
		failure := accessGrantFailure(decision.Reason, decision.Message)
		return &failure
	}
	return nil
}

func allowedNamespace(routeNamespace string, namespace *corev1.Namespace, allowed v1alpha1.AllowedNamespaces) bool {
	from := allowed.From
	if from == "" {
		from = v1alpha1.AllowedNamespaceFromSame
	}
	switch from {
	case v1alpha1.AllowedNamespaceFromSame:
		return routeNamespace == namespace.Name
	case v1alpha1.AllowedNamespaceFromAll:
		return true
	case v1alpha1.AllowedNamespaceFromSelector:
		if allowed.Selector == nil {
			return false
		}
		selector, err := metav1.LabelSelectorAsSelector(allowed.Selector)
		return err == nil && selector.Matches(labels.Set(namespace.Labels))
	default:
		return false
	}
}

func resolvedPrivateCIDR(routeCIDR, requestedCIDR string) (string, error) {
	route, err := netip.ParsePrefix(routeCIDR)
	if err != nil {
		return "", fmt.Errorf("route network %q is invalid", routeCIDR)
	}
	route = route.Masked()
	if requestedCIDR == "" {
		return route.String(), nil
	}
	requested, err := netip.ParsePrefix(requestedCIDR)
	if err != nil {
		return "", fmt.Errorf("requested CIDR %q is invalid", requestedCIDR)
	}
	requested = requested.Masked()
	if route.Addr().BitLen() != requested.Addr().BitLen() || route.Bits() > requested.Bits() || !route.Contains(requested.Addr()) {
		return "", fmt.Errorf("requested CIDR %s is not contained by route %s", requested, route)
	}
	return requested.String(), nil
}

func privateListenerVNetID(in Inputs, listenerName string) string {
	if in.CloudflareTunnel == nil || in.CloudflareTunnel.Status.DeletedAt != nil {
		return ""
	}
	allowPendingLKG := allowPendingPrivateLKG(in.CloudflareAccount, in.CloudflareTunnel)
	accountID := ""
	if in.CloudflareAccount != nil {
		accountID = in.CloudflareAccount.Spec.AccountID
	}
	vnetName := ""
	for _, listener := range in.CloudflareTunnel.Spec.Listeners {
		if string(listener.Name) == listenerName && listener.VirtualNetworkRef != nil {
			vnetName = listener.VirtualNetworkRef.Name
			break
		}
	}
	for index := range in.VirtualNetworks {
		vnet := &in.VirtualNetworks[index]
		if vnet.Namespace != in.CloudflareTunnel.Namespace ||
			vnet.Spec.AccountRef.Name != in.CloudflareTunnel.Spec.AccountRef.Name ||
			!vnet.DeletionTimestamp.IsZero() || vnet.Status.DeletedAt != nil ||
			vnet.Status.VirtualNetworkID == "" {
			continue
		}
		if vnet.Status.ObservedGeneration == vnet.Generation && acceptedForGeneration(vnet.Status.Conditions, v1alpha1.PrivateNetworkConditionAccepted, vnet.Generation) {
			if vnet.Status.AppliedAccountID != "" && accountID != "" && vnet.Status.AppliedAccountID != accountID {
				continue
			}
		} else {
			if !allowPendingLKG ||
				vnet.Status.AppliedAccountID == "" || accountID == "" ||
				vnet.Status.AppliedAccountID != accountID ||
				vnet.Status.IsDefault != vnet.Spec.IsDefault ||
				privateConditionSecurityRejected(vnet.Status.Conditions) {
				continue
			}
			exactGenPending := vnet.Status.ObservedGeneration == vnet.Generation &&
				vnet.Status.AppliedGeneration == vnet.Generation &&
				(vnet.Generation == 0 || vnet.Status.AppliedGeneration > 0) &&
				pendingLKGConditionForGeneration(vnet.Status.Conditions, v1alpha1.PrivateNetworkConditionAccepted, vnet.Generation)
			minorEditLKG := vnet.Status.AppliedGeneration > 0 &&
				vnet.Status.Name != "" &&
				vnet.Spec.Name == vnet.Status.Name
			if !exactGenPending && !minorEditLKG {
				continue
			}
			ns := namespaceByName(in.Namespaces, vnet.Namespace)
			if ns == nil || !authz.Evaluate(in.CloudflareAccount, ns, authz.Request{PlatformObject: true}).Allowed {
				continue
			}
		}
		if (vnetName != "" && vnet.Name == vnetName) || (vnetName == "" && vnet.Spec.IsDefault) {
			return vnet.Status.VirtualNetworkID
		}
	}
	return ""
}

func accountVerifiedMatchesPrivateSpec(account *v1alpha1.CloudflareAccount) bool {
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
		return verified.AccountID == account.Spec.AccountID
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

func allowPendingPrivateLKG(account *v1alpha1.CloudflareAccount, tunnel *v1alpha1.CloudflareTunnel) bool {
	if !accountVerifiedMatchesPrivateSpec(account) {
		return false
	}
	if tunnel != nil && (!tunnel.Status.OwnershipVerified || tunnel.Status.AccountID == "" || tunnel.Status.AccountID != account.Spec.AccountID) {
		return false
	}
	return true
}

func conditionFalse(conditions []metav1.Condition, conditionType string) bool {
	for _, condition := range conditions {
		if condition.Type == conditionType {
			return condition.Status == metav1.ConditionFalse
		}
	}
	return false
}

func acceptedForGeneration(conditions []metav1.Condition, conditionType string, generation int64) bool {
	for _, condition := range conditions {
		if condition.Type == conditionType {
			return condition.ObservedGeneration == generation && condition.Status == metav1.ConditionTrue
		}
	}
	return false
}

func pendingLKGConditionForGeneration(conditions []metav1.Condition, conditionType string, generation int64) bool {
	for _, condition := range conditions {
		if condition.Type == conditionType {
			return condition.ObservedGeneration == generation &&
				condition.Status == metav1.ConditionFalse &&
				condition.Reason == "Pending"
		}
	}
	return false
}

func lookupActivePrivateCloudflareTunnel(in Inputs, key types.NamespacedName) *v1alpha1.CloudflareTunnel {
	for index := range in.CloudflareTunnels {
		tunnel := &in.CloudflareTunnels[index]
		if tunnel.Namespace == key.Namespace && tunnel.Name == key.Name {
			return tunnel
		}
	}
	if in.CloudflareTunnel != nil && in.CloudflareTunnel.Namespace == key.Namespace && in.CloudflareTunnel.Name == key.Name {
		return in.CloudflareTunnel
	}
	return nil
}

func lookupActivePrivateWARPConnector(in Inputs, key types.NamespacedName) *v1alpha1.WARPConnector {
	for index := range in.WARPConnectors {
		connector := &in.WARPConnectors[index]
		if connector.Namespace == key.Namespace && connector.Name == key.Name {
			return connector
		}
	}
	return nil
}

func privateRouteTargetActiveAndAllowed(
	in Inputs,
	routeNamespace string,
	tunnelRef v1alpha1.TunnelReference,
	allowed v1alpha1.AllowedNamespaces,
	kind authz.PrivateRouteKind,
	routeLabels map[string]string,
	hostname string,
	appliedTunnelID string,
) bool {
	if tunnelRef.Name == "" || appliedTunnelID == "" || in.CloudflareAccount == nil {
		return false
	}
	targetNSName := tunnelRef.Namespace
	if targetNSName == "" {
		targetNSName = routeNamespace
	}
	targetNS := namespaceByName(in.Namespaces, targetNSName)
	if targetNS == nil || !allowedNamespace(routeNamespace, targetNS, allowed) {
		return false
	}
	if !authz.Evaluate(in.CloudflareAccount, targetNS, authz.Request{
		Hostname:     hostname,
		Exposure:     v1alpha1.ExposurePrivate,
		PrivateRoute: &authz.PrivateRouteRequest{Kind: kind, Labels: routeLabels},
	}).Allowed {
		return false
	}
	key := types.NamespacedName{Namespace: targetNSName, Name: tunnelRef.Name}
	refKind := tunnelRef.Kind
	if refKind == "" {
		refKind = v1alpha1.TunnelReferenceKindCloudflareTunnel
	}
	switch refKind {
	case v1alpha1.TunnelReferenceKindCloudflareTunnel:
		tunnel := lookupActivePrivateCloudflareTunnel(in, key)
		if tunnel == nil ||
			!tunnel.DeletionTimestamp.IsZero() ||
			tunnel.Status.DeletedAt != nil ||
			tunnel.Spec.AccountRef.Name != in.CloudflareAccount.Name ||
			tunnel.Spec.ManagementPolicy == v1alpha1.ManagementPolicyObserveOnly ||
			!tunnel.Status.OwnershipVerified ||
			tunnel.Status.TunnelID != appliedTunnelID ||
			(tunnel.Status.AccountID != "" && tunnel.Status.AccountID != in.CloudflareAccount.Spec.AccountID) {
			return false
		}
		if tunnel.Spec.Configuration.Mode == v1alpha1.CloudflareTunnelConfigurationModeDirect &&
			!authz.Evaluate(in.CloudflareAccount, targetNS, authz.Request{PlatformObject: true}).Allowed {
			return false
		}
		if accepted := findStatusCondition(tunnel.Status.Conditions, v1alpha1.CloudflareTunnelConditionAccepted); accepted != nil && accepted.Status == metav1.ConditionFalse {
			switch accepted.Reason {
			case authz.ReasonRefNotPermitted, "Conflict", "Invalid", "TargetNotFound":
				return false
			}
		}
		return true
	case v1alpha1.TunnelReferenceKindWARPConnector:
		if !authz.Evaluate(in.CloudflareAccount, targetNS, authz.Request{PlatformObject: true}).Allowed {
			return false
		}
		connector := lookupActivePrivateWARPConnector(in, key)
		if connector == nil ||
			!connector.DeletionTimestamp.IsZero() ||
			connector.Status.DeletedAt != nil ||
			connector.Spec.AccountRef.Name != in.CloudflareAccount.Name ||
			connector.Status.TunnelID != appliedTunnelID ||
			(connector.Status.AccountID != "" && connector.Status.AccountID != in.CloudflareAccount.Spec.AccountID) {
			return false
		}
		if accepted := findStatusCondition(connector.Status.Conditions, v1alpha1.WARPConnectorConditionAccepted); accepted != nil &&
			accepted.Status == metav1.ConditionFalse &&
			accepted.Reason != "Pending" &&
			accepted.Reason != "AccountUnavailable" {
			return false
		}
		return true
	default:
		return false
	}
}

func findStatusCondition(conditions []metav1.Condition, conditionType string) *metav1.Condition {
	for i := range conditions {
		if conditions[i].Type == conditionType {
			return &conditions[i]
		}
	}
	return nil
}

func privateConditionSecurityRejected(conditions []metav1.Condition) bool {
	for _, condition := range conditions {
		if condition.Type != v1alpha1.PrivateNetworkConditionAccepted || condition.Status == metav1.ConditionTrue {
			continue
		}
		switch condition.Reason {
		case authz.ReasonRefNotPermitted, authz.ReasonUnsupportedValue, "Conflict", "Conflicted", "RemoteMissing", "TargetLost", "InvalidAccountRef":
			return true
		}
	}
	return false
}

func networkRouteAppliedCurrentForInputs(route *v1alpha1.NetworkRoute, in Inputs, allowPendingLKG bool) bool {
	if route == nil || !route.DeletionTimestamp.IsZero() || route.Status.RouteID == "" ||
		route.Status.Applied.Network == "" || route.Status.Applied.TunnelID == "" ||
		route.Status.Applied.VirtualNetworkID == "" {
		return false
	}
	accountID := ""
	if in.CloudflareAccount != nil {
		accountID = in.CloudflareAccount.Spec.AccountID
	}
	if route.Status.ObservedGeneration == route.Generation &&
		route.Status.Applied.ObservedGeneration == route.Generation &&
		acceptedForGeneration(route.Status.Conditions, v1alpha1.PrivateNetworkConditionAccepted, route.Generation) {
		return route.Status.Applied.AccountID == "" || accountID == "" || route.Status.Applied.AccountID == accountID
	}
	if !allowPendingLKG || in.CloudflareAccount == nil ||
		route.Status.Applied.ObservedGeneration == 0 ||
		route.Status.Applied.AccountID == "" || accountID == "" ||
		route.Status.Applied.AccountID != accountID ||
		privateConditionSecurityRejected(route.Status.Conditions) {
		return false
	}
	ns := namespaceByName(in.Namespaces, route.Namespace)
	if ns == nil || !authz.Evaluate(in.CloudflareAccount, ns, authz.Request{PlatformObject: true}).Allowed {
		return false
	}
	return privateRouteTargetActiveAndAllowed(in, route.Namespace, route.Spec.TunnelRef, route.Spec.AllowedNamespaces, authz.PrivateRouteNetwork, route.Labels, "", route.Status.Applied.TunnelID)
}

func hostnameRouteAppliedCurrentForInputs(route *v1alpha1.HostnameRoute, in Inputs, allowPendingLKG bool) bool {
	if route == nil || !route.DeletionTimestamp.IsZero() || route.Status.RouteID == "" ||
		route.Status.Applied.Hostname == "" || route.Status.Applied.TunnelID == "" {
		return false
	}
	accountID := ""
	if in.CloudflareAccount != nil {
		accountID = in.CloudflareAccount.Spec.AccountID
	}
	if route.Status.ObservedGeneration == route.Generation &&
		route.Status.Applied.ObservedGeneration == route.Generation &&
		acceptedForGeneration(route.Status.Conditions, v1alpha1.PrivateNetworkConditionAccepted, route.Generation) {
		return route.Status.Applied.AccountID == "" || accountID == "" || route.Status.Applied.AccountID == accountID
	}
	if !allowPendingLKG || in.CloudflareAccount == nil ||
		route.Status.Applied.ObservedGeneration == 0 ||
		route.Status.Applied.AccountID == "" || accountID == "" ||
		route.Status.Applied.AccountID != accountID ||
		privateConditionSecurityRejected(route.Status.Conditions) {
		return false
	}
	appliedHostname := normalizePrivateHostname(route.Status.Applied.Hostname)
	nsName := route.Namespace
	req := authz.Request{PlatformObject: true}
	if route.Labels["flareway.bhyoo.com/platform-object"] == "true" {
		sourceNS := route.Labels["flareway.bhyoo.com/source-namespace"]
		if sourceNS == "" {
			return false
		}
		nsName = sourceNS
		req = authz.Request{
			Hostname:       appliedHostname,
			Exposure:       v1alpha1.ExposurePrivate,
			PlatformObject: true,
			PrivateRoute:   &authz.PrivateRouteRequest{Kind: authz.PrivateRouteHostname, Labels: route.Labels},
		}
	}
	ns := namespaceByName(in.Namespaces, nsName)
	if ns == nil || !authz.Evaluate(in.CloudflareAccount, ns, req).Allowed {
		return false
	}
	return privateRouteTargetActiveAndAllowed(in, route.Namespace, route.Spec.TunnelRef, route.Spec.AllowedNamespaces, authz.PrivateRouteHostname, route.Labels, appliedHostname, route.Status.Applied.TunnelID)
}

func privateRoutesRequireWARP(in Inputs) bool {
	if in.CloudflareTunnel == nil || in.CloudflareTunnel.Spec.ManagementPolicy == v1alpha1.ManagementPolicyObserveOnly ||
		in.CloudflareTunnel.Status.DeletedAt != nil ||
		in.CloudflareTunnel.Status.TunnelID == "" || !in.CloudflareTunnel.Status.OwnershipVerified {
		return false
	}
	allowPendingLKG := allowPendingPrivateLKG(in.CloudflareAccount, in.CloudflareTunnel)
	tunnelID := in.CloudflareTunnel.Status.TunnelID
	for index := range in.NetworkRoutes {
		route := &in.NetworkRoutes[index]
		if networkRouteAppliedCurrentForInputs(route, in, allowPendingLKG) && route.Status.Applied.TunnelID == tunnelID {
			return true
		}
	}
	for index := range in.HostnameRoutes {
		route := &in.HostnameRoutes[index]
		if hostnameRouteAppliedCurrentForInputs(route, in, allowPendingLKG) && route.Status.Applied.TunnelID == tunnelID {
			return true
		}
	}
	return false
}

func routeTunnelDeleted(in Inputs, routeNamespace string, tunnelRef v1alpha1.TunnelReference, appliedTunnelID string) bool {
	if in.CloudflareTunnel != nil && in.CloudflareTunnel.Status.DeletedAt != nil &&
		appliedTunnelID != "" && in.CloudflareTunnel.Status.TunnelID == appliedTunnelID {
		return true
	}
	targetNS := routeNamespace
	if tunnelRef.Namespace != "" {
		targetNS = tunnelRef.Namespace
	}
	refKind := tunnelRef.Kind
	if refKind == "" {
		refKind = v1alpha1.TunnelReferenceKindCloudflareTunnel
	}
	key := types.NamespacedName{Namespace: targetNS, Name: tunnelRef.Name}
	switch refKind {
	case v1alpha1.TunnelReferenceKindCloudflareTunnel:
		tunnel := lookupActivePrivateCloudflareTunnel(in, key)
		return tunnel != nil && (!tunnel.DeletionTimestamp.IsZero() || tunnel.Status.DeletedAt != nil)
	case v1alpha1.TunnelReferenceKindWARPConnector:
		connector := lookupActivePrivateWARPConnector(in, key)
		return connector != nil && (!connector.DeletionTimestamp.IsZero() || connector.Status.DeletedAt != nil)
	default:
		return false
	}
}

func networkRouteByName(routes []v1alpha1.NetworkRoute, namespace, name string) *v1alpha1.NetworkRoute {
	for index := range routes {
		if routes[index].Namespace == namespace && routes[index].Name == name {
			return &routes[index]
		}
	}
	return nil
}

func hostnameRouteByName(routes []v1alpha1.HostnameRoute, namespace, name string) *v1alpha1.HostnameRoute {
	for index := range routes {
		if routes[index].Namespace == namespace && routes[index].Name == name {
			return &routes[index]
		}
	}
	return nil
}

func normalizePrivateHostname(value string) string {
	return strings.ToLower(strings.TrimSuffix(strings.TrimSpace(value), "."))
}
