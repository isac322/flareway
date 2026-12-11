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
	"fmt"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"

	v1alpha1 "github.com/isac322/flareway/api/v1alpha1"
	"github.com/isac322/flareway/internal/faults"
	"github.com/isac322/flareway/internal/freshness"
	"github.com/isac322/flareway/internal/gatewayapi"
)

type lkgEvaluationOptions struct {
	allowZoneMismatch bool
	requireAccountID  bool
}

// accessApplicationGenerationBound reports whether the AccessApplication's
// current spec.generation is the generation actively enforced on Cloudflare and
// the dataplane.
//
// An Accepted=True condition at application.Generation is bound immediately
// (for example, a policy-only gen-2 convergence before Envoy forwarding bumps
// AppliedGeneration). When Status.AppliedGeneration > 0, an in-flight gen-2
// edit in Pending/AccountUnavailable (Generation != AppliedGeneration) stays
// unbound (preserving gen-1 LKG) while gen-1 holding CloudflareError LKG stays
// bound. When Status.AppliedGeneration == 0 (legacy <= v0.7.1 bridge), fall back
// to ObservedGeneration/Accepted.
func accessApplicationGenerationBound(application *v1alpha1.AccessApplication) bool {
	if application == nil {
		return false
	}
	if conditionTrueAtGeneration(application.Status.Conditions, accessApplicationConditionAccepted, application.Generation) {
		return true
	}
	if application.Status.AppliedGeneration > 0 {
		return application.Status.ApplicationID != "" && application.Status.AppliedGeneration == application.Generation
	}
	if application.Status.ObservedGeneration != application.Generation {
		return false
	}
	acc := meta.FindStatusCondition(application.Status.Conditions, accessApplicationConditionAccepted)
	if acc == nil || acc.ObservedGeneration != application.Generation {
		return false
	}
	return acc.Reason == "AccountUnavailable" || acc.Reason == "Pending"
}

func (r *AccessApplicationReconciler) recordedBoundGatewayKeys(ctx context.Context, application *v1alpha1.AccessApplication, secrets []corev1.Secret) ([]types.NamespacedName, error) {
	keys := recordedGatewayKeys(application)
	seen := make(map[types.NamespacedName]struct{}, len(keys)+len(secrets))
	for _, k := range keys {
		seen[k] = struct{}{}
	}
	addKey := func(ns, name string) {
		if ns == "" || name == "" {
			return
		}
		key := types.NamespacedName{Namespace: ns, Name: name}
		if _, exists := seen[key]; exists {
			return
		}
		seen[key] = struct{}{}
		keys = append(keys, key)
	}
	if application != nil && r.Client != nil {
		for _, ancestor := range application.Status.Ancestors {
			if ancestor.AncestorRef.Kind == nil || string(*ancestor.AncestorRef.Kind) != "HTTPRoute" {
				continue
			}
			ns := application.Namespace
			if ancestor.AncestorRef.Namespace != nil && *ancestor.AncestorRef.Namespace != "" {
				ns = string(*ancestor.AncestorRef.Namespace)
			}
			routeKey := types.NamespacedName{Namespace: ns, Name: string(ancestor.AncestorRef.Name)}
			var route gatewayv1.HTTPRoute
			if err := r.Get(ctx, routeKey, &route); err != nil {
				if apierrors.IsNotFound(err) {
					continue
				}
				return nil, fmt.Errorf("get recorded ancestor HTTPRoute %s: %w", routeKey, err)
			}
			for _, parent := range route.Spec.ParentRefs {
				parentGroup := gatewayv1.GroupName
				if parent.Group != nil && *parent.Group != "" {
					parentGroup = string(*parent.Group)
				}
				parentKind := "Gateway"
				if parent.Kind != nil && *parent.Kind != "" {
					parentKind = string(*parent.Kind)
				}
				if parentGroup != gatewayv1.GroupName || parentKind != "Gateway" {
					continue
				}
				gwNS := route.Namespace
				if parent.Namespace != nil && *parent.Namespace != "" {
					gwNS = string(*parent.Namespace)
				}
				addKey(gwNS, string(parent.Name))
			}
		}
	}
	for i := range secrets {
		secret := &secrets[i]
		if !audSecretOwnedByApplication(secret, application) ||
			string(secret.Data[accessApplicationAUDReadyKey]) != "true" {
			continue
		}
		rawGW := string(secret.Data[v1alpha1.AccessApplicationGatewayNamespacedNameSecretKey])
		ns, name, ok := strings.Cut(rawGW, "/")
		if !ok {
			continue
		}
		addKey(ns, name)
	}
	return keys, nil
}

func recordedGatewayKeys(application *v1alpha1.AccessApplication) []types.NamespacedName {
	if application == nil {
		return nil
	}
	seen := make(map[types.NamespacedName]struct{}, len(application.Status.Ancestors))
	keys := make([]types.NamespacedName, 0, len(application.Status.Ancestors))
	for _, ancestor := range application.Status.Ancestors {
		kind := ""
		if ancestor.AncestorRef.Kind != nil {
			kind = string(*ancestor.AncestorRef.Kind)
		}
		if kind != "" && kind != "Gateway" {
			continue
		}
		ns := application.Namespace
		if ancestor.AncestorRef.Namespace != nil && *ancestor.AncestorRef.Namespace != "" {
			ns = string(*ancestor.AncestorRef.Namespace)
		}
		key := types.NamespacedName{Namespace: ns, Name: string(ancestor.AncestorRef.Name)}
		if key.Name == "" {
			continue
		}
		if _, ok := seen[key]; ok {
			continue
		}
		seen[key] = struct{}{}
		keys = append(keys, key)
	}
	return keys
}

func (r *AccessApplicationReconciler) recordedAncestorsLost(ctx context.Context, application *v1alpha1.AccessApplication) (bool, error) {
	if application == nil || r.Client == nil || len(application.Status.Ancestors) == 0 {
		return false, nil
	}
	checkedAny := false
	for _, ancestor := range application.Status.Ancestors {
		kind := ""
		if ancestor.AncestorRef.Kind != nil {
			kind = string(*ancestor.AncestorRef.Kind)
		}
		ns := application.Namespace
		if ancestor.AncestorRef.Namespace != nil && *ancestor.AncestorRef.Namespace != "" {
			ns = string(*ancestor.AncestorRef.Namespace)
		}
		key := types.NamespacedName{Namespace: ns, Name: string(ancestor.AncestorRef.Name)}
		switch kind {
		case "", "Gateway":
			checkedAny = true
			viable, err := r.isGatewayAncestorViable(ctx, key)
			if err != nil {
				return false, err
			}
			if viable {
				return false, nil
			}
		case "HTTPRoute":
			checkedAny = true
			var route gatewayv1.HTTPRoute
			if err := r.Get(ctx, key, &route); err != nil {
				if apierrors.IsNotFound(err) {
					continue
				}
				return false, fmt.Errorf("get recorded ancestor HTTPRoute %s: %w", key, err)
			}
			if !route.DeletionTimestamp.IsZero() {
				continue
			}
			for _, parent := range route.Spec.ParentRefs {
				parentGroup := gatewayv1.GroupName
				if parent.Group != nil && *parent.Group != "" {
					parentGroup = string(*parent.Group)
				}
				parentKind := "Gateway"
				if parent.Kind != nil && *parent.Kind != "" {
					parentKind = string(*parent.Kind)
				}
				if parentGroup != gatewayv1.GroupName || parentKind != "Gateway" {
					continue
				}
				gwNS := route.Namespace
				if parent.Namespace != nil && *parent.Namespace != "" {
					gwNS = string(*parent.Namespace)
				}
				gwKey := types.NamespacedName{Namespace: gwNS, Name: string(parent.Name)}
				viable, err := r.isGatewayAncestorViable(ctx, gwKey)
				if err != nil {
					return false, err
				}
				if viable {
					return false, nil
				}
			}
		case "NetworkRoute":
			checkedAny = true
			var route v1alpha1.NetworkRoute
			if err := r.Get(ctx, key, &route); err != nil {
				if apierrors.IsNotFound(err) {
					continue
				}
				return false, fmt.Errorf("get recorded ancestor NetworkRoute %s: %w", key, err)
			}
			if route.DeletionTimestamp.IsZero() {
				return false, nil
			}
		case "HostnameRoute":
			checkedAny = true
			var route v1alpha1.HostnameRoute
			if err := r.Get(ctx, key, &route); err != nil {
				if apierrors.IsNotFound(err) {
					continue
				}
				return false, fmt.Errorf("get recorded ancestor HostnameRoute %s: %w", key, err)
			}
			if route.DeletionTimestamp.IsZero() {
				return false, nil
			}
		}
	}
	return checkedAny, nil
}

func (r *AccessApplicationReconciler) isGatewayAncestorViable(ctx context.Context, key types.NamespacedName) (bool, error) {
	var gateway gatewayv1.Gateway
	if err := r.Get(ctx, key, &gateway); err != nil {
		if apierrors.IsNotFound(err) {
			return false, nil
		}
		return false, fmt.Errorf("get recorded ancestor Gateway %s: %w", key, err)
	}
	if !gateway.DeletionTimestamp.IsZero() {
		return false, nil
	}
	var gatewayClass gatewayv1.GatewayClass
	if err := r.Get(ctx, types.NamespacedName{Name: string(gateway.Spec.GatewayClassName)}, &gatewayClass); err != nil {
		if apierrors.IsNotFound(err) {
			return false, nil
		}
		return false, fmt.Errorf("get recorded ancestor GatewayClass %q: %w", gateway.Spec.GatewayClassName, err)
	}
	if gatewayClass.Spec.ControllerName != gatewayapi.ControllerName {
		return false, nil
	}
	tunnel, err := r.gatewayTunnel(ctx, &gateway)
	if err != nil {
		return false, err
	}
	if tunnel == nil || !tunnel.DeletionTimestamp.IsZero() {
		return false, nil
	}
	return true, nil
}

func (r *AccessApplicationReconciler) evaluateAccessApplicationLKG(
	ctx context.Context,
	application *v1alpha1.AccessApplication,
	resolved accessApplicationContext,
	opts lkgEvaluationOptions,
) (bool, error) {
	if application == nil || !application.DeletionTimestamp.IsZero() {
		return false, nil
	}
	if _, latched := application.Annotations[accessApplicationRevocationAnnotation]; latched {
		return false, nil
	}
	if application.Status.ApplicationID == "" || application.Status.ObservedGeneration == 0 {
		return false, nil
	}
	if effectiveManagementPolicy(application.Spec.ManagementPolicy) != v1alpha1.ManagementPolicyObserveOnly &&
		!application.Status.OwnershipVerified {
		return false, nil
	}
	if resolved.account != nil {
		if resolved.account.Status.Verified.AccountID != "" &&
			resolved.account.Status.Verified.AccountID != resolved.account.Spec.AccountID {
			return false, nil
		}
		if len(resolved.gateways) > 0 && !resolved.tunnelAccountsMatch {
			return false, nil
		}
		if _, _, err := r.parseVerifiedRemoteAttempt(ctx, application, resolved.account.Spec.AccountID); err != nil {
			if faults.ClassOf(err).IsSecurity() {
				return false, nil
			}
			return false, err
		}
		if r.Client != nil && application.UID != "" {
			secrets, err := r.listApplicationAUDSecrets(ctx, application)
			if err != nil {
				return false, err
			}
			for index := range secrets {
				if !audSecretOwnedByApplication(&secrets[index], application) {
					continue
				}
				if gotAccount := string(secrets[index].Data[v1alpha1.AccessApplicationAccountIDSecretKey]); gotAccount != "" && gotAccount != resolved.account.Spec.AccountID {
					return false, nil
				}
			}
			if len(application.Status.DataPlanes) > 0 {
				handoffGateways := resolved.gateways
				if !accessApplicationGenerationBound(application) || len(handoffGateways) == 0 {
					recorded, recErr := r.recordedBoundGatewayKeys(ctx, application, secrets)
					if recErr != nil {
						return false, recErr
					}
					handoffGateways = recorded
				}
				// B6 fail-closed: an app with active DataPlanes must retain verifiable
				// AUD handoff targets; zero resolvable gateways means all AUD handoffs
				// disappeared or became unreachable.
				if len(handoffGateways) == 0 {
					return false, nil
				}
				handoffReady, handoffErr := r.audHandoffsPresentForAccount(ctx, application, handoffGateways, resolved.account.Spec.AccountID, opts.requireAccountID)
				if handoffErr != nil {
					return false, handoffErr
				}
				if !handoffReady {
					return false, nil
				}
			}
		}
		if !opts.allowZoneMismatch && accessApplicationZoneRecorded(application) && resolved.scopeOK && application.Status.ZoneID != resolved.scope.ZoneID {
			return false, nil
		}
	}
	return true, nil
}

func (r *AccessApplicationReconciler) preserveAccessApplicationLKG(
	ctx context.Context,
	application *v1alpha1.AccessApplication,
	reason, message string,
	base gatewayapi.AccessApplicationCompilation,
	requeueAfter time.Duration,
) (ctrl.Result, error) {
	forgetGate(r.Invalidator, "AccessApplication", client.ObjectKeyFromObject(application))
	if reason == "" {
		reason = "Pending"
	}
	retained := statusCompilation(application, rejectedFrom(base, reason, message))
	retained.TargetLoss = gatewayapi.AccessTargetLossNone
	status := r.desiredStatus(application, retained, application.Status.ApplicationID, application.Status.BypassApplications, false)
	preserveLatchedDataPlaneStatus(&status, application)
	if r.Recorder != nil {
		r.Recorder.Eventf(application, nil, corev1.EventTypeWarning, reason, "ReconcileAccessApplication", "%s; preserving last-known-good Access enforcement", message)
	}
	if patchErr := r.patchStatus(ctx, application, status); patchErr != nil {
		return ctrl.Result{}, patchErr
	}
	if requeueAfter > 0 {
		return ctrl.Result{RequeueAfter: requeueAfter}, nil
	}
	return ctrl.Result{}, nil
}

func (r *AccessApplicationReconciler) remoteAuditRequeueInterval() time.Duration {
	if d := r.Freshness.TTL(freshness.GradeAuthz); d > 0 {
		return d
	}
	return accessApplicationRequeue
}

func (r *AccessApplicationReconciler) lkgAuditRequeue(
	ctx context.Context,
	application *v1alpha1.AccessApplication,
	resolved accessApplicationContext,
	explicit time.Duration,
) (time.Duration, error) {
	if explicit > 0 {
		return explicit, nil
	}
	if !resolved.accountReady || resolved.account == nil || application == nil || application.Status.ApplicationID == "" {
		return 0, nil
	}
	hasRemote, err := r.hasRetainedRemotePolicies(ctx, application)
	if err != nil {
		return 0, err
	}
	if !hasRemote {
		return 0, nil
	}
	return r.remoteAuditRequeueInterval(), nil
}

func (r *AccessApplicationReconciler) hasRetainedRemotePolicies(ctx context.Context, application *v1alpha1.AccessApplication) (bool, error) {
	if application == nil || application.Status.ApplicationID == "" {
		return false, nil
	}
	if effectiveManagementPolicy(application.Spec.ManagementPolicy) == v1alpha1.ManagementPolicyObserveOnly {
		return true, nil
	}
	for _, key := range application.Status.AppliedPolicies {
		switch {
		case strings.HasPrefix(key, "ext:"):
			return true, nil
		case strings.HasPrefix(key, "ref:"):
			if r.Client == nil {
				continue
			}
			rest := strings.TrimPrefix(key, "ref:")
			policyNS, policyName, ok := strings.Cut(rest, "/")
			if !ok || policyNS == "" || policyName == "" {
				continue
			}
			var pol v1alpha1.AccessPolicy
			if err := r.Get(ctx, types.NamespacedName{Namespace: policyNS, Name: policyName}, &pol); err != nil {
				if apierrors.IsNotFound(err) {
					continue
				}
				return false, fmt.Errorf("get retained AccessPolicy %s/%s: %w", policyNS, policyName, err)
			}
			if effectiveManagementPolicy(pol.Spec.ManagementPolicy) == v1alpha1.ManagementPolicyObserveOnly {
				return true, nil
			}
		}
	}
	if len(application.Status.AppliedPolicies) == 0 && accessApplicationGenerationBound(application) {
		for _, ref := range application.Spec.Policies {
			if ref.ExternalRef != nil && ref.ExternalRef.PolicyID != "" {
				return true, nil
			}
			if ref.PolicyRef != nil && ref.PolicyRef.Name != "" && r.Client != nil {
				ns := ref.PolicyRef.Namespace
				if ns == "" {
					ns = application.Namespace
				}
				var pol v1alpha1.AccessPolicy
				if err := r.Get(ctx, types.NamespacedName{Namespace: ns, Name: ref.PolicyRef.Name}, &pol); err != nil {
					if apierrors.IsNotFound(err) {
						continue
					}
					return false, fmt.Errorf("get bound AccessPolicy %s/%s: %w", ns, ref.PolicyRef.Name, err)
				}
				if effectiveManagementPolicy(pol.Spec.ManagementPolicy) == v1alpha1.ManagementPolicyObserveOnly {
					return true, nil
				}
			}
		}
	}
	return false, nil
}

func canFreezeAccessApplicationOnAccountOutage(
	application *v1alpha1.AccessApplication,
	resolved accessApplicationContext,
	handoffReady bool,
) bool {
	if application == nil || resolved.account == nil || !resolved.scopeOK || !handoffReady {
		return false
	}
	if len(resolved.gateways) > 0 && !resolved.tunnelAccountsMatch {
		return false
	}
	if application.Status.ApplicationID == "" || !application.Status.OwnershipVerified ||
		application.Status.ObservedGeneration != application.Generation ||
		!accessApplicationGenerationBound(application) {
		return false
	}
	if _, latched := application.Annotations[accessApplicationRevocationAnnotation]; latched {
		return false
	}
	verified := resolved.account.Status.Verified
	if verified.AccountID != "" {
		if verified.AccountID != resolved.account.Spec.AccountID {
			return false
		}
	} else if !legacyVerifiedAccountUnchanged(resolved.account) {
		return false
	}
	if verified.TeamName == "" || verified.AuthDomain == "" {
		return false
	}
	return true
}
