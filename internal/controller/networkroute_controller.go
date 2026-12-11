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
	"errors"
	"fmt"
	"net/netip"
	"time"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/equality"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/builder"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"
	"sigs.k8s.io/controller-runtime/pkg/event"
	"sigs.k8s.io/controller-runtime/pkg/handler"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"
	"sigs.k8s.io/controller-runtime/pkg/recorder"
	"sigs.k8s.io/controller-runtime/pkg/source"

	v1alpha1 "github.com/isac322/flareway/api/v1alpha1"
	"github.com/isac322/flareway/internal/authz"
	flarecloudflare "github.com/isac322/flareway/internal/cloudflare"
	"github.com/isac322/flareway/internal/freshness"
)

// NetworkRouteReconciler manages Cloudflare private CIDR routes.
type NetworkRouteReconciler struct {
	client.Client
	Scheme              *runtime.Scheme
	NewCloudflareClient NewPrivateNetworkCloudflareClient
	Now                 func() time.Time
	Recorder            recorder.EventRecorder
	DriftPolicy         DriftPolicy
	Freshness           freshness.Policy
	Invalidator         *freshness.Latch
	SweepEvents         <-chan event.GenericEvent
}

// +kubebuilder:rbac:groups=flareway.bhyoo.com,resources=networkroutes;virtualnetworks;cloudflaretunnels;warpconnectors;cloudflareaccounts,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups=flareway.bhyoo.com,resources=networkroutes/status,verbs=get;update;patch
// +kubebuilder:rbac:groups=flareway.bhyoo.com,resources=networkroutes/finalizers,verbs=update;patch
// +kubebuilder:rbac:groups="",resources=secrets;namespaces,verbs=get;list;watch

// Reconcile converges one NetworkRoute with its Cloudflare private network route.
func (r *NetworkRouteReconciler) Reconcile(ctx context.Context, request ctrl.Request) (ctrl.Result, error) {
	object := new(v1alpha1.NetworkRoute)
	if err := r.Get(ctx, request.NamespacedName, object); err != nil {
		return ctrl.Result{}, releaseGoneObject(r.Invalidator, "NetworkRoute", request.NamespacedName, err)
	}
	if !object.DeletionTimestamp.IsZero() {
		return r.reconcileDelete(ctx, object)
	}
	if !controllerutil.ContainsFinalizer(object, v1alpha1.NetworkRouteFinalizer) {
		base := client.MergeFrom(object.DeepCopy())
		controllerutil.AddFinalizer(object, v1alpha1.NetworkRouteFinalizer)
		if err := r.Patch(ctx, object, base); err != nil {
			return ctrl.Result{}, fmt.Errorf("add NetworkRoute finalizer: %w", err)
		}
		return ctrl.Result{}, nil
	}

	prefix, err := parseMaskedPrefix(object.Spec.Network)
	if err != nil {
		return r.finishError(ctx, object, privateInvalid("Invalid", "%v", err))
	}
	account, err := loadPrivateAccountObject(ctx, r.Client, object.Spec.AccountRef.Name)
	if err != nil {
		return r.finishError(ctx, object, err)
	}
	if _, err = authorizePrivateNamespace(ctx, r.Client, account, object.Namespace, authz.Request{PlatformObject: true}); err != nil {
		return r.finishError(ctx, object, err)
	}
	if err = validatePrivateTunnelTargetLocal(ctx, r.Client, account, object.Namespace, object.Spec.TunnelRef, object.Spec.AllowedNamespaces, authz.PrivateRouteNetwork, object.Labels, ""); err != nil {
		return r.finishError(ctx, object, err)
	}
	if err = requirePrivateAccountReady(account); err != nil {
		return r.finishError(ctx, object, err)
	}
	tunnel, err := resolvePrivateTunnel(ctx, r.Client, account, object.Namespace, object.Spec.TunnelRef, object.Spec.AllowedNamespaces, authz.PrivateRouteNetwork, object.Labels, "")
	if err != nil {
		return r.finishError(ctx, object, err)
	}
	virtualNetworkID := ""
	if object.Spec.VirtualNetworkRef != nil {
		virtualNetwork, resolveErr := resolvePrivateVirtualNetwork(ctx, r.Client, account, object.Namespace, object.Spec.VirtualNetworkRef.Name)
		if resolveErr != nil {
			return r.finishError(ctx, object, resolveErr)
		}
		virtualNetworkID = virtualNetwork.Status.VirtualNetworkID
	}
	if err = r.checkOverlap(ctx, account, object, prefix, virtualNetworkID); err != nil {
		return r.finishError(ctx, object, err)
	}
	ownerComment, err := privateOwnerComment(ctx, r.Client, object, object.Spec.Comment)
	if err != nil {
		return r.finishError(ctx, object, err)
	}
	api, err := privateNetworkClient(ctx, r.Client, account, r.NewCloudflareClient)
	if err != nil {
		return r.finishError(ctx, object, err)
	}

	input := flarecloudflare.NetworkRouteInput{
		Network: prefix.String(), TunnelID: tunnel.id, TunnelType: tunnel.tunnelType,
		VirtualNetworkID: virtualNetworkID, Comment: ownerComment,
	}
	if effectivePrivateManagementPolicy(object.Spec.ManagementPolicy) == v1alpha1.ManagementPolicyObserveOnly {
		if object.Spec.ExternalRef == nil || object.Spec.ExternalRef.RouteID == "" {
			return r.finishError(ctx, object, privateInvalid("Invalid", "management policy ObserveOnly requires externalRef.routeId"))
		}
		remote, getErr := api.GetNetworkRoute(ctx, object.Spec.ExternalRef.RouteID)
		if getErr != nil {
			return r.finishRemoteError(ctx, object, classifyRemoteRefError(getErr, "TargetNotFound", externalRefNotFoundRequeue, "get Cloudflare network route"))
		}
		owned := object.Status.OwnershipVerified && object.Status.RouteID == remote.ID
		if conflict := validateObservedNetworkRoute(input, remote); conflict != "" {
			return ctrl.Result{}, r.patchStatus(ctx, object, "", remote, owned, false, metav1.ConditionFalse, "Conflict", conflict)
		}
		lookup, lookupErr := r.resolveNetworkRouteIPLookup(ctx, api, object, account)
		if lookupErr != nil {
			return r.finishIPLookupError(ctx, object, account.Spec.AccountID, remote, owned, true, lookupErr)
		}
		return ctrl.Result{}, r.patchStatusWithIPLookup(ctx, object, account.Spec.AccountID, remote, lookup, owned, true, metav1.ConditionTrue, "Observed", "Network route is observed without mutation")
	}
	clusterID := gateClusterID(ctx, r.Client)
	decision := evaluateGate(r.Freshness, r.Invalidator, freshness.GradeTraffic, gateInput{
		Kind: "NetworkRoute", Namespace: object.Namespace, Name: object.Name,
		UID: object.UID, RemoteID: object.Status.RouteID,
		AccountID: account.Spec.AccountID, ClusterID: clusterID,
		Spec: struct {
			Spec  any `json:"spec"`
			Input any `json:"input"`
		}{Spec: object.Spec, Input: input},
		Generation:         object.Generation,
		ObservedGeneration: object.Status.ObservedGeneration,
		Conditions:         object.Status.Conditions,
	}, object.Status.AppliedHash, object.Status.AppliedAt, r.now())
	if decision.Open && appliedCheckpointCurrent(object.Generation, object.Status.Applied.ObservedGeneration, object.Status.Applied.AccountID, account.Spec.AccountID) {
		return ctrl.Result{RequeueAfter: decision.Requeue}, nil
	}
	remote, driftHeld, err := r.ensureManaged(ctx, api, account.Spec.AccountID, object, input)
	if err != nil {
		if privateIsValidationError(err) && remote.ID != "" {
			owned := object.Status.OwnershipVerified || privateCommentOwnedBy(remote.Comment, input.Comment)
			return ctrl.Result{}, r.patchStatus(ctx, object, "", remote, owned, false, metav1.ConditionFalse, privateErrorReason(err), privateErrorMessage(err))
		}
		if privateIsValidationError(err) {
			return r.finishError(ctx, object, err)
		}
		return r.finishRemoteError(ctx, object, err)
	}
	if driftHeld {
		return ctrl.Result{}, nil
	}
	lookup, lookupErr := r.resolveNetworkRouteIPLookup(ctx, api, object, account)
	if lookupErr != nil {
		return r.finishIPLookupError(ctx, object, account.Spec.AccountID, remote, true, true, lookupErr)
	}
	if err := r.patchStatusWithIPLookup(ctx, object, account.Spec.AccountID, remote, lookup, true, true, metav1.ConditionTrue, "Ready", "Network route is synchronized"); err != nil {
		return ctrl.Result{}, err
	}
	stamp := newGateStamp(decision.DesiredHash, r.now())
	if object.Spec.IPLookup == nil {
		// ListNetworkRoutes returns every field this pass compared. An
		// ipLookup route also reads LookupNetworkRoute, whose answer the
		// listed route cannot show, so it keeps its own per-TTL verify.
		stamp = stamp.withContent(contentBaseline(func(listed any) bool {
			route, ok := listed.(flarecloudflare.NetworkRoute)
			return ok && route.ID == remote.ID && !route.Deleted &&
				privateCommentOwnedBy(route.Comment, input.Comment) &&
				validatePrivateTunnelType(input.TunnelType, route.TunnelType, "network route", route.ID) == "" &&
				!networkRouteNeedsUpdate(input, route)
		}, remote))
	}
	if err := persistGateStamp(ctx, r.Client, r.Invalidator, object, stamp); err != nil {
		return ctrl.Result{}, err
	}
	clearGate(r.Invalidator, "NetworkRoute", request.NamespacedName)
	return ctrl.Result{RequeueAfter: r.Freshness.TTL(freshness.GradeTraffic)}, nil
}

func (r *NetworkRouteReconciler) ensureManaged(ctx context.Context, api flarecloudflare.NetworkRouteAPI, accountID string, object *v1alpha1.NetworkRoute, input flarecloudflare.NetworkRouteInput) (flarecloudflare.NetworkRoute, bool, error) {
	priorID := object.Status.RouteID
	id := priorID
	var remote flarecloudflare.NetworkRoute
	if id == "" {
		switch {
		case object.Spec.Adoption.Mode == v1alpha1.AdoptionModeAdoptByID:
			if object.Spec.ExternalRef == nil || object.Spec.ExternalRef.RouteID == "" {
				return flarecloudflare.NetworkRoute{}, false, privateInvalid("Invalid", "adoption mode AdoptById requires externalRef.routeId")
			}
			id = object.Spec.ExternalRef.RouteID
			observed, err := api.GetNetworkRoute(ctx, id)
			if err != nil {
				return flarecloudflare.NetworkRoute{}, false, err
			}
			if conflict := validateAdoptedNetworkRoute(input, observed); conflict != "" {
				return observed, false, privateInvalid("Conflict", "%s", conflict)
			}
			remote = observed
		case object.Spec.ExternalRef != nil:
			return flarecloudflare.NetworkRoute{}, false, privateInvalid("Conflict", "managed externalRef requires adoption.mode AdoptById")
		default:
			recovered, found, err := findOwnedNetworkRoute(ctx, api, input.Comment)
			if err != nil {
				return flarecloudflare.NetworkRoute{}, false, err
			}
			if found {
				id, remote = recovered.ID, recovered
				break
			}
			created, createErr := api.CreateNetworkRoute(ctx, input)
			if createErr != nil {
				return flarecloudflare.NetworkRoute{}, false, createErr
			}
			id, remote = created.ID, created
		}
	} else {
		if !object.Status.OwnershipVerified {
			return flarecloudflare.NetworkRoute{}, false, privateInvalid("Conflict", "remote network route ID is not verified as owned or adopted")
		}
		observed, err := api.GetNetworkRoute(ctx, id)
		if err != nil {
			return flarecloudflare.NetworkRoute{}, false, err
		}
		if !privateCommentOwnedBy(observed.Comment, input.Comment) {
			return observed, false, privateInvalid("Conflict", "remote network route %q no longer carries this object's ownership comment", id)
		}
		remote = observed
	}
	if id == "" || remote.ID == "" {
		return remote, false, privateInvalid("Conflict", "the Cloudflare service returned a network route without an ID")
	}
	if remote.Deleted {
		return remote, false, privateInvalid("Conflict", "remote network route %q is deleted", id)
	}
	if conflict := validatePrivateTunnelType(input.TunnelType, remote.TunnelType, "network route", remote.ID); conflict != "" {
		return remote, false, privateInvalid("Conflict", "%s", conflict)
	}
	if !networkRouteNeedsUpdate(input, remote) {
		return remote, false, nil
	}
	if priorID != "" {
		shouldHold, alreadyHeld, holdMessage := evaluateOutOfBandDrift(
			r.DriftPolicy, r.Recorder, r.Invalidator, "NetworkRoute", object, "ReconcileNetworkRoute",
			fmt.Sprintf("Network route changed out of band: remote route %s", id),
			object.Generation, object.Status.Applied.ObservedGeneration, object.Status.Applied.AccountID, accountID,
			object.Status.Conditions, v1alpha1.PrivateNetworkConditionReady,
		)
		if shouldHold {
			if !alreadyHeld {
				base := client.MergeFrom(object.DeepCopy())
				object.Status.ObservedGeneration = object.Generation
				object.Status.Conditions = preserveAcceptedCondition(object.Status.Conditions, object.Generation, v1alpha1.PrivateNetworkConditionAccepted, v1alpha1.PrivateNetworkConditionReady, "DriftHold", holdMessage, nil, r.now())
				if patchErr := r.Status().Patch(ctx, object, base); patchErr != nil {
					return remote, false, patchErr
				}
			}
			return remote, true, nil
		}
	} else if patchErr := r.patchStatus(ctx, object, accountID, remote, true, false, metav1.ConditionFalse, "Updating", "Checkpointing recovered network route before update"); patchErr != nil {
		return remote, false, patchErr
	}
	updated, err := api.UpdateNetworkRoute(ctx, id, input)
	if err != nil {
		return flarecloudflare.NetworkRoute{}, false, err
	}
	// The update re-reads the route. A read-back that differs from what was
	// written means another writer changed the route between the write and
	// the read; recording it would claim a target this pass never applied.
	if networkRouteNeedsUpdate(input, updated) {
		return flarecloudflare.NetworkRoute{}, false, fmt.Errorf("remote network route %q changed while it was being updated; retrying", id)
	}
	return updated, false, nil
}

func findOwnedNetworkRoute(ctx context.Context, api flarecloudflare.NetworkRouteAPI, comment string) (flarecloudflare.NetworkRoute, bool, error) {
	remotes, err := api.ListNetworkRoutes(ctx)
	if err != nil {
		return flarecloudflare.NetworkRoute{}, false, err
	}
	var found flarecloudflare.NetworkRoute
	for i := range remotes {
		if remotes[i].Deleted || !privateCommentOwnedBy(remotes[i].Comment, comment) {
			continue
		}
		if found.ID != "" {
			return flarecloudflare.NetworkRoute{}, false, privateInvalid("Conflict", "multiple remote network routes carry ownership comment %q", comment)
		}
		found = remotes[i]
	}
	return found, found.ID != "", nil
}

func validateObservedNetworkRoute(input flarecloudflare.NetworkRouteInput, remote flarecloudflare.NetworkRoute) string {
	if remote.Deleted {
		return fmt.Sprintf("remote network route %q is deleted", remote.ID)
	}
	if conflict := validatePrivateTunnelType(input.TunnelType, remote.TunnelType, "network route", remote.ID); conflict != "" {
		return conflict
	}
	if remote.Network != input.Network || remote.TunnelID != input.TunnelID ||
		input.VirtualNetworkID != "" && remote.VirtualNetworkID != input.VirtualNetworkID {
		return fmt.Sprintf("remote network route target (%s, %s, %s) does not match resolved target (%s, %s, %s)", remote.Network, remote.TunnelID, remote.VirtualNetworkID, input.Network, input.TunnelID, input.VirtualNetworkID)
	}
	return ""
}

func validateAdoptedNetworkRoute(input flarecloudflare.NetworkRouteInput, remote flarecloudflare.NetworkRoute) string {
	return validateObservedNetworkRoute(input, remote)
}

func networkRouteNeedsUpdate(input flarecloudflare.NetworkRouteInput, remote flarecloudflare.NetworkRoute) bool {
	return remote.Network != input.Network ||
		remote.TunnelID != input.TunnelID ||
		input.VirtualNetworkID != "" && remote.VirtualNetworkID != input.VirtualNetworkID ||
		remote.Comment != input.Comment
}

func (r *NetworkRouteReconciler) checkOverlap(ctx context.Context, account *v1alpha1.CloudflareAccount, object *v1alpha1.NetworkRoute, prefix netip.Prefix, virtualNetworkID string) error {
	var list v1alpha1.NetworkRouteList
	if err := r.List(ctx, &list); err != nil {
		return err
	}
	thisKey := client.ObjectKeyFromObject(object)
	for i := range list.Items {
		other := &list.Items[i]
		if other.UID == object.UID || other.Spec.AccountRef.Name != object.Spec.AccountRef.Name {
			continue
		}
		otherKey := client.ObjectKeyFromObject(other)
		if other.Status.RouteID != "" {
			applied := other.Status.Applied
			claimSource, claimNetwork, claimVirtualNetworkID := "applied", applied.Network, applied.VirtualNetworkID
			if claimNetwork == "" {
				claimSource, claimNetwork, claimVirtualNetworkID = "observed", other.Status.Network, other.Status.VirtualNetworkID
			}
			if claimNetwork == "" {
				return privateInvalid("Invalid", "NetworkRoute %s has no recorded remote network identity", otherKey)
			}
			otherPrefix, err := parseMaskedPrefix(claimNetwork)
			if err != nil {
				return privateInvalid("Invalid", "NetworkRoute %s has invalid %s network %q: %v", otherKey, claimSource, claimNetwork, err)
			}
			if !prefixesOverlap(prefix, otherPrefix) {
				continue
			}
			if other.Spec.VirtualNetworkRef != nil && claimVirtualNetworkID == "" {
				return privateInvalid("Invalid", "NetworkRoute %s has an incomplete %s claim", otherKey, claimSource)
			}
			sameVirtualNetwork := claimVirtualNetworkID == virtualNetworkID
			if virtualNetworkID == "" && object.Spec.VirtualNetworkRef == nil && other.Spec.VirtualNetworkRef == nil {
				sameVirtualNetwork = claimSource == "observed" || applied.ObservedGeneration == other.Generation
			}
			if sameVirtualNetwork {
				return privateInvalid("Invalid", "network %s overlaps %s NetworkRoute %s network %s in the same virtual network", prefix, claimSource, otherKey, otherPrefix)
			}
			continue
		}
		if !other.DeletionTimestamp.IsZero() || object.Status.RouteID != "" ||
			effectivePrivateManagementPolicy(other.Spec.ManagementPolicy) == v1alpha1.ManagementPolicyObserveOnly {
			continue
		}
		if account != nil {
			if _, authErr := authorizePrivateNamespace(ctx, r.Client, account, other.Namespace, authz.PlatformObjectRequest()); authErr != nil {
				if privateIsValidationError(authErr) {
					continue
				}
				return authErr
			}
			if _, _, authErr := authorizePrivateTunnelTarget(ctx, r.Client, account, other.Namespace, other.Spec.TunnelRef, other.Spec.AllowedNamespaces, authz.PrivateRouteNetwork, other.Labels, ""); authErr != nil {
				if reason := privateErrorReason(authErr); reason == authz.ReasonRefNotPermitted || reason == authz.ReasonUnsupportedValue {
					continue
				}
				if !privateIsValidationError(authErr) {
					return authErr
				}
			}
		}
		if privateVirtualNetworkReferenceName(other.Spec.VirtualNetworkRef) != privateVirtualNetworkReferenceName(object.Spec.VirtualNetworkRef) {
			continue
		}
		if other.Spec.VirtualNetworkRef != nil && other.Namespace != object.Namespace {
			continue
		}
		otherPrefix, err := parseMaskedPrefix(other.Spec.Network)
		if err != nil || !prefixesOverlap(prefix, otherPrefix) {
			continue
		}
		if privateObjectPrecedes(other.CreationTimestamp, otherKey, object.CreationTimestamp, thisKey) {
			return privateInvalid("Invalid", "network %s overlaps earlier unprogrammed NetworkRoute %s network %s in the same virtual network", prefix, otherKey, otherPrefix)
		}
	}
	return nil
}

func (r *NetworkRouteReconciler) reconcileDelete(ctx context.Context, object *v1alpha1.NetworkRoute) (ctrl.Result, error) {
	if !controllerutil.ContainsFinalizer(object, v1alpha1.NetworkRouteFinalizer) {
		return ctrl.Result{}, nil
	}
	failDelete := func(err error, defaultReason string) (ctrl.Result, error) {
		return finishCleanupError(err, defaultReason, func(reason, message string) error {
			return r.patchCleanupBlocked(ctx, object, reason, message)
		})
	}
	if effectivePrivateManagementPolicy(object.Spec.ManagementPolicy) != v1alpha1.ManagementPolicyObserveOnly &&
		effectivePrivateDeletionPolicy(object.Spec.DeletionPolicy) == v1alpha1.DeletionPolicyDelete &&
		object.Status.RouteID != "" && object.Status.OwnershipVerified {
		account, err := loadPrivateAccount(ctx, r.Client, object.Spec.AccountRef.Name)
		if err != nil {
			return failDelete(err, "CredentialsUnavailable")
		}
		if err = checkDeleteAccountMatch("NetworkRoute", object.Status.Applied.AccountID, account.Spec.AccountID); err != nil {
			return failDelete(err, "AccountMismatch")
		}
		ownerComment, err := privateOwnerComment(ctx, r.Client, object, object.Spec.Comment)
		if err != nil {
			return failDelete(err, "RemoteError")
		}
		api, err := privateNetworkClient(ctx, r.Client, account, r.NewCloudflareClient)
		if err != nil {
			return failDelete(err, "CredentialsUnavailable")
		}
		remote, err := api.GetNetworkRoute(ctx, object.Status.RouteID)
		if err != nil {
			if !flarecloudflare.IsNotFound(err) {
				return failDelete(err, "RemoteError")
			}
		} else if !remote.Deleted {
			if !privateCommentOwnedBy(remote.Comment, ownerComment) {
				return failDelete(newPollWaitError("Conflict", privateNetworkRequeue, nil, "refusing to delete network route %q without this object's ownership comment", remote.ID), "Conflict")
			}
			expectedTunnelType, typeErr := privateTunnelTypeForReference(object.Spec.TunnelRef.Kind)
			if typeErr != nil {
				return failDelete(typeErr, "Invalid")
			}
			recordedType := object.Status.Applied.TunnelType
			if recordedType == "" {
				recordedType = object.Status.TunnelType
			}
			if recordedType != "" && recordedType != privateTunnelRemoteType(expectedTunnelType) {
				return failDelete(privateInvalid("Conflict", "refusing to delete network route after tunnelRef.kind changed from %q to %q", recordedType, privateTunnelRemoteType(expectedTunnelType)), "Conflict")
			}
			var candidates []flarecloudflare.NetworkRouteInput
			if object.Status.Applied.Network != "" {
				candidates = append(candidates, flarecloudflare.NetworkRouteInput{
					Network: object.Status.Applied.Network, TunnelID: object.Status.Applied.TunnelID,
					TunnelType: expectedTunnelType, VirtualNetworkID: object.Status.Applied.VirtualNetworkID,
				})
			}
			if object.Status.Network != "" {
				candidates = append(candidates, flarecloudflare.NetworkRouteInput{
					Network: object.Status.Network, TunnelID: object.Status.TunnelID,
					TunnelType: expectedTunnelType, VirtualNetworkID: object.Status.VirtualNetworkID,
				})
			}
			if len(candidates) == 0 {
				return failDelete(privateInvalid("Conflict", "refusing to delete network route %q without a recorded remote identity", remote.ID), "Conflict")
			}
			matched := false
			var conflict string
			for _, candidate := range candidates {
				if conflict = validateObservedNetworkRoute(candidate, remote); conflict == "" {
					matched = true
					break
				}
			}
			if !matched {
				return failDelete(newPollWaitError("Conflict", privateNetworkRequeue, nil, "refusing to delete changed network route: %s", conflict), "Conflict")
			}
			if err = ignoreRemoteNotFound(api.DeleteNetworkRoute(ctx, object.Status.RouteID)); err != nil {
				if flarecloudflare.IsConflict(err) {
					return failDelete(newPollWaitError("Conflict", privateNetworkRequeue, err, "%s", err.Error()), "Conflict")
				}
				return failDelete(err, "RemoteError")
			}
		}
	}
	base := client.MergeFrom(object.DeepCopy())
	controllerutil.RemoveFinalizer(object, v1alpha1.NetworkRouteFinalizer)
	if err := r.Patch(ctx, object, base); err != nil {
		return ctrl.Result{}, err
	}
	return ctrl.Result{}, nil
}

func (r *NetworkRouteReconciler) patchCleanupBlocked(ctx context.Context, object *v1alpha1.NetworkRoute, reason, message string) error {
	before := object.DeepCopy()
	object.Status.ObservedGeneration = object.Generation
	object.Status.Conditions = mergeAccessConditions(object.Status.Conditions, r.now(),
		privateCondition(object.Generation, "CleanupBlocked", metav1.ConditionTrue, reason, message),
		privateCondition(object.Generation, v1alpha1.PrivateNetworkConditionReady, metav1.ConditionFalse, "CleanupBlocked", message),
	)
	if equality.Semantic.DeepEqual(before.Status, object.Status) {
		return nil
	}
	return r.Status().Patch(ctx, object, client.MergeFrom(before))
}

func (r *NetworkRouteReconciler) resolveNetworkRouteIPLookup(ctx context.Context, api flarecloudflare.NetworkRouteIPAPI, object *v1alpha1.NetworkRoute, account *v1alpha1.CloudflareAccount) (*v1alpha1.NetworkRouteIPLookupStatus, error) {
	if object.Spec.IPLookup == nil {
		return nil, nil
	}
	ip, err := netip.ParseAddr(object.Spec.IPLookup.IP)
	if err != nil {
		return nil, privateInvalid("Invalid", "ipLookup.ip %q is not a valid IP address: %v", object.Spec.IPLookup.IP, err)
	}
	virtualNetworkID := ""
	if object.Spec.IPLookup.VirtualNetworkRef != nil {
		virtualNetwork, resolveErr := resolvePrivateVirtualNetwork(ctx, r.Client, account, object.Namespace, object.Spec.IPLookup.VirtualNetworkRef.Name)
		if resolveErr != nil {
			return nil, resolveErr
		}
		virtualNetworkID = virtualNetwork.Status.VirtualNetworkID
	}
	var fallback *bool
	if object.Spec.IPLookup.DefaultVirtualNetworkFallback != nil {
		value := *object.Spec.IPLookup.DefaultVirtualNetworkFallback
		fallback = &value
	}
	remote, err := api.LookupNetworkRoute(ctx, flarecloudflare.NetworkRouteLookupInput{
		IP: ip.String(), VirtualNetworkID: virtualNetworkID, DefaultVirtualNetworkFallback: fallback,
	})
	if err != nil {
		return nil, err
	}
	if remote.ID == "" {
		return nil, errors.New("the IP lookup returned a network route without an ID")
	}
	if remote.Deleted {
		return nil, privateInvalid("Conflict", "the IP lookup returned deleted network route %q", remote.ID)
	}
	tunnelType := privateTunnelRemoteType(remote.TunnelType)
	if remote.TunnelType != "" && tunnelType == "" {
		return nil, privateInvalid("Conflict", "the IP lookup returned network route %q with unsupported tunnel type %q", remote.ID, remote.TunnelType)
	}
	return &v1alpha1.NetworkRouteIPLookupStatus{
		IP: ip.String(), VirtualNetworkID: virtualNetworkID, DefaultVirtualNetworkFallback: fallback,
		Result: &v1alpha1.NetworkRouteIPLookupResultStatus{
			RouteID: remote.ID, Network: remote.Network, TunnelID: remote.TunnelID,
			TunnelName: remote.TunnelName, TunnelType: tunnelType,
			VirtualNetworkID: remote.VirtualNetworkID, VirtualNetworkName: remote.VirtualNetworkName,
			Comment: remote.Comment, CreatedAt: privateMetaTime(remote.CreatedAt), DeletedAt: privateMetaTimePointer(remote.DeletedAt),
		},
		ObservedGeneration: object.Generation,
	}, nil
}

func (r *NetworkRouteReconciler) finishIPLookupError(ctx context.Context, object *v1alpha1.NetworkRoute, accountID string, remote flarecloudflare.NetworkRoute, owned, applied bool, err error) (ctrl.Result, error) {
	reason := privateErrorReason(err)
	message := privateErrorMessage(err)
	if !privateIsValidationError(err) {
		reason = "Pending"
	}
	if !privateIsValidationError(err) && !flarecloudflare.IsNotFound(err) && metaConditionTrue(object.Status.Conditions, v1alpha1.PrivateNetworkConditionAccepted) {
		forgetGate(r.Invalidator, "NetworkRoute", client.ObjectKeyFromObject(object))
		if patchErr := r.patchStatus(ctx, object, accountID, remote, owned, applied, metav1.ConditionTrue, "Ready", "Network route is synchronized"); patchErr != nil {
			return ctrl.Result{}, patchErr
		}
		base := client.MergeFrom(object.DeepCopy())
		object.Status.ObservedGeneration = object.Generation
		object.Status.Conditions = preserveAcceptedCondition(object.Status.Conditions, object.Generation, v1alpha1.PrivateNetworkConditionAccepted, v1alpha1.PrivateNetworkConditionReady, reason, message, err, r.now())
		if patchErr := r.Status().Patch(ctx, object, base); patchErr != nil {
			return ctrl.Result{}, patchErr
		}
		return ctrl.Result{}, err
	}
	if patchErr := r.patchStatus(ctx, object, accountID, remote, owned, applied, metav1.ConditionFalse, reason, message); patchErr != nil {
		return ctrl.Result{}, patchErr
	}
	if privateIsValidationError(err) {
		if privateErrorReason(err) == "Pending" {
			return ctrl.Result{RequeueAfter: privateNetworkRequeue}, nil
		}
		return ctrl.Result{}, nil
	}
	return ctrl.Result{}, err
}
func (r *NetworkRouteReconciler) finishError(ctx context.Context, object *v1alpha1.NetworkRoute, err error) (ctrl.Result, error) {
	return finishClassifiedError(err, "Pending", func(reason, message string) error {
		return r.patchStatus(ctx, object, "", networkRouteFromStatus(object), object.Status.OwnershipVerified, false, metav1.ConditionFalse, reason, message)
	})
}

func (r *NetworkRouteReconciler) finishRemoteError(ctx context.Context, object *v1alpha1.NetworkRoute, err error) (ctrl.Result, error) {
	if _, disp, _ := classifyReconcileError(err, ""); disp != dispositionRetry {
		return r.finishError(ctx, object, err)
	}
	if !flarecloudflare.IsNotFound(err) && metaConditionTrue(object.Status.Conditions, v1alpha1.PrivateNetworkConditionAccepted) {
		forgetGate(r.Invalidator, "NetworkRoute", client.ObjectKeyFromObject(object))
		base := client.MergeFrom(object.DeepCopy())
		object.Status.ObservedGeneration = object.Generation
		object.Status.Conditions = preserveAcceptedCondition(object.Status.Conditions, object.Generation, v1alpha1.PrivateNetworkConditionAccepted, v1alpha1.PrivateNetworkConditionReady, "CloudflareError", err.Error(), err, r.now())
		if patchErr := r.Status().Patch(ctx, object, base); patchErr != nil {
			return ctrl.Result{}, patchErr
		}
		return ctrl.Result{}, err
	}
	if patchErr := r.patchStatus(ctx, object, "", networkRouteFromStatus(object), object.Status.OwnershipVerified, false, metav1.ConditionFalse, "CloudflareError", err.Error()); patchErr != nil {
		return ctrl.Result{}, patchErr
	}
	return ctrl.Result{}, err
}

func (r *NetworkRouteReconciler) patchStatus(ctx context.Context, object *v1alpha1.NetworkRoute, accountID string, remote flarecloudflare.NetworkRoute, owned, applied bool, status metav1.ConditionStatus, reason, message string) error {
	return r.patchStatusInternal(ctx, object, accountID, remote, object.Status.IPLookup, false, owned, applied, status, reason, message)
}

func (r *NetworkRouteReconciler) patchStatusWithIPLookup(ctx context.Context, object *v1alpha1.NetworkRoute, accountID string, remote flarecloudflare.NetworkRoute, lookup *v1alpha1.NetworkRouteIPLookupStatus, owned, applied bool, status metav1.ConditionStatus, reason, message string) error {
	return r.patchStatusInternal(ctx, object, accountID, remote, lookup, true, owned, applied, status, reason, message)
}

func (r *NetworkRouteReconciler) patchStatusInternal(ctx context.Context, object *v1alpha1.NetworkRoute, accountID string, remote flarecloudflare.NetworkRoute, lookup *v1alpha1.NetworkRouteIPLookupStatus, updateLookup, owned, applied bool, status metav1.ConditionStatus, reason, message string) error {
	if status != metav1.ConditionTrue {
		forgetGate(r.Invalidator, "NetworkRoute", client.ObjectKeyFromObject(object))
	}
	base := client.MergeFrom(object.DeepCopy())
	observeOnly := effectivePrivateManagementPolicy(object.Spec.ManagementPolicy) == v1alpha1.ManagementPolicyObserveOnly
	persistIdentity := remote.ID != "" && (status == metav1.ConditionTrue || owned || observeOnly)
	if persistIdentity {
		object.Status.RouteID = remote.ID
		object.Status.Network = remote.Network
		object.Status.TunnelID = remote.TunnelID
		object.Status.TunnelName = remote.TunnelName
		object.Status.TunnelType = privateTunnelRemoteType(remote.TunnelType)
		object.Status.VirtualNetworkID = remote.VirtualNetworkID
		object.Status.VirtualNetworkName = remote.VirtualNetworkName
		object.Status.Comment = remote.Comment
		object.Status.CreatedAt = privateMetaTime(remote.CreatedAt)
		object.Status.DeletedAt = privateMetaTimePointer(remote.DeletedAt)
		object.Status.OwnershipVerified = owned
	}
	if applied && remote.ID != "" {
		if accountID == "" {
			accountID = object.Status.Applied.AccountID
		}
		object.Status.Applied = v1alpha1.NetworkRouteAppliedStatus{
			Network: remote.Network, TunnelID: remote.TunnelID,
			TunnelType: privateTunnelRemoteType(remote.TunnelType), VirtualNetworkID: remote.VirtualNetworkID,
			AccountID:          accountID,
			ObservedGeneration: object.Generation,
		}
	} else if reason == "Updating" && accountID != "" && object.Status.Applied.AccountID == "" {
		object.Status.Applied.AccountID = accountID
	}
	if updateLookup {
		object.Status.IPLookup = lookup
	}
	object.Status.ObservedGeneration = object.Generation
	object.Status.Conditions = privateConditions(object.Status.Conditions, object.Generation, status, reason, message, r.now())
	return r.Status().Patch(ctx, object, base)
}

func networkRouteFromStatus(object *v1alpha1.NetworkRoute) flarecloudflare.NetworkRoute {
	remote := flarecloudflare.NetworkRoute{
		ID: object.Status.RouteID, Network: object.Status.Network, TunnelID: object.Status.TunnelID,
		TunnelName: object.Status.TunnelName, TunnelType: flarecloudflare.NetworkTunnelType(object.Status.TunnelType),
		VirtualNetworkID: object.Status.VirtualNetworkID, VirtualNetworkName: object.Status.VirtualNetworkName,
		Comment: object.Status.Comment,
	}
	if object.Status.CreatedAt != nil {
		remote.CreatedAt = object.Status.CreatedAt.Time
	}
	if object.Status.DeletedAt != nil {
		deletedAt := object.Status.DeletedAt.Time
		remote.DeletedAt = &deletedAt
		remote.Deleted = true
	}
	return remote
}

func (r *NetworkRouteReconciler) now() time.Time {
	if r.Now != nil {
		return r.Now()
	}
	return time.Now()
}

// SetupWithManager registers the NetworkRoute controller and dependency watches.
func (r *NetworkRouteReconciler) SetupWithManager(manager ctrl.Manager) error {
	if r.Recorder == nil {
		r.Recorder = manager.GetEventRecorder("network-route")
	}
	indexer := manager.GetFieldIndexer()
	if err := indexer.IndexField(context.Background(), &v1alpha1.NetworkRoute{}, networkRouteAccountIndex, func(object client.Object) []string {
		return []string{object.(*v1alpha1.NetworkRoute).Spec.AccountRef.Name}
	}); err != nil {
		return fmt.Errorf("index NetworkRoute accountRef: %w", err)
	}
	if err := indexer.IndexField(context.Background(), &v1alpha1.NetworkRoute{}, networkRouteTunnelIndex, func(object client.Object) []string {
		route := object.(*v1alpha1.NetworkRoute)
		return []string{namespacedReferenceKey(route.Namespace, route.Spec.TunnelRef).String()}
	}); err != nil {
		return fmt.Errorf("index NetworkRoute tunnelRef: %w", err)
	}
	if err := indexer.IndexField(context.Background(), &v1alpha1.NetworkRoute{}, networkRouteVNetIndex, func(object client.Object) []string {
		route := object.(*v1alpha1.NetworkRoute)
		keys := make([]string, 0, 2)
		if route.Spec.VirtualNetworkRef != nil {
			keys = append(keys, types.NamespacedName{Namespace: route.Namespace, Name: route.Spec.VirtualNetworkRef.Name}.String())
		}
		if route.Spec.IPLookup != nil && route.Spec.IPLookup.VirtualNetworkRef != nil {
			lookupKey := types.NamespacedName{Namespace: route.Namespace, Name: route.Spec.IPLookup.VirtualNetworkRef.Name}.String()
			if len(keys) == 0 || keys[0] != lookupKey {
				keys = append(keys, lookupKey)
			}
		}
		return keys
	}); err != nil {
		return fmt.Errorf("index NetworkRoute virtual network references: %w", err)
	}
	b := ctrl.NewControllerManagedBy(manager).
		For(&v1alpha1.NetworkRoute{}, builder.WithPredicates(desiredStateChangedPredicate)).
		Watches(&v1alpha1.CloudflareAccount{}, handler.EnqueueRequestsFromMapFunc(r.networkRoutesForAccount)).
		Watches(&v1alpha1.CloudflareTunnel{}, handler.EnqueueRequestsFromMapFunc(r.networkRoutesForTunnel)).
		Watches(&v1alpha1.WARPConnector{}, handler.EnqueueRequestsFromMapFunc(r.networkRoutesForTunnel)).
		Watches(&v1alpha1.VirtualNetwork{}, handler.EnqueueRequestsFromMapFunc(r.networkRoutesForVirtualNetwork)).
		// Peer status is an overlap-check input; filtering status-only updates would strand routes rejected as Invalid.
		Watches(&v1alpha1.NetworkRoute{}, handler.EnqueueRequestsFromMapFunc(r.networkRoutePeers)).
		Watches(&corev1.Namespace{}, handler.EnqueueRequestsFromMapFunc(r.allNetworkRoutes)).
		WithOptions(controller.Options{MaxConcurrentReconciles: 1})
	if r.SweepEvents != nil {
		b = b.WatchesRawSource(source.Channel(r.SweepEvents, &handler.EnqueueRequestForObject{}))
	}
	return b.Complete(observedReconciler("network-route", r))
}

func (r *NetworkRouteReconciler) networkRoutesForAccount(ctx context.Context, object client.Object) []reconcile.Request {
	return r.listNetworkRouteRequests(ctx, client.MatchingFields{networkRouteAccountIndex: object.GetName()})
}

func (r *NetworkRouteReconciler) networkRoutesForTunnel(ctx context.Context, object client.Object) []reconcile.Request {
	return r.listNetworkRouteRequests(ctx, client.MatchingFields{networkRouteTunnelIndex: client.ObjectKeyFromObject(object).String()})
}

func (r *NetworkRouteReconciler) networkRoutesForVirtualNetwork(ctx context.Context, object client.Object) []reconcile.Request {
	return r.listNetworkRouteRequests(ctx, client.MatchingFields{networkRouteVNetIndex: client.ObjectKeyFromObject(object).String()})
}

func (r *NetworkRouteReconciler) networkRoutePeers(ctx context.Context, object client.Object) []reconcile.Request {
	route, ok := object.(*v1alpha1.NetworkRoute)
	if !ok {
		return nil
	}
	return r.listNetworkRouteRequests(ctx, client.MatchingFields{networkRouteAccountIndex: route.Spec.AccountRef.Name})
}

func (r *NetworkRouteReconciler) allNetworkRoutes(ctx context.Context, _ client.Object) []reconcile.Request {
	return r.listNetworkRouteRequests(ctx)
}

func (r *NetworkRouteReconciler) listNetworkRouteRequests(ctx context.Context, options ...client.ListOption) []reconcile.Request {
	var list v1alpha1.NetworkRouteList
	if err := r.List(ctx, &list, options...); err != nil {
		return nil
	}
	requests := make([]reconcile.Request, 0, len(list.Items))
	for i := range list.Items {
		requests = append(requests, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(&list.Items[i])})
	}
	return requests
}
