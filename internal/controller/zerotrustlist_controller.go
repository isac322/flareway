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
	"slices"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/equality"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/builder"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"
	"sigs.k8s.io/controller-runtime/pkg/event"
	"sigs.k8s.io/controller-runtime/pkg/handler"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"
	"sigs.k8s.io/controller-runtime/pkg/recorder"
	"sigs.k8s.io/controller-runtime/pkg/source"

	v1alpha1 "github.com/isac322/flareway/api/v1alpha1"
	flarecloudflare "github.com/isac322/flareway/internal/cloudflare"
	"github.com/isac322/flareway/internal/freshness"
)

// ZeroTrustListReconciler owns a Cloudflare Gateway list and all its items.
type ZeroTrustListReconciler struct {
	client.Client
	Scheme              *runtime.Scheme
	APIReader           client.Reader
	NewCloudflareClient NewGatewayCloudflareClient
	Now                 func() time.Time
	Recorder            recorder.EventRecorder
	DriftPolicy         DriftPolicy
	Freshness           freshness.Policy
	Invalidator         *freshness.Latch
	SweepEvents         <-chan event.GenericEvent
}

// +kubebuilder:rbac:groups=flareway.bhyoo.com,resources=zerotrustlists;cloudflareaccounts,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups=flareway.bhyoo.com,resources=zerotrustgatewaypolicies;accesspolicies;accessgroups;accessstandaloneapplications,verbs=get;list;watch
// +kubebuilder:rbac:groups=flareway.bhyoo.com,resources=zerotrustlists/status,verbs=get;update;patch
// +kubebuilder:rbac:groups=flareway.bhyoo.com,resources=zerotrustlists/finalizers,verbs=update;patch
// +kubebuilder:rbac:groups="",resources=secrets;namespaces,verbs=get;list;watch

// Reconcile converges one ZeroTrustList with its Cloudflare Gateway list.
func (r *ZeroTrustListReconciler) Reconcile(ctx context.Context, request ctrl.Request) (ctrl.Result, error) {
	object := new(v1alpha1.ZeroTrustList)
	if err := r.Get(ctx, request.NamespacedName, object); err != nil {
		return ctrl.Result{}, releaseGoneObject(r.Invalidator, "ZeroTrustList", request.NamespacedName, err)
	}
	if !object.DeletionTimestamp.IsZero() {
		return r.reconcileDelete(ctx, object)
	}
	if !controllerutil.ContainsFinalizer(object, v1alpha1.ZeroTrustListFinalizer) {
		base := client.MergeFrom(object.DeepCopy())
		controllerutil.AddFinalizer(object, v1alpha1.ZeroTrustListFinalizer)
		if err := r.Patch(ctx, object, base); err != nil {
			return ctrl.Result{}, fmt.Errorf("add ZeroTrustList finalizer: %w", err)
		}
		return ctrl.Result{}, nil
	}
	account, token, err := globalAccountToken(ctx, r.Client, object.Namespace, object.Spec.AccountRef.Name)
	if err != nil {
		return r.finishError(ctx, object, err)
	}
	if effectiveGlobalManagementPolicy(object.Spec.ManagementPolicy) == v1alpha1.ManagementPolicyManaged {
		if err := r.checkSingleWriter(ctx, object, account.Spec.AccountID); err != nil {
			return r.finishError(ctx, object, err)
		}
	}
	if r.NewCloudflareClient == nil {
		return r.finishError(ctx, object, fmt.Errorf("cloudflare Gateway client factory is required"))
	}
	api, err := r.NewCloudflareClient(token, account.Spec.AccountID)
	if err != nil {
		return r.finishError(ctx, object, err)
	}
	desiredItems := canonicalListItems(object.Spec.Items)

	if effectiveGlobalManagementPolicy(object.Spec.ManagementPolicy) == v1alpha1.ManagementPolicyObserveOnly {
		remote, resolveErr := observeGatewayList(ctx, api, object)
		if resolveErr != nil {
			return r.finishRemoteOrValidationError(ctx, object, resolveErr)
		}
		owned := object.Status.OwnershipVerified && object.Status.ListID != "" && object.Status.ListID == remote.ID
		return ctrl.Result{}, r.patchStatus(ctx, object, account.Spec.AccountID, remote, owned, zeroTrustListDiff(desiredItems, remote.Items), metav1.ConditionTrue, "Observed", "Zero Trust list is observed without mutation")
	}
	clusterID := gateClusterID(ctx, r.Client)
	decision := evaluateGate(r.Freshness, r.Invalidator, freshness.GradeTraffic, gateInput{
		Kind: "ZeroTrustList", Namespace: object.Namespace, Name: object.Name,
		UID: object.UID, RemoteID: object.Status.ListID,
		AccountID: account.Spec.AccountID, ClusterID: clusterID,
		Spec:               object.Spec,
		Generation:         object.Generation,
		ObservedGeneration: object.Status.ObservedGeneration,
		Conditions:         object.Status.Conditions,
	}, object.Status.AppliedHash, object.Status.AppliedAt, r.now())
	if decision.Open && appliedCheckpointCurrent(object.Generation, object.Status.AppliedGeneration, object.Status.AppliedAccountID, account.Spec.AccountID) {
		return ctrl.Result{RequeueAfter: decision.Requeue}, nil
	}
	remote, driftHeld, err := r.ensureManaged(ctx, api, account.Spec.AccountID, object, desiredItems)
	if err != nil {
		return r.finishRemoteOrValidationError(ctx, object, err)
	}
	if driftHeld {
		return ctrl.Result{}, nil
	}
	clearGate(r.Invalidator, "ZeroTrustList", request.NamespacedName)
	if err := r.patchStatus(ctx, object, account.Spec.AccountID, remote, true, nil, metav1.ConditionTrue, "Ready", "Zero Trust list is synchronized"); err != nil {
		return ctrl.Result{}, err
	}
	if err := persistGateStamp(ctx, r.Client, r.Invalidator, object, newGateStamp(decision.DesiredHash, r.now())); err != nil {
		return ctrl.Result{}, err
	}
	return ctrl.Result{RequeueAfter: convergedRequeue(r.Freshness, freshness.GradeTraffic, globalRequeue)}, nil
}

func observeGatewayList(ctx context.Context, api flarecloudflare.GatewayListAPI, object *v1alpha1.ZeroTrustList) (flarecloudflare.GatewayList, error) {
	id := object.Status.ListID
	authoritative := object.Spec.ExternalRef != nil
	if authoritative {
		id = object.Spec.ExternalRef.ListID
	}
	if id != "" {
		remote, err := api.GetGatewayList(ctx, id)
		if err != nil {
			if authoritative {
				return flarecloudflare.GatewayList{}, classifyRemoteRefError(err, "TargetNotFound", externalRefNotFoundRequeue, "get Cloudflare Zero Trust list")
			}
			if ignoreRemoteNotFound(err) != nil {
				return flarecloudflare.GatewayList{}, err
			}
			// The cached remote ID no longer resolves; fall through to
			// rediscovery by spec.name.
		} else if authoritative || remote.Name == object.Spec.Name {
			if !object.Status.OwnershipVerified {
				if expected := object.Spec.Adoption.Expect.Name; expected != "" && remote.Name != expected {
					return flarecloudflare.GatewayList{}, privateInvalid("Conflict", "remote list name %q does not match expectation %q", remote.Name, expected)
				}
			}
			if remote.Type != flarecloudflare.GatewayListType(object.Spec.Type) {
				return flarecloudflare.GatewayList{}, privateInvalid("Conflict", "remote list type %q does not match spec.type %q", remote.Type, object.Spec.Type)
			}
			return remote, nil
		}
		// A name-based observation may only reuse the cached ID while the
		// remote name still matches spec.name; otherwise rediscover below.
	}
	lists, err := api.ListGatewayLists(ctx)
	if err != nil {
		return flarecloudflare.GatewayList{}, err
	}
	matches := make([]flarecloudflare.GatewayList, 0, 1)
	for _, list := range lists {
		if list.Name == object.Spec.Name {
			matches = append(matches, list)
		}
	}
	if len(matches) == 0 {
		return flarecloudflare.GatewayList{}, remoteObservedMissingError(externalRefNotFoundRequeue, "the Cloudflare Gateway list %q was not found", object.Spec.Name)
	}
	if len(matches) > 1 {
		return flarecloudflare.GatewayList{}, privateInvalid("Conflict", "multiple Cloudflare Gateway lists are named %q", object.Spec.Name)
	}
	if matches[0].Type != flarecloudflare.GatewayListType(object.Spec.Type) {
		return flarecloudflare.GatewayList{}, privateInvalid("Conflict", "remote list type %q does not match spec.type %q", matches[0].Type, object.Spec.Type)
	}
	return api.GetGatewayList(ctx, matches[0].ID)
}

func (r *ZeroTrustListReconciler) ensureManaged(ctx context.Context, api flarecloudflare.GatewayListAPI, accountID string, object *v1alpha1.ZeroTrustList, items []string) (flarecloudflare.GatewayList, bool, error) {
	priorID := object.Status.ListID
	id := priorID
	adopting := object.Spec.Adoption.Mode == v1alpha1.AdoptionModeAdoptByID
	acquiring := adopting && !object.Status.OwnershipVerified
	var remote flarecloudflare.GatewayList
	var err error
	if adopting {
		if object.Spec.ExternalRef == nil || object.Spec.ExternalRef.ListID == "" {
			return flarecloudflare.GatewayList{}, false, privateInvalid("Invalid", "adoption mode AdoptById requires externalRef.listId")
		}
		if id != "" && id != object.Spec.ExternalRef.ListID {
			return flarecloudflare.GatewayList{}, false, privateInvalid("Conflict", "status list ID %q does not match adoption target %q", id, object.Spec.ExternalRef.ListID)
		}
		id = object.Spec.ExternalRef.ListID
		remote, err = api.GetGatewayList(ctx, id)
		if err != nil {
			return flarecloudflare.GatewayList{}, false, err
		}
		if acquiring {
			expected := object.Spec.Adoption.Expect.Name
			if expected == "" {
				expected = object.Spec.Name
			}
			if remote.Name != expected {
				return flarecloudflare.GatewayList{}, false, privateInvalid("Conflict", "remote list name %q does not match adoption expectation %q", remote.Name, expected)
			}
		}
		if remote.Type != flarecloudflare.GatewayListType(object.Spec.Type) {
			return flarecloudflare.GatewayList{}, false, privateInvalid("Conflict", "remote list type %q does not match immutable spec.type %q", remote.Type, object.Spec.Type)
		}
	} else if object.Spec.ExternalRef != nil {
		return flarecloudflare.GatewayList{}, false, privateInvalid("Conflict", "managed externalRef requires adoption.mode AdoptById")
	}
	if id == "" {
		lists, err := api.ListGatewayLists(ctx)
		if err != nil {
			return flarecloudflare.GatewayList{}, false, err
		}
		for _, list := range lists {
			if list.Name == object.Spec.Name {
				return flarecloudflare.GatewayList{}, false, privateInvalid("Conflict", "the Cloudflare Gateway list %q already exists and cannot be adopted without AdoptById", object.Spec.Name)
			}
		}
		input := flarecloudflare.GatewayListInput{Name: object.Spec.Name, Type: flarecloudflare.GatewayListType(object.Spec.Type), Items: gatewayListItems(items)}
		created, err := api.CreateGatewayList(ctx, input)
		return created, false, err
	}
	if !adopting && !object.Status.OwnershipVerified {
		return flarecloudflare.GatewayList{}, false, privateInvalid("Conflict", "remote Gateway list ID is not verified as owned")
	}
	if !adopting {
		remote, err = api.GetGatewayList(ctx, id)
		if err != nil {
			return flarecloudflare.GatewayList{}, false, err
		}
		if remote.Type != flarecloudflare.GatewayListType(object.Spec.Type) {
			return flarecloudflare.GatewayList{}, false, privateInvalid("Conflict", "remote list type %q does not match immutable spec.type %q", remote.Type, object.Spec.Type)
		}
	}
	needsNameUpdate := remote.Name != object.Spec.Name
	needsItemsUpdate := !equalGatewayListItems(remote.Items, items)
	if !needsNameUpdate && !needsItemsUpdate {
		return remote, false, nil
	}
	if priorID != "" {
		shouldHold, alreadyHeld, holdMessage := evaluateOutOfBandDrift(
			r.DriftPolicy, r.Recorder, r.Invalidator, "ZeroTrustList", object, "ReconcileZeroTrustList",
			fmt.Sprintf("Zero Trust list changed out of band: remote list %s", id),
			object.Generation, object.Status.AppliedGeneration, object.Status.AppliedAccountID, accountID,
			object.Status.Conditions, v1alpha1.ZeroTrustListConditionReady,
		)
		if shouldHold {
			if !alreadyHeld {
				base := client.MergeFrom(object.DeepCopy())
				object.Status.ObservedGeneration = object.Generation
				object.Status.Conditions = preserveAcceptedCondition(object.Status.Conditions, object.Generation, v1alpha1.ZeroTrustListConditionAccepted, v1alpha1.ZeroTrustListConditionReady, "DriftHold", holdMessage, nil, r.now())
				if patchErr := r.Status().Patch(ctx, object, base); patchErr != nil {
					return remote, false, patchErr
				}
			}
			return remote, true, nil
		}
	} else if patchErr := r.patchStatus(ctx, object, accountID, remote, true, nil, metav1.ConditionFalse, "Updating", "Checkpointing adopted Zero Trust list before update"); patchErr != nil {
		return remote, false, patchErr
	}
	if needsNameUpdate {
		remote, err = api.UpdateGatewayList(ctx, id, object.Spec.Name)
		if err != nil {
			return flarecloudflare.GatewayList{}, false, err
		}
	}
	if needsItemsUpdate || !equalGatewayListItems(remote.Items, items) {
		replaced, err := api.ReplaceGatewayListItems(ctx, id, object.Spec.Name, gatewayListItems(items))
		return replaced, false, err
	}
	return remote, false, nil
}

func (r *ZeroTrustListReconciler) checkSingleWriter(ctx context.Context, object *v1alpha1.ZeroTrustList, accountID string) error {
	reader := r.APIReader
	if reader == nil {
		reader = r.Client
	}
	var list v1alpha1.ZeroTrustListList
	if err := reader.List(ctx, &list); err != nil {
		return err
	}
	key := client.ObjectKeyFromObject(object)
	identity := zeroTrustListIdentity(object)
	for i := range list.Items {
		other := &list.Items[i]
		if other.UID == object.UID || !other.DeletionTimestamp.IsZero() ||
			effectiveGlobalManagementPolicy(other.Spec.ManagementPolicy) != v1alpha1.ManagementPolicyManaged {
			continue
		}
		preserveOwner := other.Status.OwnershipVerified && other.Status.ListID != ""
		otherAccountID, eligible := globalContenderAccountID(ctx, reader, other.Namespace, other.Spec.AccountRef.Name, other.Status.Conditions, preserveOwner)
		if !eligible || otherAccountID != accountID {
			continue
		}
		if identity != zeroTrustListIdentity(other) {
			continue
		}
		otherKey := client.ObjectKeyFromObject(other)
		if globalObjectPrecedes(other.CreationTimestamp, otherKey, object.CreationTimestamp, key) {
			return privateInvalid("Conflict", "the ZeroTrustList %s is the earlier authorized writer for Cloudflare account ID %q and the same remote list", otherKey, accountID)
		}
	}
	return nil
}

func zeroTrustListIdentity(object *v1alpha1.ZeroTrustList) string {
	if object.Status.ListID != "" {
		return "id:" + object.Status.ListID
	}
	if object.Spec.ExternalRef != nil && object.Spec.ExternalRef.ListID != "" {
		return "id:" + object.Spec.ExternalRef.ListID
	}
	return "name:" + object.Spec.Name
}

func canonicalListItems(items []string) []string {
	result := append([]string(nil), items...)
	slices.Sort(result)
	return slices.Compact(result)
}

func gatewayListItems(items []string) []flarecloudflare.GatewayListItem {
	result := make([]flarecloudflare.GatewayListItem, len(items))
	for i := range items {
		result[i] = flarecloudflare.GatewayListItem{Value: items[i]}
	}
	return result
}

func equalGatewayListItems(remote []flarecloudflare.GatewayListItem, desired []string) bool {
	values := make([]string, len(remote))
	for i := range remote {
		values[i] = remote[i].Value
	}
	return slices.Equal(canonicalListItems(values), desired)
}

func zeroTrustListDiff(desired []string, remote []flarecloudflare.GatewayListItem) *v1alpha1.ZeroTrustListItemsDiff {
	remoteValues := make([]string, len(remote))
	for i := range remote {
		remoteValues[i] = remote[i].Value
	}
	remoteValues = canonicalListItems(remoteValues)
	add := make([]string, 0)
	remove := make([]string, 0)
	for _, value := range desired {
		if _, found := slices.BinarySearch(remoteValues, value); !found {
			add = append(add, value)
		}
	}
	for _, value := range remoteValues {
		if _, found := slices.BinarySearch(desired, value); !found {
			remove = append(remove, value)
		}
	}
	if len(add) == 0 && len(remove) == 0 {
		return nil
	}
	return &v1alpha1.ZeroTrustListItemsDiff{Add: add, Remove: remove}
}

func (r *ZeroTrustListReconciler) reconcileDelete(ctx context.Context, object *v1alpha1.ZeroTrustList) (ctrl.Result, error) {
	if !controllerutil.ContainsFinalizer(object, v1alpha1.ZeroTrustListFinalizer) {
		return ctrl.Result{}, nil
	}
	failDelete := func(err error, defaultReason string) (ctrl.Result, error) {
		return finishCleanupError(err, defaultReason, func(reason, message string) error {
			return r.patchCleanupBlocked(ctx, object, reason, message)
		})
	}
	if effectiveGlobalManagementPolicy(object.Spec.ManagementPolicy) == v1alpha1.ManagementPolicyManaged && effectiveGlobalDeletionPolicy(object.Spec.DeletionPolicy) == v1alpha1.DeletionPolicyDelete && object.Status.ListID != "" && object.Status.OwnershipVerified {
		consumers, err := r.referencingConsumers(ctx, object)
		if err != nil {
			return failDelete(err, "ReferenceCheckFailed")
		}
		if len(consumers) > 0 {
			return failDelete(newTerminalError("Referenced", "ZeroTrustList is still referenced by %s", strings.Join(consumers, ", ")), "Referenced")
		}
		account, token, err := globalAccountToken(ctx, r.Client, object.Namespace, object.Spec.AccountRef.Name)
		if err != nil {
			return failDelete(err, "CredentialsUnavailable")
		}
		if err = checkDeleteAccountMatch("ZeroTrustList", object.Status.AppliedAccountID, account.Spec.AccountID); err != nil {
			return failDelete(err, "AccountMismatch")
		}
		if r.NewCloudflareClient == nil {
			return failDelete(fmt.Errorf("cloudflare Gateway client factory is required"), "CredentialsUnavailable")
		}
		api, err := r.NewCloudflareClient(token, account.Spec.AccountID)
		if err != nil {
			return failDelete(err, "CredentialsUnavailable")
		}
		if err = ignoreRemoteNotFound(api.DeleteGatewayList(ctx, object.Status.ListID)); err != nil {
			return failDelete(err, "ListDeleteFailed")
		}
	}
	base := client.MergeFrom(object.DeepCopy())
	controllerutil.RemoveFinalizer(object, v1alpha1.ZeroTrustListFinalizer)
	if err := r.Patch(ctx, object, base); err != nil {
		return ctrl.Result{}, err
	}
	return ctrl.Result{}, nil
}

func (r *ZeroTrustListReconciler) patchCleanupBlocked(ctx context.Context, object *v1alpha1.ZeroTrustList, reason, message string) error {
	before := object.DeepCopy()
	object.Status.ObservedGeneration = object.Generation
	object.Status.Conditions = mergeAccessConditions(object.Status.Conditions, r.now(),
		accessCondition(object.Generation, "CleanupBlocked", metav1.ConditionTrue, reason, message),
		accessCondition(object.Generation, v1alpha1.ZeroTrustListConditionReady, metav1.ConditionFalse, "CleanupBlocked", message),
	)
	if equality.Semantic.DeepEqual(before.Status, object.Status) {
		return nil
	}
	return r.Status().Patch(ctx, object, client.MergeFrom(before))
}

func (r *ZeroTrustListReconciler) finishError(ctx context.Context, object *v1alpha1.ZeroTrustList, err error) (ctrl.Result, error) {
	return finishClassifiedError(err, "Pending", func(reason, message string) error {
		return r.patchStatus(ctx, object, "", flarecloudflare.GatewayList{ID: object.Status.ListID}, object.Status.OwnershipVerified, nil, metav1.ConditionFalse, reason, message)
	})
}

func (r *ZeroTrustListReconciler) finishRemoteOrValidationError(ctx context.Context, object *v1alpha1.ZeroTrustList, err error) (ctrl.Result, error) {
	if _, disp, _ := classifyReconcileError(err, ""); disp != dispositionRetry {
		return r.finishError(ctx, object, err)
	}
	if !flarecloudflare.IsNotFound(err) && metaConditionTrue(object.Status.Conditions, v1alpha1.ZeroTrustListConditionAccepted) {
		forgetGate(r.Invalidator, "ZeroTrustList", client.ObjectKeyFromObject(object))
		base := client.MergeFrom(object.DeepCopy())
		object.Status.ObservedGeneration = object.Generation
		object.Status.Conditions = preserveAcceptedCondition(object.Status.Conditions, object.Generation, v1alpha1.ZeroTrustListConditionAccepted, v1alpha1.ZeroTrustListConditionReady, "CloudflareError", err.Error(), err, r.now())
		if patchErr := r.Status().Patch(ctx, object, base); patchErr != nil {
			return ctrl.Result{}, patchErr
		}
		return ctrl.Result{}, err
	}
	if patchErr := r.patchStatus(ctx, object, "", flarecloudflare.GatewayList{ID: object.Status.ListID}, object.Status.OwnershipVerified, nil, metav1.ConditionFalse, "CloudflareError", err.Error()); patchErr != nil {
		return ctrl.Result{}, patchErr
	}
	return ctrl.Result{}, err
}

func (r *ZeroTrustListReconciler) patchStatus(ctx context.Context, object *v1alpha1.ZeroTrustList, accountID string, remote flarecloudflare.GatewayList, owned bool, wouldApply *v1alpha1.ZeroTrustListItemsDiff, status metav1.ConditionStatus, reason, message string) error {
	if status != metav1.ConditionTrue {
		forgetGate(r.Invalidator, "ZeroTrustList", client.ObjectKeyFromObject(object))
	}
	base := client.MergeFrom(object.DeepCopy())
	if remote.ID != "" {
		object.Status.ListID = remote.ID
	}
	if status == metav1.ConditionTrue {
		items := make([]string, len(remote.Items))
		for i := range remote.Items {
			items[i] = remote.Items[i].Value
		}
		items = canonicalListItems(items)
		object.Status.Observed = &v1alpha1.ZeroTrustListObservedState{Name: remote.Name, Type: v1alpha1.ZeroTrustListType(remote.Type), Items: items}
		object.Status.OwnershipVerified = owned
		object.Status.WouldApply = wouldApply
		object.Status.AppliedGeneration = object.Generation
		if accountID != "" {
			object.Status.AppliedAccountID = accountID
		}
	} else if reason == "Updating" && owned {
		object.Status.OwnershipVerified = owned
		if accountID != "" && object.Status.AppliedAccountID == "" {
			object.Status.AppliedAccountID = accountID
		}
	}
	object.Status.ObservedGeneration = object.Generation
	object.Status.Conditions = globalConditions(object.Status.Conditions, object.Generation, status, reason, message, r.now())
	return r.Status().Patch(ctx, object, base)
}

func (r *ZeroTrustListReconciler) now() time.Time {
	if r.Now != nil {
		return r.Now()
	}
	return time.Now()
}

// SetupWithManager registers the ZeroTrustList controller and singleton watches.
func (r *ZeroTrustListReconciler) SetupWithManager(manager ctrl.Manager) error {
	if r.Recorder == nil {
		r.Recorder = manager.GetEventRecorder("zero-trust-list")
	}
	if err := manager.GetFieldIndexer().IndexField(context.Background(), &v1alpha1.ZeroTrustList{}, zeroTrustListAccountIndex, func(object client.Object) []string {
		return []string{object.(*v1alpha1.ZeroTrustList).Spec.AccountRef.Name}
	}); err != nil {
		return fmt.Errorf("index ZeroTrustList accountRef: %w", err)
	}
	b := ctrl.NewControllerManagedBy(manager).
		For(&v1alpha1.ZeroTrustList{}, builder.WithPredicates(desiredStateChangedPredicate)).
		Watches(&v1alpha1.ZeroTrustList{}, handler.EnqueueRequestsFromMapFunc(r.forWriterChange)).
		Watches(&v1alpha1.ZeroTrustGatewayPolicy{}, handler.EnqueueRequestsFromMapFunc(r.listsForConsumer)).
		Watches(&v1alpha1.AccessPolicy{}, handler.EnqueueRequestsFromMapFunc(r.listsForConsumer)).
		Watches(&v1alpha1.AccessGroup{}, handler.EnqueueRequestsFromMapFunc(r.listsForConsumer)).
		Watches(&v1alpha1.AccessStandaloneApplication{}, handler.EnqueueRequestsFromMapFunc(r.listsForConsumer)).
		Watches(&v1alpha1.CloudflareAccount{}, handler.EnqueueRequestsFromMapFunc(r.forAccount)).
		Watches(&corev1.Namespace{}, handler.EnqueueRequestsFromMapFunc(r.forWriterChange), builder.WithPredicates(namespaceLabelsChangedPredicate))
	if r.SweepEvents != nil {
		b = b.WatchesRawSource(source.Channel(r.SweepEvents, &handler.EnqueueRequestForObject{}))
	}
	return b.Complete(observedReconciler("zero-trust-list", r))
}

func (r *ZeroTrustListReconciler) listsForConsumer(ctx context.Context, _ client.Object) []reconcile.Request {
	var list v1alpha1.ZeroTrustListList
	if err := r.List(ctx, &list); err != nil {
		return nil
	}
	var requests []reconcile.Request
	for i := range list.Items {
		if !list.Items[i].DeletionTimestamp.IsZero() {
			requests = append(requests, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(&list.Items[i])})
		}
	}
	return requests
}

func (r *ZeroTrustListReconciler) referencingConsumers(ctx context.Context, object *v1alpha1.ZeroTrustList) ([]string, error) {
	var references []string

	var gatewayPolicies v1alpha1.ZeroTrustGatewayPolicyList
	if listed, err := listOptionalObjects(ctx, r.Client, &gatewayPolicies); err != nil {
		return nil, fmt.Errorf("list ZeroTrustGatewayPolicies referencing list: %w", err)
	} else if listed {
		for index := range gatewayPolicies.Items {
			policy := &gatewayPolicies.Items[index]
			if policy.Namespace != object.Namespace {
				continue
			}
			for _, ref := range policy.Spec.ListRefs {
				if ref.Name == object.Name {
					references = append(references, "ZeroTrustGatewayPolicy/"+policy.Namespace+"/"+policy.Name)
					break
				}
			}
		}
	}

	var policies v1alpha1.AccessPolicyList
	if listed, err := listOptionalObjects(ctx, r.Client, &policies); err != nil {
		return nil, fmt.Errorf("list AccessPolicies referencing list: %w", err)
	} else if listed {
		for index := range policies.Items {
			policy := &policies.Items[index]
			if accessRulesContainList(policy.Spec.Include, policy.Namespace, object.Namespace, object.Name, object.Status.ListID) ||
				accessRulesContainList(policy.Spec.Require, policy.Namespace, object.Namespace, object.Name, object.Status.ListID) ||
				accessRulesContainList(policy.Spec.Exclude, policy.Namespace, object.Namespace, object.Name, object.Status.ListID) {
				references = append(references, "AccessPolicy/"+policy.Namespace+"/"+policy.Name)
			}
		}
	}

	var groups v1alpha1.AccessGroupList
	if listed, err := listOptionalObjects(ctx, r.Client, &groups); err != nil {
		return nil, fmt.Errorf("list AccessGroups referencing list: %w", err)
	} else if listed {
		for index := range groups.Items {
			group := &groups.Items[index]
			if accessRulesContainList(group.Spec.Include, group.Namespace, object.Namespace, object.Name, object.Status.ListID) ||
				accessRulesContainList(group.Spec.Require, group.Namespace, object.Namespace, object.Name, object.Status.ListID) ||
				accessRulesContainList(group.Spec.Exclude, group.Namespace, object.Namespace, object.Name, object.Status.ListID) {
				references = append(references, "AccessGroup/"+group.Namespace+"/"+group.Name)
			}
		}
	}

	var standaloneApps v1alpha1.AccessStandaloneApplicationList
	if listed, err := listOptionalObjects(ctx, r.Client, &standaloneApps); err != nil {
		return nil, fmt.Errorf("list AccessStandaloneApplications referencing list: %w", err)
	} else if listed {
		for index := range standaloneApps.Items {
			app := &standaloneApps.Items[index]
			if app.Spec.Infrastructure == nil {
				continue
			}
			for _, pol := range app.Spec.Infrastructure.Policies {
				if accessRulesContainList(pol.Include, app.Namespace, object.Namespace, object.Name, object.Status.ListID) ||
					accessRulesContainList(pol.Require, app.Namespace, object.Namespace, object.Name, object.Status.ListID) ||
					accessRulesContainList(pol.Exclude, app.Namespace, object.Namespace, object.Name, object.Status.ListID) {
					references = append(references, "AccessStandaloneApplication/"+app.Namespace+"/"+app.Name)
					break
				}
			}
		}
	}

	slices.Sort(references)
	return slices.Compact(references), nil
}

func accessRulesContainList(rules []v1alpha1.AccessRule, ruleNS, listNS, listName, listID string) bool {
	matchesRule := func(listRule *v1alpha1.AccessListRule) bool {
		if listRule == nil {
			return false
		}
		if listRule.ListID != "" && listID != "" && listRule.ListID == listID {
			return true
		}
		if listRule.ListRef == nil {
			return false
		}
		if listRule.ListRef.ExternalID != "" && listID != "" && listRule.ListRef.ExternalID == listID {
			return true
		}
		ns := listRule.ListRef.Namespace
		if ns == "" {
			ns = ruleNS
		}
		return listRule.ListRef.Name == listName && ns == listNS
	}
	for _, rule := range rules {
		if matchesRule(rule.EmailList) || matchesRule(rule.IPList) {
			return true
		}
	}
	return false
}

func (r *ZeroTrustListReconciler) forWriterChange(ctx context.Context, object client.Object) []reconcile.Request {
	var list v1alpha1.ZeroTrustListList
	if err := r.List(ctx, &list); err != nil {
		return nil
	}
	requests := make([]reconcile.Request, len(list.Items))
	for i := range list.Items {
		requests[i] = reconcile.Request{NamespacedName: client.ObjectKeyFromObject(&list.Items[i])}
	}
	if _, sameKind := object.(*v1alpha1.ZeroTrustList); sameKind {
		return excludeSelfRequest(requests, object)
	}
	return requests
}

func (r *ZeroTrustListReconciler) forAccount(ctx context.Context, object client.Object) []reconcile.Request {
	var list v1alpha1.ZeroTrustListList
	if err := r.List(ctx, &list, client.MatchingFields{zeroTrustListAccountIndex: object.GetName()}); err != nil {
		return nil
	}
	requests := make([]reconcile.Request, len(list.Items))
	for i := range list.Items {
		requests[i] = reconcile.Request{NamespacedName: client.ObjectKeyFromObject(&list.Items[i])}
	}
	return requests
}
