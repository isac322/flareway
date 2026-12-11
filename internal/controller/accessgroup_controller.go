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
	"slices"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/equality"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/util/retry"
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
	"github.com/isac322/flareway/internal/authz"
	flarecloudflare "github.com/isac322/flareway/internal/cloudflare"
	"github.com/isac322/flareway/internal/freshness"
)

const (
	accessGroupAccountIndex    = accessAccountIndex + ".accessGroup"
	accessGroupDependencyIndex = ".spec.dependencies.accessGroup"
	accessGroupDeleteRequeue   = 2 * time.Second
)

// AccessGroupReconciler manages reusable Cloudflare Access groups.
type AccessGroupReconciler struct {
	client.Client
	APIReader           client.Reader
	Scheme              *runtime.Scheme
	NewCloudflareClient NewAccessCloudflareClient
	Now                 func() time.Time
	Recorder            recorder.EventRecorder
	DriftPolicy         DriftPolicy
	Freshness           freshness.Policy
	Invalidator         *freshness.Latch
	SweepEvents         <-chan event.GenericEvent
}

// +kubebuilder:rbac:groups=flareway.bhyoo.com,resources=accessgroups;identityproviders;deviceposturerules;servicetokens;cloudflareaccounts,verbs=get;list;watch
// +kubebuilder:rbac:groups=flareway.bhyoo.com,resources=accessgroups,verbs=create;update;patch;delete
// +kubebuilder:rbac:groups=flareway.bhyoo.com,resources=accessgroups/status,verbs=get;update;patch
// +kubebuilder:rbac:groups=flareway.bhyoo.com,resources=accessgroups/finalizers,verbs=update
// +kubebuilder:rbac:groups="",resources=secrets;namespaces,verbs=get;list;watch

// Reconcile converges one AccessGroup with its Cloudflare Access group.
func (r *AccessGroupReconciler) Reconcile(ctx context.Context, request ctrl.Request) (ctrl.Result, error) {
	object := new(v1alpha1.AccessGroup)
	if err := r.reader().Get(ctx, request.NamespacedName, object); err != nil {
		return ctrl.Result{}, releaseGoneObject(r.Invalidator, "AccessGroup", request.NamespacedName, err)
	}
	if !object.DeletionTimestamp.IsZero() {
		return r.reconcileDelete(ctx, object)
	}
	if !controllerutil.ContainsFinalizer(object, v1alpha1.AccessGroupFinalizer) {
		base := client.MergeFrom(object.DeepCopy())
		controllerutil.AddFinalizer(object, v1alpha1.AccessGroupFinalizer)
		if err := r.Patch(ctx, object, base); err != nil {
			return ctrl.Result{}, err
		}
		return ctrl.Result{}, nil
	}
	recordedScope := flarecloudflare.AccessScope{ZoneID: object.Status.ZoneID}
	api, account, err := accessClientForAccount(ctx, r.Client, object.Namespace, object.Spec.AccountRef.Name, authz.Request{Zone: object.Spec.Zone, PlatformObject: true}, r.NewCloudflareClient)
	if err != nil {
		return r.finishError(ctx, object, recordedScope, privateErrorReason(err), err)
	}
	if object.Spec.Zone != "" && !cloudflareAccountZonesReady(account) {
		return r.finishError(ctx, object, recordedScope, "Invalid", newTerminalError("Invalid", "zones for CloudflareAccount %q are not currently observed; zone %q cannot be resolved", account.Name, object.Spec.Zone))
	}
	scope, err := accessGroupScope(object.Spec.Zone, account.Status.Verified.Zones)
	if err != nil {
		return r.finishError(ctx, object, recordedScope, "Invalid", newTerminalError("Invalid", "%v", err))
	}
	var pendingRuleErr error
	captureRuleErr := func(ruleErr error) error {
		if ruleErr == nil {
			return nil
		}
		var pending accessReferencePendingError
		if errors.As(ruleErr, &pending) {
			if pendingRuleErr == nil {
				pendingRuleErr = ruleErr
			}
			return nil
		}
		return ruleErr
	}
	include, err := resolveAccessRules(ctx, r.Client, object.Namespace, account, api, object.Spec.Include)
	if hardErr := captureRuleErr(err); hardErr != nil {
		return r.finishError(ctx, object, recordedScope, accessReferenceErrorReason(hardErr), hardErr)
	}
	require, err := resolveAccessRules(ctx, r.Client, object.Namespace, account, api, object.Spec.Require)
	if hardErr := captureRuleErr(err); hardErr != nil {
		return r.finishError(ctx, object, recordedScope, accessReferenceErrorReason(hardErr), hardErr)
	}
	exclude, err := resolveAccessRules(ctx, r.Client, object.Namespace, account, api, object.Spec.Exclude)
	if hardErr := captureRuleErr(err); hardErr != nil {
		return r.finishError(ctx, object, recordedScope, accessReferenceErrorReason(hardErr), hardErr)
	}
	if pendingRuleErr != nil {
		return r.finishError(ctx, object, recordedScope, "Pending", pendingRuleErr)
	}

	name := object.Spec.Name
	if object.Spec.ManagementPolicy != v1alpha1.ManagementPolicyObserveOnly {
		name, err = accessRemoteName(ctx, r.Client, object.Namespace, object.Spec.Name)
		if err != nil {
			forgetGate(r.Invalidator, "AccessGroup", request.NamespacedName)
			return r.finishError(ctx, object, recordedScope, "Pending", err)
		}
		var peers v1alpha1.AccessGroupList
		if err := r.List(ctx, &peers, client.InNamespace(object.Namespace)); err != nil {
			return ctrl.Result{}, err
		}
		candidates := make([]accessNamedCandidate, 0, len(peers.Items))
		for i := range peers.Items {
			peer := &peers.Items[i]
			peerName, nameErr := accessRemoteName(ctx, r.Client, peer.Namespace, peer.Spec.Name)
			if nameErr != nil {
				return ctrl.Result{}, nameErr
			}
			candidates = append(candidates, accessNamedCandidate{
				key:        client.ObjectKeyFromObject(peer),
				uid:        peer.UID,
				deleting:   !peer.DeletionTimestamp.IsZero(),
				account:    peer.Spec.AccountRef.Name,
				zone:       peer.Spec.Zone,
				remoteID:   peer.Status.GroupID,
				remoteName: peerName,
				created:    peer.CreationTimestamp,
			})
		}
		if blocker, collided := hasSameNamespaceAccessNameCollision(accessNamedCandidate{
			key:        client.ObjectKeyFromObject(object),
			uid:        object.UID,
			account:    object.Spec.AccountRef.Name,
			zone:       object.Spec.Zone,
			remoteID:   object.Status.GroupID,
			remoteName: name,
			created:    object.CreationTimestamp,
		}, candidates); collided {
			forgetGate(r.Invalidator, "AccessGroup", request.NamespacedName)
			return ctrl.Result{}, r.patchStatus(ctx, object, "", recordedScope, flarecloudflare.AccessGroup{ID: object.Status.GroupID}, object.Status.OwnershipVerified, metav1.ConditionFalse, "Conflict", fmt.Sprintf("remote Access group name %q conflicts with AccessGroup %s", name, blocker.key))
		}
	}
	input := flarecloudflare.AccessGroupInput{
		Name: name, Include: include, Require: require, Exclude: exclude, IsDefault: object.Spec.IsDefault,
	}
	if object.Spec.ManagementPolicy == v1alpha1.ManagementPolicyObserveOnly {
		if object.Spec.ExternalRef == nil || object.Spec.ExternalRef.GroupID == "" {
			return ctrl.Result{}, r.patchStatus(ctx, object, "", scope, flarecloudflare.AccessGroup{}, false, metav1.ConditionFalse, "Invalid", "ObserveOnly requires externalRef.groupId")
		}
		remote, getErr := api.GetAccessGroup(ctx, scope, object.Spec.ExternalRef.GroupID)
		if getErr != nil {
			classified := classifyRemoteRefError(getErr, "TargetNotFound", externalRefNotFoundRequeue, "get Cloudflare Access group")
			if _, disp, _ := classifyReconcileError(classified, ""); disp != dispositionRetry {
				return r.finishError(ctx, object, recordedScope, "Pending", classified)
			}
			reason := accessGroupErrorReason(getErr)
			if reason == "CloudflareError" && metaConditionTrue(object.Status.Conditions, "Accepted") && !flarecloudflare.IsNotFound(getErr) {
				if patchErr := r.patchReadyError(ctx, object, reason, getErr.Error()); patchErr != nil {
					return ctrl.Result{}, patchErr
				}
				return ctrl.Result{}, getErr
			}
			recorded := flarecloudflare.AccessGroup{ID: object.Status.GroupID}
			if patchErr := r.patchStatus(ctx, object, "", recordedScope, recorded, false, metav1.ConditionFalse, reason, getErr.Error()); patchErr != nil {
				return ctrl.Result{}, patchErr
			}
			if reason == "Unsupported" {
				return ctrl.Result{}, nil
			}
			return ctrl.Result{}, getErr
		}
		if conflict := validateObservedAccessGroup(object, input, remote); conflict != "" {
			return ctrl.Result{}, r.patchStatus(ctx, object, "", scope, remote, false, metav1.ConditionFalse, "Conflict", conflict)
		}
		return ctrl.Result{}, r.patchStatus(ctx, object, account.Spec.AccountID, scope, remote, false, metav1.ConditionTrue, "Observed", "Access group is observed without mutation")
	}

	// T1 gate: the managed path below reads the remote group before any write.
	// ObserveOnly above stays ungated (safety condition 9 — observation is the
	// feature). Adoption scans inside ensureManaged are T0 by construction:
	// the gate only opens once status.groupId is bound and the applied hash
	// matches, so a first-time adoption always reads fresh.
	clusterID := gateClusterID(ctx, r.Client)
	decision := evaluateGate(r.Freshness, r.Invalidator, freshness.GradeAuthz, gateInput{
		Kind: "AccessGroup", Namespace: object.Namespace, Name: object.Name,
		UID: object.UID, RemoteID: object.Status.GroupID,
		AccountID: account.Spec.AccountID, ClusterID: clusterID,
		Spec: struct {
			Spec  any `json:"spec"`
			Input any `json:"input"`
		}{Spec: object.Spec, Input: input},
		Generation:         object.Generation,
		ObservedGeneration: object.Status.ObservedGeneration,
		Conditions:         object.Status.Conditions,
	}, object.Status.AppliedHash, object.Status.AppliedAt, r.now())
	if decision.Open && appliedCheckpointCurrent(object.Generation, object.Status.AppliedGeneration, object.Status.AppliedAccountID, account.Spec.AccountID) {
		return ctrl.Result{RequeueAfter: decision.Requeue}, nil
	}

	remote, owned, conflict, driftHeld, ensureErr := r.ensureManaged(ctx, api, account.Spec.AccountID, scope, object, input)
	if ensureErr != nil {
		reason := accessGroupErrorReason(ensureErr)
		if reason == "CloudflareError" && metaConditionTrue(object.Status.Conditions, "Accepted") && !flarecloudflare.IsNotFound(ensureErr) {
			if patchErr := r.patchReadyError(ctx, object, reason, ensureErr.Error()); patchErr != nil {
				return ctrl.Result{}, patchErr
			}
			return ctrl.Result{}, ensureErr
		}
		patchScope := scope
		if object.Status.GroupID != "" {
			patchScope = recordedScope
		}
		if patchErr := r.patchStatus(ctx, object, "", patchScope, remote, owned, metav1.ConditionFalse, reason, ensureErr.Error()); patchErr != nil {
			return ctrl.Result{}, patchErr
		}
		if reason == "Unsupported" {
			return ctrl.Result{}, nil
		}
		return ctrl.Result{}, ensureErr
	}
	if driftHeld {
		return ctrl.Result{}, nil
	}
	if conflict != "" {
		return ctrl.Result{}, r.patchStatus(ctx, object, "", scope, remote, false, metav1.ConditionFalse, "Conflict", conflict)
	}
	if err := r.patchStatus(ctx, object, account.Spec.AccountID, scope, remote, owned, metav1.ConditionTrue, "Ready", "Access group is synchronized"); err != nil {
		return ctrl.Result{}, err
	}
	// The sweep's group listing carries every field accessGroupMatchesInput
	// compares; rule references are resolved before the gate on every pass.
	stamp := newGateStamp(decision.DesiredHash, r.now()).withContent(contentBaseline(func(listed any) bool {
		group, ok := listed.(flarecloudflare.AccessGroup)
		return ok && group.ID == remote.ID && accessGroupMatchesInput(group, input)
	}, remote))
	if err := persistGateStamp(ctx, r.Client, r.Invalidator, object, stamp); err != nil {
		return ctrl.Result{}, err
	}
	clearGate(r.Invalidator, "AccessGroup", request.NamespacedName)
	return ctrl.Result{RequeueAfter: r.Freshness.TTL(freshness.GradeAuthz)}, nil
}
func (r *AccessGroupReconciler) ensureManaged(ctx context.Context, api flarecloudflare.AccessGroupAPI, accountID string, scope flarecloudflare.AccessScope, object *v1alpha1.AccessGroup, input flarecloudflare.AccessGroupInput) (flarecloudflare.AccessGroup, bool, string, bool, error) {
	id := object.Status.GroupID
	var remote flarecloudflare.AccessGroup
	forceUpdate := false
	if id == "" {
		switch {
		case object.Spec.Adoption.Mode == v1alpha1.AdoptionModeAdoptByID:
			if object.Spec.ExternalRef == nil || object.Spec.ExternalRef.GroupID == "" {
				return remote, false, "AdoptById requires externalRef.groupId", false, nil
			}
			id = object.Spec.ExternalRef.GroupID
			observed, err := api.GetAccessGroup(ctx, scope, id)
			if err != nil {
				return remote, false, "", false, err
			}
			expectedName := object.Spec.Adoption.Expect.Name
			if expectedName == "" {
				expectedName = input.Name
			}
			if observed.Name != expectedName {
				return observed, false, fmt.Sprintf("remote Access group name %q does not match adoption expectation %q", observed.Name, expectedName), false, nil
			}
			remote = observed
			if persistErr := r.persistIdentity(ctx, object, scope, accountID, id, true); persistErr != nil {
				return remote, false, "", false, persistErr
			}
			forceUpdate = true
		case object.Spec.ExternalRef != nil:
			return remote, false, "Managed externalRef requires adoption.mode AdoptById", false, nil
		default:
			recovered, found, err := findAccessGroupByName(ctx, api, scope, input.Name)
			if err != nil {
				return remote, false, "", false, err
			}
			if !found {
				if persistErr := r.persistCreateAttempt(ctx, object, accountID, input.Name); persistErr != nil {
					return remote, false, "", false, persistErr
				}
				created, err := api.CreateAccessGroup(ctx, scope, input)
				return created, created.ID != "", "", false, err
			}
			if object.Status.CreateAttemptName != input.Name || object.Status.CreateAttemptAccountID != accountID {
				return recovered, false, fmt.Sprintf("remote Access group %q (%s) already exists without a prior create attempt checkpoint; set adoption.mode=AdoptById to adopt it", input.Name, recovered.ID), false, nil
			}
			if recovered.Undecodable {
				return recovered, false, "", false, fmt.Errorf("remote Access group %q (%s) could not be decoded during create recovery", input.Name, recovered.ID)
			}
			id, remote = recovered.ID, recovered
			if persistErr := r.persistIdentity(ctx, object, scope, accountID, id, true); persistErr != nil {
				return remote, false, "", false, persistErr
			}
			forceUpdate = object.Status.ObservedGeneration != object.Generation
		}
	} else {
		if !object.Status.OwnershipVerified {
			return remote, false, "remote Access group ID is not verified as owned or adopted", false, nil
		}
		observed, err := api.GetAccessGroup(ctx, scope, id)
		if err != nil {
			return remote, false, "", false, err
		}
		remote = observed
		forceUpdate = remote.IsDefault == nil && (object.Status.ObservedGeneration != object.Generation || !metaConditionTrue(object.Status.Conditions, "Ready"))
		if !accessGroupMatchesInput(remote, input) {
			shouldHold, alreadyHeld, holdMessage := evaluateOutOfBandDrift(
				r.DriftPolicy, r.Recorder, r.Invalidator, "AccessGroup", object, "ReconcileAccessGroup",
				fmt.Sprintf("Access group changed out of band: remote group %s", id),
				object.Generation, object.Status.AppliedGeneration, object.Status.AppliedAccountID, accountID,
				object.Status.Conditions, "Ready",
			)
			if shouldHold {
				if !alreadyHeld {
					if patchErr := r.patchReadyError(ctx, object, "DriftHold", holdMessage); patchErr != nil {
						return remote, true, "", false, patchErr
					}
				}
				return remote, true, "", true, nil
			}
		}
	}
	if !forceUpdate && accessGroupMatchesInput(remote, input) {
		return remote, true, "", false, nil
	}
	updated, err := api.UpdateAccessGroup(ctx, scope, id, input)
	if updated.ID == "" {
		updated.ID = id
	}
	return updated, id != "", "", false, err
}

func findAccessGroupByName(ctx context.Context, api flarecloudflare.AccessGroupAPI, scope flarecloudflare.AccessScope, name string) (flarecloudflare.AccessGroup, bool, error) {
	remotes, err := api.ListAccessGroups(ctx, flarecloudflare.AccessGroupListOptions{Scope: scope, Name: name})
	if err != nil {
		return flarecloudflare.AccessGroup{}, false, err
	}
	var found flarecloudflare.AccessGroup
	for i := range remotes {
		if remotes[i].Name != name {
			continue
		}
		if found.ID != "" {
			return flarecloudflare.AccessGroup{}, false, fmt.Errorf("multiple remote Access groups have name %q", name)
		}
		found = remotes[i]
	}
	return found, found.ID != "", nil
}

func validateObservedAccessGroup(object *v1alpha1.AccessGroup, input flarecloudflare.AccessGroupInput, remote flarecloudflare.AccessGroup) string {
	if conflict := accessGroupInputConflict(remote, input); conflict != "" {
		return conflict
	}
	if expected := object.Spec.Adoption.Expect.Name; expected != "" && remote.Name != expected {
		return fmt.Sprintf("remote Access group name %q does not match expectation %q", remote.Name, expected)
	}
	return ""
}

func accessGroupMatchesInput(remote flarecloudflare.AccessGroup, input flarecloudflare.AccessGroupInput) bool {
	return accessGroupInputConflict(remote, input) == ""
}

func accessGroupRuleKey(rule flarecloudflare.ResolvedAccessRule) string {
	values := slices.Clone(rule.Values)
	slices.Sort(values)
	return strings.Join([]string{
		rule.Kind,
		rule.Value,
		rule.Value2,
		rule.Value3,
		rule.ID,
		rule.IdentityProviderID,
		rule.AccountID,
		strings.Join(values, "\x1f"),
	}, "\x00")
}

func accessGroupRulesEqual(left, right []flarecloudflare.ResolvedAccessRule) bool {
	if len(left) != len(right) {
		return false
	}
	if len(left) == 0 {
		return true
	}
	leftKeys := make([]string, len(left))
	rightKeys := make([]string, len(right))
	for i := range left {
		leftKeys[i] = accessGroupRuleKey(left[i])
		rightKeys[i] = accessGroupRuleKey(right[i])
	}
	slices.Sort(leftKeys)
	slices.Sort(rightKeys)
	return slices.Equal(leftKeys, rightKeys)
}

func accessGroupInputConflict(remote flarecloudflare.AccessGroup, input flarecloudflare.AccessGroupInput) string {
	switch {
	case remote.Undecodable:
		return "remote Access group has an undecodable configuration"
	case remote.Name != input.Name:
		return fmt.Sprintf("remote Access group name %q does not match desired %q", remote.Name, input.Name)
	case !accessGroupRulesEqual(remote.Include, input.Include):
		return "remote Access group include rules do not match desired rules"
	case !accessGroupRulesEqual(remote.Require, input.Require):
		return "remote Access group require rules do not match desired rules"
	case !accessGroupRulesEqual(remote.Exclude, input.Exclude):
		return "remote Access group exclude rules do not match desired rules"
	case remote.IsDefault != nil && *remote.IsDefault != input.IsDefault:
		return fmt.Sprintf("remote Access group isDefault=%t does not match desired isDefault=%t", *remote.IsDefault, input.IsDefault)
	default:
		return ""
	}
}

func accessGroupScope(zoneName string, zones []v1alpha1.CloudflareVerifiedZone) (flarecloudflare.AccessScope, error) {
	if zoneName == "" {
		return flarecloudflare.AccessScope{}, nil
	}
	normalized := strings.ToLower(strings.TrimSuffix(zoneName, "."))
	for _, zone := range zones {
		if strings.ToLower(strings.TrimSuffix(zone.Name, ".")) == normalized {
			if zone.ID == "" {
				return flarecloudflare.AccessScope{}, fmt.Errorf("zone %q has no verified ID in CloudflareAccount status.verified.zones", zoneName)
			}
			return flarecloudflare.AccessScope{ZoneID: zone.ID}, nil
		}
	}
	return flarecloudflare.AccessScope{}, fmt.Errorf("zone %q is not present in CloudflareAccount status.verified.zones", zoneName)
}
func accessGroupErrorReason(err error) string {
	var unsupported *flarecloudflare.UnsupportedAccessPolicyFieldError
	if errors.As(err, &unsupported) {
		return "Unsupported"
	}
	return "CloudflareError"
}

func (r *AccessGroupReconciler) reconcileDelete(ctx context.Context, object *v1alpha1.AccessGroup) (ctrl.Result, error) {
	if !controllerutil.ContainsFinalizer(object, v1alpha1.AccessGroupFinalizer) {
		return ctrl.Result{}, nil
	}
	needsRemoteDelete := object.Spec.ManagementPolicy != v1alpha1.ManagementPolicyObserveOnly &&
		object.Spec.DeletionPolicy == v1alpha1.DeletionPolicyDelete &&
		object.Status.GroupID != "" && object.Status.OwnershipVerified
	if needsRemoteDelete {
		references, err := r.referencingConsumers(ctx, object)
		if err != nil {
			return ctrl.Result{}, err
		}
		if len(references) > 0 {
			message := "Access group is still referenced by " + strings.Join(references, ", ")
			if patchErr := r.patchCleanupBlocked(ctx, object, "Referenced", message); patchErr != nil {
				return ctrl.Result{}, patchErr
			}
			return ctrl.Result{RequeueAfter: accessGroupDeleteRequeue}, nil
		}
		recordedAccountID := object.Status.AppliedAccountID
		api, account, err := accessClientForRecordedZoneAccount(ctx, r.Client, object.Namespace, object.Spec.AccountRef.Name, object.Status.ZoneID, recordedAccountID, authz.Request{PlatformObject: true}, r.NewCloudflareClient)
		if err != nil {
			return finishCleanupError(err, "RemoteError", func(reason, message string) error {
				return r.patchCleanupBlocked(ctx, object, reason, message)
			})
		}
		scope := flarecloudflare.AccessScope{ZoneID: object.Status.ZoneID}
		if object.Status.ZoneID == "" && recordedAccountID == "" && object.Spec.Zone != "" {
			remote, getErr := api.GetAccessGroup(ctx, scope, object.Status.GroupID)
			if getErr != nil {
				err = ignoreRecordedScopeDeleteNotFound(getErr, object.Status.ZoneID, recordedAccountID, object.Spec.Zone)
				if err == nil {
					err = errAmbiguousAccountScoped404
				}
				return finishCleanupError(err, "RemoteError", func(reason, message string) error {
					return r.patchCleanupBlocked(ctx, object, reason, message)
				})
			}
			if remote.ID != object.Status.GroupID {
				mismatchErr := fmt.Errorf("%w: remote Access group ID %q does not match status.groupId %q", errAmbiguousAccountScoped404, remote.ID, object.Status.GroupID)
				return finishCleanupError(mismatchErr, "Conflict", func(reason, message string) error {
					return r.patchCleanupBlocked(ctx, object, reason, message)
				})
			}
			if account.Spec.AccountID == "" {
				return finishCleanupError(newTerminalError("Invalid", "selected CloudflareAccount spec.accountId is empty"), "Invalid", func(reason, message string) error {
					return r.patchCleanupBlocked(ctx, object, reason, message)
				})
			}
			statusBase := client.MergeFromWithOptions(object.DeepCopy(), client.MergeFromWithOptimisticLock{})
			object.Status.AppliedAccountID = account.Spec.AccountID
			if err := r.Status().Patch(ctx, object, statusBase); err != nil {
				return ctrl.Result{}, err
			}
			recordedAccountID = object.Status.AppliedAccountID
		}
		if err = ignoreRecordedScopeDeleteNotFound(api.DeleteAccessGroup(ctx, scope, object.Status.GroupID), object.Status.ZoneID, recordedAccountID, object.Spec.Zone); err != nil {
			return finishCleanupError(err, "RemoteError", func(reason, message string) error {
				return r.patchCleanupBlocked(ctx, object, reason, message)
			})
		}
	}
	base := client.MergeFrom(object.DeepCopy())
	controllerutil.RemoveFinalizer(object, v1alpha1.AccessGroupFinalizer)
	return ctrl.Result{}, r.Patch(ctx, object, base)
}

func (r *AccessGroupReconciler) referencingConsumers(ctx context.Context, group *v1alpha1.AccessGroup) ([]string, error) {
	reader := r.reader()
	var references []string

	var policies v1alpha1.AccessPolicyList
	if listed, err := listOptionalObjects(ctx, reader, &policies); err != nil {
		return nil, fmt.Errorf("list AccessPolicies referencing group: %w", err)
	} else if listed {
		for index := range policies.Items {
			policy := &policies.Items[index]
			if accessRulesContainGroup(policy.Spec.Include, policy.Namespace, group.Namespace, group.Name, group.Status.GroupID) ||
				accessRulesContainGroup(policy.Spec.Require, policy.Namespace, group.Namespace, group.Name, group.Status.GroupID) ||
				accessRulesContainGroup(policy.Spec.Exclude, policy.Namespace, group.Namespace, group.Name, group.Status.GroupID) {
				references = append(references, "AccessPolicy/"+policy.Namespace+"/"+policy.Name)
			}
		}
	}

	var standaloneApps v1alpha1.AccessStandaloneApplicationList
	if listed, err := listOptionalObjects(ctx, reader, &standaloneApps); err != nil {
		return nil, fmt.Errorf("list AccessStandaloneApplications referencing group: %w", err)
	} else if listed {
		for index := range standaloneApps.Items {
			app := &standaloneApps.Items[index]
			if app.Spec.Infrastructure == nil {
				continue
			}
			for _, pol := range app.Spec.Infrastructure.Policies {
				if accessRulesContainGroup(pol.Include, app.Namespace, group.Namespace, group.Name, group.Status.GroupID) ||
					accessRulesContainGroup(pol.Require, app.Namespace, group.Namespace, group.Name, group.Status.GroupID) ||
					accessRulesContainGroup(pol.Exclude, app.Namespace, group.Namespace, group.Name, group.Status.GroupID) {
					references = append(references, "AccessStandaloneApplication/"+app.Namespace+"/"+app.Name)
					break
				}
			}
		}
	}

	var groups v1alpha1.AccessGroupList
	if listed, err := listOptionalObjects(ctx, reader, &groups); err != nil {
		return nil, fmt.Errorf("list AccessGroups referencing group: %w", err)
	} else if listed {
		objectKey := client.ObjectKeyFromObject(group)
		deletingByGroupID := make(map[string]types.NamespacedName)
		for index := range groups.Items {
			g := &groups.Items[index]
			if !g.DeletionTimestamp.IsZero() && g.Status.GroupID != "" {
				deletingByGroupID[g.Status.GroupID] = client.ObjectKeyFromObject(g)
			}
		}
		deletingDeps := make(map[types.NamespacedName][]types.NamespacedName)
		for index := range groups.Items {
			g := &groups.Items[index]
			if g.DeletionTimestamp.IsZero() {
				continue
			}
			gKey := client.ObjectKeyFromObject(g)
			deps := appendGroupRuleNamespacedNames(nil, g.Namespace, g.Spec.Include, g.Spec.Require, g.Spec.Exclude)
			for _, sliceRules := range [][]v1alpha1.AccessRule{g.Spec.Include, g.Spec.Require, g.Spec.Exclude} {
				for _, rule := range sliceRules {
					if rule.Group != nil && rule.Group.GroupRef.ExternalID != "" {
						if targetKey, ok := deletingByGroupID[rule.Group.GroupRef.ExternalID]; ok {
							deps = append(deps, targetKey)
						}
					}
				}
			}
			deletingDeps[gKey] = deps
		}
		for index := range groups.Items {
			peer := &groups.Items[index]
			if peer.UID == group.UID || (peer.Namespace == group.Namespace && peer.Name == group.Name) {
				continue
			}
			if !accessRulesContainGroup(peer.Spec.Include, peer.Namespace, group.Namespace, group.Name, group.Status.GroupID) &&
				!accessRulesContainGroup(peer.Spec.Require, peer.Namespace, group.Namespace, group.Name, group.Status.GroupID) &&
				!accessRulesContainGroup(peer.Spec.Exclude, peer.Namespace, group.Namespace, group.Name, group.Status.GroupID) {
				continue
			}
			// Break mutual deletion cycles among deleting AccessGroups deterministically
			// while still blocking non-cyclic parent -> child ordering.
			peerKey := client.ObjectKeyFromObject(peer)
			if !peer.DeletionTimestamp.IsZero() &&
				objectKey.String() > peerKey.String() &&
				accessGroupGraphReaches(deletingDeps, objectKey, peerKey) {
				continue
			}
			references = append(references, "AccessGroup/"+peer.Namespace+"/"+peer.Name)
		}
	}

	slices.Sort(references)
	return slices.Compact(references), nil
}

func accessGroupGraphReaches(deps map[types.NamespacedName][]types.NamespacedName, start, target types.NamespacedName) bool {
	if start == target {
		return true
	}
	visited := map[types.NamespacedName]bool{start: true}
	queue := []types.NamespacedName{start}
	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]
		for _, next := range deps[cur] {
			if next == target {
				return true
			}
			if !visited[next] {
				if _, isDeleting := deps[next]; isDeleting {
					visited[next] = true
					queue = append(queue, next)
				}
			}
		}
	}
	return false
}

func (r *AccessGroupReconciler) patchCleanupBlocked(ctx context.Context, object *v1alpha1.AccessGroup, reason, message string) error {
	forgetGate(r.Invalidator, "AccessGroup", client.ObjectKeyFromObject(object))
	generation := object.Generation
	return retry.RetryOnConflict(retry.DefaultBackoff, func() error {
		current := new(v1alpha1.AccessGroup)
		if err := r.reader().Get(ctx, client.ObjectKeyFromObject(object), current); err != nil {
			return err
		}
		if current.Generation != generation {
			return nil
		}
		before := current.DeepCopy()
		base := client.MergeFrom(before)
		current.Status.ObservedGeneration = generation
		current.Status.Conditions = mergeAccessConditions(current.Status.Conditions, r.now(),
			accessCondition(generation, "CleanupBlocked", metav1.ConditionTrue, reason, message),
			accessCondition(generation, "Ready", metav1.ConditionFalse, "CleanupBlocked", message),
		)
		if equality.Semantic.DeepEqual(before.Status, current.Status) {
			*object = *current
			return nil
		}
		if err := r.Status().Patch(ctx, current, base); err != nil {
			return err
		}
		*object = *current
		return nil
	})
}

func (r *AccessGroupReconciler) finishError(ctx context.Context, object *v1alpha1.AccessGroup, scope flarecloudflare.AccessScope, reason string, err error) (ctrl.Result, error) {
	resolvedReason, disp, _ := classifyReconcileError(err, reason)
	if disp == dispositionRetry && metaConditionTrue(object.Status.Conditions, "Accepted") && !flarecloudflare.IsNotFound(err) {
		if patchErr := r.patchReadyError(ctx, object, resolvedReason, err.Error()); patchErr != nil {
			return ctrl.Result{}, errors.Join(err, patchErr)
		}
		return ctrl.Result{}, err
	}
	return finishClassifiedError(err, reason, func(finalReason, message string) error {
		return r.patchStatus(ctx, object, "", scope, flarecloudflare.AccessGroup{ID: object.Status.GroupID}, object.Status.OwnershipVerified, metav1.ConditionFalse, finalReason, message)
	})
}
func accessGroupObservedState(remote flarecloudflare.AccessGroup) (*v1alpha1.AccessGroupObservedState, error) {
	include, err := accessRulesObserved(remote.Include)
	if err != nil {
		return nil, fmt.Errorf("convert observed Access group include rules: %w", err)
	}
	require, err := accessRulesObserved(remote.Require)
	if err != nil {
		return nil, fmt.Errorf("convert observed Access group require rules: %w", err)
	}
	exclude, err := accessRulesObserved(remote.Exclude)
	if err != nil {
		return nil, fmt.Errorf("convert observed Access group exclude rules: %w", err)
	}
	defaultRules, err := accessRulesObserved(remote.Default)
	if err != nil {
		return nil, fmt.Errorf("convert observed Access group default rules: %w", err)
	}
	var isDefault *bool
	if remote.IsDefault != nil {
		value := *remote.IsDefault
		isDefault = &value
	}
	return &v1alpha1.AccessGroupObservedState{
		Name: remote.Name, Include: include, Require: require, Exclude: exclude, IsDefault: isDefault, Default: defaultRules,
	}, nil
}

func (r *AccessGroupReconciler) patchStatus(ctx context.Context, object *v1alpha1.AccessGroup, accountID string, scope flarecloudflare.AccessScope, remote flarecloudflare.AccessGroup, owned bool, status metav1.ConditionStatus, reason, message string) error {
	generation := object.Generation
	persistIdentity := remote.ID != "" && (status == metav1.ConditionTrue || owned || object.Spec.ManagementPolicy == v1alpha1.ManagementPolicyObserveOnly)
	if status == metav1.ConditionTrue && remote.ID == "" {
		return fmt.Errorf("remote Access group response omitted ID")
	}
	if persistIdentity {
		if err := r.persistIdentity(ctx, object, scope, accountID, remote.ID, owned); err != nil {
			return err
		}
	}
	var observed *v1alpha1.AccessGroupObservedState
	if remote.Name != "" {
		var err error
		observed, err = accessGroupObservedState(remote)
		if err != nil {
			return err
		}
	}
	if status != metav1.ConditionTrue {
		forgetGate(r.Invalidator, "AccessGroup", client.ObjectKeyFromObject(object))
	}
	return retry.RetryOnConflict(retry.DefaultBackoff, func() error {
		current := new(v1alpha1.AccessGroup)
		if err := r.reader().Get(ctx, client.ObjectKeyFromObject(object), current); err != nil {
			return err
		}
		if current.Generation != generation {
			return nil
		}
		before := current.DeepCopy()
		base := client.MergeFrom(before)
		if observed != nil {
			current.Status.Observed = observed
		}
		if persistIdentity {
			current.Status.GroupID = remote.ID
			current.Status.ZoneID = scope.ZoneID
			current.Status.OwnershipVerified = owned
		}
		if status == metav1.ConditionTrue {
			current.Status.AppliedGeneration = generation
			if accountID != "" {
				current.Status.AppliedAccountID = accountID
			}
		}
		current.Status.AppliedHash = object.Status.AppliedHash
		current.Status.AppliedAt = object.Status.AppliedAt
		current.Status.ObservedGeneration = generation
		current.Status.Conditions = mergeAccessConditions(current.Status.Conditions, r.now(), accessCondition(generation, "Accepted", status, reason, message), accessCondition(generation, "Ready", status, reason, message))
		if equality.Semantic.DeepEqual(before.Status, current.Status) {
			*object = *current
			return nil
		}
		if err := r.Status().Patch(ctx, current, base); err != nil {
			return err
		}
		*object = *current
		return nil
	})
}

func (r *AccessGroupReconciler) persistCreateAttempt(ctx context.Context, object *v1alpha1.AccessGroup, accountID, name string) error {
	if object.Status.CreateAttemptName == name && object.Status.CreateAttemptAccountID == accountID {
		return nil
	}
	if r.Client == nil && r.APIReader == nil {
		object.Status.CreateAttemptName = name
		object.Status.CreateAttemptAccountID = accountID
		return nil
	}
	return retry.RetryOnConflict(retry.DefaultBackoff, func() error {
		current := new(v1alpha1.AccessGroup)
		if err := r.reader().Get(ctx, client.ObjectKeyFromObject(object), current); err != nil {
			return err
		}
		if current.Status.CreateAttemptName == name && current.Status.CreateAttemptAccountID == accountID {
			*object = *current
			return nil
		}
		base := client.MergeFrom(current.DeepCopy())
		current.Status.CreateAttemptName = name
		current.Status.CreateAttemptAccountID = accountID
		if err := r.Status().Patch(ctx, current, base); err != nil {
			return err
		}
		*object = *current
		return nil
	})
}

func (r *AccessGroupReconciler) persistIdentity(ctx context.Context, object *v1alpha1.AccessGroup, scope flarecloudflare.AccessScope, accountID, id string, owned bool) error {
	if r.Client == nil && r.APIReader == nil {
		object.Status.GroupID = id
		object.Status.ZoneID = scope.ZoneID
		object.Status.OwnershipVerified = owned
		if accountID != "" && object.Status.AppliedAccountID == "" {
			object.Status.AppliedAccountID = accountID
		}
		return nil
	}
	return retry.RetryOnConflict(retry.DefaultBackoff, func() error {
		current := new(v1alpha1.AccessGroup)
		if err := r.reader().Get(ctx, client.ObjectKeyFromObject(object), current); err != nil {
			return err
		}
		if current.Status.GroupID == id && current.Status.ZoneID == scope.ZoneID && current.Status.OwnershipVerified == owned && (accountID == "" || current.Status.AppliedAccountID != "") {
			*object = *current
			return nil
		}
		base := client.MergeFrom(current.DeepCopy())
		current.Status.GroupID = id
		current.Status.ZoneID = scope.ZoneID
		current.Status.OwnershipVerified = owned
		if accountID != "" && current.Status.AppliedAccountID == "" {
			current.Status.AppliedAccountID = accountID
		}
		if err := r.Status().Patch(ctx, current, base); err != nil {
			return err
		}
		*object = *current
		return nil
	})
}
func (r *AccessGroupReconciler) patchReadyError(ctx context.Context, object *v1alpha1.AccessGroup, reason, message string) error {
	forgetGate(r.Invalidator, "AccessGroup", client.ObjectKeyFromObject(object))
	generation := object.Generation
	return retry.RetryOnConflict(retry.DefaultBackoff, func() error {
		current := new(v1alpha1.AccessGroup)
		if err := r.reader().Get(ctx, client.ObjectKeyFromObject(object), current); err != nil {
			return err
		}
		if current.Generation != generation {
			return nil
		}
		before := current.DeepCopy()
		base := client.MergeFrom(before)
		current.Status.ObservedGeneration = generation
		current.Status.Conditions = preserveAcceptedCondition(current.Status.Conditions, generation, "Accepted", "Ready", reason, message, nil, r.now())
		if equality.Semantic.DeepEqual(before.Status, current.Status) {
			*object = *current
			return nil
		}
		if err := r.Status().Patch(ctx, current, base); err != nil {
			return err
		}
		*object = *current
		return nil
	})
}

func (r *AccessGroupReconciler) now() time.Time {
	if r.Now != nil {
		return r.Now()
	}
	return time.Now()
}

func (r *AccessGroupReconciler) reader() client.Reader {
	if r.APIReader != nil {
		return r.APIReader
	}
	return r.Client
}

// SetupWithManager registers the AccessGroup controller and dependency watches.
func (r *AccessGroupReconciler) SetupWithManager(manager ctrl.Manager) error {
	if r.Recorder == nil {
		r.Recorder = manager.GetEventRecorder("access-group")
	}
	if r.APIReader == nil {
		r.APIReader = manager.GetAPIReader()
	}
	if err := manager.GetFieldIndexer().IndexField(context.Background(), &v1alpha1.AccessGroup{}, accessGroupAccountIndex, func(object client.Object) []string {
		return []string{object.(*v1alpha1.AccessGroup).Spec.AccountRef.Name}
	}); err != nil {
		return fmt.Errorf("index AccessGroup accounts: %w", err)
	}
	if err := manager.GetFieldIndexer().IndexField(context.Background(), &v1alpha1.AccessGroup{}, accessGroupDependencyIndex, func(object client.Object) []string {
		group := object.(*v1alpha1.AccessGroup)
		return accessRuleDependencyKeys(group.Namespace, group.Spec.Include, group.Spec.Require, group.Spec.Exclude)
	}); err != nil {
		return fmt.Errorf("index AccessGroup dependencies: %w", err)
	}
	depOpts := builder.WithPredicates(accessDependencyWatchPredicate)
	consumerOpts := builder.WithPredicates(desiredStateChangedPredicate)
	b := ctrl.NewControllerManagedBy(manager).
		For(&v1alpha1.AccessGroup{}, builder.WithPredicates(desiredStateChangedPredicate)).
		Watches(&v1alpha1.CloudflareAccount{}, handler.EnqueueRequestsFromMapFunc(r.groupsForAccount)).
		Watches(&v1alpha1.AccessGroup{}, handler.EnqueueRequestsFromMapFunc(r.groupsForDependency), depOpts).
		Watches(&v1alpha1.AccessPolicy{}, handler.EnqueueRequestsFromMapFunc(r.groupsForConsumer), consumerOpts).
		Watches(&v1alpha1.AccessStandaloneApplication{}, handler.EnqueueRequestsFromMapFunc(r.groupsForConsumer), consumerOpts).
		Watches(&v1alpha1.IdentityProvider{}, handler.EnqueueRequestsFromMapFunc(r.groupsForDependency), depOpts).
		Watches(&v1alpha1.DevicePostureRule{}, handler.EnqueueRequestsFromMapFunc(r.groupsForDependency), depOpts).
		Watches(&v1alpha1.ServiceToken{}, handler.EnqueueRequestsFromMapFunc(r.groupsForDependency), depOpts).
		Watches(&v1alpha1.ZeroTrustList{}, handler.EnqueueRequestsFromMapFunc(r.groupsForDependency), depOpts).
		Watches(&corev1.Namespace{}, handler.EnqueueRequestsFromMapFunc(r.groupsForNamespace), builder.WithPredicates(namespaceLabelsChangedPredicate))
	if r.SweepEvents != nil {
		b = b.WatchesRawSource(source.Channel(r.SweepEvents, &handler.EnqueueRequestForObject{}))
	}
	return b.Complete(observedReconciler("access-group", r))
}
func (r *AccessGroupReconciler) groupsForAccount(ctx context.Context, object client.Object) []reconcile.Request {
	var list v1alpha1.AccessGroupList
	if err := r.List(ctx, &list, client.MatchingFields{accessGroupAccountIndex: object.GetName()}); err != nil {
		return nil
	}
	return accessGroupRequests(list.Items)
}
func (r *AccessGroupReconciler) groupsForDependency(ctx context.Context, object client.Object) []reconcile.Request {
	key, ok := accessDependencyObjectKey(object)
	if !ok {
		return nil
	}
	var list v1alpha1.AccessGroupList
	if err := r.List(ctx, &list, client.MatchingFields{accessGroupDependencyIndex: key}); err != nil {
		return nil
	}
	_, isSelfKind := object.(*v1alpha1.AccessGroup)
	selfKey := client.ObjectKeyFromObject(object)
	var out []reconcile.Request
	for i := range list.Items {
		itemKey := client.ObjectKeyFromObject(&list.Items[i])
		if isSelfKind && itemKey == selfKey {
			continue
		}
		out = append(out, reconcile.Request{NamespacedName: itemKey})
	}
	if isSelfKind {
		for _, req := range r.groupsForConsumer(ctx, object) {
			if req.NamespacedName != selfKey {
				out = append(out, req)
			}
		}
	}
	return deduplicateRequests(out)
}

func (r *AccessGroupReconciler) groupsForConsumer(ctx context.Context, _ client.Object) []reconcile.Request {
	var list v1alpha1.AccessGroupList
	if err := r.List(ctx, &list); err != nil {
		return nil
	}
	var out []reconcile.Request
	for i := range list.Items {
		if !list.Items[i].DeletionTimestamp.IsZero() {
			out = append(out, reconcile.Request{NamespacedName: types.NamespacedName{Namespace: list.Items[i].Namespace, Name: list.Items[i].Name}})
		}
	}
	return out
}
func (r *AccessGroupReconciler) groupsForNamespace(ctx context.Context, object client.Object) []reconcile.Request {
	var list v1alpha1.AccessGroupList
	if err := r.List(ctx, &list, client.InNamespace(object.GetName())); err != nil {
		return nil
	}
	return accessGroupRequests(list.Items)
}
func accessGroupRequests(items []v1alpha1.AccessGroup) []reconcile.Request {
	out := make([]reconcile.Request, len(items))
	for i := range items {
		out[i] = reconcile.Request{NamespacedName: types.NamespacedName{Namespace: items[i].Namespace, Name: items[i].Name}}
	}
	return out
}
