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
	accessPolicyAccountIndex    = accessAccountIndex + ".accessPolicy"
	accessPolicyDependencyIndex = ".spec.dependencies.accessPolicy"
	accessPolicyDeleteRequeue   = 2 * time.Second
)

// AccessPolicyReconciler manages reusable Cloudflare Access policies.
type AccessPolicyReconciler struct {
	client.Client
	Scheme              *runtime.Scheme
	NewCloudflareClient NewAccessCloudflareClient
	Now                 func() time.Time
	Recorder            recorder.EventRecorder
	DriftPolicy         DriftPolicy
	Freshness           freshness.Policy
	Invalidator         *freshness.Latch
	SweepEvents         <-chan event.GenericEvent
}

// +kubebuilder:rbac:groups=flareway.bhyoo.com,resources=accesspolicies;accessgroups;identityproviders;deviceposturerules;servicetokens;cloudflareaccounts,verbs=get;list;watch
// +kubebuilder:rbac:groups=flareway.bhyoo.com,resources=accesspolicies,verbs=create;update;patch;delete
// +kubebuilder:rbac:groups=flareway.bhyoo.com,resources=accesspolicies/status,verbs=get;update;patch
// +kubebuilder:rbac:groups=flareway.bhyoo.com,resources=accesspolicies/finalizers,verbs=update
// +kubebuilder:rbac:groups="",resources=secrets;namespaces,verbs=get;list;watch

// Reconcile converges one AccessPolicy with its Cloudflare Access policy.
func (r *AccessPolicyReconciler) Reconcile(ctx context.Context, request ctrl.Request) (ctrl.Result, error) {
	object := new(v1alpha1.AccessPolicy)
	if err := r.Get(ctx, request.NamespacedName, object); err != nil {
		return ctrl.Result{}, releaseGoneObject(r.Invalidator, "AccessPolicy", request.NamespacedName, err)
	}
	if !object.DeletionTimestamp.IsZero() {
		return r.reconcileDelete(ctx, object)
	}
	if !controllerutil.ContainsFinalizer(object, v1alpha1.AccessPolicyFinalizer) {
		base := client.MergeFrom(object.DeepCopy())
		controllerutil.AddFinalizer(object, v1alpha1.AccessPolicyFinalizer)
		if err := r.Patch(ctx, object, base); err != nil {
			return ctrl.Result{}, err
		}
		return ctrl.Result{}, nil
	}
	api, account, err := accessClientForAccount(ctx, r.Client, object.Namespace, object.Spec.AccountRef.Name, authz.Request{PlatformObject: true}, r.NewCloudflareClient)
	if err != nil {
		return r.finishAccessPolicyError(ctx, object, privateErrorReason(err), err)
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
		return r.finishAccessPolicyError(ctx, object, accessReferenceErrorReason(hardErr), hardErr)
	}
	require, err := resolveAccessRules(ctx, r.Client, object.Namespace, account, api, object.Spec.Require)
	if hardErr := captureRuleErr(err); hardErr != nil {
		return r.finishAccessPolicyError(ctx, object, accessReferenceErrorReason(hardErr), hardErr)
	}
	if object.Spec.Require == nil {
		require = nil
	}
	exclude, err := resolveAccessRules(ctx, r.Client, object.Namespace, account, api, object.Spec.Exclude)
	if hardErr := captureRuleErr(err); hardErr != nil {
		return r.finishAccessPolicyError(ctx, object, accessReferenceErrorReason(hardErr), hardErr)
	}
	if pendingRuleErr != nil {
		return r.finishAccessPolicyError(ctx, object, "Pending", pendingRuleErr)
	}
	if object.Spec.Exclude == nil {
		exclude = nil
	}
	name, err := accessRemoteName(ctx, r.Client, object.Namespace, object.Spec.Name)
	if err != nil {
		return r.finishAccessPolicyError(ctx, object, "Pending", err)
	}
	if effectiveManagementPolicy(object.Spec.ManagementPolicy) != v1alpha1.ManagementPolicyObserveOnly {
		var peers v1alpha1.AccessPolicyList
		if err := r.List(ctx, &peers, client.InNamespace(object.Namespace)); err != nil {
			return ctrl.Result{}, err
		}
		candidates := make([]accessNamedCandidate, 0, len(peers.Items))
		for i := range peers.Items {
			peer := &peers.Items[i]
			peerName, nameErr := accessRemoteName(ctx, r.Client, peer.Namespace, peer.Spec.Name)
			if nameErr != nil {
				return r.finishAccessPolicyError(ctx, object, "Pending", nameErr)
			}
			candidates = append(candidates, accessNamedCandidate{
				key:        client.ObjectKeyFromObject(peer),
				uid:        peer.UID,
				deleting:   !peer.DeletionTimestamp.IsZero(),
				account:    peer.Spec.AccountRef.Name,
				remoteID:   peer.Status.PolicyID,
				remoteName: peerName,
				created:    peer.CreationTimestamp,
			})
		}
		if blocker, collided := hasSameNamespaceAccessNameCollision(accessNamedCandidate{
			key:        client.ObjectKeyFromObject(object),
			uid:        object.UID,
			account:    object.Spec.AccountRef.Name,
			remoteID:   object.Status.PolicyID,
			remoteName: name,
			created:    object.CreationTimestamp,
		}, candidates); collided {
			forgetGate(r.Invalidator, "AccessPolicy", request.NamespacedName)
			return ctrl.Result{}, r.patchAccessPolicyStatus(ctx, object, "", nil, object.Status.OwnershipVerified, nil, metav1.ConditionFalse, "Conflict", fmt.Sprintf("remote Access policy name %q conflicts with AccessPolicy %s", name, blocker.key))
		}
	}
	input := accessPolicyInput(object.Spec, name, include, require, exclude)

	if effectiveManagementPolicy(object.Spec.ManagementPolicy) == v1alpha1.ManagementPolicyObserveOnly {
		if object.Spec.ExternalRef == nil {
			return ctrl.Result{}, r.patchAccessPolicyStatus(ctx, object, "", nil, object.Status.OwnershipVerified, nil, metav1.ConditionFalse, "Invalid", "ObserveOnly AccessPolicy requires externalRef")
		}
		remote, getErr := api.GetAccessPolicy(ctx, object.Spec.ExternalRef.PolicyID)
		if getErr != nil {
			return r.finishAccessPolicyError(ctx, object, "CloudflareError", classifyRemoteRefError(getErr, "TargetNotFound", externalRefNotFoundRequeue, "get Cloudflare Access policy"))
		}
		var wouldApply *v1alpha1.AccessPolicyObservedState
		message := "Access policy is observed without mutation"
		if !flarecloudflare.AccessPolicyMatchesInput(remote, input) {
			wouldApply, err = accessPolicyStateFromInput(input)
			if err != nil {
				return r.finishAccessPolicyError(ctx, object, "Unsupported", err)
			}
			message = "Access policy drift is observed without mutation"
		}
		owned := object.Status.OwnershipVerified && object.Status.PolicyID == remote.ID
		return ctrl.Result{}, r.patchAccessPolicyStatus(ctx, object, account.Spec.AccountID, &remote, owned, wouldApply, metav1.ConditionTrue, "Observed", message)
	}

	// T1 gate: the managed path below reads the remote policy before any
	// write. ObserveOnly above stays ungated (safety condition 9). Adoption
	// reads are T0 by construction: the gate only opens once status.policyId
	// is bound and the applied hash matches.
	clusterID := gateClusterID(ctx, r.Client)
	decision := evaluateGate(r.Freshness, r.Invalidator, freshness.GradeAuthz, gateInput{
		Kind: "AccessPolicy", Namespace: object.Namespace, Name: object.Name,
		UID: object.UID, RemoteID: object.Status.PolicyID,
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

	policyID := object.Status.PolicyID
	owned := object.Status.OwnershipVerified
	var remote flarecloudflare.AccessPolicy
	if policyID == "" {
		switch {
		case object.Spec.Adoption.Mode == v1alpha1.AdoptionModeAdoptByID:
			if object.Spec.ExternalRef == nil {
				return ctrl.Result{}, r.patchAccessPolicyStatus(ctx, object, "", nil, false, nil, metav1.ConditionFalse, "Invalid", "AdoptById AccessPolicy requires externalRef")
			}
			remote, err = api.GetAccessPolicy(ctx, object.Spec.ExternalRef.PolicyID)
			if err != nil {
				return r.finishAccessPolicyError(ctx, object, "CloudflareError", err)
			}
			if err = validateAccessPolicyAdoption(object, input, remote); err != nil {
				return ctrl.Result{}, r.patchAccessPolicyStatus(ctx, object, "", nil, false, nil, metav1.ConditionFalse, "Conflict", err.Error())
			}
			policyID = remote.ID
			owned = true
			if !flarecloudflare.AccessPolicyMatchesInput(remote, input) {
				if err = r.persistAccessPolicyIdentity(ctx, object, account.Spec.AccountID, policyID, true); err != nil {
					return ctrl.Result{}, err
				}
				remote, err = api.UpdateAccessPolicy(ctx, policyID, input)
				if err != nil {
					return r.finishAccessPolicyError(ctx, object, accessPolicyErrorReason(err), err)
				}
			}
		case object.Spec.ExternalRef != nil:
			return ctrl.Result{}, r.patchAccessPolicyStatus(ctx, object, "", nil, false, nil, metav1.ConditionFalse, "Invalid", "Managed externalRef requires adoption.mode AdoptById")
		default:
			recovered, found, err := findAccessPolicyByName(ctx, api, input.Name)
			if err != nil {
				return r.finishAccessPolicyError(ctx, object, accessPolicyErrorReason(err), err)
			}
			if found {
				if object.Status.CreateAttemptName != input.Name || object.Status.CreateAttemptAccountID != account.Spec.AccountID {
					return ctrl.Result{}, r.patchAccessPolicyStatus(ctx, object, "", nil, false, nil, metav1.ConditionFalse, "Conflict", fmt.Sprintf("remote Access policy %q (%s) already exists without a prior create attempt checkpoint; set adoption.mode=AdoptById to adopt it", input.Name, recovered.ID))
				}
				if recovered.Undecodable {
					return r.finishAccessPolicyError(ctx, object, "CloudflareError", fmt.Errorf("remote Access policy %q (%s) could not be decoded during create recovery", input.Name, recovered.ID))
				}
				remote = recovered
				policyID = remote.ID
				owned = true
				if !flarecloudflare.AccessPolicyMatchesInput(remote, input) {
					if err = r.persistAccessPolicyIdentity(ctx, object, account.Spec.AccountID, policyID, true); err != nil {
						return ctrl.Result{}, err
					}
					remote, err = api.UpdateAccessPolicy(ctx, policyID, input)
					if err != nil {
						return r.finishAccessPolicyError(ctx, object, accessPolicyErrorReason(err), err)
					}
				}
			} else {
				if err = r.persistAccessPolicyCreateAttempt(ctx, object, account.Spec.AccountID, input.Name); err != nil {
					return ctrl.Result{}, err
				}
				remote, err = api.CreateAccessPolicy(ctx, input)
				if err != nil {
					return r.finishAccessPolicyError(ctx, object, accessPolicyErrorReason(err), err)
				}
				policyID = remote.ID
				owned = true
			}
		}
	} else {
		if !owned {
			return ctrl.Result{}, r.patchAccessPolicyStatus(ctx, object, "", nil, false, nil, metav1.ConditionFalse, "Conflict", "remote policy ID is not verified as created or explicitly adopted by this AccessPolicy")
		}
		remote, err = api.GetAccessPolicy(ctx, policyID)
		if err != nil {
			return r.finishAccessPolicyError(ctx, object, "CloudflareError", err)
		}
		if !flarecloudflare.AccessPolicyMatchesInput(remote, input) {
			shouldHold, alreadyHeld, message := evaluateOutOfBandDrift(
				r.DriftPolicy, r.Recorder, r.Invalidator, "AccessPolicy", object, "ReconcileAccessPolicy",
				fmt.Sprintf("Access policy changed out of band: remote policy %s", policyID),
				object.Generation, object.Status.AppliedGeneration, object.Status.AppliedAccountID, account.Spec.AccountID,
				object.Status.Conditions, "Ready",
			)
			if shouldHold {
				if alreadyHeld {
					return ctrl.Result{}, nil
				}
				if err := r.patchAccessPolicyDriftHold(ctx, object, owned, message); err != nil {
					return ctrl.Result{}, err
				}
				return ctrl.Result{}, nil
			}
			remote, err = api.UpdateAccessPolicy(ctx, policyID, input)
			if err != nil {
				return r.finishAccessPolicyError(ctx, object, accessPolicyErrorReason(err), err)
			}
		}
	}
	if remote.ID == "" {
		remote.ID = policyID
	}
	if err := r.patchAccessPolicyStatus(ctx, object, account.Spec.AccountID, &remote, owned, nil, metav1.ConditionTrue, "Ready", "Access policy is synchronized"); err != nil {
		return ctrl.Result{}, err
	}
	// The sweep's policy listing carries every field AccessPolicyMatchesInput
	// compares; rule references are resolved before the gate on every pass.
	stamp := newGateStamp(decision.DesiredHash, r.now()).withContent(contentBaseline(func(listed any) bool {
		policy, ok := listed.(flarecloudflare.AccessPolicy)
		return ok && policy.ID == remote.ID && flarecloudflare.AccessPolicyMatchesInput(policy, input)
	}, remote))
	if err := persistGateStamp(ctx, r.Client, r.Invalidator, object, stamp); err != nil {
		return ctrl.Result{}, err
	}
	clearGate(r.Invalidator, "AccessPolicy", request.NamespacedName)
	return ctrl.Result{RequeueAfter: r.Freshness.TTL(freshness.GradeAuthz)}, nil
}

func accessPolicyInput(spec v1alpha1.AccessPolicySpec, name string, include, require, exclude []flarecloudflare.ResolvedAccessRule) flarecloudflare.AccessPolicyInput {
	input := flarecloudflare.AccessPolicyInput{
		Name:              name,
		Decision:          string(spec.Decision),
		Include:           include,
		Require:           require,
		Exclude:           exclude,
		SessionDuration:   spec.SessionDuration,
		IsolationRequired: spec.IsolationRequired,
	}
	if spec.PurposeJustification != nil {
		input.PurposeJustificationRequired = new(spec.PurposeJustification.Required)
		input.PurposeJustificationPrompt = spec.PurposeJustification.Prompt
	}
	if spec.Approval != nil {
		input.ApprovalRequired = new(spec.Approval.Required)
		input.ApprovalGroups = make([]flarecloudflare.AccessApprovalGroup, len(spec.Approval.Groups))
		for i := range spec.Approval.Groups {
			input.ApprovalGroups[i] = flarecloudflare.AccessApprovalGroup{
				ApprovalsNeeded: spec.Approval.Groups[i].ApprovalsNeeded,
				EmailAddresses:  append([]string(nil), spec.Approval.Groups[i].EmailAddresses...),
				EmailListID:     spec.Approval.Groups[i].EmailListID,
			}
		}
	}
	if spec.ConnectionRules != nil {
		input.ConnectionRules = &flarecloudflare.AccessPolicyConnectionRules{}
		if spec.ConnectionRules.RDP != nil {
			input.ConnectionRules.RDP = &flarecloudflare.AccessPolicyRDPConnectionRules{
				AllowedClipboardLocalToRemoteFormats: accessClipboardFormats(spec.ConnectionRules.RDP.AllowedClipboardLocalToRemoteFormats),
				AllowedClipboardRemoteToLocalFormats: accessClipboardFormats(spec.ConnectionRules.RDP.AllowedClipboardRemoteToLocalFormats),
			}
		}
	}
	if spec.MFAConfig != nil {
		input.MFAConfig = &flarecloudflare.AccessPolicyMFAConfig{
			AllowedAuthenticators: accessMFAAuthenticators(spec.MFAConfig.AllowedAuthenticators),
			MFADisabled:           spec.MFAConfig.MFADisabled,
			SessionDuration:       spec.MFAConfig.SessionDuration,
		}
	}
	return input
}

func validateAccessPolicyAdoption(object *v1alpha1.AccessPolicy, input flarecloudflare.AccessPolicyInput, remote flarecloudflare.AccessPolicy) error {
	expectedName := object.Spec.Adoption.Expect.Name
	if expectedName == "" {
		expectedName = input.Name
	}
	if remote.Name != expectedName {
		return fmt.Errorf("remote policy name %q does not match adoption expectation %q", remote.Name, expectedName)
	}
	if remote.Decision != input.Decision {
		return fmt.Errorf("remote policy decision %q does not match adoption expectation %q", remote.Decision, input.Decision)
	}
	return nil
}

func accessPolicyStateFromRemote(remote flarecloudflare.AccessPolicy) (*v1alpha1.AccessPolicyObservedState, error) {
	include, err := accessRulesObserved(remote.Include)
	if err != nil {
		return nil, err
	}
	require, err := accessRulesObserved(remote.Require)
	if err != nil {
		return nil, err
	}
	exclude, err := accessRulesObserved(remote.Exclude)
	if err != nil {
		return nil, err
	}
	return &v1alpha1.AccessPolicyObservedState{
		Name:                 remote.Name,
		Decision:             v1alpha1.AccessPolicyDecision(remote.Decision),
		Include:              include,
		Require:              require,
		Exclude:              exclude,
		SessionDuration:      remote.SessionDuration,
		PurposeJustification: &v1alpha1.AccessPolicyPurposeJustification{Required: remote.PurposeJustificationRequired, Prompt: remote.PurposeJustificationPrompt},
		Approval:             accessPolicyApprovalObserved(remote.ApprovalRequired, remote.ApprovalGroups),
		IsolationRequired:    new(remote.IsolationRequired),
		ConnectionRules:      accessPolicyConnectionRulesObserved(remote.ConnectionRules),
		MFAConfig:            accessPolicyMFAObserved(remote.MFAConfig),
	}, nil
}

func accessPolicyStateFromInput(input flarecloudflare.AccessPolicyInput) (*v1alpha1.AccessPolicyObservedState, error) {
	include, err := accessRulesObserved(input.Include)
	if err != nil {
		return nil, err
	}
	require, err := accessRulesObserved(input.Require)
	if err != nil {
		return nil, err
	}
	exclude, err := accessRulesObserved(input.Exclude)
	if err != nil {
		return nil, err
	}
	state := &v1alpha1.AccessPolicyObservedState{
		Name:              input.Name,
		Decision:          v1alpha1.AccessPolicyDecision(input.Decision),
		Include:           include,
		Require:           require,
		Exclude:           exclude,
		SessionDuration:   input.SessionDuration,
		IsolationRequired: input.IsolationRequired,
	}
	if input.PurposeJustificationRequired != nil {
		state.PurposeJustification = &v1alpha1.AccessPolicyPurposeJustification{
			Required: *input.PurposeJustificationRequired,
			Prompt:   input.PurposeJustificationPrompt,
		}
	}
	if input.ApprovalRequired != nil {
		state.Approval = accessPolicyApprovalObserved(*input.ApprovalRequired, input.ApprovalGroups)
	}
	if input.ConnectionRules != nil {
		state.ConnectionRules = accessPolicyConnectionRulesObserved(*input.ConnectionRules)
	}
	if input.MFAConfig != nil {
		state.MFAConfig = accessPolicyMFAObserved(*input.MFAConfig)
	}
	return state, nil
}

func accessPolicyApprovalObserved(required bool, groups []flarecloudflare.AccessApprovalGroup) *v1alpha1.AccessPolicyApproval {
	out := &v1alpha1.AccessPolicyApproval{Required: required, Groups: make([]v1alpha1.AccessPolicyApprovalGroup, len(groups))}
	for i := range groups {
		out.Groups[i] = v1alpha1.AccessPolicyApprovalGroup{
			ApprovalsNeeded: groups[i].ApprovalsNeeded,
			EmailAddresses:  append([]string(nil), groups[i].EmailAddresses...),
			EmailListID:     groups[i].EmailListID,
		}
	}
	return out
}

func accessPolicyConnectionRulesObserved(value flarecloudflare.AccessPolicyConnectionRules) *v1alpha1.AccessPolicyConnectionRules {
	out := &v1alpha1.AccessPolicyConnectionRules{}
	if value.RDP != nil {
		out.RDP = &v1alpha1.AccessPolicyRDPConnectionRules{
			AllowedClipboardLocalToRemoteFormats: accessClipboardFormatsObserved(value.RDP.AllowedClipboardLocalToRemoteFormats),
			AllowedClipboardRemoteToLocalFormats: accessClipboardFormatsObserved(value.RDP.AllowedClipboardRemoteToLocalFormats),
		}
	}
	return out
}

func accessPolicyMFAObserved(value flarecloudflare.AccessPolicyMFAConfig) *v1alpha1.AccessPolicyMFAConfig {
	return &v1alpha1.AccessPolicyMFAConfig{
		AllowedAuthenticators: accessMFAAuthenticatorsObserved(value.AllowedAuthenticators),
		MFADisabled:           value.MFADisabled,
		SessionDuration:       value.SessionDuration,
	}
}

func accessClipboardFormats(values []v1alpha1.AccessPolicyClipboardFormat) []string {
	if values == nil {
		return nil
	}
	out := make([]string, len(values))
	for i := range values {
		out[i] = string(values[i])
	}
	return out
}

func accessClipboardFormatsObserved(values []string) []v1alpha1.AccessPolicyClipboardFormat {
	if values == nil {
		return nil
	}
	out := make([]v1alpha1.AccessPolicyClipboardFormat, len(values))
	for i := range values {
		out[i] = v1alpha1.AccessPolicyClipboardFormat(values[i])
	}
	return out
}

func accessMFAAuthenticators(values []v1alpha1.AccessPolicyMFAAuthenticator) []string {
	if values == nil {
		return nil
	}
	out := make([]string, len(values))
	for i := range values {
		out[i] = string(values[i])
	}
	return out
}

func accessMFAAuthenticatorsObserved(values []string) []v1alpha1.AccessPolicyMFAAuthenticator {
	if values == nil {
		return nil
	}
	out := make([]v1alpha1.AccessPolicyMFAAuthenticator, len(values))
	for i := range values {
		out[i] = v1alpha1.AccessPolicyMFAAuthenticator(values[i])
	}
	return out
}

func accessRulesObserved(values []flarecloudflare.ResolvedAccessRule) ([]v1alpha1.AccessRuleObservation, error) {
	if values == nil {
		return nil, nil
	}
	out := make([]v1alpha1.AccessRuleObservation, len(values))
	for i := range values {
		value := values[i]
		switch value.Kind {
		case "email", "emailDomain", "emailList", "everyone", "ip", "ipList", "certificate", "commonName",
			"group", "azureAD", "githubOrganization", "gsuite", "okta", "saml", "oidc", "serviceToken",
			"anyValidServiceToken", "externalEvaluation", "geo", "authMethod", "devicePosture", "loginMethod",
			"authContext", "linkedAppToken", "userRiskScore", "cloudflareAccountMember":
		default:
			return nil, &flarecloudflare.UnsupportedAccessPolicyFieldError{Field: "rule kind", Value: value.Kind}
		}
		out[i] = v1alpha1.AccessRuleObservation{
			Kind:               value.Kind,
			Value:              value.Value,
			Value2:             value.Value2,
			Value3:             value.Value3,
			Values:             append([]string(nil), value.Values...),
			ID:                 value.ID,
			IdentityProviderID: value.IdentityProviderID,
			AccountID:          value.AccountID,
		}
	}
	return out, nil
}

func (r *AccessPolicyReconciler) finishAccessPolicyError(ctx context.Context, object *v1alpha1.AccessPolicy, reason string, err error) (ctrl.Result, error) {
	if accessPolicyErrorReason(err) == "Unsupported" {
		err = newTerminalError("Unsupported", "%s", err.Error())
		reason = "Unsupported"
	}
	classifiedReason, disp, requeueAfter := classifyReconcileError(err, reason)
	if reason == "CloudflareError" && metaConditionTrue(object.Status.Conditions, "Accepted") && !flarecloudflare.IsNotFound(err) && disp == dispositionRetry {
		if patchErr := r.patchAccessPolicyReadyError(ctx, object, classifiedReason, err.Error()); patchErr != nil {
			return ctrl.Result{}, errors.Join(err, patchErr)
		}
		return ctrl.Result{}, err
	}
	if patchErr := r.patchAccessPolicyStatus(ctx, object, "", nil, object.Status.OwnershipVerified, nil, metav1.ConditionFalse, classifiedReason, err.Error()); patchErr != nil {
		if disp == dispositionRetry {
			return ctrl.Result{}, errors.Join(err, patchErr)
		}
		return ctrl.Result{}, patchErr
	}
	return disp.reconcileResult(err, requeueAfter)
}

func (r *AccessPolicyReconciler) patchAccessPolicyReadyError(ctx context.Context, object *v1alpha1.AccessPolicy, reason, message string) error {
	forgetGate(r.Invalidator, "AccessPolicy", client.ObjectKeyFromObject(object))
	generation := object.Generation
	return retry.RetryOnConflict(retry.DefaultBackoff, func() error {
		current := new(v1alpha1.AccessPolicy)
		if err := r.Get(ctx, client.ObjectKeyFromObject(object), current); err != nil {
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

func (r *AccessPolicyReconciler) patchAccessPolicyDriftHold(ctx context.Context, object *v1alpha1.AccessPolicy, owned bool, message string) error {
	forgetGate(r.Invalidator, "AccessPolicy", client.ObjectKeyFromObject(object))
	generation := object.Generation
	return retry.RetryOnConflict(retry.DefaultBackoff, func() error {
		current := new(v1alpha1.AccessPolicy)
		if err := r.Get(ctx, client.ObjectKeyFromObject(object), current); err != nil {
			return err
		}
		if current.Generation != generation {
			return nil
		}
		base := client.MergeFrom(current.DeepCopy())
		current.Status.OwnershipVerified = owned
		current.Status.ObservedGeneration = generation
		current.Status.Conditions = preserveAcceptedCondition(current.Status.Conditions, generation, "Accepted", "Ready", "DriftHold", message, nil, r.now())
		if err := r.Status().Patch(ctx, current, base); err != nil {
			return err
		}
		*object = *current
		return nil
	})
}

func accessPolicyErrorReason(err error) string {
	var unsupported *flarecloudflare.UnsupportedAccessPolicyFieldError
	if errors.As(err, &unsupported) {
		return "Unsupported"
	}
	return "CloudflareError"
}

func (r *AccessPolicyReconciler) reconcileDelete(ctx context.Context, object *v1alpha1.AccessPolicy) (ctrl.Result, error) {
	if !controllerutil.ContainsFinalizer(object, v1alpha1.AccessPolicyFinalizer) {
		return ctrl.Result{}, nil
	}
	needsRemoteDelete := object.Spec.ManagementPolicy != v1alpha1.ManagementPolicyObserveOnly &&
		object.Spec.DeletionPolicy == v1alpha1.DeletionPolicyDelete &&
		object.Status.PolicyID != "" && object.Status.OwnershipVerified
	if needsRemoteDelete {
		references, err := r.referencingConsumers(ctx, object)
		if err != nil {
			return ctrl.Result{}, err
		}
		if len(references) > 0 {
			message := "Access policy is still referenced by " + strings.Join(references, ", ")
			if patchErr := r.patchCleanupBlocked(ctx, object, "Referenced", message); patchErr != nil {
				return ctrl.Result{}, patchErr
			}
			return ctrl.Result{RequeueAfter: accessPolicyDeleteRequeue}, nil
		}
		api, account, err := accessClientForAccount(ctx, r.Client, object.Namespace, object.Spec.AccountRef.Name, authz.Request{PlatformObject: true}, r.NewCloudflareClient)
		if err != nil {
			return finishCleanupError(err, "RemoteError", func(reason, message string) error {
				return r.patchCleanupBlocked(ctx, object, reason, message)
			})
		}
		if err = checkDeleteAccountMatch("AccessPolicy", object.Status.AppliedAccountID, account.Spec.AccountID); err != nil {
			return finishCleanupError(err, "Conflict", func(reason, message string) error {
				return r.patchCleanupBlocked(ctx, object, reason, message)
			})
		}
		if err = ignoreRemoteNotFound(api.DeleteAccessPolicy(ctx, object.Status.PolicyID)); err != nil {
			return finishCleanupError(err, "RemoteError", func(reason, message string) error {
				return r.patchCleanupBlocked(ctx, object, reason, message)
			})
		}
	}
	base := client.MergeFrom(object.DeepCopy())
	controllerutil.RemoveFinalizer(object, v1alpha1.AccessPolicyFinalizer)
	return ctrl.Result{}, r.Patch(ctx, object, base)
}

func (r *AccessPolicyReconciler) referencingConsumers(ctx context.Context, policy *v1alpha1.AccessPolicy) ([]string, error) {
	var references []string
	var applications v1alpha1.AccessApplicationList
	if listed, err := listOptionalObjects(ctx, r.Client, &applications); err != nil {
		return nil, fmt.Errorf("list AccessApplications referencing policy: %w", err)
	} else if listed {
		for index := range applications.Items {
			app := &applications.Items[index]
			if accessApplicationReferencesPolicy(app, policy) {
				references = append(references, "AccessApplication/"+app.Namespace+"/"+app.Name)
			}
		}
	}
	var standaloneApps v1alpha1.AccessStandaloneApplicationList
	if listed, err := listOptionalObjects(ctx, r.Client, &standaloneApps); err != nil {
		return nil, fmt.Errorf("list AccessStandaloneApplications referencing policy: %w", err)
	} else if listed {
		for index := range standaloneApps.Items {
			app := &standaloneApps.Items[index]
			for i := range app.Spec.Policies {
				if accessPolicyRefMatches(&app.Spec.Policies[i], app.Namespace, policy.Namespace, policy.Name, policy.Status.PolicyID) {
					references = append(references, "AccessStandaloneApplication/"+app.Namespace+"/"+app.Name)
					break
				}
			}
		}
	}
	slices.Sort(references)
	return slices.Compact(references), nil
}

func accessApplicationReferencesPolicy(app *v1alpha1.AccessApplication, policy *v1alpha1.AccessPolicy) bool {
	if app == nil || policy == nil {
		return false
	}
	for i := range app.Spec.Policies {
		if accessPolicyRefMatches(&app.Spec.Policies[i], app.Namespace, policy.Namespace, policy.Name, policy.Status.PolicyID) {
			return true
		}
	}
	for i := range app.Spec.Bypass.Children {
		if accessPolicyRefMatches(app.Spec.Bypass.Children[i].PolicyRef, app.Namespace, policy.Namespace, policy.Name, policy.Status.PolicyID) {
			return true
		}
	}
	appliedRefKey := "ref:" + policy.Namespace + "/" + policy.Name
	appliedExtKey := ""
	if policy.Status.PolicyID != "" {
		appliedExtKey = "ext:" + policy.Status.PolicyID
	}
	for _, appliedKey := range app.Status.AppliedPolicies {
		if appliedKey == appliedRefKey || (appliedExtKey != "" && appliedKey == appliedExtKey) {
			return true
		}
	}
	return false
}

func (r *AccessPolicyReconciler) patchCleanupBlocked(ctx context.Context, object *v1alpha1.AccessPolicy, reason, message string) error {
	forgetGate(r.Invalidator, "AccessPolicy", client.ObjectKeyFromObject(object))
	generation := object.Generation
	return retry.RetryOnConflict(retry.DefaultBackoff, func() error {
		current := new(v1alpha1.AccessPolicy)
		if err := r.Get(ctx, client.ObjectKeyFromObject(object), current); err != nil {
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
func (r *AccessPolicyReconciler) patchAccessPolicyStatus(ctx context.Context, object *v1alpha1.AccessPolicy, accountID string, remote *flarecloudflare.AccessPolicy, owned bool, wouldApply *v1alpha1.AccessPolicyObservedState, status metav1.ConditionStatus, reason, message string) error {
	if status != metav1.ConditionTrue {
		forgetGate(r.Invalidator, "AccessPolicy", client.ObjectKeyFromObject(object))
	}
	generation := object.Generation
	persistIdentity := remote != nil && remote.ID != "" && (status == metav1.ConditionTrue || owned || object.Spec.ManagementPolicy == v1alpha1.ManagementPolicyObserveOnly)
	if status == metav1.ConditionTrue && remote != nil && remote.ID == "" {
		return fmt.Errorf("remote Access policy response omitted ID")
	}
	var observed *v1alpha1.AccessPolicyObservedState
	if status == metav1.ConditionTrue && remote != nil {
		var err error
		observed, err = accessPolicyStateFromRemote(*remote)
		if err != nil {
			return err
		}
	}
	if persistIdentity {
		if err := r.persistAccessPolicyIdentity(ctx, object, accountID, remote.ID, owned); err != nil {
			return err
		}
	}
	return retry.RetryOnConflict(retry.DefaultBackoff, func() error {
		current := new(v1alpha1.AccessPolicy)
		if err := r.Get(ctx, client.ObjectKeyFromObject(object), current); err != nil {
			return err
		}
		if current.Generation != generation {
			return nil
		}
		before := current.DeepCopy()
		base := client.MergeFrom(before)
		if persistIdentity {
			current.Status.PolicyID = remote.ID
			current.Status.OwnershipVerified = owned
			current.Status.Observed = observed
			current.Status.WouldApply = wouldApply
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

func (r *AccessPolicyReconciler) persistAccessPolicyIdentity(ctx context.Context, object *v1alpha1.AccessPolicy, accountID, id string, owned bool) error {
	if r.Client == nil {
		object.Status.PolicyID = id
		object.Status.OwnershipVerified = owned
		if accountID != "" && object.Status.AppliedAccountID == "" {
			object.Status.AppliedAccountID = accountID
		}
		return nil
	}
	return retry.RetryOnConflict(retry.DefaultBackoff, func() error {
		current := new(v1alpha1.AccessPolicy)
		if err := r.Get(ctx, client.ObjectKeyFromObject(object), current); err != nil {
			return err
		}
		if current.Status.PolicyID == id && current.Status.OwnershipVerified == owned && (accountID == "" || current.Status.AppliedAccountID != "") {
			*object = *current
			return nil
		}
		base := client.MergeFrom(current.DeepCopy())
		current.Status.PolicyID = id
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

func (r *AccessPolicyReconciler) persistAccessPolicyCreateAttempt(ctx context.Context, object *v1alpha1.AccessPolicy, accountID, name string) error {
	if object.Status.CreateAttemptName == name && object.Status.CreateAttemptAccountID == accountID {
		return nil
	}
	if r.Client == nil {
		object.Status.CreateAttemptName = name
		object.Status.CreateAttemptAccountID = accountID
		return nil
	}
	return retry.RetryOnConflict(retry.DefaultBackoff, func() error {
		current := new(v1alpha1.AccessPolicy)
		if err := r.Get(ctx, client.ObjectKeyFromObject(object), current); err != nil {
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

func findAccessPolicyByName(ctx context.Context, api flarecloudflare.AccessPolicyAPI, name string) (flarecloudflare.AccessPolicy, bool, error) {
	remotes, err := api.ListAccessPolicies(ctx)
	if err != nil {
		return flarecloudflare.AccessPolicy{}, false, err
	}
	var found flarecloudflare.AccessPolicy
	for i := range remotes {
		if remotes[i].Name != name {
			continue
		}
		if found.ID != "" {
			return flarecloudflare.AccessPolicy{}, false, fmt.Errorf("multiple remote Access policies have name %q", name)
		}
		found = remotes[i]
	}
	return found, found.ID != "", nil
}
func (r *AccessPolicyReconciler) now() time.Time {
	if r.Now != nil {
		return r.Now()
	}
	return time.Now()
}

// SetupWithManager registers the AccessPolicy controller and dependency watches.
func (r *AccessPolicyReconciler) SetupWithManager(manager ctrl.Manager) error {
	if err := manager.GetFieldIndexer().IndexField(context.Background(), &v1alpha1.AccessPolicy{}, accessPolicyAccountIndex, func(object client.Object) []string {
		return []string{object.(*v1alpha1.AccessPolicy).Spec.AccountRef.Name}
	}); err != nil {
		return fmt.Errorf("index AccessPolicy accounts: %w", err)
	}
	if err := manager.GetFieldIndexer().IndexField(context.Background(), &v1alpha1.AccessPolicy{}, accessPolicyDependencyIndex, func(object client.Object) []string {
		policy := object.(*v1alpha1.AccessPolicy)
		return accessRuleDependencyKeys(policy.Namespace, policy.Spec.Include, policy.Spec.Require, policy.Spec.Exclude)
	}); err != nil {
		return fmt.Errorf("index AccessPolicy dependencies: %w", err)
	}
	depOpts := builder.WithPredicates(accessDependencyWatchPredicate)
	consumerOpts := builder.WithPredicates(desiredStateChangedPredicate)
	b := ctrl.NewControllerManagedBy(manager).
		For(&v1alpha1.AccessPolicy{}, builder.WithPredicates(desiredStateChangedPredicate)).
		Watches(&v1alpha1.AccessPolicy{}, handler.EnqueueRequestsFromMapFunc(r.policiesForPeer)).
		Watches(&v1alpha1.CloudflareAccount{}, handler.EnqueueRequestsFromMapFunc(r.policiesForAccount)).
		Watches(&v1alpha1.AccessGroup{}, handler.EnqueueRequestsFromMapFunc(r.policiesForDependency), depOpts).
		Watches(&v1alpha1.IdentityProvider{}, handler.EnqueueRequestsFromMapFunc(r.policiesForDependency), depOpts).
		Watches(&v1alpha1.DevicePostureRule{}, handler.EnqueueRequestsFromMapFunc(r.policiesForDependency), depOpts).
		Watches(&v1alpha1.ServiceToken{}, handler.EnqueueRequestsFromMapFunc(r.policiesForDependency), depOpts).
		Watches(&v1alpha1.ZeroTrustList{}, handler.EnqueueRequestsFromMapFunc(r.policiesForDependency), depOpts).
		Watches(&v1alpha1.AccessApplication{}, handler.EnqueueRequestsFromMapFunc(r.policiesForConsumer), builder.WithPredicates(accessApplicationConsumerPredicate)).
		Watches(&v1alpha1.AccessStandaloneApplication{}, handler.EnqueueRequestsFromMapFunc(r.policiesForConsumer), consumerOpts).
		Watches(&corev1.Namespace{}, handler.EnqueueRequestsFromMapFunc(r.policiesForNamespace), builder.WithPredicates(namespaceLabelsChangedPredicate))
	if r.SweepEvents != nil {
		b = b.WatchesRawSource(source.Channel(r.SweepEvents, &handler.EnqueueRequestForObject{}))
	}
	return b.Complete(observedReconciler("access-policy", r))
}
func (r *AccessPolicyReconciler) policiesForPeer(ctx context.Context, object client.Object) []reconcile.Request {
	var list v1alpha1.AccessPolicyList
	if err := r.List(ctx, &list, client.InNamespace(object.GetNamespace())); err != nil {
		return nil
	}
	requests := make([]reconcile.Request, 0, len(list.Items))
	for i := range list.Items {
		if list.Items[i].Name == object.GetName() && list.Items[i].Namespace == object.GetNamespace() {
			continue
		}
		requests = append(requests, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(&list.Items[i])})
	}
	return requests
}
func (r *AccessPolicyReconciler) policiesForAccount(ctx context.Context, object client.Object) []reconcile.Request {
	var list v1alpha1.AccessPolicyList
	if err := r.List(ctx, &list, client.MatchingFields{accessPolicyAccountIndex: object.GetName()}); err != nil {
		return nil
	}
	out := make([]reconcile.Request, len(list.Items))
	for i := range list.Items {
		out[i] = reconcile.Request{NamespacedName: types.NamespacedName{Namespace: list.Items[i].Namespace, Name: list.Items[i].Name}}
	}
	return out
}
func (r *AccessPolicyReconciler) policiesForDependency(ctx context.Context, object client.Object) []reconcile.Request {
	key, ok := accessDependencyObjectKey(object)
	if !ok {
		return nil
	}
	var list v1alpha1.AccessPolicyList
	if err := r.List(ctx, &list, client.MatchingFields{accessPolicyDependencyIndex: key}); err != nil {
		return nil
	}
	out := make([]reconcile.Request, len(list.Items))
	for i := range list.Items {
		out[i] = reconcile.Request{NamespacedName: types.NamespacedName{Namespace: list.Items[i].Namespace, Name: list.Items[i].Name}}
	}
	return out
}

func (r *AccessPolicyReconciler) policiesForConsumer(ctx context.Context, _ client.Object) []reconcile.Request {
	var list v1alpha1.AccessPolicyList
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
func (r *AccessPolicyReconciler) policiesForNamespace(ctx context.Context, object client.Object) []reconcile.Request {
	var list v1alpha1.AccessPolicyList
	if err := r.List(ctx, &list, client.InNamespace(object.GetName())); err != nil {
		return nil
	}
	out := make([]reconcile.Request, len(list.Items))
	for i := range list.Items {
		out[i] = reconcile.Request{NamespacedName: types.NamespacedName{Namespace: list.Items[i].Namespace, Name: list.Items[i].Name}}
	}
	return out
}
