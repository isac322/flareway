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
	apierrors "k8s.io/apimachinery/pkg/api/errors"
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
	serviceTokenAccountIndex  = accessAccountIndex + ".serviceToken"
	serviceTokenRefreshBefore = 7 * 24 * time.Hour
	serviceTokenDeleteRequeue = 2 * time.Second
)

// ServiceTokenReconciler manages Cloudflare Access service tokens and their one-time Secrets.
type ServiceTokenReconciler struct {
	client.Client
	// APIReader reads journals and credential Secrets authoritatively,
	// bypassing the informer cache; SetupWithManager self-initializes it.
	APIReader           client.Reader
	Scheme              *runtime.Scheme
	Recorder            recorder.EventRecorder
	DriftPolicy         DriftPolicy
	NewCloudflareClient NewAccessCloudflareClient
	Now                 func() time.Time
	Freshness           freshness.Policy
	Invalidator         *freshness.Latch
	SweepEvents         <-chan event.GenericEvent

	createBackoff createRetryBackoffTracker
}

// +kubebuilder:rbac:groups=flareway.bhyoo.com,resources=servicetokens;cloudflareaccounts,verbs=get;list;watch
// +kubebuilder:rbac:groups=flareway.bhyoo.com,resources=servicetokens,verbs=create;update;patch;delete
// +kubebuilder:rbac:groups=flareway.bhyoo.com,resources=servicetokens/status,verbs=get;update;patch
// +kubebuilder:rbac:groups=flareway.bhyoo.com,resources=servicetokens/finalizers,verbs=update
// +kubebuilder:rbac:groups="",resources=secrets,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups="",resources=namespaces,verbs=get;list;watch

// Reconcile converges one ServiceToken and preserves its one-time credential Secret.
func (r *ServiceTokenReconciler) Reconcile(ctx context.Context, request ctrl.Request) (ctrl.Result, error) {
	object := new(v1alpha1.ServiceToken)
	if err := r.apiReader().Get(ctx, request.NamespacedName, object); err != nil {
		if apierrors.IsNotFound(err) {
			r.clearServiceTokenCreateBackoff(request.NamespacedName)
		}
		return ctrl.Result{}, releaseGoneObject(r.Invalidator, "ServiceToken", request.NamespacedName, err)
	}
	if !object.DeletionTimestamp.IsZero() {
		r.clearServiceTokenCreateBackoff(request.NamespacedName)
		return r.reconcileDelete(ctx, object)
	}
	if !controllerutil.ContainsFinalizer(object, v1alpha1.ServiceTokenFinalizer) {
		base := client.MergeFrom(object.DeepCopy())
		controllerutil.AddFinalizer(object, v1alpha1.ServiceTokenFinalizer)
		if err := r.Patch(ctx, object, base); err != nil {
			return ctrl.Result{}, err
		}
		return ctrl.Result{}, nil
	}

	api, account, err := accessClientForAccount(ctx, r.Client, object.Namespace, object.Spec.AccountRef.Name, authz.Request{Zone: object.Spec.Zone, PlatformObject: true}, r.NewCloudflareClient)
	if err != nil {
		if object.Spec.ManagementPolicy != v1alpha1.ManagementPolicyObserveOnly && object.Status.TokenID == "" {
			if journalSecret, journal, journalErr := r.loadServiceTokenJournal(ctx, object); journalErr == nil && journal != nil && journal.phase == serviceTokenJournalPhaseRejected {
				if bad := journal.validateRejected(); bad != nil {
					return ctrl.Result{}, r.patchStatus(ctx, object, flarecloudflare.AccessScope{}, flarecloudflare.ServiceToken{}, metav1.ConditionFalse, "Conflict", bad.Error(), serviceTokenStatusUpdate{})
				}
				if rbErr := r.cleanupRejectedServiceTokenAttempt(ctx, object, journalSecret, journal, true); rbErr != nil {
					return ctrl.Result{}, errors.Join(err, rbErr)
				}
				return ctrl.Result{RequeueAfter: time.Millisecond}, nil
			}
		}
		return finishClassifiedError(err, privateErrorReason(err), func(reason, message string) error {
			return r.patchStatus(ctx, object, flarecloudflare.AccessScope{}, flarecloudflare.ServiceToken{}, metav1.ConditionFalse, reason, message, serviceTokenStatusUpdate{})
		})
	}
	journalSecret, journal, journalErr := r.loadServiceTokenJournal(ctx, object)
	if journalErr != nil {
		if errors.Is(journalErr, errServiceTokenJournalForeign) {
			return ctrl.Result{}, r.patchStatus(ctx, object, flarecloudflare.AccessScope{}, flarecloudflare.ServiceToken{}, metav1.ConditionFalse, "Conflict", "service token journal is not controlled by this ServiceToken", serviceTokenStatusUpdate{})
		}
		return ctrl.Result{}, journalErr
	}
	if object.Spec.ManagementPolicy != v1alpha1.ManagementPolicyObserveOnly &&
		journal != nil &&
		journal.phase == serviceTokenJournalPhaseRejected &&
		object.Status.TokenID == "" {
		if bad := journal.validateRejected(); bad != nil {
			return ctrl.Result{}, r.patchStatus(ctx, object, flarecloudflare.AccessScope{}, flarecloudflare.ServiceToken{}, metav1.ConditionFalse, "Conflict", bad.Error(), serviceTokenStatusUpdate{})
		}
		if err := r.cleanupRejectedServiceTokenAttempt(ctx, object, journalSecret, journal, true); err != nil {
			return ctrl.Result{}, err
		}
		return ctrl.Result{RequeueAfter: time.Millisecond}, nil
	}
	validRejectedForObserve := object.Spec.ManagementPolicy == v1alpha1.ManagementPolicyObserveOnly &&
		journal != nil &&
		journal.phase == serviceTokenJournalPhaseRejected &&
		journal.validateRejected() == nil
	zones := account.Status.Verified.Zones
	if object.Spec.Zone != "" && !cloudflareAccountZonesReady(account) {
		zones = nil
	}
	scope, err := serviceTokenScope(object.Spec.Zone, zones)
	if err != nil {
		if journal != nil && !validRejectedForObserve && !journal.matchesSpecIdentity(object, account) {
			return ctrl.Result{}, r.patchStatus(ctx, object, scope, flarecloudflare.ServiceToken{}, metav1.ConditionFalse, "Conflict", "service token journal identity does not match the live spec; refusing to resume", serviceTokenStatusUpdate{})
		}
		if journal == nil || validRejectedForObserve {
			return finishClassifiedError(err, "Invalid", func(reason, message string) error {
				return r.patchStatus(ctx, object, scope, flarecloudflare.ServiceToken{}, metav1.ConditionFalse, reason, message, serviceTokenStatusUpdate{})
			})
		}
		// A verified-zone status flap must not strand an already-issued
		// credential: resume capture/recovery under the journaled zone binding
		// after normal grant authorization. An undispatched Prepared attempt
		// must not send a create while the zone is unverified.
		if journal.phase == serviceTokenJournalPhasePrepared && object.Spec.Zone != "" && !cloudflareAccountZonesReady(account) {
			return ctrl.Result{RequeueAfter: cloudflareAccountRefresh}, r.patchStatus(ctx, object, scope, flarecloudflare.ServiceToken{}, metav1.ConditionFalse, "Pending", "Cloudflare zones are not observed; refusing to dispatch a pending service token create", serviceTokenStatusUpdate{OwnershipVerified: object.Status.OwnershipVerified})
		}
		scope = flarecloudflare.AccessScope{ZoneID: journal.zoneID}
	} else if journal != nil && !validRejectedForObserve && journal.matchesSpecIdentity(object, account) && journal.zoneID != scope.ZoneID {
		return ctrl.Result{}, r.patchStatus(ctx, object, scope, flarecloudflare.ServiceToken{}, metav1.ConditionFalse, "Conflict", "journaled service token zone binding no longer resolves", serviceTokenStatusUpdate{})
	}

	id := object.Status.TokenID
	if object.Spec.ManagementPolicy == v1alpha1.ManagementPolicyObserveOnly {
		r.clearServiceTokenCreateBackoff(client.ObjectKeyFromObject(object))
		if journal != nil && object.Status.TokenID == "" {
			if journal.phase == serviceTokenJournalPhaseRejected {
				if bad := journal.validateRejected(); bad != nil {
					return ctrl.Result{}, r.patchStatus(ctx, object, scope, flarecloudflare.ServiceToken{}, metav1.ConditionFalse, "Conflict", bad.Error(), serviceTokenStatusUpdate{})
				}
			} else {
				return ctrl.Result{}, r.patchStatus(ctx, object, scope, flarecloudflare.ServiceToken{}, metav1.ConditionFalse, "RecoveryPending", "an unresolved service token journal blocks observation", serviceTokenStatusUpdate{})
			}
		}
		if object.Spec.ExternalRef == nil {
			return ctrl.Result{}, r.patchStatus(ctx, object, scope, flarecloudflare.ServiceToken{}, metav1.ConditionFalse, "Invalid", "ObserveOnly requires externalRef", serviceTokenStatusUpdate{})
		}
		id = object.Spec.ExternalRef.TokenID
		remote, getErr := api.GetServiceToken(ctx, scope, id)
		if getErr != nil {
			classified := classifyRemoteRefError(getErr, "TargetNotFound", externalRefNotFoundRequeue, "get Cloudflare service token")
			if _, disp, _ := classifyReconcileError(classified, ""); disp != dispositionRetry {
				forgetGate(r.Invalidator, "ServiceToken", request.NamespacedName)
				return finishClassifiedError(classified, "Pending", func(reason, message string) error {
					return r.patchStatus(ctx, object, scope, flarecloudflare.ServiceToken{}, metav1.ConditionFalse, reason, message, serviceTokenStatusUpdate{OwnershipVerified: object.Status.OwnershipVerified})
				})
			}
			return ctrl.Result{}, r.finishRemoteError(ctx, object, classified)
		}
		if object.Spec.Adoption.Expect.Name != "" && remote.Name != object.Spec.Adoption.Expect.Name {
			return ctrl.Result{}, r.patchStatus(ctx, object, scope, remote, metav1.ConditionFalse, "Conflict", "remote service token name does not match expectation", serviceTokenStatusUpdate{})
		}
		return ctrl.Result{RequeueAfter: r.requeueAfter(remote.ExpiresAt, remote.Duration, nil)}, r.patchStatus(ctx, object, scope, remote, metav1.ConditionTrue, "Ready", "Service token is observed", serviceTokenStatusUpdate{AppliedAccountID: account.Spec.AccountID})
	}
	if scope.ZoneID != "" && object.Spec.Rotation.Mode == v1alpha1.ServiceTokenRotationOnExpiry {
		return ctrl.Result{}, r.patchStatus(ctx, object, scope, flarecloudflare.ServiceToken{}, metav1.ConditionFalse, "Invalid", "OnExpiry refresh is supported only for account-scoped service tokens", serviceTokenStatusUpdate{OwnershipVerified: object.Status.OwnershipVerified})
	}

	name, err := accessRemoteName(ctx, r.Client, object.Namespace, object.Spec.Name)
	if err != nil {
		forgetGate(r.Invalidator, "ServiceToken", request.NamespacedName)
		return finishClassifiedError(err, "Pending", func(reason, message string) error {
			return r.patchStatus(ctx, object, scope, flarecloudflare.ServiceToken{}, metav1.ConditionFalse, reason, message, serviceTokenStatusUpdate{OwnershipVerified: object.Status.OwnershipVerified})
		})
	}
	input := flarecloudflare.ServiceTokenInput{Name: name, Duration: object.Spec.Duration, Enabled: object.Spec.Enabled}
	if rejected, rejectErr := r.rejectServiceTokenSecretCollision(ctx, object, scope, flarecloudflare.ServiceToken{}); rejected || rejectErr != nil {
		forgetGate(r.Invalidator, "ServiceToken", request.NamespacedName)
		return ctrl.Result{}, rejectErr
	}
	clusterID, err := r.authoritativeClusterID(ctx)
	if err != nil {
		forgetGate(r.Invalidator, "ServiceToken", request.NamespacedName)
		return ctrl.Result{}, err
	}
	var rotatingJournalSecret *corev1.Secret
	var rotatingJournal *serviceTokenJournal
	if journal != nil {
		if object.Status.TokenID != "" {
			if journal.phase == serviceTokenJournalPhaseRotating {
				if !journal.matchesRotationIdentity(object, account, clusterID) {
					forgetGate(r.Invalidator, "ServiceToken", request.NamespacedName)
					return ctrl.Result{}, r.patchStatus(ctx, object, scope, flarecloudflare.ServiceToken{}, metav1.ConditionFalse, "Conflict", "service token rotation journal identity does not match the live object; refusing to rotate", serviceTokenStatusUpdate{})
				}
				rotatingJournalSecret = journalSecret
				rotatingJournal = journal
			} else {
				// The status checkpoint already landed: a lingering create journal
				// is reap-only and never grounds resume or rotation.
				if err := r.deleteServiceTokenJournalSecret(ctx, journalSecret); err != nil {
					forgetGate(r.Invalidator, "ServiceToken", request.NamespacedName)
					return ctrl.Result{}, err
				}
				if err := r.removeServiceTokenAttemptFinalizer(ctx, object); err != nil {
					forgetGate(r.Invalidator, "ServiceToken", request.NamespacedName)
					return ctrl.Result{}, err
				}
			}
		} else {
			forgetGate(r.Invalidator, "ServiceToken", request.NamespacedName)
			return r.recoverServiceToken(ctx, object, api, account, scope, input, clusterID, journalSecret, journal)
		}
	}
	decision := evaluateGate(r.Freshness, r.Invalidator, freshness.GradeAuthz, gateInput{
		Kind: "ServiceToken", Namespace: object.Namespace, Name: object.Name,
		UID: object.UID, RemoteID: object.Status.TokenID,
		AccountID: account.Spec.AccountID, ClusterID: clusterID,
		Spec: struct {
			Spec  any `json:"spec"`
			Input any `json:"input"`
		}{Spec: object.Spec, Input: input},
		Generation:         object.Generation,
		ObservedGeneration: object.Status.ObservedGeneration,
		Conditions:         object.Status.Conditions,
	}, object.Status.AppliedHash, object.Status.AppliedAt, r.now())
	needsExpiryRefresh := object.Spec.Rotation.Mode == v1alpha1.ServiceTokenRotationOnExpiry &&
		object.Status.ExpiresAt != nil &&
		!object.Status.ExpiresAt.After(r.now().Add(serviceTokenRefreshWindow(object.Spec.Duration)))
	if decision.Open && rotatingJournal == nil && !needsExpiryRefresh && appliedCheckpointCurrent(object.Generation, object.Status.AppliedGeneration, object.Status.AppliedAccountID, account.Spec.AccountID) {
		requeue := decision.Requeue
		if object.Status.ExpiresAt != nil {
			if untilExpiry := r.requeueAfter(object.Status.ExpiresAt.Time, object.Spec.Duration, nil); untilExpiry < requeue {
				requeue = untilExpiry
			}
		}
		return ctrl.Result{RequeueAfter: requeue}, nil
	}
	if id == "" {
		recoveredID, recoverErr := r.recoverTokenID(ctx, object)
		if recoverErr != nil {
			return ctrl.Result{}, recoverErr
		}
		if recoveredID != "" {
			remote, getErr := api.GetServiceToken(ctx, scope, recoveredID)
			if getErr != nil {
				return ctrl.Result{}, r.finishRemoteError(ctx, object, getErr)
			}
			return ctrl.Result{}, r.patchStatus(ctx, object, scope, remote, metav1.ConditionTrue, "Recovered", "Recovered service token ownership from its Secret", serviceTokenStatusUpdate{OwnershipVerified: true, AppliedAccountID: account.Spec.AccountID})
		}
	}

	var remote flarecloudflare.ServiceToken
	if id == "" {
		if object.Spec.Adoption.Mode == v1alpha1.AdoptionModeAdoptByID {
			r.clearServiceTokenCreateBackoff(client.ObjectKeyFromObject(object))
			if object.Spec.ExternalRef == nil {
				return ctrl.Result{}, r.patchStatus(ctx, object, scope, remote, metav1.ConditionFalse, "Invalid", "AdoptById requires externalRef", serviceTokenStatusUpdate{})
			}
			id = object.Spec.ExternalRef.TokenID
			remote, err = api.GetServiceToken(ctx, scope, id)
			if err != nil {
				return ctrl.Result{}, r.finishRemoteError(ctx, object, err)
			}
			if object.Spec.Adoption.Expect.Name != "" && remote.Name != object.Spec.Adoption.Expect.Name {
				return ctrl.Result{}, r.patchStatus(ctx, object, scope, remote, metav1.ConditionFalse, "Conflict", "remote service token name does not match adoption expectation", serviceTokenStatusUpdate{})
			}
			if !serviceTokenMatchesInput(remote, input) {
				remote, err = api.UpdateServiceToken(ctx, scope, id, input)
				if err != nil {
					return ctrl.Result{}, r.finishRemoteError(ctx, object, err)
				}
			}
			previousExpiry, secretErr := r.cleanupPreviousCredentials(ctx, object)
			update := serviceTokenStatusUpdate{OwnershipVerified: true, ObserveRotationRequest: true, AppliedAccountID: account.Spec.AccountID}
			if secretErr != nil {
				if apierrors.IsNotFound(secretErr) {
					return ctrl.Result{}, r.patchStatus(ctx, object, scope, remote, metav1.ConditionFalse, "SecretMissing", "adopted service token Secret is missing; adoption never rotates credentials", update)
				}
				return ctrl.Result{}, secretErr
			}
			return ctrl.Result{RequeueAfter: r.requeueAfter(remote.ExpiresAt, remote.Duration, previousExpiry)}, r.patchStatus(ctx, object, scope, remote, metav1.ConditionTrue, "Ready", "Service token is adopted without rotating credentials", update)
		}

		return r.createServiceToken(ctx, object, api, account, scope, input, clusterID)
	}

	remote, err = api.GetServiceToken(ctx, scope, id)
	if err != nil {
		return ctrl.Result{}, r.finishRemoteError(ctx, object, err)
	}
	if !object.Status.OwnershipVerified {
		return ctrl.Result{}, r.patchStatus(ctx, object, scope, remote, metav1.ConditionFalse, "Conflict", "remote service token ID is not verified as owned or adopted", serviceTokenStatusUpdate{})
	}
	// Capture leaked/disabled remote state before UpdateServiceToken so a
	// disabled token still rotates immediately (or stops in recovery if an
	// earlier rotate returned an ambiguous error) without re-enabling the
	// un-rotated secret beforehand.
	emergencyRotation := !remote.Enabled
	deferSyncForRotation := false
	if object.Spec.Rotation.Mode == v1alpha1.ServiceTokenRotationManual && rotationRequested(object) && scope.ZoneID == "" {
		applied, _, appliedErr := r.rotationApplied(ctx, object)
		if appliedErr != nil && !apierrors.IsNotFound(appliedErr) {
			return ctrl.Result{}, appliedErr
		}
		deferSyncForRotation = !applied
	}
	syncToken := func() (ctrl.Result, bool, error) {
		if !serviceTokenMatchesInput(remote, input) {
			shouldHold, alreadyHeld, holdMessage := evaluateOutOfBandDrift(
				r.DriftPolicy, r.Recorder, r.Invalidator, "ServiceToken", object, "ReconcileServiceToken",
				fmt.Sprintf("Service token %s", id),
				object.Generation, object.Status.AppliedGeneration, object.Status.AppliedAccountID, account.Spec.AccountID,
				object.Status.Conditions, "Ready",
			)
			if shouldHold {
				requeueAfter := r.Freshness.TTL(freshness.GradeAuthz)
				if alreadyHeld {
					return ctrl.Result{RequeueAfter: requeueAfter}, true, nil
				}
				if patchErr := r.patchReadyError(ctx, object, "DriftHold", holdMessage); patchErr != nil {
					return ctrl.Result{}, true, patchErr
				}
				return ctrl.Result{RequeueAfter: requeueAfter}, true, nil
			}
			remote, err = api.UpdateServiceToken(ctx, scope, id, input)
			if err != nil {
				return ctrl.Result{}, true, r.finishRemoteError(ctx, object, err)
			}
			if err = r.clearRefreshExpiry(ctx, object); err != nil && !apierrors.IsNotFound(err) {
				return ctrl.Result{}, true, err
			}
		}
		return ctrl.Result{}, false, nil
	}
	if !emergencyRotation || !deferSyncForRotation {
		if res, done, syncErr := syncToken(); done {
			return res, syncErr
		}
	}

	previousExpiry, secretErr := r.cleanupPreviousCredentials(ctx, object)
	if secretErr != nil && !apierrors.IsNotFound(secretErr) {
		return ctrl.Result{}, secretErr
	}
	if apierrors.IsNotFound(secretErr) && !rotationRequested(object) {
		return ctrl.Result{}, r.patchStatus(ctx, object, scope, remote, metav1.ConditionFalse, "SecretMissing", "service token Secret is missing; update rotation.requestedAt to rotate explicitly", serviceTokenStatusUpdate{OwnershipVerified: true})
	}

	update := serviceTokenStatusUpdate{OwnershipVerified: true, AppliedAccountID: account.Spec.AccountID}
	if object.Spec.Rotation.Mode == v1alpha1.ServiceTokenRotationManual && rotationRequested(object) {
		if scope.ZoneID != "" {
			return ctrl.Result{}, r.patchStatus(ctx, object, scope, remote, metav1.ConditionFalse, "Invalid", "rotation is supported only for account-scoped service tokens", update)
		}
		applied, appliedAt, appliedErr := r.rotationApplied(ctx, object)
		if appliedErr != nil && !apierrors.IsNotFound(appliedErr) {
			return ctrl.Result{}, appliedErr
		}
		if applied {
			update.ObserveRotationRequest = true
			update.RotatedAt = appliedAt
			if rotatingJournalSecret != nil {
				if err := r.deleteServiceTokenJournalSecret(ctx, rotatingJournalSecret); err != nil {
					return ctrl.Result{}, err
				}
				rotatingJournalSecret = nil
			}
		} else {
			requestedAtStr := object.Spec.Rotation.RequestedAt.UTC().Format(time.RFC3339Nano)
			if rotatingJournal != nil && rotatingJournal.rotationRequestedAt == requestedAtStr {
				msg := fmt.Sprintf("manual rotation for requestedAt=%s is unconfirmed after remote dispatch; verify Cloudflare state or update spec.rotation.requestedAt before rotating again", requestedAtStr)
				if r.Recorder != nil {
					r.Recorder.Eventf(object, nil, corev1.EventTypeWarning, "RotationRecoveryRequired", "ReconcileServiceToken", "%s", msg)
				}
				forgetGate(r.Invalidator, "ServiceToken", request.NamespacedName)
				return ctrl.Result{}, r.patchRotationRecoveryStatus(ctx, object, "RotationRecoveryRequired", msg)
			}
			grace, parseErr := time.ParseDuration(object.Spec.Rotation.GraceDuration)
			if parseErr != nil || grace < 0 {
				if parseErr == nil {
					parseErr = fmt.Errorf("duration must not be negative")
				}
				return ctrl.Result{}, r.patchStatus(ctx, object, scope, remote, metav1.ConditionFalse, "Invalid", fmt.Sprintf("parse rotation graceDuration: %v", parseErr), update)
			}
			if rejected, rejectErr := r.rejectServiceTokenSecretCollision(ctx, object, scope, remote); rejected || rejectErr != nil {
				return ctrl.Result{}, rejectErr
			}
			if previousExpiry != nil && previousExpiry.After(r.now()) && grace > 0 && !emergencyRotation {
				msg := fmt.Sprintf("deferring ServiceToken rotation until previous credential grace period expires at %s", previousExpiry.UTC().Format(time.RFC3339))
				if r.Recorder != nil {
					r.Recorder.Eventf(object, nil, corev1.EventTypeNormal, "RotationDeferred", "ReconcileServiceToken", "%s", msg)
				}
				if err := r.patchStatus(ctx, object, scope, remote, metav1.ConditionTrue, "Ready", "Service token synchronized; next rotation deferred until active grace period ends", update); err != nil {
					return ctrl.Result{}, err
				}
				return ctrl.Result{RequeueAfter: previousExpiry.Sub(r.now()) + time.Second}, nil
			}
			if err := r.reserveServiceTokenDestination(ctx, object); err != nil {
				if errors.Is(err, errServiceTokenDestinationForeign) {
					return ctrl.Result{}, r.patchStatus(ctx, object, scope, remote, metav1.ConditionFalse, "Conflict", err.Error(), serviceTokenStatusUpdate{})
				}
				return ctrl.Result{}, err
			}
			rotatingJournalSecret, err = r.createOrUpdateRotatingServiceTokenJournal(ctx, object, account, clusterID, id, requestedAtStr)
			if err != nil {
				if errors.Is(err, errServiceTokenJournalForeign) {
					return ctrl.Result{}, r.patchStatus(ctx, object, scope, remote, metav1.ConditionFalse, "Conflict", err.Error(), serviceTokenStatusUpdate{})
				}
				return ctrl.Result{}, err
			}
			previousExpiryAt := time.Time{}
			if grace > 0 && !emergencyRotation {
				previousExpiryAt = r.now().Add(grace)
			}
			issued, rotateErr := api.RotateServiceToken(ctx, id, previousExpiryAt)
			if rotateErr != nil {
				if flarecloudflare.IsDefiniteNonCreationClientError(rotateErr) {
					_ = r.deleteServiceTokenJournalSecret(ctx, rotatingJournalSecret)
				}
				return ctrl.Result{}, r.finishRemoteError(ctx, object, rotateErr)
			}
			rotatedAt := r.now()
			if err = r.writeRotatedSecret(ctx, object, issued.ID, issued.ClientID, issued.ClientSecret, previousExpiryAt, rotatedAt); err != nil {
				return ctrl.Result{}, err
			}
			if err := r.deleteServiceTokenJournalSecret(ctx, rotatingJournalSecret); err != nil {
				return ctrl.Result{}, err
			}
			rotatingJournalSecret = nil
			remote = issued.ServiceToken
			if refreshed, getErr := api.GetServiceToken(ctx, scope, id); getErr == nil {
				remote = refreshed
			}
			if !previousExpiryAt.IsZero() {
				previousExpiry = &previousExpiryAt
			} else {
				previousExpiry = nil
			}
			stamp := metav1.NewTime(rotatedAt)
			update.RotatedAt = &stamp
			update.ObserveRotationRequest = true
			if emergencyRotation {
				if res, done, syncErr := syncToken(); done {
					return res, syncErr
				}
			}
		}
	} else if rotatingJournalSecret != nil {
		if err := r.deleteServiceTokenJournalSecret(ctx, rotatingJournalSecret); err != nil {
			return ctrl.Result{}, err
		}
	}

	remote.ExpiresAt = r.effectiveRefreshExpiry(ctx, object, remote.ExpiresAt)
	if object.Spec.Rotation.Mode == v1alpha1.ServiceTokenRotationOnExpiry &&
		!remote.ExpiresAt.IsZero() && !remote.ExpiresAt.After(r.now().Add(serviceTokenRefreshWindow(remote.Duration))) {
		remote, err = api.RefreshServiceToken(ctx, id)
		if err != nil {
			return ctrl.Result{}, r.finishRemoteError(ctx, object, err)
		}
		if !remote.ExpiresAt.IsZero() {
			if err = r.recordRefreshExpiry(ctx, object, remote.ExpiresAt); err != nil {
				return ctrl.Result{}, err
			}
		}
	}
	clearGate(r.Invalidator, "ServiceToken", request.NamespacedName)
	requeue := r.requeueAfter(remote.ExpiresAt, remote.Duration, previousExpiry)
	if ttl := r.Freshness.TTL(freshness.GradeAuthz); ttl > 0 && ttl < requeue {
		requeue = ttl
	}
	if err := r.patchStatus(ctx, object, scope, remote, metav1.ConditionTrue, "Ready", "Service token is synchronized", update); err != nil {
		return ctrl.Result{}, err
	}
	// No content baseline: this verify also reads the credential Secret
	// (missing Secret, previous-credential expiry) and refreshes on expiry,
	// none of which the sweep's token listing shows. A sweep confirmation
	// would defer that work for as long as the sweep stays healthy.
	if err := persistGateStamp(ctx, r.Client, r.Invalidator, object, newGateStamp(decision.DesiredHash, r.now())); err != nil {
		return ctrl.Result{}, err
	}
	return ctrl.Result{RequeueAfter: requeue}, nil
}

type serviceTokenStatusUpdate struct {
	OwnershipVerified      bool
	ObserveRotationRequest bool
	RotatedAt              *metav1.Time
	AppliedAccountID       string
}

func rotationRequested(object *v1alpha1.ServiceToken) bool {
	return object.Spec.Rotation.Mode == v1alpha1.ServiceTokenRotationManual && object.Spec.Rotation.RequestedAt != nil &&
		(object.Status.ObservedRotationRequest == nil || object.Spec.Rotation.RequestedAt.After(object.Status.ObservedRotationRequest.Time))
}

func serviceTokenScope(zoneName string, zones []v1alpha1.CloudflareVerifiedZone) (flarecloudflare.AccessScope, error) {
	if zoneName == "" {
		return flarecloudflare.AccessScope{}, nil
	}
	wanted := strings.ToLower(strings.TrimSuffix(zoneName, "."))
	for _, zone := range zones {
		if strings.ToLower(strings.TrimSuffix(zone.Name, ".")) == wanted {
			if zone.ID == "" {
				return flarecloudflare.AccessScope{}, privateInvalid("Invalid", "zone %q has no verified ID in CloudflareAccount status.verified.zones", zoneName)
			}
			return flarecloudflare.AccessScope{ZoneID: zone.ID}, nil
		}
	}
	return flarecloudflare.AccessScope{}, privateInvalid("Invalid", "zone %q was not verified for the referenced CloudflareAccount", zoneName)
}

func serviceTokenMatchesInput(remote flarecloudflare.ServiceToken, input flarecloudflare.ServiceTokenInput) bool {
	if remote.Name != input.Name || remote.Enabled != input.Enabled {
		return false
	}
	return input.Duration == "" || remote.Duration == input.Duration
}

func (r *ServiceTokenReconciler) rejectServiceTokenSecretCollision(ctx context.Context, object *v1alpha1.ServiceToken, scope flarecloudflare.AccessScope, remote flarecloudflare.ServiceToken) (bool, error) {
	secret := new(corev1.Secret)
	key := types.NamespacedName{Namespace: object.Namespace, Name: object.Spec.SecretRef.Name}
	if err := r.apiReader().Get(ctx, key, secret); apierrors.IsNotFound(err) {
		return false, nil
	} else if err != nil {
		return false, err
	}
	if !metav1.IsControlledBy(secret, object) {
		message := fmt.Sprintf("Secret %s is not controlled by this ServiceToken", key)
		return true, r.patchStatus(ctx, object, scope, remote, metav1.ConditionFalse, "Conflict", message, serviceTokenStatusUpdate{})
	}
	if secret.Immutable != nil && *secret.Immutable {
		message := fmt.Sprintf("Secret %s is immutable and cannot receive rotated credentials", key)
		return true, r.patchStatus(ctx, object, scope, remote, metav1.ConditionFalse, "Conflict", message, serviceTokenStatusUpdate{})
	}
	return false, nil
}

func (r *ServiceTokenReconciler) patchRotationRecoveryStatus(ctx context.Context, object *v1alpha1.ServiceToken, reason, message string) error {
	base := client.MergeFrom(object.DeepCopy())
	object.Status.ObservedGeneration = object.Generation
	object.Status.Conditions = preserveAcceptedCondition(object.Status.Conditions, object.Generation, "Accepted", "Ready", reason, message, nil, r.now())
	return r.Status().Patch(ctx, object, base)
}

func (r *ServiceTokenReconciler) writeRotatedSecret(ctx context.Context, object *v1alpha1.ServiceToken, tokenID, clientID, clientSecret string, previousExpiresAt, rotatedAt time.Time) error {
	applyMutation := func(secret *corev1.Secret) error {
		if err := controllerutil.SetControllerReference(object, secret, r.Scheme); err != nil {
			return err
		}
		prepareServiceTokenSecret(secret)
		previousID := append([]byte(nil), secret.Data[v1alpha1.ServiceTokenClientIDKey]...)
		previousSecret := append([]byte(nil), secret.Data[v1alpha1.ServiceTokenClientSecretKey]...)
		if len(previousID) != 0 && len(previousSecret) != 0 && previousExpiresAt.After(r.now()) {
			secret.Data[v1alpha1.ServiceTokenPreviousClientIDKey] = previousID
			secret.Data[v1alpha1.ServiceTokenPreviousClientSecretKey] = previousSecret
			secret.Annotations[v1alpha1.ServiceTokenPreviousClientSecretExpiresAtAnnotation] = previousExpiresAt.UTC().Format(time.RFC3339Nano)
		} else {
			delete(secret.Data, v1alpha1.ServiceTokenPreviousClientIDKey)
			delete(secret.Data, v1alpha1.ServiceTokenPreviousClientSecretKey)
			delete(secret.Annotations, v1alpha1.ServiceTokenPreviousClientSecretExpiresAtAnnotation)
		}
		secret.Annotations[v1alpha1.ServiceTokenIDAnnotation] = tokenID
		secret.Data[v1alpha1.ServiceTokenClientIDKey] = []byte(clientID)
		secret.Data[v1alpha1.ServiceTokenClientSecretKey] = []byte(clientSecret)
		if object.Spec.Rotation.RequestedAt != nil {
			secret.Annotations[v1alpha1.ServiceTokenRotationRequestAnnotation] = object.Spec.Rotation.RequestedAt.UTC().Format(time.RFC3339Nano)
		}
		secret.Annotations[v1alpha1.ServiceTokenRotatedAtAnnotation] = rotatedAt.UTC().Format(time.RFC3339Nano)
		delete(secret.Annotations, v1alpha1.ServiceTokenRefreshExpiresAtAnnotation)
		delete(secret.Annotations, serviceTokenReservedForAnnotation)
		return nil
	}
	return retry.RetryOnConflict(retry.DefaultBackoff, func() error {
		key := types.NamespacedName{Namespace: object.Namespace, Name: object.Spec.SecretRef.Name}
		existing := new(corev1.Secret)
		err := r.apiReader().Get(ctx, key, existing)
		if apierrors.IsNotFound(err) {
			secret := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: key.Namespace, Name: key.Name}}
			if err := applyMutation(secret); err != nil {
				return err
			}
			return r.Create(ctx, secret)
		}
		if err != nil {
			return err
		}
		if !metav1.IsControlledBy(existing, object) {
			return fmt.Errorf("secret %s/%s is not controlled by this ServiceToken", existing.Namespace, existing.Name)
		}
		before := existing.DeepCopy()
		if err := applyMutation(existing); err != nil {
			return err
		}
		return r.Patch(ctx, existing, client.MergeFromWithOptions(before, client.MergeFromWithOptimisticLock{}))
	})
}

func prepareServiceTokenSecret(secret *corev1.Secret) {
	secret.Type = corev1.SecretTypeOpaque
	if secret.Data == nil {
		secret.Data = make(map[string][]byte)
	}
	if secret.Annotations == nil {
		secret.Annotations = make(map[string]string)
	}
}

func (r *ServiceTokenReconciler) cleanupPreviousCredentials(ctx context.Context, object *v1alpha1.ServiceToken) (*time.Time, error) {
	secret := new(corev1.Secret)
	if err := r.apiReader().Get(ctx, types.NamespacedName{Namespace: object.Namespace, Name: object.Spec.SecretRef.Name}, secret); err != nil {
		return nil, err
	}
	if !metav1.IsControlledBy(secret, object) {
		return nil, fmt.Errorf("secret %s/%s is not controlled by this ServiceToken", secret.Namespace, secret.Name)
	}
	text := secret.Annotations[v1alpha1.ServiceTokenPreviousClientSecretExpiresAtAnnotation]
	if text == "" {
		return nil, nil
	}
	expiresAt, parseErr := time.Parse(time.RFC3339Nano, text)
	if parseErr != nil || !expiresAt.After(r.now()) {
		base := client.MergeFrom(secret.DeepCopy())
		delete(secret.Data, v1alpha1.ServiceTokenPreviousClientIDKey)
		delete(secret.Data, v1alpha1.ServiceTokenPreviousClientSecretKey)
		delete(secret.Annotations, v1alpha1.ServiceTokenPreviousClientSecretExpiresAtAnnotation)
		if err := r.Patch(ctx, secret, base); err != nil {
			return nil, err
		}
		return nil, nil
	}
	return &expiresAt, nil
}

func (r *ServiceTokenReconciler) rotationApplied(ctx context.Context, object *v1alpha1.ServiceToken) (bool, *metav1.Time, error) {
	if object.Spec.Rotation.RequestedAt == nil {
		return false, nil, nil
	}
	secret := new(corev1.Secret)
	if err := r.apiReader().Get(ctx, types.NamespacedName{Namespace: object.Namespace, Name: object.Spec.SecretRef.Name}, secret); err != nil {
		return false, nil, err
	}
	if !metav1.IsControlledBy(secret, object) {
		return false, nil, fmt.Errorf("secret %s/%s is not controlled by this ServiceToken", secret.Namespace, secret.Name)
	}
	appliedAt, err := time.Parse(time.RFC3339Nano, secret.Annotations[v1alpha1.ServiceTokenRotationRequestAnnotation])
	if err != nil || appliedAt.Before(object.Spec.Rotation.RequestedAt.Time) {
		return false, nil, nil
	}
	rotatedAt, err := time.Parse(time.RFC3339Nano, secret.Annotations[v1alpha1.ServiceTokenRotatedAtAnnotation])
	if err != nil {
		return true, nil, nil
	}
	stamp := metav1.NewTime(rotatedAt)
	return true, &stamp, nil
}

func (r *ServiceTokenReconciler) clearRefreshExpiry(ctx context.Context, object *v1alpha1.ServiceToken) error {
	secret := new(corev1.Secret)
	if err := r.apiReader().Get(ctx, types.NamespacedName{Namespace: object.Namespace, Name: object.Spec.SecretRef.Name}, secret); err != nil {
		return err
	}
	if !metav1.IsControlledBy(secret, object) {
		return fmt.Errorf("secret %s/%s is not controlled by this ServiceToken", secret.Namespace, secret.Name)
	}
	if secret.Annotations[v1alpha1.ServiceTokenRefreshExpiresAtAnnotation] == "" {
		return nil
	}
	base := client.MergeFrom(secret.DeepCopy())
	delete(secret.Annotations, v1alpha1.ServiceTokenRefreshExpiresAtAnnotation)
	return r.Patch(ctx, secret, base)
}

func (r *ServiceTokenReconciler) recordRefreshExpiry(ctx context.Context, object *v1alpha1.ServiceToken, expiresAt time.Time) error {
	secret := new(corev1.Secret)
	if err := r.apiReader().Get(ctx, types.NamespacedName{Namespace: object.Namespace, Name: object.Spec.SecretRef.Name}, secret); err != nil {
		return err
	}
	if !metav1.IsControlledBy(secret, object) {
		return fmt.Errorf("secret %s/%s is not controlled by this ServiceToken", secret.Namespace, secret.Name)
	}
	base := client.MergeFrom(secret.DeepCopy())
	if secret.Annotations == nil {
		secret.Annotations = make(map[string]string)
	}
	secret.Annotations[v1alpha1.ServiceTokenRefreshExpiresAtAnnotation] = expiresAt.UTC().Format(time.RFC3339Nano)
	return r.Patch(ctx, secret, base)
}

func (r *ServiceTokenReconciler) effectiveRefreshExpiry(ctx context.Context, object *v1alpha1.ServiceToken, remote time.Time) time.Time {
	secret := new(corev1.Secret)
	if err := r.apiReader().Get(ctx, types.NamespacedName{Namespace: object.Namespace, Name: object.Spec.SecretRef.Name}, secret); err != nil {
		return remote
	}
	refreshed, err := time.Parse(time.RFC3339Nano, secret.Annotations[v1alpha1.ServiceTokenRefreshExpiresAtAnnotation])
	if err == nil && refreshed.After(remote) {
		return refreshed
	}
	return remote
}

func (r *ServiceTokenReconciler) recoverTokenID(ctx context.Context, object *v1alpha1.ServiceToken) (string, error) {
	var secret corev1.Secret
	err := r.apiReader().Get(ctx, types.NamespacedName{Namespace: object.Namespace, Name: object.Spec.SecretRef.Name}, &secret)
	if apierrors.IsNotFound(err) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	if !metav1.IsControlledBy(&secret, object) {
		return "", fmt.Errorf("secret %s/%s is not controlled by this ServiceToken", secret.Namespace, secret.Name)
	}
	return secret.Annotations[v1alpha1.ServiceTokenIDAnnotation], nil
}
func serviceTokenDeletionPolicy(policy v1alpha1.DeletionPolicy) v1alpha1.DeletionPolicy {
	if policy == "" {
		return v1alpha1.DeletionPolicyDelete
	}
	return policy
}

func (r *ServiceTokenReconciler) reconcileDelete(ctx context.Context, object *v1alpha1.ServiceToken) (ctrl.Result, error) {
	if !controllerutil.ContainsFinalizer(object, v1alpha1.ServiceTokenFinalizer) {
		return ctrl.Result{}, nil
	}
	journalSecret, journal, journalErr := r.loadServiceTokenJournal(ctx, object)
	if journalErr != nil && !errors.Is(journalErr, errServiceTokenJournalForeign) {
		return finishCleanupError(journalErr, "JournalError", func(reason, message string) error {
			return r.patchCleanupBlocked(ctx, object, reason, message)
		})
	}
	attemptMarked := controllerutil.ContainsFinalizer(object, serviceTokenAttemptFinalizer)
	if journal != nil && journal.phase == serviceTokenJournalPhaseRejected {
		if bad := journal.validateRejected(); bad != nil {
			return finishCleanupError(bad, "JournalError", func(reason, message string) error {
				return r.patchCleanupBlocked(ctx, object, reason, message)
			})
		}
		deleteDestination := object.Spec.ManagementPolicy != v1alpha1.ManagementPolicyObserveOnly
		if err := r.cleanupRejectedServiceTokenAttempt(ctx, object, journalSecret, journal, deleteDestination); err != nil {
			return finishCleanupError(err, "JournalError", func(reason, message string) error {
				return r.patchCleanupBlocked(ctx, object, reason, message)
			})
		}
		journalSecret = nil
		journal = nil
		attemptMarked = false
	}
	if object.Spec.ManagementPolicy != v1alpha1.ManagementPolicyObserveOnly && serviceTokenDeletionPolicy(object.Spec.DeletionPolicy) == v1alpha1.DeletionPolicyDelete {
		if object.Status.TokenID != "" && object.Status.OwnershipVerified {
			references, err := r.referencingConsumers(ctx, object)
			if err != nil {
				return ctrl.Result{}, err
			}
			if len(references) > 0 {
				msg := fmt.Sprintf("ServiceToken is still referenced by %s", strings.Join(references, ", "))
				if patchErr := r.patchCleanupBlocked(ctx, object, "Referenced", msg); patchErr != nil {
					return ctrl.Result{}, patchErr
				}
				return ctrl.Result{RequeueAfter: serviceTokenDeleteRequeue}, nil
			}
			recordedAccountID := object.Status.AppliedAccountID
			api, account, err := accessClientForRecordedZone(ctx, r.apiReader(), object.Namespace, object.Spec.AccountRef.Name, object.Status.ZoneID, recordedAccountID, authz.Request{PlatformObject: true}, r.NewCloudflareClient)
			if err != nil {
				return finishCleanupError(err, "RemoteError", func(reason, message string) error {
					return r.patchCleanupBlocked(ctx, object, reason, message)
				})
			}
			scope := flarecloudflare.AccessScope{ZoneID: object.Status.ZoneID}
			if object.Status.ZoneID == "" && recordedAccountID == "" && object.Spec.Zone != "" {
				remote, getErr := api.GetServiceToken(ctx, scope, object.Status.TokenID)
				if getErr != nil {
					err = ignoreRecordedScopeDeleteNotFound(getErr, object.Status.ZoneID, recordedAccountID, object.Spec.Zone)
					if err == nil {
						err = errAmbiguousAccountScoped404
					}
					return finishCleanupError(err, "RemoteError", func(reason, message string) error {
						return r.patchCleanupBlocked(ctx, object, reason, message)
					})
				}
				if remote.ID != object.Status.TokenID {
					mismatchErr := fmt.Errorf("%w: remote service token ID %q does not match status.tokenId %q", errAmbiguousAccountScoped404, remote.ID, object.Status.TokenID)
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
			if err = ignoreRecordedScopeDeleteNotFound(api.DeleteServiceToken(ctx, scope, object.Status.TokenID), object.Status.ZoneID, recordedAccountID, object.Spec.Zone); err != nil {
				return finishCleanupError(err, "RemoteError", func(reason, message string) error {
					return r.patchCleanupBlocked(ctx, object, reason, message)
				})
			}
		}
		if journal != nil && object.Status.TokenID == "" {
			if err := r.cleanupPendingServiceTokenJournal(ctx, object, journal); err != nil {
				return finishCleanupError(err, "RemoteError", func(reason, message string) error {
					return r.patchCleanupBlocked(ctx, object, reason, message)
				})
			}
		} else if object.Status.TokenID == "" && attemptMarked {
			if err := r.cleanupUntrackedServiceTokenAttempts(ctx, object); err != nil {
				return finishCleanupError(err, "RemoteError", func(reason, message string) error {
					return r.patchCleanupBlocked(ctx, object, reason, message)
				})
			}
		}
	}
	if journalSecret != nil {
		if err := r.deleteServiceTokenJournalSecret(ctx, journalSecret); err != nil {
			return finishCleanupError(err, "JournalError", func(reason, message string) error {
				return r.patchCleanupBlocked(ctx, object, reason, message)
			})
		}
	}
	base := client.MergeFrom(object.DeepCopy())
	controllerutil.RemoveFinalizer(object, v1alpha1.ServiceTokenFinalizer)
	controllerutil.RemoveFinalizer(object, serviceTokenAttemptFinalizer)
	return ctrl.Result{}, r.Patch(ctx, object, base)
}

func (r *ServiceTokenReconciler) referencingConsumers(ctx context.Context, token *v1alpha1.ServiceToken) ([]string, error) {
	reader := r.apiReader()
	var references []string

	var policies v1alpha1.AccessPolicyList
	if listed, err := listOptionalObjects(ctx, reader, &policies); err != nil {
		return nil, fmt.Errorf("list AccessPolicies referencing ServiceToken: %w", err)
	} else if listed {
		for index := range policies.Items {
			policy := &policies.Items[index]
			if accessRulesContainServiceToken(policy.Spec.Include, policy.Namespace, token.Namespace, token.Name, token.Status.TokenID) ||
				accessRulesContainServiceToken(policy.Spec.Require, policy.Namespace, token.Namespace, token.Name, token.Status.TokenID) ||
				accessRulesContainServiceToken(policy.Spec.Exclude, policy.Namespace, token.Namespace, token.Name, token.Status.TokenID) {
				references = append(references, "AccessPolicy/"+policy.Namespace+"/"+policy.Name)
			}
		}
	}

	var groups v1alpha1.AccessGroupList
	if listed, err := listOptionalObjects(ctx, reader, &groups); err != nil {
		return nil, fmt.Errorf("list AccessGroups referencing ServiceToken: %w", err)
	} else if listed {
		for index := range groups.Items {
			group := &groups.Items[index]
			if accessRulesContainServiceToken(group.Spec.Include, group.Namespace, token.Namespace, token.Name, token.Status.TokenID) ||
				accessRulesContainServiceToken(group.Spec.Require, group.Namespace, token.Namespace, token.Name, token.Status.TokenID) ||
				accessRulesContainServiceToken(group.Spec.Exclude, group.Namespace, token.Namespace, token.Name, token.Status.TokenID) {
				references = append(references, "AccessGroup/"+group.Namespace+"/"+group.Name)
			}
		}
	}

	var applications v1alpha1.AccessApplicationList
	if listed, err := listOptionalObjects(ctx, reader, &applications); err != nil {
		return nil, fmt.Errorf("list AccessApplications referencing ServiceToken: %w", err)
	} else if listed {
		for index := range applications.Items {
			app := &applications.Items[index]
			if scimConfigReferencesServiceToken(app.Spec.Application.SCIMConfig, app.Namespace, token.Namespace, token.Name) {
				references = append(references, "AccessApplication/"+app.Namespace+"/"+app.Name)
			}
		}
	}

	var standaloneApps v1alpha1.AccessStandaloneApplicationList
	if listed, err := listOptionalObjects(ctx, reader, &standaloneApps); err != nil {
		return nil, fmt.Errorf("list AccessStandaloneApplications referencing ServiceToken: %w", err)
	} else if listed {
		for index := range standaloneApps.Items {
			app := &standaloneApps.Items[index]
			if scimConfigReferencesServiceToken(app.Spec.Application.SCIMConfig, app.Namespace, token.Namespace, token.Name) {
				references = append(references, "AccessStandaloneApplication/"+app.Namespace+"/"+app.Name)
				continue
			}
			if app.Spec.Infrastructure != nil {
				for _, pol := range app.Spec.Infrastructure.Policies {
					if accessRulesContainServiceToken(pol.Include, app.Namespace, token.Namespace, token.Name, token.Status.TokenID) ||
						accessRulesContainServiceToken(pol.Require, app.Namespace, token.Namespace, token.Name, token.Status.TokenID) ||
						accessRulesContainServiceToken(pol.Exclude, app.Namespace, token.Namespace, token.Name, token.Status.TokenID) {
						references = append(references, "AccessStandaloneApplication/"+app.Namespace+"/"+app.Name)
						break
					}
				}
			}
		}
	}

	var organizations v1alpha1.ZeroTrustOrganizationList
	if listed, err := listOptionalObjects(ctx, reader, &organizations); err != nil {
		return nil, fmt.Errorf("list ZeroTrustOrganizations referencing ServiceToken: %w", err)
	} else if listed {
		for index := range organizations.Items {
			org := &organizations.Items[index]
			if org.Spec.DOH != nil &&
				accessObjectRefMatches(org.Spec.DOH.ServiceTokenRef, org.Namespace, token.Namespace, token.Name, token.Status.TokenID) {
				references = append(references, "ZeroTrustOrganization/"+org.Namespace+"/"+org.Name)
			}
		}
	}

	slices.Sort(references)
	return slices.Compact(references), nil
}

func (r *ServiceTokenReconciler) patchStatus(ctx context.Context, object *v1alpha1.ServiceToken, scope flarecloudflare.AccessScope, remote flarecloudflare.ServiceToken, status metav1.ConditionStatus, reason, message string, update serviceTokenStatusUpdate) error {
	before := object.DeepCopy()
	base := client.MergeFrom(before)
	if remote.ID != "" && (status == metav1.ConditionTrue || update.OwnershipVerified) {
		object.Status.TokenID = remote.ID
		object.Status.ClientID = remote.ClientID
		object.Status.ZoneID = scope.ZoneID
		object.Status.OwnershipVerified = update.OwnershipVerified
		object.Status.ObservedName = remote.Name
		object.Status.ObservedDuration = remote.Duration
		object.Status.ObservedEnabled = remote.Enabled
		if !remote.ExpiresAt.IsZero() {
			stamp := metav1.NewTime(remote.ExpiresAt)
			object.Status.ExpiresAt = &stamp
		}
	}
	if update.RotatedAt != nil {
		object.Status.RotatedAt = update.RotatedAt
	}
	if update.ObserveRotationRequest && object.Spec.Rotation.RequestedAt != nil {
		object.Status.ObservedRotationRequest = object.Spec.Rotation.RequestedAt.DeepCopy()
	}
	if status == metav1.ConditionTrue {
		object.Status.AppliedGeneration = object.Generation
		if update.AppliedAccountID != "" {
			object.Status.AppliedAccountID = update.AppliedAccountID
		}
	}
	object.Status.ObservedGeneration = object.Generation
	object.Status.Conditions = mergeAccessConditions(object.Status.Conditions, r.now(), accessCondition(object.Generation, "Accepted", status, reason, message), accessCondition(object.Generation, "Ready", status, reason, message))
	if status != metav1.ConditionTrue {
		forgetGate(r.Invalidator, "ServiceToken", client.ObjectKeyFromObject(object))
	}
	if !equality.Semantic.DeepEqual(before.Status, object.Status) {
		if err := r.Status().Patch(ctx, object, base); err != nil {
			return err
		}
	}
	if status == metav1.ConditionTrue || remote.ID != "" {
		r.clearServiceTokenCreateBackoff(client.ObjectKeyFromObject(object))
	}
	return nil
}

// finishRemoteError reports a failed remote call on the object's conditions.
// A typed 404 revokes acceptance because the remote object is gone; any other
// failure is transient, so the existing Accepted condition and the recorded
// remote identifiers are preserved while Ready flips to False.
func applyRemoteErrorConditions(object *v1alpha1.ServiceToken, now time.Time, err error) {
	conditions := []metav1.Condition{
		accessCondition(object.Generation, "Ready", metav1.ConditionFalse, "RemoteError", err.Error()),
	}
	if flarecloudflare.IsNotFound(err) {
		conditions = []metav1.Condition{
			accessCondition(object.Generation, "Accepted", metav1.ConditionFalse, "RemoteMissing", err.Error()),
			accessCondition(object.Generation, "Ready", metav1.ConditionFalse, "RemoteMissing", err.Error()),
		}
	}
	object.Status.ObservedGeneration = object.Generation
	object.Status.Conditions = mergeAccessConditions(object.Status.Conditions, now, conditions...)
}

// patchRemoteError updates the ServiceToken conditions for a failed remote
// call and returns only any Kubernetes status-patch error.
func (r *ServiceTokenReconciler) patchRemoteError(ctx context.Context, object *v1alpha1.ServiceToken, err error) error {
	base := client.MergeFrom(object.DeepCopy())
	applyRemoteErrorConditions(object, r.now(), err)
	return r.Status().Patch(ctx, object, base)
}

// patchRemoteErrorForAttempt updates the ServiceToken error conditions using a
// fresh optimistic-locked read, skipping the patch if the object's UID or
// generation changed while the request or rollback was in flight.
func (r *ServiceTokenReconciler) patchRemoteErrorForAttempt(ctx context.Context, object *v1alpha1.ServiceToken, err error, attemptedUID types.UID, attemptedGeneration int64) error {
	return retry.RetryOnConflict(retry.DefaultBackoff, func() error {
		current := new(v1alpha1.ServiceToken)
		if getErr := r.apiReader().Get(ctx, client.ObjectKeyFromObject(object), current); getErr != nil {
			if apierrors.IsNotFound(getErr) {
				return nil
			}
			return getErr
		}
		if current.UID != attemptedUID || current.Generation != attemptedGeneration {
			return nil
		}
		base := client.MergeFromWithOptions(current.DeepCopy(), client.MergeFromWithOptimisticLock{})
		applyRemoteErrorConditions(current, r.now(), err)
		if patchErr := r.Status().Patch(ctx, current, base); patchErr != nil {
			return patchErr
		}
		*object = *current
		return nil
	})
}

func (r *ServiceTokenReconciler) patchReadyError(ctx context.Context, object *v1alpha1.ServiceToken, reason, message string) error {
	forgetGate(r.Invalidator, "ServiceToken", client.ObjectKeyFromObject(object))
	base := client.MergeFrom(object.DeepCopy())
	object.Status.ObservedGeneration = object.Generation
	object.Status.Conditions = preserveAcceptedCondition(object.Status.Conditions, object.Generation, "Accepted", "Ready", reason, message, nil, r.now())
	return r.Status().Patch(ctx, object, base)
}

func (r *ServiceTokenReconciler) finishRemoteError(ctx context.Context, object *v1alpha1.ServiceToken, err error) error {
	forgetGate(r.Invalidator, "ServiceToken", client.ObjectKeyFromObject(object))
	if patchErr := r.patchRemoteError(ctx, object, err); patchErr != nil {
		return errors.Join(err, patchErr)
	}
	return err
}

func (r *ServiceTokenReconciler) finishRemoteErrorForAttempt(ctx context.Context, object *v1alpha1.ServiceToken, err error, attemptedUID types.UID, attemptedGeneration int64) error {
	forgetGate(r.Invalidator, "ServiceToken", client.ObjectKeyFromObject(object))
	if patchErr := r.patchRemoteErrorForAttempt(ctx, object, err, attemptedUID, attemptedGeneration); patchErr != nil {
		return errors.Join(err, patchErr)
	}
	return err
}

func (r *ServiceTokenReconciler) patchCleanupBlocked(ctx context.Context, object *v1alpha1.ServiceToken, reason, message string) error {
	forgetGate(r.Invalidator, "ServiceToken", client.ObjectKeyFromObject(object))
	before := object.DeepCopy()
	base := client.MergeFrom(before)
	object.Status.ObservedGeneration = object.Generation
	object.Status.Conditions = mergeAccessConditions(object.Status.Conditions, r.now(),
		accessCondition(object.Generation, "CleanupBlocked", metav1.ConditionTrue, reason, message),
		accessCondition(object.Generation, "Ready", metav1.ConditionFalse, "CleanupBlocked", message),
	)
	if equality.Semantic.DeepEqual(before.Status, object.Status) {
		return nil
	}
	return r.Status().Patch(ctx, object, base)
}

func serviceTokenRefreshWindow(duration string) time.Duration {
	parsed, err := time.ParseDuration(duration)
	if err != nil || parsed <= 0 || parsed >= 10*serviceTokenRefreshBefore {
		return serviceTokenRefreshBefore
	}
	window := parsed / 10
	if window < time.Minute {
		return time.Minute
	}
	return window
}

func (r *ServiceTokenReconciler) requeueAfter(expires time.Time, duration string, previousExpiresAt *time.Time) time.Duration {
	next := 6 * time.Hour
	if !expires.IsZero() {
		next = expires.Add(-serviceTokenRefreshWindow(duration)).Sub(r.now())
	}
	if previousExpiresAt != nil {
		untilPreviousExpiry := previousExpiresAt.Sub(r.now())
		if untilPreviousExpiry < next {
			next = untilPreviousExpiry
		}
	}
	if next < time.Minute {
		return time.Minute
	}
	return next
}

func (r *ServiceTokenReconciler) now() time.Time {
	if r.Now != nil {
		return r.Now()
	}
	return time.Now()
}

// SetupWithManager registers the ServiceToken controller and account watch.
func (r *ServiceTokenReconciler) SetupWithManager(manager ctrl.Manager) error {
	if r.APIReader == nil {
		r.APIReader = manager.GetAPIReader()
	}
	if r.Recorder == nil {
		r.Recorder = manager.GetEventRecorder("service-token")
	}
	if err := manager.GetFieldIndexer().IndexField(context.Background(), &v1alpha1.ServiceToken{}, serviceTokenAccountIndex, func(object client.Object) []string {
		return []string{object.(*v1alpha1.ServiceToken).Spec.AccountRef.Name}
	}); err != nil {
		return fmt.Errorf("index ServiceToken accounts: %w", err)
	}
	b := ctrl.NewControllerManagedBy(manager).
		For(&v1alpha1.ServiceToken{}, builder.WithPredicates(desiredStateChangedPredicate)).
		Owns(&corev1.Secret{}).
		Watches(&v1alpha1.CloudflareAccount{}, handler.EnqueueRequestsFromMapFunc(r.tokensForAccount)).
		Watches(&v1alpha1.AccessPolicy{}, handler.EnqueueRequestsFromMapFunc(r.tokensForConsumer)).
		Watches(&v1alpha1.AccessGroup{}, handler.EnqueueRequestsFromMapFunc(r.tokensForConsumer)).
		Watches(&v1alpha1.AccessApplication{}, handler.EnqueueRequestsFromMapFunc(r.tokensForConsumer)).
		Watches(&v1alpha1.AccessStandaloneApplication{}, handler.EnqueueRequestsFromMapFunc(r.tokensForConsumer)).
		Watches(&v1alpha1.ZeroTrustOrganization{}, handler.EnqueueRequestsFromMapFunc(r.tokensForConsumer)).
		Watches(&corev1.Namespace{}, handler.EnqueueRequestsFromMapFunc(r.tokensForNamespace))
	if r.SweepEvents != nil {
		b = b.WatchesRawSource(source.Channel(r.SweepEvents, &handler.EnqueueRequestForObject{}))
	}
	return b.Complete(observedReconciler("service-token", r))
}
func (r *ServiceTokenReconciler) tokensForAccount(ctx context.Context, object client.Object) []reconcile.Request {
	var list v1alpha1.ServiceTokenList
	if err := r.List(ctx, &list, client.MatchingFields{serviceTokenAccountIndex: object.GetName()}); err != nil {
		return nil
	}
	out := make([]reconcile.Request, len(list.Items))
	for i := range list.Items {
		out[i] = reconcile.Request{NamespacedName: types.NamespacedName{Namespace: list.Items[i].Namespace, Name: list.Items[i].Name}}
	}
	return out
}
func (r *ServiceTokenReconciler) tokensForNamespace(ctx context.Context, object client.Object) []reconcile.Request {
	var list v1alpha1.ServiceTokenList
	if err := r.List(ctx, &list, client.InNamespace(object.GetName())); err != nil {
		return nil
	}
	out := make([]reconcile.Request, len(list.Items))
	for i := range list.Items {
		out[i] = reconcile.Request{NamespacedName: types.NamespacedName{Namespace: list.Items[i].Namespace, Name: list.Items[i].Name}}
	}
	return out
}

func (r *ServiceTokenReconciler) tokensForConsumer(ctx context.Context, _ client.Object) []reconcile.Request {
	var list v1alpha1.ServiceTokenList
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
