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
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/util/retry"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"

	v1alpha1 "github.com/isac322/flareway/api/v1alpha1"
	flarecloudflare "github.com/isac322/flareway/internal/cloudflare"
	"github.com/isac322/flareway/internal/faults"
	"github.com/isac322/flareway/internal/ownership"
)

type accessApplicationDriftHeldError struct {
	alreadyHeld bool
	message     string
}

func (e *accessApplicationDriftHeldError) Error() string { return e.message }

func (r *AccessApplicationReconciler) shouldHoldAccessApplicationDrift(application *v1alpha1.AccessApplication, accountID, desiredHash, desc string) (bool, bool, string) {
	if r.DriftPolicy != DriftPolicyHold || application == nil || desiredHash == "" || application.Status.AppliedHash != desiredHash {
		return false, false, ""
	}
	if application.Annotations[accessApplicationRevocationAnnotation] != "" {
		return false, false, ""
	}
	return evaluateOutOfBandDrift(
		r.DriftPolicy, r.Recorder, r.Invalidator, "AccessApplication", application, "ReconcileAccessApplication",
		desc,
		application.Generation, application.Status.AppliedGeneration, application.Status.AppliedAccountID, accountID,
		application.Status.Conditions, accessApplicationConditionProgrammed,
	)
}

func (r *AccessApplicationReconciler) reconcileRemoteApplication(
	ctx context.Context,
	remote AccessApplicationCloudflareClient,
	accountID string,
	scope flarecloudflare.AccessScope,
	application *v1alpha1.AccessApplication,
	input flarecloudflare.AccessApplicationInput,
	ownerTag string,
) (flarecloudflare.AccessApplication, error) {
	return r.reconcileRemoteApplicationWithDrift(ctx, remote, accountID, scope, application, input, ownerTag, "")
}

func accessApplicationTargetNotFoundClass(application *v1alpha1.AccessApplication, previouslyApplied bool) faults.Class {
	if previouslyApplied || accessApplicationGenerationBound(application) || application.Status.ObservedGeneration == 0 {
		return faults.ClassBoundDepDeleted
	}
	return faults.ClassInvalid
}

func newAccessApplicationTargetNotFoundFault(application *v1alpha1.AccessApplication, err error) error {
	previouslyApplied := application != nil &&
		application.Spec.ExternalRef != nil &&
		application.Status.ApplicationID != "" &&
		application.Status.ApplicationID == application.Spec.ExternalRef.ApplicationID
	return newPollWaitFault(
		accessApplicationTargetNotFoundClass(application, previouslyApplied),
		"TargetNotFound",
		externalRefNotFoundRequeue,
		err,
		"remote Access application %q could not be resolved: %v",
		application.Spec.ExternalRef.ApplicationID,
		err,
	)
}

func (r *AccessApplicationReconciler) reconcileRemoteApplicationWithDrift(
	ctx context.Context,
	remote AccessApplicationCloudflareClient,
	accountID string,
	scope flarecloudflare.AccessScope,
	application *v1alpha1.AccessApplication,
	input flarecloudflare.AccessApplicationInput,
	ownerTag string,
	desiredHash string,
) (flarecloudflare.AccessApplication, error) {
	// T0: every remote read in this function is a fresh read by contract.
	// The desired-hash gate in reconcileActive decides whether this function
	// runs at all; once it runs, ObserveOnly observation, AdoptByID
	// verification, ownership checks, and create-conflict recovery must see
	// the live remote — a stale snapshot would let an adoption claim or a
	// destructive update proceed on outdated ownership evidence.
	if input.Type == flarecloudflare.AccessApplicationTypeProxyEndpoint && len(application.Spec.Application.Tags) > 0 {
		return flarecloudflare.AccessApplication{}, errors.New("ProxyEndpoint Access applications do not support application tags")
	}
	policy := effectiveManagementPolicy(application.Spec.ManagementPolicy)
	if policy == v1alpha1.ManagementPolicyObserveOnly {
		if application.Spec.ExternalRef == nil {
			return flarecloudflare.AccessApplication{}, errors.New("management policy ObserveOnly for AccessApplication requires externalRef")
		}
		observed, err := remote.GetAccessApplication(ctx, scope, application.Spec.ExternalRef.ApplicationID)
		if err != nil {
			if isRemoteNotFound(err) {
				return flarecloudflare.AccessApplication{}, newAccessApplicationTargetNotFoundFault(application, err)
			}
			return flarecloudflare.AccessApplication{}, err
		}
		if err := verifyAccessApplicationExpectation(observed, application.Spec.Adoption.Expect); err != nil {
			return flarecloudflare.AccessApplication{}, err
		}
		return observed, nil
	}
	if input.Type == flarecloudflare.AccessApplicationTypeProxyEndpoint {
		return r.reconcileProxyEndpointApplicationWithDrift(ctx, remote, accountID, scope, application, input, desiredHash)
	}
	signingKey, ownerTags, _, err := r.accessOwnerTags(ctx, application, ownerTag)
	if err != nil {
		return flarecloudflare.AccessApplication{}, err
	}
	if err := r.checkRecordedScopeConflict(ctx, remote, accountID, scope, application, ownerTag); err != nil {
		return flarecloudflare.AccessApplication{}, err
	}
	crossZoneCleared := accessApplicationZoneRecorded(application) && application.Status.ZoneID != scope.ZoneID
	input, err = r.writtenApplicationInput(ctx, application, input, ownerTag)
	if err != nil {
		return flarecloudflare.AccessApplication{}, err
	}
	if application.Spec.Adoption.Mode == v1alpha1.AdoptionModeAdoptByID {
		if application.Spec.ExternalRef == nil {
			return flarecloudflare.AccessApplication{}, errors.New("adoption mode AdoptById for AccessApplication requires externalRef")
		}
		if !crossZoneCleared && application.Status.ApplicationID != "" && application.Status.ApplicationID != application.Spec.ExternalRef.ApplicationID {
			current, err := remote.GetAccessApplication(ctx, scope, application.Status.ApplicationID)
			if err == nil {
				if hasAccessTag(current.Tags, accessManagedTag) && hasAnyAccessTag(current.Tags, ownerTags) {
					return flarecloudflare.AccessApplication{}, faults.New(faults.ClassOwnershipConflict, "Conflict", fmt.Sprintf("ownership conflict: Access application %q is still owned by this resource", application.Status.ApplicationID))
				}
			} else if !isRemoteNotFound(err) {
				return flarecloudflare.AccessApplication{}, err
			}
		}
		attempt, verifiedAttempt, attemptErr := r.parseVerifiedRemoteAttempt(ctx, application, accountID)
		if attemptErr != nil {
			return flarecloudflare.AccessApplication{}, attemptErr
		}
		if attemptNames := attemptParentNamesForScope(attempt, verifiedAttempt, scope); len(attemptNames) > 0 {
			pendingOwned, found, err := findOwnedParentApplicationByNames(ctx, remote, scope, ownerTags, signingKey, attemptNames)
			if err != nil {
				return flarecloudflare.AccessApplication{}, err
			}
			if found && pendingOwned.ID != application.Spec.ExternalRef.ApplicationID {
				return flarecloudflare.AccessApplication{}, faults.New(faults.ClassOwnershipConflict, "Conflict", fmt.Sprintf("ownership conflict: Access application %q is still owned by this resource", pendingOwned.ID))
			}
		}
		observed, err := remote.GetAccessApplication(ctx, scope, application.Spec.ExternalRef.ApplicationID)
		if err != nil {
			if isRemoteNotFound(err) {
				return flarecloudflare.AccessApplication{}, newAccessApplicationTargetNotFoundFault(application, err)
			}
			return flarecloudflare.AccessApplication{}, err
		}
		managedRecovery := hasAccessTag(observed.Tags, accessManagedTag) &&
			hasAnyAccessTag(observed.Tags, ownerTags)
		if !managedRecovery {
			if err := verifyAccessApplicationExpectation(observed, application.Spec.Adoption.Expect); err != nil {
				return flarecloudflare.AccessApplication{}, err
			}
		}
		if accessApplicationMatchesInput(observed, input) {
			return observed, nil
		}
		if err := ensureAccessTags(ctx, remote, input.Tags...); err != nil {
			return flarecloudflare.AccessApplication{}, err
		}
		return remote.UpdateAccessApplication(ctx, scope, observed.ID, input)
	}
	if !crossZoneCleared && application.Status.ApplicationID != "" {
		current, err := remote.GetAccessApplication(ctx, scope, application.Status.ApplicationID)
		if err == nil {
			if !hasAnyAccessTag(current.Tags, ownerTags) || !hasAccessTag(current.Tags, accessManagedTag) {
				return flarecloudflare.AccessApplication{}, faults.New(faults.ClassOwnershipConflict, "Conflict", fmt.Sprintf("ownership conflict: Access application %q is not owned by this resource", application.Status.ApplicationID))
			}
			if accessApplicationMatchesInput(current, input) {
				return current, nil
			}
			if shouldHold, alreadyHeld, holdMessage := r.shouldHoldAccessApplicationDrift(application, accountID, desiredHash, fmt.Sprintf("Access application %s", current.ID)); shouldHold {
				return flarecloudflare.AccessApplication{}, &accessApplicationDriftHeldError{alreadyHeld: alreadyHeld, message: holdMessage}
			}
			if err := ensureAccessTags(ctx, remote, input.Tags...); err != nil {
				return flarecloudflare.AccessApplication{}, err
			}
			return remote.UpdateAccessApplication(ctx, scope, current.ID, input)
		}
		if !isRemoteNotFound(err) {
			return flarecloudflare.AccessApplication{}, err
		}
	}
	if application.Spec.ExternalRef != nil {
		return flarecloudflare.AccessApplication{}, errors.New("managed AccessApplication externalRef requires adoption.mode AdoptById")
	}
	candidateNames := appendUniqueStrings(nil, input.Name)
	attempt, verifiedAttempt, attemptErr := r.parseVerifiedRemoteAttempt(ctx, application, accountID)
	if attemptErr != nil {
		return flarecloudflare.AccessApplication{}, attemptErr
	}
	candidateNames = appendUniqueStrings(candidateNames, attemptParentNamesForScope(attempt, verifiedAttempt, scope)...)
	recovered, found, err := findOwnedParentApplicationByNames(ctx, remote, scope, ownerTags, signingKey, candidateNames)
	if err != nil {
		return flarecloudflare.AccessApplication{}, err
	}
	if found {
		if accessApplicationMatchesInput(recovered, input) {
			return recovered, nil
		}
		if err := ensureAccessTags(ctx, remote, input.Tags...); err != nil {
			return flarecloudflare.AccessApplication{}, err
		}
		return remote.UpdateAccessApplication(ctx, scope, recovered.ID, input)
	}
	if err := ensureAccessTags(ctx, remote, input.Tags...); err != nil {
		return flarecloudflare.AccessApplication{}, err
	}
	created, createErr := remote.CreateAccessApplication(ctx, scope, input)
	if createErr == nil {
		return created.Application, nil
	}
	recovered, found, recoveryErr := findOwnedParentApplicationByNames(ctx, remote, scope, ownerTags, signingKey, candidateNames)
	if recoveryErr != nil {
		return flarecloudflare.AccessApplication{}, errors.Join(createErr, recoveryErr)
	}
	if found {
		return recovered, nil
	}
	return flarecloudflare.AccessApplication{}, createErr
}

// writtenApplicationInput is the input reconcileRemoteApplication compares
// and writes for a Managed application.
//
// D13: writes carry exactly one owner marker — the HMAC tag when the cluster
// ownership key is available, the legacy plaintext tag otherwise. Reads still
// accept either form, so legacy-marked remotes are recognized and upgraded to
// the signed marker on the next write.
func (r *AccessApplicationReconciler) writtenApplicationInput(ctx context.Context, application *v1alpha1.AccessApplication, input flarecloudflare.AccessApplicationInput, ownerTag string) (flarecloudflare.AccessApplicationInput, error) {
	_, _, writeTag, err := r.accessOwnerTags(ctx, application, ownerTag)
	if err != nil {
		return flarecloudflare.AccessApplicationInput{}, err
	}
	if writeTag != ownerTag {
		input.Tags = append(removeAccessTags(input.Tags, ownerTag), writeTag)
		slices.Sort(input.Tags)
		input.Tags = slices.Compact(input.Tags)
	}
	return input, nil
}

func verifyAccessApplicationExpectation(observed flarecloudflare.AccessApplication, expected v1alpha1.AdoptionExpect) error {
	if expected.Name != "" && observed.Name != expected.Name {
		return faults.New(faults.ClassOwnershipConflict, "Conflict", fmt.Sprintf("adoption conflict: Access application name %q does not match expected %q", observed.Name, expected.Name))
	}
	if expected.Domain != "" && observed.Domain != expected.Domain {
		return faults.New(faults.ClassOwnershipConflict, "Conflict", fmt.Sprintf("adoption conflict: Access application domain %q does not match expected %q", observed.Domain, expected.Domain))
	}
	return nil
}

// findOwnedParentApplicationByNames recovers a managed parent matching any
// candidate name and ownership marker, excluding Bypass children. During the
// HMAC transition ownerTags carries the legacy plaintext tag and, when the
// cluster key is available, the signed tag; either proves ownership. A
// candidate that also carries a foreign owner marker is a contradiction (D8):
// it is never adopted.
func findOwnedParentApplicationByNames(
	ctx context.Context,
	remote AccessApplicationCloudflareClient,
	scope flarecloudflare.AccessScope,
	ownerTags []string,
	signingKey []byte,
	names []string,
) (flarecloudflare.AccessApplication, bool, error) {
	applications, err := remote.ListAccessApplications(ctx, scope)
	if err != nil {
		return flarecloudflare.AccessApplication{}, false, fmt.Errorf("list Access applications for ownership recovery: %w", err)
	}
	var found flarecloudflare.AccessApplication
	for _, application := range applications {
		if !slices.Contains(names, application.Name) ||
			!hasAccessTag(application.Tags, accessManagedTag) ||
			!hasAnyAccessTag(application.Tags, ownerTags) {
			continue
		}
		if foreign := foreignAccessOwnerTags(application.Tags, ownerTags); len(foreign) > 0 {
			return flarecloudflare.AccessApplication{}, false, faults.New(faults.ClassOwnershipConflict, "Conflict", fmt.Sprintf(
				"access application %q (%s) carries conflicting owner markers %v", application.Name, application.ID, foreign))
		}
		if _, isBypass := ownedBypassApplicationTag(application, ownerTags, signingKey); isBypass {
			continue
		}
		if found.ID != "" && found.ID != application.ID {
			return flarecloudflare.AccessApplication{}, false, fmt.Errorf("multiple Access applications carry owner tags %v and attempted names %v", ownerTags, names)
		}
		found = application
	}
	return found, found.ID != "", nil
}

func (r *AccessApplicationReconciler) persistParentID(ctx context.Context, application *v1alpha1.AccessApplication, id string) error {
	return r.persistParentIdentity(ctx, application, id, application.Status.ZoneID, application.Status.Type)
}

func (r *AccessApplicationReconciler) persistParentIdentity(
	ctx context.Context,
	application *v1alpha1.AccessApplication,
	id string,
	zoneID string,
	appType v1alpha1.AccessApplicationType,
) error {
	if r.Client == nil {
		return nil
	}
	return retry.RetryOnConflict(retry.DefaultBackoff, func() error {
		var current v1alpha1.AccessApplication
		if err := r.Get(ctx, client.ObjectKeyFromObject(application), &current); err != nil {
			return err
		}
		before := current.DeepCopy()
		zoneChanged := accessApplicationZoneRecorded(&current) && current.Status.ZoneID != zoneID
		if current.Status.ApplicationID != id || zoneChanged {
			current.Status.Revocation = nil
		}
		if zoneChanged {
			current.Status.BypassApplications = nil
		}
		current.Status.ApplicationID = id
		current.Status.ZoneID = zoneID
		if appType != "" {
			current.Status.Type = appType
		}
		return r.Status().Patch(ctx, &current, client.MergeFrom(before))
	})
}

const accessRemoteAttemptSignatureDomain = "flareway.bhyoo.com/access-remote-attempt/v1"

type accessRemoteAttemptPayload struct {
	AccountID              string                             `json:"accountId"`
	ZoneID                 *string                            `json:"zoneId,omitempty"`
	ParentNames            []string                           `json:"parentNames,omitempty"`
	PendingZoneID          *string                            `json:"pendingZoneId,omitempty"`
	PendingParentNames     []string                           `json:"pendingParentNames,omitempty"`
	BypassDeletionPolicies map[string]v1alpha1.DeletionPolicy `json:"bypassDeletionPolicies,omitempty"`
	ManagedProxyID         string                             `json:"managedProxyId,omitempty"`
	ObservedProxyID        string                             `json:"observedProxyId,omitempty"`
	OrphanedBypassIDs      []string                           `json:"orphanedBypassIds,omitempty"`
	OrphanedBypassTags     []string                           `json:"orphanedBypassTags,omitempty"`
}

type accessRemoteAttemptRecord struct {
	AccountID              string                             `json:"accountId,omitempty"`
	ZoneID                 *string                            `json:"zoneId,omitempty"`
	ParentNames            []string                           `json:"parentNames,omitempty"`
	PendingZoneID          *string                            `json:"pendingZoneId,omitempty"`
	PendingParentNames     []string                           `json:"pendingParentNames,omitempty"`
	BypassDeletionPolicies map[string]v1alpha1.DeletionPolicy `json:"bypassDeletionPolicies,omitempty"`
	ManagedProxyID         string                             `json:"managedProxyId,omitempty"`
	ObservedProxyID        string                             `json:"observedProxyId,omitempty"`
	OrphanedBypassIDs      []string                           `json:"orphanedBypassIds,omitempty"`
	OrphanedBypassTags     []string                           `json:"orphanedBypassTags,omitempty"`
	Signature              string                             `json:"sig,omitempty"`
}

func accessRemoteAttemptSignature(key []byte, uid types.UID, payload []byte) []byte {
	mac := hmac.New(sha256.New, key)
	message := make([]byte, 0, len(accessRemoteAttemptSignatureDomain)+len(uid)+len(payload)+2)
	message = append(message, accessRemoteAttemptSignatureDomain...)
	message = append(message, 0)
	message = append(message, uid...)
	message = append(message, 0)
	message = append(message, payload...)
	_, _ = mac.Write(message)
	return hex.AppendEncode(nil, mac.Sum(nil))
}

func (r *AccessApplicationReconciler) formatSignedRemoteAttempt(
	ctx context.Context,
	application *v1alpha1.AccessApplication,
	payload accessRemoteAttemptPayload,
) (string, error) {
	if application.UID == "" {
		return "", errors.New("remote Access attempt requires a non-empty AccessApplication UID")
	}
	key, err := r.accessOwnershipKey(ctx)
	if err != nil {
		return "", fmt.Errorf("load cluster ownership key for Access remote attempt: %w", err)
	}
	if len(key) == 0 {
		return "", nil
	}
	canonicalBytes, err := json.Marshal(payload)
	if err != nil {
		return "", fmt.Errorf("encode Access remote attempt payload: %w", err)
	}
	record := accessRemoteAttemptRecord{
		AccountID:              payload.AccountID,
		ZoneID:                 payload.ZoneID,
		ParentNames:            payload.ParentNames,
		PendingZoneID:          payload.PendingZoneID,
		PendingParentNames:     payload.PendingParentNames,
		BypassDeletionPolicies: payload.BypassDeletionPolicies,
		ManagedProxyID:         payload.ManagedProxyID,
		ObservedProxyID:        payload.ObservedProxyID,
		OrphanedBypassIDs:      payload.OrphanedBypassIDs,
		OrphanedBypassTags:     payload.OrphanedBypassTags,
		Signature:              string(accessRemoteAttemptSignature(key, application.UID, canonicalBytes)),
	}
	encoded, err := json.Marshal(record)
	if err != nil {
		return "", fmt.Errorf("encode signed Access remote attempt: %w", err)
	}
	return string(encoded), nil
}

// parseVerifiedRemoteAttempt decodes and authenticates the remote attempt
// annotation against the cluster ownership key, application UID, and Cloudflare
// account ID. Legacy ("true") or untrusted/tampered annotations return
// verified=false so untrusted metadata never drives Cloudflare requests; a
// validly signed record for a different Cloudflare account fails closed.
func (r *AccessApplicationReconciler) parseVerifiedRemoteAttempt(
	ctx context.Context,
	application *v1alpha1.AccessApplication,
	accountID string,
) (accessRemoteAttemptPayload, bool, error) {
	raw, attempted := application.Annotations[accessApplicationRemoteAttemptAnnotation]
	if !attempted || raw == "" || application.UID == "" || r.Client == nil {
		return accessRemoteAttemptPayload{}, false, nil
	}
	var record accessRemoteAttemptRecord
	if err := json.Unmarshal([]byte(raw), &record); err != nil {
		return accessRemoteAttemptPayload{}, false, nil
	}
	if record.Signature == "" || (record.ZoneID == nil && record.PendingZoneID == nil) {
		return accessRemoteAttemptPayload{}, false, nil
	}
	sigBytes, err := hex.DecodeString(record.Signature)
	if err != nil {
		return accessRemoteAttemptPayload{}, false, nil
	}
	key, err := r.accessOwnershipKey(ctx)
	if err != nil {
		return accessRemoteAttemptPayload{}, false, fmt.Errorf("load cluster ownership key for Access remote attempt: %w", err)
	}
	if len(key) == 0 {
		return accessRemoteAttemptPayload{}, false, nil
	}
	payload := accessRemoteAttemptPayload{
		AccountID:              record.AccountID,
		ZoneID:                 record.ZoneID,
		ParentNames:            record.ParentNames,
		PendingZoneID:          record.PendingZoneID,
		PendingParentNames:     record.PendingParentNames,
		BypassDeletionPolicies: record.BypassDeletionPolicies,
		ManagedProxyID:         record.ManagedProxyID,
		ObservedProxyID:        record.ObservedProxyID,
		OrphanedBypassIDs:      record.OrphanedBypassIDs,
		OrphanedBypassTags:     record.OrphanedBypassTags,
	}
	canonicalBytes, err := json.Marshal(payload)
	if err != nil {
		return accessRemoteAttemptPayload{}, false, nil
	}
	expectedHex := accessRemoteAttemptSignature(key, application.UID, canonicalBytes)
	expectedBytes, decodeErr := hex.DecodeString(string(expectedHex))
	if decodeErr != nil || !hmac.Equal(sigBytes, expectedBytes) {
		return accessRemoteAttemptPayload{}, false, nil
	}
	if payload.AccountID == "" || (accountID != "" && payload.AccountID != accountID) {
		return accessRemoteAttemptPayload{}, false, faults.New(faults.ClassAccountMismatch, "Pending", fmt.Sprintf("ownership conflict: Access remote attempt binds Cloudflare account %q, not account %q; restore accountRef to manage or delete it",
			payload.AccountID, accountID))
	}
	return payload, true, nil
}

func attemptParentNamesForScope(attempt accessRemoteAttemptPayload, verified bool, scope flarecloudflare.AccessScope) []string {
	if !verified {
		return nil
	}
	var names []string
	if attempt.ZoneID != nil && *attempt.ZoneID == scope.ZoneID {
		names = appendUniqueStrings(names, attempt.ParentNames...)
	}
	if attempt.PendingZoneID != nil && *attempt.PendingZoneID == scope.ZoneID {
		names = appendUniqueStrings(names, attempt.PendingParentNames...)
	}
	return names
}

// accessApplicationZoneRecorded reports whether status already binds this
// AccessApplication to a concrete scope (either a non-empty zoneId or an
// account-scoped convergence that stamped type or ownershipVerified).
func accessApplicationZoneRecorded(application *v1alpha1.AccessApplication) bool {
	return application.Status.ZoneID != "" ||
		application.Status.Type != "" ||
		application.Status.OwnershipVerified
}

func hasNonEmptyBypassID(children []v1alpha1.AccessBypassApplicationStatus) bool {
	for _, child := range children {
		if child.ApplicationID != "" {
			return true
		}
	}
	return false
}

func hasRecordedRemoteReference(application *v1alpha1.AccessApplication) bool {
	return application.Status.ApplicationID != "" || hasNonEmptyBypassID(application.Status.BypassApplications)
}

func recordedRemoteReferenceIDs(application *v1alpha1.AccessApplication) map[string]struct{} {
	ids := make(map[string]struct{}, len(application.Status.BypassApplications)+1)
	if application.Spec.Type != v1alpha1.AccessApplicationTypeProxyEndpoint && application.Status.ApplicationID != "" {
		ids[application.Status.ApplicationID] = struct{}{}
	}
	for _, child := range application.Status.BypassApplications {
		if child.ApplicationID != "" {
			ids[child.ApplicationID] = struct{}{}
		}
	}
	return ids
}

func matchRemoteInRecordedScope(
	application *v1alpha1.AccessApplication,
	apps []flarecloudflare.AccessApplication,
	ownerTags []string,
	signingKey []byte,
	includeUnownedStatus bool,
) (flarecloudflare.AccessApplication, bool) {
	isProxy := application.Spec.Type == v1alpha1.AccessApplicationTypeProxyEndpoint
	for _, candidate := range apps {
		if !isProxy {
			if hasAccessTag(candidate.Tags, accessManagedTag) && hasAnyAccessTag(candidate.Tags, ownerTags) {
				return candidate, true
			}
			continue
		}
		if _, owned := ownedBypassApplicationTag(candidate, ownerTags, signingKey); owned {
			return candidate, true
		}
	}
	if !includeUnownedStatus {
		return flarecloudflare.AccessApplication{}, false
	}
	statusIDs := recordedRemoteReferenceIDs(application)
	for _, candidate := range apps {
		if _, matched := statusIDs[candidate.ID]; matched {
			return candidate, true
		}
	}
	return flarecloudflare.AccessApplication{}, false
}

func (r *AccessApplicationReconciler) checkCandidateScopeConflict(
	ctx context.Context,
	remote AccessApplicationCloudflareClient,
	candidateScope flarecloudflare.AccessScope,
	currentScope flarecloudflare.AccessScope,
	application *v1alpha1.AccessApplication,
	ownerTags []string,
	signingKey []byte,
	includeUnownedStatus bool,
	anchorIfFound bool,
	listLabel string,
) error {
	apps, err := remote.ListAccessApplications(ctx, candidateScope)
	if err != nil {
		return fmt.Errorf("list Access applications in %s %q: %w", listLabel, candidateScope.ZoneID, err)
	}
	match, found := matchRemoteInRecordedScope(application, apps, ownerTags, signingKey, includeUnownedStatus)
	if !found {
		return nil
	}
	if anchorIfFound && application.Spec.Type != v1alpha1.AccessApplicationTypeProxyEndpoint {
		if _, isBypass := ownedBypassApplicationTag(match, ownerTags, signingKey); !isBypass {
			appType := v1alpha1.AccessApplicationType(match.Type)
			if err := r.persistParentIdentity(ctx, application, match.ID, candidateScope.ZoneID, appType); err != nil {
				return err
			}
			application.Status.ApplicationID = match.ID
			application.Status.ZoneID = candidateScope.ZoneID
			if appType != "" {
				application.Status.Type = appType
			}
		}
	}
	return faults.New(faults.ClassOwnershipConflict, "Conflict", fmt.Sprintf("ownership conflict: Access application %q lives in zone %q, but spec.zone now resolves zone %q; restore spec.zone, or delete this AccessApplication to remove it and create a new one",
		match.ID, candidateScope.ZoneID, currentScope.ZoneID))
}

// checkRecordedScopeConflict prevents a spec.zone change from abandoning live
// owned parent or bypass applications in any recorded, checkpointed, or
// pending scope (or creating a split-brain parent when only bypass children
// remain live there).
func (r *AccessApplicationReconciler) checkRecordedScopeConflict(
	ctx context.Context,
	remote AccessApplicationCloudflareClient,
	accountID string,
	scope flarecloudflare.AccessScope,
	application *v1alpha1.AccessApplication,
	ownerTag string,
) error {
	return r.checkRecordedScopeConflictWithCheckpoint(ctx, remote, accountID, scope, application, ownerTag, nil, false)
}

func (r *AccessApplicationReconciler) checkRecordedScopeConflictWithCheckpoint(
	ctx context.Context,
	remote AccessApplicationCloudflareClient,
	accountID string,
	scope flarecloudflare.AccessScope,
	application *v1alpha1.AccessApplication,
	ownerTag string,
	checkpoint *accessApplicationProxyCheckpoint,
	checkpointLoaded bool,
) error {
	if effectiveManagementPolicy(application.Spec.ManagementPolicy) == v1alpha1.ManagementPolicyObserveOnly {
		return nil
	}
	isProxy := application.Spec.Type == v1alpha1.AccessApplicationTypeProxyEndpoint
	signingKey, ownerTags, _, err := r.accessOwnerTags(ctx, application, ownerTag)
	if err != nil {
		return err
	}
	includeUnownedStatus := false

	if isProxy {
		if !checkpointLoaded {
			var err error
			checkpoint, err = r.proxyEndpointCheckpoint(ctx, application)
			if err != nil {
				return err
			}
		}
		if checkpoint != nil && checkpoint.authenticated {
			if checkpoint.AccountID != "" && accountID != "" && checkpoint.AccountID != accountID {
				return proxyEndpointAccountConflict(*checkpoint, accountID)
			}
			if checkpoint.ZoneID != scope.ZoneID {
				if err := r.checkCandidateScopeConflict(ctx, remote, checkpoint.scope(), scope, application, ownerTags, signingKey, includeUnownedStatus, false, "checkpoint zone"); err != nil {
					return err
				}
			}
		}
	}

	attempt, verifiedAttempt, err := r.parseVerifiedRemoteAttempt(ctx, application, accountID)
	if err != nil {
		return err
	}
	if verifiedAttempt && attempt.PendingZoneID != nil && *attempt.PendingZoneID != scope.ZoneID {
		pendingScope := flarecloudflare.AccessScope{ZoneID: *attempt.PendingZoneID}
		if err := r.checkCandidateScopeConflict(ctx, remote, pendingScope, scope, application, ownerTags, signingKey, false, true, "pending zone"); err != nil {
			return err
		}
	}

	if accessApplicationZoneRecorded(application) {
		if application.Status.ZoneID != scope.ZoneID {
			recorded := flarecloudflare.AccessScope{ZoneID: application.Status.ZoneID}
			if err := r.checkCandidateScopeConflict(ctx, remote, recorded, scope, application, ownerTags, signingKey, includeUnownedStatus, false, "recorded zone"); err != nil {
				return err
			}
		}
		if verifiedAttempt && attempt.ZoneID != nil && *attempt.ZoneID != scope.ZoneID && *attempt.ZoneID != application.Status.ZoneID {
			attemptScope := flarecloudflare.AccessScope{ZoneID: *attempt.ZoneID}
			if err := r.checkCandidateScopeConflict(ctx, remote, attemptScope, scope, application, ownerTags, signingKey, false, false, "attempted zone"); err != nil {
				return err
			}
		}
		return nil
	}

	hasTagCapableStatusRef := (!isProxy && application.Status.ApplicationID != "") || hasNonEmptyBypassID(application.Status.BypassApplications)
	if hasTagCapableStatusRef {
		// Mirror locateProxyEndpointApplication: a legacy v0.6.1 crash with
		// unrecorded zone cannot distinguish an account-scoped OOB deletion from
		// an abandoned zoned app once spec.zone is cleared to "".
		if scope.ZoneID == "" {
			return nil
		}
		acctApps, err := remote.ListAccessApplications(ctx, flarecloudflare.AccessScope{})
		if err != nil {
			return fmt.Errorf("list Access applications in account scope for legacy zone check: %w", err)
		}
		if match, found := matchRemoteInRecordedScope(application, acctApps, ownerTags, signingKey, includeUnownedStatus); found {
			return faults.New(faults.ClassOwnershipConflict, "Conflict", fmt.Sprintf("ownership conflict: Access application %q lives in zone %q, but spec.zone now resolves zone %q; restore spec.zone, or delete this AccessApplication to remove it and create a new one",
				match.ID, "", scope.ZoneID))
		}
		zoneApps, err := remote.ListAccessApplications(ctx, scope)
		if err != nil {
			return fmt.Errorf("list Access applications in zone %q for legacy zone check: %w", scope.ZoneID, err)
		}
		if _, found := matchRemoteInRecordedScope(application, zoneApps, ownerTags, signingKey, true); found {
			return nil
		}
		return faults.New(faults.ClassOwnershipConflict, "Conflict", fmt.Sprintf("ownership conflict: AccessApplication status identifies Access applications without recording their zone, and they are in neither zone %q nor the account scope; restore spec.zone to the zone they were created in",
			scope.ZoneID))
	}

	if verifiedAttempt && attempt.ZoneID != nil && *attempt.ZoneID != scope.ZoneID {
		attemptScope := flarecloudflare.AccessScope{ZoneID: *attempt.ZoneID}
		if err := r.checkCandidateScopeConflict(ctx, remote, attemptScope, scope, application, ownerTags, signingKey, false, true, "attempted zone"); err != nil {
			return err
		}
	}
	return nil
}

const (
	accessApplicationProxyIdentityKey  = "identity.json"
	accessApplicationProxySignatureKey = "identity.sig"
	// accessApplicationProxySignatureDomain separates checkpoint signatures
	// from every other use of the cluster ownership key.
	accessApplicationProxySignatureDomain = "flareway.bhyoo.com/access-proxy-checkpoint/v1"
)

// accessApplicationProxyCheckpoint is the controller's durable record of the
// Access application a ProxyEndpoint AccessApplication owns. ProxyEndpoint
// applications cannot carry owner tags, so this record is the ownership proof.
// It names the Cloudflare account and zone the application lives in, so the
// controller checks absence and deletes there, not in the current scope.
//
// The Secret sits in the tenant namespace, so its contents prove nothing by
// themselves. A checkpoint is authenticated only when identity.sig is an HMAC,
// under the cluster ownership key, of the object UID and the exact
// identity.json bytes. An unsigned (pre-signing) or unverifiable checkpoint
// keeps the earlier rules: it is trusted only where the controller-written
// status agrees with it.
type accessApplicationProxyCheckpoint struct {
	ApplicationID string                                         `json:"applicationId,omitempty"`
	AccountID     string                                         `json:"accountId,omitempty"`
	ZoneID        string                                         `json:"zoneId,omitempty"`
	Type          flarecloudflare.AccessApplicationType          `json:"type"`
	Domain        string                                         `json:"domain"`
	Destinations  []flarecloudflare.AccessApplicationDestination `json:"destinations"`
	ExistingIDs   []string                                       `json:"existingIds,omitempty"`
	// PreviousID is the application status named when this checkpoint was
	// written, so a checkpoint ahead of status still agrees with it.
	PreviousID string `json:"previousId,omitempty"`
	// AttemptName is the name a pending create gives the application; only
	// an application with exactly this name can complete the intent.
	AttemptName string `json:"attemptName,omitempty"`

	// authenticated reports a verified signature. It is never serialized.
	authenticated bool
	// secret holds the Secret read by proxyEndpointCheckpoint so an
	// immediate rollback uses its authoritative UID and ResourceVersion.
	secret *corev1.Secret
}

const proxyEndpointRollbackTimeout = 10 * time.Second

type proxyEndpointIntentRollback struct {
	secret    *corev1.Secret
	priorData map[string][]byte
}

func cloneSecretData(src map[string][]byte) map[string][]byte {
	if src == nil {
		return nil
	}
	dst := make(map[string][]byte, len(src))
	for k, v := range src {
		dst[k] = bytes.Clone(v)
	}
	return dst
}

func (c accessApplicationProxyCheckpoint) scope() flarecloudflare.AccessScope {
	return flarecloudflare.AccessScope{ZoneID: c.ZoneID}
}

func proxyEndpointCheckpointName(uid types.UID) string {
	return "access-proxy-identity-" + string(uid)
}

func proxyEndpointCheckpointFromInput(id, accountID string, scope flarecloudflare.AccessScope, input flarecloudflare.AccessApplicationInput) accessApplicationProxyCheckpoint {
	return accessApplicationProxyCheckpoint{
		ApplicationID: id,
		AccountID:     accountID,
		ZoneID:        scope.ZoneID,
		Type:          input.Type,
		Domain:        input.Domain,
		Destinations:  slices.Clone(input.Destinations),
	}
}

// proxyEndpointCheckpointFromStatus rebuilds a checkpoint from the
// controller-written status, in the zone where status observed it.
func proxyEndpointCheckpointFromStatus(application *v1alpha1.AccessApplication, accountID string) accessApplicationProxyCheckpoint {
	applicationType := flarecloudflare.AccessApplicationType(application.Status.Type)
	if applicationType == "" {
		applicationType = flarecloudflare.AccessApplicationType(application.Spec.Type)
	}
	destinations := make([]flarecloudflare.AccessApplicationDestination, 0, len(application.Status.Destinations))
	for _, destination := range application.Status.Destinations {
		protocol := flarecloudflare.AccessApplicationL4Protocol("")
		if destination.L4Protocol != nil {
			protocol = flarecloudflare.AccessApplicationL4Protocol(*destination.L4Protocol)
		}
		destinations = append(destinations, flarecloudflare.AccessApplicationDestination{
			Type:        flarecloudflare.AccessApplicationDestinationType(destination.Type),
			URI:         destination.URI,
			Hostname:    destination.Hostname,
			CIDR:        destination.CIDR,
			PortRange:   destination.PortRange,
			L4Protocol:  protocol,
			VNetID:      destination.VNetID,
			MCPServerID: destination.MCPServerID,
			WorkerID:    destination.WorkerID,
		})
	}
	return accessApplicationProxyCheckpoint{
		ApplicationID: application.Status.ApplicationID,
		AccountID:     accountID,
		ZoneID:        application.Status.ZoneID,
		Type:          applicationType,
		Domain:        application.Status.Domain,
		Destinations:  destinations,
	}
}

// proxyEndpointCheckpointSignature binds the checkpoint bytes to one object.
// The UID keeps a signed checkpoint from being replayed onto another
// AccessApplication, and the payload carries the account, zone, and ID.
func proxyEndpointCheckpointSignature(key []byte, uid types.UID, payload []byte) []byte {
	mac := hmac.New(sha256.New, key)
	message := make([]byte, 0, len(accessApplicationProxySignatureDomain)+len(uid)+len(payload)+2)
	message = append(message, accessApplicationProxySignatureDomain...)
	message = append(message, 0)
	message = append(message, uid...)
	message = append(message, 0)
	message = append(message, payload...)
	_, _ = mac.Write(message)
	return hex.AppendEncode(nil, mac.Sum(nil))
}

func proxyEndpointCheckpointMatchesInput(checkpoint accessApplicationProxyCheckpoint, input flarecloudflare.AccessApplicationInput) bool {
	return checkpoint.Type == input.Type &&
		checkpoint.Domain == input.Domain &&
		slices.Equal(checkpoint.Destinations, input.Destinations)
}

func proxyEndpointCheckpointsSameIdentity(left, right accessApplicationProxyCheckpoint) bool {
	return left.Type == right.Type &&
		left.Domain == right.Domain &&
		slices.Equal(left.Destinations, right.Destinations)
}

func proxyEndpointCheckpointMatchesApplication(checkpoint accessApplicationProxyCheckpoint, application flarecloudflare.AccessApplication) bool {
	// ProxyEndpoint destinations are a controller-side identity component but are
	// not part of Cloudflare's wire shape. The pre-create ID baseline distinguishes
	// an exact type/domain response from every object that existed before the intent.
	return checkpoint.Type == application.Type && checkpoint.Domain == application.Domain
}

func proxyEndpointAccountConflict(checkpoint accessApplicationProxyCheckpoint, accountID string) error {
	return faults.New(faults.ClassAccountMismatch, "Pending", fmt.Sprintf("ownership conflict: ProxyEndpoint checkpoint binds Access application %q in Cloudflare account %q, not account %q; restore accountRef to manage or delete it",
		checkpoint.ApplicationID, checkpoint.AccountID, accountID))
}

// proxyEndpointAttemptName is the name a create attempt gives the Cloudflare
// application. ProxyEndpoint applications cannot carry tags, so the random
// per-attempt nonce in the name is what proves that a listed application came
// from this attempt. The next write renames it to the desired name.
func proxyEndpointAttemptName(name, nonce string) string {
	return name + " [" + nonce + "]"
}

// prepareProxyEndpointCreateIntent records the pre-create ID baseline and the
// attempt name before a create. It replaces the checkpoint that bound
// replacedID ("" when none was bound) in one write, so a failure leaves the
// old record to retry from.
func (r *AccessApplicationReconciler) prepareProxyEndpointCreateIntent(
	ctx context.Context,
	remote AccessApplicationCloudflareClient,
	accountID string,
	scope flarecloudflare.AccessScope,
	application *v1alpha1.AccessApplication,
	input flarecloudflare.AccessApplicationInput,
	replacedID string,
	priorSecret *corev1.Secret,
) (accessApplicationProxyCheckpoint, proxyEndpointIntentRollback, error) {
	applications, err := remote.ListAccessApplications(ctx, scope)
	if err != nil {
		return accessApplicationProxyCheckpoint{}, proxyEndpointIntentRollback{}, fmt.Errorf("list Access applications before ProxyEndpoint create: %w", err)
	}
	existingIDs := make([]string, 0, len(applications))
	for _, existing := range applications {
		if existing.ID != "" {
			existingIDs = append(existingIDs, existing.ID)
		}
	}
	slices.Sort(existingIDs)
	existingIDs = slices.Compact(existingIDs)
	nonce := make([]byte, 8)
	if _, err := rand.Read(nonce); err != nil {
		return accessApplicationProxyCheckpoint{}, proxyEndpointIntentRollback{}, fmt.Errorf("generate ProxyEndpoint create nonce: %w", err)
	}
	intent := proxyEndpointCheckpointFromInput("", accountID, scope, input)
	intent.ExistingIDs = existingIDs
	intent.AttemptName = proxyEndpointAttemptName(input.Name, hex.EncodeToString(nonce))
	written, priorData, err := r.replaceProxyEndpointCheckpointState(ctx, application, replacedID, priorSecret, intent)
	if err != nil {
		return accessApplicationProxyCheckpoint{}, proxyEndpointIntentRollback{}, err
	}
	return intent, proxyEndpointIntentRollback{secret: written, priorData: priorData}, nil
}

// findProxyEndpointIntentCandidate returns the application a pending create
// attempt produced: the exact attempt name, type, and domain, and absent from
// the pre-create baseline.
func findProxyEndpointIntentCandidate(
	checkpoint accessApplicationProxyCheckpoint,
	applications []flarecloudflare.AccessApplication,
) (flarecloudflare.AccessApplication, bool, error) {
	if checkpoint.AttemptName == "" {
		return flarecloudflare.AccessApplication{}, false, errors.New("ownership conflict: pending ProxyEndpoint create intent records no attempt name")
	}
	existing := make(map[string]struct{}, len(checkpoint.ExistingIDs))
	for _, id := range checkpoint.ExistingIDs {
		existing[id] = struct{}{}
	}
	var found flarecloudflare.AccessApplication
	for _, candidate := range applications {
		if _, wasPresent := existing[candidate.ID]; wasPresent ||
			candidate.Name != checkpoint.AttemptName ||
			!proxyEndpointCheckpointMatchesApplication(checkpoint, candidate) {
			continue
		}
		if found.ID != "" && found.ID != candidate.ID {
			return flarecloudflare.AccessApplication{}, false, errors.New("multiple Access applications match the pending ProxyEndpoint create intent")
		}
		found = candidate
	}
	return found, found.ID != "", nil
}

func (r *AccessApplicationReconciler) recoverProxyEndpointCreateIntent(
	ctx context.Context,
	remote AccessApplicationCloudflareClient,
	accountID string,
	scope flarecloudflare.AccessScope,
	application *v1alpha1.AccessApplication,
	input flarecloudflare.AccessApplicationInput,
	intent accessApplicationProxyCheckpoint,
) (flarecloudflare.AccessApplication, error) {
	applications, err := remote.ListAccessApplications(ctx, scope)
	if err != nil {
		return flarecloudflare.AccessApplication{}, fmt.Errorf("list Access applications for ProxyEndpoint create recovery: %w", err)
	}
	recovered, found, err := findProxyEndpointIntentCandidate(intent, applications)
	if err != nil {
		return flarecloudflare.AccessApplication{}, err
	}
	if !found {
		// Preserve the existing intent on a same-scope retry: an earlier POST
		// may have committed remotely after ListAccessApplications ran.
		return r.createCheckpointedProxyEndpoint(ctx, remote, accountID, scope, application, input, intent.AttemptName, proxyEndpointIntentRollback{})
	}
	completed := proxyEndpointCheckpointFromInput(recovered.ID, accountID, scope, input)
	if err := r.persistProxyEndpointCheckpoint(ctx, application, completed); err != nil {
		return flarecloudflare.AccessApplication{}, err
	}
	completed.authenticated = true
	return r.updateCheckpointedProxyEndpoint(ctx, remote, accountID, scope, application, recovered, input, completed)
}

// legacyProxyEndpointBinding applies the pre-signing rule to an unsigned or
// unverifiable checkpoint: anyone who can write Secrets in the namespace can
// write one, so it is trusted only where the controller-written status names
// the same completed application. The returned checkpoint names the zone
// status observed it in, ready to be signed.
func legacyProxyEndpointBinding(
	application *v1alpha1.AccessApplication,
	checkpoint accessApplicationProxyCheckpoint,
	accountID string,
) (accessApplicationProxyCheckpoint, error) {
	status := application.Status.ApplicationID
	if checkpoint.ApplicationID == "" || status != checkpoint.ApplicationID {
		return accessApplicationProxyCheckpoint{}, fmt.Errorf("ownership conflict: unsigned ProxyEndpoint checkpoint identifies Access application %q, but status identifies %q; delete Secret %s to start over",
			checkpoint.ApplicationID, status, proxyEndpointCheckpointName(application.UID))
	}
	checkpoint.AccountID = accountID
	checkpoint.ZoneID = application.Status.ZoneID
	checkpoint.ExistingIDs = nil
	return checkpoint, nil
}

// proxyEndpointCheckpointAnchored ties a signed checkpoint to the
// controller-written status, so replaying an older signed version of the
// Secret is refused. A checkpoint may run ahead of status by one replacement:
// it binds the application status names, or the one that replaced it.
func proxyEndpointCheckpointAnchored(application *v1alpha1.AccessApplication, checkpoint accessApplicationProxyCheckpoint) error {
	status := application.Status.ApplicationID
	if status == "" || status == checkpoint.ApplicationID || status == checkpoint.PreviousID {
		return nil
	}
	return fmt.Errorf("ownership conflict: ProxyEndpoint status identifies Access application %q, but its checkpoint binds %q replacing %q",
		status, checkpoint.ApplicationID, checkpoint.PreviousID)
}

func (r *AccessApplicationReconciler) reconcileProxyEndpointApplication(
	ctx context.Context,
	remote AccessApplicationCloudflareClient,
	accountID string,
	scope flarecloudflare.AccessScope,
	application *v1alpha1.AccessApplication,
	input flarecloudflare.AccessApplicationInput,
) (flarecloudflare.AccessApplication, error) {
	return r.reconcileProxyEndpointApplicationWithDrift(ctx, remote, accountID, scope, application, input, "")
}

func (r *AccessApplicationReconciler) reconcileProxyEndpointApplicationWithDrift(
	ctx context.Context,
	remote AccessApplicationCloudflareClient,
	accountID string,
	scope flarecloudflare.AccessScope,
	application *v1alpha1.AccessApplication,
	input flarecloudflare.AccessApplicationInput,
	desiredHash string,
) (flarecloudflare.AccessApplication, error) {
	checkpoint, err := r.proxyEndpointCheckpoint(ctx, application)
	if err != nil {
		return flarecloudflare.AccessApplication{}, err
	}
	if checkpoint != nil && checkpoint.authenticated && checkpoint.AccountID != accountID {
		return flarecloudflare.AccessApplication{}, proxyEndpointAccountConflict(*checkpoint, accountID)
	}
	if checkpoint != nil && checkpoint.authenticated {
		if err := proxyEndpointCheckpointAnchored(application, *checkpoint); err != nil {
			return flarecloudflare.AccessApplication{}, err
		}
	}
	var (
		hadSecret          bool
		replacedID         string
		priorSecret        *corev1.Secret
		priorAuthenticated bool
	)
	if checkpoint != nil && !checkpoint.authenticated {
		trusted, err := legacyProxyEndpointBinding(application, *checkpoint, accountID)
		if err != nil {
			return flarecloudflare.AccessApplication{}, err
		}
		zone, _, found, err := locateProxyEndpointApplication(ctx, remote, application, scope, application.Spec.Adoption.Mode == v1alpha1.AdoptionModeAdoptByID)
		if err != nil {
			return flarecloudflare.AccessApplication{}, err
		}
		trusted.ZoneID = zone
		if found || application.Spec.Adoption.Mode != v1alpha1.AdoptionModeAdoptByID {
			written, err := r.persistProxyEndpointCheckpointState(ctx, application, trusted)
			if err != nil {
				return flarecloudflare.AccessApplication{}, err
			}
			trusted.authenticated = true
			trusted.secret = written
			checkpoint = &trusted
		} else {
			hadSecret = true
			replacedID = trusted.ApplicationID
			priorSecret = checkpoint.secret
			checkpoint = nil
		}
	}
	if application.Spec.Adoption.Mode == v1alpha1.AdoptionModeAdoptByID {
		if application.Spec.ExternalRef == nil {
			return flarecloudflare.AccessApplication{}, errors.New("adoption mode AdoptById for AccessApplication requires externalRef")
		}
		id := application.Spec.ExternalRef.ApplicationID
		if checkpoint != nil && checkpoint.ApplicationID == "" {
			bound := checkpoint.scope()
			applications, err := remote.ListAccessApplications(ctx, bound)
			if err != nil {
				return flarecloudflare.AccessApplication{}, fmt.Errorf("list Access applications for ProxyEndpoint create recovery: %w", err)
			}
			recovered, found, err := findProxyEndpointIntentCandidate(*checkpoint, applications)
			if err != nil {
				return flarecloudflare.AccessApplication{}, err
			}
			if found {
				completed := *checkpoint
				completed.ApplicationID = recovered.ID
				completed.ExistingIDs = nil
				completed.AttemptName = ""
				written, err := r.persistProxyEndpointCheckpointState(ctx, application, completed)
				if err != nil {
					return flarecloudflare.AccessApplication{}, err
				}
				completed.authenticated = true
				completed.secret = written
				checkpoint = &completed
			} else {
				hadSecret = true
				replacedID = ""
				priorSecret = checkpoint.secret
				priorAuthenticated = checkpoint.authenticated
				checkpoint = nil
			}
		}
		if checkpoint != nil {
			if checkpoint.ApplicationID != id {
				return flarecloudflare.AccessApplication{}, faults.New(faults.ClassOwnershipConflict, "Conflict", fmt.Sprintf("ownership conflict: ProxyEndpoint checkpoint identifies Access application %q, not adopted application %q", checkpoint.ApplicationID, id))
			}
			if bound := checkpoint.scope(); bound != scope {
				observedBound, err := remote.GetAccessApplication(ctx, bound, id)
				if err == nil {
					if err := verifyProxyEndpointType(observedBound, id); err != nil {
						return flarecloudflare.AccessApplication{}, err
					}
					return flarecloudflare.AccessApplication{}, faults.New(faults.ClassOwnershipConflict, "Conflict", fmt.Sprintf("ownership conflict: ProxyEndpoint Access application %q lives in zone %q, but spec.zone now resolves zone %q; restore spec.zone, or delete this AccessApplication to remove it and create a new one",
						checkpoint.ApplicationID, bound.ZoneID, scope.ZoneID))
				}
				if !isRemoteNotFound(err) {
					return flarecloudflare.AccessApplication{}, err
				}
				hadSecret = true
				replacedID = id
				priorSecret = checkpoint.secret
				priorAuthenticated = checkpoint.authenticated
				checkpoint = nil
			}
		}
		observed, err := remote.GetAccessApplication(ctx, scope, id)
		if err != nil {
			if isRemoteNotFound(err) {
				return flarecloudflare.AccessApplication{}, newAccessApplicationTargetNotFoundFault(application, err)
			}
			return flarecloudflare.AccessApplication{}, err
		}
		managedRecovery := checkpoint != nil && checkpoint.ApplicationID == id
		if !managedRecovery {
			if err := verifyAccessApplicationExpectation(observed, application.Spec.Adoption.Expect); err != nil {
				return flarecloudflare.AccessApplication{}, err
			}
		}
		if err := verifyProxyEndpointType(observed, id); err != nil {
			return flarecloudflare.AccessApplication{}, err
		}
		if checkpoint == nil {
			candidate := proxyEndpointCheckpointFromInput(id, accountID, scope, input)
			var written *corev1.Secret
			switch {
			case hadSecret && priorAuthenticated:
				written, _, err = r.replaceProxyEndpointCheckpointState(ctx, application, replacedID, priorSecret, candidate)
			case hadSecret:
				written, err = r.replaceUnsignedProxyEndpointCheckpointState(ctx, application, replacedID, priorSecret, candidate)
			default:
				written, err = r.persistProxyEndpointCheckpointState(ctx, application, candidate)
			}
			if err != nil {
				return flarecloudflare.AccessApplication{}, err
			}
			candidate.authenticated = true
			candidate.secret = written
			checkpoint = &candidate
		}
		return r.updateCheckpointedProxyEndpoint(ctx, remote, accountID, scope, application, observed, input, *checkpoint)
	}
	if checkpoint == nil {
		if application.Status.ApplicationID == "" {
			if application.Spec.ExternalRef != nil {
				return flarecloudflare.AccessApplication{}, errors.New("managed AccessApplication externalRef requires adoption.mode AdoptById")
			}
			return r.replaceProxyEndpoint(ctx, remote, accountID, scope, application, input, "", nil)
		}
		zone, observed, found, err := locateProxyEndpointApplication(ctx, remote, application, scope, false)
		if err != nil {
			return flarecloudflare.AccessApplication{}, err
		}
		if !found {
			// No checkpoint binds anything, and the application status
			// recorded is gone from every zone it can live in, so nothing is
			// left to own: start over as a first create.
			return r.replaceProxyEndpoint(ctx, remote, accountID, scope, application, input, "", nil)
		}
		if err := verifyProxyEndpointType(observed, application.Status.ApplicationID); err != nil {
			return flarecloudflare.AccessApplication{}, err
		}
		recovered := proxyEndpointCheckpointFromStatus(application, accountID)
		if recovered.Type != flarecloudflare.AccessApplicationTypeProxyEndpoint {
			return flarecloudflare.AccessApplication{}, faults.New(faults.ClassOwnershipConflict, "Conflict", fmt.Sprintf("ownership conflict: ProxyEndpoint status records type %q", recovered.Type))
		}
		recovered.ZoneID = zone
		written, err := r.persistProxyEndpointCheckpointState(ctx, application, recovered)
		if err != nil {
			return flarecloudflare.AccessApplication{}, err
		}
		recovered.authenticated = true
		recovered.secret = written
		checkpoint = &recovered
	}
	return r.reconcileBoundProxyEndpointWithDrift(ctx, remote, accountID, scope, application, input, *checkpoint, desiredHash)
}

// locateProxyEndpointApplication finds the zone the application named by
// status.applicationId lives in. Earlier releases could record the ID before
// status.zoneId, so an empty status zone does not prove an account-scoped
// application and the current zone is checked first. When the status zone is
// known and the application is absent there, it is gone (found=false). When
// the zone was never recorded and no candidate holds it, the application may
// live in a zone Flareway cannot name, so the binding is kept as a conflict.
func locateProxyEndpointApplication(
	ctx context.Context,
	remote AccessApplicationCloudflareClient,
	application *v1alpha1.AccessApplication,
	scope flarecloudflare.AccessScope,
	failClosedOnUnknownZone bool,
) (string, flarecloudflare.AccessApplication, bool, error) {
	zones := []string{application.Status.ZoneID}
	if application.Status.ZoneID == "" && scope.ZoneID != "" {
		zones = []string{scope.ZoneID, ""}
	}
	for _, zone := range zones {
		observed, err := remote.GetAccessApplication(ctx, flarecloudflare.AccessScope{ZoneID: zone}, application.Status.ApplicationID)
		if err == nil {
			return zone, observed, true, nil
		}
		if !isRemoteNotFound(err) {
			return "", flarecloudflare.AccessApplication{}, false, fmt.Errorf("get ProxyEndpoint status Access application %s: %w", application.Status.ApplicationID, err)
		}
	}
	if len(zones) > 1 {
		return "", flarecloudflare.AccessApplication{}, false, faults.New(faults.ClassOwnershipConflict, "Conflict", fmt.Sprintf("ownership conflict: ProxyEndpoint status identifies Access application %q without recording its zone, and it is in neither zone %q nor the account scope; restore spec.zone to the zone it was created in",
			application.Status.ApplicationID, scope.ZoneID))
	}
	if failClosedOnUnknownZone && application.Status.ZoneID == "" {
		return "", flarecloudflare.AccessApplication{}, false, faults.New(faults.ClassOwnershipConflict, "Conflict", fmt.Sprintf("ownership conflict: ProxyEndpoint status identifies Access application %q without recording its zone, and it is not in the account scope; restore spec.zone to the zone it was created in",
			application.Status.ApplicationID))
	}
	return zones[0], flarecloudflare.AccessApplication{}, false, nil
}

// reconcileBoundProxyEndpoint converges an authenticated checkpoint. It reads
// the bound application in the zone the checkpoint records, so a zone change
// never mistakes "absent here" for "deleted". A bound application that is gone
// is replaced. One that still lives in a previous zone keeps its binding: a
// zone change is an ownership conflict, because removing a live application
// must follow the teardown order (block, acknowledge, revoke, delete) that
// deleting the AccessApplication runs.
func (r *AccessApplicationReconciler) reconcileBoundProxyEndpointWithDrift(
	ctx context.Context,
	remote AccessApplicationCloudflareClient,
	accountID string,
	scope flarecloudflare.AccessScope,
	application *v1alpha1.AccessApplication,
	input flarecloudflare.AccessApplicationInput,
	checkpoint accessApplicationProxyCheckpoint,
	desiredHash string,
) (flarecloudflare.AccessApplication, error) {
	bound := checkpoint.scope()
	if checkpoint.ApplicationID == "" {
		if bound == scope {
			if !proxyEndpointCheckpointMatchesInput(checkpoint, input) {
				return flarecloudflare.AccessApplication{}, faults.New(faults.ClassOwnershipConflict, "Conflict", "ownership conflict: pending ProxyEndpoint create intent does not exactly match the desired type, domain, and destinations")
			}
			return r.recoverProxyEndpointCreateIntent(ctx, remote, accountID, scope, application, input, checkpoint)
		}
		// The create intent was written for another zone; settle it there
		// before starting over in the current one.
		applications, err := remote.ListAccessApplications(ctx, bound)
		if err != nil {
			return flarecloudflare.AccessApplication{}, fmt.Errorf("list Access applications for ProxyEndpoint create recovery: %w", err)
		}
		recovered, found, err := findProxyEndpointIntentCandidate(checkpoint, applications)
		if err != nil {
			return flarecloudflare.AccessApplication{}, err
		}
		if !found {
			return r.replaceProxyEndpoint(ctx, remote, accountID, scope, application, input, "", checkpoint.secret)
		}
		completed := checkpoint
		completed.ApplicationID = recovered.ID
		completed.ExistingIDs = nil
		completed.AttemptName = ""
		written, err := r.persistProxyEndpointCheckpointState(ctx, application, completed)
		if err != nil {
			return flarecloudflare.AccessApplication{}, err
		}
		completed.authenticated = true
		completed.secret = written
		checkpoint = completed
	}
	observed, err := remote.GetAccessApplication(ctx, bound, checkpoint.ApplicationID)
	if isRemoteNotFound(err) {
		return r.replaceProxyEndpoint(ctx, remote, accountID, scope, application, input, checkpoint.ApplicationID, checkpoint.secret)
	}
	if err != nil {
		return flarecloudflare.AccessApplication{}, err
	}
	if err := verifyProxyEndpointType(observed, checkpoint.ApplicationID); err != nil {
		return flarecloudflare.AccessApplication{}, err
	}
	if bound != scope {
		return flarecloudflare.AccessApplication{}, faults.New(faults.ClassOwnershipConflict, "Conflict", fmt.Sprintf("ownership conflict: ProxyEndpoint Access application %q lives in zone %q, but spec.zone now resolves zone %q; restore spec.zone, or delete this AccessApplication to remove it and create a new one",
			checkpoint.ApplicationID, bound.ZoneID, scope.ZoneID))
	}
	return r.updateCheckpointedProxyEndpointWithDrift(ctx, remote, accountID, scope, application, observed, input, checkpoint, desiredHash)
}

// replaceProxyEndpoint writes a create intent over the checkpoint that bound
// replacedID, then creates the application. Until the intent is durable the
// old checkpoint stays, so a failed step is retried rather than forgotten.
func (r *AccessApplicationReconciler) replaceProxyEndpoint(
	ctx context.Context,
	remote AccessApplicationCloudflareClient,
	accountID string,
	scope flarecloudflare.AccessScope,
	application *v1alpha1.AccessApplication,
	input flarecloudflare.AccessApplicationInput,
	replacedID string,
	priorSecret *corev1.Secret,
) (flarecloudflare.AccessApplication, error) {
	intent, rollback, err := r.prepareProxyEndpointCreateIntent(ctx, remote, accountID, scope, application, input, replacedID, priorSecret)
	if err != nil {
		return flarecloudflare.AccessApplication{}, err
	}
	return r.createCheckpointedProxyEndpoint(ctx, remote, accountID, scope, application, input, intent.AttemptName, rollback)
}

// createCheckpointedProxyEndpoint creates the application under the intent's
// attempt name, completes the checkpoint, and then renames the application to
// the desired name. A failure after the create leaves either the pending
// intent (recovered by the attempt name) or the completed checkpoint (renamed
// by the next pass). When CreateAccessApplication fails with ErrRateLimitWait,
// CreateAccessApplication's single-attempt guarantee proves zero HTTP requests
// reached Cloudflare, so rollback deletes a new intent or restores the prior
// signed checkpoint without touching Cloudflare.
func (r *AccessApplicationReconciler) createCheckpointedProxyEndpoint(
	ctx context.Context,
	remote AccessApplicationCloudflareClient,
	accountID string,
	scope flarecloudflare.AccessScope,
	application *v1alpha1.AccessApplication,
	input flarecloudflare.AccessApplicationInput,
	attemptName string,
	rollback proxyEndpointIntentRollback,
) (flarecloudflare.AccessApplication, error) {
	attempt := input
	attempt.Name = attemptName
	created, err := remote.CreateAccessApplication(ctx, scope, attempt)
	if err != nil {
		if errors.Is(err, flarecloudflare.ErrRateLimitWait) {
			if rbErr := r.rollbackProxyEndpointCreateIntent(ctx, rollback); rbErr != nil {
				return flarecloudflare.AccessApplication{}, errors.Join(err, rbErr)
			}
		}
		return flarecloudflare.AccessApplication{}, err
	}
	if created.Application.ID == "" {
		return flarecloudflare.AccessApplication{}, errors.New("created ProxyEndpoint Access application has no ID")
	}
	if err := verifyProxyEndpointType(created.Application, created.Application.ID); err != nil {
		return flarecloudflare.AccessApplication{}, err
	}
	checkpoint := proxyEndpointCheckpointFromInput(created.Application.ID, accountID, scope, input)
	if err := r.persistProxyEndpointCheckpoint(ctx, application, checkpoint); err != nil {
		return flarecloudflare.AccessApplication{}, err
	}
	checkpoint.authenticated = true
	return r.updateCheckpointedProxyEndpoint(ctx, remote, accountID, scope, application, created.Application, input, checkpoint)
}

func (r *AccessApplicationReconciler) updateCheckpointedProxyEndpoint(
	ctx context.Context,
	remote AccessApplicationCloudflareClient,
	accountID string,
	scope flarecloudflare.AccessScope,
	application *v1alpha1.AccessApplication,
	observed flarecloudflare.AccessApplication,
	input flarecloudflare.AccessApplicationInput,
	checkpoint accessApplicationProxyCheckpoint,
) (flarecloudflare.AccessApplication, error) {
	return r.updateCheckpointedProxyEndpointWithDrift(ctx, remote, accountID, scope, application, observed, input, checkpoint, "")
}

func (r *AccessApplicationReconciler) updateCheckpointedProxyEndpointWithDrift(
	ctx context.Context,
	remote AccessApplicationCloudflareClient,
	accountID string,
	scope flarecloudflare.AccessScope,
	application *v1alpha1.AccessApplication,
	observed flarecloudflare.AccessApplication,
	input flarecloudflare.AccessApplicationInput,
	checkpoint accessApplicationProxyCheckpoint,
	desiredHash string,
) (flarecloudflare.AccessApplication, error) {
	if checkpoint.ApplicationID != observed.ID {
		return flarecloudflare.AccessApplication{}, faults.New(faults.ClassOwnershipConflict, "Conflict", fmt.Sprintf("ownership conflict: ProxyEndpoint checkpoint identifies Access application %q, not %q", checkpoint.ApplicationID, observed.ID))
	}
	if !checkpoint.authenticated {
		return flarecloudflare.AccessApplication{}, faults.New(faults.ClassOwnershipConflict, "Conflict", "ownership conflict: ProxyEndpoint checkpoint is not authenticated")
	}
	if checkpoint.AccountID != accountID {
		return flarecloudflare.AccessApplication{}, proxyEndpointAccountConflict(checkpoint, accountID)
	}
	if checkpoint.ZoneID != scope.ZoneID {
		return flarecloudflare.AccessApplication{}, faults.New(faults.ClassOwnershipConflict, "Conflict", fmt.Sprintf("ownership conflict: ProxyEndpoint Access application %q lives in zone %q, but spec.zone now resolves zone %q; restore spec.zone, or delete this AccessApplication to remove it and create a new one",
			checkpoint.ApplicationID, checkpoint.ZoneID, scope.ZoneID))
	}
	if accessApplicationMatchesInput(observed, input) {
		if !proxyEndpointCheckpointMatchesInput(checkpoint, input) {
			if err := r.persistProxyEndpointCheckpoint(ctx, application, proxyEndpointCheckpointFromInput(observed.ID, accountID, scope, input)); err != nil {
				return flarecloudflare.AccessApplication{}, err
			}
		}
		return observed, nil
	}
	if shouldHold, alreadyHeld, holdMessage := r.shouldHoldAccessApplicationDrift(application, accountID, desiredHash, fmt.Sprintf("Access application %s", observed.ID)); shouldHold {
		return flarecloudflare.AccessApplication{}, &accessApplicationDriftHeldError{alreadyHeld: alreadyHeld, message: holdMessage}
	}
	updated, err := remote.UpdateAccessApplication(ctx, scope, observed.ID, input)
	if err != nil {
		return flarecloudflare.AccessApplication{}, err
	}
	if err := verifyProxyEndpointType(updated, observed.ID); err != nil {
		return flarecloudflare.AccessApplication{}, err
	}
	if err := r.persistProxyEndpointCheckpoint(ctx, application, proxyEndpointCheckpointFromInput(updated.ID, accountID, scope, input)); err != nil {
		return flarecloudflare.AccessApplication{}, err
	}
	return updated, nil
}

func verifyProxyEndpointType(observed flarecloudflare.AccessApplication, id string) error {
	if observed.Type != flarecloudflare.AccessApplicationTypeProxyEndpoint {
		return faults.New(faults.ClassOwnershipConflict, "Conflict", fmt.Sprintf("ownership conflict: Access application %q has type %q, not ProxyEndpoint", id, observed.Type))
	}
	return nil
}

func (r *AccessApplicationReconciler) proxyEndpointCheckpoint(ctx context.Context, application *v1alpha1.AccessApplication) (*accessApplicationProxyCheckpoint, error) {
	if application.UID == "" {
		return nil, errors.New("ProxyEndpoint identity checkpoint requires a non-empty AccessApplication UID")
	}
	key := types.NamespacedName{Namespace: application.Namespace, Name: proxyEndpointCheckpointName(application.UID)}
	var secret corev1.Secret
	if err := r.Get(ctx, key, &secret); err != nil {
		if apierrors.IsNotFound(err) {
			return nil, nil
		}
		return nil, fmt.Errorf("get ProxyEndpoint identity checkpoint Secret: %w", err)
	}
	if !metav1.IsControlledBy(&secret, application) {
		return nil, fmt.Errorf("ProxyEndpoint identity checkpoint Secret %s/%s is not controlled by this AccessApplication", key.Namespace, key.Name)
	}
	if secret.Type != corev1.SecretTypeOpaque {
		return nil, fmt.Errorf("ProxyEndpoint identity checkpoint Secret %s/%s has type %q", key.Namespace, key.Name, secret.Type)
	}
	payload := secret.Data[accessApplicationProxyIdentityKey]
	var checkpoint accessApplicationProxyCheckpoint
	if err := json.Unmarshal(payload, &checkpoint); err != nil {
		return nil, fmt.Errorf("decode ProxyEndpoint identity checkpoint Secret: %w", err)
	}
	if checkpoint.Type != flarecloudflare.AccessApplicationTypeProxyEndpoint {
		return nil, errors.New("ProxyEndpoint identity checkpoint Secret contains an invalid identity")
	}
	if signature := secret.Data[accessApplicationProxySignatureKey]; len(signature) > 0 {
		signed, err := r.proxyEndpointCheckpointSigned(ctx, application.UID, payload, signature)
		if err != nil {
			return nil, err
		}
		if !signed || checkpoint.AccountID == "" {
			return nil, faults.New(faults.ClassOwnershipConflict, "Conflict", fmt.Sprintf("ownership conflict: ProxyEndpoint identity checkpoint Secret %s/%s carries a signature that does not verify; delete it to start over", key.Namespace, key.Name))
		}
		checkpoint.authenticated = true
	}
	checkpoint.secret = secret.DeepCopy()
	return &checkpoint, nil
}

// proxyEndpointCheckpointSigned verifies a checkpoint signature against the
// stored ownership key. It never creates a key: a missing or unreadable key is
// an error, so a recreated key cannot turn a signed checkpoint into an
// unsigned one and an outage cannot let cleanup skip what it owns.
func (r *AccessApplicationReconciler) proxyEndpointCheckpointSigned(ctx context.Context, uid types.UID, payload, signature []byte) (bool, error) {
	if r.Client == nil {
		return false, errors.New("verify ProxyEndpoint identity checkpoint: ownership key unavailable: no Kubernetes client")
	}
	var secret corev1.Secret
	if err := r.Get(ctx, types.NamespacedName{Namespace: r.operatorNamespace(), Name: ownership.SecretName}, &secret); err != nil {
		return false, fmt.Errorf("verify ProxyEndpoint identity checkpoint: ownership key unavailable: %w", err)
	}
	key := secret.Data[ownership.SecretKey]
	if len(key) != ownership.KeyLengthBytes {
		return false, errors.New("verify ProxyEndpoint identity checkpoint: ownership key unavailable: the key Secret carries no valid key")
	}
	return hmac.Equal(signature, proxyEndpointCheckpointSignature(key, uid, payload)), nil
}

// persistProxyEndpointCheckpoint writes a signed checkpoint. It refuses to
// change the identity of a pending intent or to repoint a completed one.
func (r *AccessApplicationReconciler) persistProxyEndpointCheckpoint(ctx context.Context, application *v1alpha1.AccessApplication, checkpoint accessApplicationProxyCheckpoint) error {
	_, err := r.persistProxyEndpointCheckpointState(ctx, application, checkpoint)
	return err
}

func (r *AccessApplicationReconciler) persistProxyEndpointCheckpointState(ctx context.Context, application *v1alpha1.AccessApplication, checkpoint accessApplicationProxyCheckpoint) (*corev1.Secret, error) {
	written, _, err := r.writeProxyEndpointCheckpointState(ctx, application, checkpoint, nil, false, false, func(current accessApplicationProxyCheckpoint) error {
		if !current.authenticated && current.ApplicationID == "" {
			return errors.New("refuse to overwrite an unsigned pending ProxyEndpoint identity checkpoint")
		}
		if current.authenticated && (current.AccountID != checkpoint.AccountID || current.ZoneID != checkpoint.ZoneID) {
			return fmt.Errorf("refuse to move signed ProxyEndpoint identity checkpoint from account %q zone %q to account %q zone %q",
				current.AccountID, current.ZoneID, checkpoint.AccountID, checkpoint.ZoneID)
		}
		if current.ApplicationID == "" && !proxyEndpointCheckpointsSameIdentity(current, checkpoint) {
			return errors.New("refuse to change the exact type, domain, or destinations of a pending ProxyEndpoint create intent")
		}
		if current.ApplicationID != "" && current.ApplicationID != checkpoint.ApplicationID {
			return fmt.Errorf("refuse to repoint ProxyEndpoint identity checkpoint from Access application %q to %q", current.ApplicationID, checkpoint.ApplicationID)
		}
		return nil
	})
	return written, err
}

func (r *AccessApplicationReconciler) replaceUnsignedProxyEndpointCheckpointState(
	ctx context.Context,
	application *v1alpha1.AccessApplication,
	replacedID string,
	priorSecret *corev1.Secret,
	checkpoint accessApplicationProxyCheckpoint,
) (*corev1.Secret, error) {
	written, _, err := r.writeProxyEndpointCheckpointState(ctx, application, checkpoint, priorSecret, true, false, func(current accessApplicationProxyCheckpoint) error {
		if current.authenticated {
			return faults.New(faults.ClassOwnershipConflict, "Conflict", fmt.Sprintf("ownership conflict: ProxyEndpoint identity checkpoint Secret %s/%s became signed before replacement", application.Namespace, proxyEndpointCheckpointName(application.UID)))
		}
		if current.ApplicationID != replacedID {
			return fmt.Errorf("refuse to replace ProxyEndpoint identity checkpoint for Access application %q: it now identifies %q", replacedID, current.ApplicationID)
		}
		return nil
	})
	return written, err
}

// replaceProxyEndpointCheckpointState overwrites the checkpoint that still
// binds replacedID ("" for a pending intent or none at all) in one write,
// requiring the stored Secret to match priorSecret (or NotFound when
// priorSecret is nil) and carry a valid signature, and returns the
// authoritative Secret plus the verbatim overwritten Secret data when replaced.
func (r *AccessApplicationReconciler) replaceProxyEndpointCheckpointState(
	ctx context.Context,
	application *v1alpha1.AccessApplication,
	replacedID string,
	priorSecret *corev1.Secret,
	checkpoint accessApplicationProxyCheckpoint,
) (*corev1.Secret, map[string][]byte, error) {
	return r.writeProxyEndpointCheckpointState(ctx, application, checkpoint, priorSecret, true, true, func(current accessApplicationProxyCheckpoint) error {
		if current.ApplicationID != replacedID {
			return fmt.Errorf("refuse to replace ProxyEndpoint identity checkpoint for Access application %q: it now identifies %q", replacedID, current.ApplicationID)
		}
		return nil
	})
}

func (r *AccessApplicationReconciler) signedProxyEndpointCheckpointData(
	ctx context.Context,
	application *v1alpha1.AccessApplication,
	checkpoint accessApplicationProxyCheckpoint,
) (map[string][]byte, []byte, error) {
	if application.UID == "" {
		return nil, nil, errors.New("ProxyEndpoint identity checkpoint requires a non-empty AccessApplication UID")
	}
	if checkpoint.Type != flarecloudflare.AccessApplicationTypeProxyEndpoint {
		return nil, nil, errors.New("refuse to persist an invalid ProxyEndpoint identity checkpoint")
	}
	if checkpoint.AccountID == "" {
		return nil, nil, errors.New("refuse to persist a ProxyEndpoint identity checkpoint without its Cloudflare account")
	}
	signingKey, err := r.accessOwnershipKey(ctx)
	if err != nil {
		return nil, nil, fmt.Errorf("refuse to persist an unsigned ProxyEndpoint identity checkpoint: ownership key unavailable: %w", err)
	}
	if len(signingKey) == 0 {
		return nil, nil, errors.New("refuse to persist an unsigned ProxyEndpoint identity checkpoint: ownership key unavailable")
	}
	checkpoint.PreviousID = ""
	if status := application.Status.ApplicationID; status != checkpoint.ApplicationID {
		checkpoint.PreviousID = status
	}
	payload, err := json.Marshal(checkpoint)
	if err != nil {
		return nil, nil, fmt.Errorf("encode ProxyEndpoint identity checkpoint: %w", err)
	}
	return map[string][]byte{
		accessApplicationProxyIdentityKey:  payload,
		accessApplicationProxySignatureKey: proxyEndpointCheckpointSignature(signingKey, application.UID, payload),
	}, signingKey, nil
}

// writeProxyEndpointCheckpointState signs and stores a checkpoint. It fails
// closed without the ownership key: an unsigned checkpoint would carry no
// proof. allow judges the stored checkpoint before it is overwritten, and the
// update is conditional on the version allow judged. When enforcePrior is set,
// the stored Secret must match priorSecret (or NotFound if nil) and verify
// under signingKey.
func (r *AccessApplicationReconciler) writeProxyEndpointCheckpointState(
	ctx context.Context,
	application *v1alpha1.AccessApplication,
	checkpoint accessApplicationProxyCheckpoint,
	priorSecret *corev1.Secret,
	enforcePrior bool,
	requirePriorSignature bool,
	allow func(current accessApplicationProxyCheckpoint) error,
) (*corev1.Secret, map[string][]byte, error) {
	data, signingKey, err := r.signedProxyEndpointCheckpointData(ctx, application, checkpoint)
	if err != nil {
		return nil, nil, err
	}
	key := types.NamespacedName{Namespace: application.Namespace, Name: proxyEndpointCheckpointName(application.UID)}
	var secret corev1.Secret
	getErr := r.Get(ctx, key, &secret)
	if apierrors.IsNotFound(getErr) {
		if enforcePrior && priorSecret != nil {
			return nil, nil, faults.New(faults.ClassOwnershipConflict, "Conflict", fmt.Sprintf("ownership conflict: ProxyEndpoint identity checkpoint Secret %s/%s disappeared before replacement", key.Namespace, key.Name))
		}
		secret = corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: key.Name, Namespace: key.Namespace}}
		if err := controllerutil.SetControllerReference(application, &secret, r.Scheme); err != nil {
			return nil, nil, fmt.Errorf("set AccessApplication owner on ProxyEndpoint identity checkpoint Secret: %w", err)
		}
		secret.Type = corev1.SecretTypeOpaque
		secret.Data = data
		if err := r.Create(ctx, &secret); err != nil {
			return nil, nil, fmt.Errorf("create ProxyEndpoint identity checkpoint Secret: %w", err)
		}
		return secret.DeepCopy(), nil, nil
	}
	if getErr != nil {
		return nil, nil, fmt.Errorf("get ProxyEndpoint identity checkpoint Secret: %w", getErr)
	}
	if enforcePrior && priorSecret == nil {
		return nil, nil, faults.New(faults.ClassOwnershipConflict, "Conflict", fmt.Sprintf("ownership conflict: ProxyEndpoint identity checkpoint Secret %s/%s appeared concurrently before create", key.Namespace, key.Name))
	}
	if secret.Type != corev1.SecretTypeOpaque {
		return nil, nil, fmt.Errorf("ProxyEndpoint identity checkpoint Secret %s/%s has type %q", key.Namespace, key.Name, secret.Type)
	}
	if !metav1.IsControlledBy(&secret, application) {
		return nil, nil, fmt.Errorf("ProxyEndpoint identity checkpoint Secret %s/%s is not controlled by this AccessApplication", key.Namespace, key.Name)
	}
	payload := secret.Data[accessApplicationProxyIdentityKey]
	var current accessApplicationProxyCheckpoint
	if err := json.Unmarshal(payload, &current); err != nil {
		return nil, nil, fmt.Errorf("decode existing ProxyEndpoint identity checkpoint Secret: %w", err)
	}
	if current.Type != flarecloudflare.AccessApplicationTypeProxyEndpoint {
		return nil, nil, errors.New("existing ProxyEndpoint identity checkpoint Secret contains an invalid identity")
	}
	var priorData map[string][]byte
	if enforcePrior {
		if secret.UID != priorSecret.UID ||
			secret.ResourceVersion != priorSecret.ResourceVersion ||
			!maps.EqualFunc(secret.Data, priorSecret.Data, bytes.Equal) {
			return nil, nil, faults.New(faults.ClassOwnershipConflict, "Conflict", fmt.Sprintf("ownership conflict: ProxyEndpoint identity checkpoint Secret %s/%s changed before replacement", key.Namespace, key.Name))
		}
		if requirePriorSignature {
			sig := secret.Data[accessApplicationProxySignatureKey]
			if current.AccountID == "" || len(sig) == 0 || !hmac.Equal(sig, proxyEndpointCheckpointSignature(signingKey, application.UID, payload)) {
				return nil, nil, faults.New(faults.ClassOwnershipConflict, "Conflict", fmt.Sprintf("ownership conflict: existing ProxyEndpoint identity checkpoint Secret %s/%s carries an unverified signature", key.Namespace, key.Name))
			}
		}
		priorData = cloneSecretData(secret.Data)
	}
	if sig := secret.Data[accessApplicationProxySignatureKey]; len(sig) > 0 {
		if !hmac.Equal(sig, proxyEndpointCheckpointSignature(signingKey, application.UID, payload)) || current.AccountID == "" {
			return nil, nil, faults.New(faults.ClassOwnershipConflict, "Conflict", fmt.Sprintf("ownership conflict: ProxyEndpoint identity checkpoint Secret %s/%s carries a signature that does not verify; delete it to start over", key.Namespace, key.Name))
		}
		current.authenticated = true
	}
	if err := allow(current); err != nil {
		return nil, nil, err
	}
	if maps.EqualFunc(secret.Data, data, bytes.Equal) {
		return secret.DeepCopy(), priorData, nil
	}
	before := secret.DeepCopy()
	secret.Data = data
	if err := r.Patch(ctx, &secret, client.MergeFromWithOptions(before, client.MergeFromWithOptimisticLock{})); err != nil {
		return nil, nil, fmt.Errorf("update ProxyEndpoint identity checkpoint Secret: %w", err)
	}
	return secret.DeepCopy(), priorData, nil
}

// rollbackProxyEndpointCreateIntent undoes a pending create intent after a
// proven-unsent ErrRateLimitWait using the authoritative Secret snapshot
// written or read before the create call, avoiding stale-cache Get races and
// restoring authenticated prior signed Secret bytes verbatim.
func (r *AccessApplicationReconciler) rollbackProxyEndpointCreateIntent(
	ctx context.Context,
	rollback proxyEndpointIntentRollback,
) error {
	if rollback.secret == nil {
		return nil
	}
	rollbackCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), proxyEndpointRollbackTimeout)
	defer cancel()
	if rollback.priorData != nil {
		before := rollback.secret.DeepCopy()
		after := before.DeepCopy()
		after.Data = cloneSecretData(rollback.priorData)
		if err := r.Patch(rollbackCtx, after, client.MergeFromWithOptions(before, client.MergeFromWithOptimisticLock{})); err != nil {
			return fmt.Errorf("restore ProxyEndpoint identity checkpoint Secret: %w", err)
		}
		return nil
	}
	target := rollback.secret.DeepCopy()
	uid, resourceVersion := target.UID, target.ResourceVersion
	if err := r.Delete(rollbackCtx, target, client.Preconditions{UID: &uid, ResourceVersion: &resourceVersion}); err != nil && !apierrors.IsNotFound(err) {
		return fmt.Errorf("delete unsent ProxyEndpoint identity checkpoint Secret: %w", err)
	}
	return nil
}

func proxyEndpointSecretDataDigest(data map[string][]byte) string {
	keys := make([]string, 0, len(data))
	for k := range data {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	h := sha256.New()
	var lenBuf [8]byte
	for _, k := range keys {
		binary.BigEndian.PutUint64(lenBuf[:], uint64(len(k)))
		_, _ = h.Write(lenBuf[:])
		_, _ = h.Write([]byte(k))
		binary.BigEndian.PutUint64(lenBuf[:], uint64(len(data[k])))
		_, _ = h.Write(lenBuf[:])
		_, _ = h.Write(data[k])
	}
	return hex.EncodeToString(h.Sum(nil))
}

func (r *AccessApplicationReconciler) deleteProxyEndpointCheckpoint(ctx context.Context, application *v1alpha1.AccessApplication) error {
	return r.deleteProxyEndpointCheckpointSecret(ctx, application, "", "", "", false)
}

func (r *AccessApplicationReconciler) deleteVerifiedProxyEndpointCheckpointSecret(ctx context.Context, application *v1alpha1.AccessApplication, verifiedSecret *corev1.Secret) error {
	if verifiedSecret == nil {
		return r.deleteProxyEndpointCheckpoint(ctx, application)
	}
	return r.deleteProxyEndpointCheckpointSecret(
		ctx,
		application,
		verifiedSecret.UID,
		verifiedSecret.ResourceVersion,
		proxyEndpointSecretDataDigest(verifiedSecret.Data),
		true,
	)
}

func (r *AccessApplicationReconciler) deleteProxyEndpointCheckpointSecret(
	ctx context.Context,
	application *v1alpha1.AccessApplication,
	expectedUID types.UID,
	expectedResourceVersion string,
	expectedDataDigest string,
	enforceVersion bool,
) error {
	if application.UID == "" {
		return errors.New("ProxyEndpoint identity checkpoint requires a non-empty AccessApplication UID")
	}
	key := types.NamespacedName{Namespace: application.Namespace, Name: proxyEndpointCheckpointName(application.UID)}
	var secret corev1.Secret
	if err := r.Get(ctx, key, &secret); err != nil {
		if apierrors.IsNotFound(err) {
			return nil
		}
		return fmt.Errorf("get ProxyEndpoint identity checkpoint Secret for deletion: %w", err)
	}
	if !metav1.IsControlledBy(&secret, application) {
		return fmt.Errorf("refuse to delete ProxyEndpoint identity checkpoint Secret %s/%s not controlled by this AccessApplication", key.Namespace, key.Name)
	}
	if enforceVersion {
		if secret.UID != expectedUID || expectedDataDigest == "" || proxyEndpointSecretDataDigest(secret.Data) != expectedDataDigest {
			return faults.New(faults.ClassOwnershipConflict, "Conflict", fmt.Sprintf("ownership conflict: ProxyEndpoint identity checkpoint Secret %s/%s changed after cleanup verification", key.Namespace, key.Name))
		}
		if secret.ResourceVersion != expectedResourceVersion {
			// Metadata-only update (same UID and data): revalidate the Secret
			// type and signature before retrying with the fresh ResourceVersion.
			if secret.Type != corev1.SecretTypeOpaque {
				return faults.New(faults.ClassOwnershipConflict, "Conflict", fmt.Sprintf("ownership conflict: ProxyEndpoint identity checkpoint Secret %s/%s changed type %q after cleanup verification", key.Namespace, key.Name, secret.Type))
			}
			if sig := secret.Data[accessApplicationProxySignatureKey]; len(sig) > 0 {
				signed, err := r.proxyEndpointCheckpointSigned(ctx, application.UID, secret.Data[accessApplicationProxyIdentityKey], sig)
				if err != nil {
					return err
				}
				if !signed {
					return faults.New(faults.ClassOwnershipConflict, "Conflict", fmt.Sprintf("ownership conflict: ProxyEndpoint identity checkpoint Secret %s/%s signature no longer verifies", key.Namespace, key.Name))
				}
			}
		}
	}
	uid, resourceVersion := secret.UID, secret.ResourceVersion
	if err := r.Delete(ctx, &secret, client.Preconditions{UID: &uid, ResourceVersion: &resourceVersion}); err != nil && !apierrors.IsNotFound(err) {
		return fmt.Errorf("delete ProxyEndpoint identity checkpoint Secret: %w", err)
	}
	return nil
}

// verifiedProxyEndpointApplicationID returns the Access application this
// object provably owns and the scope it lives in, for cleanup and token
// revocation. A signed checkpoint that agrees with status is the proof by
// itself. An unsigned one counts only where status names the same
// application; with an empty status nothing provably owned exists, so granted
// cleanup deletes nothing remote and grant-exempt cleanup reports a conflict.
func (r *AccessApplicationReconciler) verifiedProxyEndpointApplicationID(
	ctx context.Context,
	remote AccessApplicationCloudflareClient,
	accountID string,
	scope flarecloudflare.AccessScope,
	application *v1alpha1.AccessApplication,
	allowStatusFallback bool,
	cleanupCheckpoint bool,
) (string, flarecloudflare.AccessScope, error) {
	id, bound, _, err := r.verifiedProxyEndpointApplicationIDWithCheckpoint(ctx, remote, accountID, scope, application, allowStatusFallback, cleanupCheckpoint, nil, false)
	return id, bound, err
}

func (r *AccessApplicationReconciler) verifiedProxyEndpointApplicationIDWithCheckpoint(
	ctx context.Context,
	remote AccessApplicationCloudflareClient,
	accountID string,
	scope flarecloudflare.AccessScope,
	application *v1alpha1.AccessApplication,
	allowStatusFallback bool,
	cleanupCheckpoint bool,
	checkpoint *accessApplicationProxyCheckpoint,
	checkpointLoaded bool,
) (string, flarecloudflare.AccessScope, *corev1.Secret, error) {
	if !checkpointLoaded {
		var err error
		checkpoint, err = r.proxyEndpointCheckpoint(ctx, application)
		if err != nil {
			return "", scope, nil, err
		}
	}
	if checkpoint != nil && checkpoint.authenticated {
		return r.verifiedBoundProxyEndpointApplicationID(ctx, remote, accountID, application, *checkpoint, allowStatusFallback, cleanupCheckpoint)
	}
	status := application.Status.ApplicationID
	attempt, verifiedAttempt, err := r.parseVerifiedRemoteAttempt(ctx, application, accountID)
	if err != nil {
		return "", scope, nil, err
	}
	if status != "" && verifiedAttempt && attempt.ObservedProxyID == status && attempt.ManagedProxyID != status {
		return "", scope, nil, nil
	}
	fromStatus := false
	switch {
	case checkpoint == nil:
		if status == "" {
			return "", scope, nil, nil
		}
		if !allowStatusFallback {
			return "", scope, nil, faults.New(faults.ClassOwnershipConflict, "Conflict", fmt.Sprintf("ownership conflict: ProxyEndpoint Access application %q lacks a controller-owned checkpoint Secret", status))
		}
		// Status alone names the application; locate it below and write the
		// checkpoint only for the zone where it was verified.
		recovered := proxyEndpointCheckpointFromStatus(application, accountID)
		if recovered.Type != flarecloudflare.AccessApplicationTypeProxyEndpoint {
			return "", scope, nil, faults.New(faults.ClassOwnershipConflict, "Conflict", fmt.Sprintf("ownership conflict: ProxyEndpoint status records type %q", recovered.Type))
		}
		checkpoint = &recovered
		fromStatus = true
	case status == "":
		return "", scope, nil, faults.New(faults.ClassOwnershipConflict, "Conflict", fmt.Sprintf("ownership conflict: unsigned ProxyEndpoint checkpoint cannot be verified while status.applicationId is empty; delete Secret %s/%s to release it",
			application.Namespace, proxyEndpointCheckpointName(application.UID)))
	case checkpoint.ApplicationID != status:
		return "", scope, nil, faults.New(faults.ClassOwnershipConflict, "Conflict", fmt.Sprintf("ownership conflict: ProxyEndpoint status identifies Access application %q, but its unsigned checkpoint identifies %q", status, checkpoint.ApplicationID))
	}
	zone, observed, found, err := locateProxyEndpointApplication(ctx, remote, application, scope, true)
	if err != nil {
		return "", scope, nil, err
	}
	scope = flarecloudflare.AccessScope{ZoneID: zone}
	if found {
		if err := verifyProxyEndpointType(observed, checkpoint.ApplicationID); err != nil {
			return "", scope, nil, err
		}
	}
	verifiedSecret := checkpoint.secret
	if (fromStatus || !checkpoint.authenticated) && (found || !cleanupCheckpoint) {
		// Keep the binding in the zone it was verified in (live, or confirmed
		// absent while finalizing) so a retry after a failed delete or
		// finalizer patch can finish grant-exempt against the same target.
		signed := *checkpoint
		signed.AccountID = accountID
		signed.ZoneID = zone
		signed.ExistingIDs = nil
		written, err := r.persistProxyEndpointCheckpointState(ctx, application, signed)
		if err != nil {
			return "", scope, nil, err
		}
		verifiedSecret = written
	}
	if !found {
		if cleanupCheckpoint {
			if err := r.deleteVerifiedProxyEndpointCheckpointSecret(ctx, application, verifiedSecret); err != nil {
				return "", scope, nil, err
			}
			return "", scope, nil, nil
		}
		return "", scope, verifiedSecret, nil
	}
	return checkpoint.ApplicationID, scope, verifiedSecret, nil
}

// verifiedBoundProxyEndpointApplicationID resolves an authenticated
// checkpoint in the account and zone it records. Granted cleanup completes a
// pending intent whose attempt-named application exists first, so a retry
// targets the same application. Grant-exempt cleanup acts only on a completed
// binding.
func (r *AccessApplicationReconciler) verifiedBoundProxyEndpointApplicationID(
	ctx context.Context,
	remote AccessApplicationCloudflareClient,
	accountID string,
	application *v1alpha1.AccessApplication,
	checkpoint accessApplicationProxyCheckpoint,
	granted bool,
	cleanupCheckpoint bool,
) (string, flarecloudflare.AccessScope, *corev1.Secret, error) {
	bound := checkpoint.scope()
	if checkpoint.AccountID != accountID {
		return "", bound, checkpoint.secret, proxyEndpointAccountConflict(checkpoint, accountID)
	}
	if err := proxyEndpointCheckpointAnchored(application, checkpoint); err != nil {
		return "", bound, checkpoint.secret, err
	}
	if checkpoint.ApplicationID == "" && !granted {
		return "", bound, checkpoint.secret, faults.New(faults.ClassOwnershipConflict, "Conflict", fmt.Sprintf("ownership conflict: ProxyEndpoint Access application %q has only a pending create intent, which grant-exempt cleanup does not act on", application.Name))
	}
	if checkpoint.ApplicationID == "" {
		applications, err := remote.ListAccessApplications(ctx, bound)
		if err != nil {
			return "", bound, checkpoint.secret, fmt.Errorf("list Access applications for pending ProxyEndpoint deletion: %w", err)
		}
		recovered, found, err := findProxyEndpointIntentCandidate(checkpoint, applications)
		if err != nil {
			return "", bound, checkpoint.secret, err
		}
		if !found {
			if cleanupCheckpoint {
				if err := r.deleteVerifiedProxyEndpointCheckpointSecret(ctx, application, checkpoint.secret); err != nil {
					return "", bound, nil, err
				}
				return "", bound, nil, nil
			}
			return "", bound, checkpoint.secret, nil
		}
		completed := checkpoint
		completed.ApplicationID = recovered.ID
		completed.ExistingIDs = nil
		completed.AttemptName = ""
		written, err := r.persistProxyEndpointCheckpointState(ctx, application, completed)
		if err != nil {
			return "", bound, checkpoint.secret, err
		}
		completed.secret = written
		checkpoint = completed
	}
	observed, err := remote.GetAccessApplication(ctx, bound, checkpoint.ApplicationID)
	if isRemoteNotFound(err) {
		if cleanupCheckpoint {
			if err := r.deleteVerifiedProxyEndpointCheckpointSecret(ctx, application, checkpoint.secret); err != nil {
				return "", bound, nil, err
			}
			return "", bound, nil, nil
		}
		return "", bound, checkpoint.secret, nil
	}
	if err != nil {
		return "", bound, checkpoint.secret, fmt.Errorf("get ProxyEndpoint Access application %s for deletion: %w", checkpoint.ApplicationID, err)
	}
	if err := verifyProxyEndpointType(observed, checkpoint.ApplicationID); err != nil {
		return "", bound, checkpoint.secret, err
	}
	return checkpoint.ApplicationID, bound, checkpoint.secret, nil
}

// revokeProxyEndpointCheckpointTokens revokes the sessions of the application
// a signed checkpoint binds, in the zone it records: the completed binding,
// or the attempt-named application a pending create already produced. A
// checkpoint ahead of status names a successor that status-based revocation
// would miss.
func (r *AccessApplicationReconciler) revokeProxyEndpointCheckpointTokens(
	ctx context.Context,
	remote AccessApplicationCloudflareClient,
	accountID string,
	application *v1alpha1.AccessApplication,
) error {
	checkpoint, err := r.proxyEndpointCheckpoint(ctx, application)
	if err != nil {
		return err
	}
	if checkpoint == nil || !checkpoint.authenticated {
		return nil
	}
	return r.revokeAuthenticatedProxyEndpointCheckpointTokens(ctx, remote, accountID, application, *checkpoint)
}

func (r *AccessApplicationReconciler) revokeAuthenticatedProxyEndpointCheckpointTokens(
	ctx context.Context,
	remote AccessApplicationCloudflareClient,
	accountID string,
	application *v1alpha1.AccessApplication,
	checkpoint accessApplicationProxyCheckpoint,
) error {
	if !checkpoint.authenticated {
		return nil
	}
	if checkpoint.AccountID != accountID {
		return proxyEndpointAccountConflict(checkpoint, accountID)
	}
	if err := proxyEndpointCheckpointAnchored(application, checkpoint); err != nil {
		return err
	}
	id := checkpoint.ApplicationID
	if id == "" {
		applications, err := remote.ListAccessApplications(ctx, checkpoint.scope())
		if err != nil {
			return fmt.Errorf("list Access applications for pending ProxyEndpoint revocation: %w", err)
		}
		recovered, found, err := findProxyEndpointIntentCandidate(checkpoint, applications)
		if err != nil || !found {
			return err
		}
		id = recovered.ID
	}
	if err := remote.RevokeAccessApplicationTokens(ctx, checkpoint.scope(), id); err != nil && !isRemoteNotFound(err) {
		return fmt.Errorf("revoke Access application %s tokens: %w", id, err)
	}
	return nil
}

// accessApplicationScopeForCleanup resolves the cleanup/revocation scope for
// an AccessApplication. When a ProxyEndpoint carries an authenticated
// checkpoint Secret, its recorded account and zone take precedence over
// status.ZoneID and spec.zone so an empty status zone or unverified spec.zone
// never blocks cleanup or redirects it to the wrong zone.
func (r *AccessApplicationReconciler) accessApplicationScopeForCleanup(
	ctx context.Context,
	application *v1alpha1.AccessApplication,
	account *v1alpha1.CloudflareAccount,
) (flarecloudflare.AccessScope, *accessApplicationProxyCheckpoint, error) {
	return r.accessApplicationScopeForCleanupWithCheckpoint(ctx, application, account, nil, false)
}

func (r *AccessApplicationReconciler) accessApplicationScopeForCleanupWithCheckpoint(
	ctx context.Context,
	application *v1alpha1.AccessApplication,
	account *v1alpha1.CloudflareAccount,
	checkpoint *accessApplicationProxyCheckpoint,
	checkpointLoaded bool,
) (flarecloudflare.AccessScope, *accessApplicationProxyCheckpoint, error) {
	if application.Spec.Type == v1alpha1.AccessApplicationTypeProxyEndpoint {
		if !checkpointLoaded {
			var err error
			checkpoint, err = r.proxyEndpointCheckpoint(ctx, application)
			if err != nil {
				return flarecloudflare.AccessScope{}, nil, err
			}
		}
		if checkpoint != nil && checkpoint.authenticated {
			if checkpoint.AccountID != account.Spec.AccountID {
				return checkpoint.scope(), checkpoint, proxyEndpointAccountConflict(*checkpoint, account.Spec.AccountID)
			}
			if err := proxyEndpointCheckpointAnchored(application, *checkpoint); err != nil {
				return checkpoint.scope(), checkpoint, err
			}
			return checkpoint.scope(), checkpoint, nil
		}
		scope, err := r.accessApplicationScopeForDeletion(ctx, account, application)
		return scope, checkpoint, err
	}
	scope, err := r.accessApplicationScopeForDeletion(ctx, account, application)
	return scope, nil, err
}

func proxyEndpointBypassScopes(parentScope flarecloudflare.AccessScope, application *v1alpha1.AccessApplication) []flarecloudflare.AccessScope {
	if application.Status.ZoneID != "" && application.Status.ZoneID != parentScope.ZoneID {
		return []flarecloudflare.AccessScope{parentScope, {ZoneID: application.Status.ZoneID}}
	}
	if parentScope.ZoneID != "" && application.Status.ZoneID == "" &&
		(len(application.Status.BypassApplications) > 0 || len(application.Spec.Bypass.Children) > 0 || strings.TrimSpace(application.Spec.Zone) == "") {
		return []flarecloudflare.AccessScope{parentScope, {}}
	}
	return []flarecloudflare.AccessScope{parentScope}
}

// revokeProxyEndpointTokensWithCheckpoint revokes tokens for a ProxyEndpoint parent
// application in its proven zone (authenticated checkpoint or located legacy
// status binding) and returns that effective parent scope so bypass children
// are handled separately without touching spec.zone on 404. When
// checkpointLoaded is true, it reuses the already-validated checkpoint instead
// of rereading the Secret.
func (r *AccessApplicationReconciler) revokeProxyEndpointTokensWithCheckpoint(
	ctx context.Context,
	remote AccessApplicationCloudflareClient,
	accountID string,
	scope flarecloudflare.AccessScope,
	application *v1alpha1.AccessApplication,
	checkpoint *accessApplicationProxyCheckpoint,
	checkpointLoaded bool,
) (flarecloudflare.AccessScope, error) {
	if !checkpointLoaded {
		var err error
		checkpoint, err = r.proxyEndpointCheckpoint(ctx, application)
		if err != nil {
			return scope, err
		}
	}
	if checkpoint != nil && checkpoint.authenticated {
		if err := r.revokeAuthenticatedProxyEndpointCheckpointTokens(ctx, remote, accountID, application, *checkpoint); err != nil {
			return checkpoint.scope(), err
		}
		return checkpoint.scope(), nil
	}
	status := application.Status.ApplicationID
	attempt, verifiedAttempt, err := r.parseVerifiedRemoteAttempt(ctx, application, accountID)
	if err != nil {
		return scope, err
	}
	if status != "" && verifiedAttempt && attempt.ObservedProxyID == status && attempt.ManagedProxyID != status {
		return scope, nil
	}
	if checkpoint != nil {
		if _, err := legacyProxyEndpointBinding(application, *checkpoint, accountID); err != nil {
			return scope, err
		}
	}
	if status == "" {
		return scope, nil
	}
	if application.Status.Type != "" && application.Status.Type != v1alpha1.AccessApplicationTypeProxyEndpoint {
		return scope, faults.New(faults.ClassOwnershipConflict, "Conflict", fmt.Sprintf("ownership conflict: ProxyEndpoint status records type %q", application.Status.Type))
	}
	zone, observed, found, err := locateProxyEndpointApplication(ctx, remote, application, scope, true)
	if err != nil {
		return scope, err
	}
	locatedScope := flarecloudflare.AccessScope{ZoneID: zone}
	if !found {
		return locatedScope, nil
	}
	if err := verifyProxyEndpointType(observed, application.Status.ApplicationID); err != nil {
		return locatedScope, err
	}
	if err := remote.RevokeAccessApplicationTokens(ctx, locatedScope, application.Status.ApplicationID); err != nil && !isRemoteNotFound(err) {
		return locatedScope, fmt.Errorf("revoke Access application %s tokens: %w", application.Status.ApplicationID, err)
	}
	return locatedScope, nil
}

func (r *AccessApplicationReconciler) deleteManagedProxyEndpointApplication(
	ctx context.Context,
	remote AccessApplicationCloudflareClient,
	accountID string,
	scope flarecloudflare.AccessScope,
	application *v1alpha1.AccessApplication,
) error {
	return r.deleteManagedProxyEndpointApplicationWithFallback(ctx, remote, accountID, scope, application, true)
}

func (r *AccessApplicationReconciler) deleteManagedProxyEndpointApplicationWithFallback(
	ctx context.Context,
	remote AccessApplicationCloudflareClient,
	accountID string,
	scope flarecloudflare.AccessScope,
	application *v1alpha1.AccessApplication,
	allowStatusFallback bool,
) error {
	_, err := r.deleteManagedProxyEndpointApplicationWithCheckpoint(ctx, remote, accountID, scope, application, allowStatusFallback, application.DeletionTimestamp.IsZero(), nil, false)
	return err
}

func (r *AccessApplicationReconciler) deleteManagedProxyEndpointApplicationWithCheckpoint(
	ctx context.Context,
	remote AccessApplicationCloudflareClient,
	accountID string,
	scope flarecloudflare.AccessScope,
	application *v1alpha1.AccessApplication,
	allowStatusFallback bool,
	deleteCheckpoint bool,
	checkpoint *accessApplicationProxyCheckpoint,
	checkpointLoaded bool,
) (*corev1.Secret, error) {
	id, bound, verifiedSecret, err := r.verifiedProxyEndpointApplicationIDWithCheckpoint(ctx, remote, accountID, scope, application, allowStatusFallback, deleteCheckpoint, checkpoint, checkpointLoaded)
	if err != nil || id == "" {
		return verifiedSecret, err
	}
	if err := remote.DeleteAccessApplication(ctx, bound, id); err != nil && !isRemoteNotFound(err) {
		return verifiedSecret, fmt.Errorf("delete ProxyEndpoint Access application %s: %w", id, err)
	}
	if deleteCheckpoint {
		if err := r.deleteVerifiedProxyEndpointCheckpointSecret(ctx, application, verifiedSecret); err != nil {
			return verifiedSecret, err
		}
		return nil, nil
	}
	// Caller retains the Secret until all remote tag/status cleanup commits (or
	// during deletion, Kubernetes GC cleans it up after finalization completes).
	return verifiedSecret, nil
}

func effectiveManagementPolicy(policy v1alpha1.ManagementPolicy) v1alpha1.ManagementPolicy {
	if policy == "" {
		return v1alpha1.ManagementPolicyManaged
	}
	return policy
}

func effectiveDeletionPolicy(policy v1alpha1.DeletionPolicy) v1alpha1.DeletionPolicy {
	if policy == "" {
		return v1alpha1.DeletionPolicyDelete
	}
	return policy
}
