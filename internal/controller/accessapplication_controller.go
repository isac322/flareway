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
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/equality"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/util/retry"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/builder"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"
	"sigs.k8s.io/controller-runtime/pkg/event"
	"sigs.k8s.io/controller-runtime/pkg/handler"
	"sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"
	"sigs.k8s.io/controller-runtime/pkg/recorder"
	"sigs.k8s.io/controller-runtime/pkg/source"
	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"

	v1alpha1 "github.com/isac322/flareway/api/v1alpha1"
	"github.com/isac322/flareway/internal/authz"
	flarecloudflare "github.com/isac322/flareway/internal/cloudflare"
	"github.com/isac322/flareway/internal/dataplane"
	"github.com/isac322/flareway/internal/faults"
	"github.com/isac322/flareway/internal/freshness"
	"github.com/isac322/flareway/internal/gatewayapi"
	gatewaystatus "github.com/isac322/flareway/internal/gatewayapi/status"
)

const (
	accessApplicationFieldManager = "flareway-accessapplication"
	accessApplicationRequeue      = 2 * time.Second
	accessApplicationCleanupLimit = 2 * time.Minute
	// accessApplicationAccountWaitRequeue backs up the CloudflareAccount watch,
	// which already requeues dependents the moment the account recovers.
	accessApplicationAccountWaitRequeue = time.Minute

	accessApplicationTargetIndex                      = "flareway.accessApplication.target"
	accessApplicationPolicyIndex                      = "flareway.accessApplication.policy"
	accessApplicationAccountIndex                     = "flareway.accessApplication.account"
	accessApplicationNamespaceIndex                   = "flareway.accessApplication.namespace"
	accessApplicationNetworkRouteTunnelNamespaceIndex = "flareway.accessApplication.networkRouteTunnelNamespace"
	accessApplicationHostnameRouteNamespaceIndex      = "flareway.accessApplication.hostnameRouteNamespace"
	accessApplicationHandoffOwnerIndex                = "flareway.accessApplication.handoffOwner"
	accessApplicationAUDNamespace         = "flareway-system"
	accessApplicationRevocationAnnotation = gatewayapi.AccessRevocationAnnotation
	// accessApplicationCheckpointCleanupAnnotation durably marks a verified
	// ProxyEndpoint checkpoint Secret awaiting post-status deletion so retries
	// after a transient Secret delete failure still finish cleanup without
	// deleting uncleaned checkpoints on unrelated unprogrammed passes.
	accessApplicationCheckpointCleanupAnnotation = "flareway.bhyoo.com/proxy-checkpoint-cleanup"
	// accessApplicationRemoteAttemptAnnotation is stamped before the first
	// Cloudflare write for a Managed application. With status evidence it tells
	// deletion whether a remote object may exist even if status never recorded
	// it; without either, deletion has nothing remote to clean up.
	accessApplicationRemoteAttemptAnnotation = "flareway.bhyoo.com/access-remote-attempt"
	accessRevocationPublisherUnavailable  = "RevocationPublisherUnavailable"
	accessApplicationAccountNotReady      = "AccountNotReady"
	accessApplicationPrivateTunnelsLabel  = "flareway.bhyoo.com/private-tunnels-for"
	accessApplicationPrivateTunnelsKey    = "tunnels"
	accessApplicationBypassOrphansLabel   = "flareway.bhyoo.com/bypass-orphans-for"
	accessApplicationBypassOrphansKey     = "orphaned-ids"
	accessApplicationAUDReadyKey          = "ready"

	accessApplicationConditionAccepted       = "Accepted"
	accessApplicationConditionProgrammed     = "Programmed"
	accessApplicationConditionCleanupBlocked = "CleanupBlocked"
	accessApplicationConditionReady          = v1alpha1.AccessApplicationConditionReady
)

var errAccessApplicationStaleGeneration = errors.New("AccessApplication generation changed during reconcile")

// AccessApplicationCloudflareClient provides the Access application operations used by the reconciler.
type AccessApplicationCloudflareClient interface {
	flarecloudflare.AccessApplicationAPI
	flarecloudflare.AccessTagAPI
	flarecloudflare.AccessCustomPageAPI
	GetAccessPolicy(context.Context, string) (flarecloudflare.AccessPolicy, error)
	GetIdentityProvider(context.Context, string) (flarecloudflare.IdentityProvider, error)
}

// NewAccessApplicationCloudflareClient creates one account-scoped remote client.
type NewAccessApplicationCloudflareClient = NewAccessCloudflareClient

// AccessApplicationClientFromFactory adapts the shared production Cloudflare factory.
func AccessApplicationClientFromFactory(factory flarecloudflare.ClientFactory) NewAccessApplicationCloudflareClient {
	return AccessClientFromFactory(factory)
}

// AccessApplicationReconciler owns Access application identity, the private AUD
// handoff Secret, bypass children, policy status, and fail-closed deletion.
type AccessApplicationReconciler struct {
	client.Client
	APIReader           client.Reader
	Scheme              *runtime.Scheme
	NewCloudflareClient NewAccessApplicationCloudflareClient
	OperatorNamespace   string
	Now                 func() time.Time
	Recorder            recorder.EventRecorder
	DriftPolicy         DriftPolicy
	Freshness           freshness.Policy
	Invalidator         *freshness.Latch
	SweepEvents         <-chan event.GenericEvent
}

// +kubebuilder:rbac:groups=flareway.bhyoo.com,resources=accessapplications,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups=flareway.bhyoo.com,resources=accesspolicies;identityproviders;accesscustompages;servicetokens;cloudflareaccounts;cloudflaretunnels,verbs=get;list;watch
// +kubebuilder:rbac:groups=flareway.bhyoo.com,resources=accessapplications/status,verbs=get;update;patch
// +kubebuilder:rbac:groups=flareway.bhyoo.com,resources=accessapplications/finalizers,verbs=update;patch
// +kubebuilder:rbac:groups=flareway.bhyoo.com,resources=networkroutes;hostnameroutes;virtualnetworks;gatewayclassconfigs,verbs=get;list;watch
// +kubebuilder:rbac:groups=gateway.networking.k8s.io,resources=gateways;gatewayclasses;httproutes;referencegrants;backendtlspolicies,verbs=get;list;watch
// +kubebuilder:rbac:groups="",resources=namespaces;secrets;services;configmaps,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups=discovery.k8s.io,resources=endpointslices,verbs=get;list;watch

// Reconcile converges one AccessApplication without exposing its AUD through status or logs.
func (r *AccessApplicationReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	var application v1alpha1.AccessApplication
	if err := r.Get(ctx, req.NamespacedName, &application); err != nil {
		if !apierrors.IsNotFound(err) {
			return ctrl.Result{}, err
		}
		if err := releaseGoneObject(r.Invalidator, "AccessApplication", req.NamespacedName, err); err != nil {
			return ctrl.Result{}, err
		}
		return ctrl.Result{}, r.collectOrphanedHandoffs(ctx, req.NamespacedName, nil)
	}
	if err := r.collectOrphanedHandoffs(ctx, req.NamespacedName, &application); err != nil {
		return ctrl.Result{}, err
	}
	if !application.DeletionTimestamp.IsZero() {
		return r.reconcileDelete(ctx, &application)
	}
	if !controllerutil.ContainsFinalizer(&application, v1alpha1.AccessApplicationFinalizer) {
		before := application.DeepCopy()
		controllerutil.AddFinalizer(&application, v1alpha1.AccessApplicationFinalizer)
		if err := r.Patch(ctx, &application, client.MergeFrom(before)); err != nil {
			return ctrl.Result{}, fmt.Errorf("add AccessApplication finalizer: %w", err)
		}
		return ctrl.Result{}, nil
	}
	return r.reconcileActive(ctx, &application)
}

type accessApplicationContext struct {
	account             *v1alpha1.CloudflareAccount
	accountReady        bool
	tunnelAccountsMatch bool
	recordedTargetLost  bool
	scope               flarecloudflare.AccessScope
	scopeOK             bool
	scopeUnverified     bool
	compilation         gatewayapi.AccessApplicationCompilation
	gateways            []types.NamespacedName
}

func (r *AccessApplicationReconciler) reconcileActive(ctx context.Context, application *v1alpha1.AccessApplication) (ctrl.Result, error) {
	resolved, err := r.resolveApplication(ctx, application)
	if err != nil {
		return ctrl.Result{}, err
	}
	var preflightChecks remoteReferenceChecks
	if !resolved.compilation.Accepted {
		compFault := classifyAccessCompilationFault(application, resolved)
		if compFault.Class != faults.ClassTargetLoss {
			resolved.compilation.TargetLoss = gatewayapi.AccessTargetLossNone
			resolved.compilation.NoTargetsResolved = false
		}
		var audit faults.Audit
		audit.RecordFault(compFault)
		if !compFault.Class.IsSecurity() && resolved.account != nil {
			var preflightRemote AccessApplicationCloudflareClient
			if resolved.accountReady {
				if client, clientErr := r.cloudflareClient(ctx, application.Namespace, resolved.account); clientErr == nil {
					preflightRemote = client
				}
			}
			if _, _, _, _, _, depErr := r.auditAccessDependencies(ctx, application, resolved, preflightRemote, &preflightChecks, true, &audit); depErr != nil {
				return ctrl.Result{}, depErr
			}
			if preflightRemote != nil {
				if refErr := preflightChecks.runAudit(ctx); refErr != nil {
					audit.RecordError(refErr, faults.ClassInvalid, accessValidationReason(refErr))
				}
			}
		}
		dominant, hasFault := audit.Dominant()
		if hasFault && !dominant.Class.IsSecurity() {
			lkgEligible, lkgErr := r.evaluateAccessApplicationLKG(ctx, application, resolved, lkgEvaluationOptions{allowZoneMismatch: true})
			if lkgErr != nil {
				return ctrl.Result{}, lkgErr
			}
			if lkgEligible {
				var requeue time.Duration
				reason := accessValidationReason(dominant)
				if faults.IsTransient(dominant) {
					reason = "CloudflareError"
					requeue = accessApplicationRequeue
				}
				var requeueErr error
				requeue, requeueErr = r.lkgAuditRequeue(ctx, application, resolved, requeue)
				if requeueErr != nil {
					return ctrl.Result{}, requeueErr
				}
				return r.preserveAccessApplicationLKG(ctx, application, reason, dominant.Error(), resolved.compilation, requeue)
			}
		}
		if hasFault && dominant != compFault {
			return r.reconcileInvalidation(ctx, application, rejectedFrom(resolved.compilation, accessValidationReason(dominant), dominant.Error()))
		}
		return r.reconcileInvalidation(ctx, application, resolved.compilation)
	}

	var referenceChecks remoteReferenceChecks
	// An organization outage must not reopen provisioning, but an already
	// latched revocation still needs its ownership-checked continuation so a
	// removed grant cannot stay open while the organization is unobservable.
	organizationOutage := resolved.accountReady && cloudflareAccountOrganizationOutage(resolved.account)
	revocationLatched := false
	if rawLatch, latched := application.Annotations[accessApplicationRevocationAnnotation]; latched {
		_, revocationLatched = gatewayapi.ParseAccessRevocationLatch(rawLatch)
	}
	if !resolved.accountReady || (organizationOutage && !revocationLatched) {
		return r.reconcileAccountOutage(ctx, application, resolved, &referenceChecks, false)
	}
	remote, err := r.cloudflareClient(ctx, application.Namespace, resolved.account)
	if err != nil {
		if errors.Is(err, errCloudflareAccountRevisionChanged) {
			return ctrl.Result{RequeueAfter: accessApplicationRequeue}, nil
		}
		if _, notReady := cloudflareAccountNotReady(err); notReady {
			return r.reconcileAccountOutage(ctx, application, resolved, &referenceChecks, true)
		}
		if apierrors.IsNotFound(err) {
			return r.reconcileInvalidation(ctx, application, rejectedFrom(resolved.compilation, "TargetNotFound", err.Error()))
		}
		if !faults.ClassOf(err).IsSecurity() && privateErrorReason(err) != authz.ReasonRefNotPermitted {
			return ctrl.Result{}, err
		}
		return r.reconcileInvalidation(ctx, application, rejectedFrom(resolved.compilation, "RefNotPermitted", "Cloudflare Access client is unavailable: "+err.Error()))
	}
	var depAudit faults.Audit
	policyIDs, idpIDs, customPageIDs, scimConfig, dominant, err := r.auditAccessDependencies(ctx, application, resolved, remote, &referenceChecks, true, &depAudit)
	if err != nil {
		return ctrl.Result{}, err
	}
	if dominant != nil {
		if !dominant.Class.IsSecurity() {
			if refErr := referenceChecks.runAudit(ctx); refErr != nil {
				depAudit.RecordError(refErr, faults.ClassInvalid, accessValidationReason(refErr))
				if d, ok := depAudit.Dominant(); ok {
					dominant = d
				}
			}
		}
		return r.handleDependencyFault(ctx, application, resolved, dominant)
	}

	if err := r.completeProxyEndpointCheckpointCleanup(ctx, application); err != nil {
		return ctrl.Result{}, err
	}
	if !organizationOutage {
		if err := r.reconcileBypassOrphansOnActiveRecovery(ctx, remote, resolved.scope, resolved.account, application); err != nil {
			return ctrl.Result{}, err
		}
	}
	if rawLatch, latched := application.Annotations[accessApplicationRevocationAnnotation]; latched {
		if _, validLatch := gatewayapi.ParseAccessRevocationLatch(rawLatch); !validLatch {
			if len(application.Status.DataPlanes) > 0 || applicationProgrammed(application) || application.Status.ApplicationID != "" {
				forgetGate(r.Invalidator, "AccessApplication", client.ObjectKeyFromObject(application))
				if err := r.latchRevocation(ctx, application); err != nil {
					return ctrl.Result{}, err
				}
				if err := r.deleteAUDSecrets(ctx, application); err != nil {
					return ctrl.Result{}, err
				}
				status := r.desiredStatus(application, resolved.compilation, application.Status.ApplicationID, application.Status.BypassApplications, false)
				preserveLatchedDataPlaneStatus(&status, application)
				setApplicationStatusCondition(&status, application, accessApplicationConditionProgrammed, metav1.ConditionFalse, "RevocationPending", "Access revocation latch was malformed; re-latching fail-closed", r.now())
				return ctrl.Result{RequeueAfter: accessApplicationRequeue}, r.patchStatus(ctx, application, status)
			}
			if err := r.clearRevocationLatch(ctx, application); err != nil {
				return ctrl.Result{}, err
			}
		} else {
			// A latched revocation goes to Cloudflare regardless of the gate, so
			// the referenced remote objects are confirmed here, before any token
			// is revoked or the latch released.
			if err := referenceChecks.run(ctx); err != nil {
				if flarecloudflare.IsTransient(err) {
					return ctrl.Result{}, err
				}
				return r.reconcileInvalidation(ctx, application, rejectedFrom(resolved.compilation, accessValidationReason(err), err.Error()))
			}
			ownerTag, _, err := r.accessIdentity(ctx, application)
			if err != nil {
				return ctrl.Result{}, err
			}
			var loadedCheckpoint *accessApplicationProxyCheckpoint
			loadedCheckpointOK := false
			if application.Spec.Type == v1alpha1.AccessApplicationTypeProxyEndpoint &&
				effectiveManagementPolicy(application.Spec.ManagementPolicy) != v1alpha1.ManagementPolicyObserveOnly {
				cp, cpErr := r.proxyEndpointCheckpoint(ctx, application)
				if cpErr != nil {
					return r.reconcileInvalidation(ctx, application, rejectedFrom(resolved.compilation, "Pending", "Remote Access application reconciliation failed: "+cpErr.Error()))
				}
				loadedCheckpoint = cp
				loadedCheckpointOK = true
			}
			if err := r.checkRecordedScopeConflictWithCheckpoint(ctx, remote, resolved.account.Spec.AccountID, resolved.scope, application, ownerTag, loadedCheckpoint, loadedCheckpointOK); err != nil {
				if flarecloudflare.IsTransient(err) {
					return ctrl.Result{}, err
				}
				return r.reconcileInvalidation(ctx, application, rejectedFrom(resolved.compilation, "Pending", "Remote Access application reconciliation failed: "+err.Error()))
			}
			acknowledged, message, reason, err := r.revocationAcknowledged(ctx, application)
			if err != nil {
				return ctrl.Result{}, err
			}
			if !acknowledged {
				status := r.desiredStatus(application, resolved.compilation, application.Status.ApplicationID, application.Status.BypassApplications, false)
				preserveLatchedDataPlaneStatus(&status, application)
				if reason == "" {
					reason = "RevocationPending"
				}
				setApplicationStatusCondition(&status, application, accessApplicationConditionProgrammed, metav1.ConditionFalse, reason, message, r.now())
				return ctrl.Result{RequeueAfter: accessApplicationRequeue}, r.patchStatus(ctx, application, status)
			}
			if application.Spec.Type == v1alpha1.AccessApplicationTypeProxyEndpoint {
				var revocationScope flarecloudflare.AccessScope
				var revocationCheckpoint *accessApplicationProxyCheckpoint
				revocationCheckpointLoaded := false
				if effectiveManagementPolicy(application.Spec.ManagementPolicy) != v1alpha1.ManagementPolicyObserveOnly {
					var scopeErr error
					revocationScope, revocationCheckpoint, scopeErr = r.accessApplicationScopeForCleanupWithCheckpoint(ctx, application, resolved.account, loadedCheckpoint, loadedCheckpointOK)
					if scopeErr != nil {
						return r.failActiveTokenRevocation(ctx, application, resolved.compilation, scopeErr)
					}
					revocationCheckpointLoaded = true
				}
				if err := r.revokeApplicationTokensWithCheckpoint(ctx, remote, resolved.account.Spec.AccountID, revocationScope, application, revocationCheckpoint, revocationCheckpointLoaded); err != nil {
					return r.failActiveTokenRevocation(ctx, application, resolved.compilation, err)
				}
			} else {
				revokeScopes := []flarecloudflare.AccessScope{resolved.scope}
				if accessApplicationHasRemoteEvidence(application) {
					cleanupScopes, _, scopeErr := r.accessApplicationCleanupScopes(ctx, remote, resolved.account, application)
					if scopeErr != nil {
						return r.failActiveTokenRevocation(ctx, application, resolved.compilation, scopeErr)
					}
					seenScopes := make(map[string]struct{}, len(cleanupScopes)+1)
					revokeScopes = make([]flarecloudflare.AccessScope, 0, len(cleanupScopes)+1)
					for _, cleanupScope := range cleanupScopes {
						revokeScopes = appendUniqueAccessScope(revokeScopes, seenScopes, cleanupScope)
					}
					revokeScopes = appendUniqueAccessScope(revokeScopes, seenScopes, resolved.scope)
				}
				if err := r.revokeApplicationTokensWithScopes(ctx, remote, resolved.account.Spec.AccountID, revokeScopes, application); err != nil {
					return r.failActiveTokenRevocation(ctx, application, resolved.compilation, err)
				}
			}
			if err := r.clearRevocationLatch(ctx, application); err != nil {
				return ctrl.Result{}, err
			}
			return ctrl.Result{}, nil
		}
	}
	if organizationOutage {
		return r.reconcileAccountOutage(ctx, application, resolved, &referenceChecks, false)
	}
	handoffReady, err := r.audHandoffsPresentForAccount(ctx, application, resolved.gateways, resolved.account.Spec.AccountID, false)
	if err != nil {
		return ctrl.Result{}, err
	}
	if applicationProgrammed(application) && !handoffReady {
		forgetGate(r.Invalidator, "AccessApplication", client.ObjectKeyFromObject(application))
		if err := r.latchRevocation(ctx, application); err != nil {
			return ctrl.Result{}, err
		}
		if err := r.deleteAUDSecrets(ctx, application); err != nil {
			return ctrl.Result{}, err
		}
		status := r.desiredStatus(application, resolved.compilation, application.Status.ApplicationID, application.Status.BypassApplications, false)
		preserveLatchedDataPlaneStatus(&status, application)
		setApplicationStatusCondition(&status, application, accessApplicationConditionProgrammed, metav1.ConditionFalse, "RevocationPending", "AUD handoff disappeared; waiting for a fresh blocked data-plane version", r.now())
		return ctrl.Result{RequeueAfter: accessApplicationRequeue}, r.patchStatus(ctx, application, status)
	}
	desiredPrivateTunnels, err := r.preparePrivateTunnelLedger(ctx, application)
	if err != nil {
		return ctrl.Result{}, err
	}

	ownerTag, clusterID, err := r.accessIdentity(ctx, application)
	if err != nil {
		return ctrl.Result{}, err
	}
	input := remoteApplicationInput(application, resolved.compilation.Destinations, policyIDs, idpIDs, customPageIDs, scimConfig, ownerTag)

	// T1 gate: reconcileRemoteApplication reads the remote application
	// before any write. The gate opens only when every precondition holds:
	// status.applicationID is bound, status.appliedHash equals the desired
	// hash computed here, status.appliedAt is inside the Authz TTL, and no
	// sweep invalidation is latched. An unbound or unconverged object —
	// first create, pending adoption, or a spec change — always reads
	// fresh, so adoption and ownership scans inside
	// reconcileRemoteApplication stay T0. Collision precedence between
	// AccessApplications is decided locally in resolveApplication before
	// this point, so the gate can never hide it. ObserveOnly is excluded:
	// observation is the feature (safety condition 9).
	var desiredHash string
	if effectiveManagementPolicy(application.Spec.ManagementPolicy) != v1alpha1.ManagementPolicyObserveOnly {
		// The closed path also publishes AUD handoffs, commits the private
		// tunnel ledger, and derives status from the compilation and the
		// data plane. Those change without a spec change, so the local state
		// they read is part of the hash: a change closes the gate and the
		// next pass runs them. Without it, an object the sweep keeps
		// confirming would never pick up a newly attached Gateway.
		forwarding, err := r.forwardingApplied(ctx, application, resolved.compilation)
		if err != nil {
			return ctrl.Result{}, err
		}
		handoffAccountBound, err := r.audHandoffsPresentForAccount(ctx, application, resolved.gateways, resolved.account.Spec.AccountID, true)
		if err != nil {
			return ctrl.Result{}, err
		}
		decision := evaluateGate(r.Freshness, r.Invalidator, freshness.GradeAuthz, gateInput{
			Kind: "AccessApplication", Namespace: application.Namespace, Name: application.Name,
			UID: application.UID, RemoteID: application.Status.ApplicationID,
			AccountID: resolved.account.Spec.AccountID, ClusterID: clusterID,
			Spec: struct {
				Spec  any `json:"spec"`
				Input any `json:"input"`
				Local any `json:"local"`
			}{Spec: application.Spec, Input: input, Local: struct {
				ZoneID              string                                  `json:"zoneId,omitempty"`
				Compilation         gatewayapi.AccessApplicationCompilation `json:"compilation"`
				Gateways            []types.NamespacedName                  `json:"gateways"`
				PrivateTunnels      any                                     `json:"privateTunnels"`
				Forwarding          bool                                    `json:"forwarding"`
				HandoffAccountBound bool                                    `json:"handoffAccountBound"`
			}{ZoneID: resolved.scope.ZoneID, Compilation: resolved.compilation, Gateways: resolved.gateways, PrivateTunnels: desiredPrivateTunnels, Forwarding: forwarding, HandoffAccountBound: handoffAccountBound}},
			Generation:         application.Generation,
			ObservedGeneration: application.Status.ObservedGeneration,
			Conditions:         application.Status.Conditions,
		}, application.Status.AppliedHash, application.Status.AppliedAt, r.now())
		gateOpen := decision.Open
		if gateOpen {
			if !appliedCheckpointCurrent(application.Generation, application.Status.AppliedGeneration, application.Status.AppliedAccountID, resolved.account.Spec.AccountID) {
				gateOpen = false
			} else if committed, err := r.audHandoffsCommittedAtGeneration(ctx, application, resolved.gateways); err != nil {
				return ctrl.Result{}, err
			} else if !committed {
				gateOpen = false
			}
		}
		if gateOpen {
			if accessApplicationZoneRecorded(application) && application.Status.ZoneID != resolved.scope.ZoneID {
				gateOpen = false
			} else {
				attempt, verified, err := r.parseVerifiedRemoteAttempt(ctx, application, resolved.account.Spec.AccountID)
				switch {
				case err != nil:
					gateOpen = false
				case verified && (attempt.PendingZoneID != nil || len(attempt.PendingParentNames) > 0 || (attempt.ZoneID != nil && *attempt.ZoneID != resolved.scope.ZoneID) || len(attempt.OrphanedBypassTags) > 0):
					gateOpen = false
				case (!verified && accessApplicationZoneRecorded(application) && application.Status.ZoneID == resolved.scope.ZoneID) ||
					(verified && application.Spec.Type == v1alpha1.AccessApplicationTypeProxyEndpoint && application.Status.ApplicationID != "" && attempt.ManagedProxyID != application.Status.ApplicationID):
					if err := r.confirmRemoteAttemptScope(ctx, application, resolved.account.Spec.AccountID, resolved.scope); err != nil {
						if errors.Is(err, errAccessApplicationStaleGeneration) {
							return ctrl.Result{RequeueAfter: accessApplicationRequeue}, nil
						}
						return ctrl.Result{}, err
					}
				}
			}
		}
		if gateOpen {
			if err := r.commitPrivateTunnelLedger(ctx, application, desiredPrivateTunnels); err != nil {
				return ctrl.Result{}, err
			}
			return ctrl.Result{RequeueAfter: decision.Requeue}, nil
		}
		desiredHash = decision.DesiredHash
	}
	if err := referenceChecks.runAudit(ctx); err != nil {
		return r.finishAccessApplicationDependencyFailure(ctx, application, resolved, err, lkgEvaluationOptions{}, false)
	}
	if err := r.checkRecordedScopeConflict(ctx, remote, resolved.account.Spec.AccountID, resolved.scope, application, ownerTag); err != nil {
		if !faults.ClassOf(err).IsSecurity() {
			lkgEligible, lkgErr := r.evaluateAccessApplicationLKG(ctx, application, resolved, lkgEvaluationOptions{})
			if lkgErr != nil {
				return ctrl.Result{}, lkgErr
			}
			if lkgEligible {
				reason := "CloudflareError"
				var requeue time.Duration
				if faults.IsTransient(err) {
					requeue = accessApplicationRequeue
				}
				var requeueErr error
				requeue, requeueErr = r.lkgAuditRequeue(ctx, application, resolved, requeue)
				if requeueErr != nil {
					return ctrl.Result{}, requeueErr
				}
				return r.preserveAccessApplicationLKG(ctx, application, reason, "Remote Access application scope check failed: "+err.Error(), resolved.compilation, requeue)
			}
		}
		return r.reconcileInvalidation(ctx, application, rejectedFrom(resolved.compilation, "Pending", "Remote Access application reconciliation failed: "+err.Error()))
	}
	if effectiveManagementPolicy(application.Spec.ManagementPolicy) != v1alpha1.ManagementPolicyObserveOnly {
		if err := r.markRemoteAttempt(ctx, application, resolved.account.Spec.AccountID, resolved.scope); err != nil {
			if errors.Is(err, errAccessApplicationStaleGeneration) {
				return ctrl.Result{RequeueAfter: accessApplicationRequeue}, nil
			}
			return ctrl.Result{}, err
		}
	}
	observed, err := r.reconcileRemoteApplicationWithDrift(ctx, remote, resolved.account.Spec.AccountID, resolved.scope, application, input, ownerTag, desiredHash)
	if err != nil {
		return r.finishAccessApplicationRemoteFailure(ctx, application, resolved, err, "Remote Access application reconciliation failed: ")
	}
	observedType := v1alpha1.AccessApplicationType(observed.Type)
	if observedType == "" {
		observedType = application.Spec.Type
	}
	zoneChanged := accessApplicationZoneRecorded(application) && application.Status.ZoneID != resolved.scope.ZoneID
	if effectiveManagementPolicy(application.Spec.ManagementPolicy) == v1alpha1.ManagementPolicyObserveOnly &&
		application.Spec.Type == v1alpha1.AccessApplicationTypeProxyEndpoint &&
		observed.ID != "" {
		if err := r.recordObservedProxyEndpointID(ctx, application, resolved.account.Spec.AccountID, resolved.scope, observed.ID); err != nil {
			if errors.Is(err, errAccessApplicationStaleGeneration) {
				return ctrl.Result{RequeueAfter: accessApplicationRequeue}, nil
			}
			return ctrl.Result{}, err
		}
	}
	if application.Status.ApplicationID != observed.ID || application.Status.ZoneID != resolved.scope.ZoneID || application.Status.Type != observedType {
		if effectiveManagementPolicy(application.Spec.ManagementPolicy) == v1alpha1.ManagementPolicyObserveOnly &&
			(application.Status.ApplicationID != observed.ID || application.Status.ZoneID != resolved.scope.ZoneID) {
			if err := r.preserveManagedBindingBeforeObserve(ctx, remote, resolved.account.Spec.AccountID, application, ownerTag); err != nil {
				if errors.Is(err, errAccessApplicationStaleGeneration) {
					return ctrl.Result{RequeueAfter: accessApplicationRequeue}, nil
				}
				return ctrl.Result{}, err
			}
		}
		if err := r.persistParentIdentity(ctx, application, observed.ID, resolved.scope.ZoneID, observedType); err != nil {
			return ctrl.Result{}, err
		}
		if application.Status.ApplicationID != observed.ID || zoneChanged {
			application.Status.Revocation = nil
		}
		if zoneChanged {
			application.Status.BypassApplications = nil
		}
		application.Status.ApplicationID = observed.ID
		application.Status.ZoneID = resolved.scope.ZoneID
		if observedType != "" {
			application.Status.Type = observedType
		}
	}
	if effectiveManagementPolicy(application.Spec.ManagementPolicy) != v1alpha1.ManagementPolicyObserveOnly {
		if err := r.confirmRemoteAttemptScope(ctx, application, resolved.account.Spec.AccountID, resolved.scope); err != nil {
			if errors.Is(err, errAccessApplicationStaleGeneration) {
				return ctrl.Result{RequeueAfter: accessApplicationRequeue}, nil
			}
			return ctrl.Result{}, err
		}
	}
	children, bypassState, err := r.reconcileBypassApplicationsForAccountWithDrift(ctx, remote, resolved.scope, resolved.account, application, resolved.compilation.Bypass, ownerTag, clusterID, desiredHash)
	if err != nil {
		return r.finishAccessApplicationRemoteFailure(ctx, application, resolved, err, "Remote bypass application reconciliation failed: ")
	}
	if err := r.commitPrivateTunnelLedger(ctx, application, desiredPrivateTunnels); err != nil {
		return ctrl.Result{}, err
	}
	if err := r.deleteBypassOrphanLedger(ctx, application); err != nil {
		return ctrl.Result{}, err
	}
	if err := r.ensureAUDSecretsForAccount(ctx, application, observed, resolved.account.Spec.AccountID, resolved.gateways, false); err != nil {
		if !faults.ClassOf(err).IsSecurity() {
			lkgEligible, lkgErr := r.evaluateAccessApplicationLKG(ctx, application, resolved, lkgEvaluationOptions{})
			if lkgErr != nil {
				return ctrl.Result{}, lkgErr
			}
			if lkgEligible {
				return ctrl.Result{}, err
			}
		}
		return r.reconcileInvalidation(ctx, application, rejectedFrom(resolved.compilation, "Pending", "Access handoff publication failed: "+err.Error()))
	}
	programmed, err := r.forwardingApplied(ctx, application, resolved.compilation)
	if err != nil {
		return ctrl.Result{}, err
	}
	if programmed {
		if err := r.ensureAUDSecretsForAccount(ctx, application, observed, resolved.account.Spec.AccountID, resolved.gateways, true); err != nil {
			if !faults.ClassOf(err).IsSecurity() {
				lkgEligible, lkgErr := r.evaluateAccessApplicationLKG(ctx, application, resolved, lkgEvaluationOptions{})
				if lkgErr != nil {
					return ctrl.Result{}, lkgErr
				}
				if lkgEligible {
					return ctrl.Result{}, err
				}
			}
			return r.reconcileInvalidation(ctx, application, rejectedFrom(resolved.compilation, "Pending", "Access handoff promotion failed: "+err.Error()))
		}
	}
	_, ownerTags, _, err := r.accessOwnerTags(ctx, application, ownerTag)
	if err != nil {
		return ctrl.Result{}, err
	}
	status := r.desiredStatus(application, resolved.compilation, observed.ID, children, programmed)
	applyObservedApplicationStatus(&status, application, resolved.scope, observed, ownerTags)
	status.AppliedPolicies = canonicalAccessPolicyRefs(application.Namespace, application.Spec.Policies)
	if programmed {
		// AppliedHash/AppliedAt advance only when converged in Managed mode;
		// ObserveOnly skips freshness gate hashing while still recording
		// AppliedGeneration and AppliedAccountID once programmed.
		status.AppliedHash, status.AppliedAt = "", nil
		status.AppliedGeneration = application.Generation
		status.AppliedAccountID = resolved.account.Spec.AccountID
		if desiredHash != "" {
			status.AppliedHash, status.AppliedAt, _ = nextGateStamp(application.Status.AppliedHash, application.Status.AppliedAt, newGateStamp(desiredHash, r.now()))
		}
		clearGate(r.Invalidator, "AccessApplication", client.ObjectKeyFromObject(application))
	} else {
		status.AppliedGeneration = application.Status.AppliedGeneration
		status.AppliedAccountID = application.Status.AppliedAccountID
	}
	if err := r.patchStatus(ctx, application, status); err != nil {
		return ctrl.Result{}, err
	}
	if effectiveManagementPolicy(application.Spec.ManagementPolicy) != v1alpha1.ManagementPolicyObserveOnly {
		if err := r.reconcileOrphanedBypassTagsOnActive(ctx, remote, resolved.account.Spec.AccountID, application, ownerTag, children); err != nil {
			if errors.Is(err, errAccessApplicationStaleGeneration) {
				return ctrl.Result{RequeueAfter: accessApplicationRequeue}, nil
			}
			return ctrl.Result{}, err
		}
	}
	if !programmed {
		forgetGate(r.Invalidator, "AccessApplication", client.ObjectKeyFromObject(application))
		return ctrl.Result{RequeueAfter: accessApplicationRequeue}, nil
	}
	stamp := newGateStamp(desiredHash, r.now())
	// The sweep hands the matcher this application as it was listed, together
	// with the pass's full application listing (bypass children) and, when any
	// application references them, the account's identity providers and
	// custom pages. That is everything this pass compared: attached policies
	// are embedded in each listed application, so a policy deleted out of band
	// shows up as changed content, and a referenced identity provider or
	// custom page missing from a complete listing is drift.
	written, err := r.writtenApplicationInput(ctx, application, input, ownerTag)
	if err != nil {
		return ctrl.Result{}, err
	}
	applicationMatches := func(remote flarecloudflare.AccessApplication) bool {
		return remote.ID == observed.ID && accessApplicationPoliciesEmbedded(remote) && accessApplicationMatchesInput(remote, written)
	}
	if applicationMatches(observed) {
		providers := slices.Clone(idpIDs)
		if scimConfig != nil && scimConfig.IdentityProviderUID != "" {
			providers = append(providers, scimConfig.IdentityProviderUID)
		}
		pages := slices.Clone(customPageIDs)
		stamp = stamp.withContent(func(listed any) bool {
			listing, ok := listed.(flarecloudflare.AccessApplicationListing)
			return ok && applicationMatches(listing.Application) &&
				bypassState.matches(listing.Applications) &&
				listedIdentityProviders(listing, providers) &&
				listedCustomPages(listing, pages)
		})
	}
	recordGateVerification(r.Invalidator, "AccessApplication", client.ObjectKeyFromObject(application), stamp)
	return ctrl.Result{RequeueAfter: r.Freshness.TTL(freshness.GradeAuthz)}, nil
}

func (r *AccessApplicationReconciler) finishAccessApplicationRemoteFailure(
	ctx context.Context,
	application *v1alpha1.AccessApplication,
	resolved accessApplicationContext,
	err error,
	messagePrefix string,
) (ctrl.Result, error) {
	var heldErr *accessApplicationDriftHeldError
	if errors.As(err, &heldErr) {
		requeueAfter := r.Freshness.TTL(freshness.GradeAuthz)
		if heldErr.alreadyHeld {
			return ctrl.Result{RequeueAfter: requeueAfter}, nil
		}
		status := *application.Status.DeepCopy()
		status.ObservedGeneration = application.Generation
		setApplicationStatusCondition(&status, application, accessApplicationConditionProgrammed, metav1.ConditionFalse, "DriftHold", heldErr.message, r.now())
		return ctrl.Result{RequeueAfter: requeueAfter}, r.patchStatus(ctx, application, status)
	}
	if errors.Is(err, errAccessApplicationStaleGeneration) {
		return ctrl.Result{RequeueAfter: accessApplicationRequeue}, nil
	}
	_, disp, pollInterval := classifyReconcileError(err, "")
	if !faults.ClassOf(err).IsSecurity() {
		lkgEligible, lkgErr := r.evaluateAccessApplicationLKG(ctx, application, resolved, lkgEvaluationOptions{})
		if lkgErr != nil {
			return ctrl.Result{}, lkgErr
		}
		if lkgEligible {
			reason := "CloudflareError"
			var requeue time.Duration
			// Check poll-wait before IsDefiniteNonCreationClientError because 404 is both.
			switch {
			case disp == dispositionWaitPoll && pollInterval > 0:
				reason = accessValidationReason(err)
				requeue = pollInterval
			case flarecloudflare.IsDefiniteNonCreationClientError(err):
				reason = "Invalid"
			case faults.IsTransient(err):
				requeue = accessApplicationRequeue
			}
			var requeueErr error
			requeue, requeueErr = r.lkgAuditRequeue(ctx, application, resolved, requeue)
			if requeueErr != nil {
				return ctrl.Result{}, requeueErr
			}
			return r.preserveAccessApplicationLKG(ctx, application, reason, messagePrefix+err.Error(), resolved.compilation, requeue)
		}
	}
	invalidReason := "Pending"
	if disp == dispositionWaitPoll && pollInterval > 0 {
		invalidReason = accessValidationReason(err)
	}
	res, invErr := r.reconcileInvalidation(ctx, application, rejectedFrom(resolved.compilation, invalidReason, messagePrefix+err.Error()))
	if invErr != nil {
		return res, invErr
	}
	if disp == dispositionWaitPoll && pollInterval > 0 {
		noActiveRevocation := application.Status.ApplicationID == "" &&
			len(application.Status.BypassApplications) == 0 &&
			!applicationProgrammed(application)
		if res.RequeueAfter == 0 || noActiveRevocation {
			res.RequeueAfter = pollInterval
		}
	}
	return res, nil
}

func (r *AccessApplicationReconciler) reconcileInvalidation(ctx context.Context, application *v1alpha1.AccessApplication, invalid gatewayapi.AccessApplicationCompilation) (ctrl.Result, error) {
	forgetGate(r.Invalidator, "AccessApplication", client.ObjectKeyFromObject(application))
	retained := invalid
	if application.Status.ApplicationID != "" || len(application.Status.DataPlanes) > 0 || len(application.Status.Destinations) > 0 {
		retained = statusCompilation(application, invalid)
	}
	evaluatedGeneration := application.Generation
	evaluatedUID := application.UID
	needsAttemptTargetLossCleanup := targetInfrastructureUnavailable(invalid) &&
		effectiveManagementPolicy(application.Spec.ManagementPolicy) == v1alpha1.ManagementPolicyManaged &&
		effectiveDeletionPolicy(application.Spec.DeletionPolicy) == v1alpha1.DeletionPolicyDelete &&
		accessApplicationHasRemoteEvidence(application)
	if application.Status.ApplicationID == "" && len(application.Status.BypassApplications) == 0 && !applicationProgrammed(application) && !needsAttemptTargetLossCleanup {
		if err := r.deleteAUDSecrets(ctx, application); err != nil {
			return ctrl.Result{}, err
		}
		if !targetInfrastructureUnavailable(invalid) {
			if err := r.partialDrainPrivateTunnelLedger(ctx, application); err != nil {
				return ctrl.Result{}, err
			}
		}
		if err := r.completeProxyEndpointCheckpointCleanup(ctx, application); err != nil {
			return ctrl.Result{}, err
		}
		if len(application.Status.DataPlanes) == 0 {
			if err := r.clearRevocationLatch(ctx, application); err != nil {
				return ctrl.Result{}, err
			}
		}
		result := ctrl.Result{RequeueAfter: accessApplicationRequeue}
		if invalid.Reason == "AccountUnavailable" {
			result = ctrl.Result{}
		}
		return result, r.patchStatus(ctx, application, r.desiredStatus(application, retained, "", nil, false))
	}
	if _, validLatch := gatewayapi.ParseAccessRevocationLatch(application.Annotations[accessApplicationRevocationAnnotation]); !validLatch {
		if err := r.latchRevocation(ctx, application); err != nil {
			return ctrl.Result{}, err
		}
		if err := r.deleteAUDSecrets(ctx, application); err != nil {
			return ctrl.Result{}, err
		}
		if !targetInfrastructureUnavailable(invalid) {
			if err := r.partialDrainPrivateTunnelLedger(ctx, application); err != nil {
				return ctrl.Result{}, err
			}
		}
		status := r.desiredStatus(application, retained, application.Status.ApplicationID, application.Status.BypassApplications, false)
		setApplicationStatusCondition(&status, application, accessApplicationConditionProgrammed, metav1.ConditionFalse, invalid.Reason, invalid.Message, r.now())
		return ctrl.Result{RequeueAfter: accessApplicationRequeue}, r.patchStatus(ctx, application, status)
	}
	if err := r.deleteAUDSecrets(ctx, application); err != nil {
		return ctrl.Result{}, err
	}
	if !targetInfrastructureUnavailable(invalid) {
		if err := r.partialDrainPrivateTunnelLedger(ctx, application); err != nil {
			return ctrl.Result{}, err
		}
	}
	acknowledged, message, reason, err := r.revocationAcknowledged(ctx, application)
	if err != nil {
		return ctrl.Result{}, err
	}
	status := r.desiredStatus(application, retained, application.Status.ApplicationID, application.Status.BypassApplications, false)
	setApplicationStatusCondition(&status, application, accessApplicationConditionProgrammed, metav1.ConditionFalse, invalid.Reason, invalid.Message, r.now())
	if !acknowledged {
		if status.Revocation != nil {
			revCopy := *status.Revocation
			revCopy.ObservedGeneration = evaluatedGeneration
			revCopy.Acknowledged = false
			revCopy.Released = false
			status.Revocation = &revCopy
		}
		cleanupStatus := metav1.ConditionFalse
		requeue := accessApplicationRequeue
		switch reason {
		case accessRevocationPublisherUnavailable:
			cleanupStatus = metav1.ConditionTrue
		case "AccountUnavailable":
			cleanupStatus = metav1.ConditionTrue
			requeue = 0
		default:
			reason = "RevocationPending"
		}
		setApplicationStatusCondition(&status, application, accessApplicationConditionCleanupBlocked, cleanupStatus, reason, message, r.now())
		return ctrl.Result{RequeueAfter: requeue}, r.patchStatus(ctx, application, status)
	}
	if err := r.revokeApplicationTokensAfterHandoff(ctx, application); err != nil {
		if account, waiting := cloudflareAccountNotReady(err); waiting {
			return r.waitForCloudflareAccount(ctx, application, status, account)
		}
		// Replace a stale wait reason such as AccountNotReady with the failure.
		setApplicationStatusCondition(&status, application, accessApplicationConditionCleanupBlocked, metav1.ConditionTrue, "RemoteError", cleanupBlockedErrorMessage(err), r.now())
		return ctrl.Result{}, errors.Join(err, r.patchStatus(ctx, application, status))
	}
	if application.Status.Revocation != nil {
		status.Revocation = application.Status.Revocation.DeepCopy()
	}
	if application.Generation != evaluatedGeneration || application.UID != evaluatedUID {
		return ctrl.Result{RequeueAfter: accessApplicationRequeue}, nil
	}
	if targetInfrastructureUnavailable(invalid) &&
		effectiveManagementPolicy(application.Spec.ManagementPolicy) == v1alpha1.ManagementPolicyManaged &&
		effectiveDeletionPolicy(application.Spec.DeletionPolicy) == v1alpha1.DeletionPolicyDelete {
		// Retain the verified ProxyEndpoint checkpoint Secret until all remote
		// tag cleanup succeeds AND the cleared status commits, so retries never
		// lose signed provenance after remote deletion.
		verifiedCheckpoint, err := r.deleteManagedRemoteApplicationsWithCheckpointCleanup(ctx, application, false)
		if err != nil {
			if account, waiting := cloudflareAccountNotReady(err); waiting {
				return r.waitForCloudflareAccount(ctx, application, status, account)
			}
			status.BypassApplications = application.Status.BypassApplications
			setApplicationStatusCondition(&status, application, accessApplicationConditionCleanupBlocked, metav1.ConditionTrue, "RemoteError", cleanupBlockedErrorMessage(err), r.now())
			return ctrl.Result{}, errors.Join(err, r.patchStatus(ctx, application, status))
		}
		if err := r.deletePrivateTunnelLedger(ctx, application); err != nil {
			return ctrl.Result{}, err
		}
		if err := r.deleteBypassOrphanLedger(ctx, application); err != nil {
			return ctrl.Result{}, err
		}
		if err := r.markProxyEndpointCheckpointCleanup(ctx, application, verifiedCheckpoint); err != nil {
			return ctrl.Result{}, err
		}
		status.ApplicationID = ""
		status.BypassApplications = nil
		status.Type = ""
		status.OwnershipVerified = false
		status.Domain = ""
		status.ZoneID = ""
		status.Tags = nil
		status.AppliedPolicies = nil
		status.DataPlanes = nil
		status.Destinations = nil
		status.Revocation = nil
		if err := r.patchStatus(ctx, application, status); err != nil {
			return ctrl.Result{}, err
		}
		application.Status = status
		if err := r.completeProxyEndpointCheckpointCleanup(ctx, application); err != nil {
			return ctrl.Result{}, err
		}
		if err := r.clearRevocationLatch(ctx, application); err != nil {
			return ctrl.Result{}, err
		}
		if err := r.clearRemoteAttempt(ctx, application); err != nil {
			return ctrl.Result{}, err
		}
		if invalid.Reason == "AccountUnavailable" {
			return ctrl.Result{}, nil
		}
		return ctrl.Result{RequeueAfter: accessApplicationRequeue}, nil
	}
	var latchDigest string
	if latch, ok := gatewayapi.ParseAccessRevocationLatch(application.Annotations[accessApplicationRevocationAnnotation]); ok {
		latchDigest = gatewayapi.AccessRevocationLatchDigest(evaluatedUID, latch.Claims)
	}
	if latchDigest != "" {
		status.Revocation = &v1alpha1.AccessApplicationRevocationStatus{
			LatchDigest:        latchDigest,
			ObservedGeneration: evaluatedGeneration,
			Acknowledged:       true,
			TokensRevoked:      effectiveManagementPolicy(application.Spec.ManagementPolicy) != v1alpha1.ManagementPolicyObserveOnly,
			Released:           targetInfrastructureUnavailable(invalid) || invalid.NoTargetsResolved,
		}
	} else {
		status.Revocation = nil
	}
	if err := r.patchStatus(ctx, application, status); err != nil {
		return ctrl.Result{}, err
	}
	if invalid.Reason == "AccountUnavailable" {
		return ctrl.Result{}, nil
	}
	return ctrl.Result{RequeueAfter: accessApplicationRequeue}, nil
}

// targetInfrastructureUnavailable reports whether the rejection was caused by a
// lost platform target object rather than a configuration or authorization
// problem. Only target loss may delete a managed remote application; every
// other rejection only blocks it.
func targetInfrastructureUnavailable(compilation gatewayapi.AccessApplicationCompilation) bool {
	return compilation.TargetLoss != gatewayapi.AccessTargetLossNone
}

func classifyAccessCompilationFault(application *v1alpha1.AccessApplication, resolved accessApplicationContext) *faults.Fault {
	if resolved.compilation.Accepted {
		return nil
	}
	if targetInfrastructureUnavailable(resolved.compilation) {
		if accessApplicationGenerationBound(application) || application.Status.ObservedGeneration == 0 || application.Status.ApplicationID == "" || resolved.recordedTargetLost {
			return faults.New(faults.ClassTargetLoss, resolved.compilation.Reason, resolved.compilation.Message)
		}
		return faults.New(faults.ClassInvalid, resolved.compilation.Reason, resolved.compilation.Message)
	}
	if resolved.compilation.NoTargetsResolved &&
		(accessApplicationGenerationBound(application) || application.Status.ObservedGeneration == 0 || application.Status.ApplicationID == "" || resolved.recordedTargetLost) {
		// B8: all targets resolving to zero remaining targets on an already-bound
		// generation or when the previously recorded bound target was deleted
		// (for example, deleting the last HTTPRoute while a new generation is pending)
		// fails closed.
		return faults.New(faults.ClassTargetLoss, resolved.compilation.Reason, resolved.compilation.Message)
	}
	if resolved.account == nil {
		// B3: CloudflareAccount NotFound.
		return faults.New(faults.ClassAccountMissing, resolved.compilation.Reason, resolved.compilation.Message)
	}
	switch resolved.compilation.Reason {
	case authz.ReasonRefNotPermitted:
		// B2: grant / allow-origin-jwt-disable denial, excluding bad spec.zone typos.
		if !resolved.scopeUnverified {
			return faults.New(faults.ClassGrantDenied, resolved.compilation.Reason, resolved.compilation.Message)
		}
	case authz.ReasonUnsupportedValue:
		// B2: zone or exposure grant deprivation (spec.grants[].zones / exposures).
		if !resolved.scopeUnverified && resolved.compilation.GrantDenied {
			return faults.New(faults.ClassGrantDenied, resolved.compilation.Reason, resolved.compilation.Message)
		}
	case "Conflict", "Conflicted":
		// B9: losing hostname collision precedence to an older AccessApplication.
		return faults.New(faults.ClassCollision, resolved.compilation.Reason, resolved.compilation.Message)
	case "CloudflareError":
		return faults.New(faults.ClassTransient, resolved.compilation.Reason, resolved.compilation.Message)
	}
	return faults.New(faults.ClassInvalid, resolved.compilation.Reason, resolved.compilation.Message)
}

func (r *AccessApplicationReconciler) auditAccessDependencies(
	ctx context.Context,
	application *v1alpha1.AccessApplication,
	resolved accessApplicationContext,
	remote AccessApplicationCloudflareClient,
	checks *remoteReferenceChecks,
	includeBypassDeclAndCORS bool,
	audit *faults.Audit,
) ([]string, []string, []string, *flarecloudflare.AccessSCIMConfigInput, *faults.Fault, error) {
	if includeBypassDeclAndCORS {
		if invalid := validateBypassDeclarations(application, resolved.compilation); invalid != nil {
			audit.RecordFault(faults.New(faults.ClassInvalid, invalid.Reason, invalid.Message))
		}
		if application.Spec.Application.CORSHeaders != nil {
			conflict, err := r.targetUsesHTTPCORS(ctx, application)
			if err != nil {
				return nil, nil, nil, nil, nil, err
			}
			if conflict {
				audit.RecordFault(faults.New(faults.ClassInvalid, "Invalid", "Access application corsHeaders conflicts with HTTPRoute CORS filters"))
			}
		}
	}
	recordDep := func(depErr error, isPolicy bool) {
		if depErr == nil {
			return
		}
		if f, ok := faults.Classify(depErr); ok && f.Class != faults.ClassNone {
			if isPolicy && accessApplicationGenerationBound(application) && f.Class == faults.ClassInvalid && isAccessDependencyDeleted(depErr) {
				cause := f.Cause
				if cause == nil {
					cause = f
				}
				audit.RecordFault(faults.WrapMessage(faults.ClassBoundDepDeleted, "TargetNotFound", f.Error(), cause))
				return
			}
			audit.RecordFault(f)
			return
		}
		if isAccessDependencyPendingError(depErr) {
			audit.RecordFault(faults.WrapMessage(faults.ClassPending, "Pending", depErr.Error(), depErr))
			return
		}
		if isPolicy && isAccessDependencyDeleted(depErr) {
			// B7: only an already-bound AccessPolicy (converged or outage-frozen on
			// the current generation) triggers fail-closed revocation when deleted;
			// #272 typos on a newly edited generation preserve LKG.
			if accessApplicationGenerationBound(application) {
				audit.RecordFault(faults.WrapMessage(faults.ClassBoundDepDeleted, "TargetNotFound", depErr.Error(), depErr))
			} else {
				audit.RecordFault(faults.WrapMessage(faults.ClassInvalid, "TargetNotFound", depErr.Error(), depErr))
			}
			return
		}
		var validation accessValidationError
		if _, disp, _ := classifyReconcileError(depErr, ""); disp == dispositionRetry && !errors.As(depErr, &validation) {
			audit.RecordFault(faults.WrapMessage(faults.ClassTransient, accessValidationReason(depErr), depErr.Error(), depErr))
			return
		}
		audit.RecordError(depErr, faults.ClassInvalid, accessValidationReason(depErr))
	}

	policyIDs, err := r.resolvePolicies(ctx, application, resolved.account, remote, checks)
	recordDep(err, true)
	idpIDs, err := r.resolveIdentityProviders(ctx, application, resolved.account, remote, checks)
	recordDep(err, false)
	customPageIDs, err := r.resolveCustomPages(ctx, application, resolved.account, remote, checks)
	recordDep(err, false)
	scimConfig, err := r.resolveApplicationSCIMConfig(ctx, application, resolved.account, remote, checks)
	recordDep(err, false)
	recordDep(r.validateLocalBypassPolicyReferences(ctx, application, resolved.account, remote != nil), true)

	dominant, _ := audit.Dominant()
	return policyIDs, idpIDs, customPageIDs, scimConfig, dominant, nil
}

func (r *AccessApplicationReconciler) handleDependencyFault(
	ctx context.Context,
	application *v1alpha1.AccessApplication,
	resolved accessApplicationContext,
	dominant *faults.Fault,
) (ctrl.Result, error) {
	if dominant.Class == faults.ClassPending {
		handoffReady := true
		if len(application.Status.DataPlanes) > 0 {
			var handoffErr error
			handoffReady, handoffErr = r.audHandoffsPresentForAccount(ctx, application, resolved.gateways, resolved.account.Spec.AccountID, true)
			if handoffErr != nil {
				return ctrl.Result{}, handoffErr
			}
		}
		if canFreezeAccessApplicationOnAccountOutage(application, resolved, handoffReady) {
			forgetGate(r.Invalidator, "AccessApplication", client.ObjectKeyFromObject(application))
			frozen := resolved.compilation
			frozen.Accepted = false
			frozen.Reason = "Pending"
			frozen.Message = dominant.Error() + "; preserving last-known-good Access enforcement"
			status := r.desiredStatus(application, frozen, application.Status.ApplicationID, application.Status.BypassApplications, false)
			if patchErr := r.patchStatus(ctx, application, status); patchErr != nil {
				return ctrl.Result{}, patchErr
			}
			return ctrl.Result{RequeueAfter: accessApplicationRequeue}, nil
		}
	}
	return r.finishAccessApplicationDependencyFailure(ctx, application, resolved, dominant, lkgEvaluationOptions{allowZoneMismatch: true}, false)
}

func (r *AccessApplicationReconciler) finishAccessApplicationDependencyFailure(
	ctx context.Context,
	application *v1alpha1.AccessApplication,
	resolved accessApplicationContext,
	err error,
	opts lkgEvaluationOptions,
	outageRequeue bool,
) (ctrl.Result, error) {
	securityFailure := faults.ClassOf(err).IsSecurity()
	reason := accessValidationReason(err)
	_, disp, pollInterval := classifyReconcileError(err, "")
	var validationErr accessValidationError
	var pendingErr accessDependencyPendingError
	retryTransientLookup := disp == dispositionRetry &&
		!securityFailure &&
		!isAccessDependencyDeleted(err) &&
		!errors.As(err, &validationErr) &&
		!errors.As(err, &pendingErr)
	if !securityFailure {
		lkgEligible, lkgErr := r.evaluateAccessApplicationLKG(ctx, application, resolved, opts)
		if lkgErr != nil {
			return ctrl.Result{}, lkgErr
		}
		if lkgEligible {
			var requeue time.Duration
			if faults.IsTransient(err) {
				reason = "CloudflareError"
			}
			switch {
			case flarecloudflare.IsTransient(err):
				requeue = accessApplicationRequeue
			case disp == dispositionWaitPoll && pollInterval > 0:
				requeue = pollInterval
			case outageRequeue:
				requeue = accessApplicationRequeue
			}
			var requeueErr error
			requeue, requeueErr = r.lkgAuditRequeue(ctx, application, resolved, requeue)
			if requeueErr != nil {
				return ctrl.Result{}, requeueErr
			}
			res, patchErr := r.preserveAccessApplicationLKG(ctx, application, reason, err.Error(), resolved.compilation, requeue)
			if patchErr != nil {
				return res, patchErr
			}
			if retryTransientLookup && !flarecloudflare.IsTransient(err) {
				return ctrl.Result{}, err
			}
			return res, nil
		}
	}
	res, invErr := r.reconcileInvalidation(ctx, application, rejectedFrom(resolved.compilation, reason, err.Error()))
	if invErr != nil {
		return res, invErr
	}
	if disp == dispositionWaitPoll && pollInterval > 0 {
		noActiveRevocation := application.Status.ApplicationID == "" &&
			len(application.Status.BypassApplications) == 0 &&
			!applicationProgrammed(application)
		if res.RequeueAfter == 0 || noActiveRevocation {
			res.RequeueAfter = pollInterval
		}
	}
	if retryTransientLookup {
		return ctrl.Result{}, err
	}
	return res, nil
}

func rejectedFrom(compilation gatewayapi.AccessApplicationCompilation, reason, message string) gatewayapi.AccessApplicationCompilation {
	compilation.Accepted = false
	compilation.Reason = reason
	compilation.Message = message
	return compilation
}

func statusCompilation(application *v1alpha1.AccessApplication, invalid gatewayapi.AccessApplicationCompilation) gatewayapi.AccessApplicationCompilation {
	compilation := gatewayapi.AccessApplicationCompilation{
		Accepted: false, Reason: invalid.Reason, Message: invalid.Message, TargetLoss: invalid.TargetLoss,
		OriginJWTEnforced: application.Spec.OriginJWT.Mode != v1alpha1.AccessOriginJWTModeDisabled,
	}
	for _, destination := range application.Status.Destinations {
		compilation.Destinations = append(compilation.Destinations, gatewayapi.AccessDestination{
			Type: destination.Type, URI: destination.URI, Hostname: destination.Hostname, CIDR: destination.CIDR,
			PortRange: destination.PortRange, L4Protocol: cloneAccessL4Protocol(destination.L4Protocol),
			VNetID: destination.VNetID, MCPServerID: destination.MCPServerID, WorkerID: destination.WorkerID,
		})
	}
	for _, dataPlane := range application.Status.DataPlanes {
		compilation.DataPlanes = append(compilation.DataPlanes, gatewayapi.AccessDataPlane{
			Tunnel: dataPlane.Tunnel, Listener: string(dataPlane.Listener),
			ProtectionDomain: dataPlane.ProtectionDomain, EnvoyPort: dataPlane.EnvoyPort,
		})
	}
	for _, ancestor := range application.Status.Ancestors {
		group := ""
		if ancestor.AncestorRef.Group != nil {
			group = string(*ancestor.AncestorRef.Group)
		}
		kind := ""
		if ancestor.AncestorRef.Kind != nil {
			kind = string(*ancestor.AncestorRef.Kind)
		}
		namespace := application.Namespace
		if ancestor.AncestorRef.Namespace != nil {
			namespace = string(*ancestor.AncestorRef.Namespace)
		}
		compilation.Ancestors = append(compilation.Ancestors, gatewayapi.AccessAncestor{
			Group: group, Kind: kind, Namespace: namespace, Name: string(ancestor.AncestorRef.Name),
		})
	}
	return compilation
}

func preserveLatchedDataPlaneStatus(status *v1alpha1.AccessApplicationStatus, application *v1alpha1.AccessApplication) {
	if len(application.Status.DataPlanes) > 0 {
		status.DataPlanes = slices.Clone(application.Status.DataPlanes)
	}
	if len(application.Status.Destinations) > 0 {
		status.Destinations = slices.Clone(application.Status.Destinations)
	}
}

func applicationProgrammed(application *v1alpha1.AccessApplication) bool {
	return gatewaystatus.ConditionTrue(application.Status.Conditions, accessApplicationConditionProgrammed)
}

// setApplicationStatusCondition sets a condition whose lastTransitionTime is
// merged against the persisted condition, so an in-memory intermediate value
// (desiredStatus defaults CleanupBlocked=False) cannot restamp a condition
// whose persisted status is unchanged.
func setApplicationStatusCondition(status *v1alpha1.AccessApplicationStatus, application *v1alpha1.AccessApplication, conditionType string, conditionStatus metav1.ConditionStatus, reason, message string, now time.Time) {
	transition := metav1.NewTime(now)
	if persisted := gatewaystatus.FindCondition(application.Status.Conditions, conditionType); persisted != nil && persisted.Status == conditionStatus {
		transition = persisted.LastTransitionTime
	}
	status.Conditions = gatewaystatus.SetCondition(status.Conditions, transition, gatewaystatus.NewCondition(
		conditionType, conditionStatus, reason, message, application.Generation, transition,
	))
	syncAccessApplicationReadyCondition(status, application, now)
}

func syncAccessApplicationReadyCondition(status *v1alpha1.AccessApplicationStatus, application *v1alpha1.AccessApplication, now time.Time) {
	readyStatus := metav1.ConditionTrue
	readyReason := "Ready"
	readyMessage := "Access application is ready"

	cleanup := gatewaystatus.FindCondition(status.Conditions, accessApplicationConditionCleanupBlocked)
	accepted := gatewaystatus.FindCondition(status.Conditions, accessApplicationConditionAccepted)
	programmed := gatewaystatus.FindCondition(status.Conditions, accessApplicationConditionProgrammed)

	switch {
	case cleanup != nil && cleanup.Status == metav1.ConditionTrue:
		readyStatus = metav1.ConditionFalse
		readyReason = cleanup.Reason
		readyMessage = cleanup.Message
	case accepted == nil || accepted.Status != metav1.ConditionTrue:
		readyStatus = metav1.ConditionFalse
		if accepted != nil && accepted.Reason != "" {
			readyReason = accepted.Reason
			readyMessage = accepted.Message
		} else {
			readyReason = "Pending"
			readyMessage = "Access application is not accepted"
		}
	case programmed == nil || programmed.Status != metav1.ConditionTrue:
		readyStatus = metav1.ConditionFalse
		if programmed != nil && programmed.Reason != "" {
			readyReason = programmed.Reason
			readyMessage = programmed.Message
		} else {
			readyReason = "Pending"
			readyMessage = "Access application is not programmed"
		}
	}

	transition := metav1.NewTime(now)
	if persisted := gatewaystatus.FindCondition(application.Status.Conditions, accessApplicationConditionReady); persisted != nil && persisted.Status == readyStatus {
		transition = persisted.LastTransitionTime
	}
	status.Conditions = gatewaystatus.SetCondition(status.Conditions, transition, gatewaystatus.NewCondition(
		accessApplicationConditionReady, readyStatus, readyReason, readyMessage, application.Generation, transition,
	))
}

func cleanupBlockedErrorMessage(cause error) string {
	reason := privateErrorReason(cause)
	if reason != "" && reason != "Pending" {
		msg := cause.Error()
		if !strings.HasPrefix(msg, reason+":") {
			return fmt.Sprintf("%s: %s", reason, msg)
		}
	}
	return cause.Error()
}
func (r *AccessApplicationReconciler) resolveApplication(ctx context.Context, application *v1alpha1.AccessApplication) (accessApplicationContext, error) {
	var applications v1alpha1.AccessApplicationList
	if err := r.List(ctx, &applications, client.InNamespace(application.Namespace)); err != nil {
		return accessApplicationContext{}, fmt.Errorf("list AccessApplications: %w", err)
	}

	var account v1alpha1.CloudflareAccount
	if err := r.Get(ctx, types.NamespacedName{Name: application.Spec.AccountRef.Name}, &account); err != nil {
		if apierrors.IsNotFound(err) {
			return accessApplicationContext{
				compilation: rejectedCompilation("TargetNotFound", fmt.Sprintf("CloudflareAccount %q was not found", application.Spec.AccountRef.Name)),
			}, nil
		}
		return accessApplicationContext{}, fmt.Errorf("get CloudflareAccount %q: %w", application.Spec.AccountRef.Name, err)
	}
	accountReady := cloudflareAccountReady(&account)
	// The namespace grant is checked before targets are compiled so a denied
	// tenant sees the denial, not a TargetNotFound derived from listeners the
	// same denial rejected, even while the CloudflareAccount is unavailable.
	var namespace corev1.Namespace
	if err := r.Get(ctx, types.NamespacedName{Name: application.Namespace}, &namespace); err != nil {
		return accessApplicationContext{}, fmt.Errorf("get AccessApplication namespace %q: %w", application.Namespace, err)
	}
	if decision := authz.Evaluate(&account, &namespace, authz.Request{
		Zone:           application.Spec.Zone,
		PlatformObject: applicationRequiresPlatformObjectGrant(application),
	}); !decision.Allowed {
		return accessApplicationContext{
			account:      &account,
			accountReady: accountReady,
			compilation:  rejectedCompilationGrantDenied(decision.Reason, decision.Message),
		}, nil
	}
	if application.Spec.OriginJWT.Mode == v1alpha1.AccessOriginJWTModeDisabled &&
		namespace.Labels["flareway.bhyoo.com/allow-origin-jwt-disable"] != "true" {
		return accessApplicationContext{
			account:      &account,
			accountReady: accountReady,
			compilation:  rejectedCompilationGrantDenied(authz.ReasonRefNotPermitted, "originJWT Disabled requires namespace label flareway.bhyoo.com/allow-origin-jwt-disable=true"),
		}, nil
	}
	scope, scopeErr := accessApplicationScope(application, &account)
	scopeOK := scopeErr == nil
	result, err := r.resolveApplicationTargets(ctx, application, &applications, &account, accountReady, scope, scopeOK)
	if err != nil {
		return accessApplicationContext{}, err
	}
	if scopeErr != nil && accountReady && (result.compilation.Accepted || !classifyAccessCompilationFault(application, result).Class.IsSecurity()) {
		result.scopeUnverified = true
		result.compilation = rejectedCompilation("RefNotPermitted", scopeErr.Error())
	}
	return result, nil
}

func (r *AccessApplicationReconciler) resolveApplicationTargets(
	ctx context.Context,
	application *v1alpha1.AccessApplication,
	applications *v1alpha1.AccessApplicationList,
	account *v1alpha1.CloudflareAccount,
	accountReady bool,
	scope flarecloudflare.AccessScope,
	scopeOK bool,
) (accessApplicationContext, error) {
	targetRes, err := r.resolveTargetGateways(ctx, application)
	if err != nil {
		return accessApplicationContext{}, err
	}
	if targetRes.invalidMessage != "" {
		return accessApplicationContext{
			account: account, accountReady: accountReady, scope: scope, scopeOK: scopeOK,
			compilation: rejectedCompilation("Invalid", targetRes.invalidMessage),
		}, nil
	}
	gatewayKeys := targetRes.gatewayKeys
	result := accessApplicationContext{
		account:             account,
		accountReady:        accountReady,
		tunnelAccountsMatch: true,
		scope:               scope,
		scopeOK:             scopeOK,
		compilation: gatewayapi.AccessApplicationCompilation{
			Accepted: true, Reason: "Accepted", Message: "Access application targets are valid",
		},
		gateways: gatewayKeys,
	}

	recordedTunnels := make(map[string]struct{}, len(application.Status.DataPlanes))
	for _, dp := range application.Status.DataPlanes {
		if dp.Tunnel != "" {
			recordedTunnels[dp.Tunnel] = struct{}{}
		}
	}
	checkRecordedAncestors := func() error {
		if (!targetInfrastructureUnavailable(result.compilation) && !result.compilation.NoTargetsResolved) ||
			accessApplicationGenerationBound(application) || application.Status.ObservedGeneration == 0 {
			return nil
		}
		lost, lostErr := r.recordedAncestorsLost(ctx, application)
		if lostErr != nil {
			return lostErr
		}
		result.recordedTargetLost = lost
		return nil
	}

	privateInputs := gatewayapi.Inputs{CloudflareAccount: account}
	if len(accessApplicationPrivateDestinations(application)) > 0 {
		privateInputs, err = r.privateAccessInputs(ctx, application, account)
		if err != nil {
			return accessApplicationContext{}, err
		}
	} else if len(application.Spec.Destinations) > 0 {
		var appNS corev1.Namespace
		if err := r.Get(ctx, types.NamespacedName{Name: application.Namespace}, &appNS); err != nil {
			return accessApplicationContext{}, fmt.Errorf("get AccessApplication namespace %q: %w", application.Namespace, err)
		}
		privateInputs.Namespaces = []corev1.Namespace{appNS}
	}
	if len(gatewayKeys) == 0 {
		if len(targetRes.missingRoutes) > 0 {
			if len(application.Spec.Destinations) > 0 {
				compiled := gatewayapi.CompileDeclaredAccessDestinations(privateInputs, application)
				if !compiled.Accepted {
					if targetRes.unattachedRoute || compiled.HasResolvedTargets {
						compiled.TargetLoss = gatewayapi.AccessTargetLossNone
					}
					result.compilation = compiled
					if err := checkRecordedAncestors(); err != nil {
						return accessApplicationContext{}, err
					}
					return result, nil
				}
			}
			failure := rejectedCompilation("TargetNotFound", fmt.Sprintf("the HTTPRoute %s was not found", targetRes.missingRoutes[0]))
			failure.NoTargetsResolved = len(application.Spec.Destinations) == 0 && !targetRes.unattachedRoute
			result.compilation = failure
			if err := checkRecordedAncestors(); err != nil {
				return accessApplicationContext{}, err
			}
			return result, nil
		}
		if targetRes.unattachedRoute {
			if len(application.Spec.Destinations) > 0 {
				compiled := gatewayapi.CompileDeclaredAccessDestinations(privateInputs, application)
				if !compiled.Accepted {
					compiled.NoTargetsResolved = false
					compiled.TargetLoss = gatewayapi.AccessTargetLossNone
					result.compilation = compiled
					if err := checkRecordedAncestors(); err != nil {
						return accessApplicationContext{}, err
					}
					return result, nil
				}
			}
			result.compilation = rejectedCompilation("TargetNotFound", "target HTTPRoute has no Gateway parentRefs")
			return result, nil
		}
		compiled := gatewayapi.CompileAccessApplication(privateInputs, application)
		result.compilation = compiled
		if err := checkRecordedAncestors(); err != nil {
			return accessApplicationContext{}, err
		}
		return result, nil
	}

	var (
		nonLossFailure     *gatewayapi.AccessApplicationCompilation
		targetLossFailure  *gatewayapi.AccessApplicationCompilation
		emptyFailure       *gatewayapi.AccessApplicationCompilation
		anyResolvedTargets bool
	)
	recordHardFailure := func(candidate gatewayapi.AccessApplicationCompilation) {
		copied := candidate
		if targetInfrastructureUnavailable(copied) {
			if targetLossFailure == nil {
				targetLossFailure = &copied
			}
			return
		}
		if nonLossFailure == nil {
			nonLossFailure = &copied
		}
	}
	if len(application.Spec.Destinations) > 0 {
		declared := gatewayapi.CompileDeclaredAccessDestinations(privateInputs, application)
		if !declared.Accepted {
			if declared.HasResolvedTargets {
				anyResolvedTargets = true
			}
			recordHardFailure(declared)
		} else if len(declared.Destinations) > 0 || declared.HasResolvedTargets {
			anyResolvedTargets = true
		}
	}
	for _, gatewayKey := range gatewayKeys {
		var gateway gatewayv1.Gateway
		if err := r.Get(ctx, gatewayKey, &gateway); err != nil {
			if apierrors.IsNotFound(err) {
				recordHardFailure(rejectedCompilationLoss(fmt.Sprintf("Gateway %s was not found", gatewayKey), gatewayapi.AccessTargetLossGateway))
				continue
			}
			return accessApplicationContext{}, fmt.Errorf("get target Gateway %s: %w", gatewayKey, err)
		}
		if !gateway.DeletionTimestamp.IsZero() {
			recordHardFailure(rejectedCompilationLoss(fmt.Sprintf("Gateway %s is deleting", gatewayKey), gatewayapi.AccessTargetLossGateway))
			continue
		}
		var gatewayClass gatewayv1.GatewayClass
		if err := r.Get(ctx, types.NamespacedName{Name: string(gateway.Spec.GatewayClassName)}, &gatewayClass); err != nil {
			if apierrors.IsNotFound(err) {
				recordHardFailure(rejectedCompilationLoss(fmt.Sprintf("GatewayClass %q was not found", gateway.Spec.GatewayClassName), gatewayapi.AccessTargetLossGatewayClass))
				continue
			}
			return accessApplicationContext{}, fmt.Errorf("get GatewayClass: %w", err)
		}
		if gatewayClass.Spec.ControllerName != gatewayapi.ControllerName {
			recordHardFailure(rejectedCompilationLoss(fmt.Sprintf("Gateway %s is not managed by Flareway", gatewayKey), gatewayapi.AccessTargetLossGatewayClass))
			continue
		}
		collector := &GatewayReconciler{Client: r.Client, Now: r.Now}
		config, err := collector.loadGatewayClassConfig(ctx, &gatewayClass)
		if err != nil {
			if isGatewayClassConfigInvalid(err) {
				recordHardFailure(rejectedCompilation("InvalidParameters", err.Error()))
				continue
			}
			return accessApplicationContext{}, err
		}
		inputs, _, err := collector.collectInputs(ctx, &gateway, &gatewayClass, config)
		if err != nil {
			return accessApplicationContext{}, err
		}
		tunnel, err := r.gatewayTunnel(ctx, &gateway)
		if err != nil {
			return accessApplicationContext{}, err
		}
		if tunnel == nil {
			recordHardFailure(rejectedCompilationLoss(fmt.Sprintf("CloudflareTunnel for Gateway %s was not found", gatewayKey), gatewayapi.AccessTargetLossTunnel))
			continue
		}
		if !tunnel.DeletionTimestamp.IsZero() {
			recordHardFailure(rejectedCompilationLoss(fmt.Sprintf("CloudflareTunnel %s/%s is deleting", tunnel.Namespace, tunnel.Name), gatewayapi.AccessTargetLossTunnel))
			continue
		}
		if tunnel.Spec.AccountRef.Name != account.Name {
			recordHardFailure(rejectedCompilationGrantDenied("RefNotPermitted", fmt.Sprintf("AccessApplication accountRef %q does not match target account %q", account.Name, tunnel.Spec.AccountRef.Name)))
			continue
		}
		_, isRecordedTunnel := recordedTunnels[tunnel.Name]
		tunnelInitialized := isRecordedTunnel || tunnel.Status.TunnelID != "" || tunnel.Status.AccountID != ""
		if tunnelInitialized &&
			((effectiveManagementPolicy(tunnel.Spec.ManagementPolicy) != v1alpha1.ManagementPolicyObserveOnly && !tunnel.Status.OwnershipVerified) ||
				tunnel.Status.AccountID == "" || tunnel.Status.AccountID != account.Spec.AccountID) {
			result.tunnelAccountsMatch = false
		}
		inputs.CloudflareTunnel = tunnel
		inputs.CloudflareAccount = account
		inputs.AccessApplications = slices.Clone(applications.Items)
		inputs.AUDSecrets, err = r.loadAUDSecrets(ctx, applications.Items, gatewayKey)
		if err != nil {
			return accessApplicationContext{}, err
		}
		enforceAUDRevocationLatches(tunnel, &inputs)
		_, statuses := gatewayapi.Translate(inputs)
		compiled, found := statuses.AccessApplications[client.ObjectKeyFromObject(application)]
		if !found {
			continue
		}
		if len(compiled.Destinations) > 0 || len(compiled.DataPlanes) > 0 || compiled.HasResolvedTargets {
			anyResolvedTargets = true
		}
		mergeAccessCompilation(&result.compilation, compiled)
		if !compiled.Accepted {
			if compiled.NoTargetsResolved {
				if emptyFailure == nil {
					copied := compiled
					emptyFailure = &copied
				}
				continue
			}
			recordHardFailure(compiled)
			continue
		}
	}
	if nonLossFailure != nil {
		failure := *nonLossFailure
		failure.NoTargetsResolved = false
		failure.TargetLoss = gatewayapi.AccessTargetLossNone
		result.compilation = failure
		return result, nil
	}
	if targetLossFailure != nil {
		failure := *targetLossFailure
		failure.NoTargetsResolved = false
		if anyResolvedTargets || targetRes.unattachedRoute {
			failure.TargetLoss = gatewayapi.AccessTargetLossNone
		}
		result.compilation = failure
		if err := checkRecordedAncestors(); err != nil {
			return accessApplicationContext{}, err
		}
		return result, nil
	}
	if len(targetRes.missingRoutes) > 0 {
		failure := rejectedCompilation("TargetNotFound", fmt.Sprintf("the HTTPRoute %s was not found", targetRes.missingRoutes[0]))
		failure.NoTargetsResolved = !anyResolvedTargets && !targetRes.unattachedRoute
		result.compilation = failure
		if err := checkRecordedAncestors(); err != nil {
			return accessApplicationContext{}, err
		}
		return result, nil
	}
	if emptyFailure != nil {
		failure := *emptyFailure
		failure.NoTargetsResolved = !anyResolvedTargets && !targetRes.unattachedRoute
		result.compilation = failure
		if err := checkRecordedAncestors(); err != nil {
			return accessApplicationContext{}, err
		}
		return result, nil
	}
	if len(result.compilation.Destinations) == 0 && result.compilation.Accepted {
		failure := rejectedCompilation("TargetNotFound", "no targetRef or destination resolves to an Access destination")
		failure.NoTargetsResolved = !anyResolvedTargets && !targetRes.unattachedRoute
		result.compilation = failure
		if err := checkRecordedAncestors(); err != nil {
			return accessApplicationContext{}, err
		}
	}
	return result, nil
}

func (r *AccessApplicationReconciler) privateAccessInputs(ctx context.Context, application *v1alpha1.AccessApplication, account *v1alpha1.CloudflareAccount) (gatewayapi.Inputs, error) {
	var namespaces corev1.NamespaceList
	if err := r.List(ctx, &namespaces); err != nil {
		return gatewayapi.Inputs{}, fmt.Errorf("list Namespaces for private destinations: %w", err)
	}
	var networkRoutes v1alpha1.NetworkRouteList
	if err := r.List(ctx, &networkRoutes, client.InNamespace(application.Namespace)); err != nil {
		return gatewayapi.Inputs{}, fmt.Errorf("list NetworkRoutes for private destinations: %w", err)
	}
	var hostnameRoutes v1alpha1.HostnameRouteList
	if err := r.List(ctx, &hostnameRoutes, client.InNamespace(application.Namespace)); err != nil {
		return gatewayapi.Inputs{}, fmt.Errorf("list HostnameRoutes for private destinations: %w", err)
	}
	var tunnels v1alpha1.CloudflareTunnelList
	if err := r.List(ctx, &tunnels); err != nil && !meta.IsNoMatchError(err) {
		return gatewayapi.Inputs{}, fmt.Errorf("list CloudflareTunnels for private destinations: %w", err)
	}
	var warpConnectors v1alpha1.WARPConnectorList
	if err := r.List(ctx, &warpConnectors); err != nil && !meta.IsNoMatchError(err) {
		return gatewayapi.Inputs{}, fmt.Errorf("list WARPConnectors for private destinations: %w", err)
	}
	return gatewayapi.Inputs{
		CloudflareAccount: account,
		Namespaces:        namespaces.Items,
		NetworkRoutes:     networkRoutes.Items,
		HostnameRoutes:    hostnameRoutes.Items,
		CloudflareTunnels: tunnels.Items,
		WARPConnectors:    warpConnectors.Items,
	}, nil
}

func accessApplicationScope(application *v1alpha1.AccessApplication, account *v1alpha1.CloudflareAccount) (flarecloudflare.AccessScope, error) {
	if application.Spec.Zone == "" {
		return flarecloudflare.AccessScope{}, nil
	}
	if !cloudflareAccountZonesReady(account) {
		return flarecloudflare.AccessScope{}, fmt.Errorf("zones for CloudflareAccount %q are not currently observed; zone %q cannot be resolved", account.Name, application.Spec.Zone)
	}
	zoneName := strings.ToLower(strings.TrimSuffix(application.Spec.Zone, "."))
	for _, zone := range account.Status.Verified.Zones {
		if strings.ToLower(strings.TrimSuffix(zone.Name, ".")) == zoneName {
			if zone.ID == "" {
				break
			}
			return flarecloudflare.AccessScope{ZoneID: zone.ID}, nil
		}
	}
	return flarecloudflare.AccessScope{}, fmt.Errorf("zone %q is not verified for CloudflareAccount %q", application.Spec.Zone, account.Name)
}

func (r *AccessApplicationReconciler) accessApplicationScopeForDeletion(ctx context.Context, account *v1alpha1.CloudflareAccount, application *v1alpha1.AccessApplication) (flarecloudflare.AccessScope, error) {
	if application.Status.ZoneID != "" {
		return flarecloudflare.AccessScope{ZoneID: application.Status.ZoneID}, nil
	}
	if application.Spec.Type == v1alpha1.AccessApplicationTypeProxyEndpoint {
		if r.Client != nil && application.UID != "" {
			checkpoint, err := r.proxyEndpointCheckpoint(ctx, application)
			if err != nil {
				return flarecloudflare.AccessScope{}, err
			}
			if checkpoint != nil && checkpoint.authenticated {
				if checkpoint.AccountID != "" && account.Spec.AccountID != "" && checkpoint.AccountID != account.Spec.AccountID {
					return flarecloudflare.AccessScope{}, proxyEndpointAccountConflict(*checkpoint, account.Spec.AccountID)
				}
				return checkpoint.scope(), nil
			}
			attempt, verified, err := r.parseVerifiedRemoteAttempt(ctx, application, account.Spec.AccountID)
			if err != nil {
				return flarecloudflare.AccessScope{}, err
			}
			if verified && attempt.ZoneID != nil &&
				(application.Status.ApplicationID == "" || attempt.ManagedProxyID == application.Status.ApplicationID) {
				return flarecloudflare.AccessScope{ZoneID: *attempt.ZoneID}, nil
			}
		}
		return accessApplicationScope(application, account)
	}
	if accessApplicationZoneRecorded(application) {
		return flarecloudflare.AccessScope{}, nil
	}
	attempt, verified, err := r.parseVerifiedRemoteAttempt(ctx, application, account.Spec.AccountID)
	if err != nil {
		return flarecloudflare.AccessScope{}, err
	}
	if verified && attempt.ZoneID != nil {
		return flarecloudflare.AccessScope{ZoneID: *attempt.ZoneID}, nil
	}
	return accessApplicationScope(application, account)
}

func (r *AccessApplicationReconciler) accessApplicationCleanupScopes(
	ctx context.Context,
	remote AccessApplicationCloudflareClient,
	account *v1alpha1.CloudflareAccount,
	application *v1alpha1.AccessApplication,
) ([]flarecloudflare.AccessScope, flarecloudflare.AccessScope, error) {
	primary, err := r.accessApplicationScopeForDeletion(ctx, account, application)
	if err != nil {
		return nil, primary, err
	}
	primary, err = r.resolveTagCapableCleanupScope(ctx, remote, account.Spec.AccountID, application, primary)
	if err != nil {
		return nil, primary, err
	}
	scopes := []flarecloudflare.AccessScope{primary}
	appendScope := func(zoneID string) {
		for _, existing := range scopes {
			if existing.ZoneID == zoneID {
				return
			}
		}
		scopes = append(scopes, flarecloudflare.AccessScope{ZoneID: zoneID})
	}
	attempt, verified, err := r.parseVerifiedRemoteAttempt(ctx, application, account.Spec.AccountID)
	if err != nil {
		return nil, primary, err
	}
	if verified {
		if attempt.ZoneID != nil {
			appendScope(*attempt.ZoneID)
		}
		if attempt.PendingZoneID != nil {
			appendScope(*attempt.PendingZoneID)
		}
	}
	return scopes, primary, nil
}

func (r *AccessApplicationReconciler) resolveTagCapableCleanupScope(
	ctx context.Context,
	remote AccessApplicationCloudflareClient,
	accountID string,
	application *v1alpha1.AccessApplication,
	specScope flarecloudflare.AccessScope,
) (flarecloudflare.AccessScope, error) {
	if application.Spec.Type == v1alpha1.AccessApplicationTypeProxyEndpoint ||
		accessApplicationZoneRecorded(application) {
		return specScope, nil
	}
	attempt, verified, err := r.parseVerifiedRemoteAttempt(ctx, application, accountID)
	if err != nil {
		return specScope, err
	}
	if verified && attempt.ZoneID != nil {
		return flarecloudflare.AccessScope{ZoneID: *attempt.ZoneID}, nil
	}
	if !hasRecordedRemoteReference(application) || specScope.ZoneID == "" {
		return specScope, nil
	}
	ownerTag, _, err := r.accessIdentity(ctx, application)
	if err != nil {
		return specScope, err
	}
	signingKey, ownerTags, _, err := r.accessOwnerTags(ctx, application, ownerTag)
	if err != nil {
		return specScope, err
	}
	includeUnownedStatus := false
	acctApps, err := remote.ListAccessApplications(ctx, flarecloudflare.AccessScope{})
	if err != nil {
		return specScope, fmt.Errorf("list Access applications in account scope for legacy cleanup: %w", err)
	}
	if _, found := matchRemoteInRecordedScope(application, acctApps, ownerTags, signingKey, includeUnownedStatus); found {
		matched := flarecloudflare.AccessScope{}
		if err := r.checkpointVerifiedAttemptScope(ctx, application, accountID, matched); err != nil {
			return specScope, err
		}
		return matched, nil
	}
	zoneApps, err := remote.ListAccessApplications(ctx, specScope)
	if err != nil {
		return specScope, fmt.Errorf("list Access applications in zone %q for legacy cleanup: %w", specScope.ZoneID, err)
	}
	if _, found := matchRemoteInRecordedScope(application, zoneApps, ownerTags, signingKey, true); found {
		if err := r.checkpointVerifiedAttemptScope(ctx, application, accountID, specScope); err != nil {
			return specScope, err
		}
		return specScope, nil
	}
	return specScope, faults.New(faults.ClassOwnershipConflict, "Conflict", fmt.Sprintf("ownership conflict: AccessApplication status identifies Access applications without recording their zone, and they are in neither zone %q nor the account scope; restore spec.zone to the zone they were created in",
		specScope.ZoneID))
}

func applicationRequiresPlatformObjectGrant(application *v1alpha1.AccessApplication) bool {
	if application == nil {
		return false
	}
	if application.Spec.ExternalRef != nil {
		return true
	}
	for _, child := range application.Spec.Bypass.Children {
		if child.ExternalRef != nil || (child.PolicyRef != nil && child.PolicyRef.ExternalRef != nil) {
			return true
		}
	}
	for _, dest := range application.Spec.Destinations {
		switch dest.Type {
		case v1alpha1.AccessApplicationDestinationViaMCPServerPortal,
			v1alpha1.AccessApplicationDestinationWorker,
			v1alpha1.AccessApplicationDestinationPreviewWorker,
			v1alpha1.AccessApplicationDestinationAllWorkers,
			v1alpha1.AccessApplicationDestinationAllPreviewWorkers:
			return true
		}
	}
	return false
}

func accessApplicationPrivateDestinations(application *v1alpha1.AccessApplication) []v1alpha1.AccessPrivateDestinationSpec {
	result := make([]v1alpha1.AccessPrivateDestinationSpec, 0)
	for _, destination := range application.Spec.Destinations {
		if destination.Type == v1alpha1.AccessApplicationDestinationPrivate && destination.Private != nil {
			result = append(result, *destination.Private)
		}
	}
	return result
}

func (r *AccessApplicationReconciler) preparePrivateTunnelLedger(ctx context.Context, application *v1alpha1.AccessApplication) ([]string, error) {
	desired, err := r.currentPrivateTunnelKeys(ctx, application)
	if err != nil {
		return nil, err
	}
	existing, err := r.privateTunnelLedger(ctx, application)
	if err != nil {
		return nil, err
	}
	union := append(slices.Clone(existing), desired...)
	slices.Sort(union)
	union = slices.Compact(union)
	if err := r.setPrivateTunnelLedger(ctx, application, union); err != nil {
		return nil, err
	}
	return desired, nil
}

func (r *AccessApplicationReconciler) commitPrivateTunnelLedger(ctx context.Context, application *v1alpha1.AccessApplication, desired []string) error {
	existing, err := r.privateTunnelLedger(ctx, application)
	if err != nil {
		return err
	}
	return r.reconcilePrivateTunnelLedger(ctx, application, existing, desired)
}

func (r *AccessApplicationReconciler) deletePrivateTunnelLedger(ctx context.Context, application *v1alpha1.AccessApplication) error {
	return r.setPrivateTunnelLedger(ctx, application, nil)
}

type bypassOrphanLedgerRecord struct {
	LatchDigest  string   `json:"latchDigest,omitempty"`
	IDs          []string `json:"ids,omitempty"`
	CompletedIDs []string `json:"completedIds,omitempty"`
}

func bypassOrphanLedgerSecretName(uid types.UID) string {
	return "bypass-orphans-" + string(uid)
}

func accessApplicationRevocationLatchDigest(application *v1alpha1.AccessApplication) string {
	if application == nil || application.UID == "" {
		return ""
	}
	latch, ok := gatewayapi.ParseAccessRevocationLatch(application.Annotations[accessApplicationRevocationAnnotation])
	if !ok {
		return ""
	}
	return gatewayapi.AccessRevocationLatchDigest(application.UID, latch.Claims)
}

func (r *AccessApplicationReconciler) readBypassOrphanLedgerRecord(ctx context.Context, application *v1alpha1.AccessApplication) (*bypassOrphanLedgerRecord, bool, error) {
	if r.Client == nil || application.UID == "" {
		return nil, false, nil
	}
	var secret corev1.Secret
	err := r.Get(ctx, types.NamespacedName{Namespace: r.operatorNamespace(), Name: bypassOrphanLedgerSecretName(application.UID)}, &secret)
	if apierrors.IsNotFound(err) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, fmt.Errorf("get bypass orphan ledger Secret: %w", err)
	}
	record, err := validateBypassOrphanLedgerSecret(&secret, application)
	if err != nil {
		return nil, false, err
	}
	return &record, true, nil
}

// bypassOrphanLedgerState separates pending orphan intents (which only apply to
// the matching revocation latch) from completed marker-stripped orphan IDs
// (which remain stripped across latch clears and active recovery).
func (r *AccessApplicationReconciler) bypassOrphanLedgerState(ctx context.Context, application *v1alpha1.AccessApplication) (map[string]struct{}, map[string]struct{}, error) {
	record, found, err := r.readBypassOrphanLedgerRecord(ctx, application)
	if err != nil || !found {
		return nil, nil, err
	}
	var completed map[string]struct{}
	if len(record.CompletedIDs) > 0 {
		completed = make(map[string]struct{}, len(record.CompletedIDs))
		for _, id := range record.CompletedIDs {
			completed[id] = struct{}{}
		}
	}
	if record.LatchDigest != accessApplicationRevocationLatchDigest(application) {
		return nil, completed, nil
	}
	var pending map[string]struct{}
	if len(record.IDs) > 0 {
		pending = make(map[string]struct{}, len(record.IDs))
		for _, id := range record.IDs {
			pending[id] = struct{}{}
		}
	}
	return pending, completed, nil
}

func validateBypassOrphanLedgerSecret(secret *corev1.Secret, application *v1alpha1.AccessApplication) (bypassOrphanLedgerRecord, error) {
	if secret.Type != corev1.SecretTypeOpaque {
		return bypassOrphanLedgerRecord{}, fmt.Errorf("bypass orphan ledger Secret has unexpected type %q", secret.Type)
	}
	if !namespacedLabelMatches(secret.Labels, accessApplicationBypassOrphansLabel, application.Namespace, application.Name) {
		return bypassOrphanLedgerRecord{}, errors.New("bypass orphan ledger Secret has an invalid application label")
	}
	if string(secret.Data[v1alpha1.AccessApplicationNamespacedNameSecretKey]) != application.Namespace+"/"+application.Name {
		return bypassOrphanLedgerRecord{}, errors.New("bypass orphan ledger Secret has a mismatched application name entry")
	}
	return parseBypassOrphanRecord(secret.Data[accessApplicationBypassOrphansKey])
}

func parseBypassOrphanRecord(raw []byte) (bypassOrphanLedgerRecord, error) {
	if len(raw) == 0 {
		return bypassOrphanLedgerRecord{}, errors.New("bypass orphan ledger is empty")
	}
	var record bypassOrphanLedgerRecord
	if err := json.Unmarshal(raw, &record); err != nil {
		return bypassOrphanLedgerRecord{}, fmt.Errorf("decode bypass orphan ledger: %w", err)
	}
	for _, id := range record.IDs {
		if id == "" {
			return bypassOrphanLedgerRecord{}, errors.New("bypass orphan ledger contains an empty application ID")
		}
	}
	for _, id := range record.CompletedIDs {
		if id == "" {
			return bypassOrphanLedgerRecord{}, errors.New("bypass orphan ledger contains an empty completed application ID")
		}
	}
	return record, nil
}

func (r *AccessApplicationReconciler) setBypassOrphanLedger(ctx context.Context, application *v1alpha1.AccessApplication, ids map[string]struct{}) error {
	return r.setBypassOrphanLedgerState(ctx, application, ids, nil)
}

func (r *AccessApplicationReconciler) setBypassOrphanLedgerState(
	ctx context.Context,
	application *v1alpha1.AccessApplication,
	ids map[string]struct{},
	completedIDs map[string]struct{},
) error {
	return r.setBypassOrphanLedgerStateWithDigest(ctx, application, accessApplicationRevocationLatchDigest(application), ids, completedIDs)
}

func (r *AccessApplicationReconciler) setBypassOrphanLedgerStateWithDigest(
	ctx context.Context,
	application *v1alpha1.AccessApplication,
	digest string,
	ids map[string]struct{},
	completedIDs map[string]struct{},
) error {
	if r.Client == nil || application.UID == "" {
		return nil
	}
	keys := sortedStringKeys(ids)
	completedKeys := sortedStringKeys(completedIDs)
	key := types.NamespacedName{Namespace: r.operatorNamespace(), Name: bypassOrphanLedgerSecretName(application.UID)}
	var secret corev1.Secret
	getErr := r.Get(ctx, key, &secret)
	if len(keys) == 0 && len(completedKeys) == 0 {
		if apierrors.IsNotFound(getErr) {
			return nil
		}
		if getErr != nil {
			return fmt.Errorf("get bypass orphan ledger Secret for deletion: %w", getErr)
		}
		if _, err := validateBypassOrphanLedgerSecret(&secret, application); err != nil {
			return err
		}
		uid, resourceVersion := secret.UID, secret.ResourceVersion
		if err := r.Delete(ctx, &secret, client.Preconditions{UID: &uid, ResourceVersion: &resourceVersion}); err != nil && !apierrors.IsNotFound(err) {
			return fmt.Errorf("delete bypass orphan ledger Secret: %w", err)
		}
		return nil
	}
	if getErr == nil {
		current, err := validateBypassOrphanLedgerSecret(&secret, application)
		if err != nil {
			return err
		}
		if current.LatchDigest == digest {
			slices.Sort(current.IDs)
			slices.Sort(current.CompletedIDs)
			if slices.Equal(slices.Compact(current.IDs), keys) && slices.Equal(slices.Compact(current.CompletedIDs), completedKeys) {
				return nil
			}
		}
	}
	payload, err := json.Marshal(bypassOrphanLedgerRecord{LatchDigest: digest, IDs: keys, CompletedIDs: completedKeys})
	if err != nil {
		return fmt.Errorf("encode bypass orphan ledger: %w", err)
	}
	labels := map[string]string{accessApplicationBypassOrphansLabel: namespacedLabelValue(application.Namespace, application.Name)}
	data := map[string][]byte{
		accessApplicationBypassOrphansKey:                payload,
		v1alpha1.AccessApplicationNamespacedNameSecretKey: []byte(application.Namespace + "/" + application.Name),
	}
	if apierrors.IsNotFound(getErr) {
		secret = corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{Name: key.Name, Namespace: key.Namespace, Labels: labels},
			Type:       corev1.SecretTypeOpaque,
			Data:       data,
		}
		if err := r.Create(ctx, &secret); err != nil {
			return fmt.Errorf("create bypass orphan ledger Secret: %w", err)
		}
		return nil
	}
	if getErr != nil {
		return fmt.Errorf("get bypass orphan ledger Secret: %w", getErr)
	}
	before := secret.DeepCopy()
	secret.Labels = labels
	secret.Type = corev1.SecretTypeOpaque
	secret.Data = data
	if err := r.Patch(ctx, &secret, client.MergeFromWithOptions(before, client.MergeFromWithOptimisticLock{})); err != nil {
		return fmt.Errorf("update bypass orphan ledger Secret: %w", err)
	}
	return nil
}

func appendUniqueAccessScope(scopes []flarecloudflare.AccessScope, seen map[string]struct{}, scope flarecloudflare.AccessScope) []flarecloudflare.AccessScope {
	if _, exists := seen[scope.ZoneID]; exists {
		return scopes
	}
	seen[scope.ZoneID] = struct{}{}
	return append(scopes, scope)
}

func bypassChildNameForStatus(application *v1alpha1.AccessApplication, status v1alpha1.AccessBypassApplicationStatus) string {
	if status.Name != "" {
		return status.Name
	}
	return bypassChildApplicationName(accessApplicationRemoteName(application), status.Hostname, status.Path)
}

func bypassChildMarkersDetached(child flarecloudflare.AccessApplication, expectedName string, ownerTags, bypassTags []string) bool {
	if expectedName == "" || child.Name != expectedName || child.Type != flarecloudflare.AccessApplicationTypeSelfHosted {
		return false
	}
	if hasAccessTag(child.Tags, accessManagedTag) || hasAnyAccessTag(child.Tags, ownerTags) || hasAnyAccessTag(child.Tags, bypassTags) {
		return false
	}
	for _, tag := range child.Tags {
		if strings.HasPrefix(tag, accessOwnerTagPrefix) || strings.HasPrefix(tag, accessBypassTagPrefix) {
			return false
		}
	}
	return true
}

func (r *AccessApplicationReconciler) accessStrictOwnerTags(
	ctx context.Context,
	application *v1alpha1.AccessApplication,
	ownerTag string,
	clusterID string,
) ([]byte, []string, error) {
	ownerTags := []string{ownerTag}
	if r.Client == nil {
		return nil, ownerTags, nil
	}
	key, err := r.accessOwnershipKey(ctx)
	if err != nil {
		return nil, nil, fmt.Errorf("ownership key unavailable: %w", err)
	}
	if len(key) == 0 {
		return nil, ownerTags, nil
	}
	if clusterID == "" {
		clusterID, err = r.accessClusterID(ctx)
		if err != nil {
			return nil, nil, fmt.Errorf("cluster ID unavailable: %w", err)
		}
	}
	signedTag := flarecloudflare.SignAccessOwnerTag(key, clusterID, application.Namespace, application.Name, application.UID)
	if signedTag != "" && signedTag != ownerTag {
		ownerTags = append(ownerTags, signedTag)
	}
	return key, ownerTags, nil
}

// reconcileBypassOrphansOnActiveRecovery trims already-detached Orphan bypass
// children from Status.BypassApplications before active bypass reconciliation
// checks ownership markers. Completed entries are trimmed immediately; pending
// entries without a completion write are rechecked remotely so positively
// detached children record completion while still-owned or ambiguous children
// keep their binding.
func (r *AccessApplicationReconciler) reconcileBypassOrphansOnActiveRecovery(
	ctx context.Context,
	remote AccessApplicationCloudflareClient,
	activeScope flarecloudflare.AccessScope,
	account *v1alpha1.CloudflareAccount,
	application *v1alpha1.AccessApplication,
) error {
	if len(application.Status.BypassApplications) == 0 {
		return nil
	}
	record, found, err := r.readBypassOrphanLedgerRecord(ctx, application)
	if err != nil || !found {
		return err
	}
	statusByID := make(map[string]v1alpha1.AccessBypassApplicationStatus, len(application.Status.BypassApplications))
	for _, status := range application.Status.BypassApplications {
		if status.ApplicationID != "" {
			statusByID[status.ApplicationID] = status
		}
	}
	completedSet := make(map[string]struct{}, len(record.CompletedIDs))
	for _, id := range record.CompletedIDs {
		completedSet[id] = struct{}{}
	}
	pendingAllSet := make(map[string]struct{}, len(record.IDs))
	var pendingRecheck []string
	for _, id := range record.IDs {
		pendingAllSet[id] = struct{}{}
		if _, done := completedSet[id]; done {
			continue
		}
		if _, inStatus := statusByID[id]; inStatus {
			pendingRecheck = append(pendingRecheck, id)
		}
	}
	if len(pendingRecheck) > 0 {
		ownerTag, clusterID, err := r.accessIdentity(ctx, application)
		if err != nil {
			return err
		}
		signingKey, ownerTags, err := r.accessStrictOwnerTags(ctx, application, ownerTag, clusterID)
		if err != nil {
			return fmt.Errorf("recheck pending orphan bypass Access applications: %w", err)
		}

		seenScopes := make(map[string]struct{})
		scopes := appendUniqueAccessScope(nil, seenScopes, activeScope)
		if application.Status.ZoneID != "" {
			scopes = appendUniqueAccessScope(scopes, seenScopes, flarecloudflare.AccessScope{ZoneID: application.Status.ZoneID})
		}
		if application.Spec.Type == v1alpha1.AccessApplicationTypeProxyEndpoint {
			for _, bypassScope := range proxyEndpointBypassScopes(activeScope, application) {
				scopes = appendUniqueAccessScope(scopes, seenScopes, bypassScope)
			}
			if cleanupScope, _, scopeErr := r.accessApplicationScopeForCleanup(ctx, application, account); scopeErr == nil {
				for _, bypassScope := range proxyEndpointBypassScopes(cleanupScope, application) {
					scopes = appendUniqueAccessScope(scopes, seenScopes, bypassScope)
				}
			}
		}

		newlyCompleted := false
		for _, id := range pendingRecheck {
			status := statusByID[id]
			childName := bypassChildNameForStatus(application, status)
			markers := accessBypassMarkersForOwners(signingKey, ownerTags, childName)
			for _, checkScope := range scopes {
				child, getErr := remote.GetAccessApplication(ctx, checkScope, id)
				if isRemoteNotFound(getErr) {
					continue
				}
				if getErr != nil {
					return fmt.Errorf("recheck pending orphan bypass Access application %s: %w", id, getErr)
				}
				if bypassChildMarkersDetached(child, childName, ownerTags, markers) {
					completedSet[id] = struct{}{}
					newlyCompleted = true
				}
				break
			}
		}
		if newlyCompleted {
			if err := r.setBypassOrphanLedgerStateWithDigest(ctx, application, record.LatchDigest, pendingAllSet, completedSet); err != nil {
				return err
			}
		}
	}
	if len(completedSet) == 0 {
		return nil
	}
	return r.trimOrphanedBypassStatus(ctx, application, completedSet)
}

func (r *AccessApplicationReconciler) deleteBypassOrphanLedger(ctx context.Context, application *v1alpha1.AccessApplication) error {
	return r.setBypassOrphanLedgerState(ctx, application, nil, nil)
}

type proxyEndpointCheckpointCleanupRecord struct {
	UID             string `json:"uid,omitempty"`
	ResourceVersion string `json:"resourceVersion"`
	DataDigest      string `json:"dataDigest"`
	Signature       string `json:"signature"`
}

func proxyEndpointCheckpointCleanupPayload(appUID, secretUID types.UID, resourceVersion, dataDigest string) []byte {
	return []byte("proxy-checkpoint-cleanup:" + string(appUID) + "\x00" + string(secretUID) + "\x00" + resourceVersion + "\x00" + dataDigest)
}

func (r *AccessApplicationReconciler) clearProxyEndpointCheckpointCleanupAnnotation(ctx context.Context, application *v1alpha1.AccessApplication) error {
	if application.Annotations[accessApplicationCheckpointCleanupAnnotation] == "" {
		return nil
	}
	before := application.DeepCopy()
	delete(application.Annotations, accessApplicationCheckpointCleanupAnnotation)
	if err := r.Patch(ctx, application, client.MergeFrom(before)); err != nil && !apierrors.IsNotFound(err) {
		return fmt.Errorf("clear ProxyEndpoint checkpoint cleanup marker: %w", err)
	}
	return nil
}

func (r *AccessApplicationReconciler) markProxyEndpointCheckpointCleanup(ctx context.Context, application *v1alpha1.AccessApplication, verifiedCheckpoint *corev1.Secret) error {
	if application.Spec.Type != v1alpha1.AccessApplicationTypeProxyEndpoint || application.UID == "" || r.Client == nil {
		return nil
	}
	if verifiedCheckpoint == nil {
		return r.clearProxyEndpointCheckpointCleanupAnnotation(ctx, application)
	}
	if verifiedCheckpoint.ResourceVersion == "" {
		return errors.New("refuse to mark ProxyEndpoint checkpoint cleanup without a persisted Secret resourceVersion")
	}
	signingKey, err := r.accessOwnershipKey(ctx)
	if err != nil {
		return fmt.Errorf("sign ProxyEndpoint checkpoint cleanup marker: ownership key unavailable: %w", err)
	}
	if len(signingKey) == 0 {
		return errors.New("refuse to mark ProxyEndpoint checkpoint cleanup without an ownership key")
	}
	dataDigest := proxyEndpointSecretDataDigest(verifiedCheckpoint.Data)
	payload := proxyEndpointCheckpointCleanupPayload(application.UID, verifiedCheckpoint.UID, verifiedCheckpoint.ResourceVersion, dataDigest)
	encoded, err := json.Marshal(proxyEndpointCheckpointCleanupRecord{
		UID:             string(verifiedCheckpoint.UID),
		ResourceVersion: verifiedCheckpoint.ResourceVersion,
		DataDigest:      dataDigest,
		Signature:       string(proxyEndpointCheckpointSignature(signingKey, application.UID, payload)),
	})
	if err != nil {
		return fmt.Errorf("encode ProxyEndpoint checkpoint cleanup marker: %w", err)
	}
	value := string(encoded)
	if application.Annotations[accessApplicationCheckpointCleanupAnnotation] == value {
		return nil
	}
	before := application.DeepCopy()
	if application.Annotations == nil {
		application.Annotations = make(map[string]string)
	}
	application.Annotations[accessApplicationCheckpointCleanupAnnotation] = value
	if err := r.Patch(ctx, application, client.MergeFrom(before)); err != nil {
		return fmt.Errorf("mark ProxyEndpoint checkpoint cleanup pending: %w", err)
	}
	return nil
}

func (r *AccessApplicationReconciler) completeProxyEndpointCheckpointCleanup(ctx context.Context, application *v1alpha1.AccessApplication) error {
	raw := application.Annotations[accessApplicationCheckpointCleanupAnnotation]
	if raw == "" {
		return nil
	}
	if application.Status.ApplicationID != "" || len(application.Status.BypassApplications) > 0 || applicationProgrammed(application) {
		// Cleared status never committed before returning to active mode: keep
		// the signed checkpoint Secret so active recovery replaces cleanly.
		return r.clearProxyEndpointCheckpointCleanupAnnotation(ctx, application)
	}
	var record proxyEndpointCheckpointCleanupRecord
	if err := json.Unmarshal([]byte(raw), &record); err != nil {
		return faults.WrapMessage(faults.ClassOwnershipConflict, "Conflict", fmt.Sprintf("ownership conflict: invalid ProxyEndpoint checkpoint cleanup marker: %v", err), err)
	}
	if record.ResourceVersion == "" || record.DataDigest == "" || record.Signature == "" {
		return faults.New(faults.ClassOwnershipConflict, "Conflict", "ownership conflict: incomplete ProxyEndpoint checkpoint cleanup marker")
	}
	payload := proxyEndpointCheckpointCleanupPayload(application.UID, types.UID(record.UID), record.ResourceVersion, record.DataDigest)
	signed, err := r.proxyEndpointCheckpointSigned(ctx, application.UID, payload, []byte(record.Signature))
	if err != nil {
		return err
	}
	if !signed {
		return faults.New(faults.ClassOwnershipConflict, "Conflict", "ownership conflict: ProxyEndpoint checkpoint cleanup marker carries a signature that does not verify")
	}
	if err := r.deleteProxyEndpointCheckpointSecret(ctx, application, types.UID(record.UID), record.ResourceVersion, record.DataDigest, true); err != nil {
		return err
	}
	return r.clearProxyEndpointCheckpointCleanupAnnotation(ctx, application)
}

func (r *AccessApplicationReconciler) trimOrphanedBypassStatus(ctx context.Context, application *v1alpha1.AccessApplication, orphanedIDs map[string]struct{}) error {
	if len(orphanedIDs) == 0 {
		return nil
	}
	filtered := filterBypassStatuses(application.Status.BypassApplications, orphanedIDs)
	application.Status.BypassApplications = filtered
	if r.Client == nil {
		return nil
	}
	err := retry.RetryOnConflict(retry.DefaultBackoff, func() error {
		var current v1alpha1.AccessApplication
		if err := r.Get(ctx, client.ObjectKeyFromObject(application), &current); err != nil {
			return err
		}
		updated := filterBypassStatuses(current.Status.BypassApplications, orphanedIDs)
		if len(updated) == len(current.Status.BypassApplications) {
			return nil
		}
		before := current.DeepCopy()
		current.Status.BypassApplications = updated
		return r.Status().Patch(ctx, &current, client.MergeFrom(before))
	})
	if apierrors.IsNotFound(err) {
		return nil
	}
	return err
}

func filterBypassStatuses(values []v1alpha1.AccessBypassApplicationStatus, excludeIDs map[string]struct{}) []v1alpha1.AccessBypassApplicationStatus {
	if len(values) == 0 || len(excludeIDs) == 0 {
		return values
	}
	var kept []v1alpha1.AccessBypassApplicationStatus
	for _, value := range values {
		if _, excluded := excludeIDs[value.ApplicationID]; !excluded {
			kept = append(kept, value)
		}
	}
	return kept
}

func (r *AccessApplicationReconciler) currentPrivateTunnelKeys(ctx context.Context, application *v1alpha1.AccessApplication) ([]string, error) {
	privateDestinations := accessApplicationPrivateDestinations(application)
	keys := make([]string, 0, len(privateDestinations))
	for _, destination := range privateDestinations {
		if destination.NetworkRouteRef != nil {
			var route v1alpha1.NetworkRoute
			if err := r.Get(ctx, types.NamespacedName{Namespace: application.Namespace, Name: destination.NetworkRouteRef.Name}, &route); err != nil {
				return nil, fmt.Errorf("get NetworkRoute for private tunnel ledger: %w", err)
			}
			if key, ok := privateRouteTunnelKey(route.Namespace, route.Spec.TunnelRef); ok {
				keys = append(keys, key)
			}
		}
		if destination.HostnameRouteRef != nil {
			var route v1alpha1.HostnameRoute
			if err := r.Get(ctx, types.NamespacedName{Namespace: application.Namespace, Name: destination.HostnameRouteRef.Name}, &route); err != nil {
				return nil, fmt.Errorf("get HostnameRoute for private tunnel ledger: %w", err)
			}
			if key, ok := privateRouteTunnelKey(route.Namespace, route.Spec.TunnelRef); ok {
				keys = append(keys, key)
			}
		}
	}
	slices.Sort(keys)
	return slices.Compact(keys), nil
}

func privateRouteTunnelKey(routeNamespace string, reference v1alpha1.TunnelReference) (string, bool) {
	if reference.Kind != "" && reference.Kind != v1alpha1.TunnelReferenceKindCloudflareTunnel {
		return "", false
	}
	namespace := reference.Namespace
	if namespace == "" {
		namespace = routeNamespace
	}
	return namespace + "/" + reference.Name, true
}

func (r *AccessApplicationReconciler) partialDrainPrivateTunnelLedger(ctx context.Context, application *v1alpha1.AccessApplication) error {
	existing, err := r.privateTunnelLedger(ctx, application)
	if err != nil || len(existing) == 0 {
		return err
	}
	active, err := r.activePrivateTunnelKeys(ctx, application)
	if err != nil {
		return err
	}
	return r.reconcilePrivateTunnelLedger(ctx, application, existing, active)
}

func (r *AccessApplicationReconciler) reconcilePrivateTunnelLedger(ctx context.Context, application *v1alpha1.AccessApplication, existing, active []string) error {
	activeSet := make(map[string]struct{}, len(active))
	remaining := make([]string, 0, len(active)+len(existing))
	for _, key := range active {
		if _, seen := activeSet[key]; !seen {
			activeSet[key] = struct{}{}
			remaining = append(remaining, key)
		}
	}
	for _, key := range existing {
		if _, isActive := activeSet[key]; isActive {
			continue
		}
		verified, err := r.tunnel403Verified(ctx, application, key)
		if err != nil {
			return err
		}
		if !verified {
			remaining = append(remaining, key)
		}
	}
	slices.Sort(remaining)
	remaining = slices.Compact(remaining)
	if slices.Equal(remaining, existing) {
		return nil
	}
	return r.setPrivateTunnelLedger(ctx, application, remaining)
}

func (r *AccessApplicationReconciler) activePrivateTunnelKeys(ctx context.Context, application *v1alpha1.AccessApplication) ([]string, error) {
	privateDestinations := accessApplicationPrivateDestinations(application)
	keys := make([]string, 0, len(privateDestinations))
	for _, destination := range privateDestinations {
		var key string
		var ok bool
		if destination.NetworkRouteRef != nil {
			var route v1alpha1.NetworkRoute
			err := r.Get(ctx, types.NamespacedName{Namespace: application.Namespace, Name: destination.NetworkRouteRef.Name}, &route)
			if apierrors.IsNotFound(err) {
				continue
			}
			if err != nil {
				return nil, fmt.Errorf("get NetworkRoute for private tunnel ledger drain: %w", err)
			}
			if !route.DeletionTimestamp.IsZero() {
				continue
			}
			key, ok = privateRouteTunnelKey(route.Namespace, route.Spec.TunnelRef)
		} else if destination.HostnameRouteRef != nil {
			var route v1alpha1.HostnameRoute
			err := r.Get(ctx, types.NamespacedName{Namespace: application.Namespace, Name: destination.HostnameRouteRef.Name}, &route)
			if apierrors.IsNotFound(err) {
				continue
			}
			if err != nil {
				return nil, fmt.Errorf("get HostnameRoute for private tunnel ledger drain: %w", err)
			}
			if !route.DeletionTimestamp.IsZero() {
				continue
			}
			key, ok = privateRouteTunnelKey(route.Namespace, route.Spec.TunnelRef)
		}
		if !ok {
			continue
		}
		tunnelNS, tunnelName, split := strings.Cut(key, "/")
		if !split {
			continue
		}
		var tunnel v1alpha1.CloudflareTunnel
		err := r.Get(ctx, types.NamespacedName{Namespace: tunnelNS, Name: tunnelName}, &tunnel)
		if apierrors.IsNotFound(err) {
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("get CloudflareTunnel %s for private tunnel ledger drain: %w", key, err)
		}
		if !tunnel.DeletionTimestamp.IsZero() {
			continue
		}
		keys = append(keys, key)
	}
	slices.Sort(keys)
	return slices.Compact(keys), nil
}

func (r *AccessApplicationReconciler) privateTunnelLedger(ctx context.Context, application *v1alpha1.AccessApplication) ([]string, error) {
	var secret corev1.Secret
	err := r.Get(ctx, types.NamespacedName{Namespace: r.operatorNamespace(), Name: privateTunnelLedgerSecretName(application.UID)}, &secret)
	if apierrors.IsNotFound(err) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("get private tunnel ledger Secret: %w", err)
	}
	if !namespacedLabelMatches(secret.Labels, accessApplicationPrivateTunnelsLabel, application.Namespace, application.Name) {
		return nil, errors.New("private tunnel ledger Secret has an invalid application label")
	}
	return parsePrivateTunnelKeys(secret.Data[accessApplicationPrivateTunnelsKey])
}

func parsePrivateTunnelKeys(raw []byte) ([]string, error) {
	if len(raw) == 0 {
		return nil, errors.New("private tunnel ledger is empty")
	}
	var keys []string
	if err := json.Unmarshal(raw, &keys); err != nil {
		return nil, fmt.Errorf("decode private tunnel ledger: %w", err)
	}
	for _, key := range keys {
		namespace, name, found := strings.Cut(key, "/")
		if !found || namespace == "" || name == "" || strings.Contains(name, "/") {
			return nil, fmt.Errorf("private tunnel ledger contains invalid key %q", key)
		}
	}
	slices.Sort(keys)
	return slices.Compact(keys), nil
}

func privateTunnelLedgerSecretName(uid types.UID) string {
	return "private-tunnels-" + string(uid)
}

func (r *AccessApplicationReconciler) setPrivateTunnelLedger(ctx context.Context, application *v1alpha1.AccessApplication, keys []string) error {
	slices.Sort(keys)
	keys = slices.Compact(keys)
	current, err := r.privateTunnelLedger(ctx, application)
	if err != nil && !strings.Contains(err.Error(), "ledger is empty") {
		return err
	}
	if slices.Equal(current, keys) {
		return nil
	}
	key := types.NamespacedName{Namespace: r.operatorNamespace(), Name: privateTunnelLedgerSecretName(application.UID)}
	var secret corev1.Secret
	getErr := r.Get(ctx, key, &secret)
	if len(keys) == 0 {
		if apierrors.IsNotFound(getErr) {
			return nil
		}
		if getErr != nil {
			return fmt.Errorf("get private tunnel ledger Secret for deletion: %w", getErr)
		}
		if err := r.Delete(ctx, &secret); err != nil && !apierrors.IsNotFound(err) {
			return fmt.Errorf("delete private tunnel ledger Secret: %w", err)
		}
		return nil
	}
	payload, err := json.Marshal(keys)
	if err != nil {
		return fmt.Errorf("encode private tunnel ledger: %w", err)
	}
	labels := map[string]string{accessApplicationPrivateTunnelsLabel: namespacedLabelValue(application.Namespace, application.Name)}
	data := map[string][]byte{
		accessApplicationPrivateTunnelsKey:                payload,
		v1alpha1.AccessApplicationNamespacedNameSecretKey: []byte(application.Namespace + "/" + application.Name),
	}
	if apierrors.IsNotFound(getErr) {
		secret = corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{Name: key.Name, Namespace: key.Namespace, Labels: labels},
			Type:       corev1.SecretTypeOpaque,
			Data:       data,
		}
		if err := r.Create(ctx, &secret); err != nil {
			return fmt.Errorf("create private tunnel ledger Secret: %w", err)
		}
		return nil
	}
	if getErr != nil {
		return fmt.Errorf("get private tunnel ledger Secret: %w", getErr)
	}
	before := secret.DeepCopy()
	secret.Labels = labels
	secret.Type = corev1.SecretTypeOpaque
	secret.Data = data
	if err := r.Patch(ctx, &secret, client.MergeFrom(before)); err != nil {
		return fmt.Errorf("update private tunnel ledger Secret: %w", err)
	}
	return nil
}

type targetGatewayResolution struct {
	gatewayKeys     []types.NamespacedName
	missingRoutes   []string
	unattachedRoute bool
	invalidMessage  string
}

func (r *AccessApplicationReconciler) resolveTargetGateways(ctx context.Context, application *v1alpha1.AccessApplication) (targetGatewayResolution, error) {
	keys := make(map[types.NamespacedName]struct{})
	var res targetGatewayResolution
	for _, target := range application.Spec.TargetRefs {
		group := string(target.Group)
		if group == "" {
			group = "gateway.networking.k8s.io"
		}
		kind := string(target.Kind)
		if kind == "" {
			kind = "Gateway"
		}
		if group != "gateway.networking.k8s.io" {
			res.invalidMessage = fmt.Sprintf("unsupported targetRef group %q", group)
			return res, nil
		}
		switch kind {
		case "Gateway":
			keys[types.NamespacedName{Namespace: application.Namespace, Name: string(target.Name)}] = struct{}{}
		case "HTTPRoute":
			var route gatewayv1.HTTPRoute
			key := types.NamespacedName{Namespace: application.Namespace, Name: string(target.Name)}
			if err := r.Get(ctx, key, &route); err != nil {
				if apierrors.IsNotFound(err) {
					res.missingRoutes = append(res.missingRoutes, key.String())
					continue
				}
				return targetGatewayResolution{}, fmt.Errorf("get target HTTPRoute %s: %w", key, err)
			}
			matchedGateway := false
			for _, parent := range route.Spec.ParentRefs {
				parentGroup := "gateway.networking.k8s.io"
				if parent.Group != nil && *parent.Group != "" {
					parentGroup = string(*parent.Group)
				}
				parentKind := "Gateway"
				if parent.Kind != nil && *parent.Kind != "" {
					parentKind = string(*parent.Kind)
				}
				parentNamespace := route.Namespace
				if parent.Namespace != nil {
					parentNamespace = string(*parent.Namespace)
				}
				if parentGroup == "gateway.networking.k8s.io" && parentKind == "Gateway" && parentNamespace == application.Namespace {
					keys[types.NamespacedName{Namespace: parentNamespace, Name: string(parent.Name)}] = struct{}{}
					matchedGateway = true
				}
			}
			if !matchedGateway {
				res.unattachedRoute = true
			}
		default:
			res.invalidMessage = fmt.Sprintf("unsupported targetRef kind %q", kind)
			return res, nil
		}
	}
	res.gatewayKeys = make([]types.NamespacedName, 0, len(keys))
	for key := range keys {
		res.gatewayKeys = append(res.gatewayKeys, key)
	}
	slices.SortFunc(res.gatewayKeys, func(left, right types.NamespacedName) int { return strings.Compare(left.String(), right.String()) })
	return res, nil
}

func (r *AccessApplicationReconciler) gatewayTunnel(ctx context.Context, gateway *gatewayv1.Gateway) (*v1alpha1.CloudflareTunnel, error) {
	name := gateway.Name
	if gateway.Spec.Infrastructure != nil && gateway.Spec.Infrastructure.ParametersRef != nil {
		ref := gateway.Spec.Infrastructure.ParametersRef
		if string(ref.Group) == v1alpha1.Group && string(ref.Kind) == "CloudflareTunnel" {
			name = string(ref.Name)
		}
	}
	var tunnel v1alpha1.CloudflareTunnel
	if err := r.Get(ctx, types.NamespacedName{Namespace: gateway.Namespace, Name: name}, &tunnel); err != nil {
		if apierrors.IsNotFound(err) {
			return nil, nil
		}
		return nil, fmt.Errorf("get CloudflareTunnel: %w", err)
	}
	return &tunnel, nil
}

func (r *AccessApplicationReconciler) targetUsesHTTPCORS(ctx context.Context, application *v1alpha1.AccessApplication) (bool, error) {
	for _, target := range application.Spec.TargetRefs {
		group := string(target.Group)
		if group == "" {
			group = "gateway.networking.k8s.io"
		}
		kind := string(target.Kind)
		if kind == "" {
			kind = "Gateway"
		}
		if group != "gateway.networking.k8s.io" {
			continue
		}
		switch kind {
		case "HTTPRoute":
			var route gatewayv1.HTTPRoute
			if err := r.Get(ctx, types.NamespacedName{Namespace: application.Namespace, Name: string(target.Name)}, &route); err != nil {
				if apierrors.IsNotFound(err) {
					continue
				}
				return false, fmt.Errorf("get HTTPRoute for CORS validation: %w", err)
			}
			if routeRulesUseCORS(&route, target.SectionName) {
				return true, nil
			}
		case "Gateway":
			var routes gatewayv1.HTTPRouteList
			if err := r.List(ctx, &routes, client.InNamespace(application.Namespace)); err != nil {
				return false, fmt.Errorf("list HTTPRoutes for Gateway CORS validation: %w", err)
			}
			for index := range routes.Items {
				if routeParentUsesSection(&routes.Items[index], string(target.Name), target.SectionName) && routeRulesUseCORS(&routes.Items[index], nil) {
					return true, nil
				}
			}
		}
	}
	return false, nil
}

func routeRulesUseCORS(route *gatewayv1.HTTPRoute, section *gatewayv1.SectionName) bool {
	for ruleIndex := range route.Spec.Rules {
		rule := &route.Spec.Rules[ruleIndex]
		if section != nil && (rule.Name == nil || *rule.Name != *section) {
			continue
		}
		for _, filter := range rule.Filters {
			if filter.Type == gatewayv1.HTTPRouteFilterCORS {
				return true
			}
		}
	}
	return false
}

func routeParentUsesSection(route *gatewayv1.HTTPRoute, gatewayName string, section *gatewayv1.SectionName) bool {
	for _, parent := range route.Spec.ParentRefs {
		group := "gateway.networking.k8s.io"
		if parent.Group != nil && *parent.Group != "" {
			group = string(*parent.Group)
		}
		kind := "Gateway"
		if parent.Kind != nil && *parent.Kind != "" {
			kind = string(*parent.Kind)
		}
		namespace := route.Namespace
		if parent.Namespace != nil {
			namespace = string(*parent.Namespace)
		}
		if group != "gateway.networking.k8s.io" || kind != "Gateway" || namespace != route.Namespace || string(parent.Name) != gatewayName {
			continue
		}
		if section == nil || parent.SectionName == nil || *parent.SectionName == *section {
			return true
		}
	}
	return false
}

func (r *AccessApplicationReconciler) loadAUDSecrets(ctx context.Context, applications []v1alpha1.AccessApplication, gatewayKey types.NamespacedName) (map[types.NamespacedName]gatewayapi.AUDSecret, error) {
	var gateway gatewayv1.Gateway
	if err := r.Get(ctx, gatewayKey, &gateway); err != nil {
		return nil, fmt.Errorf("get Gateway %s for Access AUD Secrets: %w", gatewayKey, err)
	}
	secrets, err := listAUDSecretsForGateway(ctx, r.Client, r.operatorNamespace(), &gateway)
	if err != nil {
		return nil, fmt.Errorf("list Access AUD Secrets for Gateway %s: %w", gatewayKey, err)
	}
	if err := migrateLegacyAUDSecrets(ctx, r.Client, secrets, applications, &gateway); err != nil {
		return nil, fmt.Errorf("migrate Access AUD Secrets for Gateway %s: %w", gatewayKey, err)
	}
	return verifiedAUDSecrets(secrets, applications, &gateway), nil
}

var errCloudflareAccountRevisionChanged = errors.New("the CloudflareAccount revision changed during reconciliation")

func (r *AccessApplicationReconciler) reconcileAccountOutage(
	ctx context.Context,
	application *v1alpha1.AccessApplication,
	resolved accessApplicationContext,
	checks *remoteReferenceChecks,
	requeue bool,
) (ctrl.Result, error) {
	var depAudit faults.Audit
	_, _, _, _, dominant, err := r.auditAccessDependencies(ctx, application, resolved, nil, checks, false, &depAudit)
	if err != nil {
		return ctrl.Result{}, err
	}
	if dominant != nil && dominant.Class != faults.ClassPending {
		return r.finishAccessApplicationDependencyFailure(ctx, application, resolved, dominant, lkgEvaluationOptions{allowZoneMismatch: true, requireAccountID: true}, requeue)
	}
	handoffReady := true
	if len(application.Status.DataPlanes) > 0 {
		var handoffErr error
		handoffReady, handoffErr = r.audHandoffsPresentForAccount(ctx, application, resolved.gateways, resolved.account.Spec.AccountID, true)
		if handoffErr != nil {
			return ctrl.Result{}, handoffErr
		}
	}
	outageMessage := fmt.Sprintf("CloudflareAccount %q is not accepted with valid credentials", resolved.account.Name)
	organizationOutage := resolved.accountReady && cloudflareAccountOrganizationOutage(resolved.account)
	if organizationOutage {
		outageMessage = fmt.Sprintf("CloudflareAccount %q has no usable Zero Trust organization observation", resolved.account.Name)
	}
	if canFreezeAccessApplicationOnAccountOutage(application, resolved, handoffReady) {
		forgetGate(r.Invalidator, "AccessApplication", client.ObjectKeyFromObject(application))
		frozen := resolved.compilation
		frozen.Accepted = false
		frozen.Reason = "AccountUnavailable"
		frozen.Message = outageMessage + "; preserving last-known-good Access enforcement"
		status := r.desiredStatus(application, frozen, application.Status.ApplicationID, application.Status.BypassApplications, false)
		if err := r.patchStatus(ctx, application, status); err != nil {
			return ctrl.Result{}, err
		}
		if requeue {
			return ctrl.Result{RequeueAfter: accessApplicationRequeue}, nil
		}
		return ctrl.Result{}, nil
	}
	// If the user edited the AccessApplication spec during an account outage so
	// ObservedGeneration/Generation diverge from AppliedGeneration, fall back to
	// LKG preservation when previously bound handoffs and account identity still hold.
	if resolved.account != nil && resolved.scopeOK &&
		resolved.account.Status.Verified.TeamName != "" &&
		resolved.account.Status.Verified.AuthDomain != "" &&
		(resolved.account.Status.Verified.AccountID == resolved.account.Spec.AccountID || legacyVerifiedAccountUnchanged(resolved.account)) {
		lkgEligible, lkgErr := r.evaluateAccessApplicationLKG(ctx, application, resolved, lkgEvaluationOptions{allowZoneMismatch: true, requireAccountID: true})
		if lkgErr != nil {
			return ctrl.Result{}, lkgErr
		}
		if lkgEligible {
			return r.preserveAccessApplicationLKG(ctx, application, "AccountUnavailable",
				outageMessage, resolved.compilation, accessApplicationRequeue)
		}
	}
	if organizationOutage {
		// Credentials are valid; only the organization probe is unusable.
		// Block new mutations and report not-ready without revoking tokens or
		// deleting AUD handoffs. Accepted=False keeps Gateway translation
		// fail-closed until the organization is observed again.
		forgetGate(r.Invalidator, "AccessApplication", client.ObjectKeyFromObject(application))
		blocked := rejectedFrom(resolved.compilation, "AccountUnavailable", outageMessage)
		status := r.desiredStatus(application, blocked, application.Status.ApplicationID, application.Status.BypassApplications, false)
		if err := r.patchStatus(ctx, application, status); err != nil {
			return ctrl.Result{}, err
		}
		return ctrl.Result{RequeueAfter: accessApplicationRequeue}, nil
	}
	return r.reconcileInvalidation(ctx, application, rejectedFrom(resolved.compilation, "AccountUnavailable", outageMessage))
}

func (r *AccessApplicationReconciler) cloudflareClient(ctx context.Context, namespace string, account *v1alpha1.CloudflareAccount) (AccessApplicationCloudflareClient, error) {
	if account == nil {
		return nil, errors.New("the AccessApplication has no resolved CloudflareAccount")
	}
	remote, current, err := accessClientForAccount(ctx, r.Client, namespace, account.Name, authz.Request{}, r.NewCloudflareClient)
	if err != nil {
		return nil, err
	}
	if current.ResourceVersion != account.ResourceVersion ||
		current.Spec.AccountID != account.Spec.AccountID ||
		current.Generation != account.Generation {
		return nil, errCloudflareAccountRevisionChanged
	}
	return remote, nil
}

// sameCloudflareAccount rejects a client built from a different account
// snapshot than the one the reconcile resolved, so ownership checks against
// the resolved account ID always describe the account the client acts in.
func sameCloudflareAccount(resolved, current *v1alpha1.CloudflareAccount) error {
	if current == nil || current.Spec.AccountID != resolved.Spec.AccountID {
		return fmt.Errorf("CloudflareAccount %q changed its account ID during reconcile; retrying", resolved.Name)
	}
	return nil
}

func (r *AccessApplicationReconciler) cloudflareClientForVerifiedCleanup(
	ctx context.Context,
	application *v1alpha1.AccessApplication,
	account *v1alpha1.CloudflareAccount,
) (AccessApplicationCloudflareClient, bool, error) {
	remote, err := r.cloudflareClient(ctx, application.Namespace, account)
	if err == nil {
		return remote, true, nil
	}
	if !application.Status.OwnershipVerified || privateErrorReason(err) != authz.ReasonRefNotPermitted {
		return nil, false, err
	}
	verified, current, verifiedErr := accessClientForVerifiedCleanup(ctx, r.Client, account.Name, application.Status.OwnershipVerified, r.NewCloudflareClient)
	if verifiedErr != nil {
		return nil, false, verifiedErr
	}
	if err := sameCloudflareAccount(account, current); err != nil {
		return nil, false, err
	}
	return verified, false, nil
}

func (r *AccessApplicationReconciler) ensureAUDSecrets(ctx context.Context, application *v1alpha1.AccessApplication, remote flarecloudflare.AccessApplication, gatewayKeys []types.NamespacedName) error {
	return r.ensureAUDSecretsForAccount(ctx, application, remote, "", gatewayKeys, true)
}

func (r *AccessApplicationReconciler) ensureAUDSecretsForAccount(ctx context.Context, application *v1alpha1.AccessApplication, remote flarecloudflare.AccessApplication, accountID string, gatewayKeys []types.NamespacedName, promoteCommitted bool) error {
	if len(gatewayKeys) > 0 && application.Spec.OriginJWT.Mode != v1alpha1.AccessOriginJWTModeDisabled && remote.AUD == "" {
		return errors.New("cloudflare Access application response did not include an AUD")
	}
	if len(gatewayKeys) > 0 && (application.UID == "" || remote.ID == "") {
		return errors.New("cannot publish Access AUD Secrets without application UID and application ID")
	}
	gateways := make([]gatewayv1.Gateway, len(gatewayKeys))
	desiredNames := make(map[string]struct{}, len(gatewayKeys))
	for index, gatewayKey := range gatewayKeys {
		if err := r.Get(ctx, gatewayKey, &gateways[index]); err != nil {
			return fmt.Errorf("get Gateway %s for Access AUD Secret: %w", gatewayKey, err)
		}
		if gateways[index].UID == "" {
			return fmt.Errorf("cannot publish Access AUD Secret for Gateway %s without a UID", gatewayKey)
		}
		desiredNames[accessAUDSecretName(application, gatewayKey)] = struct{}{}
	}
	existing, err := r.listApplicationAUDSecrets(ctx, application)
	if err != nil {
		return fmt.Errorf("list existing Access AUD Secrets: %w", err)
	}
	for index := range existing {
		secret := &existing[index]
		if !audSecretOwnedByApplication(secret, application) {
			continue
		}
		if _, retained := desiredNames[secret.Name]; retained {
			continue
		}
		if err := r.Delete(ctx, secret); err != nil && !apierrors.IsNotFound(err) {
			return fmt.Errorf("delete stale Access AUD Secret %s: %w", secret.Name, err)
		}
	}
	applicationKey := client.ObjectKeyFromObject(application)
	candidateBytes, err := json.Marshal(gatewayapi.CommittedAccessHandoff{
		Generation:             application.Generation,
		AccountRefName:         application.Spec.AccountRef.Name,
		TargetRefs:             slices.Clone(application.Spec.TargetRefs),
		Destinations:           slices.Clone(application.Spec.Destinations),
		PathScope:              application.Spec.PathScope.DeepCopy(),
		OriginJWT:              application.Spec.OriginJWT,
		OptionsPreflightBypass: application.Spec.Application.OptionsPreflightBypass,
	})
	if err != nil {
		return fmt.Errorf("marshal candidate Access handoff: %w", err)
	}
	for index := range gateways {
		gateway := &gateways[index]
		gatewayKey := client.ObjectKeyFromObject(gateway)
		labels := map[string]string{
			v1alpha1.AccessApplicationAUDSecretLabel:  applicationAUDIdentityLabel(application),
			v1alpha1.AccessApplicationGatewayAUDLabel: gatewayAUDIdentityLabel(gateway),
		}
		secretKey := accessAUDSecretKey(r.operatorNamespace(), application, gatewayKey)
		data := map[string][]byte{
			v1alpha1.AccessApplicationAUDSecretKey:                   []byte(remote.AUD),
			v1alpha1.AccessApplicationIDSecretKey:                    []byte(remote.ID),
			v1alpha1.AccessApplicationNamespacedNameSecretKey:        []byte(applicationKey.String()),
			v1alpha1.AccessApplicationUIDSecretKey:                   []byte(application.UID),
			v1alpha1.AccessApplicationGatewayNamespacedNameSecretKey: []byte(gatewayKey.String()),
			v1alpha1.AccessApplicationGatewayUIDSecretKey:            []byte(gateway.UID),
			accessApplicationAUDReadyKey:                             []byte("true"),
			v1alpha1.AccessApplicationCandidateHandoffSecretKey:      candidateBytes,
		}
		if promoteCommitted {
			data[v1alpha1.AccessApplicationCommittedHandoffSecretKey] = candidateBytes
		}
		if accountID != "" {
			data[v1alpha1.AccessApplicationAccountIDSecretKey] = []byte(accountID)
		}
		secret := &corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{Name: secretKey.Name, Namespace: secretKey.Namespace, Labels: labels},
			Type:       corev1.SecretTypeOpaque,
			Data:       data,
		}
		var current corev1.Secret
		key := client.ObjectKeyFromObject(secret)
		if err := r.Get(ctx, key, &current); err != nil {
			if apierrors.IsNotFound(err) {
				if err := r.Create(ctx, secret); err != nil {
					return fmt.Errorf("create Access AUD Secret for Gateway %s: %w", gatewayKey, err)
				}
				continue
			}
			return fmt.Errorf("get Access AUD Secret for Gateway %s: %w", gatewayKey, err)
		}
		if !audSecretOwnedByApplication(&current, application) {
			return faults.New(faults.ClassOwnershipConflict, "Pending", fmt.Sprintf("access AUD Secret %s is not owned by AccessApplication %s", key, applicationKey))
		}
		if !promoteCommitted {
			if prev := current.Data[v1alpha1.AccessApplicationCommittedHandoffSecretKey]; len(prev) > 0 {
				data[v1alpha1.AccessApplicationCommittedHandoffSecretKey] = slices.Clone(prev)
			}
		}
		if stringMapsEqual(current.Labels, labels) && current.Type == secret.Type && audSecretDataEqual(current.Data, data) {
			continue
		}
		before := current.DeepCopy()
		current.Labels = labels
		current.Type = secret.Type
		current.Data = data
		if err := r.Patch(ctx, &current, client.MergeFrom(before)); err != nil {
			return fmt.Errorf("update Access AUD Secret for Gateway %s: %w", gatewayKey, err)
		}
	}
	return nil
}

func stringMapsEqual(a, b map[string]string) bool {
	if len(a) != len(b) {
		return false
	}
	for k, av := range a {
		if bv, ok := b[k]; !ok || av != bv {
			return false
		}
	}
	return true
}

func audSecretDataEqual(a, b map[string][]byte) bool {
	if len(a) != len(b) {
		return false
	}
	for k, av := range a {
		bv, ok := b[k]
		if !ok || string(av) != string(bv) {
			return false
		}
	}
	return true
}

func accessAUDSecretName(application *v1alpha1.AccessApplication, gateway types.NamespacedName) string {
	sum := sha256.Sum256([]byte(gateway.String()))
	return fmt.Sprintf("aud-%s-%x", application.UID, sum[:6])
}

func accessAUDSecretKey(operatorNamespace string, application *v1alpha1.AccessApplication, gateway types.NamespacedName) types.NamespacedName {
	return types.NamespacedName{
		Namespace: operatorNamespace,
		Name:      accessAUDSecretName(application, gateway),
	}
}

func (r *AccessApplicationReconciler) listApplicationAUDSecrets(ctx context.Context, application *v1alpha1.AccessApplication) ([]corev1.Secret, error) {
	labelValues := []string{applicationAUDIdentityLabel(application)}
	legacyLabel := application.Namespace + "--" + application.Name
	if len(legacyLabel) <= 63 {
		labelValues = append(labelValues, legacyLabel)
	}
	secrets := make([]corev1.Secret, 0)
	seen := make(map[types.NamespacedName]struct{})
	for _, labelValue := range labelValues {
		var listed corev1.SecretList
		if err := r.List(ctx, &listed,
			client.InNamespace(r.operatorNamespace()),
			client.MatchingLabels{v1alpha1.AccessApplicationAUDSecretLabel: labelValue},
		); err != nil {
			return nil, err
		}
		for index := range listed.Items {
			key := client.ObjectKeyFromObject(&listed.Items[index])
			if _, found := seen[key]; found {
				continue
			}
			seen[key] = struct{}{}
			secrets = append(secrets, listed.Items[index])
		}
	}
	return secrets, nil
}

func audSecretOwnedByApplication(secret *corev1.Secret, application *v1alpha1.AccessApplication) bool {
	if secret == nil || application == nil || application.UID == "" ||
		!strings.HasPrefix(secret.Name, "aud-"+string(application.UID)+"-") {
		return false
	}
	label := secret.Labels[v1alpha1.AccessApplicationAUDSecretLabel]
	if label != applicationAUDIdentityLabel(application) && label != application.Namespace+"--"+application.Name {
		return false
	}
	applicationKey := client.ObjectKeyFromObject(application).String()
	if boundKey := string(secret.Data[v1alpha1.AccessApplicationNamespacedNameSecretKey]); boundKey != "" && boundKey != applicationKey {
		return false
	}
	if boundUID := string(secret.Data[v1alpha1.AccessApplicationUIDSecretKey]); boundUID != "" && boundUID != string(application.UID) {
		return false
	}
	return true
}

func (r *AccessApplicationReconciler) audHandoffsPresent(ctx context.Context, application *v1alpha1.AccessApplication, gatewayKeys []types.NamespacedName) (bool, error) {
	return r.audHandoffsPresentForAccount(ctx, application, gatewayKeys, "", false)
}

func (r *AccessApplicationReconciler) audHandoffsCommittedAtGeneration(ctx context.Context, application *v1alpha1.AccessApplication, gatewayKeys []types.NamespacedName) (bool, error) {
	for _, gatewayKey := range gatewayKeys {
		var gateway gatewayv1.Gateway
		if err := r.Get(ctx, gatewayKey, &gateway); err != nil {
			if apierrors.IsNotFound(err) {
				return false, nil
			}
			return false, fmt.Errorf("get Gateway %s for Access committed handoff: %w", gatewayKey, err)
		}
		var secret corev1.Secret
		key := accessAUDSecretKey(r.operatorNamespace(), application, gatewayKey)
		if err := r.Get(ctx, key, &secret); err != nil {
			if apierrors.IsNotFound(err) {
				return false, nil
			}
			return false, fmt.Errorf("get Access AUD handoff %s: %w", key, err)
		}
		raw := secret.Data[v1alpha1.AccessApplicationCommittedHandoffSecretKey]
		if len(raw) == 0 {
			return false, nil
		}
		var committed gatewayapi.CommittedAccessHandoff
		if err := json.Unmarshal(raw, &committed); err != nil || committed.Generation != application.Generation {
			return false, nil
		}
	}
	return true, nil
}

func (r *AccessApplicationReconciler) audHandoffsPresentForAccount(ctx context.Context, application *v1alpha1.AccessApplication, gatewayKeys []types.NamespacedName, expectedAccountID string, requireAccountID bool) (bool, error) {
	recordedTunnels := make(map[string]struct{}, len(application.Status.DataPlanes))
	for _, dp := range application.Status.DataPlanes {
		if dp.Tunnel != "" {
			recordedTunnels[dp.Tunnel] = struct{}{}
		}
	}
	var recordedGateways []types.NamespacedName
	if len(recordedTunnels) > 0 && !requireAccountID {
		secrets, listErr := r.listApplicationAUDSecrets(ctx, application)
		if listErr != nil {
			return false, fmt.Errorf("list Access AUD Secrets: %w", listErr)
		}
		var recErr error
		recordedGateways, recErr = r.recordedBoundGatewayKeys(ctx, application, secrets)
		if recErr != nil {
			return false, recErr
		}
	} else {
		recordedGateways = recordedGatewayKeys(application)
	}
	// A Private-only or Worker-only app adding its first Gateway has never
	// published an AUD Secret yet, so !requireAccountID must not misread the
	// absent handoff as a disappeared active DataPlane AUD.
	if len(recordedTunnels) == 0 && !requireAccountID {
		return true, nil
	}
	for _, gatewayKey := range gatewayKeys {
		var gateway gatewayv1.Gateway
		if err := r.Get(ctx, gatewayKey, &gateway); err != nil {
			if apierrors.IsNotFound(err) {
				if len(recordedTunnels) > 0 && !requireAccountID && len(recordedGateways) > 0 && !slices.Contains(recordedGateways, gatewayKey) {
					continue
				}
				return false, nil
			}
			return false, fmt.Errorf("get Gateway %s for Access AUD handoff: %w", gatewayKey, err)
		}
		if len(recordedTunnels) > 0 {
			tunnelName, _, supported := referencedTunnelName(&gateway)
			if tunnelName == "" {
				tunnelName = gateway.Name
			}
			if supported {
				if _, active := recordedTunnels[tunnelName]; !active {
					continue
				}
			}
		}
		var secret corev1.Secret
		key := accessAUDSecretKey(r.operatorNamespace(), application, gatewayKey)
		if err := r.Get(ctx, key, &secret); err != nil {
			if apierrors.IsNotFound(err) {
				return false, nil
			}
			return false, fmt.Errorf("get Access AUD handoff %s: %w", key, err)
		}
		secrets := []corev1.Secret{secret}
		if err := migrateLegacyAUDSecrets(ctx, r.Client, secrets, []v1alpha1.AccessApplication{*application}, &gateway); err != nil {
			return false, fmt.Errorf("migrate Access AUD handoff %s: %w", key, err)
		}
		if !audSecretIdentityMatches(&secrets[0], application, &gateway) ||
			string(secrets[0].Data[accessApplicationAUDReadyKey]) != "true" {
			return false, nil
		}
		gotAccountID := string(secrets[0].Data[v1alpha1.AccessApplicationAccountIDSecretKey])
		if gotAccountID != "" && expectedAccountID != "" && gotAccountID != expectedAccountID {
			return false, nil
		}
		if requireAccountID {
			if expectedAccountID == "" || gotAccountID != expectedAccountID {
				return false, nil
			}
		}
	}
	return true, nil
}

func (r *AccessApplicationReconciler) deleteAUDSecrets(ctx context.Context, application *v1alpha1.AccessApplication) error {
	secrets, err := r.listApplicationAUDSecrets(ctx, application)
	if err != nil {
		return fmt.Errorf("list Access AUD Secrets for deletion: %w", err)
	}
	for index := range secrets {
		if !audSecretOwnedByApplication(&secrets[index], application) {
			continue
		}
		if err := r.Delete(ctx, &secrets[index]); err != nil && !apierrors.IsNotFound(err) {
			return fmt.Errorf("delete Access AUD Secret %s: %w", secrets[index].Name, err)
		}
	}
	return nil
}

// accessHandoffOwner identifies the AccessApplication incarnation that an
// operator-namespace handoff Secret (an AUD handoff or a private-tunnel ledger)
// was written for. AUD handoffs record exactly one owner key. Ledgers only
// carry the ambiguous "namespace--name" label, so every split of it is a
// candidate owner key.
type accessHandoffOwner struct {
	uid        types.UID
	candidates []types.NamespacedName
}

func accessHandoffOwnerOf(secret *corev1.Secret, operatorNamespace string) (accessHandoffOwner, bool) {
	if secret == nil || secret.Namespace != operatorNamespace {
		return accessHandoffOwner{}, false
	}
	if label, found := secret.Labels[v1alpha1.AccessApplicationAUDSecretLabel]; found {
		uid := types.UID(secret.Data[v1alpha1.AccessApplicationUIDSecretKey])
		namespace, name, split := strings.Cut(string(secret.Data[v1alpha1.AccessApplicationNamespacedNameSecretKey]), "/")
		if uid == "" || !split || namespace == "" || name == "" || strings.Contains(name, "/") ||
			!strings.HasPrefix(secret.Name, "aud-"+string(uid)+"-") {
			return accessHandoffOwner{}, false
		}
		key := types.NamespacedName{Namespace: namespace, Name: name}
		if label != audIdentityLabel(key, uid) && label != namespace+"--"+name {
			return accessHandoffOwner{}, false
		}
		return accessHandoffOwner{uid: uid, candidates: []types.NamespacedName{key}}, true
	}
	if label, found := secret.Labels[accessApplicationPrivateTunnelsLabel]; found {
		uid, trimmed := strings.CutPrefix(secret.Name, privateTunnelLedgerSecretName(""))
		if !trimmed || uid == "" {
			return accessHandoffOwner{}, false
		}
		if rawOwner := string(secret.Data[v1alpha1.AccessApplicationNamespacedNameSecretKey]); rawOwner != "" {
			namespace, name, split := strings.Cut(rawOwner, "/")
			if split && namespace != "" && name != "" && !strings.Contains(name, "/") &&
				namespacedLabelMatches(secret.Labels, accessApplicationPrivateTunnelsLabel, namespace, name) {
				return accessHandoffOwner{
					uid:        types.UID(uid),
					candidates: []types.NamespacedName{{Namespace: namespace, Name: name}},
				}, true
			}
		}
		candidates := privateTunnelLedgerOwnerCandidates(label)
		if len(candidates) == 0 {
			return accessHandoffOwner{}, false
		}
		return accessHandoffOwner{uid: types.UID(uid), candidates: candidates}, true
	}
	return accessHandoffOwner{}, false
}

// privateTunnelLedgerOwnerCandidates returns every namespace/name pair whose
// ledger label equals label.
func privateTunnelLedgerOwnerCandidates(label string) []types.NamespacedName {
	var candidates []types.NamespacedName
	for offset := 0; offset < len(label); {
		index := strings.Index(label[offset:], "--")
		if index < 0 {
			break
		}
		split := offset + index
		if split > 0 && split+2 < len(label) {
			candidates = append(candidates, types.NamespacedName{Namespace: label[:split], Name: label[split+2:]})
		}
		offset = split + 1
	}
	return candidates
}

func accessHandoffOwnerIndexKeys(operatorNamespace string) client.IndexerFunc {
	return func(object client.Object) []string {
		secret, _ := object.(*corev1.Secret)
		owner, found := accessHandoffOwnerOf(secret, operatorNamespace)
		if !found {
			return nil
		}
		keys := make([]string, len(owner.candidates))
		for index, candidate := range owner.candidates {
			keys[index] = candidate.String()
		}
		return keys
	}
}

// collectOrphanedHandoffs deletes the operator-namespace handoff Secrets
// recorded for key whose AccessApplication incarnation no longer exists. They
// cannot carry cross-namespace ownerReferences, and a stripped finalizer skips
// reconcileDelete, so nothing else ever removes them. Secrets of a live object
// with the same UID, including one being deleted, are left to that object.
func (r *AccessApplicationReconciler) collectOrphanedHandoffs(ctx context.Context, key types.NamespacedName, live *v1alpha1.AccessApplication) error {
	var secrets corev1.SecretList
	if err := r.List(ctx, &secrets,
		client.InNamespace(r.operatorNamespace()),
		client.MatchingFields{accessApplicationHandoffOwnerIndex: key.String()},
	); err != nil {
		return fmt.Errorf("list Access handoff Secrets for %s: %w", key, err)
	}
	if len(secrets.Items) == 0 {
		return nil
	}
	liveUIDs := make(map[types.NamespacedName]types.UID, 1)
	if live != nil {
		liveUIDs[key] = live.UID
	}
	for index := range secrets.Items {
		secret := &secrets.Items[index]
		owner, found := accessHandoffOwnerOf(secret, r.operatorNamespace())
		if !found {
			continue
		}
		if uid, known := liveUIDs[key]; known && uid == owner.uid {
			continue
		}
		orphaned := true
		for _, candidate := range owner.candidates {
			uid, err := r.authoritativeApplicationUID(ctx, candidate, liveUIDs)
			if err != nil {
				return err
			}
			if uid == owner.uid {
				orphaned = false
				break
			}
		}
		if !orphaned {
			continue
		}
		uid, resourceVersion := secret.UID, secret.ResourceVersion
		if err := r.Delete(ctx, secret, client.Preconditions{UID: &uid, ResourceVersion: &resourceVersion}); err != nil && !apierrors.IsNotFound(err) {
			return fmt.Errorf("delete orphaned Access handoff Secret %s: %w", secret.Name, err)
		}
	}
	return nil
}

// authoritativeApplicationUID returns the UID of the AccessApplication at key,
// or "" when it does not exist. Lookups bypass the cache so a lagging informer
// can never make a live application look absent.
func (r *AccessApplicationReconciler) authoritativeApplicationUID(ctx context.Context, key types.NamespacedName, known map[types.NamespacedName]types.UID) (types.UID, error) {
	if uid, found := known[key]; found {
		return uid, nil
	}
	reader := r.APIReader
	if reader == nil {
		reader = r.Client
	}
	var application v1alpha1.AccessApplication
	if err := reader.Get(ctx, key, &application); err != nil {
		if !apierrors.IsNotFound(err) {
			return "", fmt.Errorf("confirm AccessApplication %s before handoff cleanup: %w", key, err)
		}
		known[key] = ""
		return "", nil
	}
	known[key] = application.UID
	return application.UID, nil
}

type accessRevocationLatch = gatewayapi.AccessRevocationLatch

type accessRevocationClaim = gatewayapi.AccessRevocationClaim

func (r *AccessApplicationReconciler) latchRevocation(ctx context.Context, application *v1alpha1.AccessApplication) error {
	if _, ok := gatewayapi.ParseAccessRevocationLatch(application.Annotations[accessApplicationRevocationAnnotation]); ok {
		return nil
	}
	if application.Status.Revocation != nil {
		status := *application.Status.DeepCopy()
		status.Revocation = nil
		if err := r.patchStatus(ctx, application, status); err != nil {
			return fmt.Errorf("clear stale Access revocation status proof before latching: %w", err)
		}
		application.Status = status
	}
	applicationKey := application.Namespace + "/" + application.Name
	claims := make([]accessRevocationClaim, 0)
	hostnames := accessStatusHostnames(application.Status.Destinations)
	for _, dataPlane := range application.Status.DataPlanes {
		if dataPlane.Tunnel == "" || dataPlane.ProtectionDomain == "" {
			continue
		}
		var tunnel v1alpha1.CloudflareTunnel
		err := r.Get(ctx, types.NamespacedName{Namespace: application.Namespace, Name: dataPlane.Tunnel}, &tunnel)
		if err != nil && !apierrors.IsNotFound(err) {
			return fmt.Errorf("get CloudflareTunnel while latching Access revocation: %w", err)
		}
		matched := false
		if err == nil {
			for _, status := range tunnel.Status.Hostnames {
				if status.ProtectionDomain != dataPlane.ProtectionDomain || status.AccessApplication != applicationKey {
					continue
				}
				baseline := revocationBaseline(status, &tunnel)
				claims = append(claims, accessRevocationClaim{
					Tunnel: dataPlane.Tunnel, ProtectionDomain: dataPlane.ProtectionDomain,
					Hostname: strings.ToLower(strings.TrimSuffix(status.Hostname, ".")), BaselineVersion: baseline,
				})
				matched = true
			}
		}
		if !matched {
			for _, hostname := range hostnames {
				claims = append(claims, accessRevocationClaim{
					Tunnel: dataPlane.Tunnel, ProtectionDomain: dataPlane.ProtectionDomain, Hostname: hostname,
				})
			}
		}
	}
	slices.SortFunc(claims, func(left, right accessRevocationClaim) int {
		return strings.Compare(
			fmt.Sprintf("%s\x00%s\x00%s\x00%d", left.Tunnel, left.ProtectionDomain, left.Hostname, left.BaselineVersion),
			fmt.Sprintf("%s\x00%s\x00%s\x00%d", right.Tunnel, right.ProtectionDomain, right.Hostname, right.BaselineVersion),
		)
	})
	claims = slices.Compact(claims)
	payload, err := json.Marshal(accessRevocationLatch{Claims: claims})
	if err != nil {
		return fmt.Errorf("encode Access revocation latch: %w", err)
	}
	before := application.DeepCopy()
	if application.Annotations == nil {
		application.Annotations = make(map[string]string)
	}
	application.Annotations[accessApplicationRevocationAnnotation] = string(payload)
	if err := r.Patch(ctx, application, client.MergeFrom(before)); err != nil {
		return fmt.Errorf("persist Access revocation latch: %w", err)
	}
	return nil
}

func revocationBaseline(status v1alpha1.CloudflareTunnelHostnameStatus, tunnel *v1alpha1.CloudflareTunnel) int64 {
	if status.Guard == v1alpha1.HostnameGuardBlocked &&
		status.AppliedVersion > 0 &&
		status.AppliedVersion == tunnel.Status.ConfigVersion.Applied &&
		tunnel.Status.ConfigVersion.Desired == tunnel.Status.ConfigVersion.Applied {
		return status.AppliedVersion - 1
	}
	return status.AppliedVersion
}

func (r *AccessApplicationReconciler) tunnel403Verified(ctx context.Context, application *v1alpha1.AccessApplication, tunnelKey string) (bool, error) {
	tunnelNS, tunnelName, split := strings.Cut(tunnelKey, "/")
	if !split || tunnelNS == "" || tunnelName == "" {
		return false, nil
	}
	applicationKey := application.Namespace + "/" + application.Name
	tunnels := make(map[string]*v1alpha1.CloudflareTunnel)
	tunnel, err := r.getTunnelForRevocationCheck(ctx, tunnelNS, tunnelName, tunnels)
	if err != nil {
		return false, err
	}
	if tunnel != nil {
		if tunnelTeardownDrained(tunnel, application) {
			return true, nil
		}
		for _, host := range tunnel.Status.Hostnames {
			if host.AccessApplication == applicationKey && host.Guard != v1alpha1.HostnameGuardBlocked {
				return false, nil
			}
		}
	}
	if tunnelNS != application.Namespace {
		return true, nil
	}
	latch, validLatch := gatewayapi.ParseAccessRevocationLatch(application.Annotations[accessApplicationRevocationAnnotation])
	hasDataPlane := false
	for _, dp := range application.Status.DataPlanes {
		if dp.Tunnel == tunnelName {
			hasDataPlane = true
			break
		}
	}
	if !validLatch {
		return !hasDataPlane, nil
	}
	previouslyAcknowledged := application.UID != "" &&
		application.Status.Revocation != nil &&
		application.Status.Revocation.Acknowledged &&
		application.Status.Revocation.LatchDigest == gatewayapi.AccessRevocationLatchDigest(application.UID, latch.Claims)
	for _, claim := range latch.Claims {
		if claim.Tunnel != tunnelName {
			continue
		}
		claimTunnel, err := r.getTunnelForRevocationCheck(ctx, application.Namespace, claim.Tunnel, tunnels)
		if err != nil {
			return false, err
		}
		if claimTunnel == nil {
			continue
		}
		if !claimAcknowledgedOnTunnel(claimTunnel, application, previouslyAcknowledged, claim, applicationKey) {
			return false, nil
		}
	}
	for _, dataPlane := range application.Status.DataPlanes {
		if dataPlane.Tunnel != tunnelName || dataPlane.ProtectionDomain == "" {
			continue
		}
		dpTunnel, err := r.getTunnelForRevocationCheck(ctx, application.Namespace, dataPlane.Tunnel, tunnels)
		if err != nil {
			return false, err
		}
		if dpTunnel == nil {
			continue
		}
		if dataPlaneForwardingOnTunnel(dpTunnel, dataPlane, applicationKey) != "" {
			return false, nil
		}
	}
	return true, nil
}

func (r *AccessApplicationReconciler) getTunnelForRevocationCheck(
	ctx context.Context,
	namespace, tunnelName string,
	cache map[string]*v1alpha1.CloudflareTunnel,
) (*v1alpha1.CloudflareTunnel, error) {
	if tunnel, found := cache[tunnelName]; found {
		return tunnel, nil
	}
	current := &v1alpha1.CloudflareTunnel{}
	err := r.Get(ctx, types.NamespacedName{Namespace: namespace, Name: tunnelName}, current)
	if apierrors.IsNotFound(err) {
		cache[tunnelName] = nil
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("get CloudflareTunnel while waiting for Access revocation: %w", err)
	}
	cache[tunnelName] = current
	return current, nil
}

func claimAcknowledgedOnTunnel(
	tunnel *v1alpha1.CloudflareTunnel,
	application *v1alpha1.AccessApplication,
	previouslyAcknowledged bool,
	claim accessRevocationClaim,
	applicationKey string,
) bool {
	if revocationClaimForwarding(tunnel, claim, applicationKey) {
		return false
	}
	for _, status := range tunnel.Status.Hostnames {
		if strings.EqualFold(strings.TrimSuffix(status.Hostname, "."), claim.Hostname) &&
			status.ProtectionDomain == claim.ProtectionDomain &&
			status.AccessApplication == applicationKey &&
			status.Guard == v1alpha1.HostnameGuardBlocked &&
			versionAcknowledged(status, tunnel, claim) &&
			revocationRolloutSettled(status, tunnel, previouslyAcknowledged) {
			return true
		}
	}
	return revocationClaimAbsentFromConvergedTunnel(tunnel, application, previouslyAcknowledged, claim, applicationKey)
}

func dataPlaneForwardingOnTunnel(
	tunnel *v1alpha1.CloudflareTunnel,
	dataPlane v1alpha1.AccessApplicationDataPlaneStatus,
	applicationKey string,
) string {
	for _, status := range tunnel.Status.Hostnames {
		if status.ProtectionDomain == dataPlane.ProtectionDomain &&
			status.AccessApplication == applicationKey &&
			status.Guard == v1alpha1.HostnameGuardForwarding {
			return status.Hostname
		}
	}
	return ""
}

func (r *AccessApplicationReconciler) revocationAcknowledged(ctx context.Context, application *v1alpha1.AccessApplication) (bool, string, string, error) {
	raw := application.Annotations[accessApplicationRevocationAnnotation]
	if raw == "" {
		return false, "Access revocation is not latched", "", nil
	}
	latch, ok := gatewayapi.ParseAccessRevocationLatch(raw)
	if !ok {
		return false, "Access revocation latch is malformed or incomplete", "", nil
	}
	handoffs, err := r.listApplicationAUDSecrets(ctx, application)
	if err != nil {
		return false, "", "", fmt.Errorf("list Access handoffs while waiting for revocation: %w", err)
	}
	for index := range handoffs {
		if audSecretOwnedByApplication(&handoffs[index], application) &&
			string(handoffs[index].Data[accessApplicationAUDReadyKey]) == "true" {
			return false, "Waiting for the Access AUD handoff to remain absent", "", nil
		}
	}
	previouslyAcknowledged := application.UID != "" &&
		application.Status.Revocation != nil &&
		application.Status.Revocation.Acknowledged &&
		application.Status.Revocation.LatchDigest == gatewayapi.AccessRevocationLatchDigest(application.UID, latch.Claims)
	applicationKey := application.Namespace + "/" + application.Name
	tunnels := make(map[string]*v1alpha1.CloudflareTunnel)
	for _, claim := range latch.Claims {
		tunnel, err := r.getTunnelForRevocationCheck(ctx, application.Namespace, claim.Tunnel, tunnels)
		if err != nil {
			return false, "", "", err
		}
		if tunnel == nil || tunnelTeardownDrained(tunnel, application) {
			continue
		}
		if !claimAcknowledgedOnTunnel(tunnel, application, previouslyAcknowledged, claim, applicationKey) {
			publisherAvailable, err := accessRevocationPublisherAvailable(ctx, r.Client, tunnel)
			if err != nil {
				return false, "", "", err
			}
			if !publisherAvailable {
				return false, fmt.Sprintf("Recorded Gateway for CloudflareTunnel %s is unavailable to publish revocation; preserving Access resources and finalizer", claim.Tunnel), accessRevocationPublisherUnavailable, nil
			}
			if cfgCond := meta.FindStatusCondition(tunnel.Status.Conditions, v1alpha1.CloudflareTunnelConditionConfigApplied); cfgCond != nil &&
				cfgCond.Status == metav1.ConditionFalse && cfgCond.Reason == "AccountUnavailable" {
				return false, fmt.Sprintf("Waiting for CloudflareAccount recovery before %s/%s on CloudflareTunnel %s can publish Blocked after version %d", claim.Hostname, claim.ProtectionDomain, claim.Tunnel, claim.BaselineVersion), "AccountUnavailable", nil
			}
			return false, fmt.Sprintf("Waiting for %s/%s on CloudflareTunnel %s to acknowledge Blocked after version %d", claim.Hostname, claim.ProtectionDomain, claim.Tunnel, claim.BaselineVersion), "", nil
		}
	}
	for _, dataPlane := range application.Status.DataPlanes {
		if dataPlane.Tunnel == "" || dataPlane.ProtectionDomain == "" {
			continue
		}
		tunnel, err := r.getTunnelForRevocationCheck(ctx, application.Namespace, dataPlane.Tunnel, tunnels)
		if err != nil {
			return false, "", "", err
		}
		if tunnel == nil || tunnelTeardownDrained(tunnel, application) {
			continue
		}
		if hostname := dataPlaneForwardingOnTunnel(tunnel, dataPlane, applicationKey); hostname != "" {
			return false, fmt.Sprintf("Waiting for %s/%s on CloudflareTunnel %s to stop forwarding before releasing revocation", hostname, dataPlane.ProtectionDomain, dataPlane.Tunnel), "", nil
		}
	}
	return true, "Every Access protection domain acknowledged a fresh Blocked version", "", nil
}

// tunnelTeardownDrained reports whether tunnel is actively tearing down and
// has already completed DNS removal, local dataplane drain, and remote
// connection eviction before waiting for AccessApplication cleanup. When the
// tunnel retains remote state (Orphan, ObserveOnly, or unverified), drain
// unblocks only AccessApplications that likewise preserve remote protection.
func tunnelTeardownDrained(tunnel *v1alpha1.CloudflareTunnel, application *v1alpha1.AccessApplication) bool {
	if tunnel == nil || tunnel.DeletionTimestamp.IsZero() {
		return false
	}
	if tunnel.Annotations[v1alpha1.CloudflareTunnelTeardownAnnotation] != "true" {
		return false
	}
	cleanupCond := meta.FindStatusCondition(tunnel.Status.Conditions, v1alpha1.CloudflareTunnelConditionCleanupBlocked)
	if cleanupCond == nil ||
		cleanupCond.Status != metav1.ConditionTrue ||
		cleanupCond.Reason != "WaitingForAccessCleanup" ||
		cleanupCond.ObservedGeneration != tunnel.Generation {
		return false
	}
	needsRemote := tunnel.Spec.ManagementPolicy != v1alpha1.ManagementPolicyObserveOnly &&
		tunnel.Status.OwnershipVerified &&
		tunnel.Spec.DeletionPolicy != v1alpha1.DeletionPolicyOrphan
	if !needsRemote {
		appDeletesRemote := application != nil &&
			effectiveManagementPolicy(application.Spec.ManagementPolicy) == v1alpha1.ManagementPolicyManaged &&
			effectiveDeletionPolicy(application.Spec.DeletionPolicy) == v1alpha1.DeletionPolicyDelete
		return !appDeletesRemote
	}
	for _, record := range tunnel.Status.DNSRecords {
		if record.RecordID != "" {
			return false
		}
	}
	for _, c := range tunnel.Status.Clients {
		if len(c.Connections) > 0 {
			return false
		}
	}
	return true
}

func revocationClaimForwarding(tunnel *v1alpha1.CloudflareTunnel, claim accessRevocationClaim, applicationKey string) bool {
	if tunnel == nil {
		return false
	}
	for _, status := range tunnel.Status.Hostnames {
		if status.AccessApplication != applicationKey || status.Guard != v1alpha1.HostnameGuardForwarding {
			continue
		}
		if status.ProtectionDomain == claim.ProtectionDomain ||
			strings.EqualFold(strings.TrimSuffix(status.Hostname, "."), claim.Hostname) {
			return true
		}
	}
	return false
}

func revocationRolloutSettled(status v1alpha1.CloudflareTunnelHostnameStatus, tunnel *v1alpha1.CloudflareTunnel, previouslyAcknowledged bool) bool {
	if tunnel == nil || tunnel.Status.ConfigVersion.Applied <= 0 {
		return false
	}
	if previouslyAcknowledged {
		return true
	}
	return status.AppliedVersion == tunnel.Status.ConfigVersion.Applied &&
		tunnel.Status.ConfigVersion.Desired == tunnel.Status.ConfigVersion.Applied
}

func revocationClaimAbsentFromConvergedTunnel(
	tunnel *v1alpha1.CloudflareTunnel,
	application *v1alpha1.AccessApplication,
	previouslyAcknowledged bool,
	claim accessRevocationClaim,
	applicationKey string,
) bool {
	if tunnel == nil || tunnel.Status.ConfigVersion.Applied <= 0 {
		return false
	}
	if !previouslyAcknowledged && tunnel.Status.ConfigVersion.Desired != tunnel.Status.ConfigVersion.Applied {
		return false
	}
	if previouslyAcknowledged {
		if tunnel.Status.ConfigVersion.Applied < claim.BaselineVersion {
			return false
		}
	} else if tunnel.Status.ConfigVersion.Applied <= claim.BaselineVersion ||
		dataPlaneRecorded(application, claim.Tunnel, claim.ProtectionDomain) {
		return false
	}
	for _, status := range tunnel.Status.Hostnames {
		if status.AccessApplication != applicationKey {
			continue
		}
		if status.ProtectionDomain == claim.ProtectionDomain {
			return false
		}
		if strings.EqualFold(strings.TrimSuffix(status.Hostname, "."), claim.Hostname) &&
			status.Guard == v1alpha1.HostnameGuardForwarding {
			return false
		}
	}
	return true
}

func dataPlaneRecorded(application *v1alpha1.AccessApplication, tunnelName, protectionDomain string) bool {
	for _, dp := range application.Status.DataPlanes {
		if dp.Tunnel == tunnelName && dp.ProtectionDomain == protectionDomain {
			return true
		}
	}
	return false
}

// versionAcknowledged reports whether the tunnel has published the Blocked
// transition. A public protection domain appears in the remote tunnel
// configuration, so revocation requires a version newer than the latched
// baseline. A private protection domain is deliberately absent from that
// configuration: the block is enforced by the data plane on loopback, and the
// remote version can never advance for it, so a settled version at or above
// the baseline is the strongest evidence that exists.
func versionAcknowledged(
	status v1alpha1.CloudflareTunnelHostnameStatus,
	tunnel *v1alpha1.CloudflareTunnel,
	claim accessRevocationClaim,
) bool {
	if status.AppliedVersion > claim.BaselineVersion {
		return true
	}
	return status.AppliedVersion == claim.BaselineVersion &&
		protectionDomainExposure(tunnel, claim.ProtectionDomain) == v1alpha1.ExposurePrivate
}

// protectionDomainExposure reports the listener exposure that owns the
// protection domain, or the empty exposure when the tunnel no longer records
// it.
func protectionDomainExposure(tunnel *v1alpha1.CloudflareTunnel, domain string) v1alpha1.Exposure {
	if tunnel == nil {
		return ""
	}
	for _, listener := range tunnel.Status.Listeners {
		for _, protectionDomain := range listener.ProtectionDomains {
			if protectionDomain.Name == domain {
				return listener.Exposure
			}
		}
	}
	return ""
}

func accessRevocationPublisherAvailable(ctx context.Context, reader client.Reader, tunnel *v1alpha1.CloudflareTunnel) (bool, error) {
	if tunnel == nil || tunnel.Status.GatewayRef == nil || tunnel.Status.GatewayRef.Name == "" || tunnel.Status.GatewayUID == "" {
		return false, nil
	}
	var gateway gatewayv1.Gateway
	key := types.NamespacedName{Namespace: tunnel.Namespace, Name: tunnel.Status.GatewayRef.Name}
	if err := reader.Get(ctx, key, &gateway); err != nil {
		if apierrors.IsNotFound(err) {
			return false, nil
		}
		return false, fmt.Errorf("get recorded Gateway %s while waiting for Access revocation: %w", key, err)
	}
	if gateway.UID != tunnel.Status.GatewayUID || !gateway.DeletionTimestamp.IsZero() || !gatewayClaimsTunnel(&gateway, tunnel) {
		return false, nil
	}
	return true, nil
}

func (r *AccessApplicationReconciler) failActiveTokenRevocation(
	ctx context.Context,
	application *v1alpha1.AccessApplication,
	compilation gatewayapi.AccessApplicationCompilation,
	cause error,
) (ctrl.Result, error) {
	// Report the failure instead of a stale wait reason such as
	// AccountNotReady; the latch stays until revocation succeeds.
	status := r.desiredStatus(application, compilation, application.Status.ApplicationID, application.Status.BypassApplications, false)
	preserveLatchedDataPlaneStatus(&status, application)
	now := r.now()
	setApplicationStatusCondition(&status, application, accessApplicationConditionProgrammed, metav1.ConditionFalse, "RevocationPending", "Access token revocation failed; the revocation latch stays in place", now)
	setApplicationStatusCondition(&status, application, accessApplicationConditionCleanupBlocked, metav1.ConditionTrue, "RemoteError", cause.Error(), now)
	return ctrl.Result{}, errors.Join(cause, r.patchStatus(ctx, application, status))
}

func (r *AccessApplicationReconciler) revokeAccessApplicationTokensInScope(
	ctx context.Context,
	remote AccessApplicationCloudflareClient,
	accountID string,
	scope flarecloudflare.AccessScope,
	application *v1alpha1.AccessApplication,
) error {
	if effectiveManagementPolicy(application.Spec.ManagementPolicy) == v1alpha1.ManagementPolicyObserveOnly {
		return nil
	}
	isProxy := application.Spec.Type == v1alpha1.AccessApplicationTypeProxyEndpoint
	hasClientIdentity := r.Client != nil && application.UID != ""
	ids := make(map[string]struct{}, len(application.Status.BypassApplications)+1)
	if !hasClientIdentity {
		if !isProxy && application.Spec.Adoption.Mode != v1alpha1.AdoptionModeAdoptByID && application.Status.OwnershipVerified &&
			(!accessApplicationZoneRecorded(application) || scope.ZoneID == application.Status.ZoneID) {
			if application.Status.ApplicationID != "" {
				ids[application.Status.ApplicationID] = struct{}{}
			}
			for _, child := range application.Status.BypassApplications {
				if child.ApplicationID != "" {
					ids[child.ApplicationID] = struct{}{}
				}
			}
		}
	} else {
		ownerTag, _, err := r.accessIdentity(ctx, application)
		if err != nil {
			return err
		}
		key, signedTag, err := r.accessSigningIdentity(ctx, application)
		if err != nil {
			return err
		}
		ownerTags := []string{ownerTag}
		if signedTag != "" && signedTag != ownerTag {
			ownerTags = append(ownerTags, signedTag)
		}
		attempt, verifiedAttempt, err := r.parseVerifiedRemoteAttempt(ctx, application, accountID)
		if err != nil {
			return err
		}
		applications, err := remote.ListAccessApplications(ctx, scope)
		if err != nil {
			return fmt.Errorf("list Access applications for token revocation in scope %q: %w", scope.ZoneID, err)
		}
		parentIDs, childIDs, _, err := accessApplicationDeletionTargetsWithNames(application, ownerTags, key, applications, attemptParentNamesForScope(attempt, verifiedAttempt, scope))
		if err != nil {
			return err
		}
		if !isProxy {
			for id := range parentIDs {
				ids[id] = struct{}{}
			}
		}
		for id := range childIDs {
			ids[id] = struct{}{}
		}
	}
	for _, id := range sortedStringKeys(ids) {
		if err := remote.RevokeAccessApplicationTokens(ctx, scope, id); err != nil && !isRemoteNotFound(err) {
			return fmt.Errorf("revoke Access application %s tokens: %w", id, err)
		}
	}
	return nil
}

type scopedAccessApplicationID struct {
	scope flarecloudflare.AccessScope
	id    string
}

func (r *AccessApplicationReconciler) revokeApplicationTokensAfterHandoff(ctx context.Context, application *v1alpha1.AccessApplication) error {
	if effectiveManagementPolicy(application.Spec.ManagementPolicy) == v1alpha1.ManagementPolicyObserveOnly {
		return nil
	}
	revoked, err := revocationTokensAlreadyRevoked(application)
	if err != nil || revoked {
		return err
	}
	account, err := r.accountForDeletion(ctx, application)
	if err != nil {
		return err
	}
	remote, granted, err := r.cloudflareClientForVerifiedCleanup(ctx, application, account)
	if err != nil {
		return err
	}
	if application.Spec.Type == v1alpha1.AccessApplicationTypeProxyEndpoint {
		scope, checkpoint, err := r.accessApplicationScopeForCleanup(ctx, application, account)
		if err != nil {
			return err
		}
		if granted {
			return r.revokeApplicationTokensWithCheckpoint(ctx, remote, account.Spec.AccountID, scope, application, checkpoint, true)
		}
		targets, err := r.verifiedAccessApplicationTargetsWithCheckpoint(ctx, remote, account.Spec.AccountID, scope, application, checkpoint, true)
		if err != nil {
			return err
		}
		for _, target := range targets {
			if err := remote.RevokeAccessApplicationTokens(ctx, target.scope, target.id); err != nil && !isRemoteNotFound(err) {
				return fmt.Errorf("revoke Access application %s tokens: %w", target.id, err)
			}
		}
		return r.markRevocationTokensRevoked(ctx, application)
	}
	scopes, _, scopeErr := r.accessApplicationCleanupScopes(ctx, remote, account, application)
	if scopeErr != nil {
		return scopeErr
	}
	if granted {
		return r.revokeApplicationTokensWithScopes(ctx, remote, account.Spec.AccountID, scopes, application)
	}
	for _, cleanupScope := range scopes {
		ids, idScope, err := r.verifiedAccessApplicationIDs(ctx, remote, account.Spec.AccountID, cleanupScope, application)
		if err != nil {
			return err
		}
		for _, id := range ids {
			if err := remote.RevokeAccessApplicationTokens(ctx, idScope, id); err != nil && !isRemoteNotFound(err) {
				return fmt.Errorf("revoke Access application %s tokens: %w", id, err)
			}
		}
	}
	return r.markRevocationTokensRevoked(ctx, application)
}

func (r *AccessApplicationReconciler) verifiedAccessApplicationTargetsWithCheckpoint(
	ctx context.Context,
	remote AccessApplicationCloudflareClient,
	accountID string,
	scope flarecloudflare.AccessScope,
	application *v1alpha1.AccessApplication,
	checkpoint *accessApplicationProxyCheckpoint,
	checkpointLoaded bool,
) ([]scopedAccessApplicationID, error) {
	if application.Spec.Type != v1alpha1.AccessApplicationTypeProxyEndpoint {
		ids, idScope, err := r.verifiedAccessApplicationIDs(ctx, remote, accountID, scope, application)
		if err != nil {
			return nil, err
		}
		targets := make([]scopedAccessApplicationID, 0, len(ids))
		for _, id := range ids {
			targets = append(targets, scopedAccessApplicationID{scope: idScope, id: id})
		}
		return targets, nil
	}
	id, bound, _, err := r.verifiedProxyEndpointApplicationIDWithCheckpoint(ctx, remote, accountID, scope, application, false, false, checkpoint, checkpointLoaded)
	if err != nil {
		return nil, err
	}
	var targets []scopedAccessApplicationID
	if id != "" {
		targets = append(targets, scopedAccessApplicationID{scope: bound, id: id})
	}
	attempt, verifiedAttempt, err := r.parseVerifiedRemoteAttempt(ctx, application, accountID)
	if err != nil {
		return nil, err
	}
	if len(application.Status.BypassApplications) == 0 && len(application.Spec.Bypass.Children) == 0 &&
		(!verifiedAttempt || (len(attempt.BypassDeletionPolicies) == 0 && len(attempt.OrphanedBypassIDs) == 0)) {
		return targets, nil
	}
	var orphanedIDs map[string]struct{}
	if len(application.Status.BypassApplications) > 0 {
		_, orphanedIDs, err = r.bypassOrphanLedgerState(ctx, application)
		if err != nil {
			return nil, err
		}
	}
	if verifiedAttempt && len(attempt.OrphanedBypassIDs) > 0 {
		if orphanedIDs == nil {
			orphanedIDs = make(map[string]struct{}, len(attempt.OrphanedBypassIDs))
		}
		for _, orphanID := range attempt.OrphanedBypassIDs {
			orphanedIDs[orphanID] = struct{}{}
		}
	}
	ownerTag, _, err := r.accessIdentity(ctx, application)
	if err != nil {
		return nil, err
	}
	key, signedTag, err := r.accessSigningIdentity(ctx, application)
	if err != nil {
		return nil, err
	}
	ownerTags := []string{ownerTag}
	if signedTag != "" && signedTag != ownerTag {
		ownerTags = append(ownerTags, signedTag)
	}
	seenScopes := make(map[string]struct{}, 4)
	var bypassScopes []flarecloudflare.AccessScope
	for _, bypassScope := range proxyEndpointBypassScopes(bound, application) {
		bypassScopes = appendUniqueAccessScope(bypassScopes, seenScopes, bypassScope)
	}
	if verifiedAttempt {
		if attempt.ZoneID != nil {
			bypassScopes = appendUniqueAccessScope(bypassScopes, seenScopes, flarecloudflare.AccessScope{ZoneID: *attempt.ZoneID})
		}
		if attempt.PendingZoneID != nil {
			bypassScopes = appendUniqueAccessScope(bypassScopes, seenScopes, flarecloudflare.AccessScope{ZoneID: *attempt.PendingZoneID})
		}
	}
	for _, bypassScope := range bypassScopes {
		applications, err := remote.ListAccessApplications(ctx, bypassScope)
		if err != nil {
			return nil, fmt.Errorf("list Access applications for verified revocation: %w", err)
		}
		_, childIDs, _, err := accessApplicationDeletionTargetsWithNames(application, ownerTags, key, applications, attemptParentNamesForScope(attempt, verifiedAttempt, bypassScope))
		if err != nil {
			return nil, err
		}
		if err := verifyOwnedRemoteApplications(application, nil, childIDs, applications, orphanedIDs); err != nil {
			return nil, err
		}
		for _, childID := range sortedStringKeys(childIDs) {
			targets = append(targets, scopedAccessApplicationID{scope: bypassScope, id: childID})
		}
	}
	return targets, nil
}

// verifiedAccessApplicationIDs returns the applications this object provably
// owns and the scope they live in. A ProxyEndpoint checkpoint records its own
// zone, which can differ from scope after a zone change.
func (r *AccessApplicationReconciler) verifiedAccessApplicationIDs(
	ctx context.Context,
	remote AccessApplicationCloudflareClient,
	accountID string,
	scope flarecloudflare.AccessScope,
	application *v1alpha1.AccessApplication,
) ([]string, flarecloudflare.AccessScope, error) {
	if application.Spec.Type == v1alpha1.AccessApplicationTypeProxyEndpoint {
		id, bound, err := r.verifiedProxyEndpointApplicationID(ctx, remote, accountID, scope, application, false, false)
		if err != nil || id == "" {
			return nil, bound, err
		}
		return []string{id}, bound, nil
	}
	var orphanedIDs map[string]struct{}
	if len(application.Status.BypassApplications) > 0 {
		var err error
		_, orphanedIDs, err = r.bypassOrphanLedgerState(ctx, application)
		if err != nil {
			return nil, scope, err
		}
	}
	ownerTag, _, err := r.accessIdentity(ctx, application)
	if err != nil {
		return nil, scope, err
	}
	key, signedTag, err := r.accessSigningIdentity(ctx, application)
	if err != nil {
		return nil, scope, err
	}
	ownerTags := []string{ownerTag}
	if signedTag != "" && signedTag != ownerTag {
		ownerTags = append(ownerTags, signedTag)
	}
	attempt, verifiedAttempt, err := r.parseVerifiedRemoteAttempt(ctx, application, accountID)
	if err != nil {
		return nil, scope, err
	}
	applications, err := remote.ListAccessApplications(ctx, scope)
	if err != nil {
		return nil, scope, fmt.Errorf("list Access applications for verified revocation: %w", err)
	}
	parentIDs, childIDs, _, err := accessApplicationDeletionTargetsWithNames(application, ownerTags, key, applications, attemptParentNamesForScope(attempt, verifiedAttempt, scope))
	if err != nil {
		return nil, scope, err
	}
	if verifiedAttempt && len(attempt.OrphanedBypassIDs) > 0 {
		if orphanedIDs == nil {
			orphanedIDs = make(map[string]struct{}, len(attempt.OrphanedBypassIDs))
		}
		for _, orphanID := range attempt.OrphanedBypassIDs {
			orphanedIDs[orphanID] = struct{}{}
		}
	}
	if err := verifyOwnedRemoteApplications(application, parentIDs, childIDs, applications, orphanedIDs); err != nil {
		return nil, scope, err
	}
	ids := make(map[string]struct{}, len(parentIDs)+len(childIDs))
	for id := range parentIDs {
		ids[id] = struct{}{}
	}
	for id := range childIDs {
		ids[id] = struct{}{}
	}
	return sortedStringKeys(ids), scope, nil
}

func verifyOwnedRemoteApplications(
	application *v1alpha1.AccessApplication,
	parentIDs map[string]struct{},
	childIDs map[string]struct{},
	applications []flarecloudflare.AccessApplication,
	orphanedIDs map[string]struct{},
) error {
	remoteByID := make(map[string]struct{}, len(applications))
	for i := range applications {
		if applications[i].ID != "" {
			remoteByID[applications[i].ID] = struct{}{}
		}
	}
	if application.Spec.Type != v1alpha1.AccessApplicationTypeProxyEndpoint && application.Status.ApplicationID != "" {
		if _, exists := remoteByID[application.Status.ApplicationID]; exists {
			if _, owned := parentIDs[application.Status.ApplicationID]; !owned {
				return faults.New(faults.ClassOwnershipConflict, "Conflict", fmt.Sprintf("ownership conflict: Access application %q lacks verified ownership markers", application.Status.ApplicationID))
			}
		}
	}
	for _, child := range application.Status.BypassApplications {
		if child.ApplicationID == "" {
			continue
		}
		if _, orphaned := orphanedIDs[child.ApplicationID]; orphaned {
			continue
		}
		if _, exists := remoteByID[child.ApplicationID]; exists {
			if _, owned := childIDs[child.ApplicationID]; !owned {
				return faults.New(faults.ClassOwnershipConflict, "Conflict", fmt.Sprintf("ownership conflict: bypass Access application %q lacks verified ownership markers", child.ApplicationID))
			}
		}
	}
	return nil
}

func (r *AccessApplicationReconciler) revokeApplicationTokensWithClient(
	ctx context.Context,
	remote AccessApplicationCloudflareClient,
	accountID string,
	scope flarecloudflare.AccessScope,
	application *v1alpha1.AccessApplication,
) error {
	return r.revokeApplicationTokensWithCheckpoint(ctx, remote, accountID, scope, application, nil, false)
}

func (r *AccessApplicationReconciler) revokeApplicationTokensWithCheckpoint(
	ctx context.Context,
	remote AccessApplicationCloudflareClient,
	accountID string,
	scope flarecloudflare.AccessScope,
	application *v1alpha1.AccessApplication,
	checkpoint *accessApplicationProxyCheckpoint,
	checkpointLoaded bool,
) error {
	if effectiveManagementPolicy(application.Spec.ManagementPolicy) == v1alpha1.ManagementPolicyObserveOnly {
		return nil
	}
	revoked, err := revocationTokensAlreadyRevoked(application)
	if err != nil || revoked {
		return err
	}
	if application.Spec.Type == v1alpha1.AccessApplicationTypeProxyEndpoint {
		parentScope, err := r.revokeProxyEndpointTokensWithCheckpoint(ctx, remote, accountID, scope, application, checkpoint, checkpointLoaded)
		if err != nil {
			return err
		}
		var attempt accessRemoteAttemptPayload
		verifiedAttempt := false
		if r.Client != nil && application.UID != "" {
			attempt, verifiedAttempt, err = r.parseVerifiedRemoteAttempt(ctx, application, accountID)
			if err != nil {
				return err
			}
		}
		if len(application.Status.BypassApplications) > 0 || len(application.Spec.Bypass.Children) > 0 ||
			(verifiedAttempt && (len(attempt.BypassDeletionPolicies) > 0 || len(attempt.OrphanedBypassIDs) > 0)) {
			seenScopes := make(map[string]struct{}, 4)
			var bypassScopes []flarecloudflare.AccessScope
			for _, bypassScope := range proxyEndpointBypassScopes(parentScope, application) {
				bypassScopes = appendUniqueAccessScope(bypassScopes, seenScopes, bypassScope)
			}
			if verifiedAttempt {
				if attempt.ZoneID != nil {
					bypassScopes = appendUniqueAccessScope(bypassScopes, seenScopes, flarecloudflare.AccessScope{ZoneID: *attempt.ZoneID})
				}
				if attempt.PendingZoneID != nil {
					bypassScopes = appendUniqueAccessScope(bypassScopes, seenScopes, flarecloudflare.AccessScope{ZoneID: *attempt.PendingZoneID})
				}
			}
			for _, bypassScope := range bypassScopes {
				if err := r.revokeAccessApplicationTokensInScope(ctx, remote, accountID, bypassScope, application); err != nil {
					return err
				}
			}
		}
		return r.markRevocationTokensRevoked(ctx, application)
	}
	if err := r.revokeAccessApplicationTokensInScope(ctx, remote, accountID, scope, application); err != nil {
		return err
	}
	return r.markRevocationTokensRevoked(ctx, application)
}

func (r *AccessApplicationReconciler) revokeApplicationTokensWithScopes(
	ctx context.Context,
	remote AccessApplicationCloudflareClient,
	accountID string,
	scopes []flarecloudflare.AccessScope,
	application *v1alpha1.AccessApplication,
) error {
	if effectiveManagementPolicy(application.Spec.ManagementPolicy) == v1alpha1.ManagementPolicyObserveOnly {
		return nil
	}
	revoked, err := revocationTokensAlreadyRevoked(application)
	if err != nil || revoked {
		return err
	}
	if application.Spec.Type == v1alpha1.AccessApplicationTypeProxyEndpoint {
		var primaryScope flarecloudflare.AccessScope
		if len(scopes) > 0 {
			primaryScope = scopes[0]
		}
		return r.revokeApplicationTokensWithCheckpoint(ctx, remote, accountID, primaryScope, application, nil, false)
	}
	for _, scope := range scopes {
		if err := r.revokeAccessApplicationTokensInScope(ctx, remote, accountID, scope, application); err != nil {
			return err
		}
	}
	return r.markRevocationTokensRevoked(ctx, application)
}

func revocationTokensAlreadyRevoked(application *v1alpha1.AccessApplication) (bool, error) {
	raw := application.Annotations[accessApplicationRevocationAnnotation]
	latch, ok := gatewayapi.ParseAccessRevocationLatch(raw)
	if !ok {
		return false, nil
	}
	return application.UID != "" &&
		application.Status.Revocation != nil &&
		application.Status.Revocation.TokensRevoked &&
		application.Status.Revocation.LatchDigest == gatewayapi.AccessRevocationLatchDigest(application.UID, latch.Claims), nil
}

func (r *AccessApplicationReconciler) markRevocationTokensRevoked(ctx context.Context, application *v1alpha1.AccessApplication) error {
	if effectiveManagementPolicy(application.Spec.ManagementPolicy) == v1alpha1.ManagementPolicyObserveOnly {
		return nil
	}
	raw := application.Annotations[accessApplicationRevocationAnnotation]
	if raw == "" {
		return errors.New("cannot mark Access tokens revoked without a revocation latch")
	}
	latch, ok := gatewayapi.ParseAccessRevocationLatch(raw)
	if !ok {
		return errors.New("decode Access revocation latch: malformed or missing claims")
	}
	if !latch.TokensRevoked {
		latch.TokensRevoked = true
		payload, err := json.Marshal(latch)
		if err != nil {
			return fmt.Errorf("encode Access revocation latch: %w", err)
		}
		before := application.DeepCopy()
		application.Annotations[accessApplicationRevocationAnnotation] = string(payload)
		if err := r.Patch(ctx, application, client.MergeFrom(before)); err != nil {
			return fmt.Errorf("persist Access token revocation: %w", err)
		}
	}
	if application.UID == "" {
		return nil
	}
	latchDigest := gatewayapi.AccessRevocationLatchDigest(application.UID, latch.Claims)
	if latchDigest == "" {
		return nil
	}
	if application.Status.Revocation != nil &&
		application.Status.Revocation.TokensRevoked &&
		application.Status.Revocation.LatchDigest == latchDigest {
		return nil
	}
	status := *application.Status.DeepCopy()
	revStatus := v1alpha1.AccessApplicationRevocationStatus{
		LatchDigest:   latchDigest,
		TokensRevoked: true,
	}
	if status.Revocation != nil && status.Revocation.LatchDigest == latchDigest {
		revStatus.ObservedGeneration = status.Revocation.ObservedGeneration
		revStatus.Acknowledged = status.Revocation.Acknowledged
		revStatus.Released = status.Revocation.Released
	}
	status.Revocation = &revStatus
	if err := r.patchStatus(ctx, application, status); err != nil {
		return fmt.Errorf("persist Access token revocation status proof: %w", err)
	}
	application.Status = status
	return nil
}

func (r *AccessApplicationReconciler) clearRevocationLatch(ctx context.Context, application *v1alpha1.AccessApplication) error {
	if _, exists := application.Annotations[accessApplicationRevocationAnnotation]; exists {
		before := application.DeepCopy()
		delete(application.Annotations, accessApplicationRevocationAnnotation)
		if err := r.Patch(ctx, application, client.MergeFrom(before)); err != nil {
			return fmt.Errorf("clear Access revocation latch: %w", err)
		}
	}
	if application.Status.Revocation != nil {
		status := *application.Status.DeepCopy()
		status.Revocation = nil
		if err := r.patchStatus(ctx, application, status); err != nil {
			return fmt.Errorf("clear Access revocation status proof: %w", err)
		}
		application.Status = status
	}
	return nil
}

func (r *AccessApplicationReconciler) reconcileDelete(ctx context.Context, application *v1alpha1.AccessApplication) (ctrl.Result, error) {
	if !controllerutil.ContainsFinalizer(application, v1alpha1.AccessApplicationFinalizer) {
		return ctrl.Result{}, nil
	}
	programmed := meta.FindStatusCondition(application.Status.Conditions, accessApplicationConditionProgrammed)
	if programmed == nil || programmed.Status != metav1.ConditionFalse || programmed.ObservedGeneration != application.Generation {
		status := *application.Status.DeepCopy()
		setApplicationStatusCondition(&status, application, accessApplicationConditionProgrammed, metav1.ConditionFalse, "Pending", "Access application deletion is pending", r.now())
		if err := r.patchStatus(ctx, application, status); err != nil {
			return ctrl.Result{}, err
		}
		application.Status = status
	}
	if _, validLatch := gatewayapi.ParseAccessRevocationLatch(application.Annotations[accessApplicationRevocationAnnotation]); !validLatch {
		if err := r.latchRevocation(ctx, application); err != nil {
			return r.finishDeleteError(ctx, application, err)
		}
		if err := r.deleteAUDSecrets(ctx, application); err != nil {
			return r.finishDeleteError(ctx, application, err)
		}
		return ctrl.Result{RequeueAfter: accessApplicationRequeue}, nil
	}
	if err := r.deleteAUDSecrets(ctx, application); err != nil {
		return r.finishDeleteError(ctx, application, err)
	}
	blocked, message, reason, err := r.revocationAcknowledged(ctx, application)
	if err != nil {
		return r.finishDeleteError(ctx, application, err)
	}
	if !blocked {
		status := *application.Status.DeepCopy()
		conditionStatus := metav1.ConditionFalse
		requeue := accessApplicationRequeue
		switch reason {
		case accessRevocationPublisherUnavailable:
			conditionStatus = metav1.ConditionTrue
		case "AccountUnavailable":
			conditionStatus = metav1.ConditionTrue
			requeue = 0
		default:
			reason = "Pending"
			if r.now().Sub(application.DeletionTimestamp.Time) >= accessApplicationCleanupLimit {
				conditionStatus = metav1.ConditionTrue
				reason = "CleanupTimedOut"
			}
		}
		setApplicationStatusCondition(&status, application, accessApplicationConditionCleanupBlocked, conditionStatus, reason, message, r.now())
		if err := r.patchStatus(ctx, application, status); err != nil {
			return ctrl.Result{}, err
		}
		return ctrl.Result{RequeueAfter: requeue}, nil
	}
	if accessApplicationHasRemoteEvidence(application) {
		if err := r.revokeApplicationTokensAfterHandoff(ctx, application); err != nil {
			return r.finishDeleteError(ctx, application, err)
		}
		if effectiveManagementPolicy(application.Spec.ManagementPolicy) == v1alpha1.ManagementPolicyManaged &&
			effectiveDeletionPolicy(application.Spec.DeletionPolicy) == v1alpha1.DeletionPolicyDelete {
			if err := r.deleteManagedRemoteApplications(ctx, application); err != nil {
				return r.finishDeleteError(ctx, application, err)
			}
		}
	}
	if err := r.deletePrivateTunnelLedger(ctx, application); err != nil {
		return r.finishDeleteError(ctx, application, err)
	}
	if err := r.deleteBypassOrphanLedger(ctx, application); err != nil {
		return r.finishDeleteError(ctx, application, err)
	}
	before := application.DeepCopy()
	controllerutil.RemoveFinalizer(application, v1alpha1.AccessApplicationFinalizer)
	if err := r.Patch(ctx, application, client.MergeFrom(before)); err != nil {
		return ctrl.Result{}, fmt.Errorf("remove AccessApplication finalizer: %w", err)
	}
	return ctrl.Result{}, nil
}

func legacyVerifiedAccountUnchanged(account *v1alpha1.CloudflareAccount) bool {
	if account == nil || account.Status.Verified.AccountID != "" ||
		account.Status.Verified.TeamName == "" || account.Status.Verified.AuthDomain == "" {
		return false
	}
	if account.Generation > 0 {
		accepted := meta.FindStatusCondition(account.Status.Conditions, v1alpha1.CloudflareAccountConditionAccepted)
		return accepted != nil && accepted.ObservedGeneration == account.Generation
	}
	return true
}

func (r *AccessApplicationReconciler) finishDeleteError(ctx context.Context, application *v1alpha1.AccessApplication, cause error) (ctrl.Result, error) {
	status := *application.Status.DeepCopy()
	now := r.now()
	if account, waiting := cloudflareAccountNotReady(cause); waiting {
		setApplicationStatusCondition(&status, application, accessApplicationConditionProgrammed, metav1.ConditionFalse, "CleanupBlocked", "Access application deletion is blocked", now)
		return r.waitForCloudflareAccount(ctx, application, status, account)
	}
	setApplicationStatusCondition(&status, application, accessApplicationConditionCleanupBlocked, metav1.ConditionTrue, "RemoteError", cleanupBlockedErrorMessage(cause), now)
	setApplicationStatusCondition(&status, application, accessApplicationConditionProgrammed, metav1.ConditionFalse, "CleanupBlocked", "Access application deletion is blocked", now)
	return ctrl.Result{}, errors.Join(cause, r.patchStatus(ctx, application, status))
}

// waitForCloudflareAccount records that Access token revocation or remote
// cleanup is waiting for an unready CloudflareAccount and requeues without a
// reconcile error, so the wait does not grow the object's failure backoff.
// The revocation latch, tombstones, and unrevoked tokens stay recorded and the
// hold stays unreleased (fail closed); the CloudflareAccount watch requeues the
// application as soon as the account recovers.
func (r *AccessApplicationReconciler) waitForCloudflareAccount(ctx context.Context, application *v1alpha1.AccessApplication, status v1alpha1.AccessApplicationStatus, account string) (ctrl.Result, error) {
	if status.Revocation != nil {
		revocation := *status.Revocation
		revocation.Released = false
		status.Revocation = &revocation
	}
	message := fmt.Sprintf("Access token revocation and cleanup are waiting for CloudflareAccount %q to be Accepted with valid credentials", account)
	setApplicationStatusCondition(&status, application, accessApplicationConditionCleanupBlocked, metav1.ConditionTrue, accessApplicationAccountNotReady, message, r.now())
	return ctrl.Result{RequeueAfter: accessApplicationAccountWaitRequeue}, r.patchStatus(ctx, application, status)
}

// accessApplicationHasRemoteEvidence reports whether a Cloudflare object may
// exist for the application. Without it the controller never wrote to
// Cloudflare, so deletion needs no remote cleanup and must not run the
// grant-gated client, which would block namespaces that were never granted.
func accessApplicationHasRemoteEvidence(application *v1alpha1.AccessApplication) bool {
	_, attempted := application.Annotations[accessApplicationRemoteAttemptAnnotation]
	return attempted ||
		application.Status.ApplicationID != "" ||
		len(application.Status.BypassApplications) > 0 ||
		application.Status.OwnershipVerified
}

func appendUniqueStrings(values []string, items ...string) []string {
	for _, item := range items {
		if item == "" || slices.Contains(values, item) {
			continue
		}
		values = append(values, item)
	}
	return values
}

func cloneBypassDeletionPolicies(src map[string]v1alpha1.DeletionPolicy) map[string]v1alpha1.DeletionPolicy {
	if len(src) == 0 {
		return nil
	}
	out := make(map[string]v1alpha1.DeletionPolicy, len(src))
	for name, policy := range src {
		out[name] = policy
	}
	return out
}

const (
	bypassDeletionPolicyIDPrefix    = "id:"
	bypassDeletionPolicyScopePrefix = "scope:"
)

func bypassDeletionPolicyIDKey(zoneID, childID string) string {
	if childID == "" {
		return ""
	}
	return bypassDeletionPolicyIDPrefix + zoneID + "\x00" + childID
}

func bypassDeletionPolicyScopeNameKey(zoneID, childName string) string {
	if childName == "" {
		return ""
	}
	return bypassDeletionPolicyScopePrefix + zoneID + "\x00" + childName
}

func lookupBypassDeletionPolicy(
	attempt accessRemoteAttemptPayload,
	verifiedAttempt bool,
	scope flarecloudflare.AccessScope,
	remoteChild flarecloudflare.AccessApplication,
) (v1alpha1.DeletionPolicy, bool) {
	if !verifiedAttempt || len(attempt.BypassDeletionPolicies) == 0 {
		return "", false
	}
	if key := bypassDeletionPolicyIDKey(scope.ZoneID, remoteChild.ID); key != "" {
		if recordedPolicy, found := attempt.BypassDeletionPolicies[key]; found && recordedPolicy != "" {
			return recordedPolicy, true
		}
	}
	if key := bypassDeletionPolicyScopeNameKey(scope.ZoneID, remoteChild.Name); key != "" {
		if recordedPolicy, found := attempt.BypassDeletionPolicies[key]; found && recordedPolicy != "" {
			return recordedPolicy, true
		}
	}
	return "", false
}

func initializedRemoteAttemptPayload(
	application *v1alpha1.AccessApplication,
	accountID string,
	scope flarecloudflare.AccessScope,
	attempt accessRemoteAttemptPayload,
	verified bool,
) accessRemoteAttemptPayload {
	if verified {
		payload := attempt
		payload.AccountID = accountID
		payload.ParentNames = slices.Clone(attempt.ParentNames)
		payload.PendingParentNames = slices.Clone(attempt.PendingParentNames)
		payload.BypassDeletionPolicies = cloneBypassDeletionPolicies(attempt.BypassDeletionPolicies)
		payload.OrphanedBypassIDs = slices.Clone(attempt.OrphanedBypassIDs)
		payload.OrphanedBypassTags = slices.Clone(attempt.OrphanedBypassTags)
		return payload
	}
	payload := accessRemoteAttemptPayload{AccountID: accountID}
	desiredName := ""
	if application.Spec.Type != v1alpha1.AccessApplicationTypeProxyEndpoint {
		desiredName = accessApplicationRemoteName(application)
	}
	if accessApplicationZoneRecorded(application) {
		recorded := application.Status.ZoneID
		payload.ZoneID = &recorded
		if scope.ZoneID != recorded {
			pending := scope.ZoneID
			payload.PendingZoneID = &pending
			if desiredName != "" {
				payload.PendingParentNames = []string{desiredName}
			}
		} else if desiredName != "" {
			payload.ParentNames = []string{desiredName}
		}
	} else {
		z := scope.ZoneID
		payload.ZoneID = &z
		if desiredName != "" {
			payload.ParentNames = []string{desiredName}
		}
	}
	return payload
}

func (r *AccessApplicationReconciler) preserveManagedBindingBeforeObserve(
	ctx context.Context,
	remote AccessApplicationCloudflareClient,
	accountID string,
	application *v1alpha1.AccessApplication,
	ownerTag string,
) error {
	if r.Client == nil || application.UID == "" ||
		application.Spec.Type == v1alpha1.AccessApplicationTypeProxyEndpoint ||
		!accessApplicationHasRemoteEvidence(application) {
		return nil
	}
	attempt, verified, err := r.parseVerifiedRemoteAttempt(ctx, application, accountID)
	if err != nil {
		return err
	}
	candidateScope := flarecloudflare.AccessScope{ZoneID: application.Status.ZoneID}
	signingKey, ownerTags, _, err := r.accessOwnerTags(ctx, application, ownerTag)
	if err != nil {
		return err
	}
	apps, listErr := remote.ListAccessApplications(ctx, candidateScope)
	if listErr != nil {
		return fmt.Errorf("list Access applications before ObserveOnly transition: %w", listErr)
	}
	var parentNames []string
	if verified && attempt.ZoneID != nil && *attempt.ZoneID == candidateScope.ZoneID {
		parentNames = appendUniqueStrings(parentNames, attempt.ParentNames...)
	}
	hasOwnedRemote := false
	for _, candidate := range apps {
		if !hasAccessTag(candidate.Tags, accessManagedTag) || !hasAnyAccessTag(candidate.Tags, ownerTags) {
			continue
		}
		if foreign := foreignAccessOwnerTags(candidate.Tags, ownerTags); len(foreign) > 0 {
			continue
		}
		if _, isBypass := ownedBypassApplicationTag(candidate, ownerTags, signingKey); isBypass {
			hasOwnedRemote = true
			continue
		}
		hasOwnedRemote = true
		if candidate.Name != "" {
			parentNames = appendUniqueStrings(parentNames, candidate.Name)
		}
	}
	if !hasOwnedRemote {
		return nil
	}
	parentNames = appendUniqueStrings(parentNames, accessApplicationRemoteName(application))
	if verified && attempt.ZoneID != nil && *attempt.ZoneID == candidateScope.ZoneID && slices.Equal(attempt.ParentNames, parentNames) {
		return nil
	}
	payload := initializedRemoteAttemptPayload(application, accountID, candidateScope, attempt, verified)
	z := candidateScope.ZoneID
	payload.ZoneID = &z
	payload.ParentNames = parentNames
	return r.writeSignedRemoteAttempt(ctx, application, payload, true)
}

func (r *AccessApplicationReconciler) markRemoteAttempt(
	ctx context.Context,
	application *v1alpha1.AccessApplication,
	accountID string,
	scope flarecloudflare.AccessScope,
) error {
	if r.Client == nil || application.UID == "" {
		return nil
	}
	desiredName := ""
	if application.Spec.Type != v1alpha1.AccessApplicationTypeProxyEndpoint {
		desiredName = accessApplicationRemoteName(application)
	}
	attempt, verified, parseErr := r.parseVerifiedRemoteAttempt(ctx, application, accountID)
	if parseErr != nil {
		return parseErr
	}
	var preservedPolicies map[string]v1alpha1.DeletionPolicy
	var preservedManagedProxy string
	var preservedObservedProxy string
	var preservedOrphanedIDs []string
	var preservedOrphanedTags []string
	if verified {
		preservedPolicies = cloneBypassDeletionPolicies(attempt.BypassDeletionPolicies)
		if application.Spec.Type == v1alpha1.AccessApplicationTypeProxyEndpoint {
			preservedManagedProxy = attempt.ManagedProxyID
		}
		preservedObservedProxy = attempt.ObservedProxyID
		preservedOrphanedIDs = slices.Clone(attempt.OrphanedBypassIDs)
		preservedOrphanedTags = slices.Clone(attempt.OrphanedBypassTags)
	}
	var payload accessRemoteAttemptPayload
	if accessApplicationZoneRecorded(application) {
		committed := application.Status.ZoneID
		committedNames := attemptParentNamesForScope(attempt, verified, flarecloudflare.AccessScope{ZoneID: committed})
		if committed == scope.ZoneID {
			if !verified || (attempt.PendingZoneID == nil && len(attempt.PendingParentNames) == 0 && (desiredName == "" || slices.Contains(committedNames, desiredName))) {
				return nil
			}
			payload = accessRemoteAttemptPayload{
				AccountID:              accountID,
				ZoneID:                 &committed,
				ParentNames:            appendUniqueStrings(committedNames, desiredName),
				BypassDeletionPolicies: preservedPolicies,
				ManagedProxyID:         preservedManagedProxy,
				ObservedProxyID:        preservedObservedProxy,
				OrphanedBypassIDs:      preservedOrphanedIDs,
				OrphanedBypassTags:     preservedOrphanedTags,
			}
		} else {
			var pendingNames []string
			if verified && attempt.PendingZoneID != nil && *attempt.PendingZoneID == scope.ZoneID {
				pendingNames = appendUniqueStrings(pendingNames, attempt.PendingParentNames...)
			}
			pendingNames = appendUniqueStrings(pendingNames, desiredName)
			payload = accessRemoteAttemptPayload{
				AccountID:              accountID,
				ZoneID:                 &committed,
				ParentNames:            committedNames,
				PendingZoneID:          &scope.ZoneID,
				PendingParentNames:     pendingNames,
				BypassDeletionPolicies: preservedPolicies,
				ManagedProxyID:         preservedManagedProxy,
				ObservedProxyID:        preservedObservedProxy,
				OrphanedBypassIDs:      preservedOrphanedIDs,
				OrphanedBypassTags:     preservedOrphanedTags,
			}
		}
	} else {
		parentNames := appendUniqueStrings(attemptParentNamesForScope(attempt, verified, scope), desiredName)
		payload = accessRemoteAttemptPayload{
			AccountID:              accountID,
			ZoneID:                 &scope.ZoneID,
			ParentNames:            parentNames,
			BypassDeletionPolicies: preservedPolicies,
			ManagedProxyID:         preservedManagedProxy,
			ObservedProxyID:        preservedObservedProxy,
			OrphanedBypassIDs:      preservedOrphanedIDs,
			OrphanedBypassTags:     preservedOrphanedTags,
		}
	}
	return r.writeSignedRemoteAttempt(ctx, application, payload, true)
}

func (r *AccessApplicationReconciler) confirmRemoteAttemptScope(
	ctx context.Context,
	application *v1alpha1.AccessApplication,
	accountID string,
	scope flarecloudflare.AccessScope,
) error {
	if r.Client == nil || application.UID == "" || accountID == "" {
		return nil
	}
	attempt, verified, err := r.parseVerifiedRemoteAttempt(ctx, application, accountID)
	if err != nil {
		return err
	}
	var preservedPolicies map[string]v1alpha1.DeletionPolicy
	var preservedOrphanedTags []string
	if verified {
		preservedPolicies = cloneBypassDeletionPolicies(attempt.BypassDeletionPolicies)
		preservedOrphanedTags = slices.Clone(attempt.OrphanedBypassTags)
	}
	desiredName := ""
	wantManagedProxyID := ""
	if application.Spec.Type == v1alpha1.AccessApplicationTypeProxyEndpoint {
		wantManagedProxyID = application.Status.ApplicationID
	} else {
		desiredName = accessApplicationRemoteName(application)
	}
	wantNames := appendUniqueStrings(nil, desiredName)
	if verified &&
		attempt.PendingZoneID == nil &&
		len(attempt.PendingParentNames) == 0 &&
		attempt.ZoneID != nil && *attempt.ZoneID == scope.ZoneID &&
		slices.Equal(attempt.ParentNames, wantNames) &&
		attempt.ManagedProxyID == wantManagedProxyID &&
		attempt.ObservedProxyID == "" &&
		len(attempt.OrphanedBypassIDs) == 0 {
		return nil
	}
	return r.writeSignedRemoteAttempt(ctx, application, accessRemoteAttemptPayload{
		AccountID:              accountID,
		ZoneID:                 &scope.ZoneID,
		ParentNames:            wantNames,
		BypassDeletionPolicies: preservedPolicies,
		ManagedProxyID:         wantManagedProxyID,
		OrphanedBypassTags:     preservedOrphanedTags,
	}, true)
}

func (r *AccessApplicationReconciler) reconcileOrphanedBypassTagsOnActive(
	ctx context.Context,
	remote AccessApplicationCloudflareClient,
	accountID string,
	application *v1alpha1.AccessApplication,
	ownerTag string,
	children []v1alpha1.AccessBypassApplicationStatus,
) error {
	if r.Client == nil || application.UID == "" || accountID == "" {
		return nil
	}
	attempt, verified, err := r.parseVerifiedRemoteAttempt(ctx, application, accountID)
	if err != nil || !verified || len(attempt.OrphanedBypassTags) == 0 {
		return err
	}
	_, _, writeOwnerTag, err := r.accessOwnerTags(ctx, application, ownerTag)
	if err != nil {
		return err
	}
	activeTags := make(map[string]struct{}, len(children))
	for _, child := range children {
		childName := child.Name
		if childName == "" {
			childName = bypassChildApplicationName(accessApplicationRemoteName(application), child.Hostname, child.Path)
		}
		activeTags[accessBypassTag(writeOwnerTag, childName)] = struct{}{}
	}
	var remaining []string
	var firstErr error
	for _, tagName := range attempt.OrphanedBypassTags {
		if tagName == "" {
			continue
		}
		if _, active := activeTags[tagName]; active {
			continue
		}
		if delErr := remote.DeleteAccessTag(ctx, tagName); delErr != nil && !isRemoteNotFound(delErr) {
			remaining = appendUniqueStrings(remaining, tagName)
			if firstErr == nil {
				firstErr = fmt.Errorf("delete orphaned bypass Access tag %q: %w", tagName, delErr)
			}
		}
	}
	if !slices.Equal(attempt.OrphanedBypassTags, remaining) {
		attempt.OrphanedBypassTags = remaining
		if writeErr := r.writeSignedRemoteAttempt(ctx, application, attempt, true); writeErr != nil {
			return writeErr
		}
	}
	return firstErr
}

func (r *AccessApplicationReconciler) checkpointVerifiedAttemptScope(
	ctx context.Context,
	application *v1alpha1.AccessApplication,
	accountID string,
	scope flarecloudflare.AccessScope,
) error {
	if r.Client == nil || application.UID == "" {
		return nil
	}
	attempt, verified, err := r.parseVerifiedRemoteAttempt(ctx, application, accountID)
	if err != nil {
		return err
	}
	var preservedPolicies map[string]v1alpha1.DeletionPolicy
	var preservedObservedProxy string
	var preservedOrphanedIDs []string
	var preservedOrphanedTags []string
	if verified {
		preservedPolicies = cloneBypassDeletionPolicies(attempt.BypassDeletionPolicies)
		preservedObservedProxy = attempt.ObservedProxyID
		preservedOrphanedIDs = slices.Clone(attempt.OrphanedBypassIDs)
		preservedOrphanedTags = slices.Clone(attempt.OrphanedBypassTags)
	}
	var parentNames []string
	wantManagedProxyID := ""
	if application.Spec.Type == v1alpha1.AccessApplicationTypeProxyEndpoint {
		wantManagedProxyID = application.Status.ApplicationID
		if verified && attempt.ManagedProxyID != "" {
			wantManagedProxyID = attempt.ManagedProxyID
		}
	} else {
		parentNames = appendUniqueStrings(nil, accessApplicationRemoteName(application))
	}
	return r.writeSignedRemoteAttempt(ctx, application, accessRemoteAttemptPayload{
		AccountID:              accountID,
		ZoneID:                 &scope.ZoneID,
		ParentNames:            parentNames,
		BypassDeletionPolicies: preservedPolicies,
		ManagedProxyID:         wantManagedProxyID,
		ObservedProxyID:        preservedObservedProxy,
		OrphanedBypassIDs:      preservedOrphanedIDs,
		OrphanedBypassTags:     preservedOrphanedTags,
	}, false)
}

func (r *AccessApplicationReconciler) recordObservedProxyEndpointID(
	ctx context.Context,
	application *v1alpha1.AccessApplication,
	accountID string,
	scope flarecloudflare.AccessScope,
	observedID string,
) error {
	if r.Client == nil || application.UID == "" || accountID == "" || observedID == "" {
		return nil
	}
	attempt, verified, err := r.parseVerifiedRemoteAttempt(ctx, application, accountID)
	if err != nil {
		return err
	}
	if verified && attempt.ObservedProxyID == observedID {
		return nil
	}
	payload := initializedRemoteAttemptPayload(application, accountID, scope, attempt, verified)
	payload.ObservedProxyID = observedID
	return r.writeSignedRemoteAttempt(ctx, application, payload, true)
}

func (r *AccessApplicationReconciler) recordOrphanedBypass(
	ctx context.Context,
	application *v1alpha1.AccessApplication,
	accountID string,
	scope flarecloudflare.AccessScope,
	childID string,
	bypassTags []string,
) error {
	if r.Client == nil || application.UID == "" || accountID == "" || childID == "" {
		return nil
	}
	attempt, verified, err := r.parseVerifiedRemoteAttempt(ctx, application, accountID)
	if err != nil {
		return err
	}
	hasID := verified && slices.Contains(attempt.OrphanedBypassIDs, childID)
	hasAllTags := verified
	if hasAllTags {
		for _, tg := range bypassTags {
			if tg != "" && !slices.Contains(attempt.OrphanedBypassTags, tg) {
				hasAllTags = false
				break
			}
		}
	}
	if hasID && hasAllTags {
		return nil
	}
	payload := initializedRemoteAttemptPayload(application, accountID, scope, attempt, verified)
	payload.OrphanedBypassIDs = appendUniqueStrings(payload.OrphanedBypassIDs, childID)
	payload.OrphanedBypassTags = appendUniqueStrings(payload.OrphanedBypassTags, bypassTags...)
	return r.writeSignedRemoteAttempt(ctx, application, payload, false)
}

func (r *AccessApplicationReconciler) recordBypassDeletionPolicy(
	ctx context.Context,
	application *v1alpha1.AccessApplication,
	accountID string,
	scope flarecloudflare.AccessScope,
	childID string,
	childName string,
	deletionPolicy v1alpha1.DeletionPolicy,
) error {
	if r.Client == nil || application.UID == "" || accountID == "" {
		return nil
	}
	policyKey := bypassDeletionPolicyIDKey(scope.ZoneID, childID)
	if policyKey == "" {
		policyKey = bypassDeletionPolicyScopeNameKey(scope.ZoneID, childName)
	}
	if policyKey == "" {
		return nil
	}
	attempt, verified, err := r.parseVerifiedRemoteAttempt(ctx, application, accountID)
	if err != nil {
		return err
	}
	if verified {
		existing := attempt.BypassDeletionPolicies[policyKey]
		if existing == deletionPolicy {
			return nil
		}
		if childID == "" && existing == v1alpha1.DeletionPolicyOrphan && deletionPolicy == v1alpha1.DeletionPolicyDelete {
			return nil
		}
	}
	payload := initializedRemoteAttemptPayload(application, accountID, scope, attempt, verified)
	if payload.BypassDeletionPolicies == nil {
		payload.BypassDeletionPolicies = make(map[string]v1alpha1.DeletionPolicy)
	}
	payload.BypassDeletionPolicies[policyKey] = deletionPolicy
	return r.writeSignedRemoteAttempt(ctx, application, payload, true)
}

func (r *AccessApplicationReconciler) retireBypassDeletionPolicies(
	ctx context.Context,
	application *v1alpha1.AccessApplication,
	accountID string,
	keys []string,
) error {
	if r.Client == nil || application.UID == "" || accountID == "" || len(keys) == 0 {
		return nil
	}
	attempt, verified, err := r.parseVerifiedRemoteAttempt(ctx, application, accountID)
	if err != nil || !verified || len(attempt.BypassDeletionPolicies) == 0 {
		return err
	}
	cloned := cloneBypassDeletionPolicies(attempt.BypassDeletionPolicies)
	changed := false
	for _, key := range keys {
		if key == "" {
			continue
		}
		if _, found := cloned[key]; found {
			delete(cloned, key)
			changed = true
		}
	}
	if !changed {
		return nil
	}
	if len(cloned) == 0 {
		cloned = nil
	}
	attempt.BypassDeletionPolicies = cloned
	return r.writeSignedRemoteAttempt(ctx, application, attempt, true)
}

func (r *AccessApplicationReconciler) writeSignedRemoteAttempt(
	ctx context.Context,
	application *v1alpha1.AccessApplication,
	payload accessRemoteAttemptPayload,
	requireSameGeneration bool,
) error {
	want, err := r.formatSignedRemoteAttempt(ctx, application, payload)
	if err != nil || want == "" {
		return err
	}
	err = retry.RetryOnConflict(retry.DefaultBackoff, func() error {
		var current v1alpha1.AccessApplication
		if err := r.Get(ctx, client.ObjectKeyFromObject(application), &current); err != nil {
			return err
		}
		if requireSameGeneration && (current.UID != application.UID || current.Generation != application.Generation) {
			return errAccessApplicationStaleGeneration
		}
		if raw, attempted := current.Annotations[accessApplicationRemoteAttemptAnnotation]; attempted && raw == want {
			if application.Annotations == nil {
				application.Annotations = make(map[string]string)
			}
			application.Annotations[accessApplicationRemoteAttemptAnnotation] = want
			application.ResourceVersion = current.ResourceVersion
			return nil
		}
		before := current.DeepCopy()
		if current.Annotations == nil {
			current.Annotations = make(map[string]string)
		}
		current.Annotations[accessApplicationRemoteAttemptAnnotation] = want
		if err := r.Patch(ctx, &current, client.MergeFromWithOptions(before, client.MergeFromWithOptimisticLock{})); err != nil {
			return err
		}
		if requireSameGeneration && (current.UID != application.UID || current.Generation != application.Generation) {
			return errAccessApplicationStaleGeneration
		}
		if application.Annotations == nil {
			application.Annotations = make(map[string]string)
		}
		application.Annotations[accessApplicationRemoteAttemptAnnotation] = want
		application.ResourceVersion = current.ResourceVersion
		return nil
	})
	if err != nil {
		if errors.Is(err, errAccessApplicationStaleGeneration) {
			return errAccessApplicationStaleGeneration
		}
		return fmt.Errorf("record Access remote attempt: %w", err)
	}
	return nil
}

func (r *AccessApplicationReconciler) clearRemoteAttempt(ctx context.Context, application *v1alpha1.AccessApplication) error {
	if _, attempted := application.Annotations[accessApplicationRemoteAttemptAnnotation]; !attempted {
		return nil
	}
	if r.Client == nil {
		delete(application.Annotations, accessApplicationRemoteAttemptAnnotation)
		return nil
	}
	patched := application.DeepCopy()
	before := patched.DeepCopy()
	delete(patched.Annotations, accessApplicationRemoteAttemptAnnotation)
	if err := r.Patch(ctx, patched, client.MergeFrom(before)); err != nil {
		return fmt.Errorf("clear Access remote attempt: %w", err)
	}
	delete(application.Annotations, accessApplicationRemoteAttemptAnnotation)
	application.ResourceVersion = patched.ResourceVersion
	return nil
}

func accessStatusHostnames(destinations []v1alpha1.AccessApplicationDestinationStatus) []string {
	seen := make(map[string]struct{})
	for _, destination := range destinations {
		if destination.Type != v1alpha1.AccessApplicationDestinationPublic &&
			destination.Type != v1alpha1.AccessApplicationDestinationPrivate {
			continue
		}
		hostname := destination.Hostname
		if hostname == "" && destination.URI != "" {
			hostname, _, _ = strings.Cut(destination.URI, "/")
		}
		hostname = strings.ToLower(strings.TrimSuffix(hostname, "."))
		if hostname != "" {
			seen[hostname] = struct{}{}
		}
	}
	result := make([]string, 0, len(seen))
	for hostname := range seen {
		result = append(result, hostname)
	}
	slices.Sort(result)
	return result
}

func (r *AccessApplicationReconciler) deleteManagedRemoteApplications(ctx context.Context, application *v1alpha1.AccessApplication) error {
	_, err := r.deleteManagedRemoteApplicationsWithCheckpointCleanup(ctx, application, application.DeletionTimestamp.IsZero())
	return err
}

func (r *AccessApplicationReconciler) deleteManagedRemoteApplicationsWithCheckpointCleanup(
	ctx context.Context,
	application *v1alpha1.AccessApplication,
	cleanupProxyCheckpoint bool,
) (*corev1.Secret, error) {
	account, err := r.accountForDeletion(ctx, application)
	if err != nil {
		return nil, err
	}
	remote, granted, err := r.cloudflareClientForVerifiedCleanup(ctx, application, account)
	if err != nil {
		return nil, err
	}
	ownerTag, clusterID, err := r.accessIdentity(ctx, application)
	if err != nil {
		return nil, err
	}
	key, signedTag, err := r.accessSigningIdentity(ctx, application)
	if err != nil {
		return nil, err
	}
	ownerTags := []string{ownerTag}
	if signedTag != "" && signedTag != ownerTag {
		ownerTags = append(ownerTags, signedTag)
	}
	attempt, verifiedAttempt, err := r.parseVerifiedRemoteAttempt(ctx, application, account.Spec.AccountID)
	if err != nil {
		return nil, err
	}
	scope, checkpoint, err := r.accessApplicationScopeForCleanup(ctx, application, account)
	if err != nil {
		return nil, err
	}
	parentScope := scope
	var scopes []flarecloudflare.AccessScope
	if application.Spec.Type == v1alpha1.AccessApplicationTypeProxyEndpoint {
		observedForeignProxy := verifiedAttempt &&
			application.Status.ApplicationID != "" &&
			attempt.ObservedProxyID == application.Status.ApplicationID &&
			attempt.ManagedProxyID != application.Status.ApplicationID
		if checkpoint != nil && checkpoint.authenticated {
			if !granted && checkpoint.ApplicationID == "" {
				return nil, faults.New(faults.ClassOwnershipConflict, "Conflict", fmt.Sprintf("ownership conflict: ProxyEndpoint Access application %q has only a pending create intent, which grant-exempt cleanup does not act on", application.Name))
			}
		} else if !observedForeignProxy {
			if !granted && checkpoint == nil && application.Status.ApplicationID != "" {
				return nil, faults.New(faults.ClassOwnershipConflict, "Conflict", fmt.Sprintf("ownership conflict: ProxyEndpoint Access application %q lacks a controller-owned checkpoint Secret", application.Status.ApplicationID))
			}
			if checkpoint != nil {
				if _, err := legacyProxyEndpointBinding(application, *checkpoint, account.Spec.AccountID); err != nil {
					return nil, err
				}
			}
			if application.Status.ApplicationID != "" {
				if application.Status.Type != "" && application.Status.Type != v1alpha1.AccessApplicationTypeProxyEndpoint {
					return nil, faults.New(faults.ClassOwnershipConflict, "Conflict", fmt.Sprintf("ownership conflict: ProxyEndpoint status records type %q", application.Status.Type))
				}
				zone, observed, found, err := locateProxyEndpointApplication(ctx, remote, application, scope, true)
				if err != nil {
					return nil, err
				}
				if found {
					if err := verifyProxyEndpointType(observed, application.Status.ApplicationID); err != nil {
						return nil, err
					}
				}
				parentScope = flarecloudflare.AccessScope{ZoneID: zone}
			}
		}
		seenScopes := make(map[string]struct{}, 4)
		for _, bypassScope := range proxyEndpointBypassScopes(parentScope, application) {
			scopes = appendUniqueAccessScope(scopes, seenScopes, bypassScope)
		}
		if verifiedAttempt {
			if attempt.ZoneID != nil {
				scopes = appendUniqueAccessScope(scopes, seenScopes, flarecloudflare.AccessScope{ZoneID: *attempt.ZoneID})
			}
			if attempt.PendingZoneID != nil {
				scopes = appendUniqueAccessScope(scopes, seenScopes, flarecloudflare.AccessScope{ZoneID: *attempt.PendingZoneID})
			}
		}
	} else {
		scopes, parentScope, err = r.accessApplicationCleanupScopes(ctx, remote, account, application)
		if err != nil {
			return nil, err
		}
	}
	statusByID := make(map[string]v1alpha1.AccessBypassApplicationStatus, len(application.Status.BypassApplications))
	for _, status := range application.Status.BypassApplications {
		statusByID[status.ApplicationID] = status
	}
	var pendingOrphans, completedOrphans map[string]struct{}
	if len(application.Status.BypassApplications) > 0 {
		pendingOrphans, completedOrphans, err = r.bypassOrphanLedgerState(ctx, application)
		if err != nil {
			return nil, err
		}
	}
	orphanedIDs := make(map[string]struct{}, len(pendingOrphans)+len(completedOrphans))
	for id := range pendingOrphans {
		orphanedIDs[id] = struct{}{}
	}
	for id := range completedOrphans {
		orphanedIDs[id] = struct{}{}
	}
	if verifiedAttempt {
		for _, orphanID := range attempt.OrphanedBypassIDs {
			orphanedIDs[orphanID] = struct{}{}
		}
	}
	type deleteBypassOrphanTarget struct {
		id        string
		childName string
	}
	type deleteBypassScopePlan struct {
		scope     flarecloudflare.AccessScope
		orphanIDs []deleteBypassOrphanTarget
		deleteIDs []string
	}
	scopePlans := make([]deleteBypassScopePlan, 0, len(scopes))
	bypassTags := make(map[string]struct{})
	var scopedParents []scopedAccessApplicationID
	newOrphans := make(map[string]struct{})
	ownedChildIDs := make(map[string]struct{})
	remoteByID := make(map[string]flarecloudflare.AccessApplication)
	// Preflight all scopes before mutating any remote child so a transient list
	// or ownership error in a later scope cannot strand marker-stripped orphans.
	for _, listScope := range scopes {
		applications, err := remote.ListAccessApplications(ctx, listScope)
		if err != nil {
			return nil, fmt.Errorf("list Access applications for deletion recovery: %w", err)
		}
		for i := range applications {
			if applications[i].ID != "" {
				remoteByID[applications[i].ID] = applications[i]
			}
		}
		parentIDs, childIDs, scopeBypassTags, err := accessApplicationDeletionTargetsWithNames(application, ownerTags, key, applications, attemptParentNamesForScope(attempt, verifiedAttempt, listScope))
		if err != nil {
			return nil, err
		}
		if !granted {
			if err := verifyOwnedRemoteApplications(application, parentIDs, childIDs, applications, orphanedIDs); err != nil {
				return nil, err
			}
		}
		if application.Spec.Type == v1alpha1.AccessApplicationTypeProxyEndpoint {
			clear(parentIDs)
		}
		plan := deleteBypassScopePlan{scope: listScope}
		for _, id := range sortedStringKeys(childIDs) {
			ownedChildIDs[id] = struct{}{}
			actionPolicy, childName, err := resolveBypassChildDeletionAction(application, statusByID, attempt, verifiedAttempt, listScope, remoteByID[id])
			if err != nil {
				return nil, err
			}
			if actionPolicy == v1alpha1.DeletionPolicyOrphan {
				plan.orphanIDs = append(plan.orphanIDs, deleteBypassOrphanTarget{id: id, childName: childName})
				newOrphans[id] = struct{}{}
				continue
			}
			plan.deleteIDs = append(plan.deleteIDs, id)
		}
		scopePlans = append(scopePlans, plan)
		for tagName := range scopeBypassTags {
			bypassTags[tagName] = struct{}{}
		}
		for _, id := range sortedStringKeys(parentIDs) {
			scopedParents = append(scopedParents, scopedAccessApplicationID{scope: listScope, id: id})
		}
	}
	allOrphanedIDs := make(map[string]struct{}, len(pendingOrphans)+len(newOrphans))
	for id := range pendingOrphans {
		if _, nowOwned := ownedChildIDs[id]; nowOwned {
			if _, stillOrphan := newOrphans[id]; !stillOrphan {
				continue
			}
		}
		allOrphanedIDs[id] = struct{}{}
	}
	for id := range newOrphans {
		allOrphanedIDs[id] = struct{}{}
	}
	allCompletedOrphans := make(map[string]struct{}, len(completedOrphans))
	for id := range completedOrphans {
		allCompletedOrphans[id] = struct{}{}
	}
	var pendingUnresolved []string
	for id := range pendingOrphans {
		if _, done := allCompletedOrphans[id]; done {
			continue
		}
		if _, stillOwned := ownedChildIDs[id]; stillOwned {
			continue
		}
		if _, inStatus := statusByID[id]; inStatus {
			pendingUnresolved = append(pendingUnresolved, id)
		}
	}
	pendingPromoted := false
	if len(pendingUnresolved) > 0 {
		slices.Sort(pendingUnresolved)
		strictKey, strictOwnerTags, err := r.accessStrictOwnerTags(ctx, application, ownerTag, clusterID)
		if err != nil {
			return nil, fmt.Errorf("reconcile pending orphan bypass Access applications: %w", err)
		}
		for _, id := range pendingUnresolved {
			remoteChild, foundRemote := remoteByID[id]
			if !foundRemote {
				allCompletedOrphans[id] = struct{}{}
				pendingPromoted = true
				continue
			}
			childName := bypassChildNameForStatus(application, statusByID[id])
			markers := accessBypassMarkersForOwners(strictKey, strictOwnerTags, childName)
			if !bypassChildMarkersDetached(remoteChild, childName, strictOwnerTags, markers) {
				return nil, faults.New(faults.ClassOwnershipConflict, "Conflict", fmt.Sprintf("ownership conflict: pending orphan bypass Access application %q still carries unexpected ownership or type state", id))
			}
			allCompletedOrphans[id] = struct{}{}
			pendingPromoted = true
		}
	}
	if len(newOrphans) > 0 || pendingPromoted {
		// Record verified orphan targets and any already-detached pending IDs
		// before mutating remote objects so retries preserve progress through
		// status trimming and finalizer removal.
		if err := r.setBypassOrphanLedgerState(ctx, application, allOrphanedIDs, allCompletedOrphans); err != nil {
			return nil, err
		}
	}
	for _, plan := range scopePlans {
		for _, target := range plan.orphanIDs {
			child, err := remote.GetAccessApplication(ctx, plan.scope, target.id)
			if isRemoteNotFound(err) {
				allCompletedOrphans[target.id] = struct{}{}
				if err := r.setBypassOrphanLedgerState(ctx, application, allOrphanedIDs, allCompletedOrphans); err != nil {
					return nil, err
				}
				continue
			}
			if err != nil {
				return nil, fmt.Errorf("get bypass Access application %s for orphaning: %w", target.id, err)
			}
			markers := accessBypassMarkersForOwners(key, ownerTags, target.childName)
			var orphanedTags []string
			for _, marker := range markers {
				if hasAccessTag(child.Tags, marker) {
					orphanedTags = append(orphanedTags, marker)
				}
			}
			input := accessApplicationInputFromObserved(child)
			input.Tags = removeAccessTags(input.Tags, append(append([]string{accessManagedTag}, ownerTags...), markers...)...)
			if orphanBypassNeedsUpdate(child, input) {
				if err := r.recordOrphanedBypass(ctx, application, account.Spec.AccountID, plan.scope, target.id, orphanedTags); err != nil {
					return nil, err
				}
				if _, err := remote.UpdateAccessApplication(ctx, plan.scope, target.id, input); err != nil {
					return nil, fmt.Errorf("orphan bypass Access application %s: %w", target.id, err)
				}
			}
			allCompletedOrphans[target.id] = struct{}{}
			if err := r.setBypassOrphanLedgerState(ctx, application, allOrphanedIDs, allCompletedOrphans); err != nil {
				return nil, err
			}
		}
		for _, id := range plan.deleteIDs {
			if err := remote.DeleteAccessApplication(ctx, plan.scope, id); err != nil && !isRemoteNotFound(err) {
				return nil, fmt.Errorf("delete bypass Access application %s: %w", id, err)
			}
		}
	}
	var verifiedCheckpoint *corev1.Secret
	if application.Spec.Type == v1alpha1.AccessApplicationTypeProxyEndpoint {
		verifiedCheckpoint, err = r.deleteManagedProxyEndpointApplicationWithCheckpoint(ctx, remote, account.Spec.AccountID, parentScope, application, granted, false, checkpoint, true)
		if err != nil {
			return nil, err
		}
	}
	for _, target := range scopedParents {
		if err := remote.DeleteAccessApplication(ctx, target.scope, target.id); err != nil && !isRemoteNotFound(err) {
			return nil, fmt.Errorf("delete Access application %s: %w", target.id, err)
		}
	}
	if verifiedAttempt {
		for _, tagName := range attempt.OrphanedBypassTags {
			if tagName != "" {
				bypassTags[tagName] = struct{}{}
			}
		}
	}
	for _, tagName := range sortedStringKeys(bypassTags) {
		if err := remote.DeleteAccessTag(ctx, tagName); err != nil && !isRemoteNotFound(err) {
			return nil, fmt.Errorf("delete bypass Access tag %q: %w", tagName, err)
		}
	}
	for _, tag := range ownerTags {
		if err := remote.DeleteAccessTag(ctx, tag); err != nil && !isRemoteNotFound(err) {
			return nil, fmt.Errorf("delete owner Access tag %q: %w", tag, err)
		}
	}
	if len(allCompletedOrphans) > 0 {
		if err := r.trimOrphanedBypassStatus(ctx, application, allCompletedOrphans); err != nil {
			return nil, err
		}
	}
	if len(allOrphanedIDs) > 0 || len(allCompletedOrphans) > 0 || len(pendingOrphans) > 0 {
		if err := r.deleteBypassOrphanLedger(ctx, application); err != nil {
			return nil, err
		}
	}
	if cleanupProxyCheckpoint && application.Spec.Type == v1alpha1.AccessApplicationTypeProxyEndpoint {
		if err := r.deleteVerifiedProxyEndpointCheckpointSecret(ctx, application, verifiedCheckpoint); err != nil {
			return nil, err
		}
		return nil, nil
	}
	return verifiedCheckpoint, nil
}

func normalizeAccessURI(uri string) string {
	if uri == "" {
		return ""
	}
	host, path, hasPath := strings.Cut(uri, "/")
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	if !hasPath {
		return host
	}
	return host + "/" + path
}

func resolveBypassChildDeletionAction(
	application *v1alpha1.AccessApplication,
	statusByID map[string]v1alpha1.AccessBypassApplicationStatus,
	attempt accessRemoteAttemptPayload,
	verifiedAttempt bool,
	scope flarecloudflare.AccessScope,
	remoteChild flarecloudflare.AccessApplication,
) (v1alpha1.DeletionPolicy, string, error) {
	if status, found := statusByID[remoteChild.ID]; found {
		childName := status.Name
		if childName == "" {
			childName = bypassChildApplicationName(accessApplicationRemoteName(application), status.Hostname, status.Path)
		}
		return effectiveBypassDeletionPolicy(status.DeletionPolicy), childName, nil
	}
	if recordedPolicy, found := lookupBypassDeletionPolicy(attempt, verifiedAttempt, scope, remoteChild); found {
		return effectiveBypassDeletionPolicy(recordedPolicy), remoteChild.Name, nil
	}
	parentName := accessApplicationRemoteName(application)
	var idMatches []v1alpha1.AccessBypassChildSpec
	for _, declared := range application.Spec.Bypass.Children {
		if declared.ExternalRef != nil && declared.ExternalRef.ApplicationID == remoteChild.ID {
			idMatches = append(idMatches, declared)
		}
	}
	if len(idMatches) > 0 {
		expectedPolicy := effectiveBypassDeletionPolicy(idMatches[0].DeletionPolicy)
		for _, match := range idMatches[1:] {
			if effectiveBypassDeletionPolicy(match.DeletionPolicy) != expectedPolicy {
				return "", "", faults.New(faults.ClassOwnershipConflict, "Conflict", fmt.Sprintf(
					"ownership conflict: bypass Access application %q (%s) matches multiple declarations with conflicting deletion policies",
					remoteChild.Name, remoteChild.ID,
				))
			}
		}
		childName := remoteChild.Name
		if childName == "" {
			childName = idMatches[0].Name
		}
		if childName == "" {
			childName = bypassChildApplicationName(parentName, idMatches[0].Hostname, idMatches[0].Path)
		}
		return expectedPolicy, childName, nil
	}
	remoteURI := normalizeAccessURI(remoteChild.Domain)
	var attrMatches []v1alpha1.AccessBypassChildSpec
	for _, declared := range application.Spec.Bypass.Children {
		if declared.ExternalRef != nil {
			continue
		}
		expectedName := declared.Name
		if expectedName == "" {
			expectedName = bypassChildApplicationName(parentName, declared.Hostname, declared.Path)
		}
		expectedURI := normalizeAccessURI(declared.Hostname + declared.Path)
		if (expectedName != "" && remoteChild.Name == expectedName) ||
			(remoteURI != "" && remoteURI == expectedURI) {
			attrMatches = append(attrMatches, declared)
		}
	}
	if len(attrMatches) > 0 {
		expectedPolicy := effectiveBypassDeletionPolicy(attrMatches[0].DeletionPolicy)
		for _, match := range attrMatches[1:] {
			if effectiveBypassDeletionPolicy(match.DeletionPolicy) != expectedPolicy {
				return "", "", faults.New(faults.ClassOwnershipConflict, "Conflict", fmt.Sprintf(
					"ownership conflict: bypass Access application %q (%s) matches multiple declarations with conflicting deletion policies",
					remoteChild.Name, remoteChild.ID,
				))
			}
		}
		childName := remoteChild.Name
		if childName == "" {
			childName = attrMatches[0].Name
		}
		if childName == "" {
			childName = bypassChildApplicationName(parentName, attrMatches[0].Hostname, attrMatches[0].Path)
		}
		return expectedPolicy, childName, nil
	}
	if !verifiedAttempt && len(application.Spec.Bypass.Children) == 0 && strings.HasPrefix(remoteChild.Name, parentName+"/bypass/") {
		return v1alpha1.DeletionPolicyDelete, remoteChild.Name, nil
	}
	return "", "", faults.New(faults.ClassOwnershipConflict, "Conflict", fmt.Sprintf(
		"ownership conflict: bypass Access application %q (%s) lacks recorded deletion policy; restore spec.bypass.children or remove ownership markers before deleting",
		remoteChild.Name, remoteChild.ID,
	))
}

func sortedStringKeys(values map[string]struct{}) []string {
	result := make([]string, 0, len(values))
	for value := range values {
		result = append(result, value)
	}
	slices.Sort(result)
	return result
}

func (r *AccessApplicationReconciler) forwardingApplied(ctx context.Context, application *v1alpha1.AccessApplication, compilation gatewayapi.AccessApplicationCompilation) (bool, error) {
	if len(compilation.DataPlanes) == 0 {
		return len(compilation.Destinations) > 0, nil
	}
	applicationKey := application.Namespace + "/" + application.Name
	tunnels := make(map[string]*v1alpha1.CloudflareTunnel)
	for _, dataPlane := range compilation.DataPlanes {
		tunnel, found := tunnels[dataPlane.Tunnel]
		if !found {
			current := &v1alpha1.CloudflareTunnel{}
			if err := r.Get(ctx, types.NamespacedName{Namespace: application.Namespace, Name: dataPlane.Tunnel}, current); err != nil {
				if apierrors.IsNotFound(err) {
					return false, nil
				}
				return false, fmt.Errorf("get CloudflareTunnel programming status: %w", err)
			}
			tunnel = current
			tunnels[dataPlane.Tunnel] = tunnel
		}
		acknowledged := false
		for _, status := range tunnel.Status.Hostnames {
			if status.ProtectionDomain == dataPlane.ProtectionDomain &&
				status.AccessApplication == applicationKey &&
				status.Guard == v1alpha1.HostnameGuardForwarding &&
				status.AppliedVersion > 0 &&
				status.AppliedVersion == tunnel.Status.ConfigVersion.Applied &&
				status.AccessApplicationGeneration >= application.Generation {
				acknowledged = true
				break
			}
		}
		if !acknowledged {
			return false, nil
		}
	}
	return true, nil
}

// accountForDeletion returns the referenced CloudflareAccount for token
// revocation and remote cleanup. An unready account is reported as a
// cloudflareAccountNotReadyError before any caller resolves a scope from its
// verified zones, which a failed account verification clears.
func (r *AccessApplicationReconciler) accountForDeletion(ctx context.Context, application *v1alpha1.AccessApplication) (*v1alpha1.CloudflareAccount, error) {
	var account v1alpha1.CloudflareAccount
	if err := r.Get(ctx, types.NamespacedName{Name: application.Spec.AccountRef.Name}, &account); err != nil {
		return nil, fmt.Errorf("get CloudflareAccount %q for Access deletion: %w", application.Spec.AccountRef.Name, err)
	}
	if err := requireCloudflareAccountReady(&account); err != nil {
		return nil, err
	}
	return &account, nil
}

func (r *AccessApplicationReconciler) desiredStatus(application *v1alpha1.AccessApplication, compilation gatewayapi.AccessApplicationCompilation, applicationID string, children []v1alpha1.AccessBypassApplicationStatus, programmed bool) v1alpha1.AccessApplicationStatus {
	now := metav1.NewTime(r.now())
	status := *application.Status.DeepCopy()
	status.ApplicationID = applicationID
	if applicationID == "" {
		status.Type = ""
		status.OwnershipVerified = false
		status.Domain = ""
		if len(children) == 0 {
			status.ZoneID = ""
		}
		status.Tags = nil
		status.AppliedPolicies = nil
	}
	status.ObservedGeneration = application.Generation
	status.Destinations = accessDestinationStatuses(compilation.Destinations)
	status.DataPlanes = make([]v1alpha1.AccessApplicationDataPlaneStatus, 0, len(compilation.DataPlanes))
	for _, dataPlane := range compilation.DataPlanes {
		status.DataPlanes = append(status.DataPlanes, v1alpha1.AccessApplicationDataPlaneStatus{
			Tunnel: dataPlane.Tunnel, Listener: gatewayv1.SectionName(dataPlane.Listener),
			ProtectionDomain: dataPlane.ProtectionDomain, EnvoyPort: dataPlane.EnvoyPort,
		})
	}
	status.BypassApplications = slices.Clone(children)
	if _, ok := gatewayapi.ParseAccessRevocationLatch(application.Annotations[accessApplicationRevocationAnnotation]); !ok {
		status.Revocation = nil
	}
	acceptedStatus := metav1.ConditionFalse
	programmedStatus := metav1.ConditionFalse
	originStatus := metav1.ConditionFalse
	acceptedReason := compilation.Reason
	programmedReason := compilation.Reason
	if programmedReason == "" {
		programmedReason = "Pending"
	}
	originReason := programmedReason
	message := compilation.Message
	if compilation.Accepted {
		acceptedStatus = metav1.ConditionTrue
		acceptedReason = "Accepted"
		if applicationID != "" && programmed {
			programmedStatus = metav1.ConditionTrue
			programmedReason = "Programmed"
		} else {
			programmedReason = "Pending"
		}
		switch {
		case compilation.OriginJWTEnforced && programmed:
			originStatus = metav1.ConditionTrue
			originReason = "Enforced"
		case !compilation.OriginJWTEnforced:
			originReason = "NotApplicable"
		default:
			originReason = "Pending"
		}
	}
	acceptedCond := gatewaystatus.NewCondition(accessApplicationConditionAccepted, acceptedStatus, acceptedReason, message, application.Generation, now)
	programmedCond := gatewaystatus.NewCondition(accessApplicationConditionProgrammed, programmedStatus, programmedReason, message, application.Generation, now)
	originCond := gatewaystatus.NewCondition(v1alpha1.AccessApplicationConditionOriginJWTEnforced, originStatus, originReason, originConditionMessage(compilation), application.Generation, now)
	cleanupCond := gatewaystatus.NewCondition(accessApplicationConditionCleanupBlocked, metav1.ConditionFalse, "NotBlocked", "No cleanup is pending", application.Generation, now)
	ancestorConditions := []metav1.Condition{acceptedCond, programmedCond, originCond}
	status.Conditions = gatewaystatus.MergeConditions(status.Conditions, now, acceptedCond, programmedCond, originCond, cleanupCond)
	syncAccessApplicationReadyCondition(&status, application, now.Time)
	ancestors := make([]gatewayv1.PolicyAncestorStatus, 0, len(compilation.Ancestors))
	for _, ancestor := range compilation.Ancestors {
		group := gatewayv1.Group(ancestor.Group)
		kind := gatewayv1.Kind(ancestor.Kind)
		namespace := gatewayv1.Namespace(ancestor.Namespace)
		ancestors = append(ancestors, gatewayv1.PolicyAncestorStatus{
			AncestorRef:    gatewayv1.ParentReference{Group: &group, Kind: &kind, Namespace: &namespace, Name: gatewayv1.ObjectName(ancestor.Name)},
			ControllerName: gatewayapi.ControllerName,
			Conditions:     slices.Clone(ancestorConditions),
		})
	}
	status.Ancestors = gatewaystatus.ReplacePolicyAncestorStatuses(status.Ancestors, gatewayapi.ControllerName, now, ancestors...)
	return status
}

func applyObservedApplicationStatus(
	status *v1alpha1.AccessApplicationStatus,
	application *v1alpha1.AccessApplication,
	scope flarecloudflare.AccessScope,
	observed flarecloudflare.AccessApplication,
	ownerTags []string,
) {
	status.Type = v1alpha1.AccessApplicationType(observed.Type)
	status.Domain = observed.Domain
	status.ZoneID = scope.ZoneID
	status.OwnershipVerified = effectiveManagementPolicy(application.Spec.ManagementPolicy) == v1alpha1.ManagementPolicyObserveOnly ||
		observed.Type == flarecloudflare.AccessApplicationTypeProxyEndpoint ||
		hasAccessTag(observed.Tags, accessManagedTag) && hasAnyAccessTag(observed.Tags, ownerTags)
	status.Tags = canonicalStrings(observed.Tags)
	status.ObservedGeneration = application.Generation
}

func originConditionMessage(compilation gatewayapi.AccessApplicationCompilation) string {
	if !compilation.Accepted {
		return compilation.Message
	}
	if compilation.OriginJWTEnforced {
		return "Cloudflare Access JWT is required at the origin"
	}
	return "Origin JWT enforcement is not applicable or explicitly disabled by platform policy"
}

func rejectedCompilation(reason, message string) gatewayapi.AccessApplicationCompilation {
	return gatewayapi.AccessApplicationCompilation{Accepted: false, Reason: reason, Message: message}
}

func rejectedCompilationGrantDenied(reason, message string) gatewayapi.AccessApplicationCompilation {
	return gatewayapi.AccessApplicationCompilation{Accepted: false, Reason: reason, Message: message, GrantDenied: true}
}

// rejectedCompilationLoss rejects because a platform target object is gone or
// permanently unusable; the structured TargetLoss discriminator, not the
// message text, decides delete-vs-block handling downstream.
func rejectedCompilationLoss(message string, loss gatewayapi.AccessTargetLoss) gatewayapi.AccessApplicationCompilation {
	return gatewayapi.AccessApplicationCompilation{Accepted: false, Reason: "TargetNotFound", Message: message, TargetLoss: loss}
}

func (r *AccessApplicationReconciler) patchStatus(ctx context.Context, application *v1alpha1.AccessApplication, status v1alpha1.AccessApplicationStatus) error {
	current := &v1alpha1.AccessApplication{}
	key := client.ObjectKeyFromObject(application)
	if err := r.Get(ctx, key, current); err != nil {
		return client.IgnoreNotFound(err)
	}
	if equality.Semantic.DeepEqual(current.Status, status) {
		return nil
	}
	before := current.DeepCopy()
	current.Status = status
	if err := r.Status().Patch(ctx, current, client.MergeFrom(before)); err != nil {
		return fmt.Errorf("patch AccessApplication status: %w", err)
	}
	return nil
}

func (r *AccessApplicationReconciler) operatorNamespace() string {
	if r.OperatorNamespace != "" {
		return r.OperatorNamespace
	}
	return dataplane.DefaultOperatorNamespace
}

func (r *AccessApplicationReconciler) now() time.Time {
	if r.Now != nil {
		return r.Now()
	}
	return time.Now()
}

// SetupWithManager registers all indexes and watches that can change Access application compilation or cleanup.
func (r *AccessApplicationReconciler) SetupWithManager(mgr ctrl.Manager) error {
	if r.OperatorNamespace == "" {
		r.OperatorNamespace = dataplane.DefaultOperatorNamespace
	}
	if r.APIReader == nil {
		r.APIReader = mgr.GetAPIReader()
	}
	if r.Recorder == nil {
		r.Recorder = mgr.GetEventRecorder("flareway-accessapplication")
	}
	if err := mgr.GetFieldIndexer().IndexField(context.Background(), &v1alpha1.AccessApplication{}, accessApplicationTargetIndex, func(object client.Object) []string {
		return accessApplicationIndexTargetKeys(object.(*v1alpha1.AccessApplication))
	}); err != nil {
		return fmt.Errorf("index AccessApplication targetRefs: %w", err)
	}
	if err := mgr.GetFieldIndexer().IndexField(context.Background(), &v1alpha1.AccessApplication{}, accessApplicationPolicyIndex, func(object client.Object) []string {
		return accessApplicationPolicyKeys(object.(*v1alpha1.AccessApplication))
	}); err != nil {
		return fmt.Errorf("index AccessApplication policyRefs: %w", err)
	}
	if err := mgr.GetFieldIndexer().IndexField(context.Background(), &v1alpha1.AccessApplication{}, accessApplicationAccountIndex, func(object client.Object) []string {
		return []string{object.(*v1alpha1.AccessApplication).Spec.AccountRef.Name}
	}); err != nil {
		return fmt.Errorf("index AccessApplication accountRef: %w", err)
	}
	if err := mgr.GetFieldIndexer().IndexField(context.Background(), &v1alpha1.AccessApplication{}, accessApplicationNamespaceIndex, func(object client.Object) []string {
		return accessApplicationNamespaceKeys(object.(*v1alpha1.AccessApplication))
	}); err != nil {
		return fmt.Errorf("index AccessApplication referenced namespaces: %w", err)
	}
	if err := mgr.GetFieldIndexer().IndexField(context.Background(), &v1alpha1.NetworkRoute{}, accessApplicationNetworkRouteTunnelNamespaceIndex, func(object client.Object) []string {
		return accessApplicationNetworkRouteNamespaceKeys(object.(*v1alpha1.NetworkRoute))
	}); err != nil {
		return fmt.Errorf("index NetworkRoute tunnel namespaces: %w", err)
	}
	if err := mgr.GetFieldIndexer().IndexField(context.Background(), &v1alpha1.HostnameRoute{}, accessApplicationHostnameRouteNamespaceIndex, func(object client.Object) []string {
		return accessApplicationHostnameRouteNamespaceKeys(object.(*v1alpha1.HostnameRoute))
	}); err != nil {
		return fmt.Errorf("index HostnameRoute namespaces: %w", err)
	}
	if err := ensureGatewayClassIndexes(context.Background(), mgr); err != nil {
		return err
	}
	if err := mgr.GetFieldIndexer().IndexField(context.Background(), &corev1.Secret{}, accessApplicationHandoffOwnerIndex, accessHandoffOwnerIndexKeys(r.operatorNamespace())); err != nil {
		return fmt.Errorf("index Access handoff Secret owners: %w", err)
	}
	b := ctrl.NewControllerManagedBy(mgr).
		For(&v1alpha1.AccessApplication{}, builder.WithPredicates(desiredStateChangedPredicate)).
		Watches(&gatewayv1.Gateway{}, handler.EnqueueRequestsFromMapFunc(r.mapTargetToApplications)).
		Watches(&gatewayv1.HTTPRoute{}, handler.EnqueueRequestsFromMapFunc(r.mapTargetToApplications)).
		Watches(&gatewayv1.GatewayClass{}, handler.EnqueueRequestsFromMapFunc(r.mapGatewayClassToApplications)).
		Watches(&v1alpha1.GatewayClassConfig{}, handler.EnqueueRequestsFromMapFunc(r.mapGatewayClassConfigToApplications)).
		Watches(&v1alpha1.NetworkRoute{}, handler.EnqueueRequestsFromMapFunc(r.mapTargetToApplications)).
		Watches(&v1alpha1.HostnameRoute{}, handler.EnqueueRequestsFromMapFunc(r.mapTargetToApplications)).
		Watches(&v1alpha1.AccessPolicy{}, handler.EnqueueRequestsFromMapFunc(r.mapPolicyToApplications)).
		Watches(&v1alpha1.AccessGroup{}, handler.EnqueueRequestsFromMapFunc(r.mapGroupToApplications)).
		Watches(&v1alpha1.IdentityProvider{}, handler.EnqueueRequestsFromMapFunc(r.mapIdentityProviderToApplications)).
		Watches(&v1alpha1.AccessCustomPage{}, handler.EnqueueRequestsFromMapFunc(r.mapCustomPageToApplications)).
		Watches(&v1alpha1.ServiceToken{}, handler.EnqueueRequestsFromMapFunc(r.mapServiceTokenToApplications)).
		Watches(&gatewayv1.ReferenceGrant{}, handler.EnqueueRequestsFromMapFunc(r.mapReferenceGrantToApplications)).
		Watches(&v1alpha1.DevicePostureRule{}, handler.EnqueueRequestsFromMapFunc(r.mapDevicePostureRuleToApplications)).
		Watches(&v1alpha1.DevicePostureIntegration{}, handler.EnqueueRequestsFromMapFunc(r.mapDevicePostureIntegrationToApplications)).
		Watches(&v1alpha1.ZeroTrustList{}, handler.EnqueueRequestsFromMapFunc(r.mapZeroTrustListToApplications)).
		Watches(&v1alpha1.CloudflareTunnel{}, handler.EnqueueRequestsFromMapFunc(r.mapTunnelToApplications)).
		Watches(&v1alpha1.WARPConnector{}, handler.EnqueueRequestsFromMapFunc(r.mapWARPConnectorToApplications)).
		Watches(&v1alpha1.CloudflareAccount{}, handler.EnqueueRequestsFromMapFunc(r.mapAccountToApplications)).
		Watches(&corev1.Namespace{}, handler.EnqueueRequestsFromMapFunc(r.mapNamespaceToApplications), builder.WithPredicates(namespaceLabelsChangedPredicate)).
		Watches(&corev1.Secret{}, handler.EnqueueRequestsFromMapFunc(r.mapHandoffSecretToApplications)).
		WithOptions(controller.Options{MaxConcurrentReconciles: 1})
	if r.SweepEvents != nil {
		b = b.WatchesRawSource(source.Channel(r.SweepEvents, &handler.EnqueueRequestForObject{}))
	}
	return b.Complete(observedReconciler("access-application", r))
}

func accessApplicationIndexTargetKeys(application *v1alpha1.AccessApplication) []string {
	privateDestinations := accessApplicationPrivateDestinations(application)
	keys := make([]string, 0, len(application.Spec.TargetRefs)+len(privateDestinations)+len(application.Status.Ancestors))
	for _, target := range application.Spec.TargetRefs {
		group := string(target.Group)
		if group == "" {
			group = "gateway.networking.k8s.io"
		}
		kind := string(target.Kind)
		if kind == "" {
			kind = "Gateway"
		}
		keys = append(keys, strings.Join([]string{group, kind, application.Namespace, string(target.Name)}, "/"))
	}
	for _, destination := range privateDestinations {
		if destination.NetworkRouteRef != nil {
			keys = append(keys, strings.Join([]string{v1alpha1.Group, "NetworkRoute", application.Namespace, destination.NetworkRouteRef.Name}, "/"))
		}
		if destination.HostnameRouteRef != nil {
			keys = append(keys, strings.Join([]string{v1alpha1.Group, "HostnameRoute", application.Namespace, destination.HostnameRouteRef.Name}, "/"))
		}
	}
	for _, ancestor := range application.Status.Ancestors {
		group := gatewayv1.GroupName
		if ancestor.AncestorRef.Group != nil && *ancestor.AncestorRef.Group != "" {
			group = string(*ancestor.AncestorRef.Group)
		}
		kind := "Gateway"
		if ancestor.AncestorRef.Kind != nil && *ancestor.AncestorRef.Kind != "" {
			kind = string(*ancestor.AncestorRef.Kind)
		}
		ns := application.Namespace
		if ancestor.AncestorRef.Namespace != nil && *ancestor.AncestorRef.Namespace != "" {
			ns = string(*ancestor.AncestorRef.Namespace)
		}
		if ancestor.AncestorRef.Name != "" {
			keys = append(keys, strings.Join([]string{group, kind, ns, string(ancestor.AncestorRef.Name)}, "/"))
		}
	}
	return uniqueStrings(keys)
}

func accessApplicationPolicyKeys(application *v1alpha1.AccessApplication) []string {
	keys := make([]string, 0, len(application.Spec.Policies)+len(application.Spec.Bypass.Children)+len(application.Status.AppliedPolicies))
	appendReference := func(reference *v1alpha1.AccessApplicationPolicyReference) {
		if reference == nil || reference.PolicyRef == nil {
			return
		}
		namespace := reference.PolicyRef.Namespace
		if namespace == "" {
			namespace = application.Namespace
		}
		keys = append(keys, namespace+"/"+reference.PolicyRef.Name)
	}
	for index := range application.Spec.Policies {
		appendReference(&application.Spec.Policies[index])
	}
	for index := range application.Spec.Bypass.Children {
		appendReference(application.Spec.Bypass.Children[index].PolicyRef)
	}
	for _, appliedKey := range application.Status.AppliedPolicies {
		if rest, ok := strings.CutPrefix(appliedKey, "ref:"); ok && rest != "" {
			keys = append(keys, rest)
		}
	}
	return uniqueStrings(keys)
}

func (r *AccessApplicationReconciler) mapTargetToApplications(ctx context.Context, object client.Object) []reconcile.Request {
	group := "gateway.networking.k8s.io"
	kind := "Gateway"
	switch object.(type) {
	case *gatewayv1.HTTPRoute:
		kind = "HTTPRoute"
	case *v1alpha1.NetworkRoute:
		group, kind = v1alpha1.Group, "NetworkRoute"
	case *v1alpha1.HostnameRoute:
		group, kind = v1alpha1.Group, "HostnameRoute"
	}
	key := strings.Join([]string{group, kind, object.GetNamespace(), object.GetName()}, "/")
	var applications v1alpha1.AccessApplicationList
	if err := r.List(ctx, &applications, client.MatchingFields{accessApplicationTargetIndex: key}); err != nil {
		log.FromContext(ctx).Error(err, "list AccessApplications for target", "target", key)
		return nil
	}
	requests := accessApplicationRequests(applications.Items)
	if kind == "Gateway" {
		var routes gatewayv1.HTTPRouteList
		if err := r.List(ctx, &routes, client.InNamespace(object.GetNamespace())); err != nil {
			log.FromContext(ctx).Error(err, "list HTTPRoutes for AccessApplication Gateway target", "gateway", client.ObjectKeyFromObject(object))
			return requests
		}
		gatewayKey := client.ObjectKeyFromObject(object).String()
		for index := range routes.Items {
			if slices.Contains(httpRouteParentGatewayKeys(&routes.Items[index]), gatewayKey) {
				requests = append(requests, r.mapTargetToApplications(ctx, &routes.Items[index])...)
			}
		}
	}
	return compactReconcileRequests(requests)
}

// mapGatewayClassToApplications enqueues every AccessApplication whose target
// Gateways use the changed GatewayClass. The GatewayReconciler owns the
// shared gatewayClassNameIndex field index.
func (r *AccessApplicationReconciler) mapGatewayClassToApplications(ctx context.Context, object client.Object) []reconcile.Request {
	var gateways gatewayv1.GatewayList
	if err := r.List(ctx, &gateways, client.MatchingFields{gatewayClassNameIndex: object.GetName()}); err != nil {
		log.FromContext(ctx).Error(err, "list Gateways for AccessApplication GatewayClass", "gatewayClass", object.GetName())
		return nil
	}
	requests := make([]reconcile.Request, 0)
	for index := range gateways.Items {
		requests = append(requests, r.mapTargetToApplications(ctx, &gateways.Items[index])...)
	}
	return compactReconcileRequests(requests)
}

// mapGatewayClassConfigToApplications enqueues every AccessApplication whose
// target Gateways use a GatewayClass that references the changed
// GatewayClassConfig. The GatewayReconciler owns the shared
// gatewayClassConfigIndex field index.
func (r *AccessApplicationReconciler) mapGatewayClassConfigToApplications(ctx context.Context, object client.Object) []reconcile.Request {
	var classes gatewayv1.GatewayClassList
	if err := r.List(ctx, &classes, client.MatchingFields{gatewayClassConfigIndex: object.GetName()}); err != nil {
		log.FromContext(ctx).Error(err, "list GatewayClasses for AccessApplication GatewayClassConfig", "gatewayClassConfig", object.GetName())
		return nil
	}
	requests := make([]reconcile.Request, 0)
	for index := range classes.Items {
		requests = append(requests, r.mapGatewayClassToApplications(ctx, &classes.Items[index])...)
	}
	return compactReconcileRequests(requests)
}

func (r *AccessApplicationReconciler) mapPolicyToApplications(ctx context.Context, object client.Object) []reconcile.Request {
	var applications v1alpha1.AccessApplicationList
	if err := r.List(ctx, &applications, client.MatchingFields{accessApplicationPolicyIndex: client.ObjectKeyFromObject(object).String()}); err != nil {
		log.FromContext(ctx).Error(err, "list AccessApplications for policy", "policy", client.ObjectKeyFromObject(object))
		return nil
	}
	return accessApplicationRequests(applications.Items)
}

func (r *AccessApplicationReconciler) mapGroupToApplications(ctx context.Context, object client.Object) []reconcile.Request {
	return r.mapDependencyToApplications(ctx, "AccessGroup", client.ObjectKeyFromObject(object))
}

func (r *AccessApplicationReconciler) mapDevicePostureRuleToApplications(ctx context.Context, object client.Object) []reconcile.Request {
	return r.mapDependencyToApplications(ctx, "DevicePostureRule", client.ObjectKeyFromObject(object))
}

func (r *AccessApplicationReconciler) mapDevicePostureIntegrationToApplications(ctx context.Context, object client.Object) []reconcile.Request {
	return r.mapDependencyToApplications(ctx, "DevicePostureIntegration", client.ObjectKeyFromObject(object))
}

func (r *AccessApplicationReconciler) mapZeroTrustListToApplications(ctx context.Context, object client.Object) []reconcile.Request {
	return r.mapDependencyToApplications(ctx, "ZeroTrustList", client.ObjectKeyFromObject(object))
}

func (r *AccessApplicationReconciler) mapIdentityProviderToApplications(ctx context.Context, object client.Object) []reconcile.Request {
	return r.mapDependencyToApplications(ctx, "IdentityProvider", client.ObjectKeyFromObject(object))
}

func (r *AccessApplicationReconciler) mapDependencyToApplications(ctx context.Context, kind string, targetKey types.NamespacedName) []reconcile.Request {
	var applications v1alpha1.AccessApplicationList
	if err := r.List(ctx, &applications); err != nil {
		return nil
	}
	policyCache := make(map[types.NamespacedName]*v1alpha1.AccessPolicy)
	groupCache := make(map[types.NamespacedName]*v1alpha1.AccessGroup)
	postureRuleCache := make(map[types.NamespacedName]*v1alpha1.DevicePostureRule)
	getPolicy := func(key types.NamespacedName) *v1alpha1.AccessPolicy {
		if policy, cached := policyCache[key]; cached {
			return policy
		}
		var policy v1alpha1.AccessPolicy
		if err := r.Get(ctx, key, &policy); err != nil {
			policyCache[key] = nil
			return nil
		}
		policyCache[key] = &policy
		return &policy
	}
	getGroup := func(key types.NamespacedName) *v1alpha1.AccessGroup {
		if group, cached := groupCache[key]; cached {
			return group
		}
		var group v1alpha1.AccessGroup
		if err := r.Get(ctx, key, &group); err != nil {
			groupCache[key] = nil
			return nil
		}
		groupCache[key] = &group
		return &group
	}
	getPostureRule := func(key types.NamespacedName) *v1alpha1.DevicePostureRule {
		if rule, cached := postureRuleCache[key]; cached {
			return rule
		}
		var rule v1alpha1.DevicePostureRule
		if err := r.Get(ctx, key, &rule); err != nil {
			postureRuleCache[key] = nil
			return nil
		}
		postureRuleCache[key] = &rule
		return &rule
	}

	var walkRules func(defaultNS string, visitedGroups map[types.NamespacedName]struct{}, ruleSets ...[]v1alpha1.AccessRule) bool
	walkRules = func(defaultNS string, visitedGroups map[types.NamespacedName]struct{}, ruleSets ...[]v1alpha1.AccessRule) bool {
		for _, rules := range ruleSets {
			for i := range rules {
				rule := rules[i]
				if rule.Group != nil && rule.Group.GroupRef.ExternalID == "" {
					groupKey := namespacedObjectKey(defaultNS, rule.Group.GroupRef)
					if kind == "AccessGroup" && groupKey == targetKey {
						return true
					}
					if _, seen := visitedGroups[groupKey]; !seen {
						visitedGroups[groupKey] = struct{}{}
						if group := getGroup(groupKey); group != nil {
							if walkRules(groupKey.Namespace, visitedGroups, group.Spec.Include, group.Spec.Require, group.Spec.Exclude) {
								return true
							}
						}
					}
				}
				if idpRef, hasIDP := accessRuleIdentityProviderRef(rule); hasIDP && idpRef.ExternalID == "" {
					if kind == "IdentityProvider" && namespacedObjectKey(defaultNS, idpRef) == targetKey {
						return true
					}
				}
				if rule.ServiceToken != nil && rule.ServiceToken.TokenRef.ExternalID == "" {
					if kind == "ServiceToken" && namespacedObjectKey(defaultNS, rule.ServiceToken.TokenRef) == targetKey {
						return true
					}
				}
				if rule.EmailList != nil && rule.EmailList.ListID == "" && rule.EmailList.ListRef != nil {
					if kind == "ZeroTrustList" && namespacedObjectKey(defaultNS, *rule.EmailList.ListRef) == targetKey {
						return true
					}
				}
				if rule.IPList != nil && rule.IPList.ListID == "" && rule.IPList.ListRef != nil {
					if kind == "ZeroTrustList" && namespacedObjectKey(defaultNS, *rule.IPList.ListRef) == targetKey {
						return true
					}
				}
				if rule.DevicePosture != nil && rule.DevicePosture.RuleRef.ExternalID == "" {
					postureKey := namespacedObjectKey(defaultNS, rule.DevicePosture.RuleRef)
					if kind == "DevicePostureRule" && postureKey == targetKey {
						return true
					}
					if kind == "DevicePostureIntegration" {
						if postureRule := getPostureRule(postureKey); postureRule != nil {
							if intRef := postureRule.Spec.Input.IntegrationRef; intRef != nil && intRef.ExternalID == "" && intRef.ObjectRef != nil {
								intNS := postureKey.Namespace
								if intRef.ObjectRef.Namespace != "" {
									intNS = intRef.ObjectRef.Namespace
								}
								if (types.NamespacedName{Namespace: intNS, Name: intRef.ObjectRef.Name}) == targetKey {
									return true
								}
							}
						}
					}
				}
			}
		}
		return false
	}

	result := make([]v1alpha1.AccessApplication, 0)
	for index := range applications.Items {
		application := &applications.Items[index]
		matched := false
		switch kind {
		case "IdentityProvider":
			if application.Namespace == targetKey.Namespace {
				for _, reference := range application.Spec.Application.AllowedIDPRefs {
					if reference.Name == targetKey.Name {
						matched = true
						break
					}
				}
				if !matched && application.Spec.Application.SCIMConfig != nil && application.Spec.Application.SCIMConfig.IDPRef.Name == targetKey.Name {
					matched = true
				}
			}
		case "ServiceToken":
			if config := application.Spec.Application.SCIMConfig; config != nil && config.Authentication != nil {
				matched = scimAuthenticationReferencesServiceToken(config.Authentication, application.Namespace, targetKey.Namespace, targetKey.Name)
			}
		}
		if !matched {
			for _, keyStr := range accessApplicationPolicyKeys(application) {
				ns, name, ok := strings.Cut(keyStr, "/")
				if !ok {
					continue
				}
				policyKey := types.NamespacedName{Namespace: ns, Name: name}
				if policy := getPolicy(policyKey); policy != nil {
					if walkRules(policyKey.Namespace, map[types.NamespacedName]struct{}{}, policy.Spec.Include, policy.Spec.Require, policy.Spec.Exclude) {
						matched = true
						break
					}
				}
			}
		}
		if matched {
			result = append(result, *application)
		}
	}
	return accessApplicationRequests(result)
}

func namespacedObjectKey(defaultNamespace string, ref v1alpha1.AccessObjectReference) types.NamespacedName {
	namespace := ref.Namespace
	if namespace == "" {
		namespace = defaultNamespace
	}
	return types.NamespacedName{Namespace: namespace, Name: ref.Name}
}

func accessRuleIdentityProviderRef(rule v1alpha1.AccessRule) (v1alpha1.AccessObjectReference, bool) {
	switch {
	case rule.AzureAD != nil:
		return rule.AzureAD.IdentityProviderRef, true
	case rule.GitHubOrganization != nil:
		return rule.GitHubOrganization.IdentityProviderRef, true
	case rule.GSuite != nil:
		return rule.GSuite.IdentityProviderRef, true
	case rule.Okta != nil:
		return rule.Okta.IdentityProviderRef, true
	case rule.SAML != nil:
		return rule.SAML.IdentityProviderRef, true
	case rule.OIDC != nil:
		return rule.OIDC.IdentityProviderRef, true
	case rule.LoginMethod != nil:
		return rule.LoginMethod.IdentityProviderRef, true
	case rule.AuthContext != nil:
		return rule.AuthContext.IdentityProviderRef, true
	default:
		return v1alpha1.AccessObjectReference{}, false
	}
}

func (r *AccessApplicationReconciler) mapCustomPageToApplications(ctx context.Context, object client.Object) []reconcile.Request {
	var applications v1alpha1.AccessApplicationList
	if err := r.List(ctx, &applications); err != nil {
		return nil
	}
	result := make([]v1alpha1.AccessApplication, 0)
	for index := range applications.Items {
		application := &applications.Items[index]
		for _, reference := range application.Spec.Application.CustomPageRefs {
			if reference.ObjectRef == nil {
				continue
			}
			namespace := reference.ObjectRef.Namespace
			if namespace == "" {
				namespace = application.Namespace
			}
			if namespace == object.GetNamespace() && reference.ObjectRef.Name == object.GetName() {
				result = append(result, *application)
				break
			}
		}
	}
	return accessApplicationRequests(result)
}

func (r *AccessApplicationReconciler) mapServiceTokenToApplications(ctx context.Context, object client.Object) []reconcile.Request {
	return r.mapDependencyToApplications(ctx, "ServiceToken", client.ObjectKeyFromObject(object))
}

func (r *AccessApplicationReconciler) mapReferenceGrantToApplications(ctx context.Context, object client.Object) []reconcile.Request {
	grant, ok := object.(*gatewayv1.ReferenceGrant)
	if !ok {
		return nil
	}
	var applications v1alpha1.AccessApplicationList
	if err := r.List(ctx, &applications); err != nil {
		return nil
	}
	result := make([]v1alpha1.AccessApplication, 0)
	for index := range applications.Items {
		application := &applications.Items[index]
		if config := application.Spec.Application.SCIMConfig; config != nil && config.Authentication != nil &&
			scimAuthenticationReferencesServiceTokenNamespace(config.Authentication, application.Namespace, grant.Namespace) {
			result = append(result, *application)
		}
	}
	return accessApplicationRequests(result)
}

func scimAuthenticationReferencesServiceTokenNamespace(authentication *v1alpha1.AccessSCIMAuthentication, defaultNamespace, targetNamespace string) bool {
	references := make([]*v1alpha1.AccessSCIMAccessServiceTokenAuthentication, 0, len(authentication.Multiple)+1)
	references = append(references, authentication.AccessServiceToken)
	for index := range authentication.Multiple {
		references = append(references, authentication.Multiple[index].AccessServiceToken)
	}
	for _, reference := range references {
		if reference == nil {
			continue
		}
		referenceNamespace := reference.ServiceTokenRef.Namespace
		if referenceNamespace == "" {
			referenceNamespace = defaultNamespace
		}
		if referenceNamespace == targetNamespace && referenceNamespace != defaultNamespace {
			return true
		}
	}
	return false
}

func scimAuthenticationReferencesServiceToken(authentication *v1alpha1.AccessSCIMAuthentication, defaultNamespace, namespace, name string) bool {
	references := make([]*v1alpha1.AccessSCIMAccessServiceTokenAuthentication, 0, len(authentication.Multiple)+1)
	references = append(references, authentication.AccessServiceToken)
	for index := range authentication.Multiple {
		references = append(references, authentication.Multiple[index].AccessServiceToken)
	}
	for _, reference := range references {
		if reference == nil || reference.ServiceTokenRef.Name != name {
			continue
		}
		referenceNamespace := reference.ServiceTokenRef.Namespace
		if referenceNamespace == "" {
			referenceNamespace = defaultNamespace
		}
		if referenceNamespace == namespace {
			return true
		}
	}
	return false
}

func (r *AccessApplicationReconciler) mapTunnelToApplications(ctx context.Context, object client.Object) []reconcile.Request {
	tunnelKey := client.ObjectKeyFromObject(object)
	var applications v1alpha1.AccessApplicationList
	if err := r.List(ctx, &applications); err != nil {
		return nil
	}
	result := make([]v1alpha1.AccessApplication, 0)
	for i := range applications.Items {
		application := &applications.Items[i]
		matches := application.Namespace == tunnelKey.Namespace && len(application.Spec.TargetRefs) > 0
		if !matches && application.Namespace == tunnelKey.Namespace {
			for _, dataPlane := range application.Status.DataPlanes {
				if dataPlane.Tunnel == tunnelKey.Name {
					matches = true
					break
				}
			}
		}
		if !matches && r.applicationReferencesPrivateTunnel(ctx, application, v1alpha1.TunnelReferenceKindCloudflareTunnel, tunnelKey) {
			matches = true
		}
		if matches {
			result = append(result, *application)
		}
	}
	requests := accessApplicationRequests(result)
	tunnelKeyStr := tunnelKey.String()
	var secrets corev1.SecretList
	if err := r.List(ctx, &secrets, client.InNamespace(r.operatorNamespace()), client.HasLabels{accessApplicationPrivateTunnelsLabel}); err == nil && tunnelKeyStr != "/" {
		for i := range secrets.Items {
			owner, ok := accessHandoffOwnerOf(&secrets.Items[i], r.operatorNamespace())
			if !ok {
				continue
			}
			keys, parseErr := parsePrivateTunnelKeys(secrets.Items[i].Data[accessApplicationPrivateTunnelsKey])
			if parseErr != nil || !slices.Contains(keys, tunnelKeyStr) {
				continue
			}
			for _, candidate := range owner.candidates {
				requests = append(requests, reconcile.Request{NamespacedName: candidate})
			}
		}
	}
	return compactReconcileRequests(requests)
}

func (r *AccessApplicationReconciler) mapWARPConnectorToApplications(ctx context.Context, object client.Object) []reconcile.Request {
	connectorKey := client.ObjectKeyFromObject(object)
	var applications v1alpha1.AccessApplicationList
	if err := r.List(ctx, &applications); err != nil {
		return nil
	}
	result := make([]v1alpha1.AccessApplication, 0)
	for i := range applications.Items {
		application := &applications.Items[i]
		if r.applicationReferencesPrivateTunnel(ctx, application, v1alpha1.TunnelReferenceKindWARPConnector, connectorKey) {
			result = append(result, *application)
		}
	}
	return accessApplicationRequests(result)
}

func (r *AccessApplicationReconciler) applicationReferencesPrivateTunnel(ctx context.Context, application *v1alpha1.AccessApplication, kind v1alpha1.TunnelReferenceKind, targetKey types.NamespacedName) bool {
	for _, destination := range accessApplicationPrivateDestinations(application) {
		switch {
		case destination.NetworkRouteRef != nil:
			var route v1alpha1.NetworkRoute
			if err := r.Get(ctx, types.NamespacedName{Namespace: application.Namespace, Name: destination.NetworkRouteRef.Name}, &route); err != nil {
				continue
			}
			if effectiveTunnelReferenceKind(route.Spec.TunnelRef.Kind) == kind && namespacedReferenceKey(route.Namespace, route.Spec.TunnelRef) == targetKey {
				return true
			}
		case destination.HostnameRouteRef != nil:
			var route v1alpha1.HostnameRoute
			if err := r.Get(ctx, types.NamespacedName{Namespace: application.Namespace, Name: destination.HostnameRouteRef.Name}, &route); err != nil {
				continue
			}
			if effectiveTunnelReferenceKind(route.Spec.TunnelRef.Kind) == kind && namespacedReferenceKey(route.Namespace, route.Spec.TunnelRef) == targetKey {
				return true
			}
		}
	}
	return false
}

func (r *AccessApplicationReconciler) mapAccountToApplications(ctx context.Context, object client.Object) []reconcile.Request {
	var applications v1alpha1.AccessApplicationList
	if err := r.List(ctx, &applications, client.MatchingFields{accessApplicationAccountIndex: object.GetName()}); err != nil {
		return nil
	}
	return accessApplicationRequests(applications.Items)
}

func accessApplicationNamespaceKeys(application *v1alpha1.AccessApplication) []string {
	if application == nil || application.Namespace == "" {
		return nil
	}
	keys := []string{application.Namespace}
	for _, ref := range application.Spec.Policies {
		if ref.PolicyRef != nil && ref.PolicyRef.Namespace != "" {
			keys = append(keys, ref.PolicyRef.Namespace)
		}
	}
	for _, child := range application.Spec.Bypass.Children {
		if child.PolicyRef != nil && child.PolicyRef.PolicyRef != nil && child.PolicyRef.PolicyRef.Namespace != "" {
			keys = append(keys, child.PolicyRef.PolicyRef.Namespace)
		}
	}
	for _, page := range application.Spec.Application.CustomPageRefs {
		if page.ObjectRef != nil && page.ObjectRef.Namespace != "" {
			keys = append(keys, page.ObjectRef.Namespace)
		}
	}
	if scim := application.Spec.Application.SCIMConfig; scim != nil && scim.Authentication != nil {
		if scim.Authentication.AccessServiceToken != nil && scim.Authentication.AccessServiceToken.ServiceTokenRef.Namespace != "" {
			keys = append(keys, scim.Authentication.AccessServiceToken.ServiceTokenRef.Namespace)
		}
		for _, extra := range scim.Authentication.Multiple {
			if extra.AccessServiceToken != nil && extra.AccessServiceToken.ServiceTokenRef.Namespace != "" {
				keys = append(keys, extra.AccessServiceToken.ServiceTokenRef.Namespace)
			}
		}
	}
	return compactSortedKeys(keys)
}

func accessApplicationNetworkRouteNamespaceKeys(route *v1alpha1.NetworkRoute) []string {
	if route == nil || route.Namespace == "" {
		return nil
	}
	ns := route.Spec.TunnelRef.Namespace
	if ns == "" {
		ns = route.Namespace
	}
	return []string{ns}
}

func accessApplicationHostnameRouteNamespaceKeys(route *v1alpha1.HostnameRoute) []string {
	if route == nil || route.Namespace == "" {
		return nil
	}
	ns := route.Spec.TunnelRef.Namespace
	if ns == "" {
		ns = route.Namespace
	}
	keys := []string{ns}
	if srcNS := route.Labels[generatedSourceNamespaceLabel]; srcNS != "" {
		keys = append(keys, srcNS)
	}
	return compactSortedKeys(keys)
}

func (r *AccessApplicationReconciler) mapNamespaceToApplications(ctx context.Context, object client.Object) []reconcile.Request {
	ns := object.GetName()
	if ns == "" {
		return nil
	}
	var requests []reconcile.Request
	var applications v1alpha1.AccessApplicationList
	if err := r.List(ctx, &applications, client.MatchingFields{accessApplicationNamespaceIndex: ns}); err == nil {
		requests = append(requests, accessApplicationRequests(applications.Items)...)
	}
	var networkRoutes v1alpha1.NetworkRouteList
	if err := r.List(ctx, &networkRoutes, client.MatchingFields{accessApplicationNetworkRouteTunnelNamespaceIndex: ns}); err == nil {
		for index := range networkRoutes.Items {
			requests = append(requests, r.mapTargetToApplications(ctx, &networkRoutes.Items[index])...)
		}
	}
	var hostnameRoutes v1alpha1.HostnameRouteList
	if err := r.List(ctx, &hostnameRoutes, client.MatchingFields{accessApplicationHostnameRouteNamespaceIndex: ns}); err == nil {
		for index := range hostnameRoutes.Items {
			requests = append(requests, r.mapTargetToApplications(ctx, &hostnameRoutes.Items[index])...)
		}
	}
	return compactReconcileRequests(requests)
}

// mapHandoffSecretToApplications enqueues every AccessApplication key a
// handoff Secret was recorded for, whether or not that application still
// exists, so that Reconcile can collect Secrets left by a vanished incarnation.
func (r *AccessApplicationReconciler) mapHandoffSecretToApplications(ctx context.Context, object client.Object) []reconcile.Request {
	secret, _ := object.(*corev1.Secret)
	var requests []reconcile.Request
	if owner, found := accessHandoffOwnerOf(secret, r.operatorNamespace()); found {
		requests = make([]reconcile.Request, len(owner.candidates))
		for index, candidate := range owner.candidates {
			requests[index] = reconcile.Request{NamespacedName: candidate}
		}
	}
	if secret != nil && r.Client != nil {
		var applications v1alpha1.AccessApplicationList
		if err := r.List(ctx, &applications); err == nil {
			tokenCache := make(map[types.NamespacedName]*v1alpha1.ServiceToken)
			secretKey := client.ObjectKeyFromObject(secret)
			for i := range applications.Items {
				app := &applications.Items[i]
				if r.applicationSCIMReferencesSecret(ctx, app, secretKey, tokenCache) {
					requests = append(requests, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(app)})
				}
			}
		}
	}
	return compactReconcileRequests(requests)
}

func (r *AccessApplicationReconciler) applicationSCIMReferencesSecret(
	ctx context.Context,
	application *v1alpha1.AccessApplication,
	secretKey types.NamespacedName,
	tokenCache map[types.NamespacedName]*v1alpha1.ServiceToken,
) bool {
	config := application.Spec.Application.SCIMConfig
	if config == nil || config.Authentication == nil {
		return false
	}
	auth := config.Authentication
	methods := make([]v1alpha1.AccessSCIMAuthenticationMethod, 0, len(auth.Multiple)+1)
	methods = append(methods, v1alpha1.AccessSCIMAuthenticationMethod{
		HTTPBasic:          auth.HTTPBasic,
		OAuthBearerToken:   auth.OAuthBearerToken,
		OAuth2:             auth.OAuth2,
		AccessServiceToken: auth.AccessServiceToken,
	})
	methods = append(methods, auth.Multiple...)
	for _, method := range methods {
		if application.Namespace == secretKey.Namespace {
			if (method.HTTPBasic != nil && method.HTTPBasic.PasswordSecretRef.Name == secretKey.Name) ||
				(method.OAuthBearerToken != nil && method.OAuthBearerToken.TokenSecretRef.Name == secretKey.Name) ||
				(method.OAuth2 != nil && method.OAuth2.ClientSecretRef.Name == secretKey.Name) {
				return true
			}
		}
		if method.AccessServiceToken != nil {
			tokenNS := method.AccessServiceToken.ServiceTokenRef.Namespace
			if tokenNS == "" {
				tokenNS = application.Namespace
			}
			tokenKey := types.NamespacedName{Namespace: tokenNS, Name: method.AccessServiceToken.ServiceTokenRef.Name}
			token, cached := tokenCache[tokenKey]
			if !cached {
				var fetched v1alpha1.ServiceToken
				if err := r.Get(ctx, tokenKey, &fetched); err == nil {
					token = &fetched
				}
				tokenCache[tokenKey] = token
			}
			if token != nil && token.Namespace == secretKey.Namespace && token.Spec.SecretRef.Name == secretKey.Name {
				return true
			}
		}
	}
	return false
}

func accessApplicationRequests(applications []v1alpha1.AccessApplication) []reconcile.Request {
	requests := make([]reconcile.Request, 0, len(applications))
	for index := range applications {
		requests = append(requests, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(&applications[index])})
	}
	return requests
}

func compactReconcileRequests(requests []reconcile.Request) []reconcile.Request {
	slices.SortFunc(requests, func(left, right reconcile.Request) int {
		return strings.Compare(left.String(), right.String())
	})
	return slices.Compact(requests)
}

var _ reconcile.Reconciler = (*AccessApplicationReconciler)(nil)
