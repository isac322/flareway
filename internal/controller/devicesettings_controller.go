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
	"time"

	corev1 "k8s.io/api/core/v1"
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

// DeviceSettingsReconciler owns the account-wide device settings singleton.
type DeviceSettingsReconciler struct {
	client.Client
	Scheme              *runtime.Scheme
	APIReader           client.Reader
	NewCloudflareClient NewDeviceCloudflareClient
	Now                 func() time.Time
	Recorder            recorder.EventRecorder
	DriftPolicy         DriftPolicy
	Freshness           freshness.Policy
	Invalidator         *freshness.Latch
	SweepEvents         <-chan event.GenericEvent
}

// +kubebuilder:rbac:groups=flareway.bhyoo.com,resources=devicesettings;cloudflareaccounts,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups=flareway.bhyoo.com,resources=devicesettings/status,verbs=get;update;patch
// +kubebuilder:rbac:groups=flareway.bhyoo.com,resources=devicesettings/finalizers,verbs=update;patch
// +kubebuilder:rbac:groups="",resources=secrets;namespaces,verbs=get;list;watch

// Reconcile converges the DeviceSettings singleton with Cloudflare.
func (r *DeviceSettingsReconciler) Reconcile(ctx context.Context, request ctrl.Request) (ctrl.Result, error) {
	object := new(v1alpha1.DeviceSettings)
	if err := r.Get(ctx, request.NamespacedName, object); err != nil {
		return ctrl.Result{}, releaseGoneObject(r.Invalidator, "DeviceSettings", request.NamespacedName, err)
	}
	if !object.DeletionTimestamp.IsZero() {
		return ctrl.Result{}, r.reconcileDelete(ctx, object)
	}
	if !controllerutil.ContainsFinalizer(object, v1alpha1.DeviceSettingsFinalizer) {
		base := client.MergeFrom(object.DeepCopy())
		controllerutil.AddFinalizer(object, v1alpha1.DeviceSettingsFinalizer)
		if err := r.Patch(ctx, object, base); err != nil {
			return ctrl.Result{}, fmt.Errorf("add DeviceSettings finalizer: %w", err)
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
		return r.finishError(ctx, object, fmt.Errorf("cloudflare device client factory is required"))
	}
	api, err := r.NewCloudflareClient(token, account.Spec.AccountID)
	if err != nil {
		return r.finishError(ctx, object, err)
	}
	var decision gateDecision
	if effectiveGlobalManagementPolicy(object.Spec.ManagementPolicy) == v1alpha1.ManagementPolicyManaged {
		clusterID := gateClusterID(ctx, r.Client)
		decision = evaluateGate(r.Freshness, r.Invalidator, freshness.GradeIndirect, gateInput{
			Kind: "DeviceSettings", Namespace: object.Namespace, Name: object.Name,
			UID: object.UID, AccountID: account.Spec.AccountID, ClusterID: clusterID,
			Spec:               object.Spec,
			Generation:         object.Generation,
			ObservedGeneration: object.Status.ObservedGeneration,
			Conditions:         object.Status.Conditions,
		}, object.Status.AppliedHash, object.Status.AppliedAt, r.now())
		if decision.Open && appliedCheckpointCurrent(object.Generation, object.Status.AppliedGeneration, object.Status.AppliedAccountID, account.Spec.AccountID) {
			return ctrl.Result{RequeueAfter: decision.Requeue}, nil
		}
	}
	observed, err := api.GetDeviceSettings(ctx)
	if err != nil {
		return r.finishRemoteError(ctx, object, err)
	}
	if effectiveGlobalManagementPolicy(object.Spec.ManagementPolicy) == v1alpha1.ManagementPolicyObserveOnly {
		return ctrl.Result{}, r.patchStatus(ctx, object, account.Spec.AccountID, observed, deviceSettingsDiff(object.Spec, observed), metav1.ConditionTrue, "Observed", "Device settings are observed without mutation")
	}
	if deviceSettingsDiff(object.Spec, observed) != nil {
		shouldHold, alreadyHeld, holdMessage := evaluateOutOfBandDrift(
			r.DriftPolicy, r.Recorder, r.Invalidator, "DeviceSettings", object, "ReconcileDeviceSettings",
			"Device settings changed out of band: remote settings",
			object.Generation, object.Status.AppliedGeneration, object.Status.AppliedAccountID, account.Spec.AccountID,
			object.Status.Conditions, "Ready",
		)
		if shouldHold {
			if !alreadyHeld {
				base := client.MergeFrom(object.DeepCopy())
				object.Status.ObservedGeneration = object.Generation
				object.Status.Conditions = preserveAcceptedCondition(object.Status.Conditions, object.Generation, "Accepted", "Ready", "DriftHold", holdMessage, nil, r.now())
				if patchErr := r.Status().Patch(ctx, object, base); patchErr != nil {
					return ctrl.Result{}, patchErr
				}
			}
			return ctrl.Result{RequeueAfter: r.Freshness.TTL(freshness.GradeIndirect)}, nil
		}
		if _, err = api.UpdateDeviceSettings(ctx, deviceSettingsInput(object.Spec)); err != nil {
			return r.finishRemoteError(ctx, object, err)
		}
		observed, err = api.GetDeviceSettings(ctx)
		if err != nil {
			return r.finishRemoteError(ctx, object, err)
		}
	}
	clearGate(r.Invalidator, "DeviceSettings", request.NamespacedName)
	if err := r.patchStatus(ctx, object, account.Spec.AccountID, observed, nil, metav1.ConditionTrue, "Ready", "Device settings are synchronized"); err != nil {
		return ctrl.Result{}, err
	}
	if err := persistGateStamp(ctx, r.Client, r.Invalidator, object, newGateStamp(decision.DesiredHash, r.now())); err != nil {
		return ctrl.Result{}, err
	}
	return ctrl.Result{RequeueAfter: convergedRequeue(r.Freshness, freshness.GradeIndirect, globalRequeue)}, nil
}
func (r *DeviceSettingsReconciler) checkSingleWriter(ctx context.Context, object *v1alpha1.DeviceSettings, accountID string) error {
	reader := r.APIReader
	if reader == nil {
		reader = r.Client
	}
	var list v1alpha1.DeviceSettingsList
	if err := reader.List(ctx, &list); err != nil {
		return err
	}
	key := client.ObjectKeyFromObject(object)
	for i := range list.Items {
		other := &list.Items[i]
		if other.UID == object.UID || !other.DeletionTimestamp.IsZero() ||
			effectiveGlobalManagementPolicy(other.Spec.ManagementPolicy) != v1alpha1.ManagementPolicyManaged {
			continue
		}
		otherAccount, eligible, err := globalContenderAccount(ctx, reader, other.Namespace, other.Spec.AccountRef.Name)
		if err != nil {
			return err
		}
		if !eligible || otherAccount.Spec.AccountID != accountID {
			continue
		}
		otherKey := client.ObjectKeyFromObject(other)
		if globalObjectPrecedes(other.CreationTimestamp, otherKey, object.CreationTimestamp, key) {
			return privateInvalid("Conflict", "the DeviceSettings %s is the earlier authorized writer for Cloudflare account ID %q", otherKey, accountID)
		}
	}
	return nil
}

func deviceSettingsInput(spec v1alpha1.DeviceSettingsSpec) flarecloudflare.DeviceSettingsInput {
	return flarecloudflare.DeviceSettingsInput{
		GatewayProxyEnabled:                spec.GatewayProxyEnabled,
		GatewayUDPProxyEnabled:             spec.GatewayUDPProxyEnabled,
		RootCertificateInstallationEnabled: spec.RootCertificateInstallationEnabled,
		UseZTVirtualIP:                     spec.UseZTVirtualIP,
		DisableForTime:                     spec.DisableForTime,
	}
}

func deviceSettingsObserved(remote flarecloudflare.DeviceSettings) v1alpha1.DeviceSettingsValues {
	return v1alpha1.DeviceSettingsValues{
		GatewayProxyEnabled:                boolPointerValue(remote.GatewayProxyEnabled),
		GatewayUDPProxyEnabled:             boolPointerValue(remote.GatewayUDPProxyEnabled),
		RootCertificateInstallationEnabled: boolPointerValue(remote.RootCertificateInstallationEnabled),
		UseZTVirtualIP:                     boolPointerValue(remote.UseZTVirtualIP),
		DisableForTime:                     int64PointerValue(remote.DisableForTime),
	}
}

func deviceSettingsDiff(spec v1alpha1.DeviceSettingsSpec, remote flarecloudflare.DeviceSettings) *v1alpha1.DeviceSettingsValues {
	diff := &v1alpha1.DeviceSettingsValues{}
	changed := false
	if spec.GatewayProxyEnabled != nil && *spec.GatewayProxyEnabled != remote.GatewayProxyEnabled {
		diff.GatewayProxyEnabled = spec.GatewayProxyEnabled
		changed = true
	}
	if spec.GatewayUDPProxyEnabled != nil && *spec.GatewayUDPProxyEnabled != remote.GatewayUDPProxyEnabled {
		diff.GatewayUDPProxyEnabled = spec.GatewayUDPProxyEnabled
		changed = true
	}
	if spec.RootCertificateInstallationEnabled != nil && *spec.RootCertificateInstallationEnabled != remote.RootCertificateInstallationEnabled {
		diff.RootCertificateInstallationEnabled = spec.RootCertificateInstallationEnabled
		changed = true
	}
	if spec.UseZTVirtualIP != nil && *spec.UseZTVirtualIP != remote.UseZTVirtualIP {
		diff.UseZTVirtualIP = spec.UseZTVirtualIP
		changed = true
	}
	if spec.DisableForTime != nil && *spec.DisableForTime != remote.DisableForTime {
		diff.DisableForTime = spec.DisableForTime
		changed = true
	}
	if !changed {
		return nil
	}
	return diff
}

func (r *DeviceSettingsReconciler) reconcileDelete(ctx context.Context, object *v1alpha1.DeviceSettings) error {
	if !controllerutil.ContainsFinalizer(object, v1alpha1.DeviceSettingsFinalizer) {
		return nil
	}
	base := client.MergeFrom(object.DeepCopy())
	controllerutil.RemoveFinalizer(object, v1alpha1.DeviceSettingsFinalizer)
	return r.Patch(ctx, object, base)
}

func (r *DeviceSettingsReconciler) finishError(ctx context.Context, object *v1alpha1.DeviceSettings, err error) (ctrl.Result, error) {
	return finishClassifiedError(err, "Pending", func(reason, message string) error {
		return r.patchStatus(ctx, object, "", flarecloudflare.DeviceSettings{}, nil, metav1.ConditionFalse, reason, message)
	})
}

func (r *DeviceSettingsReconciler) finishRemoteError(ctx context.Context, object *v1alpha1.DeviceSettings, err error) (ctrl.Result, error) {
	if !flarecloudflare.IsNotFound(err) && metaConditionTrue(object.Status.Conditions, "Accepted") {
		forgetGate(r.Invalidator, "DeviceSettings", client.ObjectKeyFromObject(object))
		base := client.MergeFrom(object.DeepCopy())
		object.Status.ObservedGeneration = object.Generation
		object.Status.Conditions = preserveAcceptedCondition(object.Status.Conditions, object.Generation, "Accepted", "Ready", "CloudflareError", err.Error(), err, r.now())
		if patchErr := r.Status().Patch(ctx, object, base); patchErr != nil {
			return ctrl.Result{}, patchErr
		}
		return ctrl.Result{}, err
	}
	if patchErr := r.patchStatus(ctx, object, "", flarecloudflare.DeviceSettings{}, nil, metav1.ConditionFalse, "CloudflareError", err.Error()); patchErr != nil {
		return ctrl.Result{}, patchErr
	}
	return ctrl.Result{}, err
}

func (r *DeviceSettingsReconciler) patchStatus(ctx context.Context, object *v1alpha1.DeviceSettings, accountID string, remote flarecloudflare.DeviceSettings, wouldApply *v1alpha1.DeviceSettingsValues, status metav1.ConditionStatus, reason, message string) error {
	if status != metav1.ConditionTrue {
		forgetGate(r.Invalidator, "DeviceSettings", client.ObjectKeyFromObject(object))
	}
	base := client.MergeFrom(object.DeepCopy())
	if status == metav1.ConditionTrue {
		object.Status.Observed = deviceSettingsObserved(remote)
		object.Status.WouldApply = wouldApply
		object.Status.AppliedGeneration = object.Generation
		if accountID != "" {
			object.Status.AppliedAccountID = accountID
		}
	}
	object.Status.ObservedGeneration = object.Generation
	object.Status.Conditions = globalConditions(object.Status.Conditions, object.Generation, status, reason, message, r.now())
	return r.Status().Patch(ctx, object, base)
}

func (r *DeviceSettingsReconciler) now() time.Time {
	if r.Now != nil {
		return r.Now()
	}
	return time.Now()
}

// SetupWithManager registers the DeviceSettings controller and singleton watches.
func (r *DeviceSettingsReconciler) SetupWithManager(manager ctrl.Manager) error {
	if r.Recorder == nil {
		r.Recorder = manager.GetEventRecorder("device-settings")
	}
	if err := manager.GetFieldIndexer().IndexField(context.Background(), &v1alpha1.DeviceSettings{}, deviceSettingsAccountIndex, func(object client.Object) []string {
		return []string{object.(*v1alpha1.DeviceSettings).Spec.AccountRef.Name}
	}); err != nil {
		return fmt.Errorf("index DeviceSettings accountRef: %w", err)
	}
	b := ctrl.NewControllerManagedBy(manager).
		For(&v1alpha1.DeviceSettings{}, builder.WithPredicates(desiredStateChangedPredicate)).
		Watches(&v1alpha1.DeviceSettings{}, handler.EnqueueRequestsFromMapFunc(r.forWriterChange), builder.WithPredicates(desiredStateChangedPredicate)).
		Watches(&v1alpha1.CloudflareAccount{}, handler.EnqueueRequestsFromMapFunc(r.forAccount)).
		Watches(&corev1.Namespace{}, handler.EnqueueRequestsFromMapFunc(r.forWriterChange), builder.WithPredicates(namespaceLabelsChangedPredicate))
	if r.SweepEvents != nil {
		b = b.WatchesRawSource(source.Channel(r.SweepEvents, &handler.EnqueueRequestForObject{}))
	}
	return b.Complete(observedReconciler("device-settings", r))
}

func (r *DeviceSettingsReconciler) forWriterChange(ctx context.Context, object client.Object) []reconcile.Request {
	var list v1alpha1.DeviceSettingsList
	if err := r.List(ctx, &list); err != nil {
		return nil
	}
	requests := make([]reconcile.Request, len(list.Items))
	for i := range list.Items {
		requests[i] = reconcile.Request{NamespacedName: client.ObjectKeyFromObject(&list.Items[i])}
	}
	if _, sameKind := object.(*v1alpha1.DeviceSettings); sameKind {
		return excludeSelfRequest(requests, object)
	}
	return requests
}

func (r *DeviceSettingsReconciler) forAccount(ctx context.Context, object client.Object) []reconcile.Request {
	var list v1alpha1.DeviceSettingsList
	if err := r.List(ctx, &list, client.MatchingFields{deviceSettingsAccountIndex: object.GetName()}); err != nil {
		return nil
	}
	requests := make([]reconcile.Request, len(list.Items))
	for i := range list.Items {
		requests[i] = reconcile.Request{NamespacedName: client.ObjectKeyFromObject(&list.Items[i])}
	}
	return requests
}

func boolPointerValue(value bool) *bool    { result := value; return &result }
func int64PointerValue(value int64) *int64 { result := value; return &result }
