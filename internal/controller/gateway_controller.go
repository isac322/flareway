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
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"reflect"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	cachev3 "github.com/envoyproxy/go-control-plane/pkg/cache/v3"
	"golang.org/x/time/rate"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	discoveryv1 "k8s.io/api/discovery/v1"
	networkingv1 "k8s.io/api/networking/v1"
	policyv1 "k8s.io/api/policy/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/util/retry"
	"k8s.io/client-go/util/workqueue"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/builder"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/apiutil"
	"sigs.k8s.io/controller-runtime/pkg/controller"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"
	"sigs.k8s.io/controller-runtime/pkg/event"
	"sigs.k8s.io/controller-runtime/pkg/handler"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"
	"sigs.k8s.io/controller-runtime/pkg/recorder"
	"sigs.k8s.io/controller-runtime/pkg/source"
	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"
	"sigs.k8s.io/structured-merge-diff/v6/fieldpath"

	v1alpha1 "github.com/isac322/flareway/api/v1alpha1"
	"github.com/isac322/flareway/internal/authz"
	flarecloudflare "github.com/isac322/flareway/internal/cloudflare"
	cloudflaredconfig "github.com/isac322/flareway/internal/cloudflared"
	"github.com/isac322/flareway/internal/dataplane"
	"github.com/isac322/flareway/internal/freshness"
	"github.com/isac322/flareway/internal/gatewayapi"
	"github.com/isac322/flareway/internal/ir"
	"github.com/isac322/flareway/internal/observability"
	"github.com/isac322/flareway/internal/xds/pki"
	"github.com/isac322/flareway/internal/xds/translator"
)

const (
	gatewayFieldManager              = "flareway-gateway"
	gatewayAUDRevocationFieldManager = "flareway-gateway-revocations"
	gatewayFinalizer                 = "flareway.bhyoo.com/gateway"
	programmedRequeue                = 2 * time.Second
	gatewayReasonUnsupportedValue    = "UnsupportedValue"

	httpRouteParentGatewayIndex           = "flareway.httpRoute.parentGateway"
	httpRouteBackendServiceIndex          = "flareway.httpRoute.backendService"
	gatewayListenerSecretIndex            = "flareway.gateway.listenerSecret"
	gatewayClassNameIndex                 = "flareway.gateway.gatewayClass"
	backendTLSPolicyTargetServiceIndex    = "flareway.backendTLSPolicy.targetService"
	backendTLSPolicyCAConfigMapIndex      = "flareway.backendTLSPolicy.caConfigMap"
	gatewayClassConfigIndex               = "flareway.gatewayClass.parametersRef"
	accessApplicationTargetGatewayIndex   = "flareway.accessApplication.targetGateway"
	accessApplicationTargetHTTPRouteIndex = "flareway.accessApplication.targetHTTPRoute"
)

// SnapshotPublisher is the narrow xDS contract needed by the Gateway
// reconciler. Production uses the xDS server; envtest uses an explicitly
// ACK-controlled implementation.
type SnapshotPublisher interface {
	SetSnapshot(context.Context, string, *cachev3.Snapshot) error
	ClearSnapshot(key string)
	IsACKed(key, version string) bool
	IsACKedForNodes(key, version string, nodeIDs []string) bool
	LastNACK(key string) (version, detail string, ok bool)
}

// SnapshotBuilder converts the translated gateway IR into an xDS snapshot.
type SnapshotBuilder func(*ir.Gateway, *v1alpha1.GatewayClassConfig) (*cachev3.Snapshot, error)

// GatewayReconciler compiles Gateway API resources into Envoy and Kubernetes
// dataplane resources.
type GatewayReconciler struct {
	client.Client
	// APIReader reads live objects without the informer cache. Tunnel status
	// condition commits and writer revalidation must observe the persisted
	// object, not a stale cached view. SetupWithManager defaults it to the
	// manager API reader; tests may leave it nil to reuse Client.
	APIReader         client.Reader
	Scheme            *runtime.Scheme
	Snapshots         SnapshotPublisher
	BuildSnapshot     SnapshotBuilder
	OperatorNamespace string
	ClusterOptions    dataplane.ClusterOptions
	Now               func() time.Time
	CloudflareFactory flarecloudflare.ClientFactory
	Prober            dataplane.Prober
	Recorder          recorder.EventRecorder
	// DriftPolicy controls how out-of-band Cloudflare configuration drift is
	// handled. Empty or DriftPolicyOverwrite keeps the default overwrite
	// behavior; DriftPolicyHold exposes the drift without writing.
	DriftPolicy DriftPolicy
	// Freshness is the desired-hash gate policy (D1). A zero Policy keeps
	// every gate closed, which preserves the pre-gate behavior of reading
	// the remote on every pass.
	Freshness freshness.Policy
	// Invalidator is the sweep drift latch consulted by the desired-hash
	// gate. Nil means no invalidation source.
	Invalidator *freshness.Latch
	// SweepEvents carries drift wakeups from the sweep worker. When nil no
	// raw source is registered in SetupWithManager.
	SweepEvents <-chan event.GenericEvent
	// XDSEvents carries stream-disconnect wakeups from the xDS server so
	// Programmed drops when a dataplane stream closes. When nil no raw source
	// is registered in SetupWithManager.
	XDSEvents <-chan event.GenericEvent
	// PrepareXDSClientTrust refreshes the xDS server trust store before issuing or
	// updating client certificates.
	PrepareXDSClientTrust func(context.Context) error
	// OnXDSCASecretChange wakes the xDS server TLS provider when the operator CA
	// Secret changes.
	OnXDSCASecretChange func()

	deviceSettingsMu    sync.RWMutex
	deviceSettingsCache map[string]cachedDeviceSettings
}

func (r *GatewayReconciler) operatorNamespace() string {
	if r.OperatorNamespace != "" {
		return r.OperatorNamespace
	}
	return dataplane.DefaultOperatorNamespace
}

// +kubebuilder:rbac:groups=gateway.networking.k8s.io,resources=gatewayclasses;httproutes;referencegrants;backendtlspolicies,verbs=get;list;watch
// +kubebuilder:rbac:groups=gateway.networking.k8s.io,resources=gateways,verbs=get;list;watch;update;patch
// +kubebuilder:rbac:groups=gateway.networking.k8s.io,resources=gateways/finalizers,verbs=update;patch
// +kubebuilder:rbac:groups=gateway.networking.k8s.io,resources=gateways/status;httproutes/status;backendtlspolicies/status,verbs=get;update;patch
// +kubebuilder:rbac:groups=flareway.bhyoo.com,resources=gatewayclassconfigs,verbs=get;list;watch
// +kubebuilder:rbac:groups="",resources=namespaces,verbs=get;list;watch
// +kubebuilder:rbac:groups="",resources=services,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups="",resources=configmaps,verbs=get;list;watch;create;update;patch
// +kubebuilder:rbac:groups="",resources=secrets,verbs=get;list;watch;create;update;patch
// +kubebuilder:rbac:groups=apps,resources=deployments,verbs=get;list;watch;create;update;patch
// +kubebuilder:rbac:groups=policy,resources=poddisruptionbudgets,verbs=get;list;watch;create;update;patch
// +kubebuilder:rbac:groups=networking.k8s.io,resources=networkpolicies,verbs=get;list;watch;create;update;patch
// +kubebuilder:rbac:groups=discovery.k8s.io,resources=endpointslices,verbs=get;list;watch
// +kubebuilder:rbac:groups=flareway.bhyoo.com,resources=cloudflaretunnels;accessapplications,verbs=get;list;watch;create
// +kubebuilder:rbac:groups=flareway.bhyoo.com,resources=cloudflareaccounts,verbs=get;list;watch
// +kubebuilder:rbac:groups=flareway.bhyoo.com,resources=cloudflaretunnels/status,verbs=get;update;patch
// +kubebuilder:rbac:groups=flareway.bhyoo.com,resources=virtualnetworks;networkroutes,verbs=get;list;watch;create
// +kubebuilder:rbac:groups=flareway.bhyoo.com,resources=hostnameroutes,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups=flareway.bhyoo.com,resources=devicesettings,verbs=get;list;watch
// +kubebuilder:rbac:groups="",resources=pods,verbs=get;list;watch

// Reconcile builds and publishes the complete desired state for one Gateway.
func (r *GatewayReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	var gateway gatewayv1.Gateway
	if err := r.Get(ctx, req.NamespacedName, &gateway); err != nil {
		if apierrors.IsNotFound(err) {
			r.clearSnapshot(req.NamespacedName)
			if err := r.clearAUDRevocationsForGateway(ctx, req.NamespacedName); err != nil {
				return ctrl.Result{}, err
			}
			return ctrl.Result{}, nil
		}
		return ctrl.Result{}, err
	}
	if !gateway.DeletionTimestamp.IsZero() {
		return r.reconcileDelete(ctx, &gateway)
	}

	var gatewayClass gatewayv1.GatewayClass
	if err := r.Get(ctx, types.NamespacedName{Name: string(gateway.Spec.GatewayClassName)}, &gatewayClass); err != nil {
		if apierrors.IsNotFound(err) {
			hasLiveDeployment, depErr := r.gatewayHasLiveDeployment(ctx, &gateway)
			if depErr != nil {
				return ctrl.Result{}, depErr
			}
			secBlocked, secErr := r.gatewaySecurityBlockedOnMissingConfig(ctx, &gateway)
			if secErr != nil {
				return ctrl.Result{}, secErr
			}
			if !hasLiveDeployment || secBlocked {
				r.clearSnapshot(req.NamespacedName)
				if err := r.retractGatewayDataplane(ctx, &gateway); err != nil {
					return ctrl.Result{}, err
				}
				if err := r.demoteRetractedGatewayTunnel(ctx, &gateway, "Pending", "Owning GatewayClass was not found"); err != nil {
					return ctrl.Result{}, err
				}
			} else if err := r.rejectGatewayAdmission(ctx, &gateway, string(gatewayv1.GatewayReasonPending), "Owning GatewayClass was not found", "Owning GatewayClass was not found"); err != nil {
				return ctrl.Result{}, err
			}
			return ctrl.Result{}, nil
		}
		return ctrl.Result{}, err
	}
	if gatewayClass.Spec.ControllerName != gatewayapi.ControllerName {
		r.clearSnapshot(req.NamespacedName)
		if err := r.retractGatewayDataplane(ctx, &gateway); err != nil {
			return ctrl.Result{}, err
		}
		if err := r.demoteRetractedGatewayTunnel(ctx, &gateway, "Pending", "GatewayClass is not managed by Flareway"); err != nil {
			return ctrl.Result{}, err
		}
		return ctrl.Result{}, nil
	}
	if r.Snapshots == nil {
		return ctrl.Result{}, errors.New("gateway reconciler requires a snapshot publisher")
	}

	cfg, err := r.loadGatewayClassConfig(ctx, &gatewayClass)
	if err != nil {
		if isGatewayClassConfigInvalid(err) {
			hasLiveDeployment, depErr := r.gatewayHasLiveDeployment(ctx, &gateway)
			if depErr != nil {
				return ctrl.Result{}, depErr
			}
			secBlocked, secErr := r.gatewaySecurityBlockedOnMissingConfig(ctx, &gateway)
			if secErr != nil {
				return ctrl.Result{}, secErr
			}
			retracted := !hasLiveDeployment || secBlocked
			if retracted {
				r.clearSnapshot(req.NamespacedName)
				if err := r.retractGatewayDataplane(ctx, &gateway); err != nil {
					return ctrl.Result{}, err
				}
			}
			if err := r.rejectGatewayAdmission(ctx, &gateway, string(gatewayv1.GatewayReasonInvalidParameters), err.Error(), "GatewayClass parametersRef cannot be resolved"); err != nil {
				return ctrl.Result{}, err
			}
			if retracted {
				if err := r.demoteRetractedGatewayTunnel(ctx, &gateway, string(gatewayv1.GatewayReasonInvalidParameters), "GatewayClass parametersRef cannot be resolved"); err != nil {
					return ctrl.Result{}, err
				}
			}
			return ctrl.Result{}, nil
		}
		return ctrl.Result{}, err
	}
	if !cfg.Spec.ConformanceMode {
		if !controllerutil.ContainsFinalizer(&gateway, gatewayFinalizer) {
			before := gateway.DeepCopy()
			controllerutil.AddFinalizer(&gateway, gatewayFinalizer)
			if err := r.Patch(ctx, &gateway, client.MergeFromWithOptions(before, client.MergeFromWithOptimisticLock{})); err != nil {
				return ctrl.Result{}, fmt.Errorf("add Gateway finalizer: %w", err)
			}
		}
		// Cloudflare mode never builds the listener Service. Remove a leftover
		// before any readiness gate so Gateways still waiting on their tunnel
		// or account shed it too.
		if err := r.retractCloudflareListenerService(ctx, &gateway); err != nil {
			return ctrl.Result{}, err
		}
	}
	rejected, err := r.rejectDirectTunnelAttachment(ctx, &gateway, cfg)
	if err != nil {
		return ctrl.Result{}, err
	}
	if rejected {
		return ctrl.Result{}, nil
	}
	tunnel, account, effectiveConfig, block, err := r.resolveCloudflareContextWithOptions(ctx, &gateway, cfg, false)
	accountMissing := false
	if err != nil {
		var missingTunnel *missingExplicitTunnelError
		var missingAccount *missingCloudflareAccountError
		switch {
		case errors.As(err, &missingTunnel):
			r.Invalidator.Remove("CloudflareTunnelConfig", missingTunnel.key)
			r.Invalidator.Remove("CloudflareTunnel", missingTunnel.key)
			// B8 TargetLoss: an explicitly referenced CloudflareTunnel disappearing
			// retracts publication and scales the owned dataplane to zero.
			r.clearSnapshot(req.NamespacedName)
			if err := r.retractGatewayDataplane(ctx, &gateway); err != nil {
				return ctrl.Result{}, err
			}
			if err := r.rejectGatewayAdmission(ctx, &gateway, string(gatewayv1.GatewayReasonInvalidParameters), err.Error(), "Gateway configuration references a CloudflareTunnel that does not exist"); err != nil {
				return ctrl.Result{}, err
			}
			return ctrl.Result{}, nil
		case errors.As(err, &missingAccount):
			accountMissing = true
		default:
			return ctrl.Result{}, err
		}
	}
	if rejected, err := r.rejectDirectModeTunnel(ctx, req.NamespacedName, &gateway, tunnel); err != nil || rejected {
		return ctrl.Result{}, err
	}
	cfg = effectiveConfig
	inputs, routes, err := r.collectInputs(ctx, &gateway, &gatewayClass, cfg)
	if err != nil {
		return ctrl.Result{}, err
	}
	inputs.CloudflareTunnel = tunnel
	inputs.CloudflareAccount = account
	inputs.AccessApplications = effectiveAccessApplicationsForAccount(inputs.AccessApplications, inputs.AUDSecrets, account)
	compiled, statuses, privateState, err := r.compileGatewayWithGuards(ctx, &gateway, tunnel, account, &inputs, block)
	if err != nil {
		return ctrl.Result{}, err
	}
	accepted := meta.FindStatusCondition(statuses.Gateway.Conditions, string(gatewayv1.GatewayConditionAccepted))
	if (accepted == nil || accepted.Status != metav1.ConditionFalse) && !compiled.ConformanceMode && tunnel == nil && (block == nil || accountMissing) {
		tunnel, account, effectiveConfig, block, err = r.resolveCloudflareContextWithOptions(ctx, &gateway, cfg, true)
		if err != nil {
			var missingAccount *missingCloudflareAccountError
			if errors.As(err, &missingAccount) {
				accountMissing = true
			} else {
				return ctrl.Result{}, err
			}
		}
		if rejected, err := r.rejectDirectModeTunnel(ctx, req.NamespacedName, &gateway, tunnel); err != nil || rejected {
			return ctrl.Result{}, err
		}
		cfg = effectiveConfig
		inputs.GatewayClassConfig = cfg.DeepCopy()
		inputs.CloudflareTunnel = tunnel
		inputs.CloudflareAccount = account
		inputs.AccessApplications = effectiveAccessApplicationsForAccount(inputs.AccessApplications, inputs.AUDSecrets, account)
		compiled, statuses, privateState, err = r.compileGatewayWithGuards(ctx, &gateway, tunnel, account, &inputs, block)
		if err != nil {
			return ctrl.Result{}, err
		}
		accepted = meta.FindStatusCondition(statuses.Gateway.Conditions, string(gatewayv1.GatewayConditionAccepted))
	}
	if accepted != nil && accepted.Status == metav1.ConditionFalse {
		// A Gateway the translator rejected can never be programmed: retract
		// the published snapshot and the owned dataplane in every mode —
		// including conformance mode — and record the rejection without
		// publishing a new snapshot. AUD revocation latches and owned child
		// resources are deliberately retained.
		_, _, topLevelInvalid := gatewayapi.ValidateTopLevelGateway(&gateway)
		programmedReason := gatewayv1.GatewayReasonInvalid
		programmedMessage := "Gateway configuration is invalid"
		if block != nil {
			if !topLevelInvalid {
				// Admission already carries the listener/parameter config
				// verdict; Programmed names the tunnel state the Gateway is
				// waiting on unless top-level Gateway fields themselves are
				// invalid.
				programmedReason = gatewayv1.GatewayReasonPending
			}
			programmedMessage += "; " + block.message
		}
		hasLiveDeployment, depErr := r.gatewayHasLiveDeployment(ctx, &gateway)
		if depErr != nil {
			return ctrl.Result{}, depErr
		}
		preserveLiveConfigError := !compiled.ConformanceMode && hasLiveDeployment &&
			(topLevelInvalid ||
				accepted.Reason == string(gatewayv1.GatewayReasonInvalidParameters) ||
				(accepted.Reason == string(gatewayv1.GatewayReasonListenersNotValid) && !statuses.HasSecurityListenerRejection)) &&
			(block == nil || !block.retractDataplane)
		retractDataplane := !preserveLiveConfigError
		if retractDataplane {
			r.clearSnapshot(req.NamespacedName)
			statuses.Gateway.Addresses = nil
		} else if len(statuses.Gateway.Addresses) == 0 && len(gateway.Status.Addresses) > 0 {
			statuses.Gateway.Addresses = slices.Clone(gateway.Status.Addresses)
		}
		now := metav1.Now()
		if r.Now != nil {
			now = metav1.NewTime(r.Now())
		}
		meta.SetStatusCondition(&statuses.Gateway.Conditions, metav1.Condition{
			Type:               string(gatewayv1.GatewayConditionProgrammed),
			Status:             metav1.ConditionFalse,
			ObservedGeneration: gateway.Generation,
			Reason:             string(programmedReason),
			Message:            programmedMessage,
			LastTransitionTime: now,
		})
		for index := range statuses.Gateway.Listeners {
			meta.SetStatusCondition(&statuses.Gateway.Listeners[index].Conditions, metav1.Condition{
				Type:               string(gatewayv1.ListenerConditionProgrammed),
				Status:             metav1.ConditionFalse,
				ObservedGeneration: gateway.Generation,
				Reason:             string(gatewayv1.ListenerReasonInvalid),
				Message:            "Listener configuration is invalid",
				LastTransitionTime: now,
			})
		}
		if retractDataplane {
			if err := r.retractGatewayDataplane(ctx, &gateway); err != nil {
				return ctrl.Result{}, err
			}
		}
		if stale, err := r.patchGatewayStatusChecked(ctx, &gateway, statuses.Gateway); err != nil {
			return ctrl.Result{}, err
		} else if stale {
			return ctrl.Result{}, nil
		}
		if err := r.patchHTTPRouteStatuses(ctx, routes, statuses.HTTPRoutes, req.NamespacedName); err != nil {
			return ctrl.Result{}, err
		}
		if err := r.patchBackendTLSPolicyStatuses(ctx, inputs.BackendTLSPolicies, statuses.BackendTLSPolicies, req.NamespacedName); err != nil {
			return ctrl.Result{}, err
		}
		if retractDataplane {
			if err := r.demoteRetractedGatewayTunnel(ctx, &gateway, "Pending", programmedMessage); err != nil {
				return ctrl.Result{}, err
			}
		}
		if block != nil && !block.terminal && !topLevelInvalid {
			return ctrl.Result{RequeueAfter: programmedRequeue}, nil
		}
		return ctrl.Result{}, nil
	}
	if !compiled.ConformanceMode && block != nil {
		// The tunnel cannot be programmed by this Gateway, but admission,
		// listener, and route status are already translated and still owed.
		if err := r.reportCloudflareUnprogrammed(ctx, req.NamespacedName, &gateway, routes, inputs.BackendTLSPolicies, &statuses, block.message, block.retractDataplane); err != nil {
			return ctrl.Result{}, err
		}
		if block.terminal {
			return ctrl.Result{}, nil
		}
		return ctrl.Result{RequeueAfter: programmedRequeue}, nil
	}
	// Admission-only patch: patchGatewayAdmissionStatus strips programming fields
	// on a copy so a stale reconcile-start snapshot can never overwrite live
	// Programmed or Addresses on the API server while keeping statuses.Gateway
	// intact for downstream programming and rejection paths, and aborts early
	// if the live Gateway UID or Generation has moved on.
	if stale, err := r.patchGatewayAdmissionStatus(ctx, &gateway, statuses.Gateway); err != nil {
		return ctrl.Result{}, err
	} else if stale {
		return ctrl.Result{}, nil
	}

	snapshotBuilder := r.BuildSnapshot
	if snapshotBuilder == nil {
		snapshotBuilder = translator.Build
	}
	snapshot, err := snapshotBuilder(compiled, cfg)
	if err != nil {
		return ctrl.Result{}, r.handleSnapshotBuildFailure(ctx, req.NamespacedName, &gateway, routes, inputs.BackendTLSPolicies, &statuses, fmt.Errorf("build xDS snapshot: %w", err))
	}
	version, err := translator.SnapshotVersion(snapshot)
	if err != nil {
		return ctrl.Result{}, r.handleSnapshotBuildFailure(ctx, req.NamespacedName, &gateway, routes, inputs.BackendTLSPolicies, &statuses, fmt.Errorf("read xDS snapshot version: %w", err))
	}

	if !compiled.ConformanceMode && (tunnel == nil || account == nil || compiled.Cloudflare == nil) {
		if err := r.reportCloudflareUnprogrammed(ctx, req.NamespacedName, &gateway, routes, inputs.BackendTLSPolicies, &statuses, "CloudflareTunnel and CloudflareAccount are required", true); err != nil {
			return ctrl.Result{}, err
		}
		if accountMissing {
			// The referenced CloudflareAccount is confirmed absent: stop
			// polling and rely on the CloudflareAccount watch to re-enqueue
			// this Gateway when the account is recreated.
			return ctrl.Result{}, nil
		}
		return ctrl.Result{RequeueAfter: programmedRequeue}, nil
	}

	if !compiled.ConformanceMode {
		currentTunnel, err := r.validateGatewayTunnelWriter(ctx, compiled, tunnel)
		if err != nil {
			return ctrl.Result{}, err
		}
		tunnel = currentTunnel
		if tunnel != nil && privateState.ObservedDeviceSettings != nil {
			tunnel.Status.ObservedDeviceSettings = privateState.ObservedDeviceSettings.DeepCopy()
		}
		if _, _, compileErr := cloudflaredconfig.Compile(compiled); compileErr != nil {
			return ctrl.Result{}, r.failCloudflaredCompile(ctx, req.NamespacedName, compiled, tunnel, &gateway, routes, inputs.BackendTLSPolicies, &statuses, &cloudflaredConfigCompileError{err: compileErr})
		}
		if compiled.Cloudflare == nil || !compiled.Cloudflare.Teardown {
			if boundsErr := validateTunnelStatusBounds(compiled); boundsErr != nil {
				compileErr := &cloudflaredConfigCompileError{err: boundsErr}
				if hasSecurityBlockForActiveTunnel(compiled, tunnel) {
					demoted, err := r.publishBoundedSecurityBlocks(ctx, req.NamespacedName, snapshotBuilder, cfg, compiled, tunnel, account, compileErr)
					if err != nil {
						return ctrl.Result{}, err
					}
					if demoted {
						return ctrl.Result{}, r.handleGatewayCompileFailure(ctx, req.NamespacedName, &gateway, routes, inputs.BackendTLSPolicies, &statuses, compileErr.Error(), compileErr.Error(), compileErr)
					}
				}
				return ctrl.Result{}, r.failCloudflaredCompile(ctx, req.NamespacedName, compiled, tunnel, &gateway, routes, inputs.BackendTLSPolicies, &statuses, compileErr)
			}
		}
	}

	certRotationRequeue, err := r.ensureXDSClientCertificate(ctx, &gateway)
	if err != nil {
		return ctrl.Result{}, err
	}
	key := req.Namespace + "/" + req.Name
	if err := r.Snapshots.SetSnapshot(ctx, key, snapshot); err != nil {
		return ctrl.Result{}, fmt.Errorf("publish xDS snapshot for %s: %w", key, err)
	}
	resources, err := r.desiredResources(compiled, cfg)
	if err != nil {
		return ctrl.Result{}, err
	}
	if err := r.preserveExistingDeploymentSelector(ctx, &gateway, compiled, resources); err != nil {
		return ctrl.Result{}, err
	}
	if tunnel != nil && shouldScaleDownTunnel(tunnel) {
		scaleDesiredDeploymentToZero(resources)
	}
	for _, object := range resources {
		if err := reconcileGatewayOwnedObject(ctx, r.Client, r.Scheme, &gateway, object); err != nil {
			reconcileErr := fmt.Errorf("reconcile %T %s/%s: %w", object, object.GetNamespace(), object.GetName(), err)
			if isDataplaneRejection(err) {
				return ctrl.Result{}, r.reportDataplaneRejection(ctx, &gateway, &statuses, object, reconcileErr)
			}
			return ctrl.Result{}, reconcileErr
		}
	}

	var cloudflareResult cloudflareConfigResult
	if !compiled.ConformanceMode {
		cloudflareResult, err = r.reconcileCloudflaredConfiguration(ctx, compiled, tunnel, account)
		if err != nil {
			var compileErr *cloudflaredConfigCompileError
			if errors.As(err, &compileErr) {
				return ctrl.Result{}, r.failCloudflaredCompile(ctx, req.NamespacedName, compiled, tunnel, &gateway, routes, inputs.BackendTLSPolicies, &statuses, err)
			}
			return ctrl.Result{}, err
		}
		if cloudflareResult.drift && r.Recorder != nil {
			r.Recorder.Eventf(&gateway, nil, corev1.EventTypeWarning, observability.EventReasonOutOfBandChange, "ReconcileGateway", "%s", cloudflareResult.message)
			if tunnel != nil {
				r.Recorder.Eventf(tunnel, nil, corev1.EventTypeWarning, observability.EventReasonOutOfBandChange, "ReconcileTunnel", "%s", cloudflareResult.message)
			}
		}
		config := tunnel.Status.ConfigVersion
		if cloudflareResult.version > 0 {
			config.Desired = cloudflareResult.version
			config.DesiredHash = cloudflareResult.hash
		}
		if cloudflareResult.appliedAt != nil {
			config.AppliedAt = cloudflareResult.appliedAt
		}
		config.Remote = cloudflareResult.remoteVersion
		config.CreatedAt = cloudflareResult.remoteCreatedAt
		statuses.Gateway.Addresses = tunnelGatewayAddresses(compiled, tunnel)
		observability.Default.SetConfigVersions(req.String(), config.Desired, config.Applied)
		if cloudflareResult.pending != "" || cloudflareResult.drift || cloudflareResult.held {
			// Demotion commits before the data apply: a persisted
			// ConfigApplied=False is the durable not-yet-applied checkpoint
			// and must never trail the fields it describes.
			now := metav1.Now()
			if r.Now != nil {
				now = metav1.NewTime(r.Now())
			}
			reason := "Pending"
			message := cloudflareResult.pending
			switch {
			case cloudflareResult.held:
				reason = "DriftHold"
				message = cloudflareResult.message
			case cloudflareResult.drift:
				reason = "OutOfBandChange"
				message = cloudflareResult.message
			case cloudflareResult.accountUnready:
				reason = "AccountUnavailable"
				if message == "" {
					message = "CloudflareAccount is not accepted with valid credentials"
				}
			case message == "":
				message = fmt.Sprintf("Waiting for cloudflared configuration version %d", config.Desired)
			}
			hostnames := tunnel.Status.Hostnames
			teardownWaitingLocalACK := false
			if cloudflareResult.accountUnready && compiled.Cloudflare != nil && compiled.Cloudflare.Teardown {
				teardownNodeIDs, err := r.activeDataplaneEnvoyNodeIDs(ctx, compiled, true)
				if err != nil {
					if demoteErr := r.demoteTunnelConfigApplied(ctx, compiled, tunnel, r.gatewayNow(), "GateError", "Cloudflare programming gate observation failed; see controller logs"); demoteErr != nil {
						return ctrl.Result{}, fmt.Errorf("%w (recording ConfigApplied=False also failed: %v)", err, demoteErr)
					}
					return ctrl.Result{}, err
				}
				if len(teardownNodeIDs) == 0 || r.Snapshots.IsACKedForNodes(key, version, teardownNodeIDs) {
					hostnames = tunnelHostnamesForStatus(compiled, tunnel.Status.ConfigVersion.Applied)
				} else {
					teardownWaitingLocalACK = true
				}
			}
			conditions := []metav1.Condition{
				gatewayTunnelCondition(tunnel, v1alpha1.CloudflareTunnelConditionConfigApplied, metav1.ConditionFalse, reason, message, now),
				privateListenerCondition(compiled, privateState, now),
			}
			if !cloudflareResult.accountUnready {
				driftCondition := gatewayTunnelCondition(tunnel, v1alpha1.CloudflareTunnelConditionDriftDetected, metav1.ConditionFalse, "Synchronized", "Cloudflare Tunnel configuration matches the applied state", now)
				if cloudflareResult.drift {
					driftCondition = gatewayTunnelCondition(tunnel, v1alpha1.CloudflareTunnelConditionDriftDetected, metav1.ConditionTrue, "OutOfBandChangeDetected", cloudflareResult.message, now)
				}
				conditions = append(conditions, driftCondition)
			}
			if cloudflareResult.accountUnready && (compiled.Cloudflare == nil || !compiled.Cloudflare.Teardown || teardownWaitingLocalACK) {
				if err := r.patchTunnelGatewayConditions(ctx, compiled, tunnel, now, conditions...); err != nil {
					return ctrl.Result{}, err
				}
			} else if err := r.patchTunnelGatewayStatus(
				ctx,
				compiled,
				tunnel,
				config,
				hostnames,
				tunnelListenersForStatus(compiled),
				conditions...,
			); err != nil {
				return ctrl.Result{}, err
			}
			r.setCloudflareProgrammedStatus(&statuses.Gateway, &gateway, false, message, nil)
			if stale, err := r.patchGatewayStatusChecked(ctx, &gateway, statuses.Gateway); err != nil {
				return ctrl.Result{}, err
			} else if stale {
				return ctrl.Result{}, nil
			}
			if err := r.patchHTTPRouteStatuses(ctx, routes, statuses.HTTPRoutes, req.NamespacedName); err != nil {
				return ctrl.Result{}, err
			}
			if err := r.patchBackendTLSPolicyStatuses(ctx, inputs.BackendTLSPolicies, statuses.BackendTLSPolicies, req.NamespacedName); err != nil {
				return ctrl.Result{}, err
			}
			if cloudflareResult.accountUnready && !teardownWaitingLocalACK {
				return ctrl.Result{}, nil
			}
			return ctrl.Result{RequeueAfter: minPositiveDuration(programmedRequeue, certRotationRequeue)}, nil
		}
	}

	pending := false
	requeueDelay := programmedRequeue
	if compiled.ConformanceMode {
		addresses, addressReady, addressMessage, err := r.serviceAddresses(ctx, compiled)
		if err != nil {
			return ctrl.Result{}, err
		}
		deploymentReady, err := r.deploymentAvailable(ctx, compiled)
		if err != nil {
			return ctrl.Result{}, err
		}
		nodeIDs, err := r.activeDataplaneEnvoyNodeIDs(ctx, compiled, false)
		if err != nil {
			return ctrl.Result{}, err
		}
		acked := r.Snapshots.IsACKedForNodes(key, version, nodeIDs)
		statuses.Gateway.Addresses = addresses
		pending = r.setProgrammedStatus(&statuses.Gateway, &gateway, key, version, acked, deploymentReady, addressReady, addressMessage)
	} else {
		statuses.Gateway.Addresses = tunnelGatewayAddresses(compiled, tunnel)
		ready, lagging, dnsReady, err := r.cloudflareConverged(ctx, compiled, tunnel, fmt.Sprint(cloudflareResult.version), version)
		if err != nil {
			// Observation failure is not proof of convergence: demote while
			// this Gateway still holds the writer identity, then surface the
			// real error. The demote guard itself refuses to write when
			// ownership or generation moved mid-pass.
			if demoteErr := r.demoteTunnelConfigApplied(ctx, compiled, tunnel, r.gatewayNow(), "GateError", "Cloudflare programming gate observation failed; see controller logs"); demoteErr != nil {
				return ctrl.Result{}, fmt.Errorf("%w (recording ConfigApplied=False also failed: %v)", err, demoteErr)
			}
			return ctrl.Result{}, err
		}
		if privateState.Pending != "" {
			lagging = append(lagging, privateState.Pending)
		}
		accessPending, accessTransitioning := blockedAccessListeners(compiled)
		message := "Gateway configuration is acknowledged by Envoy and active in every cloudflared Pod"
		if !ready || !dnsReady || privateState.Pending != "" || len(accessPending) > 0 {
			if !dnsReady {
				lagging = append(lagging, "managed DNS records")
			}
			if accessTransitioning {
				lagging = append(lagging, "Access block-first transition")
			} else if len(accessPending) > 0 {
				lagging = append(lagging, "Access readiness")
			}
			nowTime := r.gatewayNow()
			var pendingSince time.Time
			if !ready {
				if condition := meta.FindStatusCondition(tunnel.Status.Conditions, v1alpha1.CloudflareTunnelConditionConfigApplied); condition != nil && condition.Status == metav1.ConditionFalse {
					pendingSince = condition.LastTransitionTime.Time
				}
			} else if condition := meta.FindStatusCondition(gateway.Status.Conditions, string(gatewayv1.GatewayConditionProgrammed)); condition != nil &&
				condition.Status == metav1.ConditionFalse &&
				condition.ObservedGeneration == gateway.Generation &&
				condition.Reason != string(gatewayv1.GatewayReasonInvalid) {
				pendingSince = condition.LastTransitionTime.Time
			}
			timedOut := !pendingSince.IsZero() && nowTime.Sub(pendingSince) >= cloudflareConvergenceTimeout
			message = "Waiting for Cloudflare programming gate: " + strings.Join(lagging, ", ")
			if timedOut {
				message = "Timed out after 30s waiting for Cloudflare programming gate: " + strings.Join(lagging, ", ")
			}
			pending = true
			if ready && !accessTransitioning && !privateState.RouteMutated {
				switch {
				case !timedOut && !pendingSince.IsZero():
					remaining := cloudflareConvergenceTimeout - nowTime.Sub(pendingSince)
					if remaining < programmedRequeue {
						remaining = programmedRequeue
					}
					requeueDelay = remaining
				case !timedOut:
					requeueDelay = cloudflareConvergenceTimeout
				case privateState.DeviceSettingsFallbackUsed:
					requeueDelay = cloudflareConvergenceTimeout
				default:
					requeueDelay = cloudflareResult.requeue
				}
			}
		}
		r.setCloudflareDNSProgrammedStatus(&statuses.Gateway, &gateway, compiled, tunnel, ready, message, privateState)
		config := tunnel.Status.ConfigVersion
		if cloudflareResult.version > 0 {
			config.Desired = cloudflareResult.version
			config.DesiredHash = cloudflareResult.hash
		}
		if cloudflareResult.appliedAt != nil {
			config.AppliedAt = cloudflareResult.appliedAt
		}
		config.Remote = cloudflareResult.remoteVersion
		config.CreatedAt = cloudflareResult.remoteCreatedAt
		hostnames := tunnel.Status.Hostnames
		conditionStatus := metav1.ConditionFalse
		reason := "Pending"
		denySnapshotApplied := false
		if compiled.Cloudflare != nil && compiled.Cloudflare.Teardown {
			teardownNodeIDs, err := r.activeDataplaneEnvoyNodeIDs(ctx, compiled, true)
			if err != nil {
				if demoteErr := r.demoteTunnelConfigApplied(ctx, compiled, tunnel, r.gatewayNow(), "GateError", "Cloudflare programming gate observation failed; see controller logs"); demoteErr != nil {
					return ctrl.Result{}, fmt.Errorf("%w (recording ConfigApplied=False also failed: %v)", err, demoteErr)
				}
				return ctrl.Result{}, err
			}
			denySnapshotApplied = len(teardownNodeIDs) == 0 || r.Snapshots.IsACKedForNodes(key, version, teardownNodeIDs)
		}
		if ready || denySnapshotApplied {
			config.Applied = cloudflareResult.version
			hostnames = tunnelHostnamesForStatus(compiled, cloudflareResult.version)
			conditionStatus = metav1.ConditionTrue
			reason = "Applied"
			if denySnapshotApplied && !ready {
				reason = "TeardownBlocked"
			}
		}
		now := metav1.NewTime(r.gatewayNow())
		configMessage := message
		if ready {
			configMessage = "Gateway configuration is acknowledged by Envoy and active in every cloudflared Pod"
		}
		driftCondition := gatewayTunnelCondition(tunnel, v1alpha1.CloudflareTunnelConditionDriftDetected, metav1.ConditionFalse, "Synchronized", "Cloudflare Tunnel configuration matches the applied state", now)
		if cloudflareResult.drift {
			driftCondition = gatewayTunnelCondition(tunnel, v1alpha1.CloudflareTunnelConditionDriftDetected, metav1.ConditionTrue, "OutOfBandChangeDetected", cloudflareResult.message, now)
		}
		conditions := []metav1.Condition{
			gatewayTunnelCondition(tunnel, v1alpha1.CloudflareTunnelConditionConfigApplied, conditionStatus, reason, configMessage, now),
			privateListenerCondition(compiled, privateState, now),
			driftCondition,
		}
		if conditionStatus == metav1.ConditionTrue {
			// Promotion: the justifying configVersion must be durable before
			// ConfigApplied=True is visible. The conditions stage still runs
			// first — with no authored deltas — so legacy condition ownership
			// migrates and the Ready clamp applies before the data-only apply
			// can delete old-manager entries. configVersion.applied records
			// the version the edge actually holds — an observation, not the
			// readiness verdict — so it is written with the data apply; the
			// Tier-2 guard still gates the condition commit itself.
			if err := r.patchTunnelGatewayConditions(ctx, compiled, tunnel, now); err != nil {
				return ctrl.Result{}, err
			}
			if err := r.patchTunnelGatewayData(ctx, compiled, tunnel, config, hostnames, tunnelListenersForStatus(compiled)); err != nil {
				return ctrl.Result{}, err
			}
			requireGate := !denySnapshotApplied || ready
			if err := r.patchTunnelGatewayConditionsValidated(ctx, compiled, tunnel, now, r.gatewayPromotionGuard(ctx, compiled, cloudflareResult, version, requireGate), conditions...); err != nil {
				switch {
				case errors.Is(err, errTunnelConvergenceLost):
					// Ordinary pending: convergence evidence was lost between
					// the gate and the commit. Demote while still authorized
					// and fall through to the shared tail so Programmed=False
					// and route statuses persist like any other pending pass.
					if demoteErr := r.demoteTunnelConfigApplied(ctx, compiled, tunnel, r.gatewayNow(), "Pending", err.Error()); demoteErr != nil {
						return ctrl.Result{}, fmt.Errorf("%w (recording ConfigApplied=False also failed: %v)", err, demoteErr)
					}
					r.setCloudflareProgrammedStatus(&statuses.Gateway, &gateway, false, err.Error(), nil)
					pending = true
				case errors.Is(err, errTunnelGateObservation):
					// Real observation failure: demote while still
					// authorized, then surface the error.
					if demoteErr := r.demoteTunnelConfigApplied(ctx, compiled, tunnel, r.gatewayNow(), "GateError", "Cloudflare programming gate observation failed; see controller logs"); demoteErr != nil {
						return ctrl.Result{}, fmt.Errorf("%w (recording ConfigApplied=False also failed: %v)", err, demoteErr)
					}
					return ctrl.Result{}, err
				default:
					// Provenance mismatch or commit failure: never demote
					// onto another owner's or another generation's object.
					return ctrl.Result{}, err
				}
			}
		} else {
			// Demotion commits before the data apply.
			if err := r.patchTunnelGatewayStatus(ctx, compiled, tunnel, config, hostnames, tunnelListenersForStatus(compiled), conditions...); err != nil {
				return ctrl.Result{}, err
			}
		}
		observability.Default.SetConfigVersions(req.String(), config.Desired, config.Applied)
	}

	if stale, err := r.patchGatewayStatusChecked(ctx, &gateway, statuses.Gateway); err != nil {
		return ctrl.Result{}, err
	} else if stale {
		return ctrl.Result{}, nil
	}
	if compiled.ConformanceMode {
		observability.Default.SetConfigVersions(req.String(), 0, 0)
	}
	if err := r.patchHTTPRouteStatuses(ctx, routes, statuses.HTTPRoutes, req.NamespacedName); err != nil {
		return ctrl.Result{}, err
	}
	if err := r.patchBackendTLSPolicyStatuses(ctx, inputs.BackendTLSPolicies, statuses.BackendTLSPolicies, req.NamespacedName); err != nil {
		return ctrl.Result{}, err
	}

	if pending {
		requeue := requeueDelay
		if requeue > 0 {
			requeue = minPositiveDuration(requeue, certRotationRequeue)
		}
		return ctrl.Result{RequeueAfter: requeue}, nil
	}
	requeue := cloudflareResult.requeue
	if meta.IsStatusConditionTrue(statuses.Gateway.Conditions, string(gatewayv1.GatewayConditionProgrammed)) {
		requeue = minPositiveDuration(requeue, certRotationRequeue)
	}
	return ctrl.Result{RequeueAfter: requeue}, nil
}

func (r *GatewayReconciler) rejectDirectTunnelAttachment(
	ctx context.Context,
	gateway *gatewayv1.Gateway,
	cfg *v1alpha1.GatewayClassConfig,
) (bool, error) {
	tunnelName, explicit, supported := referencedTunnelName(gateway)
	if !supported || (cfg.Spec.ConformanceMode && !explicit) {
		return false, nil
	}
	if tunnelName == "" {
		tunnelName = gateway.Name
	}
	tunnelKey := types.NamespacedName{Namespace: gateway.Namespace, Name: tunnelName}
	var tunnel v1alpha1.CloudflareTunnel
	if err := r.Get(ctx, tunnelKey, &tunnel); err != nil {
		if apierrors.IsNotFound(err) {
			return false, nil
		}
		return false, fmt.Errorf("get CloudflareTunnel %s for Gateway admission: %w", tunnelKey, err)
	}
	if tunnel.Spec.Configuration.Mode != v1alpha1.CloudflareTunnelConfigurationModeDirect {
		return false, nil
	}
	r.Invalidator.Remove("CloudflareTunnelConfig", tunnelKey)
	r.clearSnapshot(client.ObjectKeyFromObject(gateway))
	if err := r.retractGatewayDataplane(ctx, gateway); err != nil {
		return false, err
	}
	reason, acceptedMessage, programmedMessage := directTunnelRejection(tunnelKey)
	if err := r.rejectGatewayAdmission(ctx, gateway, reason, acceptedMessage, programmedMessage); err != nil {
		return false, err
	}
	return true, nil
}

// directTunnelRejection returns the single source for the Accepted reason and
// the Accepted/Programmed messages recorded when a Gateway references a
// Direct-mode CloudflareTunnel. Both the pre-resolution admission check and
// the post-resolution guard must emit identical status text.
func directTunnelRejection(tunnelKey types.NamespacedName) (reason, acceptedMessage, programmedMessage string) {
	return gatewayReasonUnsupportedValue,
		fmt.Sprintf("CloudflareTunnel %s uses Direct configuration mode and cannot be attached to a Gateway", tunnelKey),
		"Gateway configuration references a Direct-mode CloudflareTunnel"
}

// gatewaySecurityBlockedOnMissingConfig evaluates B1/B2/B3/B6/B8 prerequisites
// when GatewayClass or GatewayClassConfig cannot be resolved so broken config
// cannot preserve LKG across account/tunnel loss or grant denial.
func (r *GatewayReconciler) gatewaySecurityBlockedOnMissingConfig(ctx context.Context, gateway *gatewayv1.Gateway) (bool, error) {
	tunnelName, explicit, supported := referencedTunnelName(gateway)
	if !supported {
		return false, nil
	}
	if tunnelName == "" {
		tunnelName = gateway.Name
	}
	tKey := types.NamespacedName{Namespace: gateway.Namespace, Name: tunnelName}
	var existingTunnel v1alpha1.CloudflareTunnel
	if tErr := r.Get(ctx, tKey, &existingTunnel); tErr != nil {
		if !apierrors.IsNotFound(tErr) {
			return false, tErr
		}
		if explicit {
			forgetGate(r.Invalidator, "CloudflareTunnelConfig", tKey)
			forgetGate(r.Invalidator, "CloudflareTunnel", tKey)
			return true, nil
		}
		return false, nil
	}
	_, account, _, block, ctxErr := r.resolveCloudflareContextWithOptions(ctx, gateway, cfgOrDefault(nil), false)
	if ctxErr != nil {
		var missingTunnel *missingExplicitTunnelError
		var missingAccount *missingCloudflareAccountError
		switch {
		case errors.As(ctxErr, &missingTunnel):
			forgetGate(r.Invalidator, "CloudflareTunnelConfig", missingTunnel.key)
			forgetGate(r.Invalidator, "CloudflareTunnel", missingTunnel.key)
			return true, nil
		case errors.As(ctxErr, &missingAccount):
			return true, nil
		default:
			return false, ctxErr
		}
	}
	if block != nil && block.retractDataplane {
		return true, nil
	}
	if account != nil {
		var ns corev1.Namespace
		if nsErr := r.Get(ctx, types.NamespacedName{Name: gateway.Namespace}, &ns); nsErr != nil {
			return false, nsErr
		}
		if decision := authz.Evaluate(account, &ns, authz.Request{}); !decision.Allowed {
			return true, nil
		}
	}
	return false, nil
}

// rejectGatewayAdmission terminally rejects a Gateway whose referenced
// parameters cannot be resolved or programmed: it retracts addresses and
// listener status and records the rejection on the Accepted and Programmed
// conditions. Callers clear the published snapshot and retract the owned
// dataplane first; AUD revocation latches and owned child resources are
// deliberately retained.
func (r *GatewayReconciler) rejectGatewayAdmission(
	ctx context.Context,
	gateway *gatewayv1.Gateway,
	acceptedReason, acceptedMessage, programmedMessage string,
) error {
	desired := gateway.DeepCopy().Status
	desired.Addresses = nil
	desired.Listeners = nil
	now := metav1.Now()
	if r.Now != nil {
		now = metav1.NewTime(r.Now())
	}
	meta.SetStatusCondition(&desired.Conditions, metav1.Condition{
		Type:               string(gatewayv1.GatewayConditionAccepted),
		Status:             metav1.ConditionFalse,
		ObservedGeneration: gateway.Generation,
		Reason:             acceptedReason,
		Message:            acceptedMessage,
		LastTransitionTime: now,
	})
	meta.SetStatusCondition(&desired.Conditions, metav1.Condition{
		Type:               string(gatewayv1.GatewayConditionProgrammed),
		Status:             metav1.ConditionFalse,
		ObservedGeneration: gateway.Generation,
		Reason:             string(gatewayv1.GatewayReasonInvalid),
		Message:            programmedMessage,
		LastTransitionTime: now,
	})
	_, err := r.patchGatewayStatusChecked(ctx, gateway, desired)
	return err
}

// invalidGatewayClassConfigError marks a GatewayClass parametersRef that can
// never resolve: either an unsupported group/kind or a GatewayClassConfig that
// is confirmed missing. Transient API failures stay plain wrapped errors so
// callers keep retrying them.
type invalidGatewayClassConfigError struct {
	message string
}

func (e *invalidGatewayClassConfigError) Error() string { return e.message }

// isGatewayClassConfigInvalid reports whether err is a confirmed unresolvable
// GatewayClass parametersRef rather than a transient lookup failure.
func isGatewayClassConfigInvalid(err error) bool {
	var invalid *invalidGatewayClassConfigError
	return errors.As(err, &invalid)
}

func (r *GatewayReconciler) loadGatewayClassConfig(ctx context.Context, gatewayClass *gatewayv1.GatewayClass) (*v1alpha1.GatewayClassConfig, error) {
	ref := gatewayClass.Spec.ParametersRef
	if ref == nil {
		return defaultGatewayClassConfig(), nil
	}
	if string(ref.Group) != v1alpha1.Group || string(ref.Kind) != "GatewayClassConfig" {
		return nil, &invalidGatewayClassConfigError{message: fmt.Sprintf("the GatewayClass %q has unsupported parametersRef %s/%s", gatewayClass.Name, ref.Group, ref.Kind)}
	}

	var cfg v1alpha1.GatewayClassConfig
	if err := r.Get(ctx, types.NamespacedName{Name: ref.Name}, &cfg); err != nil {
		if apierrors.IsNotFound(err) {
			return nil, &invalidGatewayClassConfigError{message: fmt.Sprintf("the GatewayClassConfig %q referenced by GatewayClass %q was not found", ref.Name, gatewayClass.Name)}
		}
		return nil, fmt.Errorf("get GatewayClassConfig %q: %w", ref.Name, err)
	}
	return &cfg, nil
}

func cfgOrDefault(cfg *v1alpha1.GatewayClassConfig) *v1alpha1.GatewayClassConfig {
	if cfg != nil {
		return cfg
	}
	return defaultGatewayClassConfig()
}

func defaultGatewayClassConfig() *v1alpha1.GatewayClassConfig {
	replicas := int32(2)
	concurrency := int32(1)
	return &v1alpha1.GatewayClassConfig{
		TypeMeta: metav1.TypeMeta{APIVersion: v1alpha1.GroupVersion.String(), Kind: "GatewayClassConfig"},
		Spec: v1alpha1.GatewayClassConfigSpec{
			Connector: v1alpha1.ConnectorSpec{
				Image:       v1alpha1.DefaultConnectorImage,
				Replicas:    &replicas,
				Protocol:    v1alpha1.ConnectorProtocolAuto,
				GracePeriod: metav1.Duration{Duration: 60 * time.Second},
			},
			Proxy: v1alpha1.ProxySpec{
				Image:             v1alpha1.DefaultProxyImage,
				StreamIdleTimeout: metav1.Duration{Duration: time.Hour},
				Concurrency:       &concurrency,
			},
			PrivateDNS:  v1alpha1.PrivateDNSSpec{Image: v1alpha1.DefaultPrivateDNSImage},
			DNS:         v1alpha1.GatewayClassDNSConfig{Mode: v1alpha1.DNSModeManaged},
			OriginJWT:   v1alpha1.GatewayClassOriginJWTConfig{Mode: v1alpha1.OriginJWTModeRequired},
			Conformance: v1alpha1.ConformanceSpec{ServiceType: corev1.ServiceTypeLoadBalancer},
		},
	}
}

func (r *GatewayReconciler) collectInputs(
	ctx context.Context,
	gateway *gatewayv1.Gateway,
	gatewayClass *gatewayv1.GatewayClass,
	cfg *v1alpha1.GatewayClassConfig,
) (gatewayapi.Inputs, []gatewayv1.HTTPRoute, error) {
	var namespaces corev1.NamespaceList
	if err := r.List(ctx, &namespaces); err != nil {
		return gatewayapi.Inputs{}, nil, fmt.Errorf("list Namespaces: %w", err)
	}
	var routes gatewayv1.HTTPRouteList
	if err := r.List(ctx, &routes); err != nil {
		return gatewayapi.Inputs{}, nil, fmt.Errorf("list HTTPRoutes: %w", err)
	}
	translationRoutes := make([]gatewayv1.HTTPRoute, 0)
	gatewayKey := client.ObjectKeyFromObject(gateway)
	for index := range routes.Items {
		route := &routes.Items[index]
		if stringSliceContains(httpRouteParentGatewayKeys(route), gatewayKey.String()) ||
			hasControllerParentForGateway(route.Status.Parents, route.Namespace, gatewayKey) {
			translationRoutes = append(translationRoutes, *route.DeepCopy())
		}
	}
	var grants gatewayv1.ReferenceGrantList
	if err := r.List(ctx, &grants); err != nil {
		return gatewayapi.Inputs{}, nil, fmt.Errorf("list ReferenceGrants: %w", err)
	}
	var backendPolicies gatewayv1.BackendTLSPolicyList
	if err := r.List(ctx, &backendPolicies); err != nil {
		return gatewayapi.Inputs{}, nil, fmt.Errorf("list BackendTLSPolicies: %w", err)
	}

	services, endpointSlices, err := r.collectBackends(ctx, translationRoutes)
	if err != nil {
		return gatewayapi.Inputs{}, nil, err
	}
	secrets, err := r.collectListenerSecrets(ctx, gateway)
	if err != nil {
		return gatewayapi.Inputs{}, nil, err
	}
	configMaps, err := r.collectBackendTLSConfigMaps(ctx, backendPolicies.Items)
	if err != nil {
		return gatewayapi.Inputs{}, nil, err
	}
	accessApplications, audSecrets, err := r.collectAccessInputs(ctx, gateway)
	if err != nil {
		return gatewayapi.Inputs{}, nil, err
	}
	var virtualNetworks v1alpha1.VirtualNetworkList
	if err := r.List(ctx, &virtualNetworks); err != nil {
		return gatewayapi.Inputs{}, nil, fmt.Errorf("list VirtualNetworks: %w", err)
	}
	var networkRoutes v1alpha1.NetworkRouteList
	if err := r.List(ctx, &networkRoutes); err != nil {
		return gatewayapi.Inputs{}, nil, fmt.Errorf("list NetworkRoutes: %w", err)
	}
	var hostnameRoutes v1alpha1.HostnameRouteList
	if err := r.List(ctx, &hostnameRoutes); err != nil {
		return gatewayapi.Inputs{}, nil, fmt.Errorf("list HostnameRoutes: %w", err)
	}
	var tunnels v1alpha1.CloudflareTunnelList
	if err := r.List(ctx, &tunnels); err != nil && !meta.IsNoMatchError(err) {
		return gatewayapi.Inputs{}, nil, fmt.Errorf("list CloudflareTunnels: %w", err)
	}
	var warpConnectors v1alpha1.WARPConnectorList
	if err := r.List(ctx, &warpConnectors); err != nil && !meta.IsNoMatchError(err) {
		return gatewayapi.Inputs{}, nil, fmt.Errorf("list WARPConnectors: %w", err)
	}

	now := metav1.NewTime(time.Now())
	if r.Now != nil {
		now = metav1.NewTime(r.Now())
	}
	inputs := gatewayapi.Inputs{
		Gateway:            gateway.DeepCopy(),
		GatewayClass:       gatewayClass.DeepCopy(),
		GatewayClassConfig: cfg.DeepCopy(),
		AccessApplications: accessApplications,
		AUDSecrets:         audSecrets,
		VirtualNetworks:    virtualNetworks.Items,
		NetworkRoutes:      networkRoutes.Items,
		HostnameRoutes:     hostnameRoutes.Items,
		CloudflareTunnels:  tunnels.Items,
		WARPConnectors:     warpConnectors.Items,
		Namespaces:         namespaces.Items,
		HTTPRoutes:         translationRoutes,
		ReferenceGrants:    grants.Items,
		BackendTLSPolicies: backendPolicies.Items,
		Services:           services,
		EndpointSlices:     endpointSlices,
		Secrets:            secrets,
		ConfigMaps:         configMaps,
		Now:                now,
	}
	return inputs, routes.Items, nil
}

func (r *GatewayReconciler) collectAccessInputs(ctx context.Context, gateway *gatewayv1.Gateway) ([]v1alpha1.AccessApplication, map[types.NamespacedName]gatewayapi.AUDSecret, error) {
	var applications v1alpha1.AccessApplicationList
	if err := r.List(ctx, &applications, client.InNamespace(gateway.Namespace)); err != nil {
		return nil, nil, fmt.Errorf("list AccessApplications: %w", err)
	}

	operatorNamespace := r.operatorNamespace()
	secrets, err := listAUDSecretsForGateway(ctx, r.Client, operatorNamespace, gateway)
	if err != nil {
		return nil, nil, fmt.Errorf("list AccessApplication AUD Secrets: %w", err)
	}
	if err := migrateLegacyAUDSecrets(ctx, r.Client, secrets, applications.Items, gateway); err != nil {
		return nil, nil, fmt.Errorf("migrate AccessApplication AUD Secrets: %w", err)
	}
	audSecrets := verifiedAUDSecrets(secrets, applications.Items, gateway)
	return effectiveAccessApplicationsForDataPlane(applications.Items, audSecrets), audSecrets, nil
}

func effectiveAccessApplicationsForDataPlane(
	applications []v1alpha1.AccessApplication,
	audSecrets map[types.NamespacedName]gatewayapi.AUDSecret,
) []v1alpha1.AccessApplication {
	return effectiveAccessApplicationsForAccount(applications, audSecrets, nil)
}

// effectiveAccessApplicationsForAccount selects each application's data-plane
// spec. While the referenced account is unready or its Access organization is
// unobservable, a newer candidate cannot be admitted even before the
// AccessApplication reports Accepted=False, so the committed LKG is used
// (G3). The selection is idempotent: re-applying it to its own output with a
// newly resolved account yields the same or the committed spec.
func effectiveAccessApplicationsForAccount(
	applications []v1alpha1.AccessApplication,
	audSecrets map[types.NamespacedName]gatewayapi.AUDSecret,
	account *v1alpha1.CloudflareAccount,
) []v1alpha1.AccessApplication {
	accountOutage := account != nil && (!cloudflareAccountReady(account) || cloudflareAccountOrganizationOutage(account))
	effective := make([]v1alpha1.AccessApplication, len(applications))
	for i := range applications {
		app := applications[i]
		key := client.ObjectKeyFromObject(&app)
		if handoff, ok := audSecrets[key]; ok && handoff.Ready && handoff.Committed != nil {
			acceptedCond := meta.FindStatusCondition(app.Status.Conditions, "Accepted")
			currentRejected := acceptedCond != nil &&
				acceptedCond.ObservedGeneration == app.Generation &&
				acceptedCond.Status == metav1.ConditionFalse
			admittedCandidate := !accountOutage && !currentRejected &&
				handoff.Candidate != nil &&
				handoff.Candidate.Generation == app.Generation
			if !admittedCandidate {
				app = *app.DeepCopy()
				app.Generation = handoff.Committed.Generation
				app.Spec.AccountRef.Name = handoff.Committed.AccountRefName
				app.Spec.TargetRefs = slices.Clone(handoff.Committed.TargetRefs)
				app.Spec.Destinations = slices.Clone(handoff.Committed.Destinations)
				if handoff.Committed.PathScope != nil {
					app.Spec.PathScope = handoff.Committed.PathScope.DeepCopy()
				} else {
					app.Spec.PathScope = nil
				}
				app.Spec.OriginJWT = handoff.Committed.OriginJWT
				app.Spec.Application.OptionsPreflightBypass = handoff.Committed.OptionsPreflightBypass
			}
		}
		effective[i] = app
	}
	return effective
}

func audIdentityLabel(key types.NamespacedName, uid types.UID) string {
	sum := sha256.Sum256([]byte(key.Namespace + "\x00" + key.Name + "\x00" + string(uid)))
	return hex.EncodeToString(sum[:])[:63]
}

func applicationAUDIdentityLabel(application *v1alpha1.AccessApplication) string {
	return audIdentityLabel(client.ObjectKeyFromObject(application), application.UID)
}

func gatewayAUDIdentityLabel(gateway *gatewayv1.Gateway) string {
	return audIdentityLabel(client.ObjectKeyFromObject(gateway), gateway.UID)
}

func listAUDSecretsForGateway(
	ctx context.Context,
	reader client.Reader,
	operatorNamespace string,
	gateway *gatewayv1.Gateway,
) ([]corev1.Secret, error) {
	labelValues := []string{gatewayAUDIdentityLabel(gateway)}
	legacyLabel := gateway.Namespace + "--" + gateway.Name
	if len(legacyLabel) <= 63 {
		labelValues = append(labelValues, legacyLabel)
	}
	secrets := make([]corev1.Secret, 0)
	seen := make(map[types.NamespacedName]struct{})
	for _, labelValue := range labelValues {
		var listed corev1.SecretList
		if err := reader.List(ctx, &listed,
			client.InNamespace(operatorNamespace),
			client.MatchingLabels{v1alpha1.AccessApplicationGatewayAUDLabel: labelValue},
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

func migrateLegacyAUDSecrets(
	ctx context.Context,
	kube client.Client,
	secrets []corev1.Secret,
	applications []v1alpha1.AccessApplication,
	gateway *gatewayv1.Gateway,
) error {
	secretByName := make(map[string]int, len(secrets))
	for index := range secrets {
		secretByName[secrets[index].Name] = index
	}
	gatewayKey := client.ObjectKeyFromObject(gateway)
	for appIndex := range applications {
		application := &applications[appIndex]
		secretIndex, found := secretByName[accessAUDSecretName(application, gatewayKey)]
		if !found {
			continue
		}
		secret := &secrets[secretIndex]
		if audSecretIdentityMatches(secret, application, gateway) {
			continue
		}
		if secret.Labels[v1alpha1.AccessApplicationAUDSecretLabel] != application.Namespace+"--"+application.Name ||
			secret.Labels[v1alpha1.AccessApplicationGatewayAUDLabel] != gateway.Namespace+"--"+gateway.Name ||
			string(secret.Data[v1alpha1.AccessApplicationIDSecretKey]) == "" ||
			string(secret.Data[v1alpha1.AccessApplicationIDSecretKey]) != application.Status.ApplicationID {
			continue
		}
		before := secret.DeepCopy()
		if secret.Labels == nil {
			secret.Labels = make(map[string]string, 2)
		}
		secret.Labels[v1alpha1.AccessApplicationAUDSecretLabel] = applicationAUDIdentityLabel(application)
		secret.Labels[v1alpha1.AccessApplicationGatewayAUDLabel] = gatewayAUDIdentityLabel(gateway)
		if secret.Data == nil {
			secret.Data = make(map[string][]byte, 6)
		}
		secret.Data[v1alpha1.AccessApplicationNamespacedNameSecretKey] = []byte(client.ObjectKeyFromObject(application).String())
		secret.Data[v1alpha1.AccessApplicationUIDSecretKey] = []byte(application.UID)
		secret.Data[v1alpha1.AccessApplicationGatewayNamespacedNameSecretKey] = []byte(gatewayKey.String())
		secret.Data[v1alpha1.AccessApplicationGatewayUIDSecretKey] = []byte(gateway.UID)
		base := client.MergeFromWithOptions(before, client.MergeFromWithOptimisticLock{})
		if err := kube.Patch(ctx, secret, base); err != nil {
			return err
		}
	}
	return nil
}

func verifiedAUDSecrets(
	secrets []corev1.Secret,
	applications []v1alpha1.AccessApplication,
	gateway *gatewayv1.Gateway,
) map[types.NamespacedName]gatewayapi.AUDSecret {
	applicationsByLabel := make(map[string]*v1alpha1.AccessApplication, len(applications))
	for index := range applications {
		application := &applications[index]
		label := applicationAUDIdentityLabel(application)
		if _, duplicate := applicationsByLabel[label]; duplicate {
			applicationsByLabel[label] = nil
			continue
		}
		applicationsByLabel[label] = application
	}
	result := make(map[types.NamespacedName]gatewayapi.AUDSecret)
	conflicted := make(map[types.NamespacedName]struct{})
	for index := range secrets {
		secret := &secrets[index]
		application := applicationsByLabel[secret.Labels[v1alpha1.AccessApplicationAUDSecretLabel]]
		if application == nil || !audSecretIdentityMatches(secret, application, gateway) {
			continue
		}
		key := client.ObjectKeyFromObject(application)
		if _, duplicate := result[key]; duplicate {
			delete(result, key)
			conflicted[key] = struct{}{}
			continue
		}
		if _, rejected := conflicted[key]; rejected {
			continue
		}
		ready := string(secret.Data[accessApplicationAUDReadyKey]) == "true"
		var committed *gatewayapi.CommittedAccessHandoff
		if raw := secret.Data[v1alpha1.AccessApplicationCommittedHandoffSecretKey]; len(raw) > 0 {
			var parsed gatewayapi.CommittedAccessHandoff
			if err := json.Unmarshal(raw, &parsed); err != nil {
				// Fail closed if the committed handoff payload is corrupted.
				ready = false
			} else {
				committed = &parsed
			}
		}
		var candidate *gatewayapi.CommittedAccessHandoff
		if raw := secret.Data[v1alpha1.AccessApplicationCandidateHandoffSecretKey]; len(raw) > 0 {
			var parsed gatewayapi.CommittedAccessHandoff
			if err := json.Unmarshal(raw, &parsed); err != nil {
				// Fail closed if the candidate handoff payload is corrupted.
				ready = false
			} else {
				candidate = &parsed
			}
		}
		result[key] = gatewayapi.AUDSecret{
			AUD:           string(secret.Data[v1alpha1.AccessApplicationAUDSecretKey]),
			ApplicationID: string(secret.Data[v1alpha1.AccessApplicationIDSecretKey]),
			AccountID:     string(secret.Data[v1alpha1.AccessApplicationAccountIDSecretKey]),
			Ready:         ready,
			Committed:     committed,
			Candidate:     candidate,
		}
	}
	return result
}

func audSecretIdentityMatches(
	secret *corev1.Secret,
	application *v1alpha1.AccessApplication,
	gateway *gatewayv1.Gateway,
) bool {
	applicationKey := client.ObjectKeyFromObject(application)
	gatewayKey := client.ObjectKeyFromObject(gateway)
	applicationID := string(secret.Data[v1alpha1.AccessApplicationIDSecretKey])
	return applicationID != "" &&
		applicationID == application.Status.ApplicationID &&
		secret.Labels[v1alpha1.AccessApplicationAUDSecretLabel] == applicationAUDIdentityLabel(application) &&
		secret.Labels[v1alpha1.AccessApplicationGatewayAUDLabel] == gatewayAUDIdentityLabel(gateway) &&
		string(secret.Data[v1alpha1.AccessApplicationNamespacedNameSecretKey]) == applicationKey.String() &&
		string(secret.Data[v1alpha1.AccessApplicationUIDSecretKey]) == string(application.UID) &&
		string(secret.Data[v1alpha1.AccessApplicationGatewayNamespacedNameSecretKey]) == gatewayKey.String() &&
		string(secret.Data[v1alpha1.AccessApplicationGatewayUIDSecretKey]) == string(gateway.UID)
}

func (r *GatewayReconciler) collectBackends(ctx context.Context, routes []gatewayv1.HTTPRoute) ([]corev1.Service, []discoveryv1.EndpointSlice, error) {
	keys := make(map[types.NamespacedName]struct{})
	for index := range routes {
		for _, value := range httpRouteBackendServiceKeys(&routes[index]) {
			namespace, name, ok := strings.Cut(value, "/")
			if ok {
				keys[types.NamespacedName{Namespace: namespace, Name: name}] = struct{}{}
			}
		}
	}

	ordered := make([]types.NamespacedName, 0, len(keys))
	for key := range keys {
		ordered = append(ordered, key)
	}
	sort.Slice(ordered, func(i, j int) bool {
		if ordered[i].Namespace != ordered[j].Namespace {
			return ordered[i].Namespace < ordered[j].Namespace
		}
		return ordered[i].Name < ordered[j].Name
	})

	services := make([]corev1.Service, 0, len(ordered))
	endpointSlices := make([]discoveryv1.EndpointSlice, 0)
	for _, key := range ordered {
		var service corev1.Service
		if err := r.Get(ctx, key, &service); err != nil {
			if apierrors.IsNotFound(err) {
				continue
			}
			return nil, nil, fmt.Errorf("get backend Service %s: %w", key, err)
		}
		services = append(services, service)

		var slices discoveryv1.EndpointSliceList
		if err := r.List(ctx, &slices, client.InNamespace(key.Namespace), client.MatchingLabels{discoveryv1.LabelServiceName: key.Name}); err != nil {
			return nil, nil, fmt.Errorf("list EndpointSlices for Service %s: %w", key, err)
		}
		endpointSlices = append(endpointSlices, slices.Items...)
	}
	return services, endpointSlices, nil
}

func (r *GatewayReconciler) collectBackendTLSConfigMaps(ctx context.Context, policies []gatewayv1.BackendTLSPolicy) ([]corev1.ConfigMap, error) {
	keys := make(map[types.NamespacedName]struct{})
	for _, policy := range policies {
		for _, ref := range policy.Spec.Validation.CACertificateRefs {
			if string(ref.Group) == "" && string(ref.Kind) == "ConfigMap" {
				keys[types.NamespacedName{Namespace: policy.Namespace, Name: string(ref.Name)}] = struct{}{}
			}
		}
	}
	ordered := make([]types.NamespacedName, 0, len(keys))
	for key := range keys {
		ordered = append(ordered, key)
	}
	sort.Slice(ordered, func(i, j int) bool {
		if ordered[i].Namespace != ordered[j].Namespace {
			return ordered[i].Namespace < ordered[j].Namespace
		}
		return ordered[i].Name < ordered[j].Name
	})
	configMaps := make([]corev1.ConfigMap, 0, len(ordered))
	for _, key := range ordered {
		var configMap corev1.ConfigMap
		if err := r.Get(ctx, key, &configMap); err != nil {
			if apierrors.IsNotFound(err) {
				continue
			}
			return nil, fmt.Errorf("get BackendTLSPolicy CA ConfigMap %s: %w", key, err)
		}
		configMaps = append(configMaps, configMap)
	}
	return configMaps, nil
}

func (r *GatewayReconciler) collectListenerSecrets(ctx context.Context, gateway *gatewayv1.Gateway) ([]corev1.Secret, error) {
	keys := gatewayListenerSecretKeys(gateway)
	secrets := make([]corev1.Secret, 0, len(keys))
	for _, value := range keys {
		namespace, name, ok := strings.Cut(value, "/")
		if !ok {
			continue
		}
		var secret corev1.Secret
		if err := r.Get(ctx, types.NamespacedName{Namespace: namespace, Name: name}, &secret); err != nil {
			if apierrors.IsNotFound(err) {
				continue
			}
			return nil, fmt.Errorf("get listener Secret %s: %w", value, err)
		}
		secrets = append(secrets, secret)
	}
	return secrets, nil
}

func (r *GatewayReconciler) reconcileDelete(ctx context.Context, gateway *gatewayv1.Gateway) (ctrl.Result, error) {
	key := client.ObjectKeyFromObject(gateway)
	r.clearSnapshot(key)
	if err := r.retractGatewayDataplane(ctx, gateway); err != nil {
		return ctrl.Result{}, err
	}
	if !controllerutil.ContainsFinalizer(gateway, gatewayFinalizer) {
		if err := r.clearAUDRevocationsForGateway(ctx, key); err != nil {
			return ctrl.Result{}, err
		}
		return ctrl.Result{}, nil
	}
	remaining, err := r.cleanupOwnedPlatformHostnameRoutes(ctx, gateway)
	if err != nil {
		return ctrl.Result{}, err
	}
	if remaining {
		return ctrl.Result{RequeueAfter: programmedRequeue}, nil
	}
	if err := r.clearAUDRevocationsForGateway(ctx, key); err != nil {
		return ctrl.Result{}, err
	}
	before := gateway.DeepCopy()
	controllerutil.RemoveFinalizer(gateway, gatewayFinalizer)
	if err := r.Patch(ctx, gateway, client.MergeFrom(before)); err != nil {
		return ctrl.Result{}, fmt.Errorf("remove Gateway finalizer: %w", err)
	}
	return ctrl.Result{}, nil
}

func (r *GatewayReconciler) cleanupOwnedPlatformHostnameRoutes(ctx context.Context, gateway *gatewayv1.Gateway) (bool, error) {
	if gateway == nil || gateway.UID == "" {
		return false, nil
	}
	reader := r.directReader()
	var routes v1alpha1.HostnameRouteList
	if err := reader.List(ctx, &routes,
		client.InNamespace(r.operatorNamespace()),
		client.MatchingLabels{
			generatedPlatformObjectLabel:  "true",
			generatedSourceNamespaceLabel: gateway.Namespace,
		},
	); err != nil {
		if apierrors.IsNotFound(err) || meta.IsNoMatchError(err) {
			return false, nil
		}
		return false, fmt.Errorf("list platform HostnameRoutes for Gateway deletion: %w", err)
	}
	tunnelName, _, supported := referencedTunnelName(gateway)
	if supported && tunnelName == "" {
		tunnelName = gateway.Name
	}
	remaining := false
	for index := range routes.Items {
		route := &routes.Items[index]
		uid := route.Annotations[sourceGatewayUIDAnnotation]
		owned := uid == string(gateway.UID)
		if !owned && uid == "" {
			owned = supported && tunnelName != "" &&
				namespacedLabelMatches(route.Labels, generatedGatewayLabel, gateway.Namespace, tunnelName) &&
				route.Spec.TunnelRef.Namespace == gateway.Namespace &&
				route.Spec.TunnelRef.Name == tunnelName
		}
		if !owned {
			continue
		}
		if route.DeletionTimestamp.IsZero() {
			if uid == "" {
				before := route.DeepCopy()
				if route.Annotations == nil {
					route.Annotations = map[string]string{}
				}
				route.Annotations[sourceGatewayUIDAnnotation] = string(gateway.UID)
				if err := r.Patch(ctx, route, client.MergeFrom(before)); err != nil && !apierrors.IsNotFound(err) {
					return false, fmt.Errorf("bind platform HostnameRoute %s/%s to Gateway UID before teardown: %w", route.Namespace, route.Name, err)
				}
			}
			if err := r.Delete(ctx, route); err != nil {
				if apierrors.IsNotFound(err) {
					continue
				}
				return false, fmt.Errorf("delete platform HostnameRoute %s/%s: %w", route.Namespace, route.Name, err)
			}
		}
		remaining = true
	}
	return remaining, nil
}

func (r *GatewayReconciler) ensureXDSClientCertificate(ctx context.Context, gateway *gatewayv1.Gateway) (time.Duration, error) {
	owner := metav1.NewControllerRef(gateway, schema.GroupVersion{Group: gatewayv1.GroupVersion.Group, Version: gatewayv1.GroupVersion.Version}.WithKind("Gateway"))
	if r.PrepareXDSClientTrust != nil {
		if err := r.PrepareXDSClientTrust(ctx); err != nil {
			return 0, fmt.Errorf("prepare xDS server trust store: %w", err)
		}
	}
	now := r.gatewayNow()
	secret, err := pki.EnsureClientCertInNamespaceAt(ctx, r.Client, client.ObjectKeyFromObject(gateway), *owner, r.operatorNamespace(), now)
	if err != nil {
		return 0, fmt.Errorf("ensure xDS client certificate: %w", err)
	}
	delay, ok := pki.NextClientCertRotationDelay(secret, now)
	if !ok || delay < time.Minute {
		return time.Minute, nil
	}
	return delay, nil
}

func minPositiveDuration(a, b time.Duration) time.Duration {
	switch {
	case a <= 0 && b <= 0:
		return 0
	case a <= 0:
		return b
	case b <= 0:
		return a
	case a < b:
		return a
	default:
		return b
	}
}

func (r *GatewayReconciler) clusterOptions() dataplane.ClusterOptions {
	opts := r.ClusterOptions
	if opts.OperatorNamespace == "" {
		opts.OperatorNamespace = r.operatorNamespace()
	}
	return opts
}

func (r *GatewayReconciler) desiredResources(gateway *ir.Gateway, cfg *v1alpha1.GatewayClassConfig) ([]client.Object, error) {
	opts := r.clusterOptions()
	bootstrap, err := dataplane.BuildBootstrapConfigMapWithOptions(gateway, cfg, opts)
	if err != nil {
		return nil, fmt.Errorf("build Envoy bootstrap ConfigMap: %w", err)
	}
	hash, err := bootstrapConfigHash(bootstrap)
	if err != nil {
		return nil, err
	}
	deployment := dataplane.BuildDeployment(gateway, cfg, bootstrap.Name, hash)
	resources := []client.Object{bootstrap, deployment}
	if service := dataplane.BuildService(gateway, cfg); service != nil {
		resources = append(resources, service)
	}
	pdb := dataplane.BuildPDB(gateway, cfg)
	networkPolicy := dataplane.BuildNetworkPolicyWithOptions(gateway, cfg, opts)
	resources = append(resources, pdb, networkPolicy)
	if privateDNS := dataplane.BuildPrivateDNSConfigMap(gateway); privateDNS != nil {
		resources = append(resources, privateDNS)
	}
	return resources, nil
}

// preserveExistingDeploymentSelector retains the immutable spec.selector
// gateway label on an existing Gateway-owned Deployment across label-format
// upgrades and updates matching selectors on sibling dataplane resources.
func (r *GatewayReconciler) preserveExistingDeploymentSelector(
	ctx context.Context,
	gateway *gatewayv1.Gateway,
	compiled *ir.Gateway,
	resources []client.Object,
) error {
	if gateway == nil || gateway.UID == "" || compiled == nil {
		return nil
	}
	var existing appsv1.Deployment
	err := r.Get(ctx, types.NamespacedName{Namespace: compiled.Key.Namespace, Name: dataplane.ResourceName(compiled)}, &existing)
	if apierrors.IsNotFound(err) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("get existing dataplane Deployment: %w", err)
	}
	expectedOwner := metav1.NewControllerRef(gateway, schema.GroupVersion{Group: gatewayv1.GroupVersion.Group, Version: gatewayv1.GroupVersion.Version}.WithKind("Gateway"))
	if !sameControllerIdentity(metav1.GetControllerOf(&existing), expectedOwner) || existing.Spec.Selector == nil {
		return nil
	}
	preserved := existing.Spec.Selector.MatchLabels[dataplane.GatewayLabelKey]
	defaultLabel := dataplane.GatewayLabelValueForKey(compiled.Key.Namespace, compiled.Key.Name)
	if preserved == "" || preserved == defaultLabel {
		return nil
	}
	overrideGatewaySelectorLabel(resources, defaultLabel, preserved)
	return nil
}

func overrideGatewaySelectorLabel(resources []client.Object, defaultLabel, preserved string) {
	replaceLabel := func(labels map[string]string) {
		if labels != nil && labels[dataplane.GatewayLabelKey] == defaultLabel {
			labels[dataplane.GatewayLabelKey] = preserved
		}
	}
	for _, object := range resources {
		replaceLabel(object.GetLabels())
		switch res := object.(type) {
		case *appsv1.Deployment:
			if res.Spec.Selector != nil {
				replaceLabel(res.Spec.Selector.MatchLabels)
			}
			replaceLabel(res.Spec.Template.Labels)
			if res.Spec.Template.Spec.Affinity != nil && res.Spec.Template.Spec.Affinity.PodAntiAffinity != nil {
				anti := res.Spec.Template.Spec.Affinity.PodAntiAffinity
				for i := range anti.PreferredDuringSchedulingIgnoredDuringExecution {
					if sel := anti.PreferredDuringSchedulingIgnoredDuringExecution[i].PodAffinityTerm.LabelSelector; sel != nil {
						replaceLabel(sel.MatchLabels)
					}
				}
			}
		case *corev1.Service:
			replaceLabel(res.Spec.Selector)
		case *policyv1.PodDisruptionBudget:
			if res.Spec.Selector != nil {
				replaceLabel(res.Spec.Selector.MatchLabels)
			}
		case *networkingv1.NetworkPolicy:
			replaceLabel(res.Spec.PodSelector.MatchLabels)
		}
	}
}

func bootstrapConfigHash(configMap *corev1.ConfigMap) (string, error) {
	payload, err := json.Marshal(struct {
		Data       map[string]string `json:"data,omitempty"`
		BinaryData map[string][]byte `json:"binaryData,omitempty"`
	}{Data: configMap.Data, BinaryData: configMap.BinaryData})
	if err != nil {
		return "", fmt.Errorf("marshal Envoy bootstrap ConfigMap for hashing: %w", err)
	}
	digest := sha256.Sum256(payload)
	return fmt.Sprintf("%x", digest[:]), nil
}

func (r *GatewayReconciler) clearSnapshot(key types.NamespacedName) {
	if r.Snapshots != nil {
		r.Snapshots.ClearSnapshot(key.String())
	}
	observability.Default.DeleteGateway(key.String())
}

// gatewayHasLiveDeployment reports whether an owned, non-deleting dataplane
// Deployment currently has active replicas (> 0), so non-security config errors
// preserve the LKG dataplane instead of scaling traffic to zero.
func (r *GatewayReconciler) gatewayHasLiveDeployment(ctx context.Context, gateway *gatewayv1.Gateway) (bool, error) {
	if gateway == nil || gateway.UID == "" || r.Client == nil {
		return false, nil
	}
	key := types.NamespacedName{
		Namespace: gateway.Namespace,
		Name:      dataplane.ResourceName(&ir.Gateway{Key: client.ObjectKeyFromObject(gateway)}),
	}
	var deployment appsv1.Deployment
	if err := r.Get(ctx, key, &deployment); err != nil {
		if apierrors.IsNotFound(err) {
			return false, nil
		}
		return false, err
	}
	if !deployment.DeletionTimestamp.IsZero() {
		return false, nil
	}
	expected := metav1.NewControllerRef(gateway, schema.GroupVersion{Group: gatewayv1.GroupVersion.Group, Version: gatewayv1.GroupVersion.Version}.WithKind("Gateway"))
	if !sameControllerIdentity(metav1.GetControllerOf(&deployment), expected) {
		return false, nil
	}
	if deployment.Spec.Replicas != nil && *deployment.Spec.Replicas == 0 {
		return false, nil
	}
	return true, nil
}

// retractGatewayDataplane scales the dataplane Deployment of a retracted
// Gateway to zero so a cleared snapshot cannot keep serving traffic through
// full replicas. A missing Deployment is success. A Deployment controlled by
// a different owner — including a recreated Gateway with a different UID — is
// left untouched and surfaced through the log and a Warning event; the
// rejection still completes because mutating foreign workloads is never safe.
// Transient API failures are returned so the caller retries.
func (r *GatewayReconciler) retractGatewayDataplane(ctx context.Context, gateway *gatewayv1.Gateway) error {
	if gateway == nil || gateway.UID == "" {
		// Only an exact, non-empty Gateway UID may authorize scaling: without
		// one there is no ownership to prove, so the dataplane stays untouched.
		return nil
	}
	key := types.NamespacedName{
		Namespace: gateway.Namespace,
		Name:      dataplane.ResourceName(&ir.Gateway{Key: client.ObjectKeyFromObject(gateway)}),
	}
	var deployment appsv1.Deployment
	if err := r.Get(ctx, key, &deployment); err != nil {
		if apierrors.IsNotFound(err) {
			return nil
		}
		return fmt.Errorf("get dataplane Deployment %s: %w", key, err)
	}
	expected := metav1.NewControllerRef(gateway, schema.GroupVersion{Group: gatewayv1.GroupVersion.Group, Version: gatewayv1.GroupVersion.Version}.WithKind("Gateway"))
	if !sameControllerIdentity(metav1.GetControllerOf(&deployment), expected) {
		ctrl.LoggerFrom(ctx).Info(
			"Leaving dataplane Deployment untouched during Gateway retraction: not controlled by this Gateway UID",
			"gateway", client.ObjectKeyFromObject(gateway), "gatewayUID", gateway.UID, "deployment", key,
		)
		if r.Recorder != nil {
			r.Recorder.Eventf(gateway, nil, corev1.EventTypeWarning, "ForeignDataplane", "RetractGateway",
				"Dataplane Deployment %s is not controlled by Gateway UID %s and was left running", key, gateway.UID)
		}
		return nil
	}
	if deployment.Spec.Replicas != nil && *deployment.Spec.Replicas == 0 {
		return nil
	}
	before := deployment.DeepCopy()
	zero := int32(0)
	deployment.Spec.Replicas = &zero
	if err := r.Patch(ctx, &deployment, client.MergeFrom(before)); err != nil {
		return fmt.Errorf("scale dataplane Deployment %s to zero: %w", key, err)
	}
	return nil
}

// demoteRetractedGatewayTunnel demotes ConfigApplied=False on the
// Gateway-mode CloudflareTunnel owned by gw when the live Gateway retracts its
// dataplane upon admission rejection. Missing, Direct-mode, unowned, or
// unverified tunnels return nil cleanly; transient read or status-write errors
// are returned so controller-runtime requeues until ConfigApplied reflects the
// retracted dataplane.
func (r *GatewayReconciler) demoteRetractedGatewayTunnel(ctx context.Context, gw *gatewayv1.Gateway, reason, message string) error {
	if r == nil || gw == nil || gw.UID == "" || !gw.DeletionTimestamp.IsZero() || (r.APIReader == nil && r.Client == nil) {
		return nil
	}
	tunnelName, _, supported := referencedTunnelName(gw)
	if !supported {
		return nil
	}
	if tunnelName == "" {
		tunnelName = gw.Name
	}
	var tunnel v1alpha1.CloudflareTunnel
	if err := r.directReader().Get(ctx, types.NamespacedName{Namespace: gw.Namespace, Name: tunnelName}, &tunnel); err != nil {
		if apierrors.IsNotFound(err) {
			return nil
		}
		return fmt.Errorf("read CloudflareTunnel %s/%s to demote after dataplane retraction: %w", gw.Namespace, tunnelName, err)
	}
	if tunnelConfigurationMode(&tunnel) != v1alpha1.CloudflareTunnelConfigurationModeGateway ||
		!tunnelGatewayStatusIdentityMatches(&tunnel, gw) ||
		tunnel.Spec.ManagementPolicy == v1alpha1.ManagementPolicyObserveOnly ||
		tunnel.Status.DeletedAt != nil ||
		!tunnel.Status.OwnershipVerified ||
		tunnel.Status.TunnelID == "" ||
		tunnel.Status.ConnectorTokenSecretRef == nil {
		return nil
	}
	if err := r.demoteTunnelConfigApplied(ctx, &ir.Gateway{Key: client.ObjectKeyFromObject(gw), UID: gw.UID}, &tunnel, r.gatewayNow(), reason, message); err != nil {
		if apierrors.IsNotFound(err) || errors.Is(err, errGatewayTunnelOwnershipLost) || errors.Is(err, errTunnelIdentityOrModeChanged) {
			return nil
		}
		return err
	}
	return nil
}

// retractCloudflareListenerService deletes the conformance listener Service
// of a Cloudflare-mode Gateway. Cloudflare mode binds Envoy listeners to
// loopback, so the Service could only publish unreachable ports; v0.3.0 and
// earlier conformance-mode reconciles may have left one behind. Only a Service
// controlled by this exact Gateway UID is deleted, and the delete is pinned to
// the observed UID and resourceVersion so a concurrent owner change fails with
// a conflict instead of removing another writer's object. A Service without
// that controller reference is left untouched.
//
// An admission rejection of the delete is reported through a Warning event
// and does not fail the reconcile: the Service carries no Cloudflare-mode
// traffic, so a denied cleanup must not stall tunnel and dataplane
// convergence. Transient failures are returned so the caller retries.
func (r *GatewayReconciler) retractCloudflareListenerService(ctx context.Context, gateway *gatewayv1.Gateway) error {
	if gateway == nil || gateway.UID == "" {
		return nil
	}
	key := types.NamespacedName{
		Namespace: gateway.Namespace,
		Name:      dataplane.ResourceName(&ir.Gateway{Key: client.ObjectKeyFromObject(gateway)}),
	}
	var service corev1.Service
	if err := r.Get(ctx, key, &service); err != nil {
		if apierrors.IsNotFound(err) {
			return nil
		}
		return fmt.Errorf("get Cloudflare-mode listener Service %s: %w", key, err)
	}
	expected := metav1.NewControllerRef(gateway, schema.GroupVersion{Group: gatewayv1.GroupVersion.Group, Version: gatewayv1.GroupVersion.Version}.WithKind("Gateway"))
	if !sameControllerIdentity(metav1.GetControllerOf(&service), expected) {
		ctrl.LoggerFrom(ctx).V(1).Info(
			"Leaving Service untouched in Cloudflare mode: not controlled by this Gateway UID",
			"gateway", client.ObjectKeyFromObject(gateway), "gatewayUID", gateway.UID, "service", key,
		)
		return nil
	}
	err := r.Delete(ctx, &service, client.Preconditions{UID: &service.UID, ResourceVersion: &service.ResourceVersion})
	if err == nil || apierrors.IsNotFound(err) {
		return nil
	}
	var rejection *dataplaneRejectionError
	if !errors.As(rejectDataplaneMutation(err), &rejection) {
		return fmt.Errorf("delete Cloudflare-mode listener Service %s: %w", key, err)
	}
	message := fmt.Sprintf("Kubernetes rejected deleting the unused listener Service %s: %s", key, rejection.reason)
	ctrl.LoggerFrom(ctx).Info(message, "gateway", client.ObjectKeyFromObject(gateway))
	if r.Recorder != nil {
		r.Recorder.Eventf(gateway, nil, corev1.EventTypeWarning, observability.EventReasonDataplaneApplyRejected, "RetractListenerService", "%s", message)
	}
	return nil
}

func (r *GatewayReconciler) serviceAddresses(ctx context.Context, gateway *ir.Gateway) ([]gatewayv1.GatewayStatusAddress, bool, string, error) {
	var service corev1.Service
	key := types.NamespacedName{Namespace: gateway.Key.Namespace, Name: dataplane.ResourceName(gateway)}
	if err := r.Get(ctx, key, &service); err != nil {
		if apierrors.IsNotFound(err) {
			return nil, false, "Waiting for the dataplane Service to be created", nil
		}
		return nil, false, "", fmt.Errorf("get dataplane Service %s: %w", key, err)
	}
	addresses, ready, message := serviceAddress(&service)
	return addresses, ready, message, nil
}

func (r *GatewayReconciler) deploymentAvailable(ctx context.Context, gateway *ir.Gateway) (bool, error) {
	var deployment appsv1.Deployment
	key := types.NamespacedName{Namespace: gateway.Key.Namespace, Name: dataplane.ResourceName(gateway)}
	if err := r.Get(ctx, key, &deployment); err != nil {
		if apierrors.IsNotFound(err) {
			return false, nil
		}
		return false, fmt.Errorf("get dataplane Deployment %s: %w", key, err)
	}
	for _, condition := range deployment.Status.Conditions {
		if condition.Type == appsv1.DeploymentAvailable && condition.Status == corev1.ConditionTrue {
			return true, nil
		}
	}
	return false, nil
}

// reportCloudflareUnprogrammed records a translated Gateway that cannot be
// programmed in Cloudflare mode: it withdraws the published snapshot and
// addresses, optionally retracts the Gateway's own dataplane, and still
// patches the translated Gateway, HTTPRoute, and BackendTLSPolicy status.
func (r *GatewayReconciler) reportCloudflareUnprogrammed(
	ctx context.Context,
	key types.NamespacedName,
	gateway *gatewayv1.Gateway,
	routes []gatewayv1.HTTPRoute,
	policies []gatewayv1.BackendTLSPolicy,
	statuses *gatewayapi.Statuses,
	message string,
	retractDataplane bool,
) error {
	r.clearSnapshot(key)
	statuses.Gateway.Addresses = nil
	r.setCloudflareProgrammedStatus(&statuses.Gateway, gateway, false, message, nil)
	if retractDataplane {
		if err := r.retractGatewayDataplane(ctx, gateway); err != nil {
			return err
		}
	}
	if stale, err := r.patchGatewayStatusChecked(ctx, gateway, statuses.Gateway); err != nil {
		return err
	} else if stale {
		return nil
	}
	if err := r.patchHTTPRouteStatuses(ctx, routes, statuses.HTTPRoutes, key); err != nil {
		return err
	}
	return r.patchBackendTLSPolicyStatuses(ctx, policies, statuses.BackendTLSPolicies, key)
}

func (r *GatewayReconciler) rejectDirectModeTunnel(
	ctx context.Context,
	key types.NamespacedName,
	gateway *gatewayv1.Gateway,
	tunnel *v1alpha1.CloudflareTunnel,
) (bool, error) {
	if tunnel == nil || tunnel.Spec.Configuration.Mode != v1alpha1.CloudflareTunnelConfigurationModeDirect {
		return false, nil
	}
	r.Invalidator.Remove("CloudflareTunnelConfig", client.ObjectKeyFromObject(tunnel))
	reason, acceptedMessage, programmedMessage := directTunnelRejection(client.ObjectKeyFromObject(tunnel))
	r.clearSnapshot(key)
	if err := r.retractGatewayDataplane(ctx, gateway); err != nil {
		return false, err
	}
	if err := r.rejectGatewayAdmission(ctx, gateway, reason, acceptedMessage, programmedMessage); err != nil {
		return false, err
	}
	return true, nil
}

func (r *GatewayReconciler) failCloudflaredCompile(
	ctx context.Context,
	key types.NamespacedName,
	compiled *ir.Gateway,
	tunnel *v1alpha1.CloudflareTunnel,
	gateway *gatewayv1.Gateway,
	routes []gatewayv1.HTTPRoute,
	policies []gatewayv1.BackendTLSPolicy,
	statuses *gatewayapi.Statuses,
	compileErr error,
) error {
	if demoteErr := r.demoteTunnelConfigApplied(ctx, compiled, tunnel, r.gatewayNow(), "ConfigurationError", compileErr.Error()); demoteErr != nil {
		return fmt.Errorf("%w (recording ConfigApplied=False also failed: %v)", compileErr, demoteErr)
	}
	return r.handleGatewayCompileFailure(ctx, key, gateway, routes, policies, statuses, compileErr.Error(), compileErr.Error(), compileErr)
}

// publishBoundedSecurityBlocks pushes a bounded xDS snapshot and remote
// cloudflared config containing active security blocks (for example revocation
// tombstones or grant denials) before compile rejection so LKG preservation
// never leaves a revoked domain open. It checkpoints Desired/listeners when a
// remote write proceeds, preserves applied tunnel.Status.Hostnames until both
// Envoy and every active cloudflared Pod acknowledge the new configuration,
// and leaves tunnel.Status unchanged across deferred remote writes
// (AccountUnavailable, DriftHold, ObserveOnly).
func (r *GatewayReconciler) publishBoundedSecurityBlocks(
	ctx context.Context,
	key types.NamespacedName,
	snapshotBuilder func(*ir.Gateway, *v1alpha1.GatewayClassConfig) (*cachev3.Snapshot, error),
	cfg *v1alpha1.GatewayClassConfig,
	compiled *ir.Gateway,
	tunnel *v1alpha1.CloudflareTunnel,
	account *v1alpha1.CloudflareAccount,
	compileErr error,
) (bool, error) {
	bounded := buildBoundedSecurityPublishGateway(compiled, tunnel)
	boundedSnapshot, err := snapshotBuilder(bounded, cfg)
	if err != nil {
		return false, err
	}
	boundedVersion, err := translator.SnapshotVersion(boundedSnapshot)
	if err != nil {
		return false, fmt.Errorf("read bounded security snapshot version for %s: %w", key, err)
	}
	if err := r.Snapshots.SetSnapshot(ctx, key.String(), boundedSnapshot); err != nil {
		return false, fmt.Errorf("publish bounded security snapshot for %s: %w", key, err)
	}
	result, err := r.reconcileCloudflaredConfiguration(ctx, bounded, tunnel, account)
	if err != nil {
		var cfgErr *cloudflaredConfigCompileError
		if errors.As(err, &cfgErr) {
			return false, nil
		}
		return false, err
	}
	if result.accountUnready || result.held || result.pending != "" || result.version == 0 {
		return false, nil
	}
	config := tunnel.Status.ConfigVersion
	if result.version > 0 {
		config.Desired = result.version
		config.DesiredHash = result.hash
	}
	if result.appliedAt != nil {
		config.AppliedAt = result.appliedAt
	}
	config.Remote = result.remoteVersion
	config.CreatedAt = result.remoteCreatedAt
	converged, _, _, err := r.cloudflareConverged(ctx, bounded, tunnel, strconv.FormatInt(result.version, 10), boundedVersion)
	if err != nil {
		if demoteErr := r.demoteTunnelConfigApplied(ctx, bounded, tunnel, r.gatewayNow(), "GateError", "Cloudflare programming gate observation failed; see controller logs"); demoteErr != nil {
			return false, fmt.Errorf("%w (recording ConfigApplied=False also failed: %v)", err, demoteErr)
		}
		return false, err
	}
	hostnames := tunnel.Status.Hostnames
	if converged {
		config.Applied = result.version
		hostnames = desiredTunnelHostnames(bounded, result.version)
	}
	if err := r.demoteTunnelConfigApplied(ctx, bounded, tunnel, r.gatewayNow(), "ConfigurationError", compileErr.Error()); err != nil {
		return false, err
	}
	if err := r.patchTunnelGatewayData(ctx, bounded, tunnel, config, hostnames, desiredTunnelListeners(bounded)); err != nil {
		return false, err
	}
	return true, nil
}

func (r *GatewayReconciler) handleSnapshotBuildFailure(
	ctx context.Context,
	key types.NamespacedName,
	gateway *gatewayv1.Gateway,
	routes []gatewayv1.HTTPRoute,
	policies []gatewayv1.BackendTLSPolicy,
	statuses *gatewayapi.Statuses,
	buildErr error,
) error {
	return r.handleGatewayCompileFailure(
		ctx, key, gateway, routes, policies, statuses,
		"Gateway configuration could not be compiled",
		"Listener configuration could not be compiled",
		buildErr,
	)
}

func (r *GatewayReconciler) handleGatewayCompileFailure(
	ctx context.Context,
	key types.NamespacedName,
	gateway *gatewayv1.Gateway,
	routes []gatewayv1.HTTPRoute,
	policies []gatewayv1.BackendTLSPolicy,
	statuses *gatewayapi.Statuses,
	gatewayMessage string,
	listenerMessage string,
	buildErr error,
) error {
	statuses.Gateway.Addresses = nil
	now := metav1.Now()
	if r.Now != nil {
		now = metav1.NewTime(r.Now())
	}
	meta.SetStatusCondition(&statuses.Gateway.Conditions, metav1.Condition{
		Type:               string(gatewayv1.GatewayConditionProgrammed),
		Status:             metav1.ConditionFalse,
		ObservedGeneration: gateway.Generation,
		Reason:             string(gatewayv1.GatewayReasonInvalid),
		Message:            gatewayMessage,
		LastTransitionTime: now,
	})
	for index := range statuses.Gateway.Listeners {
		meta.SetStatusCondition(&statuses.Gateway.Listeners[index].Conditions, metav1.Condition{
			Type:               string(gatewayv1.ListenerConditionProgrammed),
			Status:             metav1.ConditionFalse,
			ObservedGeneration: gateway.Generation,
			Reason:             string(gatewayv1.ListenerReasonInvalid),
			Message:            listenerMessage,
			LastTransitionTime: now,
		})
	}
	if stale, err := r.patchGatewayStatusChecked(ctx, gateway, statuses.Gateway); err != nil {
		return errors.Join(buildErr, err)
	} else if stale {
		return nil
	}
	if err := r.patchHTTPRouteStatuses(ctx, routes, statuses.HTTPRoutes, key); err != nil {
		return errors.Join(buildErr, err)
	}
	if err := r.patchBackendTLSPolicyStatuses(ctx, policies, statuses.BackendTLSPolicies, key); err != nil {
		return errors.Join(buildErr, err)
	}
	return buildErr
}

// reportDataplaneRejection records a Kubernetes admission rejection of a
// Gateway-owned dataplane object mutation: the Gateway and every listener
// report Programmed=False with reason Invalid, and a Warning event names the
// rejected object kind, namespace/name, and the canonical API reason
// (Invalid, Forbidden, or BadRequest) captured when the rejection was
// classified. The raw API error payload is never copied into status or
// events. The event is emitted only when the persisted Programmed condition
// changes, so identical retries do not re-emit and keep their
// LastTransitionTime. The original rejection is always returned for retry; a
// status persistence failure is joined onto it.
func (r *GatewayReconciler) reportDataplaneRejection(
	ctx context.Context,
	gateway *gatewayv1.Gateway,
	statuses *gatewayapi.Statuses,
	object client.Object,
	rejection error,
) error {
	kind := fmt.Sprintf("%T", object)
	if gvk, err := apiutil.GVKForObject(object, r.Scheme); err == nil {
		kind = gvk.Kind
	}
	var marked *dataplaneRejectionError
	if !errors.As(rejection, &marked) {
		// Unreachable: callers only invoke this path when isDataplaneRejection
		// reports the marker. Never fall back to ReasonForError, which would
		// copy the raw payload reason into status and events.
		return rejection
	}
	message := fmt.Sprintf(
		"Kubernetes rejected the dataplane %s %s/%s: %s",
		kind,
		object.GetNamespace(),
		object.GetName(),
		marked.reason,
	)

	before := meta.FindStatusCondition(statuses.Gateway.Conditions, string(gatewayv1.GatewayConditionProgrammed))
	if before != nil {
		before = before.DeepCopy()
	}

	now := metav1.Now()
	if r.Now != nil {
		now = metav1.NewTime(r.Now())
	}
	meta.SetStatusCondition(&statuses.Gateway.Conditions, metav1.Condition{
		Type:               string(gatewayv1.GatewayConditionProgrammed),
		Status:             metav1.ConditionFalse,
		ObservedGeneration: gateway.Generation,
		Reason:             string(gatewayv1.GatewayReasonInvalid),
		Message:            message,
		LastTransitionTime: now,
	})
	for index := range statuses.Gateway.Listeners {
		meta.SetStatusCondition(&statuses.Gateway.Listeners[index].Conditions, metav1.Condition{
			Type:               string(gatewayv1.ListenerConditionProgrammed),
			Status:             metav1.ConditionFalse,
			ObservedGeneration: gateway.Generation,
			Reason:             string(gatewayv1.ListenerReasonInvalid),
			Message:            message,
			LastTransitionTime: now,
		})
	}

	if stale, err := r.patchGatewayStatusChecked(ctx, gateway, statuses.Gateway); err != nil {
		return errors.Join(rejection, err)
	} else if stale {
		return nil
	}

	after := meta.FindStatusCondition(statuses.Gateway.Conditions, string(gatewayv1.GatewayConditionProgrammed))
	changed := before == nil || after == nil ||
		before.Status != after.Status || before.Reason != after.Reason || before.Message != after.Message
	if changed && r.Recorder != nil {
		r.Recorder.Eventf(gateway, nil, corev1.EventTypeWarning, observability.EventReasonDataplaneApplyRejected, "ReconcileGateway", "%s", message)
	}
	return rejection
}

func (r *GatewayReconciler) setProgrammedStatus(status *gatewayv1.GatewayStatus, gateway *gatewayv1.Gateway, key, version string, acked, deploymentReady, addressReady bool, addressMessage string) bool {
	conditionStatus := metav1.ConditionTrue
	reason := string(gatewayv1.GatewayReasonProgrammed)
	message := "Gateway configuration is published, acknowledged, available, and addressable"
	pending := false

	accepted := meta.FindStatusCondition(status.Conditions, string(gatewayv1.GatewayConditionAccepted))
	switch {
	case accepted != nil && accepted.Status == metav1.ConditionFalse:
		conditionStatus = metav1.ConditionFalse
		reason = string(gatewayv1.GatewayReasonInvalid)
		message = "Gateway configuration is invalid"
	case !addressReady:
		conditionStatus = metav1.ConditionFalse
		reason = string(gatewayv1.GatewayReasonAddressNotAssigned)
		message = addressMessage
		pending = true
	case !deploymentReady:
		conditionStatus = metav1.ConditionFalse
		reason = string(gatewayv1.GatewayReasonPending)
		message = "Waiting for the dataplane Deployment to become available"
		pending = true
	case !acked:
		conditionStatus = metav1.ConditionFalse
		reason = string(gatewayv1.GatewayReasonPending)
		message = "Waiting for Envoy to acknowledge xDS snapshot " + version
		if nackVersion, detail, ok := r.Snapshots.LastNACK(key); ok && (nackVersion == "" || nackVersion == version) {
			message = "Envoy rejected xDS snapshot " + version + ": " + detail
		}
		pending = true
	}

	now := metav1.Now()
	if r.Now != nil {
		now = metav1.NewTime(r.Now())
	}

	meta.SetStatusCondition(&status.Conditions, metav1.Condition{
		Type:               string(gatewayv1.GatewayConditionProgrammed),
		Status:             conditionStatus,
		ObservedGeneration: gateway.Generation,
		Reason:             reason,
		Message:            message,
		LastTransitionTime: now,
	})
	for index := range status.Listeners {
		listener := &status.Listeners[index]
		listenerAccepted := meta.FindStatusCondition(listener.Conditions, string(gatewayv1.ListenerConditionAccepted))
		listenerStatus := conditionStatus
		listenerReason := reason
		listenerMessage := message
		switch {
		case listenerAccepted != nil && listenerAccepted.Status == metav1.ConditionFalse:
			listenerStatus = metav1.ConditionFalse
			listenerReason = string(gatewayv1.ListenerReasonInvalid)
			listenerMessage = "Listener configuration is invalid"
		case conditionStatus == metav1.ConditionTrue:
			listenerReason = string(gatewayv1.ListenerReasonProgrammed)
		case reason != string(gatewayv1.GatewayReasonInvalid):
			listenerReason = string(gatewayv1.ListenerReasonPending)
		}
		meta.SetStatusCondition(&listener.Conditions, metav1.Condition{
			Type:               string(gatewayv1.ListenerConditionProgrammed),
			Status:             listenerStatus,
			ObservedGeneration: gateway.Generation,
			Reason:             listenerReason,
			Message:            listenerMessage,
			LastTransitionTime: now,
		})
	}
	return pending
}

// compileGatewayWithGuards compiles gateway inputs through Stage 1 translation
// and applies all post-translation controller guards, including Stage 2
// blocked-path mirroring across sibling VirtualHosts.
func (r *GatewayReconciler) compileGatewayWithGuards(
	ctx context.Context,
	gateway *gatewayv1.Gateway,
	tunnel *v1alpha1.CloudflareTunnel,
	account *v1alpha1.CloudflareAccount,
	inputs *gatewayapi.Inputs,
	block *tunnelProgrammingBlock,
) (*ir.Gateway, gatewayapi.Statuses, privatePrerequisiteResult, error) {
	// A blocked tunnel is never written on this Gateway's behalf: latch
	// release/prune persists into tunnel status and nothing is published.
	if block == nil {
		if err := r.applyAUDRevocationLatches(ctx, gateway, tunnel, inputs); err != nil {
			return nil, gatewayapi.Statuses{}, privatePrerequisiteResult{}, err
		}
	}

	compiled, statuses := gatewayapi.Translate(*inputs)
	if compiled == nil {
		return nil, gatewayapi.Statuses{}, privatePrerequisiteResult{}, errors.New("gateway API translator returned a nil Gateway")
	}
	if block != nil {
		// A blocked tunnel never yields Cloudflare programming state, even
		// when its status still names this Gateway as a verified owner.
		compiled.Cloudflare = nil
	}
	retainAccessRevocationDomains(compiled, tunnel, inputs.AccessApplications)
	if block == nil {
		if err := r.pruneEndedAUDRevocationLatches(ctx, gateway, compiled, tunnel); err != nil {
			return nil, gatewayapi.Statuses{}, privatePrerequisiteResult{}, err
		}
	}
	compiled, _, err := accessBlockFirstGateway(compiled, tunnel)
	if err != nil {
		return nil, gatewayapi.Statuses{}, privatePrerequisiteResult{}, fmt.Errorf("prepare Access block-first transition: %w", err)
	}
	privateState := privatePrerequisiteResult{}
	if !compiled.ConformanceMode && block == nil {
		privateState, err = r.reconcilePrivatePrerequisites(ctx, compiled, tunnel, account, privateInputsView(
			inputs.Namespaces, inputs.VirtualNetworks, inputs.NetworkRoutes, inputs.HostnameRoutes, inputs.AccessApplications,
		))
		if err != nil {
			return nil, gatewayapi.Statuses{}, privatePrerequisiteResult{}, fmt.Errorf("reconcile private listener prerequisites: %w", err)
		}
	}
	blockDomainsForTeardown(compiled)
	gatewayapi.InjectBlockedPathGuards(compiled)
	r.prepareGatewayStatus(&statuses.Gateway, gateway)
	return compiled, statuses, privateState, nil
}

func (r *GatewayReconciler) prepareGatewayStatus(status *gatewayv1.GatewayStatus, gateway *gatewayv1.Gateway) {
	now := metav1.Now()
	if r.Now != nil {
		now = metav1.NewTime(r.Now())
	}
	status.Conditions = prepareConditions(
		status.Conditions,
		gateway.Generation,
		now,
		map[string]struct{}{
			string(gatewayv1.GatewayConditionAccepted):   {},
			string(gatewayv1.GatewayConditionProgrammed): {},
		},
		string(gatewayv1.GatewayConditionProgrammed),
		string(gatewayv1.GatewayReasonPending),
		"Reconciling Gateway configuration",
	)
	for index := range status.Listeners {
		listener := &status.Listeners[index]
		listener.Conditions = prepareConditions(
			listener.Conditions,
			gateway.Generation,
			now,
			map[string]struct{}{
				string(gatewayv1.ListenerConditionAccepted):     {},
				string(gatewayv1.ListenerConditionResolvedRefs): {},
				string(gatewayv1.ListenerConditionConflicted):   {},
				string(gatewayv1.ListenerConditionProgrammed):   {},
			},
			string(gatewayv1.ListenerConditionProgrammed),
			string(gatewayv1.ListenerReasonPending),
			"Reconciling listener configuration",
		)
	}
}

func prepareConditions(
	conditions []metav1.Condition,
	generation int64,
	now metav1.Time,
	owned map[string]struct{},
	programmedType, pendingReason, pendingMessage string,
) []metav1.Condition {
	result := make([]metav1.Condition, len(conditions))
	copy(result, conditions)
	programmedFound := false
	for index := range result {
		condition := &result[index]
		if _, ok := owned[condition.Type]; !ok {
			continue
		}
		if condition.Type == programmedType {
			programmedFound = true
			if condition.ObservedGeneration != generation && condition.Status == metav1.ConditionTrue {
				condition.Status = metav1.ConditionUnknown
				condition.Reason = pendingReason
				condition.Message = pendingMessage
				condition.LastTransitionTime = now
			}
		}
		condition.ObservedGeneration = generation
	}
	if !programmedFound {
		result = append(result, metav1.Condition{
			Type:               programmedType,
			Status:             metav1.ConditionUnknown,
			ObservedGeneration: generation,
			Reason:             pendingReason,
			Message:            pendingMessage,
			LastTransitionTime: now,
		})
	}
	return result
}

// patchGatewayAdmissionStatus strips programming fields from a copy of desired
// and binds the patch to evaluated's UID and Generation so an admission-only
// update never republishes stale Programmed, listener Programmed, or Addresses,
// and aborts early (returning stale=true) if the Gateway changed revision
// mid-reconcile.
func (r *GatewayReconciler) patchGatewayAdmissionStatus(ctx context.Context, evaluated *gatewayv1.Gateway, desired gatewayv1.GatewayStatus) (bool, error) {
	if evaluated == nil {
		return true, nil
	}
	admission := *desired.DeepCopy()
	admission.Addresses = nil
	meta.RemoveStatusCondition(&admission.Conditions, string(gatewayv1.GatewayConditionProgrammed))
	for index := range admission.Listeners {
		meta.RemoveStatusCondition(&admission.Listeners[index].Conditions, string(gatewayv1.ListenerConditionProgrammed))
	}
	return r.patchGatewayStatusForRevision(ctx, client.ObjectKeyFromObject(evaluated), evaluated.UID, evaluated.Generation, admission)
}

func (r *GatewayReconciler) patchGatewayStatusChecked(ctx context.Context, evaluated *gatewayv1.Gateway, desired gatewayv1.GatewayStatus) (bool, error) {
	if evaluated == nil {
		return true, nil
	}
	return r.patchGatewayStatusForRevision(ctx, client.ObjectKeyFromObject(evaluated), evaluated.UID, evaluated.Generation, desired)
}

func (r *GatewayReconciler) patchGatewayStatus(ctx context.Context, key types.NamespacedName, desired gatewayv1.GatewayStatus) error {
	_, err := r.patchGatewayStatusForRevision(ctx, key, "", 0, desired)
	return err
}

func (r *GatewayReconciler) patchGatewayStatusForRevision(ctx context.Context, key types.NamespacedName, expectedUID types.UID, expectedGeneration int64, desired gatewayv1.GatewayStatus) (bool, error) {
	deleted := false
	stale := false
	var patched gatewayv1.GatewayStatus
	now := metav1.Now()
	if r.Now != nil {
		now = metav1.NewTime(r.Now())
	}
	admissionOnly := meta.FindStatusCondition(desired.Conditions, string(gatewayv1.GatewayConditionProgrammed)) == nil
	err := retry.RetryOnConflict(retry.DefaultRetry, func() error {
		var current gatewayv1.Gateway
		if err := r.directReader().Get(ctx, key, &current); err != nil {
			if apierrors.IsNotFound(err) {
				deleted = true
				return nil
			}
			return err
		}
		if (expectedUID != "" && current.UID != expectedUID) || (expectedGeneration > 0 && current.Generation != expectedGeneration) {
			stale = true
			return nil
		}

		ownedGatewayConditions := map[string]struct{}{
			string(gatewayv1.GatewayConditionAccepted):   {},
			string(gatewayv1.GatewayConditionProgrammed): {},
		}
		if admissionOnly {
			delete(ownedGatewayConditions, string(gatewayv1.GatewayConditionProgrammed))
		}
		merged := desired
		if admissionOnly {
			merged.Addresses = slices.Clone(current.Status.Addresses)
		}
		merged.Conditions = make([]metav1.Condition, 0, len(current.Status.Conditions)+len(desired.Conditions))
		for _, condition := range desired.Conditions {
			if _, owned := ownedGatewayConditions[condition.Type]; owned {
				merged.Conditions = append(merged.Conditions, condition)
			}
		}
		if admissionOnly {
			if prev := meta.FindStatusCondition(current.Status.Conditions, string(gatewayv1.GatewayConditionProgrammed)); prev != nil {
				merged.Conditions = append(merged.Conditions, *prev.DeepCopy())
			}
			merged.Conditions = prepareConditions(
				merged.Conditions,
				current.Generation,
				now,
				map[string]struct{}{string(gatewayv1.GatewayConditionProgrammed): {}},
				string(gatewayv1.GatewayConditionProgrammed),
				string(gatewayv1.GatewayReasonPending),
				"Reconciling Gateway configuration",
			)
		}
		for _, condition := range current.Status.Conditions {
			if _, owned := ownedGatewayConditions[condition.Type]; owned {
				continue
			}
			if admissionOnly && condition.Type == string(gatewayv1.GatewayConditionProgrammed) {
				continue
			}
			merged.Conditions = append(merged.Conditions, condition)
		}
		if desired.Listeners != nil {
			ownedListenerConditions := map[string]struct{}{
				string(gatewayv1.ListenerConditionAccepted):     {},
				string(gatewayv1.ListenerConditionResolvedRefs): {},
				string(gatewayv1.ListenerConditionConflicted):   {},
				string(gatewayv1.ListenerConditionProgrammed):   {},
			}
			if admissionOnly {
				delete(ownedListenerConditions, string(gatewayv1.ListenerConditionProgrammed))
			}
			merged.Listeners = make([]gatewayv1.ListenerStatus, len(desired.Listeners))
			for i := range desired.Listeners {
				merged.Listeners[i] = desired.Listeners[i]
				var currentListener *gatewayv1.ListenerStatus
				for j := range current.Status.Listeners {
					if current.Status.Listeners[j].Name == merged.Listeners[i].Name {
						currentListener = &current.Status.Listeners[j]
						break
					}
				}
				merged.Listeners[i].Conditions = make([]metav1.Condition, 0, len(desired.Listeners[i].Conditions))
				for _, condition := range desired.Listeners[i].Conditions {
					if _, owned := ownedListenerConditions[condition.Type]; owned {
						merged.Listeners[i].Conditions = append(merged.Listeners[i].Conditions, condition)
					}
				}
				if currentListener != nil {
					if admissionOnly {
						if prev := meta.FindStatusCondition(currentListener.Conditions, string(gatewayv1.ListenerConditionProgrammed)); prev != nil {
							merged.Listeners[i].Conditions = append(merged.Listeners[i].Conditions, *prev.DeepCopy())
						}
					}
					for _, condition := range currentListener.Conditions {
						if _, owned := ownedListenerConditions[condition.Type]; owned {
							continue
						}
						if admissionOnly && condition.Type == string(gatewayv1.ListenerConditionProgrammed) {
							continue
						}
						merged.Listeners[i].Conditions = append(merged.Listeners[i].Conditions, condition)
					}
				}
				if admissionOnly {
					merged.Listeners[i].Conditions = prepareConditions(
						merged.Listeners[i].Conditions,
						current.Generation,
						now,
						map[string]struct{}{string(gatewayv1.ListenerConditionProgrammed): {}},
						string(gatewayv1.ListenerConditionProgrammed),
						string(gatewayv1.ListenerReasonPending),
						"Reconciling listener configuration",
					)
				}
			}
		}
		patched = merged
		if reflect.DeepEqual(current.Status, merged) {
			return nil
		}
		before := current.DeepCopy()
		current.Status = merged
		if err := r.Status().Patch(ctx, &current, client.MergeFromWithOptions(before, client.MergeFromWithOptimisticLock{})); err != nil {
			if apierrors.IsNotFound(err) {
				deleted = true
				return nil
			}
			return fmt.Errorf("patch Gateway %s status: %w", key, err)
		}
		return nil
	})
	if err != nil {
		return false, err
	}
	if deleted {
		observability.Default.DeleteGateway(key.String())
		return true, nil
	}
	if stale {
		return true, nil
	}
	condition := meta.FindStatusCondition(patched.Conditions, string(gatewayv1.GatewayConditionProgrammed))
	observability.Default.SetGatewayProgrammed(key.String(), condition != nil && condition.Status == metav1.ConditionTrue)
	return false, nil
}

func (r *GatewayReconciler) patchHTTPRouteStatuses(
	ctx context.Context,
	routes []gatewayv1.HTTPRoute,
	desired map[types.NamespacedName]gatewayv1.HTTPRouteStatus,
	gatewayKey types.NamespacedName,
) error {
	for index := range routes {
		route := &routes[index]
		key := client.ObjectKeyFromObject(route)
		desiredStatus, hasDesired := desired[key]
		if !hasDesired && !hasControllerParentForGateway(route.Status.Parents, route.Namespace, gatewayKey) {
			continue
		}
		if err := retry.RetryOnConflict(retry.DefaultRetry, func() error {
			var current gatewayv1.HTTPRoute
			if err := r.Get(ctx, key, &current); err != nil {
				return client.IgnoreNotFound(err)
			}
			parents := make([]gatewayv1.RouteParentStatus, 0, len(current.Status.Parents)+len(desiredStatus.Parents))
			for _, parent := range current.Status.Parents {
				if parent.ControllerName != gatewayapi.ControllerName || !parentRefTargetsGateway(parent.ParentRef, route.Namespace, gatewayKey) {
					parents = append(parents, parent)
				}
			}
			for _, parent := range desiredStatus.Parents {
				if parent.ControllerName == gatewayapi.ControllerName && parentRefTargetsGateway(parent.ParentRef, route.Namespace, gatewayKey) {
					parents = append(parents, parent)
				}
			}
			if reflect.DeepEqual(current.Status.Parents, parents) {
				return nil
			}
			before := current.DeepCopy()
			current.Status.Parents = parents
			if err := r.Status().Patch(ctx, &current, client.MergeFromWithOptions(before, client.MergeFromWithOptimisticLock{})); err != nil {
				if apierrors.IsNotFound(err) {
					return nil
				}
				return fmt.Errorf("patch HTTPRoute %s status: %w", key, err)
			}
			return nil
		}); err != nil {
			return err
		}
	}
	return nil
}

func (r *GatewayReconciler) patchBackendTLSPolicyStatuses(
	ctx context.Context,
	policies []gatewayv1.BackendTLSPolicy,
	desired map[types.NamespacedName]gatewayv1.PolicyStatus,
	gatewayKey types.NamespacedName,
) error {
	for index := range policies {
		policy := &policies[index]
		key := client.ObjectKeyFromObject(policy)
		desiredStatus, hasDesired := desired[key]
		if !hasDesired && !hasControllerAncestorForGateway(policy.Status.Ancestors, policy.Namespace, gatewayKey) {
			continue
		}
		if err := retry.RetryOnConflict(retry.DefaultRetry, func() error {
			var current gatewayv1.BackendTLSPolicy
			if err := r.Get(ctx, key, &current); err != nil {
				return client.IgnoreNotFound(err)
			}
			ancestors := make([]gatewayv1.PolicyAncestorStatus, 0, len(current.Status.Ancestors)+len(desiredStatus.Ancestors))
			for _, ancestor := range current.Status.Ancestors {
				if ancestor.ControllerName != gatewayapi.ControllerName || !parentRefTargetsGateway(ancestor.AncestorRef, policy.Namespace, gatewayKey) {
					ancestors = append(ancestors, ancestor)
				}
			}
			for _, ancestor := range desiredStatus.Ancestors {
				if ancestor.ControllerName == gatewayapi.ControllerName && parentRefTargetsGateway(ancestor.AncestorRef, policy.Namespace, gatewayKey) {
					ancestors = append(ancestors, ancestor)
				}
			}
			if reflect.DeepEqual(current.Status.Ancestors, ancestors) {
				return nil
			}
			before := current.DeepCopy()
			current.Status.Ancestors = ancestors
			if err := r.Status().Patch(ctx, &current, client.MergeFromWithOptions(before, client.MergeFromWithOptimisticLock{})); err != nil {
				if apierrors.IsNotFound(err) {
					return nil
				}
				return fmt.Errorf("patch BackendTLSPolicy %s status: %w", key, err)
			}
			return nil
		}); err != nil {
			return err
		}
	}
	return nil
}

// dataplaneRejectionError marks a Kubernetes admission rejection (Invalid,
// Forbidden, or BadRequest) raised by a mutation of a Gateway-owned dataplane
// object. Only mutation callsites wrap errors: observation failures such as a
// Forbidden GET stay unmarked and retry-only. reason is the canonical
// metav1.StatusReason selected by exact apierrors predicates at wrap time, so
// status and event output never copies the raw payload reason. Unwrap
// preserves the original API error so apierrors predicates keep working.
type dataplaneRejectionError struct {
	err    error
	reason metav1.StatusReason
}

func (e *dataplaneRejectionError) Error() string { return e.err.Error() }
func (e *dataplaneRejectionError) Unwrap() error { return e.err }

// rejectDataplaneMutation wraps err in a dataplaneRejectionError when it is a
// Kubernetes admission rejection; every other error passes through unchanged.
func rejectDataplaneMutation(err error) error {
	if err == nil {
		return nil
	}
	var reason metav1.StatusReason
	switch {
	case apierrors.IsInvalid(err):
		reason = metav1.StatusReasonInvalid
	case apierrors.IsForbidden(err):
		reason = metav1.StatusReasonForbidden
	case apierrors.IsBadRequest(err):
		reason = metav1.StatusReasonBadRequest
	default:
		return err
	}
	return &dataplaneRejectionError{err: err, reason: reason}
}

// isDataplaneRejection reports whether err carries the dataplane rejection
// marker.
func isDataplaneRejection(err error) bool {
	var rejection *dataplaneRejectionError
	return errors.As(err, &rejection)
}

func reconcileGatewayOwnedObject(
	ctx context.Context,
	kube client.Client,
	scheme *runtime.Scheme,
	gateway *gatewayv1.Gateway,
	desired client.Object,
) error {
	if gateway.UID == "" {
		return fmt.Errorf("gateway %s/%s has no UID", gateway.Namespace, gateway.Name)
	}
	if err := controllerutil.SetControllerReference(gateway, desired, scheme); err != nil {
		return fmt.Errorf("set Gateway owner on %T: %w", desired, err)
	}
	expectedOwner := metav1.GetControllerOf(desired)
	if expectedOwner == nil {
		return fmt.Errorf("resolve expected Gateway controller reference for %T", desired)
	}

	gvk, err := apiutil.GVKForObject(desired, scheme)
	if err != nil {
		return fmt.Errorf("resolve GVK for %T: %w", desired, err)
	}
	currentRuntime, err := scheme.New(gvk)
	if err != nil {
		return fmt.Errorf("create current %s object: %w", gvk, err)
	}
	current, ok := currentRuntime.(client.Object)
	if !ok {
		return fmt.Errorf("current %s object does not implement client.Object", gvk)
	}

	key := client.ObjectKeyFromObject(desired)
	err = kube.Get(ctx, key, current)
	if apierrors.IsNotFound(err) {
		// Create (not Apply) keeps AlreadyExists collision detection, so a
		// concurrently created foreign object is never adopted. Create a copy so
		// the server response does not leak defaults and status into desired.
		created := desired.DeepCopyObject().(client.Object)
		if err := kube.Create(ctx, created, client.FieldOwner(gatewayFieldManager)); err == nil {
			// Migrate the Create-time Update managedFields entry to Apply now so
			// the next reconcile can prune fields. Best-effort: a failure is
			// retried by the next reconcile. Returning here keeps the first
			// reconcile free of an Apply that would race the status writes other
			// controllers make on a fresh object.
			if err := migrateGatewayCreateOwnership(ctx, kube, created); err != nil {
				// Expected when another writer changes the fresh object first; the
				// next reconcile migrates before it applies, so this is not an error.
				ctrl.LoggerFrom(ctx).V(1).Info("Deferred field ownership migration on created object", "object", client.ObjectKeyFromObject(created), "reason", err.Error())
			}
			return nil
		} else if !apierrors.IsAlreadyExists(err) {
			return rejectDataplaneMutation(err)
		} else if err := kube.Get(ctx, key, current); err != nil {
			return fmt.Errorf("read %T after create collision: %w", desired, err)
		}
	} else if err != nil {
		return err
	}

	if controller := metav1.GetControllerOf(current); !sameControllerIdentity(controller, expectedOwner) {
		return fmt.Errorf(
			"%T %s/%s is not controlled by expected Gateway %s/%s UID %q",
			desired,
			key.Namespace,
			key.Name,
			gateway.Namespace,
			gateway.Name,
			gateway.UID,
		)
	}

	if err := migrateGatewayCreateOwnership(ctx, kube, current); err != nil {
		return err
	}

	if currentService, ok := current.(*corev1.Service); ok {
		desiredService, desiredOK := desired.(*corev1.Service)
		if !desiredOK {
			return fmt.Errorf("desired %s object is not a Service", gvk)
		}
		changed, err := replaceGatewayServicePorts(ctx, kube, currentService, desiredService)
		if err != nil {
			return err
		}
		if changed {
			if err := kube.Get(ctx, key, current); err != nil {
				return fmt.Errorf("re-read Service %s after replacing listener ports: %w", key, err)
			}
			if controller := metav1.GetControllerOf(current); !sameControllerIdentity(controller, expectedOwner) {
				return fmt.Errorf(
					"service %s is no longer controlled by expected Gateway %s/%s UID %q",
					key,
					gateway.Namespace,
					gateway.Name,
					gateway.UID,
				)
			}
		}
	}

	resourceVersion := current.GetResourceVersion()
	if resourceVersion == "" {
		return fmt.Errorf("%T %s/%s has no resourceVersion", desired, key.Namespace, key.Name)
	}
	desired.SetResourceVersion(resourceVersion)
	return rejectDataplaneMutation(applyObject(ctx, kube, scheme, desired, client.FieldOwner(gatewayFieldManager), client.ForceOwnership))
}

// migrateGatewayCreateOwnership leaves gatewayFieldManager with a single
// Apply managedFields entry on the main resource, so later server-side applies
// can remove every field the controller no longer desires.
//
// Create records an Update entry for gatewayFieldManager. When no Apply entry
// exists yet, that Update entry becomes the Apply entry. Controllers before
// v0.3.0 applied without this migration, so objects they created carry both
// entries; the Update entry keeps owning every Create-time field, and the API
// server retains fields it owns even after the Apply entry drops them. Such
// Update entries are folded into the Apply entry (field set union) and
// removed, so the next apply prunes what neither the current configuration
// nor any other manager owns.
//
// The patch rewrites only gatewayFieldManager entries and carries the
// resourceVersion it was computed from, so a concurrent write fails it with a
// Conflict instead of being dropped. The object is then re-read, and the patch
// is retried a small bounded number of times. Every re-read and the patch
// response must keep the verified UID and controller, since mutating
// admission may change the object the patch saves. A Conflict left after the
// retries is returned as a plain error, never as a dataplane rejection.
func migrateGatewayCreateOwnership(ctx context.Context, kube client.Client, object client.Object) error {
	key := client.ObjectKeyFromObject(object)
	verifiedUID := object.GetUID()
	verifiedController := metav1.GetControllerOf(object)
	checkIdentity := func() error {
		if object.GetUID() != verifiedUID || !reflect.DeepEqual(metav1.GetControllerOf(object), verifiedController) {
			return fmt.Errorf("%T %s changed identity or controller during field ownership migration", object, key)
		}
		return nil
	}
	const attempts = 3
	var lastErr error
	for attempt := range attempts {
		managedFields, err := gatewayOwnershipMigration(object.GetManagedFields())
		if err != nil {
			return fmt.Errorf("compute %T %s field ownership migration: %w", object, key, err)
		}
		if managedFields == nil {
			return nil
		}
		patch, err := json.Marshal(map[string]any{"metadata": map[string]any{
			"resourceVersion": object.GetResourceVersion(),
			"managedFields":   managedFields,
		}})
		if err != nil {
			return fmt.Errorf("compute %T %s field ownership migration: %w", object, key, err)
		}
		// The patch response replaces object, so the caller continues with one
		// consistent version and never reuses a pre-patch resourceVersion.
		lastErr = kube.Patch(ctx, object, client.RawPatch(types.MergePatchType, patch))
		if lastErr == nil {
			return checkIdentity()
		}
		if !apierrors.IsConflict(lastErr) || attempt == attempts-1 {
			break
		}
		if err := kube.Get(ctx, key, object); err != nil {
			return fmt.Errorf("re-read %T %s for field ownership migration: %w", object, key, err)
		}
		if err := checkIdentity(); err != nil {
			return err
		}
	}
	return fmt.Errorf("migrate %T %s field ownership to server-side apply: %w", object, key, rejectDataplaneMutation(lastErr))
}

// gatewayOwnershipMigration returns the managedFields list with
// gatewayFieldManager left with one Apply entry on the main resource, or nil
// when it has no Update entry there. Update entries recorded for another API
// version are left alone: their field paths are not comparable with the Apply
// entry's.
func gatewayOwnershipMigration(entries []metav1.ManagedFieldsEntry) ([]metav1.ManagedFieldsEntry, error) {
	target := -1
	var updates []int
	for i, entry := range entries {
		if entry.Manager != gatewayFieldManager || entry.Subresource != "" {
			continue
		}
		switch entry.Operation {
		case metav1.ManagedFieldsOperationApply:
			target = i
		case metav1.ManagedFieldsOperationUpdate:
			updates = append(updates, i)
		}
	}
	promote := target < 0
	if promote {
		if len(updates) == 0 {
			return nil, nil
		}
		target, updates = updates[0], updates[1:]
	}
	updates = slices.DeleteFunc(updates, func(i int) bool { return entries[i].APIVersion != entries[target].APIVersion })
	if !promote && len(updates) == 0 {
		return nil, nil
	}

	migrated := slices.Clone(entries)
	migrated[target].Operation = metav1.ManagedFieldsOperationApply
	if len(updates) == 0 {
		return migrated, nil
	}
	merged, err := managedFieldSet(entries[target])
	if err != nil {
		return nil, err
	}
	for _, i := range updates {
		owned, err := managedFieldSet(entries[i])
		if err != nil {
			return nil, err
		}
		merged = merged.Union(owned)
	}
	raw, err := merged.ToJSON()
	if err != nil {
		return nil, fmt.Errorf("encode merged %s field set: %w", gatewayFieldManager, err)
	}
	migrated[target].FieldsV1 = metav1.NewFieldsV1(string(raw))
	// Delete from the highest index down so earlier deletions do not shift the
	// indices of later ones.
	for _, i := range slices.Backward(updates) {
		migrated = slices.Delete(migrated, i, i+1)
	}
	return migrated, nil
}

// managedFieldSet decodes the FieldsV1 set a managedFields entry owns.
func managedFieldSet(entry metav1.ManagedFieldsEntry) (*fieldpath.Set, error) {
	set := &fieldpath.Set{}
	if err := set.FromJSON(entry.FieldsV1.GetRawReader()); err != nil {
		return nil, fmt.Errorf("decode %s %s managedFields entry: %w", entry.Manager, entry.Operation, err)
	}
	return set, nil
}

func replaceGatewayServicePorts(
	ctx context.Context,
	kube client.Client,
	current *corev1.Service,
	desired *corev1.Service,
) (bool, error) {
	ports := append([]corev1.ServicePort(nil), desired.Spec.Ports...)
	if desired.Spec.Type != corev1.ServiceTypeClusterIP {
		for index := range ports {
			if ports[index].NodePort != 0 {
				continue
			}
			for _, existing := range current.Spec.Ports {
				if existing.Port == ports[index].Port && existing.Protocol == ports[index].Protocol {
					ports[index].NodePort = existing.NodePort
					break
				}
			}
		}
	}

	needsPatch := current.Spec.Type != desired.Spec.Type || !reflect.DeepEqual(current.Spec.Ports, ports)
	switch desired.Spec.Type {
	case corev1.ServiceTypeClusterIP:
		if !reflect.DeepEqual(current.Spec.Selector, desired.Spec.Selector) ||
			current.Spec.AllocateLoadBalancerNodePorts != nil ||
			current.Spec.HealthCheckNodePort != 0 ||
			current.Spec.ExternalTrafficPolicy != "" {
			needsPatch = true
		}
	case corev1.ServiceTypeNodePort:
		if current.Spec.AllocateLoadBalancerNodePorts != nil || current.Spec.HealthCheckNodePort != 0 {
			needsPatch = true
		}
	}
	if !needsPatch {
		return false, nil
	}

	before := current.DeepCopy()
	current.Spec.Type = desired.Spec.Type
	current.Spec.Ports = ports
	current.Spec.Selector = desired.Spec.Selector
	if desired.Spec.Type != corev1.ServiceTypeLoadBalancer {
		// Clear LoadBalancer/NodePort-only fields in the same optimistic-lock
		// patch so the subsequent server-side apply for ClusterIP or NodePort
		// is never rejected by Service API validation.
		current.Spec.AllocateLoadBalancerNodePorts = nil
		current.Spec.HealthCheckNodePort = 0
	}
	if desired.Spec.Type == corev1.ServiceTypeClusterIP {
		current.Spec.ExternalTrafficPolicy = ""
	}
	if err := kube.Patch(ctx, current, client.MergeFromWithOptions(before, client.MergeFromWithOptimisticLock{})); err != nil {
		return false, fmt.Errorf("replace Service %s listener ports: %w", client.ObjectKeyFromObject(current), rejectDataplaneMutation(err))
	}
	return true, nil
}

func sameControllerIdentity(actual, expected *metav1.OwnerReference) bool {
	return actual != nil &&
		expected != nil &&
		actual.APIVersion == expected.APIVersion &&
		actual.Kind == expected.Kind &&
		actual.Name == expected.Name &&
		actual.UID != "" &&
		expected.UID != "" &&
		actual.UID == expected.UID &&
		actual.Controller != nil &&
		*actual.Controller
}

func applyObject(ctx context.Context, kube client.Client, scheme *runtime.Scheme, object client.Object, options ...client.ApplyOption) error {
	raw, err := runtime.DefaultUnstructuredConverter.ToUnstructured(object)
	if err != nil {
		return fmt.Errorf("convert %T for server-side apply: %w", object, err)
	}
	apply := &unstructured.Unstructured{Object: raw}
	gvk, err := apiutil.GVKForObject(object, scheme)
	if err != nil {
		return fmt.Errorf("resolve GVK for %T: %w", object, err)
	}
	apply.SetGroupVersionKind(gvk)
	return kube.Apply(ctx, client.ApplyConfigurationFromUnstructured(apply), options...)
}

// SetupWithManager registers the Gateway API and Cloudflare-mode cache watches.
func (r *GatewayReconciler) SetupWithManager(mgr ctrl.Manager) error {
	if r.OperatorNamespace == "" {
		r.OperatorNamespace = dataplane.DefaultOperatorNamespace
	}
	if r.Recorder == nil {
		r.Recorder = mgr.GetEventRecorder("flareway-gateway")
	}
	if r.APIReader == nil {
		r.APIReader = mgr.GetAPIReader()
	}
	if err := mgr.GetFieldIndexer().IndexField(context.Background(), &gatewayv1.HTTPRoute{}, httpRouteParentGatewayIndex, func(object client.Object) []string {
		return httpRouteParentGatewayKeys(object.(*gatewayv1.HTTPRoute))
	}); err != nil {
		return fmt.Errorf("index HTTPRoute parent Gateways: %w", err)
	}
	if err := mgr.GetFieldIndexer().IndexField(context.Background(), &gatewayv1.HTTPRoute{}, httpRouteBackendServiceIndex, func(object client.Object) []string {
		return httpRouteBackendServiceKeys(object.(*gatewayv1.HTTPRoute))
	}); err != nil {
		return fmt.Errorf("index HTTPRoute backend Services: %w", err)
	}
	if err := mgr.GetFieldIndexer().IndexField(context.Background(), &gatewayv1.Gateway{}, gatewayListenerSecretIndex, func(object client.Object) []string {
		return gatewayListenerSecretKeys(object.(*gatewayv1.Gateway))
	}); err != nil {
		return fmt.Errorf("index Gateway listener Secrets: %w", err)
	}
	if err := ensureGatewayClassIndexes(context.Background(), mgr); err != nil {
		return err
	}

	if err := mgr.GetFieldIndexer().IndexField(context.Background(), &gatewayv1.BackendTLSPolicy{}, backendTLSPolicyTargetServiceIndex, func(object client.Object) []string {
		return backendTLSPolicyTargetServiceKeys(object.(*gatewayv1.BackendTLSPolicy))
	}); err != nil {
		return fmt.Errorf("index BackendTLSPolicy target Services: %w", err)
	}
	if err := mgr.GetFieldIndexer().IndexField(context.Background(), &gatewayv1.BackendTLSPolicy{}, backendTLSPolicyCAConfigMapIndex, func(object client.Object) []string {
		return backendTLSPolicyCAConfigMapKeys(object.(*gatewayv1.BackendTLSPolicy))
	}); err != nil {
		return fmt.Errorf("index BackendTLSPolicy CA ConfigMaps: %w", err)
	}
	if err := mgr.GetFieldIndexer().IndexField(context.Background(), &v1alpha1.AccessApplication{}, accessApplicationTargetGatewayIndex, func(object client.Object) []string {
		return accessApplicationTargetKeys(object.(*v1alpha1.AccessApplication), "Gateway")
	}); err != nil {
		return fmt.Errorf("index AccessApplication target Gateways: %w", err)
	}
	if err := mgr.GetFieldIndexer().IndexField(context.Background(), &v1alpha1.AccessApplication{}, accessApplicationTargetHTTPRouteIndex, func(object client.Object) []string {
		return accessApplicationTargetKeys(object.(*v1alpha1.AccessApplication), "HTTPRoute")
	}); err != nil {
		return fmt.Errorf("index AccessApplication target HTTPRoutes: %w", err)
	}

	blder := ctrl.NewControllerManagedBy(mgr).
		For(&gatewayv1.Gateway{}, builder.WithPredicates(desiredStateChangedPredicate)).
		Owns(&appsv1.Deployment{}).
		Owns(&corev1.Service{}).
		Owns(&corev1.ConfigMap{}).
		Owns(&corev1.Secret{}).
		Owns(&policyv1.PodDisruptionBudget{}).
		Owns(&networkingv1.NetworkPolicy{}).
		Watches(&gatewayv1.HTTPRoute{}, handler.EnqueueRequestsFromMapFunc(r.mapHTTPRouteToGateways)).
		Watches(&gatewayv1.ReferenceGrant{}, handler.EnqueueRequestsFromMapFunc(r.mapReferenceGrantToGateways)).
		Watches(&corev1.Service{}, handler.EnqueueRequestsFromMapFunc(r.mapServiceToGateways)).
		Watches(&gatewayv1.BackendTLSPolicy{}, handler.EnqueueRequestsFromMapFunc(r.mapBackendTLSPolicyToGateways)).
		Watches(&corev1.ConfigMap{}, handler.EnqueueRequestsFromMapFunc(r.mapBackendTLSConfigMapToGateways)).
		Watches(&discoveryv1.EndpointSlice{}, handler.EnqueueRequestsFromMapFunc(r.mapEndpointSliceToGateways)).
		Watches(&corev1.Namespace{}, handler.EnqueueRequestsFromMapFunc(r.mapNamespaceToGateways), builder.WithPredicates(namespaceLabelsChangedPredicate)).
		Watches(&corev1.Secret{}, r.secretEventHandler()).
		Watches(&gatewayv1.GatewayClass{}, handler.EnqueueRequestsFromMapFunc(r.mapGatewayClassToGateways)).
		Watches(&v1alpha1.GatewayClassConfig{}, handler.EnqueueRequestsFromMapFunc(r.mapGatewayClassConfigToGateways)).
		Watches(&v1alpha1.CloudflareTunnel{}, handler.EnqueueRequestsFromMapFunc(r.mapTunnelToGateways)).
		Watches(&v1alpha1.CloudflareAccount{}, handler.EnqueueRequestsFromMapFunc(r.mapAccountToGateways)).
		Watches(&v1alpha1.NetworkRoute{}, handler.EnqueueRequestsFromMapFunc(r.mapPrivateRouteToGateways)).
		Watches(&v1alpha1.HostnameRoute{}, handler.EnqueueRequestsFromMapFunc(r.mapPrivateRouteToGateways)).
		Watches(&v1alpha1.VirtualNetwork{}, handler.EnqueueRequestsFromMapFunc(r.mapVirtualNetworkToGateways)).
		Watches(&v1alpha1.DeviceSettings{}, handler.EnqueueRequestsFromMapFunc(r.mapDeviceSettingsToGateways)).
		Watches(&v1alpha1.AccessApplication{}, handler.EnqueueRequestsFromMapFunc(r.mapAccessApplicationToGateways)).
		Watches(&corev1.Pod{}, handler.EnqueueRequestsFromMapFunc(r.mapPodToGateway)).
		WithOptions(controller.Options{
			MaxConcurrentReconciles: 1,
			RateLimiter: workqueue.NewTypedMaxOfRateLimiter(
				workqueue.NewTypedItemExponentialFailureRateLimiter[reconcile.Request](500*time.Millisecond, 1000*time.Second),
				&workqueue.TypedBucketRateLimiter[reconcile.Request]{Limiter: rate.NewLimiter(rate.Limit(10), 100)},
			),
		})
	if r.SweepEvents != nil {
		// The sweep latch is the source of truth; this channel is only a fast
		// wakeup so a drifted object reconciles before its TTL expires (C10).
		// Events carry the drifted CloudflareTunnel, so they map through the
		// same tunnel→Gateway lookup as the regular Tunnel watch.
		blder = blder.WatchesRawSource(source.Channel(r.SweepEvents, handler.EnqueueRequestsFromMapFunc(r.mapTunnelToGateways)))
	}
	if r.XDSEvents != nil {
		// Events carry PartialObjectMetadata addressed to the Gateway
		// namespace/name so stream disconnects trigger prompt Programmed
		// re-evaluation without scanning every Gateway.
		blder = blder.WatchesRawSource(source.Channel(r.XDSEvents, handler.EnqueueRequestsFromMapFunc(func(_ context.Context, object client.Object) []reconcile.Request {
			if object == nil || object.GetNamespace() == "" || object.GetName() == "" {
				return nil
			}
			return []reconcile.Request{{NamespacedName: client.ObjectKeyFromObject(object)}}
		})))
	}
	return blder.Complete(observedReconciler("gateway", r))
}

func (r *GatewayReconciler) mapHTTPRouteToGateways(_ context.Context, object client.Object) []reconcile.Request {
	route, ok := object.(*gatewayv1.HTTPRoute)
	if !ok {
		return nil
	}
	return requestsFromKeys(httpRouteParentGatewayKeys(route))
}

func (r *GatewayReconciler) mapNamespaceToGateways(ctx context.Context, _ client.Object) []reconcile.Request {
	var classes gatewayv1.GatewayClassList
	if err := r.List(ctx, &classes); err != nil {
		ctrl.LoggerFrom(ctx).Error(err, "Unable to list GatewayClasses for Namespace change")
		return nil
	}
	managedClasses := make(map[gatewayv1.ObjectName]struct{})
	for index := range classes.Items {
		if classes.Items[index].Spec.ControllerName == gatewayapi.ControllerName {
			managedClasses[gatewayv1.ObjectName(classes.Items[index].Name)] = struct{}{}
		}
	}
	var gateways gatewayv1.GatewayList
	if err := r.List(ctx, &gateways); err != nil {
		ctrl.LoggerFrom(ctx).Error(err, "Unable to list Gateways for Namespace change")
		return nil
	}
	selected := make([]gatewayv1.Gateway, 0)
	for index := range gateways.Items {
		gateway := &gateways.Items[index]
		if _, managed := managedClasses[gateway.Spec.GatewayClassName]; managed {
			selected = append(selected, *gateway)
		}
	}
	return requestsFromGateways(selected)
}

func (r *GatewayReconciler) mapServiceToGateways(ctx context.Context, object client.Object) []reconcile.Request {
	return r.requestsForBackendService(ctx, client.ObjectKeyFromObject(object).String())
}

func (r *GatewayReconciler) mapEndpointSliceToGateways(ctx context.Context, object client.Object) []reconcile.Request {
	slice, ok := object.(*discoveryv1.EndpointSlice)
	if !ok {
		return nil
	}
	serviceName := slice.Labels[discoveryv1.LabelServiceName]
	if serviceName == "" {
		return nil
	}
	return r.requestsForBackendService(ctx, slice.Namespace+"/"+serviceName)
}

func (r *GatewayReconciler) requestsForBackendService(ctx context.Context, serviceKey string) []reconcile.Request {
	var routes gatewayv1.HTTPRouteList
	if err := r.List(ctx, &routes, client.MatchingFields{httpRouteBackendServiceIndex: serviceKey}); err != nil {
		ctrl.LoggerFrom(ctx).Error(err, "Unable to list HTTPRoutes for backend Service", "service", serviceKey)
		return nil
	}
	keys := make([]string, 0)
	for index := range routes.Items {
		keys = append(keys, httpRouteParentGatewayKeys(&routes.Items[index])...)
	}
	return requestsFromKeys(keys)
}

func (r *GatewayReconciler) secretEventHandler() handler.EventHandler {
	enqueue := func(ctx context.Context, object client.Object, queue workqueue.TypedRateLimitingInterface[reconcile.Request]) {
		for _, request := range r.mapSecretToGateways(ctx, object) {
			queue.Add(request)
		}
	}
	return handler.Funcs{
		CreateFunc: func(ctx context.Context, event event.CreateEvent, queue workqueue.TypedRateLimitingInterface[reconcile.Request]) {
			enqueue(ctx, event.Object, queue)
		},
		UpdateFunc: func(ctx context.Context, event event.UpdateEvent, queue workqueue.TypedRateLimitingInterface[reconcile.Request]) {
			oldSecret, oldOK := event.ObjectOld.(*corev1.Secret)
			newSecret, newOK := event.ObjectNew.(*corev1.Secret)
			if oldOK && newOK && audSecretRevoked(oldSecret, newSecret) {
				if err := r.latchAUDRevocation(ctx, oldSecret); err != nil {
					ctrl.LoggerFrom(ctx).Error(err, "Unable to persist AUD revocation latch", "secret", client.ObjectKeyFromObject(oldSecret))
				}
			}
			enqueue(ctx, event.ObjectOld, queue)
			enqueue(ctx, event.ObjectNew, queue)
		},
		DeleteFunc: func(ctx context.Context, event event.DeleteEvent, queue workqueue.TypedRateLimitingInterface[reconcile.Request]) {
			if secret, ok := event.Object.(*corev1.Secret); ok {
				if string(secret.Data[accessApplicationAUDReadyKey]) == "true" {
					if err := r.latchAUDRevocation(ctx, secret); err != nil {
						ctrl.LoggerFrom(ctx).Error(err, "Unable to persist AUD revocation latch", "secret", client.ObjectKeyFromObject(secret))
					}
				}
			}
			enqueue(ctx, event.Object, queue)
		},
		GenericFunc: func(ctx context.Context, event event.GenericEvent, queue workqueue.TypedRateLimitingInterface[reconcile.Request]) {
			enqueue(ctx, event.Object, queue)
		},
	}
}

func audSecretRevoked(oldSecret, newSecret *corev1.Secret) bool {
	if audRevocationKey(oldSecret) == "" {
		return false
	}
	if audRevocationKey(oldSecret) != audRevocationKey(newSecret) {
		return true
	}
	return string(oldSecret.Data["ready"]) == "true" &&
		(string(newSecret.Data["ready"]) != "true" ||
			string(oldSecret.Data[v1alpha1.AccessApplicationAUDSecretKey]) != string(newSecret.Data[v1alpha1.AccessApplicationAUDSecretKey]) ||
			string(oldSecret.Data[v1alpha1.AccessApplicationIDSecretKey]) != string(newSecret.Data[v1alpha1.AccessApplicationIDSecretKey]))
}

func audRevocationKey(secret *corev1.Secret) string {
	if secret == nil {
		return ""
	}
	application := string(secret.Data[v1alpha1.AccessApplicationNamespacedNameSecretKey])
	applicationUID := string(secret.Data[v1alpha1.AccessApplicationUIDSecretKey])
	gateway := string(secret.Data[v1alpha1.AccessApplicationGatewayNamespacedNameSecretKey])
	gatewayUID := string(secret.Data[v1alpha1.AccessApplicationGatewayUIDSecretKey])
	applicationID := string(secret.Data[v1alpha1.AccessApplicationIDSecretKey])
	if application == "" || applicationUID == "" || gateway == "" || gatewayUID == "" || applicationID == "" {
		return ""
	}
	return gateway + "\x00" + gatewayUID + "\x00" + application + "\x00" + applicationUID
}

// latchAUDRevocation persists a revocation latch on the CloudflareTunnel bound
// to the Secret's Gateway. The latch survives process restarts so a revoked
// AUD can never be re-admitted after a controller bounce (G3).
func (r *GatewayReconciler) latchAUDRevocation(ctx context.Context, secret *corev1.Secret) error {
	gateway, application, trusted := liveAUDSecretBinding(ctx, r.Client, r.operatorNamespace(), secret)
	if !trusted {
		return nil
	}
	tunnel, err := r.gatewayTunnel(ctx, gateway)
	if err != nil {
		return err
	}
	if tunnel == nil {
		// Without a Tunnel no dataplane can admit the revoked AUD; there is
		// nothing to latch.
		return nil
	}
	applicationKey := client.ObjectKeyFromObject(application).String()
	return r.updateAUDRevocationsWithGuard(ctx, tunnel, gateway, func(current *v1alpha1.CloudflareTunnel) {
		baselineVersion := current.Status.ConfigVersion.Applied
		hasForwarding := false
		for _, host := range current.Status.Hostnames {
			if host.AccessApplication == applicationKey && host.Guard == v1alpha1.HostnameGuardForwarding {
				hasForwarding = true
				break
			}
		}
		if !hasForwarding && baselineVersion > 0 {
			baselineVersion--
		}
		privateOnly := audApplicationPrivateOnly(current, applicationKey)
		current.Status.AUDRevocationSequence++
		token := current.Status.AUDRevocationSequence
		for index := range current.Status.AUDRevocations {
			entry := &current.Status.AUDRevocations[index]
			if entry.Application != applicationKey {
				continue
			}
			entry.ApplicationUID = application.UID
			entry.Token = token
			entry.LatchedAt = metav1.NewTime(r.gatewayNow())
			entry.BaselineVersion = baselineVersion
			entry.PrivateOnly = privateOnly
			return
		}
		current.Status.AUDRevocations = append(current.Status.AUDRevocations, v1alpha1.CloudflareAUDRevocationLatch{
			Application:     applicationKey,
			ApplicationUID:  application.UID,
			Token:           token,
			LatchedAt:       metav1.NewTime(r.gatewayNow()),
			BaselineVersion: baselineVersion,
			PrivateOnly:     privateOnly,
		})
	})
}

func audApplicationPrivateOnly(tunnel *v1alpha1.CloudflareTunnel, applicationKey string) bool {
	if tunnel == nil {
		return false
	}
	found := false
	for _, hostname := range tunnel.Status.Hostnames {
		if hostname.AccessApplication != applicationKey {
			continue
		}
		found = true
		if protectionDomainExposure(tunnel, hostname.ProtectionDomain) != v1alpha1.ExposurePrivate {
			return false
		}
	}
	return found
}

// gatewayTunnel resolves the CloudflareTunnel bound to gateway, returning nil
// when the referenced Tunnel does not exist.
func (r *GatewayReconciler) gatewayTunnel(ctx context.Context, gateway *gatewayv1.Gateway) (*v1alpha1.CloudflareTunnel, error) {
	name, _, supported := referencedTunnelName(gateway)
	if !supported {
		return nil, nil
	}
	if name == "" {
		name = gateway.Name
	}
	var tunnel v1alpha1.CloudflareTunnel
	if err := r.Get(ctx, types.NamespacedName{Namespace: gateway.Namespace, Name: name}, &tunnel); err != nil {
		if apierrors.IsNotFound(err) {
			return nil, nil
		}
		return nil, fmt.Errorf("get CloudflareTunnel for Gateway %s: %w", client.ObjectKeyFromObject(gateway), err)
	}
	return &tunnel, nil
}

// updateAUDRevocations applies mutate to the persisted AUD revocation latches
// of one CloudflareTunnel via Gateway-owned SSA, enforcing ownership and mode
// guards and retrying on resourceVersion conflicts so a latch is never silently
// lost (G3).
func (r *GatewayReconciler) updateAUDRevocations(ctx context.Context, key types.NamespacedName, mutate func(*v1alpha1.CloudflareTunnel)) error {
	return r.updateAUDRevocationsChecked(ctx, key, nil, nil, nil, mutate)
}

func (r *GatewayReconciler) updateAUDRevocationsWithGuard(
	ctx context.Context,
	observed *v1alpha1.CloudflareTunnel,
	gateway *gatewayv1.Gateway,
	mutate func(*v1alpha1.CloudflareTunnel),
) error {
	if observed == nil {
		return nil
	}
	return r.updateAUDRevocationsChecked(ctx, client.ObjectKeyFromObject(observed), observed, gateway, nil, mutate)
}

func (r *GatewayReconciler) updateAUDRevocationsChecked(
	ctx context.Context,
	key types.NamespacedName,
	observed *v1alpha1.CloudflareTunnel,
	gateway *gatewayv1.Gateway,
	extraValidate func(*v1alpha1.CloudflareTunnel) error,
	mutate func(*v1alpha1.CloudflareTunnel),
) error {
	reader := r.directReader()
	const maxLegacyCleanupPasses = 4
	return retry.RetryOnConflict(retry.DefaultBackoff, func() error {
		for range maxLegacyCleanupPasses {
			var live v1alpha1.CloudflareTunnel
			if err := reader.Get(ctx, key, &live); err != nil {
				if apierrors.IsNotFound(err) && observed != nil {
					return nil
				}
				return err
			}
			if observed != nil && live.UID != observed.UID {
				return nil
			}
			if !tunnelAllowsGatewayAUDRevocations(&live, gateway) {
				return nil
			}
			if extraValidate != nil {
				if err := extraValidate(&live); err != nil {
					return err
				}
			}
			desired := live.DeepCopy()
			mutate(desired)
			if reflect.DeepEqual(live.Status.AUDRevocations, desired.Status.AUDRevocations) &&
				live.Status.AUDRevocationSequence == desired.Status.AUDRevocationSequence {
				return nil
			}
			patched, err := r.dropForeignOwnedAUDRevocations(ctx, &live, desired.Status.AUDRevocations)
			if err != nil {
				return err
			}
			if patched {
				// Re-read and re-validate ownership, UID, and desired state after
				// legacy JSONPatch cleanup before issuing SSA Apply.
				continue
			}
			apply, err := audRevocationsApplyDocument(&live, desired.Status.AUDRevocations, desired.Status.AUDRevocationSequence)
			if err != nil {
				return err
			}
			return r.Status().Apply(ctx, client.ApplyConfigurationFromUnstructured(apply), client.FieldOwner(gatewayAUDRevocationFieldManager), client.ForceOwnership)
		}
		return apierrors.NewConflict(v1alpha1.GroupVersion.WithResource("cloudflaretunnels").GroupResource(), key.Name, errors.New("concurrent foreign AUD revocation updates persisted across legacy cleanup passes"))
	})
}

var errAUDRevocationGuardAborted = errors.New("AUD revocation guard declined write")

func tunnelAllowsGatewayAUDRevocations(live *v1alpha1.CloudflareTunnel, gateway *gatewayv1.Gateway) bool {
	if live == nil ||
		tunnelConfigurationMode(live) != v1alpha1.CloudflareTunnelConfigurationModeGateway ||
		live.Spec.ManagementPolicy == v1alpha1.ManagementPolicyObserveOnly ||
		!live.Status.OwnershipVerified ||
		live.Status.GatewayRef == nil || live.Status.GatewayRef.Name == "" ||
		live.Status.GatewayUID == "" {
		return false
	}
	if gateway != nil {
		if gateway.UID == "" ||
			live.Status.GatewayRef.Name != gateway.Name ||
			live.Status.GatewayUID != gateway.UID {
			return false
		}
	}
	return true
}

// dropForeignOwnedAUDRevocations removes entries slated for deletion that carry
// a non-gatewayAUDRevocationFieldManager owner in managedFields (for example
// legacy Status().Update writes), because SSA cannot delete list items still
// claimed by another manager.
func (r *GatewayReconciler) dropForeignOwnedAUDRevocations(
	ctx context.Context,
	live *v1alpha1.CloudflareTunnel,
	desired []v1alpha1.CloudflareAUDRevocationLatch,
) (bool, error) {
	if len(live.ManagedFields) == 0 || len(live.Status.AUDRevocations) == 0 {
		return false, nil
	}
	kept := make(map[string]struct{}, len(desired))
	for _, item := range desired {
		kept[item.Application] = struct{}{}
	}
	foreign := foreignOwnedAUDRevocationApps(live)
	ops := make([]map[string]any, 0)
	for i := len(live.Status.AUDRevocations) - 1; i >= 0; i-- {
		app := live.Status.AUDRevocations[i].Application
		if _, keep := kept[app]; keep {
			continue
		}
		if _, hasForeign := foreign[app]; !hasForeign {
			continue
		}
		if len(ops) == 0 {
			ops = append(ops,
				map[string]any{"op": "test", "path": "/metadata/uid", "value": string(live.UID)},
				map[string]any{"op": "test", "path": "/metadata/resourceVersion", "value": live.ResourceVersion},
			)
		}
		ops = append(ops,
			map[string]any{"op": "test", "path": fmt.Sprintf("/status/audRevocations/%d/application", i), "value": app},
			map[string]any{"op": "remove", "path": fmt.Sprintf("/status/audRevocations/%d", i)},
		)
	}
	if len(ops) == 0 {
		return false, nil
	}
	patch, err := json.Marshal(ops)
	if err != nil {
		return false, fmt.Errorf("marshal foreign AUD revocation cleanup patch: %w", err)
	}
	if err := r.Status().Patch(ctx, live, client.RawPatch(types.JSONPatchType, patch)); err != nil {
		return false, err
	}
	return true, nil
}

func foreignOwnedAUDRevocationApps(live *v1alpha1.CloudflareTunnel) map[string]struct{} {
	foreign := make(map[string]struct{})
	const prefix = `k:{"application":"`
	for _, entry := range live.ManagedFields {
		if entry.Manager == gatewayAUDRevocationFieldManager || entry.FieldsV1 == nil {
			continue
		}
		var fields map[string]any
		if err := json.Unmarshal(entry.FieldsV1.GetRawBytes(), &fields); err != nil {
			continue
		}
		status, _ := fields["f:status"].(map[string]any)
		revs, _ := status["f:audRevocations"].(map[string]any)
		for key := range revs {
			if !strings.HasPrefix(key, prefix) {
				continue
			}
			rest := key[len(prefix):]
			if end := strings.IndexByte(rest, '"'); end >= 0 {
				foreign[rest[:end]] = struct{}{}
			}
		}
	}
	return foreign
}

func audRevocationsApplyDocument(
	live *v1alpha1.CloudflareTunnel,
	revocations []v1alpha1.CloudflareAUDRevocationLatch,
	sequence int64,
) (*unstructured.Unstructured, error) {
	items := make([]any, 0, len(revocations))
	for i := range revocations {
		entry, err := runtime.DefaultUnstructuredConverter.ToUnstructured(&revocations[i])
		if err != nil {
			return nil, fmt.Errorf("convert CloudflareAUDRevocationLatch %s: %w", revocations[i].Application, err)
		}
		items = append(items, entry)
	}
	statusMap := map[string]any{
		"audRevocations": items,
	}
	if sequence > 0 {
		statusMap["audRevocationSequence"] = sequence
	}
	apply := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": v1alpha1.GroupVersion.String(),
		"kind":       "CloudflareTunnel",
		"metadata": map[string]any{
			"name":      live.Name,
			"namespace": live.Namespace,
		},
		"status": statusMap,
	}}
	apply.SetResourceVersion(live.ResourceVersion)
	return apply, nil
}

func liveAUDSecretBinding(
	ctx context.Context,
	reader client.Reader,
	operatorNamespace string,
	secret *corev1.Secret,
) (*gatewayv1.Gateway, *v1alpha1.AccessApplication, bool) {
	if reader == nil || secret == nil || secret.Namespace != operatorNamespace {
		return nil, nil, false
	}
	gatewayNamespace, gatewayName, found := strings.Cut(
		string(secret.Data[v1alpha1.AccessApplicationGatewayNamespacedNameSecretKey]), "/",
	)
	if !found || gatewayNamespace == "" || gatewayName == "" {
		return nil, nil, false
	}
	gatewayKey := types.NamespacedName{Namespace: gatewayNamespace, Name: gatewayName}
	var gateway gatewayv1.Gateway
	if err := reader.Get(ctx, gatewayKey, &gateway); err != nil {
		return nil, nil, false
	}
	applicationNamespace, applicationName, found := strings.Cut(
		string(secret.Data[v1alpha1.AccessApplicationNamespacedNameSecretKey]), "/",
	)
	if !found || applicationNamespace == "" || applicationName == "" {
		return nil, nil, false
	}
	applicationKey := types.NamespacedName{Namespace: applicationNamespace, Name: applicationName}
	var application v1alpha1.AccessApplication
	if err := reader.Get(ctx, applicationKey, &application); err != nil {
		return nil, nil, false
	}
	if client.ObjectKeyFromObject(secret) != accessAUDSecretKey(operatorNamespace, &application, gatewayKey) ||
		!audSecretIdentityMatches(secret, &application, &gateway) {
		return nil, nil, false
	}
	return &gateway, &application, true
}

// enforceAUDRevocationLatches applies persisted AUD revocation latches to
// inputs in memory and returns the sets of latched application keys that have
// converged (toRelease) or whose applications were removed/recreated (toPrune).
// It performs zero Kubernetes writes so callers outside GatewayReconciler
// (such as AccessApplicationReconciler) stay read-only on CloudflareTunnel.
func enforceAUDRevocationLatches(
	tunnel *v1alpha1.CloudflareTunnel,
	inputs *gatewayapi.Inputs,
) (toRelease, toPrune map[string]int64) {
	if tunnel == nil || inputs == nil {
		return nil, nil
	}
	// Latches recorded after this snapshot was read carry a token above the
	// ceiling and are never released or pruned by this pass.
	ceiling := tunnel.Status.AUDRevocationSequence

	latchesByApp := make(map[string]v1alpha1.CloudflareAUDRevocationLatch, len(tunnel.Status.AUDRevocations))
	for _, latch := range tunnel.Status.AUDRevocations {
		latchesByApp[latch.Application] = latch
	}

	active := make(map[string]struct{}, len(inputs.AccessApplications))
	activeUIDs := make(map[string]types.UID, len(inputs.AccessApplications))
	toRelease = make(map[string]int64)
	for index := range inputs.AccessApplications {
		application := &inputs.AccessApplications[index]
		appKey := client.ObjectKeyFromObject(application).String()
		active[appKey] = struct{}{}
		activeUIDs[appKey] = application.UID
		latch, latched := latchesByApp[appKey]
		if !latched || latch.ApplicationUID != application.UID {
			continue
		}
		if audRevocationApplied(tunnel, appKey, latch) {
			toRelease[appKey] = latch.Token
			continue
		}
		namespacedName := types.NamespacedName{Namespace: application.Namespace, Name: application.Name}
		handoff := inputs.AUDSecrets[namespacedName]
		handoff.Ready = false
		inputs.AUDSecrets[namespacedName] = handoff
	}

	toPrune = make(map[string]int64)
	for _, latch := range tunnel.Status.AUDRevocations {
		if latch.Token > ceiling {
			continue
		}
		if _, isActive := active[latch.Application]; !isActive {
			toPrune[latch.Application] = latch.Token
			continue
		}
		// A latch bound to a previous incarnation of an active application can
		// never converge or release; prune it so latches cannot accumulate.
		if activeUIDs[latch.Application] != latch.ApplicationUID {
			toPrune[latch.Application] = latch.Token
		}
	}
	return toRelease, toPrune
}

// applyAUDRevocationLatches enforces persisted AUD revocation latches on the
// translated inputs, then releases latches whose blocked state converged and
// prunes latches for applications no longer bound to this Gateway.
func (r *GatewayReconciler) applyAUDRevocationLatches(
	ctx context.Context,
	gateway *gatewayv1.Gateway,
	tunnel *v1alpha1.CloudflareTunnel,
	inputs *gatewayapi.Inputs,
) error {
	if gateway == nil || tunnel == nil || inputs == nil {
		return nil
	}
	toRelease, toPrune := enforceAUDRevocationLatches(tunnel, inputs)
	if len(toRelease) == 0 && len(toPrune) == 0 {
		return nil
	}
	remaining, mutated, err := r.removeAUDRevocationTokens(ctx, tunnel, gateway, toRelease, toPrune, false)
	if err != nil {
		return err
	}
	if !mutated {
		return nil
	}
	// If live convergence checks withheld release (for example Desired advanced
	// past Applied) or a newer latch replaced the token concurrently, keep
	// in-memory handoffs fail-closed for every active latch remaining on live.
	remainingByApp := make(map[string]v1alpha1.CloudflareAUDRevocationLatch, len(remaining))
	for _, latch := range remaining {
		remainingByApp[latch.Application] = latch
	}
	for index := range inputs.AccessApplications {
		application := &inputs.AccessApplications[index]
		appKey := client.ObjectKeyFromObject(application).String()
		latch, latched := remainingByApp[appKey]
		if !latched || latch.ApplicationUID != application.UID {
			continue
		}
		namespacedName := types.NamespacedName{Namespace: application.Namespace, Name: application.Name}
		handoff := inputs.AUDSecrets[namespacedName]
		handoff.Ready = false
		inputs.AUDSecrets[namespacedName] = handoff
	}
	return nil
}

func endedLatchConverged(tunnel *v1alpha1.CloudflareTunnel, latch v1alpha1.CloudflareAUDRevocationLatch) bool {
	if tunnel == nil ||
		tunnel.Status.ConfigVersion.Applied <= 0 ||
		tunnel.Status.ConfigVersion.Desired != tunnel.Status.ConfigVersion.Applied {
		return false
	}
	for _, status := range tunnel.Status.Hostnames {
		if status.AccessApplication == latch.Application {
			return false
		}
	}
	if tunnel.Status.ConfigVersion.Applied > latch.BaselineVersion {
		return true
	}
	return latch.PrivateOnly &&
		tunnel.Status.ConfigVersion.Applied >= latch.BaselineVersion &&
		conditionTrueForGeneration(tunnel.Status.Conditions, v1alpha1.CloudflareTunnelConditionConfigApplied, tunnel.Generation)
}

// pruneEndedAUDRevocationLatches removes latches for live applications whose
// claims on this Gateway have ended (for example when one Gateway is removed
// from a multi-Gateway AccessApplication) once the tunnel has settled at a
// converged version without any remaining hostname entries for that application.
func (r *GatewayReconciler) pruneEndedAUDRevocationLatches(
	ctx context.Context,
	gateway *gatewayv1.Gateway,
	compiled *ir.Gateway,
	tunnel *v1alpha1.CloudflareTunnel,
) error {
	if gateway == nil || compiled == nil || tunnel == nil || len(tunnel.Status.AUDRevocations) == 0 {
		return nil
	}
	claimedApps := make(map[string]struct{}, len(compiled.Domains))
	for _, domain := range compiled.Domains {
		if domain.AccessApplication != "" {
			claimedApps[domain.AccessApplication] = struct{}{}
		}
	}
	ceiling := tunnel.Status.AUDRevocationSequence
	toPrune := make(map[string]int64)
	for _, latch := range tunnel.Status.AUDRevocations {
		if latch.Token > ceiling {
			continue
		}
		if _, claimed := claimedApps[latch.Application]; claimed {
			continue
		}
		if endedLatchConverged(tunnel, latch) {
			toPrune[latch.Application] = latch.Token
		}
	}
	if len(toPrune) == 0 {
		return nil
	}
	_, _, err := r.removeAUDRevocationTokens(ctx, tunnel, gateway, nil, toPrune, true)
	return err
}

func (r *GatewayReconciler) removeAUDRevocationTokens(
	ctx context.Context,
	tunnel *v1alpha1.CloudflareTunnel,
	gateway *gatewayv1.Gateway,
	toRelease, toPrune map[string]int64,
	pruneEnded bool,
) ([]v1alpha1.CloudflareAUDRevocationLatch, bool, error) {
	// CAS on the persisted token AND revalidate convergence against the live
	// tunnel: if a new Desired version rolled out concurrently or a latch was
	// recreated with a newer token, keep the latch intact.
	var remaining []v1alpha1.CloudflareAUDRevocationLatch
	var mutated bool
	err := r.updateAUDRevocationsWithGuard(ctx, tunnel, gateway, func(current *v1alpha1.CloudflareTunnel) {
		filtered := current.Status.AUDRevocations[:0]
		for _, entry := range current.Status.AUDRevocations {
			if token, release := toRelease[entry.Application]; release && entry.Token == token && audRevocationApplied(current, entry.Application, entry) {
				continue
			}
			if token, prune := toPrune[entry.Application]; prune && entry.Token == token && (!pruneEnded || endedLatchConverged(current, entry)) {
				continue
			}
			filtered = append(filtered, entry)
		}
		current.Status.AUDRevocations = filtered
		remaining = append([]v1alpha1.CloudflareAUDRevocationLatch(nil), filtered...)
		mutated = true
	})
	return remaining, mutated, err
}

// clearAUDRevocationsForGateway removes the persisted AUD revocation latches
// of every CloudflareTunnel UID-bound to a deleted Gateway. Tunnels bound to a
// different Gateway or a live Gateway with matching GatewayUID keep their latches.
func (r *GatewayReconciler) clearAUDRevocationsForGateway(ctx context.Context, key types.NamespacedName) error {
	var tunnels v1alpha1.CloudflareTunnelList
	if err := r.List(ctx, &tunnels, client.InNamespace(key.Namespace)); err != nil {
		return fmt.Errorf("list CloudflareTunnels for AUD revocation cleanup: %w", err)
	}
	reader := r.directReader()
	for index := range tunnels.Items {
		tunnel := &tunnels.Items[index]
		if !tunnelAllowsGatewayAUDRevocations(tunnel, nil) ||
			tunnel.Status.GatewayRef.Name != key.Name ||
			len(tunnel.Status.AUDRevocations) == 0 {
			continue
		}
		expectedGatewayUID := tunnel.Status.GatewayUID
		err := r.updateAUDRevocationsChecked(ctx, client.ObjectKeyFromObject(tunnel), tunnel, nil, func(live *v1alpha1.CloudflareTunnel) error {
			if live.Status.GatewayRef == nil ||
				live.Status.GatewayRef.Name != key.Name ||
				live.Status.GatewayUID != expectedGatewayUID {
				return errAUDRevocationGuardAborted
			}
			var liveGW gatewayv1.Gateway
			if getErr := reader.Get(ctx, key, &liveGW); getErr == nil {
				if liveGW.UID == live.Status.GatewayUID && liveGW.DeletionTimestamp.IsZero() {
					return errAUDRevocationGuardAborted
				}
			} else if !apierrors.IsNotFound(getErr) {
				return fmt.Errorf("confirm Gateway %s deletion before AUD revocation cleanup: %w", key, getErr)
			}
			return nil
		}, func(current *v1alpha1.CloudflareTunnel) {
			current.Status.AUDRevocations = nil
		})
		if errors.Is(err, errAUDRevocationGuardAborted) {
			continue
		}
		if err != nil {
			return err
		}
	}
	return nil
}

func audRevocationApplied(tunnel *v1alpha1.CloudflareTunnel, application string, latch v1alpha1.CloudflareAUDRevocationLatch) bool {
	if tunnel == nil ||
		tunnel.Status.ConfigVersion.Applied <= 0 ||
		tunnel.Status.ConfigVersion.Desired != tunnel.Status.ConfigVersion.Applied {
		return false
	}
	found := false
	for _, hostname := range tunnel.Status.Hostnames {
		if hostname.AccessApplication != application {
			continue
		}
		found = true
		if hostname.Guard != v1alpha1.HostnameGuardBlocked ||
			hostname.AppliedVersion != tunnel.Status.ConfigVersion.Applied {
			return false
		}
		isPrivate := latch.PrivateOnly || protectionDomainExposure(tunnel, hostname.ProtectionDomain) == v1alpha1.ExposurePrivate
		if hostname.AppliedVersion < latch.BaselineVersion ||
			(!isPrivate && hostname.AppliedVersion == latch.BaselineVersion) {
			return false
		}
	}
	return found
}

func (r *GatewayReconciler) mapSecretToGateways(ctx context.Context, object client.Object) []reconcile.Request {
	requests := make([]reconcile.Request, 0)
	var gateways gatewayv1.GatewayList
	if err := r.List(ctx, &gateways, client.MatchingFields{gatewayListenerSecretIndex: client.ObjectKeyFromObject(object).String()}); err != nil {
		ctrl.LoggerFrom(ctx).Error(err, "Unable to list Gateways for listener Secret", "secret", client.ObjectKeyFromObject(object))
	} else {
		requests = append(requests, requestsFromGateways(gateways.Items)...)
	}
	secret, isSecret := object.(*corev1.Secret)
	if !isSecret {
		return deduplicateRequests(requests)
	}
	if gateway, _, trusted := liveAUDSecretBinding(ctx, r.Client, r.operatorNamespace(), secret); trusted {
		requests = append(requests, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(gateway)})
	}
	if secret.Namespace == r.operatorNamespace() && secret.Name == pki.CASecretName {
		if r.OnXDSCASecretChange != nil {
			r.OnXDSCASecretChange()
		}
		var allGateways gatewayv1.GatewayList
		if err := r.List(ctx, &allGateways); err != nil {
			ctrl.LoggerFrom(ctx).Error(err, "Unable to list Gateways after xDS CA Secret change", "secret", client.ObjectKeyFromObject(secret))
		} else {
			requests = append(requests, requestsFromGateways(allGateways.Items)...)
		}
	}
	return deduplicateRequests(requests)
}

func (r *GatewayReconciler) mapAccessApplicationToGateways(ctx context.Context, object client.Object) []reconcile.Request {
	application, ok := object.(*v1alpha1.AccessApplication)
	if !ok {
		return nil
	}
	requests := requestsFromKeys(accessApplicationTargetKeys(application, "Gateway"))
	for _, routeKey := range accessApplicationTargetKeys(application, "HTTPRoute") {
		namespace, name, ok := strings.Cut(routeKey, "/")
		if !ok {
			continue
		}
		var route gatewayv1.HTTPRoute
		if err := r.Get(ctx, types.NamespacedName{Namespace: namespace, Name: name}, &route); err != nil {
			if !apierrors.IsNotFound(err) {
				ctrl.LoggerFrom(ctx).Error(err, "Unable to get AccessApplication target HTTPRoute", "route", routeKey)
			}
			continue
		}
		requests = append(requests, requestsFromKeys(httpRouteParentGatewayKeys(&route))...)
	}
	seenTunnels := make(map[string]struct{}, len(application.Status.DataPlanes))
	for _, dp := range application.Status.DataPlanes {
		if dp.Tunnel == "" {
			continue
		}
		if _, seen := seenTunnels[dp.Tunnel]; seen {
			continue
		}
		seenTunnels[dp.Tunnel] = struct{}{}
		requests = append(requests, r.requestsForTunnel(ctx, application.Namespace, dp.Tunnel)...)
	}
	return deduplicateRequests(requests)
}

func (r *GatewayReconciler) mapBackendTLSPolicyToGateways(ctx context.Context, object client.Object) []reconcile.Request {
	policy, ok := object.(*gatewayv1.BackendTLSPolicy)
	if !ok {
		return nil
	}
	requests := make([]reconcile.Request, 0)
	for _, serviceKey := range backendTLSPolicyTargetServiceKeys(policy) {
		requests = append(requests, r.requestsForBackendService(ctx, serviceKey)...)
	}
	return deduplicateRequests(requests)
}

func (r *GatewayReconciler) mapBackendTLSConfigMapToGateways(ctx context.Context, object client.Object) []reconcile.Request {
	var policies gatewayv1.BackendTLSPolicyList
	if err := r.List(ctx, &policies, client.MatchingFields{backendTLSPolicyCAConfigMapIndex: client.ObjectKeyFromObject(object).String()}); err != nil {
		ctrl.LoggerFrom(ctx).Error(err, "Unable to list BackendTLSPolicies for CA ConfigMap", "configMap", client.ObjectKeyFromObject(object))
		return nil
	}
	requests := make([]reconcile.Request, 0)
	for index := range policies.Items {
		requests = append(requests, r.mapBackendTLSPolicyToGateways(ctx, &policies.Items[index])...)
	}
	return deduplicateRequests(requests)
}

func (r *GatewayReconciler) mapGatewayClassToGateways(ctx context.Context, object client.Object) []reconcile.Request {
	var gateways gatewayv1.GatewayList
	if err := r.List(ctx, &gateways, client.MatchingFields{gatewayClassNameIndex: object.GetName()}); err != nil {
		ctrl.LoggerFrom(ctx).Error(err, "Unable to list Gateways for GatewayClass", "gatewayClass", object.GetName())
		return nil
	}
	return requestsFromGateways(gateways.Items)
}

func (r *GatewayReconciler) mapGatewayClassConfigToGateways(ctx context.Context, object client.Object) []reconcile.Request {
	var classes gatewayv1.GatewayClassList
	if err := r.List(ctx, &classes, client.MatchingFields{gatewayClassConfigIndex: object.GetName()}); err != nil {
		ctrl.LoggerFrom(ctx).Error(err, "Unable to list GatewayClasses for GatewayClassConfig", "config", object.GetName())
		return nil
	}
	requests := make([]reconcile.Request, 0)
	for index := range classes.Items {
		requests = append(requests, r.mapGatewayClassToGateways(ctx, &classes.Items[index])...)
	}
	return deduplicateRequests(requests)
}

var (
	gatewayClassIndexesMu       sync.Mutex
	gatewayClassIndexesManagers = make(map[ctrl.Manager]bool)
)

// ensureGatewayClassIndexes registers the shared Gateway -> GatewayClass and
// GatewayClass -> GatewayClassConfig field indexes once per manager so either
// GatewayReconciler or AccessApplicationReconciler can run independently.
func ensureGatewayClassIndexes(ctx context.Context, mgr ctrl.Manager) error {
	if mgr == nil {
		return nil
	}
	gatewayClassIndexesMu.Lock()
	defer gatewayClassIndexesMu.Unlock()
	if gatewayClassIndexesManagers[mgr] {
		return nil
	}
	if err := mgr.GetFieldIndexer().IndexField(ctx, &gatewayv1.Gateway{}, gatewayClassNameIndex, func(object client.Object) []string {
		return []string{string(object.(*gatewayv1.Gateway).Spec.GatewayClassName)}
	}); err != nil {
		return fmt.Errorf("index Gateway GatewayClass: %w", err)
	}
	if err := mgr.GetFieldIndexer().IndexField(ctx, &gatewayv1.GatewayClass{}, gatewayClassConfigIndex, func(object client.Object) []string {
		return gatewayClassConfigKeys(object.(*gatewayv1.GatewayClass))
	}); err != nil {
		return fmt.Errorf("index GatewayClass parametersRef: %w", err)
	}
	gatewayClassIndexesManagers[mgr] = true
	return nil
}

func (r *GatewayReconciler) mapDeviceSettingsToGateways(ctx context.Context, object client.Object) []reconcile.Request {
	settings, ok := object.(*v1alpha1.DeviceSettings)
	if !ok || settings.Name != "default" || settings.Spec.AccountRef.Name == "" {
		return nil
	}
	var configs v1alpha1.GatewayClassConfigList
	if err := r.List(ctx, &configs); err != nil {
		ctrl.LoggerFrom(ctx).Error(err, "Unable to list GatewayClassConfigs for DeviceSettings", "settings", client.ObjectKeyFromObject(settings))
		return nil
	}
	requests := make([]reconcile.Request, 0)
	for index := range configs.Items {
		config := &configs.Items[index]
		if config.Spec.AccountRef == nil || config.Spec.AccountRef.Name != settings.Spec.AccountRef.Name {
			continue
		}
		requests = append(requests, r.mapGatewayClassConfigToGateways(ctx, config)...)
	}
	requests = append(requests, r.mapAccountToGateways(ctx, &v1alpha1.CloudflareAccount{
		ObjectMeta: metav1.ObjectMeta{Name: settings.Spec.AccountRef.Name},
	})...)
	return deduplicateRequests(requests)
}

func (r *GatewayReconciler) mapReferenceGrantToGateways(ctx context.Context, object client.Object) []reconcile.Request {
	grant, ok := object.(*gatewayv1.ReferenceGrant)
	if !ok {
		return nil
	}
	var routes gatewayv1.HTTPRouteList
	if err := r.List(ctx, &routes); err != nil {
		ctrl.LoggerFrom(ctx).Error(err, "Unable to list HTTPRoutes for ReferenceGrant", "namespace", grant.Namespace)
		return nil
	}
	keys := make([]string, 0)
	for index := range routes.Items {
		if routeReferencesNamespace(&routes.Items[index], grant.Namespace) {
			keys = append(keys, httpRouteParentGatewayKeys(&routes.Items[index])...)
		}
	}
	var gateways gatewayv1.GatewayList
	if err := r.List(ctx, &gateways); err != nil {
		ctrl.LoggerFrom(ctx).Error(err, "Unable to list Gateways for ReferenceGrant", "namespace", grant.Namespace)
		return requestsFromKeys(keys)
	}
	for index := range gateways.Items {
		for _, secret := range gatewayListenerSecretKeys(&gateways.Items[index]) {
			if strings.HasPrefix(secret, grant.Namespace+"/") {
				keys = append(keys, gateways.Items[index].Namespace+"/"+gateways.Items[index].Name)
				break
			}
		}
	}
	return requestsFromKeys(keys)
}

func httpRouteParentGatewayKeys(route *gatewayv1.HTTPRoute) []string {
	keys := make([]string, 0, len(route.Spec.ParentRefs))
	for _, ref := range route.Spec.ParentRefs {
		group := gatewayv1.GroupName
		if ref.Group != nil {
			group = string(*ref.Group)
		}
		kind := "Gateway"
		if ref.Kind != nil {
			kind = string(*ref.Kind)
		}
		if group != gatewayv1.GroupName || kind != "Gateway" {
			continue
		}
		namespace := route.Namespace
		if ref.Namespace != nil {
			namespace = string(*ref.Namespace)
		}
		keys = append(keys, namespace+"/"+string(ref.Name))
	}
	return uniqueStrings(keys)
}

func accessApplicationTargetKeys(application *v1alpha1.AccessApplication, targetKind string) []string {
	keys := make([]string, 0, len(application.Spec.TargetRefs))
	for _, ref := range application.Spec.TargetRefs {
		group := string(ref.Group)
		if group == "" {
			group = gatewayv1.GroupName
		}
		kind := string(ref.Kind)
		if kind == "" {
			kind = "Gateway"
		}
		if group != gatewayv1.GroupName || kind != targetKind {
			continue
		}
		keys = append(keys, application.Namespace+"/"+string(ref.Name))
	}
	return uniqueStrings(keys)
}

func httpRouteBackendServiceKeys(route *gatewayv1.HTTPRoute) []string {
	keys := make([]string, 0)
	appendRef := func(ref gatewayv1.BackendObjectReference) {
		group := ""
		if ref.Group != nil {
			group = string(*ref.Group)
		}
		kind := "Service"
		if ref.Kind != nil {
			kind = string(*ref.Kind)
		}
		if group != "" || kind != "Service" {
			return
		}
		namespace := route.Namespace
		if ref.Namespace != nil {
			namespace = string(*ref.Namespace)
		}
		keys = append(keys, namespace+"/"+string(ref.Name))
	}
	for _, rule := range route.Spec.Rules {
		for _, backend := range rule.BackendRefs {
			appendRef(backend.BackendObjectReference)
		}
		for _, filter := range rule.Filters {
			if filter.RequestMirror != nil {
				appendRef(filter.RequestMirror.BackendRef)
			}
		}
	}
	return uniqueStrings(keys)
}

func gatewayListenerSecretKeys(gateway *gatewayv1.Gateway) []string {
	keys := make([]string, 0)
	for _, listener := range gateway.Spec.Listeners {
		if listener.TLS == nil {
			continue
		}
		for _, ref := range listener.TLS.CertificateRefs {
			group := ""
			if ref.Group != nil {
				group = string(*ref.Group)
			}
			kind := "Secret"
			if ref.Kind != nil {
				kind = string(*ref.Kind)
			}
			if group != "" || kind != "Secret" {
				continue
			}
			namespace := gateway.Namespace
			if ref.Namespace != nil {
				namespace = string(*ref.Namespace)
			}
			keys = append(keys, namespace+"/"+string(ref.Name))
		}
	}
	return uniqueStrings(keys)
}

func gatewayClassConfigKeys(gatewayClass *gatewayv1.GatewayClass) []string {
	ref := gatewayClass.Spec.ParametersRef
	if ref == nil || string(ref.Group) != v1alpha1.Group || string(ref.Kind) != "GatewayClassConfig" {
		return nil
	}
	return []string{ref.Name}
}

func backendTLSPolicyTargetServiceKeys(policy *gatewayv1.BackendTLSPolicy) []string {
	keys := make([]string, 0, len(policy.Spec.TargetRefs))
	for _, ref := range policy.Spec.TargetRefs {
		if string(ref.Group) == "" && string(ref.Kind) == "Service" {
			keys = append(keys, policy.Namespace+"/"+string(ref.Name))
		}
	}
	return uniqueStrings(keys)
}

func backendTLSPolicyCAConfigMapKeys(policy *gatewayv1.BackendTLSPolicy) []string {
	keys := make([]string, 0, len(policy.Spec.Validation.CACertificateRefs))
	for _, ref := range policy.Spec.Validation.CACertificateRefs {
		if string(ref.Group) == "" && string(ref.Kind) == "ConfigMap" {
			keys = append(keys, policy.Namespace+"/"+string(ref.Name))
		}
	}
	return uniqueStrings(keys)
}

func routeReferencesNamespace(route *gatewayv1.HTTPRoute, namespace string) bool {
	for _, key := range httpRouteBackendServiceKeys(route) {
		if strings.HasPrefix(key, namespace+"/") {
			return true
		}
	}
	return false
}

func hasControllerParentForGateway(parents []gatewayv1.RouteParentStatus, ownerNamespace string, key types.NamespacedName) bool {
	for _, parent := range parents {
		if parent.ControllerName == gatewayapi.ControllerName && parentRefTargetsGateway(parent.ParentRef, ownerNamespace, key) {
			return true
		}
	}
	return false
}

func hasControllerAncestorForGateway(ancestors []gatewayv1.PolicyAncestorStatus, ownerNamespace string, key types.NamespacedName) bool {
	for _, ancestor := range ancestors {
		if ancestor.ControllerName == gatewayapi.ControllerName && parentRefTargetsGateway(ancestor.AncestorRef, ownerNamespace, key) {
			return true
		}
	}
	return false
}

func parentRefTargetsGateway(ref gatewayv1.ParentReference, ownerNamespace string, key types.NamespacedName) bool {
	group := gatewayv1.GroupName
	if ref.Group != nil {
		group = string(*ref.Group)
	}
	kind := "Gateway"
	if ref.Kind != nil {
		kind = string(*ref.Kind)
	}
	namespace := ownerNamespace
	if ref.Namespace != nil {
		namespace = string(*ref.Namespace)
	}
	return group == gatewayv1.GroupName && kind == "Gateway" && namespace == key.Namespace && string(ref.Name) == key.Name
}

func requestsFromGateways(gateways []gatewayv1.Gateway) []reconcile.Request {
	requests := make([]reconcile.Request, 0, len(gateways))
	for index := range gateways {
		requests = append(requests, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(&gateways[index])})
	}
	return deduplicateRequests(requests)
}

func requestsFromKeys(keys []string) []reconcile.Request {
	requests := make([]reconcile.Request, 0, len(keys))
	for _, value := range uniqueStrings(keys) {
		namespace, name, ok := strings.Cut(value, "/")
		if ok && namespace != "" && name != "" {
			requests = append(requests, reconcile.Request{NamespacedName: types.NamespacedName{Namespace: namespace, Name: name}})
		}
	}
	return requests
}

func deduplicateRequests(requests []reconcile.Request) []reconcile.Request {
	byKey := make(map[types.NamespacedName]struct{}, len(requests))
	for _, request := range requests {
		byKey[request.NamespacedName] = struct{}{}
	}
	keys := make([]types.NamespacedName, 0, len(byKey))
	for key := range byKey {
		keys = append(keys, key)
	}
	sort.Slice(keys, func(i, j int) bool {
		if keys[i].Namespace != keys[j].Namespace {
			return keys[i].Namespace < keys[j].Namespace
		}
		return keys[i].Name < keys[j].Name
	})
	result := make([]reconcile.Request, 0, len(keys))
	for _, key := range keys {
		result = append(result, reconcile.Request{NamespacedName: key})
	}
	return result
}

func uniqueStrings(values []string) []string {
	set := make(map[string]struct{}, len(values))
	for _, value := range values {
		set[value] = struct{}{}
	}
	result := make([]string, 0, len(set))
	for value := range set {
		result = append(result, value)
	}
	sort.Strings(result)
	return result
}

func stringSliceContains(values []string, wanted string) bool {
	index := sort.SearchStrings(values, wanted)
	return index < len(values) && values[index] == wanted
}

func serviceAddress(service *corev1.Service) ([]gatewayv1.GatewayStatusAddress, bool, string) {
	if service.Spec.Type == corev1.ServiceTypeClusterIP {
		if service.Spec.ClusterIP == "" || service.Spec.ClusterIP == corev1.ClusterIPNone {
			return nil, false, "Waiting for the dataplane Service to receive a ClusterIP"
		}
		if _, err := netip.ParseAddr(service.Spec.ClusterIP); err != nil {
			return nil, false, "The dataplane Service has an invalid ClusterIP"
		}
		addressType := gatewayv1.IPAddressType
		return []gatewayv1.GatewayStatusAddress{{Type: &addressType, Value: service.Spec.ClusterIP}}, true, ""
	}
	for _, ingress := range service.Status.LoadBalancer.Ingress {
		if ingress.IP != "" {
			if _, err := netip.ParseAddr(ingress.IP); err == nil {
				addressType := gatewayv1.IPAddressType
				return []gatewayv1.GatewayStatusAddress{{Type: &addressType, Value: ingress.IP}}, true, ""
			}
		}
		if ingress.Hostname != "" {
			addressType := gatewayv1.HostnameAddressType
			return []gatewayv1.GatewayStatusAddress{{Type: &addressType, Value: ingress.Hostname}}, true, ""
		}
	}
	return nil, false, "Waiting for the dataplane LoadBalancer Service to receive an address"
}
