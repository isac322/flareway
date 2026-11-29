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
	"strings"
	"sync"
	"sync/atomic"
	"time"

	cachev3 "github.com/envoyproxy/go-control-plane/pkg/cache/v3"
	"golang.org/x/time/rate"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	discoveryv1 "k8s.io/api/discovery/v1"
	networkingv1 "k8s.io/api/networking/v1"
	policyv1 "k8s.io/api/policy/v1"
	apiequality "k8s.io/apimachinery/pkg/api/equality"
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

	v1alpha1 "github.com/isac322/flareway/api/v1alpha1"
	"github.com/isac322/flareway/internal/authz"
	flarecloudflare "github.com/isac322/flareway/internal/cloudflare"
	"github.com/isac322/flareway/internal/dataplane"
	"github.com/isac322/flareway/internal/freshness"
	"github.com/isac322/flareway/internal/gatewayapi"
	"github.com/isac322/flareway/internal/ir"
	"github.com/isac322/flareway/internal/observability"
	"github.com/isac322/flareway/internal/xds/pki"
	"github.com/isac322/flareway/internal/xds/translator"
)

const (
	gatewayFieldManager           = "flareway-gateway"
	programmedRequeue             = 2 * time.Second
	gatewayReasonUnsupportedValue = "UnsupportedValue"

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

	fencesMu sync.Mutex
	fences   map[types.NamespacedName]*gatewayKeyFence

	onSweepEnqueue func([]reconcile.Request)
}

type gatewayKeyFence struct {
	publishMu                     sync.Mutex
	statusWriteMu                 sync.Mutex
	seqMu                         sync.Mutex
	nextSeq                       uint64
	lastPublishedSeq              uint64
	latestPublishedSeq            atomic.Uint64
	lastPublishedUID              types.UID
	lastPublishedGen              int64
	retiredPublishedUIDs          map[types.UID]struct{}
	lastPublishedRoutesUID        types.UID
	lastPublishedForwardingRoutes map[string]int
	lastStatusSeq                 uint64
	lastStatusUID                 types.UID
	lastStatusGen                 int64
	retiredStatusUIDs             map[types.UID]struct{}
}

const maxRetiredFenceUIDs = 16

func recordRetiredFenceUID(set *map[types.UID]struct{}, uid types.UID) {
	if uid == "" {
		return
	}
	if *set == nil {
		*set = make(map[types.UID]struct{}, 4)
	}
	if len(*set) >= maxRetiredFenceUIDs {
		for k := range *set {
			delete(*set, k)
			if len(*set) < maxRetiredFenceUIDs {
				break
			}
		}
	}
	(*set)[uid] = struct{}{}
}

func (f *gatewayKeyFence) nextPublishSeq() uint64 {
	f.seqMu.Lock()
	defer f.seqMu.Unlock()
	f.nextSeq++
	return f.nextSeq
}

func (r *GatewayReconciler) gatewayFence(key types.NamespacedName) *gatewayKeyFence {
	r.fencesMu.Lock()
	defer r.fencesMu.Unlock()
	if r.fences == nil {
		r.fences = make(map[types.NamespacedName]*gatewayKeyFence)
	}
	fence, ok := r.fences[key]
	if !ok {
		fence = &gatewayKeyFence{}
		r.fences[key] = fence
	}
	return fence
}

func (r *GatewayReconciler) operatorNamespace() string {
	if r.OperatorNamespace != "" {
		return r.OperatorNamespace
	}
	return dataplane.DefaultOperatorNamespace
}

// +kubebuilder:rbac:groups=gateway.networking.k8s.io,resources=gateways;gatewayclasses;httproutes;referencegrants;backendtlspolicies,verbs=get;list;watch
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
// +kubebuilder:rbac:groups=flareway.bhyoo.com,resources=virtualnetworks;networkroutes;hostnameroutes,verbs=get;list;watch;create
// +kubebuilder:rbac:groups=flareway.bhyoo.com,resources=devicesettings,verbs=get;list;watch
// +kubebuilder:rbac:groups="",resources=pods,verbs=get;list;watch

// Reconcile builds and publishes the complete desired state for one Gateway.
func (r *GatewayReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	var gateway gatewayv1.Gateway
	if err := r.Get(ctx, req.NamespacedName, &gateway); err != nil {
		if apierrors.IsNotFound(err) {
			confirmedDeleted, clearErr := r.clearSnapshotIfNotFound(ctx, req.NamespacedName)
			if clearErr != nil {
				return ctrl.Result{}, clearErr
			}
			if confirmedDeleted {
				if err := r.clearAUDRevocationsForGateway(ctx, req.NamespacedName); err != nil {
					return ctrl.Result{}, err
				}
			}
			return ctrl.Result{}, nil
		}
		return ctrl.Result{}, err
	}
	if stale, err := r.isGatewayIdentityOrGenerationStale(ctx, req.NamespacedName, &gateway); err != nil {
		return ctrl.Result{}, err
	} else if stale {
		return ctrl.Result{}, nil
	}
	reconcileSeq := r.gatewayFence(req.NamespacedName).nextPublishSeq()

	var gatewayClass gatewayv1.GatewayClass
	if err := r.Get(ctx, types.NamespacedName{Name: string(gateway.Spec.GatewayClassName)}, &gatewayClass); err != nil {
		if apierrors.IsNotFound(err) {
			validateMissingClass := func(liveGW *gatewayv1.Gateway) error {
				return r.validateGatewayClassMissing(ctx, liveGW)
			}
			if clearErr := r.clearSnapshotForGatewayValidated(ctx, req.NamespacedName, &gateway, reconcileSeq, validateMissingClass); clearErr != nil {
				if errors.Is(clearErr, errGatewayGenerationSuperseded) {
					return ctrl.Result{}, nil
				}
				if errors.Is(clearErr, errTunnelProjectionMoved) {
					return ctrl.Result{RequeueAfter: time.Millisecond}, nil
				}
				return ctrl.Result{}, clearErr
			}
			if err := r.retractGatewayDataplaneValidated(ctx, &gateway, reconcileSeq, validateMissingClass); err != nil {
				if errors.Is(err, errGatewayGenerationSuperseded) {
					return ctrl.Result{}, nil
				}
				if errors.Is(err, errTunnelProjectionMoved) {
					return ctrl.Result{RequeueAfter: time.Millisecond}, nil
				}
				return ctrl.Result{}, err
			}
			return ctrl.Result{}, nil
		}
		return ctrl.Result{}, err
	}
	if gatewayClass.Spec.ControllerName != gatewayapi.ControllerName {
		validateForeignClass := func(liveGW *gatewayv1.Gateway) error {
			return r.validateGatewayClassForeign(ctx, liveGW)
		}
		if clearErr := r.clearSnapshotForGatewayValidated(ctx, req.NamespacedName, &gateway, reconcileSeq, validateForeignClass); clearErr != nil {
			if errors.Is(clearErr, errGatewayGenerationSuperseded) {
				return ctrl.Result{}, nil
			}
			if errors.Is(clearErr, errTunnelProjectionMoved) {
				return ctrl.Result{RequeueAfter: time.Millisecond}, nil
			}
			return ctrl.Result{}, clearErr
		}
		if err := r.retractGatewayDataplaneValidated(ctx, &gateway, reconcileSeq, validateForeignClass); err != nil {
			if errors.Is(err, errGatewayGenerationSuperseded) {
				return ctrl.Result{}, nil
			}
			if errors.Is(err, errTunnelProjectionMoved) {
				return ctrl.Result{RequeueAfter: time.Millisecond}, nil
			}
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
			validateInvalidConfig := func(liveGW *gatewayv1.Gateway) error {
				return r.validateGatewayClassConfigInvalid(ctx, liveGW)
			}
			if clearErr := r.clearSnapshotForGatewayValidated(ctx, req.NamespacedName, &gateway, reconcileSeq, validateInvalidConfig); clearErr != nil {
				if errors.Is(clearErr, errGatewayGenerationSuperseded) {
					return ctrl.Result{}, nil
				}
				if errors.Is(clearErr, errTunnelProjectionMoved) {
					return ctrl.Result{RequeueAfter: time.Millisecond}, nil
				}
				return ctrl.Result{}, clearErr
			}
			if err := r.retractGatewayDataplaneValidated(ctx, &gateway, reconcileSeq, validateInvalidConfig); err != nil {
				if errors.Is(err, errGatewayGenerationSuperseded) {
					return ctrl.Result{}, nil
				}
				if errors.Is(err, errTunnelProjectionMoved) {
					return ctrl.Result{RequeueAfter: time.Millisecond}, nil
				}
				return ctrl.Result{}, err
			}
			if err := r.rejectGatewayAdmission(ctx, &gateway, string(gatewayv1.GatewayReasonInvalidParameters), err.Error(), "GatewayClass parametersRef cannot be resolved", reconcileSeq, validateInvalidConfig); err != nil {
				if errors.Is(err, errGatewayGenerationSuperseded) {
					return ctrl.Result{}, nil
				}
				if errors.Is(err, errTunnelProjectionMoved) {
					return ctrl.Result{RequeueAfter: time.Millisecond}, nil
				}
				return ctrl.Result{}, err
			}
			return ctrl.Result{}, nil
		}
		return ctrl.Result{}, err
	}
	observedClass := gatewayClass.DeepCopy()
	observedCfg := cfg.DeepCopy()
	validateClassAndConfig := func() error {
		return r.validateGatewayClassAndConfigLive(ctx, &gateway, observedClass, observedCfg)
	}
	if !cfg.Spec.ConformanceMode {
		// Cloudflare mode never builds the listener Service. Remove a leftover
		// before any readiness gate so Gateways still waiting on their tunnel
		// or account shed it too.
		if err := r.retractCloudflareListenerService(ctx, &gateway); err != nil {
			return ctrl.Result{}, err
		}
	}
	rejected, err := r.rejectDirectTunnelAttachment(ctx, &gateway, cfg, reconcileSeq)
	if err != nil {
		if errors.Is(err, errGatewayGenerationSuperseded) {
			return ctrl.Result{}, nil
		}
		if errors.Is(err, errTunnelProjectionMoved) {
			return ctrl.Result{RequeueAfter: time.Millisecond}, nil
		}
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
			validateMissingTunnel := func(_ *gatewayv1.Gateway) error {
				var liveTunnel v1alpha1.CloudflareTunnel
				if getErr := r.directReader().Get(ctx, missingTunnel.key, &liveTunnel); getErr == nil {
					return fmt.Errorf("%w: CloudflareTunnel %s now exists", errTunnelProjectionMoved, missingTunnel.key)
				} else if !apierrors.IsNotFound(getErr) {
					return getErr
				}
				return nil
			}
			if clearErr := r.clearSnapshotForGatewayValidated(ctx, req.NamespacedName, &gateway, reconcileSeq, validateMissingTunnel); clearErr != nil {
				if errors.Is(clearErr, errGatewayGenerationSuperseded) {
					return ctrl.Result{}, nil
				}
				if errors.Is(clearErr, errTunnelProjectionMoved) {
					return ctrl.Result{RequeueAfter: time.Millisecond}, nil
				}
				return ctrl.Result{}, clearErr
			}
			if err := r.retractGatewayDataplaneValidated(ctx, &gateway, reconcileSeq, validateMissingTunnel); err != nil {
				if errors.Is(err, errGatewayGenerationSuperseded) {
					return ctrl.Result{}, nil
				}
				if errors.Is(err, errTunnelProjectionMoved) {
					return ctrl.Result{RequeueAfter: time.Millisecond}, nil
				}
				return ctrl.Result{}, err
			}
			if err := r.rejectGatewayAdmission(ctx, &gateway, string(gatewayv1.GatewayReasonInvalidParameters), err.Error(), "Gateway configuration references a CloudflareTunnel that does not exist", reconcileSeq, validateMissingTunnel); err != nil {
				if errors.Is(err, errGatewayGenerationSuperseded) {
					return ctrl.Result{}, nil
				}
				if errors.Is(err, errTunnelProjectionMoved) {
					return ctrl.Result{RequeueAfter: time.Millisecond}, nil
				}
				return ctrl.Result{}, err
			}
			return ctrl.Result{}, nil
		case errors.As(err, &missingAccount):
			accountMissing = true
		default:
			return ctrl.Result{}, err
		}
	}
	if rejected, err := r.rejectDirectModeTunnel(ctx, req.NamespacedName, &gateway, tunnel, reconcileSeq); err != nil {
		if errors.Is(err, errGatewayGenerationSuperseded) {
			return ctrl.Result{}, nil
		}
		if errors.Is(err, errTunnelProjectionMoved) {
			return ctrl.Result{RequeueAfter: time.Millisecond}, nil
		}
		return ctrl.Result{}, err
	} else if rejected {
		return ctrl.Result{}, nil
	}
	cfg = effectiveConfig
	inputs, routes, err := r.collectInputs(ctx, &gateway, &gatewayClass, cfg)
	if err != nil {
		return ctrl.Result{}, err
	}
	inputs.CloudflareTunnel = tunnel
	inputs.CloudflareAccount = account
	// A blocked tunnel is never written on this Gateway's behalf: latch
	// release/prune persists into tunnel status and nothing is published.
	if block == nil {
		if err := r.applyAUDRevocationLatches(ctx, &gateway, tunnel, &inputs); err != nil {
			return ctrl.Result{}, err
		}
	}

	compiled, statuses := gatewayapi.Translate(inputs)
	if compiled == nil {
		return ctrl.Result{}, errors.New("gateway API translator returned a nil Gateway")
	}
	if block != nil {
		// A blocked tunnel never yields Cloudflare programming state, even
		// when its status still names this Gateway as a verified owner.
		compiled.Cloudflare = nil
	}
	retainAccessRevocationDomains(compiled, tunnel, inputs.AccessApplications)
	compiled, _, err = accessBlockFirstGateway(compiled, tunnel)
	if err != nil {
		return ctrl.Result{}, fmt.Errorf("prepare Access block-first transition: %w", err)
	}
	blockDomainsForUnreadyDNS(compiled, tunnel)
	privateState := privatePrerequisiteResult{}
	if !compiled.ConformanceMode && block == nil {
		privateState, err = r.reconcilePrivatePrerequisites(ctx, compiled, tunnel, account, privateInputsView(
			inputs.Namespaces, inputs.VirtualNetworks, inputs.NetworkRoutes, inputs.HostnameRoutes, inputs.AccessApplications,
		))
		if err != nil {
			return ctrl.Result{}, fmt.Errorf("reconcile private listener prerequisites: %w", err)
		}
	}

	r.prepareGatewayStatus(&statuses.Gateway, &gateway)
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
		if rejected, err := r.rejectDirectModeTunnel(ctx, req.NamespacedName, &gateway, tunnel, reconcileSeq); err != nil {
			if errors.Is(err, errGatewayGenerationSuperseded) {
				return ctrl.Result{}, nil
			}
			if errors.Is(err, errTunnelProjectionMoved) {
				return ctrl.Result{RequeueAfter: time.Millisecond}, nil
			}
			return ctrl.Result{}, err
		} else if rejected {
			return ctrl.Result{}, nil
		}
		cfg = effectiveConfig
		inputs.GatewayClassConfig = cfg.DeepCopy()
		inputs.CloudflareTunnel = tunnel
		inputs.CloudflareAccount = account
		if block == nil {
			if err := r.applyAUDRevocationLatches(ctx, &gateway, tunnel, &inputs); err != nil {
				return ctrl.Result{}, err
			}
		}
		compiled, statuses = gatewayapi.Translate(inputs)
		if compiled == nil {
			return ctrl.Result{}, errors.New("gateway API translator returned a nil Gateway")
		}
		if block != nil {
			compiled.Cloudflare = nil
		}
		retainAccessRevocationDomains(compiled, tunnel, inputs.AccessApplications)
		compiled, _, err = accessBlockFirstGateway(compiled, tunnel)
		if err != nil {
			return ctrl.Result{}, fmt.Errorf("prepare Access block-first transition: %w", err)
		}
		blockDomainsForUnreadyDNS(compiled, tunnel)
		if !compiled.ConformanceMode && block == nil {
			privateState, err = r.reconcilePrivatePrerequisites(ctx, compiled, tunnel, account, privateInputsView(
				inputs.Namespaces, inputs.VirtualNetworks, inputs.NetworkRoutes, inputs.HostnameRoutes, inputs.AccessApplications,
			))
			if err != nil {
				return ctrl.Result{}, err
			}
		}
		r.prepareGatewayStatus(&statuses.Gateway, &gateway)
		accepted = meta.FindStatusCondition(statuses.Gateway.Conditions, string(gatewayv1.GatewayConditionAccepted))
	}
	if accepted != nil && accepted.Status == metav1.ConditionFalse {
		if superseded, supErr := r.isGatewayGenerationSuperseded(ctx, req.NamespacedName, gateway.Generation); supErr != nil {
			return ctrl.Result{}, supErr
		} else if superseded {
			return ctrl.Result{}, nil
		}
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
		if clearErr := r.clearSnapshotForGateway(ctx, req.NamespacedName, &gateway, reconcileSeq); clearErr != nil {
			if errors.Is(clearErr, errGatewayGenerationSuperseded) {
				return ctrl.Result{}, nil
			}
			if errors.Is(clearErr, errTunnelProjectionMoved) {
				return ctrl.Result{RequeueAfter: time.Millisecond}, nil
			}
			return ctrl.Result{}, clearErr
		}
		statuses.Gateway.Addresses = nil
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
		if err := r.retractGatewayDataplaneForGeneration(ctx, &gateway, reconcileSeq); err != nil {
			if errors.Is(err, errGatewayGenerationSuperseded) {
				return ctrl.Result{}, nil
			}
			if errors.Is(err, errTunnelProjectionMoved) {
				return ctrl.Result{RequeueAfter: time.Millisecond}, nil
			}
			return ctrl.Result{}, err
		}
		var revocationRequeue time.Duration
		revocationGateConfirmed := false
		if !compiled.ConformanceMode && tunnel != nil && block == nil {
			var syncErr error
			revocationRequeue, revocationGateConfirmed, syncErr = r.syncRejectedGatewayTunnelRevocationValidated(ctx, compiled, &gateway, tunnel, account, privateState, validateClassAndConfig)
			if syncErr != nil {
				if errors.Is(syncErr, errGatewayGenerationSuperseded) {
					return ctrl.Result{}, nil
				}
				if errors.Is(syncErr, errTunnelProjectionMoved) {
					return ctrl.Result{RequeueAfter: time.Millisecond}, nil
				}
				return ctrl.Result{}, syncErr
			}
		}
		if err := r.patchGatewayStatusForIdentity(ctx, req.NamespacedName, gateway.UID, gateway.Generation, reconcileSeq, nil, statuses.Gateway); err != nil {
			if errors.Is(err, errGatewayGenerationSuperseded) {
				return ctrl.Result{}, nil
			}
			if errors.Is(err, errTunnelProjectionMoved) {
				return ctrl.Result{RequeueAfter: time.Millisecond}, nil
			}
			return ctrl.Result{}, err
		}
		if !revocationGateConfirmed {
			r.forgetTunnelConfigGateIfWriter(ctx, &gateway, tunnel)
		}
		if err := r.patchHTTPRouteStatusesForIdentity(ctx, routes, statuses.HTTPRoutes, req.NamespacedName, gateway.UID, gateway.Generation, reconcileSeq, nil); err != nil {
			if errors.Is(err, errGatewayGenerationSuperseded) {
				return ctrl.Result{}, nil
			}
			if errors.Is(err, errTunnelProjectionMoved) {
				return ctrl.Result{RequeueAfter: time.Millisecond}, nil
			}
			return ctrl.Result{}, err
		}
		if err := r.patchBackendTLSPolicyStatusesForIdentity(ctx, inputs.BackendTLSPolicies, statuses.BackendTLSPolicies, req.NamespacedName, gateway.UID, gateway.Generation, reconcileSeq, nil); err != nil {
			if errors.Is(err, errGatewayGenerationSuperseded) {
				return ctrl.Result{}, nil
			}
			if errors.Is(err, errTunnelProjectionMoved) {
				return ctrl.Result{RequeueAfter: time.Millisecond}, nil
			}
			return ctrl.Result{}, err
		}
		if revocationRequeue > 0 {
			return ctrl.Result{RequeueAfter: revocationRequeue}, nil
		}
		if block != nil && !block.terminal && !topLevelInvalid {
			return ctrl.Result{RequeueAfter: programmedRequeue}, nil
		}
		return ctrl.Result{}, nil
	}
	if !compiled.ConformanceMode && block != nil {
		if err := r.reportCloudflareUnprogrammed(ctx, req.NamespacedName, &gateway, cfg, routes, inputs.BackendTLSPolicies, &statuses, block, "", block.retractDataplane, reconcileSeq); err != nil {
			if errors.Is(err, errGatewayGenerationSuperseded) {
				return ctrl.Result{}, nil
			}
			if errors.Is(err, errTunnelProjectionMoved) {
				return ctrl.Result{RequeueAfter: time.Millisecond}, nil
			}
			return ctrl.Result{}, err
		}
		if block.terminal {
			return ctrl.Result{}, nil
		}
		return ctrl.Result{RequeueAfter: programmedRequeue}, nil
	}
	// Admission-only patch: patchGatewayAdmissionStatusForIdentity strips
	// programming fields on a copy so a stale reconcile-start snapshot can never
	// republish Programmed or Addresses over a newer write, while keeping
	// statuses.Gateway intact for downstream programming and rejection paths.
	if err := r.patchGatewayAdmissionStatusForIdentity(ctx, req.NamespacedName, gateway.UID, gateway.Generation, reconcileSeq, statuses.Gateway); err != nil {
		if errors.Is(err, errGatewayGenerationSuperseded) {
			return ctrl.Result{}, nil
		}
		if errors.Is(err, errTunnelProjectionMoved) {
			return ctrl.Result{RequeueAfter: time.Millisecond}, nil
		}
		return ctrl.Result{}, err
	}

	snapshotBuilder := r.BuildSnapshot
	if snapshotBuilder == nil {
		snapshotBuilder = translator.Build
	}
	snapshot, err := snapshotBuilder(compiled, cfg)
	if err != nil {
		return ctrl.Result{}, r.handleSnapshotBuildFailure(ctx, req.NamespacedName, &gateway, routes, inputs.BackendTLSPolicies, &statuses, reconcileSeq, fmt.Errorf("build xDS snapshot: %w", err))
	}
	version, err := translator.SnapshotVersion(snapshot)
	if err != nil {
		return ctrl.Result{}, r.handleSnapshotBuildFailure(ctx, req.NamespacedName, &gateway, routes, inputs.BackendTLSPolicies, &statuses, reconcileSeq, fmt.Errorf("read xDS snapshot version: %w", err))
	}

	if !compiled.ConformanceMode && (tunnel == nil || account == nil || compiled.Cloudflare == nil) {
		if err := r.reportCloudflareUnprogrammed(ctx, req.NamespacedName, &gateway, cfg, routes, inputs.BackendTLSPolicies, &statuses, nil, "CloudflareTunnel and CloudflareAccount are required", true, reconcileSeq); err != nil {
			if errors.Is(err, errGatewayGenerationSuperseded) {
				return ctrl.Result{}, nil
			}
			if errors.Is(err, errTunnelProjectionMoved) {
				return ctrl.Result{RequeueAfter: time.Millisecond}, nil
			}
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

	translatedTunnel := tunnel
	if !compiled.ConformanceMode {
		currentTunnel, err := r.validateGatewayTunnelWriter(ctx, compiled, tunnel)
		if err != nil {
			if errors.Is(err, errGatewayGenerationSuperseded) {
				return ctrl.Result{}, nil
			}
			return ctrl.Result{}, err
		}
		tunnel = currentTunnel
		if tunnelTranslationStale(compiled, translatedTunnel, currentTunnel) {
			if _, _, clearErr := r.clearCommittedLegacyCarveOuts(ctx, compiled, currentTunnel); clearErr != nil {
				if errors.Is(clearErr, errGatewayGenerationSuperseded) {
					return ctrl.Result{}, nil
				}
				return ctrl.Result{}, clearErr
			}
			return ctrl.Result{RequeueAfter: time.Millisecond}, nil
		}
		preClear, _, err := r.clearCommittedLegacyCarveOuts(ctx, compiled, tunnel)
		if err != nil {
			if errors.Is(err, errGatewayGenerationSuperseded) {
				return ctrl.Result{}, nil
			}
			return ctrl.Result{}, err
		}
		if tunnelTranslationStale(compiled, translatedTunnel, preClear) {
			return ctrl.Result{RequeueAfter: time.Millisecond}, nil
		}
		if translatedTunnel != nil && tunnel != nil {
			// Keep translatedTunnel aligned with this pass's own committed
			// LegacyCarveOuts cleanup so publishGatewaySnapshot does not treat
			// it as concurrent external drift.
			translatedTunnel = translatedTunnel.DeepCopy()
			translatedTunnel.Status.LegacyCarveOuts = tunnel.Status.LegacyCarveOuts
		}
		if tunnelConfigurationMode(tunnel) == v1alpha1.CloudflareTunnelConfigurationModeGateway &&
			tunnel.Spec.ManagementPolicy != v1alpha1.ManagementPolicyObserveOnly {
			if err := validateDesiredGatewayCloudflareConfig(compiled, tunnel); err != nil {
				if hasBlockedAccessDomain(compiled) || hasWithdrawnServedTargets(compiled, tunnel) || r.hasWithdrawnPublishedRoutes(req.NamespacedName, &gateway, snapshot) {
					publishedDeny := false
					if len(compiled.Domains) > 0 {
						if denySnap, denyErr := snapshotBuilder(buildDenyOnlyGateway(compiled), cfg); denyErr == nil {
							if setErr := r.publishGatewaySnapshotValidated(ctx, req.NamespacedName, &gateway, compiled, translatedTunnel, denySnap, reconcileSeq, validateClassAndConfig); setErr == nil {
								publishedDeny = true
							} else if errors.Is(setErr, errGatewayGenerationSuperseded) {
								return ctrl.Result{}, nil
							} else if errors.Is(setErr, errTunnelProjectionMoved) {
								return ctrl.Result{RequeueAfter: time.Millisecond}, nil
							}
						}
					}
					if !publishedDeny {
						if clearErr := r.clearSnapshotForGateway(ctx, req.NamespacedName, &gateway, reconcileSeq); clearErr != nil {
							if errors.Is(clearErr, errGatewayGenerationSuperseded) {
								return ctrl.Result{}, nil
							}
							if errors.Is(clearErr, errTunnelProjectionMoved) {
								return ctrl.Result{RequeueAfter: time.Millisecond}, nil
							}
							return ctrl.Result{}, clearErr
						}
						if retractErr := r.retractGatewayDataplaneForGeneration(ctx, &gateway, reconcileSeq); retractErr != nil {
							if errors.Is(retractErr, errGatewayGenerationSuperseded) {
								return ctrl.Result{}, nil
							}
							if errors.Is(retractErr, errTunnelProjectionMoved) {
								return ctrl.Result{RequeueAfter: time.Millisecond}, nil
							}
							err = errors.Join(err, retractErr)
						}
					}
				}
				compileResErr := r.failCloudflaredCompile(ctx, req.NamespacedName, compiled, tunnel, &gateway, routes, inputs.BackendTLSPolicies, &statuses, reconcileSeq, err)
				if errors.Is(compileResErr, errGatewayGenerationSuperseded) {
					return ctrl.Result{}, nil
				}
				if errors.Is(compileResErr, errTunnelProjectionMoved) {
					return ctrl.Result{RequeueAfter: time.Millisecond}, nil
				}
				return ctrl.Result{}, compileResErr
			}
		}
	}

	if superseded, supErr := r.isGatewayGenerationSuperseded(ctx, req.NamespacedName, gateway.Generation); supErr != nil {
		return ctrl.Result{}, supErr
	} else if superseded {
		return ctrl.Result{}, nil
	}
	if err := r.ensureXDSClientCertificate(ctx, &gateway); err != nil {
		return ctrl.Result{}, err
	}
	if setErr := r.publishGatewaySnapshotValidated(ctx, req.NamespacedName, &gateway, compiled, translatedTunnel, snapshot, reconcileSeq, validateClassAndConfig); setErr != nil {
		if errors.Is(setErr, errGatewayGenerationSuperseded) {
			return ctrl.Result{}, nil
		}
		if errors.Is(setErr, errTunnelProjectionMoved) {
			return ctrl.Result{RequeueAfter: time.Millisecond}, nil
		}
		return ctrl.Result{}, fmt.Errorf("publish xDS snapshot for %s: %w", req.NamespacedName, setErr)
	}
	key := req.Namespace + "/" + req.Name
	resources, err := r.desiredResources(compiled, cfg)
	if err != nil {
		return ctrl.Result{}, err
	}
	if tunnel != nil && shouldScaleDownTunnel(tunnel) {
		scaleDesiredDeploymentToZero(resources)
	}
	for _, object := range resources {
		if err := reconcileGatewayOwnedObject(ctx, r.Client, r.Scheme, &gateway, object); err != nil {
			reconcileErr := fmt.Errorf("reconcile %T %s/%s: %w", object, object.GetNamespace(), object.GetName(), err)
			if isDataplaneRejection(err) {
				return ctrl.Result{}, r.reportDataplaneRejection(ctx, req.NamespacedName, &gateway, &statuses, object, reconcileSeq, reconcileErr)
			}
			return ctrl.Result{}, reconcileErr
		}
	}

	var cloudflareResult cloudflareConfigResult
	if !compiled.ConformanceMode {
		prePutGuard := validateClassAndConfig
		if tunnelConfigurationMode(tunnel) == v1alpha1.CloudflareTunnelConfigurationModeGateway &&
			tunnel.Spec.ManagementPolicy != v1alpha1.ManagementPolicyObserveOnly &&
			hasShadowOnlyDomains(compiled) {
			desiredHash, hashErr := desiredCloudflareConfigHash(compiled)
			if hashErr != nil {
				return ctrl.Result{}, r.failCloudflaredCompile(ctx, req.NamespacedName, compiled, tunnel, &gateway, routes, inputs.BackendTLSPolicies, &statuses, reconcileSeq, hashErr)
			}
			if desiredHash != tunnel.Status.ConfigVersion.DesiredHash {
				waitMsg, waitErr := r.checkShadowDataplaneWait(ctx, compiled, version)
				if waitErr != nil {
					return ctrl.Result{}, waitErr
				}
				if waitMsg != "" {
					return r.holdForShadowDataplaneWait(ctx, compiled, tunnel, &gateway, routes, inputs.BackendTLSPolicies, &statuses, reconcileSeq, waitMsg)
				}
				baseGuard := prePutGuard
				prePutGuard = func() error {
					if baseGuard != nil {
						if err := baseGuard(); err != nil {
							return err
						}
					}
					msg, err := r.checkShadowDataplaneWait(ctx, compiled, version)
					if err != nil {
						return err
					}
					if msg != "" {
						return &shadowDataplaneWaitError{message: msg}
					}
					return nil
				}
			}
		}
		if err := r.clearCommittedLegacyCarveOutsVerified(ctx, compiled, tunnel); err != nil {
			if errors.Is(err, errGatewayGenerationSuperseded) {
				return ctrl.Result{}, nil
			}
			if errors.Is(err, errTunnelProjectionMoved) {
				return ctrl.Result{RequeueAfter: time.Millisecond}, nil
			}
			return ctrl.Result{}, err
		}
		cloudflareResult, err = r.reconcileCloudflaredConfigurationValidated(ctx, compiled, tunnel, account, prePutGuard)
		defer r.Invalidator.EndLifetime(cloudflareResult.verifiedTok)
		if err != nil {
			if errors.Is(err, errGatewayGenerationSuperseded) {
				return ctrl.Result{}, nil
			}
			if errors.Is(err, errTunnelProjectionMoved) {
				return ctrl.Result{RequeueAfter: time.Millisecond}, nil
			}
			var shadowWaitErr *shadowDataplaneWaitError
			if errors.As(err, &shadowWaitErr) {
				return r.holdForShadowDataplaneWait(ctx, compiled, tunnel, &gateway, routes, inputs.BackendTLSPolicies, &statuses, reconcileSeq, shadowWaitErr.message)
			}
			var compileErr *cloudflaredConfigCompileError
			if errors.As(err, &compileErr) {
				compileResErr := r.failCloudflaredCompile(ctx, req.NamespacedName, compiled, tunnel, &gateway, routes, inputs.BackendTLSPolicies, &statuses, reconcileSeq, err)
				if errors.Is(compileResErr, errGatewayGenerationSuperseded) {
					return ctrl.Result{}, nil
				}
				if errors.Is(compileResErr, errTunnelProjectionMoved) {
					return ctrl.Result{RequeueAfter: time.Millisecond}, nil
				}
				return ctrl.Result{}, compileResErr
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
			case message == "":
				message = fmt.Sprintf("Waiting for cloudflared configuration version %d", config.Desired)
			}
			driftCondition := gatewayTunnelCondition(tunnel, v1alpha1.CloudflareTunnelConditionDriftDetected, metav1.ConditionFalse, "Synchronized", "Cloudflare Tunnel configuration matches the applied state", now)
			if cloudflareResult.drift {
				driftCondition = gatewayTunnelCondition(tunnel, v1alpha1.CloudflareTunnelConditionDriftDetected, metav1.ConditionTrue, "OutOfBandChangeDetected", cloudflareResult.message, now)
			}
			if err := r.patchTunnelGatewayStatus(
				ctx,
				compiled,
				tunnel,
				config,
				tunnel.Status.Hostnames,
				desiredTunnelListeners(compiled, tunnel),
				desiredTunnelLegacyCarveOuts(compiled),
				gatewayTunnelCondition(tunnel, v1alpha1.CloudflareTunnelConditionConfigApplied, metav1.ConditionFalse, reason, message, now),
				privateListenerCondition(compiled, privateState, now),
				driftCondition,
			); err != nil {
				if errors.Is(err, errGatewayGenerationSuperseded) {
					return ctrl.Result{}, nil
				}
				if errors.Is(err, errTunnelProjectionMoved) {
					return ctrl.Result{RequeueAfter: time.Millisecond}, nil
				}
				return ctrl.Result{}, err
			}
			r.setCloudflareProgrammedStatus(&statuses.Gateway, &gateway, false, message, nil)
			if err := r.patchGatewayStatusForIdentity(ctx, req.NamespacedName, gateway.UID, gateway.Generation, reconcileSeq, nil, statuses.Gateway); err != nil {
				if errors.Is(err, errGatewayGenerationSuperseded) {
					return ctrl.Result{}, nil
				}
				if errors.Is(err, errTunnelProjectionMoved) {
					return ctrl.Result{RequeueAfter: time.Millisecond}, nil
				}
				return ctrl.Result{}, err
			}
			if err := r.patchHTTPRouteStatusesForIdentity(ctx, routes, statuses.HTTPRoutes, req.NamespacedName, gateway.UID, gateway.Generation, reconcileSeq, nil); err != nil {
				if errors.Is(err, errGatewayGenerationSuperseded) {
					return ctrl.Result{}, nil
				}
				if errors.Is(err, errTunnelProjectionMoved) {
					return ctrl.Result{RequeueAfter: time.Millisecond}, nil
				}
				return ctrl.Result{}, err
			}
			if err := r.patchBackendTLSPolicyStatusesForIdentity(ctx, inputs.BackendTLSPolicies, statuses.BackendTLSPolicies, req.NamespacedName, gateway.UID, gateway.Generation, reconcileSeq, nil); err != nil {
				if errors.Is(err, errGatewayGenerationSuperseded) {
					return ctrl.Result{}, nil
				}
				if errors.Is(err, errTunnelProjectionMoved) {
					return ctrl.Result{RequeueAfter: time.Millisecond}, nil
				}
				return ctrl.Result{}, err
			}
			return ctrl.Result{RequeueAfter: programmedRequeue}, nil
		}
	}

	pending := false
	tunnelConfigCommitted := false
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
			if errors.Is(err, errGatewayGenerationSuperseded) {
				return ctrl.Result{}, nil
			}
			// Observation failure is not proof of convergence: demote while
			// this Gateway still holds the writer identity, then surface the
			// real error. The demote guard itself refuses to write when
			// ownership or generation moved mid-pass.
			if demoteErr := r.demoteTunnelConfigApplied(ctx, compiled, tunnel, r.gatewayNow(), "GateError", "Cloudflare programming gate observation failed; see controller logs"); demoteErr != nil {
				if errors.Is(demoteErr, errGatewayGenerationSuperseded) {
					return ctrl.Result{}, nil
				}
				if errors.Is(demoteErr, errTunnelProjectionMoved) {
					return ctrl.Result{RequeueAfter: time.Millisecond}, nil
				}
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
		prePromotionConfig := config
		prePromotionHostnames := tunnel.Status.Hostnames
		prePromotionListeners := tunnel.Status.Listeners
		prePromotionLegacyCarveOuts := tunnel.Status.LegacyCarveOuts
		desiredListeners := desiredTunnelListeners(compiled, tunnel)
		desiredLegacyCarveOuts := desiredTunnelLegacyCarveOuts(compiled)
		if ready || denySnapshotApplied {
			config.Applied = cloudflareResult.version
			hostnames = desiredTunnelHostnames(compiled, cloudflareResult.version)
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
			// Tier-2 guard still gates both the data commit and condition commit.
			requireGate := !denySnapshotApplied || ready
			promotionGuard := r.gatewayPromotionGuardValidated(ctx, compiled, cloudflareResult, version, requireGate, validateClassAndConfig)
			shadowMigration := hasShadowOnlyDomains(compiled)
			handlePromotionErr := func(err error, restorePrePromotionData bool) (bool, error) {
				switch {
				case errors.Is(err, errTunnelConvergenceLost):
					// Ordinary pending: convergence evidence was lost between
					// the gate and the commit. When ShadowOnly domains exist,
					// withhold/restore pre-promotion Applied, Hostnames, and
					// Listeners (after demoting ConfigApplied=False per ADR 0004)
					// so legacy shadow routes remain recreated until drain.
					// For ordinary non-shadow passes, Applied records the outer
					// gate's observed version while ConfigApplied/Ready carry pending.
					if restorePrePromotionData && shadowMigration {
						demoteConditions := []metav1.Condition{
							gatewayTunnelCondition(tunnel, v1alpha1.CloudflareTunnelConditionConfigApplied, metav1.ConditionFalse, "Pending", err.Error(), metav1.NewTime(r.gatewayNow())),
							privateListenerCondition(compiled, privateState, now),
							driftCondition,
						}
						if demoteErr := r.patchTunnelGatewayStatus(ctx, compiled, tunnel, prePromotionConfig, prePromotionHostnames, prePromotionListeners, desiredLegacyCarveOuts, demoteConditions...); demoteErr != nil {
							return false, fmt.Errorf("%w (restoring pre-promotion Tunnel status also failed: %v)", err, demoteErr)
						}
						config = prePromotionConfig
					} else if demoteErr := r.demoteTunnelConfigApplied(ctx, compiled, tunnel, r.gatewayNow(), "Pending", err.Error()); demoteErr != nil {
						return false, fmt.Errorf("%w (recording ConfigApplied=False also failed: %v)", err, demoteErr)
					} else if shadowMigration {
						config = prePromotionConfig
					}
					r.setCloudflareProgrammedStatus(&statuses.Gateway, &gateway, false, err.Error(), nil)
					return true, nil
				case errors.Is(err, errTunnelGateObservation):
					if restorePrePromotionData && shadowMigration {
						demoteConditions := []metav1.Condition{
							gatewayTunnelCondition(tunnel, v1alpha1.CloudflareTunnelConditionConfigApplied, metav1.ConditionFalse, "GateError", "Cloudflare programming gate observation failed; see controller logs", metav1.NewTime(r.gatewayNow())),
							privateListenerCondition(compiled, privateState, now),
							driftCondition,
						}
						if demoteErr := r.patchTunnelGatewayStatus(ctx, compiled, tunnel, prePromotionConfig, prePromotionHostnames, prePromotionListeners, desiredLegacyCarveOuts, demoteConditions...); demoteErr != nil {
							return false, fmt.Errorf("%w (restoring pre-promotion Tunnel status also failed: %v)", err, demoteErr)
						}
						config = prePromotionConfig
					} else if demoteErr := r.demoteTunnelConfigApplied(ctx, compiled, tunnel, r.gatewayNow(), "GateError", "Cloudflare programming gate observation failed; see controller logs"); demoteErr != nil {
						return false, fmt.Errorf("%w (recording ConfigApplied=False also failed: %v)", err, demoteErr)
					}
					return false, err
				default:
					return false, err
				}
			}
			if err := r.patchTunnelGatewayConditions(ctx, compiled, tunnel, now); err != nil {
				if errors.Is(err, errGatewayGenerationSuperseded) {
					return ctrl.Result{}, nil
				}
				if errors.Is(err, errTunnelProjectionMoved) {
					return ctrl.Result{RequeueAfter: time.Millisecond}, nil
				}
				return ctrl.Result{}, err
			}
			dataExtra := []func(*v1alpha1.CloudflareTunnel) error{
				func(_ *v1alpha1.CloudflareTunnel) error {
					return validateClassAndConfig()
				},
			}
			if shadowMigration {
				dataExtra = append(dataExtra, promotionGuard)
			}
			if err := r.patchTunnelGatewayDataValidated(ctx, compiled, tunnel, config, hostnames, desiredListeners, desiredLegacyCarveOuts, dataExtra...); err != nil {
				if errors.Is(err, errGatewayGenerationSuperseded) {
					return ctrl.Result{}, nil
				}
				if errors.Is(err, errTunnelProjectionMoved) {
					return ctrl.Result{RequeueAfter: time.Millisecond}, nil
				}
				lost, handleErr := handlePromotionErr(err, false)
				if handleErr != nil {
					if errors.Is(handleErr, errGatewayGenerationSuperseded) {
						return ctrl.Result{}, nil
					}
					if errors.Is(handleErr, errTunnelProjectionMoved) {
						return ctrl.Result{RequeueAfter: time.Millisecond}, nil
					}
					return ctrl.Result{}, handleErr
				}
				pending = lost
			} else if err := r.patchTunnelGatewayConditionsValidated(ctx, compiled, tunnel, now, promotionGuard, conditions...); err != nil {
				if errors.Is(err, errGatewayGenerationSuperseded) {
					return ctrl.Result{}, nil
				}
				if errors.Is(err, errTunnelProjectionMoved) {
					return ctrl.Result{RequeueAfter: time.Millisecond}, nil
				}
				lost, handleErr := handlePromotionErr(err, true)
				if handleErr != nil {
					if errors.Is(handleErr, errGatewayGenerationSuperseded) {
						return ctrl.Result{}, nil
					}
					if errors.Is(handleErr, errTunnelProjectionMoved) {
						return ctrl.Result{RequeueAfter: time.Millisecond}, nil
					}
					return ctrl.Result{}, handleErr
				}
				pending = lost
			} else if len(desiredLegacyCarveOuts) > 0 || len(prePromotionLegacyCarveOuts) > 0 {
				if err := r.patchTunnelGatewayData(ctx, compiled, tunnel, config, hostnames, desiredListeners, nil); err != nil {
					if errors.Is(err, errGatewayGenerationSuperseded) {
						return ctrl.Result{}, nil
					}
					if errors.Is(err, errTunnelProjectionMoved) {
						return ctrl.Result{RequeueAfter: time.Millisecond}, nil
					}
					return ctrl.Result{}, err
				}
			} else {
				tunnelConfigCommitted = true
			}
		} else {
			// Demotion commits before the data apply.
			if err := r.patchTunnelGatewayStatus(ctx, compiled, tunnel, config, hostnames, desiredListeners, desiredLegacyCarveOuts, conditions...); err != nil {
				if errors.Is(err, errGatewayGenerationSuperseded) {
					return ctrl.Result{}, nil
				}
				if errors.Is(err, errTunnelProjectionMoved) {
					return ctrl.Result{RequeueAfter: time.Millisecond}, nil
				}
				return ctrl.Result{}, err
			}
		}
		observability.Default.SetConfigVersions(req.String(), config.Desired, config.Applied)
	}

	positiveStatusGuard := func(_ *gatewayv1.Gateway) error {
		return validateClassAndConfig()
	}
	programmedCurrentGen, err := r.patchGatewayStatusForIdentityChecked(ctx, req.NamespacedName, gateway.UID, gateway.Generation, reconcileSeq, positiveStatusGuard, statuses.Gateway)
	if err != nil {
		if errors.Is(err, errGatewayGenerationSuperseded) {
			return ctrl.Result{}, nil
		}
		if errors.Is(err, errTunnelProjectionMoved) {
			return ctrl.Result{RequeueAfter: time.Millisecond}, nil
		}
		return ctrl.Result{}, err
	}
	if tunnelConfigCommitted && !pending && programmedCurrentGen {
		r.confirmTunnelConfigGate(cloudflareResult)
	}
	if compiled.ConformanceMode {
		observability.Default.SetConfigVersions(req.String(), 0, 0)
	}
	if err := r.patchHTTPRouteStatusesForIdentity(ctx, routes, statuses.HTTPRoutes, req.NamespacedName, gateway.UID, gateway.Generation, reconcileSeq, positiveStatusGuard); err != nil {
		if errors.Is(err, errGatewayGenerationSuperseded) {
			return ctrl.Result{}, nil
		}
		if errors.Is(err, errTunnelProjectionMoved) {
			return ctrl.Result{RequeueAfter: time.Millisecond}, nil
		}
		return ctrl.Result{}, err
	}
	if err := r.patchBackendTLSPolicyStatusesForIdentity(ctx, inputs.BackendTLSPolicies, statuses.BackendTLSPolicies, req.NamespacedName, gateway.UID, gateway.Generation, reconcileSeq, positiveStatusGuard); err != nil {
		if errors.Is(err, errGatewayGenerationSuperseded) {
			return ctrl.Result{}, nil
		}
		if errors.Is(err, errTunnelProjectionMoved) {
			return ctrl.Result{RequeueAfter: time.Millisecond}, nil
		}
		return ctrl.Result{}, err
	}

	if pending {
		return ctrl.Result{RequeueAfter: requeueDelay}, nil
	}
	requeue := cloudflareResult.requeue
	if !compiled.ConformanceMode && cloudflareResult.appliedAt != nil {
		requeue = convergedRequeue(r.Freshness, freshness.GradeTraffic, gatewayZeroFreshnessRequeue)
	}
	return ctrl.Result{RequeueAfter: requeue}, nil
}

func (r *GatewayReconciler) validateTunnelStillDirect(ctx context.Context, tunnelKey types.NamespacedName) error {
	var liveTunnel v1alpha1.CloudflareTunnel
	if err := r.directReader().Get(ctx, tunnelKey, &liveTunnel); err != nil {
		if apierrors.IsNotFound(err) {
			return fmt.Errorf("%w: CloudflareTunnel %s no longer exists", errTunnelProjectionMoved, tunnelKey)
		}
		return err
	}
	if liveTunnel.Spec.Configuration.Mode != v1alpha1.CloudflareTunnelConfigurationModeDirect {
		return fmt.Errorf("%w: CloudflareTunnel %s configuration mode is %s", errTunnelProjectionMoved, tunnelKey, liveTunnel.Spec.Configuration.Mode)
	}
	return nil
}

func (r *GatewayReconciler) rejectDirectTunnelAttachment(
	ctx context.Context,
	gateway *gatewayv1.Gateway,
	cfg *v1alpha1.GatewayClassConfig,
	reconcileSeq uint64,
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
	validateDirect := func(_ *gatewayv1.Gateway) error {
		return r.validateTunnelStillDirect(ctx, tunnelKey)
	}
	if clearErr := r.clearSnapshotForGatewayValidated(ctx, client.ObjectKeyFromObject(gateway), gateway, reconcileSeq, validateDirect); clearErr != nil {
		return false, clearErr
	}
	if err := r.retractGatewayDataplaneValidated(ctx, gateway, reconcileSeq, validateDirect); err != nil {
		return false, err
	}
	reason, acceptedMessage, programmedMessage := directTunnelRejection(tunnelKey)
	if err := r.rejectGatewayAdmission(ctx, gateway, reason, acceptedMessage, programmedMessage, reconcileSeq, validateDirect); err != nil {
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
	reconcileSeq uint64,
	statusGuard func(*gatewayv1.Gateway) error,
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
	if err := r.patchGatewayStatusForIdentity(ctx, client.ObjectKeyFromObject(gateway), gateway.UID, gateway.Generation, reconcileSeq, statusGuard, desired); err != nil {
		return err
	}
	r.forgetTunnelConfigGateIfWriter(ctx, gateway, nil)
	return nil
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
	return r.loadGatewayClassConfigWithReader(ctx, r.Client, gatewayClass)
}

func (r *GatewayReconciler) loadGatewayClassConfigWithReader(ctx context.Context, reader client.Reader, gatewayClass *gatewayv1.GatewayClass) (*v1alpha1.GatewayClassConfig, error) {
	ref := gatewayClass.Spec.ParametersRef
	if ref == nil {
		return defaultGatewayClassConfig(), nil
	}
	if string(ref.Group) != v1alpha1.Group || string(ref.Kind) != "GatewayClassConfig" {
		return nil, &invalidGatewayClassConfigError{message: fmt.Sprintf("the GatewayClass %q has unsupported parametersRef %s/%s", gatewayClass.Name, ref.Group, ref.Kind)}
	}

	var cfg v1alpha1.GatewayClassConfig
	if err := reader.Get(ctx, types.NamespacedName{Name: ref.Name}, &cfg); err != nil {
		if apierrors.IsNotFound(err) {
			return nil, &invalidGatewayClassConfigError{message: fmt.Sprintf("the GatewayClassConfig %q referenced by GatewayClass %q was not found", ref.Name, gatewayClass.Name)}
		}
		return nil, fmt.Errorf("get GatewayClassConfig %q: %w", ref.Name, err)
	}
	return &cfg, nil
}

func (r *GatewayReconciler) validateGatewayClassMissing(ctx context.Context, liveGW *gatewayv1.Gateway) error {
	if liveGW == nil {
		return nil
	}
	var liveClass gatewayv1.GatewayClass
	if err := r.directReader().Get(ctx, types.NamespacedName{Name: string(liveGW.Spec.GatewayClassName)}, &liveClass); err != nil {
		if apierrors.IsNotFound(err) {
			return nil
		}
		return err
	}
	return fmt.Errorf("%w: GatewayClass %s now exists", errTunnelProjectionMoved, liveGW.Spec.GatewayClassName)
}

func (r *GatewayReconciler) validateGatewayClassForeign(ctx context.Context, liveGW *gatewayv1.Gateway) error {
	if liveGW == nil {
		return nil
	}
	var liveClass gatewayv1.GatewayClass
	if err := r.directReader().Get(ctx, types.NamespacedName{Name: string(liveGW.Spec.GatewayClassName)}, &liveClass); err != nil {
		if apierrors.IsNotFound(err) {
			return fmt.Errorf("%w: GatewayClass %s no longer exists", errTunnelProjectionMoved, liveGW.Spec.GatewayClassName)
		}
		return err
	}
	if liveClass.Spec.ControllerName == gatewayapi.ControllerName {
		return fmt.Errorf("%w: GatewayClass %s controllerName moved to %s", errTunnelProjectionMoved, liveGW.Spec.GatewayClassName, gatewayapi.ControllerName)
	}
	return nil
}

func (r *GatewayReconciler) validateGatewayClassConfigInvalid(ctx context.Context, liveGW *gatewayv1.Gateway) error {
	if liveGW == nil {
		return nil
	}
	var liveClass gatewayv1.GatewayClass
	if err := r.directReader().Get(ctx, types.NamespacedName{Name: string(liveGW.Spec.GatewayClassName)}, &liveClass); err != nil {
		if apierrors.IsNotFound(err) {
			return fmt.Errorf("%w: GatewayClass %s no longer exists", errTunnelProjectionMoved, liveGW.Spec.GatewayClassName)
		}
		return err
	}
	if liveClass.Spec.ControllerName != gatewayapi.ControllerName {
		return fmt.Errorf("%w: GatewayClass %s controllerName moved to %s", errTunnelProjectionMoved, liveGW.Spec.GatewayClassName, liveClass.Spec.ControllerName)
	}
	if _, cfgErr := r.loadGatewayClassConfigWithReader(ctx, r.directReader(), &liveClass); cfgErr == nil {
		return fmt.Errorf("%w: GatewayClass %s parametersRef is now valid", errTunnelProjectionMoved, liveGW.Spec.GatewayClassName)
	} else if !isGatewayClassConfigInvalid(cfgErr) {
		return cfgErr
	}
	return nil
}

func (r *GatewayReconciler) validateGatewayClassAndConfigLive(
	ctx context.Context,
	gateway *gatewayv1.Gateway,
	observedClass *gatewayv1.GatewayClass,
	observedCfg *v1alpha1.GatewayClassConfig,
) error {
	if gateway == nil || observedClass == nil {
		return nil
	}
	var liveClass gatewayv1.GatewayClass
	className := string(gateway.Spec.GatewayClassName)
	if err := r.directReader().Get(ctx, types.NamespacedName{Name: className}, &liveClass); err != nil {
		if apierrors.IsNotFound(err) {
			return fmt.Errorf("%w: GatewayClass %s no longer exists", errTunnelProjectionMoved, className)
		}
		return err
	}
	if observedClass.UID != "" && liveClass.UID != "" && liveClass.UID != observedClass.UID {
		return fmt.Errorf("%w: GatewayClass %s UID changed", errTunnelProjectionMoved, className)
	}
	if liveClass.Spec.ControllerName != gatewayapi.ControllerName {
		return fmt.Errorf("%w: GatewayClass %s controllerName moved to %s", errTunnelProjectionMoved, className, liveClass.Spec.ControllerName)
	}
	if !reflect.DeepEqual(liveClass.Spec.ParametersRef, observedClass.Spec.ParametersRef) {
		return fmt.Errorf("%w: GatewayClass %s parametersRef changed", errTunnelProjectionMoved, className)
	}
	liveCfg, cfgErr := r.loadGatewayClassConfigWithReader(ctx, r.directReader(), &liveClass)
	if cfgErr != nil {
		if isGatewayClassConfigInvalid(cfgErr) {
			return fmt.Errorf("%w: %v", errTunnelProjectionMoved, cfgErr)
		}
		return cfgErr
	}
	if liveClass.Spec.ParametersRef != nil && observedCfg != nil {
		if observedCfg.UID != "" && liveCfg.UID != "" && liveCfg.UID != observedCfg.UID {
			return fmt.Errorf("%w: GatewayClassConfig %s UID changed", errTunnelProjectionMoved, liveCfg.Name)
		}
		if liveCfg.Generation != observedCfg.Generation || !reflect.DeepEqual(liveCfg.Spec, observedCfg.Spec) {
			return fmt.Errorf("%w: GatewayClassConfig %s changed", errTunnelProjectionMoved, liveCfg.Name)
		}
	}
	return nil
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
	return applications.Items, verifiedAUDSecrets(secrets, applications.Items, gateway), nil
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
		result[key] = gatewayapi.AUDSecret{
			AUD:           string(secret.Data[v1alpha1.AccessApplicationAUDSecretKey]),
			ApplicationID: string(secret.Data[v1alpha1.AccessApplicationIDSecretKey]),
			Ready:         string(secret.Data[accessApplicationAUDReadyKey]) == "true",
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

func (r *GatewayReconciler) ensureXDSClientCertificate(ctx context.Context, gateway *gatewayv1.Gateway) error {
	owner := metav1.NewControllerRef(gateway, schema.GroupVersion{Group: gatewayv1.GroupVersion.Group, Version: gatewayv1.GroupVersion.Version}.WithKind("Gateway"))
	if _, err := pki.EnsureClientCert(ctx, r.Client, client.ObjectKeyFromObject(gateway), *owner); err != nil {
		return fmt.Errorf("ensure xDS client certificate: %w", err)
	}
	return nil
}

func (r *GatewayReconciler) desiredResources(gateway *ir.Gateway, cfg *v1alpha1.GatewayClassConfig) ([]client.Object, error) {
	bootstrap, err := dataplane.BuildBootstrapConfigMap(gateway, cfg)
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
	networkPolicy := dataplane.BuildNetworkPolicy(gateway, cfg, r.OperatorNamespace)
	resources = append(resources, pdb, networkPolicy)
	if privateDNS := dataplane.BuildPrivateDNSConfigMap(gateway); privateDNS != nil {
		resources = append(resources, privateDNS)
	}
	return resources, nil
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

// isGatewayIdentityOrGenerationStale checks the uncached API reader at Reconcile
// entry so a cached stale Gateway (superseded generation, deleted/terminating
// object, or recreated UID) never provisions a default CloudflareTunnel or
// retracts/modifies cluster state belonging to a newer revision.
func (r *GatewayReconciler) isGatewayIdentityOrGenerationStale(ctx context.Context, key types.NamespacedName, observed *gatewayv1.Gateway) (bool, error) {
	if observed == nil {
		return false, nil
	}
	var live gatewayv1.Gateway
	if err := r.directReader().Get(ctx, key, &live); err != nil {
		if apierrors.IsNotFound(err) {
			confirmedDeleted, clearErr := r.clearSnapshotIfNotFound(ctx, key)
			if clearErr != nil {
				return false, clearErr
			}
			if confirmedDeleted {
				if audErr := r.clearAUDRevocationsForGateway(ctx, key); audErr != nil {
					return false, audErr
				}
			}
			return true, nil
		}
		return false, err
	}
	if !sameGatewayIdentity(observed, &live) || !live.DeletionTimestamp.IsZero() {
		return true, nil
	}
	if observed.Generation > 0 && live.Generation != observed.Generation {
		return true, nil
	}
	return false, nil
}

func (f *gatewayKeyFence) checkPublishedAuthorityLocked(live, observed *gatewayv1.Gateway, reconcileSeq uint64) error {
	if observed != nil && observed.UID != "" {
		if _, retired := f.retiredPublishedUIDs[observed.UID]; retired {
			return fmt.Errorf("%w: Gateway %s/%s UID %s was retired", errGatewayGenerationSuperseded, observed.Namespace, observed.Name, observed.UID)
		}
		if !sameGatewayIdentity(observed, live) {
			return fmt.Errorf("%w: live Gateway %s/%s UID moved since observation", errGatewayGenerationSuperseded, observed.Namespace, observed.Name)
		}
	}
	if live != nil && live.UID != "" {
		if _, retired := f.retiredPublishedUIDs[live.UID]; retired {
			return fmt.Errorf("%w: Gateway %s/%s UID %s was retired", errGatewayGenerationSuperseded, live.Namespace, live.Name, live.UID)
		}
		if f.lastPublishedUID != "" && f.lastPublishedUID != live.UID {
			recordRetiredFenceUID(&f.retiredPublishedUIDs, f.lastPublishedUID)
			f.lastPublishedUID = live.UID
			f.lastPublishedGen = 0
		}
	}
	if observed != nil && observed.Generation > 0 && f.lastPublishedGen > observed.Generation {
		return fmt.Errorf("%w: Gateway %s/%s generation %d behind published watermark %d", errGatewayGenerationSuperseded, observed.Namespace, observed.Name, observed.Generation, f.lastPublishedGen)
	}
	if reconcileSeq > 0 && f.lastPublishedSeq > 0 && reconcileSeq < f.lastPublishedSeq {
		return fmt.Errorf("%w: sequence %d behind published watermark %d", errTunnelProjectionMoved, reconcileSeq, f.lastPublishedSeq)
	}
	return nil
}

func (f *gatewayKeyFence) checkStatusAuthorityLocked(live *gatewayv1.Gateway, expectedUID types.UID, expectedGen int64, reconcileSeq uint64) error {
	if expectedUID != "" {
		if _, retired := f.retiredPublishedUIDs[expectedUID]; retired {
			return fmt.Errorf("%w: Gateway UID %s was retired", errGatewayGenerationSuperseded, expectedUID)
		}
	}
	if live != nil && live.UID != "" {
		if _, retired := f.retiredPublishedUIDs[live.UID]; retired {
			return fmt.Errorf("%w: Gateway %s/%s UID %s was retired", errGatewayGenerationSuperseded, live.Namespace, live.Name, live.UID)
		}
		if expectedUID != "" && f.lastPublishedUID != "" && f.lastPublishedUID != live.UID && expectedUID == f.lastPublishedUID {
			return fmt.Errorf("%w: Gateway %s/%s UID %s superseded", errGatewayGenerationSuperseded, live.Namespace, live.Name, expectedUID)
		}
		if f.lastPublishedUID == live.UID && expectedGen > 0 && f.lastPublishedGen > expectedGen {
			return fmt.Errorf("%w: Gateway %s/%s status generation %d behind published watermark %d", errGatewayGenerationSuperseded, live.Namespace, live.Name, expectedGen, f.lastPublishedGen)
		}
	}
	if reconcileSeq > 0 && f.lastPublishedSeq > 0 && reconcileSeq < f.lastPublishedSeq {
		return fmt.Errorf("%w: status sequence %d behind published watermark %d", errGatewayGenerationSuperseded, reconcileSeq, f.lastPublishedSeq)
	}
	return nil
}

func (f *gatewayKeyFence) recordPublishedLocked(live *gatewayv1.Gateway, reconcileSeq uint64) {
	if live != nil && live.UID != "" {
		if f.lastPublishedUID != "" && f.lastPublishedUID != live.UID {
			recordRetiredFenceUID(&f.retiredPublishedUIDs, f.lastPublishedUID)
			f.lastPublishedGen = 0
		}
		f.lastPublishedUID = live.UID
	}
	if live != nil && live.Generation > f.lastPublishedGen {
		f.lastPublishedGen = live.Generation
	}
	if reconcileSeq > f.lastPublishedSeq {
		f.lastPublishedSeq = reconcileSeq
		f.latestPublishedSeq.Store(reconcileSeq)
	}
}

func (f *gatewayKeyFence) clearPublishedSnapshotLocked(r *GatewayReconciler, key types.NamespacedName, live *gatewayv1.Gateway, reconcileSeq uint64, retireCurrent bool) {
	r.clearSnapshot(key)
	f.lastPublishedRoutesUID = ""
	f.lastPublishedForwardingRoutes = nil
	if retireCurrent {
		if f.lastPublishedUID != "" {
			recordRetiredFenceUID(&f.retiredPublishedUIDs, f.lastPublishedUID)
		}
		f.lastPublishedUID = ""
		f.lastPublishedGen = 0
		f.lastPublishedSeq = 0
		f.latestPublishedSeq.Store(0)
		return
	}
	if live != nil {
		f.recordPublishedLocked(live, reconcileSeq)
	}
}

func (r *GatewayReconciler) clearSnapshotIfNotFound(ctx context.Context, key types.NamespacedName) (bool, error) {
	fence := r.gatewayFence(key)
	fence.publishMu.Lock()
	defer fence.publishMu.Unlock()
	var live gatewayv1.Gateway
	if err := r.directReader().Get(ctx, key, &live); err == nil {
		return false, nil
	} else if !apierrors.IsNotFound(err) {
		return false, err
	}
	fence.clearPublishedSnapshotLocked(r, key, nil, 0, true)
	return true, nil
}

func (r *GatewayReconciler) clearSnapshotForGateway(ctx context.Context, key types.NamespacedName, observed *gatewayv1.Gateway, reconcileSeq uint64) error {
	return r.clearSnapshotForGatewayValidated(ctx, key, observed, reconcileSeq, nil)
}

func (r *GatewayReconciler) clearSnapshotForGatewayValidated(
	ctx context.Context,
	key types.NamespacedName,
	observed *gatewayv1.Gateway,
	reconcileSeq uint64,
	validate func(*gatewayv1.Gateway) error,
) error {
	fence := r.gatewayFence(key)
	fence.publishMu.Lock()
	defer fence.publishMu.Unlock()
	if observed != nil && observed.UID != "" {
		if _, retired := fence.retiredPublishedUIDs[observed.UID]; retired {
			return fmt.Errorf("%w: Gateway %s UID %s was retired", errGatewayGenerationSuperseded, key, observed.UID)
		}
	}
	var live gatewayv1.Gateway
	if err := r.directReader().Get(ctx, key, &live); err != nil {
		if apierrors.IsNotFound(err) {
			fence.clearPublishedSnapshotLocked(r, key, nil, 0, true)
			return nil
		}
		return err
	}
	if err := fence.checkPublishedAuthorityLocked(&live, observed, reconcileSeq); err != nil {
		return err
	}
	if observed != nil && observed.Generation > 0 && live.Generation != observed.Generation {
		return fmt.Errorf("%w: live Gateway %s generation moved since observation", errGatewayGenerationSuperseded, key)
	}
	if validate != nil {
		if err := validate(&live); err != nil {
			return err
		}
	}
	fence.clearPublishedSnapshotLocked(r, key, &live, reconcileSeq, false)
	return nil
}

func (r *GatewayReconciler) hasWithdrawnPublishedRoutes(key types.NamespacedName, gateway *gatewayv1.Gateway, desiredSnapshot *cachev3.Snapshot) bool {
	if gateway == nil || gateway.UID == "" {
		return false
	}
	fence := r.gatewayFence(key)
	fence.publishMu.Lock()
	defer fence.publishMu.Unlock()
	if fence.lastPublishedRoutesUID != gateway.UID || len(fence.lastPublishedForwardingRoutes) == 0 {
		return false
	}
	desiredRoutes := snapshotForwardingTargetKeys(desiredSnapshot)
	for priorKey, priorCount := range fence.lastPublishedForwardingRoutes {
		if desiredRoutes[priorKey] < priorCount {
			return true
		}
	}
	return false
}

// publishGatewaySnapshot serializes per-Gateway xDS snapshot writes in process
// and revalidates live Gateway, live CloudflareTunnel, and the UID-bound
// monotonic watermark right before calling Snapshots.SetSnapshot.
func (r *GatewayReconciler) publishGatewaySnapshot(
	ctx context.Context,
	key types.NamespacedName,
	gateway *gatewayv1.Gateway,
	compiled *ir.Gateway,
	translatedTunnel *v1alpha1.CloudflareTunnel,
	snapshot *cachev3.Snapshot,
	reconcileSeq uint64,
) error {
	return r.publishGatewaySnapshotValidated(ctx, key, gateway, compiled, translatedTunnel, snapshot, reconcileSeq, nil)
}

func (r *GatewayReconciler) publishGatewaySnapshotValidated(
	ctx context.Context,
	key types.NamespacedName,
	gateway *gatewayv1.Gateway,
	compiled *ir.Gateway,
	translatedTunnel *v1alpha1.CloudflareTunnel,
	snapshot *cachev3.Snapshot,
	reconcileSeq uint64,
	prePublishGuard func() error,
) error {
	fence := r.gatewayFence(key)
	fence.publishMu.Lock()
	defer fence.publishMu.Unlock()

	var liveGateway gatewayv1.Gateway
	if err := r.directReader().Get(ctx, key, &liveGateway); err != nil {
		if apierrors.IsNotFound(err) {
			return fmt.Errorf("%w: Gateway %s no longer exists", errGatewayGenerationSuperseded, key)
		}
		return err
	}
	if err := fence.checkPublishedAuthorityLocked(&liveGateway, gateway, reconcileSeq); err != nil {
		return err
	}
	if gateway != nil {
		if !sameGatewayIdentity(gateway, &liveGateway) || !liveGateway.DeletionTimestamp.IsZero() ||
			(gateway.Generation > 0 && liveGateway.Generation != gateway.Generation) {
			return fmt.Errorf("%w: live Gateway %s moved before xDS publication", errGatewayGenerationSuperseded, key)
		}
	}

	if compiled != nil && !compiled.ConformanceMode && translatedTunnel != nil {
		var currentTunnel *v1alpha1.CloudflareTunnel
		if compiled.UID != "" {
			var err error
			currentTunnel, err = r.validateGatewayTunnelWriter(ctx, compiled, translatedTunnel)
			if err != nil {
				if errors.Is(err, errGatewayGenerationSuperseded) {
					return err
				}
				return fmt.Errorf("%w: %v", errTunnelProjectionMoved, err)
			}
		} else {
			var liveTunnel v1alpha1.CloudflareTunnel
			if err := r.directReader().Get(ctx, client.ObjectKeyFromObject(translatedTunnel), &liveTunnel); err != nil {
				if apierrors.IsNotFound(err) {
					return fmt.Errorf("%w: CloudflareTunnel %s no longer exists", errTunnelProjectionMoved, client.ObjectKeyFromObject(translatedTunnel))
				}
				return err
			}
			currentTunnel = &liveTunnel
		}
		if tunnelTranslationStale(compiled, translatedTunnel, currentTunnel) {
			return fmt.Errorf("%w: CloudflareTunnel %s changed before xDS publication", errTunnelProjectionMoved, client.ObjectKeyFromObject(translatedTunnel))
		}
	}

	if prePublishGuard != nil {
		if err := prePublishGuard(); err != nil {
			return err
		}
	}

	if err := r.Snapshots.SetSnapshot(ctx, key.String(), snapshot); err != nil {
		return err
	}
	fence.recordPublishedLocked(&liveGateway, reconcileSeq)
	fence.lastPublishedRoutesUID = liveGateway.UID
	fence.lastPublishedForwardingRoutes = snapshotForwardingTargetKeys(snapshot)
	return nil
}

// retractGatewayDataplane scales the dataplane Deployment of a retracted
// Gateway to zero so a cleared snapshot cannot keep serving traffic through
// full replicas. A missing Deployment is success. A Deployment controlled by
// a different owner — including a recreated Gateway with a different UID — is
// left untouched and surfaced through the log and a Warning event; the
// rejection still completes because mutating foreign workloads is never safe.
// Transient API failures are returned so the caller retries.
func (r *GatewayReconciler) retractGatewayDataplane(ctx context.Context, gateway *gatewayv1.Gateway) error {
	return r.retractGatewayDataplaneValidated(ctx, gateway, 0, nil)
}

func (r *GatewayReconciler) retractGatewayDataplaneForGeneration(ctx context.Context, gateway *gatewayv1.Gateway, reconcileSeq uint64) error {
	return r.retractGatewayDataplaneValidated(ctx, gateway, reconcileSeq, nil)
}

func (r *GatewayReconciler) retractGatewayDataplaneValidated(
	ctx context.Context,
	gateway *gatewayv1.Gateway,
	reconcileSeq uint64,
	validate func(*gatewayv1.Gateway) error,
) error {
	if gateway == nil || gateway.UID == "" {
		// Only an exact, non-empty Gateway UID may authorize scaling: without
		// one there is no ownership to prove, so the dataplane stays untouched.
		return nil
	}
	gatewayKey := client.ObjectKeyFromObject(gateway)
	key := types.NamespacedName{
		Namespace: gateway.Namespace,
		Name:      dataplane.ResourceName(&ir.Gateway{Key: gatewayKey}),
	}
	expected := metav1.NewControllerRef(gateway, schema.GroupVersion{Group: gatewayv1.GroupVersion.Group, Version: gatewayv1.GroupVersion.Version}.WithKind("Gateway"))
	fence := r.gatewayFence(gatewayKey)
	return retry.RetryOnConflict(retry.DefaultRetry, func() error {
		var deployment appsv1.Deployment
		depExists := true
		if err := r.directReader().Get(ctx, key, &deployment); err != nil {
			if apierrors.IsNotFound(err) {
				depExists = false
			} else {
				return fmt.Errorf("get dataplane Deployment %s: %w", key, err)
			}
		}
		fence.publishMu.Lock()
		defer fence.publishMu.Unlock()
		var liveGateway gatewayv1.Gateway
		if err := r.directReader().Get(ctx, gatewayKey, &liveGateway); err != nil {
			if apierrors.IsNotFound(err) {
				return fmt.Errorf("%w: Gateway %s no longer exists", errGatewayGenerationSuperseded, gatewayKey)
			}
			return err
		}
		if err := fence.checkPublishedAuthorityLocked(&liveGateway, gateway, reconcileSeq); err != nil {
			return err
		}
		if !liveGateway.DeletionTimestamp.IsZero() && gateway.DeletionTimestamp.IsZero() {
			return fmt.Errorf("%w: Gateway %s is deleting", errGatewayGenerationSuperseded, gatewayKey)
		}
		if gateway.Generation > 0 && liveGateway.Generation != gateway.Generation {
			return fmt.Errorf("%w: live Gateway %s generation %d != %d", errGatewayGenerationSuperseded, gatewayKey, liveGateway.Generation, gateway.Generation)
		}
		if validate != nil {
			if err := validate(&liveGateway); err != nil {
				return err
			}
		}
		if !depExists {
			return nil
		}
		if !sameControllerIdentity(metav1.GetControllerOf(&deployment), expected) {
			ctrl.LoggerFrom(ctx).Info(
				"Leaving dataplane Deployment untouched during Gateway retraction: not controlled by this Gateway UID",
				"gateway", gatewayKey, "gatewayUID", gateway.UID, "deployment", key,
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
		if err := r.Patch(ctx, &deployment, client.MergeFromWithOptions(before, client.MergeFromWithOptimisticLock{})); err != nil {
			if apierrors.IsNotFound(err) {
				return nil
			}
			return fmt.Errorf("scale dataplane Deployment %s to zero: %w", key, err)
		}
		return nil
	})
}

func hasForwardingHostname(hostnames []v1alpha1.CloudflareTunnelHostnameStatus) bool {
	for _, entry := range hostnames {
		if entry.Guard != v1alpha1.HostnameGuardBlocked {
			return true
		}
	}
	return false
}

func hasRetainedRevocationDomains(domains []ir.ProtectionDomain) bool {
	for _, domain := range domains {
		if domain.Guard == ir.GuardBlocked && domain.BlockReason == ir.BlockReasonRevocation {
			return true
		}
	}
	return false
}

func hasPublicRetainedRevocationDomains(domains []ir.ProtectionDomain) bool {
	for _, domain := range domains {
		if domain.Guard == ir.GuardBlocked && domain.BlockReason == ir.BlockReasonRevocation && domain.Exposure != ir.ExposurePrivate {
			return true
		}
	}
	return false
}

func needsRejectedGatewayTunnelSync(compiled *ir.Gateway, tunnel *v1alpha1.CloudflareTunnel, account *v1alpha1.CloudflareAccount) bool {
	if compiled == nil || tunnel == nil {
		return false
	}
	if hasForwardingHostname(tunnel.Status.Hostnames) || len(tunnel.Status.LegacyCarveOuts) > 0 {
		return true
	}
	retained := hasRetainedRevocationDomains(compiled.Domains)
	// Rejected Gateways holding Public revocation claims must always keep the
	// cloudflared freshness/drift gate active rather than short-circuiting once
	// Blocked is written; reconcileCloudflaredConfiguration skips remote reads
	// while the gate is fresh and repairs/holds drift once expired or swept.
	if hasPublicRetainedRevocationDomains(compiled.Domains) && account != nil && compiled.Cloudflare != nil {
		return true
	}
	// Refresh ConfigApplied=False/GatewayInvalid ObservedGeneration when a
	// Tunnel spec change bumps Tunnel.Generation without changing hostnames or
	// listeners so Private revocation acknowledgment does not stall.
	if retained && !hasPublicRetainedRevocationDomains(compiled.Domains) && !revocationDrainedGatewayInvalid(tunnel) {
		return true
	}
	desiredHostnames := desiredTunnelHostnames(compiled, tunnel.Status.ConfigVersion.Applied)
	desiredListeners := desiredTunnelListeners(compiled, tunnel)
	return !apiequality.Semantic.DeepEqual(tunnel.Status.Hostnames, desiredHostnames) ||
		!apiequality.Semantic.DeepEqual(tunnel.Status.Listeners, desiredListeners)
}

func tunnelTranslationStale(compiled *ir.Gateway, translated, current *v1alpha1.CloudflareTunnel) bool {
	if compiled == nil || translated == nil || current == nil {
		return false
	}
	if translated.UID != current.UID ||
		translated.Generation != current.Generation ||
		tunnelConfigurationMode(translated) != tunnelConfigurationMode(current) ||
		translated.Status.TunnelID != current.Status.TunnelID ||
		translated.Status.AccountID != current.Status.AccountID ||
		translated.Status.GatewayUID != current.Status.GatewayUID ||
		localRefName(translated.Status.GatewayRef) != localRefName(current.Status.GatewayRef) {
		return true
	}
	if gatewayapi.TunnelPromotionCommitted(translated) != gatewayapi.TunnelPromotionCommitted(current) {
		return true
	}
	if !apiequality.Semantic.DeepEqual(translated.Status.LegacyCarveOuts, current.Status.LegacyCarveOuts) ||
		!apiequality.Semantic.DeepEqual(translated.Status.Hostnames, current.Status.Hostnames) ||
		!apiequality.Semantic.DeepEqual(translated.Status.Listeners, current.Status.Listeners) ||
		!tunnelConfigVersionProjectionEqual(translated.Status.ConfigVersion, current.Status.ConfigVersion) {
		return true
	}
	if hasShadowOnlyDomains(compiled) && gatewayapi.TunnelPromotionCommitted(current) {
		desiredHash, err := desiredCloudflareConfigHash(compiled)
		if err == nil && desiredHash != "" && current.Status.ConfigVersion.DesiredHash == desiredHash {
			return true
		}
	}
	return false
}

func (r *GatewayReconciler) gatewayDataplaneDrained(ctx context.Context, gateway *gatewayv1.Gateway) (bool, error) {
	if gateway == nil || gateway.UID == "" {
		return false, nil
	}
	reader := r.directReader()
	key := types.NamespacedName{
		Namespace: gateway.Namespace,
		Name:      dataplane.ResourceName(&ir.Gateway{Key: client.ObjectKeyFromObject(gateway)}),
	}
	var deployment appsv1.Deployment
	if err := reader.Get(ctx, key, &deployment); err != nil {
		if !apierrors.IsNotFound(err) {
			return false, fmt.Errorf("get dataplane Deployment %s: %w", key, err)
		}
	} else {
		expected := metav1.NewControllerRef(gateway, schema.GroupVersion{Group: gatewayv1.GroupVersion.Group, Version: gatewayv1.GroupVersion.Version}.WithKind("Gateway"))
		if !sameControllerIdentity(metav1.GetControllerOf(&deployment), expected) {
			return false, nil
		}
		if deployment.Spec.Replicas == nil || *deployment.Spec.Replicas != 0 {
			return false, nil
		}
		if deployment.Status.ObservedGeneration < deployment.Generation {
			return false, nil
		}
		if deployment.Status.Replicas != 0 ||
			deployment.Status.ReadyReplicas != 0 ||
			deployment.Status.UpdatedReplicas != 0 ||
			deployment.Status.AvailableReplicas != 0 ||
			deployment.Status.UnavailableReplicas != 0 ||
			(deployment.Status.TerminatingReplicas != nil && *deployment.Status.TerminatingReplicas != 0) {
			return false, nil
		}
	}

	var pods corev1.PodList
	if err := reader.List(ctx, &pods, client.InNamespace(gateway.Namespace)); err != nil {
		return false, fmt.Errorf("list dataplane Pods for Gateway %s: %w", key, err)
	}
	gwLabel := dataplane.GatewayLabelValueForKey(gateway.Namespace, gateway.Name)
	stdLabel := dataplane.StandardGatewayLabelValue(gateway.Name)
	managedBy := gateway.Namespace + "/" + gateway.Name
	for i := range pods.Items {
		pod := &pods.Items[i]
		if pod.Labels[dataplane.GatewayLabelKey] != gwLabel &&
			pod.Labels[dataplane.StandardGatewayLabelKey] != stdLabel &&
			pod.Annotations[dataplane.ManagedByLabelKey] != managedBy {
			continue
		}
		if pod.Status.Phase != corev1.PodSucceeded && pod.Status.Phase != corev1.PodFailed {
			return false, nil
		}
	}
	return true, nil
}

func (r *GatewayReconciler) syncRejectedGatewayTunnelRevocationValidated(
	ctx context.Context,
	compiled *ir.Gateway,
	gateway *gatewayv1.Gateway,
	tunnel *v1alpha1.CloudflareTunnel,
	account *v1alpha1.CloudflareAccount,
	privateState privatePrerequisiteResult,
	prePutGuard func() error,
) (time.Duration, bool, error) {
	if !needsRejectedGatewayTunnelSync(compiled, tunnel, account) {
		return 0, false, nil
	}
	currentTunnel, err := r.validateGatewayTunnelWriter(ctx, compiled, tunnel)
	if err != nil {
		return 0, false, err
	}
	if !needsRejectedGatewayTunnelSync(compiled, currentTunnel, account) {
		return 0, false, nil
	}
	drained, err := r.gatewayDataplaneDrained(ctx, gateway)
	if err != nil {
		return 0, false, err
	}
	if !drained {
		return programmedRequeue, false, nil
	}

	config := currentTunnel.Status.ConfigVersion
	now := metav1.NewTime(r.gatewayNow())
	driftCondition := gatewayTunnelCondition(currentTunnel, v1alpha1.CloudflareTunnelConditionDriftDetected, metav1.ConditionFalse, "Synchronized", "Cloudflare Tunnel configuration matches the applied state", now)
	if existingDrift := meta.FindStatusCondition(currentTunnel.Status.Conditions, v1alpha1.CloudflareTunnelConditionDriftDetected); existingDrift != nil {
		driftCondition = gatewayTunnelCondition(currentTunnel, v1alpha1.CloudflareTunnelConditionDriftDetected, existingDrift.Status, existingDrift.Reason, existingDrift.Message, now)
	}
	var requeueAfter time.Duration
	var cloudflareResult cloudflareConfigResult
	confirmGate := false
	if hasPublicRetainedRevocationDomains(compiled.Domains) {
		if account == nil || compiled.Cloudflare == nil {
			return programmedRequeue, false, nil
		}
		cloudflareResult, err = r.reconcileCloudflaredConfigurationValidated(ctx, compiled, currentTunnel, account, prePutGuard)
		defer r.Invalidator.EndLifetime(cloudflareResult.verifiedTok)
		if err != nil {
			return 0, false, err
		}
		if cloudflareResult.version > 0 {
			config.Desired = cloudflareResult.version
			config.DesiredHash = cloudflareResult.hash
		}
		if cloudflareResult.appliedAt != nil {
			config.AppliedAt = cloudflareResult.appliedAt
		}
		config.Remote = cloudflareResult.remoteVersion
		config.CreatedAt = cloudflareResult.remoteCreatedAt
		if cloudflareResult.drift {
			driftCondition = gatewayTunnelCondition(currentTunnel, v1alpha1.CloudflareTunnelConditionDriftDetected, metav1.ConditionTrue, "OutOfBandChangeDetected", cloudflareResult.message, now)
		} else if cloudflareResult.appliedAt != nil {
			driftCondition = gatewayTunnelCondition(currentTunnel, v1alpha1.CloudflareTunnelConditionDriftDetected, metav1.ConditionFalse, "Synchronized", "Cloudflare Tunnel configuration matches the applied state", now)
		}
		if cloudflareResult.pending != "" || cloudflareResult.held || cloudflareResult.version <= 0 {
			if cloudflareResult.held {
				if clearErr := r.clearCommittedLegacyCarveOutsVerified(ctx, compiled, currentTunnel); clearErr != nil {
					return 0, false, clearErr
				}
				legacyCarveOuts := currentTunnel.Status.LegacyCarveOuts
				if gatewayapi.TunnelPromotionCommitted(currentTunnel) {
					legacyCarveOuts = nil
				}
				listeners := desiredTunnelListeners(compiled, currentTunnel)
				conditions := []metav1.Condition{
					gatewayTunnelCondition(currentTunnel, v1alpha1.CloudflareTunnelConditionConfigApplied, metav1.ConditionFalse, "DriftHold", cloudflareResult.message, now),
					privateListenerCondition(compiled, privateState, now),
					driftCondition,
				}
				if err := r.patchTunnelGatewayStatus(ctx, compiled, currentTunnel, config, currentTunnel.Status.Hostnames, listeners, legacyCarveOuts, conditions...); err != nil {
					return 0, false, err
				}
			}
			return programmedRequeue, false, nil
		}
		// Remote edge ingress is now deny-only and the owned dataplane has zero
		// running or terminating Pods, so advance Applied to acknowledge Blocked.
		config.Applied = cloudflareResult.version
		requeueAfter = cloudflareResult.requeue
		confirmGate = config.Applied > 0 && config.Applied == config.Desired
	}

	if err := r.clearCommittedLegacyCarveOutsVerified(ctx, compiled, currentTunnel); err != nil {
		return 0, false, err
	}
	hostnames := desiredTunnelHostnames(compiled, config.Applied)
	listeners := desiredTunnelListeners(compiled, currentTunnel)
	conditions := []metav1.Condition{
		gatewayTunnelCondition(currentTunnel, v1alpha1.CloudflareTunnelConditionConfigApplied, metav1.ConditionFalse, "GatewayInvalid", "Gateway configuration is invalid; dataplane retracted", now),
		privateListenerCondition(compiled, privateState, now),
		driftCondition,
	}
	if err := r.patchTunnelGatewayStatus(ctx, compiled, currentTunnel, config, hostnames, listeners, nil, conditions...); err != nil {
		return 0, false, err
	}
	if confirmGate {
		r.confirmTunnelConfigGate(cloudflareResult)
	}
	return requeueAfter, confirmGate, nil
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

func (r *GatewayReconciler) validateGatewayTunnelUnprogrammed(
	ctx context.Context,
	liveGW *gatewayv1.Gateway,
	cfg *v1alpha1.GatewayClassConfig,
	expectedBlock *tunnelProgrammingBlock,
	checkRetract, requireRetract bool,
) error {
	if cfg == nil || cfg.Spec.ConformanceMode || liveGW == nil {
		return nil
	}
	tunnelName, _, supported := referencedTunnelName(liveGW)
	if !supported {
		return nil
	}
	if tunnelName == "" {
		tunnelName = liveGW.Name
	}
	tunnelKey := types.NamespacedName{Namespace: liveGW.Namespace, Name: tunnelName}
	var liveTunnel v1alpha1.CloudflareTunnel
	if err := r.directReader().Get(ctx, tunnelKey, &liveTunnel); err != nil {
		if apierrors.IsNotFound(err) {
			if expectedBlock != nil || (checkRetract && !requireRetract) {
				return fmt.Errorf("%w: CloudflareTunnel %s no longer exists", errTunnelProjectionMoved, tunnelKey)
			}
			return nil
		}
		return err
	}
	if tunnelConfigurationMode(&liveTunnel) != v1alpha1.CloudflareTunnelConfigurationModeGateway {
		if expectedBlock != nil || (checkRetract && !requireRetract) {
			return fmt.Errorf("%w: CloudflareTunnel %s configuration mode moved to %s", errTunnelProjectionMoved, tunnelKey, liveTunnel.Spec.Configuration.Mode)
		}
		return nil
	}
	selected, _, waitingForDrain, err := selectLiveTunnelGateway(ctx, r.directReader(), &liveTunnel)
	if err != nil {
		return err
	}
	liveBlock := gatewayTunnelProgrammingBlock(liveGW, &liveTunnel, selected, waitingForDrain)
	if expectedBlock != nil {
		if liveBlock == nil {
			return fmt.Errorf("%w: CloudflareTunnel %s programming block cleared", errTunnelProjectionMoved, tunnelKey)
		}
		if liveBlock.retractDataplane != expectedBlock.retractDataplane ||
			liveBlock.terminal != expectedBlock.terminal ||
			liveBlock.message != expectedBlock.message {
			return fmt.Errorf("%w: CloudflareTunnel %s programming block changed", errTunnelProjectionMoved, tunnelKey)
		}
		return nil
	}
	if liveBlock != nil {
		return fmt.Errorf("%w: CloudflareTunnel %s now reports a programming block", errTunnelProjectionMoved, tunnelKey)
	}
	accountName := liveTunnel.Spec.AccountRef.Name
	if accountName == "" {
		return nil
	}
	var liveAccount v1alpha1.CloudflareAccount
	if err := r.directReader().Get(ctx, types.NamespacedName{Name: accountName}, &liveAccount); err != nil {
		if apierrors.IsNotFound(err) {
			if checkRetract && !requireRetract {
				return fmt.Errorf("%w: CloudflareAccount %s not found", errTunnelProjectionMoved, accountName)
			}
			return nil
		}
		return err
	}
	return fmt.Errorf("%w: CloudflareTunnel %s is now ready for programming", errTunnelProjectionMoved, tunnelKey)
}

// reportCloudflareUnprogrammed records a translated Gateway that cannot be
// programmed in Cloudflare mode: it withdraws the published snapshot and
// addresses, optionally retracts the Gateway's own dataplane, and still
// patches the translated Gateway, HTTPRoute, and BackendTLSPolicy status.
func (r *GatewayReconciler) reportCloudflareUnprogrammed(
	ctx context.Context,
	key types.NamespacedName,
	gateway *gatewayv1.Gateway,
	cfg *v1alpha1.GatewayClassConfig,
	routes []gatewayv1.HTTPRoute,
	policies []gatewayv1.BackendTLSPolicy,
	statuses *gatewayapi.Statuses,
	expectedBlock *tunnelProgrammingBlock,
	fallbackMessage string,
	retractDataplane bool,
	reconcileSeq uint64,
) error {
	message := fallbackMessage
	if expectedBlock != nil {
		message = expectedBlock.message
		retractDataplane = expectedBlock.retractDataplane
	}
	validateUnprogrammed := func(liveGW *gatewayv1.Gateway) error {
		return r.validateGatewayTunnelUnprogrammed(ctx, liveGW, cfg, expectedBlock, true, retractDataplane)
	}
	if clearErr := r.clearSnapshotForGatewayValidated(ctx, key, gateway, reconcileSeq, validateUnprogrammed); clearErr != nil {
		return clearErr
	}
	statuses.Gateway.Addresses = nil
	r.setCloudflareProgrammedStatus(&statuses.Gateway, gateway, false, message, nil)
	if retractDataplane {
		if err := r.retractGatewayDataplaneValidated(ctx, gateway, reconcileSeq, validateUnprogrammed); err != nil {
			return err
		}
	}
	if err := r.patchGatewayStatusForIdentity(ctx, key, gateway.UID, gateway.Generation, reconcileSeq, validateUnprogrammed, statuses.Gateway); err != nil {
		return err
	}
	r.forgetTunnelConfigGateIfWriter(ctx, gateway, nil)
	if err := r.patchHTTPRouteStatusesForIdentity(ctx, routes, statuses.HTTPRoutes, key, gateway.UID, gateway.Generation, reconcileSeq, validateUnprogrammed); err != nil {
		return err
	}
	return r.patchBackendTLSPolicyStatusesForIdentity(ctx, policies, statuses.BackendTLSPolicies, key, gateway.UID, gateway.Generation, reconcileSeq, validateUnprogrammed)
}

func (r *GatewayReconciler) rejectDirectModeTunnel(
	ctx context.Context,
	key types.NamespacedName,
	gateway *gatewayv1.Gateway,
	tunnel *v1alpha1.CloudflareTunnel,
	reconcileSeq uint64,
) (bool, error) {
	if tunnel == nil || tunnel.Spec.Configuration.Mode != v1alpha1.CloudflareTunnelConfigurationModeDirect {
		return false, nil
	}
	tunnelKey := client.ObjectKeyFromObject(tunnel)
	validateDirect := func(_ *gatewayv1.Gateway) error {
		return r.validateTunnelStillDirect(ctx, tunnelKey)
	}
	if clearErr := r.clearSnapshotForGatewayValidated(ctx, key, gateway, reconcileSeq, validateDirect); clearErr != nil {
		return false, clearErr
	}
	reason, acceptedMessage, programmedMessage := directTunnelRejection(tunnelKey)
	if err := r.retractGatewayDataplaneValidated(ctx, gateway, reconcileSeq, validateDirect); err != nil {
		return false, err
	}
	if err := r.rejectGatewayAdmission(ctx, gateway, reason, acceptedMessage, programmedMessage, reconcileSeq, validateDirect); err != nil {
		return false, err
	}
	return true, nil
}

func (r *GatewayReconciler) checkShadowDataplaneWait(ctx context.Context, compiled *ir.Gateway, snapshotVersion string) (string, error) {
	nodeIDs, terminatingPods, err := r.dataplaneEnvoyAndTerminatingPods(ctx, compiled)
	if err != nil {
		return "", err
	}
	switch {
	case len(terminatingPods) > 0:
		return "Waiting for terminating dataplane Pods before updating Cloudflare Tunnel ingress: " + strings.Join(terminatingPods, ", "), nil
	case len(nodeIDs) > 0 && !r.Snapshots.IsACKedForNodes(compiled.Key.String(), snapshotVersion, nodeIDs):
		return "Waiting for Envoy dataplane to acknowledge xDS snapshot before updating Cloudflare Tunnel ingress", nil
	default:
		return "", nil
	}
}

func (r *GatewayReconciler) holdForShadowDataplaneWait(
	ctx context.Context,
	compiled *ir.Gateway,
	tunnel *v1alpha1.CloudflareTunnel,
	gateway *gatewayv1.Gateway,
	routes []gatewayv1.HTTPRoute,
	policies []gatewayv1.BackendTLSPolicy,
	statuses *gatewayapi.Statuses,
	reconcileSeq uint64,
	waitMsg string,
) (ctrl.Result, error) {
	if err := r.demoteTunnelConfigApplied(ctx, compiled, tunnel, r.gatewayNow(), "Pending", waitMsg); err != nil {
		if errors.Is(err, errGatewayGenerationSuperseded) {
			return ctrl.Result{}, nil
		}
		if errors.Is(err, errTunnelProjectionMoved) {
			return ctrl.Result{RequeueAfter: time.Millisecond}, nil
		}
		return ctrl.Result{}, err
	}
	statuses.Gateway.Addresses = tunnelGatewayAddresses(compiled, tunnel)
	r.setCloudflareProgrammedStatus(&statuses.Gateway, gateway, false, waitMsg, nil)
	gatewayKey := client.ObjectKeyFromObject(gateway)
	if err := r.patchGatewayStatusForIdentity(ctx, gatewayKey, gateway.UID, gateway.Generation, reconcileSeq, nil, statuses.Gateway); err != nil {
		if errors.Is(err, errGatewayGenerationSuperseded) {
			return ctrl.Result{}, nil
		}
		if errors.Is(err, errTunnelProjectionMoved) {
			return ctrl.Result{RequeueAfter: time.Millisecond}, nil
		}
		return ctrl.Result{}, err
	}
	if err := r.patchHTTPRouteStatusesForIdentity(ctx, routes, statuses.HTTPRoutes, gatewayKey, gateway.UID, gateway.Generation, reconcileSeq, nil); err != nil {
		if errors.Is(err, errGatewayGenerationSuperseded) {
			return ctrl.Result{}, nil
		}
		if errors.Is(err, errTunnelProjectionMoved) {
			return ctrl.Result{RequeueAfter: time.Millisecond}, nil
		}
		return ctrl.Result{}, err
	}
	if err := r.patchBackendTLSPolicyStatusesForIdentity(ctx, policies, statuses.BackendTLSPolicies, gatewayKey, gateway.UID, gateway.Generation, reconcileSeq, nil); err != nil {
		if errors.Is(err, errGatewayGenerationSuperseded) {
			return ctrl.Result{}, nil
		}
		if errors.Is(err, errTunnelProjectionMoved) {
			return ctrl.Result{RequeueAfter: time.Millisecond}, nil
		}
		return ctrl.Result{}, err
	}
	return ctrl.Result{RequeueAfter: programmedRequeue}, nil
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
	reconcileSeq uint64,
	compileErr error,
) error {
	if demoteErr := r.demoteTunnelConfigApplied(ctx, compiled, tunnel, r.gatewayNow(), "ConfigurationError", compileErr.Error()); demoteErr != nil {
		if errors.Is(demoteErr, errGatewayGenerationSuperseded) || errors.Is(demoteErr, errTunnelProjectionMoved) {
			return demoteErr
		}
		return fmt.Errorf("%w (recording ConfigApplied=False also failed: %v)", compileErr, demoteErr)
	}
	return r.handleGatewayCompileFailure(ctx, key, gateway, routes, policies, statuses, reconcileSeq, compileErr.Error(), compileErr.Error(), compileErr)
}

func (r *GatewayReconciler) handleSnapshotBuildFailure(
	ctx context.Context,
	key types.NamespacedName,
	gateway *gatewayv1.Gateway,
	routes []gatewayv1.HTTPRoute,
	policies []gatewayv1.BackendTLSPolicy,
	statuses *gatewayapi.Statuses,
	reconcileSeq uint64,
	buildErr error,
) error {
	return r.handleGatewayCompileFailure(
		ctx, key, gateway, routes, policies, statuses, reconcileSeq,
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
	reconcileSeq uint64,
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
	if err := r.patchGatewayStatusForIdentity(ctx, key, gateway.UID, gateway.Generation, reconcileSeq, nil, statuses.Gateway); err != nil {
		if errors.Is(err, errGatewayGenerationSuperseded) {
			return nil
		}
		if errors.Is(err, errTunnelProjectionMoved) {
			return err
		}
		return errors.Join(buildErr, err)
	}
	r.forgetTunnelConfigGateIfWriter(ctx, gateway, nil)
	if err := r.patchHTTPRouteStatusesForIdentity(ctx, routes, statuses.HTTPRoutes, key, gateway.UID, gateway.Generation, reconcileSeq, nil); err != nil {
		if errors.Is(err, errGatewayGenerationSuperseded) {
			return nil
		}
		if errors.Is(err, errTunnelProjectionMoved) {
			return err
		}
		return errors.Join(buildErr, err)
	}
	if err := r.patchBackendTLSPolicyStatusesForIdentity(ctx, policies, statuses.BackendTLSPolicies, key, gateway.UID, gateway.Generation, reconcileSeq, nil); err != nil {
		if errors.Is(err, errGatewayGenerationSuperseded) {
			return nil
		}
		if errors.Is(err, errTunnelProjectionMoved) {
			return err
		}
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
	key types.NamespacedName,
	gateway *gatewayv1.Gateway,
	statuses *gatewayapi.Statuses,
	object client.Object,
	reconcileSeq uint64,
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

	before := meta.FindStatusCondition(gateway.Status.Conditions, string(gatewayv1.GatewayConditionProgrammed))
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

	if err := r.patchGatewayStatusForIdentity(ctx, key, gateway.UID, gateway.Generation, reconcileSeq, nil, statuses.Gateway); err != nil {
		if errors.Is(err, errGatewayGenerationSuperseded) {
			return nil
		}
		return errors.Join(rejection, err)
	}
	r.forgetTunnelConfigGateIfWriter(ctx, gateway, nil)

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
			string(gatewayv1.GatewayConditionAccepted): {},
		},
		"",
		"",
		"",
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
			},
			"",
			"",
			"",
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
		if programmedType != "" && condition.Type == programmedType {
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
	if programmedType != "" && !programmedFound {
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
// before calling patchGatewayStatus so an admission-only update never
// republishes stale Programmed, listener Programmed, or Addresses while leaving
// the caller's status intact for downstream programming updates.
func (r *GatewayReconciler) patchGatewayAdmissionStatus(ctx context.Context, key types.NamespacedName, desired gatewayv1.GatewayStatus) error {
	return r.patchGatewayAdmissionStatusForIdentity(ctx, key, "", 0, 0, desired)
}

func (r *GatewayReconciler) patchGatewayAdmissionStatusForIdentity(ctx context.Context, key types.NamespacedName, expectedUID types.UID, generation int64, reconcileSeq uint64, desired gatewayv1.GatewayStatus) error {
	admission := *desired.DeepCopy()
	admission.Addresses = nil
	meta.RemoveStatusCondition(&admission.Conditions, string(gatewayv1.GatewayConditionProgrammed))
	for index := range admission.Listeners {
		meta.RemoveStatusCondition(&admission.Listeners[index].Conditions, string(gatewayv1.ListenerConditionProgrammed))
	}
	_, err := r.patchGatewayStatusWithOptionsChecked(ctx, key, admission, generation, generation, expectedUID, reconcileSeq, nil)
	return err
}

func (r *GatewayReconciler) patchGatewayStatusForIdentity(ctx context.Context, key types.NamespacedName, expectedUID types.UID, expectedGeneration int64, reconcileSeq uint64, statusGuard func(*gatewayv1.Gateway) error, desired gatewayv1.GatewayStatus) error {
	_, err := r.patchGatewayStatusWithOptionsChecked(ctx, key, desired, 0, expectedGeneration, expectedUID, reconcileSeq, statusGuard)
	return err
}

func (r *GatewayReconciler) patchGatewayStatusForIdentityChecked(ctx context.Context, key types.NamespacedName, expectedUID types.UID, expectedGeneration int64, reconcileSeq uint64, statusGuard func(*gatewayv1.Gateway) error, desired gatewayv1.GatewayStatus) (bool, error) {
	return r.patchGatewayStatusWithOptionsChecked(ctx, key, desired, 0, expectedGeneration, expectedUID, reconcileSeq, statusGuard)
}

func (r *GatewayReconciler) patchGatewayStatusForGeneration(ctx context.Context, key types.NamespacedName, expectedGeneration int64, desired gatewayv1.GatewayStatus) error {
	_, err := r.patchGatewayStatusWithOptionsChecked(ctx, key, desired, 0, expectedGeneration, "", 0, nil)
	return err
}

func (r *GatewayReconciler) patchGatewayStatus(ctx context.Context, key types.NamespacedName, desired gatewayv1.GatewayStatus) error {
	_, err := r.patchGatewayStatusChecked(ctx, key, "", 0, desired)
	return err
}

func (r *GatewayReconciler) patchGatewayStatusChecked(ctx context.Context, key types.NamespacedName, expectedUID types.UID, expectedGen int64, desired gatewayv1.GatewayStatus) (bool, error) {
	return r.patchGatewayStatusWithOptionsChecked(ctx, key, desired, 0, expectedGen, expectedUID, 0, nil)
}

func (r *GatewayReconciler) isGatewayGenerationSuperseded(ctx context.Context, key types.NamespacedName, expectedGeneration int64) (bool, error) {
	if expectedGeneration <= 0 {
		return false, nil
	}
	var current gatewayv1.Gateway
	if err := r.directReader().Get(ctx, key, &current); err != nil {
		if apierrors.IsNotFound(err) {
			return false, nil
		}
		return false, err
	}
	return current.Generation > expectedGeneration, nil
}

func (r *GatewayReconciler) withGatewayStatusWriteLock(
	ctx context.Context,
	key types.NamespacedName,
	expectedUID types.UID,
	expectedGeneration int64,
	reconcileSeq uint64,
	statusGuard func(*gatewayv1.Gateway) error,
	fn func() (types.UID, int64, error),
) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	fence := r.gatewayFence(key)
	fence.statusWriteMu.Lock()
	defer fence.statusWriteMu.Unlock()
	if expectedUID != "" {
		if _, retired := fence.retiredStatusUIDs[expectedUID]; retired {
			return fmt.Errorf("%w: Gateway %s UID %s was retired", errGatewayGenerationSuperseded, key, expectedUID)
		}
	}
	if expectedUID != "" || expectedGeneration > 0 || reconcileSeq > 0 || statusGuard != nil {
		var live gatewayv1.Gateway
		if err := r.directReader().Get(ctx, key, &live); err != nil {
			if apierrors.IsNotFound(err) {
				if fence.lastStatusUID != "" {
					recordRetiredFenceUID(&fence.retiredStatusUIDs, fence.lastStatusUID)
				}
				fence.lastStatusUID = ""
				fence.lastStatusGen = 0
				fence.lastStatusSeq = 0
				if expectedUID != "" || expectedGeneration > 0 {
					return fmt.Errorf("%w: Gateway %s no longer exists", errGatewayGenerationSuperseded, key)
				}
			} else {
				return err
			}
		} else {
			if expectedUID != "" && live.UID != expectedUID {
				return fmt.Errorf("%w: Gateway %s UID changed (%s != %s)", errGatewayGenerationSuperseded, key, live.UID, expectedUID)
			}
			if live.UID != "" {
				if fence.lastStatusUID != "" && fence.lastStatusUID != live.UID {
					recordRetiredFenceUID(&fence.retiredStatusUIDs, fence.lastStatusUID)
					fence.lastStatusUID = live.UID
					fence.lastStatusGen = 0
				} else if fence.lastStatusUID == "" {
					fence.lastStatusUID = live.UID
				}
			}
			if expectedGeneration > 0 && fence.lastStatusGen > expectedGeneration {
				return fmt.Errorf("%w: Gateway %s status generation %d behind watermark %d", errGatewayGenerationSuperseded, key, expectedGeneration, fence.lastStatusGen)
			}
			if reconcileSeq > 0 {
				if fence.lastStatusSeq > 0 && reconcileSeq < fence.lastStatusSeq {
					return fmt.Errorf("%w: Gateway %s status sequence %d behind watermark %d", errGatewayGenerationSuperseded, key, reconcileSeq, fence.lastStatusSeq)
				}
				if pubSeq := fence.latestPublishedSeq.Load(); pubSeq > 0 && reconcileSeq < pubSeq {
					return fmt.Errorf("%w: Gateway %s status sequence %d behind published watermark %d", errGatewayGenerationSuperseded, key, reconcileSeq, pubSeq)
				}
			}
			if statusGuard != nil {
				if err := statusGuard(&live); err != nil {
					return err
				}
			}
		}
	}
	writtenUID, writtenGen, err := fn()
	if err != nil {
		return err
	}
	if writtenUID != "" {
		if fence.lastStatusUID != "" && fence.lastStatusUID != writtenUID {
			recordRetiredFenceUID(&fence.retiredStatusUIDs, fence.lastStatusUID)
			fence.lastStatusGen = 0
		}
		fence.lastStatusUID = writtenUID
	}
	if writtenGen > fence.lastStatusGen {
		fence.lastStatusGen = writtenGen
	}
	if reconcileSeq > fence.lastStatusSeq {
		fence.lastStatusSeq = reconcileSeq
	}
	return nil
}

func (r *GatewayReconciler) validateLiveGatewayForChildStatus(
	ctx context.Context,
	gatewayKey types.NamespacedName,
	expectedUID types.UID,
	expectedGeneration int64,
	reconcileSeq uint64,
	statusGuard func(*gatewayv1.Gateway) error,
) (types.UID, error) {
	if expectedGeneration <= 0 && expectedUID == "" && reconcileSeq == 0 && statusGuard == nil {
		return "", nil
	}
	var current gatewayv1.Gateway
	if err := r.directReader().Get(ctx, gatewayKey, &current); err != nil {
		if apierrors.IsNotFound(err) {
			return "", fmt.Errorf("%w: Gateway %s no longer exists", errGatewayGenerationSuperseded, gatewayKey)
		}
		return "", err
	}
	if !current.DeletionTimestamp.IsZero() {
		return "", fmt.Errorf("%w: Gateway %s is deleting", errGatewayGenerationSuperseded, gatewayKey)
	}
	if expectedUID != "" && current.UID != expectedUID {
		return "", fmt.Errorf("%w: Gateway %s UID %s != %s", errGatewayGenerationSuperseded, gatewayKey, current.UID, expectedUID)
	}
	if expectedGeneration > 0 && current.Generation != expectedGeneration {
		return "", fmt.Errorf("%w: Gateway %s generation %d != %d", errGatewayGenerationSuperseded, gatewayKey, current.Generation, expectedGeneration)
	}
	if err := r.gatewayFence(gatewayKey).checkStatusAuthorityLocked(&current, expectedUID, expectedGeneration, reconcileSeq); err != nil {
		return "", err
	}
	if statusGuard != nil {
		if err := statusGuard(&current); err != nil {
			return "", err
		}
	}
	return current.UID, nil
}

func (r *GatewayReconciler) patchGatewayStatusWithOptionsChecked(
	ctx context.Context,
	key types.NamespacedName,
	desired gatewayv1.GatewayStatus,
	preserveGeneration, expectedGeneration int64,
	expectedUID types.UID,
	reconcileSeq uint64,
	statusGuard func(*gatewayv1.Gateway) error,
) (bool, error) {
	lockGen := expectedGeneration
	if lockGen <= 0 {
		lockGen = preserveGeneration
	}
	now := metav1.Now()
	if r.Now != nil {
		now = metav1.NewTime(r.Now())
	}
	admissionOnly := meta.FindStatusCondition(desired.Conditions, string(gatewayv1.GatewayConditionProgrammed)) == nil
	deleted := false
	stale := false
	var liveGen int64
	var patched gatewayv1.GatewayStatus
	err := r.withGatewayStatusWriteLock(ctx, key, expectedUID, lockGen, reconcileSeq, statusGuard, func() (types.UID, int64, error) {
		var observedUID types.UID
		var observedGen int64
		reader := client.Reader(r.Client)
		if preserveGeneration > 0 || expectedGeneration > 0 || expectedUID != "" || reconcileSeq > 0 || statusGuard != nil || admissionOnly {
			reader = r.directReader()
		}
		fence := r.gatewayFence(key)
		if retryErr := retry.RetryOnConflict(retry.DefaultRetry, func() error {
			if ctxErr := ctx.Err(); ctxErr != nil {
				return ctxErr
			}
			// Lock ordering invariant: statusWriteMu -> publishMu. Linearizing the
			// final Gateway/authority/dependency validation with Status().Patch prevents
			// a concurrent snapshot publication or withdrawal from advancing the
			// watermark between validation and the optimistic API PATCH.
			fence.publishMu.Lock()
			defer fence.publishMu.Unlock()
			var current gatewayv1.Gateway
			if err := reader.Get(ctx, key, &current); err != nil {
				if apierrors.IsNotFound(err) {
					if expectedUID != "" || expectedGeneration > 0 {
						return fmt.Errorf("%w: Gateway %s no longer exists", errGatewayGenerationSuperseded, key)
					}
					deleted = true
					return nil
				}
				return err
			}
			if expectedUID != "" && current.UID != expectedUID {
				return fmt.Errorf("%w: Gateway %s UID %s != %s", errGatewayGenerationSuperseded, key, current.UID, expectedUID)
			}
			if expectedGeneration > 0 && current.Generation != expectedGeneration {
				return fmt.Errorf("%w: Gateway %s generation %d != %d", errGatewayGenerationSuperseded, key, current.Generation, expectedGeneration)
			}
			if preserveGeneration > 0 && current.Generation > preserveGeneration {
				return fmt.Errorf("%w: Gateway %s generation %d > %d", errGatewayGenerationSuperseded, key, current.Generation, preserveGeneration)
			}
			if err := fence.checkStatusAuthorityLocked(&current, expectedUID, lockGen, reconcileSeq); err != nil {
				return err
			}
			if statusGuard != nil {
				if err := statusGuard(&current); err != nil {
					return err
				}
			}
			observedUID = current.UID
			observedGen = current.Generation
			liveGen = current.Generation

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
			var prevProg *metav1.Condition
			if !admissionOnly {
				prevProg = meta.FindStatusCondition(current.Status.Conditions, string(gatewayv1.GatewayConditionProgrammed))
			}
			merged.Conditions = make([]metav1.Condition, 0, len(current.Status.Conditions)+len(desired.Conditions))
			for _, condition := range desired.Conditions {
				if _, owned := ownedGatewayConditions[condition.Type]; owned {
					if !admissionOnly && condition.Type == string(gatewayv1.GatewayConditionProgrammed) {
						condition.LastTransitionTime = monotonicProgrammedTransitionTime(condition, prevProg, now)
					}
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
					var prevListenerProg *metav1.Condition
					if !admissionOnly && currentListener != nil {
						prevListenerProg = meta.FindStatusCondition(currentListener.Conditions, string(gatewayv1.ListenerConditionProgrammed))
					}
					merged.Listeners[i].Conditions = make([]metav1.Condition, 0, len(desired.Listeners[i].Conditions))
					for _, condition := range desired.Listeners[i].Conditions {
						if _, owned := ownedListenerConditions[condition.Type]; owned {
							if !admissionOnly && condition.Type == string(gatewayv1.ListenerConditionProgrammed) {
								condition.LastTransitionTime = monotonicProgrammedTransitionTime(condition, prevListenerProg, now)
							}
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
		}); retryErr != nil {
			return "", 0, retryErr
		}
		if deleted {
			return "", 0, nil
		}
		return observedUID, observedGen, nil
	})
	if err != nil {
		return false, err
	}
	if deleted {
		observability.Default.DeleteGateway(key.String())
		return false, nil
	}
	if stale {
		return false, nil
	}
	condition := meta.FindStatusCondition(patched.Conditions, string(gatewayv1.GatewayConditionProgrammed))
	observability.Default.SetGatewayProgrammed(key.String(), condition != nil && condition.Status == metav1.ConditionTrue)
	if admissionOnly {
		return false, nil
	}
	return conditionTrueForGeneration(patched.Conditions, string(gatewayv1.GatewayConditionProgrammed), liveGen), nil
}

func monotonicProgrammedTransitionTime(desired metav1.Condition, prev *metav1.Condition, now metav1.Time) metav1.Time {
	if prev == nil {
		return desired.LastTransitionTime
	}
	if prev.Status == desired.Status {
		return prev.LastTransitionTime
	}
	if desired.LastTransitionTime.Before(&prev.LastTransitionTime) {
		if now.Before(&prev.LastTransitionTime) {
			return prev.LastTransitionTime
		}
		return now
	}
	return desired.LastTransitionTime
}

func (r *GatewayReconciler) patchHTTPRouteStatuses(
	ctx context.Context,
	routes []gatewayv1.HTTPRoute,
	desired map[types.NamespacedName]gatewayv1.HTTPRouteStatus,
	gatewayKey types.NamespacedName,
) error {
	return r.patchHTTPRouteStatusesForIdentity(ctx, routes, desired, gatewayKey, "", 0, 0, nil)
}

func (r *GatewayReconciler) patchHTTPRouteStatusesForGeneration(
	ctx context.Context,
	routes []gatewayv1.HTTPRoute,
	desired map[types.NamespacedName]gatewayv1.HTTPRouteStatus,
	gatewayKey types.NamespacedName,
	expectedGatewayGeneration int64,
) error {
	return r.patchHTTPRouteStatusesForIdentity(ctx, routes, desired, gatewayKey, "", expectedGatewayGeneration, 0, nil)
}

func mergeHTTPRouteParents(existing, desired []gatewayv1.RouteParentStatus, routeNamespace string, gatewayKey types.NamespacedName) []gatewayv1.RouteParentStatus {
	parents := make([]gatewayv1.RouteParentStatus, 0, len(existing)+len(desired))
	for _, parent := range existing {
		if parent.ControllerName != gatewayapi.ControllerName || !parentRefTargetsGateway(parent.ParentRef, routeNamespace, gatewayKey) {
			parents = append(parents, parent)
		}
	}
	for _, parent := range desired {
		if parent.ControllerName == gatewayapi.ControllerName && parentRefTargetsGateway(parent.ParentRef, routeNamespace, gatewayKey) {
			parents = append(parents, parent)
		}
	}
	return parents
}

func mergeBackendTLSPolicyAncestors(existing, desired []gatewayv1.PolicyAncestorStatus, policyNamespace string, gatewayKey types.NamespacedName) []gatewayv1.PolicyAncestorStatus {
	ancestors := make([]gatewayv1.PolicyAncestorStatus, 0, len(existing)+len(desired))
	for _, ancestor := range existing {
		if ancestor.ControllerName != gatewayapi.ControllerName || !parentRefTargetsGateway(ancestor.AncestorRef, policyNamespace, gatewayKey) {
			ancestors = append(ancestors, ancestor)
		}
	}
	for _, ancestor := range desired {
		if ancestor.ControllerName == gatewayapi.ControllerName && parentRefTargetsGateway(ancestor.AncestorRef, policyNamespace, gatewayKey) {
			ancestors = append(ancestors, ancestor)
		}
	}
	return ancestors
}

func (r *GatewayReconciler) patchHTTPRouteStatusesForIdentity(
	ctx context.Context,
	routes []gatewayv1.HTTPRoute,
	desired map[types.NamespacedName]gatewayv1.HTTPRouteStatus,
	gatewayKey types.NamespacedName,
	expectedGatewayUID types.UID,
	expectedGatewayGeneration int64,
	reconcileSeq uint64,
	statusGuard func(*gatewayv1.Gateway) error,
) error {
	pendingIndices := make([]int, 0, len(routes))
	for index := range routes {
		route := &routes[index]
		key := client.ObjectKeyFromObject(route)
		desiredStatus, hasDesired := desired[key]
		if !hasDesired && !hasControllerParentForGateway(route.Status.Parents, route.Namespace, gatewayKey) {
			continue
		}
		if reflect.DeepEqual(route.Status.Parents, mergeHTTPRouteParents(route.Status.Parents, desiredStatus.Parents, route.Namespace, gatewayKey)) {
			continue
		}
		pendingIndices = append(pendingIndices, index)
	}
	if len(pendingIndices) == 0 {
		return nil
	}
	return r.withGatewayStatusWriteLock(ctx, gatewayKey, expectedGatewayUID, expectedGatewayGeneration, reconcileSeq, statusGuard, func() (types.UID, int64, error) {
		var observedUID types.UID
		fence := r.gatewayFence(gatewayKey)
		for _, index := range pendingIndices {
			route := &routes[index]
			key := client.ObjectKeyFromObject(route)
			desiredStatus := desired[key]
			if err := retry.RetryOnConflict(retry.DefaultRetry, func() error {
				if ctxErr := ctx.Err(); ctxErr != nil {
					return ctxErr
				}
				fence.publishMu.Lock()
				defer fence.publishMu.Unlock()
				var current gatewayv1.HTTPRoute
				if err := r.directReader().Get(ctx, key, &current); err != nil {
					return client.IgnoreNotFound(err)
				}
				liveUID, err := r.validateLiveGatewayForChildStatus(ctx, gatewayKey, expectedGatewayUID, expectedGatewayGeneration, reconcileSeq, statusGuard)
				if err != nil {
					return err
				}
				if liveUID != "" {
					observedUID = liveUID
				}
				parents := mergeHTTPRouteParents(current.Status.Parents, desiredStatus.Parents, route.Namespace, gatewayKey)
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
				return "", 0, err
			}
		}
		if observedUID == "" {
			observedUID = expectedGatewayUID
		}
		return observedUID, expectedGatewayGeneration, nil
	})
}

func (r *GatewayReconciler) patchBackendTLSPolicyStatuses(
	ctx context.Context,
	policies []gatewayv1.BackendTLSPolicy,
	desired map[types.NamespacedName]gatewayv1.PolicyStatus,
	gatewayKey types.NamespacedName,
) error {
	return r.patchBackendTLSPolicyStatusesForIdentity(ctx, policies, desired, gatewayKey, "", 0, 0, nil)
}

func (r *GatewayReconciler) patchBackendTLSPolicyStatusesForGeneration(
	ctx context.Context,
	policies []gatewayv1.BackendTLSPolicy,
	desired map[types.NamespacedName]gatewayv1.PolicyStatus,
	gatewayKey types.NamespacedName,
	expectedGatewayGeneration int64,
) error {
	return r.patchBackendTLSPolicyStatusesForIdentity(ctx, policies, desired, gatewayKey, "", expectedGatewayGeneration, 0, nil)
}

func (r *GatewayReconciler) patchBackendTLSPolicyStatusesForIdentity(
	ctx context.Context,
	policies []gatewayv1.BackendTLSPolicy,
	desired map[types.NamespacedName]gatewayv1.PolicyStatus,
	gatewayKey types.NamespacedName,
	expectedGatewayUID types.UID,
	expectedGatewayGeneration int64,
	reconcileSeq uint64,
	statusGuard func(*gatewayv1.Gateway) error,
) error {
	pendingIndices := make([]int, 0, len(policies))
	for index := range policies {
		policy := &policies[index]
		key := client.ObjectKeyFromObject(policy)
		desiredStatus, hasDesired := desired[key]
		if !hasDesired && !hasControllerAncestorForGateway(policy.Status.Ancestors, policy.Namespace, gatewayKey) {
			continue
		}
		if reflect.DeepEqual(policy.Status.Ancestors, mergeBackendTLSPolicyAncestors(policy.Status.Ancestors, desiredStatus.Ancestors, policy.Namespace, gatewayKey)) {
			continue
		}
		pendingIndices = append(pendingIndices, index)
	}
	if len(pendingIndices) == 0 {
		return nil
	}
	return r.withGatewayStatusWriteLock(ctx, gatewayKey, expectedGatewayUID, expectedGatewayGeneration, reconcileSeq, statusGuard, func() (types.UID, int64, error) {
		var observedUID types.UID
		fence := r.gatewayFence(gatewayKey)
		for _, index := range pendingIndices {
			policy := &policies[index]
			key := client.ObjectKeyFromObject(policy)
			desiredStatus := desired[key]
			if err := retry.RetryOnConflict(retry.DefaultRetry, func() error {
				if ctxErr := ctx.Err(); ctxErr != nil {
					return ctxErr
				}
				fence.publishMu.Lock()
				defer fence.publishMu.Unlock()
				var current gatewayv1.BackendTLSPolicy
				if err := r.directReader().Get(ctx, key, &current); err != nil {
					return client.IgnoreNotFound(err)
				}
				liveUID, err := r.validateLiveGatewayForChildStatus(ctx, gatewayKey, expectedGatewayUID, expectedGatewayGeneration, reconcileSeq, statusGuard)
				if err != nil {
					return err
				}
				if liveUID != "" {
					observedUID = liveUID
				}
				ancestors := mergeBackendTLSPolicyAncestors(current.Status.Ancestors, desiredStatus.Ancestors, policy.Namespace, gatewayKey)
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
				return "", 0, err
			}
		}
		if observedUID == "" {
			observedUID = expectedGatewayUID
		}
		return observedUID, expectedGatewayGeneration, nil
	})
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

// migrateGatewayCreateOwnership converts the Update managedFields entry that
// Create records for gatewayFieldManager into an Apply entry, so later
// server-side applies can remove fields the object was created with. Only
// objects carrying the Update entry without any Apply entry are migrated;
// objects already applied by an earlier controller version keep their
// ownership unchanged. The JSON patch touches only the gatewayFieldManager
// entry and does not pin resourceVersion, so concurrent writes by other
// managers neither conflict nor get dropped. If the entry moved between the
// read and the patch, the object is re-read and the patch retried a small
// bounded number of times.
func migrateGatewayCreateOwnership(ctx context.Context, kube client.Client, object client.Object) error {
	candidate := object
	var lastErr error
	for range 3 {
		index := -1
		migrated := false
		for i, entry := range candidate.GetManagedFields() {
			if entry.Manager != gatewayFieldManager {
				continue
			}
			switch entry.Operation {
			case metav1.ManagedFieldsOperationApply:
				migrated = true
			case metav1.ManagedFieldsOperationUpdate:
				if entry.Subresource == "" && index < 0 {
					index = i
				}
			}
		}
		if migrated || index < 0 {
			return nil
		}
		ops := []map[string]any{
			{"op": "test", "path": fmt.Sprintf("/metadata/managedFields/%d/manager", index), "value": gatewayFieldManager},
			{"op": "test", "path": fmt.Sprintf("/metadata/managedFields/%d/operation", index), "value": string(metav1.ManagedFieldsOperationUpdate)},
			{"op": "replace", "path": fmt.Sprintf("/metadata/managedFields/%d/operation", index), "value": string(metav1.ManagedFieldsOperationApply)},
		}
		patch, err := json.Marshal(ops)
		if err != nil {
			return fmt.Errorf("compute %T %s field ownership migration: %w", object, client.ObjectKeyFromObject(object), err)
		}
		lastErr = kube.Patch(ctx, candidate, client.RawPatch(types.JSONPatchType, patch))
		if lastErr == nil {
			// Keep the caller's object current so a following Apply does not
			// reuse the pre-patch resourceVersion.
			object.SetResourceVersion(candidate.GetResourceVersion())
			object.SetManagedFields(candidate.GetManagedFields())
			return nil
		}
		fresh := candidate.DeepCopyObject().(client.Object)
		if err := kube.Get(ctx, client.ObjectKeyFromObject(candidate), fresh); err != nil {
			return fmt.Errorf("re-read %T %s for field ownership migration: %w", object, client.ObjectKeyFromObject(object), err)
		}
		candidate = fresh
	}
	return fmt.Errorf("migrate %T %s field ownership to server-side apply: %w", object, client.ObjectKeyFromObject(object), rejectDataplaneMutation(lastErr))
}

func replaceGatewayServicePorts(
	ctx context.Context,
	kube client.Client,
	current *corev1.Service,
	desired *corev1.Service,
) (bool, error) {
	ports := append([]corev1.ServicePort(nil), desired.Spec.Ports...)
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
	if reflect.DeepEqual(current.Spec.Ports, ports) {
		return false, nil
	}
	before := current.DeepCopy()
	current.Spec.Ports = ports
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

func (r *GatewayReconciler) registerFieldIndexers(mgr ctrl.Manager) error {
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
	if err := mgr.GetFieldIndexer().IndexField(context.Background(), &gatewayv1.Gateway{}, gatewayClassNameIndex, func(object client.Object) []string {
		return []string{string(object.(*gatewayv1.Gateway).Spec.GatewayClassName)}
	}); err != nil {
		return fmt.Errorf("index Gateway GatewayClass: %w", err)
	}
	if err := mgr.GetFieldIndexer().IndexField(context.Background(), &gatewayv1.GatewayClass{}, gatewayClassConfigIndex, func(object client.Object) []string {
		return gatewayClassConfigKeys(object.(*gatewayv1.GatewayClass))
	}); err != nil {
		return fmt.Errorf("index GatewayClass parametersRef: %w", err)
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
	return nil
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
	if err := r.registerFieldIndexers(mgr); err != nil {
		return err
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
		Watches(&corev1.Namespace{}, handler.EnqueueRequestsFromMapFunc(r.mapNamespaceToGateways)).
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
		blder = blder.WatchesRawSource(source.Channel(r.SweepEvents, handler.EnqueueRequestsFromMapFunc(func(ctx context.Context, object client.Object) []reconcile.Request {
			reqs := r.mapTunnelToGateways(ctx, object)
			if r.onSweepEnqueue != nil {
				r.onSweepEnqueue(reqs)
			}
			return reqs
		})))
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
		if _, managed := managedClasses[gateway.Spec.GatewayClassName]; managed && gatewayUsesNamespaceSelector(gateway) {
			selected = append(selected, *gateway)
		}
	}
	return requestsFromGateways(selected)
}

func gatewayUsesNamespaceSelector(gateway *gatewayv1.Gateway) bool {
	for _, listener := range gateway.Spec.Listeners {
		if listener.AllowedRoutes != nil &&
			listener.AllowedRoutes.Namespaces != nil &&
			listener.AllowedRoutes.Namespaces.From != nil &&
			*listener.AllowedRoutes.Namespaces.From == gatewayv1.NamespacesFromSelector {
			return true
		}
	}
	return false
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
				if err := r.latchAUDRevocation(ctx, secret); err != nil {
					ctrl.LoggerFrom(ctx).Error(err, "Unable to persist AUD revocation latch", "secret", client.ObjectKeyFromObject(secret))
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
	return r.updateAUDRevocations(ctx, client.ObjectKeyFromObject(tunnel), func(current *v1alpha1.CloudflareTunnel) {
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
			return
		}
		current.Status.AUDRevocations = append(current.Status.AUDRevocations, v1alpha1.CloudflareAUDRevocationLatch{
			Application:    applicationKey,
			ApplicationUID: application.UID,
			Token:          token,
			LatchedAt:      metav1.NewTime(r.gatewayNow()),
		})
	})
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
// of one CloudflareTunnel, retrying the whole read-modify-write on
// resourceVersion conflicts so a latch is never silently lost (G3).
func (r *GatewayReconciler) updateAUDRevocations(ctx context.Context, key types.NamespacedName, mutate func(*v1alpha1.CloudflareTunnel)) error {
	return retry.RetryOnConflict(retry.DefaultBackoff, func() error {
		var current v1alpha1.CloudflareTunnel
		if err := r.directReader().Get(ctx, key, &current); err != nil {
			return err
		}
		mutate(&current)
		return r.Status().Update(ctx, &current)
	})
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
	// Latches recorded after this snapshot was read carry a token above the
	// ceiling and are never released or pruned by this pass.
	ceiling := tunnel.Status.AUDRevocationSequence

	latchesByApp := make(map[string]v1alpha1.CloudflareAUDRevocationLatch, len(tunnel.Status.AUDRevocations))
	for _, latch := range tunnel.Status.AUDRevocations {
		latchesByApp[latch.Application] = latch
	}

	active := make(map[string]struct{}, len(inputs.AccessApplications))
	activeUIDs := make(map[string]types.UID, len(inputs.AccessApplications))
	toRelease := make(map[string]int64)
	for index := range inputs.AccessApplications {
		application := &inputs.AccessApplications[index]
		appKey := client.ObjectKeyFromObject(application).String()
		active[appKey] = struct{}{}
		activeUIDs[appKey] = application.UID
		latch, latched := latchesByApp[appKey]
		if !latched || latch.ApplicationUID != application.UID {
			continue
		}
		if audRevocationApplied(tunnel, appKey) {
			toRelease[appKey] = latch.Token
			continue
		}
		namespacedName := types.NamespacedName{Namespace: application.Namespace, Name: application.Name}
		handoff := inputs.AUDSecrets[namespacedName]
		handoff.Ready = false
		inputs.AUDSecrets[namespacedName] = handoff
	}

	toPrune := make(map[string]int64)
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

	if len(toRelease) == 0 && len(toPrune) == 0 {
		return nil
	}

	// CAS on the persisted token: a latch re-created after this snapshot was
	// read carries a different token and is kept, so a concurrent revocation
	// can never be released or pruned by a stale pass.
	return r.updateAUDRevocations(ctx, client.ObjectKeyFromObject(tunnel), func(current *v1alpha1.CloudflareTunnel) {
		filtered := current.Status.AUDRevocations[:0]
		for _, entry := range current.Status.AUDRevocations {
			if token, release := toRelease[entry.Application]; release && entry.Token == token {
				continue
			}
			if token, prune := toPrune[entry.Application]; prune && entry.Token == token {
				continue
			}
			filtered = append(filtered, entry)
		}
		current.Status.AUDRevocations = filtered
	})
}

// clearAUDRevocationsForGateway removes the persisted AUD revocation latches
// of every CloudflareTunnel bound to a confirmed-deleted Gateway. If a live
// Gateway now occupies key (such as a concurrent replacement or cached-NotFound
// skew), latches owned by that live Gateway UID are preserved.
func (r *GatewayReconciler) clearAUDRevocationsForGateway(ctx context.Context, key types.NamespacedName) error {
	var liveGW gatewayv1.Gateway
	liveExists := false
	if err := r.directReader().Get(ctx, key, &liveGW); err == nil {
		liveExists = true
	} else if !apierrors.IsNotFound(err) {
		return fmt.Errorf("revalidate Gateway %s before clearing AUD revocations: %w", key, err)
	}
	var tunnels v1alpha1.CloudflareTunnelList
	if err := r.directReader().List(ctx, &tunnels, client.InNamespace(key.Namespace)); err != nil {
		return fmt.Errorf("list CloudflareTunnels for AUD revocation cleanup: %w", err)
	}
	for index := range tunnels.Items {
		tunnel := &tunnels.Items[index]
		bound := tunnel.Name == key.Name
		if tunnel.Status.GatewayRef != nil {
			bound = tunnel.Status.GatewayRef.Name == key.Name
		}
		if !bound || len(tunnel.Status.AUDRevocations) == 0 {
			continue
		}
		if liveExists && (tunnel.Status.GatewayUID == "" || tunnel.Status.GatewayUID == liveGW.UID) {
			continue
		}
		if err := r.updateAUDRevocations(ctx, client.ObjectKeyFromObject(tunnel), func(current *v1alpha1.CloudflareTunnel) {
			var curGW gatewayv1.Gateway
			if getErr := r.directReader().Get(ctx, key, &curGW); getErr == nil {
				if current.Status.GatewayUID == "" || current.Status.GatewayUID == curGW.UID {
					return
				}
			} else if !apierrors.IsNotFound(getErr) {
				return
			}
			current.Status.AUDRevocations = nil
		}); err != nil {
			return err
		}
	}
	return nil
}

func audRevocationApplied(tunnel *v1alpha1.CloudflareTunnel, application string) bool {
	if tunnel == nil || tunnel.Status.ConfigVersion.Applied <= 0 {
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

func (r *GatewayReconciler) mapDeviceSettingsToGateways(ctx context.Context, object client.Object) []reconcile.Request {
	settings, ok := object.(*v1alpha1.DeviceSettings)
	if !ok {
		return nil
	}
	if settings.Name != "default" || !settings.DeletionTimestamp.IsZero() ||
		effectivePrivateManagementPolicy(settings.Spec.ManagementPolicy) != v1alpha1.ManagementPolicyManaged ||
		settings.Status.ObservedGeneration != settings.Generation ||
		!conditionTrueForGeneration(settings.Status.Conditions, v1alpha1.DeviceSettingsConditionAccepted, settings.Generation) {
		return nil
	}
	var account v1alpha1.CloudflareAccount
	if err := r.Get(ctx, types.NamespacedName{Name: settings.Spec.AccountRef.Name}, &account); err != nil {
		return nil
	}
	var namespace corev1.Namespace
	if err := r.Get(ctx, types.NamespacedName{Name: settings.Namespace}, &namespace); err != nil ||
		!authz.Evaluate(&account, &namespace, authz.Request{PlatformObject: true}).Allowed {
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
			kind = targetKind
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
