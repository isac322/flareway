/*
Copyright 2026 The Flareway Authors.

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
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/go-logr/logr"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/manager"
	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"

	v1alpha1 "github.com/isac322/flareway/api/v1alpha1"
	"github.com/isac322/flareway/internal/authz"
	"github.com/isac322/flareway/internal/dataplane"
	"github.com/isac322/flareway/internal/gatewayapi"
	"github.com/isac322/flareway/internal/ir"
	"github.com/isac322/flareway/internal/xds/pki"
)

const (
	defaultXDSClientCertCheckInterval = time.Hour
	defaultXDSClientCertRetryInterval = time.Minute
)

// XDSClientAdoptionObserver inspects live xDS connections and streams to verify
// whether running Envoy Pods have rotated onto activeCA, and selectively closes
// lagging connections so Envoy reloads projected Secrets.
type XDSClientAdoptionObserver interface {
	CheckClientCAAdoption(activeCA *x509.Certificate, requiredNodeIDs map[string][]string) (adopted bool, laggingConns int, missingNodes []string)
	RecycleLaggingConnections(activeCA *x509.Certificate) int
}

// GatewayXDSCertWatcher periodically checks existing per-Gateway xDS client
// certificate Secrets and rotates authorized, operator-issued Secrets in place
// whenever rotation or coordinated dual-CA trust alignment is needed.
type GatewayXDSCertWatcher struct {
	Client            client.Client
	APIReader         client.Reader
	OperatorNamespace string
	RefreshPKI        func(context.Context) error
	ExtraTrustedCAs   func(time.Time) []*x509.Certificate
	Now               func() time.Time
	CheckInterval     time.Duration
	RetryInterval     time.Duration
	TriggerCh         chan struct{}
	Logger            logr.Logger
}

var _ manager.Runnable = (*GatewayXDSCertWatcher)(nil)
var _ manager.LeaderElectionRunnable = (*GatewayXDSCertWatcher)(nil)

// NewGatewayXDSCertWatcher constructs a leader-elected runnable that rotates
// authorized existing per-Gateway xDS client certificate Secrets directly
// against the API server.
func NewGatewayXDSCertWatcher(
	c client.Client,
	operatorNamespace string,
	refreshPKI func(context.Context) error,
	extraTrustedCAs func(time.Time) []*x509.Certificate,
	triggerCh chan struct{},
	logger logr.Logger,
) *GatewayXDSCertWatcher {
	if operatorNamespace == "" {
		operatorNamespace = dataplane.DefaultOperatorNamespace
	}
	if triggerCh == nil {
		triggerCh = make(chan struct{}, 1)
	}
	if logger.GetSink() == nil {
		logger = logr.Discard()
	}
	return &GatewayXDSCertWatcher{
		Client:            c,
		OperatorNamespace: operatorNamespace,
		RefreshPKI:        refreshPKI,
		ExtraTrustedCAs:   extraTrustedCAs,
		Now:               time.Now,
		CheckInterval:     defaultXDSClientCertCheckInterval,
		RetryInterval:     defaultXDSClientCertRetryInterval,
		TriggerCh:         triggerCh,
		Logger:            logger,
	}
}

// NeedLeaderElection restricts cert scanning and mutation to the active leader.
func (*GatewayXDSCertWatcher) NeedLeaderElection() bool {
	return true
}

// Trigger requests an immediate scan outside the periodic tick.
func (w *GatewayXDSCertWatcher) Trigger() {
	if w == nil || w.TriggerCh == nil {
		return
	}
	select {
	case w.TriggerCh <- struct{}{}:
	default:
	}
}

// Start runs periodic and triggered certificate scans until ctx is canceled.
func (w *GatewayXDSCertWatcher) Start(ctx context.Context) error {
	interval := w.CheckInterval
	if interval <= 0 {
		interval = defaultXDSClientCertCheckInterval
	}
	retry := w.RetryInterval
	if retry <= 0 {
		retry = defaultXDSClientCertRetryInterval
	}
	timer := time.NewTimer(interval)
	defer timer.Stop()

	runScan := func() {
		delay := interval
		if err := w.scanOnce(ctx); err != nil && ctx.Err() == nil {
			w.Logger.Error(err, "xDS client certificate scan failed; retrying")
			delay = retry
		}
		if !timer.Stop() {
			select {
			case <-timer.C:
			default:
			}
		}
		timer.Reset(delay)
	}

	for {
		select {
		case <-ctx.Done():
			return nil
		case <-w.TriggerCh:
			runScan()
		case <-timer.C:
			runScan()
		}
	}
}

type readOnlyClientAdapter struct {
	client.Client
	reader client.Reader
}

func (c readOnlyClientAdapter) Get(ctx context.Context, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
	return c.reader.Get(ctx, key, obj, opts...)
}

func (c readOnlyClientAdapter) List(ctx context.Context, list client.ObjectList, opts ...client.ListOption) error {
	return c.reader.List(ctx, list, opts...)
}

func (w *GatewayXDSCertWatcher) readerClient() client.Client {
	if w.APIReader != nil {
		return readOnlyClientAdapter{Client: w.Client, reader: w.APIReader}
	}
	return w.Client
}

func (w *GatewayXDSCertWatcher) scanOnce(ctx context.Context) error {
	if w.RefreshPKI != nil {
		if err := w.RefreshPKI(ctx); err != nil {
			return err
		}
	}
	if w.Client == nil {
		return nil
	}
	rc := w.readerClient()
	var caSecret corev1.Secret
	if err := rc.Get(ctx, types.NamespacedName{Namespace: w.OperatorNamespace, Name: pki.CASecretName}, &caSecret); err != nil {
		if apierrors.IsNotFound(err) {
			return nil
		}
		return err
	}
	caCert, err := parseX509CertFromSecret(&caSecret)
	if err != nil {
		return err
	}
	var gateways gatewayv1.GatewayList
	if err := rc.List(ctx, &gateways); err != nil {
		return err
	}
	nowFn := w.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	now := nowFn()
	var extras []*x509.Certificate
	if w.ExtraTrustedCAs != nil {
		extras = w.ExtraTrustedCAs(now)
	}
	knownCAs := make([]*x509.Certificate, 0, 1+len(extras))
	knownCAs = append(knownCAs, caCert)
	knownCAs = append(knownCAs, extras...)

	gwGVK := schema.GroupVersion{Group: gatewayv1.GroupVersion.Group, Version: gatewayv1.GroupVersion.Version}.WithKind("Gateway")
	var scanErrs []error
	updatedAny := false
	for i := range gateways.Items {
		gw := &gateways.Items[i]
		gwKey := types.NamespacedName{Namespace: gw.Namespace, Name: gw.Name}
		authorized, authErr := isGatewayAuthorizedForXDSRotation(ctx, rc, gw)
		if authErr != nil {
			scanErrs = append(scanErrs, fmt.Errorf("authorize %s: %w", gwKey, authErr))
			continue
		}
		if !authorized {
			continue
		}
		var secret corev1.Secret
		if err := rc.Get(ctx, types.NamespacedName{Namespace: gw.Namespace, Name: pki.ClientSecretName(gw.Name)}, &secret); err != nil {
			if !apierrors.IsNotFound(err) {
				scanErrs = append(scanErrs, fmt.Errorf("get %s: %w", gwKey, err))
			}
			continue
		}
		if !secret.DeletionTimestamp.IsZero() {
			continue
		}
		owner := metav1.NewControllerRef(gw, gwGVK)
		if !sameControllerIdentity(metav1.GetControllerOf(&secret), owner) {
			continue
		}
		// Only rotate Secrets originally issued by an operator CA for this
		// Gateway so tenant-fabricated Secrets cannot mint fresh credentials.
		if !pki.ClientSecretIssuedByAnyCA(&secret, gwKey, knownCAs) {
			continue
		}
		if !pki.ClientSecretNeedsUpdate(&secret, &caSecret, gwKey, now, extras) {
			continue
		}
		if _, err := pki.EnsureClientCertInNamespaceWithTrustAt(
			ctx, w.Client, gwKey, *owner, w.OperatorNamespace, now, extras,
		); err != nil {
			scanErrs = append(scanErrs, fmt.Errorf("rotate %s: %w", gwKey, err))
			continue
		}
		updatedAny = true
	}
	if updatedAny && w.RefreshPKI != nil {
		if err := w.RefreshPKI(ctx); err != nil {
			scanErrs = append(scanErrs, err)
		}
	}
	return errors.Join(scanErrs...)
}

func parseX509CertFromSecret(secret *corev1.Secret) (*x509.Certificate, error) {
	if secret == nil {
		return nil, errors.New("CA Secret is nil")
	}
	block, _ := pem.Decode(secret.Data[corev1.TLSCertKey])
	if block == nil || block.Type != "CERTIFICATE" {
		return nil, fmt.Errorf("parse operator CA %s/%s: missing CERTIFICATE PEM block", secret.Namespace, secret.Name)
	}
	ca, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parse operator CA %s/%s: %w", secret.Namespace, secret.Name, err)
	}
	return ca, nil
}

// isGatewayAuthorizedForXDSRotation applies the same GatewayClass,
// configuration, tunnel ownership, and CloudflareAccount grant gates as
// GatewayReconciler before allowing background rotation of an existing Secret.
func isGatewayAuthorizedForXDSRotation(ctx context.Context, c client.Client, gw *gatewayv1.Gateway) (bool, error) {
	if gw == nil || gw.UID == "" || !gw.DeletionTimestamp.IsZero() {
		return false, nil
	}
	var gatewayClass gatewayv1.GatewayClass
	if err := c.Get(ctx, types.NamespacedName{Name: string(gw.Spec.GatewayClassName)}, &gatewayClass); err != nil {
		if apierrors.IsNotFound(err) {
			return false, nil
		}
		return false, err
	}
	if gatewayClass.Spec.ControllerName != gatewayapi.ControllerName {
		return false, nil
	}
	helper := &GatewayReconciler{Client: c}
	cfg, err := helper.loadGatewayClassConfig(ctx, &gatewayClass)
	if err != nil {
		if !isGatewayClassConfigInvalid(err) {
			return false, err
		}
		hasLiveDeployment, depErr := helper.gatewayHasLiveDeployment(ctx, gw)
		if depErr != nil {
			return false, depErr
		}
		if !hasLiveDeployment {
			return false, nil
		}
		return helper.isAuthorizedForPreservedDeployment(ctx, gw)
	}
	if cfg.Spec.ConformanceMode {
		if tunnelName, explicit, supported := referencedTunnelName(gw); supported && explicit {
			if tunnelName == "" {
				tunnelName = gw.Name
			}
			var tunnel v1alpha1.CloudflareTunnel
			if tErr := c.Get(ctx, types.NamespacedName{Namespace: gw.Namespace, Name: tunnelName}, &tunnel); tErr == nil {
				if tunnelConfigurationMode(&tunnel) == v1alpha1.CloudflareTunnelConfigurationModeDirect {
					return false, nil
				}
			} else if !apierrors.IsNotFound(tErr) {
				return false, tErr
			}
		}
		return true, nil
	}
	tunnel, account, _, block, ctxErr := helper.resolveCloudflareContextWithOptions(ctx, gw, cfg, false)
	if ctxErr != nil {
		var missingTunnel *missingExplicitTunnelError
		var missingAccount *missingCloudflareAccountError
		switch {
		case errors.As(ctxErr, &missingTunnel), errors.As(ctxErr, &missingAccount):
			return false, nil
		default:
			if (tunnel == nil && (cfg.Spec.AccountRef == nil || cfg.Spec.AccountRef.Name == "")) ||
				(tunnel != nil && tunnel.Spec.AccountRef.Name == "") {
				return false, nil
			}
			return false, ctxErr
		}
	}
	if tunnel != nil && tunnelConfigurationMode(tunnel) == v1alpha1.CloudflareTunnelConfigurationModeDirect {
		return false, nil
	}
	if block != nil && block.retractDataplane {
		return false, nil
	}
	if account == nil {
		return false, nil
	}
	var ns corev1.Namespace
	if err := c.Get(ctx, types.NamespacedName{Name: gw.Namespace}, &ns); err != nil {
		if apierrors.IsNotFound(err) {
			return false, nil
		}
		return false, err
	}
	return authz.Evaluate(account, &ns, authz.Request{}).Allowed, nil
}

func (r *GatewayReconciler) isAuthorizedForPreservedDeployment(ctx context.Context, gw *gatewayv1.Gateway) (bool, error) {
	tunnelName, explicit, supported := referencedTunnelName(gw)
	if !supported {
		return true, nil
	}
	if tunnelName == "" {
		tunnelName = gw.Name
	}
	tKey := types.NamespacedName{Namespace: gw.Namespace, Name: tunnelName}
	var existingTunnel v1alpha1.CloudflareTunnel
	if err := r.Get(ctx, tKey, &existingTunnel); err != nil {
		if !apierrors.IsNotFound(err) {
			return false, err
		}
		if explicit {
			return false, nil
		}
		return true, nil
	}
	if tunnelConfigurationMode(&existingTunnel) == v1alpha1.CloudflareTunnelConfigurationModeDirect {
		return false, nil
	}
	_, account, _, block, ctxErr := r.resolveCloudflareContextWithOptions(ctx, gw, cfgOrDefault(nil), false)
	if ctxErr != nil {
		var missingTunnel *missingExplicitTunnelError
		var missingAccount *missingCloudflareAccountError
		if errors.As(ctxErr, &missingTunnel) || errors.As(ctxErr, &missingAccount) {
			return false, nil
		}
		if existingTunnel.Spec.AccountRef.Name == "" {
			return false, nil
		}
		return false, ctxErr
	}
	if block != nil && block.retractDataplane {
		return false, nil
	}
	if account == nil {
		return false, nil
	}
	var ns corev1.Namespace
	if err := r.Get(ctx, types.NamespacedName{Name: gw.Namespace}, &ns); err != nil {
		if apierrors.IsNotFound(err) {
			return false, nil
		}
		return false, err
	}
	return authz.Evaluate(account, &ns, authz.Request{}).Allowed, nil
}

// isScheduledOrStartedDataplanePod reports whether a non-terminating owned
// dataplane Pod has been scheduled or started containers (including Pods whose
// envoy container is currently waiting/restarting and may still retain a
// previous projected bundle), excluding purely unscheduled Pending Pods that
// have not mounted Secret volumes yet.
func isScheduledOrStartedDataplanePod(pod *corev1.Pod) bool {
	if pod == nil || !pod.DeletionTimestamp.IsZero() {
		return false
	}
	if pod.Status.Phase == corev1.PodSucceeded || pod.Status.Phase == corev1.PodFailed {
		return false
	}
	return pod.Spec.NodeName != "" ||
		pod.Status.PodIP != "" ||
		pod.Status.Phase == corev1.PodRunning ||
		len(pod.Status.InitContainerStatuses) > 0 ||
		len(pod.Status.ContainerStatuses) > 0
}

// NewAuthorizedClientAdoptionChecker returns a ClientAdoptionChecker that
// restricts adoption evaluation to authorized, operator-issued Gateway client
// Secrets and verifies via observer that running Envoy Pods have reconnected
// with activeCA-signed client certificates (closing lagging connections at most
// once per recycleInterval).
func NewAuthorizedClientAdoptionChecker(
	reader client.Client,
	observer XDSClientAdoptionObserver,
	recycleInterval time.Duration,
) pki.ClientAdoptionChecker {
	var recycleMu sync.Mutex
	var lastRecycleAt time.Time

	return func(ctx context.Context, activeCA *x509.Certificate, extraTrustedCAs []*x509.Certificate, now time.Time) (bool, error) {
		if activeCA == nil {
			return false, nil
		}
		if reader == nil {
			return true, nil
		}
		var gateways gatewayv1.GatewayList
		if err := reader.List(ctx, &gateways); err != nil {
			return false, fmt.Errorf("list Gateways for xDS CA adoption check: %w", err)
		}
		knownCAs := make([]*x509.Certificate, 0, 1+len(extraTrustedCAs))
		knownCAs = append(knownCAs, activeCA)
		knownCAs = append(knownCAs, extraTrustedCAs...)
		gwGVK := schema.GroupVersion{Group: gatewayv1.GroupVersion.Group, Version: gatewayv1.GroupVersion.Version}.WithKind("Gateway")

		requiredNodeIDs := make(map[string][]string)
		for i := range gateways.Items {
			gw := &gateways.Items[i]
			gwKey := types.NamespacedName{Namespace: gw.Namespace, Name: gw.Name}
			authorized, err := isGatewayAuthorizedForXDSRotation(ctx, reader, gw)
			if err != nil {
				return false, err
			}
			if !authorized {
				continue
			}
			var secret corev1.Secret
			if err := reader.Get(ctx, types.NamespacedName{Namespace: gw.Namespace, Name: pki.ClientSecretName(gw.Name)}, &secret); err != nil {
				if apierrors.IsNotFound(err) {
					continue
				}
				return false, err
			}
			if !secret.DeletionTimestamp.IsZero() {
				continue
			}
			owner := metav1.NewControllerRef(gw, gwGVK)
			if !sameControllerIdentity(metav1.GetControllerOf(&secret), owner) {
				continue
			}
			if !pki.ClientSecretIssuedByAnyCA(&secret, gwKey, knownCAs) {
				continue
			}
			if !pki.ClientSecretAdoptedCA(&secret, activeCA, extraTrustedCAs, now) {
				return false, nil
			}
			depName := dataplane.ResourceName(&ir.Gateway{Key: gwKey})
			var dep appsv1.Deployment
			if err := reader.Get(ctx, types.NamespacedName{Namespace: gw.Namespace, Name: depName}, &dep); err != nil {
				if apierrors.IsNotFound(err) {
					continue
				}
				return false, fmt.Errorf("get dataplane Deployment for %s: %w", gwKey, err)
			}
			if !dep.DeletionTimestamp.IsZero() || !sameControllerIdentity(metav1.GetControllerOf(&dep), owner) {
				continue
			}
			depOwner := metav1.NewControllerRef(&dep, appsv1.SchemeGroupVersion.WithKind("Deployment"))
			var rsList appsv1.ReplicaSetList
			if err := reader.List(ctx, &rsList, client.InNamespace(gw.Namespace)); err != nil {
				return false, fmt.Errorf("list ReplicaSets for %s: %w", gwKey, err)
			}
			ownedRSNames := make(map[types.UID]string)
			for rIdx := range rsList.Items {
				rs := &rsList.Items[rIdx]
				if rs.DeletionTimestamp.IsZero() && sameControllerIdentity(metav1.GetControllerOf(rs), depOwner) {
					ownedRSNames[rs.UID] = rs.Name
				}
			}
			if len(ownedRSNames) == 0 {
				continue
			}
			matchLabels := client.MatchingLabels{dataplane.StandardGatewayLabelKey: dataplane.StandardGatewayLabelValue(gw.Name)}
			if dep.Spec.Selector != nil && len(dep.Spec.Selector.MatchLabels) > 0 {
				matchLabels = client.MatchingLabels(dep.Spec.Selector.MatchLabels)
			}
			var pods corev1.PodList
			if err := reader.List(
				ctx,
				&pods,
				client.InNamespace(gw.Namespace),
				matchLabels,
			); err != nil {
				return false, fmt.Errorf("list dataplane Pods for %s: %w", gwKey, err)
			}
			var nodeIDs []string
			for pIdx := range pods.Items {
				pod := &pods.Items[pIdx]
				podOwner := metav1.GetControllerOf(pod)
				if podOwner == nil || podOwner.APIVersion != appsv1.SchemeGroupVersion.String() || podOwner.Kind != "ReplicaSet" {
					continue
				}
				rsName, ok := ownedRSNames[podOwner.UID]
				if !ok || rsName != podOwner.Name {
					continue
				}
				if !isScheduledOrStartedDataplanePod(pod) {
					continue
				}
				nodeIDs = append(nodeIDs, dataplane.EnvoyNodeID(pod.Namespace, gw.Name, string(pod.UID)))
			}
			if len(nodeIDs) > 0 {
				requiredNodeIDs[gwKey.String()] = nodeIDs
			}
		}

		if observer != nil {
			liveAdopted, laggingConns, _ := observer.CheckClientCAAdoption(activeCA, requiredNodeIDs)
			if laggingConns > 0 {
				shouldRecycle := false
				recycleMu.Lock()
				if recycleInterval <= 0 || lastRecycleAt.IsZero() || !now.Before(lastRecycleAt.Add(recycleInterval)) {
					lastRecycleAt = now
					shouldRecycle = true
				}
				recycleMu.Unlock()
				if shouldRecycle {
					observer.RecycleLaggingConnections(activeCA)
				}
				return false, nil
			}
			if !liveAdopted {
				return false, nil
			}
		}
		return true, nil
	}
}
