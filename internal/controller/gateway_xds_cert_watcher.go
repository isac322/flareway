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
	"time"

	"github.com/go-logr/logr"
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
	"github.com/isac322/flareway/internal/xds/pki"
)

const (
	defaultXDSClientCertCheckInterval = time.Hour
	defaultXDSClientCertRetryInterval = time.Minute
)

// GatewayXDSCertWatcher periodically checks existing per-Gateway xDS client
// certificate Secrets and rotates authorized, operator-CA-issued Secrets in
// place when rotation or CA alignment is due, covering authorized Gateways
// whose recent reconciles exited early.
type GatewayXDSCertWatcher struct {
	Client            client.Client
	APIReader         client.Reader
	OperatorNamespace string
	RefreshPKI        func(context.Context) error
	Now               func() time.Time
	CheckInterval     time.Duration
	RetryInterval     time.Duration
	Logger            logr.Logger
}

var _ manager.Runnable = (*GatewayXDSCertWatcher)(nil)
var _ manager.LeaderElectionRunnable = (*GatewayXDSCertWatcher)(nil)

// NewGatewayXDSCertWatcher constructs a leader-elected runnable that rotates
// authorized existing per-Gateway xDS client certificate Secrets in place.
func NewGatewayXDSCertWatcher(
	c client.Client,
	operatorNamespace string,
	refreshPKI func(context.Context) error,
	logger logr.Logger,
) *GatewayXDSCertWatcher {
	if operatorNamespace == "" {
		operatorNamespace = dataplane.DefaultOperatorNamespace
	}
	if logger.GetSink() == nil {
		logger = logr.Discard()
	}
	return &GatewayXDSCertWatcher{
		Client:            c,
		OperatorNamespace: operatorNamespace,
		RefreshPKI:        refreshPKI,
		Now:               time.Now,
		CheckInterval:     defaultXDSClientCertCheckInterval,
		RetryInterval:     defaultXDSClientCertRetryInterval,
		Logger:            logger,
	}
}

// NeedLeaderElection restricts cert scanning and mutation to the active leader.
func (*GatewayXDSCertWatcher) NeedLeaderElection() bool {
	return true
}

// Start runs periodic certificate scans until ctx is canceled.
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

	for {
		select {
		case <-ctx.Done():
			return nil
		case <-timer.C:
			delay := interval
			if err := w.scanOnce(ctx); err != nil && ctx.Err() == nil {
				w.Logger.Error(err, "xDS client certificate scan failed; retrying")
				delay = retry
			}
			timer.Reset(delay)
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

	gwGVK := schema.GroupVersion{Group: gatewayv1.GroupVersion.Group, Version: gatewayv1.GroupVersion.Version}.WithKind("Gateway")
	var scanErrs []error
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
		// Only rotate Secrets originally issued by the operator CA for this
		// Gateway so tenant-fabricated Secrets cannot mint fresh credentials.
		if !pki.ClientSecretIssuedByCA(&secret, gwKey, caCert) {
			continue
		}
		if !pki.ClientSecretNeedsUpdate(&secret, &caSecret, gwKey, now) {
			continue
		}
		if _, err := pki.EnsureClientCertInNamespaceAt(
			ctx, w.Client, gwKey, *owner, w.OperatorNamespace, now,
		); err != nil {
			scanErrs = append(scanErrs, fmt.Errorf("rotate %s: %w", gwKey, err))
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
