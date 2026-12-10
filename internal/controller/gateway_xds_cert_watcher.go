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

	"github.com/isac322/flareway/internal/dataplane"
	"github.com/isac322/flareway/internal/xds/pki"
)

const (
	defaultXDSClientCertCheckInterval = time.Hour
	defaultXDSClientCertRetryInterval = time.Minute
)

// GatewayXDSCertWatcher periodically checks existing per-Gateway xDS client
// certificate Secrets and rotates them directly in place whenever rotation or
// coordinated dual-CA trust alignment is needed, covering Gateways whose
// reconciles exited early (invalid GatewayClass, account-unready, timed-out)
// without buffered channel drops.
type GatewayXDSCertWatcher struct {
	Client            client.Client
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
// existing per-Gateway xDS client certificate Secrets and coordinates CA
// rollovers directly against the API server.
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

func (w *GatewayXDSCertWatcher) scanOnce(ctx context.Context) error {
	if w.RefreshPKI != nil {
		if err := w.RefreshPKI(ctx); err != nil {
			return err
		}
	}
	if w.Client == nil {
		return nil
	}
	var caSecret corev1.Secret
	if err := w.Client.Get(ctx, types.NamespacedName{Namespace: w.OperatorNamespace, Name: pki.CASecretName}, &caSecret); err != nil {
		if apierrors.IsNotFound(err) {
			return nil
		}
		return err
	}
	var gateways gatewayv1.GatewayList
	if err := w.Client.List(ctx, &gateways); err != nil {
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
	gwGVK := schema.GroupVersion{Group: gatewayv1.GroupVersion.Group, Version: gatewayv1.GroupVersion.Version}.WithKind("Gateway")
	var scanErrs []error
	updatedAny := false
	for i := range gateways.Items {
		gw := &gateways.Items[i]
		if !gw.DeletionTimestamp.IsZero() {
			continue
		}
		gwKey := types.NamespacedName{Namespace: gw.Namespace, Name: gw.Name}
		var secret corev1.Secret
		if err := w.Client.Get(ctx, types.NamespacedName{Namespace: gw.Namespace, Name: pki.ClientSecretName(gw.Name)}, &secret); err != nil {
			if !apierrors.IsNotFound(err) {
				scanErrs = append(scanErrs, fmt.Errorf("get %s: %w", gwKey, err))
			}
			continue
		}
		if !pki.ClientSecretNeedsUpdate(&secret, &caSecret, gwKey, now, extras) {
			continue
		}
		owner := metav1.NewControllerRef(gw, gwGVK)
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
