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
	"time"

	"github.com/go-logr/logr"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/event"
	"sigs.k8s.io/controller-runtime/pkg/manager"
	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"

	"github.com/isac322/flareway/internal/dataplane"
	"github.com/isac322/flareway/internal/xds/pki"
)

const defaultXDSClientCertCheckInterval = time.Hour

// GatewayXDSCertWatcher periodically checks all Gateways (including Gateways
// sitting idle in watch-only account-unready or timed-out states) and enqueues
// any Gateway whose xDS client certificate Secret needs 2/3-lifetime rotation or
// dual-CA trust bundle synchronization.
type GatewayXDSCertWatcher struct {
	Client            client.Reader
	OperatorNamespace string
	RefreshPKI        func(context.Context) error
	ExtraTrustedCAs   func(time.Time) []*x509.Certificate
	Now               func() time.Time
	CheckInterval     time.Duration
	TriggerCh         chan struct{}
	Logger            logr.Logger

	events chan event.GenericEvent
}

var _ manager.Runnable = (*GatewayXDSCertWatcher)(nil)
var _ manager.LeaderElectionRunnable = (*GatewayXDSCertWatcher)(nil)

// NewGatewayXDSCertWatcher constructs a leader-elected runnable that watches
// per-Gateway xDS client certificates for rotation and CA rollover alignment.
func NewGatewayXDSCertWatcher(
	c client.Reader,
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
		TriggerCh:         triggerCh,
		Logger:            logger,
		events:            make(chan event.GenericEvent, 256),
	}
}

// NeedLeaderElection restricts cert scanning to the active leader alongside
// GatewayReconciler.
func (*GatewayXDSCertWatcher) NeedLeaderElection() bool {
	return true
}

// Events returns the wakeup stream consumed by GatewayReconciler.
func (w *GatewayXDSCertWatcher) Events() <-chan event.GenericEvent {
	return w.events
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
	timer := time.NewTimer(interval)
	defer timer.Stop()

	for {
		select {
		case <-ctx.Done():
			return nil
		case <-w.TriggerCh:
			if err := w.scanOnce(ctx); err != nil && ctx.Err() == nil {
				w.Logger.Error(err, "triggered xDS client certificate scan failed")
			}
		case <-timer.C:
			if err := w.scanOnce(ctx); err != nil && ctx.Err() == nil {
				w.Logger.Error(err, "periodic xDS client certificate scan failed")
			}
			timer.Reset(interval)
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
	for i := range gateways.Items {
		gw := &gateways.Items[i]
		if !gw.DeletionTimestamp.IsZero() {
			continue
		}
		gwKey := types.NamespacedName{Namespace: gw.Namespace, Name: gw.Name}
		var secret corev1.Secret
		err := w.Client.Get(ctx, types.NamespacedName{Namespace: gw.Namespace, Name: pki.ClientSecretName(gw.Name)}, &secret)
		if err != nil {
			if !apierrors.IsNotFound(err) {
				continue
			}
			w.emit(gw)
			continue
		}
		if pki.ClientSecretNeedsUpdate(&secret, &caSecret, gwKey, now, extras) {
			w.emit(gw)
		}
	}
	return nil
}

func (w *GatewayXDSCertWatcher) emit(gw *gatewayv1.Gateway) {
	if gw == nil || w.events == nil {
		return
	}
	select {
	case w.events <- event.GenericEvent{
		Object: &metav1.PartialObjectMetadata{
			ObjectMeta: metav1.ObjectMeta{
				Namespace: gw.Namespace,
				Name:      gw.Name,
			},
		},
	}:
	default:
	}
}
