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

package pki

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"time"

	"github.com/go-logr/logr"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/manager"
)

const (
	defaultServerCertRenewInterval = time.Hour
	defaultServerCertRetryInterval = time.Minute
	defaultCARolloverGrace         = 5 * time.Minute
)

// ServerTLSProviderOption configures a ServerTLSProvider.
type ServerTLSProviderOption func(*ServerTLSProvider)

// WithNow overrides the clock used for certificate expiry and rotation checks.
func WithNow(now func() time.Time) ServerTLSProviderOption {
	return func(p *ServerTLSProvider) {
		if now != nil {
			p.now = now
		}
	}
}

// WithRenewInterval overrides the periodic rotation check cadence.
func WithRenewInterval(interval time.Duration) ServerTLSProviderOption {
	return func(p *ServerTLSProvider) {
		if interval > 0 {
			p.renewInterval = interval
		}
	}
}

// WithRetryInterval overrides the backoff delay after a failed Refresh.
func WithRetryInterval(interval time.Duration) ServerTLSProviderOption {
	return func(p *ServerTLSProvider) {
		if interval > 0 {
			p.retryInterval = interval
		}
	}
}

// WithCARolloverGrace configures the two-phase overlap window when the xDS CA
// Secret is replaced. Zero or negative switches immediately.
func WithCARolloverGrace(grace time.Duration) ServerTLSProviderOption {
	return func(p *ServerTLSProvider) {
		if grace <= 0 {
			p.caRolloverGrace = 0
			return
		}
		p.caRolloverGrace = grace
	}
}

// WithOnStateChange registers a callback invoked after the provider updates
// its active TLS state (for example entering or retiring a dual-CA rollover).
func WithOnStateChange(fn func()) ServerTLSProviderOption {
	return func(p *ServerTLSProvider) {
		p.onStateChange = fn
	}
}

// WithLogger configures the logger used for rotation lifecycle messages.
func WithLogger(logger logr.Logger) ServerTLSProviderOption {
	return func(p *ServerTLSProvider) {
		if logger.GetSink() != nil {
			p.logger = logger
		}
	}
}

type serverTLSState struct {
	tlsConfig        *tls.Config
	leaf             *x509.Certificate
	caRaw            []byte
	caCert           *x509.Certificate
	prevCA           *x509.Certificate
	leafSignedByPrev bool
	switchLeafAt     time.Time
	retirePrevAt     time.Time
}

// ServerTLSProvider maintains an automatically rotated xDS server leaf
// certificate and CA trust pool in memory for every incoming mTLS handshake,
// coordinating two-phase dual-CA rollovers when the CA Secret changes.
type ServerTLSProvider struct {
	client            client.Client
	operatorNamespace string
	now               func() time.Time
	renewInterval     time.Duration
	retryInterval     time.Duration
	caRolloverGrace   time.Duration
	onStateChange     func()
	logger            logr.Logger

	notifyCh  chan struct{}
	refreshMu sync.Mutex
	state     atomic.Pointer[serverTLSState]
}

var _ manager.Runnable = (*ServerTLSProvider)(nil)
var _ manager.LeaderElectionRunnable = (*ServerTLSProvider)(nil)

// NewServerTLSProvider constructs a provider that reads/ensures the xDS CA
// Secret in operatorNamespace and mints rotated server leaf certificates.
func NewServerTLSProvider(c client.Client, operatorNamespace string, opts ...ServerTLSProviderOption) *ServerTLSProvider {
	if operatorNamespace == "" {
		operatorNamespace = SystemNamespace
	}
	p := &ServerTLSProvider{
		client:            c,
		operatorNamespace: operatorNamespace,
		now:               time.Now,
		renewInterval:     defaultServerCertRenewInterval,
		retryInterval:     defaultServerCertRetryInterval,
		caRolloverGrace:   defaultCARolloverGrace,
		logger:            logr.Discard(),
		notifyCh:          make(chan struct{}, 1),
	}
	for _, opt := range opts {
		if opt != nil {
			opt(p)
		}
	}
	return p
}

// NeedLeaderElection runs the certificate refresher on every replica so standby
// replicas also track CA updates and never sit on stale credentials.
func (*ServerTLSProvider) NeedLeaderElection() bool {
	return false
}

// Notify wakes Start promptly so an out-of-band CA Secret change is processed
// without waiting for the periodic renewal timer.
func (p *ServerTLSProvider) Notify() {
	if p == nil || p.notifyCh == nil {
		return
	}
	select {
	case p.notifyCh <- struct{}{}:
	default:
	}
}

// ExtraTrustedCAs returns valid previous CA certificates that must remain in
// client ca.crt trust bundles during the current rollover phase.
func (p *ServerTLSProvider) ExtraTrustedCAs(now time.Time) []*x509.Certificate {
	st := p.state.Load()
	if st == nil || st.prevCA == nil {
		return nil
	}
	if !now.IsZero() && !st.prevCA.NotAfter.After(now) {
		return nil
	}
	return []*x509.Certificate{st.prevCA}
}

// Refresh loads the current xDS CA Secret and rotates or advances the two-phase
// dual-CA rollover state as needed.
func (p *ServerTLSProvider) Refresh(ctx context.Context) error {
	changed, err := p.refreshLocked(ctx)
	if err != nil {
		return err
	}
	if changed && p.onStateChange != nil {
		p.onStateChange()
	}
	return nil
}

func (p *ServerTLSProvider) refreshLocked(ctx context.Context) (bool, error) {
	p.refreshMu.Lock()
	defer p.refreshMu.Unlock()

	if p.client == nil {
		return false, errors.New("xDS PKI provider requires a Kubernetes client")
	}
	caSecret, err := EnsureCAInNamespace(ctx, p.client, p.operatorNamespace)
	if err != nil {
		return false, err
	}
	caCert, _, err := parseCA(caSecret)
	if err != nil {
		return false, err
	}
	now := p.now()
	if !caCert.NotAfter.After(now) {
		return false, fmt.Errorf("xDS CA certificate expired at %s", caCert.NotAfter.Format(time.RFC3339))
	}

	cur := p.state.Load()
	if cur != nil && !bytes.Equal(cur.caRaw, caCert.Raw) {
		signingCA := cur.caCert
		if cur.leafSignedByPrev && cur.prevCA != nil {
			signingCA = cur.prevCA
		}
		if signingCA != nil && cur.leaf != nil && len(cur.tlsConfig.Certificates) > 0 &&
			signingCA.NotAfter.After(now) && cur.leaf.NotAfter.After(now) && p.caRolloverGrace > 0 {
			switchAt := minTime(now.Add(p.caRolloverGrace), cur.leaf.NotAfter.Add(-certificateClockSkew))
			if switchAt.Before(now) {
				switchAt = now
			}
			// Keep presenting the previous-CA-signed server leaf during Phase 1
			// while accepting clients signed by either CA until Envoy trust bundles sync.
			if switchAt.After(now) {
				cfg := buildServerTLSConfig(caCert, []*x509.Certificate{signingCA}, cur.tlsConfig.Certificates[0])
				p.state.Store(&serverTLSState{
					tlsConfig:        cfg,
					leaf:             cur.leaf,
					caRaw:            append([]byte(nil), caCert.Raw...),
					caCert:           caCert,
					prevCA:           signingCA,
					leafSignedByPrev: true,
					switchLeafAt:     switchAt,
					retirePrevAt:     switchAt.Add(p.caRolloverGrace),
				})
				p.logger.Info("started xDS dual-CA rollover overlap phase", "switchLeafAt", switchAt.UTC().Format(time.RFC3339))
				return true, nil
			}
		}
	}

	if cur != nil && bytes.Equal(cur.caRaw, caCert.Raw) {
		if cur.prevCA != nil && !cur.leafSignedByPrev && (!now.Before(cur.retirePrevAt) || !cur.prevCA.NotAfter.After(now)) {
			// Phase 3: retire previous CA from ClientCAs once clients trust the new CA.
			if NeedsRotation(cur.leaf, now) {
				cfg, leaf, caRaw, err := mintServerTLSConfig(caSecret, p.operatorNamespace, now)
				if err != nil {
					return false, err
				}
				p.state.Store(&serverTLSState{
					tlsConfig: cfg,
					leaf:      leaf,
					caRaw:     caRaw,
					caCert:    caCert,
				})
				p.logger.Info("completed xDS CA rollover and rotated server certificate", "serial", leaf.SerialNumber.String())
				return true, nil
			}
			cfg := buildServerTLSConfig(caCert, nil, cur.tlsConfig.Certificates[0])
			p.state.Store(&serverTLSState{
				tlsConfig: cfg,
				leaf:      cur.leaf,
				caRaw:     append([]byte(nil), caCert.Raw...),
				caCert:    caCert,
			})
			p.logger.Info("retired previous xDS CA from server trust store")
			return true, nil
		}

		if cur.leafSignedByPrev && now.Before(cur.switchLeafAt) && cur.leaf.NotAfter.After(now) {
			return false, nil
		}
		if !cur.leafSignedByPrev && !NeedsRotation(cur.leaf, now) {
			return false, nil
		}
	}

	cfg, leaf, caRaw, err := mintServerTLSConfig(caSecret, p.operatorNamespace, now)
	if err != nil {
		return false, err
	}
	var prevCA *x509.Certificate
	var retireAt time.Time
	if cur != nil {
		if cur.leafSignedByPrev && cur.prevCA != nil && cur.prevCA.NotAfter.After(now) {
			prevCA = cur.prevCA
			retireAt = now.Add(p.caRolloverGrace)
			if cur.retirePrevAt.After(retireAt) {
				retireAt = cur.retirePrevAt
			}
			cfg = buildServerTLSConfig(caCert, []*x509.Certificate{prevCA}, cfg.Certificates[0])
		} else if cur.prevCA != nil && bytes.Equal(cur.caRaw, caCert.Raw) && cur.prevCA.NotAfter.After(now) && now.Before(cur.retirePrevAt) {
			prevCA = cur.prevCA
			retireAt = cur.retirePrevAt
			cfg = buildServerTLSConfig(caCert, []*x509.Certificate{prevCA}, cfg.Certificates[0])
		}
	}
	p.state.Store(&serverTLSState{
		tlsConfig:    cfg,
		leaf:         leaf,
		caRaw:        caRaw,
		caCert:       caCert,
		prevCA:       prevCA,
		retirePrevAt: retireAt,
	})
	p.logger.Info("refreshed xDS server TLS certificate", "serial", leaf.SerialNumber.String(), "notAfter", leaf.NotAfter.UTC().Format(time.RFC3339), "dualCA", prevCA != nil)
	return true, nil
}

// TLSConfig returns a TLS configuration whose GetConfigForClient dynamically
// serves the latest non-expired server certificate and CA trust pool, failing
// closed if no valid certificate is available.
func (p *ServerTLSProvider) TLSConfig() *tls.Config {
	initialPool := x509.NewCertPool()
	if st := p.state.Load(); st != nil && st.tlsConfig != nil && st.tlsConfig.ClientCAs != nil {
		initialPool = st.tlsConfig.ClientCAs
	}
	return &tls.Config{
		MinVersion:             tls.VersionTLS13,
		ClientAuth:             tls.RequireAndVerifyClientCert,
		ClientCAs:              initialPool,
		SessionTicketsDisabled: true,
		Time:                   p.now,
		GetConfigForClient: func(*tls.ClientHelloInfo) (*tls.Config, error) {
			st := p.state.Load()
			if st == nil || st.tlsConfig == nil || st.leaf == nil {
				return nil, errors.New("xDS server TLS certificate is not initialized")
			}
			now := p.now()
			if !now.Before(st.leaf.NotAfter) {
				return nil, fmt.Errorf("xDS server TLS certificate expired at %s", st.leaf.NotAfter.Format(time.RFC3339))
			}
			cfg := st.tlsConfig.Clone()
			cfg.Time = p.now
			return cfg, nil
		},
	}
}

// Ready reports whether a valid non-expired xDS server certificate is loaded.
func (p *ServerTLSProvider) Ready() error {
	st := p.state.Load()
	if st == nil || st.tlsConfig == nil || st.leaf == nil {
		return errors.New("xDS server TLS certificate is not initialized")
	}
	now := p.now()
	if !now.Before(st.leaf.NotAfter) {
		return fmt.Errorf("xDS server TLS certificate expired at %s", st.leaf.NotAfter.Format(time.RFC3339))
	}
	return nil
}

// Start refreshes the server certificate periodically or immediately on Notify
// until ctx is canceled.
func (p *ServerTLSProvider) Start(ctx context.Context) error {
	lastFailed := false
	if p.state.Load() == nil {
		if err := p.Refresh(ctx); err != nil {
			lastFailed = true
			p.logger.Error(err, "initial xDS server TLS refresh failed")
		}
	}

	timer := time.NewTimer(p.nextDelay(lastFailed))
	defer timer.Stop()

	runRefresh := func() {
		if err := p.Refresh(ctx); err != nil {
			lastFailed = true
			p.logger.Error(err, "xDS server TLS refresh failed")
		} else {
			lastFailed = false
		}
		if !timer.Stop() {
			select {
			case <-timer.C:
			default:
			}
		}
		timer.Reset(p.nextDelay(lastFailed))
	}

	for {
		select {
		case <-ctx.Done():
			return nil
		case <-p.notifyCh:
			runRefresh()
		case <-timer.C:
			runRefresh()
		}
	}
}

func (p *ServerTLSProvider) nextDelay(lastFailed bool) time.Duration {
	if lastFailed {
		return p.retryInterval
	}
	delay := p.renewInterval
	now := p.now()
	considerDeadline := func(deadline time.Time) {
		if deadline.IsZero() {
			return
		}
		until := deadline.Sub(now)
		if until <= 0 {
			until = p.retryInterval
		}
		if until < delay {
			delay = until
		}
	}
	if st := p.state.Load(); st != nil {
		if st.leaf != nil {
			if rt := RotationTime(st.leaf); !rt.IsZero() {
				considerDeadline(rt)
			} else {
				return p.retryInterval
			}
		}
		if st.leafSignedByPrev {
			considerDeadline(st.switchLeafAt)
		} else if st.prevCA != nil {
			considerDeadline(st.retirePrevAt)
		}
	}
	return delay
}
