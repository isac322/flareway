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
	"strings"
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

// WithLogger configures the logger used for rotation lifecycle messages.
func WithLogger(logger logr.Logger) ServerTLSProviderOption {
	return func(p *ServerTLSProvider) {
		if logger.GetSink() != nil {
			p.logger = logger
		}
	}
}

// WithClusterDomain overrides the Kubernetes cluster DNS suffix included in the
// xDS server certificate SANs. Empty uses "cluster.local".
func WithClusterDomain(domain string) ServerTLSProviderOption {
	return func(p *ServerTLSProvider) {
		if trimmed := strings.TrimSuffix(strings.TrimSpace(domain), "."); trimmed != "" {
			p.clusterDomain = trimmed
		}
	}
}

type serverTLSState struct {
	tlsConfig *tls.Config
	leaf      *x509.Certificate
	caRaw     []byte
}

// ServerTLSProvider maintains an automatically rotated xDS server leaf
// certificate and CA trust pool in memory for every incoming mTLS handshake.
type ServerTLSProvider struct {
	client            client.Client
	operatorNamespace string
	clusterDomain     string
	now               func() time.Time
	renewInterval     time.Duration
	retryInterval     time.Duration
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

// Notify wakes Start promptly so an out-of-band CA Secret update is processed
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

// Refresh loads the current xDS CA Secret and rotates the in-memory server
// certificate when absent, near its 2/3 lifetime threshold, or signed by a new CA.
func (p *ServerTLSProvider) Refresh(ctx context.Context) error {
	p.refreshMu.Lock()
	defer p.refreshMu.Unlock()

	if p.client == nil {
		return errors.New("xDS PKI provider requires a Kubernetes client")
	}
	caSecret, err := EnsureCAInNamespace(ctx, p.client, p.operatorNamespace)
	if err != nil {
		return err
	}
	caCert, _, err := parseCA(caSecret)
	if err != nil {
		return err
	}
	now := p.now()
	if !caCert.NotAfter.After(now) {
		return fmt.Errorf("xDS CA certificate expired at %s", caCert.NotAfter.Format(time.RFC3339))
	}
	cur := p.state.Load()
	if cur != nil && bytes.Equal(cur.caRaw, caCert.Raw) && !NeedsRotation(cur.leaf, now) {
		return nil
	}
	cfg, leaf, caRaw, err := mintServerTLSConfigWithDomain(caSecret, p.operatorNamespace, p.clusterDomain, now)
	if err != nil {
		return err
	}
	p.state.Store(&serverTLSState{
		tlsConfig: cfg,
		leaf:      leaf,
		caRaw:     caRaw,
	})
	p.logger.Info("refreshed xDS server TLS certificate", "serial", leaf.SerialNumber.String(), "notAfter", leaf.NotAfter.UTC().Format(time.RFC3339))
	return nil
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
	if st := p.state.Load(); st != nil && st.leaf != nil {
		if rt := RotationTime(st.leaf); !rt.IsZero() {
			until := rt.Sub(now)
			if until <= 0 {
				until = p.retryInterval
			}
			if until < delay {
				delay = until
			}
		} else {
			return p.retryInterval
		}
	}
	return delay
}
