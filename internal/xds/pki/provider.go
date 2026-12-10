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
	"encoding/pem"
	"errors"
	"fmt"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/go-logr/logr"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/manager"
)

const (
	defaultServerCertRenewInterval = time.Hour
	defaultServerCertRetryInterval = time.Minute
	defaultCARolloverGrace         = 5 * time.Minute

	rolloverPhaseSteady  = "steady"
	rolloverPhaseOverlap = "overlap"
	rolloverPhaseCutover = "cutover"

	stateKeyPhase              = "phase"
	stateKeyActiveCACert       = "active-ca.crt"
	stateKeyPreviousCACerts    = "previous-ca.crt"
	stateKeyServerCert         = "server-tls.crt"
	stateKeyServerKey          = "server-tls.key"
	stateKeyAllSecretsSyncedAt = "all-secrets-synced-at"
	stateKeyPhase2StartedAt    = "phase2-started-at"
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

// WithRetryInterval overrides the backoff delay after a failed Refresh or
// while waiting for client Secrets to adopt a new CA.
func WithRetryInterval(interval time.Duration) ServerTLSProviderOption {
	return func(p *ServerTLSProvider) {
		if interval > 0 {
			p.retryInterval = interval
		}
	}
}

// WithCARolloverGrace configures the quiet wait after all Gateway client
// Secrets adopt the new CA before switching the server leaf certificate, and the
// subsequent retention window before retiring previous CAs. Zero or negative
// switches immediately.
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
	tlsConfig          *tls.Config
	leaf               *x509.Certificate
	leafPEM            []byte
	keyPEM             []byte
	caRaw              []byte
	caCert             *x509.Certificate
	prevCAs            []*x509.Certificate
	phase              string
	allSecretsSyncedAt time.Time
	phase2StartedAt    time.Time
}

// ServerTLSProvider maintains an automatically rotated xDS server leaf
// certificate and CA trust pool in memory for every incoming mTLS handshake,
// persisting coordinated dual-CA rollover state in operatorNamespace so
// rollovers survive controller restarts and gate cutover on client adoption.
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

// Notify wakes Start promptly so an out-of-band CA Secret or client Secret
// update is processed without waiting for the periodic renewal timer.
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
	if st == nil || len(st.prevCAs) == 0 {
		return nil
	}
	return filterValidExtraCAs(st.prevCAs, st.caCert, now)
}

func filterValidExtraCAs(certs []*x509.Certificate, exclude *x509.Certificate, now time.Time) []*x509.Certificate {
	var out []*x509.Certificate
	seen := make(map[string]struct{}, len(certs))
	if exclude != nil {
		seen[string(exclude.Raw)] = struct{}{}
	}
	for _, c := range certs {
		if c == nil {
			continue
		}
		if !now.IsZero() && !c.NotAfter.After(now) {
			continue
		}
		key := string(c.Raw)
		if _, dup := seen[key]; dup {
			continue
		}
		seen[key] = struct{}{}
		out = append(out, c)
	}
	return out
}

// Refresh loads the current xDS CA Secret, restores persisted rollover progress
// after restarts, and advances the two-phase dual-CA rollover once all Gateway
// client Secrets adopt the new CA.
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
	restoredFromSecret := false
	if cur == nil {
		if loaded := p.loadPersistedStateLocked(ctx, now); loaded != nil {
			cur = loaded
			p.state.Store(cur)
			restoredFromSecret = true
		}
	}

	// CA replacement detected (or standby catching up to leader's persisted state).
	if cur != nil && !bytes.Equal(cur.caRaw, caCert.Raw) {
		if persisted := p.loadPersistedStateLocked(ctx, now); persisted != nil && bytes.Equal(persisted.caRaw, caCert.Raw) {
			cur = persisted
			p.state.Store(cur)
			restoredFromSecret = true
		}
	}
	if cur != nil && !bytes.Equal(cur.caRaw, caCert.Raw) {
		retainedCAs := filterValidExtraCAs(append([]*x509.Certificate{cur.caCert}, cur.prevCAs...), caCert, now)
		if len(retainedCAs) > 0 && cur.leaf != nil && len(cur.tlsConfig.Certificates) > 0 &&
			cur.leaf.NotAfter.After(now) && leafSignedByAny(cur.leaf, retainedCAs) && p.caRolloverGrace > 0 {
			adopted, adoptErr := AllClientSecretsAdoptedCA(ctx, p.client, caCert, retainedCAs, now)
			if adoptErr != nil {
				return false, adoptErr
			}
			var syncedAt time.Time
			if adopted {
				syncedAt = now
			}
			cfg := buildServerTLSConfig(caCert, retainedCAs, cur.tlsConfig.Certificates[0])
			next := &serverTLSState{
				tlsConfig:          cfg,
				leaf:               cur.leaf,
				leafPEM:            append([]byte(nil), cur.leafPEM...),
				keyPEM:             append([]byte(nil), cur.keyPEM...),
				caRaw:              append([]byte(nil), caCert.Raw...),
				caCert:             caCert,
				prevCAs:            retainedCAs,
				phase:              rolloverPhaseOverlap,
				allSecretsSyncedAt: syncedAt,
			}
			if err := p.persistStateLocked(ctx, next); err != nil {
				return false, err
			}
			p.state.Store(next)
			p.logger.Info("started xDS dual-CA rollover overlap phase", "clientsAdopted", adopted, "retainedCAs", len(retainedCAs))
			return true, nil
		}
	}

	// Same CA Secret: advance overlap/cutover state if gated prerequisites pass.
	if cur != nil && bytes.Equal(cur.caRaw, caCert.Raw) {
		validPrevs := filterValidExtraCAs(cur.prevCAs, caCert, now)
		switch cur.phase {
		case rolloverPhaseOverlap:
			// Safety valve: if existing server leaf is about to expire, cut over before expiry.
			leafSafetyCutover := !cur.leaf.NotAfter.Add(-certificateClockSkew).After(now)
			adopted, adoptErr := AllClientSecretsAdoptedCA(ctx, p.client, caCert, validPrevs, now)
			if adoptErr != nil {
				return false, adoptErr
			}
			if !adopted && !leafSafetyCutover {
				if !cur.allSecretsSyncedAt.IsZero() || restoredFromSecret {
					next := cloneState(cur)
					next.prevCAs = validPrevs
					next.allSecretsSyncedAt = time.Time{}
					if err := p.persistStateLocked(ctx, next); err != nil {
						return false, err
					}
					p.state.Store(next)
					return true, nil
				}
				return false, nil
			}
			if adopted && !leafSafetyCutover {
				if cur.allSecretsSyncedAt.IsZero() {
					next := cloneState(cur)
					next.prevCAs = validPrevs
					next.allSecretsSyncedAt = now
					if err := p.persistStateLocked(ctx, next); err != nil {
						return false, err
					}
					p.state.Store(next)
					p.logger.Info("all Gateway xDS Secrets adopted new CA; waiting projected-volume grace before leaf cutover",
						"cutoverAt", now.Add(p.caRolloverGrace).UTC().Format(time.RFC3339))
					return true, nil
				}
				if now.Before(cur.allSecretsSyncedAt.Add(p.caRolloverGrace)) {
					if restoredFromSecret {
						return true, nil
					}
					return false, nil
				}
			}
			// Fall through to mint new server leaf signed by active CA and enter cutover phase.
		case rolloverPhaseCutover:
			if len(validPrevs) == 0 {
				cfg := buildServerTLSConfig(caCert, nil, cur.tlsConfig.Certificates[0])
				next := cloneState(cur)
				next.tlsConfig = cfg
				next.prevCAs = nil
				next.phase = rolloverPhaseSteady
				next.phase2StartedAt = time.Time{}
				if err := p.persistStateLocked(ctx, next); err != nil {
					return false, err
				}
				p.state.Store(next)
				return true, nil
			}
			adopted, adoptErr := AllClientSecretsAdoptedCA(ctx, p.client, caCert, validPrevs, now)
			if adoptErr != nil {
				return false, adoptErr
			}
			if !adopted || now.Before(cur.phase2StartedAt.Add(p.caRolloverGrace)) {
				if !NeedsRotation(cur.leaf, now) {
					if restoredFromSecret {
						return true, nil
					}
					return false, nil
				}
				// Leaf nearing 2/3 expiry while still in cutover: re-mint below preserving prevCAs.
				break
			}
			// Phase 3: retire previous CAs once clients adopted new CA and grace elapsed.
			if NeedsRotation(cur.leaf, now) {
				break
			}
			cfg := buildServerTLSConfig(caCert, nil, cur.tlsConfig.Certificates[0])
			next := &serverTLSState{
				tlsConfig: cfg,
				leaf:      cur.leaf,
				leafPEM:   append([]byte(nil), cur.leafPEM...),
				keyPEM:    append([]byte(nil), cur.keyPEM...),
				caRaw:     append([]byte(nil), caCert.Raw...),
				caCert:    caCert,
				phase:     rolloverPhaseSteady,
			}
			if err := p.persistStateLocked(ctx, next); err != nil {
				return false, err
			}
			p.state.Store(next)
			p.logger.Info("retired previous xDS CA(s) from server trust store")
			return true, nil
		default:
			if !NeedsRotation(cur.leaf, now) {
				if restoredFromSecret {
					return true, nil
				}
				return false, nil
			}
		}
	}

	cfg, leaf, caRaw, certPEM, keyPEM, err := mintServerTLSMaterial(caSecret, p.operatorNamespace, now)
	if err != nil {
		return false, err
	}
	next := &serverTLSState{
		tlsConfig: cfg,
		leaf:      leaf,
		leafPEM:   certPEM,
		keyPEM:    keyPEM,
		caRaw:     caRaw,
		caCert:    caCert,
		phase:     rolloverPhaseSteady,
	}
	if cur != nil && bytes.Equal(cur.caRaw, caCert.Raw) {
		validPrevs := filterValidExtraCAs(cur.prevCAs, caCert, now)
		if len(validPrevs) > 0 {
			switch cur.phase {
			case rolloverPhaseOverlap:
				next.prevCAs = validPrevs
				next.phase = rolloverPhaseCutover
				next.phase2StartedAt = now
				next.tlsConfig = buildServerTLSConfig(caCert, validPrevs, cfg.Certificates[0])
			case rolloverPhaseCutover:
				if now.Before(cur.phase2StartedAt.Add(p.caRolloverGrace)) {
					next.prevCAs = validPrevs
					next.phase = rolloverPhaseCutover
					next.phase2StartedAt = cur.phase2StartedAt
					next.tlsConfig = buildServerTLSConfig(caCert, validPrevs, cfg.Certificates[0])
				}
			}
		}
	}
	if err := p.persistStateLocked(ctx, next); err != nil {
		return false, err
	}
	p.state.Store(next)
	p.logger.Info("refreshed xDS server TLS certificate", "serial", leaf.SerialNumber.String(), "notAfter", leaf.NotAfter.UTC().Format(time.RFC3339), "phase", next.phase)
	return true, nil
}

func leafSignedByAny(leaf *x509.Certificate, candidates []*x509.Certificate) bool {
	for _, ca := range candidates {
		if ca != nil && leaf.CheckSignatureFrom(ca) == nil {
			return true
		}
	}
	return false
}

func cloneState(src *serverTLSState) *serverTLSState {
	if src == nil {
		return nil
	}
	return &serverTLSState{
		tlsConfig:          src.tlsConfig.Clone(),
		leaf:               src.leaf,
		leafPEM:            append([]byte(nil), src.leafPEM...),
		keyPEM:             append([]byte(nil), src.keyPEM...),
		caRaw:              append([]byte(nil), src.caRaw...),
		caCert:             src.caCert,
		prevCAs:            slices.Clone(src.prevCAs),
		phase:              src.phase,
		allSecretsSyncedAt: src.allSecretsSyncedAt,
		phase2StartedAt:    src.phase2StartedAt,
	}
}

func (p *ServerTLSProvider) loadPersistedStateLocked(ctx context.Context, now time.Time) *serverTLSState {
	key := types.NamespacedName{Namespace: p.operatorNamespace, Name: CARolloverStateSecretName}
	secret := &corev1.Secret{}
	if err := p.client.Get(ctx, key, secret); err != nil {
		return nil
	}
	activeCA, err := parseLeaf(secret.Data[stateKeyActiveCACert])
	if err != nil || !activeCA.NotAfter.After(now) {
		return nil
	}
	certPEM := secret.Data[stateKeyServerCert]
	keyPEM := secret.Data[stateKeyServerKey]
	leaf, err := parseLeaf(certPEM)
	if err != nil || !leaf.NotAfter.After(now) {
		return nil
	}
	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return nil
	}
	prevCAs := parseCertBundle(secret.Data[stateKeyPreviousCACerts], activeCA, now)
	phase := string(secret.Data[stateKeyPhase])
	if phase != rolloverPhaseOverlap && phase != rolloverPhaseCutover && phase != rolloverPhaseSteady {
		phase = rolloverPhaseSteady
	}
	if phase == rolloverPhaseOverlap {
		if len(prevCAs) == 0 || !leafSignedByAny(leaf, prevCAs) {
			return nil
		}
	} else {
		if leaf.CheckSignatureFrom(activeCA) != nil {
			return nil
		}
		if len(prevCAs) == 0 {
			phase = rolloverPhaseSteady
		}
	}

	var syncedAt, phase2At time.Time
	if raw := string(secret.Data[stateKeyAllSecretsSyncedAt]); raw != "" {
		if parsed, parseErr := time.Parse(time.RFC3339Nano, raw); parseErr == nil {
			syncedAt = parsed
		}
	}
	if raw := string(secret.Data[stateKeyPhase2StartedAt]); raw != "" {
		if parsed, parseErr := time.Parse(time.RFC3339Nano, raw); parseErr == nil {
			phase2At = parsed
		}
	}

	return &serverTLSState{
		tlsConfig:          buildServerTLSConfig(activeCA, prevCAs, pair),
		leaf:               leaf,
		leafPEM:            append([]byte(nil), certPEM...),
		keyPEM:             append([]byte(nil), keyPEM...),
		caRaw:              append([]byte(nil), activeCA.Raw...),
		caCert:             activeCA,
		prevCAs:            prevCAs,
		phase:              phase,
		allSecretsSyncedAt: syncedAt,
		phase2StartedAt:    phase2At,
	}
}

func parseCertBundle(pemData []byte, activeCA *x509.Certificate, now time.Time) []*x509.Certificate {
	var parsed []*x509.Certificate
	rest := pemData
	for len(rest) > 0 {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		if block.Type != "CERTIFICATE" {
			continue
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			continue
		}
		parsed = append(parsed, cert)
	}
	return filterValidExtraCAs(parsed, activeCA, now)
}

func (p *ServerTLSProvider) persistStateLocked(ctx context.Context, st *serverTLSState) error {
	if st == nil || st.caCert == nil || len(st.leafPEM) == 0 || len(st.keyPEM) == 0 {
		return nil
	}
	data := map[string][]byte{
		stateKeyPhase:        []byte(st.phase),
		stateKeyActiveCACert: caSecretCertificatePEM(st.caCert),
		stateKeyServerCert:   append([]byte(nil), st.leafPEM...),
		stateKeyServerKey:    append([]byte(nil), st.keyPEM...),
	}
	if len(st.prevCAs) > 0 {
		var prevBundle bytes.Buffer
		for _, prevCA := range st.prevCAs {
			if prevCA != nil {
				prevBundle.Write(caSecretCertificatePEM(prevCA))
			}
		}
		if prevBundle.Len() > 0 {
			data[stateKeyPreviousCACerts] = prevBundle.Bytes()
		}
	}
	if !st.allSecretsSyncedAt.IsZero() {
		data[stateKeyAllSecretsSyncedAt] = []byte(st.allSecretsSyncedAt.UTC().Format(time.RFC3339Nano))
	}
	if !st.phase2StartedAt.IsZero() {
		data[stateKeyPhase2StartedAt] = []byte(st.phase2StartedAt.UTC().Format(time.RFC3339Nano))
	}
	key := types.NamespacedName{Namespace: p.operatorNamespace, Name: CARolloverStateSecretName}
	current := &corev1.Secret{}
	err := p.client.Get(ctx, key, current)
	if err == nil {
		current.Type = corev1.SecretTypeOpaque
		current.Data = data
		if updateErr := p.client.Update(ctx, current); updateErr != nil {
			return fmt.Errorf("update xDS CA rollover state Secret %s: %w", key, updateErr)
		}
		return nil
	}
	if !apierrors.IsNotFound(err) {
		return fmt.Errorf("get xDS CA rollover state Secret %s: %w", key, err)
	}
	secret := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: p.operatorNamespace,
			Name:      CARolloverStateSecretName,
		},
		Type: corev1.SecretTypeOpaque,
		Data: data,
	}
	if createErr := p.client.Create(ctx, secret); createErr != nil {
		if !apierrors.IsAlreadyExists(createErr) {
			return fmt.Errorf("create xDS CA rollover state Secret %s: %w", key, createErr)
		}
		if getErr := p.client.Get(ctx, key, current); getErr != nil {
			return fmt.Errorf("get concurrently created xDS CA rollover state Secret %s: %w", key, getErr)
		}
		current.Type = corev1.SecretTypeOpaque
		current.Data = data
		if updateErr := p.client.Update(ctx, current); updateErr != nil {
			return fmt.Errorf("update concurrently created xDS CA rollover state Secret %s: %w", key, updateErr)
		}
	}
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
		switch st.phase {
		case rolloverPhaseOverlap:
			if st.allSecretsSyncedAt.IsZero() {
				if p.retryInterval < delay {
					delay = p.retryInterval
				}
			} else {
				considerDeadline(st.allSecretsSyncedAt.Add(p.caRolloverGrace))
			}
		case rolloverPhaseCutover:
			considerDeadline(st.phase2StartedAt.Add(p.caRolloverGrace))
		}
	}
	return delay
}
