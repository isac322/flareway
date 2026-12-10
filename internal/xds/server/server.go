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

// Package server provides Flareway's leader-elected Delta ADS server.
package server

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"strings"
	"sync/atomic"
	"time"

	"github.com/go-logr/logr"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/keepalive"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	clusterv3 "github.com/envoyproxy/go-control-plane/envoy/config/cluster/v3"
	corev3 "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	listenerv3 "github.com/envoyproxy/go-control-plane/envoy/config/listener/v3"
	tlsv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/transport_sockets/tls/v3"
	discoverygrpc "github.com/envoyproxy/go-control-plane/envoy/service/discovery/v3"
	cachev3 "github.com/envoyproxy/go-control-plane/pkg/cache/v3"
	resourcev3 "github.com/envoyproxy/go-control-plane/pkg/resource/v3"
	serverconfig "github.com/envoyproxy/go-control-plane/pkg/server/config"
	serverv3 "github.com/envoyproxy/go-control-plane/pkg/server/v3"
	"sigs.k8s.io/controller-runtime/pkg/event"
	"sigs.k8s.io/controller-runtime/pkg/manager"
)

const (
	// DefaultAddress is the default Delta ADS listen address.
	DefaultAddress = ":18000"
	// DefaultKeepaliveTime is the server HTTP/2 PING cadence for idle streams.
	DefaultKeepaliveTime = 30 * time.Second
	// DefaultKeepaliveTimeout is the server HTTP/2 keepalive ACK wait window.
	DefaultKeepaliveTimeout = 5 * time.Second
	// DefaultKeepaliveMinTime is the minimum interval allowed between client
	// HTTP/2 keepalive PINGs before ENHANCE_YOUR_CALM triggers. It stays below
	// Envoy's 30s default keepalive interval to absorb timer jitter.
	DefaultKeepaliveMinTime = 15 * time.Second
	// DefaultGracefulStopTimeout bounds gRPC GracefulStop so wedged streams
	// cannot prevent timely shutdown or leader Lease release.
	DefaultGracefulStopTimeout = 5 * time.Second
)

var snapshotResourceTypes = []resourcev3.Type{
	resourcev3.ListenerType,
	resourcev3.RouteType,
	resourcev3.ClusterType,
	resourcev3.EndpointType,
	resourcev3.SecretType,
}

// Options configures a Delta ADS server.
type Options struct {
	Address             string
	TLSConfig           *tls.Config
	Logger              logr.Logger
	BeforeListen        func(context.Context) error
	KeepaliveTime       *time.Duration
	KeepaliveTimeout    *time.Duration
	KeepaliveMinTime    *time.Duration
	GracefulStopTimeout *time.Duration
}

// Server owns the snapshot cache, ACK tracker, and leader-elected gRPC
// lifecycle. It is safe to publish snapshots before Start is called.
type Server struct {
	address             string
	tlsConfig           *tls.Config
	logger              logr.Logger
	beforeListen        func(context.Context) error
	cache               *orderedDeltaCache
	tracker             *AckTracker
	peerCerts           *peerCertTracker
	events              chan event.GenericEvent
	ready               atomic.Bool
	keepaliveTime       time.Duration
	keepaliveTimeout    time.Duration
	keepaliveMinTime    time.Duration
	gracefulStopTimeout time.Duration
}

var _ manager.Runnable = (*Server)(nil)
var _ manager.LeaderElectionRunnable = (*Server)(nil)

// New constructs a Delta ADS Runnable. TLSConfig must require and verify
// client certificates; pki.ServerTLSConfig returns a suitable configuration.
func New(opts Options) (*Server, error) {
	if opts.TLSConfig == nil {
		return nil, errors.New("xDS TLS configuration is required")
	}
	if opts.TLSConfig.ClientAuth != tls.RequireAndVerifyClientCert || opts.TLSConfig.ClientCAs == nil {
		return nil, errors.New("xDS TLS configuration must require and verify client certificates")
	}
	keepaliveTime := DefaultKeepaliveTime
	if opts.KeepaliveTime != nil {
		if *opts.KeepaliveTime < time.Second {
			return nil, fmt.Errorf("xDS keepalive time %s must be at least 1s", *opts.KeepaliveTime)
		}
		keepaliveTime = *opts.KeepaliveTime
	}
	keepaliveTimeout := DefaultKeepaliveTimeout
	if opts.KeepaliveTimeout != nil {
		if *opts.KeepaliveTimeout <= 0 {
			return nil, fmt.Errorf("xDS keepalive timeout %s must be positive", *opts.KeepaliveTimeout)
		}
		keepaliveTimeout = *opts.KeepaliveTimeout
	}
	keepaliveMinTime := DefaultKeepaliveMinTime
	if opts.KeepaliveMinTime != nil {
		if *opts.KeepaliveMinTime <= 0 {
			return nil, fmt.Errorf("xDS keepalive minimum interval %s must be positive", *opts.KeepaliveMinTime)
		}
		keepaliveMinTime = *opts.KeepaliveMinTime
	}
	gracefulStopTimeout := DefaultGracefulStopTimeout
	if opts.GracefulStopTimeout != nil {
		if *opts.GracefulStopTimeout <= 0 {
			return nil, fmt.Errorf("xDS graceful stop timeout %s must be positive", *opts.GracefulStopTimeout)
		}
		gracefulStopTimeout = *opts.GracefulStopTimeout
	}
	address := opts.Address
	if address == "" {
		address = DefaultAddress
	}
	logger := opts.Logger
	if logger.GetSink() == nil {
		logger = logr.Discard()
	}
	tracker := NewAckTracker()
	cache := newOrderedDeltaCache(nil, gatewayNodeHash{})
	return &Server{
		address:             address,
		tlsConfig:           opts.TLSConfig.Clone(),
		logger:              logger,
		beforeListen:        opts.BeforeListen,
		cache:               cache,
		tracker:             tracker,
		peerCerts:           newPeerCertTracker(),
		events:              make(chan event.GenericEvent, 256),
		keepaliveTime:       keepaliveTime,
		keepaliveTimeout:    keepaliveTimeout,
		keepaliveMinTime:    keepaliveMinTime,
		gracefulStopTimeout: gracefulStopTimeout,
	}, nil
}

// Ready reports whether the leader-elected xDS gRPC listener has bound and is
// actively serving requests.
func (s *Server) Ready() error {
	if s == nil || !s.ready.Load() {
		return errors.New("xDS server is not listening")
	}
	return nil
}

// Start serves Delta ADS until ctx is canceled. It implements
// controller-runtime manager.Runnable.
func (s *Server) Start(ctx context.Context) error {
	if s.beforeListen != nil {
		if err := s.beforeListen(ctx); err != nil {
			return fmt.Errorf("prepare xDS server before listen: %w", err)
		}
	}
	listener, err := net.Listen("tcp", s.address)
	if err != nil {
		return fmt.Errorf("listen for xDS on %s: %w", s.address, err)
	}
	defer func() { _ = listener.Close() }()

	callbacks := serverv3.CallbackFuncs{
		DeltaStreamClosedFunc: func(streamID int64, _ *corev3.Node) {
			s.cache.OnStreamClosed(streamID)
			node := s.tracker.OnStreamClosed(streamID)
			if ctx.Err() != nil {
				return
			}
			namespace, name, ok := strings.Cut(node, "/")
			if !ok || namespace == "" || name == "" {
				return
			}
			select {
			case s.events <- event.GenericEvent{
				Object: &metav1.PartialObjectMetadata{
					ObjectMeta: metav1.ObjectMeta{
						Namespace: namespace,
						Name:      name,
					},
				},
			}:
			default:
			}
		},
		StreamDeltaRequestFunc: func(streamID int64, req *discoverygrpc.DeltaDiscoveryRequest) error {
			s.cache.BindRequestStream(req, streamID)
			s.cache.OnRequest(streamID, req)
			s.tracker.OnRequest(streamID, req)
			return nil
		},
		StreamDeltaResponseFunc: func(streamID int64, req *discoverygrpc.DeltaDiscoveryRequest, resp *discoverygrpc.DeltaDiscoveryResponse) {
			fp, ok := s.cache.ConsumeResponseFingerprint(resp)
			s.cache.OnResponse(streamID, req, resp)
			s.tracker.OnResponseWithFingerprint(streamID, req, resp, fp, ok)
		},
	}
	xdsServer := serverv3.NewServer(
		ctx,
		s.cache,
		callbacks,
		serverconfig.DeactivateLegacyWildcardForTypes([]string{
			resourcev3.RouteType,
			resourcev3.EndpointType,
			resourcev3.SecretType,
		}),
	)
	grpcServer := grpc.NewServer(
		grpc.Creds(newTrackingTLSCreds(credentials.NewTLS(s.tlsConfig.Clone()), s.peerCerts)),
		grpc.StreamInterceptor(sanAuthorizationInterceptor(s.peerCerts)),
		grpc.MaxConcurrentStreams(1_000_000),
		grpc.KeepaliveParams(keepalive.ServerParameters{Time: s.keepaliveTime, Timeout: s.keepaliveTimeout}),
		grpc.KeepaliveEnforcementPolicy(keepalive.EnforcementPolicy{MinTime: s.keepaliveMinTime, PermitWithoutStream: true}),
	)
	discoverygrpc.RegisterAggregatedDiscoveryServiceServer(grpcServer, xdsServer)

	stopped := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
			s.ready.Store(false)
			timer := time.AfterFunc(s.gracefulStopTimeout, grpcServer.Stop)
			grpcServer.GracefulStop()
			timer.Stop()
		case <-stopped:
		}
	}()
	s.ready.Store(true)
	defer s.ready.Store(false)
	s.logger.Info("starting Delta ADS server", "address", s.address)
	err = grpcServer.Serve(listener)
	close(stopped)
	if err == nil || errors.Is(err, grpc.ErrServerStopped) || ctx.Err() != nil {
		return nil
	}
	return fmt.Errorf("serve xDS: %w", err)
}

// NeedLeaderElection makes the xDS server active only on the elected manager
// replica, matching the single-writer snapshot contract.
func (*Server) NeedLeaderElection() bool {
	return true
}

// SetSnapshot validates and publishes a complete snapshot for node, where node
// is the Gateway key "namespace/name".
func (s *Server) SetSnapshot(ctx context.Context, node string, snapshot *cachev3.Snapshot) error {
	if node == "" {
		return errors.New("xDS snapshot node key is required")
	}
	if snapshot == nil {
		return errors.New("xDS snapshot is nil")
	}
	if err := snapshot.Consistent(); err != nil {
		return fmt.Errorf("validate xDS snapshot for %s: %w", node, err)
	}
	if err := snapshot.ConstructVersionMap(); err != nil {
		return fmt.Errorf("construct Delta xDS version map for %s: %w", node, err)
	}
	version, fingerprints, expectedResources, err := snapshotVersionAndFingerprints(snapshot)
	if err != nil {
		return fmt.Errorf("inspect xDS snapshot for %s: %w", node, err)
	}
	s.tracker.ExpectSnapshotResources(node, version, fingerprints, snapshotRequiredTypes(snapshot), expectedResources)
	if err := s.cache.SetSnapshot(ctx, node, snapshot); err != nil {
		return fmt.Errorf("publish xDS snapshot for %s: %w", node, err)
	}
	return nil
}

// ClearSnapshot removes a Gateway snapshot and its convergence state.
func (s *Server) ClearSnapshot(node string) {
	s.cache.ClearSnapshot(node)
	s.tracker.Forget(node)
}

// IsACKed reports whether every live stream has proven the current resource
// fingerprints for its subscribed and required types. Matching initial versions
// on reconnect count as proof even when received before snapshot publication.
func (s *Server) IsACKed(node, version string) bool {
	return s.tracker.IsACKed(node, version)
}

// IsACKedForNodes reports whether every expected Envoy node.id on node has at
// least one live stream and every live stream for those node IDs has proven
// the requested snapshot fingerprints.
func (s *Server) IsACKedForNodes(node, version string, nodeIDs []string) bool {
	return s.tracker.IsACKedForNodes(node, version, nodeIDs)
}

// CheckClientCAAdoption reports whether every open mTLS connection and every
// expected active Envoy node.id stream presents a client certificate signed by
// activeCA. When the server is not yet ready/listening, it returns false.
func (s *Server) CheckClientCAAdoption(activeCA *x509.Certificate, requiredNodeIDs map[string][]string) (adopted bool, laggingConns int, missingNodes []string) {
	if s == nil || s.peerCerts == nil || !s.ready.Load() {
		return false, 0, nil
	}
	return s.peerCerts.checkClientCAAdoption(activeCA, requiredNodeIDs)
}

// RecycleLaggingConnections closes open mTLS connections whose verified client
// certificate is not signed by activeCA so Envoy pods reopen streams using
// their projected Secret credentials.
func (s *Server) RecycleLaggingConnections(activeCA *x509.Certificate) int {
	if s == nil || s.peerCerts == nil || !s.ready.Load() {
		return 0
	}
	return s.peerCerts.recycleLaggingConnections(activeCA)
}

// ACKDetails explains why the requested snapshot has not converged.
func (s *Server) ACKDetails(node, version string) string {
	return s.tracker.ConvergenceDetails(node, version)
}

// ACKDetailsForNodes explains why the expected Envoy pods have not converged
// without exposing stream or Pod UIDs.
func (s *Server) ACKDetailsForNodes(node, version string, nodeIDs []string) string {
	return s.tracker.ConvergenceDetailsForNodes(node, version, nodeIDs)
}

// Events emits a Gateway-keyed generic event when an xDS stream closes.
func (s *Server) Events() <-chan event.GenericEvent {
	return s.events
}

// LastNACK returns the latest rejection for node.
func (s *Server) LastNACK(node string) (version, detail string, ok bool) {
	nack, ok := s.tracker.LastNACK(node)
	if !ok {
		return "", "", false
	}
	return nack.Version, nack.Detail, true
}

// AckTracker exposes the read-only convergence source for diagnostics and
// focused controller integration.
func (s *Server) AckTracker() *AckTracker {
	return s.tracker
}

// Cache returns the underlying cache for xDS diagnostics.
func (s *Server) Cache() cachev3.SnapshotCache {
	return s.cache
}

type gatewayNodeHash struct{}

func (gatewayNodeHash) ID(node *corev3.Node) string {
	if node == nil {
		return ""
	}
	return node.GetCluster()
}

func snapshotVersionAndFingerprints(snapshot *cachev3.Snapshot) (string, map[string]string, map[string]map[string]string, error) {
	version := snapshot.GetVersion(resourcev3.ListenerType)
	if version == "" {
		return "", nil, nil, errors.New("snapshot has no version")
	}
	var referencedSecrets map[string]struct{}
	if len(snapshot.GetResources(resourcev3.SecretType)) > 0 {
		referencedSecrets = snapshotReferencedSecrets(snapshot)
	}
	fingerprints := make(map[string]string)
	expectedResources := make(map[string]map[string]string)
	for _, typeURL := range snapshotResourceTypes {
		current := snapshot.GetVersion(typeURL)
		if current != "" && current != version {
			return "", nil, nil, fmt.Errorf("resource type %s has version %q, want %q", typeURL, current, version)
		}
		if len(snapshot.GetResources(typeURL)) == 0 {
			continue
		}
		versionMap := snapshot.GetVersionMap(string(typeURL))
		if typeURL == resourcev3.SecretType {
			versionMap = filterVersionMapByNames(versionMap, referencedSecrets)
			if len(versionMap) == 0 {
				continue
			}
		}
		fingerprint, err := fingerprintVersionMap(versionMap)
		if err != nil {
			return "", nil, nil, fmt.Errorf("fingerprint resources for %s: %w", typeURL, err)
		}
		fingerprints[string(typeURL)] = fingerprint
		copied := make(map[string]string, len(versionMap))
		for k, v := range versionMap {
			copied[k] = v
		}
		expectedResources[string(typeURL)] = copied
	}
	return version, fingerprints, expectedResources, nil
}

func filterVersionMapByNames(versionMap map[string]string, allow map[string]struct{}) map[string]string {
	if len(versionMap) == 0 || len(allow) == 0 {
		return nil
	}
	filtered := make(map[string]string, len(allow))
	for name, ver := range versionMap {
		if _, ok := allow[name]; ok {
			filtered[name] = ver
		}
	}
	return filtered
}

func fingerprintVersionMap(versionMap map[string]string) (string, error) {
	data, err := json.Marshal(versionMap)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:]), nil
}

func snapshotRequiredTypes(snapshot *cachev3.Snapshot) map[string]struct{} {
	required := make(map[string]struct{})
	for _, typeURL := range []resourcev3.Type{resourcev3.ListenerType, resourcev3.ClusterType} {
		if len(snapshot.GetResources(typeURL)) > 0 {
			required[string(typeURL)] = struct{}{}
		}
	}
	for typeURL := range cachev3.GetAllResourceReferences(snapshot.Resources) {
		if len(snapshot.GetResources(typeURL)) > 0 {
			required[string(typeURL)] = struct{}{}
		}
	}
	if len(snapshotReferencedSecrets(snapshot)) > 0 {
		required[string(resourcev3.SecretType)] = struct{}{}
	}
	return required
}

func snapshotReferencedSecrets(snapshot cachev3.ResourceSnapshot) map[string]struct{} {
	referenced := make(map[string]struct{})
	secretResources := snapshot.GetResources(resourcev3.SecretType)
	if len(secretResources) == 0 {
		return referenced
	}
	record := func(name string) {
		if _, ok := secretResources[name]; ok {
			referenced[name] = struct{}{}
		}
	}
	for _, item := range snapshot.GetResources(resourcev3.ListenerType) {
		if listener, ok := item.(*listenerv3.Listener); ok {
			listenerSDSRequired(listener, record)
		}
	}
	for _, item := range snapshot.GetResources(resourcev3.ClusterType) {
		if cluster, ok := item.(*clusterv3.Cluster); ok {
			clusterSDSRequired(cluster, record)
		}
	}
	return referenced
}

func listenerSDSRequired(listener *listenerv3.Listener, mark func(string)) {
	chains := append([]*listenerv3.FilterChain(nil), listener.GetFilterChains()...)
	if listener.GetDefaultFilterChain() != nil {
		chains = append(chains, listener.GetDefaultFilterChain())
	}
	for _, chain := range chains {
		socket := chain.GetTransportSocket()
		if socket == nil {
			continue
		}
		typed := socket.GetTypedConfig()
		if typed == nil {
			continue
		}
		ctx := &tlsv3.DownstreamTlsContext{}
		if typed.UnmarshalTo(ctx) != nil {
			continue
		}
		for _, cfg := range ctx.GetCommonTlsContext().GetTlsCertificateSdsSecretConfigs() {
			mark(cfg.GetName())
		}
		if cfg := ctx.GetCommonTlsContext().GetValidationContextSdsSecretConfig(); cfg != nil {
			mark(cfg.GetName())
		}
		if combined := ctx.GetCommonTlsContext().GetCombinedValidationContext(); combined != nil {
			if cfg := combined.GetValidationContextSdsSecretConfig(); cfg != nil {
				mark(cfg.GetName())
			}
		}
	}
}

func clusterSDSRequired(cluster *clusterv3.Cluster, mark func(string)) {
	socket := cluster.GetTransportSocket()
	if socket == nil {
		return
	}
	typed := socket.GetTypedConfig()
	if typed == nil {
		return
	}
	ctx := &tlsv3.UpstreamTlsContext{}
	if typed.UnmarshalTo(ctx) != nil {
		return
	}
	common := ctx.GetCommonTlsContext()
	for _, cfg := range common.GetTlsCertificateSdsSecretConfigs() {
		mark(cfg.GetName())
	}
	if cfg := common.GetValidationContextSdsSecretConfig(); cfg != nil {
		mark(cfg.GetName())
	}
	if combined := common.GetCombinedValidationContext(); combined != nil {
		if cfg := combined.GetValidationContextSdsSecretConfig(); cfg != nil {
			mark(cfg.GetName())
		}
	}
}
