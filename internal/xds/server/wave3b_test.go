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

package server

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"sync"
	"testing"
	"time"

	clusterv3 "github.com/envoyproxy/go-control-plane/envoy/config/cluster/v3"
	corev3 "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	endpointv3 "github.com/envoyproxy/go-control-plane/envoy/config/endpoint/v3"
	listenerv3 "github.com/envoyproxy/go-control-plane/envoy/config/listener/v3"
	routev3 "github.com/envoyproxy/go-control-plane/envoy/config/route/v3"
	routerv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/http/router/v3"
	hcmv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/network/http_connection_manager/v3"
	tlsv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/transport_sockets/tls/v3"
	discoveryv3 "github.com/envoyproxy/go-control-plane/envoy/service/discovery/v3"
	cachetypes "github.com/envoyproxy/go-control-plane/pkg/cache/types"
	cachev3 "github.com/envoyproxy/go-control-plane/pkg/cache/v3"
	resourcev3 "github.com/envoyproxy/go-control-plane/pkg/resource/v3"
	streamv3 "github.com/envoyproxy/go-control-plane/pkg/server/stream/v3"
	statuspb "google.golang.org/genproto/googleapis/rpc/status"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/protobuf/types/known/anypb"
	"google.golang.org/protobuf/types/known/durationpb"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	"github.com/isac322/flareway/internal/xds/pki"
)

func TestServerLiveTLSProviderRotationAndReadyLifecycle(t *testing.T) {
	scheme := runtime.NewScheme()
	if err := clientgoscheme.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	kube := fake.NewClientBuilder().WithScheme(scheme).Build()

	var clockMu sync.Mutex
	now := time.Now().UTC()
	clock := func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return now
	}
	advance := func(d time.Duration) {
		clockMu.Lock()
		defer clockMu.Unlock()
		now = now.Add(d)
	}

	provider := pki.NewServerTLSProvider(kube, pki.SystemNamespace, pki.WithNow(clock))
	gwKey := types.NamespacedName{Namespace: "apps", Name: "edge"}
	owner := metav1.OwnerReference{
		APIVersion: "gateway.networking.k8s.io/v1",
		Kind:       "Gateway",
		Name:       gwKey.Name,
		UID:        "gw-uid",
		Controller: ptr.To(true),
	}

	if err := provider.Refresh(context.Background()); err != nil {
		t.Fatal(err)
	}
	clientSecret, err := pki.EnsureClientCertInNamespace(context.Background(), kube, gwKey, owner, pki.SystemNamespace)
	if err != nil {
		t.Fatal(err)
	}
	clientCert, err := tls.X509KeyPair(clientSecret.Data["tls.crt"], clientSecret.Data["tls.key"])
	if err != nil {
		t.Fatal(err)
	}

	// Re-build CA pool for dialer from CA Secret.
	caSecret, err := pki.EnsureCAInNamespace(context.Background(), kube, pki.SystemNamespace)
	if err != nil {
		t.Fatal(err)
	}
	clientTLS, err := pki.ServerTLSConfigInNamespace(caSecret, pki.SystemNamespace)
	if err != nil {
		t.Fatal(err)
	}
	caPool := clientTLS.ClientCAs

	addr := reserveLoopbackAddr(t)
	srv, err := New(Options{
		Address:             addr,
		TLSConfig:           provider.TLSConfig(),
		BeforeListen:        provider.Refresh,
		GracefulStopTimeout: ptr.To(250 * time.Millisecond),
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := srv.Ready(); err == nil {
		t.Fatal("Ready() succeeded before Start()")
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- srv.Start(ctx) }()

	deadline := time.Now().Add(5 * time.Second)
	for srv.Ready() != nil {
		if time.Now().After(deadline) {
			t.Fatal("xDS server did not become Ready within 5s")
		}
		time.Sleep(10 * time.Millisecond)
	}

	handshakeSerial := func() string {
		conn, dialErr := tls.DialWithDialer(&net.Dialer{Timeout: 2 * time.Second}, "tcp", addr, &tls.Config{
			MinVersion:   tls.VersionTLS13,
			ServerName:   "flareway-xds.flareway-system.svc.cluster.local",
			RootCAs:      caPool,
			Certificates: []tls.Certificate{clientCert},
			Time:         clock,
		})
		if dialErr != nil {
			t.Fatalf("tls.Dial() = %v", dialErr)
		}
		defer func() { _ = conn.Close() }()
		state := conn.ConnectionState()
		if len(state.PeerCertificates) == 0 {
			t.Fatal("missing peer leaf certificate")
		}
		return state.PeerCertificates[0].SerialNumber.String()
	}

	firstSerial := handshakeSerial()

	// Keep an open stream while rotating the server certificate in-memory,
	// then confirm new handshakes observe the rotated serial AND shutdown stays bounded.
	creds := credentials.NewTLS(&tls.Config{
		MinVersion:   tls.VersionTLS13,
		ServerName:   "flareway-xds.flareway-system.svc.cluster.local",
		RootCAs:      caPool,
		Certificates: []tls.Certificate{clientCert},
		Time:         clock,
	})
	grpcConn, err := grpc.NewClient(addr, grpc.WithTransportCredentials(creds))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = grpcConn.Close() }()
	adsStream, err := discoveryv3.NewAggregatedDiscoveryServiceClient(grpcConn).DeltaAggregatedResources(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := adsStream.Send(&discoveryv3.DeltaDiscoveryRequest{
		Node:    &corev3.Node{Cluster: gwKey.String(), Id: "apps/edge/pod-1"},
		TypeUrl: resourcev3.ListenerType,
	}); err != nil {
		t.Fatal(err)
	}

	advance(61 * 24 * time.Hour)
	if err := provider.Refresh(ctx); err != nil {
		t.Fatalf("provider.Refresh() error = %v", err)
	}
	secondSerial := handshakeSerial()
	if secondSerial == firstSerial {
		t.Fatalf("running Server still served old leaf serial %s after live rotation", firstSerial)
	}

	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Server.Start() error on cancel = %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("Server.Start() blocked past GracefulStopTimeout with open stream")
	}
	if err := srv.Ready(); err == nil {
		t.Fatal("Ready() still nil after cancellation")
	}
}

func TestServerCoordinatedDualCARolloverReconnects(t *testing.T) {
	scheme := runtime.NewScheme()
	if err := clientgoscheme.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	kube := fake.NewClientBuilder().WithScheme(scheme).Build()

	var clockMu sync.Mutex
	now := time.Now().UTC()
	clock := func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return now
	}
	advance := func(d time.Duration) {
		clockMu.Lock()
		defer clockMu.Unlock()
		now = now.Add(d)
	}

	provider := pki.NewServerTLSProvider(kube, pki.SystemNamespace, pki.WithNow(clock), pki.WithCARolloverGrace(5*time.Minute), pki.WithLeaderGatedWrites())
	if err := provider.PromoteLeader(context.Background()); err != nil {
		t.Fatal(err)
	}
	gwKey := types.NamespacedName{Namespace: "apps", Name: "edge"}
	owner := metav1.OwnerReference{
		APIVersion: "gateway.networking.k8s.io/v1", Kind: "Gateway",
		Name: gwKey.Name, UID: "gw-uid", Controller: ptr.To(true),
	}
	oldSecret, err := pki.EnsureClientCertInNamespaceAt(context.Background(), kube, gwKey, owner, pki.SystemNamespace, clock())
	if err != nil {
		t.Fatal(err)
	}
	oldClientPair, _ := tls.X509KeyPair(oldSecret.Data["tls.crt"], oldSecret.Data["tls.key"])
	oldPool := x509.NewCertPool()
	oldPool.AppendCertsFromPEM(oldSecret.Data["ca.crt"])

	addr := reserveLoopbackAddr(t)
	srv, err := New(Options{Address: addr, TLSConfig: provider.TLSConfig()})
	if err != nil {
		t.Fatal(err)
	}
	wireLiveAdoptionCheck := func(p *pki.ServerTLSProvider, s *Server) {
		p.SetClientAdoptionCheck(func(cctx context.Context, activeCA *x509.Certificate, extras []*x509.Certificate, now time.Time) (bool, error) {
			ok, err := pki.AllClientSecretsAdoptedCA(cctx, kube, activeCA, extras, now)
			if err != nil || !ok {
				return false, err
			}
			adopted, laggingConns, _ := s.CheckClientCAAdoption(activeCA, map[string][]string{gwKey.String(): {"apps/edge/pod-1"}})
			if laggingConns > 0 {
				s.RecycleLaggingConnections(activeCA)
				return false, nil
			}
			return adopted, nil
		})
	}
	wireLiveAdoptionCheck(provider, srv)

	snap, err := cachev3.NewSnapshot("v1", map[resourcev3.Type][]cachetypes.Resource{
		resourcev3.ListenerType: {&listenerv3.Listener{Name: "l1"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := srv.SetSnapshot(context.Background(), gwKey.String(), snap); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- srv.Start(ctx) }()
	for srv.Ready() != nil {
		time.Sleep(10 * time.Millisecond)
	}

	openADSStream := func(targetAddr string, pair tls.Certificate, rootCAs *x509.CertPool) (discoveryv3.AggregatedDiscoveryService_DeltaAggregatedResourcesClient, func(), error) {
		creds := credentials.NewTLS(&tls.Config{
			MinVersion:   tls.VersionTLS13,
			ServerName:   "flareway-xds.flareway-system.svc.cluster.local",
			RootCAs:      rootCAs,
			Certificates: []tls.Certificate{pair},
			Time:         clock,
		})
		conn, dialErr := grpc.NewClient(targetAddr, grpc.WithTransportCredentials(creds))
		if dialErr != nil {
			return nil, nil, dialErr
		}
		streamCtx, streamCancel := context.WithCancel(context.Background())
		stream, serr := discoveryv3.NewAggregatedDiscoveryServiceClient(conn).DeltaAggregatedResources(streamCtx)
		if serr != nil {
			streamCancel()
			_ = conn.Close()
			return nil, nil, serr
		}
		if err := stream.Send(&discoveryv3.DeltaDiscoveryRequest{
			Node:    &corev3.Node{Cluster: gwKey.String(), Id: "apps/edge/pod-1"},
			TypeUrl: resourcev3.ListenerType,
		}); err != nil {
			streamCancel()
			_ = conn.Close()
			return nil, nil, err
		}
		if _, rerr := stream.Recv(); rerr != nil {
			streamCancel()
			_ = conn.Close()
			return nil, nil, rerr
		}
		return stream, func() {
			streamCancel()
			_ = conn.Close()
		}, nil
	}

	tryADS := func(targetAddr string, pair tls.Certificate, rootCAs *x509.CertPool) error {
		_, cleanup, err := openADSStream(targetAddr, pair, rootCAs)
		if err != nil {
			return err
		}
		cleanup()
		return nil
	}

	// Keep a live Envoy stream connected with the old CA1 certificate/pool.
	oldStream, closeOldStream, err := openADSStream(addr, oldClientPair, oldPool)
	if err != nil {
		t.Fatalf("open initial old-CA ADS stream: %v", err)
	}
	defer closeOldStream()

	// Replace CA Secret with a fresh self-signed CA.
	oldCASecret := &corev1.Secret{}
	if err := kube.Get(ctx, types.NamespacedName{Namespace: pki.SystemNamespace, Name: pki.CASecretName}, oldCASecret); err != nil {
		t.Fatal(err)
	}
	_ = kube.Delete(ctx, oldCASecret)
	if _, err := pki.EnsureCAInNamespace(ctx, kube, pki.SystemNamespace); err != nil {
		t.Fatal(err)
	}

	// Phase 1: server refreshes FIRST (keeping old leaf + trusting old+new CAs).
	if err := provider.Refresh(ctx); err != nil {
		t.Fatal(err)
	}
	// While client Secret has NOT yet adopted the new CA, advancing 10m stays in Phase 1.
	advance(10 * time.Minute)
	if err := provider.Refresh(ctx); err != nil {
		t.Fatal(err)
	}
	if err := tryADS(addr, oldClientPair, oldPool); err != nil {
		t.Fatalf("Phase 1 unsynced old-only client failed mTLS: %v", err)
	}

	// Client Secret now adopts new CA with dual-CA bundle, BUT Envoy Pod stream is STILL
	// connected with old CA1 cert (simulating delayed kubelet projected-volume sync!).
	newSecret, err := pki.EnsureClientCertInNamespaceWithTrustAt(ctx, kube, gwKey, owner, pki.SystemNamespace, clock(), provider.ExtraTrustedCAs(clock()))
	if err != nil {
		t.Fatal(err)
	}
	newClientPair, _ := tls.X509KeyPair(newSecret.Data["tls.crt"], newSecret.Data["tls.key"])
	dualPool := x509.NewCertPool()
	dualPool.AppendCertsFromPEM(newSecret.Data["ca.crt"])

	// Refresh detects lagging CA1 stream, recycles ONLY oldStream, and BLOCKS cutover
	// even when grace (10m > 5m) elapses while the lagging Envoy hasn't reconnected on CA2!
	if err := provider.Refresh(ctx); err != nil {
		t.Fatal(err)
	}
	_, recvErr := oldStream.Recv()
	if recvErr == nil {
		t.Fatal("expected lagging old-CA stream to be recycled by Refresh")
	}
	closeOldStream()

	// Simulate slow kubelet: Envoy reconnects with oldClientPair + oldPool FIRST, then advances +10m!
	// Live adoption gate MUST STILL keep Phase 1 so old-only Envoy keeps working.
	_, closeSlowStream, err := openADSStream(addr, oldClientPair, oldPool)
	if err != nil {
		t.Fatalf("Phase 1 slow-kubelet old-only reconnect failed: %v", err)
	}
	advance(10 * time.Minute)
	if err := provider.Refresh(ctx); err != nil {
		t.Fatal(err)
	}
	closeSlowStream()
	if err := tryADS(addr, oldClientPair, oldPool); err != nil {
		t.Fatalf("Phase 1 cut over prematurely while Envoy still presented old CA1 cert: %v", err)
	}

	// Now Envoy projected volume has synced: connect live stream with CA2 client cert + dualPool.
	_, closeNewStream, err := openADSStream(addr, newClientPair, dualPool)
	if err != nil {
		t.Fatalf("Phase 1 synced new client failed mTLS: %v", err)
	}
	if err := provider.Refresh(ctx); err != nil {
		t.Fatal(err)
	}
	closeNewStream()

	// Simulate controller restart DURING Phase 1 overlap (with allSecretsSyncedAt latched):
	// brand-new provider + Server must recover prevCA and old-CA leaf from flareway-xds-ca-state,
	// so BOTH an old-only-pool Envoy and a dual-pool Envoy succeed on the restarted server!
	cancel()
	if err := <-done; err != nil {
		t.Fatalf("Server.Start() = %v", err)
	}
	restartedProvider := pki.NewServerTLSProvider(kube, pki.SystemNamespace, pki.WithNow(clock), pki.WithCARolloverGrace(5*time.Minute), pki.WithLeaderGatedWrites())
	addr2 := reserveLoopbackAddr(t)
	srv2, err := New(Options{Address: addr2, TLSConfig: restartedProvider.TLSConfig(), BeforeListen: restartedProvider.PromoteLeader})
	if err != nil {
		t.Fatal(err)
	}
	wireLiveAdoptionCheck(restartedProvider, srv2)
	if err := srv2.SetSnapshot(context.Background(), gwKey.String(), snap); err != nil {
		t.Fatal(err)
	}
	ctx2, cancel2 := context.WithCancel(context.Background())
	defer cancel2()
	done2 := make(chan error, 1)
	go func() { done2 <- srv2.Start(ctx2) }()
	for srv2.Ready() != nil {
		time.Sleep(10 * time.Millisecond)
	}
	if err := tryADS(addr2, oldClientPair, oldPool); err != nil {
		t.Fatalf("restarted server rejected old-only client during Phase 1 overlap: %v", err)
	}
	if err := tryADS(addr2, newClientPair, dualPool); err != nil {
		t.Fatalf("restarted server rejected dual-CA new client during Phase 1 overlap: %v", err)
	}

	// Keep active CA2 stream open so CheckClientCAAdoption confirms live pod on CA2,
	// latch allSecretsSyncedAt on the restarted server, then advance 5m rollover
	// grace to cut over server leaf to CA2.
	_, closeLive2, err := openADSStream(addr2, newClientPair, dualPool)
	if err != nil {
		t.Fatalf("open live CA2 stream on srv2: %v", err)
	}
	defer closeLive2()
	if err := restartedProvider.Refresh(ctx2); err != nil {
		t.Fatal(err)
	}
	advance(5 * time.Minute)
	if err := restartedProvider.Refresh(ctx2); err != nil {
		t.Fatal(err)
	}
	// An old-only CA bundle MUST now fail to verify the new-CA server leaf (proves cutover happened),
	// whereas a client trusting dualPool with an old client cert is still accepted by ClientCAs!
	if err := tryADS(addr2, oldClientPair, oldPool); err == nil {
		t.Fatal("Phase 2 server still serving old-CA leaf to old-only client pool")
	}
	if err := tryADS(addr2, oldClientPair, dualPool); err != nil {
		t.Fatalf("Phase 2 lagging client cert rejected prematurely against dualPool: %v", err)
	}

	// Phase 3: after retiring old CA, new client succeeds while old client cert fails closed.
	advance(5 * time.Minute)
	if err := restartedProvider.Refresh(ctx2); err != nil {
		t.Fatal(err)
	}
	closeLive2()
	if err := tryADS(addr2, newClientPair, dualPool); err != nil {
		t.Fatalf("Phase 3 new client failed mTLS: %v", err)
	}
	if err := tryADS(addr2, oldClientPair, dualPool); err == nil {
		t.Fatal("Phase 3 unexpectedly accepted retired old CA client certificate")
	}
	cancel2()
	if err := <-done2; err != nil {
		t.Fatalf("Server.Start() = %v", err)
	}
}

func TestServerDeactivatesLegacyWildcardForRDS_EDS_SDS(t *testing.T) {
	gwKey := types.NamespacedName{Namespace: "apps", Name: "edge"}
	serverTLS, caPool, clientCert := newTestGatewayCerts(t, gwKey)
	addr := reserveLoopbackAddr(t)
	srv, err := New(Options{Address: addr, TLSConfig: serverTLS})
	if err != nil {
		t.Fatal(err)
	}

	routerAny, _ := anypb.New(&routerv3.Router{})
	hcmAny, _ := anypb.New(&hcmv3.HttpConnectionManager{
		StatPrefix: "test",
		RouteSpecifier: &hcmv3.HttpConnectionManager_Rds{
			Rds: &hcmv3.Rds{RouteConfigName: "route-a"},
		},
		HttpFilters: []*hcmv3.HttpFilter{{
			Name:       "envoy.filters.http.router",
			ConfigType: &hcmv3.HttpFilter_TypedConfig{TypedConfig: routerAny},
		}},
	})
	listener := &listenerv3.Listener{
		Name: "listener-a",
		Address: &corev3.Address{Address: &corev3.Address_SocketAddress{SocketAddress: &corev3.SocketAddress{
			Address: "127.0.0.1", PortSpecifier: &corev3.SocketAddress_PortValue{PortValue: 18080},
		}}},
		FilterChains: []*listenerv3.FilterChain{{
			Filters: []*listenerv3.Filter{{
				Name:       "envoy.filters.network.http_connection_manager",
				ConfigType: &listenerv3.Filter_TypedConfig{TypedConfig: hcmAny},
			}},
		}},
	}
	routeCfg := &routev3.RouteConfiguration{Name: "route-a"}
	cluster := &clusterv3.Cluster{
		Name:                 "cluster-a",
		ConnectTimeout:       durationpb.New(5 * time.Second),
		ClusterDiscoveryType: &clusterv3.Cluster_Type{Type: clusterv3.Cluster_EDS},
	}
	cla := &endpointv3.ClusterLoadAssignment{ClusterName: "cluster-a"}
	secret := &tlsv3.Secret{Name: "secret-a"}

	snap, err := cachev3.NewSnapshot("v1", map[resourcev3.Type][]cachetypes.Resource{
		resourcev3.ListenerType: {listener},
		resourcev3.RouteType:    {routeCfg},
		resourcev3.ClusterType:  {cluster},
		resourcev3.EndpointType: {cla},
		resourcev3.SecretType:   {secret},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := srv.SetSnapshot(context.Background(), gwKey.String(), snap); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = srv.Start(ctx) }()

	deadline := time.Now().Add(5 * time.Second)
	for srv.Ready() != nil {
		if time.Now().After(deadline) {
			t.Fatal("server never became Ready")
		}
		time.Sleep(10 * time.Millisecond)
	}

	creds := credentials.NewTLS(&tls.Config{
		MinVersion:   tls.VersionTLS13,
		RootCAs:      caPool,
		ServerName:   "flareway-xds.flareway-system.svc.cluster.local",
		Certificates: []tls.Certificate{clientCert},
	})
	conn, err := grpc.NewClient(addr, grpc.WithTransportCredentials(creds))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	stream, err := discoveryv3.NewAggregatedDiscoveryServiceClient(conn).DeltaAggregatedResources(ctx)
	if err != nil {
		t.Fatal(err)
	}

	// Empty ResourceNamesSubscribe on RDS/EDS/SDS must NOT receive wildcard pushes;
	// LDS still pushes wildcard.
	for _, typeURL := range []string{resourcev3.RouteType, resourcev3.EndpointType, resourcev3.SecretType, resourcev3.ListenerType} {
		if err := stream.Send(&discoveryv3.DeltaDiscoveryRequest{
			Node:    &corev3.Node{Cluster: gwKey.String(), Id: "apps/edge/pod-1"},
			TypeUrl: typeURL,
		}); err != nil {
			t.Fatal(err)
		}
	}

	type recvResult struct {
		resp *discoveryv3.DeltaDiscoveryResponse
		err  error
	}
	ch := make(chan recvResult, 4)
	go func() {
		for {
			resp, err := stream.Recv()
			ch <- recvResult{resp: resp, err: err}
			if err != nil {
				return
			}
		}
	}()

	select {
	case res := <-ch:
		if res.err != nil {
			t.Fatal(res.err)
		}
		if res.resp.GetTypeUrl() != resourcev3.ListenerType {
			t.Fatalf("empty subscribe pushed unexpected non-wildcard type %s (resources=%d)", res.resp.GetTypeUrl(), len(res.resp.GetResources()))
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for wildcard LDS response")
	}

	select {
	case extra := <-ch:
		if extra.err == nil {
			t.Fatalf("unexpected wildcard response pushed for %s", extra.resp.GetTypeUrl())
		}
	case <-time.After(200 * time.Millisecond):
	}
}

func TestOrderedDeltaCacheShardedNonBlockingAndCancelRace(t *testing.T) {
	cache := newOrderedDeltaCache(nil, gatewayNodeHash{})

	makeSnap := func(version, clusterName string) *cachev3.Snapshot {
		s, err := cachev3.NewSnapshot(version, map[resourcev3.Type][]cachetypes.Resource{
			resourcev3.ClusterType: {&clusterv3.Cluster{Name: clusterName, ConnectTimeout: durationpb.New(time.Second)}},
		})
		if err != nil {
			t.Fatal(err)
		}
		return s
	}

	// Gateway A has an unbuffered/full channel; Gateway B must never stall.
	slowChan := make(chan cachev3.DeltaResponse, 1)
	slowChan <- nil // pre-filled buffer so any blocking send hangs!
	reqSlow := &cachev3.DeltaRequest{Node: &corev3.Node{Cluster: "ns/slow"}, TypeUrl: resourcev3.ClusterType}
	cache.BindRequestStream(reqSlow, 1)
	cancelSlow, err := cache.CreateDeltaWatch(reqSlow, streamv3.NewDeltaSubscription([]string{"*"}, nil, nil, true), slowChan)
	if err != nil {
		t.Fatal(err)
	}
	defer cancelSlow()

	fastChan := make(chan cachev3.DeltaResponse, 1)
	fastReq := &cachev3.DeltaRequest{Node: &corev3.Node{Cluster: "ns/fast"}, TypeUrl: resourcev3.ClusterType}
	cache.BindRequestStream(fastReq, 2)
	cancelFast, err := cache.CreateDeltaWatch(fastReq, streamv3.NewDeltaSubscription([]string{"*"}, nil, nil, true), fastChan)
	if err != nil {
		t.Fatal(err)
	}
	defer cancelFast()

	setErrCh := make(chan error, 1)
	go func() {
		setErrCh <- cache.SetSnapshot(context.Background(), "ns/slow", makeSnap("v1", "c-slow"))
	}()
	select {
	case err := <-setErrCh:
		if err != nil {
			t.Fatalf("SetSnapshot on slow node failed: %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("SetSnapshot blocked on full slow stream channel")
	}

	if err := cache.SetSnapshot(context.Background(), "ns/fast", makeSnap("v1", "c-fast")); err != nil {
		t.Fatal(err)
	}
	select {
	case resp := <-fastChan:
		if resp == nil {
			t.Fatal("fast stream received nil")
		}
	case <-time.After(time.Second):
		t.Fatal("fast stream stalled behind slow stream")
	}

	// Drain slowChan and trigger OnResponse drain: deferred watch must deliver cleanly.
	<-slowChan
	cache.OnResponse(1, reqSlow, &discoveryv3.DeltaDiscoveryResponse{TypeUrl: resourcev3.ListenerType, Nonce: "n0"})
	select {
	case resp := <-slowChan:
		if resp == nil {
			t.Fatal("expected deferred response on slowChan after drain")
		}
	case <-time.After(time.Second):
		t.Fatal("OnResponse did not drain deferred watch on slow stream")
	}

	// Race test: concurrent SetSnapshot + CreateDeltaWatch + watch.cancel() + close(chan).
	for i := range 200 {
		ch := make(chan cachev3.DeltaResponse, 1)
		req := &cachev3.DeltaRequest{Node: &corev3.Node{Cluster: "ns/race"}, TypeUrl: resourcev3.ClusterType}
		id := int64(100 + i)
		cache.BindRequestStream(req, id)
		cancelWatch, err := cache.CreateDeltaWatch(req, streamv3.NewDeltaSubscription([]string{"*"}, nil, nil, true), ch)
		if err != nil {
			t.Fatal(err)
		}
		var wg sync.WaitGroup
		wg.Add(2)
		go func(v int) {
			defer wg.Done()
			_ = cache.SetSnapshot(context.Background(), "ns/race", makeSnap("v"+string(rune('a'+v%26)), "c-race"))
		}(i)
		go func() {
			defer wg.Done()
			cancelWatch()
			cache.OnStreamClosed(id)
			close(ch)
		}()
		wg.Wait()
	}
}

func TestAckTrackerSecretTypeAndEmptyTransitions(t *testing.T) {
	t.Run("referenced SDS secrets track per-resource ACK and retain NACK across updates", func(t *testing.T) {
		listener := &listenerv3.Listener{
			Name: "l1",
			FilterChains: []*listenerv3.FilterChain{
				{TransportSocket: sdsTransportSocket(t, "cert-a")},
				{TransportSocket: sdsTransportSocket(t, "cert-b")},
			},
		}
		snap1, err := cachev3.NewSnapshot("v1", map[resourcev3.Type][]cachetypes.Resource{
			resourcev3.ListenerType: {listener},
			resourcev3.SecretType: {
				&tlsv3.Secret{Name: "cert-a"},
				&tlsv3.Secret{Name: "cert-b"},
				&tlsv3.Secret{Name: "cert-unreferenced"},
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := snap1.ConstructVersionMap(); err != nil {
			t.Fatal(err)
		}
		v1, fp1, exp1, err := snapshotVersionAndFingerprints(snap1)
		if err != nil {
			t.Fatal(err)
		}
		tracker := NewAckTracker()
		node := "apps/sds"
		tracker.ExpectSnapshotResources(node, v1, fp1, snapshotRequiredTypes(snap1), exp1)

		lReq := &discoveryv3.DeltaDiscoveryRequest{Node: &corev3.Node{Cluster: node, Id: "pod-1"}, TypeUrl: resourcev3.ListenerType}
		tracker.OnRequest(1, lReq)
		tracker.OnResponse(1, lReq, &discoveryv3.DeltaDiscoveryResponse{
			TypeUrl:           resourcev3.ListenerType,
			SystemVersionInfo: v1,
			Nonce:             "l1",
			Resources:         []*discoveryv3.Resource{{Name: "l1", Version: snap1.GetVersionMap(resourcev3.ListenerType)["l1"]}},
		})
		tracker.OnRequest(1, &discoveryv3.DeltaDiscoveryRequest{TypeUrl: resourcev3.ListenerType, ResponseNonce: "l1"})

		// ACKing only cert-a must NOT converge SecretType even if pending carries whole type.
		sReq := &discoveryv3.DeltaDiscoveryRequest{TypeUrl: resourcev3.SecretType}
		tracker.OnResponseWithFingerprint(1, sReq, &discoveryv3.DeltaDiscoveryResponse{
			TypeUrl:           resourcev3.SecretType,
			SystemVersionInfo: v1,
			Nonce:             "s-a",
			Resources:         []*discoveryv3.Resource{{Name: "cert-a", Version: exp1[resourcev3.SecretType]["cert-a"]}},
		}, fp1[resourcev3.SecretType], true)
		tracker.OnRequest(1, &discoveryv3.DeltaDiscoveryRequest{TypeUrl: resourcev3.SecretType, ResponseNonce: "s-a"})
		if tracker.IsACKed(node, v1) {
			t.Fatal("partial SecretType ACK (cert-a without cert-b) converged prematurely")
		}

		// NACK cert-b, then publish v2 updating ListenerType only: cert-b NACK must stay blocking!
		tracker.OnResponseWithFingerprint(1, sReq, &discoveryv3.DeltaDiscoveryResponse{
			TypeUrl:           resourcev3.SecretType,
			SystemVersionInfo: v1,
			Nonce:             "s-b",
			Resources:         []*discoveryv3.Resource{{Name: "cert-b", Version: exp1[resourcev3.SecretType]["cert-b"]}},
		}, fp1[resourcev3.SecretType], true)
		tracker.OnRequest(1, &discoveryv3.DeltaDiscoveryRequest{
			TypeUrl:       resourcev3.SecretType,
			ResponseNonce: "s-b",
			ErrorDetail:   &statuspb.Status{Message: "bad secret b"},
		})

		listenerV2 := &listenerv3.Listener{
			Name:         "l1",
			StatPrefix:   "updated",
			FilterChains: listener.FilterChains,
		}
		snap2, err := cachev3.NewSnapshot("v2", map[resourcev3.Type][]cachetypes.Resource{
			resourcev3.ListenerType: {listenerV2},
			resourcev3.SecretType: {
				&tlsv3.Secret{Name: "cert-a"},
				&tlsv3.Secret{Name: "cert-b"},
				&tlsv3.Secret{Name: "cert-unreferenced"},
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := snap2.ConstructVersionMap(); err != nil {
			t.Fatal(err)
		}
		v2, fp2, exp2, err := snapshotVersionAndFingerprints(snap2)
		if err != nil {
			t.Fatal(err)
		}
		tracker.ExpectSnapshotResources(node, v2, fp2, snapshotRequiredTypes(snap2), exp2)
		tracker.OnResponse(1, lReq, &discoveryv3.DeltaDiscoveryResponse{
			TypeUrl:           resourcev3.ListenerType,
			SystemVersionInfo: v2,
			Nonce:             "l2",
			Resources:         []*discoveryv3.Resource{{Name: "l1", Version: exp2[resourcev3.ListenerType]["l1"]}},
		})
		tracker.OnRequest(1, &discoveryv3.DeltaDiscoveryRequest{TypeUrl: resourcev3.ListenerType, ResponseNonce: "l2"})
		if tracker.IsACKed(node, v2) {
			t.Fatal("unfixed cert-b NACK converged after unrelated v2 Listener update")
		}
		if _, _, nackOK := lastNACKHelper(tracker, node); !nackOK {
			t.Fatal("expected active Secret NACK to persist")
		}

		// Fix and ACK cert-b (without ever ACKing cert-unreferenced): converges.
		tracker.OnResponse(1, sReq, &discoveryv3.DeltaDiscoveryResponse{
			TypeUrl:           resourcev3.SecretType,
			SystemVersionInfo: v2,
			Nonce:             "s-b2",
			Resources:         []*discoveryv3.Resource{{Name: "cert-b", Version: exp2[resourcev3.SecretType]["cert-b"]}},
		})
		tracker.OnRequest(1, &discoveryv3.DeltaDiscoveryRequest{TypeUrl: resourcev3.SecretType, ResponseNonce: "s-b2"})
		if !tracker.IsACKed(node, v2) {
			t.Fatalf("did not converge after all referenced secrets ACKed: %s", tracker.ConvergenceDetails(node, v2))
		}
	})

	t.Run("non-empty -> empty -> non-empty requires removal ACK and never leaks stale acked", func(t *testing.T) {
		tracker := NewAckTracker()
		node := "apps/cycle"
		fp1 := map[string]string{resourcev3.ListenerType: "fp-l1", resourcev3.ClusterType: "fp-c1"}
		exp1 := map[string]map[string]string{
			resourcev3.ListenerType: {"l1": "1"},
			resourcev3.ClusterType:  {"c1": "1"},
		}
		reqTypes := map[string]struct{}{resourcev3.ListenerType: {}, resourcev3.ClusterType: {}}
		tracker.ExpectSnapshotResources(node, "v1", fp1, reqTypes, exp1)

		lReq := &discoveryv3.DeltaDiscoveryRequest{Node: &corev3.Node{Cluster: node, Id: "apps/cycle/pod-1"}, TypeUrl: resourcev3.ListenerType}
		cReq := &discoveryv3.DeltaDiscoveryRequest{TypeUrl: resourcev3.ClusterType}
		tracker.OnRequest(1, lReq)
		tracker.OnRequest(1, cReq)
		tracker.OnResponseWithFingerprint(1, lReq, &discoveryv3.DeltaDiscoveryResponse{
			TypeUrl: resourcev3.ListenerType, SystemVersionInfo: "v1", Nonce: "l1",
			Resources: []*discoveryv3.Resource{{Name: "l1", Version: "1"}},
		}, "fp-l1", true)
		tracker.OnRequest(1, &discoveryv3.DeltaDiscoveryRequest{TypeUrl: resourcev3.ListenerType, ResponseNonce: "l1"})
		tracker.OnResponseWithFingerprint(1, cReq, &discoveryv3.DeltaDiscoveryResponse{
			TypeUrl: resourcev3.ClusterType, SystemVersionInfo: "v1", Nonce: "c1",
			Resources: []*discoveryv3.Resource{{Name: "c1", Version: "1"}},
		}, "fp-c1", true)
		tracker.OnRequest(1, &discoveryv3.DeltaDiscoveryRequest{TypeUrl: resourcev3.ClusterType, ResponseNonce: "c1"})
		if !tracker.IsACKed(node, "v1") {
			t.Fatal("v1 did not converge")
		}

		// v2 removes ClusterType while ListenerType stays: must wait for RemovedResources ACK.
		fp2 := map[string]string{resourcev3.ListenerType: "fp-l1"}
		exp2 := map[string]map[string]string{resourcev3.ListenerType: {"l1": "1"}}
		tracker.ExpectSnapshotResources(node, "v2", fp2, map[string]struct{}{resourcev3.ListenerType: {}}, exp2)
		if tracker.IsACKed(node, "v2") {
			t.Fatal("v2 converged before Envoy ACKed Cluster removal")
		}
		details := tracker.ConvergenceDetails(node, "v2")
		if details == "" {
			t.Fatal("expected non-empty details while Cluster removal pending")
		}
		tracker.OnResponse(1, cReq, &discoveryv3.DeltaDiscoveryResponse{
			TypeUrl: resourcev3.ClusterType, SystemVersionInfo: "v2", Nonce: "c-rem",
			RemovedResources: []string{"c1"},
		})
		tracker.OnRequest(1, &discoveryv3.DeltaDiscoveryRequest{TypeUrl: resourcev3.ClusterType, ResponseNonce: "c-rem"})
		if !tracker.IsACKed(node, "v2") {
			t.Fatalf("v2 did not converge after Cluster removal ACK: %s", tracker.ConvergenceDetails(node, "v2"))
		}

		// v3 re-adds identical Cluster {"c1": "1"} with same fp-c1: must NOT converge from stale v1 ACK!
		tracker.ExpectSnapshotResources(node, "v3", fp1, reqTypes, exp1)
		if tracker.IsACKed(node, "v3") {
			t.Fatal("v3 falsely converged from stale v1 Cluster ACK across empty v2")
		}

		// v4 all-empty teardown with live stream still holding Listener l1: must block until removed!
		tracker.ExpectSnapshotResources(node, "v4", nil, nil, nil)
		if tracker.IsACKed(node, "v4") {
			t.Fatal("all-empty v4 converged before live stream ACKed Listener removal")
		}
		if tracker.IsACKedForNodes(node, "v4", []string{"apps/cycle/pod-1"}) {
			t.Fatal("IsACKedForNodes converged all-empty teardown before Listener removal ACK")
		}
		tracker.OnResponse(1, lReq, &discoveryv3.DeltaDiscoveryResponse{
			TypeUrl: resourcev3.ListenerType, SystemVersionInfo: "v4", Nonce: "l-rem",
			RemovedResources: []string{"l1"},
		})
		tracker.OnRequest(1, &discoveryv3.DeltaDiscoveryRequest{TypeUrl: resourcev3.ListenerType, ResponseNonce: "l-rem"})
		if !tracker.IsACKed(node, "v4") || !tracker.IsACKedForNodes(node, "v4", []string{"apps/cycle/pod-1"}) {
			t.Fatalf("all-empty v4 did not converge after removal ACK: %s", tracker.ConvergenceDetailsForNodes(node, "v4", []string{"apps/cycle/pod-1"}))
		}
	})
}

func sdsTransportSocket(t *testing.T, secretName string) *corev3.TransportSocket {
	t.Helper()
	anyCfg, err := anypb.New(&tlsv3.DownstreamTlsContext{
		CommonTlsContext: &tlsv3.CommonTlsContext{
			TlsCertificateSdsSecretConfigs: []*tlsv3.SdsSecretConfig{{Name: secretName}},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	return &corev3.TransportSocket{
		Name:       "envoy.transport_sockets.tls",
		ConfigType: &corev3.TransportSocket_TypedConfig{TypedConfig: anyCfg},
	}
}

func lastNACKHelper(tracker *AckTracker, node string) (string, string, bool) {
	nack, ok := tracker.LastNACK(node)
	if !ok {
		return "", "", false
	}
	if errors.New(nack.Detail) == nil {
		return "", "", false
	}
	return nack.TypeURL, nack.Detail, true
}
