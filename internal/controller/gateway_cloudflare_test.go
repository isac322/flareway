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
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	resourcev3 "github.com/envoyproxy/go-control-plane/pkg/resource/v3"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/equality"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client"
	fakeclient "sigs.k8s.io/controller-runtime/pkg/client/fake"
	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"

	v1alpha1 "github.com/isac322/flareway/api/v1alpha1"
	flarecloudflare "github.com/isac322/flareway/internal/cloudflare"
	cloudflaredconfig "github.com/isac322/flareway/internal/cloudflared"
	"github.com/isac322/flareway/internal/dataplane"
	"github.com/isac322/flareway/internal/gatewayapi"
	"github.com/isac322/flareway/internal/ir"
	"github.com/isac322/flareway/internal/xds/translator"
)

func TestGatewayCloudflareEffectiveConfigOverrides(t *testing.T) {
	base := defaultGatewayClassConfig()
	base.Spec.Connector.Image = "base-cloudflared"
	base.Spec.Proxy.Image = "base-envoy"
	tcpKeepAlive := metav1.Duration{Duration: 15 * time.Second}
	http2Origin := true
	tunnel := &v1alpha1.CloudflareTunnel{Spec: v1alpha1.CloudflareTunnelSpec{
		Connector: &v1alpha1.ConnectorSpec{Image: "override-cloudflared", Replicas: ptr.To[int32](3)},
		Proxy:     &v1alpha1.ProxySpec{Image: "override-envoy", StreamIdleTimeout: metav1.Duration{Duration: 2 * time.Hour}},
		OriginRequest: &v1alpha1.GatewayOriginRequestSpec{
			TCPKeepAlive: &tcpKeepAlive, HTTP2Origin: &http2Origin,
		},
	}}

	got := effectiveGatewayConfig(base, tunnel)
	if got == base {
		t.Fatal("effectiveGatewayConfig returned the mutable base object")
	}
	if got.Spec.Connector.Image != "override-cloudflared" || got.Spec.Connector.Replicas == nil || *got.Spec.Connector.Replicas != 3 {
		t.Fatalf("connector override = %#v", got.Spec.Connector)
	}
	if got.Spec.Proxy.Image != "override-envoy" || got.Spec.Proxy.StreamIdleTimeout.Duration != 2*time.Hour {
		t.Fatalf("proxy override = %#v", got.Spec.Proxy)
	}

	if got.Spec.OriginRequest.ConnectTimeout == nil || got.Spec.OriginRequest.ConnectTimeout.Duration != 30*time.Second ||
		got.Spec.OriginRequest.KeepAliveTimeout == nil || got.Spec.OriginRequest.KeepAliveTimeout.Duration != 90*time.Second ||
		got.Spec.OriginRequest.KeepAliveConnections == nil || *got.Spec.OriginRequest.KeepAliveConnections != 100 ||
		got.Spec.OriginRequest.NoHappyEyeballs == nil || *got.Spec.OriginRequest.NoHappyEyeballs ||
		got.Spec.OriginRequest.TCPKeepAlive == nil || got.Spec.OriginRequest.TCPKeepAlive.Duration != 15*time.Second ||
		got.Spec.OriginRequest.HTTP2Origin == nil || !*got.Spec.OriginRequest.HTTP2Origin {
		t.Fatalf("origin request override/defaults = %#v", got.Spec.OriginRequest)
	}
	if base.Spec.Connector.Image != "base-cloudflared" || base.Spec.Proxy.Image != "base-envoy" {
		t.Fatal("effectiveGatewayConfig mutated the base config")
	}
}
func TestGatewayCloudflareRefusesDirectTunnelOwnership(t *testing.T) {
	tunnel := &v1alpha1.CloudflareTunnel{
		Spec: v1alpha1.CloudflareTunnelSpec{
			Configuration: v1alpha1.CloudflareTunnelConfiguration{Mode: v1alpha1.CloudflareTunnelConfigurationModeDirect},
		},
	}
	reconciler := new(GatewayReconciler)
	if _, err := reconciler.reconcileCloudflaredConfiguration(context.Background(), &ir.Gateway{}, tunnel, &v1alpha1.CloudflareAccount{}); err == nil {
		t.Fatal("Gateway configuration writer accepted a Direct-mode tunnel")
	}
	if err := reconciler.patchTunnelGatewayStatus(context.Background(), nil, tunnel, v1alpha1.CloudflareTunnelConfigVersion{}, nil, nil); err == nil {
		t.Fatal("Gateway status writer accepted a Direct-mode tunnel")
	}
}

func TestGatewayCloudflareContextEnforcesExactLiveTunnelOwner(t *testing.T) {
	scheme := runtime.NewScheme()
	if err := clientgoscheme.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	if err := gatewayv1.Install(scheme); err != nil {
		t.Fatal(err)
	}
	if err := v1alpha1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}

	tunnel := &v1alpha1.CloudflareTunnel{
		ObjectMeta: metav1.ObjectMeta{Name: "shared", Namespace: "apps", UID: "tunnel-uid"},
		Spec: v1alpha1.CloudflareTunnelSpec{
			AccountRef:       corev1.LocalObjectReference{Name: "account"},
			ManagementPolicy: v1alpha1.ManagementPolicyManaged,
		},
	}
	tunnelInfrastructure := func() *gatewayv1.GatewayInfrastructure {
		return &gatewayv1.GatewayInfrastructure{ParametersRef: &gatewayv1.LocalParametersReference{
			Group: v1alpha1.Group, Kind: "CloudflareTunnel", Name: tunnel.Name,
		}}
	}
	first := &gatewayv1.Gateway{
		ObjectMeta: metav1.ObjectMeta{
			Name: "first", Namespace: tunnel.Namespace, UID: "first-uid",
			CreationTimestamp: metav1.NewTime(time.Unix(100, 0)),
		},
		Spec: gatewayv1.GatewaySpec{Infrastructure: tunnelInfrastructure()},
	}
	second := &gatewayv1.Gateway{
		ObjectMeta: metav1.ObjectMeta{
			Name: "second", Namespace: tunnel.Namespace, UID: "second-uid",
			CreationTimestamp: metav1.NewTime(time.Unix(200, 0)),
		},
		Spec: gatewayv1.GatewaySpec{Infrastructure: tunnelInfrastructure()},
	}
	tunnel.Status = v1alpha1.CloudflareTunnelStatus{
		TunnelID:                "remote-id",
		OwnershipVerified:       true,
		ConnectorTokenSecretRef: &corev1.LocalObjectReference{Name: "tunnel-token"},
		GatewayRef:              &corev1.LocalObjectReference{Name: first.Name},
		GatewayUID:              first.UID,
		ConfigVersion:           v1alpha1.CloudflareTunnelConfigVersion{Desired: 7, DesiredHash: "first-owner"},
		Hostnames:               []v1alpha1.CloudflareTunnelHostnameStatus{{Hostname: "first.example.com"}},
	}
	account := &v1alpha1.CloudflareAccount{ObjectMeta: metav1.ObjectMeta{Name: tunnel.Spec.AccountRef.Name}}
	kube := fakeclient.NewClientBuilder().
		WithScheme(scheme).
		WithStatusSubresource(first, second, tunnel).
		WithObjects(tunnel, account, first, second).
		Build()
	reconciler := &GatewayReconciler{Client: kube}
	cfg := defaultGatewayClassConfig()

	_, selectedAccount, _, block, err := reconciler.resolveCloudflareContext(context.Background(), first, cfg)
	if err != nil {
		t.Fatal(err)
	}
	if block != nil || selectedAccount == nil {
		t.Fatalf("recorded owner resolution block=%#v account=%#v", block, selectedAccount)
	}

	_, selectedAccount, _, block, err = reconciler.resolveCloudflareContext(context.Background(), second, cfg)
	if err != nil {
		t.Fatal(err)
	}
	if block == nil {
		t.Fatalf("non-owner Gateway resolution block=%#v account=%#v", block, selectedAccount)
	}

	if err := kube.Delete(context.Background(), first); err != nil {
		t.Fatal(err)
	}
	_, selectedAccount, _, block, err = reconciler.resolveCloudflareContext(context.Background(), second, cfg)
	if err != nil {
		t.Fatal(err)
	}
	if block == nil {
		t.Fatalf("successor bypassed ownership checkpoint block=%#v account=%#v", block, selectedAccount)
	}
	var currentTunnel v1alpha1.CloudflareTunnel
	if err := kube.Get(context.Background(), client.ObjectKeyFromObject(tunnel), &currentTunnel); err != nil {
		t.Fatal(err)
	}
	beforeStatus := currentTunnel.DeepCopy()
	currentTunnel.Status.GatewayRef = &corev1.LocalObjectReference{Name: second.Name}
	currentTunnel.Status.GatewayUID = second.UID
	if err := kube.Status().Patch(context.Background(), &currentTunnel, client.MergeFrom(beforeStatus)); err != nil {
		t.Fatal(err)
	}
	_, selectedAccount, _, block, err = reconciler.resolveCloudflareContext(context.Background(), second, cfg)
	if err != nil {
		t.Fatal(err)
	}
	if block != nil || selectedAccount == nil {
		t.Fatalf("checkpointed successor resolution block=%#v account=%#v", block, selectedAccount)
	}

	staleFirst := first.DeepCopy()
	if err := kube.Delete(context.Background(), second); err != nil {
		t.Fatal(err)
	}
	replacement := first.DeepCopy()
	replacement.ResourceVersion = ""
	replacement.UID = "replacement-uid"
	replacement.CreationTimestamp = metav1.NewTime(time.Unix(300, 0))
	replacement.DeletionTimestamp = nil
	replacement.Finalizers = nil
	replacement.Status = gatewayv1.GatewayStatus{}
	if err := kube.Create(context.Background(), replacement); err != nil {
		t.Fatal(err)
	}

	_, selectedAccount, _, block, err = reconciler.resolveCloudflareContext(context.Background(), staleFirst, cfg)
	if err != nil {
		t.Fatal(err)
	}
	if block == nil {
		t.Fatalf("stale same-name UID resolution block=%#v account=%#v", block, selectedAccount)
	}
	var untouchedReplacement gatewayv1.Gateway
	if err := kube.Get(context.Background(), client.ObjectKeyFromObject(replacement), &untouchedReplacement); err != nil {
		t.Fatal(err)
	}
	if len(untouchedReplacement.Status.Conditions) != 0 {
		t.Fatalf("stale UID patched replacement Gateway status: %#v", untouchedReplacement.Status)
	}
	_, selectedAccount, _, block, err = reconciler.resolveCloudflareContext(context.Background(), replacement, cfg)
	if err != nil {
		t.Fatal(err)
	}
	if block == nil {
		t.Fatalf("replacement bypassed UID ownership checkpoint block=%#v account=%#v", block, selectedAccount)
	}
	if err := kube.Get(context.Background(), client.ObjectKeyFromObject(tunnel), &currentTunnel); err != nil {
		t.Fatal(err)
	}
	beforeStatus = currentTunnel.DeepCopy()
	currentTunnel.Status.GatewayRef = &corev1.LocalObjectReference{Name: replacement.Name}
	currentTunnel.Status.GatewayUID = replacement.UID
	if err := kube.Status().Patch(context.Background(), &currentTunnel, client.MergeFrom(beforeStatus)); err != nil {
		t.Fatal(err)
	}
	_, selectedAccount, _, block, err = reconciler.resolveCloudflareContext(context.Background(), replacement, cfg)
	if err != nil {
		t.Fatal(err)
	}
	if block != nil || selectedAccount == nil {
		t.Fatalf("checkpointed replacement resolution block=%#v account=%#v", block, selectedAccount)
	}
}

func TestGatewayCloudflareRejectsRemotelyDeletedTunnel(t *testing.T) {
	scheme := runtime.NewScheme()
	if err := clientgoscheme.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	if err := gatewayv1.Install(scheme); err != nil {
		t.Fatal(err)
	}
	if err := v1alpha1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}

	key := types.NamespacedName{Namespace: "apps", Name: "edge"}
	gateway := &gatewayv1.Gateway{
		ObjectMeta: metav1.ObjectMeta{Name: key.Name, Namespace: key.Namespace, UID: "gateway-uid", Generation: 3},
		Spec: gatewayv1.GatewaySpec{
			Infrastructure: &gatewayv1.GatewayInfrastructure{ParametersRef: &gatewayv1.LocalParametersReference{
				Group: v1alpha1.Group, Kind: "CloudflareTunnel", Name: "shared",
			}},
		},
		Status: gatewayv1.GatewayStatus{
			Addresses: []gatewayv1.GatewayStatusAddress{{Value: "stale.cfargotunnel.com"}},
		},
	}
	deletedAt := metav1.NewTime(time.Now().Round(0))
	tunnel := &v1alpha1.CloudflareTunnel{
		ObjectMeta: metav1.ObjectMeta{Name: "shared", Namespace: key.Namespace, UID: "tunnel-uid"},
		Spec: v1alpha1.CloudflareTunnelSpec{
			AccountRef:       corev1.LocalObjectReference{Name: "account"},
			ManagementPolicy: v1alpha1.ManagementPolicyManaged,
		},
		Status: v1alpha1.CloudflareTunnelStatus{
			TunnelID:                "remote-id",
			DeletedAt:               &deletedAt,
			OwnershipVerified:       true,
			ConnectorTokenSecretRef: &corev1.LocalObjectReference{Name: "connector-token"},
			GatewayRef:              &corev1.LocalObjectReference{Name: gateway.Name},
			GatewayUID:              gateway.UID,
			ConfigVersion:           v1alpha1.CloudflareTunnelConfigVersion{Desired: 7, DesiredHash: "preserve"},
			Hostnames:               []v1alpha1.CloudflareTunnelHostnameStatus{{Hostname: "app.example.com", Guard: v1alpha1.HostnameGuardForwarding}},
		},
	}
	beforeTunnel := tunnel.DeepCopy()
	account := &v1alpha1.CloudflareAccount{ObjectMeta: metav1.ObjectMeta{Name: tunnel.Spec.AccountRef.Name}}
	snapshots := newFakeSnapshotPublisher()
	snapshots.versions[key.String()] = "stale"
	kube := fakeclient.NewClientBuilder().
		WithScheme(scheme).
		WithStatusSubresource(gateway, tunnel).
		WithObjects(gateway, tunnel, account).
		Build()
	reconciler := &GatewayReconciler{Client: kube, Snapshots: snapshots}

	selectedTunnel, _, _, block, err := reconciler.resolveCloudflareContext(context.Background(), gateway, defaultGatewayClassConfig())
	if err != nil {
		t.Fatal(err)
	}
	if block == nil || selectedTunnel == nil {
		t.Fatalf("soft-deleted Tunnel resolution block=%#v tunnel=%#v", block, selectedTunnel)
	}
	if !block.retractDataplane || !strings.Contains(block.message, "remotely deleted") {
		t.Fatalf("soft-deleted Tunnel block = %#v, want a retracting remote-deletion block", block)
	}

	compiled := &ir.Gateway{Key: key, UID: gateway.UID}
	if _, err := reconciler.validateGatewayTunnelWriter(context.Background(), compiled, selectedTunnel); err == nil {
		t.Fatal("soft-deleted Tunnel authorized Gateway writer validation")
	}
	if _, err := reconciler.reconcileCloudflaredConfiguration(context.Background(), compiled, selectedTunnel, account); err == nil {
		t.Fatal("soft-deleted Tunnel authorized Cloudflare configuration")
	}
	if err := reconciler.patchTunnelGatewayStatus(context.Background(), compiled, selectedTunnel, v1alpha1.CloudflareTunnelConfigVersion{Desired: 9}, nil, nil); err == nil {
		t.Fatal("soft-deleted Tunnel authorized Gateway-owned Tunnel status")
	}
	var observedTunnel v1alpha1.CloudflareTunnel
	if err := kube.Get(context.Background(), client.ObjectKeyFromObject(tunnel), &observedTunnel); err != nil {
		t.Fatal(err)
	}
	if !equality.Semantic.DeepEqual(observedTunnel.Status.ConfigVersion, beforeTunnel.Status.ConfigVersion) ||
		!equality.Semantic.DeepEqual(observedTunnel.Status.Hostnames, beforeTunnel.Status.Hostnames) ||
		!equality.Semantic.DeepEqual(observedTunnel.Status.Listeners, beforeTunnel.Status.Listeners) {
		t.Fatalf("soft-deleted Tunnel Gateway-owned status changed: %#v", observedTunnel.Status)
	}
}

func TestGatewayCloudflareStatusAndTeardownHelpers(t *testing.T) {
	gateway := &ir.Gateway{
		Key:        types.NamespacedName{Namespace: "apps", Name: "edge"},
		Cloudflare: &ir.Cloudflare{TunnelID: "11111111-1111-1111-1111-111111111111", Teardown: true},
		Listeners:  []ir.Listener{{Name: "public", Hostname: "app.example.com", Exposure: ir.ExposurePublic}},
		Domains: []ir.ProtectionDomain{{
			Name: "public", ListenerName: "public", EnvoyPort: 18080, Guard: ir.GuardUnprotected,
			VirtualHosts: []ir.VirtualHost{{Hostname: "app.example.com"}},
		}},
	}
	tunnel := &v1alpha1.CloudflareTunnel{
		ObjectMeta: metav1.ObjectMeta{
			Annotations:       map[string]string{v1alpha1.CloudflareTunnelTeardownAnnotation: "true"},
			DeletionTimestamp: &metav1.Time{Time: time.Unix(100, 0)},
		},
		Status: v1alpha1.CloudflareTunnelStatus{
			TunnelID:          "11111111-1111-1111-1111-111111111111",
			OwnershipVerified: true,
			Hostnames:         []v1alpha1.CloudflareTunnelHostnameStatus{{Hostname: "app.example.com", Guard: v1alpha1.HostnameGuardBlocked, AppliedVersion: 7}},
		},
	}

	hostnames := desiredTunnelHostnames(gateway, 8)
	if len(hostnames) != 1 || hostnames[0].Guard != v1alpha1.HostnameGuardBlocked || hostnames[0].AppliedVersion != 8 {
		t.Fatalf("teardown hostname status = %#v", hostnames)
	}
	addresses := tunnelGatewayAddresses(gateway, tunnel)
	if len(addresses) != 1 || addresses[0].Type == nil || *addresses[0].Type != gatewayv1.HostnameAddressType || addresses[0].Value != tunnel.Status.TunnelID+".cfargotunnel.com" {
		t.Fatalf("tunnel addresses = %#v", addresses)
	}
	deletedAt := metav1.Now()
	tunnel.Status.DeletedAt = &deletedAt
	if addresses := tunnelGatewayAddresses(gateway, tunnel); len(addresses) != 0 {
		t.Fatalf("remotely deleted Tunnel addresses = %#v, want none", addresses)
	}
	tunnel.Status.DeletedAt = nil
	if !shouldScaleDownTunnel(tunnel) {
		t.Fatal("blocked teardown with no DNS records did not permit scale-down")
	}
	tunnel.Status.Hostnames = nil
	if !shouldScaleDownTunnel(tunnel) {
		t.Fatal("teardown with no DNS records must scale down even when no hostname was ever programmed")
	}
	deployment := &appsv1.Deployment{Spec: appsv1.DeploymentSpec{Replicas: ptr.To[int32](2)}}
	scaleDesiredDeploymentToZero([]client.Object{deployment})
	tunnel.DeletionTimestamp = nil
	if shouldScaleDownTunnel(tunnel) {
		t.Fatal("user-set teardown annotation on an active Tunnel must not scale down the dataplane")
	}
	tunnel.DeletionTimestamp = &metav1.Time{Time: time.Unix(100, 0)}
	if deployment.Spec.Replicas == nil || *deployment.Spec.Replicas != 0 {
		t.Fatalf("scaled replicas = %v, want zero", deployment.Spec.Replicas)
	}

	tunnel.Status.DNSRecords = []v1alpha1.CloudflareTunnelDNSRecordStatus{{Hostname: "app.example.com", RecordID: "record"}}
	if shouldScaleDownTunnel(tunnel) {
		t.Fatal("teardown scaled down before DNS removal")
	}
}

func TestGatewayCloudflareDNSGate(t *testing.T) {
	gateway := &ir.Gateway{Listeners: []ir.Listener{
		{Name: "one", Hostname: "one.example.com", Exposure: ir.ExposurePublic},
		{Name: "private", Hostname: "private.example.com", Exposure: ir.ExposurePrivate},
	}}
	tunnel := &v1alpha1.CloudflareTunnel{Spec: v1alpha1.CloudflareTunnelSpec{DNS: v1alpha1.CloudflareTunnelDNSConfig{Mode: v1alpha1.DNSModeManaged}}}
	if publicDNSReady(gateway, tunnel) {
		t.Fatal("managed DNS reported ready without the public record")
	}
	tunnel.Status.DNSRecords = []v1alpha1.CloudflareTunnelDNSRecordStatus{{Hostname: "ONE.EXAMPLE.COM", State: dnsRecordStateReady}}
	if !publicDNSReady(gateway, tunnel) {
		t.Fatal("managed DNS did not accept the matching public record")
	}
	tunnel.Status.DNSRecords[0].State = dnsRecordStateConflict
	if publicDNSReady(gateway, tunnel) {
		t.Fatal("active DNS conflict incorrectly opened the programming gate")
	}
	tunnel.Status.DNSRecords[0].State = "Unknown"
	if publicDNSReady(gateway, tunnel) {
		t.Fatal("unknown DNS state incorrectly opened the programming gate")
	}
	tunnel.Status.DNSRecords[0].State = dnsRecordStateReady
	tunnel.Spec.DNS.Mode = v1alpha1.DNSModeExternal
	if !publicDNSReady(&ir.Gateway{}, tunnel) {
		t.Fatal("private-only Gateway should not require public DNS records")
	}
}

func TestAccessBlockFirstGateway(t *testing.T) {
	gateway := &ir.Gateway{
		Cloudflare: &ir.Cloudflare{AccountID: "account-id"},
		Listeners:  []ir.Listener{{Name: "http", Exposure: ir.ExposurePublic}},
		Domains: []ir.ProtectionDomain{{
			Name: "protected", ListenerName: "http", EnvoyPort: 18081, Protected: true, Guard: ir.GuardForwarding,
			Access:       &ir.AccessGuard{AUDs: []string{"new-aud"}, TeamName: "team", AuthDomain: "team.cloudflareaccess.com"},
			VirtualHosts: []ir.VirtualHost{{Hostname: "app.example.com"}},
		}},
	}
	tunnel := &v1alpha1.CloudflareTunnel{Status: v1alpha1.CloudflareTunnelStatus{
		ConfigVersion: v1alpha1.CloudflareTunnelConfigVersion{DesiredHash: "old-config"},
		Hostnames:     []v1alpha1.CloudflareTunnelHostnameStatus{{Hostname: "app.example.com", Guard: v1alpha1.HostnameGuardUnprotected}},
	}}
	blocked, transitioning, err := accessBlockFirstGateway(gateway, tunnel)
	if err != nil {
		t.Fatal(err)
	}
	if !transitioning || blocked == gateway || blocked.Domains[0].Guard != ir.GuardBlocked || blocked.Domains[0].Access != nil {
		t.Fatalf("block-first state = transitioning %v, gateway %#v", transitioning, blocked)
	}
	if gateway.Domains[0].Guard != ir.GuardForwarding || gateway.Domains[0].Access == nil {
		t.Fatal("block-first transition mutated desired Gateway")
	}

	tunnel.Status.Hostnames = desiredTunnelHostnames(blocked, 2)
	desired, transitioning, err := accessBlockFirstGateway(gateway, tunnel)
	if err != nil {
		t.Fatal(err)
	}
	if transitioning || desired != gateway {
		t.Fatalf("blocked completion signal did not release desired config: transitioning %v", transitioning)
	}
}

func TestAccessBlockFirstGatewayMixedPublicCarveOut(t *testing.T) {
	gateway := &ir.Gateway{
		Cloudflare: &ir.Cloudflare{AccountID: "account-id"},
		Listeners:  []ir.Listener{{Name: "http", Exposure: ir.ExposurePublic}},
		Domains: []ir.ProtectionDomain{
			{
				Name: "public", ListenerName: "http", EnvoyPort: 18080, Guard: ir.GuardUnprotected,
				VirtualHosts: []ir.VirtualHost{{Hostname: "mixed.example.com"}},
			},
			{
				Name: "protected", ListenerName: "http", EnvoyPort: 18081, Protected: true, Guard: ir.GuardForwarding,
				AccessApplication: "apps/access",
				Access:            &ir.AccessGuard{AUDs: []string{"aud"}, TeamName: "team", AuthDomain: "team.cloudflareaccess.com"},
				VirtualHosts:      []ir.VirtualHost{{Hostname: "mixed.example.com"}},
			},
		},
	}
	tunnel := &v1alpha1.CloudflareTunnel{Status: v1alpha1.CloudflareTunnelStatus{
		ConfigVersion: v1alpha1.CloudflareTunnelConfigVersion{DesiredHash: "old-config"},
		Hostnames: []v1alpha1.CloudflareTunnelHostnameStatus{
			{Hostname: "mixed.example.com", ProtectionDomain: "public", Guard: v1alpha1.HostnameGuardUnprotected},
			{Hostname: "mixed.example.com", ProtectionDomain: "protected", AccessApplication: "apps/access", Guard: v1alpha1.HostnameGuardBlocked},
		},
	}}

	// The protected domain already completed block-first: the public carve-out
	// on the same hostname must not pin it in Blocked forever.
	tunnel.Status.Hostnames[1].AccessBinding = accessBindingDigest(gateway.Domains[1])
	desired, transitioning, err := accessBlockFirstGateway(gateway, tunnel)
	if err != nil {
		t.Fatal(err)
	}
	if transitioning || desired != gateway {
		t.Fatalf("blocked protected domain did not release desired config on mixed hostname: transitioning %v", transitioning)
	}

	// The initial Forwarding -> Blocked security gate still applies: a protected
	// domain observed Forwarding must block before the new config is pushed.
	tunnel.Status.Hostnames[1].Guard = v1alpha1.HostnameGuardForwarding
	tunnel.Status.Hostnames[1].AccessBinding = "old-binding"
	blocked, transitioning, err := accessBlockFirstGateway(gateway, tunnel)
	if err != nil {
		t.Fatal(err)
	}
	if !transitioning || blocked.Domains[1].Guard != ir.GuardBlocked || blocked.Domains[1].Access != nil {
		t.Fatalf("forwarding protected domain skipped block-first: transitioning %v, gateway %#v", transitioning, blocked)
	}
	if blocked.Domains[0].Guard != ir.GuardUnprotected {
		t.Fatal("block-first transition must keep the public carve-out unprotected")
	}

	// A protected domain never observed Blocked on a host that is still exposed
	// unprotected must block first.
	tunnel.Status.Hostnames = tunnel.Status.Hostnames[:1]
	blocked, transitioning, err = accessBlockFirstGateway(gateway, tunnel)
	if err != nil {
		t.Fatal(err)
	}
	if !transitioning || blocked.Domains[1].Guard != ir.GuardBlocked {
		t.Fatalf("unprotected host exposure skipped block-first: transitioning %v, gateway %#v", transitioning, blocked)
	}
}

// Protection domain names can change between releases while the host, its
// port, and its application stay the same. A renamed domain needs an applied
// denial under its new identity before it can begin forwarding.
func TestAccessBlockFirstGatewayFollowsRenamedProtectionDomain(t *testing.T) {
	gateway := &ir.Gateway{
		Cloudflare: &ir.Cloudflare{AccountID: "account-id"},
		Listeners:  []ir.Listener{{Name: "preview", Exposure: ir.ExposurePublic}},
		Domains: []ir.ProtectionDomain{{
			Name: "preview-access-apps-web-1a2b3c4d", ListenerName: "preview", EnvoyPort: 18082, Protected: true, Guard: ir.GuardForwarding,
			AccessApplication: "apps/web",
			Access:            &ir.AccessGuard{AUDs: []string{"new-aud"}, TeamName: "team", AuthDomain: "team.cloudflareaccess.com"},
			VirtualHosts:      []ir.VirtualHost{{Hostname: "app1.example.com"}},
		}},
	}
	tunnel := &v1alpha1.CloudflareTunnel{Status: v1alpha1.CloudflareTunnelStatus{
		ConfigVersion: v1alpha1.CloudflareTunnelConfigVersion{DesiredHash: "old-config"},
		Hostnames: []v1alpha1.CloudflareTunnelHostnameStatus{{
			Hostname: "app1.example.com", ProtectionDomain: "preview-access-apps-web", AccessApplication: "apps/web", Guard: v1alpha1.HostnameGuardForwarding,
		}},
	}}
	blocked, transitioning, err := accessBlockFirstGateway(gateway, tunnel)
	if err != nil {
		t.Fatal(err)
	}
	if !transitioning || blocked.Domains[0].Guard != ir.GuardBlocked || blocked.Domains[0].Access != nil {
		t.Fatalf("renamed forwarding domain skipped block-first: transitioning %v, gateway %#v", transitioning, blocked)
	}

	tunnel.Status.Hostnames = desiredTunnelHostnames(blocked, 2)
	desired, transitioning, err := accessBlockFirstGateway(gateway, tunnel)
	if err != nil {
		t.Fatal(err)
	}
	if transitioning || desired != gateway {
		t.Fatalf("applied denial under the new domain name did not release desired config: transitioning %v", transitioning)
	}
}

func TestDesiredTunnelHostnamesPreservePerDomainHandshake(t *testing.T) {
	gateway := &ir.Gateway{
		Domains: []ir.ProtectionDomain{
			{
				Name: "public", Guard: ir.GuardUnprotected,
				VirtualHosts: []ir.VirtualHost{{Hostname: "mixed.example.com"}},
			},
			{
				Name: "protected", Protected: true, Guard: ir.GuardForwarding, AccessApplication: "default/app-a",
				VirtualHosts: []ir.VirtualHost{{Hostname: "mixed.example.com"}},
			},
			{
				Name: "revoking", Protected: true, Guard: ir.GuardBlocked, AccessApplication: "default/app-b",
				VirtualHosts: []ir.VirtualHost{{Hostname: "mixed.example.com"}},
			},
		},
	}
	hostnames := desiredTunnelHostnames(gateway, 9)
	if len(hostnames) != 3 {
		t.Fatalf("per-domain hostname statuses = %#v", hostnames)
	}
	found := false
	for _, hostname := range hostnames {
		if hostname.ProtectionDomain == "revoking" && hostname.AccessApplication == "default/app-b" {
			found = hostname.Guard == v1alpha1.HostnameGuardBlocked && hostname.AppliedVersion == 9
		}
	}
	if !found {
		t.Fatalf("revocation completion signal = %#v", hostnames)
	}
}

func TestAUDRevocationLatchBlocksRestoredSecretUntilFreshBlockedVersion(t *testing.T) {
	gateway := &gatewayv1.Gateway{ObjectMeta: metav1.ObjectMeta{
		Name: "edge", Namespace: "apps", UID: "gateway-uid",
	}}
	application := v1alpha1.AccessApplication{
		ObjectMeta: metav1.ObjectMeta{Name: "access", Namespace: "apps", UID: "application-uid"},
		Status:     v1alpha1.AccessApplicationStatus{ApplicationID: "application-id"},
	}
	tunnel := &v1alpha1.CloudflareTunnel{
		ObjectMeta: metav1.ObjectMeta{Name: "edge", Namespace: "apps"},
		Status: v1alpha1.CloudflareTunnelStatus{
			OwnershipVerified: true,
			GatewayRef:        &corev1.LocalObjectReference{Name: gateway.Name},
			GatewayUID:        gateway.UID,
			ConfigVersion:     v1alpha1.CloudflareTunnelConfigVersion{Desired: 1, Applied: 1},
			Hostnames: []v1alpha1.CloudflareTunnelHostnameStatus{{
				Hostname: "app.example.com", ProtectionDomain: "access-domain", AccessApplication: "apps/access",
				Guard: v1alpha1.HostnameGuardForwarding, AppliedVersion: 1,
			}},
		},
	}
	scheme := runtime.NewScheme()
	if err := clientgoscheme.AddToScheme(scheme); err != nil {
		t.Fatalf("add core scheme: %v", err)
	}
	if err := gatewayv1.Install(scheme); err != nil {
		t.Fatalf("add Gateway scheme: %v", err)
	}
	if err := v1alpha1.AddToScheme(scheme); err != nil {
		t.Fatalf("add Flareway scheme: %v", err)
	}
	kube := fakeclient.NewClientBuilder().
		WithScheme(scheme).
		WithStatusSubresource(&v1alpha1.CloudflareTunnel{}).
		WithObjects(gateway, &application, tunnel).
		Build()
	reconciler := &GatewayReconciler{
		Client: kube, OperatorNamespace: dataplane.DefaultOperatorNamespace,
	}
	currentTunnel := func() *v1alpha1.CloudflareTunnel {
		var current v1alpha1.CloudflareTunnel
		if err := kube.Get(context.Background(), client.ObjectKeyFromObject(tunnel), &current); err != nil {
			t.Fatalf("get CloudflareTunnel: %v", err)
		}
		return &current
	}
	secret := boundAUDSecret(
		accessAUDSecretName(&application, client.ObjectKeyFromObject(gateway)),
		&application,
		gateway,
		"restored-aud",
	)
	inputs := gatewayapi.Inputs{
		AccessApplications: []v1alpha1.AccessApplication{application},
		AUDSecrets: map[types.NamespacedName]gatewayapi.AUDSecret{{
			Namespace: "apps", Name: "access",
		}: {AUD: "restored-aud", ApplicationID: "application-id", Ready: true}},
	}

	forged := secret.DeepCopy()
	forged.Namespace = gateway.Namespace
	if err := reconciler.latchAUDRevocation(context.Background(), forged); err != nil {
		t.Fatalf("latch forged AUD revocation: %v", err)
	}
	if err := reconciler.applyAUDRevocationLatches(context.Background(), gateway, currentTunnel(), &inputs); err != nil {
		t.Fatalf("apply AUD revocation latches: %v", err)
	}
	if !inputs.AUDSecrets[types.NamespacedName{Namespace: "apps", Name: "access"}].Ready {
		t.Fatal("tenant-forged AUD handoff altered Gateway readiness")
	}

	if err := reconciler.latchAUDRevocation(context.Background(), &secret); err != nil {
		t.Fatalf("latch AUD revocation: %v", err)
	}
	if err := reconciler.applyAUDRevocationLatches(context.Background(), gateway, currentTunnel(), &inputs); err != nil {
		t.Fatalf("apply AUD revocation latches: %v", err)
	}
	if inputs.AUDSecrets[types.NamespacedName{Namespace: "apps", Name: "access"}].Ready {
		t.Fatal("restored AUD escaped the revocation latch before Blocked was applied")
	}

	converged := currentTunnel()
	converged.Status.ConfigVersion.Desired = 2
	converged.Status.ConfigVersion.Applied = 2
	converged.Status.Hostnames[0].Guard = v1alpha1.HostnameGuardBlocked
	converged.Status.Hostnames[0].AppliedVersion = 2
	if err := kube.Status().Update(context.Background(), converged); err != nil {
		t.Fatalf("update CloudflareTunnel status: %v", err)
	}
	inputs.AUDSecrets[types.NamespacedName{Namespace: "apps", Name: "access"}] = gatewayapi.AUDSecret{
		AUD: "restored-aud", ApplicationID: "application-id", Ready: true,
	}
	if err := reconciler.applyAUDRevocationLatches(context.Background(), gateway, converged, &inputs); err != nil {
		t.Fatalf("apply AUD revocation latches: %v", err)
	}
	if !inputs.AUDSecrets[types.NamespacedName{Namespace: "apps", Name: "access"}].Ready {
		t.Fatal("fresh Blocked handshake did not release restored AUD")
	}
	if latched := currentTunnel().Status.AUDRevocations; len(latched) != 0 {
		t.Fatalf("released AUD revocation latch persisted: %#v", latched)
	}
}

func TestRetainAccessRevocationDomainAfterTargetDisappears(t *testing.T) {
	gateway := &ir.Gateway{Cloudflare: &ir.Cloudflare{AccountID: "account-id"}}
	tunnel := &v1alpha1.CloudflareTunnel{
		ObjectMeta: metav1.ObjectMeta{Name: "edge", Namespace: "apps"},
		Status: v1alpha1.CloudflareTunnelStatus{Hostnames: []v1alpha1.CloudflareTunnelHostnameStatus{{
			Hostname: "app.example.com", ProtectionDomain: "removed-rule-domain",
			AccessApplication: "apps/access", Guard: v1alpha1.HostnameGuardForwarding, AppliedVersion: 4,
		}}},
	}
	application := v1alpha1.AccessApplication{
		ObjectMeta: metav1.ObjectMeta{
			Name: "access", Namespace: "apps",
			Annotations: map[string]string{accessApplicationRevocationAnnotation: "latched"},
		},
		Status: v1alpha1.AccessApplicationStatus{
			Destinations: []v1alpha1.AccessApplicationDestinationStatus{{Type: "public", URI: "app.example.com/removed"}},
			DataPlanes: []v1alpha1.AccessApplicationDataPlaneStatus{{
				Tunnel: "edge", Listener: "removed-listener", ProtectionDomain: "removed-rule-domain", EnvoyPort: 18081,
			}},
		},
	}

	retainAccessRevocationDomains(gateway, tunnel, []v1alpha1.AccessApplication{application})
	if len(gateway.Domains) != 1 {
		t.Fatalf("retained domains = %#v", gateway.Domains)
	}
	domain := gateway.Domains[0]
	if domain.Guard != ir.GuardBlocked || domain.AccessApplication != "apps/access" ||
		domain.Name != "removed-rule-domain" || len(domain.VirtualHosts) != 1 ||
		domain.VirtualHosts[0].Hostname != "app.example.com" {
		t.Fatalf("revocation tombstone = %#v", domain)
	}
	if len(gateway.Listeners) != 1 || gateway.Listeners[0].Name != "removed-listener" ||
		gateway.Listeners[0].EnvoyPort != 18081 {
		t.Fatalf("retained deny listener = %#v", gateway.Listeners)
	}
	snapshot, err := translator.Build(gateway, nil)
	if err != nil {
		t.Fatalf("build retained deny snapshot: %v", err)
	}
	if len(snapshot.GetResources(resourcev3.ListenerType)) != 1 {
		t.Fatalf("retained deny listeners = %#v", snapshot.GetResources(resourcev3.ListenerType))
	}
	statuses := desiredTunnelHostnames(gateway, 5)
	if len(statuses) != 1 || statuses[0].ProtectionDomain != "removed-rule-domain" ||
		statuses[0].AccessApplication != "apps/access" || statuses[0].Guard != v1alpha1.HostnameGuardBlocked ||
		statuses[0].AppliedVersion != 5 {
		t.Fatalf("retained Blocked handshake = %#v", statuses)
	}
}

func TestGatewayCloudflareContextBlocksSuccessorUntilPriorDataplaneDrains(t *testing.T) {
	scheme := runtime.NewScheme()
	if err := clientgoscheme.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	if err := gatewayv1.Install(scheme); err != nil {
		t.Fatal(err)
	}
	if err := v1alpha1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}

	key := types.NamespacedName{Namespace: "apps", Name: "successor"}
	tunnelInfrastructure := &gatewayv1.GatewayInfrastructure{ParametersRef: &gatewayv1.LocalParametersReference{
		Group: v1alpha1.Group, Kind: "CloudflareTunnel", Name: "shared",
	}}
	prior := &gatewayv1.Gateway{
		ObjectMeta: metav1.ObjectMeta{
			Name: "prior", Namespace: key.Namespace, UID: "prior-uid",
			DeletionTimestamp: &metav1.Time{Time: time.Unix(200, 0)},
			Finalizers:        []string{"test.flareway.dev/hold"},
		},
		Spec: gatewayv1.GatewaySpec{Infrastructure: tunnelInfrastructure},
	}
	successor := &gatewayv1.Gateway{
		ObjectMeta: metav1.ObjectMeta{Name: key.Name, Namespace: key.Namespace, UID: "successor-uid", Generation: 1},
		Spec:       gatewayv1.GatewaySpec{Infrastructure: tunnelInfrastructure},
	}
	tunnel := &v1alpha1.CloudflareTunnel{
		ObjectMeta: metav1.ObjectMeta{Name: "shared", Namespace: key.Namespace, UID: "tunnel-uid"},
		Spec: v1alpha1.CloudflareTunnelSpec{
			AccountRef:       corev1.LocalObjectReference{Name: "account"},
			ManagementPolicy: v1alpha1.ManagementPolicyManaged,
		},
		Status: v1alpha1.CloudflareTunnelStatus{
			TunnelID:                "remote-id",
			OwnershipVerified:       true,
			ConnectorTokenSecretRef: &corev1.LocalObjectReference{Name: "shared-token"},
			GatewayRef:              &corev1.LocalObjectReference{Name: prior.Name},
			GatewayUID:              prior.UID,
		},
	}
	replicas := int32(1)
	priorDataplane := &appsv1.Deployment{
		ObjectMeta: metav1.ObjectMeta{
			Name: "flareway-gw-" + prior.Name, Namespace: key.Namespace,
			Labels:          map[string]string{dataplaneGatewayLabel: key.Namespace + "--" + prior.Name},
			OwnerReferences: []metav1.OwnerReference{*metav1.NewControllerRef(prior, gatewayControllerGVK())},
		},
		Spec: appsv1.DeploymentSpec{Replicas: &replicas},
	}
	account := &v1alpha1.CloudflareAccount{ObjectMeta: metav1.ObjectMeta{Name: tunnel.Spec.AccountRef.Name}}
	kube := fakeclient.NewClientBuilder().
		WithScheme(scheme).
		WithStatusSubresource(successor, tunnel).
		WithObjects(prior, successor, tunnel, priorDataplane, account).
		Build()
	reconciler := &GatewayReconciler{Client: kube}

	_, _, _, block, err := reconciler.resolveCloudflareContext(context.Background(), successor, defaultGatewayClassConfig())
	if err != nil {
		t.Fatal(err)
	}
	if block == nil || !block.retractDataplane || !strings.Contains(block.message, "draining its prior Gateway UID dataplane") {
		t.Fatalf("drain-blocked successor block = %#v", block)
	}
	// The blocked gate retracts only the successor's own dataplane.
	if err := reconciler.retractGatewayDataplane(context.Background(), successor); err != nil {
		t.Fatal(err)
	}

	// Draining the recorded owner's dataplane is the Tunnel controller's job:
	// the Gateway reconciler must not scale a Deployment owned by the prior UID.
	var preserved appsv1.Deployment
	if err := kube.Get(context.Background(), client.ObjectKeyFromObject(priorDataplane), &preserved); err != nil {
		t.Fatal(err)
	}
	if preserved.Spec.Replicas == nil || *preserved.Spec.Replicas != 1 {
		t.Fatalf("prior owner dataplane replicas = %v, want 1", preserved.Spec.Replicas)
	}
}

// ackDetailPublisher adds the optional ACKDetails diagnostic surface the
// programming gate uses to explain a pending Envoy ACK.
type ackDetailPublisher struct {
	*fakeSnapshotPublisher
	details string
}

func (p *ackDetailPublisher) ACKDetails(_, _ string) string { return p.details }

func TestGatewayCloudflareGateReportsEveryLagDimension(t *testing.T) {
	scheme := runtime.NewScheme()
	if err := clientgoscheme.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	if err := gatewayv1.Install(scheme); err != nil {
		t.Fatal(err)
	}
	if err := v1alpha1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}

	key := types.NamespacedName{Namespace: "apps", Name: "edge"}
	gateway := &gatewayv1.Gateway{
		ObjectMeta: metav1.ObjectMeta{Name: key.Name, Namespace: key.Namespace, UID: "gateway-uid"},
		Spec: gatewayv1.GatewaySpec{Infrastructure: &gatewayv1.GatewayInfrastructure{ParametersRef: &gatewayv1.LocalParametersReference{
			Group: v1alpha1.Group, Kind: "CloudflareTunnel", Name: "shared",
		}}},
	}
	tunnel := &v1alpha1.CloudflareTunnel{
		ObjectMeta: metav1.ObjectMeta{Name: "shared", Namespace: key.Namespace, UID: "tunnel-uid"},
		Spec: v1alpha1.CloudflareTunnelSpec{
			AccountRef:       corev1.LocalObjectReference{Name: "account"},
			ManagementPolicy: v1alpha1.ManagementPolicyManaged,
			DNS:              v1alpha1.CloudflareTunnelDNSConfig{Mode: v1alpha1.DNSModeManaged},
		},
		Status: v1alpha1.CloudflareTunnelStatus{
			TunnelID:                "remote-id",
			OwnershipVerified:       true,
			ConnectorTokenSecretRef: &corev1.LocalObjectReference{Name: "shared-token"},
			GatewayRef:              &corev1.LocalObjectReference{Name: gateway.Name},
			GatewayUID:              gateway.UID,
		},
	}
	pendingPod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Name: "dataplane-0", Namespace: key.Namespace,
			Labels: map[string]string{"app.kubernetes.io/name": "flareway-gateway", dataplane.StandardGatewayLabelKey: key.Name},
		},
		Status: corev1.PodStatus{Phase: corev1.PodRunning},
	}
	succeededPod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Name: "dataplane-done", Namespace: key.Namespace,
			Labels: map[string]string{"app.kubernetes.io/name": "flareway-gateway", dataplane.StandardGatewayLabelKey: key.Name},
		},
		Status: corev1.PodStatus{Phase: corev1.PodSucceeded},
	}
	snapshots := &ackDetailPublisher{fakeSnapshotPublisher: newFakeSnapshotPublisher(), details: "version 4 != 5"}
	kube := fakeclient.NewClientBuilder().
		WithScheme(scheme).
		WithObjects(gateway, tunnel, pendingPod, succeededPod).
		Build()
	reconciler := &GatewayReconciler{Client: kube, Snapshots: snapshots, Prober: &staticGatewayProber{ready: true}}
	compiled := &ir.Gateway{
		Key:       key,
		UID:       gateway.UID,
		Listeners: []ir.Listener{{Name: "http", Hostname: "app.example.com", Exposure: ir.ExposurePublic}},
	}

	ready, lagging, dnsReady, err := reconciler.cloudflareGate(context.Background(), compiled, tunnel, "0", "snapshot-1")
	if err != nil {
		t.Fatal(err)
	}
	if ready || dnsReady || len(lagging) != 1 || lagging[0] != "remote configuration version is not available" {
		t.Fatalf("missing remote version gate = ready %v, lagging %v, dnsReady %v", ready, lagging, dnsReady)
	}

	ready, lagging, dnsReady, err = reconciler.cloudflareGate(context.Background(), compiled, tunnel, "6", "snapshot-1")
	if err != nil {
		t.Fatal(err)
	}
	if ready || dnsReady {
		t.Fatalf("incomplete gate reported ready: lagging %v, dnsReady %v", lagging, dnsReady)
	}
	for _, want := range []string{"dataplane-0(no Pod IP)", "Envoy xDS ACK (version 4 != 5)", "managed DNS records"} {
		if !slices.Contains(lagging, want) {
			t.Fatalf("lagging %v missing %q", lagging, want)
		}
	}
	for _, entry := range lagging {
		if strings.Contains(entry, succeededPod.Name) {
			t.Fatalf("terminal Pod counted as a lagging dataplane: %v", lagging)
		}
	}
}

func TestGatewayModeTunnelDefersRemoteConfigurationToTheGatewayWriter(t *testing.T) {
	remote := newFakeTunnelCloudflareFactory()
	remote.accountID = "account-id"
	remote.PutTunnel(RemoteTunnel{
		ID: "remote-id", AccountTag: "account-id", Name: "edge",
		Type:         flarecloudflare.TunnelTypeCloudflared,
		ConfigSource: flarecloudflare.TunnelConfigSourceCloudflare,
		Status:       flarecloudflare.TunnelStatusHealthy,
	})
	remote.SetConfigVersion("remote-id", 9)
	tunnel := &v1alpha1.CloudflareTunnel{ObjectMeta: metav1.ObjectMeta{Name: "edge", Namespace: "apps"}}
	account := &v1alpha1.CloudflareAccount{Spec: v1alpha1.CloudflareAccountSpec{AccountID: "account-id"}}
	status := v1alpha1.CloudflareTunnelStatus{TunnelID: "remote-id"}

	reconciler := new(CloudflareTunnelReconciler)
	if err := reconciler.reconcileConfiguration(
		context.Background(), remote, tunnel, account,
		v1alpha1.CloudflareTunnelConfigurationModeGateway, &status, metav1.Now(),
	); err != nil {
		t.Fatal(err)
	}
	if calls := remote.Calls(); len(calls) != 0 {
		t.Fatalf("Gateway-mode reconciliation touched remote configuration before the first applied version: %v", calls)
	}
	if status.ConfigVersion.Remote != 0 {
		t.Fatalf("Gateway-mode reconciliation projected remote version %d before the first applied version", status.ConfigVersion.Remote)
	}
}

func TestDesiredTunnelListenersReportsEachProtectionDomainOnce(t *testing.T) {
	// A wildcard listener carrying several hosts produces one ir domain per
	// host, and hosts needing no Access claim reuse the listener's base domain
	// verbatim. ProtectionDomains is +listMapKey=name, so emitting those
	// one-for-one makes the status unpatchable: server-side apply rejects it
	// with "duplicate entries for key [name=...]", the Gateway reconcile fails
	// before route status is written, and every HTTPRoute on that listener
	// keeps an empty status while its traffic keeps flowing.
	gateway := &ir.Gateway{
		Listeners: []ir.Listener{{Name: "ws-preview", Exposure: ir.ExposurePublic}},
		Domains: []ir.ProtectionDomain{
			{Name: "ws-preview", ListenerName: "ws-preview", EnvoyPort: 18080, VirtualHosts: []ir.VirtualHost{{Hostname: "a.example.com"}}},
			{Name: "ws-preview", ListenerName: "ws-preview", EnvoyPort: 18080, VirtualHosts: []ir.VirtualHost{{Hostname: "b.example.com"}}},
			{Name: "ws-preview", ListenerName: "ws-preview", EnvoyPort: 18080, VirtualHosts: []ir.VirtualHost{{Hostname: "c.example.com"}}},
			{Name: "ws-preview-protected", ListenerName: "ws-preview", EnvoyPort: 18081, Protected: true},
		},
	}

	listeners := desiredTunnelListeners(gateway)
	if len(listeners) != 1 {
		t.Fatalf("expected one listener status, got %d", len(listeners))
	}

	seen := make(map[string]int)
	for _, domain := range listeners[0].ProtectionDomains {
		seen[domain.Name]++
	}
	for name, count := range seen {
		if count > 1 {
			t.Errorf("protection domain %q reported %d times; the list is keyed by name and will be rejected by server-side apply", name, count)
		}
	}
	if len(seen) != 2 {
		t.Fatalf("expected the two distinct protection domains, got %v", seen)
	}
	if _, ok := seen["ws-preview-protected"]; !ok {
		t.Error("deduplication dropped a distinct protection domain")
	}
}

func TestWave3D_RetainAccessRevocationUnifiesPrivateBindings(t *testing.T) {
	cases := []struct {
		name            string
		liveBinding     string
		recordedBinding v1alpha1.ListenerBinding
	}{
		{
			name:            "live loopback + PodIP tombstone",
			liveBinding:     ir.ListenerBindingLoopback,
			recordedBinding: v1alpha1.ListenerBindingPodIP,
		},
		{
			name:            "live PodIP + loopback tombstone",
			liveBinding:     ir.ListenerBindingPodIP,
			recordedBinding: v1alpha1.ListenerBindingLoopback,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			gateway := &ir.Gateway{
				Key:        types.NamespacedName{Namespace: "apps", Name: "edge"},
				Cloudflare: &ir.Cloudflare{TunnelID: "tunnel-1", TunnelName: "edge"},
				Listeners: []ir.Listener{{
					Name: "live-priv", Hostname: "live.internal.example", Port: 443, EnvoyPort: 443,
					Protocol: "HTTPS", Exposure: ir.ExposurePrivate, Binding: tc.liveBinding,
					TLS: &ir.TLSRef{Secret: "live-cert"},
				}},
				Secrets: []ir.TLSSecret{{
					Name: "live-cert", Certificate: []byte("cert"), PrivateKey: []byte("key"),
				}},
				Domains: []ir.ProtectionDomain{{
					Name: "live-priv", ListenerName: "live-priv", EnvoyPort: 443,
					Guard:        ir.GuardUnprotected,
					VirtualHosts: []ir.VirtualHost{{Name: "live", Hostname: "live.internal.example"}},
				}},
			}
			tunnel := &v1alpha1.CloudflareTunnel{
				ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "edge"},
				Status: v1alpha1.CloudflareTunnelStatus{
					Listeners: []v1alpha1.CloudflareTunnelListenerStatus{
						{
							Name:     "old-priv",
							Exposure: v1alpha1.ExposurePrivate,
							Binding:  tc.recordedBinding,
							ProtectionDomains: []v1alpha1.CloudflareProtectionDomainStatus{{
								Name: "old-priv", EnvoyPort: 443, Protected: true,
							}},
						},
					},
					Hostnames: []v1alpha1.CloudflareTunnelHostnameStatus{{
						Hostname:          "revoked.internal.example",
						ProtectionDomain:  "old-priv",
						AccessApplication: "app-revoked",
						Guard:             v1alpha1.HostnameGuardForwarding,
					}},
				},
			}
			apps := []v1alpha1.AccessApplication{{
				ObjectMeta: metav1.ObjectMeta{
					Namespace:         "apps",
					Name:              "app-revoked",
					UID:               types.UID("app-revoked-uid"),
					DeletionTimestamp: new(metav1.Now()),
				},
				Spec: v1alpha1.AccessApplicationSpec{
					AccountRef: corev1.LocalObjectReference{Name: "account"},
					Type:       v1alpha1.AccessApplicationTypeSelfHosted,
					SelfHosted: &v1alpha1.AccessSelfHostedApplicationSpec{},
					OriginJWT:  v1alpha1.AccessOriginJWTSpec{Mode: v1alpha1.AccessOriginJWTModeRequired, AssumeGatewayTLSDecryption: true},
				},
				Status: v1alpha1.AccessApplicationStatus{
					Destinations: []v1alpha1.AccessApplicationDestinationStatus{{URI: "revoked.internal.example"}},
					DataPlanes: []v1alpha1.AccessApplicationDataPlaneStatus{{
						Tunnel:           "edge",
						ProtectionDomain: "old-priv",
						Listener:         "old-priv",
						EnvoyPort:        443,
					}},
				},
			}}

			retainAccessRevocationDomains(gateway, tunnel, apps)
			if len(gateway.Listeners) != 2 {
				t.Fatalf("listeners = %#v, want 2 (live + retained tombstone)", gateway.Listeners)
			}
			for _, listener := range gateway.Listeners {
				if listener.Binding != ir.ListenerBindingPodIP {
					t.Fatalf("listener %q Binding = %q, want PodIP after port-443 unification", listener.Name, listener.Binding)
				}
			}
			if _, err := translator.Build(gateway, nil); err != nil {
				t.Fatalf("translator.Build failed after unification: %v", err)
			}
		})
	}
}

func TestWave3D_TunnelStatusBoundsAndTeardownCap(t *testing.T) {
	// 256 hostnames passes; 257 fails non-teardown validation.
	hostnames := make([]ir.VirtualHost, 0, maxTunnelStatusHostnames+1)
	for i := range maxTunnelStatusHostnames {
		hostnames = append(hostnames, ir.VirtualHost{
			Name:     fmt.Sprintf("host-%03d", i),
			Hostname: fmt.Sprintf("h-%03d.example.com", i),
		})
	}
	gw := &ir.Gateway{
		Listeners: []ir.Listener{{Name: "http", Exposure: ir.ExposurePublic, Port: 80, EnvoyPort: 18080, Protocol: "HTTP"}},
		Domains: []ir.ProtectionDomain{{
			Name: "http", ListenerName: "http", EnvoyPort: 18080, VirtualHosts: hostnames,
		}},
	}
	if err := validateTunnelStatusBounds(gw); err != nil {
		t.Fatalf("validateTunnelStatusBounds failed at exact 256 limit: %v", err)
	}
	gw.Domains[0].VirtualHosts = append(gw.Domains[0].VirtualHosts, ir.VirtualHost{
		Name: "host-256", Hostname: "h-256.example.com",
	})
	if err := validateTunnelStatusBounds(gw); err == nil {
		t.Fatal("validateTunnelStatusBounds passed for 257 hostnames, want error")
	}

	// Teardown caps hostnames to 256 while preserving any unblocked entry first.
	teardownGW := &ir.Gateway{
		Cloudflare: &ir.Cloudflare{Teardown: true},
		Listeners:  gw.Listeners,
		Domains:    gw.Domains,
	}
	if got := tunnelHostnamesForStatus(teardownGW, 1); len(got) != maxTunnelStatusHostnames {
		t.Fatalf("len(tunnelHostnamesForStatus(teardown)) = %d, want %d", len(got), maxTunnelStatusHostnames)
	}
	entries := make([]v1alpha1.CloudflareTunnelHostnameStatus, 0, 260)
	for i := range 259 {
		entries = append(entries, v1alpha1.CloudflareTunnelHostnameStatus{
			Hostname: fmt.Sprintf("a-%03d.example.com", i),
			Guard:    v1alpha1.HostnameGuardBlocked,
		})
	}
	entries = append(entries, v1alpha1.CloudflareTunnelHostnameStatus{
		Hostname: "z-unblocked.example.com",
		Guard:    v1alpha1.HostnameGuardForwarding,
	})
	capped := capTunnelHostnamesForTeardown(entries)
	if len(capped) != maxTunnelStatusHostnames {
		t.Fatalf("len(capped hostnames) = %d, want %d", len(capped), maxTunnelStatusHostnames)
	}
	if allHostnamesBlocked(capped) {
		t.Fatal("capTunnelHostnamesForTeardown dropped non-Blocked entry, breaking fail-closed allHostnamesBlocked")
	}

	// 65 listeners fails non-teardown validation and caps to 64 in teardown.
	manyListeners := &ir.Gateway{
		Cloudflare: &ir.Cloudflare{},
		Listeners:  make([]ir.Listener, 0, maxTunnelStatusListeners+1),
	}
	for i := range maxTunnelStatusListeners + 1 {
		manyListeners.Listeners = append(manyListeners.Listeners, ir.Listener{
			Name: fmt.Sprintf("l-%02d", i), Exposure: ir.ExposurePublic, Port: 80, EnvoyPort: int32(18080 + i),
		})
	}
	if err := validateTunnelStatusBounds(manyListeners); err == nil {
		t.Fatal("validateTunnelStatusBounds passed for 65 listeners, want error")
	}
	manyListeners.Cloudflare.Teardown = true
	cappedListeners := tunnelListenersForStatus(manyListeners)
	if len(cappedListeners) != maxTunnelStatusListeners {
		t.Fatalf("len(cappedListeners) = %d, want %d", len(cappedListeners), maxTunnelStatusListeners)
	}

	// 257 ProtectionDomains on one listener fails validation and caps to 256 in teardown.
	manyDomains := &ir.Gateway{
		Cloudflare: &ir.Cloudflare{},
		Listeners:  []ir.Listener{{Name: "https", Exposure: ir.ExposurePublic, Port: 443, EnvoyPort: 18443}},
		Domains:    make([]ir.ProtectionDomain, 0, maxTunnelStatusProtectionDomains+1),
	}
	for i := range maxTunnelStatusProtectionDomains {
		manyDomains.Domains = append(manyDomains.Domains, ir.ProtectionDomain{
			Name: fmt.Sprintf("pd-%03d", i), ListenerName: "https", EnvoyPort: int32(18443 + i),
		})
	}
	if err := validateTunnelStatusBounds(manyDomains); err != nil {
		t.Fatalf("validateTunnelStatusBounds failed at exact 256 protectionDomains limit: %v", err)
	}
	manyDomains.Domains = append(manyDomains.Domains, ir.ProtectionDomain{
		Name: "pd-256", ListenerName: "https", EnvoyPort: 19000,
	})
	if err := validateTunnelStatusBounds(manyDomains); err == nil {
		t.Fatal("validateTunnelStatusBounds passed for 257 protectionDomains, want error")
	}
	manyDomains.Cloudflare.Teardown = true
	cappedDomainListeners := tunnelListenersForStatus(manyDomains)
	if len(cappedDomainListeners) != 1 || len(cappedDomainListeners[0].ProtectionDomains) != maxTunnelStatusProtectionDomains {
		t.Fatalf("teardown protectionDomains = %#v, want 1 listener with %d domains", cappedDomainListeners, maxTunnelStatusProtectionDomains)
	}
}

func TestWave3D_BoundedSecurityBlockPublishOnOversizedGateway(t *testing.T) {
	excessVHs := make([]ir.VirtualHost, 0, 260)
	for i := range 260 {
		excessVHs = append(excessVHs, ir.VirtualHost{
			Name:     fmt.Sprintf("excess-%03d", i),
			Hostname: fmt.Sprintf("excess-%03d.example.com", i),
		})
	}
	excessVHs = append(excessVHs, ir.VirtualHost{
		Name: "healthy", Hostname: "healthy.example.com",
	})

	tunnel := &v1alpha1.CloudflareTunnel{
		Status: v1alpha1.CloudflareTunnelStatus{
			ConfigVersion: v1alpha1.CloudflareTunnelConfigVersion{Applied: 3, Desired: 3},
			Hostnames: []v1alpha1.CloudflareTunnelHostnameStatus{
				{Hostname: "secret.example.com", ProtectionDomain: "secret", AccessApplication: "app-secret", Guard: v1alpha1.HostnameGuardForwarding},
				{Hostname: "healthy.example.com", ProtectionDomain: "http", Guard: v1alpha1.HostnameGuardUnprotected},
			},
		},
	}

	// Normal overflow without any blocked active host keeps LKG untouched.
	noBlockGW := &ir.Gateway{
		Cloudflare: &ir.Cloudflare{AccountID: "acct-id", TunnelID: "tid"},
		Listeners: []ir.Listener{
			{Name: "http", Exposure: ir.ExposurePublic, Port: 80, EnvoyPort: 18080, Protocol: "HTTP"},
			{Name: "https", Exposure: ir.ExposurePublic, Port: 443, EnvoyPort: 18081, Protocol: "HTTPS"},
		},
		Domains: []ir.ProtectionDomain{
			{Name: "secret", ListenerName: "https", EnvoyPort: 18081, Protected: true, AccessApplication: "app-secret", Guard: ir.GuardForwarding, Access: &ir.AccessGuard{AUDs: []string{"aud"}, AuthDomain: "team.cloudflareaccess.com"}, VirtualHosts: []ir.VirtualHost{{Name: "secret", Hostname: "secret.example.com"}}},
			{Name: "http", ListenerName: "http", EnvoyPort: 18080, Guard: ir.GuardUnprotected, VirtualHosts: excessVHs},
		},
	}
	if hasSecurityBlockForActiveTunnel(noBlockGW, tunnel) {
		t.Fatal("hasSecurityBlockForActiveTunnel returned true when all active hosts remain non-blocked")
	}

	// Revocation block on secret.example.com during 260+ overflow must trigger bounded publish.
	revokedGW := *noBlockGW
	revokedGW.Domains = append([]ir.ProtectionDomain(nil), noBlockGW.Domains...)
	revokedGW.Domains[0].Guard = ir.GuardBlocked
	revokedGW.Domains[0].BlockReason = ir.BlockReasonRevocation
	if !hasSecurityBlockForActiveTunnel(&revokedGW, tunnel) {
		t.Fatal("hasSecurityBlockForActiveTunnel returned false when active Forwarding host became GuardBlocked")
	}
	bounded := buildBoundedSecurityPublishGateway(&revokedGW, tunnel)
	if err := validateTunnelStatusBounds(bounded); err != nil {
		t.Fatalf("bounded gateway still exceeded status bounds: %v", err)
	}
	if _, _, err := cloudflaredconfig.Compile(bounded); err != nil {
		t.Fatalf("cloudflaredconfig.Compile(bounded) failed: %v", err)
	}
	if _, err := translator.Build(bounded, nil); err != nil {
		t.Fatalf("translator.Build(bounded) failed: %v", err)
	}
	statuses := desiredTunnelHostnames(bounded, 3)
	var sawSecretBlocked, sawHealthyUnprotected bool
	for _, s := range statuses {
		switch s.Hostname {
		case "secret.example.com":
			sawSecretBlocked = s.Guard == v1alpha1.HostnameGuardBlocked
		case "healthy.example.com":
			sawHealthyUnprotected = s.Guard == v1alpha1.HostnameGuardUnprotected
		}
	}
	if !sawSecretBlocked || !sawHealthyUnprotected {
		t.Fatalf("bounded hostnames = %#v, want secret Blocked and healthy Unprotected", statuses)
	}

	// Even when >256 blocked hosts exist, bounded publish fits status bounds fail-closed.
	manyBlockedVHs := make([]ir.VirtualHost, 0, 270)
	for i := range 270 {
		manyBlockedVHs = append(manyBlockedVHs, ir.VirtualHost{
			Name:     fmt.Sprintf("blk-%03d", i),
			Hostname: fmt.Sprintf("blk-%03d.example.com", i),
		})
	}
	manyBlockedGW := &ir.Gateway{
		Cloudflare: &ir.Cloudflare{AccountID: "acct-id", TunnelID: "tid"},
		Listeners:  []ir.Listener{{Name: "https", Exposure: ir.ExposurePublic, Port: 443, EnvoyPort: 18081, Protocol: "HTTPS"}},
		Domains:    []ir.ProtectionDomain{{Name: "blk", ListenerName: "https", EnvoyPort: 18081, Guard: ir.GuardBlocked, BlockReason: ir.BlockReasonRevocation, VirtualHosts: manyBlockedVHs}},
	}
	boundedMany := buildBoundedSecurityPublishGateway(manyBlockedGW, tunnel)
	if err := validateTunnelStatusBounds(boundedMany); err != nil {
		t.Fatalf("bounded many-blocked gateway exceeded bounds: %v", err)
	}
	if _, _, err := cloudflaredconfig.Compile(boundedMany); err != nil {
		t.Fatalf("cloudflaredconfig.Compile(boundedMany) failed: %v", err)
	}
}

func TestWave3D_BoundedSecurityBlockFallsBackToForceBlockAllOnOverflow(t *testing.T) {
	tunnel := &v1alpha1.CloudflareTunnel{
		Status: v1alpha1.CloudflareTunnelStatus{
			ConfigVersion: v1alpha1.CloudflareTunnelConfigVersion{Applied: 4, Desired: 4},
			Hostnames: []v1alpha1.CloudflareTunnelHostnameStatus{
				{Hostname: "*.example.com", ProtectionDomain: "l-00", Guard: v1alpha1.HostnameGuardUnprotected},
				{Hostname: "secret.example.com", ProtectionDomain: "pd-64", AccessApplication: "app-secret", Guard: v1alpha1.HostnameGuardForwarding},
			},
		},
	}

	listeners := make([]ir.Listener, 0, maxTunnelStatusListeners+1)
	domains := make([]ir.ProtectionDomain, 0, maxTunnelStatusListeners+1)
	// Listener 0 carries an active unprotected wildcard matching secret.example.com.
	listeners = append(listeners, ir.Listener{Name: "l-00", Exposure: ir.ExposurePublic, Port: 80, EnvoyPort: 18080, Protocol: "HTTP"})
	domains = append(domains, ir.ProtectionDomain{
		Name: "l-00", ListenerName: "l-00", EnvoyPort: 18080, Guard: ir.GuardUnprotected,
		VirtualHosts: []ir.VirtualHost{{Name: "wild", Hostname: "*.example.com"}},
	})
	// Listeners 1..63 are GuardBlocked; listener 64 carries a 65th GuardBlocked domain
	// for secret.example.com (total hostnames = 65 < 256, only listener cap overflows).
	for i := 1; i < maxTunnelStatusListeners; i++ {
		name := fmt.Sprintf("l-%02d", i)
		port := int32(18080 + i)
		listeners = append(listeners, ir.Listener{Name: name, Exposure: ir.ExposurePublic, Port: 80, EnvoyPort: port, Protocol: "HTTP"})
		domains = append(domains, ir.ProtectionDomain{
			Name: name, ListenerName: name, EnvoyPort: port, Guard: ir.GuardBlocked, BlockReason: ir.BlockReasonAccessNotReady,
			VirtualHosts: []ir.VirtualHost{{Name: name, Hostname: fmt.Sprintf("h-%02d.example.com", i)}},
		})
	}
	listeners = append(listeners, ir.Listener{Name: "l-64", Exposure: ir.ExposurePublic, Port: 443, EnvoyPort: 18144, Protocol: "HTTPS"})
	domains = append(domains, ir.ProtectionDomain{
		Name: "pd-64", ListenerName: "l-64", EnvoyPort: 18144, Guard: ir.GuardBlocked, BlockReason: ir.BlockReasonRevocation,
		VirtualHosts: []ir.VirtualHost{{Name: "secret", Hostname: "secret.example.com"}},
	})

	gw := &ir.Gateway{
		Cloudflare: &ir.Cloudflare{AccountID: "acct-id", TunnelID: "tid"},
		Listeners:  listeners,
		Domains:    domains,
	}
	if !hasSecurityBlockForActiveTunnel(gw, tunnel) {
		t.Fatal("hasSecurityBlockForActiveTunnel = false, want true")
	}
	bounded := buildBoundedSecurityPublishGateway(gw, tunnel)
	if err := validateTunnelStatusBounds(bounded); err != nil {
		t.Fatalf("bounded fallback exceeded status bounds: %v", err)
	}
	if _, _, err := cloudflaredconfig.Compile(bounded); err != nil {
		t.Fatalf("cloudflaredconfig.Compile(bounded) failed: %v", err)
	}
	if _, err := translator.Build(bounded, nil); err != nil {
		t.Fatalf("translator.Build(bounded) failed: %v", err)
	}
	for _, entry := range desiredTunnelHostnames(bounded, 4) {
		if entry.Guard != v1alpha1.HostnameGuardBlocked {
			t.Fatalf("entry %#v stayed %q after GuardBlocked listener overflow; expected forceBlockAll to block kept wildcard", entry, entry.Guard)
		}
	}
}
