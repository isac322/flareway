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
	"encoding/json"
	"slices"
	"testing"
	"time"

	resourcev3 "github.com/envoyproxy/go-control-plane/pkg/resource/v3"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	ctrl "sigs.k8s.io/controller-runtime"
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

func TestQA1C1_RemovedPrivateAccessTombstonePreservesExposurePortNetBindAndSkipsHostnameRoute(t *testing.T) {
	ctx := context.Background()
	scheme := runtime.NewScheme()
	for _, add := range []func(*runtime.Scheme) error{clientgoscheme.AddToScheme, gatewayv1.Install, v1alpha1.AddToScheme} {
		if err := add(scheme); err != nil {
			t.Fatal(err)
		}
	}
	now := metav1.NewTime(time.Unix(100, 0).UTC())
	account := &v1alpha1.CloudflareAccount{
		ObjectMeta: metav1.ObjectMeta{Name: "account"},
		Spec: v1alpha1.CloudflareAccountSpec{
			AccountID:   "0123456789abcdef0123456789abcdef",
			Credentials: v1alpha1.CloudflareAccountCredentials{APITokenSecretRef: v1alpha1.NamespacedSecretKeyReference{Name: "cf-token", Namespace: "tenant", Key: "token"}},
			Grants: []v1alpha1.CloudflareAccountGrant{{
				NamespaceSelector: metav1.LabelSelector{},
				Hostnames:         []string{"*"}, Zones: []string{"*"},
				Exposures:       []v1alpha1.Exposure{v1alpha1.ExposurePrivate, v1alpha1.ExposurePublic},
				PlatformObjects: v1alpha1.GrantPermissionAllowed,
			}},
		},
	}
	// Both Gateway.Spec.Listeners and tunnel.Spec.Listeners had "priv" removed simultaneously,
	// while tunnel.Status.Listeners still records "priv" as ExposurePrivate.
	tunnel := &v1alpha1.CloudflareTunnel{
		ObjectMeta: metav1.ObjectMeta{Name: "edge", Namespace: "tenant", UID: "tun-uid"},
		Spec: v1alpha1.CloudflareTunnelSpec{
			AccountRef:       corev1.LocalObjectReference{Name: "account"},
			ManagementPolicy: v1alpha1.ManagementPolicyManaged,
		},
		Status: v1alpha1.CloudflareTunnelStatus{
			TunnelID:                "tunnel-id",
			OwnershipVerified:       true,
			ConnectorTokenSecretRef: &corev1.LocalObjectReference{Name: "conn-tok"},
			GatewayRef:              &corev1.LocalObjectReference{Name: "edge"},
			GatewayUID:              "gw-uid",
			Listeners: []v1alpha1.CloudflareTunnelListenerStatus{{
				Name:     "priv",
				Exposure: v1alpha1.ExposurePrivate,
				Binding:  v1alpha1.ListenerBindingLoopback,
				ProtectionDomains: []v1alpha1.CloudflareProtectionDomainStatus{{
					Name: "priv-access-tenant-app", EnvoyPort: 443, Protected: true,
				}},
			}},
			Hostnames: []v1alpha1.CloudflareTunnelHostnameStatus{{
				Hostname: "priv.internal.example", ProtectionDomain: "priv-access-tenant-app",
				AccessApplication: "tenant/app", Guard: v1alpha1.HostnameGuardForwarding, AppliedVersion: 1,
			}},
		},
	}
	application := v1alpha1.AccessApplication{
		ObjectMeta: metav1.ObjectMeta{
			Name: "app", Namespace: "tenant", UID: "app-uid",
			DeletionTimestamp: &now,
			Annotations:       map[string]string{accessApplicationRevocationAnnotation: `{"claims":[{"tunnel":"edge","protectionDomain":"priv-access-tenant-app","hostname":"priv.internal.example","baselineVersion":1}]}`},
		},
		Status: v1alpha1.AccessApplicationStatus{
			Destinations: []v1alpha1.AccessApplicationDestinationStatus{{Type: v1alpha1.AccessApplicationDestinationPrivate, Hostname: "priv.internal.example"}},
			DataPlanes: []v1alpha1.AccessApplicationDataPlaneStatus{{
				Tunnel: "edge", Listener: "priv", ProtectionDomain: "priv-access-tenant-app", EnvoyPort: 443,
			}},
		},
	}
	vnet := v1alpha1.VirtualNetwork{
		ObjectMeta: metav1.ObjectMeta{Name: "default-vnet", Namespace: "tenant", Generation: 1},
		Spec:       v1alpha1.VirtualNetworkSpec{AccountRef: corev1.LocalObjectReference{Name: "account"}, IsDefault: true},
		Status: v1alpha1.VirtualNetworkStatus{
			VirtualNetworkID:   "vnet-id",
			ObservedGeneration: 1,
			Conditions:         []metav1.Condition{{Type: v1alpha1.PrivateNetworkConditionAccepted, Status: metav1.ConditionTrue, ObservedGeneration: 1}},
		},
	}
	obsoleteRoute := v1alpha1.HostnameRoute{
		ObjectMeta: metav1.ObjectMeta{
			Name:      privateHostnameRouteName("tenant", "edge", "priv"),
			Namespace: dataplane.DefaultOperatorNamespace,
			Labels: map[string]string{
				generatedPlatformObjectLabel:  "true",
				generatedGatewayLabel:         "tenant--edge",
				generatedSourceNamespaceLabel: "tenant",
			},
			Annotations: map[string]string{sourceGatewayUIDAnnotation: "gw-uid"},
		},
		Spec: v1alpha1.HostnameRouteSpec{
			AccountRef: corev1.LocalObjectReference{Name: "account"},
			Hostname:   "priv.internal.example",
			TunnelRef:  v1alpha1.TunnelReference{Kind: v1alpha1.TunnelReferenceKindCloudflareTunnel, Name: "edge", Namespace: "tenant"},
		},
	}
	ns := corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "tenant"}}
	kube := fakeclient.NewClientBuilder().WithScheme(scheme).WithObjects(account, tunnel, &vnet, &obsoleteRoute, &ns).Build()
	reconciler := &GatewayReconciler{Client: kube, OperatorNamespace: dataplane.DefaultOperatorNamespace}

	gateway := &ir.Gateway{
		Key: types.NamespacedName{Namespace: "tenant", Name: "edge"},
		UID: "gw-uid",
		Cloudflare: &ir.Cloudflare{
			AccountID: account.Spec.AccountID,
		},
	}
	retainAccessRevocationDomains(gateway, tunnel, []v1alpha1.AccessApplication{application})

	if len(gateway.Listeners) != 1 {
		t.Fatalf("retained listeners = %#v, want 1", gateway.Listeners)
	}
	retained := gateway.Listeners[0]
	if retained.Exposure != ir.ExposurePrivate {
		t.Fatalf("retained listener exposure = %q, want %q", retained.Exposure, ir.ExposurePrivate)
	}
	if retained.Port != 443 || retained.EnvoyPort != 443 {
		t.Fatalf("retained listener ports = (Port=%d, EnvoyPort=%d), want 443", retained.Port, retained.EnvoyPort)
	}

	if _, err := translator.Build(gateway, nil); err != nil {
		t.Fatalf("translator.Build failed on removed Private tombstone: %v", err)
	}

	params, _, err := cloudflaredconfig.Compile(gateway)
	if err != nil {
		t.Fatalf("cloudflared.Compile failed: %v", err)
	}
	rawCfg, err := json.Marshal(params)
	if err != nil {
		t.Fatal(err)
	}
	var decoded struct {
		Config struct {
			Ingress []struct {
				Hostname string `json:"hostname"`
				Service  string `json:"service"`
			} `json:"ingress"`
			WARPRouting struct {
				Enabled bool `json:"enabled"`
			} `json:"warp-routing"`
		} `json:"config"`
	}
	if err := json.Unmarshal(rawCfg, &decoded); err != nil {
		t.Fatal(err)
	}
	if len(decoded.Config.Ingress) != 1 || decoded.Config.Ingress[0].Hostname != "" || decoded.Config.Ingress[0].Service != "http_status:404" {
		t.Fatalf("removed Private tombstone leaked into public cloudflared ingress: %+v", decoded.Config.Ingress)
	}
	if !decoded.Config.WARPRouting.Enabled {
		t.Fatalf("expected warp-routing.enabled=true while Private tombstone drains")
	}

	deployment := dataplane.BuildDeployment(gateway, nil, "boot", "hash")
	var envoyCaps []corev1.Capability
	for _, c := range deployment.Spec.Template.Spec.InitContainers {
		if c.Name == "envoy" && c.SecurityContext != nil && c.SecurityContext.Capabilities != nil {
			envoyCaps = c.SecurityContext.Capabilities.Add
		}
	}
	if !slices.Contains(envoyCaps, corev1.Capability("NET_BIND_SERVICE")) {
		t.Fatalf("envoy container stripped NET_BIND_SERVICE while Private port-443 tombstone drains: %v", envoyCaps)
	}

	state, err := reconciler.reconcilePrivatePrerequisites(ctx, gateway, tunnel, account, privateInputsView(
		[]corev1.Namespace{ns},
		[]v1alpha1.VirtualNetwork{vnet},
		nil,
		[]v1alpha1.HostnameRoute{obsoleteRoute},
		[]v1alpha1.AccessApplication{application},
	))
	if err != nil {
		t.Fatalf("reconcilePrivatePrerequisites: %v", err)
	}
	if !state.RouteMutated {
		t.Fatalf("expected obsolete HostnameRoute deletion to set RouteMutated=true")
	}
	var routes v1alpha1.HostnameRouteList
	if err := kube.List(ctx, &routes); err != nil {
		t.Fatal(err)
	}
	if len(routes.Items) != 0 {
		t.Fatalf("expected obsolete HostnameRoute deleted, got %#v", routes.Items)
	}
	// Pass 2 after obsolete route deletion must converge with empty Pending and never recreate HostnameRoute.
	state, err = reconciler.reconcilePrivatePrerequisites(ctx, gateway, tunnel, account, privateInputsView(
		[]corev1.Namespace{ns},
		[]v1alpha1.VirtualNetwork{vnet},
		nil,
		nil,
		[]v1alpha1.AccessApplication{application},
	))
	if err != nil {
		t.Fatalf("reconcilePrivatePrerequisites pass 2: %v", err)
	}
	if state.Pending != "" {
		t.Fatalf("removed Private tombstone must not stall private prerequisites: Pending=%q", state.Pending)
	}
	if err := kube.List(ctx, &routes); err != nil {
		t.Fatal(err)
	}
	if len(routes.Items) != 0 {
		t.Fatalf("expected HostnameRoute never recreated for synthetic tombstone, got %#v", routes.Items)
	}
}

func TestQA1C2_RemovedPublicAccessTombstoneDoesNotStallPublicDNSReady(t *testing.T) {
	tunnel := &v1alpha1.CloudflareTunnel{
		ObjectMeta: metav1.ObjectMeta{Name: "edge", Namespace: "apps"},
		Status: v1alpha1.CloudflareTunnelStatus{
			DNSRecords: nil, // DNS record for removed Public listener is already deleted.
			Hostnames: []v1alpha1.CloudflareTunnelHostnameStatus{{
				Hostname: "gone.example.com", ProtectionDomain: "pub-access-apps-app",
				AccessApplication: "apps/app", Guard: v1alpha1.HostnameGuardForwarding, AppliedVersion: 3,
			}},
		},
	}
	app := v1alpha1.AccessApplication{
		ObjectMeta: metav1.ObjectMeta{
			Name: "app", Namespace: "apps",
			Annotations: map[string]string{accessApplicationRevocationAnnotation: `{"claims":[{"tunnel":"edge","protectionDomain":"pub-access-apps-app","hostname":"gone.example.com","baselineVersion":3}]}`},
		},
		Status: v1alpha1.AccessApplicationStatus{
			Destinations: []v1alpha1.AccessApplicationDestinationStatus{{Type: v1alpha1.AccessApplicationDestinationPublic, URI: "gone.example.com"}},
			DataPlanes: []v1alpha1.AccessApplicationDataPlaneStatus{{
				Tunnel: "edge", Listener: "gone-public", ProtectionDomain: "pub-access-apps-app", EnvoyPort: 18082,
			}},
		},
	}
	gateway := &ir.Gateway{Cloudflare: &ir.Cloudflare{AccountID: "acct"}}
	retainAccessRevocationDomains(gateway, tunnel, []v1alpha1.AccessApplication{app})

	if _, err := translator.Build(gateway, nil); err != nil {
		t.Fatalf("translator.Build failed on removed Public tombstone: %v", err)
	}
	if !publicDNSReady(gateway, tunnel) {
		t.Fatalf("publicDNSReady stalled on removed Public listener tombstone whose DNS is already gone")
	}
}

func TestQA1C3_ZeroPortAndLiveTLSCollisionTombstoneDoNotCrashTranslator(t *testing.T) {
	// Case A: tombstone with EnvoyPort == 0 on removed listener
	tunnelZero := &v1alpha1.CloudflareTunnel{
		ObjectMeta: metav1.ObjectMeta{Name: "edge", Namespace: "tenant"},
		Status: v1alpha1.CloudflareTunnelStatus{
			Listeners: []v1alpha1.CloudflareTunnelListenerStatus{{
				Name: "removed-priv", Exposure: v1alpha1.ExposurePrivate,
			}},
			Hostnames: []v1alpha1.CloudflareTunnelHostnameStatus{{
				Hostname: "gone.internal", ProtectionDomain: "gone-dom",
				AccessApplication: "tenant/gone", Guard: v1alpha1.HostnameGuardForwarding, AppliedVersion: 1,
			}},
		},
	}
	appZero := v1alpha1.AccessApplication{
		ObjectMeta: metav1.ObjectMeta{
			Name: "gone", Namespace: "tenant",
			Annotations: map[string]string{accessApplicationRevocationAnnotation: `{"claims":[{"tunnel":"edge","protectionDomain":"gone-dom","hostname":"gone.internal","baselineVersion":1}]}`},
		},
		Status: v1alpha1.AccessApplicationStatus{
			Destinations: []v1alpha1.AccessApplicationDestinationStatus{{Type: v1alpha1.AccessApplicationDestinationPrivate, Hostname: "gone.internal"}},
			DataPlanes: []v1alpha1.AccessApplicationDataPlaneStatus{{
				Tunnel: "edge", Listener: "removed-priv", ProtectionDomain: "gone-dom", EnvoyPort: 0,
			}},
		},
	}
	gwZero := &ir.Gateway{Cloudflare: &ir.Cloudflare{AccountID: "acct"}}
	retainAccessRevocationDomains(gwZero, tunnelZero, []v1alpha1.AccessApplication{appZero})
	if _, err := translator.Build(gwZero, nil); err != nil {
		t.Fatalf("translator.Build crashed on zero-port tombstone: %v", err)
	}

	// Case B: removed Private tombstone on port 443 alongside a live TLS listener on port 443
	certPEM, keyPEM := pr1SelfSignedTLSCertBytes(t)
	gwTLS := &ir.Gateway{
		Cloudflare: &ir.Cloudflare{AccountID: "acct"},
		Listeners: []ir.Listener{{
			Name: "live-priv", Hostname: "live.internal", Port: 443, EnvoyPort: 443,
			Protocol: "HTTPS", Exposure: ir.ExposurePrivate, TLS: &ir.TLSRef{Secret: "priv-cert"},
		}},
		Domains: []ir.ProtectionDomain{{
			Name: "live-dom", ListenerName: "live-priv", EnvoyPort: 443,
			Guard: ir.GuardUnprotected, VirtualHosts: []ir.VirtualHost{{Name: "live-vh", Hostname: "live.internal"}},
		}},
		Secrets: []ir.TLSSecret{{Name: "priv-cert", Certificate: certPEM, PrivateKey: keyPEM}},
	}
	tunnelTLS := &v1alpha1.CloudflareTunnel{
		ObjectMeta: metav1.ObjectMeta{Name: "edge", Namespace: "tenant"},
		Status: v1alpha1.CloudflareTunnelStatus{
			Listeners: []v1alpha1.CloudflareTunnelListenerStatus{{
				Name: "removed-priv", Exposure: v1alpha1.ExposurePrivate,
			}},
			Hostnames: []v1alpha1.CloudflareTunnelHostnameStatus{{
				Hostname: "gone.internal", ProtectionDomain: "gone-dom",
				AccessApplication: "tenant/gone", Guard: v1alpha1.HostnameGuardForwarding, AppliedVersion: 1,
			}},
		},
	}
	appTLS := appZero.DeepCopy()
	appTLS.Status.DataPlanes[0].EnvoyPort = 443
	retainAccessRevocationDomains(gwTLS, tunnelTLS, []v1alpha1.AccessApplication{*appTLS})
	if _, err := translator.Build(gwTLS, nil); err != nil {
		t.Fatalf("translator.Build crashed with bind collision between removed tombstone and live TLS listener: %v", err)
	}
}

func TestQA3A1_AUDRevocationAppliedEnforcesBaselineAndDesiredEqualsApplied(t *testing.T) {
	scheme := runtime.NewScheme()
	for _, add := range []func(*runtime.Scheme) error{clientgoscheme.AddToScheme, gatewayv1.Install, v1alpha1.AddToScheme} {
		if err := add(scheme); err != nil {
			t.Fatal(err)
		}
	}
	gateway := &gatewayv1.Gateway{ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "edge", UID: "gw-uid"}}
	application := v1alpha1.AccessApplication{
		ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "access", UID: "app-uid"},
		Status:     v1alpha1.AccessApplicationStatus{ApplicationID: "app-id"},
	}
	tunnel := &v1alpha1.CloudflareTunnel{
		ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "edge", UID: "tun-uid"},
		Spec:       v1alpha1.CloudflareTunnelSpec{ManagementPolicy: v1alpha1.ManagementPolicyManaged},
		Status: v1alpha1.CloudflareTunnelStatus{
			OwnershipVerified: true,
			GatewayRef:        &corev1.LocalObjectReference{Name: "edge"},
			GatewayUID:        "gw-uid",
			ConfigVersion:     v1alpha1.CloudflareTunnelConfigVersion{Desired: 5, Applied: 5},
			Hostnames: []v1alpha1.CloudflareTunnelHostnameStatus{{
				Hostname: "app.example.com", ProtectionDomain: "pub-dom", AccessApplication: "apps/access",
				Guard: v1alpha1.HostnameGuardBlocked, AppliedVersion: 5,
			}},
			Listeners: []v1alpha1.CloudflareTunnelListenerStatus{{
				Name: "public", Exposure: v1alpha1.ExposurePublic,
				ProtectionDomains: []v1alpha1.CloudflareProtectionDomainStatus{{Name: "pub-dom", EnvoyPort: 18080}},
			}},
		},
	}
	kube := fakeclient.NewClientBuilder().WithScheme(scheme).WithStatusSubresource(&v1alpha1.CloudflareTunnel{}).WithObjects(gateway, &application, tunnel).Build()
	reconciler := &GatewayReconciler{Client: kube, APIReader: kube, OperatorNamespace: dataplane.DefaultOperatorNamespace}
	secret := boundAUDSecret(accessAUDSecretName(&application, client.ObjectKeyFromObject(gateway)), &application, gateway, "aud")

	if err := reconciler.latchAUDRevocation(context.Background(), &secret); err != nil {
		t.Fatal(err)
	}
	// Stale Blocked@5 while Desired == 6 and Applied == 5 MUST NOT release the latch.
	stale := &v1alpha1.CloudflareTunnel{}
	if err := kube.Get(context.Background(), client.ObjectKeyFromObject(tunnel), stale); err != nil {
		t.Fatal(err)
	}
	stale.Status.ConfigVersion.Desired = 6
	stale.Status.ConfigVersion.Applied = 5
	inputs := gatewayapi.Inputs{
		AccessApplications: []v1alpha1.AccessApplication{application},
		AUDSecrets:         map[types.NamespacedName]gatewayapi.AUDSecret{{Namespace: "apps", Name: "access"}: {AUD: "aud", ApplicationID: "app-id", Ready: true}},
	}
	if err := reconciler.applyAUDRevocationLatches(context.Background(), gateway, stale, &inputs); err != nil {
		t.Fatal(err)
	}
	if inputs.AUDSecrets[types.NamespacedName{Namespace: "apps", Name: "access"}].Ready {
		t.Fatalf("stale Blocked@5 cleared desired=6 latch!")
	}
	var afterStale v1alpha1.CloudflareTunnel
	if err := kube.Get(context.Background(), client.ObjectKeyFromObject(tunnel), &afterStale); err != nil {
		t.Fatal(err)
	}
	if len(afterStale.Status.AUDRevocations) != 1 {
		t.Fatalf("latch was cleared on stale Blocked@5: %#v", afterStale.Status.AUDRevocations)
	}

	// Converged Blocked@6 with Desired == 6 == Applied releases the latch.
	fresh := afterStale.DeepCopy()
	fresh.Status.ConfigVersion.Desired = 6
	fresh.Status.ConfigVersion.Applied = 6
	fresh.Status.Hostnames[0].AppliedVersion = 6
	if err := kube.Status().Update(context.Background(), fresh); err != nil {
		t.Fatal(err)
	}
	inputs.AUDSecrets[types.NamespacedName{Namespace: "apps", Name: "access"}] = gatewayapi.AUDSecret{AUD: "aud", ApplicationID: "app-id", Ready: true}
	if err := reconciler.applyAUDRevocationLatches(context.Background(), gateway, fresh, &inputs); err != nil {
		t.Fatal(err)
	}
	if !inputs.AUDSecrets[types.NamespacedName{Namespace: "apps", Name: "access"}].Ready {
		t.Fatalf("converged Blocked@6 did not release latch")
	}
	if err := kube.Get(context.Background(), client.ObjectKeyFromObject(tunnel), &afterStale); err != nil {
		t.Fatal(err)
	}
	if len(afterStale.Status.AUDRevocations) != 0 {
		t.Fatalf("converged latch still persisted: %#v", afterStale.Status.AUDRevocations)
	}
}

func TestQA3B1_MapAccessApplicationToGatewaysWakesDataPlaneGatewayAndFixesKindDefault(t *testing.T) {
	scheme := runtime.NewScheme()
	for _, add := range []func(*runtime.Scheme) error{clientgoscheme.AddToScheme, gatewayv1.Install, v1alpha1.AddToScheme} {
		if err := add(scheme); err != nil {
			t.Fatal(err)
		}
	}
	group := gatewayv1.Group(v1alpha1.Group)
	gw := &gatewayv1.Gateway{
		ObjectMeta: metav1.ObjectMeta{Name: "edge", Namespace: "tenant"},
		Spec: gatewayv1.GatewaySpec{
			GatewayClassName: "flareway",
			Infrastructure: &gatewayv1.GatewayInfrastructure{
				ParametersRef: &gatewayv1.LocalParametersReference{Group: group, Kind: "CloudflareTunnel", Name: "tun-a"},
			},
		},
	}
	app := &v1alpha1.AccessApplication{
		ObjectMeta: metav1.ObjectMeta{Name: "app", Namespace: "tenant"},
		Spec: v1alpha1.AccessApplicationSpec{
			TargetRefs: []gatewayv1.LocalPolicyTargetReferenceWithSectionName{
				{LocalPolicyTargetReference: gatewayv1.LocalPolicyTargetReference{Group: gatewayv1.GroupName, Kind: "HTTPRoute", Name: "deleted-route"}},
				{LocalPolicyTargetReference: gatewayv1.LocalPolicyTargetReference{Group: gatewayv1.GroupName, Kind: "", Name: "implicit-gw"}},
			},
		},
		Status: v1alpha1.AccessApplicationStatus{
			DataPlanes: []v1alpha1.AccessApplicationDataPlaneStatus{{
				Tunnel: "tun-a", Listener: "public", ProtectionDomain: "pub-dom", EnvoyPort: 18080,
			}},
		},
	}
	// Kind == "" must default strictly to "Gateway", never "HTTPRoute".
	if routeKeys := accessApplicationTargetKeys(app, "HTTPRoute"); len(routeKeys) != 1 || routeKeys[0] != "tenant/deleted-route" {
		t.Fatalf("accessApplicationTargetKeys(HTTPRoute) = %v, want only [tenant/deleted-route]", routeKeys)
	}
	if gwKeys := accessApplicationTargetKeys(app, "Gateway"); len(gwKeys) != 1 || gwKeys[0] != "tenant/implicit-gw" {
		t.Fatalf("accessApplicationTargetKeys(Gateway) = %v, want [tenant/implicit-gw]", gwKeys)
	}

	kube := fakeclient.NewClientBuilder().WithScheme(scheme).WithObjects(gw, app).Build()
	reconciler := &GatewayReconciler{Client: kube}
	reqs := reconciler.mapAccessApplicationToGateways(context.Background(), app)
	want := ctrl.Request{NamespacedName: types.NamespacedName{Namespace: "tenant", Name: "edge"}}
	if !slices.Contains(reqs, want) {
		t.Fatalf("mapAccessApplicationToGateways(%v) did not include DataPlane Gateway %v when HTTPRoute was already deleted", reqs, want)
	}
}

func TestQA3C1_TargetLossRemoteDeleteClearsDataPlanesAndDestinationsForCRDelete(t *testing.T) {
	ctx := context.Background()
	scheme := runtime.NewScheme()
	for _, add := range []func(*runtime.Scheme) error{corev1.AddToScheme, v1alpha1.AddToScheme, gatewayv1.Install} {
		if err := add(scheme); err != nil {
			t.Fatal(err)
		}
	}
	remote := newFakeAccessApplicationCloudflare()
	remote.Put(flarecloudflare.AccessApplication{
		ID: "remote-id", Name: "tenant/app", Domain: "app.example", Type: flarecloudflare.AccessApplicationTypeSelfHosted,
		Tags: []string{accessManagedTag, accessDigestTag(accessOwnerTagPrefix, flarecloudflare.OwnerTag("cluster-uid", "tenant", "app", "app-uid"))},
	})
	application := &v1alpha1.AccessApplication{
		ObjectMeta: metav1.ObjectMeta{
			Name: "app", Namespace: "tenant", UID: "app-uid", Generation: 1,
			Finalizers:  []string{v1alpha1.AccessApplicationFinalizer},
			Annotations: map[string]string{accessApplicationRevocationAnnotation: `{"claims":[]}`},
		},
		Spec: v1alpha1.AccessApplicationSpec{
			AccountRef:       corev1.LocalObjectReference{Name: "account"},
			Type:             v1alpha1.AccessApplicationTypeSelfHosted,
			SelfHosted:       &v1alpha1.AccessSelfHostedApplicationSpec{},
			ManagementPolicy: v1alpha1.ManagementPolicyManaged,
			DeletionPolicy:   v1alpha1.DeletionPolicyDelete,
			TargetRefs: []gatewayv1.LocalPolicyTargetReferenceWithSectionName{{
				LocalPolicyTargetReference: gatewayv1.LocalPolicyTargetReference{Group: gatewayv1.GroupName, Kind: "Gateway", Name: "missing-gw"},
			}},
		},
		Status: v1alpha1.AccessApplicationStatus{
			ApplicationID:     "remote-id",
			Type:              v1alpha1.AccessApplicationTypeSelfHosted,
			OwnershipVerified: true,
			Domain:            "app.example",
			ZoneID:            "zone",
			Tags:              []string{"managed"},
			Destinations:      []v1alpha1.AccessApplicationDestinationStatus{{Type: v1alpha1.AccessApplicationDestinationPublic, URI: "app.example"}},
			DataPlanes:        []v1alpha1.AccessApplicationDataPlaneStatus{{Tunnel: "tunnel", Listener: "http", ProtectionDomain: "public", EnvoyPort: 18080}},
		},
	}
	// Tunnel exists with a missing GatewayRef so any leftover DataPlane would deadlock CR deletion on RevocationPublisherUnavailable.
	tunnel := &v1alpha1.CloudflareTunnel{
		ObjectMeta: metav1.ObjectMeta{Name: "tunnel", Namespace: "tenant"},
		Status: v1alpha1.CloudflareTunnelStatus{
			GatewayRef: &corev1.LocalObjectReference{Name: "missing-gw"},
			GatewayUID: "gone-gw-uid",
		},
	}
	account := &v1alpha1.CloudflareAccount{
		ObjectMeta: metav1.ObjectMeta{Name: "account", Generation: 1},
		Spec: v1alpha1.CloudflareAccountSpec{
			AccountID:   "0123456789abcdef0123456789abcdef",
			Credentials: v1alpha1.CloudflareAccountCredentials{APITokenSecretRef: v1alpha1.NamespacedSecretKeyReference{Name: "token", Namespace: "tenant", Key: "token"}},
			Grants: []v1alpha1.CloudflareAccountGrant{{
				NamespaceSelector: metav1.LabelSelector{}, Hostnames: []string{"*"}, Zones: []string{"*"}, Exposures: []v1alpha1.Exposure{v1alpha1.ExposurePublic},
			}},
		},
		Status: v1alpha1.CloudflareAccountStatus{
			Verified: v1alpha1.CloudflareAccountVerifiedStatus{Zones: []v1alpha1.CloudflareVerifiedZone{{ID: "zone", Name: "app.example"}}},
			Conditions: []metav1.Condition{
				{Type: v1alpha1.CloudflareAccountConditionAccepted, Status: metav1.ConditionTrue, ObservedGeneration: 1},
				{Type: v1alpha1.CloudflareAccountConditionCredentialsValid, Status: metav1.ConditionTrue, ObservedGeneration: 1},
			},
		},
	}
	kube := accessApplicationTestClientBuilder(scheme).WithStatusSubresource(&v1alpha1.AccessApplication{}).WithObjects(
		application, tunnel, account,
		&corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: "token", Namespace: "tenant"}, Data: map[string][]byte{"token": []byte("tok")}},
		&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "tenant"}},
		&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "kube-system", UID: "cluster-uid"}},
	).Build()
	r := &AccessApplicationReconciler{
		Client: kube, APIReader: kube, Scheme: scheme,
		NewCloudflareClient: func(string, string) (flarecloudflare.AccessAPI, error) { return remote, nil },
		Now:                 time.Now,
	}

	if _, err := r.reconcileInvalidation(ctx, application, rejectedCompilationLoss("Gateway target was not found", gatewayapi.AccessTargetLossGateway)); err != nil {
		t.Fatal(err)
	}
	var stored v1alpha1.AccessApplication
	if err := kube.Get(ctx, client.ObjectKeyFromObject(application), &stored); err != nil {
		t.Fatal(err)
	}
	if len(stored.Status.DataPlanes) != 0 || len(stored.Status.Destinations) != 0 {
		t.Fatalf("TargetLoss remote delete left stale DataPlanes=%#v Destinations=%#v", stored.Status.DataPlanes, stored.Status.Destinations)
	}
	if err := kube.Delete(ctx, &stored); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err := kube.Get(ctx, client.ObjectKeyFromObject(application), &stored); apierrors.IsNotFound(err) {
			break
		} else if err != nil {
			t.Fatal(err)
		}
		if _, err := r.Reconcile(ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(application)}); err != nil {
			t.Fatal(err)
		}
	}
	if err := kube.Get(ctx, client.ObjectKeyFromObject(application), &stored); !apierrors.IsNotFound(err) {
		t.Fatalf("subsequent CR deletion deadlocked: err=%v blocked=%#v", err, conditionByType(stored.Status.Conditions, accessApplicationConditionCleanupBlocked))
	}
}

func TestQA3D1_AccessStatusHostnamesIncludesPrivateDestinationsFallback(t *testing.T) {
	ctx := context.Background()
	scheme := runtime.NewScheme()
	for _, add := range []func(*runtime.Scheme) error{corev1.AddToScheme, v1alpha1.AddToScheme} {
		if err := add(scheme); err != nil {
			t.Fatal(err)
		}
	}
	application := &v1alpha1.AccessApplication{
		ObjectMeta: metav1.ObjectMeta{Name: "priv-app", Namespace: "tenant", UID: "app-uid"},
		Status: v1alpha1.AccessApplicationStatus{
			Destinations: []v1alpha1.AccessApplicationDestinationStatus{{
				Type: v1alpha1.AccessApplicationDestinationPrivate, Hostname: "Priv.Internal.Example.",
			}},
			DataPlanes: []v1alpha1.AccessApplicationDataPlaneStatus{{
				Tunnel: "tun", Listener: "priv", ProtectionDomain: "priv-dom", EnvoyPort: 443,
			}},
		},
	}
	// Tunnel exists with empty Hostnames (not populated yet).
	tunnel := &v1alpha1.CloudflareTunnel{ObjectMeta: metav1.ObjectMeta{Name: "tun", Namespace: "tenant"}}
	kube := fakeclient.NewClientBuilder().WithScheme(scheme).WithObjects(application, tunnel).Build()
	r := &AccessApplicationReconciler{Client: kube, Scheme: scheme}
	if err := r.latchRevocation(ctx, application); err != nil {
		t.Fatal(err)
	}
	var stored v1alpha1.AccessApplication
	if err := kube.Get(ctx, client.ObjectKeyFromObject(application), &stored); err != nil {
		t.Fatal(err)
	}
	latch, ok := gatewayapi.ParseAccessRevocationLatch(stored.Annotations[accessApplicationRevocationAnnotation])
	if !ok || len(latch.Claims) != 1 || latch.Claims[0].Hostname != "priv.internal.example" {
		t.Fatalf("latch claims = %#v (ok=%v), want 1 Private hostname claim fail-closed", latch.Claims, ok)
	}
}

func TestQA3E1_AUDHandoffsPresentScopedToActiveDataPlaneGateways(t *testing.T) {
	ctx := context.Background()
	scheme := runtime.NewScheme()
	for _, add := range []func(*runtime.Scheme) error{corev1.AddToScheme, gatewayv1.Install, v1alpha1.AddToScheme} {
		if err := add(scheme); err != nil {
			t.Fatal(err)
		}
	}
	group := gatewayv1.Group(v1alpha1.Group)
	gw1 := &gatewayv1.Gateway{
		ObjectMeta: metav1.ObjectMeta{Name: "gw1", Namespace: "tenant", UID: "gw1-uid"},
		Spec: gatewayv1.GatewaySpec{
			Infrastructure: &gatewayv1.GatewayInfrastructure{ParametersRef: &gatewayv1.LocalParametersReference{Group: group, Kind: "CloudflareTunnel", Name: "tun1"}},
		},
	}
	gw2 := &gatewayv1.Gateway{
		ObjectMeta: metav1.ObjectMeta{Name: "gw2", Namespace: "tenant", UID: "gw2-uid"},
		Spec: gatewayv1.GatewaySpec{
			Infrastructure: &gatewayv1.GatewayInfrastructure{ParametersRef: &gatewayv1.LocalParametersReference{Group: group, Kind: "CloudflareTunnel", Name: "tun2"}},
		},
	}
	application := &v1alpha1.AccessApplication{
		ObjectMeta: metav1.ObjectMeta{Name: "app", Namespace: "tenant", UID: "app-uid"},
		Status: v1alpha1.AccessApplicationStatus{
			ApplicationID: "remote-id",
			DataPlanes: []v1alpha1.AccessApplicationDataPlaneStatus{{
				Tunnel: "tun1", Listener: "public", ProtectionDomain: "pub-1", EnvoyPort: 18080,
			}},
		},
	}
	secret1 := boundAUDSecret(accessAUDSecretName(application, client.ObjectKeyFromObject(gw1)), application, gw1, "aud-1")
	kube := fakeclient.NewClientBuilder().WithScheme(scheme).WithObjects(gw1, gw2, application, &secret1).Build()
	r := &AccessApplicationReconciler{Client: kube, OperatorNamespace: dataplane.DefaultOperatorNamespace}

	// gw2 was just added to targetRefs before aud-app-gw2 exists: must NOT trip revocation across active gw1.
	present, err := r.audHandoffsPresent(ctx, application, []types.NamespacedName{client.ObjectKeyFromObject(gw1), client.ObjectKeyFromObject(gw2)})
	if err != nil {
		t.Fatal(err)
	}
	if !present {
		t.Fatalf("audHandoffsPresent returned false when newly added gw2 had no secret yet while active gw1 secret was intact")
	}

	// If active gw1 genuinely loses its secret, audHandoffsPresent MUST return false (fail closed).
	if err := kube.Delete(ctx, &secret1); err != nil {
		t.Fatal(err)
	}
	present, err = r.audHandoffsPresent(ctx, application, []types.NamespacedName{client.ObjectKeyFromObject(gw1), client.ObjectKeyFromObject(gw2)})
	if err != nil {
		t.Fatal(err)
	}
	if present {
		t.Fatalf("audHandoffsPresent returned true after active gw1 lost its AUD secret")
	}
}

func TestQA3F1_MalformedAccessRevocationAnnotationsRelatchAndCleanUpWithoutErrorLoops(t *testing.T) {
	ctx := context.Background()
	scheme := runtime.NewScheme()
	for _, add := range []func(*runtime.Scheme) error{corev1.AddToScheme, gatewayv1.Install, v1alpha1.AddToScheme} {
		if err := add(scheme); err != nil {
			t.Fatal(err)
		}
	}
	now := metav1.NewTime(time.Unix(100, 0).UTC())
	malformedValues := []string{"manual", "", "{}", "null"}

	for _, rawVal := range malformedValues {
		// 1) ParseAccessRevocationLatch rejects all malformed values.
		if _, ok := gatewayapi.ParseAccessRevocationLatch(rawVal); ok {
			t.Fatalf("ParseAccessRevocationLatch(%q) unexpectedly succeeded", rawVal)
		}

		// 2) Active / pre-delete path with valid DataPlanes re-latches fail-closed without error loop.
		appWithDP := &v1alpha1.AccessApplication{
			ObjectMeta: metav1.ObjectMeta{
				Name: "app-dp", Namespace: "tenant", UID: "app-dp-uid", Generation: 1,
				DeletionTimestamp: &now, Finalizers: []string{v1alpha1.AccessApplicationFinalizer},
				Annotations: map[string]string{accessApplicationRevocationAnnotation: rawVal},
			},
			Spec: v1alpha1.AccessApplicationSpec{AccountRef: corev1.LocalObjectReference{Name: "account"}},
			Status: v1alpha1.AccessApplicationStatus{
				ApplicationID: "remote-id",
				Destinations:  []v1alpha1.AccessApplicationDestinationStatus{{Type: v1alpha1.AccessApplicationDestinationPublic, URI: "app.example"}},
				DataPlanes:    []v1alpha1.AccessApplicationDataPlaneStatus{{Tunnel: "tun", Listener: "public", ProtectionDomain: "pub", EnvoyPort: 18080}},
			},
		}
		tunnel := &v1alpha1.CloudflareTunnel{ObjectMeta: metav1.ObjectMeta{Name: "tun", Namespace: "tenant"}}
		kube := accessApplicationTestClientBuilder(scheme).WithStatusSubresource(&v1alpha1.AccessApplication{}).WithObjects(appWithDP, tunnel).Build()
		r := &AccessApplicationReconciler{Client: kube, Scheme: scheme, Now: func() time.Time { return now.Time }}
		if _, err := r.reconcileDelete(ctx, appWithDP); err != nil {
			t.Fatalf("reconcileDelete(%q) with DataPlanes returned error (infinite loop risk): %v", rawVal, err)
		}
		var stored v1alpha1.AccessApplication
		if err := kube.Get(ctx, client.ObjectKeyFromObject(appWithDP), &stored); err != nil {
			t.Fatal(err)
		}
		latch, ok := gatewayapi.ParseAccessRevocationLatch(stored.Annotations[accessApplicationRevocationAnnotation])
		if !ok || len(latch.Claims) != 1 || latch.Claims[0].Hostname != "app.example" {
			t.Fatalf("reconcileDelete(%q) did not re-latch fail-closed: ann=%q latch=%#v", rawVal, stored.Annotations[accessApplicationRevocationAnnotation], latch)
		}

		// 3) Empty/unattached deleting app cleans up normally without error loop.
		emptyApp := &v1alpha1.AccessApplication{
			ObjectMeta: metav1.ObjectMeta{
				Name: "empty-app", Namespace: "tenant", UID: "empty-uid", Generation: 1,
				DeletionTimestamp: &now, Finalizers: []string{v1alpha1.AccessApplicationFinalizer},
				Annotations: map[string]string{accessApplicationRevocationAnnotation: rawVal},
			},
		}
		kubeEmpty := fakeclient.NewClientBuilder().WithScheme(scheme).WithStatusSubresource(&v1alpha1.AccessApplication{}).WithObjects(emptyApp).Build()
		rEmpty := &AccessApplicationReconciler{Client: kubeEmpty, Scheme: scheme, Now: func() time.Time { return now.Time }}
		// Pass 1 re-latches {"claims":[]}; Pass 2 acknowledges and removes finalizer (no error loop).
		for range 2 {
			if _, err := rEmpty.reconcileDelete(ctx, emptyApp); err != nil {
				t.Fatalf("reconcileDelete(%q) on empty app returned error: %v", rawVal, err)
			}
			var next v1alpha1.AccessApplication
			err := kubeEmpty.Get(ctx, client.ObjectKeyFromObject(emptyApp), &next)
			if apierrors.IsNotFound(err) {
				break
			}
			if err != nil {
				t.Fatal(err)
			}
			emptyApp = &next
		}
		var check v1alpha1.AccessApplication
		if err := kubeEmpty.Get(ctx, client.ObjectKeyFromObject(emptyApp), &check); !apierrors.IsNotFound(err) {
			t.Fatalf("empty app with annotation %q was not deleted cleanly: err=%v finalizers=%v", rawVal, err, check.Finalizers)
		}

		// 4) reconcileInvalidation with malformed annotation and DataPlanes re-latches without error.
		invalidApp := &v1alpha1.AccessApplication{
			ObjectMeta: metav1.ObjectMeta{
				Name: "inv-app", Namespace: "tenant", UID: "inv-uid", Generation: 1,
				Annotations: map[string]string{accessApplicationRevocationAnnotation: rawVal},
			},
			Status: v1alpha1.AccessApplicationStatus{
				ApplicationID: "remote-id",
				Destinations:  []v1alpha1.AccessApplicationDestinationStatus{{Type: v1alpha1.AccessApplicationDestinationPublic, URI: "inv.example"}},
				DataPlanes:    []v1alpha1.AccessApplicationDataPlaneStatus{{Tunnel: "tun", Listener: "public", ProtectionDomain: "pub", EnvoyPort: 18080}},
			},
		}
		kubeInv := fakeclient.NewClientBuilder().WithScheme(scheme).WithStatusSubresource(&v1alpha1.AccessApplication{}).WithObjects(invalidApp, tunnel).Build()
		rInv := &AccessApplicationReconciler{Client: kubeInv, Scheme: scheme, Now: func() time.Time { return now.Time }}
		if _, err := rInv.reconcileInvalidation(ctx, invalidApp, rejectedCompilation("Invalid", "bad config")); err != nil {
			t.Fatalf("reconcileInvalidation(%q) returned error: %v", rawVal, err)
		}
		var storedInv v1alpha1.AccessApplication
		if err := kubeInv.Get(ctx, client.ObjectKeyFromObject(invalidApp), &storedInv); err != nil {
			t.Fatal(err)
		}
		if latchInv, ok := gatewayapi.ParseAccessRevocationLatch(storedInv.Annotations[accessApplicationRevocationAnnotation]); !ok || len(latchInv.Claims) != 1 {
			t.Fatalf("reconcileInvalidation(%q) did not re-latch fail-closed: ann=%q", rawVal, storedInv.Annotations[accessApplicationRevocationAnnotation])
		}

		// 5) reconcileActive with malformed annotation and DataPlanes re-latches fail-closed without error.
		account := &v1alpha1.CloudflareAccount{
			ObjectMeta: metav1.ObjectMeta{Name: "account", Generation: 1},
			Spec: v1alpha1.CloudflareAccountSpec{
				AccountID:   "0123456789abcdef0123456789abcdef",
				Credentials: v1alpha1.CloudflareAccountCredentials{APITokenSecretRef: v1alpha1.NamespacedSecretKeyReference{Name: "token", Namespace: "tenant", Key: "token"}},
				Grants: []v1alpha1.CloudflareAccountGrant{{
					NamespaceSelector: metav1.LabelSelector{}, Hostnames: []string{"*"}, Zones: []string{"*"}, Exposures: []v1alpha1.Exposure{v1alpha1.ExposurePublic},
				}},
			},
			Status: v1alpha1.CloudflareAccountStatus{
				Verified: v1alpha1.CloudflareAccountVerifiedStatus{
					TeamName: "team", AuthDomain: "team.cloudflareaccess.com",
					Zones: []v1alpha1.CloudflareVerifiedZone{{ID: "zone", Name: "example"}},
				},
				Conditions: []metav1.Condition{
					{Type: v1alpha1.CloudflareAccountConditionAccepted, Status: metav1.ConditionTrue, ObservedGeneration: 1},
					{Type: v1alpha1.CloudflareAccountConditionCredentialsValid, Status: metav1.ConditionTrue, ObservedGeneration: 1},
				},
			},
		}
		activeApp := &v1alpha1.AccessApplication{
			ObjectMeta: metav1.ObjectMeta{
				Name: "active-app", Namespace: "tenant", UID: "active-uid", Generation: 1,
				Annotations: map[string]string{accessApplicationRevocationAnnotation: rawVal},
			},
			Spec: v1alpha1.AccessApplicationSpec{
				AccountRef:  corev1.LocalObjectReference{Name: "account"},
				Type:        v1alpha1.AccessApplicationTypeSelfHosted,
				SelfHosted:  &v1alpha1.AccessSelfHostedApplicationSpec{},
				Application: v1alpha1.AccessApplicationSettings{Name: "active-app", SessionDuration: "1h"},
				Policies:    []v1alpha1.AccessApplicationPolicyReference{{ExternalRef: &v1alpha1.AccessApplicationPolicyExternalReference{PolicyID: "allow"}}},
				Destinations: []v1alpha1.AccessApplicationDestinationSpec{{
					Type: v1alpha1.AccessApplicationDestinationPublic, Public: &v1alpha1.AccessPublicDestinationSpec{URI: "act.example"},
				}},
			},
			Status: v1alpha1.AccessApplicationStatus{
				ApplicationID: "remote-id",
				Destinations:  []v1alpha1.AccessApplicationDestinationStatus{{Type: v1alpha1.AccessApplicationDestinationPublic, URI: "act.example"}},
				DataPlanes:    []v1alpha1.AccessApplicationDataPlaneStatus{{Tunnel: "tun", Listener: "public", ProtectionDomain: "pub", EnvoyPort: 18080}},
			},
		}
		remoteActive := newFakeAccessApplicationCloudflare()
		kubeActive := fakeclient.NewClientBuilder().WithScheme(scheme).WithStatusSubresource(&v1alpha1.AccessApplication{}).WithObjects(
			activeApp, tunnel, account,
			&corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: "token", Namespace: "tenant"}, Data: map[string][]byte{"token": []byte("tok")}},
			&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "tenant"}},
			&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "kube-system", UID: "cluster-uid"}},
		).Build()
		rActive := &AccessApplicationReconciler{
			Client: kubeActive, APIReader: kubeActive, Scheme: scheme,
			NewCloudflareClient: func(string, string) (flarecloudflare.AccessAPI, error) { return remoteActive, nil },
			Now:                 func() time.Time { return now.Time },
		}
		if _, err := rActive.reconcileActive(ctx, activeApp); err != nil {
			t.Fatalf("reconcileActive(%q) returned error: %v", rawVal, err)
		}
		var storedActive v1alpha1.AccessApplication
		if err := kubeActive.Get(ctx, client.ObjectKeyFromObject(activeApp), &storedActive); err != nil {
			t.Fatal(err)
		}
		if latchActive, ok := gatewayapi.ParseAccessRevocationLatch(storedActive.Annotations[accessApplicationRevocationAnnotation]); !ok || len(latchActive.Claims) != 1 {
			t.Fatalf("reconcileActive(%q) did not re-latch fail-closed: ann=%q", rawVal, storedActive.Annotations[accessApplicationRevocationAnnotation])
		}
	}
}

func TestQA1C4_RemovedPrivateHTTPSTombstoneOmitsCleartextPort443AndPodIPOverlap(t *testing.T) {
	now := metav1.NewTime(time.Unix(100, 0).UTC())
	certPEM, keyPEM := pr1SelfSignedTLSCertBytes(t)

	// Case 1: Solo removed Private HTTPS listener on port 443 must NOT emit a
	// cleartext Envoy listener on port 443, while keeping NET_BIND_SERVICE and
	// warp-routing enabled (and excluding from public cloudflared ingress).
	soloTunnel := &v1alpha1.CloudflareTunnel{
		ObjectMeta: metav1.ObjectMeta{Name: "edge", Namespace: "tenant", UID: "tun-uid"},
		Status: v1alpha1.CloudflareTunnelStatus{
			Listeners: []v1alpha1.CloudflareTunnelListenerStatus{{
				Name:     "priv-https",
				Exposure: v1alpha1.ExposurePrivate,
				Binding:  v1alpha1.ListenerBindingLoopback,
				ProtectionDomains: []v1alpha1.CloudflareProtectionDomainStatus{{
					Name: "priv-access-tenant-app", EnvoyPort: 443, Protected: true,
				}},
			}},
			Hostnames: []v1alpha1.CloudflareTunnelHostnameStatus{{
				Hostname: "priv.internal.example", ProtectionDomain: "priv-access-tenant-app",
				AccessApplication: "tenant/app", Guard: v1alpha1.HostnameGuardForwarding, AppliedVersion: 1,
			}},
		},
	}
	soloApp := v1alpha1.AccessApplication{
		ObjectMeta: metav1.ObjectMeta{
			Name: "app", Namespace: "tenant", UID: "app-uid",
			DeletionTimestamp: &now,
			Annotations:       map[string]string{accessApplicationRevocationAnnotation: `{"claims":[{"tunnel":"edge","protectionDomain":"priv-access-tenant-app","hostname":"priv.internal.example","baselineVersion":1}]}`},
		},
		Status: v1alpha1.AccessApplicationStatus{
			Destinations: []v1alpha1.AccessApplicationDestinationStatus{{Type: v1alpha1.AccessApplicationDestinationPrivate, Hostname: "priv.internal.example"}},
			DataPlanes: []v1alpha1.AccessApplicationDataPlaneStatus{{
				Tunnel: "edge", Listener: "priv-https", ProtectionDomain: "priv-access-tenant-app", EnvoyPort: 443,
			}},
		},
	}
	soloGateway := &ir.Gateway{
		Key: types.NamespacedName{Namespace: "tenant", Name: "edge"},
		UID: "gw-uid",
		Cloudflare: &ir.Cloudflare{
			AccountID: "0123456789abcdef0123456789abcdef",
		},
	}
	retainAccessRevocationDomains(soloGateway, soloTunnel, []v1alpha1.AccessApplication{soloApp})
	soloSnapshot, err := translator.Build(soloGateway, nil)
	if err != nil {
		t.Fatalf("translator.Build(solo) failed: %v", err)
	}
	if listeners := soloSnapshot.GetResources(resourcev3.ListenerType); len(listeners) != 0 {
		t.Fatalf("removed Private tombstone without TLS emitted cleartext Envoy listener(s): %v", listeners)
	}
	params, _, err := cloudflaredconfig.Compile(soloGateway)
	if err != nil {
		t.Fatalf("cloudflared.Compile(solo) failed: %v", err)
	}
	rawCfg, err := json.Marshal(params)
	if err != nil {
		t.Fatal(err)
	}
	var decoded struct {
		Config struct {
			Ingress []struct {
				Hostname string `json:"hostname"`
				Service  string `json:"service"`
			} `json:"ingress"`
			WARPRouting struct {
				Enabled bool `json:"enabled"`
			} `json:"warp-routing"`
		} `json:"config"`
	}
	if err := json.Unmarshal(rawCfg, &decoded); err != nil {
		t.Fatal(err)
	}
	if !decoded.Config.WARPRouting.Enabled {
		t.Fatalf("expected warp-routing.enabled=true for solo Private tombstone")
	}
	if len(decoded.Config.Ingress) != 1 || decoded.Config.Ingress[0].Hostname != "" {
		t.Fatalf("removed Private tombstone leaked into public ingress: %+v", decoded.Config.Ingress)
	}
	deployment := dataplane.BuildDeployment(soloGateway, nil, "boot", "hash")
	var soloCaps []corev1.Capability
	for _, c := range deployment.Spec.Template.Spec.InitContainers {
		if c.Name == "envoy" && c.SecurityContext != nil && c.SecurityContext.Capabilities != nil {
			soloCaps = c.SecurityContext.Capabilities.Add
		}
	}
	if !slices.Contains(soloCaps, corev1.Capability("NET_BIND_SERVICE")) {
		t.Fatalf("envoy container missing NET_BIND_SERVICE for port-443 Private tombstone: %v", soloCaps)
	}

	// Case 2: Sibling live PodIP 0.0.0.0:443 listener + removed Loopback port-443
	// tombstones (Private and Public) must NOT emit overlapping 127.0.0.1:443 bind.
	overlapTunnel := &v1alpha1.CloudflareTunnel{
		ObjectMeta: metav1.ObjectMeta{Name: "edge", Namespace: "tenant", UID: "tun-uid"},
		Status: v1alpha1.CloudflareTunnelStatus{
			Listeners: []v1alpha1.CloudflareTunnelListenerStatus{
				{
					Name: "gone-priv-loopback", Exposure: v1alpha1.ExposurePrivate, Binding: v1alpha1.ListenerBindingLoopback,
					ProtectionDomains: []v1alpha1.CloudflareProtectionDomainStatus{{Name: "gone-priv", EnvoyPort: 443, Protected: true}},
				},
				{
					Name: "gone-pub-loopback", Exposure: v1alpha1.ExposurePublic, Binding: v1alpha1.ListenerBindingLoopback,
					ProtectionDomains: []v1alpha1.CloudflareProtectionDomainStatus{{Name: "gone-pub", EnvoyPort: 443, Protected: true}},
				},
			},
			Hostnames: []v1alpha1.CloudflareTunnelHostnameStatus{
				{Hostname: "gone-priv.internal.example", ProtectionDomain: "gone-priv", AccessApplication: "tenant/gone-priv-app", Guard: v1alpha1.HostnameGuardForwarding, AppliedVersion: 1},
				{Hostname: "gone-pub.example.com", ProtectionDomain: "gone-pub", AccessApplication: "tenant/gone-pub-app", Guard: v1alpha1.HostnameGuardForwarding, AppliedVersion: 1},
			},
		},
	}
	gonePrivApp := v1alpha1.AccessApplication{
		ObjectMeta: metav1.ObjectMeta{
			Name: "gone-priv-app", Namespace: "tenant", UID: "gp-uid", DeletionTimestamp: &now,
			Annotations: map[string]string{accessApplicationRevocationAnnotation: `{"claims":[{"tunnel":"edge","protectionDomain":"gone-priv","hostname":"gone-priv.internal.example","baselineVersion":1}]}`},
		},
		Status: v1alpha1.AccessApplicationStatus{
			Destinations: []v1alpha1.AccessApplicationDestinationStatus{{Type: v1alpha1.AccessApplicationDestinationPrivate, Hostname: "gone-priv.internal.example"}},
			DataPlanes:   []v1alpha1.AccessApplicationDataPlaneStatus{{Tunnel: "edge", Listener: "gone-priv-loopback", ProtectionDomain: "gone-priv", EnvoyPort: 443}},
		},
	}
	gonePubApp := v1alpha1.AccessApplication{
		ObjectMeta: metav1.ObjectMeta{
			Name: "gone-pub-app", Namespace: "tenant", UID: "gpub-uid", DeletionTimestamp: &now,
			Annotations: map[string]string{accessApplicationRevocationAnnotation: `{"claims":[{"tunnel":"edge","protectionDomain":"gone-pub","hostname":"gone-pub.example.com","baselineVersion":1}]}`},
		},
		Status: v1alpha1.AccessApplicationStatus{
			Destinations: []v1alpha1.AccessApplicationDestinationStatus{{Type: v1alpha1.AccessApplicationDestinationPublic, URI: "gone-pub.example.com"}},
			DataPlanes:   []v1alpha1.AccessApplicationDataPlaneStatus{{Tunnel: "edge", Listener: "gone-pub-loopback", ProtectionDomain: "gone-pub", EnvoyPort: 443}},
		},
	}
	overlapGateway := &ir.Gateway{
		Key: types.NamespacedName{Namespace: "tenant", Name: "edge"},
		UID: "gw-uid",
		Cloudflare: &ir.Cloudflare{
			AccountID: "0123456789abcdef0123456789abcdef",
		},
		Listeners: []ir.Listener{{
			Name: "live-podip", Hostname: "live.internal.example", Port: 443, EnvoyPort: 443,
			Protocol: string(gatewayv1.HTTPSProtocolType), Exposure: ir.ExposurePrivate, Binding: ir.ListenerBindingPodIP,
			TLS: &ir.TLSRef{Secret: "live-cert"},
		}},
		Secrets: []ir.TLSSecret{{Name: "live-cert", Certificate: certPEM, PrivateKey: keyPEM}},
		Domains: []ir.ProtectionDomain{{
			Name: "live-dom", ListenerName: "live-podip", EnvoyPort: 443,
			VirtualHosts: []ir.VirtualHost{{Name: "live", Hostname: "live.internal.example"}},
		}},
	}
	retainAccessRevocationDomains(overlapGateway, overlapTunnel, []v1alpha1.AccessApplication{gonePrivApp, gonePubApp})
	overlapSnapshot, err := translator.Build(overlapGateway, nil)
	if err != nil {
		t.Fatalf("translator.Build(overlap) failed: %v", err)
	}
	overlapListeners := overlapSnapshot.GetResources(resourcev3.ListenerType)
	if _, exists := overlapListeners["127.0.0.1-443"]; exists {
		t.Fatalf("tombstone emitted overlapping 127.0.0.1-443 Envoy listener alongside live 0.0.0.0-443: %v", overlapListeners)
	}
	if _, exists := overlapListeners["0.0.0.0-443"]; !exists || len(overlapListeners) != 1 {
		t.Fatalf("expected only live 0.0.0.0-443 listener, got: %v", overlapListeners)
	}
}

func pr1SelfSignedTLSCertBytes(t *testing.T) ([]byte, []byte) {
	t.Helper()
	return []byte("cert-placeholder"), []byte("key-placeholder")
}
