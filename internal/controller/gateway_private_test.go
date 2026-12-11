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
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	fakeclient "sigs.k8s.io/controller-runtime/pkg/client/fake"

	v1alpha1 "github.com/isac322/flareway/api/v1alpha1"
	"github.com/isac322/flareway/internal/ir"
)

func TestBlockPrivateDomainsPreservesPublicForwarding(t *testing.T) {
	gateway := &ir.Gateway{
		Listeners: []ir.Listener{
			{Name: "public", Exposure: ir.ExposurePublic},
			{Name: "private", Exposure: ir.ExposurePrivate},
		},
		Domains: []ir.ProtectionDomain{
			{Name: "public", ListenerName: "public", Guard: ir.GuardForwarding, Access: &ir.AccessGuard{AUDs: []string{"public"}}},
			{Name: "private", ListenerName: "private", Guard: ir.GuardForwarding, Access: &ir.AccessGuard{AUDs: []string{"private"}}},
		},
	}
	blockPrivateDomains(gateway)
	if gateway.Domains[0].Guard != ir.GuardForwarding || gateway.Domains[0].Access == nil {
		t.Fatalf("public domain changed: %#v", gateway.Domains[0])
	}
	if gateway.Domains[1].Guard != ir.GuardBlocked || gateway.Domains[1].Access != nil {
		t.Fatalf("private domain did not fail closed: %#v", gateway.Domains[1])
	}
}

func TestPrivateOriginJWTRequiresExplicitTLSDecryptionContract(t *testing.T) {
	// Cleartext HTTP private listeners do not require Gateway TLS decryption per
	// Cloudflare self-hosted private app docs.
	cleartextGateway := &ir.Gateway{
		Listeners: []ir.Listener{{Name: "private", Exposure: ir.ExposurePrivate}},
		Domains:   []ir.ProtectionDomain{{ListenerName: "private", AccessApplication: "tenant/access"}},
	}
	application := v1alpha1.AccessApplication{
		ObjectMeta: metav1.ObjectMeta{Name: "access", Namespace: "tenant"},
		Spec:       v1alpha1.AccessApplicationSpec{OriginJWT: v1alpha1.AccessOriginJWTSpec{Mode: v1alpha1.AccessOriginJWTModeRequired}},
	}
	if got := privateOriginJWTWithoutTLSContract(cleartextGateway, []v1alpha1.AccessApplication{application}); got != "" {
		t.Fatalf("cleartext private listener unexpectedly blocked: %q", got)
	}

	tlsGateway := &ir.Gateway{
		Listeners: []ir.Listener{{Name: "private", Exposure: ir.ExposurePrivate, TLS: &ir.TLSRef{Secret: "tls"}}},
		Domains:   []ir.ProtectionDomain{{ListenerName: "private", AccessApplication: "tenant/access"}},
	}
	if got := privateOriginJWTWithoutTLSContract(tlsGateway, []v1alpha1.AccessApplication{application}); got != "tenant/access" {
		t.Fatalf("missing contract result on TLS listener = %q", got)
	}
	application.Spec.OriginJWT.AssumeGatewayTLSDecryption = true
	if got := privateOriginJWTWithoutTLSContract(tlsGateway, []v1alpha1.AccessApplication{application}); got != "" {
		t.Fatalf("explicit contract remained blocked: %q", got)
	}
}

func TestPrivateListenerVirtualNetworkMustBeReadyAndSameAccount(t *testing.T) {
	tunnel := &v1alpha1.CloudflareTunnel{
		ObjectMeta: metav1.ObjectMeta{Name: "tunnel", Namespace: "tenant"},
		Spec: v1alpha1.CloudflareTunnelSpec{
			AccountRef: corev1.LocalObjectReference{Name: "account"},
			Listeners: []v1alpha1.CloudflareTunnelListener{{
				Name: "private", Exposure: v1alpha1.ExposurePrivate,
				VirtualNetworkRef: &corev1.LocalObjectReference{Name: "prod"},
			}},
		},
	}
	account := &v1alpha1.CloudflareAccount{ObjectMeta: metav1.ObjectMeta{Name: "account"}}
	vnet := v1alpha1.VirtualNetwork{
		ObjectMeta: metav1.ObjectMeta{
			Name:       "prod",
			Namespace:  "tenant",
			Generation: 2,
			Finalizers: []string{v1alpha1.VirtualNetworkFinalizer},
		},
		Spec: v1alpha1.VirtualNetworkSpec{AccountRef: corev1.LocalObjectReference{Name: "account"}},
		Status: v1alpha1.VirtualNetworkStatus{
			VirtualNetworkID:   "vnet-prod",
			ObservedGeneration: 2,
			Conditions:         []metav1.Condition{{Type: v1alpha1.PrivateNetworkConditionAccepted, Status: metav1.ConditionTrue, ObservedGeneration: 2}},
		},
	}
	if !privateListenerHasReadyVNet("private", tunnel, account, []v1alpha1.VirtualNetwork{vnet}) {
		t.Fatal("ready same-account VirtualNetwork was rejected")
	}
	vnet.Spec.AccountRef.Name = "other"
	if privateListenerHasReadyVNet("private", tunnel, account, []v1alpha1.VirtualNetwork{vnet}) {
		t.Fatal("different-account VirtualNetwork was accepted")
	}
	vnet.Spec.AccountRef.Name = "account"

	terminating := vnet.DeepCopy()
	terminating.DeletionTimestamp = &metav1.Time{Time: time.Now()}
	if privateListenerHasReadyVNet("private", tunnel, account, []v1alpha1.VirtualNetwork{*terminating}) {
		t.Fatal("terminating VirtualNetwork was accepted")
	}

	tombstoned := vnet.DeepCopy()
	tombstoned.Status.DeletedAt = &metav1.Time{Time: time.Now()}
	if privateListenerHasReadyVNet("private", tunnel, account, []v1alpha1.VirtualNetwork{*tombstoned}) {
		t.Fatal("remotely deleted VirtualNetwork was accepted")
	}

	staleStatus := vnet.DeepCopy()
	staleStatus.Status.ObservedGeneration = 1
	if privateListenerHasReadyVNet("private", tunnel, account, []v1alpha1.VirtualNetwork{*staleStatus}) {
		t.Fatal("VirtualNetwork with stale status.observedGeneration was accepted")
	}

	staleCondition := vnet.DeepCopy()
	staleCondition.Status.Conditions[0].ObservedGeneration = 1
	if privateListenerHasReadyVNet("private", tunnel, account, []v1alpha1.VirtualNetwork{*staleCondition}) {
		t.Fatal("VirtualNetwork accepted for a stale generation was accepted")
	}
}

func TestPrivateRouteTargetsOnlyCloudflareTunnels(t *testing.T) {
	tunnel := &v1alpha1.CloudflareTunnel{ObjectMeta: metav1.ObjectMeta{Name: "tunnel", Namespace: "tenant"}}
	for name, testCase := range map[string]struct {
		ref  v1alpha1.TunnelReference
		want bool
	}{
		"default kind": {
			ref:  v1alpha1.TunnelReference{Name: "tunnel"},
			want: true,
		},
		"CloudflareTunnel": {
			ref:  v1alpha1.TunnelReference{Kind: v1alpha1.TunnelReferenceKindCloudflareTunnel, Name: "tunnel"},
			want: true,
		},
		"WARPConnector": {
			ref: v1alpha1.TunnelReference{Kind: v1alpha1.TunnelReferenceKindWARPConnector, Name: "tunnel"},
		},
	} {
		t.Run(name, func(t *testing.T) {
			if got := privateRouteTargetsTunnel(testCase.ref, "tenant", tunnel); got != testCase.want {
				t.Fatalf("privateRouteTargetsTunnel() = %v, want %v", got, testCase.want)
			}
		})
	}
}

func TestGatewayRouteWatchIgnoresWARPConnectorReferences(t *testing.T) {
	route := &v1alpha1.NetworkRoute{
		ObjectMeta: metav1.ObjectMeta{Name: "route", Namespace: "tenant"},
		Spec: v1alpha1.NetworkRouteSpec{TunnelRef: v1alpha1.TunnelReference{
			Kind: v1alpha1.TunnelReferenceKindWARPConnector,
			Name: "connector",
		}},
	}
	if requests := (&GatewayReconciler{}).mapPrivateRouteToGateways(context.Background(), route); len(requests) != 0 {
		t.Fatalf("WARPConnector route enqueued Gateway reconciles: %#v", requests)
	}
}

func TestDeviceSettingsDefaultRecordsObservedCacheAndPreservesLKGOnPendingEdit(t *testing.T) {
	ctx := context.Background()
	scheme := runtime.NewScheme()
	if err := corev1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	if err := v1alpha1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	trueVal := true
	ns := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "tenant", Labels: map[string]string{"tenant": "true"}}}
	account := &v1alpha1.CloudflareAccount{
		ObjectMeta: metav1.ObjectMeta{Name: "acct", Generation: 1},
		Spec: v1alpha1.CloudflareAccountSpec{
			AccountID: "acct-1",
			Grants: []v1alpha1.CloudflareAccountGrant{{
				NamespaceSelector: metav1.LabelSelector{MatchLabels: map[string]string{"tenant": "true"}},
				PlatformObjects:   v1alpha1.GrantPermissionAllowed,
			}},
		},
		Status: v1alpha1.CloudflareAccountStatus{
			Verified: v1alpha1.CloudflareAccountVerifiedStatus{AccountID: "acct-1"},
			Conditions: []metav1.Condition{
				{Type: v1alpha1.CloudflareAccountConditionAccepted, Status: metav1.ConditionTrue, ObservedGeneration: 1},
				{Type: v1alpha1.CloudflareAccountConditionCredentialsValid, Status: metav1.ConditionTrue, ObservedGeneration: 1},
			},
		},
	}
	tunnel := &v1alpha1.CloudflareTunnel{
		ObjectMeta: metav1.ObjectMeta{Name: "edge", Namespace: "tenant"},
		Spec:       v1alpha1.CloudflareTunnelSpec{AccountRef: corev1.LocalObjectReference{Name: "acct"}},
		Status:     v1alpha1.CloudflareTunnelStatus{AccountID: "acct-1", OwnershipVerified: true},
	}
	ds := &v1alpha1.DeviceSettings{
		ObjectMeta: metav1.ObjectMeta{Name: "default", Namespace: "tenant", Generation: 1},
		Spec: v1alpha1.DeviceSettingsSpec{
			AccountRef:       corev1.LocalObjectReference{Name: "acct"},
			ManagementPolicy: v1alpha1.ManagementPolicyManaged,
		},
		Status: v1alpha1.DeviceSettingsStatus{
			ObservedGeneration: 1,
			AppliedGeneration:  1,
			AppliedAccountID:   "acct-1",
			Observed:           v1alpha1.DeviceSettingsValues{GatewayProxyEnabled: &trueVal, GatewayUDPProxyEnabled: &trueVal},
			Conditions:         []metav1.Condition{{Type: v1alpha1.DeviceSettingsConditionAccepted, Status: metav1.ConditionTrue, ObservedGeneration: 1}},
		},
	}

	kube := fakeclient.NewClientBuilder().WithScheme(scheme).WithObjects(ns, account, tunnel, ds).Build()
	r := &GatewayReconciler{Client: kube}
	observed, msg, fallback, fromCache, err := r.privateDeviceSettingsForTunnel(ctx, account, tunnel)
	if err != nil || msg != "" || fallback || fromCache || !observed.GatewayProxyEnabled || !observed.GatewayUDPProxyEnabled {
		t.Fatalf("unexpected DeviceSettings/default read: obs=%+v msg=%q fallback=%v cache=%v err=%v", observed, msg, fallback, fromCache, err)
	}
	// Reading a CR must not seed the CR-less API fallback cache (so deleting DeviceSettings/default fails closed).
	if _, ok := r.cachedObservedDeviceSettings(account.Name, account.Spec.AccountID); ok {
		t.Fatalf("did not expect DeviceSettings/default CR read to populate CR-less outage cache")
	}

	// Converged gen-1 transient error on DeviceSettings/default preserves gen-1 LKG instead of blocking.
	ds.Status.Conditions[0] = metav1.Condition{Type: v1alpha1.DeviceSettingsConditionAccepted, Status: metav1.ConditionFalse, Reason: "CloudflareError", ObservedGeneration: 1}
	if err := kube.Update(ctx, ds); err != nil {
		t.Fatal(err)
	}
	observed, msg, _, _, err = r.privateDeviceSettingsForTunnel(ctx, account, tunnel)
	if err != nil || msg != "" || !observed.GatewayProxyEnabled || !observed.GatewayUDPProxyEnabled {
		t.Fatalf("expected LKG preserved during converged gen-1 CloudflareError on DeviceSettings/default: obs=%+v msg=%q err=%v", observed, msg, err)
	}

	// Simulate account outage alongside unapplied gen-2 edit (AppliedGeneration=1 != Generation=2): must fail closed.
	account.Status.Conditions[1] = metav1.Condition{Type: v1alpha1.CloudflareAccountConditionCredentialsValid, Status: metav1.ConditionFalse, Reason: "CloudflareError", ObservedGeneration: 1}
	ds.Generation = 2
	ds.Status.ObservedGeneration = 2
	ds.Status.Conditions[0] = metav1.Condition{Type: v1alpha1.DeviceSettingsConditionAccepted, Status: metav1.ConditionFalse, Reason: "Pending", ObservedGeneration: 2}
	if err := kube.Update(ctx, ds); err != nil {
		t.Fatal(err)
	}
	_, msg, _, _, err = r.privateDeviceSettingsForTunnel(ctx, account, tunnel)
	if err != nil || msg == "" {
		t.Fatalf("expected unapplied gen-2 Pending DeviceSettings/default during outage to fail closed, got msg=%q err=%v", msg, err)
	}

	// Deleted DeviceSettings/default during account outage must also fail closed.
	if err := kube.Delete(ctx, ds); err != nil {
		t.Fatal(err)
	}
	_, msg, _, _, err = r.privateDeviceSettingsForTunnel(ctx, account, tunnel)
	if err != nil || msg == "" {
		t.Fatalf("expected deleted DeviceSettings/default during outage to fail closed, got msg=%q err=%v", msg, err)
	}
}

func TestPrivateOriginJWTRejectsNonStandardPortsUnlessDisabled(t *testing.T) {
	gw := &ir.Gateway{
		Listeners: []ir.Listener{
			{Name: "priv-http-bad", Exposure: ir.ExposurePrivate, Protocol: "HTTP", Port: 8080},
			{Name: "priv-https-bad", Exposure: ir.ExposurePrivate, Protocol: "HTTPS", Port: 8443, TLS: &ir.TLSRef{Secret: "tls"}},
			{Name: "priv-http-ok", Exposure: ir.ExposurePrivate, Protocol: "HTTP", Port: 80},
			{Name: "priv-https-ok", Exposure: ir.ExposurePrivate, Protocol: "HTTPS", Port: 443, TLS: &ir.TLSRef{Secret: "tls"}},
		},
		Domains: []ir.ProtectionDomain{
			{ListenerName: "priv-http-bad", AccessApplication: "tenant/req"},
			{ListenerName: "priv-https-bad", AccessApplication: "tenant/req"},
			{ListenerName: "priv-http-ok", AccessApplication: "tenant/req"},
			{ListenerName: "priv-https-ok", AccessApplication: "tenant/req"},
		},
	}
	apps := []v1alpha1.AccessApplication{{
		ObjectMeta: metav1.ObjectMeta{Name: "req", Namespace: "tenant"},
		Spec:       v1alpha1.AccessApplicationSpec{OriginJWT: v1alpha1.AccessOriginJWTSpec{Mode: v1alpha1.AccessOriginJWTModeRequired, AssumeGatewayTLSDecryption: true}},
	}}
	violations := privateOriginJWTNonStandardPortDomains(gw, apps, "")
	if len(violations) != 2 || violations[0] != "tenant/req" || violations[1] != "tenant/req" {
		t.Fatalf("privateOriginJWTNonStandardPortDomains = %#v, want indices 0 and 1 flagged", violations)
	}
	apps[0].Spec.OriginJWT.Mode = v1alpha1.AccessOriginJWTModeDisabled
	if got := privateOriginJWTNonStandardPortDomains(gw, apps, ""); len(got) != 0 {
		t.Fatalf("Disabled originJWT still flagged non-standard ports: %#v", got)
	}
}
