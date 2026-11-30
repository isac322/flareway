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
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"testing"
	"time"

	appsv1 "k8s.io/api/apps/v1"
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
	"github.com/isac322/flareway/internal/dataplane"
	"github.com/isac322/flareway/internal/freshness"
	"github.com/isac322/flareway/internal/ir"
)

func TestQA4A1_PartialDrainMultiTunnelAndWorker(t *testing.T) {
	ctx := context.Background()
	scheme := runtime.NewScheme()
	for _, add := range []func(*runtime.Scheme) error{clientgoscheme.AddToScheme, gatewayv1.Install, v1alpha1.AddToScheme} {
		if err := add(scheme); err != nil {
			t.Fatal(err)
		}
	}

	privateAccount := func() *v1alpha1.CloudflareAccount {
		return &v1alpha1.CloudflareAccount{
			ObjectMeta: metav1.ObjectMeta{Name: "account", Generation: 1},
			Spec: v1alpha1.CloudflareAccountSpec{
				AccountID:   "0123456789abcdef0123456789abcdef",
				Credentials: v1alpha1.CloudflareAccountCredentials{APITokenSecretRef: v1alpha1.NamespacedSecretKeyReference{Name: "token", Namespace: "tenant", Key: "token"}},
				Grants: []v1alpha1.CloudflareAccountGrant{{
					NamespaceSelector: metav1.LabelSelector{},
					Hostnames:         []string{"*"},
					Zones:             []string{"*"},
					Exposures:         []v1alpha1.Exposure{v1alpha1.ExposurePublic, v1alpha1.ExposurePrivate},
					PlatformObjects:   v1alpha1.GrantPermissionAllowed,
					PrivateRoutes:     &v1alpha1.CloudflarePrivateRouteGrant{NetworkRouteSelector: &metav1.LabelSelector{}},
				}},
			},
			Status: v1alpha1.CloudflareAccountStatus{
				Verified: v1alpha1.CloudflareAccountVerifiedStatus{Zones: []v1alpha1.CloudflareVerifiedZone{{ID: "zone", Name: "example.com"}}},
				Conditions: []metav1.Condition{
					{Type: v1alpha1.CloudflareAccountConditionAccepted, Status: metav1.ConditionTrue, ObservedGeneration: 1},
					{Type: v1alpha1.CloudflareAccountConditionCredentialsValid, Status: metav1.ConditionTrue, ObservedGeneration: 1},
				},
			},
		}
	}

	readyNetworkRoute := func(name, tunnelName, cidr string) *v1alpha1.NetworkRoute {
		return &v1alpha1.NetworkRoute{
			ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: "tenant", Generation: 1},
			Spec: v1alpha1.NetworkRouteSpec{
				AccountRef:        corev1.LocalObjectReference{Name: "account"},
				Network:           cidr,
				TunnelRef:         v1alpha1.TunnelReference{Kind: v1alpha1.TunnelReferenceKindCloudflareTunnel, Name: tunnelName},
				AllowedNamespaces: v1alpha1.AllowedNamespaces{From: v1alpha1.AllowedNamespaceFromSame},
			},
			Status: v1alpha1.NetworkRouteStatus{
				RouteID:            "route-" + name,
				OwnershipVerified:  true,
				ObservedGeneration: 1,
				Applied: v1alpha1.NetworkRouteAppliedStatus{
					Network:            cidr,
					TunnelID:           "cf-" + tunnelName,
					VirtualNetworkID:   "vnet-1",
					ObservedGeneration: 1,
				},
				Conditions: []metav1.Condition{{
					Type: v1alpha1.PrivateNetworkConditionAccepted, Status: metav1.ConditionTrue, ObservedGeneration: 1,
				}},
			},
		}
	}

	newTunnel := func(name string) *v1alpha1.CloudflareTunnel {
		return &v1alpha1.CloudflareTunnel{
			ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: "tenant", UID: types.UID("uid-" + name)},
			Spec:       v1alpha1.CloudflareTunnelSpec{AccountRef: corev1.LocalObjectReference{Name: "account"}},
			Status:     v1alpha1.CloudflareTunnelStatus{TunnelID: "cf-" + name, OwnershipVerified: true},
		}
	}

	t.Run("multi-tunnel private destinations drains removed tunnel and unblocks WaitingForAccessCleanup while preserving active tunnel and remote app", func(t *testing.T) {
		remote := newFakeAccessApplicationCloudflare()
		ownerTag := accessDigestTag(accessOwnerTagPrefix, flarecloudflare.OwnerTag("cluster-uid", "tenant", "multi-priv", "app-uid"))
		remote.Put(flarecloudflare.AccessApplication{
			ID: "remote-id", Name: "tenant/multi-priv", Type: flarecloudflare.AccessApplicationTypeSelfHosted,
			Tags: []string{accessManagedTag, ownerTag},
		})
		app := &v1alpha1.AccessApplication{
			ObjectMeta: metav1.ObjectMeta{
				Name: "multi-priv", Namespace: "tenant", UID: "app-uid", Generation: 1,
				Finalizers: []string{v1alpha1.AccessApplicationFinalizer},
			},
			Spec: v1alpha1.AccessApplicationSpec{
				AccountRef:       corev1.LocalObjectReference{Name: "account"},
				Type:             v1alpha1.AccessApplicationTypeSelfHosted,
				SelfHosted:       &v1alpha1.AccessSelfHostedApplicationSpec{},
				ManagementPolicy: v1alpha1.ManagementPolicyManaged,
				DeletionPolicy:   v1alpha1.DeletionPolicyDelete,
				Application:      v1alpha1.AccessApplicationSettings{Name: "multi-priv", SessionDuration: "1h"},
				Policies:         []v1alpha1.AccessApplicationPolicyReference{{ExternalRef: &v1alpha1.AccessApplicationPolicyExternalReference{PolicyID: "policy-allow"}}},
				Destinations: []v1alpha1.AccessApplicationDestinationSpec{
					{
						Type: v1alpha1.AccessApplicationDestinationPrivate,
						Private: &v1alpha1.AccessPrivateDestinationSpec{
							NetworkRouteRef: &corev1.LocalObjectReference{Name: "nr-1"},
							PortRange:       "5432",
						},
					},
					{
						Type: v1alpha1.AccessApplicationDestinationPrivate,
						Private: &v1alpha1.AccessPrivateDestinationSpec{
							NetworkRouteRef: &corev1.LocalObjectReference{Name: "nr-2"},
							PortRange:       "6379",
						},
					},
				},
			},
			Status: v1alpha1.AccessApplicationStatus{
				ApplicationID:     "remote-id",
				OwnershipVerified: true,
			},
		}
		ledger := &corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{
				Namespace: dataplane.DefaultOperatorNamespace,
				Name:      privateTunnelLedgerSecretName(app.UID),
				Labels:    map[string]string{accessApplicationPrivateTunnelsLabel: app.Namespace + "--" + app.Name},
			},
			Data: map[string][]byte{accessApplicationPrivateTunnelsKey: []byte(`["tenant/tun-1","tenant/tun-2"]`)},
		}
		tun1 := newTunnel("tun-1")
		tun2 := newTunnel("tun-2")
		nr2 := readyNetworkRoute("nr-2", "tun-2", "10.20.0.0/16")
		// nr-1 has been deleted while nr-2 stays active.
		kube := accessApplicationTestClientBuilder(scheme).
			WithStatusSubresource(app, tun1, tun2, nr2).
			WithObjects(
				app, ledger, tun1, tun2, nr2, privateAccount(),
				&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "tenant"}},
				&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "kube-system", UID: "cluster-uid"}},
				&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: dataplane.DefaultOperatorNamespace}},
				&corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: "token", Namespace: "tenant"}, Data: map[string][]byte{"token": []byte("tok")}},
			).Build()

		r := &AccessApplicationReconciler{
			Client: kube, APIReader: kube, Scheme: scheme, OperatorNamespace: dataplane.DefaultOperatorNamespace,
			NewCloudflareClient: func(string, string) (flarecloudflare.AccessAPI, error) { return remote, nil },
			Now:                 time.Now,
		}
		for range 3 {
			if _, err := r.Reconcile(ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(app)}); err != nil {
				t.Fatalf("Reconcile: %v", err)
			}
		}

		var storedApp v1alpha1.AccessApplication
		if err := kube.Get(ctx, client.ObjectKeyFromObject(app), &storedApp); err != nil {
			t.Fatal(err)
		}
		if storedApp.Status.ApplicationID != "remote-id" {
			t.Fatalf("ApplicationID = %q, want remote-id preserved", storedApp.Status.ApplicationID)
		}
		if !remote.Has("remote-id") {
			t.Fatal("remote Access application was deleted despite active tun-2 destination")
		}

		var storedLedger corev1.Secret
		if err := kube.Get(ctx, client.ObjectKeyFromObject(ledger), &storedLedger); err != nil {
			t.Fatalf("expected private-tunnels ledger to remain for active tun-2: %v", err)
		}
		keys, err := parsePrivateTunnelKeys(storedLedger.Data[accessApplicationPrivateTunnelsKey])
		if err != nil {
			t.Fatal(err)
		}
		if len(keys) != 1 || keys[0] != "tenant/tun-2" {
			t.Fatalf("private-tunnels ledger = %v, want [tenant/tun-2] only (tun-1 drained)", keys)
		}

		tunReconciler := &CloudflareTunnelReconciler{Client: kube, APIReader: kube, Scheme: scheme, OperatorNamespace: dataplane.DefaultOperatorNamespace}
		pending1, err := tunReconciler.pendingAccessApplications(ctx, tun1)
		if err != nil {
			t.Fatal(err)
		}
		if len(pending1) != 0 {
			t.Fatalf("tun-1 pendingAccessApplications = %v, want empty so tun-1 is not stuck on WaitingForAccessCleanup", pending1)
		}
		pending2, err := tunReconciler.pendingAccessApplications(ctx, tun2)
		if err != nil {
			t.Fatal(err)
		}
		if len(pending2) != 1 || pending2[0] != "tenant/multi-priv" {
			t.Fatalf("tun-2 pendingAccessApplications = %v, want [tenant/multi-priv] preserved", pending2)
		}
	})

	t.Run("private tunnel plus Worker target deletes ledger once tunnel is removed while preserving Worker remote app", func(t *testing.T) {
		remote := newFakeAccessApplicationCloudflare()
		ownerTag := accessDigestTag(accessOwnerTagPrefix, flarecloudflare.OwnerTag("cluster-uid", "tenant", "worker-priv", "app-worker-uid"))
		remote.Put(flarecloudflare.AccessApplication{
			ID: "remote-worker-id", Name: "tenant/worker-priv", Type: flarecloudflare.AccessApplicationTypeSelfHosted,
			Tags: []string{accessManagedTag, ownerTag},
		})
		app := &v1alpha1.AccessApplication{
			ObjectMeta: metav1.ObjectMeta{
				Name: "worker-priv", Namespace: "tenant", UID: "app-worker-uid", Generation: 1,
				Finalizers: []string{v1alpha1.AccessApplicationFinalizer},
			},
			Spec: v1alpha1.AccessApplicationSpec{
				AccountRef:       corev1.LocalObjectReference{Name: "account"},
				Type:             v1alpha1.AccessApplicationTypeSelfHosted,
				SelfHosted:       &v1alpha1.AccessSelfHostedApplicationSpec{},
				ManagementPolicy: v1alpha1.ManagementPolicyManaged,
				DeletionPolicy:   v1alpha1.DeletionPolicyDelete,
				Application:      v1alpha1.AccessApplicationSettings{Name: "worker-priv", SessionDuration: "1h"},
				Policies:         []v1alpha1.AccessApplicationPolicyReference{{ExternalRef: &v1alpha1.AccessApplicationPolicyExternalReference{PolicyID: "policy-allow"}}},
				Destinations: []v1alpha1.AccessApplicationDestinationSpec{
					{
						Type: v1alpha1.AccessApplicationDestinationPrivate,
						Private: &v1alpha1.AccessPrivateDestinationSpec{
							NetworkRouteRef: &corev1.LocalObjectReference{Name: "nr-1"},
							PortRange:       "5432",
						},
					},
					{
						Type:   v1alpha1.AccessApplicationDestinationWorker,
						Worker: &v1alpha1.AccessWorkerDestinationSpec{WorkerID: "worker-1"},
					},
				},
			},
			Status: v1alpha1.AccessApplicationStatus{
				ApplicationID:     "remote-worker-id",
				OwnershipVerified: true,
			},
		}
		ledger := &corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{
				Namespace: dataplane.DefaultOperatorNamespace,
				Name:      privateTunnelLedgerSecretName(app.UID),
				Labels:    map[string]string{accessApplicationPrivateTunnelsLabel: app.Namespace + "--" + app.Name},
			},
			Data: map[string][]byte{accessApplicationPrivateTunnelsKey: []byte(`["tenant/tun-1"]`)},
		}
		tun1 := newTunnel("tun-1")
		kube := accessApplicationTestClientBuilder(scheme).
			WithStatusSubresource(app, tun1).
			WithObjects(
				app, ledger, tun1, privateAccount(),
				&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "tenant"}},
				&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "kube-system", UID: "cluster-uid"}},
				&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: dataplane.DefaultOperatorNamespace}},
				&corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: "token", Namespace: "tenant"}, Data: map[string][]byte{"token": []byte("tok")}},
			).Build()

		r := &AccessApplicationReconciler{
			Client: kube, APIReader: kube, Scheme: scheme, OperatorNamespace: dataplane.DefaultOperatorNamespace,
			NewCloudflareClient: func(string, string) (flarecloudflare.AccessAPI, error) { return remote, nil },
			Now:                 time.Now,
		}
		for range 3 {
			if _, err := r.Reconcile(ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(app)}); err != nil {
				t.Fatalf("Reconcile: %v", err)
			}
		}
		var storedApp v1alpha1.AccessApplication
		if err := kube.Get(ctx, client.ObjectKeyFromObject(app), &storedApp); err != nil {
			t.Fatal(err)
		}
		if storedApp.Status.ApplicationID != "remote-worker-id" || !remote.Has("remote-worker-id") {
			t.Fatalf("remote Worker AccessApplication was unexpectedly removed: id=%q has=%t", storedApp.Status.ApplicationID, remote.Has("remote-worker-id"))
		}
		if err := kube.Get(ctx, client.ObjectKeyFromObject(ledger), &corev1.Secret{}); !apierrors.IsNotFound(err) {
			t.Fatalf("private-tunnels ledger still exists after sole private tunnel removed alongside Worker target: err=%v", err)
		}
	})

	t.Run("verifies 403 block ONLY for the removed/deleting tunnel before draining it from private-tunnels ledger", func(t *testing.T) {
		remote := newFakeAccessApplicationCloudflare()
		ownerTag := accessDigestTag(accessOwnerTagPrefix, flarecloudflare.OwnerTag("cluster-uid", "tenant", "mixed-dp", "app-dp-uid"))
		remote.Put(flarecloudflare.AccessApplication{
			ID: "remote-dp-id", Name: "tenant/mixed-dp", Type: flarecloudflare.AccessApplicationTypeSelfHosted,
			Tags: []string{accessManagedTag, ownerTag},
		})
		app := &v1alpha1.AccessApplication{
			ObjectMeta: metav1.ObjectMeta{
				Name: "mixed-dp", Namespace: "tenant", UID: "app-dp-uid", Generation: 2,
				Finalizers:  []string{v1alpha1.AccessApplicationFinalizer},
				Annotations: map[string]string{accessApplicationRevocationAnnotation: `{"claims":[{"tunnel":"tun-1","protectionDomain":"dom-1","hostname":"one.example.com","baselineVersion":1},{"tunnel":"tun-2","protectionDomain":"dom-2","hostname":"two.example.com","baselineVersion":1}]}`},
			},
			Spec: v1alpha1.AccessApplicationSpec{
				AccountRef:       corev1.LocalObjectReference{Name: "account"},
				Type:             v1alpha1.AccessApplicationTypeSelfHosted,
				SelfHosted:       &v1alpha1.AccessSelfHostedApplicationSpec{},
				ManagementPolicy: v1alpha1.ManagementPolicyManaged,
				DeletionPolicy:   v1alpha1.DeletionPolicyDelete,
				Application:      v1alpha1.AccessApplicationSettings{Name: "mixed-dp", SessionDuration: "1h"},
				Policies:         []v1alpha1.AccessApplicationPolicyReference{{ExternalRef: &v1alpha1.AccessApplicationPolicyExternalReference{PolicyID: "policy-allow"}}},
				Destinations: []v1alpha1.AccessApplicationDestinationSpec{
					{
						Type: v1alpha1.AccessApplicationDestinationPrivate,
						Private: &v1alpha1.AccessPrivateDestinationSpec{
							NetworkRouteRef: &corev1.LocalObjectReference{Name: "nr-1"},
							PortRange:       "5432",
						},
					},
					{
						Type: v1alpha1.AccessApplicationDestinationPrivate,
						Private: &v1alpha1.AccessPrivateDestinationSpec{
							NetworkRouteRef: &corev1.LocalObjectReference{Name: "nr-2"},
							PortRange:       "6379",
						},
					},
				},
			},
			Status: v1alpha1.AccessApplicationStatus{
				ApplicationID:     "remote-dp-id",
				OwnershipVerified: true,
				DataPlanes: []v1alpha1.AccessApplicationDataPlaneStatus{
					{Tunnel: "tun-1", Listener: "one", ProtectionDomain: "dom-1", EnvoyPort: 18081},
					{Tunnel: "tun-2", Listener: "two", ProtectionDomain: "dom-2", EnvoyPort: 18082},
				},
			},
		}
		ledger := &corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{
				Namespace: dataplane.DefaultOperatorNamespace,
				Name:      privateTunnelLedgerSecretName(app.UID),
				Labels:    map[string]string{accessApplicationPrivateTunnelsLabel: app.Namespace + "--" + app.Name},
			},
			Data: map[string][]byte{accessApplicationPrivateTunnelsKey: []byte(`["tenant/tun-1","tenant/tun-2"]`)},
		}
		gw1 := &gatewayv1.Gateway{ObjectMeta: metav1.ObjectMeta{Name: "gw-1", Namespace: "tenant", UID: "gw1-uid"}}
		gw2 := &gatewayv1.Gateway{ObjectMeta: metav1.ObjectMeta{Name: "gw-2", Namespace: "tenant", UID: "gw2-uid"}}
		tun1 := &v1alpha1.CloudflareTunnel{
			ObjectMeta: metav1.ObjectMeta{Name: "tun-1", Namespace: "tenant", UID: "uid-tun-1"},
			Spec:       v1alpha1.CloudflareTunnelSpec{AccountRef: corev1.LocalObjectReference{Name: "account"}},
			Status: v1alpha1.CloudflareTunnelStatus{
				TunnelID: "cf-tun-1", OwnershipVerified: true,
				GatewayRef: &corev1.LocalObjectReference{Name: "gw-1"}, GatewayUID: "gw1-uid",
				ConfigVersion: v1alpha1.CloudflareTunnelConfigVersion{Desired: 1, Applied: 1},
				Hostnames: []v1alpha1.CloudflareTunnelHostnameStatus{{
					Hostname: "one.example.com", ProtectionDomain: "dom-1", AccessApplication: "tenant/mixed-dp",
					Guard: v1alpha1.HostnameGuardForwarding, AppliedVersion: 1,
				}},
			},
		}
		tun2 := &v1alpha1.CloudflareTunnel{
			ObjectMeta: metav1.ObjectMeta{Name: "tun-2", Namespace: "tenant", UID: "uid-tun-2"},
			Spec:       v1alpha1.CloudflareTunnelSpec{AccountRef: corev1.LocalObjectReference{Name: "account"}},
			Status: v1alpha1.CloudflareTunnelStatus{
				TunnelID: "cf-tun-2", OwnershipVerified: true,
				GatewayRef: &corev1.LocalObjectReference{Name: "gw-2"}, GatewayUID: "gw2-uid",
				ConfigVersion: v1alpha1.CloudflareTunnelConfigVersion{Desired: 1, Applied: 1},
				Hostnames: []v1alpha1.CloudflareTunnelHostnameStatus{{
					Hostname: "two.example.com", ProtectionDomain: "dom-2", AccessApplication: "tenant/mixed-dp",
					Guard: v1alpha1.HostnameGuardForwarding, AppliedVersion: 1,
				}},
			},
		}
		nr2 := readyNetworkRoute("nr-2", "tun-2", "10.20.0.0/16")
		kube := accessApplicationTestClientBuilder(scheme).
			WithStatusSubresource(app, tun1, tun2, nr2).
			WithObjects(
				app, ledger, gw1, gw2, tun1, tun2, nr2, privateAccount(),
				&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "tenant"}},
				&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "kube-system", UID: "cluster-uid"}},
				&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: dataplane.DefaultOperatorNamespace}},
				&corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: "token", Namespace: "tenant"}, Data: map[string][]byte{"token": []byte("tok")}},
			).Build()

		r := &AccessApplicationReconciler{
			Client: kube, APIReader: kube, Scheme: scheme, OperatorNamespace: dataplane.DefaultOperatorNamespace,
			NewCloudflareClient: func(string, string) (flarecloudflare.AccessAPI, error) { return remote, nil },
			Now:                 time.Now,
		}
		// While tun-1 is still Forwarding, tun-1 MUST remain in private-tunnels ledger.
		if _, err := r.Reconcile(ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(app)}); err != nil {
			t.Fatal(err)
		}
		var storedLedger corev1.Secret
		if err := kube.Get(ctx, client.ObjectKeyFromObject(ledger), &storedLedger); err != nil {
			t.Fatal(err)
		}
		keys, err := parsePrivateTunnelKeys(storedLedger.Data[accessApplicationPrivateTunnelsKey])
		if err != nil {
			t.Fatal(err)
		}
		if len(keys) != 2 {
			t.Fatalf("tun-1 drained before its 403 block was verified: %v", keys)
		}

		// Now tun-1 acknowledges Blocked (403) at version 2 while tun-2 is STILL Forwarding!
		// Drain must verify 403 ONLY for tun-1 and remove tun-1 from private-tunnels-<uid> without waiting on tun-2.
		if err := kube.Get(ctx, client.ObjectKeyFromObject(tun1), tun1); err != nil {
			t.Fatal(err)
		}
		tun1.Status.ConfigVersion = v1alpha1.CloudflareTunnelConfigVersion{Desired: 2, Applied: 2}
		tun1.Status.Hostnames[0].Guard = v1alpha1.HostnameGuardBlocked
		tun1.Status.Hostnames[0].AppliedVersion = 2
		if err := kube.Status().Update(ctx, tun1); err != nil {
			t.Fatal(err)
		}
		if _, err := r.Reconcile(ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(app)}); err != nil {
			t.Fatal(err)
		}
		if err := kube.Get(ctx, client.ObjectKeyFromObject(ledger), &storedLedger); err != nil {
			t.Fatal(err)
		}
		keys, err = parsePrivateTunnelKeys(storedLedger.Data[accessApplicationPrivateTunnelsKey])
		if err != nil {
			t.Fatal(err)
		}
		if len(keys) != 1 || keys[0] != "tenant/tun-2" {
			t.Fatalf("after tun-1 403 verified, ledger = %v, want [tenant/tun-2] (even while tun-2 still forwarding)", keys)
		}
		if !remote.Has("remote-dp-id") {
			t.Fatal("remote Access application was unexpectedly deleted")
		}
	})
}

func TestQA4B1_TunnelPendingAccessReadsSpecDestinationsPrivate(t *testing.T) {
	ctx := context.Background()
	scheme := runtime.NewScheme()
	for _, add := range []func(*runtime.Scheme) error{clientgoscheme.AddToScheme, gatewayv1.Install, v1alpha1.AddToScheme} {
		if err := add(scheme); err != nil {
			t.Fatal(err)
		}
	}

	tun := &v1alpha1.CloudflareTunnel{
		ObjectMeta: metav1.ObjectMeta{Name: "priv-tun", Namespace: "tenant", UID: "tun-uid"},
		Spec:       v1alpha1.CloudflareTunnelSpec{AccountRef: corev1.LocalObjectReference{Name: "account"}},
	}
	nr := &v1alpha1.NetworkRoute{
		ObjectMeta: metav1.ObjectMeta{Name: "nr-1", Namespace: "tenant"},
		Spec: v1alpha1.NetworkRouteSpec{
			AccountRef: corev1.LocalObjectReference{Name: "account"},
			Network:    "10.10.0.0/16",
			TunnelRef:  v1alpha1.TunnelReference{Kind: v1alpha1.TunnelReferenceKindCloudflareTunnel, Name: tun.Name},
		},
	}
	hr := &v1alpha1.HostnameRoute{
		ObjectMeta: metav1.ObjectMeta{Name: "hr-1", Namespace: "tenant"},
		Spec: v1alpha1.HostnameRouteSpec{
			AccountRef: corev1.LocalObjectReference{Name: "account"},
			Hostname:   "db.internal.example",
			TunnelRef:  v1alpha1.TunnelReference{Kind: v1alpha1.TunnelReferenceKindCloudflareTunnel, Name: tun.Name},
		},
	}
	appNR := &v1alpha1.AccessApplication{
		ObjectMeta: metav1.ObjectMeta{Name: "app-nr", Namespace: "tenant", UID: "app-nr-uid"},
		Spec: v1alpha1.AccessApplicationSpec{
			AccountRef: corev1.LocalObjectReference{Name: "account"},
			Type:       v1alpha1.AccessApplicationTypeSelfHosted,
			SelfHosted: &v1alpha1.AccessSelfHostedApplicationSpec{},
			Destinations: []v1alpha1.AccessApplicationDestinationSpec{{
				Type: v1alpha1.AccessApplicationDestinationPrivate,
				Private: &v1alpha1.AccessPrivateDestinationSpec{
					NetworkRouteRef: &corev1.LocalObjectReference{Name: nr.Name},
					PortRange:       "5432",
				},
			}},
		},
		Status: v1alpha1.AccessApplicationStatus{ApplicationID: "cf-app-nr"},
	}
	appHR := &v1alpha1.AccessApplication{
		ObjectMeta: metav1.ObjectMeta{Name: "app-hr", Namespace: "tenant", UID: "app-hr-uid"},
		Spec: v1alpha1.AccessApplicationSpec{
			AccountRef: corev1.LocalObjectReference{Name: "account"},
			Type:       v1alpha1.AccessApplicationTypeSelfHosted,
			SelfHosted: &v1alpha1.AccessSelfHostedApplicationSpec{},
			Destinations: []v1alpha1.AccessApplicationDestinationSpec{{
				Type: v1alpha1.AccessApplicationDestinationPrivate,
				Private: &v1alpha1.AccessPrivateDestinationSpec{
					HostnameRouteRef: &corev1.LocalObjectReference{Name: hr.Name},
					PortRange:        "443",
				},
			}},
		},
		Status: v1alpha1.AccessApplicationStatus{ApplicationID: "cf-app-hr"},
	}

	// Intentionally no HTTPRoutes and no private-tunnels-<uid> Secrets exist.
	kube := fakeclient.NewClientBuilder().WithScheme(scheme).WithObjects(tun, nr, hr, appNR, appHR).Build()
	r := &CloudflareTunnelReconciler{
		Client: kube, APIReader: kube, Scheme: scheme,
		OperatorNamespace: dataplane.DefaultOperatorNamespace,
	}
	pending, err := r.pendingAccessApplications(ctx, tun)
	if err != nil {
		t.Fatalf("pendingAccessApplications: %v", err)
	}
	if len(pending) != 2 || pending[0] != "tenant/app-hr" || pending[1] != "tenant/app-nr" {
		t.Fatalf("pendingAccessApplications = %v, want [tenant/app-hr tenant/app-nr] from spec.destinations[].private", pending)
	}
}

func TestQA4A2_ValidEditRetainsRetiringTunnelUntil403Verified(t *testing.T) {
	ctx := context.Background()
	scheme := runtime.NewScheme()
	for _, add := range []func(*runtime.Scheme) error{clientgoscheme.AddToScheme, gatewayv1.Install, v1alpha1.AddToScheme} {
		if err := add(scheme); err != nil {
			t.Fatal(err)
		}
	}

	now := metav1.NewTime(time.Unix(1700000000, 0).UTC())
	account := &v1alpha1.CloudflareAccount{
		ObjectMeta: metav1.ObjectMeta{Name: "account", Generation: 1},
		Spec: v1alpha1.CloudflareAccountSpec{
			AccountID:   "0123456789abcdef0123456789abcdef",
			Credentials: v1alpha1.CloudflareAccountCredentials{APITokenSecretRef: v1alpha1.NamespacedSecretKeyReference{Name: "token", Namespace: "tenant", Key: "token"}},
			Grants: []v1alpha1.CloudflareAccountGrant{{
				NamespaceSelector: metav1.LabelSelector{},
				Hostnames:         []string{"*"},
				Zones:             []string{"*"},
				Exposures:         []v1alpha1.Exposure{v1alpha1.ExposurePublic, v1alpha1.ExposurePrivate},
				PlatformObjects:   v1alpha1.GrantPermissionAllowed,
				PrivateRoutes:     &v1alpha1.CloudflarePrivateRouteGrant{NetworkRouteSelector: &metav1.LabelSelector{}},
			}},
		},
		Status: v1alpha1.CloudflareAccountStatus{
			Verified: v1alpha1.CloudflareAccountVerifiedStatus{Zones: []v1alpha1.CloudflareVerifiedZone{{ID: "zone", Name: "example.com"}}},
			Conditions: []metav1.Condition{
				{Type: v1alpha1.CloudflareAccountConditionAccepted, Status: metav1.ConditionTrue, ObservedGeneration: 1, LastTransitionTime: now},
				{Type: v1alpha1.CloudflareAccountConditionCredentialsValid, Status: metav1.ConditionTrue, ObservedGeneration: 1, LastTransitionTime: now},
			},
		},
	}
	app := &v1alpha1.AccessApplication{
		ObjectMeta: metav1.ObjectMeta{
			Name: "edit-app", Namespace: "tenant", UID: "app-edit-uid", Generation: 2,
			Finalizers: []string{v1alpha1.AccessApplicationFinalizer},
		},
		Spec: v1alpha1.AccessApplicationSpec{
			AccountRef: corev1.LocalObjectReference{Name: "account"},
			Type:       v1alpha1.AccessApplicationTypeSelfHosted,
			SelfHosted: &v1alpha1.AccessSelfHostedApplicationSpec{},
			Application: v1alpha1.AccessApplicationSettings{
				Name: "tenant/edit-app", SessionDuration: "1h",
			},
			Policies: []v1alpha1.AccessApplicationPolicyReference{{
				ExternalRef: &v1alpha1.AccessApplicationPolicyExternalReference{PolicyID: "policy-allow"},
			}},
			Destinations: []v1alpha1.AccessApplicationDestinationSpec{{
				Type: v1alpha1.AccessApplicationDestinationPrivate,
				Private: &v1alpha1.AccessPrivateDestinationSpec{
					NetworkRouteRef: &corev1.LocalObjectReference{Name: "nr-2"},
					PortRange:       "5432",
				},
			}},
		},
	}
	nr2 := &v1alpha1.NetworkRoute{
		ObjectMeta: metav1.ObjectMeta{Name: "nr-2", Namespace: "tenant", Generation: 1},
		Spec: v1alpha1.NetworkRouteSpec{
			AccountRef:        corev1.LocalObjectReference{Name: "account"},
			Network:           "10.2.0.0/16",
			TunnelRef:         v1alpha1.TunnelReference{Kind: v1alpha1.TunnelReferenceKindCloudflareTunnel, Name: "tun-2"},
			AllowedNamespaces: v1alpha1.AllowedNamespaces{From: v1alpha1.AllowedNamespaceFromSame},
		},
		Status: v1alpha1.NetworkRouteStatus{
			RouteID: "route-nr-2", OwnershipVerified: true, ObservedGeneration: 1,
			Applied: v1alpha1.NetworkRouteAppliedStatus{Network: "10.2.0.0/16", TunnelID: "cf-tun-2", VirtualNetworkID: "vnet-1", ObservedGeneration: 1},
			Conditions: []metav1.Condition{{
				Type: v1alpha1.PrivateNetworkConditionAccepted, Status: metav1.ConditionTrue, ObservedGeneration: 1, LastTransitionTime: now,
			}},
		},
	}
	// tun-1 was removed by a valid AccessApplication edit (only nr-2 / tun-2 remains),
	// yet tun-1's dataplane still reports Forwarding for this application.
	tun1Forwarding := &v1alpha1.CloudflareTunnel{
		ObjectMeta: metav1.ObjectMeta{Name: "tun-1", Namespace: "tenant", UID: "uid-tun-1"},
		Spec:       v1alpha1.CloudflareTunnelSpec{AccountRef: corev1.LocalObjectReference{Name: "account"}},
		Status: v1alpha1.CloudflareTunnelStatus{
			TunnelID: "cf-tun-1", OwnershipVerified: true,
			ConfigVersion: v1alpha1.CloudflareTunnelConfigVersion{Desired: 2, Applied: 2},
			Hostnames: []v1alpha1.CloudflareTunnelHostnameStatus{{
				Hostname: "priv-1.internal.example", AccessApplication: "tenant/edit-app",
				Guard: v1alpha1.HostnameGuardForwarding, AppliedVersion: 2,
			}},
		},
	}
	tun2 := &v1alpha1.CloudflareTunnel{
		ObjectMeta: metav1.ObjectMeta{Name: "tun-2", Namespace: "tenant", UID: "uid-tun-2"},
		Spec:       v1alpha1.CloudflareTunnelSpec{AccountRef: corev1.LocalObjectReference{Name: "account"}},
		Status: v1alpha1.CloudflareTunnelStatus{
			TunnelID: "cf-tun-2", OwnershipVerified: true,
			ConfigVersion: v1alpha1.CloudflareTunnelConfigVersion{Desired: 1, Applied: 1},
		},
	}
	existingLedger := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{
			Name:      privateTunnelLedgerSecretName(app.UID),
			Namespace: dataplane.DefaultOperatorNamespace,
			Labels:    map[string]string{accessApplicationPrivateTunnelsLabel: namespacedLabelValue(app.Namespace, app.Name)},
		},
		Data: map[string][]byte{
			accessApplicationPrivateTunnelsKey:               []byte(`["tenant/tun-1","tenant/tun-2"]`),
			v1alpha1.AccessApplicationNamespacedNameSecretKey: []byte("tenant/edit-app"),
		},
	}

	kube := accessApplicationTestClientBuilder(scheme).
		WithStatusSubresource(app).
		WithObjects(
			account, app, nr2, tun1Forwarding, tun2, existingLedger,
			&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "tenant"}},
			&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "kube-system", UID: "cluster-uid"}},
			&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: dataplane.DefaultOperatorNamespace}},
			&corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: "token", Namespace: "tenant"}, Data: map[string][]byte{"token": []byte("tok")}},
		).Build()
	remote := newFakeAccessApplicationCloudflare()
	r := &AccessApplicationReconciler{
		Client: kube, APIReader: kube, Scheme: scheme,
		OperatorNamespace:   dataplane.DefaultOperatorNamespace,
		Now:                 func() time.Time { return now.Time },
		NewCloudflareClient: func(string, string) (flarecloudflare.AccessAPI, error) { return remote, nil },
	}

	if _, err := r.Reconcile(ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(app)}); err != nil {
		t.Fatalf("Reconcile valid edit while tun-1 still Forwarding: %v", err)
	}
	got, err := r.privateTunnelLedger(ctx, app)
	if err != nil {
		t.Fatalf("privateTunnelLedger after valid edit: %v", err)
	}
	if len(got) != 2 || got[0] != "tenant/tun-1" || got[1] != "tenant/tun-2" {
		t.Fatalf("private-tunnels ledger = %v, want [tenant/tun-1 tenant/tun-2] while tun-1 still reports Forwarding", got)
	}

	// Once tun-1's dataplane converges to Blocked, a valid reconcile drains tun-1.
	var storedTun1 v1alpha1.CloudflareTunnel
	if err := kube.Get(ctx, client.ObjectKeyFromObject(tun1Forwarding), &storedTun1); err != nil {
		t.Fatal(err)
	}
	storedTun1.Status.Hostnames[0].Guard = v1alpha1.HostnameGuardBlocked
	if err := kube.Update(ctx, &storedTun1); err != nil {
		t.Fatal(err)
	}
	if err := r.commitPrivateTunnelLedger(ctx, app, []string{"tenant/tun-2"}); err != nil {
		t.Fatalf("commitPrivateTunnelLedger after tun-1 Blocked: %v", err)
	}
	got, err = r.privateTunnelLedger(ctx, app)
	if err != nil {
		t.Fatalf("privateTunnelLedger after tun-1 Blocked: %v", err)
	}
	if len(got) != 1 || got[0] != "tenant/tun-2" {
		t.Fatalf("private-tunnels ledger after 403 block = %v, want [tenant/tun-2]", got)
	}
}

func TestQA4A3_AuthzTTLDrainsBlockedTunnelWithoutCloudflareAPICalls(t *testing.T) {
	ctx := context.Background()
	scheme := runtime.NewScheme()
	for _, add := range []func(*runtime.Scheme) error{clientgoscheme.AddToScheme, gatewayv1.Install, v1alpha1.AddToScheme} {
		if err := add(scheme); err != nil {
			t.Fatal(err)
		}
	}

	clock := time.Unix(1700000000, 0).UTC()
	nowMeta := metav1.NewTime(clock)
	account := &v1alpha1.CloudflareAccount{
		ObjectMeta: metav1.ObjectMeta{Name: "account", Generation: 1},
		Spec: v1alpha1.CloudflareAccountSpec{
			AccountID:   "0123456789abcdef0123456789abcdef",
			Credentials: v1alpha1.CloudflareAccountCredentials{APITokenSecretRef: v1alpha1.NamespacedSecretKeyReference{Name: "token", Namespace: "tenant", Key: "token"}},
			Grants: []v1alpha1.CloudflareAccountGrant{{
				NamespaceSelector: metav1.LabelSelector{},
				Hostnames:         []string{"*"},
				Zones:             []string{"*"},
				Exposures:         []v1alpha1.Exposure{v1alpha1.ExposurePublic, v1alpha1.ExposurePrivate},
				PlatformObjects:   v1alpha1.GrantPermissionAllowed,
				PrivateRoutes:     &v1alpha1.CloudflarePrivateRouteGrant{NetworkRouteSelector: &metav1.LabelSelector{}},
			}},
		},
		Status: v1alpha1.CloudflareAccountStatus{
			Verified: v1alpha1.CloudflareAccountVerifiedStatus{Zones: []v1alpha1.CloudflareVerifiedZone{{ID: "zone", Name: "example.com"}}},
			Conditions: []metav1.Condition{
				{Type: v1alpha1.CloudflareAccountConditionAccepted, Status: metav1.ConditionTrue, ObservedGeneration: 1, LastTransitionTime: nowMeta},
				{Type: v1alpha1.CloudflareAccountConditionCredentialsValid, Status: metav1.ConditionTrue, ObservedGeneration: 1, LastTransitionTime: nowMeta},
			},
		},
	}
	app := &v1alpha1.AccessApplication{
		ObjectMeta: metav1.ObjectMeta{
			Name: "ttl-app", Namespace: "tenant", UID: "app-ttl-uid", Generation: 2,
			Finalizers: []string{v1alpha1.AccessApplicationFinalizer},
		},
		Spec: v1alpha1.AccessApplicationSpec{
			AccountRef: corev1.LocalObjectReference{Name: "account"},
			Type:       v1alpha1.AccessApplicationTypeSelfHosted,
			SelfHosted: &v1alpha1.AccessSelfHostedApplicationSpec{},
			Application: v1alpha1.AccessApplicationSettings{
				Name: "tenant/ttl-app", SessionDuration: "1h",
			},
			Policies: []v1alpha1.AccessApplicationPolicyReference{{
				ExternalRef: &v1alpha1.AccessApplicationPolicyExternalReference{PolicyID: "policy-allow"},
			}},
			// Private-only AccessApplication: no Spec.TargetRefs and no Status.DataPlanes.
			Destinations: []v1alpha1.AccessApplicationDestinationSpec{{
				Type: v1alpha1.AccessApplicationDestinationPrivate,
				Private: &v1alpha1.AccessPrivateDestinationSpec{
					NetworkRouteRef: &corev1.LocalObjectReference{Name: "nr-2"},
					PortRange:       "5432",
				},
			}},
		},
	}
	nr2 := &v1alpha1.NetworkRoute{
		ObjectMeta: metav1.ObjectMeta{Name: "nr-2", Namespace: "tenant", Generation: 1},
		Spec: v1alpha1.NetworkRouteSpec{
			AccountRef:        corev1.LocalObjectReference{Name: "account"},
			Network:           "10.2.0.0/16",
			TunnelRef:         v1alpha1.TunnelReference{Kind: v1alpha1.TunnelReferenceKindCloudflareTunnel, Name: "tun-2", Namespace: "other-ns"},
			AllowedNamespaces: v1alpha1.AllowedNamespaces{From: v1alpha1.AllowedNamespaceFromAll},
		},
		Status: v1alpha1.NetworkRouteStatus{
			RouteID: "route-nr-2", OwnershipVerified: true, ObservedGeneration: 1,
			Applied: v1alpha1.NetworkRouteAppliedStatus{Network: "10.2.0.0/16", TunnelID: "cf-tun-2", VirtualNetworkID: "vnet-1", ObservedGeneration: 1},
			Conditions: []metav1.Condition{{
				Type: v1alpha1.PrivateNetworkConditionAccepted, Status: metav1.ConditionTrue, ObservedGeneration: 1, LastTransitionTime: nowMeta,
			}},
		},
	}
	// Cross-namespace retired tunnel still reporting Forwarding at first reconcile.
	tun1 := &v1alpha1.CloudflareTunnel{
		ObjectMeta: metav1.ObjectMeta{Name: "tun-1", Namespace: "tun-ns", UID: "uid-tun-1"},
		Spec:       v1alpha1.CloudflareTunnelSpec{AccountRef: corev1.LocalObjectReference{Name: "account"}},
		Status: v1alpha1.CloudflareTunnelStatus{
			TunnelID: "cf-tun-1", OwnershipVerified: true,
			ConfigVersion: v1alpha1.CloudflareTunnelConfigVersion{Desired: 2, Applied: 2},
			Hostnames: []v1alpha1.CloudflareTunnelHostnameStatus{{
				Hostname: "priv-1.internal.example", AccessApplication: "tenant/ttl-app",
				Guard: v1alpha1.HostnameGuardForwarding, AppliedVersion: 2,
			}},
		},
	}
	tun2 := &v1alpha1.CloudflareTunnel{
		ObjectMeta: metav1.ObjectMeta{Name: "tun-2", Namespace: "other-ns", UID: "uid-tun-2"},
		Spec:       v1alpha1.CloudflareTunnelSpec{AccountRef: corev1.LocalObjectReference{Name: "account"}},
		Status: v1alpha1.CloudflareTunnelStatus{
			TunnelID: "cf-tun-2", OwnershipVerified: true,
			ConfigVersion: v1alpha1.CloudflareTunnelConfigVersion{Desired: 1, Applied: 1},
		},
	}
	existingLedger := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{
			Name:      privateTunnelLedgerSecretName(app.UID),
			Namespace: dataplane.DefaultOperatorNamespace,
			Labels:    map[string]string{accessApplicationPrivateTunnelsLabel: namespacedLabelValue(app.Namespace, app.Name)},
		},
		Data: map[string][]byte{
			accessApplicationPrivateTunnelsKey:               []byte(`["other-ns/tun-2","tun-ns/tun-1"]`),
			v1alpha1.AccessApplicationNamespacedNameSecretKey: []byte("tenant/ttl-app"),
		},
	}

	kube := accessApplicationTestClientBuilder(scheme).
		WithStatusSubresource(app).
		WithObjects(
			account, app, nr2, tun1, tun2, existingLedger,
			&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "tenant"}},
			&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "tun-ns"}},
			&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "other-ns"}},
			&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "kube-system", UID: "cluster-uid"}},
			&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: dataplane.DefaultOperatorNamespace}},
			&corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: "token", Namespace: "tenant"}, Data: map[string][]byte{"token": []byte("tok")}},
		).Build()
	remote := newFakeAccessApplicationCloudflare()
	r := &AccessApplicationReconciler{
		Client: kube, APIReader: kube, Scheme: scheme,
		OperatorNamespace:   dataplane.DefaultOperatorNamespace,
		Freshness:           freshness.DefaultPolicy(), // 60s GradeAuthz TTL
		Now:                 func() time.Time { return clock },
		NewCloudflareClient: func(string, string) (flarecloudflare.AccessAPI, error) { return remote, nil },
	}

	req := ctrl.Request{NamespacedName: client.ObjectKeyFromObject(app)}
	if _, err := r.Reconcile(ctx, req); err != nil {
		t.Fatalf("initial create reconcile: %v", err)
	}
	// Second reconcile stamps AppliedHash with the now-bound Status.ApplicationID.
	if _, err := r.Reconcile(ctx, req); err != nil {
		t.Fatalf("initial converge reconcile: %v", err)
	}
	var converged v1alpha1.AccessApplication
	if err := kube.Get(ctx, req.NamespacedName, &converged); err != nil {
		t.Fatal(err)
	}
	if converged.Status.AppliedHash == "" || converged.Status.AppliedAt == nil {
		t.Fatalf("expected converged AppliedHash and AppliedAt, got hash=%q at=%v", converged.Status.AppliedHash, converged.Status.AppliedAt)
	}
	if len(converged.Spec.TargetRefs) != 0 || len(converged.Status.DataPlanes) != 0 {
		t.Fatalf("expected private-only app with empty TargetRefs/DataPlanes, got targets=%v dp=%v", converged.Spec.TargetRefs, converged.Status.DataPlanes)
	}
	got, err := r.privateTunnelLedger(ctx, &converged)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[0] != "other-ns/tun-2" || got[1] != "tun-ns/tun-1" {
		t.Fatalf("ledger before block = %v, want [other-ns/tun-2 tun-ns/tun-1]", got)
	}

	// Advance 10s (well within 60s GradeAuthz TTL) and transition cross-namespace tun-1 to Blocked.
	clock = clock.Add(10 * time.Second)
	var storedTun1 v1alpha1.CloudflareTunnel
	if err := kube.Get(ctx, client.ObjectKeyFromObject(tun1), &storedTun1); err != nil {
		t.Fatal(err)
	}
	storedTun1.Status.Hostnames[0].Guard = v1alpha1.HostnameGuardBlocked
	if err := kube.Update(ctx, &storedTun1); err != nil {
		t.Fatal(err)
	}

	// mapTunnelToApplications must wake the private-only cross-namespace AccessApplication.
	enqueued := r.mapTunnelToApplications(ctx, &storedTun1)
	if len(enqueued) != 1 || enqueued[0] != req {
		t.Fatalf("mapTunnelToApplications = %v, want [%v]", enqueued, req)
	}

	callsBefore := len(remote.Calls())
	res, err := r.Reconcile(ctx, req)
	if err != nil {
		t.Fatalf("reconcile inside 60s Authz TTL: %v", err)
	}
	if res.RequeueAfter <= 0 {
		t.Fatalf("expected open GradeAuthz TTL gate RequeueAfter > 0, got %v", res)
	}
	if gotCalls := remote.Calls()[callsBefore:]; len(gotCalls) != 0 {
		t.Fatalf("expected 0 remote Cloudflare API calls inside 60s Authz TTL, got %v", gotCalls)
	}
	got, err = r.privateTunnelLedger(ctx, &converged)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0] != "other-ns/tun-2" {
		t.Fatalf("private-tunnels ledger inside 60s TTL = %v, want [other-ns/tun-2] (tun-ns/tun-1 drained)", got)
	}
}

func TestHA1_RetainsLegacyGeneratedHostnameRouteAndLabel(t *testing.T) {
	ctx := context.Background()
	scheme := runtime.NewScheme()
	for _, add := range []func(*runtime.Scheme) error{clientgoscheme.AddToScheme, gatewayv1.Install, v1alpha1.AddToScheme} {
		if err := add(scheme); err != nil {
			t.Fatal(err)
		}
	}

	const (
		nsName     = "tenant"
		tunnelName = "gw--legacy"
		listener   = "priv"
		hostname   = "app.internal.example"
	)
	legacyName := nsName + "-" + tunnelName + "-" + listener // pre-PR5 unhashed name (<=63)
	legacyGatewayLabel := nsName + "--" + tunnelName          // pre-PR5 legacy label (<=63 with "--")

	account := &v1alpha1.CloudflareAccount{
		ObjectMeta: metav1.ObjectMeta{Name: "account"},
		Spec: v1alpha1.CloudflareAccountSpec{
			Grants: []v1alpha1.CloudflareAccountGrant{{
				NamespaceSelector: metav1.LabelSelector{},
				Hostnames:         []string{"*.internal.example"},
				Zones:             []string{"*"},
				Exposures:         []v1alpha1.Exposure{v1alpha1.ExposurePrivate},
				PlatformObjects:   v1alpha1.GrantPermissionAllowed,
			}},
		},
	}
	tunnel := &v1alpha1.CloudflareTunnel{
		ObjectMeta: metav1.ObjectMeta{Name: tunnelName, Namespace: nsName},
		Spec: v1alpha1.CloudflareTunnelSpec{
			AccountRef: corev1.LocalObjectReference{Name: account.Name},
			Listeners:  []v1alpha1.CloudflareTunnelListener{{Name: gatewayv1.SectionName(listener), Exposure: v1alpha1.ExposurePrivate}},
		},
		Status: v1alpha1.CloudflareTunnelStatus{TunnelID: "cf-tun", OwnershipVerified: true},
	}
	gateway := &gatewayv1.Gateway{
		ObjectMeta: metav1.ObjectMeta{Name: tunnelName, Namespace: nsName, UID: "gw-uid"},
		Spec: gatewayv1.GatewaySpec{
			Listeners: []gatewayv1.Listener{{
				Name:     gatewayv1.SectionName(listener),
				Hostname: new(gatewayv1.Hostname(hostname)),
				Port:     443,
				Protocol: gatewayv1.HTTPSProtocolType,
			}},
		},
	}
	legacyRoute := &v1alpha1.HostnameRoute{
		ObjectMeta: metav1.ObjectMeta{
			Name:      legacyName,
			Namespace: dataplane.DefaultOperatorNamespace,
			Generation: 1,
			Labels: map[string]string{
				generatedPlatformObjectLabel:  "true",
				generatedSourceNamespaceLabel: nsName,
				generatedGatewayLabel:         legacyGatewayLabel,
			},
			Annotations: map[string]string{sourceGatewayUIDAnnotation: string(gateway.UID)},
		},
		Spec: v1alpha1.HostnameRouteSpec{
			AccountRef: corev1.LocalObjectReference{Name: account.Name},
			Hostname:   hostname,
			TunnelRef: v1alpha1.TunnelReference{
				Kind: v1alpha1.TunnelReferenceKindCloudflareTunnel, Name: tunnelName, Namespace: nsName,
			},
			AllowedNamespaces: v1alpha1.AllowedNamespaces{
				From:     v1alpha1.AllowedNamespaceFromSelector,
				Selector: &metav1.LabelSelector{MatchLabels: map[string]string{"kubernetes.io/metadata.name": nsName}},
			},
			Comment:          "flareway private listener " + nsName + "/" + tunnelName + "/" + listener,
			ManagementPolicy: v1alpha1.ManagementPolicyManaged,
			DeletionPolicy:   v1alpha1.DeletionPolicyDelete,
		},
		Status: v1alpha1.HostnameRouteStatus{
			RouteID:            "remote-hr-1",
			ObservedGeneration: 1,
			Applied: v1alpha1.HostnameRouteAppliedStatus{
				Hostname:           hostname,
				TunnelID:           tunnel.Status.TunnelID,
				ObservedGeneration: 1,
			},
			Conditions: []metav1.Condition{{
				Type:               v1alpha1.PrivateNetworkConditionAccepted,
				Status:             metav1.ConditionTrue,
				ObservedGeneration: 1,
			}},
		},
	}

	kube := fakeclient.NewClientBuilder().WithScheme(scheme).WithObjects(legacyRoute).Build()
	r := &GatewayReconciler{Client: kube, APIReader: kube, OperatorNamespace: dataplane.DefaultOperatorNamespace}
	irGW := &ir.Gateway{
		Key: types.NamespacedName{Namespace: nsName, Name: tunnelName},
		UID: gateway.UID,
		Listeners: []ir.Listener{{
			Name: listener, Hostname: hostname, Exposure: ir.ExposurePrivate,
		}},
	}

	changes, err := r.reconcileGeneratedHostnameRoutes(ctx, irGW, tunnel, account, []v1alpha1.HostnameRoute{*legacyRoute})
	if err != nil {
		t.Fatalf("reconcileGeneratedHostnameRoutes: %v", err)
	}
	if changes.Changed || changes.Listeners[listener] {
		t.Fatalf("expected legacy generated HostnameRoute to be retained without churn, got changes=%#v", changes)
	}
	var retained v1alpha1.HostnameRoute
	if err := kube.Get(ctx, client.ObjectKeyFromObject(legacyRoute), &retained); err != nil {
		t.Fatalf("legacy HostnameRoute was deleted instead of retained: %v", err)
	}
	if retained.Labels[generatedGatewayLabel] != legacyGatewayLabel {
		t.Fatalf("generatedGatewayLabel = %q, want preserved legacy %q", retained.Labels[generatedGatewayLabel], legacyGatewayLabel)
	}
	ready, created, err := r.ensurePrivateHostnameRoute(ctx, gateway.UID, irGW.Listeners[0], tunnel, account, gatewayInputsView{
		Namespaces:     []corev1.Namespace{{ObjectMeta: metav1.ObjectMeta{Name: nsName}}},
		HostnameRoutes: []v1alpha1.HostnameRoute{retained},
	})
	if err != nil || !ready || created {
		t.Fatalf("ensurePrivateHostnameRoute = (ready=%v, created=%v, err=%v), want (true, false, nil)", ready, created, err)
	}
	if got := matchingPrivateListenerName(gateway, tunnel, legacyName, hostname); got != listener {
		t.Fatalf("matchingPrivateListenerName = %q, want %q", got, listener)
	}
}

func TestHA3_Legacy8HexHashedPodLookupWithoutDeployment(t *testing.T) {
	ctx := context.Background()
	scheme := runtime.NewScheme()
	for _, add := range []func(*runtime.Scheme) error{clientgoscheme.AddToScheme, v1alpha1.AddToScheme} {
		if err := add(scheme); err != nil {
			t.Fatal(err)
		}
	}

	longNS := "tenant-" + strings.Repeat("a", 30)
	longGW := "gateway-" + strings.Repeat("b", 30)
	rawLegacy := longNS + "--" + longGW
	digest := sha256.Sum256([]byte(rawLegacy))
	hash := hex.EncodeToString(digest[:4])
	keep := 63 - len(hash) - 1
	old8HexLabel := strings.Trim(rawLegacy[:keep], "-_.") + "-" + hash

	tunnel := &v1alpha1.CloudflareTunnel{
		ObjectMeta: metav1.ObjectMeta{Name: longGW, Namespace: longNS},
		Status: v1alpha1.CloudflareTunnelStatus{
			GatewayRef:              &corev1.LocalObjectReference{Name: longGW},
			GatewayUID:              "gw-uid",
			ConnectorTokenSecretRef: &corev1.LocalObjectReference{Name: "tunnel-token"},
		},
	}
	terminatingPod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "terminating-pod",
			Namespace: longNS,
			Labels:    map[string]string{dataplane.GatewayLabelKey: old8HexLabel},
		},
		Spec: corev1.PodSpec{
			Containers: []corev1.Container{{
				Name: "cloudflared",
				Env: []corev1.EnvVar{{
					Name: "TUNNEL_TOKEN",
					ValueFrom: &corev1.EnvVarSource{
						SecretKeyRef: &corev1.SecretKeySelector{
							LocalObjectReference: corev1.LocalObjectReference{Name: "tunnel-token"},
							Key:                  "token",
						},
					},
				}},
			}},
		},
		Status: corev1.PodStatus{Phase: corev1.PodRunning},
	}

	// Deployment is already deleted; only the terminating Pod with the pre-PR5 8-hex hashed label remains.
	kube := fakeclient.NewClientBuilder().WithScheme(scheme).WithObjects(terminatingPod).Build()
	drained, err := tunnelGatewayDataplaneDrained(ctx, kube, tunnel)
	if err != nil {
		t.Fatalf("tunnelGatewayDataplaneDrained: %v", err)
	}
	if drained {
		t.Fatalf("tunnelGatewayDataplaneDrained = true, want false while Pod with legacy 8-hex label %q still runs", old8HexLabel)
	}
}

func TestHA4_OverrideGatewaySelectorLabelPreservesRequiredAntiAffinity(t *testing.T) {
	defaultLabel := dataplane.GatewayLabelValueForKey("tenant", "edge")
	const preserved = "legacy--preserved"
	dep := &appsv1.Deployment{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "dep",
			Namespace: "tenant",
			Labels:    map[string]string{dataplane.GatewayLabelKey: defaultLabel},
		},
		Spec: appsv1.DeploymentSpec{
			Selector: &metav1.LabelSelector{MatchLabels: map[string]string{dataplane.GatewayLabelKey: defaultLabel}},
			Template: corev1.PodTemplateSpec{
				ObjectMeta: metav1.ObjectMeta{Labels: map[string]string{dataplane.GatewayLabelKey: defaultLabel}},
				Spec: corev1.PodSpec{
					Affinity: &corev1.Affinity{
						PodAntiAffinity: &corev1.PodAntiAffinity{
							PreferredDuringSchedulingIgnoredDuringExecution: []corev1.WeightedPodAffinityTerm{{
								Weight: 100,
								PodAffinityTerm: corev1.PodAffinityTerm{
									TopologyKey:   "kubernetes.io/hostname",
									LabelSelector: &metav1.LabelSelector{MatchLabels: map[string]string{dataplane.GatewayLabelKey: defaultLabel}},
								},
							}},
							RequiredDuringSchedulingIgnoredDuringExecution: []corev1.PodAffinityTerm{{
								TopologyKey:   "topology.kubernetes.io/zone",
								LabelSelector: &metav1.LabelSelector{MatchLabels: map[string]string{dataplane.GatewayLabelKey: defaultLabel}},
							}},
						},
					},
				},
			},
		},
	}
	overrideGatewaySelectorLabel([]client.Object{dep}, defaultLabel, preserved)
	if got := dep.Spec.Template.Spec.Affinity.PodAntiAffinity.PreferredDuringSchedulingIgnoredDuringExecution[0].PodAffinityTerm.LabelSelector.MatchLabels[dataplane.GatewayLabelKey]; got != preserved {
		t.Fatalf("preferred anti-affinity label = %q, want %q", got, preserved)
	}
	if got := dep.Spec.Template.Spec.Affinity.PodAntiAffinity.RequiredDuringSchedulingIgnoredDuringExecution[0].LabelSelector.MatchLabels[dataplane.GatewayLabelKey]; got != defaultLabel {
		t.Fatalf("user-supplied required anti-affinity label was mutated to %q, want %q untouched", got, defaultLabel)
	}
}
