/*
Copyright 2026 Byeonghoon Yoo.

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
	"path/filepath"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	"k8s.io/utils/ptr"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	ctrlconfig "sigs.k8s.io/controller-runtime/pkg/config"
	"sigs.k8s.io/controller-runtime/pkg/envtest"
	metricsserver "sigs.k8s.io/controller-runtime/pkg/metrics/server"
	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"

	v1alpha1 "github.com/isac322/flareway/api/v1alpha1"
	flarecloudflare "github.com/isac322/flareway/internal/cloudflare"
	"github.com/isac322/flareway/internal/dataplane"
	"github.com/isac322/flareway/internal/freshness"
)

func TestIssue280WatchUnblockAndCrossNamespaceEnvtest(t *testing.T) {
	gatewayAPIDir, err := gatewayAPIModuleDir()
	if err != nil {
		t.Fatalf("resolve gateway-api module dir: %v", err)
	}
	env := &envtest.Environment{
		CRDDirectoryPaths: []string{
			filepath.Join("..", "..", "config", "crd", "bases"),
			filepath.Join(gatewayAPIDir, "config", "crd", "standard"),
		},
		ErrorIfCRDPathMissing: true,
	}
	if dir := managerEnvtestAssets(); dir != "" {
		env.BinaryAssetsDirectory = dir
	}
	cfg, err := env.Start()
	if err != nil {
		t.Fatalf("start envtest: %v", err)
	}
	t.Cleanup(func() { _ = env.Stop() })

	scheme := runtime.NewScheme()
	for _, add := range []func(*runtime.Scheme) error{clientgoscheme.AddToScheme, gatewayv1.Install, v1alpha1.AddToScheme} {
		if err := add(scheme); err != nil {
			t.Fatal(err)
		}
	}

	mgr, err := ctrl.NewManager(cfg, ctrl.Options{
		Scheme:  scheme,
		Metrics: metricsserver.Options{BindAddress: "0"},
		Controller: ctrlconfig.Controller{
			SkipNameValidation: ptr.To(true),
		},
	})
	if err != nil {
		t.Fatalf("create manager: %v", err)
	}
	direct, err := client.New(cfg, client.Options{Scheme: scheme})
	if err != nil {
		t.Fatalf("create direct client: %v", err)
	}

	const acctID = "0123456789abcdef0123456789abcdef"
	acctCF := newFakeAccountCloudflareFactory()
	acctCF.zones = []flarecloudflare.Zone{{ID: "zone-a", Name: "a.example.com", AccountID: acctID, AccountName: "Example"}}
	acctCF.organization = flarecloudflare.Organization{Name: "Example", AuthDomain: "team.cloudflareaccess.com"}

	netCF := newFakePrivateNetworkCloudflare()
	accessCF := newDispositionTestCloudflare()
	accessFactory := func(string, string) (flarecloudflare.AccessAPI, error) { return accessCF, nil }
	policy := freshness.DefaultPolicy()
	latch := freshness.NewLatch()

	if err := (&CloudflareAccountReconciler{
		Client: mgr.GetClient(), Scheme: scheme, Cloudflare: acctCF,
	}).SetupWithManager(mgr); err != nil {
		t.Fatal(err)
	}
	for _, setup := range []func(ctrl.Manager) error{
		(&VirtualNetworkReconciler{Client: mgr.GetClient(), Scheme: scheme, NewCloudflareClient: netCF.Client, Freshness: policy, Invalidator: latch}).SetupWithManager,
		(&AccessCustomPageReconciler{Client: mgr.GetClient(), Scheme: scheme, NewCloudflareClient: accessFactory, Freshness: policy, Invalidator: latch}).SetupWithManager,
	} {
		if err := setup(mgr); err != nil {
			t.Fatal(err)
		}
	}

	mgrCtx, cancel := context.WithCancel(context.Background())
	mgrDone := make(chan error, 1)
	go func() {
		mgrDone <- mgr.Start(mgrCtx)
	}()
	t.Cleanup(func() {
		cancel()
		if err := <-mgrDone; err != nil {
			t.Errorf("manager exit: %v", err)
		}
	})

	await := func(desc string, timeout time.Duration, check func() bool) {
		t.Helper()
		deadline := time.Now().Add(timeout)
		for time.Now().Before(deadline) {
			if check() {
				return
			}
			time.Sleep(25 * time.Millisecond)
		}
		t.Fatalf("timed out waiting for %s", desc)
	}

	ctx := context.Background()
	for _, obj := range []client.Object{
		&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: dataplane.DefaultOperatorNamespace}},
		&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "ns-a", Labels: map[string]string{"tenant": "true"}}},
		&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "ns-b", Labels: map[string]string{"tenant": "true"}}},
		&corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: "api-token", Namespace: "ns-a"}, Data: map[string][]byte{"token": []byte("api-token")}},
		&v1alpha1.CloudflareAccount{
			ObjectMeta: metav1.ObjectMeta{Name: "acct"},
			Spec: v1alpha1.CloudflareAccountSpec{
				AccountID: acctID,
				Credentials: v1alpha1.CloudflareAccountCredentials{
					APITokenSecretRef: v1alpha1.NamespacedSecretKeyReference{Namespace: "ns-a", Name: "api-token", Key: "token"},
				},
				Grants: []v1alpha1.CloudflareAccountGrant{{
					NamespaceSelector: metav1.LabelSelector{MatchLabels: map[string]string{"tenant": "true"}},
					Hostnames:         []string{"*"},
					Zones:             []string{"*"},
					Exposures:         []v1alpha1.Exposure{v1alpha1.ExposurePublic, v1alpha1.ExposurePrivate},
					PlatformObjects:   v1alpha1.GrantPermissionAllowed,
				}},
			},
		},
	} {
		if err := direct.Create(ctx, obj); err != nil {
			t.Fatal(err)
		}
	}

	await("CloudflareAccount Ready", 10*time.Second, func() bool {
		var acc v1alpha1.CloudflareAccount
		return direct.Get(ctx, types.NamespacedName{Name: "acct"}, &acc) == nil &&
			meta.IsStatusConditionTrue(acc.Status.Conditions, v1alpha1.CloudflareAccountConditionAccepted) &&
			meta.IsStatusConditionTrue(acc.Status.Conditions, v1alpha1.CloudflareAccountConditionCredentialsValid)
	})

	// 1. VirtualNetwork immediate delete unblock when NetworkRoute swaps VirtualNetworkRef.
	vn1 := &v1alpha1.VirtualNetwork{
		ObjectMeta: metav1.ObjectMeta{Name: "vn-1", Namespace: "ns-a"},
		Spec:       v1alpha1.VirtualNetworkSpec{AccountRef: corev1.LocalObjectReference{Name: "acct"}, Name: "vn-1", DeletionPolicy: v1alpha1.DeletionPolicyDelete},
	}
	vn2 := &v1alpha1.VirtualNetwork{
		ObjectMeta: metav1.ObjectMeta{Name: "vn-2", Namespace: "ns-a"},
		Spec:       v1alpha1.VirtualNetworkSpec{AccountRef: corev1.LocalObjectReference{Name: "acct"}, Name: "vn-2", DeletionPolicy: v1alpha1.DeletionPolicyDelete},
	}
	if err := direct.Create(ctx, vn1); err != nil {
		t.Fatal(err)
	}
	await("vn-1 Accepted=True", 10*time.Second, func() bool {
		var got v1alpha1.VirtualNetwork
		return direct.Get(ctx, client.ObjectKeyFromObject(vn1), &got) == nil &&
			meta.IsStatusConditionTrue(got.Status.Conditions, v1alpha1.PrivateNetworkConditionAccepted)
	})
	if err := direct.Create(ctx, vn2); err != nil {
		t.Fatal(err)
	}
	route := &v1alpha1.NetworkRoute{
		ObjectMeta: metav1.ObjectMeta{Name: "nr-1", Namespace: "ns-a"},
		Spec: v1alpha1.NetworkRouteSpec{
			AccountRef:        corev1.LocalObjectReference{Name: "acct"},
			Network:           "10.42.0.0/24",
			VirtualNetworkRef: &corev1.LocalObjectReference{Name: "vn-1"},
			TunnelRef:         v1alpha1.TunnelReference{Name: "tun"},
		},
	}
	if err := direct.Create(ctx, route); err != nil {
		t.Fatal(err)
	}
	if err := direct.Delete(ctx, vn1); err != nil {
		t.Fatal(err)
	}
	await("vn-1 CleanupBlocked=True(Referenced)", 10*time.Second, func() bool {
		var got v1alpha1.VirtualNetwork
		if direct.Get(ctx, client.ObjectKeyFromObject(vn1), &got) != nil {
			return false
		}
		blocked := meta.FindStatusCondition(got.Status.Conditions, "CleanupBlocked")
		return blocked != nil && blocked.Status == metav1.ConditionTrue && blocked.Reason == "Referenced"
	})

	var latestRoute v1alpha1.NetworkRoute
	if err := direct.Get(ctx, client.ObjectKeyFromObject(route), &latestRoute); err != nil {
		t.Fatal(err)
	}
	latestRoute.Spec.VirtualNetworkRef = &corev1.LocalObjectReference{Name: "vn-2"}
	if err := direct.Update(ctx, &latestRoute); err != nil {
		t.Fatal(err)
	}
	await("vn-1 deleted promptly after NetworkRoute ref swap", 5*time.Second, func() bool {
		return apierrors.IsNotFound(direct.Get(ctx, client.ObjectKeyFromObject(vn1), new(v1alpha1.VirtualNetwork)))
	})

	// Clean up nr-1 + vn-2 so ns-b conflict test starts clean.
	_ = direct.Delete(ctx, &latestRoute)
	_ = direct.Delete(ctx, vn2)
	await("vn-2 deleted", 10*time.Second, func() bool {
		return apierrors.IsNotFound(direct.Get(ctx, client.ObjectKeyFromObject(vn2), new(v1alpha1.VirtualNetwork)))
	})

	// 2. Cross-namespace VirtualNetwork Conflict resolves promptly on Namespace label removal.
	vnEarlier := &v1alpha1.VirtualNetwork{
		ObjectMeta: metav1.ObjectMeta{Name: "vn-earlier", Namespace: "ns-a"},
		Spec:       v1alpha1.VirtualNetworkSpec{AccountRef: corev1.LocalObjectReference{Name: "acct"}, Name: "vn-shared", DeletionPolicy: v1alpha1.DeletionPolicyOrphan},
	}
	if err := direct.Create(ctx, vnEarlier); err != nil {
		t.Fatal(err)
	}
	await("vn-earlier Accepted=True", 10*time.Second, func() bool {
		var got v1alpha1.VirtualNetwork
		return direct.Get(ctx, client.ObjectKeyFromObject(vnEarlier), &got) == nil &&
			meta.IsStatusConditionTrue(got.Status.Conditions, v1alpha1.PrivateNetworkConditionAccepted)
	})
	vnLater := &v1alpha1.VirtualNetwork{
		ObjectMeta: metav1.ObjectMeta{Name: "vn-later", Namespace: "ns-b"},
		Spec:       v1alpha1.VirtualNetworkSpec{AccountRef: corev1.LocalObjectReference{Name: "acct"}, Name: "vn-shared", DeletionPolicy: v1alpha1.DeletionPolicyOrphan},
	}
	if err := direct.Create(ctx, vnLater); err != nil {
		t.Fatal(err)
	}
	await("vn-later Conflict", 10*time.Second, func() bool {
		var got v1alpha1.VirtualNetwork
		if direct.Get(ctx, client.ObjectKeyFromObject(vnLater), &got) != nil {
			return false
		}
		acc := meta.FindStatusCondition(got.Status.Conditions, v1alpha1.PrivateNetworkConditionAccepted)
		return acc != nil && acc.Status == metav1.ConditionFalse && acc.Reason == "Conflict"
	})

	var nsA corev1.Namespace
	if err := direct.Get(ctx, types.NamespacedName{Name: "ns-a"}, &nsA); err != nil {
		t.Fatal(err)
	}
	nsA.Labels = nil
	if err := direct.Update(ctx, &nsA); err != nil {
		t.Fatal(err)
	}
	await("vn-later Accepted=True after ns-a label removal", 5*time.Second, func() bool {
		var got v1alpha1.VirtualNetwork
		return direct.Get(ctx, client.ObjectKeyFromObject(vnLater), &got) == nil &&
			meta.IsStatusConditionTrue(got.Status.Conditions, v1alpha1.PrivateNetworkConditionAccepted)
	})

	// 3. AccessCustomPage ExternalID immediate delete unblock on AccessApplication update (<30s).
	page := &v1alpha1.AccessCustomPage{
		ObjectMeta: metav1.ObjectMeta{Name: "ext-page", Namespace: "ns-b"},
		Spec: v1alpha1.AccessCustomPageSpec{
			AccountRef:     corev1.LocalObjectReference{Name: "acct"},
			Name:           "ext-page",
			Type:           v1alpha1.AccessCustomPageTypeForbidden,
			HTML:           "<html>blocked</html>",
			DeletionPolicy: v1alpha1.DeletionPolicyDelete,
		},
	}
	if err := direct.Create(ctx, page); err != nil {
		t.Fatal(err)
	}
	var convergedPage v1alpha1.AccessCustomPage
	await("AccessCustomPage Ready=True with CustomPageID", 10*time.Second, func() bool {
		if direct.Get(ctx, client.ObjectKeyFromObject(page), &convergedPage) != nil {
			return false
		}
		return meta.IsStatusConditionTrue(convergedPage.Status.Conditions, "Ready") && convergedPage.Status.CustomPageID != ""
	})
	app := &v1alpha1.AccessApplication{
		ObjectMeta: metav1.ObjectMeta{Name: "app-ext-page", Namespace: "ns-b"},
		Spec: v1alpha1.AccessApplicationSpec{
			AccountRef: corev1.LocalObjectReference{Name: "acct"},
			Type:       v1alpha1.AccessApplicationTypeSelfHosted,
			SelfHosted: &v1alpha1.AccessSelfHostedApplicationSpec{},
			TargetRefs: []gatewayv1.LocalPolicyTargetReferenceWithSectionName{{
				LocalPolicyTargetReference: gatewayv1.LocalPolicyTargetReference{Group: gatewayv1.GroupName, Kind: "Gateway", Name: "missing-gw"},
			}},
			Policies: []v1alpha1.AccessApplicationPolicyReference{{
				ExternalRef: &v1alpha1.AccessApplicationPolicyExternalReference{PolicyID: "ext-pol-1"},
			}},
			Application: v1alpha1.AccessApplicationSettings{
				Name:           "app-ext-page",
				CustomPageRefs: []v1alpha1.AccessCustomPageReference{{ExternalID: convergedPage.Status.CustomPageID}},
			},
		},
	}
	if err := direct.Create(ctx, app); err != nil {
		t.Fatal(err)
	}
	if err := direct.Delete(ctx, page); err != nil {
		t.Fatal(err)
	}
	await("AccessCustomPage CleanupBlocked=True(Referenced)", 10*time.Second, func() bool {
		var got v1alpha1.AccessCustomPage
		if direct.Get(ctx, client.ObjectKeyFromObject(page), &got) != nil {
			return false
		}
		blocked := meta.FindStatusCondition(got.Status.Conditions, "CleanupBlocked")
		return blocked != nil && blocked.Status == metav1.ConditionTrue && blocked.Reason == "Referenced"
	})

	var latestApp v1alpha1.AccessApplication
	if err := direct.Get(ctx, client.ObjectKeyFromObject(app), &latestApp); err != nil {
		t.Fatal(err)
	}
	latestApp.Spec.Application.CustomPageRefs = nil
	if err := direct.Update(ctx, &latestApp); err != nil {
		t.Fatal(err)
	}
	await("AccessCustomPage deleted within 5s after ExternalID removal (well before 30s requeue)", 5*time.Second, func() bool {
		return apierrors.IsNotFound(direct.Get(ctx, client.ObjectKeyFromObject(page), new(v1alpha1.AccessCustomPage)))
	})
}
