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
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	cloudflaresdk "github.com/cloudflare/cloudflare-go/v7"
	routev3 "github.com/envoyproxy/go-control-plane/envoy/config/route/v3"
	"github.com/envoyproxy/go-control-plane/pkg/resource/v3"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"

	v1alpha1 "github.com/isac322/flareway/api/v1alpha1"
	"github.com/isac322/flareway/internal/authz"
	flarecloudflare "github.com/isac322/flareway/internal/cloudflare"
	"github.com/isac322/flareway/internal/dataplane"
	"github.com/isac322/flareway/internal/freshness"
	"github.com/isac322/flareway/internal/ir"
	"github.com/isac322/flareway/internal/xds/translator"
)

func TestReviewFinding1AccessDependencyRecoveryRace(t *testing.T) {
	ctx := context.Background()
	const acctID = "0123456789abcdef0123456789abcdef"

	pol := &v1alpha1.AccessPolicy{
		ObjectMeta: metav1.ObjectMeta{Name: "pol-allow", Namespace: "apps", Generation: 1},
		Spec: v1alpha1.AccessPolicySpec{
			AccountRef: corev1.LocalObjectReference{Name: "acct"},
			Name:       "apps/pol-allow",
			Decision:   v1alpha1.AccessPolicyDecisionAllow,
			Include:    []v1alpha1.AccessRule{{Everyone: &v1alpha1.AccessEveryoneRule{}}},
		},
		Status: v1alpha1.AccessPolicyStatus{
			PolicyID:          "cf-pol-1",
			AppliedGeneration: 1,
			AppliedAccountID:  acctID,
			Conditions: []metav1.Condition{
				{Type: accessApplicationConditionAccepted, Status: metav1.ConditionTrue, Reason: "Accepted", ObservedGeneration: 1},
			},
		},
	}

	h := newAccountOutageHarness(t, pol)
	var acct v1alpha1.CloudflareAccount
	if err := h.kube.Get(ctx, types.NamespacedName{Name: "acct"}, &acct); err != nil {
		t.Fatal(err)
	}
	acct.Spec.Grants[0].AccessPolicyRefs = v1alpha1.GrantPermissionAllowed
	acct.Spec.Grants[0].PlatformObjects = v1alpha1.GrantPermissionAllowed
	if err := h.kube.Update(ctx, &acct); err != nil {
		t.Fatal(err)
	}

	h.appCF.mu.Lock()
	h.appCF.policies["cf-pol-1"] = flarecloudflare.AccessPolicy{ID: "cf-pol-1", Name: "apps/pol-allow", Decision: string(v1alpha1.AccessPolicyDecisionAllow)}
	h.appCF.mu.Unlock()

	var app v1alpha1.AccessApplication
	if err := h.kube.Get(ctx, types.NamespacedName{Namespace: "apps", Name: "app"}, &app); err != nil {
		t.Fatal(err)
	}
	app.Spec.Policies = []v1alpha1.AccessApplicationPolicyReference{{PolicyRef: &v1alpha1.NamespacedLocalObjectReference{Name: "pol-allow"}}}
	if err := h.kube.Update(ctx, &app); err != nil {
		t.Fatal(err)
	}
	h.convergeHealthy(t)

	// Simulate recovery race: CloudflareAccount is already healthy (accountReady=true),
	// while referenced AccessPolicy is momentarily Accepted=False(Pending) at converged generation.
	if err := h.kube.Get(ctx, types.NamespacedName{Namespace: "apps", Name: "pol-allow"}, pol); err != nil {
		t.Fatal(err)
	}
	pol.Status.Conditions = []metav1.Condition{
		{Type: accessApplicationConditionAccepted, Status: metav1.ConditionFalse, Reason: "Pending", ObservedGeneration: 1},
	}
	if err := h.kube.Status().Update(ctx, pol); err != nil {
		t.Fatal(err)
	}

	res, err := h.appR.Reconcile(ctx, ctrl.Request{NamespacedName: types.NamespacedName{Namespace: "apps", Name: "app"}})
	if err != nil {
		t.Fatalf("dependency recovery race returned error: %v", err)
	}
	if res.RequeueAfter != accessApplicationRequeue {
		t.Fatalf("expected RequeueAfter=%v during dependency recovery freeze, got %v", accessApplicationRequeue, res.RequeueAfter)
	}
	if len(listAppAUDSecrets(t, h.kube)) != 1 {
		t.Fatal("dependency recovery race must keep AUD handoff Secret frozen without revocation")
	}
	if err := h.kube.Get(ctx, types.NamespacedName{Namespace: "apps", Name: "app"}, &app); err != nil {
		t.Fatal(err)
	}
	if app.Annotations[accessApplicationRevocationAnnotation] != "" {
		t.Fatalf("expected no revocation latch during dependency recovery race, got %q", app.Annotations[accessApplicationRevocationAnnotation])
	}
	if acc := conditionByType(app.Status.Conditions, accessApplicationConditionAccepted); acc == nil || acc.Status != metav1.ConditionFalse || acc.Reason != "Pending" {
		t.Fatalf("expected Accepted=False(Pending), got %+v", acc)
	}

	// Recover AccessPolicy -> AccessApplication returns cleanly to Programmed=True.
	pol.Status.Conditions = []metav1.Condition{
		{Type: accessApplicationConditionAccepted, Status: metav1.ConditionTrue, Reason: "Accepted", ObservedGeneration: 1},
	}
	if err := h.kube.Status().Update(ctx, pol); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 4; i++ {
		if _, err := h.appR.Reconcile(ctx, ctrl.Request{NamespacedName: types.NamespacedName{Namespace: "apps", Name: "app"}}); err != nil {
			t.Fatalf("recovery app reconcile %d failed: %v", i, err)
		}
		_, _ = h.gwR.Reconcile(ctx, ctrl.Request{NamespacedName: types.NamespacedName{Namespace: "apps", Name: "edge"}})
		_ = h.snapshots.ACK("apps/edge")
		var tun v1alpha1.CloudflareTunnel
		_ = h.kube.Get(ctx, types.NamespacedName{Namespace: "apps", Name: "edge"}, &tun)
		h.gwR.Prober = &staticGatewayProber{version: tun.Status.ConfigVersion.Desired, ready: true}
	}
	if _, err := h.appR.Reconcile(ctx, ctrl.Request{NamespacedName: types.NamespacedName{Namespace: "apps", Name: "app"}}); err != nil {
		t.Fatalf("recovery reconcile failed: %v", err)
	}
	if err := h.kube.Get(ctx, types.NamespacedName{Namespace: "apps", Name: "app"}, &app); err != nil {
		t.Fatal(err)
	}
	if prog := conditionByType(app.Status.Conditions, accessApplicationConditionProgrammed); prog == nil || prog.Status != metav1.ConditionTrue {
		t.Fatalf("expected Programmed=True after dependency recovery, got %+v", prog)
	}
}

func TestReviewFinding2OutageEarlyLocalAuthzAndRuleDeps(t *testing.T) {
	ctx := context.Background()
	const acctID = "0123456789abcdef0123456789abcdef"

	// Part A: AccessPolicy grant revoked while CloudflareAccount is unready -> RefNotPermitted (0 CF calls).
	kubePol, schemePol := accessPolicyTestFixture(t, v1alpha1.GrantPermissionDenied)
	var polAcct v1alpha1.CloudflareAccount
	if err := kubePol.Get(ctx, types.NamespacedName{Name: "account"}, &polAcct); err != nil {
		t.Fatal(err)
	}
	polAcct.Status.Conditions = []metav1.Condition{
		{Type: v1alpha1.CloudflareAccountConditionAccepted, Status: metav1.ConditionFalse, Reason: "CredentialsInvalid"},
		{Type: v1alpha1.CloudflareAccountConditionCredentialsValid, Status: metav1.ConditionFalse, Reason: "CredentialsInvalid"},
	}
	if err := kubePol.Update(ctx, &polAcct); err != nil {
		t.Fatal(err)
	}
	pol := accessPolicyTestObject("pol-ungranted")
	if err := kubePol.Create(ctx, pol); err != nil {
		t.Fatal(err)
	}
	polCF := 0
	polR := &AccessPolicyReconciler{
		Client: kubePol, Scheme: schemePol,
		NewCloudflareClient: func(string, string) (flarecloudflare.AccessAPI, error) {
			polCF++
			return newFakeAccessResourceCloudflare(), nil
		},
	}
	if _, err := polR.Reconcile(ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(pol)}); err == nil || privateErrorReason(err) != authz.ReasonRefNotPermitted {
		t.Fatalf("expected RefNotPermitted error during outage with denied grant, got %v (reason=%q)", err, privateErrorReason(err))
	}
	if polCF != 0 {
		t.Fatalf("expected 0 CF calls, got %d", polCF)
	}
	if err := kubePol.Get(ctx, client.ObjectKeyFromObject(pol), pol); err != nil {
		t.Fatal(err)
	}
	if acc := meta.FindStatusCondition(pol.Status.Conditions, accessApplicationConditionAccepted); acc == nil || acc.Status != metav1.ConditionFalse || acc.Reason != "RefNotPermitted" {
		t.Fatalf("expected AccessPolicy Accepted=False(RefNotPermitted) during outage with missing grant, got %+v", acc)
	}

	// Part B: VirtualNetwork grant revoked while CloudflareAccount is unready -> RefNotPermitted (0 CF calls).
	vnetScheme := virtualNetworkTestScheme(t)
	vnetAcct := virtualNetworkTestAccount()
	vnetAcct.Spec.Grants = nil
	vnetAcct.Status.Conditions = []metav1.Condition{
		{Type: v1alpha1.CloudflareAccountConditionAccepted, Status: metav1.ConditionFalse, Reason: "CredentialsInvalid"},
		{Type: v1alpha1.CloudflareAccountConditionCredentialsValid, Status: metav1.ConditionFalse, Reason: "CredentialsInvalid"},
	}
	vnet := &v1alpha1.VirtualNetwork{
		ObjectMeta: metav1.ObjectMeta{Name: "vnet-a", Namespace: "tenant", Generation: 1, Finalizers: []string{v1alpha1.VirtualNetworkFinalizer}},
		Spec:       v1alpha1.VirtualNetworkSpec{AccountRef: corev1.LocalObjectReference{Name: vnetAcct.Name}, Name: "vnet-a"},
	}
	kubeVNet := fake.NewClientBuilder().WithScheme(vnetScheme).
		WithStatusSubresource(&v1alpha1.VirtualNetwork{}, &v1alpha1.CloudflareAccount{}).
		WithObjects(
			&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "kube-system", UID: "cluster-uid"}},
			&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "tenant", Labels: map[string]string{"tenant": "true"}}},
			&corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: "api-token", Namespace: "tenant"}, Data: map[string][]byte{"token": []byte("tok")}},
			vnetAcct, vnet,
		).Build()
	vnetCF := 0
	vnetR := &VirtualNetworkReconciler{
		Client: kubeVNet, Scheme: vnetScheme,
		NewCloudflareClient: func(string, string) (flarecloudflare.NetworkAPI, error) {
			vnetCF++
			return nil, nil
		},
	}
	if _, err := vnetR.Reconcile(ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(vnet)}); err != nil && !strings.Contains(err.Error(), "RefNotPermitted") {
		t.Fatalf("unexpected VirtualNetwork reconcile error: %v", err)
	}
	if vnetCF != 0 {
		t.Fatalf("expected 0 CF calls, got %d", vnetCF)
	}
	if err := kubeVNet.Get(ctx, client.ObjectKeyFromObject(vnet), vnet); err != nil {
		t.Fatal(err)
	}
	if acc := meta.FindStatusCondition(vnet.Status.Conditions, v1alpha1.PrivateNetworkConditionAccepted); acc == nil || acc.Status != metav1.ConditionFalse || acc.Reason != "RefNotPermitted" {
		t.Fatalf("expected VirtualNetwork Accepted=False(RefNotPermitted) during outage with revoked grant, got %+v", acc)
	}

	// Part C: AccessPolicy referencing an AccessGroup whose grant is revoked during outage
	// causes AccessApplication to fail closed and revoke AUD immediately.
	grp := &v1alpha1.AccessGroup{
		ObjectMeta: metav1.ObjectMeta{Name: "grp-1", Namespace: "grp-ns", Generation: 1},
		Spec: v1alpha1.AccessGroupSpec{
			AccountRef: corev1.LocalObjectReference{Name: "acct"},
			Name:       "grp-1",
			Include:    []v1alpha1.AccessRule{{Everyone: &v1alpha1.AccessEveryoneRule{}}},
		},
		Status: v1alpha1.AccessGroupStatus{
			GroupID:           "cf-grp-1",
			ObservedGeneration: 1,
			AppliedGeneration: 1,
			AppliedAccountID:  acctID,
			Conditions:        []metav1.Condition{{Type: accessApplicationConditionAccepted, Status: metav1.ConditionTrue, Reason: "Accepted", ObservedGeneration: 1}},
		},
	}
	polWithGroup := &v1alpha1.AccessPolicy{
		ObjectMeta: metav1.ObjectMeta{Name: "pol-grp", Namespace: "apps", Generation: 1},
		Spec: v1alpha1.AccessPolicySpec{
			AccountRef: corev1.LocalObjectReference{Name: "acct"},
			Name:       "apps/pol-grp",
			Decision:   v1alpha1.AccessPolicyDecisionAllow,
			Include:    []v1alpha1.AccessRule{{Group: &v1alpha1.AccessGroupRule{GroupRef: v1alpha1.AccessObjectReference{Namespace: "grp-ns", Name: "grp-1"}}}},
		},
		Status: v1alpha1.AccessPolicyStatus{
			PolicyID:          "cf-pol-grp",
			AppliedGeneration: 1,
			AppliedAccountID:  acctID,
			Conditions:        []metav1.Condition{{Type: accessApplicationConditionAccepted, Status: metav1.ConditionTrue, Reason: "Accepted", ObservedGeneration: 1}},
		},
	}
	h := newAccountOutageHarness(t,
		&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "grp-ns", Labels: map[string]string{"grp": "true"}}},
		grp,
		polWithGroup,
	)
	var appAcct v1alpha1.CloudflareAccount
	if err := h.kube.Get(ctx, types.NamespacedName{Name: "acct"}, &appAcct); err != nil {
		t.Fatal(err)
	}
	appAcct.Spec.Grants[0].NamespaceSelector = metav1.LabelSelector{MatchLabels: map[string]string{"kubernetes.io/metadata.name": "apps"}}
	appAcct.Spec.Grants[0].AccessPolicyRefs = v1alpha1.GrantPermissionAllowed
	appAcct.Spec.Grants[0].PlatformObjects = v1alpha1.GrantPermissionAllowed
	appAcct.Spec.Grants = append(appAcct.Spec.Grants, v1alpha1.CloudflareAccountGrant{
		NamespaceSelector: metav1.LabelSelector{MatchLabels: map[string]string{"grp": "true"}},
		PlatformObjects:   v1alpha1.GrantPermissionAllowed,
	})
	if err := h.kube.Update(ctx, &appAcct); err != nil {
		t.Fatal(err)
	}
	h.appCF.mu.Lock()
	h.appCF.policies["cf-pol-grp"] = flarecloudflare.AccessPolicy{ID: "cf-pol-grp", Name: "apps/pol-grp", Decision: string(v1alpha1.AccessPolicyDecisionAllow)}
	h.appCF.mu.Unlock()
	var app v1alpha1.AccessApplication
	_ = h.kube.Get(ctx, types.NamespacedName{Namespace: "apps", Name: "app"}, &app)
	app.Spec.Policies = []v1alpha1.AccessApplicationPolicyReference{{PolicyRef: &v1alpha1.NamespacedLocalObjectReference{Name: "pol-grp"}}}
	if err := h.kube.Update(ctx, &app); err != nil {
		t.Fatal(err)
	}
	h.convergeHealthy(t)

	// Trigger account outage and set policy Pending while revoking grp-ns grant.
	h.acctCF.mu.Lock()
	h.acctCF.verifyErr = &cloudflaresdk.Error{StatusCode: http.StatusUnauthorized}
	h.acctCF.mu.Unlock()
	if _, err := h.acctR.Reconcile(ctx, ctrl.Request{NamespacedName: types.NamespacedName{Name: "acct"}}); err != nil {
		t.Fatal(err)
	}
	if err := h.kube.Get(ctx, types.NamespacedName{Namespace: "apps", Name: "pol-grp"}, polWithGroup); err != nil {
		t.Fatal(err)
	}
	polWithGroup.Status.Conditions = []metav1.Condition{{Type: accessApplicationConditionAccepted, Status: metav1.ConditionFalse, Reason: "Pending", ObservedGeneration: 1}}
	if err := h.kube.Status().Update(ctx, polWithGroup); err != nil {
		t.Fatal(err)
	}
	if err := h.kube.Get(ctx, types.NamespacedName{Namespace: "grp-ns", Name: "grp-1"}, grp); err != nil {
		t.Fatal(err)
	}
	grp.Status.Conditions = []metav1.Condition{{Type: accessApplicationConditionAccepted, Status: metav1.ConditionFalse, Reason: "Pending", ObservedGeneration: 1}}
	if err := h.kube.Update(ctx, grp); err != nil {
		t.Fatal(err)
	}
	if err := h.kube.Get(ctx, types.NamespacedName{Name: "acct"}, &appAcct); err != nil {
		t.Fatal(err)
	}
	appAcct.Spec.Grants = appAcct.Spec.Grants[:1] // revoke grp-ns PlatformObjects grant
	if err := h.kube.Update(ctx, &appAcct); err != nil {
		t.Fatal(err)
	}
	if _, err := h.appR.Reconcile(ctx, ctrl.Request{NamespacedName: types.NamespacedName{Namespace: "apps", Name: "app"}}); err != nil {
		t.Fatal(err)
	}
	if len(listAppAUDSecrets(t, h.kube)) != 0 {
		t.Fatal("revoking AccessGroup namespace grant during outage must fail closed and delete AUD Secret")
	}
}

func TestReviewFinding3LegacyAccountStaleGenerationRejected(t *testing.T) {
	ctx := context.Background()
	h := newAccountOutageHarness(t)
	h.convergeHealthy(t)

	var acct v1alpha1.CloudflareAccount
	if err := h.kube.Get(ctx, types.NamespacedName{Name: "acct"}, &acct); err != nil {
		t.Fatal(err)
	}
	acct.Generation = 2
	if err := h.kube.Update(ctx, &acct); err != nil {
		t.Fatal(err)
	}
	// Simulate legacy v0.6.0 account status (empty Verified.AccountID) with stale Accepted.ObservedGeneration=1.
	acct.Status.Verified.AccountID = ""
	acct.Status.Conditions = []metav1.Condition{
		{Type: v1alpha1.CloudflareAccountConditionAccepted, Status: metav1.ConditionFalse, Reason: "CredentialsInvalid", ObservedGeneration: 1},
		{Type: v1alpha1.CloudflareAccountConditionCredentialsValid, Status: metav1.ConditionFalse, Reason: "CredentialsInvalid", ObservedGeneration: 1},
	}
	if err := h.kube.Status().Update(ctx, &acct); err != nil {
		t.Fatal(err)
	}

	if _, err := h.appR.Reconcile(ctx, ctrl.Request{NamespacedName: types.NamespacedName{Namespace: "apps", Name: "app"}}); err != nil {
		t.Fatal(err)
	}
	if len(listAppAUDSecrets(t, h.kube)) != 0 {
		t.Fatal("legacy status with empty Verified.AccountID and stale Accepted.ObservedGeneration must not freeze LKG")
	}
}

func TestReviewFinding4AUDSecretAccountIDBindingAndCrossAccountFreeze(t *testing.T) {
	ctx := context.Background()
	const acctID = "0123456789abcdef0123456789abcdef"

	// Part A: AUD handoff Secret records AccountID and rejects mismatched handoff AccountID on outage.
	h := newAccountOutageHarness(t)
	h.convergeHealthy(t)

	secrets := listAppAUDSecrets(t, h.kube)
	if len(secrets) != 1 {
		t.Fatalf("expected 1 AUD secret, got %d", len(secrets))
	}
	if got := string(secrets[0].Data[v1alpha1.AccessApplicationAccountIDSecretKey]); got != acctID {
		t.Fatalf("AUD secret accountId = %q, want %q", got, acctID)
	}

	h.acctCF.mu.Lock()
	h.acctCF.verifyErr = &cloudflaresdk.Error{StatusCode: http.StatusUnauthorized}
	h.acctCF.mu.Unlock()
	if _, err := h.acctR.Reconcile(ctx, ctrl.Request{NamespacedName: types.NamespacedName{Name: "acct"}}); err != nil {
		t.Fatal(err)
	}

	secrets[0].Data[v1alpha1.AccessApplicationAccountIDSecretKey] = []byte("ffffffffffffffffffffffffffffffff")
	if err := h.kube.Update(ctx, &secrets[0]); err != nil {
		t.Fatal(err)
	}
	if _, err := h.appR.Reconcile(ctx, ctrl.Request{NamespacedName: types.NamespacedName{Namespace: "apps", Name: "app"}}); err != nil {
		t.Fatal(err)
	}
	if len(listAppAUDSecrets(t, h.kube)) != 0 {
		t.Fatal("AUD handoff Secret bound to a different accountId must not freeze during outage")
	}

	// Part B: Mismatched CloudflareTunnel.Status.AccountID prevents LKG freeze during outage.
	h2 := newAccountOutageHarness(t)
	h2.convergeHealthy(t)
	h2.acctCF.mu.Lock()
	h2.acctCF.verifyErr = &cloudflaresdk.Error{StatusCode: http.StatusUnauthorized}
	h2.acctCF.mu.Unlock()
	if _, err := h2.acctR.Reconcile(ctx, ctrl.Request{NamespacedName: types.NamespacedName{Name: "acct"}}); err != nil {
		t.Fatal(err)
	}
	var tun v1alpha1.CloudflareTunnel
	if err := h2.kube.Get(ctx, types.NamespacedName{Namespace: "apps", Name: "edge"}, &tun); err != nil {
		t.Fatal(err)
	}
	tun.Status.AccountID = "ffffffffffffffffffffffffffffffff"
	if err := h2.kube.Status().Update(ctx, &tun); err != nil {
		t.Fatal(err)
	}
	if _, err := h2.appR.Reconcile(ctx, ctrl.Request{NamespacedName: types.NamespacedName{Namespace: "apps", Name: "app"}}); err != nil {
		t.Fatal(err)
	}
	if len(listAppAUDSecrets(t, h2.kube)) != 0 {
		t.Fatal("tunnel bound to a different AccountID must not allow AccessApplication LKG freeze")
	}
}

func TestReviewFinding5TeardownTunnelLocal403DuringOutage(t *testing.T) {
	ctx := context.Background()
	h := newAccountOutageHarness(t)
	h.convergeHealthy(t)

	// Mark account unavailable.
	h.acctCF.mu.Lock()
	h.acctCF.verifyErr = &cloudflaresdk.Error{StatusCode: http.StatusUnauthorized}
	h.acctCF.mu.Unlock()
	if _, err := h.acctR.Reconcile(ctx, ctrl.Request{NamespacedName: types.NamespacedName{Name: "acct"}}); err != nil {
		t.Fatal(err)
	}

	// Put tunnel into Teardown (teardown annotation + DeletionTimestamp with finalizer kept).
	var tun v1alpha1.CloudflareTunnel
	if err := h.kube.Get(ctx, types.NamespacedName{Namespace: "apps", Name: "edge"}, &tun); err != nil {
		t.Fatal(err)
	}
	if tun.Annotations == nil {
		tun.Annotations = make(map[string]string)
	}
	tun.Annotations[v1alpha1.CloudflareTunnelTeardownAnnotation] = "true"
	if len(tun.Finalizers) == 0 {
		tun.Finalizers = []string{v1alpha1.CloudflareTunnelFinalizer}
	}
	if err := h.kube.Update(ctx, &tun); err != nil {
		t.Fatal(err)
	}
	if err := h.kube.Delete(ctx, &tun); err != nil {
		t.Fatal(err)
	}

	cfFactoryBefore := *h.gwCalls
	cfAPIBefore := len(h.gwAPI.calls)
	res1, err := h.gwR.Reconcile(ctx, ctrl.Request{NamespacedName: types.NamespacedName{Namespace: "apps", Name: "edge"}})
	if err != nil {
		t.Fatalf("teardown gateway reconcile during outage returned error: %v", err)
	}
	if *h.gwCalls != cfFactoryBefore || len(h.gwAPI.calls) != cfAPIBefore {
		t.Fatalf("expected 0 Cloudflare API calls on teardown during outage, got factory=%d api=%d", *h.gwCalls-cfFactoryBefore, len(h.gwAPI.calls)-cfAPIBefore)
	}
	if !xdsHasDirect403ForHost(t, h.snapshots, "apps/edge", "app.example.com") {
		t.Fatal("teardown tunnel during outage must publish Envoy 403 deny snapshot")
	}
	if res1.RequeueAfter == 0 {
		t.Fatal("expected RequeueAfter > 0 while local Envoy teardown deny ACK is pending")
	}

	// Simulate Envoy ACK of the teardown deny snapshot -> next reconcile settles status.hostnames=Blocked and stops requeuing.
	if err := h.snapshots.ACK("apps/edge"); err != nil {
		t.Fatal(err)
	}
	res2, err := h.gwR.Reconcile(ctx, ctrl.Request{NamespacedName: types.NamespacedName{Namespace: "apps", Name: "edge"}})
	if err != nil {
		t.Fatalf("post-ACK teardown gateway reconcile returned error: %v", err)
	}
	if res2.RequeueAfter != 0 {
		t.Fatalf("expected watch-driven RequeueAfter=0 after local Envoy teardown ACK, got %v", res2.RequeueAfter)
	}
	if err := h.kube.Get(ctx, types.NamespacedName{Namespace: "apps", Name: "edge"}, &tun); err != nil {
		t.Fatal(err)
	}
	if cfg := meta.FindStatusCondition(tun.Status.Conditions, v1alpha1.CloudflareTunnelConditionConfigApplied); cfg == nil || cfg.Status != metav1.ConditionFalse || cfg.Reason != "AccountUnavailable" {
		t.Fatalf("expected ConfigApplied=False(AccountUnavailable), got %+v", cfg)
	}
	if len(tun.Status.Hostnames) == 0 || tun.Status.Hostnames[0].Guard != v1alpha1.HostnameGuardBlocked {
		t.Fatalf("expected Blocked hostnames after local Envoy teardown ACK, got %+v", tun.Status.Hostnames)
	}
}

func TestReviewFinding6DeviceSettingsFallbackCacheAndPerListenerProof(t *testing.T) {
	ctx := context.Background()
	scheme := tunnelFreshnessScheme(t)
	account := privatePrerequisiteAccount("tenant", true)
	account.Spec.Grants[0].PrivateRoutes = &v1alpha1.CloudflarePrivateRouteGrant{
		HostnameRouteSelector: &metav1.LabelSelector{},
		NetworkRouteSelector:  &metav1.LabelSelector{},
	}
	account.Generation = 1
	account.Status.Verified.AccountID = account.Spec.AccountID
	tunnel := &v1alpha1.CloudflareTunnel{
		ObjectMeta: metav1.ObjectMeta{Name: "tunnel", Namespace: "tenant"},
		Spec: v1alpha1.CloudflareTunnelSpec{
			AccountRef: corev1.LocalObjectReference{Name: account.Name}, ManagementPolicy: v1alpha1.ManagementPolicyManaged,
			Listeners: []v1alpha1.CloudflareTunnelListener{
				{Name: "private", Exposure: v1alpha1.ExposurePrivate, VirtualNetworkRef: &corev1.LocalObjectReference{Name: "prod"}},
				{Name: "private-new", Exposure: v1alpha1.ExposurePrivate, VirtualNetworkRef: &corev1.LocalObjectReference{Name: "prod"}},
			},
		},
		Status: v1alpha1.CloudflareTunnelStatus{
			TunnelID: "tunnel-id", AccountID: account.Spec.AccountID, OwnershipVerified: true,
			ConfigVersion: v1alpha1.CloudflareTunnelConfigVersion{Desired: 2, Applied: 2},
			Listeners:     []v1alpha1.CloudflareTunnelListenerStatus{{Name: "private", Exposure: v1alpha1.ExposurePrivate}},
			Hostnames: []v1alpha1.CloudflareTunnelHostnameStatus{{
				Hostname: "private.internal.example", ProtectionDomain: "private", Guard: v1alpha1.HostnameGuardForwarding, AppliedVersion: 2,
			}},
		},
	}
	vnets := []v1alpha1.VirtualNetwork{{
		ObjectMeta: metav1.ObjectMeta{Name: "prod", Namespace: "tenant", Generation: 1},
		Spec:       v1alpha1.VirtualNetworkSpec{AccountRef: corev1.LocalObjectReference{Name: account.Name}},
		Status: v1alpha1.VirtualNetworkStatus{
			VirtualNetworkID: "vnet-prod", ObservedGeneration: 1,
			AppliedGeneration: 1, AppliedAccountID: account.Spec.AccountID,
			Conditions: []metav1.Condition{{Type: v1alpha1.PrivateNetworkConditionAccepted, Status: metav1.ConditionFalse, Reason: "Pending", ObservedGeneration: 1}},
		},
	}}
	routes := []v1alpha1.HostnameRoute{{
		ObjectMeta: metav1.ObjectMeta{Name: "priv-hr", Namespace: "tenant", Generation: 1},
		Spec: v1alpha1.HostnameRouteSpec{
			AccountRef: corev1.LocalObjectReference{Name: account.Name}, Hostname: "private.internal.example",
			TunnelRef: v1alpha1.TunnelReference{Name: "tunnel"},
		},
		Status: v1alpha1.HostnameRouteStatus{
			RouteID: "hr-1", ObservedGeneration: 1,
			Applied:    v1alpha1.HostnameRouteAppliedStatus{ObservedGeneration: 1, AccountID: account.Spec.AccountID, Hostname: "private.internal.example", TunnelID: "tunnel-id"},
			Conditions: []metav1.Condition{{Type: v1alpha1.PrivateNetworkConditionAccepted, Status: metav1.ConditionFalse, Reason: "Pending", ObservedGeneration: 1}},
		},
	}}
	apps := []v1alpha1.AccessApplication{{
		ObjectMeta: metav1.ObjectMeta{Name: "priv-app", Namespace: "tenant"},
		Spec:       v1alpha1.AccessApplicationSpec{OriginJWT: v1alpha1.AccessOriginJWTSpec{AssumeGatewayTLSDecryption: true}},
	}}
	namespaces := []corev1.Namespace{{ObjectMeta: metav1.ObjectMeta{Name: "tenant", Labels: map[string]string{"tenant": "true"}}}}
	kube := fake.NewClientBuilder().WithScheme(scheme).WithObjects(
		&namespaces[0],
		&corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: "token", Namespace: "tenant"}, Data: map[string][]byte{"token": []byte("tok")}},
	).Build()
	factoryCalls := 0
	r := &GatewayReconciler{
		Client: kube, Scheme: scheme,
		CloudflareFactory: gatewayCloudflareFactory{api: &privatePrerequisiteAPI{}, calls: &factoryCalls},
	}

	// Healthy pass caches GetDeviceSettings output.
	if _, msg, fallback, fromCache, err := r.privateDeviceSettingsForTunnel(ctx, account, tunnel); err != nil || msg != "" || !fallback || fromCache {
		t.Fatalf("healthy GetDeviceSettings fallback failed: msg=%q fallback=%t fromCache=%t err=%v", msg, fallback, fromCache, err)
	}
	if factoryCalls != 1 {
		t.Fatalf("expected 1 CF factory call during healthy DeviceSettings read, got %d", factoryCalls)
	}

	// Outage pass uses cached DeviceSettings with 0 CF calls, preserves converged "private", blocks unprovisioned "private-new".
	account.Status.Conditions = []metav1.Condition{
		{Type: v1alpha1.CloudflareAccountConditionAccepted, Status: metav1.ConditionFalse, Reason: "CredentialsInvalid"},
		{Type: v1alpha1.CloudflareAccountConditionCredentialsValid, Status: metav1.ConditionFalse, Reason: "CredentialsInvalid"},
	}
	gw := &ir.Gateway{
		Key: types.NamespacedName{Namespace: "tenant", Name: "gateway"},
		Listeners: []ir.Listener{
			{Name: "private", Hostname: "private.internal.example", Port: 443, EnvoyPort: 443, Protocol: "HTTPS", Exposure: ir.ExposurePrivate, Binding: ir.ListenerBindingLoopback},
			{Name: "private-new", Hostname: "new.internal.example", Port: 443, EnvoyPort: 8443, Protocol: "HTTPS", Exposure: ir.ExposurePrivate, Binding: ir.ListenerBindingLoopback},
		},
		Domains: []ir.ProtectionDomain{
			{Name: "private", ListenerName: "private", EnvoyPort: 443, Protected: true, Guard: ir.GuardForwarding, Access: &ir.AccessGuard{AUDs: []string{"aud"}, AuthDomain: "team.cloudflareaccess.com", TeamName: "team"}},
			{Name: "private-new", ListenerName: "private-new", EnvoyPort: 8443, Protected: true, Guard: ir.GuardForwarding, Access: &ir.AccessGuard{AUDs: []string{"aud"}, AuthDomain: "team.cloudflareaccess.com", TeamName: "team"}},
		},
	}
	state, err := r.reconcilePrivatePrerequisites(ctx, gw, tunnel, account, privateInputsView(namespaces, vnets, nil, routes, apps))
	if err != nil {
		t.Fatal(err)
	}
	if factoryCalls != 1 {
		t.Fatalf("expected 0 extra CF calls during outage cache hit, got factoryCalls=%d", factoryCalls)
	}
	if gw.Domains[0].Guard != ir.GuardForwarding {
		t.Fatalf("converged private listener must stay Forwarding via DeviceSettings cache, got guard=%v state=%#v", gw.Domains[0].Guard, state)
	}
	if gw.Domains[1].Guard != ir.GuardBlocked || state.Listeners["private-new"] == "" {
		t.Fatalf("unprovisioned private-new listener must fail closed, got guard=%v listeners=%+v", gw.Domains[1].Guard, state.Listeners)
	}
}

func TestReviewFinding7DependencyAppliedGenerationAndDefaultSwitch(t *testing.T) {
	ctx := context.Background()
	scheme := tunnelFreshnessScheme(t)
	account := privatePrerequisiteAccount("tenant", true)
	account.Generation = 1
	account.Status.Verified.AccountID = account.Spec.AccountID
	account.Status.Conditions = []metav1.Condition{
		{Type: v1alpha1.CloudflareAccountConditionAccepted, Status: metav1.ConditionFalse, Reason: "CredentialsInvalid", ObservedGeneration: 1},
	}
	tunnel := &v1alpha1.CloudflareTunnel{
		ObjectMeta: metav1.ObjectMeta{Name: "tunnel", Namespace: "tenant"},
		Spec: v1alpha1.CloudflareTunnelSpec{
			AccountRef: corev1.LocalObjectReference{Name: account.Name}, ManagementPolicy: v1alpha1.ManagementPolicyManaged,
			Listeners: []v1alpha1.CloudflareTunnelListener{{Name: "private", Exposure: v1alpha1.ExposurePrivate, VirtualNetworkRef: &corev1.LocalObjectReference{Name: "prod"}}},
		},
		Status: v1alpha1.CloudflareTunnelStatus{TunnelID: "tunnel-id", AccountID: account.Spec.AccountID, OwnershipVerified: true},
	}
	enabled := true
	ds := &v1alpha1.DeviceSettings{
		ObjectMeta: metav1.ObjectMeta{Name: "default", Namespace: "tenant", Generation: 2},
		Spec:       v1alpha1.DeviceSettingsSpec{AccountRef: corev1.LocalObjectReference{Name: account.Name}},
		Status: v1alpha1.DeviceSettingsStatus{
			ObservedGeneration: 2, AppliedGeneration: 1, AppliedAccountID: account.Spec.AccountID,
			Observed:   v1alpha1.DeviceSettingsValues{GatewayProxyEnabled: &enabled, GatewayUDPProxyEnabled: &enabled},
			Conditions: []metav1.Condition{{Type: v1alpha1.DeviceSettingsConditionAccepted, Status: metav1.ConditionFalse, Reason: "Pending", ObservedGeneration: 2}},
		},
	}
	namespaces := []corev1.Namespace{{ObjectMeta: metav1.ObjectMeta{Name: "tenant", Labels: map[string]string{"tenant": "true"}}}}
	kube := fake.NewClientBuilder().WithScheme(scheme).WithObjects(&namespaces[0], ds).Build()
	factoryCalls := 0
	r := &GatewayReconciler{
		Client: kube, Scheme: scheme,
		CloudflareFactory: gatewayCloudflareFactory{api: &privatePrerequisiteAPI{}, calls: &factoryCalls},
	}

	// Unapplied DeviceSettings spec edit (AppliedGeneration=1 < Generation=2) must reject Pending LKG.
	if _, msg, _, _, err := r.privateDeviceSettingsForTunnel(ctx, account, tunnel); err != nil || msg == "" {
		t.Fatalf("expected DeviceSettings with AppliedGeneration < Generation to fail closed, got msg=%q err=%v", msg, err)
	}

	// Unapplied IsDefault change on VirtualNetwork must reject Pending LKG.
	vnets := []v1alpha1.VirtualNetwork{{
		ObjectMeta: metav1.ObjectMeta{Name: "prod", Namespace: "tenant", Generation: 1},
		Spec:       v1alpha1.VirtualNetworkSpec{AccountRef: corev1.LocalObjectReference{Name: account.Name}, IsDefault: true},
		Status: v1alpha1.VirtualNetworkStatus{
			VirtualNetworkID: "vnet-prod", IsDefault: false,
			ObservedGeneration: 1, AppliedGeneration: 1, AppliedAccountID: account.Spec.AccountID,
			Conditions: []metav1.Condition{{Type: v1alpha1.PrivateNetworkConditionAccepted, Status: metav1.ConditionFalse, Reason: "Pending", ObservedGeneration: 1}},
		},
	}}
	if r.privateListenerHasReadyVNetForInputs("private", tunnel, account, privateInputsView(namespaces, vnets, nil, nil, nil)) {
		t.Fatal("VirtualNetwork with Status.IsDefault != Spec.IsDefault must not be reused as Pending LKG")
	}

	// Mismatched Applied.AccountID on HostnameRoute must reject Pending LKG.
	hr := &v1alpha1.HostnameRoute{
		ObjectMeta: metav1.ObjectMeta{Name: "priv-hr", Namespace: "tenant", Generation: 1},
		Spec:       v1alpha1.HostnameRouteSpec{AccountRef: corev1.LocalObjectReference{Name: account.Name}, Hostname: "private.internal.example"},
		Status: v1alpha1.HostnameRouteStatus{
			RouteID: "hr-1", ObservedGeneration: 1,
			Applied:    v1alpha1.HostnameRouteAppliedStatus{ObservedGeneration: 1, AccountID: "ffffffffffffffffffffffffffffffff", Hostname: "private.internal.example", TunnelID: "tunnel-id"},
			Conditions: []metav1.Condition{{Type: v1alpha1.PrivateNetworkConditionAccepted, Status: metav1.ConditionFalse, Reason: "Pending", ObservedGeneration: 1}},
		},
	}
	if currentHostnameRouteAppliedForAccount(hr, account, namespaces, "", true) {
		t.Fatal("HostnameRoute with mismatched Applied.AccountID must fail closed during outage")
	}
}

func TestReviewFinding9PreservesDriftDetectedDuringAccountOutage(t *testing.T) {
	ctx := context.Background()
	h := newAccountOutageHarness(t)
	h.convergeHealthy(t)

	// Record DriftDetected=True prior to outage.
	var tun v1alpha1.CloudflareTunnel
	if err := h.kube.Get(ctx, types.NamespacedName{Namespace: "apps", Name: "edge"}, &tun); err != nil {
		t.Fatal(err)
	}
	meta.SetStatusCondition(&tun.Status.Conditions, gatewayTunnelCondition(&tun, v1alpha1.CloudflareTunnelConditionDriftDetected, metav1.ConditionTrue, "OutOfBandChangeDetected", "prior drift detected before outage", metav1.Now()))
	if err := h.kube.Status().Update(ctx, &tun); err != nil {
		t.Fatal(err)
	}

	// Trigger outage and reconcile Gateway.
	h.acctCF.mu.Lock()
	h.acctCF.verifyErr = &cloudflaresdk.Error{StatusCode: http.StatusUnauthorized}
	h.acctCF.mu.Unlock()
	if _, err := h.acctR.Reconcile(ctx, ctrl.Request{NamespacedName: types.NamespacedName{Name: "acct"}}); err != nil {
		t.Fatal(err)
	}
	if _, err := h.gwR.Reconcile(ctx, ctrl.Request{NamespacedName: types.NamespacedName{Namespace: "apps", Name: "edge"}}); err != nil {
		t.Fatal(err)
	}

	if err := h.kube.Get(ctx, types.NamespacedName{Namespace: "apps", Name: "edge"}, &tun); err != nil {
		t.Fatal(err)
	}
	drift := meta.FindStatusCondition(tun.Status.Conditions, v1alpha1.CloudflareTunnelConditionDriftDetected)
	if drift == nil || drift.Status != metav1.ConditionTrue || drift.Reason != "OutOfBandChangeDetected" {
		t.Fatalf("expected DriftDetected=True preserved verbatim during AccountUnavailable, got %+v", drift)
	}
	cfg := meta.FindStatusCondition(tun.Status.Conditions, v1alpha1.CloudflareTunnelConditionConfigApplied)
	if cfg == nil || cfg.Status != metav1.ConditionFalse || cfg.Reason != "AccountUnavailable" {
		t.Fatalf("expected ConfigApplied=False(AccountUnavailable), got %+v", cfg)
	}
}

func TestSecondReviewFinding1LegacyV061AUDHandoffOutageAndHealthyBackfill(t *testing.T) {
	ctx := context.Background()
	h := newAccountOutageHarness(t)
	h.convergeHealthy(t)

	// Subcase A: an AUD handoff Secret missing accountId must fail closed during outage
	// even if status.verified.accountId is empty on CloudflareAccount.
	secrets := listAppAUDSecrets(t, h.kube)
	if len(secrets) != 1 {
		t.Fatalf("expected 1 AUD handoff Secret, got %d", len(secrets))
	}
	legacySecret := secrets[0].DeepCopy()
	delete(legacySecret.Data, v1alpha1.AccessApplicationAccountIDSecretKey)
	if err := h.kube.Update(ctx, legacySecret); err != nil {
		t.Fatal(err)
	}
	var acct v1alpha1.CloudflareAccount
	if err := h.kube.Get(ctx, types.NamespacedName{Name: "acct"}, &acct); err != nil {
		t.Fatal(err)
	}
	acct.Status.Verified.AccountID = ""
	if err := h.kube.Status().Update(ctx, &acct); err != nil {
		t.Fatal(err)
	}

	h.acctCF.mu.Lock()
	h.acctCF.verifyErr = &cloudflaresdk.Error{StatusCode: http.StatusUnauthorized}
	h.acctCF.mu.Unlock()
	if _, err := h.acctR.Reconcile(ctx, ctrl.Request{NamespacedName: types.NamespacedName{Name: "acct"}}); err != nil {
		t.Fatal(err)
	}
	if _, err := h.appR.Reconcile(ctx, ctrl.Request{NamespacedName: types.NamespacedName{Namespace: "apps", Name: "app"}}); err != nil {
		t.Fatal(err)
	}
	var app v1alpha1.AccessApplication
	if err := h.kube.Get(ctx, types.NamespacedName{Namespace: "apps", Name: "app"}, &app); err != nil {
		t.Fatal(err)
	}
	if app.Annotations[accessApplicationRevocationAnnotation] == "" || len(listAppAUDSecrets(t, h.kube)) != 0 {
		t.Fatalf("empty-accountId AUD handoff during outage must fail closed with revocation, got latch=%q secrets=%d", app.Annotations[accessApplicationRevocationAnnotation], len(listAppAUDSecrets(t, h.kube)))
	}

	// Subcase B: once recovered and reconciled cleanly, Gateway publishes Blocked ack -> healthy reconcile
	// backfills accountId into the AUD Secret, and a subsequent outage freezes cleanly.
	h2 := newAccountOutageHarness(t)
	h2.convergeHealthy(t)
	s2 := listAppAUDSecrets(t, h2.kube)
	legacy2 := s2[0].DeepCopy()
	delete(legacy2.Data, v1alpha1.AccessApplicationAccountIDSecretKey)
	if err := h2.kube.Update(ctx, legacy2); err != nil {
		t.Fatal(err)
	}
	if _, err := h2.appR.Reconcile(ctx, ctrl.Request{NamespacedName: types.NamespacedName{Namespace: "apps", Name: "app"}}); err != nil {
		t.Fatal(err)
	}
	updatedSecrets := listAppAUDSecrets(t, h2.kube)
	if len(updatedSecrets) != 1 || string(updatedSecrets[0].Data[v1alpha1.AccessApplicationAccountIDSecretKey]) != acct.Spec.AccountID {
		t.Fatalf("expected healthy reconcile to backfill accountId=%q into AUD Secret, got %v", acct.Spec.AccountID, updatedSecrets)
	}
	h2.acctCF.mu.Lock()
	h2.acctCF.verifyErr = &cloudflaresdk.Error{StatusCode: http.StatusUnauthorized}
	h2.acctCF.mu.Unlock()
	if _, err := h2.acctR.Reconcile(ctx, ctrl.Request{NamespacedName: types.NamespacedName{Name: "acct"}}); err != nil {
		t.Fatal(err)
	}
	if _, err := h2.appR.Reconcile(ctx, ctrl.Request{NamespacedName: types.NamespacedName{Namespace: "apps", Name: "app"}}); err != nil {
		t.Fatal(err)
	}
	var app2 v1alpha1.AccessApplication
	if err := h2.kube.Get(ctx, types.NamespacedName{Namespace: "apps", Name: "app"}, &app2); err != nil {
		t.Fatal(err)
	}
	if app2.Annotations[accessApplicationRevocationAnnotation] != "" || len(listAppAUDSecrets(t, h2.kube)) != 1 {
		t.Fatalf("backfilled AUD handoff should freeze cleanly on subsequent outage, got latch=%q", app2.Annotations[accessApplicationRevocationAnnotation])
	}
}

func TestSecondReviewFinding2HardFailureOverridesPendingDependency(t *testing.T) {
	ctx := context.Background()
	const acctID = "0123456789abcdef0123456789abcdef"

	polPending := &v1alpha1.AccessPolicy{
		ObjectMeta: metav1.ObjectMeta{Name: "pol-pending", Namespace: "apps", Generation: 1},
		Spec: v1alpha1.AccessPolicySpec{
			AccountRef: corev1.LocalObjectReference{Name: "acct"},
			Name:       "apps/pol-pending",
			Decision:   v1alpha1.AccessPolicyDecisionAllow,
			Include:    []v1alpha1.AccessRule{{Everyone: &v1alpha1.AccessEveryoneRule{}}},
		},
		Status: v1alpha1.AccessPolicyStatus{
			PolicyID: "cf-pol-pending", AppliedGeneration: 1, AppliedAccountID: acctID,
			Conditions: []metav1.Condition{{Type: accessApplicationConditionAccepted, Status: metav1.ConditionTrue, Reason: "Accepted", ObservedGeneration: 1}},
		},
	}
	page := &v1alpha1.AccessCustomPage{
		ObjectMeta: metav1.ObjectMeta{Name: "page-1", Namespace: "apps", Generation: 1},
		Spec:       v1alpha1.AccessCustomPageSpec{AccountRef: corev1.LocalObjectReference{Name: "acct"}, Name: "page-1", Type: v1alpha1.AccessCustomPageTypeForbidden, HTML: "<html></html>"},
		Status: v1alpha1.AccessCustomPageStatus{
			CustomPageID: "cf-page-1", AppliedGeneration: 1, AppliedAccountID: acctID,
			Conditions: []metav1.Condition{{Type: v1alpha1.AccessCustomPageConditionAccepted, Status: metav1.ConditionTrue, Reason: "Accepted", ObservedGeneration: 1}},
		},
	}
	h := newAccountOutageHarness(t, polPending, page)
	var acct v1alpha1.CloudflareAccount
	if err := h.kube.Get(ctx, types.NamespacedName{Name: "acct"}, &acct); err != nil {
		t.Fatal(err)
	}
	acct.Spec.Grants[0].AccessPolicyRefs = v1alpha1.GrantPermissionAllowed
	acct.Spec.Grants[0].AccessCustomPageRefs = v1alpha1.GrantPermissionAllowed
	acct.Spec.Grants[0].PlatformObjects = v1alpha1.GrantPermissionAllowed
	if err := h.kube.Update(ctx, &acct); err != nil {
		t.Fatal(err)
	}
	h.appCF.mu.Lock()
	h.appCF.policies["cf-pol-pending"] = flarecloudflare.AccessPolicy{ID: "cf-pol-pending", Name: "apps/pol-pending", Decision: string(v1alpha1.AccessPolicyDecisionAllow)}
	h.appCF.customPages["cf-page-1"] = flarecloudflare.AccessCustomPage{ID: "cf-page-1", Name: "page-1", Type: v1alpha1.AccessCustomPageTypeForbidden}
	h.appCF.mu.Unlock()

	var app v1alpha1.AccessApplication
	if err := h.kube.Get(ctx, types.NamespacedName{Namespace: "apps", Name: "app"}, &app); err != nil {
		t.Fatal(err)
	}
	app.Spec.Policies = []v1alpha1.AccessApplicationPolicyReference{{PolicyRef: &v1alpha1.NamespacedLocalObjectReference{Name: "pol-pending"}}}
	app.Spec.Application.CustomPageRefs = []v1alpha1.AccessCustomPageReference{{ObjectRef: &v1alpha1.NamespacedLocalObjectReference{Name: "page-1"}}}
	if err := h.kube.Update(ctx, &app); err != nil {
		t.Fatal(err)
	}
	h.convergeHealthy(t)

	// Mark pol-pending as Pending (recovery race) AND delete page-1 (hard failure in a later resolver).
	if err := h.kube.Get(ctx, types.NamespacedName{Namespace: "apps", Name: "pol-pending"}, polPending); err != nil {
		t.Fatal(err)
	}
	polPending.Status.Conditions = []metav1.Condition{{Type: accessApplicationConditionAccepted, Status: metav1.ConditionFalse, Reason: "Pending", ObservedGeneration: 1}}
	if err := h.kube.Status().Update(ctx, polPending); err != nil {
		t.Fatal(err)
	}
	if err := h.kube.Delete(ctx, page); err != nil {
		t.Fatal(err)
	}

	if _, err := h.appR.Reconcile(ctx, ctrl.Request{NamespacedName: types.NamespacedName{Namespace: "apps", Name: "app"}}); err != nil {
		t.Fatalf("reconcile with Pending + missing CustomPage failed: %v", err)
	}
	if err := h.kube.Get(ctx, types.NamespacedName{Namespace: "apps", Name: "app"}, &app); err != nil {
		t.Fatal(err)
	}
	if app.Annotations[accessApplicationRevocationAnnotation] != "" {
		t.Fatal("cosmetic CustomPageRefs failure must preserve LKG without latching revocation")
	}
	if len(listAppAUDSecrets(t, h.kube)) != 1 {
		t.Fatalf("expected LKG AUD secret preserved on CustomPage deletion, got %d", len(listAppAUDSecrets(t, h.kube)))
	}
	if acc := conditionByType(app.Status.Conditions, accessApplicationConditionAccepted); acc == nil || acc.Reason != "TargetNotFound" {
		t.Fatalf("expected Accepted=False(TargetNotFound) overriding Pending, got %+v", acc)
	}
}

func TestSecondReviewFinding3AccessGroupAndDevicePosturePendingPreserved(t *testing.T) {
	ctx := context.Background()
	scheme := tunnelFreshnessScheme(t)
	now := metav1.Now()
	const acctID = "0123456789abcdef0123456789abcdef"

	nsKubeSystem := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "kube-system", UID: "cluster-uid"}}
	nsApps := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "apps", Labels: map[string]string{"kubernetes.io/metadata.name": "apps"}}}
	secret := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: "tok", Namespace: "apps"}, Data: map[string][]byte{"token": []byte("tok")}}
	acct := &v1alpha1.CloudflareAccount{
		ObjectMeta: metav1.ObjectMeta{Name: "acct", Generation: 1},
		Spec: v1alpha1.CloudflareAccountSpec{
			AccountID: acctID,
			Credentials: v1alpha1.CloudflareAccountCredentials{
				APITokenSecretRef: v1alpha1.NamespacedSecretKeyReference{Name: "tok", Namespace: "apps", Key: "token"},
			},
			Grants: []v1alpha1.CloudflareAccountGrant{{
				NamespaceSelector: metav1.LabelSelector{},
				PlatformObjects:   v1alpha1.GrantPermissionAllowed,
				AccessPolicyRefs:  v1alpha1.GrantPermissionAllowed,
			}},
		},
		Status: v1alpha1.CloudflareAccountStatus{
			Verified: v1alpha1.CloudflareAccountVerifiedStatus{AccountID: acctID, TeamName: "team", AuthDomain: "team.cloudflareaccess.com"},
			Conditions: []metav1.Condition{
				{Type: v1alpha1.CloudflareAccountConditionAccepted, Status: metav1.ConditionTrue, Reason: "Accepted", ObservedGeneration: 1},
				{Type: v1alpha1.CloudflareAccountConditionCredentialsValid, Status: metav1.ConditionTrue, Reason: "Verified", ObservedGeneration: 1},
			},
		},
	}
	idpPending := &v1alpha1.IdentityProvider{
		ObjectMeta: metav1.ObjectMeta{Name: "idp-pending", Namespace: "apps", Generation: 1},
		Spec: v1alpha1.IdentityProviderSpec{
			AccountRef: corev1.LocalObjectReference{Name: "acct"},
			Name:       "apps/idp-pending",
			Type:       "onetimepin",
		},
		Status: v1alpha1.IdentityProviderStatus{
			IDPID:             "cf-idp-1",
			AppliedGeneration: 1,
			AppliedAccountID:  acctID,
			Conditions:        []metav1.Condition{{Type: "Accepted", Status: metav1.ConditionFalse, Reason: "Pending", ObservedGeneration: 1, LastTransitionTime: now}},
		},
	}
	grp := &v1alpha1.AccessGroup{
		ObjectMeta: metav1.ObjectMeta{Name: "grp", Namespace: "apps", Generation: 1, Finalizers: []string{v1alpha1.AccessGroupFinalizer}},
		Spec: v1alpha1.AccessGroupSpec{
			AccountRef: corev1.LocalObjectReference{Name: "acct"},
			Name:       "apps/grp",
			Include:    []v1alpha1.AccessRule{{LoginMethod: &v1alpha1.AccessLoginMethodRule{IdentityProviderRef: v1alpha1.AccessObjectReference{Name: "idp-pending"}}}},
		},
	}
	dpiPending := &v1alpha1.DevicePostureIntegration{
		ObjectMeta: metav1.ObjectMeta{Name: "dpi-pending", Namespace: "apps", Generation: 1},
		Spec: v1alpha1.DevicePostureIntegrationSpec{
			AccountRef: corev1.LocalObjectReference{Name: "acct"},
			Name:       "apps/dpi-pending",
			Type:       v1alpha1.DevicePostureIntegrationTypeKolide,
		},
		Status: v1alpha1.DevicePostureIntegrationStatus{
			IntegrationID:      "cf-dpi-1",
			ObservedGeneration: 1,
			AppliedGeneration:  1,
			AppliedAccountID:   acctID,
			Conditions:         []metav1.Condition{{Type: "Accepted", Status: metav1.ConditionFalse, Reason: "Pending", ObservedGeneration: 1, LastTransitionTime: now}},
		},
	}
	dpr := &v1alpha1.DevicePostureRule{
		ObjectMeta: metav1.ObjectMeta{Name: "dpr", Namespace: "apps", Generation: 1, Finalizers: []string{v1alpha1.DevicePostureRuleFinalizer}},
		Spec: v1alpha1.DevicePostureRuleSpec{
			AccountRef: corev1.LocalObjectReference{Name: "acct"},
			Name:       "apps/dpr",
			Type:       v1alpha1.DevicePostureRuleTypeKolide,
			Input:      v1alpha1.DevicePostureInput{IntegrationRef: &v1alpha1.DevicePostureIntegrationReference{ObjectRef: &v1alpha1.NamespacedLocalObjectReference{Name: "dpi-pending"}}},
		},
	}

	kube := fake.NewClientBuilder().WithScheme(scheme).
		WithStatusSubresource(&v1alpha1.AccessGroup{}, &v1alpha1.DevicePostureRule{}).
		WithObjects(nsKubeSystem, nsApps, secret, acct, idpPending, grp, dpiPending, dpr).
		Build()

	grpR := &AccessGroupReconciler{
		Client: kube, Scheme: scheme,
		NewCloudflareClient: func(string, string) (flarecloudflare.AccessAPI, error) { return &denialRecordingAccessAPI{}, nil },
		Now:                 func() time.Time { return now.Time },
	}
	res, err := grpR.Reconcile(ctx, ctrl.Request{NamespacedName: types.NamespacedName{Namespace: "apps", Name: "grp"}})
	if err != nil {
		t.Fatalf("AccessGroup reconcile failed: %v", err)
	}
	if res.RequeueAfter != accessApplicationRequeue {
		t.Fatalf("expected AccessGroup RequeueAfter=%v for Pending dependency, got %v", accessApplicationRequeue, res.RequeueAfter)
	}
	if err := kube.Get(ctx, types.NamespacedName{Namespace: "apps", Name: "grp"}, grp); err != nil {
		t.Fatal(err)
	}
	if acc := conditionByType(grp.Status.Conditions, "Accepted"); acc == nil || acc.Status != metav1.ConditionFalse || acc.Reason != "Pending" {
		t.Fatalf("expected AccessGroup Accepted=False(Pending), got %+v", acc)
	}

	// Hard error in Require must override Pending in Include on the same AccessGroup.
	grp.Spec.Require = []v1alpha1.AccessRule{{LoginMethod: &v1alpha1.AccessLoginMethodRule{IdentityProviderRef: v1alpha1.AccessObjectReference{Name: "missing-idp"}}}}
	if err := kube.Update(ctx, grp); err != nil {
		t.Fatal(err)
	}
	if _, err := grpR.Reconcile(ctx, ctrl.Request{NamespacedName: types.NamespacedName{Namespace: "apps", Name: "grp"}}); err != nil {
		t.Fatalf("AccessGroup hard error reconcile failed: %v", err)
	}
	if err := kube.Get(ctx, types.NamespacedName{Namespace: "apps", Name: "grp"}, grp); err != nil {
		t.Fatal(err)
	}
	if acc := conditionByType(grp.Status.Conditions, "Accepted"); acc == nil || acc.Reason != "TargetNotFound" {
		t.Fatalf("expected hard error in Require to override Pending with TargetNotFound, got %+v", acc)
	}

	dprR := &DevicePostureRuleReconciler{
		Client: kube, Scheme: scheme,
		NewCloudflareClient: func(string, string) (flarecloudflare.AccessAPI, error) { return &denialRecordingAccessAPI{}, nil },
		Now:                 func() time.Time { return now.Time },
	}
	res, err = dprR.Reconcile(ctx, ctrl.Request{NamespacedName: types.NamespacedName{Namespace: "apps", Name: "dpr"}})
	if err != nil {
		t.Fatalf("DevicePostureRule reconcile failed: %v", err)
	}
	if res.RequeueAfter != accessApplicationRequeue {
		t.Fatalf("expected DevicePostureRule RequeueAfter=%v for Pending integration, got %v", accessApplicationRequeue, res.RequeueAfter)
	}
	if err := kube.Get(ctx, types.NamespacedName{Namespace: "apps", Name: "dpr"}, dpr); err != nil {
		t.Fatal(err)
	}
	if acc := conditionByType(dpr.Status.Conditions, "Accepted"); acc == nil || acc.Status != metav1.ConditionFalse || acc.Reason != "Pending" {
		t.Fatalf("expected DevicePostureRule Accepted=False(Pending), got %+v", acc)
	}
}

func TestSecondReviewFinding4NestedAccessGroupAndStalePolicyFailClosed(t *testing.T) {
	ctx := context.Background()
	const acctID = "0123456789abcdef0123456789abcdef"

	idp := &v1alpha1.IdentityProvider{
		ObjectMeta: metav1.ObjectMeta{Name: "idp-leaf", Namespace: "apps", Generation: 1},
		Spec: v1alpha1.IdentityProviderSpec{
			AccountRef: corev1.LocalObjectReference{Name: "acct"},
			Name:       "apps/idp-leaf",
			Type:       "onetimepin",
		},
		Status: v1alpha1.IdentityProviderStatus{
			IDPID: "cf-idp-leaf", AppliedGeneration: 1, AppliedAccountID: acctID,
			Conditions: []metav1.Condition{{Type: "Accepted", Status: metav1.ConditionTrue, Reason: "Accepted", ObservedGeneration: 1}},
		},
	}
	grpInner := &v1alpha1.AccessGroup{
		ObjectMeta: metav1.ObjectMeta{Name: "grp-inner", Namespace: "apps", Generation: 1},
		Spec: v1alpha1.AccessGroupSpec{
			AccountRef: corev1.LocalObjectReference{Name: "acct"},
			Name:       "apps/grp-inner",
			Include:    []v1alpha1.AccessRule{{LoginMethod: &v1alpha1.AccessLoginMethodRule{IdentityProviderRef: v1alpha1.AccessObjectReference{Name: "idp-leaf"}}}},
		},
		Status: v1alpha1.AccessGroupStatus{
			GroupID: "cf-grp-inner", AppliedGeneration: 1, AppliedAccountID: acctID,
			Conditions: []metav1.Condition{{Type: "Accepted", Status: metav1.ConditionTrue, Reason: "Accepted", ObservedGeneration: 1}},
		},
	}
	grpOuter := &v1alpha1.AccessGroup{
		ObjectMeta: metav1.ObjectMeta{Name: "grp-outer", Namespace: "apps", Generation: 1},
		Spec: v1alpha1.AccessGroupSpec{
			AccountRef: corev1.LocalObjectReference{Name: "acct"},
			Name:       "apps/grp-outer",
			Include:    []v1alpha1.AccessRule{{Group: &v1alpha1.AccessGroupRule{GroupRef: v1alpha1.AccessObjectReference{Name: "grp-inner"}}}},
		},
		Status: v1alpha1.AccessGroupStatus{
			GroupID: "cf-grp-outer", AppliedGeneration: 1, AppliedAccountID: acctID,
			Conditions: []metav1.Condition{{Type: "Accepted", Status: metav1.ConditionTrue, Reason: "Accepted", ObservedGeneration: 1}},
		},
	}
	pol := &v1alpha1.AccessPolicy{
		ObjectMeta: metav1.ObjectMeta{Name: "pol-nested", Namespace: "apps", Generation: 1},
		Spec: v1alpha1.AccessPolicySpec{
			AccountRef: corev1.LocalObjectReference{Name: "acct"},
			Name:       "apps/pol-nested",
			Decision:   v1alpha1.AccessPolicyDecisionAllow,
			Include:    []v1alpha1.AccessRule{{Group: &v1alpha1.AccessGroupRule{GroupRef: v1alpha1.AccessObjectReference{Name: "grp-outer"}}}},
		},
		Status: v1alpha1.AccessPolicyStatus{
			PolicyID: "cf-pol-nested", AppliedGeneration: 1, AppliedAccountID: acctID,
			Conditions: []metav1.Condition{{Type: accessApplicationConditionAccepted, Status: metav1.ConditionTrue, Reason: "Accepted", ObservedGeneration: 1}},
		},
	}

	h := newAccountOutageHarness(t, idp, grpInner, grpOuter, pol)
	var acct v1alpha1.CloudflareAccount
	if err := h.kube.Get(ctx, types.NamespacedName{Name: "acct"}, &acct); err != nil {
		t.Fatal(err)
	}
	acct.Spec.Grants[0].AccessPolicyRefs = v1alpha1.GrantPermissionAllowed
	acct.Spec.Grants[0].PlatformObjects = v1alpha1.GrantPermissionAllowed
	if err := h.kube.Update(ctx, &acct); err != nil {
		t.Fatal(err)
	}
	var app v1alpha1.AccessApplication
	if err := h.kube.Get(ctx, types.NamespacedName{Namespace: "apps", Name: "app"}, &app); err != nil {
		t.Fatal(err)
	}
	app.Spec.Policies = []v1alpha1.AccessApplicationPolicyReference{{PolicyRef: &v1alpha1.NamespacedLocalObjectReference{Name: "pol-nested"}}}
	if err := h.kube.Update(ctx, &app); err != nil {
		t.Fatal(err)
	}
	h.convergeHealthy(t)

	// Trigger account outage, mark AccessPolicy Pending cleanly, then delete the leaf IdentityProvider
	// inside the nested AccessGroup: AccessApplication must fail closed even though pol-nested and
	// grp-outer/grp-inner haven't re-reconciled yet.
	h.acctCF.mu.Lock()
	h.acctCF.verifyErr = &cloudflaresdk.Error{StatusCode: http.StatusUnauthorized}
	h.acctCF.mu.Unlock()
	if _, err := h.acctR.Reconcile(ctx, ctrl.Request{NamespacedName: types.NamespacedName{Name: "acct"}}); err != nil {
		t.Fatal(err)
	}
	if err := h.kube.Delete(ctx, idp); err != nil {
		t.Fatal(err)
	}
	if _, err := h.appR.Reconcile(ctx, ctrl.Request{NamespacedName: types.NamespacedName{Namespace: "apps", Name: "app"}}); err != nil {
		t.Fatal(err)
	}
	if err := h.kube.Get(ctx, types.NamespacedName{Namespace: "apps", Name: "app"}, &app); err != nil {
		t.Fatal(err)
	}
	if app.Annotations[accessApplicationRevocationAnnotation] == "" {
		t.Fatal("deleted leaf IdentityProvider inside nested AccessGroup must fail closed during outage")
	}

	// Separately verify stale Accepted=True (ObservedGeneration < Generation) fails closed.
	stalePol := &v1alpha1.AccessPolicy{
		ObjectMeta: metav1.ObjectMeta{Name: "pol-stale", Namespace: "apps", Generation: 2},
		Spec: v1alpha1.AccessPolicySpec{
			AccountRef: corev1.LocalObjectReference{Name: "acct"},
			Name:       "apps/pol-stale",
			Decision:   v1alpha1.AccessPolicyDecisionAllow,
			Include:    []v1alpha1.AccessRule{{Everyone: &v1alpha1.AccessEveryoneRule{}}},
		},
		Status: v1alpha1.AccessPolicyStatus{
			PolicyID: "cf-pol-stale", AppliedGeneration: 1, AppliedAccountID: acctID,
			Conditions: []metav1.Condition{{Type: accessApplicationConditionAccepted, Status: metav1.ConditionTrue, Reason: "Accepted", ObservedGeneration: 1}},
		},
	}
	if err := h.kube.Create(ctx, stalePol); err != nil {
		t.Fatal(err)
	}
	if err := h.appR.verifyAccessDependencyStatus(
		ctx, "apps", &acct, authzRequestPlatform(),
		stalePol.Generation, stalePol.Status.AppliedGeneration, stalePol.Status.AppliedAccountID, stalePol.Status.Conditions, accessApplicationConditionAccepted,
		errStalePolicyTest, accessDependencyPendingError{message: "pending"}, false,
	); err == nil {
		t.Fatal("expected stale Accepted=True policy with ObservedGeneration < Generation to fail closed")
	}

	// Unapplied spec edit on DevicePostureIntegration during outage (ObservedGeneration==Generation==2,
	// Accepted=False(Pending), AppliedGeneration==1) must fail closed on AccessApplication.
	unappliedDPI := &v1alpha1.DevicePostureIntegration{
		ObjectMeta: metav1.ObjectMeta{Name: "dpi-unapplied", Namespace: "apps", Generation: 2},
		Spec: v1alpha1.DevicePostureIntegrationSpec{
			AccountRef: corev1.LocalObjectReference{Name: "acct"},
			Name:       "apps/dpi-unapplied",
			Type:       v1alpha1.DevicePostureIntegrationTypeKolide,
		},
		Status: v1alpha1.DevicePostureIntegrationStatus{
			IntegrationID:      "cf-dpi-unapplied",
			OwnershipVerified:  true,
			AppliedHash:        "hash-gen1",
			ObservedGeneration: 2,
			AppliedGeneration:  1,
			AppliedAccountID:   acctID,
			Conditions:         []metav1.Condition{{Type: "Accepted", Status: metav1.ConditionFalse, Reason: "Pending", ObservedGeneration: 2}},
		},
	}
	postureRule := &v1alpha1.DevicePostureRule{
		ObjectMeta: metav1.ObjectMeta{Name: "dpr-unapplied", Namespace: "apps", Generation: 1},
		Spec: v1alpha1.DevicePostureRuleSpec{
			AccountRef: corev1.LocalObjectReference{Name: "acct"},
			Name:       "apps/dpr-unapplied",
			Type:       v1alpha1.DevicePostureRuleTypeKolide,
			Input:      v1alpha1.DevicePostureInput{IntegrationRef: &v1alpha1.DevicePostureIntegrationReference{ObjectRef: &v1alpha1.NamespacedLocalObjectReference{Name: "dpi-unapplied"}}},
		},
		Status: v1alpha1.DevicePostureRuleStatus{
			RuleID:            "cf-dpr-unapplied",
			AppliedGeneration: 1,
			AppliedAccountID:  acctID,
			Conditions:        []metav1.Condition{{Type: "Accepted", Status: metav1.ConditionTrue, Reason: "Accepted", ObservedGeneration: 1}},
		},
	}
	if err := h.kube.Create(ctx, unappliedDPI); err != nil {
		t.Fatal(err)
	}
	if err := h.kube.Create(ctx, postureRule); err != nil {
		t.Fatal(err)
	}
	if err := h.appR.validateLocalAccessRule(ctx, "apps", &acct, v1alpha1.AccessRule{
		DevicePosture: &v1alpha1.AccessDevicePostureRuleReference{RuleRef: v1alpha1.AccessObjectReference{Name: "dpr-unapplied"}},
	}, false, true, nil); err == nil {
		t.Fatal("expected unapplied DevicePostureIntegration spec edit during outage to fail closed")
	}
}

var errStalePolicyTest = accessValidationError{reason: "TargetNotFound", message: "policy is not accepted"}

func authzRequestPlatform() authz.Request {
	return authz.Request{PlatformObject: true}
}

func TestSecondReviewFinding5UnprotectedListenerAndPersistedDeviceSettingsAcrossRestart(t *testing.T) {
	ctx := context.Background()
	scheme := tunnelFreshnessScheme(t)
	account := privatePrerequisiteAccount("tenant", true)
	account.Generation = 1
	account.Spec.Grants[0].PrivateRoutes = &v1alpha1.CloudflarePrivateRouteGrant{
		HostnameRouteSelector: &metav1.LabelSelector{},
		NetworkRouteSelector:  &metav1.LabelSelector{},
	}
	account.Status.Verified.AccountID = account.Spec.AccountID
	tunnel := &v1alpha1.CloudflareTunnel{
		ObjectMeta: metav1.ObjectMeta{Name: "tunnel", Namespace: "tenant", Generation: 1, UID: "tun-uid"},
		Spec: v1alpha1.CloudflareTunnelSpec{
			AccountRef: corev1.LocalObjectReference{Name: account.Name}, ManagementPolicy: v1alpha1.ManagementPolicyManaged,
			Listeners: []v1alpha1.CloudflareTunnelListener{
				{Name: "private", Exposure: v1alpha1.ExposurePrivate, VirtualNetworkRef: &corev1.LocalObjectReference{Name: "prod"}},
			},
		},
		Status: v1alpha1.CloudflareTunnelStatus{
			TunnelID: "tunnel-id", AccountID: account.Spec.AccountID, OwnershipVerified: true,
			GatewayRef:              &corev1.LocalObjectReference{Name: "gateway"},
			GatewayUID:              "gw-uid",
			ConnectorTokenSecretRef: &corev1.LocalObjectReference{Name: "conn-token"},
			ConfigVersion:           v1alpha1.CloudflareTunnelConfigVersion{Desired: 2, Applied: 2},
			Listeners:     []v1alpha1.CloudflareTunnelListenerStatus{{Name: "private", Exposure: v1alpha1.ExposurePrivate}},
			Hostnames: []v1alpha1.CloudflareTunnelHostnameStatus{{
				Hostname: "private.internal.example", ProtectionDomain: "private", Guard: v1alpha1.HostnameGuardUnprotected, AppliedVersion: 2,
			}},
		},
	}
	vnets := []v1alpha1.VirtualNetwork{{
		ObjectMeta: metav1.ObjectMeta{Name: "prod", Namespace: "tenant", Generation: 1},
		Spec:       v1alpha1.VirtualNetworkSpec{AccountRef: corev1.LocalObjectReference{Name: account.Name}},
		Status: v1alpha1.VirtualNetworkStatus{
			VirtualNetworkID: "vnet-prod", ObservedGeneration: 1,
			AppliedGeneration: 1, AppliedAccountID: account.Spec.AccountID,
			Conditions: []metav1.Condition{{Type: v1alpha1.PrivateNetworkConditionAccepted, Status: metav1.ConditionFalse, Reason: "Pending", ObservedGeneration: 1}},
		},
	}}
	routes := []v1alpha1.HostnameRoute{{
		ObjectMeta: metav1.ObjectMeta{Name: "priv-hr", Namespace: "tenant", Generation: 1},
		Spec: v1alpha1.HostnameRouteSpec{
			AccountRef: corev1.LocalObjectReference{Name: account.Name}, Hostname: "private.internal.example",
			TunnelRef: v1alpha1.TunnelReference{Name: "tunnel"},
		},
		Status: v1alpha1.HostnameRouteStatus{
			RouteID: "hr-1", ObservedGeneration: 1,
			Applied:    v1alpha1.HostnameRouteAppliedStatus{ObservedGeneration: 1, AccountID: account.Spec.AccountID, Hostname: "private.internal.example", TunnelID: "tunnel-id"},
			Conditions: []metav1.Condition{{Type: v1alpha1.PrivateNetworkConditionAccepted, Status: metav1.ConditionFalse, Reason: "Pending", ObservedGeneration: 1}},
		},
	}}
	namespaces := []corev1.Namespace{{ObjectMeta: metav1.ObjectMeta{Name: "tenant", Labels: map[string]string{"tenant": "true"}}}}
	k8sGateway := &gatewayv1.Gateway{
		ObjectMeta: metav1.ObjectMeta{Name: "gateway", Namespace: "tenant", UID: "gw-uid", Generation: 1},
		Spec: gatewayv1.GatewaySpec{
			GatewayClassName: "flareway",
			Infrastructure: &gatewayv1.GatewayInfrastructure{ParametersRef: &gatewayv1.LocalParametersReference{
				Group: v1alpha1.Group, Kind: "CloudflareTunnel", Name: "tunnel",
			}},
		},
	}
	kube := fake.NewClientBuilder().WithScheme(scheme).
		WithStatusSubresource(&v1alpha1.CloudflareTunnel{}).
		WithObjects(
			&namespaces[0],
			&corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: "token", Namespace: "tenant"}, Data: map[string][]byte{"token": []byte("tok")}},
			k8sGateway,
			tunnel,
		).Build()

	gwHealthy := &ir.Gateway{
		Key: types.NamespacedName{Namespace: "tenant", Name: "gateway"},
		UID: "gw-uid",
		Listeners: []ir.Listener{{
			Name: "private", Hostname: "private.internal.example", Port: 443, EnvoyPort: 443, Protocol: "HTTPS", Exposure: ir.ExposurePrivate, Binding: ir.ListenerBindingLoopback,
		}},
		Domains: []ir.ProtectionDomain{{
			Name: "private", ListenerName: "private", EnvoyPort: 443, Protected: false, Guard: ir.GuardUnprotected,
		}},
	}
	factoryCalls := 0
	r1 := &GatewayReconciler{
		Client: kube, APIReader: kube, Scheme: scheme,
		CloudflareFactory: gatewayCloudflareFactory{api: &privatePrerequisiteAPI{}, calls: &factoryCalls},
	}
	state, err := r1.reconcilePrivatePrerequisites(ctx, gwHealthy, tunnel, account, privateInputsView(namespaces, vnets, nil, routes, nil))
	if err != nil {
		t.Fatal(err)
	}
	if factoryCalls != 1 || state.ObservedDeviceSettings == nil || !state.ObservedDeviceSettings.GatewayProxyEnabled || !state.ObservedDeviceSettings.GatewayUDPProxyEnabled {
		t.Fatalf("expected healthy fallback read to capture ObservedDeviceSettings, got calls=%d state=%#v", factoryCalls, state)
	}

	// Simulate Gateway status write + a subsequent data-only write where caller has nil ObservedDeviceSettings:
	// patchTunnelGatewayData must persist and preserve live ObservedDeviceSettings across SSA writes.
	tunnelCopy := tunnel.DeepCopy()
	tunnelCopy.Status.ObservedDeviceSettings = state.ObservedDeviceSettings.DeepCopy()
	if err := r1.patchTunnelGatewayData(ctx, gwHealthy, tunnelCopy, tunnel.Status.ConfigVersion, tunnel.Status.Hostnames, nil); err != nil {
		t.Fatal(err)
	}
	tunnelWithoutDS := tunnel.DeepCopy()
	tunnelWithoutDS.Status.ObservedDeviceSettings = nil
	if err := r1.patchTunnelGatewayData(ctx, gwHealthy, tunnelWithoutDS, tunnel.Status.ConfigVersion, tunnel.Status.Hostnames, nil); err != nil {
		t.Fatal(err)
	}
	if err := kube.Get(ctx, client.ObjectKeyFromObject(tunnel), tunnel); err != nil {
		t.Fatal(err)
	}
	if tunnel.Status.ObservedDeviceSettings == nil || tunnel.Status.ObservedDeviceSettings.AccountID != account.Spec.AccountID || !tunnel.Status.ObservedDeviceSettings.GatewayProxyEnabled {
		t.Fatalf("expected persisted ObservedDeviceSettings on tunnel status, got %#v", tunnel.Status.ObservedDeviceSettings)
	}

	// Fresh controller instance (empty in-memory deviceSettingsCache simulating restart) during outage
	// must recover DeviceSettings from tunnel.Status.ObservedDeviceSettings and accept Unprotected proof.
	outageAcct := account.DeepCopy()
	outageAcct.Status.Conditions = []metav1.Condition{
		{Type: v1alpha1.CloudflareAccountConditionAccepted, Status: metav1.ConditionFalse, Reason: "CredentialsInvalid", ObservedGeneration: 1},
		{Type: v1alpha1.CloudflareAccountConditionCredentialsValid, Status: metav1.ConditionFalse, Reason: "CredentialsInvalid", ObservedGeneration: 1},
	}
	outageCalls := 0
	r2 := &GatewayReconciler{
		Client: kube, APIReader: kube, Scheme: scheme,
		CloudflareFactory: gatewayCloudflareFactory{api: &privatePrerequisiteAPI{}, calls: &outageCalls},
	}
	gwOutage := gwHealthy
	gwOutage.Domains = []ir.ProtectionDomain{{
		Name: "private", ListenerName: "private", EnvoyPort: 443, Protected: false, Guard: ir.GuardUnprotected,
	}}
	outageState, err := r2.reconcilePrivatePrerequisites(ctx, gwOutage, tunnel, outageAcct, privateInputsView(namespaces, vnets, nil, routes, nil))
	if err != nil {
		t.Fatal(err)
	}
	if outageCalls != 0 {
		t.Fatalf("expected 0 CF calls during restart outage using persisted ObservedDeviceSettings, got %d", outageCalls)
	}
	if outageState.Pending != "" || gwOutage.Domains[0].Guard != ir.GuardUnprotected {
		t.Fatalf("expected Unprotected private listener to stay Unprotected across restart outage, got guard=%v state=%#v", gwOutage.Domains[0].Guard, outageState)
	}
}

func TestSecondReviewFinding6PrivateRouteTargetAuthzBeforeReadinessAndOnPendingLKG(t *testing.T) {
	ctx := context.Background()
	scheme := tunnelFreshnessScheme(t)
	const acctID = "0123456789abcdef0123456789abcdef"

	nsSource := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "source-ns", Labels: map[string]string{"role": "source"}}}
	nsTarget := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "target-ns", Labels: map[string]string{"role": "target"}}}
	acct := &v1alpha1.CloudflareAccount{
		ObjectMeta: metav1.ObjectMeta{Name: "acct", Generation: 1},
		Spec: v1alpha1.CloudflareAccountSpec{
			AccountID: acctID,
			Grants: []v1alpha1.CloudflareAccountGrant{{
				NamespaceSelector: metav1.LabelSelector{MatchLabels: map[string]string{"role": "source"}},
				PlatformObjects:   v1alpha1.GrantPermissionAllowed,
			}},
		},
		Status: v1alpha1.CloudflareAccountStatus{
			Verified: v1alpha1.CloudflareAccountVerifiedStatus{AccountID: acctID},
			Conditions: []metav1.Condition{
				{Type: v1alpha1.CloudflareAccountConditionAccepted, Status: metav1.ConditionFalse, Reason: "CredentialsInvalid", ObservedGeneration: 1},
			},
		},
	}
	hr := &v1alpha1.HostnameRoute{
		ObjectMeta: metav1.ObjectMeta{Name: "hr-denied", Namespace: "source-ns", Generation: 1, Finalizers: []string{v1alpha1.HostnameRouteFinalizer}},
		Spec: v1alpha1.HostnameRouteSpec{
			AccountRef:        corev1.LocalObjectReference{Name: "acct"},
			Hostname:          "db.internal.example",
			TunnelRef:         v1alpha1.TunnelReference{Name: "edge", Namespace: "target-ns"},
			AllowedNamespaces: v1alpha1.AllowedNamespaces{From: v1alpha1.AllowedNamespaceFromAll},
		},
		Status: v1alpha1.HostnameRouteStatus{
			RouteID: "hr-1", ObservedGeneration: 1,
			Applied:    v1alpha1.HostnameRouteAppliedStatus{ObservedGeneration: 1, AccountID: acctID, Hostname: "db.internal.example", TunnelID: "tunnel-id"},
			Conditions: []metav1.Condition{{Type: v1alpha1.PrivateNetworkConditionAccepted, Status: metav1.ConditionFalse, Reason: "Pending", ObservedGeneration: 1}},
		},
	}
	nr := &v1alpha1.NetworkRoute{
		ObjectMeta: metav1.ObjectMeta{Name: "nr-denied", Namespace: "source-ns", Generation: 1, Finalizers: []string{v1alpha1.NetworkRouteFinalizer}},
		Spec: v1alpha1.NetworkRouteSpec{
			AccountRef:        corev1.LocalObjectReference{Name: "acct"},
			Network:           "10.10.0.0/24",
			TunnelRef:         v1alpha1.TunnelReference{Name: "edge", Namespace: "target-ns"},
			AllowedNamespaces: v1alpha1.AllowedNamespaces{From: v1alpha1.AllowedNamespaceFromAll},
		},
		Status: v1alpha1.NetworkRouteStatus{
			RouteID: "nr-1", ObservedGeneration: 1,
			Applied:    v1alpha1.NetworkRouteAppliedStatus{ObservedGeneration: 1, AccountID: acctID, Network: "10.10.0.0/24", TunnelID: "tunnel-id", VirtualNetworkID: "vnet-1"},
			Conditions: []metav1.Condition{{Type: v1alpha1.PrivateNetworkConditionAccepted, Status: metav1.ConditionFalse, Reason: "Pending", ObservedGeneration: 1}},
		},
	}

	kube := fake.NewClientBuilder().WithScheme(scheme).
		WithStatusSubresource(&v1alpha1.HostnameRoute{}, &v1alpha1.NetworkRoute{}).
		WithObjects(nsSource, nsTarget, acct, hr, nr).
		Build()

	hrR := &HostnameRouteReconciler{Client: kube, Scheme: scheme}
	if _, err := hrR.Reconcile(ctx, ctrl.Request{NamespacedName: types.NamespacedName{Namespace: "source-ns", Name: "hr-denied"}}); err != nil {
		t.Fatal(err)
	}
	if err := kube.Get(ctx, client.ObjectKeyFromObject(hr), hr); err != nil {
		t.Fatal(err)
	}
	if acc := conditionByType(hr.Status.Conditions, v1alpha1.PrivateNetworkConditionAccepted); acc == nil || acc.Reason != "RefNotPermitted" {
		t.Fatalf("expected HostnameRoute target-namespace grant denial before readiness to record RefNotPermitted, got %+v", acc)
	}

	nrR := &NetworkRouteReconciler{Client: kube, Scheme: scheme}
	if _, err := nrR.Reconcile(ctx, ctrl.Request{NamespacedName: types.NamespacedName{Namespace: "source-ns", Name: "nr-denied"}}); err != nil {
		t.Fatal(err)
	}
	if err := kube.Get(ctx, client.ObjectKeyFromObject(nr), nr); err != nil {
		t.Fatal(err)
	}
	if acc := conditionByType(nr.Status.Conditions, v1alpha1.PrivateNetworkConditionAccepted); acc == nil || acc.Reason != "RefNotPermitted" {
		t.Fatalf("expected NetworkRoute target-namespace grant denial before readiness to record RefNotPermitted, got %+v", acc)
	}

	// Pending LKG check in gateway_private must also fail closed when target PrivateRoutes grant is missing.
	if currentHostnameRouteAppliedForAccount(hr, acct, []corev1.Namespace{*nsSource, *nsTarget}, dataplane.DefaultOperatorNamespace, true) {
		t.Fatal("expected currentHostnameRouteAppliedForAccount to reject Pending HostnameRoute without target PrivateRoutes grant")
	}
}

func TestThirdReviewFinding1TransitiveAccessMappers(t *testing.T) {
	ctx := context.Background()
	scheme := tunnelFreshnessScheme(t)

	idp := &v1alpha1.IdentityProvider{ObjectMeta: metav1.ObjectMeta{Name: "idp-leaf", Namespace: "apps"}}
	svcTok := &v1alpha1.ServiceToken{ObjectMeta: metav1.ObjectMeta{Name: "tok-leaf", Namespace: "apps"}}
	ztList := &v1alpha1.ZeroTrustList{ObjectMeta: metav1.ObjectMeta{Name: "list-leaf", Namespace: "apps"}}
	dpi := &v1alpha1.DevicePostureIntegration{ObjectMeta: metav1.ObjectMeta{Name: "dpi-leaf", Namespace: "apps"}}
	dpr := &v1alpha1.DevicePostureRule{
		ObjectMeta: metav1.ObjectMeta{Name: "dpr-leaf", Namespace: "apps"},
		Spec: v1alpha1.DevicePostureRuleSpec{
			Input: v1alpha1.DevicePostureInput{
				IntegrationRef: &v1alpha1.DevicePostureIntegrationReference{
					ObjectRef: &v1alpha1.NamespacedLocalObjectReference{Name: "dpi-leaf"},
				},
			},
		},
	}
	innerGroup := &v1alpha1.AccessGroup{
		ObjectMeta: metav1.ObjectMeta{Name: "grp-inner", Namespace: "apps"},
		Spec: v1alpha1.AccessGroupSpec{
			Include: []v1alpha1.AccessRule{
				{LoginMethod: &v1alpha1.AccessLoginMethodRule{IdentityProviderRef: v1alpha1.AccessObjectReference{Name: "idp-leaf"}}},
				{ServiceToken: &v1alpha1.AccessServiceTokenRule{TokenRef: v1alpha1.AccessObjectReference{Name: "tok-leaf"}}},
				{EmailList: &v1alpha1.AccessListRule{ListRef: &v1alpha1.AccessObjectReference{Name: "list-leaf"}}},
				{DevicePosture: &v1alpha1.AccessDevicePostureRuleReference{RuleRef: v1alpha1.AccessObjectReference{Name: "dpr-leaf"}}},
			},
		},
	}
	outerGroup := &v1alpha1.AccessGroup{
		ObjectMeta: metav1.ObjectMeta{Name: "grp-outer", Namespace: "apps"},
		Spec: v1alpha1.AccessGroupSpec{
			Require: []v1alpha1.AccessRule{{Group: &v1alpha1.AccessGroupRule{GroupRef: v1alpha1.AccessObjectReference{Name: "grp-inner"}}}},
		},
	}
	pol := &v1alpha1.AccessPolicy{
		ObjectMeta: metav1.ObjectMeta{Name: "pol-chain", Namespace: "apps"},
		Spec: v1alpha1.AccessPolicySpec{
			Include: []v1alpha1.AccessRule{{Group: &v1alpha1.AccessGroupRule{GroupRef: v1alpha1.AccessObjectReference{Name: "grp-outer"}}}},
		},
	}
	warpConn := &v1alpha1.WARPConnector{ObjectMeta: metav1.ObjectMeta{Name: "warp-priv", Namespace: "apps"}}
	nr := &v1alpha1.NetworkRoute{
		ObjectMeta: metav1.ObjectMeta{Name: "nr-priv", Namespace: "apps"},
		Spec: v1alpha1.NetworkRouteSpec{
			TunnelRef: v1alpha1.TunnelReference{Kind: v1alpha1.TunnelReferenceKindWARPConnector, Name: "warp-priv"},
		},
	}
	app := &v1alpha1.AccessApplication{
		ObjectMeta: metav1.ObjectMeta{Name: "app-chain", Namespace: "apps"},
		Spec: v1alpha1.AccessApplicationSpec{
			Policies: []v1alpha1.AccessApplicationPolicyReference{{PolicyRef: &v1alpha1.NamespacedLocalObjectReference{Name: "pol-chain"}}},
			Destinations: []v1alpha1.AccessApplicationDestinationSpec{{
				Type:    v1alpha1.AccessApplicationDestinationPrivate,
				Private: &v1alpha1.AccessPrivateDestinationSpec{NetworkRouteRef: &corev1.LocalObjectReference{Name: "nr-priv"}},
			}},
		},
	}

	kube := fake.NewClientBuilder().WithScheme(scheme).
		WithObjects(idp, svcTok, ztList, dpi, dpr, innerGroup, outerGroup, pol, warpConn, nr, app).
		Build()
	r := &AccessApplicationReconciler{Client: kube, Scheme: scheme}
	want := types.NamespacedName{Namespace: "apps", Name: "app-chain"}

	checks := []struct {
		name     string
		requests []ctrl.Request
	}{
		{"IdentityProvider", r.mapIdentityProviderToApplications(ctx, idp)},
		{"AccessGroup", r.mapGroupToApplications(ctx, innerGroup)},
		{"ServiceToken", r.mapServiceTokenToApplications(ctx, svcTok)},
		{"ZeroTrustList", r.mapZeroTrustListToApplications(ctx, ztList)},
		{"DevicePostureRule", r.mapDevicePostureRuleToApplications(ctx, dpr)},
		{"DevicePostureIntegration", r.mapDevicePostureIntegrationToApplications(ctx, dpi)},
		{"WARPConnector", r.mapWARPConnectorToApplications(ctx, warpConn)},
	}
	for _, check := range checks {
		if len(check.requests) != 1 || check.requests[0].NamespacedName != want {
			t.Fatalf("%s mapper expected [%s], got %v", check.name, want, check.requests)
		}
	}
}

func TestThirdReviewFinding2PrivateListenerHostnameAndManagedDeviceSettingsProof(t *testing.T) {
	ctx := context.Background()
	scheme := tunnelFreshnessScheme(t)
	account := privatePrerequisiteAccount("tenant", true)
	account.Spec.Grants[0].PrivateRoutes = &v1alpha1.CloudflarePrivateRouteGrant{
		HostnameRouteSelector: &metav1.LabelSelector{},
		NetworkRouteSelector:  &metav1.LabelSelector{},
	}
	account.Generation = 1
	account.Status.Verified.AccountID = account.Spec.AccountID
	account.Status.Conditions = []metav1.Condition{
		{Type: v1alpha1.CloudflareAccountConditionAccepted, Status: metav1.ConditionFalse, Reason: "CredentialsInvalid", ObservedGeneration: 1},
		{Type: v1alpha1.CloudflareAccountConditionCredentialsValid, Status: metav1.ConditionFalse, Reason: "CredentialsInvalid", ObservedGeneration: 1},
	}

	// Converged tunnel has only old hostname recorded while listener now asks for new hostname.
	tunnel := &v1alpha1.CloudflareTunnel{
		ObjectMeta: metav1.ObjectMeta{Name: "tunnel", Namespace: "tenant"},
		Spec: v1alpha1.CloudflareTunnelSpec{
			AccountRef: corev1.LocalObjectReference{Name: account.Name}, ManagementPolicy: v1alpha1.ManagementPolicyManaged,
			Listeners: []v1alpha1.CloudflareTunnelListener{{Name: "private", Exposure: v1alpha1.ExposurePrivate, VirtualNetworkRef: &corev1.LocalObjectReference{Name: "prod"}}},
		},
		Status: v1alpha1.CloudflareTunnelStatus{
			TunnelID: "tunnel-id", AccountID: account.Spec.AccountID, OwnershipVerified: true,
			ConfigVersion: v1alpha1.CloudflareTunnelConfigVersion{Desired: 1, Applied: 1},
			Listeners:     []v1alpha1.CloudflareTunnelListenerStatus{{Name: "private", Exposure: v1alpha1.ExposurePrivate}},
			Hostnames: []v1alpha1.CloudflareTunnelHostnameStatus{{
				Hostname: "old-private.internal.example", ProtectionDomain: "private", Guard: v1alpha1.HostnameGuardForwarding, AppliedVersion: 1,
			}},
		},
	}
	enabled := true
	ds := &v1alpha1.DeviceSettings{
		ObjectMeta: metav1.ObjectMeta{Name: "default", Namespace: "tenant", Generation: 1},
		Spec:       v1alpha1.DeviceSettingsSpec{AccountRef: corev1.LocalObjectReference{Name: account.Name}},
		Status: v1alpha1.DeviceSettingsStatus{
			ObservedGeneration: 1, AppliedGeneration: 1, AppliedAccountID: account.Spec.AccountID,
			Observed:   v1alpha1.DeviceSettingsValues{GatewayProxyEnabled: &enabled, GatewayUDPProxyEnabled: &enabled},
			Conditions: []metav1.Condition{{Type: v1alpha1.DeviceSettingsConditionAccepted, Status: metav1.ConditionFalse, Reason: "Pending", ObservedGeneration: 1}},
		},
	}
	vnets := []v1alpha1.VirtualNetwork{{
		ObjectMeta: metav1.ObjectMeta{Name: "prod", Namespace: "tenant", Generation: 1},
		Spec:       v1alpha1.VirtualNetworkSpec{AccountRef: corev1.LocalObjectReference{Name: account.Name}},
		Status: v1alpha1.VirtualNetworkStatus{
			VirtualNetworkID: "vnet-prod", ObservedGeneration: 1, AppliedGeneration: 1, AppliedAccountID: account.Spec.AccountID,
			Conditions: []metav1.Condition{{Type: v1alpha1.PrivateNetworkConditionAccepted, Status: metav1.ConditionFalse, Reason: "Pending", ObservedGeneration: 1}},
		},
	}}
	routes := []v1alpha1.HostnameRoute{{
		ObjectMeta: metav1.ObjectMeta{Name: "priv-hr", Namespace: "tenant", Generation: 1},
		Spec:       v1alpha1.HostnameRouteSpec{AccountRef: corev1.LocalObjectReference{Name: account.Name}, Hostname: "private.internal.example", TunnelRef: v1alpha1.TunnelReference{Name: "tunnel"}},
		Status: v1alpha1.HostnameRouteStatus{
			RouteID: "hr-1", ObservedGeneration: 1,
			Applied:    v1alpha1.HostnameRouteAppliedStatus{ObservedGeneration: 1, AccountID: account.Spec.AccountID, Hostname: "private.internal.example", TunnelID: "tunnel-id"},
			Conditions: []metav1.Condition{{Type: v1alpha1.PrivateNetworkConditionAccepted, Status: metav1.ConditionFalse, Reason: "Pending", ObservedGeneration: 1}},
		},
	}}
	apps := []v1alpha1.AccessApplication{{
		ObjectMeta: metav1.ObjectMeta{Name: "priv-app", Namespace: "tenant"},
		Spec:       v1alpha1.AccessApplicationSpec{OriginJWT: v1alpha1.AccessOriginJWTSpec{AssumeGatewayTLSDecryption: true}},
	}}
	namespaces := []corev1.Namespace{{ObjectMeta: metav1.ObjectMeta{Name: "tenant", Labels: map[string]string{"tenant": "true"}}}}
	kube := fake.NewClientBuilder().WithScheme(scheme).WithObjects(&namespaces[0], ds).Build()
	r := &GatewayReconciler{Client: kube, Scheme: scheme, CloudflareFactory: gatewayCloudflareFactory{api: &privatePrerequisiteAPI{}}}
	gw := privatePrerequisiteIR("tenant")
	if privateListenerHasConvergenceProof(gw, gw.Listeners[0], tunnel, account.Spec.AccountID) {
		t.Fatal("expected listener hostname mismatch against tunnel status to reject convergence proof")
	}
	state, err := r.reconcilePrivatePrerequisites(ctx, gw, tunnel, account, privateInputsView(namespaces, vnets, nil, routes, apps))
	if err != nil {
		t.Fatal(err)
	}
	if state.Pending == "" || gw.Domains[0].Guard != ir.GuardBlocked {
		t.Fatalf("expected unprovisioned Managed DeviceSettings listener during outage to block fail-closed, got state=%#v guard=%v", state, gw.Domains[0].Guard)
	}
}

func TestThirdReviewFinding3DevicePostureIntegrationFreshnessBackfill(t *testing.T) {
	ctx := context.Background()
	scheme := tunnelFreshnessScheme(t)
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	const acctID = "0123456789abcdef0123456789abcdef"

	nsKubeSystem := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "kube-system", UID: "cluster-uid"}}
	nsApps := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "apps", Labels: map[string]string{"kubernetes.io/metadata.name": "apps"}}}
	acctSecret := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: "cf-token", Namespace: "apps"}, Data: map[string][]byte{"token": []byte("tok")}}
	dpiSecret := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: "dpi-cred", Namespace: "apps"}, Data: map[string][]byte{"client-secret": []byte("kolide-secret")}}
	acct := &v1alpha1.CloudflareAccount{
		ObjectMeta: metav1.ObjectMeta{Name: "acct", Generation: 1},
		Spec: v1alpha1.CloudflareAccountSpec{
			AccountID:   acctID,
			Credentials: v1alpha1.CloudflareAccountCredentials{APITokenSecretRef: v1alpha1.NamespacedSecretKeyReference{Name: "cf-token", Namespace: "apps", Key: "token"}},
			Grants: []v1alpha1.CloudflareAccountGrant{{
				NamespaceSelector: metav1.LabelSelector{MatchLabels: map[string]string{"kubernetes.io/metadata.name": "apps"}},
				PlatformObjects:   v1alpha1.GrantPermissionAllowed,
			}},
		},
		Status: v1alpha1.CloudflareAccountStatus{
			Verified: v1alpha1.CloudflareAccountVerifiedStatus{AccountID: acctID, TeamName: "team", AuthDomain: "team.cloudflareaccess.com"},
			Conditions: []metav1.Condition{
				{Type: v1alpha1.CloudflareAccountConditionAccepted, Status: metav1.ConditionTrue, Reason: "Accepted", ObservedGeneration: 1},
				{Type: v1alpha1.CloudflareAccountConditionCredentialsValid, Status: metav1.ConditionTrue, Reason: "Verified", ObservedGeneration: 1},
			},
		},
	}
	dpi := &v1alpha1.DevicePostureIntegration{
		ObjectMeta: metav1.ObjectMeta{Name: "kolide", Namespace: "apps", UID: "dpi-uid", Generation: 1, Finalizers: []string{v1alpha1.DevicePostureIntegrationFinalizer}},
		Spec: v1alpha1.DevicePostureIntegrationSpec{
			AccountRef: corev1.LocalObjectReference{Name: "acct"},
			Type:       v1alpha1.DevicePostureIntegrationTypeKolide,
			Name:       "apps/kolide",
			Interval:   "1h",
			Config: v1alpha1.DevicePostureIntegrationConfig{
				ClientID:        "cid",
				ClientSecretRef: &v1alpha1.DevicePostureIntegrationSecretReference{Name: "dpi-cred", Key: "client-secret"},
			},
		},
	}
	kube := fake.NewClientBuilder().WithScheme(scheme).
		WithStatusSubresource(&v1alpha1.DevicePostureIntegration{}).
		WithObjects(nsKubeSystem, nsApps, acctSecret, dpiSecret, acct, dpi).
		Build()
	fakeAPI := &fakeDevicePostureIntegrationCloudflare{
		AccessAPI:    &denialRecordingAccessAPI{},
		integrations: map[string]flarecloudflare.DevicePostureIntegration{},
	}
	r := &DevicePostureIntegrationReconciler{
		Client: kube, Scheme: scheme,
		NewCloudflareClient: func(string, string) (flarecloudflare.AccessAPI, error) { return fakeAPI, nil },
		Now:                 func() time.Time { return now },
		Freshness:           freshness.DefaultPolicy(),
		Invalidator:         freshness.NewLatch(),
	}
	key := ctrl.Request{NamespacedName: types.NamespacedName{Namespace: "apps", Name: "kolide"}}
	if _, err := r.Reconcile(ctx, key); err != nil {
		t.Fatal(err)
	}
	if err := kube.Get(ctx, key.NamespacedName, dpi); err != nil {
		t.Fatal(err)
	}
	if dpi.Status.AppliedGeneration != 1 || dpi.Status.AppliedAccountID != acctID {
		t.Fatalf("expected initial reconcile to stamp checkpoint, got %+v", dpi.Status)
	}

	// Simulate upgraded resource with matching AppliedHash/AppliedAt/Accepted=True but missing AppliedGeneration/AppliedAccountID.
	dpi.Status.AppliedGeneration = 0
	dpi.Status.AppliedAccountID = ""
	if err := kube.Status().Update(ctx, dpi); err != nil {
		t.Fatal(err)
	}
	// Advance clock by 1s (well inside freshness window) — gate MUST close to backfill checkpoint.
	now = now.Add(time.Second)
	if _, err := r.Reconcile(ctx, key); err != nil {
		t.Fatal(err)
	}
	if err := kube.Get(ctx, key.NamespacedName, dpi); err != nil {
		t.Fatal(err)
	}
	if dpi.Status.AppliedGeneration != 1 || dpi.Status.AppliedAccountID != acctID {
		t.Fatalf("expected gate to close and backfill AppliedGeneration/AppliedAccountID, got gen=%d acct=%q", dpi.Status.AppliedGeneration, dpi.Status.AppliedAccountID)
	}
}

func TestThirdReviewFinding4PendingSCIMServiceTokenBrokenSecretFailsClosed(t *testing.T) {
	ctx := context.Background()
	const acctID = "0123456789abcdef0123456789abcdef"

	idp := &v1alpha1.IdentityProvider{
		ObjectMeta: metav1.ObjectMeta{Name: "idp-scim", Namespace: "apps", Generation: 1},
		Spec:       v1alpha1.IdentityProviderSpec{AccountRef: corev1.LocalObjectReference{Name: "acct"}, Name: "apps/idp-scim", Type: "okta"},
		Status: v1alpha1.IdentityProviderStatus{
			IDPID: "cf-idp-scim", AppliedGeneration: 1, AppliedAccountID: acctID,
			Conditions: []metav1.Condition{{Type: "Accepted", Status: metav1.ConditionTrue, Reason: "Accepted", ObservedGeneration: 1}},
		},
	}
	tokSecret := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Name: "svc-tok-secret", Namespace: "apps"},
		Data: map[string][]byte{
			v1alpha1.ServiceTokenClientIDKey:     []byte("stale-client-id"),
			v1alpha1.ServiceTokenClientSecretKey: []byte("secret-val"),
		},
	}
	tok := &v1alpha1.ServiceToken{
		ObjectMeta: metav1.ObjectMeta{Name: "svc-tok", Namespace: "apps", Generation: 1},
		Spec:       v1alpha1.ServiceTokenSpec{AccountRef: corev1.LocalObjectReference{Name: "acct"}, Name: "apps/svc-tok", SecretRef: corev1.LocalObjectReference{Name: "svc-tok-secret"}},
		Status: v1alpha1.ServiceTokenStatus{
			TokenID: "cf-tok-1", ClientID: "current-client-id", AppliedGeneration: 1, AppliedAccountID: acctID,
			Conditions: []metav1.Condition{{Type: accessApplicationConditionAccepted, Status: metav1.ConditionFalse, Reason: "Pending", ObservedGeneration: 1}},
		},
	}
	h := newAccountOutageHarness(t, idp, tokSecret, tok)
	var acct v1alpha1.CloudflareAccount
	if err := h.kube.Get(ctx, types.NamespacedName{Name: "acct"}, &acct); err != nil {
		t.Fatal(err)
	}
	acct.Spec.Grants[0].PlatformObjects = v1alpha1.GrantPermissionAllowed
	if err := h.kube.Update(ctx, &acct); err != nil {
		t.Fatal(err)
	}

	var app v1alpha1.AccessApplication
	if err := h.kube.Get(ctx, types.NamespacedName{Namespace: "apps", Name: "app"}, &app); err != nil {
		t.Fatal(err)
	}
	app.Spec.Application.SCIMConfig = &v1alpha1.AccessApplicationSCIMConfig{
		IDPRef:    v1alpha1.AccessIdentityProviderReference{Name: "idp-scim"},
		RemoteURI: "https://idp.example.com/scim",
		Authentication: &v1alpha1.AccessSCIMAuthentication{
			AccessServiceToken: &v1alpha1.AccessSCIMAccessServiceTokenAuthentication{ServiceTokenRef: v1alpha1.NamespacedLocalObjectReference{Name: "svc-tok"}},
		},
	}
	if _, err := h.appR.resolveApplicationSCIMConfig(ctx, &app, &acct, nil, &remoteReferenceChecks{}); err == nil || isAccessDependencyPendingError(err) || accessValidationReason(err) != "TargetNotFound" {
		t.Fatalf("expected hard TargetNotFound for mismatched SCIM ServiceToken Secret despite Pending status, got %v", err)
	}
}

type accountGetRaceClient struct {
	client.Client
	onAccount func(*v1alpha1.CloudflareAccount)
}

func (c *accountGetRaceClient) Get(ctx context.Context, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
	if err := c.Client.Get(ctx, key, obj, opts...); err != nil {
		return err
	}
	if acct, ok := obj.(*v1alpha1.CloudflareAccount); ok && c.onAccount != nil {
		c.onAccount(acct)
	}
	return nil
}

func TestThirdReviewFinding5CloudflareClientNotReadyRaceRequeues(t *testing.T) {
	ctx := context.Background()
	h := newAccountOutageHarness(t)
	h.convergeHealthy(t)

	// Simulate race: resolveApplication sees healthy CloudflareAccount, then accessClientForAccount
	// inside r.cloudflareClient sees CloudflareAccount transition to unready.
	gets := 0
	h.appR.Client = &accountGetRaceClient{
		Client: h.kube,
		onAccount: func(acct *v1alpha1.CloudflareAccount) {
			gets++
			if gets >= 2 {
				meta.SetStatusCondition(&acct.Status.Conditions, metav1.Condition{
					Type: v1alpha1.CloudflareAccountConditionAccepted, Status: metav1.ConditionFalse, Reason: "CredentialsInvalid", ObservedGeneration: acct.Generation,
				})
			}
		},
	}
	res, err := h.appR.Reconcile(ctx, ctrl.Request{NamespacedName: types.NamespacedName{Namespace: "apps", Name: "app"}})
	if err != nil || res.RequeueAfter != accessApplicationRequeue {
		t.Fatalf("expected clean RequeueAfter=%v on r.cloudflareClient accountNotReady race, got res=%+v err=%v", accessApplicationRequeue, res, err)
	}
	if len(listAppAUDSecrets(t, h.kube)) != 1 {
		t.Fatal("accountNotReady race inside r.cloudflareClient must not revoke AUD handoff Secret")
	}
	var app v1alpha1.AccessApplication
	if err := h.kube.Get(ctx, types.NamespacedName{Namespace: "apps", Name: "app"}, &app); err != nil {
		t.Fatal(err)
	}
	if app.Annotations[accessApplicationRevocationAnnotation] != "" {
		t.Fatalf("accountNotReady race must not latch revocation, got %q", app.Annotations[accessApplicationRevocationAnnotation])
	}
}

func TestThirdReviewFinding6PrivateRouteDeletedOrMissingTargetFailClosed(t *testing.T) {
	ctx := context.Background()
	scheme := tunnelFreshnessScheme(t)
	const acctID = "0123456789abcdef0123456789abcdef"
	now := metav1.Now()

	nsApps := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "apps", Labels: map[string]string{"kubernetes.io/metadata.name": "apps"}}}
	acct := &v1alpha1.CloudflareAccount{
		ObjectMeta: metav1.ObjectMeta{Name: "acct", Generation: 1},
		Spec: v1alpha1.CloudflareAccountSpec{
			AccountID: acctID,
			Grants: []v1alpha1.CloudflareAccountGrant{{
				NamespaceSelector: metav1.LabelSelector{MatchLabels: map[string]string{"kubernetes.io/metadata.name": "apps"}},
				Exposures:         []v1alpha1.Exposure{v1alpha1.ExposurePrivate},
				Hostnames:         []string{"db.internal.example"},
				PlatformObjects:   v1alpha1.GrantPermissionAllowed,
				PrivateRoutes: &v1alpha1.CloudflarePrivateRouteGrant{
					HostnameRouteSelector: &metav1.LabelSelector{},
					NetworkRouteSelector:  &metav1.LabelSelector{},
				},
			}},
		},
		Status: v1alpha1.CloudflareAccountStatus{
			Verified: v1alpha1.CloudflareAccountVerifiedStatus{AccountID: acctID},
			Conditions: []metav1.Condition{
				{Type: v1alpha1.CloudflareAccountConditionAccepted, Status: metav1.ConditionFalse, Reason: "CredentialsInvalid", ObservedGeneration: 1},
			},
		},
	}
	deletingTunnel := &v1alpha1.CloudflareTunnel{
		ObjectMeta: metav1.ObjectMeta{Name: "deleting-edge", Namespace: "apps", DeletionTimestamp: &now, Finalizers: []string{v1alpha1.CloudflareTunnelFinalizer}},
		Spec:       v1alpha1.CloudflareTunnelSpec{AccountRef: corev1.LocalObjectReference{Name: "acct"}},
	}
	hr := &v1alpha1.HostnameRoute{
		ObjectMeta: metav1.ObjectMeta{Name: "hr-del-target", Namespace: "apps", Generation: 1, Finalizers: []string{v1alpha1.HostnameRouteFinalizer}},
		Spec: v1alpha1.HostnameRouteSpec{
			AccountRef: corev1.LocalObjectReference{Name: "acct"}, Hostname: "db.internal.example",
			TunnelRef: v1alpha1.TunnelReference{Name: "deleting-edge"},
		},
		Status: v1alpha1.HostnameRouteStatus{
			RouteID: "hr-1", ObservedGeneration: 1,
			Applied:    v1alpha1.HostnameRouteAppliedStatus{ObservedGeneration: 1, AccountID: acctID, Hostname: "db.internal.example", TunnelID: "t-1"},
			Conditions: []metav1.Condition{{Type: v1alpha1.PrivateNetworkConditionAccepted, Status: metav1.ConditionFalse, Reason: "Pending", ObservedGeneration: 1}},
		},
	}
	nr := &v1alpha1.NetworkRoute{
		ObjectMeta: metav1.ObjectMeta{Name: "nr-missing-warp", Namespace: "apps", Generation: 1, Finalizers: []string{v1alpha1.NetworkRouteFinalizer}},
		Spec: v1alpha1.NetworkRouteSpec{
			AccountRef: corev1.LocalObjectReference{Name: "acct"}, Network: "10.20.0.0/24",
			TunnelRef: v1alpha1.TunnelReference{Kind: v1alpha1.TunnelReferenceKindWARPConnector, Name: "missing-warp"},
		},
		Status: v1alpha1.NetworkRouteStatus{
			RouteID: "nr-1", ObservedGeneration: 1,
			Applied:    v1alpha1.NetworkRouteAppliedStatus{ObservedGeneration: 1, AccountID: acctID, Network: "10.20.0.0/24", TunnelID: "w-1", VirtualNetworkID: "vnet-1"},
			Conditions: []metav1.Condition{{Type: v1alpha1.PrivateNetworkConditionAccepted, Status: metav1.ConditionFalse, Reason: "Pending", ObservedGeneration: 1}},
		},
	}
	kube := fake.NewClientBuilder().WithScheme(scheme).
		WithStatusSubresource(&v1alpha1.HostnameRoute{}, &v1alpha1.NetworkRoute{}).
		WithObjects(nsApps, acct, deletingTunnel, hr, nr).
		Build()

	hrR := &HostnameRouteReconciler{Client: kube, Scheme: scheme}
	if _, err := hrR.Reconcile(ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(hr)}); err != nil {
		t.Fatal(err)
	}
	if err := kube.Get(ctx, client.ObjectKeyFromObject(hr), hr); err != nil {
		t.Fatal(err)
	}
	if acc := conditionByType(hr.Status.Conditions, v1alpha1.PrivateNetworkConditionAccepted); acc == nil || acc.Reason != "TargetNotFound" {
		t.Fatalf("expected HostnameRoute targeting deleting tunnel to fail closed with TargetNotFound, got %+v", acc)
	}

	nrR := &NetworkRouteReconciler{Client: kube, Scheme: scheme}
	if _, err := nrR.Reconcile(ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(nr)}); err != nil {
		t.Fatal(err)
	}
	if err := kube.Get(ctx, client.ObjectKeyFromObject(nr), nr); err != nil {
		t.Fatal(err)
	}
	if acc := conditionByType(nr.Status.Conditions, v1alpha1.PrivateNetworkConditionAccepted); acc == nil || acc.Reason != "TargetNotFound" {
		t.Fatalf("expected NetworkRoute targeting missing WARPConnector to fail closed with TargetNotFound, got %+v", acc)
	}
}

func TestThirdReviewFinding7AccessStandalonePendingRequeue(t *testing.T) {
	ctx := context.Background()
	scheme := tunnelFreshnessScheme(t)
	now := metav1.Now()
	const acctID = "0123456789abcdef0123456789abcdef"

	nsApps := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "apps", Labels: map[string]string{"kubernetes.io/metadata.name": "apps"}}}
	secret := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: "cf-tok", Namespace: "apps"}, Data: map[string][]byte{"token": []byte("tok")}}
	acct := &v1alpha1.CloudflareAccount{
		ObjectMeta: metav1.ObjectMeta{Name: "acct", Generation: 1},
		Spec: v1alpha1.CloudflareAccountSpec{
			AccountID:   acctID,
			Credentials: v1alpha1.CloudflareAccountCredentials{APITokenSecretRef: v1alpha1.NamespacedSecretKeyReference{Name: "cf-tok", Namespace: "apps", Key: "token"}},
			Grants: []v1alpha1.CloudflareAccountGrant{{
				NamespaceSelector: metav1.LabelSelector{MatchLabels: map[string]string{"kubernetes.io/metadata.name": "apps"}},
				PlatformObjects:   v1alpha1.GrantPermissionAllowed,
			}},
		},
		Status: v1alpha1.CloudflareAccountStatus{
			Verified: v1alpha1.CloudflareAccountVerifiedStatus{AccountID: acctID, TeamName: "team", AuthDomain: "team.cloudflareaccess.com"},
			Conditions: []metav1.Condition{
				{Type: v1alpha1.CloudflareAccountConditionAccepted, Status: metav1.ConditionTrue, Reason: "Accepted", ObservedGeneration: 1},
				{Type: v1alpha1.CloudflareAccountConditionCredentialsValid, Status: metav1.ConditionTrue, Reason: "Verified", ObservedGeneration: 1},
			},
		},
	}
	idp := &v1alpha1.IdentityProvider{
		ObjectMeta: metav1.ObjectMeta{Name: "idp-pending", Namespace: "apps", Generation: 1},
		Spec:       v1alpha1.IdentityProviderSpec{AccountRef: corev1.LocalObjectReference{Name: "acct"}, Name: "apps/idp-pending", Type: "onetimepin"},
		Status: v1alpha1.IdentityProviderStatus{
			IDPID:             "cf-idp-1",
			AppliedGeneration: 1, AppliedAccountID: acctID,
			Conditions: []metav1.Condition{{Type: "Accepted", Status: metav1.ConditionFalse, Reason: "Pending", ObservedGeneration: 1, LastTransitionTime: now}},
		},
	}
	standalone := &v1alpha1.AccessStandaloneApplication{
		ObjectMeta: metav1.ObjectMeta{Name: "bm", Namespace: "apps", Generation: 1, Finalizers: []string{v1alpha1.AccessStandaloneApplicationFinalizer}},
		Spec: v1alpha1.AccessStandaloneApplicationSpec{
			AccountRef: corev1.LocalObjectReference{Name: "acct"},
			Type:       v1alpha1.AccessStandaloneApplicationTypeBookmark,
			Bookmark:   &v1alpha1.AccessBookmarkApplicationSpec{URL: "https://internal.example.com"},
			Application: v1alpha1.AccessApplicationSettings{
				Name:           "apps/bm",
				AllowedIDPRefs: []v1alpha1.AccessIdentityProviderReference{{Name: "idp-pending"}},
			},
		},
	}
	kube := fake.NewClientBuilder().WithScheme(scheme).
		WithStatusSubresource(&v1alpha1.AccessStandaloneApplication{}).
		WithObjects(nsApps, secret, acct, idp, standalone).
		Build()
	r := &AccessStandaloneApplicationReconciler{
		Client: kube, Scheme: scheme,
		NewCloudflareClient: func(string, string) (flarecloudflare.AccessAPI, error) { return &denialRecordingAccessAPI{}, nil },
		Now:                 func() time.Time { return now.Time },
	}
	res, err := r.Reconcile(ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(standalone)})
	if err != nil {
		t.Fatalf("expected Pending AccessStandaloneApplication reconcile to return nil error, got %v", err)
	}
	if res.RequeueAfter != accessApplicationRequeue {
		t.Fatalf("expected RequeueAfter=%v on Pending AccessStandaloneApplication dependency, got %v", accessApplicationRequeue, res.RequeueAfter)
	}
}

func TestFourthReviewFinding1WildcardPrivateListenerOutageConvergence(t *testing.T) {
	ctx := context.Background()
	scheme := tunnelFreshnessScheme(t)
	account := privatePrerequisiteAccount("tenant", true)
	account.Generation = 1
	account.Spec.Grants[0].Hostnames = []string{"*.example.com"}
	account.Spec.Grants[0].PrivateRoutes = &v1alpha1.CloudflarePrivateRouteGrant{
		HostnameRouteSelector: &metav1.LabelSelector{},
		NetworkRouteSelector:  &metav1.LabelSelector{},
	}
	account.Status.Verified.AccountID = account.Spec.AccountID
	account.Status.Conditions = []metav1.Condition{
		{Type: v1alpha1.CloudflareAccountConditionAccepted, Status: metav1.ConditionFalse, Reason: "CredentialsInvalid", ObservedGeneration: 1},
		{Type: v1alpha1.CloudflareAccountConditionCredentialsValid, Status: metav1.ConditionFalse, Reason: "CredentialsInvalid", ObservedGeneration: 1},
	}

	tunnel := &v1alpha1.CloudflareTunnel{
		ObjectMeta: metav1.ObjectMeta{Name: "tunnel", Namespace: "tenant"},
		Spec: v1alpha1.CloudflareTunnelSpec{
			AccountRef: corev1.LocalObjectReference{Name: account.Name}, ManagementPolicy: v1alpha1.ManagementPolicyManaged,
			Listeners: []v1alpha1.CloudflareTunnelListener{{Name: "private", Exposure: v1alpha1.ExposurePrivate, VirtualNetworkRef: &corev1.LocalObjectReference{Name: "prod"}}},
		},
		Status: v1alpha1.CloudflareTunnelStatus{
			TunnelID: "tunnel-id", AccountID: account.Spec.AccountID, OwnershipVerified: true,
			ConfigVersion: v1alpha1.CloudflareTunnelConfigVersion{Desired: 1, Applied: 1},
			Listeners:     []v1alpha1.CloudflareTunnelListenerStatus{{Name: "private", Exposure: v1alpha1.ExposurePrivate}},
			Hostnames: []v1alpha1.CloudflareTunnelHostnameStatus{
				{Hostname: "*.example.com", ProtectionDomain: "private-blocked", Guard: v1alpha1.HostnameGuardBlocked, AppliedVersion: 1},
				{Hostname: "api.example.com", ProtectionDomain: "private-app-b", Guard: v1alpha1.HostnameGuardForwarding, AppliedVersion: 1},
				{Hostname: "b.example.com", ProtectionDomain: "private-app-b", Guard: v1alpha1.HostnameGuardForwarding, AppliedVersion: 1},
			},
		},
	}
	enabled := true
	ds := &v1alpha1.DeviceSettings{
		ObjectMeta: metav1.ObjectMeta{Name: "default", Namespace: "tenant", Generation: 1},
		Spec:       v1alpha1.DeviceSettingsSpec{AccountRef: corev1.LocalObjectReference{Name: account.Name}},
		Status: v1alpha1.DeviceSettingsStatus{
			ObservedGeneration: 1, AppliedGeneration: 1, AppliedAccountID: account.Spec.AccountID,
			Observed:   v1alpha1.DeviceSettingsValues{GatewayProxyEnabled: &enabled, GatewayUDPProxyEnabled: &enabled},
			Conditions: []metav1.Condition{{Type: v1alpha1.DeviceSettingsConditionAccepted, Status: metav1.ConditionFalse, Reason: "Pending", ObservedGeneration: 1}},
		},
	}
	vnets := []v1alpha1.VirtualNetwork{{
		ObjectMeta: metav1.ObjectMeta{Name: "prod", Namespace: "tenant", Generation: 1},
		Spec:       v1alpha1.VirtualNetworkSpec{AccountRef: corev1.LocalObjectReference{Name: account.Name}},
		Status: v1alpha1.VirtualNetworkStatus{
			VirtualNetworkID: "vnet-prod", ObservedGeneration: 1, AppliedGeneration: 1, AppliedAccountID: account.Spec.AccountID,
			Conditions: []metav1.Condition{{Type: v1alpha1.PrivateNetworkConditionAccepted, Status: metav1.ConditionFalse, Reason: "Pending", ObservedGeneration: 1}},
		},
	}}
	routes := []v1alpha1.HostnameRoute{{
		ObjectMeta: metav1.ObjectMeta{Name: "priv-wildcard", Namespace: "tenant", Generation: 1},
		Spec:       v1alpha1.HostnameRouteSpec{AccountRef: corev1.LocalObjectReference{Name: account.Name}, Hostname: "*.example.com", TunnelRef: v1alpha1.TunnelReference{Name: "tunnel"}},
		Status: v1alpha1.HostnameRouteStatus{
			RouteID: "hr-1", ObservedGeneration: 1,
			Applied:    v1alpha1.HostnameRouteAppliedStatus{ObservedGeneration: 1, AccountID: account.Spec.AccountID, Hostname: "*.example.com", TunnelID: "tunnel-id"},
			Conditions: []metav1.Condition{{Type: v1alpha1.PrivateNetworkConditionAccepted, Status: metav1.ConditionFalse, Reason: "Pending", ObservedGeneration: 1}},
		},
	}}
	apps := []v1alpha1.AccessApplication{
		{ObjectMeta: metav1.ObjectMeta{Name: "app-b", Namespace: "tenant"}, Spec: v1alpha1.AccessApplicationSpec{OriginJWT: v1alpha1.AccessOriginJWTSpec{AssumeGatewayTLSDecryption: true}}},
		{ObjectMeta: metav1.ObjectMeta{Name: "app-c", Namespace: "tenant"}, Spec: v1alpha1.AccessApplicationSpec{OriginJWT: v1alpha1.AccessOriginJWTSpec{AssumeGatewayTLSDecryption: true}}},
	}
	namespaces := []corev1.Namespace{{ObjectMeta: metav1.ObjectMeta{Name: "tenant", Labels: map[string]string{"tenant": "true"}}}}
	kube := fake.NewClientBuilder().WithScheme(scheme).WithObjects(&namespaces[0], ds).Build()
	r := &GatewayReconciler{Client: kube, Scheme: scheme, CloudflareFactory: gatewayCloudflareFactory{api: &privatePrerequisiteAPI{}}}

	gw := &ir.Gateway{
		Key: types.NamespacedName{Namespace: "tenant", Name: "gateway"},
		UID: "gw-uid",
		Listeners: []ir.Listener{{
			Name: "private", Hostname: "*.example.com", Port: 443, EnvoyPort: 443, Protocol: "HTTPS", Exposure: ir.ExposurePrivate, Binding: ir.ListenerBindingLoopback,
		}},
		Domains: []ir.ProtectionDomain{
			{
				Name: "private-blocked", ListenerName: "private", EnvoyPort: 443, Protected: false, Guard: ir.GuardBlocked,
				VirtualHosts: []ir.VirtualHost{{Hostname: "*.example.com"}},
			},
			{
				Name: "private-app-b", ListenerName: "private", EnvoyPort: 443, Protected: true, AccessApplication: "tenant/app-b", Guard: ir.GuardForwarding,
				VirtualHosts: []ir.VirtualHost{{Hostname: "api.example.com"}, {Hostname: "b.example.com"}},
			},
			{
				Name: "private-app-c", ListenerName: "private", EnvoyPort: 443, Protected: true, AccessApplication: "tenant/app-c", Guard: ir.GuardForwarding,
				VirtualHosts: []ir.VirtualHost{{Hostname: "c.example.com"}},
			},
		},
	}

	state, err := r.reconcilePrivatePrerequisites(ctx, gw, tunnel, account, privateInputsView(namespaces, vnets, nil, routes, apps))
	if err != nil {
		t.Fatal(err)
	}
	if gw.Domains[0].Guard != ir.GuardBlocked {
		t.Fatalf("expected catch-all domain to remain Blocked, got %v", gw.Domains[0].Guard)
	}
	if gw.Domains[1].Guard != ir.GuardForwarding {
		t.Fatalf("expected converged wildcard concrete hosts (app-b) to stay Forwarding during outage, got guard=%v reason=%q", gw.Domains[1].Guard, gw.Domains[1].BlockReason)
	}
	if gw.Domains[2].Guard != ir.GuardBlocked || state.Pending == "" {
		t.Fatalf("expected unconverged wildcard domain (app-c) to block fail-closed while keeping pending notice, got guard=%v pending=%q", gw.Domains[2].Guard, state.Pending)
	}
}

func TestFourthReviewFinding2SCIMAndServiceTokenSecretWatchWakesApp(t *testing.T) {
	ctx := context.Background()
	scheme := tunnelFreshnessScheme(t)

	basicSecret := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: "scim-basic", Namespace: "apps"}}
	bearerSecret := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: "scim-bearer", Namespace: "apps"}}
	oauthSecret := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: "scim-oauth", Namespace: "apps"}}
	svcTokenSecret := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: "svc-tok-cred", Namespace: "tokens"}}
	svcToken := &v1alpha1.ServiceToken{
		ObjectMeta: metav1.ObjectMeta{Name: "tok-1", Namespace: "tokens"},
		Spec:       v1alpha1.ServiceTokenSpec{SecretRef: corev1.LocalObjectReference{Name: "svc-tok-cred"}},
	}
	app := &v1alpha1.AccessApplication{
		ObjectMeta: metav1.ObjectMeta{Name: "app-scim", Namespace: "apps"},
		Spec: v1alpha1.AccessApplicationSpec{
			Application: v1alpha1.AccessApplicationSettings{
				SCIMConfig: &v1alpha1.AccessApplicationSCIMConfig{
					IDPRef:    v1alpha1.AccessIdentityProviderReference{Name: "idp"},
					RemoteURI: "https://idp.example.com/scim",
					Authentication: &v1alpha1.AccessSCIMAuthentication{
						Multiple: []v1alpha1.AccessSCIMAuthenticationMethod{
							{HTTPBasic: &v1alpha1.AccessSCIMHTTPBasicAuthentication{User: "u", PasswordSecretRef: v1alpha1.AccessApplicationSecretKeyReference{Name: "scim-basic", Key: "pw"}}},
							{OAuthBearerToken: &v1alpha1.AccessSCIMOAuthBearerTokenAuthentication{TokenSecretRef: v1alpha1.AccessApplicationSecretKeyReference{Name: "scim-bearer", Key: "tok"}}},
							{OAuth2: &v1alpha1.AccessSCIMOAuth2Authentication{AuthorizationURL: "https://a", TokenURL: "https://t", ClientID: "c", ClientSecretRef: v1alpha1.AccessApplicationSecretKeyReference{Name: "scim-oauth", Key: "sec"}}},
							{AccessServiceToken: &v1alpha1.AccessSCIMAccessServiceTokenAuthentication{ServiceTokenRef: v1alpha1.NamespacedLocalObjectReference{Namespace: "tokens", Name: "tok-1"}}},
						},
					},
				},
			},
		},
	}

	kube := fake.NewClientBuilder().WithScheme(scheme).
		WithObjects(basicSecret, bearerSecret, oauthSecret, svcTokenSecret, svcToken, app).
		Build()
	r := &AccessApplicationReconciler{Client: kube, Scheme: scheme}
	want := types.NamespacedName{Namespace: "apps", Name: "app-scim"}
	for _, secret := range []*corev1.Secret{basicSecret, bearerSecret, oauthSecret, svcTokenSecret} {
		reqs := r.mapHandoffSecretToApplications(ctx, secret)
		if len(reqs) != 1 || reqs[0].NamespacedName != want {
			t.Fatalf("Secret %s/%s failed to wake %s: got %v", secret.Namespace, secret.Name, want, reqs)
		}
	}
}

func TestFourthReviewFinding3CloudflareClientMissingTokenAndAccountRevisionRace(t *testing.T) {
	ctx := context.Background()

	// (a) Deleting the API token Secret between resolveApplication and r.cloudflareClient
	// must route through reconcileAccountOutage (freeze LKG + requeue without AUD revocation).
	h := newAccountOutageHarness(t)
	h.convergeHealthy(t)
	secretDeleted := false
	h.appR.Client = &accountGetRaceClient{
		Client: h.kube,
		onAccount: func(*v1alpha1.CloudflareAccount) {
			if !secretDeleted {
				secretDeleted = true
				_ = h.kube.Delete(ctx, &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: "cf-token", Namespace: "apps"}})
			}
		},
	}
	res, err := h.appR.Reconcile(ctx, ctrl.Request{NamespacedName: types.NamespacedName{Namespace: "apps", Name: "app"}})
	if err != nil || res.RequeueAfter != accessApplicationRequeue {
		t.Fatalf("expected clean AccountUnavailable freeze + RequeueAfter=%v on missing token Secret race, got res=%+v err=%v", accessApplicationRequeue, res, err)
	}
	if len(listAppAUDSecrets(t, h.kube)) != 1 {
		t.Fatal("missing token Secret race inside r.cloudflareClient must not revoke AUD handoff Secret")
	}
	var app v1alpha1.AccessApplication
	if err := h.kube.Get(ctx, types.NamespacedName{Namespace: "apps", Name: "app"}, &app); err != nil {
		t.Fatal(err)
	}
	if acc := conditionByType(app.Status.Conditions, accessApplicationConditionAccepted); acc == nil || acc.Reason != "AccountUnavailable" {
		t.Fatalf("expected Accepted=False(AccountUnavailable), got %+v", acc)
	}

	// (b) Changing CloudflareAccount Spec.AccountID / ResourceVersion between resolveApplication
	// and r.cloudflareClient must fail the client check and requeue without mutation or revocation.
	h2 := newAccountOutageHarness(t)
	h2.convergeHealthy(t)
	gets := 0
	h2.appR.Client = &accountGetRaceClient{
		Client: h2.kube,
		onAccount: func(acct *v1alpha1.CloudflareAccount) {
			gets++
			if gets >= 2 {
				acct.ResourceVersion = "999999"
				acct.Spec.AccountID = "ffffffffffffffffffffffffffffffff"
			}
		},
	}
	res2, err2 := h2.appR.Reconcile(ctx, ctrl.Request{NamespacedName: types.NamespacedName{Namespace: "apps", Name: "app"}})
	if err2 != nil || res2.RequeueAfter != accessApplicationRequeue {
		t.Fatalf("expected RequeueAfter=%v on account revision mismatch race, got res=%+v err=%v", accessApplicationRequeue, res2, err2)
	}
	if len(listAppAUDSecrets(t, h2.kube)) != 1 {
		t.Fatal("account revision mismatch race must not revoke AUD handoff Secret")
	}
}

func TestFifthReviewFinding1MixedSameDomainWildcardPrivateHTTPSAndPodIPFallback(t *testing.T) {
	ctx := context.Background()
	scheme := tunnelFreshnessScheme(t)
	account := privatePrerequisiteAccount("tenant", true)
	account.Generation = 1
	account.Spec.Grants[0].Hostnames = []string{"*.example.com"}
	account.Spec.Grants[0].PrivateRoutes = &v1alpha1.CloudflarePrivateRouteGrant{
		HostnameRouteSelector: &metav1.LabelSelector{},
		NetworkRouteSelector:  &metav1.LabelSelector{},
	}
	account.Status.Verified.AccountID = account.Spec.AccountID
	account.Status.Verified.TeamName = "team"
	account.Status.Verified.AuthDomain = "team.cloudflareaccess.com"
	account.Status.Conditions = []metav1.Condition{
		{Type: v1alpha1.CloudflareAccountConditionAccepted, Status: metav1.ConditionFalse, Reason: "CredentialsInvalid", ObservedGeneration: 1},
		{Type: v1alpha1.CloudflareAccountConditionCredentialsValid, Status: metav1.ConditionFalse, Reason: "CredentialsInvalid", ObservedGeneration: 1},
	}

	protectedDomain := ir.ProtectionDomain{
		Name:              "private-app-b",
		ListenerName:      "private",
		EnvoyPort:         443,
		Protected:         true,
		AccessApplication: "tenant/app-b",
		Access: &ir.AccessGuard{
			AUDs:       []string{"aud-b"},
			TeamName:   "team",
			AuthDomain: "team.cloudflareaccess.com",
		},
		Guard: ir.GuardForwarding,
		VirtualHosts: []ir.VirtualHost{
			{
				Name: "vh-api", Hostname: "api.example.com",
				Routes: []ir.Route{{Name: "r-api", Match: ir.PathMatch{Type: "PathPrefix", Value: "/"}, Backends: []ir.BackendRef{{ClusterName: "c-api", Port: 80, Weight: 1}}}},
			},
			{
				Name: "vh-new", Hostname: "new.example.com",
				Routes: []ir.Route{{Name: "r-new", Match: ir.PathMatch{Type: "PathPrefix", Value: "/"}, Backends: []ir.BackendRef{{ClusterName: "c-new", Port: 80, Weight: 1}}}},
			},
		},
	}
	expectedBinding := accessBindingDigest(protectedDomain)
	if expectedBinding == "" {
		t.Fatal("expected non-empty accessBindingDigest for protectedDomain")
	}

	unprotectedDomain := ir.ProtectionDomain{
		Name:         "private-unprotected",
		ListenerName: "private",
		EnvoyPort:    443,
		Protected:    false,
		Guard:        ir.GuardUnprotected,
		VirtualHosts: []ir.VirtualHost{
			{
				Name: "vh-pub", Hostname: "pub.example.com",
				Routes: []ir.Route{{Name: "r-pub", Match: ir.PathMatch{Type: "PathPrefix", Value: "/"}, Backends: []ir.BackendRef{{ClusterName: "c-pub", Port: 80, Weight: 1}}}},
			},
			{
				Name: "vh-new-pub", Hostname: "new-pub.example.com",
				Routes: []ir.Route{{Name: "r-new-pub", Match: ir.PathMatch{Type: "PathPrefix", Value: "/"}, Backends: []ir.BackendRef{{ClusterName: "c-new-pub", Port: 80, Weight: 1}}}},
			},
		},
	}

	gw := &ir.Gateway{
		Key:        types.NamespacedName{Namespace: "tenant", Name: "gateway"},
		UID:        "gw-uid",
		Cloudflare: &ir.Cloudflare{AccountID: account.Spec.AccountID, TunnelName: "tunnel"},
		Listeners: []ir.Listener{{
			Name: "private", Hostname: "*.example.com", Port: 443, EnvoyPort: 443, Protocol: "HTTPS",
			Exposure: ir.ExposurePrivate, Binding: ir.ListenerBindingPodIP,
			TLS: &ir.TLSRef{Secret: "listener-cert"},
		}},
		Secrets: []ir.TLSSecret{{Name: "listener-cert", Certificate: []byte("cert"), PrivateKey: []byte("key")}},
		Domains: []ir.ProtectionDomain{
			{
				Name: "private-blocked", ListenerName: "private", EnvoyPort: 443, Protected: false, Guard: ir.GuardBlocked,
				VirtualHosts: []ir.VirtualHost{{Name: "vh-wildcard", Hostname: "*.example.com"}},
			},
			protectedDomain,
			unprotectedDomain,
		},
		Clusters: []ir.Cluster{
			{Name: "c-api", Endpoints: []ir.Endpoint{{Address: "10.0.0.1", Port: 80}}},
			{Name: "c-new", Endpoints: []ir.Endpoint{{Address: "10.0.0.2", Port: 80}}},
			{Name: "c-pub", Endpoints: []ir.Endpoint{{Address: "10.0.0.3", Port: 80}}},
			{Name: "c-new-pub", Endpoints: []ir.Endpoint{{Address: "10.0.0.4", Port: 80}}},
		},
	}

	tunnel := &v1alpha1.CloudflareTunnel{
		ObjectMeta: metav1.ObjectMeta{Name: "tunnel", Namespace: "tenant"},
		Spec: v1alpha1.CloudflareTunnelSpec{
			AccountRef: corev1.LocalObjectReference{Name: account.Name}, ManagementPolicy: v1alpha1.ManagementPolicyManaged,
			Listeners: []v1alpha1.CloudflareTunnelListener{{Name: "private", Exposure: v1alpha1.ExposurePrivate, VirtualNetworkRef: &corev1.LocalObjectReference{Name: "prod"}}},
		},
		Status: v1alpha1.CloudflareTunnelStatus{
			TunnelID: "tunnel-id", AccountID: account.Spec.AccountID, OwnershipVerified: true,
			ConfigVersion: v1alpha1.CloudflareTunnelConfigVersion{Desired: 1, Applied: 1},
			Listeners:     []v1alpha1.CloudflareTunnelListenerStatus{{Name: "private", Exposure: v1alpha1.ExposurePrivate}},
			Hostnames: []v1alpha1.CloudflareTunnelHostnameStatus{
				{Hostname: "*.example.com", ProtectionDomain: "private-blocked", Guard: v1alpha1.HostnameGuardBlocked, AppliedVersion: 1},
				{Hostname: "api.example.com", ProtectionDomain: "private-app-b", AccessApplication: "tenant/app-b", AccessBinding: expectedBinding, Guard: v1alpha1.HostnameGuardForwarding, AppliedVersion: 1},
				{Hostname: "pub.example.com", ProtectionDomain: "private-unprotected", Guard: v1alpha1.HostnameGuardUnprotected, AppliedVersion: 1},
			},
		},
	}

	// Step 1: accessBlockFirstGateway splits only the newly claimed protected virtual host (new.example.com)
	// out into Blocked(AccessTransition), leaving api.example.com Forwarding.
	gw, blockFirstChanged, err := accessBlockFirstGateway(gw, tunnel)
	if err != nil || !blockFirstChanged {
		t.Fatalf("expected accessBlockFirstGateway to split mixed Private TLS domain, got changed=%t err=%v", blockFirstChanged, err)
	}

	enabled := true
	ds := &v1alpha1.DeviceSettings{
		ObjectMeta: metav1.ObjectMeta{Name: "default", Namespace: "tenant", Generation: 1},
		Spec:       v1alpha1.DeviceSettingsSpec{AccountRef: corev1.LocalObjectReference{Name: account.Name}},
		Status: v1alpha1.DeviceSettingsStatus{
			ObservedGeneration: 1, AppliedGeneration: 1, AppliedAccountID: account.Spec.AccountID,
			Observed:   v1alpha1.DeviceSettingsValues{GatewayProxyEnabled: &enabled, GatewayUDPProxyEnabled: &enabled},
			Conditions: []metav1.Condition{{Type: v1alpha1.DeviceSettingsConditionAccepted, Status: metav1.ConditionFalse, Reason: "Pending", ObservedGeneration: 1}},
		},
	}
	vnets := []v1alpha1.VirtualNetwork{{
		ObjectMeta: metav1.ObjectMeta{Name: "prod", Namespace: "tenant", Generation: 1},
		Spec:       v1alpha1.VirtualNetworkSpec{AccountRef: corev1.LocalObjectReference{Name: account.Name}},
		Status: v1alpha1.VirtualNetworkStatus{
			VirtualNetworkID: "vnet-prod", ObservedGeneration: 1, AppliedGeneration: 1, AppliedAccountID: account.Spec.AccountID,
			Conditions: []metav1.Condition{{Type: v1alpha1.PrivateNetworkConditionAccepted, Status: metav1.ConditionFalse, Reason: "Pending", ObservedGeneration: 1}},
		},
	}}
	routes := []v1alpha1.HostnameRoute{{
		ObjectMeta: metav1.ObjectMeta{Name: "priv-wildcard", Namespace: "tenant", Generation: 1},
		Spec:       v1alpha1.HostnameRouteSpec{AccountRef: corev1.LocalObjectReference{Name: account.Name}, Hostname: "*.example.com", TunnelRef: v1alpha1.TunnelReference{Name: "tunnel"}},
		Status: v1alpha1.HostnameRouteStatus{
			RouteID: "hr-1", ObservedGeneration: 1,
			Applied:    v1alpha1.HostnameRouteAppliedStatus{ObservedGeneration: 1, AccountID: account.Spec.AccountID, Hostname: "*.example.com", TunnelID: "tunnel-id"},
			Conditions: []metav1.Condition{{Type: v1alpha1.PrivateNetworkConditionAccepted, Status: metav1.ConditionFalse, Reason: "Pending", ObservedGeneration: 1}},
		},
	}}
	apps := []v1alpha1.AccessApplication{
		{ObjectMeta: metav1.ObjectMeta{Name: "app-b", Namespace: "tenant"}, Spec: v1alpha1.AccessApplicationSpec{OriginJWT: v1alpha1.AccessOriginJWTSpec{AssumeGatewayTLSDecryption: true}}},
	}
	namespaces := []corev1.Namespace{{ObjectMeta: metav1.ObjectMeta{Name: "tenant", Labels: map[string]string{"tenant": "true"}}}}
	kube := fake.NewClientBuilder().WithScheme(scheme).WithObjects(&namespaces[0], ds).Build()
	r := &GatewayReconciler{Client: kube, Scheme: scheme, CloudflareFactory: gatewayCloudflareFactory{api: &privatePrerequisiteAPI{}}}

	// Step 2: reconcilePrivatePrerequisites during outage splits the mixed unprotected domain too,
	// preserves api.example.com (Forwarding) + pub.example.com (Unprotected), blocks new hosts, and keeps PodIPFallback.
	state, err := r.reconcilePrivatePrerequisites(ctx, gw, tunnel, account, privateInputsView(namespaces, vnets, nil, routes, apps))
	if err != nil {
		t.Fatal(err)
	}
	if !state.Degraded {
		t.Fatal("expected partial-outage PodIP private listener with forwarding hosts to retain Degraded=true (PodIPFallback)")
	}
	cond := privateListenerCondition(gw, state, metav1.Now())
	if cond.Status != metav1.ConditionTrue || cond.Reason != "PodIPFallback" {
		t.Fatalf("expected PrivateListenerDegraded=True(PodIPFallback), got %+v", cond)
	}

	// Step 3: Verify xDS translation succeeds and each concrete virtual host gets the exact guard.
	snap, err := translator.Build(gw, nil)
	if err != nil {
		t.Fatalf("translator.Build failed on split wildcard private TLS domains: %v", err)
	}
	hostRouteAction := make(map[string]bool)
	hostDirectBlock := make(map[string]bool)
	for _, msg := range snap.GetResources(resource.RouteType) {
		rc, ok := msg.(*routev3.RouteConfiguration)
		if !ok {
			continue
		}
		for _, vh := range rc.VirtualHosts {
			for _, host := range vh.Domains {
				if len(vh.Routes) == 0 {
					continue
				}
				if vh.Routes[0].GetRoute() != nil {
					hostRouteAction[host] = true
				}
				if dr := vh.Routes[0].GetDirectResponse(); dr != nil && dr.Status == 403 {
					hostDirectBlock[host] = true
				}
			}
		}
	}
	if !hostRouteAction["api.example.com"] || !hostRouteAction["pub.example.com"] {
		t.Fatalf("expected converged api.example.com and pub.example.com to remain forwarding in xDS, got route=%v block=%v", hostRouteAction, hostDirectBlock)
	}
	if !hostDirectBlock["new.example.com"] || !hostDirectBlock["new-pub.example.com"] || !hostDirectBlock["*.example.com"] {
		t.Fatalf("expected unconverged/catch-all hosts to return 403 in xDS, got route=%v block=%v", hostRouteAction, hostDirectBlock)
	}
}

func TestFifthReviewFinding2UnverifiedTokenSecretRotationBlocked(t *testing.T) {
	ctx := context.Background()
	h := newAccountOutageHarness(t)
	h.convergeHealthy(t)

	// Confirm SecretResourceVersion was recorded on CloudflareAccount.Status.Verified,
	// then rotate APITokenSecretRef Secret in-place to a new nonempty value without reconciling CloudflareAccount.
	var acct v1alpha1.CloudflareAccount
	if err := h.kube.Get(ctx, types.NamespacedName{Name: "acct"}, &acct); err != nil {
		t.Fatal(err)
	}
	if acct.Status.Verified.SecretResourceVersion == "" {
		t.Fatal("expected convergeHealthy to populate CloudflareAccount.Status.Verified.SecretResourceVersion")
	}
	var secret corev1.Secret
	if err := h.kube.Get(ctx, types.NamespacedName{Namespace: "apps", Name: "cf-token"}, &secret); err != nil {
		t.Fatal(err)
	}
	secret.Data["token"] = []byte("rotated-unverified-token")
	if err := h.kube.Update(ctx, &secret); err != nil {
		t.Fatal(err)
	}
	if err := h.kube.Get(ctx, types.NamespacedName{Namespace: "apps", Name: "cf-token"}, &secret); err != nil {
		t.Fatal(err)
	}
	if secret.ResourceVersion == acct.Status.Verified.SecretResourceVersion {
		t.Fatal("expected in-place Secret update to advance ResourceVersion past verified revision")
	}

	h.appCF.mu.Lock()
	callsBefore := len(h.appCF.calls)
	h.appCF.mu.Unlock()
	res, err := h.appR.Reconcile(ctx, ctrl.Request{NamespacedName: types.NamespacedName{Namespace: "apps", Name: "app"}})
	if err != nil || res.RequeueAfter != accessApplicationRequeue {
		t.Fatalf("expected unverified token Secret rotation to freeze LKG + RequeueAfter=%v, got res=%+v err=%v", accessApplicationRequeue, res, err)
	}
	h.appCF.mu.Lock()
	callsAfter := len(h.appCF.calls)
	h.appCF.mu.Unlock()
	if callsAfter != callsBefore {
		t.Fatalf("expected 0 Cloudflare calls using unverified rotated token, got %d new calls", callsAfter-callsBefore)
	}
	if len(listAppAUDSecrets(t, h.kube)) != 1 {
		t.Fatal("unverified token Secret rotation must not revoke AUD handoff Secret")
	}
	var app v1alpha1.AccessApplication
	if err := h.kube.Get(ctx, types.NamespacedName{Namespace: "apps", Name: "app"}, &app); err != nil {
		t.Fatal(err)
	}
	if acc := conditionByType(app.Status.Conditions, accessApplicationConditionAccepted); acc == nil || acc.Reason != "AccountUnavailable" {
		t.Fatalf("expected Accepted=False(AccountUnavailable), got %+v", acc)
	}
}

func TestSixthReviewFinding1GatewayUnverifiedTokenRotationUsesOutageLKGWithoutBackoff(t *testing.T) {
	ctx := context.Background()
	scheme := tunnelFreshnessScheme(t)
	account := privatePrerequisiteAccount("tenant", true)
	account.Generation = 1
	account.Spec.Grants[0].PrivateRoutes = &v1alpha1.CloudflarePrivateRouteGrant{
		HostnameRouteSelector: &metav1.LabelSelector{},
		NetworkRouteSelector:  &metav1.LabelSelector{},
	}
	account.Status.Verified.AccountID = account.Spec.AccountID
	account.Status.Verified.SecretResourceVersion = "1"
	account.Status.Conditions = []metav1.Condition{
		{Type: v1alpha1.CloudflareAccountConditionAccepted, Status: metav1.ConditionTrue, Reason: "Accepted", ObservedGeneration: 1},
		{Type: v1alpha1.CloudflareAccountConditionCredentialsValid, Status: metav1.ConditionTrue, Reason: "Verified", ObservedGeneration: 1},
	}

	// Token Secret has already been rotated in-place to ResourceVersion "2", ahead of Verified.SecretResourceVersion "1".
	rotatedSecret := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{
			Name: account.Spec.Credentials.APITokenSecretRef.Name, Namespace: account.Spec.Credentials.APITokenSecretRef.Namespace,
			ResourceVersion: "2",
		},
		Data: map[string][]byte{"token": []byte("rotated-unverified-token")},
	}
	tunnel := &v1alpha1.CloudflareTunnel{
		ObjectMeta: metav1.ObjectMeta{Name: "tunnel", Namespace: "tenant", Generation: 1, UID: "t-uid"},
		Spec: v1alpha1.CloudflareTunnelSpec{
			AccountRef: corev1.LocalObjectReference{Name: account.Name}, ManagementPolicy: v1alpha1.ManagementPolicyManaged,
			Listeners: []v1alpha1.CloudflareTunnelListener{{Name: "private", Exposure: v1alpha1.ExposurePrivate, VirtualNetworkRef: &corev1.LocalObjectReference{Name: "prod"}}},
		},
		Status: v1alpha1.CloudflareTunnelStatus{
			TunnelID: "tunnel-id", AccountID: account.Spec.AccountID, OwnershipVerified: true,
			GatewayRef: &corev1.LocalObjectReference{Name: "gateway"}, GatewayUID: "gw-uid",
			ConnectorTokenSecretRef: &corev1.LocalObjectReference{Name: "conn-tok"},
			ConfigVersion:           v1alpha1.CloudflareTunnelConfigVersion{Desired: 1, Applied: 1, DesiredHash: "stale-hash"},
			Listeners:               []v1alpha1.CloudflareTunnelListenerStatus{{Name: "private", Exposure: v1alpha1.ExposurePrivate}},
			Hostnames: []v1alpha1.CloudflareTunnelHostnameStatus{{
				Hostname: "private.internal.example", ProtectionDomain: "private", Guard: v1alpha1.HostnameGuardForwarding, AppliedVersion: 1,
			}},
			ObservedDeviceSettings: &v1alpha1.CloudflareObservedDeviceSettings{
				AccountID: account.Spec.AccountID, GatewayProxyEnabled: true, GatewayUDPProxyEnabled: true,
			},
		},
	}
	k8sGW := &gatewayv1.Gateway{
		ObjectMeta: metav1.ObjectMeta{Name: "gateway", Namespace: "tenant", UID: "gw-uid", Generation: 1},
		Spec: gatewayv1.GatewaySpec{
			GatewayClassName: "flareway",
			Infrastructure: &gatewayv1.GatewayInfrastructure{ParametersRef: &gatewayv1.LocalParametersReference{
				Group: v1alpha1.Group, Kind: "CloudflareTunnel", Name: "tunnel",
			}},
		},
	}
	vnets := []v1alpha1.VirtualNetwork{{
		ObjectMeta: metav1.ObjectMeta{Name: "prod", Namespace: "tenant", Generation: 1},
		Spec:       v1alpha1.VirtualNetworkSpec{AccountRef: corev1.LocalObjectReference{Name: account.Name}},
		Status: v1alpha1.VirtualNetworkStatus{
			VirtualNetworkID: "vnet-prod", ObservedGeneration: 1, AppliedGeneration: 1, AppliedAccountID: account.Spec.AccountID,
			Conditions: []metav1.Condition{{Type: v1alpha1.PrivateNetworkConditionAccepted, Status: metav1.ConditionTrue, Reason: "Accepted", ObservedGeneration: 1}},
		},
	}}
	routes := []v1alpha1.HostnameRoute{{
		ObjectMeta: metav1.ObjectMeta{Name: "priv-hr", Namespace: "tenant", Generation: 1},
		Spec:       v1alpha1.HostnameRouteSpec{AccountRef: corev1.LocalObjectReference{Name: account.Name}, Hostname: "private.internal.example", TunnelRef: v1alpha1.TunnelReference{Name: "tunnel"}},
		Status: v1alpha1.HostnameRouteStatus{
			RouteID: "hr-1", ObservedGeneration: 1,
			Applied:    v1alpha1.HostnameRouteAppliedStatus{ObservedGeneration: 1, AccountID: account.Spec.AccountID, Hostname: "private.internal.example", TunnelID: "tunnel-id"},
			Conditions: []metav1.Condition{{Type: v1alpha1.PrivateNetworkConditionAccepted, Status: metav1.ConditionTrue, Reason: "Accepted", ObservedGeneration: 1}},
		},
	}}
	apps := []v1alpha1.AccessApplication{{
		ObjectMeta: metav1.ObjectMeta{Name: "priv-app", Namespace: "tenant"},
		Spec:       v1alpha1.AccessApplicationSpec{OriginJWT: v1alpha1.AccessOriginJWTSpec{AssumeGatewayTLSDecryption: true}},
	}}
	namespaces := []corev1.Namespace{{ObjectMeta: metav1.ObjectMeta{Name: "tenant", Labels: map[string]string{"tenant": "true"}}}}
	kube := fake.NewClientBuilder().WithScheme(scheme).
		WithStatusSubresource(&v1alpha1.CloudflareTunnel{}, &gatewayv1.Gateway{}).
		WithObjects(&namespaces[0], rotatedSecret, tunnel, k8sGW).
		Build()

	factoryCalls := 0
	r := &GatewayReconciler{
		Client: kube, APIReader: kube, Scheme: scheme,
		Freshness:         freshness.DefaultPolicy(),
		Invalidator:       freshness.NewLatch(),
		CloudflareFactory: gatewayCloudflareFactory{api: &privatePrerequisiteAPI{}, calls: &factoryCalls},
	}

	// (a) Private prerequisites must use converged ObservedDeviceSettings fallback (0 CF calls) and keep forwarding.
	gw := privatePrerequisiteIR("tenant")
	gw.Key = types.NamespacedName{Namespace: "tenant", Name: "gateway"}
	gw.UID = "gw-uid"
	gw.Cloudflare = &ir.Cloudflare{AccountID: account.Spec.AccountID, TunnelName: "tunnel"}
	state, err := r.reconcilePrivatePrerequisites(ctx, gw, tunnel, account, privateInputsView(namespaces, vnets, nil, routes, apps))
	if err != nil {
		t.Fatal(err)
	}
	if factoryCalls != 0 || state.Pending != "" || gw.Domains[0].Guard != ir.GuardForwarding {
		t.Fatalf("expected unverified token rotation to keep converged private listener forwarding with 0 CF calls, got calls=%d state=%#v guard=%v", factoryCalls, state, gw.Domains[0].Guard)
	}

	// (b) cloudflared config reconciliation must treat unverified Secret revision as accountUnready without RemoteError/backoff.
	cfgRes, cfgErr := r.reconcileCloudflaredConfiguration(ctx, gw, tunnel, account)
	if cfgErr != nil {
		t.Fatalf("expected nil error (no RemoteError/backoff) on unverified Secret revision, got %v", cfgErr)
	}
	if factoryCalls != 0 || !cfgRes.accountUnready {
		t.Fatalf("expected accountUnready=true and 0 CF calls on unverified Secret revision, got calls=%d res=%+v", factoryCalls, cfgRes)
	}
}

func TestSixthReviewFinding2AccountGenerationBumpOnSecretKeyEditWaitsForVerification(t *testing.T) {
	ctx := context.Background()
	h := newAccountOutageHarness(t)
	h.convergeHealthy(t)

	// Add second key in existing Secret and update CloudflareAccount.Spec.Credentials.APITokenSecretRef.Key
	// without re-reconciling CloudflareAccount: Generation advances (1 -> 2) while Accepted/CredentialsValid
	// conditions remain ObservedGeneration=1 and Secret ResourceVersion alone might be unchanged.
	var secret corev1.Secret
	if err := h.kube.Get(ctx, types.NamespacedName{Namespace: "apps", Name: "cf-token"}, &secret); err != nil {
		t.Fatal(err)
	}
	secret.Data["new-key"] = []byte("unverified-key-value")
	if err := h.kube.Update(ctx, &secret); err != nil {
		t.Fatal(err)
	}
	var acct v1alpha1.CloudflareAccount
	if err := h.kube.Get(ctx, types.NamespacedName{Name: "acct"}, &acct); err != nil {
		t.Fatal(err)
	}
	acct.Spec.Credentials.APITokenSecretRef.Key = "new-key"
	acct.Generation = 2
	if err := h.kube.Update(ctx, &acct); err != nil {
		t.Fatal(err)
	}
	// Restore SecretResourceVersion in status to simulate the key switch while conditions stay at ObservedGeneration=1.
	if err := h.kube.Get(ctx, types.NamespacedName{Name: "acct"}, &acct); err != nil {
		t.Fatal(err)
	}
	if acct.Generation <= 1 {
		t.Fatalf("expected CloudflareAccount Generation > 1 after Spec edit, got %d", acct.Generation)
	}

	h.appCF.mu.Lock()
	callsBefore := len(h.appCF.calls)
	h.appCF.mu.Unlock()
	if _, err := h.appR.Reconcile(ctx, ctrl.Request{NamespacedName: types.NamespacedName{Namespace: "apps", Name: "app"}}); err != nil {
		t.Fatal(err)
	}
	h.appCF.mu.Lock()
	callsAfter := len(h.appCF.calls)
	h.appCF.mu.Unlock()
	if callsAfter != callsBefore {
		t.Fatalf("expected 0 Cloudflare calls when account conditions have stale ObservedGeneration, got %d", callsAfter-callsBefore)
	}
	if len(listAppAUDSecrets(t, h.kube)) != 1 {
		t.Fatal("stale-generation CloudflareAccount condition must preserve AUD handoff Secret on converged app")
	}
	var app v1alpha1.AccessApplication
	if err := h.kube.Get(ctx, types.NamespacedName{Namespace: "apps", Name: "app"}, &app); err != nil {
		t.Fatal(err)
	}
	if acc := conditionByType(app.Status.Conditions, accessApplicationConditionAccepted); acc == nil || acc.Reason != "AccountUnavailable" {
		t.Fatalf("expected Accepted=False(AccountUnavailable) while awaiting verification of new key generation, got %+v", acc)
	}

	// Removing namespace grant must still fail closed even while waiting for new generation verification.
	acct.Spec.Grants = nil
	if err := h.kube.Update(ctx, &acct); err != nil {
		t.Fatal(err)
	}
	if _, err := h.appR.Reconcile(ctx, ctrl.Request{NamespacedName: types.NamespacedName{Namespace: "apps", Name: "app"}}); err != nil {
		t.Fatal(err)
	}
	if len(listAppAUDSecrets(t, h.kube)) != 0 {
		t.Fatal("revoked namespace grant must fail closed even while account key generation awaits verification")
	}
}

func TestSeventhReviewFinding1TunnelDeleteWaitsOnUnverifiedOrMissingSecretWithoutBackoff(t *testing.T) {
	ctx := context.Background()
	scheme := tunnelFreshnessScheme(t)
	now := metav1.NewTime(time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC))

	acct := &v1alpha1.CloudflareAccount{
		ObjectMeta: metav1.ObjectMeta{Name: "acct", Generation: 2},
		Spec: v1alpha1.CloudflareAccountSpec{
			AccountID:   "0123456789abcdef0123456789abcdef",
			Credentials: v1alpha1.CloudflareAccountCredentials{APITokenSecretRef: v1alpha1.NamespacedSecretKeyReference{Name: "cf-token", Namespace: "apps", Key: "token"}},
		},
		Status: v1alpha1.CloudflareAccountStatus{
			Conditions: []metav1.Condition{
				{Type: v1alpha1.CloudflareAccountConditionAccepted, Status: metav1.ConditionTrue, Reason: "Accepted", ObservedGeneration: 2, LastTransitionTime: now},
				{Type: v1alpha1.CloudflareAccountConditionCredentialsValid, Status: metav1.ConditionTrue, Reason: "Valid", ObservedGeneration: 2, LastTransitionTime: now},
			},
			Verified: v1alpha1.CloudflareAccountVerifiedStatus{
				AccountID:             "0123456789abcdef0123456789abcdef",
				SecretResourceVersion: "1",
			},
		},
	}
	secret := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{
			Name: "cf-token", Namespace: "apps", ResourceVersion: "2",
		},
		Data: map[string][]byte{"token": []byte("rotated-unverified-tok")},
	}
	tunnel := &v1alpha1.CloudflareTunnel{
		ObjectMeta: metav1.ObjectMeta{
			Name: "edge", Namespace: "apps", UID: "t-uid", Generation: 1,
			Annotations:       map[string]string{v1alpha1.CloudflareTunnelTeardownAnnotation: "true"},
			Finalizers:        []string{v1alpha1.CloudflareTunnelFinalizer},
			DeletionTimestamp: &now,
		},
		Spec: v1alpha1.CloudflareTunnelSpec{
			AccountRef:       corev1.LocalObjectReference{Name: "acct"},
			ManagementPolicy: v1alpha1.ManagementPolicyManaged,
			DeletionPolicy:   v1alpha1.DeletionPolicyDelete,
			Configuration:    v1alpha1.CloudflareTunnelConfiguration{Mode: v1alpha1.CloudflareTunnelConfigurationModeDirect},
		},
		Status: v1alpha1.CloudflareTunnelStatus{
			TunnelID: "tid", AccountID: acct.Spec.AccountID, OwnershipVerified: true,
		},
	}

	var injectGetErr error
	kube := fake.NewClientBuilder().WithScheme(scheme).
		WithStatusSubresource(&v1alpha1.CloudflareTunnel{}, &v1alpha1.CloudflareAccount{}).
		WithObjects(
			&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "kube-system", UID: "cluster-uid"}},
			&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "apps"}},
			secret, acct, tunnel,
		).
		WithInterceptorFuncs(interceptor.Funcs{
			Get: func(ctx context.Context, c client.WithWatch, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
				if injectGetErr != nil {
					if _, isSecret := obj.(*corev1.Secret); isSecret && key == (types.NamespacedName{Namespace: "apps", Name: "cf-token"}) {
						return injectGetErr
					}
				}
				return c.Get(ctx, key, obj, opts...)
			},
		}).
		Build()

	remote := newFakeTunnelCloudflareFactory()
	remote.PutTunnel(RemoteTunnel{
		ID:           "tid",
		AccountTag:   acct.Spec.AccountID,
		Name:         "edge",
		Type:         flarecloudflare.TunnelTypeCloudflared,
		ConfigSource: flarecloudflare.TunnelConfigSourceCloudflare,
	})
	clientCalls := 0
	r := &CloudflareTunnelReconciler{
		Client: kube, APIReader: kube, Scheme: scheme,
		NewCloudflareClient: func(token, accountID string) (TunnelCloudflareClient, error) {
			clientCalls++
			return remote.Client(token, accountID)
		},
		Now:         func() time.Time { return now.Time },
		Invalidator: freshness.NewLatch(),
	}

	assertCleanupBlockedWatchWait := func(stage string) {
		t.Helper()
		res, err := r.Reconcile(ctx, ctrl.Request{NamespacedName: types.NamespacedName{Namespace: "apps", Name: "edge"}})
		if err != nil {
			t.Fatalf("%s: expected watch-driven nil error (no backoff), got %v", stage, err)
		}
		if res.RequeueAfter != 0 {
			t.Fatalf("%s: expected RequeueAfter=0, got %v", stage, res.RequeueAfter)
		}
		if clientCalls != 0 {
			t.Fatalf("%s: expected 0 Cloudflare client constructions, got %d", stage, clientCalls)
		}
		var stored v1alpha1.CloudflareTunnel
		if err := kube.Get(ctx, types.NamespacedName{Namespace: "apps", Name: "edge"}, &stored); err != nil {
			t.Fatalf("%s: get tunnel: %v", stage, err)
		}
		if len(stored.Finalizers) == 0 {
			t.Fatalf("%s: expected tunnel finalizer preserved while credential wait is active", stage)
		}
		if blocked := meta.FindStatusCondition(stored.Status.Conditions, v1alpha1.CloudflareTunnelConditionCleanupBlocked); blocked == nil || blocked.Status != metav1.ConditionTrue || blocked.Reason != "CredentialsUnavailable" {
			t.Fatalf("%s: expected CleanupBlocked=True(CredentialsUnavailable), got %+v", stage, blocked)
		}
	}

	// (a) In-place rotated Secret revision != Verified.SecretResourceVersion must block with 0 backoff even when account conditions match current generation.
	assertCleanupBlockedWatchWait("unverified-secret-revision")

	// (b) Verified matching revision with empty/whitespace token must return typed wait without backoff.
	if err := kube.Get(ctx, types.NamespacedName{Namespace: "apps", Name: "cf-token"}, secret); err != nil {
		t.Fatal(err)
	}
	secret.Data["token"] = []byte("   ")
	if err := kube.Update(ctx, secret); err != nil {
		t.Fatal(err)
	}
	if err := kube.Get(ctx, types.NamespacedName{Name: "acct"}, acct); err != nil {
		t.Fatal(err)
	}
	acct.Status.Verified.SecretResourceVersion = secret.ResourceVersion
	if err := kube.Status().Update(ctx, acct); err != nil {
		t.Fatal(err)
	}
	assertCleanupBlockedWatchWait("empty-token-key")

	// (c) Non-NotFound Secret read error must propagate so transient apiserver errors retry.
	injectGetErr = errors.New("injected apiserver get timeout")
	if _, err := r.Reconcile(ctx, ctrl.Request{NamespacedName: types.NamespacedName{Namespace: "apps", Name: "edge"}}); !errors.Is(err, injectGetErr) {
		t.Fatalf("expected non-NotFound Secret read error to propagate, got %v", err)
	}
	if clientCalls != 0 {
		t.Fatalf("expected 0 Cloudflare client constructions on Secret read error, got %d", clientCalls)
	}
	injectGetErr = nil

	// (d) Deleted (NotFound) Secret must also return typed watch wait without backoff.
	if err := kube.Delete(ctx, secret); err != nil {
		t.Fatal(err)
	}
	assertCleanupBlockedWatchWait("missing-secret-notfound")

	// (e) Recreated Secret whose ResourceVersion matches Verified.SecretResourceVersion restores remote cleanup.
	restoredSecret := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Name: "cf-token", Namespace: "apps"},
		Data:       map[string][]byte{"token": []byte("verified-restored-tok")},
	}
	if err := kube.Create(ctx, restoredSecret); err != nil {
		t.Fatal(err)
	}
	if err := kube.Get(ctx, types.NamespacedName{Name: "acct"}, acct); err != nil {
		t.Fatal(err)
	}
	acct.Status.Verified.SecretResourceVersion = restoredSecret.ResourceVersion
	if err := kube.Status().Update(ctx, acct); err != nil {
		t.Fatal(err)
	}
	res, err := r.Reconcile(ctx, ctrl.Request{NamespacedName: types.NamespacedName{Namespace: "apps", Name: "edge"}})
	if err != nil {
		t.Fatalf("verified-secret-cleanup: expected nil error after verified Secret restored, got %v", err)
	}
	if res.RequeueAfter != 0 {
		t.Fatalf("verified-secret-cleanup: expected RequeueAfter=0 after cleanup completes, got %v", res.RequeueAfter)
	}
	if clientCalls == 0 {
		t.Fatalf("verified-secret-cleanup: expected remote cleanup to construct Cloudflare client once Secret revision is verified")
	}
	var after v1alpha1.CloudflareTunnel
	if err := kube.Get(ctx, types.NamespacedName{Namespace: "apps", Name: "edge"}, &after); !apierrors.IsNotFound(err) {
		t.Fatalf("verified-secret-cleanup: expected tunnel deletion to complete once verified Secret is restored, got err=%v", err)
	}
}

func TestEighthReviewFinding1PrivateAndGlobalControllersWaitPendingOnUnverifiedSecretRevision(t *testing.T) {
	ctx := context.Background()
	scheme := tunnelFreshnessScheme(t)
	acctID := "0123456789abcdef0123456789abcdef"

	grant := v1alpha1.CloudflareAccountGrant{
		NamespaceSelector: metav1.LabelSelector{MatchLabels: map[string]string{"tenant": "true"}},
		Hostnames:         []string{"*.internal.example"},
		Zones:             []string{"*"},
		Exposures:         []v1alpha1.Exposure{v1alpha1.ExposurePrivate},
		PlatformObjects:   v1alpha1.GrantPermissionAllowed,
		PrivateRoutes: &v1alpha1.CloudflarePrivateRouteGrant{
			HostnameRouteSelector: &metav1.LabelSelector{},
			NetworkRouteSelector:  &metav1.LabelSelector{},
		},
	}
	acct := &v1alpha1.CloudflareAccount{
		ObjectMeta: metav1.ObjectMeta{Name: "acct", Generation: 1},
		Spec: v1alpha1.CloudflareAccountSpec{
			AccountID: acctID,
			Credentials: v1alpha1.CloudflareAccountCredentials{
				APITokenSecretRef: v1alpha1.NamespacedSecretKeyReference{Namespace: "apps", Name: "cf-token", Key: "token"},
			},
			Grants: []v1alpha1.CloudflareAccountGrant{grant},
		},
		Status: v1alpha1.CloudflareAccountStatus{
			Conditions: []metav1.Condition{
				{Type: v1alpha1.CloudflareAccountConditionAccepted, Status: metav1.ConditionTrue, Reason: "Accepted", ObservedGeneration: 1},
				{Type: v1alpha1.CloudflareAccountConditionCredentialsValid, Status: metav1.ConditionTrue, Reason: "Valid", ObservedGeneration: 1},
			},
			Verified: v1alpha1.CloudflareAccountVerifiedStatus{
				AccountID:             acctID,
				SecretResourceVersion: "1",
			},
		},
	}
	secret := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Name: "cf-token", Namespace: "apps", ResourceVersion: "2"},
		Data:       map[string][]byte{"token": []byte("rotated-unverified-tok")},
	}
	nsApps := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "apps", Labels: map[string]string{"tenant": "true"}}}
	tunnel := &v1alpha1.CloudflareTunnel{
		ObjectMeta: metav1.ObjectMeta{Name: "edge", Namespace: "apps", Generation: 1},
		Spec: v1alpha1.CloudflareTunnelSpec{
			AccountRef:       corev1.LocalObjectReference{Name: "acct"},
			ManagementPolicy: v1alpha1.ManagementPolicyManaged,
			Configuration:    v1alpha1.CloudflareTunnelConfiguration{Mode: v1alpha1.CloudflareTunnelConfigurationModeDirect},
		},
		Status: v1alpha1.CloudflareTunnelStatus{
			TunnelID: "t-1", AccountID: acctID, OwnershipVerified: true,
			Conditions: []metav1.Condition{{Type: v1alpha1.CloudflareTunnelConditionAccepted, Status: metav1.ConditionTrue}},
		},
	}
	hr := &v1alpha1.HostnameRoute{
		ObjectMeta: metav1.ObjectMeta{
			Name: "hr-lkg", Namespace: "apps", Generation: 1,
			Finalizers: []string{v1alpha1.HostnameRouteFinalizer},
		},
		Spec: v1alpha1.HostnameRouteSpec{
			AccountRef: corev1.LocalObjectReference{Name: "acct"},
			Hostname:   "db.internal.example",
			TunnelRef:  v1alpha1.TunnelReference{Name: "edge"},
		},
		Status: v1alpha1.HostnameRouteStatus{
			RouteID:            "hr-1",
			ObservedGeneration: 1,
			OwnershipVerified:  true,
			Applied: v1alpha1.HostnameRouteAppliedStatus{
				ObservedGeneration: 1, AccountID: acctID, Hostname: "db.internal.example", TunnelID: "t-1",
			},
			Conditions: []metav1.Condition{
				{Type: v1alpha1.PrivateNetworkConditionAccepted, Status: metav1.ConditionTrue, Reason: "Ready", ObservedGeneration: 1},
				{Type: v1alpha1.PrivateNetworkConditionReady, Status: metav1.ConditionTrue, Reason: "Ready", ObservedGeneration: 1},
			},
		},
	}
	ds := &v1alpha1.DeviceSettings{
		ObjectMeta: metav1.ObjectMeta{
			Name: "ds-lkg", Namespace: "apps", Generation: 1,
			Finalizers: []string{v1alpha1.DeviceSettingsFinalizer},
		},
		Spec: v1alpha1.DeviceSettingsSpec{
			AccountRef:       corev1.LocalObjectReference{Name: "acct"},
			ManagementPolicy: v1alpha1.ManagementPolicyManaged,
		},
		Status: v1alpha1.DeviceSettingsStatus{
			ObservedGeneration: 1,
			AppliedGeneration:  1,
			AppliedAccountID:   acctID,
			Conditions: []metav1.Condition{
				{Type: "Accepted", Status: metav1.ConditionTrue, Reason: "Ready", ObservedGeneration: 1},
				{Type: "Ready", Status: metav1.ConditionTrue, Reason: "Ready", ObservedGeneration: 1},
			},
		},
	}

	var injectGetErr error
	kube := fake.NewClientBuilder().WithScheme(scheme).
		WithStatusSubresource(&v1alpha1.HostnameRoute{}, &v1alpha1.DeviceSettings{}, &v1alpha1.CloudflareAccount{}).
		WithObjects(
			&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "kube-system", UID: "cluster-uid"}},
			nsApps, secret, acct, tunnel, hr, ds,
		).
		WithInterceptorFuncs(interceptor.Funcs{
			Get: func(ctx context.Context, c client.WithWatch, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
				if injectGetErr != nil {
					if _, isSecret := obj.(*corev1.Secret); isSecret && key == (types.NamespacedName{Namespace: "apps", Name: "cf-token"}) {
						return injectGetErr
					}
				}
				return c.Get(ctx, key, obj, opts...)
			},
		}).
		Build()

	hrFactoryCalls := 0
	hrR := &HostnameRouteReconciler{
		Client: kube, Scheme: scheme,
		NewCloudflareClient: func(_, _ string) (flarecloudflare.NetworkAPI, error) {
			hrFactoryCalls++
			return nil, errors.New("unexpected private-network CF client construction")
		},
	}
	dsFactoryCalls := 0
	dsR := &DeviceSettingsReconciler{
		Client: kube, Scheme: scheme,
		NewCloudflareClient: func(_, _ string) (flarecloudflare.DeviceSettingsAPI, error) {
			dsFactoryCalls++
			return nil, errors.New("unexpected device-settings CF client construction")
		},
	}

	assertPending := func(stage, wantMsgSubstr string) {
		t.Helper()
		res, err := hrR.Reconcile(ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(hr)})
		if err != nil {
			t.Fatalf("%s HostnameRoute: expected nil error on Pending wait, got %v", stage, err)
		}
		if res.RequeueAfter == 0 {
			t.Fatalf("%s HostnameRoute: expected RequeueAfter > 0 on Pending wait, got 0", stage)
		}
		if hrFactoryCalls != 0 {
			t.Fatalf("%s HostnameRoute: expected 0 CF client calls, got %d", stage, hrFactoryCalls)
		}
		var gotHR v1alpha1.HostnameRoute
		if err := kube.Get(ctx, client.ObjectKeyFromObject(hr), &gotHR); err != nil {
			t.Fatal(err)
		}
		if acc := conditionByType(gotHR.Status.Conditions, v1alpha1.PrivateNetworkConditionAccepted); acc == nil || acc.Reason != "Pending" || !strings.Contains(acc.Message, wantMsgSubstr) {
			t.Fatalf("%s HostnameRoute: expected Accepted=False(Pending) mentioning %q, got %+v", stage, wantMsgSubstr, acc)
		}
		if gotHR.Status.Applied.ObservedGeneration != 1 || gotHR.Status.Applied.AccountID != acctID {
			t.Fatalf("%s HostnameRoute: expected LKG Applied checkpoint preserved, got %+v", stage, gotHR.Status.Applied)
		}

		resDS, err := dsR.Reconcile(ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(ds)})
		if err != nil {
			t.Fatalf("%s DeviceSettings: expected nil error on Pending wait, got %v", stage, err)
		}
		if resDS.RequeueAfter == 0 {
			t.Fatalf("%s DeviceSettings: expected RequeueAfter > 0 on Pending wait, got 0", stage)
		}
		if dsFactoryCalls != 0 {
			t.Fatalf("%s DeviceSettings: expected 0 CF client calls, got %d", stage, dsFactoryCalls)
		}
		var gotDS v1alpha1.DeviceSettings
		if err := kube.Get(ctx, client.ObjectKeyFromObject(ds), &gotDS); err != nil {
			t.Fatal(err)
		}
		if rdy := conditionByType(gotDS.Status.Conditions, "Ready"); rdy == nil || rdy.Reason != "Pending" || !strings.Contains(rdy.Message, wantMsgSubstr) {
			t.Fatalf("%s DeviceSettings: expected Ready=False(Pending) mentioning %q, got %+v", stage, wantMsgSubstr, rdy)
		}
	}

	assertPendingError := func(stage, wantMsgSubstr string) {
		t.Helper()
		_, err := hrR.Reconcile(ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(hr)})
		if err == nil {
			t.Fatalf("%s HostnameRoute: expected non-nil error while preserving Pending condition", stage)
		}
		if hrFactoryCalls != 0 {
			t.Fatalf("%s HostnameRoute: expected 0 CF client calls, got %d", stage, hrFactoryCalls)
		}
		var gotHR v1alpha1.HostnameRoute
		if err := kube.Get(ctx, client.ObjectKeyFromObject(hr), &gotHR); err != nil {
			t.Fatal(err)
		}
		if acc := conditionByType(gotHR.Status.Conditions, v1alpha1.PrivateNetworkConditionAccepted); acc == nil || acc.Reason != "Pending" || !strings.Contains(acc.Message, wantMsgSubstr) {
			t.Fatalf("%s HostnameRoute: expected Accepted=False(Pending) mentioning %q, got %+v", stage, wantMsgSubstr, acc)
		}
		if gotHR.Status.Applied.ObservedGeneration != 1 || gotHR.Status.Applied.AccountID != acctID {
			t.Fatalf("%s HostnameRoute: expected LKG Applied checkpoint preserved, got %+v", stage, gotHR.Status.Applied)
		}

		_, errDS := dsR.Reconcile(ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(ds)})
		if errDS == nil {
			t.Fatalf("%s DeviceSettings: expected non-nil error while preserving Pending condition", stage)
		}
		if dsFactoryCalls != 0 {
			t.Fatalf("%s DeviceSettings: expected 0 CF client calls, got %d", stage, dsFactoryCalls)
		}
		var gotDS v1alpha1.DeviceSettings
		if err := kube.Get(ctx, client.ObjectKeyFromObject(ds), &gotDS); err != nil {
			t.Fatal(err)
		}
		if rdy := conditionByType(gotDS.Status.Conditions, "Ready"); rdy == nil || rdy.Reason != "Pending" || !strings.Contains(rdy.Message, wantMsgSubstr) {
			t.Fatalf("%s DeviceSettings: expected Ready=False(Pending) mentioning %q, got %+v", stage, wantMsgSubstr, rdy)
		}
	}

	// (a) Unverified rotated Secret revision must route both HostnameRoute and DeviceSettings through Pending without CloudflareError.
	assertPending("unverified-secret-revision", "is not yet verified")

	// (b) Verified revision with empty/whitespace token must make 0 CF calls, record Pending (not CloudflareError), and return error.
	if err := kube.Get(ctx, types.NamespacedName{Namespace: "apps", Name: "cf-token"}, secret); err != nil {
		t.Fatal(err)
	}
	secret.Data["token"] = []byte("   ")
	if err := kube.Update(ctx, secret); err != nil {
		t.Fatal(err)
	}
	if err := kube.Get(ctx, types.NamespacedName{Name: "acct"}, acct); err != nil {
		t.Fatal(err)
	}
	acct.Status.Verified.SecretResourceVersion = secret.ResourceVersion
	if err := kube.Status().Update(ctx, acct); err != nil {
		t.Fatal(err)
	}
	assertPendingError("empty-token-key", "has no non-empty")

	// (c) Non-NotFound Secret read error must propagate instead of being masked as Pending.
	injectGetErr = errors.New("injected apiserver secret get error")
	if _, err := hrR.Reconcile(ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(hr)}); !errors.Is(err, injectGetErr) {
		t.Fatalf("expected non-NotFound Secret read error on HostnameRoute to propagate, got %v", err)
	}
	if _, err := dsR.Reconcile(ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(ds)}); !errors.Is(err, injectGetErr) {
		t.Fatalf("expected non-NotFound Secret read error on DeviceSettings to propagate, got %v", err)
	}
	if hrFactoryCalls != 0 || dsFactoryCalls != 0 {
		t.Fatalf("expected 0 CF calls on Secret read error, got hr=%d ds=%d", hrFactoryCalls, dsFactoryCalls)
	}
	injectGetErr = nil

	// (d) Missing (NotFound) Secret must make 0 CF calls, record Pending (not CloudflareError), and return error.
	if err := kube.Delete(ctx, secret); err != nil {
		t.Fatal(err)
	}
	assertPendingError("missing-secret-notfound", "not found")

	// (e) Revoking namespace grant while Secret is missing/unverified must still fail closed with RefNotPermitted.
	if err := kube.Get(ctx, types.NamespacedName{Name: "acct"}, acct); err != nil {
		t.Fatal(err)
	}
	acct.Spec.Grants = nil
	if err := kube.Update(ctx, acct); err != nil {
		t.Fatal(err)
	}
	if _, err := hrR.Reconcile(ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(hr)}); err != nil {
		t.Fatal(err)
	}
	var deniedHR v1alpha1.HostnameRoute
	if err := kube.Get(ctx, client.ObjectKeyFromObject(hr), &deniedHR); err != nil {
		t.Fatal(err)
	}
	if acc := conditionByType(deniedHR.Status.Conditions, v1alpha1.PrivateNetworkConditionAccepted); acc == nil || acc.Reason != authz.ReasonRefNotPermitted {
		t.Fatalf("expected grant revocation on HostnameRoute to fail closed with RefNotPermitted, got %+v", acc)
	}
	if _, err := dsR.Reconcile(ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(ds)}); err != nil {
		t.Fatal(err)
	}
	var deniedDS v1alpha1.DeviceSettings
	if err := kube.Get(ctx, client.ObjectKeyFromObject(ds), &deniedDS); err != nil {
		t.Fatal(err)
	}
	if acc := conditionByType(deniedDS.Status.Conditions, "Accepted"); acc == nil || acc.Reason != authz.ReasonRefNotPermitted {
		t.Fatalf("expected grant revocation on DeviceSettings to fail closed with RefNotPermitted, got %+v", acc)
	}
}

func TestNinthReviewFinding1RevokedOrRejectedWARPConnectorFailsClosedOnPrivateRoutes(t *testing.T) {
	ctx := context.Background()
	scheme := tunnelFreshnessScheme(t)
	acctID := "0123456789abcdef0123456789abcdef"

	makeAcct := func(ready bool, targetPlatformGrant bool) *v1alpha1.CloudflareAccount {
		status := metav1.ConditionFalse
		reason := "CredentialsInvalid"
		if ready {
			status = metav1.ConditionTrue
			reason = "Accepted"
		}
		targetGrant := v1alpha1.CloudflareAccountGrant{
			NamespaceSelector: metav1.LabelSelector{MatchLabels: map[string]string{"role": "target"}},
			Hostnames:         []string{"db.internal.example"},
			Exposures:         []v1alpha1.Exposure{v1alpha1.ExposurePrivate},
			PrivateRoutes: &v1alpha1.CloudflarePrivateRouteGrant{
				HostnameRouteSelector: &metav1.LabelSelector{},
				NetworkRouteSelector:  &metav1.LabelSelector{},
			},
		}
		if targetPlatformGrant {
			targetGrant.PlatformObjects = v1alpha1.GrantPermissionAllowed
		}
		return &v1alpha1.CloudflareAccount{
			ObjectMeta: metav1.ObjectMeta{Name: "acct", Generation: 1},
			Spec: v1alpha1.CloudflareAccountSpec{
				AccountID: acctID,
				Credentials: v1alpha1.CloudflareAccountCredentials{
					APITokenSecretRef: v1alpha1.NamespacedSecretKeyReference{Namespace: "target-ns", Name: "cf-token", Key: "token"},
				},
				Grants: []v1alpha1.CloudflareAccountGrant{
					{
						NamespaceSelector: metav1.LabelSelector{MatchLabels: map[string]string{"role": "source"}},
						PlatformObjects:   v1alpha1.GrantPermissionAllowed,
					},
					targetGrant,
				},
			},
			Status: v1alpha1.CloudflareAccountStatus{
				Conditions: []metav1.Condition{
					{Type: v1alpha1.CloudflareAccountConditionAccepted, Status: status, Reason: reason, ObservedGeneration: 1},
					{Type: v1alpha1.CloudflareAccountConditionCredentialsValid, Status: status, Reason: reason, ObservedGeneration: 1},
				},
				Verified: v1alpha1.CloudflareAccountVerifiedStatus{AccountID: acctID, SecretResourceVersion: "1"},
			},
		}
	}

	nsSource := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "source-ns", Labels: map[string]string{"role": "source"}}}
	nsTarget := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "target-ns", Labels: map[string]string{"role": "target"}}}
	secret := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Name: "cf-token", Namespace: "target-ns", ResourceVersion: "1"},
		Data:       map[string][]byte{"token": []byte("tok")},
	}
	warpConn := &v1alpha1.WARPConnector{
		ObjectMeta: metav1.ObjectMeta{Name: "warp-edge", Namespace: "target-ns", Generation: 1},
		Spec:       v1alpha1.WARPConnectorSpec{AccountRef: corev1.LocalObjectReference{Name: "acct"}},
		Status: v1alpha1.WARPConnectorStatus{
			TunnelID: "warp-tunnel", AccountID: acctID, OwnershipVerified: true,
			Conditions: []metav1.Condition{{Type: v1alpha1.WARPConnectorConditionAccepted, Status: metav1.ConditionFalse, Reason: "Pending", ObservedGeneration: 1}},
		},
	}
	hr := &v1alpha1.HostnameRoute{
		ObjectMeta: metav1.ObjectMeta{Name: "hr-warp", Namespace: "source-ns", Generation: 1, Finalizers: []string{v1alpha1.HostnameRouteFinalizer}},
		Spec: v1alpha1.HostnameRouteSpec{
			AccountRef:        corev1.LocalObjectReference{Name: "acct"},
			Hostname:          "db.internal.example",
			AllowedNamespaces: v1alpha1.AllowedNamespaces{From: v1alpha1.AllowedNamespaceFromAll},
			TunnelRef:         v1alpha1.TunnelReference{Kind: v1alpha1.TunnelReferenceKindWARPConnector, Name: "warp-edge", Namespace: "target-ns"},
		},
		Status: v1alpha1.HostnameRouteStatus{
			RouteID: "hr-1", ObservedGeneration: 1, OwnershipVerified: true,
			Applied:    v1alpha1.HostnameRouteAppliedStatus{ObservedGeneration: 1, AccountID: acctID, Hostname: "db.internal.example", TunnelID: "warp-tunnel"},
			Conditions: []metav1.Condition{{Type: v1alpha1.PrivateNetworkConditionAccepted, Status: metav1.ConditionFalse, Reason: "Pending", ObservedGeneration: 1}},
		},
	}
	nr := &v1alpha1.NetworkRoute{
		ObjectMeta: metav1.ObjectMeta{Name: "nr-warp", Namespace: "source-ns", Generation: 1, Finalizers: []string{v1alpha1.NetworkRouteFinalizer}},
		Spec: v1alpha1.NetworkRouteSpec{
			AccountRef:        corev1.LocalObjectReference{Name: "acct"},
			Network:           "10.30.0.0/24",
			AllowedNamespaces: v1alpha1.AllowedNamespaces{From: v1alpha1.AllowedNamespaceFromAll},
			TunnelRef:         v1alpha1.TunnelReference{Kind: v1alpha1.TunnelReferenceKindWARPConnector, Name: "warp-edge", Namespace: "target-ns"},
		},
		Status: v1alpha1.NetworkRouteStatus{
			RouteID: "nr-1", ObservedGeneration: 1, OwnershipVerified: true,
			Applied:    v1alpha1.NetworkRouteAppliedStatus{ObservedGeneration: 1, AccountID: acctID, Network: "10.30.0.0/24", TunnelID: "warp-tunnel", VirtualNetworkID: "vnet-1"},
			Conditions: []metav1.Condition{{Type: v1alpha1.PrivateNetworkConditionAccepted, Status: metav1.ConditionFalse, Reason: "Pending", ObservedGeneration: 1}},
		},
	}

	kube := fake.NewClientBuilder().WithScheme(scheme).
		WithStatusSubresource(&v1alpha1.HostnameRoute{}, &v1alpha1.NetworkRoute{}, &v1alpha1.WARPConnector{}, &v1alpha1.CloudflareAccount{}).
		WithObjects(
			&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "kube-system", UID: "cluster-uid"}},
			nsSource, nsTarget, secret, makeAcct(false, true), warpConn, hr, nr,
		).
		Build()

	hrR := &HostnameRouteReconciler{Client: kube, Scheme: scheme}
	nrR := &NetworkRouteReconciler{Client: kube, Scheme: scheme}

	// (a) Authorized target namespace with WARPConnector Accepted=False(Pending) keeps Pending LKG during account outage.
	if _, err := hrR.Reconcile(ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(hr)}); err != nil {
		t.Fatal(err)
	}
	if _, err := nrR.Reconcile(ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(nr)}); err != nil {
		t.Fatal(err)
	}
	if err := kube.Get(ctx, client.ObjectKeyFromObject(hr), hr); err != nil {
		t.Fatal(err)
	}
	if acc := conditionByType(hr.Status.Conditions, v1alpha1.PrivateNetworkConditionAccepted); acc == nil || acc.Reason != "Pending" {
		t.Fatalf("authorized credential-waiting WARPConnector: expected HostnameRoute Pending LKG, got %+v", acc)
	}
	if err := kube.Get(ctx, client.ObjectKeyFromObject(nr), nr); err != nil {
		t.Fatal(err)
	}
	if acc := conditionByType(nr.Status.Conditions, v1alpha1.PrivateNetworkConditionAccepted); acc == nil || acc.Reason != "Pending" {
		t.Fatalf("authorized credential-waiting WARPConnector: expected NetworkRoute Pending LKG, got %+v", acc)
	}

	// (b) Revoking PlatformObjects grant in target-ns while keeping PrivateRoutes grant must reject with RefNotPermitted during outage and after recovery.
	for _, ready := range []bool{false, true} {
		var acct v1alpha1.CloudflareAccount
		if err := kube.Get(ctx, types.NamespacedName{Name: "acct"}, &acct); err != nil {
			t.Fatal(err)
		}
		updated := makeAcct(ready, false)
		acct.Spec = updated.Spec
		if err := kube.Update(ctx, &acct); err != nil {
			t.Fatal(err)
		}
		acct.Status = updated.Status
		if err := kube.Status().Update(ctx, &acct); err != nil {
			t.Fatal(err)
		}
		if _, err := hrR.Reconcile(ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(hr)}); err != nil {
			t.Fatal(err)
		}
		if _, err := nrR.Reconcile(ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(nr)}); err != nil {
			t.Fatal(err)
		}
		if err := kube.Get(ctx, client.ObjectKeyFromObject(hr), hr); err != nil {
			t.Fatal(err)
		}
		if acc := conditionByType(hr.Status.Conditions, v1alpha1.PrivateNetworkConditionAccepted); acc == nil || acc.Reason != authz.ReasonRefNotPermitted {
			t.Fatalf("revoked WARPConnector platform grant (ready=%v): expected HostnameRoute RefNotPermitted, got %+v", ready, acc)
		}
		if err := kube.Get(ctx, client.ObjectKeyFromObject(nr), nr); err != nil {
			t.Fatal(err)
		}
		if acc := conditionByType(nr.Status.Conditions, v1alpha1.PrivateNetworkConditionAccepted); acc == nil || acc.Reason != authz.ReasonRefNotPermitted {
			t.Fatalf("revoked WARPConnector platform grant (ready=%v): expected NetworkRoute RefNotPermitted, got %+v", ready, acc)
		}
	}

	// (c) Restoring PlatformObjects grant while WARPConnector reports hard Conflict rejection must propagate Conflict (not Pending) during outage and recovery.
	for _, ready := range []bool{false, true} {
		var acct v1alpha1.CloudflareAccount
		if err := kube.Get(ctx, types.NamespacedName{Name: "acct"}, &acct); err != nil {
			t.Fatal(err)
		}
		updated := makeAcct(ready, true)
		acct.Spec = updated.Spec
		if err := kube.Update(ctx, &acct); err != nil {
			t.Fatal(err)
		}
		acct.Status = updated.Status
		if err := kube.Status().Update(ctx, &acct); err != nil {
			t.Fatal(err)
		}
		if err := kube.Get(ctx, client.ObjectKeyFromObject(warpConn), warpConn); err != nil {
			t.Fatal(err)
		}
		warpConn.Status.Conditions = []metav1.Condition{{Type: v1alpha1.WARPConnectorConditionAccepted, Status: metav1.ConditionFalse, Reason: "Conflict", Message: "duplicate remote tunnel", ObservedGeneration: 1}}
		if err := kube.Status().Update(ctx, warpConn); err != nil {
			t.Fatal(err)
		}
		if _, err := hrR.Reconcile(ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(hr)}); err != nil {
			t.Fatal(err)
		}
		if _, err := nrR.Reconcile(ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(nr)}); err != nil {
			t.Fatal(err)
		}
		if err := kube.Get(ctx, client.ObjectKeyFromObject(hr), hr); err != nil {
			t.Fatal(err)
		}
		if acc := conditionByType(hr.Status.Conditions, v1alpha1.PrivateNetworkConditionAccepted); acc == nil || acc.Reason != "Conflict" {
			t.Fatalf("hard-rejected WARPConnector (ready=%v): expected HostnameRoute Conflict, got %+v", ready, acc)
		}
		if err := kube.Get(ctx, client.ObjectKeyFromObject(nr), nr); err != nil {
			t.Fatal(err)
		}
		if acc := conditionByType(nr.Status.Conditions, v1alpha1.PrivateNetworkConditionAccepted); acc == nil || acc.Reason != "Conflict" {
			t.Fatalf("hard-rejected WARPConnector (ready=%v): expected NetworkRoute Conflict, got %+v", ready, acc)
		}
	}
}
