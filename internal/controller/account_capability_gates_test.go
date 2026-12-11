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
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	fakeclient "sigs.k8s.io/controller-runtime/pkg/client/fake"

	v1alpha1 "github.com/isac322/flareway/api/v1alpha1"
	"github.com/isac322/flareway/internal/freshness"
)

func capabilityAccount(generation int64, conds ...metav1.Condition) *v1alpha1.CloudflareAccount {
	return &v1alpha1.CloudflareAccount{
		ObjectMeta: metav1.ObjectMeta{Name: "acct", Generation: generation},
		Status:     v1alpha1.CloudflareAccountStatus{Conditions: conds},
	}
}

func TestCloudflareAccountOrganizationOutage(t *testing.T) {
	org := func(status metav1.ConditionStatus, reason string, gen int64) metav1.Condition {
		return metav1.Condition{Type: v1alpha1.CloudflareAccountConditionOrganizationObserved, Status: status, Reason: reason, ObservedGeneration: gen}
	}
	for _, tc := range []struct {
		name    string
		account *v1alpha1.CloudflareAccount
		want    bool
	}{
		{name: "nil", account: nil, want: false},
		{name: "absent legacy status", account: capabilityAccount(2), want: false},
		{name: "true current", account: capabilityAccount(2, org(metav1.ConditionTrue, "Observed", 2)), want: false},
		{name: "true stale generation", account: capabilityAccount(2, org(metav1.ConditionTrue, "Observed", 1)), want: true},
		{name: "false permission denied", account: capabilityAccount(2, org(metav1.ConditionFalse, "PermissionDenied", 2)), want: true},
		{name: "false invalid organization", account: capabilityAccount(2, org(metav1.ConditionFalse, "InvalidOrganization", 2)), want: true},
		{name: "unknown controllers disabled", account: capabilityAccount(2, org(metav1.ConditionUnknown, "ControllersDisabled", 2)), want: false},
		{name: "unknown transient error", account: capabilityAccount(2, org(metav1.ConditionUnknown, "TransientError", 2)), want: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := cloudflareAccountOrganizationOutage(tc.account); got != tc.want {
				t.Fatalf("cloudflareAccountOrganizationOutage = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestCloudflareAccountZonesReady(t *testing.T) {
	zones := func(status metav1.ConditionStatus, reason string, gen int64) metav1.Condition {
		return metav1.Condition{Type: v1alpha1.CloudflareAccountConditionZonesObserved, Status: status, Reason: reason, ObservedGeneration: gen}
	}
	for _, tc := range []struct {
		name    string
		account *v1alpha1.CloudflareAccount
		want    bool
	}{
		{name: "nil", account: nil, want: false},
		{name: "absent legacy status", account: capabilityAccount(2), want: true},
		{name: "true current", account: capabilityAccount(2, zones(metav1.ConditionTrue, "Observed", 2)), want: true},
		{name: "true stale generation", account: capabilityAccount(2, zones(metav1.ConditionTrue, "Observed", 1)), want: false},
		{name: "false permission denied", account: capabilityAccount(2, zones(metav1.ConditionFalse, "PermissionDenied", 2)), want: false},
		{name: "unknown controllers disabled", account: capabilityAccount(2, zones(metav1.ConditionUnknown, "ControllersDisabled", 2)), want: false},
		{name: "unknown transient error", account: capabilityAccount(2, zones(metav1.ConditionUnknown, "TransientError", 2)), want: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := cloudflareAccountZonesReady(tc.account); got != tc.want {
				t.Fatalf("cloudflareAccountZonesReady = %v, want %v", got, tc.want)
			}
		})
	}
}

// setOrganizationObserved overwrites the account's OrganizationObserved
// condition at the current generation, keeping Accepted/CredentialsValid True.
func setOrganizationObserved(t *testing.T, h *accountOutageHarness, reason string, clearVerified bool) {
	t.Helper()
	ctx := context.Background()
	var acct v1alpha1.CloudflareAccount
	if err := h.kube.Get(ctx, types.NamespacedName{Name: "acct"}, &acct); err != nil {
		t.Fatal(err)
	}
	if !meta.IsStatusConditionTrue(acct.Status.Conditions, v1alpha1.CloudflareAccountConditionAccepted) {
		t.Fatalf("precondition: expected Accepted=True, got %+v", acct.Status.Conditions)
	}
	meta.SetStatusCondition(&acct.Status.Conditions, metav1.Condition{
		Type: v1alpha1.CloudflareAccountConditionOrganizationObserved, Status: metav1.ConditionFalse,
		Reason: reason, Message: "organization unavailable", ObservedGeneration: acct.Generation,
	})
	if clearVerified {
		acct.Status.Verified.TeamName = ""
		acct.Status.Verified.AuthDomain = ""
	}
	if err := h.kube.Status().Update(ctx, &acct); err != nil {
		t.Fatal(err)
	}
}

func accessWriteCalls(calls []string) []string {
	var writes []string
	for _, call := range calls {
		for _, prefix := range []string{"Create", "Update", "Delete", "Revoke", "EnsureBypassPolicy"} {
			if strings.HasPrefix(call, prefix) {
				writes = append(writes, call)
				break
			}
		}
	}
	return writes
}

func assertAccessLKGRetained(t *testing.T, h *accountOutageHarness) {
	t.Helper()
	if n := len(listAppAUDSecrets(t, h.kube)); n != 1 {
		t.Fatalf("AUD handoff Secret must be retained, got %d", n)
	}
	var app v1alpha1.AccessApplication
	if err := h.kube.Get(context.Background(), types.NamespacedName{Namespace: "apps", Name: "app"}, &app); err != nil {
		t.Fatal(err)
	}
	if app.Annotations[accessApplicationRevocationAnnotation] != "" {
		t.Fatalf("revocation latch must not be written, got %q", app.Annotations[accessApplicationRevocationAnnotation])
	}
	if acc := conditionByType(app.Status.Conditions, accessApplicationConditionAccepted); acc == nil ||
		acc.Status != metav1.ConditionFalse || acc.Reason != "AccountUnavailable" {
		t.Fatalf("expected Accepted=False(AccountUnavailable), got %+v", acc)
	}
}

// QA-14: Organization probe PermissionDenied with retained Verified identity
// freezes active Access enforcement and makes no Cloudflare writes.
func TestAccessApplicationOrganizationOutageFreezesLKG(t *testing.T) {
	h := newAccountOutageHarness(t)
	h.convergeHealthy(t)
	setOrganizationObserved(t, h, "PermissionDenied", false)

	before := len(h.appCF.Calls())
	if _, err := h.appR.Reconcile(context.Background(), ctrl.Request{NamespacedName: types.NamespacedName{Namespace: "apps", Name: "app"}}); err != nil {
		t.Fatalf("app reconcile: %v", err)
	}
	if writes := accessWriteCalls(h.appCF.Calls()[before:]); len(writes) != 0 {
		t.Fatalf("organization outage must make 0 Cloudflare writes, got %v", writes)
	}
	assertAccessLKGRetained(t, h)
	if !xdsHasForwardForHost(t, h.snapshots, "apps/edge", "app.example.com") {
		t.Fatal("expected Envoy xDS to keep LKG forwarding during organization outage")
	}
}

// QA-15 / QA-EDGE-07: InvalidOrganization with cleared Verified identity
// blocks new mutations without revoking tokens or deleting AUD handoffs.
func TestAccessApplicationInvalidOrganizationBlocksWithoutRevocation(t *testing.T) {
	h := newAccountOutageHarness(t)
	h.convergeHealthy(t)
	setOrganizationObserved(t, h, "InvalidOrganization", true)

	before := len(h.appCF.Calls())
	for i := range 2 {
		if _, err := h.appR.Reconcile(context.Background(), ctrl.Request{NamespacedName: types.NamespacedName{Namespace: "apps", Name: "app"}}); err != nil {
			t.Fatalf("app reconcile %d: %v", i, err)
		}
	}
	if writes := accessWriteCalls(h.appCF.Calls()[before:]); len(writes) != 0 {
		t.Fatalf("InvalidOrganization must not mutate or revoke remotely, got %v", writes)
	}
	assertAccessLKGRetained(t, h)
}

// QA-16 / QA-EDGE-01: Deletion still performs remote cleanup when only the
// organization probe is unusable (credentials remain valid).
func TestAccessApplicationDeletionCleansUpDuringOrganizationOutage(t *testing.T) {
	ctx := context.Background()
	h := newAccountOutageHarness(t)
	h.convergeHealthy(t)
	setOrganizationObserved(t, h, "PermissionDenied", false)

	appKey := types.NamespacedName{Namespace: "apps", Name: "app"}
	if err := h.kube.Delete(ctx, &v1alpha1.AccessApplication{ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "app"}}); err != nil {
		t.Fatal(err)
	}
	before := len(h.appCF.Calls())
	for i := range 6 {
		if _, err := h.appR.Reconcile(ctx, ctrl.Request{NamespacedName: appKey}); err != nil {
			t.Fatalf("app delete reconcile %d: %v", i, err)
		}
		var app v1alpha1.AccessApplication
		if err := h.kube.Get(ctx, appKey, &app); apierrors.IsNotFound(err) {
			break
		} else if err != nil {
			t.Fatal(err)
		}
		if _, err := h.gwR.Reconcile(ctx, ctrl.Request{NamespacedName: types.NamespacedName{Namespace: "apps", Name: "edge"}}); err != nil {
			t.Fatalf("gw reconcile %d: %v", i, err)
		}
		_ = h.snapshots.ACK("apps/edge")
		var tun v1alpha1.CloudflareTunnel
		if err := h.kube.Get(ctx, types.NamespacedName{Namespace: "apps", Name: "edge"}, &tun); err == nil {
			h.gwR.Prober = &staticGatewayProber{version: tun.Status.ConfigVersion.Desired, ready: true}
		}
	}
	deleted := false
	for _, call := range h.appCF.Calls()[before:] {
		if strings.HasPrefix(call, "Delete") {
			deleted = true
			break
		}
	}
	if !deleted {
		t.Fatalf("deletion during organization outage must still delete the remote application, calls=%v", h.appCF.Calls()[before:])
	}
	var app v1alpha1.AccessApplication
	if err := h.kube.Get(ctx, appKey, &app); !apierrors.IsNotFound(err) {
		t.Fatalf("expected AccessApplication finalizer released after cleanup, got err=%v finalizers=%v", err, app.Finalizers)
	}
}

// QA-17: Accepted account whose zone probe is PermissionDenied keeps its
// retained zones but managed DNS reconciliation makes no DNS API calls.
func TestCloudflareTunnelManagedDNSGatedOnZonesObserved(t *testing.T) {
	ctx := context.Background()
	scheme := tunnelFreshnessScheme(t)
	account := &v1alpha1.CloudflareAccount{
		ObjectMeta: metav1.ObjectMeta{Name: "account", Generation: 1},
		Spec: v1alpha1.CloudflareAccountSpec{
			AccountID: "0123456789abcdef0123456789abcdef",
			Credentials: v1alpha1.CloudflareAccountCredentials{APITokenSecretRef: v1alpha1.NamespacedSecretKeyReference{
				Name: "cloudflare-token", Namespace: "apps", Key: "token",
			}},
			Grants: []v1alpha1.CloudflareAccountGrant{{
				NamespaceSelector:    metav1.LabelSelector{MatchLabels: map[string]string{"tenant": "apps"}},
				Hostnames:            []string{"*.example.com"},
				UnprotectedHostnames: []string{"*.example.com"},
				Zones:                []string{"example.com"},
				Exposures:            []v1alpha1.Exposure{v1alpha1.ExposurePublic},
				PlatformObjects:      v1alpha1.GrantPermissionAllowed,
			}},
		},
		Status: v1alpha1.CloudflareAccountStatus{
			Verified: v1alpha1.CloudflareAccountVerifiedStatus{
				Zones: []v1alpha1.CloudflareVerifiedZone{{ID: "zone-1", Name: "example.com"}},
			},
			Conditions: []metav1.Condition{
				{Type: v1alpha1.CloudflareAccountConditionAccepted, Status: metav1.ConditionTrue, Reason: "Accepted", ObservedGeneration: 1},
				{Type: v1alpha1.CloudflareAccountConditionCredentialsValid, Status: metav1.ConditionTrue, Reason: "Valid", ObservedGeneration: 1},
				{Type: v1alpha1.CloudflareAccountConditionZonesObserved, Status: metav1.ConditionFalse, Reason: "PermissionDenied", ObservedGeneration: 1},
			},
		},
	}
	tunnel := &v1alpha1.CloudflareTunnel{
		ObjectMeta: metav1.ObjectMeta{
			Name: "direct-managed", Namespace: "apps", UID: "tunnel-uid", Generation: 1,
			Finalizers: []string{v1alpha1.CloudflareTunnelFinalizer},
		},
		Spec: v1alpha1.CloudflareTunnelSpec{
			AccountRef:       corev1.LocalObjectReference{Name: account.Name},
			Tunnel:           v1alpha1.CloudflareTunnelRemoteSpec{Name: "direct-managed"},
			ManagementPolicy: v1alpha1.ManagementPolicyManaged,
			DeletionPolicy:   v1alpha1.DeletionPolicyDelete,
			DNS:              v1alpha1.CloudflareTunnelDNSConfig{Mode: v1alpha1.DNSModeManaged},
			Configuration: v1alpha1.CloudflareTunnelConfiguration{
				Mode: v1alpha1.CloudflareTunnelConfigurationModeDirect,
				Direct: &v1alpha1.CloudflareTunnelDirectConfiguration{Ingress: []v1alpha1.CloudflareTunnelIngressRule{
					{Hostname: "app.example.com", Service: v1alpha1.CloudflareTunnelIngressService{HTTPStatus: &v1alpha1.CloudflareTunnelHTTPStatusService{Code: 200}}},
					{Service: v1alpha1.CloudflareTunnelIngressService{HTTPStatus: &v1alpha1.CloudflareTunnelHTTPStatusService{Code: 404}}},
				}},
			},
		},
	}
	kube := fakeclient.NewClientBuilder().WithScheme(scheme).
		WithStatusSubresource(&v1alpha1.CloudflareTunnel{}, &v1alpha1.CloudflareAccount{}).
		WithObjects(
			&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "kube-system", UID: types.UID("cluster-id")}},
			&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "apps", Labels: map[string]string{"tenant": "apps"}}},
			&corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: "cloudflare-token", Namespace: "apps"}, Data: map[string][]byte{"token": []byte("api-token")}},
			account, tunnel,
		).
		Build()
	remote := newFakeTunnelCloudflareFactory()
	now := time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)
	reconciler := &CloudflareTunnelReconciler{
		Client: kube, APIReader: kube, Scheme: scheme,
		NewCloudflareClient: remote.Client,
		Now:                 func() time.Time { return now },
		Freshness:           freshness.DefaultPolicy(),
		Invalidator:         freshness.NewLatch(),
	}
	key := client.ObjectKeyFromObject(tunnel)
	if _, err := reconciler.Reconcile(ctx, ctrl.Request{NamespacedName: key}); err != nil {
		t.Fatalf("reconcile: %v", err)
	}
	for _, call := range remote.Calls() {
		if strings.Contains(call, "DNS") {
			t.Fatalf("managed DNS must make 0 DNS API calls while zones are unobserved, got %v", remote.Calls())
		}
	}
	var stored v1alpha1.CloudflareTunnel
	if err := kube.Get(ctx, key, &stored); err != nil {
		t.Fatal(err)
	}
	dns := meta.FindStatusCondition(stored.Status.Conditions, v1alpha1.CloudflareTunnelConditionDNSReady)
	if dns == nil || dns.Status != metav1.ConditionFalse || dns.Reason != "ZonesUnavailable" {
		t.Fatalf("expected DNSReady=False(ZonesUnavailable), got %+v", dns)
	}
}
