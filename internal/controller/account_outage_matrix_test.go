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
	"net/http"
	"testing"

	cloudflaresdk "github.com/cloudflare/cloudflare-go/v7"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"

	v1alpha1 "github.com/isac322/flareway/api/v1alpha1"
	flarecloudflare "github.com/isac322/flareway/internal/cloudflare"
	"github.com/isac322/flareway/internal/freshness"
	"github.com/isac322/flareway/internal/ir"
)

// QA-03 (InvalidOrganization & SecretKeyNotFound) and QA-05 (v0.6.0 upgrade
// retains legacy Verified until Spec/Generation changes).
func TestV060UpgradeAndAccountVerifiedFailureModes(t *testing.T) {
	ctx := context.Background()
	h := newAccountOutageHarness(t)

	// Converge once so AccountID is stamped in Status.Verified.
	if _, err := h.acctR.Reconcile(ctx, ctrl.Request{NamespacedName: types.NamespacedName{Name: "acct"}}); err != nil {
		t.Fatal(err)
	}
	var acct v1alpha1.CloudflareAccount
	_ = h.kube.Get(ctx, types.NamespacedName{Name: "acct"}, &acct)
	if acct.Status.Verified.AccountID != acct.Spec.AccountID {
		t.Fatalf("expected Status.Verified.AccountID = %q, got %q", acct.Spec.AccountID, acct.Status.Verified.AccountID)
	}

	// InvalidOrganization (empty AuthDomain) keeps the account accepted but clears the
	// contradicted organization identity while retaining account-scoped facts.
	h.acctCF.mu.Lock()
	h.acctCF.organization = flarecloudflare.Organization{Name: "Example", AuthDomain: ""}
	h.acctCF.mu.Unlock()
	if _, err := h.acctR.Reconcile(ctx, ctrl.Request{NamespacedName: types.NamespacedName{Name: "acct"}}); err != nil {
		t.Fatal(err)
	}
	_ = h.kube.Get(ctx, types.NamespacedName{Name: "acct"}, &acct)
	if !meta.IsStatusConditionTrue(acct.Status.Conditions, v1alpha1.CloudflareAccountConditionAccepted) {
		t.Fatalf("expected Accepted=True on InvalidOrganization, got %+v", acct.Status.Conditions)
	}
	if org := meta.FindStatusCondition(acct.Status.Conditions, v1alpha1.CloudflareAccountConditionOrganizationObserved); org == nil || org.Status != metav1.ConditionFalse || org.Reason != "InvalidOrganization" {
		t.Fatalf("expected OrganizationObserved=False/InvalidOrganization, got %+v", org)
	}
	if acct.Status.Verified.AuthDomain != "" || acct.Status.Verified.TeamName != "" {
		t.Fatalf("expected contradicted organization identity cleared, got %+v", acct.Status.Verified)
	}
	if acct.Status.Verified.AccountID != acct.Spec.AccountID || acct.Status.Verified.SecretResourceVersion == "" || len(acct.Status.Verified.Zones) != 1 {
		t.Fatalf("expected AccountID, SecretResourceVersion, and Zones retained on InvalidOrganization, got %+v", acct.Status.Verified)
	}
	h.acctCF.mu.Lock()
	h.acctCF.organization = flarecloudflare.Organization{Name: "Example", AuthDomain: "team.cloudflareaccess.com"}
	h.acctCF.mu.Unlock()
	if _, err := h.acctR.Reconcile(ctx, ctrl.Request{NamespacedName: types.NamespacedName{Name: "acct"}}); err != nil {
		t.Fatal(err)
	}

	// SecretKeyNotFound retains Verified for the already-verified AccountID.
	var secret corev1.Secret
	_ = h.kube.Get(ctx, types.NamespacedName{Namespace: "apps", Name: "cf-token"}, &secret)
	secret.Data = map[string][]byte{"other": []byte("tok")}
	if err := h.kube.Update(ctx, &secret); err != nil {
		t.Fatal(err)
	}
	if _, err := h.acctR.Reconcile(ctx, ctrl.Request{NamespacedName: types.NamespacedName{Name: "acct"}}); err != nil {
		t.Fatal(err)
	}
	_ = h.kube.Get(ctx, types.NamespacedName{Name: "acct"}, &acct)
	if acct.Status.Verified.TeamName != "team" || len(acct.Status.Verified.Zones) != 1 {
		t.Fatalf("expected Verified retained on SecretKeyNotFound, got %+v", acct.Status.Verified)
	}

	// QA-05: Legacy v0.6.0 status (empty Verified.AccountID, Accepted.ObservedGeneration == Generation)
	// retains LKG on outage at the same Generation, then clears when Generation advances during failure.
	legacy := &v1alpha1.CloudflareAccount{
		ObjectMeta: metav1.ObjectMeta{Name: "legacy", Generation: 3},
		Spec: v1alpha1.CloudflareAccountSpec{
			AccountID:   "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
			Credentials: v1alpha1.CloudflareAccountCredentials{APITokenSecretRef: v1alpha1.NamespacedSecretKeyReference{Name: "cf-token", Namespace: "apps", Key: "token"}},
		},
		Status: v1alpha1.CloudflareAccountStatus{
			Verified: v1alpha1.CloudflareAccountVerifiedStatus{
				AccountName: "Legacy",
				AuthDomain:  "legacy.cloudflareaccess.com",
				TeamName:    "legacy",
				Zones:       []v1alpha1.CloudflareVerifiedZone{{ID: "z-leg", Name: "legacy.example.com"}},
			},
			Conditions: []metav1.Condition{
				{Type: v1alpha1.CloudflareAccountConditionAccepted, Status: metav1.ConditionTrue, Reason: "Accepted", ObservedGeneration: 3},
				{Type: v1alpha1.CloudflareAccountConditionCredentialsValid, Status: metav1.ConditionTrue, Reason: "Verified", ObservedGeneration: 3},
			},
		},
	}
	if err := h.kube.Create(ctx, legacy); err != nil {
		t.Fatal(err)
	}
	if _, err := h.acctR.Reconcile(ctx, ctrl.Request{NamespacedName: types.NamespacedName{Name: "legacy"}}); err != nil {
		t.Fatal(err)
	}
	_ = h.kube.Get(ctx, types.NamespacedName{Name: "legacy"}, legacy)
	if legacy.Status.Verified.AuthDomain != "legacy.cloudflareaccess.com" {
		t.Fatalf("v0.6.0 upgrade must retain legacy Verified on outage at same generation, got %+v", legacy.Status.Verified)
	}

	// Simulate spec edit bumping Generation to 4 while outage continues -> clears stale legacy Verified.
	legacy.Generation = 4
	legacy.Spec.AccountID = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	if err := h.kube.Update(ctx, legacy); err != nil {
		t.Fatal(err)
	}
	if _, err := h.acctR.Reconcile(ctx, ctrl.Request{NamespacedName: types.NamespacedName{Name: "legacy"}}); err != nil {
		t.Fatal(err)
	}
	_ = h.kube.Get(ctx, types.NamespacedName{Name: "legacy"}, legacy)
	if legacy.Status.Verified.AuthDomain != "" || legacy.Status.Verified.TeamName != "" || len(legacy.Status.Verified.Zones) != 0 {
		t.Fatalf("v0.6.0 legacy Verified must clear when Generation changes during outage, got %+v", legacy.Status.Verified)
	}
}

// QA-04: Mutating CloudflareAccount.Spec.AccountID clears Status.Verified on failure
// and forces AccessApplicationReconciler to fail closed rather than freeze LKG.
func TestAccountIDChangeInvalidatesLKGAndFailsClosed(t *testing.T) {
	ctx := context.Background()
	h := newAccountOutageHarness(t)
	h.convergeHealthy(t)

	var acct v1alpha1.CloudflareAccount
	if err := h.kube.Get(ctx, types.NamespacedName{Name: "acct"}, &acct); err != nil {
		t.Fatal(err)
	}
	acct.Spec.AccountID = "fedcba9876543210fedcba9876543210"
	acct.Generation = 2
	if err := h.kube.Update(ctx, &acct); err != nil {
		t.Fatal(err)
	}
	h.acctCF.mu.Lock()
	h.acctCF.verifyErr = &cloudflaresdk.Error{StatusCode: http.StatusUnauthorized}
	h.acctCF.mu.Unlock()

	if _, err := h.acctR.Reconcile(ctx, ctrl.Request{NamespacedName: types.NamespacedName{Name: "acct"}}); err != nil {
		t.Fatal(err)
	}
	_ = h.kube.Get(ctx, types.NamespacedName{Name: "acct"}, &acct)
	if acct.Status.Verified.TeamName != "" || acct.Status.Verified.AuthDomain != "" || acct.Status.Verified.AccountID != "" {
		t.Fatalf("changing AccountID on failure must clear Status.Verified, got %+v", acct.Status.Verified)
	}

	if _, err := h.appR.Reconcile(ctx, ctrl.Request{NamespacedName: types.NamespacedName{Namespace: "apps", Name: "app"}}); err != nil {
		t.Fatal(err)
	}
	if len(listAppAUDSecrets(t, h.kube)) != 0 {
		t.Fatal("AccountID mismatch must delete AUD handoff Secret instead of freezing")
	}
}

// QA-07: Deletion, Spec mutation (Generation != ObservedGeneration), and missing/deleted
// local dependencies all fail closed during an account outage.
func TestSecurityFailClosedExtendedAndDeletionDuringOutage(t *testing.T) {
	ctx := context.Background()

	// 1. Provisioned AccessApplication deletion during outage revokes AUD, emits 403, stops in CleanupBlocked(AccountUnavailable),
	// makes 0 CF calls, and finishes cleanly on account recovery.
	h := newAccountOutageHarness(t)
	h.convergeHealthy(t)
	h.acctCF.mu.Lock()
	h.acctCF.verifyErr = &cloudflaresdk.Error{StatusCode: http.StatusUnauthorized}
	h.acctCF.mu.Unlock()
	if _, err := h.acctR.Reconcile(ctx, ctrl.Request{NamespacedName: types.NamespacedName{Name: "acct"}}); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 4; i++ {
		_, _ = h.gwR.Reconcile(ctx, ctrl.Request{NamespacedName: types.NamespacedName{Namespace: "apps", Name: "edge"}})
		_ = h.snapshots.ACK("apps/edge")
		var tun v1alpha1.CloudflareTunnel
		_ = h.kube.Get(ctx, types.NamespacedName{Namespace: "apps", Name: "edge"}, &tun)
		h.gwR.Prober = &staticGatewayProber{version: tun.Status.ConfigVersion.Desired, ready: true}
	}
	if _, err := h.appR.Reconcile(ctx, ctrl.Request{NamespacedName: types.NamespacedName{Namespace: "apps", Name: "app"}}); err != nil {
		t.Fatal(err)
	}
	var app v1alpha1.AccessApplication
	_ = h.kube.Get(ctx, types.NamespacedName{Namespace: "apps", Name: "app"}, &app)
	cfBefore := len(h.appCF.Calls())
	if err := h.kube.Delete(ctx, &app); err != nil {
		t.Fatal(err)
	}
	// First pass latches revocation and removes AUD Secret; Gateway reconciles and ACKs Envoy 403 while tunnel stays ConfigApplied=False(AccountUnavailable);
	// before Blocked acknowledgment can complete on cloudflared, delete wait reports CleanupBlocked(AccountUnavailable) with RequeueAfter=0.
	for i := 0; i < 3; i++ {
		res, err := h.appR.Reconcile(ctx, ctrl.Request{NamespacedName: types.NamespacedName{Namespace: "apps", Name: "app"}})
		if err != nil {
			t.Fatalf("delete reconcile %d error: %v", i, err)
		}
		if res.RequeueAfter != 0 && i == 2 {
			t.Fatalf("expected watch-driven Ctrl{} after AccountUnavailable cleanup block, got %v", res)
		}
		_, _ = h.gwR.Reconcile(ctx, ctrl.Request{NamespacedName: types.NamespacedName{Namespace: "apps", Name: "edge"}})
		_ = h.snapshots.ACK("apps/edge")
		var tun v1alpha1.CloudflareTunnel
		_ = h.kube.Get(ctx, types.NamespacedName{Namespace: "apps", Name: "edge"}, &tun)
		h.gwR.Prober = &staticGatewayProber{version: tun.Status.ConfigVersion.Desired, ready: true}
	}
	if len(listAppAUDSecrets(t, h.kube)) != 0 {
		t.Fatal("deleting provisioned app during outage must delete AUD Secret")
	}
	if !xdsHasDirect403ForHost(t, h.snapshots, "apps/edge", "app.example.com") {
		t.Fatal("deleting provisioned app during outage must fail closed (403) in Envoy")
	}
	if len(h.appCF.Calls()) != cfBefore {
		t.Fatalf("deleting provisioned app made Cloudflare calls while account unready: %v", h.appCF.Calls()[cfBefore:])
	}
	_ = h.kube.Get(ctx, types.NamespacedName{Namespace: "apps", Name: "app"}, &app)
	if blocked := conditionByType(app.Status.Conditions, accessApplicationConditionCleanupBlocked); blocked == nil || blocked.Status != metav1.ConditionTrue || blocked.Reason != "AccountUnavailable" {
		t.Fatalf("expected CleanupBlocked=True(AccountUnavailable), got %+v", blocked)
	}

	// Restore account -> deletion finishes and removes finalizer.
	h.acctCF.mu.Lock()
	h.acctCF.verifyErr = nil
	h.acctCF.mu.Unlock()
	if _, err := h.acctR.Reconcile(ctx, ctrl.Request{NamespacedName: types.NamespacedName{Name: "acct"}}); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 4; i++ {
		_, _ = h.gwR.Reconcile(ctx, ctrl.Request{NamespacedName: types.NamespacedName{Namespace: "apps", Name: "edge"}})
		_ = h.snapshots.ACK("apps/edge")
		var tun v1alpha1.CloudflareTunnel
		_ = h.kube.Get(ctx, types.NamespacedName{Namespace: "apps", Name: "edge"}, &tun)
		h.gwR.Prober = &staticGatewayProber{version: tun.Status.ConfigVersion.Desired, ready: true}
	}
	if _, err := h.appR.Reconcile(ctx, ctrl.Request{NamespacedName: types.NamespacedName{Namespace: "apps", Name: "app"}}); err != nil {
		t.Fatal(err)
	}
	if err := h.kube.Get(ctx, types.NamespacedName{Namespace: "apps", Name: "app"}, &app); !apierrors.IsNotFound(err) {
		t.Fatalf("expected recovered AccessApplication deletion to complete, got err=%v", err)
	}

	// 2. Unprovisioned app deletion during outage finalizes with 0 CF calls.
	h2 := newAccountOutageHarness(t)
	h2.acctCF.mu.Lock()
	h2.acctCF.verifyErr = &cloudflaresdk.Error{StatusCode: http.StatusUnauthorized}
	h2.acctCF.mu.Unlock()
	_, _ = h2.acctR.Reconcile(ctx, ctrl.Request{NamespacedName: types.NamespacedName{Name: "acct"}})
	_, _ = h2.appR.Reconcile(ctx, ctrl.Request{NamespacedName: types.NamespacedName{Namespace: "apps", Name: "app"}})
	var unprov v1alpha1.AccessApplication
	_ = h2.kube.Get(ctx, types.NamespacedName{Namespace: "apps", Name: "app"}, &unprov)
	_ = h2.kube.Delete(ctx, &unprov)
	for i := 0; i < 3; i++ {
		if _, err := h2.appR.Reconcile(ctx, ctrl.Request{NamespacedName: types.NamespacedName{Namespace: "apps", Name: "app"}}); err != nil {
			t.Fatal(err)
		}
	}
	if len(h2.appCF.Calls()) != 0 {
		t.Fatalf("unprovisioned app delete made CF calls: %v", h2.appCF.Calls())
	}
	if err := h2.kube.Get(ctx, types.NamespacedName{Namespace: "apps", Name: "app"}, &unprov); !apierrors.IsNotFound(err) {
		t.Fatalf("unprovisioned app delete did not complete, err=%v", err)
	}

	// 3. Generation bump (non-security spec change) during outage preserves LKG when account identity and AUD handoffs remain valid.
	h3 := newAccountOutageHarness(t)
	h3.convergeHealthy(t)
	h3.acctCF.mu.Lock()
	h3.acctCF.verifyErr = &cloudflaresdk.Error{StatusCode: http.StatusUnauthorized}
	h3.acctCF.mu.Unlock()
	_, _ = h3.acctR.Reconcile(ctx, ctrl.Request{NamespacedName: types.NamespacedName{Name: "acct"}})
	var genApp v1alpha1.AccessApplication
	_ = h3.kube.Get(ctx, types.NamespacedName{Namespace: "apps", Name: "app"}, &genApp)
	genApp.Generation++
	genApp.Spec.Application.SessionDuration = "12h"
	_ = h3.kube.Update(ctx, &genApp)
	res3, err3 := h3.appR.Reconcile(ctx, ctrl.Request{NamespacedName: types.NamespacedName{Namespace: "apps", Name: "app"}})
	if err3 != nil {
		t.Fatal(err3)
	}
	if res3.RequeueAfter <= 0 {
		t.Fatal("spec Generation != ObservedGeneration during outage should requeue while preserving LKG")
	}
	if len(listAppAUDSecrets(t, h3.kube)) != 1 {
		t.Fatal("non-security spec edit during outage with valid accountId AUD handoff should preserve LKG")
	}
	_ = h3.kube.Get(ctx, types.NamespacedName{Namespace: "apps", Name: "app"}, &genApp)
	if acc := conditionByType(genApp.Status.Conditions, accessApplicationConditionAccepted); acc == nil || acc.Status != metav1.ConditionFalse || acc.Reason != "AccountUnavailable" {
		t.Fatalf("expected Accepted=False(AccountUnavailable) on outage LKG fallback, got %+v", acc)
	}
}

// QA-08: Dependencies in Accepted=False(Pending) with valid IDs keep active AccessApplication LKG;
// AccessPolicyReconciler emits Pending (not RefNotPermitted) for Pending dependencies.
func TestAccessDependencyPendingPreservesLKGAndAvoidsRecoveryRace(t *testing.T) {
	ctx := context.Background()
	pendingPolicy := &v1alpha1.AccessPolicy{
		ObjectMeta: metav1.ObjectMeta{Name: "pol-allow", Namespace: "apps", Generation: 1},
		Spec: v1alpha1.AccessPolicySpec{
			AccountRef: corev1.LocalObjectReference{Name: "acct"}, Name: "apps/pol-allow",
			Decision: v1alpha1.AccessPolicyDecisionAllow,
			Include:  []v1alpha1.AccessRule{{Everyone: &v1alpha1.AccessEveryoneRule{}}},
		},
		Status: v1alpha1.AccessPolicyStatus{
			PolicyID:          "cf-pol-1",
			AppliedGeneration: 1,
			AppliedAccountID:  "0123456789abcdef0123456789abcdef",
			Conditions: []metav1.Condition{
				{Type: accessApplicationConditionAccepted, Status: metav1.ConditionTrue, Reason: "Accepted", ObservedGeneration: 1},
			},
		},
	}
	idp := &v1alpha1.IdentityProvider{
		ObjectMeta: metav1.ObjectMeta{Name: "okta", Namespace: "apps", Generation: 1},
		Spec:       v1alpha1.IdentityProviderSpec{AccountRef: corev1.LocalObjectReference{Name: "acct"}, Name: "okta", Type: v1alpha1.IdentityProviderTypeOneTimePIN},
		Status: v1alpha1.IdentityProviderStatus{
			IDPID:             "idp-1",
			AppliedGeneration: 1,
			AppliedAccountID:  "0123456789abcdef0123456789abcdef",
			Conditions:        []metav1.Condition{{Type: accessApplicationConditionAccepted, Status: metav1.ConditionTrue, Reason: "Accepted", ObservedGeneration: 1}},
		},
	}
	page := &v1alpha1.AccessCustomPage{
		ObjectMeta: metav1.ObjectMeta{Name: "page-1", Namespace: "apps", Generation: 1},
		Spec:       v1alpha1.AccessCustomPageSpec{AccountRef: corev1.LocalObjectReference{Name: "acct"}, Name: "page-1", Type: v1alpha1.AccessCustomPageTypeIdentityDenied, HTML: "<p>denied</p>"},
		Status: v1alpha1.AccessCustomPageStatus{
			CustomPageID:      "pg-1",
			AppliedGeneration: 1,
			AppliedAccountID:  "0123456789abcdef0123456789abcdef",
			Conditions:        []metav1.Condition{{Type: v1alpha1.AccessCustomPageConditionAccepted, Status: metav1.ConditionTrue, Reason: "Accepted", ObservedGeneration: 1}},
		},
	}
	bypassPolicy := &v1alpha1.AccessPolicy{
		ObjectMeta: metav1.ObjectMeta{Name: "pol-bypass", Namespace: "apps", Generation: 1},
		Spec: v1alpha1.AccessPolicySpec{
			AccountRef: corev1.LocalObjectReference{Name: "acct"}, Name: "apps/pol-bypass",
			Decision: v1alpha1.AccessPolicyDecisionBypass,
			Include:  []v1alpha1.AccessRule{{Everyone: &v1alpha1.AccessEveryoneRule{}}},
		},
		Status: v1alpha1.AccessPolicyStatus{
			PolicyID:          "cf-bypass-1",
			AppliedGeneration: 1,
			AppliedAccountID:  "0123456789abcdef0123456789abcdef",
			Conditions:        []metav1.Condition{{Type: accessApplicationConditionAccepted, Status: metav1.ConditionTrue, Reason: "Accepted", ObservedGeneration: 1}},
		},
	}

	h := newAccountOutageHarness(t, pendingPolicy, idp, page, bypassPolicy)
	var acctGrant v1alpha1.CloudflareAccount
	if err := h.kube.Get(ctx, types.NamespacedName{Name: "acct"}, &acctGrant); err != nil {
		t.Fatal(err)
	}
	acctGrant.Spec.Grants[0].PlatformObjects = v1alpha1.GrantPermissionAllowed
	if err := h.kube.Update(ctx, &acctGrant); err != nil {
		t.Fatal(err)
	}
	h.appCF.mu.Lock()
	if h.appCF.customPages == nil {
		h.appCF.customPages = make(map[string]flarecloudflare.AccessCustomPage)
	}
	h.appCF.customPages["pg-1"] = flarecloudflare.AccessCustomPage{
		AccessCustomPageSummary: flarecloudflare.AccessCustomPageSummary{ID: "pg-1", Name: "page-1", Type: v1alpha1.AccessCustomPageTypeIdentityDenied},
	}
	h.appCF.policies["cf-pol-1"] = flarecloudflare.AccessPolicy{ID: "cf-pol-1", Name: "apps/pol-allow", Decision: string(v1alpha1.AccessPolicyDecisionAllow)}
	h.appCF.mu.Unlock()
	// Point app at CR AccessPolicy + IdentityProvider + CustomPage.
	var app v1alpha1.AccessApplication
	_ = h.kube.Get(ctx, types.NamespacedName{Namespace: "apps", Name: "app"}, &app)
	app.Spec.Policies = []v1alpha1.AccessApplicationPolicyReference{{PolicyRef: &v1alpha1.NamespacedLocalObjectReference{Name: "pol-allow"}}}
	app.Spec.Application.AllowedIDPRefs = []v1alpha1.AccessIdentityProviderReference{{Name: "okta"}}
	app.Spec.Application.CustomPageRefs = []v1alpha1.AccessCustomPageReference{{ObjectRef: &v1alpha1.NamespacedLocalObjectReference{Name: "page-1"}}}
	if err := h.kube.Update(ctx, &app); err != nil {
		t.Fatal(err)
	}
	h.convergeHealthy(t)
	if len(listAppAUDSecrets(t, h.kube)) != 1 {
		var cur v1alpha1.AccessApplication
		_ = h.kube.Get(ctx, types.NamespacedName{Namespace: "apps", Name: "app"}, &cur)
		t.Fatalf("expected initial convergence AUD secret, got 0 conditions=%+v", cur.Status.Conditions)
	}

	// Trigger outage AND flip dependency CRs to Accepted=False(Reason: Pending) with IDs intact.
	h.acctCF.mu.Lock()
	h.acctCF.verifyErr = &cloudflaresdk.Error{StatusCode: http.StatusUnauthorized}
	h.acctCF.mu.Unlock()
	if _, err := h.acctR.Reconcile(ctx, ctrl.Request{NamespacedName: types.NamespacedName{Name: "acct"}}); err != nil {
		t.Fatal(err)
	}
	pendingCond := metav1.ConditionFalse
	_ = h.kube.Get(ctx, types.NamespacedName{Namespace: "apps", Name: "pol-allow"}, pendingPolicy)
	pendingPolicy.Status.Conditions = []metav1.Condition{{Type: accessApplicationConditionAccepted, Status: pendingCond, Reason: "Pending", ObservedGeneration: 1}}
	_ = h.kube.Status().Update(ctx, pendingPolicy)
	_ = h.kube.Get(ctx, types.NamespacedName{Namespace: "apps", Name: "okta"}, idp)
	idp.Status.Conditions = []metav1.Condition{{Type: accessApplicationConditionAccepted, Status: pendingCond, Reason: "Pending", ObservedGeneration: 1}}
	_ = h.kube.Status().Update(ctx, idp)
	_ = h.kube.Get(ctx, types.NamespacedName{Namespace: "apps", Name: "page-1"}, page)
	page.Status.Conditions = []metav1.Condition{{Type: v1alpha1.AccessCustomPageConditionAccepted, Status: pendingCond, Reason: "Pending", ObservedGeneration: 1}}
	_ = h.kube.Status().Update(ctx, page)

	if _, err := h.appR.Reconcile(ctx, ctrl.Request{NamespacedName: types.NamespacedName{Namespace: "apps", Name: "app"}}); err != nil {
		t.Fatal(err)
	}
	if len(listAppAUDSecrets(t, h.kube)) != 1 {
		var cur v1alpha1.AccessApplication
		_ = h.kube.Get(ctx, types.NamespacedName{Namespace: "apps", Name: "app"}, &cur)
		t.Fatalf("Pending dependency CRs during account outage must preserve AUD LKG, conditions=%+v", cur.Status.Conditions)
	}

	// Deleting referenced AccessPolicy during outage must fail closed immediately and revoke AUD.
	if err := h.kube.Delete(ctx, pendingPolicy); err != nil {
		t.Fatal(err)
	}
	if _, err := h.appR.Reconcile(ctx, ctrl.Request{NamespacedName: types.NamespacedName{Namespace: "apps", Name: "app"}}); err != nil {
		t.Fatal(err)
	}
	if len(listAppAUDSecrets(t, h.kube)) != 0 {
		t.Fatal("deleted dependency CR during account outage must revoke AUD Secret")
	}

	// QA-08 recovery race: AccessPolicyReconciler encountering a Pending IdentityProvider emits Reason="Pending" (not RefNotPermitted).
	kubePol, schemePol := accessPolicyTestFixture(t, v1alpha1.GrantPermissionAllowed,
		&v1alpha1.IdentityProvider{
			ObjectMeta: metav1.ObjectMeta{Name: "idp-pending", Namespace: "tenant-a"},
			Spec:       v1alpha1.IdentityProviderSpec{AccountRef: corev1.LocalObjectReference{Name: "account"}},
			Status: v1alpha1.IdentityProviderStatus{
				IDPID:      "idp-1",
				Conditions: []metav1.Condition{{Type: accessApplicationConditionAccepted, Status: metav1.ConditionFalse, Reason: "Pending"}},
			},
		},
	)
	pol := accessPolicyTestObject("pol-race")
	pol.Spec.Include = []v1alpha1.AccessRule{{LoginMethod: &v1alpha1.AccessLoginMethodRule{IdentityProviderRef: v1alpha1.AccessObjectReference{Name: "idp-pending"}}}}
	if err := kubePol.Create(ctx, pol); err != nil {
		t.Fatal(err)
	}
	polR := &AccessPolicyReconciler{
		Client: kubePol, Scheme: schemePol,
		NewCloudflareClient: func(string, string) (flarecloudflare.AccessAPI, error) { return newFakeAccessResourceCloudflare(), nil },
	}
	if _, err := polR.Reconcile(ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(pol)}); err != nil {
		t.Fatal(err)
	}
	var updatedPol v1alpha1.AccessPolicy
	_ = kubePol.Get(ctx, client.ObjectKeyFromObject(pol), &updatedPol)
	if cond := meta.FindStatusCondition(updatedPol.Status.Conditions, accessApplicationConditionAccepted); cond == nil || cond.Status != metav1.ConditionFalse || cond.Reason != "Pending" {
		t.Fatalf("AccessPolicy expected Accepted=False(Pending) on Pending IdentityProvider, got %+v", cond)
	}
}

// QA-09: ObserveOnly AccessApplication preserves LKG with 0 CF calls, while
// removing flareway.bhyoo.com/allow-origin-jwt-disable from Namespace during outage forces 403.
func TestObserveOnlyAccessApplicationLKGAndLabelRevocationDuringOutage(t *testing.T) {
	ctx := context.Background()
	h := newAccountOutageHarness(t)
	_ = h.kube.Delete(ctx, &v1alpha1.AccessApplication{ObjectMeta: metav1.ObjectMeta{Name: "app", Namespace: "apps"}})

	var ns corev1.Namespace
	_ = h.kube.Get(ctx, types.NamespacedName{Name: "apps"}, &ns)
	ns.Labels["flareway.bhyoo.com/allow-origin-jwt-disable"] = "true"
	if err := h.kube.Update(ctx, &ns); err != nil {
		t.Fatal(err)
	}
	if _, err := h.acctR.Reconcile(ctx, ctrl.Request{NamespacedName: types.NamespacedName{Name: "acct"}}); err != nil {
		t.Fatal(err)
	}

	created, err := h.appCF.CreateAccessApplication(ctx, flarecloudflare.AccessScope{}, flarecloudflare.AccessApplicationInput{
		Type: flarecloudflare.AccessApplicationTypeSelfHosted, Domain: "app.example.com", Name: "ext-obs",
		Destinations: []flarecloudflare.AccessApplicationDestination{{Type: flarecloudflare.AccessApplicationDestinationTypePublic, URI: "app.example.com"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	sec := gatewayv1.SectionName("web")
	obs := &v1alpha1.AccessApplication{
		ObjectMeta: metav1.ObjectMeta{Name: "obs-app", Namespace: "apps", UID: "obs-uid", Generation: 1},
		Spec: v1alpha1.AccessApplicationSpec{
			AccountRef:       corev1.LocalObjectReference{Name: "acct"},
			ManagementPolicy: v1alpha1.ManagementPolicyObserveOnly,
			ExternalRef:      &v1alpha1.AccessApplicationExternalReference{ApplicationID: created.Application.ID},
			Type:             v1alpha1.AccessApplicationTypeSelfHosted,
			OriginJWT:        v1alpha1.AccessOriginJWTSpec{Mode: v1alpha1.AccessOriginJWTModeDisabled},
			TargetRefs:       []gatewayv1.LocalPolicyTargetReferenceWithSectionName{{Group: "gateway.networking.k8s.io", Kind: "Gateway", Name: "edge", SectionName: &sec}},
		},
	}
	if err := h.kube.Create(ctx, obs); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		if _, err := h.appR.Reconcile(ctx, ctrl.Request{NamespacedName: types.NamespacedName{Namespace: "apps", Name: "obs-app"}}); err != nil {
			t.Fatal(err)
		}
	}
	if len(listAppAUDSecrets(t, h.kube)) != 1 {
		t.Fatal("ObserveOnly app did not publish AUD handoff")
	}

	h.acctCF.mu.Lock()
	h.acctCF.verifyErr = &cloudflaresdk.Error{StatusCode: http.StatusUnauthorized}
	h.acctCF.mu.Unlock()
	_, _ = h.acctR.Reconcile(ctx, ctrl.Request{NamespacedName: types.NamespacedName{Name: "acct"}})
	cfBefore := len(h.appCF.Calls())
	if _, err := h.appR.Reconcile(ctx, ctrl.Request{NamespacedName: types.NamespacedName{Namespace: "apps", Name: "obs-app"}}); err != nil {
		t.Fatal(err)
	}
	if len(h.appCF.Calls()) != cfBefore || len(listAppAUDSecrets(t, h.kube)) != 1 {
		t.Fatalf("ObserveOnly app failed to freeze LKG with 0 CF calls: delta=%v auds=%d", h.appCF.Calls()[cfBefore:], len(listAppAUDSecrets(t, h.kube)))
	}

	// Revoke namespace allow-origin-jwt-disable label during outage -> must revoke AUD immediately.
	_ = h.kube.Get(ctx, types.NamespacedName{Name: "apps"}, &ns)
	delete(ns.Labels, "flareway.bhyoo.com/allow-origin-jwt-disable")
	if err := h.kube.Update(ctx, &ns); err != nil {
		t.Fatal(err)
	}
	if _, err := h.appR.Reconcile(ctx, ctrl.Request{NamespacedName: types.NamespacedName{Namespace: "apps", Name: "obs-app"}}); err != nil {
		t.Fatal(err)
	}
	if len(listAppAUDSecrets(t, h.kube)) != 0 {
		t.Fatal("removing allow-origin-jwt-disable from Namespace during outage must revoke AUD")
	}
}

// QA-10: GatewayReconciler skips GetDeviceSettings during unready account and
// keeps converged Pending private listeners forwarding while blocking unprovisioned ones.
func TestPrivateListenersLKGAndDeviceSettingsGateDuringAccountOutage(t *testing.T) {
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
				Hostname: "private.internal.example", ProtectionDomain: "private", Guard: v1alpha1.HostnameGuardForwarding, AppliedVersion: 1,
			}},
		},
	}
	enabled := true
	ds := &v1alpha1.DeviceSettings{
		ObjectMeta: metav1.ObjectMeta{Name: "default", Namespace: "tenant", Generation: 1},
		Spec:       v1alpha1.DeviceSettingsSpec{AccountRef: corev1.LocalObjectReference{Name: account.Name}},
		Status: v1alpha1.DeviceSettingsStatus{
			ObservedGeneration: 1, AppliedGeneration: 1, AppliedAccountID: account.Spec.AccountID,
			Observed:           v1alpha1.DeviceSettingsValues{GatewayProxyEnabled: &enabled, GatewayUDPProxyEnabled: &enabled},
			Conditions:         []metav1.Condition{{Type: v1alpha1.DeviceSettingsConditionAccepted, Status: metav1.ConditionFalse, Reason: "Pending", ObservedGeneration: 1}},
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

	factoryCalls := 0
	kube := fake.NewClientBuilder().WithScheme(scheme).WithObjects(
		&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "tenant", Labels: map[string]string{"tenant": "true"}}},
		ds,
	).Build()
	r := &GatewayReconciler{
		Client: kube, Scheme: scheme,
		CloudflareFactory: gatewayCloudflareFactory{api: &privatePrerequisiteAPI{}, calls: &factoryCalls},
	}
	namespaces := []corev1.Namespace{{ObjectMeta: metav1.ObjectMeta{Name: "tenant", Labels: map[string]string{"tenant": "true"}}}}
	gateway := privatePrerequisiteIR("tenant")
	state, err := r.reconcilePrivatePrerequisites(ctx, gateway, tunnel, account, privateInputsView(namespaces, vnets, nil, routes, apps))
	if err != nil {
		t.Fatal(err)
	}
	if factoryCalls != 0 || state.DeviceSettingsFallbackUsed {
		t.Fatalf("expected 0 GetDeviceSettings CF calls when converged DS LKG exists during outage, got factoryCalls=%d fallback=%t", factoryCalls, state.DeviceSettingsFallbackUsed)
	}
	if state.Pending != "" || len(state.Listeners) != 0 || gateway.Domains[0].Guard != ir.GuardForwarding {
		t.Fatalf("expected converged Pending private listener to stay forwarding LKG, got state=%#v guard=%v", state, gateway.Domains[0].Guard)
	}

	// Without converged DeviceSettings/default, privateDeviceSettings still blocks WITHOUT calling Cloudflare API.
	_ = kube.Delete(ctx, ds)
	gateway2 := privatePrerequisiteIR("tenant")
	state2, err := r.reconcilePrivatePrerequisites(ctx, gateway2, tunnel, account, privateInputsView(namespaces, vnets, nil, routes, apps))
	if err != nil {
		t.Fatal(err)
	}
	if factoryCalls != 0 || state2.Pending == "" || gateway2.Domains[0].Guard != ir.GuardBlocked {
		t.Fatalf("missing DeviceSettings during outage must block fail-closed with 0 CF calls, got factoryCalls=%d state=%#v", factoryCalls, state2)
	}
}

// QA-11 completion: Tunnel delete completes after account recovery, and
// !OwnershipVerified tunnel finalizes immediately even while account is unready.
func TestCloudflareTunnelDeleteRecoveryAndNonOwnedDuringOutage(t *testing.T) {
	ctx := context.Background()
	scheme := tunnelFreshnessScheme(t)
	now := metav1.Now()
	acct := &v1alpha1.CloudflareAccount{
		ObjectMeta: metav1.ObjectMeta{Name: "acct", Generation: 1},
		Spec: v1alpha1.CloudflareAccountSpec{
			AccountID:   "0123456789abcdef0123456789abcdef",
			Credentials: v1alpha1.CloudflareAccountCredentials{APITokenSecretRef: v1alpha1.NamespacedSecretKeyReference{Name: "cf-token", Namespace: "apps", Key: "token"}},
		},
		Status: v1alpha1.CloudflareAccountStatus{Conditions: []metav1.Condition{
			{Type: v1alpha1.CloudflareAccountConditionAccepted, Status: metav1.ConditionFalse, Reason: "CredentialsInvalid"},
			{Type: v1alpha1.CloudflareAccountConditionCredentialsValid, Status: metav1.ConditionFalse, Reason: "CredentialsInvalid"},
		}},
	}
	unowned := &v1alpha1.CloudflareTunnel{
		ObjectMeta: metav1.ObjectMeta{
			Name: "unowned", Namespace: "apps", UID: "u-uid", Generation: 1,
			Finalizers:  []string{v1alpha1.CloudflareTunnelFinalizer},
			Annotations: map[string]string{v1alpha1.CloudflareTunnelTeardownAnnotation: "true"},
			DeletionTimestamp: &now,
		},
		Spec:   v1alpha1.CloudflareTunnelSpec{AccountRef: corev1.LocalObjectReference{Name: "acct"}, ManagementPolicy: v1alpha1.ManagementPolicyManaged, DeletionPolicy: v1alpha1.DeletionPolicyDelete, Configuration: v1alpha1.CloudflareTunnelConfiguration{Mode: v1alpha1.CloudflareTunnelConfigurationModeDirect}},
		Status: v1alpha1.CloudflareTunnelStatus{TunnelID: "tid-u", AccountID: acct.Spec.AccountID, OwnershipVerified: false},
	}
	owned := &v1alpha1.CloudflareTunnel{
		ObjectMeta: metav1.ObjectMeta{
			Name: "owned", Namespace: "apps", UID: "o-uid", Generation: 1,
			Finalizers:        []string{v1alpha1.CloudflareTunnelFinalizer},
			Annotations:       map[string]string{v1alpha1.CloudflareTunnelTeardownAnnotation: "true"},
			DeletionTimestamp: &now,
		},
		Spec:   v1alpha1.CloudflareTunnelSpec{AccountRef: corev1.LocalObjectReference{Name: "acct"}, ManagementPolicy: v1alpha1.ManagementPolicyManaged, DeletionPolicy: v1alpha1.DeletionPolicyDelete, Configuration: v1alpha1.CloudflareTunnelConfiguration{Mode: v1alpha1.CloudflareTunnelConfigurationModeDirect}},
		Status: v1alpha1.CloudflareTunnelStatus{TunnelID: "tid-o", AccountID: acct.Spec.AccountID, OwnershipVerified: true},
	}

	kube := fake.NewClientBuilder().WithScheme(scheme).
		WithStatusSubresource(&v1alpha1.CloudflareTunnel{}, &v1alpha1.CloudflareAccount{}).
		WithObjects(
			&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "kube-system", UID: "cluster-uid"}},
			&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "apps"}},
			&corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: "cf-token", Namespace: "apps"}, Data: map[string][]byte{"token": []byte("tok")}},
			acct, unowned, owned,
		).Build()
	remote := newFakeTunnelCloudflareFactory()
	createdOwned, err := remote.CreateTunnel(ctx, "owned")
	if err != nil {
		t.Fatal(err)
	}
	owned.Status.TunnelID = createdOwned.ID
	if err := kube.Status().Update(ctx, owned); err != nil {
		t.Fatal(err)
	}
	calls := 0
	r := &CloudflareTunnelReconciler{
		Client: kube, APIReader: kube, Scheme: scheme,
		NewCloudflareClient: func(token, accountID string) (TunnelCloudflareClient, error) {
			calls++
			return remote.Client(token, accountID)
		},
		Invalidator: freshness.NewLatch(),
	}

	// Unowned finalizes immediately with 0 CF calls.
	if _, err := r.Reconcile(ctx, ctrl.Request{NamespacedName: types.NamespacedName{Namespace: "apps", Name: "unowned"}}); err != nil {
		t.Fatal(err)
	}
	if calls != 0 {
		t.Fatalf("!OwnershipVerified tunnel finalized with %d CF calls", calls)
	}
	var gone v1alpha1.CloudflareTunnel
	if err := kube.Get(ctx, types.NamespacedName{Namespace: "apps", Name: "unowned"}, &gone); !apierrors.IsNotFound(err) {
		t.Fatalf("expected !OwnershipVerified tunnel removed, got err=%v", err)
	}

	// Owned stays blocked with 0 CF calls, then completes when account recovers.
	_, _ = r.Reconcile(ctx, ctrl.Request{NamespacedName: types.NamespacedName{Namespace: "apps", Name: "owned"}})
	if calls != 0 {
		t.Fatalf("owned tunnel delete made CF calls while account unready: %d", calls)
	}
	acct.Status.Conditions = []metav1.Condition{
		{Type: v1alpha1.CloudflareAccountConditionAccepted, Status: metav1.ConditionTrue, Reason: "Accepted"},
		{Type: v1alpha1.CloudflareAccountConditionCredentialsValid, Status: metav1.ConditionTrue, Reason: "Verified"},
	}
	_ = kube.Status().Update(ctx, acct)
	if _, err := r.Reconcile(ctx, ctrl.Request{NamespacedName: types.NamespacedName{Namespace: "apps", Name: "owned"}}); err != nil {
		t.Fatalf("owned tunnel delete after recovery: %v", err)
	}
	if err := kube.Get(ctx, types.NamespacedName{Namespace: "apps", Name: "owned"}, &gone); !apierrors.IsNotFound(err) {
		t.Fatalf("expected owned tunnel removed after recovery, got err=%v", err)
	}
}
