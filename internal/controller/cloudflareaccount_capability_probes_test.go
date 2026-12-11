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
	"sync/atomic"
	"testing"
	"time"

	cloudflaresdk "github.com/cloudflare/cloudflare-go/v7"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"

	v1alpha1 "github.com/isac322/flareway/api/v1alpha1"
	flarecloudflare "github.com/isac322/flareway/internal/cloudflare"
)

const probeTestAccountID = "0123456789abcdef0123456789abcdef"

// countingAccountFactory wraps the stateful account fake and counts organization reads.
type countingAccountFactory struct {
	*fakeAccountCloudflareFactory
	orgCalls atomic.Int32
}

func (f *countingAccountFactory) AccountClient(token, accountID string) flarecloudflare.AccountAPI {
	return &countingAccountClient{AccountAPI: f.fakeAccountCloudflareFactory.AccountClient(token, accountID), parent: f}
}

type countingAccountClient struct {
	flarecloudflare.AccountAPI
	parent *countingAccountFactory
}

func (c *countingAccountClient) GetOrganization(ctx context.Context) (flarecloudflare.Organization, error) {
	c.parent.orgCalls.Add(1)
	return c.AccountAPI.GetOrganization(ctx)
}

type probeHarness struct {
	kube client.Client
	cf   *countingAccountFactory
	r    *CloudflareAccountReconciler
}

func newProbeAccount() *v1alpha1.CloudflareAccount {
	return &v1alpha1.CloudflareAccount{
		ObjectMeta: metav1.ObjectMeta{Name: "acct", Generation: 1},
		Spec: v1alpha1.CloudflareAccountSpec{
			AccountID:   probeTestAccountID,
			Credentials: v1alpha1.CloudflareAccountCredentials{APITokenSecretRef: v1alpha1.NamespacedSecretKeyReference{Name: "cf-token", Namespace: "apps", Key: "token"}},
		},
	}
}

func newProbeHarness(t *testing.T, account *v1alpha1.CloudflareAccount, extra ...client.Object) *probeHarness {
	t.Helper()
	objs := append([]client.Object{
		&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "apps"}},
		&corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: "cf-token", Namespace: "apps"}, Data: map[string][]byte{"token": []byte("tok")}},
		account,
	}, extra...)
	kube := fake.NewClientBuilder().WithScheme(tunnelFreshnessScheme(t)).
		WithStatusSubresource(&v1alpha1.CloudflareAccount{}, &v1alpha1.CloudflareTunnel{}).
		WithObjects(objs...).Build()
	cf := &countingAccountFactory{fakeAccountCloudflareFactory: newFakeAccountCloudflareFactory()}
	cf.zones = []flarecloudflare.Zone{{ID: "z1", Name: "example.com", AccountID: probeTestAccountID, AccountName: "Example"}}
	cf.organization = flarecloudflare.Organization{Name: "Example", AuthDomain: "team.cloudflareaccess.com"}
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	return &probeHarness{kube: kube, cf: cf, r: &CloudflareAccountReconciler{Client: kube, Scheme: kube.Scheme(), Cloudflare: cf, Now: func() time.Time { return now }}}
}

func (h *probeHarness) set(fn func(f *fakeAccountCloudflareFactory)) {
	h.cf.mu.Lock()
	defer h.cf.mu.Unlock()
	fn(h.cf.fakeAccountCloudflareFactory)
}

func (h *probeHarness) reconcile(t *testing.T) (*v1alpha1.CloudflareAccount, error) {
	t.Helper()
	_, err := h.r.Reconcile(context.Background(), ctrl.Request{NamespacedName: types.NamespacedName{Name: "acct"}})
	acct := new(v1alpha1.CloudflareAccount)
	if getErr := h.kube.Get(context.Background(), types.NamespacedName{Name: "acct"}, acct); getErr != nil {
		t.Fatal(getErr)
	}
	return acct, err
}

func (h *probeHarness) mustReconcile(t *testing.T) *v1alpha1.CloudflareAccount {
	t.Helper()
	acct, err := h.reconcile(t)
	if err != nil {
		t.Fatalf("reconcile: %v", err)
	}
	return acct
}

func expectCond(t *testing.T, acct *v1alpha1.CloudflareAccount, condType string, status metav1.ConditionStatus, reason string) {
	t.Helper()
	cond := meta.FindStatusCondition(acct.Status.Conditions, condType)
	if cond == nil || cond.Status != status || (reason != "" && cond.Reason != reason) {
		t.Fatalf("expected %s=%s/%s, got %+v", condType, status, reason, cond)
	}
}

func cfHTTPError(code int) error { return &cloudflaresdk.Error{StatusCode: code} }

// QA-03 / Issue #294: a Gateway-only token without Zero Trust organization read must be accepted.
func TestCloudflareAccountGatewayOnlyTokenAcceptsWithoutOrgRead(t *testing.T) {
	t.Run("org read forbidden", func(t *testing.T) {
		h := newProbeHarness(t, newProbeAccount())
		h.set(func(f *fakeAccountCloudflareFactory) { f.orgErr = cfHTTPError(http.StatusForbidden) })
		acct := h.mustReconcile(t)
		expectCond(t, acct, v1alpha1.CloudflareAccountConditionCredentialsValid, metav1.ConditionTrue, "Verified")
		expectCond(t, acct, v1alpha1.CloudflareAccountConditionAccepted, metav1.ConditionTrue, "Accepted")
		expectCond(t, acct, v1alpha1.CloudflareAccountConditionReady, metav1.ConditionTrue, "Ready")
		expectCond(t, acct, v1alpha1.CloudflareAccountConditionZonesObserved, metav1.ConditionTrue, "Listed")
		expectCond(t, acct, v1alpha1.CloudflareAccountConditionOrganizationObserved, metav1.ConditionFalse, "PermissionDenied")
		if len(acct.Status.Verified.Zones) != 1 || acct.Status.Verified.Zones[0].ID != "z1" {
			t.Fatalf("expected zones populated, got %+v", acct.Status.Verified.Zones)
		}
		if acct.Status.Verified.AuthDomain != "" || acct.Status.Verified.TeamName != "" {
			t.Fatalf("expected empty organization identity, got %+v", acct.Status.Verified)
		}
	})
	t.Run("healthy control", func(t *testing.T) {
		h := newProbeHarness(t, newProbeAccount())
		acct := h.mustReconcile(t)
		expectCond(t, acct, v1alpha1.CloudflareAccountConditionAccepted, metav1.ConditionTrue, "Accepted")
		expectCond(t, acct, v1alpha1.CloudflareAccountConditionReady, metav1.ConditionTrue, "Ready")
		expectCond(t, acct, v1alpha1.CloudflareAccountConditionZonesObserved, metav1.ConditionTrue, "Listed")
		expectCond(t, acct, v1alpha1.CloudflareAccountConditionOrganizationObserved, metav1.ConditionTrue, "Observed")
		if acct.Status.Verified.AuthDomain != "team.cloudflareaccess.com" || acct.Status.Verified.TeamName != "team" || len(acct.Status.Verified.Zones) != 1 {
			t.Fatalf("expected full verified status, got %+v", acct.Status.Verified)
		}
	})
}

// QA-04, QA-05, QA-08, QA-09: definitive probe failures retain same-account facts
// while a successful-but-contradicting answer replaces them.
func TestCloudflareAccountProbeDefinitiveErrorsRetainOrClearByAccountID(t *testing.T) {
	for _, tc := range []struct {
		code   int
		reason string
	}{{http.StatusForbidden, "PermissionDenied"}, {http.StatusNotFound, "NotFound"}} {
		t.Run("zones "+tc.reason, func(t *testing.T) {
			h := newProbeHarness(t, newProbeAccount())
			h.mustReconcile(t)
			h.set(func(f *fakeAccountCloudflareFactory) { f.zonesErr = cfHTTPError(tc.code) })
			acct := h.mustReconcile(t)
			expectCond(t, acct, v1alpha1.CloudflareAccountConditionAccepted, metav1.ConditionTrue, "Accepted")
			expectCond(t, acct, v1alpha1.CloudflareAccountConditionZonesObserved, metav1.ConditionFalse, tc.reason)
			if len(acct.Status.Verified.Zones) != 1 || acct.Status.Verified.AccountID != probeTestAccountID {
				t.Fatalf("expected prior zones retained for same account, got %+v", acct.Status.Verified)
			}
		})
		t.Run("organization "+tc.reason, func(t *testing.T) {
			h := newProbeHarness(t, newProbeAccount())
			h.mustReconcile(t)
			h.set(func(f *fakeAccountCloudflareFactory) { f.orgErr = cfHTTPError(tc.code) })
			acct := h.mustReconcile(t)
			expectCond(t, acct, v1alpha1.CloudflareAccountConditionAccepted, metav1.ConditionTrue, "Accepted")
			expectCond(t, acct, v1alpha1.CloudflareAccountConditionOrganizationObserved, metav1.ConditionFalse, tc.reason)
			if acct.Status.Verified.AuthDomain != "team.cloudflareaccess.com" || acct.Status.Verified.TeamName != "team" {
				t.Fatalf("expected last-known-good organization identity retained, got %+v", acct.Status.Verified)
			}
		})
	}
	t.Run("zones empty list clears", func(t *testing.T) {
		h := newProbeHarness(t, newProbeAccount())
		h.mustReconcile(t)
		h.set(func(f *fakeAccountCloudflareFactory) { f.zones = []flarecloudflare.Zone{} })
		acct := h.mustReconcile(t)
		expectCond(t, acct, v1alpha1.CloudflareAccountConditionZonesObserved, metav1.ConditionTrue, "Listed")
		if len(acct.Status.Verified.Zones) != 0 {
			t.Fatalf("expected zones cleared by authoritative empty list, got %+v", acct.Status.Verified.Zones)
		}
	})
	t.Run("organization invalid auth domain clears identity", func(t *testing.T) {
		h := newProbeHarness(t, newProbeAccount())
		h.mustReconcile(t)
		h.set(func(f *fakeAccountCloudflareFactory) {
			f.organization = flarecloudflare.Organization{Name: "Example", AuthDomain: ""}
		})
		acct := h.mustReconcile(t)
		expectCond(t, acct, v1alpha1.CloudflareAccountConditionAccepted, metav1.ConditionTrue, "Accepted")
		expectCond(t, acct, v1alpha1.CloudflareAccountConditionOrganizationObserved, metav1.ConditionFalse, "InvalidOrganization")
		if acct.Status.Verified.AuthDomain != "" || acct.Status.Verified.TeamName != "" {
			t.Fatalf("expected organization identity cleared, got %+v", acct.Status.Verified)
		}
		if acct.Status.Verified.AccountID != probeTestAccountID || len(acct.Status.Verified.Zones) != 1 {
			t.Fatalf("expected accountId and zones kept, got %+v", acct.Status.Verified)
		}
	})
}

// QA-06, QA-07: transient probe errors never downgrade a prior observation and are returned for retry.
func TestCloudflareAccountProbeTransientAndMixedErrors(t *testing.T) {
	t.Run("zones transient preserves observation", func(t *testing.T) {
		h := newProbeHarness(t, newProbeAccount())
		h.mustReconcile(t)
		h.set(func(f *fakeAccountCloudflareFactory) { f.zonesErr = cfHTTPError(http.StatusServiceUnavailable) })
		acct, err := h.reconcile(t)
		if err == nil {
			t.Fatal("expected transient zone error to be returned")
		}
		expectCond(t, acct, v1alpha1.CloudflareAccountConditionZonesObserved, metav1.ConditionTrue, "Listed")
		expectCond(t, acct, v1alpha1.CloudflareAccountConditionAccepted, metav1.ConditionTrue, "Accepted")
		if len(acct.Status.Verified.Zones) != 1 {
			t.Fatalf("expected zones preserved on transient error, got %+v", acct.Status.Verified.Zones)
		}
	})
	t.Run("mixed transient and definitive", func(t *testing.T) {
		h := newProbeHarness(t, newProbeAccount())
		h.set(func(f *fakeAccountCloudflareFactory) {
			f.zonesErr = cfHTTPError(http.StatusServiceUnavailable)
			f.orgErr = cfHTTPError(http.StatusForbidden)
		})
		acct, err := h.reconcile(t)
		if code, ok := flarecloudflare.StatusCode(err); !ok || code != http.StatusServiceUnavailable {
			t.Fatalf("expected 503 error returned, got %v", err)
		}
		expectCond(t, acct, v1alpha1.CloudflareAccountConditionAccepted, metav1.ConditionTrue, "Accepted")
		expectCond(t, acct, v1alpha1.CloudflareAccountConditionZonesObserved, metav1.ConditionUnknown, "TransientError")
	})
}

// Re-enabling Access must replace a ControllersDisabled placeholder with a
// transient-error observation instead of preserving the placeholder.
func TestCloudflareAccountReenabledOrganizationTransientReplacesControllersDisabled(t *testing.T) {
	h := newProbeHarness(t, newProbeAccount())
	h.r.SkipOrganizationObservation = true
	acct := h.mustReconcile(t)
	expectCond(t, acct, v1alpha1.CloudflareAccountConditionOrganizationObserved, metav1.ConditionUnknown, "ControllersDisabled")

	h.r.SkipOrganizationObservation = false
	h.set(func(f *fakeAccountCloudflareFactory) { f.orgErr = cfHTTPError(http.StatusServiceUnavailable) })
	acct, err := h.reconcile(t)
	if code, ok := flarecloudflare.StatusCode(err); !ok || code != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 error returned, got %v", err)
	}
	expectCond(t, acct, v1alpha1.CloudflareAccountConditionOrganizationObserved, metav1.ConditionUnknown, "TransientError")
}

// QA-10: organization reads are skipped entirely when no controller consumes them.
func TestCloudflareAccountSkipOrganizationObservationWhenControllersDisabled(t *testing.T) {
	h := newProbeHarness(t, newProbeAccount())
	h.r.SkipOrganizationObservation = true
	acct := h.mustReconcile(t)
	if calls := h.cf.orgCalls.Load(); calls != 0 {
		t.Fatalf("expected no GetOrganization requests, got %d", calls)
	}
	expectCond(t, acct, v1alpha1.CloudflareAccountConditionOrganizationObserved, metav1.ConditionUnknown, "ControllersDisabled")
	expectCond(t, acct, v1alpha1.CloudflareAccountConditionAccepted, metav1.ConditionTrue, "Accepted")
	expectCond(t, acct, v1alpha1.CloudflareAccountConditionZonesObserved, metav1.ConditionTrue, "Listed")
	if len(acct.Status.Verified.Zones) != 1 {
		t.Fatalf("expected zones listed, got %+v", acct.Status.Verified.Zones)
	}
}

// QA-12: delete-time verification with an org 403 keeps the account accepted and blocked on dependents.
func TestCloudflareAccountDeleteVerificationPreservesCleanupBlockedOnOrg403(t *testing.T) {
	account := newProbeAccount()
	account.UID = "acct-uid"
	now := metav1.NewTime(time.Date(2026, 6, 1, 11, 0, 0, 0, time.UTC))
	account.DeletionTimestamp = &now
	account.Finalizers = []string{v1alpha1.CloudflareAccountFinalizer}
	tunnel := &v1alpha1.CloudflareTunnel{
		ObjectMeta: metav1.ObjectMeta{Name: "edge", Namespace: "apps"},
		Spec:       v1alpha1.CloudflareTunnelSpec{AccountRef: corev1.LocalObjectReference{Name: "acct"}},
	}
	h := newProbeHarness(t, account, tunnel)
	h.set(func(f *fakeAccountCloudflareFactory) { f.orgErr = cfHTTPError(http.StatusForbidden) })
	acct := h.mustReconcile(t)
	expectCond(t, acct, v1alpha1.CloudflareAccountConditionAccepted, metav1.ConditionTrue, "Accepted")
	expectCond(t, acct, v1alpha1.CloudflareAccountConditionCleanupBlocked, metav1.ConditionTrue, "Referenced")
	expectCond(t, acct, v1alpha1.CloudflareAccountConditionOrganizationObserved, metav1.ConditionFalse, "PermissionDenied")
	if !controllerutil.ContainsFinalizer(acct, v1alpha1.CloudflareAccountFinalizer) {
		t.Fatal("expected finalizer retained while a dependent exists")
	}
}

// QA-02: invalid grant selectors gate Ready but not Accepted or capability probes.
func TestCloudflareAccountInvalidGrantStillPublishesProbes(t *testing.T) {
	account := newProbeAccount()
	account.Spec.Grants = []v1alpha1.CloudflareAccountGrant{{
		NamespaceSelector: metav1.LabelSelector{MatchExpressions: []metav1.LabelSelectorRequirement{{Key: "team", Operator: metav1.LabelSelectorOpIn}}},
	}}
	h := newProbeHarness(t, account)
	acct := h.mustReconcile(t)
	expectCond(t, acct, v1alpha1.CloudflareAccountConditionAccepted, metav1.ConditionTrue, "Accepted")
	expectCond(t, acct, v1alpha1.CloudflareAccountConditionGrantsValid, metav1.ConditionFalse, "InvalidGrants")
	expectCond(t, acct, v1alpha1.CloudflareAccountConditionReady, metav1.ConditionFalse, "InvalidGrants")
	expectCond(t, acct, v1alpha1.CloudflareAccountConditionZonesObserved, metav1.ConditionTrue, "Listed")
	expectCond(t, acct, v1alpha1.CloudflareAccountConditionOrganizationObserved, metav1.ConditionTrue, "Observed")
}
