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
	"fmt"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	fakeclient "sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"

	v1alpha1 "github.com/isac322/flareway/api/v1alpha1"
	"github.com/isac322/flareway/internal/authz"
	flarecloudflare "github.com/isac322/flareway/internal/cloudflare"
)

func TestAccessCustomPageReferenceHonoursPerKindGrantGate(t *testing.T) {
	ctx := context.Background()
	scheme := runtime.NewScheme()
	if err := corev1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	if err := v1alpha1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}

	newAccount := func(customPages, policies v1alpha1.GrantPermission) *v1alpha1.CloudflareAccount {
		return &v1alpha1.CloudflareAccount{
			ObjectMeta: metav1.ObjectMeta{Name: "account"},
			Spec: v1alpha1.CloudflareAccountSpec{
				AccountID: "0123456789abcdef0123456789abcdef",
				Grants: []v1alpha1.CloudflareAccountGrant{{
					NamespaceSelector:    metav1.LabelSelector{MatchLabels: map[string]string{"tenant": "true"}},
					PlatformObjects:      v1alpha1.GrantPermissionAllowed,
					AccessPolicyRefs:     policies,
					AccessCustomPageRefs: customPages,
				}},
			},
		}
	}
	page := &v1alpha1.AccessCustomPage{
		ObjectMeta: metav1.ObjectMeta{Namespace: "pages", Name: "managed-page"},
		Spec: v1alpha1.AccessCustomPageSpec{
			AccountRef: corev1.LocalObjectReference{Name: "account"},
			Name:       "managed-page",
			HTML:       "<html></html>",
		},
		Status: v1alpha1.AccessCustomPageStatus{
			CustomPageID: "remote-custom-page",
			Conditions: []metav1.Condition{
				{Type: "Accepted", Status: metav1.ConditionTrue, Reason: "Accepted", LastTransitionTime: metav1.Now()},
			},
		},
	}
	organization := &v1alpha1.ZeroTrustOrganization{
		ObjectMeta: metav1.ObjectMeta{Namespace: "tenant", Name: "default"},
		Spec:       v1alpha1.ZeroTrustOrganizationSpec{AccountRef: corev1.LocalObjectReference{Name: "account"}},
	}

	for _, tc := range []struct {
		name        string
		customPages v1alpha1.GrantPermission
		policies    v1alpha1.GrantPermission
		wantID      string
		wantReason  string
	}{
		{name: "denied custom page grant blocks the reference", customPages: v1alpha1.GrantPermissionDenied, policies: v1alpha1.GrantPermissionAllowed, wantReason: authz.ReasonRefNotPermitted},
		{name: "allowed custom page grant resolves despite denied policy grant", customPages: v1alpha1.GrantPermissionAllowed, policies: v1alpha1.GrantPermissionDenied, wantID: "remote-custom-page"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			account := newAccount(tc.customPages, tc.policies)
			kube := fakeclient.NewClientBuilder().WithScheme(scheme).WithObjects(
				&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "tenant", Labels: map[string]string{"tenant": "true"}}},
				&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "pages", Labels: map[string]string{"tenant": "true"}}},
				account, page, organization,
			).Build()

			reconciler := &ZeroTrustOrganizationReconciler{Client: kube, Scheme: scheme}
			resolved, err := reconciler.resolveOrganizationCustomPageID(ctx, organization, account, nil,
				v1alpha1.AccessObjectReference{Name: page.Name, Namespace: page.Namespace})
			if tc.wantReason != "" {
				if err == nil {
					t.Fatalf("cross-namespace AccessCustomPage reference resolved to %q although the grant denies it", resolved)
				}
				if reason := privateErrorReason(err); reason != tc.wantReason {
					t.Fatalf("denial reason = %q, want %q (error: %v)", reason, tc.wantReason, err)
				}
				return
			}
			if err != nil {
				t.Fatalf("cross-namespace AccessCustomPage reference was denied although the grant allows accessCustomPageRefs: %v", err)
			}
			if resolved != tc.wantID {
				t.Fatalf("resolved custom page ID = %q, want %q", resolved, tc.wantID)
			}
		})
	}

	policyDenied := newAccount(v1alpha1.GrantPermissionAllowed, v1alpha1.GrantPermissionDenied)
	policyKube := fakeclient.NewClientBuilder().WithScheme(scheme).WithObjects(
		&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "tenant", Labels: map[string]string{"tenant": "true"}}},
		policyDenied,
	).Build()
	if err := authorizeAccessReference(ctx, policyKube, "tenant", "other", policyDenied, "AccessPolicy"); err == nil {
		t.Fatal("cross-namespace AccessPolicy reference unexpectedly bypassed the policy grant gate")
	} else if reason := privateErrorReason(err); reason != authz.ReasonRefNotPermitted {
		t.Fatalf("AccessPolicy denial reason = %q, want %q (error: %v)", reason, authz.ReasonRefNotPermitted, err)
	}
}

// denialRecordingAccessAPI is never reached on the denial path; the stub makes
// a hypothetical authorization bypass observable as a remote create.
type denialRecordingAccessAPI struct {
	flarecloudflare.AccessAPI
	creates int
}

func (f *denialRecordingAccessAPI) CreateServiceToken(_ context.Context, _ flarecloudflare.AccessScope, input flarecloudflare.ServiceTokenInput) (flarecloudflare.ServiceTokenSecret, error) {
	f.creates++
	return flarecloudflare.ServiceTokenSecret{
		ServiceToken: flarecloudflare.ServiceToken{ID: fmt.Sprintf("remote-token-%d", f.creates), Name: input.Name},
	}, nil
}

func TestServiceTokenGrantDenialReportsRefNotPermitted(t *testing.T) {
	ctx := context.Background()
	clock := time.Date(2026, time.January, 2, 3, 4, 5, 0, time.UTC)
	scheme := runtime.NewScheme()
	if err := corev1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	if err := v1alpha1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	account := &v1alpha1.CloudflareAccount{
		ObjectMeta: metav1.ObjectMeta{Name: "account"},
		Spec: v1alpha1.CloudflareAccountSpec{
			AccountID: "0123456789abcdef0123456789abcdef",
			Credentials: v1alpha1.CloudflareAccountCredentials{
				APITokenSecretRef: v1alpha1.NamespacedSecretKeyReference{Namespace: "tenant", Name: "api-token", Key: "token"},
			},
			Grants: []v1alpha1.CloudflareAccountGrant{{
				NamespaceSelector: metav1.LabelSelector{MatchLabels: map[string]string{"tenant": "true"}},
				PlatformObjects:   v1alpha1.GrantPermissionAllowed,
				AccessPolicyRefs:  v1alpha1.GrantPermissionAllowed,
			}},
		},
		Status: v1alpha1.CloudflareAccountStatus{
			Conditions: []metav1.Condition{
				{Type: v1alpha1.CloudflareAccountConditionAccepted, Status: metav1.ConditionTrue, Reason: "Accepted", LastTransitionTime: metav1.NewTime(clock)},
				{Type: v1alpha1.CloudflareAccountConditionCredentialsValid, Status: metav1.ConditionTrue, Reason: "Valid", LastTransitionTime: metav1.NewTime(clock)},
			},
		},
	}
	token := &v1alpha1.ServiceToken{
		ObjectMeta: metav1.ObjectMeta{
			Namespace:  "tenant",
			Name:       "token",
			Finalizers: []string{v1alpha1.ServiceTokenFinalizer},
		},
		Spec: v1alpha1.ServiceTokenSpec{
			AccountRef:       corev1.LocalObjectReference{Name: account.Name},
			Name:             "token",
			Enabled:          true,
			Duration:         "8760h",
			SecretRef:        corev1.LocalObjectReference{Name: "token-credentials"},
			Rotation:         v1alpha1.ServiceTokenRotationSpec{Mode: v1alpha1.ServiceTokenRotationManual, GraceDuration: "1h"},
			ManagementPolicy: v1alpha1.ManagementPolicyManaged,
			DeletionPolicy:   v1alpha1.DeletionPolicyDelete,
		},
	}
	// The "tenant" namespace carries no labels, so no grant matches it.
	kube := fakeclient.NewClientBuilder().WithScheme(scheme).
		WithStatusSubresource(&v1alpha1.ServiceToken{}).
		WithObjects(
			&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "tenant"}},
			&corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: "tenant", Name: "api-token"}, Data: map[string][]byte{"token": []byte("value")}},
			account, token,
		).Build()

	api := &denialRecordingAccessAPI{}
	reconciler := &ServiceTokenReconciler{
		Client:              kube,
		Scheme:              scheme,
		NewCloudflareClient: func(string, string) (flarecloudflare.AccessAPI, error) { return api, nil },
		Now:                 func() time.Time { return clock },
	}
	if res, err := reconciler.Reconcile(ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(token)}); err != nil || res.RequeueAfter != 0 {
		t.Fatalf("reconcile result = %+v, err = %v; want Result{} nil on terminal RefNotPermitted", res, err)
	}
	if api.creates != 0 {
		t.Fatalf("a remote service token was issued despite the grant denial: creates=%d", api.creates)
	}

	var denied v1alpha1.ServiceToken
	if err := kube.Get(ctx, client.ObjectKeyFromObject(token), &denied); err != nil {
		t.Fatal(err)
	}
	accepted := meta.FindStatusCondition(denied.Status.Conditions, "Accepted")
	if accepted == nil {
		t.Fatal("no Accepted condition was written for an authorization denial")
	}
	if accepted.Status != metav1.ConditionFalse {
		t.Fatalf("authorization denial condition status = %q, want False", accepted.Status)
	}
	if accepted.Reason != authz.ReasonRefNotPermitted {
		t.Errorf("authorization denial condition reason = %q, want %q (message was %q)", accepted.Reason, authz.ReasonRefNotPermitted, accepted.Message)
	}
}

func TestServiceTokenMissingAccountReportsPending(t *testing.T) {
	ctx := context.Background()
	clock := time.Date(2026, time.January, 2, 3, 4, 5, 0, time.UTC)
	scheme := runtime.NewScheme()
	if err := corev1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	if err := v1alpha1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	token := &v1alpha1.ServiceToken{
		ObjectMeta: metav1.ObjectMeta{
			Namespace:  "tenant",
			Name:       "token",
			Finalizers: []string{v1alpha1.ServiceTokenFinalizer},
		},
		Spec: v1alpha1.ServiceTokenSpec{
			AccountRef:       corev1.LocalObjectReference{Name: "absent-account"},
			Name:             "token",
			Enabled:          true,
			Duration:         "8760h",
			SecretRef:        corev1.LocalObjectReference{Name: "token-credentials"},
			Rotation:         v1alpha1.ServiceTokenRotationSpec{Mode: v1alpha1.ServiceTokenRotationManual, GraceDuration: "1h"},
			ManagementPolicy: v1alpha1.ManagementPolicyManaged,
			DeletionPolicy:   v1alpha1.DeletionPolicyDelete,
		},
	}
	kube := fakeclient.NewClientBuilder().WithScheme(scheme).
		WithStatusSubresource(&v1alpha1.ServiceToken{}).
		WithObjects(
			&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "tenant"}},
			token,
		).Build()

	reconciler := &ServiceTokenReconciler{
		Client:              kube,
		Scheme:              scheme,
		NewCloudflareClient: func(string, string) (flarecloudflare.AccessAPI, error) { return &denialRecordingAccessAPI{}, nil },
		Now:                 func() time.Time { return clock },
	}
	if res, err := reconciler.Reconcile(ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(token)}); err != nil || res.RequeueAfter != 0 {
		t.Fatalf("reconcile result = %+v, err = %v; want Result{} nil on watch-wait missing CloudflareAccount", res, err)
	}

	var pending v1alpha1.ServiceToken
	if err := kube.Get(ctx, client.ObjectKeyFromObject(token), &pending); err != nil {
		t.Fatal(err)
	}
	accepted := meta.FindStatusCondition(pending.Status.Conditions, "Accepted")
	if accepted == nil {
		t.Fatal("no Accepted condition was written for a missing CloudflareAccount")
	}
	if accepted.Reason != "Pending" {
		t.Errorf("missing-account condition reason = %q, want %q: infrastructure failures must stay Pending, not be reclassified as authorization denials", accepted.Reason, "Pending")
	}
}

type secretReadCountingClient struct {
	client.Client
	secretReads int
}

func (c *secretReadCountingClient) Get(ctx context.Context, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
	if _, ok := obj.(*corev1.Secret); ok && key.Name == "api-token" {
		c.secretReads++
	}
	return c.Client.Get(ctx, key, obj, opts...)
}

func TestRecordedZoneCleanupAuthorizationPrecedence(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	clock := time.Date(2026, time.January, 2, 3, 4, 5, 0, time.UTC)
	scheme := runtime.NewScheme()
	if err := corev1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	if err := v1alpha1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}

	buildObjects := func(grants []v1alpha1.CloudflareAccountGrant, verifiedZones []v1alpha1.CloudflareVerifiedZone, credValid metav1.ConditionStatus) []client.Object {
		account := &v1alpha1.CloudflareAccount{
			ObjectMeta: metav1.ObjectMeta{Name: "account", Generation: 1},
			Spec: v1alpha1.CloudflareAccountSpec{
				AccountID: "0123456789abcdef0123456789abcdef",
				Credentials: v1alpha1.CloudflareAccountCredentials{
					APITokenSecretRef: v1alpha1.NamespacedSecretKeyReference{Namespace: "tenant", Name: "api-token", Key: "token"},
				},
				Grants: grants,
			},
			Status: v1alpha1.CloudflareAccountStatus{
				Verified: v1alpha1.CloudflareAccountVerifiedStatus{
					AccountID: "0123456789abcdef0123456789abcdef",
					Zones:     verifiedZones,
				},
				Conditions: []metav1.Condition{
					{Type: v1alpha1.CloudflareAccountConditionAccepted, Status: metav1.ConditionTrue, Reason: "Accepted", ObservedGeneration: 1, LastTransitionTime: metav1.NewTime(clock)},
					{Type: v1alpha1.CloudflareAccountConditionCredentialsValid, Status: credValid, Reason: "Valid", ObservedGeneration: 1, LastTransitionTime: metav1.NewTime(clock)},
				},
			},
		}
		tok := &v1alpha1.ServiceToken{
			ObjectMeta: metav1.ObjectMeta{
				Namespace:  "tenant",
				Name:       "tok",
				UID:        types.UID("tok-uid"),
				Generation: 2,
				Finalizers: []string{v1alpha1.ServiceTokenFinalizer},
			},
			Spec: v1alpha1.ServiceTokenSpec{
				AccountRef:       corev1.LocalObjectReference{Name: "account"},
				Zone:             "b.example.com",
				Name:             "tok",
				Enabled:          true,
				Duration:         "8760h",
				SecretRef:        corev1.LocalObjectReference{Name: "tok-cred"},
				ManagementPolicy: v1alpha1.ManagementPolicyManaged,
				DeletionPolicy:   v1alpha1.DeletionPolicyDelete,
			},
			Status: v1alpha1.ServiceTokenStatus{
				TokenID:           "tok-1",
				ZoneID:            "zone-a",
				OwnershipVerified: true,
			},
		}
		app := &v1alpha1.AccessStandaloneApplication{
			ObjectMeta: metav1.ObjectMeta{
				Namespace:  "tenant",
				Name:       "bm",
				UID:        types.UID("bm-uid"),
				Generation: 2,
				Finalizers: []string{v1alpha1.AccessStandaloneApplicationFinalizer},
			},
			Spec: v1alpha1.AccessStandaloneApplicationSpec{
				AccountRef:       corev1.LocalObjectReference{Name: "account"},
				Zone:             "b.example.com",
				Type:             v1alpha1.AccessStandaloneApplicationTypeBookmark,
				Application:      v1alpha1.AccessApplicationSettings{Name: "bm"},
				Bookmark:         &v1alpha1.AccessBookmarkApplicationSpec{URL: "https://bm.example.com"},
				ManagementPolicy: v1alpha1.ManagementPolicyManaged,
				DeletionPolicy:   v1alpha1.DeletionPolicyDelete,
			},
			Status: v1alpha1.AccessStandaloneApplicationStatus{
				ApplicationID:     "app-1",
				ZoneID:            "zone-a",
				OwnershipVerified: true,
			},
		}
		return []client.Object{
			&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "tenant", Labels: map[string]string{"tenant": "true"}}},
			&corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: "tenant", Name: "api-token"}, Data: map[string][]byte{"token": []byte("tok")}},
			account, tok, app,
		}
	}

	verifiedAB := []v1alpha1.CloudflareVerifiedZone{
		{ID: "zone-a", Name: "a.example.com"},
		{ID: "zone-b", Name: "b.example.com"},
	}

	// 1. Revoked recorded-zone grant (while new spec.zone b.example.com IS granted) denies both kinds with 0 Secret reads & 0 client calls.
	//    Also covers split grants across two entries (grant 0: PlatformObjects+zone-b, grant 1: zone-a only) and unready account precedence.
	for _, tc := range []struct {
		name      string
		grants    []v1alpha1.CloudflareAccountGrant
		verified  []v1alpha1.CloudflareVerifiedZone
		credValid metav1.ConditionStatus
		wantCode  string // ServiceToken CleanupBlocked reason
	}{
		{
			name: "recorded_zone_revoked_while_new_zone_granted",
			grants: []v1alpha1.CloudflareAccountGrant{{
				NamespaceSelector: metav1.LabelSelector{MatchLabels: map[string]string{"tenant": "true"}},
				PlatformObjects:   v1alpha1.GrantPermissionAllowed,
				Zones:             []string{"b.example.com"},
			}},
			verified:  verifiedAB,
			credValid: metav1.ConditionTrue,
			wantCode:  authz.ReasonUnsupportedValue,
		},
		{
			name: "split_grants_must_deny",
			grants: []v1alpha1.CloudflareAccountGrant{
				{
					NamespaceSelector: metav1.LabelSelector{MatchLabels: map[string]string{"tenant": "true"}},
					PlatformObjects:   v1alpha1.GrantPermissionAllowed,
					Zones:             []string{"b.example.com"},
				},
				{
					NamespaceSelector: metav1.LabelSelector{MatchLabels: map[string]string{"tenant": "true"}},
					PlatformObjects:   v1alpha1.GrantPermissionDenied,
					Zones:             []string{"a.example.com"},
				},
			},
			verified:  verifiedAB,
			credValid: metav1.ConditionTrue,
			wantCode:  authz.ReasonRefNotPermitted,
		},
		{
			name: "grant_denial_beats_unready_account_when_verified_zones_absent",
			grants: []v1alpha1.CloudflareAccountGrant{{
				NamespaceSelector: metav1.LabelSelector{MatchLabels: map[string]string{"tenant": "true"}},
				PlatformObjects:   v1alpha1.GrantPermissionDenied,
				Zones:             []string{"*"},
			}},
			verified:  nil,
			credValid: metav1.ConditionFalse,
			wantCode:  authz.ReasonRefNotPermitted,
		},
		{
			name: "unready_account_with_cleared_zones_reports_account_unavailable_not_invalid",
			grants: []v1alpha1.CloudflareAccountGrant{{
				NamespaceSelector: metav1.LabelSelector{MatchLabels: map[string]string{"tenant": "true"}},
				PlatformObjects:   v1alpha1.GrantPermissionAllowed,
				Zones:             []string{"*"},
			}},
			verified:  nil,
			credValid: metav1.ConditionFalse,
			wantCode:  "AccountUnavailable",
		},
		{
			name: "ready_account_missing_recorded_zone_fails_closed_invalid",
			grants: []v1alpha1.CloudflareAccountGrant{{
				NamespaceSelector: metav1.LabelSelector{MatchLabels: map[string]string{"tenant": "true"}},
				PlatformObjects:   v1alpha1.GrantPermissionAllowed,
				Zones:             []string{"*"},
			}},
			verified:  []v1alpha1.CloudflareVerifiedZone{{ID: "zone-b", Name: "b.example.com"}},
			credValid: metav1.ConditionTrue,
			wantCode:  "Invalid",
		},
		{
			name: "ready_account_empty_zone_name_fails_closed_invalid",
			grants: []v1alpha1.CloudflareAccountGrant{{
				NamespaceSelector: metav1.LabelSelector{MatchLabels: map[string]string{"tenant": "true"}},
				PlatformObjects:   v1alpha1.GrantPermissionAllowed,
				Zones:             []string{"a.example.com"},
			}},
			verified:  []v1alpha1.CloudflareVerifiedZone{{ID: "zone-a", Name: ""}},
			credValid: metav1.ConditionTrue,
			wantCode:  "Invalid",
		},
		{
			name: "ready_account_conflicting_duplicate_zone_id_fails_closed_invalid",
			grants: []v1alpha1.CloudflareAccountGrant{{
				NamespaceSelector: metav1.LabelSelector{MatchLabels: map[string]string{"tenant": "true"}},
				PlatformObjects:   v1alpha1.GrantPermissionAllowed,
				Zones:             []string{"a.example.com"},
			}},
			verified: []v1alpha1.CloudflareVerifiedZone{
				{ID: "zone-a", Name: "a.example.com"},
				{ID: "zone-a", Name: "other.example.com"},
			},
			credValid: metav1.ConditionTrue,
			wantCode:  "Invalid",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			baseKube := fakeclient.NewClientBuilder().WithScheme(scheme).
				WithStatusSubresource(&v1alpha1.ServiceToken{}, &v1alpha1.AccessStandaloneApplication{}).
				WithObjects(buildObjects(tc.grants, tc.verified, tc.credValid)...).Build()
			kube := &secretReadCountingClient{Client: baseKube}

			var tok v1alpha1.ServiceToken
			if err := kube.Get(ctx, types.NamespacedName{Namespace: "tenant", Name: "tok"}, &tok); err != nil {
				t.Fatal(err)
			}
			if err := kube.Delete(ctx, &tok); err != nil {
				t.Fatal(err)
			}
			var app v1alpha1.AccessStandaloneApplication
			if err := kube.Get(ctx, types.NamespacedName{Namespace: "tenant", Name: "bm"}, &app); err != nil {
				t.Fatal(err)
			}
			if err := kube.Delete(ctx, &app); err != nil {
				t.Fatal(err)
			}

			clientCalls := 0
			stAPI := &serviceTokenFakeAPI{now: func() time.Time { return clock }, tokens: map[string]flarecloudflare.ServiceToken{
				"zone:zone-a/tok-1": {ID: "tok-1", Name: "tok"},
			}}
			stReconciler := &ServiceTokenReconciler{
				Client: kube, APIReader: kube, Scheme: scheme,
				NewCloudflareClient: func(string, string) (flarecloudflare.AccessAPI, error) {
					clientCalls++
					return stAPI, nil
				},
				Now: func() time.Time { return clock },
			}
			if res, err := stReconciler.Reconcile(ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(&tok)}); err != nil || res.RequeueAfter != 0 {
				t.Fatalf("expected non-backoff fail-closed ServiceToken delete, got res=%+v err=%v", res, err)
			}

			saAPI := &zonedStandaloneCloudflare{}
			saAPI.ensureZone("zone-a")["app-1"] = flarecloudflare.AccessApplication{ID: "app-1", Name: "bm"}
			saReconciler := &AccessStandaloneApplicationReconciler{
				Client: kube, Scheme: scheme,
				NewCloudflareClient: func(string, string) (flarecloudflare.AccessAPI, error) {
					clientCalls++
					return saAPI, nil
				},
				Now: func() time.Time { return clock },
			}
			if res, err := saReconciler.Reconcile(ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(&app)}); err != nil || res.RequeueAfter != 0 {
				t.Fatalf("expected non-backoff fail-closed AccessStandaloneApplication delete, got res=%+v err=%v", res, err)
			}

			if kube.secretReads != 0 {
				t.Fatalf("expected 0 API-token Secret reads, got %d", kube.secretReads)
			}
			if clientCalls != 0 {
				t.Fatalf("expected 0 NewCloudflareClient calls, got %d", clientCalls)
			}
			if _, ok := stAPI.tokens["zone:zone-a/tok-1"]; !ok {
				t.Fatal("remote ServiceToken in zone-a was unexpectedly mutated")
			}
			if _, ok := saAPI.zones["zone-a"]["app-1"]; !ok {
				t.Fatal("remote AccessStandaloneApplication in zone-a was unexpectedly mutated")
			}

			var retainedTok v1alpha1.ServiceToken
			if err := kube.Get(ctx, client.ObjectKeyFromObject(&tok), &retainedTok); err != nil || !controllerutil.ContainsFinalizer(&retainedTok, v1alpha1.ServiceTokenFinalizer) {
				t.Fatalf("expected ServiceToken finalizer retained, err=%v", err)
			}
			blocked := meta.FindStatusCondition(retainedTok.Status.Conditions, "CleanupBlocked")
			if blocked == nil || blocked.Status != metav1.ConditionTrue || blocked.Reason != tc.wantCode {
				t.Fatalf("ServiceToken CleanupBlocked = %#v, want True with reason %q", blocked, tc.wantCode)
			}
			var retainedApp v1alpha1.AccessStandaloneApplication
			if err := kube.Get(ctx, client.ObjectKeyFromObject(&app), &retainedApp); err != nil || !controllerutil.ContainsFinalizer(&retainedApp, v1alpha1.AccessStandaloneApplicationFinalizer) {
				t.Fatalf("expected AccessStandaloneApplication finalizer retained, err=%v", err)
			}
		})
	}

	// 2. Recorded zone (a.example.com) IS granted while edited spec.zone (b.example.com) is ungranted -> deletes cleanly in zone-a.
	t.Run("granted_recorded_zone_with_ungranted_spec_zone_deletes_recorded_zone", func(t *testing.T) {
		t.Parallel()
		grants := []v1alpha1.CloudflareAccountGrant{{
			NamespaceSelector: metav1.LabelSelector{MatchLabels: map[string]string{"tenant": "true"}},
			PlatformObjects:   v1alpha1.GrantPermissionAllowed,
			Zones:             []string{"a.example.com"},
		}}
		kube := fakeclient.NewClientBuilder().WithScheme(scheme).
			WithStatusSubresource(&v1alpha1.ServiceToken{}, &v1alpha1.AccessStandaloneApplication{}).
			WithObjects(buildObjects(grants, verifiedAB, metav1.ConditionTrue)...).Build()

		var tok v1alpha1.ServiceToken
		if err := kube.Get(ctx, types.NamespacedName{Namespace: "tenant", Name: "tok"}, &tok); err != nil {
			t.Fatal(err)
		}
		if err := kube.Delete(ctx, &tok); err != nil {
			t.Fatal(err)
		}
		var app v1alpha1.AccessStandaloneApplication
		if err := kube.Get(ctx, types.NamespacedName{Namespace: "tenant", Name: "bm"}, &app); err != nil {
			t.Fatal(err)
		}
		if err := kube.Delete(ctx, &app); err != nil {
			t.Fatal(err)
		}

		stAPI := &serviceTokenFakeAPI{now: func() time.Time { return clock }, tokens: map[string]flarecloudflare.ServiceToken{
			"zone:zone-a/tok-1": {ID: "tok-1", Name: "tok"},
		}}
		stReconciler := &ServiceTokenReconciler{
			Client: kube, APIReader: kube, Scheme: scheme,
			NewCloudflareClient: func(string, string) (flarecloudflare.AccessAPI, error) { return stAPI, nil },
			Now:                 func() time.Time { return clock },
		}
		if _, err := stReconciler.Reconcile(ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(&tok)}); err != nil {
			t.Fatalf("expected ServiceToken delete in granted recorded zone to succeed: %v", err)
		}
		if _, ok := stAPI.tokens["zone:zone-a/tok-1"]; ok {
			t.Fatal("ServiceToken in zone-a was not deleted")
		}
		if err := kube.Get(ctx, client.ObjectKeyFromObject(&tok), &v1alpha1.ServiceToken{}); !apierrors.IsNotFound(err) {
			t.Fatalf("expected ServiceToken CR deleted, got err=%v", err)
		}

		saAPI := &zonedStandaloneCloudflare{}
		saAPI.ensureZone("zone-a")["app-1"] = flarecloudflare.AccessApplication{ID: "app-1", Name: "bm"}
		saReconciler := &AccessStandaloneApplicationReconciler{
			Client: kube, Scheme: scheme,
			NewCloudflareClient: func(string, string) (flarecloudflare.AccessAPI, error) { return saAPI, nil },
			Now:                 func() time.Time { return clock },
		}
		if _, err := saReconciler.Reconcile(ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(&app)}); err != nil {
			t.Fatalf("expected AccessStandaloneApplication delete in granted recorded zone to succeed: %v", err)
		}
		if _, ok := saAPI.zones["zone-a"]["app-1"]; ok {
			t.Fatal("AccessStandaloneApplication in zone-a was not deleted")
		}
		if err := kube.Get(ctx, client.ObjectKeyFromObject(&app), &v1alpha1.AccessStandaloneApplication{}); !apierrors.IsNotFound(err) {
			t.Fatalf("expected AccessStandaloneApplication CR deleted, got err=%v", err)
		}
	})

	// 3. AccessStandaloneApplication with missing AccountRef keeps finalizer and makes 0 remote calls.
	t.Run("standalone_missing_account_ref_keeps_finalizer", func(t *testing.T) {
		t.Parallel()
		kube := fakeclient.NewClientBuilder().WithScheme(scheme).
			WithStatusSubresource(&v1alpha1.AccessStandaloneApplication{}).
			WithObjects(buildObjects(nil, nil, metav1.ConditionTrue)...).Build()
		var app v1alpha1.AccessStandaloneApplication
		if err := kube.Get(ctx, types.NamespacedName{Namespace: "tenant", Name: "bm"}, &app); err != nil {
			t.Fatal(err)
		}
		app.Spec.AccountRef.Name = ""
		if err := kube.Update(ctx, &app); err != nil {
			t.Fatal(err)
		}
		if err := kube.Delete(ctx, &app); err != nil {
			t.Fatal(err)
		}
		clientCalls := 0
		saReconciler := &AccessStandaloneApplicationReconciler{
			Client: kube, Scheme: scheme,
			NewCloudflareClient: func(string, string) (flarecloudflare.AccessAPI, error) {
				clientCalls++
				return &zonedStandaloneCloudflare{}, nil
			},
			Now: func() time.Time { return clock },
		}
		if res, err := saReconciler.Reconcile(ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(&app)}); err != nil || res.RequeueAfter != 0 || clientCalls != 0 {
			t.Fatalf("expected non-backoff fail-closed delete with 0 client calls, res=%+v err=%v clientCalls=%d", res, err, clientCalls)
		}
		var retained v1alpha1.AccessStandaloneApplication
		if err := kube.Get(ctx, client.ObjectKeyFromObject(&app), &retained); err != nil || !controllerutil.ContainsFinalizer(&retained, v1alpha1.AccessStandaloneApplicationFinalizer) {
			t.Fatalf("expected finalizer retained, err=%v", err)
		}
		if blocked := meta.FindStatusCondition(retained.Status.Conditions, "CleanupBlocked"); blocked == nil || blocked.Status != metav1.ConditionTrue || blocked.Reason != "InvalidAccountRef" {
			t.Fatalf("CleanupBlocked = %#v, want True/InvalidAccountRef", blocked)
		}
	})

	// 4. AccessGroup verifies that status.zoneId belongs to the selected account before reading credentials or creating a client,
	//    while remaining authorized solely by PlatformObjects (even when grant Zones omits a.example.com).
	for _, tc := range []struct {
		name           string
		accountRefName string
		grants         []v1alpha1.CloudflareAccountGrant
		verified       []v1alpha1.CloudflareVerifiedZone
		credValid      metav1.ConditionStatus
		wantErr        error
		wantReason     string
		wantDeleted    bool
	}{
		{
			name:           "account_ref_switched_to_other_account_fails_before_secret_read",
			accountRefName: "other-account",
			grants: []v1alpha1.CloudflareAccountGrant{{
				NamespaceSelector: metav1.LabelSelector{MatchLabels: map[string]string{"tenant": "true"}},
				PlatformObjects:   v1alpha1.GrantPermissionAllowed,
				Zones:             []string{"*"},
			}},
			verified:    []v1alpha1.CloudflareVerifiedZone{{ID: "zone-other", Name: "other.example.com"}},
			credValid:   metav1.ConditionTrue,
			wantErr:     errRecordedZoneNotVerified,
			wantDeleted: false,
		},
		{
			name:           "grant_denial_beats_missing_recorded_zone_before_secret_read",
			accountRefName: "account",
			grants: []v1alpha1.CloudflareAccountGrant{{
				NamespaceSelector: metav1.LabelSelector{MatchLabels: map[string]string{"tenant": "true"}},
				PlatformObjects:   v1alpha1.GrantPermissionDenied,
			}},
			verified:    nil,
			credValid:   metav1.ConditionFalse,
			wantReason:  authz.ReasonRefNotPermitted,
			wantDeleted: false,
		},
		{
			name:           "platform_objects_only_without_zone_grant_deletes_verified_recorded_zone",
			accountRefName: "account",
			grants: []v1alpha1.CloudflareAccountGrant{{
				NamespaceSelector: metav1.LabelSelector{MatchLabels: map[string]string{"tenant": "true"}},
				PlatformObjects:   v1alpha1.GrantPermissionAllowed,
				Zones:             []string{"b.example.com"},
			}},
			verified:    verifiedAB,
			credValid:   metav1.ConditionTrue,
			wantDeleted: true,
		},
	} {
		t.Run("access_group_"+tc.name, func(t *testing.T) {
			t.Parallel()
			account := &v1alpha1.CloudflareAccount{
				ObjectMeta: metav1.ObjectMeta{Name: tc.accountRefName, Generation: 1},
				Spec: v1alpha1.CloudflareAccountSpec{
					AccountID: "0123456789abcdef0123456789abcdef",
					Credentials: v1alpha1.CloudflareAccountCredentials{
						APITokenSecretRef: v1alpha1.NamespacedSecretKeyReference{Namespace: "tenant", Name: "api-token", Key: "token"},
					},
					Grants: tc.grants,
				},
				Status: v1alpha1.CloudflareAccountStatus{
					Verified: v1alpha1.CloudflareAccountVerifiedStatus{
						AccountID: "0123456789abcdef0123456789abcdef",
						Zones:     tc.verified,
					},
					Conditions: []metav1.Condition{
						{Type: v1alpha1.CloudflareAccountConditionAccepted, Status: metav1.ConditionTrue, Reason: "Accepted", ObservedGeneration: 1, LastTransitionTime: metav1.NewTime(clock)},
						{Type: v1alpha1.CloudflareAccountConditionCredentialsValid, Status: tc.credValid, Reason: "Valid", ObservedGeneration: 1, LastTransitionTime: metav1.NewTime(clock)},
					},
				},
			}
			grp := &v1alpha1.AccessGroup{
				ObjectMeta: metav1.ObjectMeta{
					Namespace:  "tenant",
					Name:       "grp",
					UID:        types.UID("grp-uid"),
					Generation: 2,
					Finalizers: []string{v1alpha1.AccessGroupFinalizer},
				},
				Spec: v1alpha1.AccessGroupSpec{
					AccountRef:       corev1.LocalObjectReference{Name: tc.accountRefName},
					Zone:             "b.example.com",
					Name:             "grp",
					Include:          []v1alpha1.AccessRule{{Everyone: &v1alpha1.AccessEveryoneRule{}}},
					ManagementPolicy: v1alpha1.ManagementPolicyManaged,
					DeletionPolicy:   v1alpha1.DeletionPolicyDelete,
				},
				Status: v1alpha1.AccessGroupStatus{
					GroupID:           "grp-1",
					ZoneID:            "zone-a",
					OwnershipVerified: true,
				},
			}
			baseKube := fakeclient.NewClientBuilder().WithScheme(scheme).
				WithStatusSubresource(&v1alpha1.AccessGroup{}).
				WithObjects(
					&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "tenant", Labels: map[string]string{"tenant": "true"}}},
					&corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: "tenant", Name: "api-token"}, Data: map[string][]byte{"token": []byte("tok")}},
					account, grp,
				).Build()
			kube := &secretReadCountingClient{Client: baseKube}
			if err := kube.Delete(ctx, grp); err != nil {
				t.Fatal(err)
			}

			clientCalls := 0
			grpAPI := &zonedAccessGroupCloudflare{}
			grpAPI.ensureZone("zone-a")["grp-1"] = flarecloudflare.AccessGroup{ID: "grp-1", Name: "grp"}
			reconciler := &AccessGroupReconciler{
				Client: kube, APIReader: kube, Scheme: scheme,
				NewCloudflareClient: func(string, string) (flarecloudflare.AccessAPI, error) {
					clientCalls++
					return grpAPI, nil
				},
				Now: func() time.Time { return clock },
			}
			res, err := reconciler.Reconcile(ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(grp)})
			if tc.wantDeleted {
				if err != nil {
					t.Fatalf("expected AccessGroup delete to succeed, got %v", err)
				}
				if clientCalls != 1 || len(grpAPI.deletes) != 1 || grpAPI.deletes[0] != "zone-a/grp-1" {
					t.Fatalf("expected delete in zone-a, clientCalls=%d deletes=%v", clientCalls, grpAPI.deletes)
				}
				if err := kube.Get(ctx, client.ObjectKeyFromObject(grp), &v1alpha1.AccessGroup{}); !apierrors.IsNotFound(err) {
					t.Fatalf("expected AccessGroup CR deleted, got err=%v", err)
				}
				return
			}
			if err != nil || res.RequeueAfter != 0 {
				t.Fatalf("expected non-backoff fail-closed AccessGroup delete, got res=%+v err=%v", res, err)
			}
			if kube.secretReads != 0 {
				t.Fatalf("expected 0 API-token Secret reads, got %d", kube.secretReads)
			}
			if clientCalls != 0 {
				t.Fatalf("expected 0 NewCloudflareClient calls, got %d", clientCalls)
			}
			if _, ok := grpAPI.zones["zone-a"]["grp-1"]; !ok {
				t.Fatal("remote AccessGroup in zone-a was unexpectedly deleted")
			}
			var retained v1alpha1.AccessGroup
			if err := kube.Get(ctx, client.ObjectKeyFromObject(grp), &retained); err != nil || !controllerutil.ContainsFinalizer(&retained, v1alpha1.AccessGroupFinalizer) {
				t.Fatalf("expected AccessGroup finalizer retained, err=%v", err)
			}
		})
	}

	// 5. Account-scoped (Status.ZoneID == "") AccessGroup and ServiceToken with Status.AppliedAccountID
	//    must reject a different CloudflareAccount before reading the API-token Secret or calling Cloudflare.
	t.Run("account_scoped_applied_account_mismatch_blocks_before_secret_read", func(t *testing.T) {
		t.Parallel()
		otherAccount := &v1alpha1.CloudflareAccount{
			ObjectMeta: metav1.ObjectMeta{Name: "other-account", Generation: 1},
			Spec: v1alpha1.CloudflareAccountSpec{
				AccountID: "fedcba9876543210fedcba9876543210",
				Credentials: v1alpha1.CloudflareAccountCredentials{
					APITokenSecretRef: v1alpha1.NamespacedSecretKeyReference{Namespace: "tenant", Name: "api-token", Key: "token"},
				},
				Grants: []v1alpha1.CloudflareAccountGrant{{
					NamespaceSelector: metav1.LabelSelector{MatchLabels: map[string]string{"tenant": "true"}},
					PlatformObjects:   v1alpha1.GrantPermissionAllowed,
					Zones:             []string{"*"},
				}},
			},
			Status: v1alpha1.CloudflareAccountStatus{
				Verified: v1alpha1.CloudflareAccountVerifiedStatus{
					AccountID: "fedcba9876543210fedcba9876543210",
					Zones:     []v1alpha1.CloudflareVerifiedZone{{ID: "zone-other", Name: "other.example.com"}},
				},
				Conditions: []metav1.Condition{
					{Type: v1alpha1.CloudflareAccountConditionAccepted, Status: metav1.ConditionTrue, Reason: "Accepted", ObservedGeneration: 1, LastTransitionTime: metav1.NewTime(clock)},
					{Type: v1alpha1.CloudflareAccountConditionCredentialsValid, Status: metav1.ConditionTrue, Reason: "Valid", ObservedGeneration: 1, LastTransitionTime: metav1.NewTime(clock)},
				},
			},
		}
		tok := &v1alpha1.ServiceToken{
			ObjectMeta: metav1.ObjectMeta{
				Namespace:  "tenant",
				Name:       "tok-acct",
				UID:        types.UID("tok-acct-uid"),
				Generation: 2,
				Finalizers: []string{v1alpha1.ServiceTokenFinalizer},
			},
			Spec: v1alpha1.ServiceTokenSpec{
				AccountRef:       corev1.LocalObjectReference{Name: "other-account"},
				Zone:             "unverified.example.com",
				Name:             "tok-acct",
				Enabled:          true,
				Duration:         "8760h",
				SecretRef:        corev1.LocalObjectReference{Name: "tok-cred"},
				ManagementPolicy: v1alpha1.ManagementPolicyManaged,
				DeletionPolicy:   v1alpha1.DeletionPolicyDelete,
			},
			Status: v1alpha1.ServiceTokenStatus{
				TokenID:           "tok-acct-1",
				ZoneID:            "",
				AppliedAccountID:  "0123456789abcdef0123456789abcdef",
				OwnershipVerified: true,
			},
		}
		grp := &v1alpha1.AccessGroup{
			ObjectMeta: metav1.ObjectMeta{
				Namespace:  "tenant",
				Name:       "grp-acct",
				UID:        types.UID("grp-acct-uid"),
				Generation: 2,
				Finalizers: []string{v1alpha1.AccessGroupFinalizer},
			},
			Spec: v1alpha1.AccessGroupSpec{
				AccountRef:       corev1.LocalObjectReference{Name: "other-account"},
				Zone:             "unverified.example.com",
				Name:             "grp-acct",
				Include:          []v1alpha1.AccessRule{{Everyone: &v1alpha1.AccessEveryoneRule{}}},
				ManagementPolicy: v1alpha1.ManagementPolicyManaged,
				DeletionPolicy:   v1alpha1.DeletionPolicyDelete,
			},
			Status: v1alpha1.AccessGroupStatus{
				GroupID:           "grp-acct-1",
				ZoneID:            "",
				AppliedAccountID:  "0123456789abcdef0123456789abcdef",
				OwnershipVerified: true,
			},
		}
		baseKube := fakeclient.NewClientBuilder().WithScheme(scheme).
			WithStatusSubresource(&v1alpha1.ServiceToken{}, &v1alpha1.AccessGroup{}).
			WithObjects(
				&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "tenant", Labels: map[string]string{"tenant": "true"}}},
				&corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: "tenant", Name: "api-token"}, Data: map[string][]byte{"token": []byte("tok")}},
				otherAccount, tok, grp,
			).Build()
		kube := &secretReadCountingClient{Client: baseKube}
		if err := kube.Delete(ctx, tok); err != nil {
			t.Fatal(err)
		}
		if err := kube.Delete(ctx, grp); err != nil {
			t.Fatal(err)
		}

		clientCalls := 0
		stReconciler := &ServiceTokenReconciler{
			Client: kube, APIReader: kube, Scheme: scheme,
			NewCloudflareClient: func(string, string) (flarecloudflare.AccessAPI, error) {
				clientCalls++
				return &serviceTokenFakeAPI{now: func() time.Time { return clock }, tokens: map[string]flarecloudflare.ServiceToken{}}, nil
			},
			Now: func() time.Time { return clock },
		}
		if res, err := stReconciler.Reconcile(ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(tok)}); err != nil || res.RequeueAfter != 0 {
			t.Fatalf("ServiceToken res=%+v err=%v, want Result{} nil", res, err)
		}

		grpReconciler := &AccessGroupReconciler{
			Client: kube, APIReader: kube, Scheme: scheme,
			NewCloudflareClient: func(string, string) (flarecloudflare.AccessAPI, error) {
				clientCalls++
				return &zonedAccessGroupCloudflare{}, nil
			},
			Now: func() time.Time { return clock },
		}
		if res, err := grpReconciler.Reconcile(ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(grp)}); err != nil || res.RequeueAfter != 0 {
			t.Fatalf("AccessGroup res=%+v err=%v, want Result{} nil", res, err)
		}

		if kube.secretReads != 0 {
			t.Fatalf("expected 0 API-token Secret reads, got %d", kube.secretReads)
		}
		if clientCalls != 0 {
			t.Fatalf("expected 0 NewCloudflareClient calls, got %d", clientCalls)
		}
		var retainedTok v1alpha1.ServiceToken
		if err := kube.Get(ctx, client.ObjectKeyFromObject(tok), &retainedTok); err != nil || !controllerutil.ContainsFinalizer(&retainedTok, v1alpha1.ServiceTokenFinalizer) {
			t.Fatalf("expected ServiceToken finalizer retained, err=%v", err)
		}
		blocked := meta.FindStatusCondition(retainedTok.Status.Conditions, "CleanupBlocked")
		if blocked == nil || blocked.Status != metav1.ConditionTrue || blocked.Reason != "Conflict" || !strings.Contains(blocked.Message, errRecordedAccountMismatch.Error()) {
			t.Fatalf("ServiceToken CleanupBlocked = %#v, want True/Conflict matching errRecordedAccountMismatch", blocked)
		}
		var retainedGrp v1alpha1.AccessGroup
		if err := kube.Get(ctx, client.ObjectKeyFromObject(grp), &retainedGrp); err != nil || !controllerutil.ContainsFinalizer(&retainedGrp, v1alpha1.AccessGroupFinalizer) {
			t.Fatalf("expected AccessGroup finalizer retained, err=%v", err)
		}
		if grpBlocked := meta.FindStatusCondition(retainedGrp.Status.Conditions, "CleanupBlocked"); grpBlocked == nil || grpBlocked.Status != metav1.ConditionTrue || grpBlocked.Reason != "Conflict" || !strings.Contains(grpBlocked.Message, errRecordedAccountMismatch.Error()) {
			t.Fatalf("AccessGroup CleanupBlocked = %#v, want True/Conflict matching errRecordedAccountMismatch", grpBlocked)
		}
	})
}
