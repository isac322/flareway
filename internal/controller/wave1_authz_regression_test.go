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
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"

	v1alpha1 "github.com/isac322/flareway/api/v1alpha1"
	flarecloudflare "github.com/isac322/flareway/internal/cloudflare"
)

func TestWave1AuthzRegressions(t *testing.T) {
	ctx := context.Background()
	scheme := runtime.NewScheme()
	for _, add := range []func(*runtime.Scheme) error{corev1.AddToScheme, v1alpha1.AddToScheme, gatewayv1.Install} {
		if err := add(scheme); err != nil {
			t.Fatal(err)
		}
	}

	// I2C-1 & I3A-2: SCIM cross-namespace ServiceToken credential lookup requires a ReferenceGrant.
	t.Run("SCIM cross-namespace ServiceToken requires ReferenceGrant on AccessApplication and AccessStandaloneApplication", func(t *testing.T) {
		epoch := metav1.NewTime(time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC))
		appNS := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "app-ns", Labels: map[string]string{"ns": "app-ns"}}}
		tokNS := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "tok-ns", Labels: map[string]string{"ns": "tok-ns"}}}
		acct := &v1alpha1.CloudflareAccount{
			ObjectMeta: metav1.ObjectMeta{Name: "acct", Generation: 1},
			Spec: v1alpha1.CloudflareAccountSpec{
				AccountID: "acct-1",
				Grants: []v1alpha1.CloudflareAccountGrant{{
					NamespaceSelector: metav1.LabelSelector{MatchLabels: map[string]string{"ns": "app-ns"}},
					PlatformObjects:   v1alpha1.GrantPermissionAllowed,
					AccessPolicyRefs:  v1alpha1.GrantPermissionAllowed,
				}},
			},
		}
		token := &v1alpha1.ServiceToken{
			ObjectMeta: metav1.ObjectMeta{Name: "tok", Namespace: "tok-ns", Generation: 1},
			Spec:       v1alpha1.ServiceTokenSpec{AccountRef: corev1.LocalObjectReference{Name: "acct"}, SecretRef: corev1.LocalObjectReference{Name: "tok-sec"}},
			Status: v1alpha1.ServiceTokenStatus{
				TokenID: "cf-tok-1", ClientID: "cid",
				Conditions: []metav1.Condition{{Type: "Accepted", Status: metav1.ConditionTrue, ObservedGeneration: 1, LastTransitionTime: epoch}},
			},
		}
		sec := &corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{Name: "tok-sec", Namespace: "tok-ns"},
			Data: map[string][]byte{
				v1alpha1.ServiceTokenClientIDKey:     []byte("cid"),
				v1alpha1.ServiceTokenClientSecretKey: []byte("csec"),
			},
		}
		ref := v1alpha1.NamespacedLocalObjectReference{Name: "tok", Namespace: "tok-ns"}

		kubeNoGrant := fake.NewClientBuilder().WithScheme(scheme).WithObjects(appNS, tokNS, acct, token, sec).Build()
		if _, err := resolveSCIMServiceTokenCredentials(ctx, kubeNoGrant, "AccessApplication", "app-ns", acct, ref, nil); err == nil || accessValidationReason(err) != "RefNotPermitted" {
			t.Fatalf("AccessApplication SCIM without grant err = %v, want RefNotPermitted", err)
		}
		if _, err := resolveSCIMServiceTokenCredentials(ctx, kubeNoGrant, "AccessStandaloneApplication", "app-ns", acct, ref, nil); err == nil || accessValidationReason(err) != "RefNotPermitted" {
			t.Fatalf("AccessStandaloneApplication SCIM without grant err = %v, want RefNotPermitted", err)
		}

		grantApp := &gatewayv1.ReferenceGrant{
			ObjectMeta: metav1.ObjectMeta{Name: "allow-app", Namespace: "tok-ns"},
			Spec: gatewayv1.ReferenceGrantSpec{
				From: []gatewayv1.ReferenceGrantFrom{{Group: gatewayv1.Group(v1alpha1.Group), Kind: "AccessApplication", Namespace: "app-ns"}},
				To:   []gatewayv1.ReferenceGrantTo{{Group: gatewayv1.Group(v1alpha1.Group), Kind: "ServiceToken"}},
			},
		}
		kubeAppGranted := fake.NewClientBuilder().WithScheme(scheme).WithObjects(appNS, tokNS, acct, token, sec, grantApp).Build()
		creds, err := resolveSCIMServiceTokenCredentials(ctx, kubeAppGranted, "AccessApplication", "app-ns", acct, ref, nil)
		if err != nil || creds.ClientID != "cid" || creds.ClientSecret != "csec" {
			t.Fatalf("AccessApplication SCIM with grant = (%+v, %v), want cid/csec", creds, err)
		}
		if _, err := resolveSCIMServiceTokenCredentials(ctx, kubeAppGranted, "AccessStandaloneApplication", "app-ns", acct, ref, nil); err == nil || accessValidationReason(err) != "RefNotPermitted" {
			t.Fatalf("AccessStandaloneApplication SCIM wrong kind grant err = %v, want RefNotPermitted", err)
		}

		grantSA := &gatewayv1.ReferenceGrant{
			ObjectMeta: metav1.ObjectMeta{Name: "allow-sa", Namespace: "tok-ns"},
			Spec: gatewayv1.ReferenceGrantSpec{
				From: []gatewayv1.ReferenceGrantFrom{{Group: gatewayv1.Group(v1alpha1.Group), Kind: "AccessStandaloneApplication", Namespace: "app-ns"}},
				To:   []gatewayv1.ReferenceGrantTo{{Group: gatewayv1.Group(v1alpha1.Group), Kind: "ServiceToken"}},
			},
		}
		kubeSAGranted := fake.NewClientBuilder().WithScheme(scheme).WithObjects(appNS, tokNS, acct, token, sec, grantSA).Build()
		credsSA, err := resolveSCIMServiceTokenCredentials(ctx, kubeSAGranted, "AccessStandaloneApplication", "app-ns", acct, ref, nil)
		if err != nil || credsSA.ClientID != "cid" || credsSA.ClientSecret != "csec" {
			t.Fatalf("AccessStandaloneApplication SCIM with grant = (%+v, %v), want cid/csec", credsSA, err)
		}
	})

	// I2A-3: AccessStandaloneApplication customPageRefs honors validateAccessReference cross-ns / accountRef checks.
	t.Run("AccessStandaloneApplication customPageRefs validates cross-ns AccessCustomPageRefs", func(t *testing.T) {
		epoch := metav1.NewTime(time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC))
		acct := &v1alpha1.CloudflareAccount{
			ObjectMeta: metav1.ObjectMeta{Name: "acct", Generation: 1},
			Spec: v1alpha1.CloudflareAccountSpec{
				AccountID:   "acct-1",
				Credentials: v1alpha1.CloudflareAccountCredentials{APITokenSecretRef: v1alpha1.NamespacedSecretKeyReference{Name: "tok", Namespace: "tenant", Key: "token"}},
				Grants: []v1alpha1.CloudflareAccountGrant{{
					NamespaceSelector:    metav1.LabelSelector{MatchLabels: map[string]string{"ns": "tenant"}},
					PlatformObjects:      v1alpha1.GrantPermissionAllowed,
					AccessCustomPageRefs: v1alpha1.GrantPermissionDenied,
				}},
			},
			Status: v1alpha1.CloudflareAccountStatus{
				Verified: v1alpha1.CloudflareAccountVerifiedStatus{AccountID: "acct-1"},
				Conditions: []metav1.Condition{
					{Type: v1alpha1.CloudflareAccountConditionAccepted, Status: metav1.ConditionTrue, ObservedGeneration: 1, LastTransitionTime: epoch},
					{Type: v1alpha1.CloudflareAccountConditionCredentialsValid, Status: metav1.ConditionTrue, ObservedGeneration: 1, LastTransitionTime: epoch},
				},
			},
		}
		page := &v1alpha1.AccessCustomPage{
			ObjectMeta: metav1.ObjectMeta{Name: "page", Namespace: "platform", Generation: 1},
			Spec:       v1alpha1.AccessCustomPageSpec{AccountRef: corev1.LocalObjectReference{Name: "acct"}, Name: "page", Type: v1alpha1.AccessCustomPageTypeIdentityDenied},
			Status: v1alpha1.AccessCustomPageStatus{
				CustomPageID: "pg-1", AppliedGeneration: 1, AppliedAccountID: "acct-1",
				Conditions: []metav1.Condition{{Type: "Accepted", Status: metav1.ConditionTrue, ObservedGeneration: 1, LastTransitionTime: epoch}},
			},
		}
		standalone := &v1alpha1.AccessStandaloneApplication{
			ObjectMeta: metav1.ObjectMeta{Name: "sa", Namespace: "tenant", Generation: 1},
			Spec: v1alpha1.AccessStandaloneApplicationSpec{
				AccountRef: corev1.LocalObjectReference{Name: "acct"},
				Type:       v1alpha1.AccessStandaloneApplicationTypeAppLauncher,
				Application: v1alpha1.AccessApplicationSettings{
					Name:           "sa",
					CustomPageRefs: []v1alpha1.AccessCustomPageReference{{ObjectRef: &v1alpha1.NamespacedLocalObjectReference{Namespace: "platform", Name: "page"}}},
				},
			},
		}
		kube := fake.NewClientBuilder().WithScheme(scheme).
			WithObjects(
				acct, page, standalone,
				&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "tenant", Labels: map[string]string{"ns": "tenant"}}},
				&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "platform", Labels: map[string]string{"ns": "platform"}}},
			).Build()
		r := &AccessStandaloneApplicationReconciler{Client: kube, Scheme: scheme, Now: func() time.Time { return epoch.Time }}
		_, err := r.resolveStandaloneCustomPages(ctx, standalone.Namespace, acct, nil, standalone.Spec.Application.CustomPageRefs)
		if err == nil || accessValidationReason(err) != "RefNotPermitted" {
			t.Fatalf("resolveStandaloneCustomPages without AccessCustomPageRefs grant err = %v, want RefNotPermitted", err)
		}
	})

	// I2C-3: AccessGroup.spec.zone and ZeroTrustOrganization.spec.zone require zone grants.
	t.Run("AccessGroup and ZeroTrustOrganization spec.zone require Zones grant", func(t *testing.T) {
		epoch := metav1.NewTime(time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC))
		acct := &v1alpha1.CloudflareAccount{
			ObjectMeta: metav1.ObjectMeta{Name: "acct", Generation: 1},
			Spec: v1alpha1.CloudflareAccountSpec{
				AccountID:   "acct-1",
				Credentials: v1alpha1.CloudflareAccountCredentials{APITokenSecretRef: v1alpha1.NamespacedSecretKeyReference{Name: "tok", Namespace: "tenant", Key: "token"}},
				Grants: []v1alpha1.CloudflareAccountGrant{{
					NamespaceSelector: metav1.LabelSelector{MatchLabels: map[string]string{"ns": "tenant"}},
					PlatformObjects:   v1alpha1.GrantPermissionAllowed,
					Zones:             []string{"allowed.example"},
				}},
			},
			Status: v1alpha1.CloudflareAccountStatus{
				Verified: v1alpha1.CloudflareAccountVerifiedStatus{
					AccountID: "acct-1",
					Zones:     []v1alpha1.CloudflareVerifiedZone{{ID: "z1", Name: "denied.example"}, {ID: "z2", Name: "allowed.example"}},
				},
				Conditions: []metav1.Condition{
					{Type: v1alpha1.CloudflareAccountConditionAccepted, Status: metav1.ConditionTrue, ObservedGeneration: 1, LastTransitionTime: epoch},
					{Type: v1alpha1.CloudflareAccountConditionCredentialsValid, Status: metav1.ConditionTrue, ObservedGeneration: 1, LastTransitionTime: epoch},
				},
			},
		}
		grp := &v1alpha1.AccessGroup{
			ObjectMeta: metav1.ObjectMeta{Name: "grp", Namespace: "tenant", Generation: 1},
			Spec: v1alpha1.AccessGroupSpec{
				AccountRef: corev1.LocalObjectReference{Name: "acct"},
				Zone:       "denied.example",
				Name:       "grp",
				Include:    []v1alpha1.AccessRule{{Everyone: &v1alpha1.AccessEveryoneRule{}}},
			},
		}
		org := &v1alpha1.ZeroTrustOrganization{
			ObjectMeta: metav1.ObjectMeta{Name: "org", Namespace: "tenant", Generation: 1},
			Spec: v1alpha1.ZeroTrustOrganizationSpec{
				AccountRef: corev1.LocalObjectReference{Name: "acct"},
				Zone:       "denied.example",
			},
		}
		kube := fake.NewClientBuilder().WithScheme(scheme).
			WithStatusSubresource(&v1alpha1.AccessGroup{}, &v1alpha1.ZeroTrustOrganization{}).
			WithObjects(
				acct, grp, org,
				&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "tenant", Labels: map[string]string{"ns": "tenant"}}},
				&corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: "tok", Namespace: "tenant"}, Data: map[string][]byte{"token": []byte("tok")}},
			).Build()

		grpR := &AccessGroupReconciler{
			Client: kube, Scheme: scheme, Now: func() time.Time { return epoch.Time },
			NewCloudflareClient: func(string, string) (flarecloudflare.AccessAPI, error) { return newFakeAccessResourceCloudflare(), nil },
		}
		var grpErr error
		for range 2 {
			_, grpErr = grpR.Reconcile(ctx, ctrl.Request{NamespacedName: types.NamespacedName{Namespace: "tenant", Name: "grp"}})
		}
		if err := kube.Get(ctx, types.NamespacedName{Namespace: "tenant", Name: "grp"}, grp); err != nil {
			t.Fatal(err)
		}
		if cond := meta.FindStatusCondition(grp.Status.Conditions, "Accepted"); cond == nil || cond.Status != metav1.ConditionFalse || cond.Reason != "UnsupportedValue" {
			t.Fatalf("AccessGroup ungranted zone Accepted = %+v (err=%v), want UnsupportedValue", cond, grpErr)
		}

		orgR := &ZeroTrustOrganizationReconciler{Client: kube, Scheme: scheme, Now: func() time.Time { return epoch.Time }}
		var orgErr error
		for range 2 {
			_, orgErr = orgR.Reconcile(ctx, ctrl.Request{NamespacedName: types.NamespacedName{Namespace: "tenant", Name: "org"}})
		}
		if err := kube.Get(ctx, types.NamespacedName{Namespace: "tenant", Name: "org"}, org); err != nil {
			t.Fatal(err)
		}
		if cond := meta.FindStatusCondition(org.Status.Conditions, "Accepted"); cond == nil || cond.Status != metav1.ConditionFalse || cond.Reason != "UnsupportedValue" {
			t.Fatalf("ZeroTrustOrganization ungranted zone Accepted = %+v (err=%v), want UnsupportedValue", cond, orgErr)
		}
	})

	// I3A-1: Same-namespace same-account AccessPolicy/AccessGroup name collision fails with Conflict.
	t.Run("same-namespace same-account AccessPolicy and AccessGroup name collision returns Conflict", func(t *testing.T) {
		epoch := metav1.NewTime(time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC))
		acct1 := &v1alpha1.CloudflareAccount{
			ObjectMeta: metav1.ObjectMeta{Name: "acct", Generation: 1},
			Spec: v1alpha1.CloudflareAccountSpec{
				AccountID:   "acct-1",
				Credentials: v1alpha1.CloudflareAccountCredentials{APITokenSecretRef: v1alpha1.NamespacedSecretKeyReference{Name: "tok", Namespace: "tenant", Key: "token"}},
				Grants: []v1alpha1.CloudflareAccountGrant{{
					NamespaceSelector: metav1.LabelSelector{MatchLabels: map[string]string{"ns": "tenant"}},
					PlatformObjects:   v1alpha1.GrantPermissionAllowed,
				}},
			},
			Status: v1alpha1.CloudflareAccountStatus{
				Verified: v1alpha1.CloudflareAccountVerifiedStatus{AccountID: "acct-1"},
				Conditions: []metav1.Condition{
					{Type: v1alpha1.CloudflareAccountConditionAccepted, Status: metav1.ConditionTrue, ObservedGeneration: 1, LastTransitionTime: epoch},
					{Type: v1alpha1.CloudflareAccountConditionCredentialsValid, Status: metav1.ConditionTrue, ObservedGeneration: 1, LastTransitionTime: epoch},
				},
			},
		}
		acctOther := acct1.DeepCopy()
		acctOther.Name = "other-acct"
		acctOther.Spec.AccountID = "acct-2"
		acctOther.Status.Verified.AccountID = "acct-2"

		p1 := &v1alpha1.AccessPolicy{
			ObjectMeta: metav1.ObjectMeta{Name: "p1", Namespace: "tenant", UID: "p1-uid", Generation: 1, CreationTimestamp: epoch},
			Spec: v1alpha1.AccessPolicySpec{
				AccountRef: corev1.LocalObjectReference{Name: "acct"},
				Name:       "shared-name",
				Decision:   v1alpha1.AccessPolicyDecisionAllow,
				Include:    []v1alpha1.AccessRule{{Everyone: &v1alpha1.AccessEveryoneRule{}}},
			},
		}
		p2 := &v1alpha1.AccessPolicy{
			ObjectMeta: metav1.ObjectMeta{Name: "p2", Namespace: "tenant", UID: "p2-uid", Generation: 1, CreationTimestamp: epoch},
			Spec: v1alpha1.AccessPolicySpec{
				AccountRef: corev1.LocalObjectReference{Name: "acct"},
				Name:       "shared-name",
				Decision:   v1alpha1.AccessPolicyDecisionAllow,
				Include:    []v1alpha1.AccessRule{{Everyone: &v1alpha1.AccessEveryoneRule{}}},
			},
		}
		pDiffAcct := &v1alpha1.AccessPolicy{
			ObjectMeta: metav1.ObjectMeta{Name: "p3", Namespace: "tenant", UID: "p3-uid", Generation: 1, CreationTimestamp: epoch},
			Spec: v1alpha1.AccessPolicySpec{
				AccountRef: corev1.LocalObjectReference{Name: "other-acct"},
				Name:       "shared-name",
				Decision:   v1alpha1.AccessPolicyDecisionAllow,
				Include:    []v1alpha1.AccessRule{{Everyone: &v1alpha1.AccessEveryoneRule{}}},
			},
		}
		g1 := &v1alpha1.AccessGroup{
			ObjectMeta: metav1.ObjectMeta{Name: "g1", Namespace: "tenant", UID: "g1-uid", Generation: 1, CreationTimestamp: epoch},
			Spec: v1alpha1.AccessGroupSpec{
				AccountRef: corev1.LocalObjectReference{Name: "acct"},
				Name:       "grp-name",
				Include:    []v1alpha1.AccessRule{{Everyone: &v1alpha1.AccessEveryoneRule{}}},
			},
		}
		g2 := &v1alpha1.AccessGroup{
			ObjectMeta: metav1.ObjectMeta{Name: "g2", Namespace: "tenant", UID: "g2-uid", Generation: 1, CreationTimestamp: epoch},
			Spec: v1alpha1.AccessGroupSpec{
				AccountRef: corev1.LocalObjectReference{Name: "acct"},
				Name:       "grp-name",
				Include:    []v1alpha1.AccessRule{{Everyone: &v1alpha1.AccessEveryoneRule{}}},
			},
		}
		kube := fake.NewClientBuilder().WithScheme(scheme).
			WithStatusSubresource(&v1alpha1.AccessPolicy{}, &v1alpha1.AccessGroup{}).
			WithObjects(
				acct1, acctOther, p1, p2, pDiffAcct, g1, g2,
				&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "kube-system", UID: "cluster-uid"}},
				&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "tenant", Labels: map[string]string{"ns": "tenant"}}},
				&corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: "tok", Namespace: "tenant"}, Data: map[string][]byte{"token": []byte("tok")}},
			).Build()

		polR := &AccessPolicyReconciler{
			Client: kube, Scheme: scheme, Now: func() time.Time { return epoch.Time },
			NewCloudflareClient: func(string, string) (flarecloudflare.AccessAPI, error) { return newFakeAccessResourceCloudflare(), nil },
		}
		// Earlier candidate p1 succeeds; later candidate p2 must fail with Conflict.
		for range 2 {
			if _, err := polR.Reconcile(ctx, ctrl.Request{NamespacedName: types.NamespacedName{Namespace: "tenant", Name: "p1"}}); err != nil {
				t.Fatal(err)
			}
		}
		var polErr error
		for range 2 {
			_, polErr = polR.Reconcile(ctx, ctrl.Request{NamespacedName: types.NamespacedName{Namespace: "tenant", Name: "p2"}})
		}
		if err := kube.Get(ctx, types.NamespacedName{Namespace: "tenant", Name: "p2"}, p2); err != nil {
			t.Fatal(err)
		}
		if cond := meta.FindStatusCondition(p2.Status.Conditions, "Accepted"); cond == nil || cond.Reason != "Conflict" {
			t.Fatalf("AccessPolicy collision Accepted = %+v (err=%v), want Conflict", cond, polErr)
		}

		// Reconcile different-account same-name AccessPolicy: should pass collision check cleanly (no Conflict).
		polRNoClient := &AccessPolicyReconciler{
			Client: kube, Scheme: scheme, Now: func() time.Time { return epoch.Time },
			NewCloudflareClient: func(string, string) (flarecloudflare.AccessAPI, error) { return newFakeAccessResourceCloudflare(), nil },
		}
		for range 2 {
			if _, err := polRNoClient.Reconcile(ctx, ctrl.Request{NamespacedName: types.NamespacedName{Namespace: "tenant", Name: "p3"}}); err != nil {
				t.Fatal(err)
			}
		}
		if err := kube.Get(ctx, types.NamespacedName{Namespace: "tenant", Name: "p3"}, pDiffAcct); err != nil {
			t.Fatal(err)
		}
		if cond := meta.FindStatusCondition(pDiffAcct.Status.Conditions, "Accepted"); cond != nil && cond.Reason == "Conflict" {
			t.Fatalf("different-account same-name AccessPolicy unexpectedly hit Conflict: %+v", cond)
		}

		grpR := &AccessGroupReconciler{
			Client: kube, Scheme: scheme, Now: func() time.Time { return epoch.Time },
			NewCloudflareClient: func(string, string) (flarecloudflare.AccessAPI, error) { return newFakeAccessResourceCloudflare(), nil },
		}
		for range 2 {
			if _, err := grpR.Reconcile(ctx, ctrl.Request{NamespacedName: types.NamespacedName{Namespace: "tenant", Name: "g1"}}); err != nil {
				t.Fatal(err)
			}
		}
		var grpErr error
		for range 2 {
			_, grpErr = grpR.Reconcile(ctx, ctrl.Request{NamespacedName: types.NamespacedName{Namespace: "tenant", Name: "g2"}})
		}
		if err := kube.Get(ctx, types.NamespacedName{Namespace: "tenant", Name: "g2"}, g2); err != nil {
			t.Fatal(err)
		}
		if cond := meta.FindStatusCondition(g2.Status.Conditions, "Accepted"); cond == nil || cond.Reason != "Conflict" {
			t.Fatalf("AccessGroup collision Accepted = %+v (err=%v), want Conflict", cond, grpErr)
		}
	})
}
