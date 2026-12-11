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
	"testing"
	"time"

	cloudflaresdk "github.com/cloudflare/cloudflare-go/v7"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/utils/ptr"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	fakeclient "sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	v1alpha1 "github.com/isac322/flareway/api/v1alpha1"
	flarecloudflare "github.com/isac322/flareway/internal/cloudflare"
	"github.com/isac322/flareway/internal/faults"
	"github.com/isac322/flareway/internal/gatewayapi"
)

func testCloudflareStatusError(status int) error {
	req, _ := http.NewRequest(http.MethodGet, "https://api.cloudflare.test/client/v4", nil)
	return &cloudflaresdk.Error{
		StatusCode: status,
		Request:    req,
		Response:   &http.Response{StatusCode: status},
	}
}

type lookupFailingClient struct {
	client.Client
	onGet func(obj client.Object) error
}

func (c *lookupFailingClient) Get(ctx context.Context, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
	if c.onGet != nil {
		if err := c.onGet(obj); err != nil {
			return err
		}
	}
	return c.Client.Get(ctx, key, obj, opts...)
}

func TestLookupErrorDispositionModeATransientKubeRetry(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	scheme := dispositionScheme(t)
	now := time.Date(2026, time.December, 10, 10, 0, 0, 0, time.UTC)

	t.Run("AccessPolicy_AccessGroup_500_retries_and_preserves_LKG", func(t *testing.T) {
		t.Parallel()
		for _, withLKG := range []bool{false, true} {
			name := "fresh"
			if withLKG {
				name = "lkg"
			}
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				cf := newDispositionTestCloudflare()
				account := dispositionAccount("account", "10", true, v1alpha1.GrantPermissionAllowed)
				tokenSecret := &corev1.Secret{
					ObjectMeta: metav1.ObjectMeta{Name: "api-token", Namespace: "tenant-a", ResourceVersion: "10"},
					Data:       map[string][]byte{"token": []byte("api-token")},
				}
				pol := &v1alpha1.AccessPolicy{
					ObjectMeta: metav1.ObjectMeta{Name: "pol", Namespace: "tenant-a", Generation: 1, Finalizers: []string{v1alpha1.AccessPolicyFinalizer}},
					Spec: v1alpha1.AccessPolicySpec{
						AccountRef: corev1.LocalObjectReference{Name: "account"},
						Name:       "pol",
						Decision:   v1alpha1.AccessPolicyDecisionAllow,
						Include:    []v1alpha1.AccessRule{{Group: &v1alpha1.AccessGroupRule{GroupRef: v1alpha1.AccessObjectReference{Name: "grp"}}}},
					},
				}
				if withLKG {
					pol.Status = v1alpha1.AccessPolicyStatus{
						PolicyID:           "pol-1",
						ObservedGeneration: 1,
						Conditions: []metav1.Condition{
							{Type: "Accepted", Status: metav1.ConditionTrue, Reason: "Ready", ObservedGeneration: 1, LastTransitionTime: metav1.NewTime(now)},
							{Type: "Ready", Status: metav1.ConditionTrue, Reason: "Ready", ObservedGeneration: 1, LastTransitionTime: metav1.NewTime(now)},
						},
					}
				}
				kube := fakeclient.NewClientBuilder().WithScheme(scheme).WithStatusSubresource(allStatusSubresources()...).
					WithInterceptorFuncs(interceptor.Funcs{
						Get: func(ctx context.Context, c client.WithWatch, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
							if _, ok := obj.(*v1alpha1.AccessGroup); ok {
								return apierrors.NewInternalError(errors.New("apiserver etcd timeout"))
							}
							return c.Get(ctx, key, obj, opts...)
						},
					}).WithObjects(append(dispositionBaseObjects(account, tokenSecret), pol)...).Build()

				r := &AccessPolicyReconciler{Client: kube, Scheme: scheme, NewCloudflareClient: cf.Client, Now: func() time.Time { return now }}
				_, err := r.Reconcile(ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(pol)})
				if err == nil {
					t.Fatal("expected transient K8s Get error to return err != nil for retry")
				}
				var stored v1alpha1.AccessPolicy
				if getErr := kube.Get(ctx, client.ObjectKeyFromObject(pol), &stored); getErr != nil {
					t.Fatal(getErr)
				}
				accepted := meta.FindStatusCondition(stored.Status.Conditions, "Accepted")
				ready := meta.FindStatusCondition(stored.Status.Conditions, "Ready")
				if ready == nil || ready.Status != metav1.ConditionFalse || ready.Reason == "RefNotPermitted" {
					t.Fatalf("Ready = %#v, transient lookup must not be masked as RefNotPermitted", ready)
				}
				if withLKG && (accepted == nil || accepted.Status != metav1.ConditionTrue) {
					t.Fatalf("Accepted = %#v, want preserved True during transient K8s error", accepted)
				}
			})
		}
	})

	t.Run("AccessGroup_ServiceToken_500_retries_and_preserves_LKG", func(t *testing.T) {
		t.Parallel()
		cf := newDispositionTestCloudflare()
		account := dispositionAccount("account", "10", true, v1alpha1.GrantPermissionAllowed)
		tokenSecret := &corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{Name: "api-token", Namespace: "tenant-a", ResourceVersion: "10"},
			Data:       map[string][]byte{"token": []byte("api-token")},
		}
		grp := &v1alpha1.AccessGroup{
			ObjectMeta: metav1.ObjectMeta{Name: "grp", Namespace: "tenant-a", Generation: 1, Finalizers: []string{v1alpha1.AccessGroupFinalizer}},
			Spec: v1alpha1.AccessGroupSpec{
				AccountRef: corev1.LocalObjectReference{Name: "account"},
				Name:       "grp",
				Include:    []v1alpha1.AccessRule{{ServiceToken: &v1alpha1.AccessServiceTokenRule{TokenRef: v1alpha1.AccessObjectReference{Name: "tok"}}}},
			},
			Status: v1alpha1.AccessGroupStatus{
				GroupID:            "grp-1",
				ObservedGeneration: 1,
				Conditions: []metav1.Condition{
					{Type: "Accepted", Status: metav1.ConditionTrue, Reason: "Ready", ObservedGeneration: 1, LastTransitionTime: metav1.NewTime(now)},
					{Type: "Ready", Status: metav1.ConditionTrue, Reason: "Ready", ObservedGeneration: 1, LastTransitionTime: metav1.NewTime(now)},
				},
			},
		}
		kube := fakeclient.NewClientBuilder().WithScheme(scheme).WithStatusSubresource(allStatusSubresources()...).
			WithInterceptorFuncs(interceptor.Funcs{
				Get: func(ctx context.Context, c client.WithWatch, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
					if _, ok := obj.(*v1alpha1.ServiceToken); ok {
						return apierrors.NewServiceUnavailable("apiserver busy")
					}
					return c.Get(ctx, key, obj, opts...)
				},
			}).WithObjects(append(dispositionBaseObjects(account, tokenSecret), grp)...).Build()

		r := &AccessGroupReconciler{Client: kube, APIReader: kube, Scheme: scheme, NewCloudflareClient: cf.Client, Now: func() time.Time { return now }}
		if _, err := r.Reconcile(ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(grp)}); err == nil {
			t.Fatal("expected transient K8s Get error to retry")
		}
		var stored v1alpha1.AccessGroup
		if err := kube.Get(ctx, client.ObjectKeyFromObject(grp), &stored); err != nil {
			t.Fatal(err)
		}
		if accepted := meta.FindStatusCondition(stored.Status.Conditions, "Accepted"); accepted == nil || accepted.Status != metav1.ConditionTrue {
			t.Fatalf("Accepted = %#v, want preserved True", accepted)
		}
		if ready := meta.FindStatusCondition(stored.Status.Conditions, "Ready"); ready == nil || ready.Reason == "RefNotPermitted" {
			t.Fatalf("Ready = %#v, must not be RefNotPermitted on transient lookup", ready)
		}
	})

	t.Run("DevicePostureRule_Integration_500_retries_and_preserves_LKG", func(t *testing.T) {
		t.Parallel()
		cf := newDispositionTestCloudflare()
		account := dispositionAccount("account", "10", true, v1alpha1.GrantPermissionAllowed)
		tokenSecret := &corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{Name: "api-token", Namespace: "tenant-a", ResourceVersion: "10"},
			Data:       map[string][]byte{"token": []byte("api-token")},
		}
		rule := &v1alpha1.DevicePostureRule{
			ObjectMeta: metav1.ObjectMeta{Name: "rule", Namespace: "tenant-a", Generation: 1, Finalizers: []string{v1alpha1.DevicePostureRuleFinalizer}},
			Spec: v1alpha1.DevicePostureRuleSpec{
				AccountRef: corev1.LocalObjectReference{Name: "account"},
				Name:       "rule",
				Type:       v1alpha1.DevicePostureRuleTypeCrowdstrikeS2S,
				Input: v1alpha1.DevicePostureInput{
					IntegrationRef: &v1alpha1.DevicePostureIntegrationReference{
						ObjectRef: &v1alpha1.NamespacedLocalObjectReference{Name: "integ"},
					},
				},
			},
			Status: v1alpha1.DevicePostureRuleStatus{
				RuleID:             "rule-1",
				ObservedGeneration: 1,
				Conditions: []metav1.Condition{
					{Type: "Accepted", Status: metav1.ConditionTrue, Reason: "Ready", ObservedGeneration: 1, LastTransitionTime: metav1.NewTime(now)},
					{Type: "Ready", Status: metav1.ConditionTrue, Reason: "Ready", ObservedGeneration: 1, LastTransitionTime: metav1.NewTime(now)},
				},
			},
		}
		kube := fakeclient.NewClientBuilder().WithScheme(scheme).WithStatusSubresource(allStatusSubresources()...).
			WithInterceptorFuncs(interceptor.Funcs{
				Get: func(ctx context.Context, c client.WithWatch, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
					if _, ok := obj.(*v1alpha1.DevicePostureIntegration); ok {
						return apierrors.NewInternalError(errors.New("transient apiserver read"))
					}
					return c.Get(ctx, key, obj, opts...)
				},
			}).WithObjects(append(dispositionBaseObjects(account, tokenSecret), rule)...).Build()

		r := &DevicePostureRuleReconciler{Client: kube, Scheme: scheme, NewCloudflareClient: cf.Client, Now: func() time.Time { return now }}
		if _, err := r.Reconcile(ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(rule)}); err == nil {
			t.Fatal("expected transient K8s Get error to retry")
		}
		var stored v1alpha1.DevicePostureRule
		if err := kube.Get(ctx, client.ObjectKeyFromObject(rule), &stored); err != nil {
			t.Fatal(err)
		}
		if accepted := meta.FindStatusCondition(stored.Status.Conditions, "Accepted"); accepted == nil || accepted.Status != metav1.ConditionTrue {
			t.Fatalf("Accepted = %#v, want preserved True", accepted)
		}
	})

	t.Run("ZeroTrustGatewayPolicy_ZeroTrustList_500_retries", func(t *testing.T) {
		t.Parallel()
		gwCF := newFakeGlobalGatewayCloudflare()
		account := dispositionAccount("account", "10", true, v1alpha1.GrantPermissionAllowed)
		tokenSecret := &corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{Name: "api-token", Namespace: "tenant-a", ResourceVersion: "10"},
			Data:       map[string][]byte{"token": []byte("api-token")},
		}
		policy := &v1alpha1.ZeroTrustGatewayPolicy{
			ObjectMeta: metav1.ObjectMeta{Name: "gwp", Namespace: "tenant-a", Generation: 1, Finalizers: []string{v1alpha1.ZeroTrustGatewayPolicyFinalizer}},
			Spec: v1alpha1.ZeroTrustGatewayPolicySpec{
				AccountRef: corev1.LocalObjectReference{Name: "account"},
				Name:       "gwp",
				Action:     "block",
				Filters:    []v1alpha1.ZeroTrustGatewayFilter{v1alpha1.ZeroTrustGatewayFilterDNS},
				Traffic:    "http.host in $list-1",
				ListRefs:   []v1alpha1.ZeroTrustGatewayListReference{{Name: "list-1"}},
			},
		}
		kube := fakeclient.NewClientBuilder().WithScheme(scheme).WithStatusSubresource(&v1alpha1.ZeroTrustGatewayPolicy{}).
			WithInterceptorFuncs(interceptor.Funcs{
				Get: func(ctx context.Context, c client.WithWatch, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
					if _, ok := obj.(*v1alpha1.ZeroTrustList); ok {
						return apierrors.NewInternalError(errors.New("transient ZeroTrustList Get"))
					}
					return c.Get(ctx, key, obj, opts...)
				},
			}).WithObjects(append(dispositionBaseObjects(account, tokenSecret), policy)...).Build()

		r := &ZeroTrustGatewayPolicyReconciler{
			Client: kube, APIReader: kube, Scheme: scheme,
			NewCloudflareClient: func(string, string) (flarecloudflare.GatewayAPI, error) { return gwCF, nil },
			Now:                 func() time.Time { return now },
		}
		if _, err := r.Reconcile(ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(policy)}); err == nil {
			t.Fatal("expected ZeroTrustList 500 Get error to return err != nil")
		}
		var stored v1alpha1.ZeroTrustGatewayPolicy
		if err := kube.Get(ctx, client.ObjectKeyFromObject(policy), &stored); err != nil {
			t.Fatal(err)
		}
		if ready := meta.FindStatusCondition(stored.Status.Conditions, v1alpha1.ZeroTrustGatewayPolicyConditionReady); ready == nil || ready.Reason == "TargetNotFound" {
			t.Fatalf("Ready = %#v, must not mask 500 lookup as TargetNotFound", ready)
		}
	})

	t.Run("DeviceProfile_VirtualNetwork_500_retries", func(t *testing.T) {
		t.Parallel()
		dpCF := newFakeDeviceProfileCloudflare()
		account := dispositionAccount("account", "10", true, v1alpha1.GrantPermissionAllowed)
		tokenSecret := &corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{Name: "api-token", Namespace: "tenant-a", ResourceVersion: "10"},
			Data:       map[string][]byte{"token": []byte("api-token")},
		}
		profile := &v1alpha1.DeviceProfile{
			ObjectMeta: metav1.ObjectMeta{Name: "prof", Namespace: "tenant-a", Generation: 1, Finalizers: []string{v1alpha1.DeviceProfileFinalizer}},
			Spec: v1alpha1.DeviceProfileSpec{
				AccountRef:  corev1.LocalObjectReference{Name: "account"},
				SplitTunnel: v1alpha1.DeviceProfileSplitTunnel{Mode: v1alpha1.DeviceProfileSplitTunnelModeInclude},
				Profile: v1alpha1.DeviceProfileTarget{
					Kind: v1alpha1.DeviceProfileKindDefault,
					Fields: &v1alpha1.DeviceProfileFields{
						VirtualNetworks: &v1alpha1.DeviceProfileVirtualNetworks{
							DefaultRef:  corev1.LocalObjectReference{Name: "vnet-1"},
							AllowedRefs: []corev1.LocalObjectReference{{Name: "vnet-1"}},
						},
					},
				},
			},
		}
		kube := fakeclient.NewClientBuilder().WithScheme(scheme).WithStatusSubresource(&v1alpha1.DeviceProfile{}).
			WithInterceptorFuncs(interceptor.Funcs{
				Get: func(ctx context.Context, c client.WithWatch, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
					if _, ok := obj.(*v1alpha1.VirtualNetwork); ok {
						return apierrors.NewInternalError(errors.New("transient VirtualNetwork Get"))
					}
					return c.Get(ctx, key, obj, opts...)
				},
			}).WithObjects(append(dispositionBaseObjects(account, tokenSecret), profile)...).Build()

		r := &DeviceProfileReconciler{
			Client: kube, APIReader: kube, Scheme: scheme,
			NewCloudflareClient: func(string, string) (flarecloudflare.DeviceProfileAPI, error) { return dpCF, nil },
		}
		if _, err := r.Reconcile(ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(profile)}); err == nil {
			t.Fatal("expected VirtualNetwork 500 Get error to return err != nil")
		}
		var stored v1alpha1.DeviceProfile
		if err := kube.Get(ctx, client.ObjectKeyFromObject(profile), &stored); err != nil {
			t.Fatal(err)
		}
		if ready := meta.FindStatusCondition(stored.Status.Conditions, v1alpha1.DeviceProfileConditionReady); ready == nil || ready.Reason == "TargetNotFound" {
			t.Fatalf("Ready = %#v, must not mask 500 lookup as TargetNotFound", ready)
		}
	})

	t.Run("DevicePostureIntegration_and_IdentityProvider_Secret_500_vs_404", func(t *testing.T) {
		t.Parallel()
		for _, is500 := range []bool{true, false} {
			mode := "not_found"
			if is500 {
				mode = "internal_error"
			}
			t.Run("DevicePostureIntegration_"+mode, func(t *testing.T) {
				t.Parallel()
				cf := newDispositionTestCloudflare()
				account := dispositionAccount("account", "10", true, v1alpha1.GrantPermissionAllowed)
				tokenSecret := &corev1.Secret{
					ObjectMeta: metav1.ObjectMeta{Name: "api-token", Namespace: "tenant-a", ResourceVersion: "10"},
					Data:       map[string][]byte{"token": []byte("api-token")},
				}
				integ := &v1alpha1.DevicePostureIntegration{
					ObjectMeta: metav1.ObjectMeta{Name: "integ", Namespace: "tenant-a", Generation: 1, Finalizers: []string{v1alpha1.DevicePostureIntegrationFinalizer}},
					Spec: v1alpha1.DevicePostureIntegrationSpec{
						AccountRef:       corev1.LocalObjectReference{Name: "account"},
						Name:             "Managed Kolide",
						Type:             v1alpha1.DevicePostureIntegrationTypeKolide,
						Interval:         "1h",
						ManagementPolicy: v1alpha1.ManagementPolicyManaged,
						Config: v1alpha1.DevicePostureIntegrationConfig{
							ClientID:        "kolide-client",
							ClientSecretRef: &v1alpha1.DevicePostureIntegrationSecretReference{Name: "kolide-secret", Key: "clientSecret"},
						},
					},
				}
				kube := fakeclient.NewClientBuilder().WithScheme(scheme).WithStatusSubresource(allStatusSubresources()...).
					WithInterceptorFuncs(interceptor.Funcs{
						Get: func(ctx context.Context, c client.WithWatch, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
							if _, ok := obj.(*corev1.Secret); ok && key.Name == "kolide-secret" && is500 {
								return apierrors.NewInternalError(errors.New("transient secret Get"))
							}
							return c.Get(ctx, key, obj, opts...)
						},
					}).WithObjects(append(dispositionBaseObjects(account, tokenSecret), integ)...).Build()

				r := &DevicePostureIntegrationReconciler{Client: kube, Scheme: scheme, NewCloudflareClient: cf.Client, Now: func() time.Time { return now }}
				res, err := r.Reconcile(ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(integ)})
				if is500 && err == nil {
					t.Fatal("expected 500 Secret Get error to return err != nil")
				}
				if !is500 && (err != nil || res.RequeueAfter != 0) {
					t.Fatalf("expected 404 SecretNotFound watch-wait nil, got res=%+v err=%v", res, err)
				}
			})

			t.Run("IdentityProvider_"+mode, func(t *testing.T) {
				t.Parallel()
				cf := newDispositionTestCloudflare()
				account := dispositionAccount("account", "10", true, v1alpha1.GrantPermissionAllowed)
				tokenSecret := &corev1.Secret{
					ObjectMeta: metav1.ObjectMeta{Name: "api-token", Namespace: "tenant-a", ResourceVersion: "10"},
					Data:       map[string][]byte{"token": []byte("api-token")},
				}
				idp := &v1alpha1.IdentityProvider{
					ObjectMeta: metav1.ObjectMeta{Name: "idp", Namespace: "tenant-a", Generation: 1, Finalizers: []string{v1alpha1.IdentityProviderFinalizer}},
					Spec: v1alpha1.IdentityProviderSpec{
						AccountRef: corev1.LocalObjectReference{Name: "account"},
						Name:       "oidc",
						Type:       v1alpha1.IdentityProviderTypeOIDC,
						Config: v1alpha1.IdentityProviderConfig{
							ClientID:        "client-1",
							ClientSecretRef: &v1alpha1.IdentityProviderSecretReference{Name: "idp-secret", Key: "clientSecret"},
						},
					},
				}
				kube := fakeclient.NewClientBuilder().WithScheme(scheme).WithStatusSubresource(allStatusSubresources()...).
					WithInterceptorFuncs(interceptor.Funcs{
						Get: func(ctx context.Context, c client.WithWatch, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
							if _, ok := obj.(*corev1.Secret); ok && key.Name == "idp-secret" && is500 {
								return apierrors.NewInternalError(errors.New("transient secret Get"))
							}
							return c.Get(ctx, key, obj, opts...)
						},
					}).WithObjects(append(dispositionBaseObjects(account, tokenSecret), idp)...).Build()

				r := &IdentityProviderReconciler{Client: kube, APIReader: kube, Scheme: scheme, NewCloudflareClient: cf.Client, Now: func() time.Time { return now }}
				res, err := r.Reconcile(ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(idp)})
				if is500 && err == nil {
					t.Fatal("expected 500 Secret Get error to return err != nil")
				}
				if !is500 && (err != nil || res.RequeueAfter != 0) {
					t.Fatalf("expected 404 SecretNotFound watch-wait nil, got res=%+v err=%v", res, err)
				}
			})
		}
	})

	t.Run("AccessApplication_AccessPolicy_500_retries_with_LKG", func(t *testing.T) {
		t.Parallel()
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
				Conditions:        []metav1.Condition{{Type: accessApplicationConditionAccepted, Status: metav1.ConditionTrue, Reason: "Accepted", ObservedGeneration: 1}},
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

		h.appR.Client = &lookupFailingClient{
			Client: h.kube,
			onGet: func(obj client.Object) error {
				if _, ok := obj.(*v1alpha1.AccessPolicy); ok {
					return apierrors.NewInternalError(errors.New("transient apiserver error"))
				}
				return nil
			},
		}
		if _, err := h.appR.Reconcile(ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(&app)}); err == nil {
			t.Fatal("expected AccessApplication transient AccessPolicy Get error to return err != nil")
		}
		var stored v1alpha1.AccessApplication
		if err := h.kube.Get(ctx, client.ObjectKeyFromObject(&app), &stored); err != nil {
			t.Fatal(err)
		}
		if ready := meta.FindStatusCondition(stored.Status.Conditions, accessApplicationConditionReady); ready == nil || ready.Reason == "Invalid" {
			t.Fatalf("Ready = %#v, transient lookup must not be classified as Invalid", ready)
		}
		if len(listAppAUDSecrets(t, h.kube)) == 0 {
			t.Fatal("expected LKG AUD Secret preserved across transient K8s lookup error")
		}
	})
}

func TestLookupErrorDispositionModeBExternalCFRetryAnd404Poll(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	scheme := dispositionScheme(t)
	now := time.Date(2026, time.December, 10, 10, 0, 0, 0, time.UTC)

	t.Run("AccessPolicy_ExternalGroup", func(t *testing.T) {
		t.Parallel()
		for _, status := range []int{http.StatusServiceUnavailable, http.StatusNotFound} {
			status := status
			t.Run(http.StatusText(status), func(t *testing.T) {
				t.Parallel()
				cf := newDispositionTestCloudflare()
				cf.setRemoteErr(testCloudflareStatusError(status))
				account := dispositionAccount("account", "10", true, v1alpha1.GrantPermissionAllowed)
				tokenSecret := &corev1.Secret{
					ObjectMeta: metav1.ObjectMeta{Name: "api-token", Namespace: "tenant-a", ResourceVersion: "10"},
					Data:       map[string][]byte{"token": []byte("api-token")},
				}
				pol := &v1alpha1.AccessPolicy{
					ObjectMeta: metav1.ObjectMeta{Name: "pol", Namespace: "tenant-a", Generation: 1, Finalizers: []string{v1alpha1.AccessPolicyFinalizer}},
					Spec: v1alpha1.AccessPolicySpec{
						AccountRef: corev1.LocalObjectReference{Name: "account"},
						Name:       "pol",
						Decision:   v1alpha1.AccessPolicyDecisionAllow,
						Include:    []v1alpha1.AccessRule{{Group: &v1alpha1.AccessGroupRule{GroupRef: v1alpha1.AccessObjectReference{ExternalID: "ext-grp"}}}},
					},
					Status: v1alpha1.AccessPolicyStatus{
						PolicyID:           "pol-1",
						ObservedGeneration: 1,
						Conditions: []metav1.Condition{
							{Type: "Accepted", Status: metav1.ConditionTrue, Reason: "Ready", ObservedGeneration: 1, LastTransitionTime: metav1.NewTime(now)},
							{Type: "Ready", Status: metav1.ConditionTrue, Reason: "Ready", ObservedGeneration: 1, LastTransitionTime: metav1.NewTime(now)},
						},
					},
				}
				kube := fakeclient.NewClientBuilder().WithScheme(scheme).WithStatusSubresource(allStatusSubresources()...).
					WithObjects(append(dispositionBaseObjects(account, tokenSecret), pol)...).Build()
				r := &AccessPolicyReconciler{Client: kube, Scheme: scheme, NewCloudflareClient: cf.Client, Now: func() time.Time { return now }}
				res, err := r.Reconcile(ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(pol)})

				var stored v1alpha1.AccessPolicy
				if getErr := kube.Get(ctx, client.ObjectKeyFromObject(pol), &stored); getErr != nil {
					t.Fatal(getErr)
				}
				accepted := meta.FindStatusCondition(stored.Status.Conditions, "Accepted")
				ready := meta.FindStatusCondition(stored.Status.Conditions, "Ready")
				if status == http.StatusServiceUnavailable {
					if err == nil {
						t.Fatal("expected 503 error to retry")
					}
					if accepted == nil || accepted.Status != metav1.ConditionTrue {
						t.Fatalf("Accepted = %#v, want preserved True", accepted)
					}
					if ready == nil || ready.Reason != "CloudflareError" {
						t.Fatalf("Ready = %#v, want CloudflareError", ready)
					}
				} else {
					if err != nil || res.RequeueAfter != externalRefNotFoundRequeue {
						t.Fatalf("res=%+v err=%v, want RequeueAfter=%v nil", res, err, externalRefNotFoundRequeue)
					}
					if accepted == nil || accepted.Status != metav1.ConditionFalse || accepted.Reason != "TargetNotFound" {
						t.Fatalf("Accepted = %#v, want False/TargetNotFound", accepted)
					}
				}
			})
		}
	})

	t.Run("AccessGroup_ExternalIDP", func(t *testing.T) {
		t.Parallel()
		for _, status := range []int{http.StatusServiceUnavailable, http.StatusNotFound} {
			status := status
			t.Run(http.StatusText(status), func(t *testing.T) {
				t.Parallel()
				cf := newDispositionTestCloudflare()
				cf.setRemoteErr(testCloudflareStatusError(status))
				account := dispositionAccount("account", "10", true, v1alpha1.GrantPermissionAllowed)
				tokenSecret := &corev1.Secret{
					ObjectMeta: metav1.ObjectMeta{Name: "api-token", Namespace: "tenant-a", ResourceVersion: "10"},
					Data:       map[string][]byte{"token": []byte("api-token")},
				}
				grp := &v1alpha1.AccessGroup{
					ObjectMeta: metav1.ObjectMeta{Name: "grp", Namespace: "tenant-a", Generation: 1, Finalizers: []string{v1alpha1.AccessGroupFinalizer}},
					Spec: v1alpha1.AccessGroupSpec{
						AccountRef: corev1.LocalObjectReference{Name: "account"},
						Name:       "grp",
						Include:    []v1alpha1.AccessRule{{LoginMethod: &v1alpha1.AccessLoginMethodRule{IdentityProviderRef: v1alpha1.AccessObjectReference{ExternalID: "ext-idp"}}}},
					},
					Status: v1alpha1.AccessGroupStatus{
						GroupID:            "grp-1",
						ObservedGeneration: 1,
						Conditions: []metav1.Condition{
							{Type: "Accepted", Status: metav1.ConditionTrue, Reason: "Ready", ObservedGeneration: 1, LastTransitionTime: metav1.NewTime(now)},
							{Type: "Ready", Status: metav1.ConditionTrue, Reason: "Ready", ObservedGeneration: 1, LastTransitionTime: metav1.NewTime(now)},
						},
					},
				}
				kube := fakeclient.NewClientBuilder().WithScheme(scheme).WithStatusSubresource(allStatusSubresources()...).
					WithObjects(append(dispositionBaseObjects(account, tokenSecret), grp)...).Build()
				r := &AccessGroupReconciler{Client: kube, APIReader: kube, Scheme: scheme, NewCloudflareClient: cf.Client, Now: func() time.Time { return now }}
				res, err := r.Reconcile(ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(grp)})

				var stored v1alpha1.AccessGroup
				if getErr := kube.Get(ctx, client.ObjectKeyFromObject(grp), &stored); getErr != nil {
					t.Fatal(getErr)
				}
				accepted := meta.FindStatusCondition(stored.Status.Conditions, "Accepted")
				ready := meta.FindStatusCondition(stored.Status.Conditions, "Ready")
				if status == http.StatusServiceUnavailable {
					if err == nil {
						t.Fatal("expected 503 error to retry")
					}
					if accepted == nil || accepted.Status != metav1.ConditionTrue {
						t.Fatalf("Accepted = %#v, want preserved True", accepted)
					}
					if ready == nil || ready.Reason != "CloudflareError" {
						t.Fatalf("Ready = %#v, want CloudflareError", ready)
					}
				} else {
					if err != nil || res.RequeueAfter != externalRefNotFoundRequeue {
						t.Fatalf("res=%+v err=%v, want RequeueAfter=%v nil", res, err, externalRefNotFoundRequeue)
					}
					if accepted == nil || accepted.Status != metav1.ConditionFalse || accepted.Reason != "TargetNotFound" {
						t.Fatalf("Accepted = %#v, want False/TargetNotFound", accepted)
					}
				}
			})
		}
	})

	t.Run("DevicePostureRule_ExternalIntegration", func(t *testing.T) {
		t.Parallel()
		for _, status := range []int{http.StatusServiceUnavailable, http.StatusNotFound} {
			status := status
			t.Run(http.StatusText(status), func(t *testing.T) {
				t.Parallel()
				cf := newDispositionTestCloudflare()
				cf.setRemoteErr(testCloudflareStatusError(status))
				account := dispositionAccount("account", "10", true, v1alpha1.GrantPermissionAllowed)
				tokenSecret := &corev1.Secret{
					ObjectMeta: metav1.ObjectMeta{Name: "api-token", Namespace: "tenant-a", ResourceVersion: "10"},
					Data:       map[string][]byte{"token": []byte("api-token")},
				}
				rule := &v1alpha1.DevicePostureRule{
					ObjectMeta: metav1.ObjectMeta{Name: "rule", Namespace: "tenant-a", Generation: 1, Finalizers: []string{v1alpha1.DevicePostureRuleFinalizer}},
					Spec: v1alpha1.DevicePostureRuleSpec{
						AccountRef: corev1.LocalObjectReference{Name: "account"},
						Name:       "rule",
						Type:       v1alpha1.DevicePostureRuleTypeCrowdstrikeS2S,
						Input: v1alpha1.DevicePostureInput{
							IntegrationRef: &v1alpha1.DevicePostureIntegrationReference{ExternalID: "ext-int"},
						},
					},
					Status: v1alpha1.DevicePostureRuleStatus{
						RuleID:             "rule-1",
						ObservedGeneration: 1,
						Conditions: []metav1.Condition{
							{Type: "Accepted", Status: metav1.ConditionTrue, Reason: "Ready", ObservedGeneration: 1, LastTransitionTime: metav1.NewTime(now)},
							{Type: "Ready", Status: metav1.ConditionTrue, Reason: "Ready", ObservedGeneration: 1, LastTransitionTime: metav1.NewTime(now)},
						},
					},
				}
				kube := fakeclient.NewClientBuilder().WithScheme(scheme).WithStatusSubresource(allStatusSubresources()...).
					WithObjects(append(dispositionBaseObjects(account, tokenSecret), rule)...).Build()
				r := &DevicePostureRuleReconciler{Client: kube, Scheme: scheme, NewCloudflareClient: cf.Client, Now: func() time.Time { return now }}
				res, err := r.Reconcile(ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(rule)})

				var stored v1alpha1.DevicePostureRule
				if getErr := kube.Get(ctx, client.ObjectKeyFromObject(rule), &stored); getErr != nil {
					t.Fatal(getErr)
				}
				accepted := meta.FindStatusCondition(stored.Status.Conditions, "Accepted")
				ready := meta.FindStatusCondition(stored.Status.Conditions, "Ready")
				if status == http.StatusServiceUnavailable {
					if err == nil {
						t.Fatal("expected 503 error to retry")
					}
					if accepted == nil || accepted.Status != metav1.ConditionTrue {
						t.Fatalf("Accepted = %#v, want preserved True", accepted)
					}
					if ready == nil || ready.Reason != "CloudflareError" {
						t.Fatalf("Ready = %#v, want CloudflareError", ready)
					}
				} else {
					if err != nil || res.RequeueAfter != externalRefNotFoundRequeue {
						t.Fatalf("res=%+v err=%v, want RequeueAfter=%v nil", res, err, externalRefNotFoundRequeue)
					}
					if accepted == nil || accepted.Status != metav1.ConditionFalse || accepted.Reason != "TargetNotFound" {
						t.Fatalf("Accepted = %#v, want False/TargetNotFound", accepted)
					}
				}
			})
		}
	})
}

func TestLookupErrorDispositionModeCObserveOnlyMissingPolls30s(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	scheme := dispositionScheme(t)
	now := time.Date(2026, time.December, 10, 10, 0, 0, 0, time.UTC)

	t.Run("ZeroTrustOrganization", func(t *testing.T) {
		t.Parallel()
		account := dispositionAccount("account", "10", true, v1alpha1.GrantPermissionAllowed)
		tokenSecret := &corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{Name: "api-token", Namespace: "tenant-a", ResourceVersion: "10"},
			Data:       map[string][]byte{"token": []byte("api-token")},
		}
		org := &v1alpha1.ZeroTrustOrganization{
			ObjectMeta: metav1.ObjectMeta{Name: "org", Namespace: "tenant-a", Generation: 1, Finalizers: []string{v1alpha1.ZeroTrustOrganizationFinalizer}},
			Spec: v1alpha1.ZeroTrustOrganizationSpec{
				AccountRef:       corev1.LocalObjectReference{Name: "account"},
				ManagementPolicy: v1alpha1.ManagementPolicyObserveOnly,
				DeletionPolicy:   v1alpha1.OrphanOnlyDeletionPolicyOrphan,
			},
		}
		kube := fakeclient.NewClientBuilder().WithScheme(scheme).WithStatusSubresource(&v1alpha1.ZeroTrustOrganization{}).
			WithObjects(append(dispositionBaseObjects(account, tokenSecret), org)...).Build()
		r := &ZeroTrustOrganizationReconciler{
			Client: kube, APIReader: kube, Scheme: scheme,
			NewCloudflareClient: func(string, string) (flarecloudflare.OrganizationAPI, error) {
				return zeroTrustAbsentOrganizationAPI{}, nil
			},
			Now: func() time.Time { return now },
		}
		res, err := r.Reconcile(ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(org)})
		if err != nil || res.RequeueAfter != externalRefNotFoundRequeue {
			t.Fatalf("res=%+v err=%v, want RequeueAfter=%v nil", res, err, externalRefNotFoundRequeue)
		}
	})

	t.Run("ZeroTrustList", func(t *testing.T) {
		t.Parallel()
		account := dispositionAccount("account", "10", true, v1alpha1.GrantPermissionAllowed)
		tokenSecret := &corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{Name: "api-token", Namespace: "tenant-a", ResourceVersion: "10"},
			Data:       map[string][]byte{"token": []byte("api-token")},
		}
		list := &v1alpha1.ZeroTrustList{
			ObjectMeta: metav1.ObjectMeta{Name: "list", Namespace: "tenant-a", Generation: 1, Finalizers: []string{v1alpha1.ZeroTrustListFinalizer}},
			Spec: v1alpha1.ZeroTrustListSpec{
				AccountRef:       corev1.LocalObjectReference{Name: "account"},
				Name:             "missing-list",
				Type:             v1alpha1.ZeroTrustListTypeIP,
				ManagementPolicy: v1alpha1.ManagementPolicyObserveOnly,
				DeletionPolicy:   v1alpha1.DeletionPolicyOrphan,
			},
		}
		kube := fakeclient.NewClientBuilder().WithScheme(scheme).WithStatusSubresource(&v1alpha1.ZeroTrustList{}).
			WithObjects(append(dispositionBaseObjects(account, tokenSecret), list)...).Build()
		r := &ZeroTrustListReconciler{
			Client: kube, APIReader: kube, Scheme: scheme,
			NewCloudflareClient: func(string, string) (flarecloudflare.GatewayAPI, error) { return newFakeGlobalGatewayCloudflare(), nil },
			Now:                 func() time.Time { return now },
		}
		res, err := r.Reconcile(ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(list)})
		if err != nil || res.RequeueAfter != externalRefNotFoundRequeue {
			t.Fatalf("res=%+v err=%v, want RequeueAfter=%v nil", res, err, externalRefNotFoundRequeue)
		}
	})

	t.Run("ZeroTrustGatewayPolicy", func(t *testing.T) {
		t.Parallel()
		account := dispositionAccount("account", "10", true, v1alpha1.GrantPermissionAllowed)
		tokenSecret := &corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{Name: "api-token", Namespace: "tenant-a", ResourceVersion: "10"},
			Data:       map[string][]byte{"token": []byte("api-token")},
		}
		policy := &v1alpha1.ZeroTrustGatewayPolicy{
			ObjectMeta: metav1.ObjectMeta{Name: "gwp", Namespace: "tenant-a", Generation: 1, Finalizers: []string{v1alpha1.ZeroTrustGatewayPolicyFinalizer}},
			Spec: v1alpha1.ZeroTrustGatewayPolicySpec{
				AccountRef:       corev1.LocalObjectReference{Name: "account"},
				Name:             "missing-rule",
				Action:           "block",
				Filters:          []v1alpha1.ZeroTrustGatewayFilter{v1alpha1.ZeroTrustGatewayFilterDNS},
				Traffic:          "http.host == \"example.com\"",
				ManagementPolicy: v1alpha1.ManagementPolicyObserveOnly,
				DeletionPolicy:   v1alpha1.DeletionPolicyOrphan,
			},
		}
		kube := fakeclient.NewClientBuilder().WithScheme(scheme).WithStatusSubresource(&v1alpha1.ZeroTrustGatewayPolicy{}).
			WithObjects(append(dispositionBaseObjects(account, tokenSecret), policy)...).Build()
		r := &ZeroTrustGatewayPolicyReconciler{
			Client: kube, APIReader: kube, Scheme: scheme,
			NewCloudflareClient: func(string, string) (flarecloudflare.GatewayAPI, error) { return newFakeGlobalGatewayCloudflare(), nil },
			Now:                 func() time.Time { return now },
		}
		res, err := r.Reconcile(ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(policy)})
		if err != nil || res.RequeueAfter != externalRefNotFoundRequeue {
			t.Fatalf("res=%+v err=%v, want RequeueAfter=%v nil", res, err, externalRefNotFoundRequeue)
		}
	})

	t.Run("DeviceProfile", func(t *testing.T) {
		t.Parallel()
		account := dispositionAccount("account", "10", true, v1alpha1.GrantPermissionAllowed)
		tokenSecret := &corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{Name: "api-token", Namespace: "tenant-a", ResourceVersion: "10"},
			Data:       map[string][]byte{"token": []byte("api-token")},
		}
		profile := &v1alpha1.DeviceProfile{
			ObjectMeta: metav1.ObjectMeta{Name: "prof", Namespace: "tenant-a", Generation: 1, Finalizers: []string{v1alpha1.DeviceProfileFinalizer}},
			Spec: v1alpha1.DeviceProfileSpec{
				AccountRef:       corev1.LocalObjectReference{Name: "account"},
				SplitTunnel:      v1alpha1.DeviceProfileSplitTunnel{Mode: v1alpha1.DeviceProfileSplitTunnelModeInclude},
				ManagementPolicy: v1alpha1.ManagementPolicyObserveOnly,
				DeletionPolicy:   v1alpha1.DeletionPolicyOrphan,
				Profile: v1alpha1.DeviceProfileTarget{
					Kind:       v1alpha1.DeviceProfileKindCustom,
					Match:      ptr.To("identity.email == \"user@example.com\""),
					Precedence: ptr.To[int64](10),
					Fields:     &v1alpha1.DeviceProfileFields{Name: ptr.To("missing-custom")},
				},
			},
		}
		kube := fakeclient.NewClientBuilder().WithScheme(scheme).WithStatusSubresource(&v1alpha1.DeviceProfile{}).
			WithObjects(append(dispositionBaseObjects(account, tokenSecret), profile)...).Build()
		r := &DeviceProfileReconciler{
			Client: kube, APIReader: kube, Scheme: scheme,
			NewCloudflareClient: func(string, string) (flarecloudflare.DeviceProfileAPI, error) {
				return newFakeDeviceProfileCloudflare(), nil
			},
		}
		res, err := r.Reconcile(ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(profile)})
		if err != nil || res.RequeueAfter != externalRefNotFoundRequeue {
			t.Fatalf("res=%+v err=%v, want RequeueAfter=%v nil", res, err, externalRefNotFoundRequeue)
		}
	})
}

type observeNotFoundWARPConnectorAPI struct {
	*fakeWARPConnectorCloudflare
	getErr error
}

func (f *observeNotFoundWARPConnectorAPI) GetWARPConnector(ctx context.Context, tunnelID string) (flarecloudflare.WARPConnector, error) {
	if f.getErr != nil {
		return flarecloudflare.WARPConnector{}, f.getErr
	}
	return f.fakeWARPConnectorCloudflare.GetWARPConnector(ctx, tunnelID)
}

func TestResolveAccessRuleMultipleFieldsAndBypassExternal404Disposition(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	scheme := dispositionScheme(t)

	t.Run("resolveAccessRule empty or multi-field rule is terminal Invalid", func(t *testing.T) {
		t.Parallel()
		_, err := resolveAccessRule(ctx, nil, "apps", nil, nil, v1alpha1.AccessRule{
			Everyone:    &v1alpha1.AccessEveryoneRule{},
			Certificate: &v1alpha1.AccessCertificateRule{},
		})
		if err == nil {
			t.Fatal("expected error for multiple AccessRule fields")
		}
		reason, disp, poll := classifyReconcileError(err, "Pending")
		if reason != "Invalid" || disp != dispositionTerminal || poll != 0 {
			t.Fatalf("got (%q, %v, %v), want (Invalid, dispositionTerminal, 0)", reason, disp, poll)
		}
	})

	t.Run("bypass ObserveOnly, AdoptById, and external policy 404 poll every 30s", func(t *testing.T) {
		t.Parallel()
		remote := newFakeAccessApplicationCloudflare()
		reconciler := &AccessApplicationReconciler{}

		obsApp := &v1alpha1.AccessApplication{
			ObjectMeta: metav1.ObjectMeta{Name: "obs-app", Namespace: "apps", Generation: 2},
			Spec: v1alpha1.AccessApplicationSpec{
				ManagementPolicy: v1alpha1.ManagementPolicyObserveOnly,
				Bypass: v1alpha1.AccessBypassSpec{
					Children: []v1alpha1.AccessBypassChildSpec{{
						Hostname:    "api.example.test",
						Path:        "/public",
						ExternalRef: &v1alpha1.AccessApplicationExternalReference{ApplicationID: "missing-child"},
					}},
				},
			},
			Status: v1alpha1.AccessApplicationStatus{ObservedGeneration: 1},
		}
		_, _, err := reconciler.reconcileBypassApplications(ctx, remote, flarecloudflare.AccessScope{}, obsApp,
			[]gatewayapi.AccessBypass{{Hostname: "api.example.test", Path: "/public"}}, "owner", "cluster")
		if reason, disp, poll := classifyReconcileError(err, ""); reason != "TargetNotFound" || disp != dispositionWaitPoll || poll != externalRefNotFoundRequeue {
			t.Fatalf("ObserveOnly bypass 404 got (%q, %v, %v), err=%v", reason, disp, poll, err)
		}
		if cls := faults.ClassOf(err); cls != faults.ClassInvalid {
			t.Fatalf("unbound ObserveOnly bypass 404 class = %v, want %v", cls, faults.ClassInvalid)
		}

		adoptApp := &v1alpha1.AccessApplication{
			ObjectMeta: metav1.ObjectMeta{Name: "adopt-app", Namespace: "apps", Generation: 1},
			Spec: v1alpha1.AccessApplicationSpec{
				Bypass: v1alpha1.AccessBypassSpec{
					Children: []v1alpha1.AccessBypassChildSpec{{
						Hostname:    "api.example.test",
						Path:        "/public",
						ExternalRef: &v1alpha1.AccessApplicationExternalReference{ApplicationID: "missing-adopted"},
						Adoption: v1alpha1.AdoptionSpec{
							Mode:   v1alpha1.AdoptionModeAdoptByID,
							Expect: v1alpha1.AdoptionExpect{Name: "legacy"},
						},
					}},
				},
			},
		}
		_, _, err = reconciler.reconcileBypassApplications(ctx, remote, flarecloudflare.AccessScope{}, adoptApp,
			[]gatewayapi.AccessBypass{{Hostname: "api.example.test", Path: "/public"}}, "owner", "cluster")
		if reason, disp, poll := classifyReconcileError(err, ""); reason != "TargetNotFound" || disp != dispositionWaitPoll || poll != externalRefNotFoundRequeue || !faults.ClassOf(err).IsSecurity() {
			t.Fatalf("AdoptById bypass 404 got (%q, %v, %v, class=%v), err=%v", reason, disp, poll, faults.ClassOf(err), err)
		}

		polApp := &v1alpha1.AccessApplication{ObjectMeta: metav1.ObjectMeta{Name: "pol-app", Namespace: "apps"}}
		_, err = (&AccessApplicationReconciler{Client: fakeclient.NewClientBuilder().WithScheme(scheme).Build()}).
			resolveBypassPolicyReference(ctx, polApp, nil, true, remote, v1alpha1.AccessApplicationPolicyReference{
				ExternalRef: &v1alpha1.AccessApplicationPolicyExternalReference{PolicyID: "missing-bypass-policy"},
			})
		if reason, disp, poll := classifyReconcileError(err, ""); reason != "TargetNotFound" || disp != dispositionWaitPoll || poll != externalRefNotFoundRequeue || !faults.ClassOf(err).IsSecurity() {
			t.Fatalf("external bypass policy 404 got (%q, %v, %v, class=%v), err=%v", reason, disp, poll, faults.ClassOf(err), err)
		}
	})

	t.Run("non-LKG AccessApplication TargetNotFound polls at 30s without revocation delay", func(t *testing.T) {
		t.Parallel()
		app := &v1alpha1.AccessApplication{
			ObjectMeta: metav1.ObjectMeta{Name: "unbound-app", Namespace: "apps", Generation: 1},
		}
		kube := fakeclient.NewClientBuilder().WithScheme(scheme).WithStatusSubresource(&v1alpha1.AccessApplication{}).WithObjects(app).Build()
		r := &AccessApplicationReconciler{Client: kube, Scheme: scheme}
		pollErr := newPollWaitFault(faults.ClassInvalid, "TargetNotFound", externalRefNotFoundRequeue, testCloudflareStatusError(http.StatusNotFound), "missing ext")
		res, err := r.finishAccessApplicationDependencyFailure(ctx, app, accessApplicationContext{}, pollErr, lkgEvaluationOptions{}, false)
		if err != nil || res.RequeueAfter != externalRefNotFoundRequeue {
			t.Fatalf("got res=%+v err=%v, want RequeueAfter=%v nil", res, err, externalRefNotFoundRequeue)
		}
	})
}

func TestDeviceSettingsAndWARPConnectorDispositionConsistency(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	now := time.Date(2026, time.September, 14, 15, 0, 0, 0, time.UTC)
	scheme := dispositionScheme(t)

	t.Run("DeviceSettings unready account is watch-wait while unverified secret polls at 5s", func(t *testing.T) {
		t.Parallel()
		unreadyAcct := dispositionAccount("account", "10", false, v1alpha1.GrantPermissionAllowed)
		tokenSecret := &corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{Name: "api-token", Namespace: "tenant-a", ResourceVersion: "10"},
			Data:       map[string][]byte{"token": []byte("api-token")},
		}
		ds := &v1alpha1.DeviceSettings{
			ObjectMeta: metav1.ObjectMeta{Name: "ds", Namespace: "tenant-a", Generation: 1, Finalizers: []string{v1alpha1.DeviceSettingsFinalizer}},
			Spec:       v1alpha1.DeviceSettingsSpec{AccountRef: corev1.LocalObjectReference{Name: "account"}},
		}
		kube := fakeclient.NewClientBuilder().WithScheme(scheme).WithStatusSubresource(&v1alpha1.DeviceSettings{}, &v1alpha1.CloudflareAccount{}).
			WithObjects(append(dispositionBaseObjects(unreadyAcct, tokenSecret), ds)...).Build()
		r := &DeviceSettingsReconciler{
			Client: kube, APIReader: kube, Scheme: scheme,
			NewCloudflareClient: func(string, string) (flarecloudflare.DeviceSettingsAPI, error) {
				return nil, errors.New("unexpected CF client")
			},
			Now: func() time.Time { return now },
		}
		res, err := r.Reconcile(ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(ds)})
		if err != nil || res.RequeueAfter != 0 {
			t.Fatalf("unready account got res=%+v err=%v, want zero watch-wait", res, err)
		}

		// Verified account with unverified Secret revision polls at privateNetworkRequeue (5s).
		if err := kube.Get(ctx, types.NamespacedName{Name: "account"}, unreadyAcct); err != nil {
			t.Fatal(err)
		}
		unreadyAcct.Status = dispositionAccount("account", "stale", true, v1alpha1.GrantPermissionAllowed).Status
		if err := kube.Status().Update(ctx, unreadyAcct); err != nil {
			t.Fatal(err)
		}
		res, err = r.Reconcile(ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(ds)})
		if err != nil || res.RequeueAfter != privateNetworkRequeue {
			t.Fatalf("unverified secret got res=%+v err=%v, want RequeueAfter=%v nil", res, err, privateNetworkRequeue)
		}
	})

	t.Run("WARPConnector ObserveOnly 404 polls 30s and unready account is watch-wait", func(t *testing.T) {
		t.Parallel()
		unreadyAcct := dispositionAccount("account", "10", false, v1alpha1.GrantPermissionAllowed)
		tokenSecret := &corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{Name: "api-token", Namespace: "tenant-a", ResourceVersion: "10"},
			Data:       map[string][]byte{"token": []byte("api-token")},
		}
		wc := &v1alpha1.WARPConnector{
			ObjectMeta: metav1.ObjectMeta{Name: "wc", Namespace: "tenant-a", Generation: 1, Finalizers: []string{v1alpha1.WARPConnectorFinalizer}},
			Spec: v1alpha1.WARPConnectorSpec{
				AccountRef:       corev1.LocalObjectReference{Name: "account"},
				Name:             "wc",
				ManagementPolicy: v1alpha1.ManagementPolicyObserveOnly,
				ExternalRef:      &v1alpha1.WARPConnectorExternalReference{TunnelID: "missing-wc"},
			},
		}
		kube := fakeclient.NewClientBuilder().WithScheme(scheme).WithStatusSubresource(&v1alpha1.WARPConnector{}, &v1alpha1.CloudflareAccount{}).
			WithObjects(append(dispositionBaseObjects(unreadyAcct, tokenSecret), wc)...).Build()
		r := &WARPConnectorReconciler{
			Client: kube, Scheme: scheme,
			NewCloudflareClient: func(string, string) (flarecloudflare.WARPConnectorAPI, error) {
				return &observeNotFoundWARPConnectorAPI{
					fakeWARPConnectorCloudflare: newFakeWARPConnectorCloudflare(),
					getErr:                      testCloudflareStatusError(http.StatusNotFound),
				}, nil
			},
			Now: func() time.Time { return now },
		}
		res, err := r.Reconcile(ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(wc)})
		if err != nil || res.RequeueAfter != 0 {
			t.Fatalf("unready account got res=%+v err=%v, want zero watch-wait", res, err)
		}

		if err := kube.Get(ctx, types.NamespacedName{Name: "account"}, unreadyAcct); err != nil {
			t.Fatal(err)
		}
		unreadyAcct.Status = dispositionAccount("account", tokenSecret.ResourceVersion, true, v1alpha1.GrantPermissionAllowed).Status
		if err := kube.Status().Update(ctx, unreadyAcct); err != nil {
			t.Fatal(err)
		}
		res, err = r.Reconcile(ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(wc)})
		if err != nil || res.RequeueAfter != externalRefNotFoundRequeue {
			t.Fatalf("ObserveOnly 404 got res=%+v err=%v, want RequeueAfter=%v nil", res, err, externalRefNotFoundRequeue)
		}
		var latest v1alpha1.WARPConnector
		if err := kube.Get(ctx, client.ObjectKeyFromObject(wc), &latest); err != nil {
			t.Fatal(err)
		}
		acc := meta.FindStatusCondition(latest.Status.Conditions, v1alpha1.WARPConnectorConditionAccepted)
		if acc == nil || acc.Status != metav1.ConditionFalse || acc.Reason != "TargetNotFound" {
			t.Fatalf("ObserveOnly 404 Accepted condition = %#v, want TargetNotFound", acc)
		}
	})

	t.Run("WARPConnector missing failover client polls at warpConnectorRequeue", func(t *testing.T) {
		t.Parallel()
		r := &WARPConnectorReconciler{Now: func() time.Time { return now }}
		_, err := r.ensureFailover(ctx, nil, &v1alpha1.WARPConnector{
			Spec: v1alpha1.WARPConnectorSpec{
				Failover: &v1alpha1.WARPConnectorFailoverRequest{ClientID: "c-1", RequestID: "req-1"},
			},
		}, "t-1", nil)
		reason, disp, poll := classifyReconcileError(err, "")
		if reason != "Pending" || disp != dispositionWaitPoll || poll != warpConnectorRequeue {
			t.Fatalf("missing failover client got (%q, %v, %v), err=%v", reason, disp, poll, err)
		}
	})
}
