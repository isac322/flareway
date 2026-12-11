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
	"sync/atomic"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	fakeclient "sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	v1alpha1 "github.com/isac322/flareway/api/v1alpha1"
	flarecloudflare "github.com/isac322/flareway/internal/cloudflare"
)

type cleanupDispositionOrgAPI struct {
	flarecloudflare.OrganizationAPI
	customPageErr error
}

func (a cleanupDispositionOrgAPI) GetAccessCustomPage(context.Context, string) (flarecloudflare.AccessCustomPage, error) {
	return flarecloudflare.AccessCustomPage{}, a.customPageErr
}

type cleanupDispositionGatewayPolicyAPI struct {
	*fakeGlobalGatewayCloudflare
	getRuleErr error
}

func (a cleanupDispositionGatewayPolicyAPI) GetGatewayRule(context.Context, string) (flarecloudflare.GatewayRule, error) {
	return flarecloudflare.GatewayRule{}, a.getRuleErr
}

func TestPrivateAndGlobalBlockedDeleteDispositionAndNoOpPatch(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	scheme := dispositionScheme(t)
	now := time.Date(2026, time.December, 10, 11, 0, 0, 0, time.UTC)

	type deleteSpec struct {
		name          string
		finalizer     string
		wantReason    string
		wantReadyReas string
		wantRequeue   time.Duration
		newDeleting   func() client.Object
		statusSubres  client.Object
		newReconciler func(client.Client) reconcile.Reconciler
		conditions    func(client.Object) []metav1.Condition
	}

	specs := []deleteSpec{
		{
			name:          "NetworkRoute",
			finalizer:     v1alpha1.NetworkRouteFinalizer,
			wantReason:    "Conflict",
			wantReadyReas: "CleanupBlocked",
			wantRequeue:   privateNetworkRequeue,
			statusSubres:  &v1alpha1.NetworkRoute{},
			newDeleting: func() client.Object {
				return &v1alpha1.NetworkRoute{
					ObjectMeta: metav1.ObjectMeta{Name: "nr", Namespace: "tenant-a", Generation: 1, Finalizers: []string{v1alpha1.NetworkRouteFinalizer}},
					Spec: v1alpha1.NetworkRouteSpec{
						AccountRef:       corev1.LocalObjectReference{Name: "account"},
						Network:          "10.1.0.0/16",
						TunnelRef:        v1alpha1.TunnelReference{Kind: v1alpha1.TunnelReferenceKindCloudflareTunnel, Name: "tun"},
						ManagementPolicy: v1alpha1.ManagementPolicyManaged,
						DeletionPolicy:   v1alpha1.DeletionPolicyDelete,
					},
					Status: v1alpha1.NetworkRouteStatus{RouteID: "nr-1", OwnershipVerified: true},
				}
			},
			newReconciler: func(c client.Client) reconcile.Reconciler {
				api := newFakePrivateNetworkCloudflare()
				api.putNetworkRoute(flarecloudflare.NetworkRoute{ID: "nr-1", Network: "10.1.0.0/16", Comment: "foreign-owner"})
				return &NetworkRouteReconciler{Client: c, Scheme: scheme, NewCloudflareClient: api.Client, Now: func() time.Time { return now }}
			},
			conditions: func(o client.Object) []metav1.Condition { return o.(*v1alpha1.NetworkRoute).Status.Conditions },
		},
		{
			name:          "HostnameRoute",
			finalizer:     v1alpha1.HostnameRouteFinalizer,
			wantReason:    "Conflict",
			wantReadyReas: "CleanupBlocked",
			wantRequeue:   privateNetworkRequeue,
			statusSubres:  &v1alpha1.HostnameRoute{},
			newDeleting: func() client.Object {
				return &v1alpha1.HostnameRoute{
					ObjectMeta: metav1.ObjectMeta{Name: "hr", Namespace: "tenant-a", Generation: 1, Finalizers: []string{v1alpha1.HostnameRouteFinalizer}},
					Spec: v1alpha1.HostnameRouteSpec{
						AccountRef:       corev1.LocalObjectReference{Name: "account"},
						Hostname:         "db.internal",
						TunnelRef:        v1alpha1.TunnelReference{Kind: v1alpha1.TunnelReferenceKindCloudflareTunnel, Name: "tun"},
						ManagementPolicy: v1alpha1.ManagementPolicyManaged,
						DeletionPolicy:   v1alpha1.DeletionPolicyDelete,
					},
					Status: v1alpha1.HostnameRouteStatus{RouteID: "hr-1", OwnershipVerified: true},
				}
			},
			newReconciler: func(c client.Client) reconcile.Reconciler {
				api := newFakePrivateNetworkCloudflare()
				api.putHostnameRoute(flarecloudflare.HostnameRoute{ID: "hr-1", Hostname: "db.internal", Comment: "foreign-owner"})
				return &HostnameRouteReconciler{Client: c, Scheme: scheme, NewCloudflareClient: api.Client, Now: func() time.Time { return now }}
			},
			conditions: func(o client.Object) []metav1.Condition { return o.(*v1alpha1.HostnameRoute).Status.Conditions },
		},
		{
			name:          "VirtualNetwork",
			finalizer:     v1alpha1.VirtualNetworkFinalizer,
			wantReason:    "Conflict",
			wantReadyReas: "CleanupBlocked",
			wantRequeue:   privateNetworkRequeue,
			statusSubres:  &v1alpha1.VirtualNetwork{},
			newDeleting: func() client.Object {
				return &v1alpha1.VirtualNetwork{
					ObjectMeta: metav1.ObjectMeta{Name: "vnet", Namespace: "tenant-a", Generation: 1, Finalizers: []string{v1alpha1.VirtualNetworkFinalizer}},
					Spec: v1alpha1.VirtualNetworkSpec{
						AccountRef:       corev1.LocalObjectReference{Name: "account"},
						Name:             "vnet",
						ManagementPolicy: v1alpha1.ManagementPolicyManaged,
						DeletionPolicy:   v1alpha1.DeletionPolicyDelete,
					},
					Status: v1alpha1.VirtualNetworkStatus{VirtualNetworkID: "vnet-1", OwnershipVerified: true},
				}
			},
			newReconciler: func(c client.Client) reconcile.Reconciler {
				api := newFakePrivateNetworkCloudflare()
				api.putVirtualNetwork(flarecloudflare.VirtualNetwork{ID: "vnet-1", Name: "vnet", Comment: "foreign-owner"})
				return &VirtualNetworkReconciler{Client: c, Scheme: scheme, NewCloudflareClient: api.Client, Now: func() time.Time { return now }}
			},
			conditions: func(o client.Object) []metav1.Condition { return o.(*v1alpha1.VirtualNetwork).Status.Conditions },
		},
		{
			name:          "WARPConnector",
			finalizer:     v1alpha1.WARPConnectorFinalizer,
			wantReason:    "Conflict",
			wantReadyReas: "CleanupBlocked",
			statusSubres:  &v1alpha1.WARPConnector{},
			newDeleting: func() client.Object {
				return &v1alpha1.WARPConnector{
					ObjectMeta: metav1.ObjectMeta{Name: "warp", Namespace: "tenant-a", Generation: 1, Finalizers: []string{v1alpha1.WARPConnectorFinalizer}},
					Spec: v1alpha1.WARPConnectorSpec{
						AccountRef:     corev1.LocalObjectReference{Name: "account"},
						Name:           "warp",
						DeletionPolicy: v1alpha1.DeletionPolicyDelete,
					},
					Status: v1alpha1.WARPConnectorStatus{TunnelID: "warp-1", OwnershipVerified: true},
				}
			},
			newReconciler: func(c client.Client) reconcile.Reconciler {
				remote := newFakeWARPConnectorCloudflare()
				return &WARPConnectorReconciler{
					Client: c, Scheme: scheme, Now: func() time.Time { return now },
					NewCloudflareClient: func(string, string) (flarecloudflare.WARPConnectorAPI, error) { return remote, nil },
				}
			},
			conditions: func(o client.Object) []metav1.Condition { return o.(*v1alpha1.WARPConnector).Status.Conditions },
		},
		{
			name:          "ZeroTrustList",
			finalizer:     v1alpha1.ZeroTrustListFinalizer,
			wantReason:    "RefNotPermitted",
			wantReadyReas: "CleanupBlocked",
			statusSubres:  &v1alpha1.ZeroTrustList{},
			newDeleting: func() client.Object {
				return &v1alpha1.ZeroTrustList{
					ObjectMeta: metav1.ObjectMeta{Name: "ztl", Namespace: "tenant-a", Generation: 1, Finalizers: []string{v1alpha1.ZeroTrustListFinalizer}},
					Spec: v1alpha1.ZeroTrustListSpec{
						AccountRef:       corev1.LocalObjectReference{Name: "account"},
						Name:             "ztl",
						Type:             v1alpha1.ZeroTrustListTypeIP,
						ManagementPolicy: v1alpha1.ManagementPolicyManaged,
						DeletionPolicy:   v1alpha1.DeletionPolicyDelete,
					},
					Status: v1alpha1.ZeroTrustListStatus{ListID: "list-1", OwnershipVerified: true},
				}
			},
			newReconciler: func(c client.Client) reconcile.Reconciler {
				api := newFakeGlobalGatewayCloudflare()
				return &ZeroTrustListReconciler{
					Client: c, APIReader: c, Scheme: scheme, Now: func() time.Time { return now },
					NewCloudflareClient: func(string, string) (flarecloudflare.GatewayAPI, error) { return api, nil },
				}
			},
			conditions: func(o client.Object) []metav1.Condition { return o.(*v1alpha1.ZeroTrustList).Status.Conditions },
		},
		{
			name:          "ZeroTrustGatewayPolicy",
			finalizer:     v1alpha1.ZeroTrustGatewayPolicyFinalizer,
			wantReason:    "RefNotPermitted",
			wantReadyReas: "CleanupBlocked",
			statusSubres:  &v1alpha1.ZeroTrustGatewayPolicy{},
			newDeleting: func() client.Object {
				return &v1alpha1.ZeroTrustGatewayPolicy{
					ObjectMeta: metav1.ObjectMeta{Name: "gwp", Namespace: "tenant-a", Generation: 1, Finalizers: []string{v1alpha1.ZeroTrustGatewayPolicyFinalizer}},
					Spec: v1alpha1.ZeroTrustGatewayPolicySpec{
						AccountRef:       corev1.LocalObjectReference{Name: "account"},
						Name:             "gwp",
						Action:           "block",
						Filters:          []v1alpha1.ZeroTrustGatewayFilter{v1alpha1.ZeroTrustGatewayFilterDNS},
						Traffic:          "dns.fqdn == \"bad.example.com\"",
						ManagementPolicy: v1alpha1.ManagementPolicyManaged,
						DeletionPolicy:   v1alpha1.DeletionPolicyDelete,
					},
					Status: v1alpha1.ZeroTrustGatewayPolicyStatus{RuleID: "rule-1", OwnershipVerified: true},
				}
			},
			newReconciler: func(c client.Client) reconcile.Reconciler {
				api := newFakeGlobalGatewayCloudflare()
				return &ZeroTrustGatewayPolicyReconciler{
					Client: c, APIReader: c, Scheme: scheme, Now: func() time.Time { return now },
					NewCloudflareClient: func(string, string) (flarecloudflare.GatewayAPI, error) { return api, nil },
				}
			},
			conditions: func(o client.Object) []metav1.Condition {
				return o.(*v1alpha1.ZeroTrustGatewayPolicy).Status.Conditions
			},
		},
		{
			name:          "DeviceProfile_missing_account_delete",
			finalizer:     v1alpha1.DeviceProfileFinalizer,
			wantReason:    "InvalidAccountRef",
			wantReadyReas: "InvalidAccountRef",
			statusSubres:  &v1alpha1.DeviceProfile{},
			newDeleting: func() client.Object {
				return &v1alpha1.DeviceProfile{
					ObjectMeta: metav1.ObjectMeta{Name: "dp", Namespace: "tenant-a", Generation: 1, Finalizers: []string{v1alpha1.DeviceProfileFinalizer}},
					Spec: v1alpha1.DeviceProfileSpec{
						AccountRef:       corev1.LocalObjectReference{Name: "missing-account"},
						SplitTunnel:      v1alpha1.DeviceProfileSplitTunnel{Mode: v1alpha1.DeviceProfileSplitTunnelModeInclude},
						ManagementPolicy: v1alpha1.ManagementPolicyManaged,
						DeletionPolicy:   v1alpha1.DeletionPolicyDelete,
						Profile:          v1alpha1.DeviceProfileTarget{Kind: v1alpha1.DeviceProfileKindCustom},
					},
					Status: v1alpha1.DeviceProfileStatus{ProfileID: "dp-1", OwnershipVerified: true},
				}
			},
			newReconciler: func(c client.Client) reconcile.Reconciler {
				api := newFakeDeviceProfileCloudflare()
				return &DeviceProfileReconciler{
					Client: c, APIReader: c, Scheme: scheme,
					NewCloudflareClient: func(string, string) (flarecloudflare.DeviceProfileAPI, error) { return api, nil },
				}
			},
			conditions: func(o client.Object) []metav1.Condition { return o.(*v1alpha1.DeviceProfile).Status.Conditions },
		},
	}

	for _, spec := range specs {
		spec := spec
		t.Run(spec.name, func(t *testing.T) {
			t.Parallel()
			account := dispositionAccount("account", "10", true, v1alpha1.GrantPermissionDenied)
			tokenSecret := &corev1.Secret{
				ObjectMeta: metav1.ObjectMeta{Name: "api-token", Namespace: "tenant-a", ResourceVersion: "10"},
				Data:       map[string][]byte{"token": []byte("api-token")},
			}
			obj := spec.newDeleting()

			var statusPatches atomic.Int32
			kube := fakeclient.NewClientBuilder().WithScheme(scheme).WithStatusSubresource(spec.statusSubres).
				WithInterceptorFuncs(interceptor.Funcs{
					SubResourcePatch: func(ctx context.Context, c client.Client, sub string, o client.Object, patch client.Patch, opts ...client.SubResourcePatchOption) error {
						if sub == "status" {
							statusPatches.Add(1)
						}
						return c.SubResource(sub).Patch(ctx, o, patch, opts...)
					},
				}).WithObjects(append(dispositionBaseObjects(account, tokenSecret), obj)...).Build()

			if err := kube.Delete(ctx, obj); err != nil {
				t.Fatal(err)
			}
			r := spec.newReconciler(kube)
			req := ctrl.Request{NamespacedName: client.ObjectKeyFromObject(obj)}

			res, err := r.Reconcile(ctx, req)
			if err != nil || res.RequeueAfter != spec.wantRequeue {
				t.Fatalf("first blocked delete res=%+v err=%v, want RequeueAfter=%v nil (no backoff)", res, err, spec.wantRequeue)
			}
			if statusPatches.Load() != 1 {
				t.Fatalf("first blocked delete status patch count = %d, want 1", statusPatches.Load())
			}

			stored := spec.newDeleting()
			if err := kube.Get(ctx, req.NamespacedName, stored); err != nil {
				t.Fatal(err)
			}
			if !controllerutil.ContainsFinalizer(stored, spec.finalizer) {
				t.Fatalf("finalizer %q was removed despite blocked delete", spec.finalizer)
			}
			blocked := meta.FindStatusCondition(spec.conditions(stored), "CleanupBlocked")
			if blocked == nil || blocked.Status != metav1.ConditionTrue || blocked.Reason != spec.wantReason {
				t.Fatalf("CleanupBlocked = %#v, want True/%s", blocked, spec.wantReason)
			}
			ready := meta.FindStatusCondition(spec.conditions(stored), "Ready")
			if ready == nil || ready.Status != metav1.ConditionFalse || ready.Reason != spec.wantReadyReas {
				t.Fatalf("Ready = %#v, want False/%s", ready, spec.wantReadyReas)
			}

			// Re-reconcile identical blocked state: no-op guard must avoid redundant status patch.
			res2, err2 := r.Reconcile(ctx, req)
			if err2 != nil || res2.RequeueAfter != spec.wantRequeue {
				t.Fatalf("second blocked delete res=%+v err=%v, want RequeueAfter=%v nil", res2, err2, spec.wantRequeue)
			}
			if statusPatches.Load() != 1 {
				t.Fatalf("re-reconcile bumped status patches to %d, want no-op guard to stay at 1", statusPatches.Load())
			}
		})
	}
}

func TestCloudflareTunnelDeleteAccountLookupDisposition(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	scheme := dispositionScheme(t)
	now := time.Date(2026, time.December, 10, 11, 0, 0, 0, time.UTC)

	for _, is500 := range []bool{false, true} {
		name := "account_not_found_no_backoff"
		if is500 {
			name = "account_500_retries"
		}
		is500 := is500
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			tunnel := &v1alpha1.CloudflareTunnel{
				ObjectMeta: metav1.ObjectMeta{
					Name:        "tun",
					Namespace:   "tenant-a",
					Generation:  1,
					Finalizers:  []string{v1alpha1.CloudflareTunnelFinalizer},
					Annotations: map[string]string{v1alpha1.CloudflareTunnelTeardownAnnotation: "true"},
				},
				Spec: v1alpha1.CloudflareTunnelSpec{
					AccountRef:       corev1.LocalObjectReference{Name: "missing-account"},
					ManagementPolicy: v1alpha1.ManagementPolicyManaged,
					DeletionPolicy:   v1alpha1.DeletionPolicyDelete,
				},
				Status: v1alpha1.CloudflareTunnelStatus{TunnelID: "tun-1", OwnershipVerified: true},
			}
			builder := fakeclient.NewClientBuilder().WithScheme(scheme).WithStatusSubresource(&v1alpha1.CloudflareTunnel{}).
				WithObjects(append(dispositionBaseObjects(nil, nil), tunnel)...)
			if is500 {
				builder = builder.WithInterceptorFuncs(interceptor.Funcs{
					Get: func(ctx context.Context, c client.WithWatch, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
						if _, ok := obj.(*v1alpha1.CloudflareAccount); ok {
							return apierrors.NewInternalError(errors.New("transient account Get error"))
						}
						return c.Get(ctx, key, obj, opts...)
					},
				})
			}
			kube := builder.Build()
			if err := kube.Delete(ctx, tunnel); err != nil {
				t.Fatal(err)
			}
			factory := newFakeTunnelCloudflareFactory()
			r := &CloudflareTunnelReconciler{
				Client: kube, APIReader: kube, Scheme: scheme,
				NewCloudflareClient: factory.Client, Now: func() time.Time { return now },
			}
			res, err := r.Reconcile(ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(tunnel)})
			if is500 {
				if err == nil {
					t.Fatal("expected transient K8s account Get error on delete to return err != nil")
				}
			} else if err != nil || res.RequeueAfter != 0 {
				t.Fatalf("expected NotFound account on delete to wait on watch without backoff, got res=%+v err=%v", res, err)
			}
			var stored v1alpha1.CloudflareTunnel
			if err := kube.Get(ctx, client.ObjectKeyFromObject(tunnel), &stored); err != nil {
				t.Fatal(err)
			}
			blocked := meta.FindStatusCondition(stored.Status.Conditions, v1alpha1.CloudflareTunnelConditionCleanupBlocked)
			if blocked == nil || blocked.Status != metav1.ConditionTrue || blocked.Reason != "CredentialsUnavailable" {
				t.Fatalf("CleanupBlocked = %#v, want True/CredentialsUnavailable", blocked)
			}
		})
	}
}

func TestZeroTrustOrganizationAndGatewayPolicyAndSecretRVContracts(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	scheme := dispositionScheme(t)
	now := time.Date(2026, time.December, 10, 11, 0, 0, 0, time.UTC)

	t.Run("ZeroTrustOrganization_external_page_404_polls_30s", func(t *testing.T) {
		t.Parallel()
		account := dispositionAccount("account", "10", true, v1alpha1.GrantPermissionAllowed)
		tokenSecret := &corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{Name: "api-token", Namespace: "tenant-a", ResourceVersion: "10"},
			Data:       map[string][]byte{"token": []byte("api-token")},
		}
		org := &v1alpha1.ZeroTrustOrganization{
			ObjectMeta: metav1.ObjectMeta{Name: "org", Namespace: "tenant-a", Generation: 1, Finalizers: []string{v1alpha1.ZeroTrustOrganizationFinalizer}},
			Spec: v1alpha1.ZeroTrustOrganizationSpec{
				AccountRef: corev1.LocalObjectReference{Name: "account"},
				CustomPages: &v1alpha1.ZeroTrustOrganizationCustomPageReferences{
					Forbidden: &v1alpha1.AccessObjectReference{ExternalID: "ext-page-404"},
				},
			},
		}
		kube := fakeclient.NewClientBuilder().WithScheme(scheme).WithStatusSubresource(&v1alpha1.ZeroTrustOrganization{}).
			WithObjects(append(dispositionBaseObjects(account, tokenSecret), org)...).Build()
		r := &ZeroTrustOrganizationReconciler{
			Client: kube, APIReader: kube, Scheme: scheme, Now: func() time.Time { return now },
			NewCloudflareClient: func(string, string) (flarecloudflare.OrganizationAPI, error) {
				return cleanupDispositionOrgAPI{customPageErr: testCloudflareStatusError(http.StatusNotFound)}, nil
			},
		}
		res, err := r.Reconcile(ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(org)})
		if err != nil || res.RequeueAfter != externalRefNotFoundRequeue {
			t.Fatalf("res=%+v err=%v, want RequeueAfter=%v nil", res, err, externalRefNotFoundRequeue)
		}
	})

	t.Run("ZeroTrustOrganization_transient_CF_503_preserves_Accepted_LKG_and_retries", func(t *testing.T) {
		t.Parallel()
		account := dispositionAccount("account", "10", true, v1alpha1.GrantPermissionAllowed)
		tokenSecret := &corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{Name: "api-token", Namespace: "tenant-a", ResourceVersion: "10"},
			Data:       map[string][]byte{"token": []byte("api-token")},
		}
		org := &v1alpha1.ZeroTrustOrganization{
			ObjectMeta: metav1.ObjectMeta{Name: "org", Namespace: "tenant-a", Generation: 1, Finalizers: []string{v1alpha1.ZeroTrustOrganizationFinalizer}},
			Spec: v1alpha1.ZeroTrustOrganizationSpec{
				AccountRef: corev1.LocalObjectReference{Name: "account"},
				CustomPages: &v1alpha1.ZeroTrustOrganizationCustomPageReferences{
					Forbidden: &v1alpha1.AccessObjectReference{ExternalID: "ext-page-503"},
				},
			},
			Status: v1alpha1.ZeroTrustOrganizationStatus{
				ObservedGeneration: 1,
				Conditions: []metav1.Condition{
					{Type: v1alpha1.ZeroTrustOrganizationConditionAccepted, Status: metav1.ConditionTrue, Reason: "Ready", ObservedGeneration: 1, LastTransitionTime: metav1.NewTime(now)},
					{Type: v1alpha1.ZeroTrustOrganizationConditionReady, Status: metav1.ConditionTrue, Reason: "Ready", ObservedGeneration: 1, LastTransitionTime: metav1.NewTime(now)},
				},
			},
		}
		kube := fakeclient.NewClientBuilder().WithScheme(scheme).WithStatusSubresource(&v1alpha1.ZeroTrustOrganization{}).
			WithObjects(append(dispositionBaseObjects(account, tokenSecret), org)...).Build()
		r := &ZeroTrustOrganizationReconciler{
			Client: kube, APIReader: kube, Scheme: scheme, Now: func() time.Time { return now },
			NewCloudflareClient: func(string, string) (flarecloudflare.OrganizationAPI, error) {
				return cleanupDispositionOrgAPI{customPageErr: testCloudflareStatusError(http.StatusServiceUnavailable)}, nil
			},
		}
		if _, err := r.Reconcile(ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(org)}); err == nil {
			t.Fatal("expected transient 503 custom page error to retry with err != nil")
		}
		var stored v1alpha1.ZeroTrustOrganization
		if err := kube.Get(ctx, client.ObjectKeyFromObject(org), &stored); err != nil {
			t.Fatal(err)
		}
		if accepted := meta.FindStatusCondition(stored.Status.Conditions, v1alpha1.ZeroTrustOrganizationConditionAccepted); accepted == nil || accepted.Status != metav1.ConditionTrue {
			t.Fatalf("Accepted = %#v, want preserved True on transient CF outage", accepted)
		}
	})

	t.Run("ZeroTrustGatewayPolicy_transient_GetGatewayRule_on_delete_patches_CleanupBlocked_and_retries", func(t *testing.T) {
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
				Name:             "gwp",
				Action:           "block",
				Filters:          []v1alpha1.ZeroTrustGatewayFilter{v1alpha1.ZeroTrustGatewayFilterDNS},
				Traffic:          "dns.fqdn == \"bad.example.com\"",
				ManagementPolicy: v1alpha1.ManagementPolicyManaged,
				DeletionPolicy:   v1alpha1.DeletionPolicyDelete,
			},
			Status: v1alpha1.ZeroTrustGatewayPolicyStatus{RuleID: "rule-1", OwnershipVerified: true},
		}
		kube := fakeclient.NewClientBuilder().WithScheme(scheme).WithStatusSubresource(&v1alpha1.ZeroTrustGatewayPolicy{}).
			WithObjects(append(dispositionBaseObjects(account, tokenSecret), policy)...).Build()
		if err := kube.Delete(ctx, policy); err != nil {
			t.Fatal(err)
		}
		r := &ZeroTrustGatewayPolicyReconciler{
			Client: kube, APIReader: kube, Scheme: scheme, Now: func() time.Time { return now },
			NewCloudflareClient: func(string, string) (flarecloudflare.GatewayAPI, error) {
				return cleanupDispositionGatewayPolicyAPI{
					fakeGlobalGatewayCloudflare: newFakeGlobalGatewayCloudflare(),
					getRuleErr:                  testCloudflareStatusError(http.StatusServiceUnavailable),
				}, nil
			},
		}
		if _, err := r.Reconcile(ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(policy)}); err == nil {
			t.Fatal("expected transient GetGatewayRule error on delete to retry")
		}
		var stored v1alpha1.ZeroTrustGatewayPolicy
		if err := kube.Get(ctx, client.ObjectKeyFromObject(policy), &stored); err != nil {
			t.Fatal(err)
		}
		if blocked := meta.FindStatusCondition(stored.Status.Conditions, "CleanupBlocked"); blocked == nil || blocked.Status != metav1.ConditionTrue || blocked.Reason != "RemoteError" {
			t.Fatalf("CleanupBlocked = %#v, want True/RemoteError", blocked)
		}
	})

	t.Run("NetworkRoute_unverified_Secret_RV_polls_privateNetworkRequeue", func(t *testing.T) {
		t.Parallel()
		account := dispositionAccount("account", "99", true, v1alpha1.GrantPermissionAllowed)
		account.Spec.Grants[0].PrivateRoutes = &v1alpha1.CloudflarePrivateRouteGrant{
			NetworkRouteSelector:  &metav1.LabelSelector{},
			HostnameRouteSelector: &metav1.LabelSelector{},
		}
		tokenSecret := &corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{Name: "api-token", Namespace: "tenant-a", ResourceVersion: "10"},
			Data:       map[string][]byte{"token": []byte("api-token")},
		}
		tunnel := &v1alpha1.CloudflareTunnel{
			ObjectMeta: metav1.ObjectMeta{Name: "tun", Namespace: "tenant-a", Generation: 1},
			Spec: v1alpha1.CloudflareTunnelSpec{
				AccountRef:       corev1.LocalObjectReference{Name: "account"},
				ManagementPolicy: v1alpha1.ManagementPolicyManaged,
			},
			Status: v1alpha1.CloudflareTunnelStatus{
				TunnelID:           "tun-id-1",
				OwnershipVerified:  true,
				ObservedGeneration: 1,
				Conditions: []metav1.Condition{
					{Type: v1alpha1.CloudflareTunnelConditionAccepted, Status: metav1.ConditionTrue, Reason: "Accepted", ObservedGeneration: 1, LastTransitionTime: metav1.NewTime(now)},
					{Type: v1alpha1.CloudflareTunnelConditionTunnelReady, Status: metav1.ConditionTrue, Reason: "TunnelReady", ObservedGeneration: 1, LastTransitionTime: metav1.NewTime(now)},
					{Type: v1alpha1.CloudflareTunnelConditionReady, Status: metav1.ConditionTrue, Reason: "Ready", ObservedGeneration: 1, LastTransitionTime: metav1.NewTime(now)},
				},
			},
		}
		route := &v1alpha1.NetworkRoute{
			ObjectMeta: metav1.ObjectMeta{Name: "nr", Namespace: "tenant-a", Generation: 1, Finalizers: []string{v1alpha1.NetworkRouteFinalizer}},
			Spec: v1alpha1.NetworkRouteSpec{
				AccountRef: corev1.LocalObjectReference{Name: "account"},
				Network:    "10.1.0.0/16",
				TunnelRef:  v1alpha1.TunnelReference{Kind: v1alpha1.TunnelReferenceKindCloudflareTunnel, Name: "tun"},
			},
		}
		kube := fakeclient.NewClientBuilder().WithScheme(scheme).WithStatusSubresource(&v1alpha1.NetworkRoute{}).
			WithObjects(append(dispositionBaseObjects(account, tokenSecret), tunnel, route)...).Build()
		api := newFakePrivateNetworkCloudflare()
		r := &NetworkRouteReconciler{Client: kube, Scheme: scheme, NewCloudflareClient: api.Client, Now: func() time.Time { return now }}
		res, err := r.Reconcile(ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(route)})
		if err != nil || res.RequeueAfter != privateNetworkRequeue {
			t.Fatalf("res=%+v err=%v, want RequeueAfter=%v nil", res, err, privateNetworkRequeue)
		}
	})

	t.Run("HostnameRoute_delete_remote_ownership_conflict_polls_without_backoff", func(t *testing.T) {
		t.Parallel()
		account := dispositionAccount("account", "10", true, v1alpha1.GrantPermissionAllowed)
		tokenSecret := &corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{Name: "api-token", Namespace: "tenant-a", ResourceVersion: "10"},
			Data:       map[string][]byte{"token": []byte("api-token")},
		}
		route := &v1alpha1.HostnameRoute{
			ObjectMeta: metav1.ObjectMeta{Name: "hr", Namespace: "tenant-a", Generation: 1, Finalizers: []string{v1alpha1.HostnameRouteFinalizer}},
			Spec: v1alpha1.HostnameRouteSpec{
				AccountRef:     corev1.LocalObjectReference{Name: "account"},
				Hostname:       "app.private.internal",
				TunnelRef:      v1alpha1.TunnelReference{Kind: v1alpha1.TunnelReferenceKindCloudflareTunnel, Name: "tun"},
				DeletionPolicy: v1alpha1.DeletionPolicyDelete,
			},
			Status: v1alpha1.HostnameRouteStatus{
				RouteID:           "hr-1",
				Hostname:          "app.private.internal",
				TunnelID:          "tun-id-1",
				TunnelType:        v1alpha1.TunnelRemoteTypeCloudflareTunnel,
				OwnershipVerified: true,
			},
		}
		kube := fakeclient.NewClientBuilder().WithScheme(scheme).WithStatusSubresource(&v1alpha1.HostnameRoute{}).
			WithObjects(append(dispositionBaseObjects(account, tokenSecret), route)...).Build()
		if err := kube.Delete(ctx, route); err != nil {
			t.Fatal(err)
		}
		api := newFakePrivateNetworkCloudflare()
		api.putHostnameRoute(flarecloudflare.HostnameRoute{
			ID: "hr-1", Hostname: "app.private.internal", TunnelID: "tun-id-1", Comment: "foreign-owner",
		})
		r := &HostnameRouteReconciler{Client: kube, Scheme: scheme, NewCloudflareClient: api.Client, Now: func() time.Time { return now }}
		res, err := r.Reconcile(ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(route)})
		if err != nil || res.RequeueAfter != privateNetworkRequeue {
			t.Fatalf("remote conflict delete res=%+v err=%v, want RequeueAfter=%v nil", res, err, privateNetworkRequeue)
		}
		var stored v1alpha1.HostnameRoute
		if err := kube.Get(ctx, client.ObjectKeyFromObject(route), &stored); err != nil {
			t.Fatal(err)
		}
		blocked := meta.FindStatusCondition(stored.Status.Conditions, "CleanupBlocked")
		if blocked == nil || blocked.Status != metav1.ConditionTrue || blocked.Reason != "Conflict" {
			t.Fatalf("CleanupBlocked = %#v, want True/Conflict", blocked)
		}
	})
}
