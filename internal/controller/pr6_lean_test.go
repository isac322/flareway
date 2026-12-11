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
	"encoding/json"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	cloudflaresdk "github.com/cloudflare/cloudflare-go/v7"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"

	v1alpha1 "github.com/isac322/flareway/api/v1alpha1"
	flarecloudflare "github.com/isac322/flareway/internal/cloudflare"
)

func newPR6Scheme(t *testing.T) *runtime.Scheme {
	t.Helper()
	scheme := runtime.NewScheme()
	for _, add := range []func(*runtime.Scheme) error{
		clientgoscheme.AddToScheme,
		gatewayv1.Install,
		v1alpha1.AddToScheme,
	} {
		if err := add(scheme); err != nil {
			t.Fatal(err)
		}
	}
	return scheme
}

func pr6RevokedAccount(now time.Time) *v1alpha1.CloudflareAccount {
	return &v1alpha1.CloudflareAccount{
		ObjectMeta: metav1.ObjectMeta{Name: "account", Generation: 2},
		Spec: v1alpha1.CloudflareAccountSpec{
			AccountID: "0123456789abcdef0123456789abcdef",
			Credentials: v1alpha1.CloudflareAccountCredentials{
				APITokenSecretRef: v1alpha1.NamespacedSecretKeyReference{
					Namespace: "platform", Name: "cf-token", Key: "token",
				},
			},
			// Only matches an unrelated namespace so "tenant" is revoked.
			Grants: []v1alpha1.CloudflareAccountGrant{{
				NamespaceSelector: metav1.LabelSelector{MatchLabels: map[string]string{"tenant": "other"}},
				Hostnames:         []string{"*"},
				Zones:             []string{"*"},
				Exposures:         []v1alpha1.Exposure{v1alpha1.ExposurePublic, v1alpha1.ExposurePrivate},
				PlatformObjects:   v1alpha1.GrantPermissionAllowed,
				PrivateRoutes: &v1alpha1.CloudflarePrivateRouteGrant{
					NetworkRouteSelector:  &metav1.LabelSelector{},
					HostnameRouteSelector: &metav1.LabelSelector{},
				},
			}},
		},
		Status: v1alpha1.CloudflareAccountStatus{
			Verified: v1alpha1.CloudflareAccountVerifiedStatus{
				TeamName:   "team",
				AuthDomain: "team.cloudflareaccess.com",
				Zones:      []v1alpha1.CloudflareVerifiedZone{{ID: "zone-1", Name: "example.com"}},
			},
			Conditions: []metav1.Condition{
				{Type: v1alpha1.CloudflareAccountConditionAccepted, Status: metav1.ConditionTrue, Reason: "Accepted", ObservedGeneration: 2, LastTransitionTime: metav1.NewTime(now)},
				{Type: v1alpha1.CloudflareAccountConditionCredentialsValid, Status: metav1.ConditionTrue, Reason: "Verified", ObservedGeneration: 2, LastTransitionTime: metav1.NewTime(now)},
			},
		},
	}
}

func pr6GrantedAccount(now time.Time) *v1alpha1.CloudflareAccount {
	account := pr6RevokedAccount(now)
	account.Spec.Grants[0].NamespaceSelector = metav1.LabelSelector{}
	return account
}

func pr6BaseClusterObjects() []client.Object {
	return []client.Object{
		&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "kube-system", UID: types.UID("cluster-uid")}},
		&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "platform", Labels: map[string]string{"tenant": "platform"}}},
		&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "tenant", Labels: map[string]string{"tenant": "tenant"}}},
		&corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{Namespace: "platform", Name: "cf-token"},
			Data:       map[string][]byte{"token": []byte("test-token")},
		},
	}
}

func TestQA4D1_ActiveAccessApplicationRevocationAfterGrantRevoked(t *testing.T) {
	ctx := context.Background()
	scheme := newPR6Scheme(t)
	now := time.Date(2026, time.November, 30, 8, 0, 0, 0, time.UTC)

	t.Run("verified active AccessApplication completes token revocation after grant revocation", func(t *testing.T) {
		remote := newFakeAccessApplicationCloudflare()
		parentName := "tenant/app"
		ownerTag := accessDigestTag(accessOwnerTagPrefix, flarecloudflare.OwnerTag("cluster-uid", "tenant", "app", types.UID("app-uid")))
		childName := bypassChildApplicationName(parentName, "app.example.com", "/public")
		bypassTag := accessBypassTag(ownerTag, childName)
		remote.PutTag(accessManagedTag)
		remote.PutTag(ownerTag)
		remote.PutTag(bypassTag)
		remote.Put(flarecloudflare.AccessApplication{
			ID: "app-1", Name: parentName, Type: flarecloudflare.AccessApplicationTypeSelfHosted,
			Domain: "app.example.com", Tags: []string{accessManagedTag, ownerTag},
		})
		remote.Put(flarecloudflare.AccessApplication{
			ID: "child-1", Name: childName, Type: flarecloudflare.AccessApplicationTypeSelfHosted,
			Domain: "app.example.com/public", Tags: []string{accessManagedTag, ownerTag, bypassTag},
		})

		tunnel := &v1alpha1.CloudflareTunnel{
			ObjectMeta: metav1.ObjectMeta{Name: "edge", Namespace: "tenant", UID: "tun-uid"},
			Spec: v1alpha1.CloudflareTunnelSpec{
				AccountRef: corev1.LocalObjectReference{Name: "account"},
				Listeners:  []v1alpha1.CloudflareTunnelListener{{Name: "https", Exposure: v1alpha1.ExposurePublic}},
			},
			Status: v1alpha1.CloudflareTunnelStatus{
				TunnelID:          "cf-tun",
				OwnershipVerified: true,
				GatewayRef:        &corev1.LocalObjectReference{Name: "gw"},
				GatewayUID:        "gw-uid",
				ConfigVersion:     v1alpha1.CloudflareTunnelConfigVersion{Desired: 2, Applied: 2},
				Hostnames: []v1alpha1.CloudflareTunnelHostnameStatus{{
					Hostname:          "app.example.com",
					ProtectionDomain:  "pub-app",
					AccessApplication: "tenant/app",
					Guard:             v1alpha1.HostnameGuardBlocked,
					AppliedVersion:    2,
				}},
			},
		}
		gw := &gatewayv1.Gateway{
			ObjectMeta: metav1.ObjectMeta{Name: "gw", Namespace: "tenant", UID: "gw-uid"},
			Spec: gatewayv1.GatewaySpec{
				GatewayClassName: "flareway",
				Infrastructure: &gatewayv1.GatewayInfrastructure{
					ParametersRef: &gatewayv1.LocalParametersReference{
						Group: gatewayv1.Group(v1alpha1.GroupVersion.Group), Kind: "CloudflareTunnel", Name: "edge",
					},
				},
			},
		}
		app := &v1alpha1.AccessApplication{
			ObjectMeta: metav1.ObjectMeta{
				Name: "app", Namespace: "tenant", UID: types.UID("app-uid"), Generation: 1,
				Finalizers: []string{v1alpha1.AccessApplicationFinalizer},
				Annotations: map[string]string{
					accessApplicationRemoteAttemptAnnotation: "true",
					accessApplicationRevocationAnnotation:    `{"claims":[{"tunnel":"edge","protectionDomain":"pub-app","hostname":"app.example.com","baselineVersion":1}]}`,
				},
			},
			Spec: v1alpha1.AccessApplicationSpec{
				AccountRef:       corev1.LocalObjectReference{Name: "account"},
				Type:             v1alpha1.AccessApplicationTypeSelfHosted,
				SelfHosted:       &v1alpha1.AccessSelfHostedApplicationSpec{},
				ManagementPolicy: v1alpha1.ManagementPolicyManaged,
				DeletionPolicy:   v1alpha1.DeletionPolicyDelete,
			},
			Status: v1alpha1.AccessApplicationStatus{
				ApplicationID:     "app-1",
				OwnershipVerified: true,
				Type:              v1alpha1.AccessApplicationTypeSelfHosted,
				Domain:            "app.example.com",
				BypassApplications: []v1alpha1.AccessBypassApplicationStatus{{
					ApplicationID: "child-1", Name: childName, Hostname: "app.example.com", Path: "/public",
				}},
				DataPlanes: []v1alpha1.AccessApplicationDataPlaneStatus{{
					Tunnel: "edge", Listener: "https", ProtectionDomain: "pub-app",
				}},
				Destinations: []v1alpha1.AccessApplicationDestinationStatus{{
					Type: v1alpha1.AccessApplicationDestinationPublic, Hostname: "app.example.com", URI: "app.example.com",
				}},
				Conditions: []metav1.Condition{{
					Type: accessApplicationConditionProgrammed, Status: metav1.ConditionTrue, Reason: "Programmed",
					ObservedGeneration: 1, LastTransitionTime: metav1.NewTime(now),
				}},
			},
		}

		objs := append(pr6BaseClusterObjects(), pr6RevokedAccount(now), tunnel, gw, app)
		kube := accessApplicationTestClientBuilder(scheme).
			WithStatusSubresource(&v1alpha1.AccessApplication{}).
			WithObjects(objs...).
			Build()

		reconciler := &AccessApplicationReconciler{
			Client: kube, APIReader: kube, Scheme: scheme, Now: func() time.Time { return now },
			NewCloudflareClient: func(string, string) (flarecloudflare.AccessAPI, error) { return remote, nil },
		}

		if _, err := reconciler.Reconcile(ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(app)}); err != nil {
			t.Fatalf("Reconcile active verified AccessApplication after grant revocation failed: %v", err)
		}

		calls := remote.Calls()
		if !slices.Contains(calls, "Revoke:app-1") || !slices.Contains(calls, "Revoke:child-1") {
			t.Fatalf("expected token revocation for both parent and bypass child, got calls=%v", calls)
		}
		if slices.Contains(calls, "Delete:app-1") || slices.Contains(calls, "Delete:child-1") {
			t.Fatalf("active AccessApplication must not delete remote apps on grant revocation, got calls=%v", calls)
		}

		var stored v1alpha1.AccessApplication
		if err := kube.Get(ctx, client.ObjectKeyFromObject(app), &stored); err != nil {
			t.Fatal(err)
		}
		if stored.Status.Revocation == nil || !stored.Status.Revocation.Acknowledged || !stored.Status.Revocation.TokensRevoked {
			t.Fatalf("status.revocation = %+v, want Acknowledged=true TokensRevoked=true", stored.Status.Revocation)
		}
		accepted := meta.FindStatusCondition(stored.Status.Conditions, accessApplicationConditionAccepted)
		if accepted == nil || accepted.Status != metav1.ConditionFalse || accepted.Reason != "RefNotPermitted" {
			t.Fatalf("Accepted = %#v, want False/RefNotPermitted", accepted)
		}
	})

	t.Run("unverified or forged active AccessApplication cannot revoke remote tokens after grant revocation", func(t *testing.T) {
		for _, tc := range []struct {
			name              string
			ownershipVerified bool
			remoteTags        []string
			wantZeroCalls     bool
		}{
			{
				name:              "OwnershipVerified=False makes zero remote calls",
				ownershipVerified: false,
				remoteTags:        []string{accessManagedTag, accessDigestTag(accessOwnerTagPrefix, flarecloudflare.OwnerTag("cluster-uid", "tenant", "app", types.UID("app-uid")))},
				wantZeroCalls:     true,
			},
			{
				name:              "forged OwnershipVerified=True without remote ownership marker refuses revocation",
				ownershipVerified: true,
				remoteTags:        []string{"foreign-tag"},
				wantZeroCalls:     false,
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				remote := newFakeAccessApplicationCloudflare()
				remote.Put(flarecloudflare.AccessApplication{
					ID: "victim-1", Name: "other/victim", Type: flarecloudflare.AccessApplicationTypeSelfHosted,
					Domain: "victim.example.com", Tags: tc.remoteTags,
				})
				tunnel := &v1alpha1.CloudflareTunnel{
					ObjectMeta: metav1.ObjectMeta{Name: "edge", Namespace: "tenant", UID: "tun-uid"},
					Spec: v1alpha1.CloudflareTunnelSpec{
						AccountRef: corev1.LocalObjectReference{Name: "account"},
						Listeners:  []v1alpha1.CloudflareTunnelListener{{Name: "https", Exposure: v1alpha1.ExposurePublic}},
					},
					Status: v1alpha1.CloudflareTunnelStatus{
						TunnelID:          "cf-tun",
						OwnershipVerified: true,
						GatewayRef:        &corev1.LocalObjectReference{Name: "gw"},
						GatewayUID:        "gw-uid",
						ConfigVersion:     v1alpha1.CloudflareTunnelConfigVersion{Desired: 2, Applied: 2},
						Hostnames: []v1alpha1.CloudflareTunnelHostnameStatus{{
							Hostname:          "app.example.com",
							ProtectionDomain:  "pub-app",
							AccessApplication: "tenant/app",
							Guard:             v1alpha1.HostnameGuardBlocked,
							AppliedVersion:    2,
						}},
					},
				}
				gw := &gatewayv1.Gateway{
					ObjectMeta: metav1.ObjectMeta{Name: "gw", Namespace: "tenant", UID: "gw-uid"},
					Spec: gatewayv1.GatewaySpec{
						GatewayClassName: "flareway",
						Infrastructure: &gatewayv1.GatewayInfrastructure{
							ParametersRef: &gatewayv1.LocalParametersReference{
								Group: gatewayv1.Group(v1alpha1.GroupVersion.Group), Kind: "CloudflareTunnel", Name: "edge",
							},
						},
					},
				}
				app := &v1alpha1.AccessApplication{
					ObjectMeta: metav1.ObjectMeta{
						Name: "app", Namespace: "tenant", UID: types.UID("app-uid"), Generation: 1,
						Finalizers: []string{v1alpha1.AccessApplicationFinalizer},
						Annotations: map[string]string{
							accessApplicationRemoteAttemptAnnotation: "true",
							accessApplicationRevocationAnnotation:    `{"claims":[{"tunnel":"edge","protectionDomain":"pub-app","hostname":"app.example.com","baselineVersion":1}]}`,
						},
					},
					Spec: v1alpha1.AccessApplicationSpec{
						AccountRef:       corev1.LocalObjectReference{Name: "account"},
						Type:             v1alpha1.AccessApplicationTypeSelfHosted,
						SelfHosted:       &v1alpha1.AccessSelfHostedApplicationSpec{},
						ManagementPolicy: v1alpha1.ManagementPolicyManaged,
						DeletionPolicy:   v1alpha1.DeletionPolicyDelete,
					},
					Status: v1alpha1.AccessApplicationStatus{
						ApplicationID:     "victim-1",
						OwnershipVerified: tc.ownershipVerified,
						DataPlanes: []v1alpha1.AccessApplicationDataPlaneStatus{{
							Tunnel: "edge", Listener: "https", ProtectionDomain: "pub-app",
						}},
					},
				}

				objs := append(pr6BaseClusterObjects(), pr6RevokedAccount(now), tunnel, gw, app)
				kube := accessApplicationTestClientBuilder(scheme).
					WithStatusSubresource(&v1alpha1.AccessApplication{}).
					WithObjects(objs...).
					Build()

				clientCalls := 0
				reconciler := &AccessApplicationReconciler{
					Client: kube, APIReader: kube, Scheme: scheme, Now: func() time.Time { return now },
					NewCloudflareClient: func(string, string) (flarecloudflare.AccessAPI, error) {
						clientCalls++
						return remote, nil
					},
				}

				_, err := reconciler.Reconcile(ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(app)})
				if err == nil {
					t.Fatal("expected error blocking unverified/forged revocation after grant revocation")
				}
				if tc.wantZeroCalls && (clientCalls != 0 || len(remote.Calls()) != 0) {
					t.Fatalf("OwnershipVerified=False must make zero Cloudflare calls, got clientCalls=%d apiCalls=%v", clientCalls, remote.Calls())
				}
				if slices.Contains(remote.Calls(), "Revoke:victim-1") {
					t.Fatalf("forged AccessApplication revoked victim tokens: calls=%v", remote.Calls())
				}
			})
		}
	})
}

func TestQA4D2_PostGrantRevocationVerifiedCleanupAllSixCRDs(t *testing.T) {
	ctx := context.Background()
	scheme := newPR6Scheme(t)
	now := time.Date(2026, time.November, 30, 8, 30, 0, 0, time.UTC)
	deletedAt := metav1.NewTime(now)

	t.Run("1_AccessApplication", func(t *testing.T) {
		t.Run("verified SelfHosted cleans up after grant revocation", func(t *testing.T) {
			remote := newFakeAccessApplicationCloudflare()
			parentName := "tenant/app"
			ownerTag := accessDigestTag(accessOwnerTagPrefix, flarecloudflare.OwnerTag("cluster-uid", "tenant", "app", types.UID("app-uid")))
			remote.PutTag(accessManagedTag)
			remote.PutTag(ownerTag)
			remote.Put(flarecloudflare.AccessApplication{
				ID: "app-1", Name: parentName, Type: flarecloudflare.AccessApplicationTypeSelfHosted,
				Domain: "app.example.com", Tags: []string{accessManagedTag, ownerTag},
			})
			app := &v1alpha1.AccessApplication{
				ObjectMeta: metav1.ObjectMeta{
					Name: "app", Namespace: "tenant", UID: types.UID("app-uid"), Generation: 1,
					DeletionTimestamp: &deletedAt, Finalizers: []string{v1alpha1.AccessApplicationFinalizer},
					Annotations: map[string]string{
						accessApplicationRemoteAttemptAnnotation: "true",
						accessApplicationRevocationAnnotation:    `{"claims":[]}`,
					},
				},
				Spec: v1alpha1.AccessApplicationSpec{
					AccountRef:       corev1.LocalObjectReference{Name: "account"},
					Type:             v1alpha1.AccessApplicationTypeSelfHosted,
					SelfHosted:       &v1alpha1.AccessSelfHostedApplicationSpec{},
					ManagementPolicy: v1alpha1.ManagementPolicyManaged,
					DeletionPolicy:   v1alpha1.DeletionPolicyDelete,
				},
				Status: v1alpha1.AccessApplicationStatus{
					ApplicationID:     "app-1",
					OwnershipVerified: true,
					Type:              v1alpha1.AccessApplicationTypeSelfHosted,
				},
			}
			objs := append(pr6BaseClusterObjects(), pr6RevokedAccount(now), app)
			kube := accessApplicationTestClientBuilder(scheme).WithStatusSubresource(&v1alpha1.AccessApplication{}).WithObjects(objs...).Build()
			reconciler := &AccessApplicationReconciler{
				Client: kube, APIReader: kube, Scheme: scheme, Now: func() time.Time { return now },
				NewCloudflareClient: func(string, string) (flarecloudflare.AccessAPI, error) { return remote, nil },
			}
			if _, err := reconciler.Reconcile(ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(app)}); err != nil {
				t.Fatalf("verified AccessApplication delete failed after grant revocation: %v", err)
			}
			if !slices.Contains(remote.Calls(), "Revoke:app-1") || !slices.Contains(remote.Calls(), "Delete:app-1") {
				t.Fatalf("expected Revoke and Delete for verified app, got calls=%v", remote.Calls())
			}
			if err := kube.Get(ctx, client.ObjectKeyFromObject(app), new(v1alpha1.AccessApplication)); !apierrors.IsNotFound(err) {
				t.Fatalf("expected AccessApplication finalizer removed, got err=%v", err)
			}
		})

		t.Run("verified ProxyEndpoint with checkpoint Secret cleans up after grant revocation", func(t *testing.T) {
			remote := newFakeAccessApplicationCloudflare()
			remote.Put(flarecloudflare.AccessApplication{
				ID: "proxy-1", Name: "tenant/proxy-app", Type: flarecloudflare.AccessApplicationTypeProxyEndpoint,
				Domain: "proxy.example.com",
			})
			app := &v1alpha1.AccessApplication{
				ObjectMeta: metav1.ObjectMeta{
					Name: "proxy-app", Namespace: "tenant", UID: types.UID("proxy-uid"), Generation: 1,
					DeletionTimestamp: &deletedAt, Finalizers: []string{v1alpha1.AccessApplicationFinalizer},
					Annotations: map[string]string{
						accessApplicationRemoteAttemptAnnotation: "true",
						accessApplicationRevocationAnnotation:    `{"claims":[]}`,
					},
				},
				Spec: v1alpha1.AccessApplicationSpec{
					AccountRef:       corev1.LocalObjectReference{Name: "account"},
					Type:             v1alpha1.AccessApplicationTypeProxyEndpoint,
					ProxyEndpoint:    &v1alpha1.AccessProxyEndpointApplicationSpec{},
					ManagementPolicy: v1alpha1.ManagementPolicyManaged,
					DeletionPolicy:   v1alpha1.DeletionPolicyDelete,
				},
				Status: v1alpha1.AccessApplicationStatus{
					ApplicationID:     "proxy-1",
					OwnershipVerified: true,
					Type:              v1alpha1.AccessApplicationTypeProxyEndpoint,
					Domain:            "proxy.example.com",
				},
			}
			payload, err := json.Marshal(accessApplicationProxyCheckpoint{
				ApplicationID: "proxy-1",
				Type:          flarecloudflare.AccessApplicationTypeProxyEndpoint,
				Domain:        "proxy.example.com",
			})
			if err != nil {
				t.Fatal(err)
			}
			controller := true
			checkpoint := &corev1.Secret{
				ObjectMeta: metav1.ObjectMeta{
					Name: proxyEndpointCheckpointName(app.UID), Namespace: app.Namespace,
					OwnerReferences: []metav1.OwnerReference{{
						APIVersion: v1alpha1.GroupVersion.String(), Kind: "AccessApplication",
						Name: app.Name, UID: app.UID, Controller: &controller,
					}},
				},
				Type: corev1.SecretTypeOpaque,
				Data: map[string][]byte{accessApplicationProxyIdentityKey: payload},
			}
			objs := append(pr6BaseClusterObjects(), pr6RevokedAccount(now), app, checkpoint)
			kube := accessApplicationTestClientBuilder(scheme).WithStatusSubresource(&v1alpha1.AccessApplication{}).WithObjects(objs...).Build()
			reconciler := &AccessApplicationReconciler{
				Client: kube, APIReader: kube, Scheme: scheme, Now: func() time.Time { return now },
				NewCloudflareClient: func(string, string) (flarecloudflare.AccessAPI, error) { return remote, nil },
			}
			if _, err := reconciler.Reconcile(ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(app)}); err != nil {
				t.Fatalf("verified ProxyEndpoint AccessApplication delete failed after grant revocation: %v", err)
			}
			if !slices.Contains(remote.Calls(), "Delete:proxy-1") {
				t.Fatalf("expected Delete:proxy-1, got calls=%v", remote.Calls())
			}
			if err := kube.Get(ctx, client.ObjectKeyFromObject(app), new(v1alpha1.AccessApplication)); !apierrors.IsNotFound(err) {
				t.Fatalf("expected ProxyEndpoint AccessApplication finalizer removed, got err=%v", err)
			}
		})

		t.Run("verified ProxyEndpoint retains checkpoint across finalizer retry after grant revocation", func(t *testing.T) {
			remote := newFakeAccessApplicationCloudflare()
			remote.Put(flarecloudflare.AccessApplication{
				ID: "proxy-1", Name: "tenant/proxy", Type: flarecloudflare.AccessApplicationTypeProxyEndpoint, Domain: "proxy.example.com",
			})
			app := &v1alpha1.AccessApplication{
				ObjectMeta: metav1.ObjectMeta{
					Name: "proxy", Namespace: "tenant", UID: types.UID("proxy-retry-uid"), Generation: 1,
					DeletionTimestamp: &deletedAt, Finalizers: []string{v1alpha1.AccessApplicationFinalizer},
					Annotations: map[string]string{
						accessApplicationRemoteAttemptAnnotation: "true",
						accessApplicationRevocationAnnotation:    `{"claims":[]}`,
					},
				},
				Spec: v1alpha1.AccessApplicationSpec{
					AccountRef:       corev1.LocalObjectReference{Name: "account"},
					Type:             v1alpha1.AccessApplicationTypeProxyEndpoint,
					ProxyEndpoint:    &v1alpha1.AccessProxyEndpointApplicationSpec{},
					ManagementPolicy: v1alpha1.ManagementPolicyManaged,
					DeletionPolicy:   v1alpha1.DeletionPolicyDelete,
				},
				Status: v1alpha1.AccessApplicationStatus{
					ApplicationID:     "proxy-1",
					OwnershipVerified: true,
					Type:              v1alpha1.AccessApplicationTypeProxyEndpoint,
					Domain:            "proxy.example.com",
				},
			}
			payload, err := json.Marshal(accessApplicationProxyCheckpoint{
				ApplicationID: "proxy-1",
				Type:          flarecloudflare.AccessApplicationTypeProxyEndpoint,
				Domain:        "proxy.example.com",
			})
			if err != nil {
				t.Fatal(err)
			}
			controller := true
			checkpoint := &corev1.Secret{
				ObjectMeta: metav1.ObjectMeta{
					Name: proxyEndpointCheckpointName(app.UID), Namespace: app.Namespace,
					OwnerReferences: []metav1.OwnerReference{{
						APIVersion: v1alpha1.GroupVersion.String(), Kind: "AccessApplication",
						Name: app.Name, UID: app.UID, Controller: &controller,
					}},
				},
				Type: corev1.SecretTypeOpaque,
				Data: map[string][]byte{accessApplicationProxyIdentityKey: payload},
			}
			account := pr6RevokedAccount(now)
			objs := append(pr6BaseClusterObjects(), account, app, checkpoint)
			kube := accessApplicationTestClientBuilder(scheme).WithStatusSubresource(&v1alpha1.AccessApplication{}).WithObjects(objs...).Build()
			reconciler := &AccessApplicationReconciler{
				Client: kube, APIReader: kube, Scheme: scheme, Now: func() time.Time { return now },
				NewCloudflareClient: func(string, string) (flarecloudflare.AccessAPI, error) { return remote, nil },
			}

			// First pass: delete the remote app and keep the checkpoint Secret so a subsequent retry still has provenance.
			if err := reconciler.deleteManagedProxyEndpointApplicationWithFallback(ctx, remote, account.Spec.AccountID, flarecloudflare.AccessScope{}, app, false); err != nil {
				t.Fatalf("first ProxyEndpoint cleanup failed: %v", err)
			}
			if !slices.Contains(remote.Calls(), "Delete:proxy-1") {
				t.Fatalf("expected Delete:proxy-1, got calls=%v", remote.Calls())
			}
			var retained corev1.Secret
			if err := kube.Get(ctx, types.NamespacedName{Namespace: app.Namespace, Name: proxyEndpointCheckpointName(app.UID)}, &retained); err != nil {
				t.Fatalf("expected checkpoint Secret retained across finalizer retry after grant revocation, got err=%v", err)
			}

			// Retry after remote app is already deleted (404): must still succeed and remove the finalizer.
			if _, err := reconciler.Reconcile(ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(app)}); err != nil {
				t.Fatalf("ProxyEndpoint finalizer retry failed after grant revocation: %v", err)
			}
			if err := kube.Get(ctx, client.ObjectKeyFromObject(app), new(v1alpha1.AccessApplication)); !apierrors.IsNotFound(err) {
				t.Fatalf("expected ProxyEndpoint AccessApplication deleted after retry, got err=%v", err)
			}
		})

		t.Run("verified ProxyEndpoint retains checkpoint when grant is revoked between delete attempt and finalizer retry", func(t *testing.T) {
			remote := newFakeAccessApplicationCloudflare()
			remote.Put(flarecloudflare.AccessApplication{
				ID: "proxy-1", Name: "tenant/proxy", Type: flarecloudflare.AccessApplicationTypeProxyEndpoint, Domain: "proxy.example.com",
			})
			app := &v1alpha1.AccessApplication{
				ObjectMeta: metav1.ObjectMeta{
					Name: "proxy", Namespace: "tenant", UID: types.UID("proxy-grant-race-uid"), Generation: 1,
					DeletionTimestamp: &deletedAt, Finalizers: []string{v1alpha1.AccessApplicationFinalizer},
					Annotations: map[string]string{
						accessApplicationRemoteAttemptAnnotation: "true",
						accessApplicationRevocationAnnotation:    `{"claims":[]}`,
					},
				},
				Spec: v1alpha1.AccessApplicationSpec{
					AccountRef:       corev1.LocalObjectReference{Name: "account"},
					Type:             v1alpha1.AccessApplicationTypeProxyEndpoint,
					ProxyEndpoint:    &v1alpha1.AccessProxyEndpointApplicationSpec{},
					ManagementPolicy: v1alpha1.ManagementPolicyManaged,
					DeletionPolicy:   v1alpha1.DeletionPolicyDelete,
				},
				Status: v1alpha1.AccessApplicationStatus{
					ApplicationID:     "proxy-1",
					OwnershipVerified: true,
					Type:              v1alpha1.AccessApplicationTypeProxyEndpoint,
					Domain:            "proxy.example.com",
				},
			}
			payload, err := json.Marshal(accessApplicationProxyCheckpoint{
				ApplicationID: "proxy-1",
				Type:          flarecloudflare.AccessApplicationTypeProxyEndpoint,
				Domain:        "proxy.example.com",
			})
			if err != nil {
				t.Fatal(err)
			}
			controller := true
			checkpoint := &corev1.Secret{
				ObjectMeta: metav1.ObjectMeta{
					Name: proxyEndpointCheckpointName(app.UID), Namespace: app.Namespace,
					OwnerReferences: []metav1.OwnerReference{{
						APIVersion: v1alpha1.GroupVersion.String(), Kind: "AccessApplication",
						Name: app.Name, UID: app.UID, Controller: &controller,
					}},
				},
				Type: corev1.SecretTypeOpaque,
				Data: map[string][]byte{accessApplicationProxyIdentityKey: payload},
			}
			injectedFinalizerConflict := false
			objs := append(pr6BaseClusterObjects(), pr6GrantedAccount(now), app, checkpoint)
			kube := accessApplicationTestClientBuilder(scheme).
				WithStatusSubresource(&v1alpha1.AccessApplication{}).
				WithObjects(objs...).
				WithInterceptorFuncs(interceptor.Funcs{
					Patch: func(ctx context.Context, cl client.WithWatch, obj client.Object, patch client.Patch, opts ...client.PatchOption) error {
						if target, ok := obj.(*v1alpha1.AccessApplication); ok && !injectedFinalizerConflict && len(target.Finalizers) == 0 {
							injectedFinalizerConflict = true
							return apierrors.NewConflict(schema.GroupResource{Group: v1alpha1.GroupVersion.Group, Resource: "accessapplications"}, target.Name, context.Canceled)
						}
						return cl.Patch(ctx, obj, patch, opts...)
					},
				}).
				Build()
			reconciler := &AccessApplicationReconciler{
				Client: kube, APIReader: kube, Scheme: scheme, Now: func() time.Time { return now },
				NewCloudflareClient: func(string, string) (flarecloudflare.AccessAPI, error) { return remote, nil },
			}

			// Attempt 1 under valid grant deletes the remote app, then hits finalizer removal conflict.
			if _, err := reconciler.Reconcile(ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(app)}); err == nil || !injectedFinalizerConflict {
				t.Fatalf("expected attempt 1 finalizer conflict error, got err=%v injected=%v", err, injectedFinalizerConflict)
			}
			if !slices.Contains(remote.Calls(), "Delete:proxy-1") {
				t.Fatalf("expected Delete:proxy-1 on attempt 1, got calls=%v", remote.Calls())
			}

			// Revoke the namespace grant before attempt 2.
			var account v1alpha1.CloudflareAccount
			if err := kube.Get(ctx, types.NamespacedName{Name: "account"}, &account); err != nil {
				t.Fatal(err)
			}
			account.Spec = pr6RevokedAccount(now).Spec
			if err := kube.Update(ctx, &account); err != nil {
				t.Fatal(err)
			}

			// Attempt 2 under revoked grant must still verify the retained checkpoint (now 404 remotely) and remove the finalizer.
			if _, err := reconciler.Reconcile(ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(app)}); err != nil {
				t.Fatalf("attempt 2 after grant revocation failed: %v", err)
			}
			if err := kube.Get(ctx, client.ObjectKeyFromObject(app), new(v1alpha1.AccessApplication)); !apierrors.IsNotFound(err) {
				t.Fatalf("expected ProxyEndpoint AccessApplication deleted after grant-revoked retry, got err=%v", err)
			}
		})

		t.Run("active ProxyEndpoint target loss deletes checkpoint so changed-hostname recovery succeeds", func(t *testing.T) {
			remote := newFakeAccessApplicationCloudflare()
			remote.Put(flarecloudflare.AccessApplication{
				ID: "proxy-old", Name: "tenant/proxy", Type: flarecloudflare.AccessApplicationTypeProxyEndpoint, Domain: "old.example.com",
			})
			app := &v1alpha1.AccessApplication{
				ObjectMeta: metav1.ObjectMeta{
					Name: "proxy", Namespace: "tenant", UID: types.UID("proxy-target-loss-uid"), Generation: 1,
					Finalizers: []string{v1alpha1.AccessApplicationFinalizer},
					Annotations: map[string]string{
						accessApplicationRemoteAttemptAnnotation: "true",
					},
				},
				Spec: v1alpha1.AccessApplicationSpec{
					AccountRef:       corev1.LocalObjectReference{Name: "account"},
					Type:             v1alpha1.AccessApplicationTypeProxyEndpoint,
					ProxyEndpoint:    &v1alpha1.AccessProxyEndpointApplicationSpec{},
					ManagementPolicy: v1alpha1.ManagementPolicyManaged,
					DeletionPolicy:   v1alpha1.DeletionPolicyDelete,
				},
				Status: v1alpha1.AccessApplicationStatus{
					ApplicationID:     "proxy-old",
					OwnershipVerified: true,
					Type:              v1alpha1.AccessApplicationTypeProxyEndpoint,
					Domain:            "old.example.com",
				},
			}
			payload, err := json.Marshal(accessApplicationProxyCheckpoint{
				ApplicationID: "proxy-old",
				Type:          flarecloudflare.AccessApplicationTypeProxyEndpoint,
				Domain:        "old.example.com",
				Destinations: []flarecloudflare.AccessApplicationDestination{{
					Type: flarecloudflare.AccessApplicationDestinationTypePublic,
					URI:  "old.example.com",
				}},
			})
			if err != nil {
				t.Fatal(err)
			}
			controller := true
			checkpoint := &corev1.Secret{
				ObjectMeta: metav1.ObjectMeta{
					Name: proxyEndpointCheckpointName(app.UID), Namespace: app.Namespace,
					OwnerReferences: []metav1.OwnerReference{{
						APIVersion: v1alpha1.GroupVersion.String(), Kind: "AccessApplication",
						Name: app.Name, UID: app.UID, Controller: &controller,
					}},
				},
				Type: corev1.SecretTypeOpaque,
				Data: map[string][]byte{accessApplicationProxyIdentityKey: payload},
			}
			objs := append(pr6BaseClusterObjects(), pr6GrantedAccount(now), app, checkpoint)
			kube := accessApplicationTestClientBuilder(scheme).WithStatusSubresource(&v1alpha1.AccessApplication{}).WithObjects(objs...).Build()
			reconciler := &AccessApplicationReconciler{
				Client: kube, APIReader: kube, Scheme: scheme, Now: func() time.Time { return now },
				NewCloudflareClient: func(string, string) (flarecloudflare.AccessAPI, error) { return remote, nil },
			}

			// Simulate active target-loss cleanup (DeletionTimestamp is zero).
			if err := reconciler.deleteManagedRemoteApplications(ctx, app); err != nil {
				t.Fatalf("active ProxyEndpoint target-loss cleanup failed: %v", err)
			}
			if !slices.Contains(remote.Calls(), "Delete:proxy-old") {
				t.Fatalf("expected Delete:proxy-old, got calls=%v", remote.Calls())
			}
			if err := kube.Get(ctx, types.NamespacedName{Namespace: app.Namespace, Name: proxyEndpointCheckpointName(app.UID)}, new(corev1.Secret)); !apierrors.IsNotFound(err) {
				t.Fatalf("expected active ProxyEndpoint target-loss cleanup to remove checkpoint Secret, got err=%v", err)
			}

			// Clear status as Reconcile does after target loss, then restore target with a changed hostname.
			app.Status.ApplicationID = ""
			app.Status.Type = ""
			app.Status.OwnershipVerified = false
			app.Status.Domain = ""
			newInput := flarecloudflare.AccessApplicationInput{
				Type:   flarecloudflare.AccessApplicationTypeProxyEndpoint,
				Name:   "tenant/proxy",
				Domain: "new.example.com",
				Destinations: []flarecloudflare.AccessApplicationDestination{{
					Type: flarecloudflare.AccessApplicationDestinationTypePublic,
					URI:  "new.example.com",
				}},
			}
			recreated, err := reconciler.reconcileRemoteApplication(ctx, remote, testProxyAccountID, flarecloudflare.AccessScope{}, app, newInput, "unused-owner-tag")
			if err != nil {
				t.Fatalf("changed-hostname ProxyEndpoint recovery failed after target loss: %v", err)
			}
			if recreated.ID == "" || recreated.ID == "proxy-old" || recreated.Domain != "new.example.com" {
				t.Fatalf("unexpected recreated ProxyEndpoint = %#v", recreated)
			}
		})

		t.Run("ProxyEndpoint with empty Status.ApplicationID refuses tenant Secret target selection after grant revocation", func(t *testing.T) {
			remote := newFakeAccessApplicationCloudflare()
			remote.Put(flarecloudflare.AccessApplication{
				ID: "victim-proxy", Name: "other/proxy", Type: flarecloudflare.AccessApplicationTypeProxyEndpoint, Domain: "victim.example.com",
			})
			app := &v1alpha1.AccessApplication{
				ObjectMeta: metav1.ObjectMeta{
					Name: "proxy", Namespace: "tenant", UID: types.UID("proxy-empty-status-uid"), Generation: 1,
					DeletionTimestamp: &deletedAt, Finalizers: []string{v1alpha1.AccessApplicationFinalizer},
					Annotations: map[string]string{
						accessApplicationRemoteAttemptAnnotation: "true",
						accessApplicationRevocationAnnotation:    `{"claims":[]}`,
					},
				},
				Spec: v1alpha1.AccessApplicationSpec{
					AccountRef:       corev1.LocalObjectReference{Name: "account"},
					Type:             v1alpha1.AccessApplicationTypeProxyEndpoint,
					ProxyEndpoint:    &v1alpha1.AccessProxyEndpointApplicationSpec{},
					ManagementPolicy: v1alpha1.ManagementPolicyManaged,
					DeletionPolicy:   v1alpha1.DeletionPolicyDelete,
				},
				Status: v1alpha1.AccessApplicationStatus{
					ApplicationID:     "",
					OwnershipVerified: true,
				},
			}
			payload, err := json.Marshal(accessApplicationProxyCheckpoint{
				ApplicationID: "victim-proxy",
				Type:          flarecloudflare.AccessApplicationTypeProxyEndpoint,
				Domain:        "victim.example.com",
			})
			if err != nil {
				t.Fatal(err)
			}
			controller := true
			checkpoint := &corev1.Secret{
				ObjectMeta: metav1.ObjectMeta{
					Name: proxyEndpointCheckpointName(app.UID), Namespace: app.Namespace,
					OwnerReferences: []metav1.OwnerReference{{
						APIVersion: v1alpha1.GroupVersion.String(), Kind: "AccessApplication",
						Name: app.Name, UID: app.UID, Controller: &controller,
					}},
				},
				Type: corev1.SecretTypeOpaque,
				Data: map[string][]byte{accessApplicationProxyIdentityKey: payload},
			}
			objs := append(pr6BaseClusterObjects(), pr6RevokedAccount(now), app, checkpoint)
			kube := accessApplicationTestClientBuilder(scheme).WithStatusSubresource(&v1alpha1.AccessApplication{}).WithObjects(objs...).Build()
			reconciler := &AccessApplicationReconciler{
				Client: kube, APIReader: kube, Scheme: scheme, Now: func() time.Time { return now },
				NewCloudflareClient: func(string, string) (flarecloudflare.AccessAPI, error) { return remote, nil },
			}
			if _, err := reconciler.Reconcile(ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(app)}); err == nil {
				t.Fatal("expected ProxyEndpoint with empty Status.ApplicationID to refuse tenant Secret target selection after grant revocation")
			}
			if slices.Contains(remote.Calls(), "Delete:victim-proxy") {
				t.Fatalf("unexpected Delete:victim-proxy from tenant Secret alone: calls=%v", remote.Calls())
			}
		})

		t.Run("OwnershipVerified=False blocked with zero API calls", func(t *testing.T) {
			remote := newFakeAccessApplicationCloudflare()
			remote.Put(flarecloudflare.AccessApplication{ID: "victim-1", Name: "other/victim", Type: flarecloudflare.AccessApplicationTypeSelfHosted})
			app := &v1alpha1.AccessApplication{
				ObjectMeta: metav1.ObjectMeta{
					Name: "app", Namespace: "tenant", UID: types.UID("app-uid"), Generation: 1,
					DeletionTimestamp: &deletedAt, Finalizers: []string{v1alpha1.AccessApplicationFinalizer},
					Annotations: map[string]string{
						accessApplicationRemoteAttemptAnnotation: "true",
						accessApplicationRevocationAnnotation:    `{"claims":[]}`,
					},
				},
				Spec: v1alpha1.AccessApplicationSpec{
					AccountRef:       corev1.LocalObjectReference{Name: "account"},
					Type:             v1alpha1.AccessApplicationTypeSelfHosted,
					SelfHosted:       &v1alpha1.AccessSelfHostedApplicationSpec{},
					ManagementPolicy: v1alpha1.ManagementPolicyManaged,
					DeletionPolicy:   v1alpha1.DeletionPolicyDelete,
				},
				Status: v1alpha1.AccessApplicationStatus{ApplicationID: "victim-1", OwnershipVerified: false},
			}
			objs := append(pr6BaseClusterObjects(), pr6RevokedAccount(now), app)
			kube := accessApplicationTestClientBuilder(scheme).WithStatusSubresource(&v1alpha1.AccessApplication{}).WithObjects(objs...).Build()
			clientCalls := 0
			reconciler := &AccessApplicationReconciler{
				Client: kube, APIReader: kube, Scheme: scheme, Now: func() time.Time { return now },
				NewCloudflareClient: func(string, string) (flarecloudflare.AccessAPI, error) {
					clientCalls++
					return remote, nil
				},
			}
			_, err := reconciler.Reconcile(ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(app)})
			if err == nil {
				t.Fatal("expected unverified AccessApplication delete to fail after grant revocation")
			}
			if clientCalls != 0 || len(remote.Calls()) != 0 {
				t.Fatalf("expected zero Cloudflare calls, got clientCalls=%d apiCalls=%v", clientCalls, remote.Calls())
			}
			var stored v1alpha1.AccessApplication
			if err := kube.Get(ctx, client.ObjectKeyFromObject(app), &stored); err != nil {
				t.Fatal(err)
			}
			blocked := meta.FindStatusCondition(stored.Status.Conditions, accessApplicationConditionCleanupBlocked)
			if blocked == nil || blocked.Status != metav1.ConditionTrue {
				t.Fatalf("CleanupBlocked = %#v, want True", blocked)
			}
		})

		t.Run("forged OwnershipVerified=True without remote marker refuses delete", func(t *testing.T) {
			remote := newFakeAccessApplicationCloudflare()
			remote.Put(flarecloudflare.AccessApplication{
				ID: "victim-1", Name: "other/victim", Type: flarecloudflare.AccessApplicationTypeSelfHosted,
				Tags: []string{"foreign"},
			})
			app := &v1alpha1.AccessApplication{
				ObjectMeta: metav1.ObjectMeta{
					Name: "app", Namespace: "tenant", UID: types.UID("app-uid"), Generation: 1,
					DeletionTimestamp: &deletedAt, Finalizers: []string{v1alpha1.AccessApplicationFinalizer},
					Annotations: map[string]string{
						accessApplicationRemoteAttemptAnnotation: "true",
						accessApplicationRevocationAnnotation:    `{"claims":[]}`,
					},
				},
				Spec: v1alpha1.AccessApplicationSpec{
					AccountRef:       corev1.LocalObjectReference{Name: "account"},
					Type:             v1alpha1.AccessApplicationTypeSelfHosted,
					SelfHosted:       &v1alpha1.AccessSelfHostedApplicationSpec{},
					ManagementPolicy: v1alpha1.ManagementPolicyManaged,
					DeletionPolicy:   v1alpha1.DeletionPolicyDelete,
				},
				Status: v1alpha1.AccessApplicationStatus{ApplicationID: "victim-1", OwnershipVerified: true},
			}
			objs := append(pr6BaseClusterObjects(), pr6RevokedAccount(now), app)
			kube := accessApplicationTestClientBuilder(scheme).WithStatusSubresource(&v1alpha1.AccessApplication{}).WithObjects(objs...).Build()
			reconciler := &AccessApplicationReconciler{
				Client: kube, APIReader: kube, Scheme: scheme, Now: func() time.Time { return now },
				NewCloudflareClient: func(string, string) (flarecloudflare.AccessAPI, error) { return remote, nil },
			}
			if _, err := reconciler.Reconcile(ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(app)}); err == nil {
				t.Fatal("expected forged OwnershipVerified=True without remote marker to fail delete")
			}
			if slices.Contains(remote.Calls(), "Revoke:victim-1") || slices.Contains(remote.Calls(), "Delete:victim-1") {
				t.Fatalf("forged OwnershipVerified=True mutated victim app: calls=%v", remote.Calls())
			}
		})
	})

	t.Run("2_NetworkRoute", func(t *testing.T) {
		ownerComment := flarecloudflare.PrivateResourceComment("cluster-uid", "tenant", "route", "")

		t.Run("verified cleans up after grant revocation", func(t *testing.T) {
			api := newFakePrivateNetworkCloudflare()
			api.putNetworkRoute(flarecloudflare.NetworkRoute{
				ID: "nr-1", Network: "10.10.0.0/16", TunnelID: "tun-1",
				TunnelType: flarecloudflare.NetworkTunnelTypeCloudflareTunnel, Comment: ownerComment,
			})
			route := &v1alpha1.NetworkRoute{
				ObjectMeta: metav1.ObjectMeta{
					Name: "route", Namespace: "tenant", Generation: 1,
					DeletionTimestamp: &deletedAt, Finalizers: []string{v1alpha1.NetworkRouteFinalizer},
				},
				Spec: v1alpha1.NetworkRouteSpec{
					AccountRef:     corev1.LocalObjectReference{Name: "account"},
					Network:        "10.10.0.0/16",
					TunnelRef:      v1alpha1.TunnelReference{Kind: v1alpha1.TunnelReferenceKindCloudflareTunnel, Name: "edge"},
					DeletionPolicy: v1alpha1.DeletionPolicyDelete,
				},
				Status: v1alpha1.NetworkRouteStatus{
					RouteID: "nr-1", Network: "10.10.0.0/16", TunnelID: "tun-1",
					TunnelType: v1alpha1.TunnelRemoteTypeCloudflareTunnel, Comment: ownerComment, OwnershipVerified: true,
				},
			}
			objs := append(pr6BaseClusterObjects(), pr6RevokedAccount(now), route)
			kube := accessApplicationTestClientBuilder(scheme).WithStatusSubresource(&v1alpha1.NetworkRoute{}).WithObjects(objs...).Build()
			reconciler := &NetworkRouteReconciler{Client: kube, Scheme: scheme, NewCloudflareClient: api.Client, Now: func() time.Time { return now }}
			if _, err := reconciler.Reconcile(ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(route)}); err != nil {
				t.Fatalf("verified NetworkRoute delete failed after grant revocation: %v", err)
			}
			if api.count("DeleteNetworkRoute") != 1 {
				t.Fatalf("DeleteNetworkRoute count = %d, want 1 (calls=%v)", api.count("DeleteNetworkRoute"), api.callsSnapshot())
			}
			if err := kube.Get(ctx, client.ObjectKeyFromObject(route), new(v1alpha1.NetworkRoute)); !apierrors.IsNotFound(err) {
				t.Fatalf("expected NetworkRoute deleted, got err=%v", err)
			}
		})

		t.Run("OwnershipVerified=False makes zero API calls", func(t *testing.T) {
			api := newFakePrivateNetworkCloudflare()
			api.putNetworkRoute(flarecloudflare.NetworkRoute{
				ID: "victim-nr", Network: "10.10.0.0/16", TunnelID: "tun-1", Comment: "foreign",
			})
			route := &v1alpha1.NetworkRoute{
				ObjectMeta: metav1.ObjectMeta{
					Name: "route", Namespace: "tenant", Generation: 1,
					DeletionTimestamp: &deletedAt, Finalizers: []string{v1alpha1.NetworkRouteFinalizer},
				},
				Spec: v1alpha1.NetworkRouteSpec{
					AccountRef:     corev1.LocalObjectReference{Name: "account"},
					Network:        "10.10.0.0/16",
					TunnelRef:      v1alpha1.TunnelReference{Kind: v1alpha1.TunnelReferenceKindCloudflareTunnel, Name: "edge"},
					DeletionPolicy: v1alpha1.DeletionPolicyDelete,
				},
				Status: v1alpha1.NetworkRouteStatus{RouteID: "victim-nr", OwnershipVerified: false},
			}
			objs := append(pr6BaseClusterObjects(), pr6RevokedAccount(now), route)
			kube := accessApplicationTestClientBuilder(scheme).WithStatusSubresource(&v1alpha1.NetworkRoute{}).WithObjects(objs...).Build()
			clientCalls := 0
			reconciler := &NetworkRouteReconciler{
				Client: kube, Scheme: scheme, Now: func() time.Time { return now },
				NewCloudflareClient: func(t, id string) (flarecloudflare.NetworkAPI, error) {
					clientCalls++
					return api.Client(t, id)
				},
			}
			if _, err := reconciler.Reconcile(ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(route)}); err != nil {
				t.Fatalf("unverified NetworkRoute delete error: %v", err)
			}
			if clientCalls != 0 || len(api.callsSnapshot()) != 0 {
				t.Fatalf("expected zero Cloudflare calls, got clientCalls=%d calls=%v", clientCalls, api.callsSnapshot())
			}
		})

		t.Run("forged OwnershipVerified=True without ownership comment refuses delete", func(t *testing.T) {
			api := newFakePrivateNetworkCloudflare()
			api.putNetworkRoute(flarecloudflare.NetworkRoute{
				ID: "victim-nr", Network: "10.10.0.0/16", TunnelID: "tun-1",
				TunnelType: flarecloudflare.NetworkTunnelTypeCloudflareTunnel, Comment: "foreign",
			})
			route := &v1alpha1.NetworkRoute{
				ObjectMeta: metav1.ObjectMeta{
					Name: "route", Namespace: "tenant", Generation: 1,
					DeletionTimestamp: &deletedAt, Finalizers: []string{v1alpha1.NetworkRouteFinalizer},
				},
				Spec: v1alpha1.NetworkRouteSpec{
					AccountRef:     corev1.LocalObjectReference{Name: "account"},
					Network:        "10.10.0.0/16",
					TunnelRef:      v1alpha1.TunnelReference{Kind: v1alpha1.TunnelReferenceKindCloudflareTunnel, Name: "edge"},
					DeletionPolicy: v1alpha1.DeletionPolicyDelete,
				},
				Status: v1alpha1.NetworkRouteStatus{
					RouteID: "victim-nr", Network: "10.10.0.0/16", TunnelID: "tun-1",
					TunnelType: v1alpha1.TunnelRemoteTypeCloudflareTunnel, OwnershipVerified: true,
				},
			}
			objs := append(pr6BaseClusterObjects(), pr6RevokedAccount(now), route)
			kube := accessApplicationTestClientBuilder(scheme).WithStatusSubresource(&v1alpha1.NetworkRoute{}).WithObjects(objs...).Build()
			reconciler := &NetworkRouteReconciler{Client: kube, Scheme: scheme, NewCloudflareClient: api.Client, Now: func() time.Time { return now }}
			if res, err := reconciler.Reconcile(ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(route)}); err != nil || res.RequeueAfter != privateNetworkRequeue {
				t.Fatalf("forged NetworkRoute Reconcile res=%+v err=%v, want RequeueAfter=%v nil", res, err, privateNetworkRequeue)
			}
			if api.count("DeleteNetworkRoute") != 0 {
				t.Fatalf("forged NetworkRoute called DeleteNetworkRoute: %v", api.callsSnapshot())
			}
			var stored v1alpha1.NetworkRoute
			if err := kube.Get(ctx, client.ObjectKeyFromObject(route), &stored); err != nil {
				t.Fatal(err)
			}
			if blocked := meta.FindStatusCondition(stored.Status.Conditions, "CleanupBlocked"); blocked == nil || blocked.Status != metav1.ConditionTrue || blocked.Reason != "Conflict" || !strings.Contains(blocked.Message, "ownership comment") {
				t.Fatalf("CleanupBlocked = %#v, want True/Conflict naming ownership comment", blocked)
			}
			if !slices.Contains(stored.Finalizers, v1alpha1.NetworkRouteFinalizer) {
				t.Fatalf("forged NetworkRoute lost finalizer")
			}
		})
	})

	t.Run("3_HostnameRoute", func(t *testing.T) {
		ownerComment := flarecloudflare.PrivateResourceComment("cluster-uid", "tenant", "hroute", "")

		t.Run("verified cleans up after grant revocation", func(t *testing.T) {
			api := newFakePrivateNetworkCloudflare()
			api.putHostnameRoute(flarecloudflare.HostnameRoute{
				ID: "hr-1", Hostname: "svc.private.internal", TunnelID: "tun-1",
				TunnelType: flarecloudflare.NetworkTunnelTypeCloudflareTunnel, Comment: ownerComment,
			})
			route := &v1alpha1.HostnameRoute{
				ObjectMeta: metav1.ObjectMeta{
					Name: "hroute", Namespace: "tenant", Generation: 1,
					DeletionTimestamp: &deletedAt, Finalizers: []string{v1alpha1.HostnameRouteFinalizer},
				},
				Spec: v1alpha1.HostnameRouteSpec{
					AccountRef:     corev1.LocalObjectReference{Name: "account"},
					Hostname:       "svc.private.internal",
					TunnelRef:      v1alpha1.TunnelReference{Kind: v1alpha1.TunnelReferenceKindCloudflareTunnel, Name: "edge"},
					DeletionPolicy: v1alpha1.DeletionPolicyDelete,
				},
				Status: v1alpha1.HostnameRouteStatus{
					RouteID: "hr-1", Hostname: "svc.private.internal", TunnelID: "tun-1",
					TunnelType: v1alpha1.TunnelRemoteTypeCloudflareTunnel, Comment: ownerComment, OwnershipVerified: true,
				},
			}
			objs := append(pr6BaseClusterObjects(), pr6RevokedAccount(now), route)
			kube := accessApplicationTestClientBuilder(scheme).WithStatusSubresource(&v1alpha1.HostnameRoute{}).WithObjects(objs...).Build()
			reconciler := &HostnameRouteReconciler{Client: kube, Scheme: scheme, NewCloudflareClient: api.Client, Now: func() time.Time { return now }}
			if _, err := reconciler.Reconcile(ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(route)}); err != nil {
				t.Fatalf("verified HostnameRoute delete failed after grant revocation: %v", err)
			}
			if api.count("DeleteHostnameRoute") != 1 {
				t.Fatalf("DeleteHostnameRoute count = %d, want 1 (calls=%v)", api.count("DeleteHostnameRoute"), api.callsSnapshot())
			}
			if err := kube.Get(ctx, client.ObjectKeyFromObject(route), new(v1alpha1.HostnameRoute)); !apierrors.IsNotFound(err) {
				t.Fatalf("expected HostnameRoute deleted, got err=%v", err)
			}
		})

		t.Run("OwnershipVerified=False makes zero API calls", func(t *testing.T) {
			api := newFakePrivateNetworkCloudflare()
			api.putHostnameRoute(flarecloudflare.HostnameRoute{
				ID: "victim-hr", Hostname: "svc.private.internal", TunnelID: "tun-1", Comment: "foreign",
			})
			route := &v1alpha1.HostnameRoute{
				ObjectMeta: metav1.ObjectMeta{
					Name: "hroute", Namespace: "tenant", Generation: 1,
					DeletionTimestamp: &deletedAt, Finalizers: []string{v1alpha1.HostnameRouteFinalizer},
				},
				Spec: v1alpha1.HostnameRouteSpec{
					AccountRef:     corev1.LocalObjectReference{Name: "account"},
					Hostname:       "svc.private.internal",
					TunnelRef:      v1alpha1.TunnelReference{Kind: v1alpha1.TunnelReferenceKindCloudflareTunnel, Name: "edge"},
					DeletionPolicy: v1alpha1.DeletionPolicyDelete,
				},
				Status: v1alpha1.HostnameRouteStatus{RouteID: "victim-hr", OwnershipVerified: false},
			}
			objs := append(pr6BaseClusterObjects(), pr6RevokedAccount(now), route)
			kube := accessApplicationTestClientBuilder(scheme).WithStatusSubresource(&v1alpha1.HostnameRoute{}).WithObjects(objs...).Build()
			clientCalls := 0
			reconciler := &HostnameRouteReconciler{
				Client: kube, Scheme: scheme, Now: func() time.Time { return now },
				NewCloudflareClient: func(t, id string) (flarecloudflare.NetworkAPI, error) {
					clientCalls++
					return api.Client(t, id)
				},
			}
			if _, err := reconciler.Reconcile(ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(route)}); err != nil {
				t.Fatalf("unverified HostnameRoute delete error: %v", err)
			}
			if clientCalls != 0 || len(api.callsSnapshot()) != 0 {
				t.Fatalf("expected zero Cloudflare calls, got clientCalls=%d calls=%v", clientCalls, api.callsSnapshot())
			}
		})

		t.Run("forged OwnershipVerified=True without ownership comment refuses delete", func(t *testing.T) {
			api := newFakePrivateNetworkCloudflare()
			api.putHostnameRoute(flarecloudflare.HostnameRoute{
				ID: "victim-hr", Hostname: "svc.private.internal", TunnelID: "tun-1",
				TunnelType: flarecloudflare.NetworkTunnelTypeCloudflareTunnel, Comment: "foreign",
			})
			route := &v1alpha1.HostnameRoute{
				ObjectMeta: metav1.ObjectMeta{
					Name: "hroute", Namespace: "tenant", Generation: 1,
					DeletionTimestamp: &deletedAt, Finalizers: []string{v1alpha1.HostnameRouteFinalizer},
				},
				Spec: v1alpha1.HostnameRouteSpec{
					AccountRef:     corev1.LocalObjectReference{Name: "account"},
					Hostname:       "svc.private.internal",
					TunnelRef:      v1alpha1.TunnelReference{Kind: v1alpha1.TunnelReferenceKindCloudflareTunnel, Name: "edge"},
					DeletionPolicy: v1alpha1.DeletionPolicyDelete,
				},
				Status: v1alpha1.HostnameRouteStatus{
					RouteID: "victim-hr", Hostname: "svc.private.internal", TunnelID: "tun-1",
					TunnelType: v1alpha1.TunnelRemoteTypeCloudflareTunnel, OwnershipVerified: true,
				},
			}
			objs := append(pr6BaseClusterObjects(), pr6RevokedAccount(now), route)
			kube := accessApplicationTestClientBuilder(scheme).WithStatusSubresource(&v1alpha1.HostnameRoute{}).WithObjects(objs...).Build()
			reconciler := &HostnameRouteReconciler{Client: kube, Scheme: scheme, NewCloudflareClient: api.Client, Now: func() time.Time { return now }}
			if res, err := reconciler.Reconcile(ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(route)}); err != nil || res.RequeueAfter != privateNetworkRequeue {
				t.Fatalf("forged HostnameRoute Reconcile res=%+v err=%v, want RequeueAfter=%v nil", res, err, privateNetworkRequeue)
			}
			if api.count("DeleteHostnameRoute") != 0 {
				t.Fatalf("forged HostnameRoute called DeleteHostnameRoute: %v", api.callsSnapshot())
			}
			var stored v1alpha1.HostnameRoute
			if err := kube.Get(ctx, client.ObjectKeyFromObject(route), &stored); err != nil {
				t.Fatal(err)
			}
			if blocked := meta.FindStatusCondition(stored.Status.Conditions, "CleanupBlocked"); blocked == nil || blocked.Status != metav1.ConditionTrue || blocked.Reason != "Conflict" || !strings.Contains(blocked.Message, "ownership comment") {
				t.Fatalf("CleanupBlocked = %#v, want True/Conflict naming ownership comment", blocked)
			}
			if !slices.Contains(stored.Finalizers, v1alpha1.HostnameRouteFinalizer) {
				t.Fatalf("forged HostnameRoute lost finalizer")
			}
		})
	})

	t.Run("4_VirtualNetwork", func(t *testing.T) {
		ownerComment := flarecloudflare.PrivateResourceComment("cluster-uid", "tenant", "vnet", "")

		t.Run("verified cleans up after grant revocation", func(t *testing.T) {
			api := newFakePrivateNetworkCloudflare()
			api.putVirtualNetwork(flarecloudflare.VirtualNetwork{
				ID: "vnet-1", Name: "tenant-vnet", Comment: ownerComment,
			})
			vnet := &v1alpha1.VirtualNetwork{
				ObjectMeta: metav1.ObjectMeta{
					Name: "vnet", Namespace: "tenant", Generation: 1,
					DeletionTimestamp: &deletedAt, Finalizers: []string{v1alpha1.VirtualNetworkFinalizer},
				},
				Spec: v1alpha1.VirtualNetworkSpec{
					AccountRef:     corev1.LocalObjectReference{Name: "account"},
					Name:           "tenant-vnet",
					DeletionPolicy: v1alpha1.DeletionPolicyDelete,
				},
				Status: v1alpha1.VirtualNetworkStatus{
					VirtualNetworkID: "vnet-1", Name: "tenant-vnet", Comment: ownerComment, OwnershipVerified: true,
				},
			}
			objs := append(pr6BaseClusterObjects(), pr6RevokedAccount(now), vnet)
			kube := accessApplicationTestClientBuilder(scheme).WithStatusSubresource(&v1alpha1.VirtualNetwork{}).WithObjects(objs...).Build()
			reconciler := &VirtualNetworkReconciler{Client: kube, Scheme: scheme, NewCloudflareClient: api.Client, Now: func() time.Time { return now }}
			if _, err := reconciler.Reconcile(ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(vnet)}); err != nil {
				t.Fatalf("verified VirtualNetwork delete failed after grant revocation: %v", err)
			}
			if api.count("DeleteVirtualNetwork") != 1 {
				t.Fatalf("DeleteVirtualNetwork count = %d, want 1 (calls=%v)", api.count("DeleteVirtualNetwork"), api.callsSnapshot())
			}
			if err := kube.Get(ctx, client.ObjectKeyFromObject(vnet), new(v1alpha1.VirtualNetwork)); !apierrors.IsNotFound(err) {
				t.Fatalf("expected VirtualNetwork deleted, got err=%v", err)
			}
		})

		t.Run("OwnershipVerified=False makes zero API calls", func(t *testing.T) {
			api := newFakePrivateNetworkCloudflare()
			api.putVirtualNetwork(flarecloudflare.VirtualNetwork{ID: "victim-vnet", Name: "victim", Comment: "foreign"})
			vnet := &v1alpha1.VirtualNetwork{
				ObjectMeta: metav1.ObjectMeta{
					Name: "vnet", Namespace: "tenant", Generation: 1,
					DeletionTimestamp: &deletedAt, Finalizers: []string{v1alpha1.VirtualNetworkFinalizer},
				},
				Spec: v1alpha1.VirtualNetworkSpec{
					AccountRef:     corev1.LocalObjectReference{Name: "account"},
					Name:           "tenant-vnet",
					DeletionPolicy: v1alpha1.DeletionPolicyDelete,
				},
				Status: v1alpha1.VirtualNetworkStatus{VirtualNetworkID: "victim-vnet", OwnershipVerified: false},
			}
			objs := append(pr6BaseClusterObjects(), pr6RevokedAccount(now), vnet)
			kube := accessApplicationTestClientBuilder(scheme).WithStatusSubresource(&v1alpha1.VirtualNetwork{}).WithObjects(objs...).Build()
			clientCalls := 0
			reconciler := &VirtualNetworkReconciler{
				Client: kube, Scheme: scheme, Now: func() time.Time { return now },
				NewCloudflareClient: func(t, id string) (flarecloudflare.NetworkAPI, error) {
					clientCalls++
					return api.Client(t, id)
				},
			}
			if _, err := reconciler.Reconcile(ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(vnet)}); err != nil {
				t.Fatalf("unverified VirtualNetwork delete error: %v", err)
			}
			if clientCalls != 0 || len(api.callsSnapshot()) != 0 {
				t.Fatalf("expected zero Cloudflare calls, got clientCalls=%d calls=%v", clientCalls, api.callsSnapshot())
			}
		})

		t.Run("forged OwnershipVerified=True without ownership comment refuses delete", func(t *testing.T) {
			api := newFakePrivateNetworkCloudflare()
			api.putVirtualNetwork(flarecloudflare.VirtualNetwork{ID: "victim-vnet", Name: "tenant-vnet", Comment: "foreign"})
			vnet := &v1alpha1.VirtualNetwork{
				ObjectMeta: metav1.ObjectMeta{
					Name: "vnet", Namespace: "tenant", Generation: 1,
					DeletionTimestamp: &deletedAt, Finalizers: []string{v1alpha1.VirtualNetworkFinalizer},
				},
				Spec: v1alpha1.VirtualNetworkSpec{
					AccountRef:     corev1.LocalObjectReference{Name: "account"},
					Name:           "tenant-vnet",
					DeletionPolicy: v1alpha1.DeletionPolicyDelete,
				},
				Status: v1alpha1.VirtualNetworkStatus{
					VirtualNetworkID: "victim-vnet", Name: "tenant-vnet", OwnershipVerified: true,
				},
			}
			objs := append(pr6BaseClusterObjects(), pr6RevokedAccount(now), vnet)
			kube := accessApplicationTestClientBuilder(scheme).WithStatusSubresource(&v1alpha1.VirtualNetwork{}).WithObjects(objs...).Build()
			reconciler := &VirtualNetworkReconciler{Client: kube, Scheme: scheme, NewCloudflareClient: api.Client, Now: func() time.Time { return now }}
			if res, err := reconciler.Reconcile(ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(vnet)}); err != nil || res.RequeueAfter != privateNetworkRequeue {
				t.Fatalf("forged VirtualNetwork Reconcile res=%+v err=%v, want RequeueAfter=%v nil", res, err, privateNetworkRequeue)
			}
			if api.count("DeleteVirtualNetwork") != 0 {
				t.Fatalf("forged VirtualNetwork called DeleteVirtualNetwork: %v", api.callsSnapshot())
			}
			var stored v1alpha1.VirtualNetwork
			if err := kube.Get(ctx, client.ObjectKeyFromObject(vnet), &stored); err != nil {
				t.Fatal(err)
			}
			if blocked := meta.FindStatusCondition(stored.Status.Conditions, "CleanupBlocked"); blocked == nil || blocked.Status != metav1.ConditionTrue || blocked.Reason != "Conflict" || !strings.Contains(blocked.Message, "ownership comment") {
				t.Fatalf("CleanupBlocked = %#v, want True/Conflict naming ownership comment", blocked)
			}
			if !slices.Contains(stored.Finalizers, v1alpha1.VirtualNetworkFinalizer) {
				t.Fatalf("forged VirtualNetwork lost finalizer")
			}
		})
	})

	t.Run("5_WARPConnector", func(t *testing.T) {
		t.Run("verified cleans up after grant revocation", func(t *testing.T) {
			remote := newFakeWARPConnectorCloudflare()
			remote.connector = flarecloudflare.WARPConnector{
				ID: "warp-1", Name: "tenant-warp", AccountTag: "0123456789abcdef0123456789abcdef",
				TunnelType: flarecloudflare.TunnelTypeWARPConnector,
			}
			warp := &v1alpha1.WARPConnector{
				ObjectMeta: metav1.ObjectMeta{
					Name: "warp", Namespace: "tenant", Generation: 1,
					DeletionTimestamp: &deletedAt, Finalizers: []string{v1alpha1.WARPConnectorFinalizer},
				},
				Spec: v1alpha1.WARPConnectorSpec{
					AccountRef:     corev1.LocalObjectReference{Name: "account"},
					Name:           "tenant-warp",
					DeletionPolicy: v1alpha1.DeletionPolicyDelete,
				},
				Status: v1alpha1.WARPConnectorStatus{
					TunnelID:          "warp-1",
					AccountID:         "0123456789abcdef0123456789abcdef",
					Name:              "tenant-warp",
					OwnershipVerified: true,
				},
			}
			objs := append(pr6BaseClusterObjects(), pr6RevokedAccount(now), warp)
			kube := accessApplicationTestClientBuilder(scheme).WithStatusSubresource(&v1alpha1.WARPConnector{}).WithObjects(objs...).Build()
			reconciler := &WARPConnectorReconciler{
				Client: kube, Scheme: scheme, Now: func() time.Time { return now },
				NewCloudflareClient: func(string, string) (flarecloudflare.WARPConnectorAPI, error) { return remote, nil },
			}
			if _, err := reconciler.Reconcile(ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(warp)}); err != nil {
				t.Fatalf("verified WARPConnector delete failed after grant revocation: %v", err)
			}
			if remote.deletes != 1 {
				t.Fatalf("WARPConnector deletes = %d, want 1", remote.deletes)
			}
			if err := kube.Get(ctx, client.ObjectKeyFromObject(warp), new(v1alpha1.WARPConnector)); !apierrors.IsNotFound(err) {
				t.Fatalf("expected WARPConnector deleted, got err=%v", err)
			}
		})

		t.Run("OwnershipVerified=False makes zero API calls", func(t *testing.T) {
			remote := newFakeWARPConnectorCloudflare()
			remote.connector = flarecloudflare.WARPConnector{ID: "victim-warp", Name: "victim"}
			warp := &v1alpha1.WARPConnector{
				ObjectMeta: metav1.ObjectMeta{
					Name: "warp", Namespace: "tenant", Generation: 1,
					DeletionTimestamp: &deletedAt, Finalizers: []string{v1alpha1.WARPConnectorFinalizer},
				},
				Spec: v1alpha1.WARPConnectorSpec{
					AccountRef:     corev1.LocalObjectReference{Name: "account"},
					Name:           "tenant-warp",
					DeletionPolicy: v1alpha1.DeletionPolicyDelete,
				},
				Status: v1alpha1.WARPConnectorStatus{TunnelID: "victim-warp", OwnershipVerified: false},
			}
			objs := append(pr6BaseClusterObjects(), pr6RevokedAccount(now), warp)
			kube := accessApplicationTestClientBuilder(scheme).WithStatusSubresource(&v1alpha1.WARPConnector{}).WithObjects(objs...).Build()
			clientCalls := 0
			reconciler := &WARPConnectorReconciler{
				Client: kube, Scheme: scheme, Now: func() time.Time { return now },
				NewCloudflareClient: func(string, string) (flarecloudflare.WARPConnectorAPI, error) {
					clientCalls++
					return remote, nil
				},
			}
			if _, err := reconciler.Reconcile(ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(warp)}); err != nil {
				t.Fatalf("unverified WARPConnector delete error: %v", err)
			}
			if clientCalls != 0 || remote.deletes != 0 {
				t.Fatalf("expected zero Cloudflare calls, got clientCalls=%d deletes=%d", clientCalls, remote.deletes)
			}
		})

		t.Run("OwnershipVerified=True missing Status.AccountID fails closed with zero deletes", func(t *testing.T) {
			remote := newFakeWARPConnectorCloudflare()
			remote.connector = flarecloudflare.WARPConnector{
				ID: "warp-1", Name: "tenant-warp", AccountTag: "0123456789abcdef0123456789abcdef",
				TunnelType: flarecloudflare.TunnelTypeWARPConnector,
			}
			warp := &v1alpha1.WARPConnector{
				ObjectMeta: metav1.ObjectMeta{
					Name: "warp", Namespace: "tenant", Generation: 1,
					DeletionTimestamp: &deletedAt, Finalizers: []string{v1alpha1.WARPConnectorFinalizer},
				},
				Spec: v1alpha1.WARPConnectorSpec{
					AccountRef:     corev1.LocalObjectReference{Name: "account"},
					Name:           "tenant-warp",
					DeletionPolicy: v1alpha1.DeletionPolicyDelete,
				},
				Status: v1alpha1.WARPConnectorStatus{
					TunnelID:          "warp-1",
					Name:              "tenant-warp",
					OwnershipVerified: true,
				},
			}
			objs := append(pr6BaseClusterObjects(), pr6RevokedAccount(now), warp)
			kube := accessApplicationTestClientBuilder(scheme).WithStatusSubresource(&v1alpha1.WARPConnector{}).WithObjects(objs...).Build()
			reconciler := &WARPConnectorReconciler{
				Client: kube, Scheme: scheme, Now: func() time.Time { return now },
				NewCloudflareClient: func(string, string) (flarecloudflare.WARPConnectorAPI, error) { return remote, nil },
			}
			if res, err := reconciler.Reconcile(ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(warp)}); err != nil || res.RequeueAfter != 0 {
				t.Fatalf("expected missing Status.AccountID to fail closed without backoff, res=%+v err=%v", res, err)
			}
			if remote.deletes != 0 {
				t.Fatalf("expected 0 deletes, got %d", remote.deletes)
			}
			var stored v1alpha1.WARPConnector
			if err := kube.Get(ctx, client.ObjectKeyFromObject(warp), &stored); err != nil {
				t.Fatal(err)
			}
			if blocked := meta.FindStatusCondition(stored.Status.Conditions, v1alpha1.WARPConnectorConditionCleanupBlocked); blocked == nil || blocked.Status != metav1.ConditionTrue || blocked.Reason != "Conflict" {
				t.Fatalf("CleanupBlocked = %#v, want True/Conflict", blocked)
			}
			if !slices.Contains(stored.Finalizers, v1alpha1.WARPConnectorFinalizer) {
				t.Fatal("expected finalizer retained when Status.AccountID is missing")
			}
		})

		t.Run("OwnershipVerified=True mismatched remote GetWARPConnector fails closed with zero deletes", func(t *testing.T) {
			for _, tc := range []struct {
				name   string
				remote flarecloudflare.WARPConnector
			}{
				{
					name: "mismatched remote name",
					remote: flarecloudflare.WARPConnector{
						ID: "warp-1", Name: "foreign-warp", AccountTag: "0123456789abcdef0123456789abcdef",
						TunnelType: flarecloudflare.TunnelTypeWARPConnector,
					},
				},
				{
					name: "mismatched account tag",
					remote: flarecloudflare.WARPConnector{
						ID: "warp-1", Name: "tenant-warp", AccountTag: "ffffffffffffffffffffffffffffffff",
						TunnelType: flarecloudflare.TunnelTypeWARPConnector,
					},
				},
				{
					name: "wrong tunnel type",
					remote: flarecloudflare.WARPConnector{
						ID: "warp-1", Name: "tenant-warp", AccountTag: "0123456789abcdef0123456789abcdef",
						TunnelType: flarecloudflare.TunnelTypeCloudflared,
					},
				},
				{
					name: "soft-deleted mismatched remote",
					remote: flarecloudflare.WARPConnector{
						ID: "warp-1", Name: "foreign-warp", AccountTag: "0123456789abcdef0123456789abcdef",
						TunnelType: flarecloudflare.TunnelTypeWARPConnector, DeletedAt: new(now),
					},
				},
			} {
				t.Run(tc.name, func(t *testing.T) {
					remote := newFakeWARPConnectorCloudflare()
					remote.connector = tc.remote
					warp := &v1alpha1.WARPConnector{
						ObjectMeta: metav1.ObjectMeta{
							Name: "warp", Namespace: "tenant", Generation: 1,
							DeletionTimestamp: &deletedAt, Finalizers: []string{v1alpha1.WARPConnectorFinalizer},
						},
						Spec: v1alpha1.WARPConnectorSpec{
							AccountRef:     corev1.LocalObjectReference{Name: "account"},
							Name:           "tenant-warp",
							DeletionPolicy: v1alpha1.DeletionPolicyDelete,
						},
						Status: v1alpha1.WARPConnectorStatus{
							TunnelID:          "warp-1",
							AccountID:         "0123456789abcdef0123456789abcdef",
							Name:              "tenant-warp",
							OwnershipVerified: true,
						},
					}
					objs := append(pr6BaseClusterObjects(), pr6RevokedAccount(now), warp)
					kube := accessApplicationTestClientBuilder(scheme).WithStatusSubresource(&v1alpha1.WARPConnector{}).WithObjects(objs...).Build()
					reconciler := &WARPConnectorReconciler{
						Client: kube, Scheme: scheme, Now: func() time.Time { return now },
						NewCloudflareClient: func(string, string) (flarecloudflare.WARPConnectorAPI, error) { return remote, nil },
					}
					if res, err := reconciler.Reconcile(ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(warp)}); err != nil || res.RequeueAfter != warpConnectorRequeue {
						t.Fatalf("expected mismatched remote WARPConnector to fail closed via bounded poll without backoff, res=%+v err=%v", res, err)
					}
					if remote.deletes != 0 {
						t.Fatalf("expected 0 deletes, got %d", remote.deletes)
					}
					var stored v1alpha1.WARPConnector
					if err := kube.Get(ctx, client.ObjectKeyFromObject(warp), &stored); err != nil {
						t.Fatal(err)
					}
					if blocked := meta.FindStatusCondition(stored.Status.Conditions, v1alpha1.WARPConnectorConditionCleanupBlocked); blocked == nil || blocked.Status != metav1.ConditionTrue || blocked.Reason != "Conflict" {
						t.Fatalf("CleanupBlocked = %#v, want True/Conflict", blocked)
					}
					if !slices.Contains(stored.Finalizers, v1alpha1.WARPConnectorFinalizer) {
						t.Fatal("expected finalizer retained on remote mismatch")
					}
				})
			}
		})

		t.Run("OwnershipVerified=True already deleted remotely removes finalizer cleanly", func(t *testing.T) {
			remote := newFakeWARPConnectorCloudflare()
			warp := &v1alpha1.WARPConnector{
				ObjectMeta: metav1.ObjectMeta{
					Name: "warp", Namespace: "tenant", Generation: 1,
					DeletionTimestamp: &deletedAt, Finalizers: []string{v1alpha1.WARPConnectorFinalizer},
				},
				Spec: v1alpha1.WARPConnectorSpec{
					AccountRef:     corev1.LocalObjectReference{Name: "account"},
					Name:           "tenant-warp",
					DeletionPolicy: v1alpha1.DeletionPolicyDelete,
				},
				Status: v1alpha1.WARPConnectorStatus{
					TunnelID:          "warp-missing",
					AccountID:         "0123456789abcdef0123456789abcdef",
					Name:              "tenant-warp",
					OwnershipVerified: true,
				},
			}
			objs := append(pr6BaseClusterObjects(), pr6RevokedAccount(now), warp)
			kube := accessApplicationTestClientBuilder(scheme).WithStatusSubresource(&v1alpha1.WARPConnector{}).WithObjects(objs...).Build()
			reconciler := &WARPConnectorReconciler{
				Client: kube, Scheme: scheme, Now: func() time.Time { return now },
				NewCloudflareClient: func(string, string) (flarecloudflare.WARPConnectorAPI, error) {
					return &pr6NotFoundWARPConnectorAPI{fakeWARPConnectorCloudflare: remote}, nil
				},
			}
			if _, err := reconciler.Reconcile(ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(warp)}); err != nil {
				t.Fatalf("expected 404 WARPConnector delete to remove finalizer cleanly, got: %v", err)
			}
			if remote.deletes != 0 {
				t.Fatalf("expected 0 DeleteWARPConnector calls on 404, got %d", remote.deletes)
			}
			if err := kube.Get(ctx, client.ObjectKeyFromObject(warp), new(v1alpha1.WARPConnector)); !apierrors.IsNotFound(err) {
				t.Fatalf("expected WARPConnector removed on 404, got err=%v", err)
			}
		})

		t.Run("verified AdoptById renamed WARPConnector cleans up after grant revocation", func(t *testing.T) {
			for _, tc := range []struct {
				name       string
				statusName string
			}{
				{name: "renamed status updated", statusName: "new-warp"},
				{name: "interrupted pre-status rename", statusName: "old-warp"},
			} {
				t.Run(tc.name, func(t *testing.T) {
					remote := newFakeWARPConnectorCloudflare()
					remote.connector = flarecloudflare.WARPConnector{
						ID: "warp-1", Name: "new-warp", AccountTag: "0123456789abcdef0123456789abcdef",
						TunnelType: flarecloudflare.TunnelTypeWARPConnector,
					}
					warp := &v1alpha1.WARPConnector{
						ObjectMeta: metav1.ObjectMeta{
							Name: "warp", Namespace: "tenant", Generation: 1,
							DeletionTimestamp: &deletedAt, Finalizers: []string{v1alpha1.WARPConnectorFinalizer},
						},
						Spec: v1alpha1.WARPConnectorSpec{
							AccountRef:     corev1.LocalObjectReference{Name: "account"},
							Name:           "new-warp",
							ExternalRef:    &v1alpha1.WARPConnectorExternalReference{TunnelID: "warp-1"},
							Adoption:       v1alpha1.AdoptionSpec{Mode: v1alpha1.AdoptionModeAdoptByID, Expect: v1alpha1.AdoptionExpect{Name: "old-warp"}},
							DeletionPolicy: v1alpha1.DeletionPolicyDelete,
						},
						Status: v1alpha1.WARPConnectorStatus{
							TunnelID:          "warp-1",
							AccountID:         "0123456789abcdef0123456789abcdef",
							Name:              tc.statusName,
							OwnershipVerified: true,
						},
					}
					objs := append(pr6BaseClusterObjects(), pr6RevokedAccount(now), warp)
					kube := accessApplicationTestClientBuilder(scheme).WithStatusSubresource(&v1alpha1.WARPConnector{}).WithObjects(objs...).Build()
					reconciler := &WARPConnectorReconciler{
						Client: kube, Scheme: scheme, Now: func() time.Time { return now },
						NewCloudflareClient: func(string, string) (flarecloudflare.WARPConnectorAPI, error) { return remote, nil },
					}
					if _, err := reconciler.Reconcile(ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(warp)}); err != nil {
						t.Fatalf("AdoptById renamed WARPConnector delete failed: %v", err)
					}
					if remote.deletes != 1 {
						t.Fatalf("WARPConnector deletes = %d, want 1", remote.deletes)
					}
					if err := kube.Get(ctx, client.ObjectKeyFromObject(warp), new(v1alpha1.WARPConnector)); !apierrors.IsNotFound(err) {
						t.Fatalf("expected WARPConnector deleted, got err=%v", err)
					}
				})
			}
		})

		t.Run("matching soft-deleted remote retry removes finalizer without DeleteWARPConnector", func(t *testing.T) {
			remote := newFakeWARPConnectorCloudflare()
			remote.connector = flarecloudflare.WARPConnector{
				ID: "warp-1", Name: "tenant-warp", AccountTag: "0123456789abcdef0123456789abcdef",
				TunnelType: flarecloudflare.TunnelTypeWARPConnector, DeletedAt: new(now),
			}
			warp := &v1alpha1.WARPConnector{
				ObjectMeta: metav1.ObjectMeta{
					Name: "warp", Namespace: "tenant", Generation: 1,
					DeletionTimestamp: &deletedAt, Finalizers: []string{v1alpha1.WARPConnectorFinalizer},
				},
				Spec: v1alpha1.WARPConnectorSpec{
					AccountRef:     corev1.LocalObjectReference{Name: "account"},
					Name:           "tenant-warp",
					DeletionPolicy: v1alpha1.DeletionPolicyDelete,
				},
				Status: v1alpha1.WARPConnectorStatus{
					TunnelID:          "warp-1",
					AccountID:         "0123456789abcdef0123456789abcdef",
					Name:              "tenant-warp",
					OwnershipVerified: true,
				},
			}
			objs := append(pr6BaseClusterObjects(), pr6RevokedAccount(now), warp)
			kube := accessApplicationTestClientBuilder(scheme).WithStatusSubresource(&v1alpha1.WARPConnector{}).WithObjects(objs...).Build()
			reconciler := &WARPConnectorReconciler{
				Client: kube, Scheme: scheme, Now: func() time.Time { return now },
				NewCloudflareClient: func(string, string) (flarecloudflare.WARPConnectorAPI, error) { return remote, nil },
			}
			if _, err := reconciler.Reconcile(ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(warp)}); err != nil {
				t.Fatalf("matching soft-deleted WARPConnector retry failed: %v", err)
			}
			if remote.deletes != 0 {
				t.Fatalf("expected 0 DeleteWARPConnector calls on matching soft-deleted remote, got %d", remote.deletes)
			}
			if err := kube.Get(ctx, client.ObjectKeyFromObject(warp), new(v1alpha1.WARPConnector)); !apierrors.IsNotFound(err) {
				t.Fatalf("expected WARPConnector removed on matching soft-deleted retry, got err=%v", err)
			}
		})

		t.Run("legacy empty Status.AccountID cleans up under valid grant", func(t *testing.T) {
			remote := newFakeWARPConnectorCloudflare()
			remote.connector = flarecloudflare.WARPConnector{
				ID: "warp-1", Name: "tenant-warp", AccountTag: "0123456789abcdef0123456789abcdef",
				TunnelType: flarecloudflare.TunnelTypeWARPConnector,
			}
			warp := &v1alpha1.WARPConnector{
				ObjectMeta: metav1.ObjectMeta{
					Name: "warp", Namespace: "tenant", Generation: 1,
					DeletionTimestamp: &deletedAt, Finalizers: []string{v1alpha1.WARPConnectorFinalizer},
				},
				Spec: v1alpha1.WARPConnectorSpec{
					AccountRef:     corev1.LocalObjectReference{Name: "account"},
					Name:           "tenant-warp",
					DeletionPolicy: v1alpha1.DeletionPolicyDelete,
				},
				Status: v1alpha1.WARPConnectorStatus{
					TunnelID:          "warp-1",
					OwnershipVerified: true,
				},
			}
			objs := append(pr6BaseClusterObjects(), pr6GrantedAccount(now), warp)
			kube := accessApplicationTestClientBuilder(scheme).WithStatusSubresource(&v1alpha1.WARPConnector{}).WithObjects(objs...).Build()
			reconciler := &WARPConnectorReconciler{
				Client: kube, Scheme: scheme, Now: func() time.Time { return now },
				NewCloudflareClient: func(string, string) (flarecloudflare.WARPConnectorAPI, error) { return remote, nil },
			}
			if _, err := reconciler.Reconcile(ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(warp)}); err != nil {
				t.Fatalf("legacy empty Status.AccountID delete under valid grant failed: %v", err)
			}
			if remote.deletes != 1 {
				t.Fatalf("WARPConnector deletes = %d, want 1", remote.deletes)
			}
			if err := kube.Get(ctx, client.ObjectKeyFromObject(warp), new(v1alpha1.WARPConnector)); !apierrors.IsNotFound(err) {
				t.Fatalf("expected legacy WARPConnector deleted, got err=%v", err)
			}
		})
	})

	t.Run("6_DeviceProfile", func(t *testing.T) {
		newDeviceProfileKube := func(objs ...client.Object) client.Client {
			return accessApplicationTestClientBuilder(scheme).
				WithStatusSubresource(&v1alpha1.DeviceProfile{}).
				WithIndex(&v1alpha1.DeviceProfile{}, deviceProfileAccountIndex, func(object client.Object) []string {
					return []string{object.(*v1alpha1.DeviceProfile).Spec.AccountRef.Name}
				}).
				WithIndex(&v1alpha1.CloudflareAccount{}, deviceProfileCloudflareAccountIDIndex, func(object client.Object) []string {
					return []string{object.(*v1alpha1.CloudflareAccount).Spec.AccountID}
				}).
				WithObjects(objs...).
				Build()
		}

		t.Run("verified custom DeviceProfile cleans up after grant revocation", func(t *testing.T) {
			api := newFakeDeviceProfileCloudflare()
			api.custom["dp-1"] = flarecloudflare.DeviceProfile{PolicyID: "dp-1", Name: "custom-profile"}
			profile := &v1alpha1.DeviceProfile{
				ObjectMeta: metav1.ObjectMeta{
					Name: "profile", Namespace: "tenant", Generation: 1,
					DeletionTimestamp: &deletedAt, Finalizers: []string{v1alpha1.DeviceProfileFinalizer},
				},
				Spec: v1alpha1.DeviceProfileSpec{
					AccountRef: corev1.LocalObjectReference{Name: "account"},
					Profile: v1alpha1.DeviceProfileTarget{
						Kind:   v1alpha1.DeviceProfileKindCustom,
						Fields: &v1alpha1.DeviceProfileFields{Name: new("custom-profile")},
					},
					SplitTunnel:      v1alpha1.DeviceProfileSplitTunnel{Mode: v1alpha1.DeviceProfileSplitTunnelModeInclude},
					ManagementPolicy: v1alpha1.ManagementPolicyManaged,
					DeletionPolicy:   v1alpha1.DeletionPolicyDelete,
				},
				Status: v1alpha1.DeviceProfileStatus{ProfileID: "dp-1", OwnershipVerified: true},
			}
			objs := append(pr6BaseClusterObjects(), pr6RevokedAccount(now), profile)
			kube := newDeviceProfileKube(objs...)
			reconciler := &DeviceProfileReconciler{Client: kube, APIReader: kube, Scheme: scheme, NewCloudflareClient: api.Client}
			if _, err := reconciler.Reconcile(ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(profile)}); err != nil {
				t.Fatalf("verified DeviceProfile delete failed after grant revocation: %v", err)
			}
			if !slices.Contains(api.calls, "DeleteCustom") {
				t.Fatalf("expected DeleteCustom call, got calls=%v", api.calls)
			}
			if err := kube.Get(ctx, client.ObjectKeyFromObject(profile), new(v1alpha1.DeviceProfile)); !apierrors.IsNotFound(err) {
				t.Fatalf("expected DeviceProfile deleted, got err=%v", err)
			}
		})

		t.Run("OwnershipVerified=False makes zero API calls", func(t *testing.T) {
			api := newFakeDeviceProfileCloudflare()
			api.custom["victim-dp"] = flarecloudflare.DeviceProfile{PolicyID: "victim-dp", Name: "victim"}
			profile := &v1alpha1.DeviceProfile{
				ObjectMeta: metav1.ObjectMeta{
					Name: "profile", Namespace: "tenant", Generation: 1,
					DeletionTimestamp: &deletedAt, Finalizers: []string{v1alpha1.DeviceProfileFinalizer},
				},
				Spec: v1alpha1.DeviceProfileSpec{
					AccountRef:       corev1.LocalObjectReference{Name: "account"},
					Profile:          v1alpha1.DeviceProfileTarget{Kind: v1alpha1.DeviceProfileKindCustom},
					SplitTunnel:      v1alpha1.DeviceProfileSplitTunnel{Mode: v1alpha1.DeviceProfileSplitTunnelModeInclude},
					ManagementPolicy: v1alpha1.ManagementPolicyManaged,
					DeletionPolicy:   v1alpha1.DeletionPolicyDelete,
				},
				Status: v1alpha1.DeviceProfileStatus{ProfileID: "victim-dp", OwnershipVerified: false},
			}
			objs := append(pr6BaseClusterObjects(), pr6RevokedAccount(now), profile)
			kube := newDeviceProfileKube(objs...)
			clientCalls := 0
			reconciler := &DeviceProfileReconciler{
				Client: kube, APIReader: kube, Scheme: scheme,
				NewCloudflareClient: func(t, id string) (flarecloudflare.DeviceProfileAPI, error) {
					clientCalls++
					return api.Client(t, id)
				},
			}
			if _, err := reconciler.Reconcile(ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(profile)}); err != nil {
				t.Fatalf("unverified DeviceProfile delete error: %v", err)
			}
			if clientCalls != 0 || len(api.calls) != 0 {
				t.Fatalf("expected zero Cloudflare calls, got clientCalls=%d calls=%v", clientCalls, api.calls)
			}
		})

		t.Run("OwnershipVerified=True fail-closed checks on remote DeviceProfile", func(t *testing.T) {
			for _, tc := range []struct {
				name        string
				fields      *v1alpha1.DeviceProfileFields
				expect      v1alpha1.AdoptionExpect
				extRef      *v1alpha1.DeviceProfileExternalReference
				remote      flarecloudflare.DeviceProfile
				wantRequeue time.Duration
			}{
				{
					name:        "wrong remote name",
					fields:      &v1alpha1.DeviceProfileFields{Name: new("expected-name")},
					remote:      flarecloudflare.DeviceProfile{PolicyID: "dp-1", Name: "foreign-name"},
					wantRequeue: privateNetworkRequeue,
				},
				{
					name:        "remote default profile",
					fields:      &v1alpha1.DeviceProfileFields{Name: new("custom-profile")},
					remote:      flarecloudflare.DeviceProfile{PolicyID: "dp-1", Default: true, Name: "custom-profile"},
					wantRequeue: privateNetworkRequeue,
				},
				{
					name:   "missing name proof",
					remote: flarecloudflare.DeviceProfile{PolicyID: "dp-1", Name: "custom-profile"},
				},
				{
					name:   "mismatched externalRef profileId",
					fields: &v1alpha1.DeviceProfileFields{Name: new("custom-profile")},
					extRef: &v1alpha1.DeviceProfileExternalReference{ProfileID: "other-dp"},
					remote: flarecloudflare.DeviceProfile{PolicyID: "dp-1", Name: "custom-profile"},
				},
			} {
				t.Run(tc.name, func(t *testing.T) {
					api := newFakeDeviceProfileCloudflare()
					api.custom["dp-1"] = tc.remote
					profile := &v1alpha1.DeviceProfile{
						ObjectMeta: metav1.ObjectMeta{
							Name: "profile", Namespace: "tenant", Generation: 1,
							DeletionTimestamp: &deletedAt, Finalizers: []string{v1alpha1.DeviceProfileFinalizer},
						},
						Spec: v1alpha1.DeviceProfileSpec{
							AccountRef:       corev1.LocalObjectReference{Name: "account"},
							Profile:          v1alpha1.DeviceProfileTarget{Kind: v1alpha1.DeviceProfileKindCustom, Fields: tc.fields},
							SplitTunnel:      v1alpha1.DeviceProfileSplitTunnel{Mode: v1alpha1.DeviceProfileSplitTunnelModeInclude},
							ManagementPolicy: v1alpha1.ManagementPolicyManaged,
							Adoption:         v1alpha1.AdoptionSpec{Expect: tc.expect},
							ExternalRef:      tc.extRef,
							DeletionPolicy:   v1alpha1.DeletionPolicyDelete,
						},
						Status: v1alpha1.DeviceProfileStatus{ProfileID: "dp-1", OwnershipVerified: true},
					}
					objs := append(pr6BaseClusterObjects(), pr6RevokedAccount(now), profile)
					kube := newDeviceProfileKube(objs...)
					reconciler := &DeviceProfileReconciler{Client: kube, APIReader: kube, Scheme: scheme, NewCloudflareClient: api.Client}
					if res, err := reconciler.Reconcile(ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(profile)}); err != nil || res.RequeueAfter != tc.wantRequeue {
						t.Fatalf("expected invalid/mismatched DeviceProfile delete to fail closed without backoff (wantRequeue=%v), res=%+v err=%v", tc.wantRequeue, res, err)
					}
					if slices.Contains(api.calls, "DeleteCustom") {
						t.Fatalf("expected 0 DeleteCustom calls, got calls=%v", api.calls)
					}
					var stored v1alpha1.DeviceProfile
					if err := kube.Get(ctx, client.ObjectKeyFromObject(profile), &stored); err != nil {
						t.Fatal(err)
					}
					if blocked := meta.FindStatusCondition(stored.Status.Conditions, "CleanupBlocked"); blocked == nil || blocked.Status != metav1.ConditionTrue {
						t.Fatalf("CleanupBlocked = %#v, want True", blocked)
					}
					if !slices.Contains(stored.Finalizers, v1alpha1.DeviceProfileFinalizer) {
						t.Fatal("expected finalizer retained on failed DeviceProfile verification")
					}
				})
			}
		})

		t.Run("OwnershipVerified=True already deleted remotely removes finalizer cleanly", func(t *testing.T) {
			api := newFakeDeviceProfileCloudflare()
			profile := &v1alpha1.DeviceProfile{
				ObjectMeta: metav1.ObjectMeta{
					Name: "profile", Namespace: "tenant", Generation: 1,
					DeletionTimestamp: &deletedAt, Finalizers: []string{v1alpha1.DeviceProfileFinalizer},
				},
				Spec: v1alpha1.DeviceProfileSpec{
					AccountRef: corev1.LocalObjectReference{Name: "account"},
					Profile: v1alpha1.DeviceProfileTarget{
						Kind:   v1alpha1.DeviceProfileKindCustom,
						Fields: &v1alpha1.DeviceProfileFields{Name: new("custom-profile")},
					},
					SplitTunnel:      v1alpha1.DeviceProfileSplitTunnel{Mode: v1alpha1.DeviceProfileSplitTunnelModeInclude},
					ManagementPolicy: v1alpha1.ManagementPolicyManaged,
					DeletionPolicy:   v1alpha1.DeletionPolicyDelete,
				},
				Status: v1alpha1.DeviceProfileStatus{ProfileID: "dp-missing", OwnershipVerified: true},
			}
			objs := append(pr6BaseClusterObjects(), pr6RevokedAccount(now), profile)
			kube := newDeviceProfileKube(objs...)
			reconciler := &DeviceProfileReconciler{
				Client: kube, APIReader: kube, Scheme: scheme,
				NewCloudflareClient: func(string, string) (flarecloudflare.DeviceProfileAPI, error) {
					return &pr6NotFoundDeviceProfileAPI{fakeDeviceProfileCloudflare: api}, nil
				},
			}
			if _, err := reconciler.Reconcile(ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(profile)}); err != nil {
				t.Fatalf("expected 404 DeviceProfile delete to remove finalizer cleanly, got: %v", err)
			}
			if slices.Contains(api.calls, "DeleteCustom") {
				t.Fatalf("expected 0 DeleteCustom calls on 404, got %v", api.calls)
			}
			if err := kube.Get(ctx, client.ObjectKeyFromObject(profile), new(v1alpha1.DeviceProfile)); !apierrors.IsNotFound(err) {
				t.Fatalf("expected DeviceProfile removed on 404, got err=%v", err)
			}
		})

		t.Run("verified AdoptById renamed DeviceProfile cleans up under valid grant and after revocation", func(t *testing.T) {
			for _, tc := range []struct {
				name       string
				remoteName string
				account    *v1alpha1.CloudflareAccount
			}{
				{name: "renamed under valid grant", remoteName: "new-profile", account: pr6GrantedAccount(now)},
				{name: "renamed after grant revocation", remoteName: "new-profile", account: pr6RevokedAccount(now)},
				{name: "pre-rename after grant revocation", remoteName: "old-profile", account: pr6RevokedAccount(now)},
			} {
				t.Run(tc.name, func(t *testing.T) {
					api := newFakeDeviceProfileCloudflare()
					api.custom["dp-1"] = flarecloudflare.DeviceProfile{PolicyID: "dp-1", Name: tc.remoteName}
					profile := &v1alpha1.DeviceProfile{
						ObjectMeta: metav1.ObjectMeta{
							Name: "profile", Namespace: "tenant", Generation: 1,
							DeletionTimestamp: &deletedAt, Finalizers: []string{v1alpha1.DeviceProfileFinalizer},
						},
						Spec: v1alpha1.DeviceProfileSpec{
							AccountRef: corev1.LocalObjectReference{Name: "account"},
							Profile: v1alpha1.DeviceProfileTarget{
								Kind:   v1alpha1.DeviceProfileKindCustom,
								Fields: &v1alpha1.DeviceProfileFields{Name: new("new-profile")},
							},
							SplitTunnel:      v1alpha1.DeviceProfileSplitTunnel{Mode: v1alpha1.DeviceProfileSplitTunnelModeInclude},
							ManagementPolicy: v1alpha1.ManagementPolicyManaged,
							ExternalRef:      &v1alpha1.DeviceProfileExternalReference{ProfileID: "dp-1"},
							Adoption:         v1alpha1.AdoptionSpec{Mode: v1alpha1.AdoptionModeAdoptByID, Expect: v1alpha1.AdoptionExpect{Name: "old-profile"}},
							DeletionPolicy:   v1alpha1.DeletionPolicyDelete,
						},
						Status: v1alpha1.DeviceProfileStatus{ProfileID: "dp-1", OwnershipVerified: true},
					}
					objs := append(pr6BaseClusterObjects(), tc.account, profile)
					kube := newDeviceProfileKube(objs...)
					reconciler := &DeviceProfileReconciler{Client: kube, APIReader: kube, Scheme: scheme, NewCloudflareClient: api.Client}
					if _, err := reconciler.Reconcile(ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(profile)}); err != nil {
						t.Fatalf("AdoptById renamed DeviceProfile delete failed: %v", err)
					}
					if !slices.Contains(api.calls, "DeleteCustom") {
						t.Fatalf("expected DeleteCustom call, got calls=%v", api.calls)
					}
					if err := kube.Get(ctx, client.ObjectKeyFromObject(profile), new(v1alpha1.DeviceProfile)); !apierrors.IsNotFound(err) {
						t.Fatalf("expected DeviceProfile deleted, got err=%v", err)
					}
				})
			}
		})
	})
}

func TestQA4E1_VirtualNetworkAndWARPConnectorWaitForTerminatingRoutes(t *testing.T) {
	ctx := context.Background()
	scheme := newPR6Scheme(t)
	now := time.Date(2026, time.November, 30, 9, 0, 0, 0, time.UTC)
	deletedAt := metav1.NewTime(now)

	grantedAccount := &v1alpha1.CloudflareAccount{
		ObjectMeta: metav1.ObjectMeta{Name: "account", Generation: 1},
		Spec: v1alpha1.CloudflareAccountSpec{
			AccountID: "0123456789abcdef0123456789abcdef",
			Credentials: v1alpha1.CloudflareAccountCredentials{
				APITokenSecretRef: v1alpha1.NamespacedSecretKeyReference{Namespace: "platform", Name: "cf-token", Key: "token"},
			},
			Grants: []v1alpha1.CloudflareAccountGrant{{
				NamespaceSelector: metav1.LabelSelector{},
				Hostnames:         []string{"*"},
				Zones:             []string{"*"},
				Exposures:         []v1alpha1.Exposure{v1alpha1.ExposurePublic, v1alpha1.ExposurePrivate},
				PlatformObjects:   v1alpha1.GrantPermissionAllowed,
				PrivateRoutes: &v1alpha1.CloudflarePrivateRouteGrant{
					NetworkRouteSelector:  &metav1.LabelSelector{},
					HostnameRouteSelector: &metav1.LabelSelector{},
				},
			}},
		},
		Status: v1alpha1.CloudflareAccountStatus{Conditions: []metav1.Condition{
			{Type: v1alpha1.CloudflareAccountConditionAccepted, Status: metav1.ConditionTrue, Reason: "Accepted", ObservedGeneration: 1, LastTransitionTime: metav1.NewTime(now)},
			{Type: v1alpha1.CloudflareAccountConditionCredentialsValid, Status: metav1.ConditionTrue, Reason: "Verified", ObservedGeneration: 1, LastTransitionTime: metav1.NewTime(now)},
		}},
	}

	t.Run("VirtualNetwork waits for terminating NetworkRoute then deletes when gone", func(t *testing.T) {
		ownerComment := flarecloudflare.PrivateResourceComment("cluster-uid", "tenant", "vnet", "")
		api := newFakePrivateNetworkCloudflare()
		api.putVirtualNetwork(flarecloudflare.VirtualNetwork{ID: "vnet-1", Name: "tenant-vnet", Comment: ownerComment})

		vnet := &v1alpha1.VirtualNetwork{
			ObjectMeta: metav1.ObjectMeta{
				Name: "vnet", Namespace: "tenant", Generation: 1,
				DeletionTimestamp: &deletedAt, Finalizers: []string{v1alpha1.VirtualNetworkFinalizer},
			},
			Spec: v1alpha1.VirtualNetworkSpec{
				AccountRef:     corev1.LocalObjectReference{Name: "account"},
				Name:           "tenant-vnet",
				DeletionPolicy: v1alpha1.DeletionPolicyDelete,
			},
			Status: v1alpha1.VirtualNetworkStatus{
				VirtualNetworkID: "vnet-1", Name: "tenant-vnet", Comment: ownerComment, OwnershipVerified: true,
			},
		}
		terminatingRoute := &v1alpha1.NetworkRoute{
			ObjectMeta: metav1.ObjectMeta{
				Name: "term-nr", Namespace: "tenant", Generation: 1,
				DeletionTimestamp: &deletedAt, Finalizers: []string{v1alpha1.NetworkRouteFinalizer},
			},
			Spec: v1alpha1.NetworkRouteSpec{
				AccountRef:        corev1.LocalObjectReference{Name: "account"},
				Network:           "10.10.0.0/16",
				TunnelRef:         v1alpha1.TunnelReference{Name: "edge"},
				VirtualNetworkRef: &corev1.LocalObjectReference{Name: "vnet"},
			},
		}
		objs := append(pr6BaseClusterObjects(), grantedAccount, vnet, terminatingRoute)
		kube := accessApplicationTestClientBuilder(scheme).WithStatusSubresource(&v1alpha1.VirtualNetwork{}).WithObjects(objs...).Build()
		reconciler := &VirtualNetworkReconciler{Client: kube, Scheme: scheme, NewCloudflareClient: api.Client, Now: func() time.Time { return now }}

		if res, err := reconciler.Reconcile(ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(vnet)}); err != nil || res.RequeueAfter != 0 {
			t.Fatalf("VirtualNetwork deletion while referencing terminating NetworkRoute returned res=%+v err=%v, want Result{} nil", res, err)
		}
		if api.count("DeleteVirtualNetwork") != 0 {
			t.Fatalf("DeleteVirtualNetwork called prematurely while route terminating: %v", api.callsSnapshot())
		}
		var current v1alpha1.VirtualNetwork
		if err := kube.Get(ctx, client.ObjectKeyFromObject(vnet), &current); err != nil {
			t.Fatal(err)
		}
		blocked := meta.FindStatusCondition(current.Status.Conditions, "CleanupBlocked")
		if blocked == nil || blocked.Status != metav1.ConditionTrue || blocked.Reason != "Referenced" || !strings.Contains(blocked.Message, "tenant/term-nr") {
			t.Fatalf("CleanupBlocked = %#v, want True/Referenced naming tenant/term-nr", blocked)
		}

		// Remove the terminating route's finalizer so it disappears from the cluster.
		beforeRoute := terminatingRoute.DeepCopy()
		terminatingRoute.Finalizers = nil
		if err := kube.Patch(ctx, terminatingRoute, client.MergeFrom(beforeRoute)); err != nil {
			t.Fatal(err)
		}

		if _, err := reconciler.Reconcile(ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(vnet)}); err != nil {
			t.Fatalf("VirtualNetwork deletion failed after terminating route was gone: %v", err)
		}
		if api.count("DeleteVirtualNetwork") != 1 {
			t.Fatalf("DeleteVirtualNetwork count = %d, want 1", api.count("DeleteVirtualNetwork"))
		}
		if err := kube.Get(ctx, client.ObjectKeyFromObject(vnet), new(v1alpha1.VirtualNetwork)); !apierrors.IsNotFound(err) {
			t.Fatalf("expected VirtualNetwork removed, got err=%v", err)
		}
	})

	t.Run("WARPConnector waits for terminating NetworkRoute and HostnameRoute then deletes when gone", func(t *testing.T) {
		remote := newFakeWARPConnectorCloudflare()
		remote.connector = flarecloudflare.WARPConnector{
			ID: "warp-1", Name: "tenant-warp", AccountTag: "0123456789abcdef0123456789abcdef",
			TunnelType: flarecloudflare.TunnelTypeWARPConnector,
		}
		warp := &v1alpha1.WARPConnector{
			ObjectMeta: metav1.ObjectMeta{
				Name: "warp", Namespace: "tenant", Generation: 1,
				DeletionTimestamp: &deletedAt, Finalizers: []string{v1alpha1.WARPConnectorFinalizer},
			},
			Spec: v1alpha1.WARPConnectorSpec{
				AccountRef:     corev1.LocalObjectReference{Name: "account"},
				Name:           "tenant-warp",
				DeletionPolicy: v1alpha1.DeletionPolicyDelete,
			},
			Status: v1alpha1.WARPConnectorStatus{
				TunnelID: "warp-1", AccountID: "0123456789abcdef0123456789abcdef", OwnershipVerified: true,
			},
		}
		termNR := &v1alpha1.NetworkRoute{
			ObjectMeta: metav1.ObjectMeta{
				Name: "term-nr", Namespace: "tenant", Generation: 1,
				DeletionTimestamp: &deletedAt, Finalizers: []string{v1alpha1.NetworkRouteFinalizer},
			},
			Spec: v1alpha1.NetworkRouteSpec{
				AccountRef: corev1.LocalObjectReference{Name: "account"},
				Network:    "10.10.0.0/16",
				TunnelRef:  v1alpha1.TunnelReference{Kind: v1alpha1.TunnelReferenceKindWARPConnector, Name: "warp"},
			},
		}
		termHR := &v1alpha1.HostnameRoute{
			ObjectMeta: metav1.ObjectMeta{
				Name: "term-hr", Namespace: "tenant", Generation: 1,
				DeletionTimestamp: &deletedAt, Finalizers: []string{v1alpha1.HostnameRouteFinalizer},
			},
			Spec: v1alpha1.HostnameRouteSpec{
				AccountRef: corev1.LocalObjectReference{Name: "account"},
				Hostname:   "app.private.internal",
				TunnelRef:  v1alpha1.TunnelReference{Kind: v1alpha1.TunnelReferenceKindWARPConnector, Name: "warp"},
			},
		}
		objs := append(pr6BaseClusterObjects(), grantedAccount, warp, termNR, termHR)
		kube := accessApplicationTestClientBuilder(scheme).WithStatusSubresource(&v1alpha1.WARPConnector{}).WithObjects(objs...).Build()
		reconciler := &WARPConnectorReconciler{
			Client: kube, Scheme: scheme, Now: func() time.Time { return now },
			NewCloudflareClient: func(string, string) (flarecloudflare.WARPConnectorAPI, error) { return remote, nil },
		}

		res, err := reconciler.Reconcile(ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(warp)})
		if err != nil {
			t.Fatalf("unexpected error while blocked by terminating routes: %v", err)
		}
		if res.RequeueAfter == 0 || remote.deletes != 0 {
			t.Fatalf("expected RequeueAfter > 0 and 0 deletes while terminating routes exist, got res=%+v deletes=%d", res, remote.deletes)
		}
		var current v1alpha1.WARPConnector
		if err := kube.Get(ctx, client.ObjectKeyFromObject(warp), &current); err != nil {
			t.Fatal(err)
		}
		blocked := meta.FindStatusCondition(current.Status.Conditions, v1alpha1.WARPConnectorConditionCleanupBlocked)
		if blocked == nil || blocked.Status != metav1.ConditionTrue || blocked.Reason != "Referenced" ||
			!strings.Contains(blocked.Message, "NetworkRoute tenant/term-nr") ||
			!strings.Contains(blocked.Message, "HostnameRoute tenant/term-hr") {
			t.Fatalf("CleanupBlocked = %#v, want True/Referenced naming both terminating routes", blocked)
		}

		// Remove NetworkRoute; HostnameRoute still terminating must still block.
		beforeNR := termNR.DeepCopy()
		termNR.Finalizers = nil
		if err := kube.Patch(ctx, termNR, client.MergeFrom(beforeNR)); err != nil {
			t.Fatal(err)
		}
		res, err = reconciler.Reconcile(ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(warp)})
		if err != nil || res.RequeueAfter == 0 || remote.deletes != 0 {
			t.Fatalf("expected still blocked while terminating HostnameRoute exists, got res=%+v err=%v deletes=%d", res, err, remote.deletes)
		}

		// Remove HostnameRoute; WARPConnector deletion must now proceed.
		beforeHR := termHR.DeepCopy()
		termHR.Finalizers = nil
		if err := kube.Patch(ctx, termHR, client.MergeFrom(beforeHR)); err != nil {
			t.Fatal(err)
		}
		if _, err := reconciler.Reconcile(ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(warp)}); err != nil {
			t.Fatalf("WARPConnector deletion failed after terminating routes were gone: %v", err)
		}
		if remote.deletes != 1 {
			t.Fatalf("WARPConnector deletes = %d, want 1", remote.deletes)
		}
		if err := kube.Get(ctx, client.ObjectKeyFromObject(warp), new(v1alpha1.WARPConnector)); !apierrors.IsNotFound(err) {
			t.Fatalf("expected WARPConnector removed, got err=%v", err)
		}
	})
}

func pr6CloudflareNotFound(resource, id string) error {
	return &cloudflaresdk.Error{
		StatusCode: http.StatusNotFound,
		Request:    &http.Request{Method: http.MethodGet, URL: &url.URL{Path: "/" + resource + "/" + id}},
		Response:   &http.Response{StatusCode: http.StatusNotFound},
	}
}

type pr6NotFoundWARPConnectorAPI struct {
	*fakeWARPConnectorCloudflare
}

func (f *pr6NotFoundWARPConnectorAPI) GetWARPConnector(_ context.Context, id string) (flarecloudflare.WARPConnector, error) {
	return flarecloudflare.WARPConnector{}, pr6CloudflareNotFound("warp_connector", id)
}

type pr6NotFoundDeviceProfileAPI struct {
	*fakeDeviceProfileCloudflare
}

func (f *pr6NotFoundDeviceProfileAPI) GetCustomDeviceProfile(_ context.Context, id string) (flarecloudflare.DeviceProfile, error) {
	return flarecloudflare.DeviceProfile{}, pr6CloudflareNotFound("devices/policy", id)
}
