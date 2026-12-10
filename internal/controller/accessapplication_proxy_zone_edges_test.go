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
	"encoding/json"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	cloudflaresdk "github.com/cloudflare/cloudflare-go/v7"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	discoveryv1 "k8s.io/api/discovery/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"
	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"

	v1alpha1 "github.com/isac322/flareway/api/v1alpha1"
	"github.com/isac322/flareway/internal/authz"
	flarecloudflare "github.com/isac322/flareway/internal/cloudflare"
	"github.com/isac322/flareway/internal/dataplane"
	"github.com/isac322/flareway/internal/gatewayapi"
	"github.com/isac322/flareway/internal/ownership"
)

const (
	proxyZoneAName          = "zone-a.example"
	proxyZoneBName          = "zone-b.example"
	proxyUnverifiedZoneName = "unverified.example"
)

type proxyFullWorld struct {
	kube                      client.Client
	reconciler                *AccessApplicationReconciler
	remote                    *zonedAccessCloudflare
	application               *v1alpha1.AccessApplication
	account                   *v1alpha1.CloudflareAccount
	keyUnavailable            atomic.Bool
	deleteCheckpointAfterRead atomic.Bool
	cfClientCalls             atomic.Int32
}

func newProxyFullWorld(t *testing.T, specZone string, mutate func(*v1alpha1.AccessApplication, *v1alpha1.CloudflareAccount)) *proxyFullWorld {
	t.Helper()
	scheme := runtime.NewScheme()
	for _, add := range []func(*runtime.Scheme) error{
		corev1.AddToScheme, appsv1.AddToScheme, discoveryv1.AddToScheme, v1alpha1.AddToScheme, gatewayv1.Install,
	} {
		if err := add(scheme); err != nil {
			t.Fatal(err)
		}
	}
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	host := gatewayv1.Hostname("proxy.zone-a.example")
	sec := gatewayv1.SectionName("web")
	p80 := gatewayv1.PortNumber(80)
	epPort := int32(8080)
	ready := true
	latch := `{"claims":[{"tunnel":"edge","protectionDomain":"proxy-domain","hostname":"proxy.zone-a.example","baselineVersion":1}]}`

	application := &v1alpha1.AccessApplication{
		ObjectMeta: metav1.ObjectMeta{
			Name: "proxy", Namespace: "tenant", UID: types.UID("proxy-uid"), Generation: 2,
			Finalizers: []string{v1alpha1.AccessApplicationFinalizer},
			Annotations: map[string]string{
				accessApplicationRevocationAnnotation:   latch,
				accessApplicationRemoteAttemptAnnotation: "true",
			},
		},
		Spec: v1alpha1.AccessApplicationSpec{
			AccountRef:       corev1.LocalObjectReference{Name: "account"},
			Zone:             specZone,
			Type:             v1alpha1.AccessApplicationTypeProxyEndpoint,
			ProxyEndpoint:    &v1alpha1.AccessProxyEndpointApplicationSpec{},
			ManagementPolicy: v1alpha1.ManagementPolicyManaged,
			DeletionPolicy:   v1alpha1.DeletionPolicyDelete,
			TargetRefs: []gatewayv1.LocalPolicyTargetReferenceWithSectionName{{
				Group: "gateway.networking.k8s.io", Kind: "Gateway", Name: "edge", SectionName: &sec,
			}},
		},
		Status: v1alpha1.AccessApplicationStatus{
			ApplicationID:     "old-app",
			OwnershipVerified: true,
			Type:              v1alpha1.AccessApplicationTypeProxyEndpoint,
			Domain:            "proxy.zone-a.example",
			ZoneID:            proxyZoneA,
			DataPlanes: []v1alpha1.AccessApplicationDataPlaneStatus{{
				Tunnel: "edge", Listener: "web", ProtectionDomain: "proxy-domain", EnvoyPort: 18081,
			}},
			Destinations: []v1alpha1.AccessApplicationDestinationStatus{{
				Type: v1alpha1.AccessApplicationDestinationPublic, URI: "proxy.zone-a.example",
			}},
		},
	}

	account := &v1alpha1.CloudflareAccount{
		ObjectMeta: metav1.ObjectMeta{Name: "account", Generation: 1},
		Spec: v1alpha1.CloudflareAccountSpec{
			AccountID:   testProxyAccountID,
			Credentials: v1alpha1.CloudflareAccountCredentials{APITokenSecretRef: v1alpha1.NamespacedSecretKeyReference{Name: "token", Namespace: "tenant", Key: "token"}},
			Grants: []v1alpha1.CloudflareAccountGrant{{
				NamespaceSelector: metav1.LabelSelector{},
				Hostnames:         []string{"*"},
				Zones:             []string{"*"},
				Exposures:         []v1alpha1.Exposure{v1alpha1.ExposurePublic},
				PlatformObjects:   v1alpha1.GrantPermissionAllowed,
			}},
		},
		Status: v1alpha1.CloudflareAccountStatus{
			Verified: v1alpha1.CloudflareAccountVerifiedStatus{
				AccountID:  testProxyAccountID,
				TeamName:   "team",
				AuthDomain: "team.cloudflareaccess.com",
				Zones: []v1alpha1.CloudflareVerifiedZone{
					{ID: proxyZoneA, Name: proxyZoneAName},
					{ID: proxyZoneB, Name: proxyZoneBName},
				},
			},
			Conditions: []metav1.Condition{
				{Type: v1alpha1.CloudflareAccountConditionAccepted, Status: metav1.ConditionTrue, Reason: "Valid", ObservedGeneration: 1},
				{Type: v1alpha1.CloudflareAccountConditionCredentialsValid, Status: metav1.ConditionTrue, Reason: "Valid", ObservedGeneration: 1},
			},
		},
	}

	if mutate != nil {
		mutate(application, account)
	}

	tunnel := &v1alpha1.CloudflareTunnel{
		ObjectMeta: metav1.ObjectMeta{Name: "edge", Namespace: "tenant", UID: "t-uid", Generation: 1},
		Spec:       v1alpha1.CloudflareTunnelSpec{AccountRef: corev1.LocalObjectReference{Name: "account"}, ManagementPolicy: v1alpha1.ManagementPolicyManaged},
		Status: v1alpha1.CloudflareTunnelStatus{
			TunnelID: "tid", AccountID: testProxyAccountID, OwnershipVerified: true,
			GatewayRef: &corev1.LocalObjectReference{Name: "edge"}, GatewayUID: "gw-uid",
			ConfigVersion: v1alpha1.CloudflareTunnelConfigVersion{Desired: 2, Applied: 2},
			Hostnames: []v1alpha1.CloudflareTunnelHostnameStatus{{
				Hostname: "proxy.zone-a.example", ProtectionDomain: "proxy-domain",
				AccessApplication: "tenant/proxy", Guard: v1alpha1.HostnameGuardBlocked, AppliedVersion: 2,
			}},
		},
	}

	objs := []client.Object{
		application, account, tunnel,
		&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "kube-system", UID: "cluster-uid"}},
		&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: dataplane.DefaultOperatorNamespace}},
		&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "tenant", Labels: map[string]string{"kubernetes.io/metadata.name": "tenant"}}},
		&corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: "token", Namespace: "tenant"}, Data: map[string][]byte{"token": []byte("test-token")}},
		&gatewayv1.GatewayClass{ObjectMeta: metav1.ObjectMeta{Name: "flareway"}, Spec: gatewayv1.GatewayClassSpec{ControllerName: gatewayapi.ControllerName}},
		&gatewayv1.Gateway{ObjectMeta: metav1.ObjectMeta{Name: "edge", Namespace: "tenant", UID: "gw-uid", Generation: 1}, Spec: gatewayv1.GatewaySpec{
			GatewayClassName: "flareway",
			Infrastructure:   &gatewayv1.GatewayInfrastructure{ParametersRef: &gatewayv1.LocalParametersReference{Group: v1alpha1.Group, Kind: "CloudflareTunnel", Name: "edge"}},
			Listeners:        []gatewayv1.Listener{{Name: "web", Hostname: &host, Port: 443, Protocol: gatewayv1.HTTPSProtocolType}},
		}},
		&gatewayv1.HTTPRoute{ObjectMeta: metav1.ObjectMeta{Name: "r", Namespace: "tenant", Generation: 1}, Spec: gatewayv1.HTTPRouteSpec{
			CommonRouteSpec: gatewayv1.CommonRouteSpec{ParentRefs: []gatewayv1.ParentReference{{Name: "edge", SectionName: &sec}}},
			Hostnames:       []gatewayv1.Hostname{host},
			Rules:           []gatewayv1.HTTPRouteRule{{BackendRefs: []gatewayv1.HTTPBackendRef{{BackendRef: gatewayv1.BackendRef{BackendObjectReference: gatewayv1.BackendObjectReference{Name: "svc", Port: &p80}}}}}},
		}},
		&corev1.Service{ObjectMeta: metav1.ObjectMeta{Name: "svc", Namespace: "tenant"}, Spec: corev1.ServiceSpec{ClusterIP: "10.96.0.10", Ports: []corev1.ServicePort{{Port: 80}}}},
		&discoveryv1.EndpointSlice{ObjectMeta: metav1.ObjectMeta{Name: "svc-1", Namespace: "tenant", Labels: map[string]string{discoveryv1.LabelServiceName: "svc"}}, AddressType: discoveryv1.AddressTypeIPv4, Ports: []discoveryv1.EndpointPort{{Port: &epPort}}, Endpoints: []discoveryv1.Endpoint{{Addresses: []string{"10.244.0.10"}, Conditions: discoveryv1.EndpointConditions{Ready: &ready}}}},
	}

	w := &proxyFullWorld{
		remote:      newZonedAccessCloudflare(),
		application: application,
		account:     account,
	}
	kube := accessApplicationTestClientBuilder(scheme).
		WithStatusSubresource(application, account, tunnel).
		WithObjects(objs...).
		WithInterceptorFuncs(interceptor.Funcs{
			Get: func(ctx context.Context, c client.WithWatch, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
				if key.Name == ownership.SecretName && w.keyUnavailable.Load() {
					return apierrors.NewServiceUnavailable("injected ownership key outage")
				}
				err := c.Get(ctx, key, obj, opts...)
				if err == nil && key.Name == proxyEndpointCheckpointName(w.application.UID) && key.Namespace == w.application.Namespace && w.deleteCheckpointAfterRead.CompareAndSwap(true, false) {
					if delErr := c.Delete(ctx, obj.DeepCopyObject().(client.Object)); delErr != nil && !apierrors.IsNotFound(delErr) {
						return delErr
					}
				}
				return err
			},
		}).
		Build()
	w.kube = kube
	w.reconciler = &AccessApplicationReconciler{
		Client: kube, APIReader: kube, Scheme: scheme,
		Now: func() time.Time { return now },
		NewCloudflareClient: func(string, string) (flarecloudflare.AccessAPI, error) {
			w.cfClientCalls.Add(1)
			return w.remote, nil
		},
	}
	return w
}

func (w *proxyFullWorld) stored(t *testing.T) *v1alpha1.AccessApplication {
	t.Helper()
	var current v1alpha1.AccessApplication
	if err := w.kube.Get(context.Background(), client.ObjectKeyFromObject(w.application), &current); err != nil {
		t.Fatal(err)
	}
	return &current
}

func (w *proxyFullWorld) putParent(zone, id string) {
	w.remote.in(zone).Put(flarecloudflare.AccessApplication{
		ID: id, Type: flarecloudflare.AccessApplicationTypeProxyEndpoint,
		Name: "tenant/proxy", Domain: "proxy.zone-a.example",
	})
}

func (w *proxyFullWorld) putOwnedBypassChild(t *testing.T, zone, id string) {
	t.Helper()
	ownerTag, _, err := w.reconciler.accessIdentity(context.Background(), w.application)
	if err != nil {
		t.Fatal(err)
	}
	childName := bypassChildApplicationName(accessApplicationRemoteName(w.application), "proxy.zone-a.example", "/healthz")
	bypassTag := accessBypassTag(ownerTag, childName)
	w.remote.in(zone).Put(flarecloudflare.AccessApplication{
		ID:     id,
		Type:   flarecloudflare.AccessApplicationTypeSelfHosted,
		Name:   childName,
		Domain: "proxy.zone-a.example/healthz",
		Tags:   []string{accessManagedTag, ownerTag, bypassTag},
	})
	w.remote.in(zone).PutTag(accessManagedTag)
	w.remote.in(zone).PutTag(ownerTag)
	w.remote.in(zone).PutTag(bypassTag)
	w.remote.PutTag(accessManagedTag)
	w.remote.PutTag(ownerTag)
	w.remote.PutTag(bypassTag)
}

func (w *proxyFullWorld) writeUnsignedCheckpoint(t *testing.T, cp accessApplicationProxyCheckpoint) {
	t.Helper()
	payload, err := json.Marshal(cp)
	if err != nil {
		t.Fatal(err)
	}
	w.writeCheckpointBytes(t, map[string][]byte{accessApplicationProxyIdentityKey: payload})
}

func (w *proxyFullWorld) signCheckpoint(t *testing.T, id, zone string) {
	t.Helper()
	cp := accessApplicationProxyCheckpoint{
		ApplicationID: id,
		AccountID:     testProxyAccountID,
		ZoneID:        zone,
		Type:          flarecloudflare.AccessApplicationTypeProxyEndpoint,
		Domain:        "proxy.zone-a.example",
	}
	if err := w.reconciler.persistProxyEndpointCheckpoint(context.Background(), w.application, cp); err != nil {
		t.Fatal(err)
	}
}

func (w *proxyFullWorld) writeCheckpointBytes(t *testing.T, data map[string][]byte) {
	t.Helper()
	ctx := context.Background()
	secret := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: w.application.Namespace, Name: proxyEndpointCheckpointName(w.application.UID)}}
	if err := w.kube.Get(ctx, client.ObjectKeyFromObject(secret), secret); err == nil {
		secret.Data = data
		if err := w.kube.Update(ctx, secret); err != nil {
			t.Fatal(err)
		}
		return
	}
	if err := controllerutil.SetControllerReference(w.application, secret, w.reconciler.Scheme); err != nil {
		t.Fatal(err)
	}
	secret.Type = corev1.SecretTypeOpaque
	secret.Data = data
	if err := w.kube.Create(ctx, secret); err != nil {
		t.Fatal(err)
	}
}

func (w *proxyFullWorld) checkpointBytes(t *testing.T) map[string][]byte {
	t.Helper()
	var secret corev1.Secret
	if err := w.kube.Get(context.Background(), types.NamespacedName{Namespace: w.application.Namespace, Name: proxyEndpointCheckpointName(w.application.UID)}, &secret); err != nil {
		t.Fatal(err)
	}
	return secret.Data
}

func (w *proxyFullWorld) tokensRevokedInStatus(t *testing.T) bool {
	t.Helper()
	var current v1alpha1.AccessApplication
	if err := w.kube.Get(context.Background(), client.ObjectKeyFromObject(w.application), &current); err != nil {
		if apierrors.IsNotFound(err) {
			return false
		}
		t.Fatal(err)
	}
	return current.Status.Revocation != nil && current.Status.Revocation.TokensRevoked
}

func (w *proxyFullWorld) latchTokensRevoked(t *testing.T) bool {
	t.Helper()
	var current v1alpha1.AccessApplication
	if err := w.kube.Get(context.Background(), client.ObjectKeyFromObject(w.application), &current); err != nil {
		if apierrors.IsNotFound(err) {
			return false
		}
		t.Fatal(err)
	}
	latch, ok := gatewayapi.ParseAccessRevocationLatch(current.Annotations[accessApplicationRevocationAnnotation])
	return ok && latch.TokensRevoked
}

func TestProxyEndpointLegacyZoneChangeRevocation(t *testing.T) {
	ctx := context.Background()
	nonLossInvalid := gatewayapi.AccessApplicationCompilation{Accepted: false, Reason: "Invalid", Message: "invalid spec"}

	// QA-1.1, QA-1.2, QA-1.3
	for _, checkpointMode := range []string{"unsigned", "missing"} {
		t.Run("reconcileActive_statusZoneA/"+checkpointMode, func(t *testing.T) {
			w := newProxyFullWorld(t, proxyZoneBName, nil)
			w.putParent(proxyZoneA, "old-app")
			if checkpointMode == "unsigned" {
				w.writeUnsignedCheckpoint(t, accessApplicationProxyCheckpoint{
					ApplicationID: "old-app", Type: flarecloudflare.AccessApplicationTypeProxyEndpoint, Domain: "proxy.zone-a.example",
				})
			}
			if _, err := w.reconciler.reconcileActive(ctx, w.stored(t)); err != nil {
				t.Fatalf("reconcileActive: %v", err)
			}
			if !containsAccessCall(w.remote.in(proxyZoneA).Calls(), "Revoke:old-app") {
				t.Fatalf("zone-a missed Revoke:old-app: %v", w.remote.in(proxyZoneA).Calls())
			}
			if len(w.remote.in(proxyZoneB).Calls()) != 0 {
				t.Fatalf("zone-b was touched: %v", w.remote.in(proxyZoneB).Calls())
			}
			stored := w.stored(t)
			if stored.Annotations[accessApplicationRevocationAnnotation] != "" || stored.Status.Revocation != nil {
				t.Fatalf("latch not cleared after active revocation: ann=%q status=%#v", stored.Annotations[accessApplicationRevocationAnnotation], stored.Status.Revocation)
			}
			// Next active pass hits zone conflict without touching zone-b
			if _, err := w.reconciler.reconcileActive(ctx, stored); err != nil {
				t.Fatalf("second reconcileActive: %v", err)
			}
			if len(w.remote.in(proxyZoneB).Calls()) != 0 {
				t.Fatalf("subsequent active pass touched zone-b: %v", w.remote.in(proxyZoneB).Calls())
			}
		})

		t.Run("reconcileInvalidation_statusZoneA/"+checkpointMode, func(t *testing.T) {
			w := newProxyFullWorld(t, proxyZoneBName, nil)
			w.putParent(proxyZoneA, "old-app")
			if checkpointMode == "unsigned" {
				w.writeUnsignedCheckpoint(t, accessApplicationProxyCheckpoint{
					ApplicationID: "old-app", Type: flarecloudflare.AccessApplicationTypeProxyEndpoint, Domain: "proxy.zone-a.example",
				})
			}
			if _, err := w.reconciler.reconcileInvalidation(ctx, w.stored(t), nonLossInvalid); err != nil {
				t.Fatalf("reconcileInvalidation: %v", err)
			}
			if !containsAccessCall(w.remote.in(proxyZoneA).Calls(), "Revoke:old-app") {
				t.Fatalf("zone-a missed Revoke:old-app: %v", w.remote.in(proxyZoneA).Calls())
			}
			if len(w.remote.in(proxyZoneB).Calls()) != 0 {
				t.Fatalf("zone-b was touched: %v", w.remote.in(proxyZoneB).Calls())
			}
			if !w.tokensRevokedInStatus(t) || !w.latchTokensRevoked(t) {
				t.Fatalf("TokensRevoked not latched after valid old-zone revocation")
			}
		})

		t.Run("reconcileDelete_statusZoneA/"+checkpointMode, func(t *testing.T) {
			now := metav1.Now()
			w := newProxyFullWorld(t, proxyZoneBName, func(a *v1alpha1.AccessApplication, _ *v1alpha1.CloudflareAccount) {
				a.DeletionTimestamp = &now
			})
			w.putParent(proxyZoneA, "old-app")
			if checkpointMode == "unsigned" {
				w.writeUnsignedCheckpoint(t, accessApplicationProxyCheckpoint{
					ApplicationID: "old-app", Type: flarecloudflare.AccessApplicationTypeProxyEndpoint, Domain: "proxy.zone-a.example",
				})
			}
			if _, err := w.reconciler.reconcileDelete(ctx, w.stored(t)); err != nil {
				t.Fatalf("reconcileDelete: %v", err)
			}
			callsA := w.remote.in(proxyZoneA).Calls()
			revIdx, delIdx := -1, -1
			for i, c := range callsA {
				if c == "Revoke:old-app" && revIdx == -1 {
					revIdx = i
				}
				if c == "Delete:old-app" && delIdx == -1 {
					delIdx = i
				}
			}
			if revIdx == -1 || delIdx == -1 || revIdx > delIdx {
				t.Fatalf("expected Revoke before Delete in zone-a, got %v", callsA)
			}
			if len(w.remote.in(proxyZoneB).Calls()) != 0 {
				t.Fatalf("zone-b was touched: %v", w.remote.in(proxyZoneB).Calls())
			}
			var gone v1alpha1.AccessApplication
			if err := w.kube.Get(ctx, client.ObjectKeyFromObject(w.application), &gone); !apierrors.IsNotFound(err) {
				t.Fatalf("expected finalized deletion, got err=%v finalizers=%v", err, gone.Finalizers)
			}
		})
	}

	// QA-1.4
	t.Run("emptyStatusZone_locatedInAccountScope", func(t *testing.T) {
		for _, mode := range []string{"unsigned", "missing"} {
			for _, path := range []string{"active", "invalidation", "delete"} {
				t.Run(mode+"/"+path, func(t *testing.T) {
					now := metav1.Now()
					w := newProxyFullWorld(t, proxyZoneBName, func(a *v1alpha1.AccessApplication, _ *v1alpha1.CloudflareAccount) {
						a.Status.ZoneID = ""
						if path == "delete" {
							a.DeletionTimestamp = &now
						}
					})
					w.putParent("", "old-app")
					if mode == "unsigned" {
						w.writeUnsignedCheckpoint(t, accessApplicationProxyCheckpoint{
							ApplicationID: "old-app", Type: flarecloudflare.AccessApplicationTypeProxyEndpoint, Domain: "proxy.zone-a.example",
						})
					}
					var err error
					switch path {
					case "active":
						_, err = w.reconciler.reconcileActive(ctx, w.stored(t))
					case "invalidation":
						_, err = w.reconciler.reconcileInvalidation(ctx, w.stored(t), nonLossInvalid)
					case "delete":
						_, err = w.reconciler.reconcileDelete(ctx, w.stored(t))
					}
					if err != nil {
						t.Fatalf("%s error = %v", path, err)
					}
					if !containsAccessCall(w.remote.in("").Calls(), "Revoke:old-app") {
						t.Fatalf("account scope missed Revoke:old-app: %v", w.remote.in("").Calls())
					}
					if containsAccessCall(w.remote.in(proxyZoneB).Calls(), "Revoke:old-app") {
						t.Fatalf("zone-b received Revoke:old-app: %v", w.remote.in(proxyZoneB).Calls())
					}
					if path == "delete" && w.remote.in("").Has("old-app") {
						t.Fatalf("delete left old-app in account scope")
					}
				})
			}
		}
	})

	// QA-1.5
	t.Run("emptyStatusZone_unknownZoneA_conflict", func(t *testing.T) {
		for _, mode := range []string{"unsigned", "missing"} {
			for _, path := range []string{"active", "invalidation", "delete"} {
				t.Run(mode+"/"+path, func(t *testing.T) {
					now := metav1.Now()
					w := newProxyFullWorld(t, proxyZoneBName, func(a *v1alpha1.AccessApplication, _ *v1alpha1.CloudflareAccount) {
						a.Status.ZoneID = ""
						if path == "delete" {
							a.DeletionTimestamp = &now
						}
					})
					w.putParent(proxyZoneA, "old-app")
					if mode == "unsigned" {
						w.writeUnsignedCheckpoint(t, accessApplicationProxyCheckpoint{
							ApplicationID: "old-app", Type: flarecloudflare.AccessApplicationTypeProxyEndpoint, Domain: "proxy.zone-a.example",
						})
					}
					var err error
					switch path {
					case "active":
						_, err = w.reconciler.reconcileActive(ctx, w.stored(t))
					case "invalidation":
						_, err = w.reconciler.reconcileInvalidation(ctx, w.stored(t), nonLossInvalid)
					case "delete":
						_, err = w.reconciler.reconcileDelete(ctx, w.stored(t))
					}
					if err == nil || !strings.Contains(err.Error(), "without recording its zone") {
						t.Fatalf("%s expected unknown legacy zone conflict, got %v", path, err)
					}
					for _, z := range []string{proxyZoneA, proxyZoneB, ""} {
						if containsAccessCall(w.remote.in(z).Calls(), "Revoke:old-app") {
							t.Fatalf("zone %q unexpectedly received Revoke:old-app: %v", z, w.remote.in(z).Calls())
						}
					}
					if w.tokensRevokedInStatus(t) || w.latchTokensRevoked(t) {
						t.Fatalf("TokensRevoked must remain false on unknown legacy zone conflict")
					}
					stored := w.stored(t)
					if cond := meta.FindStatusCondition(stored.Status.Conditions, accessApplicationConditionCleanupBlocked); cond == nil || cond.Status != metav1.ConditionTrue || cond.Reason != "RemoteError" {
						t.Fatalf("CleanupBlocked = %+v, want True/RemoteError", cond)
					}
					if !w.remote.in(proxyZoneA).Has("old-app") {
						t.Fatalf("old-app was deleted from zone-a")
					}
					if path == "delete" && len(stored.Finalizers) == 0 {
						t.Fatalf("finalizer was removed despite conflict")
					}
				})
			}
		}
	})

	// QA-1.6
	t.Run("unsignedCheckpointConflict", func(t *testing.T) {
		cases := []struct {
			name     string
			ckptID   string
			statusID string
		}{
			{name: "mismatch", ckptID: "foreign", statusID: "old-app"},
			{name: "emptyStatus", ckptID: "foreign", statusID: ""},
			{name: "emptyCheckpointID", ckptID: "", statusID: "old-app"},
		}
		for _, tc := range cases {
			for _, path := range []string{"active", "invalidation", "delete"} {
				t.Run(tc.name+"/"+path, func(t *testing.T) {
					now := metav1.Now()
					w := newProxyFullWorld(t, proxyZoneAName, func(a *v1alpha1.AccessApplication, _ *v1alpha1.CloudflareAccount) {
						a.Status.ApplicationID = tc.statusID
						setApplicationStatusCondition(&a.Status, a, accessApplicationConditionProgrammed, metav1.ConditionTrue, "Programmed", "ready", time.Unix(1, 0))
						if path == "delete" {
							a.DeletionTimestamp = &now
						}
					})
					w.putParent(proxyZoneA, "old-app")
					w.putParent(proxyZoneA, "foreign")
					w.writeUnsignedCheckpoint(t, accessApplicationProxyCheckpoint{
						ApplicationID: tc.ckptID, Type: flarecloudflare.AccessApplicationTypeProxyEndpoint, Domain: "proxy.zone-a.example",
					})
					before := string(w.checkpointBytes(t)[accessApplicationProxyIdentityKey])

					var err error
					switch path {
					case "active":
						_, err = w.reconciler.reconcileActive(ctx, w.stored(t))
					case "invalidation":
						_, err = w.reconciler.reconcileInvalidation(ctx, w.stored(t), nonLossInvalid)
					case "delete":
						_, err = w.reconciler.reconcileDelete(ctx, w.stored(t))
					}
					if err == nil || !strings.Contains(err.Error(), "ownership conflict") {
						t.Fatalf("%s expected ownership conflict, got %v", path, err)
					}
					for _, z := range []string{proxyZoneA, proxyZoneB, ""} {
						if len(w.remote.in(z).Calls()) != 0 {
							t.Fatalf("zone %q reached Cloudflare: %v", z, w.remote.in(z).Calls())
						}
					}
					if after := string(w.checkpointBytes(t)[accessApplicationProxyIdentityKey]); after != before {
						t.Fatalf("unsigned checkpoint Secret was mutated: %s", after)
					}
					if w.tokensRevokedInStatus(t) || w.latchTokensRevoked(t) {
						t.Fatalf("TokensRevoked must stay false")
					}
					if path == "delete" && len(w.stored(t).Finalizers) == 0 {
						t.Fatalf("finalizer was removed")
					}
				})
			}
		}
	})

	// QA-1.7
	t.Run("observeOnlyNoOp", func(t *testing.T) {
		for _, path := range []string{"active", "invalidation", "delete"} {
			t.Run(path, func(t *testing.T) {
				now := metav1.Now()
				w := newProxyFullWorld(t, proxyZoneBName, func(a *v1alpha1.AccessApplication, _ *v1alpha1.CloudflareAccount) {
					a.Spec.ManagementPolicy = v1alpha1.ManagementPolicyObserveOnly
					a.Spec.ExternalRef = &v1alpha1.AccessApplicationExternalReference{ApplicationID: "old-app"}
					if path == "delete" {
						a.DeletionTimestamp = &now
					}
				})
				w.putParent(proxyZoneA, "old-app")
				w.writeUnsignedCheckpoint(t, accessApplicationProxyCheckpoint{
					ApplicationID: "old-app", Type: flarecloudflare.AccessApplicationTypeProxyEndpoint, Domain: "proxy.zone-a.example",
				})
				before := string(w.checkpointBytes(t)[accessApplicationProxyIdentityKey])

				var err error
				switch path {
				case "active":
					_, err = w.reconciler.reconcileActive(ctx, w.stored(t))
				case "invalidation":
					_, err = w.reconciler.reconcileInvalidation(ctx, w.stored(t), nonLossInvalid)
				case "delete":
					_, err = w.reconciler.reconcileDelete(ctx, w.stored(t))
				}
				if err != nil {
					t.Fatalf("ObserveOnly %s error = %v", path, err)
				}
				for _, z := range []string{proxyZoneA, proxyZoneB, ""} {
					if len(w.remote.in(z).Calls()) != 0 {
						t.Fatalf("ObserveOnly touched zone %q: %v", z, w.remote.in(z).Calls())
					}
				}
				if path != "delete" {
					if after := string(w.checkpointBytes(t)[accessApplicationProxyIdentityKey]); after != before {
						t.Fatalf("ObserveOnly mutated checkpoint Secret")
					}
				}
				if path == "active" && w.stored(t).Annotations[accessApplicationRevocationAnnotation] != "" {
					t.Fatalf("ObserveOnly active did not clear latch")
				}
				if path == "invalidation" {
					stored := w.stored(t)
					if stored.Status.Revocation == nil || stored.Status.Revocation.TokensRevoked {
						t.Fatalf("ObserveOnly invalidation revocation status = %+v", stored.Status.Revocation)
					}
					if w.latchTokensRevoked(t) {
						t.Fatalf("ObserveOnly invalidation stamped latch TokensRevoked=true")
					}
					// Switching to Managed afterwards must still revoke in zone-a
					stored.Spec.ManagementPolicy = v1alpha1.ManagementPolicyManaged
					stored.Spec.ExternalRef = nil
					if err := w.kube.Update(ctx, stored); err != nil {
						t.Fatal(err)
					}
					if _, err := w.reconciler.reconcileInvalidation(ctx, w.stored(t), nonLossInvalid); err != nil {
						t.Fatalf("Managed after ObserveOnly: %v", err)
					}
					if !containsAccessCall(w.remote.in(proxyZoneA).Calls(), "Revoke:old-app") {
						t.Fatalf("Managed after ObserveOnly missed Revoke in zone-a: %v", w.remote.in(proxyZoneA).Calls())
					}
				}
			})
		}
	})

	// QA-1.8
	t.Run("permanentTokensRevokedLatchSafety", func(t *testing.T) {
		now := metav1.Now()
		w := newProxyFullWorld(t, proxyZoneBName, func(a *v1alpha1.AccessApplication, _ *v1alpha1.CloudflareAccount) {
			a.Status.ZoneID = ""
			a.DeletionTimestamp = &now
		})
		w.putParent(proxyZoneA, "old-app")
		w.writeUnsignedCheckpoint(t, accessApplicationProxyCheckpoint{
			ApplicationID: "old-app", Type: flarecloudflare.AccessApplicationTypeProxyEndpoint, Domain: "proxy.zone-a.example",
		})
		// Pass 1: unknown zone conflict -> TokensRevoked stays false
		if _, err := w.reconciler.reconcileDelete(ctx, w.stored(t)); err == nil {
			t.Fatal("expected unknown zone conflict on pass 1")
		}
		if w.tokensRevokedInStatus(t) || w.latchTokensRevoked(t) {
			t.Fatalf("pass 1 falsely latched TokensRevoked=true")
		}
		// Restore spec.zone to zone-a, fail Delete so retry occurs
		stored := w.stored(t)
		stored.Spec.Zone = proxyZoneAName
		if err := w.kube.Update(ctx, stored); err != nil {
			t.Fatal(err)
		}
		w.remote.in(proxyZoneA).Fail("Delete:old-app", &cloudflaresdk.Error{StatusCode: http.StatusServiceUnavailable})
		if _, err := w.reconciler.reconcileDelete(ctx, w.stored(t)); err == nil {
			t.Fatal("expected transient delete error on pass 2")
		}
		if !w.tokensRevokedInStatus(t) || !w.latchTokensRevoked(t) {
			t.Fatalf("pass 2 did not stamp TokensRevoked=true after successful revoke")
		}
		// Pass 3: clear delete failure -> finalizes without duplicate Revoke
		w.remote.in(proxyZoneA).ClearFailure("Delete:old-app")
		if _, err := w.reconciler.reconcileDelete(ctx, w.stored(t)); err != nil {
			t.Fatalf("pass 3 delete: %v", err)
		}
		revCount := 0
		for _, c := range w.remote.in(proxyZoneA).Calls() {
			if c == "Revoke:old-app" {
				revCount++
			}
		}
		if revCount != 1 {
			t.Fatalf("Revoke:old-app count = %d (%v), want 1", revCount, w.remote.in(proxyZoneA).Calls())
		}
	})

	// QA-1.9
	t.Run("bypassApplicationsAndEmptyParentID", func(t *testing.T) {
		for _, parentEmpty := range []bool{false, true} {
			for _, path := range []string{"active", "invalidation", "delete"} {
				name := "withParent"
				if parentEmpty {
					name = "emptyParentID"
				}
				t.Run(name+"/"+path, func(t *testing.T) {
					now := metav1.Now()
					w := newProxyFullWorld(t, proxyZoneBName, func(a *v1alpha1.AccessApplication, _ *v1alpha1.CloudflareAccount) {
						if parentEmpty {
							a.Status.ApplicationID = ""
						}
						a.Status.BypassApplications = []v1alpha1.AccessBypassApplicationStatus{{
							Hostname: "proxy.zone-a.example", Path: "/healthz", ApplicationID: "child-1", Name: bypassChildApplicationName("tenant/proxy", "proxy.zone-a.example", "/healthz"),
							DeletionPolicy: v1alpha1.DeletionPolicyDelete,
						}}
						if path == "delete" {
							a.DeletionTimestamp = &now
						}
					})
					if !parentEmpty {
						w.putParent(proxyZoneA, "old-app")
						w.writeUnsignedCheckpoint(t, accessApplicationProxyCheckpoint{
							ApplicationID: "old-app", Type: flarecloudflare.AccessApplicationTypeProxyEndpoint, Domain: "proxy.zone-a.example",
						})
					}
					w.putOwnedBypassChild(t, proxyZoneA, "child-1")

					var err error
					switch path {
					case "active":
						_, err = w.reconciler.reconcileActive(ctx, w.stored(t))
					case "invalidation":
						_, err = w.reconciler.reconcileInvalidation(ctx, w.stored(t), nonLossInvalid)
					case "delete":
						_, err = w.reconciler.reconcileDelete(ctx, w.stored(t))
					}
					if err != nil {
						t.Fatalf("%s error = %v", path, err)
					}
					callsA := w.remote.in(proxyZoneA).Calls()
					if !containsAccessCall(callsA, "Revoke:child-1") {
						t.Fatalf("zone-a missed Revoke:child-1: %v", callsA)
					}
					if !parentEmpty && !containsAccessCall(callsA, "Revoke:old-app") {
						t.Fatalf("zone-a missed Revoke:old-app: %v", callsA)
					}
					if len(w.remote.in(proxyZoneB).Calls()) != 0 {
						t.Fatalf("zone-b was touched: %v", w.remote.in(proxyZoneB).Calls())
					}
					if path == "delete" && (w.remote.in(proxyZoneA).Has("child-1") || (!parentEmpty && w.remote.in(proxyZoneA).Has("old-app"))) {
						t.Fatalf("delete left remote apps behind in zone-a: %v", callsA)
					}
				})
			}
		}
	})
}

func TestProxyEndpointSignedCleanupEmptyStatusZone(t *testing.T) {
	ctx := context.Background()

	// QA-2.1
	t.Run("completedBinding_unverifiedSpecZone", func(t *testing.T) {
		w := newProxyFullWorld(t, proxyUnverifiedZoneName, func(a *v1alpha1.AccessApplication, _ *v1alpha1.CloudflareAccount) {
			a.Status.ZoneID = ""
		})
		w.putParent(proxyZoneA, "owned-app")
		w.signCheckpoint(t, "owned-app", proxyZoneA)

		if err := w.reconciler.revokeApplicationTokensAfterHandoff(ctx, w.stored(t)); err != nil {
			t.Fatalf("revokeApplicationTokensAfterHandoff: %v", err)
		}
		if err := w.reconciler.deleteManagedRemoteApplications(ctx, w.stored(t)); err != nil {
			t.Fatalf("deleteManagedRemoteApplications: %v", err)
		}
		if !containsAccessCall(w.remote.in(proxyZoneA).Calls(), "Revoke:owned-app") || w.remote.in(proxyZoneA).Has("owned-app") {
			t.Fatalf("zone-a calls = %v", w.remote.in(proxyZoneA).Calls())
		}
		if len(w.remote.in(proxyZoneB).Calls()) != 0 || countAccessCallsWithPrefix(w.remote.in("").Calls(), "Get:") != 0 || countAccessCallsWithPrefix(w.remote.in("").Calls(), "List") != 0 || countAccessCallsWithPrefix(w.remote.in("").Calls(), "Revoke:") != 0 || countAccessCallsWithPrefix(w.remote.in("").Calls(), "Delete:") != 0 {
			t.Fatalf("unexpected zone calls: zoneB=%v acct=%v", w.remote.in(proxyZoneB).Calls(), w.remote.in("").Calls())
		}
	})

	// QA-2.2
	t.Run("completedBinding_differentVerifiedSpecZone", func(t *testing.T) {
		w := newProxyFullWorld(t, proxyZoneBName, func(a *v1alpha1.AccessApplication, _ *v1alpha1.CloudflareAccount) {
			a.Status.ZoneID = ""
			a.Status.ApplicationID = "lost-old-app"
		})
		w.putParent(proxyZoneA, "owned-app")
		// Sign checkpoint ahead of stale status (PreviousID = lost-old-app)
		cp := accessApplicationProxyCheckpoint{
			ApplicationID: "owned-app", AccountID: testProxyAccountID, ZoneID: proxyZoneA,
			Type: flarecloudflare.AccessApplicationTypeProxyEndpoint, Domain: "proxy.zone-a.example",
		}
		if err := w.reconciler.persistProxyEndpointCheckpoint(ctx, w.application, cp); err != nil {
			t.Fatal(err)
		}
		if err := w.reconciler.revokeApplicationTokensAfterHandoff(ctx, w.stored(t)); err != nil {
			t.Fatalf("revokeApplicationTokensAfterHandoff: %v", err)
		}
		if err := w.reconciler.deleteManagedRemoteApplications(ctx, w.stored(t)); err != nil {
			t.Fatalf("deleteManagedRemoteApplications: %v", err)
		}
		if !containsAccessCall(w.remote.in(proxyZoneA).Calls(), "Revoke:owned-app") || w.remote.in(proxyZoneA).Has("owned-app") {
			t.Fatalf("zone-a calls = %v", w.remote.in(proxyZoneA).Calls())
		}
		if len(w.remote.in(proxyZoneB).Calls()) != 0 {
			t.Fatalf("zone-b was unexpectedly called: %v", w.remote.in(proxyZoneB).Calls())
		}
	})

	// QA-2.3
	t.Run("accountScoped_unverifiedAndDifferentZone", func(t *testing.T) {
		for _, specZone := range []string{proxyUnverifiedZoneName, proxyZoneBName} {
			t.Run(specZone, func(t *testing.T) {
				w := newProxyFullWorld(t, specZone, func(a *v1alpha1.AccessApplication, _ *v1alpha1.CloudflareAccount) {
					a.Status.ZoneID = ""
					a.Status.ApplicationID = "acct-app"
				})
				w.putParent("", "acct-app")
				w.signCheckpoint(t, "acct-app", "")
				if err := w.reconciler.revokeApplicationTokensAfterHandoff(ctx, w.stored(t)); err != nil {
					t.Fatalf("revoke: %v", err)
				}
				if err := w.reconciler.deleteManagedRemoteApplications(ctx, w.stored(t)); err != nil {
					t.Fatalf("delete: %v", err)
				}
				if !containsAccessCall(w.remote.in("").Calls(), "Revoke:acct-app") || w.remote.in("").Has("acct-app") {
					t.Fatalf("account scope calls = %v", w.remote.in("").Calls())
				}
				if len(w.remote.in(proxyZoneB).Calls()) != 0 {
					t.Fatalf("zone-b called: %v", w.remote.in(proxyZoneB).Calls())
				}
			})
		}
	})

	// QA-2.4
	t.Run("pendingIntent_granted", func(t *testing.T) {
		for _, cpZone := range []string{proxyZoneA, ""} {
			for _, liveCandidate := range []bool{true, false} {
				name := cpZone
				if name == "" {
					name = "acct"
				}
				if liveCandidate {
					name += "/live"
				} else {
					name += "/absent"
				}
				t.Run(name, func(t *testing.T) {
					w := newProxyFullWorld(t, proxyUnverifiedZoneName, func(a *v1alpha1.AccessApplication, _ *v1alpha1.CloudflareAccount) {
						a.Status.ZoneID = ""
						a.Status.ApplicationID = ""
					})
					attemptName := proxyEndpointAttemptName("tenant/proxy", "deadbeef01234567")
					intent := accessApplicationProxyCheckpoint{
						AccountID: testProxyAccountID, ZoneID: cpZone,
						Type: flarecloudflare.AccessApplicationTypeProxyEndpoint, Domain: "proxy.zone-a.example",
						AttemptName: attemptName,
					}
					if err := w.reconciler.persistProxyEndpointCheckpoint(ctx, w.application, intent); err != nil {
						t.Fatal(err)
					}
					if liveCandidate {
						w.remote.in(cpZone).Put(flarecloudflare.AccessApplication{
							ID: "cand-1", Type: flarecloudflare.AccessApplicationTypeProxyEndpoint,
							Name: attemptName, Domain: "proxy.zone-a.example",
						})
					}
					if err := w.reconciler.revokeApplicationTokensAfterHandoff(ctx, w.stored(t)); err != nil {
						t.Fatalf("revoke: %v", err)
					}
					if err := w.reconciler.deleteManagedRemoteApplications(ctx, w.stored(t)); err != nil {
						t.Fatalf("delete: %v", err)
					}
					if liveCandidate {
						if !containsAccessCall(w.remote.in(cpZone).Calls(), "Revoke:cand-1") || w.remote.in(cpZone).Has("cand-1") {
							t.Fatalf("candidate in %q not revoked/deleted: %v", cpZone, w.remote.in(cpZone).Calls())
						}
					} else if countAccessCallsWithPrefix(w.remote.in(cpZone).Calls(), "Revoke:") != 0 || countAccessCallsWithPrefix(w.remote.in(cpZone).Calls(), "Delete:") != 0 {
						t.Fatalf("unexpected revoke/delete for absent candidate: %v", w.remote.in(cpZone).Calls())
					}
				})
			}
		}
	})

	// QA-2.5
	t.Run("splitZone_bypassApplications", func(t *testing.T) {
		for _, childPolicy := range []v1alpha1.DeletionPolicy{v1alpha1.DeletionPolicyDelete, v1alpha1.DeletionPolicyOrphan} {
			t.Run(string(childPolicy), func(t *testing.T) {
				w := newProxyFullWorld(t, proxyZoneBName, func(a *v1alpha1.AccessApplication, _ *v1alpha1.CloudflareAccount) {
					a.Status.ZoneID = proxyZoneA
					a.Status.ApplicationID = "old-app"
					a.Status.BypassApplications = []v1alpha1.AccessBypassApplicationStatus{{
						Hostname: "proxy.zone-a.example", Path: "/healthz", ApplicationID: "child-1",
						Name:           bypassChildApplicationName("tenant/proxy", "proxy.zone-a.example", "/healthz"),
						DeletionPolicy: childPolicy,
					}}
				})
				w.putParent(proxyZoneB, "new-app")
				w.signCheckpoint(t, "new-app", proxyZoneB)
				w.putOwnedBypassChild(t, proxyZoneA, "child-1")
				if childPolicy == v1alpha1.DeletionPolicyOrphan {
					w.remote.in(proxyZoneA).PutTag("user-tag")
					obs, _ := w.remote.in(proxyZoneA).GetAccessApplication(ctx, flarecloudflare.AccessScope{ZoneID: proxyZoneA}, "child-1")
					obs.Tags = append(obs.Tags, "user-tag")
					w.remote.in(proxyZoneA).Put(obs)
				}

				if err := w.reconciler.revokeApplicationTokensAfterHandoff(ctx, w.stored(t)); err != nil {
					t.Fatalf("revoke: %v", err)
				}
				if !containsAccessCall(w.remote.in(proxyZoneB).Calls(), "Revoke:new-app") || !containsAccessCall(w.remote.in(proxyZoneA).Calls(), "Revoke:child-1") {
					t.Fatalf("split revocation calls: zoneA=%v zoneB=%v", w.remote.in(proxyZoneA).Calls(), w.remote.in(proxyZoneB).Calls())
				}
				if err := w.reconciler.deleteManagedRemoteApplications(ctx, w.stored(t)); err != nil {
					t.Fatalf("delete: %v", err)
				}
				if w.remote.in(proxyZoneB).Has("new-app") {
					t.Fatalf("parent not deleted in zone-b")
				}
				if childPolicy == v1alpha1.DeletionPolicyDelete && w.remote.in(proxyZoneA).Has("child-1") {
					t.Fatalf("child-1 not deleted in zone-a")
				}
				if childPolicy == v1alpha1.DeletionPolicyOrphan {
					if !w.remote.in(proxyZoneA).Has("child-1") {
						t.Fatalf("orphaned child-1 was deleted from zone-a")
					}
					obs, _ := w.remote.in(proxyZoneA).GetAccessApplication(ctx, flarecloudflare.AccessScope{ZoneID: proxyZoneA}, "child-1")
					if hasAccessTag(obs.Tags, accessManagedTag) {
						t.Fatalf("orphaned child-1 still carries flareway-managed tag: %v", obs.Tags)
					}
				}
			})
		}
		t.Run("emptyStatusZone_childInCheckpointZone", func(t *testing.T) {
			w := newProxyFullWorld(t, proxyZoneBName, func(a *v1alpha1.AccessApplication, _ *v1alpha1.CloudflareAccount) {
				a.Status.ZoneID = ""
				a.Status.ApplicationID = "owned-app"
				a.Status.BypassApplications = []v1alpha1.AccessBypassApplicationStatus{{
					Hostname: "proxy.zone-a.example", Path: "/healthz", ApplicationID: "child-1",
					Name:           bypassChildApplicationName("tenant/proxy", "proxy.zone-a.example", "/healthz"),
					DeletionPolicy: v1alpha1.DeletionPolicyDelete,
				}}
			})
			w.putParent(proxyZoneA, "owned-app")
			w.signCheckpoint(t, "owned-app", proxyZoneA)
			w.putOwnedBypassChild(t, proxyZoneA, "child-1")

			if err := w.reconciler.revokeApplicationTokensAfterHandoff(ctx, w.stored(t)); err != nil {
				t.Fatalf("revoke: %v", err)
			}
			if !containsAccessCall(w.remote.in(proxyZoneA).Calls(), "Revoke:owned-app") || !containsAccessCall(w.remote.in(proxyZoneA).Calls(), "Revoke:child-1") {
				t.Fatalf("revocation missed zone-a: %v", w.remote.in(proxyZoneA).Calls())
			}
			if err := w.reconciler.deleteManagedRemoteApplications(ctx, w.stored(t)); err != nil {
				t.Fatalf("delete: %v", err)
			}
			if w.remote.in(proxyZoneA).Has("owned-app") || w.remote.in(proxyZoneA).Has("child-1") {
				t.Fatalf("delete left resources in zone-a")
			}
			if len(w.remote.in(proxyZoneB).Calls()) != 0 {
				t.Fatalf("zone-b touched: %v", w.remote.in(proxyZoneB).Calls())
			}
		})
	})

	// QA-2.6
	t.Run("grantExempt_noBypass", func(t *testing.T) {
		for _, pending := range []bool{false, true} {
			name := "completed"
			if pending {
				name = "pending"
			}
			t.Run(name, func(t *testing.T) {
				w := newProxyFullWorld(t, proxyUnverifiedZoneName, func(a *v1alpha1.AccessApplication, acc *v1alpha1.CloudflareAccount) {
					a.Status.ZoneID = ""
					a.Status.OwnershipVerified = true
					acc.Spec.Grants = nil
					if pending {
						a.Status.ApplicationID = ""
					} else {
						a.Status.ApplicationID = "owned-app"
					}
				})
				if pending {
					intent := accessApplicationProxyCheckpoint{
						AccountID: testProxyAccountID, ZoneID: proxyZoneA,
						Type: flarecloudflare.AccessApplicationTypeProxyEndpoint, Domain: "proxy.zone-a.example",
						AttemptName: proxyEndpointAttemptName("tenant/proxy", "deadbeef01234567"),
					}
					if err := w.reconciler.persistProxyEndpointCheckpoint(ctx, w.application, intent); err != nil {
						t.Fatal(err)
					}
					if err := w.reconciler.revokeApplicationTokensAfterHandoff(ctx, w.stored(t)); err == nil || !strings.Contains(err.Error(), "ownership conflict") {
						t.Fatalf("grant-exempt pending revoke err = %v", err)
					}
					if err := w.reconciler.deleteManagedRemoteApplications(ctx, w.stored(t)); err == nil || !strings.Contains(err.Error(), "ownership conflict") {
						t.Fatalf("grant-exempt pending delete err = %v", err)
					}
					if len(w.remote.in(proxyZoneA).Calls()) != 0 {
						t.Fatalf("grant-exempt pending reached Cloudflare: %v", w.remote.in(proxyZoneA).Calls())
					}
					return
				}
				w.putParent(proxyZoneA, "owned-app")
				w.signCheckpoint(t, "owned-app", proxyZoneA)
				if err := w.reconciler.revokeApplicationTokensAfterHandoff(ctx, w.stored(t)); err != nil {
					t.Fatalf("grant-exempt completed revoke: %v", err)
				}
				if err := w.reconciler.deleteManagedRemoteApplications(ctx, w.stored(t)); err != nil {
					t.Fatalf("grant-exempt completed delete: %v", err)
				}
				if !containsAccessCall(w.remote.in(proxyZoneA).Calls(), "Revoke:owned-app") || w.remote.in(proxyZoneA).Has("owned-app") {
					t.Fatalf("grant-exempt completed missed zone-a: %v", w.remote.in(proxyZoneA).Calls())
				}
			})
		}
	})

	// QA-2.7
	t.Run("grantExempt_withBypass", func(t *testing.T) {
		for _, ownedChild := range []bool{true, false} {
			name := "ownedChild"
			if !ownedChild {
				name = "missingChildMarkers"
			}
			t.Run(name, func(t *testing.T) {
				w := newProxyFullWorld(t, proxyZoneBName, func(a *v1alpha1.AccessApplication, acc *v1alpha1.CloudflareAccount) {
					a.Status.ZoneID = proxyZoneB
					a.Status.ApplicationID = "owned-app"
					a.Status.OwnershipVerified = true
					a.Status.BypassApplications = []v1alpha1.AccessBypassApplicationStatus{{
						Hostname: "proxy.zone-a.example", Path: "/healthz", ApplicationID: "child-1",
						Name:           bypassChildApplicationName("tenant/proxy", "proxy.zone-a.example", "/healthz"),
						DeletionPolicy: v1alpha1.DeletionPolicyDelete,
					}}
					acc.Spec.Grants = nil
				})
				w.putParent(proxyZoneA, "owned-app")
				w.signCheckpoint(t, "owned-app", proxyZoneA)
				if ownedChild {
					w.putOwnedBypassChild(t, proxyZoneB, "child-1")
					if err := w.reconciler.revokeApplicationTokensAfterHandoff(ctx, w.stored(t)); err != nil {
						t.Fatalf("revoke: %v", err)
					}
					if !containsAccessCall(w.remote.in(proxyZoneA).Calls(), "Revoke:owned-app") || !containsAccessCall(w.remote.in(proxyZoneB).Calls(), "Revoke:child-1") {
						t.Fatalf("grant-exempt bypass revoke: A=%v B=%v", w.remote.in(proxyZoneA).Calls(), w.remote.in(proxyZoneB).Calls())
					}
					if err := w.reconciler.deleteManagedRemoteApplications(ctx, w.stored(t)); err != nil {
						t.Fatalf("delete: %v", err)
					}
					if w.remote.in(proxyZoneA).Has("owned-app") || w.remote.in(proxyZoneB).Has("child-1") {
						t.Fatalf("grant-exempt delete left apps behind")
					}
					return
				}
				// Foreign child without markers in zone-b
				w.remote.in(proxyZoneB).Put(flarecloudflare.AccessApplication{ID: "child-1", Type: flarecloudflare.AccessApplicationTypeSelfHosted, Name: "foreign"})
				if err := w.reconciler.revokeApplicationTokensAfterHandoff(ctx, w.stored(t)); err == nil || !strings.Contains(err.Error(), "ownership conflict") {
					t.Fatalf("expected ownership conflict on missing child markers revoke, got %v", err)
				}
				if containsAccessCall(w.remote.in(proxyZoneB).Calls(), "Revoke:child-1") {
					t.Fatalf("unowned child-1 was revoked")
				}
				if err := w.reconciler.deleteManagedRemoteApplications(ctx, w.stored(t)); err == nil || !strings.Contains(err.Error(), "ownership conflict") {
					t.Fatalf("expected ownership conflict on missing child markers delete, got %v", err)
				}
				if !w.remote.in(proxyZoneB).Has("child-1") {
					t.Fatalf("unowned child-1 was deleted")
				}
			})
		}
	})

	// QA-2.8
	t.Run("unreadyAccount_waitPrecedence", func(t *testing.T) {
		for _, path := range []string{"invalidation", "delete"} {
			t.Run(path, func(t *testing.T) {
				now := metav1.Now()
				w := newProxyFullWorld(t, proxyUnverifiedZoneName, func(a *v1alpha1.AccessApplication, acc *v1alpha1.CloudflareAccount) {
					a.Status.ZoneID = ""
					acc.Status.Verified = v1alpha1.CloudflareAccountVerifiedStatus{}
					acc.Status.Conditions = []metav1.Condition{
						{Type: v1alpha1.CloudflareAccountConditionAccepted, Status: metav1.ConditionFalse, Reason: "CredentialsInvalid", ObservedGeneration: 1},
						{Type: v1alpha1.CloudflareAccountConditionCredentialsValid, Status: metav1.ConditionFalse, Reason: "CredentialsInvalid", ObservedGeneration: 1},
					}
					if path == "delete" {
						a.DeletionTimestamp = &now
					}
				})
				w.putParent(proxyZoneA, "old-app")
				w.signCheckpoint(t, "old-app", proxyZoneA)

				var res ctrlResultErr
				if path == "invalidation" {
					r, err := w.reconciler.reconcileInvalidation(ctx, w.stored(t), rejectedCompilationLoss("lost", gatewayapi.AccessTargetLossGateway))
					res = ctrlResultErr{r.RequeueAfter, err}
				} else {
					r, err := w.reconciler.reconcileDelete(ctx, w.stored(t))
					res = ctrlResultErr{r.RequeueAfter, err}
				}
				if res.err != nil || res.requeue != accessApplicationAccountWaitRequeue {
					t.Fatalf("%s expected AccountNotReady wait, got requeue=%v err=%v", path, res.requeue, res.err)
				}
				stored := w.stored(t)
				cond := meta.FindStatusCondition(stored.Status.Conditions, accessApplicationConditionCleanupBlocked)
				if cond == nil || cond.Status != metav1.ConditionTrue || cond.Reason != accessApplicationAccountNotReady {
					t.Fatalf("CleanupBlocked = %+v, want True/AccountNotReady", cond)
				}
				if w.cfClientCalls.Load() != 0 {
					t.Fatalf("Cloudflare client called during unready account")
				}
			})
		}
	})

	// QA-2.9
	t.Run("ownershipKeyOutage", func(t *testing.T) {
		w := newProxyFullWorld(t, proxyUnverifiedZoneName, func(a *v1alpha1.AccessApplication, _ *v1alpha1.CloudflareAccount) {
			a.Status.ZoneID = ""
		})
		w.putParent(proxyZoneA, "old-app")
		w.signCheckpoint(t, "old-app", proxyZoneA)
		w.keyUnavailable.Store(true)

		if err := w.reconciler.revokeApplicationTokensAfterHandoff(ctx, w.stored(t)); err == nil || !strings.Contains(err.Error(), "ownership key unavailable") {
			t.Fatalf("revoke during key outage err = %v", err)
		}
		if err := w.reconciler.deleteManagedRemoteApplications(ctx, w.stored(t)); err == nil || !strings.Contains(err.Error(), "ownership key unavailable") {
			t.Fatalf("delete during key outage err = %v", err)
		}
		if len(w.remote.in(proxyZoneA).Calls()) != 0 || w.tokensRevokedInStatus(t) {
			t.Fatalf("key outage reached Cloudflare or latched revocation")
		}
	})

	// QA-2.10
	t.Run("wrongAccountID", func(t *testing.T) {
		w := newProxyFullWorld(t, proxyUnverifiedZoneName, func(a *v1alpha1.AccessApplication, _ *v1alpha1.CloudflareAccount) {
			a.Status.ZoneID = ""
		})
		w.signCheckpoint(t, "old-app", proxyZoneA)
		storedAcc := w.account.DeepCopy()
		storedAcc.Spec.AccountID = "other-account-id"
		if err := w.kube.Update(ctx, storedAcc); err != nil {
			t.Fatal(err)
		}
		if err := w.reconciler.revokeApplicationTokensAfterHandoff(ctx, w.stored(t)); err == nil || !strings.Contains(err.Error(), "ownership conflict") {
			t.Fatalf("revoke wrong account err = %v", err)
		}
		if err := w.reconciler.deleteManagedRemoteApplications(ctx, w.stored(t)); err == nil || !strings.Contains(err.Error(), "ownership conflict") {
			t.Fatalf("delete wrong account err = %v", err)
		}
		if len(w.remote.in(proxyZoneA).Calls()) != 0 {
			t.Fatalf("wrong account reached Cloudflare")
		}
	})

	// QA-2.11
	t.Run("tamperedSignature", func(t *testing.T) {
		w := newProxyFullWorld(t, proxyUnverifiedZoneName, func(a *v1alpha1.AccessApplication, _ *v1alpha1.CloudflareAccount) {
			a.Status.ZoneID = ""
		})
		w.signCheckpoint(t, "old-app", proxyZoneA)
		data := w.checkpointBytes(t)
		data[accessApplicationProxyIdentityKey] = []byte(strings.Replace(string(data[accessApplicationProxyIdentityKey]), proxyZoneA, proxyZoneB, 1))
		w.writeCheckpointBytes(t, data)

		if err := w.reconciler.revokeApplicationTokensAfterHandoff(ctx, w.stored(t)); err == nil || !strings.Contains(err.Error(), "does not verify") {
			t.Fatalf("revoke tampered signature err = %v", err)
		}
		if err := w.reconciler.deleteManagedRemoteApplications(ctx, w.stored(t)); err == nil || !strings.Contains(err.Error(), "does not verify") {
			t.Fatalf("delete tampered signature err = %v", err)
		}
		if len(w.remote.in(proxyZoneA).Calls()) != 0 || len(w.remote.in(proxyZoneB).Calls()) != 0 {
			t.Fatalf("tampered checkpoint reached Cloudflare")
		}
	})

	// QA-2.12
	t.Run("unverifiedOwnershipGrantRevoked", func(t *testing.T) {
		w := newProxyFullWorld(t, proxyUnverifiedZoneName, func(a *v1alpha1.AccessApplication, acc *v1alpha1.CloudflareAccount) {
			a.Status.ZoneID = ""
			a.Status.OwnershipVerified = false
			acc.Spec.Grants = nil
		})
		w.signCheckpoint(t, "old-app", proxyZoneA)

		if err := w.reconciler.revokeApplicationTokensAfterHandoff(ctx, w.stored(t)); err == nil || privateErrorReason(err) != authz.ReasonRefNotPermitted {
			t.Fatalf("revoke unverified grant revoked err = %v (reason=%q)", err, privateErrorReason(err))
		}
		if err := w.reconciler.deleteManagedRemoteApplications(ctx, w.stored(t)); err == nil || privateErrorReason(err) != authz.ReasonRefNotPermitted {
			t.Fatalf("delete unverified grant revoked err = %v (reason=%q)", err, privateErrorReason(err))
		}
		if w.cfClientCalls.Load() != 0 {
			t.Fatalf("NewCloudflareClient invoked %d times despite unverified grant revocation", w.cfClientCalls.Load())
		}
	})
}

type ctrlResultErr struct {
	requeue time.Duration
	err     error
}

func TestProxyEndpointAdoptByIDEdges(t *testing.T) {
	ctx := context.Background()

	// QA-3.1
	t.Run("signedCompleted_crossZone_liveInBound", func(t *testing.T) {
		fixture := newProxyFixture(t)
		fixture.putRemote(proxyZoneA, "app-1")
		fixture.putRemote(proxyZoneB, "app-1")
		fixture.setStatus("app-1", proxyZoneA)
		fixture.signCheckpoint(t, "app-1", proxyZoneA)
		fixture.application.Spec.ExternalRef = &v1alpha1.AccessApplicationExternalReference{ApplicationID: "app-1"}
		fixture.application.Spec.Adoption = v1alpha1.AdoptionSpec{Mode: v1alpha1.AdoptionModeAdoptByID}
		fixture.scope = flarecloudflare.AccessScope{ZoneID: proxyZoneB}

		if _, err := fixture.reconcile(ctx); err == nil || !strings.Contains(err.Error(), "ownership conflict") {
			t.Fatalf("expected ownership conflict, got %v", err)
		}
		if len(fixture.remote.in(proxyZoneB).Calls()) != 0 {
			t.Fatalf("zone-b was queried/mutated despite live app in zone-a: %v", fixture.remote.in(proxyZoneB).Calls())
		}
		if countAccessCallsWithPrefix(fixture.remote.in(proxyZoneA).Calls(), "Update:") != 0 {
			t.Fatalf("zone-a was mutated: %v", fixture.remote.in(proxyZoneA).Calls())
		}
		if cp := fixture.checkpoint(t); cp.ZoneID != proxyZoneA || cp.ApplicationID != "app-1" {
			t.Fatalf("checkpoint changed: %#v", cp)
		}
	})

	// QA-3.2
	t.Run("signedCompleted_crossZone_goneInBound", func(t *testing.T) {
		t.Run("rebindsWhenLiveInScope", func(t *testing.T) {
			fixture := newProxyFixture(t)
			fixture.putRemote(proxyZoneB, "app-1")
			fixture.setStatus("app-1", proxyZoneA)
			fixture.signCheckpoint(t, "app-1", proxyZoneA)
			fixture.application.Spec.ExternalRef = &v1alpha1.AccessApplicationExternalReference{ApplicationID: "app-1"}
			fixture.application.Spec.Adoption = v1alpha1.AdoptionSpec{Mode: v1alpha1.AdoptionModeAdoptByID}
			fixture.scope = flarecloudflare.AccessScope{ZoneID: proxyZoneB}

			observed := fixture.converge(ctx, t)
			fixture.requireBound(t, observed, proxyZoneB)
		})
		t.Run("failsClosedOn404InBothAnd503InBound", func(t *testing.T) {
			fixture := newProxyFixture(t)
			fixture.setStatus("app-1", proxyZoneA)
			fixture.signCheckpoint(t, "app-1", proxyZoneA)
			fixture.application.Spec.ExternalRef = &v1alpha1.AccessApplicationExternalReference{ApplicationID: "app-1"}
			fixture.application.Spec.Adoption = v1alpha1.AdoptionSpec{Mode: v1alpha1.AdoptionModeAdoptByID}
			fixture.scope = flarecloudflare.AccessScope{ZoneID: proxyZoneB}

			if _, err := fixture.reconcile(ctx); !isRemoteNotFound(err) {
				t.Fatalf("expected 404 when absent in both zones, got %v", err)
			}
			if cp := fixture.checkpoint(t); cp.ZoneID != proxyZoneA {
				t.Fatalf("checkpoint rewrote on 404 in scope: %#v", cp)
			}
			fixture.remote.in(proxyZoneA).Fail("Get:app-1", &cloudflaresdk.Error{StatusCode: http.StatusServiceUnavailable})
			if _, err := fixture.reconcile(ctx); err == nil || len(fixture.remote.in(proxyZoneB).Calls()) > 1 {
				t.Fatalf("expected 503 abort before zone-b lookup, got err=%v callsB=%v", err, fixture.remote.in(proxyZoneB).Calls())
			}
		})
	})

	// QA-3.3
	t.Run("signedPendingIntent_liveCandidate", func(t *testing.T) {
		for _, targetZone := range []string{proxyZoneA, proxyZoneB} {
			t.Run("target_"+targetZone, func(t *testing.T) {
				fixture := newProxyFixture(t)
				fixture.scope = flarecloudflare.AccessScope{ZoneID: proxyZoneA}
				fixture.remote.in(proxyZoneA).AmbiguousCreates(1)
				if _, err := fixture.reconcile(ctx); err == nil {
					t.Fatal("expected ambiguous create error")
				}
				fixture.putRemote(targetZone, "explicit-app")
				fixture.application.Spec.ExternalRef = &v1alpha1.AccessApplicationExternalReference{ApplicationID: "explicit-app"}
				fixture.application.Spec.Adoption = v1alpha1.AdoptionSpec{Mode: v1alpha1.AdoptionModeAdoptByID}
				fixture.scope = flarecloudflare.AccessScope{ZoneID: targetZone}

				if _, err := fixture.reconcile(ctx); err == nil || !strings.Contains(err.Error(), "ownership conflict") {
					t.Fatalf("expected ownership conflict, got %v", err)
				}
				cp := fixture.checkpoint(t)
				if cp.ApplicationID != "access-app-1" || cp.ZoneID != proxyZoneA {
					t.Fatalf("pending candidate was orphaned/overwritten: %#v", cp)
				}
				if countAccessCallsWithPrefix(fixture.remote.in(targetZone).Calls(), "Update:explicit-app") != 0 {
					t.Fatalf("explicit-app was mutated")
				}
			})
		}
	})

	// QA-3.4
	t.Run("signedPendingIntent_absentCandidate", func(t *testing.T) {
		for _, targetZone := range []string{proxyZoneA, proxyZoneB} {
			t.Run("target_"+targetZone, func(t *testing.T) {
				fixture := newProxyFixture(t)
				fixture.scope = flarecloudflare.AccessScope{ZoneID: proxyZoneA}
				fixture.remote.failCreates.Store(1)
				if _, err := fixture.reconcile(ctx); err == nil {
					t.Fatal("expected failing create")
				}
				fixture.scope = flarecloudflare.AccessScope{ZoneID: targetZone}
				fixture.input.Domain = "adopted.example.test"
				fixture.remote.in(targetZone).Put(flarecloudflare.AccessApplication{
					ID: "explicit-app", Type: fixture.input.Type, Name: fixture.input.Name, Domain: fixture.input.Domain,
				})
				fixture.application.Spec.ExternalRef = &v1alpha1.AccessApplicationExternalReference{ApplicationID: "explicit-app"}
				fixture.application.Spec.Adoption = v1alpha1.AdoptionSpec{Mode: v1alpha1.AdoptionModeAdoptByID}

				// 503 on bound List must fail closed
				fixture.remote.in(proxyZoneA).Fail("List", &cloudflaresdk.Error{StatusCode: http.StatusServiceUnavailable})
				if _, err := fixture.reconcile(ctx); err == nil {
					t.Fatal("expected 503 List error")
				}
				fixture.remote.in(proxyZoneA).ClearFailure("List")

				observed := fixture.converge(ctx, t)
				if observed.ID != "explicit-app" {
					t.Fatalf("observed = %q, want explicit-app", observed.ID)
				}
				fixture.requireBound(t, observed, targetZone)
			})
		}
	})

	// QA-3.5
	t.Run("replayedSignedCheckpoint_statusMismatch", func(t *testing.T) {
		fixture := newProxyFixture(t)
		fixture.scope = flarecloudflare.AccessScope{ZoneID: proxyZoneA}
		fixture.putRemote(proxyZoneA, "app-1")
		fixture.putRemote(proxyZoneA, "current-app")
		fixture.setStatus("current-app", proxyZoneA)
		// Signed checkpoint for app-1 with PreviousID == "" (replayed older Secret)
		cp := proxyEndpointCheckpointFromInput("app-1", testProxyAccountID, fixture.scope, fixture.input)
		payload, err := json.Marshal(cp)
		if err != nil {
			t.Fatal(err)
		}
		key, err := fixture.reconciler.accessOwnershipKey(ctx)
		if err != nil {
			t.Fatal(err)
		}
		fixture.writeCheckpointData(t, map[string][]byte{
			accessApplicationProxyIdentityKey:  payload,
			accessApplicationProxySignatureKey: proxyEndpointCheckpointSignature(key, fixture.application.UID, payload),
		})
		fixture.application.Spec.ExternalRef = &v1alpha1.AccessApplicationExternalReference{ApplicationID: "app-1"}
		fixture.application.Spec.Adoption = v1alpha1.AdoptionSpec{Mode: v1alpha1.AdoptionModeAdoptByID}

		if _, err := fixture.reconcile(ctx); err == nil || !strings.Contains(err.Error(), "ownership conflict") {
			t.Fatalf("expected replay conflict, got %v", err)
		}
		if len(fixture.remote.in(proxyZoneA).Calls()) != 0 {
			t.Fatalf("replayed checkpoint reached Cloudflare: %v", fixture.remote.in(proxyZoneA).Calls())
		}
		// Valid ahead-of-status checkpoint (PreviousID == "current-app") succeeds
		cp.PreviousID = "current-app"
		payload, err = json.Marshal(cp)
		if err != nil {
			t.Fatal(err)
		}
		fixture.writeCheckpointData(t, map[string][]byte{
			accessApplicationProxyIdentityKey:  payload,
			accessApplicationProxySignatureKey: proxyEndpointCheckpointSignature(key, fixture.application.UID, payload),
		})
		observed := fixture.converge(ctx, t)
		if observed.ID != "app-1" {
			t.Fatalf("ahead-of-status AdoptById returned %q, want app-1", observed.ID)
		}
	})

	// QA-3.6
	t.Run("unsignedCheckpoint_validLegacy", func(t *testing.T) {
		t.Run("sameZoneUpgradesAndConverges", func(t *testing.T) {
			fixture := newProxyFixture(t)
			fixture.scope = flarecloudflare.AccessScope{ZoneID: proxyZoneA}
			fixture.putRemote(proxyZoneA, "app-1")
			fixture.setStatus("app-1", proxyZoneA)
			fixture.writeUnsignedCheckpoint(t, accessApplicationProxyCheckpoint{ApplicationID: "app-1", Type: fixture.input.Type, Domain: fixture.input.Domain})
			fixture.application.Spec.ExternalRef = &v1alpha1.AccessApplicationExternalReference{ApplicationID: "app-1"}
			fixture.application.Spec.Adoption = v1alpha1.AdoptionSpec{Mode: v1alpha1.AdoptionModeAdoptByID}

			observed := fixture.converge(ctx, t)
			fixture.requireBound(t, observed, proxyZoneA)
		})
		t.Run("crossZoneLiveConflicts", func(t *testing.T) {
			fixture := newProxyFixture(t)
			fixture.putRemote(proxyZoneA, "app-1")
			fixture.putRemote(proxyZoneB, "app-1")
			fixture.setStatus("app-1", proxyZoneA)
			fixture.writeUnsignedCheckpoint(t, accessApplicationProxyCheckpoint{ApplicationID: "app-1", Type: fixture.input.Type, Domain: fixture.input.Domain})
			fixture.application.Spec.ExternalRef = &v1alpha1.AccessApplicationExternalReference{ApplicationID: "app-1"}
			fixture.application.Spec.Adoption = v1alpha1.AdoptionSpec{Mode: v1alpha1.AdoptionModeAdoptByID}
			fixture.scope = flarecloudflare.AccessScope{ZoneID: proxyZoneB}

			if _, err := fixture.reconcile(ctx); err == nil || !strings.Contains(err.Error(), "ownership conflict") {
				t.Fatalf("expected ownership conflict, got %v", err)
			}
			if len(fixture.remote.in(proxyZoneB).Calls()) != 0 {
				t.Fatalf("zone-b touched: %v", fixture.remote.in(proxyZoneB).Calls())
			}
		})
		t.Run("unknownLegacyZoneConflicts", func(t *testing.T) {
			fixture := newProxyFixture(t)
			fixture.putRemote(proxyZoneA, "app-1")
			fixture.setStatus("app-1", "")
			fixture.writeUnsignedCheckpoint(t, accessApplicationProxyCheckpoint{ApplicationID: "app-1", Type: fixture.input.Type, Domain: fixture.input.Domain})
			fixture.application.Spec.ExternalRef = &v1alpha1.AccessApplicationExternalReference{ApplicationID: "app-1"}
			fixture.application.Spec.Adoption = v1alpha1.AdoptionSpec{Mode: v1alpha1.AdoptionModeAdoptByID}
			fixture.scope = flarecloudflare.AccessScope{ZoneID: proxyZoneB}

			if _, err := fixture.reconcile(ctx); err == nil || isRemoteNotFound(err) || !strings.Contains(err.Error(), "without recording its zone") {
				t.Fatalf("expected unknown legacy zone conflict, got isNotFound=%v err=%v", isRemoteNotFound(err), err)
			}
		})
	})

	// QA-3.7
	t.Run("unsignedCheckpoint_mismatchedOrEmptyStatus", func(t *testing.T) {
		for _, tc := range []struct {
			name     string
			ckptID   string
			statusID string
		}{
			{name: "mismatch", ckptID: "app-1", statusID: "other"},
			{name: "emptyStatus", ckptID: "app-1", statusID: ""},
			{name: "emptyCheckpointID", ckptID: "", statusID: "app-1"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				fixture := newProxyFixture(t)
				fixture.scope = flarecloudflare.AccessScope{ZoneID: proxyZoneA}
				fixture.putRemote(proxyZoneA, "app-1")
				fixture.setStatus(tc.statusID, proxyZoneA)
				fixture.writeUnsignedCheckpoint(t, accessApplicationProxyCheckpoint{ApplicationID: tc.ckptID, Type: fixture.input.Type, Domain: fixture.input.Domain})
				fixture.application.Spec.ExternalRef = &v1alpha1.AccessApplicationExternalReference{ApplicationID: "app-1"}
				fixture.application.Spec.Adoption = v1alpha1.AdoptionSpec{Mode: v1alpha1.AdoptionModeAdoptByID}

				if _, err := fixture.reconcile(ctx); err == nil || !strings.Contains(err.Error(), "ownership conflict") {
					t.Fatalf("expected ownership conflict, got %v", err)
				}
				if len(fixture.remote.in(proxyZoneA).Calls()) != 0 {
					t.Fatalf("unsigned conflict reached Cloudflare: %v", fixture.remote.in(proxyZoneA).Calls())
				}
			})
		}
	})

	// QA-3.8
	t.Run("unsignedCheckpoint_goneInStatusZone", func(t *testing.T) {
		for _, sameID := range []bool{false, true} {
			name := "differentID"
			targetID := "new-app"
			if sameID {
				name = "sameID"
				targetID = "old-app"
			}
			t.Run(name, func(t *testing.T) {
				fixture := newProxyFixture(t)
				fixture.setStatus("old-app", proxyZoneA)
				fixture.writeUnsignedCheckpoint(t, accessApplicationProxyCheckpoint{ApplicationID: "old-app", Type: fixture.input.Type, Domain: fixture.input.Domain})
				fixture.putRemote(proxyZoneB, targetID)
				fixture.application.Spec.ExternalRef = &v1alpha1.AccessApplicationExternalReference{ApplicationID: targetID}
				fixture.application.Spec.Adoption = v1alpha1.AdoptionSpec{Mode: v1alpha1.AdoptionModeAdoptByID}
				fixture.scope = flarecloudflare.AccessScope{ZoneID: proxyZoneB}

				observed := fixture.converge(ctx, t)
				if observed.ID != targetID {
					t.Fatalf("observed = %q, want %q", observed.ID, targetID)
				}
				cp := fixture.checkpoint(t)
				if !cp.authenticated || cp.ApplicationID != targetID || cp.ZoneID != proxyZoneB {
					t.Fatalf("checkpoint = %#v", cp)
				}
			})
		}
	})

	// QA-3.9
	t.Run("nilCheckpoint_observeOnly_and_missingExternalRef", func(t *testing.T) {
		t.Run("observeOnlyToAdoptById_differentExternalRef", func(t *testing.T) {
			fixture := newProxyFixture(t)
			fixture.scope = flarecloudflare.AccessScope{ZoneID: proxyZoneA}
			fixture.putRemote(proxyZoneA, "obs-app")
			fixture.putRemote(proxyZoneB, "real-app")
			fixture.setStatus("obs-app", proxyZoneA)
			fixture.application.Spec.ExternalRef = &v1alpha1.AccessApplicationExternalReference{ApplicationID: "real-app"}
			fixture.application.Spec.Adoption = v1alpha1.AdoptionSpec{Mode: v1alpha1.AdoptionModeAdoptByID}
			fixture.scope = flarecloudflare.AccessScope{ZoneID: proxyZoneB}

			observed := fixture.converge(ctx, t)
			if observed.ID != "real-app" {
				t.Fatalf("observed = %q, want real-app", observed.ID)
			}
			cp := fixture.checkpoint(t)
			if !cp.authenticated || cp.ApplicationID != "real-app" || cp.ZoneID != proxyZoneB || cp.PreviousID != "obs-app" {
				t.Fatalf("checkpoint = %#v", cp)
			}
		})
		t.Run("missingExternalRefFailsClosed", func(t *testing.T) {
			fixture := newProxyFixture(t)
			fixture.signCheckpoint(t, "owned", proxyZoneA)
			fixture.setStatus("owned", proxyZoneA)
			fixture.application.Spec.Adoption = v1alpha1.AdoptionSpec{Mode: v1alpha1.AdoptionModeAdoptByID}
			fixture.application.Spec.ExternalRef = nil
			fixture.scope = flarecloudflare.AccessScope{ZoneID: proxyZoneA}
			if _, err := fixture.reconcile(ctx); err == nil || !strings.Contains(err.Error(), "requires externalRef") {
				t.Fatalf("expected externalRef error, got %v", err)
			}
			if len(fixture.remote.in(proxyZoneA).Calls()) != 0 {
				t.Fatalf("missing externalRef touched Cloudflare")
			}
		})
		t.Run("observeOnlyLeavesCheckpointUntouched", func(t *testing.T) {
			fixture := newProxyFixture(t)
			fixture.scope = flarecloudflare.AccessScope{ZoneID: proxyZoneA}
			fixture.putRemote(proxyZoneA, "obs-app")
			fixture.signCheckpoint(t, "owned", proxyZoneA)
			before := string(fixture.checkpointData(t)[accessApplicationProxyIdentityKey])
			fixture.application.Spec.ManagementPolicy = v1alpha1.ManagementPolicyObserveOnly
			fixture.application.Spec.ExternalRef = &v1alpha1.AccessApplicationExternalReference{ApplicationID: "obs-app"}

			observed, err := fixture.reconcile(ctx)
			if err != nil || observed.ID != "obs-app" {
				t.Fatalf("ObserveOnly = %#v, %v", observed, err)
			}
			if after := string(fixture.checkpointData(t)[accessApplicationProxyIdentityKey]); after != before {
				t.Fatalf("ObserveOnly mutated checkpoint Secret")
			}
			if countAccessCallsWithPrefix(fixture.remote.in(proxyZoneA).Calls(), "Update:") != 0 {
				t.Fatalf("ObserveOnly mutated remote app")
			}
		})
	})
}

func TestProxyEndpointUpdateCheckpointedRefusesResigning(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		name      string
		mutate    func(*accessApplicationProxyCheckpoint)
		accountID string
		scopeZone string
	}{
		{name: "unauthenticated", mutate: func(cp *accessApplicationProxyCheckpoint) { cp.authenticated = false }, accountID: testProxyAccountID, scopeZone: proxyZoneA},
		{name: "zoneMismatch", mutate: func(*accessApplicationProxyCheckpoint) {}, accountID: testProxyAccountID, scopeZone: proxyZoneB},
		{name: "accountMismatch", mutate: func(*accessApplicationProxyCheckpoint) {}, accountID: "other-account", scopeZone: proxyZoneA},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fixture := newProxyFixture(t)
			fixture.putRemote(tc.scopeZone, "app-1")
			observed, err := fixture.remote.GetAccessApplication(ctx, flarecloudflare.AccessScope{ZoneID: tc.scopeZone}, "app-1")
			if err != nil {
				t.Fatal(err)
			}
			cp := proxyEndpointCheckpointFromInput("app-1", testProxyAccountID, flarecloudflare.AccessScope{ZoneID: proxyZoneA}, fixture.input)
			cp.authenticated = true
			tc.mutate(&cp)
			writesBefore := fixture.checkpointWrites.Load()

			if _, err := fixture.reconciler.updateCheckpointedProxyEndpoint(ctx, fixture.remote, tc.accountID, flarecloudflare.AccessScope{ZoneID: tc.scopeZone}, fixture.application, observed, fixture.input, cp); err == nil || !strings.Contains(err.Error(), "ownership conflict") {
				t.Fatalf("expected ownership conflict, got %v", err)
			}
			if fixture.checkpointWrites.Load() != writesBefore {
				t.Fatalf("updateCheckpointedProxyEndpoint wrote checkpoint on conflict")
			}
			if countAccessCallsWithPrefix(fixture.remote.in(tc.scopeZone).Calls(), "Update:") != 0 {
				t.Fatalf("updateCheckpointedProxyEndpoint called Update on conflict")
			}
		})
	}
}

func TestProxyEndpointPersistCheckpointImmutabilityAndUpgrade(t *testing.T) {
	ctx := context.Background()
	t.Run("signedRefusesAccountOrZoneMutation", func(t *testing.T) {
		fixture := newProxyFixture(t)
		fixture.signCheckpoint(t, "app-1", proxyZoneA)
		for _, tc := range []struct {
			name string
			acct string
			zone string
		}{
			{name: "zoneChange", acct: testProxyAccountID, zone: proxyZoneB},
			{name: "accountChange", acct: "other-account", zone: proxyZoneA},
		} {
			t.Run(tc.name, func(t *testing.T) {
				err := fixture.reconciler.persistProxyEndpointCheckpoint(ctx, fixture.application, proxyEndpointCheckpointFromInput("app-1", tc.acct, flarecloudflare.AccessScope{ZoneID: tc.zone}, fixture.input))
				if err == nil || !strings.Contains(err.Error(), "refuse") {
					t.Fatalf("expected refusal, got %v", err)
				}
			})
		}
		// Tampered signature on cluster Secret is also refused
		data := fixture.checkpointData(t)
		data[accessApplicationProxySignatureKey] = []byte(strings.Repeat("0", 64))
		fixture.writeCheckpointData(t, data)
		if err := fixture.reconciler.persistProxyEndpointCheckpoint(ctx, fixture.application, proxyEndpointCheckpointFromInput("app-1", testProxyAccountID, flarecloudflare.AccessScope{ZoneID: proxyZoneA}, fixture.input)); err == nil || !strings.Contains(err.Error(), "does not verify") {
			t.Fatalf("expected tampered signature refusal, got %v", err)
		}
	})

	t.Run("unsignedLegacyCompletedUpgradesAndSigns", func(t *testing.T) {
		fixture := newProxyFixture(t)
		fixture.writeUnsignedCheckpoint(t, accessApplicationProxyCheckpoint{
			ApplicationID: "app-1", Type: fixture.input.Type, Domain: fixture.input.Domain,
		})
		if err := fixture.reconciler.persistProxyEndpointCheckpoint(ctx, fixture.application, proxyEndpointCheckpointFromInput("app-1", testProxyAccountID, flarecloudflare.AccessScope{ZoneID: proxyZoneA}, fixture.input)); err != nil {
			t.Fatalf("legacy upgrade failed: %v", err)
		}
		cp := fixture.checkpoint(t)
		if !cp.authenticated || cp.AccountID != testProxyAccountID || cp.ZoneID != proxyZoneA {
			t.Fatalf("upgraded checkpoint = %#v", cp)
		}
	})
}

type faultInjectedAccessClient struct {
	flarecloudflare.AccessAPI
	getHook      func(flarecloudflare.AccessScope, string)
	listErr      func(flarecloudflare.AccessScope) error
	updateErr    func(flarecloudflare.AccessScope, string) error
	deleteErr    func(flarecloudflare.AccessScope, string) error
	deleteTagErr func(string) error
}

func (f *faultInjectedAccessClient) GetAccessApplication(ctx context.Context, scope flarecloudflare.AccessScope, id string) (flarecloudflare.AccessApplication, error) {
	if f.getHook != nil {
		f.getHook(scope, id)
	}
	return f.AccessAPI.GetAccessApplication(ctx, scope, id)
}

func (f *faultInjectedAccessClient) ListAccessApplications(ctx context.Context, scope flarecloudflare.AccessScope) ([]flarecloudflare.AccessApplication, error) {
	if f.listErr != nil {
		if err := f.listErr(scope); err != nil {
			return nil, err
		}
	}
	return f.AccessAPI.ListAccessApplications(ctx, scope)
}

func (f *faultInjectedAccessClient) UpdateAccessApplication(ctx context.Context, scope flarecloudflare.AccessScope, id string, input flarecloudflare.AccessApplicationInput) (flarecloudflare.AccessApplication, error) {
	if f.updateErr != nil {
		if err := f.updateErr(scope, id); err != nil {
			return flarecloudflare.AccessApplication{}, err
		}
	}
	return f.AccessAPI.UpdateAccessApplication(ctx, scope, id, input)
}

func (f *faultInjectedAccessClient) DeleteAccessApplication(ctx context.Context, scope flarecloudflare.AccessScope, id string) error {
	if f.deleteErr != nil {
		if err := f.deleteErr(scope, id); err != nil {
			return err
		}
	}
	return f.AccessAPI.DeleteAccessApplication(ctx, scope, id)
}

func (f *faultInjectedAccessClient) DeleteAccessTag(ctx context.Context, name string) error {
	if f.deleteTagErr != nil {
		if err := f.deleteTagErr(name); err != nil {
			return err
		}
	}
	return f.AccessAPI.DeleteAccessTag(ctx, name)
}

func TestSelfHostedActiveRevocationUsesResolvedScopeBeforeStatusZoneUpdates(t *testing.T) {
	ctx := context.Background()
	w := newProxyFullWorld(t, proxyZoneBName, func(a *v1alpha1.AccessApplication, _ *v1alpha1.CloudflareAccount) {
		a.Spec.Type = v1alpha1.AccessApplicationTypeSelfHosted
		a.Spec.ProxyEndpoint = nil
		a.Spec.SelfHosted = &v1alpha1.AccessSelfHostedApplicationSpec{}
		a.Status.Type = v1alpha1.AccessApplicationTypeSelfHosted
		a.Status.ZoneID = proxyZoneA
		a.Status.ApplicationID = "new-app-zone-b"
	})
	ownerTag, _, err := w.reconciler.accessIdentity(ctx, w.application)
	if err != nil {
		t.Fatalf("accessIdentity: %v", err)
	}
	w.remote.in(proxyZoneB).Put(flarecloudflare.AccessApplication{
		ID: "new-app-zone-b", Type: flarecloudflare.AccessApplicationTypeSelfHosted,
		Name: "tenant/proxy", Domain: "proxy.zone-a.example",
		Tags: []string{accessManagedTag, ownerTag},
	})

	if _, err := w.reconciler.reconcileActive(ctx, w.stored(t)); err != nil {
		t.Fatalf("reconcileActive: %v", err)
	}
	if !containsAccessCall(w.remote.in(proxyZoneB).Calls(), "Revoke:new-app-zone-b") {
		t.Fatalf("zone-b calls = %v, want Revoke:new-app-zone-b", w.remote.in(proxyZoneB).Calls())
	}
	// Recorded Status.ZoneID triggers a read-only List to verify no live app remains
	// in proxyZoneA, but proxyZoneA must receive no revocation or mutation calls.
	for _, call := range w.remote.in(proxyZoneA).Calls() {
		if call != "List" {
			t.Fatalf("zone-a unexpectedly received non-List call %q: %v", call, w.remote.in(proxyZoneA).Calls())
		}
	}
	if w.stored(t).Annotations[accessApplicationRevocationAnnotation] != "" {
		t.Fatalf("revocation latch not cleared: %q", w.stored(t).Annotations[accessApplicationRevocationAnnotation])
	}
}

func TestProxyEndpointCheckpointRevocationUsesSingleValidatedRead(t *testing.T) {
	ctx := context.Background()

	t.Run("reconcileActive", func(t *testing.T) {
		w := newProxyFullWorld(t, proxyZoneBName, func(a *v1alpha1.AccessApplication, _ *v1alpha1.CloudflareAccount) {
			a.Status.ZoneID = ""
		})
		w.putParent(proxyZoneA, "signed-app")
		w.signCheckpoint(t, "signed-app", proxyZoneA)
		w.deleteCheckpointAfterRead.Store(true)

		if _, err := w.reconciler.reconcileActive(ctx, w.stored(t)); err != nil {
			t.Fatalf("reconcileActive: %v", err)
		}
		if !containsAccessCall(w.remote.in(proxyZoneA).Calls(), "Revoke:signed-app") {
			t.Fatalf("zone-a calls = %v, want Revoke:signed-app", w.remote.in(proxyZoneA).Calls())
		}
		if w.stored(t).Annotations[accessApplicationRevocationAnnotation] != "" {
			t.Fatalf("revocation latch not cleared")
		}
	})

	for _, granted := range []bool{true, false} {
		name := "handoff_granted"
		if !granted {
			name = "handoff_grantExempt"
		}
		t.Run(name, func(t *testing.T) {
			w := newProxyFullWorld(t, proxyZoneBName, func(a *v1alpha1.AccessApplication, acc *v1alpha1.CloudflareAccount) {
				a.Status.ZoneID = ""
				a.Status.ApplicationID = "signed-app"
				a.Status.OwnershipVerified = true
				if !granted {
					acc.Spec.Grants = nil
				}
			})
			w.putParent(proxyZoneA, "signed-app")
			w.signCheckpoint(t, "signed-app", proxyZoneA)
			w.deleteCheckpointAfterRead.Store(true)

			if err := w.reconciler.revokeApplicationTokensAfterHandoff(ctx, w.stored(t)); err != nil {
				t.Fatalf("revokeApplicationTokensAfterHandoff: %v", err)
			}
			if !containsAccessCall(w.remote.in(proxyZoneA).Calls(), "Revoke:signed-app") {
				t.Fatalf("zone-a calls = %v, want Revoke:signed-app", w.remote.in(proxyZoneA).Calls())
			}
			if !w.latchTokensRevoked(t) {
				t.Fatalf("latch TokensRevoked = false, want true")
			}
		})
	}
}

func TestProxyEndpointLegacyUnknownZoneWithClearedSpecZoneFailsClosed(t *testing.T) {
	ctx := context.Background()
	for _, mode := range []string{"unsigned", "missing"} {
		t.Run(mode, func(t *testing.T) {
			w := newProxyFullWorld(t, "", func(a *v1alpha1.AccessApplication, _ *v1alpha1.CloudflareAccount) {
				a.Status.ZoneID = ""
				a.Status.ApplicationID = "legacy-a"
			})
			w.putParent(proxyZoneA, "legacy-a")
			if mode == "unsigned" {
				w.writeUnsignedCheckpoint(t, accessApplicationProxyCheckpoint{
					ApplicationID: "legacy-a", Type: flarecloudflare.AccessApplicationTypeProxyEndpoint, Domain: "proxy.zone-a.example",
				})
			}

			if _, err := w.reconciler.reconcileActive(ctx, w.stored(t)); err == nil || !strings.Contains(err.Error(), "ownership conflict") {
				t.Fatalf("reconcileActive err = %v, want ownership conflict", err)
			}
			if cond := meta.FindStatusCondition(w.stored(t).Status.Conditions, accessApplicationConditionProgrammed); cond == nil || cond.Status != metav1.ConditionFalse || cond.Reason != "RevocationPending" {
				t.Fatalf("expected Programmed=False (RevocationPending) on active revocation failure, got %#v", cond)
			}
			if w.stored(t).Annotations[accessApplicationRevocationAnnotation] == "" {
				t.Fatalf("expected revocation latch preserved on unknown legacy zone")
			}
			if err := w.reconciler.revokeApplicationTokensAfterHandoff(ctx, w.stored(t)); err == nil || !strings.Contains(err.Error(), "ownership conflict") {
				t.Fatalf("revokeApplicationTokensAfterHandoff err = %v, want ownership conflict", err)
			}
			if w.latchTokensRevoked(t) {
				t.Fatalf("TokensRevoked latched true despite unknown legacy zone")
			}
			if containsAccessCall(w.remote.in(proxyZoneA).Calls(), "Revoke:legacy-a") || containsAccessCall(w.remote.in("").Calls(), "Revoke:legacy-a") {
				t.Fatalf("unexpected revoke calls: zoneA=%v acct=%v", w.remote.in(proxyZoneA).Calls(), w.remote.in("").Calls())
			}
		})
	}
}

func TestProxyEndpointAccountScopedBypassWithSignedZoneCheckpoint(t *testing.T) {
	ctx := context.Background()
	for _, granted := range []bool{true, false} {
		name := "granted"
		if !granted {
			name = "grantExempt"
		}
		t.Run(name, func(t *testing.T) {
			w := newProxyFullWorld(t, proxyZoneBName, func(a *v1alpha1.AccessApplication, acc *v1alpha1.CloudflareAccount) {
				a.Status.ZoneID = ""
				a.Status.ApplicationID = "zone-b-parent"
				a.Status.OwnershipVerified = true
				a.Status.BypassApplications = []v1alpha1.AccessBypassApplicationStatus{{
					Hostname:       "proxy.zone-a.example",
					Path:           "/healthz",
					ApplicationID:  "child-acct",
					Name:           bypassChildApplicationName("tenant/proxy", "proxy.zone-a.example", "/healthz"),
					DeletionPolicy: v1alpha1.DeletionPolicyDelete,
				}}
				if !granted {
					acc.Spec.Grants = nil
				}
			})
			w.putParent(proxyZoneB, "zone-b-parent")
			w.signCheckpoint(t, "zone-b-parent", proxyZoneB)
			w.putOwnedBypassChild(t, "", "child-acct")

			if err := w.reconciler.revokeApplicationTokensAfterHandoff(ctx, w.stored(t)); err != nil {
				t.Fatalf("revokeApplicationTokensAfterHandoff: %v", err)
			}
			if !containsAccessCall(w.remote.in("").Calls(), "Revoke:child-acct") {
				t.Fatalf("account scope missed Revoke:child-acct: %v", w.remote.in("").Calls())
			}
			if !containsAccessCall(w.remote.in(proxyZoneB).Calls(), "Revoke:zone-b-parent") {
				t.Fatalf("zone-b missed Revoke:zone-b-parent: %v", w.remote.in(proxyZoneB).Calls())
			}
			if err := w.reconciler.deleteManagedRemoteApplications(ctx, w.stored(t)); err != nil {
				t.Fatalf("deleteManagedRemoteApplications: %v", err)
			}
			if w.remote.in("").Has("child-acct") {
				t.Fatalf("account-scoped bypass child was left behind: %v", w.remote.in("").Calls())
			}
			if w.remote.in(proxyZoneB).Has("zone-b-parent") {
				t.Fatalf("zone-b parent was left behind: %v", w.remote.in(proxyZoneB).Calls())
			}
		})
	}
}

func TestAccessApplicationDeleteOrphanBypassPreflightAndRetrySafety(t *testing.T) {
	ctx := context.Background()
	setupSplitZoneOrphanWorld := func(t *testing.T) *proxyFullWorld {
		t.Helper()
		w := newProxyFullWorld(t, proxyZoneBName, func(a *v1alpha1.AccessApplication, acc *v1alpha1.CloudflareAccount) {
			a.Status.ZoneID = proxyZoneA
			a.Status.ApplicationID = "owned-parent"
			a.Status.OwnershipVerified = true
			acc.Spec.Grants = nil
			a.Status.BypassApplications = []v1alpha1.AccessBypassApplicationStatus{{
				Hostname:       "proxy.zone-a.example",
				Path:           "/healthz",
				ApplicationID:  "child-orphan",
				Name:           bypassChildApplicationName("tenant/proxy", "proxy.zone-a.example", "/healthz"),
				DeletionPolicy: v1alpha1.DeletionPolicyOrphan,
			}}
		})
		w.putParent(proxyZoneB, "owned-parent")
		w.signCheckpoint(t, "owned-parent", proxyZoneB)
		w.putOwnedBypassChild(t, proxyZoneB, "child-orphan")
		w.remote.in(proxyZoneB).PutTag("user-tag")
		obs, err := w.remote.in(proxyZoneB).GetAccessApplication(ctx, flarecloudflare.AccessScope{ZoneID: proxyZoneB}, "child-orphan")
		if err != nil {
			t.Fatal(err)
		}
		obs.Tags = append(obs.Tags, "user-tag")
		w.remote.in(proxyZoneB).Put(obs)
		return w
	}

	t.Run("preflightsAllScopesBeforeStrippingMarkers", func(t *testing.T) {
		w := setupSplitZoneOrphanWorld(t)
		var failZoneAList atomic.Bool
		failZoneAList.Store(true)
		faulty := &faultInjectedAccessClient{
			AccessAPI: w.remote,
			listErr: func(scope flarecloudflare.AccessScope) error {
				if scope.ZoneID == proxyZoneA && failZoneAList.Load() {
					return http.ErrHandlerTimeout
				}
				return nil
			},
		}
		w.reconciler.NewCloudflareClient = func(string, string) (flarecloudflare.AccessAPI, error) { return faulty, nil }

		if err := w.reconciler.deleteManagedRemoteApplications(ctx, w.stored(t)); err == nil {
			t.Fatal("expected list error from zone-a preflight, got nil")
		}
		if countAccessCallsWithPrefix(w.remote.in(proxyZoneB).Calls(), "Update:") != 0 {
			t.Fatalf("zone-b orphan child was updated before zone-a preflight passed: %v", w.remote.in(proxyZoneB).Calls())
		}
		failZoneAList.Store(false)
		if err := w.reconciler.deleteManagedRemoteApplications(ctx, w.stored(t)); err != nil {
			t.Fatalf("retry deleteManagedRemoteApplications: %v", err)
		}
		if !w.remote.in(proxyZoneB).Has("child-orphan") || w.remote.in(proxyZoneB).Has("owned-parent") {
			t.Fatalf("unexpected remote state after retry: calls=%v", w.remote.in(proxyZoneB).Calls())
		}
		obs, _ := w.remote.in(proxyZoneB).GetAccessApplication(ctx, flarecloudflare.AccessScope{ZoneID: proxyZoneB}, "child-orphan")
		if hasAccessTag(obs.Tags, accessManagedTag) || !hasAccessTag(obs.Tags, "user-tag") {
			t.Fatalf("orphaned child tags = %v, want only user-tag", obs.Tags)
		}
		if len(w.stored(t).Status.BypassApplications) != 0 {
			t.Fatalf("Status.BypassApplications = %+v, want empty", w.stored(t).Status.BypassApplications)
		}
		var secret corev1.Secret
		if err := w.kube.Get(ctx, types.NamespacedName{Namespace: dataplane.DefaultOperatorNamespace, Name: bypassOrphanLedgerSecretName(w.application.UID)}, &secret); !apierrors.IsNotFound(err) {
			t.Fatalf("expected bypass orphan ledger Secret deleted, got err=%v", err)
		}
	})

	t.Run("retriesSafelyAfterParentDeleteFailsPostOrphanStrip", func(t *testing.T) {
		w := setupSplitZoneOrphanWorld(t)
		var failParentDelete atomic.Bool
		failParentDelete.Store(true)
		faulty := &faultInjectedAccessClient{
			AccessAPI: w.remote,
			deleteErr: func(_ flarecloudflare.AccessScope, id string) error {
				if id == "owned-parent" && failParentDelete.Load() {
					return http.ErrHandlerTimeout
				}
				return nil
			},
		}
		w.reconciler.NewCloudflareClient = func(string, string) (flarecloudflare.AccessAPI, error) { return faulty, nil }

		if err := w.reconciler.deleteManagedRemoteApplications(ctx, w.stored(t)); err == nil {
			t.Fatal("expected parent delete failure, got nil")
		}
		var ledger corev1.Secret
		if err := w.kube.Get(ctx, types.NamespacedName{Namespace: dataplane.DefaultOperatorNamespace, Name: bypassOrphanLedgerSecretName(w.application.UID)}, &ledger); err != nil {
			t.Fatalf("expected bypass orphan ledger Secret recorded before strip: %v", err)
		}
		failParentDelete.Store(false)
		if err := w.reconciler.deleteManagedRemoteApplications(ctx, w.stored(t)); err != nil {
			t.Fatalf("grant-exempt retry after orphan strip failed: %v", err)
		}
		if !w.remote.in(proxyZoneB).Has("child-orphan") || w.remote.in(proxyZoneB).Has("owned-parent") {
			t.Fatalf("unexpected remote state after retry: calls=%v", w.remote.in(proxyZoneB).Calls())
		}
		if len(w.stored(t).Status.BypassApplications) != 0 {
			t.Fatalf("Status.BypassApplications = %+v, want empty", w.stored(t).Status.BypassApplications)
		}
		if err := w.kube.Get(ctx, types.NamespacedName{Namespace: dataplane.DefaultOperatorNamespace, Name: bypassOrphanLedgerSecretName(w.application.UID)}, &ledger); !apierrors.IsNotFound(err) {
			t.Fatalf("expected bypass orphan ledger Secret deleted after recovery, got err=%v", err)
		}
	})

	t.Run("retriesOrphanUpdateWithoutDeletingAfterUpdateFailure", func(t *testing.T) {
		w := setupSplitZoneOrphanWorld(t)
		var failOrphanUpdate atomic.Bool
		failOrphanUpdate.Store(true)
		faulty := &faultInjectedAccessClient{
			AccessAPI: w.remote,
			updateErr: func(_ flarecloudflare.AccessScope, id string) error {
				if id == "child-orphan" && failOrphanUpdate.Load() {
					return http.ErrHandlerTimeout
				}
				return nil
			},
		}
		w.reconciler.NewCloudflareClient = func(string, string) (flarecloudflare.AccessAPI, error) { return faulty, nil }

		if err := w.reconciler.deleteManagedRemoteApplications(ctx, w.stored(t)); err == nil {
			t.Fatal("expected orphan UpdateAccessApplication failure, got nil")
		}
		failOrphanUpdate.Store(false)
		if err := w.reconciler.deleteManagedRemoteApplications(ctx, w.stored(t)); err != nil {
			t.Fatalf("retry after orphan update failure: %v", err)
		}
		if !w.remote.in(proxyZoneB).Has("child-orphan") {
			t.Fatalf("child-orphan was deleted instead of orphaned on retry: %v", w.remote.in(proxyZoneB).Calls())
		}
		obs, _ := w.remote.in(proxyZoneB).GetAccessApplication(ctx, flarecloudflare.AccessScope{ZoneID: proxyZoneB}, "child-orphan")
		if hasAccessTag(obs.Tags, accessManagedTag) || !hasAccessTag(obs.Tags, "user-tag") {
			t.Fatalf("orphaned child tags = %v, want only user-tag", obs.Tags)
		}
	})

	t.Run("unrecordedUntaggedBypassChildStillConflicts", func(t *testing.T) {
		w := setupSplitZoneOrphanWorld(t)
		obs, _ := w.remote.in(proxyZoneB).GetAccessApplication(ctx, flarecloudflare.AccessScope{ZoneID: proxyZoneB}, "child-orphan")
		obs.Tags = []string{"user-tag"}
		w.remote.in(proxyZoneB).Put(obs)

		if err := w.reconciler.deleteManagedRemoteApplications(ctx, w.stored(t)); err == nil || !strings.Contains(err.Error(), "ownership conflict") {
			t.Fatalf("expected ownership conflict for unrecorded untagged bypass child, got %v", err)
		}
	})
}

func TestProxyEndpointUnknownLegacyZoneGrantExemptAndAdoptByIdFailClosed(t *testing.T) {
	ctx := context.Background()

	t.Run("grantExemptRevocation", func(t *testing.T) {
		w := newProxyFullWorld(t, "", func(a *v1alpha1.AccessApplication, acc *v1alpha1.CloudflareAccount) {
			a.Status.ZoneID = ""
			a.Status.ApplicationID = "legacy-a"
			a.Status.OwnershipVerified = true
			acc.Spec.Grants = nil
		})
		w.putParent(proxyZoneA, "legacy-a")
		w.writeUnsignedCheckpoint(t, accessApplicationProxyCheckpoint{
			ApplicationID: "legacy-a", Type: flarecloudflare.AccessApplicationTypeProxyEndpoint, Domain: "proxy.zone-a.example",
		})

		if err := w.reconciler.revokeApplicationTokensAfterHandoff(ctx, w.stored(t)); err == nil || !strings.Contains(err.Error(), "ownership conflict") {
			t.Fatalf("grant-exempt revoke err = %v, want ownership conflict", err)
		}
		if w.latchTokensRevoked(t) {
			t.Fatalf("grant-exempt revoke latched TokensRevoked=true despite unknown legacy zone")
		}
	})

	t.Run("adoptByIdUnsignedCheckpoint", func(t *testing.T) {
		w := newProxyFullWorld(t, "", func(a *v1alpha1.AccessApplication, _ *v1alpha1.CloudflareAccount) {
			a.Status.ZoneID = ""
			a.Status.ApplicationID = "legacy-a"
			a.Spec.Adoption = v1alpha1.AdoptionSpec{Mode: v1alpha1.AdoptionModeAdoptByID}
			a.Spec.ExternalRef = &v1alpha1.AccessApplicationExternalReference{ApplicationID: "new-acct-app"}
		})
		w.putParent(proxyZoneA, "legacy-a")
		w.putParent("", "new-acct-app")
		w.writeUnsignedCheckpoint(t, accessApplicationProxyCheckpoint{
			ApplicationID: "legacy-a", Type: flarecloudflare.AccessApplicationTypeProxyEndpoint, Domain: "proxy.zone-a.example",
		})

		input := flarecloudflare.AccessApplicationInput{
			Type: flarecloudflare.AccessApplicationTypeProxyEndpoint, Name: "tenant/proxy", Domain: "proxy.zone-a.example",
		}
		if _, err := w.reconciler.reconcileRemoteApplication(ctx, w.remote, testProxyAccountID, flarecloudflare.AccessScope{}, w.stored(t), input, "owner"); err == nil || !strings.Contains(err.Error(), "ownership conflict") {
			t.Fatalf("AdoptById unsigned unknown-zone err = %v, want ownership conflict", err)
		}
		cp, err := w.reconciler.proxyEndpointCheckpoint(ctx, w.stored(t))
		if err != nil || cp == nil || cp.authenticated || cp.ApplicationID != "legacy-a" {
			t.Fatalf("checkpoint mutated after AdoptById conflict: cp=%#v err=%v", cp, err)
		}
	})
}

func TestAccessApplicationOrphanLedgerBoundToTeardownAndClearedOnActiveRecovery(t *testing.T) {
	ctx := context.Background()

	t.Run("staleGetFailureThenActiveRecoverySwitchesPolicyToDelete", func(t *testing.T) {
		w := newProxyFullWorld(t, proxyZoneBName, func(a *v1alpha1.AccessApplication, acc *v1alpha1.CloudflareAccount) {
			a.Status.ZoneID = proxyZoneB
			a.Status.ApplicationID = "owned-parent"
			a.Status.OwnershipVerified = true
			acc.Spec.Grants = nil
			a.Status.BypassApplications = []v1alpha1.AccessBypassApplicationStatus{{
				Hostname:       "proxy.zone-a.example",
				Path:           "/healthz",
				ApplicationID:  "child-orphan",
				Name:           bypassChildApplicationName("tenant/proxy", "proxy.zone-a.example", "/healthz"),
				DeletionPolicy: v1alpha1.DeletionPolicyOrphan,
			}}
		})
		w.putParent(proxyZoneB, "owned-parent")
		w.signCheckpoint(t, "owned-parent", proxyZoneB)
		w.putOwnedBypassChild(t, proxyZoneB, "child-orphan")

		// Teardown 1 writes the ledger then fails before UpdateAccessApplication (child stays owned).
		w.remote.in(proxyZoneB).Fail("Get:child-orphan", http.ErrHandlerTimeout)
		if err := w.reconciler.deleteManagedRemoteApplications(ctx, w.stored(t)); err == nil {
			t.Fatal("expected Get:child-orphan failure, got nil")
		}
		w.remote.in(proxyZoneB).ClearFailure("Get:child-orphan")
		var ledger corev1.Secret
		if err := w.kube.Get(ctx, types.NamespacedName{Namespace: dataplane.DefaultOperatorNamespace, Name: bypassOrphanLedgerSecretName(w.application.UID)}, &ledger); err != nil {
			t.Fatalf("expected bypass orphan ledger recorded: %v", err)
		}

		// Target recovers: simulate active reconciliation clearing ledger and changing child policy to Delete.
		app := w.stored(t)
		app.Status.BypassApplications[0].DeletionPolicy = v1alpha1.DeletionPolicyDelete
		if err := w.kube.Status().Update(ctx, app); err != nil {
			t.Fatal(err)
		}
		// Even before reconcileActive deletes the Secret, a new teardown keeps the still-owned child's current Delete policy;
		// and a different latch digest ignores the stale journal completely.
		app = w.stored(t)
		app.Annotations[accessApplicationRevocationAnnotation] = `{"claims":[{"tunnel":"edge","protectionDomain":"proxy-domain-2","hostname":"proxy.zone-a.example","baselineVersion":1}]}`
		if err := w.kube.Update(ctx, app); err != nil {
			t.Fatal(err)
		}
		if err := w.reconciler.deleteManagedRemoteApplications(ctx, w.stored(t)); err != nil {
			t.Fatalf("later teardown after policy changed to Delete: %v", err)
		}
		if w.remote.in(proxyZoneB).Has("child-orphan") {
			t.Fatalf("child-orphan was orphaned instead of deleted under new Delete policy: %v", w.remote.in(proxyZoneB).Calls())
		}
	})

	t.Run("reconcileActiveClearsOrphanLedgerSecret", func(t *testing.T) {
		w := newProxyFullWorld(t, proxyZoneAName, func(a *v1alpha1.AccessApplication, _ *v1alpha1.CloudflareAccount) {
			a.Status.ZoneID = proxyZoneA
			a.Status.ApplicationID = "owned-parent"
			delete(a.Annotations, accessApplicationRevocationAnnotation)
		})
		w.putParent(proxyZoneA, "owned-parent")
		w.signCheckpoint(t, "owned-parent", proxyZoneA)
		if err := w.reconciler.setBypassOrphanLedger(ctx, w.stored(t), map[string]struct{}{"stale-child": {}}); err != nil {
			t.Fatal(err)
		}
		if _, err := w.reconciler.reconcileActive(ctx, w.stored(t)); err != nil {
			t.Fatalf("reconcileActive: %v", err)
		}
		var ledger corev1.Secret
		if err := w.kube.Get(ctx, types.NamespacedName{Namespace: dataplane.DefaultOperatorNamespace, Name: bypassOrphanLedgerSecretName(w.application.UID)}, &ledger); !apierrors.IsNotFound(err) {
			t.Fatalf("expected reconcileActive to delete stale bypass orphan ledger, got err=%v", err)
		}
	})

	t.Run("sameLatchOrphanIntentRespectsNewDeletePolicy", func(t *testing.T) {
		w := newProxyFullWorld(t, proxyZoneBName, func(a *v1alpha1.AccessApplication, acc *v1alpha1.CloudflareAccount) {
			a.Status.ZoneID = proxyZoneB
			a.Status.ApplicationID = "owned-parent"
			a.Status.OwnershipVerified = true
			acc.Spec.Grants = nil
			a.Status.BypassApplications = []v1alpha1.AccessBypassApplicationStatus{{
				Hostname:       "proxy.zone-a.example",
				Path:           "/healthz",
				ApplicationID:  "child-orphan",
				Name:           bypassChildApplicationName("tenant/proxy", "proxy.zone-a.example", "/healthz"),
				DeletionPolicy: v1alpha1.DeletionPolicyOrphan,
			}}
		})
		w.putParent(proxyZoneB, "owned-parent")
		w.signCheckpoint(t, "owned-parent", proxyZoneB)
		w.putOwnedBypassChild(t, proxyZoneB, "child-orphan")

		// Teardown 1 writes pending orphan intent under the initial latch, then fails before stripping markers.
		w.remote.in(proxyZoneB).Fail("Get:child-orphan", http.ErrHandlerTimeout)
		if err := w.reconciler.deleteManagedRemoteApplications(ctx, w.stored(t)); err == nil {
			t.Fatal("expected Get:child-orphan failure, got nil")
		}
		w.remote.in(proxyZoneB).ClearFailure("Get:child-orphan")

		// Policy switches to Delete while the same latch (or empty latch) still matches the journal.
		app := w.stored(t)
		app.Status.BypassApplications[0].DeletionPolicy = v1alpha1.DeletionPolicyDelete
		if err := w.kube.Status().Update(ctx, app); err != nil {
			t.Fatal(err)
		}
		if err := w.reconciler.deleteManagedRemoteApplications(ctx, w.stored(t)); err != nil {
			t.Fatalf("teardown after switching to Delete policy with matching latch: %v", err)
		}
		if w.remote.in(proxyZoneB).Has("child-orphan") {
			t.Fatalf("child-orphan was not deleted under new Delete policy: %v", w.remote.in(proxyZoneB).Calls())
		}
		var ledger corev1.Secret
		if err := w.kube.Get(ctx, types.NamespacedName{Namespace: dataplane.DefaultOperatorNamespace, Name: bypassOrphanLedgerSecretName(w.application.UID)}, &ledger); !apierrors.IsNotFound(err) {
			t.Fatalf("expected stale bypass orphan ledger deleted after Delete-policy teardown, got err=%v", err)
		}
	})
}

func TestProxyEndpointAccountScopedImplicitBypassScannedWithEmptyChildLists(t *testing.T) {
	ctx := context.Background()
	for _, granted := range []bool{true, false} {
		name := "granted"
		if !granted {
			name = "grantExempt"
		}
		t.Run(name, func(t *testing.T) {
			w := newProxyFullWorld(t, "", func(a *v1alpha1.AccessApplication, acc *v1alpha1.CloudflareAccount) {
				a.Status.ZoneID = ""
				a.Status.ApplicationID = "zone-b-parent"
				a.Status.OwnershipVerified = true
				a.Status.BypassApplications = nil
				a.Spec.Bypass.Children = nil
				if !granted {
					acc.Spec.Grants = nil
				}
			})
			w.putParent(proxyZoneB, "zone-b-parent")
			w.signCheckpoint(t, "zone-b-parent", proxyZoneB)
			// Account-scoped bypass child created before persistChildID wrote Status.BypassApplications.
			w.putOwnedBypassChild(t, "", "implicit-acct-child")

			if err := w.reconciler.deleteManagedRemoteApplications(ctx, w.stored(t)); err != nil {
				t.Fatalf("deleteManagedRemoteApplications: %v", err)
			}
			if w.remote.in("").Has("implicit-acct-child") {
				t.Fatalf("account-scoped implicit bypass child left behind: %v", w.remote.in("").Calls())
			}
			if w.remote.in(proxyZoneB).Has("zone-b-parent") {
				t.Fatalf("zone-b parent left behind: %v", w.remote.in(proxyZoneB).Calls())
			}
		})
	}
}

func TestAccessApplicationInvalidationPreservesTokensRevokedAcrossPartialCleanupFailure(t *testing.T) {
	ctx := context.Background()
	targetLost := rejectedCompilationLoss("target gateway lost", gatewayapi.AccessTargetLossGateway)
	w := newProxyFullWorld(t, proxyZoneBName, func(a *v1alpha1.AccessApplication, _ *v1alpha1.CloudflareAccount) {
		a.Status.ZoneID = proxyZoneB
		a.Status.ApplicationID = "owned-parent"
		a.Status.OwnershipVerified = true
		a.Status.BypassApplications = []v1alpha1.AccessBypassApplicationStatus{{
			Hostname:       "proxy.zone-a.example",
			Path:           "/healthz",
			ApplicationID:  "child-orphan",
			Name:           bypassChildApplicationName("tenant/proxy", "proxy.zone-a.example", "/healthz"),
			DeletionPolicy: v1alpha1.DeletionPolicyOrphan,
		}}
	})
	w.putParent(proxyZoneB, "owned-parent")
	w.signCheckpoint(t, "owned-parent", proxyZoneB)
	w.putOwnedBypassChild(t, proxyZoneB, "child-orphan")
	w.remote.in(proxyZoneB).PutTag("user-tag")
	obs, _ := w.remote.in(proxyZoneB).GetAccessApplication(ctx, flarecloudflare.AccessScope{ZoneID: proxyZoneB}, "child-orphan")
	obs.Tags = append(obs.Tags, "user-tag")
	w.remote.in(proxyZoneB).Put(obs)

	var failParentDelete atomic.Bool
	failParentDelete.Store(true)
	faulty := &faultInjectedAccessClient{
		AccessAPI: w.remote,
		deleteErr: func(_ flarecloudflare.AccessScope, id string) error {
			if id == "owned-parent" && failParentDelete.Load() {
				return http.ErrHandlerTimeout
			}
			return nil
		},
	}
	w.reconciler.NewCloudflareClient = func(string, string) (flarecloudflare.AccessAPI, error) { return faulty, nil }

	// Pass 1 (granted): revocation succeeds, child-orphan markers are stripped, then parent delete fails.
	if _, err := w.reconciler.reconcileInvalidation(ctx, w.stored(t), targetLost); err == nil {
		t.Fatal("expected parent delete error during target-loss invalidation, got nil")
	}
	if !w.tokensRevokedInStatus(t) || !w.latchTokensRevoked(t) {
		t.Fatalf("TokensRevoked was lost when deleteManagedRemoteApplications failed: status=%#v", w.stored(t).Status.Revocation)
	}

	// Revoke grant before Pass 2 retry.
	acc := &v1alpha1.CloudflareAccount{}
	if err := w.kube.Get(ctx, client.ObjectKeyFromObject(w.account), acc); err != nil {
		t.Fatal(err)
	}
	acc.Spec.Grants = nil
	if err := w.kube.Update(ctx, acc); err != nil {
		t.Fatal(err)
	}
	failParentDelete.Store(false)

	// Pass 2 (grant-exempt): skips verified revocation using preserved TokensRevoked proof,
	// reads orphan ledger, completes parent delete, clears Status.BypassApplications & ledger.
	if _, err := w.reconciler.reconcileInvalidation(ctx, w.stored(t), targetLost); err != nil {
		t.Fatalf("grant-exempt reconcileInvalidation retry failed: %v", err)
	}
	if !w.remote.in(proxyZoneB).Has("child-orphan") || w.remote.in(proxyZoneB).Has("owned-parent") {
		t.Fatalf("unexpected remote state after retry: %v", w.remote.in(proxyZoneB).Calls())
	}
	stored := w.stored(t)
	if stored.Status.ApplicationID != "" || len(stored.Status.BypassApplications) != 0 {
		t.Fatalf("status not cleared after invalidation cleanup: %+v", stored.Status)
	}
}

func TestProxyEndpointAccountScopedInvalidationRetainsCheckpointUntilStatusCommits(t *testing.T) {
	ctx := context.Background()
	targetLost := rejectedCompilationLoss("target gateway lost", gatewayapi.AccessTargetLossGateway)

	t.Run("retainsCheckpointAcrossDeleteAccessTagFailure", func(t *testing.T) {
		w := newProxyFullWorld(t, "", func(a *v1alpha1.AccessApplication, _ *v1alpha1.CloudflareAccount) {
			a.Status.ZoneID = ""
			a.Status.ApplicationID = "acct-app"
			a.Status.OwnershipVerified = true
		})
		w.putParent("", "acct-app")
		w.signCheckpoint(t, "acct-app", "")

		var failTagDelete atomic.Bool
		failTagDelete.Store(true)
		faulty := &faultInjectedAccessClient{
			AccessAPI: w.remote,
			deleteTagErr: func(string) error {
				if failTagDelete.Load() {
					return http.ErrHandlerTimeout
				}
				return nil
			},
		}
		w.reconciler.NewCloudflareClient = func(string, string) (flarecloudflare.AccessAPI, error) { return faulty, nil }

		if _, err := w.reconciler.reconcileInvalidation(ctx, w.stored(t), targetLost); err == nil {
			t.Fatal("expected DeleteAccessTag failure on first pass, got nil")
		}
		var cpSecret corev1.Secret
		if err := w.kube.Get(ctx, types.NamespacedName{Namespace: w.application.Namespace, Name: proxyEndpointCheckpointName(w.application.UID)}, &cpSecret); err != nil {
			t.Fatalf("checkpoint Secret was deleted before owner tag cleanup finished: %v", err)
		}
		if w.stored(t).Status.ApplicationID != "acct-app" {
			t.Fatalf("expected status.applicationId retained on error, got %q", w.stored(t).Status.ApplicationID)
		}

		failTagDelete.Store(false)
		if _, err := w.reconciler.reconcileInvalidation(ctx, w.stored(t), targetLost); err != nil {
			t.Fatalf("retry reconcileInvalidation after tag delete failure failed: %v", err)
		}
		if w.stored(t).Status.ApplicationID != "" || w.stored(t).Annotations[accessApplicationRevocationAnnotation] != "" {
			t.Fatalf("expected status.applicationId and latch cleared after retry: id=%q ann=%q",
				w.stored(t).Status.ApplicationID, w.stored(t).Annotations[accessApplicationRevocationAnnotation])
		}
		if err := w.kube.Get(ctx, types.NamespacedName{Namespace: w.application.Namespace, Name: proxyEndpointCheckpointName(w.application.UID)}, &cpSecret); !apierrors.IsNotFound(err) {
			t.Fatalf("expected checkpoint Secret deleted after status commit, got err=%v", err)
		}
	})

	t.Run("retainsCheckpointAcrossStatusPatchFailure", func(t *testing.T) {
		w := newProxyFullWorld(t, "", func(a *v1alpha1.AccessApplication, _ *v1alpha1.CloudflareAccount) {
			a.Status.ZoneID = ""
			a.Status.ApplicationID = "acct-app"
			a.Status.OwnershipVerified = true
		})
		w.putParent("", "acct-app")
		w.signCheckpoint(t, "acct-app", "")

		var failClearPatch atomic.Bool
		failClearPatch.Store(true)
		baseClient := w.kube
		wrappedClient := clientWithInterceptor{
			Client: baseClient,
			statusPatch: func(ctx context.Context, sw client.SubResourceWriter, obj client.Object, patch client.Patch, opts ...client.SubResourcePatchOption) error {
				if app, ok := obj.(*v1alpha1.AccessApplication); ok && app.Status.ApplicationID == "" && failClearPatch.Load() {
					return http.ErrHandlerTimeout
				}
				return sw.Patch(ctx, obj, patch, opts...)
			},
		}
		w.reconciler.Client = wrappedClient
		w.reconciler.APIReader = wrappedClient

		if _, err := w.reconciler.reconcileInvalidation(ctx, w.stored(t), targetLost); err == nil {
			t.Fatal("expected status patch failure, got nil")
		}
		var cpSecret corev1.Secret
		if err := baseClient.Get(ctx, types.NamespacedName{Namespace: w.application.Namespace, Name: proxyEndpointCheckpointName(w.application.UID)}, &cpSecret); err != nil {
			t.Fatalf("checkpoint Secret deleted despite status patch failure: %v", err)
		}

		failClearPatch.Store(false)
		if _, err := w.reconciler.reconcileInvalidation(ctx, w.stored(t), targetLost); err != nil {
			t.Fatalf("retry reconcileInvalidation after status patch failure failed: %v", err)
		}
		if err := baseClient.Get(ctx, types.NamespacedName{Namespace: w.application.Namespace, Name: proxyEndpointCheckpointName(w.application.UID)}, &cpSecret); !apierrors.IsNotFound(err) {
			t.Fatalf("expected checkpoint Secret deleted after status commit retry, got err=%v", err)
		}
	})

	t.Run("retriesCheckpointDeleteAfterStatusCleared", func(t *testing.T) {
		w := newProxyFullWorld(t, "", func(a *v1alpha1.AccessApplication, _ *v1alpha1.CloudflareAccount) {
			a.Status.ZoneID = ""
			a.Status.ApplicationID = "acct-app"
			a.Status.OwnershipVerified = true
		})
		w.putParent("", "acct-app")
		w.signCheckpoint(t, "acct-app", "")

		var failCheckpointDelete atomic.Bool
		failCheckpointDelete.Store(true)
		baseClient := w.kube
		wrappedClient := clientWithInterceptor{
			Client: baseClient,
			deleteObj: func(ctx context.Context, c client.Client, obj client.Object, opts ...client.DeleteOption) error {
				if secret, ok := obj.(*corev1.Secret); ok && secret.Name == proxyEndpointCheckpointName(w.application.UID) && failCheckpointDelete.Load() {
					return http.ErrHandlerTimeout
				}
				return c.Delete(ctx, obj, opts...)
			},
		}
		w.reconciler.Client = wrappedClient
		w.reconciler.APIReader = wrappedClient

		if _, err := w.reconciler.reconcileInvalidation(ctx, w.stored(t), targetLost); err == nil {
			t.Fatal("expected checkpoint delete failure after status commit, got nil")
		}
		if w.stored(t).Status.ApplicationID != "" {
			t.Fatalf("expected status.applicationId cleared before checkpoint delete, got %q", w.stored(t).Status.ApplicationID)
		}
		var cpSecret corev1.Secret
		if err := baseClient.Get(ctx, types.NamespacedName{Namespace: w.application.Namespace, Name: proxyEndpointCheckpointName(w.application.UID)}, &cpSecret); err != nil {
			t.Fatalf("expected checkpoint Secret still present on failed delete: %v", err)
		}
		var cleanupRec proxyEndpointCheckpointCleanupRecord
		if raw := w.stored(t).Annotations[accessApplicationCheckpointCleanupAnnotation]; raw == "" || json.Unmarshal([]byte(raw), &cleanupRec) != nil || cleanupRec.ResourceVersion != cpSecret.ResourceVersion || cleanupRec.Signature == "" {
			t.Fatalf("expected signed cleanup marker bound to RV %q, got %q", cpSecret.ResourceVersion, w.stored(t).Annotations[accessApplicationCheckpointCleanupAnnotation])
		}

		failCheckpointDelete.Store(false)
		accountUnavailable := gatewayapi.AccessApplicationCompilation{Accepted: false, Reason: "AccountUnavailable", Message: "account unready"}
		if _, err := w.reconciler.reconcileInvalidation(ctx, w.stored(t), accountUnavailable); err != nil {
			t.Fatalf("retry reconcileInvalidation after status cleared failed: %v", err)
		}
		if err := baseClient.Get(ctx, types.NamespacedName{Namespace: w.application.Namespace, Name: proxyEndpointCheckpointName(w.application.UID)}, &cpSecret); !apierrors.IsNotFound(err) {
			t.Fatalf("expected stranded checkpoint Secret deleted on retry, got err=%v", err)
		}
		stored := w.stored(t)
		if stored.Annotations[accessApplicationCheckpointCleanupAnnotation] != "" || stored.Annotations[accessApplicationRevocationAnnotation] != "" {
			t.Fatalf("expected cleanup and revocation annotations cleared after retry, got %+v", stored.Annotations)
		}
	})
}

type clientWithInterceptor struct {
	client.Client
	statusPatch func(context.Context, client.SubResourceWriter, client.Object, client.Patch, ...client.SubResourcePatchOption) error
	deleteObj   func(context.Context, client.Client, client.Object, ...client.DeleteOption) error
	patchObj    func(context.Context, client.Client, client.Object, client.Patch, ...client.PatchOption) error
}

func (c clientWithInterceptor) Delete(ctx context.Context, obj client.Object, opts ...client.DeleteOption) error {
	if c.deleteObj != nil {
		return c.deleteObj(ctx, c.Client, obj, opts...)
	}
	return c.Client.Delete(ctx, obj, opts...)
}

func (c clientWithInterceptor) Patch(ctx context.Context, obj client.Object, patch client.Patch, opts ...client.PatchOption) error {
	if c.patchObj != nil {
		return c.patchObj(ctx, c.Client, obj, patch, opts...)
	}
	return c.Client.Patch(ctx, obj, patch, opts...)
}

func (c clientWithInterceptor) Status() client.SubResourceWriter {
	return statusWriterWithInterceptor{SubResourceWriter: c.Client.Status(), patch: c.statusPatch}
}

type statusWriterWithInterceptor struct {
	client.SubResourceWriter
	patch func(context.Context, client.SubResourceWriter, client.Object, client.Patch, ...client.SubResourcePatchOption) error
}

func (s statusWriterWithInterceptor) Patch(ctx context.Context, obj client.Object, patch client.Patch, opts ...client.SubResourcePatchOption) error {
	if s.patch != nil {
		return s.patch(ctx, s.SubResourceWriter, obj, patch, opts...)
	}
	return s.SubResourceWriter.Patch(ctx, obj, patch, opts...)
}

func TestAccessApplicationOrphanLedgerDeleteValidationAndPreconditions(t *testing.T) {
	ctx := context.Background()

	t.Run("refusesDeleteOfForeignSecret", func(t *testing.T) {
		for _, tc := range []struct {
			name   string
			secret *corev1.Secret
		}{
			{
				name: "wrongLabel",
				secret: &corev1.Secret{
					ObjectMeta: metav1.ObjectMeta{
						Name:      bypassOrphanLedgerSecretName("proxy-uid"),
						Namespace: dataplane.DefaultOperatorNamespace,
						Labels:    map[string]string{accessApplicationBypassOrphansLabel: "other--other"},
					},
					Type: corev1.SecretTypeOpaque,
					Data: map[string][]byte{
						accessApplicationBypassOrphansKey:                []byte(`{"ids":["child-1"]}`),
						v1alpha1.AccessApplicationNamespacedNameSecretKey: []byte("tenant/proxy"),
					},
				},
			},
			{
				name: "wrongNamespacedNameData",
				secret: &corev1.Secret{
					ObjectMeta: metav1.ObjectMeta{
						Name:      bypassOrphanLedgerSecretName("proxy-uid"),
						Namespace: dataplane.DefaultOperatorNamespace,
						Labels:    map[string]string{accessApplicationBypassOrphansLabel: "tenant--proxy"},
					},
					Type: corev1.SecretTypeOpaque,
					Data: map[string][]byte{
						accessApplicationBypassOrphansKey:                []byte(`{"ids":["child-1"]}`),
						v1alpha1.AccessApplicationNamespacedNameSecretKey: []byte("other/other"),
					},
				},
			},
			{
				name: "wrongSecretType",
				secret: &corev1.Secret{
					ObjectMeta: metav1.ObjectMeta{
						Name:      bypassOrphanLedgerSecretName("proxy-uid"),
						Namespace: dataplane.DefaultOperatorNamespace,
						Labels:    map[string]string{accessApplicationBypassOrphansLabel: "tenant--proxy"},
					},
					Type: corev1.SecretTypeTLS,
					Data: map[string][]byte{
						accessApplicationBypassOrphansKey:                []byte(`{"ids":["child-1"]}`),
						v1alpha1.AccessApplicationNamespacedNameSecretKey: []byte("tenant/proxy"),
					},
				},
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				w := newProxyFullWorld(t, proxyZoneAName, func(a *v1alpha1.AccessApplication, _ *v1alpha1.CloudflareAccount) {
					a.Status.ZoneID = proxyZoneA
					a.Status.ApplicationID = "owned-parent"
					delete(a.Annotations, accessApplicationRevocationAnnotation)
				})
				w.putParent(proxyZoneA, "owned-parent")
				w.signCheckpoint(t, "owned-parent", proxyZoneA)
				if err := w.kube.Create(ctx, tc.secret); err != nil {
					t.Fatal(err)
				}
				if err := w.reconciler.deleteBypassOrphanLedger(ctx, w.stored(t)); err == nil {
					t.Fatal("expected deleteBypassOrphanLedger to reject foreign Secret")
				}
				if _, err := w.reconciler.reconcileActive(ctx, w.stored(t)); err == nil {
					t.Fatal("expected reconcileActive to fail rather than delete foreign Secret")
				}
				var kept corev1.Secret
				if err := w.kube.Get(ctx, client.ObjectKeyFromObject(tc.secret), &kept); err != nil {
					t.Fatalf("foreign Secret was deleted: %v", err)
				}
			})
		}
	})

	t.Run("deletePassesUIDAndResourceVersionPreconditions", func(t *testing.T) {
		scheme := runtime.NewScheme()
		_ = corev1.AddToScheme(scheme)
		_ = v1alpha1.AddToScheme(scheme)
		app := &v1alpha1.AccessApplication{ObjectMeta: metav1.ObjectMeta{Name: "proxy", Namespace: "tenant", UID: "proxy-uid"}}
		var sawPrecond bool
		var gotUID types.UID
		var gotRV string
		kube := accessApplicationTestClientBuilder(scheme).
			WithObjects(app).
			WithInterceptorFuncs(interceptor.Funcs{
				Delete: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.DeleteOption) error {
					if obj.GetName() == bypassOrphanLedgerSecretName(app.UID) {
						var delOpts client.DeleteOptions
						for _, opt := range opts {
							opt.ApplyToDelete(&delOpts)
						}
						if delOpts.Preconditions != nil {
							sawPrecond = true
							if delOpts.Preconditions.UID != nil {
								gotUID = *delOpts.Preconditions.UID
							}
							if delOpts.Preconditions.ResourceVersion != nil {
								gotRV = *delOpts.Preconditions.ResourceVersion
							}
						}
					}
					return c.Delete(ctx, obj, opts...)
				},
			}).
			Build()
		r := &AccessApplicationReconciler{Client: kube, APIReader: kube, Scheme: scheme}
		if err := r.setBypassOrphanLedger(ctx, app, map[string]struct{}{"child-1": {}}); err != nil {
			t.Fatal(err)
		}
		var created corev1.Secret
		if err := kube.Get(ctx, types.NamespacedName{Namespace: dataplane.DefaultOperatorNamespace, Name: bypassOrphanLedgerSecretName(app.UID)}, &created); err != nil {
			t.Fatal(err)
		}
		if created.UID == "" {
			created.UID = types.UID("ledger-uid")
			if err := kube.Update(ctx, &created); err != nil {
				t.Fatal(err)
			}
		}
		if err := r.deleteBypassOrphanLedger(ctx, app); err != nil {
			t.Fatalf("deleteBypassOrphanLedger: %v", err)
		}
		if !sawPrecond || gotUID != created.UID || gotRV != created.ResourceVersion {
			t.Fatalf("delete preconditions = (saw=%t uid=%q rv=%q), want (%q %q)", sawPrecond, gotUID, gotRV, created.UID, created.ResourceVersion)
		}
	})
}

func TestProxyEndpointAdoptByIdUnsignedReplacementDetectsRestoredSignedCheckpoint(t *testing.T) {
	ctx := context.Background()
	w := newProxyFullWorld(t, proxyZoneBName, func(a *v1alpha1.AccessApplication, _ *v1alpha1.CloudflareAccount) {
		a.Status.ZoneID = proxyZoneA
		a.Status.ApplicationID = "old-app"
		a.Spec.Adoption = v1alpha1.AdoptionSpec{Mode: v1alpha1.AdoptionModeAdoptByID}
		a.Spec.ExternalRef = &v1alpha1.AccessApplicationExternalReference{ApplicationID: "target-app"}
	})
	// target-app is live in zone-b; old-app is gone in zone-a.
	w.putParent(proxyZoneB, "target-app")
	w.writeUnsignedCheckpoint(t, accessApplicationProxyCheckpoint{
		ApplicationID: "old-app",
		Type:          flarecloudflare.AccessApplicationTypeProxyEndpoint,
		Domain:        "proxy.zone-a.example",
	})

	// Simulate an admin restoring a signed checkpoint (even with the same ID) right after
	// locateProxyEndpointApplication saw old-app missing and before replacement writes.
	var restoredOnce atomic.Bool
	racedRemote := &faultInjectedAccessClient{
		AccessAPI: w.remote,
		getHook: func(scope flarecloudflare.AccessScope, id string) {
			if scope.ZoneID == proxyZoneB && id == "target-app" && restoredOnce.CompareAndSwap(false, true) {
				cp := proxyEndpointCheckpointFromInput("old-app", testProxyAccountID, flarecloudflare.AccessScope{ZoneID: proxyZoneA}, flarecloudflare.AccessApplicationInput{
					Type: flarecloudflare.AccessApplicationTypeProxyEndpoint, Name: "tenant/proxy", Domain: "proxy.zone-a.example",
				})
				data, _, err := w.reconciler.signedProxyEndpointCheckpointData(ctx, w.application, cp)
				if err != nil {
					t.Fatal(err)
				}
				w.writeCheckpointBytes(t, data)
			}
		},
	}

	input := flarecloudflare.AccessApplicationInput{
		Type: flarecloudflare.AccessApplicationTypeProxyEndpoint, Name: "tenant/proxy", Domain: "proxy.zone-a.example",
	}
	if _, err := w.reconciler.reconcileRemoteApplication(ctx, racedRemote, testProxyAccountID, flarecloudflare.AccessScope{ZoneID: proxyZoneB}, w.stored(t), input, "owner"); err == nil || !strings.Contains(err.Error(), "changed before replacement") {
		t.Fatalf("expected ownership conflict on concurrent signed checkpoint restore, got %v", err)
	}
	cp, err := w.reconciler.proxyEndpointCheckpoint(ctx, w.stored(t))
	if err != nil || cp == nil || !cp.authenticated || cp.ApplicationID != "old-app" || cp.ZoneID != proxyZoneA {
		t.Fatalf("restored signed checkpoint was overwritten: cp=%#v err=%v", cp, err)
	}
}

func TestProxyEndpointActiveRecoveryAfterStatusPatchFailureAndCleanupProof(t *testing.T) {
	ctx := context.Background()
	targetLost := rejectedCompilationLoss("target gateway lost", gatewayapi.AccessTargetLossGateway)

	t.Run("activeRecoveryAfterStatusPatchFailureKeepsCheckpointAndReplacesDeletedParent", func(t *testing.T) {
		w := newProxyFullWorld(t, proxyZoneBName, func(a *v1alpha1.AccessApplication, _ *v1alpha1.CloudflareAccount) {
			a.Status.ZoneID = ""
			a.Status.ApplicationID = "acct-app"
			a.Status.OwnershipVerified = true
		})
		w.putParent("", "acct-app")
		w.signCheckpoint(t, "acct-app", "")

		var failClearPatch atomic.Bool
		failClearPatch.Store(true)
		baseClient := w.kube
		wrappedClient := clientWithInterceptor{
			Client: baseClient,
			statusPatch: func(ctx context.Context, sw client.SubResourceWriter, obj client.Object, patch client.Patch, opts ...client.SubResourcePatchOption) error {
				if app, ok := obj.(*v1alpha1.AccessApplication); ok && app.Status.ApplicationID == "" && failClearPatch.Load() {
					return http.ErrHandlerTimeout
				}
				return sw.Patch(ctx, obj, patch, opts...)
			},
		}
		w.reconciler.Client = wrappedClient
		w.reconciler.APIReader = wrappedClient

		if _, err := w.reconciler.reconcileInvalidation(ctx, w.stored(t), targetLost); err == nil {
			t.Fatal("expected status patch failure, got nil")
		}
		if w.remote.in("").Has("acct-app") {
			t.Fatalf("expected acct-app deleted remotely before status clear attempt")
		}
		if w.stored(t).Status.ApplicationID != "acct-app" {
			t.Fatalf("expected status.applicationId retained after patchStatus failure, got %q", w.stored(t).Status.ApplicationID)
		}

		// Target returns before cleared status committed: reconcileActive must keep
		// the signed checkpoint Secret so zone-b convergence replaces the deleted
		// account-scoped parent cleanly instead of hitting 404-in-both-scopes conflict.
		failClearPatch.Store(false)
		if _, err := w.reconciler.reconcileActive(ctx, w.stored(t)); err != nil {
			t.Fatalf("first reconcileActive pass (clear latch): %v", err)
		}
		var cpSecret corev1.Secret
		if err := baseClient.Get(ctx, types.NamespacedName{Namespace: w.application.Namespace, Name: proxyEndpointCheckpointName(w.application.UID)}, &cpSecret); err != nil {
			t.Fatalf("checkpoint Secret was deleted while status.applicationId was still set: %v", err)
		}
		if w.stored(t).Annotations[accessApplicationCheckpointCleanupAnnotation] != "" {
			t.Fatalf("expected stale cleanup annotation cleared on active recovery")
		}
		if _, err := w.reconciler.reconcileActive(ctx, w.stored(t)); err != nil {
			t.Fatalf("second reconcileActive pass (replace in zone-b): %v", err)
		}
		stored := w.stored(t)
		if stored.Status.ApplicationID == "" || stored.Status.ApplicationID == "acct-app" || stored.Status.ZoneID != proxyZoneB {
			t.Fatalf("expected new parent created in zone-b, got status=%+v", stored.Status)
		}
		if !w.remote.in(proxyZoneB).Has(stored.Status.ApplicationID) {
			t.Fatalf("new parent %q not found in zone-b: %v", stored.Status.ApplicationID, w.remote.in(proxyZoneB).Calls())
		}
	})

	t.Run("rejectsForgedMarkerAndChangedCheckpointVersionAndPassesPreconditions", func(t *testing.T) {
		w := newProxyFullWorld(t, "", func(a *v1alpha1.AccessApplication, _ *v1alpha1.CloudflareAccount) {
			a.Status.ZoneID = ""
			a.Status.ApplicationID = ""
			a.Status.OwnershipVerified = false
			delete(a.Annotations, accessApplicationRevocationAnnotation)
		})
		w.signCheckpoint(t, "acct-app", "")
		var cpSecret corev1.Secret
		if err := w.kube.Get(ctx, types.NamespacedName{Namespace: w.application.Namespace, Name: proxyEndpointCheckpointName(w.application.UID)}, &cpSecret); err != nil {
			t.Fatal(err)
		}
		if cpSecret.UID == "" {
			cpSecret.UID = types.UID("cp-uid-1")
			if err := w.kube.Update(ctx, &cpSecret); err != nil {
				t.Fatal(err)
			}
		}

		// Forged marker must be rejected without deleting Secret.
		app := w.stored(t)
		app.Annotations[accessApplicationCheckpointCleanupAnnotation] = `{"uid":"` + string(cpSecret.UID) + `","resourceVersion":"` + cpSecret.ResourceVersion + `","signature":"deadbeef"}`
		if err := w.kube.Update(ctx, app); err != nil {
			t.Fatal(err)
		}
		if err := w.reconciler.completeProxyEndpointCheckpointCleanup(ctx, w.stored(t)); err == nil || !strings.Contains(err.Error(), "ownership conflict") {
			t.Fatalf("expected ownership conflict on forged cleanup marker, got %v", err)
		}
		if err := w.kube.Get(ctx, client.ObjectKeyFromObject(&cpSecret), &cpSecret); err != nil {
			t.Fatalf("forged cleanup marker deleted checkpoint Secret: %v", err)
		}

		// Valid controller marker bound to exact UID+RV must reject mutated Secret data.
		if err := w.reconciler.markProxyEndpointCheckpointCleanup(ctx, w.stored(t), &cpSecret); err != nil {
			t.Fatal(err)
		}
		origData := copySecretData(cpSecret.Data)
		cpSecret.Data["extra"] = []byte("tampered")
		if err := w.kube.Update(ctx, &cpSecret); err != nil {
			t.Fatal(err)
		}
		if err := w.reconciler.completeProxyEndpointCheckpointCleanup(ctx, w.stored(t)); err == nil || !strings.Contains(err.Error(), "changed after cleanup verification") {
			t.Fatalf("expected conflict after Secret data mutation, got %v", err)
		}
		if err := w.kube.Get(ctx, client.ObjectKeyFromObject(&cpSecret), &cpSecret); err != nil {
			t.Fatalf("mutated Secret was deleted: %v", err)
		}

		// Valid controller marker must reject recreated Secret with different UID even if data matches.
		if err := w.kube.Delete(ctx, &cpSecret); err != nil {
			t.Fatal(err)
		}
		recreated := &corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{Name: cpSecret.Name, Namespace: cpSecret.Namespace, UID: types.UID("cp-uid-recreated")},
			Type:       corev1.SecretTypeOpaque,
			Data:       copySecretData(origData),
		}
		if err := controllerutil.SetControllerReference(w.application, recreated, w.kube.Scheme()); err != nil {
			t.Fatal(err)
		}
		if err := w.kube.Create(ctx, recreated); err != nil {
			t.Fatal(err)
		}
		recreated.UID = types.UID("cp-uid-1")
		if err := w.kube.Update(ctx, recreated); err != nil {
			t.Fatal(err)
		}
		if err := w.reconciler.markProxyEndpointCheckpointCleanup(ctx, w.stored(t), recreated); err != nil {
			t.Fatal(err)
		}
		recreated.UID = types.UID("cp-uid-2")
		if err := w.kube.Update(ctx, recreated); err != nil {
			t.Fatal(err)
		}
		if err := w.reconciler.completeProxyEndpointCheckpointCleanup(ctx, w.stored(t)); err == nil || !strings.Contains(err.Error(), "changed after cleanup verification") {
			t.Fatalf("expected UID conflict after Secret replacement, got %v", err)
		}

		// Metadata-only RV bump (same UID, identical DataDigest, valid signature) must
		// revalidate and retry deletion with the fresh ResourceVersion precondition.
		if err := w.kube.Get(ctx, client.ObjectKeyFromObject(recreated), &cpSecret); err != nil {
			t.Fatal(err)
		}
		if err := w.reconciler.markProxyEndpointCheckpointCleanup(ctx, w.stored(t), &cpSecret); err != nil {
			t.Fatal(err)
		}
		beforeRV := cpSecret.ResourceVersion
		cpSecret.Labels = map[string]string{"reconcile.test/label-bump": "v2"}
		if err := w.kube.Update(ctx, &cpSecret); err != nil {
			t.Fatal(err)
		}
		var sawPrecond bool
		var gotUID types.UID
		var gotRV string
		baseClient := w.kube
		w.reconciler.Client = clientWithInterceptor{
			Client: baseClient,
			deleteObj: func(ctx context.Context, c client.Client, obj client.Object, opts ...client.DeleteOption) error {
				if obj.GetName() == cpSecret.Name {
					var delOpts client.DeleteOptions
					for _, opt := range opts {
						opt.ApplyToDelete(&delOpts)
					}
					if delOpts.Preconditions != nil {
						sawPrecond = true
						if delOpts.Preconditions.UID != nil {
							gotUID = *delOpts.Preconditions.UID
						}
						if delOpts.Preconditions.ResourceVersion != nil {
							gotRV = *delOpts.Preconditions.ResourceVersion
						}
					}
				}
				return c.Delete(ctx, obj, opts...)
			},
		}
		if err := w.reconciler.completeProxyEndpointCheckpointCleanup(ctx, w.stored(t)); err != nil {
			t.Fatalf("completeProxyEndpointCheckpointCleanup after metadata RV bump: %v", err)
		}
		if !sawPrecond || gotUID != cpSecret.UID || gotRV != cpSecret.ResourceVersion || gotRV == beforeRV {
			t.Fatalf("checkpoint delete preconditions = (saw=%t uid=%q rv=%q), want (%q %q, before=%q)", sawPrecond, gotUID, gotRV, cpSecret.UID, cpSecret.ResourceVersion, beforeRV)
		}
		if err := baseClient.Get(ctx, client.ObjectKeyFromObject(&cpSecret), &cpSecret); !apierrors.IsNotFound(err) {
			t.Fatalf("expected checkpoint Secret deleted, got err=%v", err)
		}
	})
}

func newBypassZoneRecoveryWorld(t *testing.T, childID string) (*proxyFullWorld, string) {
	t.Helper()
	ctx := context.Background()
	childName := bypassChildApplicationName("tenant/proxy", "proxy.zone-a.example", "/healthz")
	protectedSec := gatewayv1.SectionName("protected")
	w := newProxyFullWorld(t, proxyZoneBName, func(a *v1alpha1.AccessApplication, acc *v1alpha1.CloudflareAccount) {
		a.Spec.TargetRefs = []gatewayv1.LocalPolicyTargetReferenceWithSectionName{{
			Group: "gateway.networking.k8s.io", Kind: "HTTPRoute", Name: "r", SectionName: &protectedSec,
		}}
		a.Spec.Bypass = v1alpha1.AccessBypassSpec{
			Children: []v1alpha1.AccessBypassChildSpec{{
				Hostname:       "proxy.zone-a.example",
				Path:           "/healthz",
				DeletionPolicy: v1alpha1.DeletionPolicyOrphan,
			}},
		}
		a.Status.ZoneID = proxyZoneA
		a.Status.ApplicationID = "parent-b"
		a.Status.OwnershipVerified = true
		a.Status.BypassApplications = []v1alpha1.AccessBypassApplicationStatus{{
			Hostname:       "proxy.zone-a.example",
			Path:           "/healthz",
			ApplicationID:  childID,
			Name:           childName,
			Origin:         v1alpha1.AccessBypassApplicationOriginCreated,
			DeletionPolicy: v1alpha1.DeletionPolicyOrphan,
		}}
		acc.Spec.Grants[0].UnprotectedHostnames = []string{"*"}
	})
	var route gatewayv1.HTTPRoute
	if err := w.kube.Get(ctx, types.NamespacedName{Namespace: "tenant", Name: "r"}, &route); err != nil {
		t.Fatal(err)
	}
	publicSec := gatewayv1.SectionName("public")
	prefixMatch := gatewayv1.PathMatchPathPrefix
	slash := "/"
	healthz := "/healthz"
	baseBackend := route.Spec.Rules[0].BackendRefs
	route.Spec.Rules = []gatewayv1.HTTPRouteRule{
		{
			Name:        &protectedSec,
			Matches:     []gatewayv1.HTTPRouteMatch{{Path: &gatewayv1.HTTPPathMatch{Type: &prefixMatch, Value: &slash}}},
			BackendRefs: baseBackend,
		},
		{
			Name:        &publicSec,
			Matches:     []gatewayv1.HTTPRouteMatch{{Path: &gatewayv1.HTTPPathMatch{Type: &prefixMatch, Value: &healthz}}},
			BackendRefs: baseBackend,
		},
	}
	if err := w.kube.Update(ctx, &route); err != nil {
		t.Fatal(err)
	}
	w.putParent(proxyZoneB, "parent-b")
	w.signCheckpoint(t, "parent-b", proxyZoneB)
	w.putOwnedBypassChild(t, proxyZoneB, childID)
	w.remote.in(proxyZoneB).PutTag("user-tag")
	w.remote.PutTag("user-tag")
	obs, err := w.remote.in(proxyZoneB).GetAccessApplication(ctx, flarecloudflare.AccessScope{ZoneID: proxyZoneB}, childID)
	if err != nil {
		t.Fatal(err)
	}
	obs.Tags = append(obs.Tags, "user-tag")
	w.remote.in(proxyZoneB).Put(obs)
	return w, childName
}

func TestAccessApplicationActiveRecoveryReconcilesCompletedBypassOrphansOnly(t *testing.T) {
	ctx := context.Background()
	targetLost := rejectedCompilationLoss("target gateway lost", gatewayapi.AccessTargetLossGateway)

	t.Run("completedOrphanTrimmedBeforeActiveOwnershipCheck", func(t *testing.T) {
		w, _ := newBypassZoneRecoveryWorld(t, "child-orphan-b")

		// Strip child-orphan-b tags in zone-b, then fail parent deletion.
		w.remote.in(proxyZoneB).Fail("Delete:parent-b", http.ErrHandlerTimeout)
		_, err := w.reconciler.reconcileInvalidation(ctx, w.stored(t), targetLost)
		if err == nil || !strings.Contains(err.Error(), http.ErrHandlerTimeout.Error()) {
			t.Fatalf("expected parent deletion failure after orphan strip, got %v", err)
		}
		w.remote.in(proxyZoneB).ClearFailure("Delete:parent-b")

		// Child exists remotely with Flareway markers stripped (retaining user-tag), while Status.BypassApplications still names it.
		orphanedRemote, err := w.remote.GetAccessApplication(ctx, flarecloudflare.AccessScope{ZoneID: proxyZoneB}, "child-orphan-b")
		if err != nil {
			t.Fatalf("expected orphaned child retained remotely: %v", err)
		}
		if hasAccessTag(orphanedRemote.Tags, accessManagedTag) || !hasAccessTag(orphanedRemote.Tags, "user-tag") {
			t.Fatalf("expected only user-tag kept on orphaned child, got tags=%v", orphanedRemote.Tags)
		}

		// Target recovers: Pass 1 clears revocation latch, Pass 2 reconciles bypass children without ownership conflict.
		if _, err := w.reconciler.reconcileActive(ctx, w.stored(t)); err != nil {
			t.Fatalf("reconcileActive pass 1: %v", err)
		}
		if _, err := w.reconciler.reconcileActive(ctx, w.stored(t)); err != nil {
			t.Fatalf("reconcileActive pass 2: %v", err)
		}
		stored := w.stored(t)
		if len(stored.Status.BypassApplications) != 1 || stored.Status.BypassApplications[0].ApplicationID == "" || stored.Status.BypassApplications[0].ApplicationID == "child-orphan-b" {
			t.Fatalf("expected orphaned child status replaced by fresh active child, got %+v", stored.Status.BypassApplications)
		}
		var ledger corev1.Secret
		if err := w.kube.Get(ctx, types.NamespacedName{Namespace: dataplane.DefaultOperatorNamespace, Name: bypassOrphanLedgerSecretName(w.application.UID)}, &ledger); !apierrors.IsNotFound(err) {
			t.Fatalf("expected bypass orphan ledger deleted after active recovery, got err=%v", err)
		}
	})

	t.Run("pendingOrphanIntentPreservesChildBindingOnActiveRecovery", func(t *testing.T) {
		w, _ := newBypassZoneRecoveryWorld(t, "child-pending-b")

		// Fail Get before UpdateAccessApplication strips markers -> pending intent only.
		w.remote.in(proxyZoneB).Fail("Get:child-pending-b", http.ErrHandlerTimeout)
		_, err := w.reconciler.reconcileInvalidation(ctx, w.stored(t), targetLost)
		if err == nil || !strings.Contains(err.Error(), http.ErrHandlerTimeout.Error()) {
			t.Fatalf("expected Get:child-pending-b failure, got %v", err)
		}
		w.remote.in(proxyZoneB).ClearFailure("Get:child-pending-b")

		// Active recovery must keep child-pending-b bound in Status.BypassApplications and reuse it.
		if _, err := w.reconciler.reconcileActive(ctx, w.stored(t)); err != nil {
			t.Fatalf("reconcileActive pass 1: %v", err)
		}
		if len(w.stored(t).Status.BypassApplications) != 1 || w.stored(t).Status.BypassApplications[0].ApplicationID != "child-pending-b" {
			t.Fatalf("expected pending orphan intent to preserve child binding, got %+v", w.stored(t).Status.BypassApplications)
		}
		if _, err := w.reconciler.reconcileActive(ctx, w.stored(t)); err != nil {
			t.Fatalf("reconcileActive pass 2: %v", err)
		}
		stored := w.stored(t)
		if len(stored.Status.BypassApplications) != 1 || stored.Status.BypassApplications[0].ApplicationID != "child-pending-b" {
			t.Fatalf("expected existing bypass child reused after pending intent, got %+v", stored.Status.BypassApplications)
		}
		var ledger corev1.Secret
		if err := w.kube.Get(ctx, types.NamespacedName{Namespace: dataplane.DefaultOperatorNamespace, Name: bypassOrphanLedgerSecretName(w.application.UID)}, &ledger); !apierrors.IsNotFound(err) {
			t.Fatalf("expected bypass orphan ledger deleted after active recovery, got err=%v", err)
		}
	})

	t.Run("detachedPendingIntentWithoutCompletionWriteRecoversOnActiveReconcile", func(t *testing.T) {
		w, _ := newBypassZoneRecoveryWorld(t, "child-detached-no-ack")

		var failCompletionPatch atomic.Bool
		failCompletionPatch.Store(true)
		baseClient := w.kube
		wrappedClient := clientWithInterceptor{
			Client: baseClient,
			patchObj: func(ctx context.Context, c client.Client, obj client.Object, patch client.Patch, opts ...client.PatchOption) error {
				if obj.GetName() == bypassOrphanLedgerSecretName(w.application.UID) && failCompletionPatch.Load() {
					return http.ErrHandlerTimeout
				}
				return c.Patch(ctx, obj, patch, opts...)
			},
		}
		w.reconciler.Client = wrappedClient
		w.reconciler.APIReader = wrappedClient

		_, err := w.reconciler.reconcileInvalidation(ctx, w.stored(t), targetLost)
		if err == nil || !strings.Contains(err.Error(), http.ErrHandlerTimeout.Error()) {
			t.Fatalf("expected completion ledger patch failure, got %v", err)
		}
		failCompletionPatch.Store(false)

		// Verify child markers were stripped remotely while ledger still only has pending IDs.
		detachedRemote, err := w.remote.GetAccessApplication(ctx, flarecloudflare.AccessScope{ZoneID: proxyZoneB}, "child-detached-no-ack")
		if err != nil {
			t.Fatalf("expected detached child retained remotely: %v", err)
		}
		if hasAccessTag(detachedRemote.Tags, accessManagedTag) || !hasAccessTag(detachedRemote.Tags, "user-tag") {
			t.Fatalf("expected only user-tag kept on detached child, got tags=%v", detachedRemote.Tags)
		}
		var ledger corev1.Secret
		if err := baseClient.Get(ctx, types.NamespacedName{Namespace: dataplane.DefaultOperatorNamespace, Name: bypassOrphanLedgerSecretName(w.application.UID)}, &ledger); err != nil {
			t.Fatalf("expected pending orphan ledger Secret present: %v", err)
		}
		rec, err := parseBypassOrphanRecord(ledger.Data[accessApplicationBypassOrphansKey])
		if err != nil || len(rec.CompletedIDs) != 0 || len(rec.IDs) != 1 || rec.IDs[0] != "child-detached-no-ack" {
			t.Fatalf("expected pending-only orphan record without CompletedIDs, got rec=%#v err=%v", rec, err)
		}

		// Active recovery rechecks the pending child remotely, promotes completion, trims status, and converges cleanly.
		if _, err := w.reconciler.reconcileActive(ctx, w.stored(t)); err != nil {
			t.Fatalf("reconcileActive pass 1: %v", err)
		}
		if _, err := w.reconciler.reconcileActive(ctx, w.stored(t)); err != nil {
			t.Fatalf("reconcileActive pass 2: %v", err)
		}
		stored := w.stored(t)
		if len(stored.Status.BypassApplications) != 1 || stored.Status.BypassApplications[0].ApplicationID == "" || stored.Status.BypassApplications[0].ApplicationID == "child-detached-no-ack" {
			t.Fatalf("expected detached child status replaced by fresh active child, got %+v", stored.Status.BypassApplications)
		}
		if err := baseClient.Get(ctx, types.NamespacedName{Namespace: dataplane.DefaultOperatorNamespace, Name: bypassOrphanLedgerSecretName(w.application.UID)}, &ledger); !apierrors.IsNotFound(err) {
			t.Fatalf("expected bypass orphan ledger deleted after active recovery, got err=%v", err)
		}
	})

	t.Run("pendingOrphanPreservesBindingWhenSigningKeyUnavailableOrMarkersAmbiguous", func(t *testing.T) {
		w, childName := newBypassZoneRecoveryWorld(t, "child-signed-pending")
		signingKey, signedOwnerTag, err := w.reconciler.accessSigningIdentity(ctx, w.application)
		if err != nil {
			t.Fatal(err)
		}
		if len(signingKey) == 0 || signedOwnerTag == "" {
			t.Fatal("expected signing key and signed owner tag available")
		}
		signedBypassTag := accessBypassMarkers(signingKey, signedOwnerTag, childName)[0]
		obs, err := w.remote.in(proxyZoneB).GetAccessApplication(ctx, flarecloudflare.AccessScope{ZoneID: proxyZoneB}, "child-signed-pending")
		if err != nil {
			t.Fatal(err)
		}
		obs.Tags = []string{accessManagedTag, signedOwnerTag, signedBypassTag, "user-tag"}
		w.remote.in(proxyZoneB).PutTag(signedOwnerTag)
		w.remote.in(proxyZoneB).PutTag(signedBypassTag)
		w.remote.in(proxyZoneB).Put(obs)
		if err := w.reconciler.setBypassOrphanLedger(ctx, w.stored(t), map[string]struct{}{"child-signed-pending": {}}); err != nil {
			t.Fatal(err)
		}

		// Clear revocation latch so reconcileActive evaluates recovery directly.
		app := w.stored(t)
		delete(app.Annotations, accessApplicationRevocationAnnotation)
		if err := w.kube.Update(ctx, app); err != nil {
			t.Fatal(err)
		}

		// Ownership key outage during active recovery must fail closed and keep binding intact.
		w.keyUnavailable.Store(true)
		if _, err := w.reconciler.reconcileActive(ctx, w.stored(t)); err == nil || !strings.Contains(err.Error(), "ownership key unavailable") {
			t.Fatalf("expected ownership key outage failure, got %v", err)
		}
		if len(w.stored(t).Status.BypassApplications) != 1 || w.stored(t).Status.BypassApplications[0].ApplicationID != "child-signed-pending" {
			t.Fatalf("expected pending child binding preserved on key outage, got %+v", w.stored(t).Status.BypassApplications)
		}
		var ledger corev1.Secret
		if err := w.kube.Get(ctx, types.NamespacedName{Namespace: dataplane.DefaultOperatorNamespace, Name: bypassOrphanLedgerSecretName(w.application.UID)}, &ledger); err != nil {
			t.Fatalf("expected ledger preserved on key outage: %v", err)
		}
		rec, err := parseBypassOrphanRecord(ledger.Data[accessApplicationBypassOrphansKey])
		if err != nil || len(rec.CompletedIDs) != 0 {
			t.Fatalf("expected no completed IDs recorded during key outage, got rec=%#v err=%v", rec, err)
		}
		w.keyUnavailable.Store(false)

		// Ambiguous remaining markers (not cleanly detached) must NOT be treated as detached.
		obs.Tags = []string{accessManagedTag, "flareway-owner-other", "user-tag"}
		w.remote.in(proxyZoneB).PutTag("flareway-owner-other")
		w.remote.in(proxyZoneB).Put(obs)
		if err := w.reconciler.reconcileBypassOrphansOnActiveRecovery(ctx, w.remote, flarecloudflare.AccessScope{ZoneID: proxyZoneB}, w.account, w.stored(t)); err != nil {
			t.Fatalf("reconcileBypassOrphansOnActiveRecovery unexpected err: %v", err)
		}
		if len(w.stored(t).Status.BypassApplications) != 1 || w.stored(t).Status.BypassApplications[0].ApplicationID != "child-signed-pending" {
			t.Fatalf("expected ambiguous child binding preserved, got %+v", w.stored(t).Status.BypassApplications)
		}
		if err := w.kube.Get(ctx, types.NamespacedName{Namespace: dataplane.DefaultOperatorNamespace, Name: bypassOrphanLedgerSecretName(w.application.UID)}, &ledger); err != nil {
			t.Fatal(err)
		}
		rec, err = parseBypassOrphanRecord(ledger.Data[accessApplicationBypassOrphansKey])
		if err != nil || len(rec.CompletedIDs) != 0 {
			t.Fatalf("expected ambiguous child not marked completed, got rec=%#v err=%v", rec, err)
		}
	})

	t.Run("grantExemptDeleteReconcilesPendingDetachedChildBeforeFinalizerRetry", func(t *testing.T) {
		childName := bypassChildApplicationName("tenant/proxy", "proxy.zone-a.example", "/healthz")
		w := newProxyFullWorld(t, proxyZoneBName, func(a *v1alpha1.AccessApplication, acc *v1alpha1.CloudflareAccount) {
			a.Status.ZoneID = proxyZoneA
			a.Status.ApplicationID = "parent-b"
			a.Status.OwnershipVerified = true
			a.Status.BypassApplications = []v1alpha1.AccessBypassApplicationStatus{{
				Hostname:       "proxy.zone-a.example",
				Path:           "/healthz",
				ApplicationID:  "child-orphan-a",
				Name:           childName,
				Origin:         v1alpha1.AccessBypassApplicationOriginCreated,
				DeletionPolicy: v1alpha1.DeletionPolicyOrphan,
			}}
			acc.Spec.Grants = nil
		})
		if err := w.kube.Delete(ctx, w.stored(t)); err != nil {
			t.Fatal(err)
		}
		w.putParent(proxyZoneB, "parent-b")
		w.signCheckpoint(t, "parent-b", proxyZoneB)
		w.putOwnedBypassChild(t, proxyZoneA, "child-orphan-a")
		w.remote.in(proxyZoneA).PutTag("user-tag")
		w.remote.PutTag("user-tag")
		obs, err := w.remote.in(proxyZoneA).GetAccessApplication(ctx, flarecloudflare.AccessScope{ZoneID: proxyZoneA}, "child-orphan-a")
		if err != nil {
			t.Fatal(err)
		}
		obs.Tags = append(obs.Tags, "user-tag")
		w.remote.in(proxyZoneA).Put(obs)

		var failCompletionPatch, failFinalizerPatch atomic.Bool
		failCompletionPatch.Store(true)
		baseClient := w.kube
		wrappedClient := clientWithInterceptor{
			Client: baseClient,
			patchObj: func(ctx context.Context, c client.Client, obj client.Object, patch client.Patch, opts ...client.PatchOption) error {
				if obj.GetName() == bypassOrphanLedgerSecretName(w.application.UID) && failCompletionPatch.Load() {
					return http.ErrHandlerTimeout
				}
				if app, ok := obj.(*v1alpha1.AccessApplication); ok && app.Name == w.application.Name && failFinalizerPatch.Load() && !controllerutil.ContainsFinalizer(app, v1alpha1.AccessApplicationFinalizer) {
					return http.ErrHandlerTimeout
				}
				return c.Patch(ctx, obj, patch, opts...)
			},
		}
		w.reconciler.Client = wrappedClient
		w.reconciler.APIReader = wrappedClient

		// Pass 1: strips child-orphan-a in proxyZoneA, then fails completion ledger write.
		_, err = w.reconciler.reconcileDelete(ctx, w.stored(t))
		if err == nil || !strings.Contains(err.Error(), http.ErrHandlerTimeout.Error()) {
			t.Fatalf("expected completion ledger failure, got %v", err)
		}
		failCompletionPatch.Store(false)
		failFinalizerPatch.Store(true)

		// Pass 2: reconciles pending child-orphan-a as detached, trims status before deleting journal,
		// then fails on finalizer removal.
		_, err = w.reconciler.reconcileDelete(ctx, w.stored(t))
		if err == nil || !strings.Contains(err.Error(), http.ErrHandlerTimeout.Error()) {
			t.Fatalf("expected finalizer patch failure, got %v", err)
		}
		if len(w.stored(t).Status.BypassApplications) != 0 {
			t.Fatalf("expected completed orphan status cleared before journal deletion, got %+v", w.stored(t).Status.BypassApplications)
		}
		var ledger corev1.Secret
		if err := baseClient.Get(ctx, types.NamespacedName{Namespace: dataplane.DefaultOperatorNamespace, Name: bypassOrphanLedgerSecretName(w.application.UID)}, &ledger); !apierrors.IsNotFound(err) {
			t.Fatalf("expected ledger deleted after status cleared, got err=%v", err)
		}

		// Pass 3: retries finalization cleanly without rejecting markerless child-orphan-a.
		failFinalizerPatch.Store(false)
		if _, err := w.reconciler.reconcileDelete(ctx, w.stored(t)); err != nil {
			t.Fatalf("final reconcileDelete retry failed: %v", err)
		}
		var finalApp v1alpha1.AccessApplication
		if err := baseClient.Get(ctx, client.ObjectKeyFromObject(w.application), &finalApp); !apierrors.IsNotFound(err) {
			t.Fatalf("expected AccessApplication deleted after finalizer removal, got err=%v finalizers=%v", err, finalApp.Finalizers)
		}
	})
}
