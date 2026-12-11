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
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	fake "sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
	"sigs.k8s.io/controller-runtime/pkg/event"
	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"

	v1alpha1 "github.com/isac322/flareway/api/v1alpha1"
	flarecloudflare "github.com/isac322/flareway/internal/cloudflare"
	"github.com/isac322/flareway/internal/dataplane"
	"github.com/isac322/flareway/internal/freshness"
	"github.com/isac322/flareway/internal/gatewayapi"
	"github.com/isac322/flareway/internal/ir"
)

func wave4TestScheme(t *testing.T) *runtime.Scheme {
	t.Helper()
	scheme := runtime.NewScheme()
	for _, add := range []func(*runtime.Scheme) error{
		clientgoscheme.AddToScheme,
		gatewayv1.Install,
		v1alpha1.AddToScheme,
	} {
		if err := add(scheme); err != nil {
			t.Fatalf("build scheme: %v", err)
		}
	}
	return scheme
}

func TestWave4MapNamespaceToGatewaysEnqueuesAllManagedFromModes(t *testing.T) {
	t.Parallel()
	scheme := wave4TestScheme(t)
	sameFrom := gatewayv1.NamespacesFromSame
	allFrom := gatewayv1.NamespacesFromAll
	gwSame := &gatewayv1.Gateway{
		ObjectMeta: metav1.ObjectMeta{Namespace: "ns-a", Name: "gw-same"},
		Spec: gatewayv1.GatewaySpec{
			GatewayClassName: "flareway",
			Listeners: []gatewayv1.Listener{{
				Name:          "http",
				Port:          80,
				Protocol:      gatewayv1.HTTPProtocolType,
				AllowedRoutes: &gatewayv1.AllowedRoutes{Namespaces: &gatewayv1.RouteNamespaces{From: &sameFrom}},
			}},
		},
	}
	gwAll := &gatewayv1.Gateway{
		ObjectMeta: metav1.ObjectMeta{Namespace: "ns-b", Name: "gw-all"},
		Spec: gatewayv1.GatewaySpec{
			GatewayClassName: "flareway",
			Listeners: []gatewayv1.Listener{{
				Name:          "http",
				Port:          80,
				Protocol:      gatewayv1.HTTPProtocolType,
				AllowedRoutes: &gatewayv1.AllowedRoutes{Namespaces: &gatewayv1.RouteNamespaces{From: &allFrom}},
			}},
		},
	}
	gwForeign := &gatewayv1.Gateway{
		ObjectMeta: metav1.ObjectMeta{Namespace: "ns-c", Name: "gw-foreign"},
		Spec: gatewayv1.GatewaySpec{
			GatewayClassName: "other-class",
			Listeners:        []gatewayv1.Listener{{Name: "http", Port: 80, Protocol: gatewayv1.HTTPProtocolType}},
		},
	}
	kube := fake.NewClientBuilder().WithScheme(scheme).WithObjects(
		&gatewayv1.GatewayClass{ObjectMeta: metav1.ObjectMeta{Name: "flareway"}, Spec: gatewayv1.GatewayClassSpec{ControllerName: gatewayapi.ControllerName}},
		&gatewayv1.GatewayClass{ObjectMeta: metav1.ObjectMeta{Name: "other-class"}, Spec: gatewayv1.GatewayClassSpec{ControllerName: "example.invalid/other"}},
		gwSame, gwAll, gwForeign,
	).Build()
	r := &GatewayReconciler{Client: kube, Scheme: scheme}

	oldNS := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "ns-a", Labels: map[string]string{"env": "prod"}}}
	newSameLabelsNS := oldNS.DeepCopy()
	newSameLabelsNS.ResourceVersion = "2"
	if namespaceLabelsChangedPredicate.Update(event.UpdateEvent{ObjectOld: oldNS, ObjectNew: newSameLabelsNS}) {
		t.Fatal("namespaceLabelsChangedPredicate passed update with identical labels")
	}
	newChangedLabelsNS := oldNS.DeepCopy()
	newChangedLabelsNS.Labels["allow-unprotected"] = "true"
	if !namespaceLabelsChangedPredicate.Update(event.UpdateEvent{ObjectOld: oldNS, ObjectNew: newChangedLabelsNS}) {
		t.Fatal("namespaceLabelsChangedPredicate dropped update with changed labels")
	}

	reqs := r.mapNamespaceToGateways(context.Background(), newChangedLabelsNS)
	wantSame := ctrl.Request{NamespacedName: client.ObjectKeyFromObject(gwSame)}
	wantAll := ctrl.Request{NamespacedName: client.ObjectKeyFromObject(gwAll)}
	wantForeign := ctrl.Request{NamespacedName: client.ObjectKeyFromObject(gwForeign)}
	has := make(map[ctrl.Request]bool, len(reqs))
	for _, req := range reqs {
		has[req] = true
	}
	if !has[wantSame] || !has[wantAll] || has[wantForeign] {
		t.Fatalf("mapNamespaceToGateways() = %v, want {gw-same, gw-all} without gw-foreign", reqs)
	}
}

type fakeAccountDeleteAPI struct {
	verifyCalls int
	verifyErr   error
	zonesErr    error
	org         flarecloudflare.Organization
}

func (f *fakeAccountDeleteAPI) AccountClient(_, _ string) flarecloudflare.AccountAPI { return f }

func (f *fakeAccountDeleteAPI) VerifyToken(context.Context) (flarecloudflare.TokenVerification, error) {
	f.verifyCalls++
	if f.verifyErr != nil {
		return flarecloudflare.TokenVerification{}, f.verifyErr
	}
	return flarecloudflare.TokenVerification{ID: "tok", Status: "active"}, nil
}

func (f *fakeAccountDeleteAPI) ListZones(context.Context) ([]flarecloudflare.Zone, error) {
	if f.zonesErr != nil {
		return nil, f.zonesErr
	}
	return []flarecloudflare.Zone{{ID: "z1", Name: "example.com", AccountID: "0123456789abcdef0123456789abcdef"}}, nil
}

func (f *fakeAccountDeleteAPI) GetOrganization(context.Context) (flarecloudflare.Organization, error) {
	return f.org, nil
}

func TestWave4CloudflareAccountDeleteRecoversFromAcceptedFalseAndCredentialsInvalidWithBackoff(t *testing.T) {
	t.Parallel()
	scheme := wave4TestScheme(t)
	ctx := context.Background()
	now := time.Date(2026, 12, 10, 10, 0, 0, 0, time.UTC)
	delTime := metav1.NewTime(now)

	// Case 1: Accepted=False (CloudflareAPIError) recovers during delete, while repeated failure respects 30s backoff.
	account := &v1alpha1.CloudflareAccount{
		ObjectMeta: metav1.ObjectMeta{
			Name: "acct", UID: "acct-uid-1", Generation: 1,
			DeletionTimestamp: &delTime,
			Finalizers:        []string{v1alpha1.CloudflareAccountFinalizer},
		},
		Spec: v1alpha1.CloudflareAccountSpec{
			AccountID:   "0123456789abcdef0123456789abcdef",
			Credentials: v1alpha1.CloudflareAccountCredentials{APITokenSecretRef: v1alpha1.NamespacedSecretKeyReference{Namespace: "ns", Name: "cf-tok", Key: "token"}},
		},
		Status: v1alpha1.CloudflareAccountStatus{
			Verified: v1alpha1.CloudflareAccountVerifiedStatus{SecretResourceVersion: "10"},
			Conditions: []metav1.Condition{
				{Type: v1alpha1.CloudflareAccountConditionAccepted, Status: metav1.ConditionFalse, Reason: "CloudflareAPIError", ObservedGeneration: 1},
				{Type: v1alpha1.CloudflareAccountConditionCredentialsValid, Status: metav1.ConditionTrue, Reason: "Verified", ObservedGeneration: 1},
			},
		},
	}
	secret := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Namespace: "ns", Name: "cf-tok", ResourceVersion: "10"},
		Data:       map[string][]byte{"token": []byte("tok")},
	}
	dependent := &v1alpha1.VirtualNetwork{
		ObjectMeta: metav1.ObjectMeta{Namespace: "ns", Name: "vnet"},
		Spec:       v1alpha1.VirtualNetworkSpec{AccountRef: corev1.LocalObjectReference{Name: "acct"}, Name: "vnet"},
	}
	kube := fake.NewClientBuilder().WithScheme(scheme).
		WithStatusSubresource(account).
		WithObjects(account, secret, dependent).
		Build()

	api := &fakeAccountDeleteAPI{
		verifyErr: &cloudflaresdk.Error{StatusCode: http.StatusServiceUnavailable},
		org:      flarecloudflare.Organization{Name: "Org", AuthDomain: "team.cloudflareaccess.com"},
	}
	r := &CloudflareAccountReconciler{
		Client: kube, Scheme: scheme, Cloudflare: api,
		Now: func() time.Time { return now },
	}

	if _, err := r.reconcileDelete(ctx, account); err == nil {
		t.Fatal("expected CloudflareAPIError on initial delete re-verification")
	}
	if api.verifyCalls != 1 {
		t.Fatalf("verifyCalls = %d, want 1", api.verifyCalls)
	}

	// Reconcile again 5s later (same secretRV, < 30s): must skip re-verification to avoid hammering Cloudflare.
	now = now.Add(5 * time.Second)
	_ = kube.Get(ctx, types.NamespacedName{Name: "acct"}, account)
	if _, err := r.reconcileDelete(ctx, account); err != nil {
		t.Fatalf("reconcileDelete during backoff: %v", err)
	}
	if api.verifyCalls != 1 {
		t.Fatalf("verifyCalls during 30s backoff = %d, want 1", api.verifyCalls)
	}

	// After 30s with Cloudflare recovered, re-verification succeeds and unblocks Accepted=True.
	now = now.Add(30 * time.Second)
	api.verifyErr = nil
	if _, err := r.reconcileDelete(ctx, account); err != nil {
		t.Fatalf("reconcileDelete recovery: %v", err)
	}
	if api.verifyCalls != 2 {
		t.Fatalf("verifyCalls after backoff recovery = %d, want 2", api.verifyCalls)
	}
	var updated v1alpha1.CloudflareAccount
	_ = kube.Get(ctx, types.NamespacedName{Name: "acct"}, &updated)
	if !cloudflareAccountReady(&updated) {
		t.Fatalf("expected recovered deleting CloudflareAccount to be Ready, got %+v", updated.Status.Conditions)
	}

	// Case 2: CredentialsInvalid with empty Verified.SecretResourceVersion immediately re-verifies when Secret updates.
	account2 := &v1alpha1.CloudflareAccount{
		ObjectMeta: metav1.ObjectMeta{
			Name: "acct2", UID: "acct-uid-2", Generation: 1,
			DeletionTimestamp: &delTime,
			Finalizers:        []string{v1alpha1.CloudflareAccountFinalizer},
		},
		Spec: v1alpha1.CloudflareAccountSpec{
			AccountID:   "0123456789abcdef0123456789abcdef",
			Credentials: v1alpha1.CloudflareAccountCredentials{APITokenSecretRef: v1alpha1.NamespacedSecretKeyReference{Namespace: "ns", Name: "cf-tok-2", Key: "token"}},
		},
		Status: v1alpha1.CloudflareAccountStatus{
			Conditions: []metav1.Condition{
				{Type: v1alpha1.CloudflareAccountConditionAccepted, Status: metav1.ConditionFalse, Reason: "CredentialsInvalid", ObservedGeneration: 1},
				{Type: v1alpha1.CloudflareAccountConditionCredentialsValid, Status: metav1.ConditionFalse, Reason: "CredentialsInvalid", ObservedGeneration: 1},
			},
		},
	}
	secret2 := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Namespace: "ns", Name: "cf-tok-2", ResourceVersion: "1"},
		Data:       map[string][]byte{"token": []byte("bad")},
	}
	dependent2 := &v1alpha1.VirtualNetwork{
		ObjectMeta: metav1.ObjectMeta{Namespace: "ns", Name: "vnet2"},
		Spec:       v1alpha1.VirtualNetworkSpec{AccountRef: corev1.LocalObjectReference{Name: "acct2"}, Name: "vnet2"},
	}
	kube2 := fake.NewClientBuilder().WithScheme(scheme).WithStatusSubresource(account2).WithObjects(account2, secret2, dependent2).Build()
	api2 := &fakeAccountDeleteAPI{
		verifyErr: &cloudflaresdk.Error{StatusCode: http.StatusUnauthorized},
		org:       flarecloudflare.Organization{Name: "Org", AuthDomain: "team.cloudflareaccess.com"},
	}
	r2 := &CloudflareAccountReconciler{Client: kube2, Scheme: scheme, Cloudflare: api2, Now: func() time.Time { return now }}
	if _, err := r2.reconcileDelete(ctx, account2); err != nil {
		t.Fatalf("first reconcileDelete on CredentialsInvalid: %v", err)
	}
	if api2.verifyCalls != 1 {
		t.Fatalf("verifyCalls = %d, want 1", api2.verifyCalls)
	}
	// Rotate secret within 1s (well inside 30s backoff): Secret ResourceVersion change must re-verify immediately.
	_ = kube2.Get(ctx, types.NamespacedName{Name: "acct2"}, account2)
	_ = kube2.Get(ctx, types.NamespacedName{Namespace: "ns", Name: "cf-tok-2"}, secret2)
	secret2.Data["token"] = []byte("good")
	_ = kube2.Update(ctx, secret2)
	api2.verifyErr = nil
	if _, err := r2.reconcileDelete(ctx, account2); err != nil {
		t.Fatalf("reconcileDelete after Secret rotation: %v", err)
	}
	if api2.verifyCalls != 2 {
		t.Fatalf("verifyCalls after Secret rotation with empty Verified.SecretResourceVersion = %d, want 2", api2.verifyCalls)
	}
	_ = kube2.Get(ctx, types.NamespacedName{Name: "acct2"}, account2)
	if !cloudflareAccountReady(account2) {
		t.Fatalf("expected CredentialsInvalid deleting account to recover after Secret update, got %+v", account2.Status.Conditions)
	}
}

func TestWave4ForeignGatewayPodsIgnoredByDataplaneProbingAndWatch(t *testing.T) {
	t.Parallel()
	scheme := wave4TestScheme(t)
	ctx := context.Background()
	key := types.NamespacedName{Namespace: "apps", Name: "edge"}

	ownedPod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: key.Namespace, Name: "flareway-dp-0", UID: "owned-uid",
			Labels: map[string]string{
				"app.kubernetes.io/name":         "flareway-gateway",
				dataplane.StandardGatewayLabelKey: key.Name,
				dataplane.GatewayLabelKey:         dataplane.GatewayLabelValueForKey(key.Namespace, key.Name),
			},
		},
		Status: corev1.PodStatus{Phase: corev1.PodRunning, PodIP: "10.0.0.10"},
	}
	foreignPod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: key.Namespace, Name: "foreign-envoy-0", UID: "foreign-uid",
			Labels: map[string]string{dataplane.StandardGatewayLabelKey: key.Name},
		},
		Status: corev1.PodStatus{Phase: corev1.PodRunning, PodIP: "10.0.0.99"},
	}
	wrongGatewayLabelPod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: key.Namespace, Name: "other-ns-dp-0", UID: "other-gw-uid",
			Labels: map[string]string{
				"app.kubernetes.io/name":         "flareway-gateway",
				dataplane.StandardGatewayLabelKey: key.Name,
				dataplane.GatewayLabelKey:         "other-label",
			},
		},
		Status: corev1.PodStatus{Phase: corev1.PodRunning, PodIP: "10.0.0.77"},
	}

	gwObj := &gatewayv1.Gateway{
		ObjectMeta: metav1.ObjectMeta{Namespace: key.Namespace, Name: key.Name, UID: "gw-uid"},
		Spec: gatewayv1.GatewaySpec{
			GatewayClassName: "flareway",
			Infrastructure: &gatewayv1.GatewayInfrastructure{
				ParametersRef: &gatewayv1.LocalParametersReference{
					Group: gatewayv1.Group(v1alpha1.Group),
					Kind:  "CloudflareTunnel",
					Name:  "tun",
				},
			},
		},
	}
	tunnel := &v1alpha1.CloudflareTunnel{
		ObjectMeta: metav1.ObjectMeta{Namespace: key.Namespace, Name: "tun", UID: "tun-uid", Generation: 1},
		Spec:       managedTunnelSpec(),
		Status: v1alpha1.CloudflareTunnelStatus{
			TunnelID:                "tid",
			OwnershipVerified:       true,
			ConnectorTokenSecretRef: &corev1.LocalObjectReference{Name: "tok"},
			GatewayRef:              &corev1.LocalObjectReference{Name: key.Name},
			GatewayUID:              "gw-uid",
		},
	}

	kube := fake.NewClientBuilder().WithScheme(scheme).WithObjects(gwObj, tunnel, ownedPod, foreignPod, wrongGatewayLabelPod).Build()
	probed := make(map[string]int)
	r := &GatewayReconciler{
		Client: kube, APIReader: kube, Scheme: scheme,
		Snapshots: newFakeSnapshotPublisher(),
		Prober: wave4Prober{
			readyFn: func(_ context.Context, ip string) error {
				probed[ip]++
				return nil
			},
			versionFn: func(_ context.Context, ip string) (int64, error) {
				probed["cfg:"+ip]++
				return 3, nil
			},
		},
	}
	compiled := &ir.Gateway{Key: key, UID: "gw-uid", Listeners: []ir.Listener{{Name: "http", Hostname: "app.example.com", Exposure: ir.ExposurePublic}}}
	nodeIDs, err := r.activeDataplaneEnvoyNodeIDs(ctx, compiled, false)
	if err != nil {
		t.Fatalf("activeDataplaneEnvoyNodeIDs: %v", err)
	}
	wantNode := dataplane.EnvoyNodeID(key.Namespace, key.Name, string(ownedPod.UID))
	if len(nodeIDs) != 1 || nodeIDs[0] != wantNode {
		t.Fatalf("nodeIDs = %v, want [%s]", nodeIDs, wantNode)
	}

	snapshots := newFakeSnapshotPublisher()
	r.Snapshots = snapshots
	snapshots.versions[key.String()] = "v3"
	snapshots.acked[key.String()] = "v3"
	ready, _, _, err := r.cloudflareConverged(ctx, compiled, tunnel, "3", "v3")
	if err != nil || !ready {
		t.Fatalf("cloudflareConverged() = (%t, %v), want (true, nil)", ready, err)
	}
	if probed["10.0.0.99"] > 0 || probed["10.0.0.77"] > 0 {
		t.Fatalf("probed foreign/mismatched Pods: %#v", probed)
	}
	if reqs := r.mapPodToGateway(ctx, foreignPod); len(reqs) != 0 {
		t.Fatalf("mapPodToGateway(foreignPod) = %v, want empty", reqs)
	}
	if reqs := r.mapPodToGateway(ctx, ownedPod); len(reqs) != 1 || reqs[0].NamespacedName != key {
		t.Fatalf("mapPodToGateway(ownedPod) = %v, want [%s]", reqs, key)
	}
}

type wave4Prober struct {
	readyFn   func(context.Context, string) error
	versionFn func(context.Context, string) (int64, error)
}

func (p wave4Prober) ConfigVersion(ctx context.Context, ip string) (int64, error) {
	return p.versionFn(ctx, ip)
}

func (p wave4Prober) Ready(ctx context.Context, ip string) error {
	return p.readyFn(ctx, ip)
}

func TestWave4MapDeviceSettingsToGatewaysPropagatesDeletionObserveOnlyAndRejection(t *testing.T) {
	t.Parallel()
	scheme := wave4TestScheme(t)
	ctx := context.Background()
	acct := &v1alpha1.CloudflareAccount{ObjectMeta: metav1.ObjectMeta{Name: "acct"}}
	cfg := &v1alpha1.GatewayClassConfig{
		ObjectMeta: metav1.ObjectMeta{Name: "cfg"},
		Spec:       v1alpha1.GatewayClassConfigSpec{AccountRef: &corev1.LocalObjectReference{Name: "acct"}},
	}
	class := &gatewayv1.GatewayClass{
		ObjectMeta: metav1.ObjectMeta{Name: "flareway"},
		Spec: gatewayv1.GatewayClassSpec{
			ControllerName: gatewayapi.ControllerName,
			ParametersRef:  &gatewayv1.ParametersReference{Group: v1alpha1.Group, Kind: "GatewayClassConfig", Name: "cfg"},
		},
	}
	gw := &gatewayv1.Gateway{
		ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "edge"},
		Spec:       gatewayv1.GatewaySpec{GatewayClassName: "flareway", Listeners: []gatewayv1.Listener{{Name: "http", Port: 80, Protocol: gatewayv1.HTTPProtocolType}}},
	}
	kube := fake.NewClientBuilder().WithScheme(scheme).WithObjects(acct, cfg, class, gw).Build()
	if err := ensureGatewayClassIndexes(ctx, nil); err != nil {
		t.Fatalf("ensureGatewayClassIndexes(nil): %v", err)
	}
	r := &GatewayReconciler{Client: kube, APIReader: kube, Scheme: scheme}
	// Fake client lacks field indexes unless registered via manager; exercise direct account/tunnel fallback path too.
	tunnel := &v1alpha1.CloudflareTunnel{
		ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "edge"},
		Spec:       v1alpha1.CloudflareTunnelSpec{AccountRef: corev1.LocalObjectReference{Name: "acct"}},
	}
	gw.Spec.Infrastructure = &gatewayv1.GatewayInfrastructure{ParametersRef: &gatewayv1.LocalParametersReference{
		Group: v1alpha1.Group, Kind: "CloudflareTunnel", Name: "edge",
	}}
	kubeWithTunnel := fake.NewClientBuilder().WithScheme(scheme).WithObjects(acct, tunnel, gw).Build()
	r2 := &GatewayReconciler{Client: kubeWithTunnel, APIReader: kubeWithTunnel, Scheme: scheme}

	delNow := metav1.Now()
	for _, tc := range []struct {
		name string
		ds   *v1alpha1.DeviceSettings
	}{
		{
			name: "deleting",
			ds: &v1alpha1.DeviceSettings{
				ObjectMeta: metav1.ObjectMeta{Namespace: "ops", Name: "default", DeletionTimestamp: &delNow, Finalizers: []string{"test"}},
				Spec:       v1alpha1.DeviceSettingsSpec{AccountRef: corev1.LocalObjectReference{Name: "acct"}},
			},
		},
		{
			name: "observeOnly",
			ds: &v1alpha1.DeviceSettings{
				ObjectMeta: metav1.ObjectMeta{Namespace: "ops", Name: "default"},
				Spec:       v1alpha1.DeviceSettingsSpec{AccountRef: corev1.LocalObjectReference{Name: "acct"}, ManagementPolicy: v1alpha1.ManagementPolicyObserveOnly},
			},
		},
		{
			name: "acceptedFalse",
			ds: &v1alpha1.DeviceSettings{
				ObjectMeta: metav1.ObjectMeta{Namespace: "ops", Name: "default", Generation: 2},
				Spec:       v1alpha1.DeviceSettingsSpec{AccountRef: corev1.LocalObjectReference{Name: "acct"}},
				Status: v1alpha1.DeviceSettingsStatus{
					ObservedGeneration: 1,
					Conditions:         []metav1.Condition{{Type: v1alpha1.DeviceSettingsConditionAccepted, Status: metav1.ConditionFalse, ObservedGeneration: 2}},
				},
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			reqs := r2.mapDeviceSettingsToGateways(ctx, tc.ds)
			want := ctrl.Request{NamespacedName: client.ObjectKeyFromObject(gw)}
			if len(reqs) != 1 || reqs[0] != want {
				t.Fatalf("mapDeviceSettingsToGateways(%s) = %v, want [%s]", tc.name, reqs, want)
			}
		})
	}
	_ = r
}

func TestWave4DemoteRetractedGatewayTunnelRespectsLKGAndOwnership(t *testing.T) {
	t.Parallel()
	scheme := wave4TestScheme(t)
	ctx := context.Background()
	gw := &gatewayv1.Gateway{
		ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "edge", UID: "gw-uid-1"},
		Spec: gatewayv1.GatewaySpec{
			GatewayClassName: "flareway",
			Infrastructure: &gatewayv1.GatewayInfrastructure{
				ParametersRef: &gatewayv1.LocalParametersReference{
					Group: gatewayv1.Group(v1alpha1.Group), Kind: "CloudflareTunnel", Name: "edge",
				},
			},
			Listeners: []gatewayv1.Listener{{Name: "http", Port: 80, Protocol: gatewayv1.HTTPProtocolType}},
		},
	}
	replicas := int32(1)
	isCtrl := true
	deploy := &appsv1.Deployment{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: "apps", Name: dataplane.ResourceName(&ir.Gateway{Key: client.ObjectKeyFromObject(gw)}),
			OwnerReferences: []metav1.OwnerReference{{
				APIVersion: gatewayv1.GroupVersion.String(), Kind: "Gateway",
				Name: gw.Name, UID: gw.UID, Controller: &isCtrl,
			}},
		},
		Spec: appsv1.DeploymentSpec{Replicas: &replicas},
	}
	tunnel := &v1alpha1.CloudflareTunnel{
		ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "edge", UID: "tun-uid-1", Generation: 1},
		Spec:       v1alpha1.CloudflareTunnelSpec{AccountRef: corev1.LocalObjectReference{Name: "acct"}},
		Status: v1alpha1.CloudflareTunnelStatus{
			TunnelID: "tid", AccountID: "acct-id", OwnershipVerified: true,
			ConnectorTokenSecretRef: &corev1.LocalObjectReference{Name: "tok"},
			GatewayRef:              &corev1.LocalObjectReference{Name: "edge"}, GatewayUID: gw.UID,
			Conditions: []metav1.Condition{
				{Type: v1alpha1.CloudflareTunnelConditionTunnelReady, Status: metav1.ConditionTrue, ObservedGeneration: 1},
				{Type: v1alpha1.CloudflareTunnelConditionDNSReady, Status: metav1.ConditionTrue, ObservedGeneration: 1},
				{Type: v1alpha1.CloudflareTunnelConditionConfigApplied, Status: metav1.ConditionTrue, ObservedGeneration: 1},
				{Type: v1alpha1.CloudflareTunnelConditionReady, Status: metav1.ConditionTrue, ObservedGeneration: 1},
			},
		},
	}
	kube := fake.NewClientBuilder().WithScheme(scheme).
		WithStatusSubresource(gw, tunnel).
		WithObjects(gw, deploy, tunnel).
		Build()
	r := &GatewayReconciler{
		Client: kube, APIReader: kube, Scheme: scheme,
		Snapshots:   newFakeSnapshotPublisher(),
		Invalidator: freshness.NewLatch(),
	}
	// Reconciling a live Gateway whose GatewayClass disappeared retracts the dataplane.
	if _, err := r.Reconcile(ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(gw)}); err != nil {
		t.Fatalf("Reconcile with missing GatewayClass: %v", err)
	}
	var updatedDeploy appsv1.Deployment
	_ = kube.Get(ctx, client.ObjectKeyFromObject(deploy), &updatedDeploy)
	if updatedDeploy.Spec.Replicas == nil || *updatedDeploy.Spec.Replicas != 0 {
		t.Fatalf("expected dataplane Deployment scaled to 0, got %v", updatedDeploy.Spec.Replicas)
	}
	var demotedTunnel v1alpha1.CloudflareTunnel
	_ = kube.Get(ctx, client.ObjectKeyFromObject(tunnel), &demotedTunnel)
	if cond := meta.FindStatusCondition(demotedTunnel.Status.Conditions, v1alpha1.CloudflareTunnelConditionConfigApplied); cond == nil || cond.Status != metav1.ConditionFalse {
		t.Fatalf("expected ConfigApplied=False after dataplane retraction, got %#v", cond)
	}
	if cond := meta.FindStatusCondition(demotedTunnel.Status.Conditions, v1alpha1.CloudflareTunnelConditionReady); cond == nil || cond.Status != metav1.ConditionFalse {
		t.Fatalf("expected Ready=False after dataplane retraction, got %#v", cond)
	}

	// Transient CloudflareTunnel read errors during demotion must propagate so
	// controller-runtime requeues instead of leaving ConfigApplied=True.
	transientErr := errors.New("apiserver temporary timeout")
	errClient := fake.NewClientBuilder().WithScheme(scheme).
		WithInterceptorFuncs(interceptor.Funcs{
			Get: func(ctx context.Context, c client.WithWatch, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
				if _, ok := obj.(*v1alpha1.CloudflareTunnel); ok {
					return transientErr
				}
				return c.Get(ctx, key, obj, opts...)
			},
		}).
		WithStatusSubresource(gw, tunnel).
		WithObjects(gw, deploy, tunnel).
		Build()
	rErr := &GatewayReconciler{
		Client: errClient, APIReader: errClient, Scheme: scheme,
		Snapshots:   newFakeSnapshotPublisher(),
		Invalidator: freshness.NewLatch(),
	}
	if _, err := rErr.Reconcile(ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(gw)}); !errors.Is(err, transientErr) {
		t.Fatalf("expected transient demotion error to propagate for requeue, got %v", err)
	}
	// Missing CloudflareTunnel returns nil cleanly without spurious error requeues.
	noTunnelClient := fake.NewClientBuilder().WithScheme(scheme).WithStatusSubresource(gw).WithObjects(gw).Build()
	rNoTunnel := &GatewayReconciler{Client: noTunnelClient, APIReader: noTunnelClient, Scheme: scheme, Snapshots: newFakeSnapshotPublisher()}
	if err := rNoTunnel.demoteRetractedGatewayTunnel(ctx, gw, "Pending", "missing"); err != nil {
		t.Fatalf("expected nil when CloudflareTunnel is NotFound, got %v", err)
	}

	// Concurrent ownership handoff between initial Tunnel read and gatewayTunnelConditionGuard
	// inside demoteTunnelConfigApplied must return nil (not a spurious error requeue).
	tunnelReads := 0
	racyClient := fake.NewClientBuilder().WithScheme(scheme).
		WithInterceptorFuncs(interceptor.Funcs{
			Get: func(ctx context.Context, c client.WithWatch, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
				if err := c.Get(ctx, key, obj, opts...); err != nil {
					return err
				}
				if tun, ok := obj.(*v1alpha1.CloudflareTunnel); ok {
					tunnelReads++
					if tunnelReads >= 2 {
						tun.Status.GatewayUID = "other-gw-uid"
					}
				}
				return nil
			},
		}).
		WithStatusSubresource(gw, tunnel).
		WithObjects(gw, tunnel).
		Build()
	rRacy := &GatewayReconciler{Client: racyClient, APIReader: racyClient, Scheme: scheme, Snapshots: newFakeSnapshotPublisher()}
	if err := rRacy.demoteRetractedGatewayTunnel(ctx, gw, "Pending", "concurrent handoff"); err != nil {
		t.Fatalf("expected nil when concurrent ownership loss occurs inside demoteTunnelConfigApplied, got %v", err)
	}
}
