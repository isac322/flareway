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
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net/url"
	"reflect"
	"sync"
	"testing"
	"time"

	"github.com/go-logr/logr"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	fakeclient "sigs.k8s.io/controller-runtime/pkg/client/fake"
	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"

	v1alpha1 "github.com/isac322/flareway/api/v1alpha1"
	"github.com/isac322/flareway/internal/dataplane"
	"github.com/isac322/flareway/internal/ir"
	"github.com/isac322/flareway/internal/xds/pki"
)

func TestConformanceGatewaySchedulesAndRotatesXDSClientCertWithoutRestart(t *testing.T) {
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

	gatewayKey := types.NamespacedName{Namespace: "tenant", Name: "gateway"}
	dataplaneKey := types.NamespacedName{
		Namespace: gatewayKey.Namespace,
		Name:      dataplane.ResourceName(&ir.Gateway{Key: gatewayKey}),
	}
	config := conformanceConfig("conformance-rotation-cfg", corev1.ServiceTypeClusterIP)
	class := gatewayClass("conformance-rotation-class", config.Name)
	gateway := httpGateway(gatewayKey, class.Name)
	gateway.UID = "gw-xds-rotation-uid"
	gateway.Finalizers = []string{gatewayFinalizer}

	backing := fakeclient.NewClientBuilder().
		WithScheme(scheme).
		WithReturnManagedFields().
		WithIndex(&gatewayv1.Gateway{}, gatewayListenerSecretIndex, func(client.Object) []string { return nil }).
		WithStatusSubresource(&gatewayv1.Gateway{}).
		WithObjects(config, class, gateway).
		Build()

	var nowMu sync.Mutex
	now := time.Now().UTC()
	clock := func() time.Time {
		nowMu.Lock()
		defer nowMu.Unlock()
		return now
	}

	snapshots := newFakeSnapshotPublisher()
	reconciler := &GatewayReconciler{
		Client:            backing,
		Scheme:            scheme,
		Snapshots:         snapshots,
		OperatorNamespace: dataplane.DefaultOperatorNamespace,
		Now:               clock,
	}

	ctx := context.Background()
	if _, err := reconciler.Reconcile(ctx, ctrl.Request{NamespacedName: gatewayKey}); err != nil {
		t.Fatalf("first Reconcile() error = %v", err)
	}

	// Mark Deployment Available and Service ClusterIP populated, plus ACK snapshot,
	// so the Gateway converges completely with zero pending work.
	var dep appsv1.Deployment
	if err := backing.Get(ctx, dataplaneKey, &dep); err != nil {
		t.Fatalf("get Deployment: %v", err)
	}
	dep.Status = appsv1.DeploymentStatus{
		ObservedGeneration: dep.Generation,
		Replicas:           1,
		AvailableReplicas:  1,
		Conditions: []appsv1.DeploymentCondition{{
			Type: appsv1.DeploymentAvailable, Status: corev1.ConditionTrue,
		}},
	}
	if err := backing.Status().Update(ctx, &dep); err != nil {
		t.Fatalf("update Deployment status: %v", err)
	}
	var svc corev1.Service
	if err := backing.Get(ctx, dataplaneKey, &svc); err != nil {
		t.Fatalf("get Service: %v", err)
	}
	svc.Spec.ClusterIP = "10.96.0.42"
	svc.Spec.ClusterIPs = []string{"10.96.0.42"}
	if err := backing.Update(ctx, &svc); err != nil {
		t.Fatalf("update Service ClusterIP: %v", err)
	}
	if err := snapshots.ACK(gatewayKey.String()); err != nil {
		t.Fatalf("ACK snapshot: %v", err)
	}

	res, err := reconciler.Reconcile(ctx, ctrl.Request{NamespacedName: gatewayKey})
	if err != nil {
		t.Fatalf("converged Reconcile() error = %v", err)
	}
	var updatedGW gatewayv1.Gateway
	if err := backing.Get(ctx, gatewayKey, &updatedGW); err != nil {
		t.Fatal(err)
	}
	if !meta.IsStatusConditionTrue(updatedGW.Status.Conditions, string(gatewayv1.GatewayConditionProgrammed)) {
		t.Fatalf("expected converged Conformance Gateway to be Programmed=True, got %#v", updatedGW.Status.Conditions)
	}

	clientSecretKey := types.NamespacedName{
		Namespace: gatewayKey.Namespace,
		Name:      pki.ClientSecretName(gatewayKey.Name),
	}
	var secretBefore corev1.Secret
	if err := backing.Get(ctx, clientSecretKey, &secretBefore); err != nil {
		t.Fatalf("get client Secret: %v", err)
	}
	wantDelay, ok := pki.NextClientCertRotationDelay(&secretBefore, clock())
	if !ok || wantDelay <= 59*24*time.Hour {
		t.Fatalf("unexpected initial NextClientCertRotationDelay = (%v, %v)", wantDelay, ok)
	}
	if res.RequeueAfter != wantDelay {
		t.Fatalf("converged Conformance Reconcile().RequeueAfter = %v, want %v", res.RequeueAfter, wantDelay)
	}

	block, _ := pem.Decode(secretBefore.Data[corev1.TLSCertKey])
	if block == nil {
		t.Fatal("missing CERTIFICATE PEM in initial client Secret")
	}
	leafBefore, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}

	var depBefore appsv1.Deployment
	if err := backing.Get(ctx, dataplaneKey, &depBefore); err != nil {
		t.Fatal(err)
	}
	templateBefore := depBefore.Spec.Template.DeepCopy()

	// Advance fake clock past day 60 (2/3 lifetime) and verify in-place client Secret
	// rotation occurs WITHOUT changing Deployment pod template.
	nowMu.Lock()
	now = now.Add(61 * 24 * time.Hour)
	nowMu.Unlock()

	if _, err := reconciler.Reconcile(ctx, ctrl.Request{NamespacedName: gatewayKey}); err != nil {
		t.Fatalf("rotation Reconcile() error = %v", err)
	}
	var secretAfter corev1.Secret
	if err := backing.Get(ctx, clientSecretKey, &secretAfter); err != nil {
		t.Fatal(err)
	}
	blockAfter, _ := pem.Decode(secretAfter.Data[corev1.TLSCertKey])
	if blockAfter == nil {
		t.Fatal("missing CERTIFICATE PEM in rotated client Secret")
	}
	leafAfter, err := x509.ParseCertificate(blockAfter.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	if leafAfter.SerialNumber.Cmp(leafBefore.SerialNumber) == 0 {
		t.Fatal("xDS client certificate Secret did not rotate at day 61")
	}

	var depAfter appsv1.Deployment
	if err := backing.Get(ctx, dataplaneKey, &depAfter); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(templateBefore, &depAfter.Spec.Template) {
		t.Fatalf("xDS client cert rotation modified Deployment PodTemplateSpec (would restart dataplane Pods)")
	}

	// Changing the operator CA Secret wakes Gateways via mapSecretToGateways.
	caSecret := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{
		Namespace: dataplane.DefaultOperatorNamespace,
		Name:      pki.CASecretName,
		UID:       types.UID("ca-uid"),
	}}
	reqs := reconciler.mapSecretToGateways(ctx, caSecret)
	found := false
	for _, r := range reqs {
		if r.NamespacedName == gatewayKey {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("mapSecretToGateways(CA Secret) = %#v, want enqueue of %s", reqs, gatewayKey)
	}

	// Verify GatewayXDSCertWatcher directly rotates an existing, operator-CA-issued
	// client Secret in place at day 60 even when the GatewayClass has invalid
	// parameters (preserving an existing live Deployment via H4-1).
	var invalidClass gatewayv1.GatewayClass
	if err := backing.Get(ctx, types.NamespacedName{Name: class.Name}, &invalidClass); err != nil {
		t.Fatal(err)
	}
	invalidClass.Spec.ParametersRef = &gatewayv1.ParametersReference{
		Group: v1alpha1.Group,
		Kind:  "GatewayClassConfig",
		Name:  "missing-cfg",
	}
	if err := backing.Update(ctx, &invalidClass); err != nil {
		t.Fatal(err)
	}

	nowMu.Lock()
	now = now.Add(61 * 24 * time.Hour)
	nowMu.Unlock()

	provider := pki.NewServerTLSProvider(backing, dataplane.DefaultOperatorNamespace, pki.WithNow(clock))
	if err := provider.Refresh(ctx); err != nil {
		t.Fatal(err)
	}
	watcher := NewGatewayXDSCertWatcher(
		backing,
		dataplane.DefaultOperatorNamespace,
		provider.Refresh,
		provider.ExtraTrustedCAs,
		nil,
		logr.Discard(),
	)
	watcher.APIReader = backing
	watcher.Now = clock
	if err := watcher.scanOnce(ctx); err != nil {
		t.Fatalf("watcher.scanOnce() error = %v", err)
	}
	var secretWatcherAfter corev1.Secret
	if err := backing.Get(ctx, clientSecretKey, &secretWatcherAfter); err != nil {
		t.Fatal(err)
	}
	blockWatcher, _ := pem.Decode(secretWatcherAfter.Data[corev1.TLSCertKey])
	if blockWatcher == nil {
		t.Fatal("missing CERTIFICATE PEM after watcher rotation")
	}
	leafWatcherAfter, err := x509.ParseCertificate(blockWatcher.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	if leafWatcherAfter.SerialNumber.Cmp(leafAfter.SerialNumber) == 0 {
		t.Fatal("GatewayXDSCertWatcher did not directly rotate due xDS client cert for Gateway with invalid parametersRef")
	}
}

func TestGatewayXDSCertWatcherAuthorizationAndAdoptionGate(t *testing.T) {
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

	now := time.Now().UTC()
	clock := func() time.Time { return now }
	ctx := context.Background()

	// Setup:
	// 1. Authorized GatewayClass + Conformance Gateway ("apps/allowed") with operator-issued Secret and running Pod.
	// 2. Foreign controller GatewayClass ("example.com/foreign") + Gateway ("apps/foreign") with Secret.
	// 3. Denied Cloudflare-mode Gateway ("denied/cf-gw") whose account denies its namespace, with an existing Secret.
	// 4. Authorized Gateway ("apps/tenant-selfsigned") whose Secret was self-signed (not operator-CA-issued).
	allowedCfg := conformanceConfig("allowed-cfg", corev1.ServiceTypeClusterIP)
	allowedClass := gatewayClass("allowed-class", allowedCfg.Name)
	foreignClass := &gatewayv1.GatewayClass{
		ObjectMeta: metav1.ObjectMeta{Name: "foreign-class"},
		Spec:       gatewayv1.GatewayClassSpec{ControllerName: "example.com/foreign"},
	}

	restrictedAccount := &v1alpha1.CloudflareAccount{
		ObjectMeta: metav1.ObjectMeta{Name: "restricted-acct"},
		Spec: v1alpha1.CloudflareAccountSpec{
			Grants: []v1alpha1.CloudflareAccountGrant{{
				NamespaceSelector: metav1.LabelSelector{MatchLabels: map[string]string{"grant": "allowed-cf"}},
			}},
		},
	}
	cfCfg := &v1alpha1.GatewayClassConfig{
		ObjectMeta: metav1.ObjectMeta{Name: "cf-cfg"},
		Spec: v1alpha1.GatewayClassConfigSpec{
			AccountRef: &corev1.LocalObjectReference{Name: restrictedAccount.Name},
		},
	}
	cfClass := gatewayClass("cf-class", cfCfg.Name)

	makeGW := func(ns, name, className string, uid types.UID) *gatewayv1.Gateway {
		gw := httpGateway(types.NamespacedName{Namespace: ns, Name: name}, className)
		gw.UID = uid
		return gw
	}
	allowedGW := makeGW("apps", "allowed", allowedClass.Name, "allowed-uid")
	foreignGW := makeGW("apps", "foreign", foreignClass.Name, "foreign-uid")
	deniedGW := makeGW("denied", "cf-gw", cfClass.Name, "denied-uid")
	selfSignedGW := makeGW("apps", "tenant-selfsigned", allowedClass.Name, "selfsigned-uid")

	deniedNS := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "denied"}}
	appsNS := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "apps"}}

	rogueKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	spiffeURL, _ := url.Parse("spiffe://flareway.bhyoo.com/ns/apps/gateway/tenant-selfsigned")
	rogueTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(12345),
		Subject:      pkix.Name{CommonName: "selfsigned"},
		NotBefore:    now.Add(-80 * 24 * time.Hour),
		NotAfter:     now.Add(10 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		URIs:         []*url.URL{spiffeURL},
	}
	rogueDER, err := x509.CreateCertificate(rand.Reader, rogueTmpl, rogueTmpl, &rogueKey.PublicKey, rogueKey)
	if err != nil {
		t.Fatal(err)
	}
	rogueCertPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: rogueDER})
	rogueKeyPEM := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(rogueKey)})

	backing := fakeclient.NewClientBuilder().
		WithScheme(scheme).
		WithObjects(
			allowedCfg, allowedClass, foreignClass, restrictedAccount, cfCfg, cfClass,
			appsNS, deniedNS, allowedGW, foreignGW, deniedGW, selfSignedGW,
		).
		Build()

	provider := pki.NewServerTLSProvider(backing, dataplane.DefaultOperatorNamespace, pki.WithNow(clock))
	if err := provider.Refresh(ctx); err != nil {
		t.Fatal(err)
	}
	caKey := types.NamespacedName{Namespace: dataplane.DefaultOperatorNamespace, Name: pki.CASecretName}
	var caSec corev1.Secret
	if err := backing.Get(ctx, caKey, &caSec); err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode(caSec.Data[corev1.TLSCertKey])
	ca1Cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}

	gwGVK := schema.GroupVersion{Group: gatewayv1.GroupVersion.Group, Version: gatewayv1.GroupVersion.Version}.WithKind("Gateway")
	gwOwner := func(gw *gatewayv1.Gateway) metav1.OwnerReference {
		return *metav1.NewControllerRef(gw, gwGVK)
	}

	// Issue operator-CA Secrets 65 days ago (due for rotation) for allowedGW, foreignGW, and deniedGW.
	issuedAt := now.Add(-65 * 24 * time.Hour)
	for _, gw := range []*gatewayv1.Gateway{allowedGW, foreignGW, deniedGW} {
		if _, err := pki.EnsureClientCertInNamespaceAt(
			ctx, backing, client.ObjectKeyFromObject(gw), gwOwner(gw), dataplane.DefaultOperatorNamespace, issuedAt,
		); err != nil {
			t.Fatal(err)
		}
	}
	// Create tenant-fabricated self-signed Secret owned by selfSignedGW.
	selfSignedSec := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{
			Namespace:       selfSignedGW.Namespace,
			Name:            pki.ClientSecretName(selfSignedGW.Name),
			Labels:          map[string]string{pki.GatewayClientSecretLabelKey: "true"},
			OwnerReferences: []metav1.OwnerReference{gwOwner(selfSignedGW)},
		},
		Type: corev1.SecretTypeTLS,
		Data: map[string][]byte{
			corev1.TLSCertKey:       rogueCertPEM,
			corev1.TLSPrivateKeyKey: rogueKeyPEM,
			"ca.crt":                rogueCertPEM,
		},
	}
	if err := backing.Create(ctx, selfSignedSec); err != nil {
		t.Fatal(err)
	}

	serialFor := func(gw *gatewayv1.Gateway) *big.Int {
		var sec corev1.Secret
		if err := backing.Get(ctx, types.NamespacedName{Namespace: gw.Namespace, Name: pki.ClientSecretName(gw.Name)}, &sec); err != nil {
			t.Fatal(err)
		}
		b, _ := pem.Decode(sec.Data[corev1.TLSCertKey])
		c, err := x509.ParseCertificate(b.Bytes)
		if err != nil {
			t.Fatal(err)
		}
		return c.SerialNumber
	}

	allowedBefore := serialFor(allowedGW)
	foreignBefore := serialFor(foreignGW)
	deniedBefore := serialFor(deniedGW)
	selfSignedBefore := serialFor(selfSignedGW)

	watcher := NewGatewayXDSCertWatcher(
		backing,
		dataplane.DefaultOperatorNamespace,
		provider.Refresh,
		provider.ExtraTrustedCAs,
		nil,
		logr.Discard(),
	)
	watcher.APIReader = backing
	watcher.Now = clock
	if err := watcher.scanOnce(ctx); err != nil {
		t.Fatalf("watcher.scanOnce() error = %v", err)
	}

	if serialFor(allowedGW).Cmp(allowedBefore) == 0 {
		t.Fatal("authorized Conformance Gateway Secret was not rotated")
	}
	if serialFor(foreignGW).Cmp(foreignBefore) != 0 {
		t.Fatal("watcher illegally rotated Secret for Gateway belonging to another controller")
	}
	if serialFor(deniedGW).Cmp(deniedBefore) != 0 {
		t.Fatal("watcher illegally rotated Secret for unauthorized namespace Gateway")
	}
	if serialFor(selfSignedGW).Cmp(selfSignedBefore) != 0 {
		t.Fatal("watcher illegally minted operator-CA cert into non-operator-issued tenant Secret")
	}

	// Verify NewAuthorizedClientAdoptionChecker enforces verified
	// Gateway -> Deployment -> ReplicaSet -> Pod ownership, includes restarting or
	// scheduled Pods while excluding pure unscheduled Pending Pods, ignores
	// label-spoofing Pods, and throttles lagging connection recycling.
	depGVK := schema.GroupVersion{Group: appsv1.SchemeGroupVersion.Group, Version: appsv1.SchemeGroupVersion.Version}.WithKind("Deployment")
	rsGVK := schema.GroupVersion{Group: appsv1.SchemeGroupVersion.Group, Version: appsv1.SchemeGroupVersion.Version}.WithKind("ReplicaSet")
	createOwnedChain := func(gw *gatewayv1.Gateway) metav1.OwnerReference {
		gwKey := client.ObjectKeyFromObject(gw)
		lbls := map[string]string{dataplane.StandardGatewayLabelKey: dataplane.StandardGatewayLabelValue(gw.Name)}
		dep := &appsv1.Deployment{
			ObjectMeta: metav1.ObjectMeta{
				Namespace:       gw.Namespace,
				Name:            dataplane.ResourceName(&ir.Gateway{Key: gwKey}),
				UID:             types.UID(gw.Name + "-dep-uid"),
				OwnerReferences: []metav1.OwnerReference{gwOwner(gw)},
			},
			Spec: appsv1.DeploymentSpec{
				Selector: &metav1.LabelSelector{MatchLabels: lbls},
				Template: corev1.PodTemplateSpec{
					ObjectMeta: metav1.ObjectMeta{Labels: lbls},
				},
			},
		}
		rs := &appsv1.ReplicaSet{
			ObjectMeta: metav1.ObjectMeta{
				Namespace:       gw.Namespace,
				Name:            dep.Name + "-rs",
				UID:             types.UID(gw.Name + "-rs-uid"),
				OwnerReferences: []metav1.OwnerReference{*metav1.NewControllerRef(dep, depGVK)},
			},
		}
		for _, obj := range []client.Object{dep, rs} {
			if err := backing.Create(ctx, obj); err != nil {
				t.Fatal(err)
			}
		}
		return *metav1.NewControllerRef(rs, rsGVK)
	}
	allowedRSOwner := createOwnedChain(allowedGW)

	pod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Namespace:       allowedGW.Namespace,
			Name:            "allowed-envoy-0",
			UID:             "pod-uid-1",
			Labels:          map[string]string{dataplane.StandardGatewayLabelKey: dataplane.StandardGatewayLabelValue(allowedGW.Name)},
			OwnerReferences: []metav1.OwnerReference{allowedRSOwner},
		},
		Spec: corev1.PodSpec{NodeName: "worker-1"},
		Status: corev1.PodStatus{
			Phase: corev1.PodRunning,
			ContainerStatuses: []corev1.ContainerStatus{{
				Name:  "envoy",
				State: corev1.ContainerState{Running: &corev1.ContainerStateRunning{}},
			}},
		},
	}
	restartingOwnedPod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Namespace:       allowedGW.Namespace,
			Name:            "allowed-envoy-restarting",
			UID:             "pod-uid-restarting",
			Labels:          map[string]string{dataplane.StandardGatewayLabelKey: dataplane.StandardGatewayLabelValue(allowedGW.Name)},
			OwnerReferences: []metav1.OwnerReference{allowedRSOwner},
		},
		Spec: corev1.PodSpec{NodeName: "worker-2"},
		Status: corev1.PodStatus{
			Phase: corev1.PodRunning,
			ContainerStatuses: []corev1.ContainerStatus{{
				Name:  "envoy",
				State: corev1.ContainerState{Waiting: &corev1.ContainerStateWaiting{Reason: "CrashLoopBackOff"}},
			}},
		},
	}
	unscheduledOwnedPod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Namespace:       allowedGW.Namespace,
			Name:            "allowed-envoy-unscheduled",
			UID:             "pod-uid-unscheduled",
			Labels:          map[string]string{dataplane.StandardGatewayLabelKey: dataplane.StandardGatewayLabelValue(allowedGW.Name)},
			OwnerReferences: []metav1.OwnerReference{allowedRSOwner},
		},
		Status: corev1.PodStatus{Phase: corev1.PodPending},
	}
	spoofedPod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: allowedGW.Namespace,
			Name:      "tenant-spoofed-envoy",
			UID:       "pod-uid-spoofed",
			Labels:    map[string]string{dataplane.StandardGatewayLabelKey: dataplane.StandardGatewayLabelValue(allowedGW.Name)},
		},
		Spec: corev1.PodSpec{NodeName: "worker-3"},
		Status: corev1.PodStatus{
			Phase: corev1.PodRunning,
			ContainerStatuses: []corev1.ContainerStatus{{
				Name:  "envoy",
				State: corev1.ContainerState{Running: &corev1.ContainerStateRunning{}},
			}},
		},
	}
	for _, p := range []client.Object{pod, restartingOwnedPod, unscheduledOwnedPod, spoofedPod} {
		if err := backing.Create(ctx, p); err != nil {
			t.Fatal(err)
		}
	}

	fakeObs := &fakeXDSAdoptionObserver{laggingConns: 1}
	checker := NewAuthorizedClientAdoptionChecker(backing, fakeObs, time.Minute)
	adopted, err := checker(ctx, ca1Cert, nil, now)
	if err != nil {
		t.Fatalf("checker() error = %v", err)
	}
	if adopted {
		t.Fatal("checker returned adopted=true while observer reported lagging connections")
	}
	if fakeObs.recycleCalls != 1 {
		t.Fatalf("recycleCalls = %d, want 1", fakeObs.recycleCalls)
	}
	// Second check within 1m recycleInterval must throttle RecycleLaggingConnections.
	adopted, err = checker(ctx, ca1Cert, nil, now.Add(30*time.Second))
	if err != nil || adopted || fakeObs.recycleCalls != 1 {
		t.Fatalf("expected throttled lagging check: adopted=%v err=%v recycleCalls=%d", adopted, err, fakeObs.recycleCalls)
	}
	// Check that requiredNodeIDs includes owned running + restarting Pods, and excludes spoofed/unscheduled Pods.
	wantNodeID := dataplane.EnvoyNodeID(pod.Namespace, allowedGW.Name, string(pod.UID))
	wantRestartingID := dataplane.EnvoyNodeID(restartingOwnedPod.Namespace, allowedGW.Name, string(restartingOwnedPod.UID))
	gotAllowed := fakeObs.lastRequired[client.ObjectKeyFromObject(allowedGW).String()]
	if len(gotAllowed) != 2 {
		t.Fatalf("lastRequired nodes = %#v, want [%q, %q] (excluding spoofed & unscheduled)", gotAllowed, wantNodeID, wantRestartingID)
	}
	hasNode := func(slice []string, target string) bool {
		for _, v := range slice {
			if v == target {
				return true
			}
		}
		return false
	}
	if !hasNode(gotAllowed, wantNodeID) || !hasNode(gotAllowed, wantRestartingID) {
		t.Fatalf("lastRequired missing expected owned nodes: got %#v, want %q and %q", gotAllowed, wantNodeID, wantRestartingID)
	}

	// Once lagging connections clear and liveAdopted=true, checker passes.
	fakeObs.laggingConns = 0
	fakeObs.liveAdopted = true
	adopted, err = checker(ctx, ca1Cert, nil, now.Add(2*time.Minute))
	if err != nil || !adopted {
		t.Fatalf("checker() after live adoption = (%v, %v), want (true, nil)", adopted, err)
	}

	// Cloudflare-mode native sidecar Pod: envoy runs in InitContainerStatuses while
	// ContainerStatuses contains only cloudflared. Verify NewAuthorizedClientAdoptionChecker
	// detects the envoy sidecar nodeID in requiredNodeIDs (including while cloudflared is Pending).
	cfAllowedNS := &corev1.Namespace{
		ObjectMeta: metav1.ObjectMeta{Name: "allowed-cf", Labels: map[string]string{"grant": "allowed-cf"}},
	}
	cfAllowedGW := makeGW("allowed-cf", "cf-allowed-gw", cfClass.Name, "cf-allowed-uid")
	cfTunnel := &v1alpha1.CloudflareTunnel{
		ObjectMeta: metav1.ObjectMeta{
			Namespace:       "allowed-cf",
			Name:            "cf-allowed-gw",
			OwnerReferences: []metav1.OwnerReference{gwOwner(cfAllowedGW)},
		},
		Spec: v1alpha1.CloudflareTunnelSpec{
			AccountRef:       corev1.LocalObjectReference{Name: restrictedAccount.Name},
			ManagementPolicy: v1alpha1.ManagementPolicyManaged,
			DeletionPolicy:   v1alpha1.DeletionPolicyDelete,
		},
		Status: v1alpha1.CloudflareTunnelStatus{
			TunnelID:                "tun-1",
			AccountID:               "0123456789abcdef0123456789abcdef",
			OwnershipVerified:       true,
			ConnectorTokenSecretRef: &corev1.LocalObjectReference{Name: "tok"},
			GatewayRef:              &corev1.LocalObjectReference{Name: "cf-allowed-gw"},
			GatewayUID:              "cf-allowed-uid",
		},
	}
	for _, obj := range []client.Object{cfAllowedNS, cfTunnel, cfAllowedGW} {
		if err := backing.Create(ctx, obj); err != nil {
			t.Fatal(err)
		}
	}
	cfRSOwner := createOwnedChain(cfAllowedGW)
	cfSidecarPod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Namespace:       cfAllowedGW.Namespace,
			Name:            "cf-allowed-envoy-0",
			UID:             "cf-pod-uid-1",
			Labels:          map[string]string{dataplane.StandardGatewayLabelKey: dataplane.StandardGatewayLabelValue(cfAllowedGW.Name)},
			OwnerReferences: []metav1.OwnerReference{cfRSOwner},
		},
		Spec: corev1.PodSpec{NodeName: "worker-cf"},
		Status: corev1.PodStatus{
			Phase: corev1.PodPending,
			InitContainerStatuses: []corev1.ContainerStatus{{
				Name:  "envoy",
				State: corev1.ContainerState{Running: &corev1.ContainerStateRunning{}},
			}},
			ContainerStatuses: []corev1.ContainerStatus{{
				Name:  "cloudflared",
				State: corev1.ContainerState{Waiting: &corev1.ContainerStateWaiting{}},
			}},
		},
	}
	if err := backing.Create(ctx, cfSidecarPod); err != nil {
		t.Fatal(err)
	}
	if _, err := pki.EnsureClientCertInNamespaceAt(
		ctx, backing, client.ObjectKeyFromObject(cfAllowedGW), gwOwner(cfAllowedGW), dataplane.DefaultOperatorNamespace, now,
	); err != nil {
		t.Fatal(err)
	}
	adopted, err = checker(ctx, ca1Cert, nil, now.Add(3*time.Minute))
	if err != nil || !adopted {
		t.Fatalf("checker() with Cloudflare sidecar pod = (%v, %v), want (true, nil)", adopted, err)
	}
	wantCFNodeID := dataplane.EnvoyNodeID(cfSidecarPod.Namespace, cfAllowedGW.Name, string(cfSidecarPod.UID))
	if gotNodes := fakeObs.lastRequired[client.ObjectKeyFromObject(cfAllowedGW).String()]; len(gotNodes) != 1 || gotNodes[0] != wantCFNodeID {
		t.Fatalf("Cloudflare sidecar Pod missing from requiredNodeIDs: got %#v, want [%q]", fakeObs.lastRequired, wantCFNodeID)
	}
}

type fakeXDSAdoptionObserver struct {
	liveAdopted  bool
	laggingConns int
	recycleCalls int
	lastRequired map[string][]string
}

func (f *fakeXDSAdoptionObserver) CheckClientCAAdoption(_ *x509.Certificate, requiredNodeIDs map[string][]string) (bool, int, []string) {
	f.lastRequired = requiredNodeIDs
	return f.liveAdopted, f.laggingConns, nil
}

func (f *fakeXDSAdoptionObserver) RecycleLaggingConnections(*x509.Certificate) int {
	f.recycleCalls++
	return f.laggingConns
}
