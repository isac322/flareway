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
	"crypto/x509"
	"encoding/pem"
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

	// Verify GatewayXDSCertWatcher directly rotates an existing client Secret
	// in place at day 60 even when the GatewayClass has invalid parameters (so
	// GatewayReconciler.Reconcile returns early before ensureXDSClientCertificate).
	var invalidClass gatewayv1.GatewayClass
	if err := backing.Get(ctx, types.NamespacedName{Name: class.Name}, &invalidClass); err != nil {
		t.Fatal(err)
	}
	invalidClass.Spec.ParametersRef = nil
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
