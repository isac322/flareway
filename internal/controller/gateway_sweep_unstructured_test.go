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

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	fakeclient "sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/event"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"
	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"

	v1alpha1 "github.com/isac322/flareway/api/v1alpha1"
)

// QA-2A-2: mapTunnelToGateways must map *unstructured.Unstructured
// CloudflareTunnel metadata emitted by AccountSweeper.emitEvent to affected
// Gateways, reject unrelated unstructured kinds, and still handle typed
// *v1alpha1.CloudflareTunnel objects.
func TestQA2A_2_MapTunnelToGatewaysAcceptsUnstructuredSweepEvent(t *testing.T) {
	scheme := runtime.NewScheme()
	for _, add := range []func(*runtime.Scheme) error{clientgoscheme.AddToScheme, gatewayv1.Install, v1alpha1.AddToScheme} {
		if err := add(scheme); err != nil {
			t.Fatal(err)
		}
	}
	gwExplicit := &gatewayv1.Gateway{
		ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "gw-explicit"},
		Spec: gatewayv1.GatewaySpec{
			GatewayClassName: "flareway",
			Infrastructure: &gatewayv1.GatewayInfrastructure{
				ParametersRef: &gatewayv1.LocalParametersReference{
					Group: v1alpha1.Group,
					Kind:  "CloudflareTunnel",
					Name:  "edge-tunnel",
				},
			},
		},
	}
	gwImplicit := &gatewayv1.Gateway{
		ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "edge-tunnel"},
		Spec: gatewayv1.GatewaySpec{
			GatewayClassName: "flareway",
		},
	}
	gwUnrelated := &gatewayv1.Gateway{
		ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "other"},
		Spec: gatewayv1.GatewaySpec{
			GatewayClassName: "flareway",
			Infrastructure: &gatewayv1.GatewayInfrastructure{
				ParametersRef: &gatewayv1.LocalParametersReference{
					Group: v1alpha1.Group,
					Kind:  "CloudflareTunnel",
					Name:  "other-tunnel",
				},
			},
		},
	}

	kube := fakeclient.NewClientBuilder().WithScheme(scheme).WithObjects(gwExplicit, gwImplicit, gwUnrelated).Build()
	r := &GatewayReconciler{Client: kube, Scheme: scheme}
	ctx := context.Background()

	// Exact shape emitted by AccountSweeper.emitEvent: *unstructured.Unstructured with CloudflareTunnel GVK.
	sweepObj := &unstructured.Unstructured{}
	sweepObj.SetGroupVersionKind(v1alpha1.GroupVersion.WithKind("CloudflareTunnel"))
	sweepObj.SetNamespace("apps")
	sweepObj.SetName("edge-tunnel")

	reqs := r.mapTunnelToGateways(ctx, sweepObj)
	want := []reconcile.Request{
		{NamespacedName: types.NamespacedName{Namespace: "apps", Name: "edge-tunnel"}},
		{NamespacedName: types.NamespacedName{Namespace: "apps", Name: "gw-explicit"}},
	}
	if len(reqs) != len(want) {
		t.Fatalf("mapTunnelToGateways(unstructured CloudflareTunnel) = %v, want %v", reqs, want)
	}
	seen := make(map[types.NamespacedName]bool, len(reqs))
	for _, req := range reqs {
		seen[req.NamespacedName] = true
	}
	for _, w := range want {
		if !seen[w.NamespacedName] {
			t.Fatalf("missing expected Gateway request %v in %v", w, reqs)
		}
	}

	// Unrelated unstructured kind must be ignored.
	otherKind := &unstructured.Unstructured{}
	otherKind.SetGroupVersionKind(v1alpha1.GroupVersion.WithKind("VirtualNetwork"))
	otherKind.SetNamespace("apps")
	otherKind.SetName("edge-tunnel")
	if got := r.mapTunnelToGateways(ctx, otherKind); len(got) != 0 {
		t.Fatalf("mapTunnelToGateways(VirtualNetwork) = %v, want empty", got)
	}

	// Typed CloudflareTunnel continues to work.
	typed := &v1alpha1.CloudflareTunnel{ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "edge-tunnel"}}
	if got := r.mapTunnelToGateways(ctx, typed); len(got) != 2 {
		t.Fatalf("mapTunnelToGateways(typed CloudflareTunnel) = %v, want 2 requests", got)
	}
}

// QA-2A-2 (manager wakeup): Verify that an *unstructured.Unstructured
// CloudflareTunnel event pushed onto GatewayReconciler.SweepEvents wakes the
// Gateway reconciler in envtest and triggers drift detection under DriftPolicyHold.
func TestQA2A_2_ManagerSweepUnstructuredEventWakesGateway(t *testing.T) {
	h := newManagerHarnessWith(t, func(gw *GatewayReconciler, _ *CloudflareTunnelReconciler) {
		gw.DriftPolicy = DriftPolicyHold
	})
	f := h.buildFixture(t, managerFixtureSpec{dnsMode: v1alpha1.DNSModeManaged, withAccount: true})
	defer h.deleteFixture(t, f)
	h.waitConverged(t, f)
	h.waitQuiescent(t, f, 1200*time.Millisecond)

	tunnel := h.getTunnel(t, f.tunnelKey)
	h.remote.setConfigVersion(tunnel.Status.TunnelID, tunnel.Status.ConfigVersion.Applied+5)

	sweepObj := &unstructured.Unstructured{}
	sweepObj.SetGroupVersionKind(v1alpha1.GroupVersion.WithKind("CloudflareTunnel"))
	sweepObj.SetNamespace(f.tunnelKey.Namespace)
	sweepObj.SetName(f.tunnelKey.Name)

	release := h.trace.armGate(t, "gateway")
	defer release()
	eventAt := time.Now()
	h.sweep <- event.GenericEvent{Object: sweepObj}
	stimulus := h.stimulusOf(t, "unstructured sweep GenericEvent", tunnel, eventAt, time.Now())
	release()

	h.assertEventDriven(t, "gateway", programmedRequeue, stimulus)
	h.waitFor(t, 15*time.Second, "DriftDetected=True from unstructured sweep wakeup", func() (bool, error) {
		current := h.getTunnel(t, f.tunnelKey)
		index := managerConditionIndex(current.Status.Conditions)
		drift := index[v1alpha1.CloudflareTunnelConditionDriftDetected]
		applied := index[v1alpha1.CloudflareTunnelConditionConfigApplied]
		return drift.Status == metav1.ConditionTrue && applied.Status == metav1.ConditionFalse, nil
	})
}
