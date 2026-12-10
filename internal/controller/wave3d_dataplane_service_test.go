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
	"fmt"
	"testing"
	"time"

	ginkgo "github.com/onsi/ginkgo/v2"
	gomega "github.com/onsi/gomega"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/intstr"
	"k8s.io/utils/ptr"
	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"

	v1alpha1 "github.com/isac322/flareway/api/v1alpha1"
	"github.com/isac322/flareway/internal/dataplane"
)

var _ = ginkgo.Describe("Wave 3D conformance Service transitions", func() {
	ginkgo.It("transitions LoadBalancer Services to ClusterIP and NodePort in envtest", func() {
		fixtureID := fixtureCounter.Add(1)
		namespaceName := fmt.Sprintf("wave3d-svc-%d", fixtureID)
		namespace := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: namespaceName}}
		gomega.Expect(testClient.Create(testContext, namespace)).To(gomega.Succeed())
		ginkgo.DeferCleanup(func() { _ = testClient.Delete(testContext, namespace) })

		gateway := &gatewayv1.Gateway{
			ObjectMeta: metav1.ObjectMeta{Name: "gateway", Namespace: namespaceName},
			Spec: gatewayv1.GatewaySpec{
				GatewayClassName: "missing-class",
				Listeners: []gatewayv1.Listener{{
					Name: "http", Port: 80, Protocol: gatewayv1.HTTPProtocolType,
				}},
			},
		}
		gomega.Expect(testClient.Create(testContext, gateway)).To(gomega.Succeed())

		reconciler := &GatewayReconciler{Client: testClient, Scheme: testClient.Scheme()}
		key := types.NamespacedName{Namespace: namespaceName, Name: "dataplane"}
		lb := &corev1.Service{
			ObjectMeta: metav1.ObjectMeta{Name: key.Name, Namespace: key.Namespace},
			Spec: corev1.ServiceSpec{
				Type:                          corev1.ServiceTypeLoadBalancer,
				Selector:                      map[string]string{"app": "gw"},
				AllocateLoadBalancerNodePorts: ptr.To(true),
				ExternalTrafficPolicy:         corev1.ServiceExternalTrafficPolicyLocal,
				HealthCheckNodePort:           32123,
				Ports: []corev1.ServicePort{{
					Name: "listener-0", Protocol: corev1.ProtocolTCP, Port: 80, TargetPort: intstr.FromInt32(10080), NodePort: 31234,
				}},
			},
		}
		gomega.Expect(reconcileGatewayOwnedObject(testContext, reconciler.Client, reconciler.Scheme, gateway, lb)).To(gomega.Succeed())

		// Transition LoadBalancer -> selector-less ClusterIP health Service (invalid listeners).
		clusterIP := &corev1.Service{
			ObjectMeta: metav1.ObjectMeta{Name: key.Name, Namespace: key.Namespace},
			Spec: corev1.ServiceSpec{
				Type: corev1.ServiceTypeClusterIP,
				Ports: []corev1.ServicePort{{
					Name: "health", Protocol: corev1.ProtocolTCP, Port: dataplane.EnvoyHealthPort, TargetPort: intstr.FromInt32(dataplane.EnvoyHealthPort),
				}},
			},
		}
		gomega.Eventually(func() error {
			return reconcileGatewayOwnedObject(testContext, reconciler.Client, reconciler.Scheme, gateway, clusterIP)
		}, 10*time.Second, 100*time.Millisecond).Should(gomega.Succeed())

		var current corev1.Service
		gomega.Expect(testAPIReader.Get(testContext, key, &current)).To(gomega.Succeed())
		gomega.Expect(current.Spec.Type).To(gomega.Equal(corev1.ServiceTypeClusterIP))
		gomega.Expect(current.Spec.Selector).To(gomega.BeNil())
		gomega.Expect(current.Spec.AllocateLoadBalancerNodePorts).To(gomega.BeNil())
		gomega.Expect(current.Spec.HealthCheckNodePort).To(gomega.BeZero())
		gomega.Expect(current.Spec.Ports).To(gomega.HaveLen(1))
		gomega.Expect(current.Spec.Ports[0].NodePort).To(gomega.BeZero())

		// Transition ClusterIP -> LoadBalancer -> NodePort.
		gomega.Eventually(func() error {
			return reconcileGatewayOwnedObject(testContext, reconciler.Client, reconciler.Scheme, gateway, lb.DeepCopy())
		}, 10*time.Second, 100*time.Millisecond).Should(gomega.Succeed())

		nodePort := &corev1.Service{
			ObjectMeta: metav1.ObjectMeta{Name: key.Name, Namespace: key.Namespace},
			Spec: corev1.ServiceSpec{
				Type:     corev1.ServiceTypeNodePort,
				Selector: map[string]string{"app": "gw"},
				Ports: []corev1.ServicePort{{
					Name: "listener-0", Protocol: corev1.ProtocolTCP, Port: 80, TargetPort: intstr.FromInt32(10080),
				}},
			},
		}
		gomega.Eventually(func() error {
			return reconcileGatewayOwnedObject(testContext, reconciler.Client, reconciler.Scheme, gateway, nodePort)
		}, 10*time.Second, 100*time.Millisecond).Should(gomega.Succeed())

		gomega.Expect(testAPIReader.Get(testContext, key, &current)).To(gomega.Succeed())
		gomega.Expect(current.Spec.Type).To(gomega.Equal(corev1.ServiceTypeNodePort))
		gomega.Expect(current.Spec.AllocateLoadBalancerNodePorts).To(gomega.BeNil())
		gomega.Expect(current.Spec.HealthCheckNodePort).To(gomega.BeZero())
		gomega.Expect(current.Spec.Ports[0].NodePort).To(gomega.Equal(int32(31234)))
	})
})

func TestWave3D_GatewayExceedingStatusBoundsPreservesLKG(t *testing.T) {
	h := newManagerHarness(t)
	f := h.buildFixture(t, managerFixtureSpec{
		dnsMode:     v1alpha1.DNSModeExternal,
		withAccount: true,
		mutateGateway: func(gw *gatewayv1.Gateway) {
			gw.Spec.Listeners[0].Hostname = new(gatewayv1.Hostname("*.example.com"))
		},
	})
	defer h.deleteFixture(t, f)
	h.waitConverged(t, f)

	gwKey := f.gatewayKey.String()
	h.snapshots.mu.Lock()
	lkgVersion := h.snapshots.versions[gwKey]
	h.snapshots.mu.Unlock()
	if lkgVersion == "" {
		t.Fatal("missing initial LKG xDS snapshot version")
	}
	initialTunnel := h.getTunnel(t, f.tunnelKey)
	initialRemoteVersion := initialTunnel.Status.ConfigVersion.Desired

	h.create(t, &corev1.Service{
		ObjectMeta: metav1.ObjectMeta{Name: f.serviceName, Namespace: f.namespace},
		Spec:       corev1.ServiceSpec{Ports: []corev1.ServicePort{{Port: 80, TargetPort: intstr.FromInt(8080)}}},
	})
	for chunk := range 17 {
		chunkHosts := make([]gatewayv1.Hostname, 0, 16)
		for i := range 16 {
			chunkHosts = append(chunkHosts, gatewayv1.Hostname(fmt.Sprintf("extra-%02d-%02d.example.com", chunk, i)))
		}
		h.create(t, &gatewayv1.HTTPRoute{
			ObjectMeta: metav1.ObjectMeta{Name: fmt.Sprintf("extra-%02d", chunk), Namespace: f.namespace},
			Spec: gatewayv1.HTTPRouteSpec{
				CommonRouteSpec: gatewayv1.CommonRouteSpec{
					ParentRefs: []gatewayv1.ParentReference{{Name: gatewayv1.ObjectName(f.gatewayName)}},
				},
				Hostnames: chunkHosts,
				Rules: []gatewayv1.HTTPRouteRule{{
					BackendRefs: []gatewayv1.HTTPBackendRef{{BackendRef: gatewayv1.BackendRef{
						BackendObjectReference: gatewayv1.BackendObjectReference{Name: gatewayv1.ObjectName(f.serviceName), Port: new(gatewayv1.PortNumber(80))},
					}}},
				}},
			},
		})
	}

	h.waitFor(t, 20*time.Second, "ConfigurationError demotion on tunnel bounds overflow", func() (bool, error) {
		gw := h.getGateway(t, f.gatewayKey)
		tun := h.getTunnel(t, f.tunnelKey)
		prog := meta.FindStatusCondition(gw.Status.Conditions, string(gatewayv1.GatewayConditionProgrammed))
		cfg := meta.FindStatusCondition(tun.Status.Conditions, v1alpha1.CloudflareTunnelConditionConfigApplied)
		return prog != nil && prog.Status == metav1.ConditionFalse && prog.Reason == string(gatewayv1.GatewayReasonInvalid) &&
			cfg != nil && cfg.Status == metav1.ConditionFalse && cfg.Reason == "ConfigurationError", nil
	})

	h.snapshots.mu.Lock()
	afterVersion := h.snapshots.versions[gwKey]
	h.snapshots.mu.Unlock()
	if afterVersion != lkgVersion {
		t.Fatalf("xDS snapshot version changed on bounds rejection: got %q, want LKG %q", afterVersion, lkgVersion)
	}
	afterTunnel := h.getTunnel(t, f.tunnelKey)
	if afterTunnel.Status.ConfigVersion.Desired != initialRemoteVersion {
		t.Fatalf("Cloudflare desired version changed on bounds rejection: got %d, want LKG %d", afterTunnel.Status.ConfigVersion.Desired, initialRemoteVersion)
	}
}
