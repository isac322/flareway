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
	"fmt"
	"sync"
	"testing"
	"time"

	ginkgo "github.com/onsi/ginkgo/v2"
	gomega "github.com/onsi/gomega"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/intstr"
	"k8s.io/client-go/util/retry"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller"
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
		ginkgo.DeferCleanup(func() {
			_ = client.IgnoreNotFound(testClient.Delete(testContext, &corev1.Service{
				ObjectMeta: metav1.ObjectMeta{Name: key.Name, Namespace: key.Namespace},
			}))
		})
		lb := &corev1.Service{
			ObjectMeta: metav1.ObjectMeta{Name: key.Name, Namespace: key.Namespace},
			Spec: corev1.ServiceSpec{
				Type:                          corev1.ServiceTypeLoadBalancer,
				Selector:                      map[string]string{"app": "gw"},
				AllocateLoadBalancerNodePorts: ptr.To(true),
				ExternalTrafficPolicy:         corev1.ServiceExternalTrafficPolicyLocal,
				Ports: []corev1.ServicePort{{
					Name: "listener-0", Protocol: corev1.ProtocolTCP, Port: 80, TargetPort: intstr.FromInt32(10080),
				}},
			},
		}
		gomega.Expect(reconcileGatewayOwnedObject(testContext, reconciler.Client, reconciler.Scheme, gateway, lb)).To(gomega.Succeed())

		var current corev1.Service
		gomega.Expect(testAPIReader.Get(testContext, key, &current)).To(gomega.Succeed())
		gomega.Expect(current.Spec.HealthCheckNodePort).To(gomega.BeNumerically(">", 0))
		gomega.Expect(current.Spec.Ports).To(gomega.HaveLen(1))
		gomega.Expect(current.Spec.Ports[0].NodePort).To(gomega.BeNumerically(">", 0))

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

		gomega.Expect(testAPIReader.Get(testContext, key, &current)).To(gomega.Succeed())
		reallocatedNodePort := current.Spec.Ports[0].NodePort
		gomega.Expect(reallocatedNodePort).To(gomega.BeNumerically(">", 0))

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
		gomega.Expect(current.Spec.Ports[0].NodePort).To(gomega.Equal(reallocatedNodePort))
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
	h.snapshots.setManualACK(true)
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

func TestWave3D_OversizedGatewayWithRevokedHostPublishesBoundedBlockAndPreservesDefer(t *testing.T) {
	dataObserver := &tunnelDataApplyObserver{}
	h := newManagerHarnessWith(t, func(gw *GatewayReconciler, _ *CloudflareTunnelReconciler) {
		gw.DriftPolicy = DriftPolicyHold
		dataObserver.prober, _ = gw.Prober.(*managerProber)
		dataObserver.Client = gw.Client
		gw.Client = dataObserver
	})
	f := h.buildFixture(t, managerFixtureSpec{
		dnsMode:     v1alpha1.DNSModeExternal,
		withAccount: true,
		mutateGateway: func(gw *gatewayv1.Gateway) {
			gw.Spec.Listeners = []gatewayv1.Listener{
				{Name: "healthy", Hostname: new(gatewayv1.Hostname("healthy.example.com")), Port: 80, Protocol: gatewayv1.HTTPProtocolType},
				{Name: "secret", Hostname: new(gatewayv1.Hostname("secret.example.com")), Port: 80, Protocol: gatewayv1.HTTPProtocolType},
				{Name: "bulk", Hostname: new(gatewayv1.Hostname("*.bulk.example.com")), Port: 80, Protocol: gatewayv1.HTTPProtocolType},
			}
		},
	})
	defer h.deleteFixture(t, f)

	h.create(t, &corev1.Service{
		ObjectMeta: metav1.ObjectMeta{Name: f.serviceName, Namespace: f.namespace},
		Spec:       corev1.ServiceSpec{Ports: []corev1.ServicePort{{Port: 80, TargetPort: intstr.FromInt(8080)}}},
	})
	h.create(t, &gatewayv1.HTTPRoute{
		ObjectMeta: metav1.ObjectMeta{Name: "base-route", Namespace: f.namespace},
		Spec: gatewayv1.HTTPRouteSpec{
			CommonRouteSpec: gatewayv1.CommonRouteSpec{
				ParentRefs: []gatewayv1.ParentReference{{Name: gatewayv1.ObjectName(f.gatewayName)}},
			},
			Hostnames: []gatewayv1.Hostname{"healthy.example.com", "secret.example.com"},
			Rules: []gatewayv1.HTTPRouteRule{{
				BackendRefs: []gatewayv1.HTTPBackendRef{{BackendRef: gatewayv1.BackendRef{
					BackendObjectReference: gatewayv1.BackendObjectReference{Name: gatewayv1.ObjectName(f.serviceName), Port: new(gatewayv1.PortNumber(80))},
				}}},
			}},
		},
	})
	h.waitConverged(t, f)
	hasHost := func(hostnames []v1alpha1.CloudflareTunnelHostnameStatus, target string) bool {
		for _, entry := range hostnames {
			if entry.Hostname == target {
				return true
			}
		}
		return false
	}
	h.waitFor(t, 15*time.Second, "initial tunnel status hostnames recorded", func() (bool, error) {
		tun := h.getTunnel(t, f.tunnelKey)
		return tun.Status.ConfigVersion.Applied > 0 &&
			hasHost(tun.Status.Hostnames, "healthy.example.com") &&
			hasHost(tun.Status.Hostnames, "secret.example.com"), nil
	})

	convergedTunnel := h.getTunnel(t, f.tunnelKey)
	baselineVersion := convergedTunnel.Status.ConfigVersion.Applied
	gwKey := f.gatewayKey.String()
	h.snapshots.mu.Lock()
	lkgVersion := h.snapshots.versions[gwKey]
	h.snapshots.mu.Unlock()
	h.snapshots.setManualACK(true)

	// Inject out-of-band remote drift so DriftPolicyHold defers remote writes.
	h.remote.mu.Lock()
	drifted := h.remote.configs[convergedTunnel.Status.TunnelID]
	drifted.Version = baselineVersion + 5
	h.remote.configs[convergedTunnel.Status.TunnelID] = drifted
	h.remote.mu.Unlock()

	// Remove the secret listener/host while keeping healthy.example.com and
	// overflowing >256 hosts on *.bulk.example.com.
	updateGateway := func(mutate func(*gatewayv1.Gateway)) {
		t.Helper()
		if err := retry.RetryOnConflict(retry.DefaultRetry, func() error {
			curGW := h.getGateway(t, f.gatewayKey)
			mutate(curGW)
			return h.direct.Update(h.ctx, curGW)
		}); err != nil {
			t.Fatal(err)
		}
	}
	updateGateway(func(gw *gatewayv1.Gateway) {
		gw.Spec.Listeners = []gatewayv1.Listener{
			{Name: "healthy", Hostname: new(gatewayv1.Hostname("healthy.example.com")), Port: 80, Protocol: gatewayv1.HTTPProtocolType},
			{Name: "bulk", Hostname: new(gatewayv1.Hostname("*.bulk.example.com")), Port: 80, Protocol: gatewayv1.HTTPProtocolType},
		}
	})
	for chunk := range 17 {
		chunkHosts := make([]gatewayv1.Hostname, 0, 16)
		for i := range 16 {
			chunkHosts = append(chunkHosts, gatewayv1.Hostname(fmt.Sprintf("extra-%02d-%02d.bulk.example.com", chunk, i)))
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

	// While held by DriftPolicyHold: Envoy snapshot updates to bounded set,
	// ConfigApplied=False(ConfigurationError), and tunnel.Status.Hostnames preserves secret.example.com.
	h.waitFor(t, 20*time.Second, "bounded snapshot published while remote push deferred", func() (bool, error) {
		gw := h.getGateway(t, f.gatewayKey)
		tun := h.getTunnel(t, f.tunnelKey)
		prog := meta.FindStatusCondition(gw.Status.Conditions, string(gatewayv1.GatewayConditionProgrammed))
		cfg := meta.FindStatusCondition(tun.Status.Conditions, v1alpha1.CloudflareTunnelConditionConfigApplied)
		h.snapshots.mu.Lock()
		curSnapVersion := h.snapshots.versions[gwKey]
		h.snapshots.mu.Unlock()
		return prog != nil && prog.Status == metav1.ConditionFalse && prog.Reason == string(gatewayv1.GatewayReasonInvalid) &&
			cfg != nil && cfg.Status == metav1.ConditionFalse && cfg.Reason == "ConfigurationError" &&
			curSnapVersion != "" && curSnapVersion != lkgVersion, nil
	})
	deferredTunnel := h.getTunnel(t, f.tunnelKey)
	if !hasHost(deferredTunnel.Status.Hostnames, "secret.example.com") {
		t.Fatalf("tunnel.Status.Hostnames overwrote secret.example.com before deferred remote push succeeded: %#v", deferredTunnel.Status.Hostnames)
	}

	// Clear remote drift while holding Pod /config on baselineVersion (and not ACKing
	// the new snapshot): Cloudflare remote Desired advances, but ConfigVersion.Applied
	// and tunnel.Status.Hostnames still preserve secret.example.com until convergence.
	h.prober.set(true, func() int64 { return baselineVersion })
	h.remote.mu.Lock()
	restored := h.remote.configs[convergedTunnel.Status.TunnelID]
	restored.Version = baselineVersion
	h.remote.configs[convergedTunnel.Status.TunnelID] = restored
	h.remote.mu.Unlock()

	updateGateway(func(gw *gatewayv1.Gateway) {
		if gw.Annotations == nil {
			gw.Annotations = map[string]string{}
		}
		gw.Annotations["test.flareway.bhyoo.com/retrigger"] = "1"
	})

	h.waitFor(t, 20*time.Second, "remote Desired advances while un-converged hostnames preserve secret.example.com", func() (bool, error) {
		tun := h.getTunnel(t, f.tunnelKey)
		return tun.Status.ConfigVersion.Desired > convergedTunnel.Status.ConfigVersion.Desired, nil
	})
	preConvergenceTunnel := h.getTunnel(t, f.tunnelKey)
	if preConvergenceTunnel.Status.ConfigVersion.Applied != baselineVersion {
		t.Fatalf("ConfigVersion.Applied advanced before dataplane convergence: got %d, want %d", preConvergenceTunnel.Status.ConfigVersion.Applied, baselineVersion)
	}
	if !hasHost(preConvergenceTunnel.Status.Hostnames, "secret.example.com") {
		t.Fatalf("tunnel.Status.Hostnames dropped secret.example.com before Envoy and cloudflared converged: %#v", preConvergenceTunnel.Status.Hostnames)
	}

	// Advance Pod /config to Desired while still withholding Envoy xDS ACK, and
	// trigger a manager reconcile pass: ConfigVersion.Applied and
	// tunnel.Status.Hostnames must still preserve secret.example.com until Envoy
	// ACKs the bounded snapshot as well.
	h.prober.set(true, h.liveConfigVersionFn(f))
	proberEpoch := h.prober.currentEpoch()
	updateGateway(func(gw *gatewayv1.Gateway) {
		if gw.Annotations == nil {
			gw.Annotations = map[string]string{}
		}
		gw.Annotations["test.flareway.bhyoo.com/retrigger"] = "2"
	})
	h.waitFor(t, 20*time.Second, "manager reconcile completes with Pod /config converged and Envoy ACK withheld", func() (bool, error) {
		for _, entry := range h.trace.snapshot("gateway") {
			if !entry.ResultSeen || entry.Result != managerResultRateLimited {
				continue
			}
			probeSeq, ok := h.prober.observedSeqAtLeast(entry.ID, proberEpoch)
			if !ok || dataObserver.lastSeqForID(entry.ID) <= probeSeq {
				continue
			}
			for _, read := range entry.Reads {
				if read.Kind == "Gateway" && read.Key == f.gatewayKey {
					return true, nil
				}
			}
		}
		return false, nil
	})
	preACKTunnel := h.getTunnel(t, f.tunnelKey)
	if preACKTunnel.Status.ConfigVersion.Applied != baselineVersion {
		t.Fatalf("ConfigVersion.Applied advanced before Envoy ACK: got %d, want %d", preACKTunnel.Status.ConfigVersion.Applied, baselineVersion)
	}
	if !hasHost(preACKTunnel.Status.Hostnames, "secret.example.com") {
		t.Fatalf("tunnel.Status.Hostnames dropped secret.example.com before Envoy ACK: %#v", preACKTunnel.Status.Hostnames)
	}

	// Acknowledge Envoy snapshot now that Pod /config == Desired: both gates
	// converge, so ConfigVersion.Applied advances and tunnel.Status.Hostnames
	// updates to omit secret.example.com.
	h.snapshots.ack(gwKey)
	updateGateway(func(gw *gatewayv1.Gateway) {
		if gw.Annotations == nil {
			gw.Annotations = map[string]string{}
		}
		gw.Annotations["test.flareway.bhyoo.com/retrigger"] = "3"
	})

	h.waitFor(t, 20*time.Second, "bounded status written once remote push, Envoy, and cloudflared converge", func() (bool, error) {
		tun := h.getTunnel(t, f.tunnelKey)
		if tun.Status.ConfigVersion.Applied != tun.Status.ConfigVersion.Desired || tun.Status.ConfigVersion.Applied <= baselineVersion {
			return false, nil
		}
		if hasHost(tun.Status.Hostnames, "secret.example.com") || !hasHost(tun.Status.Hostnames, "healthy.example.com") {
			return false, nil
		}
		cfg := meta.FindStatusCondition(tun.Status.Conditions, v1alpha1.CloudflareTunnelConditionConfigApplied)
		return cfg != nil && cfg.Status == metav1.ConditionFalse && cfg.Reason == "ConfigurationError", nil
	})
}

type tunnelDataApplyObserver struct {
	client.Client
	prober         *managerProber
	mu             sync.Mutex
	lastAppliedSeq map[types.UID]int64
}

func (c *tunnelDataApplyObserver) Status() client.SubResourceWriter {
	return &tunnelDataApplyStatusWriter{SubResourceWriter: c.Client.Status(), observer: c}
}

func (c *tunnelDataApplyObserver) lastSeqForID(id types.UID) int64 {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.lastAppliedSeq[id]
}

type tunnelDataApplyStatusWriter struct {
	client.SubResourceWriter
	observer *tunnelDataApplyObserver
}

func (w *tunnelDataApplyStatusWriter) Apply(ctx context.Context, obj runtime.ApplyConfiguration, opts ...client.SubResourceApplyOption) error {
	err := w.SubResourceWriter.Apply(ctx, obj, opts...)
	if err == nil {
		var applyOpts client.SubResourceApplyOptions
		applyOpts.ApplyOpts(opts)
		if applyOpts.FieldManager == gatewayFieldManager && w.observer.prober != nil {
			if id := controller.ReconcileIDFromContext(ctx); id != "" {
				seq := w.observer.prober.nextOrder()
				w.observer.mu.Lock()
				if w.observer.lastAppliedSeq == nil {
					w.observer.lastAppliedSeq = map[types.UID]int64{}
				}
				w.observer.lastAppliedSeq[id] = seq
				w.observer.mu.Unlock()
			}
		}
	}
	return err
}
