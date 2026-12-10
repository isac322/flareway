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
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	ginkgo "github.com/onsi/ginkgo/v2"
	gomega "github.com/onsi/gomega"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"
	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"

	v1alpha1 "github.com/isac322/flareway/api/v1alpha1"
	"github.com/isac322/flareway/internal/dataplane"
	"github.com/isac322/flareway/internal/gatewayapi"
	"github.com/isac322/flareway/internal/ir"
	"github.com/isac322/flareway/test/envtesthelpers"
)

var _ = ginkgo.Describe("Dataplane native sidecar SSA migration", func() {
	var namespaceName, className string
	var gatewayKey, deploymentKey types.NamespacedName

	ginkgo.BeforeEach(func() {
		fixtureID := fixtureCounter.Add(1)
		namespaceName = fmt.Sprintf("gateway-native-sidecar-%d", fixtureID)
		className = fmt.Sprintf("native-sidecar-unmanaged-%d", fixtureID)
		gatewayKey = types.NamespacedName{Namespace: namespaceName, Name: "gateway"}
		deploymentKey = types.NamespacedName{Namespace: namespaceName, Name: "dataplane-ssa"}
		gomega.Expect(client.IgnoreAlreadyExists(testClient.Create(testContext, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: dataplane.DefaultOperatorNamespace}}))).To(gomega.Succeed())
		gomega.Expect(testClient.Create(testContext, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: namespaceName}})).To(gomega.Succeed())
	})

	ginkgo.AfterEach(func() {
		gomega.Expect(client.IgnoreNotFound(testClient.Delete(context.Background(), &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: namespaceName}}))).To(gomega.Succeed())
	})

	ginkgo.It("migrates a legacy sibling-container Deployment to native sidecars via SSA and prunes dns when private listeners are removed", func() {
		// Use a dedicated fixture object name ("dataplane-ssa") distinct from
		// dataplane.ResourceName so the background GatewayReconciler's retraction
		// path never touches this test's Deployment or NetworkPolicy.
		gateway := httpGateway(gatewayKey, className)
		gomega.Expect(testClient.Create(testContext, gateway)).To(gomega.Succeed())

		privIR := &ir.Gateway{
			Key: gatewayKey,
			UID: gateway.UID,
			Listeners: []ir.Listener{{
				Name: "priv", Hostname: "admin.internal.example", Port: 443, EnvoyPort: 443,
				Protocol: "HTTPS", Exposure: ir.ExposurePrivate, Binding: ir.ListenerBindingLoopback,
			}},
		}
		desiredPriv := dataplane.BuildDeployment(privIR, nil, "boot", "hash-priv")
		desiredPriv.SetName(deploymentKey.Name)
		// Simulate pre-Option-A Deployment with sibling containers and 90s grace period.
		legacy := desiredPriv.DeepCopy()
		legacy.Spec.Template.Spec.Containers = append([]corev1.Container{}, desiredPriv.Spec.Template.Spec.Containers...)
		for _, ic := range desiredPriv.Spec.Template.Spec.InitContainers {
			c := *ic.DeepCopy()
			c.RestartPolicy = nil
			legacy.Spec.Template.Spec.Containers = append(legacy.Spec.Template.Spec.Containers, c)
		}
		legacy.Spec.Template.Spec.InitContainers = nil
		legacy.Spec.Template.Spec.TerminationGracePeriodSeconds = ptr.To[int64](90)
		gomega.Expect(testClient.Create(testContext, legacy, client.FieldOwner(gatewayFieldManager))).To(gomega.Succeed())

		// Reconcile private Deployment and NetworkPolicy via SSA: moves [dns, envoy] into InitContainers
		// without exposing TCP 8181 in NetworkPolicy.
		gomega.Eventually(func() error {
			return reconcileGatewayOwnedObject(testContext, testClient, testClient.Scheme(), gateway, desiredPriv.DeepCopy())
		}, 10*time.Second, 100*time.Millisecond).Should(gomega.Succeed())
		privNP := dataplane.BuildNetworkPolicy(privIR, nil, dataplane.DefaultOperatorNamespace)
		privNP.SetName(deploymentKey.Name)
		gomega.Eventually(func() error {
			return reconcileGatewayOwnedObject(testContext, testClient, testClient.Scheme(), gateway, privNP.DeepCopy())
		}, 10*time.Second, 100*time.Millisecond).Should(gomega.Succeed())

		var upgraded appsv1.Deployment
		gomega.Expect(testAPIReader.Get(testContext, deploymentKey, &upgraded)).To(gomega.Succeed())
		gomega.Expect(upgraded.Spec.Template.Spec.InitContainers).To(gomega.HaveLen(2))
		gomega.Expect([]string{upgraded.Spec.Template.Spec.InitContainers[0].Name, upgraded.Spec.Template.Spec.InitContainers[1].Name}).To(gomega.Equal([]string{"dns", "envoy"}))
		gomega.Expect(upgraded.Spec.Template.Spec.Containers).To(gomega.HaveLen(1))
		gomega.Expect(upgraded.Spec.Template.Spec.Containers[0].Name).To(gomega.Equal("cloudflared"))
		gomega.Expect(upgraded.Spec.Template.Spec.TerminationGracePeriodSeconds).To(gomega.Equal(ptr.To[int64](105)))

		var sharedNP networkingv1.NetworkPolicy
		gomega.Expect(testAPIReader.Get(testContext, deploymentKey, &sharedNP)).To(gomega.Succeed())
		for _, rule := range sharedNP.Spec.Ingress {
			for _, p := range rule.Ports {
				if p.Port != nil && p.Port.IntVal == dataplane.PrivateDNSReadyPort {
					ginkgo.Fail("NetworkPolicy must not expose port 8181")
				}
			}
		}

		// Verify CreateDataplanePods persists InitContainerStatuses to the API server.
		createdPods, err := envtesthelpers.CreateDataplanePods(testContext, testClient, &upgraded, 1)
		gomega.Expect(err).NotTo(gomega.HaveOccurred())
		gomega.Expect(createdPods).To(gomega.HaveLen(1))
		var persistedPod corev1.Pod
		gomega.Expect(testAPIReader.Get(testContext, client.ObjectKeyFromObject(&createdPods[0]), &persistedPod)).To(gomega.Succeed())
		gomega.Expect(persistedPod.Status.InitContainerStatuses).To(gomega.HaveLen(2))
		gomega.Expect(persistedPod.Status.InitContainerStatuses[0].Ready).To(gomega.BeTrue())
		gomega.Expect(persistedPod.Status.InitContainerStatuses[0].Started).To(gomega.Equal(ptr.To(true)))
		gomega.Expect(persistedPod.Status.ContainerStatuses).To(gomega.HaveLen(1))

		// Switch to public-only IR: dns is pruned from InitContainers and 8181 from NetworkPolicy.
		pubIR := &ir.Gateway{
			Key: gatewayKey,
			UID: gateway.UID,
			Listeners: []ir.Listener{{
				Name: "http", Hostname: "edge.example.com", Port: 80, EnvoyPort: 18080,
				Protocol: "HTTP", Exposure: ir.ExposurePublic,
			}},
		}
		desiredPub := dataplane.BuildDeployment(pubIR, nil, "boot", "hash-pub")
		desiredPub.SetName(deploymentKey.Name)
		gomega.Eventually(func() error {
			return reconcileGatewayOwnedObject(testContext, testClient, testClient.Scheme(), gateway, desiredPub.DeepCopy())
		}, 10*time.Second, 100*time.Millisecond).Should(gomega.Succeed())
		pubNP := dataplane.BuildNetworkPolicy(pubIR, nil, dataplane.DefaultOperatorNamespace)
		pubNP.SetName(deploymentKey.Name)
		gomega.Eventually(func() error {
			return reconcileGatewayOwnedObject(testContext, testClient, testClient.Scheme(), gateway, pubNP.DeepCopy())
		}, 10*time.Second, 100*time.Millisecond).Should(gomega.Succeed())

		var pruned appsv1.Deployment
		gomega.Expect(testAPIReader.Get(testContext, deploymentKey, &pruned)).To(gomega.Succeed())
		gomega.Expect(pruned.Spec.Template.Spec.InitContainers).To(gomega.HaveLen(1))
		gomega.Expect(pruned.Spec.Template.Spec.InitContainers[0].Name).To(gomega.Equal("envoy"))

		var np networkingv1.NetworkPolicy
		gomega.Expect(testAPIReader.Get(testContext, deploymentKey, &np)).To(gomega.Succeed())
		for _, rule := range np.Spec.Ingress {
			for _, p := range rule.Ports {
				if p.Port != nil && p.Port.IntVal == dataplane.PrivateDNSReadyPort {
					ginkgo.Fail("port 8181 remained in public-only NetworkPolicy")
				}
			}
		}
	})
})

func setupCloudflareXDSEnvNamespace(t *testing.T, h *xdsEnvHarness, suffix string, createClass bool) (types.NamespacedName, string, string) {
	t.Helper()
	ns := "ns-sidecar-" + suffix
	gwName := "edge-" + suffix
	acctName := "acct-" + suffix
	cfgName := "cfg-" + suffix
	className := "cls-" + suffix
	secName := "cf-token"
	create := func(obj client.Object) {
		t.Helper()
		if err := h.direct.Create(h.ctx, obj); err != nil {
			t.Fatal(err)
		}
	}
	create(&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: ns}})
	create(&corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Name: secName, Namespace: ns},
		Data:       map[string][]byte{"token": []byte("tok")},
	})
	create(&v1alpha1.CloudflareAccount{
		ObjectMeta: metav1.ObjectMeta{Name: acctName},
		Spec: v1alpha1.CloudflareAccountSpec{
			AccountID: "0123456789abcdef0123456789abcdef",
			Credentials: v1alpha1.CloudflareAccountCredentials{
				APITokenSecretRef: v1alpha1.NamespacedSecretKeyReference{
					Name: secName, Namespace: ns, Key: "token",
				},
			},
			Grants: []v1alpha1.CloudflareAccountGrant{{
				NamespaceSelector:    metav1.LabelSelector{},
				Hostnames:            []string{"*"},
				Zones:                []string{"*"},
				Exposures:            []v1alpha1.Exposure{v1alpha1.ExposurePublic},
				UnprotectedHostnames: []string{"*"},
			}},
		},
	})
	seedAccountVerified(t, h, acctName)
	create(&v1alpha1.GatewayClassConfig{
		ObjectMeta: metav1.ObjectMeta{Name: cfgName},
		Spec: v1alpha1.GatewayClassConfigSpec{
			AccountRef: &corev1.LocalObjectReference{Name: acctName},
			DNS:        v1alpha1.GatewayClassDNSConfig{Mode: v1alpha1.DNSModeExternal},
		},
	})
	if createClass {
		group := gatewayv1.Group(v1alpha1.Group)
		kind := gatewayv1.Kind("GatewayClassConfig")
		create(&gatewayv1.GatewayClass{
			ObjectMeta: metav1.ObjectMeta{Name: className},
			Spec: gatewayv1.GatewayClassSpec{
				ControllerName: gatewayapi.ControllerName,
				ParametersRef:  &gatewayv1.ParametersReference{Group: group, Kind: kind, Name: cfgName},
			},
		})
	}
	return types.NamespacedName{Namespace: ns, Name: gwName}, className, cfgName
}

func TestGatewaySSAUpgradeToNativeSidecars(t *testing.T) {
	h := newXDSEnvHarness(t)
	gwKey, className, cfgName := setupCloudflareXDSEnvNamespace(t, h, "ssa", false)
	deployKey := types.NamespacedName{
		Namespace: gwKey.Namespace,
		Name:      dataplane.ResourceName(&ir.Gateway{Key: gwKey}),
	}

	legacy := legacySiblingDeployment(t, h, gwKey, className)
	if err := h.direct.Create(h.ctx, legacy, client.FieldOwner(gatewayFieldManager)); err != nil {
		t.Fatal(err)
	}
	createNativeSidecarGatewayClass(t, h, className, cfgName)
	h.waitFor(15*time.Second, "GatewayReconciler upgrades legacy Deployment to native sidecar initContainers", func() (bool, error) {
		var dep appsv1.Deployment
		if err := h.direct.Get(h.ctx, deployKey, &dep); err != nil {
			return false, err
		}
		if len(dep.Spec.Template.Spec.InitContainers) != 1 || dep.Spec.Template.Spec.InitContainers[0].Name != "envoy" {
			return false, nil
		}
		if dep.Spec.Template.Spec.InitContainers[0].RestartPolicy == nil || *dep.Spec.Template.Spec.InitContainers[0].RestartPolicy != corev1.ContainerRestartPolicyAlways {
			return false, nil
		}
		if len(dep.Spec.Template.Spec.Containers) != 1 || dep.Spec.Template.Spec.Containers[0].Name != "cloudflared" {
			return false, nil
		}
		return dep.Spec.Template.Spec.TerminationGracePeriodSeconds != nil && *dep.Spec.Template.Spec.TerminationGracePeriodSeconds == 105, nil
	})

	// Switching GatewayClassConfig to ConformanceMode must prune InitContainers back to empty.
	var cfg v1alpha1.GatewayClassConfig
	if err := h.direct.Get(h.ctx, types.NamespacedName{Name: cfgName}, &cfg); err != nil {
		t.Fatal(err)
	}
	cfg.Spec.ConformanceMode = true
	cfg.Spec.AccountRef = nil
	cfg.Spec.Conformance.ServiceType = corev1.ServiceTypeClusterIP
	if err := h.direct.Update(h.ctx, &cfg); err != nil {
		t.Fatal(err)
	}
	h.waitFor(15*time.Second, "GatewayReconciler prunes initContainers in ConformanceMode", func() (bool, error) {
		var dep appsv1.Deployment
		if err := h.direct.Get(h.ctx, deployKey, &dep); err != nil {
			return false, err
		}
		if len(dep.Spec.Template.Spec.InitContainers) != 0 {
			return false, nil
		}
		if len(dep.Spec.Template.Spec.Containers) != 1 || dep.Spec.Template.Spec.Containers[0].Name != "envoy" {
			return false, nil
		}
		return dep.Spec.Template.Spec.TerminationGracePeriodSeconds != nil && *dep.Spec.Template.Spec.TerminationGracePeriodSeconds == 90, nil
	})
}

// TestGatewaySSAUpgradeFoldsCoexistingUpdateOwnership covers a dataplane
// Deployment created before v0.3.0: Create recorded an Update managedFields
// entry for the Gateway field manager and later reconciles added a separate
// Apply entry. The Update entry kept owning containers[name="envoy"] and every
// Create-time field, so moving envoy into initContainers produced a duplicate
// container name and the API server rejected the apply as Invalid.
func TestGatewaySSAUpgradeFoldsCoexistingUpdateOwnership(t *testing.T) {
	h := newXDSEnvHarness(t)
	gwKey, className, cfgName := setupCloudflareXDSEnvNamespace(t, h, "coexist", false)
	deployKey := types.NamespacedName{
		Namespace: gwKey.Namespace,
		Name:      dataplane.ResourceName(&ir.Gateway{Key: gwKey}),
	}
	const pinnedAnnotation = "flareway.test/create-only"

	legacy := legacySiblingDeployment(t, h, gwKey, className)
	created := legacy.DeepCopy()
	if created.Spec.Template.Annotations == nil {
		created.Spec.Template.Annotations = map[string]string{}
	}
	created.Spec.Template.Annotations[pinnedAnnotation] = "pinned"
	if err := h.direct.Create(h.ctx, created, client.FieldOwner(gatewayFieldManager)); err != nil {
		t.Fatal(err)
	}
	// An earlier controller then applied without migrating the Create-time
	// entry, so both entries coexist and only the Update entry owns the
	// annotation the applied configuration no longer carries.
	if err := applyObject(h.ctx, h.direct, h.direct.Scheme(), legacy.DeepCopy(), client.FieldOwner(gatewayFieldManager), client.ForceOwnership); err != nil {
		t.Fatal(err)
	}
	var seeded appsv1.Deployment
	if err := h.direct.Get(h.ctx, deployKey, &seeded); err != nil {
		t.Fatal(err)
	}
	if got := gatewayFieldManagerOperations(&seeded); !reflect.DeepEqual(got, []metav1.ManagedFieldsOperationType{metav1.ManagedFieldsOperationApply, metav1.ManagedFieldsOperationUpdate}) {
		t.Fatalf("seeded managedFields operations for %s = %v, want Update and Apply", gatewayFieldManager, got)
	}
	if seeded.Spec.Template.Annotations[pinnedAnnotation] != "pinned" {
		t.Fatalf("seeded Deployment lost the Update-owned annotation %q", pinnedAnnotation)
	}

	createNativeSidecarGatewayClass(t, h, className, cfgName)

	h.waitFor(15*time.Second, "GatewayReconciler folds the legacy Update entry and moves envoy to initContainers", func() (bool, error) {
		var dep appsv1.Deployment
		if err := h.direct.Get(h.ctx, deployKey, &dep); err != nil {
			return false, err
		}
		pod := dep.Spec.Template.Spec
		if len(pod.InitContainers) != 1 || pod.InitContainers[0].Name != "envoy" {
			return false, nil
		}
		if len(pod.Containers) != 1 || pod.Containers[0].Name != "cloudflared" {
			return false, nil
		}
		if pod.TerminationGracePeriodSeconds == nil || *pod.TerminationGracePeriodSeconds != 105 {
			return false, nil
		}
		if _, pinned := dep.Spec.Template.Annotations[pinnedAnnotation]; pinned {
			return false, nil
		}
		return reflect.DeepEqual(gatewayFieldManagerOperations(&dep), []metav1.ManagedFieldsOperationType{metav1.ManagedFieldsOperationApply}), nil
	})

	// The rejected apply wedged the Gateway at Programmed=False; once the
	// Deployment converges, a connected dataplane Pod makes it Programmed again.
	useTunnelConfigProber(h, gwKey)
	pod := createDataplanePod(t, h, gwKey, "dp-ready", corev1.PodRunning, "10.10.0.1", corev1.ConditionTrue)
	stop := h.connectEnvoyStream(t, gwKey, pod.UID, true)
	defer stop()
	h.waitFor(15*time.Second, "Gateway Programmed=True for its current generation", func() (bool, error) {
		var gw gatewayv1.Gateway
		if err := h.direct.Get(h.ctx, gwKey, &gw); err != nil {
			return false, err
		}
		cond := meta.FindStatusCondition(gw.Status.Conditions, string(gatewayv1.GatewayConditionProgrammed))
		return cond != nil && cond.Status == metav1.ConditionTrue && cond.ObservedGeneration == gw.Generation, nil
	})
}

// useTunnelConfigProber makes the harness report the Gateway tunnel's remote
// configuration version as applied by connected connectors.
func useTunnelConfigProber(h *xdsEnvHarness, gwKey types.NamespacedName) {
	h.prober.set(true, func() int64 {
		var tun v1alpha1.CloudflareTunnel
		if err := h.direct.Get(h.ctx, gwKey, &tun); err != nil {
			return -1
		}
		return h.remote.configVersion(tun.Status.TunnelID)
	})
}

// createDataplanePod creates a dataplane Pod for the Gateway and sets its
// phase, Pod IP, and readiness.
func createDataplanePod(t *testing.T, h *xdsEnvHarness, gwKey types.NamespacedName, name string, phase corev1.PodPhase, ip string, ready corev1.ConditionStatus) *corev1.Pod {
	t.Helper()
	p := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Name:      name,
			Namespace: gwKey.Namespace,
			Labels:    map[string]string{"app.kubernetes.io/name": "flareway-gateway", dataplane.StandardGatewayLabelKey: gwKey.Name},
		},
		Spec: corev1.PodSpec{Containers: []corev1.Container{{Name: "cloudflared", Image: "example.invalid/cloudflared"}}},
	}
	if err := h.direct.Create(h.ctx, p); err != nil {
		t.Fatal(err)
	}
	p.Status.Phase = phase
	p.Status.PodIP = ip
	p.Status.Conditions = []corev1.PodCondition{{Type: corev1.PodReady, Status: ready}}
	if err := h.direct.Status().Update(h.ctx, p); err != nil {
		t.Fatal(err)
	}
	return p
}

// legacySiblingDeployment creates the Gateway and returns the pre-v0.7.0
// Cloudflare-mode dataplane Deployment it owned, not yet created: every
// container, envoy included, is a regular sibling container with a 90s grace
// period. The Gateway is created before its GatewayClass so the reconciler
// does not run until the caller seeds the Deployment.
func legacySiblingDeployment(t *testing.T, h *xdsEnvHarness, gwKey types.NamespacedName, className string) *appsv1.Deployment {
	t.Helper()
	hostname := gatewayv1.Hostname("edge.example.com")
	gw := &gatewayv1.Gateway{
		ObjectMeta: metav1.ObjectMeta{Name: gwKey.Name, Namespace: gwKey.Namespace},
		Spec: gatewayv1.GatewaySpec{
			GatewayClassName: gatewayv1.ObjectName(className),
			Listeners: []gatewayv1.Listener{{
				Name: "http", Hostname: &hostname, Port: 80, Protocol: gatewayv1.HTTPProtocolType,
			}},
		},
	}
	if err := h.direct.Create(h.ctx, gw); err != nil {
		t.Fatal(err)
	}

	desired := dataplane.BuildDeployment(&ir.Gateway{
		Key: gwKey,
		UID: gw.UID,
		Listeners: []ir.Listener{{
			Name: "http", Hostname: "edge.example.com", Port: 80, EnvoyPort: 18080,
			Protocol: "HTTP", Exposure: ir.ExposurePublic,
		}},
	}, nil, "boot", "hash-legacy")
	legacy := desired.DeepCopy()
	legacy.Spec.Template.Spec.Containers = append([]corev1.Container{}, desired.Spec.Template.Spec.Containers...)
	for _, ic := range desired.Spec.Template.Spec.InitContainers {
		c := *ic.DeepCopy()
		c.RestartPolicy = nil
		legacy.Spec.Template.Spec.Containers = append(legacy.Spec.Template.Spec.Containers, c)
	}
	legacy.Spec.Template.Spec.InitContainers = nil
	legacy.Spec.Template.Spec.TerminationGracePeriodSeconds = ptr.To[int64](90)
	if err := controllerutil.SetControllerReference(gw, legacy, h.direct.Scheme()); err != nil {
		t.Fatal(err)
	}
	return legacy
}

// createNativeSidecarGatewayClass creates the GatewayClass that lets
// GatewayReconciler reconcile the seeded Gateway.
func createNativeSidecarGatewayClass(t *testing.T, h *xdsEnvHarness, className, cfgName string) {
	t.Helper()
	group := gatewayv1.Group(v1alpha1.Group)
	kind := gatewayv1.Kind("GatewayClassConfig")
	if err := h.direct.Create(h.ctx, &gatewayv1.GatewayClass{
		ObjectMeta: metav1.ObjectMeta{Name: className},
		Spec: gatewayv1.GatewayClassSpec{
			ControllerName: gatewayapi.ControllerName,
			ParametersRef:  &gatewayv1.ParametersReference{Group: group, Kind: kind, Name: cfgName},
		},
	}); err != nil {
		t.Fatal(err)
	}
}

// gatewayFieldManagerOperations lists, sorted, the operations of the Gateway
// field manager's main-resource managedFields entries.
func gatewayFieldManagerOperations(object client.Object) []metav1.ManagedFieldsOperationType {
	var operations []metav1.ManagedFieldsOperationType
	for _, entry := range object.GetManagedFields() {
		if entry.Manager == gatewayFieldManager && entry.Subresource == "" {
			operations = append(operations, entry.Operation)
		}
	}
	slices.Sort(operations)
	return operations
}

func TestGatewayPendingInitPodBlocksProgrammed(t *testing.T) {
	h := newXDSEnvHarness(t)
	gwKey, className, _ := setupCloudflareXDSEnvNamespace(t, h, "pending", true)
	hostname := gatewayv1.Hostname("pending.example.com")
	if err := h.direct.Create(h.ctx, &gatewayv1.Gateway{
		ObjectMeta: metav1.ObjectMeta{Name: gwKey.Name, Namespace: gwKey.Namespace},
		Spec: gatewayv1.GatewaySpec{
			GatewayClassName: gatewayv1.ObjectName(className),
			Listeners: []gatewayv1.Listener{{
				Name: "http", Hostname: &hostname, Port: 80, Protocol: gatewayv1.HTTPProtocolType,
			}},
		},
	}); err != nil {
		t.Fatal(err)
	}
	useTunnelConfigProber(h, gwKey)

	createPod := func(name string, phase corev1.PodPhase, ip string, ready corev1.ConditionStatus) *corev1.Pod {
		return createDataplanePod(t, h, gwKey, name, phase, ip, ready)
	}

	readyPod := createPod("dp-ready", corev1.PodRunning, "10.10.0.1", corev1.ConditionTrue)
	stopReady := h.connectEnvoyStream(t, gwKey, readyPod.UID, true)
	defer stopReady()
	h.waitFor(15*time.Second, "1/1 ready Pod Programmed=True", func() (bool, error) {
		var gw gatewayv1.Gateway
		if err := h.direct.Get(h.ctx, gwKey, &gw); err != nil {
			return false, err
		}
		cond := meta.FindStatusCondition(gw.Status.Conditions, string(gatewayv1.GatewayConditionProgrammed))
		return cond != nil && cond.Status == metav1.ConditionTrue, nil
	})

	// Surge Pod in PodPending phase with an assigned PodIP (native sidecar initContainer warming
	// before cloudflared starts) must keep Gateway Programmed=False until it ACKs xDS.
	pendingPod := createPod("dp-pending-init", corev1.PodPending, "10.10.0.2", corev1.ConditionFalse)
	h.waitFor(15*time.Second, "Pending Pod with PodIP drops Programmed to False", func() (bool, error) {
		var gw gatewayv1.Gateway
		if err := h.direct.Get(h.ctx, gwKey, &gw); err != nil {
			return false, err
		}
		cond := meta.FindStatusCondition(gw.Status.Conditions, string(gatewayv1.GatewayConditionProgrammed))
		return cond != nil && cond.Status == metav1.ConditionFalse && strings.Contains(cond.Message, "1/2 dataplane Pod(s) connected"), nil
	})

	// Once the pending init Pod's Envoy stream ACKs xDS and Pod reaches Running/Ready, Programmed returns to True.
	stopPending := h.connectEnvoyStream(t, gwKey, pendingPod.UID, true)
	defer stopPending()
	pendingPod.Status.Phase = corev1.PodRunning
	pendingPod.Status.Conditions = []corev1.PodCondition{{Type: corev1.PodReady, Status: corev1.ConditionTrue}}
	if err := h.direct.Status().Update(h.ctx, pendingPod); err != nil {
		t.Fatal(err)
	}
	h.waitFor(15*time.Second, "2/2 Pods converged Programmed=True", func() (bool, error) {
		var gw gatewayv1.Gateway
		if err := h.direct.Get(h.ctx, gwKey, &gw); err != nil {
			return false, err
		}
		cond := meta.FindStatusCondition(gw.Status.Conditions, string(gatewayv1.GatewayConditionProgrammed))
		return cond != nil && cond.Status == metav1.ConditionTrue, nil
	})
}
