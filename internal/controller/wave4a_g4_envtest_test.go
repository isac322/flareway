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
	"fmt"
	"strings"
	"time"

	ginkgo "github.com/onsi/ginkgo/v2"
	gomega "github.com/onsi/gomega"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	ctrlconfig "sigs.k8s.io/controller-runtime/pkg/config"
	metricsserver "sigs.k8s.io/controller-runtime/pkg/metrics/server"
	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"

	v1alpha1 "github.com/isac322/flareway/api/v1alpha1"
	"github.com/isac322/flareway/internal/dataplane"
	"github.com/isac322/flareway/internal/gatewayapi"
	"github.com/isac322/flareway/internal/ir"
)

var _ = ginkgo.Describe("Wave 4A G4 writer-fence and standalone Access index hardening", func() {
	ginkgo.It("demotes ConfigApplied and clears stale Gateway status on UID handoff and unbind while preserving G3 AUD revocations", func() {
		direct := startIsolatedConditionsPlane()
		fixture := newTunnelConditionsFixture(direct, managedTunnelSpec())
		gatewayA, irA := fixture.createGateway()

		gatewayWriter := &GatewayReconciler{Client: direct, APIReader: direct, Scheme: direct.Scheme()}
		tunnelWriter := &CloudflareTunnelReconciler{Client: direct, APIReader: direct, Scheme: direct.Scheme()}
		now := metav1.NewTime(time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC))

		observed := fixture.live()
		gomega.Expect(gatewayWriter.patchTunnelGatewayStatus(
			testContext, irA, observed,
			v1alpha1.CloudflareTunnelConfigVersion{Desired: 5, Applied: 5, Remote: 5},
			[]v1alpha1.CloudflareTunnelHostnameStatus{{
				Hostname: "app.example.com", ProtectionDomain: "http", Guard: v1alpha1.HostnameGuardForwarding, AppliedVersion: 5,
			}},
			[]v1alpha1.CloudflareTunnelListenerStatus{{Name: "http", Exposure: v1alpha1.ExposurePublic}},
			gatewayTunnelCondition(observed, v1alpha1.CloudflareTunnelConditionConfigApplied, metav1.ConditionTrue, "Applied", "applied", now),
			gatewayTunnelCondition(observed, v1alpha1.CloudflareTunnelConditionPrivateListenerDegraded, metav1.ConditionFalse, "Loopback", "loopback", now),
			gatewayTunnelCondition(observed, v1alpha1.CloudflareTunnelConditionDriftDetected, metav1.ConditionFalse, "Synchronized", "synced", now),
		)).To(gomega.Succeed())
		gomega.Expect(gatewayWriter.updateAUDRevocationsWithGuard(
			testContext, observed, gatewayA,
			func(current *v1alpha1.CloudflareTunnel) {
				current.Status.AUDRevocationSequence = 1
				current.Status.AUDRevocations = []v1alpha1.CloudflareAUDRevocationLatch{{
					Application:     "ns/app",
					ApplicationUID:  "app-uid-1",
					Token:           1,
					LatchedAt:       now,
					BaselineVersion: 5,
				}}
			},
		)).To(gomega.Succeed())

		observed = fixture.live()
		observed.Status.ObservedDeviceSettings = &v1alpha1.CloudflareObservedDeviceSettings{AccountID: observed.Status.AccountID}
		gomega.Expect(gatewayWriter.patchTunnelGatewayData(
			testContext, irA, observed,
			observed.Status.ConfigVersion, observed.Status.Hostnames, observed.Status.Listeners,
		)).To(gomega.Succeed())

		// Promote TunnelReady + DNSReady so Ready becomes True while Gateway A holds ConfigApplied=True.
		observed = fixture.live()
		seed := tunnelOwnedStatus(observed, observed.Status.GatewayRef, observed.Status.GatewayUID, []metav1.Condition{
			tunnelCondition(v1alpha1.CloudflareTunnelConditionAccepted, metav1.ConditionTrue, "Accepted", "ok", observed.Generation, now),
			tunnelCondition(v1alpha1.CloudflareTunnelConditionTunnelReady, metav1.ConditionTrue, "Ready", "ok", observed.Generation, now),
			tunnelCondition(v1alpha1.CloudflareTunnelConditionDNSReady, metav1.ConditionTrue, "External", "ok", observed.Generation, now),
		})
		gomega.Expect(tunnelWriter.patchOwnedStatus(testContext, observed, seed, tunnelStatusClear{})).To(gomega.Succeed())
		gomega.Expect(fixture.requireCondition(v1alpha1.CloudflareTunnelConditionReady).Status).To(gomega.Equal(metav1.ConditionTrue))

		// Simulate Gateway A removed and replacement Gateway B created with a new UID (same tunnel generation!).
		gomega.Expect(direct.Delete(testContext, gatewayA)).To(gomega.Succeed())
		gatewayB := gatewayA.DeepCopy()
		gatewayB.ResourceVersion = ""
		gatewayB.UID = ""
		gomega.Expect(direct.Create(testContext, gatewayB)).To(gomega.Succeed())

		// Handoff to Gateway B: ConfigApplied must drop to False, Ready to False, stale Gateway fields cleared, and G3 AUD revocations preserved.
		observed = fixture.live()
		handoffStatus := tunnelOwnedStatus(observed, &corev1.LocalObjectReference{Name: gatewayB.Name}, gatewayB.UID, []metav1.Condition{
			tunnelCondition(v1alpha1.CloudflareTunnelConditionConfigApplied, metav1.ConditionFalse, "OwnershipCheckpoint", "Recorded replacement Gateway owner", observed.Generation, now),
			tunnelCondition(v1alpha1.CloudflareTunnelConditionAccepted, metav1.ConditionFalse, "OwnershipCheckpoint", "Recorded replacement Gateway owner", observed.Generation, now),
			tunnelCondition(v1alpha1.CloudflareTunnelConditionTunnelReady, metav1.ConditionFalse, "OwnershipCheckpoint", "waiting", observed.Generation, now),
			tunnelCondition(v1alpha1.CloudflareTunnelConditionDNSReady, metav1.ConditionFalse, "OwnershipCheckpoint", "waiting", observed.Generation, now),
		})
		gomega.Expect(tunnelWriter.patchOwnedStatus(testContext, observed, handoffStatus, tunnelStatusClear{GatewayOwnershipReset: true})).To(gomega.Succeed())

		afterHandoff := fixture.live()
		gomega.Expect(fixture.requireCondition(v1alpha1.CloudflareTunnelConditionConfigApplied).Status).To(gomega.Equal(metav1.ConditionFalse))
		gomega.Expect(fixture.requireCondition(v1alpha1.CloudflareTunnelConditionReady).Status).To(gomega.Equal(metav1.ConditionFalse))
		gomega.Expect(afterHandoff.Status.Hostnames).To(gomega.BeEmpty())
		gomega.Expect(afterHandoff.Status.Listeners).To(gomega.BeEmpty())
		gomega.Expect(afterHandoff.Status.ObservedDeviceSettings).To(gomega.BeNil())
		gomega.Expect(fixture.condition(v1alpha1.CloudflareTunnelConditionPrivateListenerDegraded)).To(gomega.BeNil())
		gomega.Expect(fixture.condition(v1alpha1.CloudflareTunnelConditionDriftDetected)).To(gomega.BeNil())
		gomega.Expect(afterHandoff.Status.AUDRevocations).To(gomega.HaveLen(1), "G3 AUD revocations must survive Gateway UID handoff")

		// Gateway B promotes ConfigApplied=True, then Gateway B disappears (unbind): ConfigApplied/Ready must drop to False again.
		gomega.Expect(gatewayWriter.patchTunnelGatewayStatus(
			testContext, &ir.Gateway{Key: client.ObjectKeyFromObject(gatewayB), UID: gatewayB.UID}, afterHandoff,
			v1alpha1.CloudflareTunnelConfigVersion{Desired: 6, Applied: 6, Remote: 6},
			[]v1alpha1.CloudflareTunnelHostnameStatus{{Hostname: "b.example.com", ProtectionDomain: "http", Guard: v1alpha1.HostnameGuardForwarding, AppliedVersion: 6}},
			[]v1alpha1.CloudflareTunnelListenerStatus{{Name: "http", Exposure: v1alpha1.ExposurePublic}},
			gatewayTunnelCondition(afterHandoff, v1alpha1.CloudflareTunnelConditionConfigApplied, metav1.ConditionTrue, "Applied", "applied", now),
		)).To(gomega.Succeed())
		gomega.Expect(direct.Delete(testContext, gatewayB)).To(gomega.Succeed())

		observed = fixture.live()
		unbindStatus := tunnelOwnedStatus(observed, nil, "", []metav1.Condition{
			tunnelCondition(v1alpha1.CloudflareTunnelConditionConfigApplied, metav1.ConditionFalse, "WaitingForGateway", "No Gateway owns this CloudflareTunnel", observed.Generation, now),
			tunnelCondition(v1alpha1.CloudflareTunnelConditionAccepted, metav1.ConditionFalse, "TargetNotFound", "unbound", observed.Generation, now),
			tunnelCondition(v1alpha1.CloudflareTunnelConditionTunnelReady, metav1.ConditionFalse, "Pending", "unbound", observed.Generation, now),
			tunnelCondition(v1alpha1.CloudflareTunnelConditionDNSReady, metav1.ConditionFalse, "Pending", "unbound", observed.Generation, now),
		})
		gomega.Expect(tunnelWriter.patchOwnedStatus(testContext, observed, unbindStatus, tunnelStatusClear{GatewayBinding: true, GatewayOwnershipReset: true})).To(gomega.Succeed())
		afterUnbind := fixture.live()
		gomega.Expect(fixture.requireCondition(v1alpha1.CloudflareTunnelConditionConfigApplied).Status).To(gomega.Equal(metav1.ConditionFalse))
		gomega.Expect(fixture.requireCondition(v1alpha1.CloudflareTunnelConditionReady).Status).To(gomega.Equal(metav1.ConditionFalse))
		gomega.Expect(afterUnbind.Status.Hostnames).To(gomega.BeEmpty())
		gomega.Expect(afterUnbind.Status.AUDRevocations).To(gomega.HaveLen(1), "G3 AUD revocations must survive Gateway unbind")
	})

	ginkgo.It("enforces UID/generation/mode guards in patchOwnedStatus Phase-2 data apply and clearGatewayOwnedTunnelStatus", func() {
		direct := startIsolatedConditionsPlane()
		fixture := newTunnelConditionsFixture(direct, directTunnelSpec())
		tunnelWriter := &CloudflareTunnelReconciler{Client: direct, APIReader: direct, Scheme: direct.Scheme()}

		stale := fixture.live()
		// Bump tunnel generation on the API server to Direct -> Gateway transition.
		live := fixture.live()
		live.Spec.Configuration.Mode = v1alpha1.CloudflareTunnelConfigurationModeGateway
		live.Spec.Configuration.Direct = nil
		gomega.Expect(direct.Update(testContext, live)).To(gomega.Succeed())

		status := tunnelOwnedStatus(stale, nil, "", nil)
		err := tunnelWriter.applyOwnedTunnelDataStatus(testContext, stale, status, tunnelStatusClear{})
		gomega.Expect(err).To(gomega.HaveOccurred())
		gomega.Expect(strings.Contains(err.Error(), "generation changed") || strings.Contains(err.Error(), "configuration mode changed")).To(gomega.BeTrue())

		// Live admission rejection demotes ConfigApplied=False when dataplane is retracted (transient errors requeue).
		gwFixture := newTunnelConditionsFixture(direct, managedTunnelSpec())
		gw, irGW := gwFixture.createGateway()
		gwWriter := &GatewayReconciler{Client: direct, APIReader: direct, Scheme: direct.Scheme()}
		now := metav1.NewTime(time.Date(2026, 12, 10, 12, 5, 0, 0, time.UTC))
		observed := gwFixture.live()
		gomega.Expect(gwWriter.patchTunnelGatewayStatus(
			testContext, irGW, observed,
			v1alpha1.CloudflareTunnelConfigVersion{Desired: 2, Applied: 2, Remote: 2},
			[]v1alpha1.CloudflareTunnelHostnameStatus{{Hostname: "edge.example.com", ProtectionDomain: "http", Guard: v1alpha1.HostnameGuardForwarding, AppliedVersion: 2}},
			[]v1alpha1.CloudflareTunnelListenerStatus{{Name: "http", Exposure: v1alpha1.ExposurePublic}},
			gatewayTunnelCondition(observed, v1alpha1.CloudflareTunnelConditionConfigApplied, metav1.ConditionTrue, "Applied", "applied", now),
		)).To(gomega.Succeed())
		gomega.Expect(gwWriter.demoteRetractedGatewayTunnel(testContext, gw, "Pending", "Gateway admission rejected")).To(gomega.Succeed())
		gomega.Expect(gwFixture.requireCondition(v1alpha1.CloudflareTunnelConditionConfigApplied).Status).To(gomega.Equal(metav1.ConditionFalse))
		gomega.Expect(gwFixture.requireCondition(v1alpha1.CloudflareTunnelConditionReady).Status).To(gomega.Equal(metav1.ConditionFalse))
	})

	ginkgo.It("registers GatewayClass field indexes when AccessApplicationReconciler starts without GatewayReconciler", func() {
		config, err := sharedNoMgrPool.config()
		gomega.Expect(err).NotTo(gomega.HaveOccurred())
		scheme := runtime.NewScheme()
		gomega.Expect(clientgoscheme.AddToScheme(scheme)).To(gomega.Succeed())
		gomega.Expect(gatewayv1.Install(scheme)).To(gomega.Succeed())
		gomega.Expect(v1alpha1.AddToScheme(scheme)).To(gomega.Succeed())
		mgr, err := ctrl.NewManager(config, ctrl.Options{
			Scheme:     scheme,
			Metrics:    metricsserver.Options{BindAddress: "0"},
			Controller: ctrlconfig.Controller{SkipNameValidation: new(true)},
		})
		gomega.Expect(err).NotTo(gomega.HaveOccurred())

		appReconciler := &AccessApplicationReconciler{
			Client:            mgr.GetClient(),
			APIReader:         mgr.GetAPIReader(),
			Scheme:            mgr.GetScheme(),
			OperatorNamespace: dataplane.DefaultOperatorNamespace,
		}
		// Must succeed cleanly AND register shared GatewayClass/GatewayClassConfig indexes.
		gomega.Expect(appReconciler.SetupWithManager(mgr)).To(gomega.Succeed())
		// Registering GatewayReconciler afterwards on the same manager is also idempotent.
		gwReconciler := &GatewayReconciler{
			Client:            mgr.GetClient(),
			APIReader:         mgr.GetAPIReader(),
			Scheme:            mgr.GetScheme(),
			OperatorNamespace: dataplane.DefaultOperatorNamespace,
		}
		gomega.Expect(gwReconciler.SetupWithManager(mgr)).To(gomega.Succeed())

		suffix := fmt.Sprintf("%d", fixtureCounter.Add(1))
		cfg := &v1alpha1.GatewayClassConfig{
			ObjectMeta: metav1.ObjectMeta{Name: "solo-cfg-" + suffix},
			Spec:       v1alpha1.GatewayClassConfigSpec{AccountRef: &corev1.LocalObjectReference{Name: "acct"}},
		}
		gomega.Expect(mgr.GetClient().Create(testContext, cfg)).To(gomega.Succeed())
		class := &gatewayv1.GatewayClass{
			ObjectMeta: metav1.ObjectMeta{Name: "solo-class-" + suffix},
			Spec: gatewayv1.GatewayClassSpec{
				ControllerName: gatewayapi.ControllerName,
				ParametersRef:  &gatewayv1.ParametersReference{Group: v1alpha1.Group, Kind: "GatewayClassConfig", Name: cfg.Name},
			},
		}
		gomega.Expect(mgr.GetClient().Create(testContext, class)).To(gomega.Succeed())
		ns := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "solo-access-ns-" + suffix}}
		gomega.Expect(mgr.GetClient().Create(testContext, ns)).To(gomega.Succeed())
		gw := &gatewayv1.Gateway{
			ObjectMeta: metav1.ObjectMeta{Namespace: ns.Name, Name: "solo-gw"},
			Spec: gatewayv1.GatewaySpec{
				GatewayClassName: gatewayv1.ObjectName(class.Name),
				Listeners:        []gatewayv1.Listener{{Name: "http", Port: 80, Protocol: gatewayv1.HTTPProtocolType}},
			},
		}
		gomega.Expect(mgr.GetClient().Create(testContext, gw)).To(gomega.Succeed())
		app := &v1alpha1.AccessApplication{
			ObjectMeta: metav1.ObjectMeta{Namespace: ns.Name, Name: "solo-app"},
			Spec: v1alpha1.AccessApplicationSpec{
				AccountRef:  corev1.LocalObjectReference{Name: "acct"},
				Type:        v1alpha1.AccessApplicationTypeSelfHosted,
				SelfHosted:  &v1alpha1.AccessSelfHostedApplicationSpec{},
				Application: v1alpha1.AccessApplicationSettings{Name: "solo-app"},
				Policies: []v1alpha1.AccessApplicationPolicyReference{{
					PolicyRef: &v1alpha1.NamespacedLocalObjectReference{Name: "allow-pol"},
				}},
				TargetRefs: []gatewayv1.LocalPolicyTargetReferenceWithSectionName{{
					Group: gatewayv1.Group("gateway.networking.k8s.io"), Kind: "Gateway", Name: "solo-gw",
				}},
			},
		}
		gomega.Expect(mgr.GetClient().Create(testContext, app)).To(gomega.Succeed())

		runCtx, cancelRun := context.WithCancel(testContext)
		defer cancelRun()
		go func() {
			defer ginkgo.GinkgoRecover()
			_ = mgr.Start(runCtx)
		}()
		gomega.Expect(mgr.GetCache().WaitForCacheSync(runCtx)).To(gomega.BeTrue())

		wantReq := ctrl.Request{NamespacedName: types.NamespacedName{Namespace: ns.Name, Name: app.Name}}
		gomega.Eventually(func(g gomega.Gomega) {
			g.Expect(appReconciler.mapGatewayClassToApplications(runCtx, class)).To(gomega.ContainElement(wantReq))
			g.Expect(appReconciler.mapGatewayClassConfigToApplications(runCtx, cfg)).To(gomega.ContainElement(wantReq))
		}).WithTimeout(10 * time.Second).WithPolling(50 * time.Millisecond).Should(gomega.Succeed())
	})
})
