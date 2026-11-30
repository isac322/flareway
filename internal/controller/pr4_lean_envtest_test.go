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
	"time"

	ginkgo "github.com/onsi/ginkgo/v2"
	gomega "github.com/onsi/gomega"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/watch"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"

	v1alpha1 "github.com/isac322/flareway/api/v1alpha1"
	"github.com/isac322/flareway/internal/dataplane"
	"github.com/isac322/flareway/internal/gatewayapi"
	"github.com/isac322/flareway/internal/ir"
)

type directWithWatch struct{ client.Client }

func (directWithWatch) Watch(context.Context, client.ObjectList, ...client.ListOption) (watch.Interface, error) {
	return nil, nil
}

var _ = ginkgo.Describe("Lean PR4 AUD revocation SSA & multi-Gateway convergence (3A)", func() {
	ginkgo.It("QA-3A-2 cleans up stale AUDRevocations when one Gateway is removed from a multi-Gateway AccessApplication", func() {
		f := newQA92Fixture(ginkgo.GinkgoT(), qa92FixtureOptions{})
		// Reconcile once so Gateway/tunnel converge to Desired=1, Applied=1.
		_, err := f.reconciler.Reconcile(f.ctx, f.request)
		gomega.Expect(err).NotTo(gomega.HaveOccurred())
		f.prober.version = f.remote.remoteVersion
		gomega.Expect(f.snapshots.ACK(f.gatewayKey.String())).To(gomega.Succeed())
		_, err = f.reconciler.Reconcile(f.ctx, f.request)
		gomega.Expect(err).NotTo(gomega.HaveOccurred())

		var gw1 gatewayv1.Gateway
		gomega.Expect(f.direct.Get(f.ctx, f.gatewayKey, &gw1)).To(gomega.Succeed())

		// Create an AccessApplication targeting gw1 and a second gateway gw2.
		app := &v1alpha1.AccessApplication{
			ObjectMeta: metav1.ObjectMeta{Name: "multi-app", Namespace: f.gatewayKey.Namespace},
			Spec: v1alpha1.AccessApplicationSpec{
				AccountRef: corev1.LocalObjectReference{Name: f.tunnel().Spec.AccountRef.Name},
				Type:       v1alpha1.AccessApplicationTypeSelfHosted,
				SelfHosted: &v1alpha1.AccessSelfHostedApplicationSpec{},
				TargetRefs: []gatewayv1.LocalPolicyTargetReferenceWithSectionName{
					{LocalPolicyTargetReference: gatewayv1.LocalPolicyTargetReference{Group: gatewayv1.GroupName, Kind: "Gateway", Name: gatewayv1.ObjectName(gw1.Name)}},
					{LocalPolicyTargetReference: gatewayv1.LocalPolicyTargetReference{Group: gatewayv1.GroupName, Kind: "Gateway", Name: "gw-two"}},
				},
				Application: v1alpha1.AccessApplicationSettings{Name: "multi-app", SessionDuration: "1h"},
				Policies:    []v1alpha1.AccessApplicationPolicyReference{{ExternalRef: &v1alpha1.AccessApplicationPolicyExternalReference{PolicyID: "policy-allow"}}},
				OriginJWT:   v1alpha1.AccessOriginJWTSpec{Mode: v1alpha1.AccessOriginJWTModeRequired},
			},
		}
		gomega.Expect(f.direct.Create(f.ctx, app)).To(gomega.Succeed())
		app.Status.ApplicationID = "multi-app-id"
		gomega.Expect(f.direct.Status().Update(f.ctx, app)).To(gomega.Succeed())

		// Create and publish aud-app-gw1 and converge gw1 with multi-app active so BaselineVersion > 0 is established.
		secret1 := boundAUDSecret(accessAUDSecretName(app, f.gatewayKey), app, &gw1, "aud-1")
		gomega.Expect(f.direct.Create(f.ctx, &secret1)).To(gomega.Succeed())
		for range 3 {
			_, err = f.reconciler.Reconcile(f.ctx, f.request)
			gomega.Expect(err).NotTo(gomega.HaveOccurred())
			f.prober.version = f.remote.remoteVersion
			gomega.Expect(f.snapshots.ACK(f.gatewayKey.String())).To(gomega.Succeed())
		}
		_, err = f.reconciler.Reconcile(f.ctx, f.request)
		gomega.Expect(err).NotTo(gomega.HaveOccurred())

		// Delete aud-app-gw1 to latch revocation on f.tunnel().
		gomega.Expect(f.reconciler.latchAUDRevocation(f.ctx, &secret1)).To(gomega.Succeed())
		gomega.Expect(f.tunnel().Status.AUDRevocations).To(gomega.HaveLen(1))

		// Remove gw1 from app.Spec.TargetRefs while app stays active on gw-two.
		before := app.DeepCopy()
		app.Spec.TargetRefs = []gatewayv1.LocalPolicyTargetReferenceWithSectionName{
			{LocalPolicyTargetReference: gatewayv1.LocalPolicyTargetReference{Group: gatewayv1.GroupName, Kind: "Gateway", Name: "gw-two"}},
		}
		gomega.Expect(f.direct.Patch(f.ctx, app, client.MergeFrom(before))).To(gomega.Succeed())
		gomega.Expect(f.direct.Delete(f.ctx, &secret1)).To(gomega.Succeed())

		// Converge gw1 without multi-app (cloudflared version increments past baselineVersion).
		_, err = f.reconciler.Reconcile(f.ctx, f.request)
		gomega.Expect(err).NotTo(gomega.HaveOccurred())
		f.prober.version = f.remote.remoteVersion
		gomega.Expect(f.snapshots.ACK(f.gatewayKey.String())).To(gomega.Succeed())
		_, err = f.reconciler.Reconcile(f.ctx, f.request)
		gomega.Expect(err).NotTo(gomega.HaveOccurred())
		// Reconcile one more pass to observe the converged Desired==Applied > BaselineVersion state.
		_, err = f.reconciler.Reconcile(f.ctx, f.request)
		gomega.Expect(err).NotTo(gomega.HaveOccurred())

		gomega.Expect(f.tunnel().Status.AUDRevocations).To(gomega.BeEmpty(),
			"stale AUDRevocations entry on removed Gateway tunnel must be cleaned up after convergence")
	})

	ginkgo.It("QA-3A-3 enforces Gateway-only SSA ownership, blocks AccessApplication writes, guards ObserveOnly/Direct/non-owned/new-UID, and checks GatewayUID on clear", func() {
		f := newQA92Fixture(ginkgo.GinkgoT(), qa92FixtureOptions{})
		var gw gatewayv1.Gateway
		gomega.Expect(f.direct.Get(f.ctx, f.gatewayKey, &gw)).To(gomega.Succeed())

		// Create an AccessApplication targeting gw and verify AccessApplicationReconciler.resolveApplication
		// NEVER mutates tunnel.Status.AUDRevocations or AUDRevocationSequence.
		app := &v1alpha1.AccessApplication{
			ObjectMeta: metav1.ObjectMeta{Name: "ssa-app", Namespace: f.gatewayKey.Namespace},
			Spec: v1alpha1.AccessApplicationSpec{
				AccountRef: corev1.LocalObjectReference{Name: f.tunnel().Spec.AccountRef.Name},
				Type:       v1alpha1.AccessApplicationTypeSelfHosted,
				SelfHosted: &v1alpha1.AccessSelfHostedApplicationSpec{},
				TargetRefs: []gatewayv1.LocalPolicyTargetReferenceWithSectionName{
					{LocalPolicyTargetReference: gatewayv1.LocalPolicyTargetReference{Group: gatewayv1.GroupName, Kind: "Gateway", Name: gatewayv1.ObjectName(gw.Name)}},
				},
				Application: v1alpha1.AccessApplicationSettings{Name: "ssa-app", SessionDuration: "1h"},
				Policies:    []v1alpha1.AccessApplicationPolicyReference{{ExternalRef: &v1alpha1.AccessApplicationPolicyExternalReference{PolicyID: "policy-allow"}}},
				OriginJWT:   v1alpha1.AccessOriginJWTSpec{Mode: v1alpha1.AccessOriginJWTModeRequired},
			},
		}
		gomega.Expect(f.direct.Create(f.ctx, app)).To(gomega.Succeed())
		app.Status.ApplicationID = "ssa-app-id"
		gomega.Expect(f.direct.Status().Update(f.ctx, app)).To(gomega.Succeed())

		secret := boundAUDSecret(accessAUDSecretName(app, f.gatewayKey), app, &gw, "aud-ssa")
		gomega.Expect(f.direct.Create(f.ctx, &secret)).To(gomega.Succeed())
		gomega.Expect(f.reconciler.latchAUDRevocation(f.ctx, &secret)).To(gomega.Succeed())

		tun := f.tunnel()
		gomega.Expect(tun.Status.AUDRevocations).To(gomega.HaveLen(1))
		// Verify SSA manager ownership (no Update entry for AUDRevocations; owned by Gateway SSA manager).
		hasRevocationSSA := false
		for _, entry := range tun.ManagedFields {
			if entry.Manager == "flareway-gateway-revocations" && entry.Operation == metav1.ManagedFieldsOperationApply {
				hasRevocationSSA = true
			}
		}
		gomega.Expect(hasRevocationSSA).To(gomega.BeTrue(), "AUDRevocations must be written via Gateway SSA")

		// Seed converged Blocked state so applyAUDRevocationLatches WOULD release if called by GatewayReconciler,
		// then verify AccessApplicationReconciler.resolveApplication does NOT mutate tunnel status.
		now := metav1.Now()
		gomega.Expect(f.reconciler.patchTunnelGatewayStatus(
			f.ctx, &ir.Gateway{Key: f.gatewayKey, UID: gw.UID}, tun,
			v1alpha1.CloudflareTunnelConfigVersion{Desired: 2, DesiredHash: "h", Applied: 2, Remote: 2, AppliedAt: &now},
			[]v1alpha1.CloudflareTunnelHostnameStatus{{
				Hostname: "edge-a.example.com", ProtectionDomain: "pub", AccessApplication: client.ObjectKeyFromObject(app).String(),
				Guard: v1alpha1.HostnameGuardBlocked, AppliedVersion: 2,
			}},
			nil,
			gatewayTunnelCondition(tun, v1alpha1.CloudflareTunnelConditionConfigApplied, metav1.ConditionTrue, "Applied", "applied", now),
		)).To(gomega.Succeed())

		rvBefore := f.tunnel().ResourceVersion
		appReconciler := &AccessApplicationReconciler{
			Client: f.direct, APIReader: f.direct, Scheme: f.direct.Scheme(),
			OperatorNamespace: dataplane.DefaultOperatorNamespace,
			Now:               func() time.Time { return f.clock },
		}
		_, err := appReconciler.resolveApplication(f.ctx, app)
		gomega.Expect(err).NotTo(gomega.HaveOccurred())
		gomega.Expect(f.tunnel().ResourceVersion).To(gomega.Equal(rvBefore),
			"AccessApplicationReconciler must never mutate CloudflareTunnel status")
		gomega.Expect(f.tunnel().Status.AUDRevocations).To(gomega.HaveLen(1))

		// clearAUDRevocationsForGateway must NOT clear while live Gateway UID matches tunnel.Status.GatewayUID.
		gomega.Expect(f.reconciler.clearAUDRevocationsForGateway(f.ctx, f.gatewayKey)).To(gomega.Succeed())
		gomega.Expect(f.tunnel().Status.AUDRevocations).To(gomega.HaveLen(1),
			"clearAUDRevocationsForGateway must not clear latches while Gateway with matching GatewayUID is alive")

		// Non-owned, ObserveOnly, Direct, and recreated new-UID tunnels remain immutable.
		// 1) ObserveOnly
		var acct v1alpha1.CloudflareAccount
		gomega.Expect(f.direct.Get(f.ctx, types.NamespacedName{Name: f.tunnel().Spec.AccountRef.Name}, &acct)).To(gomega.Succeed())
		obsTun := &v1alpha1.CloudflareTunnel{
			ObjectMeta: metav1.ObjectMeta{Name: "obs-tun", Namespace: f.gatewayKey.Namespace},
			Spec: v1alpha1.CloudflareTunnelSpec{
				AccountRef:       corev1.LocalObjectReference{Name: acct.Name},
				ManagementPolicy: v1alpha1.ManagementPolicyObserveOnly,
				Tunnel:           v1alpha1.CloudflareTunnelRemoteSpec{ExternalRef: &v1alpha1.CloudflareTunnelExternalReference{TunnelID: "obs-id"}},
			},
		}
		gomega.Expect(f.direct.Create(f.ctx, obsTun)).To(gomega.Succeed())
		obsTun.Status = v1alpha1.CloudflareTunnelStatus{
			TunnelID: "obs-id", OwnershipVerified: true,
			GatewayRef: &corev1.LocalObjectReference{Name: gw.Name}, GatewayUID: gw.UID,
			AUDRevocationSequence: 9,
			AUDRevocations:        []v1alpha1.CloudflareAUDRevocationLatch{{Application: "x/y", ApplicationUID: "u", Token: 9, LatchedAt: now}},
		}
		gomega.Expect(f.direct.Status().Update(f.ctx, obsTun)).To(gomega.Succeed())
		obsRV := obsTun.ResourceVersion
		gomega.Expect(f.reconciler.applyAUDRevocationLatches(f.ctx, &gw, obsTun, &gatewayapi.Inputs{})).To(gomega.Succeed())
		var obsAfter v1alpha1.CloudflareTunnel
		gomega.Expect(f.direct.Get(f.ctx, client.ObjectKeyFromObject(obsTun), &obsAfter)).To(gomega.Succeed())
		gomega.Expect(obsAfter.ResourceVersion).To(gomega.Equal(obsRV), "ObserveOnly tunnel must remain immutable")

		// 2) Direct mode
		dirTun := &v1alpha1.CloudflareTunnel{
			ObjectMeta: metav1.ObjectMeta{Name: "dir-tun", Namespace: f.gatewayKey.Namespace},
			Spec:       directTunnelSpec(),
		}
		dirTun.Spec.AccountRef = corev1.LocalObjectReference{Name: acct.Name}
		gomega.Expect(f.direct.Create(f.ctx, dirTun)).To(gomega.Succeed())
		dirTun.Status = v1alpha1.CloudflareTunnelStatus{
			TunnelID: "dir-id", OwnershipVerified: true,
			GatewayRef: &corev1.LocalObjectReference{Name: gw.Name}, GatewayUID: gw.UID,
			AUDRevocationSequence: 9,
			AUDRevocations:        []v1alpha1.CloudflareAUDRevocationLatch{{Application: "x/y", ApplicationUID: "u", Token: 9, LatchedAt: now}},
		}
		gomega.Expect(f.direct.Status().Update(f.ctx, dirTun)).To(gomega.Succeed())
		dirRV := dirTun.ResourceVersion
		gomega.Expect(f.reconciler.applyAUDRevocationLatches(f.ctx, &gw, dirTun, &gatewayapi.Inputs{})).To(gomega.Succeed())
		var dirAfter v1alpha1.CloudflareTunnel
		gomega.Expect(f.direct.Get(f.ctx, client.ObjectKeyFromObject(dirTun), &dirAfter)).To(gomega.Succeed())
		gomega.Expect(dirAfter.ResourceVersion).To(gomega.Equal(dirRV), "Direct-mode tunnel must remain immutable")

		// 3) Non-owned (wrong GatewayUID)
		otherTun := &v1alpha1.CloudflareTunnel{
			ObjectMeta: metav1.ObjectMeta{Name: "other-tun", Namespace: f.gatewayKey.Namespace},
			Spec:       v1alpha1.CloudflareTunnelSpec{AccountRef: corev1.LocalObjectReference{Name: acct.Name}},
		}
		gomega.Expect(f.direct.Create(f.ctx, otherTun)).To(gomega.Succeed())
		otherTun.Status = v1alpha1.CloudflareTunnelStatus{
			TunnelID: "other-id", OwnershipVerified: true,
			GatewayRef: &corev1.LocalObjectReference{Name: gw.Name}, GatewayUID: "different-gw-uid",
			AUDRevocationSequence: 9,
			AUDRevocations:        []v1alpha1.CloudflareAUDRevocationLatch{{Application: "x/y", ApplicationUID: "u", Token: 9, LatchedAt: now}},
		}
		gomega.Expect(f.direct.Status().Update(f.ctx, otherTun)).To(gomega.Succeed())
		otherRV := otherTun.ResourceVersion
		gomega.Expect(f.reconciler.applyAUDRevocationLatches(f.ctx, &gw, otherTun, &gatewayapi.Inputs{})).To(gomega.Succeed())
		var otherAfter v1alpha1.CloudflareTunnel
		gomega.Expect(f.direct.Get(f.ctx, client.ObjectKeyFromObject(otherTun), &otherAfter)).To(gomega.Succeed())
		gomega.Expect(otherAfter.ResourceVersion).To(gomega.Equal(otherRV), "non-owned tunnel must remain immutable")

		// 4) Recreated new-UID tunnel must remain immutable when applying against stale observed tunnel snapshot
		staleTun := f.tunnel()
		gomega.Expect(f.direct.Delete(f.ctx, staleTun)).To(gomega.Succeed())
		// Remove finalizers if present and recreate with new UID
		var deleting v1alpha1.CloudflareTunnel
		if getErr := f.direct.Get(f.ctx, f.tunnelKey, &deleting); getErr == nil {
			deleting.Finalizers = nil
			_ = f.direct.Update(f.ctx, &deleting)
		}
		gomega.Eventually(func() bool {
			var check v1alpha1.CloudflareTunnel
			return f.direct.Get(f.ctx, f.tunnelKey, &check) != nil
		}, 5*time.Second, 50*time.Millisecond).Should(gomega.BeTrue())
		recreated := &v1alpha1.CloudflareTunnel{
			ObjectMeta: metav1.ObjectMeta{Name: f.tunnelKey.Name, Namespace: f.tunnelKey.Namespace},
			Spec:       staleTun.Spec,
		}
		gomega.Expect(f.direct.Create(f.ctx, recreated)).To(gomega.Succeed())
		recreated.Status = staleTun.Status
		gomega.Expect(f.direct.Status().Update(f.ctx, recreated)).To(gomega.Succeed())
		recRV := recreated.ResourceVersion
		gomega.Expect(f.reconciler.applyAUDRevocationLatches(f.ctx, &gw, staleTun, &gatewayapi.Inputs{})).To(gomega.Succeed())
		var recAfter v1alpha1.CloudflareTunnel
		gomega.Expect(f.direct.Get(f.ctx, f.tunnelKey, &recAfter)).To(gomega.Succeed())
		gomega.Expect(recAfter.ResourceVersion).To(gomega.Equal(recRV), "recreated new-UID tunnel must remain immutable")

		// Now delete gw and verify clearAUDRevocationsForGateway clears the dead Gateway's latches on recreated (since GatewayUID matches deleted gw.UID).
		gomega.Expect(f.direct.Delete(f.ctx, &gw)).To(gomega.Succeed())
		gomega.Expect(f.reconciler.clearAUDRevocationsForGateway(f.ctx, f.gatewayKey)).To(gomega.Succeed())
		gomega.Expect(f.direct.Get(f.ctx, f.tunnelKey, &recAfter)).To(gomega.Succeed())
		gomega.Expect(recAfter.Status.AUDRevocations).To(gomega.BeEmpty())
	})

	ginkgo.It("QA-3A-REG-1 isolates flareway-gateway-revocations SSA from flareway-gateway and flareway-tunnel-status", func() {
		f := newQA92Fixture(ginkgo.GinkgoT(), qa92FixtureOptions{})
		var gw gatewayv1.Gateway
		gomega.Expect(f.direct.Get(f.ctx, f.gatewayKey, &gw)).To(gomega.Succeed())

		now := metav1.Now()
		tun := f.tunnel()
		gomega.Expect(f.reconciler.updateAUDRevocations(f.ctx, f.tunnelKey, func(current *v1alpha1.CloudflareTunnel) {
			current.Status.AUDRevocationSequence = 7
			current.Status.AUDRevocations = []v1alpha1.CloudflareAUDRevocationLatch{{
				Application: "ns/app", ApplicationUID: "app-uid", Token: 7, LatchedAt: now,
			}}
		})).To(gomega.Succeed())

		// Subsequent patchTunnelGatewayStatus (flareway-gateway + flareway-tunnel-status) must NOT clobber AUDRevocations/Sequence.
		gomega.Expect(f.reconciler.patchTunnelGatewayStatus(
			f.ctx, &ir.Gateway{Key: f.gatewayKey, UID: gw.UID}, f.tunnel(),
			v1alpha1.CloudflareTunnelConfigVersion{Desired: 3, DesiredHash: "hash-3", Applied: 3, Remote: 3, AppliedAt: &now},
			[]v1alpha1.CloudflareTunnelHostnameStatus{{
				Hostname: "edge-a.example.com", ProtectionDomain: "pub", AccessApplication: "ns/app",
				Guard: v1alpha1.HostnameGuardBlocked, AppliedVersion: 3,
			}},
			[]v1alpha1.CloudflareTunnelListenerStatus{{Name: "http", Exposure: v1alpha1.ExposurePublic}},
			gatewayTunnelCondition(tun, v1alpha1.CloudflareTunnelConditionConfigApplied, metav1.ConditionTrue, "Applied", "applied", now),
		)).To(gomega.Succeed())

		after := f.tunnel()
		gomega.Expect(after.Status.AUDRevocationSequence).To(gomega.Equal(int64(7)))
		gomega.Expect(after.Status.AUDRevocations).To(gomega.HaveLen(1))
		gomega.Expect(after.Status.ConfigVersion.Desired).To(gomega.Equal(int64(3)))
		gomega.Expect(after.Status.Hostnames).To(gomega.HaveLen(1))
		gomega.Expect(after.Status.TunnelID).NotTo(gomega.BeEmpty())
	})

	ginkgo.It("QA-3A-4 keeps latches when live ConfigVersion.Desired advances between read and write in applyAUDRevocationLatches and pruneEndedAUDRevocationLatches", func() {
		f := newQA92Fixture(ginkgo.GinkgoT(), qa92FixtureOptions{})
		var gw gatewayv1.Gateway
		gomega.Expect(f.direct.Get(f.ctx, f.gatewayKey, &gw)).To(gomega.Succeed())

		app := &v1alpha1.AccessApplication{
			ObjectMeta: metav1.ObjectMeta{Name: "race-app", Namespace: f.gatewayKey.Namespace},
			Spec: v1alpha1.AccessApplicationSpec{
				AccountRef: corev1.LocalObjectReference{Name: f.tunnel().Spec.AccountRef.Name},
				Type:       v1alpha1.AccessApplicationTypeSelfHosted,
				SelfHosted: &v1alpha1.AccessSelfHostedApplicationSpec{},
				TargetRefs: []gatewayv1.LocalPolicyTargetReferenceWithSectionName{
					{LocalPolicyTargetReference: gatewayv1.LocalPolicyTargetReference{Group: gatewayv1.GroupName, Kind: "Gateway", Name: gatewayv1.ObjectName(gw.Name)}},
				},
				Application: v1alpha1.AccessApplicationSettings{Name: "race-app", SessionDuration: "1h"},
				Policies:    []v1alpha1.AccessApplicationPolicyReference{{ExternalRef: &v1alpha1.AccessApplicationPolicyExternalReference{PolicyID: "policy-allow"}}},
				OriginJWT:   v1alpha1.AccessOriginJWTSpec{Mode: v1alpha1.AccessOriginJWTModeRequired},
			},
		}
		gomega.Expect(f.direct.Create(f.ctx, app)).To(gomega.Succeed())
		app.Status.ApplicationID = "race-app-id"
		gomega.Expect(f.direct.Status().Update(f.ctx, app)).To(gomega.Succeed())

		now := metav1.Now()
		appKey := client.ObjectKeyFromObject(app).String()
		// Seed converged Blocked@6 state + latch (BaselineVersion=5, Token=1).
		gomega.Expect(f.reconciler.patchTunnelGatewayStatus(
			f.ctx, &ir.Gateway{Key: f.gatewayKey, UID: gw.UID}, f.tunnel(),
			v1alpha1.CloudflareTunnelConfigVersion{Desired: 6, DesiredHash: "hash-6", Applied: 6, Remote: 6, AppliedAt: &now},
			[]v1alpha1.CloudflareTunnelHostnameStatus{{
				Hostname: "edge-a.example.com", ProtectionDomain: "pub", AccessApplication: appKey,
				Guard: v1alpha1.HostnameGuardBlocked, AppliedVersion: 6,
			}},
			[]v1alpha1.CloudflareTunnelListenerStatus{{Name: "http", Exposure: v1alpha1.ExposurePublic}},
			gatewayTunnelCondition(f.tunnel(), v1alpha1.CloudflareTunnelConditionConfigApplied, metav1.ConditionTrue, "Applied", "applied", now),
		)).To(gomega.Succeed())
		gomega.Expect(f.reconciler.updateAUDRevocations(f.ctx, f.tunnelKey, func(current *v1alpha1.CloudflareTunnel) {
			current.Status.AUDRevocationSequence = 1
			current.Status.AUDRevocations = []v1alpha1.CloudflareAUDRevocationLatch{{
				Application: appKey, ApplicationUID: app.UID, Token: 1, BaselineVersion: 5, LatchedAt: now,
			}}
		})).To(gomega.Succeed())

		staleSnapshot := f.tunnel()
		applyCalls := 0
		racingClient := interceptor.NewClient(directWithWatch{f.direct}, interceptor.Funcs{
			SubResourceApply: func(ctx context.Context, kube client.Client, subResourceName string, obj runtime.ApplyConfiguration, opts ...client.SubResourceApplyOption) error {
				applyCalls++
				return kube.SubResource(subResourceName).Apply(ctx, obj, opts...)
			},
		})
		racingReconciler := &GatewayReconciler{
			Client: racingClient, APIReader: racingClient, Scheme: f.direct.Scheme(),
			OperatorNamespace: f.reconciler.OperatorNamespace,
		}

		// Advance live ConfigVersion.Desired from 6 -> 7 (Applied remains 6) before write.
		gomega.Expect(f.reconciler.patchTunnelGatewayStatus(
			f.ctx, &ir.Gateway{Key: f.gatewayKey, UID: gw.UID}, f.tunnel(),
			v1alpha1.CloudflareTunnelConfigVersion{Desired: 7, DesiredHash: "hash-7", Applied: 6, Remote: 6, AppliedAt: &now},
			[]v1alpha1.CloudflareTunnelHostnameStatus{{
				Hostname: "edge-a.example.com", ProtectionDomain: "pub", AccessApplication: appKey,
				Guard: v1alpha1.HostnameGuardBlocked, AppliedVersion: 6,
			}},
			[]v1alpha1.CloudflareTunnelListenerStatus{{Name: "http", Exposure: v1alpha1.ExposurePublic}},
			gatewayTunnelCondition(f.tunnel(), v1alpha1.CloudflareTunnelConditionConfigApplied, metav1.ConditionTrue, "Applied", "applied", now),
		)).To(gomega.Succeed())

		appNN := client.ObjectKeyFromObject(app)
		inputs := &gatewayapi.Inputs{
			AccessApplications: []v1alpha1.AccessApplication{*app},
			AUDSecrets: map[types.NamespacedName]gatewayapi.AUDSecret{
				appNN: {AUD: "aud", ApplicationID: app.Status.ApplicationID, Ready: true},
			},
		}
		gomega.Expect(racingReconciler.applyAUDRevocationLatches(f.ctx, &gw, staleSnapshot, inputs)).To(gomega.Succeed())
		gomega.Expect(f.tunnel().Status.AUDRevocations).To(gomega.HaveLen(1),
			"applyAUDRevocationLatches must NOT release latch when live ConfigVersion.Desired advanced past Applied")
		gomega.Expect(inputs.AUDSecrets[appNN].Ready).To(gomega.BeFalse(),
			"applyAUDRevocationLatches must enforce Ready=false in memory when live tunnel withholds latch release")
		gomega.Expect(applyCalls).To(gomega.Equal(0),
			"applyAUDRevocationLatches must not invoke Status().Apply when revalidation keeps the latch unchanged")

		// Now test pruneEndedAUDRevocationLatches with the same Desired 6 -> 7 race.
		gomega.Expect(f.reconciler.patchTunnelGatewayStatus(
			f.ctx, &ir.Gateway{Key: f.gatewayKey, UID: gw.UID}, f.tunnel(),
			v1alpha1.CloudflareTunnelConfigVersion{Desired: 6, DesiredHash: "hash-6", Applied: 6, Remote: 6, AppliedAt: &now},
			nil,
			[]v1alpha1.CloudflareTunnelListenerStatus{{Name: "http", Exposure: v1alpha1.ExposurePublic}},
			gatewayTunnelCondition(f.tunnel(), v1alpha1.CloudflareTunnelConditionConfigApplied, metav1.ConditionTrue, "Applied", "applied", now),
		)).To(gomega.Succeed())
		endedStaleSnapshot := f.tunnel()

		// Advance live ConfigVersion.Desired to 7 (Applied remains 6) before pruneEnded writes.
		gomega.Expect(f.reconciler.patchTunnelGatewayStatus(
			f.ctx, &ir.Gateway{Key: f.gatewayKey, UID: gw.UID}, f.tunnel(),
			v1alpha1.CloudflareTunnelConfigVersion{Desired: 7, DesiredHash: "hash-7", Applied: 6, Remote: 6, AppliedAt: &now},
			nil,
			[]v1alpha1.CloudflareTunnelListenerStatus{{Name: "http", Exposure: v1alpha1.ExposurePublic}},
			gatewayTunnelCondition(f.tunnel(), v1alpha1.CloudflareTunnelConditionConfigApplied, metav1.ConditionTrue, "Applied", "applied", now),
		)).To(gomega.Succeed())

		gomega.Expect(racingReconciler.pruneEndedAUDRevocationLatches(
			f.ctx, &gw, &ir.Gateway{Key: f.gatewayKey, UID: gw.UID}, endedStaleSnapshot,
		)).To(gomega.Succeed())
		gomega.Expect(f.tunnel().Status.AUDRevocations).To(gomega.HaveLen(1),
			"pruneEndedAUDRevocationLatches must NOT prune latch when live ConfigVersion.Desired advanced past Applied")
		gomega.Expect(applyCalls).To(gomega.Equal(0))
	})

	ginkgo.It("QA-3A-5 aborts stale Gateway write when GatewayUID and AUDRevocationSequence change during legacy latch cleanup", func() {
		f := newQA92Fixture(ginkgo.GinkgoT(), qa92FixtureOptions{})
		var gw gatewayv1.Gateway
		gomega.Expect(f.direct.Get(f.ctx, f.gatewayKey, &gw)).To(gomega.Succeed())

		now := metav1.Now()
		// Seed a foreign-owned legacy latch (written via Status().Update, not SSA).
		tun := f.tunnel()
		tun.Status.OwnershipVerified = true
		tun.Status.GatewayRef = &corev1.LocalObjectReference{Name: gw.Name}
		tun.Status.GatewayUID = gw.UID
		tun.Status.AUDRevocationSequence = 1
		tun.Status.AUDRevocations = []v1alpha1.CloudflareAUDRevocationLatch{{
			Application: "tenant/legacy-app", ApplicationUID: "legacy-uid", Token: 1, LatchedAt: now,
		}}
		gomega.Expect(f.direct.Status().Update(f.ctx, tun)).To(gomega.Succeed())
		staleSnapshot := f.tunnel()

		// Inject a concurrent ownership transfer + sequence bump (1 -> 2) right after
		// dropForeignOwnedAUDRevocations's legacy JSONPatch succeeds.
		intercepted := false
		racingClient := interceptor.NewClient(directWithWatch{f.direct}, interceptor.Funcs{
			SubResourcePatch: func(ctx context.Context, c client.Client, subResourceName string, obj client.Object, patch client.Patch, opts ...client.SubResourcePatchOption) error {
				if err := c.Status().Patch(ctx, obj, patch, opts...); err != nil {
					return err
				}
				if subResourceName == "status" && !intercepted {
					if _, ok := obj.(*v1alpha1.CloudflareTunnel); ok {
						intercepted = true
						var live v1alpha1.CloudflareTunnel
						gomega.Expect(f.direct.Get(ctx, f.tunnelKey, &live)).To(gomega.Succeed())
						live.Status.GatewayUID = "other-gateway-uid"
						live.Status.AUDRevocationSequence = 2
						live.Status.AUDRevocations = []v1alpha1.CloudflareAUDRevocationLatch{{
							Application: "tenant/new-owner-app", ApplicationUID: "new-uid", Token: 2, LatchedAt: now,
						}}
						gomega.Expect(f.direct.Status().Update(ctx, &live)).To(gomega.Succeed())
					}
				}
				return nil
			},
		})
		racingReconciler := &GatewayReconciler{
			Client: racingClient, APIReader: racingClient, Scheme: f.direct.Scheme(),
			OperatorNamespace: f.reconciler.OperatorNamespace,
		}

		// Stale Gateway reconciler attempts to clear legacy latch on staleSnapshot;
		// after legacy JSONPatch removes "tenant/legacy-app", ownership changed to
		// "other-gateway-uid" with sequence=2, so the stale writer must abort.
		err := racingReconciler.updateAUDRevocationsWithGuard(f.ctx, staleSnapshot, &gw, func(current *v1alpha1.CloudflareTunnel) {
			current.Status.AUDRevocations = nil
		})
		gomega.Expect(err).NotTo(gomega.HaveOccurred())
		gomega.Expect(intercepted).To(gomega.BeTrue())

		after := f.tunnel()
		gomega.Expect(after.Status.GatewayUID).To(gomega.Equal(types.UID("other-gateway-uid")))
		gomega.Expect(after.Status.AUDRevocationSequence).To(gomega.Equal(int64(2)),
			"stale Gateway must not roll AUDRevocationSequence back from 2 to 1 after ownership transfer during legacy cleanup")
		gomega.Expect(after.Status.AUDRevocations).To(gomega.HaveLen(1))
		gomega.Expect(after.Status.AUDRevocations[0].Application).To(gomega.Equal("tenant/new-owner-app"))
	})
})
