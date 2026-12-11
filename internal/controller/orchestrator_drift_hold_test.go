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
	"strings"
	"testing"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/tools/events"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	fakeclient "sigs.k8s.io/controller-runtime/pkg/client/fake"
	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"

	v1alpha1 "github.com/isac322/flareway/api/v1alpha1"
	flarecloudflare "github.com/isac322/flareway/internal/cloudflare"
	"github.com/isac322/flareway/internal/freshness"
)

func drainFakeEvents(rec *events.FakeRecorder) []string {
	var out []string
	for {
		select {
		case msg := <-rec.Events:
			out = append(out, msg)
		default:
			return out
		}
	}
}

func TestIdentityProviderDriftHold(t *testing.T) {
	ctx := context.Background()
	clock := time.Date(2026, time.June, 1, 12, 0, 0, 0, time.UTC)
	api := &identityProviderFakeAPI{providers: make(map[string]flarecloudflare.IdentityProvider)}
	world := newIdentityProviderWorld(t, api, clock, v1alpha1.ManagementPolicyManaged, "")
	rec := events.NewFakeRecorder(8)
	world.reconciler.DriftPolicy = DriftPolicyHold
	world.reconciler.Recorder = rec

	created := world.createProvider(ctx, t)
	past := metav1.NewTime(clock.Add(-2 * time.Minute))
	created.Status.AppliedAt = &past
	if err := world.kube.Status().Update(ctx, &created); err != nil {
		t.Fatal(err)
	}
	forgetGate(world.reconciler.Invalidator, "IdentityProvider", world.request.NamespacedName)
	world.reconciler.Freshness = freshness.Policy{Authz: time.Minute}
	drainFakeEvents(rec)

	// Out-of-band remote change at converged generation holds without overwriting.
	remote := api.providers[created.Status.IDPID]
	remote.Name = "drifted-oob"
	api.providers[created.Status.IDPID] = remote

	res, err := world.reconciler.Reconcile(ctx, world.request)
	if err != nil {
		t.Fatalf("first DriftHold reconcile: %v", err)
	}
	if res.RequeueAfter <= 0 {
		t.Fatalf("initial IdentityProvider DriftHold RequeueAfter = %v, want > 0", res.RequeueAfter)
	}
	if got := api.providers[created.Status.IDPID].Name; got != "drifted-oob" {
		t.Fatalf("DriftPolicyHold overwrote out-of-band IDP name to %q", got)
	}
	var current v1alpha1.IdentityProvider
	if err := world.kube.Get(ctx, world.request.NamespacedName, &current); err != nil {
		t.Fatal(err)
	}
	if ready := identityProviderCondition(current.Status.Conditions, "Ready"); ready == nil || ready.Status != metav1.ConditionFalse || ready.Reason != "DriftHold" {
		t.Fatalf("Ready = %#v, want False/DriftHold", ready)
	}
	if accepted := identityProviderCondition(current.Status.Conditions, "Accepted"); accepted == nil || accepted.Status != metav1.ConditionTrue {
		t.Fatalf("Accepted = %#v, want True preserved under DriftHold", accepted)
	}
	if evs := drainFakeEvents(rec); len(evs) != 1 || !strings.Contains(evs[0], "OutOfBandChange") {
		t.Fatalf("expected 1 OutOfBandChange event, got %v", evs)
	}

	// Re-reconcile while already held emits no duplicate event or overwrite, and preserves bounded requeue.
	res2, err := world.reconciler.Reconcile(ctx, world.request)
	if err != nil {
		t.Fatalf("repeat DriftHold reconcile: %v", err)
	}
	if res2.RequeueAfter <= 0 {
		t.Fatalf("repeat IdentityProvider DriftHold RequeueAfter = %v, want > 0", res2.RequeueAfter)
	}
	world.reconciler.Freshness = freshness.Policy{}
	if got := api.providers[created.Status.IDPID].Name; got != "drifted-oob" {
		t.Fatalf("repeat DriftHold overwrote IDP name to %q", got)
	}
	if evs := drainFakeEvents(rec); len(evs) != 0 {
		t.Fatalf("expected no duplicate event on alreadyHeld reconcile, got %v", evs)
	}

	// K8s spec edit increments generation -> releases hold and updates remote.
	current.Spec.Name = "desired-v2"
	current.Generation++
	if err := world.kube.Update(ctx, &current); err != nil {
		t.Fatal(err)
	}
	if _, err := world.reconciler.Reconcile(ctx, world.request); err != nil {
		t.Fatalf("spec-edit reconcile: %v", err)
	}
	if got := api.providers[created.Status.IDPID].Name; got != "flareway/cluster-id/tenant/desired-v2" {
		t.Fatalf("spec edit did not update remote IDP name: got %q", got)
	}
	if err := world.kube.Get(ctx, world.request.NamespacedName, &current); err != nil {
		t.Fatal(err)
	}
	if ready := identityProviderCondition(current.Status.Conditions, "Ready"); ready == nil || ready.Status != metav1.ConditionTrue {
		t.Fatalf("Ready after spec edit = %#v, want True", ready)
	}
}

func TestServiceTokenDriftHold(t *testing.T) {
	ctx := context.Background()
	clock := time.Date(2026, time.June, 1, 12, 0, 0, 0, time.UTC)
	api := &serviceTokenFakeAPI{now: func() time.Time { return clock }, tokens: make(map[string]flarecloudflare.ServiceToken)}
	world := newServiceTokenWorld(t, api, clock)
	rec := events.NewFakeRecorder(8)
	world.reconciler.DriftPolicy = DriftPolicyHold
	world.reconciler.Recorder = rec

	issued := world.issueToken(ctx, t)
	drainFakeEvents(rec)

	// Manual rotation while remote non-secret fields match must never be held.
	var current v1alpha1.ServiceToken
	if err := world.kube.Get(ctx, world.request.NamespacedName, &current); err != nil {
		t.Fatal(err)
	}
	rotTime := metav1.NewTime(clock.Add(time.Minute))
	current.Spec.Rotation.RequestedAt = &rotTime
	current.Generation++
	if err := world.kube.Update(ctx, &current); err != nil {
		t.Fatal(err)
	}
	if _, err := world.reconciler.Reconcile(ctx, world.request); err != nil {
		t.Fatalf("manual rotation reconcile: %v", err)
	}
	if api.rotates != 1 {
		t.Fatalf("manual rotation under DriftPolicyHold: rotates=%d, want 1", api.rotates)
	}
	// Converge follow-up pass after manual rotation updates AppliedGeneration.
	if _, err := world.reconciler.Reconcile(ctx, world.request); err != nil {
		t.Fatalf("post-rotation converge: %v", err)
	}
	drainFakeEvents(rec)

	// Out-of-band remote duration drift at converged generation holds without Update.
	if err := world.kube.Get(ctx, world.request.NamespacedName, &current); err != nil {
		t.Fatal(err)
	}
	past := metav1.NewTime(clock.Add(-2 * time.Minute))
	current.Status.AppliedAt = &past
	if err := world.kube.Status().Update(ctx, &current); err != nil {
		t.Fatal(err)
	}
	forgetGate(world.reconciler.Invalidator, "ServiceToken", world.request.NamespacedName)
	world.reconciler.Freshness = freshness.Policy{Authz: time.Minute}

	remote := api.tokens[issued.Status.TokenID]
	remote.Duration = "24h"
	api.tokens[issued.Status.TokenID] = remote
	updatesBefore := api.updates

	res, err := world.reconciler.Reconcile(ctx, world.request)
	if err != nil {
		t.Fatalf("DriftHold reconcile: %v", err)
	}
	if res.RequeueAfter <= 0 {
		t.Fatalf("initial ServiceToken DriftHold RequeueAfter = %v, want > 0", res.RequeueAfter)
	}
	if api.updates != updatesBefore {
		t.Fatalf("DriftPolicyHold updated service token despite OOB drift: updates=%d want %d", api.updates, updatesBefore)
	}
	if err := world.kube.Get(ctx, world.request.NamespacedName, &current); err != nil {
		t.Fatal(err)
	}
	if ready := serviceTokenCondition(current.Status.Conditions, "Ready"); ready == nil || ready.Status != metav1.ConditionFalse || ready.Reason != "DriftHold" {
		t.Fatalf("Ready = %#v, want False/DriftHold", ready)
	}
	if accepted := serviceTokenCondition(current.Status.Conditions, "Accepted"); accepted == nil || accepted.Status != metav1.ConditionTrue {
		t.Fatalf("Accepted = %#v, want True preserved under DriftHold", accepted)
	}
	if evs := drainFakeEvents(rec); len(evs) != 1 || !strings.Contains(evs[0], "OutOfBandChange") {
		t.Fatalf("expected 1 OutOfBandChange event, got %v", evs)
	}

	// Repeat reconcile while alreadyHeld skips duplicate updates and events, and preserves bounded requeue.
	res2, err := world.reconciler.Reconcile(ctx, world.request)
	if err != nil {
		t.Fatalf("repeat DriftHold reconcile: %v", err)
	}
	if res2.RequeueAfter <= 0 {
		t.Fatalf("repeat ServiceToken DriftHold RequeueAfter = %v, want > 0", res2.RequeueAfter)
	}
	world.reconciler.Freshness = freshness.Policy{}
	if api.updates != updatesBefore {
		t.Fatalf("repeat DriftHold updated remote token: %d != %d", api.updates, updatesBefore)
	}
	if evs := drainFakeEvents(rec); len(evs) != 0 {
		t.Fatalf("expected no duplicate event on alreadyHeld reconcile, got %v", evs)
	}

	// Spec edit increments generation -> releases hold and updates remote.
	current.Spec.Duration = "720h"
	current.Generation++
	if err := world.kube.Update(ctx, &current); err != nil {
		t.Fatal(err)
	}
	if _, err := world.reconciler.Reconcile(ctx, world.request); err != nil {
		t.Fatalf("spec-edit reconcile: %v", err)
	}
	if api.updates != updatesBefore+1 {
		t.Fatalf("spec edit did not update remote service token: updates=%d want %d", api.updates, updatesBefore+1)
	}
	if err := world.kube.Get(ctx, world.request.NamespacedName, &current); err != nil {
		t.Fatal(err)
	}
	if ready := serviceTokenCondition(current.Status.Conditions, "Ready"); ready == nil || ready.Status != metav1.ConditionTrue {
		t.Fatalf("Ready after spec edit = %#v, want True", ready)
	}
}

func TestWARPConnectorDriftHold(t *testing.T) {
	ctx := context.Background()
	clock := time.Date(2026, time.June, 1, 12, 0, 0, 0, time.UTC)
	remote := newFakeWARPConnectorCloudflare()
	kube, reconciler, object := newWARPConnectorTestReconciler(t, remote, clock)
	rec := events.NewFakeRecorder(8)
	reconciler.DriftPolicy = DriftPolicyHold
	reconciler.Recorder = rec

	if err := kube.Create(ctx, object); err != nil {
		t.Fatal(err)
	}
	req := ctrl.Request{NamespacedName: client.ObjectKeyFromObject(object)}
	reconcileWARPConnector(ctx, t, reconciler, req, "finalizer")
	reconcileWARPConnector(ctx, t, reconciler, req, "create attempt")
	reconcileWARPConnector(ctx, t, reconciler, req, "converge")
	drainFakeEvents(rec)

	// (1) Out-of-band remote rename is held cleanly.
	var current v1alpha1.WARPConnector
	if err := kube.Get(ctx, req.NamespacedName, &current); err != nil {
		t.Fatal(err)
	}
	past := metav1.NewTime(clock.Add(-2 * time.Minute))
	current.Status.AppliedAt = &past
	if err := kube.Status().Update(ctx, &current); err != nil {
		t.Fatal(err)
	}
	forgetGate(reconciler.Invalidator, "WARPConnector", req.NamespacedName)
	reconciler.Freshness = freshness.Policy{Indirect: time.Minute}

	remote.connector.Name = "renamed-oob"
	res, err := reconciler.Reconcile(ctx, req)
	if err != nil {
		t.Fatalf("name DriftHold reconcile: %v", err)
	}
	if res.RequeueAfter <= 0 {
		t.Fatalf("initial WARPConnector DriftHold RequeueAfter = %v, want > 0", res.RequeueAfter)
	}
	if remote.nameUpdates != 0 {
		t.Fatalf("name DriftHold overwrote remote name: updates=%d", remote.nameUpdates)
	}
	if err := kube.Get(ctx, req.NamespacedName, &current); err != nil {
		t.Fatal(err)
	}
	ready := meta.FindStatusCondition(current.Status.Conditions, v1alpha1.WARPConnectorConditionReady)
	conflict := meta.FindStatusCondition(current.Status.Conditions, v1alpha1.WARPConnectorConditionConflict)
	if ready == nil || ready.Status != metav1.ConditionFalse || ready.Reason != "DriftHold" || ready.Message == "" {
		t.Fatalf("Ready after name OOB drift = %#v, want False/DriftHold with message", ready)
	}
	if conflict == nil || conflict.Status != metav1.ConditionTrue || conflict.Reason != "DriftHold" {
		t.Fatalf("Conflict after name OOB drift = %#v, want True/DriftHold", conflict)
	}
	firstMsg := ready.Message

	// Re-reconcile while alreadyHeld keeps non-empty Ready message, preserves requeue, and emits no extra event.
	drainFakeEvents(rec)
	res2, err := reconciler.Reconcile(ctx, req)
	if err != nil {
		t.Fatalf("repeat name DriftHold reconcile: %v", err)
	}
	if res2.RequeueAfter <= 0 {
		t.Fatalf("repeat WARPConnector DriftHold RequeueAfter = %v, want > 0", res2.RequeueAfter)
	}
	reconciler.Freshness = freshness.Policy{}
	if err := kube.Get(ctx, req.NamespacedName, &current); err != nil {
		t.Fatal(err)
	}
	ready2 := meta.FindStatusCondition(current.Status.Conditions, v1alpha1.WARPConnectorConditionReady)
	if ready2 == nil || ready2.Message != firstMsg {
		t.Fatalf("alreadyHeld clobbered Ready message: got %#v, want %q", ready2, firstMsg)
	}
	if evs := drainFakeEvents(rec); len(evs) != 0 {
		t.Fatalf("expected no duplicate event on alreadyHeld reconcile, got %v", evs)
	}

	// (2) Restore remote name, mutate HA configuration out of band -> configuration drift held.
	remote.connector.Name = "site-warp"
	remote.configuration.Mode = flarecloudflare.WARPConnectorHAModeNone
	// Spec edit increments generation to re-converge cleanly first.
	current.Spec.Name = "site-warp-v2"
	current.Generation++
	if err := kube.Update(ctx, &current); err != nil {
		t.Fatal(err)
	}
	reconcileWARPConnector(ctx, t, reconciler, req, "spec-edit converge")
	if remote.nameUpdates != 1 || remote.configurationUpdates != 1 {
		t.Fatalf("expected spec edit to apply both name and HA config: nameUpdates=%d configUpdates=%d", remote.nameUpdates, remote.configurationUpdates)
	}

	// Now inject HA configuration OOB drift at the converged generation.
	remote.configuration.Mode = flarecloudflare.WARPConnectorHAModeNone
	configBefore := remote.configurationUpdates
	reconcileWARPConnector(ctx, t, reconciler, req, "HA config OOB drift")
	if remote.configurationUpdates != configBefore {
		t.Fatalf("HA config OOB drift was overwritten under DriftPolicyHold: %d != %d", remote.configurationUpdates, configBefore)
	}
	if err := kube.Get(ctx, req.NamespacedName, &current); err != nil {
		t.Fatal(err)
	}
	if ready = meta.FindStatusCondition(current.Status.Conditions, v1alpha1.WARPConnectorConditionReady); ready == nil || ready.Status != metav1.ConditionFalse || ready.Reason != "DriftHold" {
		t.Fatalf("Ready after HA config OOB drift = %#v, want False/DriftHold", ready)
	}
}

func TestDeviceProfileDriftHold(t *testing.T) {
	ctx := context.Background()
	scheme := deviceProfileAggregateScheme(t)
	account := &v1alpha1.CloudflareAccount{
		ObjectMeta: metav1.ObjectMeta{Name: "account", Generation: 1},
		Spec: v1alpha1.CloudflareAccountSpec{
			AccountID: "0123456789abcdef0123456789abcdef",
			Credentials: v1alpha1.CloudflareAccountCredentials{APITokenSecretRef: v1alpha1.NamespacedSecretKeyReference{
				Name: "api-token", Namespace: "tenant", Key: "token",
			}},
			Grants: []v1alpha1.CloudflareAccountGrant{{
				NamespaceSelector: metav1.LabelSelector{MatchLabels: map[string]string{"tenant": "true"}},
				Exposures:         []v1alpha1.Exposure{v1alpha1.ExposurePublic, v1alpha1.ExposurePrivate},
				PrivateRoutes:     &v1alpha1.CloudflarePrivateRouteGrant{NetworkRouteSelector: &metav1.LabelSelector{}},
				PlatformObjects:   v1alpha1.GrantPermissionAllowed,
			}},
		},
		Status: v1alpha1.CloudflareAccountStatus{
			Verified: v1alpha1.CloudflareAccountVerifiedStatus{AccountID: "0123456789abcdef0123456789abcdef"},
			Conditions: []metav1.Condition{
				{Type: v1alpha1.CloudflareAccountConditionAccepted, Status: metav1.ConditionTrue, Reason: "Accepted", ObservedGeneration: 1},
				{Type: v1alpha1.CloudflareAccountConditionCredentialsValid, Status: metav1.ConditionTrue, Reason: "Valid", ObservedGeneration: 1},
			},
		},
	}
	vnet := &v1alpha1.VirtualNetwork{
		ObjectMeta: metav1.ObjectMeta{Name: "vnet", Namespace: "tenant", Generation: 1},
		Spec:       v1alpha1.VirtualNetworkSpec{AccountRef: corev1.LocalObjectReference{Name: "account"}, Name: "vnet"},
		Status:     v1alpha1.VirtualNetworkStatus{VirtualNetworkID: "vnet-1", OwnershipVerified: true},
	}
	route := &v1alpha1.NetworkRoute{
		ObjectMeta: metav1.ObjectMeta{Name: "nr", Namespace: "tenant", Generation: 1},
		Spec:       v1alpha1.NetworkRouteSpec{AccountRef: corev1.LocalObjectReference{Name: "account"}, VirtualNetworkRef: &corev1.LocalObjectReference{Name: "vnet"}, Network: "10.10.0.0/16", TunnelRef: v1alpha1.TunnelReference{Name: "tun"}},
		Status: v1alpha1.NetworkRouteStatus{
			RouteID:            "nr-1",
			VirtualNetworkID:   "vnet-1",
			TunnelID:           "tun-1",
			ObservedGeneration: 1,
			Applied:            v1alpha1.NetworkRouteAppliedStatus{Network: "10.10.0.0/16"},
			Conditions: []metav1.Condition{
				{Type: v1alpha1.PrivateNetworkConditionAccepted, Status: metav1.ConditionTrue, Reason: "Accepted", ObservedGeneration: 1},
				{Type: v1alpha1.PrivateNetworkConditionReady, Status: metav1.ConditionTrue, Reason: "Ready", ObservedGeneration: 1},
			},
		},
	}
	addr := "10.20.0.0/16"
	profile := &v1alpha1.DeviceProfile{
		ObjectMeta: metav1.ObjectMeta{
			Name: "profile", Namespace: "tenant", UID: "profile-uid", Generation: 1,
			Finalizers: []string{v1alpha1.DeviceProfileFinalizer},
		},
		Spec: v1alpha1.DeviceProfileSpec{
			AccountRef: corev1.LocalObjectReference{Name: "account"},
			Profile:    v1alpha1.DeviceProfileTarget{Kind: v1alpha1.DeviceProfileKindDefault},
			SplitTunnel: v1alpha1.DeviceProfileSplitTunnel{
				Mode:   v1alpha1.DeviceProfileSplitTunnelModeInclude,
				Static: []v1alpha1.DeviceProfileSplitTunnelEntry{{Address: &addr, Description: "static"}},
				RouteSources: v1alpha1.DeviceProfileRouteSources{
					NetworkRoutes: &v1alpha1.DeviceProfileRouteSelector{},
				},
			},
			ManagementPolicy: v1alpha1.ManagementPolicyManaged,
			DeletionPolicy:   v1alpha1.DeletionPolicyOrphan,
		},
	}
	kube := fakeclient.NewClientBuilder().WithScheme(scheme).
		WithStatusSubresource(&v1alpha1.DeviceProfile{}, &v1alpha1.CloudflareAccount{}, &v1alpha1.NetworkRoute{}, &v1alpha1.VirtualNetwork{}).
		WithIndex(&v1alpha1.DeviceProfile{}, deviceProfileAccountIndex, func(object client.Object) []string {
			return []string{object.(*v1alpha1.DeviceProfile).Spec.AccountRef.Name}
		}).
		WithIndex(&v1alpha1.CloudflareAccount{}, deviceProfileCloudflareAccountIDIndex, func(object client.Object) []string {
			return []string{object.(*v1alpha1.CloudflareAccount).Spec.AccountID}
		}).
		WithObjects(
			&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "kube-system", UID: types.UID("cluster-id")}},
			&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "tenant", Labels: map[string]string{"tenant": "true"}}},
			&corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: "tenant", Name: "api-token"}, Data: map[string][]byte{"token": []byte("value")}},
			account, vnet, route, profile,
		).Build()
	fakeCF := newFakeDeviceProfileCloudflare()
	rec := events.NewFakeRecorder(8)
	reconciler := &DeviceProfileReconciler{
		Client:              kube,
		Scheme:              scheme,
		Recorder:            rec,
		DriftPolicy:         DriftPolicyHold,
		NewCloudflareClient: func(string, string) (flarecloudflare.DeviceProfileAPI, error) { return fakeCF, nil },
	}
	req := ctrl.Request{NamespacedName: client.ObjectKeyFromObject(profile)}

	if _, err := reconciler.Reconcile(ctx, req); err != nil {
		t.Fatalf("converge reconcile: %v", err)
	}
	// Re-reconcile if ProfileID was just bound so AppliedHash captures ProfileID.
	if _, err := reconciler.Reconcile(ctx, req); err != nil {
		t.Fatalf("second converge reconcile: %v", err)
	}
	drainFakeEvents(rec)

	// (1) Out-of-band remote split-tunnel entry added while K8s inputs unchanged -> DriftHold.
	var convergedProfile v1alpha1.DeviceProfile
	if err := kube.Get(ctx, req.NamespacedName, &convergedProfile); err != nil {
		t.Fatal(err)
	}
	past := metav1.NewTime(time.Now().Add(-2 * time.Minute))
	convergedProfile.Status.AppliedAt = &past
	if err := kube.Status().Update(ctx, &convergedProfile); err != nil {
		t.Fatal(err)
	}
	ref := flarecloudflare.DeviceProfileRef{Kind: flarecloudflare.DeviceProfileKindDefault, ID: "default-profile"}
	fakeCF.mu.Lock()
	key := deviceProfileRefKey(ref)
	fakeCF.include[key] = append(fakeCF.include[key], flarecloudflare.SplitTunnelEntry{Host: "oob.example.test", Description: "oob"})
	callsBefore := len(fakeCF.calls)
	fakeCF.mu.Unlock()

	reconciler.Freshness = freshness.Policy{Indirect: time.Minute}
	res, err := reconciler.Reconcile(ctx, req)
	if err != nil {
		t.Fatalf("DriftHold reconcile: %v", err)
	}
	if res.RequeueAfter <= 0 {
		t.Fatalf("initial DriftHold RequeueAfter = %v, want > 0", res.RequeueAfter)
	}
	// Repeat while held -> no duplicate event, bounded requeue preserved so repaired Default profiles heal.
	res2, err := reconciler.Reconcile(ctx, req)
	if err != nil {
		t.Fatalf("repeat DriftHold reconcile: %v", err)
	}
	if res2.RequeueAfter <= 0 {
		t.Fatalf("repeat DriftHold RequeueAfter = %v, want > 0", res2.RequeueAfter)
	}
	if evs := drainFakeEvents(rec); len(evs) != 1 {
		t.Fatalf("expected 1 OutOfBandChange event across initial+repeat hold, got %v", evs)
	}
	fakeCF.mu.Lock()
	callsAfter := len(fakeCF.calls)
	fakeCF.mu.Unlock()
	if callsAfter != callsBefore {
		t.Fatalf("DriftPolicyHold mutated DeviceProfile on OOB drift: calls %d != %d", callsAfter, callsBefore)
	}
	var current v1alpha1.DeviceProfile
	if err := kube.Get(ctx, req.NamespacedName, &current); err != nil {
		t.Fatal(err)
	}
	if ready := conditionByType(current.Status.Conditions, v1alpha1.DeviceProfileConditionReady); ready == nil || ready.Status != metav1.ConditionFalse || ready.Reason != "DriftHold" {
		t.Fatalf("Ready = %#v, want False/DriftHold", ready)
	}
	if accepted := conditionByType(current.Status.Conditions, v1alpha1.DeviceProfileConditionAccepted); accepted == nil || accepted.Status != metav1.ConditionTrue {
		t.Fatalf("Accepted = %#v, want True preserved", accepted)
	}
	if current.Status.WouldApply == nil || len(current.Status.WouldApply.Include.Remove) == 0 {
		t.Fatalf("expected WouldApply to surface held diff, got %#v", current.Status.WouldApply)
	}
	_ = ref

	// (2) Dependent NetworkRoute change (even with DeviceProfile.Generation still 1) releases hold cleanly.
	var nr v1alpha1.NetworkRoute
	if err := kube.Get(ctx, client.ObjectKeyFromObject(route), &nr); err != nil {
		t.Fatal(err)
	}
	nr.Spec.Network = "10.30.0.0/16"
	nr.Generation++
	if err := kube.Update(ctx, &nr); err != nil {
		t.Fatal(err)
	}
	nr.Status.Applied.Network = "10.30.0.0/16"
	nr.Status.ObservedGeneration = nr.Generation
	if err := kube.Status().Update(ctx, &nr); err != nil {
		t.Fatal(err)
	}
	if _, err := reconciler.Reconcile(ctx, req); err != nil {
		t.Fatalf("dependent NetworkRoute change reconcile: %v", err)
	}
	if err := kube.Get(ctx, req.NamespacedName, &current); err != nil {
		t.Fatal(err)
	}
	if ready := conditionByType(current.Status.Conditions, v1alpha1.DeviceProfileConditionReady); ready == nil || ready.Status != metav1.ConditionTrue {
		t.Fatalf("dependent NetworkRoute change stayed held instead of updating: %#v", ready)
	}
}

func TestAccessApplicationDriftHold(t *testing.T) {
	ctx := context.Background()
	world := newBlacklistWorld(t, func(app *v1alpha1.AccessApplication, _ *v1alpha1.CloudflareAccount) {
		app.Spec.Bypass = v1alpha1.AccessBypassSpec{Children: []v1alpha1.AccessBypassChildSpec{{
			Hostname: "app.example.test", Path: "/v1", Name: "tenant/bypass",
		}}}
	})
	var route gatewayv1.HTTPRoute
	if err := world.kube.Get(ctx, world.routeKey, &route); err != nil {
		t.Fatal(err)
	}
	sectionPublic := gatewayv1.SectionName("public")
	port := gatewayv1.PortNumber(8080)
	pathPublic := gatewayv1.HTTPPathMatch{Type: new(gatewayv1.PathMatchPathPrefix), Value: new("/v1")}
	route.Spec.Rules = append(route.Spec.Rules, gatewayv1.HTTPRouteRule{
		Name: &sectionPublic, Matches: []gatewayv1.HTTPRouteMatch{{Path: &pathPublic}},
		BackendRefs: []gatewayv1.HTTPBackendRef{{BackendRef: gatewayv1.BackendRef{BackendObjectReference: gatewayv1.BackendObjectReference{Name: "backend", Port: &port}}}},
	})
	if err := world.kube.Update(ctx, &route); err != nil {
		t.Fatal(err)
	}

	rec := events.NewFakeRecorder(16)
	world.reconciler.DriftPolicy = DriftPolicyHold
	world.reconciler.Recorder = rec

	converged := world.converge(t)
	past := metav1.NewTime(world.reconciler.now().Add(-2 * time.Minute))
	converged.Status.AppliedAt = &past
	if err := world.kube.Status().Update(ctx, &converged); err != nil {
		t.Fatal(err)
	}
	forgetGate(world.reconciler.Invalidator, "AccessApplication", client.ObjectKeyFromObject(&converged))
	world.reconciler.Freshness = freshness.Policy{Authz: time.Minute}
	if len(converged.Status.BypassApplications) != 1 {
		t.Fatalf("expected 1 bypass child, got %#v", converged.Status.BypassApplications)
	}
	parentID := converged.Status.ApplicationID
	childID := converged.Status.BypassApplications[0].ApplicationID
	drainFakeEvents(rec)

	// (1) Parent application out-of-band remote change is held without calling Update.
	acctFake := world.remote.zoneFake("")
	parentRemote, _ := acctFake.GetAccessApplication(ctx, flarecloudflare.AccessScope{}, parentID)
	parentRemote.SessionDuration = "12h"
	acctFake.Put(parentRemote)
	parentUpdatesBefore := countAccessCalls(acctFake.Calls(), "Update:"+parentID)

	res, err := world.reconcile(t)
	if err != nil {
		t.Fatalf("parent DriftHold reconcile: %v", err)
	}
	if res.RequeueAfter <= 0 {
		t.Fatalf("initial parent DriftHold RequeueAfter = %v, want > 0", res.RequeueAfter)
	}
	if got := countAccessCalls(acctFake.Calls(), "Update:"+parentID); got != parentUpdatesBefore {
		t.Fatalf("DriftPolicyHold updated parent AccessApplication: %d != %d", got, parentUpdatesBefore)
	}
	current := world.stored(t)
	if prog := meta.FindStatusCondition(current.Status.Conditions, accessApplicationConditionProgrammed); prog == nil || prog.Status != metav1.ConditionFalse || prog.Reason != "DriftHold" {
		t.Fatalf("Programmed after parent OOB drift = %#v, want False/DriftHold", prog)
	}

	// Repeat reconcile while held -> no duplicate event, bounded requeue preserved.
	drainFakeEvents(rec)
	res2, err := world.reconcile(t)
	if err != nil {
		t.Fatalf("repeat parent DriftHold reconcile: %v", err)
	}
	if res2.RequeueAfter <= 0 {
		t.Fatalf("repeat parent DriftHold RequeueAfter = %v, want > 0", res2.RequeueAfter)
	}
	if evs := drainFakeEvents(rec); len(evs) != 0 {
		t.Fatalf("expected no duplicate event on alreadyHeld parent reconcile, got %v", evs)
	}
	world.reconciler.Freshness = freshness.Policy{}

	// Restore parent OOB drift and verify spec edit converges cleanly.
	world.updateSpec(t, func(spec *v1alpha1.AccessApplicationSpec) {
		spec.Application.SessionDuration = "2h"
	})
	world.setTunnelGuard(t, v1alpha1.HostnameGuardForwarding, converged.Status.DataPlanes[0].ProtectionDomain, world.stored(t).Generation)
	if _, err := world.reconcile(t); err != nil {
		t.Fatalf("spec edit reconcile: %v", err)
	}
	if prog := meta.FindStatusCondition(world.stored(t).Status.Conditions, accessApplicationConditionProgrammed); prog == nil || prog.Status != metav1.ConditionTrue {
		t.Fatalf("Programmed after spec edit = %#v, want True", prog)
	}

	// (2) Bypass child out-of-band remote change is also held without calling Update.
	postSpecApp := world.stored(t)
	postSpecPast := metav1.NewTime(world.reconciler.now().Add(-2 * time.Minute))
	postSpecApp.Status.AppliedAt = &postSpecPast
	if err := world.kube.Status().Update(ctx, &postSpecApp); err != nil {
		t.Fatal(err)
	}
	forgetGate(world.reconciler.Invalidator, "AccessApplication", client.ObjectKeyFromObject(&postSpecApp))
	world.reconciler.Freshness = freshness.Policy{Authz: time.Minute}

	childRemote, _ := acctFake.GetAccessApplication(ctx, flarecloudflare.AccessScope{}, childID)
	childRemote.AppLauncherVisible = new(true)
	acctFake.Put(childRemote)
	childUpdatesBefore := countAccessCalls(acctFake.Calls(), "Update:"+childID)

	bypassRes, err := world.reconcile(t)
	if err != nil {
		t.Fatalf("bypass DriftHold reconcile: %v", err)
	}
	if bypassRes.RequeueAfter <= 0 {
		t.Fatalf("bypass DriftHold RequeueAfter = %v, want > 0", bypassRes.RequeueAfter)
	}
	world.reconciler.Freshness = freshness.Policy{}
	if got := countAccessCalls(acctFake.Calls(), "Update:"+childID); got != childUpdatesBefore {
		t.Fatalf("DriftPolicyHold updated bypass child %s: %d != %d", childID, got, childUpdatesBefore)
	}
	if prog := meta.FindStatusCondition(world.stored(t).Status.Conditions, accessApplicationConditionProgrammed); prog == nil || prog.Status != metav1.ConditionFalse || prog.Reason != "DriftHold" {
		t.Fatalf("Programmed after bypass OOB drift = %#v, want False/DriftHold", prog)
	}

	// (3) Dependent AccessPolicy change releases hold cleanly; revocation latch is never held.
	world.remote.mu.Lock()
	world.remote.policies["policy-second"] = flarecloudflare.AccessPolicy{ID: "policy-second", Name: "allow-second", Decision: "allow"}
	world.remote.mu.Unlock()
	world.updateSpec(t, func(spec *v1alpha1.AccessApplicationSpec) {
		spec.Policies = append(spec.Policies, v1alpha1.AccessApplicationPolicyReference{
			ExternalRef: &v1alpha1.AccessApplicationPolicyExternalReference{PolicyID: "policy-second"},
		})
	})
	if _, err := world.reconcile(t); err != nil {
		t.Fatalf("dependent policy change reconcile: %v", err)
	}
	if got := countAccessCalls(acctFake.Calls(), "Update:"+childID); got != childUpdatesBefore+1 {
		t.Fatalf("dependent change did not update bypass child: %d != %d (calls=%v)", got, childUpdatesBefore+1, acctFake.Calls())
	}

	appCopy := world.stored(t)
	appCopy.Annotations[accessApplicationRevocationAnnotation] = `{"reason":"Security"}`
	if hold, _, _ := world.reconciler.shouldHoldAccessApplicationDrift(&appCopy, "0123456789abcdef0123456789abcdef", appCopy.Status.AppliedHash, "latched"); hold {
		t.Fatal("revocation-latched AccessApplication must never be held by DriftPolicyHold")
	}
}

func TestProxyEndpointAccessApplicationDriftHold(t *testing.T) {
	ctx := context.Background()
	scheme := runtime.NewScheme()
	for _, add := range []func(*runtime.Scheme) error{corev1.AddToScheme, v1alpha1.AddToScheme} {
		if err := add(scheme); err != nil {
			t.Fatal(err)
		}
	}
	application := &v1alpha1.AccessApplication{
		ObjectMeta: metav1.ObjectMeta{Name: "proxy-hold", Namespace: "tenant", Generation: 1, UID: types.UID("proxy-hold-uid")},
		Spec: v1alpha1.AccessApplicationSpec{
			Type:             v1alpha1.AccessApplicationTypeProxyEndpoint,
			ProxyEndpoint:    &v1alpha1.AccessProxyEndpointApplicationSpec{},
			ManagementPolicy: v1alpha1.ManagementPolicyManaged,
		},
	}
	kube := fakeclient.NewClientBuilder().WithScheme(scheme).WithObjects(application).Build()
	rec := events.NewFakeRecorder(8)
	reconciler := &AccessApplicationReconciler{Client: kube, Scheme: scheme, DriftPolicy: DriftPolicyHold, Recorder: rec}
	remote := newFakeAccessApplicationCloudflare()
	input := flarecloudflare.AccessApplicationInput{
		Type:   flarecloudflare.AccessApplicationTypeProxyEndpoint,
		Name:   "proxy-hold",
		Domain: "proxy.example.test",
		Destinations: []flarecloudflare.AccessApplicationDestination{{
			Type: flarecloudflare.AccessApplicationDestinationTypePublic,
			URI:  "proxy.example.test",
		}},
	}
	created, err := reconciler.reconcileRemoteApplicationWithDrift(ctx, remote, testProxyAccountID, flarecloudflare.AccessScope{}, application, input, "owner", "hash-1")
	if err != nil {
		t.Fatalf("initial ProxyEndpoint reconcile: %v", err)
	}
	application.Status.ApplicationID = created.ID
	application.Status.Type = v1alpha1.AccessApplicationTypeProxyEndpoint
	application.Status.Domain = input.Domain
	application.Status.AppliedGeneration = application.Generation
	application.Status.AppliedAccountID = testProxyAccountID
	application.Status.AppliedHash = "hash-1"
	application.Status.Conditions = []metav1.Condition{{
		Type:               accessApplicationConditionProgrammed,
		Status:             metav1.ConditionTrue,
		Reason:             "Programmed",
		ObservedGeneration: application.Generation,
	}}

	// Out-of-band remote mutation at converged hash must hold instead of updating Cloudflare.
	drifted := created
	drifted.Domain = "drifted-oob.example.test"
	remote.Put(drifted)
	updatesBefore := countAccessCalls(remote.Calls(), "Update:"+created.ID)

	_, err = reconciler.reconcileRemoteApplicationWithDrift(ctx, remote, testProxyAccountID, flarecloudflare.AccessScope{}, application, input, "owner", "hash-1")
	var heldErr *accessApplicationDriftHeldError
	if !errors.As(err, &heldErr) {
		t.Fatalf("expected accessApplicationDriftHeldError on ProxyEndpoint OOB drift, got %v", err)
	}
	if got := countAccessCalls(remote.Calls(), "Update:"+created.ID); got != updatesBefore {
		t.Fatalf("DriftPolicyHold updated ProxyEndpoint application: %d != %d", got, updatesBefore)
	}

	// Kubernetes-driven desiredHash change releases the hold and writes the updated input.
	updatedInput := input
	updatedInput.Domain = "updated.example.test"
	updated, err := reconciler.reconcileRemoteApplicationWithDrift(ctx, remote, testProxyAccountID, flarecloudflare.AccessScope{}, application, updatedInput, "owner", "hash-2")
	if err != nil {
		t.Fatalf("ProxyEndpoint spec edit after DriftHold: %v", err)
	}
	if updated.Domain != updatedInput.Domain || countAccessCalls(remote.Calls(), "Update:"+created.ID) != updatesBefore+1 {
		t.Fatalf("expected ProxyEndpoint spec edit to update remote, got %#v (calls=%v)", updated, remote.Calls())
	}
}

func TestCloudflareTunnelDriftHold(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, time.June, 1, 12, 0, 0, 0, time.UTC)
	scheme := runtime.NewScheme()
	for _, add := range []func(*runtime.Scheme) error{corev1.AddToScheme, appsv1.AddToScheme, v1alpha1.AddToScheme, gatewayv1.Install} {
		if err := add(scheme); err != nil {
			t.Fatal(err)
		}
	}

	const accountID = "0123456789abcdef0123456789abcdef"
	acct := &v1alpha1.CloudflareAccount{
		ObjectMeta: metav1.ObjectMeta{Name: "account", Generation: 1},
		Spec: v1alpha1.CloudflareAccountSpec{
			AccountID:   accountID,
			Credentials: v1alpha1.CloudflareAccountCredentials{APITokenSecretRef: v1alpha1.NamespacedSecretKeyReference{Name: "tok", Namespace: "default", Key: "token"}},
			Grants: []v1alpha1.CloudflareAccountGrant{{
				NamespaceSelector:    metav1.LabelSelector{},
				Hostnames:            []string{"*"},
				UnprotectedHostnames: []string{"*"},
				Zones:                []string{"example.test"},
				Exposures:            []v1alpha1.Exposure{v1alpha1.ExposurePublic},
				PlatformObjects:      v1alpha1.GrantPermissionAllowed,
			}},
		},
		Status: v1alpha1.CloudflareAccountStatus{
			Verified: v1alpha1.CloudflareAccountVerifiedStatus{
				AccountID: accountID,
				Zones:     []v1alpha1.CloudflareVerifiedZone{{ID: "zone-example", Name: "example.test"}},
			},
			Conditions: []metav1.Condition{
				{Type: v1alpha1.CloudflareAccountConditionAccepted, Status: metav1.ConditionTrue, Reason: "Accepted", ObservedGeneration: 1},
				{Type: v1alpha1.CloudflareAccountConditionCredentialsValid, Status: metav1.ConditionTrue, Reason: "Valid", ObservedGeneration: 1},
			},
		},
	}

	// (1) Direct configuration out-of-band version bump & tunnel rename hold; spec edit releases hold.
	t.Run("direct config version and tunnel rename drift hold", func(t *testing.T) {
		factory := newFakeTunnelCloudflareFactory()
		tunnel := &v1alpha1.CloudflareTunnel{
			ObjectMeta: metav1.ObjectMeta{Name: "direct-tun", Namespace: "default", UID: "dtun-uid", Generation: 1, Finalizers: []string{v1alpha1.CloudflareTunnelFinalizer}},
			Spec: v1alpha1.CloudflareTunnelSpec{
				AccountRef: corev1.LocalObjectReference{Name: "account"},
				Tunnel:     v1alpha1.CloudflareTunnelRemoteSpec{Name: "direct-edge"},
				Configuration: v1alpha1.CloudflareTunnelConfiguration{
					Mode: v1alpha1.CloudflareTunnelConfigurationModeDirect,
					Direct: &v1alpha1.CloudflareTunnelDirectConfiguration{
						Ingress: []v1alpha1.CloudflareTunnelIngressRule{
							{Hostname: "app.example.test", Service: v1alpha1.CloudflareTunnelIngressService{HTTP: &v1alpha1.CloudflareTunnelAddressService{Address: "svc:80"}}},
							{Service: v1alpha1.CloudflareTunnelIngressService{HTTPStatus: &v1alpha1.CloudflareTunnelHTTPStatusService{Code: 404}}},
						},
					},
				},
				DNS: v1alpha1.CloudflareTunnelDNSConfig{Mode: v1alpha1.DNSModeManaged},
			},
		}
		kube := fakeclient.NewClientBuilder().WithScheme(scheme).
			WithStatusSubresource(tunnel).
			WithIndex(&gatewayv1.Gateway{}, gatewayTunnelIndex, func(client.Object) []string { return nil }).
			WithObjects(
				acct.DeepCopy(), tunnel,
				&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "default"}},
				&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "kube-system", UID: "cluster-id"}},
				&corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: "tok", Namespace: "default"}, Data: map[string][]byte{"token": []byte("t")}},
			).Build()
		rec := events.NewFakeRecorder(16)
		r := &CloudflareTunnelReconciler{
			Client: kube, APIReader: kube, Scheme: scheme,
			Recorder: rec, DriftPolicy: DriftPolicyHold,
			NewCloudflareClient: factory.Client,
			Now:                 func() time.Time { return now },
		}
		req := ctrl.Request{NamespacedName: client.ObjectKeyFromObject(tunnel)}
		if _, err := r.Reconcile(ctx, req); err != nil {
			t.Fatalf("converge Direct tunnel: %v", err)
		}
		drainFakeEvents(rec)

		var stored v1alpha1.CloudflareTunnel
		if err := kube.Get(ctx, req.NamespacedName, &stored); err != nil {
			t.Fatal(err)
		}
		if stored.Status.TunnelID == "" || stored.Status.ConfigVersion.Applied == 0 {
			t.Fatalf("Direct tunnel did not converge: %#v", stored.Status)
		}

		// Inject Direct config out-of-band version bump.
		past := metav1.NewTime(now.Add(-2 * time.Minute))
		stored.Status.ConfigVersion.AppliedAt = &past
		if err := kube.Status().Update(ctx, &stored); err != nil {
			t.Fatal(err)
		}
		forgetGate(r.Invalidator, "CloudflareTunnel", req.NamespacedName)
		r.Freshness = freshness.Policy{Traffic: time.Minute}

		factory.SetConfigVersion(stored.Status.TunnelID, stored.Status.ConfigVersion.Applied+5)
		updatesBefore := countCall(factory.Calls(), "UpdateTunnelConfiguration")
		res, err := r.Reconcile(ctx, req)
		if err != nil {
			t.Fatalf("Direct config DriftHold reconcile: %v", err)
		}
		if res.RequeueAfter <= 0 {
			t.Fatalf("initial Direct config DriftHold RequeueAfter = %v, want > 0", res.RequeueAfter)
		}
		if got := countCall(factory.Calls(), "UpdateTunnelConfiguration"); got != updatesBefore {
			t.Fatalf("Direct config DriftHold called UpdateTunnelConfiguration: %d != %d", got, updatesBefore)
		}
		if err := kube.Get(ctx, req.NamespacedName, &stored); err != nil {
			t.Fatal(err)
		}
		if cfg := meta.FindStatusCondition(stored.Status.Conditions, v1alpha1.CloudflareTunnelConditionConfigApplied); cfg == nil || cfg.Status != metav1.ConditionFalse || cfg.Reason != "DriftHold" {
			t.Fatalf("ConfigApplied = %#v, want False/DriftHold", cfg)
		}
		if ready := meta.FindStatusCondition(stored.Status.Conditions, v1alpha1.CloudflareTunnelConditionReady); ready == nil || ready.Status != metav1.ConditionFalse || ready.Reason != "DriftHold" {
			t.Fatalf("Ready = %#v, want False/DriftHold", ready)
		}

		// Repeat reconcile while alreadyHeld skips duplicate updates and events, and preserves bounded requeue.
		drainFakeEvents(rec)
		res2, err := r.Reconcile(ctx, req)
		if err != nil {
			t.Fatalf("repeat Direct config DriftHold reconcile: %v", err)
		}
		if res2.RequeueAfter <= 0 {
			t.Fatalf("repeat Direct config DriftHold RequeueAfter = %v, want > 0", res2.RequeueAfter)
		}
		r.Freshness = freshness.Policy{}
		if evs := drainFakeEvents(rec); len(evs) != 0 {
			t.Fatalf("expected no duplicate event on alreadyHeld Direct config, got %v", evs)
		}
		if err := kube.Get(ctx, req.NamespacedName, &stored); err != nil {
			t.Fatal(err)
		}
		if ready := meta.FindStatusCondition(stored.Status.Conditions, v1alpha1.CloudflareTunnelConditionReady); ready == nil || ready.Status != metav1.ConditionFalse || ready.Reason != "DriftHold" {
			t.Fatalf("Ready after repeat Direct config DriftHold = %#v, want False/DriftHold", ready)
		}

		// Spec edit releases Direct config hold.
		stored.Spec.Configuration.Direct.Ingress[0].Service.HTTP.Address = "svc:8080"
		stored.Generation++
		if err := kube.Update(ctx, &stored); err != nil {
			t.Fatal(err)
		}
		if _, err := r.Reconcile(ctx, req); err != nil {
			t.Fatalf("Direct config spec edit reconcile: %v", err)
		}
		if got := countCall(factory.Calls(), "UpdateTunnelConfiguration"); got != updatesBefore+1 {
			t.Fatalf("spec edit did not update Direct config: %d != %d", got, updatesBefore+1)
		}

		// Inject out-of-band tunnel rename on remote -> held cleanly.
		if err := kube.Get(ctx, req.NamespacedName, &stored); err != nil {
			t.Fatal(err)
		}
		factory.PutTunnel(RemoteTunnel{ID: stored.Status.TunnelID, Name: "renamed-oob", AccountTag: accountID, Status: flarecloudflare.TunnelStatusHealthy})
		factory.SetConfigVersion(stored.Status.TunnelID, stored.Status.ConfigVersion.Applied)
		renameUpdatesBefore := countCall(factory.Calls(), "UpdateTunnelName")
		if _, err := r.Reconcile(ctx, req); err != nil {
			t.Fatalf("rename DriftHold reconcile: %v", err)
		}
		if got := countCall(factory.Calls(), "UpdateTunnelName"); got != renameUpdatesBefore {
			t.Fatalf("rename DriftHold called UpdateTunnelName: %d != %d", got, renameUpdatesBefore)
		}
		if err := kube.Get(ctx, req.NamespacedName, &stored); err != nil {
			t.Fatal(err)
		}
		if tr := meta.FindStatusCondition(stored.Status.Conditions, v1alpha1.CloudflareTunnelConditionTunnelReady); tr == nil || tr.Status != metav1.ConditionFalse || tr.Reason != "DriftHold" {
			t.Fatalf("TunnelReady = %#v, want False/DriftHold", tr)
		}
		// Spec edit clears rename hold.
		stored.Spec.Tunnel.Name = "direct-edge-v2"
		stored.Generation++
		if err := kube.Update(ctx, &stored); err != nil {
			t.Fatal(err)
		}
		if _, err := r.Reconcile(ctx, req); err != nil {
			t.Fatalf("rename spec edit reconcile: %v", err)
		}
		if got := countCall(factory.Calls(), "UpdateTunnelName"); got != renameUpdatesBefore+1 {
			t.Fatalf("rename spec edit did not update tunnel name: %d != %d", got, renameUpdatesBefore+1)
		}
	})

	// (2) DNS out-of-band drift holds UpdateCNAME while K8s DNS spec change updates cleanly.
	t.Run("DNS out-of-band drift hold vs spec change", func(t *testing.T) {
		factory := newFakeTunnelCloudflareFactory()
		proxiedTrue := true
		tunnel := &v1alpha1.CloudflareTunnel{
			ObjectMeta: metav1.ObjectMeta{Name: "dns-tun", Namespace: "default", UID: "dnstun-uid", Generation: 1, Finalizers: []string{v1alpha1.CloudflareTunnelFinalizer}},
			Spec: v1alpha1.CloudflareTunnelSpec{
				AccountRef: corev1.LocalObjectReference{Name: "account"},
				Tunnel:     v1alpha1.CloudflareTunnelRemoteSpec{Name: "dns-edge"},
				Configuration: v1alpha1.CloudflareTunnelConfiguration{
					Mode: v1alpha1.CloudflareTunnelConfigurationModeDirect,
					Direct: &v1alpha1.CloudflareTunnelDirectConfiguration{
						Ingress: []v1alpha1.CloudflareTunnelIngressRule{
							{Hostname: "dns.example.test", Service: v1alpha1.CloudflareTunnelIngressService{HTTP: &v1alpha1.CloudflareTunnelAddressService{Address: "svc:80"}}},
							{Service: v1alpha1.CloudflareTunnelIngressService{HTTPStatus: &v1alpha1.CloudflareTunnelHTTPStatusService{Code: 404}}},
						},
					},
				},
				DNS: v1alpha1.CloudflareTunnelDNSConfig{
					Mode:    v1alpha1.DNSModeManaged,
					Proxied: &proxiedTrue,
				},
			},
		}
		kube := fakeclient.NewClientBuilder().WithScheme(scheme).
			WithStatusSubresource(tunnel).
			WithIndex(&gatewayv1.Gateway{}, gatewayTunnelIndex, func(client.Object) []string { return nil }).
			WithObjects(
				acct.DeepCopy(), tunnel,
				&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "default"}},
				&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "kube-system", UID: "cluster-id"}},
				&corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: "tok", Namespace: "default"}, Data: map[string][]byte{"token": []byte("t")}},
			).Build()
		rec := events.NewFakeRecorder(16)
		r := &CloudflareTunnelReconciler{
			Client: kube, APIReader: kube, Scheme: scheme,
			Recorder: rec, DriftPolicy: DriftPolicyHold,
			NewCloudflareClient: factory.Client,
			Now:                 func() time.Time { return now },
		}
		req := ctrl.Request{NamespacedName: client.ObjectKeyFromObject(tunnel)}
		if _, err := r.Reconcile(ctx, req); err != nil {
			t.Fatalf("converge DNS tunnel: %v", err)
		}
		var stored v1alpha1.CloudflareTunnel
		if err := kube.Get(ctx, req.NamespacedName, &stored); err != nil {
			t.Fatal(err)
		}
		if len(stored.Status.DNSRecords) != 1 {
			t.Fatalf("expected 1 DNS record status, got %#v", stored.Status.DNSRecords)
		}
		recID := stored.Status.DNSRecords[0].RecordID
		record, ok := factory.DNSRecord("zone-example", recID)
		if !ok {
			t.Fatal("expected created remote DNS record")
		}

		// Out-of-band Cloudflare DNS edit (Proxied flipped false on Cloudflare while previous == desired) -> DriftHold.
		record.Proxied = false
		factory.PutDNS("zone-example", record)
		cnameUpdatesBefore := countCall(factory.Calls(), "UpdateCNAME")
		if _, err := r.Reconcile(ctx, req); err != nil {
			t.Fatalf("DNS DriftHold reconcile: %v", err)
		}
		if got := countCall(factory.Calls(), "UpdateCNAME"); got != cnameUpdatesBefore {
			t.Fatalf("DNS DriftHold called UpdateCNAME: %d != %d", got, cnameUpdatesBefore)
		}
		if err := kube.Get(ctx, req.NamespacedName, &stored); err != nil {
			t.Fatal(err)
		}
		if dnsCond := meta.FindStatusCondition(stored.Status.Conditions, v1alpha1.CloudflareTunnelConditionDNSReady); dnsCond == nil || dnsCond.Status != metav1.ConditionFalse || dnsCond.Reason != "DriftHold" {
			t.Fatalf("DNSReady = %#v, want False/DriftHold", dnsCond)
		}

		// K8s DNS spec edit (Proxied set to false) changes desired != previous -> updates without DriftHold!
		proxiedFalse := false
		stored.Spec.DNS.Proxied = &proxiedFalse
		stored.Generation++
		if err := kube.Update(ctx, &stored); err != nil {
			t.Fatal(err)
		}
		record.Proxied = true // simulate remote still differs from new desired
		factory.PutDNS("zone-example", record)
		if _, err := r.Reconcile(ctx, req); err != nil {
			t.Fatalf("K8s DNS spec edit reconcile: %v", err)
		}
		if got := countCall(factory.Calls(), "UpdateCNAME"); got != cnameUpdatesBefore+1 {
			t.Fatalf("K8s DNS spec edit did not call UpdateCNAME: %d != %d", got, cnameUpdatesBefore+1)
		}
	})
}
