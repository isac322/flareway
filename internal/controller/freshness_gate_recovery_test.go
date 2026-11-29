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

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	fakeclient "sigs.k8s.io/controller-runtime/pkg/client/fake"
	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"

	v1alpha1 "github.com/isac322/flareway/api/v1alpha1"
	flarecloudflare "github.com/isac322/flareway/internal/cloudflare"
	"github.com/isac322/flareway/internal/freshness"
)

// QA-2C-1 + QA-2-REG-3: An unconverged object (stale ObservedGeneration,
// Ready=False, Accepted=False, or Programmed=False) must never open the
// freshness gate even when AppliedHash matches and AppliedAt / Latch are fresh.
// Conversely, an unrelated external condition (e.g., ExternalCheck=False) must
// not block the gate and must be preserved across stamp writes.
func TestQA2C_1_GateRequiresCurrentGenerationConvergenceAndPreservesExternalConditions(t *testing.T) {
	ctx := context.Background()
	vnet := virtualNetworkFixture("tenant", "prod", virtualNetworkTestClock)
	vnet.Generation = 1
	scheme := virtualNetworkTestScheme(t)
	counter := &statusWriteCounter{}
	kube := fakeclient.NewClientBuilder().WithScheme(scheme).
		WithStatusSubresource(&v1alpha1.VirtualNetwork{}).
		WithObjects(
			&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "kube-system", UID: types.UID("cluster-id")}},
			&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "tenant", Labels: map[string]string{"tenant": "true"}}},
			&corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: "tenant", Name: "api-token"}, Data: map[string][]byte{"token": []byte("value")}},
			virtualNetworkTestAccount(),
			vnet,
		).
		WithInterceptorFuncs(counter.funcs()).
		Build()
	api := newFakePrivateNetworkCloudflare()
	now := virtualNetworkTestClock
	latch := freshness.NewLatch()
	policy := freshness.DefaultPolicy()
	reconciler := &VirtualNetworkReconciler{
		Client: kube, Scheme: scheme, NewCloudflareClient: api.Client,
		Now: func() time.Time { return now }, Freshness: policy, Invalidator: latch,
	}
	key := client.ObjectKeyFromObject(vnet)
	pass := func(t *testing.T, label string) []string {
		t.Helper()
		before := len(api.calls)
		if _, err := reconciler.Reconcile(ctx, ctrl.Request{NamespacedName: key}); err != nil {
			t.Fatalf("%s reconcile: %v", label, err)
		}
		return api.calls[before:]
	}

	// Converge to steady state.
	pass(t, "create")
	now = now.Add(5 * time.Second)
	pass(t, "rebind")
	now = now.Add(5 * time.Second)
	if calls := pass(t, "steady"); len(calls) != 0 {
		t.Fatalf("expected steady state gate open, got calls: %v", calls)
	}

	// Simulate an unconverged status at the same generation (Ready=False) with
	// AppliedHash & AppliedAt intact and Latch fresh. The gate MUST stay closed
	// and reconcile back to Ready=True.
	var stored v1alpha1.VirtualNetwork
	if err := kube.Get(ctx, key, &stored); err != nil {
		t.Fatal(err)
	}
	meta.SetStatusCondition(&stored.Status.Conditions, metav1.Condition{
		Type: v1alpha1.PrivateNetworkConditionReady, Status: metav1.ConditionFalse,
		Reason: "TransientError", Message: "lost secret", ObservedGeneration: stored.Generation,
	})
	if err := kube.Status().Update(ctx, &stored); err != nil {
		t.Fatal(err)
	}
	now = now.Add(5 * time.Second)
	if calls := pass(t, "recover from Ready=False"); len(calls) == 0 {
		t.Fatal("QA-2C-1 FAIL: gate opened while Ready=False with matching AppliedHash")
	}
	if err := kube.Get(ctx, key, &stored); err != nil {
		t.Fatal(err)
	}
	if !meta.IsStatusConditionTrue(stored.Status.Conditions, v1alpha1.PrivateNetworkConditionReady) {
		t.Fatalf("VirtualNetwork did not recover Ready=True: %+v", stored.Status.Conditions)
	}

	// Stale ObservedGeneration on status/conditions must also keep gate closed.
	stored.Generation = 2
	if err := kube.Update(ctx, &stored); err != nil {
		t.Fatal(err)
	}
	// Restore AppliedHash check illusion by keeping spec identical while generation bumped:
	// status.ObservedGeneration is 1 while Generation is 2.
	now = now.Add(5 * time.Second)
	if calls := pass(t, "stale ObservedGeneration"); len(calls) == 0 {
		t.Fatal("QA-2C-1 FAIL: gate opened while ObservedGeneration (1) != Generation (2)")
	}
	if err := kube.Get(ctx, key, &stored); err != nil {
		t.Fatal(err)
	}
	if stored.Status.ObservedGeneration != 2 {
		t.Fatalf("ObservedGeneration = %d, want 2", stored.Status.ObservedGeneration)
	}

	// QA-2-REG-3: An external condition (Status: False) must NOT block the gate
	// and must be preserved across steady-state and TTL re-verify passes.
	meta.SetStatusCondition(&stored.Status.Conditions, metav1.Condition{
		Type: "ExternalCheck", Status: metav1.ConditionFalse,
		Reason: "ThirdPartyPending", Message: "external system condition",
		ObservedGeneration: stored.Generation,
	})
	if err := kube.Status().Update(ctx, &stored); err != nil {
		t.Fatal(err)
	}
	now = now.Add(5 * time.Second)
	counter.writes = 0
	if calls := pass(t, "steady with external condition"); len(calls) != 0 {
		t.Fatalf("QA-2-REG-3 FAIL: external condition closed gate: %v", calls)
	}
	if counter.writes != 0 {
		t.Fatalf("QA-2-REG-3 FAIL: steady state with external condition wrote status %d times", counter.writes)
	}
	now = now.Add(policy.TTL(freshness.GradeTraffic) + time.Second)
	if calls := pass(t, "expired re-verify with external condition"); len(calls) == 0 {
		t.Fatal("expired re-verify did not read remote")
	}
	if err := kube.Get(ctx, key, &stored); err != nil {
		t.Fatal(err)
	}
	ext := meta.FindStatusCondition(stored.Status.Conditions, "ExternalCheck")
	if ext == nil || ext.Status != metav1.ConditionFalse || ext.Reason != "ThirdPartyPending" {
		t.Fatalf("QA-2-REG-3 FAIL: external condition was clobbered: %+v", ext)
	}

	// Verify gateConvergedForKind across all 19 gated CRD kinds.
	allGatedKinds := []string{
		"VirtualNetwork", "NetworkRoute", "HostnameRoute", "IdentityProvider",
		"AccessGroup", "AccessPolicy", "AccessCustomPage", "AccessInfrastructureTarget",
		"AccessStandaloneApplication", "AccessApplication", "DeviceSettings",
		"DeviceProfile", "DevicePostureRule", "DevicePostureIntegration",
		"ServiceToken", "WARPConnector", "ZeroTrustList", "ZeroTrustGatewayPolicy",
		"ZeroTrustOrganization",
	}
	for _, kind := range allGatedKinds {
		readyType := "Ready"
		if kind == "AccessApplication" {
			readyType = accessApplicationConditionProgrammed
		}
		converged := []metav1.Condition{
			{Type: "Accepted", Status: metav1.ConditionTrue, ObservedGeneration: 3},
			{Type: readyType, Status: metav1.ConditionTrue, ObservedGeneration: 3},
			{Type: "ExternalCustom", Status: metav1.ConditionFalse, ObservedGeneration: 3},
		}
		if !gateConvergedForKind(kind, 3, 3, converged) {
			t.Fatalf("%s failed convergence check with current-gen conditions and external condition", kind)
		}
		if gateConvergedForKind(kind, 3, 2, converged) {
			t.Fatalf("%s converged with stale status.ObservedGeneration", kind)
		}
		demoted := []metav1.Condition{
			{Type: "Accepted", Status: metav1.ConditionTrue, ObservedGeneration: 3},
			{Type: readyType, Status: metav1.ConditionFalse, ObservedGeneration: 3},
		}
		if gateConvergedForKind(kind, 3, 3, demoted) {
			t.Fatalf("%s converged with %s=False", kind, readyType)
		}
		staleCond := []metav1.Condition{
			{Type: "Accepted", Status: metav1.ConditionTrue, ObservedGeneration: 3},
			{Type: readyType, Status: metav1.ConditionTrue, ObservedGeneration: 2},
		}
		if gateConvergedForKind(kind, 3, 3, staleCond) {
			t.Fatalf("%s converged with stale %s.ObservedGeneration", kind, readyType)
		}
	}
}

// QA-2C-2 + QA-2-REG-1 + QA-2-REG-2 + QA-2-REG-4:
// Pre-gate / dependency / credential loss -> restore must recover IMMEDIATELY
// on the next reconcile across gated CRD families without sticking Ready=False
// until TTL expiry (or forever under sweep confirmation).
func TestQA2C_2_TransientPreGateFailureRecoveryAcrossFamilies(t *testing.T) {
	t.Run("VirtualNetwork secret loss and restore", func(t *testing.T) {
		ctx := context.Background()
		reconciler, api, kube, key, now := gatedVirtualNetworkWorld(t)
		reconcile := func(label string, wantErr bool) int {
			t.Helper()
			before := len(api.calls)
			_, err := reconciler.Reconcile(ctx, ctrl.Request{NamespacedName: key})
			if wantErr && err == nil {
				t.Fatalf("%s: expected error, got nil", label)
			}
			if !wantErr && err != nil {
				t.Fatalf("%s: unexpected error: %v", label, err)
			}
			return len(api.calls) - before
		}

		// Record a sweep confirmation on the converged object before failure.
		var stored v1alpha1.VirtualNetwork
		if err := kube.Get(ctx, key, &stored); err != nil {
			t.Fatal(err)
		}
		reconciler.Invalidator.SetBaseline("VirtualNetwork", key, stored.Status.AppliedHash, func(any) bool { return true })
		reconciler.Invalidator.ConfirmContent("VirtualNetwork", key, "listed", *now)

		// Delete API token secret -> pre-gate failure demotes Ready=False.
		secret := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: "tenant", Name: "api-token"}}
		if err := kube.Delete(ctx, secret); err != nil {
			t.Fatal(err)
		}
		*now = now.Add(5 * time.Second)
		reconcile("secret deleted", true)
		if err := kube.Get(ctx, key, &stored); err != nil {
			t.Fatal(err)
		}
		if meta.IsStatusConditionTrue(stored.Status.Conditions, v1alpha1.PrivateNetworkConditionReady) {
			t.Fatalf("expected Ready=False after secret deletion: %+v", stored.Status.Conditions)
		}
		if _, ok := reconciler.Invalidator.ConfirmedAt("VirtualNetwork", key, stored.Status.AppliedHash); ok {
			t.Fatal("demoted VirtualNetwork kept sweep confirmation in latch")
		}

		// Restore secret -> MUST recover immediately within 1s (well inside TTL!).
		if err := kube.Create(ctx, &corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{Namespace: "tenant", Name: "api-token"},
			Data:       map[string][]byte{"token": []byte("value")},
		}); err != nil {
			t.Fatal(err)
		}
		*now = now.Add(time.Second)
		if calls := reconcile("secret restored", false); calls == 0 {
			t.Fatal("QA-2C-2 FAIL: VirtualNetwork skipped recovery behind stale gate after secret restore")
		}
		if err := kube.Get(ctx, key, &stored); err != nil {
			t.Fatal(err)
		}
		if !meta.IsStatusConditionTrue(stored.Status.Conditions, v1alpha1.PrivateNetworkConditionReady) {
			t.Fatalf("VirtualNetwork did not recover Ready=True: %+v", stored.Status.Conditions)
		}

		// QA-2-REG-1: Steady state after recovery makes 0 remote calls.
		*now = now.Add(5 * time.Second)
		if calls := reconcile("post-recovery steady", false); calls != 0 {
			t.Fatalf("QA-2-REG-1 FAIL: steady state after recovery made %d calls", calls)
		}

		// QA-2-REG-4: --freshness-*=0 disables gate and forces remote read.
		reconciler.Freshness = freshness.Policy{}
		*now = now.Add(time.Second)
		if calls := reconcile("zero policy", false); calls == 0 {
			t.Fatal("QA-2-REG-4 FAIL: zero freshness policy gated remote reads")
		}

		// QA-2-REG-2: ObserveOnly always performs direct remote reads.
		reconciler.Freshness = freshness.DefaultPolicy()
		if err := kube.Get(ctx, key, &stored); err != nil {
			t.Fatal(err)
		}
		stored.Spec.ManagementPolicy = v1alpha1.ManagementPolicyObserveOnly
		stored.Spec.ExternalRef = &v1alpha1.VirtualNetworkExternalReference{VirtualNetworkID: stored.Status.VirtualNetworkID}
		if err := kube.Update(ctx, &stored); err != nil {
			t.Fatal(err)
		}
		*now = now.Add(time.Second)
		if calls := reconcile("observe-only pass 1", false); calls == 0 {
			t.Fatal("QA-2-REG-2 FAIL: ObserveOnly pass 1 made 0 calls")
		}
		*now = now.Add(time.Second)
		if calls := reconcile("observe-only pass 2", false); calls == 0 {
			t.Fatal("QA-2-REG-2 FAIL: ObserveOnly pass 2 was gated")
		}
	})

	t.Run("AccessPolicy secret loss and restore", func(t *testing.T) {
		ctx := context.Background()
		object := &v1alpha1.AccessPolicy{
			ObjectMeta: metav1.ObjectMeta{Name: "policy", Namespace: "tenant", UID: "policy-uid", Generation: 1, Finalizers: []string{v1alpha1.AccessPolicyFinalizer}},
			Spec: v1alpha1.AccessPolicySpec{
				AccountRef: corev1.LocalObjectReference{Name: "account"}, Name: "policy",
				Decision:         v1alpha1.AccessPolicyDecisionAllow,
				Include:          []v1alpha1.AccessRule{{Email: &v1alpha1.AccessEmailRule{Email: "user@example.test"}}},
				ManagementPolicy: v1alpha1.ManagementPolicyManaged,
			},
		}
		world := newContentBaselineWorld(t, object)
		store := newFakeAccessResourceCloudflare()
		remote := &recordingAccessAPI{AccessAPI: store}
		reconciler := &AccessPolicyReconciler{
			Client: world.kube, Scheme: world.scheme,
			NewCloudflareClient: func(string, string) (flarecloudflare.AccessAPI, error) { return remote, nil },
			Now:                 world.clock, Freshness: world.policy, Invalidator: world.latch,
		}
		key := client.ObjectKeyFromObject(object)
		for _, step := range []time.Duration{0, 5 * time.Second} {
			world.now = world.now.Add(step)
			if _, err := reconciler.Reconcile(ctx, ctrl.Request{NamespacedName: key}); err != nil {
				t.Fatalf("converge AccessPolicy: %v", err)
			}
		}

		if err := world.kube.Delete(ctx, &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: "tenant", Name: "api-token"}}); err != nil {
			t.Fatal(err)
		}
		world.now = world.now.Add(5 * time.Second)
		_, _ = reconciler.Reconcile(ctx, ctrl.Request{NamespacedName: key})

		if err := world.kube.Create(ctx, &corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{Namespace: "tenant", Name: "api-token"},
			Data:       map[string][]byte{"token": []byte("value")},
		}); err != nil {
			t.Fatal(err)
		}
		world.now = world.now.Add(time.Second)
		before := remote.count()
		if _, err := reconciler.Reconcile(ctx, ctrl.Request{NamespacedName: key}); err != nil {
			t.Fatalf("recover AccessPolicy: %v", err)
		}
		if remote.count()-before == 0 {
			t.Fatal("QA-2C-2 FAIL: AccessPolicy skipped recovery after secret restore")
		}
		var stored v1alpha1.AccessPolicy
		if err := world.kube.Get(ctx, key, &stored); err != nil {
			t.Fatal(err)
		}
		if !meta.IsStatusConditionTrue(stored.Status.Conditions, "Ready") {
			t.Fatalf("AccessPolicy did not recover Ready=True: %+v", stored.Status.Conditions)
		}
	})

	t.Run("ServiceToken secret loss and restore", func(t *testing.T) {
		ctx := context.Background()
		now := virtualNetworkTestClock
		var world *serviceTokenWorld
		api := &serviceTokenFakeAPI{
			now:    func() time.Time { return world.clock },
			tokens: make(map[string]flarecloudflare.ServiceToken),
		}
		world = newServiceTokenWorld(t, api, now)
		world.reconciler.Freshness = freshness.DefaultPolicy()
		world.reconciler.Invalidator = freshness.NewLatch()
		world.reconciler.Now = func() time.Time { return world.clock }

		for _, step := range []time.Duration{0, 5 * time.Second} {
			world.clock = world.clock.Add(step)
			if _, err := world.reconciler.Reconcile(ctx, world.request); err != nil {
				t.Fatalf("converge ServiceToken: %v", err)
			}
		}

		if err := world.kube.Delete(ctx, &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: "tenant", Name: "api-token"}}); err != nil {
			t.Fatal(err)
		}
		world.clock = world.clock.Add(5 * time.Second)
		_, _ = world.reconciler.Reconcile(ctx, world.request)

		if err := world.kube.Create(ctx, &corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{Namespace: "tenant", Name: "api-token"},
			Data:       map[string][]byte{"token": []byte("api-token")},
		}); err != nil {
			t.Fatal(err)
		}
		world.clock = world.clock.Add(time.Second)
		before := len(api.calls)
		if _, err := world.reconciler.Reconcile(ctx, world.request); err != nil {
			t.Fatalf("recover ServiceToken: %v", err)
		}
		if len(api.calls)-before == 0 {
			t.Fatal("QA-2C-2 FAIL: ServiceToken skipped recovery after secret restore")
		}
		var stored v1alpha1.ServiceToken
		if err := world.kube.Get(ctx, world.request.NamespacedName, &stored); err != nil {
			t.Fatal(err)
		}
		if !meta.IsStatusConditionTrue(stored.Status.Conditions, "Ready") {
			t.Fatalf("ServiceToken did not recover Ready=True: %+v", stored.Status.Conditions)
		}
	})

	t.Run("AccessApplication linked to Gateway and HTTPRoute dependency loss and restore", func(t *testing.T) {
		ctx := context.Background()
		world, tunnelKey := newGatewayAccessWorld(t)

		// Bind tunnel ownership to the Gateway so revocation acknowledgement works.
		var tunnel v1alpha1.CloudflareTunnel
		if err := world.kube.Get(ctx, tunnelKey, &tunnel); err != nil {
			t.Fatal(err)
		}
		tunnel.Status.TunnelID = "remote-tunnel-id"
		tunnel.Status.OwnershipVerified = true
		tunnel.Status.GatewayRef = &corev1.LocalObjectReference{Name: "gateway"}
		tunnel.Status.GatewayUID = "gateway-uid"
		if err := world.kube.Status().Update(ctx, &tunnel); err != nil {
			t.Fatal(err)
		}

		// Add an HTTPRoute linked to the Gateway and retarget AccessApplication to it.
		pathType := gatewayv1.PathMatchPathPrefix
		pathVal := "/"
		route := &gatewayv1.HTTPRoute{
			ObjectMeta: metav1.ObjectMeta{Name: "app-route", Namespace: "tenant"},
			Spec: gatewayv1.HTTPRouteSpec{
				CommonRouteSpec: gatewayv1.CommonRouteSpec{
					ParentRefs: []gatewayv1.ParentReference{{Name: "gateway"}},
				},
				Hostnames: []gatewayv1.Hostname{"app.example.test"},
				Rules: []gatewayv1.HTTPRouteRule{{
					Matches: []gatewayv1.HTTPRouteMatch{{Path: &gatewayv1.HTTPPathMatch{Type: &pathType, Value: &pathVal}}},
				}},
			},
		}
		if err := world.kube.Create(ctx, route); err != nil {
			t.Fatal(err)
		}
		var app v1alpha1.AccessApplication
		if err := world.kube.Get(ctx, world.request.NamespacedName, &app); err != nil {
			t.Fatal(err)
		}
		app.Spec.TargetRefs = []gatewayv1.LocalPolicyTargetReferenceWithSectionName{{
			LocalPolicyTargetReference: gatewayv1.LocalPolicyTargetReference{
				Group: gatewayv1.Group(gatewayv1.GroupName), Kind: "HTTPRoute", Name: "app-route",
			},
		}}
		if err := world.kube.Update(ctx, &app); err != nil {
			t.Fatal(err)
		}

		// Converge AccessApplication to Programmed=True.
		var protectionDomain string
		for i := 0; i < 5 && protectionDomain == ""; i++ {
			world.pass(t, "bootstrap")
			if dps := world.stored(t).Status.DataPlanes; len(dps) > 0 {
				protectionDomain = dps[0].ProtectionDomain
			}
		}
		if protectionDomain == "" {
			t.Fatalf("AccessApplication never compiled DataPlanes: %+v", world.stored(t).Status)
		}
		setForwarding(t, world, tunnelKey, protectionDomain, true)
		for i := 0; i < 5; i++ {
			world.now = world.now.Add(time.Second)
			world.pass(t, "converge")
			if programmedStatus(t, world) == metav1.ConditionTrue && world.stored(t).Status.AppliedHash != "" {
				break
			}
		}
		if programmedStatus(t, world) != metav1.ConditionTrue {
			t.Fatalf("AccessApplication did not reach Programmed=True")
		}

		// Delete the token Secret (pre-gate failure -> reconcileInvalidation -> Programmed=False).
		if err := world.kube.Delete(ctx, &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: "tenant", Name: "token"}}); err != nil {
			t.Fatal(err)
		}
		world.now = world.now.Add(time.Second)
		world.pass(t, "secret lost")
		if programmedStatus(t, world) != metav1.ConditionFalse {
			t.Fatalf("expected Programmed=False after secret loss, got %v", programmedStatus(t, world))
		}
		// Restore token Secret and acknowledge Blocked on tunnel so revocation clears,
		// then restore forwarding and verify AccessApplication recovers immediately.
		if err := world.kube.Create(ctx, &corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{Namespace: "tenant", Name: "token"},
			Data:       map[string][]byte{"token": []byte("test-token")},
		}); err != nil {
			t.Fatal(err)
		}
		if err := world.kube.Get(ctx, tunnelKey, &tunnel); err != nil {
			t.Fatal(err)
		}
		tunnel.Status.ConfigVersion.Desired++
		tunnel.Status.ConfigVersion.Applied = tunnel.Status.ConfigVersion.Desired
		tunnel.Status.Hostnames = []v1alpha1.CloudflareTunnelHostnameStatus{{
			Hostname: "app.example.test", ProtectionDomain: protectionDomain,
			AccessApplication: world.request.Namespace + "/" + world.request.Name,
			Guard:             v1alpha1.HostnameGuardBlocked, AppliedVersion: tunnel.Status.ConfigVersion.Applied,
		}}
		if err := world.kube.Status().Update(ctx, &tunnel); err != nil {
			t.Fatal(err)
		}
		world.now = world.now.Add(time.Second)
		world.pass(t, "revocation clears after secret restored")
		setForwarding(t, world, tunnelKey, protectionDomain, true)
		world.now = world.now.Add(time.Second)
		calls, _ := world.pass(t, "recover Programmed")
		if len(calls) == 0 {
			t.Fatal("QA-2C-2 FAIL: AccessApplication skipped recovery behind stale gate")
		}
		if programmedStatus(t, world) != metav1.ConditionTrue {
			t.Fatalf("AccessApplication did not recover Programmed=True: %+v", world.stored(t).Status.Conditions)
		}
	})

	t.Run("ZeroTrustGatewayPolicy dependency loss and restore", func(t *testing.T) {
		ctx := context.Background()
		enabled := true
		list := &v1alpha1.ZeroTrustList{
			ObjectMeta: metav1.ObjectMeta{Namespace: "tenant", Name: "corp-ips", Generation: 1},
			Spec: v1alpha1.ZeroTrustListSpec{
				AccountRef: corev1.LocalObjectReference{Name: "account"},
				Name:       "corp-ips",
				Type:       v1alpha1.ZeroTrustListTypeIP,
				Items:      []string{"198.51.100.0/24"},
			},
			Status: v1alpha1.ZeroTrustListStatus{
				ListID:             "list-1",
				ObservedGeneration: 1,
				Conditions: []metav1.Condition{
					{Type: v1alpha1.ZeroTrustListConditionAccepted, Status: metav1.ConditionTrue, Reason: "Ready", ObservedGeneration: 1},
					{Type: v1alpha1.ZeroTrustListConditionReady, Status: metav1.ConditionTrue, Reason: "Ready", ObservedGeneration: 1},
				},
			},
		}
		policy := &v1alpha1.ZeroTrustGatewayPolicy{
			ObjectMeta: metav1.ObjectMeta{
				Namespace: "tenant", Name: "allow-egress", UID: types.UID("gp-allow-egress"),
				Generation: 1, Finalizers: []string{v1alpha1.ZeroTrustGatewayPolicyFinalizer},
			},
			Spec: v1alpha1.ZeroTrustGatewayPolicySpec{
				AccountRef:       corev1.LocalObjectReference{Name: "account"},
				Name:             "allow-egress",
				Enabled:          &enabled,
				Filters:          []v1alpha1.ZeroTrustGatewayFilter{v1alpha1.ZeroTrustGatewayFilterL4},
				Action:           v1alpha1.ZeroTrustGatewayAction("allow"),
				Traffic:          "net.dst.ip in $corp-ips",
				ListRefs:         []v1alpha1.ZeroTrustGatewayListReference{{Name: "corp-ips"}},
				ManagementPolicy: v1alpha1.ManagementPolicyManaged,
			},
		}
		kube, scheme := networkBaselineKube(t, list, policy)
		api := newFakeGlobalGatewayCloudflare()
		now := virtualNetworkTestClock
		latch := freshness.NewLatch()
		reconciler := &ZeroTrustGatewayPolicyReconciler{
			Client: kube, APIReader: kube, Scheme: scheme, NewCloudflareClient: api.Client,
			Now: func() time.Time { return now }, Freshness: freshness.DefaultPolicy(), Invalidator: latch,
		}
		key := client.ObjectKeyFromObject(policy)
		for _, step := range []time.Duration{0, 5 * time.Second} {
			now = now.Add(step)
			if _, err := reconciler.Reconcile(ctx, ctrl.Request{NamespacedName: key}); err != nil {
				t.Fatalf("converge ZeroTrustGatewayPolicy: %v", err)
			}
		}

		// Delete token Secret -> Ready=False.
		if err := kube.Delete(ctx, &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: "tenant", Name: "api-token"}}); err != nil {
			t.Fatal(err)
		}
		now = now.Add(5 * time.Second)
		_, _ = reconciler.Reconcile(ctx, ctrl.Request{NamespacedName: key})

		// Restore token Secret -> immediate recovery.
		if err := kube.Create(ctx, &corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{Namespace: "tenant", Name: "api-token"},
			Data:       map[string][]byte{"token": []byte("value")},
		}); err != nil {
			t.Fatal(err)
		}
		now = now.Add(time.Second)
		before := len(api.calls)
		if _, err := reconciler.Reconcile(ctx, ctrl.Request{NamespacedName: key}); err != nil {
			t.Fatalf("recover ZeroTrustGatewayPolicy: %v", err)
		}
		if len(api.calls)-before == 0 {
			t.Fatal("QA-2C-2 FAIL: ZeroTrustGatewayPolicy skipped recovery after secret restore")
		}
		var stored v1alpha1.ZeroTrustGatewayPolicy
		if err := kube.Get(ctx, key, &stored); err != nil {
			t.Fatal(err)
		}
		if !meta.IsStatusConditionTrue(stored.Status.Conditions, v1alpha1.ZeroTrustGatewayPolicyConditionReady) {
			t.Fatalf("ZeroTrustGatewayPolicy did not recover Ready=True: %+v", stored.Status.Conditions)
		}
	})
}
