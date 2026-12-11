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
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/intstr"
	"k8s.io/client-go/util/retry"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/controller"
	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"

	v1alpha1 "github.com/isac322/flareway/api/v1alpha1"
	"github.com/isac322/flareway/internal/dataplane"
	"github.com/isac322/flareway/internal/ir"
)

// Issue #112: Cloudflare-mode Envoy listeners bind loopback ports, so the
// conformance listener Service must not exist for a Cloudflare-mode Gateway,
// and a Service left by v0.3.0 (or by a previous conformance-mode class) must
// be removed without disturbing convergence.
func TestCloudflareModeGatewayRemovesListenerService(t *testing.T) {
	h := newManagerHarness(t)
	f := h.buildFixture(t, managerFixtureSpec{dnsMode: v1alpha1.DNSModeManaged, withAccount: true})
	defer h.deleteFixture(t, f)
	h.waitConverged(t, f)

	key := listenerServiceKey(f)
	if err := h.direct.Get(h.ctx, key, &corev1.Service{}); !apierrors.IsNotFound(err) {
		t.Fatalf("converged Cloudflare-mode Gateway owns listener Service %s (get error %v), want none", key, err)
	}

	h.createV030ListenerService(t, f)
	h.waitListenerServiceRemoved(t, f)

	current := h.getGateway(t, f.gatewayKey)
	programmed := meta.FindStatusCondition(current.Status.Conditions, string(gatewayv1.GatewayConditionProgrammed))
	if programmed == nil || programmed.Status != metav1.ConditionTrue {
		h.dumpDiagnostics(t)
		t.Fatalf("Programmed after listener Service removal = %#v, want True", programmed)
	}
}

// A Cloudflare-mode Gateway that cannot provision yet (no CloudflareAccount)
// returns before applying dataplane objects; the leftover Service must still
// go, because no Cloudflare-mode state ever wants it.
func TestCloudflareModeGatewayWithoutAccountRemovesListenerService(t *testing.T) {
	h := newManagerHarness(t)
	f := h.buildFixture(t, managerFixtureSpec{dnsMode: v1alpha1.DNSModeManaged, withAccount: false})
	defer h.deleteFixture(t, f)
	h.waitFor(t, 20*time.Second, "gateway waiting on missing account", func() (bool, error) {
		gateway := h.getGateway(t, f.gatewayKey)
		programmed := meta.FindStatusCondition(gateway.Status.Conditions, string(gatewayv1.GatewayConditionProgrammed))
		return programmed != nil && programmed.Status == metav1.ConditionFalse, nil
	})

	h.createV030ListenerService(t, f)
	h.waitListenerServiceRemoved(t, f)
}

// An admission rejection of the delete keeps the Service and surfaces as a
// Warning event, but does not hold the Gateway hostage: the Service carries
// no Cloudflare-mode traffic, so the Gateway stays Programmed. Once the delete
// is admitted, the next reconcile removes the Service.
func TestCloudflareModeListenerServiceDeleteRejectionDoesNotBlockGateway(t *testing.T) {
	var reject atomic.Bool
	events := &capturingEventRecorder{}
	rejectingClient := &serviceDeleteRejectingClient{reject: &reject}
	h := newManagerHarnessWith(t, func(gw *GatewayReconciler, _ *CloudflareTunnelReconciler) {
		rejectingClient.Client = gw.Client
		gw.Client = rejectingClient
		gw.Recorder = events
	})
	f := h.buildFixture(t, managerFixtureSpec{dnsMode: v1alpha1.DNSModeManaged, withAccount: true})
	defer h.deleteFixture(t, f)
	h.waitConverged(t, f)

	reject.Store(true)
	h.createV030ListenerService(t, f)
	key := listenerServiceKey(f)
	h.waitFor(t, 20*time.Second, "rejected listener Service delete event", func() (bool, error) {
		for _, event := range events.rejections() {
			if event.eventType == corev1.EventTypeWarning && strings.Contains(event.note, key.String()) && strings.HasSuffix(event.note, "Forbidden") {
				return true, nil
			}
		}
		return false, nil
	})
	var rejectedEntry managerReconcileEntry
	h.waitFor(t, 15*time.Second, "rejected-delete reconcile finishes", func() (bool, error) {
		for _, entry := range h.trace.snapshot("gateway") {
			if entry.ResultSeen && rejectingClient.hasRejectedID(entry.ID) {
				rejectedEntry = entry
				return true, nil
			}
		}
		return false, nil
	})
	if rejectedEntry.Result == managerResultRateLimited {
		h.dumpDiagnostics(t)
		t.Fatalf("rejected listener Service delete caused failing reconcile: %#v", rejectedEntry)
	}
	if err := h.direct.Get(h.ctx, key, &corev1.Service{}); err != nil {
		t.Fatalf("rejected delete removed the listener Service: %v", err)
	}
	programmed := meta.FindStatusCondition(h.getGateway(t, f.gatewayKey).Status.Conditions, string(gatewayv1.GatewayConditionProgrammed))
	if programmed == nil || programmed.Status != metav1.ConditionTrue {
		h.dumpDiagnostics(t)
		t.Fatalf("Programmed after rejected listener Service delete = %#v, want True", programmed)
	}

	// Admit deletes and wake the Gateway through its owned-Service watch.
	reject.Store(false)
	if err := retry.RetryOnConflict(retry.DefaultRetry, func() error {
		var service corev1.Service
		if err := h.direct.Get(h.ctx, key, &service); err != nil {
			if apierrors.IsNotFound(err) {
				return nil
			}
			return err
		}
		if service.Labels == nil {
			service.Labels = map[string]string{}
		}
		service.Labels["example.com/touched"] = "true"
		return h.direct.Update(h.ctx, &service)
	}); err != nil && !apierrors.IsNotFound(err) {
		t.Fatalf("touch listener Service: %v", err)
	}
	h.waitListenerServiceRemoved(t, f)
	h.waitConverged(t, f)
}

type serviceDeleteRejectingClient struct {
	client.Client
	reject      *atomic.Bool
	mu          sync.Mutex
	rejectedIDs map[types.UID]struct{}
}

func (c *serviceDeleteRejectingClient) Delete(ctx context.Context, object client.Object, options ...client.DeleteOption) error {
	if _, ok := object.(*corev1.Service); ok && c.reject.Load() {
		if id := controller.ReconcileIDFromContext(ctx); id != "" {
			c.mu.Lock()
			if c.rejectedIDs == nil {
				c.rejectedIDs = map[types.UID]struct{}{}
			}
			c.rejectedIDs[id] = struct{}{}
			c.mu.Unlock()
		}
		return apierrors.NewForbidden(corev1.Resource("services"), object.GetName(), errors.New("admission webhook denied the request"))
	}
	return c.Client.Delete(ctx, object, options...)
}

func (c *serviceDeleteRejectingClient) hasRejectedID(id types.UID) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	_, ok := c.rejectedIDs[id]
	return ok
}

func listenerServiceKey(f *managerFixture) types.NamespacedName {
	return types.NamespacedName{Namespace: f.namespace, Name: dataplane.ResourceName(&ir.Gateway{Key: f.gatewayKey})}
}

// createV030ListenerService recreates the object v0.3.0 applied: controlled
// by this Gateway UID, selecting the dataplane Pods, and targeting a loopback
// Envoy port. Creating it wakes the Gateway through its owned-Service watch.
func (h *managerHarness) createV030ListenerService(t *testing.T, f *managerFixture) {
	t.Helper()
	key := listenerServiceKey(f)
	gateway := h.getGateway(t, f.gatewayKey)
	leftover := &corev1.Service{
		ObjectMeta: metav1.ObjectMeta{
			Name:            key.Name,
			Namespace:       key.Namespace,
			OwnerReferences: []metav1.OwnerReference{*metav1.NewControllerRef(gateway, gatewayControllerGVK())},
		},
		Spec: corev1.ServiceSpec{
			Selector: map[string]string{dataplane.GatewayLabelKey: f.namespace + "--" + f.gatewayName},
			Ports:    []corev1.ServicePort{{Name: "listener-0", Protocol: corev1.ProtocolTCP, Port: 80, TargetPort: intstr.FromInt32(18080)}},
		},
	}
	if err := h.direct.Create(h.ctx, leftover, client.FieldOwner(gatewayFieldManager)); err != nil {
		t.Fatalf("create v0.3.0 listener Service: %v", err)
	}
}

func (h *managerHarness) waitListenerServiceRemoved(t *testing.T, f *managerFixture) {
	t.Helper()
	key := listenerServiceKey(f)
	h.waitFor(t, 20*time.Second, "v0.3.0 listener Service removal", func() (bool, error) {
		err := h.direct.Get(h.ctx, key, &corev1.Service{})
		if apierrors.IsNotFound(err) {
			return true, nil
		}
		return false, err
	})
}

func TestGatewayAdmissionPatchPreservesLiveProgrammedAndAddresses(t *testing.T) {
	ctx := context.Background()
	scheme := tunnelFreshnessScheme(t)
	if err := gatewayv1.Install(scheme); err != nil {
		t.Fatalf("install gatewayv1 scheme: %v", err)
	}
	now := metav1.NewTime(time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC))
	addrType := gatewayv1.HostnameAddressType

	// Live API server object already converged to Programmed=True with Addresses.
	liveGateway := &gatewayv1.Gateway{
		ObjectMeta: metav1.ObjectMeta{Name: "gw", Namespace: "apps", UID: "gw-uid-1", Generation: 1},
		Status: gatewayv1.GatewayStatus{
			Addresses: []gatewayv1.GatewayStatusAddress{{Type: &addrType, Value: "tunnel.cfargotunnel.com"}},
			Conditions: []metav1.Condition{
				{Type: string(gatewayv1.GatewayConditionAccepted), Status: metav1.ConditionTrue, Reason: "Accepted", ObservedGeneration: 1, LastTransitionTime: now},
				{Type: string(gatewayv1.GatewayConditionProgrammed), Status: metav1.ConditionTrue, Reason: "Programmed", Message: "Live programmed", ObservedGeneration: 1, LastTransitionTime: now},
			},
			Listeners: []gatewayv1.ListenerStatus{{
				Name: "https",
				Conditions: []metav1.Condition{
					{Type: string(gatewayv1.ListenerConditionAccepted), Status: metav1.ConditionTrue, Reason: "Accepted", ObservedGeneration: 1, LastTransitionTime: now},
					{Type: string(gatewayv1.ListenerConditionResolvedRefs), Status: metav1.ConditionTrue, Reason: "ResolvedRefs", ObservedGeneration: 1, LastTransitionTime: now},
					{Type: string(gatewayv1.ListenerConditionConflicted), Status: metav1.ConditionFalse, Reason: "NoConflicts", ObservedGeneration: 1, LastTransitionTime: now},
					{Type: string(gatewayv1.ListenerConditionProgrammed), Status: metav1.ConditionTrue, Reason: "Programmed", ObservedGeneration: 1, LastTransitionTime: now},
				},
			}},
		},
	}

	// Separate cache client lags one event behind with Programmed=False and empty Addresses.
	staleCacheGateway := liveGateway.DeepCopy()
	staleCacheGateway.Status.Addresses = nil
	meta.SetStatusCondition(&staleCacheGateway.Status.Conditions, metav1.Condition{
		Type: string(gatewayv1.GatewayConditionProgrammed), Status: metav1.ConditionFalse,
		Reason: "Pending", Message: "CloudflareTunnel apps/gw is waiting for verified connector credentials", ObservedGeneration: 1, LastTransitionTime: now,
	})
	meta.SetStatusCondition(&staleCacheGateway.Status.Listeners[0].Conditions, metav1.Condition{
		Type: string(gatewayv1.ListenerConditionProgrammed), Status: metav1.ConditionFalse,
		Reason: "Pending", Message: "CloudflareTunnel apps/gw is waiting for verified connector credentials", ObservedGeneration: 1, LastTransitionTime: now,
	})

	liveClient := fake.NewClientBuilder().WithScheme(scheme).WithStatusSubresource(&gatewayv1.Gateway{}).WithObjects(liveGateway).Build()
	staleCacheClient := fake.NewClientBuilder().WithScheme(scheme).WithStatusSubresource(&gatewayv1.Gateway{}).WithObjects(staleCacheGateway).Build()

	r := &GatewayReconciler{
		Client:    liveClient,
		APIReader: liveClient,
		Now:       func() time.Time { return now.Time },
	}
	// Simulate admission-only patch prepared from a lagging informer snapshot while live APIReader holds Programmed=True,
	// mutating an admission field so patchGatewayStatus actually writes rather than short-circuiting on DeepEqual.
	desired := *staleCacheGateway.Status.DeepCopy()
	meta.SetStatusCondition(&desired.Conditions, metav1.Condition{
		Type: string(gatewayv1.GatewayConditionAccepted), Status: metav1.ConditionTrue, Reason: "Accepted",
		Message: "Gateway accepted (reconciled admission)", ObservedGeneration: 1, LastTransitionTime: now,
	})
	meta.SetStatusCondition(&desired.Listeners[0].Conditions, metav1.Condition{
		Type: string(gatewayv1.ListenerConditionAccepted), Status: metav1.ConditionTrue, Reason: "Accepted",
		Message: "Listener accepted (reconciled admission)", ObservedGeneration: 1, LastTransitionTime: now,
	})
	r.prepareGatewayStatus(&desired, staleCacheGateway)
	r.Client = &splitReaderGatewayClient{Client: liveClient, reader: staleCacheClient}
	if stale, err := r.patchGatewayAdmissionStatus(ctx, staleCacheGateway, desired); err != nil || stale {
		t.Fatalf("patchGatewayAdmissionStatus: stale=%t err=%v", stale, err)
	}

	var after gatewayv1.Gateway
	if err := liveClient.Get(ctx, client.ObjectKeyFromObject(liveGateway), &after); err != nil {
		t.Fatal(err)
	}
	if acc := meta.FindStatusCondition(after.Status.Conditions, string(gatewayv1.GatewayConditionAccepted)); acc == nil || acc.Message != "Gateway accepted (reconciled admission)" {
		t.Fatalf("expected updated Accepted admission message to persist, got %#v", acc)
	}
	if lacc := meta.FindStatusCondition(after.Status.Listeners[0].Conditions, string(gatewayv1.ListenerConditionAccepted)); lacc == nil || lacc.Message != "Listener accepted (reconciled admission)" {
		t.Fatalf("expected updated listener Accepted admission message to persist, got %#v", lacc)
	}
	if len(after.Status.Addresses) != 1 || after.Status.Addresses[0].Value != "tunnel.cfargotunnel.com" {
		t.Fatalf("expected live Addresses preserved, got %#v", after.Status.Addresses)
	}
	if prog := meta.FindStatusCondition(after.Status.Conditions, string(gatewayv1.GatewayConditionProgrammed)); prog == nil || prog.Status != metav1.ConditionTrue {
		t.Fatalf("expected live Gateway Programmed=True preserved over stale cache, got %#v", prog)
	}
	if lprog := meta.FindStatusCondition(after.Status.Listeners[0].Conditions, string(gatewayv1.ListenerConditionProgrammed)); lprog == nil || lprog.Status != metav1.ConditionTrue {
		t.Fatalf("expected live Listener Programmed=True preserved over stale cache, got %#v", lprog)
	}

	// (2) Fresh Gateway with no prior Programmed condition is initialized to Unknown/Pending.
	freshGateway := &gatewayv1.Gateway{
		ObjectMeta: metav1.ObjectMeta{Name: "fresh", Namespace: "apps", UID: "fresh-uid-1", Generation: 1},
	}
	freshClient := fake.NewClientBuilder().WithScheme(scheme).WithStatusSubresource(&gatewayv1.Gateway{}).WithObjects(freshGateway).Build()
	rFresh := &GatewayReconciler{Client: freshClient, APIReader: freshClient, Now: func() time.Time { return now.Time }}
	freshDesired := gatewayv1.GatewayStatus{
		Conditions: []metav1.Condition{{Type: string(gatewayv1.GatewayConditionAccepted), Status: metav1.ConditionTrue, Reason: "Accepted", ObservedGeneration: 1}},
		Listeners: []gatewayv1.ListenerStatus{{
			Name: "https",
			Conditions: []metav1.Condition{
				{Type: string(gatewayv1.ListenerConditionAccepted), Status: metav1.ConditionTrue, Reason: "Accepted", ObservedGeneration: 1},
				{Type: string(gatewayv1.ListenerConditionResolvedRefs), Status: metav1.ConditionTrue, Reason: "ResolvedRefs", ObservedGeneration: 1},
				{Type: string(gatewayv1.ListenerConditionConflicted), Status: metav1.ConditionFalse, Reason: "NoConflicts", ObservedGeneration: 1},
			},
		}},
	}
	if stale, err := rFresh.patchGatewayAdmissionStatus(ctx, freshGateway, freshDesired); err != nil || stale {
		t.Fatalf("fresh patchGatewayAdmissionStatus: stale=%t err=%v", stale, err)
	}
	var gotFresh gatewayv1.Gateway
	if err := freshClient.Get(ctx, client.ObjectKeyFromObject(freshGateway), &gotFresh); err != nil {
		t.Fatal(err)
	}
	if prog := meta.FindStatusCondition(gotFresh.Status.Conditions, string(gatewayv1.GatewayConditionProgrammed)); prog == nil || prog.Status != metav1.ConditionUnknown || prog.Reason != string(gatewayv1.GatewayReasonPending) {
		t.Fatalf("expected fresh Gateway Programmed=Unknown(Pending), got %#v", prog)
	}
	if lprog := meta.FindStatusCondition(gotFresh.Status.Listeners[0].Conditions, string(gatewayv1.ListenerConditionProgrammed)); lprog == nil || lprog.Status != metav1.ConditionUnknown || lprog.Reason != string(gatewayv1.ListenerReasonPending) {
		t.Fatalf("expected fresh Listener Programmed=Unknown(Pending), got %#v", lprog)
	}

	// (3) Generation bump evaluated at gen 2 transitions leftover gen-1 Programmed=True to Unknown/Pending at Generation=2.
	if err := liveClient.Get(ctx, client.ObjectKeyFromObject(liveGateway), &after); err != nil {
		t.Fatal(err)
	}
	after.Generation = 2
	if err := liveClient.Update(ctx, &after); err != nil {
		t.Fatal(err)
	}
	rGen2 := &GatewayReconciler{Client: liveClient, APIReader: liveClient, Now: func() time.Time { return now.Time }}
	if stale, err := rGen2.patchGatewayAdmissionStatus(ctx, &after, freshDesired); err != nil || stale {
		t.Fatalf("gen2 patchGatewayAdmissionStatus: stale=%t err=%v", stale, err)
	}
	if err := liveClient.Get(ctx, client.ObjectKeyFromObject(liveGateway), &after); err != nil {
		t.Fatal(err)
	}
	if prog := meta.FindStatusCondition(after.Status.Conditions, string(gatewayv1.GatewayConditionProgrammed)); prog == nil || prog.Status != metav1.ConditionUnknown || prog.ObservedGeneration != 2 {
		t.Fatalf("expected generation bump to transition Programmed to Unknown at gen 2, got %#v", prog)
	}

	// (4) Stale evaluated revision (Generation=2 while live moved to Generation=3) aborts without stamping gen-3 onto old DNSConflict.
	gen2Evaluated := after.DeepCopy()
	after.Generation = 3
	if err := liveClient.Update(ctx, &after); err != nil {
		t.Fatal(err)
	}
	meta.SetStatusCondition(&after.Status.Listeners[0].Conditions, metav1.Condition{
		Type: string(gatewayv1.ListenerConditionProgrammed), Status: metav1.ConditionFalse,
		Reason: "DNSConflict", Message: "old hostname conflict", ObservedGeneration: 2, LastTransitionTime: now,
	})
	if err := liveClient.Status().Update(ctx, &after); err != nil {
		t.Fatal(err)
	}
	staleDesired := freshDesired.DeepCopy()
	meta.SetStatusCondition(&staleDesired.Conditions, metav1.Condition{
		Type: string(gatewayv1.GatewayConditionAccepted), Status: metav1.ConditionTrue, Reason: "Accepted",
		Message: "stale gen 2 admission", ObservedGeneration: 2, LastTransitionTime: now,
	})
	if stale, err := rGen2.patchGatewayAdmissionStatus(ctx, gen2Evaluated, *staleDesired); err != nil || !stale {
		t.Fatalf("expected stale=true for gen2 pass against live gen3, got stale=%t err=%v", stale, err)
	}
	if err := liveClient.Get(ctx, client.ObjectKeyFromObject(liveGateway), &after); err != nil {
		t.Fatal(err)
	}
	if acc := meta.FindStatusCondition(after.Status.Conditions, string(gatewayv1.GatewayConditionAccepted)); acc == nil || acc.Message == "stale gen 2 admission" {
		t.Fatalf("expected live gen 3 Accepted condition untouched by stale gen 2 pass, got %#v", acc)
	}
	if lprog := meta.FindStatusCondition(after.Status.Listeners[0].Conditions, string(gatewayv1.ListenerConditionProgrammed)); lprog == nil || lprog.ObservedGeneration != 2 || lprog.Reason != "DNSConflict" {
		t.Fatalf("expected stale pass not to stamp ObservedGeneration=3 onto old DNSConflict, got %#v", lprog)
	}

	// (5) UID mismatch (recreated Gateway at same Generation) aborts without patching the new object.
	recreatedEvaluated := after.DeepCopy()
	recreatedEvaluated.UID = "gw-uid-old"
	if stale, err := rGen2.patchGatewayAdmissionStatus(ctx, recreatedEvaluated, *staleDesired); err != nil || !stale {
		t.Fatalf("expected stale=true on UID mismatch, got stale=%t err=%v", stale, err)
	}
}

func TestGatewayFullStatusPatchAbortsOnUIDAndGenerationMismatch(t *testing.T) {
	ctx := context.Background()
	scheme := tunnelFreshnessScheme(t)
	if err := gatewayv1.Install(scheme); err != nil {
		t.Fatalf("install gatewayv1 scheme: %v", err)
	}
	now := metav1.NewTime(time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC))
	addrType := gatewayv1.HostnameAddressType

	replacement := &gatewayv1.Gateway{
		ObjectMeta: metav1.ObjectMeta{Name: "gw", Namespace: "apps", UID: "gw-uid-new", Generation: 1},
		Status: gatewayv1.GatewayStatus{
			Conditions: []metav1.Condition{
				{Type: string(gatewayv1.GatewayConditionAccepted), Status: metav1.ConditionTrue, Reason: "Accepted", ObservedGeneration: 1, LastTransitionTime: now},
				{Type: string(gatewayv1.GatewayConditionProgrammed), Status: metav1.ConditionUnknown, Reason: "Pending", Message: "replacement pending", ObservedGeneration: 1, LastTransitionTime: now},
			},
		},
	}
	kube := fake.NewClientBuilder().WithScheme(scheme).WithStatusSubresource(&gatewayv1.Gateway{}).WithObjects(replacement).Build()
	r := &GatewayReconciler{Client: kube, APIReader: kube, Now: func() time.Time { return now.Time }}

	// Old deleted Gateway with same name/namespace/generation=1 must not write its Programmed=True and Addresses onto replacement.
	oldEvaluated := &gatewayv1.Gateway{
		ObjectMeta: metav1.ObjectMeta{Name: "gw", Namespace: "apps", UID: "gw-uid-old", Generation: 1},
	}
	oldDesired := gatewayv1.GatewayStatus{
		Addresses: []gatewayv1.GatewayStatusAddress{{Type: &addrType, Value: "stale.example.com"}},
		Conditions: []metav1.Condition{
			{Type: string(gatewayv1.GatewayConditionAccepted), Status: metav1.ConditionTrue, Reason: "Accepted", ObservedGeneration: 1, LastTransitionTime: now},
			{Type: string(gatewayv1.GatewayConditionProgrammed), Status: metav1.ConditionTrue, Reason: "Programmed", Message: "stale programmed", ObservedGeneration: 1, LastTransitionTime: now},
		},
	}
	if stale, err := r.patchGatewayStatusChecked(ctx, oldEvaluated, oldDesired); err != nil || !stale {
		t.Fatalf("expected stale=true on UID mismatch for full patch, got stale=%t err=%v", stale, err)
	}
	var got gatewayv1.Gateway
	if err := kube.Get(ctx, client.ObjectKeyFromObject(replacement), &got); err != nil {
		t.Fatal(err)
	}
	if len(got.Status.Addresses) != 0 {
		t.Fatalf("expected replacement Addresses untouched, got %#v", got.Status.Addresses)
	}
	if prog := meta.FindStatusCondition(got.Status.Conditions, string(gatewayv1.GatewayConditionProgrammed)); prog == nil || prog.Status != metav1.ConditionUnknown || prog.Message != "replacement pending" {
		t.Fatalf("expected replacement Programmed untouched, got %#v", prog)
	}

	// Generation mismatch also aborts full patch on matching UID.
	if err := kube.Get(ctx, client.ObjectKeyFromObject(replacement), &got); err != nil {
		t.Fatal(err)
	}
	got.Generation = 2
	if err := kube.Update(ctx, &got); err != nil {
		t.Fatal(err)
	}
	staleGen1 := got.DeepCopy()
	staleGen1.Generation = 1
	if stale, err := r.patchGatewayStatusChecked(ctx, staleGen1, oldDesired); err != nil || !stale {
		t.Fatalf("expected stale=true on Generation mismatch for full patch, got stale=%t err=%v", stale, err)
	}
	if err := kube.Get(ctx, client.ObjectKeyFromObject(replacement), &got); err != nil {
		t.Fatal(err)
	}
	if len(got.Status.Addresses) != 0 {
		t.Fatalf("expected replacement Addresses untouched on generation mismatch, got %#v", got.Status.Addresses)
	}
}

type splitReaderGatewayClient struct {
	client.Client
	reader client.Reader
}

func (c *splitReaderGatewayClient) Get(ctx context.Context, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
	return c.reader.Get(ctx, key, obj, opts...)
}
