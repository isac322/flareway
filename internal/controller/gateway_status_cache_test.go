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

// QA-92-24: a writer holding a stale cached tunnel snapshot must not resurrect
// Ready=True over a live ConfigApplied=False demotion. The shared conditions
// helper reads the live object through APIReader on every attempt, so the
// stale observed object can only supply identity — never condition content.
//
// The discriminator is a real informer barrier: a cache Transform holds every
// CloudflareTunnel update after the cache is warm, so the manager's cached
// client provably serves a pre-demotion object while the API server already
// carries ConfigApplied=False.
package controller

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/controller-runtime/pkg/cache"
	"sigs.k8s.io/controller-runtime/pkg/client"

	v1alpha1 "github.com/isac322/flareway/api/v1alpha1"
)

// managerCacheBarrier holds informer Transform calls once armed, freezing the
// cached view of the object kind it is installed on. Release unblocks the
// informer; it is registered as test cleanup so a failed assertion cannot
// wedge manager shutdown.
type managerCacheBarrier struct {
	armed atomic.Bool
	gate  chan struct{}
}

func newManagerCacheBarrier() *managerCacheBarrier {
	return &managerCacheBarrier{gate: make(chan struct{})}
}

func (b *managerCacheBarrier) transform(obj any) (any, error) {
	if b.armed.Load() {
		<-b.gate
	}
	return obj, nil
}

func (b *managerCacheBarrier) arm()     { b.armed.Store(true) }
func (b *managerCacheBarrier) release() {
	if b.armed.CompareAndSwap(true, false) {
		close(b.gate)
	}
}

// managerCapturingStatusClient wraps a client.Client to record the decoded
// CloudflareTunnel object returned by the API server on a successful
// Status().Apply call.
type managerCapturingStatusClient struct {
	client.Client
	applied *v1alpha1.CloudflareTunnel
	convErr error
}

func (c *managerCapturingStatusClient) Status() client.SubResourceWriter {
	return &managerCapturingStatusWriter{
		SubResourceWriter: c.Client.Status(),
		parent:            c,
	}
}

type managerCapturingStatusWriter struct {
	client.SubResourceWriter
	parent *managerCapturingStatusClient
}

func (w *managerCapturingStatusWriter) Apply(ctx context.Context, obj runtime.ApplyConfiguration, opts ...client.SubResourceApplyOption) error {
	err := w.SubResourceWriter.Apply(ctx, obj, opts...)
	if err != nil {
		return err
	}
	u, ok := obj.(runtime.Unstructured)
	if !ok {
		w.parent.convErr = runtime.NewMissingKindErr("apply response does not implement runtime.Unstructured")
		return nil
	}
	var tunnel v1alpha1.CloudflareTunnel
	if convErr := runtime.DefaultUnstructuredConverter.FromUnstructured(u.UnstructuredContent(), &tunnel); convErr != nil {
		w.parent.convErr = convErr
		return nil
	}
	w.parent.applied = &tunnel
	return nil
}

func TestQA92_24_StaleObservedCannotResurrectReady(t *testing.T) {
	barrier := newManagerCacheBarrier()
	h := newManagerHarnessOpts(t, managerHarnessOpts{
		cacheByObject: map[client.Object]cache.ByObject{
			&v1alpha1.CloudflareTunnel{}: {Transform: barrier.transform},
		},
	})
	f := h.buildFixture(t, managerFixtureSpec{dnsMode: v1alpha1.DNSModeManaged, withAccount: true})
	// LIFO defers: release the informer barrier before deleting the fixture so any
	// early test failure can still complete manager/finalizer teardown cleanly.
	defer h.deleteFixture(t, f)
	defer barrier.release()
	h.waitConverged(t, f)

	// Prove the tunnel informer is warm before arming: the cached client must
	// already serve the converged object, otherwise the staleness check below
	// would read a never-populated cache.
	h.waitFor(t, 15*time.Second, "cached tunnel visible", func() (bool, error) {
		var cached v1alpha1.CloudflareTunnel
		if err := h.client.Get(h.ctx, f.tunnelKey, &cached); err != nil {
			return false, nil
		}
		index := managerConditionIndex(cached.Status.Conditions)
		return index[v1alpha1.CloudflareTunnelConditionConfigApplied].Status == metav1.ConditionTrue &&
			index[v1alpha1.CloudflareTunnelConditionReady].Status == metav1.ConditionTrue, nil
	})

	// Hold new Gateway reconciles across the demotion and stale-write interval
	// so a delayed Pod watch event cannot promote ConfigApplied=True before the
	// assertions read the object back; drain any already-admitted passes first.
	releaseGatewayGate := h.trace.armGate(t, "gateway")
	defer releaseGatewayGate()

	h.waitFor(t, 15*time.Second, "admitted reconciles to settle", func() (bool, error) {
		for _, name := range []string{"gateway", "cloudflaretunnel"} {
			for _, entry := range h.trace.snapshot(name) {
				if !entry.ResultSeen {
					return false, nil
				}
			}
		}
		return true, nil
	})

	// Freeze the tunnel informer after the cache is warm: every later API
	// write is invisible to the cached client until release.
	barrier.arm()

	// Demote through a fresh API write: ConfigApplied=False with the
	// unconditional Ready clamp, exactly the mid-gate shape from issue #92.
	live := h.getTunnel(t, f.tunnelKey)
	demote := []metav1.Condition{{
		Type:               v1alpha1.CloudflareTunnelConditionConfigApplied,
		Status:             metav1.ConditionFalse,
		Reason:             "Pending",
		Message:            "demoted through fresh API write",
		ObservedGeneration: live.Generation,
	}}
	if err := patchTunnelConditions(h.ctx, h.direct, h.direct, tunnelConditionUpdate{
		Observed:   live,
		Conditions: demote,
		Now:        metav1.Now(),
	}); err != nil {
		t.Fatalf("publish ConfigApplied=False: %v", err)
	}
	h.waitFor(t, 10*time.Second, "live demotion", func() (bool, error) {
		current := h.getTunnel(t, f.tunnelKey)
		index := managerConditionIndex(current.Status.Conditions)
		return index[v1alpha1.CloudflareTunnelConditionConfigApplied].Status == metav1.ConditionFalse &&
			index[v1alpha1.CloudflareTunnelConditionReady].Status == metav1.ConditionFalse, nil
	})

	// The cached client must still serve the pre-demotion object — this is
	// the stale-observed discriminator, not a timing hope.
	var stale v1alpha1.CloudflareTunnel
	if err := h.client.Get(h.ctx, f.tunnelKey, &stale); err != nil {
		t.Fatalf("read cached tunnel: %v", err)
	}
	staleIndex := managerConditionIndex(stale.Status.Conditions)
	if staleIndex[v1alpha1.CloudflareTunnelConditionConfigApplied].Status != metav1.ConditionTrue ||
		staleIndex[v1alpha1.CloudflareTunnelConditionReady].Status != metav1.ConditionTrue {
		h.dumpTunnelSequence(t, f, time.Now().Add(-time.Minute))
		t.Fatalf("cache barrier failed: cached tunnel is not stale (ConfigApplied=%s Ready=%s)",
			staleIndex[v1alpha1.CloudflareTunnelConditionConfigApplied].Status,
			staleIndex[v1alpha1.CloudflareTunnelConditionReady].Status)
	}

	// The stale writer path: observed from the manager cache, write through
	// the manager client, fresh read through the manager APIReader — the same
	// wiring the reconciler uses. The stale snapshot computed Ready=True; the
	// authored delta must land (its reason survives the clamp) while the
	// status is clamped to False against the live unmet input.
	capturingClient := &managerCapturingStatusClient{Client: h.client}
	err := patchTunnelConditions(h.ctx, capturingClient, h.mgr.GetAPIReader(), tunnelConditionUpdate{
		Observed: &stale,
		Conditions: []metav1.Condition{{
			Type:               v1alpha1.CloudflareTunnelConditionReady,
			Status:             metav1.ConditionTrue,
			Reason:             "StaleCompute",
			Message:            "stale snapshot computed ready",
			ObservedGeneration: stale.Generation,
		}},
		Now: metav1.Now(),
	})
	if err != nil {
		t.Fatalf("stale-writer conditions update: %v", err)
	}
	if capturingClient.convErr != nil {
		t.Fatalf("decode Status().Apply response: %v", capturingClient.convErr)
	}
	if capturingClient.applied == nil {
		t.Fatalf("expected stale-writer Status().Apply call to persist a response")
	}

	appliedIndex := managerConditionIndex(capturingClient.applied.Status.Conditions)
	appliedReady := appliedIndex[v1alpha1.CloudflareTunnelConditionReady]
	if appliedReady.Status != metav1.ConditionFalse || appliedReady.Reason != "StaleCompute" {
		t.Fatalf("authored Ready delta did not land in Apply response: reason=%q status=%s",
			appliedReady.Reason, appliedReady.Status)
	}
	if appliedIndex[v1alpha1.CloudflareTunnelConditionConfigApplied].Status != metav1.ConditionFalse {
		t.Fatalf("stale observed resurrected ConfigApplied=%s in Apply response",
			appliedIndex[v1alpha1.CloudflareTunnelConditionConfigApplied].Status)
	}

	final := h.getTunnel(t, f.tunnelKey)
	index := managerConditionIndex(final.Status.Conditions)
	ready := index[v1alpha1.CloudflareTunnelConditionReady]
	if ready.Status == metav1.ConditionTrue {
		t.Fatalf("stale observed resurrected Ready=True over live ConfigApplied=False")
	}
	if index[v1alpha1.CloudflareTunnelConditionConfigApplied].Status != metav1.ConditionFalse {
		t.Fatalf("stale observed resurrected ConfigApplied=%s",
			index[v1alpha1.CloudflareTunnelConditionConfigApplied].Status)
	}

	// After release the informer and gated Gateway controller drain and
	// reconverge the fixture; teardown still asserts a clean delete path.
	releaseGatewayGate()
	barrier.release()
}
