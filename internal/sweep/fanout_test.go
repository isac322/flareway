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

package sweep

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-logr/logr"
	"golang.org/x/time/rate"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	fakeclient "sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/event"

	v1alpha1 "github.com/isac322/flareway/api/v1alpha1"
	flarecloudflare "github.com/isac322/flareway/internal/cloudflare"
	"github.com/isac322/flareway/internal/freshness"
)

// QA-2A-1 + QA-2-REG-5: Per-kind sweep fan-out must deliver every
// CloudflareTunnel drift wakeup to ALL subscribers for CloudflareTunnel (both
// the tunnel controller and the Gateway controller) without unrelated kind
// subscribers stealing events, while preserving per-account isolation.
func TestQA2A_1_SweepFanoutToAllKindSubscribers(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	scheme := runtime.NewScheme()
	if err := clientgoscheme.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	if err := v1alpha1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}

	// Account A has a missing tunnel; Account B is unready/broken so it must
	// not affect Account A's sweep or wakeups (QA-2-REG-5).
	accountA := &v1alpha1.CloudflareAccount{
		ObjectMeta: metav1.ObjectMeta{Name: "acct-a"},
		Spec: v1alpha1.CloudflareAccountSpec{
			AccountID: "acct-a-id",
			Credentials: v1alpha1.CloudflareAccountCredentials{
				APITokenSecretRef: v1alpha1.NamespacedSecretKeyReference{
					Namespace: "operator", Name: "token-a", Key: "token",
				},
			},
		},
		Status: v1alpha1.CloudflareAccountStatus{Conditions: []metav1.Condition{
			{Type: v1alpha1.CloudflareAccountConditionAccepted, Status: metav1.ConditionTrue},
			{Type: v1alpha1.CloudflareAccountConditionCredentialsValid, Status: metav1.ConditionTrue},
		}},
	}
	accountB := &v1alpha1.CloudflareAccount{
		ObjectMeta: metav1.ObjectMeta{Name: "acct-b"},
		Spec: v1alpha1.CloudflareAccountSpec{
			AccountID: "acct-b-id",
			Credentials: v1alpha1.CloudflareAccountCredentials{
				APITokenSecretRef: v1alpha1.NamespacedSecretKeyReference{
					Namespace: "operator", Name: "missing-secret", Key: "token",
				},
			},
		},
		Status: v1alpha1.CloudflareAccountStatus{Conditions: []metav1.Condition{
			{Type: v1alpha1.CloudflareAccountConditionAccepted, Status: metav1.ConditionTrue},
			{Type: v1alpha1.CloudflareAccountConditionCredentialsValid, Status: metav1.ConditionTrue},
		}},
	}
	tunnel := &v1alpha1.CloudflareTunnel{
		ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "edge", UID: types.UID("tunnel-uid")},
		Spec: v1alpha1.CloudflareTunnelSpec{
			AccountRef:       corev1.LocalObjectReference{Name: "acct-a"},
			ManagementPolicy: v1alpha1.ManagementPolicyManaged,
		},
		Status: v1alpha1.CloudflareTunnelStatus{TunnelID: "missing-remote-tunnel", OwnershipVerified: true},
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"success":true,"errors":[],"messages":[],"result":[]}`))
	}))
	defer srv.Close()

	kube := fakeclient.NewClientBuilder().WithScheme(scheme).WithObjects(
		accountA, accountB, tunnel,
		&corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{Namespace: "operator", Name: "token-a"},
			Data:       map[string][]byte{"token": []byte("tok")},
		},
		&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "kube-system", UID: types.UID("cluster-uid")}},
	).Build()

	latch := freshness.NewLatch()
	sweeper := NewSweeper(SweeperOptions{
		Client:            kube,
		APIReader:         kube,
		Scheme:            scheme,
		CloudflareFactory: flarecloudflare.NewFactory(
			logr.Discard(),
			flarecloudflare.WithBaseURL(srv.URL),
			flarecloudflare.WithLimiter(rate.NewLimiter(rate.Inf, 0)),
			flarecloudflare.WithListLimiter(rate.NewLimiter(rate.Inf, 0)),
		),
		Invalidator:       latch,
		Logger:            logr.Discard(),
		OperatorNamespace: "operator",
		SweepRateLimit:    1e9,
		SweepRateBurst:    100,
		Targets: []TargetDescriptor{{
			Kind:  "CloudflareTunnel",
			Grade: freshness.GradeTraffic,
			SweepFunc: func(_ context.Context, _ *AccountSweeper) ([]DriftItem, error) {
				return []DriftItem{{
					Kind:           "CloudflareTunnel",
					TargetKind:     "CloudflareTunnel",
					NamespacedName: types.NamespacedName{Namespace: "apps", Name: "edge"},
					RemoteID:       "missing-remote-tunnel",
					Case:           DriftCaseMissing,
					Reason:         "missing",
				}}, nil
			},
		}},
	})

	tunnelSub := sweeper.EventsForKind("CloudflareTunnel")
	gatewaySub := sweeper.EventsForKind("CloudflareTunnel")
	unrelatedSub := sweeper.EventsForKind("VirtualNetwork")

	sweeper.reconcileAccounts(ctx)
	defer sweeper.stopAll()
	runner, ok := sweeper.accounts["acct-a"]
	if !ok {
		t.Fatal("Account A sweeper did not start")
	}
	if _, failedStarted := sweeper.accounts["acct-b"]; failedStarted {
		t.Fatal("Account B with missing token Secret unexpectedly started a sweeper")
	}

	// Drain one event via unrelatedSub first to prove a single shared channel
	// allows an unrelated subscriber to steal the wakeup from Tunnel & Gateway.
	stopDrain := make(chan struct{})
	var stolen atomic.Int64
	var drainWG sync.WaitGroup
	drainWG.Add(1)
	go func() {
		defer drainWG.Done()
		for {
			select {
			case <-stopDrain:
				return
			case <-unrelatedSub:
				stolen.Add(1)
			}
		}
	}()

	// Trigger one drift pass.
	items, _, err := runner.RunTargetOnce(ctx, runner.targets[0])
	if err != nil {
		t.Fatalf("RunTargetOnce: %v", err)
	}
	runner.handleDriftResults(ctx, items)
	// Give the unrelated goroutine a chance to steal if shared.
	time.Sleep(20 * time.Millisecond)
	close(stopDrain)
	drainWG.Wait()

	if count := stolen.Load(); count > 0 {
		t.Fatalf("unrelated kind subscriber stole %d CloudflareTunnel drift event(s)", count)
	}

	expectTunnelEvent := func(name string, ch <-chan event.GenericEvent) {
		t.Helper()
		select {
		case ev := <-ch:
			if ev.Object == nil || ev.Object.GetNamespace() != "apps" || ev.Object.GetName() != "edge" {
				t.Fatalf("%s received unexpected event object: %#v", name, ev.Object)
			}
		case <-time.After(200 * time.Millisecond):
			t.Fatalf("%s did not receive CloudflareTunnel drift wakeup", name)
		}
	}
	expectTunnelEvent("CloudflareTunnel subscriber", tunnelSub)
	expectTunnelEvent("Gateway subscriber", gatewaySub)
}
