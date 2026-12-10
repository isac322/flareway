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

package pki

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
)

func TestServerTLSProviderRotatesCAAndFailsClosed(t *testing.T) {
	scheme := runtime.NewScheme()
	if err := clientgoscheme.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	kube := fake.NewClientBuilder().WithScheme(scheme).Build()

	var mu sync.Mutex
	now := time.Now().UTC()
	clock := func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return now
	}
	advance := func(d time.Duration) {
		mu.Lock()
		defer mu.Unlock()
		now = now.Add(d)
	}

	provider := NewServerTLSProvider(kube, SystemNamespace, WithNow(clock))
	if provider.NeedLeaderElection() {
		t.Fatal("NeedLeaderElection() = true, want false so standby replicas stay warm")
	}
	if err := provider.Ready(); err == nil {
		t.Fatal("Ready() succeeded before initial Refresh")
	}

	cfg := provider.TLSConfig()
	if !cfg.SessionTicketsDisabled {
		t.Fatal("SessionTicketsDisabled = false, want true to enforce ClientCAs on every TLS 1.3 handshake")
	}
	if _, err := cfg.GetConfigForClient(&tls.ClientHelloInfo{}); err == nil {
		t.Fatal("GetConfigForClient succeeded before Refresh")
	}

	ctx := context.Background()
	if err := provider.Refresh(ctx); err != nil {
		t.Fatalf("initial Refresh() error = %v", err)
	}
	if err := provider.Ready(); err != nil {
		t.Fatalf("Ready() error after Refresh = %v", err)
	}
	firstCfg, err := cfg.GetConfigForClient(&tls.ClientHelloInfo{})
	if err != nil {
		t.Fatalf("GetConfigForClient() error = %v", err)
	}
	if !firstCfg.SessionTicketsDisabled {
		t.Fatal("per-handshake config missing SessionTicketsDisabled")
	}
	firstLeaf, err := x509.ParseCertificate(firstCfg.Certificates[0].Certificate[0])
	if err != nil {
		t.Fatal(err)
	}

	// Before the 2/3 threshold (day 59), Refresh is a no-op holding the same serial.
	advance(59 * 24 * time.Hour)
	if err := provider.Refresh(ctx); err != nil {
		t.Fatalf("Refresh() before threshold error = %v", err)
	}
	stillCfg, err := cfg.GetConfigForClient(&tls.ClientHelloInfo{})
	if err != nil {
		t.Fatal(err)
	}
	stillLeaf, err := x509.ParseCertificate(stillCfg.Certificates[0].Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	if stillLeaf.SerialNumber.Cmp(firstLeaf.SerialNumber) != 0 {
		t.Fatalf("server cert rotated prematurely at day 59: %v -> %v", firstLeaf.SerialNumber, stillLeaf.SerialNumber)
	}

	// Past day 60, Refresh mints a new server certificate.
	advance(2 * 24 * time.Hour)
	if err := provider.Refresh(ctx); err != nil {
		t.Fatalf("Refresh() at day 61 error = %v", err)
	}
	rotatedCfg, err := cfg.GetConfigForClient(&tls.ClientHelloInfo{})
	if err != nil {
		t.Fatal(err)
	}
	rotatedLeaf, err := x509.ParseCertificate(rotatedCfg.Certificates[0].Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	if rotatedLeaf.SerialNumber.Cmp(firstLeaf.SerialNumber) == 0 {
		t.Fatal("server cert serial did not change after crossing 2/3 lifetime")
	}

	// Out-of-band CA replacement enters two-phase rollover:
	// Phase 1 keeps the old-CA-signed server leaf so unsynced Envoys stay happy,
	// while trusting both old and new CAs in ClientCAs and ExtraTrustedCAs.
	caKey := types.NamespacedName{Namespace: SystemNamespace, Name: CASecretName}
	existingCA := &corev1.Secret{}
	if err := kube.Get(ctx, caKey, existingCA); err != nil {
		t.Fatal(err)
	}
	oldCACert, _, err := parseCA(existingCA)
	if err != nil {
		t.Fatal(err)
	}
	replacementCA, err := newCASecretInNamespace(SystemNamespace, clock())
	if err != nil {
		t.Fatal(err)
	}
	existingCA.Data = replacementCA.Data
	if err := kube.Update(ctx, existingCA); err != nil {
		t.Fatal(err)
	}
	var stateChanges atomic.Int32
	provider.onStateChange = func() { stateChanges.Add(1) }
	if err := provider.Refresh(ctx); err != nil {
		t.Fatalf("Refresh() Phase 1 error = %v", err)
	}
	phase1Cfg, err := cfg.GetConfigForClient(&tls.ClientHelloInfo{})
	if err != nil {
		t.Fatal(err)
	}
	phase1Leaf, err := x509.ParseCertificate(phase1Cfg.Certificates[0].Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	if phase1Leaf.SerialNumber.Cmp(rotatedLeaf.SerialNumber) != 0 {
		t.Fatalf("Phase 1 switched server leaf prematurely before clients synced: %v -> %v", rotatedLeaf.SerialNumber, phase1Leaf.SerialNumber)
	}
	extras := provider.ExtraTrustedCAs(clock())
	if len(extras) != 1 || !bytes.Equal(extras[0].Raw, oldCACert.Raw) {
		t.Fatalf("Phase 1 ExtraTrustedCAs = %v, want old CA", len(extras))
	}

	// Client Secret minted during Phase 1/2 carries BOTH CA certificates in ca.crt.
	phase1Secret, err := EnsureClientCertInNamespaceWithTrustAt(
		ctx, kube,
		types.NamespacedName{Namespace: "apps", Name: "rollover"},
		metav1.OwnerReference{
			APIVersion: "gateway.networking.k8s.io/v1", Kind: "Gateway",
			Name: "rollover", UID: "roll-uid",
			Controller: func() *bool { b := true; return &b }(),
		},
		SystemNamespace, clock(), extras,
	)
	if err != nil {
		t.Fatal(err)
	}
	newCACert, _, err := parseCA(replacementCA)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(phase1Secret.Data["ca.crt"], caSecretCertificatePEM(newCACert)) ||
		!bytes.Contains(phase1Secret.Data["ca.crt"], caSecretCertificatePEM(oldCACert)) {
		t.Fatal("client Secret ca.crt during rollover missing dual-CA bundle")
	}

	// Phase 2 (after 5m rollover grace): server leaf switches to replacement CA while keeping old CA trusted.
	advance(defaultCARolloverGrace)
	if err := provider.Refresh(ctx); err != nil {
		t.Fatalf("Refresh() Phase 2 error = %v", err)
	}
	caRotatedCfg, err := cfg.GetConfigForClient(&tls.ClientHelloInfo{})
	if err != nil {
		t.Fatal(err)
	}
	caRotatedLeaf, err := x509.ParseCertificate(caRotatedCfg.Certificates[0].Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	if caRotatedLeaf.SerialNumber.Cmp(rotatedLeaf.SerialNumber) == 0 {
		t.Fatal("server cert did not switch to replacement CA in Phase 2")
	}
	if err := caRotatedLeaf.CheckSignatureFrom(newCACert); err != nil {
		t.Fatalf("Phase 2 server leaf was not signed by replacement CA: %v", err)
	}
	if extras2 := provider.ExtraTrustedCAs(clock()); len(extras2) != 1 {
		t.Fatalf("Phase 2 should still retain old CA in ExtraTrustedCAs, got %d", len(extras2))
	}

	// Phase 3 (after another 5m): old CA is retired cleanly.
	advance(defaultCARolloverGrace)
	if err := provider.Refresh(ctx); err != nil {
		t.Fatalf("Refresh() Phase 3 error = %v", err)
	}
	if extras3 := provider.ExtraTrustedCAs(clock()); len(extras3) != 0 {
		t.Fatalf("Phase 3 should have retired old CA, got %d extras", len(extras3))
	}
	if stateChanges.Load() < 3 {
		t.Fatalf("expected onStateChange notifications across rollover phases, got %d", stateChanges.Load())
	}

	// Notify wakes Start loop immediately.
	notifyCtx, cancelNotify := context.WithCancel(context.Background())
	defer cancelNotify()
	startDone := make(chan error, 1)
	go func() { startDone <- provider.Start(notifyCtx) }()
	provider.Notify()
	cancelNotify()
	if err := <-startDone; err != nil {
		t.Fatalf("provider.Start() after Notify = %v", err)
	}

	// Advancing past leaf NotAfter fails closed on both GetConfigForClient and Ready.
	mu.Lock()
	now = caRotatedLeaf.NotAfter.Add(time.Minute)
	mu.Unlock()
	if _, err := cfg.GetConfigForClient(&tls.ClientHelloInfo{}); err == nil {
		t.Fatal("GetConfigForClient succeeded after server leaf expiry")
	}
	if err := provider.Ready(); err == nil {
		t.Fatal("Ready() succeeded after server leaf expiry")
	}
}

func TestNextClientCertRotationDelay(t *testing.T) {
	if delay, ok := NextClientCertRotationDelay(nil, time.Now()); ok || delay != 0 {
		t.Fatalf("nil secret = (%v, %v), want (0, false)", delay, ok)
	}
	malformed := &corev1.Secret{Data: map[string][]byte{corev1.TLSCertKey: []byte("not-pem")}}
	if delay, ok := NextClientCertRotationDelay(malformed, time.Now()); ok || delay != 0 {
		t.Fatalf("malformed secret = (%v, %v), want (0, false)", delay, ok)
	}

	scheme := runtime.NewScheme()
	if err := clientgoscheme.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	kube := fake.NewClientBuilder().WithScheme(scheme).Build()
	gwKey := types.NamespacedName{Namespace: "apps", Name: "web"}
	owner := metav1.OwnerReference{
		APIVersion: "gateway.networking.k8s.io/v1",
		Kind:       "Gateway",
		Name:       "web",
		UID:        "gw-uid",
		Controller: func() *bool { b := true; return &b }(),
	}
	issuedAt := time.Now().UTC()
	secret, err := EnsureClientCertInNamespaceAt(context.Background(), kube, gwKey, owner, SystemNamespace, issuedAt)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := parseLeaf(secret.Data[corev1.TLSCertKey])
	if err != nil {
		t.Fatal(err)
	}
	rt := RotationTime(leaf)
	delay, ok := NextClientCertRotationDelay(secret, issuedAt)
	if !ok || delay <= 0 {
		t.Fatalf("initial NextClientCertRotationDelay = (%v, %v), want positive duration", delay, ok)
	}
	if delay != rt.Sub(issuedAt) {
		t.Fatalf("delay = %v, want %v", delay, rt.Sub(issuedAt))
	}
	dueDelay, ok := NextClientCertRotationDelay(secret, rt)
	if !ok || dueDelay != 0 {
		t.Fatalf("at RotationTime delay = (%v, %v), want (0, true)", dueDelay, ok)
	}
}
