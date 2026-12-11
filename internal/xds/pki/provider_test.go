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
	"context"
	"crypto/tls"
	"crypto/x509"
	"slices"
	"sync"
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

	// Replacing flareway-xds-ca causes Refresh to mint under the replacement CA immediately.
	caKey := types.NamespacedName{Namespace: SystemNamespace, Name: CASecretName}
	existingCA := &corev1.Secret{}
	if err := kube.Get(ctx, caKey, existingCA); err != nil {
		t.Fatal(err)
	}
	replacementCA, err := newCASecretInNamespace(SystemNamespace, clock())
	if err != nil {
		t.Fatal(err)
	}
	replacementCert, _, err := parseCA(replacementCA)
	if err != nil {
		t.Fatal(err)
	}
	existingCA.Data = replacementCA.Data
	if err := kube.Update(ctx, existingCA); err != nil {
		t.Fatal(err)
	}
	if err := provider.Refresh(ctx); err != nil {
		t.Fatalf("Refresh() after CA replacement error = %v", err)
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
		t.Fatal("server cert did not rotate immediately when CA Secret changed")
	}
	if err := caRotatedLeaf.CheckSignatureFrom(replacementCert); err != nil {
		t.Fatalf("rotated server leaf not signed by replacement CA: %v", err)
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

func TestServerTLSProviderWithClusterDomainSAN(t *testing.T) {
	scheme := runtime.NewScheme()
	if err := clientgoscheme.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	kube := fake.NewClientBuilder().WithScheme(scheme).Build()
	provider := NewServerTLSProvider(kube, "flareway-ops", WithNow(time.Now), WithClusterDomain(" corp.internal. "))
	if err := provider.Refresh(context.Background()); err != nil {
		t.Fatalf("Refresh() error = %v", err)
	}
	cfg := provider.TLSConfig()
	handshaked, err := cfg.GetConfigForClient(&tls.ClientHelloInfo{})
	if err != nil {
		t.Fatalf("GetConfigForClient() error = %v", err)
	}
	leaf, err := x509.ParseCertificate(handshaked.Certificates[0].Certificate[0])
	if err != nil {
		t.Fatalf("ParseCertificate() error = %v", err)
	}
	const wantSAN = "flareway-xds.flareway-ops.svc.corp.internal"
	if !slices.Contains(leaf.DNSNames, wantSAN) {
		t.Fatalf("server cert DNSNames = %v, want %q", leaf.DNSNames, wantSAN)
	}
}
