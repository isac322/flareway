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
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net/url"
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

func TestClientSecretIssuedByCA(t *testing.T) {
	scheme := runtime.NewScheme()
	if err := clientgoscheme.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	kube := fake.NewClientBuilder().WithScheme(scheme).Build()
	now := time.Now().UTC()
	caSec, err := EnsureCAInNamespace(context.Background(), kube, SystemNamespace)
	if err != nil {
		t.Fatal(err)
	}
	caCert, _, err := parseCA(caSec)
	if err != nil {
		t.Fatal(err)
	}

	gwKey := types.NamespacedName{Namespace: "apps", Name: "edge"}
	owner := metav1.OwnerReference{
		APIVersion: "gateway.networking.k8s.io/v1",
		Kind:       "Gateway",
		Name:       "edge",
		UID:        "gw-uid",
		Controller: func() *bool { b := true; return &b }(),
	}
	sec, err := EnsureClientCertInNamespaceAt(context.Background(), kube, gwKey, owner, SystemNamespace, now.Add(-100*24*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if !ClientSecretIssuedByCA(sec, gwKey, caCert) {
		t.Fatal("ClientSecretIssuedByCA rejected expired operator-CA-signed Secret for matching Gateway")
	}
	if ClientSecretIssuedByCA(sec, types.NamespacedName{Namespace: "apps", Name: "other"}, caCert) {
		t.Fatal("ClientSecretIssuedByCA accepted wrong SPIFFE Gateway identity")
	}

	// Self-signed Secret must be rejected even with matching SPIFFE URI.
	rogueKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	rogueTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(99),
		Subject:      pkix.Name{CommonName: "rogue"},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		URIs:         []*url.URL{SPIFFEURI(gwKey)},
	}
	rogueDER, err := x509.CreateCertificate(rand.Reader, rogueTmpl, rogueTmpl, &rogueKey.PublicKey, rogueKey)
	if err != nil {
		t.Fatal(err)
	}
	rogueSec := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Namespace: gwKey.Namespace, Name: ClientSecretName(gwKey.Name)},
		Type:       corev1.SecretTypeTLS,
		Data:       map[string][]byte{corev1.TLSCertKey: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: rogueDER})},
	}
	if ClientSecretIssuedByCA(rogueSec, gwKey, caCert) {
		t.Fatal("ClientSecretIssuedByCA accepted self-signed tenant Secret")
	}
}
