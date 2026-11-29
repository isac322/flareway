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
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"time"

	ginkgo "github.com/onsi/ginkgo/v2"
	gomega "github.com/onsi/gomega"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"

	v1alpha1 "github.com/isac322/flareway/api/v1alpha1"
	flarecloudflare "github.com/isac322/flareway/internal/cloudflare"
	"github.com/isac322/flareway/internal/dataplane"
	"github.com/isac322/flareway/internal/gatewayapi"
	"github.com/isac322/flareway/internal/xds/translator"
)

var _ = ginkgo.Describe("Lean PR1 sibling isolation (1B and 1G)", func() {
	ginkgo.It("QA-1B-1 rejects per-path Access on Private HTTPS without breaking sibling listeners", func() {
		f := newQA92Fixture(ginkgo.GinkgoT(), qa92FixtureOptions{privateListener: true})
		f.reconciler.BuildSnapshot = translator.Build

		certPEM, keyPEM := pr1SelfSignedTLSCert()
		tlsSecret := &corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{Name: "private-cert", Namespace: f.gatewayKey.Namespace},
			Type:       corev1.SecretTypeTLS,
			Data:       map[string][]byte{corev1.TLSCertKey: certPEM, corev1.TLSPrivateKeyKey: keyPEM},
		}
		gomega.Expect(f.direct.Create(f.ctx, tlsSecret)).To(gomega.Succeed())

		var gateway gatewayv1.Gateway
		gomega.Expect(f.direct.Get(f.ctx, f.gatewayKey, &gateway)).To(gomega.Succeed())
		for i := range gateway.Spec.Listeners {
			if gateway.Spec.Listeners[i].Name == "private" {
				gateway.Spec.Listeners[i].TLS = &gatewayv1.ListenerTLSConfig{
					CertificateRefs: []gatewayv1.SecretObjectReference{{Name: "private-cert"}},
				}
			}
		}
		gomega.Expect(f.direct.Update(f.ctx, &gateway)).To(gomega.Succeed())

		backend := &corev1.Service{
			ObjectMeta: metav1.ObjectMeta{Name: "backend", Namespace: f.gatewayKey.Namespace},
			Spec:       corev1.ServiceSpec{Ports: []corev1.ServicePort{{Port: 8080}}},
		}
		gomega.Expect(f.direct.Create(f.ctx, backend)).To(gomega.Succeed())

		privSection := gatewayv1.SectionName("private")
		port := gatewayv1.PortNumber(8080)
		privRoute := &gatewayv1.HTTPRoute{
			ObjectMeta: metav1.ObjectMeta{Name: "priv-route", Namespace: f.gatewayKey.Namespace},
			Spec: gatewayv1.HTTPRouteSpec{
				CommonRouteSpec: gatewayv1.CommonRouteSpec{ParentRefs: []gatewayv1.ParentReference{{Name: gatewayv1.ObjectName(f.gatewayKey.Name), SectionName: &privSection}}},
				Hostnames:       []gatewayv1.Hostname{"private.internal.example"},
				Rules:           []gatewayv1.HTTPRouteRule{{BackendRefs: []gatewayv1.HTTPBackendRef{{BackendRef: gatewayv1.BackendRef{BackendObjectReference: gatewayv1.BackendObjectReference{Name: "backend", Port: &port}}}}}},
			},
		}
		gomega.Expect(f.direct.Create(f.ctx, privRoute)).To(gomega.Succeed())

		app := &v1alpha1.AccessApplication{
			ObjectMeta: metav1.ObjectMeta{Name: "priv-path-app", Namespace: f.gatewayKey.Namespace},
			Spec: v1alpha1.AccessApplicationSpec{
				AccountRef: corev1.LocalObjectReference{Name: f.tunnel().Spec.AccountRef.Name},
				Type:       v1alpha1.AccessApplicationTypeSelfHosted,
				SelfHosted: &v1alpha1.AccessSelfHostedApplicationSpec{},
				TargetRefs: []gatewayv1.LocalPolicyTargetReferenceWithSectionName{{
					LocalPolicyTargetReference: gatewayv1.LocalPolicyTargetReference{Group: gatewayv1.GroupName, Kind: "HTTPRoute", Name: "priv-route"},
				}},
				PathScope:   &v1alpha1.AccessTargetPath{Type: gatewayv1.PathMatchPathPrefix, Value: "/admin"},
				Application: v1alpha1.AccessApplicationSettings{Name: "priv-path-app", SessionDuration: "1h"},
				Policies:    []v1alpha1.AccessApplicationPolicyReference{{ExternalRef: &v1alpha1.AccessApplicationPolicyExternalReference{PolicyID: "allow-policy"}}},
				OriginJWT:   v1alpha1.AccessOriginJWTSpec{Mode: v1alpha1.AccessOriginJWTModeRequired, AssumeGatewayTLSDecryption: true},
			},
		}
		gomega.Expect(f.direct.Create(f.ctx, app)).To(gomega.Succeed())
		app.Status.ApplicationID = "priv-path-id"
		gomega.Expect(f.direct.Status().Update(f.ctx, app)).To(gomega.Succeed())
		appReconciler := &AccessApplicationReconciler{Client: f.direct, OperatorNamespace: dataplane.DefaultOperatorNamespace}
		gomega.Expect(appReconciler.ensureAUDSecrets(f.ctx, app, flarecloudflare.AccessApplication{ID: app.Status.ApplicationID, AUD: "priv-aud"}, []types.NamespacedName{f.gatewayKey})).To(gomega.Succeed())

		vnet := &v1alpha1.VirtualNetwork{
			ObjectMeta: metav1.ObjectMeta{Name: "missing-vnet", Namespace: f.gatewayKey.Namespace},
			Spec:       v1alpha1.VirtualNetworkSpec{AccountRef: corev1.LocalObjectReference{Name: f.tunnel().Spec.AccountRef.Name}, Name: "missing-vnet"},
		}
		gomega.Expect(f.direct.Create(f.ctx, vnet)).To(gomega.Succeed())
		vnet.Status.VirtualNetworkID = "vnet-ready"
		vnet.Status.ObservedGeneration = vnet.Generation
		vnet.Status.Conditions = []metav1.Condition{{
			Type: v1alpha1.PrivateNetworkConditionAccepted, Status: metav1.ConditionTrue,
			Reason: "Accepted", ObservedGeneration: vnet.Generation, LastTransitionTime: metav1.Now(),
		}}
		gomega.Expect(f.direct.Status().Update(f.ctx, vnet)).To(gomega.Succeed())

		// Verify standalone compilation rejects per-path Access on Private HTTPS.
		var account v1alpha1.CloudflareAccount
		gomega.Expect(f.direct.Get(f.ctx, types.NamespacedName{Name: f.tunnel().Spec.AccountRef.Name}, &account)).To(gomega.Succeed())
		var ns corev1.Namespace
		gomega.Expect(f.direct.Get(f.ctx, types.NamespacedName{Name: f.gatewayKey.Namespace}, &ns)).To(gomega.Succeed())
		gomega.Expect(f.direct.Get(f.ctx, f.gatewayKey, &gateway)).To(gomega.Succeed())
		compiled := gatewayapi.CompileAccessApplication(gatewayapi.Inputs{
			Gateway:           &gateway,
			CloudflareTunnel:  f.tunnel(),
			CloudflareAccount: &account,
			Namespaces:        []corev1.Namespace{ns},
			VirtualNetworks:   []v1alpha1.VirtualNetwork{*vnet},
			Secrets:           []corev1.Secret{*tlsSecret},
			Services:          []corev1.Service{*backend},
			HTTPRoutes:        []gatewayv1.HTTPRoute{*privRoute},
		}, app)
		gomega.Expect(compiled.Accepted).To(gomega.BeFalse())

		// GatewayReconciler must build and publish the xDS snapshot cleanly for sibling listeners
		// instead of failing translator.Build across the whole Gateway.
		_, err := f.reconciler.Reconcile(f.ctx, f.request)
		gomega.Expect(err).NotTo(gomega.HaveOccurred())
		f.snapshots.publisher.mu.RLock()
		published := f.snapshots.publisher.snapshots[f.gatewayKey.String()]
		f.snapshots.publisher.mu.RUnlock()
		gomega.Expect(published).NotTo(gomega.BeNil())

		var updatedGW gatewayv1.Gateway
		gomega.Expect(f.direct.Get(f.ctx, f.gatewayKey, &updatedGW)).To(gomega.Succeed())
		for _, ls := range updatedGW.Status.Listeners {
			if ls.Name == "http" {
				accepted := meta.FindStatusCondition(ls.Conditions, string(gatewayv1.ListenerConditionAccepted))
				gomega.Expect(accepted).NotTo(gomega.BeNil())
				gomega.Expect(accepted.Status).To(gomega.Equal(metav1.ConditionTrue))
			}
		}
	})

	ginkgo.It("QA-1G-1 rejects reserved pod-internal port on Private listener while sibling stays accepted", func() {
		f := newQA92Fixture(ginkgo.GinkgoT(), qa92FixtureOptions{privateListener: true})
		f.reconciler.BuildSnapshot = translator.Build

		certPEM, keyPEM := pr1SelfSignedTLSCert()
		tlsSecret := &corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{Name: "private-cert", Namespace: f.gatewayKey.Namespace},
			Type:       corev1.SecretTypeTLS,
			Data:       map[string][]byte{corev1.TLSCertKey: certPEM, corev1.TLSPrivateKeyKey: keyPEM},
		}
		gomega.Expect(f.direct.Create(f.ctx, tlsSecret)).To(gomega.Succeed())

		var gateway gatewayv1.Gateway
		gomega.Expect(f.direct.Get(f.ctx, f.gatewayKey, &gateway)).To(gomega.Succeed())
		for i := range gateway.Spec.Listeners {
			if gateway.Spec.Listeners[i].Name == "private" {
				gateway.Spec.Listeners[i].Port = 19000
				gateway.Spec.Listeners[i].TLS = &gatewayv1.ListenerTLSConfig{
					CertificateRefs: []gatewayv1.SecretObjectReference{{Name: "private-cert"}},
				}
			}
		}
		gomega.Expect(f.direct.Update(f.ctx, &gateway)).To(gomega.Succeed())

		_, err := f.reconciler.Reconcile(f.ctx, f.request)
		gomega.Expect(err).NotTo(gomega.HaveOccurred())
		f.snapshots.publisher.mu.RLock()
		published := f.snapshots.publisher.snapshots[f.gatewayKey.String()]
		f.snapshots.publisher.mu.RUnlock()
		gomega.Expect(published).NotTo(gomega.BeNil())

		var updatedGW gatewayv1.Gateway
		gomega.Expect(f.direct.Get(f.ctx, f.gatewayKey, &updatedGW)).To(gomega.Succeed())
		var privStatus, pubStatus *gatewayv1.ListenerStatus
		for i := range updatedGW.Status.Listeners {
			switch updatedGW.Status.Listeners[i].Name {
			case "private":
				privStatus = &updatedGW.Status.Listeners[i]
			case "http":
				pubStatus = &updatedGW.Status.Listeners[i]
			}
		}
		gomega.Expect(privStatus).NotTo(gomega.BeNil())
		privAccepted := meta.FindStatusCondition(privStatus.Conditions, string(gatewayv1.ListenerConditionAccepted))
		gomega.Expect(privAccepted).NotTo(gomega.BeNil())
		gomega.Expect(privAccepted.Status).To(gomega.Equal(metav1.ConditionFalse))
		gomega.Expect(privAccepted.Reason).To(gomega.Equal(string(gatewayv1.ListenerReasonPortUnavailable)))

		gomega.Expect(pubStatus).NotTo(gomega.BeNil())
		pubAccepted := meta.FindStatusCondition(pubStatus.Conditions, string(gatewayv1.ListenerConditionAccepted))
		gomega.Expect(pubAccepted).NotTo(gomega.BeNil())
		gomega.Expect(pubAccepted.Status).To(gomega.Equal(metav1.ConditionTrue))
	})
})

func pr1SelfSignedTLSCert() ([]byte, []byte) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	gomega.Expect(err).NotTo(gomega.HaveOccurred())
	tmpl := x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "private.internal.example"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		DNSNames:     []string{"private.internal.example"},
	}
	der, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &key.PublicKey, key)
	gomega.Expect(err).NotTo(gomega.HaveOccurred())
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})
	return certPEM, keyPEM
}
