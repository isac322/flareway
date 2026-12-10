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

// Package pki manages the private certificate authority and per-Gateway
// client certificates used by the xDS mTLS connection.
package pki

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net/url"
	"reflect"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

// PKI defaults shared by certificate provisioning and consumers.
const (
	SystemNamespace = "flareway-system"
	CASecretName    = "flareway-xds-ca"

	clientCertificateLifetime = 90 * 24 * time.Hour
	caCertificateLifetime     = 10 * 365 * 24 * time.Hour
	certificateClockSkew      = 5 * time.Minute
)

func serverDNSNamesForNamespace(operatorNamespace string) []string {
	if operatorNamespace == "" {
		operatorNamespace = SystemNamespace
	}
	return []string{
		"flareway-xds",
		"flareway-xds." + operatorNamespace,
		"flareway-xds." + operatorNamespace + ".svc",
		"flareway-xds." + operatorNamespace + ".svc.cluster.local",
	}
}

// EnsureCA returns the xDS CA Secret in SystemNamespace, creating it when absent.
// The Secret contains tls.crt and tls.key and is intentionally not owned by a
// transient controller object.
func EnsureCA(ctx context.Context, c client.Client) (*corev1.Secret, error) {
	return EnsureCAInNamespace(ctx, c, SystemNamespace)
}

// EnsureCAInNamespace returns the xDS CA Secret in operatorNamespace, creating
// it when absent. Empty operatorNamespace falls back to SystemNamespace.
func EnsureCAInNamespace(ctx context.Context, c client.Client, operatorNamespace string) (*corev1.Secret, error) {
	if operatorNamespace == "" {
		operatorNamespace = SystemNamespace
	}
	key := types.NamespacedName{Namespace: operatorNamespace, Name: CASecretName}
	current := &corev1.Secret{}
	if err := c.Get(ctx, key, current); err == nil {
		if _, _, err := parseCA(current); err != nil {
			return nil, fmt.Errorf("validate xDS CA Secret %s: %w", key, err)
		}
		return current, nil
	} else if !apierrors.IsNotFound(err) {
		return nil, fmt.Errorf("get xDS CA Secret %s: %w", key, err)
	}

	secret, err := newCASecretInNamespace(operatorNamespace, time.Now())
	if err != nil {
		return nil, err
	}
	if err := c.Create(ctx, secret); err != nil {
		if !apierrors.IsAlreadyExists(err) {
			return nil, fmt.Errorf("create xDS CA Secret %s: %w", key, err)
		}
		if err := c.Get(ctx, key, current); err != nil {
			return nil, fmt.Errorf("get concurrently created xDS CA Secret %s: %w", key, err)
		}
		if _, _, err := parseCA(current); err != nil {
			return nil, fmt.Errorf("validate concurrently created xDS CA Secret %s: %w", key, err)
		}
		return current, nil
	}
	return secret, nil
}

// EnsureClientCert returns a valid client certificate Secret for gwKey using the
// CA in SystemNamespace. The Secret must be controlled by owner before existing
// key material is parsed or rotated. New Secrets are created with that owner
// reference atomically.
func EnsureClientCert(
	ctx context.Context,
	c client.Client,
	gwKey types.NamespacedName,
	owner metav1.OwnerReference,
) (*corev1.Secret, error) {
	return EnsureClientCertInNamespace(ctx, c, gwKey, owner, SystemNamespace)
}

// EnsureClientCertInNamespace returns a valid client certificate Secret for gwKey
// signed by the CA in operatorNamespace.
func EnsureClientCertInNamespace(
	ctx context.Context,
	c client.Client,
	gwKey types.NamespacedName,
	owner metav1.OwnerReference,
	operatorNamespace string,
) (*corev1.Secret, error) {
	return EnsureClientCertInNamespaceAt(ctx, c, gwKey, owner, operatorNamespace, time.Now())
}

// EnsureClientCertInNamespaceAt returns a valid client certificate Secret for
// gwKey signed by the CA in operatorNamespace, evaluated at now.
func EnsureClientCertInNamespaceAt(
	ctx context.Context,
	c client.Client,
	gwKey types.NamespacedName,
	owner metav1.OwnerReference,
	operatorNamespace string,
	now time.Time,
) (*corev1.Secret, error) {
	if gwKey.Namespace == "" || gwKey.Name == "" {
		return nil, errors.New("gateway namespace and name are required")
	}
	if err := validateClientSecretOwner(owner, gwKey); err != nil {
		return nil, err
	}

	caSecret, err := EnsureCAInNamespace(ctx, c, operatorNamespace)
	if err != nil {
		return nil, err
	}
	caCert, caKey, err := parseCA(caSecret)
	if err != nil {
		return nil, fmt.Errorf("parse xDS CA: %w", err)
	}

	key := types.NamespacedName{Namespace: gwKey.Namespace, Name: ClientSecretName(gwKey.Name)}
	current := &corev1.Secret{}
	if err := c.Get(ctx, key, current); err == nil {
		return ensureExistingClientCert(ctx, c, current, key, gwKey, owner, caCert, caKey, now)
	} else if !apierrors.IsNotFound(err) {
		return nil, fmt.Errorf("get xDS client certificate Secret %s: %w", key, err)
	}

	data, err := newClientData(caCert, caKey, gwKey, now)
	if err != nil {
		return nil, err
	}
	secret := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{
			Namespace:       gwKey.Namespace,
			Name:            ClientSecretName(gwKey.Name),
			Labels:          clientLabels(gwKey),
			OwnerReferences: []metav1.OwnerReference{owner},
		},
		Type: corev1.SecretTypeTLS,
		Data: data,
	}
	if err := c.Create(ctx, secret); err != nil {
		if !apierrors.IsAlreadyExists(err) {
			return nil, fmt.Errorf("create xDS client certificate Secret %s: %w", key, err)
		}
		if err := c.Get(ctx, key, current); err != nil {
			return nil, fmt.Errorf("get concurrently created xDS client certificate Secret %s: %w", key, err)
		}
		return ensureExistingClientCert(ctx, c, current, key, gwKey, owner, caCert, caKey, now)
	}
	return secret, nil
}

func ensureExistingClientCert(
	ctx context.Context,
	c client.Client,
	current *corev1.Secret,
	key, gwKey types.NamespacedName,
	owner metav1.OwnerReference,
	caCert *x509.Certificate,
	caKey *ecdsa.PrivateKey,
	now time.Time,
) (*corev1.Secret, error) {
	controller := metav1.GetControllerOf(current)
	if controller == nil || !reflect.DeepEqual(*controller, owner) {
		return nil, fmt.Errorf(
			"refuse to mutate xDS client certificate Secret %s: not controlled by expected Gateway UID %q",
			key,
			owner.UID,
		)
	}
	if cert, certErr := parseLeaf(current.Data[corev1.TLSCertKey]); certErr == nil &&
		clientSecretMatches(current, cert, caCert, gwKey) && !NeedsRotation(cert, now) {
		return current, nil
	}
	data, err := newClientData(caCert, caKey, gwKey, now)
	if err != nil {
		return nil, err
	}
	current.Type = corev1.SecretTypeTLS
	current.Data = data
	current.Labels = clientLabels(gwKey)
	if err := c.Update(ctx, current); err != nil {
		return nil, fmt.Errorf("rotate xDS client certificate Secret %s: %w", key, err)
	}
	return current, nil
}

func validateClientSecretOwner(owner metav1.OwnerReference, gwKey types.NamespacedName) error {
	if owner.APIVersion == "" || owner.Kind != "Gateway" || owner.Name != gwKey.Name ||
		owner.UID == "" || owner.Controller == nil || !*owner.Controller {
		return errors.New("exact Gateway controller owner reference is required")
	}
	return nil
}

// ClientSecretName returns the deterministic Secret name for a Gateway.
func ClientSecretName(gatewayName string) string {
	return boundedName("flareway-xds-"+gatewayName)
}

func boundedName(full string) string {
	if len(full) <= 253 {
		return full
	}
	digest := sha256.Sum256([]byte(full))
	hash := hex.EncodeToString(digest[:4])
	keep := 253 - len(hash) - 1
	return strings.Trim(full[:keep], "-.") + "-" + hash
}


// SPIFFEURI returns the sole URI SAN authorized for a Gateway xDS client.
func SPIFFEURI(gwKey types.NamespacedName) *url.URL {
	return &url.URL{
		Scheme: "spiffe",
		Host:   "flareway.bhyoo.com",
		Path:   "/ns/" + gwKey.Namespace + "/gateway/" + gwKey.Name,
	}
}

// RotationTime returns two thirds of the certificate's validity interval, or
// the zero time if cert is nil or has a non-positive validity window.
func RotationTime(cert *x509.Certificate) time.Time {
	if cert == nil || !cert.NotAfter.After(cert.NotBefore) {
		return time.Time{}
	}
	return cert.NotBefore.Add(cert.NotAfter.Sub(cert.NotBefore) * 2 / 3)
}

// NeedsRotation reports whether now is at or beyond two thirds of the
// certificate's validity interval. Invalid or nil certificates rotate.
func NeedsRotation(cert *x509.Certificate, now time.Time) bool {
	rt := RotationTime(cert)
	return rt.IsZero() || !now.Before(rt)
}

// NextClientCertRotationDelay returns the time remaining until the client
// certificate stored in secret reaches its rotation threshold, and whether the
// leaf certificate could be parsed.
func NextClientCertRotationDelay(secret *corev1.Secret, now time.Time) (time.Duration, bool) {
	if secret == nil {
		return 0, false
	}
	cert, err := parseLeaf(secret.Data[corev1.TLSCertKey])
	if err != nil {
		return 0, false
	}
	rt := RotationTime(cert)
	if rt.IsZero() || !now.Before(rt) {
		return 0, true
	}
	return rt.Sub(now), true
}

// ServerTLSConfig creates an ephemeral server certificate signed by the xDS
// CA and returns a TLS configuration that requires a verified client
// certificate. The certificate covers every Kubernetes service DNS form used
// by Envoy in SystemNamespace.
func ServerTLSConfig(caSecret *corev1.Secret) (*tls.Config, error) {
	return ServerTLSConfigInNamespace(caSecret, SystemNamespace)
}

// ServerTLSConfigInNamespace creates an ephemeral server certificate signed by
// the xDS CA covering every Kubernetes service DNS form in operatorNamespace.
func ServerTLSConfigInNamespace(caSecret *corev1.Secret, operatorNamespace string) (*tls.Config, error) {
	cfg, _, _, err := mintServerTLSConfig(caSecret, operatorNamespace, time.Now())
	return cfg, err
}

func mintServerTLSConfig(caSecret *corev1.Secret, operatorNamespace string, now time.Time) (*tls.Config, *x509.Certificate, []byte, error) {
	caCert, caKey, err := parseCA(caSecret)
	if err != nil {
		return nil, nil, nil, err
	}
	if !caCert.NotAfter.After(now) {
		return nil, nil, nil, errors.New("xDS CA certificate is expired")
	}
	dnsNames := serverDNSNamesForNamespace(operatorNamespace)
	serverKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("generate xDS server key: %w", err)
	}
	serial, err := randomSerial()
	if err != nil {
		return nil, nil, nil, err
	}
	template := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: dnsNames[len(dnsNames)-1]},
		NotBefore:    now.Add(-certificateClockSkew),
		NotAfter:     minTime(now.Add(clientCertificateLifetime), caCert.NotAfter),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     dnsNames,
	}
	certDER, err := x509.CreateCertificate(rand.Reader, template, caCert, &serverKey.PublicKey, caKey)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("sign xDS server certificate: %w", err)
	}
	leaf, err := x509.ParseCertificate(certDER)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("parse signed xDS server certificate: %w", err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(serverKey)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("marshal xDS server key: %w", err)
	}
	pair, err := tls.X509KeyPair(
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certDER}),
		pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}),
	)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("load xDS server key pair: %w", err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(caCert)
	return &tls.Config{
		MinVersion:             tls.VersionTLS13,
		Certificates:           []tls.Certificate{pair},
		ClientAuth:             tls.RequireAndVerifyClientCert,
		ClientCAs:              pool,
		SessionTicketsDisabled: true,
	}, leaf, append([]byte(nil), caCert.Raw...), nil
}

func newCASecret(now time.Time) (*corev1.Secret, error) {
	return newCASecretInNamespace(SystemNamespace, now)
}

func newCASecretInNamespace(operatorNamespace string, now time.Time) (*corev1.Secret, error) {
	if operatorNamespace == "" {
		operatorNamespace = SystemNamespace
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate xDS CA key: %w", err)
	}
	serial, err := randomSerial()
	if err != nil {
		return nil, err
	}
	template := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: "flareway-xds-ca"},
		NotBefore:             now.Add(-certificateClockSkew),
		NotAfter:              now.Add(caCertificateLifetime),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLenZero:        true,
	}
	certDER, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		return nil, fmt.Errorf("create xDS CA certificate: %w", err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, fmt.Errorf("marshal xDS CA key: %w", err)
	}
	return &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Namespace: operatorNamespace, Name: CASecretName},
		Type:       corev1.SecretTypeTLS,
		Data: map[string][]byte{
			corev1.TLSCertKey:       pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certDER}),
			corev1.TLSPrivateKeyKey: pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}),
		},
	}, nil
}

func newClientData(caCert *x509.Certificate, caKey *ecdsa.PrivateKey, gwKey types.NamespacedName, now time.Time) (map[string][]byte, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate xDS client key: %w", err)
	}
	serial, err := randomSerial()
	if err != nil {
		return nil, err
	}
	commonName := gwKey.String()
	if len(commonName) > 64 {
		commonName = NamespacedLabelValue(gwKey.Namespace, gwKey.Name)
	}
	template := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: commonName},
		NotBefore:    now.Add(-certificateClockSkew),
		NotAfter:     minTime(now.Add(clientCertificateLifetime), caCert.NotAfter),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		URIs:         []*url.URL{SPIFFEURI(gwKey)},
	}
	certDER, err := x509.CreateCertificate(rand.Reader, template, caCert, &key.PublicKey, caKey)
	if err != nil {
		return nil, fmt.Errorf("sign xDS client certificate for %s: %w", gwKey, err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, fmt.Errorf("marshal xDS client key for %s: %w", gwKey, err)
	}
	return map[string][]byte{
		corev1.TLSCertKey:       pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certDER}),
		corev1.TLSPrivateKeyKey: pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}),
		"ca.crt":                caSecretCertificatePEM(caCert),
	}, nil
}

func parseCA(secret *corev1.Secret) (*x509.Certificate, *ecdsa.PrivateKey, error) {
	if secret == nil {
		return nil, nil, errors.New("CA Secret is nil")
	}
	cert, err := parseLeaf(secret.Data[corev1.TLSCertKey])
	if err != nil {
		return nil, nil, fmt.Errorf("parse tls.crt: %w", err)
	}
	if !cert.IsCA || cert.KeyUsage&x509.KeyUsageCertSign == 0 {
		return nil, nil, errors.New("tls.crt is not a certificate authority")
	}
	block, _ := pem.Decode(secret.Data[corev1.TLSPrivateKeyKey])
	if block == nil {
		return nil, nil, errors.New("tls.key does not contain PEM data")
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, nil, fmt.Errorf("parse PKCS#8 tls.key: %w", err)
	}
	key, ok := parsed.(*ecdsa.PrivateKey)
	if !ok || key.Curve != elliptic.P256() {
		return nil, nil, errors.New("tls.key is not an ECDSA P-256 key")
	}
	if !key.PublicKey.Equal(cert.PublicKey) {
		return nil, nil, errors.New("tls.key does not match tls.crt")
	}
	return cert, key, nil
}

func parseLeaf(data []byte) (*x509.Certificate, error) {
	block, _ := pem.Decode(data)
	if block == nil || block.Type != "CERTIFICATE" {
		return nil, errors.New("certificate data does not contain a CERTIFICATE PEM block")
	}
	return x509.ParseCertificate(block.Bytes)
}

func clientSecretMatches(secret *corev1.Secret, cert, caCert *x509.Certificate, gwKey types.NamespacedName) bool {
	if secret.Type != corev1.SecretTypeTLS || len(secret.Data[corev1.TLSPrivateKeyKey]) == 0 || len(secret.Data["ca.crt"]) == 0 {
		return false
	}
	if _, err := tls.X509KeyPair(secret.Data[corev1.TLSCertKey], secret.Data[corev1.TLSPrivateKeyKey]); err != nil {
		return false
	}
	if cert.CheckSignatureFrom(caCert) != nil || string(secret.Data["ca.crt"]) != string(caSecretCertificatePEM(caCert)) {
		return false
	}
	if len(cert.URIs) != 1 || cert.URIs[0].String() != SPIFFEURI(gwKey).String() {
		return false
	}
	for _, usage := range cert.ExtKeyUsage {
		if usage == x509.ExtKeyUsageClientAuth {
			return true
		}
	}
	return false
}

// ClientSecretIssuedByCA reports whether secret is a SecretTypeTLS carrying a
// Gateway-matching SPIFFE clientAuth leaf cryptographically signed by caCert.
// Expiration is ignored so previously issued secrets remain recognizable during
// rotation or expiry recovery.
func ClientSecretIssuedByCA(secret *corev1.Secret, gwKey types.NamespacedName, caCert *x509.Certificate) bool {
	if secret == nil || caCert == nil || secret.Type != corev1.SecretTypeTLS {
		return false
	}
	cert, err := parseLeaf(secret.Data[corev1.TLSCertKey])
	if err != nil {
		return false
	}
	if len(cert.URIs) != 1 || cert.URIs[0].String() != SPIFFEURI(gwKey).String() {
		return false
	}
	hasClientAuth := false
	for _, usage := range cert.ExtKeyUsage {
		if usage == x509.ExtKeyUsageClientAuth {
			hasClientAuth = true
			break
		}
	}
	return hasClientAuth && cert.CheckSignatureFrom(caCert) == nil
}

// ClientSecretNeedsUpdate reports whether secret is missing, invalid, signed by
// a different CA, has an unexpected ca.crt, or is due for rotation at now.
func ClientSecretNeedsUpdate(secret, caSecret *corev1.Secret, gwKey types.NamespacedName, now time.Time) bool {
	if secret == nil || caSecret == nil {
		return true
	}
	caCert, _, err := parseCA(caSecret)
	if err != nil {
		return false
	}
	leaf, err := parseLeaf(secret.Data[corev1.TLSCertKey])
	if err != nil {
		return true
	}
	return !clientSecretMatches(secret, leaf, caCert, gwKey) || NeedsRotation(leaf, now)
}

func clientLabels(gwKey types.NamespacedName) map[string]string {
	return map[string]string{"flareway.bhyoo.com/gateway": NamespacedLabelValue(gwKey.Namespace, gwKey.Name)}
}

// NamespacedLabelValue returns a collision-free, DNS-label valid Kubernetes
// label value (at most 63 characters) for a namespace/name pair. Short values
// without "--" retain the legacy "<namespace>--<name>" form; values exceeding
// 63 characters or containing "--" or non-DNS-label characters receive a
// deterministic SHA-256 hash suffix computed over "<namespace>\x00<name>".
func NamespacedLabelValue(namespace, name string) string {
	legacy := namespace + "--" + name
	if len(legacy) <= 63 && !strings.Contains(namespace, "--") && !strings.Contains(name, "--") && isDNSLabelValue(legacy) {
		return legacy
	}
	digest := sha256.Sum256([]byte(namespace + "\x00" + name))
	hash := hex.EncodeToString(digest[:8])
	keep := 63 - len(hash) - 1
	base := sanitizeDNSLabel(namespace + "-" + name)
	if len(base) > keep {
		base = strings.Trim(base[:keep], "-")
	}
	if base == "" {
		return hash
	}
	return base + "-" + hash
}

func isDNSLabelValue(value string) bool {
	if len(value) == 0 || len(value) > 63 {
		return false
	}
	for index := 0; index < len(value); index++ {
		ch := value[index]
		isAlphaNum := (ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9')
		if isAlphaNum {
			continue
		}
		if ch == '-' && index > 0 && index < len(value)-1 {
			continue
		}
		return false
	}
	return true
}

func sanitizeDNSLabel(value string) string {
	var builder strings.Builder
	builder.Grow(len(value))
	lastDash := false
	for index := 0; index < len(value); index++ {
		ch := value[index]
		if ch >= 'A' && ch <= 'Z' {
			ch += 'a' - 'A'
		}
		if (ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9') {
			builder.WriteByte(ch)
			lastDash = false
			continue
		}
		if !lastDash && builder.Len() > 0 {
			builder.WriteByte('-')
			lastDash = true
		}
	}
	return strings.Trim(builder.String(), "-")
}

func caSecretCertificatePEM(cert *x509.Certificate) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw})
}

func randomSerial() (*big.Int, error) {
	limit := new(big.Int).Lsh(big.NewInt(1), 128)
	serial, err := rand.Int(rand.Reader, limit)
	if err != nil {
		return nil, fmt.Errorf("generate certificate serial: %w", err)
	}
	if serial.Sign() == 0 {
		serial.SetInt64(1)
	}
	return serial, nil
}

func minTime(a, b time.Time) time.Time {
	if a.Before(b) {
		return a
	}
	return b
}
