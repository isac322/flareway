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

// Package ownership manages the cluster-local HMAC key that signs remote
// ownership markers (D8). The key lives in a controller-owned Secret in the
// operator namespace so markers cannot be forged from public identifiers.
package ownership

import (
	"context"
	"crypto/rand"
	"fmt"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

const (
	// SecretName is the Secret holding the cluster HMAC ownership key.
	SecretName = "flareway-ownership-key"
	// SecretKey is the data map key inside the Secret.
	SecretKey = "key"
	// KeyLengthBytes is the length of the 256-bit HMAC key.
	KeyLengthBytes = 32
)

// SecretKeyProvider loads or creates the cluster-local HMAC key backed by a
// Kubernetes Secret in the operator namespace.
type SecretKeyProvider struct {
	Client client.Client
	// Reader serves the rereads after a write conflict or AlreadyExists. It
	// must be uncached: a cache-backed Client can still return the Secret a
	// concurrent writer just replaced. Nil falls back to Client.
	Reader            client.Reader
	OperatorNamespace string
}

// NewSecretKeyProvider returns a SecretKeyProvider reading the ownership key
// Secret from operatorNamespace. reader is the uncached reader for post-write
// rereads; nil reads through c.
func NewSecretKeyProvider(c client.Client, reader client.Reader, operatorNamespace string) *SecretKeyProvider {
	return &SecretKeyProvider{Client: c, Reader: reader, OperatorNamespace: operatorNamespace}
}

// GetOrCreateKey returns the cluster HMAC key, creating the backing Secret
// with fresh randomness when absent. A Secret that exists but carries no key
// material is repaired in place. Concurrent creators converge through
// AlreadyExists plus a re-read, matching the EnsureCA convention.
func (p *SecretKeyProvider) GetOrCreateKey(ctx context.Context) ([]byte, error) {
	key := types.NamespacedName{Namespace: p.OperatorNamespace, Name: SecretName}
	current := &corev1.Secret{}
	if err := p.Client.Get(ctx, key, current); err == nil {
		if len(current.Data[SecretKey]) == KeyLengthBytes {
			return current.Data[SecretKey], nil
		}
		return p.repairKey(ctx, key, current)
	} else if !apierrors.IsNotFound(err) {
		return nil, fmt.Errorf("get ownership key Secret %s: %w", key, err)
	}

	material, err := newKeyMaterial()
	if err != nil {
		return nil, err
	}
	secret := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Namespace: p.OperatorNamespace, Name: SecretName},
		Type:       corev1.SecretTypeOpaque,
		Data:       map[string][]byte{SecretKey: material},
	}
	if err := p.Client.Create(ctx, secret); err != nil {
		if !apierrors.IsAlreadyExists(err) {
			return nil, fmt.Errorf("create ownership key Secret %s: %w", key, err)
		}
		if err := p.liveReader().Get(ctx, key, current); err != nil {
			return nil, fmt.Errorf("get concurrently created ownership key Secret %s: %w", key, err)
		}
		if len(current.Data[SecretKey]) != KeyLengthBytes {
			return nil, fmt.Errorf("concurrently created ownership key Secret %s carries no valid key", key)
		}
		return current.Data[SecretKey], nil
	}
	return material, nil
}

// repairKey replaces invalid key material in an existing Secret. A conflicting
// writer that already stored a valid key wins: its key is returned so every
// caller signs with the persisted key. A conflict leaving the key invalid is
// retried once against the freshly read Secret.
func (p *SecretKeyProvider) repairKey(ctx context.Context, key types.NamespacedName, current *corev1.Secret) ([]byte, error) {
	for attempt := 0; ; attempt++ {
		material, err := newKeyMaterial()
		if err != nil {
			return nil, err
		}
		if current.Data == nil {
			current.Data = map[string][]byte{}
		}
		current.Data[SecretKey] = material
		err = p.Client.Update(ctx, current)
		if err == nil {
			return material, nil
		}
		if !apierrors.IsConflict(err) || attempt > 0 {
			return nil, fmt.Errorf("repair ownership key Secret %s: %w", key, err)
		}
		current = &corev1.Secret{}
		if err := p.liveReader().Get(ctx, key, current); err != nil {
			return nil, fmt.Errorf("re-read ownership key Secret %s after repair conflict: %w", key, err)
		}
		if len(current.Data[SecretKey]) == KeyLengthBytes {
			return current.Data[SecretKey], nil
		}
	}
}

// liveReader returns the uncached reader for post-write rereads.
func (p *SecretKeyProvider) liveReader() client.Reader {
	if p.Reader != nil {
		return p.Reader
	}
	return p.Client
}

func newKeyMaterial() ([]byte, error) {
	material := make([]byte, KeyLengthBytes)
	if _, err := rand.Read(material); err != nil {
		return nil, fmt.Errorf("generate ownership key: %w", err)
	}
	return material, nil
}
