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

package ownership

import (
	"bytes"
	"context"
	"testing"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
)

// A concurrent repairer that persisted a valid key first must win: the loser
// returns the stored key, so owner tags verify against the Secret.
func TestGetOrCreateKeyRepairConflictReturnsStoredKey(t *testing.T) {
	ctx := context.Background()
	const ns = "flareway-system"
	winner := bytes.Repeat([]byte{0xAB}, KeyLengthBytes)
	short := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: SecretName},
		Data:       map[string][]byte{SecretKey: []byte("short")},
	}
	updates := 0
	c := fake.NewClientBuilder().WithObjects(short).WithInterceptorFuncs(interceptor.Funcs{
		Update: func(ctx context.Context, cl client.WithWatch, obj client.Object, opts ...client.UpdateOption) error {
			updates++
			if updates > 1 {
				return cl.Update(ctx, obj, opts...)
			}
			other := &corev1.Secret{}
			if err := cl.Get(ctx, client.ObjectKeyFromObject(obj), other); err != nil {
				return err
			}
			other.Data[SecretKey] = winner
			if err := cl.Update(ctx, other); err != nil {
				return err
			}
			return apierrors.NewConflict(schema.GroupResource{Resource: "secrets"}, obj.GetName(), nil)
		},
	}).Build()

	got, err := NewSecretKeyProvider(c, nil, ns).GetOrCreateKey(ctx)
	if err != nil {
		t.Fatalf("GetOrCreateKey: %v", err)
	}
	if !bytes.Equal(got, winner) {
		t.Fatalf("returned key %x, want stored winner key %x", got, winner)
	}
	stored := &corev1.Secret{}
	if err := c.Get(ctx, types.NamespacedName{Namespace: ns, Name: SecretName}, stored); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(stored.Data[SecretKey], got) {
		t.Fatalf("stored key %x differs from returned %x", stored.Data[SecretKey], got)
	}
}

// A conflict where the stored key is still invalid retries the repair once and
// returns the key that was actually persisted.
func TestGetOrCreateKeyRepairConflictRetriesWhenStillInvalid(t *testing.T) {
	ctx := context.Background()
	const ns = "flareway-system"
	short := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: SecretName},
		Data:       map[string][]byte{SecretKey: []byte("short")},
	}
	updates := 0
	c := fake.NewClientBuilder().WithObjects(short).WithInterceptorFuncs(interceptor.Funcs{
		Update: func(ctx context.Context, cl client.WithWatch, obj client.Object, opts ...client.UpdateOption) error {
			updates++
			if updates == 1 {
				return apierrors.NewConflict(schema.GroupResource{Resource: "secrets"}, obj.GetName(), nil)
			}
			return cl.Update(ctx, obj, opts...)
		},
	}).Build()

	got, err := NewSecretKeyProvider(c, nil, ns).GetOrCreateKey(ctx)
	if err != nil {
		t.Fatalf("GetOrCreateKey: %v", err)
	}
	stored := &corev1.Secret{}
	if err := c.Get(ctx, types.NamespacedName{Namespace: ns, Name: SecretName}, stored); err != nil {
		t.Fatal(err)
	}
	if len(got) != KeyLengthBytes || !bytes.Equal(stored.Data[SecretKey], got) {
		t.Fatalf("returned %x, stored %x; want equal %d-byte key", got, stored.Data[SecretKey], KeyLengthBytes)
	}
	if updates != 2 {
		t.Fatalf("updates = %d, want 2", updates)
	}
}

// staleCacheClient wraps api as a cache-backed client whose Get still serves
// cached (or NotFound when cached is nil), mirroring a manager cache that has
// not observed the latest write.
func staleCacheClient(api client.WithWatch, cached *corev1.Secret) client.Client {
	return interceptor.NewClient(api, interceptor.Funcs{
		Get: func(ctx context.Context, cl client.WithWatch, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
			if cached == nil {
				return apierrors.NewNotFound(schema.GroupResource{Resource: "secrets"}, key.Name)
			}
			cached.DeepCopyInto(obj.(*corev1.Secret))
			return nil
		},
	})
}

// A repair conflict caused by a stale cached Secret must reread through the
// uncached reader so the loser returns the winner's persisted key instead of
// retrying against the same stale resourceVersion.
func TestGetOrCreateKeyRepairConflictRereadsUncached(t *testing.T) {
	ctx := context.Background()
	const ns = "flareway-system"
	winner := bytes.Repeat([]byte{0xCD}, KeyLengthBytes)
	api := fake.NewClientBuilder().WithObjects(&corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: SecretName},
		Data:       map[string][]byte{SecretKey: []byte("short")},
	}).Build()
	stale := &corev1.Secret{}
	if err := api.Get(ctx, types.NamespacedName{Namespace: ns, Name: SecretName}, stale); err != nil {
		t.Fatal(err)
	}
	stored := stale.DeepCopy()
	stored.Data = map[string][]byte{SecretKey: winner}
	if err := api.Update(ctx, stored); err != nil {
		t.Fatal(err)
	}
	cache := staleCacheClient(api, stale)

	got, err := NewSecretKeyProvider(cache, api, ns).GetOrCreateKey(ctx)
	if err != nil {
		t.Fatalf("GetOrCreateKey: %v", err)
	}
	if !bytes.Equal(got, winner) {
		t.Fatalf("returned key %x, want stored winner key %x", got, winner)
	}
}

// An AlreadyExists create caused by a cache that has not observed the winner's
// Secret must reread through the uncached reader and return the winner's key.
func TestGetOrCreateKeyAlreadyExistsRereadsUncached(t *testing.T) {
	ctx := context.Background()
	const ns = "flareway-system"
	winner := bytes.Repeat([]byte{0xEF}, KeyLengthBytes)
	api := fake.NewClientBuilder().WithObjects(&corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: SecretName},
		Data:       map[string][]byte{SecretKey: winner},
	}).Build()
	cache := staleCacheClient(api, nil)

	got, err := NewSecretKeyProvider(cache, api, ns).GetOrCreateKey(ctx)
	if err != nil {
		t.Fatalf("GetOrCreateKey: %v", err)
	}
	if !bytes.Equal(got, winner) {
		t.Fatalf("returned key %x, want stored winner key %x", got, winner)
	}
}
