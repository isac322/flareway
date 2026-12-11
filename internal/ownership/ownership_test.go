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
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	fakeclient "sigs.k8s.io/controller-runtime/pkg/client/fake"
)

func TestSecretKeyProviderGetOrCreateKey(t *testing.T) {
	ctx := context.Background()
	scheme := runtime.NewScheme()
	if err := corev1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}

	t.Run("repairs empty Secret in place and creates missing Secret", func(t *testing.T) {
		empty := &corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{Namespace: "flareway-system", Name: SecretName},
			Data:       map[string][]byte{},
		}
		kube := fakeclient.NewClientBuilder().WithScheme(scheme).WithObjects(empty).Build()
		provider := NewSecretKeyProvider(kube, "flareway-system")
		key, err := provider.GetOrCreateKey(ctx)
		if err != nil || len(key) != KeyLengthBytes {
			t.Fatalf("GetOrCreateKey on empty secret = (%d bytes, %v)", len(key), err)
		}

		kubeMissing := fakeclient.NewClientBuilder().WithScheme(scheme).Build()
		providerMissing := NewSecretKeyProvider(kubeMissing, "flareway-system")
		key2, err := providerMissing.GetOrCreateKey(ctx)
		if err != nil || len(key2) != KeyLengthBytes {
			t.Fatalf("GetOrCreateKey on missing secret = (%d bytes, %v)", len(key2), err)
		}
	})

	t.Run("refuses to overwrite non-empty invalid-length key material", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			data []byte
		}{
			{name: "truncated 16 bytes", data: bytes.Repeat([]byte("a"), 16)},
			{name: "hex-encoded 64 bytes", data: bytes.Repeat([]byte("b"), 64)},
		} {
			t.Run(tc.name, func(t *testing.T) {
				existing := &corev1.Secret{
					ObjectMeta: metav1.ObjectMeta{Namespace: "flareway-system", Name: SecretName},
					Data:       map[string][]byte{SecretKey: bytes.Clone(tc.data)},
				}
				kube := fakeclient.NewClientBuilder().WithScheme(scheme).WithObjects(existing).Build()
				provider := NewSecretKeyProvider(kube, "flareway-system")
				if _, err := provider.GetOrCreateKey(ctx); err == nil || !strings.Contains(err.Error(), "refusing to overwrite") {
					t.Fatalf("expected error refusing overwrite, got %v", err)
				}
				var stored corev1.Secret
				if err := kube.Get(ctx, types.NamespacedName{Namespace: "flareway-system", Name: SecretName}, &stored); err != nil {
					t.Fatal(err)
				}
				if !bytes.Equal(stored.Data[SecretKey], tc.data) {
					t.Fatalf("ownership key Secret was mutated despite invalid length: got %x, want %x", stored.Data[SecretKey], tc.data)
				}
			})
		}
	})
}
