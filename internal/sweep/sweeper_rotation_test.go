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
	"testing"

	"github.com/go-logr/logr"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	fakeclient "sigs.k8s.io/controller-runtime/pkg/client/fake"

	v1alpha1 "github.com/isac322/flareway/api/v1alpha1"
	flarecloudflare "github.com/isac322/flareway/internal/cloudflare"
	"github.com/isac322/flareway/internal/freshness"
	"github.com/isac322/flareway/test/cfstub"
)

// QA-13: ensureAccountSweeper replaces a cached AccountSweeper when the API
// token Secret rotates in-place while CloudflareAccount stays Ready.
func TestSweeperRefreshesTokenOnInPlaceRotation(t *testing.T) {
	scheme := runtime.NewScheme()
	if err := clientgoscheme.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	if err := v1alpha1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}

	secret := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Name: "cf-token", Namespace: "apps"},
		Data:       map[string][]byte{"token": []byte("tok-v1")},
	}
	account := &v1alpha1.CloudflareAccount{
		ObjectMeta: metav1.ObjectMeta{Name: "acct", Generation: 1},
		Spec: v1alpha1.CloudflareAccountSpec{
			AccountID: "acct-1",
			Credentials: v1alpha1.CloudflareAccountCredentials{
				APITokenSecretRef: v1alpha1.NamespacedSecretKeyReference{Name: "cf-token", Namespace: "apps", Key: "token"},
			},
		},
		Status: v1alpha1.CloudflareAccountStatus{
			Conditions: []metav1.Condition{
				{Type: v1alpha1.CloudflareAccountConditionAccepted, Status: metav1.ConditionTrue},
				{Type: v1alpha1.CloudflareAccountConditionCredentialsValid, Status: metav1.ConditionTrue},
			},
		},
	}

	kube := fakeclient.NewClientBuilder().WithScheme(scheme).WithStatusSubresource(&v1alpha1.CloudflareAccount{}).WithObjects(secret, account).Build()
	ctx := context.Background()
	var initialSecret corev1.Secret
	if err := kube.Get(ctx, types.NamespacedName{Namespace: "apps", Name: "cf-token"}, &initialSecret); err != nil {
		t.Fatal(err)
	}
	account.Status = v1alpha1.CloudflareAccountStatus{
		Verified: v1alpha1.CloudflareAccountVerifiedStatus{
			AccountID:             "acct-1",
			SecretResourceVersion: initialSecret.ResourceVersion,
		},
		Conditions: []metav1.Condition{
			{Type: v1alpha1.CloudflareAccountConditionAccepted, Status: metav1.ConditionTrue, ObservedGeneration: 1},
			{Type: v1alpha1.CloudflareAccountConditionCredentialsValid, Status: metav1.ConditionTrue, ObservedGeneration: 1},
		},
	}
	if err := kube.Status().Update(ctx, account); err != nil {
		t.Fatal(err)
	}

	stub := cfstub.New(t)
	sweeper := NewSweeper(SweeperOptions{
		Client:            kube,
		APIReader:         kube,
		Scheme:            scheme,
		CloudflareFactory: flarecloudflare.NewFactory(logr.Discard(), flarecloudflare.WithBaseURL(stub.URL)),
		Invalidator:       freshness.NewLatch(),
		Policy:            freshness.DefaultPolicy(),
		Targets:           []TargetDescriptor{}, // Keep AccountSweeper loop idle; test lifecycle replacement only.
	})
	defer sweeper.stopAll()

	sweeper.reconcileAccounts(ctx)
	first := sweeper.accounts["acct"]
	if first == nil || first.token != "tok-v1" {
		t.Fatalf("expected initial AccountSweeper with tok-v1, got %+v", first)
	}

	// Rotate Secret before CloudflareAccountReconciler verifies the new Secret revision:
	// the stale worker must stop and no replacement worker may start yet.
	var storedSecret corev1.Secret
	if err := kube.Get(ctx, types.NamespacedName{Namespace: "apps", Name: "cf-token"}, &storedSecret); err != nil {
		t.Fatal(err)
	}
	storedSecret.Data["token"] = []byte("tok-v2")
	if err := kube.Update(ctx, &storedSecret); err != nil {
		t.Fatal(err)
	}

	sweeper.reconcileAccounts(ctx)
	if sweeper.accounts["acct"] != nil {
		t.Fatalf("expected sweeper to stay stopped until rotated Secret resourceVersion is verified, got %+v", sweeper.accounts["acct"])
	}

	// Once CloudflareAccountReconciler verifies the new Secret revision, the replacement worker starts with tok-v2.
	var storedAccount v1alpha1.CloudflareAccount
	if err := kube.Get(ctx, types.NamespacedName{Name: "acct"}, &storedAccount); err != nil {
		t.Fatal(err)
	}
	storedAccount.Status.Verified.SecretResourceVersion = storedSecret.ResourceVersion
	if err := kube.Status().Update(ctx, &storedAccount); err != nil {
		t.Fatal(err)
	}

	sweeper.reconcileAccounts(ctx)
	second := sweeper.accounts["acct"]
	if second == nil || second == first || second.token != "tok-v2" {
		t.Fatalf("expected replaced AccountSweeper with tok-v2 (first=%p second=%p token=%q)", first, second, func() string {
			if second != nil {
				return second.token
			}
			return ""
		}())
	}

	// Changing CloudflareAccount.Spec.AccountID before re-verification must also stop the existing worker
	// until Conditions[].ObservedGeneration and Verified.AccountID cover the new generation.
	if err := kube.Get(ctx, types.NamespacedName{Name: "acct"}, &storedAccount); err != nil {
		t.Fatal(err)
	}
	storedAccount.Generation = 2
	storedAccount.Spec.AccountID = "acct-2"
	if err := kube.Update(ctx, &storedAccount); err != nil {
		t.Fatal(err)
	}
	sweeper.reconcileAccounts(ctx)
	if sweeper.accounts["acct"] != nil {
		t.Fatalf("expected sweeper to stop while AccountID change is unverified, got %+v", sweeper.accounts["acct"])
	}

	if err := kube.Get(ctx, types.NamespacedName{Name: "acct"}, &storedAccount); err != nil {
		t.Fatal(err)
	}
	storedAccount.Status.Verified.AccountID = "acct-2"
	storedAccount.Status.Conditions = []metav1.Condition{
		{Type: v1alpha1.CloudflareAccountConditionAccepted, Status: metav1.ConditionTrue, ObservedGeneration: 2},
		{Type: v1alpha1.CloudflareAccountConditionCredentialsValid, Status: metav1.ConditionTrue, ObservedGeneration: 2},
	}
	if err := kube.Status().Update(ctx, &storedAccount); err != nil {
		t.Fatal(err)
	}
	sweeper.reconcileAccounts(ctx)
	third := sweeper.accounts["acct"]
	if third == nil || third.accountID != "acct-2" || third.token != "tok-v2" {
		t.Fatalf("expected replaced AccountSweeper for acct-2, got %+v", third)
	}

	// Removing token key while account is listed must stop the stale sweeper cleanly.
	if err := kube.Get(ctx, types.NamespacedName{Namespace: "apps", Name: "cf-token"}, &storedSecret); err != nil {
		t.Fatal(err)
	}
	storedSecret.Data["token"] = nil
	if err := kube.Update(ctx, &storedSecret); err != nil {
		t.Fatal(err)
	}
	sweeper.reconcileAccounts(ctx)
	if sweeper.accounts["acct"] != nil {
		t.Fatalf("expected sweeper to stop when secret token is removed, still present: %+v", sweeper.accounts["acct"])
	}
}
