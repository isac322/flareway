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

package controller

import (
	"context"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	cloudflaresdk "github.com/cloudflare/cloudflare-go/v7"
	"github.com/cloudflare/cloudflare-go/v7/option"
	"github.com/go-logr/logr"
	ginkgo "github.com/onsi/ginkgo/v2"
	gomega "github.com/onsi/gomega"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	v1alpha1 "github.com/isac322/flareway/api/v1alpha1"
	flarecloudflare "github.com/isac322/flareway/internal/cloudflare"
	statusutil "github.com/isac322/flareway/internal/gatewayapi/status"
	"github.com/isac322/flareway/test/cfstub"
)

var _ = ginkgo.Describe("CloudflareAccount controller", func() {
	cleanupObject := func(obj client.Object) {
		key := client.ObjectKeyFromObject(obj)
		ginkgo.DeferCleanup(func() {
			_ = client.IgnoreNotFound(testClient.Delete(testContext, obj))
			gomega.Eventually(func() bool {
				copyObj, ok := obj.DeepCopyObject().(client.Object)
				if !ok {
					return true
				}
				return apierrors.IsNotFound(testAPIReader.Get(testContext, key, copyObj))
			}, 10*time.Second, 25*time.Millisecond).Should(gomega.BeTrue())
		})
	}

	ginkgo.BeforeEach(func() {
		testAccountCloudflare.reset()
	})

	ginkgo.It("verifies credentials and publishes sorted non-secret account metadata", func() {
		testAccountCloudflare.mu.Lock()
		testAccountCloudflare.zones = []flarecloudflare.Zone{
			{ID: "zone-b", Name: "z.example", AccountID: "0123456789abcdef0123456789abcdef", AccountName: "Example Account"},
			{ID: "zone-a", Name: "a.example", AccountID: "0123456789abcdef0123456789abcdef", AccountName: "Example Account"},
			{ID: "foreign", Name: "foreign.example", AccountID: "ffffffffffffffffffffffffffffffff"},
		}
		testAccountCloudflare.organization = flarecloudflare.Organization{Name: "Example Account", AuthDomain: "TEAM.cloudflareaccess.com."}
		testAccountCloudflare.mu.Unlock()

		secret := &corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{Name: "account-token-success", Namespace: "default"},
			Data:       map[string][]byte{"token": []byte("sensitive-token")},
		}
		gomega.Expect(testClient.Create(testContext, secret)).To(gomega.Succeed())
		cleanupObject(secret)
		account := &v1alpha1.CloudflareAccount{
			ObjectMeta: metav1.ObjectMeta{Name: "account-success"},
			Spec: v1alpha1.CloudflareAccountSpec{
				AccountID: "0123456789abcdef0123456789abcdef",
				Credentials: v1alpha1.CloudflareAccountCredentials{APITokenSecretRef: v1alpha1.NamespacedSecretKeyReference{
					Name: secret.Name, Namespace: secret.Namespace,
				}},
			},
		}
		gomega.Expect(testClient.Create(testContext, account)).To(gomega.Succeed())
		cleanupObject(account)

		gomega.Eventually(func(g gomega.Gomega) {
			observed := new(v1alpha1.CloudflareAccount)
			g.Expect(testClient.Get(testContext, types.NamespacedName{Name: account.Name}, observed)).To(gomega.Succeed())
			g.Expect(observed.Spec.Credentials.APITokenSecretRef.Key).To(gomega.Equal("token"))
			g.Expect(statusutil.ConditionTrue(observed.Status.Conditions, v1alpha1.CloudflareAccountConditionAccepted)).To(gomega.BeTrue())
			g.Expect(statusutil.ConditionTrue(observed.Status.Conditions, v1alpha1.CloudflareAccountConditionCredentialsValid)).To(gomega.BeTrue())
			g.Expect(observed.Status.Verified.AccountName).To(gomega.Equal("Example Account"))
			g.Expect(observed.Status.Verified.AuthDomain).To(gomega.Equal("team.cloudflareaccess.com"))
			g.Expect(observed.Status.Verified.TeamName).To(gomega.Equal("team"))
			g.Expect(observed.Status.Verified.Zones).To(gomega.Equal([]v1alpha1.CloudflareVerifiedZone{
				{ID: "zone-a", Name: "a.example"},
				{ID: "zone-b", Name: "z.example"},
			}))
			g.Expect(observed.Status.Verified.TokenPermissions).To(gomega.BeEmpty())
		}, 10*time.Second, 100*time.Millisecond).Should(gomega.Succeed())

	})

	ginkgo.It("reports a missing Secret without constructing a Cloudflare client", func() {
		account := &v1alpha1.CloudflareAccount{
			ObjectMeta: metav1.ObjectMeta{Name: "account-missing-secret"},
			Spec: v1alpha1.CloudflareAccountSpec{
				AccountID: "0123456789abcdef0123456789abcdef",
				Credentials: v1alpha1.CloudflareAccountCredentials{APITokenSecretRef: v1alpha1.NamespacedSecretKeyReference{
					Name: "does-not-exist", Namespace: "default", Key: "token",
				}},
			},
		}
		gomega.Expect(testClient.Create(testContext, account)).To(gomega.Succeed())
		cleanupObject(account)

		gomega.Eventually(func(g gomega.Gomega) {
			observed := new(v1alpha1.CloudflareAccount)
			g.Expect(testClient.Get(testContext, types.NamespacedName{Name: account.Name}, observed)).To(gomega.Succeed())
			accepted := statusutil.FindCondition(observed.Status.Conditions, v1alpha1.CloudflareAccountConditionAccepted)
			credentials := statusutil.FindCondition(observed.Status.Conditions, v1alpha1.CloudflareAccountConditionCredentialsValid)
			g.Expect(accepted).NotTo(gomega.BeNil())
			g.Expect(accepted.Status).To(gomega.Equal(metav1.ConditionFalse))
			g.Expect(accepted.Reason).To(gomega.Equal("SecretNotFound"))
			g.Expect(credentials).NotTo(gomega.BeNil())
			g.Expect(credentials.Status).To(gomega.Equal(metav1.ConditionFalse))
			g.Expect(observed.Status.Verified).To(gomega.Equal(v1alpha1.CloudflareAccountVerifiedStatus{}))
		}, 10*time.Second, 100*time.Millisecond).Should(gomega.Succeed())

		testAccountCloudflare.mu.Lock()
		tokens := slices.Clone(testAccountCloudflare.tokens)
		testAccountCloudflare.mu.Unlock()
		gomega.Expect(tokens).To(gomega.BeEmpty())

		presentSecret := &corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{Name: "does-not-exist", Namespace: "default"},
			StringData: map[string]string{"token": "now-present"},
		}
		gomega.Expect(testClient.Create(testContext, presentSecret)).To(gomega.Succeed())
		cleanupObject(presentSecret)
		gomega.Eventually(func(g gomega.Gomega) {
			observed := new(v1alpha1.CloudflareAccount)
			g.Expect(testClient.Get(testContext, types.NamespacedName{Name: account.Name}, observed)).To(gomega.Succeed())
			g.Expect(statusutil.ConditionTrue(observed.Status.Conditions, v1alpha1.CloudflareAccountConditionAccepted)).To(gomega.BeTrue())
			g.Expect(statusutil.ConditionTrue(observed.Status.Conditions, v1alpha1.CloudflareAccountConditionCredentialsValid)).To(gomega.BeTrue())
		}, 10*time.Second, 100*time.Millisecond).Should(gomega.Succeed())

	})

	ginkgo.It("marks an inactive token invalid", func() {
		testAccountCloudflare.mu.Lock()
		testAccountCloudflare.verification = flarecloudflare.TokenVerification{ID: "disabled", Status: "disabled"}
		testAccountCloudflare.mu.Unlock()
		secret := &corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{Name: "account-token-disabled", Namespace: "default"},
			StringData: map[string]string{"token": "disabled-token"},
		}
		gomega.Expect(testClient.Create(testContext, secret)).To(gomega.Succeed())
		cleanupObject(secret)
		account := &v1alpha1.CloudflareAccount{
			ObjectMeta: metav1.ObjectMeta{Name: "account-disabled"},
			Spec: v1alpha1.CloudflareAccountSpec{
				AccountID: "0123456789abcdef0123456789abcdef",
				Credentials: v1alpha1.CloudflareAccountCredentials{APITokenSecretRef: v1alpha1.NamespacedSecretKeyReference{
					Name: secret.Name, Namespace: secret.Namespace, Key: "token",
				}},
			},
		}
		gomega.Expect(testClient.Create(testContext, account)).To(gomega.Succeed())
		cleanupObject(account)

		gomega.Eventually(func(g gomega.Gomega) {
			observed := new(v1alpha1.CloudflareAccount)
			g.Expect(testClient.Get(testContext, types.NamespacedName{Name: account.Name}, observed)).To(gomega.Succeed())
			condition := statusutil.FindCondition(observed.Status.Conditions, v1alpha1.CloudflareAccountConditionCredentialsValid)
			g.Expect(condition).NotTo(gomega.BeNil())
			g.Expect(condition.Status).To(gomega.Equal(metav1.ConditionFalse))
			g.Expect(condition.Reason).To(gomega.Equal("CredentialsInvalid"))
		}, 10*time.Second, 100*time.Millisecond).Should(gomega.Succeed())
	})
})

func TestCloudflareAccountReconcileRotatesAccountOwnedToken(t *testing.T) {
	const accountID = "0123456789abcdef0123456789abcdef"
	const rotatedToken = "cfat_test-account"
	ctx := context.Background()
	scheme := runtime.NewScheme()
	if err := corev1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	if err := v1alpha1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	secret := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Namespace: "operator", Name: "api-token"},
		Data:       map[string][]byte{"token": []byte("cfut_test-user")},
	}
	account := &v1alpha1.CloudflareAccount{
		ObjectMeta: metav1.ObjectMeta{Name: "account", Generation: 1},
		Spec: v1alpha1.CloudflareAccountSpec{
			AccountID: accountID,
			Credentials: v1alpha1.CloudflareAccountCredentials{APITokenSecretRef: v1alpha1.NamespacedSecretKeyReference{
				Namespace: secret.Namespace, Name: secret.Name,
			}},
		},
	}
	kube := fake.NewClientBuilder().WithScheme(scheme).WithStatusSubresource(account).WithObjects(secret, account).Build()
	server := cfstub.New(t)
	server.State.SetOrganization(accountID, cfstub.Organization{AuthDomain: "test.cloudflareaccess.com"})
	factory := flarecloudflare.NewFactory(logr.Discard(), flarecloudflare.WithBaseURL(server.URL), flarecloudflare.WithRequestOptions(option.WithMaxRetries(0)))
	reconciler := &CloudflareAccountReconciler{Client: kube, Cloudflare: factory}
	request := ctrl.Request{NamespacedName: client.ObjectKeyFromObject(account)}
	reconcile := func(wantStatus metav1.ConditionStatus, credentialReason, acceptedReason string, wantHTTP int) {
		t.Helper()
		_, err := reconciler.Reconcile(ctx, request)
		if code, ok := flarecloudflare.StatusCode(err); (err != nil) != (wantHTTP != 0) || code != wantHTTP || ok != (wantHTTP != 0) {
			t.Fatalf("reconcile error = %v, want HTTP status %d", err, wantHTTP)
		}
		var current v1alpha1.CloudflareAccount
		if err := kube.Get(ctx, request.NamespacedName, &current); err != nil {
			t.Fatal(err)
		}
		for conditionType, reason := range map[string]string{
			v1alpha1.CloudflareAccountConditionCredentialsValid: credentialReason,
			v1alpha1.CloudflareAccountConditionAccepted:         acceptedReason,
		} {
			condition := meta.FindStatusCondition(current.Status.Conditions, conditionType)
			if condition != nil && strings.Contains(condition.Message, rotatedToken) {
				t.Fatal("status exposed the bearer token")
			}
			if condition == nil || condition.Status != wantStatus || condition.Reason != reason {
				t.Fatalf("%s = %#v, want %s/%s", conditionType, condition, wantStatus, reason)
			}
		}
	}

	reconcile(metav1.ConditionTrue, "Verified", "Accepted", 0)
	if err := kube.Get(ctx, client.ObjectKeyFromObject(secret), secret); err != nil {
		t.Fatal(err)
	}
	secret.Data["token"] = []byte(rotatedToken)
	if err := kube.Update(ctx, secret); err != nil {
		t.Fatal(err)
	}
	// An account token owned by a different account is rejected permanently.
	active := cfstub.TokenVerification{Status: "active", ID: "account-token-id"}
	server.State.SetAccountTokenVerification("abcdef0123456789abcdef0123456789", active)
	reconcile(metav1.ConditionFalse, "CredentialsInvalid", "CredentialsInvalid", 0)

	server.State.SetAccountTokenVerification(accountID, active)
	server.Fault(http.MethodGet, `^/accounts/[^/]+/tokens/verify$`, cfstub.Fault{Status: http.StatusServiceUnavailable})
	// A transient response returns a retryable error and cannot make invalid credentials valid.
	reconcile(metav1.ConditionFalse, "CredentialsInvalid", "CredentialsInvalid", http.StatusServiceUnavailable)
	reconcile(metav1.ConditionTrue, "Verified", "Accepted", 0)
}

func TestTeamNameFromAuthDomain(t *testing.T) {
	for _, test := range []struct {
		domain string
		team   string
		ok     bool
	}{
		{domain: "team.cloudflareaccess.com", team: "team", ok: true},
		{domain: "team.example.cloudflareaccess.com", ok: false},
		{domain: "cloudflareaccess.com", ok: false},
		{domain: "team.example.com", ok: false},
	} {
		team, ok := teamNameFromAuthDomain(test.domain)
		if team != test.team || ok != test.ok {
			t.Fatalf("teamNameFromAuthDomain(%q) = %q, %t; want %q, %t", test.domain, team, ok, test.team, test.ok)
		}
	}
}

func TestPermanentCredentialError(t *testing.T) {
	for _, test := range []struct {
		status int
		want   bool
	}{
		{status: 400, want: true},
		{status: 401, want: true},
		{status: 403, want: true},
		{status: 429, want: false},
		{status: 500, want: false},
	} {
		if got := permanentCredentialError(&cloudflaresdk.Error{StatusCode: test.status}); got != test.want {
			t.Fatalf("permanentCredentialError(status %d) = %t, want %t", test.status, got, test.want)
		}
	}
}
