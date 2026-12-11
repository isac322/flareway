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
	"errors"
	"strings"
	"testing"
	"time"

	ginkgo "github.com/onsi/ginkgo/v2"
	gomega "github.com/onsi/gomega"
	corev1 "k8s.io/api/core/v1"
	discoveryv1 "k8s.io/api/discovery/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"
	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"

	v1alpha1 "github.com/isac322/flareway/api/v1alpha1"
	flarecloudflare "github.com/isac322/flareway/internal/cloudflare"
	"github.com/isac322/flareway/internal/gatewayapi"
)

var _ = ginkgo.Describe("AccessApplication CloudflareAccount recovery", ginkgo.Ordered, func() {
	ginkgo.BeforeAll(func() {
		ensureSystemNamespace("kube-system")
		ensureSystemNamespace(accessApplicationAUDNamespace)
	})

	ginkgo.BeforeEach(func() {
		testAccessCloudflare.Reset()
		testTunnelCloudflare.Reset()
		testAccountCloudflare.reset()
	})

	// Waiting for an unready CloudflareAccount must not count as a reconcile
	// failure. Otherwise the per-object failure backoff keeps growing for the
	// whole outage, and the first transient error after the account recovers
	// is retried only after that accumulated delay (up to about 17 minutes).
	ginkgo.It("retries a transient token revocation failure promptly after the CloudflareAccount recovers", func() {
		ginkgo.DeferCleanup(testAccountCloudflare.reset)
		fixture := newAccessFixture("account-recovery", false, false)
		fixture.create()
		gomega.Eventually(func(g gomega.Gomega) {
			var account v1alpha1.CloudflareAccount
			g.Expect(testClient.Get(testContext, types.NamespacedName{Name: fixture.account}, &account)).To(gomega.Succeed())
			g.Expect(controllerutil.ContainsFinalizer(&account, v1alpha1.CloudflareAccountFinalizer)).To(gomega.BeTrue())
			g.Expect(account.Status.Verified.AccountID).To(gomega.Equal(account.Spec.AccountID))
			for _, condType := range []string{
				v1alpha1.CloudflareAccountConditionAccepted,
				v1alpha1.CloudflareAccountConditionCredentialsValid,
				v1alpha1.CloudflareAccountConditionReady,
			} {
				cond := findCondition(account.Status.Conditions, condType)
				g.Expect(cond).NotTo(gomega.BeNil())
				g.Expect(cond.Status).To(gomega.Equal(metav1.ConditionTrue))
			}
		}).WithTimeout(10 * time.Second).WithPolling(25 * time.Millisecond).Should(gomega.Succeed())
		var application v1alpha1.AccessApplication
		programAccessFixture(fixture, &application, 1)
		revoke := "Revoke:" + application.Status.ApplicationID

		setAccessFixtureAccountReady(fixture.account, false)
		// An active converged AccessApplication preserves LKG during a pure account
		// outage; removing its AUD handoff Secret during the outage triggers the
		// fail-closed revocation latch and exercises the AccountNotReady wait.
		gomega.Expect(testClient.Delete(testContext, &corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{
				Namespace: accessApplicationAUDNamespace,
				Name:      accessAUDSecretName(&application, fixture.gatewayKey),
			},
		})).To(gomega.Succeed())
		awaitRevocationLatchAndBlock(fixture, &application)
		gomega.Eventually(func(g gomega.Gomega) {
			g.Expect(testClient.Get(testContext, fixture.applicationKey, &application)).To(gomega.Succeed())
			cleanup := findCondition(application.Status.Conditions, accessApplicationConditionCleanupBlocked)
			g.Expect(cleanup).NotTo(gomega.BeNil())
			g.Expect(cleanup.Status).To(gomega.Equal(metav1.ConditionTrue))
			g.Expect(cleanup.Reason).To(gomega.Equal("AccountNotReady"))
		}).WithTimeout(10 * time.Second).WithPolling(25 * time.Millisecond).Should(gomega.Succeed())
		// Hold the outage long enough for an error-driven backoff to exceed
		// the recovery window asserted below.
		time.Sleep(10 * time.Second)
		gomega.Expect(testAccessCloudflare.Calls()).NotTo(gomega.ContainElement(revoke))

		// Cloudflare rejects revocation for a moment right after the account
		// recovers, for example while it rate-limits the recovery burst.
		testAccessCloudflare.Fail(revoke, errors.New("transient Cloudflare API failure"))
		setAccessFixtureAccountReady(fixture.account, true)
		gomega.Eventually(func() []string {
			return testAccessCloudflare.Calls()
		}).WithTimeout(10 * time.Second).WithPolling(20 * time.Millisecond).Should(gomega.ContainElement(revoke))
		time.Sleep(time.Second)
		gomega.Eventually(func(g gomega.Gomega) {
			g.Expect(testClient.Get(testContext, fixture.applicationKey, &application)).To(gomega.Succeed())
			cleanup := findCondition(application.Status.Conditions, accessApplicationConditionCleanupBlocked)
			g.Expect(cleanup).NotTo(gomega.BeNil())
			g.Expect(cleanup.Reason).To(gomega.Equal("RemoteError"), "status still blames the recovered CloudflareAccount")
		}).WithTimeout(5 * time.Second).WithPolling(25 * time.Millisecond).Should(gomega.Succeed())
		var secret corev1.Secret
		gomega.Expect(application.Annotations[accessApplicationRevocationAnnotation]).NotTo(gomega.BeEmpty(), "latch released although token revocation failed")
		gomega.Expect(apierrors.IsNotFound(testClient.Get(testContext, types.NamespacedName{Namespace: accessApplicationAUDNamespace, Name: accessAUDSecretName(&application, fixture.gatewayKey)}, &secret))).To(gomega.BeTrue())
		testAccessCloudflare.ClearFailure(revoke)

		gomega.Eventually(func(g gomega.Gomega) {
			g.Expect(testClient.Get(testContext, fixture.applicationKey, &application)).To(gomega.Succeed())
			g.Expect(application.Annotations[accessApplicationRevocationAnnotation]).To(gomega.BeEmpty())
		}).WithTimeout(5 * time.Second).WithPolling(25 * time.Millisecond).Should(gomega.Succeed())
		gomega.Eventually(func(g gomega.Gomega) {
			g.Expect(testClient.Get(testContext, fixture.applicationKey, &application)).To(gomega.Succeed())
			accepted := findCondition(application.Status.Conditions, accessApplicationConditionAccepted)
			g.Expect(accepted).NotTo(gomega.BeNil())
			g.Expect(accepted.Status).To(gomega.Equal(metav1.ConditionTrue))
			cleanup := findCondition(application.Status.Conditions, accessApplicationConditionCleanupBlocked)
			g.Expect(cleanup).NotTo(gomega.BeNil())
			g.Expect(cleanup.Status).To(gomega.Equal(metav1.ConditionFalse))
		}).WithTimeout(10 * time.Second).WithPolling(25 * time.Millisecond).Should(gomega.Succeed())
	})
})

// setAccessFixtureAccountReady flips the mock verification response and the
// fixture account's Accepted, CredentialsValid, and Ready conditions,
// standing in for a credential verification failure and its recovery.
func setAccessFixtureAccountReady(name string, ready bool) {
	verificationStatus := "active"
	status := metav1.ConditionTrue
	acceptedReason, credentialsReason, readyReason := "Accepted", "Verified", "Ready"
	if !ready {
		verificationStatus = "disabled"
		status = metav1.ConditionFalse
		acceptedReason, credentialsReason, readyReason = "CredentialsInvalid", "CredentialsInvalid", "CredentialsInvalid"
	}
	testAccountCloudflare.mu.Lock()
	testAccountCloudflare.verifyErr = nil
	testAccountCloudflare.verification = flarecloudflare.TokenVerification{ID: "test-token", Status: verificationStatus}
	testAccountCloudflare.mu.Unlock()

	gomega.Eventually(func(g gomega.Gomega) {
		var account v1alpha1.CloudflareAccount
		g.Expect(testAPIReader.Get(testContext, types.NamespacedName{Name: name}, &account)).To(gomega.Succeed())
		now := metav1.Now()
		for _, update := range []struct {
			condType string
			reason   string
		}{
			{v1alpha1.CloudflareAccountConditionAccepted, acceptedReason},
			{v1alpha1.CloudflareAccountConditionCredentialsValid, credentialsReason},
			{v1alpha1.CloudflareAccountConditionReady, readyReason},
		} {
			meta.SetStatusCondition(&account.Status.Conditions, metav1.Condition{
				Type:               update.condType,
				Status:             status,
				Reason:             update.reason,
				Message:            "test fixture account state",
				ObservedGeneration: account.Generation,
				LastTransitionTime: now,
			})
		}
		g.Expect(testClient.Status().Update(testContext, &account)).To(gomega.Succeed())
	}).WithTimeout(5 * time.Second).WithPolling(25 * time.Millisecond).Should(gomega.Succeed())

	gomega.Eventually(func(g gomega.Gomega) {
		var account v1alpha1.CloudflareAccount
		g.Expect(testClient.Get(testContext, types.NamespacedName{Name: name}, &account)).To(gomega.Succeed())
		for _, condType := range []string{
			v1alpha1.CloudflareAccountConditionAccepted,
			v1alpha1.CloudflareAccountConditionCredentialsValid,
			v1alpha1.CloudflareAccountConditionReady,
		} {
			cond := findCondition(account.Status.Conditions, condType)
			g.Expect(cond).NotTo(gomega.BeNil())
			g.Expect(cond.Status).To(gomega.Equal(status))
		}
	}).WithTimeout(5 * time.Second).WithPolling(25 * time.Millisecond).Should(gomega.Succeed())
}

// accountWaitWorld is an AccessApplication whose revocation latch the tunnel
// has already acknowledged as Blocked, so the next step is token revocation,
// referencing a CloudflareAccount whose credentials failed verification.
type accountWaitWorld struct {
	application *v1alpha1.AccessApplication
	tunnel      *v1alpha1.CloudflareTunnel
	remote      *fakeAccessApplicationCloudflare
	reconciler  *AccessApplicationReconciler
	kube        client.Client
}

func newAccountWaitWorld(t *testing.T, deleting bool, mutate func(*v1alpha1.AccessApplication, *v1alpha1.CloudflareAccount)) accountWaitWorld {
	t.Helper()
	scheme := runtime.NewScheme()
	for _, add := range []func(*runtime.Scheme) error{corev1.AddToScheme, discoveryv1.AddToScheme, v1alpha1.AddToScheme, gatewayv1.Install} {
		if err := add(scheme); err != nil {
			t.Fatal(err)
		}
	}
	now := metav1.NewTime(time.Unix(100, 0).UTC())
	latch := `{"claims":[{"tunnel":"edge","protectionDomain":"preview-domain","hostname":"pr-1.example","baselineVersion":1}]}`
	application := &v1alpha1.AccessApplication{
		ObjectMeta: metav1.ObjectMeta{
			Name: "preview", Namespace: "tenant", UID: "app-uid", Generation: 2,
			Finalizers:  []string{v1alpha1.AccessApplicationFinalizer},
			Annotations: map[string]string{accessApplicationRevocationAnnotation: latch},
		},
		Spec: v1alpha1.AccessApplicationSpec{
			AccountRef:       corev1.LocalObjectReference{Name: "account"},
			Type:             v1alpha1.AccessApplicationTypeSelfHosted,
			SelfHosted:       &v1alpha1.AccessSelfHostedApplicationSpec{},
			ManagementPolicy: v1alpha1.ManagementPolicyManaged,
			DeletionPolicy:   v1alpha1.DeletionPolicyDelete,
		},
		Status: v1alpha1.AccessApplicationStatus{
			ApplicationID: "remote-id", OwnershipVerified: true, Type: v1alpha1.AccessApplicationTypeSelfHosted,
			DataPlanes:   []v1alpha1.AccessApplicationDataPlaneStatus{{Tunnel: "edge", Listener: "preview", ProtectionDomain: "preview-domain", EnvoyPort: 18081}},
			Destinations: []v1alpha1.AccessApplicationDestinationStatus{{Type: v1alpha1.AccessApplicationDestinationPublic, URI: "pr-1.example"}},
		},
	}
	if deleting {
		application.DeletionTimestamp = &now
		application.Status.Conditions = []metav1.Condition{{
			Type: accessApplicationConditionProgrammed, Status: metav1.ConditionFalse, Reason: "Pending",
			ObservedGeneration: application.Generation, LastTransitionTime: now,
		}}
	}
	account := &v1alpha1.CloudflareAccount{
		ObjectMeta: metav1.ObjectMeta{Name: "account", Generation: 1},
		Spec: v1alpha1.CloudflareAccountSpec{
			AccountID:   "0123456789abcdef0123456789abcdef",
			Credentials: v1alpha1.CloudflareAccountCredentials{APITokenSecretRef: v1alpha1.NamespacedSecretKeyReference{Name: "token", Namespace: "tenant", Key: "token"}},
			Grants:      []v1alpha1.CloudflareAccountGrant{{NamespaceSelector: metav1.LabelSelector{}, Hostnames: []string{"*"}, Zones: []string{"*"}, Exposures: []v1alpha1.Exposure{v1alpha1.ExposurePublic}}},
		},
		Status: v1alpha1.CloudflareAccountStatus{
			Verified: v1alpha1.CloudflareAccountVerifiedStatus{TeamName: "team", AuthDomain: "team.cloudflareaccess.com", Zones: []v1alpha1.CloudflareVerifiedZone{{ID: "zone", Name: "example"}}},
			Conditions: []metav1.Condition{
				{Type: v1alpha1.CloudflareAccountConditionAccepted, Status: metav1.ConditionFalse, Reason: "CredentialsInvalid", ObservedGeneration: 1},
				{Type: v1alpha1.CloudflareAccountConditionCredentialsValid, Status: metav1.ConditionFalse, Reason: "CredentialsInvalid", ObservedGeneration: 1},
			},
		},
	}
	tunnel := &v1alpha1.CloudflareTunnel{
		ObjectMeta: metav1.ObjectMeta{Name: "edge", Namespace: "tenant"},
		Status: v1alpha1.CloudflareTunnelStatus{
			GatewayRef: &corev1.LocalObjectReference{Name: "gateway"}, GatewayUID: "gw-uid",
			ConfigVersion: v1alpha1.CloudflareTunnelConfigVersion{Desired: 2, Applied: 2},
			Hostnames: []v1alpha1.CloudflareTunnelHostnameStatus{{
				Hostname: "pr-1.example", ProtectionDomain: "preview-domain",
				AccessApplication: "tenant/preview", Guard: v1alpha1.HostnameGuardBlocked, AppliedVersion: 2,
			}},
		},
	}
	if mutate != nil {
		mutate(application, account)
	}
	remote := newFakeAccessApplicationCloudflare()
	ownerTag := accessDigestTag(accessOwnerTagPrefix, flarecloudflare.OwnerTag("cluster-uid", "tenant", "preview", "app-uid"))
	remote.Put(flarecloudflare.AccessApplication{ID: "remote-id", Name: "tenant/preview", Type: flarecloudflare.AccessApplicationTypeSelfHosted, Tags: []string{accessManagedTag, ownerTag}})
	kube := accessApplicationTestClientBuilder(scheme).
		WithStatusSubresource(application, account, tunnel).
		WithObjects(
			application, account, tunnel,
			&gatewayv1.Gateway{ObjectMeta: metav1.ObjectMeta{Name: "gateway", Namespace: "tenant", UID: "gw-uid"}},
			&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "tenant"}},
			&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "kube-system", UID: "cluster-uid"}},
			&corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: "token", Namespace: "tenant"}, Data: map[string][]byte{"token": []byte("test-token")}},
		).Build()
	reconciler := &AccessApplicationReconciler{
		Client: kube, APIReader: kube, Scheme: scheme, Now: func() time.Time { return now.Time },
		NewCloudflareClient: func(string, string) (flarecloudflare.AccessAPI, error) { return remote, nil },
	}
	return accountWaitWorld{application: application, tunnel: tunnel, remote: remote, reconciler: reconciler, kube: kube}
}

func (w accountWaitWorld) stored(t *testing.T) *v1alpha1.AccessApplication {
	t.Helper()
	var stored v1alpha1.AccessApplication
	if err := w.kube.Get(context.Background(), client.ObjectKeyFromObject(w.application), &stored); err != nil {
		t.Fatal(err)
	}
	return &stored
}

func (w accountWaitWorld) setAccountReady(t *testing.T) {
	t.Helper()
	ctx := context.Background()
	var account v1alpha1.CloudflareAccount
	if err := w.kube.Get(ctx, types.NamespacedName{Name: "account"}, &account); err != nil {
		t.Fatal(err)
	}
	for i := range account.Status.Conditions {
		account.Status.Conditions[i].Status = metav1.ConditionTrue
		account.Status.Conditions[i].Reason = "Valid"
	}
	if err := w.kube.Status().Update(ctx, &account); err != nil {
		t.Fatal(err)
	}
}

// assertWaitingForAccount checks the fail-closed wait: no reconcile error, a
// bounded requeue, the wait reported on CleanupBlocked, no Cloudflare call,
// and the latch, unrevoked tokens, and tombstone all retained.
func (w accountWaitWorld) assertWaitingForAccount(t *testing.T, result reconcile.Result, err error) *v1alpha1.AccessApplication {
	t.Helper()
	if err != nil {
		t.Fatalf("waiting for an unready CloudflareAccount returned a reconcile error (rate-limited backoff): %v", err)
	}
	if result.RequeueAfter <= 0 {
		t.Fatalf("result = %+v, want a bounded requeue while waiting for the CloudflareAccount", result)
	}
	stored := w.stored(t)
	cleanup := meta.FindStatusCondition(stored.Status.Conditions, accessApplicationConditionCleanupBlocked)
	if cleanup == nil || cleanup.Status != metav1.ConditionTrue || cleanup.Reason != "AccountNotReady" {
		t.Fatalf("CleanupBlocked = %+v, want True/AccountNotReady", cleanup)
	}
	if calls := w.remote.Calls(); len(calls) != 0 {
		t.Fatalf("Cloudflare calls while the CloudflareAccount is unready = %v, want none", calls)
	}
	latch, ok := gatewayapi.ParseAccessRevocationLatch(stored.Annotations[accessApplicationRevocationAnnotation])
	if !ok || latch.TokensRevoked {
		t.Fatalf("revocation latch = %q, want it retained with tokens not revoked", stored.Annotations[accessApplicationRevocationAnnotation])
	}
	if stored.Status.Revocation != nil && (stored.Status.Revocation.TokensRevoked || stored.Status.Revocation.Released) {
		t.Fatalf("status.revocation = %+v, want no token revocation or release proof", stored.Status.Revocation)
	}
	if tombstones := gatewayapi.AccessRevocationTombstones(w.tunnel, []v1alpha1.AccessApplication{*stored}, nil); len(tombstones) != 1 {
		t.Fatalf("tombstones while waiting = %#v, want the hostname kept blocked", tombstones)
	}
	return stored
}

func TestAccessApplicationInvalidationWaitsForUnreadyAccountThenRevokesTokens(t *testing.T) {
	ctx := context.Background()
	w := newAccountWaitWorld(t, false, nil)
	invalid := gatewayapi.AccessApplicationCompilation{
		Accepted: false, Reason: "RefNotPermitted", Message: `CloudflareAccount "account" is not accepted with valid credentials`,
	}
	result, err := w.reconciler.reconcileInvalidation(ctx, w.application, invalid)
	stored := w.assertWaitingForAccount(t, result, err)
	if programmed := meta.FindStatusCondition(stored.Status.Conditions, accessApplicationConditionProgrammed); programmed == nil || programmed.Status != metav1.ConditionFalse {
		t.Fatalf("Programmed = %+v, want False while revocation waits", programmed)
	}

	w.setAccountReady(t)
	if _, err := w.reconciler.reconcileInvalidation(ctx, stored, invalid); err != nil {
		t.Fatalf("reconcileInvalidation after the CloudflareAccount recovered: %v", err)
	}
	stored = w.stored(t)
	if revokes := accessCallsWithPrefix(w.remote.Calls(), "Revoke:"); len(revokes) != 1 || revokes[0] != "Revoke:remote-id" {
		t.Fatalf("Revoke calls after recovery = %v, want [Revoke:remote-id]", revokes)
	}
	if stored.Status.Revocation == nil || !stored.Status.Revocation.TokensRevoked || stored.Status.Revocation.Released {
		t.Fatalf("status.revocation after recovery = %+v, want TokensRevoked=true Released=false", stored.Status.Revocation)
	}
	if cleanup := meta.FindStatusCondition(stored.Status.Conditions, accessApplicationConditionCleanupBlocked); cleanup == nil || cleanup.Status != metav1.ConditionFalse {
		t.Fatalf("CleanupBlocked after recovery = %+v, want False", cleanup)
	}
}

func TestAccessApplicationDeletionWaitsForUnreadyAccountThenCleansUp(t *testing.T) {
	ctx := context.Background()
	w := newAccountWaitWorld(t, true, nil)
	result, err := w.reconciler.reconcileDelete(ctx, w.application)
	stored := w.assertWaitingForAccount(t, result, err)
	if len(stored.Finalizers) == 0 {
		t.Fatal("deletion released the finalizer while token revocation waits for the CloudflareAccount")
	}

	w.setAccountReady(t)
	if _, err := w.reconciler.reconcileDelete(ctx, stored); err != nil {
		t.Fatalf("reconcileDelete after the CloudflareAccount recovered: %v", err)
	}
	if revokes := accessCallsWithPrefix(w.remote.Calls(), "Revoke:"); len(revokes) != 1 || revokes[0] != "Revoke:remote-id" {
		t.Fatalf("Revoke calls after recovery = %v, want [Revoke:remote-id]", revokes)
	}
	var gone v1alpha1.AccessApplication
	if err := w.kube.Get(ctx, client.ObjectKeyFromObject(w.application), &gone); !apierrors.IsNotFound(err) {
		t.Fatalf("AccessApplication after recovered cleanup: err=%v finalizers=%v, want it finalized and gone", err, gone.Finalizers)
	}
}

func TestAccessApplicationAccountWaitBoundaries(t *testing.T) {
	ctx := context.Background()
	invalid := gatewayapi.AccessApplicationCompilation{
		Accepted: false, Reason: "RefNotPermitted", Message: `CloudflareAccount "account" is not accepted with valid credentials`,
	}

	t.Run("ObserveOnly never revokes and never waits for the account", func(t *testing.T) {
		w := newAccountWaitWorld(t, false, func(application *v1alpha1.AccessApplication, _ *v1alpha1.CloudflareAccount) {
			application.Spec.ManagementPolicy = v1alpha1.ManagementPolicyObserveOnly
		})
		if _, err := w.reconciler.reconcileInvalidation(ctx, w.application, invalid); err != nil {
			t.Fatalf("reconcileInvalidation: %v", err)
		}
		stored := w.stored(t)
		if cleanup := meta.FindStatusCondition(stored.Status.Conditions, accessApplicationConditionCleanupBlocked); cleanup != nil && cleanup.Reason == "AccountNotReady" {
			t.Fatalf("ObserveOnly application waits for the account: %+v", cleanup)
		}
		if calls := w.remote.Calls(); len(calls) != 0 {
			t.Fatalf("ObserveOnly application called Cloudflare: %v", calls)
		}
	})

	t.Run("an unready account blocks grant-exempt verified cleanup until it recovers", func(t *testing.T) {
		w := newAccountWaitWorld(t, false, func(_ *v1alpha1.AccessApplication, account *v1alpha1.CloudflareAccount) {
			account.Spec.Grants[0].NamespaceSelector = metav1.LabelSelector{MatchLabels: map[string]string{"tenant": "other"}}
		})
		w.remote.Put(flarecloudflare.AccessApplication{ID: "remote-id", Name: "tenant/preview", Type: flarecloudflare.AccessApplicationTypeSelfHosted})
		result, err := w.reconciler.reconcileInvalidation(ctx, w.application, invalid)
		stored := w.assertWaitingForAccount(t, result, err)

		// After recovery the denied grant routes revocation through the
		// ownership-verified cleanup client, which lists remote applications to
		// prove ownership (this fixture carries no owner markers, so it then
		// refuses to revoke).
		w.setAccountReady(t)
		if _, err := w.reconciler.reconcileInvalidation(ctx, stored, invalid); err != nil && strings.Contains(err.Error(), "is not ready") {
			t.Fatalf("reconcileInvalidation after the CloudflareAccount recovered still waits: %v", err)
		}
		calls := w.remote.Calls()
		if len(accessCallsWithPrefix(calls, "List")) == 0 {
			t.Fatalf("calls after recovery = %v, want the ownership-verified cleanup listing", calls)
		}
		if revokes := accessCallsWithPrefix(calls, "Revoke:"); len(revokes) != 0 {
			t.Fatalf("Revoke calls after recovery = %v, want none for a remote application without owner markers", revokes)
		}
		if revocation := w.stored(t).Status.Revocation; revocation != nil && revocation.TokensRevoked {
			t.Fatalf("status.revocation after recovery = %+v, want no token revocation proof without verified ownership", revocation)
		}
	})

	t.Run("deletion after token revocation waits for the account before deleting remote applications", func(t *testing.T) {
		w := newAccountWaitWorld(t, true, func(application *v1alpha1.AccessApplication, _ *v1alpha1.CloudflareAccount) {
			latch, _ := gatewayapi.ParseAccessRevocationLatch(application.Annotations[accessApplicationRevocationAnnotation])
			application.Status.Revocation = &v1alpha1.AccessApplicationRevocationStatus{
				LatchDigest:        gatewayapi.AccessRevocationLatchDigest(application.UID, latch.Claims),
				ObservedGeneration: application.Generation,
				Acknowledged:       true,
				TokensRevoked:      true,
			}
		})
		result, err := w.reconciler.reconcileDelete(ctx, w.application)
		if err != nil {
			t.Fatalf("reconcileDelete waiting for the CloudflareAccount returned a reconcile error: %v", err)
		}
		if result.RequeueAfter <= 0 {
			t.Fatalf("result = %+v, want a bounded requeue", result)
		}
		stored := w.stored(t)
		if cleanup := meta.FindStatusCondition(stored.Status.Conditions, accessApplicationConditionCleanupBlocked); cleanup == nil || cleanup.Status != metav1.ConditionTrue || cleanup.Reason != "AccountNotReady" {
			t.Fatalf("CleanupBlocked = %+v, want True/AccountNotReady", cleanup)
		}
		if len(stored.Finalizers) == 0 {
			t.Fatal("deletion released the finalizer while remote cleanup waits for the CloudflareAccount")
		}
		if calls := w.remote.Calls(); len(calls) != 0 {
			t.Fatalf("Cloudflare calls while the CloudflareAccount is unready = %v, want none", calls)
		}

		// The wait came from remote cleanup, not token revocation: after
		// recovery the controller skips revocation and lists remote
		// applications to delete them.
		w.setAccountReady(t)
		if _, err := w.reconciler.reconcileDelete(ctx, stored); err != nil {
			t.Fatalf("reconcileDelete after the CloudflareAccount recovered: %v", err)
		}
		calls := w.remote.Calls()
		if revokes := accessCallsWithPrefix(calls, "Revoke:"); len(revokes) != 0 {
			t.Fatalf("Revoke calls after recovery = %v, want none for already revoked tokens", revokes)
		}
		if len(accessCallsWithPrefix(calls, "List")) == 0 {
			t.Fatalf("calls after recovery = %v, want the remote cleanup listing", calls)
		}
	})

	t.Run("a Cloudflare failure during deletion is still a reconcile error", func(t *testing.T) {
		w := newAccountWaitWorld(t, true, nil)
		w.setAccountReady(t)
		w.remote.Fail("Revoke:remote-id", errors.New("cloudflare unavailable"))
		if _, err := w.reconciler.reconcileDelete(ctx, w.application); err == nil {
			t.Fatal("reconcileDelete swallowed a Cloudflare revocation failure")
		}
		if cleanup := meta.FindStatusCondition(w.stored(t).Status.Conditions, accessApplicationConditionCleanupBlocked); cleanup == nil || cleanup.Reason != "RemoteError" {
			t.Fatalf("CleanupBlocked = %+v, want RemoteError", cleanup)
		}
	})

	t.Run("a Cloudflare failure after the account recovers replaces the AccountNotReady wait", func(t *testing.T) {
		w := newAccountWaitWorld(t, false, nil)
		result, err := w.reconciler.reconcileInvalidation(ctx, w.application, invalid)
		stored := w.assertWaitingForAccount(t, result, err)

		w.setAccountReady(t)
		w.remote.Fail("Revoke:remote-id", errors.New("cloudflare unavailable"))
		if _, err := w.reconciler.reconcileInvalidation(ctx, stored, invalid); err == nil {
			t.Fatal("reconcileInvalidation swallowed a Cloudflare revocation failure")
		}
		stored = w.stored(t)
		if cleanup := meta.FindStatusCondition(stored.Status.Conditions, accessApplicationConditionCleanupBlocked); cleanup == nil || cleanup.Status != metav1.ConditionTrue || cleanup.Reason != "RemoteError" {
			t.Fatalf("CleanupBlocked = %+v, want True/RemoteError instead of a stale AccountNotReady", cleanup)
		}
		if latch, ok := gatewayapi.ParseAccessRevocationLatch(stored.Annotations[accessApplicationRevocationAnnotation]); !ok || latch.TokensRevoked {
			t.Fatalf("revocation latch = %q, want it retained with tokens not revoked", stored.Annotations[accessApplicationRevocationAnnotation])
		}
	})
}

// setVerifiedZones replaces the fixture account's verified zones, standing in
// for the CloudflareAccount controller clearing them on a failed verification
// and restoring them on recovery.
func (w accountWaitWorld) setVerifiedZones(t *testing.T, zones []v1alpha1.CloudflareVerifiedZone) {
	t.Helper()
	ctx := context.Background()
	var account v1alpha1.CloudflareAccount
	if err := w.kube.Get(ctx, types.NamespacedName{Name: "account"}, &account); err != nil {
		t.Fatal(err)
	}
	account.Status.Verified.Zones = zones
	if err := w.kube.Status().Update(ctx, &account); err != nil {
		t.Fatal(err)
	}
}

// A zone-scoped application whose create was attempted but never recorded a
// zone ID resolves its deletion scope from the account's verified zones, which
// a failed account verification clears. The unready account must be reported
// as a wait before that scope lookup turns it into a remote error.
func TestAccessApplicationDeletionWaitsForUnreadyAccountBeforeResolvingZoneScope(t *testing.T) {
	ctx := context.Background()
	w := newAccountWaitWorld(t, true, func(application *v1alpha1.AccessApplication, account *v1alpha1.CloudflareAccount) {
		application.Spec.Zone = "example"
		application.Annotations[accessApplicationRemoteAttemptAnnotation] = "true"
		application.Status.ApplicationID = ""
		application.Status.OwnershipVerified = false
		application.Status.Type = ""
		application.Status.ZoneID = ""
		account.Status.Verified = v1alpha1.CloudflareAccountVerifiedStatus{}
	})
	result, err := w.reconciler.reconcileDelete(ctx, w.application)
	stored := w.assertWaitingForAccount(t, result, err)
	if len(stored.Finalizers) == 0 {
		t.Fatal("deletion released the finalizer while waiting for the CloudflareAccount")
	}

	// A ready account that still does not verify the zone is a real scope
	// failure, not a wait.
	w.setAccountReady(t)
	if _, err := w.reconciler.reconcileDelete(ctx, stored); err == nil {
		t.Fatal("reconcileDelete resolved a deletion scope for a zone the ready CloudflareAccount does not verify")
	}
	stored = w.stored(t)
	if cleanup := meta.FindStatusCondition(stored.Status.Conditions, accessApplicationConditionCleanupBlocked); cleanup == nil || cleanup.Status != metav1.ConditionTrue || cleanup.Reason != "RemoteError" {
		t.Fatalf("CleanupBlocked = %+v, want True/RemoteError for an unverified zone on a ready account", cleanup)
	}
	if calls := w.remote.Calls(); len(calls) != 0 {
		t.Fatalf("Cloudflare calls without a verified zone scope = %v, want none", calls)
	}

	w.setVerifiedZones(t, []v1alpha1.CloudflareVerifiedZone{{ID: "zone", Name: "example"}})
	if _, err := w.reconciler.reconcileDelete(ctx, stored); err != nil {
		t.Fatalf("reconcileDelete after the zone was verified again: %v", err)
	}
	if calls := w.remote.Calls(); len(accessCallsWithPrefix(calls, "List")) == 0 {
		t.Fatalf("calls after recovery = %v, want the remote cleanup listing", calls)
	}
	var gone v1alpha1.AccessApplication
	if err := w.kube.Get(ctx, client.ObjectKeyFromObject(w.application), &gone); !apierrors.IsNotFound(err) {
		t.Fatalf("AccessApplication after recovered cleanup: err=%v finalizers=%v, want it finalized and gone", err, gone.Finalizers)
	}
}

// A repeated, unchanged wait or failure must not rewrite CleanupBlocked with a
// fresh lastTransitionTime: every status write re-enqueues the mapped Gateways.
func TestAccessApplicationAccountWaitKeepsCleanupBlockedTransitionTime(t *testing.T) {
	ctx := context.Background()
	invalid := gatewayapi.AccessApplicationCompilation{
		Accepted: false, Reason: "RefNotPermitted", Message: `CloudflareAccount "account" is not accepted with valid credentials`,
	}
	repeat := func(t *testing.T, w accountWaitWorld, pass func(*v1alpha1.AccessApplication)) {
		t.Helper()
		clock := time.Unix(100, 0).UTC()
		w.reconciler.Now = func() time.Time { return clock }
		pass(w.application)
		first := w.stored(t)
		firstCleanup := meta.FindStatusCondition(first.Status.Conditions, accessApplicationConditionCleanupBlocked)
		if firstCleanup == nil || firstCleanup.Status != metav1.ConditionTrue {
			t.Fatalf("CleanupBlocked after the first pass = %+v, want True", firstCleanup)
		}
		clock = clock.Add(time.Minute)
		pass(first)
		second := w.stored(t)
		secondCleanup := meta.FindStatusCondition(second.Status.Conditions, accessApplicationConditionCleanupBlocked)
		if secondCleanup == nil || !secondCleanup.LastTransitionTime.Equal(&firstCleanup.LastTransitionTime) {
			t.Fatalf("CleanupBlocked after an unchanged second pass = %+v, want lastTransitionTime %s kept", secondCleanup, firstCleanup.LastTransitionTime)
		}
		if second.ResourceVersion != first.ResourceVersion {
			t.Fatalf("resourceVersion %s -> %s, want no status write for an unchanged wait", first.ResourceVersion, second.ResourceVersion)
		}
	}

	t.Run("invalidation waiting for the account", func(t *testing.T) {
		w := newAccountWaitWorld(t, false, nil)
		repeat(t, w, func(application *v1alpha1.AccessApplication) {
			result, err := w.reconciler.reconcileInvalidation(ctx, application, invalid)
			w.assertWaitingForAccount(t, result, err)
		})
	})

	t.Run("invalidation revocation failing after the account recovers", func(t *testing.T) {
		w := newAccountWaitWorld(t, false, nil)
		w.setAccountReady(t)
		w.remote.Fail("Revoke:remote-id", errors.New("cloudflare unavailable"))
		repeat(t, w, func(application *v1alpha1.AccessApplication) {
			if _, err := w.reconciler.reconcileInvalidation(ctx, application, invalid); err == nil {
				t.Fatal("reconcileInvalidation swallowed a Cloudflare revocation failure")
			}
		})
	})

	t.Run("deletion waiting for the account", func(t *testing.T) {
		w := newAccountWaitWorld(t, true, nil)
		repeat(t, w, func(application *v1alpha1.AccessApplication) {
			result, err := w.reconciler.reconcileDelete(ctx, application)
			w.assertWaitingForAccount(t, result, err)
		})
	})
}
