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
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cloudflare/cloudflare-go/v7/option"
	"github.com/go-logr/logr"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/tools/events"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	fakeclient "sigs.k8s.io/controller-runtime/pkg/client/fake"
	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"

	v1alpha1 "github.com/isac322/flareway/api/v1alpha1"
	"github.com/isac322/flareway/internal/authz"
	flarecloudflare "github.com/isac322/flareway/internal/cloudflare"
	"github.com/isac322/flareway/internal/gatewayapi"
	statusutil "github.com/isac322/flareway/internal/gatewayapi/status"
	"github.com/isac322/flareway/test/cfstub"
)

type diagCountingSecretReaderClient struct {
	client.WithWatch
	secretReads atomic.Int64
	statusCalls atomic.Int64
}

func (c *diagCountingSecretReaderClient) Get(ctx context.Context, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
	if _, isSecret := obj.(*corev1.Secret); isSecret {
		c.secretReads.Add(1)
	}
	return c.WithWatch.Get(ctx, key, obj, opts...)
}

func (c *diagCountingSecretReaderClient) Status() client.SubResourceWriter {
	return &diagCountingStatusWriter{
		SubResourceWriter: c.WithWatch.Status(),
		counter:           &c.statusCalls,
	}
}

type diagCountingStatusWriter struct {
	client.SubResourceWriter
	counter *atomic.Int64
}

func (w *diagCountingStatusWriter) Update(ctx context.Context, obj client.Object, opts ...client.SubResourceUpdateOption) error {
	w.counter.Add(1)
	return w.SubResourceWriter.Update(ctx, obj, opts...)
}

func (w *diagCountingStatusWriter) Patch(ctx context.Context, obj client.Object, patch client.Patch, opts ...client.SubResourcePatchOption) error {
	w.counter.Add(1)
	return w.SubResourceWriter.Patch(ctx, obj, patch, opts...)
}

func TestIssue273AccessPolicyDenialDiagnosticsAndZeroSecretReads(t *testing.T) {
	ctx := context.Background()
	policy := accessPolicyTestObject("denied-policy")
	baseClient, scheme := accessPolicyTestFixture(t, v1alpha1.GrantPermissionDenied, policy)
	counted := &diagCountingSecretReaderClient{WithWatch: baseClient.(client.WithWatch)}

	api := &accessPolicyFakeCloudflare{policies: map[string]flarecloudflare.AccessPolicy{}}
	reconciler := &AccessPolicyReconciler{
		Client: counted, Scheme: scheme,
		NewCloudflareClient: func(string, string) (flarecloudflare.AccessAPI, error) {
			t.Fatal("denied AccessPolicy must not build a Cloudflare client")
			return api, nil
		},
	}

	_, _ = reconciler.Reconcile(ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(policy)})
	if counted.secretReads.Load() != 0 {
		t.Fatalf("secretReads = %d, want 0 when platformObjects is denied", counted.secretReads.Load())
	}

	var stored v1alpha1.AccessPolicy
	if err := counted.Get(ctx, client.ObjectKeyFromObject(policy), &stored); err != nil {
		t.Fatal(err)
	}
	accepted := meta.FindStatusCondition(stored.Status.Conditions, "Accepted")
	ready := meta.FindStatusCondition(stored.Status.Conditions, "Ready")
	if accepted == nil || accepted.Status != metav1.ConditionFalse || accepted.Reason != "RefNotPermitted" {
		t.Fatalf("Accepted = %#v, want False/RefNotPermitted", accepted)
	}
	if ready == nil || ready.Status != metav1.ConditionFalse || ready.Reason != "RefNotPermitted" {
		t.Fatalf("Ready = %#v, want False/RefNotPermitted", ready)
	}
	if strings.HasPrefix(accepted.Message, "RefNotPermitted: ") {
		t.Fatalf("Accepted.Message must not double-prefix reason: %q", accepted.Message)
	}
	for _, want := range []string{"account", "tenant-a", "spec.grants[].platformObjects"} {
		if !strings.Contains(accepted.Message, want) {
			t.Errorf("Accepted.Message %q missing %q", accepted.Message, want)
		}
	}

	// Healthy control: granting platformObjects allows AccessPolicy to become Ready=True.
	allowedPolicy := accessPolicyTestObject("allowed-policy")
	allowedClient, allowedScheme := accessPolicyTestFixture(t, v1alpha1.GrantPermissionAllowed, allowedPolicy)
	allowedAPI := &accessPolicyFakeCloudflare{policies: map[string]flarecloudflare.AccessPolicy{}}
	allowedReconciler := &AccessPolicyReconciler{
		Client: allowedClient, Scheme: allowedScheme,
		NewCloudflareClient: func(string, string) (flarecloudflare.AccessAPI, error) { return allowedAPI, nil },
	}
	if _, err := allowedReconciler.Reconcile(ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(allowedPolicy)}); err != nil {
		t.Fatalf("healthy control reconcile failed: %v", err)
	}
	var allowedStored v1alpha1.AccessPolicy
	if err := allowedClient.Get(ctx, client.ObjectKeyFromObject(allowedPolicy), &allowedStored); err != nil {
		t.Fatal(err)
	}
	if ready := meta.FindStatusCondition(allowedStored.Status.Conditions, "Ready"); ready == nil || ready.Status != metav1.ConditionTrue {
		t.Fatalf("healthy control Ready = %#v, want True", ready)
	}
}

func TestIssue273AccessApplicationCrossNamespacePolicyAndBypassDiagnostics(t *testing.T) {
	ctx := context.Background()
	scheme := runtime.NewScheme()
	if err := clientgoscheme.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	if err := gatewayv1.Install(scheme); err != nil {
		t.Fatal(err)
	}
	if err := v1alpha1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}

	now := time.Unix(100, 0)
	tenantNS := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "tenant-ns", Labels: map[string]string{"ns": "tenant"}}}
	platformNS := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "platform-ns", Labels: map[string]string{"ns": "platform"}}}
	account := &v1alpha1.CloudflareAccount{
		ObjectMeta: metav1.ObjectMeta{Name: "acct"},
		Spec: v1alpha1.CloudflareAccountSpec{
			AccountID: "0123456789abcdef0123456789abcdef",
			Credentials: v1alpha1.CloudflareAccountCredentials{APITokenSecretRef: v1alpha1.NamespacedSecretKeyReference{
				Namespace: "platform-ns", Name: "token", Key: "token",
			}},
			Grants: []v1alpha1.CloudflareAccountGrant{
				{
					NamespaceSelector: metav1.LabelSelector{MatchLabels: map[string]string{"ns": "tenant"}},
					Hostnames:         []string{"app.example.com"},
					Zones:             []string{"example.com"},
					Exposures:         []v1alpha1.Exposure{v1alpha1.ExposurePublic},
					AccessPolicyRefs:  v1alpha1.GrantPermissionDenied,
				},
				{
					NamespaceSelector: metav1.LabelSelector{MatchLabels: map[string]string{"ns": "platform"}},
					Hostnames:         []string{"*"},
					Zones:             []string{"*"},
					Exposures:         []v1alpha1.Exposure{v1alpha1.ExposurePublic},
					PlatformObjects:   v1alpha1.GrantPermissionAllowed,
				},
			},
		},
		Status: v1alpha1.CloudflareAccountStatus{Conditions: []metav1.Condition{
			{Type: v1alpha1.CloudflareAccountConditionAccepted, Status: metav1.ConditionTrue, Reason: "Accepted", LastTransitionTime: metav1.NewTime(now)},
			{Type: v1alpha1.CloudflareAccountConditionCredentialsValid, Status: metav1.ConditionTrue, Reason: "Verified", LastTransitionTime: metav1.NewTime(now)},
		}},
	}
	rejectedPolicy := &v1alpha1.AccessPolicy{
		ObjectMeta: metav1.ObjectMeta{Name: "shared-policy", Namespace: "platform-ns", Generation: 1},
		Spec:       v1alpha1.AccessPolicySpec{AccountRef: corev1.LocalObjectReference{Name: "acct"}, Name: "shared", Decision: v1alpha1.AccessPolicyDecisionAllow},
		Status: v1alpha1.AccessPolicyStatus{
			Conditions: []metav1.Condition{{
				Type: "Accepted", Status: metav1.ConditionFalse, Reason: "RefNotPermitted",
				Message:            "platform object management is not granted in namespace \"platform-ns\" on CloudflareAccount \"acct\" (requires spec.grants[].platformObjects: Allowed)",
				ObservedGeneration: 1, LastTransitionTime: metav1.NewTime(now),
			}},
		},
	}
	bypassPolicy := &v1alpha1.AccessPolicy{
		ObjectMeta: metav1.ObjectMeta{Name: "shared-bypass", Namespace: "platform-ns", Generation: 1},
		Spec:       v1alpha1.AccessPolicySpec{AccountRef: corev1.LocalObjectReference{Name: "acct"}, Name: "bypass", Decision: v1alpha1.AccessPolicyDecisionBypass},
		Status: v1alpha1.AccessPolicyStatus{
			PolicyID: "cf-bypass-id",
		},
	}
	secret := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: "token", Namespace: "platform-ns"}, Data: map[string][]byte{"token": []byte("tok")}}

	hostname := gatewayv1.Hostname("app.example.com")
	gateway := &gatewayv1.Gateway{
		ObjectMeta: metav1.ObjectMeta{Name: "gw", Namespace: "tenant-ns", UID: "gw-uid"},
		Spec:       gatewayv1.GatewaySpec{GatewayClassName: "flareway", Listeners: []gatewayv1.Listener{{Name: "web", Protocol: gatewayv1.HTTPSProtocolType, Port: 443, Hostname: &hostname}}},
	}
	application := &v1alpha1.AccessApplication{
		ObjectMeta: metav1.ObjectMeta{Name: "app", Namespace: "tenant-ns", UID: "app-uid", Generation: 1},
		Spec: v1alpha1.AccessApplicationSpec{
			AccountRef: corev1.LocalObjectReference{Name: "acct"},
			Type:       v1alpha1.AccessApplicationTypeSelfHosted,
			SelfHosted: &v1alpha1.AccessSelfHostedApplicationSpec{},
			Policies: []v1alpha1.AccessApplicationPolicyReference{{
				PolicyRef: &v1alpha1.NamespacedLocalObjectReference{Namespace: "platform-ns", Name: "shared-policy"},
			}},
			Application: v1alpha1.AccessApplicationSettings{
				Name: "app", SessionDuration: "1h",
			},
			ManagementPolicy: v1alpha1.ManagementPolicyManaged,
			DeletionPolicy:   v1alpha1.DeletionPolicyDelete,
		},
	}

	kube := accessApplicationTestClientBuilder(scheme).
		WithStatusSubresource(&v1alpha1.AccessApplication{}).
		WithObjects(tenantNS, platformNS, account, rejectedPolicy, bypassPolicy, secret, gateway, application).
		Build()
	r := &AccessApplicationReconciler{
		Client: kube, APIReader: kube, Scheme: scheme, Now: func() time.Time { return now },
	}

	// 1. Cross-namespace policy denial in resolvePolicies must name account, namespace, and accessPolicyRefs.
	_, err := r.resolvePolicies(ctx, application, account, nil, &remoteReferenceChecks{})
	if err == nil || !strings.Contains(err.Error(), "spec.grants[].accessPolicyRefs") || !strings.Contains(err.Error(), "acct") || !strings.Contains(err.Error(), "tenant-ns") {
		t.Fatalf("resolvePolicies err = %v, want account/namespace/accessPolicyRefs diagnostic", err)
	}

	// 2. Cross-namespace bypass denial in resolveBypassPolicyReference must name account, namespace, and accessPolicyRefs.
	_, err = r.resolveBypassPolicyReference(ctx, application, account, false, nil, v1alpha1.AccessApplicationPolicyReference{
		PolicyRef: &v1alpha1.NamespacedLocalObjectReference{Namespace: "platform-ns", Name: "shared-bypass"},
	})
	if err == nil || !strings.Contains(err.Error(), "spec.grants[].accessPolicyRefs") || !strings.Contains(err.Error(), "acct") || !strings.Contains(err.Error(), "tenant-ns") {
		t.Fatalf("resolveBypassPolicyReference err = %v, want account/namespace/accessPolicyRefs diagnostic", err)
	}

	// 3. When accessPolicyRefs IS allowed, referencing a rejected AccessPolicy (PolicyID=="") must propagate its Accepted=False reason instead of generic "is not accepted".
	account.Spec.Grants[0].AccessPolicyRefs = v1alpha1.GrantPermissionAllowed
	_, err = r.resolvePolicies(ctx, application, account, nil, &remoteReferenceChecks{})
	if err == nil || !strings.Contains(err.Error(), "platformObjects") {
		t.Fatalf("resolvePolicies with rejected policy err = %v, want underlying platformObjects denial reason propagated", err)
	}

	// 4. Bypass PolicyRef on Gateway-targeted AccessApplication with originJWT=Required emits Warning Event while staying Accepted.
	rec := events.NewFakeRecorder(8)
	bypassReady := bypassPolicy.DeepCopy()
	bypassReady.Name = "shared-bypass-ready"
	bypassReady.Status = v1alpha1.AccessPolicyStatus{
		PolicyID:           "pol-bypass-id",
		ObservedGeneration: 1,
		AppliedGeneration:  1,
		AppliedAccountID:   account.Spec.AccountID,
		Conditions:         []metav1.Condition{{Type: accessApplicationConditionAccepted, Status: metav1.ConditionTrue, ObservedGeneration: 1, LastTransitionTime: metav1.NewTime(now)}},
	}
	appBypass := application.DeepCopy()
	appBypass.Spec.TargetRefs = []gatewayv1.LocalPolicyTargetReferenceWithSectionName{{
		Group: gatewayv1.GroupName, Kind: "Gateway", Name: "gw",
	}}
	appBypass.Spec.Policies = []v1alpha1.AccessApplicationPolicyReference{{
		PolicyRef: &v1alpha1.NamespacedLocalObjectReference{Namespace: "platform-ns", Name: "shared-bypass-ready"},
	}}
	kubeBypass := accessApplicationTestClientBuilder(scheme).
		WithStatusSubresource(&v1alpha1.AccessApplication{}).
		WithObjects(tenantNS, platformNS, account, bypassReady, secret, gateway, appBypass).
		Build()
	recBypass := &AccessApplicationReconciler{
		Client: kubeBypass, APIReader: kubeBypass, Scheme: scheme, Recorder: rec, Now: func() time.Time { return now },
	}
	policyIDs, bypassErr := recBypass.resolvePolicies(ctx, appBypass, account, nil, &remoteReferenceChecks{})
	if bypassErr != nil || len(policyIDs) != 1 || policyIDs[0] != "pol-bypass-id" {
		t.Fatalf("resolvePolicies(Bypass) = %v / err=%v, want [pol-bypass-id] with nil err", policyIDs, bypassErr)
	}
	evts := drainFakeEvents(rec)
	if len(evts) == 0 || !strings.Contains(evts[0], "BypassPolicyWithOriginJWTRequired") {
		t.Fatalf("expected BypassPolicyWithOriginJWTRequired warning event, got %#v", evts)
	}
}

func TestIssue273AccessApplicationReadyConditionAndAncestors(t *testing.T) {
	ctx := context.Background()
	scheme := runtime.NewScheme()
	if err := clientgoscheme.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	if err := gatewayv1.Install(scheme); err != nil {
		t.Fatal(err)
	}
	if err := v1alpha1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}

	now := time.Unix(200, 0)
	application := &v1alpha1.AccessApplication{
		ObjectMeta: metav1.ObjectMeta{
			Name: "app", Namespace: "tenant-ns", UID: "app-uid", Generation: 1,
			Finalizers:        []string{v1alpha1.AccessApplicationFinalizer},
			DeletionTimestamp: &metav1.Time{Time: now},
		},
		Spec: v1alpha1.AccessApplicationSpec{
			AccountRef:  corev1.LocalObjectReference{Name: "acct"},
			Type:        v1alpha1.AccessApplicationTypeSelfHosted,
			SelfHosted:  &v1alpha1.AccessSelfHostedApplicationSpec{},
			Application: v1alpha1.AccessApplicationSettings{Name: "app", SessionDuration: "1h"},
		},
		Status: v1alpha1.AccessApplicationStatus{
			ObservedGeneration: 1,
			Conditions: []metav1.Condition{
				{Type: "Accepted", Status: metav1.ConditionTrue, Reason: "Accepted", ObservedGeneration: 1, LastTransitionTime: metav1.NewTime(now)},
				{Type: "Programmed", Status: metav1.ConditionTrue, Reason: "Programmed", ObservedGeneration: 1, LastTransitionTime: metav1.NewTime(now)},
				{Type: "Ready", Status: metav1.ConditionTrue, Reason: "Ready", ObservedGeneration: 1, LastTransitionTime: metav1.NewTime(now)},
			},
		},
	}

	kube := accessApplicationTestClientBuilder(scheme).
		WithStatusSubresource(&v1alpha1.AccessApplication{}).
		WithObjects(application).
		Build()
	r := &AccessApplicationReconciler{
		Client: kube, APIReader: kube, Scheme: scheme, Now: func() time.Time { return now.Add(time.Minute) },
	}

	// Converged desiredStatus must set Ready=True while keeping Ancestors strictly at 3 GEP-713 conditions.
	realApp := application.DeepCopy()
	realApp.DeletionTimestamp = nil
	convergedStatus := r.desiredStatus(realApp, gatewayapi.AccessApplicationCompilation{
		Accepted: true,
		Ancestors: []gatewayapi.AccessAncestor{{
			Group: string(gatewayv1.GroupName), Kind: "Gateway", Namespace: "tenant-ns", Name: "gw",
		}},
	}, "cf-app-id", nil, true)
	if ready := meta.FindStatusCondition(convergedStatus.Conditions, "Ready"); ready == nil || ready.Status != metav1.ConditionTrue || ready.Reason != "Ready" {
		t.Fatalf("converged desiredStatus Ready = %#v, want True/Ready", ready)
	}
	if len(convergedStatus.Ancestors) != 1 || len(convergedStatus.Ancestors[0].Conditions) != 3 {
		t.Fatalf("Ancestors = %#v, want 1 ancestor with 3 GEP-713 conditions", convergedStatus.Ancestors)
	}
	for _, cond := range convergedStatus.Ancestors[0].Conditions {
		if cond.Type == "Ready" || cond.Type == "CleanupBlocked" {
			t.Fatalf("unexpected non-GEP-713 condition %q in Ancestors", cond.Type)
		}
	}

	realStatus := r.desiredStatus(realApp, rejectedCompilation("RefNotPermitted", "denied"), "", nil, false)
	if ready := meta.FindStatusCondition(realStatus.Conditions, "Ready"); ready == nil || ready.Status != metav1.ConditionFalse || ready.Reason != "RefNotPermitted" {
		t.Fatalf("rejected desiredStatus Ready = %#v, want False/RefNotPermitted", ready)
	}

	// Deleting a previously Ready=True application must immediately demote Ready=False (never leave stale Ready=True).
	if _, err := r.reconcileDelete(ctx, application); err != nil {
		t.Fatalf("reconcileDelete: %v", err)
	}
	var deletedApp v1alpha1.AccessApplication
	if err := kube.Get(ctx, client.ObjectKeyFromObject(application), &deletedApp); err != nil {
		t.Fatal(err)
	}
	readyAfterDelete := meta.FindStatusCondition(deletedApp.Status.Conditions, "Ready")
	if readyAfterDelete == nil || readyAfterDelete.Status != metav1.ConditionFalse {
		t.Fatalf("Ready after reconcileDelete = %#v, want False (no stale Ready=True)", readyAfterDelete)
	}
}

func TestIssue273CloudflareAccountReadyAndMalformedGrantIsolation(t *testing.T) {
	ctx := context.Background()
	scheme := runtime.NewScheme()
	if err := corev1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	if err := v1alpha1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}

	const accountID = "0123456789abcdef0123456789abcdef"
	secret := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Name: "token-secret", Namespace: "default"},
		Data:       map[string][]byte{"token": []byte("secret-value")},
	}
	goodNS := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "good-ns", Labels: map[string]string{"tenant": "good"}}}
	account := &v1alpha1.CloudflareAccount{
		ObjectMeta: metav1.ObjectMeta{Name: "acct", Generation: 1},
		Spec: v1alpha1.CloudflareAccountSpec{
			AccountID: accountID,
			Credentials: v1alpha1.CloudflareAccountCredentials{APITokenSecretRef: v1alpha1.NamespacedSecretKeyReference{
				Name: "token-secret", Namespace: "default", Key: "token",
			}},
			Grants: []v1alpha1.CloudflareAccountGrant{
				{
					NamespaceSelector: metav1.LabelSelector{MatchLabels: map[string]string{"tenant": "good"}},
					Hostnames:         []string{"good.example.com"},
					Zones:             []string{"example.com"},
					Exposures:         []v1alpha1.Exposure{v1alpha1.ExposurePublic},
					PlatformObjects:   v1alpha1.GrantPermissionAllowed,
				},
				{
					NamespaceSelector: metav1.LabelSelector{
						MatchExpressions: []metav1.LabelSelectorRequirement{{
							Key:      "tenant",
							Operator: metav1.LabelSelectorOperator("InvalidOp"),
							Values:   []string{"bad"},
						}},
					},
					Hostnames: []string{"bad.example.com"},
					Zones:     []string{"example.com"},
					Exposures: []v1alpha1.Exposure{v1alpha1.ExposurePublic},
				},
			},
		},
	}

	kube := fakeclient.NewClientBuilder().WithScheme(scheme).WithStatusSubresource(account).WithObjects(secret, goodNS, account).Build()
	server := cfstub.New(t)
	server.State.SetAccountTokenVerification(accountID, cfstub.TokenVerification{Status: "active", ID: "tok-id"})
	server.State.SetOrganization(accountID, cfstub.Organization{AuthDomain: "team.cloudflareaccess.com", Name: "Team"})
	factory := flarecloudflare.NewFactory(logr.Discard(), flarecloudflare.WithBaseURL(server.URL), flarecloudflare.WithRequestOptions(option.WithMaxRetries(0)))

	reconciler := &CloudflareAccountReconciler{Client: kube, Cloudflare: factory, Now: func() time.Time { return time.Unix(300, 0) }}
	if _, err := reconciler.Reconcile(ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(account)}); err != nil {
		t.Fatalf("reconcile with malformed grant[1]: %v", err)
	}

	var stored v1alpha1.CloudflareAccount
	if err := kube.Get(ctx, client.ObjectKeyFromObject(account), &stored); err != nil {
		t.Fatal(err)
	}

	// Accepted and CredentialsValid MUST stay True so healthy grant[0] tenants do not suffer AccountUnavailable outages.
	accepted := meta.FindStatusCondition(stored.Status.Conditions, "Accepted")
	creds := meta.FindStatusCondition(stored.Status.Conditions, "CredentialsValid")
	if accepted == nil || accepted.Status != metav1.ConditionTrue || creds == nil || creds.Status != metav1.ConditionTrue {
		t.Fatalf("Accepted=%#v CredentialsValid=%#v, want both True to prevent healthy-tenant outage", accepted, creds)
	}
	if !cloudflareAccountReady(&stored) {
		t.Fatal("cloudflareAccountReady must remain true when credentials are valid despite malformed grant[1]")
	}
	if !authz.Evaluate(&stored, goodNS, authz.Request{Hostname: "good.example.com", Zone: "example.com", Exposure: v1alpha1.ExposurePublic, PlatformObject: true}).Allowed {
		t.Fatal("healthy grant[0] must remain allowed")
	}

	grantsValid := meta.FindStatusCondition(stored.Status.Conditions, "GrantsValid")
	ready := meta.FindStatusCondition(stored.Status.Conditions, "Ready")
	if grantsValid == nil || grantsValid.Status != metav1.ConditionFalse || grantsValid.Reason != "InvalidGrants" {
		t.Fatalf("GrantsValid = %#v, want False/InvalidGrants", grantsValid)
	}
	if ready == nil || ready.Status != metav1.ConditionFalse || ready.Reason != "InvalidGrants" {
		t.Fatalf("Ready = %#v, want False/InvalidGrants", ready)
	}
	if !strings.Contains(grantsValid.Message, "spec.grants[1]") {
		t.Errorf("GrantsValid.Message %q should identify spec.grants[1]", grantsValid.Message)
	}

	// Fix grant[1] -> both GrantsValid and Ready become True.
	stored.Spec.Grants[1].NamespaceSelector = metav1.LabelSelector{MatchLabels: map[string]string{"tenant": "bad"}}
	if err := kube.Update(ctx, &stored); err != nil {
		t.Fatal(err)
	}
	if _, err := reconciler.Reconcile(ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(account)}); err != nil {
		t.Fatalf("reconcile after fixing grant[1]: %v", err)
	}
	if err := kube.Get(ctx, client.ObjectKeyFromObject(account), &stored); err != nil {
		t.Fatal(err)
	}
	if ready := meta.FindStatusCondition(stored.Status.Conditions, "Ready"); ready == nil || ready.Status != metav1.ConditionTrue {
		t.Fatalf("Ready after fix = %#v, want True", ready)
	}
	if grantsValid := meta.FindStatusCondition(stored.Status.Conditions, "GrantsValid"); grantsValid == nil || grantsValid.Status != metav1.ConditionTrue {
		t.Fatalf("GrantsValid after fix = %#v, want True", grantsValid)
	}
}

func TestIssue273TunnelReadyPropagatesAcceptedFalse(t *testing.T) {
	now := metav1.NewTime(time.Unix(400, 0))
	tunnel := &v1alpha1.CloudflareTunnel{ObjectMeta: metav1.ObjectMeta{Name: "tun", Namespace: "tenant-a", Generation: 1}}
	merged := []metav1.Condition{
		{Type: v1alpha1.CloudflareTunnelConditionAccepted, Status: metav1.ConditionFalse, Reason: "RefNotPermitted", Message: "platform object management is not granted for namespace \"tenant-a\" on CloudflareAccount \"acct\" (requires spec.grants[].platformObjects: Allowed)", ObservedGeneration: 1},
		{Type: v1alpha1.CloudflareTunnelConditionTunnelReady, Status: metav1.ConditionFalse, Reason: "Pending", Message: "denied", ObservedGeneration: 1},
		{Type: v1alpha1.CloudflareTunnelConditionDNSReady, Status: metav1.ConditionFalse, Reason: "Pending", Message: "denied", ObservedGeneration: 1},
	}

	ready, derived := deriveTunnelReadyCondition(tunnel, merged, nil, true, now)
	if !derived || ready.Status != metav1.ConditionFalse || ready.Reason != "RefNotPermitted" || !strings.Contains(ready.Message, "spec.grants[].platformObjects") {
		t.Fatalf("deriveTunnelReadyCondition(inputAuthored=true) = %#v, derived=%t; want False/RefNotPermitted with enriched message", ready, derived)
	}

	// Clamp case: live had stale Ready=True while merged has Accepted=False/RefNotPermitted.
	tunnel.Status.Conditions = []metav1.Condition{{Type: v1alpha1.CloudflareTunnelConditionReady, Status: metav1.ConditionTrue, Reason: "Ready", ObservedGeneration: 1}}
	clamped, derived := deriveTunnelReadyCondition(tunnel, merged, nil, false, now)
	if !derived || clamped.Status != metav1.ConditionFalse || clamped.Reason != "RefNotPermitted" {
		t.Fatalf("deriveTunnelReadyCondition(clamp) = %#v, derived=%t; want False/RefNotPermitted", clamped, derived)
	}
}

func TestIssue273DeviceProfileEligibleWriterAndSteadyStateZeroChurn(t *testing.T) {
	ctx := context.Background()
	scheme := runtime.NewScheme()
	if err := corev1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	if err := v1alpha1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}

	now := time.Unix(500, 0)
	ns := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "tenant-a", Labels: map[string]string{"tenant": "a"}}}
	account := &v1alpha1.CloudflareAccount{
		ObjectMeta: metav1.ObjectMeta{Name: "acct", Generation: 1},
		Spec: v1alpha1.CloudflareAccountSpec{
			AccountID: "0123456789abcdef0123456789abcdef",
			Credentials: v1alpha1.CloudflareAccountCredentials{APITokenSecretRef: v1alpha1.NamespacedSecretKeyReference{
				Name: "tok", Namespace: "tenant-a", Key: "token",
			}},
			Grants: []v1alpha1.CloudflareAccountGrant{{
				NamespaceSelector: metav1.LabelSelector{MatchLabels: map[string]string{"tenant": "a"}},
				Hostnames:         []string{"*"},
				Zones:             []string{"*"},
				Exposures:         []v1alpha1.Exposure{v1alpha1.ExposurePrivate},
				PlatformObjects:   v1alpha1.GrantPermissionAllowed,
			}},
		},
		Status: v1alpha1.CloudflareAccountStatus{
			Conditions: []metav1.Condition{
				{Type: v1alpha1.CloudflareAccountConditionAccepted, Status: metav1.ConditionTrue, Reason: "Accepted", LastTransitionTime: metav1.NewTime(now)},
				{Type: v1alpha1.CloudflareAccountConditionCredentialsValid, Status: metav1.ConditionTrue, Reason: "Verified", LastTransitionTime: metav1.NewTime(now)},
			},
		},
	}
	// Simulate an older denial message produced by authz.Evaluate when PlatformObject was denied.
	deniedGrant := account.DeepCopy()
	deniedGrant.Spec.Grants[0].PlatformObjects = v1alpha1.GrantPermissionDenied
	denial := authz.Evaluate(deniedGrant, ns, authz.Request{PlatformObject: true})

	peerProfile := &v1alpha1.DeviceProfile{
		ObjectMeta: metav1.ObjectMeta{Name: "peer", Namespace: "tenant-a", Generation: 1},
		Spec: v1alpha1.DeviceProfileSpec{
			ManagementPolicy: v1alpha1.ManagementPolicyManaged,
		},
		Status: v1alpha1.DeviceProfileStatus{
			Conditions: []metav1.Condition{{
				Type:               v1alpha1.DeviceProfileConditionAccepted,
				Status:             metav1.ConditionFalse,
				Reason:             authz.ReasonRefNotPermitted,
				Message:            denial.Message,
				ObservedGeneration: 1,
				LastTransitionTime: metav1.NewTime(now),
			}},
		},
	}

	secret := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: "tok", Namespace: "tenant-a"}, Data: map[string][]byte{"token": []byte("tok")}}
	baseClient := fakeclient.NewClientBuilder().WithScheme(scheme).
		WithStatusSubresource(account).
		WithObjects(ns, secret, account, peerProfile).
		Build()
	counted := &diagCountingSecretReaderClient{WithWatch: baseClient}

	dpReconciler := &DeviceProfileReconciler{Client: counted, Scheme: scheme}
	eligible, err := dpReconciler.eligibleManagedWriter(ctx, peerProfile, account)
	if err != nil {
		t.Fatalf("eligibleManagedWriter: %v", err)
	}
	if !eligible {
		t.Fatalf("eligibleManagedWriter = false for account grant denial %q, want true", denial.Message)
	}

	// Steady-state zero-churn check for CloudflareAccountReconciler.
	server := cfstub.New(t)
	server.State.SetAccountTokenVerification("0123456789abcdef0123456789abcdef", cfstub.TokenVerification{Status: "active", ID: "tok-id"})
	server.State.SetOrganization("0123456789abcdef0123456789abcdef", cfstub.Organization{AuthDomain: "team.cloudflareaccess.com", Name: "Team"})
	factory := flarecloudflare.NewFactory(logr.Discard(), flarecloudflare.WithBaseURL(server.URL), flarecloudflare.WithRequestOptions(option.WithMaxRetries(0)))

	clock := now
	accReconciler := &CloudflareAccountReconciler{Client: counted, Cloudflare: factory, Now: func() time.Time { return clock }}
	if _, err := accReconciler.Reconcile(ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(account)}); err != nil {
		t.Fatalf("first account reconcile: %v", err)
	}
	writesAfterFirst := counted.statusCalls.Load()
	if writesAfterFirst == 0 {
		t.Fatal("expected initial reconcile to write account status")
	}
	clock = clock.Add(10 * time.Minute)
	if _, err := accReconciler.Reconcile(ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(account)}); err != nil {
		t.Fatalf("second account reconcile: %v", err)
	}
	if counted.statusCalls.Load() != writesAfterFirst {
		t.Fatalf("steady-state account reconcile wrote status (%d -> %d), want 0 extra writes", writesAfterFirst, counted.statusCalls.Load())
	}
}

func TestIssue273ValidateAccountGrantSelectorsBoundsLargeInvalidLists(t *testing.T) {
	grants := make([]v1alpha1.CloudflareAccountGrant, 25)
	for i := range grants {
		grants[i] = v1alpha1.CloudflareAccountGrant{
			NamespaceSelector: metav1.LabelSelector{
				MatchExpressions: []metav1.LabelSelectorRequirement{{
					Key:      "tenant",
					Operator: metav1.LabelSelectorOperator("BogusOp"),
					Values:   []string{"x"},
				}},
			},
		}
	}

	msg := validateAccountGrantSelectors(grants)
	if len(msg) == 0 || len(msg) > statusutil.MaxConditionMessageLength {
		t.Fatalf("diagnostic length = %d, want in (0, %d]", len(msg), statusutil.MaxConditionMessageLength)
	}
	if !strings.Contains(msg, "spec.grants[0].namespaceSelector") {
		t.Fatalf("diagnostic %q missing first invalid grant", msg)
	}
	if strings.Contains(msg, "spec.grants[10].namespaceSelector") {
		t.Fatalf("diagnostic %q should summarize grants past cap instead of concatenating unbounded list", msg)
	}
	if !strings.Contains(msg, "(+15 more invalid grant selectors)") {
		t.Fatalf("diagnostic %q missing omitted selector summary", msg)
	}
}
