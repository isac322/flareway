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
	"fmt"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-logr/logr"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	"k8s.io/client-go/util/retry"
	"k8s.io/utils/ptr"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	ctrlconfig "sigs.k8s.io/controller-runtime/pkg/config"
	"sigs.k8s.io/controller-runtime/pkg/envtest"
	metricsserver "sigs.k8s.io/controller-runtime/pkg/metrics/server"
	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"

	v1alpha1 "github.com/isac322/flareway/api/v1alpha1"
	flarecloudflare "github.com/isac322/flareway/internal/cloudflare"
	"github.com/isac322/flareway/internal/dataplane"
	"github.com/isac322/flareway/internal/freshness"
)

type transientPolicyCreateWindowAPI struct {
	*dispositionTestCloudflare
	failRemaining  atomic.Int32
	createAttempts atomic.Int32
}

func (a *transientPolicyCreateWindowAPI) CreateAccessPolicy(ctx context.Context, in flarecloudflare.AccessPolicyInput) (flarecloudflare.AccessPolicy, error) {
	a.createAttempts.Add(1)
	if remaining := a.failRemaining.Load(); remaining > 0 && a.failRemaining.Add(-1) >= 0 {
		return flarecloudflare.AccessPolicy{}, errors.New("transient 429 during recovery burst")
	}
	return a.dispositionTestCloudflare.CreateAccessPolicy(ctx, in)
}

func TestAccessControllersEnvtestForgetBackoffAndWatchRecovery(t *testing.T) {
	gatewayAPIDir, err := gatewayAPIModuleDir()
	if err != nil {
		t.Fatalf("resolve gateway-api module dir: %v", err)
	}
	env := &envtest.Environment{
		CRDDirectoryPaths: []string{
			filepath.Join("..", "..", "config", "crd", "bases"),
			filepath.Join(gatewayAPIDir, "config", "crd", "standard"),
		},
		ErrorIfCRDPathMissing: true,
	}
	if dir := managerEnvtestAssets(); dir != "" {
		env.BinaryAssetsDirectory = dir
	}
	cfg, err := env.Start()
	if err != nil {
		t.Fatalf("start envtest: %v", err)
	}
	t.Cleanup(func() { _ = env.Stop() })

	scheme := runtime.NewScheme()
	for _, add := range []func(*runtime.Scheme) error{clientgoscheme.AddToScheme, gatewayv1.Install, v1alpha1.AddToScheme} {
		if err := add(scheme); err != nil {
			t.Fatal(err)
		}
	}

	baseSink := &countingErrorSink{}
	sink := newRecordingErrorSink(baseSink)
	mgr, err := ctrl.NewManager(cfg, ctrl.Options{
		Scheme:  scheme,
		Metrics: metricsserver.Options{BindAddress: "0"},
		Logger:  logr.New(sink),
		Controller: ctrlconfig.Controller{
			SkipNameValidation: ptr.To(true),
		},
	})
	if err != nil {
		t.Fatalf("create manager: %v", err)
	}
	direct, err := client.New(cfg, client.Options{Scheme: scheme})
	if err != nil {
		t.Fatalf("create direct client: %v", err)
	}

	const acctID = "0123456789abcdef0123456789abcdef"
	acctCF := newFakeAccountCloudflareFactory()
	acctCF.zones = []flarecloudflare.Zone{{ID: "zone-a", Name: "a.example.com", AccountID: acctID, AccountName: "Example"}}
	acctCF.organization = flarecloudflare.Organization{Name: "Example", AuthDomain: "team.cloudflareaccess.com"}

	cf := &transientPolicyCreateWindowAPI{dispositionTestCloudflare: newDispositionTestCloudflare()}
	cfFactory := func(string, string) (flarecloudflare.AccessAPI, error) { return cf, nil }
	policy := freshness.DefaultPolicy()
	latch := freshness.NewLatch()

	if err := (&CloudflareAccountReconciler{
		Client: mgr.GetClient(), Scheme: scheme, Cloudflare: acctCF,
	}).SetupWithManager(mgr); err != nil {
		t.Fatal(err)
	}
	for _, setup := range []func(ctrl.Manager) error{
		(&AccessPolicyReconciler{Client: mgr.GetClient(), Scheme: scheme, NewCloudflareClient: cfFactory, Freshness: policy, Invalidator: latch}).SetupWithManager,
		(&AccessGroupReconciler{Client: mgr.GetClient(), APIReader: mgr.GetAPIReader(), Scheme: scheme, NewCloudflareClient: cfFactory, Freshness: policy, Invalidator: latch}).SetupWithManager,
		(&AccessCustomPageReconciler{Client: mgr.GetClient(), Scheme: scheme, NewCloudflareClient: cfFactory, Freshness: policy, Invalidator: latch}).SetupWithManager,
		(&AccessInfrastructureTargetReconciler{Client: mgr.GetClient(), APIReader: mgr.GetAPIReader(), Scheme: scheme, NewCloudflareClient: cfFactory, Freshness: policy, Invalidator: latch}).SetupWithManager,
		(&AccessStandaloneApplicationReconciler{Client: mgr.GetClient(), Scheme: scheme, OperatorNamespace: dataplane.DefaultOperatorNamespace, NewCloudflareClient: cfFactory, Freshness: policy, Invalidator: latch}).SetupWithManager,
		(&DevicePostureIntegrationReconciler{Client: mgr.GetClient(), Scheme: scheme, NewCloudflareClient: cfFactory, Freshness: policy, Invalidator: latch}).SetupWithManager,
		(&DevicePostureRuleReconciler{Client: mgr.GetClient(), Scheme: scheme, NewCloudflareClient: cfFactory, Freshness: policy, Invalidator: latch}).SetupWithManager,
		(&ServiceTokenReconciler{Client: mgr.GetClient(), APIReader: mgr.GetAPIReader(), Scheme: scheme, NewCloudflareClient: cfFactory, Freshness: policy, Invalidator: latch}).SetupWithManager,
		(&IdentityProviderReconciler{Client: mgr.GetClient(), APIReader: mgr.GetAPIReader(), Scheme: scheme, NewCloudflareClient: cfFactory, Freshness: policy, Invalidator: latch}).SetupWithManager,
	} {
		if err := setup(mgr); err != nil {
			t.Fatal(err)
		}
	}

	mgrCtx, cancel := context.WithCancel(context.Background())
	mgrDone := make(chan error, 1)
	go func() {
		mgrDone <- mgr.Start(mgrCtx)
	}()
	t.Cleanup(func() {
		cancel()
		if err := <-mgrDone; err != nil {
			t.Errorf("manager exit: %v", err)
		}
	})

	ctx := context.Background()
	for _, obj := range []client.Object{
		&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "tenant-a", Labels: map[string]string{"tenant": "true"}}},
		&corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: "api-token", Namespace: "tenant-a"}, Data: map[string][]byte{"token": []byte("api-token")}},
		&corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: "integration-secret", Namespace: "tenant-a"}, Data: map[string][]byte{"client-secret": []byte("kolide-secret")}},
	} {
		if err := direct.Create(ctx, obj); err != nil {
			t.Fatal(err)
		}
	}

	makeAccount := func(name string, platformObjects v1alpha1.GrantPermission) *v1alpha1.CloudflareAccount {
		return &v1alpha1.CloudflareAccount{
			ObjectMeta: metav1.ObjectMeta{Name: name},
			Spec: v1alpha1.CloudflareAccountSpec{
				AccountID: acctID,
				Credentials: v1alpha1.CloudflareAccountCredentials{
					APITokenSecretRef: v1alpha1.NamespacedSecretKeyReference{Namespace: "tenant-a", Name: "api-token", Key: "token"},
				},
				Grants: []v1alpha1.CloudflareAccountGrant{{
					NamespaceSelector: metav1.LabelSelector{MatchLabels: map[string]string{"tenant": "true"}},
					Hostnames:         []string{"*"},
					Zones:             []string{"*"},
					Exposures:         []v1alpha1.Exposure{v1alpha1.ExposurePublic, v1alpha1.ExposurePrivate},
					PlatformObjects:   platformObjects,
				}},
			},
		}
	}
	if err := direct.Create(ctx, makeAccount("healthy-account", v1alpha1.GrantPermissionAllowed)); err != nil {
		t.Fatal(err)
	}
	if err := direct.Create(ctx, makeAccount("denied-account", v1alpha1.GrantPermissionDenied)); err != nil {
		t.Fatal(err)
	}
	awaitAccountReady := func(name string) {
		deadline := time.Now().Add(10 * time.Second)
		for time.Now().Before(deadline) {
			var acc v1alpha1.CloudflareAccount
			if err := direct.Get(ctx, types.NamespacedName{Name: name}, &acc); err == nil {
				if meta.IsStatusConditionTrue(acc.Status.Conditions, v1alpha1.CloudflareAccountConditionAccepted) &&
					meta.IsStatusConditionTrue(acc.Status.Conditions, v1alpha1.CloudflareAccountConditionCredentialsValid) {
					return
				}
			}
			time.Sleep(25 * time.Millisecond)
		}
		t.Fatalf("CloudflareAccount %q did not become ready", name)
	}
	awaitAccountReady("healthy-account")
	awaitAccountReady("denied-account")

	// Healthy control converges immediately.
	healthyPolicy := &v1alpha1.AccessPolicy{
		ObjectMeta: metav1.ObjectMeta{Name: "healthy-policy", Namespace: "tenant-a"},
		Spec: v1alpha1.AccessPolicySpec{
			AccountRef: corev1.LocalObjectReference{Name: "healthy-account"},
			Name:       "healthy-policy",
			Decision:   v1alpha1.AccessPolicyDecisionAllow,
			Include:    []v1alpha1.AccessRule{{Everyone: &v1alpha1.AccessEveryoneRule{}}},
		},
	}
	if err := direct.Create(ctx, healthyPolicy); err != nil {
		t.Fatal(err)
	}

	specs := allAccessControllerSpecs()
	deniedObjs := make([]client.Object, 0, len(specs))
	for _, spec := range specs {
		obj := spec.newObject("denied-account", false)
		if err := direct.Create(ctx, obj); err != nil {
			t.Fatalf("create %s: %v", spec.name, err)
		}
		deniedObjs = append(deniedObjs, obj)
	}

	awaitCondition := func(desc string, timeout time.Duration, check func() bool, onTimeout func()) {
		t.Helper()
		deadline := time.Now().Add(timeout)
		for time.Now().Before(deadline) {
			if check() {
				return
			}
			time.Sleep(25 * time.Millisecond)
		}
		if onTimeout != nil {
			onTimeout()
		}
		t.Fatalf("timed out waiting for %s", desc)
	}

	awaitCondition("healthy-policy Ready=True", 10*time.Second, func() bool {
		var cur v1alpha1.AccessPolicy
		if err := direct.Get(ctx, client.ObjectKeyFromObject(healthyPolicy), &cur); err != nil {
			return false
		}
		return meta.IsStatusConditionTrue(cur.Status.Conditions, "Ready")
	}, nil)

	awaitCondition("all 9 denied Access CRs Accepted=False(RefNotPermitted)", 10*time.Second, func() bool {
		for i, spec := range specs {
			cur := spec.newObject("denied-account", false)
			if err := direct.Get(ctx, client.ObjectKeyFromObject(deniedObjs[i]), cur); err != nil {
				return false
			}
			acc := meta.FindStatusCondition(spec.conditions(cur), "Accepted")
			if acc == nil || acc.Status != metav1.ConditionFalse || acc.Reason != "RefNotPermitted" {
				return false
			}
		}
		return true
	}, func() {
		for i, spec := range specs {
			cur := spec.newObject("denied-account", false)
			_ = direct.Get(ctx, client.ObjectKeyFromObject(deniedObjs[i]), cur)
			t.Logf("%s Ready=%v Accepted=%v", spec.name,
				meta.FindStatusCondition(spec.conditions(cur), "Ready"),
				meta.FindStatusCondition(spec.conditions(cur), "Accepted"))
		}
	})

	// Hold RefNotPermitted long enough that error-driven exponential backoff on
	// unfixed controllers accumulates >= 5.12s (10+ failures from 5ms base).
	errorsBeforePhase1Hold := baseSink.errors.Load()
	time.Sleep(7 * time.Second)
	if got := baseSink.errors.Load() - errorsBeforePhase1Hold; got != 0 {
		t.Errorf("controller error logs during RefNotPermitted hold = %d, want 0: %v", got, sink.snapshot())
	}

	// Grant platformObjects: Allowed and verify all 9 Access CRs recover via watches.
	if err := retry.RetryOnConflict(retry.DefaultRetry, func() error {
		var deniedAcc v1alpha1.CloudflareAccount
		if err := direct.Get(ctx, types.NamespacedName{Name: "denied-account"}, &deniedAcc); err != nil {
			return err
		}
		deniedAcc.Spec.Grants[0].PlatformObjects = v1alpha1.GrantPermissionAllowed
		return direct.Update(ctx, &deniedAcc)
	}); err != nil {
		t.Fatal(err)
	}

	awaitCondition("all 9 Access CRs Ready=True within 5s after recovery", 5*time.Second, func() bool {
		for i, spec := range specs {
			cur := spec.newObject("denied-account", false)
			if err := direct.Get(ctx, client.ObjectKeyFromObject(deniedObjs[i]), cur); err != nil {
				return false
			}
			if !meta.IsStatusConditionTrue(spec.conditions(cur), "Ready") {
				return false
			}
		}
		return true
	}, func() {
		for i, spec := range specs {
			cur := spec.newObject("denied-account", false)
			_ = direct.Get(ctx, client.ObjectKeyFromObject(deniedObjs[i]), cur)
			t.Logf("%s Ready=%v Accepted=%v", spec.name,
				meta.FindStatusCondition(spec.conditions(cur), "Ready"),
				meta.FindStatusCondition(spec.conditions(cur), "Accepted"))
		}
	})

	// Let any concurrent watch fan-out settle before sampling the steady-state call count,
	// then verify AccessStandaloneApplication desiredStateChangedPredicate avoids self-reconcile churn.
	prevCalls := cf.remoteCalls.Load()
	settledCalls := false
	for range 40 {
		time.Sleep(50 * time.Millisecond)
		curCalls := cf.remoteCalls.Load()
		if curCalls == prevCalls {
			settledCalls = true
			break
		}
		prevCalls = curCalls
	}
	if !settledCalls {
		t.Fatalf("remote calls failed to settle after recovery: %d", cf.remoteCalls.Load())
	}
	callsBefore := prevCalls
	time.Sleep(400 * time.Millisecond)
	if callsAfter := cf.remoteCalls.Load(); callsAfter != callsBefore {
		t.Fatalf("remote calls continued after convergence without spec change: before=%d after=%d", callsBefore, callsAfter)
	}

	// Phase 2: Prove Queue.Forget(req) prevented backoff accumulation on AccessPolicy
	// without sibling dependency watches waking it mid-fault.
	if err := direct.Create(ctx, makeAccount("denied-account-2", v1alpha1.GrantPermissionDenied)); err != nil {
		t.Fatal(err)
	}
	awaitAccountReady("denied-account-2")
	policy2 := &v1alpha1.AccessPolicy{
		ObjectMeta: metav1.ObjectMeta{Name: "recovery-policy", Namespace: "tenant-a"},
		Spec: v1alpha1.AccessPolicySpec{
			AccountRef:       corev1.LocalObjectReference{Name: "denied-account-2"},
			Name:             "recovery-policy",
			Decision:         v1alpha1.AccessPolicyDecisionAllow,
			Include:          []v1alpha1.AccessRule{{Everyone: &v1alpha1.AccessEveryoneRule{}}},
			ManagementPolicy: v1alpha1.ManagementPolicyManaged,
		},
	}
	if err := direct.Create(ctx, policy2); err != nil {
		t.Fatal(err)
	}
	awaitCondition("recovery-policy Accepted=False(RefNotPermitted)", 10*time.Second, func() bool {
		var cur v1alpha1.AccessPolicy
		if err := direct.Get(ctx, client.ObjectKeyFromObject(policy2), &cur); err != nil {
			return false
		}
		acc := meta.FindStatusCondition(cur.Status.Conditions, "Accepted")
		return acc != nil && acc.Status == metav1.ConditionFalse && acc.Reason == "RefNotPermitted"
	}, nil)

	errorsBeforePhase2Hold := baseSink.errors.Load()
	time.Sleep(7 * time.Second)
	if got := baseSink.errors.Load() - errorsBeforePhase2Hold; got != 0 {
		t.Errorf("controller error logs during Phase 2 RefNotPermitted hold = %d, want 0: %v", got, sink.snapshot())
	}

	// Inject 2 transient failures on CreateAccessPolicy, then grant
	// platformObjects: Allowed. On an unfixed controller, accumulated backoff >= 5.12s
	// misses the 3s recovery window; with Queue.Forget(req), retries start at 5ms.
	cf.failRemaining.Store(2)
	cf.createAttempts.Store(0)
	if err := retry.RetryOnConflict(retry.DefaultRetry, func() error {
		var deniedAcc2 v1alpha1.CloudflareAccount
		if err := direct.Get(ctx, types.NamespacedName{Name: "denied-account-2"}, &deniedAcc2); err != nil {
			return err
		}
		deniedAcc2.Spec.Grants[0].PlatformObjects = v1alpha1.GrantPermissionAllowed
		return direct.Update(ctx, &deniedAcc2)
	}); err != nil {
		t.Fatal(err)
	}
	awaitCondition("recovery-policy Ready=True within 3s after transient recovery failures", 3*time.Second, func() bool {
		var cur v1alpha1.AccessPolicy
		if err := direct.Get(ctx, client.ObjectKeyFromObject(policy2), &cur); err != nil {
			return false
		}
		return meta.IsStatusConditionTrue(cur.Status.Conditions, "Ready")
	}, func() {
		var cur v1alpha1.AccessPolicy
		_ = direct.Get(ctx, client.ObjectKeyFromObject(policy2), &cur)
		t.Logf("recovery-policy Ready=%v createAttempts=%d", meta.FindStatusCondition(cur.Status.Conditions, "Ready"), cf.createAttempts.Load())
	})
	if attempts := cf.createAttempts.Load(); attempts < 2 {
		t.Fatalf("CreateAccessPolicy attempts = %d, want >= 2 (transient failures + prompt retry)", attempts)
	}
}

type recordingErrorSink struct {
	base     *countingErrorSink
	mu       *sync.Mutex
	messages *[]string
}

func newRecordingErrorSink(base *countingErrorSink) *recordingErrorSink {
	return &recordingErrorSink{base: base, mu: &sync.Mutex{}, messages: &[]string{}}
}

func (s *recordingErrorSink) Init(info logr.RuntimeInfo) { s.base.Init(info) }
func (s *recordingErrorSink) Enabled(level int) bool     { return s.base.Enabled(level) }
func (s *recordingErrorSink) Info(level int, msg string, keysAndValues ...any) {
	s.base.Info(level, msg, keysAndValues...)
}
func (s *recordingErrorSink) Error(err error, msg string, keysAndValues ...any) {
	s.base.Error(err, msg, keysAndValues...)
	s.mu.Lock()
	defer s.mu.Unlock()
	*s.messages = append(*s.messages, fmt.Sprintf("msg=%q err=%v kv=%v", msg, err, keysAndValues))
}
func (s *recordingErrorSink) WithValues(...any) logr.LogSink { return s }
func (s *recordingErrorSink) WithName(string) logr.LogSink   { return s }
func (s *recordingErrorSink) snapshot() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), (*s.messages)...)
}
