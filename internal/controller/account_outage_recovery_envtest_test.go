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
	"fmt"
	"net/http"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	cloudflaresdk "github.com/cloudflare/cloudflare-go/v7"
	"github.com/go-logr/logr"
	corev1 "k8s.io/api/core/v1"
	discoveryv1 "k8s.io/api/discovery/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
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
	"github.com/isac322/flareway/internal/gatewayapi"
	"github.com/isac322/flareway/internal/xds/translator"
)

type countingErrorSink struct {
	errors atomic.Int32
}

func (s *countingErrorSink) Init(logr.RuntimeInfo)          {}
func (s *countingErrorSink) Enabled(int) bool               { return true }
func (s *countingErrorSink) Info(int, string, ...any)       {}
func (s *countingErrorSink) Error(error, string, ...any)    { s.errors.Add(1) }
func (s *countingErrorSink) WithValues(...any) logr.LogSink { return s }
func (s *countingErrorSink) WithName(string) logr.LogSink   { return s }

// QA-02: Real controller-runtime Manager + envtest watches wake frozen
// AccessApplication and Gateway controllers when CloudflareAccount recovers,
// without error backoff during CredentialsInvalid.
func TestAccountRecoveryWakesFrozenControllersWithoutBackoff(t *testing.T) {
	gwDir := managerGatewayAPIDir()
	if gwDir == "" {
		t.Fatal("gateway-api module directory not found")
	}
	env := &envtest.Environment{
		CRDDirectoryPaths: []string{
			filepath.Join("..", "..", "config", "crd", "bases"),
			filepath.Join(gwDir, "config", "crd", "standard"),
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

	sink := &countingErrorSink{}
	skipNameValidation := true
	mgr, err := ctrl.NewManager(cfg, ctrl.Options{
		Scheme:  scheme,
		Metrics: metricsserver.Options{BindAddress: "0"},
		Logger:  logr.New(sink),
		Controller: ctrlconfig.Controller{
			SkipNameValidation: &skipNameValidation,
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
	acctCF.zones = []flarecloudflare.Zone{{ID: "z1", Name: "example.com", AccountID: acctID, AccountName: "Example"}}
	acctCF.organization = flarecloudflare.Organization{Name: "Example", AuthDomain: "team.cloudflareaccess.com"}
	appCF := newFakeAccessApplicationCloudflare()
	gwAPI := &recordingOutageGatewayAPI{tunnelFreshnessGatewayAPI: &tunnelFreshnessGatewayAPI{accountID: acctID}}
	prober := &atomicGatewayProber{}
	prober.version.Store(1)
	prober.ready.Store(true)
	snapshots := newFakeSnapshotPublisher()
	latch := freshness.NewLatch()
	policy := freshness.DefaultPolicy()

	if err := (&CloudflareAccountReconciler{
		Client: mgr.GetClient(), Scheme: scheme, Cloudflare: acctCF,
	}).SetupWithManager(mgr); err != nil {
		t.Fatal(err)
	}
	if err := (&AccessApplicationReconciler{
		Client: mgr.GetClient(), APIReader: mgr.GetAPIReader(), Scheme: scheme,
		OperatorNamespace:   dataplane.DefaultOperatorNamespace,
		NewCloudflareClient: appCF.Client,
		Freshness:           policy,
		Invalidator:         latch,
	}).SetupWithManager(mgr); err != nil {
		t.Fatal(err)
	}
	if err := (&GatewayReconciler{
		Client: mgr.GetClient(), APIReader: mgr.GetAPIReader(), Scheme: scheme,
		OperatorNamespace: dataplane.DefaultOperatorNamespace,
		Snapshots:         snapshots,
		BuildSnapshot:     translator.Build,
		CloudflareFactory: gatewayCloudflareFactory{api: gwAPI},
		Prober:            prober,
		Freshness:         policy,
		Invalidator:       latch,
	}).SetupWithManager(mgr); err != nil {
		t.Fatal(err)
	}
	tunCF := newFakeTunnelCloudflareFactory()
	if err := (&CloudflareTunnelReconciler{
		Client: mgr.GetClient(), APIReader: mgr.GetAPIReader(), Scheme: scheme,
		NewCloudflareClient: tunCF.Client,
		Freshness:           policy,
		Invalidator:         latch,
	}).SetupWithManager(mgr); err != nil {
		t.Fatal(err)
	}

	mgrCtx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = mgr.Start(mgrCtx) }()
	if !mgr.GetCache().WaitForCacheSync(mgrCtx) {
		t.Fatal("manager cache sync failed")
	}

	// Keep xDS snapshot ACKs & dataplane probe version advancing like a running Envoy pod.
	go func() {
		ticker := time.NewTicker(25 * time.Millisecond)
		defer ticker.Stop()
		for {
			select {
			case <-mgrCtx.Done():
				return
			case <-ticker.C:
				_ = snapshots.ACK("apps/edge")
				var tun v1alpha1.CloudflareTunnel
				if err := direct.Get(mgrCtx, types.NamespacedName{Namespace: "apps", Name: "edge"}, &tun); err == nil && tun.Status.ConfigVersion.Desired > 0 {
					prober.version.Store(tun.Status.ConfigVersion.Desired)
				}
			}
		}
	}()

	// Ensure cluster-uid exists on kube-system (envtest auto-creates kube-system).
	var kubeSys corev1.Namespace
	if err := direct.Get(mgrCtx, types.NamespacedName{Name: "kube-system"}, &kubeSys); err != nil {
		t.Fatalf("get kube-system: %v", err)
	}
	host, sec, p80, epPort, ready := gatewayv1.Hostname("app.example.com"), gatewayv1.SectionName("web"), gatewayv1.PortNumber(80), int32(8080), true
	seed := []client.Object{
		&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: dataplane.DefaultOperatorNamespace}},
		&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "apps", Labels: map[string]string{"kubernetes.io/metadata.name": "apps"}}},
		&corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: "dp-0", Namespace: "apps", Labels: map[string]string{"app.kubernetes.io/name": "flareway-gateway", dataplane.StandardGatewayLabelKey: "edge"}}, Spec: corev1.PodSpec{Containers: []corev1.Container{{Name: "envoy", Image: "envoy:latest"}}}},
		&discoveryv1.EndpointSlice{ObjectMeta: metav1.ObjectMeta{Name: "svc-1", Namespace: "apps", Labels: map[string]string{discoveryv1.LabelServiceName: "svc"}}, AddressType: discoveryv1.AddressTypeIPv4, Ports: []discoveryv1.EndpointPort{{Port: &epPort}}, Endpoints: []discoveryv1.Endpoint{{Addresses: []string{"10.244.0.10"}, Conditions: discoveryv1.EndpointConditions{Ready: &ready}}}},
		&corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: "cf-token", Namespace: "apps"}, Data: map[string][]byte{"token": []byte("tok-1")}},
		&gatewayv1.GatewayClass{ObjectMeta: metav1.ObjectMeta{Name: "flareway"}, Spec: gatewayv1.GatewayClassSpec{ControllerName: gatewayapi.ControllerName}},
		&v1alpha1.CloudflareAccount{
			ObjectMeta: metav1.ObjectMeta{Name: "acct"},
			Spec: v1alpha1.CloudflareAccountSpec{
				AccountID:   acctID,
				Credentials: v1alpha1.CloudflareAccountCredentials{APITokenSecretRef: v1alpha1.NamespacedSecretKeyReference{Name: "cf-token", Namespace: "apps", Key: "token"}},
				Grants: []v1alpha1.CloudflareAccountGrant{{
					NamespaceSelector: metav1.LabelSelector{MatchLabels: map[string]string{"kubernetes.io/metadata.name": "apps"}},
					Hostnames:         []string{"*.example.com"}, Zones: []string{"example.com"},
					Exposures:       []v1alpha1.Exposure{v1alpha1.ExposurePublic},
					PlatformObjects: v1alpha1.GrantPermissionAllowed,
					Backends:        &v1alpha1.CloudflareBackendGrant{Namespaces: v1alpha1.BackendNamespaceSame, Kinds: []v1alpha1.BackendKind{v1alpha1.BackendKindService}},
				}},
			},
		},
		&gatewayv1.Gateway{
			ObjectMeta: metav1.ObjectMeta{Name: "edge", Namespace: "apps"},
			Spec: gatewayv1.GatewaySpec{
				GatewayClassName: "flareway",
				Infrastructure:   &gatewayv1.GatewayInfrastructure{ParametersRef: &gatewayv1.LocalParametersReference{Group: v1alpha1.Group, Kind: "CloudflareTunnel", Name: "edge"}},
				Listeners:        []gatewayv1.Listener{{Name: sec, Hostname: &host, Port: 443, Protocol: gatewayv1.HTTPSProtocolType}},
			},
		},
		&v1alpha1.CloudflareTunnel{
			ObjectMeta: metav1.ObjectMeta{Name: "edge", Namespace: "apps"},
			Spec:       v1alpha1.CloudflareTunnelSpec{AccountRef: corev1.LocalObjectReference{Name: "acct"}, ManagementPolicy: v1alpha1.ManagementPolicyManaged},
		},
		&corev1.Service{ObjectMeta: metav1.ObjectMeta{Name: "svc", Namespace: "apps"}, Spec: corev1.ServiceSpec{Ports: []corev1.ServicePort{{Port: 80}}}},
		&gatewayv1.HTTPRoute{
			ObjectMeta: metav1.ObjectMeta{Name: "route-a", Namespace: "apps"},
			Spec: gatewayv1.HTTPRouteSpec{
				CommonRouteSpec: gatewayv1.CommonRouteSpec{ParentRefs: []gatewayv1.ParentReference{{Name: "edge", SectionName: &sec}}},
				Hostnames:       []gatewayv1.Hostname{host},
				Rules:           []gatewayv1.HTTPRouteRule{{BackendRefs: []gatewayv1.HTTPBackendRef{{BackendRef: gatewayv1.BackendRef{BackendObjectReference: gatewayv1.BackendObjectReference{Name: "svc", Port: &p80}}}}}},
			},
		},
		&v1alpha1.AccessApplication{
			ObjectMeta: metav1.ObjectMeta{Name: "app", Namespace: "apps"},
			Spec: v1alpha1.AccessApplicationSpec{
				AccountRef: corev1.LocalObjectReference{Name: "acct"},
				Type:       v1alpha1.AccessApplicationTypeSelfHosted,
				SelfHosted: &v1alpha1.AccessSelfHostedApplicationSpec{},
				Application: v1alpha1.AccessApplicationSettings{Name: "apps/app", SessionDuration: "24h"},
				Policies:   []v1alpha1.AccessApplicationPolicyReference{{ExternalRef: &v1alpha1.AccessApplicationPolicyExternalReference{PolicyID: "policy-allow"}}},
				TargetRefs: []gatewayv1.LocalPolicyTargetReferenceWithSectionName{{Group: "gateway.networking.k8s.io", Kind: "Gateway", Name: "edge", SectionName: &sec}},
			},
		},
	}
	for _, obj := range seed {
		if err := direct.Create(mgrCtx, obj); err != nil && !apierrors.IsAlreadyExists(err) {
			t.Fatalf("create %T %s: %v", obj, obj.GetName(), err)
		}
	}
	var dpPod corev1.Pod
	if err := direct.Get(mgrCtx, types.NamespacedName{Namespace: "apps", Name: "dp-0"}, &dpPod); err != nil {
		t.Fatal(err)
	}
	dpPod.Status = corev1.PodStatus{Phase: corev1.PodRunning, PodIP: "10.0.0.2"}
	if err := direct.Status().Update(mgrCtx, &dpPod); err != nil {
		t.Fatal(err)
	}

	waitFor := func(desc string, fn func() bool) {
		t.Helper()
		deadline := time.Now().Add(20 * time.Second)
		for time.Now().Before(deadline) {
			if fn() {
				return
			}
			time.Sleep(50 * time.Millisecond)
		}
		var acct v1alpha1.CloudflareAccount
		var app v1alpha1.AccessApplication
		var tun v1alpha1.CloudflareTunnel
		var gw gatewayv1.Gateway
		_ = direct.Get(mgrCtx, types.NamespacedName{Name: "acct"}, &acct)
		_ = direct.Get(mgrCtx, types.NamespacedName{Namespace: "apps", Name: "app"}, &app)
		_ = direct.Get(mgrCtx, types.NamespacedName{Namespace: "apps", Name: "edge"}, &tun)
		_ = direct.Get(mgrCtx, types.NamespacedName{Namespace: "apps", Name: "edge"}, &gw)
		t.Fatalf("timed out waiting for %s\nacct=%+v\ntun=%+v\ngw=%+v\napp=%+v", desc, acct.Status.Conditions, tun.Status.Conditions, gw.Status.Conditions, app.Status.Conditions)
	}

	// Wait until AccessApplication + Gateway converge initially.
	waitFor("initial convergence", func() bool {
		var app v1alpha1.AccessApplication
		if err := direct.Get(mgrCtx, types.NamespacedName{Namespace: "apps", Name: "app"}, &app); err != nil {
			return false
		}
		var tun v1alpha1.CloudflareTunnel
		if err := direct.Get(mgrCtx, types.NamespacedName{Namespace: "apps", Name: "edge"}, &tun); err != nil {
			return false
		}
		return conditionByType(app.Status.Conditions, accessApplicationConditionProgrammed) != nil &&
			conditionByType(app.Status.Conditions, accessApplicationConditionProgrammed).Status == metav1.ConditionTrue &&
			meta.IsStatusConditionTrue(tun.Status.Conditions, v1alpha1.CloudflareTunnelConditionConfigApplied)
	})

	// Induce CredentialsInvalid via Secret mutation so CloudflareAccount watch fires immediately.
	sink.errors.Store(0)
	acctCF.mu.Lock()
	acctCF.verifyErr = &cloudflaresdk.Error{StatusCode: http.StatusUnauthorized}
	acctCF.mu.Unlock()
	var secObj corev1.Secret
	_ = direct.Get(mgrCtx, types.NamespacedName{Namespace: "apps", Name: "cf-token"}, &secObj)
	secObj.Data["token"] = []byte("revoked")
	if err := direct.Update(mgrCtx, &secObj); err != nil {
		t.Fatal(err)
	}

	waitFor("AccessApplication and Gateway LKG freeze", func() bool {
		var app v1alpha1.AccessApplication
		var tun v1alpha1.CloudflareTunnel
		_ = direct.Get(mgrCtx, types.NamespacedName{Namespace: "apps", Name: "app"}, &app)
		_ = direct.Get(mgrCtx, types.NamespacedName{Namespace: "apps", Name: "edge"}, &tun)
		acc := conditionByType(app.Status.Conditions, accessApplicationConditionAccepted)
		cfgC := meta.FindStatusCondition(tun.Status.Conditions, v1alpha1.CloudflareTunnelConditionConfigApplied)
		return acc != nil && acc.Status == metav1.ConditionFalse && acc.Reason == "AccountUnavailable" &&
			cfgC != nil && cfgC.Status == metav1.ConditionFalse && cfgC.Reason == "AccountUnavailable"
	})

	if sink.errors.Load() != 0 {
		t.Fatalf("expected 0 controller error logs during CredentialsInvalid freeze, got %d", sink.errors.Load())
	}
	if !xdsHasForwardForHost(t, snapshots, "apps/edge", "app.example.com") {
		t.Fatal("expected Envoy LKG forwarding preserved while frozen under live manager")
	}

	// Recover credentials -> watch wakes frozen controllers immediately to Programmed=True / ConfigApplied=True.
	cfCallsBeforeRecovery := len(appCF.Calls())
	acctCF.mu.Lock()
	acctCF.verifyErr = nil
	acctCF.mu.Unlock()
	_ = direct.Get(mgrCtx, types.NamespacedName{Namespace: "apps", Name: "cf-token"}, &secObj)
	secObj.Data["token"] = []byte("tok-2")
	if err := direct.Update(mgrCtx, &secObj); err != nil {
		t.Fatal(err)
	}

	waitFor("watch-driven recovery after CredentialsInvalid", func() bool {
		var app v1alpha1.AccessApplication
		var tun v1alpha1.CloudflareTunnel
		_ = direct.Get(mgrCtx, types.NamespacedName{Namespace: "apps", Name: "app"}, &app)
		_ = direct.Get(mgrCtx, types.NamespacedName{Namespace: "apps", Name: "edge"}, &tun)
		prog := conditionByType(app.Status.Conditions, accessApplicationConditionProgrammed)
		return prog != nil && prog.Status == metav1.ConditionTrue &&
			meta.IsStatusConditionTrue(tun.Status.Conditions, v1alpha1.CloudflareTunnelConditionConfigApplied)
	})
	if len(appCF.Calls()) <= cfCallsBeforeRecovery {
		t.Fatal("expected fresh Cloudflare read on AccessApplication recovery after forgetGate")
	}
}

type atomicGatewayProber struct {
	version atomic.Int64
	ready   atomic.Bool
}

func (prober *atomicGatewayProber) ConfigVersion(context.Context, string) (int64, error) {
	return prober.version.Load(), nil
}

func (prober *atomicGatewayProber) Ready(context.Context, string) error {
	if !prober.ready.Load() {
		return fmt.Errorf("not ready")
	}
	return nil
}
