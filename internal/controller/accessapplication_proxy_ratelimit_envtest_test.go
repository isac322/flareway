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
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-logr/logr"
	"golang.org/x/time/rate"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"

	v1alpha1 "github.com/isac322/flareway/api/v1alpha1"
	flarecloudflare "github.com/isac322/flareway/internal/cloudflare"
	"github.com/isac322/flareway/internal/gatewayapi"
	"github.com/isac322/flareway/test/cfstub"
)

func newProxyRateLimitEnvtestHarness(t *testing.T) (client.WithWatch, *runtime.Scheme, string) {
	t.Helper()
	cfg, err := sharedNoMgrPool.config()
	if err != nil {
		t.Fatalf("start shared envtest: %v", err)
	}
	scheme := runtime.NewScheme()
	for _, add := range []func(*runtime.Scheme) error{clientgoscheme.AddToScheme, gatewayv1.Install, v1alpha1.AddToScheme} {
		if err := add(scheme); err != nil {
			t.Fatal(err)
		}
	}
	direct, err := client.NewWithWatch(cfg, client.Options{Scheme: scheme})
	if err != nil {
		t.Fatalf("create direct envtest client: %v", err)
	}
	ns := fmt.Sprintf("proxy-rl-%d", time.Now().UnixNano())
	ctx := context.Background()
	if err := direct.Create(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: ns}}); err != nil {
		t.Fatalf("create test namespace: %v", err)
	}
	t.Cleanup(func() {
		_ = direct.Delete(context.Background(), &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: ns}})
	})
	for _, sysNS := range []string{"kube-system", accessApplicationAUDNamespace} {
		if err := direct.Create(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: sysNS}}); err != nil && !apierrors.IsAlreadyExists(err) {
			t.Fatalf("ensure namespace %s: %v", sysNS, err)
		}
	}
	return direct, scheme, ns
}

func envtestHandoffIndexedClient(direct client.WithWatch) client.WithWatch {
	indexFn := accessHandoffOwnerIndexKeys(accessApplicationAUDNamespace)
	return interceptor.NewClient(direct, interceptor.Funcs{
		List: func(ctx context.Context, c client.WithWatch, list client.ObjectList, opts ...client.ListOption) error {
			var lo client.ListOptions
			for _, o := range opts {
				o.ApplyToList(&lo)
			}
			if lo.FieldSelector != nil {
				if ownerVal, ok := lo.FieldSelector.RequiresExactMatch(accessApplicationHandoffOwnerIndex); ok {
					var all corev1.SecretList
					if err := c.List(ctx, &all, client.InNamespace(accessApplicationAUDNamespace)); err != nil {
						return err
					}
					dst, _ := list.(*corev1.SecretList)
					dst.ListMeta = all.ListMeta
					dst.Items = nil
					for _, item := range all.Items {
						if slices.Contains(indexFn(&item), ownerVal) {
							dst.Items = append(dst.Items, item)
						}
					}
					return nil
				}
			}
			return c.List(ctx, list, opts...)
		},
	})
}

func envtestProxyEndpointSpec(accountName, gatewayName, policyID string) v1alpha1.AccessApplicationSpec {
	return v1alpha1.AccessApplicationSpec{
		AccountRef:       corev1.LocalObjectReference{Name: accountName},
		Type:             v1alpha1.AccessApplicationTypeProxyEndpoint,
		ProxyEndpoint:    &v1alpha1.AccessProxyEndpointApplicationSpec{},
		ManagementPolicy: v1alpha1.ManagementPolicyManaged,
		Policies: []v1alpha1.AccessApplicationPolicyReference{{
			ExternalRef: &v1alpha1.AccessApplicationPolicyExternalReference{PolicyID: policyID},
		}},
		TargetRefs: []gatewayv1.LocalPolicyTargetReferenceWithSectionName{{
			Group: gatewayv1.GroupName,
			Kind:  "Gateway",
			Name:  gatewayv1.ObjectName(gatewayName),
		}},
	}
}

func TestProxyEndpointRateLimitRollbackIgnoresStaleCache(t *testing.T) {
	ctx := context.Background()
	direct, scheme, ns := newProxyRateLimitEnvtestHarness(t)

	for _, tc := range []struct {
		name  string
		pathC bool
	}{
		{name: "path A delete ignores stale NotFound Get", pathC: false},
		{name: "path C patch ignores stale pre-intent Get", pathC: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			app := &v1alpha1.AccessApplication{
				ObjectMeta: metav1.ObjectMeta{Name: fmt.Sprintf("app-%t", tc.pathC), Namespace: ns},
				Spec:       envtestProxyEndpointSpec("acct", "gw", "policy-1"),
			}
			if err := direct.Create(ctx, app); err != nil {
				t.Fatal(err)
			}
			input := flarecloudflare.AccessApplicationInput{
				Type:   flarecloudflare.AccessApplicationTypeProxyEndpoint,
				Name:   "proxy-endpoint",
				Domain: "proxy.example.test",
			}
			baseReconciler := &AccessApplicationReconciler{Client: direct, Scheme: scheme, OperatorNamespace: accessApplicationAUDNamespace}
			var beforeSecret corev1.Secret
			if tc.pathC {
				app.Status.ApplicationID = lostProxyEndpointID
				if err := baseReconciler.persistProxyEndpointCheckpoint(ctx, app, proxyEndpointCheckpointFromInput(lostProxyEndpointID, testProxyAccountID, flarecloudflare.AccessScope{}, input)); err != nil {
					t.Fatal(err)
				}
				if err := direct.Get(ctx, types.NamespacedName{Namespace: ns, Name: proxyEndpointCheckpointName(app.UID)}, &beforeSecret); err != nil {
					t.Fatal(err)
				}
			}

			var serveStaleAfterIntent atomic.Bool
			staleClient := interceptor.NewClient(direct, interceptor.Funcs{
				Get: func(ctx context.Context, c client.WithWatch, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
					if serveStaleAfterIntent.Load() && key.Namespace == ns && key.Name == proxyEndpointCheckpointName(app.UID) {
						if !tc.pathC {
							return apierrors.NewNotFound(corev1.Resource("secrets"), key.Name)
						}
						if s, ok := obj.(*corev1.Secret); ok {
							*s = *beforeSecret.DeepCopy()
							return nil
						}
					}
					return c.Get(ctx, key, obj, opts...)
				},
			})
			reconciler := &AccessApplicationReconciler{Client: staleClient, Scheme: scheme, OperatorNamespace: accessApplicationAUDNamespace}
			remote := &rateLimitProxyRemote{
				zonedAccessCloudflare: newZonedAccessCloudflare(),
				onCreate: func(_ context.Context, _ flarecloudflare.AccessScope, _ flarecloudflare.AccessApplicationInput) (flarecloudflare.AccessApplicationCreateResult, error, bool) {
					serveStaleAfterIntent.Store(true)
					return flarecloudflare.AccessApplicationCreateResult{}, fmt.Errorf("%w: saturated", flarecloudflare.ErrRateLimitWait), true
				},
			}

			_, err := reconciler.reconcileRemoteApplication(ctx, remote, testProxyAccountID, flarecloudflare.AccessScope{}, app, input, "unused")
			if !errors.Is(err, flarecloudflare.ErrRateLimitWait) {
				t.Fatalf("err = %v, want ErrRateLimitWait", err)
			}

			var live corev1.Secret
			getErr := direct.Get(ctx, types.NamespacedName{Namespace: ns, Name: proxyEndpointCheckpointName(app.UID)}, &live)
			if !tc.pathC {
				if !apierrors.IsNotFound(getErr) {
					t.Fatalf("live checkpoint Secret after stale-cache Path A rollback = %v, want NotFound", getErr)
				}
			} else {
				if getErr != nil {
					t.Fatalf("get live Secret: %v", getErr)
				}
				for k, want := range beforeSecret.Data {
					if !bytes.Equal(live.Data[k], want) {
						t.Fatalf("live Secret.Data[%q] != beforeSecret.Data[%q]", k, k)
					}
				}
			}
		})
	}
}

func TestProxyEndpointRateLimitRollbackOptimisticLockAndPreconditions(t *testing.T) {
	ctx := context.Background()
	direct, scheme, ns := newProxyRateLimitEnvtestHarness(t)

	for _, tc := range []struct {
		name  string
		pathC bool
	}{
		{name: "path A delete preconditions reject concurrent Secret edit", pathC: false},
		{name: "path C optimistic lock patch rejects concurrent Secret edit", pathC: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			app := &v1alpha1.AccessApplication{
				ObjectMeta: metav1.ObjectMeta{Name: fmt.Sprintf("lock-%t", tc.pathC), Namespace: ns},
				Spec:       envtestProxyEndpointSpec("acct", "gw", "policy-1"),
			}
			if err := direct.Create(ctx, app); err != nil {
				t.Fatal(err)
			}
			input := flarecloudflare.AccessApplicationInput{
				Type:   flarecloudflare.AccessApplicationTypeProxyEndpoint,
				Name:   "proxy-endpoint",
				Domain: "proxy.example.test",
			}
			reconciler := &AccessApplicationReconciler{Client: direct, Scheme: scheme, OperatorNamespace: accessApplicationAUDNamespace}
			if tc.pathC {
				app.Status.ApplicationID = lostProxyEndpointID
				if err := reconciler.persistProxyEndpointCheckpoint(ctx, app, proxyEndpointCheckpointFromInput(lostProxyEndpointID, testProxyAccountID, flarecloudflare.AccessScope{}, input)); err != nil {
					t.Fatal(err)
				}
			}

			var concurrentRV string
			remote := &rateLimitProxyRemote{
				zonedAccessCloudflare: newZonedAccessCloudflare(),
				onCreate: func(ctx context.Context, _ flarecloudflare.AccessScope, _ flarecloudflare.AccessApplicationInput) (flarecloudflare.AccessApplicationCreateResult, error, bool) {
					var cur corev1.Secret
					if err := direct.Get(ctx, types.NamespacedName{Namespace: ns, Name: proxyEndpointCheckpointName(app.UID)}, &cur); err != nil {
						t.Fatalf("get Secret during create: %v", err)
					}
					cur.Data["concurrent"] = []byte("winner")
					if err := direct.Update(ctx, &cur); err != nil {
						t.Fatalf("concurrent update: %v", err)
					}
					concurrentRV = cur.ResourceVersion
					return flarecloudflare.AccessApplicationCreateResult{}, fmt.Errorf("%w: saturated", flarecloudflare.ErrRateLimitWait), true
				},
			}

			_, err := reconciler.reconcileRemoteApplication(ctx, remote, testProxyAccountID, flarecloudflare.AccessScope{}, app, input, "unused")
			if !errors.Is(err, flarecloudflare.ErrRateLimitWait) || !apierrors.IsConflict(err) {
				t.Fatalf("err = %v, want joined ErrRateLimitWait and Conflict", err)
			}
			var after corev1.Secret
			if err := direct.Get(ctx, types.NamespacedName{Namespace: ns, Name: proxyEndpointCheckpointName(app.UID)}, &after); err != nil {
				t.Fatalf("concurrent Secret should not be deleted or overwritten: %v", err)
			}
			if after.ResourceVersion != concurrentRV || string(after.Data["concurrent"]) != "winner" {
				t.Fatalf("concurrent Secret mutated: rv=%s want=%s data=%#v", after.ResourceVersion, concurrentRV, after.Data)
			}
		})
	}
}

func TestProxyEndpointReconcileRateLimitWaitLifecycle(t *testing.T) {
	ctx := context.Background()
	direct, scheme, ns := newProxyRateLimitEnvtestHarness(t)
	stub := cfstub.New(t)

	const accountID = "0123456789abcdef0123456789abcdef"
	const zoneID = "11111111111111111111111111111111"
	suffix := ns[len("proxy-rl-"):]
	acctName := "acct-" + suffix
	gcCfgName := "cfg-" + suffix
	gcName := "gc-" + suffix

	tokenSecret := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Name: "cf-token", Namespace: ns},
		Data:       map[string][]byte{"token": []byte("test-token")},
	}
	if err := direct.Create(ctx, tokenSecret); err != nil {
		t.Fatal(err)
	}
	account := &v1alpha1.CloudflareAccount{
		ObjectMeta: metav1.ObjectMeta{Name: acctName},
		Spec: v1alpha1.CloudflareAccountSpec{
			AccountID: accountID,
			Credentials: v1alpha1.CloudflareAccountCredentials{
				APITokenSecretRef: v1alpha1.NamespacedSecretKeyReference{Name: "cf-token", Namespace: ns, Key: "token"},
			},
			Grants: []v1alpha1.CloudflareAccountGrant{{
				NamespaceSelector: metav1.LabelSelector{},
				Hostnames:         []string{"*"},
				Zones:             []string{"*"},
				Exposures:         []v1alpha1.Exposure{v1alpha1.ExposurePublic},
				PlatformObjects:   v1alpha1.GrantPermissionAllowed,
			}},
		},
	}
	if err := direct.Create(ctx, account); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = direct.Delete(context.Background(), account) })
	beforeAcct := account.DeepCopy()
	account.Status = v1alpha1.CloudflareAccountStatus{
		Verified: v1alpha1.CloudflareAccountVerifiedStatus{
			AccountID:             accountID,
			SecretResourceVersion: tokenSecret.ResourceVersion,
			AuthDomain:            "team.cloudflareaccess.com",
			TeamName:              "team",
			Zones:                 []v1alpha1.CloudflareVerifiedZone{{ID: zoneID, Name: "example.test"}},
		},
		Conditions: []metav1.Condition{
			{Type: v1alpha1.CloudflareAccountConditionAccepted, Status: metav1.ConditionTrue, Reason: "Accepted", Message: "ok", ObservedGeneration: account.Generation, LastTransitionTime: metav1.Now()},
			{Type: v1alpha1.CloudflareAccountConditionCredentialsValid, Status: metav1.ConditionTrue, Reason: "Valid", Message: "ok", ObservedGeneration: account.Generation, LastTransitionTime: metav1.Now()},
		},
	}
	if err := direct.Status().Patch(ctx, account, client.MergeFrom(beforeAcct)); err != nil {
		t.Fatal(err)
	}

	healthyClient := flarecloudflare.New("test-token", accountID, logr.Discard(),
		flarecloudflare.WithBaseURL(stub.URL), flarecloudflare.WithLimiter(rate.NewLimiter(rate.Inf, 0)))
	createdPolicy, err := healthyClient.CreateAccessPolicy(ctx, flarecloudflare.AccessPolicyInput{
		Name: "allow", Decision: string(flarecloudflare.AccessApplicationPolicyDecisionAllow),
	})
	if err != nil {
		t.Fatal(err)
	}

	gcCfg := &v1alpha1.GatewayClassConfig{
		ObjectMeta: metav1.ObjectMeta{Name: gcCfgName},
		Spec:       v1alpha1.GatewayClassConfigSpec{AccountRef: &corev1.LocalObjectReference{Name: acctName}},
	}
	if err := direct.Create(ctx, gcCfg); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = direct.Delete(context.Background(), gcCfg) })

	group := gatewayv1.Group(v1alpha1.Group)
	kind := gatewayv1.Kind("GatewayClassConfig")
	gc := &gatewayv1.GatewayClass{
		ObjectMeta: metav1.ObjectMeta{Name: gcName},
		Spec: gatewayv1.GatewayClassSpec{
			ControllerName: gatewayapi.ControllerName,
			ParametersRef:  &gatewayv1.ParametersReference{Group: group, Kind: kind, Name: gcCfgName},
		},
	}
	if err := direct.Create(ctx, gc); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = direct.Delete(context.Background(), gc) })

	tunnel := &v1alpha1.CloudflareTunnel{
		ObjectMeta: metav1.ObjectMeta{Name: "tun", Namespace: ns},
		Spec: v1alpha1.CloudflareTunnelSpec{
			AccountRef:       corev1.LocalObjectReference{Name: acctName},
			Tunnel:           v1alpha1.CloudflareTunnelRemoteSpec{Name: "tun-" + suffix},
			ManagementPolicy: v1alpha1.ManagementPolicyManaged,
			DeletionPolicy:   v1alpha1.DeletionPolicyDelete,
			DNS:              v1alpha1.CloudflareTunnelDNSConfig{Mode: v1alpha1.DNSModeExternal},
		},
	}
	if err := direct.Create(ctx, tunnel); err != nil {
		t.Fatal(err)
	}
	beforeTun := tunnel.DeepCopy()
	tunnel.Status.AccountID = accountID
	tunnel.Status.OwnershipVerified = true
	if err := direct.Status().Patch(ctx, tunnel, client.MergeFrom(beforeTun)); err != nil {
		t.Fatal(err)
	}

	gw := &gatewayv1.Gateway{
		ObjectMeta: metav1.ObjectMeta{Name: "gw", Namespace: ns},
		Spec: gatewayv1.GatewaySpec{
			GatewayClassName: gatewayv1.ObjectName(gcName),
			Listeners: []gatewayv1.Listener{{
				Name:     "https",
				Port:     443,
				Protocol: gatewayv1.HTTPSProtocolType,
				Hostname: func() *gatewayv1.Hostname { h := gatewayv1.Hostname("proxy.example.test"); return &h }(),
			}},
			Infrastructure: &gatewayv1.GatewayInfrastructure{
				ParametersRef: &gatewayv1.LocalParametersReference{Group: group, Kind: "CloudflareTunnel", Name: "tun"},
			},
		},
	}
	if err := direct.Create(ctx, gw); err != nil {
		t.Fatal(err)
	}

	t.Run("path A Reconcile cleans pending Secret and converges after Gateway hostname edit", func(t *testing.T) {
		indexedClient := envtestHandoffIndexedClient(direct)
		app := &v1alpha1.AccessApplication{
			ObjectMeta: metav1.ObjectMeta{Name: "proxy-a", Namespace: ns},
			Spec:       envtestProxyEndpointSpec(acctName, "gw", createdPolicy.ID),
		}
		if err := direct.Create(ctx, app); err != nil {
			t.Fatal(err)
		}

		// Token budget: GetAccessPolicy(1) + pre-create ListAccessApplications(1) = 2 tokens; CreateAccessApplication saturates immediately when remaining deadline < 5m.
		lim := rate.NewLimiter(rate.Every(5*time.Minute), 2)
		satClient := flarecloudflare.New("test-token", accountID, logr.Discard(),
			flarecloudflare.WithBaseURL(stub.URL), flarecloudflare.WithLimiter(lim))
		useHealthy := false
		reconciler := &AccessApplicationReconciler{
			Client:            indexedClient,
			APIReader:         direct,
			Scheme:            scheme,
			OperatorNamespace: accessApplicationAUDNamespace,
			Now:               time.Now,
			NewCloudflareClient: func(string, string) (flarecloudflare.AccessAPI, error) {
				if useHealthy {
					return healthyClient, nil
				}
				return satClient, nil
			},
		}

		key := client.ObjectKeyFromObject(app)
		// Pass 1 adds finalizer.
		if _, err := reconciler.Reconcile(ctx, ctrl.Request{NamespacedName: key}); err != nil {
			t.Fatal(err)
		}
		// Pass 2 hits ErrRateLimitWait on CreateAccessApplication; 30s covers slow CI envtest API calls while still well below the 5m token refill interval.
		rCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
		defer cancel()
		res, err := reconciler.Reconcile(rCtx, ctrl.Request{NamespacedName: key})
		if err != nil {
			t.Fatalf("reconcileActive handles error via reconcileInvalidation, got err: %v", err)
		}
		if res.RequeueAfter == 0 {
			t.Fatalf("expected non-zero RequeueAfter on Pending invalidation, got %#v", res)
		}

		var liveApp v1alpha1.AccessApplication
		if err := direct.Get(ctx, key, &liveApp); err != nil {
			t.Fatal(err)
		}
		attempt, verified, err := reconciler.parseVerifiedRemoteAttempt(ctx, &liveApp, accountID)
		if err != nil || !verified || attempt.ZoneID == nil || *attempt.ZoneID != "" {
			t.Fatalf("expected signed markRemoteAttempt annotation preserved for account scope, got attempt=%#v verified=%v err=%v annotations=%#v",
				attempt, verified, err, liveApp.Annotations)
		}
		if err := direct.Get(ctx, types.NamespacedName{Namespace: ns, Name: proxyEndpointCheckpointName(liveApp.UID)}, new(corev1.Secret)); !apierrors.IsNotFound(err) {
			t.Fatalf("expected pending Secret deleted on ErrRateLimitWait, got err=%v", err)
		}
		for _, c := range stub.Journal() {
			if c.Method == http.MethodPost && strings.Contains(c.Path, "/access/apps") {
				t.Fatalf("unexpected POST /access/apps on ErrRateLimitWait: %#v", stub.Journal())
			}
		}

		// Edit Gateway hostname before retry and switch to healthy limiter: must converge without ownership conflict.
		var liveGW gatewayv1.Gateway
		if err := direct.Get(ctx, client.ObjectKeyFromObject(gw), &liveGW); err != nil {
			t.Fatal(err)
		}
		h2 := gatewayv1.Hostname("proxy-v2.example.test")
		liveGW.Spec.Listeners[0].Hostname = &h2
		if err := direct.Update(ctx, &liveGW); err != nil {
			t.Fatal(err)
		}
		useHealthy = true
		if _, err := reconciler.Reconcile(ctx, ctrl.Request{NamespacedName: key}); err != nil {
			t.Fatalf("subsequent Reconcile failed: %v", err)
		}
		if err := direct.Get(ctx, key, &liveApp); err != nil {
			t.Fatal(err)
		}
		if liveApp.Status.ApplicationID == "" || liveApp.Status.Domain != "proxy-v2.example.test" {
			t.Fatalf("expected converged ProxyEndpoint with edited domain, got %#v", liveApp.Status)
		}
		if apps := stub.State.AccessApplications("accounts/" + accountID); len(apps) != 1 {
			t.Fatalf("expected 1 remote app in stub, got %d", len(apps))
		}
	})

	t.Run("path C Reconcile restores bound checkpoint and grant-exempt delete removes finalizer", func(t *testing.T) {
		stubC := cfstub.New(t)
		healthyC := flarecloudflare.New("test-token", accountID, logr.Discard(),
			flarecloudflare.WithBaseURL(stubC.URL), flarecloudflare.WithLimiter(rate.NewLimiter(rate.Inf, 0)))
		policyC, err := healthyC.CreateAccessPolicy(ctx, flarecloudflare.AccessPolicyInput{
			Name: "allow-c", Decision: string(flarecloudflare.AccessApplicationPolicyDecisionAllow),
		})
		if err != nil {
			t.Fatal(err)
		}
		tunC := &v1alpha1.CloudflareTunnel{
			ObjectMeta: metav1.ObjectMeta{Name: "tun-c", Namespace: ns},
			Spec: v1alpha1.CloudflareTunnelSpec{
				AccountRef:       corev1.LocalObjectReference{Name: acctName},
				Tunnel:           v1alpha1.CloudflareTunnelRemoteSpec{Name: "tun-c-" + suffix},
				ManagementPolicy: v1alpha1.ManagementPolicyManaged,
				DeletionPolicy:   v1alpha1.DeletionPolicyDelete,
				DNS:              v1alpha1.CloudflareTunnelDNSConfig{Mode: v1alpha1.DNSModeExternal},
			},
		}
		if err := direct.Create(ctx, tunC); err != nil {
			t.Fatal(err)
		}
		gwC := &gatewayv1.Gateway{
			ObjectMeta: metav1.ObjectMeta{Name: "gw-c", Namespace: ns},
			Spec: gatewayv1.GatewaySpec{
				GatewayClassName: gatewayv1.ObjectName(gcName),
				Listeners: []gatewayv1.Listener{{
					Name:     "https",
					Port:     443,
					Protocol: gatewayv1.HTTPSProtocolType,
					Hostname: func() *gatewayv1.Hostname { h := gatewayv1.Hostname("proxy-c.example.test"); return &h }(),
				}},
				Infrastructure: &gatewayv1.GatewayInfrastructure{
					ParametersRef: &gatewayv1.LocalParametersReference{Group: group, Kind: "CloudflareTunnel", Name: "tun-c"},
				},
			},
		}
		if err := direct.Create(ctx, gwC); err != nil {
			t.Fatal(err)
		}
		beforeTunC := tunC.DeepCopy()
		tunC.Status.AccountID = accountID
		tunC.Status.OwnershipVerified = true
		tunC.Status.GatewayRef = &corev1.LocalObjectReference{Name: "gw-c"}
		tunC.Status.GatewayUID = gwC.UID
		tunC.Status.ConfigVersion = v1alpha1.CloudflareTunnelConfigVersion{Desired: 1, Applied: 1}
		if err := direct.Status().Patch(ctx, tunC, client.MergeFrom(beforeTunC)); err != nil {
			t.Fatal(err)
		}
		indexedClient := envtestHandoffIndexedClient(direct)
		app := &v1alpha1.AccessApplication{
			ObjectMeta: metav1.ObjectMeta{Name: "proxy-c", Namespace: ns},
			Spec:       envtestProxyEndpointSpec(acctName, "gw-c", policyC.ID),
		}
		if err := direct.Create(ctx, app); err != nil {
			t.Fatal(err)
		}
		key := client.ObjectKeyFromObject(app)
		reconciler := &AccessApplicationReconciler{
			Client:              indexedClient,
			APIReader:           direct,
			Scheme:              scheme,
			OperatorNamespace:   accessApplicationAUDNamespace,
			Now:                 time.Now,
			NewCloudflareClient: func(string, string) (flarecloudflare.AccessAPI, error) { return healthyC, nil },
		}
		// Converge initially so OwnershipVerified=true and checkpoint Secret is signed.
		if _, err := reconciler.Reconcile(ctx, ctrl.Request{NamespacedName: key}); err != nil {
			t.Fatal(err)
		}
		if _, err := reconciler.Reconcile(ctx, ctrl.Request{NamespacedName: key}); err != nil {
			t.Fatal(err)
		}
		var liveApp v1alpha1.AccessApplication
		if err := direct.Get(ctx, key, &liveApp); err != nil || liveApp.Status.ApplicationID == "" || !liveApp.Status.OwnershipVerified {
			t.Fatalf("failed to converge initial ProxyEndpoint: %v, status=%#v", err, liveApp.Status)
		}
		oldID := liveApp.Status.ApplicationID

		// Delete remote app out of band to trigger Path C replacement.
		if err := healthyC.DeleteAccessApplication(ctx, flarecloudflare.AccessScope{}, oldID); err != nil {
			t.Fatal(err)
		}

		// Token budget: GetAccessPolicy(1) + GetAccessApplication(404)(1) + ListAccessApplications(empty->1) = 3 tokens; Create saturates immediately when remaining deadline < 5m.
		lim := rate.NewLimiter(rate.Every(5*time.Minute), 3)
		satClient := flarecloudflare.New("test-token", accountID, logr.Discard(),
			flarecloudflare.WithBaseURL(stubC.URL), flarecloudflare.WithLimiter(lim))
		reconciler.NewCloudflareClient = func(string, string) (flarecloudflare.AccessAPI, error) { return satClient, nil }

		rCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
		defer cancel()
		if _, err := reconciler.Reconcile(rCtx, ctrl.Request{NamespacedName: key}); err != nil {
			t.Fatal(err)
		}
		var postCount int
		for _, c := range stubC.Journal() {
			if c.Method == http.MethodPost && strings.Contains(c.Path, "/access/apps") {
				postCount++
			}
		}
		if postCount != 1 {
			t.Fatalf("expected only initial POST /access/apps (0 replacement POSTs on ErrRateLimitWait), got %d: %#v", postCount, stubC.Journal())
		}
		restored, err := reconciler.proxyEndpointCheckpoint(ctx, &liveApp)
		if err != nil || restored == nil || restored.ApplicationID != oldID {
			t.Fatalf("expected checkpoint Secret restored to oldID %q, got %#v (err=%v)", oldID, restored, err)
		}

		// Revoke namespace grant and delete AccessApplication; grant-exempt cleanup must succeed and remove finalizer.
		var curAcct v1alpha1.CloudflareAccount
		if err := direct.Get(ctx, types.NamespacedName{Name: acctName}, &curAcct); err != nil {
			t.Fatal(err)
		}
		curAcct.Spec.Grants = nil
		if err := direct.Update(ctx, &curAcct); err != nil {
			t.Fatal(err)
		}
		beforeAcctPatch := curAcct.DeepCopy()
		for i := range curAcct.Status.Conditions {
			curAcct.Status.Conditions[i].ObservedGeneration = curAcct.Generation
		}
		if err := direct.Status().Patch(ctx, &curAcct, client.MergeFrom(beforeAcctPatch)); err != nil {
			t.Fatal(err)
		}
		if err := direct.Delete(ctx, &liveApp); err != nil {
			t.Fatal(err)
		}
		reconciler.NewCloudflareClient = func(string, string) (flarecloudflare.AccessAPI, error) { return healthyC, nil }
		// Pass 1 latches revocation; then Gateway acknowledges Blocked on tun-c; pass 2 completes grant-exempt delete.
		if _, err := reconciler.Reconcile(ctx, ctrl.Request{NamespacedName: key}); err != nil {
			t.Fatalf("delete latch Reconcile failed: %v", err)
		}
		if err := direct.Get(ctx, client.ObjectKeyFromObject(tunC), tunC); err != nil {
			t.Fatal(err)
		}
		beforeAck := tunC.DeepCopy()
		tunC.Status.ConfigVersion = v1alpha1.CloudflareTunnelConfigVersion{Desired: 2, Applied: 2}
		protectionDomain := "public"
		if len(liveApp.Status.DataPlanes) > 0 && liveApp.Status.DataPlanes[0].ProtectionDomain != "" {
			protectionDomain = liveApp.Status.DataPlanes[0].ProtectionDomain
		}
		tunC.Status.Hostnames = []v1alpha1.CloudflareTunnelHostnameStatus{{
			Hostname:          "proxy-c.example.test",
			ProtectionDomain:  protectionDomain,
			AccessApplication: ns + "/proxy-c",
			Guard:             v1alpha1.HostnameGuardBlocked,
			AppliedVersion:    2,
		}}
		if err := direct.Status().Patch(ctx, tunC, client.MergeFrom(beforeAck)); err != nil {
			t.Fatal(err)
		}
		for range 2 {
			if _, err := reconciler.Reconcile(ctx, ctrl.Request{NamespacedName: key}); err != nil {
				t.Fatalf("delete Reconcile failed: %v", err)
			}
			if err := direct.Get(ctx, key, &liveApp); apierrors.IsNotFound(err) {
				return
			}
		}
		t.Fatalf("AccessApplication finalizer was not removed after Path C rollback + grant revocation; conditions=%#v", liveApp.Status.Conditions)
	})
}
