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
	"encoding/json"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/cloudflare/cloudflare-go/v7/zero_trust"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/equality"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	fakeclient "sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
	controllermetrics "sigs.k8s.io/controller-runtime/pkg/metrics"
	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"

	v1alpha1 "github.com/isac322/flareway/api/v1alpha1"
	flarecloudflare "github.com/isac322/flareway/internal/cloudflare"
	cloudflaredconfig "github.com/isac322/flareway/internal/cloudflared"
	"github.com/isac322/flareway/internal/freshness"
	"github.com/isac322/flareway/internal/gatewayapi"
	"github.com/isac322/flareway/internal/ir"
	"github.com/isac322/flareway/internal/observability"
)

func tunnelFreshnessScheme(t *testing.T) *runtime.Scheme {
	t.Helper()
	scheme := runtime.NewScheme()
	for _, add := range []func(*runtime.Scheme) error{clientgoscheme.AddToScheme, gatewayv1.Install, v1alpha1.AddToScheme} {
		if err := add(scheme); err != nil {
			t.Fatal(err)
		}
	}
	return scheme
}

// configVersionWriteCounter counts status writes that change a
// CloudflareTunnel's stored status.configVersion. The tunnel writers use
// server-side apply, JSON patches, and merge patches, so the only reliable
// signal is the stored value before and after each write.
type configVersionWriteCounter struct {
	writes int
}

func (c *configVersionWriteCounter) funcs() interceptor.Funcs {
	observe := func(ctx context.Context, kube client.Client, key types.NamespacedName, write func() error) error {
		var before v1alpha1.CloudflareTunnel
		beforeErr := kube.Get(ctx, key, &before)
		if err := write(); err != nil {
			return err
		}
		var after v1alpha1.CloudflareTunnel
		if beforeErr == nil && kube.Get(ctx, key, &after) == nil &&
			!equality.Semantic.DeepEqual(before.Status.ConfigVersion, after.Status.ConfigVersion) {
			c.writes++
		}
		return nil
	}
	return interceptor.Funcs{
		SubResourcePatch: func(ctx context.Context, kube client.Client, sub string, object client.Object, patch client.Patch, options ...client.SubResourcePatchOption) error {
			return observe(ctx, kube, client.ObjectKeyFromObject(object), func() error {
				return kube.SubResource(sub).Patch(ctx, object, patch, options...)
			})
		},
		SubResourceUpdate: func(ctx context.Context, kube client.Client, sub string, object client.Object, options ...client.SubResourceUpdateOption) error {
			return observe(ctx, kube, client.ObjectKeyFromObject(object), func() error {
				return kube.SubResource(sub).Update(ctx, object, options...)
			})
		},
		SubResourceApply: func(ctx context.Context, kube client.Client, sub string, object runtime.ApplyConfiguration, options ...client.SubResourceApplyOption) error {
			var document struct {
				Metadata struct {
					Name      string `json:"name"`
					Namespace string `json:"namespace"`
				} `json:"metadata"`
			}
			if payload, err := json.Marshal(object); err == nil {
				_ = json.Unmarshal(payload, &document)
			}
			key := types.NamespacedName{Namespace: document.Metadata.Namespace, Name: document.Metadata.Name}
			return observe(ctx, kube, key, func() error {
				return kube.SubResource(sub).Apply(ctx, object, options...)
			})
		},
	}
}

// A converged Direct-mode tunnel re-reads its remote configuration once the
// gate expires. Confirming the recorded version is not an apply: appliedAt
// documents when the configuration was written, and rewriting it on every
// confirm is a status write and watch event per tunnel per TTL. The gate must
// still open between confirms, which only works if the confirm time is kept
// in memory.
func TestDirectTunnelConfirmKeepsAppliedAt(t *testing.T) {
	ctx := context.Background()
	scheme := tunnelFreshnessScheme(t)
	account := &v1alpha1.CloudflareAccount{
		ObjectMeta: metav1.ObjectMeta{Name: "account", Generation: 1},
		Spec: v1alpha1.CloudflareAccountSpec{
			AccountID: "0123456789abcdef0123456789abcdef",
			Credentials: v1alpha1.CloudflareAccountCredentials{APITokenSecretRef: v1alpha1.NamespacedSecretKeyReference{
				Name: "cloudflare-token", Namespace: "apps", Key: "token",
			}},
			Grants: []v1alpha1.CloudflareAccountGrant{{
				NamespaceSelector: metav1.LabelSelector{MatchLabels: map[string]string{"tenant": "apps"}},
				Exposures:         []v1alpha1.Exposure{v1alpha1.ExposurePublic},
				PlatformObjects:   v1alpha1.GrantPermissionAllowed,
			}},
		},
		Status: v1alpha1.CloudflareAccountStatus{Conditions: []metav1.Condition{
			{Type: v1alpha1.CloudflareAccountConditionAccepted, Status: metav1.ConditionTrue, Reason: "Accepted", ObservedGeneration: 1},
			{Type: v1alpha1.CloudflareAccountConditionCredentialsValid, Status: metav1.ConditionTrue, Reason: "Valid", ObservedGeneration: 1},
		}},
	}
	tunnel := &v1alpha1.CloudflareTunnel{
		ObjectMeta: metav1.ObjectMeta{
			Name: "direct", Namespace: "apps", UID: "tunnel-uid", Generation: 1,
			Finalizers: []string{v1alpha1.CloudflareTunnelFinalizer},
		},
		Spec: v1alpha1.CloudflareTunnelSpec{
			AccountRef:       corev1.LocalObjectReference{Name: account.Name},
			Tunnel:           v1alpha1.CloudflareTunnelRemoteSpec{Name: "direct"},
			ManagementPolicy: v1alpha1.ManagementPolicyManaged,
			DeletionPolicy:   v1alpha1.DeletionPolicyDelete,
			DNS:              v1alpha1.CloudflareTunnelDNSConfig{Mode: v1alpha1.DNSModeExternal},
			Configuration: v1alpha1.CloudflareTunnelConfiguration{
				Mode: v1alpha1.CloudflareTunnelConfigurationModeDirect,
				Direct: &v1alpha1.CloudflareTunnelDirectConfiguration{Ingress: []v1alpha1.CloudflareTunnelIngressRule{{
					Service: v1alpha1.CloudflareTunnelIngressService{HTTPStatus: &v1alpha1.CloudflareTunnelHTTPStatusService{Code: 404}},
				}}},
			},
		},
	}
	counter := &configVersionWriteCounter{}
	kube := fakeclient.NewClientBuilder().WithScheme(scheme).
		WithStatusSubresource(&v1alpha1.CloudflareTunnel{}, &v1alpha1.CloudflareAccount{}).
		WithObjects(
			&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "kube-system", UID: types.UID("cluster-id")}},
			&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "apps", Labels: map[string]string{"tenant": "apps"}}},
			&corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: "cloudflare-token", Namespace: "apps"}, Data: map[string][]byte{"token": []byte("api-token")}},
			account, tunnel,
		).
		WithInterceptorFuncs(counter.funcs()).
		Build()
	remote := newFakeTunnelCloudflareFactory()
	now := time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)
	policy := freshness.DefaultPolicy()
	reconciler := &CloudflareTunnelReconciler{
		Client: kube, APIReader: kube, Scheme: scheme,
		NewCloudflareClient: remote.Client,
		Now:                 func() time.Time { return now },
		Freshness:           policy,
		Invalidator:         freshness.NewLatch(),
	}
	key := client.ObjectKeyFromObject(tunnel)
	pass := func(t *testing.T, label string) (ctrl.Result, []string) {
		t.Helper()
		before := len(remote.Calls())
		result, err := reconciler.Reconcile(ctx, ctrl.Request{NamespacedName: key})
		if err != nil {
			t.Fatalf("%s reconcile: %v", label, err)
		}
		return result, remote.Calls()[before:]
	}
	stored := func(t *testing.T) v1alpha1.CloudflareTunnel {
		t.Helper()
		var current v1alpha1.CloudflareTunnel
		if err := kube.Get(ctx, key, &current); err != nil {
			t.Fatalf("get CloudflareTunnel: %v", err)
		}
		return current
	}

	// Create the remote tunnel, write the configuration, and settle into the
	// gate-open steady state.
	pass(t, "create")
	now = now.Add(10 * time.Second)
	if _, calls := pass(t, "steady"); slices.Contains(calls, "GetTunnelConfiguration") {
		t.Fatalf("fixture never reached the gate-open steady state: %v", calls)
	}
	converged := stored(t).Status.ConfigVersion
	if converged.Applied == 0 || converged.AppliedAt == nil {
		t.Fatalf("fixture never applied a configuration: %+v", converged)
	}
	counter.writes = 0

	// Past the TTL the tunnel re-reads its configuration, finds the recorded
	// version, and must not rewrite configVersion.
	now = now.Add(policy.TTL(freshness.GradeTraffic) + time.Second)
	result, calls := pass(t, "confirm")
	if !slices.Contains(calls, "GetTunnelConfiguration") {
		t.Fatalf("expired gate did not re-read the remote configuration: %v", calls)
	}
	if slices.Contains(calls, "UpdateTunnelConfiguration") {
		t.Fatalf("confirm of the recorded version rewrote the remote configuration: %v", calls)
	}
	if got := stored(t).Status.ConfigVersion.AppliedAt; !got.Equal(converged.AppliedAt) {
		t.Fatalf("confirm moved configVersion.appliedAt from %v to %v", converged.AppliedAt, got)
	}
	if counter.writes != 0 {
		t.Fatalf("confirm of the recorded version wrote configVersion %d times", counter.writes)
	}
	if result.RequeueAfter != policy.TTL(freshness.GradeTraffic) {
		t.Fatalf("confirm requeue = %v, want the traffic TTL %v", result.RequeueAfter, policy.TTL(freshness.GradeTraffic))
	}

	// Shortly after the confirm the gate is open again: the confirm time is
	// anchored in memory, not in status.
	now = now.Add(10 * time.Second)
	if _, calls := pass(t, "after confirm"); slices.Contains(calls, "GetTunnelConfiguration") {
		t.Fatalf("gate stayed closed after an unchanged confirm: %v", calls)
	}

	// A real configuration change still writes the remote and moves
	// appliedAt to the time it was written.
	current := stored(t)
	current.Spec.Configuration.Direct.Ingress[0].Service.HTTPStatus.Code = 503
	current.Generation++
	if err := kube.Update(ctx, &current); err != nil {
		t.Fatalf("update spec: %v", err)
	}
	now = now.Add(time.Second)
	if _, calls := pass(t, "spec change"); !slices.Contains(calls, "UpdateTunnelConfiguration") {
		t.Fatalf("spec change did not write the remote configuration: %v", calls)
	}
	changed := stored(t).Status.ConfigVersion
	if changed.DesiredHash == converged.DesiredHash {
		t.Fatal("spec change did not record a new desired hash")
	}
	if changed.AppliedAt == nil || !changed.AppliedAt.Time.Equal(now) {
		t.Fatalf("appliedAt = %v, want the time the new configuration was written (%v)", changed.AppliedAt, now)
	}
	if counter.writes == 0 {
		t.Fatal("the configVersion write for a new configuration was not observed, so the zero-write check above proves nothing")
	}
}

// tunnelFreshnessGatewayAPI is a Cloudflare fake for the Gateway-mode tunnel
// configuration writer that counts every remote call it serves.
type tunnelFreshnessGatewayAPI struct {
	flarecloudflare.API
	accountID     string
	remoteVersion int64
	calls         []string
}

func (api *tunnelFreshnessGatewayAPI) WithTunnelLock(_ context.Context, _ string, fn func() error) error {
	return fn()
}

func (api *tunnelFreshnessGatewayAPI) GetTunnel(_ context.Context, tunnelID string) (flarecloudflare.Tunnel, error) {
	api.calls = append(api.calls, "GetTunnel")
	return flarecloudflare.Tunnel{
		ID: tunnelID, AccountTag: api.accountID,
		Type:         flarecloudflare.TunnelTypeCloudflared,
		ConfigSource: flarecloudflare.TunnelConfigSourceCloudflare,
	}, nil
}

func (api *tunnelFreshnessGatewayAPI) GetTunnelConfiguration(_ context.Context, tunnelID string) (flarecloudflare.TunnelConfiguration, error) {
	api.calls = append(api.calls, "GetTunnelConfiguration")
	return flarecloudflare.TunnelConfiguration{
		AccountID: api.accountID, TunnelID: tunnelID, Version: api.remoteVersion,
		Source: flarecloudflare.TunnelConfigSourceCloudflare,
	}, nil
}

func (api *tunnelFreshnessGatewayAPI) UpdateTunnelConfiguration(_ context.Context, tunnelID string, _ zero_trust.TunnelCloudflaredConfigurationUpdateParams) (flarecloudflare.TunnelConfiguration, error) {
	api.calls = append(api.calls, "UpdateTunnelConfiguration")
	api.remoteVersion++
	return flarecloudflare.TunnelConfiguration{
		AccountID: api.accountID, TunnelID: tunnelID, Version: api.remoteVersion,
		Source: flarecloudflare.TunnelConfigSourceCloudflare,
	}, nil
}

// The Gateway-mode writer confirms the recorded configuration version the
// same way. Its result feeds status.configVersion.appliedAt in the Gateway
// status patch, so a confirm that returns a fresh time rewrites status on
// every TTL. The whole Gateway Reconcile additionally needs the xDS snapshot,
// dataplane, prober, and DNS machinery, none of which touch appliedAt, so the
// writer is exercised at its own boundary.
func TestGatewayTunnelConfigConfirmKeepsAppliedAt(t *testing.T) {
	ctx := context.Background()
	scheme := tunnelFreshnessScheme(t)
	const accountID = "0123456789abcdef0123456789abcdef"
	gateway := &gatewayv1.Gateway{
		ObjectMeta: metav1.ObjectMeta{Name: "edge", Namespace: "apps", UID: "gateway-uid", Generation: 1},
		Spec: gatewayv1.GatewaySpec{Infrastructure: &gatewayv1.GatewayInfrastructure{ParametersRef: &gatewayv1.LocalParametersReference{
			Group: v1alpha1.Group, Kind: "CloudflareTunnel", Name: "shared",
		}}},
	}
	compiled := &ir.Gateway{
		Key:        client.ObjectKeyFromObject(gateway),
		UID:        gateway.UID,
		Cloudflare: &ir.Cloudflare{AccountID: accountID, TunnelID: "remote-id"},
		Listeners:  []ir.Listener{{Name: "http", Hostname: "edge.example.com", Exposure: ir.ExposurePublic}},
		Domains: []ir.ProtectionDomain{{
			Name: "http", ListenerName: "http", EnvoyPort: 18080, Guard: ir.GuardUnprotected,
			VirtualHosts: []ir.VirtualHost{{Hostname: "edge.example.com"}},
		}},
	}
	_, hash, err := cloudflaredconfig.Compile(compiled)
	if err != nil {
		t.Fatal(err)
	}
	policy := freshness.DefaultPolicy()
	ttl := policy.TTL(freshness.GradeTraffic)
	now := time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)
	written := metav1.NewTime(now.Add(-2 * ttl))
	tunnel := &v1alpha1.CloudflareTunnel{
		ObjectMeta: metav1.ObjectMeta{Name: "shared", Namespace: "apps", UID: "tunnel-uid", Generation: 1},
		Spec: v1alpha1.CloudflareTunnelSpec{
			AccountRef:       corev1.LocalObjectReference{Name: "account"},
			ManagementPolicy: v1alpha1.ManagementPolicyManaged,
		},
		Status: v1alpha1.CloudflareTunnelStatus{
			TunnelID:                "remote-id",
			AccountID:               accountID,
			OwnershipVerified:       true,
			ConnectorTokenSecretRef: &corev1.LocalObjectReference{Name: "tunnel-token"},
			GatewayRef:              &corev1.LocalObjectReference{Name: gateway.Name},
			GatewayUID:              gateway.UID,
			ConfigVersion: v1alpha1.CloudflareTunnelConfigVersion{
				Desired: 5, DesiredHash: hash, Applied: 5, Remote: 5, AppliedAt: &written,
			},
		},
	}
	account := &v1alpha1.CloudflareAccount{
		ObjectMeta: metav1.ObjectMeta{Name: "account"},
		Spec: v1alpha1.CloudflareAccountSpec{
			AccountID: accountID,
			Credentials: v1alpha1.CloudflareAccountCredentials{APITokenSecretRef: v1alpha1.NamespacedSecretKeyReference{
				Name: "cloudflare-token", Namespace: "apps", Key: "token",
			}},
		},
		Status: v1alpha1.CloudflareAccountStatus{
			Conditions: []metav1.Condition{
				{Type: v1alpha1.CloudflareAccountConditionAccepted, Status: metav1.ConditionTrue, Reason: "Accepted"},
				{Type: v1alpha1.CloudflareAccountConditionCredentialsValid, Status: metav1.ConditionTrue, Reason: "Verified"},
			},
		},
	}
	counter := &configVersionWriteCounter{}
	kube := fakeclient.NewClientBuilder().WithScheme(scheme).
		WithStatusSubresource(&gatewayv1.Gateway{}, &v1alpha1.CloudflareTunnel{}).
		WithObjects(
			gateway, tunnel, account,
			&corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: "cloudflare-token", Namespace: "apps"}, Data: map[string][]byte{"token": []byte("api-token")}},
		).
		WithInterceptorFuncs(counter.funcs()).
		Build()
	remote := &tunnelFreshnessGatewayAPI{accountID: accountID, remoteVersion: 5}
	reconciler := &GatewayReconciler{
		Client: kube, APIReader: kube, Scheme: scheme,
		CloudflareFactory: gatewayCloudflareFactory{api: remote},
		Now:               func() time.Time { return now },
		Freshness:         policy,
		Invalidator:       freshness.NewLatch(),
	}
	configure := func(t *testing.T, label string, gateway *ir.Gateway) (cloudflareConfigResult, []string) {
		t.Helper()
		var observed v1alpha1.CloudflareTunnel
		if err := kube.Get(ctx, client.ObjectKeyFromObject(tunnel), &observed); err != nil {
			t.Fatalf("%s get tunnel: %v", label, err)
		}
		before := len(remote.calls)
		result, err := reconciler.reconcileCloudflaredConfiguration(ctx, gateway, &observed, account)
		if err != nil {
			t.Fatalf("%s: %v", label, err)
		}
		return result, remote.calls[before:]
	}

	// The recorded appliedAt is older than the TTL, so the writer re-reads
	// the remote configuration and finds the recorded version.
	result, calls := configure(t, "confirm", compiled)
	if !slices.Contains(calls, "GetTunnelConfiguration") {
		t.Fatalf("expired gate did not re-read the remote configuration: %v", calls)
	}
	if slices.Contains(calls, "UpdateTunnelConfiguration") {
		t.Fatalf("confirm of the recorded version rewrote the remote configuration: %v", calls)
	}
	if result.appliedAt == nil || !result.appliedAt.Equal(&written) {
		t.Fatalf("confirm reported appliedAt %v, want the recorded write time %v", result.appliedAt, written)
	}
	if result.requeue != ttl {
		t.Fatalf("confirm requeue = %v, want the traffic TTL %v", result.requeue, ttl)
	}
	if counter.writes != 0 {
		t.Fatalf("confirm of the recorded version wrote configVersion %d times", counter.writes)
	}

	// Shortly after the confirm the gate is open although status still holds
	// the old appliedAt: the confirm time is anchored in memory.
	now = now.Add(10 * time.Second)
	if _, calls := configure(t, "after confirm", compiled); len(calls) != 0 {
		t.Fatalf("gate stayed closed after an unchanged confirm: %v", calls)
	}

	// A real configuration change still writes the remote and reports the
	// time it was written.
	changed := *compiled
	changed.Listeners = []ir.Listener{{Name: "http", Hostname: "other.example.com", Exposure: ir.ExposurePublic}}
	changed.Domains = []ir.ProtectionDomain{{
		Name: "http", ListenerName: "http", EnvoyPort: 18080, Guard: ir.GuardUnprotected,
		VirtualHosts: []ir.VirtualHost{{Hostname: "other.example.com"}},
	}}
	now = now.Add(time.Second)
	result, calls = configure(t, "spec change", &changed)
	if !slices.Contains(calls, "UpdateTunnelConfiguration") {
		t.Fatalf("desired change did not write the remote configuration: %v", calls)
	}
	if result.appliedAt == nil || !result.appliedAt.Time.Equal(now) {
		t.Fatalf("appliedAt = %v, want the time the new configuration was written (%v)", result.appliedAt, now)
	}
	if counter.writes == 0 {
		t.Fatal("the configVersion checkpoint for a new configuration was not observed, so the zero-write check above proves nothing")
	}
}

func TestGatewayConfigFreshnessDoesNotClearTunnelDNSInvalidation(t *testing.T) {
	ctx := context.Background()
	scheme := tunnelFreshnessScheme(t)
	const accountID = "0123456789abcdef0123456789abcdef"
	gateway := &gatewayv1.Gateway{
		ObjectMeta: metav1.ObjectMeta{Name: "edge", Namespace: "apps", UID: "gateway-uid", Generation: 1},
		Spec: gatewayv1.GatewaySpec{Infrastructure: &gatewayv1.GatewayInfrastructure{ParametersRef: &gatewayv1.LocalParametersReference{
			Group: v1alpha1.Group, Kind: "CloudflareTunnel", Name: "shared",
		}}},
	}
	compiled := &ir.Gateway{
		Key:        client.ObjectKeyFromObject(gateway),
		UID:        gateway.UID,
		Cloudflare: &ir.Cloudflare{AccountID: accountID, TunnelID: "remote-id"},
		Listeners:  []ir.Listener{{Name: "http", Hostname: "edge.example.com", Exposure: ir.ExposurePublic}},
		Domains: []ir.ProtectionDomain{{
			Name: "http", ListenerName: "http", EnvoyPort: 18080, Guard: ir.GuardUnprotected,
			VirtualHosts: []ir.VirtualHost{{Hostname: "edge.example.com"}},
		}},
	}
	_, hash, err := cloudflaredconfig.Compile(compiled)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)
	tunnel := &v1alpha1.CloudflareTunnel{
		ObjectMeta: metav1.ObjectMeta{Name: "shared", Namespace: "apps", UID: "tunnel-uid", Generation: 1},
		Spec:       v1alpha1.CloudflareTunnelSpec{AccountRef: corev1.LocalObjectReference{Name: "account"}, ManagementPolicy: v1alpha1.ManagementPolicyManaged},
		Status: v1alpha1.CloudflareTunnelStatus{
			TunnelID: "remote-id", AccountID: accountID, OwnershipVerified: true,
			ConnectorTokenSecretRef: &corev1.LocalObjectReference{Name: "tunnel-token"},
			GatewayRef:              &corev1.LocalObjectReference{Name: gateway.Name}, GatewayUID: gateway.UID,
			ConfigVersion: v1alpha1.CloudflareTunnelConfigVersion{Desired: 5, DesiredHash: hash, Applied: 5, Remote: 5},
		},
	}
	account := &v1alpha1.CloudflareAccount{
		ObjectMeta: metav1.ObjectMeta{Name: "account"},
		Spec: v1alpha1.CloudflareAccountSpec{
			AccountID: accountID,
			Credentials: v1alpha1.CloudflareAccountCredentials{APITokenSecretRef: v1alpha1.NamespacedSecretKeyReference{
				Name: "cloudflare-token", Namespace: "apps", Key: "token",
			}},
		},
	}
	kube := fakeclient.NewClientBuilder().WithScheme(scheme).
		WithObjects(gateway, tunnel, account, &corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{Name: "cloudflare-token", Namespace: "apps"}, Data: map[string][]byte{"token": []byte("tok")},
		}).Build()
	latch := freshness.NewLatch()
	tunnelKey := client.ObjectKeyFromObject(tunnel)
	latch.Invalidate("CloudflareTunnel", tunnelKey, "DNS record drift")

	reconciler := &GatewayReconciler{
		Client: kube, APIReader: kube, Scheme: scheme,
		CloudflareFactory: gatewayCloudflareFactory{api: &tunnelFreshnessGatewayAPI{accountID: accountID, remoteVersion: 5}},
		Now:               func() time.Time { return now },
		Freshness:         freshness.DefaultPolicy(),
		Invalidator:       latch,
	}
	if _, err := reconciler.reconcileCloudflaredConfiguration(ctx, compiled, tunnel, account); err != nil {
		t.Fatalf("reconcileCloudflaredConfiguration: %v", err)
	}
	if !latch.IsInvalidated("CloudflareTunnel", tunnelKey) {
		t.Fatal("Gateway config confirmation cleared CloudflareTunnel DNS/identity sweep invalidation")
	}
}

// QA-2D-1: A converged CloudflareTunnel with dns.mode: External and public
// hostnames has DNSReady=True at the current generation with empty
// status.DNSRecords. tunnelConvergedForGate must treat that as valid
// convergence so the T2 freshness gate opens.
func TestQA2D_1_ExternalDNSPublicHostTunnelOpensFreshnessGate(t *testing.T) {
	ctx := context.Background()
	scheme := tunnelFreshnessScheme(t)
	account := &v1alpha1.CloudflareAccount{
		ObjectMeta: metav1.ObjectMeta{Name: "account", Generation: 1},
		Spec: v1alpha1.CloudflareAccountSpec{
			AccountID: "0123456789abcdef0123456789abcdef",
			Credentials: v1alpha1.CloudflareAccountCredentials{APITokenSecretRef: v1alpha1.NamespacedSecretKeyReference{
				Name: "cloudflare-token", Namespace: "apps", Key: "token",
			}},
			Grants: []v1alpha1.CloudflareAccountGrant{{
				NamespaceSelector:    metav1.LabelSelector{MatchLabels: map[string]string{"tenant": "apps"}},
				Hostnames:            []string{"*.example.com"},
				UnprotectedHostnames: []string{"*.example.com"},
				Zones:                []string{"example.com"},
				Exposures:            []v1alpha1.Exposure{v1alpha1.ExposurePublic},
				PlatformObjects:      v1alpha1.GrantPermissionAllowed,
			}},
		},
		Status: v1alpha1.CloudflareAccountStatus{
			Verified: v1alpha1.CloudflareAccountVerifiedStatus{
				Zones: []v1alpha1.CloudflareVerifiedZone{{ID: "zone-1", Name: "example.com"}},
			},
			Conditions: []metav1.Condition{
				{Type: v1alpha1.CloudflareAccountConditionAccepted, Status: metav1.ConditionTrue, Reason: "Accepted", ObservedGeneration: 1},
				{Type: v1alpha1.CloudflareAccountConditionCredentialsValid, Status: metav1.ConditionTrue, Reason: "Valid", ObservedGeneration: 1},
			},
		},
	}
	hostname := "app.example.com"
	tunnel := &v1alpha1.CloudflareTunnel{
		ObjectMeta: metav1.ObjectMeta{
			Name: "direct-external", Namespace: "apps", UID: "tunnel-uid", Generation: 1,
			Finalizers: []string{v1alpha1.CloudflareTunnelFinalizer},
		},
		Spec: v1alpha1.CloudflareTunnelSpec{
			AccountRef:       corev1.LocalObjectReference{Name: account.Name},
			Tunnel:           v1alpha1.CloudflareTunnelRemoteSpec{Name: "direct-external"},
			ManagementPolicy: v1alpha1.ManagementPolicyManaged,
			DeletionPolicy:   v1alpha1.DeletionPolicyDelete,
			DNS:              v1alpha1.CloudflareTunnelDNSConfig{Mode: v1alpha1.DNSModeExternal},
			Configuration: v1alpha1.CloudflareTunnelConfiguration{
				Mode: v1alpha1.CloudflareTunnelConfigurationModeDirect,
				Direct: &v1alpha1.CloudflareTunnelDirectConfiguration{Ingress: []v1alpha1.CloudflareTunnelIngressRule{
					{Hostname: hostname, Service: v1alpha1.CloudflareTunnelIngressService{HTTPStatus: &v1alpha1.CloudflareTunnelHTTPStatusService{Code: 200}}},
					{Service: v1alpha1.CloudflareTunnelIngressService{HTTPStatus: &v1alpha1.CloudflareTunnelHTTPStatusService{Code: 404}}},
				}},
			},
		},
	}
	kube := fakeclient.NewClientBuilder().WithScheme(scheme).
		WithStatusSubresource(&v1alpha1.CloudflareTunnel{}, &v1alpha1.CloudflareAccount{}).
		WithObjects(
			&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "kube-system", UID: types.UID("cluster-id")}},
			&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "apps", Labels: map[string]string{"tenant": "apps"}}},
			&corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: "cloudflare-token", Namespace: "apps"}, Data: map[string][]byte{"token": []byte("api-token")}},
			account, tunnel,
		).
		Build()
	remote := newFakeTunnelCloudflareFactory()
	now := time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)
	policy := freshness.DefaultPolicy()
	reconciler := &CloudflareTunnelReconciler{
		Client: kube, APIReader: kube, Scheme: scheme,
		NewCloudflareClient: remote.Client,
		Now:                 func() time.Time { return now },
		Freshness:           policy,
		Invalidator:         freshness.NewLatch(),
	}
	key := client.ObjectKeyFromObject(tunnel)
	pass := func(label string) (ctrl.Result, []string) {
		t.Helper()
		before := len(remote.Calls())
		res, err := reconciler.Reconcile(ctx, ctrl.Request{NamespacedName: key})
		if err != nil {
			t.Fatalf("%s reconcile: %v", label, err)
		}
		return res, remote.Calls()[before:]
	}

	// Pass 1: converges remote tunnel, config, and DNSReady=True (External) with empty DNSRecords.
	pass("create")
	var converged v1alpha1.CloudflareTunnel
	if err := kube.Get(ctx, key, &converged); err != nil {
		t.Fatal(err)
	}
	if !meta.IsStatusConditionTrue(converged.Status.Conditions, v1alpha1.CloudflareTunnelConditionReady) {
		t.Fatalf("expected Ready=True: %+v", converged.Status.Conditions)
	}
	dnsCond := meta.FindStatusCondition(converged.Status.Conditions, v1alpha1.CloudflareTunnelConditionDNSReady)
	if dnsCond == nil || dnsCond.Status != metav1.ConditionTrue || dnsCond.Reason != "External" {
		t.Fatalf("expected DNSReady=True (External), got %+v", dnsCond)
	}
	if len(converged.Status.DNSRecords) != 0 {
		t.Fatalf("expected empty status.DNSRecords under External mode, got %+v", converged.Status.DNSRecords)
	}

	// Pass 2: inside T2 TTL -> gate MUST open (no GetTunnel / GetTunnelConfiguration).
	now = now.Add(10 * time.Second)
	res, calls := pass("steady external")
	if slices.Contains(calls, "GetTunnel") || slices.Contains(calls, "GetTunnelConfiguration") {
		t.Fatalf("QA-2D-1 FAIL: dns.mode=External public-host tunnel did not open T2 freshness gate: %v", calls)
	}
	if res.RequeueAfter <= 0 {
		t.Fatalf("expected positive gate requeue, got %v", res.RequeueAfter)
	}

	// Negative edge cases for tunnelConvergedForGate:
	hosts := []publicHostname{{Hostname: "app.example.com", ZoneID: "zone-1"}}
	if !tunnelConvergedForGate(&converged, account, hosts) {
		t.Fatal("tunnelConvergedForGate returned false for converged External tunnel")
	}

	withLeftoverDNS := converged.DeepCopy()
	withLeftoverDNS.Status.DNSRecords = []v1alpha1.CloudflareTunnelDNSRecordStatus{{
		Hostname: "app.example.com", ZoneID: "zone-1", RecordID: "rec-1", State: dnsRecordStateReady,
	}}
	if tunnelConvergedForGate(withLeftoverDNS, account, hosts) {
		t.Fatal("tunnelConvergedForGate returned true when leftover DNSRecords remain under External mode")
	}

	withStaleDNSReady := converged.DeepCopy()
	meta.SetStatusCondition(&withStaleDNSReady.Status.Conditions, metav1.Condition{
		Type: v1alpha1.CloudflareTunnelConditionDNSReady, Status: metav1.ConditionTrue,
		Reason: "External", ObservedGeneration: 0,
	})
	if tunnelConvergedForGate(withStaleDNSReady, account, hosts) {
		t.Fatal("tunnelConvergedForGate returned true when DNSReady ObservedGeneration was stale")
	}
}

// QA-2C-2 (Direct Tunnel): When CloudflareAccount becomes unready or missing,
// the Direct Tunnel demotes and must immediately forget its cached freshness
// verification so restoring the account recovers cleanly.
func TestQA2C_2_CloudflareTunnelAccountUnreadyInvalidatesFreshness(t *testing.T) {
	ctx := context.Background()
	scheme := tunnelFreshnessScheme(t)
	account := &v1alpha1.CloudflareAccount{
		ObjectMeta: metav1.ObjectMeta{Name: "account", Generation: 1},
		Spec: v1alpha1.CloudflareAccountSpec{
			AccountID: "0123456789abcdef0123456789abcdef",
			Credentials: v1alpha1.CloudflareAccountCredentials{APITokenSecretRef: v1alpha1.NamespacedSecretKeyReference{
				Name: "cloudflare-token", Namespace: "apps", Key: "token",
			}},
			Grants: []v1alpha1.CloudflareAccountGrant{{
				NamespaceSelector: metav1.LabelSelector{MatchLabels: map[string]string{"tenant": "apps"}},
				Exposures:         []v1alpha1.Exposure{v1alpha1.ExposurePublic},
				PlatformObjects:   v1alpha1.GrantPermissionAllowed,
			}},
		},
		Status: v1alpha1.CloudflareAccountStatus{Conditions: []metav1.Condition{
			{Type: v1alpha1.CloudflareAccountConditionAccepted, Status: metav1.ConditionTrue, Reason: "Accepted", ObservedGeneration: 1},
			{Type: v1alpha1.CloudflareAccountConditionCredentialsValid, Status: metav1.ConditionTrue, Reason: "Valid", ObservedGeneration: 1},
		}},
	}
	tunnel := &v1alpha1.CloudflareTunnel{
		ObjectMeta: metav1.ObjectMeta{
			Name: "direct", Namespace: "apps", UID: "tunnel-uid", Generation: 1,
			Finalizers: []string{v1alpha1.CloudflareTunnelFinalizer},
		},
		Spec: v1alpha1.CloudflareTunnelSpec{
			AccountRef:       corev1.LocalObjectReference{Name: account.Name},
			Tunnel:           v1alpha1.CloudflareTunnelRemoteSpec{Name: "direct"},
			ManagementPolicy: v1alpha1.ManagementPolicyManaged,
			DeletionPolicy:   v1alpha1.DeletionPolicyDelete,
			DNS:              v1alpha1.CloudflareTunnelDNSConfig{Mode: v1alpha1.DNSModeExternal},
			Configuration: v1alpha1.CloudflareTunnelConfiguration{
				Mode: v1alpha1.CloudflareTunnelConfigurationModeDirect,
				Direct: &v1alpha1.CloudflareTunnelDirectConfiguration{Ingress: []v1alpha1.CloudflareTunnelIngressRule{{
					Service: v1alpha1.CloudflareTunnelIngressService{HTTPStatus: &v1alpha1.CloudflareTunnelHTTPStatusService{Code: 404}},
				}}},
			},
		},
	}
	kube := fakeclient.NewClientBuilder().WithScheme(scheme).
		WithStatusSubresource(&v1alpha1.CloudflareTunnel{}, &v1alpha1.CloudflareAccount{}).
		WithObjects(
			&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "kube-system", UID: types.UID("cluster-id")}},
			&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "apps", Labels: map[string]string{"tenant": "apps"}}},
			&corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: "cloudflare-token", Namespace: "apps"}, Data: map[string][]byte{"token": []byte("api-token")}},
			account, tunnel,
		).
		Build()
	remote := newFakeTunnelCloudflareFactory()
	now := time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)
	latch := freshness.NewLatch()
	reconciler := &CloudflareTunnelReconciler{
		Client: kube, APIReader: kube, Scheme: scheme,
		NewCloudflareClient: remote.Client,
		Now:                 func() time.Time { return now },
		Freshness:           freshness.DefaultPolicy(),
		Invalidator:         latch,
	}
	key := client.ObjectKeyFromObject(tunnel)

	if _, err := reconciler.Reconcile(ctx, ctrl.Request{NamespacedName: key}); err != nil {
		t.Fatalf("converge: %v", err)
	}
	var converged v1alpha1.CloudflareTunnel
	if err := kube.Get(ctx, key, &converged); err != nil {
		t.Fatal(err)
	}
	if _, ok := latch.VerifiedAt("CloudflareTunnel", key, converged.Status.ConfigVersion.DesiredHash); !ok {
		t.Fatal("converged tunnel did not record VerifiedAt")
	}

	// Demote CloudflareAccount -> tunnel demotes and must forget cached verification.
	var storedAccount v1alpha1.CloudflareAccount
	if err := kube.Get(ctx, client.ObjectKeyFromObject(account), &storedAccount); err != nil {
		t.Fatal(err)
	}
	meta.SetStatusCondition(&storedAccount.Status.Conditions, metav1.Condition{
		Type: v1alpha1.CloudflareAccountConditionCredentialsValid, Status: metav1.ConditionFalse,
		Reason: "InvalidCredentials", ObservedGeneration: storedAccount.Generation,
	})
	if err := kube.Status().Update(ctx, &storedAccount); err != nil {
		t.Fatal(err)
	}
	now = now.Add(5 * time.Second)
	if _, err := reconciler.Reconcile(ctx, ctrl.Request{NamespacedName: key}); err != nil {
		t.Fatalf("unready account reconcile: %v", err)
	}
	if _, ok := latch.VerifiedAt("CloudflareTunnel", key, converged.Status.ConfigVersion.DesiredHash); ok {
		t.Fatal("QA-2C-2 FAIL: unready CloudflareAccount demotion kept cached VerifiedAt in latch")
	}

	// Restore CloudflareAccount -> tunnel must recover immediately.
	meta.SetStatusCondition(&storedAccount.Status.Conditions, metav1.Condition{
		Type: v1alpha1.CloudflareAccountConditionCredentialsValid, Status: metav1.ConditionTrue,
		Reason: "Valid", ObservedGeneration: storedAccount.Generation,
	})
	if err := kube.Status().Update(ctx, &storedAccount); err != nil {
		t.Fatal(err)
	}
	now = now.Add(time.Second)
	before := len(remote.Calls())
	if _, err := reconciler.Reconcile(ctx, ctrl.Request{NamespacedName: key}); err != nil {
		t.Fatalf("restore account reconcile: %v", err)
	}
	if !slices.Contains(remote.Calls()[before:], "GetTunnel") {
		t.Fatalf("restored account did not re-read remote tunnel: %v", remote.Calls()[before:])
	}
	if err := kube.Get(ctx, key, &converged); err != nil {
		t.Fatal(err)
	}
	if !meta.IsStatusConditionTrue(converged.Status.Conditions, v1alpha1.CloudflareTunnelConditionReady) {
		t.Fatalf("tunnel did not recover Ready=True: %+v", converged.Status.Conditions)
	}
}

// QA-2C-1 (Gateway CloudflareTunnelConfig): When ConfigApplied is present and
// either non-True (False/Unknown) or from an older tunnel generation, the
// CloudflareTunnelConfig gate must stay closed.
func TestQA2C_1_GatewayConfigGateBlocksDemotedOrStaleConfigApplied(t *testing.T) {
	ctx := context.Background()
	scheme := tunnelFreshnessScheme(t)
	const accountID = "0123456789abcdef0123456789abcdef"
	gateway := &gatewayv1.Gateway{
		ObjectMeta: metav1.ObjectMeta{Name: "edge", Namespace: "apps", UID: "gateway-uid", Generation: 1},
		Spec: gatewayv1.GatewaySpec{Infrastructure: &gatewayv1.GatewayInfrastructure{ParametersRef: &gatewayv1.LocalParametersReference{
			Group: v1alpha1.Group, Kind: "CloudflareTunnel", Name: "shared",
		}}},
	}
	compiled := &ir.Gateway{
		Key:        client.ObjectKeyFromObject(gateway),
		UID:        gateway.UID,
		Cloudflare: &ir.Cloudflare{AccountID: accountID, TunnelID: "remote-id"},
		Listeners:  []ir.Listener{{Name: "http", Hostname: "edge.example.com", Exposure: ir.ExposurePublic}},
		Domains: []ir.ProtectionDomain{{
			Name: "http", ListenerName: "http", EnvoyPort: 18080, Guard: ir.GuardUnprotected,
			VirtualHosts: []ir.VirtualHost{{Hostname: "edge.example.com"}},
		}},
	}
	_, hash, err := cloudflaredconfig.Compile(compiled)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)
	appliedAt := metav1.NewTime(now.Add(-10 * time.Second))
	account := &v1alpha1.CloudflareAccount{
		ObjectMeta: metav1.ObjectMeta{Name: "account"},
		Spec: v1alpha1.CloudflareAccountSpec{
			AccountID: accountID,
			Credentials: v1alpha1.CloudflareAccountCredentials{APITokenSecretRef: v1alpha1.NamespacedSecretKeyReference{
				Name: "cloudflare-token", Namespace: "apps", Key: "token",
			}},
		},
		Status: v1alpha1.CloudflareAccountStatus{
			Conditions: []metav1.Condition{
				{Type: v1alpha1.CloudflareAccountConditionAccepted, Status: metav1.ConditionTrue, Reason: "Accepted"},
				{Type: v1alpha1.CloudflareAccountConditionCredentialsValid, Status: metav1.ConditionTrue, Reason: "Verified"},
			},
		},
	}

	runWithCondition := func(t *testing.T, cond metav1.Condition) []string {
		t.Helper()
		tunnel := &v1alpha1.CloudflareTunnel{
			ObjectMeta: metav1.ObjectMeta{Name: "shared", Namespace: "apps", UID: "tunnel-uid", Generation: 2},
			Spec:       v1alpha1.CloudflareTunnelSpec{AccountRef: corev1.LocalObjectReference{Name: "account"}, ManagementPolicy: v1alpha1.ManagementPolicyManaged},
			Status: v1alpha1.CloudflareTunnelStatus{
				TunnelID: "remote-id", AccountID: accountID, OwnershipVerified: true,
				ConnectorTokenSecretRef: &corev1.LocalObjectReference{Name: "tunnel-token"},
				GatewayRef:              &corev1.LocalObjectReference{Name: gateway.Name}, GatewayUID: gateway.UID,
				ConfigVersion: v1alpha1.CloudflareTunnelConfigVersion{
					Desired: 5, DesiredHash: hash, Applied: 5, Remote: 5, AppliedAt: &appliedAt,
				},
				Conditions: []metav1.Condition{cond},
			},
		}
		kube := fakeclient.NewClientBuilder().WithScheme(scheme).
			WithStatusSubresource(&gatewayv1.Gateway{}, &v1alpha1.CloudflareTunnel{}).
			WithObjects(
				gateway, tunnel, account,
				&corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: "cloudflare-token", Namespace: "apps"}, Data: map[string][]byte{"token": []byte("tok")}},
			).Build()
		remote := &tunnelFreshnessGatewayAPI{accountID: accountID, remoteVersion: 5}
		reconciler := &GatewayReconciler{
			Client: kube, APIReader: kube, Scheme: scheme,
			CloudflareFactory: gatewayCloudflareFactory{api: remote},
			Now:               func() time.Time { return now },
			Freshness:         freshness.DefaultPolicy(),
			Invalidator:       freshness.NewLatch(),
		}
		if _, err := reconciler.reconcileCloudflaredConfiguration(ctx, compiled, tunnel, account); err != nil {
			t.Fatalf("reconcileCloudflaredConfiguration: %v", err)
		}
		return remote.calls
	}

	if calls := runWithCondition(t, metav1.Condition{
		Type: v1alpha1.CloudflareTunnelConditionConfigApplied, Status: metav1.ConditionUnknown,
		Reason: "Pending", ObservedGeneration: 2,
	}); len(calls) == 0 {
		t.Fatal("QA-2C-1 FAIL: Gateway config gate opened while ConfigApplied=Unknown")
	}
	if calls := runWithCondition(t, metav1.Condition{
		Type: v1alpha1.CloudflareTunnelConditionConfigApplied, Status: metav1.ConditionTrue,
		Reason: "Applied", ObservedGeneration: 1,
	}); len(calls) == 0 {
		t.Fatal("QA-2C-1 FAIL: Gateway config gate opened with stale ConfigApplied.ObservedGeneration=1 on Generation=2")
	}
	if calls := runWithCondition(t, metav1.Condition{
		Type: v1alpha1.CloudflareTunnelConditionConfigApplied, Status: metav1.ConditionTrue,
		Reason: "Applied", ObservedGeneration: 2,
	}); len(calls) != 0 {
		t.Fatalf("converged Gateway config gate did not open: calls=%v", calls)
	}
}

// QA-2C-2 (Direct Tunnel DNS ownership conflict): When a Direct tunnel hits a
// managed DNS ownership conflict (DNSReady=False, Ready=False), it must not
// stamp VerifiedAt in the freshness latch.
func TestQA2C_2_DirectTunnelDNSConflictDoesNotStampVerified(t *testing.T) {
	ctx := context.Background()
	scheme := tunnelFreshnessScheme(t)
	const accountID = "0123456789abcdef0123456789abcdef"
	account := &v1alpha1.CloudflareAccount{
		ObjectMeta: metav1.ObjectMeta{Name: "account", Generation: 1},
		Spec: v1alpha1.CloudflareAccountSpec{
			AccountID: accountID,
			Credentials: v1alpha1.CloudflareAccountCredentials{APITokenSecretRef: v1alpha1.NamespacedSecretKeyReference{
				Name: "cloudflare-token", Namespace: "apps", Key: "token",
			}},
			Grants: []v1alpha1.CloudflareAccountGrant{{
				NamespaceSelector:    metav1.LabelSelector{MatchLabels: map[string]string{"tenant": "apps"}},
				Hostnames:            []string{"*.example.com"},
				UnprotectedHostnames: []string{"*.example.com"},
				Zones:                []string{"example.com"},
				Exposures:            []v1alpha1.Exposure{v1alpha1.ExposurePublic},
				PlatformObjects:      v1alpha1.GrantPermissionAllowed,
			}},
		},
		Status: v1alpha1.CloudflareAccountStatus{
			Verified: v1alpha1.CloudflareAccountVerifiedStatus{
				Zones: []v1alpha1.CloudflareVerifiedZone{{ID: "zone-1", Name: "example.com"}},
			},
			Conditions: []metav1.Condition{
				{Type: v1alpha1.CloudflareAccountConditionAccepted, Status: metav1.ConditionTrue, Reason: "Accepted", ObservedGeneration: 1},
				{Type: v1alpha1.CloudflareAccountConditionCredentialsValid, Status: metav1.ConditionTrue, Reason: "Valid", ObservedGeneration: 1},
			},
		},
	}
	tunnel := &v1alpha1.CloudflareTunnel{
		ObjectMeta: metav1.ObjectMeta{
			Name: "direct-conflict", Namespace: "apps", UID: "tunnel-uid", Generation: 1,
			Finalizers: []string{v1alpha1.CloudflareTunnelFinalizer},
		},
		Spec: v1alpha1.CloudflareTunnelSpec{
			AccountRef:       corev1.LocalObjectReference{Name: account.Name},
			Tunnel:           v1alpha1.CloudflareTunnelRemoteSpec{Name: "direct-conflict"},
			ManagementPolicy: v1alpha1.ManagementPolicyManaged,
			DeletionPolicy:   v1alpha1.DeletionPolicyDelete,
			DNS:              v1alpha1.CloudflareTunnelDNSConfig{Mode: v1alpha1.DNSModeManaged},
			Configuration: v1alpha1.CloudflareTunnelConfiguration{
				Mode: v1alpha1.CloudflareTunnelConfigurationModeDirect,
				Direct: &v1alpha1.CloudflareTunnelDirectConfiguration{Ingress: []v1alpha1.CloudflareTunnelIngressRule{
					{Hostname: "app.example.com", Service: v1alpha1.CloudflareTunnelIngressService{HTTPStatus: &v1alpha1.CloudflareTunnelHTTPStatusService{Code: 200}}},
					{Service: v1alpha1.CloudflareTunnelIngressService{HTTPStatus: &v1alpha1.CloudflareTunnelHTTPStatusService{Code: 404}}},
				}},
			},
		},
	}
	kube := fakeclient.NewClientBuilder().WithScheme(scheme).
		WithStatusSubresource(&v1alpha1.CloudflareTunnel{}, &v1alpha1.CloudflareAccount{}).
		WithObjects(
			&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "kube-system", UID: types.UID("cluster-id")}},
			&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "apps", Labels: map[string]string{"tenant": "apps"}}},
			&corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: "cloudflare-token", Namespace: "apps"}, Data: map[string][]byte{"token": []byte("api-token")}},
			account, tunnel,
		).
		Build()
	remote := newFakeTunnelCloudflareFactory()
	remote.PutDNS("zone-1", RemoteDNSRecord{
		ID:      "foreign-rec",
		Name:    "app.example.com",
		Type:    "CNAME",
		Content: "other.example.net",
		Comment: "foreign-owner",
	})
	now := time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)
	latch := freshness.NewLatch()
	reconciler := &CloudflareTunnelReconciler{
		Client: kube, APIReader: kube, Scheme: scheme,
		NewCloudflareClient: remote.Client,
		Now:                 func() time.Time { return now },
		Freshness:           freshness.DefaultPolicy(),
		Invalidator:         latch,
	}
	key := client.ObjectKeyFromObject(tunnel)
	if _, err := reconciler.Reconcile(ctx, ctrl.Request{NamespacedName: key}); err != nil {
		t.Fatalf("reconcile: %v", err)
	}
	var updated v1alpha1.CloudflareTunnel
	if err := kube.Get(ctx, key, &updated); err != nil {
		t.Fatal(err)
	}
	if meta.IsStatusConditionTrue(updated.Status.Conditions, v1alpha1.CloudflareTunnelConditionDNSReady) {
		t.Fatalf("expected DNSReady=False on foreign DNS record, got %+v", updated.Status.Conditions)
	}
	if meta.IsStatusConditionTrue(updated.Status.Conditions, v1alpha1.CloudflareTunnelConditionReady) {
		t.Fatalf("expected Ready=False on DNS conflict, got %+v", updated.Status.Conditions)
	}
	if ts, ok := latch.VerifiedAt("CloudflareTunnel", key, updated.Status.ConfigVersion.DesiredHash); ok {
		t.Fatalf("QA-2C-2 FAIL: non-converged DNS-conflict tunnel stamped VerifiedAt=%v for hash=%q", ts, updated.Status.ConfigVersion.DesiredHash)
	}
}

// QA-2C-2 (Gateway cloudflared pre-gate compile failure): When
// failCloudflaredCompile demotes ConfigApplied=False, previously cached
// CloudflareTunnelConfig verification must be forgotten.
func TestQA2C_2_GatewayCompileFailureForgetsConfigVerification(t *testing.T) {
	ctx := context.Background()
	scheme := tunnelFreshnessScheme(t)
	gateway := &gatewayv1.Gateway{
		ObjectMeta: metav1.ObjectMeta{Name: "edge", Namespace: "apps", UID: "gateway-uid", Generation: 1},
		Spec: gatewayv1.GatewaySpec{Infrastructure: &gatewayv1.GatewayInfrastructure{ParametersRef: &gatewayv1.LocalParametersReference{
			Group: v1alpha1.Group, Kind: "CloudflareTunnel", Name: "shared",
		}}},
	}
	tunnel := &v1alpha1.CloudflareTunnel{
		ObjectMeta: metav1.ObjectMeta{Name: "shared", Namespace: "apps", UID: "tunnel-uid", Generation: 1},
		Spec:       v1alpha1.CloudflareTunnelSpec{AccountRef: corev1.LocalObjectReference{Name: "account"}, ManagementPolicy: v1alpha1.ManagementPolicyManaged},
		Status: v1alpha1.CloudflareTunnelStatus{
			TunnelID: "remote-id", AccountID: "0123456789abcdef0123456789abcdef", OwnershipVerified: true,
			GatewayRef: &corev1.LocalObjectReference{Name: gateway.Name}, GatewayUID: gateway.UID,
		},
	}
	compiled := &ir.Gateway{
		Key:        client.ObjectKeyFromObject(gateway),
		UID:        gateway.UID,
		Cloudflare: &ir.Cloudflare{AccountID: tunnel.Status.AccountID, TunnelID: tunnel.Status.TunnelID},
	}
	kube := fakeclient.NewClientBuilder().WithScheme(scheme).
		WithStatusSubresource(&gatewayv1.Gateway{}, &v1alpha1.CloudflareTunnel{}).
		WithObjects(gateway, tunnel).
		Build()
	now := time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)
	latch := freshness.NewLatch()
	tunnelKey := client.ObjectKeyFromObject(tunnel)
	const prevHash = "prev-hash"
	latch.MarkVerified("CloudflareTunnelConfig", tunnelKey, prevHash, now)

	reconciler := &GatewayReconciler{
		Client: kube, APIReader: kube, Scheme: scheme,
		Now:         func() time.Time { return now.Add(time.Second) },
		Freshness:   freshness.DefaultPolicy(),
		Invalidator: latch,
	}
	compileErr := errors.New("compile boom")
	var statuses gatewayapi.Statuses
	err := reconciler.failCloudflaredCompile(ctx, client.ObjectKeyFromObject(gateway), compiled, tunnel, gateway, nil, nil, &statuses, compileErr)
	if !errors.Is(err, compileErr) {
		t.Fatalf("expected compile error, got %v", err)
	}
	if ts, ok := latch.VerifiedAt("CloudflareTunnelConfig", tunnelKey, prevHash); ok {
		t.Fatalf("QA-2C-2 FAIL: failCloudflaredCompile retained cached CloudflareTunnelConfig VerifiedAt=%v", ts)
	}
}

// QA-2B-1: When sweep detects Tunnel config/DNS drift inside the 5m TTL
// (invalidating "CloudflareTunnel"), GatewayReconciler must close its config
// gate immediately, re-read and repair remote configuration, and preserve the
// separate "CloudflareTunnel" invalidation for CloudflareTunnelReconciler.
func TestQA2B_1_GatewayRecoversImmediatelyOnTunnelDriftInsideTTL(t *testing.T) {
	ctx := context.Background()
	scheme := tunnelFreshnessScheme(t)
	const accountID = "0123456789abcdef0123456789abcdef"
	gateway := &gatewayv1.Gateway{
		ObjectMeta: metav1.ObjectMeta{Name: "edge", Namespace: "apps", UID: "gateway-uid", Generation: 1},
		Spec: gatewayv1.GatewaySpec{Infrastructure: &gatewayv1.GatewayInfrastructure{ParametersRef: &gatewayv1.LocalParametersReference{
			Group: v1alpha1.Group, Kind: "CloudflareTunnel", Name: "shared",
		}}},
	}
	compiled := &ir.Gateway{
		Key:        client.ObjectKeyFromObject(gateway),
		UID:        gateway.UID,
		Cloudflare: &ir.Cloudflare{AccountID: accountID, TunnelID: "remote-id"},
		Listeners:  []ir.Listener{{Name: "http", Hostname: "edge.example.com", Exposure: ir.ExposurePublic}},
		Domains: []ir.ProtectionDomain{{
			Name: "http", ListenerName: "http", EnvoyPort: 18080, Guard: ir.GuardUnprotected,
			VirtualHosts: []ir.VirtualHost{{Hostname: "edge.example.com"}},
		}},
	}
	_, hash, err := cloudflaredconfig.Compile(compiled)
	if err != nil {
		t.Fatal(err)
	}
	policy := freshness.DefaultPolicy()
	now := time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)
	appliedAt := metav1.NewTime(now)
	tunnel := &v1alpha1.CloudflareTunnel{
		ObjectMeta: metav1.ObjectMeta{Name: "shared", Namespace: "apps", UID: "tunnel-uid", Generation: 1},
		Spec:       v1alpha1.CloudflareTunnelSpec{AccountRef: corev1.LocalObjectReference{Name: "account"}, ManagementPolicy: v1alpha1.ManagementPolicyManaged},
		Status: v1alpha1.CloudflareTunnelStatus{
			TunnelID: "remote-id", AccountID: accountID, OwnershipVerified: true,
			ConnectorTokenSecretRef: &corev1.LocalObjectReference{Name: "tunnel-token"},
			GatewayRef:              &corev1.LocalObjectReference{Name: gateway.Name}, GatewayUID: gateway.UID,
			ConfigVersion:           v1alpha1.CloudflareTunnelConfigVersion{Desired: 5, DesiredHash: hash, Applied: 5, Remote: 5, AppliedAt: &appliedAt},
			Conditions: []metav1.Condition{{
				Type: v1alpha1.CloudflareTunnelConditionConfigApplied, Status: metav1.ConditionTrue,
				Reason: "Applied", ObservedGeneration: 1,
			}},
		},
	}
	account := &v1alpha1.CloudflareAccount{
		ObjectMeta: metav1.ObjectMeta{Name: "account"},
		Spec: v1alpha1.CloudflareAccountSpec{
			AccountID: accountID,
			Credentials: v1alpha1.CloudflareAccountCredentials{APITokenSecretRef: v1alpha1.NamespacedSecretKeyReference{
				Name: "cloudflare-token", Namespace: "apps", Key: "token",
			}},
		},
		Status: v1alpha1.CloudflareAccountStatus{
			Conditions: []metav1.Condition{
				{Type: v1alpha1.CloudflareAccountConditionAccepted, Status: metav1.ConditionTrue, Reason: "Accepted"},
				{Type: v1alpha1.CloudflareAccountConditionCredentialsValid, Status: metav1.ConditionTrue, Reason: "Verified"},
			},
		},
	}
	kube := fakeclient.NewClientBuilder().WithScheme(scheme).
		WithStatusSubresource(&gatewayv1.Gateway{}, &v1alpha1.CloudflareTunnel{}).
		WithObjects(gateway, tunnel, account, &corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{Name: "cloudflare-token", Namespace: "apps"}, Data: map[string][]byte{"token": []byte("tok")},
		}).Build()
	remote := &tunnelFreshnessGatewayAPI{accountID: accountID, remoteVersion: 5}
	latch := freshness.NewLatch()
	tunnelKey := client.ObjectKeyFromObject(tunnel)
	latch.MarkVerified("CloudflareTunnelConfig", tunnelKey, hash, now)

	reconciler := &GatewayReconciler{
		Client: kube, APIReader: kube, Scheme: scheme,
		CloudflareFactory: gatewayCloudflareFactory{api: remote},
		Now:               func() time.Time { return now },
		Freshness:         policy,
		Invalidator:       latch,
	}

	// Inside the 5m TTL, the converged gate is open (0 remote calls).
	now = now.Add(30 * time.Second)
	if _, err := reconciler.reconcileCloudflaredConfiguration(ctx, compiled, tunnel, account); err != nil {
		t.Fatalf("steady reconcileCloudflaredConfiguration: %v", err)
	}
	if len(remote.calls) != 0 {
		t.Fatalf("expected open gate inside TTL, got calls %v", remote.calls)
	}

	// Simulate an out-of-band remote configuration edit + sweep invalidating
	// "CloudflareTunnel" inside the 5m TTL.
	remote.remoteVersion = 6
	latch.Invalidate("CloudflareTunnel", tunnelKey, "Tunnel drift detected")
	now = now.Add(15 * time.Second)

	var current v1alpha1.CloudflareTunnel
	if err := kube.Get(ctx, tunnelKey, &current); err != nil {
		t.Fatal(err)
	}
	openBefore := gateMetricCounter(t, "CloudflareTunnelConfig", observability.GateDecisionOpen)
	closedInvalidatedBefore := gateMetricCounter(t, "CloudflareTunnelConfig", observability.GateDecisionClosedInvalidated)
	result, err := reconciler.reconcileCloudflaredConfiguration(ctx, compiled, &current, account)
	if err != nil {
		t.Fatalf("post-drift reconcileCloudflaredConfiguration: %v", err)
	}
	openAfter := gateMetricCounter(t, "CloudflareTunnelConfig", observability.GateDecisionOpen)
	closedInvalidatedAfter := gateMetricCounter(t, "CloudflareTunnelConfig", observability.GateDecisionClosedInvalidated)
	if openAfter != openBefore {
		t.Fatalf("QA-2B-1 metric FAIL: flareway_gate_total{kind=CloudflareTunnelConfig,decision=open} incremented by %v on parent-invalidated pass", openAfter-openBefore)
	}
	if closedInvalidatedAfter-closedInvalidatedBefore != 1 {
		t.Fatalf("QA-2B-1 metric FAIL: flareway_gate_total{kind=CloudflareTunnelConfig,decision=closed_invalidated} delta = %v, want 1", closedInvalidatedAfter-closedInvalidatedBefore)
	}
	if !slices.Contains(remote.calls, "GetTunnelConfiguration") || !slices.Contains(remote.calls, "UpdateTunnelConfiguration") {
		t.Fatalf("QA-2B-1 FAIL: Gateway did not recover inside 5m TTL on CloudflareTunnel drift invalidation; calls=%v", remote.calls)
	}
	if !result.drift || !result.remoteChanged || result.version != 7 {
		t.Fatalf("expected drift overwrite to version 7, got %+v", result)
	}
	if !latch.IsInvalidated("CloudflareTunnel", tunnelKey) {
		t.Fatal("Gateway config recovery cleared CloudflareTunnel invalidation")
	}
}

// QA-2B-2: A Gateway-mode CloudflareTunnel must keep its T2 freshness renewed
// in memory past the 5m TTL and remove both "CloudflareTunnel" and
// "CloudflareTunnelConfig" latch entries on delete + recreate.
func TestQA2B_2_GatewayTunnelRenewsT2FreshnessAndCleansUpOnDeleteRecreate(t *testing.T) {
	ctx := context.Background()
	scheme := tunnelFreshnessScheme(t)
	const accountID = "0123456789abcdef0123456789abcdef"
	account := &v1alpha1.CloudflareAccount{
		ObjectMeta: metav1.ObjectMeta{Name: "account", Generation: 1},
		Spec: v1alpha1.CloudflareAccountSpec{
			AccountID: accountID,
			Credentials: v1alpha1.CloudflareAccountCredentials{APITokenSecretRef: v1alpha1.NamespacedSecretKeyReference{
				Name: "cloudflare-token", Namespace: "apps", Key: "token",
			}},
			Grants: []v1alpha1.CloudflareAccountGrant{{
				NamespaceSelector: metav1.LabelSelector{MatchLabels: map[string]string{"tenant": "apps"}},
				Exposures:         []v1alpha1.Exposure{v1alpha1.ExposurePublic},
				PlatformObjects:   v1alpha1.GrantPermissionAllowed,
			}},
		},
		Status: v1alpha1.CloudflareAccountStatus{Conditions: []metav1.Condition{
			{Type: v1alpha1.CloudflareAccountConditionAccepted, Status: metav1.ConditionTrue, Reason: "Accepted", ObservedGeneration: 1},
			{Type: v1alpha1.CloudflareAccountConditionCredentialsValid, Status: metav1.ConditionTrue, Reason: "Valid", ObservedGeneration: 1},
		}},
	}
	gateway := &gatewayv1.Gateway{
		ObjectMeta: metav1.ObjectMeta{Name: "edge", Namespace: "apps", UID: "gateway-uid", Generation: 1},
		Spec: gatewayv1.GatewaySpec{Infrastructure: &gatewayv1.GatewayInfrastructure{ParametersRef: &gatewayv1.LocalParametersReference{
			Group: v1alpha1.Group, Kind: "CloudflareTunnel", Name: "gw-tunnel",
		}}},
	}
	now := time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)
	appliedAt := metav1.NewTime(now)
	const gwHash = "gw-desired-hash"
	remote := newFakeTunnelCloudflareFactory()
	remote.PutTunnel(RemoteTunnel{
		ID: "remote-id", AccountTag: accountID, Name: "gw-tunnel",
		Type: flarecloudflare.TunnelTypeCloudflared, ConfigSource: flarecloudflare.TunnelConfigSourceCloudflare,
	})
	tunnel := &v1alpha1.CloudflareTunnel{
		ObjectMeta: metav1.ObjectMeta{
			Name: "gw-tunnel", Namespace: "apps", UID: "tunnel-uid-1", Generation: 1,
			Finalizers: []string{v1alpha1.CloudflareTunnelFinalizer},
		},
		Spec: v1alpha1.CloudflareTunnelSpec{
			AccountRef:       corev1.LocalObjectReference{Name: account.Name},
			Tunnel:           v1alpha1.CloudflareTunnelRemoteSpec{Name: "gw-tunnel"},
			ManagementPolicy: v1alpha1.ManagementPolicyManaged,
			DeletionPolicy:   v1alpha1.DeletionPolicyDelete,
			DNS:              v1alpha1.CloudflareTunnelDNSConfig{Mode: v1alpha1.DNSModeExternal},
			Configuration:    v1alpha1.CloudflareTunnelConfiguration{Mode: v1alpha1.CloudflareTunnelConfigurationModeGateway},
		},
		Status: v1alpha1.CloudflareTunnelStatus{
			TunnelID: "remote-id", AccountID: accountID, OwnershipVerified: true,
			GatewayRef: &corev1.LocalObjectReference{Name: gateway.Name}, GatewayUID: gateway.UID,
			ConfigVersion: v1alpha1.CloudflareTunnelConfigVersion{
				Desired: 5, DesiredHash: gwHash, Applied: 5, Remote: 5, AppliedAt: &appliedAt,
			},
			Conditions: []metav1.Condition{
				{Type: v1alpha1.CloudflareTunnelConditionAccepted, Status: metav1.ConditionTrue, Reason: "Accepted", ObservedGeneration: 1},
				{Type: v1alpha1.CloudflareTunnelConditionTunnelReady, Status: metav1.ConditionTrue, Reason: "Ready", ObservedGeneration: 1},
				{Type: v1alpha1.CloudflareTunnelConditionConfigApplied, Status: metav1.ConditionTrue, Reason: "Applied", ObservedGeneration: 1},
				{Type: v1alpha1.CloudflareTunnelConditionDNSReady, Status: metav1.ConditionTrue, Reason: "NotApplicable", ObservedGeneration: 1},
				{Type: v1alpha1.CloudflareTunnelConditionReady, Status: metav1.ConditionTrue, Reason: "Ready", ObservedGeneration: 1},
			},
		},
	}
	kube := fakeclient.NewClientBuilder().WithScheme(scheme).
		WithStatusSubresource(&v1alpha1.CloudflareTunnel{}, &v1alpha1.CloudflareAccount{}, &gatewayv1.Gateway{}).
		WithObjects(
			&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "kube-system", UID: types.UID("cluster-id")}},
			&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "apps", Labels: map[string]string{"tenant": "apps"}}},
			&corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: "cloudflare-token", Namespace: "apps"}, Data: map[string][]byte{"token": []byte("api-token")}},
			account, gateway, tunnel,
		).Build()

	policy := freshness.DefaultPolicy()
	latch := freshness.NewLatch()
	reconciler := &CloudflareTunnelReconciler{
		Client: kube, APIReader: kube, Scheme: scheme,
		NewCloudflareClient: remote.Client,
		Now:                 func() time.Time { return now },
		Freshness:           policy,
		Invalidator:         latch,
	}
	key := client.ObjectKeyFromObject(tunnel)
	pass := func(label string) (ctrl.Result, []string) {
		t.Helper()
		before := len(remote.Calls())
		res, err := reconciler.Reconcile(ctx, ctrl.Request{NamespacedName: key})
		if err != nil {
			t.Fatalf("%s reconcile: %v", label, err)
		}
		return res, remote.Calls()[before:]
	}

	// Pass 1 inside initial TTL: gate opens (0 GetTunnel calls).
	now = now.Add(10 * time.Second)
	if _, calls := pass("inside initial TTL"); slices.Contains(calls, "GetTunnel") {
		t.Fatalf("expected open gate inside TTL, got %v", calls)
	}

	// Past 5m TTL: re-reads GetTunnel and renews VerifiedAt in memory without
	// rewriting status.configVersion.appliedAt.
	now = now.Add(policy.TTL(freshness.GradeTraffic))
	res, calls := pass("past 5m TTL")
	if !slices.Contains(calls, "GetTunnel") {
		t.Fatalf("expired gate did not re-read GetTunnel: %v", calls)
	}
	if res.RequeueAfter != policy.TTL(freshness.GradeTraffic) {
		t.Fatalf("requeue = %v, want %v", res.RequeueAfter, policy.TTL(freshness.GradeTraffic))
	}
	if _, ok := latch.VerifiedAt("CloudflareTunnel", key, gwHash); !ok {
		t.Fatal("QA-2B-2 FAIL: Gateway-mode tunnel did not renew VerifiedAt in latch past 5m")
	}

	// Shortly after renewal: gate must be open again!
	now = now.Add(10 * time.Second)
	if _, calls := pass("after renewal"); slices.Contains(calls, "GetTunnel") {
		t.Fatalf("QA-2B-2 FAIL: Gateway-mode tunnel gate stayed closed after renewal: %v", calls)
	}

	// Seed Gateway config cache entries and delete the tunnel.
	latch.MarkVerified("CloudflareTunnelConfig", key, gwHash, now)
	latch.Invalidate("CloudflareTunnelConfig", key, "stale-drift")
	if err := kube.Delete(ctx, tunnel); err != nil {
		t.Fatal(err)
	}
	// Run teardown passes until the finalizer is removed and the object is gone.
	for range 4 {
		var check v1alpha1.CloudflareTunnel
		if err := kube.Get(ctx, key, &check); err != nil {
			break
		}
		pass("teardown")
	}
	// Reconcile the deleted object (NotFound) as well.
	pass("post-delete NotFound")

	if latch.IsInvalidated("CloudflareTunnel", key) || latch.IsInvalidated("CloudflareTunnelConfig", key) {
		t.Fatal("QA-2B-2 FAIL: stale invalidation remained in latch after delete")
	}
	if _, ok := latch.VerifiedAt("CloudflareTunnel", key, gwHash); ok {
		t.Fatal("QA-2B-2 FAIL: stale CloudflareTunnel VerifiedAt remained after delete")
	}
	if _, ok := latch.VerifiedAt("CloudflareTunnelConfig", key, gwHash); ok {
		t.Fatal("QA-2B-2 FAIL: stale CloudflareTunnelConfig VerifiedAt remained after delete")
	}
}

func gateMetricCounter(t *testing.T, kind, decision string) float64 {
	t.Helper()
	families, err := controllermetrics.Registry.Gather()
	if err != nil {
		t.Fatalf("gather metrics: %v", err)
	}
	for _, family := range families {
		if family.GetName() != "flareway_gate_total" {
			continue
		}
		for _, metric := range family.GetMetric() {
			var matchedKind, matchedDecision bool
			for _, label := range metric.GetLabel() {
				if label.GetName() == "kind" && label.GetValue() == kind {
					matchedKind = true
				}
				if label.GetName() == "decision" && label.GetValue() == decision {
					matchedDecision = true
				}
			}
			if matchedKind && matchedDecision {
				return metric.GetCounter().GetValue()
			}
		}
	}
	return 0
}

// QA-2B-2: Direct-mode transition and Direct-tunnel rejection remove
// "CloudflareTunnelConfig" without wiping Direct-mode "CloudflareTunnel"
// freshness, and missing explicit tunnel lookup cleans both keys.
func TestQA2B_2_DirectTransitionAndRejectionCleanGatewayConfigCache(t *testing.T) {
	ctx := context.Background()
	scheme := tunnelFreshnessScheme(t)
	now := time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)

	directTunnel := &v1alpha1.CloudflareTunnel{
		ObjectMeta: metav1.ObjectMeta{Name: "direct-only", Namespace: "apps", UID: "direct-uid", Generation: 1},
		Spec: v1alpha1.CloudflareTunnelSpec{
			AccountRef: corev1.LocalObjectReference{Name: "account"},
			Configuration: v1alpha1.CloudflareTunnelConfiguration{
				Mode: v1alpha1.CloudflareTunnelConfigurationModeDirect,
				Direct: &v1alpha1.CloudflareTunnelDirectConfiguration{Ingress: []v1alpha1.CloudflareTunnelIngressRule{{
					Service: v1alpha1.CloudflareTunnelIngressService{HTTPStatus: &v1alpha1.CloudflareTunnelHTTPStatusService{Code: 404}},
				}}},
			},
		},
	}
	gatewayClass := &gatewayv1.GatewayClass{
		ObjectMeta: metav1.ObjectMeta{Name: "flareway"},
		Spec:       gatewayv1.GatewayClassSpec{ControllerName: gatewayapi.ControllerName},
	}
	directGateway := &gatewayv1.Gateway{
		ObjectMeta: metav1.ObjectMeta{Name: "gw-direct", Namespace: "apps", UID: "gw-direct-uid", Generation: 1},
		Spec: gatewayv1.GatewaySpec{
			GatewayClassName: gatewayv1.ObjectName(gatewayClass.Name),
			Infrastructure: &gatewayv1.GatewayInfrastructure{ParametersRef: &gatewayv1.LocalParametersReference{
				Group: v1alpha1.Group, Kind: "CloudflareTunnel", Name: directTunnel.Name,
			}},
		},
	}
	missingGateway := &gatewayv1.Gateway{
		ObjectMeta: metav1.ObjectMeta{Name: "gw-missing", Namespace: "apps", UID: "gw-missing-uid", Generation: 1},
		Spec: gatewayv1.GatewaySpec{
			GatewayClassName: gatewayv1.ObjectName(gatewayClass.Name),
			Infrastructure: &gatewayv1.GatewayInfrastructure{ParametersRef: &gatewayv1.LocalParametersReference{
				Group: v1alpha1.Group, Kind: "CloudflareTunnel", Name: "gone-tunnel",
			}},
		},
	}

	kube := fakeclient.NewClientBuilder().WithScheme(scheme).
		WithStatusSubresource(&gatewayv1.Gateway{}, &v1alpha1.CloudflareTunnel{}).
		WithObjects(gatewayClass, directTunnel, directGateway, missingGateway).
		Build()

	latch := freshness.NewLatch()
	directKey := client.ObjectKeyFromObject(directTunnel)
	missingKey := types.NamespacedName{Namespace: "apps", Name: "gone-tunnel"}

	latch.MarkVerified("CloudflareTunnelConfig", directKey, "gw-hash", now)
	latch.Invalidate("CloudflareTunnelConfig", directKey, "old-gw-drift")
	latch.MarkVerified("CloudflareTunnel", directKey, "direct-hash", now)

	latch.MarkVerified("CloudflareTunnelConfig", missingKey, "gone-hash", now)
	latch.Invalidate("CloudflareTunnel", missingKey, "gone-drift")

	reconciler := &GatewayReconciler{
		Client: kube, APIReader: kube, Scheme: scheme,
		Snapshots:   newFakeSnapshotPublisher(),
		Invalidator: latch,
	}

	// Rejecting a Direct-mode tunnel cleans CloudflareTunnelConfig while
	// preserving Direct-mode CloudflareTunnel freshness.
	rejected, err := reconciler.rejectDirectTunnelAttachment(ctx, directGateway, defaultGatewayClassConfig())
	if err != nil || !rejected {
		t.Fatalf("rejectDirectTunnelAttachment = (%v, %v), want (true, nil)", rejected, err)
	}
	if latch.IsInvalidated("CloudflareTunnelConfig", directKey) {
		t.Fatal("rejectDirectTunnelAttachment retained CloudflareTunnelConfig invalidation")
	}
	if _, ok := latch.VerifiedAt("CloudflareTunnelConfig", directKey, "gw-hash"); ok {
		t.Fatal("rejectDirectTunnelAttachment retained CloudflareTunnelConfig VerifiedAt")
	}
	if _, ok := latch.VerifiedAt("CloudflareTunnel", directKey, "direct-hash"); !ok {
		t.Fatal("rejectDirectTunnelAttachment wiped Direct-mode CloudflareTunnel VerifiedAt")
	}

	// Missing explicit tunnel removes both CloudflareTunnelConfig and CloudflareTunnel.
	if _, err := reconciler.Reconcile(ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(missingGateway)}); err != nil {
		t.Fatalf("missing tunnel reconcile: %v", err)
	}
	if latch.IsInvalidated("CloudflareTunnel", missingKey) {
		t.Fatal("QA-2B-2 FAIL: missing explicit tunnel retained CloudflareTunnel invalidation")
	}
	if _, ok := latch.VerifiedAt("CloudflareTunnelConfig", missingKey, "gone-hash"); ok {
		t.Fatal("QA-2B-2 FAIL: missing explicit tunnel retained CloudflareTunnelConfig VerifiedAt")
	}
}
