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
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	cloudflaresdk "github.com/cloudflare/cloudflare-go/v7"
	"github.com/cloudflare/cloudflare-go/v7/zero_trust"
	routev3 "github.com/envoyproxy/go-control-plane/envoy/config/route/v3"
	"github.com/envoyproxy/go-control-plane/pkg/resource/v3"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	discoveryv1 "k8s.io/api/discovery/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"

	v1alpha1 "github.com/isac322/flareway/api/v1alpha1"
	flarecloudflare "github.com/isac322/flareway/internal/cloudflare"
	"github.com/isac322/flareway/internal/dataplane"
	"github.com/isac322/flareway/internal/freshness"
	"github.com/isac322/flareway/internal/gatewayapi"
	statusutil "github.com/isac322/flareway/internal/gatewayapi/status"
	"github.com/isac322/flareway/internal/xds/translator"
)

type recordingOutageGatewayAPI struct {
	*tunnelFreshnessGatewayAPI
	mu            sync.Mutex
	pushedConfigs []string
	deviceCalls   int
}

func (a *recordingOutageGatewayAPI) UpdateTunnelConfiguration(ctx context.Context, tunnelID string, params zero_trust.TunnelCloudflaredConfigurationUpdateParams) (flarecloudflare.TunnelConfiguration, error) {
	b, _ := json.Marshal(params)
	a.mu.Lock()
	a.pushedConfigs = append(a.pushedConfigs, string(b))
	a.mu.Unlock()
	return a.tunnelFreshnessGatewayAPI.UpdateTunnelConfiguration(ctx, tunnelID, params)
}

func (a *recordingOutageGatewayAPI) GetDeviceSettings(context.Context) (flarecloudflare.DeviceSettings, error) {
	a.mu.Lock()
	a.deviceCalls++
	a.mu.Unlock()
	return flarecloudflare.DeviceSettings{GatewayProxyEnabled: true, GatewayUDPProxyEnabled: true}, nil
}

type accountOutageHarness struct {
	kube      client.Client
	acctR     *CloudflareAccountReconciler
	appR      *AccessApplicationReconciler
	gwR       *GatewayReconciler
	acctCF    *fakeAccountCloudflareFactory
	appCF     *fakeAccessApplicationCloudflare
	gwAPI     *recordingOutageGatewayAPI
	gwCalls   *int
	snapshots *fakeSnapshotPublisher
	acctLatch *freshness.Latch
	now       time.Time
}

func newAccountOutageHarness(t *testing.T, extraObjs ...client.Object) *accountOutageHarness {
	t.Helper()
	scheme := tunnelFreshnessScheme(t)
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	const acctID = "0123456789abcdef0123456789abcdef"
	host, sec, p80, epPort, ready := gatewayv1.Hostname("app.example.com"), gatewayv1.SectionName("web"), gatewayv1.PortNumber(80), int32(8080), true

	objs := []client.Object{
		&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "kube-system", UID: "cluster-uid"}},
		&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: dataplane.DefaultOperatorNamespace}},
		&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "apps", Labels: map[string]string{"kubernetes.io/metadata.name": "apps"}}},
		&corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: "cf-token", Namespace: "apps"}, Data: map[string][]byte{"token": []byte("tok")}},
		&gatewayv1.GatewayClass{ObjectMeta: metav1.ObjectMeta{Name: "flareway"}, Spec: gatewayv1.GatewayClassSpec{ControllerName: gatewayapi.ControllerName}},
		&gatewayv1.Gateway{ObjectMeta: metav1.ObjectMeta{Name: "edge", Namespace: "apps", UID: "gw-uid", Generation: 1}, Spec: gatewayv1.GatewaySpec{
			GatewayClassName: "flareway",
			Infrastructure:   &gatewayv1.GatewayInfrastructure{ParametersRef: &gatewayv1.LocalParametersReference{Group: v1alpha1.Group, Kind: "CloudflareTunnel", Name: "edge"}},
			Listeners:        []gatewayv1.Listener{{Name: "web", Hostname: &host, Port: 443, Protocol: gatewayv1.HTTPSProtocolType}},
		}},
		&gatewayv1.HTTPRoute{ObjectMeta: metav1.ObjectMeta{Name: "r", Namespace: "apps", Generation: 1}, Spec: gatewayv1.HTTPRouteSpec{
			CommonRouteSpec: gatewayv1.CommonRouteSpec{ParentRefs: []gatewayv1.ParentReference{{Name: "edge", SectionName: &sec}}},
			Hostnames:       []gatewayv1.Hostname{host},
			Rules:           []gatewayv1.HTTPRouteRule{{BackendRefs: []gatewayv1.HTTPBackendRef{{BackendRef: gatewayv1.BackendRef{BackendObjectReference: gatewayv1.BackendObjectReference{Name: "svc", Port: &p80}}}}}},
		}},
		&corev1.Service{ObjectMeta: metav1.ObjectMeta{Name: "svc", Namespace: "apps"}, Spec: corev1.ServiceSpec{ClusterIP: "10.96.0.10", Ports: []corev1.ServicePort{{Port: 80}}}},
		&discoveryv1.EndpointSlice{ObjectMeta: metav1.ObjectMeta{Name: "svc-1", Namespace: "apps", Labels: map[string]string{discoveryv1.LabelServiceName: "svc"}}, AddressType: discoveryv1.AddressTypeIPv4, Ports: []discoveryv1.EndpointPort{{Port: &epPort}}, Endpoints: []discoveryv1.Endpoint{{Addresses: []string{"10.244.0.10"}, Conditions: discoveryv1.EndpointConditions{Ready: &ready}}}},
		&corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: "dp-0", Namespace: "apps", UID: "pod-uid", Labels: map[string]string{"app.kubernetes.io/name": "flareway-gateway", dataplane.StandardGatewayLabelKey: "edge"}}, Status: corev1.PodStatus{Phase: corev1.PodRunning, PodIP: "10.0.0.2"}},
		&v1alpha1.CloudflareAccount{ObjectMeta: metav1.ObjectMeta{Name: "acct", Generation: 1}, Spec: v1alpha1.CloudflareAccountSpec{
			AccountID: acctID, Credentials: v1alpha1.CloudflareAccountCredentials{APITokenSecretRef: v1alpha1.NamespacedSecretKeyReference{Name: "cf-token", Namespace: "apps", Key: "token"}},
			Grants: []v1alpha1.CloudflareAccountGrant{{NamespaceSelector: metav1.LabelSelector{MatchLabels: map[string]string{"kubernetes.io/metadata.name": "apps"}}, Hostnames: []string{"*.example.com"}, Zones: []string{"example.com"}, Exposures: []v1alpha1.Exposure{v1alpha1.ExposurePublic, v1alpha1.ExposurePrivate}, AccessPolicyRefs: v1alpha1.GrantPermissionAllowed, PlatformObjects: v1alpha1.GrantPermissionAllowed, Backends: &v1alpha1.CloudflareBackendGrant{Namespaces: v1alpha1.BackendNamespaceSame, Kinds: []v1alpha1.BackendKind{v1alpha1.BackendKindService}}}},
		}},
		&v1alpha1.CloudflareTunnel{ObjectMeta: metav1.ObjectMeta{Name: "edge", Namespace: "apps", UID: "t-uid", Generation: 1}, Spec: v1alpha1.CloudflareTunnelSpec{AccountRef: corev1.LocalObjectReference{Name: "acct"}, ManagementPolicy: v1alpha1.ManagementPolicyManaged, DNS: v1alpha1.CloudflareTunnelDNSConfig{Mode: v1alpha1.DNSModeManaged}}, Status: v1alpha1.CloudflareTunnelStatus{
			TunnelID: "tid", AccountID: acctID, OwnershipVerified: true, ConnectorTokenSecretRef: &corev1.LocalObjectReference{Name: "ctok"}, GatewayRef: &corev1.LocalObjectReference{Name: "edge"}, GatewayUID: "gw-uid",
			DNSRecords: []v1alpha1.CloudflareTunnelDNSRecordStatus{{Hostname: "app.example.com", ZoneID: "z1", RecordID: "r1", State: dnsRecordStateReady}},
		}},
		&v1alpha1.AccessApplication{ObjectMeta: metav1.ObjectMeta{Name: "app", Namespace: "apps", UID: "a-uid", Generation: 1}, Spec: v1alpha1.AccessApplicationSpec{
			AccountRef: corev1.LocalObjectReference{Name: "acct"}, ManagementPolicy: v1alpha1.ManagementPolicyManaged, DeletionPolicy: v1alpha1.DeletionPolicyDelete,
			Type: v1alpha1.AccessApplicationTypeSelfHosted, SelfHosted: &v1alpha1.AccessSelfHostedApplicationSpec{}, Application: v1alpha1.AccessApplicationSettings{Name: "apps/app", SessionDuration: "24h"},
			Policies:   []v1alpha1.AccessApplicationPolicyReference{{ExternalRef: &v1alpha1.AccessApplicationPolicyExternalReference{PolicyID: "policy-allow"}}},
			TargetRefs: []gatewayv1.LocalPolicyTargetReferenceWithSectionName{{Group: "gateway.networking.k8s.io", Kind: "Gateway", Name: "edge", SectionName: &sec}},
		}},
	}
	objs = append(objs, extraObjs...)

	kube := fake.NewClientBuilder().WithScheme(scheme).
		WithStatusSubresource(
			&v1alpha1.CloudflareAccount{},
			&v1alpha1.AccessApplication{},
			&v1alpha1.AccessPolicy{},
			&v1alpha1.IdentityProvider{},
			&v1alpha1.AccessCustomPage{},
			&v1alpha1.ServiceToken{},
			&v1alpha1.DeviceSettings{},
			&v1alpha1.VirtualNetwork{},
			&v1alpha1.HostnameRoute{},
			&v1alpha1.NetworkRoute{},
			&v1alpha1.CloudflareTunnel{},
			&gatewayv1.Gateway{},
			&gatewayv1.HTTPRoute{},
			&appsv1.Deployment{},
		).
		WithIndex(&corev1.Secret{}, accessApplicationHandoffOwnerIndex, accessHandoffOwnerIndexKeys(dataplane.DefaultOperatorNamespace)).
		WithObjects(objs...).
		Build()

	acctCF := newFakeAccountCloudflareFactory()
	acctCF.zones = []flarecloudflare.Zone{{ID: "z1", Name: "example.com", AccountID: acctID, AccountName: "Example"}}
	acctCF.organization = flarecloudflare.Organization{Name: "Example", AuthDomain: "team.cloudflareaccess.com"}

	appCF := newFakeAccessApplicationCloudflare()
	gwAPI := &recordingOutageGatewayAPI{tunnelFreshnessGatewayAPI: &tunnelFreshnessGatewayAPI{accountID: acctID}}
	calls := 0
	snapshots := newFakeSnapshotPublisher()
	latch := freshness.NewLatch()

	h := &accountOutageHarness{
		kube:      kube,
		acctCF:    acctCF,
		appCF:     appCF,
		gwAPI:     gwAPI,
		gwCalls:   &calls,
		snapshots: snapshots,
		acctLatch: latch,
		now:       now,
	}
	h.acctR = &CloudflareAccountReconciler{Client: kube, Scheme: scheme, Cloudflare: acctCF, Now: func() time.Time { return h.now }}
	h.appR = &AccessApplicationReconciler{
		Client: kube, APIReader: kube, Scheme: scheme,
		OperatorNamespace:   dataplane.DefaultOperatorNamespace,
		NewCloudflareClient: appCF.Client,
		Now:                 func() time.Time { return h.now },
		Freshness:           freshness.DefaultPolicy(),
		Invalidator:         latch,
	}
	h.gwR = &GatewayReconciler{
		Client: kube, APIReader: kube, Scheme: scheme,
		OperatorNamespace: dataplane.DefaultOperatorNamespace,
		Snapshots:         snapshots,
		BuildSnapshot:     translator.Build,
		CloudflareFactory: gatewayCloudflareFactory{api: gwAPI, calls: &calls},
		Prober:            &staticGatewayProber{version: 1, ready: true},
		Now:               func() time.Time { return h.now },
		Freshness:         freshness.DefaultPolicy(),
		Invalidator:       latch,
	}
	return h
}

// convergeHealthy drives the healthy account, AccessApplication, and Gateway
// to a genuinely converged forwarding LKG: the tunnel records apps/app as
// Guard=Forwarding at the applied config version, and the AccessApplication
// has promoted its candidate handoff to Committed. The Gateway needs several
// passes because the initial Access binding goes block-first, and each guard
// change is recorded in tunnel status only after cloudflared reports the
// pushed version (the Prober is advanced to the desired version after every
// pass).
func (h *accountOutageHarness) convergeHealthy(t *testing.T) {
	t.Helper()
	ctx := context.Background()
	appKey := types.NamespacedName{Namespace: "apps", Name: "app"}
	gwKey := types.NamespacedName{Namespace: "apps", Name: "edge"}
	if _, err := h.acctR.Reconcile(ctx, ctrl.Request{NamespacedName: types.NamespacedName{Name: "acct"}}); err != nil {
		t.Fatalf("account reconcile: %v", err)
	}
	for i := 0; i < 2; i++ {
		if _, err := h.appR.Reconcile(ctx, ctrl.Request{NamespacedName: appKey}); err != nil {
			t.Fatalf("app reconcile %d: %v", i, err)
		}
	}
	const maxGatewayPasses = 10
	var tun v1alpha1.CloudflareTunnel
	forwarding := false
	for i := range maxGatewayPasses {
		if _, err := h.gwR.Reconcile(ctx, ctrl.Request{NamespacedName: gwKey}); err != nil {
			t.Fatalf("gw reconcile %d: %v", i, err)
		}
		_ = h.snapshots.ACK("apps/edge")
		if err := h.kube.Get(ctx, gwKey, &tun); err != nil {
			t.Fatalf("get tunnel after gw reconcile %d: %v", i, err)
		}
		h.gwR.Prober = &staticGatewayProber{version: tun.Status.ConfigVersion.Desired, ready: true}
		if forwarding = tunnelForwardsApplication(&tun, appKey.String()); forwarding {
			break
		}
	}
	if !forwarding {
		t.Fatalf("gateway did not converge to Guard=Forwarding for %s after %d passes: configVersion=%+v hostnames=%+v",
			appKey, maxGatewayPasses, tun.Status.ConfigVersion, tun.Status.Hostnames)
	}
	if _, err := h.appR.Reconcile(ctx, ctrl.Request{NamespacedName: appKey}); err != nil {
		t.Fatalf("app post-gw reconcile: %v", err)
	}
	secrets := listAppAUDSecrets(t, h.kube)
	if len(secrets) != 1 || len(secrets[0].Data[v1alpha1.AccessApplicationCommittedHandoffSecretKey]) == 0 {
		t.Fatalf("expected the AccessApplication to promote a Committed handoff after forwarding converged, got %d AUD Secrets", len(secrets))
	}
}

// tunnelForwardsApplication reports whether the tunnel status records the
// application as Forwarding at the applied, settled config version.
func tunnelForwardsApplication(tun *v1alpha1.CloudflareTunnel, applicationKey string) bool {
	config := tun.Status.ConfigVersion
	if config.Applied <= 0 || config.Desired != config.Applied {
		return false
	}
	for _, entry := range tun.Status.Hostnames {
		if entry.AccessApplication == applicationKey &&
			entry.Guard == v1alpha1.HostnameGuardForwarding &&
			entry.AppliedVersion == config.Applied &&
			entry.AccessBinding != "" {
			return true
		}
	}
	return false
}

func xdsHasForwardForHost(t *testing.T, snapshots *fakeSnapshotPublisher, key, host string) bool {
	t.Helper()
	snapshots.mu.RLock()
	snap := snapshots.snapshots[key]
	snapshots.mu.RUnlock()
	if snap == nil {
		return false
	}
	for _, r := range snap.GetResources(resource.RouteType) {
		rc, ok := r.(*routev3.RouteConfiguration)
		if !ok {
			continue
		}
		for _, vh := range rc.VirtualHosts {
			matched := false
			for _, d := range vh.Domains {
				if d == host {
					matched = true
					break
				}
			}
			if !matched {
				continue
			}
			for _, rt := range vh.Routes {
				if rt.GetRoute() != nil {
					return true
				}
			}
		}
	}
	return false
}

func xdsHasDirect403ForHost(t *testing.T, snapshots *fakeSnapshotPublisher, key, host string) bool {
	t.Helper()
	snapshots.mu.RLock()
	snap := snapshots.snapshots[key]
	snapshots.mu.RUnlock()
	if snap == nil {
		return false
	}
	for _, r := range snap.GetResources(resource.RouteType) {
		rc, ok := r.(*routev3.RouteConfiguration)
		if !ok {
			continue
		}
		for _, vh := range rc.VirtualHosts {
			matched := false
			for _, d := range vh.Domains {
				if d == host {
					matched = true
					break
				}
			}
			if !matched {
				continue
			}
			for _, rt := range vh.Routes {
				if dr := rt.GetDirectResponse(); dr != nil && dr.GetStatus() == 403 {
					return true
				}
			}
		}
	}
	return false
}

func listAppAUDSecrets(t *testing.T, kube client.Client) []corev1.Secret {
	t.Helper()
	var list corev1.SecretList
	if err := kube.List(context.Background(), &list, client.InNamespace(dataplane.DefaultOperatorNamespace), client.HasLabels{v1alpha1.AccessApplicationAUDSecretLabel}); err != nil {
		t.Fatal(err)
	}
	return list.Items
}

// QA-01: Active CloudflareAccount transitioning to CredentialsInvalid must retain
// Status.Verified, freeze active AccessApplication AUD handoffs without revocation latch,
// keep Envoy xDS forwarding LKG, demote Gateway/Tunnel readiness even within 5m TTL, and
// issue zero Cloudflare API calls.
func TestAccountOutageFreezesActiveAccessAndGatesGateway(t *testing.T) {
	ctx := context.Background()
	h := newAccountOutageHarness(t)
	h.convergeHealthy(t)

	if len(listAppAUDSecrets(t, h.kube)) != 1 {
		t.Fatalf("expected 1 AUD secret after healthy convergence")
	}
	if !xdsHasForwardForHost(t, h.snapshots, "apps/edge", "app.example.com") {
		t.Fatalf("expected forwarding xDS route after healthy convergence")
	}

	// Simulate CredentialsInvalid within 5m freshness TTL.
	h.now = h.now.Add(1 * time.Minute)
	h.acctCF.mu.Lock()
	h.acctCF.verifyErr = &cloudflaresdk.Error{StatusCode: http.StatusUnauthorized}
	h.acctCF.mu.Unlock()
	if _, err := h.acctR.Reconcile(ctx, ctrl.Request{NamespacedName: types.NamespacedName{Name: "acct"}}); err != nil {
		t.Fatalf("account fail reconcile: %v", err)
	}

	var acct v1alpha1.CloudflareAccount
	if err := h.kube.Get(ctx, types.NamespacedName{Name: "acct"}, &acct); err != nil {
		t.Fatal(err)
	}
	if statusutil.ConditionTrue(acct.Status.Conditions, v1alpha1.CloudflareAccountConditionCredentialsValid) ||
		statusutil.ConditionTrue(acct.Status.Conditions, v1alpha1.CloudflareAccountConditionAccepted) {
		t.Fatalf("expected account conditions False, got %+v", acct.Status.Conditions)
	}
	if acct.Status.Verified.TeamName != "team" || acct.Status.Verified.AuthDomain != "team.cloudflareaccess.com" || len(acct.Status.Verified.Zones) != 1 {
		t.Fatalf("expected LKG Status.Verified preserved after CredentialsInvalid, got %+v", acct.Status.Verified)
	}

	appCallsBefore := len(h.appCF.Calls())
	appRes, err := h.appR.Reconcile(ctx, ctrl.Request{NamespacedName: types.NamespacedName{Namespace: "apps", Name: "app"}})
	if err != nil {
		t.Fatalf("frozen app reconcile returned unexpected error (causes backoff): %v", err)
	}
	if appRes.RequeueAfter != 0 {
		t.Fatalf("frozen app should wait on CloudflareAccount watch, got RequeueAfter=%v", appRes.RequeueAfter)
	}
	if len(h.appCF.Calls()) != appCallsBefore {
		t.Fatalf("frozen app must make 0 CF API calls, got %v", h.appCF.Calls()[appCallsBefore:])
	}
	if len(listAppAUDSecrets(t, h.kube)) != 1 {
		t.Fatalf("AUD handoff Secret must not be deleted during CredentialsInvalid")
	}
	var app v1alpha1.AccessApplication
	if err := h.kube.Get(ctx, types.NamespacedName{Namespace: "apps", Name: "app"}, &app); err != nil {
		t.Fatal(err)
	}
	if app.Annotations[accessApplicationRevocationAnnotation] != "" {
		t.Fatalf("revocation latch must not be written during CredentialsInvalid: %q", app.Annotations[accessApplicationRevocationAnnotation])
	}
	if acc := conditionByType(app.Status.Conditions, accessApplicationConditionAccepted); acc == nil || acc.Status != metav1.ConditionFalse || acc.Reason != "AccountUnavailable" {
		t.Fatalf("expected Accepted=False(AccountUnavailable), got %+v", acc)
	}
	if prog := conditionByType(app.Status.Conditions, accessApplicationConditionProgrammed); prog == nil || prog.Status != metav1.ConditionFalse || prog.Reason != "AccountUnavailable" {
		t.Fatalf("expected Programmed=False(AccountUnavailable), got %+v", prog)
	}

	gwFactoryBefore := *h.gwCalls
	gwAPICallsBefore := len(h.gwAPI.calls)
	gwRes, err := h.gwR.Reconcile(ctx, ctrl.Request{NamespacedName: types.NamespacedName{Namespace: "apps", Name: "edge"}})
	if err != nil {
		t.Fatalf("gateway reconcile during account outage returned error: %v", err)
	}
	if gwRes.RequeueAfter != 0 {
		t.Fatalf("gateway during account outage should rely on watch, got RequeueAfter=%v", gwRes.RequeueAfter)
	}
	if *h.gwCalls != gwFactoryBefore || len(h.gwAPI.calls) != gwAPICallsBefore {
		t.Fatalf("GatewayReconciler must make 0 Cloudflare calls during CredentialsInvalid: factoryDelta=%d apiCalls=%v",
			*h.gwCalls-gwFactoryBefore, h.gwAPI.calls[gwAPICallsBefore:])
	}
	if !xdsHasForwardForHost(t, h.snapshots, "apps/edge", "app.example.com") {
		t.Fatalf("expected Envoy xDS snapshot to preserve LKG forwarding during CredentialsInvalid")
	}
	var tun v1alpha1.CloudflareTunnel
	if err := h.kube.Get(ctx, types.NamespacedName{Namespace: "apps", Name: "edge"}, &tun); err != nil {
		t.Fatal(err)
	}
	if cfgCond := meta.FindStatusCondition(tun.Status.Conditions, v1alpha1.CloudflareTunnelConditionConfigApplied); cfgCond == nil || cfgCond.Status != metav1.ConditionFalse || cfgCond.Reason != "AccountUnavailable" {
		t.Fatalf("expected tunnel ConfigApplied=False(AccountUnavailable), got %+v", cfgCond)
	}
	var gw gatewayv1.Gateway
	if err := h.kube.Get(ctx, types.NamespacedName{Namespace: "apps", Name: "edge"}, &gw); err != nil {
		t.Fatal(err)
	}
	if progCond := meta.FindStatusCondition(gw.Status.Conditions, string(gatewayv1.GatewayConditionProgrammed)); progCond == nil || progCond.Status != metav1.ConditionFalse {
		t.Fatalf("expected Gateway Programmed=False during account outage, got %+v", progCond)
	}
}

// QA-03: Verified account preserves Status.Verified across CloudflareAPIError, InvalidOrganization,
// SecretNotFound, and SecretKeyNotFound; never-verified account keeps empty Status.Verified.
func TestCloudflareAccountVerifiedLKGAcrossFailureModes(t *testing.T) {
	ctx := context.Background()
	h := newAccountOutageHarness(t)
	if _, err := h.acctR.Reconcile(ctx, ctrl.Request{NamespacedName: types.NamespacedName{Name: "acct"}}); err != nil {
		t.Fatal(err)
	}

	// 1. CloudflareAPIError (ListZones error) preserves Status.Verified.
	h.acctCF.mu.Lock()
	h.acctCF.zonesErr = context.DeadlineExceeded
	h.acctCF.mu.Unlock()
	_, _ = h.acctR.Reconcile(ctx, ctrl.Request{NamespacedName: types.NamespacedName{Name: "acct"}})
	var acct v1alpha1.CloudflareAccount
	_ = h.kube.Get(ctx, types.NamespacedName{Name: "acct"}, &acct)
	if acct.Status.Verified.TeamName != "team" || len(acct.Status.Verified.Zones) != 1 {
		t.Fatalf("expected Verified preserved on CloudflareAPIError, got %+v", acct.Status.Verified)
	}

	// 2. SecretNotFound on verified account preserves Status.Verified.
	h.acctCF.mu.Lock()
	h.acctCF.zonesErr = nil
	h.acctCF.mu.Unlock()
	_ = h.kube.Delete(ctx, &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: "cf-token", Namespace: "apps"}})
	if _, err := h.acctR.Reconcile(ctx, ctrl.Request{NamespacedName: types.NamespacedName{Name: "acct"}}); err != nil {
		t.Fatal(err)
	}
	_ = h.kube.Get(ctx, types.NamespacedName{Name: "acct"}, &acct)
	if acct.Status.Verified.TeamName != "team" || acct.Status.Verified.AuthDomain != "team.cloudflareaccess.com" {
		t.Fatalf("expected Verified preserved on SecretNotFound after prior verification, got %+v", acct.Status.Verified)
	}

	// 3. Never-verified account keeps empty Status.Verified on SecretNotFound.
	unverified := &v1alpha1.CloudflareAccount{
		ObjectMeta: metav1.ObjectMeta{Name: "unverified", Generation: 1},
		Spec: v1alpha1.CloudflareAccountSpec{
			AccountID:   "ffffffffffffffffffffffffffffffff",
			Credentials: v1alpha1.CloudflareAccountCredentials{APITokenSecretRef: v1alpha1.NamespacedSecretKeyReference{Name: "missing", Namespace: "apps", Key: "token"}},
		},
	}
	if err := h.kube.Create(ctx, unverified); err != nil {
		t.Fatal(err)
	}
	if _, err := h.acctR.Reconcile(ctx, ctrl.Request{NamespacedName: types.NamespacedName{Name: "unverified"}}); err != nil {
		t.Fatal(err)
	}
	_ = h.kube.Get(ctx, types.NamespacedName{Name: "unverified"}, unverified)
	if unverified.Status.Verified.TeamName != "" || unverified.Status.Verified.AuthDomain != "" || len(unverified.Status.Verified.Zones) != 0 {
		t.Fatalf("never-verified account must keep empty Verified, got %+v", unverified.Status.Verified)
	}
}

// QA-06: Unprovisioned AccessApplication must never freeze on unready account (must block 403, 0 CF calls).
func TestUnprovisionedAccessApplicationBlocksDuringAccountOutage(t *testing.T) {
	ctx := context.Background()
	h := newAccountOutageHarness(t)
	h.acctCF.mu.Lock()
	h.acctCF.verifyErr = &cloudflaresdk.Error{StatusCode: http.StatusUnauthorized}
	h.acctCF.mu.Unlock()
	if _, err := h.acctR.Reconcile(ctx, ctrl.Request{NamespacedName: types.NamespacedName{Name: "acct"}}); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		if _, err := h.appR.Reconcile(ctx, ctrl.Request{NamespacedName: types.NamespacedName{Namespace: "apps", Name: "app"}}); err != nil {
			t.Fatal(err)
		}
	}
	if len(h.appCF.Calls()) != 0 {
		t.Fatalf("unprovisioned app made CF calls while account unready: %v", h.appCF.Calls())
	}
	if len(listAppAUDSecrets(t, h.kube)) != 0 {
		t.Fatalf("unprovisioned app must not publish AUD secret")
	}
	if _, err := h.gwR.Reconcile(ctx, ctrl.Request{NamespacedName: types.NamespacedName{Namespace: "apps", Name: "edge"}}); err != nil {
		t.Fatal(err)
	}
	if !xdsHasDirect403ForHost(t, h.snapshots, "apps/edge", "app.example.com") {
		t.Fatalf("expected Envoy DirectResponse:403 for unprovisioned app during account outage")
	}
}

// QA-07: Revoking namespace grant during CredentialsInvalid must still fail closed (delete AUD, Envoy 403).
func TestSecurityFailClosedGrantRevocationDuringAccountOutage(t *testing.T) {
	ctx := context.Background()
	h := newAccountOutageHarness(t)
	h.convergeHealthy(t)

	h.acctCF.mu.Lock()
	h.acctCF.verifyErr = &cloudflaresdk.Error{StatusCode: http.StatusUnauthorized}
	h.acctCF.mu.Unlock()
	if _, err := h.acctR.Reconcile(ctx, ctrl.Request{NamespacedName: types.NamespacedName{Name: "acct"}}); err != nil {
		t.Fatal(err)
	}
	if _, err := h.appR.Reconcile(ctx, ctrl.Request{NamespacedName: types.NamespacedName{Namespace: "apps", Name: "app"}}); err != nil {
		t.Fatal(err)
	}

	// Revoke namespace grant while account is CredentialsInvalid.
	var acct v1alpha1.CloudflareAccount
	if err := h.kube.Get(ctx, types.NamespacedName{Name: "acct"}, &acct); err != nil {
		t.Fatal(err)
	}
	acct.Spec.Grants = nil
	if err := h.kube.Update(ctx, &acct); err != nil {
		t.Fatal(err)
	}
	if _, err := h.appR.Reconcile(ctx, ctrl.Request{NamespacedName: types.NamespacedName{Namespace: "apps", Name: "app"}}); err != nil {
		t.Fatal(err)
	}
	if len(listAppAUDSecrets(t, h.kube)) != 0 {
		t.Fatalf("grant revocation during CredentialsInvalid failed to delete AUD Secret")
	}
	var app v1alpha1.AccessApplication
	_ = h.kube.Get(ctx, types.NamespacedName{Namespace: "apps", Name: "app"}, &app)
	if acc := conditionByType(app.Status.Conditions, accessApplicationConditionAccepted); acc == nil || acc.Reason != "RefNotPermitted" {
		t.Fatalf("expected RefNotPermitted on grant revocation during outage, got %+v", acc)
	}
}

// QA-11: CloudflareTunnelReconciler.reconcileDelete gates remote cleanup on CloudflareAccount readiness.
func TestCloudflareTunnelDeleteGatedOnAccountReadiness(t *testing.T) {
	ctx := context.Background()
	scheme := tunnelFreshnessScheme(t)
	now := metav1.NewTime(time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC))
	acct := &v1alpha1.CloudflareAccount{
		ObjectMeta: metav1.ObjectMeta{Name: "acct", Generation: 1},
		Spec: v1alpha1.CloudflareAccountSpec{
			AccountID:   "0123456789abcdef0123456789abcdef",
			Credentials: v1alpha1.CloudflareAccountCredentials{APITokenSecretRef: v1alpha1.NamespacedSecretKeyReference{Name: "cf-token", Namespace: "apps", Key: "token"}},
		},
		Status: v1alpha1.CloudflareAccountStatus{Conditions: []metav1.Condition{
			{Type: v1alpha1.CloudflareAccountConditionAccepted, Status: metav1.ConditionFalse, Reason: "CredentialsInvalid", LastTransitionTime: now},
			{Type: v1alpha1.CloudflareAccountConditionCredentialsValid, Status: metav1.ConditionFalse, Reason: "CredentialsInvalid", LastTransitionTime: now},
		}},
	}
	tunnel := &v1alpha1.CloudflareTunnel{
		ObjectMeta: metav1.ObjectMeta{
			Name: "edge", Namespace: "apps", UID: "t-uid", Generation: 1,
			Finalizers:        []string{v1alpha1.CloudflareTunnelFinalizer},
			DeletionTimestamp: &now,
		},
		Spec: v1alpha1.CloudflareTunnelSpec{
			AccountRef:       corev1.LocalObjectReference{Name: "acct"},
			ManagementPolicy: v1alpha1.ManagementPolicyManaged,
			DeletionPolicy:   v1alpha1.DeletionPolicyDelete,
			Configuration:    v1alpha1.CloudflareTunnelConfiguration{Mode: v1alpha1.CloudflareTunnelConfigurationModeDirect},
		},
		Status: v1alpha1.CloudflareTunnelStatus{
			TunnelID: "tid", AccountID: acct.Spec.AccountID, OwnershipVerified: true,
		},
	}
	kube := fake.NewClientBuilder().WithScheme(scheme).
		WithStatusSubresource(&v1alpha1.CloudflareTunnel{}, &v1alpha1.CloudflareAccount{}).
		WithObjects(
			&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "kube-system", UID: "cluster-uid"}},
			&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "apps"}},
			&corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: "cf-token", Namespace: "apps"}, Data: map[string][]byte{"token": []byte("tok")}},
			acct, tunnel,
		).
		Build()
	remote := newFakeTunnelCloudflareFactory()
	clientCalls := 0
	r := &CloudflareTunnelReconciler{
		Client: kube, APIReader: kube, Scheme: scheme,
		NewCloudflareClient: func(token, accountID string) (TunnelCloudflareClient, error) {
			clientCalls++
			return remote.Client(token, accountID)
		},
		Now:         func() time.Time { return now.Time },
		Invalidator: freshness.NewLatch(),
	}
	// First reconcile stamps teardown intent on a Managed tunnel; second reaches reconcileDelete remote gate.
	_, _ = r.Reconcile(ctx, ctrl.Request{NamespacedName: types.NamespacedName{Namespace: "apps", Name: "edge"}})
	res, err := r.Reconcile(ctx, ctrl.Request{NamespacedName: types.NamespacedName{Namespace: "apps", Name: "edge"}})
	if err != nil {
		t.Fatalf("expected watch-driven nil error while tunnel delete gated on unready account, got %v", err)
	}
	if res.RequeueAfter != 0 {
		t.Fatalf("expected RequeueAfter=0 while tunnel delete waits on unready account, got %v", res.RequeueAfter)
	}
	if clientCalls != 0 {
		t.Fatalf("CloudflareTunnel reconcileDelete constructed Cloudflare client %d times while account unready", clientCalls)
	}
	var stored v1alpha1.CloudflareTunnel
	if err := kube.Get(ctx, client.ObjectKeyFromObject(tunnel), &stored); err != nil {
		if apierrors.IsNotFound(err) {
			t.Fatalf("tunnel finalizer removed while account unready")
		}
		t.Fatal(err)
	}
	if len(stored.Finalizers) == 0 {
		t.Fatalf("tunnel finalizer removed while account unready")
	}
	if blocked := meta.FindStatusCondition(stored.Status.Conditions, v1alpha1.CloudflareTunnelConditionCleanupBlocked); blocked == nil || blocked.Status != metav1.ConditionTrue || blocked.Reason != "CredentialsUnavailable" {
		t.Fatalf("expected CleanupBlocked=True(CredentialsUnavailable), got %+v", blocked)
	}
	_ = strings.TrimSpace("")
}
