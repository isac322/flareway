/*
Copyright 2026 The Flareway Authors.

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
	"sync/atomic"
	"testing"
	"time"

	ginkgo "github.com/onsi/ginkgo/v2"
	gomega "github.com/onsi/gomega"
	"github.com/go-logr/logr"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	fakeclient "sigs.k8s.io/controller-runtime/pkg/client/fake"
	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"

	v1alpha1 "github.com/isac322/flareway/api/v1alpha1"
	flarecloudflare "github.com/isac322/flareway/internal/cloudflare"
	"github.com/isac322/flareway/internal/dataplane"
	"github.com/isac322/flareway/internal/freshness"
	"github.com/isac322/flareway/internal/gatewayapi"
	"github.com/isac322/flareway/test/cfstub"
)

var wave3cCounter atomic.Uint64

var _ = ginkgo.Describe("Wave 3C acyclic teardown DAG", func() {
	ginkgo.It("deletes Gateway, Tunnel, Access, PrivateNetwork, and CloudflareAccount simultaneously without deadlock", func() {
		id := wave3cCounter.Add(1)
		nsName := fmt.Sprintf("wave3c-dag-%d", id)
		accountName := fmt.Sprintf("wave3c-acct-%d", id)
		configName := fmt.Sprintf("wave3c-cfg-%d", id)
		className := fmt.Sprintf("wave3c-class-%d", id)
		gwName := fmt.Sprintf("wave3c-gw-%d", id)
		tunnelName := gwName
		host := fmt.Sprintf("dag-%d.example.test", id)

		testTunnelCloudflare.Reset()
		testAccessCloudflare.Reset()
		testResourceAccessCloudflare.reset()
		testPrivateNetworkCloudflare.reset()
		testAccountCloudflare.reset()
		testAccountCloudflare.mu.Lock()
		testAccountCloudflare.zones = []flarecloudflare.Zone{{ID: "zone-example", Name: "example.test"}}
		testAccountCloudflare.organization = flarecloudflare.Organization{AuthDomain: "team.cloudflareaccess.com", Name: "team"}
		testAccountCloudflare.mu.Unlock()

		ensureSystemNamespace(dataplane.DefaultOperatorNamespace)
		gomega.Expect(testClient.Create(testContext, &corev1.Namespace{
			ObjectMeta: metav1.ObjectMeta{
				Name:   nsName,
				Labels: map[string]string{"wave3c": nsName, "kubernetes.io/metadata.name": nsName},
			},
		})).To(gomega.Succeed())
		ginkgo.DeferCleanup(func() {
			forceDeleteTunnelNamespace(nsName)
		})

		credSecretName := "cf-token-" + nsName
		credSecret := &corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{Name: credSecretName, Namespace: dataplane.DefaultOperatorNamespace},
			Data:       map[string][]byte{"token": []byte("api-token")},
		}
		gomega.Expect(testClient.Create(testContext, credSecret)).To(gomega.Succeed())
		ginkgo.DeferCleanup(func() {
			_ = client.IgnoreNotFound(testClient.Delete(context.Background(), credSecret))
		})

		account := &v1alpha1.CloudflareAccount{
			ObjectMeta: metav1.ObjectMeta{Name: accountName},
			Spec: v1alpha1.CloudflareAccountSpec{
				AccountID: fmt.Sprintf("%032x", id+1000),
				Credentials: v1alpha1.CloudflareAccountCredentials{
					APITokenSecretRef: v1alpha1.NamespacedSecretKeyReference{Name: credSecretName, Namespace: dataplane.DefaultOperatorNamespace, Key: "token"},
				},
				Grants: []v1alpha1.CloudflareAccountGrant{{
					NamespaceSelector: metav1.LabelSelector{MatchLabels: map[string]string{"wave3c": nsName}},
					Hostnames:         []string{"*.example.test"},
					Zones:             []string{"example.test"},
					Exposures:         []v1alpha1.Exposure{v1alpha1.ExposurePublic, v1alpha1.ExposurePrivate},
					AccessPolicyRefs:  v1alpha1.GrantPermissionAllowed,
					PlatformObjects:   v1alpha1.GrantPermissionAllowed,
					PrivateRoutes: &v1alpha1.CloudflarePrivateRouteGrant{
						NetworkRouteSelector:  &metav1.LabelSelector{},
						HostnameRouteSelector: &metav1.LabelSelector{},
					},
					Backends: &v1alpha1.CloudflareBackendGrant{
						Namespaces: v1alpha1.BackendNamespaceSame,
						Kinds:      []v1alpha1.BackendKind{v1alpha1.BackendKindService},
					},
				}},
			},
		}
		gomega.Expect(testClient.Create(testContext, account)).To(gomega.Succeed())
		ginkgo.DeferCleanup(func() {
			var cur v1alpha1.CloudflareAccount
			if err := testClient.Get(testContext, types.NamespacedName{Name: accountName}, &cur); err == nil {
				clearFinalizers(testContext, &cur)
				_ = client.IgnoreNotFound(testClient.Delete(testContext, &cur))
			}
		})
		waitForCloudflareAccountReady(testContext, accountName)

		token := &v1alpha1.ServiceToken{
			ObjectMeta: metav1.ObjectMeta{Name: "svc-token", Namespace: nsName},
			Spec: v1alpha1.ServiceTokenSpec{
				AccountRef:       corev1.LocalObjectReference{Name: accountName},
				Name:             "wave3c-svc-" + nsName,
				Enabled:          true,
				Duration:         "8760h",
				SecretRef:        corev1.LocalObjectReference{Name: "svc-token-secret"},
				Rotation:         v1alpha1.ServiceTokenRotationSpec{Mode: v1alpha1.ServiceTokenRotationManual, GraceDuration: "24h"},
				ManagementPolicy: v1alpha1.ManagementPolicyManaged,
			},
		}
		gomega.Expect(testClient.Create(testContext, token)).To(gomega.Succeed())
		gomega.Eventually(func(g gomega.Gomega) {
			var cur v1alpha1.ServiceToken
			g.Expect(testAPIReader.Get(testContext, client.ObjectKeyFromObject(token), &cur)).To(gomega.Succeed())
			g.Expect(cur.Status.TokenID).NotTo(gomega.BeEmpty(), "ServiceToken conditions: %#v", cur.Status.Conditions)
			g.Expect(cur.Status.OwnershipVerified).To(gomega.BeTrue())
		}).WithTimeout(15 * time.Second).WithPolling(25 * time.Millisecond).Should(gomega.Succeed())

		group := &v1alpha1.AccessGroup{
			ObjectMeta: metav1.ObjectMeta{Name: "grp", Namespace: nsName},
			Spec: v1alpha1.AccessGroupSpec{
				AccountRef: corev1.LocalObjectReference{Name: accountName},
				Name:       "wave3c-grp-" + nsName,
				Include: []v1alpha1.AccessRule{{
					ServiceToken: &v1alpha1.AccessServiceTokenRule{
						TokenRef: v1alpha1.AccessObjectReference{Name: token.Name},
					},
				}},
				ManagementPolicy: v1alpha1.ManagementPolicyManaged,
				DeletionPolicy:   v1alpha1.DeletionPolicyDelete,
			},
		}
		gomega.Expect(testClient.Create(testContext, group)).To(gomega.Succeed())
		gomega.Eventually(func(g gomega.Gomega) {
			var cur v1alpha1.AccessGroup
			g.Expect(testAPIReader.Get(testContext, client.ObjectKeyFromObject(group), &cur)).To(gomega.Succeed())
			g.Expect(cur.Status.GroupID).NotTo(gomega.BeEmpty())
			g.Expect(cur.Status.OwnershipVerified).To(gomega.BeTrue())
		}).WithTimeout(15 * time.Second).WithPolling(25 * time.Millisecond).Should(gomega.Succeed())

		policy := &v1alpha1.AccessPolicy{
			ObjectMeta: metav1.ObjectMeta{Name: "pol", Namespace: nsName},
			Spec: v1alpha1.AccessPolicySpec{
				AccountRef: corev1.LocalObjectReference{Name: accountName},
				Name:       "wave3c-pol-" + nsName,
				Decision:   v1alpha1.AccessPolicyDecisionAllow,
				Include: []v1alpha1.AccessRule{{
					Group: &v1alpha1.AccessGroupRule{
						GroupRef: v1alpha1.AccessObjectReference{Name: group.Name},
					},
				}},
				ManagementPolicy: v1alpha1.ManagementPolicyManaged,
				DeletionPolicy:   v1alpha1.DeletionPolicyDelete,
			},
		}
		gomega.Expect(testClient.Create(testContext, policy)).To(gomega.Succeed())
		gomega.Eventually(func(g gomega.Gomega) {
			var cur v1alpha1.AccessPolicy
			g.Expect(testAPIReader.Get(testContext, client.ObjectKeyFromObject(policy), &cur)).To(gomega.Succeed())
			g.Expect(cur.Status.PolicyID).NotTo(gomega.BeEmpty())
			g.Expect(cur.Status.OwnershipVerified).To(gomega.BeTrue())
		}).WithTimeout(15 * time.Second).WithPolling(25 * time.Millisecond).Should(gomega.Succeed())

		cfg := &v1alpha1.GatewayClassConfig{
			ObjectMeta: metav1.ObjectMeta{Name: configName},
			Spec:       v1alpha1.GatewayClassConfigSpec{AccountRef: &corev1.LocalObjectReference{Name: accountName}},
		}
		gomega.Expect(testClient.Create(testContext, cfg)).To(gomega.Succeed())
		ginkgo.DeferCleanup(func() { _ = client.IgnoreNotFound(testClient.Delete(testContext, cfg)) })

		gwClass := &gatewayv1.GatewayClass{
			ObjectMeta: metav1.ObjectMeta{Name: className},
			Spec: gatewayv1.GatewayClassSpec{
				ControllerName: gatewayapi.ControllerName,
				ParametersRef: &gatewayv1.ParametersReference{
					Group: v1alpha1.Group, Kind: "GatewayClassConfig", Name: configName,
				},
			},
		}
		gomega.Expect(testClient.Create(testContext, gwClass)).To(gomega.Succeed())
		ginkgo.DeferCleanup(func() { _ = client.IgnoreNotFound(testClient.Delete(testContext, gwClass)) })

		tunnel := &v1alpha1.CloudflareTunnel{
			ObjectMeta: metav1.ObjectMeta{Name: tunnelName, Namespace: nsName},
			Spec: v1alpha1.CloudflareTunnelSpec{
				AccountRef:       corev1.LocalObjectReference{Name: accountName},
				Tunnel:           v1alpha1.CloudflareTunnelRemoteSpec{Name: "remote-" + nsName},
				ManagementPolicy: v1alpha1.ManagementPolicyManaged,
				DeletionPolicy:   v1alpha1.DeletionPolicyDelete,
				DNS:              v1alpha1.CloudflareTunnelDNSConfig{Mode: v1alpha1.DNSModeManaged},
			},
		}
		gomega.Expect(testClient.Create(testContext, tunnel)).To(gomega.Succeed())

		gwHost := gatewayv1.Hostname(host)
		gateway := &gatewayv1.Gateway{
			ObjectMeta: metav1.ObjectMeta{Name: gwName, Namespace: nsName},
			Spec: gatewayv1.GatewaySpec{
				GatewayClassName: gatewayv1.ObjectName(className),
				Listeners:        []gatewayv1.Listener{{Name: "public", Protocol: gatewayv1.HTTPProtocolType, Port: 80, Hostname: &gwHost}},
				Infrastructure: &gatewayv1.GatewayInfrastructure{
					ParametersRef: &gatewayv1.LocalParametersReference{Group: v1alpha1.Group, Kind: "CloudflareTunnel", Name: tunnelName},
				},
			},
		}
		gomega.Expect(testClient.Create(testContext, gateway)).To(gomega.Succeed())

		gomega.Expect(testClient.Create(testContext, &corev1.Service{
			ObjectMeta: metav1.ObjectMeta{Name: "backend", Namespace: nsName},
			Spec:       corev1.ServiceSpec{Ports: []corev1.ServicePort{{Name: "http", Port: 8080}}},
		})).To(gomega.Succeed())
		secName := gatewayv1.SectionName("public")
		port := gatewayv1.PortNumber(8080)
		route := &gatewayv1.HTTPRoute{
			ObjectMeta: metav1.ObjectMeta{Name: "web", Namespace: nsName},
			Spec: gatewayv1.HTTPRouteSpec{
				CommonRouteSpec: gatewayv1.CommonRouteSpec{
					ParentRefs: []gatewayv1.ParentReference{{Name: gatewayv1.ObjectName(gwName), SectionName: &secName}},
				},
				Rules: []gatewayv1.HTTPRouteRule{{
					BackendRefs: []gatewayv1.HTTPBackendRef{{BackendRef: gatewayv1.BackendRef{
						BackendObjectReference: gatewayv1.BackendObjectReference{Name: "backend", Port: &port},
					}}},
				}},
			},
		}
		gomega.Expect(testClient.Create(testContext, route)).To(gomega.Succeed())

		application := &v1alpha1.AccessApplication{
			ObjectMeta: metav1.ObjectMeta{Name: "app", Namespace: nsName},
			Spec: v1alpha1.AccessApplicationSpec{
				AccountRef:       corev1.LocalObjectReference{Name: accountName},
				TargetRefs:       []gatewayv1.LocalPolicyTargetReferenceWithSectionName{{LocalPolicyTargetReference: gatewayv1.LocalPolicyTargetReference{Group: "gateway.networking.k8s.io", Kind: "Gateway", Name: gatewayv1.ObjectName(gwName)}, SectionName: &secName}},
				Type:             v1alpha1.AccessApplicationTypeSelfHosted,
				SelfHosted:       &v1alpha1.AccessSelfHostedApplicationSpec{},
				Application:      v1alpha1.AccessApplicationSettings{Name: "wave3c-app-" + nsName},
				Policies:         []v1alpha1.AccessApplicationPolicyReference{{PolicyRef: &v1alpha1.NamespacedLocalObjectReference{Name: policy.Name}}},
				ManagementPolicy: v1alpha1.ManagementPolicyManaged,
				DeletionPolicy:   v1alpha1.DeletionPolicyDelete,
			},
		}
		gomega.Expect(testClient.Create(testContext, application)).To(gomega.Succeed())

		vnet := &v1alpha1.VirtualNetwork{
			ObjectMeta: metav1.ObjectMeta{Name: "vnet", Namespace: nsName},
			Spec: v1alpha1.VirtualNetworkSpec{
				AccountRef: corev1.LocalObjectReference{Name: accountName},
				Name:       "wave3c-vnet-" + nsName,
			},
		}
		gomega.Expect(testClient.Create(testContext, vnet)).To(gomega.Succeed())
		gomega.Eventually(func(g gomega.Gomega) {
			var t v1alpha1.CloudflareTunnel
			g.Expect(testAPIReader.Get(testContext, client.ObjectKeyFromObject(tunnel), &t)).To(gomega.Succeed())
			g.Expect(t.Status.TunnelID).NotTo(gomega.BeEmpty())
			g.Expect(t.Status.OwnershipVerified).To(gomega.BeTrue())
			g.Expect(t.Status.DNSRecords).NotTo(gomega.BeEmpty())

			var v v1alpha1.VirtualNetwork
			g.Expect(testAPIReader.Get(testContext, client.ObjectKeyFromObject(vnet), &v)).To(gomega.Succeed())
			g.Expect(v.Status.VirtualNetworkID).NotTo(gomega.BeEmpty())
		}).WithTimeout(20 * time.Second).WithPolling(25 * time.Millisecond).Should(gomega.Succeed())

		netRoute := &v1alpha1.NetworkRoute{
			ObjectMeta: metav1.ObjectMeta{Name: "net-route", Namespace: nsName},
			Spec: v1alpha1.NetworkRouteSpec{
				AccountRef:        corev1.LocalObjectReference{Name: accountName},
				Network:           "10.88.0.0/16",
				TunnelRef:         v1alpha1.TunnelReference{Name: tunnelName},
				VirtualNetworkRef: &corev1.LocalObjectReference{Name: vnet.Name},
			},
		}
		hostRoute := &v1alpha1.HostnameRoute{
			ObjectMeta: metav1.ObjectMeta{Name: "host-route", Namespace: nsName},
			Spec: v1alpha1.HostnameRouteSpec{
				AccountRef: corev1.LocalObjectReference{Name: accountName},
				Hostname:   "internal-" + host,
				TunnelRef:  v1alpha1.TunnelReference{Name: tunnelName},
			},
		}
		gomega.Expect(testClient.Create(testContext, netRoute)).To(gomega.Succeed())
		gomega.Expect(testClient.Create(testContext, hostRoute)).To(gomega.Succeed())

		var remoteAppID, remoteTunnelID string
		gomega.Eventually(func(g gomega.Gomega) {
			var curApp v1alpha1.AccessApplication
			g.Expect(testAPIReader.Get(testContext, client.ObjectKeyFromObject(application), &curApp)).To(gomega.Succeed())
			g.Expect(curApp.Status.ApplicationID).NotTo(gomega.BeEmpty())
			g.Expect(curApp.Status.OwnershipVerified).To(gomega.BeTrue())
			remoteAppID = curApp.Status.ApplicationID

			var curTun v1alpha1.CloudflareTunnel
			g.Expect(testAPIReader.Get(testContext, client.ObjectKeyFromObject(tunnel), &curTun)).To(gomega.Succeed())
			remoteTunnelID = curTun.Status.TunnelID

			var curNR v1alpha1.NetworkRoute
			g.Expect(testAPIReader.Get(testContext, client.ObjectKeyFromObject(netRoute), &curNR)).To(gomega.Succeed())
			g.Expect(curNR.Status.RouteID).NotTo(gomega.BeEmpty())

			var curHR v1alpha1.HostnameRoute
			g.Expect(testAPIReader.Get(testContext, client.ObjectKeyFromObject(hostRoute), &curHR)).To(gomega.Succeed())
			g.Expect(curHR.Status.RouteID).NotTo(gomega.BeEmpty())
		}).WithTimeout(20 * time.Second).WithPolling(25 * time.Millisecond).Should(gomega.Succeed())

		// Record active Forwarding claim + baseline on the tunnel so simultaneous deletion
		// exercises the exact 3-way circular deadlock condition solved in Wave 3C.
		var curTun v1alpha1.CloudflareTunnel
		gomega.Expect(testAPIReader.Get(testContext, client.ObjectKeyFromObject(tunnel), &curTun)).To(gomega.Succeed())
		gomega.Expect(applyGatewayTunnelStatus(&curTun, nil, []v1alpha1.CloudflareTunnelHostnameStatus{{
			Hostname:          host,
			ProtectionDomain:  "public:" + host,
			AccessApplication: nsName + "/app",
			Guard:             v1alpha1.HostnameGuardForwarding,
			AppliedVersion:    2,
		}})).To(gomega.Succeed())
		testTunnelCloudflare.mu.Lock()
		testTunnelCloudflare.connections[remoteTunnelID] = []flarecloudflare.TunnelConnector{{
			ID: "conn-1", Connections: []flarecloudflare.TunnelConnection{{ID: "c1", ClientID: "edge-1"}},
		}}
		testTunnelCloudflare.mu.Unlock()

		// Delete EVERYTHING at once (namespace-wide simultaneous teardown order).
		for _, obj := range []client.Object{
			account, gateway, route, tunnel, application, policy, group, token,
			netRoute, hostRoute, vnet,
		} {
			gomega.Expect(testClient.Delete(testContext, obj)).To(gomega.Succeed())
		}

		// CloudflareAccount remains Terminating while dependents still finish remote cleanup.
		var midAcct v1alpha1.CloudflareAccount
		gomega.Expect(testAPIReader.Get(testContext, types.NamespacedName{Name: accountName}, &midAcct)).To(gomega.Succeed())
		gomega.Expect(midAcct.DeletionTimestamp.IsZero()).To(gomega.BeFalse())

		// Every CR including CloudflareAccount must terminate cleanly with no deadlock.
		gomega.Eventually(func(g gomega.Gomega) {
			for _, check := range []client.Object{
				&gatewayv1.Gateway{ObjectMeta: metav1.ObjectMeta{Name: gwName, Namespace: nsName}},
				&v1alpha1.CloudflareTunnel{ObjectMeta: metav1.ObjectMeta{Name: tunnelName, Namespace: nsName}},
				&v1alpha1.AccessApplication{ObjectMeta: metav1.ObjectMeta{Name: "app", Namespace: nsName}},
				&v1alpha1.AccessPolicy{ObjectMeta: metav1.ObjectMeta{Name: policy.Name, Namespace: nsName}},
				&v1alpha1.AccessGroup{ObjectMeta: metav1.ObjectMeta{Name: group.Name, Namespace: nsName}},
				&v1alpha1.ServiceToken{ObjectMeta: metav1.ObjectMeta{Name: token.Name, Namespace: nsName}},
				&v1alpha1.NetworkRoute{ObjectMeta: metav1.ObjectMeta{Name: netRoute.Name, Namespace: nsName}},
				&v1alpha1.HostnameRoute{ObjectMeta: metav1.ObjectMeta{Name: hostRoute.Name, Namespace: nsName}},
				&v1alpha1.VirtualNetwork{ObjectMeta: metav1.ObjectMeta{Name: vnet.Name, Namespace: nsName}},
				&v1alpha1.CloudflareAccount{ObjectMeta: metav1.ObjectMeta{Name: accountName}},
			} {
				err := testAPIReader.Get(testContext, client.ObjectKeyFromObject(check), check)
				if !apierrors.IsNotFound(err) {
					var tun v1alpha1.CloudflareTunnel
					_ = testAPIReader.Get(testContext, types.NamespacedName{Name: tunnelName, Namespace: nsName}, &tun)
					var app v1alpha1.AccessApplication
					_ = testAPIReader.Get(testContext, types.NamespacedName{Name: "app", Namespace: nsName}, &app)
					g.Expect(apierrors.IsNotFound(err)).To(gomega.BeTrue(), "object %T %s/%s not deleted yet: err=%v tunCond=%#v tunFin=%v appCond=%#v appFin=%v", check, check.GetNamespace(), check.GetName(), err, tun.Status.Conditions, tun.Finalizers, app.Status.Conditions, app.Finalizers)
				}
			}
		}).WithTimeout(30 * time.Second).WithPolling(50 * time.Millisecond).Should(gomega.Succeed())

		gomega.Expect(testTunnelCloudflare.HasTunnel(remoteTunnelID)).To(gomega.BeFalse())
		gomega.Expect(testAccessCloudflare.Has(remoteAppID)).To(gomega.BeFalse())
		gomega.Expect(testAccessCloudflare.Calls()).To(gomega.ContainElement("Revoke:" + remoteAppID))
		tunnelCalls := testTunnelCloudflare.Calls()
		gomega.Expect(tunnelCalls).To(gomega.ContainElements("DeleteDNSRecord", "EvictTunnelConnections", "DeleteTunnel"))
		testResourceAccessCloudflare.mu.Lock()
		policiesLen := len(testResourceAccessCloudflare.policies)
		groupsLen := len(testResourceAccessCloudflare.groups)
		tokensLen := len(testResourceAccessCloudflare.tokens)
		testResourceAccessCloudflare.mu.Unlock()
		gomega.Expect(policiesLen).To(gomega.Equal(0))
		gomega.Expect(groupsLen).To(gomega.Equal(0))
		gomega.Expect(tokensLen).To(gomega.Equal(0))
	})

	ginkgo.It("completes simultaneous Orphan teardown with zero remote deletes", func() {
		id := wave3cCounter.Add(1)
		nsName := fmt.Sprintf("wave3c-orphan-%d", id)
		accountName := fmt.Sprintf("wave3c-orphan-acct-%d", id)
		configName := fmt.Sprintf("wave3c-orphan-cfg-%d", id)
		className := fmt.Sprintf("wave3c-orphan-class-%d", id)
		gwName := fmt.Sprintf("wave3c-orphan-gw-%d", id)
		tunnelName := gwName
		host := fmt.Sprintf("orphan-%d.example.test", id)

		testTunnelCloudflare.Reset()
		testAccessCloudflare.Reset()
		testResourceAccessCloudflare.reset()
		testAccountCloudflare.reset()
		testAccountCloudflare.mu.Lock()
		testAccountCloudflare.zones = []flarecloudflare.Zone{{ID: "zone-example", Name: "example.test"}}
		testAccountCloudflare.organization = flarecloudflare.Organization{AuthDomain: "team.cloudflareaccess.com", Name: "team"}
		testAccountCloudflare.mu.Unlock()

		ensureSystemNamespace(dataplane.DefaultOperatorNamespace)
		gomega.Expect(testClient.Create(testContext, &corev1.Namespace{
			ObjectMeta: metav1.ObjectMeta{
				Name:   nsName,
				Labels: map[string]string{"wave3c-orphan": nsName, "kubernetes.io/metadata.name": nsName},
			},
		})).To(gomega.Succeed())
		ginkgo.DeferCleanup(func() {
			forceDeleteTunnelNamespace(nsName)
		})

		credSecretName := "cf-token-" + nsName
		credSecret := &corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{Name: credSecretName, Namespace: dataplane.DefaultOperatorNamespace},
			Data:       map[string][]byte{"token": []byte("api-token")},
		}
		gomega.Expect(testClient.Create(testContext, credSecret)).To(gomega.Succeed())
		ginkgo.DeferCleanup(func() {
			_ = client.IgnoreNotFound(testClient.Delete(context.Background(), credSecret))
		})

		account := &v1alpha1.CloudflareAccount{
			ObjectMeta: metav1.ObjectMeta{Name: accountName},
			Spec: v1alpha1.CloudflareAccountSpec{
				AccountID: fmt.Sprintf("%032x", id+2000),
				Credentials: v1alpha1.CloudflareAccountCredentials{
					APITokenSecretRef: v1alpha1.NamespacedSecretKeyReference{Name: credSecretName, Namespace: dataplane.DefaultOperatorNamespace, Key: "token"},
				},
				Grants: []v1alpha1.CloudflareAccountGrant{{
					NamespaceSelector: metav1.LabelSelector{MatchLabels: map[string]string{"wave3c-orphan": nsName}},
					Hostnames:         []string{"*.example.test"},
					Zones:             []string{"example.test"},
					Exposures:         []v1alpha1.Exposure{v1alpha1.ExposurePublic},
					AccessPolicyRefs:  v1alpha1.GrantPermissionAllowed,
					PlatformObjects:   v1alpha1.GrantPermissionAllowed,
				}},
			},
		}
		gomega.Expect(testClient.Create(testContext, account)).To(gomega.Succeed())
		ginkgo.DeferCleanup(func() {
			var cur v1alpha1.CloudflareAccount
			if err := testClient.Get(testContext, types.NamespacedName{Name: accountName}, &cur); err == nil {
				clearFinalizers(testContext, &cur)
				_ = client.IgnoreNotFound(testClient.Delete(testContext, &cur))
			}
		})
		waitForCloudflareAccountReady(testContext, accountName)

		token := &v1alpha1.ServiceToken{
			ObjectMeta: metav1.ObjectMeta{Name: "svc-token", Namespace: nsName},
			Spec: v1alpha1.ServiceTokenSpec{
				AccountRef:       corev1.LocalObjectReference{Name: accountName},
				Name:             "wave3c-orphan-svc-" + nsName,
				Enabled:          true,
				Duration:         "8760h",
				SecretRef:        corev1.LocalObjectReference{Name: "svc-token-secret"},
				Rotation:         v1alpha1.ServiceTokenRotationSpec{Mode: v1alpha1.ServiceTokenRotationManual, GraceDuration: "24h"},
				ManagementPolicy: v1alpha1.ManagementPolicyManaged,
				DeletionPolicy:   v1alpha1.DeletionPolicyOrphan,
			},
		}
		group := &v1alpha1.AccessGroup{
			ObjectMeta: metav1.ObjectMeta{Name: "grp", Namespace: nsName},
			Spec: v1alpha1.AccessGroupSpec{
				AccountRef: corev1.LocalObjectReference{Name: accountName},
				Name:       "wave3c-orphan-grp-" + nsName,
				Include: []v1alpha1.AccessRule{{
					ServiceToken: &v1alpha1.AccessServiceTokenRule{
						TokenRef: v1alpha1.AccessObjectReference{Name: token.Name},
					},
				}},
				ManagementPolicy: v1alpha1.ManagementPolicyManaged,
				DeletionPolicy:   v1alpha1.DeletionPolicyOrphan,
			},
		}
		policy := &v1alpha1.AccessPolicy{
			ObjectMeta: metav1.ObjectMeta{Name: "pol", Namespace: nsName},
			Spec: v1alpha1.AccessPolicySpec{
				AccountRef: corev1.LocalObjectReference{Name: accountName},
				Name:       "wave3c-orphan-pol-" + nsName,
				Decision:   v1alpha1.AccessPolicyDecisionAllow,
				Include: []v1alpha1.AccessRule{{
					Group: &v1alpha1.AccessGroupRule{
						GroupRef: v1alpha1.AccessObjectReference{Name: group.Name},
					},
				}},
				ManagementPolicy: v1alpha1.ManagementPolicyManaged,
				DeletionPolicy:   v1alpha1.DeletionPolicyOrphan,
			},
		}
		gomega.Expect(testClient.Create(testContext, token)).To(gomega.Succeed())
		gomega.Eventually(func(g gomega.Gomega) {
			var cur v1alpha1.ServiceToken
			g.Expect(testAPIReader.Get(testContext, client.ObjectKeyFromObject(token), &cur)).To(gomega.Succeed())
			g.Expect(cur.Status.TokenID).NotTo(gomega.BeEmpty(), "Orphan ServiceToken conditions: %#v", cur.Status.Conditions)
		}).WithTimeout(15 * time.Second).WithPolling(25 * time.Millisecond).Should(gomega.Succeed())
		gomega.Expect(testClient.Create(testContext, group)).To(gomega.Succeed())
		gomega.Eventually(func(g gomega.Gomega) {
			var cur v1alpha1.AccessGroup
			g.Expect(testAPIReader.Get(testContext, client.ObjectKeyFromObject(group), &cur)).To(gomega.Succeed())
			g.Expect(cur.Status.GroupID).NotTo(gomega.BeEmpty())
		}).WithTimeout(15 * time.Second).WithPolling(25 * time.Millisecond).Should(gomega.Succeed())
		gomega.Expect(testClient.Create(testContext, policy)).To(gomega.Succeed())
		gomega.Eventually(func(g gomega.Gomega) {
			var cur v1alpha1.AccessPolicy
			g.Expect(testAPIReader.Get(testContext, client.ObjectKeyFromObject(policy), &cur)).To(gomega.Succeed())
			g.Expect(cur.Status.PolicyID).NotTo(gomega.BeEmpty())
		}).WithTimeout(15 * time.Second).WithPolling(25 * time.Millisecond).Should(gomega.Succeed())

		cfg := &v1alpha1.GatewayClassConfig{
			ObjectMeta: metav1.ObjectMeta{Name: configName},
			Spec:       v1alpha1.GatewayClassConfigSpec{AccountRef: &corev1.LocalObjectReference{Name: accountName}},
		}
		gomega.Expect(testClient.Create(testContext, cfg)).To(gomega.Succeed())
		ginkgo.DeferCleanup(func() { _ = client.IgnoreNotFound(testClient.Delete(testContext, cfg)) })
		gwClass := &gatewayv1.GatewayClass{
			ObjectMeta: metav1.ObjectMeta{Name: className},
			Spec: gatewayv1.GatewayClassSpec{
				ControllerName: gatewayapi.ControllerName,
				ParametersRef:  &gatewayv1.ParametersReference{Group: v1alpha1.Group, Kind: "GatewayClassConfig", Name: configName},
			},
		}
		gomega.Expect(testClient.Create(testContext, gwClass)).To(gomega.Succeed())
		ginkgo.DeferCleanup(func() { _ = client.IgnoreNotFound(testClient.Delete(testContext, gwClass)) })

		tunnel := &v1alpha1.CloudflareTunnel{
			ObjectMeta: metav1.ObjectMeta{Name: tunnelName, Namespace: nsName},
			Spec: v1alpha1.CloudflareTunnelSpec{
				AccountRef:       corev1.LocalObjectReference{Name: accountName},
				Tunnel:           v1alpha1.CloudflareTunnelRemoteSpec{Name: "remote-" + nsName},
				ManagementPolicy: v1alpha1.ManagementPolicyManaged,
				DeletionPolicy:   v1alpha1.DeletionPolicyOrphan,
				DNS:              v1alpha1.CloudflareTunnelDNSConfig{Mode: v1alpha1.DNSModeManaged},
			},
		}
		gomega.Expect(testClient.Create(testContext, tunnel)).To(gomega.Succeed())
		gwHost := gatewayv1.Hostname(host)
		gateway := &gatewayv1.Gateway{
			ObjectMeta: metav1.ObjectMeta{Name: gwName, Namespace: nsName},
			Spec: gatewayv1.GatewaySpec{
				GatewayClassName: gatewayv1.ObjectName(className),
				Listeners:        []gatewayv1.Listener{{Name: "public", Protocol: gatewayv1.HTTPProtocolType, Port: 80, Hostname: &gwHost}},
				Infrastructure: &gatewayv1.GatewayInfrastructure{
					ParametersRef: &gatewayv1.LocalParametersReference{Group: v1alpha1.Group, Kind: "CloudflareTunnel", Name: tunnelName},
				},
			},
		}
		gomega.Expect(testClient.Create(testContext, gateway)).To(gomega.Succeed())

		secName := gatewayv1.SectionName("public")
		application := &v1alpha1.AccessApplication{
			ObjectMeta: metav1.ObjectMeta{Name: "app", Namespace: nsName},
			Spec: v1alpha1.AccessApplicationSpec{
				AccountRef:       corev1.LocalObjectReference{Name: accountName},
				TargetRefs:       []gatewayv1.LocalPolicyTargetReferenceWithSectionName{{LocalPolicyTargetReference: gatewayv1.LocalPolicyTargetReference{Group: "gateway.networking.k8s.io", Kind: "Gateway", Name: gatewayv1.ObjectName(gwName)}, SectionName: &secName}},
				Type:             v1alpha1.AccessApplicationTypeSelfHosted,
				SelfHosted:       &v1alpha1.AccessSelfHostedApplicationSpec{},
				Application:      v1alpha1.AccessApplicationSettings{Name: "wave3c-orphan-app-" + nsName},
				Policies:         []v1alpha1.AccessApplicationPolicyReference{{PolicyRef: &v1alpha1.NamespacedLocalObjectReference{Name: policy.Name}}},
				ManagementPolicy: v1alpha1.ManagementPolicyManaged,
				DeletionPolicy:   v1alpha1.DeletionPolicyOrphan,
			},
		}
		gomega.Expect(testClient.Create(testContext, application)).To(gomega.Succeed())

		var remoteAppID, remoteTunnelID string
		gomega.Eventually(func(g gomega.Gomega) {
			var curApp v1alpha1.AccessApplication
			g.Expect(testAPIReader.Get(testContext, client.ObjectKeyFromObject(application), &curApp)).To(gomega.Succeed())
			g.Expect(curApp.Status.ApplicationID).NotTo(gomega.BeEmpty())
			remoteAppID = curApp.Status.ApplicationID

			var curTun v1alpha1.CloudflareTunnel
			g.Expect(testAPIReader.Get(testContext, client.ObjectKeyFromObject(tunnel), &curTun)).To(gomega.Succeed())
			g.Expect(curTun.Status.TunnelID).NotTo(gomega.BeEmpty())
			g.Expect(curTun.Status.DNSRecords).NotTo(gomega.BeEmpty())
			remoteTunnelID = curTun.Status.TunnelID
		}).WithTimeout(20 * time.Second).WithPolling(25 * time.Millisecond).Should(gomega.Succeed())

		for _, obj := range []client.Object{account, gateway, tunnel, application, policy, group, token} {
			gomega.Expect(testClient.Delete(testContext, obj)).To(gomega.Succeed())
		}

		gomega.Eventually(func(g gomega.Gomega) {
			for _, check := range []client.Object{
				&gatewayv1.Gateway{ObjectMeta: metav1.ObjectMeta{Name: gwName, Namespace: nsName}},
				&v1alpha1.CloudflareTunnel{ObjectMeta: metav1.ObjectMeta{Name: tunnelName, Namespace: nsName}},
				&v1alpha1.AccessApplication{ObjectMeta: metav1.ObjectMeta{Name: "app", Namespace: nsName}},
				&v1alpha1.AccessPolicy{ObjectMeta: metav1.ObjectMeta{Name: policy.Name, Namespace: nsName}},
				&v1alpha1.AccessGroup{ObjectMeta: metav1.ObjectMeta{Name: group.Name, Namespace: nsName}},
				&v1alpha1.ServiceToken{ObjectMeta: metav1.ObjectMeta{Name: token.Name, Namespace: nsName}},
				&v1alpha1.CloudflareAccount{ObjectMeta: metav1.ObjectMeta{Name: accountName}},
			} {
				err := testAPIReader.Get(testContext, client.ObjectKeyFromObject(check), check)
				if !apierrors.IsNotFound(err) {
					var tun v1alpha1.CloudflareTunnel
					_ = testAPIReader.Get(testContext, types.NamespacedName{Name: tunnelName, Namespace: nsName}, &tun)
					var app v1alpha1.AccessApplication
					_ = testAPIReader.Get(testContext, types.NamespacedName{Name: "app", Namespace: nsName}, &app)
					var acct v1alpha1.CloudflareAccount
					_ = testAPIReader.Get(testContext, types.NamespacedName{Name: accountName}, &acct)
					g.Expect(apierrors.IsNotFound(err)).To(gomega.BeTrue(), "orphan object %T %s/%s not deleted yet: err=%v acctGen=%d acctFin=%v acctCond=%#v tunCond=%#v appCond=%#v", check, check.GetNamespace(), check.GetName(), err, acct.Generation, acct.Finalizers, acct.Status.Conditions, tun.Status.Conditions, app.Status.Conditions)
				}
			}
		}).WithTimeout(30 * time.Second).WithPolling(50 * time.Millisecond).Should(gomega.Succeed())

		gomega.Expect(testTunnelCloudflare.HasTunnel(remoteTunnelID)).To(gomega.BeTrue())
		gomega.Expect(testTunnelCloudflare.Calls()).NotTo(gomega.ContainElement("DeleteDNSRecord"))
		gomega.Expect(testTunnelCloudflare.Calls()).NotTo(gomega.ContainElement("DeleteTunnel"))
		gomega.Expect(testAccessCloudflare.Has(remoteAppID)).To(gomega.BeTrue())
		testResourceAccessCloudflare.mu.Lock()
		policiesLen := len(testResourceAccessCloudflare.policies)
		groupsLen := len(testResourceAccessCloudflare.groups)
		tokensLen := len(testResourceAccessCloudflare.tokens)
		testResourceAccessCloudflare.mu.Unlock()
		gomega.Expect(policiesLen).To(gomega.Equal(1))
		gomega.Expect(groupsLen).To(gomega.Equal(1))
		gomega.Expect(tokensLen).To(gomega.Equal(1))
	})
})

func newWave3CScheme(t *testing.T) *runtime.Scheme {
	t.Helper()
	scheme := runtime.NewScheme()
	for _, add := range []func(*runtime.Scheme) error{
		clientgoscheme.AddToScheme,
		gatewayv1.Install,
		v1alpha1.AddToScheme,
	} {
		if err := add(scheme); err != nil {
			t.Fatal(err)
		}
	}
	return scheme
}

func readyTestAccount(accountID string, now time.Time) (*v1alpha1.CloudflareAccount, *corev1.Secret) {
	sec := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Name: "api-token", Namespace: "tenant"},
		Data:       map[string][]byte{"token": []byte("tok")},
	}
	acct := &v1alpha1.CloudflareAccount{
		ObjectMeta: metav1.ObjectMeta{
			Name:       "acct",
			Generation: 1,
			Finalizers: []string{v1alpha1.CloudflareAccountFinalizer},
		},
		Spec: v1alpha1.CloudflareAccountSpec{
			AccountID: accountID,
			Credentials: v1alpha1.CloudflareAccountCredentials{
				APITokenSecretRef: v1alpha1.NamespacedSecretKeyReference{Namespace: sec.Namespace, Name: sec.Name, Key: "token"},
			},
			Grants: []v1alpha1.CloudflareAccountGrant{{
				NamespaceSelector:    metav1.LabelSelector{MatchLabels: map[string]string{"tenant": "true"}},
				Hostnames:            []string{"*"},
				Zones:                []string{"*"},
				Exposures:            []v1alpha1.Exposure{v1alpha1.ExposurePublic, v1alpha1.ExposurePrivate},
				PlatformObjects:      v1alpha1.GrantPermissionAllowed,
				AccessPolicyRefs:     v1alpha1.GrantPermissionAllowed,
				AccessCustomPageRefs: v1alpha1.GrantPermissionAllowed,
			}},
		},
		Status: v1alpha1.CloudflareAccountStatus{
			Verified: v1alpha1.CloudflareAccountVerifiedStatus{
				AccountID:  accountID,
				AuthDomain: "team.cloudflareaccess.com",
				TeamName:   "team",
			},
			Conditions: []metav1.Condition{
				{Type: v1alpha1.CloudflareAccountConditionAccepted, Status: metav1.ConditionTrue, Reason: "Accepted", LastTransitionTime: metav1.NewTime(now)},
				{Type: v1alpha1.CloudflareAccountConditionCredentialsValid, Status: metav1.ConditionTrue, Reason: "Verified", LastTransitionTime: metav1.NewTime(now)},
				{Type: v1alpha1.CloudflareAccountConditionGrantsValid, Status: metav1.ConditionTrue, Reason: "Valid", LastTransitionTime: metav1.NewTime(now)},
				{Type: v1alpha1.CloudflareAccountConditionReady, Status: metav1.ConditionTrue, Reason: "Ready", LastTransitionTime: metav1.NewTime(now)},
			},
		},
	}
	return acct, sec
}

func TestWave3CCloudflareAccountDeletionGuard(t *testing.T) {
	ctx := context.Background()
	scheme := newWave3CScheme(t)
	now := time.Date(2026, time.September, 20, 12, 0, 0, 0, time.UTC)
	accountID := "0123456789abcdef0123456789abcdef"

	stub := cfstub.New(t)
	stub.State.SetOrganization(accountID, cfstub.Organization{AuthDomain: "team.cloudflareaccess.com"})
	factory := flarecloudflare.NewFactory(logr.Discard(), flarecloudflare.WithBaseURL(stub.URL))

	acct, sec := readyTestAccount(accountID, now)
	acct.Finalizers = nil
	tunnel := &v1alpha1.CloudflareTunnel{
		ObjectMeta: metav1.ObjectMeta{Name: "tun", Namespace: "tenant"},
		Spec:       v1alpha1.CloudflareTunnelSpec{AccountRef: corev1.LocalObjectReference{Name: acct.Name}},
	}
	kube := fakeclient.NewClientBuilder().
		WithScheme(scheme).
		WithStatusSubresource(&v1alpha1.CloudflareAccount{}).
		WithObjects(sec, acct, tunnel).
		Build()

	r := &CloudflareAccountReconciler{Client: kube, Scheme: scheme, Cloudflare: factory, Now: func() time.Time { return now }}
	req := ctrl.Request{NamespacedName: types.NamespacedName{Name: acct.Name}}
	if _, err := r.Reconcile(ctx, req); err != nil {
		t.Fatalf("initial Reconcile() error = %v", err)
	}
	var current v1alpha1.CloudflareAccount
	if err := kube.Get(ctx, req.NamespacedName, &current); err != nil {
		t.Fatal(err)
	}
	if !meta.IsStatusConditionTrue(current.Status.Conditions, v1alpha1.CloudflareAccountConditionAccepted) {
		t.Fatalf("expected account Accepted=True after first reconcile")
	}

	if err := kube.Delete(ctx, &current); err != nil {
		t.Fatal(err)
	}
	// Simulate kube-apiserver incrementing metadata.generation alongside DeletionTimestamp on finalizer-protected DELETE.
	if err := kube.Get(ctx, req.NamespacedName, &current); err != nil {
		t.Fatal(err)
	}
	current.Generation++
	if err := kube.Update(ctx, &current); err != nil {
		t.Fatal(err)
	}
	callsBeforeDeleteReconcile := len(stub.Journal())
	res, err := r.Reconcile(ctx, req)
	if err != nil {
		t.Fatalf("blocked delete Reconcile() error = %v", err)
	}
	if res.RequeueAfter <= 0 {
		t.Fatalf("expected RequeueAfter > 0 while dependents remain, got %v", res.RequeueAfter)
	}
	if err := kube.Get(ctx, req.NamespacedName, &current); err != nil {
		t.Fatalf("expected Terminating CloudflareAccount to remain present, got err = %v", err)
	}
	if current.DeletionTimestamp.IsZero() {
		t.Fatal("expected DeletionTimestamp to be set")
	}
	cb := meta.FindStatusCondition(current.Status.Conditions, v1alpha1.CloudflareAccountConditionCleanupBlocked)
	if cb == nil || cb.Status != metav1.ConditionTrue || cb.Reason != "Referenced" || cb.ObservedGeneration != current.Generation {
		t.Fatalf("CleanupBlocked = %#v, want True/Referenced for gen %d", cb, current.Generation)
	}
	// CredentialsValid, Accepted, and Verified must stay intact and track the new generation so terminating dependents can finish remote cleanup.
	if !cloudflareAccountReady(&current) ||
		!meta.IsStatusConditionTrue(current.Status.Conditions, v1alpha1.CloudflareAccountConditionAccepted) ||
		!meta.IsStatusConditionTrue(current.Status.Conditions, v1alpha1.CloudflareAccountConditionCredentialsValid) ||
		current.Status.Verified.AccountID != accountID {
		t.Fatalf("terminating CloudflareAccount is not ready for terminating dependents: ready=%v status=%#v", cloudflareAccountReady(&current), current.Status)
	}
	if len(stub.Journal()) <= callsBeforeDeleteReconcile {
		t.Fatalf("expected generation bump on deletion to re-verify account once, got journal len %d -> %d", callsBeforeDeleteReconcile, len(stub.Journal()))
	}
	callsAfterFirstDeleteReconcile := len(stub.Journal())
	if res2, err := r.Reconcile(ctx, req); err != nil || res2.RequeueAfter <= 0 {
		t.Fatalf("second blocked delete Reconcile() = (%v, %v), want positive requeue and nil error", res2, err)
	}
	if len(stub.Journal()) != callsAfterFirstDeleteReconcile {
		t.Fatalf("expected second delete poll without secret/generation change to avoid Cloudflare API calls, got %d -> %d", callsAfterFirstDeleteReconcile, len(stub.Journal()))
	}

	if err := kube.Delete(ctx, tunnel); err != nil {
		t.Fatal(err)
	}
	if _, err := r.Reconcile(ctx, req); err != nil {
		t.Fatalf("final delete Reconcile() error = %v", err)
	}
	if err := kube.Get(ctx, req.NamespacedName, &current); !apierrors.IsNotFound(err) {
		t.Fatalf("expected CloudflareAccount to finalize once dependents gone, got err = %v", err)
	}
}

func TestWave3CTunnelAccessThreeWayDeadlockAndPublisherGuard(t *testing.T) {
	ctx := context.Background()
	scheme := newWave3CScheme(t)
	now := metav1.NewTime(time.Unix(100, 0))
	gwUID := types.UID("gw-uid")

	mkApp := func() *v1alpha1.AccessApplication {
		return &v1alpha1.AccessApplication{
			ObjectMeta: metav1.ObjectMeta{
				Name: "app", Namespace: "tenant", UID: "app-uid", Generation: 1,
				DeletionTimestamp: &now,
				Finalizers:        []string{v1alpha1.AccessApplicationFinalizer},
				Annotations: map[string]string{
					accessApplicationRevocationAnnotation: `{"claims":[{"tunnel":"edge","protectionDomain":"public:app.example","hostname":"app.example","baselineVersion":1}]}`,
				},
			},
			Spec: v1alpha1.AccessApplicationSpec{ManagementPolicy: v1alpha1.ManagementPolicyObserveOnly},
		}
	}

	// 1. Deleting Gateway + non-deleting tunnel MUST stay fail-closed (RevocationPublisherUnavailable).
	deletingGW := &gatewayv1.Gateway{
		ObjectMeta: metav1.ObjectMeta{
			Name: "edge", Namespace: "tenant", UID: gwUID,
			DeletionTimestamp: &now, Finalizers: []string{gatewayFinalizer},
		},
	}
	activeTunnel := &v1alpha1.CloudflareTunnel{
		ObjectMeta: metav1.ObjectMeta{Name: "edge", Namespace: "tenant"},
		Status: v1alpha1.CloudflareTunnelStatus{
			GatewayRef:    &corev1.LocalObjectReference{Name: "edge"},
			GatewayUID:    gwUID,
			ConfigVersion: v1alpha1.CloudflareTunnelConfigVersion{Applied: 1, Desired: 1},
			Hostnames: []v1alpha1.CloudflareTunnelHostnameStatus{{
				Hostname: "app.example", ProtectionDomain: "public:app.example",
				AccessApplication: "tenant/app", Guard: v1alpha1.HostnameGuardForwarding, AppliedVersion: 1,
			}},
		},
	}
	app1 := mkApp()
	kube1 := fakeclient.NewClientBuilder().WithScheme(scheme).WithObjects(deletingGW, activeTunnel, app1).Build()
	r1 := &AccessApplicationReconciler{Client: kube1, Scheme: scheme, Now: func() time.Time { return now.Time }}
	ack, _, reason, err := r1.revocationAcknowledged(ctx, app1)
	if err != nil {
		t.Fatal(err)
	}
	if ack || reason != accessRevocationPublisherUnavailable {
		t.Fatalf("active tunnel with deleting Gateway got (ack=%v, reason=%q), want (false, %q)", ack, reason, accessRevocationPublisherUnavailable)
	}

	// 2. Deleting tunnel with non-empty remote connections still blocks even if CleanupBlocked reason is set.
	drainingTunnel := activeTunnel.DeepCopy()
	drainingTunnel.DeletionTimestamp = &now
	drainingTunnel.Finalizers = []string{v1alpha1.CloudflareTunnelFinalizer}
	drainingTunnel.Annotations = map[string]string{v1alpha1.CloudflareTunnelTeardownAnnotation: "true"}
	drainingTunnel.Status.OwnershipVerified = true
	drainingTunnel.Status.ConfigVersion = v1alpha1.CloudflareTunnelConfigVersion{} // Applied == 0 edge
	drainingTunnel.Status.Clients = []v1alpha1.CloudflareTunnelClientStatus{{
		ID: "c1", Connections: []v1alpha1.CloudflareTunnelConnectionStatus{{ID: "conn-1"}},
	}}
	drainingTunnel.Status.Conditions = []metav1.Condition{{
		Type: v1alpha1.CloudflareTunnelConditionCleanupBlocked, Status: metav1.ConditionTrue,
		Reason: "WaitingForAccessCleanup", ObservedGeneration: drainingTunnel.Generation,
	}}
	if tunnelTeardownDrained(drainingTunnel, app1) {
		t.Fatal("tunnelTeardownDrained returned true while remote connections remain")
	}

	// 3. Once connections and managed DNS are cleared and WaitingForAccessCleanup is recorded,
	// even ConfigVersion.Applied == 0 acknowledges cleanly and resolves the 3-way deadlock.
	drainedTunnel := drainingTunnel.DeepCopy()
	drainedTunnel.Status.Clients = nil
	drainedTunnel.Status.DNSRecords = nil
	app2 := mkApp()
	kube2 := fakeclient.NewClientBuilder().WithScheme(scheme).WithStatusSubresource(&v1alpha1.AccessApplication{}).WithObjects(drainedTunnel, app2).Build()
	r2 := &AccessApplicationReconciler{Client: kube2, Scheme: scheme, Now: func() time.Time { return now.Time }}
	if _, err := r2.reconcileDelete(ctx, app2); err != nil {
		t.Fatalf("reconcileDelete with drained tunnel error = %v", err)
	}
	if err := kube2.Get(ctx, client.ObjectKeyFromObject(app2), &v1alpha1.AccessApplication{}); !apierrors.IsNotFound(err) {
		t.Fatalf("expected AccessApplication finalizer removed on drained deleting tunnel, got err = %v", err)
	}

	// 4. An Orphan/ObserveOnly/unverified tunnel with retained DNS/connections must NOT unblock
	// a Managed+Delete AccessApplication whose Gateway is already gone (fail-closed G2).
	orphanTunnel := drainingTunnel.DeepCopy()
	orphanTunnel.Spec.DeletionPolicy = v1alpha1.DeletionPolicyOrphan
	appMixed := mkApp()
	appMixed.Spec.ManagementPolicy = v1alpha1.ManagementPolicyManaged
	appMixed.Spec.DeletionPolicy = v1alpha1.DeletionPolicyDelete
	if tunnelTeardownDrained(orphanTunnel, appMixed) {
		t.Fatal("tunnelTeardownDrained returned true for Orphan tunnel paired with Managed+Delete AccessApplication")
	}
	kubeMixed := fakeclient.NewClientBuilder().WithScheme(scheme).WithStatusSubresource(&v1alpha1.AccessApplication{}).WithObjects(orphanTunnel, appMixed).Build()
	rMixed := &AccessApplicationReconciler{Client: kubeMixed, Scheme: scheme, Now: func() time.Time { return now.Time }}
	if _, err := rMixed.reconcileDelete(ctx, appMixed); err != nil {
		t.Fatalf("reconcileDelete mixed Orphan tunnel + Delete app error = %v", err)
	}
	var blockedApp v1alpha1.AccessApplication
	if err := kubeMixed.Get(ctx, client.ObjectKeyFromObject(appMixed), &blockedApp); err != nil {
		t.Fatalf("expected Managed+Delete AccessApplication retained when Orphan tunnel keeps remote state: %v", err)
	}
	if cb := meta.FindStatusCondition(blockedApp.Status.Conditions, accessApplicationConditionCleanupBlocked); cb == nil || cb.Status != metav1.ConditionTrue || cb.Reason != accessRevocationPublisherUnavailable {
		t.Fatalf("CleanupBlocked = %#v, want True/%q", cb, accessRevocationPublisherUnavailable)
	}

	// 5. Partial multi-tunnel drain (tunnel403Verified) also honors tunnelTeardownDrained for
	// drained Delete tunnels while staying False for Orphan tunnels paired with Managed+Delete apps.
	okDrained, err := r2.tunnel403Verified(ctx, app2, drainedTunnel.Namespace+"/"+drainedTunnel.Name)
	if err != nil || !okDrained {
		t.Fatalf("tunnel403Verified on drained Delete tunnel = (%v, %v), want (true, nil)", okDrained, err)
	}
	okOrphanMixed, err := rMixed.tunnel403Verified(ctx, appMixed, orphanTunnel.Namespace+"/"+orphanTunnel.Name)
	if err != nil || okOrphanMixed {
		t.Fatalf("tunnel403Verified on Orphan tunnel + Managed+Delete app = (%v, %v), want (false, nil)", okOrphanMixed, err)
	}
}

func TestWave3CAccessCustomPageOrganizationAndOrphanGuard(t *testing.T) {
	ctx := context.Background()
	scheme := newWave3CScheme(t)
	now := time.Date(2026, time.September, 20, 12, 0, 0, 0, time.UTC)
	accountID := "0123456789abcdef0123456789abcdef"
	acct, sec := readyTestAccount(accountID, now)

	page := &v1alpha1.AccessCustomPage{
		ObjectMeta: metav1.ObjectMeta{
			Name: "forbidden-page", Namespace: "tenant", UID: "page-uid",
			Finalizers:        []string{v1alpha1.AccessCustomPageFinalizer},
			DeletionTimestamp: &metav1.Time{Time: now},
		},
		Spec: v1alpha1.AccessCustomPageSpec{
			AccountRef:       corev1.LocalObjectReference{Name: acct.Name},
			Name:             "forbidden-page",
			Type:             v1alpha1.AccessCustomPageTypeForbidden,
			HTML:             "<p>no</p>",
			ManagementPolicy: v1alpha1.ManagementPolicyManaged,
			DeletionPolicy:   v1alpha1.DeletionPolicyDelete,
		},
		Status: v1alpha1.AccessCustomPageStatus{
			CustomPageID:      "page-id-1",
			OwnershipVerified: true,
			AppliedAccountID:  accountID,
		},
	}
	org := &v1alpha1.ZeroTrustOrganization{
		ObjectMeta: metav1.ObjectMeta{Name: "default", Namespace: "tenant"},
		Spec: v1alpha1.ZeroTrustOrganizationSpec{
			AccountRef: corev1.LocalObjectReference{Name: acct.Name},
			CustomPages: &v1alpha1.ZeroTrustOrganizationCustomPageReferences{
				Forbidden: &v1alpha1.AccessObjectReference{Name: page.Name},
			},
		},
	}
	nsTenant := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "tenant", Labels: map[string]string{"tenant": "true"}}}
	kube := fakeclient.NewClientBuilder().
		WithScheme(scheme).
		WithStatusSubresource(&v1alpha1.AccessCustomPage{}).
		WithObjects(nsTenant, sec, acct, page, org).
		Build()
	remote := newFakeCustomPageCloudflare()
	remote.pages["page-id-1"] = flarecloudflare.AccessCustomPage{AccessCustomPageSummary: flarecloudflare.AccessCustomPageSummary{ID: "page-id-1"}}
	r := &AccessCustomPageReconciler{
		Client: kube, Scheme: scheme,
		NewCloudflareClient: func(string, string) (flarecloudflare.AccessAPI, error) { return remote, nil },
		Now:                 func() time.Time { return now },
	}
	res, err := r.reconcileDelete(ctx, page)
	if err != nil {
		t.Fatal(err)
	}
	if res.RequeueAfter <= 0 {
		t.Fatal("expected RequeueAfter > 0 when referenced by ZeroTrustOrganization")
	}
	if _, ok := remote.pages["page-id-1"]; !ok {
		t.Fatal("remote custom page deleted while referenced by ZeroTrustOrganization")
	}

	// Orphan policy must not block even while ZeroTrustOrganization still references it.
	var stored v1alpha1.AccessCustomPage
	if err := kube.Get(ctx, client.ObjectKeyFromObject(page), &stored); err != nil {
		t.Fatal(err)
	}
	stored.Spec.DeletionPolicy = v1alpha1.DeletionPolicyOrphan
	if err := kube.Update(ctx, &stored); err != nil {
		t.Fatal(err)
	}
	if _, err := r.reconcileDelete(ctx, &stored); err != nil {
		t.Fatal(err)
	}
	if _, ok := remote.pages["page-id-1"]; !ok {
		t.Fatal("Orphan deletion deleted remote custom page")
	}
	if err := kube.Get(ctx, client.ObjectKeyFromObject(page), &v1alpha1.AccessCustomPage{}); !apierrors.IsNotFound(err) {
		t.Fatalf("expected Orphan AccessCustomPage deleted, got err = %v", err)
	}
}

func TestWave3CServiceTokenAndPolicyAndGroupGuardsAndCycleBreak(t *testing.T) {
	ctx := context.Background()
	scheme := newWave3CScheme(t)
	now := time.Date(2026, time.September, 20, 12, 0, 0, 0, time.UTC)
	accountID := "0123456789abcdef0123456789abcdef"
	acct, sec := readyTestAccount(accountID, now)
	nsTenant := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "tenant", Labels: map[string]string{"tenant": "true"}}}

	// ServiceToken with empty DeletionPolicy defaults to Delete and blocks on SCIMConfig.Multiple & ZeroTrustOrganization.DOH.
	token := &v1alpha1.ServiceToken{
		ObjectMeta: metav1.ObjectMeta{
			Name: "tok", Namespace: "tenant", UID: "tok-uid",
			Finalizers:        []string{v1alpha1.ServiceTokenFinalizer},
			DeletionTimestamp: &metav1.Time{Time: now},
		},
		Spec: v1alpha1.ServiceTokenSpec{
			AccountRef:       corev1.LocalObjectReference{Name: acct.Name},
			Name:             "tok",
			ManagementPolicy: v1alpha1.ManagementPolicyManaged,
		},
		Status: v1alpha1.ServiceTokenStatus{
			TokenID: "tok-1", OwnershipVerified: true, AppliedAccountID: accountID,
		},
	}
	scimApp := &v1alpha1.AccessApplication{
		ObjectMeta: metav1.ObjectMeta{Name: "scim-app", Namespace: "tenant"},
		Spec: v1alpha1.AccessApplicationSpec{
			AccountRef: corev1.LocalObjectReference{Name: acct.Name},
			Type:       v1alpha1.AccessApplicationTypeSelfHosted,
			Application: v1alpha1.AccessApplicationSettings{
				SCIMConfig: &v1alpha1.AccessApplicationSCIMConfig{
					Authentication: &v1alpha1.AccessSCIMAuthentication{
						Multiple: []v1alpha1.AccessSCIMAuthenticationMethod{{
							AccessServiceToken: &v1alpha1.AccessSCIMAccessServiceTokenAuthentication{
								ServiceTokenRef: v1alpha1.NamespacedLocalObjectReference{Name: token.Name},
							},
						}},
					},
				},
			},
			Policies: []v1alpha1.AccessApplicationPolicyReference{{
				PolicyRef: &v1alpha1.NamespacedLocalObjectReference{Name: "pol"},
			}},
		},
	}
	org := &v1alpha1.ZeroTrustOrganization{
		ObjectMeta: metav1.ObjectMeta{Name: "org", Namespace: "tenant"},
		Spec: v1alpha1.ZeroTrustOrganizationSpec{
			AccountRef: corev1.LocalObjectReference{Name: acct.Name},
			DOH: &v1alpha1.ZeroTrustOrganizationDOH{
				ServiceTokenRef: v1alpha1.AccessObjectReference{Name: token.Name},
			},
		},
	}
	policy := &v1alpha1.AccessPolicy{
		ObjectMeta: metav1.ObjectMeta{
			Name: "pol", Namespace: "tenant", UID: "pol-uid",
			Finalizers:        []string{v1alpha1.AccessPolicyFinalizer},
			DeletionTimestamp: &metav1.Time{Time: now},
		},
		Spec: v1alpha1.AccessPolicySpec{
			AccountRef:       corev1.LocalObjectReference{Name: acct.Name},
			Name:             "pol",
			Decision:         v1alpha1.AccessPolicyDecisionAllow,
			ManagementPolicy: v1alpha1.ManagementPolicyManaged,
			DeletionPolicy:   v1alpha1.DeletionPolicyDelete,
		},
		Status: v1alpha1.AccessPolicyStatus{PolicyID: "pol-1", OwnershipVerified: true, AppliedAccountID: accountID},
	}
	// Mutual cycle between two deleting AccessGroups: G1 <-> G2 must resolve deterministically.
	g1 := &v1alpha1.AccessGroup{
		ObjectMeta: metav1.ObjectMeta{
			Name: "g1", Namespace: "tenant", UID: "g1-uid",
			Finalizers:        []string{v1alpha1.AccessGroupFinalizer},
			DeletionTimestamp: &metav1.Time{Time: now},
		},
		Spec: v1alpha1.AccessGroupSpec{
			AccountRef: corev1.LocalObjectReference{Name: acct.Name},
			Name:       "g1",
			Include:    []v1alpha1.AccessRule{{Group: &v1alpha1.AccessGroupRule{GroupRef: v1alpha1.AccessObjectReference{Name: "g2"}}}},
			DeletionPolicy: v1alpha1.DeletionPolicyDelete,
		},
		Status: v1alpha1.AccessGroupStatus{GroupID: "gid-1", OwnershipVerified: true, AppliedAccountID: accountID},
	}
	g2 := &v1alpha1.AccessGroup{
		ObjectMeta: metav1.ObjectMeta{
			Name: "g2", Namespace: "tenant", UID: "g2-uid",
			Finalizers:        []string{v1alpha1.AccessGroupFinalizer},
			DeletionTimestamp: &metav1.Time{Time: now},
		},
		Spec: v1alpha1.AccessGroupSpec{
			AccountRef: corev1.LocalObjectReference{Name: acct.Name},
			Name:       "g2",
			Include:    []v1alpha1.AccessRule{{Group: &v1alpha1.AccessGroupRule{GroupRef: v1alpha1.AccessObjectReference{Name: "g1"}}}},
			DeletionPolicy: v1alpha1.DeletionPolicyDelete,
		},
		Status: v1alpha1.AccessGroupStatus{GroupID: "gid-2", OwnershipVerified: true, AppliedAccountID: accountID},
	}

	kube := fakeclient.NewClientBuilder().
		WithScheme(scheme).
		WithStatusSubresource(&v1alpha1.ServiceToken{}, &v1alpha1.AccessPolicy{}, &v1alpha1.AccessGroup{}).
		WithObjects(nsTenant, sec, acct, token, scimApp, org, policy, g1, g2).
		Build()

	remote := newFakeAccessResourceCloudflare()
	remote.tokens["tok-1"] = flarecloudflare.ServiceToken{ID: "tok-1"}
	remote.policies["pol-1"] = flarecloudflare.AccessPolicy{ID: "pol-1"}
	remote.groups[fakeAccessGroupKey(flarecloudflare.AccessScope{}, "gid-1")] = flarecloudflare.AccessGroup{ID: "gid-1"}
	remote.groups[fakeAccessGroupKey(flarecloudflare.AccessScope{}, "gid-2")] = flarecloudflare.AccessGroup{ID: "gid-2"}

	stR := &ServiceTokenReconciler{
		Client: kube, APIReader: kube, Scheme: scheme,
		NewCloudflareClient: remote.Client, Now: func() time.Time { return now },
		Invalidator: freshness.NewLatch(),
	}
	stRes, err := stR.reconcileDelete(ctx, token)
	if err != nil || stRes.RequeueAfter <= 0 {
		t.Fatalf("expected ServiceToken blocked with empty DeletionPolicy, got res=%v err=%v", stRes, err)
	}
	if _, ok := remote.tokens["tok-1"]; !ok {
		t.Fatal("ServiceToken deleted while referenced by SCIMConfig & ZeroTrustOrganization")
	}

	apR := &AccessPolicyReconciler{
		Client: kube, Scheme: scheme, NewCloudflareClient: remote.Client,
		Now: func() time.Time { return now }, Invalidator: freshness.NewLatch(),
	}
	apRes, err := apR.reconcileDelete(ctx, policy)
	if err != nil || apRes.RequeueAfter <= 0 {
		t.Fatalf("expected AccessPolicy blocked by AccessApplication, got res=%v err=%v", apRes, err)
	}
	if _, ok := remote.policies["pol-1"]; !ok {
		t.Fatal("AccessPolicy deleted while referenced by AccessApplication")
	}

	// Mutual deleting cycle G1 <-> G2: g2 ("tenant/g2" > "tenant/g1") deletes first, then g1 unblocks cleanly.
	agR := &AccessGroupReconciler{
		Client: kube, APIReader: kube, Scheme: scheme, NewCloudflareClient: remote.Client,
		Now: func() time.Time { return now }, Invalidator: freshness.NewLatch(),
	}
	if resG2, err := agR.reconcileDelete(ctx, g2); err != nil || resG2.RequeueAfter != 0 {
		t.Fatalf("expected cyclic g2 to proceed first without deadlock, got res=%v err=%v", resG2, err)
	}
	if err := kube.Get(ctx, client.ObjectKeyFromObject(g2), &v1alpha1.AccessGroup{}); !apierrors.IsNotFound(err) {
		t.Fatalf("expected g2 deleted after cycle break, got err=%v", err)
	}
	if resG1, err := agR.reconcileDelete(ctx, g1); err != nil || resG1.RequeueAfter != 0 {
		t.Fatalf("expected g1 to delete once g2 finished, got res=%v err=%v", resG1, err)
	}
	if err := kube.Get(ctx, client.ObjectKeyFromObject(g1), &v1alpha1.AccessGroup{}); !apierrors.IsNotFound(err) {
		t.Fatalf("expected g1 deleted after g2, got err=%v", err)
	}
}
