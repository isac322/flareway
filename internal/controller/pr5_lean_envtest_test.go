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
	"path/filepath"
	"strings"
	"time"

	ginkgo "github.com/onsi/ginkgo/v2"
	gomega "github.com/onsi/gomega"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	apimeta "k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/validation"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/config"
	"sigs.k8s.io/controller-runtime/pkg/envtest"
	metricsserver "sigs.k8s.io/controller-runtime/pkg/metrics/server"
	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"

	v1alpha1 "github.com/isac322/flareway/api/v1alpha1"
	flarecloudflare "github.com/isac322/flareway/internal/cloudflare"
	"github.com/isac322/flareway/internal/dataplane"
	"github.com/isac322/flareway/internal/gatewayapi"
	"github.com/isac322/flareway/internal/ir"
	"github.com/isac322/flareway/internal/xds/pki"
)

var _ = ginkgo.Describe("Lean PR5 Gateway finalizer & HostnameRoute teardown (4C)", func() {
	ginkgo.It("QA-4C-1 deletes Gateway -> platform HostnameRoute -> remote route -> CloudflareTunnel cleanly without orphans", func() {
		fixtureID := fixtureCounter.Add(1)
		nsName := fmt.Sprintf("pr5-4c-%d", fixtureID)
		accountName := fmt.Sprintf("acct-4c-%d", fixtureID)
		className := fmt.Sprintf("class-4c-%d", fixtureID)
		configName := fmt.Sprintf("cfg-4c-%d", fixtureID)
		tunnelName := fmt.Sprintf("gw-4c-%d", fixtureID)
		gwName := tunnelName

		operatorNS := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: dataplane.DefaultOperatorNamespace}}
		if err := testClient.Create(testContext, operatorNS); err != nil {
			gomega.Expect(apierrors.IsAlreadyExists(err)).To(gomega.BeTrue())
		}
		ns := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{
			Name:   nsName,
			Labels: map[string]string{"pr5-4c": nsName, "kubernetes.io/metadata.name": nsName},
		}}
		gomega.Expect(testClient.Create(testContext, ns)).To(gomega.Succeed())
		ginkgo.DeferCleanup(func() {
			forceDeleteNamespaceResources(
				nsName,
				func() client.ObjectList { return &gatewayv1.GatewayList{} },
				func() client.ObjectList { return &v1alpha1.CloudflareTunnelList{} },
				func() client.ObjectList { return &v1alpha1.DeviceSettingsList{} },
				func() client.ObjectList { return &v1alpha1.VirtualNetworkList{} },
				func() client.ObjectList { return &corev1.SecretList{} },
			)
		})

		token := &corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{Name: "cf-token", Namespace: nsName},
			Data:       map[string][]byte{"token": []byte("test-token")},
		}
		gomega.Expect(testClient.Create(testContext, token)).To(gomega.Succeed())

		testAccountCloudflare.reset()
		testGlobalDeviceCloudflare.reset(flarecloudflare.DeviceSettings{
			GatewayProxyEnabled:    true,
			GatewayUDPProxyEnabled: true,
		})
		account := &v1alpha1.CloudflareAccount{
			ObjectMeta: metav1.ObjectMeta{Name: accountName},
			Spec: v1alpha1.CloudflareAccountSpec{
				AccountID: "0123456789abcdef0123456789abcdef",
				Credentials: v1alpha1.CloudflareAccountCredentials{
					APITokenSecretRef: v1alpha1.NamespacedSecretKeyReference{Name: "cf-token", Namespace: nsName, Key: "token"},
				},
				Grants: []v1alpha1.CloudflareAccountGrant{{
					NamespaceSelector: metav1.LabelSelector{MatchLabels: map[string]string{"pr5-4c": nsName}},
					Hostnames:         []string{"*.internal.example"},
					Zones:             []string{"*"},
					Exposures:         []v1alpha1.Exposure{v1alpha1.ExposurePublic, v1alpha1.ExposurePrivate},
					PlatformObjects:   v1alpha1.GrantPermissionAllowed,
					PrivateRoutes: &v1alpha1.CloudflarePrivateRouteGrant{
						HostnameRouteSelector: &metav1.LabelSelector{},
					},
				}},
			},
		}
		gomega.Expect(testClient.Create(testContext, account)).To(gomega.Succeed())
		ginkgo.DeferCleanup(forceDeleteAccount, account.Name)
		waitForCloudflareAccountReady(testContext, accountName)

		deviceSettings := &v1alpha1.DeviceSettings{
			ObjectMeta: metav1.ObjectMeta{Name: "default", Namespace: nsName},
			Spec: v1alpha1.DeviceSettingsSpec{
				AccountRef:             corev1.LocalObjectReference{Name: accountName},
				ManagementPolicy:       v1alpha1.ManagementPolicyManaged,
				GatewayProxyEnabled:    new(true),
				GatewayUDPProxyEnabled: new(true),
			},
		}
		if err := testClient.Create(testContext, deviceSettings); err != nil && !apierrors.IsAlreadyExists(err) {
			gomega.Expect(err).NotTo(gomega.HaveOccurred())
		}
		ginkgo.DeferCleanup(func() { forceDeleteObjectAndWait(deviceSettings) })

		vnet := &v1alpha1.VirtualNetwork{
			ObjectMeta: metav1.ObjectMeta{Name: "default-vnet", Namespace: nsName},
			Spec: v1alpha1.VirtualNetworkSpec{
				AccountRef: corev1.LocalObjectReference{Name: accountName},
				Name:       "default-vnet-" + nsName,
				IsDefault:  true,
			},
		}
		gomega.Expect(testClient.Create(testContext, vnet)).To(gomega.Succeed())
		ginkgo.DeferCleanup(func() { forceDeleteObjectAndWait(vnet) })
		gomega.Eventually(func(g gomega.Gomega) {
			var cur v1alpha1.VirtualNetwork
			g.Expect(testAPIReader.Get(testContext, client.ObjectKeyFromObject(vnet), &cur)).To(gomega.Succeed())
			g.Expect(cur.Status.VirtualNetworkID).NotTo(gomega.BeEmpty())
		}, 15*time.Second, 200*time.Millisecond).Should(gomega.Succeed())

		cfg := &v1alpha1.GatewayClassConfig{
			ObjectMeta: metav1.ObjectMeta{Name: configName},
			Spec: v1alpha1.GatewayClassConfigSpec{
				AccountRef: &corev1.LocalObjectReference{Name: accountName},
			},
		}
		gomega.Expect(testClient.Create(testContext, cfg)).To(gomega.Succeed())
		ginkgo.DeferCleanup(func() { _ = client.IgnoreNotFound(testClient.Delete(testContext, cfg)) })

		gwClass := &gatewayv1.GatewayClass{
			ObjectMeta: metav1.ObjectMeta{Name: className},
			Spec: gatewayv1.GatewayClassSpec{
				ControllerName: gatewayapi.ControllerName,
				ParametersRef: &gatewayv1.ParametersReference{
					Group: v1alpha1.Group,
					Kind:  "GatewayClassConfig",
					Name:  configName,
				},
			},
		}
		gomega.Expect(testClient.Create(testContext, gwClass)).To(gomega.Succeed())
		ginkgo.DeferCleanup(func() { _ = client.IgnoreNotFound(testClient.Delete(testContext, gwClass)) })

		privHost := gatewayv1.Hostname("app.internal.example")
		gateway := &gatewayv1.Gateway{
			ObjectMeta: metav1.ObjectMeta{Name: gwName, Namespace: nsName},
			Spec: gatewayv1.GatewaySpec{
				GatewayClassName: gatewayv1.ObjectName(className),
				Infrastructure: &gatewayv1.GatewayInfrastructure{
					ParametersRef: &gatewayv1.LocalParametersReference{
						Group: v1alpha1.Group, Kind: "CloudflareTunnel", Name: tunnelName,
					},
				},
				Listeners: []gatewayv1.Listener{{
					Name: "priv", Hostname: &privHost, Port: 443, Protocol: gatewayv1.HTTPSProtocolType,
					TLS: &gatewayv1.ListenerTLSConfig{
						Mode:            new(gatewayv1.TLSModeTerminate),
						CertificateRefs: []gatewayv1.SecretObjectReference{{Name: "tls-cert"}},
					},
				}},
			},
		}
		tlsSecret := &corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{Name: "tls-cert", Namespace: nsName},
			Type:       corev1.SecretTypeTLS,
			Data:       qa92TLSSecretData(ginkgo.GinkgoT()),
		}
		gomega.Expect(testClient.Create(testContext, tlsSecret)).To(gomega.Succeed())
		tunnelKey := types.NamespacedName{Namespace: nsName, Name: tunnelName}
		tunnel := &v1alpha1.CloudflareTunnel{
			ObjectMeta: metav1.ObjectMeta{Name: tunnelName, Namespace: nsName},
			Spec: v1alpha1.CloudflareTunnelSpec{
				AccountRef: corev1.LocalObjectReference{Name: accountName},
				Listeners: []v1alpha1.CloudflareTunnelListener{{
					Name: "priv", Exposure: v1alpha1.ExposurePrivate,
				}},
			},
		}
		gomega.Expect(testClient.Create(testContext, tunnel)).To(gomega.Succeed())
		gomega.Expect(testClient.Create(testContext, gateway)).To(gomega.Succeed())

		// Wait for Gateway finalizer, platform HostnameRoute, and remote route ID.
		routeKey := types.NamespacedName{
			Namespace: dataplane.DefaultOperatorNamespace,
			Name:      privateHostnameRouteName(nsName, tunnelName, "priv"),
		}
		var remoteRouteID string
		var tunnelID string
		gomega.Eventually(func(g gomega.Gomega) {
			var gw gatewayv1.Gateway
			g.Expect(testAPIReader.Get(testContext, client.ObjectKeyFromObject(gateway), &gw)).To(gomega.Succeed())
			g.Expect(gw.Finalizers).NotTo(gomega.BeEmpty(), "Gateway must carry finalizer for platform HostnameRoute teardown")

			var tun v1alpha1.CloudflareTunnel
			g.Expect(testAPIReader.Get(testContext, tunnelKey, &tun)).To(gomega.Succeed())

			var ds v1alpha1.DeviceSettings
			_ = testAPIReader.Get(testContext, client.ObjectKeyFromObject(deviceSettings), &ds)
			var vn v1alpha1.VirtualNetwork
			_ = testAPIReader.Get(testContext, client.ObjectKeyFromObject(vnet), &vn)

			var hr v1alpha1.HostnameRoute
			g.Expect(testAPIReader.Get(testContext, routeKey, &hr)).To(gomega.Succeed(),
				"gw.Conds=%#v tun.Status=%#v ds.Conds=%#v vnet.Conds=%#v",
				gw.Status.Conditions, tun.Status, ds.Status.Conditions, vn.Status.Conditions)
			g.Expect(hr.Status.RouteID).NotTo(gomega.BeEmpty())
			g.Expect(apimeta.IsStatusConditionTrue(hr.Status.Conditions, v1alpha1.PrivateNetworkConditionReady)).To(gomega.BeTrue())
			remoteRouteID = hr.Status.RouteID

			g.Expect(tun.Status.TunnelID).NotTo(gomega.BeEmpty())
			tunnelID = tun.Status.TunnelID
		}, 30*time.Second, 200*time.Millisecond).Should(gomega.Succeed())

		// Delete Gateway and CloudflareTunnel; Gateway finalizer must delete the platform HostnameRoute
		// so HostnameRoute deletes the remote route and CloudflareTunnel deletes cleanly without orphans.
		gomega.Expect(testClient.Delete(testContext, gateway)).To(gomega.Succeed())
		gomega.Expect(testClient.Delete(testContext, &v1alpha1.CloudflareTunnel{
			ObjectMeta: metav1.ObjectMeta{Name: tunnelName, Namespace: nsName},
		})).To(gomega.Succeed())

		gomega.Eventually(func(g gomega.Gomega) {
			err := testAPIReader.Get(testContext, routeKey, &v1alpha1.HostnameRoute{})
			g.Expect(apierrors.IsNotFound(err)).To(gomega.BeTrue(), "platform HostnameRoute should be deleted on Gateway deletion, got err=%v", err)

			testPrivateNetworkCloudflare.mu.Lock()
			_, remoteExists := testPrivateNetworkCloudflare.hostnameRoutes[remoteRouteID]
			testPrivateNetworkCloudflare.mu.Unlock()
			g.Expect(remoteExists).To(gomega.BeFalse(), "remote Cloudflare HostnameRoute %q should be deleted", remoteRouteID)

			gwErr := testAPIReader.Get(testContext, client.ObjectKeyFromObject(gateway), &gatewayv1.Gateway{})
			g.Expect(apierrors.IsNotFound(gwErr)).To(gomega.BeTrue(), "Gateway should finish deleting, got err=%v", gwErr)

			tunErr := testAPIReader.Get(testContext, tunnelKey, &v1alpha1.CloudflareTunnel{})
			g.Expect(apierrors.IsNotFound(tunErr)).To(gomega.BeTrue(), "CloudflareTunnel should finish deleting, got err=%v", tunErr)
			g.Expect(testTunnelCloudflare.HasTunnel(tunnelID)).To(gomega.BeFalse())
		}, 30*time.Second, 200*time.Millisecond).Should(gomega.Succeed())
	})
})

var _ = ginkgo.Describe("Lean PR5 labels, explicit-tunnel DeviceSettings watch, and custom OperatorNamespace (4F)", func() {
	ginkgo.It("QA-4F-1 handles >63 char labels, a-b/c vs a/b-c non-collision, legacy compatibility, explicit-tunnel DeviceSettings watch, and custom OperatorNamespace", func() {
		// 1. Collision-free & <=63-char DNS-label valid formatting for >63 chars and a-b/c vs a/b-c.
		longNS := strings.Repeat("n", 40)
		longName := strings.Repeat("g", 40)
		longLabel := dataplane.GatewayLabelValueForKey(longNS, longName)
		gomega.Expect(len(longLabel)).To(gomega.BeNumerically("<=", 63))
		gomega.Expect(validation.IsDNS1123Label(longLabel)).To(gomega.BeEmpty(), "long label %q must be DNS-label valid", longLabel)

		// Names colliding across - vs / (a-b/c vs a/b-c) and -- vs / (a--b/c vs a/b--c).
		gomega.Expect(privateHostnameRouteName("a-b", "c", "priv")).NotTo(gomega.Equal(privateHostnameRouteName("a", "b-c", "priv")))
		gomega.Expect(dataplane.GatewayLabelValueForKey("a-b", "c")).NotTo(gomega.Equal(dataplane.GatewayLabelValueForKey("a", "b-c")))
		gomega.Expect(dataplane.GatewayLabelValueForKey("a--b", "c")).NotTo(gomega.Equal(dataplane.GatewayLabelValueForKey("a", "b--c")))
		gomega.Expect(validation.IsDNS1123Label(dataplane.GatewayLabelValueForKey("a--b", "c"))).To(gomega.BeEmpty())
		gomega.Expect(validation.IsDNS1123Label(privateHostnameRouteName("a-b", "c", "priv"))).To(gomega.BeEmpty())

		// 2. Explicit-tunnel DeviceSettings watch wakes Gateways whose GatewayClassConfig has no AccountRef.
		gwClass := &gatewayv1.GatewayClass{
			ObjectMeta: metav1.ObjectMeta{Name: "explicit-ds-class"},
			Spec: gatewayv1.GatewayClassSpec{
				ControllerName: gatewayapi.ControllerName,
				ParametersRef:  &gatewayv1.ParametersReference{Group: v1alpha1.Group, Kind: "GatewayClassConfig", Name: "explicit-ds-cfg"},
			},
		}
		gwCfg := &v1alpha1.GatewayClassConfig{
			ObjectMeta: metav1.ObjectMeta{Name: "explicit-ds-cfg"},
			// Intentionally no AccountRef; Gateway binds Account via explicit CloudflareTunnel.
		}
		account := &v1alpha1.CloudflareAccount{
			ObjectMeta: metav1.ObjectMeta{Name: "explicit-ds-account", Generation: 1},
			Spec: v1alpha1.CloudflareAccountSpec{
				AccountID: "0123456789abcdef0123456789abcdef",
				Grants: []v1alpha1.CloudflareAccountGrant{{
					NamespaceSelector: metav1.LabelSelector{},
					PlatformObjects:   v1alpha1.GrantPermissionAllowed,
				}},
			},
		}
		explicitTunnel := &v1alpha1.CloudflareTunnel{
			ObjectMeta: metav1.ObjectMeta{Name: "explicit-tun", Namespace: "tenant-ds"},
			Spec:       v1alpha1.CloudflareTunnelSpec{AccountRef: corev1.LocalObjectReference{Name: account.Name}},
		}
		explicitGW := &gatewayv1.Gateway{
			ObjectMeta: metav1.ObjectMeta{Name: "explicit-gw", Namespace: "tenant-ds"},
			Spec: gatewayv1.GatewaySpec{
				GatewayClassName: gatewayv1.ObjectName(gwClass.Name),
				Infrastructure: &gatewayv1.GatewayInfrastructure{
					ParametersRef: &gatewayv1.LocalParametersReference{
						Group: v1alpha1.Group, Kind: "CloudflareTunnel", Name: explicitTunnel.Name,
					},
				},
			},
		}
		ds := &v1alpha1.DeviceSettings{
			ObjectMeta: metav1.ObjectMeta{Name: "default", Namespace: "custom-ds-op", Generation: 1},
			Spec:       v1alpha1.DeviceSettingsSpec{AccountRef: corev1.LocalObjectReference{Name: account.Name}},
			Status: v1alpha1.DeviceSettingsStatus{
				ObservedGeneration: 1,
				Conditions: []metav1.Condition{{
					Type: v1alpha1.DeviceSettingsConditionAccepted, Status: metav1.ConditionTrue, ObservedGeneration: 1,
				}},
			},
		}
		dsScheme := runtime.NewScheme()
		gomega.Expect(clientgoscheme.AddToScheme(dsScheme)).To(gomega.Succeed())
		gomega.Expect(gatewayv1.Install(dsScheme)).To(gomega.Succeed())
		gomega.Expect(v1alpha1.AddToScheme(dsScheme)).To(gomega.Succeed())
		dsClient := fakeNamespaceClient(dsScheme,
			gwClass, gwCfg, account, explicitTunnel, explicitGW, ds,
			&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "custom-ds-op"}},
			&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "tenant-ds"}},
		)
		dsReconciler := &GatewayReconciler{Client: dsClient, APIReader: dsClient, OperatorNamespace: "custom-ds-op"}
		dsRequests := dsReconciler.mapDeviceSettingsToGateways(testContext, ds)
		gomega.Expect(dsRequests).To(gomega.ContainElement(ctrl.Request{
			NamespacedName: client.ObjectKeyFromObject(explicitGW),
		}), "DeviceSettings change must wake Gateway referencing explicit CloudflareTunnel")

		// 3. Isolated envtest control plane with custom OperatorNamespace (NO flareway-system namespace!),
		// long (>63) names, and legacy label compatibility.
		customOpNS := "custom-operator-ns"
		isoEnv := &envtest.Environment{
			CRDDirectoryPaths: []string{
				filepath.Join("..", "..", "config", "crd", "bases"),
				filepath.Join(gatewayAPIModuleDirectory(), "config", "crd", "standard"),
			},
			ErrorIfCRDPathMissing: true,
		}
		isoCfg, err := startManagedEnv(isoEnv)
		gomega.Expect(err).NotTo(gomega.HaveOccurred())
		ginkgo.DeferCleanup(func() { _ = stopManagedEnv(isoEnv) })
		isoCfg.QPS = -1

		isoScheme := runtime.NewScheme()
		gomega.Expect(clientgoscheme.AddToScheme(isoScheme)).To(gomega.Succeed())
		gomega.Expect(gatewayv1.Install(isoScheme)).To(gomega.Succeed())
		gomega.Expect(v1alpha1.AddToScheme(isoScheme)).To(gomega.Succeed())

		skipNameValidation := true
		isoMgr, err := ctrl.NewManager(isoCfg, ctrl.Options{
			Scheme:     isoScheme,
			Metrics:    metricsserver.Options{BindAddress: "0"},
			Controller: config.Controller{SkipNameValidation: &skipNameValidation},
		})
		gomega.Expect(err).NotTo(gomega.HaveOccurred())

		isoAccountCF := newFakeAccountCloudflareFactory()
		isoTunnelCF := newFakeTunnelCloudflareFactory()
		isoAccessCF := newFakeAccessApplicationCloudflare()
		isoPrivateCF := newFakePrivateNetworkCloudflare()
		isoDeviceCF := new(fakeGlobalDeviceCloudflare)
		isoDeviceCF.reset(flarecloudflare.DeviceSettings{GatewayProxyEnabled: true, GatewayUDPProxyEnabled: true})
		isoSnapshots := newFakeSnapshotPublisher()

		gomega.Expect((&GatewayClassReconciler{Client: isoMgr.GetClient(), Scheme: isoMgr.GetScheme()}).SetupWithManager(isoMgr)).To(gomega.Succeed())
		gomega.Expect((&CloudflareAccountReconciler{Client: isoMgr.GetClient(), Scheme: isoMgr.GetScheme(), Cloudflare: isoAccountCF}).SetupWithManager(isoMgr)).To(gomega.Succeed())
		gomega.Expect((&GatewayReconciler{
			Client:            isoMgr.GetClient(),
			APIReader:         isoMgr.GetAPIReader(),
			Scheme:            isoMgr.GetScheme(),
			Snapshots:         isoSnapshots,
			OperatorNamespace: customOpNS,
		}).SetupWithManager(isoMgr)).To(gomega.Succeed())
		gomega.Expect((&CloudflareTunnelReconciler{
			Client:              isoMgr.GetClient(),
			APIReader:           isoMgr.GetAPIReader(),
			Scheme:              isoMgr.GetScheme(),
			NewCloudflareClient: isoTunnelCF.Client,
			OperatorNamespace:   customOpNS,
		}).SetupWithManager(isoMgr)).To(gomega.Succeed())
		gomega.Expect((&AccessApplicationReconciler{
			Client:              isoMgr.GetClient(),
			APIReader:           isoMgr.GetAPIReader(),
			Scheme:              isoMgr.GetScheme(),
			NewCloudflareClient: isoAccessCF.Client,
			OperatorNamespace:   customOpNS,
		}).SetupWithManager(isoMgr)).To(gomega.Succeed())
		gomega.Expect((&VirtualNetworkReconciler{
			Client:              isoMgr.GetClient(),
			Scheme:              isoMgr.GetScheme(),
			NewCloudflareClient: isoPrivateCF.Client,
		}).SetupWithManager(isoMgr)).To(gomega.Succeed())
		gomega.Expect((&NetworkRouteReconciler{
			Client:              isoMgr.GetClient(),
			Scheme:              isoMgr.GetScheme(),
			NewCloudflareClient: isoPrivateCF.Client,
		}).SetupWithManager(isoMgr)).To(gomega.Succeed())
		gomega.Expect((&HostnameRouteReconciler{
			Client:              isoMgr.GetClient(),
			Scheme:              isoMgr.GetScheme(),
			NewCloudflareClient: isoPrivateCF.Client,
			OperatorNamespace:   customOpNS,
		}).SetupWithManager(isoMgr)).To(gomega.Succeed())
		gomega.Expect((&DeviceSettingsReconciler{
			Client:              isoMgr.GetClient(),
			APIReader:           isoMgr.GetAPIReader(),
			Scheme:              isoMgr.GetScheme(),
			NewCloudflareClient: isoDeviceCF.Client,
		}).SetupWithManager(isoMgr)).To(gomega.Succeed())

		isoCtx, isoCancel := context.WithCancel(context.Background())
		ginkgo.DeferCleanup(isoCancel)
		go func() {
			defer ginkgo.GinkgoRecover()
			gomega.Expect(isoMgr.Start(isoCtx)).To(gomega.Succeed())
		}()
		gomega.Expect(isoMgr.GetCache().WaitForCacheSync(isoCtx)).To(gomega.BeTrue())

		isoClient := isoMgr.GetClient()
		isoReader := isoMgr.GetAPIReader()

		// Create ONLY customOpNS (NOT flareway-system) plus a long (>35+35>63) tenant namespace.
		gomega.Expect(isoClient.Create(isoCtx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{
			Name:   customOpNS,
			Labels: map[string]string{"kubernetes.io/metadata.name": customOpNS},
		}})).To(gomega.Succeed())

		longTenantNS := "tenant-" + strings.Repeat("x", 30)
		longGWName := "edge-" + strings.Repeat("y", 30)
		gomega.Expect(isoClient.Create(isoCtx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{
			Name:   longTenantNS,
			Labels: map[string]string{"pr5-4f": "yes", "kubernetes.io/metadata.name": longTenantNS},
		}})).To(gomega.Succeed())
		gomega.Expect(isoClient.Create(isoCtx, &corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{Name: "cf-token", Namespace: customOpNS},
			Data:       map[string][]byte{"token": []byte("tok")},
		})).To(gomega.Succeed())

		isoAcct := &v1alpha1.CloudflareAccount{
			ObjectMeta: metav1.ObjectMeta{Name: "iso-acct"},
			Spec: v1alpha1.CloudflareAccountSpec{
				AccountID: "0123456789abcdef0123456789abcdef",
				Credentials: v1alpha1.CloudflareAccountCredentials{
					APITokenSecretRef: v1alpha1.NamespacedSecretKeyReference{Name: "cf-token", Namespace: customOpNS, Key: "token"},
				},
				Grants: []v1alpha1.CloudflareAccountGrant{{
					NamespaceSelector: metav1.LabelSelector{MatchLabels: map[string]string{"pr5-4f": "yes"}},
					Hostnames:         []string{"*.internal.example"},
					Zones:             []string{"*"},
					Exposures:         []v1alpha1.Exposure{v1alpha1.ExposurePublic, v1alpha1.ExposurePrivate},
					PlatformObjects:   v1alpha1.GrantPermissionAllowed,
					PrivateRoutes: &v1alpha1.CloudflarePrivateRouteGrant{
						NetworkRouteSelector:  &metav1.LabelSelector{},
						HostnameRouteSelector: &metav1.LabelSelector{},
					},
				}},
			},
		}
		gomega.Expect(isoClient.Create(isoCtx, isoAcct)).To(gomega.Succeed())
		gomega.Eventually(func(g gomega.Gomega) {
			var cur v1alpha1.CloudflareAccount
			g.Expect(isoReader.Get(isoCtx, client.ObjectKeyFromObject(isoAcct), &cur)).To(gomega.Succeed())
			g.Expect(apimeta.IsStatusConditionTrue(cur.Status.Conditions, v1alpha1.CloudflareAccountConditionCredentialsValid)).To(gomega.BeTrue())
		}, 10*time.Second, 100*time.Millisecond).Should(gomega.Succeed())

		gomega.Expect(isoClient.Create(isoCtx, &v1alpha1.DeviceSettings{
			ObjectMeta: metav1.ObjectMeta{Name: "default", Namespace: longTenantNS},
			Spec: v1alpha1.DeviceSettingsSpec{
				AccountRef:             corev1.LocalObjectReference{Name: isoAcct.Name},
				ManagementPolicy:       v1alpha1.ManagementPolicyManaged,
				GatewayProxyEnabled:    new(true),
				GatewayUDPProxyEnabled: new(true),
			},
		})).To(gomega.Succeed())
		gomega.Expect(isoClient.Create(isoCtx, &v1alpha1.VirtualNetwork{
			ObjectMeta: metav1.ObjectMeta{Name: "default-vnet", Namespace: longTenantNS},
			Spec: v1alpha1.VirtualNetworkSpec{
				AccountRef: corev1.LocalObjectReference{Name: isoAcct.Name},
				Name:       "vnet-4f",
				IsDefault:  true,
			},
		})).To(gomega.Succeed())
		gomega.Expect(isoClient.Create(isoCtx, &v1alpha1.GatewayClassConfig{
			ObjectMeta: metav1.ObjectMeta{Name: "iso-cfg"},
			Spec:       v1alpha1.GatewayClassConfigSpec{AccountRef: &corev1.LocalObjectReference{Name: isoAcct.Name}},
		})).To(gomega.Succeed())
		gomega.Expect(isoClient.Create(isoCtx, &gatewayv1.GatewayClass{
			ObjectMeta: metav1.ObjectMeta{Name: "iso-class"},
			Spec: gatewayv1.GatewayClassSpec{
				ControllerName: gatewayapi.ControllerName,
				ParametersRef:  &gatewayv1.ParametersReference{Group: v1alpha1.Group, Kind: "GatewayClassConfig", Name: "iso-cfg"},
			},
		})).To(gomega.Succeed())
		gomega.Expect(isoClient.Create(isoCtx, &corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{Name: "tls-cert", Namespace: longTenantNS},
			Type:       corev1.SecretTypeTLS,
			Data:       qa92TLSSecretData(ginkgo.GinkgoT()),
		})).To(gomega.Succeed())

		privHost := gatewayv1.Hostname("svc.internal.example")
		longGW := &gatewayv1.Gateway{
			ObjectMeta: metav1.ObjectMeta{Name: longGWName, Namespace: longTenantNS},
			Spec: gatewayv1.GatewaySpec{
				GatewayClassName: "iso-class",
				Infrastructure: &gatewayv1.GatewayInfrastructure{
					ParametersRef: &gatewayv1.LocalParametersReference{
						Group: v1alpha1.Group, Kind: "CloudflareTunnel", Name: longGWName,
					},
				},
				Listeners: []gatewayv1.Listener{{
					Name: "priv", Hostname: &privHost, Port: 443, Protocol: gatewayv1.HTTPSProtocolType,
					TLS: &gatewayv1.ListenerTLSConfig{
						Mode:            new(gatewayv1.TLSModeTerminate),
						CertificateRefs: []gatewayv1.SecretObjectReference{{Name: "tls-cert"}},
					},
				}},
			},
		}
		isoTunKey := types.NamespacedName{Namespace: longTenantNS, Name: longGWName}
		isoTunnel := &v1alpha1.CloudflareTunnel{
			ObjectMeta: metav1.ObjectMeta{Name: longGWName, Namespace: longTenantNS},
			Spec: v1alpha1.CloudflareTunnelSpec{
				AccountRef: corev1.LocalObjectReference{Name: isoAcct.Name},
				Listeners:  []v1alpha1.CloudflareTunnelListener{{Name: "priv", Exposure: v1alpha1.ExposurePrivate}},
			},
		}
		gomega.Expect(isoClient.Create(isoCtx, isoTunnel)).To(gomega.Succeed())
		gomega.Expect(isoClient.Create(isoCtx, longGW)).To(gomega.Succeed())

		// Verify xDS CA Secret, NetworkPolicy, Bootstrap ConfigMap, and platform HostnameRoute all target customOpNS,
		// with valid <=63-char labels on long (>63) names.
		irKey := &ir.Gateway{Key: client.ObjectKeyFromObject(longGW)}
		isoRouteKey := types.NamespacedName{
			Namespace: customOpNS,
			Name:      privateHostnameRouteName(longTenantNS, longGWName, "priv"),
		}
		gomega.Eventually(func(g gomega.Gomega) {
			var ca corev1.Secret
			g.Expect(isoReader.Get(isoCtx, types.NamespacedName{Namespace: customOpNS, Name: pki.CASecretName}, &ca)).To(gomega.Succeed())

			var np networkingv1.NetworkPolicy
			g.Expect(isoReader.Get(isoCtx, types.NamespacedName{Namespace: longTenantNS, Name: dataplane.ResourceName(irKey)}, &np)).To(gomega.Succeed())
			g.Expect(np.Spec.Egress[0].To[0].NamespaceSelector.MatchLabels["kubernetes.io/metadata.name"]).To(gomega.Equal(customOpNS))

			var cm corev1.ConfigMap
			g.Expect(isoReader.Get(isoCtx, types.NamespacedName{Namespace: longTenantNS, Name: dataplane.BootstrapConfigMapName(irKey)}, &cm)).To(gomega.Succeed())
			g.Expect(cm.Data["bootstrap.yaml"]).To(gomega.ContainSubstring(fmt.Sprintf("flareway-xds.%s.svc.cluster.local", customOpNS)))

			var hr v1alpha1.HostnameRoute
			g.Expect(isoReader.Get(isoCtx, isoRouteKey, &hr)).To(gomega.Succeed())
			g.Expect(len(hr.Labels[generatedGatewayLabel])).To(gomega.BeNumerically("<=", 63))
			g.Expect(hr.Status.RouteID).NotTo(gomega.BeEmpty())
		}, 30*time.Second, 200*time.Millisecond).Should(gomega.Succeed())

		// Create NetworkRoute + AccessApplication with >63 char ns+name; verify private-tunnels-<uid> in customOpNS
		// and CloudflareTunnel reading it from customOpNS.
		nr := &v1alpha1.NetworkRoute{
			ObjectMeta: metav1.ObjectMeta{Name: "nr-" + strings.Repeat("z", 30), Namespace: longTenantNS},
			Spec: v1alpha1.NetworkRouteSpec{
				AccountRef:        corev1.LocalObjectReference{Name: isoAcct.Name},
				Network:           "10.50.0.0/16",
				TunnelRef:         v1alpha1.TunnelReference{Kind: v1alpha1.TunnelReferenceKindCloudflareTunnel, Name: longGWName},
				VirtualNetworkRef: &corev1.LocalObjectReference{Name: "default-vnet"},
				AllowedNamespaces: v1alpha1.AllowedNamespaces{From: v1alpha1.AllowedNamespaceFromSame},
			},
		}
		gomega.Expect(isoClient.Create(isoCtx, nr)).To(gomega.Succeed())
		gomega.Eventually(func(g gomega.Gomega) {
			var cur v1alpha1.NetworkRoute
			g.Expect(isoReader.Get(isoCtx, client.ObjectKeyFromObject(nr), &cur)).To(gomega.Succeed())
			g.Expect(apimeta.IsStatusConditionTrue(cur.Status.Conditions, v1alpha1.PrivateNetworkConditionReady)).To(gomega.BeTrue())
			g.Expect(cur.Status.Applied.VirtualNetworkID).NotTo(gomega.BeEmpty())
		}, 15*time.Second, 200*time.Millisecond).Should(gomega.Succeed())

		longApp := &v1alpha1.AccessApplication{
			ObjectMeta: metav1.ObjectMeta{Name: "app-" + strings.Repeat("a", 30), Namespace: longTenantNS},
			Spec: v1alpha1.AccessApplicationSpec{
				AccountRef: corev1.LocalObjectReference{Name: isoAcct.Name},
				Type:       v1alpha1.AccessApplicationTypeSelfHosted,
				SelfHosted: &v1alpha1.AccessSelfHostedApplicationSpec{},
				Application: v1alpha1.AccessApplicationSettings{
					Name: longTenantNS + "/long-app", SessionDuration: "1h",
				},
				Policies: []v1alpha1.AccessApplicationPolicyReference{{
					ExternalRef: &v1alpha1.AccessApplicationPolicyExternalReference{PolicyID: "policy-allow"},
				}},
				Destinations: []v1alpha1.AccessApplicationDestinationSpec{{
					Type: v1alpha1.AccessApplicationDestinationPrivate,
					Private: &v1alpha1.AccessPrivateDestinationSpec{
						NetworkRouteRef: &corev1.LocalObjectReference{Name: nr.Name},
						PortRange:       "5432",
					},
				}},
			},
		}
		gomega.Expect(isoClient.Create(isoCtx, longApp)).To(gomega.Succeed())

		gomega.Eventually(func(g gomega.Gomega) {
			var cur v1alpha1.AccessApplication
			g.Expect(isoReader.Get(isoCtx, client.ObjectKeyFromObject(longApp), &cur)).To(gomega.Succeed())
			g.Expect(cur.Status.ApplicationID).NotTo(gomega.BeEmpty(), "longApp status=%#v", cur.Status)

			var ledger corev1.Secret
			g.Expect(isoReader.Get(isoCtx, types.NamespacedName{
				Namespace: customOpNS, Name: privateTunnelLedgerSecretName(cur.UID),
			}, &ledger)).To(gomega.Succeed())
			g.Expect(len(ledger.Labels[accessApplicationPrivateTunnelsLabel])).To(gomega.BeNumerically("<=", 63))
			keys, parseErr := parsePrivateTunnelKeys(ledger.Data[accessApplicationPrivateTunnelsKey])
			g.Expect(parseErr).NotTo(gomega.HaveOccurred())
			g.Expect(keys).To(gomega.Equal([]string{isoTunKey.String()}))
		}, 25*time.Second, 200*time.Millisecond).Should(gomega.Succeed())

		// Legacy label compatibility: verify a legacy ns--name HostnameRoute and private-tunnels-<uid> Secret in customOpNS
		// remain readable and cleanable.
		legacyHR := &v1alpha1.HostnameRoute{
			ObjectMeta: metav1.ObjectMeta{
				Namespace: customOpNS,
				Name:      "legacy-hr-4f",
				Labels: map[string]string{
					generatedPlatformObjectLabel:  "true",
					generatedSourceNamespaceLabel: "shortns",
					generatedGatewayLabel:         "shortns--legacy-gw",
				},
			},
			Spec: v1alpha1.HostnameRouteSpec{
				AccountRef: corev1.LocalObjectReference{Name: isoAcct.Name},
				Hostname:   "legacy.internal.example",
				TunnelRef: v1alpha1.TunnelReference{
					Kind:      v1alpha1.TunnelReferenceKindCloudflareTunnel,
					Name:      "legacy-gw",
					Namespace: "shortns",
				},
			},
		}
		gomega.Expect(isoClient.Create(isoCtx, legacyHR)).To(gomega.Succeed())
		isoGWReconciler := &GatewayReconciler{Client: isoClient, APIReader: isoReader, OperatorNamespace: customOpNS}
		_, err = isoGWReconciler.cleanupOwnedPlatformHostnameRoutes(isoCtx, &gatewayv1.Gateway{
			ObjectMeta: metav1.ObjectMeta{Namespace: "shortns", Name: "legacy-gw", UID: "legacy-gw-uid"},
		})
		gomega.Expect(err).NotTo(gomega.HaveOccurred())
		gomega.Eventually(func() bool {
			return apierrors.IsNotFound(isoReader.Get(isoCtx, client.ObjectKeyFromObject(legacyHR), &v1alpha1.HostnameRoute{}))
		}, 10*time.Second, 100*time.Millisecond).Should(gomega.BeTrue(),
			"legacy ns--name HostnameRoute must be cleaned up by GatewayReconciler")

		legacyApp := &v1alpha1.AccessApplication{
			ObjectMeta: metav1.ObjectMeta{Name: "legacy-app", Namespace: "shortns", UID: "legacy-uid-4f"},
		}
		legacyLedger := &corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{
				Namespace: customOpNS,
				Name:      privateTunnelLedgerSecretName(legacyApp.UID),
				Labels:    map[string]string{accessApplicationPrivateTunnelsLabel: "shortns--legacy-app"},
			},
			Data: map[string][]byte{accessApplicationPrivateTunnelsKey: []byte(`["shortns/tun"]`)},
		}
		legacyClient := fakeNamespaceClient(isoScheme, legacyLedger)
		legacyAppReconciler := &AccessApplicationReconciler{Client: legacyClient, APIReader: legacyClient, OperatorNamespace: customOpNS}
		legacyKeys, err := legacyAppReconciler.privateTunnelLedger(isoCtx, legacyApp)
		gomega.Expect(err).NotTo(gomega.HaveOccurred())
		gomega.Expect(legacyKeys).To(gomega.Equal([]string{"shortns/tun"}))

		legacyTunReconciler := &CloudflareTunnelReconciler{Client: legacyClient, APIReader: legacyClient, OperatorNamespace: customOpNS}
		legacyRaw, err := runtime.DefaultUnstructuredConverter.ToUnstructured(legacyApp)
		gomega.Expect(err).NotTo(gomega.HaveOccurred())
		tunLegacyKeys, err := legacyTunReconciler.privateTunnelLedgerForApplication(isoCtx, &unstructured.Unstructured{Object: legacyRaw})
		gomega.Expect(err).NotTo(gomega.HaveOccurred())
		gomega.Expect(tunLegacyKeys).To(gomega.Equal([]string{"shortns/tun"}))

		isoTunReconciler := &CloudflareTunnelReconciler{Client: isoClient, APIReader: isoReader, OperatorNamespace: customOpNS}
		var storedLongApp v1alpha1.AccessApplication
		gomega.Expect(isoReader.Get(isoCtx, client.ObjectKeyFromObject(longApp), &storedLongApp)).To(gomega.Succeed())
		longRaw, err := runtime.DefaultUnstructuredConverter.ToUnstructured(&storedLongApp)
		gomega.Expect(err).NotTo(gomega.HaveOccurred())
		tunLongKeys, err := isoTunReconciler.privateTunnelLedgerForApplication(isoCtx, &unstructured.Unstructured{Object: longRaw})
		gomega.Expect(err).NotTo(gomega.HaveOccurred())
		gomega.Expect(tunLongKeys).To(gomega.Equal([]string{isoTunKey.String()}))

		// Orphaned legacy private-tunnels-<uid> Secret in customOpNS must also be garbage-collected cleanly.
		orphanLegacyLedger := legacyLedger.DeepCopy()
		orphanLegacyLedger.ResourceVersion = ""
		gomega.Expect(isoClient.Create(isoCtx, orphanLegacyLedger)).To(gomega.Succeed())
		gomega.Eventually(func() bool {
			return apierrors.IsNotFound(isoReader.Get(isoCtx, client.ObjectKeyFromObject(orphanLegacyLedger), &corev1.Secret{}))
		}, 15*time.Second, 100*time.Millisecond).Should(gomega.BeTrue(),
			"orphaned legacy private-tunnels-<uid> Secret in customOpNS must be garbage-collected")

		// Confirm flareway-system was never created or needed.
		gomega.Expect(apierrors.IsNotFound(isoReader.Get(isoCtx, types.NamespacedName{Name: dataplane.DefaultOperatorNamespace}, &corev1.Namespace{}))).To(gomega.BeTrue())
	})

	ginkgo.It("QA-4F-2 preserves immutable Deployment spec.selector on upgrade of pre-PR5 Gateways", func() {
		fixtureID := fixtureCounter.Add(1)
		nsName := fmt.Sprintf("pr5-4f2-%d", fixtureID)
		gwName := "gw--upgrade--test"
		legacyLabel := nsName + "--" + gwName // legacy pre-PR5 format with "--" (<=63 chars)
		gomega.Expect(len(legacyLabel)).To(gomega.BeNumerically("<=", 63))

		operatorNS := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: dataplane.DefaultOperatorNamespace}}
		if err := testClient.Create(testContext, operatorNS); err != nil {
			gomega.Expect(apierrors.IsAlreadyExists(err)).To(gomega.BeTrue())
		}
		ns := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{
			Name:   nsName,
			Labels: map[string]string{"kubernetes.io/metadata.name": nsName},
		}}
		gomega.Expect(testClient.Create(testContext, ns)).To(gomega.Succeed())
		ginkgo.DeferCleanup(func() {
			forceDeleteNamespaceResources(
				nsName,
				func() client.ObjectList { return &gatewayv1.GatewayList{} },
				func() client.ObjectList { return &appsv1.DeploymentList{} },
				func() client.ObjectList { return &corev1.ServiceList{} },
				func() client.ObjectList { return &networkingv1.NetworkPolicyList{} },
				func() client.ObjectList { return &corev1.ConfigMapList{} },
				func() client.ObjectList { return &corev1.SecretList{} },
			)
		})

		cfg := &v1alpha1.GatewayClassConfig{
			ObjectMeta: metav1.ObjectMeta{Name: fmt.Sprintf("cfg-4f2-%d", fixtureID)},
			Spec:       v1alpha1.GatewayClassConfigSpec{ConformanceMode: true},
		}
		gomega.Expect(testClient.Create(testContext, cfg)).To(gomega.Succeed())
		ginkgo.DeferCleanup(func() { _ = client.IgnoreNotFound(testClient.Delete(testContext, cfg)) })

		gwClassName := fmt.Sprintf("class-4f2-%d", fixtureID)
		gw := &gatewayv1.Gateway{
			ObjectMeta: metav1.ObjectMeta{Name: gwName, Namespace: nsName},
			Spec: gatewayv1.GatewaySpec{
				GatewayClassName: gatewayv1.ObjectName(gwClassName),
				Listeners: []gatewayv1.Listener{{
					Name: "http", Port: 80, Protocol: gatewayv1.HTTPProtocolType,
				}},
			},
		}
		gomega.Expect(testClient.Create(testContext, gw)).To(gomega.Succeed())
		gomega.Eventually(func(g gomega.Gomega) {
			var cur gatewayv1.Gateway
			g.Expect(testAPIReader.Get(testContext, client.ObjectKeyFromObject(gw), &cur)).To(gomega.Succeed())
			gw = &cur
			g.Expect(gw.UID).NotTo(gomega.BeEmpty())
		}, 10*time.Second, 100*time.Millisecond).Should(gomega.Succeed())

		// Pre-create a pre-PR5 Deployment owned by gw before the GatewayClass exists so
		// GatewayReconciler never races to create the Deployment first.
		irGW := &ir.Gateway{Key: client.ObjectKeyFromObject(gw), UID: gw.UID}
		dep := dataplane.BuildDeployment(irGW, cfg, dataplane.BootstrapConfigMapName(irGW), "legacyhash")
		dep.Labels[dataplane.GatewayLabelKey] = legacyLabel
		dep.Spec.Selector.MatchLabels[dataplane.GatewayLabelKey] = legacyLabel
		dep.Spec.Template.Labels[dataplane.GatewayLabelKey] = legacyLabel
		controller := true
		blockOwner := true
		dep.OwnerReferences = []metav1.OwnerReference{{
			APIVersion: gatewayv1.GroupVersion.String(), Kind: "Gateway", Name: gw.Name, UID: gw.UID,
			Controller: &controller, BlockOwnerDeletion: &blockOwner,
		}}
		depKey := client.ObjectKeyFromObject(dep)
		gomega.Expect(testClient.Create(testContext, dep)).To(gomega.Succeed())
		// Wait until the manager informer cache observes the seeded Deployment before
		// creating the GatewayClass so the very first reconcile reads it.
		gomega.Eventually(func() error {
			return testClient.Get(testContext, depKey, &appsv1.Deployment{})
		}, 10*time.Second, 25*time.Millisecond).Should(gomega.Succeed())

		gwClass := &gatewayv1.GatewayClass{
			ObjectMeta: metav1.ObjectMeta{Name: gwClassName},
			Spec: gatewayv1.GatewayClassSpec{
				ControllerName: gatewayapi.ControllerName,
				ParametersRef: &gatewayv1.ParametersReference{
					Group: v1alpha1.Group, Kind: "GatewayClassConfig", Name: cfg.Name,
				},
			},
		}
		gomega.Expect(testClient.Create(testContext, gwClass)).To(gomega.Succeed())
		ginkgo.DeferCleanup(func() { _ = client.IgnoreNotFound(testClient.Delete(testContext, gwClass)) })

		// Trigger Gateway reconciliation; must preserve legacyLabel on Deployment spec.selector without Invalid rejection,
		// and align Service, PDB, and NetworkPolicy selectors to match Pods.
		gomega.Eventually(func(g gomega.Gomega) {
			var curGW gatewayv1.Gateway
			g.Expect(testAPIReader.Get(testContext, client.ObjectKeyFromObject(gw), &curGW)).To(gomega.Succeed())

			var curDep appsv1.Deployment
			g.Expect(testAPIReader.Get(testContext, depKey, &curDep)).To(gomega.Succeed())
			g.Expect(curDep.Spec.Selector.MatchLabels[dataplane.GatewayLabelKey]).To(gomega.Equal(legacyLabel))
			g.Expect(curDep.Spec.Template.Labels[dataplane.GatewayLabelKey]).To(gomega.Equal(legacyLabel))
			g.Expect(curDep.Annotations[dataplane.ConfigHashKey]).NotTo(gomega.Equal("legacyhash"))

			var curSvc corev1.Service
			g.Expect(testAPIReader.Get(testContext, types.NamespacedName{Namespace: nsName, Name: dataplane.ResourceName(irGW)}, &curSvc)).To(gomega.Succeed())
			g.Expect(curSvc.Spec.Selector[dataplane.GatewayLabelKey]).To(gomega.Equal(legacyLabel))

			var curNP networkingv1.NetworkPolicy
			g.Expect(testAPIReader.Get(testContext, types.NamespacedName{Namespace: nsName, Name: dataplane.ResourceName(irGW)}, &curNP)).To(gomega.Succeed())
			g.Expect(curNP.Spec.PodSelector.MatchLabels[dataplane.GatewayLabelKey]).To(gomega.Equal(legacyLabel))

			prog := gatewayCondition(curGW.Status.Conditions, string(gatewayv1.GatewayConditionProgrammed))
			if prog != nil {
				g.Expect(prog.Reason).NotTo(gomega.Equal("Invalid"), "upgrade must not hit immutable spec.selector rejection: %#v", prog)
			}
		}, 15*time.Second, 200*time.Millisecond).Should(gomega.Succeed())
	})
})

func fakeNamespaceClient(scheme *runtime.Scheme, objects ...client.Object) client.Client {
	return accessApplicationTestClientBuilder(scheme).WithObjects(objects...).Build()
}
