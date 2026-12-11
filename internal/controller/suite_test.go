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
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	cachev3 "github.com/envoyproxy/go-control-plane/pkg/cache/v3"
	ginkgo "github.com/onsi/ginkgo/v2"
	gomega "github.com/onsi/gomega"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	apimeta "k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/envtest"
	metricsserver "sigs.k8s.io/controller-runtime/pkg/metrics/server"
	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"

	v1alpha1 "github.com/isac322/flareway/api/v1alpha1"
	"github.com/isac322/flareway/internal/dataplane"
	"github.com/isac322/flareway/internal/ir"
	"github.com/isac322/flareway/internal/xds/translator"
)

var (
	testClient                       client.Client
	testAPIReader                    client.Reader
	testContext                      context.Context
	testCancel                       context.CancelFunc
	testEnv                          *envtest.Environment
	testSnapshots                    *fakeSnapshotPublisher
	testTunnelCloudflare             *fakeTunnelCloudflareFactory
	testAccessCloudflare             *fakeAccessApplicationCloudflare
	testResourceAccessCloudflare     *fakeAccessResourceCloudflare
	testPrivateNetworkCloudflare     *fakePrivateNetworkCloudflare
	testGlobalDeviceCloudflare       *fakeGlobalDeviceCloudflare
	testGlobalOrganizationCloudflare *fakeGlobalOrganizationCloudflare
	testGlobalGatewayCloudflare      *fakeGlobalGatewayCloudflare

	testSnapshotBuildFailures sync.Map
)

func TestControllers(t *testing.T) {
	gomega.RegisterFailHandler(ginkgo.Fail)
	ginkgo.RunSpecs(t, "Controller Envtest Suite")
}

var _ = ginkgo.BeforeSuite(func() {
	gatewayAPIDir := gatewayAPIModuleDirectory()
	testEnv = &envtest.Environment{
		CRDDirectoryPaths: []string{
			filepath.Join("..", "..", "config", "crd", "bases"),
			filepath.Join(gatewayAPIDir, "config", "crd", "standard"),
		},
		ErrorIfCRDPathMissing: true,
	}

	config, err := startManagedEnv(testEnv)
	gomega.Expect(err).NotTo(gomega.HaveOccurred())
	gomega.Expect(config).NotTo(gomega.BeNil())
	config.QPS = -1

	scheme := runtime.NewScheme()
	gomega.Expect(clientgoscheme.AddToScheme(scheme)).To(gomega.Succeed())
	gomega.Expect(gatewayv1.Install(scheme)).To(gomega.Succeed())
	gomega.Expect(v1alpha1.AddToScheme(scheme)).To(gomega.Succeed())

	manager, err := ctrl.NewManager(config, ctrl.Options{
		Scheme:  scheme,
		Metrics: metricsserver.Options{BindAddress: "0"},
	})
	gomega.Expect(err).NotTo(gomega.HaveOccurred())

	testSnapshots = newFakeSnapshotPublisher()
	gomega.Expect((&GatewayClassReconciler{Client: manager.GetClient(), Scheme: manager.GetScheme()}).SetupWithManager(manager)).To(gomega.Succeed())
	gomega.Expect((&CloudflareAccountReconciler{
		Client:     manager.GetClient(),
		Scheme:     manager.GetScheme(),
		Cloudflare: testAccountCloudflare,
	}).SetupWithManager(manager)).To(gomega.Succeed())
	gomega.Expect((&GatewayReconciler{
		Client:            manager.GetClient(),
		APIReader:         manager.GetAPIReader(),
		Scheme:            manager.GetScheme(),
		Snapshots:         testSnapshots,
		BuildSnapshot:     controlledSnapshotBuild,
		OperatorNamespace: dataplane.DefaultOperatorNamespace,
	}).SetupWithManager(manager)).To(gomega.Succeed())
	testTunnelCloudflare = newFakeTunnelCloudflareFactory()
	gomega.Expect((&CloudflareTunnelReconciler{
		Client:              manager.GetClient(),
		APIReader:           manager.GetAPIReader(),
		Scheme:              manager.GetScheme(),
		OperatorNamespace:   dataplane.DefaultOperatorNamespace,
		NewCloudflareClient: testTunnelCloudflare.Client,
	}).SetupWithManager(manager)).To(gomega.Succeed())
	testAccessCloudflare = newFakeAccessApplicationCloudflare()
	gomega.Expect((&AccessApplicationReconciler{
		Client:              manager.GetClient(),
		APIReader:           manager.GetAPIReader(),
		Scheme:              manager.GetScheme(),
		NewCloudflareClient: testAccessCloudflare.Client,
		OperatorNamespace:   dataplane.DefaultOperatorNamespace,
	}).SetupWithManager(manager)).To(gomega.Succeed())
	testResourceAccessCloudflare = newFakeAccessResourceCloudflare()
	accessClient := testResourceAccessCloudflare.Client
	gomega.Expect((&AccessPolicyReconciler{Client: manager.GetClient(), Scheme: manager.GetScheme(), NewCloudflareClient: accessClient}).SetupWithManager(manager)).To(gomega.Succeed())
	gomega.Expect((&AccessGroupReconciler{Client: manager.GetClient(), Scheme: manager.GetScheme(), NewCloudflareClient: accessClient}).SetupWithManager(manager)).To(gomega.Succeed())
	gomega.Expect((&IdentityProviderReconciler{Client: manager.GetClient(), Scheme: manager.GetScheme(), NewCloudflareClient: accessClient}).SetupWithManager(manager)).To(gomega.Succeed())
	gomega.Expect((&DevicePostureRuleReconciler{Client: manager.GetClient(), Scheme: manager.GetScheme(), NewCloudflareClient: accessClient}).SetupWithManager(manager)).To(gomega.Succeed())
	gomega.Expect((&ServiceTokenReconciler{Client: manager.GetClient(), Scheme: manager.GetScheme(), NewCloudflareClient: accessClient}).SetupWithManager(manager)).To(gomega.Succeed())
	testPrivateNetworkCloudflare = newFakePrivateNetworkCloudflare()
	privateNetworkClient := testPrivateNetworkCloudflare.Client
	gomega.Expect((&VirtualNetworkReconciler{Client: manager.GetClient(), Scheme: manager.GetScheme(), NewCloudflareClient: privateNetworkClient}).SetupWithManager(manager)).To(gomega.Succeed())
	gomega.Expect((&NetworkRouteReconciler{Client: manager.GetClient(), Scheme: manager.GetScheme(), NewCloudflareClient: privateNetworkClient}).SetupWithManager(manager)).To(gomega.Succeed())
	gomega.Expect((&HostnameRouteReconciler{
		Client: manager.GetClient(), Scheme: manager.GetScheme(), NewCloudflareClient: privateNetworkClient,
		OperatorNamespace: dataplane.DefaultOperatorNamespace,
	}).SetupWithManager(manager)).To(gomega.Succeed())
	gomega.Expect((&DeviceProfileReconciler{
		Client: manager.GetClient(), Scheme: manager.GetScheme(),
		NewCloudflareClient: testDeviceProfileCloudflare.Client,
	}).SetupWithManager(manager)).To(gomega.Succeed())
	testGlobalDeviceCloudflare = new(fakeGlobalDeviceCloudflare)
	gomega.Expect((&DeviceSettingsReconciler{
		Client: manager.GetClient(), Scheme: manager.GetScheme(),
		APIReader:           manager.GetAPIReader(),
		NewCloudflareClient: testGlobalDeviceCloudflare.Client,
	}).SetupWithManager(manager)).To(gomega.Succeed())
	testGlobalOrganizationCloudflare = new(fakeGlobalOrganizationCloudflare)
	gomega.Expect((&ZeroTrustOrganizationReconciler{
		Client: manager.GetClient(), Scheme: manager.GetScheme(),
		APIReader:           manager.GetAPIReader(),
		NewCloudflareClient: testGlobalOrganizationCloudflare.Client,
	}).SetupWithManager(manager)).To(gomega.Succeed())
	testGlobalGatewayCloudflare = newFakeGlobalGatewayCloudflare()
	gomega.Expect((&ZeroTrustListReconciler{
		Client: manager.GetClient(), Scheme: manager.GetScheme(),
		APIReader:           manager.GetAPIReader(),
		NewCloudflareClient: testGlobalGatewayCloudflare.Client,
	}).SetupWithManager(manager)).To(gomega.Succeed())
	gomega.Expect((&ZeroTrustGatewayPolicyReconciler{
		Client: manager.GetClient(), Scheme: manager.GetScheme(),
		APIReader:           manager.GetAPIReader(),
		NewCloudflareClient: testGlobalGatewayCloudflare.Client,
	}).SetupWithManager(manager)).To(gomega.Succeed())

	testContext, testCancel = context.WithCancel(context.Background())
	go func() {
		defer ginkgo.GinkgoRecover()
		gomega.Expect(manager.Start(testContext)).To(gomega.Succeed())
	}()
	gomega.Expect(manager.GetCache().WaitForCacheSync(testContext)).To(gomega.BeTrue())
	testClient = manager.GetClient()
	testAPIReader = manager.GetAPIReader()
})

var _ = ginkgo.AfterSuite(func() {
	if testCancel != nil {
		testCancel()
	}
	if testEnv != nil {
		gomega.Expect(stopManagedEnv(testEnv)).To(gomega.Succeed())
	}
})

func controlledSnapshotBuild(gateway *ir.Gateway, cfg *v1alpha1.GatewayClassConfig) (*cachev3.Snapshot, error) {
	if failure, ok := testSnapshotBuildFailures.Load(gateway.Key.String()); ok {
		return nil, failure.(error)
	}
	return translator.Build(gateway, cfg)
}

func gatewayAPIModuleDir() (string, error) {
	command := exec.Command("go", "list", "-m", "-f", "{{.Dir}}", "sigs.k8s.io/gateway-api")
	output, err := command.Output()
	if err != nil {
		return "", err
	}
	directory := strings.TrimSpace(string(output))
	if directory == "" {
		return "", fmt.Errorf("empty sigs.k8s.io/gateway-api module directory")
	}
	return directory, nil
}

func gatewayAPIModuleDirectory() string {
	directory, err := gatewayAPIModuleDir()
	gomega.ExpectWithOffset(1, err).NotTo(gomega.HaveOccurred())
	gomega.ExpectWithOffset(1, directory).NotTo(gomega.BeEmpty())
	return directory
}

type fakeSnapshotPublisher struct {
	mu        sync.RWMutex
	snapshots map[string]*cachev3.Snapshot
	versions  map[string]string
	acked     map[string]string
	nacks     map[string]snapshotNACK
}

func newFakeSnapshotPublisher() *fakeSnapshotPublisher {
	return &fakeSnapshotPublisher{
		snapshots: make(map[string]*cachev3.Snapshot),
		versions:  make(map[string]string),
		acked:     make(map[string]string),
		nacks:     make(map[string]snapshotNACK),
	}
}

func (p *fakeSnapshotPublisher) ClearSnapshot(key string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	delete(p.snapshots, key)
	delete(p.versions, key)
	delete(p.acked, key)
	delete(p.nacks, key)
}

func (p *fakeSnapshotPublisher) SetSnapshot(_ context.Context, key string, snapshot *cachev3.Snapshot) error {
	version, err := translator.SnapshotVersion(snapshot)
	if err != nil {
		return err
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.versions[key] != version {
		delete(p.nacks, key)
	}
	p.snapshots[key] = snapshot
	p.versions[key] = version
	return nil
}

func (p *fakeSnapshotPublisher) IsACKed(key, version string) bool {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.acked[key] == version
}

func (p *fakeSnapshotPublisher) IsACKedForNodes(key, version string, _ []string) bool {
	return p.IsACKed(key, version)
}

func (p *fakeSnapshotPublisher) LastNACK(key string) (string, string, bool) {
	p.mu.RLock()
	defer p.mu.RUnlock()
	nack, ok := p.nacks[key]
	return nack.version, nack.detail, ok
}

type snapshotNACK struct {
	version string
	detail  string
}

func (p *fakeSnapshotPublisher) NACK(key, detail string) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	version := p.versions[key]
	if version == "" {
		return fmt.Errorf("no snapshot has been published for %s", key)
	}
	delete(p.acked, key)
	p.nacks[key] = snapshotNACK{version: version, detail: detail}
	return nil
}

func (p *fakeSnapshotPublisher) ACK(key string) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	version := p.versions[key]
	if version == "" {
		return fmt.Errorf("no snapshot has been published for %s", key)
	}
	p.acked[key] = version
	return nil
}

func (p *fakeSnapshotPublisher) Version(key string) string {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.versions[key]
}

// forceDeleteObjectAndWait deletes a Kubernetes object, strips any finalizers
// added concurrently by active controllers, and waits until APIReader observes
// NotFound so subsequent Ginkgo specs cannot observe zombie reconciles.
func forceDeleteObjectAndWait(obj client.Object) {
	if testClient == nil || testAPIReader == nil || obj == nil {
		return
	}
	ctx := context.Background()
	key := client.ObjectKeyFromObject(obj)
	_ = client.IgnoreNotFound(testClient.Delete(ctx, obj, client.GracePeriodSeconds(0)))
	gomega.Eventually(func() bool {
		copyObj, ok := obj.DeepCopyObject().(client.Object)
		if !ok {
			return true
		}
		err := testAPIReader.Get(ctx, key, copyObj)
		if apierrors.IsNotFound(err) {
			return true
		}
		if err != nil {
			return false
		}
		if len(copyObj.GetFinalizers()) > 0 {
			before := copyObj.DeepCopyObject().(client.Object)
			copyObj.SetFinalizers(nil)
			_ = testClient.Patch(ctx, copyObj, client.MergeFrom(before))
		}
		if copyObj.GetDeletionTimestamp().IsZero() {
			_ = client.IgnoreNotFound(testClient.Delete(ctx, copyObj, client.GracePeriodSeconds(0)))
		}
		return false
	}, 10*time.Second, 25*time.Millisecond).Should(gomega.BeTrue())
}

// forceDeleteNamespaceResources deletes all objects returned by listBuilders in
// namespace (stripping finalizers repeatedly until APIReader reports none
// remain) and then deletes the Namespace itself.
func forceDeleteNamespaceResources(namespace string, listBuilders ...func() client.ObjectList) {
	if testClient == nil || testAPIReader == nil || namespace == "" {
		return
	}
	ctx := context.Background()
	gomega.Eventually(func() bool {
		remaining := 0
		listFailed := false
		for _, newList := range listBuilders {
			list := newList()
			if err := testAPIReader.List(ctx, list, client.InNamespace(namespace)); err != nil {
				listFailed = true
				continue
			}
			items, err := apimeta.ExtractList(list)
			if err != nil {
				listFailed = true
				continue
			}
			if len(items) == 0 {
				continue
			}
			for _, raw := range items {
				obj, ok := raw.(client.Object)
				if !ok {
					continue
				}
				remaining++
				if len(obj.GetFinalizers()) > 0 {
					before := obj.DeepCopyObject().(client.Object)
					obj.SetFinalizers(nil)
					_ = testClient.Patch(ctx, obj, client.MergeFrom(before))
				}
				if obj.GetDeletionTimestamp().IsZero() {
					_ = client.IgnoreNotFound(testClient.Delete(ctx, obj, client.GracePeriodSeconds(0)))
				}
			}
		}
		return !listFailed && remaining == 0
	}, 10*time.Second, 25*time.Millisecond).Should(gomega.BeTrue())
	_ = client.IgnoreNotFound(testClient.Delete(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: namespace}}))
}
