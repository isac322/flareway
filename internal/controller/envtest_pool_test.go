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
	"errors"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"sync"
	"syscall"
	"testing"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	apiextensionsv1 "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/kubernetes"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	"k8s.io/client-go/rest"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/envtest"
	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"
	gatewayv1beta1 "sigs.k8s.io/gateway-api/apis/v1beta1"

	v1alpha1 "github.com/isac322/flareway/api/v1alpha1"
	"github.com/isac322/flareway/internal/dataplane"
)

type sharedEnvPool struct {
	mu      sync.Mutex
	env     *envtest.Environment
	cfg     *rest.Config
	started bool
}

var (
	sharedNoMgrPool sharedEnvPool
	sharedMgrPool   sharedEnvPool

	envRegistryMu   sync.Mutex
	envStartWG      sync.WaitGroup
	envStopWG       sync.WaitGroup
	envShuttingDown bool
	managedEnvs     = make(map[*envtest.Environment]struct{})
)

func startManagedEnv(env *envtest.Environment) (*rest.Config, error) {
	envRegistryMu.Lock()
	if envShuttingDown {
		envRegistryMu.Unlock()
		return nil, context.Canceled
	}
	envStartWG.Add(1)
	envRegistryMu.Unlock()

	defer envStartWG.Done()
	cfg, err := env.Start()
	if err != nil {
		return nil, errors.Join(err, env.Stop())
	}

	envRegistryMu.Lock()
	shuttingDown := envShuttingDown
	if !shuttingDown {
		managedEnvs[env] = struct{}{}
	}
	envRegistryMu.Unlock()

	if shuttingDown {
		return nil, errors.Join(context.Canceled, env.Stop())
	}
	return cfg, nil
}

func stopManagedEnv(env *envtest.Environment) error {
	if env == nil {
		return nil
	}
	envRegistryMu.Lock()
	_, tracked := managedEnvs[env]
	if tracked {
		delete(managedEnvs, env)
		envStopWG.Add(1)
	}
	envRegistryMu.Unlock()
	if !tracked {
		return nil
	}
	defer envStopWG.Done()
	return env.Stop()
}

func shutdownAllManagedEnvs() error {
	envRegistryMu.Lock()
	envShuttingDown = true
	envRegistryMu.Unlock()

	envStartWG.Wait()

	envRegistryMu.Lock()
	envs := make([]*envtest.Environment, 0, len(managedEnvs))
	for env := range managedEnvs {
		envs = append(envs, env)
		delete(managedEnvs, env)
	}
	envStopWG.Add(len(envs))
	envRegistryMu.Unlock()

	var firstErr error
	for _, env := range envs {
		if err := env.Stop(); err != nil && firstErr == nil {
			firstErr = err
		}
		envStopWG.Done()
	}
	envStopWG.Wait()
	return firstErr
}

func TestMain(m *testing.M) {
	sigCh := make(chan os.Signal, 2)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
	done := make(chan struct{})
	go func() {
		select {
		case sig, ok := <-sigCh:
			if !ok {
				return
			}
			_ = shutdownAllManagedEnvs()
			if sig == syscall.SIGTERM {
				os.Exit(143)
			}
			os.Exit(130)
		case <-done:
		}
	}()

	code := m.Run()
	if err := stopSharedEnvPools(); err != nil {
		fmt.Fprintf(os.Stderr, "stop shared env pools: %v\n", err)
		if code == 0 {
			code = 1
		}
	}
	envStartWG.Wait()
	envStopWG.Wait()
	signal.Stop(sigCh)
	close(done)
	os.Exit(code)
}

func (p *sharedEnvPool) config() (*rest.Config, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.started {
		return rest.CopyConfig(p.cfg), nil
	}
	useExisting := false
	env := &envtest.Environment{
		CRDDirectoryPaths: []string{
			filepath.Join("..", "..", "config", "crd", "bases"),
			filepath.Join(managerGatewayAPIDir(), "config", "crd", "standard"),
		},
		ErrorIfCRDPathMissing: true,
		UseExistingCluster:    &useExisting,
	}
	if dir := managerEnvtestAssets(); dir != "" {
		env.BinaryAssetsDirectory = dir
	}
	cfg, err := startManagedEnv(env)
	if err != nil {
		return nil, err
	}
	cfg.QPS = -1
	p.env = env
	p.cfg = cfg
	p.started = true
	return rest.CopyConfig(p.cfg), nil
}

func (p *sharedEnvPool) stop() error {
	p.mu.Lock()
	env := p.env
	p.env = nil
	p.cfg = nil
	p.started = false
	p.mu.Unlock()
	if env != nil {
		return stopManagedEnv(env)
	}
	return nil
}

func stopSharedEnvPools() error {
	var firstErr error
	for _, p := range []*sharedEnvPool{&sharedNoMgrPool, &sharedMgrPool} {
		if err := p.stop(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

// wipeSharedManagerState cleans up any non-system resources left by a manager test
// so the next manager starts against a clean informer cache without rebooting etcd/apiserver.
func wipeSharedManagerState(t interface {
	Helper()
	Logf(string, ...any)
}, cfg *rest.Config) {
	t.Helper()
	scheme := runtime.NewScheme()
	_ = appsv1.AddToScheme(scheme)
	_ = corev1.AddToScheme(scheme)
	_ = rbacv1.AddToScheme(scheme)
	_ = clientgoscheme.AddToScheme(scheme)
	_ = apiextensionsv1.AddToScheme(scheme)
	_ = gatewayv1.Install(scheme)
	_ = gatewayv1beta1.Install(scheme)
	_ = v1alpha1.AddToScheme(scheme)
	c, err := client.New(cfg, client.Options{Scheme: scheme})
	if err != nil {
		t.Logf("wipeSharedManagerState client: %v", err)
		return
	}
	kubeClient, err := kubernetes.NewForConfig(cfg)
	if err != nil {
		t.Logf("wipeSharedManagerState clientset: %v", err)
		return
	}
	ctx := context.Background()

	// Clear finalizers and delete non-baseline cluster-scoped Flareway/Gateway objects.
	for _, listObj := range []client.ObjectList{
		&gatewayv1.GatewayClassList{},
		&v1alpha1.GatewayClassConfigList{},
		&v1alpha1.CloudflareAccountList{},
	} {
		if err := c.List(ctx, listObj); err != nil {
			continue
		}
		switch l := listObj.(type) {
		case *gatewayv1.GatewayClassList:
			for i := range l.Items {
				clearAndDelete(ctx, c, &l.Items[i])
			}
		case *v1alpha1.GatewayClassConfigList:
			for i := range l.Items {
				clearAndDelete(ctx, c, &l.Items[i])
			}
		case *v1alpha1.CloudflareAccountList:
			for i := range l.Items {
				clearAndDelete(ctx, c, &l.Items[i])
			}
		}
	}

	// Delete non-system namespaces, remove their finalizers (envtest has no
	// namespace controller), and clear objects in kept namespaces.
	var nsList corev1.NamespaceList
	if err := c.List(ctx, &nsList); err == nil {
		for i := range nsList.Items {
			ns := &nsList.Items[i]
			switch ns.Name {
			case "default", "kube-system", "kube-public", "kube-node-lease", dataplane.DefaultOperatorNamespace:
				continue
			}
			deleteNamespacedObjects(ctx, c, ns.Name)
			_ = c.Delete(ctx, ns, client.GracePeriodSeconds(0))
			var latest corev1.Namespace
			if getErr := c.Get(ctx, client.ObjectKey{Name: ns.Name}, &latest); getErr == nil {
				latest.Spec.Finalizers = nil
				_, _ = kubeClient.CoreV1().Namespaces().Finalize(ctx, &latest, metav1.UpdateOptions{})
			}
		}
	}
	deleteNamespacedObjects(ctx, c, "default")
	deleteNamespacedObjects(ctx, c, dataplane.DefaultOperatorNamespace)
}

func clearAndDelete(ctx context.Context, c client.Client, obj client.Object) {
	if len(obj.GetFinalizers()) > 0 {
		patch := client.MergeFrom(obj.DeepCopyObject().(client.Object))
		obj.SetFinalizers(nil)
		_ = c.Patch(ctx, obj, patch)
	}
	if err := c.Delete(ctx, obj, client.GracePeriodSeconds(0)); err != nil && !apierrors.IsNotFound(err) {
		_ = fmt.Sprintf("ignore %v", err)
	}
}

func deleteNamespacedObjects(ctx context.Context, c client.Client, ns string) {
	var gwList gatewayv1.GatewayList
	if c.List(ctx, &gwList, client.InNamespace(ns)) == nil {
		for i := range gwList.Items {
			clearAndDelete(ctx, c, &gwList.Items[i])
		}
	}
	var rtList gatewayv1.HTTPRouteList
	if c.List(ctx, &rtList, client.InNamespace(ns)) == nil {
		for i := range rtList.Items {
			clearAndDelete(ctx, c, &rtList.Items[i])
		}
	}
	var polList gatewayv1.BackendTLSPolicyList
	if c.List(ctx, &polList, client.InNamespace(ns)) == nil {
		for i := range polList.Items {
			clearAndDelete(ctx, c, &polList.Items[i])
		}
	}
	var tunList v1alpha1.CloudflareTunnelList
	if c.List(ctx, &tunList, client.InNamespace(ns)) == nil {
		for i := range tunList.Items {
			clearAndDelete(ctx, c, &tunList.Items[i])
		}
	}
	var depList appsv1.DeploymentList
	if c.List(ctx, &depList, client.InNamespace(ns)) == nil {
		for i := range depList.Items {
			clearAndDelete(ctx, c, &depList.Items[i])
		}
	}
	var podList corev1.PodList
	if c.List(ctx, &podList, client.InNamespace(ns)) == nil {
		for i := range podList.Items {
			clearAndDelete(ctx, c, &podList.Items[i])
		}
	}
	var svcList corev1.ServiceList
	if c.List(ctx, &svcList, client.InNamespace(ns)) == nil {
		for i := range svcList.Items {
			clearAndDelete(ctx, c, &svcList.Items[i])
		}
	}
	var secList corev1.SecretList
	if c.List(ctx, &secList, client.InNamespace(ns)) == nil {
		for i := range secList.Items {
			clearAndDelete(ctx, c, &secList.Items[i])
		}
	}
	var cmList corev1.ConfigMapList
	if c.List(ctx, &cmList, client.InNamespace(ns)) == nil {
		for i := range cmList.Items {
			clearAndDelete(ctx, c, &cmList.Items[i])
		}
	}
	var saList corev1.ServiceAccountList
	if c.List(ctx, &saList, client.InNamespace(ns)) == nil {
		for i := range saList.Items {
			clearAndDelete(ctx, c, &saList.Items[i])
		}
	}
	var roleList rbacv1.RoleList
	if c.List(ctx, &roleList, client.InNamespace(ns)) == nil {
		for i := range roleList.Items {
			clearAndDelete(ctx, c, &roleList.Items[i])
		}
	}
	var rbList rbacv1.RoleBindingList
	if c.List(ctx, &rbList, client.InNamespace(ns)) == nil {
		for i := range rbList.Items {
			clearAndDelete(ctx, c, &rbList.Items[i])
		}
	}
	var appList v1alpha1.AccessApplicationList
	if c.List(ctx, &appList, client.InNamespace(ns)) == nil {
		for i := range appList.Items {
			clearAndDelete(ctx, c, &appList.Items[i])
		}
	}
	var grantList gatewayv1beta1.ReferenceGrantList
	if c.List(ctx, &grantList, client.InNamespace(ns)) == nil {
		for i := range grantList.Items {
			clearAndDelete(ctx, c, &grantList.Items[i])
		}
	}
}
