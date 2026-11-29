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
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-logr/logr"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	policyv1 "k8s.io/api/policy/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	apiextensionsv1 "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/discovery"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/kubernetes"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	"k8s.io/client-go/rest"
	"k8s.io/utils/ptr"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	ctrlconfig "sigs.k8s.io/controller-runtime/pkg/config"
	"sigs.k8s.io/controller-runtime/pkg/envtest"
	"sigs.k8s.io/controller-runtime/pkg/event"
	ctrllog "sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/manager"
	metricsserver "sigs.k8s.io/controller-runtime/pkg/metrics/server"
	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"
	gatewayv1beta1 "sigs.k8s.io/gateway-api/apis/v1beta1"

	v1alpha1 "github.com/isac322/flareway/api/v1alpha1"
	flarecloudflare "github.com/isac322/flareway/internal/cloudflare"
	"github.com/isac322/flareway/internal/dataplane"
	"github.com/isac322/flareway/internal/freshness"
	"github.com/isac322/flareway/internal/gatewayapi"
	"github.com/isac322/flareway/internal/sweep"
)

type pr2BaselineObjectKey struct {
	gvr       schema.GroupVersionResource
	namespace string
	name      string
}

type pr2BaselineFingerprint struct {
	uid             types.UID
	resourceVersion string
	generation      int64
	labels          map[string]string
	annotations     map[string]string
	finalizers      []string
	specFinalizers  []string
	payload         string
	deleting        bool
}

type pr2ServerResource struct {
	gvr            schema.GroupVersionResource
	namespaced     bool
	supportsDelete bool
}

type pr2ClusterBaseline struct {
	namespaces    map[string]pr2BaselineFingerprint
	crds          map[string]pr2BaselineFingerprint
	objects       map[pr2BaselineObjectKey]pr2BaselineFingerprint
	preferredGVRs map[schema.GroupVersionResource]struct{}
}

var errPR2BaselineTainted = errors.New("PR2 cluster baseline tainted")

type pr2ManagerLifecycle struct {
	started       atomic.Bool
	cleanShutdown atomic.Bool
}

var (
	pr2EnvMu      sync.Mutex
	pr2Env        *envtest.Environment
	pr2RestCfg    *rest.Config
	pr2Baseline   *pr2ClusterBaseline
	pr2EnvOwned   bool
	pr2EnvRunning bool

	pr2ManagerMu         sync.Mutex
	pr2ManagerLifecycles = make(map[ctrl.Manager]*pr2ManagerLifecycle)
)

func registerPR2ManagerLifecycle(mgr ctrl.Manager) *pr2ManagerLifecycle {
	lc := &pr2ManagerLifecycle{}
	pr2ManagerMu.Lock()
	pr2ManagerLifecycles[mgr] = lc
	pr2ManagerMu.Unlock()
	return lc
}

func getPR2ManagerLifecycle(mgr ctrl.Manager) *pr2ManagerLifecycle {
	pr2ManagerMu.Lock()
	defer pr2ManagerMu.Unlock()
	return pr2ManagerLifecycles[mgr]
}

func deletePR2ManagerLifecycle(mgr ctrl.Manager) {
	pr2ManagerMu.Lock()
	delete(pr2ManagerLifecycles, mgr)
	pr2ManagerMu.Unlock()
}

func shouldWipePR2Cluster(ownedEnvStarted bool, lc *pr2ManagerLifecycle) bool {
	if !ownedEnvStarted {
		return false
	}
	if lc != nil && lc.started.Load() && !lc.cleanShutdown.Load() {
		return false
	}
	return true
}

func retireSharedPR2Envtest(reportErr func(string, ...any), taintedEnv *envtest.Environment) {
	if taintedEnv == nil {
		return
	}
	pr2EnvMu.Lock()
	retired := false
	if pr2Env == taintedEnv {
		pr2Env = nil
		pr2RestCfg = nil
		pr2Baseline = nil
		pr2EnvOwned = false
		pr2EnvRunning = false
		retired = true
	}
	pr2EnvMu.Unlock()
	if !retired {
		return
	}
	if err := taintedEnv.Stop(); err != nil && reportErr != nil {
		reportErr("stop tainted PR2 envtest: %v", err)
	}
}

func TestMain(m *testing.M) {
	code := m.Run()
	pr2EnvMu.Lock()
	env := pr2Env
	pr2Env = nil
	pr2RestCfg = nil
	pr2Baseline = nil
	pr2EnvOwned = false
	pr2EnvRunning = false
	pr2EnvMu.Unlock()
	if env != nil {
		if err := env.Stop(); err != nil {
			fmt.Fprintf(os.Stderr, "stop shared PR2 envtest: %v\n", err)
			if code == 0 {
				code = 1
			}
		}
	}
	os.Exit(code)
}

func newPR2EnvtestScheme() (*runtime.Scheme, error) {
	scheme := runtime.NewScheme()
	for _, add := range []func(*runtime.Scheme) error{clientgoscheme.AddToScheme, apiextensionsv1.AddToScheme, gatewayv1.Install, gatewayv1beta1.Install, v1alpha1.AddToScheme} {
		if err := add(scheme); err != nil {
			return nil, err
		}
	}
	return scheme, nil
}

func newPR2EnvtestEnvironment(lookupEnv func(string) string) (*envtest.Environment, error) {
	if lookupEnv != nil {
		if raw := strings.TrimSpace(lookupEnv("USE_EXISTING_CLUSTER")); strings.EqualFold(raw, "true") || raw == "1" {
			return nil, fmt.Errorf("refusing shared PR2 envtest while USE_EXISTING_CLUSTER=%q is set; tests require a disposable local envtest control plane", raw)
		}
	}
	env := &envtest.Environment{
		CRDDirectoryPaths: []string{
			filepath.Join("..", "..", "config", "crd", "bases"),
			filepath.Join(managerGatewayAPIDir(), "config", "crd", "standard"),
		},
		ErrorIfCRDPathMissing: true,
		UseExistingCluster:    ptr.To(false),
	}
	if dir := managerEnvtestAssets(); dir != "" {
		env.BinaryAssetsDirectory = dir
	}
	return env, nil
}

var pr2CRDGVR = schema.GroupVersionResource{
	Group:    "apiextensions.k8s.io",
	Version:  "v1",
	Resource: "customresourcedefinitions",
}

func discoverPR2ServerResources(cfg *rest.Config) ([]pr2ServerResource, error) {
	disc, err := discovery.NewDiscoveryClientForConfig(cfg)
	if err != nil {
		return nil, err
	}
	apiLists, err := disc.ServerPreferredResources()
	if err != nil {
		return nil, err
	}
	var resources []pr2ServerResource
	for _, apiList := range apiLists {
		gv, parseErr := schema.ParseGroupVersion(apiList.GroupVersion)
		if parseErr != nil {
			return nil, parseErr
		}
		for _, r := range apiList.APIResources {
			if strings.Contains(r.Name, "/") {
				continue
			}
			if gv.Group == "" && (r.Name == "componentstatuses" || r.Name == "bindings") {
				continue
			}
			if !slices.Contains(r.Verbs, "list") {
				continue
			}
			resources = append(resources, pr2ServerResource{
				gvr:            gv.WithResource(r.Name),
				namespaced:     r.Namespaced,
				supportsDelete: slices.Contains(r.Verbs, "delete"),
			})
		}
	}
	return resources, nil
}

func pr2WipeableResourcesFrom(all []pr2ServerResource) []pr2ServerResource {
	var resources []pr2ServerResource
	for _, res := range all {
		if !res.supportsDelete {
			continue
		}
		switch res.gvr.Group {
		case "apiextensions.k8s.io", "apiregistration.k8s.io", "flowcontrol.apiserver.k8s.io":
			continue
		}
		if res.gvr.Group == "" && res.gvr.Resource == "namespaces" {
			continue
		}
		resources = append(resources, res)
	}
	return resources
}

func isPR2ApiserverLease(gvr schema.GroupVersionResource, ns, name string) bool {
	return gvr.Group == "coordination.k8s.io" && gvr.Resource == "leases" && ns == "kube-system" && strings.HasPrefix(name, "apiserver-")
}

func pr2ChecksResourceVersion(gvr schema.GroupVersionResource, ns, name string) bool {
	switch gvr.Group {
	case "apiregistration.k8s.io", "flowcontrol.apiserver.k8s.io":
		return false
	case "coordination.k8s.io":
		if isPR2ApiserverLease(gvr, ns, name) {
			return false
		}
	}
	return true
}

func canonicalUnstructuredPayload(gvr schema.GroupVersionResource, item *unstructured.Unstructured) (string, error) {
	payload := make(map[string]any, len(item.Object))
	for k, v := range item.Object {
		if k == "metadata" {
			continue
		}
		payload[k] = v
	}
	// Strip only the autonomous apiserver heartbeat renewTime timestamp on
	// kube-system/apiserver-* leases while still checking holder/duration/status.
	if isPR2ApiserverLease(gvr, item.GetNamespace(), item.GetName()) {
		if specMap, ok := payload["spec"].(map[string]any); ok {
			trimmedSpec := maps.Clone(specMap)
			delete(trimmedSpec, "renewTime")
			payload["spec"] = trimmedSpec
		}
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		return "", fmt.Errorf("marshal baseline payload for %s %s/%s: %w", gvr.String(), item.GetNamespace(), item.GetName(), err)
	}
	return string(raw), nil
}

func fingerprintUnstructured(gvr schema.GroupVersionResource, item *unstructured.Unstructured) (pr2BaselineFingerprint, error) {
	payload, err := canonicalUnstructuredPayload(gvr, item)
	if err != nil {
		return pr2BaselineFingerprint{}, err
	}
	return pr2BaselineFingerprint{
		uid:             item.GetUID(),
		resourceVersion: item.GetResourceVersion(),
		generation:      item.GetGeneration(),
		labels:          maps.Clone(item.GetLabels()),
		annotations:     maps.Clone(item.GetAnnotations()),
		finalizers:      slices.Clone(item.GetFinalizers()),
		payload:         payload,
		deleting:        item.GetDeletionTimestamp() != nil,
	}, nil
}

func fingerprintNamespace(ns *corev1.Namespace) (pr2BaselineFingerprint, error) {
	var specFinalizers []string
	if len(ns.Spec.Finalizers) > 0 {
		specFinalizers = make([]string, len(ns.Spec.Finalizers))
		for i, f := range ns.Spec.Finalizers {
			specFinalizers[i] = string(f)
		}
	}
	raw, err := json.Marshal(struct {
		Spec   corev1.NamespaceSpec   `json:"spec"`
		Status corev1.NamespaceStatus `json:"status"`
	}{
		Spec:   ns.Spec,
		Status: ns.Status,
	})
	if err != nil {
		return pr2BaselineFingerprint{}, fmt.Errorf("marshal baseline payload for namespace %q: %w", ns.Name, err)
	}
	return pr2BaselineFingerprint{
		uid:             ns.UID,
		resourceVersion: ns.ResourceVersion,
		generation:      ns.Generation,
		labels:          maps.Clone(ns.Labels),
		annotations:     maps.Clone(ns.Annotations),
		finalizers:      slices.Clone(ns.Finalizers),
		specFinalizers:  specFinalizers,
		payload:         string(raw),
		deleting:        !ns.DeletionTimestamp.IsZero(),
	}, nil
}

func diffBaselineFingerprint(expected, actual pr2BaselineFingerprint, checkRV bool) string {
	switch {
	case expected.uid != actual.uid:
		return fmt.Sprintf("UID changed (%s -> %s)", expected.uid, actual.uid)
	case expected.deleting != actual.deleting:
		return fmt.Sprintf("deletion state changed (%v -> %v)", expected.deleting, actual.deleting)
	case expected.generation != actual.generation:
		return fmt.Sprintf("generation changed (%d -> %d)", expected.generation, actual.generation)
	case !maps.Equal(expected.labels, actual.labels):
		return fmt.Sprintf("labels changed (%v -> %v)", expected.labels, actual.labels)
	case !maps.Equal(expected.annotations, actual.annotations):
		return fmt.Sprintf("annotations changed (%v -> %v)", expected.annotations, actual.annotations)
	case !slices.Equal(expected.finalizers, actual.finalizers):
		return fmt.Sprintf("finalizers changed (%v -> %v)", expected.finalizers, actual.finalizers)
	case !slices.Equal(expected.specFinalizers, actual.specFinalizers):
		return fmt.Sprintf("spec.finalizers changed (%v -> %v)", expected.specFinalizers, actual.specFinalizers)
	case expected.payload != actual.payload:
		return "semantic payload changed"
	case checkRV && expected.resourceVersion != actual.resourceVersion:
		return fmt.Sprintf("resourceVersion changed (%s -> %s)", expected.resourceVersion, actual.resourceVersion)
	default:
		return ""
	}
}

func capturePR2ClusterBaseline(ctx context.Context, direct client.Client, cfg *rest.Config) (*pr2ClusterBaseline, error) {
	quietCfg := rest.CopyConfig(cfg)
	quietCfg.WarningHandler = rest.NoWarnings{}
	resources, err := discoverPR2ServerResources(quietCfg)
	if err != nil {
		return nil, err
	}
	dyn, err := dynamic.NewForConfig(quietCfg)
	if err != nil {
		return nil, err
	}
	baseline := &pr2ClusterBaseline{
		namespaces:    make(map[string]pr2BaselineFingerprint),
		crds:          make(map[string]pr2BaselineFingerprint),
		objects:       make(map[pr2BaselineObjectKey]pr2BaselineFingerprint),
		preferredGVRs: make(map[schema.GroupVersionResource]struct{}, len(resources)),
	}
	var nsList corev1.NamespaceList
	if err := direct.List(ctx, &nsList); err != nil {
		return nil, err
	}
	for i := range nsList.Items {
		ns := &nsList.Items[i]
		fp, fpErr := fingerprintNamespace(ns)
		if fpErr != nil {
			return nil, fpErr
		}
		baseline.namespaces[ns.Name] = fp
	}
	crdList, err := dyn.Resource(pr2CRDGVR).List(ctx, metav1.ListOptions{})
	if err != nil {
		return nil, fmt.Errorf("list baseline %s: %w", pr2CRDGVR.String(), err)
	}
	for i := range crdList.Items {
		item := &crdList.Items[i]
		fp, fpErr := fingerprintUnstructured(pr2CRDGVR, item)
		if fpErr != nil {
			return nil, fpErr
		}
		baseline.crds[item.GetName()] = fp
	}
	for _, res := range resources {
		baseline.preferredGVRs[res.gvr] = struct{}{}
		if res.gvr == pr2CRDGVR || (res.gvr.Group == "" && res.gvr.Resource == "namespaces") {
			continue
		}
		list, listErr := dyn.Resource(res.gvr).List(ctx, metav1.ListOptions{})
		if listErr != nil {
			return nil, fmt.Errorf("list baseline %s: %w", res.gvr.String(), listErr)
		}
		for i := range list.Items {
			item := &list.Items[i]
			fp, fpErr := fingerprintUnstructured(res.gvr, item)
			if fpErr != nil {
				return nil, fpErr
			}
			baseline.objects[pr2BaselineObjectKey{
				gvr:       res.gvr,
				namespace: item.GetNamespace(),
				name:      item.GetName(),
			}] = fp
		}
	}
	return baseline, nil
}

func sharedPR2Envtest(t *testing.T) (*envtest.Environment, *rest.Config, *pr2ClusterBaseline, bool) {
	t.Helper()
	if _, err := newPR2EnvtestEnvironment(os.Getenv); err != nil {
		t.Fatal(err)
	}
	pr2EnvMu.Lock()
	defer pr2EnvMu.Unlock()
	if pr2EnvRunning {
		return pr2Env, rest.CopyConfig(pr2RestCfg), pr2Baseline, pr2EnvOwned
	}
	env, err := newPR2EnvtestEnvironment(os.Getenv)
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := env.Start()
	if err != nil {
		t.Fatalf("start envtest: %v", err)
	}
	scheme, err := newPR2EnvtestScheme()
	if err != nil {
		_ = env.Stop()
		t.Fatalf("add scheme for baseline: %v", err)
	}
	baseClient, err := client.New(cfg, client.Options{Scheme: scheme})
	if err != nil {
		_ = env.Stop()
		t.Fatalf("baseline client: %v", err)
	}
	if err := baseClient.Create(context.Background(), &corev1.Namespace{
		ObjectMeta: metav1.ObjectMeta{Name: dataplane.DefaultOperatorNamespace},
	}); err != nil && !apierrors.IsAlreadyExists(err) {
		_ = env.Stop()
		t.Fatalf("create baseline operator namespace: %v", err)
	}
	baseline, err := capturePR2ClusterBaseline(context.Background(), baseClient, cfg)
	if err != nil {
		_ = env.Stop()
		t.Fatalf("capture PR2 cluster baseline: %v", err)
	}
	pr2Env = env
	pr2RestCfg = cfg
	pr2Baseline = baseline
	pr2EnvOwned = true
	pr2EnvRunning = true
	return pr2Env, rest.CopyConfig(pr2RestCfg), pr2Baseline, pr2EnvOwned
}

func startPR2EnvtestManager(t *testing.T) (*envtest.Environment, ctrl.Manager, client.Client, *runtime.Scheme) {
	t.Helper()
	return startPR2EnvtestFixture(t, t.Errorf)
}

func startPR2EnvtestFixture(t *testing.T, reportErr func(string, ...any)) (*envtest.Environment, ctrl.Manager, client.Client, *runtime.Scheme) {
	t.Helper()
	env, cfg, baseline, ownedEnvStarted := sharedPR2Envtest(t)

	scheme, err := newPR2EnvtestScheme()
	if err != nil {
		t.Fatalf("add scheme: %v", err)
	}
	ctrllog.SetLogger(logr.Discard())
	mgr, err := ctrl.NewManager(cfg, ctrl.Options{
		Scheme:     scheme,
		Metrics:    metricsserver.Options{BindAddress: "0"},
		Logger:     logr.Discard(),
		Controller: ctrlconfig.Controller{SkipNameValidation: ptr.To(true)},
	})
	if err != nil {
		t.Fatalf("new manager: %v", err)
	}
	direct, err := client.New(cfg, client.Options{Scheme: scheme})
	if err != nil {
		t.Fatalf("direct client: %v", err)
	}
	lc := registerPR2ManagerLifecycle(mgr)
	// Register cluster wipe before startManagerAndWait registers manager shutdown
	// so Go's LIFO t.Cleanup stops the manager first and then wipes all state.
	t.Cleanup(func() {
		defer deletePR2ManagerLifecycle(mgr)
		if !shouldWipePR2Cluster(ownedEnvStarted, lc) {
			if ownedEnvStarted {
				reportErr("skipping PR2 cluster wipe and retiring tainted control plane because manager shutdown did not complete cleanly")
				retireSharedPR2Envtest(reportErr, env)
			}
			return
		}
		if wipeErr := wipePR2EnvtestCluster(direct, cfg, baseline); wipeErr != nil {
			if errors.Is(wipeErr, errPR2BaselineTainted) {
				t.Logf("PR2 cluster baseline mutated (%v); retiring tainted control plane", wipeErr)
				retireSharedPR2Envtest(reportErr, env)
				return
			}
			reportErr("PR2 cluster wipe failed (%v); retiring tainted control plane", wipeErr)
			retireSharedPR2Envtest(reportErr, env)
		}
	})
	if err := direct.Create(context.Background(), &corev1.Namespace{
		ObjectMeta: metav1.ObjectMeta{Name: dataplane.DefaultOperatorNamespace},
	}); err != nil && !apierrors.IsAlreadyExists(err) {
		t.Fatalf("create operator namespace: %v", err)
	}
	return env, mgr, direct, scheme
}

func wipePR2EnvtestCluster(direct client.Client, cfg *rest.Config, baseline *pr2ClusterBaseline) error {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	quietCfg := rest.CopyConfig(cfg)
	quietCfg.WarningHandler = rest.NoWarnings{}
	dyn, err := dynamic.NewForConfig(quietCfg)
	if err != nil {
		return fmt.Errorf("build dynamic client for wipe: %w", err)
	}

	deletePass := func(resources []pr2ServerResource) ([]pr2ServerResource, int, error) {
		remaining := 0
		var next []pr2ServerResource
		for _, res := range resources {
			list, listErr := dyn.Resource(res.gvr).List(ctx, metav1.ListOptions{})
			if listErr != nil {
				if apierrors.IsNotFound(listErr) || apierrors.IsMethodNotSupported(listErr) {
					continue
				}
				return nil, 0, fmt.Errorf("list %s: %w", res.gvr.String(), listErr)
			}
			resRemaining := 0
			for i := range list.Items {
				item := &list.Items[i]
				key := pr2BaselineObjectKey{
					gvr:       res.gvr,
					namespace: item.GetNamespace(),
					name:      item.GetName(),
				}
				if _, isBaseline := baseline.objects[key]; isBaseline {
					continue
				}
				resRemaining++
				ri := dyn.Resource(res.gvr)
				var nsRI dynamic.ResourceInterface = ri
				if res.namespaced {
					nsRI = ri.Namespace(item.GetNamespace())
				}
				if len(item.GetFinalizers()) > 0 {
					if _, patchErr := nsRI.Patch(ctx, item.GetName(), types.MergePatchType, []byte(`{"metadata":{"finalizers":null}}`), metav1.PatchOptions{}); patchErr != nil && !apierrors.IsNotFound(patchErr) {
						return nil, 0, fmt.Errorf("clear finalizers on %s %s/%s: %w", res.gvr.String(), item.GetNamespace(), item.GetName(), patchErr)
					}
				}
				if delErr := nsRI.Delete(ctx, item.GetName(), metav1.DeleteOptions{
					GracePeriodSeconds: ptr.To(int64(0)),
					PropagationPolicy:  ptr.To(metav1.DeletePropagationBackground),
				}); delErr != nil && !apierrors.IsNotFound(delErr) {
					return nil, 0, fmt.Errorf("delete %s %s/%s: %w", res.gvr.String(), item.GetNamespace(), item.GetName(), delErr)
				}
			}
			if resRemaining > 0 {
				remaining += resRemaining
				next = append(next, res)
			}
		}
		return next, remaining, nil
	}

	// Discover preferred resources live on cleanup so Nodes and post-startup
	// CRDs' instances are discovered and removed before removing the CRDs.
	liveAllResources, err := discoverPR2ServerResources(quietCfg)
	if err != nil {
		return fmt.Errorf("discover live PR2 cluster resources: %w", err)
	}
	liveWipeable := pr2WipeableResourcesFrom(liveAllResources)
	activeResources := liveWipeable
	for {
		next, remaining, err := deletePass(activeResources)
		if err != nil {
			return fmt.Errorf("wipe PR2 cluster objects: %w", err)
		}
		if remaining == 0 {
			// Verify once across the full live discovered wipeable inventory before exiting.
			if len(activeResources) != len(liveWipeable) {
				fullNext, fullRemaining, fullErr := deletePass(liveWipeable)
				if fullErr != nil {
					return fmt.Errorf("verify PR2 cluster objects wiped: %w", fullErr)
				}
				if fullRemaining == 0 {
					break
				}
				activeResources = fullNext
				time.Sleep(25 * time.Millisecond)
				continue
			}
			break
		}
		activeResources = next
		if ctx.Err() != nil {
			return fmt.Errorf("timed out waiting for %d PR2 cluster objects to delete", remaining)
		}
		time.Sleep(25 * time.Millisecond)
	}

	// Wipe any non-baseline CRDs after their instances have been removed.
	crdRI := dyn.Resource(pr2CRDGVR)
	for {
		crdList, crdErr := crdRI.List(ctx, metav1.ListOptions{})
		if crdErr != nil {
			return fmt.Errorf("list CRDs during wipe: %w", crdErr)
		}
		remainingCRDs := 0
		for i := range crdList.Items {
			item := &crdList.Items[i]
			if _, isBaseline := baseline.crds[item.GetName()]; isBaseline {
				continue
			}
			remainingCRDs++
			if len(item.GetFinalizers()) > 0 {
				if _, patchErr := crdRI.Patch(ctx, item.GetName(), types.MergePatchType, []byte(`{"metadata":{"finalizers":null}}`), metav1.PatchOptions{}); patchErr != nil && !apierrors.IsNotFound(patchErr) {
					return fmt.Errorf("clear finalizers on CRD %s: %w", item.GetName(), patchErr)
				}
			}
			if delErr := crdRI.Delete(ctx, item.GetName(), metav1.DeleteOptions{
				GracePeriodSeconds: ptr.To(int64(0)),
				PropagationPolicy:  ptr.To(metav1.DeletePropagationBackground),
			}); delErr != nil && !apierrors.IsNotFound(delErr) {
				return fmt.Errorf("delete CRD %s: %w", item.GetName(), delErr)
			}
		}
		if remainingCRDs == 0 {
			break
		}
		if ctx.Err() != nil {
			return fmt.Errorf("timed out waiting for %d PR2 test CRDs to delete", remainingCRDs)
		}
		time.Sleep(25 * time.Millisecond)
	}

	clientset, err := kubernetes.NewForConfig(cfg)
	if err != nil {
		return fmt.Errorf("build kubernetes clientset for namespace wipe: %w", err)
	}
	for {
		var nsList corev1.NamespaceList
		if err := direct.List(ctx, &nsList); err != nil {
			return fmt.Errorf("list namespaces during wipe: %w", err)
		}
		remainingNS := 0
		for i := range nsList.Items {
			ns := &nsList.Items[i]
			if _, isBaseline := baseline.namespaces[ns.Name]; isBaseline {
				continue
			}
			remainingNS++
			if len(ns.Finalizers) > 0 {
				if _, patchErr := clientset.CoreV1().Namespaces().Patch(ctx, ns.Name, types.MergePatchType, []byte(`{"metadata":{"finalizers":null}}`), metav1.PatchOptions{}); patchErr != nil && !apierrors.IsNotFound(patchErr) {
					return fmt.Errorf("clear metadata finalizers on namespace %q: %w", ns.Name, patchErr)
				}
			}
			if ns.DeletionTimestamp.IsZero() {
				_ = direct.Delete(ctx, ns, client.GracePeriodSeconds(0))
			}
			cur, getErr := clientset.CoreV1().Namespaces().Get(ctx, ns.Name, metav1.GetOptions{})
			if apierrors.IsNotFound(getErr) {
				continue
			}
			if getErr == nil && len(cur.Finalizers) > 0 {
				if _, patchErr := clientset.CoreV1().Namespaces().Patch(ctx, ns.Name, types.MergePatchType, []byte(`{"metadata":{"finalizers":null}}`), metav1.PatchOptions{}); patchErr != nil && !apierrors.IsNotFound(patchErr) {
					return fmt.Errorf("clear metadata finalizers on namespace %q: %w", ns.Name, patchErr)
				}
				cur, getErr = clientset.CoreV1().Namespaces().Get(ctx, ns.Name, metav1.GetOptions{})
				if apierrors.IsNotFound(getErr) {
					continue
				}
			}
			if getErr == nil && len(cur.Spec.Finalizers) > 0 {
				cur.Spec.Finalizers = nil
				_, _ = clientset.CoreV1().Namespaces().Finalize(ctx, cur, metav1.UpdateOptions{})
			}
		}
		if remainingNS == 0 {
			break
		}
		if ctx.Err() != nil {
			return fmt.Errorf("timed out waiting for %d PR2 test namespaces to delete", remainingNS)
		}
		time.Sleep(25 * time.Millisecond)
	}

	return verifyPR2ClusterMatchesBaseline(ctx, direct, quietCfg, dyn, baseline)
}

func verifyPR2ClusterMatchesBaseline(ctx context.Context, direct client.Client, quietCfg *rest.Config, dyn dynamic.Interface, baseline *pr2ClusterBaseline) error {
	var nsList corev1.NamespaceList
	if err := direct.List(ctx, &nsList); err != nil {
		return fmt.Errorf("verify namespaces against baseline: %w", err)
	}
	seenNS := 0
	for i := range nsList.Items {
		ns := &nsList.Items[i]
		expected, isBaseline := baseline.namespaces[ns.Name]
		if !isBaseline {
			return fmt.Errorf("%w: non-baseline namespace %q remains after wipe", errPR2BaselineTainted, ns.Name)
		}
		seenNS++
		actualNS, fpErr := fingerprintNamespace(ns)
		if fpErr != nil {
			return fpErr
		}
		if diff := diffBaselineFingerprint(expected, actualNS, true); diff != "" {
			return fmt.Errorf("%w: baseline namespace %q %s", errPR2BaselineTainted, ns.Name, diff)
		}
	}
	if seenNS != len(baseline.namespaces) {
		return fmt.Errorf("%w: baseline namespace count changed (%d -> %d)", errPR2BaselineTainted, len(baseline.namespaces), seenNS)
	}

	crdList, err := dyn.Resource(pr2CRDGVR).List(ctx, metav1.ListOptions{})
	if err != nil {
		return fmt.Errorf("verify CRDs against baseline: %w", err)
	}
	seenCRDs := 0
	for i := range crdList.Items {
		item := &crdList.Items[i]
		expected, isBaseline := baseline.crds[item.GetName()]
		if !isBaseline {
			return fmt.Errorf("%w: non-baseline CRD %q remains after wipe", errPR2BaselineTainted, item.GetName())
		}
		seenCRDs++
		actualCRD, fpErr := fingerprintUnstructured(pr2CRDGVR, item)
		if fpErr != nil {
			return fpErr
		}
		if diff := diffBaselineFingerprint(expected, actualCRD, true); diff != "" {
			return fmt.Errorf("%w: baseline CRD %q %s", errPR2BaselineTainted, item.GetName(), diff)
		}
	}
	if seenCRDs != len(baseline.crds) {
		return fmt.Errorf("%w: baseline CRD count changed (%d -> %d)", errPR2BaselineTainted, len(baseline.crds), seenCRDs)
	}

	liveResources, err := discoverPR2ServerResources(quietCfg)
	if err != nil {
		return fmt.Errorf("verify live cluster resources against baseline: %w", err)
	}
	liveGVRs := make(map[schema.GroupVersionResource]struct{}, len(liveResources))
	seenObjects := 0
	for _, res := range liveResources {
		liveGVRs[res.gvr] = struct{}{}
		if _, known := baseline.preferredGVRs[res.gvr]; !known {
			return fmt.Errorf("%w: new preferred resource %s remains after wipe", errPR2BaselineTainted, res.gvr.String())
		}
		if res.gvr == pr2CRDGVR || (res.gvr.Group == "" && res.gvr.Resource == "namespaces") {
			continue
		}
		list, listErr := dyn.Resource(res.gvr).List(ctx, metav1.ListOptions{})
		if listErr != nil {
			return fmt.Errorf("verify %s against baseline: %w", res.gvr.String(), listErr)
		}
		for i := range list.Items {
			item := &list.Items[i]
			key := pr2BaselineObjectKey{
				gvr:       res.gvr,
				namespace: item.GetNamespace(),
				name:      item.GetName(),
			}
			expected, isBaseline := baseline.objects[key]
			if !isBaseline {
				return fmt.Errorf("%w: non-baseline %s %s/%s remains after wipe", errPR2BaselineTainted, res.gvr.String(), item.GetNamespace(), item.GetName())
			}
			seenObjects++
			actualObj, fpErr := fingerprintUnstructured(res.gvr, item)
			if fpErr != nil {
				return fpErr
			}
			checkRV := pr2ChecksResourceVersion(res.gvr, item.GetNamespace(), item.GetName())
			if diff := diffBaselineFingerprint(expected, actualObj, checkRV); diff != "" {
				return fmt.Errorf("%w: baseline %s %s/%s %s", errPR2BaselineTainted, res.gvr.String(), item.GetNamespace(), item.GetName(), diff)
			}
		}
	}
	for gvr := range baseline.preferredGVRs {
		if _, ok := liveGVRs[gvr]; !ok {
			return fmt.Errorf("%w: baseline preferred resource %s missing after wipe", errPR2BaselineTainted, gvr.String())
		}
	}
	if seenObjects != len(baseline.objects) {
		return fmt.Errorf("%w: baseline object count changed (%d -> %d)", errPR2BaselineTainted, len(baseline.objects), seenObjects)
	}
	return nil
}

func startManagerAndWait(t *testing.T, mgr ctrl.Manager) context.Context {
	t.Helper()
	return startManagerAndWaitWithTimeout(t, mgr, 15*time.Second, t.Errorf)
}

func startManagerAndWaitWithTimeout(t *testing.T, mgr ctrl.Manager, shutdownTimeout time.Duration, reportErr func(string, ...any)) context.Context {
	t.Helper()
	ctx, _ := startCancellableManagerAndWait(t, mgr, shutdownTimeout, reportErr)
	return ctx
}

func startCancellableManagerAndWait(t *testing.T, mgr ctrl.Manager, shutdownTimeout time.Duration, reportErr func(string, ...any)) (context.Context, func()) {
	t.Helper()
	lc := getPR2ManagerLifecycle(mgr)
	if lc != nil {
		lc.started.Store(true)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	var startErr error
	go func() {
		defer close(done)
		startErr = mgr.Start(ctx)
	}()
	var stopOnce sync.Once
	stop := func() {
		stopOnce.Do(func() {
			cancel()
			select {
			case <-done:
				if startErr != nil {
					reportErr("manager exited with error: %v", startErr)
					return
				}
				if lc != nil {
					lc.cleanShutdown.Store(true)
				}
			case <-time.After(shutdownTimeout):
				reportErr("timed out waiting for manager shutdown")
			}
		})
	}
	// Registered after wipePR2EnvtestCluster in startPR2EnvtestFixture so Go's
	// LIFO cleanup stops the manager before wiping objects.
	t.Cleanup(stop)
	waitCtx, waitCancel := context.WithTimeout(ctx, 15*time.Second)
	defer waitCancel()
	syncedCh := make(chan bool, 1)
	go func() {
		syncedCh <- mgr.GetCache().WaitForCacheSync(waitCtx)
	}()
	select {
	case synced := <-syncedCh:
		if !synced {
			select {
			case <-done:
				t.Fatalf("cache never synced (manager exited: %v)", startErr)
			default:
				t.Fatal("cache never synced")
			}
		}
	case <-done:
		t.Fatalf("manager exited before cache sync: %v", startErr)
	case <-waitCtx.Done():
		t.Fatal("timed out waiting for manager cache sync")
	}
	return ctx, stop
}

type noopClientFactory struct{}

func (noopClientFactory) Client(_, _ string) flarecloudflare.API { return nil }

func waitUntilTrue(t *testing.T, timeout time.Duration, desc string, fn func() (bool, error)) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	var lastErr error
	for time.Now().Before(deadline) {
		ok, err := fn()
		if err == nil && ok {
			return
		}
		lastErr = err
		time.Sleep(50 * time.Millisecond)
	}
	if lastErr != nil {
		t.Fatalf("timed out waiting for %s: %v", desc, lastErr)
	}
	t.Fatalf("timed out waiting for %s", desc)
}

func markAccountReady(ctx context.Context, t *testing.T, direct client.Client, account *v1alpha1.CloudflareAccount, zones []v1alpha1.CloudflareVerifiedZone) {
	t.Helper()
	var current v1alpha1.CloudflareAccount
	if err := direct.Get(ctx, client.ObjectKeyFromObject(account), &current); err != nil {
		t.Fatalf("get CloudflareAccount: %v", err)
	}
	now := metav1.Now()
	current.Status.Verified = v1alpha1.CloudflareAccountVerifiedStatus{
		AuthDomain: "team.cloudflareaccess.com",
		TeamName:   "team",
		Zones:      zones,
	}
	current.Status.Conditions = []metav1.Condition{
		{Type: v1alpha1.CloudflareAccountConditionAccepted, Status: metav1.ConditionTrue, Reason: "Accepted", Message: "ready", ObservedGeneration: current.Generation, LastTransitionTime: now},
		{Type: v1alpha1.CloudflareAccountConditionCredentialsValid, Status: metav1.ConditionTrue, Reason: "Valid", Message: "valid", ObservedGeneration: current.Generation, LastTransitionTime: now},
	}
	if err := direct.Status().Update(ctx, &current); err != nil {
		t.Fatalf("update CloudflareAccount status: %v", err)
	}
}

func assertConditionTrueForCurrentGen(conditions []metav1.Condition, condType string, generation int64) bool {
	c := meta.FindStatusCondition(conditions, condType)
	return c != nil && c.Status == metav1.ConditionTrue && c.ObservedGeneration == generation
}

type subWatchReader struct {
	client.Reader
	expected    types.NamespacedName
	matchesType func(client.Object) bool
	hits        *atomic.Int64
	foreignHits *atomic.Int64
}

func (r *subWatchReader) Get(ctx context.Context, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
	if r.matchesType(obj) {
		if key == r.expected {
			r.hits.Add(1)
		} else if strings.HasPrefix(key.Name, "probe-") {
			r.foreignHits.Add(1)
		}
	}
	return r.Reader.Get(ctx, key, obj, opts...)
}

type subWatchClient struct {
	client.Client
	reader *subWatchReader
}

func (c *subWatchClient) Get(ctx context.Context, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
	return c.reader.Get(ctx, key, obj, opts...)
}

// QA-2A-1: Per-kind sweep fan-out delivers drift invalidations independently to
// all 19 production subscriptions across 18 event kinds using real SetupWithManager
// registrations, without slow-subscriber blocking or cross-kind leakage.
func TestQA2A1PerKindSweepFanoutEnvtest(t *testing.T) {
	_, mgr, direct, _ := startPR2EnvtestManager(t)
	ctx := context.Background()

	latch := freshness.NewLatch()
	policy := freshness.DefaultPolicy()
	// Short TTLs only for sweep target pacing? No: keep real TTLs (60s/300s)
	// so TTL expiry NEVER fires during the test — ONLY sweep wakeups can
	// repair drift inside the test timeout!
	var emitDrift atomic.Bool
	var emitAllKinds atomic.Bool
	var policyPassCount, vnetPassCount atomic.Int64
	var listProbeOnce, policyProbeOnce, vnetProbeOnce atomic.Int64
	var blockedListMu sync.Mutex
	var blockedListTriggered atomic.Bool

	targets := []sweep.TargetDescriptor{
		{
			Kind:         "ZeroTrustList",
			Grade:        freshness.GradeAuthz,
			InitialDelay: 10 * time.Millisecond,
			SweepFunc: func(_ context.Context, _ *sweep.AccountSweeper) ([]sweep.DriftItem, error) {
				if !emitDrift.Load() {
					return []sweep.DriftItem{}, nil
				}
				blockedListTriggered.Store(true)
				blockedListMu.Lock()
				defer blockedListMu.Unlock()
				if emitAllKinds.Load() {
					if listProbeOnce.Add(1) == 1 {
						return []sweep.DriftItem{{
							Kind:           "ZeroTrustList",
							TargetKind:     "ZeroTrustList",
							NamespacedName: types.NamespacedName{Namespace: "tenant-fanout", Name: "probe-ZeroTrustList"},
							RemoteID:       "remote-ZeroTrustList",
							Case:           sweep.DriftCaseMismatch,
							Reason:         "per-kind positive fanout probe",
						}}, nil
					}
					return []sweep.DriftItem{}, nil
				}
				// Overflow a small EventBufferSize=3 channel for the undrained slow ZeroTrustList consumer in Phase 1.
				items := make([]sweep.DriftItem, 0, 8)
				for i := range 8 {
					items = append(items, sweep.DriftItem{
						Kind:           "ZeroTrustList",
						TargetKind:     "ZeroTrustList",
						NamespacedName: types.NamespacedName{Namespace: "tenant-fanout", Name: fmt.Sprintf("ztl-%d", i)},
						RemoteID:       fmt.Sprintf("list-%d", i),
						Case:           sweep.DriftCaseMismatch,
						Reason:         "overflow slow subscriber",
					})
				}
				return items, nil
			},
		},
		{
			Kind:         "AccessPolicy",
			Grade:        freshness.GradeAuthz,
			InitialDelay: 30 * time.Millisecond,
			SweepFunc: func(_ context.Context, _ *sweep.AccountSweeper) ([]sweep.DriftItem, error) {
				if !emitDrift.Load() {
					return []sweep.DriftItem{}, nil
				}
				if policyPassCount.Add(1) == 1 {
					items := make([]sweep.DriftItem, 0, 3)
					for i := range 3 {
						items = append(items, sweep.DriftItem{
							Kind:           "AccessPolicy",
							TargetKind:     "AccessPolicy",
							NamespacedName: types.NamespacedName{Namespace: "tenant-fanout", Name: fmt.Sprintf("pol-%d", i)},
							RemoteID:       fmt.Sprintf("policy-%d", i+1),
							Case:           sweep.DriftCaseMismatch,
							Reason:         "out-of-band policy drift",
						})
					}
					return items, nil
				}
				if emitAllKinds.Load() && policyProbeOnce.Add(1) == 1 {
					return []sweep.DriftItem{{
						Kind:           "AccessPolicy",
						TargetKind:     "AccessPolicy",
						NamespacedName: types.NamespacedName{Namespace: "tenant-fanout", Name: "probe-AccessPolicy"},
						RemoteID:       "remote-AccessPolicy",
						Case:           sweep.DriftCaseMismatch,
						Reason:         "per-kind positive fanout probe",
					}}, nil
				}
				return []sweep.DriftItem{}, nil
			},
		},
		{
			Kind:         "VirtualNetwork",
			Grade:        freshness.GradeAuthz,
			InitialDelay: 30 * time.Millisecond,
			SweepFunc: func(_ context.Context, _ *sweep.AccountSweeper) ([]sweep.DriftItem, error) {
				if !emitDrift.Load() {
					return []sweep.DriftItem{}, nil
				}
				if vnetPassCount.Add(1) == 1 {
					items := make([]sweep.DriftItem, 0, 3)
					for i := range 3 {
						items = append(items, sweep.DriftItem{
							Kind:           "VirtualNetwork",
							TargetKind:     "VirtualNetwork",
							NamespacedName: types.NamespacedName{Namespace: "tenant-fanout", Name: fmt.Sprintf("vnet-%d", i)},
							RemoteID:       fmt.Sprintf("vnet-%d", i+1),
							Case:           sweep.DriftCaseMismatch,
							Reason:         "out-of-band vnet drift",
						})
					}
					return items, nil
				}
				if emitAllKinds.Load() && vnetProbeOnce.Add(1) == 1 {
					return []sweep.DriftItem{{
						Kind:           "VirtualNetwork",
						TargetKind:     "VirtualNetwork",
						NamespacedName: types.NamespacedName{Namespace: "tenant-fanout", Name: "probe-VirtualNetwork"},
						RemoteID:       "remote-VirtualNetwork",
						Case:           sweep.DriftCaseMismatch,
						Reason:         "per-kind positive fanout probe",
					}}, nil
				}
				return []sweep.DriftItem{}, nil
			},
		},
	}

	otherProductionKinds := []string{
		"AccessApplication",
		"AccessStandaloneApplication",
		"AccessInfrastructureTarget",
		"AccessCustomPage",
		"AccessGroup",
		"IdentityProvider",
		"DevicePostureRule",
		"DevicePostureIntegration",
		"ServiceToken",
		"NetworkRoute",
		"HostnameRoute",
		"WARPConnector",
		"DeviceProfile",
		"ZeroTrustGatewayPolicy",
		"CloudflareTunnel",
	}
	subHits := map[string]*atomic.Int64{
		"AccessPolicy":             new(atomic.Int64),
		"VirtualNetwork":           new(atomic.Int64),
		"ZeroTrustList":            new(atomic.Int64),
		"Gateway-CloudflareTunnel": new(atomic.Int64),
	}
	for _, kind := range otherProductionKinds {
		k := kind
		subHits[k] = new(atomic.Int64)
		var kindOnce atomic.Int64
		targets = append(targets, sweep.TargetDescriptor{
			Kind:         k,
			Grade:        freshness.GradeAuthz,
			InitialDelay: 10 * time.Millisecond,
			SweepFunc: func(_ context.Context, _ *sweep.AccountSweeper) ([]sweep.DriftItem, error) {
				if !emitAllKinds.Load() || kindOnce.Add(1) > 1 {
					return []sweep.DriftItem{}, nil
				}
				return []sweep.DriftItem{{
					Kind:           k,
					TargetKind:     k,
					NamespacedName: types.NamespacedName{Namespace: "tenant-fanout", Name: "probe-" + k},
					RemoteID:       "remote-" + k,
					Case:           sweep.DriftCaseMismatch,
					Reason:         "per-kind positive fanout probe",
				}}, nil
			},
		})
	}

	sweeper := sweep.NewSweeper(sweep.SweeperOptions{
		Client:              mgr.GetClient(),
		APIReader:           mgr.GetAPIReader(),
		Scheme:              mgr.GetScheme(),
		CloudflareFactory:   noopClientFactory{},
		Invalidator:         latch,
		Policy:              freshness.Policy{Authz: 50 * time.Millisecond, Traffic: 50 * time.Millisecond, Indirect: 50 * time.Millisecond},
		Logger:              logr.Discard(),
		EventBufferSize:     3,
		AccountSyncInterval: 20 * time.Millisecond,
		Targets:             targets,
	})
	if err := mgr.Add(sweeper); err != nil {
		t.Fatalf("add sweeper: %v", err)
	}

	accessFake := newFakeAccessResourceCloudflare()
	vnetFake := newFakePrivateNetworkCloudflare()
	standaloneFake := &fakeStandaloneCloudflare{applications: map[string]flarecloudflare.AccessApplication{}, tags: map[string]flarecloudflare.AccessTag{}}
	infraFake := &fakeInfrastructureTargetCloudflare{targets: map[string]flarecloudflare.AccessInfrastructureTarget{}}
	idpFake := &scimIdentityProviderFakeAPI{identityProviderFakeAPI: &identityProviderFakeAPI{providers: map[string]flarecloudflare.IdentityProvider{}}}
	appFake := newFakeAccessApplicationCloudflare()
	customPageFake := newFakeCustomPageCloudflare()
	integrationFake := &fakeDevicePostureIntegrationCloudflare{integrations: map[string]flarecloudflare.DevicePostureIntegration{}}
	warpFake := newFakeWARPConnectorCloudflare()
	profileFake := newFakeDeviceProfileCloudflare()
	gatewayFake := newFakeGlobalGatewayCloudflare()
	tunnelFake := newFakeTunnelCloudflareFactory()
	gwAPI := &tunnelFreshnessGatewayAPI{accountID: "0123456789abcdef0123456789abcdef", remoteVersion: 1}
	snapshots := newFakeSnapshotPublisher()

	var foreignHits atomic.Int64
	wrapClient := func(subName string, expected types.NamespacedName, matches func(client.Object) bool) (*subWatchClient, *subWatchReader) {
		reader := &subWatchReader{
			Reader:      mgr.GetAPIReader(),
			expected:    expected,
			matchesType: matches,
			hits:        subHits[subName],
			foreignHits: &foreignHits,
		}
		return &subWatchClient{
			Client: mgr.GetClient(),
			reader: &subWatchReader{
				Reader:      mgr.GetClient(),
				expected:    expected,
				matchesType: matches,
				hits:        subHits[subName],
				foreignHits: &foreignHits,
			},
		}, reader
	}
	probeKey := func(kind string) types.NamespacedName {
		return types.NamespacedName{Namespace: "tenant-fanout", Name: "probe-" + kind}
	}

	// Separate undrained slow subscriber overflowing buffer=3 on ZeroTrustList.
	_ = sweeper.EventsFor("ZeroTrustList")

	// Register ALL 19 real production sweep-subscribed reconcilers via the
	// canonical production SetupProductionControllers wiring used by cmd/main.go.
	type subClients struct {
		client client.Client
		reader client.Reader
	}
	controllerClients := map[string]subClients{}
	registerWrap := func(controllerKind, subName string, expected types.NamespacedName, matches func(client.Object) bool) {
		c, r := wrapClient(subName, expected, matches)
		controllerClients[controllerKind] = subClients{client: c, reader: r}
	}
	registerWrap("AccessPolicy", "AccessPolicy", probeKey("AccessPolicy"), func(o client.Object) bool { _, ok := o.(*v1alpha1.AccessPolicy); return ok })
	registerWrap("VirtualNetwork", "VirtualNetwork", probeKey("VirtualNetwork"), func(o client.Object) bool { _, ok := o.(*v1alpha1.VirtualNetwork); return ok })
	registerWrap("CloudflareTunnel", "CloudflareTunnel", probeKey("CloudflareTunnel"), func(o client.Object) bool { _, ok := o.(*v1alpha1.CloudflareTunnel); return ok })
	registerWrap("Gateway", "Gateway-CloudflareTunnel", types.NamespacedName{Namespace: "tenant-fanout", Name: "gw-target-for-tunnel"}, func(o client.Object) bool { _, ok := o.(*gatewayv1.Gateway); return ok })
	registerWrap("NetworkRoute", "NetworkRoute", probeKey("NetworkRoute"), func(o client.Object) bool { _, ok := o.(*v1alpha1.NetworkRoute); return ok })
	registerWrap("HostnameRoute", "HostnameRoute", probeKey("HostnameRoute"), func(o client.Object) bool { _, ok := o.(*v1alpha1.HostnameRoute); return ok })
	registerWrap("WARPConnector", "WARPConnector", probeKey("WARPConnector"), func(o client.Object) bool { _, ok := o.(*v1alpha1.WARPConnector); return ok })
	registerWrap("AccessGroup", "AccessGroup", probeKey("AccessGroup"), func(o client.Object) bool { _, ok := o.(*v1alpha1.AccessGroup); return ok })
	registerWrap("IdentityProvider", "IdentityProvider", probeKey("IdentityProvider"), func(o client.Object) bool { _, ok := o.(*v1alpha1.IdentityProvider); return ok })
	registerWrap("DevicePostureRule", "DevicePostureRule", probeKey("DevicePostureRule"), func(o client.Object) bool { _, ok := o.(*v1alpha1.DevicePostureRule); return ok })
	registerWrap("DevicePostureIntegration", "DevicePostureIntegration", probeKey("DevicePostureIntegration"), func(o client.Object) bool { _, ok := o.(*v1alpha1.DevicePostureIntegration); return ok })
	registerWrap("ServiceToken", "ServiceToken", probeKey("ServiceToken"), func(o client.Object) bool { _, ok := o.(*v1alpha1.ServiceToken); return ok })
	registerWrap("AccessApplication", "AccessApplication", probeKey("AccessApplication"), func(o client.Object) bool { _, ok := o.(*v1alpha1.AccessApplication); return ok })
	registerWrap("AccessStandaloneApplication", "AccessStandaloneApplication", probeKey("AccessStandaloneApplication"), func(o client.Object) bool { _, ok := o.(*v1alpha1.AccessStandaloneApplication); return ok })
	registerWrap("AccessInfrastructureTarget", "AccessInfrastructureTarget", probeKey("AccessInfrastructureTarget"), func(o client.Object) bool { _, ok := o.(*v1alpha1.AccessInfrastructureTarget); return ok })
	registerWrap("AccessCustomPage", "AccessCustomPage", probeKey("AccessCustomPage"), func(o client.Object) bool { _, ok := o.(*v1alpha1.AccessCustomPage); return ok })
	registerWrap("DeviceProfile", "DeviceProfile", probeKey("DeviceProfile"), func(o client.Object) bool { _, ok := o.(*v1alpha1.DeviceProfile); return ok })
	registerWrap("ZeroTrustList", "ZeroTrustList", probeKey("ZeroTrustList"), func(o client.Object) bool { _, ok := o.(*v1alpha1.ZeroTrustList); return ok })
	registerWrap("ZeroTrustGatewayPolicy", "ZeroTrustGatewayPolicy", probeKey("ZeroTrustGatewayPolicy"), func(o client.Object) bool { _, ok := o.(*v1alpha1.ZeroTrustGatewayPolicy); return ok })

	if err := SetupProductionControllers(mgr, ProductionControllerOptions{
		Groups: sweep.ControllerGroups{
			Gateway: true, Access: true, PrivateNetwork: true, Device: true, Organization: true,
		},
		Client:    mgr.GetClient(),
		APIReader: mgr.GetAPIReader(),
		ClientFor: func(controllerKind string) (client.Client, client.Reader) {
			if pair, ok := controllerClients[controllerKind]; ok {
				return pair.client, pair.reader
			}
			return mgr.GetClient(), mgr.GetAPIReader()
		},
		Snapshots:                      snapshots,
		OperatorNamespace:              dataplane.DefaultOperatorNamespace,
		Prober:                         &staticGatewayProber{version: 1, ready: true},
		Freshness:                      policy,
		Invalidator:                    latch,
		Sweeper:                        sweeper,
		SkipAccountController:          true,
		GatewayCloudflareFactory:       gatewayCloudflareFactory{api: gwAPI},
		TunnelClient:                   tunnelFake.Client,
		PrivateNetworkClient:           vnetFake.Client,
		WARPConnectorClient:            func(string, string) (flarecloudflare.WARPConnectorAPI, error) { return warpFake, nil },
		AccessClient:                   accessFake.Client,
		IdentityProviderClient:         func(string, string) (flarecloudflare.AccessAPI, error) { return idpFake, nil },
		DevicePostureIntegrationClient: func(string, string) (flarecloudflare.AccessAPI, error) { return integrationFake, nil },
		AccessApplicationClient:        func(string, string) (flarecloudflare.AccessAPI, error) { return appFake, nil },
		AccessStandaloneClient:         func(string, string) (flarecloudflare.AccessAPI, error) { return standaloneFake, nil },
		AccessInfrastructureClient:     func(string, string) (flarecloudflare.AccessAPI, error) { return infraFake, nil },
		AccessCustomPageClient:         func(string, string) (flarecloudflare.AccessAPI, error) { return customPageFake, nil },
		DeviceProfileClient:            profileFake.Client,
		GatewayClient:                  gatewayFake.Client,
	}); err != nil {
		t.Fatalf("setup production controllers: %v", err)
	}

	startManagerAndWait(t, mgr)

	ns := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "tenant-fanout", Labels: map[string]string{"tenant": "true"}}}
	if err := direct.Create(ctx, ns); err != nil {
		t.Fatalf("create ns: %v", err)
	}
	secret := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: "tenant-fanout", Name: "api-token"}, Data: map[string][]byte{"token": []byte("tok")}}
	if err := direct.Create(ctx, secret); err != nil {
		t.Fatalf("create secret: %v", err)
	}
	account := &v1alpha1.CloudflareAccount{
		ObjectMeta: metav1.ObjectMeta{Name: "fanout-account"},
		Spec: v1alpha1.CloudflareAccountSpec{
			AccountID:   "0123456789abcdef0123456789abcdef",
			Credentials: v1alpha1.CloudflareAccountCredentials{APITokenSecretRef: v1alpha1.NamespacedSecretKeyReference{Namespace: "tenant-fanout", Name: "api-token", Key: "token"}},
			Grants: []v1alpha1.CloudflareAccountGrant{{
				NamespaceSelector: metav1.LabelSelector{MatchLabels: map[string]string{"tenant": "true"}},
				Hostnames:         []string{"*"},
				Zones:             []string{"*"},
				Exposures:         []v1alpha1.Exposure{v1alpha1.ExposurePublic, v1alpha1.ExposurePrivate},
				PlatformObjects:   v1alpha1.GrantPermissionAllowed,
			}},
		},
	}
	if err := direct.Create(ctx, account); err != nil {
		t.Fatalf("create account: %v", err)
	}
	markAccountReady(ctx, t, direct, account, []v1alpha1.CloudflareVerifiedZone{{ID: "z1", Name: "example.com"}})

	for i := range 3 {
		pol := &v1alpha1.AccessPolicy{
			ObjectMeta: metav1.ObjectMeta{Namespace: "tenant-fanout", Name: fmt.Sprintf("pol-%d", i)},
			Spec: v1alpha1.AccessPolicySpec{
				AccountRef:       corev1.LocalObjectReference{Name: account.Name},
				Name:             fmt.Sprintf("pol-%d", i),
				Decision:         v1alpha1.AccessPolicyDecisionAllow,
				Include:          []v1alpha1.AccessRule{{Everyone: &v1alpha1.AccessEveryoneRule{}}},
				ManagementPolicy: v1alpha1.ManagementPolicyManaged,
				DeletionPolicy:   v1alpha1.DeletionPolicyDelete,
			},
		}
		if err := direct.Create(ctx, pol); err != nil {
			t.Fatalf("create pol-%d: %v", i, err)
		}
		vnet := &v1alpha1.VirtualNetwork{
			ObjectMeta: metav1.ObjectMeta{Namespace: "tenant-fanout", Name: fmt.Sprintf("vnet-%d", i)},
			Spec: v1alpha1.VirtualNetworkSpec{
				AccountRef:       corev1.LocalObjectReference{Name: account.Name},
				Name:             fmt.Sprintf("vnet-%d", i),
				ManagementPolicy: v1alpha1.ManagementPolicyManaged,
				DeletionPolicy:   v1alpha1.DeletionPolicyDelete,
			},
		}
		if err := direct.Create(ctx, vnet); err != nil {
			t.Fatalf("create vnet-%d: %v", i, err)
		}
	}

	// Wait for all 6 resources to converge and open their gates.
	waitUntilTrue(t, 15*time.Second, "initial convergence", func() (bool, error) {
		for i := range 3 {
			var p v1alpha1.AccessPolicy
			if err := direct.Get(ctx, types.NamespacedName{Namespace: "tenant-fanout", Name: fmt.Sprintf("pol-%d", i)}, &p); err != nil {
				return false, err
			}
			if !assertConditionTrueForCurrentGen(p.Status.Conditions, "Ready", p.Generation) || p.Status.AppliedHash == "" {
				return false, nil
			}
			var v v1alpha1.VirtualNetwork
			if err := direct.Get(ctx, types.NamespacedName{Namespace: "tenant-fanout", Name: fmt.Sprintf("vnet-%d", i)}, &v); err != nil {
				return false, err
			}
			if !assertConditionTrueForCurrentGen(v.Status.Conditions, v1alpha1.PrivateNetworkConditionReady, v.Generation) || v.Status.AppliedHash == "" {
				return false, nil
			}
		}
		return true, nil
	})

	// Mutate remote state out-of-band so repair requires the controller to wake up
	// and overwrite it back to the desired spec name/decision.
	accessFake.mu.Lock()
	for id, p := range accessFake.policies {
		p.Name = "drifted-out-of-band"
		accessFake.policies[id] = p
	}
	accessFake.mu.Unlock()

	vnetFake.mu.Lock()
	for id, v := range vnetFake.virtualNetworks {
		v.Name = "drifted-out-of-band"
		vnetFake.virtualNetworks[id] = v
	}
	vnetFake.mu.Unlock()

	// Enable sweep drift emission (well before 60s/300s TTLs!).
	emitDrift.Store(true)

	// Every single AccessPolicy and VirtualNetwork MUST be woken up and repaired
	// within 10s (far less than 60s/300s TTL), despite ZeroTrustList overflowing
	// and competing consumers running.
	waitUntilTrue(t, 10*time.Second, "all drifted AccessPolicies and VirtualNetworks repaired via fanout", func() (bool, error) {
		if !blockedListTriggered.Load() {
			return false, nil
		}
		accessFake.mu.Lock()
		for _, p := range accessFake.policies {
			if p.Name == "drifted-out-of-band" {
				accessFake.mu.Unlock()
				return false, nil
			}
		}
		accessFake.mu.Unlock()

		vnetFake.mu.Lock()
		for _, v := range vnetFake.virtualNetworks {
			if v.Name == "drifted-out-of-band" {
				vnetFake.mu.Unlock()
				return false, nil
			}
		}
		vnetFake.mu.Unlock()
		return true, nil
	})
	// Phase 1 check: allow one tick to confirm zero cross-kind delivery onto any subscription.
	time.Sleep(100 * time.Millisecond)
	if got := foreignHits.Load(); got != 0 {
		t.Fatalf("foreign/cross-kind subscriptions received %d unexpected events, want 0", got)
	}

	// Create Gateway referencing probe-CloudflareTunnel so GatewayReconciler maps
	// CloudflareTunnel sweep events via its real SetupWithManager watch & mapTunnelToGateways.
	gwTargetHost := gatewayv1.Hostname("fanout-gw.example.com")
	gwTarget := &gatewayv1.Gateway{
		ObjectMeta: metav1.ObjectMeta{Namespace: "tenant-fanout", Name: "gw-target-for-tunnel"},
		Spec: gatewayv1.GatewaySpec{
			GatewayClassName: "nonexistent-fanout-class",
			Listeners:        []gatewayv1.Listener{{Name: "http", Protocol: gatewayv1.HTTPProtocolType, Port: 80, Hostname: &gwTargetHost}},
			Infrastructure:   &gatewayv1.GatewayInfrastructure{ParametersRef: &gatewayv1.LocalParametersReference{Group: v1alpha1.Group, Kind: "CloudflareTunnel", Name: "probe-CloudflareTunnel"}},
		},
	}
	if err := direct.Create(ctx, gwTarget); err != nil {
		t.Fatalf("create gw-target-for-tunnel: %v", err)
	}
	waitUntilTrue(t, 5*time.Second, "Gateway initial create reconcile observed", func() (bool, error) {
		return subHits["Gateway-CloudflareTunnel"].Load() >= 1, nil
	})
	time.Sleep(100 * time.Millisecond)
	subHits["Gateway-CloudflareTunnel"].Store(0)

	// Phase 2: trigger 1 targeted drift event per production target kind and verify
	// positive Reconcile execution across ALL 19 real production subscriptions with zero cross-kind hits.
	emitAllKinds.Store(true)
	var missing []string
	defer func() {
		if t.Failed() && len(missing) > 0 {
			t.Logf("subscriptions with 0 hits: %v", missing)
		}
	}()
	waitUntilTrue(t, 10*time.Second, "all 19 production sweep subscriptions execute Reconcile for their addressed event", func() (bool, error) {
		missing = missing[:0]
		for name, c := range subHits {
			if c.Load() < 1 {
				missing = append(missing, name)
			}
		}
		return len(missing) == 0, nil
	})
	if got := foreignHits.Load(); got != 0 {
		t.Fatalf("Phase 2 cross-kind subscriptions received %d unexpected events, want 0", got)
	}
}

type recordingGatewayProber struct {
	version int64
	ready   bool
	probes  atomic.Int64
}

func (p *recordingGatewayProber) Ready(context.Context, string) error {
	p.probes.Add(1)
	if !p.ready {
		return fmt.Errorf("not ready")
	}
	return nil
}

func (p *recordingGatewayProber) ConfigVersion(context.Context, string) (int64, error) {
	return p.version, nil
}

// QA-2A-2: GatewayReconciler receives *unstructured.Unstructured CloudflareTunnel
// sweep events via mapTunnelToGateways and wakes up the owning Gateway.
func TestQA2A2GatewayReceivesUnstructuredTunnelSweepEventEnvtest(t *testing.T) {
	_, mgr, direct, _ := startPR2EnvtestManager(t)
	ctx := context.Background()

	latch := freshness.NewLatch()
	policy := freshness.DefaultPolicy()
	snapshots := newFakeSnapshotPublisher()
	tunnelFake := newFakeTunnelCloudflareFactory()
	gwFactory := gatewayCloudflareFactory{api: &tunnelFreshnessGatewayAPI{accountID: "0123456789abcdef0123456789abcdef", remoteVersion: 1}}

	var emitTunnelDrift atomic.Bool

	sweeper := sweep.NewSweeper(sweep.SweeperOptions{
		Client:              mgr.GetClient(),
		APIReader:           mgr.GetAPIReader(),
		Scheme:              mgr.GetScheme(),
		CloudflareFactory:   noopClientFactory{},
		Invalidator:         latch,
		Policy:              freshness.Policy{Authz: 50 * time.Millisecond, Traffic: 50 * time.Millisecond, Indirect: 50 * time.Millisecond},
		Logger:              logr.Discard(),
		AccountSyncInterval: 20 * time.Millisecond,
		Targets: []sweep.TargetDescriptor{
			{
				Kind:         "CloudflareTunnel",
				Grade:        freshness.GradeTraffic,
				InitialDelay: 20 * time.Millisecond,
				SweepFunc: func(_ context.Context, _ *sweep.AccountSweeper) ([]sweep.DriftItem, error) {
					if !emitTunnelDrift.CompareAndSwap(true, false) {
						return []sweep.DriftItem{}, nil
					}
					return []sweep.DriftItem{{
						Kind:           "CloudflareTunnel",
						TargetKind:     "CloudflareTunnel",
						NamespacedName: types.NamespacedName{Namespace: "gw-fanout", Name: "edge"},
						RemoteID:       "remote-tunnel",
						Case:           sweep.DriftCaseMismatch,
						Reason:         "tunnel drift",
					}}, nil
				},
			},
		},
	})
	if err := mgr.Add(sweeper); err != nil {
		t.Fatalf("add sweeper: %v", err)
	}

	if err := (&GatewayClassReconciler{Client: mgr.GetClient(), Scheme: mgr.GetScheme()}).SetupWithManager(mgr); err != nil {
		t.Fatalf("setup GatewayClassReconciler: %v", err)
	}

	prober := &recordingGatewayProber{version: 2, ready: true}
	rawGWSweep := sweeper.EventsFor("CloudflareTunnel")
	gwSweepCh := make(chan event.GenericEvent, 64)
	var gwSweepDelivered atomic.Int64
	var gwSweepEnqueued atomic.Int64
	var probesAtLastSweepEnqueue atomic.Int64
	gwKey := types.NamespacedName{Namespace: "gw-fanout", Name: "edge"}
	relayCtx, cancelRelay := context.WithCancel(ctx)
	var relayWG sync.WaitGroup
	relayWG.Add(1)
	go func() {
		defer relayWG.Done()
		defer close(gwSweepCh)
		for {
			select {
			case <-relayCtx.Done():
				return
			case ev, ok := <-rawGWSweep:
				if !ok {
					return
				}
				gwSweepDelivered.Add(1)
				select {
				case gwSweepCh <- ev:
				case <-relayCtx.Done():
					return
				}
			}
		}
	}()
	t.Cleanup(func() {
		cancelRelay()
		relayWG.Wait()
	})
	gwReconciler := &GatewayReconciler{
		Client:            mgr.GetClient(),
		APIReader:         mgr.GetAPIReader(),
		Scheme:            mgr.GetScheme(),
		Snapshots:         snapshots,
		OperatorNamespace: dataplane.DefaultOperatorNamespace,
		CloudflareFactory: gwFactory,
		Prober:            prober,
		Freshness:         policy,
		Invalidator:       latch,
		SweepEvents:       gwSweepCh,
		onSweepEnqueue: func(reqs []ctrl.Request) {
			for _, req := range reqs {
				if req.NamespacedName == gwKey {
					probesAtLastSweepEnqueue.Store(prober.probes.Load())
					gwSweepEnqueued.Add(1)
				}
			}
		},
	}
	if err := gwReconciler.SetupWithManager(mgr); err != nil {
		t.Fatalf("setup GatewayReconciler: %v", err)
	}
	var tunnelSweepEnqueued atomic.Int64
	if err := (&CloudflareTunnelReconciler{
		Client:              mgr.GetClient(),
		APIReader:           mgr.GetAPIReader(),
		Scheme:              mgr.GetScheme(),
		NewCloudflareClient: tunnelFake.Client,
		Freshness:           policy,
		Invalidator:         latch,
		SweepEvents:         sweeper.EventsFor("CloudflareTunnel"),
		onSweepEnqueue: func(reqs []ctrl.Request) {
			for _, req := range reqs {
				if req.NamespacedName == gwKey {
					tunnelSweepEnqueued.Add(1)
				}
			}
		},
	}).SetupWithManager(mgr); err != nil {
		t.Fatalf("setup CloudflareTunnelReconciler: %v", err)
	}

	tunnelSweepObs := sweeper.EventsFor("CloudflareTunnel")
	startManagerAndWait(t, mgr)

	ns := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "gw-fanout", Labels: map[string]string{"tenant": "true"}}}
	if err := direct.Create(ctx, ns); err != nil {
		t.Fatalf("create ns: %v", err)
	}
	if err := direct.Create(ctx, &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Namespace: "gw-fanout", Name: "cf-token"},
		Data:       map[string][]byte{"token": []byte("tok")},
	}); err != nil {
		t.Fatalf("create secret: %v", err)
	}
	account := &v1alpha1.CloudflareAccount{
		ObjectMeta: metav1.ObjectMeta{Name: "gw-fanout-account"},
		Spec: v1alpha1.CloudflareAccountSpec{
			AccountID:   "0123456789abcdef0123456789abcdef",
			Credentials: v1alpha1.CloudflareAccountCredentials{APITokenSecretRef: v1alpha1.NamespacedSecretKeyReference{Namespace: "gw-fanout", Name: "cf-token", Key: "token"}},
			Grants: []v1alpha1.CloudflareAccountGrant{{
				NamespaceSelector:    metav1.LabelSelector{MatchLabels: map[string]string{"tenant": "true"}},
				Hostnames:            []string{"*"},
				Zones:                []string{"*"},
				Exposures:            []v1alpha1.Exposure{v1alpha1.ExposurePublic},
				UnprotectedHostnames: []string{"*"},
				PlatformObjects:      v1alpha1.GrantPermissionAllowed,
			}},
		},
	}
	if err := direct.Create(ctx, account); err != nil {
		t.Fatalf("create account: %v", err)
	}
	markAccountReady(ctx, t, direct, account, []v1alpha1.CloudflareVerifiedZone{{ID: "z1", Name: "example.com"}})

	cfg := &v1alpha1.GatewayClassConfig{
		ObjectMeta: metav1.ObjectMeta{Name: "gw-fanout-cfg"},
		Spec: v1alpha1.GatewayClassConfigSpec{
			AccountRef: &corev1.LocalObjectReference{Name: account.Name},
			DNS:        v1alpha1.GatewayClassDNSConfig{Mode: v1alpha1.DNSModeExternal},
		},
	}
	if err := direct.Create(ctx, cfg); err != nil {
		t.Fatalf("create GatewayClassConfig: %v", err)
	}
	gc := &gatewayv1.GatewayClass{
		ObjectMeta: metav1.ObjectMeta{Name: "gw-fanout-class"},
		Spec: gatewayv1.GatewayClassSpec{
			ControllerName: gatewayapi.ControllerName,
			ParametersRef: &gatewayv1.ParametersReference{
				Group: v1alpha1.Group, Kind: "GatewayClassConfig", Name: cfg.Name,
			},
		},
	}
	if err := direct.Create(ctx, gc); err != nil {
		t.Fatalf("create GatewayClass: %v", err)
	}
	hostname := gatewayv1.Hostname("edge.example.com")
	gw := &gatewayv1.Gateway{
		ObjectMeta: metav1.ObjectMeta{Namespace: "gw-fanout", Name: "edge"},
		Spec: gatewayv1.GatewaySpec{
			GatewayClassName: gatewayv1.ObjectName(gc.Name),
			Listeners:        []gatewayv1.Listener{{Name: "http", Protocol: gatewayv1.HTTPProtocolType, Port: 80, Hostname: &hostname}},
		},
	}
	if err := direct.Create(ctx, gw); err != nil {
		t.Fatalf("create Gateway: %v", err)
	}
	// Mark active dataplane Pod ready and xDS ACKed so Gateway reaches Programmed=True.
	waitUntilTrue(t, 10*time.Second, "Gateway dataplane Deployment created", func() (bool, error) {
		var dep appsv1.DeploymentList
		if err := direct.List(ctx, &dep, client.InNamespace("gw-fanout")); err != nil {
			return false, err
		}
		return len(dep.Items) > 0, nil
	})
	// Check mapTunnelToGateways directly on *unstructured.Unstructured AND via live sweep channel.
	unstructuredTunnel := &unstructured.Unstructured{}
	unstructuredTunnel.SetGroupVersionKind(v1alpha1.GroupVersion.WithKind("CloudflareTunnel"))
	unstructuredTunnel.SetNamespace("gw-fanout")
	unstructuredTunnel.SetName("edge")
	reqs := gwReconciler.mapTunnelToGateways(ctx, unstructuredTunnel)
	if len(reqs) != 1 || reqs[0].NamespacedName != client.ObjectKeyFromObject(gw) {
		t.Fatalf("mapTunnelToGateways(*unstructured.Unstructured) = %v, want [%v]", reqs, client.ObjectKeyFromObject(gw))
	}

	// Also prove end-to-end: with CloudflareTunnelReconciler + GatewayReconciler both
	// subscribed to the sweeper, emitting a CloudflareTunnel *unstructured.Unstructured
	// drift item wakes up GatewayReconciler (proven by a fresh Prober call after
	// steady state settled, without any Kubernetes object change) and CloudflareTunnel.
	var tunnelObj v1alpha1.CloudflareTunnel
	waitUntilTrue(t, 10*time.Second, "CloudflareTunnel created", func() (bool, error) {
		err := direct.Get(ctx, types.NamespacedName{Namespace: "gw-fanout", Name: "edge"}, &tunnelObj)
		if apierrors.IsNotFound(err) {
			return false, nil
		}
		return err == nil && tunnelObj.Status.TunnelID != "", err
	})
	pod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: "gw-fanout",
			Name:      "dataplane-0",
			UID:       types.UID("pod-uid-fanout"),
			Labels:    map[string]string{dataplane.StandardGatewayLabelKey: dataplane.StandardGatewayLabelValue(gw.Name)},
		},
		Spec: corev1.PodSpec{Containers: []corev1.Container{{Name: "envoy", Image: "example.invalid/envoy"}}},
	}
	if err := direct.Create(ctx, pod); err != nil {
		t.Fatalf("create dataplane pod: %v", err)
	}
	pod.Status.PodIP = "10.0.0.2"
	pod.Status.Phase = corev1.PodRunning
	pod.Status.Conditions = []corev1.PodCondition{{Type: corev1.PodReady, Status: corev1.ConditionTrue}}
	if err := direct.Status().Update(ctx, pod); err != nil {
		t.Fatalf("update pod status: %v", err)
	}
	waitUntilTrue(t, 10*time.Second, "Gateway snapshot published", func() (bool, error) {
		return snapshots.ACK(client.ObjectKeyFromObject(gw).String()) == nil, nil
	})
	waitUntilTrue(t, 10*time.Second, "Gateway Programmed=True", func() (bool, error) {
		var cur gatewayv1.Gateway
		if err := direct.Get(ctx, client.ObjectKeyFromObject(gw), &cur); err != nil {
			return false, err
		}
		return assertConditionTrueForCurrentGen(cur.Status.Conditions, string(gatewayv1.GatewayConditionProgrammed), cur.Generation), nil
	})
	// Run two separated drift pulses across >2.5s quiet windows (longer than any
	// 2s timer retry) so each pulse proves GatewayReconciler woke directly from
	// SweepEvents unstructured delivery rather than a queued retry or status RV change.
	for pulse := 1; pulse <= 2; pulse++ {
		waitUntilTrue(t, 15*time.Second, fmt.Sprintf("Gateway and Tunnel reconciles quiescent before pulse %d", pulse), func() (bool, error) {
			p0 := prober.probes.Load()
			c0 := len(tunnelFake.Calls())
			d0 := gwSweepDelivered.Load()
			time.Sleep(2600 * time.Millisecond)
			return prober.probes.Load() == p0 && len(tunnelFake.Calls()) == c0 && gwSweepDelivered.Load() == d0, nil
		})
		for len(tunnelSweepObs) > 0 {
			<-tunnelSweepObs
		}
		if err := direct.Get(ctx, client.ObjectKeyFromObject(&tunnelObj), &tunnelObj); err != nil {
			t.Fatalf("refresh tunnel before pulse %d: %v", pulse, err)
		}
		tunnelRVBefore := tunnelObj.ResourceVersion
		tunnelCallsBefore := int64(len(tunnelFake.Calls()))
		probesBefore := prober.probes.Load()
		deliveredBefore := gwSweepDelivered.Load()
		enqueuedBefore := gwSweepEnqueued.Load()
		tunnelEnqueuedBefore := tunnelSweepEnqueued.Load()

		emitTunnelDrift.Store(true)
		select {
		case ev := <-tunnelSweepObs:
			u, ok := ev.Object.(*unstructured.Unstructured)
			if !ok {
				t.Fatalf("pulse %d sweep event object type = %T, want *unstructured.Unstructured", pulse, ev.Object)
			}
			if gvk := u.GroupVersionKind(); gvk != v1alpha1.GroupVersion.WithKind("CloudflareTunnel") {
				t.Fatalf("pulse %d sweep event GVK = %v, want CloudflareTunnel", pulse, gvk)
			}
			if gotKey := client.ObjectKeyFromObject(u); gotKey != client.ObjectKeyFromObject(&tunnelObj) {
				t.Fatalf("pulse %d sweep event key = %v, want %v", pulse, gotKey, client.ObjectKeyFromObject(&tunnelObj))
			}
		case <-time.After(10 * time.Second):
			t.Fatalf("pulse %d timed out waiting for post-invalidation CloudflareTunnel sweep event publication", pulse)
		}
		waitUntilTrue(t, 10*time.Second, fmt.Sprintf("pulse %d CloudflareTunnel reconciler executed remote verify after sweep event", pulse), func() (bool, error) {
			return tunnelSweepEnqueued.Load() > tunnelEnqueuedBefore &&
				int64(len(tunnelFake.Calls())) > tunnelCallsBefore &&
				!latch.IsInvalidated("CloudflareTunnel", client.ObjectKeyFromObject(&tunnelObj)), nil
		})
		waitUntilTrue(t, 10*time.Second, fmt.Sprintf("pulse %d GatewayReconciler SweepEvents enqueued gwKey and woke", pulse), func() (bool, error) {
			return gwSweepDelivered.Load() > deliveredBefore &&
				gwSweepEnqueued.Load() > enqueuedBefore &&
				probesAtLastSweepEnqueue.Load() >= probesBefore &&
				prober.probes.Load() > probesAtLastSweepEnqueue.Load(), nil
		})
		var tunnelAfter v1alpha1.CloudflareTunnel
		if err := direct.Get(ctx, client.ObjectKeyFromObject(&tunnelObj), &tunnelAfter); err != nil {
			t.Fatalf("pulse %d get tunnel after sweep wakeup: %v", pulse, err)
		}
		if tunnelAfter.ResourceVersion != tunnelRVBefore {
			t.Fatalf("pulse %d CloudflareTunnel mutated status during sweep wakeup (RV %s -> %s), conflating status watch with SweepEvents delivery", pulse, tunnelRVBefore, tunnelAfter.ResourceVersion)
		}
	}
}

func TestPR2EnvtestWipeRemovesPDBNetworkPolicyAndClusterRoleEnvtest(t *testing.T) {
	const (
		nsName          = "tenant-wipe-iso"
		pdbName         = "gw-pdb"
		kubeSystemPDB   = "pr2-test-kubesys-pdb"
		operatorCMName  = "pr2-test-operator-cm"
		netpolName      = "gw-netpol"
		clusterRoleName = "pr2-test-clusterrole"
		crbName         = "pr2-test-crb"
		roleName        = "pr2-test-role"
		rbName          = "pr2-test-rb"
		lsName          = "pr2-test-ls"
		tcpRouteName    = "pr2-test-tcproute"
		tlsRouteName    = "pr2-test-tlsroute"
		udpRouteName    = "pr2-test-udproute"
	)

	t.Run("seed_resources_in_first_fixture", func(t *testing.T) {
		_, _, direct, _ := startPR2EnvtestManager(t)
		ctx := context.Background()
		if err := direct.Create(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: nsName}}); err != nil {
			t.Fatal(err)
		}
		if err := direct.Create(ctx, &policyv1.PodDisruptionBudget{
			ObjectMeta: metav1.ObjectMeta{Namespace: nsName, Name: pdbName, Finalizers: []string{"test.flareway.io/keep"}},
		}); err != nil {
			t.Fatal(err)
		}
		if err := direct.Create(ctx, &policyv1.PodDisruptionBudget{
			ObjectMeta: metav1.ObjectMeta{Namespace: "kube-system", Name: kubeSystemPDB, Finalizers: []string{"test.flareway.io/keep"}},
		}); err != nil {
			t.Fatal(err)
		}
		if err := direct.Create(ctx, &corev1.ConfigMap{
			ObjectMeta: metav1.ObjectMeta{Namespace: dataplane.DefaultOperatorNamespace, Name: operatorCMName},
			Data:       map[string]string{"k": "v"},
		}); err != nil {
			t.Fatal(err)
		}
		if err := direct.Create(ctx, &networkingv1.NetworkPolicy{
			ObjectMeta: metav1.ObjectMeta{Namespace: nsName, Name: netpolName},
		}); err != nil {
			t.Fatal(err)
		}
		if err := direct.Create(ctx, &rbacv1.Role{
			ObjectMeta: metav1.ObjectMeta{Namespace: nsName, Name: roleName},
		}); err != nil {
			t.Fatal(err)
		}
		if err := direct.Create(ctx, &rbacv1.RoleBinding{
			ObjectMeta: metav1.ObjectMeta{Namespace: nsName, Name: rbName},
			RoleRef:    rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "Role", Name: roleName},
		}); err != nil {
			t.Fatal(err)
		}
		if err := direct.Create(ctx, &rbacv1.ClusterRole{
			ObjectMeta: metav1.ObjectMeta{Name: clusterRoleName, Finalizers: []string{"test.flareway.io/keep"}},
		}); err != nil {
			t.Fatal(err)
		}
		if err := direct.Create(ctx, &rbacv1.ClusterRoleBinding{
			ObjectMeta: metav1.ObjectMeta{Name: crbName},
			RoleRef:    rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "ClusterRole", Name: clusterRoleName},
		}); err != nil {
			t.Fatal(err)
		}
		if err := direct.Create(ctx, &gatewayv1.ListenerSet{
			ObjectMeta: metav1.ObjectMeta{Namespace: nsName, Name: lsName, Finalizers: []string{"test.flareway.io/keep"}},
			Spec: gatewayv1.ListenerSetSpec{
				ParentRef: gatewayv1.ParentGatewayReference{Name: "gw"},
				Listeners: []gatewayv1.ListenerEntry{{Name: "http", Protocol: gatewayv1.HTTPProtocolType, Port: 80}},
			},
		}); err != nil {
			t.Fatal(err)
		}
		if err := direct.Create(ctx, &gatewayv1.TCPRoute{
			ObjectMeta: metav1.ObjectMeta{Namespace: nsName, Name: tcpRouteName, Finalizers: []string{"test.flareway.io/keep"}},
			Spec: gatewayv1.TCPRouteSpec{
				Rules: []gatewayv1.TCPRouteRule{{BackendRefs: []gatewayv1.BackendRef{{BackendObjectReference: gatewayv1.BackendObjectReference{Name: "svc", Port: ptr.To(gatewayv1.PortNumber(80))}}}}},
			},
		}); err != nil {
			t.Fatal(err)
		}
		if err := direct.Create(ctx, &gatewayv1.TLSRoute{
			ObjectMeta: metav1.ObjectMeta{Namespace: nsName, Name: tlsRouteName, Finalizers: []string{"test.flareway.io/keep"}},
			Spec: gatewayv1.TLSRouteSpec{
				Hostnames: []gatewayv1.Hostname{"tls.example.com"},
				Rules:     []gatewayv1.TLSRouteRule{{BackendRefs: []gatewayv1.BackendRef{{BackendObjectReference: gatewayv1.BackendObjectReference{Name: "svc", Port: ptr.To(gatewayv1.PortNumber(443))}}}}},
			},
		}); err != nil {
			t.Fatal(err)
		}
		if err := direct.Create(ctx, &gatewayv1.UDPRoute{
			ObjectMeta: metav1.ObjectMeta{Namespace: nsName, Name: udpRouteName, Finalizers: []string{"test.flareway.io/keep"}},
			Spec: gatewayv1.UDPRouteSpec{
				Rules: []gatewayv1.UDPRouteRule{{BackendRefs: []gatewayv1.BackendRef{{BackendObjectReference: gatewayv1.BackendObjectReference{Name: "svc", Port: ptr.To(gatewayv1.PortNumber(53))}}}}},
			},
		}); err != nil {
			t.Fatal(err)
		}
	})

	t.Run("verify_absent_in_next_fixture", func(t *testing.T) {
		_, _, direct, _ := startPR2EnvtestManager(t)
		ctx := context.Background()
		var pdbs policyv1.PodDisruptionBudgetList
		if err := direct.List(ctx, &pdbs); err != nil {
			t.Fatal(err)
		}
		if len(pdbs.Items) != 0 {
			t.Fatalf("expected 0 PodDisruptionBudgets after prior wipe (including kube-system), got %d (%v)", len(pdbs.Items), pdbs.Items)
		}
		var cm corev1.ConfigMap
		if err := direct.Get(ctx, types.NamespacedName{Namespace: dataplane.DefaultOperatorNamespace, Name: operatorCMName}, &cm); !apierrors.IsNotFound(err) {
			t.Fatalf("expected operator ConfigMap %q deleted after prior wipe, got err=%v", operatorCMName, err)
		}
		var netpols networkingv1.NetworkPolicyList
		if err := direct.List(ctx, &netpols); err != nil {
			t.Fatal(err)
		}
		if len(netpols.Items) != 0 {
			t.Fatalf("expected 0 NetworkPolicies after prior wipe, got %d (%v)", len(netpols.Items), netpols.Items)
		}
		var roles rbacv1.RoleList
		if err := direct.List(ctx, &roles, client.InNamespace(nsName)); err != nil {
			t.Fatal(err)
		}
		if len(roles.Items) != 0 {
			t.Fatalf("expected 0 Roles after prior wipe, got %d", len(roles.Items))
		}
		var rbs rbacv1.RoleBindingList
		if err := direct.List(ctx, &rbs, client.InNamespace(nsName)); err != nil {
			t.Fatal(err)
		}
		if len(rbs.Items) != 0 {
			t.Fatalf("expected 0 RoleBindings after prior wipe, got %d", len(rbs.Items))
		}
		var cr rbacv1.ClusterRole
		if err := direct.Get(ctx, types.NamespacedName{Name: clusterRoleName}, &cr); !apierrors.IsNotFound(err) {
			t.Fatalf("expected non-system ClusterRole %q deleted after prior wipe, got err=%v", clusterRoleName, err)
		}
		var crb rbacv1.ClusterRoleBinding
		if err := direct.Get(ctx, types.NamespacedName{Name: crbName}, &crb); !apierrors.IsNotFound(err) {
			t.Fatalf("expected non-system ClusterRoleBinding %q deleted after prior wipe, got err=%v", crbName, err)
		}
		var lsList gatewayv1.ListenerSetList
		if err := direct.List(ctx, &lsList); err != nil {
			t.Fatal(err)
		}
		if len(lsList.Items) != 0 {
			t.Fatalf("expected 0 ListenerSets after prior wipe, got %d", len(lsList.Items))
		}
		var tcpList gatewayv1.TCPRouteList
		if err := direct.List(ctx, &tcpList); err != nil {
			t.Fatal(err)
		}
		if len(tcpList.Items) != 0 {
			t.Fatalf("expected 0 TCPRoutes after prior wipe, got %d", len(tcpList.Items))
		}
		var tlsList gatewayv1.TLSRouteList
		if err := direct.List(ctx, &tlsList); err != nil {
			t.Fatal(err)
		}
		if len(tlsList.Items) != 0 {
			t.Fatalf("expected 0 TLSRoutes after prior wipe, got %d", len(tlsList.Items))
		}
		var udpList gatewayv1.UDPRouteList
		if err := direct.List(ctx, &udpList); err != nil {
			t.Fatal(err)
		}
		if len(udpList.Items) != 0 {
			t.Fatalf("expected 0 UDPRoutes after prior wipe, got %d", len(udpList.Items))
		}
	})
}

func TestPR2EnvtestRefusesExistingClusterAndSkipsWipeOnShutdownTimeout(t *testing.T) {
	for _, val := range []string{"true", "TRUE", "1"} {
		env, err := newPR2EnvtestEnvironment(func(key string) string {
			if key == "USE_EXISTING_CLUSTER" {
				return val
			}
			return ""
		})
		if err == nil || env != nil {
			t.Fatalf("expected newPR2EnvtestEnvironment to refuse USE_EXISTING_CLUSTER=%q, got env=%v err=%v", val, env, err)
		}
	}
	env, err := newPR2EnvtestEnvironment(func(string) string { return "" })
	if err != nil {
		t.Fatalf("unexpected error for empty USE_EXISTING_CLUSTER: %v", err)
	}
	if env.UseExistingCluster == nil || *env.UseExistingCluster {
		t.Fatalf("expected explicit UseExistingCluster=false, got %v", env.UseExistingCluster)
	}

	if shouldWipePR2Cluster(false, &pr2ManagerLifecycle{}) {
		t.Fatal("shouldWipePR2Cluster returned true when ownedEnvStarted is false")
	}
	timedOut := &pr2ManagerLifecycle{}
	timedOut.started.Store(true)
	if shouldWipePR2Cluster(true, timedOut) {
		t.Fatal("shouldWipePR2Cluster returned true when started manager did not cleanly shut down")
	}
	unstarted := &pr2ManagerLifecycle{}
	if !shouldWipePR2Cluster(true, unstarted) {
		t.Fatal("shouldWipePR2Cluster returned false for unstarted manager with owned envtest")
	}
	clean := &pr2ManagerLifecycle{}
	clean.started.Store(true)
	clean.cleanShutdown.Store(true)
	if !shouldWipePR2Cluster(true, clean) {
		t.Fatal("shouldWipePR2Cluster returned false after clean manager shutdown")
	}
}

func TestPR2EnvtestRetiresTaintedControlPlaneOnShutdownTimeoutEnvtest(t *testing.T) {
	const taintedNS = "tenant-tainted-shutdown-timeout"
	var firstClusterUID types.UID
	var firstEnv *envtest.Environment
	var recordedMu sync.Mutex
	var recordedErrors []string
	recordErr := func(format string, args ...any) {
		recordedMu.Lock()
		recordedErrors = append(recordedErrors, fmt.Sprintf(format, args...))
		recordedMu.Unlock()
	}

	t.Run("timeout_retires_tainted_control_plane", func(t *testing.T) {
		unblock := make(chan struct{})
		// Registered BEFORE startPR2EnvtestFixture so LIFO unblocks the runnable
		// AFTER startPR2EnvtestFixture retires and stops the tainted control plane.
		t.Cleanup(func() {
			close(unblock)
		})

		env, mgr, direct, _ := startPR2EnvtestFixture(t, recordErr)
		firstEnv = env
		ctx := context.Background()
		var kubeSys corev1.Namespace
		if err := direct.Get(ctx, types.NamespacedName{Name: "kube-system"}, &kubeSys); err != nil {
			t.Fatal(err)
		}
		firstClusterUID = kubeSys.UID
		if err := direct.Create(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: taintedNS}}); err != nil {
			t.Fatal(err)
		}
		runnableStarted := make(chan struct{})
		if err := mgr.Add(manager.RunnableFunc(func(context.Context) error {
			close(runnableStarted)
			<-unblock
			return nil
		})); err != nil {
			t.Fatal(err)
		}
		startManagerAndWaitWithTimeout(t, mgr, 50*time.Millisecond, recordErr)
		<-runnableStarted
	})

	recordedMu.Lock()
	errs := append([]string(nil), recordedErrors...)
	recordedMu.Unlock()
	if len(errs) < 2 {
		t.Fatalf("expected timeout and retirement messages, got %v", errs)
	}
	pr2EnvMu.Lock()
	stillRunning := pr2EnvRunning || pr2Env != nil
	pr2EnvMu.Unlock()
	if stillRunning {
		t.Fatal("expected tainted shared control plane to be retired and cleared after manager shutdown timeout")
	}

	t.Run("next_fixture_receives_fresh_control_plane", func(t *testing.T) {
		env2, _, direct2, _ := startPR2EnvtestManager(t)
		if env2 == firstEnv {
			t.Fatal("expected next fixture to allocate a fresh envtest.Environment instead of reusing retired pointer")
		}
		ctx := context.Background()
		var kubeSys corev1.Namespace
		if err := direct2.Get(ctx, types.NamespacedName{Name: "kube-system"}, &kubeSys); err != nil {
			t.Fatal(err)
		}
		if kubeSys.UID == firstClusterUID {
			t.Fatalf("expected fresh kube-system UID on new control plane, still got %q", kubeSys.UID)
		}
		var leftover corev1.Namespace
		if err := direct2.Get(ctx, types.NamespacedName{Name: taintedNS}, &leftover); !apierrors.IsNotFound(err) {
			t.Fatalf("expected previous fixture namespace %q absent on fresh control plane, got err=%v", taintedNS, err)
		}
	})
}

func TestPR2EnvtestWipeLiveDiscoveryAndBaselineIsolationEnvtest(t *testing.T) {
	const (
		nodeName      = "pr2-wipe-test-node"
		crdName       = "widgets.pr2test.flareway.io"
		widgetNS      = "tenant-pr2-wipe-crd"
		widgetName    = "sample-widget"
		dirtyLabelKey = "test.flareway.io/dirty-baseline"
		testFinalizer = "test.flareway.io/keep"
	)
	widgetGVR := schema.GroupVersionResource{
		Group:    "pr2test.flareway.io",
		Version:  "v1",
		Resource: "widgets",
	}

	var controlPlaneUIDBeforeDirty types.UID

	t.Run("seed_node_and_post_startup_crd", func(t *testing.T) {
		_, _, direct, _ := startPR2EnvtestManager(t)
		ctx := context.Background()

		var kubeSys corev1.Namespace
		if err := direct.Get(ctx, types.NamespacedName{Name: "kube-system"}, &kubeSys); err != nil {
			t.Fatal(err)
		}
		controlPlaneUIDBeforeDirty = kubeSys.UID

		if err := direct.Create(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: widgetNS}}); err != nil {
			t.Fatal(err)
		}
		if err := direct.Create(ctx, &corev1.Node{
			ObjectMeta: metav1.ObjectMeta{
				Name:       nodeName,
				Finalizers: []string{testFinalizer},
			},
		}); err != nil {
			t.Fatal(err)
		}
		crd := &apiextensionsv1.CustomResourceDefinition{
			ObjectMeta: metav1.ObjectMeta{Name: crdName},
			Spec: apiextensionsv1.CustomResourceDefinitionSpec{
				Group: "pr2test.flareway.io",
				Scope: apiextensionsv1.NamespaceScoped,
				Names: apiextensionsv1.CustomResourceDefinitionNames{
					Plural:   "widgets",
					Singular: "widget",
					Kind:     "Widget",
					ListKind: "WidgetList",
				},
				Versions: []apiextensionsv1.CustomResourceDefinitionVersion{{
					Name:    "v1",
					Served:  true,
					Storage: true,
					Schema: &apiextensionsv1.CustomResourceValidation{
						OpenAPIV3Schema: &apiextensionsv1.JSONSchemaProps{
							Type: "object",
						},
					},
				}},
			},
		}
		if err := direct.Create(ctx, crd); err != nil {
			t.Fatal(err)
		}

		dyn, err := dynamic.NewForConfig(pr2RestCfg)
		if err != nil {
			t.Fatal(err)
		}
		widget := &unstructured.Unstructured{
			Object: map[string]any{
				"apiVersion": "pr2test.flareway.io/v1",
				"kind":       "Widget",
				"metadata": map[string]any{
					"name":       widgetName,
					"namespace":  widgetNS,
					"finalizers": []any{testFinalizer},
				},
			},
		}
		waitUntilTrue(t, 10*time.Second, "post-startup CRD accepts instances", func() (bool, error) {
			if _, createErr := dyn.Resource(widgetGVR).Namespace(widgetNS).Create(ctx, widget, metav1.CreateOptions{}); createErr != nil {
				if apierrors.IsAlreadyExists(createErr) {
					return true, nil
				}
				return false, nil
			}
			return true, nil
		})
	})

	t.Run("verify_node_and_post_startup_crd_absent", func(t *testing.T) {
		_, _, direct, _ := startPR2EnvtestManager(t)
		ctx := context.Background()

		var kubeSys corev1.Namespace
		if err := direct.Get(ctx, types.NamespacedName{Name: "kube-system"}, &kubeSys); err != nil {
			t.Fatal(err)
		}
		if kubeSys.UID != controlPlaneUIDBeforeDirty {
			t.Fatalf("expected clean in-place wipe to preserve kube-system UID %q, got %q", controlPlaneUIDBeforeDirty, kubeSys.UID)
		}
		var nodes corev1.NodeList
		if err := direct.List(ctx, &nodes); err != nil {
			t.Fatal(err)
		}
		if len(nodes.Items) != 0 {
			t.Errorf("expected 0 Nodes after prior wipe, got %d (%v)", len(nodes.Items), nodes.Items)
		}
		var crd apiextensionsv1.CustomResourceDefinition
		if err := direct.Get(ctx, types.NamespacedName{Name: crdName}, &crd); !apierrors.IsNotFound(err) {
			t.Errorf("expected post-startup CRD %q absent after prior wipe, got err=%v", crdName, err)
		}
		dyn, err := dynamic.NewForConfig(pr2RestCfg)
		if err != nil {
			t.Fatal(err)
		}
		if _, listErr := dyn.Resource(widgetGVR).List(ctx, metav1.ListOptions{}); !apierrors.IsNotFound(listErr) {
			t.Errorf("expected post-startup CRD resource %s NotFound after prior wipe, got err=%v", widgetGVR.String(), listErr)
		}
	})

	t.Run("seed_mutated_baseline_namespace_label", func(t *testing.T) {
		_, _, direct, _ := startPR2EnvtestManager(t)
		ctx := context.Background()
		var kubeSys corev1.Namespace
		if err := direct.Get(ctx, types.NamespacedName{Name: "kube-system"}, &kubeSys); err != nil {
			t.Fatal(err)
		}
		base := client.MergeFrom(kubeSys.DeepCopy())
		if kubeSys.Labels == nil {
			kubeSys.Labels = map[string]string{}
		}
		kubeSys.Labels[dirtyLabelKey] = "true"
		if err := direct.Patch(ctx, &kubeSys, base); err != nil {
			t.Fatal(err)
		}
	})

	t.Run("verify_mutated_baseline_label_not_reused", func(t *testing.T) {
		_, _, direct, _ := startPR2EnvtestManager(t)
		ctx := context.Background()
		var kubeSys corev1.Namespace
		if err := direct.Get(ctx, types.NamespacedName{Name: "kube-system"}, &kubeSys); err != nil {
			t.Fatal(err)
		}
		if kubeSys.UID == controlPlaneUIDBeforeDirty {
			t.Fatalf("expected tainted control plane with mutated baseline kube-system label to be retired instead of reusing UID %q", controlPlaneUIDBeforeDirty)
		}
		if _, leaked := kubeSys.Labels[dirtyLabelKey]; leaked {
			t.Fatalf("expected dirty label %q absent on kube-system after retiring mutated baseline, got labels=%v", dirtyLabelKey, kubeSys.Labels)
		}
	})
}

func TestPR2EnvtestWipeRetiresBaselineCRDStatusMutationEnvtest(t *testing.T) {
	const (
		baselineCRDName = "servicetokens.flareway.bhyoo.com"
		probeCondType   = apiextensionsv1.CustomResourceDefinitionConditionType("AuditProbe")
	)
	var controlPlaneUIDBefore types.UID

	t.Run("seed_baseline_crd_status_condition", func(t *testing.T) {
		_, _, direct, _ := startPR2EnvtestManager(t)
		ctx := context.Background()

		var kubeSys corev1.Namespace
		if err := direct.Get(ctx, types.NamespacedName{Name: "kube-system"}, &kubeSys); err != nil {
			t.Fatal(err)
		}
		controlPlaneUIDBefore = kubeSys.UID

		var crd apiextensionsv1.CustomResourceDefinition
		if err := direct.Get(ctx, types.NamespacedName{Name: baselineCRDName}, &crd); err != nil {
			t.Fatal(err)
		}
		rvBefore := crd.ResourceVersion
		genBefore := crd.Generation

		base := client.MergeFrom(crd.DeepCopy())
		crd.Status.Conditions = append(crd.Status.Conditions, apiextensionsv1.CustomResourceDefinitionCondition{
			Type:               probeCondType,
			Status:             apiextensionsv1.ConditionTrue,
			LastTransitionTime: metav1.Now(),
			Reason:             "TestOnly",
			Message:            "harmless status-subresource probe",
		})
		if err := direct.Status().Patch(ctx, &crd, base); err != nil {
			t.Fatal(err)
		}

		var updated apiextensionsv1.CustomResourceDefinition
		if err := direct.Get(ctx, types.NamespacedName{Name: baselineCRDName}, &updated); err != nil {
			t.Fatal(err)
		}
		if updated.ResourceVersion == rvBefore {
			t.Fatalf("expected status patch to advance CRD resourceVersion beyond %q", rvBefore)
		}
		if updated.Generation != genBefore {
			t.Fatalf("expected status-only patch to keep CRD generation %d, got %d", genBefore, updated.Generation)
		}
	})

	t.Run("verify_crd_status_mutation_not_reused", func(t *testing.T) {
		_, _, direct, _ := startPR2EnvtestManager(t)
		ctx := context.Background()

		var kubeSys corev1.Namespace
		if err := direct.Get(ctx, types.NamespacedName{Name: "kube-system"}, &kubeSys); err != nil {
			t.Fatal(err)
		}
		if kubeSys.UID == controlPlaneUIDBefore {
			t.Errorf("expected tainted control plane after baseline CRD status mutation to be retired instead of reusing UID %q", controlPlaneUIDBefore)
		}
		var crd apiextensionsv1.CustomResourceDefinition
		if err := direct.Get(ctx, types.NamespacedName{Name: baselineCRDName}, &crd); err != nil {
			t.Fatal(err)
		}
		for _, cond := range crd.Status.Conditions {
			if cond.Type == probeCondType {
				t.Errorf("expected injected CRD status condition %q absent on next fixture, got %+v", probeCondType, cond)
			}
		}
	})
}

func TestPR2EnvtestRetiresTaintedControlPlaneOnManagerStartErrorEnvtest(t *testing.T) {
	const taintedNS = "tenant-tainted-start-error"
	var firstClusterUID types.UID
	var firstEnv *envtest.Environment
	var recordedMu sync.Mutex
	var recordedErrors []string
	recordErr := func(format string, args ...any) {
		recordedMu.Lock()
		recordedErrors = append(recordedErrors, fmt.Sprintf(format, args...))
		recordedMu.Unlock()
	}

	t.Run("manager_start_error_retires_tainted_control_plane", func(t *testing.T) {
		env, mgr, direct, _ := startPR2EnvtestFixture(t, recordErr)
		firstEnv = env
		ctx := context.Background()
		var kubeSys corev1.Namespace
		if err := direct.Get(ctx, types.NamespacedName{Name: "kube-system"}, &kubeSys); err != nil {
			t.Fatal(err)
		}
		firstClusterUID = kubeSys.UID
		if err := direct.Create(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: taintedNS}}); err != nil {
			t.Fatal(err)
		}
		failNow := make(chan struct{})
		if err := mgr.Add(manager.RunnableFunc(func(runCtx context.Context) error {
			select {
			case <-failNow:
				return errors.New("injected runnable start error")
			case <-runCtx.Done():
				return nil
			}
		})); err != nil {
			t.Fatal(err)
		}
		startManagerAndWaitWithTimeout(t, mgr, 5*time.Second, recordErr)
		close(failNow)
		// Allow mgr.Start to observe errChan before t.Cleanup calls cancel().
		time.Sleep(150 * time.Millisecond)
	})

	recordedMu.Lock()
	errs := append([]string(nil), recordedErrors...)
	recordedMu.Unlock()
	if len(errs) == 0 {
		t.Fatal("expected manager exit error to be recorded")
	}
	pr2EnvMu.Lock()
	stillRunning := pr2EnvRunning || pr2Env != nil
	pr2EnvMu.Unlock()
	if stillRunning {
		t.Fatal("expected shared control plane to be retired and cleared when manager Start returns an error")
	}

	t.Run("next_fixture_receives_fresh_control_plane", func(t *testing.T) {
		env2, _, direct2, _ := startPR2EnvtestManager(t)
		if env2 == firstEnv {
			t.Fatal("expected next fixture to allocate a fresh envtest.Environment instead of reusing retired pointer")
		}
		ctx := context.Background()
		var kubeSys corev1.Namespace
		if err := direct2.Get(ctx, types.NamespacedName{Name: "kube-system"}, &kubeSys); err != nil {
			t.Fatal(err)
		}
		if kubeSys.UID == firstClusterUID {
			t.Fatalf("expected fresh kube-system UID on new control plane, still got %q", kubeSys.UID)
		}
		var leftover corev1.Namespace
		if err := direct2.Get(ctx, types.NamespacedName{Name: taintedNS}, &leftover); !apierrors.IsNotFound(err) {
			t.Fatalf("expected previous fixture namespace %q absent on fresh control plane, got err=%v", taintedNS, err)
		}
	})

	t.Run("wrapped_context_canceled_start_error_is_reported_and_retires_control_plane", func(t *testing.T) {
		const wrappedCause = "audit runnable invoked with live context"
		var wrappedUID types.UID
		var wrappedEnv *envtest.Environment
		var wrappedMu sync.Mutex
		var wrappedErrors []string
		recordWrappedErr := func(format string, args ...any) {
			wrappedMu.Lock()
			wrappedErrors = append(wrappedErrors, fmt.Sprintf(format, args...))
			wrappedMu.Unlock()
		}

		t.Run("run_with_wrapped_canceled_error", func(t *testing.T) {
			env, mgr, direct, _ := startPR2EnvtestFixture(t, recordWrappedErr)
			wrappedEnv = env
			ctx := context.Background()
			var kubeSys corev1.Namespace
			if err := direct.Get(ctx, types.NamespacedName{Name: "kube-system"}, &kubeSys); err != nil {
				t.Fatal(err)
			}
			wrappedUID = kubeSys.UID
			if err := direct.Create(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: taintedNS + "-wrapped"}}); err != nil {
				t.Fatal(err)
			}
			failNow := make(chan struct{})
			if err := mgr.Add(manager.RunnableFunc(func(runCtx context.Context) error {
				select {
				case <-failNow:
					if runCtx.Err() != nil {
						return fmt.Errorf("expected live context, got %w", runCtx.Err())
					}
					return fmt.Errorf("%s: %w", wrappedCause, context.Canceled)
				case <-runCtx.Done():
					return nil
				}
			})); err != nil {
				t.Fatal(err)
			}
			startManagerAndWaitWithTimeout(t, mgr, 5*time.Second, recordWrappedErr)
			close(failNow)
			time.Sleep(150 * time.Millisecond)
		})

		wrappedMu.Lock()
		errs := append([]string(nil), wrappedErrors...)
		wrappedMu.Unlock()
		joined := strings.Join(errs, "\n")
		if !strings.Contains(joined, wrappedCause) {
			t.Fatalf("expected manager error report to include original cause %q, got %v", wrappedCause, errs)
		}
		pr2EnvMu.Lock()
		stillRunning := pr2EnvRunning || pr2Env != nil
		pr2EnvMu.Unlock()
		if stillRunning {
			t.Fatal("expected shared control plane to be retired when Start returns wrapped context.Canceled")
		}

		envNext, _, directNext, _ := startPR2EnvtestManager(t)
		if envNext == wrappedEnv {
			t.Fatal("expected next fixture to allocate a fresh envtest.Environment after wrapped context.Canceled error")
		}
		var kubeSys corev1.Namespace
		if err := directNext.Get(context.Background(), types.NamespacedName{Name: "kube-system"}, &kubeSys); err != nil {
			t.Fatal(err)
		}
		if kubeSys.UID == wrappedUID {
			t.Fatalf("expected fresh kube-system UID on new control plane, still got %q", wrappedUID)
		}
	})
}

func TestPR2EnvtestWipeClearsNamespaceMetadataFinalizersEnvtest(t *testing.T) {
	const nsName = "tenant-pr2-ns-meta-finalizer"
	var controlPlaneUID types.UID

	t.Run("seed_namespace_with_metadata_finalizer", func(t *testing.T) {
		_, _, direct, _ := startPR2EnvtestManager(t)
		ctx := context.Background()
		var kubeSys corev1.Namespace
		if err := direct.Get(ctx, types.NamespacedName{Name: "kube-system"}, &kubeSys); err != nil {
			t.Fatal(err)
		}
		controlPlaneUID = kubeSys.UID
		if err := direct.Create(ctx, &corev1.Namespace{
			ObjectMeta: metav1.ObjectMeta{
				Name:       nsName,
				Finalizers: []string{"test.flareway.io/keep-ns"},
			},
		}); err != nil {
			t.Fatal(err)
		}
	})

	t.Run("verify_namespace_absent_and_cluster_reused", func(t *testing.T) {
		_, _, direct, _ := startPR2EnvtestManager(t)
		ctx := context.Background()
		var kubeSys corev1.Namespace
		if err := direct.Get(ctx, types.NamespacedName{Name: "kube-system"}, &kubeSys); err != nil {
			t.Fatal(err)
		}
		if kubeSys.UID != controlPlaneUID {
			t.Fatalf("expected clean namespace metadata-finalizer wipe to reuse kube-system UID %q, got %q", controlPlaneUID, kubeSys.UID)
		}
		var leftover corev1.Namespace
		if err := direct.Get(ctx, types.NamespacedName{Name: nsName}, &leftover); !apierrors.IsNotFound(err) {
			t.Fatalf("expected test namespace %q deleted after prior wipe, got err=%v (phase=%v finalizers=%v)", nsName, err, leftover.Status.Phase, leftover.Finalizers)
		}
	})
}
