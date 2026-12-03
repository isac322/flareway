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

// Bulk AccessApplication recovery measurement (issue #220).
//
// The test runs its own envtest control plane and manager with the real
// GatewayReconciler, CloudflareTunnelReconciler, and AccessApplicationReconciler
// wired to in-memory Cloudflare fakes that sleep a fixed latency per call. It
// programs N AccessApplications behind one Gateway, fails the shared
// CloudflareAccount until every application waits on it, recovers the account,
// and reports how long the applications take to converge, how many reconcile
// passes that took, which Cloudflare calls were made, and where pass time went.
//
// It is a measurement, not a regression test: it only runs when
// FLAREWAY_BULK_RECOVERY_MEASURE=1, so `make test` skips it. Knobs:
//
//	FLAREWAY_BULK_RECOVERY_N        applications (default 36)
//	FLAREWAY_BULK_RECOVERY_LATENCY  per Cloudflare call latency (default 50ms)
//	FLAREWAY_BULK_RECOVERY_LABEL    free-form label echoed into the result
//
// The result is one line starting with "BULK_RECOVERY_RESULT " followed by JSON.

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/cloudflare/cloudflare-go/v7/zero_trust"
	"github.com/go-logr/logr"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	"k8s.io/utils/ptr"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	ctrlconfig "sigs.k8s.io/controller-runtime/pkg/config"
	"sigs.k8s.io/controller-runtime/pkg/controller"
	"sigs.k8s.io/controller-runtime/pkg/envtest"
	metricsserver "sigs.k8s.io/controller-runtime/pkg/metrics/server"
	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"

	v1alpha1 "github.com/isac322/flareway/api/v1alpha1"
	flarecloudflare "github.com/isac322/flareway/internal/cloudflare"
	"github.com/isac322/flareway/internal/dataplane"
	"github.com/isac322/flareway/internal/freshness"
	"github.com/isac322/flareway/internal/gatewayapi"
	"github.com/isac322/flareway/internal/ir"
	"github.com/isac322/flareway/internal/xds/translator"
)

const (
	bulkRecoveryMeasureEnv = "FLAREWAY_BULK_RECOVERY_MEASURE"
	bulkRecoveryNEnv       = "FLAREWAY_BULK_RECOVERY_N"
	bulkRecoveryLatencyEnv = "FLAREWAY_BULK_RECOVERY_LATENCY"
	bulkRecoveryLabelEnv   = "FLAREWAY_BULK_RECOVERY_LABEL"

	bulkAccessController  = "accessapplication"
	bulkGatewayController = "gateway"
)

// ---------------------------------------------------------------------------
// Recorder: reconcile passes, Cloudflare calls, and Kubernetes client time
// ---------------------------------------------------------------------------

// bulkPass is one reconcile, keyed by its controller-runtime reconcile ID.
// The duration fields sum the time its calls spent in each category; calls
// within one reconcile are sequential, so wall minus their sum is local work.
type bulkPass struct {
	controller   string
	key          string
	invoked      time.Time
	ended        time.Time
	result       string
	requeueAfter time.Duration
	remote       time.Duration
	remoteCalls  int
	remoteKinds  []string
	write        time.Duration
	writes       int
	live         time.Duration
	cache        time.Duration
}

type bulkRemoteCall struct {
	at         time.Time
	kind       string
	controller string
}

type bulkRecorder struct {
	latency time.Duration

	mu     sync.Mutex
	passes map[types.UID]*bulkPass
	order  []*bulkPass
	calls  []bulkRemoteCall
}

func newBulkRecorder(latency time.Duration) *bulkRecorder {
	return &bulkRecorder{latency: latency, passes: map[types.UID]*bulkPass{}}
}

func (r *bulkRecorder) invoked(controllerName, key string, id types.UID) {
	r.mu.Lock()
	defer r.mu.Unlock()
	pass := &bulkPass{controller: controllerName, key: key, invoked: time.Now()}
	r.passes[id] = pass
	r.order = append(r.order, pass)
}

func (r *bulkRecorder) ended(id types.UID, result string, after time.Duration) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if pass := r.passes[id]; pass != nil {
		pass.ended = time.Now()
		pass.result = result
		pass.requeueAfter = after
	}
}

// remote sleeps the configured Cloudflare latency and returns the closure
// that records the call once the fake answered: `defer rec.remote(ctx, k)()`.
func (r *bulkRecorder) remote(ctx context.Context, kind string) func() {
	start := time.Now()
	timer := time.NewTimer(r.latency)
	select {
	case <-timer.C:
	case <-ctx.Done():
		timer.Stop()
	}
	return func() {
		elapsed := time.Since(start)
		r.mu.Lock()
		defer r.mu.Unlock()
		call := bulkRemoteCall{at: start, kind: kind}
		if pass := r.passes[controller.ReconcileIDFromContext(ctx)]; pass != nil {
			call.controller = pass.controller
			pass.remote += elapsed
			pass.remoteCalls++
			pass.remoteKinds = append(pass.remoteKinds, kind)
		}
		r.calls = append(r.calls, call)
	}
}

type bulkKubeCategory int

const (
	bulkKubeWrite bulkKubeCategory = iota
	bulkKubeLive
	bulkKubeCache
)

func (r *bulkRecorder) kube(ctx context.Context, category bulkKubeCategory) func() {
	start := time.Now()
	return func() {
		elapsed := time.Since(start)
		r.mu.Lock()
		defer r.mu.Unlock()
		pass := r.passes[controller.ReconcileIDFromContext(ctx)]
		if pass == nil {
			return
		}
		switch category {
		case bulkKubeWrite:
			pass.write += elapsed
			pass.writes++
		case bulkKubeLive:
			pass.live += elapsed
		case bulkKubeCache:
			pass.cache += elapsed
		}
	}
}

func (r *bulkRecorder) snapshot() ([]bulkPass, []bulkRemoteCall) {
	r.mu.Lock()
	defer r.mu.Unlock()
	passes := make([]bulkPass, 0, len(r.order))
	for _, pass := range r.order {
		passes = append(passes, *pass)
	}
	return passes, slices.Clone(r.calls)
}

// bulkLifecycleSink turns controller-runtime's per-reconcile V(5) lifecycle
// lines ("Reconciling", "Reconcile done, requeueing after <d>", ...) into
// pass records and discards every other log line.
type bulkLifecycleSink struct {
	rec    *bulkRecorder
	values []any
}

func (s *bulkLifecycleSink) Init(logr.RuntimeInfo) {}

func (s *bulkLifecycleSink) Enabled(level int) bool { return level <= 5 }

func (s *bulkLifecycleSink) value(key string) any {
	for i := 0; i+1 < len(s.values); i += 2 {
		if name, ok := s.values[i].(string); ok && name == key {
			return s.values[i+1]
		}
	}
	return nil
}

func (s *bulkLifecycleSink) reconcileID() types.UID {
	switch id := s.value("reconcileID").(type) {
	case types.UID:
		return id
	case string:
		return types.UID(id)
	}
	return ""
}

func (s *bulkLifecycleSink) Info(_ int, msg string, _ ...any) {
	id := s.reconcileID()
	if id == "" {
		return
	}
	switch {
	case msg == "Reconciling":
		name, _ := s.value("controller").(string)
		namespace, _ := s.value("namespace").(string)
		object, _ := s.value("name").(string)
		s.rec.invoked(name, namespace+"/"+object, id)
	case msg == "Reconcile successful":
		s.rec.ended(id, "success", 0)
	case strings.HasPrefix(msg, "Reconcile done, requeueing after "):
		after, _ := time.ParseDuration(strings.TrimPrefix(msg, "Reconcile done, requeueing after "))
		s.rec.ended(id, "requeue_after", after)
	case msg == "Reconcile done, requeueing":
		s.rec.ended(id, "requeue", 0)
	}
}

func (s *bulkLifecycleSink) Error(_ error, msg string, _ ...any) {
	if msg != "Reconciler error" {
		return
	}
	if id := s.reconcileID(); id != "" {
		s.rec.ended(id, "error", 0)
	}
}

func (s *bulkLifecycleSink) WithValues(kv ...any) logr.LogSink {
	values := make([]any, 0, len(s.values)+len(kv))
	values = append(values, s.values...)
	values = append(values, kv...)
	return &bulkLifecycleSink{rec: s.rec, values: values}
}

func (s *bulkLifecycleSink) WithName(string) logr.LogSink { return s }

// bulkKubeClient attributes a reconciler's cached reads and API writes to
// its current pass.
type bulkKubeClient struct {
	client.Client
	rec *bulkRecorder
}

func (c bulkKubeClient) Get(ctx context.Context, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
	defer c.rec.kube(ctx, bulkKubeCache)()
	return c.Client.Get(ctx, key, obj, opts...)
}

func (c bulkKubeClient) List(ctx context.Context, list client.ObjectList, opts ...client.ListOption) error {
	defer c.rec.kube(ctx, bulkKubeCache)()
	return c.Client.List(ctx, list, opts...)
}

func (c bulkKubeClient) Create(ctx context.Context, obj client.Object, opts ...client.CreateOption) error {
	defer c.rec.kube(ctx, bulkKubeWrite)()
	return c.Client.Create(ctx, obj, opts...)
}

func (c bulkKubeClient) Update(ctx context.Context, obj client.Object, opts ...client.UpdateOption) error {
	defer c.rec.kube(ctx, bulkKubeWrite)()
	return c.Client.Update(ctx, obj, opts...)
}

func (c bulkKubeClient) Patch(ctx context.Context, obj client.Object, patch client.Patch, opts ...client.PatchOption) error {
	defer c.rec.kube(ctx, bulkKubeWrite)()
	return c.Client.Patch(ctx, obj, patch, opts...)
}

func (c bulkKubeClient) Delete(ctx context.Context, obj client.Object, opts ...client.DeleteOption) error {
	defer c.rec.kube(ctx, bulkKubeWrite)()
	return c.Client.Delete(ctx, obj, opts...)
}

func (c bulkKubeClient) Apply(ctx context.Context, obj runtime.ApplyConfiguration, opts ...client.ApplyOption) error {
	defer c.rec.kube(ctx, bulkKubeWrite)()
	return c.Client.Apply(ctx, obj, opts...)
}

func (c bulkKubeClient) Status() client.SubResourceWriter {
	return bulkKubeStatus{SubResourceWriter: c.Client.Status(), rec: c.rec}
}

type bulkKubeStatus struct {
	client.SubResourceWriter
	rec *bulkRecorder
}

func (s bulkKubeStatus) Update(ctx context.Context, obj client.Object, opts ...client.SubResourceUpdateOption) error {
	defer s.rec.kube(ctx, bulkKubeWrite)()
	return s.SubResourceWriter.Update(ctx, obj, opts...)
}

func (s bulkKubeStatus) Patch(ctx context.Context, obj client.Object, patch client.Patch, opts ...client.SubResourcePatchOption) error {
	defer s.rec.kube(ctx, bulkKubeWrite)()
	return s.SubResourceWriter.Patch(ctx, obj, patch, opts...)
}

func (s bulkKubeStatus) Apply(ctx context.Context, obj runtime.ApplyConfiguration, opts ...client.SubResourceApplyOption) error {
	defer s.rec.kube(ctx, bulkKubeWrite)()
	return s.SubResourceWriter.Apply(ctx, obj, opts...)
}

// bulkLiveReader attributes uncached APIReader reads to the current pass.
type bulkLiveReader struct {
	client.Reader
	rec *bulkRecorder
}

func (r bulkLiveReader) Get(ctx context.Context, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
	defer r.rec.kube(ctx, bulkKubeLive)()
	return r.Reader.Get(ctx, key, obj, opts...)
}

func (r bulkLiveReader) List(ctx context.Context, list client.ObjectList, opts ...client.ListOption) error {
	defer r.rec.kube(ctx, bulkKubeLive)()
	return r.Reader.List(ctx, list, opts...)
}

// ---------------------------------------------------------------------------
// Cloudflare fakes with per-call latency
// ---------------------------------------------------------------------------

// bulkTunnelAPI serves both the Gateway and CloudflareTunnel reconcilers from
// one managerRemote. WithTunnelLock is an in-process lock, not a remote call.
type bulkTunnelAPI struct {
	*managerGatewayAPI
	rec *bulkRecorder
}

func (a *bulkTunnelAPI) CreateTunnel(ctx context.Context, name string) (flarecloudflare.Tunnel, error) {
	defer a.rec.remote(ctx, "CreateTunnel")()
	return a.managerGatewayAPI.CreateTunnel(ctx, name)
}

func (a *bulkTunnelAPI) GetTunnel(ctx context.Context, tunnelID string) (flarecloudflare.Tunnel, error) {
	defer a.rec.remote(ctx, "GetTunnel")()
	return a.managerGatewayAPI.GetTunnel(ctx, tunnelID)
}

func (a *bulkTunnelAPI) ListTunnels(ctx context.Context, options flarecloudflare.TunnelListOptions) ([]flarecloudflare.Tunnel, error) {
	defer a.rec.remote(ctx, "ListTunnels")()
	return a.managerGatewayAPI.ListTunnels(ctx, options)
}

func (a *bulkTunnelAPI) UpdateTunnelName(ctx context.Context, tunnelID, name string) (flarecloudflare.Tunnel, error) {
	defer a.rec.remote(ctx, "UpdateTunnelName")()
	return a.managerGatewayAPI.UpdateTunnelName(ctx, tunnelID, name)
}

func (a *bulkTunnelAPI) DeleteTunnel(ctx context.Context, tunnelID string, cascade bool) error {
	defer a.rec.remote(ctx, "DeleteTunnel")()
	return a.managerGatewayAPI.DeleteTunnel(ctx, tunnelID, cascade)
}

func (a *bulkTunnelAPI) GetTunnelToken(ctx context.Context, tunnelID string) (string, error) {
	defer a.rec.remote(ctx, "GetTunnelToken")()
	return a.managerGatewayAPI.GetTunnelToken(ctx, tunnelID)
}

func (a *bulkTunnelAPI) GetTunnelConfiguration(ctx context.Context, tunnelID string) (flarecloudflare.TunnelConfiguration, error) {
	defer a.rec.remote(ctx, "GetTunnelConfiguration")()
	return a.managerGatewayAPI.GetTunnelConfiguration(ctx, tunnelID)
}

func (a *bulkTunnelAPI) UpdateTunnelConfiguration(ctx context.Context, tunnelID string, params zero_trust.TunnelCloudflaredConfigurationUpdateParams) (flarecloudflare.TunnelConfiguration, error) {
	defer a.rec.remote(ctx, "UpdateTunnelConfiguration")()
	return a.managerGatewayAPI.UpdateTunnelConfiguration(ctx, tunnelID, params)
}

func (a *bulkTunnelAPI) IssueTunnelManagementToken(ctx context.Context, tunnelID string, resources []flarecloudflare.TunnelManagementResource) (string, error) {
	defer a.rec.remote(ctx, "IssueTunnelManagementToken")()
	return a.managerGatewayAPI.IssueTunnelManagementToken(ctx, tunnelID, resources)
}

func (a *bulkTunnelAPI) GetTunnelConnector(ctx context.Context, tunnelID, connectorID string, limit int64) (flarecloudflare.TunnelConnector, error) {
	defer a.rec.remote(ctx, "GetTunnelConnector")()
	return a.managerGatewayAPI.GetTunnelConnector(ctx, tunnelID, connectorID, limit)
}

func (a *bulkTunnelAPI) ListTunnelConnections(ctx context.Context, tunnelID string, limit int64) ([]flarecloudflare.TunnelConnector, bool, error) {
	defer a.rec.remote(ctx, "ListTunnelConnections")()
	return a.managerGatewayAPI.ListTunnelConnections(ctx, tunnelID, limit)
}

func (a *bulkTunnelAPI) EvictTunnelConnections(ctx context.Context, tunnelID string, connectorID *string) error {
	defer a.rec.remote(ctx, "EvictTunnelConnections")()
	return a.managerGatewayAPI.EvictTunnelConnections(ctx, tunnelID, connectorID)
}

func (a *bulkTunnelAPI) ListDNSRecords(ctx context.Context, zoneID, name string) ([]flarecloudflare.DNSRecord, error) {
	defer a.rec.remote(ctx, "ListDNSRecords")()
	return a.managerGatewayAPI.ListDNSRecords(ctx, zoneID, name)
}

func (a *bulkTunnelAPI) ListDNSRecordsByComment(ctx context.Context, zoneID, commentContains string) ([]flarecloudflare.DNSRecord, error) {
	defer a.rec.remote(ctx, "ListDNSRecordsByComment")()
	return a.managerGatewayAPI.ListDNSRecordsByComment(ctx, zoneID, commentContains)
}

func (a *bulkTunnelAPI) CreateCNAME(ctx context.Context, zoneID string, input flarecloudflare.DNSRecordInput) (flarecloudflare.DNSRecord, error) {
	defer a.rec.remote(ctx, "CreateCNAME")()
	return a.managerGatewayAPI.CreateCNAME(ctx, zoneID, input)
}

func (a *bulkTunnelAPI) UpdateCNAME(ctx context.Context, zoneID, recordID string, input flarecloudflare.DNSRecordInput) (flarecloudflare.DNSRecord, error) {
	defer a.rec.remote(ctx, "UpdateCNAME")()
	return a.managerGatewayAPI.UpdateCNAME(ctx, zoneID, recordID, input)
}

func (a *bulkTunnelAPI) DeleteDNSRecord(ctx context.Context, zoneID, recordID string) error {
	defer a.rec.remote(ctx, "DeleteDNSRecord")()
	return a.managerGatewayAPI.DeleteDNSRecord(ctx, zoneID, recordID)
}

type bulkTunnelFactory struct{ api *bulkTunnelAPI }

func (f bulkTunnelFactory) Client(token, accountID string) flarecloudflare.API {
	f.api.remote.use(token, accountID)
	return f.api
}

// bulkAccessAPI adds latency to every method the Access fake implements.
type bulkAccessAPI struct {
	*fakeAccessApplicationCloudflare
	rec *bulkRecorder
}

func (a *bulkAccessAPI) CreateAccessApplication(ctx context.Context, scope flarecloudflare.AccessScope, input flarecloudflare.AccessApplicationInput) (flarecloudflare.AccessApplicationCreateResult, error) {
	defer a.rec.remote(ctx, "CreateAccessApplication")()
	return a.fakeAccessApplicationCloudflare.CreateAccessApplication(ctx, scope, input)
}

func (a *bulkAccessAPI) UpdateAccessApplication(ctx context.Context, scope flarecloudflare.AccessScope, id string, input flarecloudflare.AccessApplicationInput) (flarecloudflare.AccessApplication, error) {
	defer a.rec.remote(ctx, "UpdateAccessApplication")()
	return a.fakeAccessApplicationCloudflare.UpdateAccessApplication(ctx, scope, id, input)
}

func (a *bulkAccessAPI) GetAccessApplication(ctx context.Context, scope flarecloudflare.AccessScope, id string) (flarecloudflare.AccessApplication, error) {
	defer a.rec.remote(ctx, "GetAccessApplication")()
	return a.fakeAccessApplicationCloudflare.GetAccessApplication(ctx, scope, id)
}

func (a *bulkAccessAPI) ListAccessApplications(ctx context.Context, scope flarecloudflare.AccessScope) ([]flarecloudflare.AccessApplication, error) {
	defer a.rec.remote(ctx, "ListAccessApplications")()
	return a.fakeAccessApplicationCloudflare.ListAccessApplications(ctx, scope)
}

func (a *bulkAccessAPI) DeleteAccessApplication(ctx context.Context, scope flarecloudflare.AccessScope, id string) error {
	defer a.rec.remote(ctx, "DeleteAccessApplication")()
	return a.fakeAccessApplicationCloudflare.DeleteAccessApplication(ctx, scope, id)
}

func (a *bulkAccessAPI) RevokeAccessApplicationTokens(ctx context.Context, scope flarecloudflare.AccessScope, id string) error {
	defer a.rec.remote(ctx, "RevokeAccessApplicationTokens")()
	return a.fakeAccessApplicationCloudflare.RevokeAccessApplicationTokens(ctx, scope, id)
}

func (a *bulkAccessAPI) GetAccessTag(ctx context.Context, name string) (flarecloudflare.AccessTag, error) {
	defer a.rec.remote(ctx, "GetAccessTag")()
	return a.fakeAccessApplicationCloudflare.GetAccessTag(ctx, name)
}

func (a *bulkAccessAPI) ListAccessTags(ctx context.Context) ([]flarecloudflare.AccessTag, error) {
	defer a.rec.remote(ctx, "ListAccessTags")()
	return a.fakeAccessApplicationCloudflare.ListAccessTags(ctx)
}

func (a *bulkAccessAPI) UpdateAccessTag(ctx context.Context, name, newName string) (flarecloudflare.AccessTag, error) {
	defer a.rec.remote(ctx, "UpdateAccessTag")()
	return a.fakeAccessApplicationCloudflare.UpdateAccessTag(ctx, name, newName)
}

func (a *bulkAccessAPI) CreateAccessTag(ctx context.Context, name string) (flarecloudflare.AccessTag, error) {
	defer a.rec.remote(ctx, "CreateAccessTag")()
	return a.fakeAccessApplicationCloudflare.CreateAccessTag(ctx, name)
}

func (a *bulkAccessAPI) DeleteAccessTag(ctx context.Context, name string) error {
	defer a.rec.remote(ctx, "DeleteAccessTag")()
	return a.fakeAccessApplicationCloudflare.DeleteAccessTag(ctx, name)
}

func (a *bulkAccessAPI) GetAccessCustomPage(ctx context.Context, id string) (flarecloudflare.AccessCustomPage, error) {
	defer a.rec.remote(ctx, "GetAccessCustomPage")()
	return a.fakeAccessApplicationCloudflare.GetAccessCustomPage(ctx, id)
}

func (a *bulkAccessAPI) ListAccessCustomPages(ctx context.Context) ([]flarecloudflare.AccessCustomPageSummary, error) {
	defer a.rec.remote(ctx, "ListAccessCustomPages")()
	return a.fakeAccessApplicationCloudflare.ListAccessCustomPages(ctx)
}

func (a *bulkAccessAPI) GetAccessPolicy(ctx context.Context, id string) (flarecloudflare.AccessPolicy, error) {
	defer a.rec.remote(ctx, "GetAccessPolicy")()
	return a.fakeAccessApplicationCloudflare.GetAccessPolicy(ctx, id)
}

func (a *bulkAccessAPI) GetIdentityProvider(ctx context.Context, id string) (flarecloudflare.IdentityProvider, error) {
	defer a.rec.remote(ctx, "GetIdentityProvider")()
	return a.fakeAccessApplicationCloudflare.GetIdentityProvider(ctx, id)
}

func (a *bulkAccessAPI) EnsureBypassPolicy(ctx context.Context, name string) (flarecloudflare.AccessPolicy, error) {
	defer a.rec.remote(ctx, "EnsureBypassPolicy")()
	return a.fakeAccessApplicationCloudflare.EnsureBypassPolicy(ctx, name)
}

func (a *bulkAccessAPI) FindBypassPolicy(ctx context.Context, name string) (flarecloudflare.AccessPolicy, bool, error) {
	defer a.rec.remote(ctx, "FindBypassPolicy")()
	return a.fakeAccessApplicationCloudflare.FindBypassPolicy(ctx, name)
}

// ---------------------------------------------------------------------------
// Measurement
// ---------------------------------------------------------------------------

func bulkEnvInt(t *testing.T, key string, fallback int) int {
	t.Helper()
	raw := os.Getenv(key)
	if raw == "" {
		return fallback
	}
	value, err := strconv.Atoi(raw)
	if err != nil || value <= 0 {
		t.Fatalf("%s=%q is not a positive integer", key, raw)
	}
	return value
}

func bulkEnvDuration(t *testing.T, key string, fallback time.Duration) time.Duration {
	t.Helper()
	raw := os.Getenv(key)
	if raw == "" {
		return fallback
	}
	value, err := time.ParseDuration(raw)
	if err != nil || value < 0 {
		t.Fatalf("%s=%q is not a non-negative duration", key, raw)
	}
	return value
}

// bulkApplicationState classifies one application for the wait loops.
type bulkApplicationState int

const (
	bulkStateOther bulkApplicationState = iota
	bulkStateWaiting
	bulkStateRecovered
)

func bulkClassify(application *v1alpha1.AccessApplication) bulkApplicationState {
	accepted := meta.FindStatusCondition(application.Status.Conditions, accessApplicationConditionAccepted)
	programmed := meta.FindStatusCondition(application.Status.Conditions, accessApplicationConditionProgrammed)
	cleanup := meta.FindStatusCondition(application.Status.Conditions, accessApplicationConditionCleanupBlocked)
	if cleanup != nil && cleanup.Status == metav1.ConditionTrue && cleanup.Reason == accessApplicationAccountNotReady {
		return bulkStateWaiting
	}
	if accepted != nil && accepted.Status == metav1.ConditionFalse && accepted.Reason == "RefNotPermitted" {
		return bulkStateWaiting
	}
	if accepted != nil && accepted.Status == metav1.ConditionTrue &&
		programmed != nil && programmed.Status == metav1.ConditionTrue &&
		(cleanup == nil || cleanup.Status != metav1.ConditionTrue) &&
		application.Annotations[accessApplicationRevocationAnnotation] == "" {
		return bulkStateRecovered
	}
	return bulkStateOther
}

type bulkStats struct {
	Count int     `json:"count"`
	Min   float64 `json:"min"`
	Mean  float64 `json:"mean"`
	P50   float64 `json:"p50"`
	P90   float64 `json:"p90"`
	Max   float64 `json:"max"`
}

func bulkSummarize(values []float64) bulkStats {
	if len(values) == 0 {
		return bulkStats{}
	}
	sorted := slices.Clone(values)
	sort.Float64s(sorted)
	sum := 0.0
	for _, value := range sorted {
		sum += value
	}
	at := func(q float64) float64 { return sorted[int(q*float64(len(sorted)-1)+0.5)] }
	round := func(value float64) float64 { return float64(int64(value*1000+0.5)) / 1000 }
	return bulkStats{
		Count: len(sorted),
		Min:   round(sorted[0]),
		Mean:  round(sum / float64(len(sorted))),
		P50:   round(at(0.5)),
		P90:   round(at(0.9)),
		Max:   round(sorted[len(sorted)-1]),
	}
}

// bulkControllerReport breaks one controller's passes in the measured window
// down by where their wall time went.
type bulkControllerReport struct {
	Passes         int            `json:"passes"`
	ByResult       map[string]int `json:"by_result"`
	RequeueAfter   map[string]int `json:"requeue_after"`
	WallS          float64        `json:"wall_s"`
	CloudflareS    float64        `json:"cloudflare_s"`
	CloudflareN    int            `json:"cloudflare_calls"`
	KubeWriteS     float64        `json:"kube_write_s"`
	KubeWrites     int            `json:"kube_writes"`
	KubeLiveReadS  float64        `json:"kube_live_read_s"`
	KubeCacheReadS float64        `json:"kube_cache_read_s"`
	OtherS         float64        `json:"other_s"`
	BusyS          float64        `json:"busy_s"`
	IdleS          float64        `json:"idle_s"`
	MaxConcurrent  int            `json:"max_concurrent"`
	PassWallMS     bulkStats      `json:"pass_wall_ms"`
	PassesPerKey   bulkStats      `json:"passes_per_key"`
	// Shapes counts passes by result and the Cloudflare calls they made, in
	// call order, so each recovery step is identifiable.
	Shapes map[string]int `json:"shapes"`
	// FirstPassS is the delay from the window start to each object's first
	// pass; GapAfterS sums the per-object time between consecutive passes,
	// keyed by the earlier pass's result (queue wait plus any timer).
	FirstPassS bulkStats          `json:"first_pass_s"`
	GapAfterS  map[string]float64 `json:"gap_after_s"`
	GapAfterN  map[string]int     `json:"gap_after_n"`
}

func bulkSeconds(d time.Duration) float64 { return float64(d.Milliseconds()) / 1000 }

func bulkReportController(passes []bulkPass, controllerName string, from, to time.Time) bulkControllerReport {
	report := bulkControllerReport{ByResult: map[string]int{}, RequeueAfter: map[string]int{}, Shapes: map[string]int{}}
	type interval struct{ start, end time.Time }
	var intervals []interval
	var walls []float64
	perKey := map[string]int{}
	var wall, remote, write, live, cache time.Duration
	for _, pass := range passes {
		if pass.controller != controllerName || pass.invoked.Before(from) || pass.invoked.After(to) {
			continue
		}
		end := pass.ended
		if end.IsZero() {
			end = to
		}
		report.Passes++
		report.ByResult[pass.result]++
		if pass.result == "requeue_after" {
			report.RequeueAfter[bulkRequeueBucket(pass.requeueAfter)]++
		}
		report.Shapes[pass.result+" "+strings.Join(pass.remoteKinds, ">")]++
		perKey[pass.key]++
		span := end.Sub(pass.invoked)
		wall += span
		remote += pass.remote
		report.CloudflareN += pass.remoteCalls
		write += pass.write
		report.KubeWrites += pass.writes
		live += pass.live
		cache += pass.cache
		walls = append(walls, float64(span.Microseconds())/1000)
		// Worker occupancy counts only the measured window.
		if end.After(to) {
			end = to
		}
		intervals = append(intervals, interval{pass.invoked, end})
	}
	sort.Slice(intervals, func(i, j int) bool { return intervals[i].start.Before(intervals[j].start) })
	var busy time.Duration
	var current interval
	for i, next := range intervals {
		if i == 0 {
			current = next
			continue
		}
		if next.start.After(current.end) {
			busy += current.end.Sub(current.start)
			current = next
			continue
		}
		if next.end.After(current.end) {
			current.end = next.end
		}
	}
	if len(intervals) > 0 {
		busy += current.end.Sub(current.start)
	}
	// Maximum number of passes of this controller running at once.
	type edge struct {
		at    time.Time
		delta int
	}
	edges := make([]edge, 0, 2*len(intervals))
	for _, span := range intervals {
		edges = append(edges, edge{span.start, 1}, edge{span.end, -1})
	}
	sort.Slice(edges, func(i, j int) bool {
		if edges[i].at.Equal(edges[j].at) {
			return edges[i].delta < edges[j].delta
		}
		return edges[i].at.Before(edges[j].at)
	})
	running := 0
	for _, e := range edges {
		running += e.delta
		report.MaxConcurrent = max(report.MaxConcurrent, running)
	}
	counts := make([]float64, 0, len(perKey))
	for _, count := range perKey {
		counts = append(counts, float64(count))
	}
	report.WallS = bulkSeconds(wall)
	report.CloudflareS = bulkSeconds(remote)
	report.KubeWriteS = bulkSeconds(write)
	report.KubeLiveReadS = bulkSeconds(live)
	report.KubeCacheReadS = bulkSeconds(cache)
	report.OtherS = bulkSeconds(wall - remote - write - live - cache)
	report.BusyS = bulkSeconds(busy)
	report.IdleS = bulkSeconds(to.Sub(from) - busy)
	report.PassWallMS = bulkSummarize(walls)
	report.PassesPerKey = bulkSummarize(counts)

	// Per object: how long it waited for its first pass, and how long it sat
	// between consecutive passes, keyed by the previous pass's result.
	byKey := map[string][]bulkPass{}
	for _, pass := range passes {
		if pass.controller == controllerName && !pass.invoked.Before(from) && !pass.invoked.After(to) {
			byKey[pass.key] = append(byKey[pass.key], pass)
		}
	}
	report.GapAfterS = map[string]float64{}
	report.GapAfterN = map[string]int{}
	var firsts []float64
	for _, keyed := range byKey {
		firsts = append(firsts, keyed[0].invoked.Sub(from).Seconds())
		for i := 1; i < len(keyed); i++ {
			prev := keyed[i-1]
			if prev.ended.IsZero() {
				continue
			}
			report.GapAfterS[prev.result] += keyed[i].invoked.Sub(prev.ended).Seconds()
			report.GapAfterN[prev.result]++
		}
	}
	for result, gap := range report.GapAfterS {
		report.GapAfterS[result] = float64(int64(gap*1000+0.5)) / 1000
	}
	report.FirstPassS = bulkSummarize(firsts)
	return report
}

// bulkRequeueBucket groups RequeueAfter results: short controller waits keep
// their value, freshness-TTL timers (whose remainder varies) round to minutes.
func bulkRequeueBucket(after time.Duration) string {
	if after < 10*time.Second {
		return after.Round(100 * time.Millisecond).String()
	}
	return "~" + after.Round(time.Minute).String()
}

type bulkRecoveryResult struct {
	Label            string                          `json:"label,omitempty"`
	N                int                             `json:"n"`
	LatencyMS        int64                           `json:"latency_ms"`
	ConvergeS        float64                         `json:"converge_s"`
	FirstRecoveredS  float64                         `json:"first_recovered_s"`
	RecoveredAtS     bulkStats                       `json:"recovered_at_s"`
	AccessPasses     int                             `json:"access_passes"`
	TunnelConfigPUTs int                             `json:"tunnel_config_puts"`
	CloudflareCalls  map[string]int                  `json:"cloudflare_calls"`
	CallsByCtrl      map[string]map[string]int       `json:"cloudflare_calls_by_controller"`
	Controllers      map[string]bulkControllerReport `json:"controllers"`
	OutageWaitS      float64                         `json:"outage_wait_s"`
	InitialProgramS  float64                         `json:"initial_program_s"`
	TrailingPUTs     int                             `json:"trailing_puts_after_converge"`
	UnwrappedAccess  int                             `json:"unwrapped_access_calls"`
	UnwrappedTunnel  []string                        `json:"unwrapped_tunnel_calls,omitempty"`
}

// TestAccessApplicationBulkRecoveryMeasurement measures bulk AccessApplication
// recovery after a shared CloudflareAccount outage (issue #220).
func TestAccessApplicationBulkRecoveryMeasurement(t *testing.T) {
	if os.Getenv(bulkRecoveryMeasureEnv) != "1" {
		t.Skipf("measurement; set %s=1 to run", bulkRecoveryMeasureEnv)
	}
	n := bulkEnvInt(t, bulkRecoveryNEnv, 36)
	latency := bulkEnvDuration(t, bulkRecoveryLatencyEnv, 50*time.Millisecond)
	rec := newBulkRecorder(latency)

	env := &envtest.Environment{
		CRDDirectoryPaths: []string{
			filepath.Join("..", "..", "config", "crd", "bases"),
			filepath.Join(managerGatewayAPIDir(), "config", "crd", "standard"),
		},
		ErrorIfCRDPathMissing: true,
		// Never inherit USE_EXISTING_CLUSTER=true: Start would install CRDs
		// into the current kubeconfig's cluster before the fake reconcilers run.
		UseExistingCluster: ptr.To(false),
	}
	if dir := managerEnvtestAssets(); dir != "" {
		env.BinaryAssetsDirectory = dir
	}
	cfg, err := env.Start()
	t.Cleanup(func() {
		if err := env.Stop(); err != nil {
			t.Logf("stop envtest: %v", err)
		}
	})
	if err != nil {
		t.Fatalf("start envtest: %v", err)
	}
	scheme := runtime.NewScheme()
	for _, add := range []func(*runtime.Scheme) error{clientgoscheme.AddToScheme, gatewayv1.Install, v1alpha1.AddToScheme} {
		if err := add(scheme); err != nil {
			t.Fatalf("build scheme: %v", err)
		}
	}
	skipNameValidation := true
	mgr, err := ctrl.NewManager(cfg, ctrl.Options{
		Scheme:     scheme,
		Metrics:    metricsserver.Options{BindAddress: "0"},
		Logger:     logr.New(&bulkLifecycleSink{rec: rec}),
		Controller: ctrlconfig.Controller{SkipNameValidation: &skipNameValidation},
	})
	if err != nil {
		t.Fatalf("create manager: %v", err)
	}
	direct, err := client.New(cfg, client.Options{Scheme: scheme})
	if err != nil {
		t.Fatalf("create direct client: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	t.Cleanup(func() {
		cancel()
		select {
		case <-done:
		case <-time.After(15 * time.Second):
			t.Log("manager did not stop within 15s")
		}
	})
	for _, name := range []string{dataplane.DefaultOperatorNamespace, "kube-system"} {
		if err := direct.Create(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: name}}); err != nil && !apierrors.IsAlreadyExists(err) {
			t.Fatalf("create namespace %s: %v", name, err)
		}
	}

	remote := newManagerRemote()
	tunnelAPI := &bulkTunnelAPI{managerGatewayAPI: &managerGatewayAPI{remote: remote}, rec: rec}
	accessFake := newFakeAccessApplicationCloudflare()
	accessAPI := &bulkAccessAPI{fakeAccessApplicationCloudflare: accessFake, rec: rec}
	prober := &managerProber{ready: true}
	policy := freshness.DefaultPolicy()
	latch := freshness.NewLatch()
	kube := bulkKubeClient{Client: mgr.GetClient(), rec: rec}
	live := bulkLiveReader{Reader: mgr.GetAPIReader(), rec: rec}

	if err := (&GatewayReconciler{
		Client:            kube,
		APIReader:         live,
		Scheme:            scheme,
		Snapshots:         newManagerSnapshotPublisher(),
		BuildSnapshot:     translator.Build,
		OperatorNamespace: dataplane.DefaultOperatorNamespace,
		CloudflareFactory: bulkTunnelFactory{api: tunnelAPI},
		Prober:            prober,
		Freshness:         policy,
		Invalidator:       latch,
	}).SetupWithManager(mgr); err != nil {
		t.Fatalf("setup GatewayReconciler: %v", err)
	}
	if err := (&CloudflareTunnelReconciler{
		Client:            kube,
		APIReader:         live,
		Scheme:            scheme,
		OperatorNamespace: dataplane.DefaultOperatorNamespace,
		NewCloudflareClient: func(token, accountID string) (TunnelCloudflareClient, error) {
			remote.use(token, accountID)
			return tunnelAPI, nil
		},
		Freshness:   policy,
		Invalidator: latch,
	}).SetupWithManager(mgr); err != nil {
		t.Fatalf("setup CloudflareTunnelReconciler: %v", err)
	}
	if err := (&AccessApplicationReconciler{
		Client:    kube,
		APIReader: live,
		Scheme:    scheme,
		NewCloudflareClient: func(string, string) (flarecloudflare.AccessAPI, error) {
			return accessAPI, nil
		},
		OperatorNamespace: dataplane.DefaultOperatorNamespace,
		Freshness:         policy,
		Invalidator:       latch,
	}).SetupWithManager(mgr); err != nil {
		t.Fatalf("setup AccessApplicationReconciler: %v", err)
	}
	go func() {
		defer close(done)
		if err := mgr.Start(ctx); err != nil {
			t.Errorf("manager exited: %v", err)
		}
	}()
	if !mgr.GetCache().WaitForCacheSync(ctx) {
		t.Fatal("manager cache did not sync")
	}

	create := func(object client.Object) {
		t.Helper()
		if err := direct.Create(ctx, object); err != nil {
			t.Fatalf("create %T %s/%s: %v", object, object.GetNamespace(), object.GetName(), err)
		}
	}
	waitFor := func(timeout time.Duration, what string, fn func() (bool, error)) time.Time {
		t.Helper()
		deadline := time.Now().Add(timeout)
		for {
			ok, err := fn()
			if err == nil && ok {
				return time.Now()
			}
			if time.Now().After(deadline) {
				t.Fatalf("timed out after %s waiting for %s (last error: %v)", timeout, what, err)
			}
			time.Sleep(25 * time.Millisecond)
		}
	}

	const (
		namespace   = "bulk-recovery"
		accountName = "bulk-account"
		secretName  = "cf-token"
		className   = "bulk-class"
		configName  = "bulk-config"
		gatewayName = "edge"
		serviceName = "backend"
	)
	gatewayKey := types.NamespacedName{Namespace: namespace, Name: gatewayName}
	tunnelKey := gatewayKey // the implicit tunnel is named after the Gateway
	create(&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: namespace, Labels: map[string]string{"tenant": "bulk"}}})
	create(&corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Name: secretName, Namespace: namespace},
		Data:       map[string][]byte{"token": []byte("bulk-token")},
	})
	create(&v1alpha1.CloudflareAccount{
		ObjectMeta: metav1.ObjectMeta{Name: accountName},
		Spec: v1alpha1.CloudflareAccountSpec{
			AccountID: "0123456789abcdef0123456789abcdef",
			Credentials: v1alpha1.CloudflareAccountCredentials{APITokenSecretRef: v1alpha1.NamespacedSecretKeyReference{
				Name: secretName, Namespace: namespace, Key: "token",
			}},
			Grants: []v1alpha1.CloudflareAccountGrant{{
				NamespaceSelector: metav1.LabelSelector{MatchLabels: map[string]string{"tenant": "bulk"}},
				Hostnames:         []string{"*"},
				Zones:             []string{"*"},
				Exposures:         []v1alpha1.Exposure{v1alpha1.ExposurePublic},
				AccessPolicyRefs:  v1alpha1.GrantPermissionAllowed,
			}},
		},
	})
	// The CloudflareAccount controller is not part of this manager; the test
	// publishes its verification status and flips it for the outage.
	setAccount := func(ready bool) {
		t.Helper()
		waitFor(10*time.Second, "CloudflareAccount status update", func() (bool, error) {
			var account v1alpha1.CloudflareAccount
			if err := direct.Get(ctx, types.NamespacedName{Name: accountName}, &account); err != nil {
				return false, err
			}
			status, reason := metav1.ConditionTrue, "Valid"
			if !ready {
				status, reason = metav1.ConditionFalse, "CredentialsInvalid"
			}
			now := metav1.Now()
			account.Status.Verified = v1alpha1.CloudflareAccountVerifiedStatus{
				AccountName: "bulk-account",
				AuthDomain:  "team.cloudflareaccess.com",
				TeamName:    "team",
				Zones:       []v1alpha1.CloudflareVerifiedZone{{ID: "zone-1", Name: "example.com"}},
			}
			account.Status.Conditions = []metav1.Condition{
				{Type: v1alpha1.CloudflareAccountConditionAccepted, Status: metav1.ConditionTrue, Reason: "Accepted", ObservedGeneration: account.Generation, LastTransitionTime: now},
				{Type: v1alpha1.CloudflareAccountConditionCredentialsValid, Status: status, Reason: reason, ObservedGeneration: account.Generation, LastTransitionTime: now},
			}
			return direct.Status().Update(ctx, &account) == nil, nil
		})
	}
	setAccount(true)
	create(&v1alpha1.GatewayClassConfig{
		ObjectMeta: metav1.ObjectMeta{Name: configName},
		Spec: v1alpha1.GatewayClassConfigSpec{
			AccountRef: &corev1.LocalObjectReference{Name: accountName},
			DNS:        v1alpha1.GatewayClassDNSConfig{Mode: v1alpha1.DNSModeExternal},
		},
	})
	create(&gatewayv1.GatewayClass{
		ObjectMeta: metav1.ObjectMeta{Name: className},
		Spec: gatewayv1.GatewayClassSpec{
			ControllerName: gatewayapi.ControllerName,
			ParametersRef:  &gatewayv1.ParametersReference{Group: gatewayv1.Group(v1alpha1.Group), Kind: "GatewayClassConfig", Name: configName},
		},
	})
	wildcard := gatewayv1.Hostname("*.example.com")
	create(&gatewayv1.Gateway{
		ObjectMeta: metav1.ObjectMeta{Name: gatewayName, Namespace: namespace},
		Spec: gatewayv1.GatewaySpec{
			GatewayClassName: gatewayv1.ObjectName(className),
			Listeners:        []gatewayv1.Listener{{Name: "http", Hostname: &wildcard, Port: 80, Protocol: gatewayv1.HTTPProtocolType}},
		},
	})
	create(&corev1.Service{
		ObjectMeta: metav1.ObjectMeta{Name: serviceName, Namespace: namespace},
		Spec: corev1.ServiceSpec{
			Ports:    []corev1.ServicePort{{Name: "http", Port: 8080}},
			Selector: map[string]string{"app": "backend"},
		},
	})

	// Stand up the fake dataplane Pod the Gateway's convergence gate probes;
	// cloudflared reports whatever configuration version is live remotely.
	waitFor(30*time.Second, "dataplane Deployment", func() (bool, error) {
		var deployment appsv1.Deployment
		err := direct.Get(ctx, types.NamespacedName{Namespace: namespace, Name: dataplane.ResourceName(&ir.Gateway{Key: gatewayKey})}, &deployment)
		if apierrors.IsNotFound(err) {
			return false, nil
		}
		return err == nil, err
	})
	pod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Name: "dataplane-0", Namespace: namespace, Labels: map[string]string{dataplane.StandardGatewayLabelKey: gatewayName}},
		Spec:       corev1.PodSpec{Containers: []corev1.Container{{Name: "pause", Image: "example.invalid/pause"}}},
	}
	create(pod)
	pod.Status.PodIP = "10.92.0.1"
	pod.Status.Phase = corev1.PodRunning
	pod.Status.Conditions = []corev1.PodCondition{{Type: corev1.PodReady, Status: corev1.ConditionTrue}}
	if err := direct.Status().Update(ctx, pod); err != nil {
		t.Fatalf("mark dataplane Pod ready: %v", err)
	}
	prober.set(true, func() int64 {
		var tunnel v1alpha1.CloudflareTunnel
		if err := direct.Get(context.Background(), tunnelKey, &tunnel); err != nil {
			return -1
		}
		return remote.configVersion(tunnel.Status.TunnelID)
	})
	waitFor(60*time.Second, "Gateway Programmed", func() (bool, error) {
		var gateway gatewayv1.Gateway
		if err := direct.Get(ctx, gatewayKey, &gateway); err != nil {
			return false, err
		}
		programmed := meta.FindStatusCondition(gateway.Status.Conditions, string(gatewayv1.GatewayConditionProgrammed))
		return programmed != nil && programmed.Status == metav1.ConditionTrue, nil
	})

	// N routes, each on its own hostname, each guarded by one application.
	port := gatewayv1.PortNumber(8080)
	programStart := time.Now()
	for i := range n {
		route := fmt.Sprintf("route-%02d", i)
		create(&gatewayv1.HTTPRoute{
			ObjectMeta: metav1.ObjectMeta{Name: route, Namespace: namespace},
			Spec: gatewayv1.HTTPRouteSpec{
				CommonRouteSpec: gatewayv1.CommonRouteSpec{ParentRefs: []gatewayv1.ParentReference{{Name: gatewayName}}},
				Hostnames:       []gatewayv1.Hostname{gatewayv1.Hostname(fmt.Sprintf("app-%02d.example.com", i))},
				Rules: []gatewayv1.HTTPRouteRule{{BackendRefs: []gatewayv1.HTTPBackendRef{{BackendRef: gatewayv1.BackendRef{
					BackendObjectReference: gatewayv1.BackendObjectReference{Name: serviceName, Port: &port},
				}}}}},
			},
		})
		create(&v1alpha1.AccessApplication{
			ObjectMeta: metav1.ObjectMeta{Name: fmt.Sprintf("app-%02d", i), Namespace: namespace},
			Spec: v1alpha1.AccessApplicationSpec{
				AccountRef:       corev1.LocalObjectReference{Name: accountName},
				Type:             v1alpha1.AccessApplicationTypeSelfHosted,
				SelfHosted:       &v1alpha1.AccessSelfHostedApplicationSpec{},
				TargetRefs:       []gatewayv1.LocalPolicyTargetReferenceWithSectionName{{LocalPolicyTargetReference: gatewayv1.LocalPolicyTargetReference{Group: gatewayv1.Group("gateway.networking.k8s.io"), Kind: "HTTPRoute", Name: gatewayv1.ObjectName(route)}}},
				Application:      v1alpha1.AccessApplicationSettings{Name: fmt.Sprintf("%s/app-%02d", namespace, i), SessionDuration: "1h"},
				Policies:         []v1alpha1.AccessApplicationPolicyReference{{ExternalRef: &v1alpha1.AccessApplicationPolicyExternalReference{PolicyID: "policy-allow"}}},
				OriginJWT:        v1alpha1.AccessOriginJWTSpec{Mode: v1alpha1.AccessOriginJWTModeRequired},
				ManagementPolicy: v1alpha1.ManagementPolicyManaged,
				DeletionPolicy:   v1alpha1.DeletionPolicyDelete,
			},
		})
	}
	listApplications := func() ([]v1alpha1.AccessApplication, error) {
		var applications v1alpha1.AccessApplicationList
		if err := direct.List(ctx, &applications, client.InNamespace(namespace)); err != nil {
			return nil, err
		}
		return applications.Items, nil
	}
	allIn := func(state bulkApplicationState) func() (bool, error) {
		return func() (bool, error) {
			applications, err := listApplications()
			if err != nil || len(applications) != n {
				return false, err
			}
			for i := range applications {
				if bulkClassify(&applications[i]) != state {
					return false, nil
				}
			}
			return true, nil
		}
	}
	programmedAt := waitFor(10*time.Minute, "every AccessApplication programmed", allIn(bulkStateRecovered))
	t.Logf("initial programming of %d applications took %s", n, programmedAt.Sub(programStart).Round(time.Millisecond))
	time.Sleep(2 * time.Second)

	// Outage: every application must report the account wait.
	outageStart := time.Now()
	setAccount(false)
	waitingAt := waitFor(10*time.Minute, "every AccessApplication waiting for the CloudflareAccount", allIn(bulkStateWaiting))
	t.Logf("outage reached by all %d applications after %s", n, waitingAt.Sub(outageStart).Round(time.Millisecond))
	// Let the outage settle (pending requeues, the Blocked tunnel write) so
	// the measured window starts from a quiet, fully waiting state.
	time.Sleep(5 * time.Second)
	if ok, err := allIn(bulkStateWaiting)(); err != nil || !ok {
		t.Fatalf("applications left the waiting state during the outage (err %v)", err)
	}

	// Recovery.
	accessCallsBefore := len(accessFake.Calls())
	recoveryStart := time.Now()
	setAccount(true)
	recoveredAt := map[string]time.Time{}
	convergedAt := waitFor(10*time.Minute, "every AccessApplication recovered", func() (bool, error) {
		applications, err := listApplications()
		if err != nil {
			return false, err
		}
		now := time.Now()
		all := len(applications) == n
		for i := range applications {
			name := applications[i].Name
			if bulkClassify(&applications[i]) == bulkStateRecovered {
				if _, seen := recoveredAt[name]; !seen {
					recoveredAt[name] = now
				}
				continue
			}
			delete(recoveredAt, name)
			all = false
		}
		return all, nil
	})
	accessCallsInWindow := len(accessFake.Calls()) - accessCallsBefore
	// Trailing activity: Gateway writes that land after the last application
	// reported recovery.
	time.Sleep(3 * time.Second)

	passes, calls := rec.snapshot()
	result := bulkRecoveryResult{
		Label:           os.Getenv(bulkRecoveryLabelEnv),
		N:               n,
		LatencyMS:       latency.Milliseconds(),
		ConvergeS:       bulkSeconds(convergedAt.Sub(recoveryStart)),
		CloudflareCalls: map[string]int{},
		CallsByCtrl:     map[string]map[string]int{},
		Controllers:     map[string]bulkControllerReport{},
		OutageWaitS:     bulkSeconds(waitingAt.Sub(outageStart)),
		InitialProgramS: bulkSeconds(programmedAt.Sub(programStart)),
	}
	recovered := make([]float64, 0, len(recoveredAt))
	for _, at := range recoveredAt {
		recovered = append(recovered, at.Sub(recoveryStart).Seconds())
	}
	result.RecoveredAtS = bulkSummarize(recovered)
	result.FirstRecoveredS = result.RecoveredAtS.Min
	accessWrapped := 0
	for _, call := range calls {
		if call.at.Before(recoveryStart) {
			continue
		}
		if call.at.After(convergedAt) {
			if call.kind == "UpdateTunnelConfiguration" {
				result.TrailingPUTs++
			}
			continue
		}
		result.CloudflareCalls[call.kind]++
		owner := call.controller
		if owner == "" {
			owner = "unattributed"
		}
		if result.CallsByCtrl[owner] == nil {
			result.CallsByCtrl[owner] = map[string]int{}
		}
		result.CallsByCtrl[owner][call.kind]++
		if call.kind == "UpdateTunnelConfiguration" {
			result.TunnelConfigPUTs++
		}
		if strings.Contains(call.kind, "Access") || call.kind == "EnsureBypassPolicy" || call.kind == "FindBypassPolicy" || call.kind == "GetIdentityProvider" {
			accessWrapped++
		}
	}
	// Every fake call must have gone through a latency wrapper; a gap means
	// the measurement under-counts remote time.
	result.UnwrappedAccess = max(accessCallsInWindow-accessWrapped, 0)
	wrapped := map[string]bool{"WithTunnelLock": true}
	for _, call := range calls {
		wrapped[call.kind] = true
	}
	for _, call := range remote.callsSince(recoveryStart, "") {
		if !wrapped[call.Op] && !slices.Contains(result.UnwrappedTunnel, call.Op) {
			result.UnwrappedTunnel = append(result.UnwrappedTunnel, call.Op)
		}
	}
	controllers := map[string]bool{}
	for _, pass := range passes {
		controllers[pass.controller] = true
	}
	for name := range controllers {
		report := bulkReportController(passes, name, recoveryStart, convergedAt)
		if report.Passes > 0 {
			result.Controllers[name] = report
		}
	}
	result.AccessPasses = result.Controllers[bulkAccessController].Passes

	encoded, err := json.Marshal(result)
	if err != nil {
		t.Fatalf("encode result: %v", err)
	}
	fmt.Printf("BULK_RECOVERY_RESULT %s\n", encoded)
	access := result.Controllers[bulkAccessController]
	gateway := result.Controllers[bulkGatewayController]
	t.Logf("n=%d latency=%s converge=%.3fs access passes=%d (busy %.2fs idle %.2fs; cloudflare %.2fs, kube writes %.2fs, live reads %.2fs, cache %.2fs, other %.2fs) gateway passes=%d PUTs=%d",
		n, latency, result.ConvergeS, access.Passes, access.BusyS, access.IdleS, access.CloudflareS, access.KubeWriteS, access.KubeLiveReadS, access.KubeCacheReadS, access.OtherS, gateway.Passes, result.TunnelConfigPUTs)
	if result.UnwrappedAccess != 0 || len(result.UnwrappedTunnel) != 0 {
		t.Errorf("Cloudflare calls bypassed the latency wrapper: access=%d tunnel=%v", result.UnwrappedAccess, result.UnwrappedTunnel)
	}
}
