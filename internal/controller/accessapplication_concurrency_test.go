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
	"net/http"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/onsi/ginkgo/v2"
	"github.com/onsi/gomega"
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
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"
	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"

	v1alpha1 "github.com/isac322/flareway/api/v1alpha1"
	"github.com/isac322/flareway/internal/authz"
	flarecloudflare "github.com/isac322/flareway/internal/cloudflare"
	"github.com/isac322/flareway/internal/freshness"
	"github.com/isac322/flareway/internal/gatewayapi"
	gatewaystatus "github.com/isac322/flareway/internal/gatewayapi/status"
)

func claimRaceScheme(t *testing.T) *runtime.Scheme {
	t.Helper()
	scheme := runtime.NewScheme()
	for _, add := range []func(*runtime.Scheme) error{clientgoscheme.AddToScheme, gatewayv1.Install, v1alpha1.AddToScheme} {
		if err := add(scheme); err != nil {
			t.Fatal(err)
		}
	}
	return scheme
}

// claimRaceApplication builds an application that claims the whole public
// listener of the fixture Gateway, so any two of them conflict.
func claimRaceApplication(name string, uid types.UID, created time.Time, applicationType v1alpha1.AccessApplicationType) *v1alpha1.AccessApplication {
	section := gatewayv1.SectionName("public")
	application := &v1alpha1.AccessApplication{
		ObjectMeta: metav1.ObjectMeta{
			Name: name, Namespace: "tenant", UID: uid, Generation: 1,
			CreationTimestamp: metav1.NewTime(created),
		},
		Spec: v1alpha1.AccessApplicationSpec{
			AccountRef: corev1.LocalObjectReference{Name: "account"},
			Type:       applicationType,
			TargetRefs: []gatewayv1.LocalPolicyTargetReferenceWithSectionName{{
				LocalPolicyTargetReference: gatewayv1.LocalPolicyTargetReference{Group: gatewayv1.GroupName, Kind: "Gateway", Name: "gateway"},
				SectionName:                &section,
			}},
			Application:      v1alpha1.AccessApplicationSettings{Name: "tenant/" + name, SessionDuration: "1h"},
			Policies:         []v1alpha1.AccessApplicationPolicyReference{{ExternalRef: &v1alpha1.AccessApplicationPolicyExternalReference{PolicyID: accessFreshnessPolicyA}}},
			OriginJWT:        v1alpha1.AccessOriginJWTSpec{Mode: v1alpha1.AccessOriginJWTModeRequired},
			ManagementPolicy: v1alpha1.ManagementPolicyManaged,
			DeletionPolicy:   v1alpha1.DeletionPolicyDelete,
		},
	}
	if applicationType == v1alpha1.AccessApplicationTypeProxyEndpoint {
		application.Spec.ProxyEndpoint = &v1alpha1.AccessProxyEndpointApplicationSpec{}
	} else {
		application.Spec.SelfHosted = &v1alpha1.AccessSelfHostedApplicationSpec{}
	}
	return application
}

// claimRaceObjects is the Gateway world of newGatewayAccessWorld without its
// application.
func claimRaceObjects() []client.Object {
	epoch := metav1.NewTime(time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC))
	hostname := gatewayv1.Hostname("app.example.test")
	group := gatewayv1.Group(v1alpha1.Group)
	return []client.Object{
		&v1alpha1.CloudflareAccount{
			ObjectMeta: metav1.ObjectMeta{Name: "account"},
			Spec: v1alpha1.CloudflareAccountSpec{
				AccountID:   "0123456789abcdef0123456789abcdef",
				Credentials: v1alpha1.CloudflareAccountCredentials{APITokenSecretRef: v1alpha1.NamespacedSecretKeyReference{Name: "token", Namespace: "tenant", Key: "token"}},
				Grants: []v1alpha1.CloudflareAccountGrant{{
					NamespaceSelector: metav1.LabelSelector{}, Hostnames: []string{"*.example.test"}, Zones: []string{"example.test"},
					Exposures:        []v1alpha1.Exposure{v1alpha1.ExposurePublic},
					AccessPolicyRefs: v1alpha1.GrantPermissionAllowed,
				}},
			},
			Status: v1alpha1.CloudflareAccountStatus{
				Verified: v1alpha1.CloudflareAccountVerifiedStatus{
					AuthDomain: "team.cloudflareaccess.com", TeamName: "team",
					Zones: []v1alpha1.CloudflareVerifiedZone{{ID: "zone-example", Name: "example.test"}},
				},
				Conditions: []metav1.Condition{
					{Type: v1alpha1.CloudflareAccountConditionAccepted, Status: metav1.ConditionTrue, Reason: "Accepted", LastTransitionTime: epoch},
					{Type: v1alpha1.CloudflareAccountConditionCredentialsValid, Status: metav1.ConditionTrue, Reason: "Verified", LastTransitionTime: epoch},
				},
			},
		},
		&v1alpha1.GatewayClassConfig{ObjectMeta: metav1.ObjectMeta{Name: "config"}, Spec: v1alpha1.GatewayClassConfigSpec{AccountRef: &corev1.LocalObjectReference{Name: "account"}}},
		&gatewayv1.GatewayClass{
			ObjectMeta: metav1.ObjectMeta{Name: "flareway"},
			Spec: gatewayv1.GatewayClassSpec{
				ControllerName: gatewayapi.ControllerName,
				ParametersRef:  &gatewayv1.ParametersReference{Group: group, Kind: "GatewayClassConfig", Name: "config"},
			},
		},
		&gatewayv1.Gateway{
			ObjectMeta: metav1.ObjectMeta{Name: "gateway", Namespace: "tenant", UID: "gateway-uid"},
			Spec: gatewayv1.GatewaySpec{
				GatewayClassName: "flareway",
				Listeners:        []gatewayv1.Listener{{Name: "public", Protocol: gatewayv1.HTTPProtocolType, Port: 80, Hostname: &hostname}},
				Infrastructure: &gatewayv1.GatewayInfrastructure{ParametersRef: &gatewayv1.LocalParametersReference{
					Group: group, Kind: "CloudflareTunnel", Name: "tunnel",
				}},
			},
		},
		&v1alpha1.CloudflareTunnel{
			ObjectMeta: metav1.ObjectMeta{Name: "tunnel", Namespace: "tenant", UID: "tunnel-uid"},
			Spec: v1alpha1.CloudflareTunnelSpec{
				AccountRef:       corev1.LocalObjectReference{Name: "account"},
				Tunnel:           v1alpha1.CloudflareTunnelRemoteSpec{Name: "remote-tunnel"},
				ManagementPolicy: v1alpha1.ManagementPolicyManaged, DeletionPolicy: v1alpha1.DeletionPolicyDelete,
				DNS: v1alpha1.CloudflareTunnelDNSConfig{Mode: v1alpha1.DNSModeExternal},
			},
		},
		&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "tenant"}},
		&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "kube-system", UID: "cluster-uid"}},
		&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: accessApplicationAUDNamespace}},
		&corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: "token", Namespace: "tenant"}, Data: map[string][]byte{"token": []byte("test-token")}},
	}
}

// A worker whose cached listing has not caught up with an older application
// claiming the same hostname resolves its own application as the winner.
// With concurrent workers the true winner creates at the same time, so the
// create must be re-decided against a live listing: the newer application
// creates nothing and reports the conflict the next cached pass would.
func TestAccessApplicationCreateWithheldWhenLiveListingShowsOlderClaim(t *testing.T) {
	for _, applicationType := range []v1alpha1.AccessApplicationType{
		v1alpha1.AccessApplicationTypeSelfHosted,
		v1alpha1.AccessApplicationTypeProxyEndpoint,
	} {
		t.Run(string(applicationType), func(t *testing.T) {
			ctx := context.Background()
			scheme := claimRaceScheme(t)
			start := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
			older := claimRaceApplication("app-a", "a-uid", start, applicationType)
			newer := claimRaceApplication("app-b", "b-uid", start.Add(time.Minute), applicationType)
			live := accessApplicationTestClientBuilder(scheme).
				WithStatusSubresource(&v1alpha1.AccessApplication{}, &v1alpha1.CloudflareTunnel{}).
				WithObjects(append(claimRaceObjects(), older, newer)...).
				Build()
			// The cache the pass starts from has not observed the older
			// application yet.
			checkpointWrites := 0
			stale := interceptor.NewClient(live, interceptor.Funcs{
				List: func(ctx context.Context, kube client.WithWatch, list client.ObjectList, options ...client.ListOption) error {
					if err := kube.List(ctx, list, options...); err != nil {
						return err
					}
					if applications, ok := list.(*v1alpha1.AccessApplicationList); ok {
						applications.Items = slices.DeleteFunc(applications.Items, func(application v1alpha1.AccessApplication) bool {
							return application.Name == older.Name
						})
					}
					return nil
				},
				Create: func(ctx context.Context, kube client.WithWatch, object client.Object, options ...client.CreateOption) error {
					if _, ok := object.(*corev1.Secret); ok && object.GetName() == proxyEndpointCheckpointName(newer.UID) {
						checkpointWrites++
					}
					return kube.Create(ctx, object, options...)
				},
			})
			remote := newFakeAccessApplicationCloudflare()
			remote.SetPolicy(flarecloudflare.AccessPolicy{ID: accessFreshnessPolicyA, Name: "a", Decision: "Allow"})
			reconciler := &AccessApplicationReconciler{
				Client: stale, APIReader: live, Scheme: scheme, OperatorNamespace: accessApplicationAUDNamespace,
				NewCloudflareClient: func(string, string) (flarecloudflare.AccessAPI, error) { return remote, nil },
				Now:                 func() time.Time { return start },
				Freshness:           freshness.DefaultPolicy(),
				Invalidator:         freshness.NewLatch(),
			}
			request := ctrl.Request{NamespacedName: client.ObjectKeyFromObject(newer)}
			for pass := range 3 {
				if _, err := reconciler.Reconcile(ctx, request); err != nil {
					t.Fatalf("pass %d: %v", pass, err)
				}
			}

			if creates := accessCallsWithPrefix(remote.Calls(), "Create:"); len(creates) != 0 {
				t.Fatalf("the newer application created %v although an older application holds its hostname", creates)
			}
			var stored v1alpha1.AccessApplication
			if err := live.Get(ctx, request.NamespacedName, &stored); err != nil {
				t.Fatal(err)
			}
			accepted := meta.FindStatusCondition(stored.Status.Conditions, accessApplicationConditionAccepted)
			if accepted == nil || accepted.Status != metav1.ConditionFalse || accepted.Reason != "Conflicted" {
				t.Fatalf("Accepted = %+v, want False/Conflicted", accepted)
			}
			if stored.Status.ApplicationID != "" {
				t.Fatalf("status.applicationId = %q, want empty", stored.Status.ApplicationID)
			}
			if checkpointWrites != 0 {
				// A create intent written for a POST that was never sent
				// would let a later pass adopt the winner's application on
				// the same domain as its own.
				t.Fatalf("withheld create wrote a ProxyEndpoint create intent %d time(s)", checkpointWrites)
			}
		})
	}
}

// The live claim check re-decides the object the pass compiled. When the
// application changed while the pass ran, the payload the pass is about to
// send belongs to a superseded generation, so the create waits for the pass
// that compiles the new one instead of being accepted on the newer object's
// claim.
func TestAccessApplicationCreateWithheldWhenLiveObjectChanged(t *testing.T) {
	for _, applicationType := range []v1alpha1.AccessApplicationType{
		v1alpha1.AccessApplicationTypeSelfHosted,
		v1alpha1.AccessApplicationTypeProxyEndpoint,
	} {
		t.Run(string(applicationType), func(t *testing.T) {
			ctx := context.Background()
			scheme := claimRaceScheme(t)
			start := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
			application := claimRaceApplication("app", "app-uid", start, applicationType)
			application.Generation = 2
			application.Finalizers = []string{v1alpha1.AccessApplicationFinalizer}
			live := accessApplicationTestClientBuilder(scheme).
				WithStatusSubresource(&v1alpha1.AccessApplication{}, &v1alpha1.CloudflareTunnel{}).
				WithObjects(append(claimRaceObjects(), application)...).
				Build()
			// The cache the pass starts from still holds generation 1.
			superseded := func(object runtime.Object) {
				switch stored := object.(type) {
				case *v1alpha1.AccessApplication:
					stored.Generation = 1
				case *v1alpha1.AccessApplicationList:
					for index := range stored.Items {
						stored.Items[index].Generation = 1
					}
				}
			}
			checkpointWrites := 0
			stale := interceptor.NewClient(live, interceptor.Funcs{
				Get: func(ctx context.Context, kube client.WithWatch, key client.ObjectKey, object client.Object, options ...client.GetOption) error {
					if err := kube.Get(ctx, key, object, options...); err != nil {
						return err
					}
					superseded(object)
					return nil
				},
				List: func(ctx context.Context, kube client.WithWatch, list client.ObjectList, options ...client.ListOption) error {
					if err := kube.List(ctx, list, options...); err != nil {
						return err
					}
					superseded(list)
					return nil
				},
				Create: func(ctx context.Context, kube client.WithWatch, object client.Object, options ...client.CreateOption) error {
					if _, ok := object.(*corev1.Secret); ok && object.GetName() == proxyEndpointCheckpointName(application.UID) {
						checkpointWrites++
					}
					return kube.Create(ctx, object, options...)
				},
			})
			remote := newFakeAccessApplicationCloudflare()
			remote.SetPolicy(flarecloudflare.AccessPolicy{ID: accessFreshnessPolicyA, Name: "a", Decision: "Allow"})
			reconciler := &AccessApplicationReconciler{
				Client: stale, APIReader: live, Scheme: scheme, OperatorNamespace: accessApplicationAUDNamespace,
				NewCloudflareClient: func(string, string) (flarecloudflare.AccessAPI, error) { return remote, nil },
				Now:                 func() time.Time { return start },
				Freshness:           freshness.DefaultPolicy(),
				Invalidator:         freshness.NewLatch(),
			}
			request := ctrl.Request{NamespacedName: client.ObjectKeyFromObject(application)}
			for pass := range 3 {
				result, err := reconciler.Reconcile(ctx, request)
				if err != nil {
					t.Fatalf("pass %d: %v", pass, err)
				}
				if result.RequeueAfter <= 0 {
					t.Fatalf("pass %d: a withheld create does not retry: %+v", pass, result)
				}
			}

			var stored v1alpha1.AccessApplication
			if err := live.Get(ctx, request.NamespacedName, &stored); err != nil {
				t.Fatal(err)
			}
			if stored.Generation != 2 {
				t.Fatalf("fixture lost its live generation: %d", stored.Generation)
			}
			if creates := accessCallsWithPrefix(remote.Calls(), "Create:"); len(creates) != 0 {
				t.Fatalf("a pass compiled from generation 1 created %v while generation 2 is live", creates)
			}
			if checkpointWrites != 0 {
				t.Fatalf("withheld create wrote a ProxyEndpoint create intent %d time(s)", checkpointWrites)
			}
			if stored.Status.ApplicationID != "" {
				t.Fatalf("status.applicationId = %q, want empty", stored.Status.ApplicationID)
			}
		})
	}
}

// racyBypassPolicyRemote serves EnsureBypassPolicy the way Cloudflare does:
// a policy listing followed by a create, with no documented name uniqueness.
// An ensure that finds nothing waits briefly for an overlapping ensure to
// list as well, so two unserialized ensures both create.
type racyBypassPolicyRemote struct {
	*fakeAccessApplicationCloudflare
	mu       sync.Mutex
	policies map[string]flarecloudflare.AccessPolicy
	listings int
	creates  int
}

func (r *racyBypassPolicyRemote) FindBypassPolicy(_ context.Context, name string) (flarecloudflare.AccessPolicy, bool, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	policy, found := r.policies[name]
	return policy, found, nil
}

func (r *racyBypassPolicyRemote) EnsureBypassPolicy(_ context.Context, name string) (flarecloudflare.AccessPolicy, error) {
	r.mu.Lock()
	policy, found := r.policies[name]
	r.listings++
	r.mu.Unlock()
	if found {
		return policy, nil
	}
	for deadline := time.Now().Add(200 * time.Millisecond); time.Now().Before(deadline); time.Sleep(time.Millisecond) {
		r.mu.Lock()
		listings := r.listings
		r.mu.Unlock()
		if listings > 1 {
			break
		}
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.creates++
	policy = flarecloudflare.AccessPolicy{ID: fmt.Sprintf("bypass-%d", r.creates), Name: name, Decision: "Bypass"}
	r.policies[name] = policy
	return policy, nil
}

// Two workers reconciling applications of the same Cloudflare account ensure
// the shared bypass policy at the same time. Cloudflare does not reject a
// second policy with the same name, so the ensure holds the account identity
// lock: one create, and both passes attach the same policy. The lock is keyed
// by the Cloudflare account ID the client was built for, so two
// CloudflareAccount objects naming one Cloudflare account share it.
func TestAccessApplicationBypassPolicyEnsureHoldsAccountIdentityLock(t *testing.T) {
	remote := &racyBypassPolicyRemote{fakeAccessApplicationCloudflare: newFakeAccessApplicationCloudflare(), policies: map[string]flarecloudflare.AccessPolicy{}}
	reconciler := &AccessApplicationReconciler{}
	const name = "flareway/cluster-uid/bypass-everyone"
	accounts := []string{"account-a", "account-b"}
	ids := make([]string, len(accounts))
	var workers sync.WaitGroup
	for worker, accountName := range accounts {
		workers.Go(func() {
			writer := createGuardedAccessClient{AccessApplicationCloudflareClient: remote, reconciler: reconciler, account: &v1alpha1.CloudflareAccount{
				ObjectMeta: metav1.ObjectMeta{Name: accountName},
				Spec:       v1alpha1.CloudflareAccountSpec{AccountID: "0123456789abcdef0123456789abcdef"},
			}}
			policy, err := ensureBypassPolicy(context.Background(), writer, name)
			if err != nil {
				t.Error(err)
				return
			}
			ids[worker] = policy.ID
		})
	}
	workers.Wait()
	if remote.creates != 1 {
		t.Fatalf("concurrent ensures created %d bypass policies, want 1", remote.creates)
	}
	if ids[0] != ids[1] {
		t.Fatalf("concurrent ensures returned different bypass policies: %v", ids)
	}
}

// An existing bypass policy is found without the account identity lock, so a
// bypass-carrying pass never waits on a peer's identity write; a missing one
// is created only holding that lock.
func TestAccessApplicationBypassPolicyFoundWithoutAccountIdentityLock(t *testing.T) {
	const name = "flareway/cluster-uid/bypass-everyone"
	const accountID = "0123456789abcdef0123456789abcdef"
	remote := &racyBypassPolicyRemote{fakeAccessApplicationCloudflare: newFakeAccessApplicationCloudflare(), policies: map[string]flarecloudflare.AccessPolicy{
		name: {ID: "existing", Name: name, Decision: "Bypass"},
	}}
	reconciler := &AccessApplicationReconciler{}
	writer := createGuardedAccessClient{AccessApplicationCloudflareClient: remote, reconciler: reconciler, account: &v1alpha1.CloudflareAccount{
		Spec: v1alpha1.CloudflareAccountSpec{AccountID: accountID},
	}}
	held := make(chan struct{})
	release := make(chan struct{})
	holder := make(chan error, 1)
	go func() {
		holder <- reconciler.identityLocks.hold(context.Background(), accountID, func(context.Context) error {
			close(held)
			<-release
			return nil
		})
	}()
	<-held
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	policy, err := ensureBypassPolicy(ctx, writer, name)
	cancel()
	if err != nil || policy.ID != "existing" {
		t.Fatalf("ensure while a peer holds the identity lock = %#v, %v; want the existing policy without waiting", policy, err)
	}

	const missing = "flareway/cluster-uid/missing-bypass"
	ensured := make(chan error, 1)
	go func() {
		_, err := ensureBypassPolicy(context.Background(), writer, missing)
		ensured <- err
	}()
	select {
	case err := <-ensured:
		t.Fatalf("a missing bypass policy was ensured without the identity lock: %v", err)
	case <-time.After(50 * time.Millisecond):
	}
	close(release)
	if err := <-ensured; err != nil {
		t.Fatal(err)
	}
	if err := <-holder; err != nil {
		t.Fatal(err)
	}
	if remote.creates != 1 {
		t.Fatalf("creates = %d, want exactly one create of the missing policy", remote.creates)
	}
}

// A worker waiting for an account's identity lock gives up when its context
// ends and requeues without running its write; other accounts never wait.
func TestAccountIdentityLockWaitRespectsCancellation(t *testing.T) {
	var locks accountIdentityLocks
	held := make(chan struct{})
	release := make(chan struct{})
	holder := make(chan error, 1)
	go func() {
		holder <- locks.hold(context.Background(), "account", func(context.Context) error {
			close(held)
			<-release
			return nil
		})
	}()
	<-held

	if err := locks.hold(context.Background(), "other-account", func(context.Context) error { return nil }); err != nil {
		t.Fatalf("another account waited on a held lock: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(20*time.Millisecond, cancel)
	ran := false
	err := locks.hold(ctx, "account", func(context.Context) error {
		ran = true
		return nil
	})
	var requeue *accessRequeueError
	if !errors.As(err, &requeue) || !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled wait = %v, want an accessRequeueError wrapping context.Canceled", err)
	}
	if ran {
		t.Fatal("a cancelled wait ran its write")
	}
	close(release)
	if err := <-holder; err != nil {
		t.Fatal(err)
	}
	if err := locks.hold(context.Background(), "account", func(context.Context) error { return nil }); err != nil {
		t.Fatalf("the lock stayed held after its holder returned: %v", err)
	}
}

// A hold runs under a bounded context, so a write stalled on an unanswered
// Cloudflare response ends at the deadline and releases the lock to the
// worker waiting behind it.
func TestAccountIdentityLockHoldDeadlineReleases(t *testing.T) {
	locks := accountIdentityLocks{timeout: 100 * time.Millisecond}
	held := make(chan struct{})
	holder := make(chan error, 1)
	go func() {
		holder <- locks.hold(context.Background(), "account", func(ctx context.Context) error {
			close(held)
			<-ctx.Done()
			return ctx.Err()
		})
	}()
	<-held
	time.Sleep(60 * time.Millisecond)
	ran := false
	if err := locks.hold(context.Background(), "account", func(ctx context.Context) error {
		ran = true
		if !holdsAccountIdentity(ctx, "account") {
			t.Error("the write ran without the hold marker")
		}
		// Nested identity writes of the same account reuse the hold.
		return locks.hold(ctx, "account", func(context.Context) error { return nil })
	}); err != nil {
		t.Fatalf("waiter behind a stalled holder: %v", err)
	}
	if !ran {
		t.Fatal("the waiter never ran its write")
	}
	if err := <-holder; !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("stalled holder = %v, want context.DeadlineExceeded", err)
	}
}

// A guarded create outside the account identity lock is refused before any
// remote call: its fresh read and write would not be serialized with peers.
func TestAccessApplicationGuardedCreateRequiresAccountIdentityLock(t *testing.T) {
	remote := newFakeAccessApplicationCloudflare()
	writer := createGuardedAccessClient{
		AccessApplicationCloudflareClient: remote, reconciler: &AccessApplicationReconciler{},
		account: &v1alpha1.CloudflareAccount{Spec: v1alpha1.CloudflareAccountSpec{AccountID: "0123456789abcdef0123456789abcdef"}},
	}
	if _, err := writer.CreateAccessApplication(context.Background(), flarecloudflare.AccessScope{}, flarecloudflare.AccessApplicationInput{Name: "app"}); err == nil {
		t.Fatal("a guarded create outside the identity lock was not refused")
	}
	if calls := remote.Calls(); len(calls) != 0 {
		t.Fatalf("a refused create reached Cloudflare: %v", calls)
	}
}

// convergeGatewayAccessWorld drives newGatewayAccessWorld to Programmed=True
// with a published AUD handoff and returns the converged application.
func convergeGatewayAccessWorld(t *testing.T, world *accessFreshnessWorld, tunnelKey types.NamespacedName) v1alpha1.AccessApplication {
	t.Helper()
	var protectionDomain string
	for attempt := 0; attempt < 5 && protectionDomain == ""; attempt++ {
		world.pass(t, "bootstrap")
		if dataPlanes := world.stored(t).Status.DataPlanes; len(dataPlanes) > 0 {
			protectionDomain = dataPlanes[0].ProtectionDomain
		}
	}
	if protectionDomain == "" {
		t.Fatalf("the application never compiled a data plane: %+v", world.stored(t).Status)
	}
	setForwarding(t, world, tunnelKey, protectionDomain, true)
	for attempt := 0; attempt < 5 && programmedStatus(t, world) != metav1.ConditionTrue; attempt++ {
		world.now = world.now.Add(time.Second)
		world.pass(t, "converge")
	}
	if programmedStatus(t, world) != metav1.ConditionTrue {
		t.Fatalf("fixture never reached Programmed=True: %+v", world.stored(t).Status.Conditions)
	}
	return world.stored(t)
}

// A programmed application creates its own remote application only after the
// bound one vanished, perhaps deleted out of band to cut access. A 409 on that
// create must fail closed like every other parent failure: the revocation
// latch is set and the AUD handoff withdrawn, so tokens issued for the
// vanished application stop passing.
func TestAccessApplicationParentCreateConflictFailsClosed(t *testing.T) {
	world, tunnelKey := newGatewayAccessWorld(t)
	converged := convergeGatewayAccessWorld(t, world, tunnelKey)
	gatewayKey := types.NamespacedName{Namespace: "tenant", Name: "gateway"}
	handoffKey := types.NamespacedName{Namespace: accessApplicationAUDNamespace, Name: accessAUDSecretName(&converged, gatewayKey)}
	if err := world.kube.Get(context.Background(), handoffKey, &corev1.Secret{}); err != nil {
		t.Fatalf("converged application did not publish its AUD handoff: %v", err)
	}

	world.remote.mu.Lock()
	delete(world.remote.applications, converged.Status.ApplicationID)
	world.remote.mu.Unlock()
	world.remote.Fail("Create:"+converged.Spec.Application.Name, cloudflareAPIError(http.StatusConflict))
	world.now = world.now.Add(world.reconciler.Freshness.TTL(freshness.GradeAuthz) + time.Second)

	calls, _ := world.pass(t, "parent create conflict")
	if !slices.Contains(calls, "Create:"+converged.Spec.Application.Name) {
		t.Fatalf("the pass did not reach the remote create: %v", calls)
	}
	stored := world.stored(t)
	if _, latched := stored.Annotations[accessApplicationRevocationAnnotation]; !latched {
		t.Fatal("a parent create conflict on a programmed application did not latch revocation")
	}
	if err := world.kube.Get(context.Background(), handoffKey, &corev1.Secret{}); !apierrors.IsNotFound(err) {
		t.Fatalf("a parent create conflict kept the AUD handoff: err=%v", err)
	}
}

// newBypassAccessWorld is newGatewayAccessWorld with the application guarding
// one HTTPRoute rule that covers the whole host, and a grant that allows a
// public carve-out on that host.
func newBypassAccessWorld(t *testing.T) (*accessFreshnessWorld, types.NamespacedName) {
	t.Helper()
	scheme := claimRaceScheme(t)
	start := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	objects := claimRaceObjects()
	for _, object := range objects {
		if account, ok := object.(*v1alpha1.CloudflareAccount); ok {
			account.Spec.Grants[0].UnprotectedHostnames = []string{"app.example.test"}
		}
	}
	port := gatewayv1.PortNumber(8080)
	section := gatewayv1.SectionName("public")
	dashboard := gatewayv1.SectionName("dashboard")
	root := gatewayv1.HTTPPathMatch{Type: new(gatewayv1.PathMatchPathPrefix), Value: new("/")}
	application := claimRaceApplication("app", "app-uid", start, v1alpha1.AccessApplicationTypeSelfHosted)
	application.Spec.TargetRefs = []gatewayv1.LocalPolicyTargetReferenceWithSectionName{{
		LocalPolicyTargetReference: gatewayv1.LocalPolicyTargetReference{Group: gatewayv1.GroupName, Kind: "HTTPRoute", Name: "routes"},
		SectionName:                &dashboard,
	}}
	objects = append(objects, application,
		&corev1.Service{
			ObjectMeta: metav1.ObjectMeta{Name: "backend", Namespace: "tenant"},
			Spec:       corev1.ServiceSpec{Ports: []corev1.ServicePort{{Name: "http", Port: 8080}}, Selector: map[string]string{"app": "backend"}},
		},
		&gatewayv1.HTTPRoute{
			ObjectMeta: metav1.ObjectMeta{Name: "routes", Namespace: "tenant"},
			Spec: gatewayv1.HTTPRouteSpec{
				CommonRouteSpec: gatewayv1.CommonRouteSpec{ParentRefs: []gatewayv1.ParentReference{{Name: "gateway", SectionName: &section}}},
				Hostnames:       []gatewayv1.Hostname{"app.example.test"},
				Rules: []gatewayv1.HTTPRouteRule{{
					Name:        &dashboard,
					Matches:     []gatewayv1.HTTPRouteMatch{{Path: &root}},
					BackendRefs: []gatewayv1.HTTPBackendRef{{BackendRef: gatewayv1.BackendRef{BackendObjectReference: gatewayv1.BackendObjectReference{Name: "backend", Port: &port}}}},
				}},
			},
		},
	)
	kube := accessApplicationTestClientBuilder(scheme).
		WithStatusSubresource(&v1alpha1.AccessApplication{}, &v1alpha1.CloudflareTunnel{}).
		WithObjects(objects...).
		Build()
	remote := newFakeAccessApplicationCloudflare()
	remote.SetPolicy(flarecloudflare.AccessPolicy{ID: accessFreshnessPolicyA, Name: "a", Decision: "Allow"})
	world := &accessFreshnessWorld{
		kube: kube, remote: remote, counter: &statusWriteCounter{}, now: start,
		request: ctrl.Request{NamespacedName: client.ObjectKeyFromObject(application)},
	}
	world.reconciler = &AccessApplicationReconciler{
		Client: kube, APIReader: kube, Scheme: scheme, OperatorNamespace: accessApplicationAUDNamespace,
		NewCloudflareClient: func(string, string) (flarecloudflare.AccessAPI, error) { return remote, nil },
		Now:                 func() time.Time { return world.now },
		Freshness:           freshness.DefaultPolicy(),
		Invalidator:         freshness.NewLatch(),
	}
	return world, types.NamespacedName{Namespace: "tenant", Name: "tunnel"}
}

// A bypass child is created for a programmed parent whose own remote
// application is bound and live. Child names derive from the parent name,
// hostname, and path, so a 409 on that create is not a race between two
// applications of this cluster: it fails closed like every other remote
// failure, latching revocation and withdrawing the AUD handoff.
func TestAccessApplicationBypassChildCreateConflictFailsClosed(t *testing.T) {
	world, tunnelKey := newBypassAccessWorld(t)
	converged := convergeGatewayAccessWorld(t, world, tunnelKey)
	gatewayKey := types.NamespacedName{Namespace: "tenant", Name: "gateway"}
	handoffKey := types.NamespacedName{Namespace: accessApplicationAUDNamespace, Name: accessAUDSecretName(&converged, gatewayKey)}
	if err := world.kube.Get(context.Background(), handoffKey, &corev1.Secret{}); err != nil {
		t.Fatalf("converged application did not publish its AUD handoff: %v", err)
	}
	if len(converged.Status.BypassApplications) != 0 {
		t.Fatalf("fixture started with bypass children: %+v", converged.Status.BypassApplications)
	}

	// The route gains a public path under the protected host, so the parent
	// needs a bypass child, and a concurrent writer already holds its name.
	var route gatewayv1.HTTPRoute
	if err := world.kube.Get(context.Background(), types.NamespacedName{Namespace: "tenant", Name: "routes"}, &route); err != nil {
		t.Fatal(err)
	}
	public := gatewayv1.SectionName("public")
	v1 := gatewayv1.HTTPPathMatch{Type: new(gatewayv1.PathMatchPathPrefix), Value: new("/v1")}
	route.Spec.Rules = append(route.Spec.Rules, gatewayv1.HTTPRouteRule{
		Name: &public, Matches: []gatewayv1.HTTPRouteMatch{{Path: &v1}}, BackendRefs: route.Spec.Rules[0].BackendRefs,
	})
	if err := world.kube.Update(context.Background(), &route); err != nil {
		t.Fatal(err)
	}
	childName := bypassChildApplicationName(converged.Spec.Application.Name, "app.example.test", "/v1")
	world.remote.Fail("Create:"+childName, cloudflareAPIError(http.StatusConflict))
	world.now = world.now.Add(time.Second)

	calls, _ := world.pass(t, "bypass child create conflict")
	if !slices.Contains(calls, "Create:"+childName) {
		t.Fatalf("the pass did not reach the bypass child create: %v", calls)
	}
	if slices.Contains(calls, "Create:"+converged.Spec.Application.Name) {
		t.Fatalf("the parent was recreated although its remote application is bound: %v", calls)
	}
	stored := world.stored(t)
	if _, latched := stored.Annotations[accessApplicationRevocationAnnotation]; !latched {
		t.Fatal("a bypass child create conflict did not latch revocation")
	}
	if err := world.kube.Get(context.Background(), handoffKey, &corev1.Secret{}); !apierrors.IsNotFound(err) {
		t.Fatalf("a bypass child create conflict kept the AUD handoff: err=%v", err)
	}
}

func TestMapApplicationToClaimPeers(t *testing.T) {
	scheme := claimRaceScheme(t)
	gatewayTarget := func(name string) []gatewayv1.LocalPolicyTargetReferenceWithSectionName {
		return []gatewayv1.LocalPolicyTargetReferenceWithSectionName{{LocalPolicyTargetReference: gatewayv1.LocalPolicyTargetReference{
			Group: gatewayv1.GroupName, Kind: "Gateway", Name: gatewayv1.ObjectName(name),
		}}}
	}
	routeTarget := func(name string) []gatewayv1.LocalPolicyTargetReferenceWithSectionName {
		return []gatewayv1.LocalPolicyTargetReferenceWithSectionName{{LocalPolicyTargetReference: gatewayv1.LocalPolicyTargetReference{
			Group: gatewayv1.GroupName, Kind: "HTTPRoute", Name: gatewayv1.ObjectName(name),
		}}}
	}
	application := func(namespace, name string, targets []gatewayv1.LocalPolicyTargetReferenceWithSectionName) *v1alpha1.AccessApplication {
		return &v1alpha1.AccessApplication{
			ObjectMeta: metav1.ObjectMeta{Namespace: namespace, Name: name},
			Spec:       v1alpha1.AccessApplicationSpec{TargetRefs: targets},
		}
	}
	route := func(name, gateway string) *gatewayv1.HTTPRoute {
		return &gatewayv1.HTTPRoute{
			ObjectMeta: metav1.ObjectMeta{Namespace: "tenant", Name: name},
			Spec: gatewayv1.HTTPRouteSpec{CommonRouteSpec: gatewayv1.CommonRouteSpec{
				ParentRefs: []gatewayv1.ParentReference{{Name: gatewayv1.ObjectName(gateway)}},
			}},
		}
	}
	onGateway := application("tenant", "on-gateway", gatewayTarget("gateway"))
	onRoute := application("tenant", "on-route", routeTarget("routes"))
	alsoOnGateway := application("tenant", "also-on-gateway", gatewayTarget("gateway"))
	kube := fakeclientBuilderWithTargetIndex(scheme).WithObjects(
		route("routes", "gateway"),
		route("elsewhere", "other"),
		onGateway, onRoute, alsoOnGateway,
		application("tenant", "other-gateway", gatewayTarget("other")),
		application("tenant", "other-route", routeTarget("elsewhere")),
		application("neighbor", "same-gateway-name", gatewayTarget("gateway")),
	).Build()
	reconciler := &AccessApplicationReconciler{Client: kube}

	for _, tc := range []struct {
		changed *v1alpha1.AccessApplication
		want    []string
	}{
		{changed: onGateway, want: []string{"tenant/also-on-gateway", "tenant/on-route"}},
		{changed: onRoute, want: []string{"tenant/also-on-gateway", "tenant/on-gateway"}},
	} {
		t.Run(tc.changed.Name, func(t *testing.T) {
			var got []string
			for _, request := range reconciler.mapApplicationToClaimPeers(context.Background(), tc.changed) {
				got = append(got, request.String())
			}
			if !slices.Equal(got, tc.want) {
				t.Fatalf("peers of %s = %v, want %v", tc.changed.Name, got, tc.want)
			}
		})
	}
}

func fakeclientBuilderWithTargetIndex(scheme *runtime.Scheme) *fakeclient.ClientBuilder {
	return accessApplicationTestClientBuilder(scheme).WithIndex(&v1alpha1.AccessApplication{}, accessApplicationTargetIndex, func(object client.Object) []string {
		return accessApplicationIndexTargetKeys(object.(*v1alpha1.AccessApplication))
	})
}

var _ = ginkgo.Describe("AccessApplication concurrent hostname claims", func() {
	ginkgo.BeforeEach(func() {
		// The shared Cloudflare fakes keep whatever an earlier spec in this
		// process left there; the CloudflareAccount reconciler derives the
		// account's status from them.
		ensureSystemNamespace("kube-system")
		ensureSystemNamespace(accessApplicationAUDNamespace)
		testAccessCloudflare.Reset()
		testTunnelCloudflare.Reset()
		testAccountCloudflare.reset()
	})

	ginkgo.It("creates one remote application when two applications claim one hostname at once", func() {
		fixture := newAccessFixture("claim-race", false, false)
		// Both applications wait on a route that does not exist yet, then
		// claim its hostname in the same instant when it appears.
		fixture.application.Spec.TargetRefs = []gatewayv1.LocalPolicyTargetReferenceWithSectionName{{
			LocalPolicyTargetReference: gatewayv1.LocalPolicyTargetReference{Group: gatewayv1.GroupName, Kind: "HTTPRoute", Name: "claim-route"},
		}}
		fixture.create()
		// The waiting reason below is only meaningful once the account the
		// applications use is accepted with valid credentials and its grant
		// reaches their namespace, as read from the API server.
		gomega.Eventually(func(g gomega.Gomega) {
			var account v1alpha1.CloudflareAccount
			g.Expect(testAPIReader.Get(testContext, types.NamespacedName{Name: fixture.account}, &account)).To(gomega.Succeed())
			g.Expect(gatewaystatus.ConditionTrue(account.Status.Conditions, v1alpha1.CloudflareAccountConditionAccepted)).To(gomega.BeTrue())
			g.Expect(gatewaystatus.ConditionTrue(account.Status.Conditions, v1alpha1.CloudflareAccountConditionCredentialsValid)).To(gomega.BeTrue())
			g.Expect(account.Status.Verified.Zones).To(gomega.ContainElement(gomega.HaveField("Name", "example.test")))
			var namespace corev1.Namespace
			g.Expect(testAPIReader.Get(testContext, types.NamespacedName{Name: fixture.namespace}, &namespace)).To(gomega.Succeed())
			g.Expect(authz.Evaluate(&account, &namespace, authz.Request{}).Allowed).To(gomega.BeTrue())
		}).WithTimeout(15 * time.Second).WithPolling(100 * time.Millisecond).Should(gomega.Succeed())
		second := fixture.application.DeepCopy()
		second.ResourceVersion = ""
		second.UID = ""
		second.Name = "access-second"
		second.Spec.Application.Name = fixture.remoteName() + "-second"
		gomega.Expect(testClient.Create(testContext, second)).To(gomega.Succeed())
		secondKey := client.ObjectKeyFromObject(second)

		waitingForRoute := func(key types.NamespacedName) func(gomega.Gomega) {
			return func(g gomega.Gomega) {
				var application v1alpha1.AccessApplication
				g.Expect(testAPIReader.Get(testContext, key, &application)).To(gomega.Succeed())
				accepted := findCondition(application.Status.Conditions, accessApplicationConditionAccepted)
				g.Expect(accepted).NotTo(gomega.BeNil())
				g.Expect(accepted.Reason).To(gomega.Equal("TargetNotFound"), accepted.Message)
			}
		}
		gomega.Eventually(waitingForRoute(fixture.applicationKey)).WithTimeout(15 * time.Second).WithPolling(100 * time.Millisecond).Should(gomega.Succeed())
		gomega.Eventually(waitingForRoute(secondKey)).WithTimeout(15 * time.Second).WithPolling(100 * time.Millisecond).Should(gomega.Succeed())

		port := gatewayv1.PortNumber(8080)
		section := gatewayv1.SectionName("public")
		gomega.Expect(testClient.Create(testContext, &corev1.Service{
			ObjectMeta: metav1.ObjectMeta{Name: "backend", Namespace: fixture.namespace},
			Spec:       corev1.ServiceSpec{Ports: []corev1.ServicePort{{Name: "http", Port: 8080}}, Selector: map[string]string{"app": "backend"}},
		})).To(gomega.Succeed())
		gomega.Expect(testClient.Create(testContext, &gatewayv1.HTTPRoute{
			ObjectMeta: metav1.ObjectMeta{Name: "claim-route", Namespace: fixture.namespace},
			Spec: gatewayv1.HTTPRouteSpec{
				CommonRouteSpec: gatewayv1.CommonRouteSpec{ParentRefs: []gatewayv1.ParentReference{{Name: gatewayv1.ObjectName(fixture.gatewayKey.Name), SectionName: &section}}},
				Hostnames:       []gatewayv1.Hostname{gatewayv1.Hostname(fixture.hostname)},
				Rules: []gatewayv1.HTTPRouteRule{{BackendRefs: []gatewayv1.HTTPBackendRef{{BackendRef: gatewayv1.BackendRef{
					BackendObjectReference: gatewayv1.BackendObjectReference{Name: "backend", Port: &port},
				}}}}},
			},
		})).To(gomega.Succeed())

		gomega.Eventually(func(g gomega.Gomega) {
			var winner, loser v1alpha1.AccessApplication
			g.Expect(testClient.Get(testContext, fixture.applicationKey, &winner)).To(gomega.Succeed())
			g.Expect(winner.Status.ApplicationID).NotTo(gomega.BeEmpty())
			g.Expect(testClient.Get(testContext, secondKey, &loser)).To(gomega.Succeed())
			accepted := findCondition(loser.Status.Conditions, accessApplicationConditionAccepted)
			g.Expect(accepted).NotTo(gomega.BeNil())
			g.Expect(accepted.Status).To(gomega.Equal(metav1.ConditionFalse))
			g.Expect(accepted.Reason).To(gomega.Equal("Conflicted"))
			g.Expect(loser.Status.ApplicationID).To(gomega.BeEmpty())
		}).WithTimeout(20 * time.Second).WithPolling(200 * time.Millisecond).Should(gomega.Succeed())
		gomega.Consistently(func(g gomega.Gomega) {
			calls := testAccessCloudflare.Calls()
			g.Expect(accessCallsWithPrefix(calls, "Create:"+fixture.remoteName())).To(gomega.HaveLen(1))
			g.Expect(accessCallsWithPrefix(calls, "Create:"+second.Spec.Application.Name)).To(gomega.BeEmpty())
		}).WithTimeout(3 * time.Second).WithPolling(200 * time.Millisecond).Should(gomega.Succeed())
	})
})

// twoListenerClaimObjects is claimRaceObjects with a second Gateway listener,
// "other", on its own hostname, so an application on each listener claims a
// distinct hostname in the same Cloudflare account.
func twoListenerClaimObjects() []client.Object {
	objects := claimRaceObjects()
	other := gatewayv1.Hostname("other.example.test")
	for _, object := range objects {
		if gateway, ok := object.(*gatewayv1.Gateway); ok {
			gateway.Spec.Listeners = append(gateway.Spec.Listeners, gatewayv1.Listener{Name: "other", Protocol: gatewayv1.HTTPProtocolType, Port: 80, Hostname: &other})
		}
	}
	return objects
}

// onListener moves a claimRaceApplication onto the named listener.
func onListener(application *v1alpha1.AccessApplication, listener string) *v1alpha1.AccessApplication {
	section := gatewayv1.SectionName(listener)
	application.Spec.TargetRefs[0].SectionName = &section
	application.Finalizers = []string{v1alpha1.AccessApplicationFinalizer}
	return application
}

// reconcileConcurrently runs passes reconcile passes for every request, one
// goroutine per request, the way the controller's workers do.
func reconcileConcurrently(t *testing.T, reconciler *AccessApplicationReconciler, passes int, requests ...ctrl.Request) {
	t.Helper()
	var workers sync.WaitGroup
	for _, request := range requests {
		workers.Go(func() {
			for pass := range passes {
				if _, err := reconciler.Reconcile(context.Background(), request); err != nil {
					t.Logf("%s pass %d: %v", request.Name, pass, err)
				}
			}
		})
	}
	workers.Wait()
}

// overlappingReadRemote returns the first read of one Access application only
// once a second read of it has been served or a short window closes, so two
// unserialized read-check-write sequences on that application both act on
// its original state.
type overlappingReadRemote struct {
	*fakeAccessApplicationCloudflare
	id    string
	mu    sync.Mutex
	reads int
}

func (r *overlappingReadRemote) GetAccessApplication(ctx context.Context, scope flarecloudflare.AccessScope, id string) (flarecloudflare.AccessApplication, error) {
	application, err := r.fakeAccessApplicationCloudflare.GetAccessApplication(ctx, scope, id)
	if id != r.id {
		return application, err
	}
	r.mu.Lock()
	r.reads++
	r.mu.Unlock()
	for deadline := time.Now().Add(300 * time.Millisecond); time.Now().Before(deadline); time.Sleep(time.Millisecond) {
		r.mu.Lock()
		reads := r.reads
		r.mu.Unlock()
		if reads > 1 {
			break
		}
	}
	return application, err
}

// Two applications claiming different hostnames adopt the same remote
// application by ID at once. One worker would adopt it for the first; the
// second would then read the renamed application and fail its expectation.
// Concurrent workers must keep that outcome: exactly one application binds
// the remote ID.
func TestAccessApplicationConcurrentAdoptByIDBindsOnce(t *testing.T) {
	for _, applicationType := range []v1alpha1.AccessApplicationType{
		v1alpha1.AccessApplicationTypeSelfHosted,
		v1alpha1.AccessApplicationTypeProxyEndpoint,
	} {
		t.Run(string(applicationType), func(t *testing.T) {
			ctx := context.Background()
			scheme := claimRaceScheme(t)
			start := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
			const legacyID = "legacy-app"
			adopt := func(application *v1alpha1.AccessApplication) *v1alpha1.AccessApplication {
				application.Spec.ExternalRef = &v1alpha1.AccessApplicationExternalReference{ApplicationID: legacyID}
				application.Spec.Adoption = v1alpha1.AdoptionSpec{Mode: v1alpha1.AdoptionModeAdoptByID, Expect: v1alpha1.AdoptionExpect{Name: "legacy"}}
				return application
			}
			first := adopt(onListener(claimRaceApplication("app-a", "a-uid", start, applicationType), "public"))
			second := adopt(onListener(claimRaceApplication("app-b", "b-uid", start.Add(time.Minute), applicationType), "other"))
			kube := accessApplicationTestClientBuilder(scheme).
				WithStatusSubresource(&v1alpha1.AccessApplication{}, &v1alpha1.CloudflareTunnel{}).
				WithObjects(append(twoListenerClaimObjects(), first, second)...).
				Build()
			fake := newFakeAccessApplicationCloudflare()
			fake.SetPolicy(flarecloudflare.AccessPolicy{ID: accessFreshnessPolicyA, Name: "a", Decision: "Allow"})
			fake.Put(flarecloudflare.AccessApplication{
				ID: legacyID, AUD: "aud-legacy", Name: "legacy", Type: flarecloudflare.AccessApplicationType(applicationType), Domain: "legacy.example.test",
			})
			remote := &overlappingReadRemote{fakeAccessApplicationCloudflare: fake, id: legacyID}
			reconciler := &AccessApplicationReconciler{
				Client: kube, APIReader: kube, Scheme: scheme, OperatorNamespace: accessApplicationAUDNamespace,
				NewCloudflareClient: func(string, string) (flarecloudflare.AccessAPI, error) { return remote, nil },
				Now:                 func() time.Time { return start },
				Freshness:           freshness.DefaultPolicy(),
				Invalidator:         freshness.NewLatch(),
			}

			reconcileConcurrently(t, reconciler, 3,
				ctrl.Request{NamespacedName: client.ObjectKeyFromObject(first)},
				ctrl.Request{NamespacedName: client.ObjectKeyFromObject(second)})

			var bound []string
			for _, application := range []*v1alpha1.AccessApplication{first, second} {
				var stored v1alpha1.AccessApplication
				if err := kube.Get(ctx, client.ObjectKeyFromObject(application), &stored); err != nil {
					t.Fatal(err)
				}
				switch stored.Status.ApplicationID {
				case legacyID:
					bound = append(bound, stored.Name)
				case "":
				default:
					t.Fatalf("%s bound unexpected remote application %q", stored.Name, stored.Status.ApplicationID)
				}
			}
			if len(bound) != 1 {
				t.Fatalf("applications binding remote application %q = %v, want exactly one", legacyID, bound)
			}
			adopted, err := fake.GetAccessApplication(ctx, flarecloudflare.AccessScope{}, legacyID)
			if err != nil {
				t.Fatal(err)
			}
			if want := "tenant/" + bound[0]; adopted.Name != want {
				t.Fatalf("remote application name = %q, want the binding application's %q", adopted.Name, want)
			}
		})
	}
}

// identityEventLog orders the identity steps of concurrent passes.
type identityEventLog struct {
	mu     sync.Mutex
	events []string
}

func (l *identityEventLog) add(event string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.events = append(l.events, event)
}

func (l *identityEventLog) snapshot() []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return slices.Clone(l.events)
}

// interleavingCreateRemote holds each create until another application's
// create intent is logged or a short window closes, so an unserialized peer
// can write its intent between an intent and the create that follows it.
type interleavingCreateRemote struct {
	*fakeAccessApplicationCloudflare
	log *identityEventLog
}

func (r *interleavingCreateRemote) CreateAccessApplication(ctx context.Context, scope flarecloudflare.AccessScope, input flarecloudflare.AccessApplicationInput) (flarecloudflare.AccessApplicationCreateResult, error) {
	for deadline := time.Now().Add(300 * time.Millisecond); time.Now().Before(deadline); time.Sleep(time.Millisecond) {
		if slices.ContainsFunc(r.log.snapshot(), func(event string) bool {
			return strings.HasPrefix(event, "intent:") && event != "intent:"+input.Name
		}) {
			break
		}
	}
	created, err := r.fakeAccessApplicationCloudflare.CreateAccessApplication(ctx, scope, input)
	r.log.add("create:" + input.Name)
	return created, err
}

// Two ProxyEndpoint applications on different hostnames of one account create
// at once. Each create re-decides its claim, writes its create intent, and
// dispatches inside one hold of the account's identity lock, so no peer step
// can fall between a pass's intent and its dispatch.
func TestAccessApplicationProxyEndpointCreatesSerializedPerAccount(t *testing.T) {
	scheme := claimRaceScheme(t)
	start := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	first := onListener(claimRaceApplication("app-a", "a-uid", start, v1alpha1.AccessApplicationTypeProxyEndpoint), "public")
	second := onListener(claimRaceApplication("app-b", "b-uid", start.Add(time.Minute), v1alpha1.AccessApplicationTypeProxyEndpoint), "other")
	intentNames := map[string]string{
		proxyEndpointCheckpointName(first.UID):  first.Spec.Application.Name,
		proxyEndpointCheckpointName(second.UID): second.Spec.Application.Name,
	}
	log := &identityEventLog{}
	live := accessApplicationTestClientBuilder(scheme).
		WithStatusSubresource(&v1alpha1.AccessApplication{}, &v1alpha1.CloudflareTunnel{}).
		WithObjects(append(twoListenerClaimObjects(), first, second)...).
		Build()
	kube := interceptor.NewClient(live, interceptor.Funcs{
		Create: func(ctx context.Context, kube client.WithWatch, object client.Object, options ...client.CreateOption) error {
			if err := kube.Create(ctx, object, options...); err != nil {
				return err
			}
			if name, ok := intentNames[object.GetName()]; ok {
				if _, secret := object.(*corev1.Secret); secret {
					log.add("intent:" + name)
				}
			}
			return nil
		},
	})
	fake := newFakeAccessApplicationCloudflare()
	fake.SetPolicy(flarecloudflare.AccessPolicy{ID: accessFreshnessPolicyA, Name: "a", Decision: "Allow"})
	remote := &interleavingCreateRemote{fakeAccessApplicationCloudflare: fake, log: log}
	reconciler := &AccessApplicationReconciler{
		Client: kube, APIReader: live, Scheme: scheme, OperatorNamespace: accessApplicationAUDNamespace,
		NewCloudflareClient: func(string, string) (flarecloudflare.AccessAPI, error) { return remote, nil },
		Now:                 func() time.Time { return start },
		Freshness:           freshness.DefaultPolicy(),
		Invalidator:         freshness.NewLatch(),
	}

	reconcileConcurrently(t, reconciler, 3,
		ctrl.Request{NamespacedName: client.ObjectKeyFromObject(first)},
		ctrl.Request{NamespacedName: client.ObjectKeyFromObject(second)})

	events := log.snapshot()
	creates := 0
	for index, event := range events {
		name, isCreate := strings.CutPrefix(event, "create:")
		if !isCreate {
			continue
		}
		creates++
		if index == 0 || events[index-1] != "intent:"+name {
			t.Fatalf("create of %s did not directly follow its own intent: %v", name, events)
		}
	}
	if creates != 2 {
		t.Fatalf("ProxyEndpoint creates = %d, want 2: %v", creates, events)
	}
}

// The create guard binds the write to the Cloudflare account the remote
// client was built with. When the live CloudflareAccount names a different
// Cloudflare account than the one the pass built its client for, the create
// is withheld: the next pass builds its client for the current account.
func TestAccessApplicationCreateWithheldWhenLiveAccountDiffersFromClient(t *testing.T) {
	ctx := context.Background()
	scheme := claimRaceScheme(t)
	start := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	application := claimRaceApplication("app", "app-uid", start, v1alpha1.AccessApplicationTypeSelfHosted)
	application.Finalizers = []string{v1alpha1.AccessApplicationFinalizer}
	live := accessApplicationTestClientBuilder(scheme).
		WithStatusSubresource(&v1alpha1.AccessApplication{}, &v1alpha1.CloudflareTunnel{}).
		WithObjects(append(claimRaceObjects(), application)...).
		Build()
	const staleAccountID = "fedcba9876543210fedcba9876543210"
	// The cache the pass starts from still holds the account's previous
	// Cloudflare account ID.
	stale := interceptor.NewClient(live, interceptor.Funcs{
		Get: func(ctx context.Context, kube client.WithWatch, key client.ObjectKey, object client.Object, options ...client.GetOption) error {
			if err := kube.Get(ctx, key, object, options...); err != nil {
				return err
			}
			if account, ok := object.(*v1alpha1.CloudflareAccount); ok {
				account.Spec.AccountID = staleAccountID
			}
			return nil
		},
	})
	remote := newFakeAccessApplicationCloudflare()
	remote.SetPolicy(flarecloudflare.AccessPolicy{ID: accessFreshnessPolicyA, Name: "a", Decision: "Allow"})
	var clientAccounts []string
	reconciler := &AccessApplicationReconciler{
		Client: stale, APIReader: live, Scheme: scheme, OperatorNamespace: accessApplicationAUDNamespace,
		NewCloudflareClient: func(_ string, accountID string) (flarecloudflare.AccessAPI, error) {
			clientAccounts = append(clientAccounts, accountID)
			return remote, nil
		},
		Now:         func() time.Time { return start },
		Freshness:   freshness.DefaultPolicy(),
		Invalidator: freshness.NewLatch(),
	}
	request := ctrl.Request{NamespacedName: client.ObjectKeyFromObject(application)}
	for pass := range 3 {
		if _, err := reconciler.Reconcile(ctx, request); err != nil {
			t.Fatalf("pass %d: %v", pass, err)
		}
	}

	if !slices.Contains(clientAccounts, staleAccountID) {
		t.Fatalf("fixture built no client for the stale account: %v", clientAccounts)
	}
	if creates := accessCallsWithPrefix(remote.Calls(), "Create:"); len(creates) != 0 {
		t.Fatalf("a client built for account %s created %v although the live account is another", staleAccountID, creates)
	}
	var stored v1alpha1.AccessApplication
	if err := live.Get(ctx, request.NamespacedName, &stored); err != nil {
		t.Fatal(err)
	}
	if stored.Status.ApplicationID != "" {
		t.Fatalf("status.applicationId = %q, want empty", stored.Status.ApplicationID)
	}
}

// A bypass child create the live claim check withholds sent nothing and must
// not be rescued by the owned-child fallback lookup: that lookup could find
// an owned child the first listing missed and carry the rejected pass on to
// handoff publication. The withheld create is returned before the lookup.
func TestAccessApplicationBypassChildCreateWithheldSkipsFallbackLookup(t *testing.T) {
	world, tunnelKey := newBypassAccessWorld(t)
	converge := convergeGatewayAccessWorld(t, world, tunnelKey)
	var route gatewayv1.HTTPRoute
	if err := world.kube.Get(context.Background(), types.NamespacedName{Namespace: "tenant", Name: "routes"}, &route); err != nil {
		t.Fatal(err)
	}
	public := gatewayv1.SectionName("public")
	v1 := gatewayv1.HTTPPathMatch{Type: new(gatewayv1.PathMatchPathPrefix), Value: new("/v1")}
	route.Spec.Rules = append(route.Spec.Rules, gatewayv1.HTTPRouteRule{
		Name: &public, Matches: []gatewayv1.HTTPRouteMatch{{Path: &v1}}, BackendRefs: route.Spec.Rules[0].BackendRefs,
	})
	if err := world.kube.Update(context.Background(), &route); err != nil {
		t.Fatal(err)
	}
	// The live listing shows the application one generation past the one
	// the pass compiled, so the child create is withheld.
	world.reconciler.APIReader = interceptor.NewClient(world.kube.(client.WithWatch), interceptor.Funcs{
		List: func(ctx context.Context, kube client.WithWatch, list client.ObjectList, options ...client.ListOption) error {
			if err := kube.List(ctx, list, options...); err != nil {
				return err
			}
			if applications, ok := list.(*v1alpha1.AccessApplicationList); ok {
				for index := range applications.Items {
					applications.Items[index].Generation++
				}
				world.remote.mu.Lock()
				world.remote.calls = append(world.remote.calls, "LiveClaimListing")
				world.remote.mu.Unlock()
			}
			return nil
		},
	})
	childName := bypassChildApplicationName(converge.Spec.Application.Name, "app.example.test", "/v1")
	world.now = world.now.Add(time.Second)

	calls, _ := world.pass(t, "withheld bypass child create")
	last := -1
	for index, call := range calls {
		if call == "LiveClaimListing" {
			last = index
		}
	}
	if last < 0 {
		t.Fatalf("the pass never re-decided the bypass child create: %v", calls)
	}
	if slices.Contains(calls[last+1:], "List") {
		t.Fatalf("a withheld bypass child create ran the owned-child fallback lookup: %v", calls)
	}
	if creates := accessCallsWithPrefix(calls, "Create:"+childName); len(creates) != 0 {
		t.Fatalf("a withheld bypass child create was sent: %v", calls)
	}
	if stored := world.stored(t); len(stored.Status.BypassApplications) != 0 {
		t.Fatalf("a withheld bypass child create recorded children: %+v", stored.Status.BypassApplications)
	}
}

// A ProxyEndpoint create re-decides its claim again after the baseline
// listing and intent write, right before dispatch. When the application
// changed during that I/O the POST is withheld and the intent it staged, which
// belongs to no dispatched POST, is removed so no later pass can recover it
// against another application's endpoint.
func TestAccessApplicationProxyEndpointCreateRecheckedAfterIntent(t *testing.T) {
	ctx := context.Background()
	scheme := claimRaceScheme(t)
	start := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	application := claimRaceApplication("app", "app-uid", start, v1alpha1.AccessApplicationTypeProxyEndpoint)
	application.Finalizers = []string{v1alpha1.AccessApplicationFinalizer}
	live := accessApplicationTestClientBuilder(scheme).
		WithStatusSubresource(&v1alpha1.AccessApplication{}, &v1alpha1.CloudflareTunnel{}).
		WithObjects(append(claimRaceObjects(), application)...).
		Build()
	var mu sync.Mutex
	intents := 0
	kube := interceptor.NewClient(live, interceptor.Funcs{
		Create: func(ctx context.Context, kube client.WithWatch, object client.Object, options ...client.CreateOption) error {
			if err := kube.Create(ctx, object, options...); err != nil {
				return err
			}
			if _, ok := object.(*corev1.Secret); ok && object.GetName() == proxyEndpointCheckpointName(application.UID) {
				mu.Lock()
				intents++
				mu.Unlock()
			}
			return nil
		},
	})
	// Once an intent is written the live listing shows the application one
	// generation past the one the pass compiled.
	apiReader := interceptor.NewClient(live, interceptor.Funcs{
		List: func(ctx context.Context, kube client.WithWatch, list client.ObjectList, options ...client.ListOption) error {
			if err := kube.List(ctx, list, options...); err != nil {
				return err
			}
			mu.Lock()
			changed := intents > 0
			mu.Unlock()
			if applications, ok := list.(*v1alpha1.AccessApplicationList); ok && changed {
				for index := range applications.Items {
					applications.Items[index].Generation++
				}
			}
			return nil
		},
	})
	remote := newFakeAccessApplicationCloudflare()
	remote.SetPolicy(flarecloudflare.AccessPolicy{ID: accessFreshnessPolicyA, Name: "a", Decision: "Allow"})
	reconciler := &AccessApplicationReconciler{
		Client: kube, APIReader: apiReader, Scheme: scheme, OperatorNamespace: accessApplicationAUDNamespace,
		NewCloudflareClient: func(string, string) (flarecloudflare.AccessAPI, error) { return remote, nil },
		Now:                 func() time.Time { return start },
		Freshness:           freshness.DefaultPolicy(),
		Invalidator:         freshness.NewLatch(),
	}
	request := ctrl.Request{NamespacedName: client.ObjectKeyFromObject(application)}
	for pass := range 3 {
		if _, err := reconciler.Reconcile(ctx, request); err != nil {
			t.Fatalf("pass %d: %v", pass, err)
		}
	}

	if intents != 1 {
		t.Fatalf("ProxyEndpoint create intents written = %d, want 1", intents)
	}
	if creates := accessCallsWithPrefix(remote.Calls(), "Create:"); len(creates) != 0 {
		t.Fatalf("a ProxyEndpoint create was dispatched for a superseded generation: %v", creates)
	}
	checkpoint := types.NamespacedName{Namespace: application.Namespace, Name: proxyEndpointCheckpointName(application.UID)}
	if err := live.Get(ctx, checkpoint, &corev1.Secret{}); !apierrors.IsNotFound(err) {
		t.Fatalf("the undispatched ProxyEndpoint create intent stayed: err=%v", err)
	}
}

// ctxHonoringGet fails a read once its context ends, the way a real API
// client does.
func ctxHonoringGet(ctx context.Context, kube client.WithWatch, key client.ObjectKey, object client.Object, options ...client.GetOption) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	return kube.Get(ctx, key, object, options...)
}

// A ProxyEndpoint create whose final claim check runs into the hold deadline
// sends no POST. The intent it staged must stay ineligible for ownership
// recovery even though its cleanup runs after the hold expired: a later pass,
// with a peer's endpoint now on the same domain, must not recover that
// endpoint as its own.
func TestAccessApplicationProxyEndpointUndispatchedIntentIsNotRecovered(t *testing.T) {
	ctx := context.Background()
	scheme := claimRaceScheme(t)
	start := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	application := claimRaceApplication("app", "app-uid", start, v1alpha1.AccessApplicationTypeProxyEndpoint)
	application.Finalizers = []string{v1alpha1.AccessApplicationFinalizer}
	live := accessApplicationTestClientBuilder(scheme).
		WithStatusSubresource(&v1alpha1.AccessApplication{}, &v1alpha1.CloudflareTunnel{}).
		WithObjects(append(claimRaceObjects(), application)...).
		Build()
	checkpointKey := types.NamespacedName{Namespace: application.Namespace, Name: proxyEndpointCheckpointName(application.UID)}
	var mu sync.Mutex
	stalled := false
	var domain string
	kube := interceptor.NewClient(live, interceptor.Funcs{
		Get: ctxHonoringGet,
		Create: func(ctx context.Context, kube client.WithWatch, object client.Object, options ...client.CreateOption) error {
			if err := ctx.Err(); err != nil {
				return err
			}
			if err := kube.Create(ctx, object, options...); err != nil {
				return err
			}
			if secret, ok := object.(*corev1.Secret); ok && secret.Name == checkpointKey.Name {
				var intent accessApplicationProxyCheckpoint
				if err := json.Unmarshal(secret.Data[accessApplicationProxyIdentityKey], &intent); err != nil {
					return err
				}
				mu.Lock()
				domain = intent.Domain
				mu.Unlock()
			}
			return nil
		},
		Delete: func(ctx context.Context, kube client.WithWatch, object client.Object, options ...client.DeleteOption) error {
			if err := ctx.Err(); err != nil {
				return err
			}
			return kube.Delete(ctx, object, options...)
		},
	})
	// In the first pass the final claim check stalls on the live listing
	// until the hold deadline.
	apiReader := interceptor.NewClient(live, interceptor.Funcs{
		Get: ctxHonoringGet,
		List: func(ctx context.Context, kube client.WithWatch, list client.ObjectList, options ...client.ListOption) error {
			mu.Lock()
			stall := stalled && domain != ""
			mu.Unlock()
			if _, ok := list.(*v1alpha1.AccessApplicationList); ok && stall {
				<-ctx.Done()
				return ctx.Err()
			}
			return kube.List(ctx, list, options...)
		},
	})
	remote := newFakeAccessApplicationCloudflare()
	remote.SetPolicy(flarecloudflare.AccessPolicy{ID: accessFreshnessPolicyA, Name: "a", Decision: "Allow"})
	reconciler := &AccessApplicationReconciler{
		Client: kube, APIReader: apiReader, Scheme: scheme, OperatorNamespace: accessApplicationAUDNamespace,
		NewCloudflareClient: func(string, string) (flarecloudflare.AccessAPI, error) { return remote, nil },
		Now:                 func() time.Time { return start },
		Freshness:           freshness.DefaultPolicy(),
		Invalidator:         freshness.NewLatch(),
	}
	reconciler.identityLocks.timeout = 200 * time.Millisecond
	request := ctrl.Request{NamespacedName: client.ObjectKeyFromObject(application)}

	mu.Lock()
	stalled = true
	mu.Unlock()
	_, _ = reconciler.Reconcile(ctx, request)
	mu.Lock()
	stalled = false
	peerDomain := domain
	mu.Unlock()
	if peerDomain == "" {
		t.Fatal("the first pass staged no ProxyEndpoint create intent")
	}
	if creates := accessCallsWithPrefix(remote.Calls(), "Create:"); len(creates) != 0 {
		t.Fatalf("a create whose final claim check failed was dispatched: %v", creates)
	}
	var secret corev1.Secret
	if err := live.Get(ctx, checkpointKey, &secret); err == nil {
		var intent accessApplicationProxyCheckpoint
		if err := json.Unmarshal(secret.Data[accessApplicationProxyIdentityKey], &intent); err != nil {
			t.Fatal(err)
		}
		if intent.State != proxyEndpointIntentPrepared {
			t.Fatalf("the undispatched create intent was left in state %q, want at most %q", intent.State, proxyEndpointIntentPrepared)
		}
	} else if !apierrors.IsNotFound(err) {
		t.Fatal(err)
	}

	// A peer's endpoint now holds the same domain.
	const peerID = "peer-endpoint"
	remote.Put(flarecloudflare.AccessApplication{ID: peerID, AUD: "aud-peer", Name: "peer", Type: flarecloudflare.AccessApplicationTypeProxyEndpoint, Domain: peerDomain})
	for pass := range 2 {
		if _, err := reconciler.Reconcile(ctx, request); err != nil {
			t.Fatalf("pass %d: %v", pass, err)
		}
	}
	var stored v1alpha1.AccessApplication
	if err := live.Get(ctx, request.NamespacedName, &stored); err != nil {
		t.Fatal(err)
	}
	if stored.Status.ApplicationID == peerID {
		t.Fatalf("the application recovered the peer's endpoint %q as its own", peerID)
	}
	if updates := accessCallsWithPrefix(remote.Calls(), "Update:"+peerID); len(updates) != 0 {
		t.Fatalf("the peer's endpoint was written: %v", updates)
	}
}

// A programmed application whose bound remote application is already known
// to be gone has lost its protection. When its replacement create cannot
// proceed because a peer holds the account identity lock past the wait
// deadline, the pass fails closed: revocation is latched and the AUD handoff
// withdrawn, instead of a plain retry that keeps the old handoff.
func TestAccessApplicationBoundParentLossFailsClosedWhenReplacementWaits(t *testing.T) {
	world, tunnelKey := newGatewayAccessWorld(t)
	converged := convergeGatewayAccessWorld(t, world, tunnelKey)
	gatewayKey := types.NamespacedName{Namespace: "tenant", Name: "gateway"}
	handoffKey := types.NamespacedName{Namespace: accessApplicationAUDNamespace, Name: accessAUDSecretName(&converged, gatewayKey)}
	if err := world.kube.Get(context.Background(), handoffKey, &corev1.Secret{}); err != nil {
		t.Fatalf("converged application did not publish its AUD handoff: %v", err)
	}
	world.remote.mu.Lock()
	delete(world.remote.applications, converged.Status.ApplicationID)
	world.remote.mu.Unlock()
	world.now = world.now.Add(world.reconciler.Freshness.TTL(freshness.GradeAuthz) + time.Second)

	world.reconciler.identityLocks.timeout = 100 * time.Millisecond
	release, err := world.reconciler.identityLocks.acquire(context.Background(), "0123456789abcdef0123456789abcdef")
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	_, _ = world.reconciler.Reconcile(context.Background(), world.request)

	if creates := accessCallsWithPrefix(world.remote.Calls(), "Create:"+converged.Spec.Application.Name); len(creates) != 1 {
		// Only the bootstrap create may appear.
		t.Fatalf("creates = %v, want only the bootstrap create", creates)
	}
	stored := world.stored(t)
	if _, latched := stored.Annotations[accessApplicationRevocationAnnotation]; !latched {
		t.Fatal("a lost bound application whose replacement could not proceed did not latch revocation")
	}
	if err := world.kube.Get(context.Background(), handoffKey, &corev1.Secret{}); !apierrors.IsNotFound(err) {
		t.Fatalf("a lost bound application kept its AUD handoff: err=%v", err)
	}
}

// An adoption by ID must not take a remote application another live
// AccessApplication owns: its owner marker is verified evidence of that
// ownership, and the owner can keep verifying and updating it outside the
// identity lock. Once that owner no longer exists, adoption is allowed.
func TestAccessApplicationAdoptByIDRejectsLiveOwner(t *testing.T) {
	for _, applicationType := range []v1alpha1.AccessApplicationType{
		v1alpha1.AccessApplicationTypeSelfHosted,
		v1alpha1.AccessApplicationTypeProxyEndpoint,
	} {
		t.Run(string(applicationType), func(t *testing.T) {
			ctx := context.Background()
			scheme := claimRaceScheme(t)
			start := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
			owner := onListener(claimRaceApplication("app-a", "a-uid", start, applicationType), "public")
			adopter := onListener(claimRaceApplication("app-b", "b-uid", start.Add(time.Minute), applicationType), "other")
			kube := accessApplicationTestClientBuilder(scheme).
				WithStatusSubresource(&v1alpha1.AccessApplication{}, &v1alpha1.CloudflareTunnel{}).
				WithObjects(append(twoListenerClaimObjects(), owner)...).
				Build()
			remote := newFakeAccessApplicationCloudflare()
			remote.SetPolicy(flarecloudflare.AccessPolicy{ID: accessFreshnessPolicyA, Name: "a", Decision: "Allow"})
			reconciler := &AccessApplicationReconciler{
				Client: kube, APIReader: kube, Scheme: scheme, OperatorNamespace: accessApplicationAUDNamespace,
				NewCloudflareClient: func(string, string) (flarecloudflare.AccessAPI, error) { return remote, nil },
				Now:                 func() time.Time { return start },
				Freshness:           freshness.DefaultPolicy(),
				Invalidator:         freshness.NewLatch(),
			}
			ownerKey := client.ObjectKeyFromObject(owner)
			if _, err := reconciler.Reconcile(ctx, ctrl.Request{NamespacedName: ownerKey}); err != nil {
				t.Fatal(err)
			}
			var bound v1alpha1.AccessApplication
			if err := kube.Get(ctx, ownerKey, &bound); err != nil {
				t.Fatal(err)
			}
			id := bound.Status.ApplicationID
			if id == "" {
				t.Fatal("the owner bound no remote application")
			}
			ownedInput := remote.Input(id)

			adopter.Spec.ExternalRef = &v1alpha1.AccessApplicationExternalReference{ApplicationID: id}
			adopter.Spec.Adoption = v1alpha1.AdoptionSpec{Mode: v1alpha1.AdoptionModeAdoptByID, Expect: v1alpha1.AdoptionExpect{Name: ownedInput.Name}}
			if err := kube.Create(ctx, adopter); err != nil {
				t.Fatal(err)
			}
			adopterKey := client.ObjectKeyFromObject(adopter)
			_, _ = reconciler.Reconcile(ctx, ctrl.Request{NamespacedName: adopterKey})
			var stored v1alpha1.AccessApplication
			if err := kube.Get(ctx, adopterKey, &stored); err != nil {
				t.Fatal(err)
			}
			if stored.Status.ApplicationID != "" {
				t.Fatalf("the adopter bound %q although a live AccessApplication owns it", stored.Status.ApplicationID)
			}
			if !reflect.DeepEqual(remote.Input(id), ownedInput) {
				t.Fatalf("the owned remote application changed: %+v, want %+v", remote.Input(id), ownedInput)
			}

			// The owner goes away without deleting its remote application.
			if err := kube.Get(ctx, ownerKey, &bound); err != nil {
				t.Fatal(err)
			}
			bound.Finalizers = nil
			if err := kube.Update(ctx, &bound); err != nil {
				t.Fatal(err)
			}
			if err := kube.Delete(ctx, &bound); err != nil {
				t.Fatal(err)
			}
			if _, err := reconciler.Reconcile(ctx, ctrl.Request{NamespacedName: adopterKey}); err != nil {
				t.Fatal(err)
			}
			if err := kube.Get(ctx, adopterKey, &stored); err != nil {
				t.Fatal(err)
			}
			if stored.Status.ApplicationID != id {
				t.Fatalf("status.applicationId = %q after the owner was deleted, want the adopted %q", stored.Status.ApplicationID, id)
			}
		})
	}
}

// checkpointState decodes the state of the live ProxyEndpoint checkpoint of
// application, or reports it absent.
func checkpointState(t *testing.T, kube client.Reader, application *v1alpha1.AccessApplication) (accessApplicationProxyCheckpoint, bool) {
	t.Helper()
	var secret corev1.Secret
	key := types.NamespacedName{Namespace: application.Namespace, Name: proxyEndpointCheckpointName(application.UID)}
	if err := kube.Get(context.Background(), key, &secret); err != nil {
		if apierrors.IsNotFound(err) {
			return accessApplicationProxyCheckpoint{}, false
		}
		t.Fatal(err)
	}
	var checkpoint accessApplicationProxyCheckpoint
	if err := json.Unmarshal(secret.Data[accessApplicationProxyIdentityKey], &checkpoint); err != nil {
		t.Fatal(err)
	}
	return checkpoint, true
}

// A prepared intent proves nothing and is deleted on sight, but only the
// live Secret decides: a cached read can show a prepared intent the pass
// that staged it has since promoted to dispatched, and a dispatched intent
// is the only recovery evidence for a POST that may have reached Cloudflare.
// The delete is conditioned on the exact Secret read live, so a rewrite
// after that read keeps it too.
func TestAccessApplicationPreparedIntentDeleteChecksLiveSecret(t *testing.T) {
	for _, tc := range []struct {
		name string
		// rewriteAfterLiveRead promotes the live intent right after the
		// uncached read that still saw it prepared.
		rewriteAfterLiveRead bool
	}{
		{name: "cache stale"},
		{name: "rewritten after live read", rewriteAfterLiveRead: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			scheme := claimRaceScheme(t)
			application := claimRaceApplication("app", "app-uid", time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC), v1alpha1.AccessApplicationTypeProxyEndpoint)
			live := accessApplicationTestClientBuilder(scheme).WithObjects(application).Build()
			writer := &AccessApplicationReconciler{Client: live, Scheme: scheme}
			intent := accessApplicationProxyCheckpoint{
				Type: flarecloudflare.AccessApplicationTypeProxyEndpoint, Domain: "app.example.test",
				ExistingIDs: []string{"existing"}, State: proxyEndpointIntentPrepared,
			}
			prepared, err := json.Marshal(intent)
			if err != nil {
				t.Fatal(err)
			}
			dispatched := intent
			dispatched.State = proxyEndpointIntentDispatched
			if !tc.rewriteAfterLiveRead {
				intent = dispatched
			}
			if err := writer.persistProxyEndpointCheckpoint(ctx, application, intent); err != nil {
				t.Fatal(err)
			}
			checkpointName := proxyEndpointCheckpointName(application.UID)
			cached := interceptor.NewClient(live, interceptor.Funcs{
				Get: func(ctx context.Context, kube client.WithWatch, key client.ObjectKey, object client.Object, options ...client.GetOption) error {
					if err := kube.Get(ctx, key, object, options...); err != nil {
						return err
					}
					if secret, ok := object.(*corev1.Secret); ok && key.Name == checkpointName {
						secret.Data = map[string][]byte{accessApplicationProxyIdentityKey: prepared}
					}
					return nil
				},
			})
			rewritten := false
			apiReader := interceptor.NewClient(live, interceptor.Funcs{
				Get: func(ctx context.Context, kube client.WithWatch, key client.ObjectKey, object client.Object, options ...client.GetOption) error {
					if err := kube.Get(ctx, key, object, options...); err != nil {
						return err
					}
					if tc.rewriteAfterLiveRead && !rewritten && key.Name == checkpointName {
						rewritten = true
						return writer.persistProxyEndpointCheckpoint(ctx, application, dispatched)
					}
					return nil
				},
			})
			reconciler := &AccessApplicationReconciler{Client: cached, APIReader: apiReader, Scheme: scheme}
			_, _ = reconciler.activeProxyEndpointCheckpoint(ctx, application)

			stored, found := checkpointState(t, live, application)
			if !found {
				t.Fatal("a dispatched create intent was deleted as prepared")
			}
			if stored.State != proxyEndpointIntentDispatched {
				t.Fatalf("live intent state = %q, want %q", stored.State, proxyEndpointIntentDispatched)
			}
		})
	}
}

// The final claim check runs after the intent is promoted to dispatched, so
// an application edit that lands during the promotion write withholds the
// POST. The withheld intent is withdrawn rather than left dispatched, where
// a later pass would recover a peer's endpoint against it.
func TestAccessApplicationProxyEndpointCreateRecheckedAfterPromotion(t *testing.T) {
	ctx := context.Background()
	scheme := claimRaceScheme(t)
	start := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	application := claimRaceApplication("app", "app-uid", start, v1alpha1.AccessApplicationTypeProxyEndpoint)
	application.Finalizers = []string{v1alpha1.AccessApplicationFinalizer}
	live := accessApplicationTestClientBuilder(scheme).
		WithStatusSubresource(&v1alpha1.AccessApplication{}, &v1alpha1.CloudflareTunnel{}).
		WithObjects(append(claimRaceObjects(), application)...).
		Build()
	var mu sync.Mutex
	promoted := false
	kube := interceptor.NewClient(live, interceptor.Funcs{
		Patch: func(ctx context.Context, kube client.WithWatch, object client.Object, patch client.Patch, options ...client.PatchOption) error {
			if err := kube.Patch(ctx, object, patch, options...); err != nil {
				return err
			}
			if secret, ok := object.(*corev1.Secret); ok && secret.Name == proxyEndpointCheckpointName(application.UID) {
				var intent accessApplicationProxyCheckpoint
				if err := json.Unmarshal(secret.Data[accessApplicationProxyIdentityKey], &intent); err == nil && intent.State == proxyEndpointIntentDispatched {
					mu.Lock()
					promoted = true
					mu.Unlock()
				}
			}
			return nil
		},
	})
	// From the promotion on, the live listing shows the application one
	// generation past the one the pass compiled.
	apiReader := interceptor.NewClient(live, interceptor.Funcs{
		List: func(ctx context.Context, kube client.WithWatch, list client.ObjectList, options ...client.ListOption) error {
			if err := kube.List(ctx, list, options...); err != nil {
				return err
			}
			mu.Lock()
			changed := promoted
			mu.Unlock()
			if applications, ok := list.(*v1alpha1.AccessApplicationList); ok && changed {
				for index := range applications.Items {
					applications.Items[index].Generation++
				}
			}
			return nil
		},
	})
	remote := newFakeAccessApplicationCloudflare()
	remote.SetPolicy(flarecloudflare.AccessPolicy{ID: accessFreshnessPolicyA, Name: "a", Decision: "Allow"})
	reconciler := &AccessApplicationReconciler{
		Client: kube, APIReader: apiReader, Scheme: scheme, OperatorNamespace: accessApplicationAUDNamespace,
		NewCloudflareClient: func(string, string) (flarecloudflare.AccessAPI, error) { return remote, nil },
		Now:                 func() time.Time { return start },
		Freshness:           freshness.DefaultPolicy(),
		Invalidator:         freshness.NewLatch(),
	}
	if _, err := reconciler.Reconcile(ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(application)}); err != nil {
		t.Fatal(err)
	}

	if !promoted {
		t.Fatal("the pass never promoted its create intent")
	}
	if creates := accessCallsWithPrefix(remote.Calls(), "Create:"); len(creates) != 0 {
		t.Fatalf("a ProxyEndpoint create was dispatched for a superseded generation: %v", creates)
	}
	if stored, found := checkpointState(t, live, application); found && stored.State != proxyEndpointIntentPrepared {
		t.Fatalf("the withheld create intent was left in state %q", stored.State)
	}
}

// An ObserveOnly AccessApplication records the remote ID it observes in
// status but never writes it, so it competes with no adopter: a managed
// adoption of that ID is allowed.
func TestAccessApplicationAdoptByIDIgnoresObserveOnlyOwner(t *testing.T) {
	ctx := context.Background()
	scheme := claimRaceScheme(t)
	start := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	const id = "legacy-app"
	observer := onListener(claimRaceApplication("app-a", "a-uid", start, v1alpha1.AccessApplicationTypeSelfHosted), "public")
	observer.Spec.ManagementPolicy = v1alpha1.ManagementPolicyObserveOnly
	observer.Spec.ExternalRef = &v1alpha1.AccessApplicationExternalReference{ApplicationID: id}
	observer.Status.ApplicationID = id
	adopter := onListener(claimRaceApplication("app-b", "b-uid", start.Add(time.Minute), v1alpha1.AccessApplicationTypeSelfHosted), "other")
	adopter.Spec.ExternalRef = &v1alpha1.AccessApplicationExternalReference{ApplicationID: id}
	adopter.Spec.Adoption = v1alpha1.AdoptionSpec{Mode: v1alpha1.AdoptionModeAdoptByID, Expect: v1alpha1.AdoptionExpect{Name: "legacy"}}
	kube := accessApplicationTestClientBuilder(scheme).
		WithStatusSubresource(&v1alpha1.AccessApplication{}, &v1alpha1.CloudflareTunnel{}).
		WithObjects(append(twoListenerClaimObjects(), observer, adopter)...).
		Build()
	remote := newFakeAccessApplicationCloudflare()
	remote.SetPolicy(flarecloudflare.AccessPolicy{ID: accessFreshnessPolicyA, Name: "a", Decision: "Allow"})
	remote.Put(flarecloudflare.AccessApplication{ID: id, AUD: "aud-legacy", Name: "legacy", Type: flarecloudflare.AccessApplicationTypeSelfHosted, Domain: "legacy.example.test"})
	reconciler := &AccessApplicationReconciler{
		Client: kube, APIReader: kube, Scheme: scheme, OperatorNamespace: accessApplicationAUDNamespace,
		NewCloudflareClient: func(string, string) (flarecloudflare.AccessAPI, error) { return remote, nil },
		Now:                 func() time.Time { return start },
		Freshness:           freshness.DefaultPolicy(),
		Invalidator:         freshness.NewLatch(),
	}
	var stored v1alpha1.AccessApplication
	if err := kube.Get(ctx, client.ObjectKeyFromObject(observer), &stored); err != nil || stored.Status.ApplicationID != id {
		t.Fatalf("fixture observer status = %q, err=%v", stored.Status.ApplicationID, err)
	}
	adopterKey := client.ObjectKeyFromObject(adopter)
	if _, err := reconciler.Reconcile(ctx, ctrl.Request{NamespacedName: adopterKey}); err != nil {
		t.Fatal(err)
	}
	if err := kube.Get(ctx, adopterKey, &stored); err != nil {
		t.Fatal(err)
	}
	if stored.Status.ApplicationID != id {
		t.Fatalf("status.applicationId = %q, want %q: an ObserveOnly observer blocked the adoption", stored.Status.ApplicationID, id)
	}
}

// A ProxyEndpoint carries no owner tag, and its checkpoint can bind the
// remote ID before its status does. An adoption must treat that checkpoint
// of a live peer in the same account and scope as ownership.
func TestAccessApplicationAdoptByIDRejectsCheckpointedProxyEndpointOwner(t *testing.T) {
	ctx := context.Background()
	scheme := claimRaceScheme(t)
	start := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	const id = "endpoint-app"
	owner := onListener(claimRaceApplication("app-a", "a-uid", start, v1alpha1.AccessApplicationTypeProxyEndpoint), "public")
	adopter := onListener(claimRaceApplication("app-b", "b-uid", start.Add(time.Minute), v1alpha1.AccessApplicationTypeProxyEndpoint), "other")
	adopter.Spec.ExternalRef = &v1alpha1.AccessApplicationExternalReference{ApplicationID: id}
	adopter.Spec.Adoption = v1alpha1.AdoptionSpec{Mode: v1alpha1.AdoptionModeAdoptByID, Expect: v1alpha1.AdoptionExpect{Name: "endpoint"}}
	kube := accessApplicationTestClientBuilder(scheme).
		WithStatusSubresource(&v1alpha1.AccessApplication{}, &v1alpha1.CloudflareTunnel{}).
		WithObjects(append(twoListenerClaimObjects(), owner, adopter)...).
		Build()
	remote := newFakeAccessApplicationCloudflare()
	remote.SetPolicy(flarecloudflare.AccessPolicy{ID: accessFreshnessPolicyA, Name: "a", Decision: "Allow"})
	remote.Put(flarecloudflare.AccessApplication{ID: id, AUD: "aud-endpoint", Name: "endpoint", Type: flarecloudflare.AccessApplicationTypeProxyEndpoint, Domain: "endpoint.example.test"})
	reconciler := &AccessApplicationReconciler{
		Client: kube, APIReader: kube, Scheme: scheme, OperatorNamespace: accessApplicationAUDNamespace,
		NewCloudflareClient: func(string, string) (flarecloudflare.AccessAPI, error) { return remote, nil },
		Now:                 func() time.Time { return start },
		Freshness:           freshness.DefaultPolicy(),
		Invalidator:         freshness.NewLatch(),
	}
	// The owner's checkpoint binds the endpoint; its status write has not
	// happened yet.
	if err := reconciler.persistProxyEndpointCheckpoint(ctx, owner, accessApplicationProxyCheckpoint{
		ApplicationID: id, Type: flarecloudflare.AccessApplicationTypeProxyEndpoint, Domain: "endpoint.example.test",
	}); err != nil {
		t.Fatal(err)
	}
	adopterKey := client.ObjectKeyFromObject(adopter)
	_, _ = reconciler.Reconcile(ctx, ctrl.Request{NamespacedName: adopterKey})
	var stored v1alpha1.AccessApplication
	if err := kube.Get(ctx, adopterKey, &stored); err != nil {
		t.Fatal(err)
	}
	if stored.Status.ApplicationID != "" {
		t.Fatalf("the adopter bound %q although a live ProxyEndpoint checkpoint owns it", stored.Status.ApplicationID)
	}
	if updates := accessCallsWithPrefix(remote.Calls(), "Update:"+id); len(updates) != 0 {
		t.Fatalf("the owned endpoint was written: %v", updates)
	}
}

// secondAccount is another CloudflareAccount object named name for the
// Cloudflare account accountID, whose verified zones are verified.
func secondAccount(name, accountID string, verified []v1alpha1.CloudflareVerifiedZone) *v1alpha1.CloudflareAccount {
	for _, object := range claimRaceObjects() {
		if account, ok := object.(*v1alpha1.CloudflareAccount); ok {
			account.Name = name
			account.Spec.AccountID = accountID
			account.Status.Verified.Zones = verified
			return account
		}
	}
	return nil
}

// adoptionOwnershipWorld is a two-listener world where adopter adopts the
// remote application id by ID, next to candidate, a writing ProxyEndpoint
// whose checkpoint the test sets up.
func adoptionOwnershipWorld(t *testing.T, adopterType v1alpha1.AccessApplicationType, remoteType flarecloudflare.AccessApplicationType, candidate *v1alpha1.AccessApplication, extra ...client.Object) (*AccessApplicationReconciler, client.Client, *fakeAccessApplicationCloudflare, *v1alpha1.AccessApplication) {
	t.Helper()
	scheme := claimRaceScheme(t)
	start := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	adopter := onListener(claimRaceApplication("app-b", "b-uid", start.Add(time.Minute), adopterType), "other")
	adopter.Spec.ExternalRef = &v1alpha1.AccessApplicationExternalReference{ApplicationID: "adopted"}
	adopter.Spec.Adoption = v1alpha1.AdoptionSpec{Mode: v1alpha1.AdoptionModeAdoptByID, Expect: v1alpha1.AdoptionExpect{Name: "adopted"}}
	kube := accessApplicationTestClientBuilder(scheme).
		WithStatusSubresource(&v1alpha1.AccessApplication{}, &v1alpha1.CloudflareTunnel{}).
		WithObjects(append(append(twoListenerClaimObjects(), candidate, adopter), extra...)...).
		Build()
	remote := newFakeAccessApplicationCloudflare()
	remote.SetPolicy(flarecloudflare.AccessPolicy{ID: accessFreshnessPolicyA, Name: "a", Decision: "Allow"})
	remote.Put(flarecloudflare.AccessApplication{ID: "adopted", AUD: "aud-adopted", Name: "adopted", Type: remoteType, Domain: "adopted.example.test"})
	reconciler := &AccessApplicationReconciler{
		Client: kube, APIReader: kube, Scheme: scheme, OperatorNamespace: accessApplicationAUDNamespace,
		NewCloudflareClient: func(string, string) (flarecloudflare.AccessAPI, error) { return remote, nil },
		Now:                 func() time.Time { return start },
		Freshness:           freshness.DefaultPolicy(),
		Invalidator:         freshness.NewLatch(),
	}
	return reconciler, kube, remote, adopter
}

// writeRawCheckpoint stores data as application's checkpoint Secret,
// controlled by application.
func writeRawCheckpoint(t *testing.T, kube client.Client, scheme *runtime.Scheme, application *v1alpha1.AccessApplication, data []byte) {
	t.Helper()
	secret := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Name: proxyEndpointCheckpointName(application.UID), Namespace: application.Namespace},
		Type:       corev1.SecretTypeOpaque,
		Data:       map[string][]byte{accessApplicationProxyIdentityKey: data},
	}
	if err := controllerutil.SetControllerReference(application, secret, scheme); err != nil {
		t.Fatal(err)
	}
	if err := kube.Create(context.Background(), secret); err != nil {
		t.Fatal(err)
	}
}

// The ownership scan reads another application's ProxyEndpoint checkpoint
// only when that evidence can concern the adopted remote: the remote is a
// ProxyEndpoint and the candidate writes to the same Cloudflare account.
// Checkpoints outside that set are never read, so even an invalid one cannot
// block an adoption.
func TestAccessApplicationAdoptionIgnoresUnrelatedCheckpoints(t *testing.T) {
	for _, tc := range []struct {
		name        string
		adopterType v1alpha1.AccessApplicationType
		remoteType  flarecloudflare.AccessApplicationType
		account     string
	}{
		{name: "unrelated account", adopterType: v1alpha1.AccessApplicationTypeProxyEndpoint, remoteType: flarecloudflare.AccessApplicationTypeProxyEndpoint, account: "unrelated"},
		{name: "self-hosted remote", adopterType: v1alpha1.AccessApplicationTypeSelfHosted, remoteType: flarecloudflare.AccessApplicationTypeSelfHosted, account: "account"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			start := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
			candidate := onListener(claimRaceApplication("app-a", "a-uid", start, v1alpha1.AccessApplicationTypeProxyEndpoint), "public")
			candidate.Spec.AccountRef.Name = tc.account
			reconciler, kube, _, adopter := adoptionOwnershipWorld(t, tc.adopterType, tc.remoteType, candidate,
				secondAccount("unrelated", "fedcba9876543210fedcba9876543210", nil))
			writeRawCheckpoint(t, kube, reconciler.Scheme, candidate, []byte("not a checkpoint"))

			adopterKey := client.ObjectKeyFromObject(adopter)
			if _, err := reconciler.Reconcile(ctx, ctrl.Request{NamespacedName: adopterKey}); err != nil {
				t.Fatal(err)
			}
			var stored v1alpha1.AccessApplication
			if err := kube.Get(ctx, adopterKey, &stored); err != nil {
				t.Fatal(err)
			}
			if stored.Status.ApplicationID != "adopted" {
				t.Fatalf("status.applicationId = %q: an unrelated checkpoint blocked the adoption: %+v", stored.Status.ApplicationID, stored.Status.Conditions)
			}
		})
	}
}

// A same-account ProxyEndpoint whose legacy checkpoint binds the adopted
// remote is an owner even when its current scope cannot be verified:
// verification can return and let that checkpoint authorize it again. The
// adoption is refused rather than treated as unowned.
func TestAccessApplicationAdoptionRefusedWhenOwnerScopeUnresolvable(t *testing.T) {
	ctx := context.Background()
	start := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	candidate := onListener(claimRaceApplication("app-a", "a-uid", start, v1alpha1.AccessApplicationTypeProxyEndpoint), "public")
	// Another reference to the same Cloudflare account, whose verified zones
	// were cleared.
	candidate.Spec.AccountRef.Name = "alias"
	candidate.Spec.Zone = "example.test"
	reconciler, kube, remote, adopter := adoptionOwnershipWorld(t, v1alpha1.AccessApplicationTypeProxyEndpoint, flarecloudflare.AccessApplicationTypeProxyEndpoint, candidate,
		secondAccount("alias", "0123456789abcdef0123456789abcdef", nil))
	if err := reconciler.persistProxyEndpointCheckpoint(ctx, candidate, accessApplicationProxyCheckpoint{
		ApplicationID: "adopted", Type: flarecloudflare.AccessApplicationTypeProxyEndpoint, Domain: "adopted.example.test",
	}); err != nil {
		t.Fatal(err)
	}

	adopterKey := client.ObjectKeyFromObject(adopter)
	_, _ = reconciler.Reconcile(ctx, ctrl.Request{NamespacedName: adopterKey})
	var stored v1alpha1.AccessApplication
	if err := kube.Get(ctx, adopterKey, &stored); err != nil {
		t.Fatal(err)
	}
	if stored.Status.ApplicationID != "" {
		t.Fatalf("the adopter bound %q although a same-account checkpoint binds it", stored.Status.ApplicationID)
	}
	if updates := accessCallsWithPrefix(remote.Calls(), "Update:adopted"); len(updates) != 0 {
		t.Fatalf("the bound endpoint was written: %v", updates)
	}
}

// A create vetoed after its intent was promoted must withdraw that intent.
// When the conditional delete cannot remove it, the pass returns an error
// and requeues instead of finishing as if the intent were gone: a dispatched
// intent left behind is indistinguishable from an ambiguous POST.
func TestAccessApplicationProxyEndpointVetoWithdrawConflictRequeues(t *testing.T) {
	ctx := context.Background()
	scheme := claimRaceScheme(t)
	start := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	application := claimRaceApplication("app", "app-uid", start, v1alpha1.AccessApplicationTypeProxyEndpoint)
	application.Finalizers = []string{v1alpha1.AccessApplicationFinalizer}
	live := accessApplicationTestClientBuilder(scheme).
		WithStatusSubresource(&v1alpha1.AccessApplication{}, &v1alpha1.CloudflareTunnel{}).
		WithObjects(append(claimRaceObjects(), application)...).
		Build()
	checkpointName := proxyEndpointCheckpointName(application.UID)
	var mu sync.Mutex
	promoted := false
	kube := interceptor.NewClient(live, interceptor.Funcs{
		Patch: func(ctx context.Context, kube client.WithWatch, object client.Object, patch client.Patch, options ...client.PatchOption) error {
			if err := kube.Patch(ctx, object, patch, options...); err != nil {
				return err
			}
			if object.GetName() == checkpointName {
				mu.Lock()
				promoted = true
				mu.Unlock()
			}
			return nil
		},
		Delete: func(ctx context.Context, kube client.WithWatch, object client.Object, options ...client.DeleteOption) error {
			if object.GetName() == checkpointName {
				return apierrors.NewConflict(corev1.Resource("secrets"), checkpointName, errors.New("modified"))
			}
			return kube.Delete(ctx, object, options...)
		},
	})
	apiReader := interceptor.NewClient(live, interceptor.Funcs{
		List: func(ctx context.Context, kube client.WithWatch, list client.ObjectList, options ...client.ListOption) error {
			if err := kube.List(ctx, list, options...); err != nil {
				return err
			}
			mu.Lock()
			changed := promoted
			mu.Unlock()
			if applications, ok := list.(*v1alpha1.AccessApplicationList); ok && changed {
				for index := range applications.Items {
					applications.Items[index].Generation++
				}
			}
			return nil
		},
	})
	remote := newFakeAccessApplicationCloudflare()
	remote.SetPolicy(flarecloudflare.AccessPolicy{ID: accessFreshnessPolicyA, Name: "a", Decision: "Allow"})
	reconciler := &AccessApplicationReconciler{
		Client: kube, APIReader: apiReader, Scheme: scheme, OperatorNamespace: accessApplicationAUDNamespace,
		NewCloudflareClient: func(string, string) (flarecloudflare.AccessAPI, error) { return remote, nil },
		Now:                 func() time.Time { return start },
		Freshness:           freshness.DefaultPolicy(),
		Invalidator:         freshness.NewLatch(),
	}
	_, err := reconciler.Reconcile(ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(application)})
	if err == nil {
		t.Fatal("a vetoed create whose intent could not be withdrawn finished without an error")
	}
	if creates := accessCallsWithPrefix(remote.Calls(), "Create:"); len(creates) != 0 {
		t.Fatalf("a vetoed create was dispatched: %v", creates)
	}
}

// Recovery trusts a pending dispatched intent only as read live. A cached
// intent that was already withdrawn proves nothing and must not be matched
// against a peer's endpoint on the same domain.
func TestAccessApplicationDispatchedIntentReadLiveBeforeRecovery(t *testing.T) {
	ctx := context.Background()
	scheme := claimRaceScheme(t)
	application := claimRaceApplication("app", "app-uid", time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC), v1alpha1.AccessApplicationTypeProxyEndpoint)
	live := accessApplicationTestClientBuilder(scheme).WithObjects(application).Build()
	stale, err := json.Marshal(accessApplicationProxyCheckpoint{
		Type: flarecloudflare.AccessApplicationTypeProxyEndpoint, Domain: "app.example.test", State: proxyEndpointIntentDispatched,
	})
	if err != nil {
		t.Fatal(err)
	}
	checkpointName := proxyEndpointCheckpointName(application.UID)
	// The cache still holds the withdrawn intent.
	cached := interceptor.NewClient(live, interceptor.Funcs{
		Get: func(ctx context.Context, kube client.WithWatch, key client.ObjectKey, object client.Object, options ...client.GetOption) error {
			secret, ok := object.(*corev1.Secret)
			if !ok || key.Name != checkpointName {
				return kube.Get(ctx, key, object, options...)
			}
			secret.ObjectMeta = metav1.ObjectMeta{Name: key.Name, Namespace: key.Namespace}
			if err := controllerutil.SetControllerReference(application, secret, scheme); err != nil {
				return err
			}
			secret.Type = corev1.SecretTypeOpaque
			secret.Data = map[string][]byte{accessApplicationProxyIdentityKey: stale}
			return nil
		},
	})
	reconciler := &AccessApplicationReconciler{Client: cached, APIReader: live, Scheme: scheme}
	checkpoint, err := reconciler.activeProxyEndpointCheckpoint(ctx, application)
	if err != nil {
		t.Fatal(err)
	}
	if checkpoint != nil {
		t.Fatalf("recovery would trust a withdrawn intent read from the cache: %+v", *checkpoint)
	}
}

// A cache miss for the ProxyEndpoint checkpoint is not proof of absence: the
// previous pass may have dispatched a POST whose dispatched intent is live but
// not yet cached. The pass confirms the miss through the API reader and
// recovers that POST's endpoint instead of staging a fresh create, which
// would replace the baseline the recovery needs and create a duplicate.
func TestAccessApplicationProxyEndpointCacheMissConfirmedLive(t *testing.T) {
	ctx := context.Background()
	scheme := claimRaceScheme(t)
	start := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	application := claimRaceApplication("app", "app-uid", start, v1alpha1.AccessApplicationTypeProxyEndpoint)
	application.Finalizers = []string{v1alpha1.AccessApplicationFinalizer}
	live := accessApplicationTestClientBuilder(scheme).
		WithStatusSubresource(&v1alpha1.AccessApplication{}, &v1alpha1.CloudflareTunnel{}).
		WithObjects(append(claimRaceObjects(), application)...).
		Build()
	checkpointName := proxyEndpointCheckpointName(application.UID)
	var mu sync.Mutex
	hidden := false
	cached := interceptor.NewClient(live, interceptor.Funcs{
		Get: func(ctx context.Context, kube client.WithWatch, key client.ObjectKey, object client.Object, options ...client.GetOption) error {
			mu.Lock()
			hide := hidden
			mu.Unlock()
			if hide && key.Name == checkpointName {
				return apierrors.NewNotFound(corev1.Resource("secrets"), key.Name)
			}
			return kube.Get(ctx, key, object, options...)
		},
	})
	remote := newFakeAccessApplicationCloudflare()
	remote.SetPolicy(flarecloudflare.AccessPolicy{ID: accessFreshnessPolicyA, Name: "a", Decision: "Allow"})
	// The first POST reaches Cloudflare but its response is lost.
	remote.AmbiguousCreates(1)
	reconciler := &AccessApplicationReconciler{
		Client: cached, APIReader: live, Scheme: scheme, OperatorNamespace: accessApplicationAUDNamespace,
		NewCloudflareClient: func(string, string) (flarecloudflare.AccessAPI, error) { return remote, nil },
		Now:                 func() time.Time { return start },
		Freshness:           freshness.DefaultPolicy(),
		Invalidator:         freshness.NewLatch(),
	}
	request := ctrl.Request{NamespacedName: client.ObjectKeyFromObject(application)}
	_, _ = reconciler.Reconcile(ctx, request)
	if creates := accessCallsWithPrefix(remote.Calls(), "Create:"); len(creates) != 1 {
		t.Fatalf("first pass creates = %v, want one ambiguous create", creates)
	}
	if intent, found := checkpointState(t, live, application); !found || intent.State != proxyEndpointIntentDispatched {
		t.Fatalf("fixture: the ambiguous create left intent %+v (found=%v), want dispatched", intent, found)
	}

	// The cache has not caught up with the dispatched intent.
	mu.Lock()
	hidden = true
	mu.Unlock()
	_, _ = reconciler.Reconcile(ctx, request)

	if creates := accessCallsWithPrefix(remote.Calls(), "Create:"); len(creates) != 1 {
		t.Fatalf("a cache miss staged a fresh create over a live dispatched intent: %v", creates)
	}
	var stored v1alpha1.AccessApplication
	if err := live.Get(ctx, request.NamespacedName, &stored); err != nil {
		t.Fatal(err)
	}
	if stored.Status.ApplicationID != "access-app-1" {
		t.Fatalf("status.applicationId = %q, want the recovered %q", stored.Status.ApplicationID, "access-app-1")
	}
	// The bound checkpoint records the account and scope it was bound in.
	var secret corev1.Secret
	if err := live.Get(ctx, types.NamespacedName{Namespace: application.Namespace, Name: proxyEndpointCheckpointName(application.UID)}, &secret); err != nil {
		t.Fatal(err)
	}
	if account := secret.Annotations[accessProxyCheckpointAccountAnnotation]; account != "0123456789abcdef0123456789abcdef" {
		t.Fatalf("checkpoint records account %q, want the client's account", account)
	}
	if zone, found := secret.Annotations[accessProxyCheckpointZoneAnnotation]; !found || zone != "" {
		t.Fatalf("checkpoint records zone %q (found=%v), want the account-level scope", zone, found)
	}
}

// A fresh prepared intent never replaces a live dispatched one: that intent's
// baseline is the only way to recover a POST that may have succeeded.
func TestAccessApplicationPreparedIntentNeverReplacesDispatched(t *testing.T) {
	ctx := context.Background()
	scheme := claimRaceScheme(t)
	application := claimRaceApplication("app", "app-uid", time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC), v1alpha1.AccessApplicationTypeProxyEndpoint)
	live := accessApplicationTestClientBuilder(scheme).WithObjects(application).Build()
	reconciler := &AccessApplicationReconciler{Client: live, Scheme: scheme}
	dispatched := accessApplicationProxyCheckpoint{
		Type: flarecloudflare.AccessApplicationTypeProxyEndpoint, Domain: "app.example.test",
		ExistingIDs: []string{"before"}, State: proxyEndpointIntentDispatched,
	}
	if err := reconciler.persistProxyEndpointCheckpoint(ctx, application, dispatched); err != nil {
		t.Fatal(err)
	}
	fresh := dispatched
	fresh.ExistingIDs = []string{"before", "maybe-mine"}
	fresh.State = proxyEndpointIntentPrepared
	if err := reconciler.persistProxyEndpointCheckpoint(ctx, application, fresh); err == nil {
		t.Fatal("a fresh prepared intent replaced a live dispatched intent")
	}
	stored, found := checkpointState(t, live, application)
	if !found || stored.State != proxyEndpointIntentDispatched || !slices.Equal(stored.ExistingIDs, []string{"before"}) {
		t.Fatalf("live intent = %+v (found=%v), want the dispatched intent and its baseline", stored, found)
	}
}

// proxyEndpointOwnerWorld is adoptionOwnershipWorld for a ProxyEndpoint
// adopter at account level next to a same-account ProxyEndpoint candidate
// whose current zone is example.test.
func proxyEndpointOwnerWorld(t *testing.T) (*AccessApplicationReconciler, client.Client, *fakeAccessApplicationCloudflare, *v1alpha1.AccessApplication, *v1alpha1.AccessApplication) {
	t.Helper()
	start := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	candidate := onListener(claimRaceApplication("app-a", "a-uid", start, v1alpha1.AccessApplicationTypeProxyEndpoint), "public")
	candidate.Spec.Zone = "example.test"
	reconciler, kube, remote, adopter := adoptionOwnershipWorld(t, v1alpha1.AccessApplicationTypeProxyEndpoint, flarecloudflare.AccessApplicationTypeProxyEndpoint, candidate)
	return reconciler, kube, remote, adopter, candidate
}

func adoptedStatus(t *testing.T, reconciler *AccessApplicationReconciler, kube client.Client, adopter *v1alpha1.AccessApplication) string {
	t.Helper()
	ctx := context.Background()
	key := client.ObjectKeyFromObject(adopter)
	_, _ = reconciler.Reconcile(ctx, ctrl.Request{NamespacedName: key})
	var stored v1alpha1.AccessApplication
	if err := kube.Get(ctx, key, &stored); err != nil {
		t.Fatal(err)
	}
	return stored.Status.ApplicationID
}

// A candidate whose checkpoint records an account and scope disjoint from
// the adoption's cannot own the adopted remote, so its checkpoint is never
// decoded and malformed contents cannot block the adoption.
func TestAccessApplicationAdoptionSkipsDisjointScopeCheckpoint(t *testing.T) {
	reconciler, kube, _, adopter, candidate := proxyEndpointOwnerWorld(t)
	secret := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{
			Name: proxyEndpointCheckpointName(candidate.UID), Namespace: candidate.Namespace,
			Annotations: map[string]string{
				accessProxyCheckpointAccountAnnotation: "0123456789abcdef0123456789abcdef",
				accessProxyCheckpointZoneAnnotation:    "zone-example",
			},
		},
		Type: corev1.SecretTypeOpaque,
		Data: map[string][]byte{accessApplicationProxyIdentityKey: []byte("not a checkpoint")},
	}
	if err := controllerutil.SetControllerReference(candidate, secret, reconciler.Scheme); err != nil {
		t.Fatal(err)
	}
	if err := kube.Create(context.Background(), secret); err != nil {
		t.Fatal(err)
	}
	if id := adoptedStatus(t, reconciler, kube, adopter); id != "adopted" {
		t.Fatalf("status.applicationId = %q: a checkpoint recorded in a disjoint zone blocked the adoption", id)
	}
}

// A checkpoint written before account and scope were recorded is judged by
// account alone: its owner may still be writing in the scope it bound in,
// whatever its current zone, so a matching legacy binding in the same
// account is ownership.
func TestAccessApplicationAdoptionLegacyCheckpointIgnoresCurrentZone(t *testing.T) {
	reconciler, kube, remote, adopter, candidate := proxyEndpointOwnerWorld(t)
	payload, err := json.Marshal(accessApplicationProxyCheckpoint{
		ApplicationID: "adopted", Type: flarecloudflare.AccessApplicationTypeProxyEndpoint, Domain: "adopted.example.test",
	})
	if err != nil {
		t.Fatal(err)
	}
	writeRawCheckpoint(t, kube, reconciler.Scheme, candidate, payload)
	if id := adoptedStatus(t, reconciler, kube, adopter); id != "" {
		t.Fatalf("the adopter bound %q although a legacy checkpoint in its account binds it", id)
	}
	if updates := accessCallsWithPrefix(remote.Calls(), "Update:adopted"); len(updates) != 0 {
		t.Fatalf("the bound endpoint was written: %v", updates)
	}
}

// The ownership scan judges a checkpoint by the account and scope recorded
// with its binding, not the owner's current references: an owner whose zone
// changed can still be writing the endpoint it bound in the old scope.
func TestAccessApplicationAdoptionUsesRecordedCheckpointScope(t *testing.T) {
	reconciler, kube, remote, adopter, candidate := proxyEndpointOwnerWorld(t)
	payload, err := json.Marshal(accessApplicationProxyCheckpoint{
		ApplicationID: "adopted", Type: flarecloudflare.AccessApplicationTypeProxyEndpoint, Domain: "adopted.example.test",
	})
	if err != nil {
		t.Fatal(err)
	}
	secret := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{
			Name: proxyEndpointCheckpointName(candidate.UID), Namespace: candidate.Namespace,
			// Bound at account level, before the owner moved to its zone.
			Annotations: map[string]string{
				accessProxyCheckpointAccountAnnotation: "0123456789abcdef0123456789abcdef",
				accessProxyCheckpointZoneAnnotation:    "",
			},
		},
		Type: corev1.SecretTypeOpaque,
		Data: map[string][]byte{accessApplicationProxyIdentityKey: payload},
	}
	if err := controllerutil.SetControllerReference(candidate, secret, reconciler.Scheme); err != nil {
		t.Fatal(err)
	}
	if err := kube.Create(context.Background(), secret); err != nil {
		t.Fatal(err)
	}
	if id := adoptedStatus(t, reconciler, kube, adopter); id != "" {
		t.Fatalf("the adopter bound %q although a checkpoint binds it in the adoption scope", id)
	}
	if updates := accessCallsWithPrefix(remote.Calls(), "Update:adopted"); len(updates) != 0 {
		t.Fatalf("the bound endpoint was written: %v", updates)
	}
}

// intentRecoveryPeerWorld leaves the younger ProxyEndpoint application with a
// live dispatched create intent whose POST never created anything, then lets
// an older peer bind a new endpoint on the same domain, the way a claim
// transfer would. It returns the younger application and the peer's endpoint.
func intentRecoveryPeerWorld(t *testing.T) (*AccessApplicationReconciler, client.Client, *fakeAccessApplicationCloudflare, *v1alpha1.AccessApplication, string) {
	t.Helper()
	ctx := context.Background()
	scheme := claimRaceScheme(t)
	start := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	younger := onListener(claimRaceApplication("app-b", "b-uid", start.Add(time.Minute), v1alpha1.AccessApplicationTypeProxyEndpoint), "other")
	peer := onListener(claimRaceApplication("app-a", "a-uid", start, v1alpha1.AccessApplicationTypeProxyEndpoint), "public")
	kube := accessApplicationTestClientBuilder(scheme).
		WithStatusSubresource(&v1alpha1.AccessApplication{}, &v1alpha1.CloudflareTunnel{}).
		WithObjects(append(twoListenerClaimObjects(), younger, peer)...).
		Build()
	remote := newFakeAccessApplicationCloudflare()
	remote.SetPolicy(flarecloudflare.AccessPolicy{ID: accessFreshnessPolicyA, Name: "a", Decision: "Allow"})
	reconciler := &AccessApplicationReconciler{
		Client: kube, APIReader: kube, Scheme: scheme, OperatorNamespace: accessApplicationAUDNamespace,
		NewCloudflareClient: func(string, string) (flarecloudflare.AccessAPI, error) { return remote, nil },
		Now:                 func() time.Time { return start },
		Freshness:           freshness.DefaultPolicy(),
		Invalidator:         freshness.NewLatch(),
	}
	// The younger application's POST fails before creating anything; its
	// dispatched intent stays, as it does when a vetoed create cannot
	// withdraw it.
	remote.Fail("Create:"+younger.Spec.Application.Name, cloudflareAPIError(http.StatusInternalServerError))
	youngerKey := client.ObjectKeyFromObject(younger)
	_, _ = reconciler.Reconcile(ctx, ctrl.Request{NamespacedName: youngerKey})
	remote.ClearFailure("Create:" + younger.Spec.Application.Name)
	intent, found := checkpointState(t, kube, younger)
	if !found || intent.State != proxyEndpointIntentDispatched {
		t.Fatalf("fixture: younger intent = %+v (found=%v), want dispatched", intent, found)
	}
	// The older peer now holds an endpoint on that domain.
	const peerEndpoint = "peer-endpoint"
	remote.Put(flarecloudflare.AccessApplication{ID: peerEndpoint, AUD: "aud-peer", Name: "peer", Type: flarecloudflare.AccessApplicationTypeProxyEndpoint, Domain: intent.Domain})
	var stored v1alpha1.AccessApplication
	if err := kube.Get(ctx, client.ObjectKeyFromObject(peer), &stored); err != nil {
		t.Fatal(err)
	}
	stored.Status.ApplicationID = peerEndpoint
	if err := kube.Status().Update(ctx, &stored); err != nil {
		t.Fatal(err)
	}
	if err := kube.Get(ctx, youngerKey, younger); err != nil {
		t.Fatal(err)
	}
	return reconciler, kube, remote, younger, peerEndpoint
}

// A dispatched intent whose POST may or may not have landed is recovered by
// type, domain, and baseline, which does not tell this application's endpoint
// from one another live application created and binds since. Neither the
// active recovery nor deletion may bind or delete an endpoint that another
// writing application owns.
func TestAccessApplicationIntentRecoveryRespectsLiveOwner(t *testing.T) {
	t.Run("active", func(t *testing.T) {
		reconciler, kube, remote, younger, peerEndpoint := intentRecoveryPeerWorld(t)
		_, _ = reconciler.Reconcile(context.Background(), ctrl.Request{NamespacedName: client.ObjectKeyFromObject(younger)})
		var stored v1alpha1.AccessApplication
		if err := kube.Get(context.Background(), client.ObjectKeyFromObject(younger), &stored); err != nil {
			t.Fatal(err)
		}
		if stored.Status.ApplicationID == peerEndpoint {
			t.Fatalf("the younger application recovered the peer's endpoint %q as its own", peerEndpoint)
		}
		if checkpoint, found := checkpointState(t, kube, younger); found && checkpoint.ApplicationID == peerEndpoint {
			t.Fatalf("the younger checkpoint bound the peer's endpoint %q", peerEndpoint)
		}
		if writes := append(accessCallsWithPrefix(remote.Calls(), "Update:"+peerEndpoint), accessCallsWithPrefix(remote.Calls(), "Delete:"+peerEndpoint)...); len(writes) != 0 {
			t.Fatalf("the peer's endpoint was written: %v", writes)
		}
	})
	t.Run("deletion", func(t *testing.T) {
		reconciler, _, remote, younger, peerEndpoint := intentRecoveryPeerWorld(t)
		// The remote cleanup a deletion runs once revocation is published,
		// through the deletion-time client.
		if err := reconciler.deleteManagedProxyEndpointApplication(context.Background(), remote, flarecloudflare.AccessScope{}, younger); err != nil {
			t.Fatal(err)
		}
		if !remote.Has(peerEndpoint) {
			t.Fatalf("deleting the younger application deleted the peer's endpoint: %v", remote.Calls())
		}
	})
}
