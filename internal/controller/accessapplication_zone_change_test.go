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
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	cloudflaresdk "github.com/cloudflare/cloudflare-go/v7"
	corev1 "k8s.io/api/core/v1"
	discoveryv1 "k8s.io/api/discovery/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"

	v1alpha1 "github.com/isac322/flareway/api/v1alpha1"
	flarecloudflare "github.com/isac322/flareway/internal/cloudflare"
	"github.com/isac322/flareway/internal/freshness"
	"github.com/isac322/flareway/internal/gatewayapi"
)

const (
	zoneChangeZoneAName = "zone-a.example.test"
	zoneChangeZoneBName = "zone-b.example.test"
	zoneChangeZoneAID   = "zone-a"
	zoneChangeZoneBID   = "zone-b"
)

// zonedTaggedAccessCloudflare models Cloudflare Access's account-vs-zone
// isolation: AccessApplications live inside one AccessScope ("" or zone ID),
// so Get/List/Update/Delete/Revoke in another scope returns 404, while Access
// tags, policies, custom pages, and identity providers are account-scoped.
type zonedTaggedAccessCloudflare struct {
	*fakeAccessApplicationCloudflare
	mu           sync.Mutex
	zones        map[string]*fakeAccessApplicationCloudflare
	tags              map[string]flarecloudflare.AccessTag
	policies          map[string]flarecloudflare.AccessPolicy
	bypassPolicy      flarecloudflare.AccessPolicy
	failDeleteTagOnce string
	next              int
}

func newZonedTaggedAccessCloudflare() *zonedTaggedAccessCloudflare {
	accountFake := newFakeAccessApplicationCloudflare()
	return &zonedTaggedAccessCloudflare{
		fakeAccessApplicationCloudflare: accountFake,
		zones: map[string]*fakeAccessApplicationCloudflare{
			"":                accountFake,
			zoneChangeZoneAID: newFakeAccessApplicationCloudflare(),
			zoneChangeZoneBID: newFakeAccessApplicationCloudflare(),
		},
		tags: make(map[string]flarecloudflare.AccessTag),
		policies: map[string]flarecloudflare.AccessPolicy{
			"policy-allow":  {ID: "policy-allow", Name: "allow", Decision: "Allow"},
			"policy-bypass": {ID: "policy-bypass", Name: "bypass", Decision: "Bypass"},
		},
		bypassPolicy: flarecloudflare.AccessPolicy{ID: "bypass-policy", Name: "bypass", Decision: "Bypass"},
	}
}

func (z *zonedTaggedAccessCloudflare) zoneFake(zoneID string) *fakeAccessApplicationCloudflare {
	z.mu.Lock()
	defer z.mu.Unlock()
	if f, ok := z.zones[zoneID]; ok {
		return f
	}
	f := newFakeAccessApplicationCloudflare()
	z.zones[zoneID] = f
	return f
}

func fakeCloudflareStatusError(statusCode int) error {
	return &cloudflaresdk.Error{
		StatusCode: statusCode,
		Request:    &http.Request{Method: http.MethodDelete, URL: &url.URL{Path: "/"}},
		Response:   &http.Response{StatusCode: statusCode},
	}
}

func (z *zonedTaggedAccessCloudflare) validateTags(tags []string) error {
	for _, name := range tags {
		if _, ok := z.tags[name]; !ok {
			return fmt.Errorf("access application tag %q does not exist", name)
		}
	}
	return nil
}

func (z *zonedTaggedAccessCloudflare) embedPolicies(app flarecloudflare.AccessApplication) flarecloudflare.AccessApplication {
	app.Policies = slices.Clone(app.Policies)
	for i := range app.Policies {
		if policy, ok := z.policies[app.Policies[i].ID]; ok {
			app.Policies[i].Name = policy.Name
			app.Policies[i].Decision = flarecloudflare.AccessApplicationPolicyDecision(policy.Decision)
		} else if app.Policies[i].ID == z.bypassPolicy.ID {
			app.Policies[i].Name = z.bypassPolicy.Name
			app.Policies[i].Decision = flarecloudflare.AccessApplicationPolicyDecision(z.bypassPolicy.Decision)
		}
	}
	return app
}

func (z *zonedTaggedAccessCloudflare) CreateAccessApplication(_ context.Context, scope flarecloudflare.AccessScope, input flarecloudflare.AccessApplicationInput) (flarecloudflare.AccessApplicationCreateResult, error) {
	f := z.zoneFake(scope.ZoneID)
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.record("Create:" + input.Name); err != nil {
		return flarecloudflare.AccessApplicationCreateResult{}, err
	}
	z.mu.Lock()
	if err := z.validateTags(input.Tags); err != nil {
		z.mu.Unlock()
		return flarecloudflare.AccessApplicationCreateResult{}, err
	}
	z.next++
	id := fmt.Sprintf("access-app-%d", z.next)
	z.mu.Unlock()

	application := fakeAccessApplicationFromInput(flarecloudflare.AccessApplication{ID: id, AUD: "aud-" + id}, input)
	f.applications[id] = application
	f.inputs[id] = input
	return flarecloudflare.AccessApplicationCreateResult{Application: application}, nil
}

func (z *zonedTaggedAccessCloudflare) UpdateAccessApplication(_ context.Context, scope flarecloudflare.AccessScope, id string, input flarecloudflare.AccessApplicationInput) (flarecloudflare.AccessApplication, error) {
	f := z.zoneFake(scope.ZoneID)
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.record("Update:" + id); err != nil {
		return flarecloudflare.AccessApplication{}, err
	}
	z.mu.Lock()
	if err := z.validateTags(input.Tags); err != nil {
		z.mu.Unlock()
		return flarecloudflare.AccessApplication{}, err
	}
	z.mu.Unlock()
	application, found := f.applications[id]
	if !found {
		return flarecloudflare.AccessApplication{}, fakeCloudflareStatusError(http.StatusNotFound)
	}
	application = fakeAccessApplicationFromInput(application, input)
	f.applications[id] = application
	f.inputs[id] = input
	return application, nil
}

func (z *zonedTaggedAccessCloudflare) GetAccessApplication(_ context.Context, scope flarecloudflare.AccessScope, id string) (flarecloudflare.AccessApplication, error) {
	f := z.zoneFake(scope.ZoneID)
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.record("Get:" + id); err != nil {
		return flarecloudflare.AccessApplication{}, err
	}
	application, found := f.applications[id]
	if !found {
		return flarecloudflare.AccessApplication{}, fakeCloudflareStatusError(http.StatusNotFound)
	}
	z.mu.Lock()
	defer z.mu.Unlock()
	return z.embedPolicies(application), nil
}

func (z *zonedTaggedAccessCloudflare) ListAccessApplications(_ context.Context, scope flarecloudflare.AccessScope) ([]flarecloudflare.AccessApplication, error) {
	f := z.zoneFake(scope.ZoneID)
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.record("List"); err != nil {
		return nil, err
	}
	z.mu.Lock()
	defer z.mu.Unlock()
	result := make([]flarecloudflare.AccessApplication, 0, len(f.applications))
	for _, application := range f.applications {
		result = append(result, z.embedPolicies(application))
	}
	return result, nil
}

func (z *zonedTaggedAccessCloudflare) DeleteAccessApplication(_ context.Context, scope flarecloudflare.AccessScope, id string) error {
	return z.zoneFake(scope.ZoneID).DeleteAccessApplication(context.Background(), scope, id)
}

func (z *zonedTaggedAccessCloudflare) RevokeAccessApplicationTokens(_ context.Context, scope flarecloudflare.AccessScope, id string) error {
	f := z.zoneFake(scope.ZoneID)
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.record("Revoke:" + id); err != nil {
		return err
	}
	if _, found := f.applications[id]; !found {
		return fakeCloudflareStatusError(http.StatusNotFound)
	}
	return nil
}

func (z *zonedTaggedAccessCloudflare) GetAccessTag(_ context.Context, name string) (flarecloudflare.AccessTag, error) {
	z.mu.Lock()
	defer z.mu.Unlock()
	tag, found := z.tags[name]
	if !found {
		return flarecloudflare.AccessTag{}, fakeCloudflareStatusError(http.StatusNotFound)
	}
	return tag, nil
}

func (z *zonedTaggedAccessCloudflare) ListAccessTags(context.Context) ([]flarecloudflare.AccessTag, error) {
	z.mu.Lock()
	defer z.mu.Unlock()
	result := make([]flarecloudflare.AccessTag, 0, len(z.tags))
	for _, tag := range z.tags {
		result = append(result, tag)
	}
	slices.SortFunc(result, func(left, right flarecloudflare.AccessTag) int { return strings.Compare(left.Name, right.Name) })
	return result, nil
}

func (z *zonedTaggedAccessCloudflare) CreateAccessTag(_ context.Context, name string) (flarecloudflare.AccessTag, error) {
	z.mu.Lock()
	defer z.mu.Unlock()
	if _, found := z.tags[name]; found {
		return flarecloudflare.AccessTag{}, fakeCloudflareStatusError(http.StatusConflict)
	}
	tag := flarecloudflare.AccessTag{Name: name}
	z.tags[name] = tag
	return tag, nil
}

func (z *zonedTaggedAccessCloudflare) UpdateAccessTag(_ context.Context, name, newName string) (flarecloudflare.AccessTag, error) {
	z.mu.Lock()
	defer z.mu.Unlock()
	tag, found := z.tags[name]
	if !found {
		return flarecloudflare.AccessTag{}, fakeCloudflareStatusError(http.StatusNotFound)
	}
	delete(z.tags, name)
	tag.Name = newName
	z.tags[newName] = tag
	return tag, nil
}

func (z *zonedTaggedAccessCloudflare) DeleteAccessTag(_ context.Context, name string) error {
	z.mu.Lock()
	zones := make([]*fakeAccessApplicationCloudflare, 0, len(z.zones))
	for _, f := range z.zones {
		zones = append(zones, f)
	}
	if _, found := z.tags[name]; !found {
		z.mu.Unlock()
		return fakeCloudflareStatusError(http.StatusNotFound)
	}
	z.mu.Unlock()

	for _, f := range zones {
		f.mu.Lock()
		for _, app := range f.applications {
			if slices.Contains(app.Tags, name) {
				f.mu.Unlock()
				return fakeCloudflareStatusError(http.StatusConflict)
			}
		}
		f.mu.Unlock()
	}

	z.mu.Lock()
	if z.failDeleteTagOnce == name {
		z.failDeleteTagOnce = ""
		z.mu.Unlock()
		return fakeCloudflareStatusError(http.StatusInternalServerError)
	}
	delete(z.tags, name)
	z.mu.Unlock()
	return nil
}

func (z *zonedTaggedAccessCloudflare) GetAccessCustomPage(context.Context, string) (flarecloudflare.AccessCustomPage, error) {
	return flarecloudflare.AccessCustomPage{}, fakeCloudflareStatusError(http.StatusNotFound)
}

func (z *zonedTaggedAccessCloudflare) GetAccessPolicy(_ context.Context, id string) (flarecloudflare.AccessPolicy, error) {
	z.mu.Lock()
	defer z.mu.Unlock()
	if policy, found := z.policies[id]; found {
		return policy, nil
	}
	return flarecloudflare.AccessPolicy{}, fakeCloudflareStatusError(http.StatusNotFound)
}

func (z *zonedTaggedAccessCloudflare) GetIdentityProvider(context.Context, string) (flarecloudflare.IdentityProvider, error) {
	return flarecloudflare.IdentityProvider{}, fakeCloudflareStatusError(http.StatusNotFound)
}

func (z *zonedTaggedAccessCloudflare) EnsureBypassPolicy(_ context.Context, name string) (flarecloudflare.AccessPolicy, error) {
	z.mu.Lock()
	defer z.mu.Unlock()
	policy := z.bypassPolicy
	policy.Name = name
	return policy, nil
}

func (z *zonedTaggedAccessCloudflare) tagNames() []string {
	z.mu.Lock()
	defer z.mu.Unlock()
	names := make([]string, 0, len(z.tags))
	for name := range z.tags {
		names = append(names, name)
	}
	slices.Sort(names)
	return names
}

var _ AccessApplicationCloudflareClient = (*zonedTaggedAccessCloudflare)(nil)

func newZoneChangeApplication(appType v1alpha1.AccessApplicationType, zone string) *v1alpha1.AccessApplication {
	app := &v1alpha1.AccessApplication{
		ObjectMeta: metav1.ObjectMeta{
			Name:       "app",
			Namespace:  "tenant",
			UID:        types.UID("app-uid-" + strings.ToLower(string(appType))),
			Generation: 1,
		},
		Spec: v1alpha1.AccessApplicationSpec{
			AccountRef:       corev1.LocalObjectReference{Name: "account"},
			Zone:             zone,
			Type:             appType,
			ManagementPolicy: v1alpha1.ManagementPolicyManaged,
			DeletionPolicy:   v1alpha1.DeletionPolicyDelete,
			Application:      v1alpha1.AccessApplicationSettings{Name: "tenant/app"},
			Policies: []v1alpha1.AccessApplicationPolicyReference{
				{ExternalRef: &v1alpha1.AccessApplicationPolicyExternalReference{PolicyID: "policy-allow"}},
			},
			Destinations: []v1alpha1.AccessApplicationDestinationSpec{
				{Type: v1alpha1.AccessApplicationDestinationWorker, Worker: &v1alpha1.AccessWorkerDestinationSpec{WorkerID: "worker-1"}},
			},
		},
	}
	switch appType {
	case v1alpha1.AccessApplicationTypeSelfHosted:
		app.Spec.SelfHosted = &v1alpha1.AccessSelfHostedApplicationSpec{}
	case v1alpha1.AccessApplicationTypeSSH:
		app.Spec.SSH = &v1alpha1.AccessSSHApplicationSpec{}
	case v1alpha1.AccessApplicationTypeVNC:
		app.Spec.VNC = &v1alpha1.AccessVNCApplicationSpec{}
	case v1alpha1.AccessApplicationTypeRDP:
		app.Spec.RDP = &v1alpha1.AccessRDPApplicationSpec{
			TargetCriteria: []v1alpha1.AccessTargetCriterion{{
				Port:             3389,
				Protocol:         v1alpha1.AccessTargetProtocolRDP,
				TargetAttributes: map[string][]string{"env": {"prod"}},
			}},
		}
	case v1alpha1.AccessApplicationTypeMCP:
		app.Spec.MCP = &v1alpha1.AccessMCPApplicationSpec{}
	}
	return app
}

func newZoneChangeDirectWorld(t *testing.T, app *v1alpha1.AccessApplication) (client.Client, *AccessApplicationReconciler, *zonedTaggedAccessCloudflare) {
	t.Helper()
	scheme := runtime.NewScheme()
	for _, add := range []func(*runtime.Scheme) error{corev1.AddToScheme, discoveryv1.AddToScheme, v1alpha1.AddToScheme, gatewayv1.Install} {
		if err := add(scheme); err != nil {
			t.Fatal(err)
		}
	}
	kube := accessApplicationTestClientBuilder(scheme).
		WithStatusSubresource(app).
		WithObjects(
			app,
			&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "tenant"}},
			&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "kube-system", UID: "cluster-uid"}},
		).Build()
	remote := newZonedTaggedAccessCloudflare()
	reconciler := &AccessApplicationReconciler{Client: kube, APIReader: kube, Scheme: scheme}
	return kube, reconciler, remote
}

func TestAccessApplicationZoneChangeKeepsLiveParentAndBypass(t *testing.T) {
	ctx := context.Background()
	ownerTag := accessDigestTag(accessOwnerTagPrefix, "cluster-uid:tenant/app:app-uid")
	inputFor := func(appType v1alpha1.AccessApplicationType) flarecloudflare.AccessApplicationInput {
		return flarecloudflare.AccessApplicationInput{
			Type:   flarecloudflare.AccessApplicationType(appType),
			Name:   "tenant/app",
			Domain: "app.example.test",
			Tags:   []string{accessManagedTag, ownerTag},
		}
	}

	typesToTest := []v1alpha1.AccessApplicationType{
		v1alpha1.AccessApplicationTypeSelfHosted,
		v1alpha1.AccessApplicationTypeSSH,
		v1alpha1.AccessApplicationTypeVNC,
		v1alpha1.AccessApplicationTypeRDP,
		v1alpha1.AccessApplicationTypeMCP,
	}
	transitions := []struct {
		name      string
		fromZone  string
		toZone    string
		wantMatch bool
	}{
		{name: "zone-a to zone-b", fromZone: zoneChangeZoneAID, toZone: zoneChangeZoneBID},
		{name: "zone-a to account", fromZone: zoneChangeZoneAID, toZone: ""},
		{name: "account to zone-b", fromZone: "", toZone: zoneChangeZoneBID},
		{name: "healthy control same zone", fromZone: zoneChangeZoneAID, toZone: zoneChangeZoneAID, wantMatch: true},
	}

	for _, appType := range typesToTest {
		for _, tc := range transitions {
			t.Run(string(appType)+"/"+tc.name, func(t *testing.T) {
				app := newZoneChangeApplication(appType, tc.fromZone)
				_, reconciler, remote := newZoneChangeDirectWorld(t, app)
				input := inputFor(appType)
				fromScope := flarecloudflare.AccessScope{ZoneID: tc.fromZone}
				toScope := flarecloudflare.AccessScope{ZoneID: tc.toZone}

				observed, err := reconciler.reconcileRemoteApplication(ctx, remote, testProxyAccountID, fromScope, app, input, ownerTag)
				if err != nil {
					t.Fatalf("initial reconcileRemoteApplication: %v", err)
				}
				app.Status.ApplicationID = observed.ID
				app.Status.ZoneID = tc.fromZone
				app.Status.Type = appType
				app.Status.OwnershipVerified = true

				_, err = reconciler.reconcileRemoteApplication(ctx, remote, testProxyAccountID, toScope, app, input, ownerTag)
				if tc.wantMatch {
					if err != nil {
						t.Fatalf("same-zone reconcile failed: %v", err)
					}
					if remote.zoneFake(tc.fromZone).ApplicationCount() != 1 {
						t.Fatalf("same-zone count = %d, want 1", remote.zoneFake(tc.fromZone).ApplicationCount())
					}
					return
				}
				if err == nil || !strings.Contains(err.Error(), "ownership conflict") {
					t.Fatalf("zone change error = %v, want ownership conflict", err)
				}
				if !remote.zoneFake(tc.fromZone).Has(observed.ID) {
					t.Fatalf("old zone %q lost bound application %q", tc.fromZone, observed.ID)
				}
				if got := remote.zoneFake(tc.toZone).ApplicationCount(); got != 0 {
					t.Fatalf("new zone %q created %d applications, want 0 (calls: %v)", tc.toZone, got, remote.zoneFake(tc.toZone).Calls())
				}
				if len(remote.zoneFake(tc.toZone).Calls()) != 0 {
					t.Fatalf("new zone %q calls = %v, want none", tc.toZone, remote.zoneFake(tc.toZone).Calls())
				}
			})
		}
	}

	for _, tc := range transitions {
		t.Run("Bypass/"+tc.name, func(t *testing.T) {
			app := newZoneChangeApplication(v1alpha1.AccessApplicationTypeSelfHosted, tc.fromZone)
			_, reconciler, remote := newZoneChangeDirectWorld(t, app)
			fromScope := flarecloudflare.AccessScope{ZoneID: tc.fromZone}
			toScope := flarecloudflare.AccessScope{ZoneID: tc.toZone}
			bypasses := []gatewayapi.AccessBypass{{Hostname: "api.example.test", Path: "/public"}}

			children, _, err := reconciler.reconcileBypassApplicationsForAccount(ctx, remote, fromScope, nil, app, bypasses, ownerTag, "cluster-uid")
			if err != nil {
				t.Fatalf("initial reconcileBypassApplicationsForAccount: %v", err)
			}
			if len(children) != 1 {
				t.Fatalf("initial bypass children = %+v, want 1", children)
			}
			app.Status.ApplicationID = "parent-id"
			app.Status.ZoneID = tc.fromZone
			app.Status.Type = v1alpha1.AccessApplicationTypeSelfHosted
			app.Status.OwnershipVerified = true
			app.Status.BypassApplications = children

			_, _, err = reconciler.reconcileBypassApplicationsForAccount(ctx, remote, toScope, nil, app, bypasses, ownerTag, "cluster-uid")
			if tc.wantMatch {
				if err != nil {
					t.Fatalf("same-zone bypass reconcile failed: %v", err)
				}
				if remote.zoneFake(tc.fromZone).ApplicationCount() != 1 {
					t.Fatalf("same-zone bypass count = %d, want 1", remote.zoneFake(tc.fromZone).ApplicationCount())
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), "ownership conflict") {
				t.Fatalf("bypass zone change error = %v, want ownership conflict", err)
			}
			if !remote.zoneFake(tc.fromZone).Has(children[0].ApplicationID) {
				t.Fatalf("old zone %q lost bypass child %q", tc.fromZone, children[0].ApplicationID)
			}
			if got := remote.zoneFake(tc.toZone).ApplicationCount(); got != 0 {
				t.Fatalf("new zone %q created %d bypass applications, want 0 (calls: %v)", tc.toZone, got, remote.zoneFake(tc.toZone).Calls())
			}
		})
	}
}

type zoneChangeFullWorld struct {
	kube                      client.Client
	reconciler                *AccessApplicationReconciler
	remote                    *zonedTaggedAccessCloudflare
	request                   ctrl.Request
	accountKey                types.NamespacedName
	tunnelKey                 types.NamespacedName
	gatewayKey                types.NamespacedName
	routeKey                  types.NamespacedName
	now                       time.Time
	failAUDCreateOnce         bool
	failStatusPatchOnce       bool
	failBypassStatusPatchOnce bool
	onAttemptPatch            func(context.Context, client.WithWatch, *v1alpha1.AccessApplication) error
}

func newZoneChangeFullWorld(t *testing.T, initialZone string, withBypass bool, mutate ...func(*v1alpha1.AccessApplication, *v1alpha1.CloudflareAccount)) *zoneChangeFullWorld {
	t.Helper()
	scheme := runtime.NewScheme()
	for _, add := range []func(*runtime.Scheme) error{corev1.AddToScheme, discoveryv1.AddToScheme, v1alpha1.AddToScheme, gatewayv1.Install} {
		if err := add(scheme); err != nil {
			t.Fatal(err)
		}
	}
	now := time.Date(2026, 2, 1, 0, 0, 0, 0, time.UTC)
	epoch := metav1.NewTime(now)
	group := gatewayv1.Group(v1alpha1.Group)
	gwConfigKind := gatewayv1.Kind("GatewayClassConfig")
	hostname := gatewayv1.Hostname("app.example.test")
	sectionDashboard := gatewayv1.SectionName("dashboard")
	sectionPublic := gatewayv1.SectionName("public")
	port := gatewayv1.PortNumber(8080)
	pathRoot := gatewayv1.HTTPPathMatch{Type: new(gatewayv1.PathMatchPathPrefix), Value: new("/")}
	pathPublic := gatewayv1.HTTPPathMatch{Type: new(gatewayv1.PathMatchPathPrefix), Value: new("/v1")}
	backend := gatewayv1.HTTPBackendRef{BackendRef: gatewayv1.BackendRef{BackendObjectReference: gatewayv1.BackendObjectReference{Name: "backend", Port: &port}}}

	rules := []gatewayv1.HTTPRouteRule{
		{Name: &sectionDashboard, Matches: []gatewayv1.HTTPRouteMatch{{Path: &pathRoot}}, BackendRefs: []gatewayv1.HTTPBackendRef{backend}},
	}
	if withBypass {
		rules = append(rules, gatewayv1.HTTPRouteRule{
			Name: &sectionPublic, Matches: []gatewayv1.HTTPRouteMatch{{Path: &pathPublic}}, BackendRefs: []gatewayv1.HTTPBackendRef{backend},
		})
	}

	app := &v1alpha1.AccessApplication{
		ObjectMeta: metav1.ObjectMeta{Name: "app", Namespace: "tenant", UID: "app-uid", Generation: 1},
		Spec: v1alpha1.AccessApplicationSpec{
			AccountRef: corev1.LocalObjectReference{Name: "account"},
			Zone:       initialZone,
			Type:       v1alpha1.AccessApplicationTypeSelfHosted,
			SelfHosted: &v1alpha1.AccessSelfHostedApplicationSpec{},
			TargetRefs: []gatewayv1.LocalPolicyTargetReferenceWithSectionName{{
				Group: gatewayv1.Group("gateway.networking.k8s.io"), Kind: "HTTPRoute", Name: "routes", SectionName: &sectionDashboard,
			}},
			Application: v1alpha1.AccessApplicationSettings{Name: "tenant/app", SessionDuration: "1h"},
			Policies: []v1alpha1.AccessApplicationPolicyReference{
				{ExternalRef: &v1alpha1.AccessApplicationPolicyExternalReference{PolicyID: "policy-allow"}},
			},
			OriginJWT:        v1alpha1.AccessOriginJWTSpec{Mode: v1alpha1.AccessOriginJWTModeRequired},
			ManagementPolicy: v1alpha1.ManagementPolicyManaged,
			DeletionPolicy:   v1alpha1.DeletionPolicyDelete,
		},
	}

	account := &v1alpha1.CloudflareAccount{
		ObjectMeta: metav1.ObjectMeta{Name: "account", Generation: 1},
		Spec: v1alpha1.CloudflareAccountSpec{
			AccountID:   "0123456789abcdef0123456789abcdef",
			Credentials: v1alpha1.CloudflareAccountCredentials{APITokenSecretRef: v1alpha1.NamespacedSecretKeyReference{Name: "token", Namespace: "tenant", Key: "token"}},
			Grants: []v1alpha1.CloudflareAccountGrant{{
				NamespaceSelector:    metav1.LabelSelector{},
				Hostnames:            []string{"*"},
				Zones:                []string{"*"},
				Exposures:            []v1alpha1.Exposure{v1alpha1.ExposurePublic},
				UnprotectedHostnames: []string{"app.example.test"},
				PlatformObjects:      v1alpha1.GrantPermissionAllowed,
			}},
		},
		Status: v1alpha1.CloudflareAccountStatus{
			Verified: v1alpha1.CloudflareAccountVerifiedStatus{
				AccountID: "0123456789abcdef0123456789abcdef",
				TeamName:  "team", AuthDomain: "team.cloudflareaccess.com",
				Zones: []v1alpha1.CloudflareVerifiedZone{
					{ID: zoneChangeZoneAID, Name: zoneChangeZoneAName},
					{ID: zoneChangeZoneBID, Name: zoneChangeZoneBName},
				},
			},
			Conditions: []metav1.Condition{
				{Type: v1alpha1.CloudflareAccountConditionAccepted, Status: metav1.ConditionTrue, Reason: "Accepted", ObservedGeneration: 1, LastTransitionTime: epoch},
				{Type: v1alpha1.CloudflareAccountConditionCredentialsValid, Status: metav1.ConditionTrue, Reason: "Verified", ObservedGeneration: 1, LastTransitionTime: epoch},
			},
		},
	}
	for _, fn := range mutate {
		fn(app, account)
	}

	gwConfig := &v1alpha1.GatewayClassConfig{
		ObjectMeta: metav1.ObjectMeta{Name: "gw-config"},
		Spec:       v1alpha1.GatewayClassConfigSpec{AccountRef: &corev1.LocalObjectReference{Name: "account"}},
	}
	gwClass := &gatewayv1.GatewayClass{
		ObjectMeta: metav1.ObjectMeta{Name: "flareway"},
		Spec: gatewayv1.GatewayClassSpec{
			ControllerName: gatewayapi.ControllerName,
			ParametersRef:  &gatewayv1.ParametersReference{Group: group, Kind: gwConfigKind, Name: "gw-config"},
		},
	}
	gateway := &gatewayv1.Gateway{
		ObjectMeta: metav1.ObjectMeta{Name: "gw", Namespace: "tenant", UID: "gw-uid"},
		Spec: gatewayv1.GatewaySpec{
			GatewayClassName: "flareway",
			Listeners:        []gatewayv1.Listener{{Name: sectionPublic, Protocol: gatewayv1.HTTPProtocolType, Port: 80, Hostname: &hostname}},
			Infrastructure:   &gatewayv1.GatewayInfrastructure{ParametersRef: &gatewayv1.LocalParametersReference{Group: group, Kind: "CloudflareTunnel", Name: "tunnel"}},
		},
	}
	tunnel := &v1alpha1.CloudflareTunnel{
		ObjectMeta: metav1.ObjectMeta{Name: "tunnel", Namespace: "tenant"},
		Spec: v1alpha1.CloudflareTunnelSpec{
			AccountRef:       corev1.LocalObjectReference{Name: "account"},
			Tunnel:           v1alpha1.CloudflareTunnelRemoteSpec{Name: "remote-tunnel"},
			ManagementPolicy: v1alpha1.ManagementPolicyManaged,
			DeletionPolicy:   v1alpha1.DeletionPolicyDelete,
			DNS:              v1alpha1.CloudflareTunnelDNSConfig{Mode: v1alpha1.DNSModeExternal},
		},
		Status: v1alpha1.CloudflareTunnelStatus{
			GatewayRef:    &corev1.LocalObjectReference{Name: "gw"},
			GatewayUID:    "gw-uid",
			ConfigVersion: v1alpha1.CloudflareTunnelConfigVersion{Desired: 1, Applied: 1},
		},
	}
	route := &gatewayv1.HTTPRoute{
		ObjectMeta: metav1.ObjectMeta{Name: "routes", Namespace: "tenant"},
		Spec: gatewayv1.HTTPRouteSpec{
			CommonRouteSpec: gatewayv1.CommonRouteSpec{ParentRefs: []gatewayv1.ParentReference{{Name: "gw", SectionName: &sectionPublic}}},
			Rules:           rules,
		},
	}
	service := &corev1.Service{
		ObjectMeta: metav1.ObjectMeta{Name: "backend", Namespace: "tenant"},
		Spec:       corev1.ServiceSpec{Ports: []corev1.ServicePort{{Name: "http", Port: 8080}}, Selector: map[string]string{"app": "backend"}},
	}

	world := &zoneChangeFullWorld{
		remote:     newZonedTaggedAccessCloudflare(),
		request:    ctrl.Request{NamespacedName: client.ObjectKeyFromObject(app)},
		accountKey: client.ObjectKeyFromObject(account),
		tunnelKey:  client.ObjectKeyFromObject(tunnel),
		gatewayKey: client.ObjectKeyFromObject(gateway),
		routeKey:   client.ObjectKeyFromObject(route),
		now:        now,
	}

	kube := accessApplicationTestClientBuilder(scheme).
		WithStatusSubresource(app, account, tunnel).
		WithObjects(
			app, account, gwConfig, gwClass, gateway, tunnel, route, service,
			&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "tenant"}},
			&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "kube-system", UID: "cluster-uid"}},
			&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: accessApplicationAUDNamespace}},
			&corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: "token", Namespace: "tenant"}, Data: map[string][]byte{"token": []byte("test-token")}},
		).
		WithInterceptorFuncs(interceptor.Funcs{
			Create: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.CreateOption) error {
				if world.failAUDCreateOnce {
					if secret, ok := obj.(*corev1.Secret); ok && secret.Namespace == accessApplicationAUDNamespace && strings.HasPrefix(secret.Name, "aud-") {
						world.failAUDCreateOnce = false
						return apierrors.NewServiceUnavailable("injected AUD handoff write failure")
					}
				}
				return c.Create(ctx, obj, opts...)
			},
			Patch: func(ctx context.Context, c client.WithWatch, obj client.Object, patch client.Patch, opts ...client.PatchOption) error {
				if world.onAttemptPatch != nil {
					if target, ok := obj.(*v1alpha1.AccessApplication); ok {
						if _, hasAttempt := target.Annotations[accessApplicationRemoteAttemptAnnotation]; hasAttempt {
							if err := world.onAttemptPatch(ctx, c, target); err != nil {
								return err
							}
						}
					}
				}
				return c.Patch(ctx, obj, patch, opts...)
			},
			SubResourcePatch: func(ctx context.Context, c client.Client, subResourceName string, obj client.Object, patch client.Patch, opts ...client.SubResourcePatchOption) error {
				if world.failStatusPatchOnce && subResourceName == "status" {
					if _, ok := obj.(*v1alpha1.AccessApplication); ok {
						world.failStatusPatchOnce = false
						return apierrors.NewServiceUnavailable("injected AccessApplication status patch failure")
					}
				}
				if world.failBypassStatusPatchOnce && subResourceName == "status" {
					if target, ok := obj.(*v1alpha1.AccessApplication); ok && len(target.Status.BypassApplications) > 0 {
						world.failBypassStatusPatchOnce = false
						return apierrors.NewServiceUnavailable("injected AccessApplication bypass status patch failure")
					}
				}
				return c.SubResource("status").Patch(ctx, obj, patch, opts...)
			},
		}).
		Build()

	world.kube = kube
	world.reconciler = &AccessApplicationReconciler{
		Client: kube, APIReader: kube, Scheme: scheme, OperatorNamespace: accessApplicationAUDNamespace,
		NewCloudflareClient: func(string, string) (flarecloudflare.AccessAPI, error) { return world.remote, nil },
		Now:                 func() time.Time { return world.now },
		Freshness:           freshness.DefaultPolicy(),
		Invalidator:         freshness.NewLatch(),
	}
	return world
}

func (w *zoneChangeFullWorld) stored(t *testing.T) v1alpha1.AccessApplication {
	t.Helper()
	var app v1alpha1.AccessApplication
	if err := w.kube.Get(context.Background(), w.request.NamespacedName, &app); err != nil {
		t.Fatalf("get AccessApplication: %v", err)
	}
	return app
}

func (w *zoneChangeFullWorld) reconcile(t *testing.T) (ctrl.Result, error) {
	t.Helper()
	w.now = w.now.Add(time.Second)
	return w.reconciler.Reconcile(context.Background(), w.request)
}

func (w *zoneChangeFullWorld) setTunnelGuard(t *testing.T, guard v1alpha1.HostnameGuard, protectionDomain string, version int64) {
	t.Helper()
	ctx := context.Background()
	var tunnel v1alpha1.CloudflareTunnel
	if err := w.kube.Get(ctx, w.tunnelKey, &tunnel); err != nil {
		t.Fatalf("get tunnel: %v", err)
	}
	tunnel.Status.ConfigVersion = v1alpha1.CloudflareTunnelConfigVersion{Desired: version, Applied: version}
	var appGeneration int64
	var app v1alpha1.AccessApplication
	if err := w.kube.Get(ctx, w.request.NamespacedName, &app); err == nil {
		appGeneration = app.Generation
	}
	tunnel.Status.Hostnames = []v1alpha1.CloudflareTunnelHostnameStatus{{
		Hostname:                    "app.example.test",
		ProtectionDomain:            protectionDomain,
		AccessApplication:           w.request.Namespace + "/" + w.request.Name,
		Guard:                       guard,
		AppliedVersion:              version,
		AccessApplicationGeneration: appGeneration,
	}}
	if err := w.kube.Status().Update(ctx, &tunnel); err != nil {
		t.Fatalf("update tunnel status: %v", err)
	}
}

func (w *zoneChangeFullWorld) converge(t *testing.T) v1alpha1.AccessApplication {
	t.Helper()
	// Pass 1: finalizer. Pass 2: remote create (Programmed=False until tunnel forwards).
	for _, step := range []string{"finalizer", "create"} {
		if _, err := w.reconcile(t); err != nil {
			t.Fatalf("%s reconcile: %v", step, err)
		}
	}
	app := w.stored(t)
	if len(app.Status.DataPlanes) == 0 {
		t.Fatalf("expected non-empty DataPlanes after create pass: %#v", app.Status)
	}
	w.setTunnelGuard(t, v1alpha1.HostnameGuardForwarding, app.Status.DataPlanes[0].ProtectionDomain, 1)
	if _, err := w.reconcile(t); err != nil {
		t.Fatalf("converge reconcile: %v", err)
	}
	app = w.stored(t)
	if !meta.IsStatusConditionTrue(app.Status.Conditions, accessApplicationConditionProgrammed) {
		t.Fatalf("expected Programmed=True after converge, got conditions=%#v", app.Status.Conditions)
	}
	return app
}

func (w *zoneChangeFullWorld) updateSpec(t *testing.T, fn func(*v1alpha1.AccessApplicationSpec)) {
	t.Helper()
	ctx := context.Background()
	var app v1alpha1.AccessApplication
	if err := w.kube.Get(ctx, w.request.NamespacedName, &app); err != nil {
		t.Fatalf("get app: %v", err)
	}
	fn(&app.Spec)
	app.Generation++
	if err := w.kube.Update(ctx, &app); err != nil {
		t.Fatalf("update app spec: %v", err)
	}
}

func (w *zoneChangeFullWorld) removeBypassRuleFromRoute(t *testing.T) {
	t.Helper()
	ctx := context.Background()
	var route gatewayv1.HTTPRoute
	if err := w.kube.Get(ctx, w.routeKey, &route); err != nil {
		t.Fatalf("get route: %v", err)
	}
	route.Spec.Rules = route.Spec.Rules[:1]
	if err := w.kube.Update(ctx, &route); err != nil {
		t.Fatalf("update route: %v", err)
	}
}

func (w *zoneChangeFullWorld) markDeleting(t *testing.T) {
	t.Helper()
	ctx := context.Background()
	var app v1alpha1.AccessApplication
	if err := w.kube.Get(ctx, w.request.NamespacedName, &app); err != nil {
		t.Fatalf("get app: %v", err)
	}
	if err := w.kube.Delete(ctx, &app); err != nil {
		t.Fatalf("delete app: %v", err)
	}
}

func TestAccessApplicationFullReconcileZoneConflictRevocationAndRestore(t *testing.T) {
	for _, tc := range []struct {
		name     string
		fromName string
		fromID   string
		toName   string
		toID     string
	}{
		{name: "zone-a to zone-b", fromName: zoneChangeZoneAName, fromID: zoneChangeZoneAID, toName: zoneChangeZoneBName, toID: zoneChangeZoneBID},
		{name: "account to zone-b", fromName: "", fromID: "", toName: zoneChangeZoneBName, toID: zoneChangeZoneBID},
		{name: "zone-a to account", fromName: zoneChangeZoneAName, fromID: zoneChangeZoneAID, toName: "", toID: ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := newZoneChangeFullWorld(t, tc.fromName, true)
			converged := w.converge(t)
			parentID := converged.Status.ApplicationID
			if len(converged.Status.BypassApplications) != 1 || converged.Status.ZoneID != tc.fromID {
				t.Fatalf("converged status = %#v, want 1 bypass and ZoneID=%q", converged.Status, tc.fromID)
			}
			childID := converged.Status.BypassApplications[0].ApplicationID

			// Change spec.zone while parent and bypass live in fromID.
			w.updateSpec(t, func(spec *v1alpha1.AccessApplicationSpec) { spec.Zone = tc.toName })
			if _, err := w.reconcile(t); err != nil {
				t.Fatalf("conflict reconcile: %v", err)
			}
			afterConflict := w.stored(t)
			if afterConflict.Status.ApplicationID != parentID || afterConflict.Status.ZoneID != tc.fromID || len(afterConflict.Status.BypassApplications) != 1 || afterConflict.Status.BypassApplications[0].ApplicationID != childID {
				t.Fatalf("status overwritten on conflict: %#v", afterConflict.Status)
			}
			if meta.IsStatusConditionTrue(afterConflict.Status.Conditions, accessApplicationConditionProgrammed) {
				t.Fatal("expected Programmed=False on zone conflict")
			}
			if _, latched := afterConflict.Annotations[accessApplicationRevocationAnnotation]; !latched {
				t.Fatal("expected revocation latch after zone conflict")
			}
			if w.remote.zoneFake(tc.toID).ApplicationCount() != 0 || len(w.remote.zoneFake(tc.toID).Calls()) != 0 {
				t.Fatalf("new zone %q mutated on conflict: calls=%v", tc.toID, w.remote.zoneFake(tc.toID).Calls())
			}

			// Acknowledge tunnel block -> must revoke in fromID ONCE and keep the latch (no hot loop).
			w.setTunnelGuard(t, v1alpha1.HostnameGuardBlocked, converged.Status.DataPlanes[0].ProtectionDomain, 2)
			if _, err := w.reconcile(t); err != nil {
				t.Fatalf("ack reconcile: %v", err)
			}
			revokesAfterFirstAck := countAccessCallsWithPrefix(w.remote.zoneFake(tc.fromID).Calls(), "Revoke:")
			if revokesAfterFirstAck != 2 {
				t.Fatalf("old zone revoke calls = %v (count=%d), want 2 (parent + bypass)", w.remote.zoneFake(tc.fromID).Calls(), revokesAfterFirstAck)
			}
			if got := countAccessCallsWithPrefix(w.remote.zoneFake(tc.toID).Calls(), "Revoke:"); got != 0 {
				t.Fatalf("new zone got unexpected revoke calls: %v", w.remote.zoneFake(tc.toID).Calls())
			}
			afterAck := w.stored(t)
			if afterAck.Status.Revocation == nil || !afterAck.Status.Revocation.TokensRevoked {
				t.Fatalf("expected Status.Revocation.TokensRevoked=true, got %#v", afterAck.Status.Revocation)
			}
			if _, latched := afterAck.Annotations[accessApplicationRevocationAnnotation]; !latched {
				t.Fatal("revocation latch was cleared during persistent zone conflict (hot-loop regression)")
			}

			// Repeated reconciles while conflict persists must NOT re-revoke or clear latch.
			for i := range 3 {
				if _, err := w.reconcile(t); err != nil {
					t.Fatalf("repeat conflict reconcile %d: %v", i, err)
				}
			}
			if got := countAccessCallsWithPrefix(w.remote.zoneFake(tc.fromID).Calls(), "Revoke:"); got != revokesAfterFirstAck {
				t.Fatalf("hot-loop regression: revoke calls grew from %d to %d: %v", revokesAfterFirstAck, got, w.remote.zoneFake(tc.fromID).Calls())
			}

			// Restore spec.zone -> latch clears and application reconverges without duplicating.
			w.updateSpec(t, func(spec *v1alpha1.AccessApplicationSpec) { spec.Zone = tc.fromName })
			if _, err := w.reconcile(t); err != nil {
				t.Fatalf("restore clear-latch reconcile: %v", err)
			}
			w.setTunnelGuard(t, v1alpha1.HostnameGuardForwarding, converged.Status.DataPlanes[0].ProtectionDomain, 3)
			if _, err := w.reconcile(t); err != nil {
				t.Fatalf("restore converge reconcile: %v", err)
			}
			restored := w.stored(t)
			if !meta.IsStatusConditionTrue(restored.Status.Conditions, accessApplicationConditionProgrammed) {
				t.Fatalf("expected Programmed=True after zone restore, got %#v", restored.Status.Conditions)
			}
			if restored.Status.ApplicationID != parentID || w.remote.zoneFake(tc.fromID).ApplicationCount() != 2 {
				t.Fatalf("restore changed remote identity: id=%q count=%d", restored.Status.ApplicationID, w.remote.zoneFake(tc.fromID).ApplicationCount())
			}
		})
	}
}

func TestAccessApplicationZoneChangeBypassEdgeCases(t *testing.T) {
	ctx := context.Background()

	t.Run("QA-03 parent OOB deleted in old zone with live bypass child blocks move", func(t *testing.T) {
		w := newZoneChangeFullWorld(t, zoneChangeZoneAName, true)
		converged := w.converge(t)
		parentID := converged.Status.ApplicationID
		childID := converged.Status.BypassApplications[0].ApplicationID

		if err := w.remote.DeleteAccessApplication(ctx, flarecloudflare.AccessScope{ZoneID: zoneChangeZoneAID}, parentID); err != nil {
			t.Fatal(err)
		}
		w.updateSpec(t, func(spec *v1alpha1.AccessApplicationSpec) { spec.Zone = zoneChangeZoneBName })
		if _, err := w.reconcile(t); err != nil {
			t.Fatalf("reconcile: %v", err)
		}
		if w.remote.zoneFake(zoneChangeZoneBID).ApplicationCount() != 0 {
			t.Fatalf("split-brain: created parent in zone-b while bypass child lived in zone-a: %v", w.remote.zoneFake(zoneChangeZoneBID).Calls())
		}
		if !w.remote.zoneFake(zoneChangeZoneAID).Has(childID) {
			t.Fatalf("old zone lost bypass child %q", childID)
		}
		if got := w.stored(t).Status.ZoneID; got != zoneChangeZoneAID {
			t.Fatalf("Status.ZoneID = %q, want preserved %q", got, zoneChangeZoneAID)
		}
	})

	t.Run("QA-04 route carve-out removed simultaneously with zone change blocks then prunes on restore", func(t *testing.T) {
		for _, delPolicy := range []v1alpha1.DeletionPolicy{v1alpha1.DeletionPolicyDelete, v1alpha1.DeletionPolicyOrphan} {
			t.Run(string(delPolicy), func(t *testing.T) {
				w := newZoneChangeFullWorld(t, zoneChangeZoneAName, true, func(app *v1alpha1.AccessApplication, _ *v1alpha1.CloudflareAccount) {
					app.Spec.Bypass.Children = []v1alpha1.AccessBypassChildSpec{{
						Hostname:       "app.example.test",
						Path:           "/v1",
						DeletionPolicy: delPolicy,
					}}
				})
				converged := w.converge(t)
				childID := converged.Status.BypassApplications[0].ApplicationID

				w.removeBypassRuleFromRoute(t)
				w.updateSpec(t, func(spec *v1alpha1.AccessApplicationSpec) {
					spec.Zone = zoneChangeZoneBName
					spec.Bypass.Children = nil
				})
				if _, err := w.reconcile(t); err != nil {
					t.Fatalf("conflict reconcile: %v", err)
				}
				if !w.remote.zoneFake(zoneChangeZoneAID).Has(childID) {
					t.Fatalf("removed bypass child %q disappeared unexpectedly", childID)
				}
				if got := len(w.stored(t).Status.BypassApplications); got != 1 {
					t.Fatalf("BypassApplications len = %d, want 1 preserved during conflict", got)
				}

				// Restore spec.zone -> child pruned cleanly in zone-a per delPolicy.
				w.updateSpec(t, func(spec *v1alpha1.AccessApplicationSpec) { spec.Zone = zoneChangeZoneAName })
				w.setTunnelGuard(t, v1alpha1.HostnameGuardBlocked, converged.Status.DataPlanes[0].ProtectionDomain, 2)
				if _, err := w.reconcile(t); err != nil {
					t.Fatalf("clear latch: %v", err)
				}
				w.setTunnelGuard(t, v1alpha1.HostnameGuardForwarding, converged.Status.DataPlanes[0].ProtectionDomain, 3)
				if _, err := w.reconcile(t); err != nil {
					t.Fatalf("prune after restore: %v", err)
				}
				if delPolicy == v1alpha1.DeletionPolicyDelete && w.remote.zoneFake(zoneChangeZoneAID).Has(childID) {
					t.Fatalf("expected Delete bypass child %q removed from zone-a", childID)
				}
				if delPolicy == v1alpha1.DeletionPolicyOrphan {
					obs, err := w.remote.GetAccessApplication(ctx, flarecloudflare.AccessScope{ZoneID: zoneChangeZoneAID}, childID)
					if err != nil {
						t.Fatalf("expected Orphan bypass child %q retained in zone-a: %v", childID, err)
					}
					if len(obs.Tags) != 0 {
						t.Fatalf("expected Orphan bypass child tags stripped, got %v", obs.Tags)
					}
				}
				if len(w.stored(t).Status.BypassApplications) != 0 {
					t.Fatalf("expected empty BypassApplications after prune, got %#v", w.stored(t).Status.BypassApplications)
				}
			})
		}
	})

	t.Run("QA-05 both parent and bypass OOB deleted allows move to new zone", func(t *testing.T) {
		for _, from := range []struct{ name, id string }{{zoneChangeZoneAName, zoneChangeZoneAID}, {"", ""}} {
			t.Run("from_"+from.id, func(t *testing.T) {
				w := newZoneChangeFullWorld(t, from.name, true)
				converged := w.converge(t)
				if err := w.remote.DeleteAccessApplication(ctx, flarecloudflare.AccessScope{ZoneID: from.id}, converged.Status.ApplicationID); err != nil {
					t.Fatal(err)
				}
				if err := w.remote.DeleteAccessApplication(ctx, flarecloudflare.AccessScope{ZoneID: from.id}, converged.Status.BypassApplications[0].ApplicationID); err != nil {
					t.Fatal(err)
				}
				w.updateSpec(t, func(spec *v1alpha1.AccessApplicationSpec) { spec.Zone = zoneChangeZoneBName })
				if _, err := w.reconcile(t); err != nil {
					t.Fatalf("move after OOB delete: %v", err)
				}
				moved := w.stored(t)
				if moved.Status.ZoneID != zoneChangeZoneBID || moved.Status.ApplicationID == converged.Status.ApplicationID || len(moved.Status.BypassApplications) != 1 {
					t.Fatalf("moved status = %#v", moved.Status)
				}
				if !w.remote.zoneFake(zoneChangeZoneBID).Has(moved.Status.ApplicationID) || !w.remote.zoneFake(zoneChangeZoneBID).Has(moved.Status.BypassApplications[0].ApplicationID) {
					t.Fatalf("moved apps missing in zone-b")
				}
			})
		}
	})

	t.Run("QA-06 simultaneous rename and zone change catches renamed old parent", func(t *testing.T) {
		w := newZoneChangeFullWorld(t, zoneChangeZoneAName, false)
		converged := w.converge(t)
		w.updateSpec(t, func(spec *v1alpha1.AccessApplicationSpec) {
			spec.Zone = zoneChangeZoneBName
			spec.Application.Name = "tenant/renamed"
		})
		if _, err := w.reconcile(t); err != nil {
			t.Fatalf("reconcile: %v", err)
		}
		if w.remote.zoneFake(zoneChangeZoneBID).ApplicationCount() != 0 || !w.remote.zoneFake(zoneChangeZoneAID).Has(converged.Status.ApplicationID) {
			t.Fatalf("simultaneous rename bypassed recorded-zone check")
		}
	})
}

func TestAccessApplicationDeletionAndTargetLossAfterZoneChange(t *testing.T) {
	ctx := context.Background()

	cases := []struct {
		name      string
		fromName  string
		fromID    string
		toName    string
		revokeGnt bool
		orphanByp bool
	}{
		{name: "zone-a to zone-b granted delete", fromName: zoneChangeZoneAName, fromID: zoneChangeZoneAID, toName: zoneChangeZoneBName},
		{name: "zone-a to account granted delete", fromName: zoneChangeZoneAName, fromID: zoneChangeZoneAID, toName: ""},
		{name: "account to zone-b granted delete", fromName: "", fromID: "", toName: zoneChangeZoneBName},
		{name: "zone-a to unverified granted delete", fromName: zoneChangeZoneAName, fromID: zoneChangeZoneAID, toName: "unverified.example.test"},
		{name: "account to unverified granted delete", fromName: "", fromID: "", toName: "unverified.example.test"},
		{name: "account to zone-b grant-revoked orphan bypass", fromName: "", fromID: "", toName: zoneChangeZoneBName, revokeGnt: true, orphanByp: true},
	}

	for _, tc := range cases {
		t.Run("Delete/"+tc.name, func(t *testing.T) {
			w := newZoneChangeFullWorld(t, tc.fromName, true, func(app *v1alpha1.AccessApplication, _ *v1alpha1.CloudflareAccount) {
				if tc.orphanByp {
					app.Spec.Bypass.Children = []v1alpha1.AccessBypassChildSpec{{
						Hostname: "app.example.test", Path: "/v1", DeletionPolicy: v1alpha1.DeletionPolicyOrphan,
					}}
				}
			})
			converged := w.converge(t)
			parentID := converged.Status.ApplicationID
			childID := converged.Status.BypassApplications[0].ApplicationID

			if tc.revokeGnt {
				var acct v1alpha1.CloudflareAccount
				if err := w.kube.Get(ctx, w.accountKey, &acct); err != nil {
					t.Fatal(err)
				}
				acct.Spec.Grants[0].NamespaceSelector = metav1.LabelSelector{MatchLabels: map[string]string{"other": "only"}}
				if err := w.kube.Update(ctx, &acct); err != nil {
					t.Fatal(err)
				}
			}
			w.updateSpec(t, func(spec *v1alpha1.AccessApplicationSpec) { spec.Zone = tc.toName })
			w.markDeleting(t)
			if _, err := w.reconcile(t); err != nil {
				t.Fatalf("delete latch reconcile: %v", err)
			}
			w.setTunnelGuard(t, v1alpha1.HostnameGuardBlocked, converged.Status.DataPlanes[0].ProtectionDomain, 2)
			if _, err := w.reconcile(t); err != nil {
				t.Fatalf("delete cleanup reconcile: %v", err)
			}

			var gone v1alpha1.AccessApplication
			if err := w.kube.Get(ctx, w.request.NamespacedName, &gone); !apierrors.IsNotFound(err) {
				t.Fatalf("expected AccessApplication finalized and deleted, got err=%v finalizers=%v conditions=%#v", err, gone.Finalizers, gone.Status.Conditions)
			}
			if w.remote.zoneFake(tc.fromID).Has(parentID) {
				t.Fatalf("old parent %q orphaned in %q", parentID, tc.fromID)
			}
			if tc.orphanByp {
				obs, err := w.remote.GetAccessApplication(ctx, flarecloudflare.AccessScope{ZoneID: tc.fromID}, childID)
				if err != nil || len(obs.Tags) != 0 {
					t.Fatalf("expected orphaned bypass child %q untagged in %q: obs=%#v err=%v", childID, tc.fromID, obs, err)
				}
			} else if w.remote.zoneFake(tc.fromID).Has(childID) {
				t.Fatalf("old bypass child %q orphaned in %q", childID, tc.fromID)
			}
			if gotTags := w.remote.tagNames(); !slices.Equal(gotTags, []string{accessManagedTag}) {
				t.Fatalf("expected only shared %q tag retained after cleanup, got %v", accessManagedTag, gotTags)
			}
			if got := countAccessCallsWithPrefix(w.remote.zoneFake(tc.fromID).Calls(), "Revoke:"); got != 2 {
				t.Fatalf("expected 2 Revoke calls in %q, got %v", tc.fromID, w.remote.zoneFake(tc.fromID).Calls())
			}
		})

		t.Run("TargetLoss/"+tc.name, func(t *testing.T) {
			if tc.revokeGnt {
				return // TargetLoss requires valid grant unless TargetNotFound precedes grant evaluation; covered in Delete above.
			}
			w := newZoneChangeFullWorld(t, tc.fromName, true)
			converged := w.converge(t)
			parentID := converged.Status.ApplicationID
			childID := converged.Status.BypassApplications[0].ApplicationID

			if tc.toName == "unverified.example.test" {
				// Changing spec.zone to an unverified zone preserves LKG (no false 403/revocation)
				// while direct TargetLoss invalidation still revokes and cleans up remote apps
				// in the recorded scope.
				w.updateSpec(t, func(spec *v1alpha1.AccessApplicationSpec) { spec.Zone = tc.toName })
				if _, err := w.reconcile(t); err != nil {
					t.Fatalf("unverified zone LKG reconcile: %v", err)
				}
				if got := countAccessCallsWithPrefix(w.remote.zoneFake(tc.fromID).Calls(), "Revoke:"); got != 0 {
					t.Fatalf("expected 0 Revoke calls on unverified zone typo in %q, got %v", tc.fromID, w.remote.zoneFake(tc.fromID).Calls())
				}
				current := w.stored(t)
				loss := rejectedCompilationLoss("Gateway tenant/gw was not found", gatewayapi.AccessTargetLossGateway)
				if _, err := w.reconciler.reconcileInvalidation(ctx, &current, loss); err != nil {
					t.Fatalf("unverified TargetLoss latch reconcile: %v", err)
				}
				w.setTunnelGuard(t, v1alpha1.HostnameGuardBlocked, converged.Status.DataPlanes[0].ProtectionDomain, 2)
				current = w.stored(t)
				if _, err := w.reconciler.reconcileInvalidation(ctx, &current, loss); err != nil {
					t.Fatalf("unverified TargetLoss cleanup reconcile: %v", err)
				}
			} else {
				// Delete the target Gateway (AccessTargetLossGateway) and change spec.zone simultaneously.
				if err := w.kube.Delete(ctx, &gatewayv1.Gateway{ObjectMeta: metav1.ObjectMeta{Name: w.gatewayKey.Name, Namespace: w.gatewayKey.Namespace}}); err != nil {
					t.Fatal(err)
				}
				w.updateSpec(t, func(spec *v1alpha1.AccessApplicationSpec) { spec.Zone = tc.toName })
				if _, err := w.reconcile(t); err != nil {
					t.Fatalf("TargetLoss latch reconcile: %v", err)
				}
				w.setTunnelGuard(t, v1alpha1.HostnameGuardBlocked, converged.Status.DataPlanes[0].ProtectionDomain, 2)
				if _, err := w.reconcile(t); err != nil {
					t.Fatalf("TargetLoss cleanup reconcile: %v", err)
				}
			}
			after := w.stored(t)
			if after.Status.ApplicationID != "" || after.Status.ZoneID != "" || after.Status.Type != "" || after.Status.OwnershipVerified || len(after.Status.BypassApplications) != 0 {
				t.Fatalf("TargetLoss left stale status: %#v", after.Status)
			}
			if _, ok := after.Annotations[accessApplicationRemoteAttemptAnnotation]; ok {
				t.Fatal("TargetLoss left access-remote-attempt annotation behind")
			}
			if w.remote.zoneFake(tc.fromID).Has(parentID) || w.remote.zoneFake(tc.fromID).Has(childID) {
				t.Fatalf("TargetLoss orphaned remote apps in %q", tc.fromID)
			}
			if gotTags := w.remote.tagNames(); !slices.Equal(gotTags, []string{accessManagedTag}) {
				t.Fatalf("TargetLoss left unexpected tags %v", gotTags)
			}
		})
	}
}

func TestAccessApplicationAdoptByIdObserveOnlyAndCrashWindows(t *testing.T) {
	ctx := context.Background()

	t.Run("QA-09 AdoptById blocks zone change with new externalRef over owned app", func(t *testing.T) {
		w := newZoneChangeFullWorld(t, zoneChangeZoneAName, true)
		converged := w.converge(t)
		// Seed a target app in zone-b to adopt.
		if _, err := w.remote.CreateAccessApplication(ctx, flarecloudflare.AccessScope{ZoneID: zoneChangeZoneBID}, flarecloudflare.AccessApplicationInput{
			Type: flarecloudflare.AccessApplicationTypeSelfHosted, Name: "ext-b", Domain: "ext-b.example.test",
		}); err != nil {
			t.Fatal(err)
		}
		if _, err := w.remote.CreateAccessApplication(ctx, flarecloudflare.AccessScope{ZoneID: zoneChangeZoneBID}, flarecloudflare.AccessApplicationInput{
			Type: flarecloudflare.AccessApplicationTypeSelfHosted, Name: "ext-b-bypass", Domain: "ext-b.example.test/v1",
		}); err != nil {
			t.Fatal(err)
		}
		w.updateSpec(t, func(spec *v1alpha1.AccessApplicationSpec) {
			spec.Zone = zoneChangeZoneBName
			spec.Adoption = v1alpha1.AdoptionSpec{Mode: v1alpha1.AdoptionModeAdoptByID, Expect: v1alpha1.AdoptionExpect{Name: "ext-b"}}
			spec.ExternalRef = &v1alpha1.AccessApplicationExternalReference{ApplicationID: "access-app-3"}
			spec.Bypass.Children = []v1alpha1.AccessBypassChildSpec{{
				Hostname: "app.example.test", Path: "/v1",
				Adoption:    v1alpha1.AdoptionSpec{Mode: v1alpha1.AdoptionModeAdoptByID, Expect: v1alpha1.AdoptionExpect{Name: "ext-b-bypass"}},
				ExternalRef: &v1alpha1.AccessApplicationExternalReference{ApplicationID: "access-app-4"},
			}}
		})
		if _, err := w.reconcile(t); err != nil {
			t.Fatalf("reconcile: %v", err)
		}
		if !w.remote.zoneFake(zoneChangeZoneAID).Has(converged.Status.ApplicationID) || !w.remote.zoneFake(zoneChangeZoneAID).Has(converged.Status.BypassApplications[0].ApplicationID) {
			t.Fatal("AdoptById zone change orphaned owned old-zone parent/bypass")
		}
		if w.stored(t).Status.ZoneID != zoneChangeZoneAID {
			t.Fatalf("Status.ZoneID overwritten to %q", w.stored(t).Status.ZoneID)
		}
	})

	t.Run("QA-09 ObserveOnly to Managed AdoptById across zones succeeds when unowned", func(t *testing.T) {
		w := newZoneChangeFullWorld(t, zoneChangeZoneAName, false, func(app *v1alpha1.AccessApplication, _ *v1alpha1.CloudflareAccount) {
			app.Spec.ManagementPolicy = v1alpha1.ManagementPolicyObserveOnly
			app.Spec.ExternalRef = &v1alpha1.AccessApplicationExternalReference{ApplicationID: "ext-a"}
		})
		w.remote.zoneFake(zoneChangeZoneAID).Put(flarecloudflare.AccessApplication{
			ID: "ext-a", AUD: "aud-ext-a", Type: flarecloudflare.AccessApplicationTypeSelfHosted, Name: "ext-a", Domain: "app.example.test",
		})
		w.remote.zoneFake(zoneChangeZoneBID).Put(flarecloudflare.AccessApplication{
			ID: "ext-b", AUD: "aud-ext-b", Type: flarecloudflare.AccessApplicationTypeSelfHosted, Name: "ext-b", Domain: "app.example.test",
		})
		if _, err := w.reconcile(t); err != nil {
			t.Fatalf("finalizer: %v", err)
		}
		if _, err := w.reconcile(t); err != nil {
			t.Fatalf("observe pass: %v", err)
		}
		if obs := w.stored(t); obs.Status.ApplicationID != "ext-a" || !obs.Status.OwnershipVerified {
			t.Fatalf("unexpected ObserveOnly status: %#v", obs.Status)
		}
		w.updateSpec(t, func(spec *v1alpha1.AccessApplicationSpec) {
			spec.ManagementPolicy = v1alpha1.ManagementPolicyManaged
			spec.Adoption = v1alpha1.AdoptionSpec{Mode: v1alpha1.AdoptionModeAdoptByID, Expect: v1alpha1.AdoptionExpect{Name: "ext-b"}}
			spec.Zone = zoneChangeZoneBName
			spec.ExternalRef = &v1alpha1.AccessApplicationExternalReference{ApplicationID: "ext-b"}
		})
		if _, err := w.reconcile(t); err != nil {
			t.Fatalf("adopt in zone-b: %v", err)
		}
		if got := w.stored(t); got.Status.ApplicationID != "ext-b" || got.Status.ZoneID != zoneChangeZoneBID {
			t.Fatalf("ObserveOnly->AdoptById in zone-b blocked unexpectedly: %#v", got.Status)
		}
	})

	t.Run("QA-10 persistParentIdentity and persistChildID keep ZoneID across post-write failure", func(t *testing.T) {
		w := newZoneChangeFullWorld(t, zoneChangeZoneAName, true)
		w.failAUDCreateOnce = true
		if _, err := w.reconcile(t); err != nil {
			t.Fatalf("finalizer: %v", err)
		}
		if _, err := w.reconcile(t); err != nil {
			t.Fatalf("create with AUD failure: %v", err)
		}
		afterFail := w.stored(t)
		if afterFail.Status.ApplicationID == "" || afterFail.Status.ZoneID != zoneChangeZoneAID || afterFail.Status.Type != v1alpha1.AccessApplicationTypeSelfHosted || len(afterFail.Status.BypassApplications) != 1 {
			t.Fatalf("ZoneID/Type lost after AUD failure: %#v", afterFail.Status)
		}
	})

	t.Run("QA-11 legacy v0.6.1 crash state fails closed across zones and recovers same zone", func(t *testing.T) {
		// Zone change on unrecorded v0.6.1 status fails closed on both reconcile and delete.
		w := newZoneChangeFullWorld(t, zoneChangeZoneBName, false, func(app *v1alpha1.AccessApplication, _ *v1alpha1.CloudflareAccount) {
			app.Finalizers = []string{v1alpha1.AccessApplicationFinalizer}
			app.Status.ApplicationID = "legacy-app"
		})
		storedApp := w.stored(t)
		ownerTag, _, err := w.reconciler.accessIdentity(ctx, &storedApp)
		if err != nil {
			t.Fatal(err)
		}
		w.remote.zoneFake(zoneChangeZoneAID).Put(flarecloudflare.AccessApplication{
			ID: "legacy-app", Type: flarecloudflare.AccessApplicationTypeSelfHosted, Name: "tenant/app",
			Tags: []string{accessManagedTag, ownerTag},
		})
		if _, err := w.reconcile(t); err != nil {
			t.Fatalf("reconcile: %v", err)
		}
		if w.remote.zoneFake(zoneChangeZoneBID).ApplicationCount() != 0 {
			t.Fatalf("legacy unrecorded zone created duplicate in zone-b")
		}
		w.markDeleting(t)
		if _, err := w.reconcile(t); err == nil || !strings.Contains(err.Error(), "without recording their zone") {
			t.Fatalf("legacy unrecorded delete error = %v, want fail-closed conflict", err)
		}
		var stillThere v1alpha1.AccessApplication
		if err := w.kube.Get(ctx, w.request.NamespacedName, &stillThere); err != nil || len(stillThere.Finalizers) == 0 {
			t.Fatalf("finalizer released on unlocatable legacy delete: err=%v finalizers=%v", err, stillThere.Finalizers)
		}

		// Same-zone recovery persists ZoneID and Type even when ApplicationID == observed.ID.
		w2 := newZoneChangeFullWorld(t, zoneChangeZoneAName, false, func(app *v1alpha1.AccessApplication, _ *v1alpha1.CloudflareAccount) {
			app.Finalizers = []string{v1alpha1.AccessApplicationFinalizer}
			app.Status.ApplicationID = "legacy-app"
		})
		w2.failAUDCreateOnce = true
		w2.remote.zoneFake(zoneChangeZoneAID).Put(flarecloudflare.AccessApplication{
			ID: "legacy-app", Type: flarecloudflare.AccessApplicationTypeSelfHosted, Name: "tenant/app", Domain: "app.example.test",
			Tags: []string{accessManagedTag, ownerTag},
		})
		if _, err := w2.reconcile(t); err != nil {
			t.Fatalf("same-zone recovery: %v", err)
		}
		if got := w2.stored(t); got.Status.ZoneID != zoneChangeZoneAID || got.Status.Type != v1alpha1.AccessApplicationTypeSelfHosted {
			t.Fatalf("same-zone recovery failed to persist ZoneID/Type: %#v", got.Status)
		}
	})

	t.Run("QA-12 first-create crash attempt annotation detects live app and deletes it", func(t *testing.T) {
		w := newZoneChangeFullWorld(t, zoneChangeZoneBName, false, func(app *v1alpha1.AccessApplication, _ *v1alpha1.CloudflareAccount) {
			app.Finalizers = []string{v1alpha1.AccessApplicationFinalizer}
		})
		storedApp := w.stored(t)
		if err := w.reconciler.markRemoteAttempt(ctx, &storedApp, "0123456789abcdef0123456789abcdef", flarecloudflare.AccessScope{ZoneID: zoneChangeZoneAID}); err != nil {
			t.Fatalf("markRemoteAttempt: %v", err)
		}
		ownerTag, _, err := w.reconciler.accessIdentity(ctx, &storedApp)
		if err != nil {
			t.Fatal(err)
		}
		w.remote.zoneFake(zoneChangeZoneAID).Put(flarecloudflare.AccessApplication{
			ID: "crashed-first-create", Type: flarecloudflare.AccessApplicationTypeSelfHosted, Name: "tenant/app",
			Tags: []string{accessManagedTag, ownerTag},
		})
		if _, err := w.reconcile(t); err != nil {
			t.Fatalf("reconcile: %v", err)
		}
		if w.remote.zoneFake(zoneChangeZoneBID).ApplicationCount() != 0 {
			t.Fatalf("first-create crash created duplicate in zone-b")
		}
		recovered := w.stored(t)
		if recovered.Status.ApplicationID != "crashed-first-create" || recovered.Status.ZoneID != zoneChangeZoneAID {
			t.Fatalf("expected crashed first create anchored in status, got %#v", recovered.Status)
		}
		w.markDeleting(t)
		if _, err := w.reconcile(t); err != nil {
			t.Fatalf("delete latch: %v", err)
		}
		if _, err := w.reconcile(t); err != nil {
			t.Fatalf("delete cleanup: %v", err)
		}
		if w.remote.zoneFake(zoneChangeZoneAID).Has("crashed-first-create") {
			t.Fatalf("delete missed crashed first-create app in zone-a")
		}
	})

	t.Run("QA-12 first-create attempt empty in old zone moves cleanly and updates annotation", func(t *testing.T) {
		w := newZoneChangeFullWorld(t, zoneChangeZoneBName, false, func(app *v1alpha1.AccessApplication, _ *v1alpha1.CloudflareAccount) {
			app.Finalizers = []string{v1alpha1.AccessApplicationFinalizer}
		})
		storedApp := w.stored(t)
		if err := w.reconciler.markRemoteAttempt(ctx, &storedApp, "0123456789abcdef0123456789abcdef", flarecloudflare.AccessScope{ZoneID: zoneChangeZoneAID}); err != nil {
			t.Fatalf("markRemoteAttempt: %v", err)
		}
		if _, err := w.reconcile(t); err != nil {
			t.Fatalf("reconcile: %v", err)
		}
		moved := w.stored(t)
		if moved.Status.ZoneID != zoneChangeZoneBID || moved.Status.ApplicationID == "" {
			t.Fatalf("expected app created in zone-b, got %#v", moved.Status)
		}
		attempt, verified, err := w.reconciler.parseVerifiedRemoteAttempt(ctx, &moved, "0123456789abcdef0123456789abcdef")
		if err != nil || !verified || attempt.ZoneID == nil || *attempt.ZoneID != zoneChangeZoneBID || attempt.PendingZoneID != nil {
			t.Fatalf("unexpected verified attempt annotation: payload=%+v verified=%t err=%v", attempt, verified, err)
		}
	})

	t.Run("QA-13 T1 gate closes when same zone name maps to new ZoneID", func(t *testing.T) {
		w := newZoneChangeFullWorld(t, zoneChangeZoneAName, false)
		converged := w.converge(t)

		// Recreate zone-a.example.test with a different ZoneID in CloudflareAccount status.
		var acct v1alpha1.CloudflareAccount
		if err := w.kube.Get(ctx, w.accountKey, &acct); err != nil {
			t.Fatal(err)
		}
		acct.Status.Verified.Zones[0].ID = zoneChangeZoneBID
		acct.Status.Verified.Zones[1].ID = "zone-other"
		if err := w.kube.Status().Update(ctx, &acct); err != nil {
			t.Fatal(err)
		}

		if _, err := w.reconcile(t); err != nil {
			t.Fatalf("reconcile after ZoneID reassignment: %v", err)
		}
		after := w.stored(t)
		if meta.IsStatusConditionTrue(after.Status.Conditions, accessApplicationConditionProgrammed) {
			t.Fatal("T1 gate stayed open despite ZoneID reassignment under same spec.zone name")
		}
		if !w.remote.zoneFake(zoneChangeZoneAID).Has(converged.Status.ApplicationID) || w.remote.zoneFake(zoneChangeZoneBID).ApplicationCount() != 0 {
			t.Fatal("ZoneID reassignment mutated wrong zone")
		}
	})

	t.Run("QA-16 ProxyEndpoint with live bypass child blocks move when parent is 404", func(t *testing.T) {
		w := newZoneChangeFullWorld(t, zoneChangeZoneAName, true, func(app *v1alpha1.AccessApplication, _ *v1alpha1.CloudflareAccount) {
			app.Spec.Type = v1alpha1.AccessApplicationTypeProxyEndpoint
			app.Spec.SelfHosted = nil
			app.Spec.ProxyEndpoint = &v1alpha1.AccessProxyEndpointApplicationSpec{}
		})
		converged := w.converge(t)
		// Delete ProxyEndpoint parent in zone-a while bypass child remains live in zone-a.
		if err := w.remote.DeleteAccessApplication(ctx, flarecloudflare.AccessScope{ZoneID: zoneChangeZoneAID}, converged.Status.ApplicationID); err != nil {
			t.Fatal(err)
		}
		w.updateSpec(t, func(spec *v1alpha1.AccessApplicationSpec) { spec.Zone = zoneChangeZoneBName })
		if _, err := w.reconcile(t); err != nil {
			t.Fatalf("reconcile: %v", err)
		}
		if w.remote.zoneFake(zoneChangeZoneBID).ApplicationCount() != 0 {
			t.Fatalf("ProxyEndpoint created replacement in zone-b while bypass child lived in zone-a: %v", w.remote.zoneFake(zoneChangeZoneBID).Calls())
		}
		if !w.remote.zoneFake(zoneChangeZoneAID).Has(converged.Status.BypassApplications[0].ApplicationID) {
			t.Fatalf("old zone lost bypass child")
		}
	})

	t.Run("QA-16 account-scoped ProxyEndpoint with live bypass child blocks move and deletes in account scope", func(t *testing.T) {
		w := newZoneChangeFullWorld(t, "", true, func(app *v1alpha1.AccessApplication, _ *v1alpha1.CloudflareAccount) {
			app.Spec.Type = v1alpha1.AccessApplicationTypeProxyEndpoint
			app.Spec.SelfHosted = nil
			app.Spec.ProxyEndpoint = &v1alpha1.AccessProxyEndpointApplicationSpec{}
		})
		converged := w.converge(t)
		parentID := converged.Status.ApplicationID
		childID := converged.Status.BypassApplications[0].ApplicationID

		w.updateSpec(t, func(spec *v1alpha1.AccessApplicationSpec) { spec.Zone = zoneChangeZoneBName })
		if _, err := w.reconcile(t); err != nil {
			t.Fatalf("conflict reconcile: %v", err)
		}
		if w.remote.zoneFake(zoneChangeZoneBID).ApplicationCount() != 0 {
			t.Fatalf("created apps in zone-b during conflict: %v", w.remote.zoneFake(zoneChangeZoneBID).Calls())
		}
		if !w.remote.zoneFake("").Has(parentID) || !w.remote.zoneFake("").Has(childID) {
			t.Fatal("account scope lost ProxyEndpoint parent or bypass child on conflict")
		}

		w.markDeleting(t)
		if _, err := w.reconcile(t); err != nil {
			t.Fatalf("delete latch reconcile: %v", err)
		}
		w.setTunnelGuard(t, v1alpha1.HostnameGuardBlocked, converged.Status.DataPlanes[0].ProtectionDomain, 2)
		if _, err := w.reconcile(t); err != nil {
			t.Fatalf("delete cleanup reconcile: %v", err)
		}
		var gone v1alpha1.AccessApplication
		if err := w.kube.Get(ctx, w.request.NamespacedName, &gone); !apierrors.IsNotFound(err) {
			t.Fatalf("expected deleted ProxyEndpoint, err=%v conditions=%#v", err, gone.Status.Conditions)
		}
		if w.remote.zoneFake("").Has(parentID) || w.remote.zoneFake("").Has(childID) {
			t.Fatalf("orphaned ProxyEndpoint or bypass child in account scope")
		}
		calls := w.remote.zoneFake("").Calls()
		if !slices.Contains(calls, "Revoke:"+parentID) || !slices.Contains(calls, "Revoke:"+childID) {
			t.Fatalf("expected Revoke calls for parent %q and bypass child %q in account scope, got %v", parentID, childID, calls)
		}
	})
}

func TestAccessApplicationReviewHardening(t *testing.T) {
	ctx := context.Background()

	t.Run("OOB replacement crash records PendingZoneID, blocks subsequent zone move, and cleans pending zone on delete", func(t *testing.T) {
		w := newZoneChangeFullWorld(t, zoneChangeZoneAName, false)
		converged := w.converge(t)
		oldID := converged.Status.ApplicationID
		if err := w.remote.DeleteAccessApplication(ctx, flarecloudflare.AccessScope{ZoneID: zoneChangeZoneAID}, oldID); err != nil {
			t.Fatal(err)
		}

		// Move zone-a -> zone-b and fail persistParentIdentity right after CreateAccessApplication in zone-b.
		w.updateSpec(t, func(spec *v1alpha1.AccessApplicationSpec) { spec.Zone = zoneChangeZoneBName })
		w.failStatusPatchOnce = true
		if _, err := w.reconcile(t); err == nil {
			t.Fatal("expected injected status patch error")
		}
		afterCrash := w.stored(t)
		if afterCrash.Status.ZoneID != zoneChangeZoneAID {
			t.Fatalf("expected stale ZoneID %q preserved on crash, got %q", zoneChangeZoneAID, afterCrash.Status.ZoneID)
		}
		if w.remote.zoneFake(zoneChangeZoneBID).ApplicationCount() != 1 {
			t.Fatalf("expected replacement app created in zone-b")
		}
		attempt, verified, err := w.reconciler.parseVerifiedRemoteAttempt(ctx, &afterCrash, "0123456789abcdef0123456789abcdef")
		if err != nil || !verified || attempt.PendingZoneID == nil || *attempt.PendingZoneID != zoneChangeZoneBID {
			t.Fatalf("expected PendingZoneID=%q, got payload=%+v verified=%t err=%v", zoneChangeZoneBID, attempt, verified, err)
		}

		// Moving to account scope while the zone-b replacement exists must block and anchor zone-b instead of duplicating in "".
		w.updateSpec(t, func(spec *v1alpha1.AccessApplicationSpec) { spec.Zone = "" })
		if _, err := w.reconcile(t); err != nil {
			t.Fatalf("conflict reconcile: %v", err)
		}
		if w.remote.zoneFake("").ApplicationCount() != 0 {
			t.Fatalf("created duplicate in account scope despite live pending replacement in zone-b")
		}
		if got := w.stored(t).Status.ZoneID; got != zoneChangeZoneBID {
			t.Fatalf("expected anchored ZoneID %q, got %q", zoneChangeZoneBID, got)
		}

		// Delete while moving cleans up replacement in zone-b and releases finalizer.
		w.markDeleting(t)
		if _, err := w.reconcile(t); err != nil {
			t.Fatalf("delete latch: %v", err)
		}
		if converged.Status.DataPlanes != nil {
			w.setTunnelGuard(t, v1alpha1.HostnameGuardBlocked, converged.Status.DataPlanes[0].ProtectionDomain, 2)
		}
		if _, err := w.reconcile(t); err != nil {
			t.Fatalf("delete cleanup: %v", err)
		}
		var gone v1alpha1.AccessApplication
		if err := w.kube.Get(ctx, w.request.NamespacedName, &gone); !apierrors.IsNotFound(err) {
			t.Fatalf("expected deletion to complete, err=%v finalizers=%v", err, gone.Finalizers)
		}
		if w.remote.zoneFake(zoneChangeZoneBID).ApplicationCount() != 0 {
			t.Fatalf("orphaned pending replacement in zone-b")
		}
	})

	t.Run("first-create crash before first status write cleans up on TargetLoss and direct Delete with token revocation", func(t *testing.T) {
		for _, mode := range []string{"TargetLoss", "Delete"} {
			t.Run(mode, func(t *testing.T) {
				w := newZoneChangeFullWorld(t, zoneChangeZoneAName, false)
				if _, err := w.reconcile(t); err != nil {
					t.Fatalf("finalizer reconcile: %v", err)
				}
				// Create remote app in zone-a, then fail persistParentIdentity so status.applicationId stays empty.
				w.failStatusPatchOnce = true
				if _, err := w.reconcile(t); err == nil {
					t.Fatal("expected injected status patch error")
				}
				afterCrash := w.stored(t)
				if afterCrash.Status.ApplicationID != "" || len(afterCrash.Status.BypassApplications) != 0 {
					t.Fatalf("expected empty status after first-create status patch failure, got %#v", afterCrash.Status)
				}
				if w.remote.zoneFake(zoneChangeZoneAID).ApplicationCount() != 1 {
					t.Fatalf("expected created app in zone-a")
				}

				if mode == "TargetLoss" {
					if err := w.kube.Delete(ctx, &gatewayv1.Gateway{ObjectMeta: metav1.ObjectMeta{Name: w.gatewayKey.Name, Namespace: w.gatewayKey.Namespace}}); err != nil {
						t.Fatal(err)
					}
					if _, err := w.reconcile(t); err != nil {
						t.Fatalf("TargetLoss latch: %v", err)
					}
					if _, err := w.reconcile(t); err != nil {
						t.Fatalf("TargetLoss cleanup: %v", err)
					}
					after := w.stored(t)
					if _, ok := after.Annotations[accessApplicationRemoteAttemptAnnotation]; ok {
						t.Fatal("TargetLoss left attempt annotation behind after first-create crash")
					}
				} else {
					w.markDeleting(t)
					if _, err := w.reconcile(t); err != nil {
						t.Fatalf("Delete latch: %v", err)
					}
					if _, err := w.reconcile(t); err != nil {
						t.Fatalf("Delete cleanup: %v", err)
					}
					var gone v1alpha1.AccessApplication
					if err := w.kube.Get(ctx, w.request.NamespacedName, &gone); !apierrors.IsNotFound(err) {
						t.Fatalf("expected Delete to finish, err=%v finalizers=%v", err, gone.Finalizers)
					}
				}
				if w.remote.zoneFake(zoneChangeZoneAID).ApplicationCount() != 0 {
					t.Fatalf("%s left created app orphaned in zone-a", mode)
				}
				if countAccessCallsWithPrefix(w.remote.zoneFake(zoneChangeZoneAID).Calls(), "Revoke:") != 1 {
					t.Fatalf("expected token revocation on created app in zone-a, got %v", w.remote.zoneFake(zoneChangeZoneAID).Calls())
				}
			})
		}
	})

	t.Run("ProxyEndpoint detects and deletes unrecorded Bypass child created before status patch", func(t *testing.T) {
		w := newZoneChangeFullWorld(t, "", true, func(app *v1alpha1.AccessApplication, _ *v1alpha1.CloudflareAccount) {
			app.Spec.Type = v1alpha1.AccessApplicationTypeProxyEndpoint
			app.Spec.SelfHosted = nil
			app.Spec.ProxyEndpoint = &v1alpha1.AccessProxyEndpointApplicationSpec{}
		})
		// Pass 1: finalizer. Pass 2: create parent & bypass child, then fail persistChildID before status.bypassApplications commits.
		if _, err := w.reconcile(t); err != nil {
			t.Fatalf("finalizer reconcile: %v", err)
		}
		w.failBypassStatusPatchOnce = true
		if _, err := w.reconcile(t); err != nil {
			t.Fatalf("reconcile with persistChildID failure: %v", err)
		}
		partial := w.stored(t)
		parentID := partial.Status.ApplicationID
		if parentID == "" || len(partial.Status.BypassApplications) != 0 || w.failBypassStatusPatchOnce {
			t.Fatalf("expected parentID committed, BypassApplications empty, and failBypassStatusPatchOnce triggered, got %#v remaining=%v", partial.Status, w.failBypassStatusPatchOnce)
		}
		acctApps, err := w.remote.ListAccessApplications(ctx, flarecloudflare.AccessScope{})
		if err != nil {
			t.Fatal(err)
		}
		var childID string
		for _, a := range acctApps {
			if a.ID != parentID {
				childID = a.ID
				break
			}
		}
		if childID == "" {
			t.Fatalf("expected unrecorded Bypass child created in account scope, got %v", acctApps)
		}

		// Delete ProxyEndpoint parent in "" and move to zone-b: conflict must still find the unrecorded Bypass child in "".
		if err := w.remote.DeleteAccessApplication(ctx, flarecloudflare.AccessScope{}, parentID); err != nil {
			t.Fatal(err)
		}
		w.updateSpec(t, func(spec *v1alpha1.AccessApplicationSpec) { spec.Zone = zoneChangeZoneBName })
		if _, err := w.reconcile(t); err != nil {
			t.Fatalf("conflict reconcile: %v", err)
		}
		if w.remote.zoneFake(zoneChangeZoneBID).ApplicationCount() != 0 {
			t.Fatalf("ProxyEndpoint created app in zone-b despite live unrecorded Bypass child in account scope")
		}
		if !w.remote.zoneFake("").Has(childID) {
			t.Fatal("account scope lost unrecorded Bypass child")
		}

		// Delete CR while spec.zone points to zone-b: must revoke and delete the unrecorded Bypass child in account scope "".
		w.markDeleting(t)
		if _, err := w.reconcile(t); err != nil {
			t.Fatalf("delete latch: %v", err)
		}
		w.setTunnelGuard(t, v1alpha1.HostnameGuardBlocked, "app.example.test", 2)
		if _, err := w.reconcile(t); err != nil {
			t.Fatalf("delete cleanup: %v", err)
		}
		var gone v1alpha1.AccessApplication
		if err := w.kube.Get(ctx, w.request.NamespacedName, &gone); !apierrors.IsNotFound(err) {
			t.Fatalf("expected deleted ProxyEndpoint, err=%v conditions=%#v", err, gone.Status.Conditions)
		}
		if w.remote.zoneFake("").Has(childID) {
			t.Fatal("orphaned unrecorded Bypass child in account scope on deletion")
		}
		if !slices.Contains(w.remote.zoneFake("").Calls(), "Revoke:"+childID) {
			t.Fatalf("expected Revoke for unrecorded Bypass child %q, got %v", childID, w.remote.zoneFake("").Calls())
		}
	})

	t.Run("legacy v0.6.1 deletion checkpoints verified scope before deleting app so retry succeeds after tag error", func(t *testing.T) {
		w := newZoneChangeFullWorld(t, zoneChangeZoneBName, false, func(app *v1alpha1.AccessApplication, _ *v1alpha1.CloudflareAccount) {
			app.Finalizers = []string{v1alpha1.AccessApplicationFinalizer}
			app.Status.ApplicationID = "legacy-acct-app"
		})
		storedApp := w.stored(t)
		ownerTag, _, err := w.reconciler.accessIdentity(ctx, &storedApp)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.remote.CreateAccessTag(ctx, accessManagedTag); err != nil {
			t.Fatal(err)
		}
		if _, err := w.remote.CreateAccessTag(ctx, ownerTag); err != nil {
			t.Fatal(err)
		}
		w.remote.zoneFake("").Put(flarecloudflare.AccessApplication{
			ID: "legacy-acct-app", Type: flarecloudflare.AccessApplicationTypeSelfHosted, Name: "tenant/app",
			Tags: []string{accessManagedTag, ownerTag},
		})
		w.remote.failDeleteTagOnce = ownerTag

		w.markDeleting(t)
		if _, err := w.reconcile(t); err != nil {
			t.Fatalf("delete latch: %v", err)
		}
		if _, err := w.reconcile(t); err == nil {
			t.Fatal("expected injected DeleteAccessTag error on first delete cleanup pass")
		}
		if w.remote.zoneFake("").Has("legacy-acct-app") {
			t.Fatal("expected legacy-acct-app deleted before tag cleanup error")
		}
		if _, err := w.reconcile(t); err != nil {
			t.Fatalf("retry delete after tag error: %v", err)
		}
		var gone v1alpha1.AccessApplication
		if err := w.kube.Get(ctx, w.request.NamespacedName, &gone); !apierrors.IsNotFound(err) {
			t.Fatalf("expected deletion retry to finish cleanly, err=%v finalizers=%v", err, gone.Finalizers)
		}
	})

	t.Run("ObserveOnly to Managed AdoptById with revocation latch skips revoking unowned old app and adopts target", func(t *testing.T) {
		w := newZoneChangeFullWorld(t, zoneChangeZoneAName, false, func(app *v1alpha1.AccessApplication, _ *v1alpha1.CloudflareAccount) {
			app.Spec.ManagementPolicy = v1alpha1.ManagementPolicyObserveOnly
			app.Spec.ExternalRef = &v1alpha1.AccessApplicationExternalReference{ApplicationID: "ext-a"}
		})
		w.remote.zoneFake(zoneChangeZoneAID).Put(flarecloudflare.AccessApplication{
			ID: "ext-a", AUD: "aud-ext-a", Type: flarecloudflare.AccessApplicationTypeSelfHosted, Name: "ext-a", Domain: "app.example.test",
		})
		w.remote.zoneFake(zoneChangeZoneBID).Put(flarecloudflare.AccessApplication{
			ID: "ext-b", AUD: "aud-ext-b", Type: flarecloudflare.AccessApplicationTypeSelfHosted, Name: "ext-b", Domain: "app.example.test",
		})
		converged := w.converge(t)

		// Trigger a real revocation latch (AUD handoff disappears -> Programmed=False + latch), acknowledge Blocked,
		// then switch to Managed AdoptById for ext-b in zone-b.
		if err := w.reconciler.deleteAUDSecrets(ctx, &converged); err != nil {
			t.Fatal(err)
		}
		if _, err := w.reconcile(t); err != nil {
			t.Fatalf("latch Trigger reconcile: %v", err)
		}
		w.setTunnelGuard(t, v1alpha1.HostnameGuardBlocked, converged.Status.DataPlanes[0].ProtectionDomain, 2)
		w.updateSpec(t, func(spec *v1alpha1.AccessApplicationSpec) {
			spec.ManagementPolicy = v1alpha1.ManagementPolicyManaged
			spec.Adoption = v1alpha1.AdoptionSpec{Mode: v1alpha1.AdoptionModeAdoptByID, Expect: v1alpha1.AdoptionExpect{Name: "ext-b"}}
			spec.Zone = zoneChangeZoneBName
			spec.ExternalRef = &v1alpha1.AccessApplicationExternalReference{ApplicationID: "ext-b"}
		})
		if _, err := w.reconcile(t); err != nil {
			t.Fatalf("latch release reconcile: %v", err)
		}
		if slices.Contains(w.remote.zoneFake(zoneChangeZoneAID).Calls(), "Revoke:ext-a") {
			t.Fatalf("revoked tokens on unowned ObserveOnly app ext-a: %v", w.remote.zoneFake(zoneChangeZoneAID).Calls())
		}
		w.setTunnelGuard(t, v1alpha1.HostnameGuardForwarding, converged.Status.DataPlanes[0].ProtectionDomain, 3)
		if _, err := w.reconcile(t); err != nil {
			t.Fatalf("adopt ext-b reconcile: %v", err)
		}
		if got := w.stored(t); got.Status.ApplicationID != "ext-b" || got.Status.ZoneID != zoneChangeZoneBID {
			t.Fatalf("expected adoption of ext-b in zone-b after latch clear, got %#v", got.Status)
		}
	})

	t.Run("forged, tampered, cross-UID, and cross-account remote attempt annotations never query forged zone", func(t *testing.T) {
		const evilZone = "evil-zone"
		// Unsigned and tampered-signature annotations must never query evilZone.
		for _, raw := range []string{
			`{"accountId":"0123456789abcdef0123456789abcdef","zoneId":"evil-zone"}`,
			`{"accountId":"0123456789abcdef0123456789abcdef","zoneId":"evil-zone","sig":"deadbeef"}`,
		} {
			w := newZoneChangeFullWorld(t, zoneChangeZoneBName, false, func(app *v1alpha1.AccessApplication, _ *v1alpha1.CloudflareAccount) {
				app.Finalizers = []string{v1alpha1.AccessApplicationFinalizer}
				app.Annotations = map[string]string{accessApplicationRemoteAttemptAnnotation: raw}
			})
			if _, err := w.reconcile(t); err != nil {
				t.Fatalf("reconcile: %v", err)
			}
			if calls := w.remote.zoneFake(evilZone).Calls(); len(calls) != 0 {
				t.Fatalf("unauthenticated attempt queried %q: %v", evilZone, calls)
			}
			w.markDeleting(t)
			if _, err := w.reconcile(t); err != nil {
				t.Fatalf("delete latch: %v", err)
			}
			w.setTunnelGuard(t, v1alpha1.HostnameGuardBlocked, w.stored(t).Status.DataPlanes[0].ProtectionDomain, 2)
			if _, err := w.reconcile(t); err != nil {
				t.Fatalf("delete cleanup: %v", err)
			}
			if calls := w.remote.zoneFake(evilZone).Calls(); len(calls) != 0 {
				t.Fatalf("unauthenticated attempt queried %q during delete: %v", evilZone, calls)
			}
		}

		// Signature valid for another UID under the same cluster ownership key must never query evilZone.
		wVictim := newZoneChangeFullWorld(t, zoneChangeZoneBName, false, func(app *v1alpha1.AccessApplication, _ *v1alpha1.CloudflareAccount) {
			app.Finalizers = []string{v1alpha1.AccessApplicationFinalizer}
		})
		victimApp := wVictim.stored(t)
		otherUIDApp := victimApp.DeepCopy()
		otherUIDApp.UID = "other-app-uid"
		replayedRaw, err := wVictim.reconciler.formatSignedRemoteAttempt(ctx, otherUIDApp, accessRemoteAttemptPayload{
			AccountID: "0123456789abcdef0123456789abcdef",
			ZoneID:    new(evilZone),
		})
		if err != nil {
			t.Fatal(err)
		}
		controlRaw, err := wVictim.reconciler.formatSignedRemoteAttempt(ctx, &victimApp, accessRemoteAttemptPayload{
			AccountID: "0123456789abcdef0123456789abcdef",
			ZoneID:    new(evilZone),
		})
		if err != nil {
			t.Fatal(err)
		}
		controlObj := victimApp.DeepCopy()
		controlObj.Annotations = map[string]string{accessApplicationRemoteAttemptAnnotation: controlRaw}
		if controlAttempt, verified, err := wVictim.reconciler.parseVerifiedRemoteAttempt(ctx, controlObj, "0123456789abcdef0123456789abcdef"); err != nil || !verified || controlAttempt.ZoneID == nil || *controlAttempt.ZoneID != evilZone {
			t.Fatalf("same-UID same-key control failed: attempt=%#v verified=%v err=%v", controlAttempt, verified, err)
		}
		beforeReplay := victimApp.DeepCopy()
		if victimApp.Annotations == nil {
			victimApp.Annotations = make(map[string]string)
		}
		victimApp.Annotations[accessApplicationRemoteAttemptAnnotation] = replayedRaw
		if err := wVictim.kube.Patch(ctx, &victimApp, client.MergeFrom(beforeReplay)); err != nil {
			t.Fatal(err)
		}
		if _, verified, err := wVictim.reconciler.parseVerifiedRemoteAttempt(ctx, &victimApp, "0123456789abcdef0123456789abcdef"); err != nil || verified {
			t.Fatalf("cross-UID replay unexpectedly verified=%v err=%v", verified, err)
		}
		if _, err := wVictim.reconcile(t); err != nil {
			t.Fatalf("reconcile with replayed UID annotation: %v", err)
		}
		if calls := wVictim.remote.zoneFake(evilZone).Calls(); len(calls) != 0 {
			t.Fatalf("cross-UID replayed attempt queried %q: %v", evilZone, calls)
		}

		// Validly signed attempt for a different Cloudflare account fails closed without querying evilZone.
		wAcct := newZoneChangeFullWorld(t, zoneChangeZoneBName, false, func(app *v1alpha1.AccessApplication, _ *v1alpha1.CloudflareAccount) {
			app.Finalizers = []string{v1alpha1.AccessApplicationFinalizer}
		})
		acctApp := wAcct.stored(t)
		if err := wAcct.reconciler.markRemoteAttempt(ctx, &acctApp, "other-cloudflare-account", flarecloudflare.AccessScope{ZoneID: evilZone}); err != nil {
			t.Fatal(err)
		}
		if _, err := wAcct.reconcile(t); err != nil {
			t.Fatalf("expected invalidation patch, not reconcile error: %v", err)
		}
		if calls := wAcct.remote.zoneFake(evilZone).Calls(); len(calls) != 0 {
			t.Fatalf("cross-account attempt queried %q: %v", evilZone, calls)
		}
		cond := meta.FindStatusCondition(wAcct.stored(t).Status.Conditions, accessApplicationConditionAccepted)
		if cond == nil || !strings.Contains(cond.Message, "binds Cloudflare account") {
			t.Fatalf("expected cross-account ownership conflict condition, got %#v", cond)
		}
	})

	t.Run("legacy v0.6.1 ProxyEndpoint without signed checkpoint converges in unchanged zone and signs checkpoint", func(t *testing.T) {
		w := newZoneChangeFullWorld(t, zoneChangeZoneAName, false, func(app *v1alpha1.AccessApplication, _ *v1alpha1.CloudflareAccount) {
			app.Finalizers = []string{v1alpha1.AccessApplicationFinalizer}
			app.UID = "legacy-proxy-uid"
			app.Spec.Type = v1alpha1.AccessApplicationTypeProxyEndpoint
			app.Spec.SelfHosted = nil
			app.Spec.ProxyEndpoint = &v1alpha1.AccessProxyEndpointApplicationSpec{}
			app.Status.ApplicationID = "legacy-proxy"
		})
		w.remote.zoneFake(zoneChangeZoneAID).Put(flarecloudflare.AccessApplication{
			ID:     "legacy-proxy",
			AUD:    "aud-legacy-proxy",
			Type:   flarecloudflare.AccessApplicationTypeProxyEndpoint,
			Name:   "tenant/app",
			Domain: "app.example.test",
		})
		appObj := w.stored(t)
		unsignedPayload, err := json.Marshal(accessApplicationProxyCheckpoint{
			ApplicationID: "legacy-proxy",
			Type:          flarecloudflare.AccessApplicationTypeProxyEndpoint,
			Domain:        "app.example.test",
		})
		if err != nil {
			t.Fatal(err)
		}
		legacySecret := &corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{
				Namespace:       appObj.Namespace,
				Name:            proxyEndpointCheckpointName(appObj.UID),
				OwnerReferences: []metav1.OwnerReference{*metav1.NewControllerRef(&appObj, v1alpha1.GroupVersion.WithKind("AccessApplication"))},
			},
			Type: corev1.SecretTypeOpaque,
			Data: map[string][]byte{accessApplicationProxyIdentityKey: unsignedPayload},
		}
		if err := w.kube.Create(ctx, legacySecret); err != nil {
			t.Fatal(err)
		}

		if _, err := w.reconcile(t); err != nil {
			t.Fatalf("legacy ProxyEndpoint same-zone reconcile: %v", err)
		}
		recovered := w.stored(t)
		if recovered.Status.ZoneID != zoneChangeZoneAID || recovered.Status.Type != v1alpha1.AccessApplicationTypeProxyEndpoint || recovered.Status.ApplicationID != "legacy-proxy" {
			t.Fatalf("expected legacy ProxyEndpoint anchored in %q, got %#v", zoneChangeZoneAID, recovered.Status)
		}
		checkpoint, err := w.reconciler.proxyEndpointCheckpoint(ctx, &recovered)
		if err != nil || checkpoint == nil || !checkpoint.authenticated || checkpoint.ZoneID != zoneChangeZoneAID {
			t.Fatalf("expected signed checkpoint in %q, got %+v err=%v", zoneChangeZoneAID, checkpoint, err)
		}
	})

	t.Run("attempt-only cleanup revokes and deletes renamed parent after first-create status patch failure", func(t *testing.T) {
		for _, mode := range []string{"TargetLoss", "Delete"} {
			t.Run(mode, func(t *testing.T) {
				w := newZoneChangeFullWorld(t, zoneChangeZoneAName, false, func(app *v1alpha1.AccessApplication, _ *v1alpha1.CloudflareAccount) {
					app.Spec.Application.Name = "tenant/old-name"
				})
				if _, err := w.reconcile(t); err != nil {
					t.Fatalf("finalizer reconcile: %v", err)
				}
				w.failStatusPatchOnce = true
				if _, err := w.reconcile(t); err == nil {
					t.Fatal("expected injected status patch error on first create")
				}
				afterCrash := w.stored(t)
				if afterCrash.Status.ApplicationID != "" {
					t.Fatalf("expected empty status.applicationId after status patch failure, got %q", afterCrash.Status.ApplicationID)
				}
				if w.remote.zoneFake(zoneChangeZoneAID).ApplicationCount() != 1 {
					t.Fatalf("expected 1 created app in zone-a, got %d", w.remote.zoneFake(zoneChangeZoneAID).ApplicationCount())
				}

				// Rename before status is ever persisted, then lose target Gateway or delete CR.
				w.updateSpec(t, func(spec *v1alpha1.AccessApplicationSpec) {
					spec.Application.Name = "tenant/new-name"
				})
				if mode == "TargetLoss" {
					if err := w.kube.Delete(ctx, &gatewayv1.Gateway{ObjectMeta: metav1.ObjectMeta{Name: w.gatewayKey.Name, Namespace: w.gatewayKey.Namespace}}); err != nil {
						t.Fatal(err)
					}
					if _, err := w.reconcile(t); err != nil {
						t.Fatalf("TargetLoss latch: %v", err)
					}
					if _, err := w.reconcile(t); err != nil {
						t.Fatalf("TargetLoss cleanup: %v", err)
					}
				} else {
					w.markDeleting(t)
					if _, err := w.reconcile(t); err != nil {
						t.Fatalf("Delete latch: %v", err)
					}
					if _, err := w.reconcile(t); err != nil {
						t.Fatalf("Delete cleanup: %v", err)
					}
					var gone v1alpha1.AccessApplication
					if err := w.kube.Get(ctx, w.request.NamespacedName, &gone); !apierrors.IsNotFound(err) {
						t.Fatalf("expected CR finalized, got err=%v", err)
					}
				}
				if w.remote.zoneFake(zoneChangeZoneAID).ApplicationCount() != 0 {
					t.Fatalf("%s left renamed attempt-only parent orphaned in zone-a", mode)
				}
				if got := countAccessCallsWithPrefix(w.remote.zoneFake(zoneChangeZoneAID).Calls(), "Revoke:"); got != 1 {
					t.Fatalf("%s expected 1 Revoke call on renamed parent, got %v", mode, w.remote.zoneFake(zoneChangeZoneAID).Calls())
				}
			})
		}
	})

	t.Run("legacy v0.6.1 TargetLoss keeps signed cleanup checkpoint if status clear patch fails", func(t *testing.T) {
		claims := []gatewayapi.AccessRevocationClaim{{Tunnel: "tunnel", ProtectionDomain: "pub", Hostname: "app.example.test", BaselineVersion: 1}}
		w := newZoneChangeFullWorld(t, zoneChangeZoneAName, false, func(app *v1alpha1.AccessApplication, _ *v1alpha1.CloudflareAccount) {
			app.Finalizers = []string{v1alpha1.AccessApplicationFinalizer}
			app.Status.ApplicationID = "legacy-zonea-app"
			app.Annotations = map[string]string{
				accessApplicationRevocationAnnotation: `{"claims":[{"tunnel":"tunnel","protectionDomain":"pub","hostname":"app.example.test","baselineVersion":1}],"tokensRevoked":true}`,
			}
			app.Status.Revocation = &v1alpha1.AccessApplicationRevocationStatus{
				LatchDigest:   gatewayapi.AccessRevocationLatchDigest(app.UID, claims),
				Acknowledged:  true,
				TokensRevoked: true,
			}
		})
		storedApp := w.stored(t)
		ownerTag, _, err := w.reconciler.accessIdentity(ctx, &storedApp)
		if err != nil {
			t.Fatal(err)
		}
		for _, tagName := range []string{accessManagedTag, ownerTag} {
			if _, err := w.remote.CreateAccessTag(ctx, tagName); err != nil {
				t.Fatal(err)
			}
		}
		w.remote.zoneFake(zoneChangeZoneAID).Put(flarecloudflare.AccessApplication{
			ID: "legacy-zonea-app", Type: flarecloudflare.AccessApplicationTypeSelfHosted, Name: "tenant/app",
			Tags: []string{accessManagedTag, ownerTag},
		})
		if err := w.kube.Delete(ctx, &gatewayv1.Gateway{ObjectMeta: metav1.ObjectMeta{Name: w.gatewayKey.Name, Namespace: w.gatewayKey.Namespace}}); err != nil {
			t.Fatal(err)
		}
		w.setTunnelGuard(t, v1alpha1.HostnameGuardBlocked, "pub", 2)
		w.failStatusPatchOnce = true
		if _, err := w.reconcile(t); err == nil {
			t.Fatal("expected injected status clear patch failure on TargetLoss")
		}
		if w.remote.zoneFake(zoneChangeZoneAID).Has("legacy-zonea-app") {
			t.Fatal("expected remote legacy-zonea-app deleted on first TargetLoss pass")
		}
		mid := w.stored(t)
		if mid.Annotations[accessApplicationRemoteAttemptAnnotation] == "" {
			t.Fatal("TargetLoss cleared signed cleanup checkpoint before status clear succeeded")
		}
		if mid.Status.ApplicationID != "legacy-zonea-app" {
			t.Fatalf("expected legacy status.applicationId preserved on failed status patch, got %q", mid.Status.ApplicationID)
		}

		// Clearing spec.zone to "" before retry must still consult the checkpoint and finish cleanup without deadlock.
		w.updateSpec(t, func(spec *v1alpha1.AccessApplicationSpec) { spec.Zone = "" })
		if _, err := w.reconcile(t); err != nil {
			t.Fatalf("TargetLoss retry after clearing spec.zone: %v", err)
		}
		after := w.stored(t)
		if after.Status.ApplicationID != "" || after.Annotations[accessApplicationRemoteAttemptAnnotation] != "" {
			t.Fatalf("expected cleared status and attempt after retry, got id=%q ann=%#v", after.Status.ApplicationID, after.Annotations)
		}
	})

	t.Run("Managed(zoneA) -> ObserveOnly(zoneB) -> Managed AdoptById(zoneB) enforces live app in zoneA until OOB deleted", func(t *testing.T) {
		w := newZoneChangeFullWorld(t, zoneChangeZoneAName, false)
		convergedA := w.converge(t)
		parentIDA := convergedA.Status.ApplicationID

		w.remote.zoneFake(zoneChangeZoneBID).Put(flarecloudflare.AccessApplication{
			ID: "ext-b", AUD: "aud-ext-b", Type: flarecloudflare.AccessApplicationTypeSelfHosted, Name: "ext-b", Domain: "app.example.test",
		})
		w.updateSpec(t, func(spec *v1alpha1.AccessApplicationSpec) {
			spec.ManagementPolicy = v1alpha1.ManagementPolicyObserveOnly
			spec.Zone = zoneChangeZoneBName
			spec.ExternalRef = &v1alpha1.AccessApplicationExternalReference{ApplicationID: "ext-b"}
		})
		if _, err := w.reconcile(t); err != nil {
			t.Fatalf("ObserveOnly(zoneB) reconcile: %v", err)
		}
		if obs := w.stored(t); obs.Status.ZoneID != zoneChangeZoneBID || obs.Status.ApplicationID != "ext-b" {
			t.Fatalf("expected ObserveOnly in zoneB, got %#v", obs.Status)
		}

		// Switch back to Managed AdoptById(zoneB) while old managed parent still lives in zoneA -> conflict.
		w.updateSpec(t, func(spec *v1alpha1.AccessApplicationSpec) {
			spec.ManagementPolicy = v1alpha1.ManagementPolicyManaged
			spec.Adoption = v1alpha1.AdoptionSpec{Mode: v1alpha1.AdoptionModeAdoptByID, Expect: v1alpha1.AdoptionExpect{Name: "ext-b"}}
		})
		if _, err := w.reconcile(t); err != nil {
			t.Fatalf("conflict reconcile: %v", err)
		}
		cond := meta.FindStatusCondition(w.stored(t).Status.Conditions, accessApplicationConditionAccepted)
		if cond == nil || cond.Status != metav1.ConditionFalse || !strings.Contains(cond.Message, zoneChangeZoneAID) {
			t.Fatalf("expected Accepted=False naming zoneA %q, got %#v", zoneChangeZoneAID, cond)
		}

		// After OOB deletion in zoneA, acknowledge revocation latch, then converge Managed AdoptById(zoneB) and update attempt scope to zoneB.
		if err := w.remote.DeleteAccessApplication(ctx, flarecloudflare.AccessScope{ZoneID: zoneChangeZoneAID}, parentIDA); err != nil {
			t.Fatal(err)
		}
		w.setTunnelGuard(t, v1alpha1.HostnameGuardBlocked, convergedA.Status.DataPlanes[0].ProtectionDomain, 2)
		if _, err := w.reconcile(t); err != nil {
			t.Fatalf("latch release reconcile: %v", err)
		}
		w.setTunnelGuard(t, v1alpha1.HostnameGuardForwarding, convergedA.Status.DataPlanes[0].ProtectionDomain, 3)
		if _, err := w.reconcile(t); err != nil {
			t.Fatalf("post-OOB adopt in zoneB: %v", err)
		}
		after := w.stored(t)
		if after.Status.ApplicationID != "ext-b" || after.Status.ZoneID != zoneChangeZoneBID {
			t.Fatalf("expected converged ext-b in zoneB, got %#v", after.Status)
		}
		attempt, verified, err := w.reconciler.parseVerifiedRemoteAttempt(ctx, &after, "0123456789abcdef0123456789abcdef")
		if err != nil || !verified || attempt.ZoneID == nil || *attempt.ZoneID != zoneChangeZoneBID {
			t.Fatalf("expected confirmed attempt in zoneB, got %#v verified=%v err=%v", attempt, verified, err)
		}
	})

	t.Run("ObserveOnly -> Managed (default mode) and ProxyEndpoint Bypass status skip unowned revocation", func(t *testing.T) {
		// Case A: default adoption mode ObserveOnly -> Managed must not revoke unowned ext-a.
		w := newZoneChangeFullWorld(t, zoneChangeZoneAName, false, func(app *v1alpha1.AccessApplication, _ *v1alpha1.CloudflareAccount) {
			app.Spec.ManagementPolicy = v1alpha1.ManagementPolicyObserveOnly
			app.Spec.ExternalRef = &v1alpha1.AccessApplicationExternalReference{ApplicationID: "ext-a"}
		})
		w.remote.zoneFake(zoneChangeZoneAID).Put(flarecloudflare.AccessApplication{
			ID: "ext-a", AUD: "aud-ext-a", Type: flarecloudflare.AccessApplicationTypeSelfHosted, Name: "ext-a", Domain: "app.example.test",
		})
		converged := w.converge(t)
		if err := w.reconciler.deleteAUDSecrets(ctx, &converged); err != nil {
			t.Fatal(err)
		}
		if _, err := w.reconcile(t); err != nil {
			t.Fatalf("latch Trigger reconcile: %v", err)
		}
		w.setTunnelGuard(t, v1alpha1.HostnameGuardBlocked, converged.Status.DataPlanes[0].ProtectionDomain, 2)
		w.updateSpec(t, func(spec *v1alpha1.AccessApplicationSpec) {
			spec.ManagementPolicy = v1alpha1.ManagementPolicyManaged
			spec.ExternalRef = nil
		})
		if _, err := w.reconcile(t); err != nil {
			t.Fatalf("latch release reconcile: %v", err)
		}
		if slices.Contains(w.remote.zoneFake(zoneChangeZoneAID).Calls(), "Revoke:ext-a") {
			t.Fatalf("default Managed transition revoked unowned ObserveOnly app ext-a: %v", w.remote.zoneFake(zoneChangeZoneAID).Calls())
		}

		// Case B: ProxyEndpoint with unowned child ID in status.bypassApplications must not revoke unowned child on active latch.
		wProxy := newZoneChangeFullWorld(t, "", false, func(app *v1alpha1.AccessApplication, _ *v1alpha1.CloudflareAccount) {
			app.Spec.Type = v1alpha1.AccessApplicationTypeProxyEndpoint
			app.Spec.SelfHosted = nil
			app.Spec.ProxyEndpoint = &v1alpha1.AccessProxyEndpointApplicationSpec{}
		})
		proxyConv := wProxy.converge(t)
		unownedChild := flarecloudflare.AccessApplication{
			ID: "unowned-child-id", AUD: "aud-unowned", Type: flarecloudflare.AccessApplicationTypeSelfHosted, Name: "foreign/child", Domain: "app.example.test/v1",
		}
		wProxy.remote.zoneFake("").Put(unownedChild)
		if err := wProxy.reconciler.persistChildID(ctx, &proxyConv, v1alpha1.AccessBypassApplicationStatus{
			ApplicationID: "unowned-child-id", Name: "foreign/child", Hostname: "app.example.test", Path: "/v1",
		}, ""); err != nil {
			t.Fatal(err)
		}
		if err := wProxy.reconciler.deleteAUDSecrets(ctx, &proxyConv); err != nil {
			t.Fatal(err)
		}
		if _, err := wProxy.reconcile(t); err != nil {
			t.Fatalf("ProxyEndpoint latch Trigger: %v", err)
		}
		wProxy.setTunnelGuard(t, v1alpha1.HostnameGuardBlocked, proxyConv.Status.DataPlanes[0].ProtectionDomain, 2)
		if _, err := wProxy.reconcile(t); err != nil {
			t.Fatalf("ProxyEndpoint latch release: %v", err)
		}
		calls := wProxy.remote.zoneFake("").Calls()
		if slices.Contains(calls, "Revoke:unowned-child-id") {
			t.Fatalf("ProxyEndpoint revoked unowned bypass child: %v", calls)
		}
		if !slices.Contains(calls, "Revoke:"+proxyConv.Status.ApplicationID) {
			t.Fatalf("expected owned ProxyEndpoint parent revoked, got %v", calls)
		}
	})

	t.Run("legacy ProxyEndpoint Orphan deletion revokes parent or blocks TokensRevoked when unverifiable", func(t *testing.T) {
		// Part A: Missing Secret fallback on granted Orphan deletion revokes legacy ProxyEndpoint parent and keeps remote app.
		w := newZoneChangeFullWorld(t, zoneChangeZoneAName, false, func(app *v1alpha1.AccessApplication, _ *v1alpha1.CloudflareAccount) {
			app.Finalizers = []string{v1alpha1.AccessApplicationFinalizer}
			app.UID = "legacy-proxy-orphan-uid"
			app.Spec.Type = v1alpha1.AccessApplicationTypeProxyEndpoint
			app.Spec.SelfHosted = nil
			app.Spec.ProxyEndpoint = &v1alpha1.AccessProxyEndpointApplicationSpec{}
			app.Spec.DeletionPolicy = v1alpha1.DeletionPolicyOrphan
			app.Status.ApplicationID = "legacy-proxy-parent"
			app.Status.AppliedHash = "legacy-hash"
		})
		w.remote.zoneFake(zoneChangeZoneAID).Put(flarecloudflare.AccessApplication{
			ID: "legacy-proxy-parent", AUD: "aud-legacy-proxy", Type: flarecloudflare.AccessApplicationTypeProxyEndpoint, Name: "tenant/app", Domain: "app.example.test",
		})
		w.markDeleting(t)
		if _, err := w.reconcile(t); err != nil {
			t.Fatalf("delete latch: %v", err)
		}
		if _, err := w.reconcile(t); err != nil {
			t.Fatalf("Orphan delete: %v", err)
		}
		if !slices.Contains(w.remote.zoneFake(zoneChangeZoneAID).Calls(), "Revoke:legacy-proxy-parent") {
			t.Fatalf("expected Revoke for legacy ProxyEndpoint parent, got %v", w.remote.zoneFake(zoneChangeZoneAID).Calls())
		}
		if !w.remote.zoneFake(zoneChangeZoneAID).Has("legacy-proxy-parent") {
			t.Fatal("Orphan policy must keep legacy-proxy-parent on Cloudflare")
		}
		var gone v1alpha1.AccessApplication
		if err := w.kube.Get(ctx, w.request.NamespacedName, &gone); !apierrors.IsNotFound(err) {
			t.Fatalf("expected finalized Orphan CR, got err=%v", err)
		}

		// Part B: Unsigned conflicting checkpoint must fail verification and never mark TokensRevoked.
		wBad := newZoneChangeFullWorld(t, zoneChangeZoneAName, false, func(app *v1alpha1.AccessApplication, _ *v1alpha1.CloudflareAccount) {
			app.Finalizers = []string{v1alpha1.AccessApplicationFinalizer}
			app.UID = "legacy-proxy-bad-uid"
			app.Spec.Type = v1alpha1.AccessApplicationTypeProxyEndpoint
			app.Spec.SelfHosted = nil
			app.Spec.ProxyEndpoint = &v1alpha1.AccessProxyEndpointApplicationSpec{}
			app.Spec.DeletionPolicy = v1alpha1.DeletionPolicyOrphan
			app.Status.ApplicationID = "legacy-proxy-parent"
			app.Status.AppliedHash = "legacy-hash"
		})
		wBad.remote.zoneFake(zoneChangeZoneAID).Put(flarecloudflare.AccessApplication{
			ID: "legacy-proxy-parent", AUD: "aud-legacy-proxy", Type: flarecloudflare.AccessApplicationTypeProxyEndpoint, Name: "tenant/app", Domain: "app.example.test",
		})
		badObj := wBad.stored(t)
		badPayload, err := json.Marshal(accessApplicationProxyCheckpoint{
			ApplicationID: "mismatch-id",
			Type:          flarecloudflare.AccessApplicationTypeProxyEndpoint,
			Domain:        "app.example.test",
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := wBad.kube.Create(ctx, &corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{
				Namespace:       badObj.Namespace,
				Name:            proxyEndpointCheckpointName(badObj.UID),
				OwnerReferences: []metav1.OwnerReference{*metav1.NewControllerRef(&badObj, v1alpha1.GroupVersion.WithKind("AccessApplication"))},
			},
			Type: corev1.SecretTypeOpaque,
			Data: map[string][]byte{accessApplicationProxyIdentityKey: badPayload},
		}); err != nil {
			t.Fatal(err)
		}
		wBad.markDeleting(t)
		if _, err := wBad.reconcile(t); err != nil {
			t.Fatalf("delete latch: %v", err)
		}
		if _, err := wBad.reconcile(t); err == nil {
			t.Fatal("expected ownership conflict error for mismatched unsigned ProxyEndpoint checkpoint")
		}
		stillHere := wBad.stored(t)
		if stillHere.Status.Revocation != nil && stillHere.Status.Revocation.TokensRevoked {
			t.Fatalf("TokensRevoked must stay false when parent verification fails, got %#v", stillHere.Status.Revocation)
		}
		if len(stillHere.Finalizers) == 0 {
			t.Fatal("finalizer must stay when parent verification fails")
		}

		// Part C1 (4801445482): Partial managed attempt (scope only, no ManagedProxyID) followed by ObserveOnly -> Managed (empty AppliedHash, no Secret) skips revoking obs-proxy-parent.
		wObs := newZoneChangeFullWorld(t, zoneChangeZoneAName, false, func(app *v1alpha1.AccessApplication, _ *v1alpha1.CloudflareAccount) {
			app.UID = "obs-proxy-uid"
			app.Spec.Type = v1alpha1.AccessApplicationTypeProxyEndpoint
			app.Spec.SelfHosted = nil
			app.Spec.ProxyEndpoint = &v1alpha1.AccessProxyEndpointApplicationSpec{}
			app.Spec.ManagementPolicy = v1alpha1.ManagementPolicyObserveOnly
			app.Spec.ExternalRef = &v1alpha1.AccessApplicationExternalReference{ApplicationID: "obs-proxy-parent"}
			app.Spec.DeletionPolicy = v1alpha1.DeletionPolicyOrphan
		})
		obsObj := wObs.stored(t)
		if err := wObs.reconciler.markRemoteAttempt(ctx, &obsObj, "0123456789abcdef0123456789abcdef", flarecloudflare.AccessScope{ZoneID: zoneChangeZoneAID}); err != nil {
			t.Fatalf("markRemoteAttempt scope-only: %v", err)
		}
		wObs.remote.zoneFake(zoneChangeZoneAID).Put(flarecloudflare.AccessApplication{
			ID: "obs-proxy-parent", AUD: "aud-obs-proxy", Type: flarecloudflare.AccessApplicationTypeProxyEndpoint, Name: "ext/proxy", Domain: "app.example.test",
		})
		if _, err := wObs.reconcile(t); err != nil {
			t.Fatalf("ObserveOnly reconcile: %v", err)
		}
		wObs.updateSpec(t, func(spec *v1alpha1.AccessApplicationSpec) {
			spec.ManagementPolicy = v1alpha1.ManagementPolicyManaged
		})
		wObs.markDeleting(t)
		if _, err := wObs.reconcile(t); err != nil {
			t.Fatalf("Obs delete latch: %v", err)
		}
		if _, err := wObs.reconcile(t); err != nil {
			t.Fatalf("Obs delete finalize: %v", err)
		}
		if slices.Contains(wObs.remote.zoneFake(zoneChangeZoneAID).Calls(), "Revoke:obs-proxy-parent") {
			t.Fatalf("observed-only ProxyEndpoint must not be revoked: %v", wObs.remote.zoneFake(zoneChangeZoneAID).Calls())
		}

		// Part C2 (4801444869): Ambiguous ProxyEndpoint (Status.ApplicationID != "", empty AppliedHash, no Secret, no ManagedProxyID/ObservedProxyID) in an unknown zone fails closed without setting TokensRevoked.
		wAmbiguous := newZoneChangeFullWorld(t, zoneChangeZoneAName, false, func(app *v1alpha1.AccessApplication, _ *v1alpha1.CloudflareAccount) {
			app.Finalizers = []string{v1alpha1.AccessApplicationFinalizer}
			app.UID = "ambiguous-proxy-uid"
			app.Spec.Type = v1alpha1.AccessApplicationTypeProxyEndpoint
			app.Spec.SelfHosted = nil
			app.Spec.ProxyEndpoint = &v1alpha1.AccessProxyEndpointApplicationSpec{}
			app.Spec.DeletionPolicy = v1alpha1.DeletionPolicyOrphan
			app.Status.ApplicationID = "ambiguous-proxy-parent"
			app.Status.Type = v1alpha1.AccessApplicationTypeProxyEndpoint
		})
		wAmbiguous.remote.zoneFake(zoneChangeZoneBID).Put(flarecloudflare.AccessApplication{
			ID: "ambiguous-proxy-parent", AUD: "aud-ambig", Type: flarecloudflare.AccessApplicationTypeProxyEndpoint, Name: "tenant/app", Domain: "app.example.test",
		})
		wAmbiguous.markDeleting(t)
		if _, err := wAmbiguous.reconcile(t); err != nil {
			t.Fatalf("ambiguous delete latch: %v", err)
		}
		if _, err := wAmbiguous.reconcile(t); err == nil {
			t.Fatal("expected ambiguous ProxyEndpoint without checkpoint/AppliedHash/provenance to fail closed")
		}
		ambigStored := wAmbiguous.stored(t)
		if ambigStored.Status.Revocation != nil && ambigStored.Status.Revocation.TokensRevoked {
			t.Fatalf("TokensRevoked must stay false when ProxyEndpoint provenance is ambiguous, got %#v", ambigStored.Status.Revocation)
		}

		// Part C3 (4801444869): Managed ProxyEndpoint with signed ManagedProxyID (empty AppliedHash + deleted Secret) revokes parent before Orphan finalization.
		wSigned := newZoneChangeFullWorld(t, zoneChangeZoneAName, false, func(app *v1alpha1.AccessApplication, _ *v1alpha1.CloudflareAccount) {
			app.Finalizers = []string{v1alpha1.AccessApplicationFinalizer}
			app.UID = "signed-proxy-uid"
			app.Spec.Type = v1alpha1.AccessApplicationTypeProxyEndpoint
			app.Spec.SelfHosted = nil
			app.Spec.ProxyEndpoint = &v1alpha1.AccessProxyEndpointApplicationSpec{}
			app.Spec.DeletionPolicy = v1alpha1.DeletionPolicyOrphan
			app.Status.ApplicationID = "signed-proxy-parent"
			app.Status.ZoneID = zoneChangeZoneAID
			app.Status.Type = v1alpha1.AccessApplicationTypeProxyEndpoint
		})
		wSigned.remote.zoneFake(zoneChangeZoneAID).Put(flarecloudflare.AccessApplication{
			ID: "signed-proxy-parent", AUD: "aud-signed", Type: flarecloudflare.AccessApplicationTypeProxyEndpoint, Name: "tenant/app", Domain: "app.example.test",
		})
		signedObj := wSigned.stored(t)
		if err := wSigned.reconciler.confirmRemoteAttemptScope(ctx, &signedObj, "0123456789abcdef0123456789abcdef", flarecloudflare.AccessScope{ZoneID: zoneChangeZoneAID}); err != nil {
			t.Fatalf("confirmRemoteAttemptScope: %v", err)
		}
		wSigned.markDeleting(t)
		if _, err := wSigned.reconcile(t); err != nil {
			t.Fatalf("signed delete latch: %v", err)
		}
		if _, err := wSigned.reconcile(t); err != nil {
			t.Fatalf("signed delete finalize: %v", err)
		}
		if !slices.Contains(wSigned.remote.zoneFake(zoneChangeZoneAID).Calls(), "Revoke:signed-proxy-parent") {
			t.Fatalf("expected Revoke for ManagedProxyID parent, got %v", wSigned.remote.zoneFake(zoneChangeZoneAID).Calls())
		}
	})

	t.Run("concurrent spec generation bump during confirmRemoteAttemptScope requeues without corrupting evaluated generation", func(t *testing.T) {
		w := newZoneChangeFullWorld(t, zoneChangeZoneAName, false)
		converged := w.converge(t)
		if err := w.remote.DeleteAccessApplication(ctx, flarecloudflare.AccessScope{ZoneID: zoneChangeZoneAID}, converged.Status.ApplicationID); err != nil {
			t.Fatal(err)
		}
		w.updateSpec(t, func(spec *v1alpha1.AccessApplicationSpec) { spec.Zone = zoneChangeZoneBName })

		bumped := false
		w.onAttemptPatch = func(cbCtx context.Context, c client.WithWatch, target *v1alpha1.AccessApplication) error {
			// Inject concurrent gen-3 spec update right when confirmRemoteAttemptScope clears pendingZoneId after zone-b replace.
			if bumped {
				return nil
			}
			var live v1alpha1.AccessApplication
			if err := c.Get(cbCtx, client.ObjectKeyFromObject(target), &live); err != nil {
				return err
			}
			if live.Status.ZoneID != zoneChangeZoneBID {
				return nil
			}
			bumped = true
			live.Generation = 3
			live.Spec.Application.Name = "tenant/gen3"
			return c.Update(cbCtx, &live)
		}
		res, err := w.reconcile(t)
		if err != nil {
			t.Fatalf("expected requeue on stale generation during attempt confirm, got err=%v", err)
		}
		if !bumped || res.RequeueAfter == 0 {
			t.Fatalf("expected bumped=true and non-zero RequeueAfter, got bumped=%v res=%#v", bumped, res)
		}
		afterStale := w.stored(t)
		if afterStale.Status.ObservedGeneration == 3 {
			t.Fatalf("stale pass must never stamp ObservedGeneration=3: %#v", afterStale.Status)
		}
		if afterStale.Spec.Application.Name != "tenant/gen3" {
			t.Fatalf("expected gen3 spec preserved, got %q", afterStale.Spec.Application.Name)
		}
		// Subsequent reconcile converges cleanly under generation 3.
		if _, err := w.reconcile(t); err != nil {
			t.Fatalf("follow-up gen3 reconcile: %v", err)
		}
		if got := w.stored(t); got.Status.ObservedGeneration != 3 || got.Status.Domain == "" {
			t.Fatalf("expected generation 3 converged after requeue, got %#v", got.Status)
		}
	})

	t.Run("ProxyEndpoint honors declared Orphan Bypass child policy or blocks unclear delete before child status commits", func(t *testing.T) {
		const adoptedChildID = "ext-orphan-bypass"
		setup := func(t *testing.T, keepDecl bool) (*zoneChangeFullWorld, string) {
			t.Helper()
			w := newZoneChangeFullWorld(t, "", true, func(app *v1alpha1.AccessApplication, _ *v1alpha1.CloudflareAccount) {
				app.Spec.Type = v1alpha1.AccessApplicationTypeProxyEndpoint
				app.Spec.SelfHosted = nil
				app.Spec.ProxyEndpoint = &v1alpha1.AccessProxyEndpointApplicationSpec{}
				app.Spec.Bypass = v1alpha1.AccessBypassSpec{Children: []v1alpha1.AccessBypassChildSpec{{
					Hostname:       "app.example.test",
					Path:           "/v1",
					Name:           "external-orphan-bypass",
					DeletionPolicy: v1alpha1.DeletionPolicyOrphan,
					Adoption: v1alpha1.AdoptionSpec{
						Mode:   v1alpha1.AdoptionModeAdoptByID,
						Expect: v1alpha1.AdoptionExpect{Name: "external-orphan-bypass", Domain: "app.example.test/v1"},
					},
					ExternalRef: &v1alpha1.AccessApplicationExternalReference{ApplicationID: adoptedChildID},
				}}}
			})
			w.remote.zoneFake("").Put(flarecloudflare.AccessApplication{
				ID:     adoptedChildID,
				AUD:    "aud-orphan-bypass",
				Type:   flarecloudflare.AccessApplicationTypeSelfHosted,
				Name:   "external-orphan-bypass",
				Domain: "app.example.test/v1",
			})
			// Converge once so child gets ownership tags, then clear status.bypassApplications to simulate persistChildID crash.
			converged := w.converge(t)
			current := w.stored(t)
			before := current.DeepCopy()
			current.Status.BypassApplications = nil
			if err := w.kube.Status().Patch(ctx, &current, client.MergeFrom(before)); err != nil {
				t.Fatal(err)
			}
			// Switch spec.zone -> zone-b (conflict keeps parent and child in ""), optionally remove declaration, then delete.
			w.updateSpec(t, func(spec *v1alpha1.AccessApplicationSpec) {
				spec.Zone = zoneChangeZoneBName
				if !keepDecl {
					spec.Bypass.Children = nil
				}
			})
			w.markDeleting(t)
			if _, err := w.reconcile(t); err != nil {
				t.Fatalf("delete latch: %v", err)
			}
			w.setTunnelGuard(t, v1alpha1.HostnameGuardBlocked, converged.Status.DataPlanes[0].ProtectionDomain, 2)
			return w, converged.Status.ApplicationID
		}

		// With declaration still present, child is untagged (Orphan) and preserved instead of deleted.
		wOrphan, _ := setup(t, true)
		if _, err := wOrphan.reconcile(t); err != nil {
			t.Fatalf("delete with declared Orphan child: %v", err)
		}
		if !wOrphan.remote.zoneFake("").Has(adoptedChildID) {
			t.Fatal("declared Orphan child was deleted instead of orphaned")
		}
		if tags := wOrphan.remote.zoneFake("").Input(adoptedChildID).Tags; len(tags) != 0 {
			t.Fatalf("expected ownership tags stripped from orphaned child, got %v", tags)
		}
		if slices.Contains(wOrphan.remote.zoneFake("").Calls(), "Delete:"+adoptedChildID) {
			t.Fatalf("unexpected Delete on declared Orphan child: %v", wOrphan.remote.zoneFake("").Calls())
		}

		// Without declaration, without child status row, and without durable BypassDeletionPolicies, destructive delete must block rather than delete external child.
		wUnclear, _ := setup(t, false)
		unclearObj := wUnclear.stored(t)
		beforeUnclear := unclearObj.DeepCopy()
		delete(unclearObj.Annotations, accessApplicationRemoteAttemptAnnotation)
		if err := wUnclear.kube.Patch(ctx, &unclearObj, client.MergeFrom(beforeUnclear)); err != nil {
			t.Fatal(err)
		}
		if _, err := wUnclear.reconcile(t); err == nil {
			t.Fatal("expected blocking error when unrecorded external bypass child lacks deletion policy")
		}
		if !wUnclear.remote.zoneFake("").Has(adoptedChildID) || slices.Contains(wUnclear.remote.zoneFake("").Calls(), "Delete:"+adoptedChildID) {
			t.Fatalf("unclear bypass child must not be deleted: %v", wUnclear.remote.zoneFake("").Calls())
		}
	})

	t.Run("pending replacement rename recovers earlier pending app in same pending zone without duplicate", func(t *testing.T) {
		w := newZoneChangeFullWorld(t, zoneChangeZoneAName, false)
		converged := w.converge(t)
		// Delete zone-a parent OOB so zone move creates replacement in zone-b, then fail persistParentIdentity.
		if err := w.remote.DeleteAccessApplication(ctx, flarecloudflare.AccessScope{ZoneID: zoneChangeZoneAID}, converged.Status.ApplicationID); err != nil {
			t.Fatal(err)
		}
		w.updateSpec(t, func(spec *v1alpha1.AccessApplicationSpec) {
			spec.Zone = zoneChangeZoneBName
			spec.Application.Name = "tenant/pending-v1"
		})
		w.failStatusPatchOnce = true
		if _, err := w.reconcile(t); err == nil {
			t.Fatal("expected injected status patch failure on zone-b replacement")
		}
		zoneBApps, listErr := w.remote.zoneFake(zoneChangeZoneBID).ListAccessApplications(ctx, flarecloudflare.AccessScope{ZoneID: zoneChangeZoneBID})
		if listErr != nil || len(zoneBApps) != 1 {
			t.Fatalf("expected 1 replacement in zone-b, got %d err=%v", len(zoneBApps), listErr)
		}
		pendingID := zoneBApps[0].ID

		// Rename within zone-b AND change destination while status still points to zone-a -> must recover pendingID, not create a 2nd app.
		w.updateSpec(t, func(spec *v1alpha1.AccessApplicationSpec) {
			spec.Application.Name = "tenant/pending-v2"
			spec.Application.SessionDuration = "2h"
		})
		if _, err := w.reconcile(t); err != nil {
			t.Fatalf("pending rename reconcile: %v", err)
		}
		if count := w.remote.zoneFake(zoneChangeZoneBID).ApplicationCount(); count != 1 {
			t.Fatalf("pending rename created duplicate in zone-b: count=%d", count)
		}
		after := w.stored(t)
		if after.Status.ApplicationID != pendingID || after.Status.ZoneID != zoneChangeZoneBID {
			t.Fatalf("expected recovered pendingID %q in zone-b, got %#v", pendingID, after.Status)
		}
		updated := w.remote.zoneFake(zoneChangeZoneBID).Input(pendingID)
		if updated.Name != "tenant/pending-v2" || updated.SessionDuration != "2h" {
			t.Fatalf("expected updated name and session duration on recovered pending app, got %#v", updated)
		}
		attempt, verified, err := w.reconciler.parseVerifiedRemoteAttempt(ctx, &after, "0123456789abcdef0123456789abcdef")
		if err != nil || !verified || attempt.PendingZoneID != nil || len(attempt.PendingParentNames) != 0 {
			t.Fatalf("expected pending state retired after convergence, got %#v err=%v", attempt, err)
		}
	})

	t.Run("historical parent name matching Bypass child classifies as Bypass child and honors Orphan policy", func(t *testing.T) {
		childName := bypassChildApplicationName("tenant/app", "app.example.test", "/v1")
		w := newZoneChangeFullWorld(t, zoneChangeZoneAName, true, func(app *v1alpha1.AccessApplication, _ *v1alpha1.CloudflareAccount) {
			app.Spec.Bypass = v1alpha1.AccessBypassSpec{Children: []v1alpha1.AccessBypassChildSpec{{
				Hostname:       "app.example.test",
				Path:           "/v1",
				DeletionPolicy: v1alpha1.DeletionPolicyOrphan,
			}}}
		})
		converged := w.converge(t)
		childID := converged.Status.BypassApplications[0].ApplicationID

		// Simulate interrupted parent rename that touched the child's name, followed by restoring parent name and deleting.
		stored := w.stored(t)
		rawSigned, err := w.reconciler.formatSignedRemoteAttempt(ctx, &stored, accessRemoteAttemptPayload{
			AccountID:   "0123456789abcdef0123456789abcdef",
			ZoneID:      new(zoneChangeZoneAID),
			ParentNames: []string{"tenant/app", childName},
		})
		if err != nil {
			t.Fatal(err)
		}
		before := stored.DeepCopy()
		if stored.Annotations == nil {
			stored.Annotations = make(map[string]string)
		}
		stored.Annotations[accessApplicationRemoteAttemptAnnotation] = rawSigned
		if err := w.kube.Patch(ctx, &stored, client.MergeFrom(before)); err != nil {
			t.Fatal(err)
		}
		w.markDeleting(t)
		if _, err := w.reconcile(t); err != nil {
			t.Fatalf("delete latch: %v", err)
		}
		w.setTunnelGuard(t, v1alpha1.HostnameGuardBlocked, converged.Status.DataPlanes[0].ProtectionDomain, 2)
		if _, err := w.reconcile(t); err != nil {
			t.Fatalf("delete cleanup: %v", err)
		}
		if !w.remote.zoneFake(zoneChangeZoneAID).Has(childID) || slices.Contains(w.remote.zoneFake(zoneChangeZoneAID).Calls(), "Delete:"+childID) {
			t.Fatalf("Orphan bypass child %q was deleted instead of orphaned: %v", childID, w.remote.zoneFake(zoneChangeZoneAID).Calls())
		}
		if w.remote.zoneFake(zoneChangeZoneAID).Has(converged.Status.ApplicationID) {
			t.Fatal("parent app should be deleted")
		}
	})

	t.Run("grant-exempt ProxyEndpoint deletion revokes owned Bypass children in old scope before marking TokensRevoked", func(t *testing.T) {
		w := newZoneChangeFullWorld(t, "", true, func(app *v1alpha1.AccessApplication, _ *v1alpha1.CloudflareAccount) {
			app.Spec.Type = v1alpha1.AccessApplicationTypeProxyEndpoint
			app.Spec.SelfHosted = nil
			app.Spec.ProxyEndpoint = &v1alpha1.AccessProxyEndpointApplicationSpec{}
		})
		converged := w.converge(t)
		parentID := converged.Status.ApplicationID
		childID := converged.Status.BypassApplications[0].ApplicationID

		// Move spec.zone -> zone-b, revoke account grant so deletion runs grant-exempt, and delete.
		w.updateSpec(t, func(spec *v1alpha1.AccessApplicationSpec) { spec.Zone = zoneChangeZoneBName })
		var account v1alpha1.CloudflareAccount
		if err := w.kube.Get(ctx, w.accountKey, &account); err != nil {
			t.Fatal(err)
		}
		beforeAcct := account.DeepCopy()
		account.Spec.Grants = nil
		if err := w.kube.Patch(ctx, &account, client.MergeFrom(beforeAcct)); err != nil {
			t.Fatal(err)
		}

		w.markDeleting(t)
		if _, err := w.reconcile(t); err != nil {
			t.Fatalf("delete latch: %v", err)
		}
		w.setTunnelGuard(t, v1alpha1.HostnameGuardBlocked, converged.Status.DataPlanes[0].ProtectionDomain, 2)
		if _, err := w.reconcile(t); err != nil {
			t.Fatalf("grant-exempt delete cleanup: %v", err)
		}
		var gone v1alpha1.AccessApplication
		if err := w.kube.Get(ctx, w.request.NamespacedName, &gone); !apierrors.IsNotFound(err) {
			t.Fatalf("expected finalized grant-exempt ProxyEndpoint, got err=%v", err)
		}
		calls := w.remote.zoneFake("").Calls()
		if !slices.Contains(calls, "Revoke:"+parentID) || !slices.Contains(calls, "Revoke:"+childID) {
			t.Fatalf("expected both parent %q and bypass child %q revoked during grant-exempt deletion, got %v", parentID, childID, calls)
		}
	})

	t.Run("cross-zone ObserveOnly -> Managed via invalidation skips unowned old-scope revocation", func(t *testing.T) {
		w := newZoneChangeFullWorld(t, zoneChangeZoneAName, false, func(app *v1alpha1.AccessApplication, _ *v1alpha1.CloudflareAccount) {
			app.Spec.ManagementPolicy = v1alpha1.ManagementPolicyObserveOnly
			app.Spec.ExternalRef = &v1alpha1.AccessApplicationExternalReference{ApplicationID: "ext-a"}
		})
		w.remote.zoneFake(zoneChangeZoneAID).Put(flarecloudflare.AccessApplication{
			ID: "ext-a", AUD: "aud-ext-a", Type: flarecloudflare.AccessApplicationTypeSelfHosted, Name: "ext-a", Domain: "app.example.test",
		})
		converged := w.converge(t)

		// Switch directly to Managed with unknown zone -> enters reconcileInvalidation(TargetLoss/Invalid) with granted cleanup!
		w.updateSpec(t, func(spec *v1alpha1.AccessApplicationSpec) {
			spec.ManagementPolicy = v1alpha1.ManagementPolicyManaged
			spec.ExternalRef = nil
			spec.Zone = "unverified-zone.example"
		})
		if _, err := w.reconcile(t); err != nil {
			t.Fatalf("latch Trigger reconcile: %v", err)
		}
		w.setTunnelGuard(t, v1alpha1.HostnameGuardBlocked, converged.Status.DataPlanes[0].ProtectionDomain, 2)
		// Also pass Delete to force granted revokeApplicationTokensAfterHandoff (no live ownership markers on ext-a).
		w.updateSpec(t, func(spec *v1alpha1.AccessApplicationSpec) { spec.Zone = zoneChangeZoneBName })
		w.markDeleting(t)
		if _, err := w.reconcile(t); err != nil {
			t.Fatalf("delete cleanup: %v", err)
		}
		if slices.Contains(w.remote.zoneFake(zoneChangeZoneAID).Calls(), "Revoke:ext-a") {
			t.Fatalf("granted invalidation/delete revoked unowned external app ext-a: %v", w.remote.zoneFake(zoneChangeZoneAID).Calls())
		}
	})

	t.Run("upgraded managed app records signed provenance on same-zone reconcile and preserves it before cross-zone ObserveOnly", func(t *testing.T) {
		// Case A: upgraded managed app without attempt annotation converges in zoneA -> signs attempt -> ObserveOnly(zoneB) -> Managed AdoptById(zoneB) conflicts on live zoneA app.
		w := newZoneChangeFullWorld(t, zoneChangeZoneAName, false)
		convergedA := w.converge(t)
		parentIDA := convergedA.Status.ApplicationID
		// Strip attempt annotation to simulate pre-upgrade converged managed app, then reconcile same-zone once.
		cur := w.stored(t)
		before := cur.DeepCopy()
		delete(cur.Annotations, accessApplicationRemoteAttemptAnnotation)
		if err := w.kube.Patch(ctx, &cur, client.MergeFrom(before)); err != nil {
			t.Fatal(err)
		}
		if _, err := w.reconcile(t); err != nil {
			t.Fatalf("upgraded same-zone reconcile: %v", err)
		}
		afterUpgrade := w.stored(t)
		if attempt, verified, err := w.reconciler.parseVerifiedRemoteAttempt(ctx, &afterUpgrade, "0123456789abcdef0123456789abcdef"); err != nil || !verified || attempt.ZoneID == nil || *attempt.ZoneID != zoneChangeZoneAID {
			t.Fatalf("expected upgraded same-zone reconcile to stamp signed zoneA provenance, got %#v verified=%v err=%v", attempt, verified, err)
		}

		// Case B: even if ObserveOnly(zoneB) happens immediately before any same-zone pass (no attempt yet, status.ZoneID=zoneA),
		// preserveManagedBindingBeforeObserve checkpoints zoneA before status is overwritten.
		cur2 := w.stored(t)
		before2 := cur2.DeepCopy()
		delete(cur2.Annotations, accessApplicationRemoteAttemptAnnotation)
		if err := w.kube.Patch(ctx, &cur2, client.MergeFrom(before2)); err != nil {
			t.Fatal(err)
		}
		w.remote.zoneFake(zoneChangeZoneBID).Put(flarecloudflare.AccessApplication{
			ID: "ext-b", AUD: "aud-ext-b", Type: flarecloudflare.AccessApplicationTypeSelfHosted, Name: "ext-b", Domain: "app.example.test",
		})
		w.updateSpec(t, func(spec *v1alpha1.AccessApplicationSpec) {
			spec.ManagementPolicy = v1alpha1.ManagementPolicyObserveOnly
			spec.Zone = zoneChangeZoneBName
			spec.ExternalRef = &v1alpha1.AccessApplicationExternalReference{ApplicationID: "ext-b"}
		})
		if _, err := w.reconcile(t); err != nil {
			t.Fatalf("immediate ObserveOnly(zoneB) reconcile: %v", err)
		}
		w.updateSpec(t, func(spec *v1alpha1.AccessApplicationSpec) {
			spec.ManagementPolicy = v1alpha1.ManagementPolicyManaged
			spec.Adoption = v1alpha1.AdoptionSpec{Mode: v1alpha1.AdoptionModeAdoptByID, Expect: v1alpha1.AdoptionExpect{Name: "ext-b"}}
		})
		if _, err := w.reconcile(t); err != nil {
			t.Fatalf("Managed AdoptById conflict reconcile: %v", err)
		}
		cond := meta.FindStatusCondition(w.stored(t).Status.Conditions, accessApplicationConditionAccepted)
		if cond == nil || cond.Status != metav1.ConditionFalse || !strings.Contains(cond.Message, parentIDA) {
			t.Fatalf("expected Accepted=False protecting %q in zoneA, got %#v", parentIDA, cond)
		}
	})

	t.Run("BypassDeletionPolicies preserves generated Orphan policy after decl removal and rejects ambiguous/case-mismatched paths", func(t *testing.T) {
		// Case A: generated name <parent>/bypass/... with Orphan policy preserved via signed attempt even after persistChildID crash & decl removal.
		w := newZoneChangeFullWorld(t, "", true, func(app *v1alpha1.AccessApplication, _ *v1alpha1.CloudflareAccount) {
			app.Spec.Type = v1alpha1.AccessApplicationTypeProxyEndpoint
			app.Spec.SelfHosted = nil
			app.Spec.ProxyEndpoint = &v1alpha1.AccessProxyEndpointApplicationSpec{}
			app.Spec.Bypass = v1alpha1.AccessBypassSpec{Children: []v1alpha1.AccessBypassChildSpec{{
				Hostname:       "app.example.test",
				Path:           "/v1",
				DeletionPolicy: v1alpha1.DeletionPolicyOrphan,
			}}}
		})
		if _, err := w.reconcile(t); err != nil {
			t.Fatalf("finalizer reconcile: %v", err)
		}
		w.failBypassStatusPatchOnce = true
		if _, err := w.reconcile(t); err != nil {
			t.Fatalf("reconcile with persistChildID failure: %v", err)
		}
		partial := w.stored(t)
		if len(partial.Status.BypassApplications) != 0 || w.failBypassStatusPatchOnce {
			t.Fatalf("expected BypassApplications empty and failBypassStatusPatchOnce triggered after persistChildID crash, got %#v remaining=%v", partial.Status.BypassApplications, w.failBypassStatusPatchOnce)
		}
		acctApps, err := w.remote.ListAccessApplications(ctx, flarecloudflare.AccessScope{})
		if err != nil {
			t.Fatal(err)
		}
		var childID string
		for _, a := range acctApps {
			if a.ID != partial.Status.ApplicationID {
				childID = a.ID
				break
			}
		}
		if childID == "" {
			t.Fatalf("expected generated Bypass child in account scope, got %v", acctApps)
		}
		w.updateSpec(t, func(spec *v1alpha1.AccessApplicationSpec) {
			spec.Zone = zoneChangeZoneBName
			spec.Bypass.Children = nil
		})
		w.markDeleting(t)
		if _, err := w.reconcile(t); err != nil {
			t.Fatalf("delete latch: %v", err)
		}
		w.setTunnelGuard(t, v1alpha1.HostnameGuardBlocked, "app.example.test", 2)
		if _, err := w.reconcile(t); err != nil {
			t.Fatalf("delete cleanup: %v", err)
		}
		if !w.remote.zoneFake("").Has(childID) || slices.Contains(w.remote.zoneFake("").Calls(), "Delete:"+childID) {
			t.Fatalf("generated Orphan child must be preserved via signed intent even without decl or status: %v", w.remote.zoneFake("").Calls())
		}

		// Case B: direct unit checks on resolveBypassChildDeletionAction for generated-name missing policy, case-sensitive path, and conflicting matches.
		app := &v1alpha1.AccessApplication{
			ObjectMeta: metav1.ObjectMeta{Name: "app", Namespace: "tenant"},
			Spec: v1alpha1.AccessApplicationSpec{
				Application: v1alpha1.AccessApplicationSettings{Name: "tenant/app"},
				Bypass: v1alpha1.AccessBypassSpec{Children: []v1alpha1.AccessBypassChildSpec{{
					Hostname:       "APP.EXAMPLE.TEST",
					Path:           "/V1",
					DeletionPolicy: v1alpha1.DeletionPolicyOrphan,
				}}},
			},
		}
		remoteDifferentCasePath := flarecloudflare.AccessApplication{
			ID:     "c-case",
			Name:   "tenant/app/bypass/other",
			Domain: "app.example.test/v1",
		}
		scopeA := flarecloudflare.AccessScope{ZoneID: zoneChangeZoneAID}
		if _, _, err := resolveBypassChildDeletionAction(app, nil, accessRemoteAttemptPayload{}, false, scopeA, remoteDifferentCasePath); err == nil {
			t.Fatal("expected generated name without recorded intent and case-mismatched /v1 vs /V1 to fail closed")
		}
		remoteExactCasePath := flarecloudflare.AccessApplication{
			ID:     "c-match",
			Name:   "other/name",
			Domain: "App.Example.Test/V1",
		}
		policy, _, err := resolveBypassChildDeletionAction(app, nil, accessRemoteAttemptPayload{}, false, scopeA, remoteExactCasePath)
		if err != nil || policy != v1alpha1.DeletionPolicyOrphan {
			t.Fatalf("expected case-insensitive host + exact path match -> Orphan, got policy=%q err=%v", policy, err)
		}
		appConflict := app.DeepCopy()
		appConflict.Spec.Bypass.Children = append(appConflict.Spec.Bypass.Children, v1alpha1.AccessBypassChildSpec{
			Hostname:       "app.example.test",
			Path:           "/V1",
			Name:           "other/name",
			DeletionPolicy: v1alpha1.DeletionPolicyDelete,
		})
		if _, _, err := resolveBypassChildDeletionAction(appConflict, nil, accessRemoteAttemptPayload{}, false, scopeA, remoteExactCasePath); err == nil {
			t.Fatal("expected conflicting multi-declaration matches to fail closed")
		}
	})

	t.Run("T1 decision.Open closes gate when PendingZoneID exists after zone remap back within TTL", func(t *testing.T) {
		w := newZoneChangeFullWorld(t, zoneChangeZoneAName, false)
		converged := w.converge(t)
		if err := w.remote.DeleteAccessApplication(ctx, flarecloudflare.AccessScope{ZoneID: zoneChangeZoneAID}, converged.Status.ApplicationID); err != nil {
			t.Fatal(err)
		}
		remapZone := func(targetID string) {
			var acct v1alpha1.CloudflareAccount
			if err := w.kube.Get(ctx, w.accountKey, &acct); err != nil {
				t.Fatal(err)
			}
			for i := range acct.Status.Verified.Zones {
				if acct.Status.Verified.Zones[i].Name == zoneChangeZoneAName {
					acct.Status.Verified.Zones[i].ID = targetID
				}
			}
			if err := w.kube.Status().Update(ctx, &acct); err != nil {
				t.Fatal(err)
			}
		}
		// Remap zone-a name -> zone-b without bumping AccessApplication.Generation.
		remapZone(zoneChangeZoneBID)
		w.failStatusPatchOnce = true
		if _, err := w.reconcile(t); err == nil {
			t.Fatal("expected zone-b status patch failure after creating replacement in zone-b")
		}
		if w.remote.zoneFake(zoneChangeZoneBID).ApplicationCount() != 1 {
			t.Fatalf("expected replacement created in zone-b, count=%d", w.remote.zoneFake(zoneChangeZoneBID).ApplicationCount())
		}
		// Remap back to zone-a before T1 TTL expires (Generation still equals ObservedGeneration and AppliedHash matches):
		// decision.Open is true, yet PendingZoneID(zone-b) must close the gate and detect the zone-b app.
		remapZone(zoneChangeZoneAID)
		if genCheck := w.stored(t); genCheck.Generation != genCheck.Status.ObservedGeneration {
			t.Fatalf("expected Generation == ObservedGeneration before remap-back reconcile, got gen=%d observed=%d", genCheck.Generation, genCheck.Status.ObservedGeneration)
		}
		if _, err := w.reconcile(t); err != nil {
			t.Fatalf("reconcile on remap back: %v", err)
		}
		after := w.stored(t)
		cond := meta.FindStatusCondition(after.Status.Conditions, accessApplicationConditionAccepted)
		if cond == nil || cond.Status != metav1.ConditionFalse || !strings.Contains(cond.Message, zoneChangeZoneBID) {
			t.Fatalf("expected Accepted=False protecting pending zone-b replacement, got %#v", cond)
		}
		attempt, verified, err := w.reconciler.parseVerifiedRemoteAttempt(ctx, &after, "0123456789abcdef0123456789abcdef")
		if err != nil || !verified || after.Status.ZoneID != zoneChangeZoneBID || attempt.PendingZoneID == nil || *attempt.PendingZoneID != zoneChangeZoneBID {
			t.Fatalf("expected zone-b anchored and PendingZoneID preserved, got statusZone=%q attempt=%#v verified=%v err=%v", after.Status.ZoneID, attempt, verified, err)
		}
	})

	t.Run("AdoptById after cross-zone replacement blocks stranding pending replacement in current scope", func(t *testing.T) {
		w := newZoneChangeFullWorld(t, zoneChangeZoneAName, false)
		converged := w.converge(t)
		if err := w.remote.DeleteAccessApplication(ctx, flarecloudflare.AccessScope{ZoneID: zoneChangeZoneAID}, converged.Status.ApplicationID); err != nil {
			t.Fatal(err)
		}
		w.updateSpec(t, func(spec *v1alpha1.AccessApplicationSpec) { spec.Zone = zoneChangeZoneBName })
		w.failStatusPatchOnce = true
		if _, err := w.reconcile(t); err == nil {
			t.Fatal("expected status patch failure after creating zone-b replacement")
		}
		if w.remote.zoneFake(zoneChangeZoneBID).ApplicationCount() != 1 {
			t.Fatalf("expected 1 replacement in zone-b, got %d", w.remote.zoneFake(zoneChangeZoneBID).ApplicationCount())
		}
		var pendingID string
		appsB, err := w.remote.ListAccessApplications(ctx, flarecloudflare.AccessScope{ZoneID: zoneChangeZoneBID})
		if err != nil || len(appsB) != 1 {
			t.Fatalf("list zone-b: apps=%v err=%v", appsB, err)
		}
		pendingID = appsB[0].ID

		w.remote.zoneFake(zoneChangeZoneBID).Put(flarecloudflare.AccessApplication{
			ID: "ext-b-other", AUD: "aud-ext-b-other", Type: flarecloudflare.AccessApplicationTypeSelfHosted, Name: "ext-b-other", Domain: "other.example.test",
		})
		w.updateSpec(t, func(spec *v1alpha1.AccessApplicationSpec) {
			spec.Adoption = v1alpha1.AdoptionSpec{Mode: v1alpha1.AdoptionModeAdoptByID, Expect: v1alpha1.AdoptionExpect{Name: "ext-b-other"}}
			spec.ExternalRef = &v1alpha1.AccessApplicationExternalReference{ApplicationID: "ext-b-other"}
		})
		if _, err := w.reconcile(t); err != nil {
			t.Fatalf("AdoptById reconcile: %v", err)
		}
		cond := meta.FindStatusCondition(w.stored(t).Status.Conditions, accessApplicationConditionAccepted)
		if cond == nil || cond.Status != metav1.ConditionFalse || !strings.Contains(cond.Message, pendingID) {
			t.Fatalf("expected Accepted=False protecting pending replacement %q, got %#v", pendingID, cond)
		}
	})

	t.Run("grant-exempt Orphan bypass retry succeeds after tag removal when subsequent delete step fails", func(t *testing.T) {
		w := newZoneChangeFullWorld(t, zoneChangeZoneAName, true, func(app *v1alpha1.AccessApplication, _ *v1alpha1.CloudflareAccount) {
			app.Spec.Bypass = v1alpha1.AccessBypassSpec{Children: []v1alpha1.AccessBypassChildSpec{{
				Hostname: "app.example.test", Path: "/v1", DeletionPolicy: v1alpha1.DeletionPolicyOrphan,
			}}}
		})
		converged := w.converge(t)
		childID := converged.Status.BypassApplications[0].ApplicationID
		parentID := converged.Status.ApplicationID

		var acct v1alpha1.CloudflareAccount
		if err := w.kube.Get(ctx, w.accountKey, &acct); err != nil {
			t.Fatal(err)
		}
		acct.Spec.Grants[0].NamespaceSelector = metav1.LabelSelector{MatchLabels: map[string]string{"other": "only"}}
		if err := w.kube.Update(ctx, &acct); err != nil {
			t.Fatal(err)
		}
		w.remote.failDeleteTagOnce = accessManagedTag
		// Fail once on deleting an access tag right after untagging the Orphan bypass child (failDeleteTagOnce fails the first tag delete: child's bypass tag!).
		var bypassTag string
		childObs, err := w.remote.GetAccessApplication(ctx, flarecloudflare.AccessScope{ZoneID: zoneChangeZoneAID}, childID)
		if err != nil {
			t.Fatal(err)
		}
		for _, tg := range childObs.Tags {
			if strings.HasPrefix(tg, accessBypassTagPrefix) {
				bypassTag = tg
				break
			}
		}
		if bypassTag == "" {
			t.Fatalf("expected bypass tag on %v", childObs.Tags)
		}
		w.remote.failDeleteTagOnce = bypassTag

		w.markDeleting(t)
		if _, err := w.reconcile(t); err != nil {
			t.Fatalf("delete latch: %v", err)
		}
		w.setTunnelGuard(t, v1alpha1.HostnameGuardBlocked, converged.Status.DataPlanes[0].ProtectionDomain, 2)
		if _, err := w.reconcile(t); err == nil {
			t.Fatal("expected first cleanup pass to fail after untagging Orphan child when bypass tag delete fails")
		}
		untagged, err := w.remote.GetAccessApplication(ctx, flarecloudflare.AccessScope{ZoneID: zoneChangeZoneAID}, childID)
		if err != nil || len(untagged.Tags) != 0 {
			t.Fatalf("expected Orphan bypass child already untagged on first pass, got obs=%#v err=%v", untagged, err)
		}
		if _, err := w.reconcile(t); err != nil {
			t.Fatalf("expected grant-exempt retry to tolerate untagged Orphan child and finish cleanup: %v", err)
		}
		if w.remote.zoneFake(zoneChangeZoneAID).Has(parentID) {
			t.Fatalf("expected parent %q deleted on retry", parentID)
		}
		if gotTags := w.remote.tagNames(); !slices.Equal(gotTags, []string{accessManagedTag}) {
			t.Fatalf("expected orphaned bypass tag %q deleted on retry, got tags=%v", bypassTag, gotTags)
		}
		if err := w.kube.Get(ctx, w.request.NamespacedName, new(v1alpha1.AccessApplication)); !apierrors.IsNotFound(err) {
			t.Fatalf("expected finalized AccessApplication after retry, got err=%v", err)
		}
	})

	t.Run("BypassDeletionPolicies retires settled entries and isolates same-name adoption from unrecorded Orphan policy", func(t *testing.T) {
		w := newZoneChangeFullWorld(t, zoneChangeZoneAName, true, func(app *v1alpha1.AccessApplication, _ *v1alpha1.CloudflareAccount) {
			app.Spec.Bypass = v1alpha1.AccessBypassSpec{Children: []v1alpha1.AccessBypassChildSpec{{
				Hostname: "app.example.test", Path: "/v1", Name: "shared/bypass-name", DeletionPolicy: v1alpha1.DeletionPolicyOrphan,
			}}}
		})
		converged := w.converge(t)
		oldChildID := converged.Status.BypassApplications[0].ApplicationID
		attempt, verified, err := w.reconciler.parseVerifiedRemoteAttempt(ctx, &converged, "0123456789abcdef0123456789abcdef")
		if err != nil || !verified || len(attempt.BypassDeletionPolicies) != 0 {
			t.Fatalf("expected converged BypassDeletionPolicies retired (empty), got %#v verified=%v err=%v", attempt.BypassDeletionPolicies, verified, err)
		}

		// Simulate PersistChildID loss for oldChildID, leaving oldChildID unrecorded in Status, while preserving its Orphan intent under id:<oldChildID>,
		// then switch Bypass declaration to AdoptById pointing to a new child with the SAME Name and DeletionPolicy=Delete.
		if err := w.reconciler.recordBypassDeletionPolicy(ctx, &converged, "0123456789abcdef0123456789abcdef", flarecloudflare.AccessScope{ZoneID: zoneChangeZoneAID}, oldChildID, "shared/bypass-name", v1alpha1.DeletionPolicyOrphan); err != nil {
			t.Fatalf("seed old child Orphan policy: %v", err)
		}
		cur := w.stored(t)
		before := cur.DeepCopy()
		cur.Status.BypassApplications = nil
		if err := w.kube.Status().Patch(ctx, &cur, client.MergeFrom(before)); err != nil {
			t.Fatal(err)
		}
		w.remote.zoneFake(zoneChangeZoneAID).Put(flarecloudflare.AccessApplication{
			ID: "new-bypass-id", AUD: "aud-new", Type: flarecloudflare.AccessApplicationTypeSelfHosted, Name: "shared/bypass-name", Domain: "app.example.test/v1",
		})
		w.updateSpec(t, func(spec *v1alpha1.AccessApplicationSpec) {
			spec.Bypass = v1alpha1.AccessBypassSpec{Children: []v1alpha1.AccessBypassChildSpec{{
				Hostname:       "app.example.test",
				Path:           "/v1",
				Name:           "shared/bypass-name",
				DeletionPolicy: v1alpha1.DeletionPolicyDelete,
				ExternalRef:    &v1alpha1.AccessApplicationExternalReference{ApplicationID: "new-bypass-id"},
				Adoption:       v1alpha1.AdoptionSpec{Mode: v1alpha1.AdoptionModeAdoptByID, Expect: v1alpha1.AdoptionExpect{Name: "shared/bypass-name"}},
			}}}
		})
		if _, err := w.reconcile(t); err != nil {
			t.Fatalf("adopt new bypass ID reconcile: %v", err)
		}
		after := w.stored(t)
		attemptAfter, verifiedAfter, err := w.reconciler.parseVerifiedRemoteAttempt(ctx, &after, "0123456789abcdef0123456789abcdef")
		if err != nil || !verifiedAfter || len(attemptAfter.BypassDeletionPolicies) != 0 {
			t.Fatalf("expected BypassDeletionPolicies empty after pruning oldChildID and converging new-bypass-id, got %#v verified=%v err=%v", attemptAfter.BypassDeletionPolicies, verifiedAfter, err)
		}
		// oldChildID must have been orphaned (retained on Cloudflare without ownership tags), NOT deleted under new-bypass-id's Delete policy.
		obsOld, err := w.remote.GetAccessApplication(ctx, flarecloudflare.AccessScope{ZoneID: zoneChangeZoneAID}, oldChildID)
		if err != nil || len(obsOld.Tags) != 0 {
			t.Fatalf("expected unrecorded oldChildID %q orphaned instead of deleted, obs=%#v err=%v", oldChildID, obsOld, err)
		}
	})

	t.Run("preserveManagedBindingBeforeObserve records actual parent Name even when Bypass child shares owner tags and ObserveOnly renames spec", func(t *testing.T) {
		w := newZoneChangeFullWorld(t, zoneChangeZoneAName, false)
		converged := w.converge(t)
		oldParentID := converged.Status.ApplicationID
		cur := w.stored(t)
		before := cur.DeepCopy()
		delete(cur.Annotations, accessApplicationRemoteAttemptAnnotation)
		if err := w.kube.Patch(ctx, &cur, client.MergeFrom(before)); err != nil {
			t.Fatal(err)
		}
		ownerTag, _, err := w.reconciler.accessIdentity(ctx, &cur)
		if err != nil {
			t.Fatal(err)
		}
		signingKey, ownerTags, writeTag, err := w.reconciler.accessOwnerTags(ctx, &cur, ownerTag)
		if err != nil {
			t.Fatal(err)
		}
		// Create a Bypass child whose ID ("000-bypass-first") sorts BEFORE oldParentID ("access-app-1") when listing zoneA,
		// so a naive first-match scan would mistake the Bypass child for the parent.
		childTag := accessBypassTag(writeTag, "tenant/app/bypass/a")
		if len(signingKey) > 0 {
			markers := accessBypassMarkers(signingKey, writeTag, "tenant/app/bypass/a")
			if len(markers) > 0 {
				childTag = markers[0]
			}
		}
		_ = ownerTags
		w.remote.zoneFake(zoneChangeZoneAID).Put(flarecloudflare.AccessApplication{
			ID:     "000-bypass-first",
			AUD:    "aud-000",
			Type:   flarecloudflare.AccessApplicationTypeSelfHosted,
			Name:   "tenant/app/bypass/a",
			Domain: "app.example.test/v1",
			Tags:   []string{accessManagedTag, writeTag, childTag},
		})
		w.remote.zoneFake(zoneChangeZoneBID).Put(flarecloudflare.AccessApplication{
			ID: "ext-b", AUD: "aud-ext-b", Type: flarecloudflare.AccessApplicationTypeSelfHosted, Name: "ext-b", Domain: "app.example.test",
		})
		w.updateSpec(t, func(spec *v1alpha1.AccessApplicationSpec) {
			spec.ManagementPolicy = v1alpha1.ManagementPolicyObserveOnly
			spec.Zone = zoneChangeZoneBName
			spec.Application.Name = "tenant/renamed-during-observe"
			spec.ExternalRef = &v1alpha1.AccessApplicationExternalReference{ApplicationID: "ext-b"}
		})
		if _, err := w.reconcile(t); err != nil {
			t.Fatalf("ObserveOnly rename reconcile: %v", err)
		}
		after := w.stored(t)
		attempt, verified, err := w.reconciler.parseVerifiedRemoteAttempt(ctx, &after, "0123456789abcdef0123456789abcdef")
		if err != nil || !verified {
			t.Fatalf("parseVerifiedRemoteAttempt: verified=%v err=%v", verified, err)
		}
		if attempt.ZoneID == nil || *attempt.ZoneID != zoneChangeZoneAID || !slices.Contains(attempt.ParentNames, "tenant/app") {
			t.Fatalf("expected actual parent name %q in zoneA recorded instead of bypass child name, got %#v (oldParentID=%q)", "tenant/app", attempt, oldParentID)
		}
		if slices.Contains(attempt.ParentNames, "tenant/app/bypass/a") {
			t.Fatalf("ParentNames must not include Bypass child name: %#v", attempt.ParentNames)
		}
	})

	t.Run("ProxyEndpoint ObserveOnly external app is never deleted or revoked across unsigned checkpoint or unverified legacy zone", func(t *testing.T) {
		// Case A (4801832508 & 4801831705): ObserveOnly -> Managed DeletionPolicyDelete with matching unsigned checkpoint skips revoke and delete.
		w := newZoneChangeFullWorld(t, zoneChangeZoneAName, false, func(app *v1alpha1.AccessApplication, _ *v1alpha1.CloudflareAccount) {
			app.UID = "obs-unsigned-delete-uid"
			app.Spec.Type = v1alpha1.AccessApplicationTypeProxyEndpoint
			app.Spec.SelfHosted = nil
			app.Spec.ProxyEndpoint = &v1alpha1.AccessProxyEndpointApplicationSpec{}
			app.Spec.ManagementPolicy = v1alpha1.ManagementPolicyObserveOnly
			app.Spec.ExternalRef = &v1alpha1.AccessApplicationExternalReference{ApplicationID: "obs-ext-proxy"}
			app.Spec.DeletionPolicy = v1alpha1.DeletionPolicyDelete
		})
		w.remote.zoneFake(zoneChangeZoneAID).Put(flarecloudflare.AccessApplication{
			ID: "obs-ext-proxy", AUD: "aud-obs-ext", Type: flarecloudflare.AccessApplicationTypeProxyEndpoint, Name: "ext/proxy", Domain: "app.example.test",
		})
		if _, err := w.reconcile(t); err != nil {
			t.Fatalf("finalizer reconcile: %v", err)
		}
		if _, err := w.reconcile(t); err != nil {
			t.Fatalf("ObserveOnly reconcile: %v", err)
		}
		obsObj := w.stored(t)
		unsignedPayload, err := json.Marshal(accessApplicationProxyCheckpoint{
			ApplicationID: "obs-ext-proxy",
			Type:          flarecloudflare.AccessApplicationTypeProxyEndpoint,
			Domain:        "app.example.test",
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := w.kube.Create(ctx, &corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{
				Namespace:       obsObj.Namespace,
				Name:            proxyEndpointCheckpointName(obsObj.UID),
				OwnerReferences: []metav1.OwnerReference{*metav1.NewControllerRef(&obsObj, v1alpha1.GroupVersion.WithKind("AccessApplication"))},
			},
			Type: corev1.SecretTypeOpaque,
			Data: map[string][]byte{accessApplicationProxyIdentityKey: unsignedPayload},
		}); err != nil {
			t.Fatal(err)
		}
		w.updateSpec(t, func(spec *v1alpha1.AccessApplicationSpec) {
			spec.ManagementPolicy = v1alpha1.ManagementPolicyManaged
		})
		w.markDeleting(t)
		if _, err := w.reconcile(t); err != nil {
			t.Fatalf("delete latch: %v", err)
		}
		w.setTunnelGuard(t, v1alpha1.HostnameGuardBlocked, "app.example.test", 2)
		if _, err := w.reconcile(t); err != nil {
			t.Fatalf("delete cleanup: %v", err)
		}
		if !w.remote.zoneFake(zoneChangeZoneAID).Has("obs-ext-proxy") ||
			slices.Contains(w.remote.zoneFake(zoneChangeZoneAID).Calls(), "Revoke:obs-ext-proxy") ||
			slices.Contains(w.remote.zoneFake(zoneChangeZoneAID).Calls(), "Delete:obs-ext-proxy") {
			t.Fatalf("ObserveOnly external ProxyEndpoint with unsigned checkpoint must not be revoked/deleted: %v", w.remote.zoneFake(zoneChangeZoneAID).Calls())
		}

		// Case B (4801831705): Legacy v0.6.1 ObserveOnly (AppliedHash == "", OwnershipVerified == true, no checkpoint/attempt) fails closed on Delete even with unverified spec.zone.
		wLegacyObs := newZoneChangeFullWorld(t, "unverified.example.test", false, func(app *v1alpha1.AccessApplication, _ *v1alpha1.CloudflareAccount) {
			app.Finalizers = []string{v1alpha1.AccessApplicationFinalizer}
			app.UID = "legacy-obs-account-uid"
			app.Spec.Type = v1alpha1.AccessApplicationTypeProxyEndpoint
			app.Spec.SelfHosted = nil
			app.Spec.ProxyEndpoint = &v1alpha1.AccessProxyEndpointApplicationSpec{}
			app.Spec.ManagementPolicy = v1alpha1.ManagementPolicyManaged
			app.Spec.DeletionPolicy = v1alpha1.DeletionPolicyDelete
			app.Status.ApplicationID = "legacy-obs-ext"
			app.Status.Type = v1alpha1.AccessApplicationTypeProxyEndpoint
			app.Status.OwnershipVerified = true
		})
		wLegacyObs.remote.zoneFake("").Put(flarecloudflare.AccessApplication{
			ID: "legacy-obs-ext", AUD: "aud-legacy-obs", Type: flarecloudflare.AccessApplicationTypeProxyEndpoint, Name: "ext/legacy", Domain: "app.example.test",
		})
		wLegacyObs.markDeleting(t)
		if _, err := wLegacyObs.reconcile(t); err != nil {
			t.Fatalf("legacy obs latch: %v", err)
		}
		if _, err := wLegacyObs.reconcile(t); err == nil {
			t.Fatal("expected legacy unverified ProxyEndpoint deletion with unverified zone to fail closed")
		}
		if !wLegacyObs.remote.zoneFake("").Has("legacy-obs-ext") || slices.Contains(wLegacyObs.remote.zoneFake("").Calls(), "Delete:legacy-obs-ext") {
			t.Fatalf("legacy unverified external app must not be deleted: %v", wLegacyObs.remote.zoneFake("").Calls())
		}
	})

	t.Run("rebinding converged Orphan Bypass declaration to new ID orphans superseded child instead of deleting", func(t *testing.T) {
		w := newZoneChangeFullWorld(t, zoneChangeZoneAName, true, func(app *v1alpha1.AccessApplication, _ *v1alpha1.CloudflareAccount) {
			app.Spec.Bypass = v1alpha1.AccessBypassSpec{Children: []v1alpha1.AccessBypassChildSpec{{
				Hostname: "app.example.test", Path: "/v1", Name: "rebind/child", DeletionPolicy: v1alpha1.DeletionPolicyOrphan,
			}}}
		})
		converged := w.converge(t)
		supersededID := converged.Status.BypassApplications[0].ApplicationID

		w.remote.zoneFake(zoneChangeZoneAID).Put(flarecloudflare.AccessApplication{
			ID: "rebound-bypass-id", AUD: "aud-rebound", Type: flarecloudflare.AccessApplicationTypeSelfHosted, Name: "rebind/child", Domain: "app.example.test/v1",
		})
		w.updateSpec(t, func(spec *v1alpha1.AccessApplicationSpec) {
			spec.Bypass = v1alpha1.AccessBypassSpec{Children: []v1alpha1.AccessBypassChildSpec{{
				Hostname:       "app.example.test",
				Path:           "/v1",
				Name:           "rebind/child",
				DeletionPolicy: v1alpha1.DeletionPolicyDelete,
				ExternalRef:    &v1alpha1.AccessApplicationExternalReference{ApplicationID: "rebound-bypass-id"},
				Adoption:       v1alpha1.AdoptionSpec{Mode: v1alpha1.AdoptionModeAdoptByID, Expect: v1alpha1.AdoptionExpect{Name: "rebind/child"}},
			}}}
		})
		if _, err := w.reconcile(t); err != nil {
			t.Fatalf("rebind Bypass reconcile: %v", err)
		}
		obsOld, err := w.remote.GetAccessApplication(ctx, flarecloudflare.AccessScope{ZoneID: zoneChangeZoneAID}, supersededID)
		if err != nil || len(obsOld.Tags) != 0 {
			t.Fatalf("expected superseded Orphan child %q untagged and preserved, got obs=%#v err=%v", supersededID, obsOld, err)
		}
		after := w.stored(t)
		if len(after.Status.BypassApplications) != 1 || after.Status.BypassApplications[0].ApplicationID != "rebound-bypass-id" {
			t.Fatalf("expected rebound child in status, got %#v", after.Status.BypassApplications)
		}
		attempt, verified, err := w.reconciler.parseVerifiedRemoteAttempt(ctx, &after, "0123456789abcdef0123456789abcdef")
		if err != nil || !verified || len(attempt.BypassDeletionPolicies) != 0 {
			t.Fatalf("expected BypassDeletionPolicies retired after rebind prune, got %#v verified=%v err=%v", attempt.BypassDeletionPolicies, verified, err)
		}
	})

	t.Run("intervening ObserveOnly in pending zone preserves PendingParentNames for subsequent AdoptById", func(t *testing.T) {
		w := newZoneChangeFullWorld(t, zoneChangeZoneAName, false)
		converged := w.converge(t)
		if err := w.remote.DeleteAccessApplication(ctx, flarecloudflare.AccessScope{ZoneID: zoneChangeZoneAID}, converged.Status.ApplicationID); err != nil {
			t.Fatal(err)
		}
		w.updateSpec(t, func(spec *v1alpha1.AccessApplicationSpec) { spec.Zone = zoneChangeZoneBName })
		w.failStatusPatchOnce = true
		if _, err := w.reconcile(t); err == nil {
			t.Fatal("expected status patch failure after creating replacement in zone-b")
		}
		appsB, err := w.remote.ListAccessApplications(ctx, flarecloudflare.AccessScope{ZoneID: zoneChangeZoneBID})
		if err != nil || len(appsB) != 1 {
			t.Fatalf("list zone-b: apps=%v err=%v", appsB, err)
		}
		pendingID := appsB[0].ID

		// Intervening ObserveOnly in zone-b updates status.ZoneID=zone-b before switching back to Managed AdoptById with another ID.
		w.remote.zoneFake(zoneChangeZoneBID).Put(flarecloudflare.AccessApplication{
			ID: "ext-b-obs", AUD: "aud-obs", Type: flarecloudflare.AccessApplicationTypeSelfHosted, Name: "ext-b-obs", Domain: "other.example.test",
		})
		w.updateSpec(t, func(spec *v1alpha1.AccessApplicationSpec) {
			spec.ManagementPolicy = v1alpha1.ManagementPolicyObserveOnly
			spec.Application.Name = "tenant/renamed-in-observe"
			spec.ExternalRef = &v1alpha1.AccessApplicationExternalReference{ApplicationID: "ext-b-obs"}
		})
		if _, err := w.reconcile(t); err != nil {
			t.Fatalf("intervening ObserveOnly reconcile: %v", err)
		}
		w.updateSpec(t, func(spec *v1alpha1.AccessApplicationSpec) {
			spec.ManagementPolicy = v1alpha1.ManagementPolicyManaged
			spec.Adoption = v1alpha1.AdoptionSpec{Mode: v1alpha1.AdoptionModeAdoptByID, Expect: v1alpha1.AdoptionExpect{Name: "ext-b-obs"}}
		})
		if _, err := w.reconcile(t); err != nil {
			t.Fatalf("AdoptById after ObserveOnly reconcile: %v", err)
		}
		cond := meta.FindStatusCondition(w.stored(t).Status.Conditions, accessApplicationConditionAccepted)
		if cond == nil || cond.Status != metav1.ConditionFalse || !strings.Contains(cond.Message, pendingID) {
			t.Fatalf("expected Accepted=False protecting pending replacement %q after intervening ObserveOnly, got %#v", pendingID, cond)
		}
	})

	t.Run("abandoned ID-based Bypass policy entries retire once declaration is removed", func(t *testing.T) {
		w := newZoneChangeFullWorld(t, zoneChangeZoneAName, false)
		converged := w.converge(t)
		_ = converged
		// Add bypass route + AdoptById declaration pointing to unowned ext-fail, inject Update failure after id:<zone>\x00ext-fail is recorded, then drop them.
		w.remote.zoneFake(zoneChangeZoneAID).Put(flarecloudflare.AccessApplication{
			ID: "ext-fail", AUD: "aud-ext-fail", Type: flarecloudflare.AccessApplicationTypeSelfHosted, Name: "abandoned/bypass", Domain: "app.example.test/v1",
		})
		w.remote.zoneFake(zoneChangeZoneAID).Fail("Update:ext-fail", fakeCloudflareStatusError(http.StatusInternalServerError))
		var route gatewayv1.HTTPRoute
		if err := w.kube.Get(ctx, w.routeKey, &route); err != nil {
			t.Fatal(err)
		}
		pathV1 := gatewayv1.HTTPPathMatch{Type: new(gatewayv1.PathMatchPathPrefix), Value: new("/v1")}
		route.Spec.Rules = append(route.Spec.Rules, gatewayv1.HTTPRouteRule{
			Matches:     []gatewayv1.HTTPRouteMatch{{Path: &pathV1}},
			BackendRefs: route.Spec.Rules[0].BackendRefs,
		})
		if err := w.kube.Update(ctx, &route); err != nil {
			t.Fatal(err)
		}
		w.updateSpec(t, func(spec *v1alpha1.AccessApplicationSpec) {
			spec.Bypass = v1alpha1.AccessBypassSpec{Children: []v1alpha1.AccessBypassChildSpec{{
				Hostname:       "app.example.test",
				Path:           "/v1",
				Name:           "abandoned/bypass",
				DeletionPolicy: v1alpha1.DeletionPolicyOrphan,
				ExternalRef:    &v1alpha1.AccessApplicationExternalReference{ApplicationID: "ext-fail"},
				Adoption:       v1alpha1.AdoptionSpec{Mode: v1alpha1.AdoptionModeAdoptByID, Expect: v1alpha1.AdoptionExpect{Name: "abandoned/bypass"}},
			}}}
		})
		if _, err := w.reconcile(t); err != nil {
			t.Fatalf("failed bypass adoption reconcile: %v", err)
		}
		mid := w.stored(t)
		attemptMid, verifiedMid, err := w.reconciler.parseVerifiedRemoteAttempt(ctx, &mid, "0123456789abcdef0123456789abcdef")
		if err != nil || !verifiedMid || attemptMid.BypassDeletionPolicies[bypassDeletionPolicyIDKey(zoneChangeZoneAID, "ext-fail")] != v1alpha1.DeletionPolicyOrphan {
			t.Fatalf("expected recorded id: policy after failed adoption update, got %#v verified=%v err=%v", attemptMid.BypassDeletionPolicies, verifiedMid, err)
		}
		w.remote.zoneFake(zoneChangeZoneAID).ClearFailure("Update:ext-fail")
		w.setTunnelGuard(t, v1alpha1.HostnameGuardBlocked, converged.Status.DataPlanes[0].ProtectionDomain, 2)
		w.removeBypassRuleFromRoute(t)
		w.updateSpec(t, func(spec *v1alpha1.AccessApplicationSpec) {
			spec.Bypass.Children = nil
		})
		if _, err := w.reconcile(t); err != nil {
			t.Fatalf("clear latch reconcile: %v", err)
		}
		if _, err := w.reconcile(t); err != nil {
			t.Fatalf("converge after dropping failed adoption decl: %v", err)
		}
		after := w.stored(t)
		attempt, verified, err := w.reconciler.parseVerifiedRemoteAttempt(ctx, &after, "0123456789abcdef0123456789abcdef")
		if err != nil || !verified || len(attempt.BypassDeletionPolicies) != 0 {
			t.Fatalf("expected abandoned id: BypassDeletionPolicies entry retired, got %#v verified=%v err=%v", attempt.BypassDeletionPolicies, verified, err)
		}
	})

	t.Run("upgraded account-scoped ObserveOnly ProxyEndpoint without ObservedProxyID fails closed on unverified spec.zone after scope-only attempt", func(t *testing.T) {
		w := newZoneChangeFullWorld(t, "", false, func(app *v1alpha1.AccessApplication, _ *v1alpha1.CloudflareAccount) {
			app.Finalizers = []string{v1alpha1.AccessApplicationFinalizer}
			app.UID = "upgraded-obs-proxy-uid"
			app.Spec.Type = v1alpha1.AccessApplicationTypeProxyEndpoint
			app.Spec.SelfHosted = nil
			app.Spec.ProxyEndpoint = &v1alpha1.AccessProxyEndpointApplicationSpec{}
			app.Spec.ManagementPolicy = v1alpha1.ManagementPolicyManaged
			app.Spec.Zone = "unverified.example.test"
			app.Status.ApplicationID = "upgraded-obs-proxy"
			app.Status.Type = v1alpha1.AccessApplicationTypeProxyEndpoint
			app.Status.OwnershipVerified = true
		})
		// Upgraded observation wrote Status.ApplicationID in account scope without ObservedProxyID,
		// then an interrupted Managed attempt signed only the account scope (ManagedProxyID == "").
		w.remote.zoneFake("").Put(flarecloudflare.AccessApplication{
			ID: "upgraded-obs-proxy", AUD: "aud-obs", Type: flarecloudflare.AccessApplicationTypeProxyEndpoint, Name: "external/proxy", Domain: "app.example.test",
		})
		stored := w.stored(t)
		acctScope := ""
		if err := w.reconciler.writeSignedRemoteAttempt(ctx, &stored, accessRemoteAttemptPayload{
			AccountID: "0123456789abcdef0123456789abcdef",
			ZoneID:    &acctScope,
		}, false); err != nil {
			t.Fatalf("writeSignedRemoteAttempt account scope: %v", err)
		}
		stored = w.stored(t)
		attempt, verified, err := w.reconciler.parseVerifiedRemoteAttempt(ctx, &stored, "0123456789abcdef0123456789abcdef")
		if err != nil || !verified || attempt.ZoneID == nil || *attempt.ZoneID != "" || attempt.ManagedProxyID != "" || attempt.ObservedProxyID != "" {
			t.Fatalf("expected signed scope-only attempt with empty ManagedProxyID/ObservedProxyID, got %#v verified=%v err=%v", attempt, verified, err)
		}
		accountObj := &v1alpha1.CloudflareAccount{}
		if err := w.kube.Get(ctx, w.accountKey, accountObj); err != nil {
			t.Fatal(err)
		}
		if _, err := w.reconciler.accessApplicationScopeForDeletion(ctx, accountObj, &stored); err == nil || !strings.Contains(err.Error(), "not verified") {
			t.Fatalf("accessApplicationScopeForDeletion err = %v, want unverified zone rejection", err)
		}
		if err := w.reconciler.revokeApplicationTokensAfterHandoff(ctx, &stored); err == nil || !strings.Contains(err.Error(), "not verified") {
			t.Fatalf("revokeApplicationTokensAfterHandoff err = %v, want unverified zone rejection", err)
		}
		w.markDeleting(t)
		if dps := w.stored(t).Status.DataPlanes; len(dps) > 0 {
			w.setTunnelGuard(t, v1alpha1.HostnameGuardBlocked, dps[0].ProtectionDomain, 2)
		}
		if _, err := w.reconcile(t); err != nil {
			t.Fatalf("delete latch reconcile unexpected err: %v", err)
		}
		if _, err := w.reconcile(t); err == nil {
			t.Fatal("expected delete finalize on unverified zone to fail closed")
		}
		if !w.remote.zoneFake("").Has("upgraded-obs-proxy") {
			t.Fatal("external upgraded-obs-proxy in account scope must not be deleted on unverified spec.zone")
		}
		if calls := w.remote.zoneFake("").Calls(); slices.Contains(calls, "Revoke:upgraded-obs-proxy") || slices.Contains(calls, "Delete:upgraded-obs-proxy") {
			t.Fatalf("upgraded-obs-proxy in account scope received unexpected calls: %v", calls)
		}
	})

	t.Run("active recovery after TargetLoss orphan preserves and retries failed Bypass tag deletion", func(t *testing.T) {
		w := newZoneChangeFullWorld(t, zoneChangeZoneAName, true, func(app *v1alpha1.AccessApplication, _ *v1alpha1.CloudflareAccount) {
			app.Spec.Bypass = v1alpha1.AccessBypassSpec{Children: []v1alpha1.AccessBypassChildSpec{{
				Hostname:       "app.example.test",
				Path:           "/v1",
				DeletionPolicy: v1alpha1.DeletionPolicyOrphan,
			}}}
		})
		converged := w.converge(t)
		childID := converged.Status.BypassApplications[0].ApplicationID
		childObs, err := w.remote.GetAccessApplication(ctx, flarecloudflare.AccessScope{ZoneID: zoneChangeZoneAID}, childID)
		if err != nil {
			t.Fatal(err)
		}
		var childTag string
		for _, tg := range childObs.Tags {
			if strings.HasPrefix(tg, accessBypassTagPrefix) {
				childTag = tg
				break
			}
		}
		if childTag == "" {
			t.Fatalf("expected bypass tag on %v", childObs.Tags)
		}

		// Delete Gateway (TargetLoss) with DeletionPolicy=Delete on parent and Orphan on child,
		// failing DeleteAccessTag once on childTag after the child markers are stripped.
		var gw gatewayv1.Gateway
		if err := w.kube.Get(ctx, w.gatewayKey, &gw); err != nil {
			t.Fatal(err)
		}
		restoredGw := &gatewayv1.Gateway{
			ObjectMeta: metav1.ObjectMeta{Name: gw.Name, Namespace: gw.Namespace, UID: gw.UID},
			Spec:       *gw.Spec.DeepCopy(),
		}
		w.remote.failDeleteTagOnce = childTag
		if err := w.kube.Delete(ctx, &gw); err != nil {
			t.Fatal(err)
		}
		w.setTunnelGuard(t, v1alpha1.HostnameGuardBlocked, converged.Status.DataPlanes[0].ProtectionDomain, 2)
		if _, err := w.reconcile(t); err != nil {
			t.Fatalf("TargetLoss latch: %v", err)
		}
		if _, err := w.reconcile(t); err == nil {
			t.Fatal("expected TargetLoss teardown to fail on DeleteAccessTag")
		}
		// Ensure DeleteTag failure occurred AFTER child markers were stripped and OrphanedBypassTags recorded.
		midStored := w.stored(t)
		attemptMid, verifiedMid, err := w.reconciler.parseVerifiedRemoteAttempt(ctx, &midStored, "0123456789abcdef0123456789abcdef")
		if err != nil || !verifiedMid || !slices.Contains(attemptMid.OrphanedBypassTags, childTag) {
			t.Fatalf("expected OrphanedBypassTags %q after failed TargetLoss tag delete, got %#v verified=%v err=%v", childTag, attemptMid.OrphanedBypassTags, verifiedMid, err)
		}

		// Target recovers WITHOUT the bypass child while DeleteAccessTag fails once more.
		// confirmRemoteAttemptScope must retain OrphanedBypassTags across active recovery retries.
		w.remote.failDeleteTagOnce = childTag
		if err := w.kube.Create(ctx, restoredGw); err != nil {
			t.Fatal(err)
		}
		w.removeBypassRuleFromRoute(t)
		w.updateSpec(t, func(spec *v1alpha1.AccessApplicationSpec) {
			spec.Bypass.Children = nil
		})
		if _, err := w.reconcile(t); err != nil {
			t.Fatalf("clear latch reconcile on recovery: %v", err)
		}
		w.setTunnelGuard(t, v1alpha1.HostnameGuardForwarding, converged.Status.DataPlanes[0].ProtectionDomain, 3)
		if _, err := w.reconcile(t); err == nil {
			t.Fatal("expected active recovery to fail/requeue while orphaned bypass tag deletion fails")
		}
		afterRetry := w.stored(t)
		attemptRetry, verifiedRetry, err := w.reconciler.parseVerifiedRemoteAttempt(ctx, &afterRetry, "0123456789abcdef0123456789abcdef")
		if err != nil || !verifiedRetry || !slices.Contains(attemptRetry.OrphanedBypassTags, childTag) {
			t.Fatalf("expected OrphanedBypassTags %q preserved across active recovery, got %#v verified=%v err=%v", childTag, attemptRetry.OrphanedBypassTags, verifiedRetry, err)
		}
		if !slices.Contains(w.remote.tagNames(), childTag) {
			t.Fatalf("expected failed tag %q still present before retry recovery, got %v", childTag, w.remote.tagNames())
		}

		// Once transient error clears, active recovery closes freshness gate on OrphanedBypassTags and deletes the orphaned tag.
		if _, err := w.reconcile(t); err != nil {
			t.Fatalf("active recovery after clearing DeleteTag failure: %v", err)
		}
		if slices.Contains(w.remote.tagNames(), childTag) {
			t.Fatalf("orphaned bypass tag %q still present after active recovery, got %v", childTag, w.remote.tagNames())
		}
		finalStored := w.stored(t)
		attemptFinal, verifiedFinal, err := w.reconciler.parseVerifiedRemoteAttempt(ctx, &finalStored, "0123456789abcdef0123456789abcdef")
		if err != nil || !verifiedFinal || len(attemptFinal.OrphanedBypassTags) != 0 {
			t.Fatalf("expected OrphanedBypassTags cleared after tag deletion, got %#v verified=%v err=%v", attemptFinal.OrphanedBypassTags, verifiedFinal, err)
		}
	})
}
