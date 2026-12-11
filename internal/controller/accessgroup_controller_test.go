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
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	cloudflaresdk "github.com/cloudflare/cloudflare-go/v7"
	"github.com/go-logr/logr"
	"golang.org/x/time/rate"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	fakeclient "sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"

	v1alpha1 "github.com/isac322/flareway/api/v1alpha1"
	"github.com/isac322/flareway/internal/authz"
	flarecloudflare "github.com/isac322/flareway/internal/cloudflare"
)

func TestAccessGroupErrorPreservesRecordedZoneID(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	clock := time.Date(2026, time.January, 2, 3, 4, 5, 0, time.UTC)
	scheme := runtime.NewScheme()
	if err := corev1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	if err := v1alpha1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}

	account := &v1alpha1.CloudflareAccount{
		ObjectMeta: metav1.ObjectMeta{Name: "account"},
		Spec: v1alpha1.CloudflareAccountSpec{
			AccountID: "0123456789abcdef0123456789abcdef",
			Credentials: v1alpha1.CloudflareAccountCredentials{
				APITokenSecretRef: v1alpha1.NamespacedSecretKeyReference{Namespace: "tenant", Name: "api-token", Key: "token"},
			},
			Grants: []v1alpha1.CloudflareAccountGrant{{
				NamespaceSelector: metav1.LabelSelector{MatchLabels: map[string]string{"tenant": "true"}},
				PlatformObjects:   v1alpha1.GrantPermissionAllowed,
				Zones:             []string{"*"},
			}},
		},
		Status: v1alpha1.CloudflareAccountStatus{
			Verified: v1alpha1.CloudflareAccountVerifiedStatus{
				Zones: []v1alpha1.CloudflareVerifiedZone{
					{ID: "zone-a", Name: "a.example.com"},
					{ID: "zone-b", Name: "b.example.com"},
				},
			},
			Conditions: []metav1.Condition{
				{Type: v1alpha1.CloudflareAccountConditionAccepted, Status: metav1.ConditionTrue, Reason: "Accepted", LastTransitionTime: metav1.NewTime(clock)},
				{Type: v1alpha1.CloudflareAccountConditionCredentialsValid, Status: metav1.ConditionTrue, Reason: "Valid", LastTransitionTime: metav1.NewTime(clock)},
			},
		},
	}

	baseGroup := func() *v1alpha1.AccessGroup {
		return &v1alpha1.AccessGroup{
			ObjectMeta: metav1.ObjectMeta{
				Namespace:  "tenant",
				Name:       "grp",
				UID:        types.UID("grp-uid"),
				Generation: 2,
				Finalizers: []string{v1alpha1.AccessGroupFinalizer},
			},
			Spec: v1alpha1.AccessGroupSpec{
				AccountRef:       corev1.LocalObjectReference{Name: account.Name},
				Zone:             "b.example.com",
				Name:             "grp",
				ManagementPolicy: v1alpha1.ManagementPolicyManaged,
			},
			Status: v1alpha1.AccessGroupStatus{
				GroupID:           "remote-grp-a",
				ZoneID:            "zone-a",
				OwnershipVerified: true,
			},
		}
	}

	missingRule := []v1alpha1.AccessRule{{
		DevicePosture: &v1alpha1.AccessDevicePostureRuleReference{
			RuleRef: v1alpha1.AccessObjectReference{Name: "missing-posture"},
		},
	}}

	for _, tc := range []struct {
		name       string
		mutate     func(*v1alpha1.AccessGroup)
		wantErr    bool
		wantReason string
	}{
		{
			name: "account_lookup_error_preserves_recorded_zone",
			mutate: func(g *v1alpha1.AccessGroup) {
				g.Spec.AccountRef.Name = "missing-account"
			},
			wantReason: "Pending",
		},
		{
			name: "unverified_target_zone_preserves_recorded_zone",
			mutate: func(g *v1alpha1.AccessGroup) {
				g.Spec.Zone = "unverified.example.com"
			},
			wantReason: "Invalid",
		},
		{
			name: "include_rule_error_preserves_recorded_zone",
			mutate: func(g *v1alpha1.AccessGroup) {
				g.Spec.Include = missingRule
			},
			wantReason: "TargetNotFound",
		},
		{
			name: "require_rule_error_preserves_recorded_zone",
			mutate: func(g *v1alpha1.AccessGroup) {
				g.Spec.Require = missingRule
			},
			wantReason: "TargetNotFound",
		},
		{
			name: "exclude_rule_error_preserves_recorded_zone",
			mutate: func(g *v1alpha1.AccessGroup) {
				g.Spec.Exclude = missingRule
			},
			wantReason: "TargetNotFound",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			group := baseGroup()
			tc.mutate(group)

			kube := fakeclient.NewClientBuilder().WithScheme(scheme).
				WithStatusSubresource(&v1alpha1.AccessGroup{}).
				WithObjects(
					&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "tenant", Labels: map[string]string{"tenant": "true"}}},
					&corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: "tenant", Name: "api-token"}, Data: map[string][]byte{"token": []byte("tok")}},
					account.DeepCopy(),
					group,
				).Build()
			reconciler := &AccessGroupReconciler{
				Client:              kube,
				APIReader:           kube,
				Scheme:              scheme,
				NewCloudflareClient: func(string, string) (flarecloudflare.AccessAPI, error) { return &serviceTokenFakeAPI{}, nil },
				Now:                 func() time.Time { return clock },
			}

			req := ctrl.Request{NamespacedName: types.NamespacedName{Namespace: "tenant", Name: "grp"}}
			_, err := reconciler.Reconcile(ctx, req)
			if tc.wantErr && err == nil {
				t.Fatal("expected reconcile error, got nil")
			}
			if !tc.wantErr && err != nil {
				t.Fatalf("unexpected reconcile error: %v", err)
			}

			var updated v1alpha1.AccessGroup
			if err := kube.Get(ctx, req.NamespacedName, &updated); err != nil {
				t.Fatal(err)
			}
			if updated.Status.GroupID != "remote-grp-a" {
				t.Fatalf("Status.GroupID = %q, want remote-grp-a", updated.Status.GroupID)
			}
			if updated.Status.ZoneID != "zone-a" {
				t.Fatalf("Status.ZoneID = %q, want preserved zone-a (never overwritten on failure before move)", updated.Status.ZoneID)
			}
			if tc.wantReason != "" {
				ready := serviceTokenCondition(updated.Status.Conditions, "Ready")
				if ready == nil || ready.Reason != tc.wantReason {
					t.Fatalf("Ready = %#v, want reason %q", ready, tc.wantReason)
				}
			}
		})
	}
}

type zonedAccessGroupCloudflare struct {
	flarecloudflare.AccessAPI
	mu          sync.Mutex
	zones       map[string]map[string]flarecloudflare.AccessGroup
	nextID      int
	deletes     []string
	updateErr   error
	extGroupErr error
	onGet       func()
}

func (f *zonedAccessGroupCloudflare) ensureZone(zoneID string) map[string]flarecloudflare.AccessGroup {
	if f.zones == nil {
		f.zones = map[string]map[string]flarecloudflare.AccessGroup{}
	}
	if f.zones[zoneID] == nil {
		f.zones[zoneID] = map[string]flarecloudflare.AccessGroup{}
	}
	return f.zones[zoneID]
}

func (f *zonedAccessGroupCloudflare) CreateAccessGroup(_ context.Context, scope flarecloudflare.AccessScope, input flarecloudflare.AccessGroupInput) (flarecloudflare.AccessGroup, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.nextID++
	id := "grp-" + string(rune('0'+f.nextID))
	isDef := input.IsDefault
	grp := flarecloudflare.AccessGroup{ID: id, Name: input.Name, Include: input.Include, Require: input.Require, Exclude: input.Exclude, IsDefault: &isDef}
	f.ensureZone(scope.ZoneID)[id] = grp
	return grp, nil
}

func (f *zonedAccessGroupCloudflare) GetAccessGroup(_ context.Context, scope flarecloudflare.AccessScope, id string) (flarecloudflare.AccessGroup, error) {
	if f.onGet != nil {
		f.onGet()
	}
	if f.extGroupErr != nil && id == "ext-grp" {
		return flarecloudflare.AccessGroup{}, f.extGroupErr
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	grp, ok := f.ensureZone(scope.ZoneID)[id]
	if !ok {
		return flarecloudflare.AccessGroup{}, &cloudflaresdk.Error{
			StatusCode: http.StatusNotFound,
			Request:    httptest.NewRequest(http.MethodGet, "https://api.cloudflare.test/client/v4", nil),
			Response:   &http.Response{StatusCode: http.StatusNotFound},
		}
	}
	return grp, nil
}

func (f *zonedAccessGroupCloudflare) ListAccessGroups(_ context.Context, opts flarecloudflare.AccessGroupListOptions) ([]flarecloudflare.AccessGroup, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]flarecloudflare.AccessGroup, 0, len(f.ensureZone(opts.Scope.ZoneID)))
	for _, grp := range f.ensureZone(opts.Scope.ZoneID) {
		out = append(out, grp)
	}
	return out, nil
}

func (f *zonedAccessGroupCloudflare) UpdateAccessGroup(_ context.Context, scope flarecloudflare.AccessScope, id string, input flarecloudflare.AccessGroupInput) (flarecloudflare.AccessGroup, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.updateErr != nil {
		return flarecloudflare.AccessGroup{}, f.updateErr
	}
	if _, ok := f.ensureZone(scope.ZoneID)[id]; !ok {
		return flarecloudflare.AccessGroup{}, &cloudflaresdk.Error{StatusCode: http.StatusNotFound}
	}
	isDef := input.IsDefault
	grp := flarecloudflare.AccessGroup{ID: id, Name: input.Name, Include: input.Include, Require: input.Require, Exclude: input.Exclude, IsDefault: &isDef}
	f.ensureZone(scope.ZoneID)[id] = grp
	return grp, nil
}

func (f *zonedAccessGroupCloudflare) DeleteAccessGroup(_ context.Context, scope flarecloudflare.AccessScope, id string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.deletes = append(f.deletes, scope.ZoneID+"/"+id)
	if _, ok := f.ensureZone(scope.ZoneID)[id]; !ok {
		return &cloudflaresdk.Error{
			StatusCode: http.StatusNotFound,
			Request:    httptest.NewRequest(http.MethodDelete, "https://api.cloudflare.test/client/v4", nil),
			Response:   &http.Response{StatusCode: http.StatusNotFound},
		}
	}
	delete(f.ensureZone(scope.ZoneID), id)
	return nil
}

func TestAccessGroupRecordedZoneDeleteAndUpdateError(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	clock := time.Date(2026, time.January, 2, 3, 4, 5, 0, time.UTC)
	scheme := runtime.NewScheme()
	if err := corev1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	if err := v1alpha1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}

	newAccount := func(perm v1alpha1.GrantPermission) *v1alpha1.CloudflareAccount {
		return &v1alpha1.CloudflareAccount{
			ObjectMeta: metav1.ObjectMeta{Name: "account"},
			Spec: v1alpha1.CloudflareAccountSpec{
				AccountID: "0123456789abcdef0123456789abcdef",
				Credentials: v1alpha1.CloudflareAccountCredentials{
					APITokenSecretRef: v1alpha1.NamespacedSecretKeyReference{Namespace: "tenant", Name: "api-token", Key: "token"},
				},
				Grants: []v1alpha1.CloudflareAccountGrant{{
					NamespaceSelector: metav1.LabelSelector{MatchLabels: map[string]string{"tenant": "true"}},
					PlatformObjects:   perm,
					Zones:             []string{"a.example.com", "b.example.com"},
				}},
			},
			Status: v1alpha1.CloudflareAccountStatus{
				Verified: v1alpha1.CloudflareAccountVerifiedStatus{
					AccountID: "0123456789abcdef0123456789abcdef",
					Zones: []v1alpha1.CloudflareVerifiedZone{
						{ID: "zone-a", Name: "a.example.com"},
						{ID: "zone-b", Name: "b.example.com"},
					},
				},
				Conditions: []metav1.Condition{
					{Type: v1alpha1.CloudflareAccountConditionAccepted, Status: metav1.ConditionTrue, Reason: "Accepted", LastTransitionTime: metav1.NewTime(clock)},
					{Type: v1alpha1.CloudflareAccountConditionCredentialsValid, Status: metav1.ConditionTrue, Reason: "Valid", LastTransitionTime: metav1.NewTime(clock)},
				},
			},
		}
	}

	newGroup := func(zone string) *v1alpha1.AccessGroup {
		return &v1alpha1.AccessGroup{
			ObjectMeta: metav1.ObjectMeta{Namespace: "tenant", Name: "grp", UID: types.UID("grp-uid"), Generation: 1},
			Spec: v1alpha1.AccessGroupSpec{
				AccountRef:       corev1.LocalObjectReference{Name: "account"},
				Zone:             zone,
				Name:             "grp",
				Include:          []v1alpha1.AccessRule{{Everyone: &v1alpha1.AccessEveryoneRule{}}},
				ManagementPolicy: v1alpha1.ManagementPolicyManaged,
				DeletionPolicy:   v1alpha1.DeletionPolicyDelete,
			},
		}
	}

	for _, tc := range []struct {
		name        string
		initialZone string
		nextZone    string
		wantScopeID string
	}{
		{name: "healthy_control_zone_a_unchanged", initialZone: "a.example.com", nextZone: "a.example.com", wantScopeID: "zone-a"},
		{name: "healthy_control_account_unchanged", initialZone: "", nextZone: "", wantScopeID: ""},
		{name: "zone_a_to_zone_b", initialZone: "a.example.com", nextZone: "b.example.com", wantScopeID: "zone-a"},
		{name: "zone_a_to_account", initialZone: "a.example.com", nextZone: "", wantScopeID: "zone-a"},
		{name: "zone_a_to_unverified", initialZone: "a.example.com", nextZone: "unverified.example.com", wantScopeID: "zone-a"},
		{name: "account_to_zone_b", initialZone: "", nextZone: "b.example.com", wantScopeID: ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			cf := &zonedAccessGroupCloudflare{}
			kube := fakeclient.NewClientBuilder().WithScheme(scheme).
				WithStatusSubresource(&v1alpha1.AccessGroup{}).
				WithObjects(
					&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "kube-system", UID: types.UID("cluster-1")}},
					&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "tenant", Labels: map[string]string{"tenant": "true"}}},
					&corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: "tenant", Name: "api-token"}, Data: map[string][]byte{"token": []byte("tok")}},
					newAccount(v1alpha1.GrantPermissionAllowed),
					newGroup(tc.initialZone),
				).Build()
			r := &AccessGroupReconciler{
				Client:              kube,
				APIReader:           kube,
				Scheme:              scheme,
				NewCloudflareClient: func(string, string) (flarecloudflare.AccessAPI, error) { return cf, nil },
				Now:                 func() time.Time { return clock },
			}
			req := ctrl.Request{NamespacedName: types.NamespacedName{Namespace: "tenant", Name: "grp"}}
			for range 2 {
				if _, err := r.Reconcile(ctx, req); err != nil {
					t.Fatalf("converge reconcile: %v", err)
				}
			}
			var cur v1alpha1.AccessGroup
			if err := kube.Get(ctx, req.NamespacedName, &cur); err != nil {
				t.Fatal(err)
			}
			if cur.Status.ZoneID != tc.wantScopeID || !cur.Status.OwnershipVerified {
				t.Fatalf("unexpected converged status: %+v", cur.Status)
			}
			cf.ensureZone("zone-b")["other-grp"] = flarecloudflare.AccessGroup{ID: "other-grp", Name: "other"}

			if tc.nextZone != tc.initialZone {
				cur.Spec.Zone = tc.nextZone
				cur.Generation++
				if err := kube.Update(ctx, &cur); err != nil {
					t.Fatal(err)
				}
			}
			if err := kube.Delete(ctx, &cur); err != nil {
				t.Fatal(err)
			}
			if _, err := r.Reconcile(ctx, req); err != nil {
				t.Fatalf("delete reconcile failed: %v", err)
			}
			var gone v1alpha1.AccessGroup
			if err := kube.Get(ctx, req.NamespacedName, &gone); !apierrors.IsNotFound(err) {
				t.Fatalf("expected CR deleted, got err=%v finalizers=%v", err, gone.Finalizers)
			}
			if len(cf.zones[tc.wantScopeID]) != 0 {
				t.Fatalf("remote group orphaned in recorded scope %q: %+v", tc.wantScopeID, cf.zones[tc.wantScopeID])
			}
			if _, ok := cf.zones["zone-b"]["other-grp"]; !ok {
				t.Fatal("unrelated group in zone-b was unexpectedly deleted")
			}
			wantDelete := tc.wantScopeID + "/" + cur.Status.GroupID
			if len(cf.deletes) != 1 || cf.deletes[0] != wantDelete {
				t.Fatalf("deletes = %v, want [%s]", cf.deletes, wantDelete)
			}
		})
	}

	t.Run("update_error_preserves_recorded_zone_id", func(t *testing.T) {
		t.Parallel()
		cf := &zonedAccessGroupCloudflare{updateErr: errors.New("update failed")}
		// Seed a group ID in zone-b too so ensureManaged gets to UpdateAccessGroup while Status.ZoneID is zone-a.
		cf.ensureZone("zone-b")["remote-grp-a"] = flarecloudflare.AccessGroup{ID: "remote-grp-a", Name: "old-name"}
		grp := &v1alpha1.AccessGroup{
			ObjectMeta: metav1.ObjectMeta{Namespace: "tenant", Name: "grp", UID: types.UID("grp-uid"), Generation: 2, Finalizers: []string{v1alpha1.AccessGroupFinalizer}},
			Spec: v1alpha1.AccessGroupSpec{
				AccountRef:       corev1.LocalObjectReference{Name: "account"},
				Zone:             "b.example.com",
				Name:             "grp",
				Include:          []v1alpha1.AccessRule{{Everyone: &v1alpha1.AccessEveryoneRule{}}},
				ManagementPolicy: v1alpha1.ManagementPolicyManaged,
				DeletionPolicy:   v1alpha1.DeletionPolicyDelete,
			},
			Status: v1alpha1.AccessGroupStatus{
				GroupID:           "remote-grp-a",
				ZoneID:            "zone-a",
				OwnershipVerified: true,
			},
		}
		kube := fakeclient.NewClientBuilder().WithScheme(scheme).
			WithStatusSubresource(&v1alpha1.AccessGroup{}).
			WithObjects(
				&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "kube-system", UID: types.UID("cluster-1")}},
				&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "tenant", Labels: map[string]string{"tenant": "true"}}},
				&corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: "tenant", Name: "api-token"}, Data: map[string][]byte{"token": []byte("tok")}},
				newAccount(v1alpha1.GrantPermissionAllowed),
				grp,
			).Build()
		r := &AccessGroupReconciler{
			Client:              kube,
			APIReader:           kube,
			Scheme:              scheme,
			NewCloudflareClient: func(string, string) (flarecloudflare.AccessAPI, error) { return cf, nil },
			Now:                 func() time.Time { return clock },
		}
		req := ctrl.Request{NamespacedName: types.NamespacedName{Namespace: "tenant", Name: "grp"}}
		if _, err := r.Reconcile(ctx, req); err == nil {
			t.Fatal("expected UpdateAccessGroup error")
		}
		var updated v1alpha1.AccessGroup
		if err := kube.Get(ctx, req.NamespacedName, &updated); err != nil {
			t.Fatal(err)
		}
		if updated.Status.ZoneID != "zone-a" {
			t.Fatalf("Status.ZoneID = %q after failed UpdateAccessGroup, want preserved zone-a", updated.Status.ZoneID)
		}
	})

	t.Run("platform_objects_denied_blocks_delete_before_client", func(t *testing.T) {
		t.Parallel()
		cf := &zonedAccessGroupCloudflare{}
		cf.ensureZone("zone-a")["grp-1"] = flarecloudflare.AccessGroup{ID: "grp-1", Name: "grp"}
		clientCalls := 0
		grp := newGroup("b.example.com")
		grp.Finalizers = []string{v1alpha1.AccessGroupFinalizer}
		grp.Status = v1alpha1.AccessGroupStatus{GroupID: "grp-1", ZoneID: "zone-a", OwnershipVerified: true}
		kube := fakeclient.NewClientBuilder().WithScheme(scheme).
			WithStatusSubresource(&v1alpha1.AccessGroup{}).
			WithObjects(
				&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "tenant", Labels: map[string]string{"tenant": "true"}}},
				&corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: "tenant", Name: "api-token"}, Data: map[string][]byte{"token": []byte("tok")}},
				newAccount(v1alpha1.GrantPermissionDenied),
				grp,
			).Build()
		r := &AccessGroupReconciler{
			Client:    kube,
			APIReader: kube,
			Scheme:    scheme,
			NewCloudflareClient: func(string, string) (flarecloudflare.AccessAPI, error) {
				clientCalls++
				return cf, nil
			},
			Now: func() time.Time { return clock },
		}
		req := ctrl.Request{NamespacedName: client.ObjectKeyFromObject(grp)}
		if err := kube.Delete(ctx, grp); err != nil {
			t.Fatal(err)
		}
		if res, err := r.Reconcile(ctx, req); err != nil || res.RequeueAfter != 0 || clientCalls != 0 {
			t.Fatalf("expected non-backoff denial with 0 client calls, res=%+v err=%v clientCalls=%d", res, err, clientCalls)
		}
		var retained v1alpha1.AccessGroup
		if err := kube.Get(ctx, req.NamespacedName, &retained); err != nil || !controllerutil.ContainsFinalizer(&retained, v1alpha1.AccessGroupFinalizer) {
			t.Fatalf("expected finalizer kept on denied delete, err=%v finalizers=%v", err, retained.Finalizers)
		}
		if blocked := serviceTokenCondition(retained.Status.Conditions, "CleanupBlocked"); blocked == nil || blocked.Status != metav1.ConditionTrue || blocked.Reason != authz.ReasonRefNotPermitted {
			t.Fatalf("CleanupBlocked = %#v, want True/%s", blocked, authz.ReasonRefNotPermitted)
		}
	})

	for _, tc := range []struct {
		name           string
		accountRefName string
		verifiedZones  []v1alpha1.CloudflareVerifiedZone
	}{
		{
			name:           "account_ref_switched_unverified_zone_blocks_delete",
			accountRefName: "other-account",
			verifiedZones:  []v1alpha1.CloudflareVerifiedZone{{ID: "zone-other", Name: "other.example.com"}},
		},
		{
			name:           "recorded_zone_removed_from_account_blocks_delete",
			accountRefName: "account",
			verifiedZones:  []v1alpha1.CloudflareVerifiedZone{{ID: "zone-b", Name: "b.example.com"}},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			cf := &zonedAccessGroupCloudflare{}
			cf.ensureZone("zone-a")["grp-1"] = flarecloudflare.AccessGroup{ID: "grp-1", Name: "grp"}
			clientCalls := 0
			otherAccount := newAccount(v1alpha1.GrantPermissionAllowed)
			otherAccount.Name = "other-account"
			otherAccount.Spec.AccountID = "fedcba9876543210fedcba9876543210"
			otherAccount.Status.Verified.AccountID = otherAccount.Spec.AccountID
			otherAccount.Status.Verified.Zones = []v1alpha1.CloudflareVerifiedZone{{ID: "zone-other", Name: "other.example.com"}}
			primaryAccount := newAccount(v1alpha1.GrantPermissionAllowed)
			primaryAccount.Status.Verified.Zones = tc.verifiedZones

			grp := newGroup("b.example.com")
			grp.Spec.AccountRef = corev1.LocalObjectReference{Name: tc.accountRefName}
			grp.Finalizers = []string{v1alpha1.AccessGroupFinalizer}
			grp.Status = v1alpha1.AccessGroupStatus{GroupID: "grp-1", ZoneID: "zone-a", OwnershipVerified: true}

			kube := fakeclient.NewClientBuilder().WithScheme(scheme).
				WithStatusSubresource(&v1alpha1.AccessGroup{}).
				WithObjects(
					&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "tenant", Labels: map[string]string{"tenant": "true"}}},
					&corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: "tenant", Name: "api-token"}, Data: map[string][]byte{"token": []byte("tok")}},
					primaryAccount,
					otherAccount,
					grp,
				).Build()
			r := &AccessGroupReconciler{
				Client:    kube,
				APIReader: kube,
				Scheme:    scheme,
				NewCloudflareClient: func(string, string) (flarecloudflare.AccessAPI, error) {
					clientCalls++
					return cf, nil
				},
				Now: func() time.Time { return clock },
			}
			req := ctrl.Request{NamespacedName: client.ObjectKeyFromObject(grp)}
			if err := kube.Delete(ctx, grp); err != nil {
				t.Fatal(err)
			}
			res, err := r.Reconcile(ctx, req)
			if err != nil || res.RequeueAfter != 0 || clientCalls != 0 {
				t.Fatalf("expected non-backoff blocked delete with 0 client calls, res=%+v err=%v clientCalls=%d", res, err, clientCalls)
			}
			if _, ok := cf.zones["zone-a"]["grp-1"]; !ok {
				t.Fatal("remote group in zone-a was unexpectedly deleted")
			}
			var retained v1alpha1.AccessGroup
			if err := kube.Get(ctx, req.NamespacedName, &retained); err != nil || !controllerutil.ContainsFinalizer(&retained, v1alpha1.AccessGroupFinalizer) {
				t.Fatalf("expected finalizer kept on unverified recorded zone delete, err=%v finalizers=%v", err, retained.Finalizers)
			}
			if blocked := serviceTokenCondition(retained.Status.Conditions, "CleanupBlocked"); blocked == nil || blocked.Status != metav1.ConditionTrue || blocked.Reason != "Invalid" || !strings.Contains(blocked.Message, errRecordedZoneNotVerified.Error()) {
				t.Fatalf("CleanupBlocked = %#v, want True/Invalid matching errRecordedZoneNotVerified", blocked)
			}
		})
	}

	for _, tc := range []struct {
		name     string
		mutate   func(*v1alpha1.AccessGroup)
		verified bool
	}{
		{
			name: "observe_only",
			mutate: func(g *v1alpha1.AccessGroup) {
				g.Spec.ManagementPolicy = v1alpha1.ManagementPolicyObserveOnly
				g.Spec.ExternalRef = &v1alpha1.AccessGroupExternalReference{GroupID: "grp-1"}
				g.Spec.Zone = "b.example.com"
			},
			verified: true,
		},
		{
			name: "deletion_policy_orphan",
			mutate: func(g *v1alpha1.AccessGroup) {
				g.Spec.DeletionPolicy = v1alpha1.DeletionPolicyOrphan
				g.Spec.Zone = "b.example.com"
			},
			verified: true,
		},
		{
			name: "ownership_unverified",
			mutate: func(g *v1alpha1.AccessGroup) {
				g.Spec.Zone = "b.example.com"
			},
			verified: false,
		},
	} {
		t.Run("skips_remote_delete_"+tc.name, func(t *testing.T) {
			t.Parallel()
			cf := &zonedAccessGroupCloudflare{}
			cf.ensureZone("zone-a")["grp-1"] = flarecloudflare.AccessGroup{ID: "grp-1", Name: "grp"}
			grp := newGroup("a.example.com")
			grp.Finalizers = []string{v1alpha1.AccessGroupFinalizer}
			grp.Status = v1alpha1.AccessGroupStatus{GroupID: "grp-1", ZoneID: "zone-a", OwnershipVerified: tc.verified}
			tc.mutate(grp)
			kube := fakeclient.NewClientBuilder().WithScheme(scheme).
				WithStatusSubresource(&v1alpha1.AccessGroup{}).
				WithObjects(
					&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "tenant", Labels: map[string]string{"tenant": "true"}}},
					&corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: "tenant", Name: "api-token"}, Data: map[string][]byte{"token": []byte("tok")}},
					newAccount(v1alpha1.GrantPermissionAllowed),
					grp,
				).Build()
			r := &AccessGroupReconciler{
				Client:              kube,
				APIReader:           kube,
				Scheme:              scheme,
				NewCloudflareClient: func(string, string) (flarecloudflare.AccessAPI, error) { return cf, nil },
				Now:                 func() time.Time { return clock },
			}
			req := ctrl.Request{NamespacedName: client.ObjectKeyFromObject(grp)}
			if err := kube.Delete(ctx, grp); err != nil {
				t.Fatal(err)
			}
			if _, err := r.Reconcile(ctx, req); err != nil {
				t.Fatalf("delete reconcile failed: %v", err)
			}
			if len(cf.deletes) != 0 {
				t.Fatalf("expected 0 remote deletes, got %v", cf.deletes)
			}
			if _, ok := cf.zones["zone-a"]["grp-1"]; !ok {
				t.Fatal("expected remote group preserved in zone-a")
			}
		})
	}

	for _, tc := range []struct {
		name               string
		clearAppliedAcctID bool
		nextZone           string
		wantErr            error
		wantCalls          int
	}{
		{
			name:               "account_scoped_account_ref_and_zone_edited_blocks_mismatch",
			clearAppliedAcctID: false,
			nextZone:           "unverified.example.com",
			wantErr:            errRecordedAccountMismatch,
			wantCalls:          0,
		},
		{
			name:               "account_scoped_legacy_unrecorded_account_and_zone_edited_preserves_finalizer_on_404",
			clearAppliedAcctID: true,
			nextZone:           "unverified.example.com",
			wantErr:            errAmbiguousAccountScoped404,
			wantCalls:          1,
		},
		{
			name:               "account_scoped_legacy_unrecorded_account_and_whitespace_zone_preserves_finalizer_on_404",
			clearAppliedAcctID: true,
			nextZone:           " ",
			wantErr:            errAmbiguousAccountScoped404,
			wantCalls:          1,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			cf := &zonedAccessGroupCloudflare{}
			otherCF := &zonedAccessGroupCloudflare{}
			otherAccount := newAccount(v1alpha1.GrantPermissionAllowed)
			otherAccount.Name = "other-account"
			otherAccount.Spec.AccountID = "fedcba9876543210fedcba9876543210"
			otherAccount.Status.Verified.AccountID = otherAccount.Spec.AccountID
			otherAccount.Status.Verified.Zones = []v1alpha1.CloudflareVerifiedZone{{ID: "zone-other", Name: "other.example.com"}}

			kube := fakeclient.NewClientBuilder().WithScheme(scheme).
				WithStatusSubresource(&v1alpha1.AccessGroup{}).
				WithObjects(
					&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "kube-system", UID: types.UID("cluster-1")}},
					&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "tenant", Labels: map[string]string{"tenant": "true"}}},
					&corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: "tenant", Name: "api-token"}, Data: map[string][]byte{"token": []byte("tok")}},
					newAccount(v1alpha1.GrantPermissionAllowed),
					otherAccount,
					newGroup(""),
				).Build()
			clientCalls := 0
			activeCF := flarecloudflare.AccessAPI(cf)
			r := &AccessGroupReconciler{
				Client:    kube,
				APIReader: kube,
				Scheme:    scheme,
				NewCloudflareClient: func(string, string) (flarecloudflare.AccessAPI, error) {
					clientCalls++
					return activeCF, nil
				},
				Now: func() time.Time { return clock },
			}
			req := ctrl.Request{NamespacedName: types.NamespacedName{Namespace: "tenant", Name: "grp"}}
			for range 2 {
				if _, err := r.Reconcile(ctx, req); err != nil {
					t.Fatalf("converge reconcile: %v", err)
				}
			}
			var cur v1alpha1.AccessGroup
			if err := kube.Get(ctx, req.NamespacedName, &cur); err != nil {
				t.Fatal(err)
			}
			if cur.Status.ZoneID != "" || cur.Status.AppliedAccountID != "0123456789abcdef0123456789abcdef" || !cur.Status.OwnershipVerified {
				t.Fatalf("unexpected converged status: %+v", cur.Status)
			}
			remoteID := cur.Status.GroupID
			if tc.clearAppliedAcctID {
				cur.Status.AppliedAccountID = ""
				if err := kube.Status().Update(ctx, &cur); err != nil {
					t.Fatal(err)
				}
			}

			cur.Spec.AccountRef = corev1.LocalObjectReference{Name: "other-account"}
			cur.Spec.Zone = tc.nextZone
			cur.Generation++
			if err := kube.Update(ctx, &cur); err != nil {
				t.Fatal(err)
			}
			if err := kube.Delete(ctx, &cur); err != nil {
				t.Fatal(err)
			}

			clientCalls = 0
			activeCF = otherCF
			res, err := r.Reconcile(ctx, req)
			if errors.Is(tc.wantErr, errRecordedAccountMismatch) {
				if err != nil || res.RequeueAfter != 0 {
					t.Fatalf("res=%+v err=%v, want Result{} nil (no backoff on recorded account mismatch)", res, err)
				}
			} else if !errors.Is(err, tc.wantErr) {
				t.Fatalf("err = %v, want %v", err, tc.wantErr)
			}
			if clientCalls != tc.wantCalls {
				t.Fatalf("clientCalls = %d, want %d", clientCalls, tc.wantCalls)
			}
			if _, ok := cf.zones[""][remoteID]; !ok {
				t.Fatal("remote group in original account was unexpectedly deleted")
			}
			var retained v1alpha1.AccessGroup
			if err := kube.Get(ctx, req.NamespacedName, &retained); err != nil || !controllerutil.ContainsFinalizer(&retained, v1alpha1.AccessGroupFinalizer) {
				t.Fatalf("expected finalizer retained, err=%v finalizers=%v", err, retained.Finalizers)
			}
			if blocked := serviceTokenCondition(retained.Status.Conditions, "CleanupBlocked"); blocked == nil || blocked.Status != metav1.ConditionTrue || blocked.Reason != "Conflict" || !strings.Contains(blocked.Message, tc.wantErr.Error()) {
				t.Fatalf("CleanupBlocked = %#v, want True/Conflict containing %q", blocked, tc.wantErr.Error())
			}
		})
	}

	t.Run("account_scoped_legacy_delete_persists_account_and_retries_after_finalizer_patch_failure", func(t *testing.T) {
		t.Parallel()
		cf := &zonedAccessGroupCloudflare{}
		failFinalizerPatch := true
		kube := fakeclient.NewClientBuilder().WithScheme(scheme).
			WithStatusSubresource(&v1alpha1.AccessGroup{}).
			WithInterceptorFuncs(interceptor.Funcs{
				Patch: func(ctx context.Context, c client.WithWatch, obj client.Object, patch client.Patch, opts ...client.PatchOption) error {
					if _, isGroup := obj.(*v1alpha1.AccessGroup); isGroup && len(obj.GetFinalizers()) == 0 && failFinalizerPatch {
						failFinalizerPatch = false
						return errors.New("transient finalizer patch error")
					}
					return c.Patch(ctx, obj, patch, opts...)
				},
			}).
			WithObjects(
				&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "kube-system", UID: types.UID("cluster-1")}},
				&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "tenant", Labels: map[string]string{"tenant": "true"}}},
				&corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: "tenant", Name: "api-token"}, Data: map[string][]byte{"token": []byte("tok")}},
				newAccount(v1alpha1.GrantPermissionAllowed),
				newGroup(""),
			).Build()
		r := &AccessGroupReconciler{
			Client:              kube,
			APIReader:           kube,
			Scheme:              scheme,
			NewCloudflareClient: func(string, string) (flarecloudflare.AccessAPI, error) { return cf, nil },
			Now:                 func() time.Time { return clock },
		}
		req := ctrl.Request{NamespacedName: types.NamespacedName{Namespace: "tenant", Name: "grp"}}
		for range 2 {
			if _, err := r.Reconcile(ctx, req); err != nil {
				t.Fatalf("converge reconcile: %v", err)
			}
		}
		var cur v1alpha1.AccessGroup
		if err := kube.Get(ctx, req.NamespacedName, &cur); err != nil {
			t.Fatal(err)
		}
		remoteID := cur.Status.GroupID
		cur.Status.AppliedAccountID = ""
		if err := kube.Status().Update(ctx, &cur); err != nil {
			t.Fatal(err)
		}
		cur.Spec.Zone = "b.example.com"
		cur.Generation++
		if err := kube.Update(ctx, &cur); err != nil {
			t.Fatal(err)
		}
		if err := kube.Delete(ctx, &cur); err != nil {
			t.Fatal(err)
		}
		if _, err := r.Reconcile(ctx, req); err == nil || err.Error() != "transient finalizer patch error" {
			t.Fatalf("expected transient finalizer patch error, got %v", err)
		}
		if _, ok := cf.zones[""][remoteID]; ok {
			t.Fatal("expected remote group deleted before finalizer patch failure")
		}
		var persisted v1alpha1.AccessGroup
		if err := kube.Get(ctx, req.NamespacedName, &persisted); err != nil || persisted.Status.AppliedAccountID != "0123456789abcdef0123456789abcdef" || !controllerutil.ContainsFinalizer(&persisted, v1alpha1.AccessGroupFinalizer) {
			t.Fatalf("expected AppliedAccountID persisted and finalizer retained, err=%v status=%+v finalizers=%v", err, persisted.Status, persisted.Finalizers)
		}
		if _, err := r.Reconcile(ctx, req); err != nil {
			t.Fatalf("expected retry after remote delete to succeed, got %v", err)
		}
		if err := kube.Get(ctx, req.NamespacedName, &v1alpha1.AccessGroup{}); !apierrors.IsNotFound(err) {
			t.Fatalf("expected CR deleted on retry, got err=%v", err)
		}
	})

	t.Run("account_scoped_legacy_preflight_empty_remote_id_rejected", func(t *testing.T) {
		t.Parallel()
		cf := &zonedAccessGroupCloudflare{}
		kube := fakeclient.NewClientBuilder().WithScheme(scheme).
			WithStatusSubresource(&v1alpha1.AccessGroup{}).
			WithObjects(
				&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "kube-system", UID: types.UID("cluster-1")}},
				&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "tenant", Labels: map[string]string{"tenant": "true"}}},
				&corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: "tenant", Name: "api-token"}, Data: map[string][]byte{"token": []byte("tok")}},
				newAccount(v1alpha1.GrantPermissionAllowed),
				newGroup(""),
			).Build()
		r := &AccessGroupReconciler{
			Client:              kube,
			APIReader:           kube,
			Scheme:              scheme,
			NewCloudflareClient: func(string, string) (flarecloudflare.AccessAPI, error) { return cf, nil },
			Now:                 func() time.Time { return clock },
		}
		req := ctrl.Request{NamespacedName: types.NamespacedName{Namespace: "tenant", Name: "grp"}}
		for range 2 {
			if _, err := r.Reconcile(ctx, req); err != nil {
				t.Fatalf("converge reconcile: %v", err)
			}
		}
		var cur v1alpha1.AccessGroup
		if err := kube.Get(ctx, req.NamespacedName, &cur); err != nil {
			t.Fatal(err)
		}
		remoteID := cur.Status.GroupID
		cf.zones[""][remoteID] = flarecloudflare.AccessGroup{Name: "grp"} // empty ID
		cur.Status.AppliedAccountID = ""
		if err := kube.Status().Update(ctx, &cur); err != nil {
			t.Fatal(err)
		}
		cur.Spec.Zone = "b.example.com"
		cur.Generation++
		if err := kube.Update(ctx, &cur); err != nil {
			t.Fatal(err)
		}
		if err := kube.Delete(ctx, &cur); err != nil {
			t.Fatal(err)
		}
		if _, err := r.Reconcile(ctx, req); !errors.Is(err, errAmbiguousAccountScoped404) {
			t.Fatalf("expected errAmbiguousAccountScoped404 on empty remote ID, got %v", err)
		}
		if len(cf.deletes) != 0 {
			t.Fatalf("expected 0 deletes, got %v", cf.deletes)
		}
		var retained v1alpha1.AccessGroup
		if err := kube.Get(ctx, req.NamespacedName, &retained); err != nil || retained.Status.AppliedAccountID != "" || !controllerutil.ContainsFinalizer(&retained, v1alpha1.AccessGroupFinalizer) {
			t.Fatalf("expected empty AppliedAccountID and finalizer retained, err=%v status=%+v", err, retained.Status)
		}
	})

	t.Run("account_scoped_legacy_concurrent_orphan_edit_aborts_before_delete", func(t *testing.T) {
		t.Parallel()
		cf := &zonedAccessGroupCloudflare{}
		kube := fakeclient.NewClientBuilder().WithScheme(scheme).
			WithStatusSubresource(&v1alpha1.AccessGroup{}).
			WithObjects(
				&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "kube-system", UID: types.UID("cluster-1")}},
				&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "tenant", Labels: map[string]string{"tenant": "true"}}},
				&corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: "tenant", Name: "api-token"}, Data: map[string][]byte{"token": []byte("tok")}},
				newAccount(v1alpha1.GrantPermissionAllowed),
				newGroup(""),
			).Build()
		r := &AccessGroupReconciler{
			Client:              kube,
			APIReader:           kube,
			Scheme:              scheme,
			NewCloudflareClient: func(string, string) (flarecloudflare.AccessAPI, error) { return cf, nil },
			Now:                 func() time.Time { return clock },
		}
		req := ctrl.Request{NamespacedName: types.NamespacedName{Namespace: "tenant", Name: "grp"}}
		for range 2 {
			if _, err := r.Reconcile(ctx, req); err != nil {
				t.Fatalf("converge reconcile: %v", err)
			}
		}
		var cur v1alpha1.AccessGroup
		if err := kube.Get(ctx, req.NamespacedName, &cur); err != nil {
			t.Fatal(err)
		}
		remoteID := cur.Status.GroupID
		cur.Status.AppliedAccountID = ""
		if err := kube.Status().Update(ctx, &cur); err != nil {
			t.Fatal(err)
		}
		cur.Spec.Zone = "b.example.com"
		cur.Generation++
		if err := kube.Update(ctx, &cur); err != nil {
			t.Fatal(err)
		}
		if err := kube.Delete(ctx, &cur); err != nil {
			t.Fatal(err)
		}
		cf.onGet = func() {
			var latest v1alpha1.AccessGroup
			if err := kube.Get(ctx, req.NamespacedName, &latest); err != nil {
				t.Fatal(err)
			}
			latest.Spec.DeletionPolicy = v1alpha1.DeletionPolicyOrphan
			latest.Generation++
			if err := kube.Update(ctx, &latest); err != nil {
				t.Fatal(err)
			}
		}
		_, err := r.Reconcile(ctx, req)
		if !apierrors.IsConflict(err) {
			t.Fatalf("expected optimistic-lock Conflict error on concurrent Orphan edit, got %v", err)
		}
		if len(cf.deletes) != 0 {
			t.Fatalf("expected 0 deletes after conflict, got %v", cf.deletes)
		}
		if _, ok := cf.zones[""][remoteID]; !ok {
			t.Fatal("remote group was unexpectedly deleted")
		}
		cf.onGet = nil
		if _, err := r.Reconcile(ctx, req); err != nil {
			t.Fatalf("expected follow-up Orphan reconcile to finish, got %v", err)
		}
		if len(cf.deletes) != 0 {
			t.Fatalf("expected 0 deletes under Orphan, got %v", cf.deletes)
		}
		if err := kube.Get(ctx, req.NamespacedName, &v1alpha1.AccessGroup{}); !apierrors.IsNotFound(err) {
			t.Fatalf("expected CR finalized cleanly under Orphan, got err=%v", err)
		}
	})
}

func TestAccessGroupCloudflareErrorAndUncheckpointedHijackBlocked(t *testing.T) {
	ctx := context.Background()
	clock := time.Date(2026, time.January, 2, 3, 4, 5, 0, time.UTC)
	scheme := runtime.NewScheme()
	if err := corev1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	if err := v1alpha1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	account := &v1alpha1.CloudflareAccount{
		ObjectMeta: metav1.ObjectMeta{Name: "account"},
		Spec: v1alpha1.CloudflareAccountSpec{
			AccountID:   "0123456789abcdef0123456789abcdef",
			Credentials: v1alpha1.CloudflareAccountCredentials{APITokenSecretRef: v1alpha1.NamespacedSecretKeyReference{Namespace: "tenant", Name: "api-token", Key: "token"}},
			Grants: []v1alpha1.CloudflareAccountGrant{{
				NamespaceSelector: metav1.LabelSelector{MatchLabels: map[string]string{"tenant": "true"}},
				PlatformObjects:   v1alpha1.GrantPermissionAllowed,
				AccessPolicyRefs:  v1alpha1.GrantPermissionAllowed,
			}},
		},
		Status: v1alpha1.CloudflareAccountStatus{Conditions: []metav1.Condition{
			{Type: v1alpha1.CloudflareAccountConditionAccepted, Status: metav1.ConditionTrue},
			{Type: v1alpha1.CloudflareAccountConditionCredentialsValid, Status: metav1.ConditionTrue},
		}},
	}
	ns := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "tenant", Labels: map[string]string{"tenant": "true"}}}
	kubeNS := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "kube-system", UID: types.UID("cluster-1")}}
	secret := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: "tenant", Name: "api-token"}, Data: map[string][]byte{"token": []byte("tok")}}

	// (1) Uncheckpointed remote name collision fails closed with Conflict.
	group := &v1alpha1.AccessGroup{
		ObjectMeta: metav1.ObjectMeta{Namespace: "tenant", Name: "grp", UID: types.UID("g-1"), Finalizers: []string{v1alpha1.AccessGroupFinalizer}},
		Spec: v1alpha1.AccessGroupSpec{
			AccountRef: corev1.LocalObjectReference{Name: account.Name},
			Name:       "preexisting",
			Include:    []v1alpha1.AccessRule{{Everyone: &v1alpha1.AccessEveryoneRule{}}},
		},
	}
	cf := &zonedAccessGroupCloudflare{}
	cf.ensureZone("")["foreign"] = flarecloudflare.AccessGroup{ID: "foreign", Name: "flareway/cluster-1/tenant/preexisting"}
	kube := fakeclient.NewClientBuilder().WithScheme(scheme).WithStatusSubresource(&v1alpha1.AccessGroup{}).WithObjects(kubeNS, ns, secret, account, group).Build()
	r := &AccessGroupReconciler{Client: kube, APIReader: kube, Scheme: scheme, NewCloudflareClient: func(string, string) (flarecloudflare.AccessAPI, error) { return cf, nil }, Now: func() time.Time { return clock }}
	if _, err := r.Reconcile(ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(group)}); err != nil {
		t.Fatalf("unexpected error on Conflict: %v", err)
	}
	var after v1alpha1.AccessGroup
	if err := kube.Get(ctx, client.ObjectKeyFromObject(group), &after); err != nil {
		t.Fatal(err)
	}
	if rdy := meta.FindStatusCondition(after.Status.Conditions, "Ready"); rdy == nil || rdy.Status != metav1.ConditionFalse || rdy.Reason != "Conflict" {
		t.Fatalf("Ready = %#v, want False/Conflict", rdy)
	}

	// (2) Transient 503 rule resolution preserves Accepted=True and returns error for requeue.
	conv := &v1alpha1.AccessGroup{
		ObjectMeta: metav1.ObjectMeta{Namespace: "tenant", Name: "conv", UID: types.UID("g-2"), Generation: 1, Finalizers: []string{v1alpha1.AccessGroupFinalizer}},
		Spec: v1alpha1.AccessGroupSpec{
			AccountRef: corev1.LocalObjectReference{Name: account.Name},
			Name:       "conv",
			Include:    []v1alpha1.AccessRule{{Group: &v1alpha1.AccessGroupRule{GroupRef: v1alpha1.AccessObjectReference{ExternalID: "ext-grp"}}}},
		},
		Status: v1alpha1.AccessGroupStatus{
			GroupID: "grp-1", OwnershipVerified: true, ObservedGeneration: 1, AppliedGeneration: 1,
			Conditions: []metav1.Condition{
				{Type: "Accepted", Status: metav1.ConditionTrue, Reason: "Ready", ObservedGeneration: 1},
				{Type: "Ready", Status: metav1.ConditionTrue, Reason: "Ready", ObservedGeneration: 1},
			},
		},
	}
	cf2 := &zonedAccessGroupCloudflare{extGroupErr: &cloudflaresdk.Error{StatusCode: http.StatusServiceUnavailable}}
	kube2 := fakeclient.NewClientBuilder().WithScheme(scheme).WithStatusSubresource(&v1alpha1.AccessGroup{}).WithObjects(kubeNS, ns, secret, account, conv).Build()
	r2 := &AccessGroupReconciler{Client: kube2, APIReader: kube2, Scheme: scheme, NewCloudflareClient: func(string, string) (flarecloudflare.AccessAPI, error) { return cf2, nil }, Now: func() time.Time { return clock }}
	if _, err := r2.Reconcile(ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(conv)}); err == nil {
		t.Fatal("expected error return for transient CloudflareError rule resolution")
	}
	if err := kube2.Get(ctx, client.ObjectKeyFromObject(conv), &after); err != nil {
		t.Fatal(err)
	}
	if acc := meta.FindStatusCondition(after.Status.Conditions, "Accepted"); acc == nil || acc.Status != metav1.ConditionTrue {
		t.Fatalf("transient rule error demoted Accepted: %#v", acc)
	}
	if rdy := meta.FindStatusCondition(after.Status.Conditions, "Ready"); rdy == nil || rdy.Status != metav1.ConditionFalse || rdy.Reason != "CloudflareError" {
		t.Fatalf("Ready = %#v, want False/CloudflareError", rdy)
	}
}

func TestAccessGroupRecoveryStopsOnUndecodableMatchingStub(t *testing.T) {
	ctx := context.Background()
	clock := time.Date(2026, time.June, 1, 12, 0, 0, 0, time.UTC)
	scheme := runtime.NewScheme()
	if err := corev1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	if err := v1alpha1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	const remoteName = "flareway/cluster-1/tenant/grp-undecodable"
	var postCalls, putCalls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.Method {
		case http.MethodPost:
			postCalls.Add(1)
			t.Fatalf("unexpected duplicate POST %s", r.URL.Path)
		case http.MethodPut:
			putCalls.Add(1)
			t.Fatalf("unexpected blind PUT %s", r.URL.Path)
		case http.MethodGet:
			if strings.HasSuffix(r.URL.Path, "/access/groups") {
				_, _ = w.Write([]byte(`{
					"success": true,
					"result": [{"id":"grp-undecodable","name":"` + remoteName + `","include":[{"user_risk_score":{"user_risk_score":["critical"]}}]}],
					"result_info":{"page":1,"per_page":100,"total_pages":1}
				}`))
				return
			}
		}
		t.Fatalf("unexpected request %s %s", r.Method, r.URL.Path)
	}))
	defer srv.Close()

	cfClient := flarecloudflare.New("test-token", "0123456789abcdef0123456789abcdef", logr.Discard(),
		flarecloudflare.WithBaseURL(srv.URL), flarecloudflare.WithLimiter(rate.NewLimiter(rate.Inf, 0)),
	)
	baseObjects := func(grp *v1alpha1.AccessGroup) client.Client {
		return fakeclient.NewClientBuilder().WithScheme(scheme).WithStatusSubresource(&v1alpha1.AccessGroup{}).WithObjects(
			&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "kube-system", UID: types.UID("cluster-1")}},
			&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "tenant", Labels: map[string]string{"tenant": "true"}}},
			&corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: "tenant", Name: "api-token"}, Data: map[string][]byte{"token": []byte("tok")}},
			&v1alpha1.CloudflareAccount{
				ObjectMeta: metav1.ObjectMeta{Name: "account"},
				Spec: v1alpha1.CloudflareAccountSpec{
					AccountID:   "0123456789abcdef0123456789abcdef",
					Credentials: v1alpha1.CloudflareAccountCredentials{APITokenSecretRef: v1alpha1.NamespacedSecretKeyReference{Namespace: "tenant", Name: "api-token", Key: "token"}},
					Grants: []v1alpha1.CloudflareAccountGrant{{
						NamespaceSelector: metav1.LabelSelector{MatchLabels: map[string]string{"tenant": "true"}},
						PlatformObjects:   v1alpha1.GrantPermissionAllowed,
						AccessPolicyRefs:  v1alpha1.GrantPermissionAllowed,
					}},
				},
				Status: v1alpha1.CloudflareAccountStatus{Conditions: []metav1.Condition{
					{Type: v1alpha1.CloudflareAccountConditionAccepted, Status: metav1.ConditionTrue},
					{Type: v1alpha1.CloudflareAccountConditionCredentialsValid, Status: metav1.ConditionTrue},
				}},
			},
			grp,
		).Build()
	}

	// (1) Uncheckpointed collision reports Conflict without POST/PUT.
	grp1 := &v1alpha1.AccessGroup{
		ObjectMeta: metav1.ObjectMeta{Namespace: "tenant", Name: "grp", UID: types.UID("g-u1"), Finalizers: []string{v1alpha1.AccessGroupFinalizer}},
		Spec: v1alpha1.AccessGroupSpec{
			AccountRef: corev1.LocalObjectReference{Name: "account"},
			Name:       "grp-undecodable",
			Include:    []v1alpha1.AccessRule{{Everyone: &v1alpha1.AccessEveryoneRule{}}},
		},
	}
	kube1 := baseObjects(grp1)
	r1 := &AccessGroupReconciler{Client: kube1, APIReader: kube1, Scheme: scheme, NewCloudflareClient: func(string, string) (flarecloudflare.AccessAPI, error) { return cfClient, nil }, Now: func() time.Time { return clock }}
	if _, err := r1.Reconcile(ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(grp1)}); err != nil {
		t.Fatalf("unexpected Conflict err: %v", err)
	}
	var after1 v1alpha1.AccessGroup
	if err := kube1.Get(ctx, client.ObjectKeyFromObject(grp1), &after1); err != nil {
		t.Fatal(err)
	}
	if rdy := meta.FindStatusCondition(after1.Status.Conditions, "Ready"); rdy == nil || rdy.Status != metav1.ConditionFalse || rdy.Reason != "Conflict" {
		t.Fatalf("Ready = %#v, want False/Conflict", rdy)
	}

	// (2) With CreateAttemptName checkpoint -> stops recovery without blind PUT or duplicate POST.
	grp2 := grp1.DeepCopy()
	grp2.Status.CreateAttemptName = remoteName
	grp2.Status.CreateAttemptAccountID = "0123456789abcdef0123456789abcdef"
	kube2 := baseObjects(grp2)
	r2 := &AccessGroupReconciler{Client: kube2, APIReader: kube2, Scheme: scheme, NewCloudflareClient: func(string, string) (flarecloudflare.AccessAPI, error) { return cfClient, nil }, Now: func() time.Time { return clock }}
	if _, err := r2.Reconcile(ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(grp2)}); err == nil {
		t.Fatal("expected error when recovered matching group is undecodable")
	}
	if postCalls.Load() != 0 || putCalls.Load() != 0 {
		t.Fatalf("unexpected mutations on undecodable recovery: posts=%d puts=%d", postCalls.Load(), putCalls.Load())
	}
}
