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

package sweep

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/cloudflare/cloudflare-go/v7/option"
	"github.com/go-logr/logr"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"

	v1alpha1 "github.com/isac322/flareway/api/v1alpha1"
	flarecloudflare "github.com/isac322/flareway/internal/cloudflare"
	"github.com/isac322/flareway/internal/freshness"
	"github.com/isac322/flareway/internal/observability"
	"github.com/isac322/flareway/test/cfstub"
)

// accessApplicationTarget is the real AccessApplication sweep target.
func accessApplicationTarget() TargetDescriptor {
	grade, ok := freshness.GradeForKind("AccessApplication")
	if !ok {
		panic("AccessApplication has no freshness grade")
	}
	return TargetDescriptor{Kind: "AccessApplication", Grade: grade, SweepFunc: sweepAccessApplications}
}

// An AccessApplication that references identity providers is confirmed from
// the application listing together with the provider listing taken in the
// same pass. If either listing is incomplete the pass proves nothing, so it
// must not count as a fresh verify, however permissive the matcher is.
func TestAccessApplicationPartialListingNeverConfirms(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name string
		// fail reports whether the proxy answers this request with a 5xx.
		fail func(r *http.Request) bool
		// failedPath must have been requested when fail is set.
		failedPath string
	}{
		{name: "complete listing confirms"},
		{
			name: "identity provider listing fails",
			fail: func(r *http.Request) bool {
				return r.URL.Path == "/accounts/account-1/access/identity_providers"
			},
			failedPath: "/accounts/account-1/access/identity_providers",
		},
		{
			name: "application listing fails mid-pagination",
			fail: func(r *http.Request) bool {
				return r.URL.Path == "/accounts/account-1/access/apps" && r.URL.Query().Get("page") == "2"
			},
			failedPath: "/accounts/account-1/access/apps?page=2",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			ctx := context.Background()
			stub := cfstub.New(t)
			api := flarecloudflare.NewFactory(logr.Discard(), flarecloudflare.WithBaseURL(stub.URL)).Client("token", "account-1")
			provider, err := api.CreateIdentityProvider(ctx, flarecloudflare.IdentityProviderInput{
				Name: "otp", Type: v1alpha1.IdentityProviderTypeOneTimePIN,
			})
			if err != nil {
				t.Fatalf("seed identity provider: %v", err)
			}

			key := types.NamespacedName{Namespace: "tenant", Name: "app"}
			const uid = "app-uid"
			markers := accessOwnerMarkers(probeOwnershipKey, probeClusterID, key.Namespace, key.Name, uid)
			stub.State.AddAccessApplication("account-1", cfstub.AccessResource{
				"id": "app-1", "name": "tenant/app", "type": "self_hosted", "domain": "app.example.com",
				"tags": []string{accessManagedTag, markers[0]},
			})
			application := &v1alpha1.AccessApplication{
				ObjectMeta: metav1.ObjectMeta{Namespace: key.Namespace, Name: key.Name, UID: uid},
				Spec: v1alpha1.AccessApplicationSpec{
					AccountRef: corev1.LocalObjectReference{Name: probeAccountName},
					Type:       v1alpha1.AccessApplicationTypeSelfHosted,
					Application: v1alpha1.AccessApplicationSettings{
						Name:           "tenant/app",
						AllowedIDPRefs: []v1alpha1.AccessIdentityProviderReference{{ExternalID: provider.ID}},
					},
					ManagementPolicy: v1alpha1.ManagementPolicyManaged,
				},
				Status: v1alpha1.AccessApplicationStatus{ApplicationID: "app-1"},
			}

			upstream, err := url.Parse(stub.URL)
			if err != nil {
				t.Fatal(err)
			}
			proxy := httputil.NewSingleHostReverseProxy(upstream)
			if tc.fail != nil && strings.Contains(tc.failedPath, "page=2") {
				proxy.ModifyResponse = func(resp *http.Response) error {
					if resp.Request == nil || resp.Request.Method != http.MethodGet ||
						resp.Request.URL.Path != "/accounts/account-1/access/apps" ||
						resp.Request.URL.Query().Get("page") == "2" {
						return nil
					}
					raw, readErr := io.ReadAll(resp.Body)
					_ = resp.Body.Close()
					if readErr != nil {
						return readErr
					}
					var payload map[string]any
					if unmarshalErr := json.Unmarshal(raw, &payload); unmarshalErr != nil {
						resp.Body = io.NopCloser(bytes.NewReader(raw))
						return nil
					}
					if info, ok := payload["result_info"].(map[string]any); ok {
						info["total_pages"] = 2
					}
					rewritten, marshalErr := json.Marshal(payload)
					if marshalErr != nil {
						return marshalErr
					}
					resp.Body = io.NopCloser(bytes.NewReader(rewritten))
					resp.ContentLength = int64(len(rewritten))
					resp.Header.Set("Content-Length", strconv.Itoa(len(rewritten)))
					return nil
				}
			}
			var mu sync.Mutex
			failed := 0
			front := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method == http.MethodGet && tc.fail != nil && tc.fail(r) {
					mu.Lock()
					failed++
					mu.Unlock()
					cfstub.WriteError(w, http.StatusInternalServerError, 10000, "injected listing failure")
					return
				}
				proxy.ServeHTTP(w, r)
			}))
			t.Cleanup(front.Close)

			fixture := newDNSProbeFixture(t, dnsProbeConfig{objects: []client.Object{application, probeAccount([]string{"*"})}})
			latch := freshness.NewLatch()
			sweeper := NewAccountSweeper(AccountSweeperOptions{
				AccountName:       probeAccountName,
				AccountID:         "account-1",
				Token:             "token",
				Factory:           flarecloudflare.NewFactory(logr.Discard(), flarecloudflare.WithBaseURL(front.URL)),
				Client:            fixture.kube,
				APIReader:         fixture.kube,
				Invalidator:       latch,
				OperatorNamespace: probeOperatorNamespace,
				RateLimit:         1e9,
				RateBurst:         1,
				Logger:            logr.Discard(),
			})
			var matched []flarecloudflare.AccessApplicationListing
			latch.SetBaseline("AccessApplication", key, "h1", func(observed any) bool {
				listing, ok := observed.(flarecloudflare.AccessApplicationListing)
				if ok {
					matched = append(matched, listing)
				}
				return ok
			})

			items, result, err := sweeper.RunTargetOnce(ctx, accessApplicationTarget())
			_, confirmed := latch.ConfirmedAt("AccessApplication", key, "h1")
			if tc.fail == nil {
				if err != nil || result != observability.SweepResultOK || len(items) != 0 {
					t.Fatalf("clean pass = %v, %q, %v; want ok with no drift", items, result, err)
				}
				if !confirmed {
					t.Fatal("a complete listing did not confirm the application")
				}
				if len(matched) != 1 || matched[0].Application.ID != "app-1" {
					t.Fatalf("matcher saw %#v, want the listed application once", matched)
				}
				if _, listed := matched[0].IdentityProviders[provider.ID]; !listed {
					t.Fatalf("matcher listing lacks the referenced provider: %#v", matched[0].IdentityProviders)
				}
				return
			}
			mu.Lock()
			injected := failed
			mu.Unlock()
			if injected == 0 {
				t.Fatalf("the fault on %s was never hit", tc.failedPath)
			}
			if result == observability.SweepResultOK {
				t.Fatalf("pass with a failed listing reported ok (items=%v)", items)
			}
			if len(items) != 0 {
				t.Fatalf("pass with a failed listing judged %v", items)
			}
			if confirmed || len(matched) != 0 {
				t.Fatalf("pass with a failed listing confirmed the application (matcher calls %d)", len(matched))
			}
		})
	}
}

func TestAccessSweepIsolatesZoneForbiddenPreservingAccountAndPermittedZones(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name           string
		target         TargetDescriptor
		deniedZonePath string
		objects        func() []client.Object
		wantDriftKeys  []types.NamespacedName
	}{
		{
			name:           "AccessApplication",
			target:         accessApplicationTarget(),
			deniedZonePath: "/zones/zone-denied/access/apps",
			wantDriftKeys: []types.NamespacedName{
				{Namespace: "tenant", Name: "acct-app"},
				{Namespace: "tenant", Name: "ok-zone-app"},
			},
			objects: func() []client.Object {
				return []client.Object{
					&v1alpha1.AccessApplication{
						ObjectMeta: metav1.ObjectMeta{Namespace: "tenant", Name: "acct-app", UID: "uid-acct"},
						Spec: v1alpha1.AccessApplicationSpec{
							AccountRef:       corev1.LocalObjectReference{Name: probeAccountName},
							Type:             v1alpha1.AccessApplicationTypeSelfHosted,
							Application:      v1alpha1.AccessApplicationSettings{Name: "acct-app"},
							ManagementPolicy: v1alpha1.ManagementPolicyManaged,
						},
						Status: v1alpha1.AccessApplicationStatus{ApplicationID: "remote-acct-app"},
					},
					&v1alpha1.AccessApplication{
						ObjectMeta: metav1.ObjectMeta{Namespace: "tenant", Name: "ok-zone-app", UID: "uid-ok"},
						Spec: v1alpha1.AccessApplicationSpec{
							AccountRef:       corev1.LocalObjectReference{Name: probeAccountName},
							Zone:             "ok.example.com",
							Type:             v1alpha1.AccessApplicationTypeSelfHosted,
							Application:      v1alpha1.AccessApplicationSettings{Name: "ok-zone-app"},
							ManagementPolicy: v1alpha1.ManagementPolicyManaged,
						},
						Status: v1alpha1.AccessApplicationStatus{ApplicationID: "remote-ok-app"},
					},
					&v1alpha1.AccessApplication{
						ObjectMeta: metav1.ObjectMeta{Namespace: "tenant", Name: "denied-zone-app", UID: "uid-denied"},
						Spec: v1alpha1.AccessApplicationSpec{
							AccountRef: corev1.LocalObjectReference{Name: probeAccountName},
							Zone:       "denied.example.com",
							Type:       v1alpha1.AccessApplicationTypeSelfHosted,
							Application: v1alpha1.AccessApplicationSettings{
								Name:           "denied-zone-app",
								AllowedIDPRefs: []v1alpha1.AccessIdentityProviderReference{{ExternalID: "idp-missing"}},
							},
							ManagementPolicy: v1alpha1.ManagementPolicyManaged,
						},
						Status: v1alpha1.AccessApplicationStatus{ApplicationID: "remote-denied-app"},
					},
				}
			},
		},
		{
			name: "AccessStandaloneApplication",
			target: TargetDescriptor{
				Kind:      "AccessStandaloneApplication",
				Grade:     freshness.GradeAuthz,
				SweepFunc: sweepAccessStandaloneApplications,
			},
			deniedZonePath: "/zones/zone-denied/access/apps",
			wantDriftKeys: []types.NamespacedName{
				{Namespace: "tenant", Name: "acct-sa"},
				{Namespace: "tenant", Name: "ok-zone-sa"},
			},
			objects: func() []client.Object {
				return []client.Object{
					&v1alpha1.AccessStandaloneApplication{
						ObjectMeta: metav1.ObjectMeta{Namespace: "tenant", Name: "acct-sa", UID: "uid-acct-sa"},
						Spec: v1alpha1.AccessStandaloneApplicationSpec{
							AccountRef:       corev1.LocalObjectReference{Name: probeAccountName},
							Type:             v1alpha1.AccessStandaloneApplicationTypeBookmark,
							Application:      v1alpha1.AccessApplicationSettings{Name: "acct-sa"},
							ManagementPolicy: v1alpha1.ManagementPolicyManaged,
						},
						Status: v1alpha1.AccessStandaloneApplicationStatus{ApplicationID: "remote-acct-sa"},
					},
					&v1alpha1.AccessStandaloneApplication{
						ObjectMeta: metav1.ObjectMeta{Namespace: "tenant", Name: "ok-zone-sa", UID: "uid-ok-sa"},
						Spec: v1alpha1.AccessStandaloneApplicationSpec{
							AccountRef:       corev1.LocalObjectReference{Name: probeAccountName},
							Zone:             "ok.example.com",
							Type:             v1alpha1.AccessStandaloneApplicationTypeBookmark,
							Application:      v1alpha1.AccessApplicationSettings{Name: "ok-zone-sa"},
							ManagementPolicy: v1alpha1.ManagementPolicyManaged,
						},
						Status: v1alpha1.AccessStandaloneApplicationStatus{ApplicationID: "remote-ok-sa"},
					},
					&v1alpha1.AccessStandaloneApplication{
						ObjectMeta: metav1.ObjectMeta{Namespace: "tenant", Name: "denied-zone-sa", UID: "uid-denied-sa"},
						Spec: v1alpha1.AccessStandaloneApplicationSpec{
							AccountRef:       corev1.LocalObjectReference{Name: probeAccountName},
							Zone:             "denied.example.com",
							Type:             v1alpha1.AccessStandaloneApplicationTypeBookmark,
							Application:      v1alpha1.AccessApplicationSettings{Name: "denied-zone-sa"},
							ManagementPolicy: v1alpha1.ManagementPolicyManaged,
						},
						Status: v1alpha1.AccessStandaloneApplicationStatus{ApplicationID: "remote-denied-sa"},
					},
				}
			},
		},
		{
			name: "AccessGroup",
			target: TargetDescriptor{
				Kind:      "AccessGroup",
				Grade:     freshness.GradeAuthz,
				SweepFunc: sweepAccessGroups,
			},
			deniedZonePath: "/zones/zone-denied/access/groups",
			wantDriftKeys: []types.NamespacedName{
				{Namespace: "tenant", Name: "acct-grp"},
				{Namespace: "tenant", Name: "ok-zone-grp"},
			},
			objects: func() []client.Object {
				return []client.Object{
					&v1alpha1.AccessGroup{
						ObjectMeta: metav1.ObjectMeta{Namespace: "tenant", Name: "acct-grp", UID: "uid-acct-grp"},
						Spec: v1alpha1.AccessGroupSpec{
							AccountRef:       corev1.LocalObjectReference{Name: probeAccountName},
							Name:             "acct-grp",
							ManagementPolicy: v1alpha1.ManagementPolicyManaged,
						},
						Status: v1alpha1.AccessGroupStatus{
							GroupID: "remote-acct-grp",
							Conditions: []metav1.Condition{
								{Type: "Accepted", Status: metav1.ConditionTrue, Reason: "Ready"},
								{Type: "Ready", Status: metav1.ConditionTrue, Reason: "Ready"},
							},
						},
					},
					&v1alpha1.AccessGroup{
						ObjectMeta: metav1.ObjectMeta{Namespace: "tenant", Name: "ok-zone-grp", UID: "uid-ok-grp"},
						Spec: v1alpha1.AccessGroupSpec{
							AccountRef:       corev1.LocalObjectReference{Name: probeAccountName},
							Zone:             "ok.example.com",
							Name:             "ok-zone-grp",
							ManagementPolicy: v1alpha1.ManagementPolicyManaged,
						},
						Status: v1alpha1.AccessGroupStatus{
							GroupID: "remote-ok-grp",
							Conditions: []metav1.Condition{
								{Type: "Accepted", Status: metav1.ConditionTrue, Reason: "Ready"},
								{Type: "Ready", Status: metav1.ConditionTrue, Reason: "Ready"},
							},
						},
					},
					&v1alpha1.AccessGroup{
						ObjectMeta: metav1.ObjectMeta{Namespace: "tenant", Name: "denied-zone-grp", UID: "uid-denied-grp"},
						Spec: v1alpha1.AccessGroupSpec{
							AccountRef:       corev1.LocalObjectReference{Name: probeAccountName},
							Zone:             "denied.example.com",
							Name:             "denied-zone-grp",
							ManagementPolicy: v1alpha1.ManagementPolicyManaged,
						},
						Status: v1alpha1.AccessGroupStatus{
							GroupID: "remote-denied-grp",
							Conditions: []metav1.Condition{
								{Type: "Accepted", Status: metav1.ConditionTrue, Reason: "Ready"},
								{Type: "Ready", Status: metav1.ConditionTrue, Reason: "Ready"},
							},
						},
					},
				}
			},
		},
		{
			name: "ServiceToken",
			target: TargetDescriptor{
				Kind:      "ServiceToken",
				Grade:     freshness.GradeAuthz,
				SweepFunc: sweepServiceTokens,
			},
			deniedZonePath: "/zones/zone-denied/access/service_tokens",
			wantDriftKeys: []types.NamespacedName{
				{Namespace: "tenant", Name: "acct-st"},
				{Namespace: "tenant", Name: "ok-zone-st"},
			},
			objects: func() []client.Object {
				return []client.Object{
					&v1alpha1.ServiceToken{
						ObjectMeta: metav1.ObjectMeta{Namespace: "tenant", Name: "acct-st", UID: "uid-acct-st"},
						Spec: v1alpha1.ServiceTokenSpec{
							AccountRef:       corev1.LocalObjectReference{Name: probeAccountName},
							Name:             "acct-st",
							SecretRef:        corev1.LocalObjectReference{Name: "acct-st-secret"},
							ManagementPolicy: v1alpha1.ManagementPolicyManaged,
						},
						Status: v1alpha1.ServiceTokenStatus{TokenID: "remote-acct-st"},
					},
					&v1alpha1.ServiceToken{
						ObjectMeta: metav1.ObjectMeta{Namespace: "tenant", Name: "ok-zone-st", UID: "uid-ok-st"},
						Spec: v1alpha1.ServiceTokenSpec{
							AccountRef:       corev1.LocalObjectReference{Name: probeAccountName},
							Zone:             "ok.example.com",
							Name:             "ok-zone-st",
							SecretRef:        corev1.LocalObjectReference{Name: "ok-st-secret"},
							ManagementPolicy: v1alpha1.ManagementPolicyManaged,
						},
						Status: v1alpha1.ServiceTokenStatus{TokenID: "remote-ok-st"},
					},
					&v1alpha1.ServiceToken{
						ObjectMeta: metav1.ObjectMeta{Namespace: "tenant", Name: "denied-zone-st", UID: "uid-denied-st"},
						Spec: v1alpha1.ServiceTokenSpec{
							AccountRef:       corev1.LocalObjectReference{Name: probeAccountName},
							Zone:             "denied.example.com",
							Name:             "denied-zone-st",
							SecretRef:        corev1.LocalObjectReference{Name: "denied-st-secret"},
							ManagementPolicy: v1alpha1.ManagementPolicyManaged,
						},
						Status: v1alpha1.ServiceTokenStatus{TokenID: "remote-denied-st"},
					},
				}
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			ctx := context.Background()
			stub := cfstub.New(t)
			stub.State.AddZone(cfstub.Zone{ID: "zone-denied", Name: "denied.example.com", AccountID: "account-1"})
			stub.State.AddZone(cfstub.Zone{ID: "zone-ok", Name: "ok.example.com", AccountID: "account-1"})
			stub.Fault(http.MethodGet, "^"+tc.deniedZonePath+"$", cfstub.Fault{Status: http.StatusForbidden, Times: -1})

			objs := append(tc.objects(), probeAccount([]string{"*"}))
			fixture := newDNSProbeFixture(t, dnsProbeConfig{objects: objs})
			sweeper := NewAccountSweeper(AccountSweeperOptions{
				AccountName:       probeAccountName,
				AccountID:         "account-1",
				Token:             "token",
				Factory:           flarecloudflare.NewFactory(logr.Discard(), flarecloudflare.WithBaseURL(stub.URL)),
				Client:            fixture.kube,
				APIReader:         fixture.kube,
				OperatorNamespace: probeOperatorNamespace,
				RateLimit:         1e9,
				RateBurst:         1,
				Logger:            logr.Discard(),
			})

			items, result, err := sweeper.RunTargetOnce(ctx, tc.target)
			if result != observability.SweepResultPartial {
				t.Fatalf("result = %q, want %q (err=%v)", result, observability.SweepResultPartial, err)
			}
			var scoped *scopedListingError
			if !errors.As(err, &scoped) {
				t.Fatalf("err = %v, want *scopedListingError", err)
			}
			if len(items) != len(tc.wantDriftKeys) {
				t.Fatalf("items = %#v, want %d missing items (%v)", items, len(tc.wantDriftKeys), tc.wantDriftKeys)
			}
			got := make(map[types.NamespacedName]DriftCase, len(items))
			for _, item := range items {
				got[item.NamespacedName] = item.Case
			}
			for _, wantKey := range tc.wantDriftKeys {
				if got[wantKey] != DriftCaseMissing {
					t.Fatalf("missing drift for %s in %#v", wantKey, items)
				}
			}
		})
	}
}

func TestAccessSweepCrossScopeSkipsJudgementWhenRecordedScopeUnlisted(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name           string
		target         TargetDescriptor
		deniedZonePath string
		specZone       string
		objects        func(specZone string) []client.Object
	}{
		{
			name:           "AccessApplication_cross_zone",
			target:         accessApplicationTarget(),
			deniedZonePath: "/zones/zone-denied/access/apps",
			specZone:       "ok.example.com",
			objects: func(specZone string) []client.Object {
				return []client.Object{
					&v1alpha1.AccessApplication{
						ObjectMeta: metav1.ObjectMeta{Namespace: "tenant", Name: "cross-app", UID: "uid-cross-app"},
						Spec: v1alpha1.AccessApplicationSpec{
							AccountRef: corev1.LocalObjectReference{Name: probeAccountName},
							Zone:       specZone,
							Type:       v1alpha1.AccessApplicationTypeSelfHosted,
							Application: v1alpha1.AccessApplicationSettings{
								Name:           "cross-app",
								AllowedIDPRefs: []v1alpha1.AccessIdentityProviderReference{{ExternalID: "idp-missing"}},
								CustomPageRefs: []v1alpha1.AccessCustomPageReference{{ExternalID: "page-missing"}},
							},
							ManagementPolicy: v1alpha1.ManagementPolicyManaged,
						},
						Status: v1alpha1.AccessApplicationStatus{ApplicationID: "remote-cross-app", ZoneID: "zone-denied"},
					},
				}
			},
		},
		{
			name:           "AccessApplication_to_account",
			target:         accessApplicationTarget(),
			deniedZonePath: "/zones/zone-denied/access/apps",
			specZone:       "",
			objects: func(specZone string) []client.Object {
				return []client.Object{
					&v1alpha1.AccessApplication{
						ObjectMeta: metav1.ObjectMeta{Namespace: "tenant", Name: "cross-acct-app", UID: "uid-cross-acct-app"},
						Spec: v1alpha1.AccessApplicationSpec{
							AccountRef:       corev1.LocalObjectReference{Name: probeAccountName},
							Zone:             specZone,
							Type:             v1alpha1.AccessApplicationTypeSelfHosted,
							Application:      v1alpha1.AccessApplicationSettings{Name: "cross-acct-app"},
							ManagementPolicy: v1alpha1.ManagementPolicyManaged,
						},
						Status: v1alpha1.AccessApplicationStatus{ApplicationID: "remote-cross-acct-app", ZoneID: "zone-denied"},
					},
				}
			},
		},
		{
			name: "AccessStandaloneApplication_cross_zone",
			target: TargetDescriptor{
				Kind:      "AccessStandaloneApplication",
				Grade:     freshness.GradeAuthz,
				SweepFunc: sweepAccessStandaloneApplications,
			},
			deniedZonePath: "/zones/zone-denied/access/apps",
			specZone:       "ok.example.com",
			objects: func(specZone string) []client.Object {
				return []client.Object{
					&v1alpha1.AccessStandaloneApplication{
						ObjectMeta: metav1.ObjectMeta{Namespace: "tenant", Name: "cross-sa", UID: "uid-cross-sa"},
						Spec: v1alpha1.AccessStandaloneApplicationSpec{
							AccountRef:       corev1.LocalObjectReference{Name: probeAccountName},
							Zone:             specZone,
							Type:             v1alpha1.AccessStandaloneApplicationTypeBookmark,
							Application:      v1alpha1.AccessApplicationSettings{Name: "cross-sa"},
							ManagementPolicy: v1alpha1.ManagementPolicyManaged,
						},
						Status: v1alpha1.AccessStandaloneApplicationStatus{ApplicationID: "remote-cross-sa", ZoneID: "zone-denied"},
					},
				}
			},
		},
		{
			name: "AccessGroup_cross_zone",
			target: TargetDescriptor{
				Kind:      "AccessGroup",
				Grade:     freshness.GradeAuthz,
				SweepFunc: sweepAccessGroups,
			},
			deniedZonePath: "/zones/zone-denied/access/groups",
			specZone:       "ok.example.com",
			objects: func(specZone string) []client.Object {
				return []client.Object{
					&v1alpha1.AccessGroup{
						ObjectMeta: metav1.ObjectMeta{Namespace: "tenant", Name: "cross-grp", UID: "uid-cross-grp"},
						Spec: v1alpha1.AccessGroupSpec{
							AccountRef:       corev1.LocalObjectReference{Name: probeAccountName},
							Zone:             specZone,
							Name:             "cross-grp",
							ManagementPolicy: v1alpha1.ManagementPolicyManaged,
						},
						Status: v1alpha1.AccessGroupStatus{GroupID: "remote-cross-grp", ZoneID: "zone-denied"},
					},
				}
			},
		},
		{
			name: "ServiceToken_cross_zone",
			target: TargetDescriptor{
				Kind:      "ServiceToken",
				Grade:     freshness.GradeAuthz,
				SweepFunc: sweepServiceTokens,
			},
			deniedZonePath: "/zones/zone-denied/access/service_tokens",
			specZone:       "ok.example.com",
			objects: func(specZone string) []client.Object {
				return []client.Object{
					&v1alpha1.ServiceToken{
						ObjectMeta: metav1.ObjectMeta{Namespace: "tenant", Name: "cross-st", UID: "uid-cross-st"},
						Spec: v1alpha1.ServiceTokenSpec{
							AccountRef:       corev1.LocalObjectReference{Name: probeAccountName},
							Zone:             specZone,
							Name:             "cross-st",
							SecretRef:        corev1.LocalObjectReference{Name: "cross-st-secret"},
							ManagementPolicy: v1alpha1.ManagementPolicyManaged,
						},
						Status: v1alpha1.ServiceTokenStatus{TokenID: "remote-cross-st", ZoneID: "zone-denied"},
					},
				}
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			ctx := context.Background()
			stub := cfstub.New(t)
			stub.State.AddZone(cfstub.Zone{ID: "zone-denied", Name: "denied.example.com", AccountID: "account-1"})
			stub.State.AddZone(cfstub.Zone{ID: "zone-ok", Name: "ok.example.com", AccountID: "account-1"})
			stub.Fault(http.MethodGet, "^"+tc.deniedZonePath+"$", cfstub.Fault{Status: http.StatusForbidden, Times: -1})

			var refCalls int
			proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/accounts/account-1/access/identity_providers" || r.URL.Path == "/accounts/account-1/access/custom_pages" {
					refCalls++
				}
				target, _ := url.Parse(stub.URL)
				httputil.NewSingleHostReverseProxy(target).ServeHTTP(w, r)
			}))
			defer proxy.Close()

			objs := append(tc.objects(tc.specZone), probeAccount([]string{"*"}))
			fixture := newDNSProbeFixture(t, dnsProbeConfig{objects: objs})
			latch := freshness.NewLatch()
			key := types.NamespacedName{Namespace: "tenant", Name: tc.objects(tc.specZone)[0].GetName()}
			if tc.target.Kind == "AccessApplication" {
				latch.SetBaseline("AccessApplication", key, "h1", func(any) bool { return true })
			}
			sweeper := NewAccountSweeper(AccountSweeperOptions{
				AccountName:       probeAccountName,
				AccountID:         "account-1",
				Token:             "token",
				Factory:           flarecloudflare.NewFactory(logr.Discard(), flarecloudflare.WithBaseURL(proxy.URL)),
				Client:            fixture.kube,
				APIReader:         fixture.kube,
				Invalidator:       latch,
				OperatorNamespace: probeOperatorNamespace,
				RateLimit:         1e9,
				RateBurst:         1,
				Logger:            logr.Discard(),
			})

			items, result, err := sweeper.RunTargetOnce(ctx, tc.target)
			if result != observability.SweepResultPartial {
				t.Fatalf("result = %q, want %q (err=%v)", result, observability.SweepResultPartial, err)
			}
			if len(items) != 0 {
				t.Fatalf("cross-scope CR touching unlisted recordedScope produced unexpected drift: %#v", items)
			}
			if refCalls != 0 {
				t.Fatalf("expected 0 provider/page reference list calls when only ineligible cross-scope app referenced them, got %d", refCalls)
			}
			if _, confirmed := latch.ConfirmedAt("AccessApplication", key, "h1"); confirmed {
				t.Fatal("cross-scope AccessApplication with unlisted recordedScope must not confirm")
			}
		})
	}
}

func TestAccessGroupPartialSweepWithholdsUnverifiedLegacyUpgradeBinding(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name               string
		denyZoneDenied     bool
		generation         int64
		observedGeneration int64
		condObservedGen    int64
		omitConditions     bool
		readyStatus        metav1.ConditionStatus
		reason             string
		wantResult         string
		wantItems          int
	}{
		{
			name:           "partial_sweep_withholds_unestablished_legacy_binding",
			denyZoneDenied: true,
			readyStatus:    metav1.ConditionFalse,
			reason:         "RefNotPermitted",
			wantResult:     observability.SweepResultPartial,
			wantItems:      0,
		},
		{
			name:           "partial_sweep_withholds_legacy_binding_without_conditions",
			denyZoneDenied: true,
			omitConditions: true,
			wantResult:     observability.SweepResultPartial,
			wantItems:      0,
		},
		{
			name:           "complete_sweep_judges_legacy_binding_without_conditions",
			denyZoneDenied: false,
			omitConditions: true,
			wantResult:     observability.SweepResultOK,
			wantItems:      1,
		},
		{
			name:               "partial_sweep_withholds_interrupted_v041_zone_write_with_stale_ready",
			denyZoneDenied:     true,
			generation:         2,
			observedGeneration: 1,
			condObservedGen:    1,
			readyStatus:        metav1.ConditionTrue,
			reason:             "Ready",
			wantResult:         observability.SweepResultPartial,
			wantItems:          0,
		},
		{
			name:               "partial_sweep_judges_once_scoped_observation_establishes_ready",
			denyZoneDenied:     true,
			generation:         2,
			observedGeneration: 2,
			condObservedGen:    2,
			readyStatus:        metav1.ConditionTrue,
			reason:             "Ready",
			wantResult:         observability.SweepResultPartial,
			wantItems:          1,
		},
		{
			name:           "complete_sweep_judges_unestablished_binding_safely",
			denyZoneDenied: false,
			readyStatus:    metav1.ConditionFalse,
			reason:         "RefNotPermitted",
			wantResult:     observability.SweepResultOK,
			wantItems:      1,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			ctx := context.Background()
			stub := cfstub.New(t)
			stub.State.AddZone(cfstub.Zone{ID: "zone-denied", Name: "denied.example.com", AccountID: "account-1"})
			stub.State.AddZone(cfstub.Zone{ID: "zone-ok", Name: "ok.example.com", AccountID: "account-1"})
			if tc.denyZoneDenied {
				stub.Fault(http.MethodGet, "^/zones/zone-denied/access/groups$", cfstub.Fault{Status: http.StatusForbidden, Times: -1})
			}

			// Legacy v0.4.1 upgrade state: remote group actually lives in zone-denied,
			// while either a rule-resolution failure paired GroupID with zone-ok and
			// stamped Accepted=False / Ready=False, or an interrupted split status
			// update left stale Ready=True from an earlier generation.
			group := &v1alpha1.AccessGroup{
				ObjectMeta: metav1.ObjectMeta{Namespace: "tenant", Name: "legacy-upgraded", UID: "uid-legacy-grp", Generation: tc.generation},
				Spec: v1alpha1.AccessGroupSpec{
					AccountRef:       corev1.LocalObjectReference{Name: probeAccountName},
					Zone:             "ok.example.com",
					Name:             "legacy-upgraded",
					ManagementPolicy: v1alpha1.ManagementPolicyManaged,
				},
				Status: v1alpha1.AccessGroupStatus{
					GroupID:            "remote-grp-a",
					ZoneID:             "zone-ok",
					OwnershipVerified:  true,
					ObservedGeneration: tc.observedGeneration,
					Conditions: func() []metav1.Condition {
						if tc.omitConditions {
							return nil
						}
						return []metav1.Condition{
							{Type: "Accepted", Status: tc.readyStatus, Reason: tc.reason, ObservedGeneration: tc.condObservedGen},
							{Type: "Ready", Status: tc.readyStatus, Reason: tc.reason, ObservedGeneration: tc.condObservedGen},
						}
					}(),
				},
			}

			fixture := newDNSProbeFixture(t, dnsProbeConfig{objects: []client.Object{probeAccount([]string{"*"}), group}})
			sweeper := NewAccountSweeper(AccountSweeperOptions{
				AccountName:       probeAccountName,
				AccountID:         "account-1",
				Token:             "token",
				Factory:           flarecloudflare.NewFactory(logr.Discard(), flarecloudflare.WithBaseURL(stub.URL)),
				Client:            fixture.kube,
				APIReader:         fixture.kube,
				OperatorNamespace: probeOperatorNamespace,
				RateLimit:         1e9,
				RateBurst:         1,
				Logger:            logr.Discard(),
			})

			groupTarget := TargetDescriptor{Kind: "AccessGroup", Grade: freshness.GradeAuthz, SweepFunc: sweepAccessGroups}
			items, result, err := sweeper.RunTargetOnce(ctx, groupTarget)
			if result != tc.wantResult {
				t.Fatalf("result = %q, want %q (err=%v)", result, tc.wantResult, err)
			}
			if len(items) != tc.wantItems {
				t.Fatalf("len(items) = %d (%#v), want %d", len(items), items, tc.wantItems)
			}
			if tc.wantItems == 1 && (items[0].Case != DriftCaseMissing || items[0].NamespacedName.Name != "legacy-upgraded") {
				t.Fatalf("unexpected drift item = %#v, want Missing for legacy-upgraded", items)
			}
		})
	}
}

func TestAccessPartialSweepJudgesServiceTokenWithSecretMissing(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	stub := cfstub.New(t)
	stub.State.AddZone(cfstub.Zone{ID: "zone-denied", Name: "denied.example.com", AccountID: "account-1"})
	stub.Fault(http.MethodGet, "^/zones/zone-denied/access/service_tokens$", cfstub.Fault{Status: http.StatusForbidden, Times: -1})

	token := &v1alpha1.ServiceToken{
		ObjectMeta: metav1.ObjectMeta{Namespace: "tenant", Name: "acct-st-secret-missing", UID: "uid-acct-st-sm", Generation: 1},
		Spec: v1alpha1.ServiceTokenSpec{
			AccountRef:       corev1.LocalObjectReference{Name: probeAccountName},
			Name:             "acct-st-secret-missing",
			SecretRef:        corev1.LocalObjectReference{Name: "missing-secret"},
			ManagementPolicy: v1alpha1.ManagementPolicyManaged,
		},
		Status: v1alpha1.ServiceTokenStatus{
			TokenID:           "remote-acct-st",
			OwnershipVerified: true,
			Conditions: []metav1.Condition{
				{Type: "Accepted", Status: metav1.ConditionTrue, Reason: "Ready", ObservedGeneration: 1},
				{Type: "Ready", Status: metav1.ConditionFalse, Reason: "SecretMissing", ObservedGeneration: 1},
			},
		},
	}

	fixture := newDNSProbeFixture(t, dnsProbeConfig{objects: []client.Object{probeAccount([]string{"*"}), token}})
	sweeper := NewAccountSweeper(AccountSweeperOptions{
		AccountName:       probeAccountName,
		AccountID:         "account-1",
		Token:             "token",
		Factory:           flarecloudflare.NewFactory(logr.Discard(), flarecloudflare.WithBaseURL(stub.URL)),
		Client:            fixture.kube,
		APIReader:         fixture.kube,
		OperatorNamespace: probeOperatorNamespace,
		RateLimit:         1e9,
		RateBurst:         1,
		Logger:            logr.Discard(),
	})

	items, result, err := sweeper.RunTargetOnce(ctx, TargetDescriptor{
		Kind:      "ServiceToken",
		Grade:     freshness.GradeAuthz,
		SweepFunc: sweepServiceTokens,
	})
	if result != observability.SweepResultPartial {
		t.Fatalf("result = %q, want %q (err=%v)", result, observability.SweepResultPartial, err)
	}
	if len(items) != 1 || items[0].Case != DriftCaseMissing || items[0].NamespacedName.Name != "acct-st-secret-missing" {
		t.Fatalf("account ServiceToken with SecretMissing should still be judged missing on partial pass, got %#v", items)
	}
}

func TestAccessSweepFailsClosedOnAccountOrNonIsolatableZoneError(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name   string
		path   string
		status int
	}{
		{name: "account_scope_403_aborts", path: "/accounts/account-1/access/service_tokens", status: http.StatusForbidden},
		{name: "zone_401_aborts", path: "/zones/zone-1/access/service_tokens", status: http.StatusUnauthorized},
		{name: "zone_429_aborts", path: "/zones/zone-1/access/service_tokens", status: http.StatusTooManyRequests},
		{name: "zone_400_aborts", path: "/zones/zone-1/access/service_tokens", status: http.StatusBadRequest},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			ctx := context.Background()
			stub := cfstub.New(t)
			stub.State.AddZone(cfstub.Zone{ID: "zone-1", Name: "example.com", AccountID: "account-1"})
			stub.Fault(http.MethodGet, "^"+tc.path+"$", cfstub.Fault{Status: tc.status, Times: -1})

			fixture := newDNSProbeFixture(t, dnsProbeConfig{
				objects: []client.Object{
					probeAccount([]string{"*"}),
					&v1alpha1.ServiceToken{
						ObjectMeta: metav1.ObjectMeta{Namespace: "tenant", Name: "acct-st", UID: "uid-acct-st"},
						Spec: v1alpha1.ServiceTokenSpec{
							AccountRef:       corev1.LocalObjectReference{Name: probeAccountName},
							Name:             "acct-st",
							SecretRef:        corev1.LocalObjectReference{Name: "acct-st-secret"},
							ManagementPolicy: v1alpha1.ManagementPolicyManaged,
						},
						Status: v1alpha1.ServiceTokenStatus{TokenID: "remote-acct-st"},
					},
				},
			})
			sweeper := NewAccountSweeper(AccountSweeperOptions{
				AccountName:       probeAccountName,
				AccountID:         "account-1",
				Token:             "token",
				Factory:           flarecloudflare.NewFactory(logr.Discard(), flarecloudflare.WithBaseURL(stub.URL), flarecloudflare.WithRequestOptions(option.WithMaxRetries(0))),
				Client:            fixture.kube,
				APIReader:         fixture.kube,
				OperatorNamespace: probeOperatorNamespace,
				RateLimit:         1e9,
				RateBurst:         1,
				Logger:            logr.Discard(),
			})

			items, result, err := sweeper.RunTargetOnce(ctx, TargetDescriptor{
				Kind:      "ServiceToken",
				Grade:     freshness.GradeAuthz,
				SweepFunc: sweepServiceTokens,
			})
			if result != observability.SweepResultError {
				t.Fatalf("result = %q, want %q (err=%v, items=%v)", result, observability.SweepResultError, err, items)
			}
			var scoped *scopedListingError
			if errors.As(err, &scoped) || len(items) != 0 {
				t.Fatalf("non-isolatable error must abort fail-closed: items=%v err=%v", items, err)
			}
		})
	}
}

func TestListAccessScopedClassification(t *testing.T) {
	t.Parallel()

	t.Run("isolates_zone_404_500_and_transport_errors", func(t *testing.T) {
		t.Parallel()
		scopes := []flarecloudflare.AccessScope{
			{},
			{ZoneID: "z-404"},
			{ZoneID: "z-500"},
			{ZoneID: "z-net"},
			{ZoneID: "z-ok"},
		}
		listed := make([]string, 0)
		items, listedMap, err := listAccessScoped(context.Background(), scopes, func(context.Context) error { return nil },
			func(s string) string { return s },
			func(_ context.Context, scope flarecloudflare.AccessScope) ([]string, error) {
				switch scope.ZoneID {
				case "z-404":
					return nil, deniedZoneError(errors.New("gone"), http.StatusNotFound)
				case "z-500":
					return nil, deniedZoneError(errors.New("upstream"), http.StatusInternalServerError)
				case "z-net":
					return nil, errors.New("connection reset by peer")
				default:
					listed = append(listed, scope.ZoneID)
					return []string{scope.ZoneID, "shared-id"}, nil
				}
			})
		var scoped *scopedListingError
		if !errors.As(err, &scoped) {
			t.Fatalf("err = %v, want *scopedListingError", err)
		}
		if !listedMap[""] || !listedMap["z-ok"] || listedMap["z-404"] || listedMap["z-500"] || listedMap["z-net"] {
			t.Fatalf("unexpected listed scope map: %#v", listedMap)
		}
		if len(listed) != 2 || len(items) != 3 {
			t.Fatalf("expected deduplicated shared-id across 2 listed scopes (len=3), got items=%v", items)
		}
	})

	t.Run("rate_limit_wait_and_cancel_return_SweepResultError_not_partial", func(t *testing.T) {
		t.Parallel()
		for _, injectErr := range []error{
			fmt.Errorf("%w: wait exceeded", flarecloudflare.ErrRateLimitWait),
			context.DeadlineExceeded,
		} {
			fixture := newDNSProbeFixture(t, dnsProbeConfig{objects: []client.Object{probeAccount([]string{"*"})}})
			sweeper := NewAccountSweeper(AccountSweeperOptions{
				AccountName: probeAccountName,
				AccountID:   "account-1",
				Client:      fixture.kube,
				APIReader:   fixture.kube,
				Logger:      logr.Discard(),
			})
			_, result, err := sweeper.RunTargetOnce(context.Background(), TargetDescriptor{
				Kind:  "ServiceToken",
				Grade: freshness.GradeAuthz,
				SweepFunc: func(ctx context.Context, _ *AccountSweeper) ([]DriftItem, error) {
					_, _, listErr := listAccessScoped(ctx, []flarecloudflare.AccessScope{{}, {ZoneID: "z-1"}},
						func(context.Context) error { return nil },
						func(s string) string { return s },
						func(_ context.Context, scope flarecloudflare.AccessScope) ([]string, error) {
							if scope.ZoneID == "z-1" {
								return nil, injectErr
							}
							return nil, nil
						})
					return nil, listErr
				},
			})
			if result != observability.SweepResultError {
				t.Fatalf("err=%v produced result=%q, want %q", injectErr, result, observability.SweepResultError)
			}
			var scoped *scopedListingError
			if errors.As(err, &scoped) || errors.Is(err, errIncompleteListing) {
				t.Fatalf("err=%v was wrapped as partial: %v", injectErr, err)
			}
		}
	})
}

func TestAccessApplicationCrossZoneDriftMismatchAndNeverConfirms(t *testing.T) {
	t.Parallel()

	t.Run("parent_in_wrong_zone_emits_mismatch_and_never_confirms", func(t *testing.T) {
		t.Parallel()
		ctx := context.Background()
		stub := cfstub.New(t)
		stub.State.AddZone(cfstub.Zone{ID: "zone-a", Name: "a.example.com", AccountID: "account-1"})
		stub.State.AddZone(cfstub.Zone{ID: "zone-b", Name: "b.example.com", AccountID: "account-1"})
		api := flarecloudflare.NewFactory(logr.Discard(), flarecloudflare.WithBaseURL(stub.URL)).Client("token", "account-1")

		key := types.NamespacedName{Namespace: "tenant", Name: "app"}
		const uid = "app-uid"
		markers := accessOwnerMarkers(probeOwnershipKey, probeClusterID, key.Namespace, key.Name, uid)
		for _, tagName := range []string{accessManagedTag, markers[0]} {
			if _, err := api.CreateAccessTag(ctx, tagName); err != nil {
				t.Fatalf("create tag %q: %v", tagName, err)
			}
		}
		created, err := api.CreateAccessApplication(ctx, flarecloudflare.AccessScope{ZoneID: "zone-a"}, flarecloudflare.AccessApplicationInput{
			Type:   flarecloudflare.AccessApplicationTypeSelfHosted,
			Name:   "tenant/app",
			Domain: "app.a.example.com",
			Tags:   []string{accessManagedTag, markers[0]},
		})
		if err != nil {
			t.Fatalf("seed zone-a application: %v", err)
		}

		application := &v1alpha1.AccessApplication{
			ObjectMeta: metav1.ObjectMeta{Namespace: key.Namespace, Name: key.Name, UID: uid},
			Spec: v1alpha1.AccessApplicationSpec{
				AccountRef:       corev1.LocalObjectReference{Name: probeAccountName},
				Zone:             "b.example.com",
				Type:             v1alpha1.AccessApplicationTypeSelfHosted,
				Application:      v1alpha1.AccessApplicationSettings{Name: "tenant/app"},
				ManagementPolicy: v1alpha1.ManagementPolicyManaged,
			},
			Status: v1alpha1.AccessApplicationStatus{
				ApplicationID: created.Application.ID,
				ZoneID:        "zone-a",
			},
		}
		fixture := newDNSProbeFixture(t, dnsProbeConfig{objects: []client.Object{application, probeAccount([]string{"*"})}})
		latch := freshness.NewLatch()
		latch.SetBaseline("AccessApplication", key, "h1", func(any) bool { return true })
		sweeper := NewAccountSweeper(AccountSweeperOptions{
			AccountName:       probeAccountName,
			AccountID:         "account-1",
			Token:             "token",
			Factory:           flarecloudflare.NewFactory(logr.Discard(), flarecloudflare.WithBaseURL(stub.URL)),
			Client:            fixture.kube,
			APIReader:         fixture.kube,
			Invalidator:       latch,
			OperatorNamespace: probeOperatorNamespace,
			RateLimit:         1e9,
			RateBurst:         1,
			Logger:            logr.Discard(),
		})

		items, result, err := sweeper.RunTargetOnce(ctx, accessApplicationTarget())
		if err != nil || result != observability.SweepResultOK {
			t.Fatalf("RunTargetOnce = (%q, %v), want ok/nil", result, err)
		}
		if _, confirmed := latch.ConfirmedAt("AccessApplication", key, "h1"); confirmed {
			t.Fatal("cross-zone AccessApplication must not confirm the freshness gate")
		}
		if len(items) != 1 || items[0].Case != DriftCaseMismatch || !strings.Contains(items[0].Reason, `lives in zone "zone-a", want "zone-b"`) {
			t.Fatalf("drift items = %#v, want single mismatch naming zone-a vs zone-b", items)
		}
	})

	t.Run("bypass_child_in_wrong_zone_emits_mismatch_and_never_confirms", func(t *testing.T) {
		t.Parallel()
		ctx := context.Background()
		stub := cfstub.New(t)
		stub.State.AddZone(cfstub.Zone{ID: "zone-a", Name: "a.example.com", AccountID: "account-1"})
		stub.State.AddZone(cfstub.Zone{ID: "zone-b", Name: "b.example.com", AccountID: "account-1"})
		api := flarecloudflare.NewFactory(logr.Discard(), flarecloudflare.WithBaseURL(stub.URL)).Client("token", "account-1")

		key := types.NamespacedName{Namespace: "tenant", Name: "app"}
		const uid = "app-uid"
		markers := accessOwnerMarkers(probeOwnershipKey, probeClusterID, key.Namespace, key.Name, uid)
		bypassTag := "flareway-bypass-test"
		for _, tagName := range []string{accessManagedTag, markers[0], bypassTag} {
			if _, err := api.CreateAccessTag(ctx, tagName); err != nil {
				t.Fatalf("create tag %q: %v", tagName, err)
			}
		}
		parent, err := api.CreateAccessApplication(ctx, flarecloudflare.AccessScope{ZoneID: "zone-b"}, flarecloudflare.AccessApplicationInput{
			Type:   flarecloudflare.AccessApplicationTypeSelfHosted,
			Name:   "tenant/app",
			Domain: "app.b.example.com",
			Tags:   []string{accessManagedTag, markers[0]},
		})
		if err != nil {
			t.Fatalf("seed zone-b parent: %v", err)
		}
		child, err := api.CreateAccessApplication(ctx, flarecloudflare.AccessScope{ZoneID: "zone-a"}, flarecloudflare.AccessApplicationInput{
			Type:   flarecloudflare.AccessApplicationTypeSelfHosted,
			Name:   "tenant/app/bypass/public",
			Domain: "app.a.example.com/public",
			Tags:   []string{accessManagedTag, markers[0], bypassTag},
		})
		if err != nil {
			t.Fatalf("seed zone-a bypass child: %v", err)
		}

		application := &v1alpha1.AccessApplication{
			ObjectMeta: metav1.ObjectMeta{Namespace: key.Namespace, Name: key.Name, UID: uid},
			Spec: v1alpha1.AccessApplicationSpec{
				AccountRef:       corev1.LocalObjectReference{Name: probeAccountName},
				Zone:             "b.example.com",
				Type:             v1alpha1.AccessApplicationTypeSelfHosted,
				Application:      v1alpha1.AccessApplicationSettings{Name: "tenant/app"},
				ManagementPolicy: v1alpha1.ManagementPolicyManaged,
			},
			Status: v1alpha1.AccessApplicationStatus{
				ApplicationID: parent.Application.ID,
				ZoneID:        "zone-b",
				BypassApplications: []v1alpha1.AccessBypassApplicationStatus{{
					Hostname:      "app.example.com",
					Path:          "/public",
					ApplicationID: child.Application.ID,
				}},
			},
		}
		fixture := newDNSProbeFixture(t, dnsProbeConfig{objects: []client.Object{application, probeAccount([]string{"*"})}})
		latch := freshness.NewLatch()
		latch.SetBaseline("AccessApplication", key, "h1", func(any) bool { return true })
		sweeper := NewAccountSweeper(AccountSweeperOptions{
			AccountName:       probeAccountName,
			AccountID:         "account-1",
			Token:             "token",
			Factory:           flarecloudflare.NewFactory(logr.Discard(), flarecloudflare.WithBaseURL(stub.URL)),
			Client:            fixture.kube,
			APIReader:         fixture.kube,
			Invalidator:       latch,
			OperatorNamespace: probeOperatorNamespace,
			RateLimit:         1e9,
			RateBurst:         1,
			Logger:            logr.Discard(),
		})

		items, result, err := sweeper.RunTargetOnce(ctx, accessApplicationTarget())
		if err != nil || result != observability.SweepResultOK {
			t.Fatalf("RunTargetOnce = (%q, %v), want ok/nil", result, err)
		}
		if _, confirmed := latch.ConfirmedAt("AccessApplication", key, "h1"); confirmed {
			t.Fatal("cross-zone bypass child must prevent freshness gate confirmation")
		}
		if len(items) != 1 || items[0].Case != DriftCaseMismatch || !strings.Contains(items[0].Reason, `lives in zone "zone-a", want "zone-b"`) {
			t.Fatalf("drift items = %#v, want single bypass mismatch naming zone-a vs zone-b", items)
		}
	})
}

func newAccountEchoZoneProxy(t *testing.T, upstreamURL string, accountID, echoZoneID string) string {
	t.Helper()
	parsed, err := url.Parse(upstreamURL)
	if err != nil {
		t.Fatal(err)
	}
	proxy := httputil.NewSingleHostReverseProxy(parsed)
	zonePrefix := "/zones/" + echoZoneID + "/access/"
	accountPrefix := "/accounts/" + accountID + "/access/"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, zonePrefix) {
			cloned := r.Clone(r.Context())
			urlCopy := *r.URL
			urlCopy.Path = accountPrefix + strings.TrimPrefix(r.URL.Path, zonePrefix)
			cloned.URL = &urlCopy
			proxy.ServeHTTP(w, cloned)
			return
		}
		proxy.ServeHTTP(w, r)
	}))
	t.Cleanup(srv.Close)
	return srv.URL
}

func TestAccessSweepPreservesAccountScopeWhenZoneEchoes(t *testing.T) {
	t.Parallel()

	t.Run("account_app_and_bypass_echoed_under_zone_produce_zero_drift_and_confirm", func(t *testing.T) {
		t.Parallel()
		ctx := context.Background()
		stub := cfstub.New(t)
		stub.State.AddZone(cfstub.Zone{ID: "zone-echo", Name: "example.com", AccountID: "account-1"})
		frontURL := newAccountEchoZoneProxy(t, stub.URL, "account-1", "zone-echo")
		api := flarecloudflare.NewFactory(logr.Discard(), flarecloudflare.WithBaseURL(stub.URL)).Client("token", "account-1")

		key := types.NamespacedName{Namespace: "tenant", Name: "app"}
		const uid = "app-uid"
		markers := accessOwnerMarkers(probeOwnershipKey, probeClusterID, key.Namespace, key.Name, uid)
		bypassTag := "flareway-bypass-test"
		for _, tagName := range []string{accessManagedTag, markers[0], bypassTag} {
			if _, err := api.CreateAccessTag(ctx, tagName); err != nil {
				t.Fatalf("create tag %q: %v", tagName, err)
			}
		}
		parent, err := api.CreateAccessApplication(ctx, flarecloudflare.AccessScope{}, flarecloudflare.AccessApplicationInput{
			Type:   flarecloudflare.AccessApplicationTypeSelfHosted,
			Name:   "tenant/app",
			Domain: "app.example.com",
			Tags:   []string{accessManagedTag, markers[0]},
		})
		if err != nil {
			t.Fatalf("seed account parent: %v", err)
		}
		child, err := api.CreateAccessApplication(ctx, flarecloudflare.AccessScope{}, flarecloudflare.AccessApplicationInput{
			Type:   flarecloudflare.AccessApplicationTypeSelfHosted,
			Name:   "tenant/app/bypass/public",
			Domain: "app.example.com/public",
			Tags:   []string{accessManagedTag, markers[0], bypassTag},
		})
		if err != nil {
			t.Fatalf("seed account bypass child: %v", err)
		}
		// Unmanaged orphan account-scoped app should also appear once, not once per echoing zone.
		if _, err := api.CreateAccessApplication(ctx, flarecloudflare.AccessScope{}, flarecloudflare.AccessApplicationInput{
			Type:   flarecloudflare.AccessApplicationTypeSelfHosted,
			Name:   "tenant/orphan",
			Domain: "orphan.example.com",
			Tags:   []string{accessManagedTag, markers[0]},
		}); err != nil {
			t.Fatalf("seed account orphan: %v", err)
		}

		application := &v1alpha1.AccessApplication{
			ObjectMeta: metav1.ObjectMeta{Namespace: key.Namespace, Name: key.Name, UID: uid},
			Spec: v1alpha1.AccessApplicationSpec{
				AccountRef:       corev1.LocalObjectReference{Name: probeAccountName},
				Type:             v1alpha1.AccessApplicationTypeSelfHosted,
				Application:      v1alpha1.AccessApplicationSettings{Name: "tenant/app"},
				ManagementPolicy: v1alpha1.ManagementPolicyManaged,
			},
			Status: v1alpha1.AccessApplicationStatus{
				ApplicationID: parent.Application.ID,
				BypassApplications: []v1alpha1.AccessBypassApplicationStatus{{
					Hostname:      "app.example.com",
					Path:          "/public",
					ApplicationID: child.Application.ID,
				}},
			},
		}
		fixture := newDNSProbeFixture(t, dnsProbeConfig{objects: []client.Object{application, probeAccount([]string{"*"})}})
		latch := freshness.NewLatch()
		latch.SetBaseline("AccessApplication", key, "h1", func(any) bool { return true })
		sweeper := NewAccountSweeper(AccountSweeperOptions{
			AccountName:       probeAccountName,
			AccountID:         "account-1",
			Token:             "token",
			Factory:           flarecloudflare.NewFactory(logr.Discard(), flarecloudflare.WithBaseURL(frontURL)),
			Client:            fixture.kube,
			APIReader:         fixture.kube,
			Invalidator:       latch,
			OperatorNamespace: probeOperatorNamespace,
			RateLimit:         1e9,
			RateBurst:         1,
			Logger:            logr.Discard(),
		})

		items, result, err := sweeper.RunTargetOnce(ctx, accessApplicationTarget())
		if err != nil || result != observability.SweepResultOK {
			t.Fatalf("RunTargetOnce = (%q, %v), want ok/nil", result, err)
		}
		if _, confirmed := latch.ConfirmedAt("AccessApplication", key, "h1"); !confirmed {
			t.Fatal("account-scoped AccessApplication echoed under a zone must confirm its freshness gate")
		}
		if len(items) != 1 || items[0].Case != DriftCaseOrphan {
			t.Fatalf("drift items = %#v, want zero mismatch on managed app and exactly 1 orphan item", items)
		}
	})

	t.Run("scope_mismatches_in_both_directions_still_detected", func(t *testing.T) {
		t.Parallel()
		ctx := context.Background()
		stub := cfstub.New(t)
		stub.State.AddZone(cfstub.Zone{ID: "zone-echo", Name: "echo.example.com", AccountID: "account-1"})
		stub.State.AddZone(cfstub.Zone{ID: "zone-only", Name: "only.example.com", AccountID: "account-1"})
		frontURL := newAccountEchoZoneProxy(t, stub.URL, "account-1", "zone-echo")
		api := flarecloudflare.NewFactory(logr.Discard(), flarecloudflare.WithBaseURL(stub.URL)).Client("token", "account-1")

		acctKey := types.NamespacedName{Namespace: "tenant", Name: "wants-zone"}
		zoneKey := types.NamespacedName{Namespace: "tenant", Name: "wants-account"}
		acctMarkers := accessOwnerMarkers(probeOwnershipKey, probeClusterID, acctKey.Namespace, acctKey.Name, "uid-1")
		zoneMarkers := accessOwnerMarkers(probeOwnershipKey, probeClusterID, zoneKey.Namespace, zoneKey.Name, "uid-2")
		for _, tagName := range []string{accessManagedTag, acctMarkers[0], zoneMarkers[0]} {
			if _, err := api.CreateAccessTag(ctx, tagName); err != nil {
				t.Fatalf("create tag %q: %v", tagName, err)
			}
		}
		// Seed account-scoped remote (also echoed under zone-echo) while CR demands zone-echo.
		acctRemote, err := api.CreateAccessApplication(ctx, flarecloudflare.AccessScope{}, flarecloudflare.AccessApplicationInput{
			Type:   flarecloudflare.AccessApplicationTypeSelfHosted,
			Name:   "tenant/wants-zone",
			Domain: "wz.echo.example.com",
			Tags:   []string{accessManagedTag, acctMarkers[0]},
		})
		if err != nil {
			t.Fatalf("seed acctRemote: %v", err)
		}
		// Seed zone-only remote while CR demands account scope "".
		zoneRemote, err := api.CreateAccessApplication(ctx, flarecloudflare.AccessScope{ZoneID: "zone-only"}, flarecloudflare.AccessApplicationInput{
			Type:   flarecloudflare.AccessApplicationTypeSelfHosted,
			Name:   "tenant/wants-account",
			Domain: "wa.only.example.com",
			Tags:   []string{accessManagedTag, zoneMarkers[0]},
		})
		if err != nil {
			t.Fatalf("seed zoneRemote: %v", err)
		}

		objs := []client.Object{
			probeAccount([]string{"*"}),
			&v1alpha1.AccessApplication{
				ObjectMeta: metav1.ObjectMeta{Namespace: acctKey.Namespace, Name: acctKey.Name, UID: "uid-1"},
				Spec: v1alpha1.AccessApplicationSpec{
					AccountRef:       corev1.LocalObjectReference{Name: probeAccountName},
					Zone:             "echo.example.com",
					Type:             v1alpha1.AccessApplicationTypeSelfHosted,
					Application:      v1alpha1.AccessApplicationSettings{Name: "tenant/wants-zone"},
					ManagementPolicy: v1alpha1.ManagementPolicyManaged,
				},
				Status: v1alpha1.AccessApplicationStatus{ApplicationID: acctRemote.Application.ID, ZoneID: "zone-echo"},
			},
			&v1alpha1.AccessApplication{
				ObjectMeta: metav1.ObjectMeta{Namespace: zoneKey.Namespace, Name: zoneKey.Name, UID: "uid-2"},
				Spec: v1alpha1.AccessApplicationSpec{
					AccountRef:       corev1.LocalObjectReference{Name: probeAccountName},
					Type:             v1alpha1.AccessApplicationTypeSelfHosted,
					Application:      v1alpha1.AccessApplicationSettings{Name: "tenant/wants-account"},
					ManagementPolicy: v1alpha1.ManagementPolicyManaged,
				},
				Status: v1alpha1.AccessApplicationStatus{ApplicationID: zoneRemote.Application.ID},
			},
		}
		fixture := newDNSProbeFixture(t, dnsProbeConfig{objects: objs})
		sweeper := NewAccountSweeper(AccountSweeperOptions{
			AccountName:       probeAccountName,
			AccountID:         "account-1",
			Token:             "token",
			Factory:           flarecloudflare.NewFactory(logr.Discard(), flarecloudflare.WithBaseURL(frontURL)),
			Client:            fixture.kube,
			APIReader:         fixture.kube,
			OperatorNamespace: probeOperatorNamespace,
			RateLimit:         1e9,
			RateBurst:         1,
			Logger:            logr.Discard(),
		})

		items, result, err := sweeper.RunTargetOnce(ctx, accessApplicationTarget())
		if err != nil || result != observability.SweepResultOK {
			t.Fatalf("RunTargetOnce = (%q, %v), want ok/nil", result, err)
		}
		if len(items) != 2 {
			t.Fatalf("drift items = %#v, want 2 mismatches", items)
		}
		byName := map[types.NamespacedName]DriftItem{}
		for _, it := range items {
			byName[it.NamespacedName] = it
		}
		if it := byName[acctKey]; it.Case != DriftCaseMismatch || !strings.Contains(it.Reason, `lives in zone "", want "zone-echo"`) {
			t.Fatalf("acctKey drift = %#v, want lives in zone \"\" want zone-echo", it)
		}
		if it := byName[zoneKey]; it.Case != DriftCaseMismatch || !strings.Contains(it.Reason, `lives in zone "zone-only", want ""`) {
			t.Fatalf("zoneKey drift = %#v, want lives in zone zone-only want \"\"", it)
		}
	})

	t.Run("sibling_access_sweepers_deduplicate_echoed_orphans_and_confirm_account_crs", func(t *testing.T) {
		t.Parallel()
		ctx := context.Background()
		stub := cfstub.New(t)
		stub.State.AddZone(cfstub.Zone{ID: "zone-echo", Name: "example.com", AccountID: "account-1"})
		frontURL := newAccountEchoZoneProxy(t, stub.URL, "account-1", "zone-echo")
		api := flarecloudflare.NewFactory(logr.Discard(), flarecloudflare.WithBaseURL(stub.URL)).Client("token", "account-1")

		sa, err := api.CreateAccessApplication(ctx, flarecloudflare.AccessScope{}, flarecloudflare.AccessApplicationInput{
			Type:   flarecloudflare.AccessApplicationTypeBookmark,
			Name:   accessRemoteNameValue(probeClusterID, "tenant", "sa-managed"),
			Domain: "sa.example.com",
		})
		if err != nil {
			t.Fatalf("seed standalone app: %v", err)
		}
		if _, err := api.CreateAccessApplication(ctx, flarecloudflare.AccessScope{}, flarecloudflare.AccessApplicationInput{
			Type:   flarecloudflare.AccessApplicationTypeBookmark,
			Name:   accessRemoteNameValue(probeClusterID, "tenant", "sa-orphan"),
			Domain: "sa-orphan.example.com",
		}); err != nil {
			t.Fatalf("seed standalone orphan: %v", err)
		}

		grp, err := api.CreateAccessGroup(ctx, flarecloudflare.AccessScope{}, flarecloudflare.AccessGroupInput{
			Name: accessRemoteNameValue(probeClusterID, "tenant", "grp-managed"),
		})
		if err != nil {
			t.Fatalf("seed group: %v", err)
		}
		if _, err := api.CreateAccessGroup(ctx, flarecloudflare.AccessScope{}, flarecloudflare.AccessGroupInput{
			Name: accessRemoteNameValue(probeClusterID, "tenant", "grp-orphan"),
		}); err != nil {
			t.Fatalf("seed group orphan: %v", err)
		}

		tok, err := api.CreateServiceToken(ctx, flarecloudflare.AccessScope{}, flarecloudflare.ServiceTokenInput{
			Name: accessRemoteNameValue(probeClusterID, "tenant", "tok-managed"),
		})
		if err != nil {
			t.Fatalf("seed service token: %v", err)
		}
		if _, err := api.CreateServiceToken(ctx, flarecloudflare.AccessScope{}, flarecloudflare.ServiceTokenInput{
			Name: accessRemoteNameValue(probeClusterID, "tenant", "tok-orphan"),
		}); err != nil {
			t.Fatalf("seed service token orphan: %v", err)
		}

		objs := []client.Object{
			probeAccount([]string{"*"}),
			&v1alpha1.AccessStandaloneApplication{
				ObjectMeta: metav1.ObjectMeta{Namespace: "tenant", Name: "sa-managed", UID: "uid-sa"},
				Spec: v1alpha1.AccessStandaloneApplicationSpec{
					AccountRef:       corev1.LocalObjectReference{Name: probeAccountName},
					Type:             v1alpha1.AccessStandaloneApplicationTypeBookmark,
					ManagementPolicy: v1alpha1.ManagementPolicyManaged,
				},
				Status: v1alpha1.AccessStandaloneApplicationStatus{ApplicationID: sa.Application.ID},
			},
			&v1alpha1.AccessGroup{
				ObjectMeta: metav1.ObjectMeta{Namespace: "tenant", Name: "grp-managed", UID: "uid-grp"},
				Spec: v1alpha1.AccessGroupSpec{
					AccountRef:       corev1.LocalObjectReference{Name: probeAccountName},
					Name:             "grp-managed",
					ManagementPolicy: v1alpha1.ManagementPolicyManaged,
				},
				Status: v1alpha1.AccessGroupStatus{
					GroupID: grp.ID,
					Conditions: []metav1.Condition{
						{Type: "Accepted", Status: metav1.ConditionTrue, Reason: "Ready"},
						{Type: "Ready", Status: metav1.ConditionTrue, Reason: "Ready"},
					},
				},
			},
			&v1alpha1.ServiceToken{
				ObjectMeta: metav1.ObjectMeta{Namespace: "tenant", Name: "tok-managed", UID: "uid-tok"},
				Spec: v1alpha1.ServiceTokenSpec{
					AccountRef:       corev1.LocalObjectReference{Name: probeAccountName},
					Name:             "tok-managed",
					SecretRef:        corev1.LocalObjectReference{Name: "tok-secret"},
					ManagementPolicy: v1alpha1.ManagementPolicyManaged,
				},
				Status: v1alpha1.ServiceTokenStatus{TokenID: tok.ID},
			},
		}
		fixture := newDNSProbeFixture(t, dnsProbeConfig{objects: objs})
		latch := freshness.NewLatch()
		for _, tc := range []struct {
			kind string
			key  types.NamespacedName
			fn   TargetDescriptor
		}{
			{
				kind: "AccessStandaloneApplication",
				key:  types.NamespacedName{Namespace: "tenant", Name: "sa-managed"},
				fn: TargetDescriptor{
					Kind:      "AccessStandaloneApplication",
					Grade:     freshness.GradeAuthz,
					SweepFunc: sweepAccessStandaloneApplications,
				},
			},
			{
				kind: "AccessGroup",
				key:  types.NamespacedName{Namespace: "tenant", Name: "grp-managed"},
				fn: TargetDescriptor{
					Kind:      "AccessGroup",
					Grade:     freshness.GradeAuthz,
					SweepFunc: sweepAccessGroups,
				},
			},
			{
				kind: "ServiceToken",
				key:  types.NamespacedName{Namespace: "tenant", Name: "tok-managed"},
				fn: TargetDescriptor{
					Kind:      "ServiceToken",
					Grade:     freshness.GradeAuthz,
					SweepFunc: sweepServiceTokens,
				},
			},
		} {
			latch.SetBaseline(tc.kind, tc.key, "h1", func(any) bool { return true })
			sweeper := NewAccountSweeper(AccountSweeperOptions{
				AccountName:       probeAccountName,
				AccountID:         "account-1",
				Token:             "token",
				Factory:           flarecloudflare.NewFactory(logr.Discard(), flarecloudflare.WithBaseURL(frontURL)),
				Client:            fixture.kube,
				APIReader:         fixture.kube,
				Invalidator:       latch,
				OperatorNamespace: probeOperatorNamespace,
				RateLimit:         1e9,
				RateBurst:         1,
				Logger:            logr.Discard(),
			})
			items, result, sweepErr := sweeper.RunTargetOnce(ctx, tc.fn)
			if sweepErr != nil || result != observability.SweepResultOK {
				t.Fatalf("%s RunTargetOnce = (%q, %v), want ok/nil", tc.kind, result, sweepErr)
			}
			if _, confirmed := latch.ConfirmedAt(tc.kind, tc.key, "h1"); !confirmed {
				t.Fatalf("%s managed account CR did not confirm", tc.kind)
			}
			if len(items) != 1 || items[0].Case != DriftCaseOrphan {
				t.Fatalf("%s drift items = %#v, want exactly 1 orphan (deduplicated across zone echo)", tc.kind, items)
			}
		}
	})
}
