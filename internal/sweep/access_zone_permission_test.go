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
	"context"
	"errors"
	"net/http"
	"strings"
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

func zonePermissionServiceTokens() []client.Object {
	return []client.Object{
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
		&v1alpha1.ServiceToken{
			ObjectMeta: metav1.ObjectMeta{Namespace: "tenant", Name: "zone-st", UID: "uid-zone-st"},
			Spec: v1alpha1.ServiceTokenSpec{
				AccountRef:       corev1.LocalObjectReference{Name: probeAccountName},
				Zone:             "example.com",
				Name:             "zone-st",
				SecretRef:        corev1.LocalObjectReference{Name: "zone-st-secret"},
				ManagementPolicy: v1alpha1.ManagementPolicyManaged,
			},
			Status: v1alpha1.ServiceTokenStatus{TokenID: "remote-zone-st"},
		},
	}
}

func newZonePermissionSweeper(t *testing.T, stub *cfstub.Server) *AccountSweeper {
	t.Helper()
	fixture := newDNSProbeFixture(t, dnsProbeConfig{objects: zonePermissionServiceTokens()})
	return NewAccountSweeper(AccountSweeperOptions{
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
}

var zonePermissionServiceTokenTarget = TargetDescriptor{
	Kind:      "ServiceToken",
	Grade:     freshness.GradeAuthz,
	SweepFunc: sweepServiceTokens,
}

func zoneScopedAccessRequests(stub *cfstub.Server) int {
	n := 0
	for _, entry := range stub.Journal() {
		if strings.HasPrefix(entry.Path, "/zones/") && strings.Contains(entry.Path, "/access/") {
			n++
		}
	}
	return n
}

// A token without zone-list permission (definitive 403/404 on ListZones)
// must still sweep account-scoped Access resources, leave zone-scoped ones
// unjudged, report the pass partial, and never cache an empty inventory.
func TestAccessSweepZoneInventoryUnavailableKeepsAccountScope(t *testing.T) {
	t.Parallel()

	for _, status := range []int{http.StatusForbidden, http.StatusNotFound} {
		t.Run(http.StatusText(status), func(t *testing.T) {
			t.Parallel()
			ctx := context.Background()
			stub := cfstub.New(t)
			stub.State.AddZone(cfstub.Zone{ID: "zone-1", Name: "example.com", AccountID: "account-1"})
			stub.Fault(http.MethodGet, `^/zones$`, cfstub.Fault{Status: status, Times: 1})
			sweeper := newZonePermissionSweeper(t, stub)

			items, result, err := sweeper.RunTargetOnce(ctx, zonePermissionServiceTokenTarget)
			if result != observability.SweepResultPartial {
				t.Fatalf("result = %q, want %q (err=%v, items=%v)", result, observability.SweepResultPartial, err, items)
			}
			var scoped *scopedListingError
			if !errors.As(err, &scoped) {
				t.Fatalf("err = %v, want *scopedListingError recording the inventory failure", err)
			}
			if gotStatus, ok := flarecloudflare.StatusCode(err); !ok || gotStatus != status {
				t.Fatalf("partial error status = %d (ok=%v), want %d; err=%v", gotStatus, ok, status, err)
			}
			if len(items) != 1 || items[0].NamespacedName != (types.NamespacedName{Namespace: "tenant", Name: "acct-st"}) || items[0].Case != DriftCaseMissing {
				t.Fatalf("items = %#v, want only account-scoped acct-st missing (zone-scoped zone-st must stay unjudged)", items)
			}
			if n := zoneScopedAccessRequests(stub); n != 0 {
				t.Fatalf("zone-scoped Access requests = %d, want 0 without a zone inventory", n)
			}

			sweeper.mu.Lock()
			cache := sweeper.zonesCache
			sweeper.mu.Unlock()
			if cache != nil {
				t.Fatalf("zonesCache = %#v after unavailable inventory, want nil (not poisoned)", cache)
			}

			// Once zone-list permission returns, the next pass must observe
			// the zone and judge zone-scoped resources.
			items, result, err = sweeper.RunTargetOnce(ctx, zonePermissionServiceTokenTarget)
			if result != observability.SweepResultOK || err != nil {
				t.Fatalf("recovered pass result = %q err = %v, want ok", result, err)
			}
			got := make(map[types.NamespacedName]DriftCase, len(items))
			for _, item := range items {
				got[item.NamespacedName] = item.Case
			}
			for _, name := range []string{"acct-st", "zone-st"} {
				if got[types.NamespacedName{Namespace: "tenant", Name: name}] != DriftCaseMissing {
					t.Fatalf("recovered pass items = %#v, want %s missing", items, name)
				}
			}
		})
	}
}

// A transient ListZones failure is not a permission gap: the whole Access
// pass fails closed with no partial listing.
func TestAccessSweepZoneInventoryTransientFailureAborts(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	stub := cfstub.New(t)
	stub.State.AddZone(cfstub.Zone{ID: "zone-1", Name: "example.com", AccountID: "account-1"})
	stub.Fault(http.MethodGet, `^/zones$`, cfstub.Fault{Status: http.StatusServiceUnavailable, Times: -1})
	sweeper := newZonePermissionSweeper(t, stub)

	items, result, err := sweeper.RunTargetOnce(ctx, zonePermissionServiceTokenTarget)
	if result != observability.SweepResultPartial || err != nil || len(items) != 0 {
		t.Fatalf("transient inventory failure must abandon judgement fail-closed: result=%q items=%v err=%v", result, items, err)
	}
	for _, entry := range stub.Journal() {
		if strings.Contains(entry.Path, "/access/") {
			t.Fatalf("Access listing %s ran despite aborted inventory", entry.Path)
		}
	}
}
