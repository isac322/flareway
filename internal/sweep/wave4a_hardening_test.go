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
	"fmt"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	cloudflaresdk "github.com/cloudflare/cloudflare-go/v7"
	"github.com/cloudflare/cloudflare-go/v7/option"
	"github.com/go-logr/logr"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/runtime"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	"sigs.k8s.io/controller-runtime/pkg/client"
	fakeclient "sigs.k8s.io/controller-runtime/pkg/client/fake"

	v1alpha1 "github.com/isac322/flareway/api/v1alpha1"
	flarecloudflare "github.com/isac322/flareway/internal/cloudflare"
	"github.com/isac322/flareway/internal/freshness"
	"github.com/isac322/flareway/internal/observability"
	"github.com/isac322/flareway/test/cfstub"
)

func TestAccessSweepScopesGrantedAndCheckpointedZonesOnly(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	stub := cfstub.New(t)
	stub.State.AddZone(cfstub.Zone{ID: "zone-ok", Name: "ok.example.com", AccountID: "account-1"})
	stub.State.AddZone(cfstub.Zone{ID: "zone-checkpoint", Name: "checkpoint.example.com", AccountID: "account-1"})
	stub.State.AddZone(cfstub.Zone{ID: "zone-ungranted", Name: "ungranted.example.com", AccountID: "account-1"})
	stub.Fault(http.MethodGet, `^/zones/zone-ungranted/access/`, cfstub.Fault{Status: http.StatusForbidden, Times: -1})

	sa, err := flarecloudflare.NewFactory(logr.Discard(), flarecloudflare.WithBaseURL(stub.URL)).
		Client("token", "account-1").
		CreateAccessApplication(ctx, flarecloudflare.AccessScope{ZoneID: "zone-checkpoint"}, flarecloudflare.AccessApplicationInput{
			Type:   flarecloudflare.AccessApplicationTypeBookmark,
			Name:   "flareway/cluster-uid/tenant/revoked-sa",
			Domain: "https://revoked.example.com",
		})
	if err != nil {
		t.Fatalf("seed checkpoint AccessStandaloneApplication: %v", err)
	}

	objs := []client.Object{
		probeAccount([]string{"ok.example.com"}),
		&v1alpha1.AccessStandaloneApplication{
			ObjectMeta: metav1.ObjectMeta{Namespace: "tenant", Name: "revoked-sa", UID: "uid-revoked-sa"},
			Spec: v1alpha1.AccessStandaloneApplicationSpec{
				AccountRef:       corev1.LocalObjectReference{Name: probeAccountName},
				Zone:             "checkpoint.example.com",
				Type:             v1alpha1.AccessStandaloneApplicationTypeBookmark,
				Application:      v1alpha1.AccessApplicationSettings{Name: "flareway/cluster-uid/tenant/revoked-sa"},
				ManagementPolicy: v1alpha1.ManagementPolicyManaged,
			},
			Status: v1alpha1.AccessStandaloneApplicationStatus{ApplicationID: sa.Application.ID, ZoneID: "zone-checkpoint"},
		},
	}
	fixture := newDNSProbeFixture(t, dnsProbeConfig{objects: objs})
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

	targets := []TargetDescriptor{
		{Kind: "AccessApplication", Grade: freshness.GradeAuthz, SweepFunc: sweepAccessApplications},
		{Kind: "AccessStandaloneApplication", Grade: freshness.GradeAuthz, SweepFunc: sweepAccessStandaloneApplications},
		{Kind: "AccessGroup", Grade: freshness.GradeAuthz, SweepFunc: sweepAccessGroups},
		{Kind: "ServiceToken", Grade: freshness.GradeAuthz, SweepFunc: sweepServiceTokens},
	}
	for _, target := range targets {
		if _, result, err := sweeper.RunTargetOnce(ctx, target); err != nil || result != observability.SweepResultOK {
			t.Fatalf("%s RunTargetOnce() = (%q, %v), want ok (nil)", target.Kind, result, err)
		}
	}
	for _, entry := range stub.Journal() {
		if strings.Contains(entry.Path, "zone-ungranted") {
			t.Fatalf("Access sweeper queried ungranted zone path %s", entry.Path)
		}
	}
	if !slices.ContainsFunc(stub.Journal(), func(entry cfstub.Call) bool {
		return strings.Contains(entry.Path, "/zones/zone-checkpoint/access/apps")
	}) {
		t.Fatal("expected checkpointed zone-checkpoint to still be queried")
	}
}

func TestAccountSweeperZonesSingleflightAnd429Cooldown(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	stub := cfstub.New(t)
	stub.State.AddZone(cfstub.Zone{ID: "z-1", Name: "example.com", AccountID: "account-1"})

	fixture := newDNSProbeFixture(t, dnsProbeConfig{objects: []client.Object{probeAccount([]string{"*"})}})
	now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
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
	sweeper.now = func() time.Time { return now }

	var wg sync.WaitGroup
	errs := make(chan error, 5)
	for range 5 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := sweeper.zones(ctx)
			errs <- err
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatalf("concurrent zones() call failed: %v", err)
		}
	}
	zoneCalls := 0
	for _, entry := range stub.Journal() {
		if entry.Method == http.MethodGet && strings.Contains(entry.Path, "/zones") {
			zoneCalls++
		}
	}
	if zoneCalls != 1 {
		t.Fatalf("concurrent ListZones count = %d, want 1 (singleflight); journal=%#v", zoneCalls, stub.Journal())
	}

	// Trigger HTTP 429 on ListTunnels and verify runTarget pauses passes until cooldown elapses.
	tunnelTarget := TargetDescriptor{Kind: "CloudflareTunnel", Grade: freshness.GradeTraffic, SweepFunc: sweepCloudflareTunnels}
	stub.Fault(http.MethodGet, `^/accounts/account-1/cfd_tunnel$`, cfstub.Fault{Status: http.StatusTooManyRequests, Times: 1})
	sweeper.runTarget(ctx, tunnelTarget)
	after429Count := len(stub.Journal())

	now = now.Add(10 * time.Second)
	sweeper.runTarget(ctx, tunnelTarget)
	if len(stub.Journal()) != after429Count {
		t.Fatalf("runTarget fired %d HTTP call(s) during active 429 cooldown", len(stub.Journal())-after429Count)
	}

	now = now.Add(10 * time.Second)
	sweeper.runTarget(ctx, tunnelTarget)
	if len(stub.Journal()) == after429Count {
		t.Fatal("runTarget stayed skipped after 429 cooldown expired")
	}
}

func TestSiblingAccountsDoNotReportFalseOrphans(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	stub := cfstub.New(t)
	factory := flarecloudflare.NewFactory(logr.Discard(), flarecloudflare.WithBaseURL(stub.URL), flarecloudflare.WithRequestOptions(option.WithMaxRetries(0)))
	api := factory.Client("token", "account-1")

	createdTunnel, err := api.CreateTunnel(ctx, "cluster-uid-ns-b-sibling-tunnel")
	if err != nil {
		t.Fatalf("CreateTunnel: %v", err)
	}
	createdPolicy, err := api.CreateAccessPolicy(ctx, flarecloudflare.AccessPolicyInput{
		Name: "flareway/cluster-uid/ns-b/sibling-pol", Decision: "Allow",
	})
	if err != nil {
		t.Fatalf("CreateAccessPolicy: %v", err)
	}
	createdVNet, err := api.CreateVirtualNetwork(ctx, flarecloudflare.VirtualNetworkInput{
		Name: "sibling-vnet", Comment: "flareway cluster-uid/ns-b/sibling-vnet",
	})
	if err != nil {
		t.Fatalf("CreateVirtualNetwork: %v", err)
	}

	scheme := runtime.NewScheme()
	_ = clientgoscheme.AddToScheme(scheme)
	_ = v1alpha1.AddToScheme(scheme)
	kube := fakeclient.NewClientBuilder().WithScheme(scheme).WithObjects(
		&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "kube-system", UID: "cluster-uid"}},
		&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: probeOperatorNamespace}},
		&v1alpha1.CloudflareAccount{
			ObjectMeta: metav1.ObjectMeta{Name: "acct-a"},
			Spec:       v1alpha1.CloudflareAccountSpec{AccountID: "account-1"},
		},
		&v1alpha1.CloudflareAccount{
			ObjectMeta: metav1.ObjectMeta{Name: "acct-b"},
			Spec:       v1alpha1.CloudflareAccountSpec{AccountID: "account-1"},
		},
		&v1alpha1.CloudflareTunnel{
			ObjectMeta: metav1.ObjectMeta{Namespace: "ns-b", Name: "sibling-tunnel"},
			Spec: v1alpha1.CloudflareTunnelSpec{
				AccountRef: corev1.LocalObjectReference{Name: "acct-b"},
			},
			Status: v1alpha1.CloudflareTunnelStatus{TunnelID: createdTunnel.ID},
		},
		&v1alpha1.AccessPolicy{
			ObjectMeta: metav1.ObjectMeta{Namespace: "ns-b", Name: "sibling-pol"},
			Spec: v1alpha1.AccessPolicySpec{
				AccountRef: corev1.LocalObjectReference{Name: "acct-b"},
				Name:       "sibling-pol",
				Decision:   "allow",
			},
			Status: v1alpha1.AccessPolicyStatus{PolicyID: createdPolicy.ID},
		},
		&v1alpha1.VirtualNetwork{
			ObjectMeta: metav1.ObjectMeta{Namespace: "ns-b", Name: "sibling-vnet"},
			Spec: v1alpha1.VirtualNetworkSpec{
				AccountRef: corev1.LocalObjectReference{Name: "acct-b"},
				Name:       "sibling-vnet",
			},
			Status: v1alpha1.VirtualNetworkStatus{VirtualNetworkID: createdVNet.ID},
		},
	).Build()

	sweeper := NewAccountSweeper(AccountSweeperOptions{
		AccountName:       "acct-a",
		AccountID:         "account-1",
		Token:             "token",
		Factory:           factory,
		Client:            kube,
		APIReader:         kube,
		OperatorNamespace: probeOperatorNamespace,
		RateLimit:         1e9,
		RateBurst:         1,
		Logger:            logr.Discard(),
	})

	for _, target := range []TargetDescriptor{
		{Kind: "CloudflareTunnel", Grade: freshness.GradeTraffic, SweepFunc: sweepCloudflareTunnels},
		{Kind: "AccessPolicy", Grade: freshness.GradeAuthz, SweepFunc: sweepAccessPolicies},
		{Kind: "VirtualNetwork", Grade: freshness.GradeAuthz, SweepFunc: sweepVirtualNetworks},
	} {
		items, result, err := sweeper.RunTargetOnce(ctx, target)
		if err != nil || result != observability.SweepResultOK {
			t.Fatalf("%s RunTargetOnce() = (%#v, %q, %v), want ok", target.Kind, items, result, err)
		}
		if len(items) != 0 {
			t.Fatalf("%s reported false drift across sibling CloudflareAccount CR: %s", target.Kind, fmt.Sprintf("%#v", items))
		}
	}
}

func TestConcurrentSuccessDoesNotClearNewer429CooldownAndSiblingsShareCooldown(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	sharedCooldown := newSweepCooldown()
	now := time.Date(2026, 12, 10, 14, 0, 0, 0, time.UTC)

	siblingCalls := 0
	swA := NewAccountSweeper(AccountSweeperOptions{
		AccountName: "acct-a", AccountID: "account-1", Cooldown: sharedCooldown, Logger: logr.Discard(),
	})
	swA.now = func() time.Time { return now }
	swB := NewAccountSweeper(AccountSweeperOptions{
		AccountName: "acct-b", AccountID: "account-1", Cooldown: sharedCooldown, Logger: logr.Discard(),
	})
	swB.now = func() time.Time { return now }

	started := make(chan struct{})
	release := make(chan struct{})
	done := make(chan string, 1)
	go func() {
		_, result, _ := swA.RunTargetOnce(ctx, TargetDescriptor{
			Kind:  "DNSRecord",
			Grade: freshness.GradeTraffic,
			SweepFunc: func(context.Context, *AccountSweeper) ([]DriftItem, error) {
				close(started)
				<-release
				return []DriftItem{}, nil
			},
		})
		done <- result
	}()

	<-started
	_, result429, _ := swA.RunTargetOnce(ctx, TargetDescriptor{
		Kind:  "AccessApplication",
		Grade: freshness.GradeAuthz,
		SweepFunc: func(context.Context, *AccountSweeper) ([]DriftItem, error) {
			return nil, listFailure(&cloudflaresdk.Error{StatusCode: http.StatusTooManyRequests})
		},
	})
	if result429 != observability.SweepResultPartial {
		t.Fatalf("result429 = %q, want partial", result429)
	}
	close(release)
	if okResult := <-done; okResult != observability.SweepResultOK {
		t.Fatalf("older concurrent pass result = %q, want ok", okResult)
	}
	if !swA.rateLimitActive() {
		t.Fatal("older concurrent OK pass cleared newer 429 cooldown")
	}

	// Sibling sweeper for the same Cloudflare account ID must honor the shared cooldown.
	swB.runTarget(ctx, TargetDescriptor{
		Kind:  "CloudflareTunnel",
		Grade: freshness.GradeTraffic,
		SweepFunc: func(context.Context, *AccountSweeper) ([]DriftItem, error) {
			siblingCalls++
			return []DriftItem{}, nil
		},
	})
	if siblingCalls != 0 {
		t.Fatalf("sibling runTarget executed %d call(s) while shared 429 cooldown was active", siblingCalls)
	}
}
