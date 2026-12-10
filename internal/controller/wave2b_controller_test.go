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
	"slices"
	"testing"

	"github.com/google/go-cmp/cmp"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	v1alpha1 "github.com/isac322/flareway/api/v1alpha1"
	flarecloudflare "github.com/isac322/flareway/internal/cloudflare"
	"github.com/isac322/flareway/internal/gatewayapi"
)

func TestWave2BDeviceProfileAtomicSplitTunnelSwitch(t *testing.T) {
	t.Parallel()

	ref := flarecloudflare.DeviceProfileRef{Kind: flarecloudflare.DeviceProfileKindDefault, ID: "default-id"}
	remoteFallback := []flarecloudflare.FallbackDomain{{Suffix: "corp.example"}}
	desiredFallback := []flarecloudflare.FallbackDomain{{Suffix: "corp.example"}}

	t.Run("Exclude to Include omits destructive empty pre-clear PUT", func(t *testing.T) {
		fake := newFakeDeviceProfileCloudflare()
		desired := aggregatedDeviceProfile{
			include:  []flarecloudflare.SplitTunnelEntry{{Host: "app.example.com", Description: "application"}},
			fallback: desiredFallback,
		}
		err := syncDeviceProfile(
			context.Background(),
			fake,
			ref,
			v1alpha1.DeviceProfileSplitTunnelModeInclude,
			flarecloudflare.DeviceProfileInput{},
			nil,
			[]flarecloudflare.SplitTunnelEntry{{Address: "192.0.2.0/24"}},
			remoteFallback,
			desired,
			v1alpha1.DeviceProfileWouldApplyStatus{},
		)
		if err != nil {
			t.Fatalf("syncDeviceProfile error: %v", err)
		}
		if diff := cmp.Diff([]string{"ReplaceInclude"}, fake.callsSnapshot()); diff != "" {
			t.Fatalf("unexpected API calls (-want +got):\n%s", diff)
		}
		if len(fake.exclude[deviceProfileRefKey(ref)]) != 0 {
			t.Fatalf("exclude list should be cleared atomically, got %#v", fake.exclude[deviceProfileRefKey(ref)])
		}
	})

	t.Run("Include to Exclude omits destructive empty pre-clear PUT", func(t *testing.T) {
		fake := newFakeDeviceProfileCloudflare()
		desired := aggregatedDeviceProfile{
			exclude:  []flarecloudflare.SplitTunnelEntry{{Address: "10.0.0.0/8", Description: "private"}},
			fallback: desiredFallback,
		}
		err := syncDeviceProfile(
			context.Background(),
			fake,
			ref,
			v1alpha1.DeviceProfileSplitTunnelModeExclude,
			flarecloudflare.DeviceProfileInput{},
			[]flarecloudflare.SplitTunnelEntry{{Host: "old.example.com"}},
			nil,
			remoteFallback,
			desired,
			v1alpha1.DeviceProfileWouldApplyStatus{},
		)
		if err != nil {
			t.Fatalf("syncDeviceProfile error: %v", err)
		}
		if diff := cmp.Diff([]string{"ReplaceExclude"}, fake.callsSnapshot()); diff != "" {
			t.Fatalf("unexpected API calls (-want +got):\n%s", diff)
		}
		if len(fake.include[deviceProfileRefKey(ref)]) != 0 {
			t.Fatalf("include list should be cleared atomically, got %#v", fake.include[deviceProfileRefKey(ref)])
		}
	})
}

func TestWave2BDNSSettingsClearAndSubzoneTakeover(t *testing.T) {
	t.Parallel()

	const (
		parentZone  = "zone-parent"
		subZone     = "zone-sub"
		clusterID   = "cluster"
		gatewayName = "gw"
		tunnelID    = "tunnel-1"
		hostname    = "app.sub.example.com"
	)

	t.Run("I4A-5 dnsSettingsEqual detects cleared or toggled settings", func(t *testing.T) {
		obsIPv4 := &flarecloudflare.DNSRecordSettings{IPv4Only: new(true)}
		obsIPv6 := &flarecloudflare.DNSRecordSettings{IPv6Only: new(true)}
		if dnsSettingsEqual(obsIPv4, nil) {
			t.Fatal("clearing spec.dns.settings (nil) with remote ipv4Only=true should report drift")
		}
		if dnsSettingsEqual(obsIPv4, obsIPv6) {
			t.Fatal("toggling ipv4Only -> ipv6Only should report drift")
		}
		if !dnsSettingsEqual(&flarecloudflare.DNSRecordSettings{IPv4Only: new(false), IPv6Only: new(false)}, nil) {
			t.Fatal("remote false flags vs nil desired settings should match")
		}
	})

	t.Run("I4A-6 subzone takeover creates new record before deleting old zone record", func(t *testing.T) {
		cf := newFakeTunnelCloudflareFactory()
		tunnel := dnsParityTunnel(true, 1, false, false)
		tunnel.Spec.DNS.Settings = nil
		owner := flarecloudflare.DNSRecordComment(clusterID, tunnel.Namespace, gatewayName)
		oldRecord := RemoteDNSRecord{
			ID: "old-rec", Name: hostname, Type: "CNAME",
			Content: tunnelCNAMETarget(tunnelID), Comment: owner, TTL: 1, Proxied: true,
		}
		cf.PutDNS(parentZone, oldRecord)
		tunnel.Status.DNSRecords = []v1alpha1.CloudflareTunnelDNSRecordStatus{
			dnsRecordStatus(parentZone, oldRecord),
		}

		status, conflict, err := new(CloudflareTunnelReconciler).ensureDNS(
			context.Background(), cf, tunnel, gatewayName, clusterID, tunnelID,
			[]publicHostname{{Hostname: hostname, ZoneID: subZone}},
		)
		if err != nil || conflict != "" {
			t.Fatalf("ensureDNS subzone takeover failed: status=%#v conflict=%q err=%v", status, conflict, err)
		}
		if cf.HasDNSRecord(parentZone, "old-rec") {
			t.Fatal("stale parent-zone record was not deleted after subzone creation")
		}
		if len(status) != 1 || status[0].ZoneID != subZone || status[0].Hostname != hostname {
			t.Fatalf("resulting status = %#v, want single record in %s", status, subZone)
		}
		calls := cf.Calls()
		createIdx := slices.Index(calls, "CreateCNAME")
		deleteIdx := slices.Index(calls, "DeleteDNSRecord")
		if createIdx < 0 || deleteIdx < 0 || createIdx > deleteIdx {
			t.Fatalf("expected CreateCNAME before DeleteDNSRecord, got calls=%v", calls)
		}
	})

	t.Run("I4A-6 failed new-zone creation preserves previous zone record", func(t *testing.T) {
		cf := newFakeTunnelCloudflareFactory()
		tunnel := dnsParityTunnel(true, 1, false, false)
		tunnel.Spec.DNS.Settings = nil
		owner := flarecloudflare.DNSRecordComment(clusterID, tunnel.Namespace, gatewayName)
		oldRecord := RemoteDNSRecord{
			ID: "old-rec", Name: hostname, Type: "CNAME",
			Content: tunnelCNAMETarget(tunnelID), Comment: owner, TTL: 1, Proxied: true,
		}
		cf.PutDNS(parentZone, oldRecord)
		tunnel.Status.DNSRecords = []v1alpha1.CloudflareTunnelDNSRecordStatus{
			dnsRecordStatus(parentZone, oldRecord),
		}
		cf.fail["CreateCNAME"] = errors.New("simulated create failure")

		_, _, err := new(CloudflareTunnelReconciler).ensureDNS(
			context.Background(), cf, tunnel, gatewayName, clusterID, tunnelID,
			[]publicHostname{{Hostname: hostname, ZoneID: subZone}},
		)
		if err == nil {
			t.Fatal("expected ensureDNS error when new-zone CreateCNAME fails")
		}
		if !cf.HasDNSRecord(parentZone, "old-rec") {
			t.Fatal("previous zone record was deleted even though CreateCNAME failed")
		}
	})

	t.Run("I4A-6 subzone conflict preserves previous owned parent-zone record", func(t *testing.T) {
		cf := newFakeTunnelCloudflareFactory()
		tunnel := dnsParityTunnel(true, 1, false, false)
		tunnel.Spec.DNS.Settings = nil
		owner := flarecloudflare.DNSRecordComment(clusterID, tunnel.Namespace, gatewayName)
		oldRecord := RemoteDNSRecord{
			ID: "old-rec", Name: hostname, Type: "CNAME",
			Content: tunnelCNAMETarget(tunnelID), Comment: owner, TTL: 1, Proxied: true,
		}
		cf.PutDNS(parentZone, oldRecord)
		cf.PutDNS(subZone, RemoteDNSRecord{
			ID: "foreign-rec", Name: hostname, Type: "CNAME",
			Content: "other.example.com", Comment: "terraform",
		})
		tunnel.Status.DNSRecords = []v1alpha1.CloudflareTunnelDNSRecordStatus{
			dnsRecordStatus(parentZone, oldRecord),
		}

		status, conflict, err := new(CloudflareTunnelReconciler).ensureDNS(
			context.Background(), cf, tunnel, gatewayName, clusterID, tunnelID,
			[]publicHostname{{Hostname: hostname, ZoneID: subZone}},
		)
		if err != nil {
			t.Fatalf("ensureDNS returned unexpected error: %v", err)
		}
		if conflict == "" {
			t.Fatal("expected DNS conflict string when subzone holds foreign record")
		}
		if !cf.HasDNSRecord(parentZone, "old-rec") {
			t.Fatal("previous owned parent-zone record was deleted despite subzone conflict")
		}
		var sawSubConflict, sawParentPreserved bool
		for _, rec := range status {
			if rec.ZoneID == subZone && rec.State == dnsRecordStateConflict {
				sawSubConflict = true
			}
			if rec.ZoneID == parentZone && rec.RecordID == "old-rec" {
				sawParentPreserved = true
			}
		}
		if !sawSubConflict || !sawParentPreserved {
			t.Fatalf("expected both subzone conflict and preserved parent checkpoint, got %#v", status)
		}
	})
}

func TestWave2BAccessAndZeroTrustDriftConvergence(t *testing.T) {
	t.Parallel()

	t.Run("SelfHosted Worker omits synthetic invalid domain", func(t *testing.T) {
		app := &v1alpha1.AccessApplication{
			ObjectMeta: metav1.ObjectMeta{Name: "worker-app", Namespace: "tenant"},
			Spec: v1alpha1.AccessApplicationSpec{
				Type: v1alpha1.AccessApplicationTypeSelfHosted,
			},
		}
		destinations := []gatewayapi.AccessDestination{{
			Type:     v1alpha1.AccessApplicationDestinationWorker,
			WorkerID: "worker-1",
		}}
		input := remoteApplicationInput(app, destinations, nil, nil, nil, nil, "owner:tenant/worker-app")
		if input.Domain != "" {
			t.Fatalf("SelfHosted+Worker synthesized Domain=%q, want empty string", input.Domain)
		}
	})

	t.Run("AccessCustomPage default ContractVersion converges with remote 1", func(t *testing.T) {
		desired := flarecloudflare.AccessCustomPageInput{Name: "page", Type: "forbidden", HTML: "<p>x</p>"}
		observed := flarecloudflare.AccessCustomPage{Name: "page", Type: "forbidden", HTML: "<p>x</p>", ContractVersion: 1}
		if diff := accessCustomPageDrift(desired, observed); len(diff) != 0 {
			t.Fatalf("expected no drift when desired.ContractVersion is nil and remote is 1, got %v", diff)
		}
		observed.ContractVersion = 2
		if diff := accessCustomPageDrift(desired, observed); !slices.Equal(diff, []string{"contractVersion"}) {
			t.Fatalf("expected contractVersion drift for remote 2, got %v", diff)
		}
	})

	t.Run("DevicePostureRule converges on 5m default schedule and reordered Match", func(t *testing.T) {
		input := flarecloudflare.DevicePostureRuleInput{
			Name: "posture",
			Type: v1alpha1.DevicePostureRuleTypeFile,
			Match: []v1alpha1.DevicePostureMatch{
				{Platform: v1alpha1.DevicePosturePlatformMac},
				{Platform: v1alpha1.DevicePosturePlatformWindows},
			},
		}
		remote := flarecloudflare.DevicePostureRule{
			Name:     "posture",
			Type:     v1alpha1.DevicePostureRuleTypeFile,
			Schedule: "5m",
			Match: []v1alpha1.DevicePostureMatch{
				{Platform: v1alpha1.DevicePosturePlatformWindows},
				{Platform: v1alpha1.DevicePosturePlatformMac},
			},
		}
		if !devicePostureRuleMatches(input, remote) {
			t.Fatal("expected DevicePostureRule with default 5m schedule and reordered Match to match")
		}
	})

	t.Run("ZeroTrustGatewayPolicy converges partial RuleSettings and detects clears", func(t *testing.T) {
		input := flarecloudflare.GatewayRuleInput{
			Name:         "gw-rule",
			Action:       "block",
			Filters:      []flarecloudflare.GatewayRuleFilter{flarecloudflare.GatewayRuleFilterDNS},
			Traffic:      `any(dns.domains[*] == "bad.example")`,
			RuleSettings: &flarecloudflare.GatewayRuleSettings{BlockPageEnabled: new(true)},
		}
		remote := flarecloudflare.GatewayRule{
			Name:    "gw-rule",
			Action:  "block",
			Filters: []flarecloudflare.GatewayRuleFilter{flarecloudflare.GatewayRuleFilterDNS},
			Traffic: `any(dns.domains[*] == "bad.example")`,
			RuleSettings: flarecloudflare.GatewayRuleSettings{
				BlockPageEnabled:           new(true),
				IgnoreCNAMECategoryMatches: new(false),
				OverrideHost:               new(""),
				OverrideIPs:                &[]string{},
			},
		}
		if !gatewayRuleMatchesInput(remote, input) {
			t.Fatal("expected partial RuleSettings vs explicit zero remote defaults to converge")
		}
		remote.Identity = "stale-identity"
		if gatewayRuleMatchesInput(remote, input) {
			t.Fatal("clearing Identity did not trigger drift")
		}
	})

	t.Run("ZeroTrustOrganization detects stale CustomPages when spec.customPages is nil", func(t *testing.T) {
		diff := organizationCustomPagesDiff(nil, flarecloudflare.OrganizationCustomPages{Forbidden: "page-1"})
		if diff == nil || diff.Forbidden == nil || *diff.Forbidden != "" {
			t.Fatalf("expected cleared forbidden custom page diff, got %#v", diff)
		}
		if diff := organizationCustomPagesDiff(nil, flarecloudflare.OrganizationCustomPages{}); diff != nil {
			t.Fatalf("expected nil diff when both nil/empty, got %#v", diff)
		}
	})
}
