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
	"crypto/sha256"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	ginkgo "github.com/onsi/ginkgo/v2"
	gomega "github.com/onsi/gomega"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	fakeclient "sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	v1alpha1 "github.com/isac322/flareway/api/v1alpha1"
	"github.com/isac322/flareway/internal/authz"
	flarecloudflare "github.com/isac322/flareway/internal/cloudflare"
	statusutil "github.com/isac322/flareway/internal/gatewayapi/status"
)

func TestNormalizeSplitCandidatesDeterministic(t *testing.T) {
	cidr := "10.96.7.9/12"
	hostUpper := "APP.EXAMPLE.COM."
	hostLower := "app.example.com"
	input := []splitCandidate{
		{entry: v1alpha1.DeviceProfileSplitTunnelEntry{Host: &hostUpper, Description: "derived"}, provenance: "HostnameRoute/zeta/route", priority: 1},
		{entry: v1alpha1.DeviceProfileSplitTunnelEntry{Address: &cidr, Description: "network"}, provenance: "NetworkRoute/zeta/route", priority: 1},
		{entry: v1alpha1.DeviceProfileSplitTunnelEntry{Host: &hostLower, Description: "static"}, provenance: "spec.splitTunnel.static", priority: 0},
	}
	wantApplied, wantRemote, err := normalizeSplitCandidates(input)
	if err != nil {
		t.Fatal(err)
	}
	for _, permutation := range [][]splitCandidate{
		{input[2], input[0], input[1]},
		{input[1], input[2], input[0]},
	} {
		gotApplied, gotRemote, err := normalizeSplitCandidates(permutation)
		if err != nil {
			t.Fatal(err)
		}
		if diff := cmp.Diff(wantApplied, gotApplied); diff != "" {
			t.Fatalf("applied aggregate depends on input order (-want +got):\n%s", diff)
		}
		if diff := cmp.Diff(wantRemote, gotRemote); diff != "" {
			t.Fatalf("remote payload depends on input order (-want +got):\n%s", diff)
		}
	}
	if len(wantApplied) != 2 || wantApplied[0].Entry.Address == nil || *wantApplied[0].Entry.Address != "10.96.0.0/12" {
		t.Fatalf("CIDR was not masked and sorted first: %#v", wantApplied)
	}
	if wantApplied[1].Entry.Host == nil || *wantApplied[1].Entry.Host != "app.example.com" || wantApplied[1].Entry.Description != "static" {
		t.Fatalf("hostname was not normalized with static description precedence: %#v", wantApplied[1])
	}
	wantProvenance := []string{"HostnameRoute/zeta/route", "spec.splitTunnel.static"}
	if diff := cmp.Diff(wantProvenance, wantApplied[1].Provenance); diff != "" {
		t.Fatalf("provenance mismatch (-want +got):\n%s", diff)
	}
}

func TestAggregateRejectsMoreThanOneThousandEntries(t *testing.T) {
	entries := make([]v1alpha1.DeviceProfileSplitTunnelEntry, deviceProfileEntryLimit+1)
	for index := range entries {
		host := fmt.Sprintf("host-%04d.example.com", index)
		entries[index].Host = &host
	}
	profile := &v1alpha1.DeviceProfile{Spec: v1alpha1.DeviceProfileSpec{SplitTunnel: v1alpha1.DeviceProfileSplitTunnel{Mode: v1alpha1.DeviceProfileSplitTunnelModeInclude, Static: entries}}}
	_, err := (&DeviceProfileReconciler{}).aggregate(context.Background(), profile, &v1alpha1.CloudflareAccount{}, &corev1.Namespace{})
	if err == nil || err.Error() != "split-tunnel aggregate has 1001 entries; maximum is 1000" {
		t.Fatalf("expected aggregate limit error, got %v", err)
	}
}

func deviceProfileAggregateScheme(t *testing.T) *runtime.Scheme {
	t.Helper()
	scheme := runtime.NewScheme()
	if err := corev1.AddToScheme(scheme); err != nil {
		t.Fatalf("add corev1 to scheme: %v", err)
	}
	if err := v1alpha1.AddToScheme(scheme); err != nil {
		t.Fatalf("add flareway v1alpha1 to scheme: %v", err)
	}
	return scheme
}

func deviceProfileAggregateAccount() *v1alpha1.CloudflareAccount {
	return &v1alpha1.CloudflareAccount{
		ObjectMeta: metav1.ObjectMeta{Name: "account"},
		Spec: v1alpha1.CloudflareAccountSpec{
			AccountID: "0123456789abcdef0123456789abcdef",
			Grants: []v1alpha1.CloudflareAccountGrant{{
				NamespaceSelector: metav1.LabelSelector{MatchLabels: map[string]string{"tenant": "true"}},
				Exposures:         []v1alpha1.Exposure{v1alpha1.ExposurePrivate},
				PlatformObjects:   v1alpha1.GrantPermissionAllowed,
				Hostnames:         []string{"*.example.com"},
				PrivateRoutes: &v1alpha1.CloudflarePrivateRouteGrant{
					NetworkRouteSelector:  &metav1.LabelSelector{},
					HostnameRouteSelector: &metav1.LabelSelector{},
				},
			}},
		},
	}
}

func deviceProfileAggregateProfile(account *v1alpha1.CloudflareAccount, sources v1alpha1.DeviceProfileRouteSources) *v1alpha1.DeviceProfile {
	return &v1alpha1.DeviceProfile{
		ObjectMeta: metav1.ObjectMeta{Name: "profile", Namespace: "tenant"},
		Spec: v1alpha1.DeviceProfileSpec{
			AccountRef:       corev1.LocalObjectReference{Name: account.Name},
			Profile:          v1alpha1.DeviceProfileTarget{Kind: v1alpha1.DeviceProfileKindDefault},
			SplitTunnel:      v1alpha1.DeviceProfileSplitTunnel{Mode: v1alpha1.DeviceProfileSplitTunnelModeInclude, RouteSources: sources},
			ManagementPolicy: v1alpha1.ManagementPolicyManaged,
		},
	}
}

// A NetworkRoute whose spec was edited but not yet reconciled must keep
// contributing its last applied CIDR so existing WARP traffic is preserved
// while the new generation is pending.
func TestAggregatePreservesAppliedNetworkRouteDuringPendingGeneration(t *testing.T) {
	ctx := context.Background()
	scheme := deviceProfileAggregateScheme(t)
	account := deviceProfileAggregateAccount()
	namespace := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "tenant", Labels: map[string]string{"tenant": "true"}}}

	pending := &v1alpha1.NetworkRoute{
		ObjectMeta: metav1.ObjectMeta{Name: "pending", Namespace: "tenant", Generation: 2},
		Spec: v1alpha1.NetworkRouteSpec{
			AccountRef: corev1.LocalObjectReference{Name: account.Name},
			Network:    "10.20.0.0/16",
		},
		Status: v1alpha1.NetworkRouteStatus{
			RouteID: "route-pending",
			Applied: v1alpha1.NetworkRouteAppliedStatus{Network: "10.10.0.0/16", ObservedGeneration: 1},
			Conditions: []metav1.Condition{{
				Type:               v1alpha1.PrivateNetworkConditionAccepted,
				Status:             metav1.ConditionTrue,
				Reason:             "Ready",
				ObservedGeneration: 1,
				LastTransitionTime: metav1.Now(),
			}},
		},
	}
	unapplied := &v1alpha1.NetworkRoute{
		ObjectMeta: metav1.ObjectMeta{Name: "unapplied", Namespace: "tenant", Generation: 1},
		Spec: v1alpha1.NetworkRouteSpec{
			AccountRef: corev1.LocalObjectReference{Name: account.Name},
			Network:    "10.30.0.0/16",
		},
		Status: v1alpha1.NetworkRouteStatus{
			Conditions: []metav1.Condition{{
				Type:               v1alpha1.PrivateNetworkConditionAccepted,
				Status:             metav1.ConditionTrue,
				Reason:             "Ready",
				ObservedGeneration: 1,
				LastTransitionTime: metav1.Now(),
			}},
		},
	}

	kube := fakeclient.NewClientBuilder().WithScheme(scheme).WithObjects(namespace, account, pending, unapplied).Build()
	profile := deviceProfileAggregateProfile(account, v1alpha1.DeviceProfileRouteSources{NetworkRoutes: &v1alpha1.DeviceProfileRouteSelector{}})

	desired, err := (&DeviceProfileReconciler{Client: kube}).aggregate(ctx, profile, account, namespace)
	if err != nil {
		t.Fatalf("aggregate: %v", err)
	}
	addresses := make([]string, 0, len(desired.include))
	for _, entry := range desired.include {
		addresses = append(addresses, entry.Address)
	}
	if !slices.Contains(addresses, "10.10.0.0/16") {
		t.Fatalf("applied CIDR was dropped while the new generation is pending: %#v", addresses)
	}
	if slices.Contains(addresses, "10.20.0.0/16") {
		t.Fatalf("un-applied generation 2 CIDR leaked into the include list: %#v", addresses)
	}
	if slices.Contains(addresses, "10.30.0.0/16") {
		t.Fatalf("route without an applied network contributed its spec CIDR: %#v", addresses)
	}
}

// A HostnameRoute whose spec was edited must keep contributing its last
// applied hostname, preserving the wildcard form that the observed remote
// hostname loses.
func TestAggregatePreservesAppliedHostnameRouteWildcard(t *testing.T) {
	ctx := context.Background()
	scheme := deviceProfileAggregateScheme(t)
	account := deviceProfileAggregateAccount()
	namespace := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "tenant", Labels: map[string]string{"tenant": "true"}}}

	route := &v1alpha1.HostnameRoute{
		ObjectMeta: metav1.ObjectMeta{Name: "route", Namespace: "tenant", Generation: 2},
		Spec: v1alpha1.HostnameRouteSpec{
			AccountRef: corev1.LocalObjectReference{Name: account.Name},
			Hostname:   "*.new.example.com",
		},
		Status: v1alpha1.HostnameRouteStatus{
			RouteID:  "route-1",
			Hostname: "example.com",
			Applied:  v1alpha1.HostnameRouteAppliedStatus{Hostname: "*.example.com", ObservedGeneration: 1},
			Conditions: []metav1.Condition{{
				Type:               v1alpha1.PrivateNetworkConditionAccepted,
				Status:             metav1.ConditionTrue,
				Reason:             "Ready",
				ObservedGeneration: 1,
				LastTransitionTime: metav1.Now(),
			}},
		},
	}

	kube := fakeclient.NewClientBuilder().WithScheme(scheme).WithObjects(namespace, account, route).Build()
	profile := deviceProfileAggregateProfile(account, v1alpha1.DeviceProfileRouteSources{HostnameRoutes: &v1alpha1.DeviceProfileRouteSelector{}})

	desired, err := (&DeviceProfileReconciler{Client: kube}).aggregate(ctx, profile, account, namespace)
	if err != nil {
		t.Fatalf("aggregate: %v", err)
	}
	hosts := make([]string, 0, len(desired.include))
	for _, entry := range desired.include {
		hosts = append(hosts, entry.Host)
	}
	if !slices.Contains(hosts, "*.example.com") {
		t.Fatalf("applied wildcard hostname was dropped while the new generation is pending: %#v", hosts)
	}
	if slices.Contains(hosts, "*.new.example.com") {
		t.Fatalf("un-applied generation 2 hostname leaked into the include list: %#v", hosts)
	}
	if slices.Contains(hosts, "example.com") {
		t.Fatalf("normalized observed hostname replaced the applied wildcard: %#v", hosts)
	}
}

func TestAggregateSecurityDenylistPreservesAppliedRoutesAndRejectsRevoked(t *testing.T) {
	ctx := context.Background()
	scheme := deviceProfileAggregateScheme(t)
	account := deviceProfileAggregateAccount()
	account.Spec.Grants[0].Exposures = []v1alpha1.Exposure{v1alpha1.ExposurePrivate, v1alpha1.ExposurePublic}
	namespace := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "tenant", Labels: map[string]string{"tenant": "true"}}}

	keptNet := &v1alpha1.NetworkRoute{
		ObjectMeta: metav1.ObjectMeta{Name: "kept-net", Namespace: "tenant", Generation: 2},
		Spec:       v1alpha1.NetworkRouteSpec{AccountRef: corev1.LocalObjectReference{Name: account.Name}, Network: "10.99.0.0/16"},
		Status: v1alpha1.NetworkRouteStatus{
			RouteID: "nr-kept",
			Applied: v1alpha1.NetworkRouteAppliedStatus{Network: "10.10.0.0/16", ObservedGeneration: 1},
			Conditions: []metav1.Condition{{
				Type: v1alpha1.PrivateNetworkConditionAccepted, Status: metav1.ConditionFalse, Reason: "Invalid", ObservedGeneration: 2,
			}},
		},
	}
	deniedHost := &v1alpha1.HostnameRoute{
		ObjectMeta: metav1.ObjectMeta{Name: "denied-host", Namespace: "tenant", Generation: 2},
		Spec:       v1alpha1.HostnameRouteSpec{AccountRef: corev1.LocalObjectReference{Name: account.Name}, Hostname: "denied.example.com"},
		Status: v1alpha1.HostnameRouteStatus{
			RouteID: "hr-denied",
			Applied: v1alpha1.HostnameRouteAppliedStatus{Hostname: "denied.example.com", ObservedGeneration: 1},
			Conditions: []metav1.Condition{{
				Type: v1alpha1.PrivateNetworkConditionAccepted, Status: metav1.ConditionFalse, Reason: "RefNotPermitted", ObservedGeneration: 2,
			}},
		},
	}
	keptApp := &v1alpha1.AccessApplication{
		ObjectMeta: metav1.ObjectMeta{Name: "kept-app", Namespace: "tenant", Generation: 2},
		Spec:       v1alpha1.AccessApplicationSpec{AccountRef: corev1.LocalObjectReference{Name: account.Name}},
		Status: v1alpha1.AccessApplicationStatus{
			ApplicationID: "app-kept",
			Destinations:  []v1alpha1.AccessApplicationDestinationStatus{{Type: v1alpha1.AccessApplicationDestinationPublic, URI: "kept.example.com"}},
			Conditions: []metav1.Condition{{
				Type: "Accepted", Status: metav1.ConditionFalse, Reason: "Invalid", ObservedGeneration: 2,
			}},
		},
	}
	latchedApp := &v1alpha1.AccessApplication{
		ObjectMeta: metav1.ObjectMeta{
			Name: "latched-app", Namespace: "tenant", Generation: 1,
			Annotations: map[string]string{accessApplicationRevocationAnnotation: `{"claims":[]}`},
		},
		Spec: v1alpha1.AccessApplicationSpec{AccountRef: corev1.LocalObjectReference{Name: account.Name}},
		Status: v1alpha1.AccessApplicationStatus{
			ApplicationID: "app-latched",
			Destinations:  []v1alpha1.AccessApplicationDestinationStatus{{Type: v1alpha1.AccessApplicationDestinationPublic, URI: "latched.example.com"}},
			Conditions:    []metav1.Condition{{Type: "Accepted", Status: metav1.ConditionTrue, Reason: "Accepted", ObservedGeneration: 1}},
		},
	}
	revokedStatusApp := &v1alpha1.AccessApplication{
		ObjectMeta: metav1.ObjectMeta{Name: "revoked-status-app", Namespace: "tenant", Generation: 1},
		Spec:       v1alpha1.AccessApplicationSpec{AccountRef: corev1.LocalObjectReference{Name: account.Name}},
		Status: v1alpha1.AccessApplicationStatus{
			ApplicationID: "app-revoked",
			Destinations:  []v1alpha1.AccessApplicationDestinationStatus{{Type: v1alpha1.AccessApplicationDestinationPublic, URI: "revoked.example.com"}},
			Revocation:    &v1alpha1.AccessApplicationRevocationStatus{LatchDigest: "digest"},
			Conditions:    []metav1.Condition{{Type: "Accepted", Status: metav1.ConditionTrue, Reason: "Accepted", ObservedGeneration: 1}},
		},
	}

	missingTargetNet := &v1alpha1.NetworkRoute{
		ObjectMeta: metav1.ObjectMeta{Name: "missing-target-net", Namespace: "tenant", Generation: 2},
		Spec:       v1alpha1.NetworkRouteSpec{AccountRef: corev1.LocalObjectReference{Name: account.Name}, Network: "10.88.0.0/16"},
		Status: v1alpha1.NetworkRouteStatus{
			RouteID: "nr-missing",
			Applied: v1alpha1.NetworkRouteAppliedStatus{Network: "10.88.0.0/16", ObservedGeneration: 1},
			Conditions: []metav1.Condition{{
				Type: v1alpha1.PrivateNetworkConditionAccepted, Status: metav1.ConditionFalse, Reason: "TargetNotFound", ObservedGeneration: 2,
			}},
		},
	}
	invalidAcctHost := &v1alpha1.HostnameRoute{
		ObjectMeta: metav1.ObjectMeta{Name: "invalid-acct-host", Namespace: "tenant", Generation: 2},
		Spec:       v1alpha1.HostnameRouteSpec{AccountRef: corev1.LocalObjectReference{Name: account.Name}, Hostname: "invalid-acct.example.com"},
		Status: v1alpha1.HostnameRouteStatus{
			RouteID: "hr-invalid-acct",
			Applied: v1alpha1.HostnameRouteAppliedStatus{Hostname: "invalid-acct.example.com", ObservedGeneration: 1},
			Conditions: []metav1.Condition{{
				Type: v1alpha1.PrivateNetworkConditionAccepted, Status: metav1.ConditionFalse, Reason: "InvalidAccountRef", ObservedGeneration: 2,
			}},
		},
	}

	kube := fakeclient.NewClientBuilder().WithScheme(scheme).WithObjects(namespace, account, keptNet, missingTargetNet, deniedHost, invalidAcctHost, keptApp, latchedApp, revokedStatusApp).Build()
	profile := deviceProfileAggregateProfile(account, v1alpha1.DeviceProfileRouteSources{
		NetworkRoutes:      &v1alpha1.DeviceProfileRouteSelector{},
		HostnameRoutes:     &v1alpha1.DeviceProfileRouteSelector{},
		AccessApplications: &v1alpha1.DeviceProfileAccessApplicationSource{},
	})

	desired, err := (&DeviceProfileReconciler{Client: kube}).aggregate(ctx, profile, account, namespace)
	if err != nil {
		t.Fatalf("aggregate: %v", err)
	}
	var addrs, hosts []string
	for _, entry := range desired.include {
		if entry.Address != "" {
			addrs = append(addrs, entry.Address)
		}
		if entry.Host != "" {
			hosts = append(hosts, entry.Host)
		}
	}
	if !slices.Contains(addrs, "10.10.0.0/16") {
		t.Fatalf("expected Invalid gen-2 NetworkRoute LKG preserved, got %v", addrs)
	}
	if slices.Contains(addrs, "10.88.0.0/16") {
		t.Fatalf("TargetNotFound NetworkRoute leaked into split tunnel: %v", addrs)
	}
	if !slices.Contains(hosts, "kept.example.com") {
		t.Fatalf("expected Invalid gen-2 AccessApplication LKG preserved, got %v", hosts)
	}
	for _, forbidden := range []string{"denied.example.com", "invalid-acct.example.com", "latched.example.com", "revoked.example.com"} {
		if slices.Contains(hosts, forbidden) {
			t.Fatalf("security-rejected/revoked host %q leaked into split tunnel: %v", forbidden, hosts)
		}
	}
}

func TestNormalizeFallbackDomainsRejectsConflictingDuplicate(t *testing.T) {
	_, _, err := normalizeFallbackDomains([]v1alpha1.DeviceProfileFallbackDomain{
		{Suffix: "corp.example", DNSServer: []string{"10.0.0.1"}},
		{Suffix: "CORP.EXAMPLE.", DNSServer: []string{"10.0.0.2"}},
	})
	if err == nil || err.Error() != "fallback domain \"corp.example\" has conflicting definitions" {
		t.Fatalf("expected conflicting fallback error, got %v", err)
	}
}

func TestSyncDeviceProfileUsesSafeWholeListOrderAndExactPayload(t *testing.T) {
	fake := newFakeDeviceProfileCloudflare()
	ref := flarecloudflare.DeviceProfileRef{Kind: flarecloudflare.DeviceProfileKindDefault, ID: "default-id"}
	desired := aggregatedDeviceProfile{
		include:  []flarecloudflare.SplitTunnelEntry{{Host: "app.example.com", Description: "application"}, {Address: "10.96.0.0/12", Description: "cluster"}},
		fallback: []flarecloudflare.FallbackDomain{{Suffix: "corp.example", Description: "corporate", DNSServer: []string{"10.0.0.53"}}},
	}
	input := flarecloudflare.DeviceProfileInput{SwitchLocked: new(true), DNSSearchSuffixes: &[]flarecloudflare.DNSSearchSuffix{{Suffix: "example.com"}}}
	diff := v1alpha1.DeviceProfileWouldApplyStatus{ProfileFields: []string{"switchLocked"}, DNSSearchSuffixes: v1alpha1.DeviceProfileDNSSearchSuffixDiff{Add: []v1alpha1.DeviceProfileDNSSearchSuffix{{Suffix: "example.com"}}}}
	if err := syncDeviceProfile(context.Background(), fake, ref, v1alpha1.DeviceProfileSplitTunnelModeInclude, input,
		[]flarecloudflare.SplitTunnelEntry{{Host: "old.example.com"}}, []flarecloudflare.SplitTunnelEntry{{Address: "192.0.2.0/24"}}, []flarecloudflare.FallbackDomain{{Suffix: "old.example"}}, desired, diff); err != nil {
		t.Fatal(err)
	}
	wantCalls := []string{"ReplaceInclude", "ReplaceFallback", "UpdateDefault"}
	if diff := cmp.Diff(wantCalls, fake.callsSnapshot()); diff != "" {
		t.Fatalf("unsafe update order (-want +got):\n%s", diff)
	}
	if diff := cmp.Diff(desired.include, fake.include[deviceProfileRefKey(ref)]); diff != "" {
		t.Fatalf("include whole-list payload mismatch (-want +got):\n%s", diff)
	}
	if len(fake.exclude[deviceProfileRefKey(ref)]) != 0 {
		t.Fatalf("inactive exclude list was not cleared atomically: %#v", fake.exclude[deviceProfileRefKey(ref)])
	}
	if diff := cmp.Diff(desired.fallback, fake.fallback[deviceProfileRefKey(ref)]); diff != "" {
		t.Fatalf("fallback whole-list payload mismatch (-want +got):\n%s", diff)
	}
}

func TestResolveRemoteProfileRequiresExplicitAdoption(t *testing.T) {
	fake := newFakeDeviceProfileCloudflare()
	fake.custom["existing"] = flarecloudflare.DeviceProfile{PolicyID: "existing", Name: "corporate", Match: "identity.email == \"user@example.com\"", Precedence: 100}
	object := &v1alpha1.DeviceProfile{Spec: v1alpha1.DeviceProfileSpec{
		Profile:          v1alpha1.DeviceProfileTarget{Kind: v1alpha1.DeviceProfileKindCustom},
		ManagementPolicy: v1alpha1.ManagementPolicyManaged,
		ExternalRef:      &v1alpha1.DeviceProfileExternalReference{ProfileID: "existing"},
		Adoption:         v1alpha1.AdoptionSpec{Mode: v1alpha1.AdoptionModeAdoptByID, Expect: v1alpha1.AdoptionExpect{Name: "corporate"}},
	}}
	remote, acquired, err := (&DeviceProfileReconciler{}).resolveRemoteProfile(context.Background(), fake, object, flarecloudflare.DeviceProfileInput{})
	if err != nil {
		t.Fatal(err)
	}
	if remote.PolicyID != "existing" || !acquired {
		t.Fatalf("explicit adoption did not acquire the selected profile: remote=%#v acquired=%v", remote, acquired)
	}
	object.Spec.Adoption.Expect.Name = "other"
	if _, _, err := (&DeviceProfileReconciler{}).resolveRemoteProfile(context.Background(), fake, object, flarecloudflare.DeviceProfileInput{}); err == nil || err.Error() != "remote custom profile name \"corporate\" does not match expected \"other\"" {
		t.Fatalf("expected adoption expectation conflict, got %v", err)
	}
}

var testDeviceProfileCloudflare = newFakeDeviceProfileCloudflare()

var _ = ginkgo.Describe("DeviceProfile controller", ginkgo.Ordered, func() {
	ginkgo.BeforeEach(func() {
		testDeviceProfileCloudflare.reset()
	})

	ginkgo.It("observes the exact diff without any Cloudflare mutation", func() {
		fixture := newDeviceProfileFixture("observe")
		fixture.create()
		profile := fixture.profile(v1alpha1.ManagementPolicyObserveOnly)
		profile.Spec.SplitTunnel.Static = []v1alpha1.DeviceProfileSplitTunnelEntry{{Host: new("app.example.com"), Description: "public app"}}
		gomega.Expect(testClient.Create(testContext, profile)).To(gomega.Succeed())

		gomega.Eventually(func(g gomega.Gomega) {
			var current v1alpha1.DeviceProfile
			g.Expect(testClient.Get(testContext, client.ObjectKeyFromObject(profile), &current)).To(gomega.Succeed())
			condition := statusutil.FindCondition(current.Status.Conditions, v1alpha1.DeviceProfileConditionReady)
			g.Expect(condition).NotTo(gomega.BeNil())
			g.Expect(condition.Status).To(gomega.Equal(metav1.ConditionTrue))
			g.Expect(condition.Reason).To(gomega.Equal("Observed"))
			g.Expect(current.Status.ProfileID).To(gomega.Equal("default-profile"))
			g.Expect(current.Status.OwnershipVerified).To(gomega.BeFalse())
			g.Expect(current.Status.WouldApply).NotTo(gomega.BeNil())
			g.Expect(current.Status.WouldApply.Include.Add).To(gomega.Equal([]v1alpha1.DeviceProfileStatusSplitTunnelEntry{{Host: new("app.example.com"), Description: "public app"}}))
		}).WithTimeout(15 * time.Second).WithPolling(25 * time.Millisecond).Should(gomega.Succeed())
		gomega.Expect(testDeviceProfileCloudflare.mutationCount()).To(gomega.BeZero())
	})

	ginkgo.It("rejects competing Managed writers before any Cloudflare mutation", func() {
		fixture := newDeviceProfileFixture("conflict")
		fixture.create()
		first := fixture.profile(v1alpha1.ManagementPolicyManaged)
		first.Name = "first"
		second := fixture.profile(v1alpha1.ManagementPolicyManaged)
		second.Name = "second"
		gomega.Expect(testClient.Create(testContext, first)).To(gomega.Succeed())
		gomega.Expect(testClient.Create(testContext, second)).To(gomega.Succeed())

		for _, key := range []types.NamespacedName{client.ObjectKeyFromObject(first), client.ObjectKeyFromObject(second)} {
			gomega.Eventually(func(g gomega.Gomega) {
				var current v1alpha1.DeviceProfile
				g.Expect(testClient.Get(testContext, key, &current)).To(gomega.Succeed())
				condition := statusutil.FindCondition(current.Status.Conditions, v1alpha1.DeviceProfileConditionAccepted)
				g.Expect(condition).NotTo(gomega.BeNil())
				g.Expect(condition.Status).To(gomega.Equal(metav1.ConditionFalse))
				g.Expect(condition.Reason).To(gomega.Equal("Conflict"))
				g.Expect(current.Status.Conflicts).NotTo(gomega.BeEmpty())
			}).WithTimeout(15 * time.Second).WithPolling(25 * time.Millisecond).Should(gomega.Succeed())
		}
		gomega.Expect(testDeviceProfileCloudflare.mutationCount()).To(gomega.BeZero())
	})

	ginkgo.It("ignores a Managed contender whose namespace lacks platformObjects authorization", func() {
		fixture := newDeviceProfileFixture("denied-contender")
		fixture.create()
		deniedNamespace := fixture.namespace + "-denied"
		gomega.Expect(testClient.Create(testContext, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: deniedNamespace, Labels: map[string]string{"profile": "denied"}}})).To(gomega.Succeed())
		denied := fixture.profile(v1alpha1.ManagementPolicyManaged)
		denied.Name = "denied"
		denied.Namespace = deniedNamespace
		authorized := fixture.profile(v1alpha1.ManagementPolicyManaged)
		authorized.Name = "authorized"
		gomega.Expect(testClient.Create(testContext, denied)).To(gomega.Succeed())
		gomega.Expect(testClient.Create(testContext, authorized)).To(gomega.Succeed())

		gomega.Eventually(func(g gomega.Gomega) {
			var current v1alpha1.DeviceProfile
			g.Expect(testClient.Get(testContext, client.ObjectKeyFromObject(authorized), &current)).To(gomega.Succeed())
			condition := statusutil.FindCondition(current.Status.Conditions, v1alpha1.DeviceProfileConditionReady)
			g.Expect(condition).NotTo(gomega.BeNil())
			g.Expect(condition.Status).To(gomega.Equal(metav1.ConditionTrue))
			g.Expect(current.Status.Conflicts).To(gomega.BeEmpty())
		}).WithTimeout(15 * time.Second).WithPolling(25 * time.Millisecond).Should(gomega.Succeed())
	})

	ginkgo.It("detects competing writers through CloudflareAccount aliases with the same accountId", func() {
		fixture := newDeviceProfileFixture("account-alias")
		fixture.create()
		aliasName := fixture.accountName + "-alias"
		createReadyDeviceProfileAccount(aliasName, fixture.namespace, fixture.secretName, fixture.accountID, map[string]string{"profile": fixture.name})
		first := fixture.profile(v1alpha1.ManagementPolicyManaged)
		first.Name = "primary"
		second := fixture.profile(v1alpha1.ManagementPolicyManaged)
		second.Name = "alias"
		second.Spec.AccountRef.Name = aliasName
		gomega.Expect(testClient.Create(testContext, first)).To(gomega.Succeed())
		gomega.Expect(testClient.Create(testContext, second)).To(gomega.Succeed())

		for _, key := range []types.NamespacedName{client.ObjectKeyFromObject(first), client.ObjectKeyFromObject(second)} {
			gomega.Eventually(func(g gomega.Gomega) {
				var current v1alpha1.DeviceProfile
				g.Expect(testClient.Get(testContext, key, &current)).To(gomega.Succeed())
				condition := statusutil.FindCondition(current.Status.Conditions, v1alpha1.DeviceProfileConditionAccepted)
				g.Expect(condition).NotTo(gomega.BeNil())
				g.Expect(condition.Status).To(gomega.Equal(metav1.ConditionFalse))
				g.Expect(condition.Reason).To(gomega.Equal("Conflict"))
			}).WithTimeout(15 * time.Second).WithPolling(25 * time.Millisecond).Should(gomega.Succeed())
		}
		gomega.Expect(testDeviceProfileCloudflare.mutationCount()).To(gomega.BeZero())
	})

	ginkgo.It("explicitly adopts after ObserveOnly without rejecting the unowned observed ID", func() {
		fixture := newDeviceProfileFixture("observe-adopt")
		fixture.create()
		remote := flarecloudflare.DeviceProfile{PolicyID: "observed-custom", Name: "profile-" + fixture.name, Match: "identity.email == \"user@example.com\"", Precedence: 100, Enabled: true}
		testDeviceProfileCloudflare.addCustom(remote)
		profile := fixture.customProfile(v1alpha1.DeletionPolicyOrphan)
		profile.Spec.ManagementPolicy = v1alpha1.ManagementPolicyObserveOnly
		profile.Spec.ExternalRef = &v1alpha1.DeviceProfileExternalReference{ProfileID: remote.PolicyID}
		gomega.Expect(testClient.Create(testContext, profile)).To(gomega.Succeed())

		gomega.Eventually(func(g gomega.Gomega) {
			var current v1alpha1.DeviceProfile
			g.Expect(testClient.Get(testContext, client.ObjectKeyFromObject(profile), &current)).To(gomega.Succeed())
			condition := statusutil.FindCondition(current.Status.Conditions, v1alpha1.DeviceProfileConditionReady)
			g.Expect(condition).NotTo(gomega.BeNil())
			g.Expect(condition.Reason).To(gomega.Equal("Observed"))
			g.Expect(current.Status.ProfileID).To(gomega.Equal(remote.PolicyID))
			g.Expect(current.Status.OwnershipVerified).To(gomega.BeFalse())
		}).WithTimeout(15 * time.Second).WithPolling(25 * time.Millisecond).Should(gomega.Succeed())

		var current v1alpha1.DeviceProfile
		gomega.Expect(testClient.Get(testContext, client.ObjectKeyFromObject(profile), &current)).To(gomega.Succeed())
		before := current.DeepCopy()
		current.Spec.ManagementPolicy = v1alpha1.ManagementPolicyManaged
		current.Spec.Adoption = v1alpha1.AdoptionSpec{Mode: v1alpha1.AdoptionModeAdoptByID, Expect: v1alpha1.AdoptionExpect{Name: remote.Name}}
		gomega.Expect(testClient.Patch(testContext, &current, client.MergeFrom(before))).To(gomega.Succeed())
		gomega.Eventually(func(g gomega.Gomega) {
			var adopted v1alpha1.DeviceProfile
			g.Expect(testClient.Get(testContext, client.ObjectKeyFromObject(profile), &adopted)).To(gomega.Succeed())
			condition := statusutil.FindCondition(adopted.Status.Conditions, v1alpha1.DeviceProfileConditionReady)
			g.Expect(condition).NotTo(gomega.BeNil())
			g.Expect(condition.Status).To(gomega.Equal(metav1.ConditionTrue))
			g.Expect(condition.Reason).To(gomega.Equal("Ready"))
			g.Expect(adopted.Status.OwnershipVerified).To(gomega.BeTrue())
		}).WithTimeout(15 * time.Second).WithPolling(25 * time.Millisecond).Should(gomega.Succeed())
		gomega.Expect(testDeviceProfileCloudflare.callCount("CreateCustom")).To(gomega.Equal(0))
	})

	ginkgo.It("preserves ownership across Managed to ObserveOnly to Managed transitions", func() {
		fixture := newDeviceProfileFixture("managed-observe-managed")
		fixture.create()
		profile := fixture.customProfile(v1alpha1.DeletionPolicyOrphan)
		gomega.Expect(testClient.Create(testContext, profile)).To(gomega.Succeed())
		gomega.Eventually(func(g gomega.Gomega) {
			var current v1alpha1.DeviceProfile
			g.Expect(testClient.Get(testContext, client.ObjectKeyFromObject(profile), &current)).To(gomega.Succeed())
			condition := statusutil.FindCondition(current.Status.Conditions, v1alpha1.DeviceProfileConditionReady)
			g.Expect(condition).NotTo(gomega.BeNil())
			g.Expect(condition.Status).To(gomega.Equal(metav1.ConditionTrue))
			g.Expect(current.Status.OwnershipVerified).To(gomega.BeTrue())
		}).WithTimeout(15 * time.Second).WithPolling(25 * time.Millisecond).Should(gomega.Succeed())
		gomega.Expect(testDeviceProfileCloudflare.callCount("CreateCustom")).To(gomega.Equal(1))

		var observed v1alpha1.DeviceProfile
		gomega.Expect(testClient.Get(testContext, client.ObjectKeyFromObject(profile), &observed)).To(gomega.Succeed())
		beforeObserve := observed.DeepCopy()
		observed.Spec.ManagementPolicy = v1alpha1.ManagementPolicyObserveOnly
		gomega.Expect(testClient.Patch(testContext, &observed, client.MergeFrom(beforeObserve))).To(gomega.Succeed())
		gomega.Eventually(func(g gomega.Gomega) {
			var current v1alpha1.DeviceProfile
			g.Expect(testClient.Get(testContext, client.ObjectKeyFromObject(profile), &current)).To(gomega.Succeed())
			condition := statusutil.FindCondition(current.Status.Conditions, v1alpha1.DeviceProfileConditionReady)
			g.Expect(condition).NotTo(gomega.BeNil())
			g.Expect(condition.Reason).To(gomega.Equal("Observed"))
			g.Expect(current.Status.OwnershipVerified).To(gomega.BeTrue())
		}).WithTimeout(15 * time.Second).WithPolling(25 * time.Millisecond).Should(gomega.Succeed())

		var managed v1alpha1.DeviceProfile
		gomega.Expect(testClient.Get(testContext, client.ObjectKeyFromObject(profile), &managed)).To(gomega.Succeed())
		beforeManage := managed.DeepCopy()
		managed.Spec.ManagementPolicy = v1alpha1.ManagementPolicyManaged
		gomega.Expect(testClient.Patch(testContext, &managed, client.MergeFrom(beforeManage))).To(gomega.Succeed())
		gomega.Eventually(func(g gomega.Gomega) {
			var current v1alpha1.DeviceProfile
			g.Expect(testClient.Get(testContext, client.ObjectKeyFromObject(profile), &current)).To(gomega.Succeed())
			condition := statusutil.FindCondition(current.Status.Conditions, v1alpha1.DeviceProfileConditionReady)
			g.Expect(condition).NotTo(gomega.BeNil())
			g.Expect(condition.Status).To(gomega.Equal(metav1.ConditionTrue))
			g.Expect(condition.Reason).To(gomega.Equal("Ready"))
			g.Expect(current.Status.OwnershipVerified).To(gomega.BeTrue())
		}).WithTimeout(15 * time.Second).WithPolling(25 * time.Millisecond).Should(gomega.Succeed())
		gomega.Expect(testDeviceProfileCloudflare.callCount("CreateCustom")).To(gomega.Equal(1))
	})

	ginkgo.It("orphans an owned custom profile instead of deleting it", func() {
		fixture := newDeviceProfileFixture("orphan")
		fixture.create()
		profile := fixture.customProfile(v1alpha1.DeletionPolicyOrphan)
		gomega.Expect(testClient.Create(testContext, profile)).To(gomega.Succeed())

		var profileID string
		gomega.Eventually(func(g gomega.Gomega) {
			var current v1alpha1.DeviceProfile
			g.Expect(testClient.Get(testContext, client.ObjectKeyFromObject(profile), &current)).To(gomega.Succeed())
			condition := statusutil.FindCondition(current.Status.Conditions, v1alpha1.DeviceProfileConditionReady)
			g.Expect(condition).NotTo(gomega.BeNil())
			g.Expect(condition.Status).To(gomega.Equal(metav1.ConditionTrue))
			g.Expect(current.Status.OwnershipVerified).To(gomega.BeTrue())
			g.Expect(current.Status.ProfileID).NotTo(gomega.BeEmpty())
			profileID = current.Status.ProfileID
		}).WithTimeout(15 * time.Second).WithPolling(25 * time.Millisecond).Should(gomega.Succeed())

		gomega.Expect(testClient.Delete(testContext, profile)).To(gomega.Succeed())
		gomega.Eventually(func() bool {
			return apierrors.IsNotFound(testClient.Get(testContext, client.ObjectKeyFromObject(profile), new(v1alpha1.DeviceProfile)))
		}).WithTimeout(15 * time.Second).WithPolling(25 * time.Millisecond).Should(gomega.BeTrue())
		gomega.Expect(testDeviceProfileCloudflare.hasCustom(profileID)).To(gomega.BeTrue())
		gomega.Expect(testDeviceProfileCloudflare.callsSnapshot()).NotTo(gomega.ContainElement("DeleteCustom"))
	})

	ginkgo.It("deletes only an owned custom profile with deletionPolicy Delete", func() {
		fixture := newDeviceProfileFixture("delete")
		fixture.create()
		profile := fixture.customProfile(v1alpha1.DeletionPolicyDelete)
		gomega.Expect(testClient.Create(testContext, profile)).To(gomega.Succeed())

		var profileID string
		gomega.Eventually(func(g gomega.Gomega) {
			var current v1alpha1.DeviceProfile
			g.Expect(testClient.Get(testContext, client.ObjectKeyFromObject(profile), &current)).To(gomega.Succeed())
			condition := statusutil.FindCondition(current.Status.Conditions, v1alpha1.DeviceProfileConditionReady)
			g.Expect(condition).NotTo(gomega.BeNil())
			g.Expect(condition.Status).To(gomega.Equal(metav1.ConditionTrue))
			g.Expect(current.Status.OwnershipVerified).To(gomega.BeTrue())
			profileID = current.Status.ProfileID
		}).WithTimeout(15 * time.Second).WithPolling(25 * time.Millisecond).Should(gomega.Succeed())

		gomega.Expect(testClient.Delete(testContext, profile)).To(gomega.Succeed())
		gomega.Eventually(func() bool {
			return apierrors.IsNotFound(testClient.Get(testContext, client.ObjectKeyFromObject(profile), new(v1alpha1.DeviceProfile)))
		}).WithTimeout(15 * time.Second).WithPolling(25 * time.Millisecond).Should(gomega.BeTrue())
		gomega.Expect(testDeviceProfileCloudflare.hasCustom(profileID)).To(gomega.BeFalse())
		gomega.Expect(testDeviceProfileCloudflare.callsSnapshot()).To(gomega.ContainElement("DeleteCustom"))
	})

	ginkgo.It("retains the last applied lists when dependency resolution fails", func() {
		fixture := newDeviceProfileFixture("dependency-loss")
		fixture.create()
		profile := fixture.profile(v1alpha1.ManagementPolicyManaged)
		profile.Spec.SplitTunnel.Static = []v1alpha1.DeviceProfileSplitTunnelEntry{{Host: new("app.example.com"), Description: "public app"}}
		profile.Spec.FallbackDomains.Static = []v1alpha1.DeviceProfileFallbackDomain{{Suffix: "corp.example", DNSServer: []string{"10.0.0.53"}}}
		gomega.Expect(testClient.Create(testContext, profile)).To(gomega.Succeed())

		var appliedInclude []v1alpha1.DeviceProfileAppliedSplitTunnelEntry
		var appliedFallback []v1alpha1.DeviceProfileAppliedFallbackDomain
		gomega.Eventually(func(g gomega.Gomega) {
			var current v1alpha1.DeviceProfile
			g.Expect(testClient.Get(testContext, client.ObjectKeyFromObject(profile), &current)).To(gomega.Succeed())
			condition := statusutil.FindCondition(current.Status.Conditions, v1alpha1.DeviceProfileConditionReady)
			g.Expect(condition).NotTo(gomega.BeNil())
			g.Expect(condition.Status).To(gomega.Equal(metav1.ConditionTrue))
			g.Expect(current.Status.AppliedInclude).NotTo(gomega.BeEmpty())
			g.Expect(current.Status.AppliedFallback).NotTo(gomega.BeEmpty())
			appliedInclude = current.Status.AppliedInclude
			appliedFallback = current.Status.AppliedFallback
		}).WithTimeout(15 * time.Second).WithPolling(25 * time.Millisecond).Should(gomega.Succeed())

		var current v1alpha1.DeviceProfile
		gomega.Expect(testClient.Get(testContext, client.ObjectKeyFromObject(profile), &current)).To(gomega.Succeed())
		before := current.DeepCopy()
		current.Spec.Profile.Fields = &v1alpha1.DeviceProfileFields{VirtualNetworks: &v1alpha1.DeviceProfileVirtualNetworks{
			DefaultRef:  corev1.LocalObjectReference{Name: "missing-vnet"},
			AllowedRefs: []corev1.LocalObjectReference{{Name: "missing-vnet"}},
		}}
		gomega.Expect(testClient.Patch(testContext, &current, client.MergeFrom(before))).To(gomega.Succeed())

		gomega.Eventually(func(g gomega.Gomega) {
			var failed v1alpha1.DeviceProfile
			g.Expect(testClient.Get(testContext, client.ObjectKeyFromObject(profile), &failed)).To(gomega.Succeed())
			for _, conditionType := range []string{v1alpha1.DeviceProfileConditionAccepted, v1alpha1.DeviceProfileConditionReady} {
				condition := statusutil.FindCondition(failed.Status.Conditions, conditionType)
				g.Expect(condition).NotTo(gomega.BeNil())
				g.Expect(condition.Status).To(gomega.Equal(metav1.ConditionFalse))
				g.Expect(condition.ObservedGeneration).To(gomega.Equal(failed.Generation))
			}
			g.Expect(failed.Status.AppliedInclude).To(gomega.Equal(appliedInclude))
			g.Expect(failed.Status.AppliedFallback).To(gomega.Equal(appliedFallback))
		}).WithTimeout(15 * time.Second).WithPolling(25 * time.Millisecond).Should(gomega.Succeed())
	})

	ginkgo.It("retains the last applied lists when remote synchronization fails", func() {
		fixture := newDeviceProfileFixture("sync-loss")
		fixture.create()
		profile := fixture.profile(v1alpha1.ManagementPolicyManaged)
		profile.Spec.SplitTunnel.Static = []v1alpha1.DeviceProfileSplitTunnelEntry{{Host: new("app.example.com"), Description: "public app"}}
		gomega.Expect(testClient.Create(testContext, profile)).To(gomega.Succeed())

		var appliedInclude []v1alpha1.DeviceProfileAppliedSplitTunnelEntry
		gomega.Eventually(func(g gomega.Gomega) {
			var current v1alpha1.DeviceProfile
			g.Expect(testClient.Get(testContext, client.ObjectKeyFromObject(profile), &current)).To(gomega.Succeed())
			condition := statusutil.FindCondition(current.Status.Conditions, v1alpha1.DeviceProfileConditionReady)
			g.Expect(condition).NotTo(gomega.BeNil())
			g.Expect(condition.Status).To(gomega.Equal(metav1.ConditionTrue))
			g.Expect(current.Status.AppliedInclude).NotTo(gomega.BeEmpty())
			appliedInclude = current.Status.AppliedInclude
		}).WithTimeout(15 * time.Second).WithPolling(25 * time.Millisecond).Should(gomega.Succeed())

		testDeviceProfileCloudflare.fail("ReplaceInclude", errors.New("injected replace failure"))
		var current v1alpha1.DeviceProfile
		gomega.Expect(testClient.Get(testContext, client.ObjectKeyFromObject(profile), &current)).To(gomega.Succeed())
		before := current.DeepCopy()
		current.Spec.SplitTunnel.Static = append(current.Spec.SplitTunnel.Static, v1alpha1.DeviceProfileSplitTunnelEntry{Host: new("extra.example.com")})
		gomega.Expect(testClient.Patch(testContext, &current, client.MergeFrom(before))).To(gomega.Succeed())

		gomega.Eventually(func(g gomega.Gomega) {
			var failed v1alpha1.DeviceProfile
			g.Expect(testClient.Get(testContext, client.ObjectKeyFromObject(profile), &failed)).To(gomega.Succeed())
			for _, conditionType := range []string{v1alpha1.DeviceProfileConditionAccepted, v1alpha1.DeviceProfileConditionReady} {
				condition := statusutil.FindCondition(failed.Status.Conditions, conditionType)
				g.Expect(condition).NotTo(gomega.BeNil())
				g.Expect(condition.Status).To(gomega.Equal(metav1.ConditionFalse))
				g.Expect(condition.ObservedGeneration).To(gomega.Equal(failed.Generation))
			}
			g.Expect(failed.Status.AppliedInclude).To(gomega.Equal(appliedInclude))
		}).WithTimeout(15 * time.Second).WithPolling(25 * time.Millisecond).Should(gomega.Succeed())
		gomega.Expect(testDeviceProfileCloudflare.includeSnapshot(flarecloudflare.DeviceProfileRef{Kind: flarecloudflare.DeviceProfileKindDefault, ID: "default-profile"})).To(gomega.Equal([]flarecloudflare.SplitTunnelEntry{{Host: "app.example.com", Description: "public app"}}))
	})
	ginkgo.It("keeps desired lists out of status when the first custom sync fails after acquisition", func() {
		fixture := newDeviceProfileFixture("first-sync-loss")
		fixture.create()
		testDeviceProfileCloudflare.fail("GetInclude", errors.New("injected include read failure"))
		profile := fixture.customProfile(v1alpha1.DeletionPolicyOrphan)
		profile.Spec.SplitTunnel.Static = []v1alpha1.DeviceProfileSplitTunnelEntry{{Host: new("app.example.com"), Description: "public app"}}
		profile.Spec.FallbackDomains.Static = []v1alpha1.DeviceProfileFallbackDomain{{Suffix: "corp.example", DNSServer: []string{"10.0.0.53"}}}
		gomega.Expect(testClient.Create(testContext, profile)).To(gomega.Succeed())

		var profileID string
		gomega.Eventually(func(g gomega.Gomega) {
			var current v1alpha1.DeviceProfile
			g.Expect(testClient.Get(testContext, client.ObjectKeyFromObject(profile), &current)).To(gomega.Succeed())
			for _, conditionType := range []string{v1alpha1.DeviceProfileConditionAccepted, v1alpha1.DeviceProfileConditionReady} {
				condition := statusutil.FindCondition(current.Status.Conditions, conditionType)
				g.Expect(condition).NotTo(gomega.BeNil())
				g.Expect(condition.Status).To(gomega.Equal(metav1.ConditionFalse))
				g.Expect(condition.ObservedGeneration).To(gomega.Equal(current.Generation))
			}
			g.Expect(current.Status.ProfileID).NotTo(gomega.BeEmpty())
			g.Expect(current.Status.OwnershipVerified).To(gomega.BeTrue())
			g.Expect(current.Status.AppliedInclude).To(gomega.BeEmpty())
			g.Expect(current.Status.AppliedExclude).To(gomega.BeEmpty())
			g.Expect(current.Status.AppliedFallback).To(gomega.BeEmpty())
			profileID = current.Status.ProfileID
		}).WithTimeout(15 * time.Second).WithPolling(25 * time.Millisecond).Should(gomega.Succeed())
		gomega.Expect(testDeviceProfileCloudflare.callCount("CreateCustom")).To(gomega.Equal(1))
		// The injected read failure must leave the acquired profile unconverged: no
		// successful list replacement may have landed under this profile's ref.
		ref := flarecloudflare.DeviceProfileRef{Kind: flarecloudflare.DeviceProfileKindCustom, ID: profileID}
		gomega.Expect(testDeviceProfileCloudflare.includeSnapshot(ref)).To(gomega.BeEmpty())
		gomega.Expect(testDeviceProfileCloudflare.fallbackSnapshot(ref)).To(gomega.BeEmpty())
	})
})

type deviceProfileFixture struct {
	name        string
	namespace   string
	accountName string
	accountID   string
	secretName  string
}

func newDeviceProfileFixture(name string) deviceProfileFixture {
	sum := sha256.Sum256([]byte(name))
	return deviceProfileFixture{name: name, namespace: "device-profile-" + name, accountName: "device-profile-" + name, accountID: fmt.Sprintf("%x", sum[:16]), secretName: "device-profile-token-" + name}
}

func (f deviceProfileFixture) create() {
	gomega.Expect(testClient.Create(testContext, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: f.namespace, Labels: map[string]string{"profile": f.name}}})).To(gomega.Succeed())
	ginkgo.DeferCleanup(func() {
		forceDeleteNamespaceResources(
			f.namespace,
			func() client.ObjectList { return &v1alpha1.DeviceProfileList{} },
			func() client.ObjectList { return &corev1.SecretList{} },
		)
	})
	testAccountCloudflare.reset()
	gomega.Expect(testClient.Create(testContext, &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: f.secretName, Namespace: f.namespace}, Data: map[string][]byte{"token": []byte("profile-token")}})).To(gomega.Succeed())
	createReadyDeviceProfileAccount(f.accountName, f.namespace, f.secretName, f.accountID, map[string]string{"profile": f.name})
	ginkgo.DeferCleanup(forceDeleteAccount, f.accountName)
	testDeviceProfileCloudflare.mu.Lock()
	testDeviceProfileCloudflare.defaultProfile = flarecloudflare.DeviceProfile{PolicyID: "default-profile", Default: true}
	testDeviceProfileCloudflare.mu.Unlock()
}

func createReadyDeviceProfileAccount(name, secretNamespace, secretName, accountID string, namespaceLabels map[string]string) {
	account := &v1alpha1.CloudflareAccount{
		ObjectMeta: metav1.ObjectMeta{Name: name},
		Spec: v1alpha1.CloudflareAccountSpec{
			AccountID:   accountID,
			Credentials: v1alpha1.CloudflareAccountCredentials{APITokenSecretRef: v1alpha1.NamespacedSecretKeyReference{Name: secretName, Namespace: secretNamespace, Key: "token"}},
			Grants:      []v1alpha1.CloudflareAccountGrant{{NamespaceSelector: metav1.LabelSelector{MatchLabels: namespaceLabels}, Hostnames: []string{"*"}, Zones: []string{"*"}, Exposures: []v1alpha1.Exposure{v1alpha1.ExposurePublic, v1alpha1.ExposurePrivate}, PlatformObjects: v1alpha1.GrantPermissionAllowed}},
		},
	}
	gomega.Expect(testClient.Create(testContext, account)).To(gomega.Succeed())
	gomega.Eventually(func() error {
		var current v1alpha1.CloudflareAccount
		if err := testClient.Get(testContext, client.ObjectKeyFromObject(account), &current); err != nil {
			return err
		}
		before := current.DeepCopy()
		current.Status.Conditions = []metav1.Condition{
			{Type: v1alpha1.CloudflareAccountConditionAccepted, Status: metav1.ConditionTrue, Reason: "Ready", ObservedGeneration: current.Generation, LastTransitionTime: metav1.Now()},
			{Type: v1alpha1.CloudflareAccountConditionCredentialsValid, Status: metav1.ConditionTrue, Reason: "Ready", ObservedGeneration: current.Generation, LastTransitionTime: metav1.Now()},
		}
		return testClient.Status().Patch(testContext, &current, client.MergeFrom(before))
	}).WithTimeout(10 * time.Second).WithPolling(25 * time.Millisecond).Should(gomega.Succeed())
}

func (f deviceProfileFixture) profile(policy v1alpha1.ManagementPolicy) *v1alpha1.DeviceProfile {
	return &v1alpha1.DeviceProfile{
		ObjectMeta: metav1.ObjectMeta{Name: f.name, Namespace: f.namespace},
		Spec: v1alpha1.DeviceProfileSpec{
			AccountRef:       corev1.LocalObjectReference{Name: f.accountName},
			Profile:          v1alpha1.DeviceProfileTarget{Kind: v1alpha1.DeviceProfileKindDefault},
			SplitTunnel:      v1alpha1.DeviceProfileSplitTunnel{Mode: v1alpha1.DeviceProfileSplitTunnelModeInclude},
			ManagementPolicy: policy,
			DeletionPolicy:   v1alpha1.DeletionPolicyOrphan,
		},
	}
}

func (f deviceProfileFixture) customProfile(deletionPolicy v1alpha1.DeletionPolicy) *v1alpha1.DeviceProfile {
	profile := f.profile(v1alpha1.ManagementPolicyManaged)
	profile.Spec.Profile = v1alpha1.DeviceProfileTarget{
		Kind:       v1alpha1.DeviceProfileKindCustom,
		Match:      new("identity.email == \"user@example.com\""),
		Precedence: new(int64(100)),
		Fields:     &v1alpha1.DeviceProfileFields{Name: new("profile-" + f.name), Enabled: new(true)},
	}
	profile.Spec.DeletionPolicy = deletionPolicy
	return profile
}

type fakeDeviceProfileCloudflare struct {
	mu             sync.Mutex
	defaultProfile flarecloudflare.DeviceProfile
	custom         map[string]flarecloudflare.DeviceProfile
	include        map[string][]flarecloudflare.SplitTunnelEntry
	exclude        map[string][]flarecloudflare.SplitTunnelEntry
	fallback       map[string][]flarecloudflare.FallbackDomain
	failures       map[string]error
	calls          []string
	next           int
}

func newFakeDeviceProfileCloudflare() *fakeDeviceProfileCloudflare {
	fake := new(fakeDeviceProfileCloudflare)
	fake.reset()
	return fake
}

func (f *fakeDeviceProfileCloudflare) reset() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.defaultProfile = flarecloudflare.DeviceProfile{PolicyID: "default-profile", Default: true}
	f.custom = map[string]flarecloudflare.DeviceProfile{}
	f.include = map[string][]flarecloudflare.SplitTunnelEntry{}
	f.exclude = map[string][]flarecloudflare.SplitTunnelEntry{}
	f.fallback = map[string][]flarecloudflare.FallbackDomain{}
	f.failures = map[string]error{}
	f.calls = nil
	f.next = 0
}

func (f *fakeDeviceProfileCloudflare) Client(string, string) (flarecloudflare.DeviceProfileAPI, error) {
	return f, nil
}

func (f *fakeDeviceProfileCloudflare) GetDefaultDeviceProfile(context.Context) (flarecloudflare.DeviceProfile, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.defaultProfile, nil
}

func (f *fakeDeviceProfileCloudflare) UpdateDefaultDeviceProfile(_ context.Context, input flarecloudflare.DeviceProfileInput) (flarecloudflare.DeviceProfile, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, "UpdateDefault")
	applyFakeProfileInput(&f.defaultProfile, input)
	return f.defaultProfile, nil
}

func (f *fakeDeviceProfileCloudflare) CreateCustomDeviceProfile(_ context.Context, input flarecloudflare.DeviceProfileInput) (flarecloudflare.DeviceProfile, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, "CreateCustom")
	f.next++
	profile := flarecloudflare.DeviceProfile{PolicyID: fmt.Sprintf("custom-%d", f.next)}
	applyFakeProfileInput(&profile, input)
	f.custom[profile.PolicyID] = profile
	return profile, nil
}

func (f *fakeDeviceProfileCloudflare) ListCustomDeviceProfiles(context.Context) ([]flarecloudflare.DeviceProfile, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	result := make([]flarecloudflare.DeviceProfile, 0, len(f.custom))
	for _, profile := range f.custom {
		result = append(result, profile)
	}
	slices.SortFunc(result, func(a, b flarecloudflare.DeviceProfile) int { return strings.Compare(a.PolicyID, b.PolicyID) })
	return result, nil
}

func (f *fakeDeviceProfileCloudflare) GetCustomDeviceProfile(_ context.Context, id string) (flarecloudflare.DeviceProfile, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	profile, found := f.custom[id]
	if !found {
		return profile, fmt.Errorf("custom profile %s not found", id)
	}
	return profile, nil
}

func (f *fakeDeviceProfileCloudflare) UpdateCustomDeviceProfile(_ context.Context, id string, input flarecloudflare.DeviceProfileInput) (flarecloudflare.DeviceProfile, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, "UpdateCustom")
	profile := f.custom[id]
	applyFakeProfileInput(&profile, input)
	f.custom[id] = profile
	return profile, nil
}

func (f *fakeDeviceProfileCloudflare) DeleteCustomDeviceProfile(_ context.Context, id string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, "DeleteCustom")
	delete(f.custom, id)
	return nil
}

func (f *fakeDeviceProfileCloudflare) GetDeviceProfileInclude(_ context.Context, ref flarecloudflare.DeviceProfileRef) ([]flarecloudflare.SplitTunnelEntry, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.failures["GetInclude"]; err != nil {
		return nil, err
	}
	return slices.Clone(f.include[deviceProfileRefKey(ref)]), nil
}

func (f *fakeDeviceProfileCloudflare) ReplaceDeviceProfileInclude(_ context.Context, ref flarecloudflare.DeviceProfileRef, entries []flarecloudflare.SplitTunnelEntry) ([]flarecloudflare.SplitTunnelEntry, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.failures["ReplaceInclude"]; err != nil {
		return nil, err
	}
	f.calls = append(f.calls, "ReplaceInclude")
	f.include[deviceProfileRefKey(ref)] = slices.Clone(entries)
	f.exclude[deviceProfileRefKey(ref)] = nil
	return slices.Clone(entries), nil
}

func (f *fakeDeviceProfileCloudflare) GetDeviceProfileExclude(_ context.Context, ref flarecloudflare.DeviceProfileRef) ([]flarecloudflare.SplitTunnelEntry, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.exclude[deviceProfileRefKey(ref)]), nil
}

func (f *fakeDeviceProfileCloudflare) ReplaceDeviceProfileExclude(_ context.Context, ref flarecloudflare.DeviceProfileRef, entries []flarecloudflare.SplitTunnelEntry) ([]flarecloudflare.SplitTunnelEntry, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, "ReplaceExclude")
	f.exclude[deviceProfileRefKey(ref)] = slices.Clone(entries)
	f.include[deviceProfileRefKey(ref)] = nil
	return slices.Clone(entries), nil
}

func (f *fakeDeviceProfileCloudflare) GetDeviceProfileFallbackDomains(_ context.Context, ref flarecloudflare.DeviceProfileRef) ([]flarecloudflare.FallbackDomain, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.fallback[deviceProfileRefKey(ref)]), nil
}

func (f *fakeDeviceProfileCloudflare) ReplaceDeviceProfileFallbackDomains(_ context.Context, ref flarecloudflare.DeviceProfileRef, entries []flarecloudflare.FallbackDomain) ([]flarecloudflare.FallbackDomain, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, "ReplaceFallback")
	f.fallback[deviceProfileRefKey(ref)] = slices.Clone(entries)
	return slices.Clone(entries), nil
}

func (f *fakeDeviceProfileCloudflare) callsSnapshot() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.calls)
}

func (f *fakeDeviceProfileCloudflare) mutationCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.calls)
}

func (f *fakeDeviceProfileCloudflare) hasCustom(id string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	_, found := f.custom[id]
	return found
}

func deviceProfileRefKey(ref flarecloudflare.DeviceProfileRef) string {
	return string(ref.Kind) + "/" + ref.ID
}

func (f *fakeDeviceProfileCloudflare) addCustom(profile flarecloudflare.DeviceProfile) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.custom[profile.PolicyID] = profile
}

func (f *fakeDeviceProfileCloudflare) callCount(name string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	count := 0
	for _, call := range f.calls {
		if call == name {
			count++
		}
	}
	return count
}

func (f *fakeDeviceProfileCloudflare) fail(name string, err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.failures[name] = err
}

func (f *fakeDeviceProfileCloudflare) fallbackSnapshot(ref flarecloudflare.DeviceProfileRef) []flarecloudflare.FallbackDomain {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.fallback[deviceProfileRefKey(ref)])
}

func (f *fakeDeviceProfileCloudflare) includeSnapshot(ref flarecloudflare.DeviceProfileRef) []flarecloudflare.SplitTunnelEntry {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.include[deviceProfileRefKey(ref)])
}

func applyFakeProfileInput(profile *flarecloudflare.DeviceProfile, input flarecloudflare.DeviceProfileInput) {
	if input.Name != nil {
		profile.Name = *input.Name
	}

	if input.Description != nil {
		profile.Description = *input.Description
	}
	if input.Enabled != nil {
		profile.Enabled = *input.Enabled
	}
	if input.Match != nil {
		profile.Match = *input.Match
	}
	if input.Precedence != nil {
		profile.Precedence = *input.Precedence
	}
	if input.SwitchLocked != nil {
		profile.SwitchLocked = *input.SwitchLocked
	}
	if input.CaptivePortal != nil {
		profile.CaptivePortal = *input.CaptivePortal
	}
	if input.AllowModeSwitch != nil {
		profile.AllowModeSwitch = *input.AllowModeSwitch
	}
	if input.AllowUpdates != nil {
		profile.AllowUpdates = *input.AllowUpdates
	}
	if input.AllowedToLeave != nil {
		profile.AllowedToLeave = *input.AllowedToLeave
	}
	if input.AutoConnect != nil {
		profile.AutoConnect = *input.AutoConnect
	}
	if input.DisableAutoFallback != nil {
		profile.DisableAutoFallback = *input.DisableAutoFallback
	}
	if input.ExcludeOfficeIPs != nil {
		profile.ExcludeOfficeIPs = *input.ExcludeOfficeIPs
	}
	if input.ServiceModeV2 != nil {
		profile.ServiceModeV2 = *input.ServiceModeV2
	}
	if input.SupportURL != nil {
		profile.SupportURL = *input.SupportURL
	}
	if input.LANAllowMinutes != nil {
		profile.LANAllowMinutes = *input.LANAllowMinutes
	}
	if input.LANAllowSubnetSize != nil {
		profile.LANAllowSubnetSize = *input.LANAllowSubnetSize
	}
	if input.RegisterInterfaceIPWithDNS != nil {
		profile.RegisterInterfaceIPWithDNS = *input.RegisterInterfaceIPWithDNS
	}
	if input.SCCMVPNBoundarySupport != nil {
		profile.SCCMVPNBoundarySupport = *input.SCCMVPNBoundarySupport
	}
	if input.TunnelProtocol != nil {
		profile.TunnelProtocol = *input.TunnelProtocol
	}
	if input.VirtualNetworks != nil {
		profile.VirtualNetworks = *input.VirtualNetworks
	}
	if input.DNSSearchSuffixes != nil {
		profile.DNSSearchSuffixes = slices.Clone(*input.DNSSearchSuffixes)
	}
}

func TestDeviceProfileCredentialRevisionAndGrantGating(t *testing.T) {
	ctx := context.Background()
	scheme := deviceProfileAggregateScheme(t)
	acctID := "0123456789abcdef0123456789abcdef"

	grant := v1alpha1.CloudflareAccountGrant{
		NamespaceSelector: metav1.LabelSelector{MatchLabels: map[string]string{"tenant": "true"}},
		PlatformObjects:   v1alpha1.GrantPermissionAllowed,
	}
	acct := &v1alpha1.CloudflareAccount{
		ObjectMeta: metav1.ObjectMeta{Name: "acct", Generation: 1},
		Spec: v1alpha1.CloudflareAccountSpec{
			AccountID: acctID,
			Credentials: v1alpha1.CloudflareAccountCredentials{
				APITokenSecretRef: v1alpha1.NamespacedSecretKeyReference{Namespace: "apps", Name: "cf-token", Key: "token"},
			},
			Grants: []v1alpha1.CloudflareAccountGrant{grant},
		},
		Status: v1alpha1.CloudflareAccountStatus{
			Conditions: []metav1.Condition{
				{Type: v1alpha1.CloudflareAccountConditionAccepted, Status: metav1.ConditionTrue, Reason: "Accepted", ObservedGeneration: 1},
				{Type: v1alpha1.CloudflareAccountConditionCredentialsValid, Status: metav1.ConditionTrue, Reason: "Valid", ObservedGeneration: 1},
			},
			Verified: v1alpha1.CloudflareAccountVerifiedStatus{
				AccountID:             acctID,
				SecretResourceVersion: "1",
			},
		},
	}
	secret := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Name: "cf-token", Namespace: "apps", ResourceVersion: "2"},
		Data:       map[string][]byte{"token": []byte("rotated-unverified-tok")},
	}
	nsApps := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "apps", Labels: map[string]string{"tenant": "true"}}}
	profile := &v1alpha1.DeviceProfile{
		ObjectMeta: metav1.ObjectMeta{
			Name: "custom-prof", Namespace: "apps", Generation: 1,
			Finalizers: []string{v1alpha1.DeviceProfileFinalizer},
		},
		Spec: v1alpha1.DeviceProfileSpec{
			AccountRef:       corev1.LocalObjectReference{Name: "acct"},
			ManagementPolicy: v1alpha1.ManagementPolicyManaged,
			DeletionPolicy:   v1alpha1.DeletionPolicyDelete,
			Profile: v1alpha1.DeviceProfileTarget{
				Kind:       v1alpha1.DeviceProfileKindCustom,
				Match:      new(`identity.email == "user@example.com"`),
				Precedence: new(int64(100)),
				Fields:     &v1alpha1.DeviceProfileFields{Name: new("custom-prof"), Enabled: new(true)},
			},
			SplitTunnel: v1alpha1.DeviceProfileSplitTunnel{Mode: v1alpha1.DeviceProfileSplitTunnelModeInclude},
		},
		Status: v1alpha1.DeviceProfileStatus{
			ProfileID:          "custom-1",
			OwnershipVerified:  true,
			ObservedGeneration: 1,
			Conditions: []metav1.Condition{
				{Type: v1alpha1.DeviceProfileConditionAccepted, Status: metav1.ConditionTrue, Reason: "Ready", ObservedGeneration: 1},
				{Type: v1alpha1.DeviceProfileConditionReady, Status: metav1.ConditionTrue, Reason: "Ready", ObservedGeneration: 1},
			},
		},
	}

	var injectGetErr error
	kube := fakeclient.NewClientBuilder().WithScheme(scheme).
		WithStatusSubresource(&v1alpha1.DeviceProfile{}, &v1alpha1.CloudflareAccount{}).
		WithIndex(&v1alpha1.DeviceProfile{}, deviceProfileAccountIndex, func(object client.Object) []string {
			return []string{object.(*v1alpha1.DeviceProfile).Spec.AccountRef.Name}
		}).
		WithIndex(&v1alpha1.CloudflareAccount{}, deviceProfileCloudflareAccountIDIndex, func(object client.Object) []string {
			accountID := object.(*v1alpha1.CloudflareAccount).Spec.AccountID
			if accountID == "" {
				return nil
			}
			return []string{accountID}
		}).
		WithIndex(&v1alpha1.CloudflareAccount{}, deviceProfileAccountCredentialIndex, func(object client.Object) []string {
			ref := object.(*v1alpha1.CloudflareAccount).Spec.Credentials.APITokenSecretRef
			if ref.Namespace == "" || ref.Name == "" {
				return nil
			}
			return []string{ref.Namespace + "/" + ref.Name}
		}).
		WithObjects(nsApps, secret, acct, profile).
		WithInterceptorFuncs(interceptor.Funcs{
			Get: func(ctx context.Context, c client.WithWatch, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
				if injectGetErr != nil {
					if _, isSecret := obj.(*corev1.Secret); isSecret && key == (types.NamespacedName{Namespace: "apps", Name: "cf-token"}) {
						return injectGetErr
					}
				}
				return c.Get(ctx, key, obj, opts...)
			},
		}).
		Build()

	remote := newFakeDeviceProfileCloudflare()
	remote.custom["custom-1"] = flarecloudflare.DeviceProfile{PolicyID: "custom-1", Name: "custom-prof"}
	factoryCalls := 0
	r := &DeviceProfileReconciler{
		Client: kube, APIReader: kube, Scheme: scheme,
		NewCloudflareClient: func(token, accountID string) (flarecloudflare.DeviceProfileAPI, error) {
			factoryCalls++
			return remote.Client(token, accountID)
		},
	}

	assertCondition := func(stage string, wantStatus metav1.ConditionStatus, wantReason string) {
		t.Helper()
		var stored v1alpha1.DeviceProfile
		if err := kube.Get(ctx, client.ObjectKeyFromObject(profile), &stored); err != nil {
			t.Fatalf("%s: get profile: %v", stage, err)
		}
		acc := conditionByType(stored.Status.Conditions, v1alpha1.DeviceProfileConditionAccepted)
		rdy := conditionByType(stored.Status.Conditions, v1alpha1.DeviceProfileConditionReady)
		if acc == nil || acc.Status != wantStatus || acc.Reason != wantReason || rdy == nil || rdy.Status != wantStatus || rdy.Reason != wantReason {
			t.Fatalf("%s: expected Accepted/Ready=%s(%s), got acc=%+v rdy=%+v", stage, wantStatus, wantReason, acc, rdy)
		}
	}

	// (1) Unverified Secret revision ("2" != "1") waits with Pending and zero CF calls without error backoff.
	if res, err := r.Reconcile(ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(profile)}); err != nil || res.RequeueAfter != 0 {
		t.Fatalf("unverified-secret-revision: expected nil error and RequeueAfter=0, got res=%+v err=%v", res, err)
	}
	if factoryCalls != 0 {
		t.Fatalf("unverified-secret-revision: expected 0 CF calls, got %d", factoryCalls)
	}
	assertCondition("unverified-secret-revision", metav1.ConditionFalse, "Pending")

	// (2) Stale CloudflareAccount condition ObservedGeneration after Generation bump waits with Pending and zero CF calls.
	if err := kube.Get(ctx, types.NamespacedName{Namespace: "apps", Name: "cf-token"}, secret); err != nil {
		t.Fatal(err)
	}
	if err := kube.Get(ctx, types.NamespacedName{Name: "acct"}, acct); err != nil {
		t.Fatal(err)
	}
	acct.Generation = 2
	if err := kube.Update(ctx, acct); err != nil {
		t.Fatal(err)
	}
	acct.Status.Verified.SecretResourceVersion = secret.ResourceVersion
	if err := kube.Status().Update(ctx, acct); err != nil {
		t.Fatal(err)
	}
	if res, err := r.Reconcile(ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(profile)}); err != nil || res.RequeueAfter != 0 {
		t.Fatalf("stale-account-generation: expected nil error and RequeueAfter=0, got res=%+v err=%v", res, err)
	}
	if factoryCalls != 0 {
		t.Fatalf("stale-account-generation: expected 0 CF calls, got %d", factoryCalls)
	}
	assertCondition("stale-account-generation", metav1.ConditionFalse, "Pending")

	// Restore generation match for credential read checks.
	acct.Status.Conditions[0].ObservedGeneration = 2
	acct.Status.Conditions[1].ObservedGeneration = 2
	if err := kube.Status().Update(ctx, acct); err != nil {
		t.Fatal(err)
	}

	// (3a) Non-NotFound Secret read error propagates with 0 CF calls.
	injectGetErr = errors.New("injected apiserver secret get error")
	if _, err := r.Reconcile(ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(profile)}); !errors.Is(err, injectGetErr) {
		t.Fatalf("secret-get-error: expected error to propagate, got %v", err)
	}
	injectGetErr = nil
	if factoryCalls != 0 {
		t.Fatalf("secret-get-error: expected 0 CF calls, got %d", factoryCalls)
	}

	// (3b) Empty token key returns an error with 0 CF calls and Pending condition.
	secret.Data["token"] = []byte("  ")
	if err := kube.Update(ctx, secret); err != nil {
		t.Fatal(err)
	}
	acct.Status.Verified.SecretResourceVersion = secret.ResourceVersion
	if err := kube.Status().Update(ctx, acct); err != nil {
		t.Fatal(err)
	}
	if _, err := r.Reconcile(ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(profile)}); err == nil {
		t.Fatal("empty-token: expected error, got nil")
	}
	if factoryCalls != 0 {
		t.Fatalf("empty-token: expected 0 CF calls, got %d", factoryCalls)
	}
	assertCondition("empty-token", metav1.ConditionFalse, "Pending")

	// (3c) Missing (NotFound) Secret returns an error with 0 CF calls and Pending condition.
	if err := kube.Delete(ctx, secret); err != nil {
		t.Fatal(err)
	}
	if _, err := r.Reconcile(ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(profile)}); !apierrors.IsNotFound(err) {
		t.Fatalf("missing-secret: expected NotFound error, got %v", err)
	}
	if factoryCalls != 0 {
		t.Fatalf("missing-secret: expected 0 CF calls, got %d", factoryCalls)
	}
	assertCondition("missing-secret", metav1.ConditionFalse, "Pending")

	// (4) Revoking PlatformObjects grant while account/Secret is unverified must fail closed with RefNotPermitted instead of Pending.
	acct.Spec.Grants = nil
	if err := kube.Update(ctx, acct); err != nil {
		t.Fatal(err)
	}
	if _, err := r.Reconcile(ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(profile)}); err != nil {
		t.Fatalf("revoked-grant: expected validation patch without backoff error, got %v", err)
	}
	if factoryCalls != 0 {
		t.Fatalf("revoked-grant: expected 0 CF calls, got %d", factoryCalls)
	}
	assertCondition("revoked-grant", metav1.ConditionFalse, authz.ReasonRefNotPermitted)

	// (5) Verified deletion of Custom DeviceProfile waits with Pending (no backoff) while Secret revision is unverified, then deletes once verified.
	restoredSecret := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Name: "cf-token", Namespace: "apps"},
		Data:       map[string][]byte{"token": []byte("verified-delete-tok")},
	}
	if err := kube.Create(ctx, restoredSecret); err != nil {
		t.Fatal(err)
	}
	// Mark profile as Deleting while account.Verified.SecretResourceVersion != restoredSecret.ResourceVersion.
	if err := kube.Delete(ctx, profile); err != nil {
		t.Fatal(err)
	}
	if res, err := r.Reconcile(ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(profile)}); err != nil || res.RequeueAfter != 0 {
		t.Fatalf("delete-unverified-secret: expected nil error and RequeueAfter=0, got res=%+v err=%v", res, err)
	}
	if factoryCalls != 0 {
		t.Fatalf("delete-unverified-secret: expected 0 CF calls while Secret revision is unverified, got %d", factoryCalls)
	}
	var pendingDelete v1alpha1.DeviceProfile
	if err := kube.Get(ctx, client.ObjectKeyFromObject(profile), &pendingDelete); err != nil {
		t.Fatalf("delete-unverified-secret: expected profile retained with finalizer, got %v", err)
	}
	assertCondition("delete-unverified-secret", metav1.ConditionFalse, "Pending")

	// Verify Secret revision matches -> deletion proceeds remotely and removes finalizer.
	if err := kube.Get(ctx, types.NamespacedName{Name: "acct"}, acct); err != nil {
		t.Fatal(err)
	}
	acct.Status.Verified.SecretResourceVersion = restoredSecret.ResourceVersion
	if err := kube.Status().Update(ctx, acct); err != nil {
		t.Fatal(err)
	}
	if _, err := r.Reconcile(ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(profile)}); err != nil {
		t.Fatalf("delete-verified-secret: unexpected error: %v", err)
	}
	if factoryCalls == 0 {
		t.Fatal("delete-verified-secret: expected Cloudflare delete call after Secret revision verified")
	}
	if err := kube.Get(ctx, client.ObjectKeyFromObject(profile), &pendingDelete); !apierrors.IsNotFound(err) {
		t.Fatalf("delete-verified-secret: expected profile deleted after finalizer removal, got %v", err)
	}
	if _, exists := remote.custom["custom-1"]; exists {
		t.Fatal("delete-verified-secret: expected remote custom DeviceProfile deleted")
	}
}

func TestDeviceProfileWriterConflictsAfterGrantRestoration(t *testing.T) {
	ctx := context.Background()
	scheme := deviceProfileAggregateScheme(t)
	acctID := "0123456789abcdef0123456789abcdef"

	acct := &v1alpha1.CloudflareAccount{
		ObjectMeta: metav1.ObjectMeta{Name: "acct", Generation: 1},
		Spec: v1alpha1.CloudflareAccountSpec{
			AccountID: acctID,
			Credentials: v1alpha1.CloudflareAccountCredentials{
				APITokenSecretRef: v1alpha1.NamespacedSecretKeyReference{Namespace: "apps", Name: "cf-token", Key: "token"},
			},
			Grants: []v1alpha1.CloudflareAccountGrant{{
				NamespaceSelector: metav1.LabelSelector{MatchLabels: map[string]string{"tenant": "true"}},
				PlatformObjects:   v1alpha1.GrantPermissionAllowed,
			}},
		},
		Status: v1alpha1.CloudflareAccountStatus{
			Conditions: []metav1.Condition{
				{Type: v1alpha1.CloudflareAccountConditionAccepted, Status: metav1.ConditionTrue, Reason: "Accepted", ObservedGeneration: 1},
				{Type: v1alpha1.CloudflareAccountConditionCredentialsValid, Status: metav1.ConditionTrue, Reason: "Valid", ObservedGeneration: 1},
			},
			Verified: v1alpha1.CloudflareAccountVerifiedStatus{
				AccountID:             acctID,
				SecretResourceVersion: "1",
			},
		},
	}
	secret := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Name: "cf-token", Namespace: "apps", ResourceVersion: "1"},
		Data:       map[string][]byte{"token": []byte("tok")},
	}
	// Namespace label was just restored, but peer has not re-reconciled yet.
	nsApps := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "apps", Labels: map[string]string{"tenant": "true"}}}
	owner := &v1alpha1.DeviceProfile{
		ObjectMeta: metav1.ObjectMeta{
			Name: "owner", Namespace: "apps", UID: "owner-uid", Generation: 1,
			Finalizers: []string{v1alpha1.DeviceProfileFinalizer},
		},
		Spec: v1alpha1.DeviceProfileSpec{
			AccountRef:       corev1.LocalObjectReference{Name: "acct"},
			ManagementPolicy: v1alpha1.ManagementPolicyManaged,
			DeletionPolicy:   v1alpha1.DeletionPolicyDelete,
			Profile: v1alpha1.DeviceProfileTarget{
				Kind:       v1alpha1.DeviceProfileKindCustom,
				Match:      new(`identity.email == "user@example.com"`),
				Precedence: new(int64(100)),
				Fields:     &v1alpha1.DeviceProfileFields{Name: new("custom-prof"), Enabled: new(true)},
			},
			SplitTunnel: v1alpha1.DeviceProfileSplitTunnel{Mode: v1alpha1.DeviceProfileSplitTunnelModeInclude},
		},
		Status: v1alpha1.DeviceProfileStatus{
			ProfileID:          "custom-1",
			OwnershipVerified:  true,
			ObservedGeneration: 1,
			Conditions: []metav1.Condition{
				{Type: v1alpha1.DeviceProfileConditionAccepted, Status: metav1.ConditionTrue, Reason: "Ready", ObservedGeneration: 1},
				{Type: v1alpha1.DeviceProfileConditionReady, Status: metav1.ConditionTrue, Reason: "Ready", ObservedGeneration: 1},
			},
		},
	}
	reauthorizedPeer := &v1alpha1.DeviceProfile{
		ObjectMeta: metav1.ObjectMeta{Name: "peer-reauthorized", Namespace: "apps", UID: "peer-uid-1", Generation: 1},
		Spec: v1alpha1.DeviceProfileSpec{
			AccountRef:       corev1.LocalObjectReference{Name: "acct"},
			ManagementPolicy: v1alpha1.ManagementPolicyManaged,
			ExternalRef:      &v1alpha1.DeviceProfileExternalReference{ProfileID: "custom-1"},
			Profile:          v1alpha1.DeviceProfileTarget{Kind: v1alpha1.DeviceProfileKindCustom},
			SplitTunnel:      v1alpha1.DeviceProfileSplitTunnel{Mode: v1alpha1.DeviceProfileSplitTunnelModeInclude},
		},
		Status: v1alpha1.DeviceProfileStatus{
			ProfileID:          "custom-1",
			ObservedGeneration: 1,
			Conditions: []metav1.Condition{
				{
					Type:               v1alpha1.DeviceProfileConditionAccepted,
					Status:             metav1.ConditionFalse,
					Reason:             "RefNotPermitted",
					Message:            `namespace "apps" is not granted by CloudflareAccount "acct"`,
					ObservedGeneration: 1,
				},
			},
		},
	}

	kube := fakeclient.NewClientBuilder().WithScheme(scheme).
		WithStatusSubresource(&v1alpha1.DeviceProfile{}, &v1alpha1.CloudflareAccount{}).
		WithIndex(&v1alpha1.DeviceProfile{}, deviceProfileAccountIndex, func(object client.Object) []string {
			return []string{object.(*v1alpha1.DeviceProfile).Spec.AccountRef.Name}
		}).
		WithIndex(&v1alpha1.CloudflareAccount{}, deviceProfileCloudflareAccountIDIndex, func(object client.Object) []string {
			accountID := object.(*v1alpha1.CloudflareAccount).Spec.AccountID
			if accountID == "" {
				return nil
			}
			return []string{accountID}
		}).
		WithIndex(&v1alpha1.CloudflareAccount{}, deviceProfileAccountCredentialIndex, func(object client.Object) []string {
			ref := object.(*v1alpha1.CloudflareAccount).Spec.Credentials.APITokenSecretRef
			if ref.Namespace == "" || ref.Name == "" {
				return nil
			}
			return []string{ref.Namespace + "/" + ref.Name}
		}).
		WithObjects(nsApps, secret, acct, owner, reauthorizedPeer).
		Build()

	remote := newFakeDeviceProfileCloudflare()
	remote.custom["custom-1"] = flarecloudflare.DeviceProfile{PolicyID: "custom-1", Name: "custom-prof"}
	r := &DeviceProfileReconciler{
		Client: kube, APIReader: kube, Scheme: scheme,
		NewCloudflareClient: remote.Client,
	}

	// (1) Reauthorized peer with stale account-grant RefNotPermitted protects remote custom profile on owner delete.
	if err := kube.Delete(ctx, owner); err != nil {
		t.Fatal(err)
	}
	if _, err := r.Reconcile(ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(owner)}); err != nil {
		t.Fatalf("delete with reauthorized peer: %v", err)
	}
	if _, exists := remote.custom["custom-1"]; !exists {
		t.Fatal("expected remote custom profile preserved when reauthorized peer has stale account-grant RefNotPermitted")
	}

	// (2) Missing CloudflareAccount recovery: recreated & verified alias with stale InvalidAccountRef on peer still protects remote profile.
	owner2 := owner.DeepCopy()
	owner2.ResourceVersion = ""
	owner2.DeletionTimestamp = nil
	owner2.Name = "owner-2"
	owner2.UID = "owner-uid-2"
	if err := kube.Create(ctx, owner2); err != nil {
		t.Fatal(err)
	}
	if err := kube.Get(ctx, client.ObjectKeyFromObject(reauthorizedPeer), reauthorizedPeer); err != nil {
		t.Fatal(err)
	}
	reauthorizedPeer.Status.Conditions[0].Reason = "InvalidAccountRef"
	reauthorizedPeer.Status.Conditions[0].Message = `the CloudflareAccount "acct" was not found`
	if err := kube.Status().Update(ctx, reauthorizedPeer); err != nil {
		t.Fatal(err)
	}
	if err := kube.Delete(ctx, owner2); err != nil {
		t.Fatal(err)
	}
	if _, err := r.Reconcile(ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(owner2)}); err != nil {
		t.Fatalf("delete with recovered-account peer: %v", err)
	}
	if _, exists := remote.custom["custom-1"]; !exists {
		t.Fatal("expected remote custom profile preserved when peer has stale missing-CloudflareAccount InvalidAccountRef")
	}

	// (3) Recreate owner; peer carrying a target-reference RefNotPermitted (NetworkRoute) is excluded so delete proceeds.
	owner3 := owner.DeepCopy()
	owner3.ResourceVersion = ""
	owner3.DeletionTimestamp = nil
	owner3.Name = "owner-3"
	owner3.UID = "owner-uid-3"
	if err := kube.Create(ctx, owner3); err != nil {
		t.Fatal(err)
	}
	if err := kube.Get(ctx, client.ObjectKeyFromObject(reauthorizedPeer), reauthorizedPeer); err != nil {
		t.Fatal(err)
	}
	reauthorizedPeer.Status.Conditions[0].Reason = "RefNotPermitted"
	reauthorizedPeer.Status.Conditions[0].Message = `the NetworkRoute apps/nr does not allow namespace "apps"`
	if err := kube.Status().Update(ctx, reauthorizedPeer); err != nil {
		t.Fatal(err)
	}
	if err := kube.Delete(ctx, owner3); err != nil {
		t.Fatal(err)
	}
	if _, err := r.Reconcile(ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(owner3)}); err != nil {
		t.Fatalf("delete with route-denied peer: %v", err)
	}
	if _, exists := remote.custom["custom-1"]; exists {
		t.Fatal("expected remote custom profile deleted when peer is excluded by target-reference RefNotPermitted")
	}
}

func TestDeviceProfileDeleteSurfacesInvalidAccountRefAndRecovers(t *testing.T) {
	ctx := context.Background()
	scheme := deviceProfileAggregateScheme(t)
	acctID := "0123456789abcdef0123456789abcdef"

	acct := &v1alpha1.CloudflareAccount{
		ObjectMeta: metav1.ObjectMeta{Name: "acct", Generation: 1},
		Spec: v1alpha1.CloudflareAccountSpec{
			AccountID: acctID,
			Credentials: v1alpha1.CloudflareAccountCredentials{
				APITokenSecretRef: v1alpha1.NamespacedSecretKeyReference{Namespace: "apps", Name: "cf-token", Key: "token"},
			},
			Grants: []v1alpha1.CloudflareAccountGrant{{
				NamespaceSelector: metav1.LabelSelector{MatchLabels: map[string]string{"tenant": "true"}},
				PlatformObjects:   v1alpha1.GrantPermissionAllowed,
			}},
		},
		Status: v1alpha1.CloudflareAccountStatus{
			Conditions: []metav1.Condition{
				{Type: v1alpha1.CloudflareAccountConditionAccepted, Status: metav1.ConditionTrue, Reason: "Accepted", ObservedGeneration: 1},
				{Type: v1alpha1.CloudflareAccountConditionCredentialsValid, Status: metav1.ConditionTrue, Reason: "Valid", ObservedGeneration: 1},
			},
			Verified: v1alpha1.CloudflareAccountVerifiedStatus{
				AccountID:             acctID,
				SecretResourceVersion: "1",
			},
		},
	}
	secret := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Name: "cf-token", Namespace: "apps", ResourceVersion: "1"},
		Data:       map[string][]byte{"token": []byte("tok")},
	}
	nsApps := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "apps", Labels: map[string]string{"tenant": "true"}}}
	newProfile := func(name, accountName string) *v1alpha1.DeviceProfile {
		return &v1alpha1.DeviceProfile{
			ObjectMeta: metav1.ObjectMeta{
				Name: name, Namespace: "apps", Generation: 1,
				Finalizers: []string{v1alpha1.DeviceProfileFinalizer},
			},
			Spec: v1alpha1.DeviceProfileSpec{
				AccountRef:       corev1.LocalObjectReference{Name: accountName},
				ManagementPolicy: v1alpha1.ManagementPolicyManaged,
				DeletionPolicy:   v1alpha1.DeletionPolicyDelete,
				Profile: v1alpha1.DeviceProfileTarget{
					Kind:       v1alpha1.DeviceProfileKindCustom,
					Match:      new(`identity.email == "user@example.com"`),
					Precedence: new(int64(100)),
					Fields:     &v1alpha1.DeviceProfileFields{Name: new("custom-prof"), Enabled: new(true)},
				},
				SplitTunnel: v1alpha1.DeviceProfileSplitTunnel{Mode: v1alpha1.DeviceProfileSplitTunnelModeInclude},
			},
			Status: v1alpha1.DeviceProfileStatus{
				ProfileID:          "custom-1",
				OwnershipVerified:  true,
				ObservedGeneration: 1,
				Conditions: []metav1.Condition{
					{Type: v1alpha1.DeviceProfileConditionAccepted, Status: metav1.ConditionTrue, Reason: "Ready", ObservedGeneration: 1},
					{Type: v1alpha1.DeviceProfileConditionReady, Status: metav1.ConditionTrue, Reason: "Ready", ObservedGeneration: 1},
				},
			},
		}
	}

	profile := newProfile("delete-missing-acct", "acct")
	emptyRefProfile := newProfile("delete-empty-acct", "")

	kube := fakeclient.NewClientBuilder().WithScheme(scheme).
		WithStatusSubresource(&v1alpha1.DeviceProfile{}, &v1alpha1.CloudflareAccount{}).
		WithIndex(&v1alpha1.DeviceProfile{}, deviceProfileAccountIndex, func(object client.Object) []string {
			return []string{object.(*v1alpha1.DeviceProfile).Spec.AccountRef.Name}
		}).
		WithIndex(&v1alpha1.CloudflareAccount{}, deviceProfileCloudflareAccountIDIndex, func(object client.Object) []string {
			accountID := object.(*v1alpha1.CloudflareAccount).Spec.AccountID
			if accountID == "" {
				return nil
			}
			return []string{accountID}
		}).
		WithIndex(&v1alpha1.CloudflareAccount{}, deviceProfileAccountCredentialIndex, func(object client.Object) []string {
			ref := object.(*v1alpha1.CloudflareAccount).Spec.Credentials.APITokenSecretRef
			if ref.Namespace == "" || ref.Name == "" {
				return nil
			}
			return []string{ref.Namespace + "/" + ref.Name}
		}).
		WithObjects(nsApps, secret, profile, emptyRefProfile).
		Build()

	remote := newFakeDeviceProfileCloudflare()
	remote.custom["custom-1"] = flarecloudflare.DeviceProfile{PolicyID: "custom-1", Name: "custom-prof"}
	factoryCalls := 0
	r := &DeviceProfileReconciler{
		Client: kube, APIReader: kube, Scheme: scheme,
		NewCloudflareClient: func(token, accountID string) (flarecloudflare.DeviceProfileAPI, error) {
			factoryCalls++
			return remote.Client(token, accountID)
		},
	}

	// (1) Missing CloudflareAccount on verified deletion surfaces InvalidAccountRef without error backoff or remote calls.
	if err := kube.Delete(ctx, profile); err != nil {
		t.Fatal(err)
	}
	if res, err := r.Reconcile(ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(profile)}); err != nil || res.RequeueAfter != 0 {
		t.Fatalf("missing-account delete: expected nil error and RequeueAfter=0, got res=%+v err=%v", res, err)
	}
	if factoryCalls != 0 {
		t.Fatalf("missing-account delete: expected 0 CF calls, got %d", factoryCalls)
	}
	var stored v1alpha1.DeviceProfile
	if err := kube.Get(ctx, client.ObjectKeyFromObject(profile), &stored); err != nil {
		t.Fatalf("missing-account delete: expected profile retained with finalizer, got %v", err)
	}
	acc := conditionByType(stored.Status.Conditions, v1alpha1.DeviceProfileConditionAccepted)
	rdy := conditionByType(stored.Status.Conditions, v1alpha1.DeviceProfileConditionReady)
	if acc == nil || acc.Status != metav1.ConditionFalse || acc.Reason != "InvalidAccountRef" || rdy == nil || rdy.Status != metav1.ConditionFalse || rdy.Reason != "InvalidAccountRef" {
		t.Fatalf("missing-account delete: expected Accepted/Ready=False(InvalidAccountRef), got acc=%+v rdy=%+v", acc, rdy)
	}
	if stored.Status.ProfileID != "custom-1" || !stored.Status.OwnershipVerified {
		t.Fatalf("missing-account delete: expected ProfileID and OwnershipVerified preserved, got %+v", stored.Status)
	}

	// (2) Recreating and verifying the CloudflareAccount re-enqueues the terminating profile and completes remote deletion.
	if err := kube.Create(ctx, acct.DeepCopy()); err != nil {
		t.Fatal(err)
	}
	requeued := r.profilesForAccount(ctx, acct)
	foundRequeue := false
	for _, req := range requeued {
		if req.NamespacedName == client.ObjectKeyFromObject(profile) {
			foundRequeue = true
			break
		}
	}
	if !foundRequeue {
		t.Fatalf("expected profilesForAccount to enqueue terminating DeviceProfile %s, got %+v", profile.Name, requeued)
	}
	if _, err := r.Reconcile(ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(profile)}); err != nil {
		t.Fatalf("recovered-account delete: unexpected error: %v", err)
	}
	if factoryCalls == 0 {
		t.Fatal("recovered-account delete: expected Cloudflare delete call after account recovery")
	}
	if err := kube.Get(ctx, client.ObjectKeyFromObject(profile), &stored); !apierrors.IsNotFound(err) {
		t.Fatalf("recovered-account delete: expected profile deleted after finalizer removal, got %v", err)
	}
	if _, exists := remote.custom["custom-1"]; exists {
		t.Fatal("recovered-account delete: expected remote custom profile deleted")
	}

	// (3) Empty spec.accountRef.name on verified deletion also surfaces InvalidAccountRef cleanly without remote calls.
	prevCalls := factoryCalls
	if err := kube.Delete(ctx, emptyRefProfile); err != nil {
		t.Fatal(err)
	}
	if res, err := r.Reconcile(ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(emptyRefProfile)}); err != nil || res.RequeueAfter != 0 {
		t.Fatalf("empty-accountRef delete: expected nil error and RequeueAfter=0, got res=%+v err=%v", res, err)
	}
	if factoryCalls != prevCalls {
		t.Fatalf("empty-accountRef delete: expected 0 additional CF calls, got %d", factoryCalls-prevCalls)
	}
	if err := kube.Get(ctx, client.ObjectKeyFromObject(emptyRefProfile), &stored); err != nil {
		t.Fatalf("empty-accountRef delete: expected profile retained with finalizer, got %v", err)
	}
	acc = conditionByType(stored.Status.Conditions, v1alpha1.DeviceProfileConditionAccepted)
	rdy = conditionByType(stored.Status.Conditions, v1alpha1.DeviceProfileConditionReady)
	if acc == nil || acc.Status != metav1.ConditionFalse || acc.Reason != "InvalidAccountRef" || rdy == nil || rdy.Status != metav1.ConditionFalse || rdy.Reason != "InvalidAccountRef" {
		t.Fatalf("empty-accountRef delete: expected Accepted/Ready=False(InvalidAccountRef), got acc=%+v rdy=%+v", acc, rdy)
	}

	// (4) Lagging informer cache on Reconcile does not overwrite newer live applied checkpoints during InvalidAccountRef deletion wait.
	oldTime := metav1.NewTime(time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC))
	newTime := metav1.NewTime(time.Date(2026, 6, 1, 12, 5, 0, 0, time.UTC))
	delAt := oldTime
	liveProfile := newProfile("delete-checkpoint", "acct")
	liveProfile.UID = "dp-uid-live"
	liveProfile.DeletionTimestamp = &delAt
	liveProfile.Status.AppliedHash = "hash-new"
	liveProfile.Status.AppliedAt = &newTime
	liveProfile.Status.AppliedInclude = []v1alpha1.DeviceProfileAppliedSplitTunnelEntry{{Entry: v1alpha1.DeviceProfileStatusSplitTunnelEntry{Address: new("10.2.0.0/16"), Description: "new"}, Provenance: []string{"test"}}}

	staleProfile := liveProfile.DeepCopy()
	staleProfile.Status.AppliedHash = "hash-old"
	staleProfile.Status.AppliedAt = &oldTime
	staleProfile.Status.AppliedInclude = []v1alpha1.DeviceProfileAppliedSplitTunnelEntry{{Entry: v1alpha1.DeviceProfileStatusSplitTunnelEntry{Address: new("10.1.0.0/16"), Description: "old"}, Provenance: []string{"test"}}}

	liveKube := fakeclient.NewClientBuilder().WithScheme(scheme).
		WithStatusSubresource(&v1alpha1.DeviceProfile{}, &v1alpha1.CloudflareAccount{}).
		WithObjects(nsApps, secret, liveProfile).
		Build()
	staleKube := fakeclient.NewClientBuilder().WithScheme(scheme).
		WithStatusSubresource(&v1alpha1.DeviceProfile{}, &v1alpha1.CloudflareAccount{}).
		WithObjects(nsApps, secret, staleProfile).
		Build()
	rSplit := &DeviceProfileReconciler{
		Client:    &splitReaderGatewayClient{Client: liveKube, reader: staleKube},
		APIReader: liveKube,
		Scheme:    scheme,
		NewCloudflareClient: func(string, string) (flarecloudflare.DeviceProfileAPI, error) {
			t.Fatal("unexpected Cloudflare client creation while account is missing")
			return nil, nil
		},
	}
	if res, err := rSplit.Reconcile(ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(liveProfile)}); err != nil || res.RequeueAfter != 0 {
		t.Fatalf("stale-cache delete: expected nil error and RequeueAfter=0, got res=%+v err=%v", res, err)
	}
	if err := liveKube.Get(ctx, client.ObjectKeyFromObject(liveProfile), &stored); err != nil {
		t.Fatal(err)
	}
	acc = conditionByType(stored.Status.Conditions, v1alpha1.DeviceProfileConditionAccepted)
	rdy = conditionByType(stored.Status.Conditions, v1alpha1.DeviceProfileConditionReady)
	if acc == nil || acc.Reason != "InvalidAccountRef" || rdy == nil || rdy.Reason != "InvalidAccountRef" {
		t.Fatalf("stale-cache delete: expected InvalidAccountRef, got acc=%+v rdy=%+v", acc, rdy)
	}
	if stored.Status.AppliedHash != "hash-new" || stored.Status.AppliedAt == nil || !stored.Status.AppliedAt.Equal(&newTime) || len(stored.Status.AppliedInclude) != 1 || stored.Status.AppliedInclude[0].Entry.Address == nil || *stored.Status.AppliedInclude[0].Entry.Address != "10.2.0.0/16" {
		t.Fatalf("stale-cache delete: expected newer applied checkpoint preserved, got hash=%q at=%v include=%+v", stored.Status.AppliedHash, stored.Status.AppliedAt, stored.Status.AppliedInclude)
	}
	// UID mismatch on replacement object aborts without overwriting live conditions.
	mismatched := staleProfile.DeepCopy()
	mismatched.UID = "dp-uid-other"
	if err := rSplit.patchDeleteConditionStatus(ctx, mismatched, "Pending", "stale"); err != nil {
		t.Fatalf("uid-mismatch delete status patch: %v", err)
	}
	if err := liveKube.Get(ctx, client.ObjectKeyFromObject(liveProfile), &stored); err != nil {
		t.Fatal(err)
	}
	if rdy = conditionByType(stored.Status.Conditions, v1alpha1.DeviceProfileConditionReady); rdy == nil || rdy.Reason != "InvalidAccountRef" {
		t.Fatalf("uid-mismatch delete: expected live Ready condition unchanged, got %+v", rdy)
	}
}
