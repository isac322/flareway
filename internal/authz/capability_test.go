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

package authz

import (
	"testing"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	v1alpha1 "github.com/isac322/flareway/api/v1alpha1"
)

func TestCapabilityAndGrantTokens(t *testing.T) {
	req := Request{
		Hostname:                    "app.example.com",
		Zone:                        "example.com",
		Exposure:                    v1alpha1.ExposurePublic,
		Unprotected:                 true,
		AccessPolicyRef:             true,
		AccessCustomPageRef:         true,
		DevicePostureIntegrationRef: true,
		PlatformObject:              true,
		PrivateRoute:                &PrivateRouteRequest{Kind: PrivateRouteNetwork},
		Backend:                     &BackendRequest{Kind: v1alpha1.BackendKindService},
	}
	wantCaps := CapabilityHostname |
		CapabilityZone |
		CapabilityExposure |
		CapabilityUnprotected |
		CapabilityAccessPolicyRef |
		CapabilityAccessCustomPageRef |
		CapabilityDevicePostureIntegrationRef |
		CapabilityPlatformObject |
		CapabilityPrivateRoute |
		CapabilityBackend
	if got := req.Capabilities(); got != wantCaps {
		t.Fatalf("Capabilities() = %#x, want %#x", got, wantCaps)
	}
	if !PlatformObjectRequest().Capabilities().Has(CapabilityPlatformObject) {
		t.Fatal("PlatformObjectRequest missing CapabilityPlatformObject")
	}
	if !AccessPolicyRefRequest().Capabilities().Has(CapabilityAccessPolicyRef) {
		t.Fatal("AccessPolicyRefRequest missing CapabilityAccessPolicyRef")
	}
	if !AccessCustomPageRefRequest().Capabilities().Has(CapabilityAccessCustomPageRef) {
		t.Fatal("AccessCustomPageRefRequest missing CapabilityAccessCustomPageRef")
	}
	if !DevicePostureIntegrationRefRequest().Capabilities().Has(CapabilityDevicePostureIntegrationRef) {
		t.Fatal("DevicePostureIntegrationRefRequest missing CapabilityDevicePostureIntegrationRef")
	}
	if caps := UnprotectedRequest("app.example.com", v1alpha1.ExposurePublic).Capabilities(); !caps.Has(CapabilityHostname | CapabilityExposure | CapabilityUnprotected) {
		t.Fatalf("UnprotectedRequest missing expected capability bits: %#x", caps)
	}

	ns := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "tenant", Labels: map[string]string{"ns": "tenant"}}}
	grant := v1alpha1.CloudflareAccountGrant{
		NamespaceSelector: metav1.LabelSelector{MatchLabels: map[string]string{"ns": "tenant"}},
		Hostnames:         []string{"app.example.com"},
		Zones:             []string{"example.com"},
		Exposures:         []v1alpha1.Exposure{v1alpha1.ExposurePublic},
		PlatformObjects:   v1alpha1.GrantPermissionDenied,
	}
	account := &v1alpha1.CloudflareAccount{
		ObjectMeta: metav1.ObjectMeta{Name: "acct"},
		Spec:       v1alpha1.CloudflareAccountSpec{Grants: []v1alpha1.CloudflareAccountGrant{grant}},
	}

	allowed := Evaluate(account, ns, Request{Hostname: "app.example.com", Exposure: v1alpha1.ExposurePublic})
	if !allowed.Allowed || !allowed.Capability().Allowed() {
		t.Fatalf("expected allowed decision and Grant token, got %+v", allowed)
	}
	if !allowed.Capability().Permits(CapabilityHostname | CapabilityExposure) {
		t.Fatal("Grant token must permit requested Hostname|Exposure")
	}
	if allowed.Capability().Permits(CapabilityPlatformObject) {
		t.Fatal("Grant token must NOT permit unrequested CapabilityPlatformObject")
	}

	denied := Evaluate(account, ns, PlatformObjectRequest())
	if denied.Allowed || denied.Capability().Allowed() || denied.Capability().Permits(CapabilityPlatformObject) {
		t.Fatalf("denied decision must return zero ungranted token, got %+v", denied)
	}
}
