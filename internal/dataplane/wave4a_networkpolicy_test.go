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

package dataplane

import (
	"slices"
	"strings"
	"testing"

	v1alpha1 "github.com/isac322/flareway/api/v1alpha1"
	"github.com/isac322/flareway/internal/ir"
	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	"k8s.io/apimachinery/pkg/types"
)

func TestBuildNetworkPolicyDNSPortsAndWARPRouting(t *testing.T) {
	t.Parallel()

	hasDNSPorts := func(policy *networkingv1.NetworkPolicy, wantPort int32) bool {
		var hasUDP, hasTCP bool
		for _, rule := range policy.Spec.Egress {
			for _, p := range rule.Ports {
				if p.Port == nil || p.Port.IntVal != wantPort || p.Protocol == nil {
					continue
				}
				switch *p.Protocol {
				case corev1.ProtocolUDP:
					hasUDP = true
				case corev1.ProtocolTCP:
					hasTCP = true
				}
			}
		}
		return hasUDP && hasTCP
	}
	hasUnrestrictedEgress := func(policy *networkingv1.NetworkPolicy) bool {
		return slices.ContainsFunc(policy.Spec.Egress, func(rule networkingv1.NetworkPolicyEgressRule) bool {
			return len(rule.To) == 0 && len(rule.Ports) == 0
		})
	}

	gwPublic := &ir.Gateway{
		Key:        types.NamespacedName{Namespace: "apps", Name: "edge"},
		Cloudflare: &ir.Cloudflare{WARPRouting: false},
		Listeners:  []ir.Listener{{Name: "web", EnvoyPort: 18080}},
	}
	publicPolicy := BuildNetworkPolicy(gwPublic, nil, DefaultOperatorNamespace)
	for _, port := range []int32{53, 5353} {
		if !hasDNSPorts(publicPolicy, port) {
			t.Fatalf("public NetworkPolicy missing UDP+TCP DNS egress port %d: %#v", port, publicPolicy.Spec.Egress)
		}
	}
	if hasUnrestrictedEgress(publicPolicy) {
		t.Fatalf("non-WARP NetworkPolicy must not emit unrestricted egress: %#v", publicPolicy.Spec.Egress)
	}

	gwWARP := &ir.Gateway{
		Key:        types.NamespacedName{Namespace: "apps", Name: "private"},
		Cloudflare: &ir.Cloudflare{WARPRouting: true},
		Listeners:  []ir.Listener{{Name: "priv", EnvoyPort: 18081}},
	}
	warpPolicy := BuildNetworkPolicy(gwWARP, nil, DefaultOperatorNamespace)
	if !hasUnrestrictedEgress(warpPolicy) {
		t.Fatalf("WARPRouting NetworkPolicy must permit WARP private egress: %#v", warpPolicy.Spec.Egress)
	}
	for _, rule := range warpPolicy.Spec.Ingress {
		if len(rule.Ports) == 0 && len(rule.From) == 0 {
			t.Fatalf("WARPRouting must keep Ingress strictly isolated: %#v", warpPolicy.Spec.Ingress)
		}
	}

	confCfg := &v1alpha1.GatewayClassConfig{Spec: v1alpha1.GatewayClassConfigSpec{ConformanceMode: true}}
	confPolicy := BuildNetworkPolicy(gwWARP, confCfg, DefaultOperatorNamespace)
	if hasUnrestrictedEgress(confPolicy) {
		t.Fatalf("ConformanceMode NetworkPolicy must not emit WARP unrestricted egress: %#v", confPolicy.Spec.Egress)
	}

	gotLabels := SelectorLabels(gwPublic)
	if gotLabels["app.kubernetes.io/name"] != "flareway-gateway" || gotLabels[GatewayLabelKey] == "" {
		t.Fatalf("SelectorLabels() = %#v, want app.kubernetes.io/name and %s", gotLabels, GatewayLabelKey)
	}
}

func TestClusterOptionsBootstrapNetworkPolicyAndHost(t *testing.T) {
	t.Parallel()

	if got := XDSServiceHostFor(ClusterOptions{OperatorNamespace: "ops", ClusterDomain: "."}); got != "flareway-xds.ops.svc.cluster.local" {
		t.Fatalf("dot ClusterDomain host = %q, want default cluster.local fallback", got)
	}
	opts := ClusterOptions{
		OperatorNamespace: "flareway-ops",
		ClusterDomain:     "corp.internal.",
		XDSPort:           19090,
		DNSPorts:          []int32{1053},
	}
	if got := XDSServiceHostFor(opts); got != "flareway-xds.flareway-ops.svc.corp.internal" {
		t.Fatalf("XDSServiceHostFor(custom) = %q", got)
	}

	gw := &ir.Gateway{
		Key:        types.NamespacedName{Namespace: "apps", Name: "custom"},
		Cloudflare: &ir.Cloudflare{WARPRouting: false},
		Listeners:  []ir.Listener{{Name: "web", EnvoyPort: 18080}},
	}
	cm, err := BuildBootstrapConfigMapWithOptions(gw, nil, opts)
	if err != nil {
		t.Fatalf("BuildBootstrapConfigMapWithOptions() error = %v", err)
	}
	bootstrapYAML := cm.Data["bootstrap.yaml"]
	if !strings.Contains(bootstrapYAML, "flareway-xds.flareway-ops.svc.corp.internal") || !strings.Contains(bootstrapYAML, "19090") {
		t.Fatalf("bootstrap bootstrap.yaml missing custom domain/port:\n%s", bootstrapYAML)
	}

	np := BuildNetworkPolicyWithOptions(gw, nil, opts)
	var sawXDSPort, sawDNSPort bool
	for _, rule := range np.Spec.Egress {
		for _, p := range rule.Ports {
			if p.Port != nil && p.Port.IntVal == 19090 {
				sawXDSPort = true
			}
			if p.Port != nil && p.Port.IntVal == 1053 {
				sawDNSPort = true
			}
		}
	}
	if !sawXDSPort || !sawDNSPort {
		t.Fatalf("NetworkPolicy missing custom xDS/DNS ports: xds=%t dns=%t egress=%#v", sawXDSPort, sawDNSPort, np.Spec.Egress)
	}
}
