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
	"math"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	v1alpha1 "github.com/isac322/flareway/api/v1alpha1"
	"github.com/isac322/flareway/internal/ir"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	policyv1 "k8s.io/api/policy/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/intstr"
	"k8s.io/utils/ptr"
)

func TestLongGatewayAndTunnelNamesFitBounds(t *testing.T) {
	gw := testGateway(true)
	gw.Key.Name = strings.Repeat("g", 253)

	for name, value := range map[string]string{
		"dataplane Deployment":     ResourceName(gw),
		"Envoy bootstrap ConfigMap": BootstrapConfigMapName(gw),
		"xDS client Secret":        XDSClientSecretName(gw),
		"Tunnel token Secret":      TunnelTokenSecretName(gw),
	} {
		if len(value) > 253 {
			t.Errorf("%s name length = %d, want at most 253: %q", name, len(value), value)
		}
	}
	if value := StandardGatewayLabelValue(gw.Key.Name); len(value) > 63 {
		t.Fatalf("standard Gateway label length = %d, want at most 63", len(value))
	}
	if value := GatewayLabelValueForKey(gw.Key.Namespace, gw.Key.Name); len(value) > 63 {
		t.Fatalf("namespaced Gateway label length = %d, want at most 63", len(value))
	}
	if value := BoundedSecretName("flareway-tunnel-", gw.Key.Name, "-management"); len(value) > 253 {
		t.Fatalf("management Secret name length = %d, want at most 253", len(value))
	}
}

func TestBuildDeploymentConformanceContract(t *testing.T) {
	gw := testGateway(true)
	cfg := testConfig(true)
	configHash := strings.Repeat("a", 64)

	deployment := BuildDeployment(gw, cfg, BootstrapConfigMapName(gw), configHash)
	if deployment.APIVersion != "apps/v1" || deployment.Kind != "Deployment" {
		t.Fatalf("unexpected type metadata: %s %s", deployment.APIVersion, deployment.Kind)
	}
	if deployment.Name != "flareway-gw-example" || deployment.Namespace != "apps" {
		t.Fatalf("unexpected object key: %s/%s", deployment.Namespace, deployment.Name)
	}
	assertGatewayOwner(t, deployment.OwnerReferences, gw.UID)
	if got := *deployment.Spec.Replicas; got != 1 {
		t.Fatalf("replicas = %d, want 1", got)
	}
	if got := deployment.Spec.Template.Labels[ConfigHashKey]; len(got) > 63 || got == "" {
		t.Fatalf("config hash label = %q, want a non-empty valid label value", got)
	}
	if got := deployment.Spec.Template.Annotations[ConfigHashKey]; got != configHash {
		t.Fatalf("full config hash annotation = %q, want %q", got, configHash)
	}
	if deployment.Spec.Template.Spec.AutomountServiceAccountToken == nil || *deployment.Spec.Template.Spec.AutomountServiceAccountToken {
		t.Fatal("service account token must not be mounted")
	}
	if got := deployment.Spec.Template.Spec.TerminationGracePeriodSeconds; got == nil || *got != 90 {
		t.Fatalf("termination grace = %v, want 90", got)
	}
	assertPodSecurity(t, deployment.Spec.Template.Spec.SecurityContext)

	if len(deployment.Spec.Template.Spec.InitContainers) != 0 {
		t.Fatalf("conformance initContainers = %v, want none", containerNames(deployment.Spec.Template.Spec.InitContainers))
	}
	containers := deployment.Spec.Template.Spec.Containers
	if len(containers) != 1 || containers[0].Name != "envoy" {
		t.Fatalf("conformance containers = %v, want Envoy only", containerNames(containers))
	}
	envoy := containers[0]
	if envoy.RestartPolicy != nil {
		t.Fatalf("conformance envoy RestartPolicy = %v, want nil", *envoy.RestartPolicy)
	}
	assertContainerSecurity(t, envoy.SecurityContext, 65532)
	for _, arg := range []string{"-c", "/etc/envoy/bootstrap.yaml", "--service-node", "$(POD_NAMESPACE)/$(GATEWAY_NAME)/$(POD_UID)", "--service-cluster", "apps/example", "--concurrency", "1", "--disable-hot-restart", "--drain-time-s", "30"} {
		if !slices.Contains(envoy.Args, arg) {
			t.Errorf("Envoy args do not contain %q: %v", arg, envoy.Args)
		}
	}
	assertHTTPProbe(t, "envoy startupProbe", envoy.StartupProbe, "/healthz", "health", 1, 2, 150)
	assertHTTPProbe(t, "envoy readinessProbe", envoy.ReadinessProbe, "/healthz", "health", 1, 2, 3)
	assertHTTPProbe(t, "envoy livenessProbe", envoy.LivenessProbe, "/healthz", "health", 10, 10, 3)
	if !hasContainerPort(envoy, 10080) || !hasContainerPort(envoy, 10443) || !hasContainerPort(envoy, EnvoyHealthPort) {
		t.Fatalf("Envoy ports = %v, want listener target ports and health", envoy.Ports)
	}
	if !hasMount(envoy, bootstrapVolumeName, "/etc/envoy", true) || !hasMount(envoy, xdsVolumeName, "/etc/flareway/xds", true) {
		t.Fatalf("Envoy mounts = %v, want bootstrap and xDS mounts", envoy.VolumeMounts)
	}
	if got := envoy.Resources.Requests.Cpu().String(); got != "10m" {
		t.Fatalf("Envoy CPU request = %q, want measured-baseline 10m", got)
	}
	if got := envoy.Resources.Requests.Memory().String(); got != "32Mi" {
		t.Fatalf("Envoy memory request = %q, want measured-baseline 32Mi", got)
	}
	assertXDSProjection(t, deployment.Spec.Template.Spec.Volumes, BootstrapConfigMapName(gw), XDSClientSecretName(gw))
}

func TestBuildDeploymentCloudflareReadyContract(t *testing.T) {
	gw := testGateway(false)
	gw.Cloudflare = &ir.Cloudflare{TokenSecretName: "flareway-tunnel-explicit"}
	cfg := testConfig(false)

	deployment := BuildDeployment(gw, cfg, BootstrapConfigMapName(gw), "hash")
	if got := deployment.Spec.Template.Spec.TerminationGracePeriodSeconds; got == nil || *got != 105 {
		t.Fatalf("termination grace = %v, want 105 for default 60s connector grace", got)
	}
	if got := containerNames(deployment.Spec.Template.Spec.InitContainers); !slices.Equal(got, []string{"envoy"}) {
		t.Fatalf("initContainers = %v, want [envoy]", got)
	}
	envoy := deployment.Spec.Template.Spec.InitContainers[0]
	if envoy.RestartPolicy == nil || *envoy.RestartPolicy != corev1.ContainerRestartPolicyAlways {
		t.Fatalf("envoy RestartPolicy = %v, want Always", envoy.RestartPolicy)
	}
	assertHTTPProbe(t, "envoy startupProbe", envoy.StartupProbe, "/healthz", "health", 1, 2, 150)
	if got := containerNames(deployment.Spec.Template.Spec.Containers); !slices.Equal(got, []string{"cloudflared"}) {
		t.Fatalf("containers = %v, want [cloudflared]", got)
	}
	cloudflared := deployment.Spec.Template.Spec.Containers[0]
	assertContainerSecurity(t, cloudflared.SecurityContext, 65532)
	if !slices.Equal(cloudflared.Args, []string{"tunnel", "run"}) {
		t.Fatalf("cloudflared args = %v", cloudflared.Args)
	}
	token := envVar(cloudflared, "TUNNEL_TOKEN")
	if token == nil || token.ValueFrom == nil || token.ValueFrom.SecretKeyRef == nil || token.ValueFrom.SecretKeyRef.Name != "flareway-tunnel-explicit" || token.ValueFrom.SecretKeyRef.Key != "token" {
		t.Fatalf("unexpected tunnel token source: %#v", token)
	}
	policy := BuildNetworkPolicy(gw, cfg, "operator-system")
	if policyHasIngressPort(policy.Spec.Ingress, 18080) || policyHasIngressPort(policy.Spec.Ingress, 443) || policyHasIngressPort(policy.Spec.Ingress, PrivateDNSReadyPort) {
		t.Fatalf("Cloudflare-mode public NetworkPolicy exposed loopback/private-only ports: %#v", policy.Spec.Ingress)
	}
	if !policyHasIngressPort(policy.Spec.Ingress, CloudflaredMetricsPort) || !policyHasIngressPort(policy.Spec.Ingress, EnvoyHealthPort) {
		t.Fatalf("Cloudflare-mode probe ports are missing: %#v", policy.Spec.Ingress)
	}
	if cloudflared.ReadinessProbe == nil || cloudflared.ReadinessProbe.HTTPGet.Path != "/ready" {
		t.Fatalf("unexpected cloudflared readiness probe: %#v", cloudflared.ReadinessProbe)
	}
	if cloudflared.LivenessProbe == nil || cloudflared.LivenessProbe.HTTPGet.Path != "/healthcheck" {
		t.Fatalf("unexpected cloudflared liveness probe: %#v", cloudflared.LivenessProbe)
	}
}

func TestBuildCloudflaredTransportProtocolUsesWireValues(t *testing.T) {
	for _, test := range []struct {
		protocol v1alpha1.ConnectorProtocol
		want     string
	}{
		{protocol: v1alpha1.ConnectorProtocolAuto, want: "auto"},
		{protocol: v1alpha1.ConnectorProtocolQUIC, want: "quic"},
		{protocol: v1alpha1.ConnectorProtocolHTTP2, want: "http2"},
	} {
		t.Run(string(test.protocol), func(t *testing.T) {
			gw := testGateway(false)
			gw.Cloudflare = &ir.Cloudflare{TokenSecretName: "flareway-tunnel-explicit"}
			cfg := testConfig(false)
			cfg.Spec.Connector.Protocol = test.protocol
			deployment := BuildDeployment(gw, cfg, BootstrapConfigMapName(gw), "hash")
			transport := envVar(deployment.Spec.Template.Spec.Containers[0], "TUNNEL_TRANSPORT_PROTOCOL")
			if transport == nil || transport.Value != test.want {
				t.Fatalf("cloudflared transport protocol = %#v, want %q", transport, test.want)
			}
		})
	}
}

func TestBuildPrivateDNSDataplaneIsPodLocal(t *testing.T) {
	gw := testGateway(false)
	gw.Cloudflare = &ir.Cloudflare{TokenSecretName: "flareway-tunnel-private"}
	gw.Listeners = []ir.Listener{
		{Name: "exact", Hostname: "admin.internal.example", Port: 443, EnvoyPort: 443, Protocol: "HTTPS", Exposure: ir.ExposurePrivate, Binding: ir.ListenerBindingLoopback},
		{Name: "wildcard", Hostname: "*.apps.internal.example", Port: 443, EnvoyPort: 443, Protocol: "HTTPS", Exposure: ir.ExposurePrivate, Binding: ir.ListenerBindingLoopback},
	}
	cfg := testConfig(false)

	configMap := BuildPrivateDNSConfigMap(gw)
	if configMap == nil {
		t.Fatal("private DNS ConfigMap was not built")
	}
	corefile := configMap.Data["Corefile"]
	for _, want := range []string{
		"bind 127.0.0.1",
		"ready :8181",
		"127.0.0.1 admin.internal.example",
		`match "^[^.]+[.]apps[.]internal[.]example[.]?$"`,
		`answer "{{ .Name }} 30 IN A 127.0.0.1"`,
		"forward . /etc/resolv.conf",
	} {
		if !strings.Contains(corefile, want) {
			t.Errorf("Corefile does not contain %q:\n%s", want, corefile)
		}
	}

	deployment := BuildDeployment(gw, cfg, BootstrapConfigMapName(gw), "hash")
	if got := deployment.Spec.Template.Labels[PrivateDNSReadyProbeLabelKey]; got != "true" {
		t.Fatalf("pod template label %s = %q, want %q", PrivateDNSReadyProbeLabelKey, got, "true")
	}
	if got := containerNames(deployment.Spec.Template.Spec.InitContainers); !slices.Equal(got, []string{"dns", "envoy"}) {
		t.Fatalf("initContainers = %v, want [dns, envoy]", got)
	}
	if got := containerNames(deployment.Spec.Template.Spec.Containers); !slices.Equal(got, []string{"cloudflared"}) {
		t.Fatalf("containers = %v, want [cloudflared]", got)
	}
	dns := deployment.Spec.Template.Spec.InitContainers[0]
	if dns.RestartPolicy == nil || *dns.RestartPolicy != corev1.ContainerRestartPolicyAlways {
		t.Fatalf("dns RestartPolicy = %v, want Always", dns.RestartPolicy)
	}
	if !hasContainerPort(dns, PrivateDNSReadyPort) {
		t.Fatalf("dns ports = %v, want ready port %d", dns.Ports, PrivateDNSReadyPort)
	}
	assertHTTPProbe(t, "dns startupProbe", dns.StartupProbe, "/ready", "ready", 1, 1, 30)
	assertHTTPProbe(t, "dns readinessProbe", dns.ReadinessProbe, "/ready", "ready", 1, 5, 3)
	if dns.LivenessProbe != nil {
		t.Fatalf("dns LivenessProbe = %#v, want nil (avoid :8080 reservation or spurious CoreDNS kills)", dns.LivenessProbe)
	}
	envoy := deployment.Spec.Template.Spec.InitContainers[1]
	if envoy.RestartPolicy == nil || *envoy.RestartPolicy != corev1.ContainerRestartPolicyAlways {
		t.Fatalf("envoy RestartPolicy = %v, want Always", envoy.RestartPolicy)
	}
	if envoy.SecurityContext == nil || envoy.SecurityContext.Capabilities == nil ||
		!slices.Contains(envoy.SecurityContext.Capabilities.Add, corev1.Capability("NET_BIND_SERVICE")) {
		t.Fatalf("private Envoy capabilities = %#v", envoy.SecurityContext)
	}
	cloudflared := deployment.Spec.Template.Spec.Containers[0]
	if resolver := envVar(cloudflared, "TUNNEL_DNS_RESOLVER_ADDRS"); resolver == nil || resolver.Value != "127.0.0.1:53" {
		t.Fatalf("cloudflared DNS resolver = %#v", resolver)
	}
	if !hasMount(dns, privateDNSVolumeName, "/etc/coredns", true) {
		t.Fatalf("DNS mounts = %v", dns.VolumeMounts)
	}
	if dns.SecurityContext == nil || dns.SecurityContext.Capabilities == nil ||
		!slices.Contains(dns.SecurityContext.Capabilities.Add, corev1.Capability("NET_BIND_SERVICE")) {
		t.Fatalf("DNS capabilities = %#v", dns.SecurityContext)
	}
	policy := BuildNetworkPolicy(gw, cfg, "operator-system")
	if policyHasIngressPort(policy.Spec.Ingress, 443) || policyHasIngressPort(policy.Spec.Ingress, 8181) {
		t.Fatalf("shared private NetworkPolicy exposed private/probe ports across old Pods: %#v", policy.Spec.Ingress)
	}
	probePolicy := BuildPrivateDNSProbeNetworkPolicy(gw, cfg, "hash")
	if probePolicy == nil || !policyHasIngressPort(probePolicy.Spec.Ingress, 8181) {
		t.Fatalf("private-dns-probe NetworkPolicy = %#v, want port 8181 ingress", probePolicy)
	}
	if probePolicy.Spec.PodSelector.MatchLabels[PrivateDNSReadyProbeLabelKey] != "true" {
		t.Fatalf("private-dns-probe selector = %#v, want %s=true", probePolicy.Spec.PodSelector.MatchLabels, PrivateDNSReadyProbeLabelKey)
	}
	if !hasMatchExpression(probePolicy.Spec.PodSelector.MatchExpressions, ConfigHashKey, metav1.LabelSelectorOpIn, []string{configHashLabel("hash")}) {
		t.Fatalf("private-dns-probe matchExpressions = %#v, want %s in [%s]", probePolicy.Spec.PodSelector.MatchExpressions, ConfigHashKey, configHashLabel("hash"))
	}
}

func TestBuildPrivateDNSPodIPFallbackRequiresRecordedBinding(t *testing.T) {
	gw := testGateway(false)
	gw.Listeners = []ir.Listener{{
		Name: "private", Hostname: "admin.internal.example", Port: 443, EnvoyPort: 443,
		Protocol: "HTTPS", Exposure: ir.ExposurePrivate, Binding: ir.ListenerBindingPodIP,
	}}
	configMap := BuildPrivateDNSConfigMap(gw)
	if configMap == nil || !strings.Contains(configMap.Data["Corefile"], "{$POD_IP} admin.internal.example") {
		t.Fatalf("PodIP fallback Corefile = %#v", configMap)
	}
	gw.Listeners[0].Binding = ir.ListenerBindingLoopback
	configMap = BuildPrivateDNSConfigMap(gw)
	if strings.Contains(configMap.Data["Corefile"], "{$POD_IP}") {
		t.Fatal("PodIP fallback activated without the recorded PodIP binding")
	}
}

func TestQA1D1_PrivateDNSMixedPodIPAndLoopbackBindings(t *testing.T) {
	gw := testGateway(false)
	gw.Listeners = []ir.Listener{
		{Name: "pod-exact", Hostname: "pod.internal.example", Port: 443, EnvoyPort: 443, Protocol: "HTTPS", Exposure: ir.ExposurePrivate, Binding: ir.ListenerBindingPodIP},
		{Name: "loop-exact", Hostname: "loop.internal.example", Port: 8443, EnvoyPort: 8443, Protocol: "HTTPS", Exposure: ir.ExposurePrivate, Binding: ir.ListenerBindingLoopback},
		{Name: "pod-wild", Hostname: "*.pod.internal.example", Port: 9443, EnvoyPort: 9443, Protocol: "HTTPS", Exposure: ir.ExposurePrivate, Binding: ir.ListenerBindingPodIP},
		{Name: "loop-wild", Hostname: "*.loop.internal.example", Port: 10443, EnvoyPort: 10443, Protocol: "HTTPS", Exposure: ir.ExposurePrivate, Binding: ir.ListenerBindingLoopback},
	}
	configMap := BuildPrivateDNSConfigMap(gw)
	if configMap == nil {
		t.Fatal("private DNS ConfigMap was not built")
	}
	corefile := configMap.Data["Corefile"]
	for _, want := range []string{
		"{$POD_IP} pod.internal.example",
		"127.0.0.1 loop.internal.example",
		`match "^[^.]+[.]pod[.]internal[.]example[.]?$"`,
		`answer "{{ .Name }} 30 IN A {$POD_IP}"`,
		`match "^[^.]+[.]loop[.]internal[.]example[.]?$"`,
		`answer "{{ .Name }} 30 IN A 127.0.0.1"`,
	} {
		if !strings.Contains(corefile, want) {
			t.Errorf("mixed Corefile missing %q:\n%s", want, corefile)
		}
	}
	for _, forbid := range []string{
		"{$POD_IP} loop.internal.example",
		"127.0.0.1 pod.internal.example",
	} {
		if strings.Contains(corefile, forbid) {
			t.Errorf("mixed Corefile leaked wrong binding %q:\n%s", forbid, corefile)
		}
	}

	// Mixed conflict on the same normalized hostname must be order-independent and deterministic.
	gwA := testGateway(false)
	gwA.Listeners = []ir.Listener{
		{Name: "loop", Hostname: "shared.internal.example.", Port: 443, EnvoyPort: 443, Protocol: "HTTPS", Exposure: ir.ExposurePrivate, Binding: ir.ListenerBindingLoopback},
		{Name: "pod", Hostname: "SHARED.internal.example", Port: 8443, EnvoyPort: 8443, Protocol: "HTTPS", Exposure: ir.ExposurePrivate, Binding: ir.ListenerBindingPodIP},
	}
	gwB := testGateway(false)
	gwB.Listeners = []ir.Listener{gwA.Listeners[1], gwA.Listeners[0]}
	coreA := BuildPrivateDNSConfigMap(gwA).Data["Corefile"]
	coreB := BuildPrivateDNSConfigMap(gwB).Data["Corefile"]
	if coreA != coreB {
		t.Fatalf("same-hostname mixed binding depends on listener order:\nA:\n%s\nB:\n%s", coreA, coreB)
	}
}

func TestQA1D2_PrivateDNSWildcardPodIPDoesNotOverrideExactLoopback(t *testing.T) {
	gw := testGateway(false)
	gw.Listeners = []ir.Listener{
		{Name: "pod-wild", Hostname: "*.internal.example", Port: 443, EnvoyPort: 443, Protocol: "HTTPS", Exposure: ir.ExposurePrivate, Binding: ir.ListenerBindingPodIP},
		{Name: "loop-exact", Hostname: "admin.internal.example", Port: 8443, EnvoyPort: 8443, Protocol: "HTTPS", Exposure: ir.ExposurePrivate, Binding: ir.ListenerBindingLoopback},
	}
	corefile := BuildPrivateDNSConfigMap(gw).Data["Corefile"]

	// Because CoreDNS executes `template` before `hosts` regardless of Corefile order,
	// an exact loopback override must appear in a `template IN A` block BEFORE the
	// overlapping PodIP wildcard `template IN A` block.
	exactMatch := `match "^admin[.]internal[.]example[.]?$"`
	exactAnswer := `answer "{{ .Name }} 30 IN A 127.0.0.1"`
	wildMatch := `match "^[^.]+[.]internal[.]example[.]?$"`
	wildAnswer := `answer "{{ .Name }} 30 IN A {$POD_IP}"`

	exactIdx := strings.Index(corefile, exactMatch)
	wildIdx := strings.Index(corefile, wildMatch)
	if exactIdx < 0 || wildIdx < 0 || exactIdx >= wildIdx {
		t.Fatalf("exact template override must appear before wildcard template:\n%s", corefile)
	}
	if !strings.Contains(corefile[exactIdx:wildIdx], exactAnswer) {
		t.Fatalf("exact template override missing loopback answer:\n%s", corefile)
	}
	if !strings.Contains(corefile[wildIdx:], wildAnswer) {
		t.Fatalf("wildcard template missing PodIP answer:\n%s", corefile)
	}
}

func TestQA1D3_PrivateDNSReverseOverlapLoopbackWildcardBeatsExactPodIP(t *testing.T) {
	gw := testGateway(false)
	gw.Listeners = []ir.Listener{
		{Name: "loop-wild", Hostname: "*.internal.example", Port: 443, EnvoyPort: 443, Protocol: "HTTPS", Exposure: ir.ExposurePrivate, Binding: ir.ListenerBindingLoopback},
		{Name: "pod-exact", Hostname: "admin.internal.example", Port: 8443, EnvoyPort: 8443, Protocol: "HTTPS", Exposure: ir.ExposurePrivate, Binding: ir.ListenerBindingPodIP},
	}
	corefile := BuildPrivateDNSConfigMap(gw).Data["Corefile"]

	// A Loopback wildcard binds strictly to 127.0.0.1, whereas a PodIP listener binds
	// 0.0.0.0 (which also accepts 127.0.0.1). CoreDNS must NOT return {$POD_IP} for
	// admin.internal.example; 127.0.0.1 must take precedence.
	if strings.Contains(corefile, "{$POD_IP}") {
		t.Fatalf("exact PodIP host leaked {$POD_IP} despite overlapping loopback wildcard:\n%s", corefile)
	}
	if !strings.Contains(corefile, `match "^[^.]+[.]internal[.]example[.]?$"`) ||
		!strings.Contains(corefile, `answer "{{ .Name }} 30 IN A 127.0.0.1"`) ||
		!strings.Contains(corefile, "127.0.0.1 admin.internal.example") {
		t.Fatalf("loopback wildcard/exact Corefile missing expected 127.0.0.1 answers:\n%s", corefile)
	}
}

func TestQA1REG5_PrivateDNSHomogeneousBindingsPreserved(t *testing.T) {
	for _, binding := range []string{ir.ListenerBindingLoopback, ir.ListenerBindingPodIP} {
		wantAddr := "127.0.0.1"
		forbidAddr := "{$POD_IP}"
		if binding == ir.ListenerBindingPodIP {
			wantAddr = "{$POD_IP}"
			forbidAddr = "127.0.0.1 "
		}
		gw := testGateway(false)
		gw.Listeners = []ir.Listener{
			{Name: "exact", Hostname: "admin.internal.example", Port: 443, EnvoyPort: 443, Protocol: "HTTPS", Exposure: ir.ExposurePrivate, Binding: binding},
			{Name: "wild", Hostname: "*.apps.internal.example", Port: 8443, EnvoyPort: 8443, Protocol: "HTTPS", Exposure: ir.ExposurePrivate, Binding: binding},
		}
		corefile := BuildPrivateDNSConfigMap(gw).Data["Corefile"]
		if !strings.Contains(corefile, wantAddr+" admin.internal.example") ||
			!strings.Contains(corefile, `answer "{{ .Name }} 30 IN A `+wantAddr+`"`) {
			t.Fatalf("homogeneous %s Corefile missing expected answers:\n%s", binding, corefile)
		}
		if binding == ir.ListenerBindingPodIP && strings.Contains(corefile, forbidAddr) {
			t.Fatalf("homogeneous PodIP Corefile retained loopback host answer:\n%s", corefile)
		}
		if binding == ir.ListenerBindingLoopback && strings.Contains(corefile, forbidAddr) {
			t.Fatalf("homogeneous Loopback Corefile leaked PodIP answer:\n%s", corefile)
		}
	}
}

func TestBuildServiceMapsListenerPorts(t *testing.T) {
	gw := testGateway(true)
	gw.Listeners = append(gw.Listeners, ir.Listener{Name: "http-other", Port: 80, EnvoyPort: 10080, Protocol: "HTTP", Exposure: ir.ExposurePublic})
	cfg := testConfig(true)
	service := BuildService(gw, cfg)

	if service.APIVersion != "v1" || service.Kind != "Service" {
		t.Fatalf("unexpected type metadata: %s %s", service.APIVersion, service.Kind)
	}
	assertGatewayOwner(t, service.OwnerReferences, gw.UID)
	if service.Spec.Type != corev1.ServiceTypeLoadBalancer {
		t.Fatalf("service type = %s, want LoadBalancer", service.Spec.Type)
	}
	if len(service.Spec.Ports) != 2 {
		t.Fatalf("service ports = %v, want 2", service.Spec.Ports)
	}
	if service.Spec.Ports[0].Port != 80 || service.Spec.Ports[0].TargetPort.IntVal != 10080 {
		t.Fatalf("HTTP service port = %#v", service.Spec.Ports[0])
	}
	if service.Spec.Ports[1].Port != 443 || service.Spec.Ports[1].TargetPort.IntVal != 10443 {
		t.Fatalf("HTTPS service port = %#v", service.Spec.Ports[1])
	}

	cfg.Spec.Conformance.ServiceType = corev1.ServiceTypeClusterIP
	if got := BuildService(gw, cfg).Spec.Type; got != corev1.ServiceTypeClusterIP {
		t.Fatalf("configured service type = %s, want ClusterIP", got)
	}
}

func TestBuildServiceExistsOnlyInConformanceMode(t *testing.T) {
	// Cloudflare mode binds public listeners to loopback ports allocated per
	// protection domain, so a listener Service would publish a port nothing
	// can reach.
	cloudflare := testGateway(false)
	cloudflare.Listeners = []ir.Listener{
		{Name: "public", Port: 443, EnvoyPort: 18080, Protocol: "HTTPS", Exposure: ir.ExposurePublic},
		{Name: "private", Port: 8443, EnvoyPort: 8443, Protocol: "HTTPS", Exposure: ir.ExposurePrivate, Binding: ir.ListenerBindingPodIP},
	}
	if service := BuildService(cloudflare, testConfig(false)); service != nil {
		t.Fatalf("Cloudflare-mode Service = %#v, want none", service.Spec)
	}

	for name, tc := range map[string]struct {
		gateway bool
		config  bool
	}{
		"Gateway conformance flag": {gateway: true},
		"class conformance flag":   {config: true},
	} {
		t.Run(name, func(t *testing.T) {
			gw := testGateway(tc.gateway)
			if service := BuildService(gw, testConfig(tc.config)); service == nil {
				t.Fatal("conformance-mode Service was not built")
			}
		})
	}
}

func TestBuildServiceSkipsNonPositiveListenerPorts(t *testing.T) {
	gw := testGateway(true)
	gw.Listeners = []ir.Listener{
		{Name: "https", Port: 443, EnvoyPort: 10443, Protocol: "HTTPS", Exposure: ir.ExposurePublic},
		{Name: "stale", Port: 0, EnvoyPort: 10080, Protocol: "HTTP", Exposure: ir.ExposurePublic},
	}

	service := BuildService(gw, testConfig(true))
	if len(service.Spec.Ports) != 1 {
		t.Fatalf("service ports = %v, want only the valid listener port", service.Spec.Ports)
	}
	port := service.Spec.Ports[0]
	if port.Port != 443 || port.TargetPort.IntVal != 10443 {
		t.Fatalf("service port = %#v, want 443 -> 10443", port)
	}
	if service.Spec.Selector == nil {
		t.Fatal("service selector = nil, want pod selector for the valid listener")
	}
}

func TestGatewayInfrastructureMetadataPropagation(t *testing.T) {
	gw := testGateway(true)
	gw.InfrastructureLabels = map[string]string{
		"example.com/team":      "platform",
		GatewayLabelKey:         "user-value",
		ManagedByLabelKey:       "user-value",
		StandardGatewayLabelKey: "user-value",
		ConfigHashKey:           "user-value",
	}
	gw.InfrastructureAnnotations = map[string]string{
		"example.com/note": "from-gateway",
		ManagedByLabelKey:  "user-value",
		ConfigHashKey:      "user-value",
	}
	const configHash = "operator-config-hash"

	deployment := BuildDeployment(gw, testConfig(true), BootstrapConfigMapName(gw), configHash)
	service := BuildService(gw, testConfig(true))

	for target, labels := range map[string]map[string]string{
		"Deployment":   deployment.Labels,
		"Pod template": deployment.Spec.Template.Labels,
		"Service":      service.Labels,
	} {
		if labels["example.com/team"] != "platform" {
			t.Errorf("%s did not receive infrastructure label: %v", target, labels)
		}
		if labels[GatewayLabelKey] != gatewayLabelValue(gw) ||
			labels[ManagedByLabelKey] != "flareway" ||
			labels[StandardGatewayLabelKey] != gw.Key.Name {
			t.Errorf("%s operator identity labels did not win conflicts: %v", target, labels)
		}
	}
	if deployment.Labels[ConfigHashKey] != configHashLabel(configHash) ||
		deployment.Spec.Template.Labels[ConfigHashKey] != configHashLabel(configHash) {
		t.Fatalf("operator config hash label did not win conflict: deployment=%q pod=%q", deployment.Labels[ConfigHashKey], deployment.Spec.Template.Labels[ConfigHashKey])
	}
	if service.Labels[ConfigHashKey] != "user-value" {
		t.Fatalf("Service non-required config hash label = %q, want propagated user value", service.Labels[ConfigHashKey])
	}
	for target, annotations := range map[string]map[string]string{
		"Deployment":   deployment.Annotations,
		"Pod template": deployment.Spec.Template.Annotations,
		"Service":      service.Annotations,
	} {
		if annotations["example.com/note"] != "from-gateway" {
			t.Errorf("%s did not receive infrastructure annotation: %v", target, annotations)
		}
		if annotations[ManagedByLabelKey] != managedByValue(gw) {
			t.Errorf("%s managed-by annotation did not win conflict: %v", target, annotations)
		}
	}
	if deployment.Annotations[ConfigHashKey] != configHash ||
		deployment.Spec.Template.Annotations[ConfigHashKey] != configHash {
		t.Fatalf("operator config hash annotation did not win conflict: deployment=%q pod=%q", deployment.Annotations[ConfigHashKey], deployment.Spec.Template.Annotations[ConfigHashKey])
	}
	if service.Annotations[ConfigHashKey] != "user-value" {
		t.Fatalf("Service non-required config hash annotation = %q, want propagated user value", service.Annotations[ConfigHashKey])
	}
	if _, exists := deployment.Spec.Selector.MatchLabels[StandardGatewayLabelKey]; exists {
		t.Fatal("standard Gateway label must not enter immutable Deployment selector")
	}
	if _, exists := deployment.Spec.Selector.MatchLabels["example.com/team"]; exists {
		t.Fatal("infrastructure labels must not enter immutable Deployment selector")
	}
	if _, exists := service.Spec.Selector[StandardGatewayLabelKey]; exists {
		t.Fatal("standard Gateway label must not enter Service selector")
	}
	if _, exists := service.Spec.Selector["example.com/team"]; exists {
		t.Fatal("infrastructure labels must not enter Service selector")
	}
}

func TestBuildServiceWithNoValidListenersIsFailClosed(t *testing.T) {
	gw := testGateway(true)
	gw.Listeners = nil

	service := BuildService(gw, testConfig(true))
	if service.Spec.Type != corev1.ServiceTypeClusterIP {
		t.Fatalf("service type = %s, want fail-closed ClusterIP", service.Spec.Type)
	}
	if service.Spec.Selector != nil {
		t.Fatalf("service selector = %v, want nil so no endpoints are selected", service.Spec.Selector)
	}
	if len(service.Spec.Ports) != 1 {
		t.Fatalf("service ports = %v, want one structurally valid fail-closed port", service.Spec.Ports)
	}
	port := service.Spec.Ports[0]
	if port.Name != "health" || port.Port != EnvoyHealthPort || port.TargetPort.IntVal != EnvoyHealthPort {
		t.Fatalf("fail-closed service port = %#v", port)
	}
}

func TestBuildServiceWithOnlyNonPositiveListenerPortsIsFailClosed(t *testing.T) {
	gw := testGateway(true)
	gw.Listeners = []ir.Listener{
		{Name: "stale-zero", Port: 0, EnvoyPort: 10080, Protocol: "HTTP", Exposure: ir.ExposurePublic},
		{Name: "stale-negative", Port: -1, EnvoyPort: 10443, Protocol: "HTTPS", Exposure: ir.ExposurePublic},
	}

	service := BuildService(gw, testConfig(true))
	if service.Spec.Selector != nil {
		t.Fatalf("service selector = %v, want nil so no endpoints are selected", service.Spec.Selector)
	}
	if service.Spec.Type != corev1.ServiceTypeClusterIP {
		t.Fatalf("service type = %s, want %s for all-invalid listeners", service.Spec.Type, corev1.ServiceTypeClusterIP)
	}
	if len(service.Spec.Ports) != 1 {
		t.Fatalf("service ports = %v, want one structurally valid fail-closed port", service.Spec.Ports)
	}
	port := service.Spec.Ports[0]
	if port.Name != "health" || port.Port != EnvoyHealthPort || port.TargetPort.IntVal != EnvoyHealthPort {
		t.Fatalf("fail-closed service port = %#v", port)
	}
}

func TestBuildBootstrapConfigMapContainsDeltaMTLSAndHealth(t *testing.T) {
	gw := testGateway(true)
	configMap, err := BuildBootstrapConfigMap(gw, testConfig(true))
	if err != nil {
		t.Fatalf("BuildBootstrapConfigMap() error = %v", err)
	}
	if configMap.APIVersion != "v1" || configMap.Kind != "ConfigMap" {
		t.Fatalf("unexpected type metadata: %s %s", configMap.APIVersion, configMap.Kind)
	}
	assertGatewayOwner(t, configMap.OwnerReferences, gw.UID)

	bootstrapYAML := configMap.Data["bootstrap.yaml"]
	for _, want := range []string{
		`cluster: "apps/example"`,
		"address: 127.0.0.1\n      port_value: 19000",
		"address: 0.0.0.0\n        port_value: 19001",
		"exact: \"/healthz\"",
		"api_type: DELTA_GRPC",
		"flareway-xds.flareway-system.svc.cluster.local",
		"path: /etc/flareway/xds/client-secret.yaml",
		"path: /etc/flareway/xds/ca-secret.yaml",
	} {
		if !strings.Contains(bootstrapYAML, want) {
			t.Errorf("bootstrap does not contain %q", want)
		}
	}
	for key, want := range map[string][]string{
		"client-secret.yaml": {"name: xds-client", "/etc/flareway/xds/tls.crt", "/etc/flareway/xds/tls.key", "watched_directory"},
		"ca-secret.yaml":     {"name: xds-ca", "/etc/flareway/xds/ca.crt", "watched_directory"},
	} {
		for _, fragment := range want {
			if !strings.Contains(configMap.Data[key], fragment) {
				t.Errorf("%s does not contain %q", key, fragment)
			}
		}
	}
}

func TestBuildPDBAndNetworkPolicyContract(t *testing.T) {
	gw := testGateway(true)
	cfg := testConfig(true)

	pdb := BuildPDB(gw, cfg)
	if pdb.APIVersion != "policy/v1" || pdb.Kind != "PodDisruptionBudget" {
		t.Fatalf("unexpected PDB type metadata: %s %s", pdb.APIVersion, pdb.Kind)
	}
	assertGatewayOwner(t, pdb.OwnerReferences, gw.UID)

	policy := BuildNetworkPolicy(gw, cfg, "operator-system")
	if policy.APIVersion != "networking.k8s.io/v1" || policy.Kind != "NetworkPolicy" {
		t.Fatalf("unexpected NetworkPolicy type metadata: %s %s", policy.APIVersion, policy.Kind)
	}
	assertGatewayOwner(t, policy.OwnerReferences, gw.UID)

	if len(policy.Spec.PolicyTypes) != 2 || string(policy.Spec.PolicyTypes[0]) != "Ingress" || string(policy.Spec.PolicyTypes[1]) != "Egress" {
		t.Fatalf("policy types = %v", policy.Spec.PolicyTypes)
	}
	if !policyHasIngressPort(policy.Spec.Ingress, 10080) || !policyHasIngressPort(policy.Spec.Ingress, 10443) || !policyHasIngressPort(policy.Spec.Ingress, EnvoyHealthPort) {
		t.Fatalf("ingress rules do not expose listener and health ports: %#v", policy.Spec.Ingress)
	}
	for _, port := range []int32{53, XDSPort, 8080} {
		if !policyHasEgressPort(policy.Spec.Egress, port) {
			t.Errorf("egress rules do not allow port %d", port)
		}
	}
	if policyHasEgressPort(policy.Spec.Egress, 80) {
		t.Error("egress allows Service port 80 instead of EndpointSlice target port 8080")
	}
}

func TestBuildPDBDisruptionBudgetByReplicas(t *testing.T) {
	gw := testGateway(true)
	configWithReplicas := func(replicas *int32) *v1alpha1.GatewayClassConfig {
		cfg := testConfig(true)
		cfg.Spec.Connector.Replicas = replicas
		return cfg
	}
	for _, test := range []struct {
		name            string
		cfg             *v1alpha1.GatewayClassConfig
		minAvailable    int32
		unhealthyPolicy *policyv1.UnhealthyPodEvictionPolicyType
	}{
		{name: "singleton connector", cfg: configWithReplicas(ptr.To[int32](1)), minAvailable: 0, unhealthyPolicy: ptr.To(policyv1.AlwaysAllow)},
		{name: "two connectors", cfg: configWithReplicas(ptr.To[int32](2)), minAvailable: 1},
		{name: "five connectors", cfg: configWithReplicas(ptr.To[int32](5)), minAvailable: 1},
		{name: "nil config defaults to two", cfg: nil, minAvailable: 1},
		{name: "unset replicas defaults to two", cfg: configWithReplicas(nil), minAvailable: 1},
	} {
		t.Run(test.name, func(t *testing.T) {
			pdb := BuildPDB(gw, test.cfg)
			if pdb.Spec.MinAvailable == nil || pdb.Spec.MinAvailable.IntVal != test.minAvailable {
				t.Fatalf("minAvailable = %#v, want %d", pdb.Spec.MinAvailable, test.minAvailable)
			}
			if !reflect.DeepEqual(pdb.Spec.UnhealthyPodEvictionPolicy, test.unhealthyPolicy) {
				t.Fatalf("unhealthyPodEvictionPolicy = %#v, want %#v", pdb.Spec.UnhealthyPodEvictionPolicy, test.unhealthyPolicy)
			}
		})
	}
}

func TestBuildDeploymentDefaultSchedulingContract(t *testing.T) {
	for _, test := range []struct {
		name string
		gw   *ir.Gateway
		cfg  *v1alpha1.GatewayClassConfig
	}{
		{name: "nil config", gw: testGateway(false), cfg: nil},
		{name: "config without scheduling", gw: testGateway(false), cfg: testConfig(false)},
		{name: "conformance mode", gw: testGateway(true), cfg: testConfig(true)},
	} {
		t.Run(test.name, func(t *testing.T) {
			deployment := BuildDeployment(test.gw, test.cfg, BootstrapConfigMapName(test.gw), "hash")
			podSpec := deployment.Spec.Template.Spec
			assertDefaultAntiAffinity(t, test.gw, podSpec.Affinity)
			if podSpec.NodeSelector != nil || podSpec.Tolerations != nil || podSpec.TopologySpreadConstraints != nil {
				t.Fatalf("unexpected placement fields: nodeSelector=%v tolerations=%v topologySpread=%v", podSpec.NodeSelector, podSpec.Tolerations, podSpec.TopologySpreadConstraints)
			}
		})
	}
}

func TestBuildDeploymentAppliesConfiguredScheduling(t *testing.T) {
	gw := testGateway(false)
	cfg := testConfig(false)
	toleration := corev1.Toleration{Key: "dedicated", Operator: corev1.TolerationOpEqual, Value: "dataplane", Effect: corev1.TaintEffectNoSchedule}
	spread := corev1.TopologySpreadConstraint{
		MaxSkew:           1,
		TopologyKey:       "topology.kubernetes.io/zone",
		WhenUnsatisfiable: corev1.ScheduleAnyway,
		LabelSelector:     &metav1.LabelSelector{MatchLabels: map[string]string{"app.kubernetes.io/name": "flareway-gateway"}},
	}
	nodeAffinity := &corev1.NodeAffinity{
		RequiredDuringSchedulingIgnoredDuringExecution: &corev1.NodeSelector{
			NodeSelectorTerms: []corev1.NodeSelectorTerm{{
				MatchExpressions: []corev1.NodeSelectorRequirement{{
					Key:      "node.kubernetes.io/instance-type",
					Operator: corev1.NodeSelectorOpIn,
					Values:   []string{"dataplane"},
				}},
			}},
		},
	}
	cfg.Spec.Scheduling = v1alpha1.DataplaneSchedulingSpec{
		NodeSelector:              map[string]string{"kubernetes.io/os": "linux"},
		Tolerations:               []corev1.Toleration{toleration},
		Affinity:                  &corev1.Affinity{NodeAffinity: nodeAffinity},
		TopologySpreadConstraints: []corev1.TopologySpreadConstraint{spread},
	}

	podSpec := BuildDeployment(gw, cfg, BootstrapConfigMapName(gw), "hash").Spec.Template.Spec
	if !reflect.DeepEqual(podSpec.NodeSelector, cfg.Spec.Scheduling.NodeSelector) {
		t.Fatalf("nodeSelector = %v, want %v", podSpec.NodeSelector, cfg.Spec.Scheduling.NodeSelector)
	}
	if !reflect.DeepEqual(podSpec.Tolerations, cfg.Spec.Scheduling.Tolerations) {
		t.Fatalf("tolerations = %v, want %v", podSpec.Tolerations, cfg.Spec.Scheduling.Tolerations)
	}
	if !reflect.DeepEqual(podSpec.TopologySpreadConstraints, cfg.Spec.Scheduling.TopologySpreadConstraints) {
		t.Fatalf("topologySpreadConstraints = %v, want %v", podSpec.TopologySpreadConstraints, cfg.Spec.Scheduling.TopologySpreadConstraints)
	}
	if podSpec.Affinity == nil || !reflect.DeepEqual(podSpec.Affinity.NodeAffinity, nodeAffinity) {
		t.Fatalf("nodeAffinity = %#v, want configured term", podSpec.Affinity)
	}
	assertDefaultAntiAffinity(t, gw, podSpec.Affinity)
}

func TestBuildDeploymentUserPodAntiAffinityReplacesDefault(t *testing.T) {
	gw := testGateway(false)
	cfg := testConfig(false)
	cfg.Spec.Scheduling.Affinity = &corev1.Affinity{
		PodAntiAffinity: &corev1.PodAntiAffinity{
			RequiredDuringSchedulingIgnoredDuringExecution: []corev1.PodAffinityTerm{{
				TopologyKey:   "topology.kubernetes.io/zone",
				LabelSelector: &metav1.LabelSelector{MatchLabels: map[string]string{"team": "edge"}},
			}},
		},
	}

	affinity := BuildDeployment(gw, cfg, BootstrapConfigMapName(gw), "hash").Spec.Template.Spec.Affinity
	if affinity == nil || affinity.PodAntiAffinity == nil {
		t.Fatalf("podAntiAffinity missing: %#v", affinity)
	}
	antiAffinity := affinity.PodAntiAffinity
	if len(antiAffinity.RequiredDuringSchedulingIgnoredDuringExecution) != 1 || antiAffinity.RequiredDuringSchedulingIgnoredDuringExecution[0].TopologyKey != "topology.kubernetes.io/zone" {
		t.Fatalf("required terms = %#v, want the configured zone term", antiAffinity.RequiredDuringSchedulingIgnoredDuringExecution)
	}
	if len(antiAffinity.PreferredDuringSchedulingIgnoredDuringExecution) != 0 {
		t.Fatalf("preferred terms = %#v, want none (user anti-affinity replaces the default)", antiAffinity.PreferredDuringSchedulingIgnoredDuringExecution)
	}
}

func TestBuildDeploymentPodAntiAffinityOptOut(t *testing.T) {
	nodeAffinity := &corev1.NodeAffinity{
		RequiredDuringSchedulingIgnoredDuringExecution: &corev1.NodeSelector{
			NodeSelectorTerms: []corev1.NodeSelectorTerm{{
				MatchExpressions: []corev1.NodeSelectorRequirement{{
					Key:      "node.kubernetes.io/instance-type",
					Operator: corev1.NodeSelectorOpIn,
					Values:   []string{"dataplane"},
				}},
			}},
		},
	}
	for _, test := range []struct {
		name         string
		affinity     *corev1.Affinity
		wantAffinity bool
		wantTerm     bool
	}{
		{name: "empty podAntiAffinity opts out", affinity: &corev1.Affinity{PodAntiAffinity: &corev1.PodAntiAffinity{}}, wantAffinity: false},
		{name: "empty preferred list opts out", affinity: &corev1.Affinity{PodAntiAffinity: &corev1.PodAntiAffinity{PreferredDuringSchedulingIgnoredDuringExecution: []corev1.WeightedPodAffinityTerm{}}}, wantAffinity: false},
		{name: "opt out keeps other affinity", affinity: &corev1.Affinity{NodeAffinity: nodeAffinity, PodAntiAffinity: &corev1.PodAntiAffinity{}}, wantAffinity: true},
		{name: "empty affinity still gets default", affinity: &corev1.Affinity{}, wantAffinity: true, wantTerm: true},
		{name: "empty nodeAffinity normalized", affinity: &corev1.Affinity{NodeAffinity: &corev1.NodeAffinity{}}, wantAffinity: true, wantTerm: true},
		{name: "empty podAffinity normalized", affinity: &corev1.Affinity{PodAffinity: &corev1.PodAffinity{}}, wantAffinity: true, wantTerm: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			gw := testGateway(false)
			cfg := testConfig(false)
			cfg.Spec.Scheduling.Affinity = test.affinity

			affinity := BuildDeployment(gw, cfg, BootstrapConfigMapName(gw), "hash").Spec.Template.Spec.Affinity
			if !test.wantAffinity {
				if affinity != nil {
					t.Fatalf("affinity = %#v, want nil so SSA removes applied anti-affinity", affinity)
				}
				return
			}
			if affinity == nil {
				t.Fatal("affinity missing")
			}
			if test.wantTerm {
				assertDefaultAntiAffinity(t, gw, affinity)
				if affinity.NodeAffinity != nil || affinity.PodAffinity != nil {
					t.Fatalf("empty affinity fields must be normalized to nil: %#v", affinity)
				}
				return
			}
			if affinity.PodAntiAffinity != nil {
				t.Fatalf("podAntiAffinity = %#v, want nil (opt-out)", affinity.PodAntiAffinity)
			}
			if !reflect.DeepEqual(affinity.NodeAffinity, nodeAffinity) {
				t.Fatalf("nodeAffinity = %#v, want configured term", affinity.NodeAffinity)
			}
		})
	}
}

func TestBuildDeploymentSharedConfigIsNotMutated(t *testing.T) {
	gw1 := testGateway(false)
	gw2 := testGateway(false)
	gw2.Key.Name = "other"
	cfg := testConfig(false)
	cfg.Spec.Scheduling = v1alpha1.DataplaneSchedulingSpec{
		NodeSelector: map[string]string{"kubernetes.io/os": "linux"},
		Affinity: &corev1.Affinity{
			NodeAffinity: &corev1.NodeAffinity{
				RequiredDuringSchedulingIgnoredDuringExecution: &corev1.NodeSelector{
					NodeSelectorTerms: []corev1.NodeSelectorTerm{{
						MatchExpressions: []corev1.NodeSelectorRequirement{{
							Key:      "node.kubernetes.io/instance-type",
							Operator: corev1.NodeSelectorOpIn,
							Values:   []string{"dataplane"},
						}},
					}},
				},
			},
		},
	}
	snapshot := cfg.DeepCopy()

	first := BuildDeployment(gw1, cfg, BootstrapConfigMapName(gw1), "hash")
	second := BuildDeployment(gw2, cfg, BootstrapConfigMapName(gw2), "hash")

	if !reflect.DeepEqual(cfg, snapshot) {
		t.Fatalf("shared GatewayClassConfig mutated: %#v", cfg.Spec.Scheduling)
	}
	firstAffinity := first.Spec.Template.Spec.Affinity
	secondAffinity := second.Spec.Template.Spec.Affinity
	if firstAffinity == nil || firstAffinity.PodAntiAffinity == nil || secondAffinity == nil || secondAffinity.PodAntiAffinity == nil {
		t.Fatalf("default pod anti-affinity missing: first=%#v second=%#v", firstAffinity, secondAffinity)
	}
	firstSelector := firstAffinity.PodAntiAffinity.PreferredDuringSchedulingIgnoredDuringExecution[0].PodAffinityTerm.LabelSelector.MatchLabels
	secondSelector := secondAffinity.PodAntiAffinity.PreferredDuringSchedulingIgnoredDuringExecution[0].PodAffinityTerm.LabelSelector.MatchLabels
	if firstSelector[GatewayLabelKey] != gatewayLabelValue(gw1) || secondSelector[GatewayLabelKey] != gatewayLabelValue(gw2) {
		t.Fatalf("anti-affinity selectors not scoped per Gateway: %v vs %v", firstSelector, secondSelector)
	}
}

// assertDefaultAntiAffinity verifies the injected soft hostname-spread term:
// weight 100, the stable selector labels (never the config-hash label), and
// matchLabelKeys scoping the term to the pod's own revision.
func assertDefaultAntiAffinity(t *testing.T, gw *ir.Gateway, affinity *corev1.Affinity) {
	t.Helper()
	if affinity == nil || affinity.PodAntiAffinity == nil {
		t.Fatalf("default pod anti-affinity missing: %#v", affinity)
	}
	terms := affinity.PodAntiAffinity.PreferredDuringSchedulingIgnoredDuringExecution
	if len(terms) != 1 || terms[0].Weight != 100 {
		t.Fatalf("preferred anti-affinity terms = %#v, want a single weight-100 term", terms)
	}
	term := terms[0].PodAffinityTerm
	if term.TopologyKey != corev1.LabelHostname {
		t.Fatalf("topologyKey = %q, want %q", term.TopologyKey, corev1.LabelHostname)
	}
	if term.LabelSelector == nil {
		t.Fatal("anti-affinity term has no label selector")
	}
	if !reflect.DeepEqual(term.LabelSelector.MatchLabels, selectorLabels(gw)) {
		t.Fatalf("anti-affinity matchLabels = %v, want stable selector labels %v", term.LabelSelector.MatchLabels, selectorLabels(gw))
	}
	if _, exists := term.LabelSelector.MatchLabels[ConfigHashKey]; exists {
		t.Fatal("anti-affinity selector must not include the config-hash label")
	}
	if !slices.Equal(term.MatchLabelKeys, []string{appsv1.DefaultDeploymentUniqueLabelKey}) {
		t.Fatalf("matchLabelKeys = %v, want [%s]", term.MatchLabelKeys, appsv1.DefaultDeploymentUniqueLabelKey)
	}
}

func testGateway(conformance bool) *ir.Gateway {
	return &ir.Gateway{
		Key:             types.NamespacedName{Namespace: "apps", Name: "example"},
		UID:             types.UID("gateway-uid"),
		ConformanceMode: conformance,
		Listeners: []ir.Listener{
			{Name: "http", Port: 80, EnvoyPort: 10080, Protocol: "HTTP", Exposure: ir.ExposurePublic},
			{Name: "https", Port: 443, EnvoyPort: 10443, Protocol: "HTTPS", Exposure: ir.ExposurePublic},
		},
		Clusters: []ir.Cluster{{
			Name:      "backend",
			Namespace: "apps",
			Service:   "backend",
			Port:      80,
			Endpoints: []ir.Endpoint{{Address: "10.0.0.8", Port: 8080}},
		}},
	}
}

func testConfig(conformance bool) *v1alpha1.GatewayClassConfig {
	return &v1alpha1.GatewayClassConfig{
		Spec: v1alpha1.GatewayClassConfigSpec{
			ConformanceMode: conformance,
			Conformance:     v1alpha1.ConformanceSpec{ServiceType: corev1.ServiceTypeLoadBalancer},
			Connector: v1alpha1.ConnectorSpec{
				Replicas: ptr.To[int32](1),
				Protocol: v1alpha1.ConnectorProtocolAuto,
			},
			Proxy: v1alpha1.ProxySpec{Concurrency: ptr.To[int32](1)},
		},
	}
}

func assertGatewayOwner(t *testing.T, refs []metav1.OwnerReference, uid types.UID) {
	t.Helper()
	if len(refs) != 1 {
		t.Fatalf("owner references = %v, want one", refs)
	}
	ref := refs[0]
	if ref.APIVersion != "gateway.networking.k8s.io/v1" || ref.Kind != "Gateway" || ref.Name != "example" || ref.UID != uid || ref.Controller == nil || !*ref.Controller || ref.BlockOwnerDeletion == nil || !*ref.BlockOwnerDeletion {
		t.Fatalf("unexpected Gateway owner reference: %#v", ref)
	}
}

func assertPodSecurity(t *testing.T, security *corev1.PodSecurityContext) {
	t.Helper()
	if security == nil || security.RunAsNonRoot == nil || !*security.RunAsNonRoot || security.RunAsUser != nil || security.RunAsGroup != nil || security.FSGroup == nil || *security.FSGroup != 65532 || security.SeccompProfile == nil || security.SeccompProfile.Type != corev1.SeccompProfileTypeRuntimeDefault {
		t.Fatalf("unexpected Pod security context: %#v", security)
	}
}

func assertContainerSecurity(t *testing.T, security *corev1.SecurityContext, uid int64) {
	t.Helper()
	if security == nil || security.AllowPrivilegeEscalation == nil || *security.AllowPrivilegeEscalation || security.ReadOnlyRootFilesystem == nil || !*security.ReadOnlyRootFilesystem || security.RunAsNonRoot == nil || !*security.RunAsNonRoot || security.RunAsUser == nil || *security.RunAsUser != uid || security.RunAsGroup == nil || *security.RunAsGroup != uid || security.SeccompProfile == nil || security.SeccompProfile.Type != corev1.SeccompProfileTypeRuntimeDefault || security.Capabilities == nil || !slices.Equal(security.Capabilities.Drop, []corev1.Capability{"ALL"}) {
		t.Fatalf("unexpected container security context: %#v", security)
	}
}

func assertXDSProjection(t *testing.T, volumes []corev1.Volume, configMapName, secretName string) {
	t.Helper()
	for _, volume := range volumes {
		if volume.Name != xdsVolumeName {
			continue
		}
		if volume.Projected == nil || len(volume.Projected.Sources) != 2 {
			t.Fatalf("unexpected xDS projected volume: %#v", volume)
		}
		secret := volume.Projected.Sources[0].Secret
		configMap := volume.Projected.Sources[1].ConfigMap
		if secret == nil || secret.Name != secretName || len(secret.Items) != 3 {
			t.Fatalf("unexpected xDS Secret projection: %#v", secret)
		}
		if configMap == nil || configMap.Name != configMapName || len(configMap.Items) != 2 {
			t.Fatalf("unexpected xDS ConfigMap projection: %#v", configMap)
		}
		return
	}
	t.Fatal("xDS projected volume not found")
}

func containerNames(containers []corev1.Container) []string {
	names := make([]string, 0, len(containers))
	for _, container := range containers {
		names = append(names, container.Name)
	}
	return names
}

func hasContainerPort(container corev1.Container, port int32) bool {
	return slices.ContainsFunc(container.Ports, func(candidate corev1.ContainerPort) bool { return candidate.ContainerPort == port })
}

func hasMount(container corev1.Container, name, path string, readOnly bool) bool {
	return slices.ContainsFunc(container.VolumeMounts, func(mount corev1.VolumeMount) bool {
		return mount.Name == name && mount.MountPath == path && mount.ReadOnly == readOnly
	})
}

func envVar(container corev1.Container, name string) *corev1.EnvVar {
	for i := range container.Env {
		if container.Env[i].Name == name {
			return &container.Env[i]
		}
	}
	return nil
}

func policyHasIngressPort(rules []networkingv1.NetworkPolicyIngressRule, port int32) bool {
	return slices.ContainsFunc(rules, func(rule networkingv1.NetworkPolicyIngressRule) bool {
		return networkPolicyPortsContain(rule.Ports, port)
	})
}

func policyHasEgressPort(rules []networkingv1.NetworkPolicyEgressRule, port int32) bool {
	return slices.ContainsFunc(rules, func(rule networkingv1.NetworkPolicyEgressRule) bool {
		return networkPolicyPortsContain(rule.Ports, port)
	})
}

func networkPolicyPortsContain(ports []networkingv1.NetworkPolicyPort, port int32) bool {
	return slices.ContainsFunc(ports, func(candidate networkingv1.NetworkPolicyPort) bool {
		return candidate.Port != nil && candidate.Port.Type == intstr.Int && candidate.Port.IntVal == port
	})
}

func assertHTTPProbe(t *testing.T, name string, probe *corev1.Probe, path, portName string, initialDelay, period, failureThreshold int32) {
	t.Helper()
	if probe == nil || probe.HTTPGet == nil {
		t.Fatalf("%s = %#v, want HTTPGet probe", name, probe)
	}
	if probe.HTTPGet.Path != path || probe.HTTPGet.Port.StrVal != portName {
		t.Fatalf("%s HTTPGet = (%q, %q), want (%q, %q)", name, probe.HTTPGet.Path, probe.HTTPGet.Port.StrVal, path, portName)
	}
	if probe.InitialDelaySeconds != initialDelay || probe.PeriodSeconds != period || probe.FailureThreshold != failureThreshold {
		t.Fatalf("%s timing = (%d, %d, %d), want (%d, %d, %d)",
			name, probe.InitialDelaySeconds, probe.PeriodSeconds, probe.FailureThreshold,
			initialDelay, period, failureThreshold)
	}
}

func TestBuildDeploymentCloudflareTerminationGracePeriod(t *testing.T) {
	cases := []struct {
		name        string
		nilConfig   bool
		gracePeriod time.Duration
		conformance bool
		want        int64
	}{
		{name: "nil config defaults to 60s+45s", nilConfig: true, want: 105},
		{name: "zero falls back to 60s+45s", gracePeriod: 0, want: 105},
		{name: "negative falls back to 60s+45s", gracePeriod: -10 * time.Second, want: 105},
		{name: "10s clamps to floor 90", gracePeriod: 10 * time.Second, want: 90},
		{name: "45s equals floor 90", gracePeriod: 45 * time.Second, want: 90},
		{name: "45s+1ns rounds up to 91", gracePeriod: 45*time.Second + time.Nanosecond, want: 91},
		{name: "60.5s rounds up to 106", gracePeriod: 60500 * time.Millisecond, want: 106},
		{name: "120s scales to 165", gracePeriod: 2 * time.Minute, want: 165},
		{name: "1h scales to 3645", gracePeriod: time.Hour, want: 3645},
		{name: "conformance stays 90 despite 1h grace", gracePeriod: time.Hour, conformance: true, want: 90},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			gw := testGateway(tc.conformance)
			var cfg *v1alpha1.GatewayClassConfig
			if !tc.nilConfig {
				cfg = testConfig(tc.conformance)
				cfg.Spec.Connector.GracePeriod = metav1.Duration{Duration: tc.gracePeriod}
			}
			dep := BuildDeployment(gw, cfg, BootstrapConfigMapName(gw), "hash")
			got := dep.Spec.Template.Spec.TerminationGracePeriodSeconds
			if got == nil || *got != tc.want {
				t.Fatalf("TerminationGracePeriodSeconds = %v, want %d", got, tc.want)
			}
		})
	}

	t.Run("max int64 duration does not overflow negative", func(t *testing.T) {
		gw := testGateway(false)
		cfg := testConfig(false)
		cfg.Spec.Connector.GracePeriod = metav1.Duration{Duration: time.Duration(math.MaxInt64)}
		dep := BuildDeployment(gw, cfg, BootstrapConfigMapName(gw), "hash")
		got := dep.Spec.Template.Spec.TerminationGracePeriodSeconds
		if got == nil || *got <= 0 {
			t.Fatalf("TerminationGracePeriodSeconds overflowed: %v", got)
		}
	})
}

func TestBuildNetworkPolicyPrivateDNSProbeIngress(t *testing.T) {
	pubGW := testGateway(false)
	pubPolicy := BuildNetworkPolicy(pubGW, testConfig(false), "operator-system")
	if policyHasIngressPort(pubPolicy.Spec.Ingress, 8181) {
		t.Fatalf("public-only NetworkPolicy exposed port 8181: %#v", pubPolicy.Spec.Ingress)
	}
	if probePolicy := BuildPrivateDNSProbeNetworkPolicy(pubGW, testConfig(false)); probePolicy != nil {
		t.Fatalf("public-only Gateway built private-dns-probe NetworkPolicy: %#v", probePolicy)
	}

	confGW := testGateway(true)
	confGW.Listeners = append(confGW.Listeners, ir.Listener{
		Name: "priv", Hostname: "priv.internal.example", Port: 443, EnvoyPort: 10443,
		Protocol: "HTTPS", Exposure: ir.ExposurePrivate,
	})
	confPolicy := BuildNetworkPolicy(confGW, testConfig(true), "operator-system")
	if policyHasIngressPort(confPolicy.Spec.Ingress, 8181) {
		t.Fatalf("conformance NetworkPolicy exposed port 8181: %#v", confPolicy.Spec.Ingress)
	}
	if probePolicy := BuildPrivateDNSProbeNetworkPolicy(confGW, testConfig(true)); probePolicy != nil {
		t.Fatalf("conformance Gateway built private-dns-probe NetworkPolicy: %#v", probePolicy)
	}

	privGW := testGateway(false)
	privGW.Listeners = append(privGW.Listeners, ir.Listener{
		Name: "priv", Hostname: "priv.internal.example", Port: 443, EnvoyPort: 443,
		Protocol: "HTTPS", Exposure: ir.ExposurePrivate, Binding: ir.ListenerBindingLoopback,
	})
	privPolicy := BuildNetworkPolicy(privGW, testConfig(false), "operator-system")
	if policyHasIngressPort(privPolicy.Spec.Ingress, 8181) {
		t.Fatalf("shared private NetworkPolicy must not expose port 8181 across old Pods: %#v", privPolicy.Spec.Ingress)
	}
	probePolicy := BuildPrivateDNSProbeNetworkPolicy(privGW, testConfig(false), "hash-a", "hash-b", "hash-a")
	if probePolicy == nil {
		t.Fatal("private Cloudflare Gateway missing private-dns-probe NetworkPolicy")
	}
	if probePolicy.Name != PrivateDNSProbeNetworkPolicyName(privGW) {
		t.Fatalf("probePolicy.Name = %q, want %q", probePolicy.Name, PrivateDNSProbeNetworkPolicyName(privGW))
	}
	if !strings.HasPrefix(probePolicy.Name, "flareway-dnsprobe-") {
		t.Fatalf("probePolicy.Name = %q, want flareway-dnsprobe- prefix", probePolicy.Name)
	}
	// A sibling Gateway named "<name>-private-dns-probe" must have a disjoint NetworkPolicy name.
	collidingGW := testGateway(false)
	collidingGW.Key.Name = privGW.Key.Name + "-private-dns-probe"
	if BuildNetworkPolicy(collidingGW, testConfig(false), "operator-system").Name == probePolicy.Name {
		t.Fatalf("probePolicy name %q collides with sibling Gateway NetworkPolicy", probePolicy.Name)
	}
	if got := probePolicy.Spec.PodSelector.MatchLabels[PrivateDNSReadyProbeLabelKey]; got != "true" {
		t.Fatalf("probePolicy podSelector missing %s=true: %#v", PrivateDNSReadyProbeLabelKey, probePolicy.Spec.PodSelector.MatchLabels)
	}
	wantHashes := []string{configHashLabel("hash-a"), configHashLabel("hash-b")}
	if !hasMatchExpression(probePolicy.Spec.PodSelector.MatchExpressions, ConfigHashKey, metav1.LabelSelectorOpIn, wantHashes) {
		t.Fatalf("probePolicy matchExpressions = %#v, want %s in %v", probePolicy.Spec.PodSelector.MatchExpressions, ConfigHashKey, wantHashes)
	}
	if !policyHasIngressPort(probePolicy.Spec.Ingress, 8181) {
		t.Fatalf("private-dns-probe NetworkPolicy missing port 8181 ingress: %#v", probePolicy.Spec.Ingress)
	}

	// User InfrastructureLabels must not inject PrivateDNSReadyProbeLabelKey onto public/conformance Pods.
	pubGW.InfrastructureLabels = map[string]string{PrivateDNSReadyProbeLabelKey: "true"}
	if got, exists := BuildDeployment(pubGW, testConfig(false), BootstrapConfigMapName(pubGW), "hash").Spec.Template.Labels[PrivateDNSReadyProbeLabelKey]; exists {
		t.Fatalf("public Deployment retained user-injected %s=%q", PrivateDNSReadyProbeLabelKey, got)
	}
	confGW.InfrastructureLabels = map[string]string{PrivateDNSReadyProbeLabelKey: "true"}
	if got, exists := BuildDeployment(confGW, testConfig(true), BootstrapConfigMapName(confGW), "hash").Spec.Template.Labels[PrivateDNSReadyProbeLabelKey]; exists {
		t.Fatalf("conformance Deployment retained user-injected %s=%q", PrivateDNSReadyProbeLabelKey, got)
	}
}

func hasMatchExpression(exprs []metav1.LabelSelectorRequirement, key string, op metav1.LabelSelectorOperator, values []string) bool {
	return slices.ContainsFunc(exprs, func(expr metav1.LabelSelectorRequirement) bool {
		return expr.Key == key && expr.Operator == op && slices.Equal(expr.Values, values)
	})
}
