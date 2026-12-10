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
	"fmt"
	"regexp"
	"slices"
	"strings"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/isac322/flareway/internal/ir"
)

// PrivateDNSConfigMapName returns the ConfigMap mounted into the pod-local
// CoreDNS sidecar.
func PrivateDNSConfigMapName(gw *ir.Gateway) string {
	return dnsLabelName("flareway-gw-", gw.Key.Name, "-dns")
}

// BuildPrivateDNSConfigMap renders pod-local DNS for private listener
// hostnames. It returns nil when the Gateway has no private listener.
func BuildPrivateDNSConfigMap(gw *ir.Gateway) *corev1.ConfigMap {
	hosts := privateDNSHosts(gw)
	if len(hosts) == 0 {
		return nil
	}
	return &corev1.ConfigMap{
		TypeMeta: metav1.TypeMeta{APIVersion: corev1.SchemeGroupVersion.String(), Kind: "ConfigMap"},
		ObjectMeta: metav1.ObjectMeta{
			Name:            PrivateDNSConfigMapName(gw),
			Namespace:       gw.Key.Namespace,
			Labels:          resourceLabels(gw),
			Annotations:     map[string]string{ManagedByLabelKey: managedByValue(gw)},
			OwnerReferences: gatewayOwnerReferences(gw),
		},
		Data: map[string]string{"Corefile": renderPrivateCorefile(hosts)},
	}
}

type privateDNSHost struct {
	hostname string
	podIP    bool
}

func privateDNSHosts(gw *ir.Gateway) []privateDNSHost {
	byHostname := make(map[string]bool)
	for _, listener := range gw.Listeners {
		if listener.Exposure != ir.ExposurePrivate || listener.Hostname == "" {
			continue
		}
		hostname := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(listener.Hostname), "."))
		if hostname == "" {
			continue
		}
		isPodIP := listener.Binding == ir.ListenerBindingPodIP
		if existingPodIP, exists := byHostname[hostname]; exists {
			// Loopback (127.0.0.1) reaches both loopback-bound and 0.0.0.0-bound
			// listeners, whereas PodIP cannot reach a 127.0.0.1-bound listener.
			byHostname[hostname] = existingPodIP && isPodIP
			continue
		}
		byHostname[hostname] = isPodIP
	}
	hosts := make([]privateDNSHost, 0, len(byHostname))
	for hostname, podIP := range byHostname {
		hosts = append(hosts, privateDNSHost{hostname: hostname, podIP: podIP})
	}
	slices.SortFunc(hosts, func(a, b privateDNSHost) int {
		return strings.Compare(a.hostname, b.hostname)
	})
	return hosts
}

func dnsAnswerAddress(podIP bool) string {
	if podIP {
		return "{$POD_IP}"
	}
	return "127.0.0.1"
}

func wildcardMatchesExact(wildcardSuffix, exactHostname string) bool {
	suffix := "." + wildcardSuffix
	if !strings.HasSuffix(exactHostname, suffix) {
		return false
	}
	label := strings.TrimSuffix(exactHostname, suffix)
	return label != "" && !strings.Contains(label, ".")
}

func exactOverlapsWildcardWithBinding(exactHostname string, wildcards []privateDNSHost, podIP bool) bool {
	for _, wildcard := range wildcards {
		if wildcard.podIP == podIP && wildcardMatchesExact(wildcard.hostname, exactHostname) {
			return true
		}
	}
	return false
}

func renderPrivateCorefile(hosts []privateDNSHost) string {
	exact := make([]privateDNSHost, 0, len(hosts))
	wildcards := make([]privateDNSHost, 0, len(hosts))
	for _, host := range hosts {
		if strings.HasPrefix(host.hostname, "*.") {
			wildcards = append(wildcards, privateDNSHost{
				hostname: strings.TrimPrefix(host.hostname, "*."),
				podIP:    host.podIP,
			})
		} else {
			exact = append(exact, host)
		}
	}

	// Loopback (127.0.0.1) reaches both 127.0.0.1-bound and 0.0.0.0-bound
	// sockets, whereas PodIP cannot reach a 127.0.0.1-bound wildcard listener.
	for i := range exact {
		if exact[i].podIP && exactOverlapsWildcardWithBinding(exact[i].hostname, wildcards, false) {
			exact[i].podIP = false
		}
	}

	var builder strings.Builder
	fmt.Fprintf(&builder, ".:%d {\n    bind 127.0.0.1\n    ready :%d\n", PrivateDNSPort, PrivateDNSReadyPort)
	// CoreDNS runs `template` before `hosts` regardless of Corefile order, so
	// emit exact 127.0.0.1 overrides ahead of overlapping PodIP wildcards.
	for _, host := range exact {
		if host.podIP || !exactOverlapsWildcardWithBinding(host.hostname, wildcards, true) {
			continue
		}
		pattern := "^" + strings.ReplaceAll(regexp.QuoteMeta(host.hostname), `\.`, "[.]") + "[.]?$"
		builder.WriteString("    template IN A {\n")
		fmt.Fprintf(&builder, "        match %q\n", pattern)
		builder.WriteString("        answer \"{{ .Name }} 30 IN A 127.0.0.1\"\n")
		builder.WriteString("        fallthrough\n    }\n")
	}
	for _, wildcard := range wildcards {
		pattern := "^[^.]+[.]" + strings.ReplaceAll(regexp.QuoteMeta(wildcard.hostname), `\.`, "[.]") + "[.]?$"
		builder.WriteString("    template IN A {\n")
		fmt.Fprintf(&builder, "        match %q\n", pattern)
		fmt.Fprintf(&builder, "        answer \"{{ .Name }} 30 IN A %s\"\n", dnsAnswerAddress(wildcard.podIP))
		builder.WriteString("        fallthrough\n    }\n")
		// Return an authoritative empty NOERROR (NODATA) for IPv6 queries on
		// managed private wildcard hostnames so AAAA lookups never fall
		// through to upstream /etc/resolv.conf resolvers. fallthrough keeps
		// unmatched query names flowing to `hosts` and `forward`.
		builder.WriteString("    template IN AAAA {\n")
		fmt.Fprintf(&builder, "        match %q\n", pattern)
		builder.WriteString("        rcode NOERROR\n")
		builder.WriteString("        fallthrough\n    }\n")
	}
	if len(exact) > 0 {
		builder.WriteString("    hosts {\n")
		for _, host := range exact {
			fmt.Fprintf(&builder, "        %s %s\n", dnsAnswerAddress(host.podIP), host.hostname)
		}
		builder.WriteString("        ttl 30\n        no_reverse\n        fallthrough\n    }\n")
	}
	builder.WriteString("    forward . /etc/resolv.conf\n    reload 5s 2s\n    errors\n}\n")
	return builder.String()
}
