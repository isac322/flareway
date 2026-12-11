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
	"crypto/sha256"
	"encoding/hex"
	"strconv"
	"strings"

	"github.com/isac322/flareway/internal/ir"
	"github.com/isac322/flareway/internal/xds/pki"
)

// Dataplane defaults and labels shared by the resource builders.
const (
	DefaultOperatorNamespace = "flareway-system"
	DefaultClusterDomain     = "cluster.local"
	XDSServiceHost           = "flareway-xds.flareway-system.svc.cluster.local"
	XDSPort                  = int32(18000)
	EnvoyAdminPort           = int32(19000)
	EnvoyHealthPort          = int32(19001)
	CloudflaredMetricsPort   = int32(2000)
	PrivateDNSPort           = int32(18053)
	PrivateDNSReadyPort      = int32(8181)
	EnvoyRuntimeUID          = int64(65532)
	CloudflaredRuntimeUID    = int64(65532)
	PrivateDNSRuntimeUID     = int64(65532)

	GatewayLabelKey         = "flareway.bhyoo.com/gateway"
	ManagedByLabelKey       = "flareway.bhyoo.com/managed-by"
	ConfigHashKey           = "flareway.bhyoo.com/config-hash"
	StandardGatewayLabelKey = "gateway.networking.k8s.io/gateway-name"
)

// IsReservedPodInternalPort reports whether port is reserved by a pod-local
// service in the Gateway data-plane Pod.
func IsReservedPodInternalPort(port int32) bool {
	switch port {
	case PrivateDNSPort, CloudflaredMetricsPort, PrivateDNSReadyPort, XDSPort, EnvoyAdminPort, EnvoyHealthPort:
		return true
	default:
		return false
	}
}

// ResourceName returns the common name for a Gateway's dataplane resources.
func ResourceName(gw *ir.Gateway) string {
	return dnsLabelName("flareway-gw-", gw.Key.Name, "")
}

// BootstrapConfigMapName returns the ConfigMap mounted at /etc/envoy.
func BootstrapConfigMapName(gw *ir.Gateway) string {
	return dnsLabelName("flareway-gw-", gw.Key.Name, "-envoy")
}

// XDSClientSecretName returns the Secret containing a Gateway's xDS client keypair.
func XDSClientSecretName(gw *ir.Gateway) string {
	return pki.ClientSecretName(gw.Key.Name)
}

// TunnelTokenSecretName returns the Secret used by cloudflared. An explicit
// tunnel may have a name different from the Gateway.
func TunnelTokenSecretName(gw *ir.Gateway) string {
	if gw.Cloudflare != nil && gw.Cloudflare.TokenSecretName != "" {
		return gw.Cloudflare.TokenSecretName
	}
	return dnsLabelName("flareway-tunnel-", gw.Key.Name, "")
}


// ClusterOptions parameterizes cluster-specific addresses and ports used by
// Gateway dataplane ConfigMaps and NetworkPolicies. Zero fields default to
// DefaultOperatorNamespace, DefaultClusterDomain, XDSPort, and ports {53, 5353}.
type ClusterOptions struct {
	OperatorNamespace string
	ClusterDomain     string
	XDSPort           int32
	DNSPorts          []int32
}

func (o ClusterOptions) withDefaults() ClusterOptions {
	if o.OperatorNamespace == "" {
		o.OperatorNamespace = DefaultOperatorNamespace
	}
	o.ClusterDomain = strings.TrimSuffix(strings.TrimSpace(o.ClusterDomain), ".")
	if o.ClusterDomain == "" {
		o.ClusterDomain = DefaultClusterDomain
	}
	if o.XDSPort <= 0 {
		o.XDSPort = XDSPort
	}
	if len(o.DNSPorts) == 0 {
		o.DNSPorts = []int32{53, 5353}
	}
	return o
}

// XDSServiceHostFor returns the xDS service FQDN for opts.
func XDSServiceHostFor(opts ClusterOptions) string {
	opts = opts.withDefaults()
	if opts.OperatorNamespace == DefaultOperatorNamespace && opts.ClusterDomain == DefaultClusterDomain {
		return XDSServiceHost
	}
	return "flareway-xds." + opts.OperatorNamespace + ".svc." + opts.ClusterDomain
}

// XDSServiceHostForNamespace returns the xDS service DNS host in operatorNamespace.
func XDSServiceHostForNamespace(operatorNamespace string) string {
	return XDSServiceHostFor(ClusterOptions{OperatorNamespace: operatorNamespace})
}

// StandardGatewayLabelValue returns a Gateway name safe for a Kubernetes label value.
func StandardGatewayLabelValue(gatewayName string) string {
	return labelValue(gatewayName)
}

// GatewayLabelValueForKey returns a namespaced Gateway identity safe for a label value.
func GatewayLabelValueForKey(namespace, name string) string {
	return pki.NamespacedLabelValue(namespace, name)
}

// LegacyGatewayLabelValueForKey returns the pre-PR5 namespaced Gateway label
// value (<namespace>--<name>, or 8-hex truncated hash when exceeding 63 chars).
func LegacyGatewayLabelValueForKey(namespace, name string) string {
	return labelValue(namespace + "--" + name)
}

// BoundedSecretName returns a deterministic Secret name no longer than 253 characters.
func BoundedSecretName(prefix, name, suffix string) string {
	full := prefix + name + suffix
	if len(full) <= 253 {
		return full
	}
	digest := sha256.Sum256([]byte(full))
	hash := hex.EncodeToString(digest[:4])
	keep := 253 - len(hash) - 1
	base := strings.Trim(full[:keep], "-.")
	return base + "-" + hash
}

func gatewayLabelValue(gw *ir.Gateway) string {
	return GatewayLabelValueForKey(gw.Key.Namespace, gw.Key.Name)
}

func managedByValue(gw *ir.Gateway) string {
	return gw.Key.Namespace + "/" + gw.Key.Name
}

func resourceLabels(gw *ir.Gateway) map[string]string {
	return map[string]string{
		"app.kubernetes.io/name":      "flareway-gateway",
		"app.kubernetes.io/component": "dataplane",
		GatewayLabelKey:               gatewayLabelValue(gw),
		ManagedByLabelKey:             "flareway",
		StandardGatewayLabelKey:       StandardGatewayLabelValue(gw.Key.Name),
	}
}

// SelectorLabels returns the Pod selector labels identifying a Gateway's dataplane Pods.
func SelectorLabels(gw *ir.Gateway) map[string]string {
	return selectorLabels(gw)
}

func selectorLabels(gw *ir.Gateway) map[string]string {
	return map[string]string{
		"app.kubernetes.io/name": "flareway-gateway",
		GatewayLabelKey:          gatewayLabelValue(gw),
	}
}

// mergeMetadata copies user metadata, then applies required metadata so
// operator-owned identity and configuration keys win deterministic conflicts.
func mergeMetadata(user, required map[string]string) map[string]string {
	merged := make(map[string]string, len(user)+len(required))
	for key, value := range user {
		merged[key] = value
	}
	for key, value := range required {
		merged[key] = value
	}
	return merged
}

func configHashLabel(hash string) string {
	return labelValue(hash)
}

func listenerPortName(index int) string {
	return "listener-" + strconv.Itoa(index)
}

func dnsLabelName(prefix, name, suffix string) string {
	full := prefix + name + suffix
	if len(full) <= 63 {
		return full
	}

	digest := sha256.Sum256([]byte(full))
	hash := hex.EncodeToString(digest[:4])
	keep := 63 - len(hash) - 1
	base := strings.Trim(full[:keep], "-.")
	return base + "-" + hash
}

func labelValue(value string) string {
	if len(value) <= 63 {
		return value
	}

	digest := sha256.Sum256([]byte(value))
	hash := hex.EncodeToString(digest[:4])
	keep := 63 - len(hash) - 1
	base := strings.Trim(value[:keep], "-_.")
	return base + "-" + hash
}
