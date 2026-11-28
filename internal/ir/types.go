/*
Copyright 2026 The Flareway Authors.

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

// Package ir contains the deterministic, Kubernetes-client-independent model
// consumed by the Envoy and dataplane translators.
package ir

import (
	"slices"
	"time"

	"k8s.io/apimachinery/pkg/types"
)

// Constants define the stable values used in the intermediate representation.
const (
	ExposurePublic  = "Public"
	ExposurePrivate = "Private"

	GuardForwarding  = "Forwarding"
	GuardBlocked     = "Blocked"
	GuardUnprotected = "Unprotected"

	BlockReasonAccessTransition    = "AccessTransition"
	BlockReasonAccessNotReady      = "AccessNotReady"
	BlockReasonDNSNotReady         = "DNSNotReady"
	BlockReasonPrivatePrerequisite = "PrivatePrerequisite"
	BlockReasonRevocation          = "Revocation"

	ListenerBindingLoopback = "Loopback"
	ListenerBindingPodIP    = "PodIP"

	PathMatchExact             = "Exact"
	PathMatchRegularExpression = "RegularExpression"
	PathMatchPathPrefix        = "PathPrefix"

	StringMatchExact             = "Exact"
	StringMatchRegularExpression = "RegularExpression"

	PathModifierReplaceFullPath    = "ReplaceFullPath"
	PathModifierReplacePrefixMatch = "ReplacePrefixMatch"
)

// Gateway is the complete desired data-plane configuration for one Gateway.
type Gateway struct {
	Key                       types.NamespacedName `json:"key"`
	UID                       types.UID            `json:"uid"`
	Generation                int64                `json:"-"`
	ConformanceMode           bool                 `json:"conformanceMode"`
	InfrastructureLabels      map[string]string    `json:"infrastructureLabels,omitempty"`
	InfrastructureAnnotations map[string]string    `json:"infrastructureAnnotations,omitempty"`
	Cloudflare                *Cloudflare          `json:"cloudflare,omitempty"`
	Listeners                 []Listener           `json:"listeners,omitempty"`
	Domains                   []ProtectionDomain   `json:"domains,omitempty"`
	Clusters                  []Cluster            `json:"clusters,omitempty"`
	Secrets                   []TLSSecret          `json:"secrets,omitempty"`
	PublicPortSpec            *PublicPortSpec      `json:"-"`
}

// PublicPortSpec captures listener spec order, hold reservations, and the raw
// pre-disambiguation allocation journal needed to replay public Envoy port
// allocation without changing serialized IR or xDS output.
type PublicPortSpec struct {
	SpecListeners         []PublicPortListenerSpec `json:"-"`
	HoldReservedPorts     []int32                  `json:"-"`
	HasPersistedListeners bool                     `json:"-"`
	Allocations           []PublicPortAllocation   `json:"-"`
}

// PublicPortAllocOp identifies one step in public Envoy port allocation during
// Gateway translation.
type PublicPortAllocOp string

// PublicPortAllocOp values classify the allocator steps recorded in PublicPortSpec.Allocations.
const (
	PublicPortAllocBase                PublicPortAllocOp = "base"
	PublicPortAllocDomain              PublicPortAllocOp = "domain"
	PublicPortAllocExactPublicCarveOut PublicPortAllocOp = "exact-carve-out"
)

// PublicPortAllocation records one port allocation call with its raw
// pre-disambiguation domain name so status deferral replay reproduces the
// exact allocator sequence.
type PublicPortAllocation struct {
	Op           PublicPortAllocOp `json:"-"`
	ListenerName string            `json:"-"`
	DomainName   string            `json:"-"`
	WantPort     int32             `json:"-"`
	MustMatch    bool              `json:"-"`
}

// PublicPortListenerSpec captures one Gateway listener spec entry in declaration order.
type PublicPortListenerSpec struct {
	Name        string `json:"-"`
	Exposure    string `json:"-"`
	Wildcard    bool   `json:"-"`
	ExactPublic bool   `json:"-"`
	Port        int32  `json:"-"`
}

// Cloudflare identifies the remotely managed tunnel used by a production
// Gateway. It is absent in conformance mode.
type Cloudflare struct {
	AccountID        string               `json:"accountId"`
	TunnelName       string               `json:"tunnelName"`
	TunnelID         string               `json:"tunnelId,omitempty"`
	TokenSecretName  string               `json:"tokenSecretName"`
	ManagementPolicy string               `json:"managementPolicy"`
	Teardown         bool                 `json:"teardown,omitempty"`
	WARPRouting      bool                 `json:"warpRouting,omitempty"`
	OriginRequest    GatewayOriginRequest `json:"originRequest"`
}

// GatewayOriginRequest contains only settings that can affect cloudflared's
// loopback connection to the in-pod Envoy proxy.
type GatewayOriginRequest struct {
	ConnectTimeout         *time.Duration `json:"connectTimeout,omitempty"`
	KeepAliveTimeout       *time.Duration `json:"keepAliveTimeout,omitempty"`
	TCPKeepAlive           *time.Duration `json:"tcpKeepAlive,omitempty"`
	KeepAliveConnections   *int64         `json:"keepAliveConnections,omitempty"`
	NoHappyEyeballs        *bool          `json:"noHappyEyeballs,omitempty"`
	DisableChunkedEncoding *bool          `json:"disableChunkedEncoding,omitempty"`
	HTTP2Origin            *bool          `json:"http2Origin,omitempty"`
}

// TunnelConfiguration is a complete remotely managed cloudflared
// configuration. Ingress order is significant.
type TunnelConfiguration struct {
	Ingress       []TunnelIngress `json:"ingress"`
	OriginRequest *OriginRequest  `json:"originRequest,omitempty"`
	WARPRouting   *WARPRouting    `json:"warpRouting,omitempty"`
}

// TunnelIngress is one ordered cloudflared ingress rule.
type TunnelIngress struct {
	Hostname      string               `json:"hostname,omitempty"`
	Path          string               `json:"path,omitempty"`
	Service       TunnelIngressService `json:"service"`
	OriginRequest *OriginRequest       `json:"originRequest,omitempty"`
}

// TunnelIngressService selects exactly one official cloudflared ingress
// service without exposing Cloudflare's wire string syntax to API translation.
type TunnelIngressService struct {
	HTTP       *TunnelAddressService    `json:"http,omitempty"`
	HTTPS      *TunnelAddressService    `json:"https,omitempty"`
	TCP        *TunnelAddressService    `json:"tcp,omitempty"`
	SSH        *TunnelAddressService    `json:"ssh,omitempty"`
	RDP        *TunnelAddressService    `json:"rdp,omitempty"`
	SMB        *TunnelAddressService    `json:"smb,omitempty"`
	Unix       *TunnelUnixService       `json:"unix,omitempty"`
	UnixTLS    *TunnelUnixService       `json:"unixTLS,omitempty"`
	HelloWorld *TunnelBuiltinService    `json:"helloWorld,omitempty"`
	HTTPStatus *TunnelHTTPStatusService `json:"httpStatus,omitempty"`
	Bastion    *TunnelBuiltinService    `json:"bastion,omitempty"`
}

// TunnelAddressService identifies a host:port origin.
type TunnelAddressService struct {
	Address string `json:"address"`
}

// TunnelUnixService identifies an absolute UNIX domain socket path.
type TunnelUnixService struct {
	Path string `json:"path"`
}

// TunnelHTTPStatusService configures the embedded HTTP status responder.
type TunnelHTTPStatusService struct {
	Code int32 `json:"code"`
}

// TunnelBuiltinService marks a parameterless embedded service.
type TunnelBuiltinService struct{}

// OriginProxyType is translated to cloudflared's lowercase wire value only
// while compiling the Cloudflare request.
type OriginProxyType string

const (
	// OriginProxyTypeRegular selects cloudflared's regular origin proxy.
	OriginProxyTypeRegular OriginProxyType = "Regular"
	// OriginProxyTypeSOCKS5 selects cloudflared's SOCKS5 origin proxy.
	OriginProxyTypeSOCKS5 OriginProxyType = "SOCKS5"
)

// OriginRequest contains the full remotely configurable cloudflared origin
// request. Integer durations are seconds, matching Cloudflare's API.
type OriginRequest struct {
	Access                 *OriginAccess    `json:"access,omitempty"`
	CAPool                 *string          `json:"caPool,omitempty"`
	ConnectTimeout         *int64           `json:"connectTimeout,omitempty"`
	DisableChunkedEncoding *bool            `json:"disableChunkedEncoding,omitempty"`
	HTTP2Origin            *bool            `json:"http2Origin,omitempty"`
	HTTPHostHeader         *string          `json:"httpHostHeader,omitempty"`
	KeepAliveConnections   *int64           `json:"keepAliveConnections,omitempty"`
	KeepAliveTimeout       *int64           `json:"keepAliveTimeout,omitempty"`
	MatchSNIToHost         *bool            `json:"matchSNIToHost,omitempty"`
	NoHappyEyeballs        *bool            `json:"noHappyEyeballs,omitempty"`
	NoTLSVerify            *bool            `json:"noTLSVerify,omitempty"`
	OriginServerName       *string          `json:"originServerName,omitempty"`
	ProxyType              *OriginProxyType `json:"proxyType,omitempty"`
	TCPKeepAlive           *int64           `json:"tcpKeepAlive,omitempty"`
	TLSTimeout             *int64           `json:"tlsTimeout,omitempty"`
	IPRules                []OriginIPRule   `json:"ipRules,omitempty"`
}

// OriginIPRule is one ordered CIDR allow or deny rule for a SOCKS or bastion
// origin service.
type OriginIPRule struct {
	Prefix string  `json:"prefix"`
	Ports  []int32 `json:"ports,omitempty"`
	Allow  bool    `json:"allow"`
}

// OriginAccess configures cloudflared's built-in Access JWT validator.
type OriginAccess struct {
	AUDTags  []string `json:"audTags"`
	TeamName string   `json:"teamName"`
	Required *bool    `json:"required,omitempty"`
}

// WARPRouting configures private-network packet routing through the tunnel.
type WARPRouting struct {
	Enabled        *bool  `json:"enabled,omitempty"`
	ConnectTimeout *int64 `json:"connectTimeout,omitempty"`
	TCPKeepAlive   *int64 `json:"tcpKeepAlive,omitempty"`
	MaxActiveFlows *int64 `json:"maxActiveFlows,omitempty"`
}

// Listener describes a Gateway listener and its actual Envoy bind port.
type Listener struct {
	Name      string  `json:"name"`
	Hostname  string  `json:"hostname,omitempty"`
	Port      int32   `json:"port"`
	EnvoyPort int32   `json:"envoyPort"`
	Protocol  string  `json:"protocol"`
	Exposure  string  `json:"exposure"`
	Binding   string  `json:"binding,omitempty"`
	TLS       *TLSRef `json:"tls,omitempty"`
}

// TLSRef names a TLSSecret in Gateway.Secrets.
type TLSRef struct {
	Secret string `json:"secret"`
}

// ProtectionDomain is an independently isolated Envoy listener/route table.
type ProtectionDomain struct {
	Name              string       `json:"name"`
	ListenerName      string       `json:"listenerName"`
	Exposure          string       `json:"exposure,omitempty"`
	EnvoyPort         int32        `json:"envoyPort"`
	Protected         bool         `json:"protected"`
	OriginJWTDisabled bool         `json:"originJWTDisabled,omitempty"`
	Access            *AccessGuard `json:"access,omitempty"`
	AccessApplication string       `json:"accessApplication,omitempty"`
	// AccessBinding retains the desired binding digest while its guard is blocked.
	AccessBinding      string `json:"accessBinding,omitempty"`
	Guard              string `json:"guard,omitempty"`
	BlockReason        string `json:"blockReason,omitempty"`
	StripAccessHeaders bool   `json:"stripAccessHeaders,omitempty"`
	// ShadowOnly marks an upgrade-transition Envoy protection domain preserved
	// temporarily on a legacy port until cloudflared connectors acknowledge the
	// replacement dedicated port; omitted from cloudflared ingress and status.hostnames.
	ShadowOnly             bool          `json:"shadowOnly,omitempty"`
	LegacyProtectionDomain string        `json:"legacyProtectionDomain,omitempty"`
	IngressPaths           []PathMatch   `json:"ingressPaths,omitempty"`
	VirtualHosts           []VirtualHost `json:"virtualHosts,omitempty"`
}

// AccessGuard describes Cloudflare Access JWT enforcement for a domain.
type AccessGuard struct {
	AUDs                   []string `json:"auds,omitempty"`
	TeamName               string   `json:"teamName"`
	AuthDomain             string   `json:"authDomain"`
	OptionsPreflightBypass bool     `json:"optionsPreflightBypass"`
}

// CanonicalAUDs returns the non-empty audience set in deterministic order.
func (guard *AccessGuard) CanonicalAUDs() []string {
	if guard == nil {
		return nil
	}
	audiences := make([]string, 0, len(guard.AUDs))
	for _, audience := range guard.AUDs {
		if audience != "" {
			audiences = append(audiences, audience)
		}
	}
	slices.Sort(audiences)
	return slices.Compact(audiences)
}

// VirtualHost is an Envoy virtual host. Routes are already precedence-sorted.
type VirtualHost struct {
	Name     string  `json:"name"`
	Hostname string  `json:"hostname"`
	Routes   []Route `json:"routes,omitempty"`
}

// Route is one precedence-sorted HTTP route compiled from a Gateway API rule match.
type Route struct {
	Name     string        `json:"name"`
	Source   RouteSource   `json:"-"`
	Match    PathMatch     `json:"match"`
	Headers  []HeaderMatch `json:"headers,omitempty"`
	Query    []QueryMatch  `json:"query,omitempty"`
	Method   *string       `json:"method,omitempty"`
	Filters  Filters       `json:"filters,omitempty"`
	Backends []BackendRef  `json:"backends,omitempty"`
	Timeouts Timeouts      `json:"timeouts,omitempty"`
	Retry    *Retry        `json:"retry,omitempty"`
	Invalid  *Reason       `json:"invalid,omitempty"`
}

// RouteSource identifies the HTTPRoute rule that produced a flattened route.
// It lets access policy compilation partition routes without parsing generated
// xDS resource names.
type RouteSource struct {
	Namespace         string `json:"namespace,omitempty"`
	Name              string `json:"name,omitempty"`
	RuleName          string `json:"ruleName,omitempty"`
	RuleIndex         int    `json:"ruleIndex,omitempty"`
	MatchIndex        int    `json:"matchIndex,omitempty"`
	PathExplicit      bool   `json:"pathExplicit,omitempty"`
	RouteHostname     string `json:"routeHostname,omitempty"`
	CreationTimestamp int64  `json:"creationTimestamp,omitempty"`
}

// PathMatch is an Exact, RegularExpression, or PathPrefix matcher.
type PathMatch struct {
	Type  string `json:"type"`
	Value string `json:"value"`
}

// HeaderMatch matches one HTTP header.
type HeaderMatch struct {
	Name  string `json:"name"`
	Type  string `json:"type"`
	Value string `json:"value"`
}

// QueryMatch matches one query parameter.
type QueryMatch struct {
	Name  string `json:"name"`
	Type  string `json:"type"`
	Value string `json:"value"`
}

// Filters contains all supported rule-level HTTPRoute filters.
type Filters struct {
	RequestHeaders  *HeaderModifier `json:"requestHeaders,omitempty"`
	ResponseHeaders *HeaderModifier `json:"responseHeaders,omitempty"`
	Redirect        *Redirect       `json:"redirect,omitempty"`
	URLRewrite      *URLRewrite     `json:"urlRewrite,omitempty"`
	Mirrors         []Mirror        `json:"mirrors,omitempty"`
	CORS            *CORS           `json:"cors,omitempty"`
}

// HeaderModifier is a deterministic representation of an HTTP header filter.
type HeaderModifier struct {
	Set    []HeaderValue `json:"set,omitempty"`
	Add    []HeaderValue `json:"add,omitempty"`
	Remove []string      `json:"remove,omitempty"`
}

// HeaderValue is a header name/value pair.
type HeaderValue struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

// Redirect describes a direct HTTP redirect response.
type Redirect struct {
	Scheme     string        `json:"scheme,omitempty"`
	Hostname   string        `json:"hostname,omitempty"`
	Port       *int32        `json:"port,omitempty"`
	StatusCode int           `json:"statusCode"`
	Path       *PathModifier `json:"path,omitempty"`
}

// URLRewrite describes host and path rewriting before proxying.
type URLRewrite struct {
	Hostname string        `json:"hostname,omitempty"`
	Path     *PathModifier `json:"path,omitempty"`
}

// PathModifier is a full-path or prefix replacement.
type PathModifier struct {
	Type    string `json:"type"`
	Replace string `json:"replace"`
}

// Mirror describes a request mirror destination and percentage.
type Mirror struct {
	Backend BackendRef `json:"backend"`
	Percent float64    `json:"percent"`
}

// CORS is the consumer-observable CORS policy attached to a route.
type CORS struct {
	AllowOrigins     []string `json:"allowOrigins,omitempty"`
	AllowMethods     []string `json:"allowMethods,omitempty"`
	AllowHeaders     []string `json:"allowHeaders,omitempty"`
	ExposeHeaders    []string `json:"exposeHeaders,omitempty"`
	MaxAge           *int32   `json:"maxAge,omitempty"`
	AllowCredentials bool     `json:"allowCredentials,omitempty"`
}

// BackendRef is one weighted route or mirror backend. Invalid backends remain
// present with their original weight so the xDS translator can preserve the
// proportional 500 response required by Gateway API.
type BackendRef struct {
	Name        string         `json:"name"`
	Namespace   string         `json:"namespace"`
	ClusterName string         `json:"clusterName,omitempty"`
	Port        int32          `json:"port"`
	Weight      int32          `json:"weight"`
	Filters     BackendFilters `json:"filters,omitempty"`
	Invalid     *Reason        `json:"invalid,omitempty"`
}

// BackendFilters contains the filter types Gateway API permits per backend.
type BackendFilters struct {
	RequestHeaders  *HeaderModifier `json:"requestHeaders,omitempty"`
	ResponseHeaders *HeaderModifier `json:"responseHeaders,omitempty"`
	URLRewrite      *URLRewrite     `json:"urlRewrite,omitempty"`
}

// Timeouts retains distinct request and backend request limits. A pointer to
// zero is meaningful and represents an explicitly disabled timeout.
type Timeouts struct {
	Request        *time.Duration `json:"request,omitempty"`
	BackendRequest *time.Duration `json:"backendRequest,omitempty"`
}

// Retry describes the HTTPRoute rule retry policy.
type Retry struct {
	Attempts int32          `json:"attempts"`
	Codes    []uint32       `json:"codes,omitempty"`
	Backoff  *time.Duration `json:"backoff,omitempty"`
}

// Cluster describes a Kubernetes Service backend and its ready endpoints.
type Cluster struct {
	Name        string      `json:"name"`
	Namespace   string      `json:"namespace"`
	Service     string      `json:"service"`
	Port        int32       `json:"port"`
	AppProtocol string      `json:"appProtocol,omitempty"`
	Endpoints   []Endpoint  `json:"endpoints,omitempty"`
	TLS         *BackendTLS `json:"tls,omitempty"`
}

// Endpoint is a ready EndpointSlice address and resolved port.
type Endpoint struct {
	Address string `json:"address"`
	Port    int32  `json:"port"`
}

// BackendTLS describes BackendTLSPolicy validation for a Cluster.
type BackendTLS struct {
	ServerName              string           `json:"serverName"`
	CACertificate           []byte           `json:"caCertificate,omitempty"`
	WellKnownCACertificates string           `json:"wellKnownCACertificates,omitempty"`
	SubjectAltNames         []SubjectAltName `json:"subjectAltNames,omitempty"`
}

// SubjectAltName is a typed DNS hostname or URI certificate identity.
type SubjectAltName struct {
	Type  string `json:"type"`
	Value string `json:"value"`
}

// TLSSecret contains material needed by an Envoy listener or validation context.
type TLSSecret struct {
	Name        string `json:"name"`
	Certificate []byte `json:"certificate,omitempty"`
	PrivateKey  []byte `json:"privateKey,omitempty"`
	CA          []byte `json:"ca,omitempty"`
}

// Reason records why a route or backend must return an error response.
type Reason struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}
