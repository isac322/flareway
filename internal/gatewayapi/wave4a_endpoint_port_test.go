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

package gatewayapi

import (
	"testing"

	corev1 "k8s.io/api/core/v1"
	discoveryv1 "k8s.io/api/discovery/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/utils/ptr"
	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"
)

func TestEndpointPortNamedServicePortRejectsMismatchedSinglePortSlice(t *testing.T) {
	t.Parallel()

	multiPortSvc := &corev1.ServicePort{Name: "http", Port: 80}
	unnamedSvc := &corev1.ServicePort{Port: 80}

	// Single-port EndpointSlice serving a differently named port must return 0
	// rather than silently misrouting traffic for "http".
	mismatchedSlice := &discoveryv1.EndpointSlice{
		Ports: []discoveryv1.EndpointPort{{Name: ptr.To("metrics"), Port: ptr.To(int32(9090))}},
	}
	if got := endpointPort(mismatchedSlice, multiPortSvc); got != 0 {
		t.Fatalf("endpointPort(mismatched named single-port slice) = %d, want 0", got)
	}

	// Exact name match succeeds.
	matchingSlice := &discoveryv1.EndpointSlice{
		Ports: []discoveryv1.EndpointPort{
			{Name: ptr.To("metrics"), Port: ptr.To(int32(9090))},
			{Name: ptr.To("http"), Port: ptr.To(int32(8080))},
		},
	}
	if got := endpointPort(matchingSlice, multiPortSvc); got != 8080 {
		t.Fatalf("endpointPort(matching multi-port slice) = %d, want 8080", got)
	}

	// Unnamed slice port or unnamed ServicePort still uses single-port fallback.
	unnamedSlice := &discoveryv1.EndpointSlice{
		Ports: []discoveryv1.EndpointPort{{Port: ptr.To(int32(8080))}},
	}
	if got := endpointPort(unnamedSlice, multiPortSvc); got != 8080 {
		t.Fatalf("endpointPort(unnamed single-port slice for named servicePort) = %d, want 8080", got)
	}
	if got := endpointPort(mismatchedSlice, unnamedSvc); got != 9090 {
		t.Fatalf("endpointPort(single-port slice for unnamed servicePort) = %d, want 9090", got)
	}

	// Non-TCP endpoint port is rejected for TCP ServicePort.
	udpProto := corev1.ProtocolUDP
	udpOnlySlice := &discoveryv1.EndpointSlice{
		Ports: []discoveryv1.EndpointPort{{Name: ptr.To("http"), Protocol: &udpProto, Port: ptr.To(int32(8080))}},
	}
	if got := endpointPort(udpOnlySlice, multiPortSvc); got != 0 {
		t.Fatalf("endpointPort(UDP slice for TCP servicePort) = %d, want 0", got)
	}

	// extractEndpoints skips AddressTypeFQDN and invalid IP literals while accepting valid IPv4/IPv6.
	svc := &corev1.Service{ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: "app"}}
	svcPort := &corev1.ServicePort{Name: "http", Port: 80, Protocol: corev1.ProtocolTCP}
	tcpProto := corev1.ProtocolTCP
	ready := true
	endpoints := extractEndpoints([]discoveryv1.EndpointSlice{
		{
			ObjectMeta:  metav1.ObjectMeta{Name: "fqdn", Namespace: "default", Labels: map[string]string{discoveryv1.LabelServiceName: "app"}},
			AddressType: discoveryv1.AddressTypeFQDN,
			Ports:       []discoveryv1.EndpointPort{{Name: ptr.To("http"), Protocol: &tcpProto, Port: ptr.To(int32(8080))}},
			Endpoints:   []discoveryv1.Endpoint{{Addresses: []string{"app.example.com"}, Conditions: discoveryv1.EndpointConditions{Ready: &ready}}},
		},
		{
			ObjectMeta:  metav1.ObjectMeta{Name: "v4-and-bad", Namespace: "default", Labels: map[string]string{discoveryv1.LabelServiceName: "app"}},
			AddressType: discoveryv1.AddressTypeIPv4,
			Ports:       []discoveryv1.EndpointPort{{Name: ptr.To("http"), Protocol: &tcpProto, Port: ptr.To(int32(8080))}},
			Endpoints:   []discoveryv1.Endpoint{{Addresses: []string{"not-an-ip", "fd00::1", "10.0.0.5"}, Conditions: discoveryv1.EndpointConditions{Ready: &ready}}},
		},
		{
			ObjectMeta:  metav1.ObjectMeta{Name: "v6", Namespace: "default", Labels: map[string]string{discoveryv1.LabelServiceName: "app"}},
			AddressType: discoveryv1.AddressTypeIPv6,
			Ports:       []discoveryv1.EndpointPort{{Name: ptr.To("http"), Protocol: &tcpProto, Port: ptr.To(int32(8080))}},
			Endpoints:   []discoveryv1.Endpoint{{Addresses: []string{"10.0.0.6", "fd00::2"}, Conditions: discoveryv1.EndpointConditions{Ready: &ready}}},
		},
	}, svc, svcPort)
	if len(endpoints) != 2 || endpoints[0].Address != "10.0.0.5" || endpoints[1].Address != "fd00::2" {
		t.Fatalf("extractEndpoints = %#v, want [10.0.0.5, fd00::2]", endpoints)
	}
}

func TestFindServicePortPrefersTCPAndRejectsUDPOnlyBackend(t *testing.T) {
	t.Parallel()

	multiProtoSvc := &corev1.Service{
		Spec: corev1.ServiceSpec{Ports: []corev1.ServicePort{
			{Name: "dns-udp", Port: 53, Protocol: corev1.ProtocolUDP},
			{Name: "dns-tcp", Port: 53, Protocol: corev1.ProtocolTCP},
		}},
	}
	if got := findServicePort(multiProtoSvc, 53); got == nil || got.Name != "dns-tcp" {
		t.Fatalf("findServicePort(mixed UDP/TCP) = %#v, want dns-tcp", got)
	}

	in := accessInputs(false)
	in.AccessApplications = nil
	in.HTTPRoutes = []gatewayv1.HTTPRoute{routeWithBackend("route", "backend", 8080)}
	in.Services = []corev1.Service{{
		ObjectMeta: metav1.ObjectMeta{Name: "backend", Namespace: "default"},
		Spec:       corev1.ServiceSpec{Ports: []corev1.ServicePort{{Name: "udp", Port: 8080, Protocol: corev1.ProtocolUDP}}},
	}}
	_, statuses := Translate(in)
	routeStatus := statuses.HTTPRoutes[types.NamespacedName{Namespace: "default", Name: "route"}]
	cond := meta.FindStatusCondition(routeStatus.Parents[0].Conditions, string(gatewayv1.RouteConditionResolvedRefs))
	if cond == nil || cond.Status != metav1.ConditionFalse || cond.Reason != string(gatewayv1.RouteReasonUnsupportedProtocol) {
		t.Fatalf("ResolvedRefs condition = %+v, want False/%s", cond, gatewayv1.RouteReasonUnsupportedProtocol)
	}
}
