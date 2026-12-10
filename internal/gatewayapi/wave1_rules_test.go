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
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"
)

func TestWave1RulesValidationAndWholeRuleDrop(t *testing.T) {
	p80 := gatewayv1.PortNumber(80)
	epPort := int32(8080)
	ready := true
	in := Inputs{
		Services: []corev1.Service{{
			ObjectMeta: metav1.ObjectMeta{Name: "svc", Namespace: "tenant"},
			Spec:       corev1.ServiceSpec{ClusterIP: "10.96.0.10", Ports: []corev1.ServicePort{{Port: 80}}},
		}},
		EndpointSlices: []discoveryv1.EndpointSlice{{
			ObjectMeta:  metav1.ObjectMeta{Name: "svc-1", Namespace: "tenant", Labels: map[string]string{discoveryv1.LabelServiceName: "svc"}},
			AddressType: discoveryv1.AddressTypeIPv4,
			Ports:       []discoveryv1.EndpointPort{{Port: &epPort}},
			Endpoints:   []discoveryv1.Endpoint{{Addresses: []string{"10.244.0.10"}, Conditions: discoveryv1.EndpointConditions{Ready: &ready}}},
		}},
	}

	t.Run("drops entire HTTPRouteRule if any match fails RE2 compilation", func(t *testing.T) {
		validPrefix := gatewayv1.PathMatchPathPrefix
		validVal := "/ok"
		regexType := gatewayv1.PathMatchRegularExpression
		badRegex := "[unclosed"
		route := &gatewayv1.HTTPRoute{
			ObjectMeta: metav1.ObjectMeta{Name: "r", Namespace: "tenant"},
			Spec: gatewayv1.HTTPRouteSpec{
				Rules: []gatewayv1.HTTPRouteRule{{
					Matches: []gatewayv1.HTTPRouteMatch{
						{Path: &gatewayv1.HTTPPathMatch{Type: &validPrefix, Value: &validVal}},
						{Path: &gatewayv1.HTTPPathMatch{Type: &regexType, Value: &badRegex}},
					},
					BackendRefs: []gatewayv1.HTTPBackendRef{{BackendRef: gatewayv1.BackendRef{BackendObjectReference: gatewayv1.BackendObjectReference{Name: "svc", Port: &p80}}}},
				}},
			},
		}
		compiled, _, _, dropped, reason := compileRules(in, route)
		if len(compiled) != 0 || len(dropped) == 0 || reason != gatewayv1.RouteReasonUnsupportedValue {
			t.Fatalf("compileRules = (compiled=%d, dropped=%v, reason=%s), want whole rule dropped", len(compiled), dropped, reason)
		}
	})

	t.Run("rejects invalid HeaderModifier names and CRLF while allowing %", func(t *testing.T) {
		badCases := []struct {
			name   string
			filter gatewayv1.HTTPHeaderFilter
		}{
			{name: "empty_set_name", filter: gatewayv1.HTTPHeaderFilter{Set: []gatewayv1.HTTPHeader{{Name: "", Value: "v"}}}},
			{name: "host_header", filter: gatewayv1.HTTPHeaderFilter{Set: []gatewayv1.HTTPHeader{{Name: "Host", Value: "evil"}}}},
			{name: "pseudo_header", filter: gatewayv1.HTTPHeaderFilter{Add: []gatewayv1.HTTPHeader{{Name: ":path", Value: "/x"}}}},
			{name: "crlf_value", filter: gatewayv1.HTTPHeaderFilter{Set: []gatewayv1.HTTPHeader{{Name: "x-test", Value: "a\r\nb"}}}},
			{name: "nul_remove", filter: gatewayv1.HTTPHeaderFilter{Remove: []string{"x-\x00bad"}}},
		}
		for _, tc := range badCases {
			t.Run(tc.name, func(t *testing.T) {
				if _, reason := compileHeaderModifier(tc.filter); reason == nil {
					t.Fatalf("compileHeaderModifier(%s) accepted invalid filter", tc.name)
				}
			})
		}
		// % must remain allowed.
		mod, reason := compileHeaderModifier(gatewayv1.HTTPHeaderFilter{
			Set: []gatewayv1.HTTPHeader{{Name: "X-Pct", Value: "50% done"}},
		})
		if reason != nil || len(mod.Set) != 1 || mod.Set[0].Value != "50% done" {
			t.Fatalf("compileHeaderModifier with %% = (%+v, %v), want allowed", mod, reason)
		}
	})
}
