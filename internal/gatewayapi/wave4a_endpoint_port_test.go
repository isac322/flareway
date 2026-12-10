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
	"k8s.io/utils/ptr"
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
}
