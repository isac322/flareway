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

package gatewayapi

import "github.com/isac322/flareway/internal/ir"

// InjectBlockedPathGuards idempotently mirrors blocked path-scoped protection
// domains (including post-translation AccessTransition, PrivatePrerequisite, and
// Teardown transitions) into sibling unprotected Envoy VirtualHosts on the same
// (listener, hostname) so Envoy path normalization cannot bypass edge 403s.
func InjectBlockedPathGuards(gw *ir.Gateway) {
	if gw == nil || len(gw.Domains) == 0 {
		return
	}
	type domainHostKey struct {
		listener string
		hostname string
	}
	blockedByHost := make(map[domainHostKey][]ir.PathMatch)
	for i := range gw.Domains {
		domain := &gw.Domains[i]
		if !domain.Protected || domain.Guard != ir.GuardBlocked || len(domain.IngressPaths) == 0 {
			continue
		}
		for _, vh := range domain.VirtualHosts {
			host := ir.NormalizeHostname(vh.Hostname)
			if host == "" {
				continue
			}
			key := domainHostKey{listener: domain.ListenerName, hostname: host}
			blockedByHost[key] = append(blockedByHost[key], domain.IngressPaths...)
		}
	}
	if len(blockedByHost) == 0 {
		return
	}
	for i := range gw.Domains {
		domain := &gw.Domains[i]
		if domain.Protected || domain.Guard == ir.GuardBlocked {
			continue
		}
		for j := range domain.VirtualHosts {
			vh := &domain.VirtualHosts[j]
			host := ir.NormalizeHostname(vh.Hostname)
			if host == "" {
				continue
			}
			matches := blockedByHost[domainHostKey{listener: domain.ListenerName, hostname: host}]
			if len(matches) == 0 {
				continue
			}
			injectAccessDeniedRoutesToVHost(domain.Name, vh, matches)
		}
	}
}
