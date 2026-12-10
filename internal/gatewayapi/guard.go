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

// InjectBlockedPathGuards idempotently mirrors path-scoped protection
// domains (both GuardForwarding and GuardBlocked, including post-translation
// AccessTransition, PrivatePrerequisite, and Teardown transitions) as
// AccessDenied (403) routes into sibling unprotected VirtualHosts and broader
// sibling protected VirtualHosts on the same (listener, hostname) so Envoy
// path normalization cannot bypass edge routing across Envoy ports or Access
// boundaries.
func InjectBlockedPathGuards(gw *ir.Gateway) {
	if gw == nil || len(gw.Domains) == 0 {
		return
	}
	type domainHostKey struct {
		listener string
		hostname string
	}
	type guardSource struct {
		domainName string
		paths      []ir.PathMatch
	}
	sourcesByHost := make(map[domainHostKey][]guardSource)
	for i := range gw.Domains {
		domain := &gw.Domains[i]
		if (!domain.Protected && domain.Guard != ir.GuardBlocked) || len(domain.IngressPaths) == 0 {
			continue
		}
		for _, vh := range domain.VirtualHosts {
			host := ir.NormalizeHostname(vh.Hostname)
			if host == "" {
				continue
			}
			key := domainHostKey{listener: domain.ListenerName, hostname: host}
			sourcesByHost[key] = append(sourcesByHost[key], guardSource{
				domainName: domain.Name,
				paths:      domain.IngressPaths,
			})
		}
	}
	if len(sourcesByHost) == 0 {
		return
	}
	for i := range gw.Domains {
		domain := &gw.Domains[i]
		if domain.Guard == ir.GuardBlocked {
			continue
		}
		baseScopes := domain.IngressPaths
		if domain.Protected && len(baseScopes) == 0 {
			baseScopes = []ir.PathMatch{{Type: ir.PathMatchPathPrefix, Value: "/"}}
		}
		for j := range domain.VirtualHosts {
			vh := &domain.VirtualHosts[j]
			host := ir.NormalizeHostname(vh.Hostname)
			if host == "" {
				continue
			}
			sources := sourcesByHost[domainHostKey{listener: domain.ListenerName, hostname: host}]
			if len(sources) == 0 {
				continue
			}
			targetScopes := make([]ir.PathMatch, 0, len(baseScopes)+len(vh.Routes))
			targetScopes = append(targetScopes, baseScopes...)
			for _, route := range vh.Routes {
				if !route.AccessDenied {
					targetScopes = append(targetScopes, route.Match)
				}
			}
			var toInject []ir.PathMatch
			for _, src := range sources {
				if src.domainName == domain.Name {
					continue
				}
				if !domain.Protected {
					toInject = append(toInject, src.paths...)
					continue
				}
				for _, srcPath := range src.paths {
					if allPathsContainedBy(srcPath, baseScopes) {
						continue
					}
					needsGuard := false
					for _, targetPath := range targetScopes {
						if targetPath.Overlaps(srcPath) && !srcPath.Contains(targetPath) {
							needsGuard = true
							break
						}
					}
					if needsGuard {
						toInject = append(toInject, srcPath)
					}
				}
			}
			if len(toInject) > 0 {
				injectAccessDeniedRoutesToVHost(domain.Name, vh, toInject)
			}
		}
	}
}

func allPathsContainedBy(src ir.PathMatch, targets []ir.PathMatch) bool {
	if len(targets) == 0 {
		return false
	}
	for _, target := range targets {
		if !src.Contains(target) {
			return false
		}
	}
	return true
}
