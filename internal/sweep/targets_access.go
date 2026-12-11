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

package sweep

import (
	"context"
	"fmt"
	"net/http"
	"slices"
	"strings"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"

	v1alpha1 "github.com/isac322/flareway/api/v1alpha1"
	"github.com/isac322/flareway/internal/authz"
	flarecloudflare "github.com/isac322/flareway/internal/cloudflare"
)

// accessScopesAndZones returns the account scope followed by permitted/referenced
// zone scopes and the full zone-name -> zone-ID map from a single zones(ctx) call.
//
// A definitive 403/404 on the zone inventory (token lacks zone-list
// permission) does not abort the account-scoped Access sweep: it returns only
// the account scope, an empty zone map (so resolveScope skips every
// zone-scoped ref instead of judging it missing), and the cause as
// inventoryErr, which callers fold into the pass's scoped partial via
// withInventoryFailure. Every other inventory error, including transient
// 5xx/429/transport failures, still aborts the pass via err.
func (as *AccountSweeper) accessScopesAndZones(ctx context.Context, specZones, checkpointZones map[string]bool) (scopes []flarecloudflare.AccessScope, byName map[string]string, inventoryErr, err error) {
	var account v1alpha1.CloudflareAccount
	if err := as.client.Get(ctx, types.NamespacedName{Name: as.accountName}, &account); err != nil {
		return nil, nil, nil, fmt.Errorf("get CloudflareAccount %s: %w", as.accountName, err)
	}
	zones, err := as.zones(ctx)
	if err != nil {
		if zoneInventoryUnavailable(err) {
			return []flarecloudflare.AccessScope{{}}, map[string]string{}, err, nil
		}
		return nil, nil, nil, err
	}
	scanZones := accessScanZones(zones, account.Spec.Grants, specZones, checkpointZones)
	scopes = make([]flarecloudflare.AccessScope, 0, 1+len(scanZones))
	scopes = append(scopes, flarecloudflare.AccessScope{})
	for _, zone := range scanZones {
		scopes = append(scopes, flarecloudflare.AccessScope{ZoneID: zone.ID})
	}
	return scopes, zoneIDByName(zones), nil, nil
}

// zoneInventoryUnavailable reports a definitive 403/404 from ListZones: the
// zone inventory cannot be observed, but account-scoped listings may still be.
func zoneInventoryUnavailable(err error) bool {
	status, ok := flarecloudflare.StatusCode(err)
	return ok && (status == http.StatusForbidden || status == http.StatusNotFound)
}

// withInventoryFailure folds an unavailable zone inventory into the pass's
// scoped partial so zone-scoped refs stay unjudged and the pass is reported
// partial. A fatal (non-scoped) listing error is returned unchanged.
func withInventoryFailure(scopedErr, inventoryErr error) error {
	if inventoryErr == nil {
		return scopedErr
	}
	failure := &zoneFailure{zoneID: "<inventory>", err: inventoryErr}
	if scopedErr == nil {
		return scopedListingErr([]error{failure})
	}
	if scoped, ok := scopedErr.(*scopedListingError); ok {
		return &scopedListingError{failures: append([]error{failure}, scoped.failures...)}
	}
	return scopedErr
}

// accessScanZones filters the account's zone inventory to zones covered by
// the account's grants or explicitly referenced by spec.zone / checkpointed
// status.zoneId, preventing 403 partials on ungranted zones while still
// detecting revoked-grant drift.
func accessScanZones(inventory []flarecloudflare.Zone, grants []v1alpha1.CloudflareAccountGrant, specZones, checkpointZones map[string]bool) []flarecloudflare.Zone {
	scan := make([]flarecloudflare.Zone, 0, len(inventory))
	for _, zone := range inventory {
		if checkpointZones[zone.ID] || specZones[normalizeZoneName(zone.Name)] || slices.ContainsFunc(grants, func(grant v1alpha1.CloudflareAccountGrant) bool {
			return authz.ZoneMatches(grant.Zones, zone.Name)
		}) {
			scan = append(scan, zone)
		}
	}
	return scan
}

// listAccessScoped lists account and zone scopes for Access resources. Account
// scope ("") and non-isolatable failures abort fail-closed; isolatable zone
// failures (403, 404, 5xx, transport) leave that zone unlisted and aggregate into
// a *scopedListingError so account-scoped and permitted zones still converge.
//
// Cloudflare zone Access endpoints echo account-scoped resources whose domains
// fall under that zone, so non-empty resource IDs are deduplicated keeping the
// first scope in which each ID appeared (account scope "" precedes zone scopes).
func listAccessScoped[T any](
	ctx context.Context,
	scopes []flarecloudflare.AccessScope,
	wait func(context.Context) error,
	idOf func(T) string,
	list func(context.Context, flarecloudflare.AccessScope) ([]T, error),
) ([]T, map[string]bool, error) {
	listed := make(map[string]bool, len(scopes))
	seen := make(map[string]struct{})
	var (
		all      []T
		failures []error
	)
	for _, scope := range scopes {
		if err := wait(ctx); err != nil {
			return nil, nil, err
		}
		items, err := list(ctx, scope)
		if err != nil {
			if scope.ZoneID == "" {
				return nil, nil, listFailure(err)
			}
			if !zoneFailureIsolatable(err) {
				return nil, nil, err
			}
			failures = append(failures, &zoneFailure{zoneID: scope.ZoneID, err: err})
			continue
		}
		listed[scope.ZoneID] = true
		for _, item := range items {
			if idOf != nil {
				if id := idOf(item); id != "" {
					if _, dup := seen[id]; dup {
						continue
					}
					seen[id] = struct{}{}
				}
			}
			all = append(all, item)
		}
	}
	return all, listed, scopedListingErr(failures)
}

// zoneIDByName maps a normalized spec.zone DNS name (lowercase, no
// trailing dot — the controller's normalization) to the zone ID.
func zoneIDByName(zones []flarecloudflare.Zone) map[string]string {
	byName := make(map[string]string, len(zones))
	for _, zone := range zones {
		byName[normalizeZoneName(zone.Name)] = zone.ID
	}
	return byName
}

// normalizeZoneName mirrors the controller's spec.zone normalization.
func normalizeZoneName(name string) string {
	return strings.ToLower(strings.TrimSuffix(name, "."))
}

// resolveScope maps a spec.zone value to the listing scope: "" stays
// account scope, a known zone name becomes its ID, an unknown zone name
// returns ok=false so the ref is never judged against a listing that
// cannot contain it.
func resolveScope(zoneName string, byName map[string]string) (string, bool) {
	if zoneName == "" {
		return "", true
	}
	id, ok := byName[normalizeZoneName(zoneName)]
	return id, ok
}

// accessGroupScopeUnverified reports whether an AccessGroup's recorded
// binding has not yet been established for its current generation and conditions
// (missing, non-True, or stale ObservedGeneration on Accepted/Ready — covering
// both legacy error checkpoints and interrupted zone/ID status updates), so
// partial passes withhold judgment until a complete pass or scoped observation
// establishes the pair. Non-AccessGroup targets do not write split zone
// checkpoints and are always judged when their scopes are listed, even when
// reporting local conditions like SecretMissing.
func accessGroupScopeUnverified(group *v1alpha1.AccessGroup) bool {
	if group.Status.GroupID == "" {
		return false
	}
	var accepted, ready *metav1.Condition
	for i := range group.Status.Conditions {
		switch group.Status.Conditions[i].Type {
		case "Accepted":
			accepted = &group.Status.Conditions[i]
		case "Ready":
			ready = &group.Status.Conditions[i]
		}
	}
	if accepted == nil || ready == nil {
		return true
	}
	if accepted.Status != metav1.ConditionTrue || ready.Status != metav1.ConditionTrue {
		return true
	}
	if group.Generation > 0 && (group.Status.ObservedGeneration != group.Generation || ready.ObservedGeneration != group.Generation || accepted.ObservedGeneration != group.Generation) {
		return true
	}
	return false
}

type scopedAccessApplication struct {
	scope string
	app   flarecloudflare.AccessApplication
}

// sweepAccessApplications covers AccessApplication CRs. Remote ownership
// is proven by the managed tag plus an owner tag (HMAC or legacy).
func sweepAccessApplications(ctx context.Context, as *AccountSweeper) ([]DriftItem, error) {
	var list v1alpha1.AccessApplicationList
	if err := as.client.List(ctx, &list); err != nil {
		return nil, fmt.Errorf("list AccessApplications: %w", err)
	}
	specZones := make(map[string]bool)
	checkpointZones := make(map[string]bool)
	for i := range list.Items {
		app := &list.Items[i]
		if app.Spec.AccountRef.Name != as.accountName || deleting(app) || observeOnly(app.Spec.ManagementPolicy) {
			continue
		}
		if app.Spec.Zone != "" {
			specZones[normalizeZoneName(app.Spec.Zone)] = true
		}
		if app.Status.ZoneID != "" {
			checkpointZones[app.Status.ZoneID] = true
		}
	}

	api, wait := as.remote()
	scopes, byName, inventoryErr, err := as.accessScopesAndZones(ctx, specZones, checkpointZones)
	if err != nil {
		return nil, err
	}
	remotes, listed, scopedErr := listAccessScoped(ctx, scopes, wait,
		func(a scopedAccessApplication) string { return a.app.ID },
		func(ctx context.Context, scope flarecloudflare.AccessScope) ([]scopedAccessApplication, error) {
			items, err := api.ListAccessApplications(ctx, scope)
			if err != nil {
				return nil, err
			}
			wrapped := make([]scopedAccessApplication, 0, len(items))
			for _, item := range items {
				wrapped = append(wrapped, scopedAccessApplication{scope: scope.ZoneID, app: item})
			}
			return wrapped, nil
		})
	scopedErr = withInventoryFailure(scopedErr, inventoryErr)
	if listed == nil {
		return nil, scopedErr
	}
	clusterID, err := as.clusterID(ctx)
	if err != nil {
		return nil, err
	}
	key, err := as.ownershipKey(ctx)
	if err != nil {
		return nil, err
	}
	partial := scopedErr != nil
	scopePredicate := accessScopeListed(listed, partial)
	var refs []localRef
	markers := make(map[types.NamespacedName][]string)
	proxyEndpoints := make(map[types.NamespacedName]bool)
	bypassIDsByKey := make(map[types.NamespacedName][]string)
	needProviders, needPages := false, false
	for i := range list.Items {
		app := &list.Items[i]
		if app.Spec.AccountRef.Name != as.accountName || deleting(app) || observeOnly(app.Spec.ManagementPolicy) {
			continue
		}
		if app.Spec.Type == v1alpha1.AccessApplicationTypeProxyEndpoint {
			proxyEndpoints[types.NamespacedName{Namespace: app.Namespace, Name: app.Name}] = true
		}
		scope, ok := resolveScope(app.Spec.Zone, byName)
		if !ok {
			continue
		}
		expectedName := app.Spec.Application.Name
		if expectedName == "" {
			expectedName = app.Namespace + "/" + app.Name
		}
		ref := localRef{
			kind: "AccessApplication", key: types.NamespacedName{Namespace: app.Namespace, Name: app.Name},
			uid: app.UID, remoteID: app.Status.ApplicationID, expectedName: expectedName,
			specName: app.Name, scope: scope, recordedScope: app.Status.ZoneID,
		}
		if scopePredicate(ref) {
			needProviders = needProviders || len(app.Spec.Application.AllowedIDPRefs) > 0 || app.Spec.Application.SCIMConfig != nil
			needPages = needPages || len(app.Spec.Application.CustomPageRefs) > 0
		}
		refs = append(refs, ref)
		markers[ref.key] = accessOwnerMarkers(key, clusterID, app.Namespace, app.Name, app.UID)
		for _, child := range app.Status.BypassApplications {
			if child.ApplicationID != "" {
				bypassIDsByKey[ref.key] = append(bypassIDsByKey[ref.key], child.ApplicationID)
			}
		}
	}

	// References an application's content check resolves against: its
	// bypass children (in the application listing itself), and the identity
	// providers and custom pages it names by ID. Those listings belong to this
	// pass, so a failure abandons the pass and nothing is confirmed.
	listing := flarecloudflare.AccessApplicationListing{Applications: make(map[string]flarecloudflare.AccessApplication, len(remotes))}
	scopeByID := make(map[string]string, len(remotes))
	for _, remote := range remotes {
		listing.Applications[remote.app.ID] = remote.app
		scopeByID[remote.app.ID] = remote.scope
	}
	if needProviders {
		if err := wait(ctx); err != nil {
			return nil, err
		}
		providers, err := api.ListIdentityProviders(ctx)
		if err != nil {
			return nil, listFailure(err)
		}
		listing.IdentityProviders = make(map[string]struct{}, len(providers))
		for _, provider := range providers {
			listing.IdentityProviders[provider.ID] = struct{}{}
		}
	}
	if needPages {
		if err := wait(ctx); err != nil {
			return nil, err
		}
		pages, err := api.ListAccessCustomPages(ctx)
		if err != nil {
			return nil, listFailure(err)
		}
		listing.CustomPages = make(map[string]flarecloudflare.AccessCustomPageSummary, len(pages))
		for _, page := range pages {
			listing.CustomPages[page.ID] = page
		}
	}
	content := contentCheckWith(ctx, as, func(remote scopedAccessApplication) any {
		observed := listing
		observed.Application = remote.app
		return observed
	})

	return classify(refs, remotes, classifyOptions[scopedAccessApplication]{
		kind:    "AccessApplication",
		content: content,
		idOf:    func(a scopedAccessApplication) string { return a.app.ID },
		listed:  scopePredicate,
		nameOf:  func(a scopedAccessApplication) string { return a.app.Name },
		extra: func(ref localRef, remote scopedAccessApplication) string {
			if remote.scope != ref.scope {
				return fmt.Sprintf("remote application lives in zone %q, want %q", remote.scope, ref.scope)
			}
			for _, childID := range bypassIDsByKey[ref.key] {
				if childScope, found := scopeByID[childID]; found && childScope != ref.scope {
					return fmt.Sprintf("remote bypass application %q lives in zone %q, want %q", childID, childScope, ref.scope)
				}
			}
			if proxyEndpoints[ref.key] {
				return ""
			}
			mine := markers[ref.key]
			if !hasAnyTag(remote.app.Tags, []string{accessManagedTag}) {
				return "remote application lost the flareway-managed tag"
			}
			if !hasAnyTag(remote.app.Tags, mine) {
				return "remote application lost this object's owner tag"
			}
			if foreign := foreignOwnerTags(remote.app.Tags, mine); len(foreign) > 0 {
				return fmt.Sprintf("remote application carries foreign owner tags %v", foreign)
			}
			return ""
		},
		orphan: func(remote scopedAccessApplication, _ map[string]bool) (types.NamespacedName, bool) {
			if !hasAnyTag(remote.app.Tags, []string{accessManagedTag}) || hasBypassTag(remote.app.Tags) {
				return types.NamespacedName{}, false
			}
			for _, ref := range refs {
				if hasAnyTag(remote.app.Tags, markers[ref.key]) {
					// The owner tag matches a live CR: orphan only when the
					// CR's recorded remote ID points elsewhere (the remote
					// was replaced out-of-band).
					if ref.remoteID != remote.app.ID {
						return ref.key, true
					}
					return types.NamespacedName{}, false
				}
			}
			return types.NamespacedName{}, false
		},
	}), scopedErr
}

// sweepAccessStandaloneApplications covers AccessStandaloneApplication
// CRs. They carry no owner tags, so matching is by status ID and the
// generated "flareway/<clusterID>/<ns>/<name>" remote name.
func sweepAccessStandaloneApplications(ctx context.Context, as *AccountSweeper) ([]DriftItem, error) {
	var list v1alpha1.AccessStandaloneApplicationList
	if err := as.client.List(ctx, &list); err != nil {
		return nil, fmt.Errorf("list AccessStandaloneApplications: %w", err)
	}
	siblings, err := as.siblingAccountNames(ctx)
	if err != nil {
		return nil, err
	}
	specZones := make(map[string]bool)
	checkpointZones := make(map[string]bool)
	for i := range list.Items {
		app := &list.Items[i]
		if app.Spec.AccountRef.Name != as.accountName || deleting(app) || observeOnly(app.Spec.ManagementPolicy) {
			continue
		}
		if app.Spec.Zone != "" {
			specZones[normalizeZoneName(app.Spec.Zone)] = true
		}
		if app.Status.ZoneID != "" {
			checkpointZones[app.Status.ZoneID] = true
		}
	}

	api, wait := as.remote()
	scopes, byName, inventoryErr, err := as.accessScopesAndZones(ctx, specZones, checkpointZones)
	if err != nil {
		return nil, err
	}
	remotes, listed, scopedErr := listAccessScoped(ctx, scopes, wait,
		func(a flarecloudflare.AccessApplication) string { return a.ID },
		api.ListAccessApplications)
	scopedErr = withInventoryFailure(scopedErr, inventoryErr)
	if listed == nil {
		return nil, scopedErr
	}
	clusterID, err := as.clusterID(ctx)
	if err != nil {
		return nil, err
	}
	var refs []localRef
	var siblingRefs []localRef
	for i := range list.Items {
		app := &list.Items[i]
		if deleting(app) || observeOnly(app.Spec.ManagementPolicy) {
			continue
		}
		if app.Spec.AccountRef.Name != as.accountName {
			if siblings[app.Spec.AccountRef.Name] {
				siblingRefs = append(siblingRefs, localRef{
					key: types.NamespacedName{Namespace: app.Namespace, Name: app.Name},
					specName: app.Name,
				})
			}
			continue
		}
		scope, ok := resolveScope(app.Spec.Zone, byName)
		if !ok {
			if inventoryErr != nil {
				// Zone unresolvable without an inventory: never judge it
				// missing, but keep its remote name from reading as orphan.
				siblingRefs = append(siblingRefs, localRef{key: types.NamespacedName{Namespace: app.Namespace, Name: app.Name}, specName: app.Name})
			}
			continue
		}
		expectedName := app.Spec.Application.Name
		if expectedName == "" && app.Spec.Type != v1alpha1.AccessStandaloneApplicationTypeWARP {
			expectedName = accessRemoteNameValue(clusterID, app.Namespace, app.Name)
		}
		refs = append(refs, localRef{
			kind: "AccessStandaloneApplication", key: types.NamespacedName{Namespace: app.Namespace, Name: app.Name},
			uid: app.UID, remoteID: app.Status.ApplicationID, expectedName: expectedName,
			specName: app.Name, scope: scope, recordedScope: app.Status.ZoneID,
		})
	}

	return classify(refs, remotes, classifyOptions[flarecloudflare.AccessApplication]{
		kind:    "AccessStandaloneApplication",
		content: contentCheck[flarecloudflare.AccessApplication](ctx, as),
		idOf:    func(a flarecloudflare.AccessApplication) string { return a.ID },
		listed:  accessScopeListed(listed, scopedErr != nil),
		nameOf:  func(a flarecloudflare.AccessApplication) string { return a.Name },
		orphan: accessNamedOrphan(clusterID, refs, siblingRefs,
			func(a flarecloudflare.AccessApplication) string { return a.ID },
			func(a flarecloudflare.AccessApplication) string { return a.Name }),
	}), scopedErr
}

// accessNamedOrphan builds the orphan predicate for kinds whose remote
// name is accessRemoteName(clusterID, ns, specName). A remote whose name
// parses with our cluster ID and matches no live CR's specName (including
// sibling CloudflareAccount CRs sharing this Cloudflare account) is an orphan
// candidate; a remote matching our CR whose recorded ID points elsewhere is
// an orphan attributed to that CR.
func accessNamedOrphan[R any](clusterID string, refs, siblingRefs []localRef, idOf, nameOf func(R) string) func(R, map[string]bool) (types.NamespacedName, bool) {
	return func(remote R, _ map[string]bool) (types.NamespacedName, bool) {
		ownerCluster, namespace, specName, ok := parseAccessRemoteName(nameOf(remote))
		if !ok || ownerCluster != clusterID {
			return types.NamespacedName{}, false
		}
		for _, ref := range refs {
			if ref.key.Namespace == namespace && ref.specName == specName {
				if ref.remoteID != idOf(remote) {
					return ref.key, true
				}
				return types.NamespacedName{}, false
			}
		}
		for _, ref := range siblingRefs {
			if ref.key.Namespace == namespace && ref.specName == specName {
				return types.NamespacedName{}, false
			}
		}
		return types.NamespacedName{Namespace: namespace, Name: specName}, true
	}
}

func sweepAccessPolicies(ctx context.Context, as *AccountSweeper) ([]DriftItem, error) {
	api, wait := as.remote()
	if err := wait(ctx); err != nil {
		return nil, err
	}
	remotes, err := api.ListAccessPolicies(ctx)
	if err != nil {
		return nil, listFailure(err)
	}
	clusterID, err := as.clusterID(ctx)
	if err != nil {
		return nil, err
	}
	siblings, err := as.siblingAccountNames(ctx)
	if err != nil {
		return nil, err
	}
	var list v1alpha1.AccessPolicyList
	if err := as.client.List(ctx, &list); err != nil {
		return nil, fmt.Errorf("list AccessPolicies: %w", err)
	}
	var refs []localRef
	var siblingRefs []localRef
	decisions := make(map[types.NamespacedName]string)
	for i := range list.Items {
		policy := &list.Items[i]
		if deleting(policy) || observeOnly(policy.Spec.ManagementPolicy) {
			continue
		}
		key := types.NamespacedName{Namespace: policy.Namespace, Name: policy.Name}
		if policy.Spec.AccountRef.Name != as.accountName {
			if siblings[policy.Spec.AccountRef.Name] {
				siblingRefs = append(siblingRefs, localRef{key: key, specName: policy.Spec.Name})
			}
			continue
		}
		refs = append(refs, localRef{
			kind: "AccessPolicy", key: key,
			uid: policy.UID, remoteID: policy.Status.PolicyID,
			expectedName: accessRemoteNameValue(clusterID, policy.Namespace, policy.Spec.Name),
			specName:     policy.Spec.Name,
		})
		decisions[key] = string(policy.Spec.Decision)
	}
	return classify(refs, remotes, classifyOptions[flarecloudflare.AccessPolicy]{
		kind:    "AccessPolicy",
		content: contentCheck[flarecloudflare.AccessPolicy](ctx, as),
		idOf:    func(p flarecloudflare.AccessPolicy) string { return p.ID },
		listed:  accountScopeListed,
		nameOf:  func(p flarecloudflare.AccessPolicy) string { return p.Name },
		extra: func(ref localRef, remote flarecloudflare.AccessPolicy) string {
			if want := decisions[ref.key]; want != "" && remote.Decision != want {
				return fmt.Sprintf("remote decision %q does not match spec decision %q", remote.Decision, want)
			}
			return ""
		},
		orphan: accessNamedOrphan(clusterID, refs, siblingRefs,
			func(p flarecloudflare.AccessPolicy) string { return p.ID },
			func(p flarecloudflare.AccessPolicy) string { return p.Name }),
	}), nil
}

func sweepAccessGroups(ctx context.Context, as *AccountSweeper) ([]DriftItem, error) {
	var list v1alpha1.AccessGroupList
	if err := as.client.List(ctx, &list); err != nil {
		return nil, fmt.Errorf("list AccessGroups: %w", err)
	}
	siblings, err := as.siblingAccountNames(ctx)
	if err != nil {
		return nil, err
	}
	specZones := make(map[string]bool)
	checkpointZones := make(map[string]bool)
	for i := range list.Items {
		group := &list.Items[i]
		if group.Spec.AccountRef.Name != as.accountName || deleting(group) || observeOnly(group.Spec.ManagementPolicy) {
			continue
		}
		if group.Spec.Zone != "" {
			specZones[normalizeZoneName(group.Spec.Zone)] = true
		}
		if group.Status.ZoneID != "" {
			checkpointZones[group.Status.ZoneID] = true
		}
	}

	api, wait := as.remote()
	scopes, byName, inventoryErr, err := as.accessScopesAndZones(ctx, specZones, checkpointZones)
	if err != nil {
		return nil, err
	}
	remotes, listed, scopedErr := listAccessScoped(ctx, scopes, wait,
		func(g flarecloudflare.AccessGroup) string { return g.ID },
		func(ctx context.Context, scope flarecloudflare.AccessScope) ([]flarecloudflare.AccessGroup, error) {
			return api.ListAccessGroups(ctx, flarecloudflare.AccessGroupListOptions{Scope: scope})
		})
	scopedErr = withInventoryFailure(scopedErr, inventoryErr)
	if listed == nil {
		return nil, scopedErr
	}
	clusterID, err := as.clusterID(ctx)
	if err != nil {
		return nil, err
	}
	var refs []localRef
	var siblingRefs []localRef
	for i := range list.Items {
		group := &list.Items[i]
		if deleting(group) || observeOnly(group.Spec.ManagementPolicy) {
			continue
		}
		if group.Spec.AccountRef.Name != as.accountName {
			if siblings[group.Spec.AccountRef.Name] {
				siblingRefs = append(siblingRefs, localRef{
					key: types.NamespacedName{Namespace: group.Namespace, Name: group.Name},
					specName: group.Spec.Name,
				})
			}
			continue
		}
		scope, ok := resolveScope(group.Spec.Zone, byName)
		if !ok {
			if inventoryErr != nil {
				siblingRefs = append(siblingRefs, localRef{key: types.NamespacedName{Namespace: group.Namespace, Name: group.Name}, specName: group.Spec.Name})
			}
			continue
		}
		refs = append(refs, localRef{
			kind: "AccessGroup", key: types.NamespacedName{Namespace: group.Namespace, Name: group.Name},
			uid: group.UID, remoteID: group.Status.GroupID,
			expectedName: accessRemoteNameValue(clusterID, group.Namespace, group.Spec.Name),
			specName:     group.Spec.Name, scope: scope, recordedScope: group.Status.ZoneID,
			unverifiedScope: accessGroupScopeUnverified(group),
		})
	}
	return classify(refs, remotes, classifyOptions[flarecloudflare.AccessGroup]{
		kind:    "AccessGroup",
		content: contentCheck[flarecloudflare.AccessGroup](ctx, as),
		idOf:    func(g flarecloudflare.AccessGroup) string { return g.ID },
		listed:  accessScopeListed(listed, scopedErr != nil),
		nameOf:  func(g flarecloudflare.AccessGroup) string { return g.Name },
		orphan: accessNamedOrphan(clusterID, refs, siblingRefs,
			func(g flarecloudflare.AccessGroup) string { return g.ID },
			func(g flarecloudflare.AccessGroup) string { return g.Name }),
	}), scopedErr
}

func sweepServiceTokens(ctx context.Context, as *AccountSweeper) ([]DriftItem, error) {
	var list v1alpha1.ServiceTokenList
	if err := as.client.List(ctx, &list); err != nil {
		return nil, fmt.Errorf("list ServiceTokens: %w", err)
	}
	siblings, err := as.siblingAccountNames(ctx)
	if err != nil {
		return nil, err
	}
	specZones := make(map[string]bool)
	checkpointZones := make(map[string]bool)
	for i := range list.Items {
		token := &list.Items[i]
		if token.Spec.AccountRef.Name != as.accountName || deleting(token) || observeOnly(token.Spec.ManagementPolicy) {
			continue
		}
		if token.Spec.Zone != "" {
			specZones[normalizeZoneName(token.Spec.Zone)] = true
		}
		if token.Status.ZoneID != "" {
			checkpointZones[token.Status.ZoneID] = true
		}
	}

	api, wait := as.remote()
	scopes, byName, inventoryErr, err := as.accessScopesAndZones(ctx, specZones, checkpointZones)
	if err != nil {
		return nil, err
	}
	remotes, listed, scopedErr := listAccessScoped(ctx, scopes, wait,
		func(t flarecloudflare.ServiceToken) string { return t.ID },
		api.ListServiceTokens)
	scopedErr = withInventoryFailure(scopedErr, inventoryErr)
	if listed == nil {
		return nil, scopedErr
	}
	clusterID, err := as.clusterID(ctx)
	if err != nil {
		return nil, err
	}
	var refs []localRef
	var siblingRefs []localRef
	for i := range list.Items {
		token := &list.Items[i]
		if deleting(token) || observeOnly(token.Spec.ManagementPolicy) {
			continue
		}
		if token.Spec.AccountRef.Name != as.accountName {
			if siblings[token.Spec.AccountRef.Name] {
				siblingRefs = append(siblingRefs, localRef{
					key: types.NamespacedName{Namespace: token.Namespace, Name: token.Name},
					specName: token.Spec.Name,
				})
			}
			continue
		}
		scope, ok := resolveScope(token.Spec.Zone, byName)
		if !ok {
			if inventoryErr != nil {
				siblingRefs = append(siblingRefs, localRef{key: types.NamespacedName{Namespace: token.Namespace, Name: token.Name}, specName: token.Spec.Name})
			}
			continue
		}
		refs = append(refs, localRef{
			kind: "ServiceToken", key: types.NamespacedName{Namespace: token.Namespace, Name: token.Name},
			uid: token.UID, remoteID: token.Status.TokenID,
			expectedName: accessRemoteNameValue(clusterID, token.Namespace, token.Spec.Name),
			specName:     token.Spec.Name, scope: scope, recordedScope: token.Status.ZoneID,
		})
	}
	return classify(refs, remotes, classifyOptions[flarecloudflare.ServiceToken]{
		kind:    "ServiceToken",
		content: contentCheck[flarecloudflare.ServiceToken](ctx, as),
		idOf:    func(t flarecloudflare.ServiceToken) string { return t.ID },
		listed:  accessScopeListed(listed, scopedErr != nil),
		nameOf:  func(t flarecloudflare.ServiceToken) string { return t.Name },
		orphan: accessNamedOrphan(clusterID, refs, siblingRefs,
			func(t flarecloudflare.ServiceToken) string { return t.ID },
			func(t flarecloudflare.ServiceToken) string { return t.Name }),
	}), scopedErr
}

func sweepIdentityProviders(ctx context.Context, as *AccountSweeper) ([]DriftItem, error) {
	api, wait := as.remote()
	if err := wait(ctx); err != nil {
		return nil, err
	}
	remotes, err := api.ListIdentityProviders(ctx)
	if err != nil {
		return nil, listFailure(err)
	}
	clusterID, err := as.clusterID(ctx)
	if err != nil {
		return nil, err
	}
	siblings, err := as.siblingAccountNames(ctx)
	if err != nil {
		return nil, err
	}
	var list v1alpha1.IdentityProviderList
	if err := as.client.List(ctx, &list); err != nil {
		return nil, fmt.Errorf("list IdentityProviders: %w", err)
	}
	var refs []localRef
	var siblingRefs []localRef
	for i := range list.Items {
		idp := &list.Items[i]
		if deleting(idp) || observeOnly(idp.Spec.ManagementPolicy) {
			continue
		}
		key := types.NamespacedName{Namespace: idp.Namespace, Name: idp.Name}
		if idp.Spec.AccountRef.Name != as.accountName {
			if siblings[idp.Spec.AccountRef.Name] {
				siblingRefs = append(siblingRefs, localRef{key: key, specName: idp.Spec.Name})
			}
			continue
		}
		refs = append(refs, localRef{
			kind: "IdentityProvider", key: key,
			uid: idp.UID, remoteID: idp.Status.IDPID,
			expectedName: accessRemoteNameValue(clusterID, idp.Namespace, idp.Spec.Name),
			specName:     idp.Spec.Name,
		})
	}
	return classify(refs, remotes, classifyOptions[flarecloudflare.IdentityProvider]{
		kind:    "IdentityProvider",
		content: contentCheck[flarecloudflare.IdentityProvider](ctx, as),
		idOf:    func(p flarecloudflare.IdentityProvider) string { return p.ID },
		listed:  accountScopeListed,
		nameOf:  func(p flarecloudflare.IdentityProvider) string { return p.Name },
		orphan: accessNamedOrphan(clusterID, refs, siblingRefs,
			func(p flarecloudflare.IdentityProvider) string { return p.ID },
			func(p flarecloudflare.IdentityProvider) string { return p.Name }),
	}), nil
}

func sweepAccessCustomPages(ctx context.Context, as *AccountSweeper) ([]DriftItem, error) {
	api, wait := as.remote()
	if err := wait(ctx); err != nil {
		return nil, err
	}
	remotes, err := api.ListAccessCustomPages(ctx)
	if err != nil {
		return nil, listFailure(err)
	}
	clusterID, err := as.clusterID(ctx)
	if err != nil {
		return nil, err
	}
	siblings, err := as.siblingAccountNames(ctx)
	if err != nil {
		return nil, err
	}
	var list v1alpha1.AccessCustomPageList
	if err := as.client.List(ctx, &list); err != nil {
		return nil, fmt.Errorf("list AccessCustomPages: %w", err)
	}
	var refs []localRef
	var siblingRefs []localRef
	for i := range list.Items {
		page := &list.Items[i]
		if deleting(page) || observeOnly(page.Spec.ManagementPolicy) {
			continue
		}
		key := types.NamespacedName{Namespace: page.Namespace, Name: page.Name}
		if page.Spec.AccountRef.Name != as.accountName {
			if siblings[page.Spec.AccountRef.Name] {
				siblingRefs = append(siblingRefs, localRef{key: key, specName: page.Spec.Name})
			}
			continue
		}
		refs = append(refs, localRef{
			kind: "AccessCustomPage", key: key,
			uid: page.UID, remoteID: page.Status.CustomPageID,
			expectedName: accessRemoteNameValue(clusterID, page.Namespace, page.Spec.Name),
			specName:     page.Spec.Name,
		})
	}
	return classify(refs, remotes, classifyOptions[flarecloudflare.AccessCustomPageSummary]{
		kind:    "AccessCustomPage",
		content: contentCheck[flarecloudflare.AccessCustomPageSummary](ctx, as),
		idOf:    func(p flarecloudflare.AccessCustomPageSummary) string { return p.ID },
		listed:  accountScopeListed,
		nameOf:  func(p flarecloudflare.AccessCustomPageSummary) string { return p.Name },
		orphan: accessNamedOrphan(clusterID, refs, siblingRefs,
			func(p flarecloudflare.AccessCustomPageSummary) string { return p.ID },
			func(p flarecloudflare.AccessCustomPageSummary) string { return p.Name }),
	}), nil
}

func sweepAccessInfrastructureTargets(ctx context.Context, as *AccountSweeper) ([]DriftItem, error) {
	api, wait := as.remote()
	if err := wait(ctx); err != nil {
		return nil, err
	}
	remotes, err := api.ListAccessInfrastructureTargets(ctx)
	if err != nil {
		return nil, listFailure(err)
	}
	var list v1alpha1.AccessInfrastructureTargetList
	if err := as.client.List(ctx, &list); err != nil {
		return nil, fmt.Errorf("list AccessInfrastructureTargets: %w", err)
	}
	var refs []localRef
	for i := range list.Items {
		target := &list.Items[i]
		if target.Spec.AccountRef.Name != as.accountName || deleting(target) || observeOnly(target.Spec.ManagementPolicy) {
			continue
		}
		refs = append(refs, localRef{
			kind: "AccessInfrastructureTarget", key: types.NamespacedName{Namespace: target.Namespace, Name: target.Name},
			uid: target.UID, remoteID: target.Status.TargetID,
			expectedName: target.Spec.Hostname,
		})
	}
	return classify(refs, remotes, classifyOptions[flarecloudflare.AccessInfrastructureTarget]{
		kind:      "AccessInfrastructureTarget",
		content:   contentCheck[flarecloudflare.AccessInfrastructureTarget](ctx, as),
		idOf:      func(t flarecloudflare.AccessInfrastructureTarget) string { return t.ID },
		listed:    accountScopeListed,
		nameOf:    func(t flarecloudflare.AccessInfrastructureTarget) string { return t.Hostname },
		nameEqual: strings.EqualFold,
		// Remote targets carry no ownership marker: no orphan detection.
	}), nil
}
