# Upgrade and roll back Flareway

Upgrade CRDs before the controller. Helm installs files in a chart's `crds/` directory on first install but does not upgrade existing CRDs automatically.

## Before upgrading

1. Read the GitHub release notes for every version you skip, and compare chart values.
2. Confirm Gateway API v1.7.0 Standard CRDs are installed.
3. Back up Flareway custom resources and the values used for the current release.
4. Check for resources with `CleanupBlocked`, `Conflict`, or `Programmed=False`; resolve them before changing controller ownership.
5. Keep the old controller running until managed resource teardown or migration is complete.
6. Replace any legacy `deletionPolicy: Delete` on existing `DeviceSettings` or `ZeroTrustOrganization` manifests with `Orphan` (or omit the field) before recreating or restoring them; new CRD admission rejects `Delete` on both singletons.
7. Update any negative or fractional `connectTimeout`, `keepAliveTimeout`, or `tcpKeepAlive` durations under `spec.originRequest` on existing `GatewayClassConfig` or Gateway-mode `CloudflareTunnel` manifests to non-negative whole seconds before recreating or restoring them; new CEL admission rejects negative or fractional values.
8. If upgrading an earlier release whose Helm release lived in a namespace other than `flareway-system` (where workloads previously defaulted into `flareway-system`), keep `--set namespace.name=flareway-system` unless intentionally migrating the operator namespace.
9. Verify existing Private HTTPS `Gateway` listeners have at most one `AccessApplication` per listener and hostname, that it omits `pathScope` and covers the whole host and all attached routes (for example via a whole-listener `Gateway` target rather than partial-path route rules), and that listeners do not declare pod-internal reserved ports (currently `2000`, `8181`, `18000`, `18053`, `19000`, `19001`; prior to moving CoreDNS unprivileged without `NET_BIND_SERVICE` onto `18053`, `v0.6.0` reserved `53` instead and `8181` was added for CoreDNS `/ready` probes). Partial/multi-app Access (`Invalid`/`Conflicted`) and reserved ports (`PortUnavailable`) are rejected on Private HTTPS listeners.
10. If managing RBAC outside the Helm chart, update the controller ClusterRole to include `patch`/`update` on `gateway.networking.k8s.io/gateways` and `gateway.networking.k8s.io/gateways/finalizers` (required by `flareway.bhyoo.com/gateway`).
11. If upgrading from `v0.6.1` or earlier with a user API token, confirm every `CloudflareAccount` reports `Accepted=True` and `CredentialsValid=True` before rolling out `v0.7.0` or later (for account-owned API tokens on pre-`v0.6.1` releases, confirm those conditions right after rolling out `v0.7.0` or later). Once `v0.7.0` or later reconciles, verify checkpoint backfill in [After upgrading](#after-upgrading).
12. Confirm both the Kubernetes control plane and all eligible data-plane nodes (kubelets) run Kubernetes `>= 1.30` with native sidecars (`SidecarContainers`) enabled (`Chart.yaml` enforces `kubeVersion: ">= 1.30.0-0"` for default `ValidatingAdmissionPolicy` guardrails and native sidecar data-plane Pods, permitting upgrades with existing compatible CRDs on `1.30`, while fresh creation of bundled `NetworkRoute`/`CloudflareTunnel` `isCIDR()`/`cidr()` CEL CRDs and upstream Gateway API `v1.7.0` `standard-install.yaml` requires `>= 1.31`), and move any existing Private HTTPS listener off port `8181` (now reserved for the CoreDNS `/ready` probe). Upgrading triggers a rolling replacement of Cloudflare-mode data-plane Pods to place `envoy` (and `dns` for private listeners) into native sidecar `initContainers` with scaled `terminationGracePeriodSeconds`; CoreDNS `/ready` on port `8181` uses local-node kubelet probe semantics with zero `NetworkPolicy` `:8181` ingress opened to cluster peers.
    `v0.7.0` cannot perform this move for a data-plane `Deployment` whose `metadata.managedFields` still holds both an `Update` and an `Apply` entry for the `flareway-gateway` field manager, which is the case for objects first created by Flareway `v0.2.x` or earlier: Kubernetes rejects the update as `Invalid` and the `Gateway` reports `Programmed=False` with a `DataplaneApplyRejected` Event. Upgrade such installations to `v0.7.1` or later, which folds the `Update` entry into the `Apply` entry before applying.
13. Because `admissionPolicy.enabled` now defaults to `true` (requiring Kubernetes `>= 1.30` `admissionregistration.k8s.io/v1` GA), verify existing namespaces with any `AccessApplication` setting `originJWT.mode: Disabled` carry the `flareway.bhyoo.com/allow-origin-jwt-disable: "true"` label so subsequent updates remain permitted, and label any manually created Cloudflare-mode `GatewayClass` with `flareway.bhyoo.com/admission-policy: enabled` (or set `--set admissionPolicy.gatewayClassNames='{...}'`; chart-created classes with `conformanceMode=false` are labeled automatically). If you deploy through GitOps tools such as Argo CD, permit `admissionregistration.k8s.io/ValidatingAdmissionPolicy` and `ValidatingAdmissionPolicyBinding` in `AppProject.spec.clusterResourceWhitelist` before upgrading, or pass `--set admissionPolicy.enabled=false`.
14. In Cloudflare mode, every cross-namespace `HTTPRoute` attached to a shared `Gateway` must be permitted by its own namespace's grant in `CloudflareAccount.spec.grants[]`: ensure a matching grant exists for the route's namespace (including `zones` when adding a new grant entry), list the route's `hostnames` and listener `exposures` directly on that grant (missing entries are rejected with `Accepted=False` and reason `NotAllowedByListeners`), and list any unprotected hostnames (on both public and private listeners) in `unprotectedHostnames` on that grant as well (they are no longer inherited from the `Gateway` namespace; missing entries drop the affected route rules with `Accepted=False` / `UnsupportedValue` or `PartiallyInvalid=True`, returning HTTP `403` via in-place `AccessDenied` routes or `GuardBlocked` when no permitted routes remain on the host). Adding these fields while still on `v0.7.x` keeps existing traffic unaffected and enables a zero-downtime upgrade.
15. Check for any `Exact`-match public `HTTPRoute` carve-out beneath an Access-protected parent path (`v0.7.1` generated a Cloudflare Access bypass rule; `v0.8.0` drops the rule with `PartiallyInvalid=True` because Cloudflare Access path matching is prefix-based). Move endpoints that require exact-path public exposure to a separate hostname before upgrading, or switch to `PathPrefix` only when exposing the broader prefix is intended. Also move any Private HTTPS listener off port `18053` (now reserved for the unprivileged CoreDNS sidecar).

## Version compatibility

| Flareway version | Gateway API Standard CRDs | Kubernetes API / client-go | Envoy data plane | cloudflared connector |
|---|---|---|---|---|
| `v0.4.0` - `v0.8.0` | v1.7.0 (backward-compatible with v1.6.x) | v1.37 (client-go v0.37.1) | `distroless-v1.40.0` | `2026.10.2` |
| `v0.3.3` | v1.6.3 | v1.37 (client-go v0.37.1) | `distroless-v1.39.3` | `2026.10.0` |
| `v0.1.0` - `v0.3.1` | v1.6.2 | v1.37 (client-go v0.37.0) | `distroless-v1.39.0` | `2026.9.0` |

A Flareway controller built for Gateway API v1.7.0 remains backward-compatible with clusters running Gateway API v1.6.x Standard CRDs for all v1.6.x resources and fields. Gateway API v1.7.0 Standard CRD features such as `HTTPRoute.spec.rules[].retry` require the v1.7.0 CRDs installed on the cluster.

Gateway API v1.7.0 `standard-install.yaml` includes the `safe-upgrades` `ValidatingAdmissionPolicy`. It blocks downgrading Gateway API CRDs to v1.6.x unless you delete that policy first.

## Apply the CRDs first

Apply the CRDs from the chart version you are upgrading to:

```sh
helm show crds oci://ghcr.io/isac322/charts/flareway \
  --version <chart-version> \
  | kubectl apply --server-side -f -
```

`helm show chart oci://ghcr.io/isac322/charts/flareway` prints the latest `version`; release notes are on GitHub Releases.

## Upgrade the controller

```sh
helm upgrade flareway oci://ghcr.io/isac322/charts/flareway \
  --version <chart-version> \
  --namespace flareway-system \
  --values flareway-values.yaml
```

Prefer a reviewed values file. Use `--reuse-values` instead only when the values of the current release remain valid for the new chart.

## After upgrading

After upgrading from `v0.7.1` or earlier, wait for every `CloudflareAccount`, `AccessApplication` (in its own namespace), and dependency or leaf CR (`AccessPolicy`, `AccessGroup`, `AccessCustomPage`, `AccessStandaloneApplication`, `AccessInfrastructureTarget`, `IdentityProvider`, `ServiceToken`, `DevicePostureRule`, `DevicePostureIntegration`, `DeviceProfile`, `DeviceSettings`, `ZeroTrustGatewayPolicy`, `ZeroTrustOrganization`, `ZeroTrustList`, `WARPConnector`, `VirtualNetwork`, `HostnameRoute`, `NetworkRoute`) to complete one healthy reconciliation while `CloudflareAccount` reports `Accepted=True` and `CredentialsValid=True`. Confirm that `CloudflareAccount.status.verified.accountId` is populated, that every AUD handoff Secret (listed by label selector `flareway.bhyoo.com/access-application` or `flareway.bhyoo.com/aud-for-gateway` in the operator namespace) carries both `accountId` and `committed` (until an already-converged `AccessApplication` with `status.appliedGeneration == 0` completes its first healthy reconcile, the Gateway controller applies a temporary upgrade bridge to live `spec` inputs before latching the `committed` payload), and that CRs record `status.appliedGeneration` and `status.appliedAccountId` (or `status.applied.observedGeneration` and `status.applied.accountId` on routes; `status.appliedGeneration` on `WARPConnector`). Until checkpoints and `accountId` keys are populated, affected resources fail closed during a `CloudflareAccount` outage instead of preserving unverified last-known-good state.

> **Scheduled removal in `v0.9.0`:** The temporary `status.appliedGeneration == 0` dependency bridge and the pre-`committed` (`<= v0.7.1`) AUD handoff Secret compatibility path remain active throughout `v0.8.x` for zero-downtime upgrades and are scheduled for removal in **`v0.9.0`**. Before upgrading to `v0.9.0`, complete at least one healthy reconciliation on `v0.8.x` so every converged resource records `status.appliedGeneration` and every active AUD Secret stores `committed`/`candidate` (newly created `AccessApplication` resources still use `candidate`-only handoffs until first forwarding convergence).

> **`CloudflareAccount` capability probes in `v0.8`:** `ZonesObserved` and `OrganizationObserved` now report zone and Zero Trust organization reads separately from `Accepted` and `Ready`, which reflect token verification (`Ready=True` still requires `GrantsValid=True`). Gateway-only accounts with a valid token that `v0.7.1` held at `Accepted=False` (for example, after an organization read `403`) move to `Accepted=True` on their first reconcile and start provisioning tunnels that were waiting on them. Review those accounts' grants before upgrading. Rolling back to `v0.7.1` reverts them to `Accepted=False` on an organization read `403`.

## Changing controller groups

Controller groups are an ownership boundary and also select the sweep targets and remote list calls. Before disabling a group:

1. Set affected remote objects to `managementPolicy: ObserveOnly`, or complete deletion while the controller still runs.
2. Wait for status to reflect the intended observed or deleted state.
3. Confirm no finalizer depends on that controller group.
4. Disable the group in the Helm values.

Disabling a group stops its reconcilers, removes its sweep targets and list calls, and leaves its objects unverified until the group is re-enabled. Re-enabling the group restores the reconcilers, sweep targets, and list calls. The sweep API budget counts only enabled targets. `DeviceSettings` and `ZeroTrustOrganization` are singleton APIs and are not sweep targets. No CRD or other schema migration is required for changing controller-group flags.

Re-enable the group before changing an object back to `Managed`. Never run two Flareway installations that manage the same Cloudflare object. See [Ownership, adoption, and teardown](../concepts/ownership-and-adoption.md) for how Flareway proves ownership.

## Image and chart pinning

Use an immutable chart version. The chart can pin the controller by digest:

```yaml
image:
  repository: ghcr.io/isac322/flareway
  tag: ""
  digest: sha256:<release-digest>
```

The `GatewayClassConfig` API defaults use cloudflared `2026.10.2` and CoreDNS `1.15.0` with digests, plus Envoy `distroless-v1.40.0` as a tag-only default. The chart's data-plane image references are digest-pinned, including Envoy's multi-arch index. Changing chart defaults does not rewrite an independently managed `GatewayClassConfig` unless Helm owns that object.

## Rollback

Do not roll back CRDs. Kubernetes CRD storage and served schemas must remain compatible with objects written by the newer controller.

A controller rollback is safe only when the older binary understands the stored resource version and fields. Roll back the chart, keep the newer CRDs, and watch conditions and Events for rejected fields or ownership conflicts:

```sh
helm history flareway --namespace flareway-system
helm rollback flareway <revision> --namespace flareway-system
```

If the older controller cannot reconcile the current objects, upgrade to the newer controller again instead of removing fields by hand. Flareway keeps traffic blocked when it cannot prove that Access, xDS, tunnel configuration, or private-network prerequisites are applied.

Releases before `v0.6.1` verify every Cloudflare API token through the user-token endpoint and mark account-owned API tokens (`cfat_...`) as `CredentialsInvalid`, which makes dependent `AccessApplication` hostnames return `403`. Before rolling back to `v0.6.0` or earlier, switch each `CloudflareAccount` that uses an account-owned token to an active, appropriately scoped user API token.

When downgrading from `v0.6.0` or later to a release before `v0.6.0`:

- `v0.6.0` attaches the `flareway.bhyoo.com/gateway` finalizer to managed `Gateway` objects; an earlier controller does not manage or clear that finalizer if a `Gateway` is later deleted (or already deleting while waiting on owned platform `HostnameRoute` objects) during the downgrade. Let any in-progress `Gateway` deletions finish before rolling back, and restore the previously running release (with its Gateway RBAC) if teardown stalls.
- Dataplane Deployments first created or recreated on `v0.6.0` set the `flareway.bhyoo.com/gateway` selector with `NamespacedLabelValue`, which hashes any `<namespace>`/`<name>` pair that exceeds 63 characters in `<namespace>--<name>`, contains `--`, or contains non-DNS-label characters such as dots (for example `team--blue/edge` or `tenant/api.blue`), whereas `v0.5.0` renders `<namespace>--<name>` (or its legacy 8-hex truncation). Before rolling back, compare each dataplane Deployment's live `flareway.bhyoo.com/gateway` selector with the value the target rollback version renders; Kubernetes rejects immutable Deployment selector changes, stalling `Gateway` reconciliation on downgrade, so keep the previously running release or plan recreating affected Deployments with a traffic interruption.
