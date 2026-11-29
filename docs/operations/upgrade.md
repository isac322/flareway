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
8. When upgrading from `v0.5.0`, move any Private HTTPS listeners off newly reserved dataplane pod ports (`53`, `2000`, `18000`, `19000`, `19001`), and migrate any partial Private `AccessApplication` targets (`pathScope`, per-rule targets, partial route coverage, or multiple applications protecting the same Private host on one listener) to whole-host targets before upgrading. Wildcard Public listeners with Access carve-outs automatically transition with zero downtime: Envoy first acknowledges the shadow xDS snapshot (and any live non-completed terminating dataplane Pods whose phase is neither `Succeeded` nor `Failed` finish draining) before Flareway writes the updated Cloudflare Tunnel configuration (`0` remote writes and unchanged `status.listeners` while active Pods are acknowledging or live terminating Pods remain, whereas an empty initial fleet or terminal `Succeeded`/`Failed`-only Pods still write immediately), checkpoints active shadow carve-outs in `status.legacyCarveOuts` (max 256 entries) alongside the PUT so even a newly added sibling listener sharing `<listener>-public` cannot interrupt or steal the legacy socket post-PUT, keeps serving authorized carve-out routes on the legacy shared socket until active `cloudflared` connectors report the dedicated carve-out port configuration and any live non-completed terminating dataplane Pods disappear (demoting `ConfigApplied=False` and restoring pre-promotion `applied`, `status.hostnames`, `status.listeners`, and `status.legacyCarveOuts` if late convergence loss or gate-observation failure vetoes promotion, and still recovering from `status.legacyCarveOuts` if an interrupted rollback left `ConfigApplied!=True` or `applied!=desired`), and removes the legacy shadow route and clears `status.legacyCarveOuts` after `ConfigApplied=True` commits without an extra Cloudflare update (checking `Gateway` identity and generation at `Reconcile` entry before provisioning default `CloudflareTunnel` resources, reading live `CloudflareTunnel` status directly, allowing healthy converged `v0.5.0` Tunnels whose `desiredHash` does not yet match the carve-out configuration to start the transition, fencing per-Gateway xDS snapshot publication, snapshot retraction/Deployment scale-down, and status writes in process with UID-bound monotonic generation/sequence watermarks (allowing deleted/replaced same-name Gateways starting at generation `1` to converge immediately while blocking retired UIDs and revalidating live `Gateway`, `CloudflareTunnel` / `CloudflareAccount`, and `GatewayClass` / `GatewayClassConfig` preconditions via the uncached API reader (running positive class/config checks after Gateway/Tunnel checks immediately before `SetSnapshot`, on open-freshness and locked-matching-version confirmation branches, on `ConfigApplied=True` promotion guards (Step A data writes re-check live class/config on every retry and record the outer gate's observed `applied` version for ordinary rollouts, running full per-attempt Pod/xDS/connector probes inside Step A only for `ShadowOnly` migrations, while Step B condition writes always run fresh Pod, xDS ACK, and connector probes followed by live class/config checks on every retry—keeping `ConfigApplied=False`, `Ready=False`, and `Programmed=False` if an interrupted ordinary rollout loses convergence), before `Applying`/`UpdateTunnelConfiguration` inside `WithTunnelLock` (also re-checking live uncached terminating dataplane Pods and Envoy xDS ACK derived from the uncached API-reader Pod list for `ShadowOnly` hash transitions before `Applying` and `UpdateTunnelConfiguration` with zero PUTs), and across positive `Gateway`/child status commits; and enforcing full `retractDataplane`/`terminal`/`message` parity for unprogrammed blocks) before `SetSnapshot`, before `ClearSnapshot` rejections, inside `retractGatewayDataplaneValidated` (even when the Deployment is absent, foreign-owned, or already at `0` replicas) before Deployment scale-down with `MergeFromWithOptimisticLock{}`, inside `withGatewayStatusWriteLock` and the `publishMu`-serialized `Status().Patch` window (enforcing monotonic status/published sequence watermarks and per-retry guards on `Gateway`, `HTTPRoute`, and `BackendTLSPolicy`), and after reading each child `HTTPRoute`/`BackendTLSPolicy` prior to optimistic-lock patching (external cross-object class edits arriving after that final uncached read immediately before `SetSnapshot` or `Status().Patch` converge on the subsequent watch reconcile; only confirmed `NotFound` Gateway deletion clears Tunnel AUD revocation latches)), keeping the freshness gate closed across interrupted `Applying`/`RemoteError` states, guarding Tunnel `configVersion`/`hostnames`/`listeners`/`legacyCarveOuts` baseline writes against same-version or superseding retries, and clearing any leftover committed `status.legacyCarveOuts` before any later pass can push a new desired hash or demote `ConfigApplied` away from `True`—including `ConfigurationError`, `DriftHold`, `GatewayInvalid`, `Applying`, `RemoteError`, `Pending`, or `GateError`—preventing retired shadow routes from reviving after an interrupted cleanup); on a wildcard Public listener without a base domain already at the 256-entry `protectionDomains` limit, temporary retention of `<listener>-public` uses gateway-wide port-allocation replay (including disambiguated domain names, and checking applied `(listener, protectionDomain, envoyPort)` tuples from `status.listeners` rather than tentative Step A `status.hostnames` while `ConfigApplied!=True`, `applied==desired>0`, and `status.legacyCarveOuts` is non-empty) to defer status reporting only for a subset of unapplied, unprotected carve-out entries whose checkpointed ports reproduce across the whole Gateway without port shift or extra Cloudflare updates, and fails closed with `ConfigurationError` before any remote Tunnel write when no replay-verified subset fits or `status.legacyCarveOuts` exceeds 256 entries (leaving Envoy xDS sockets unchanged unless a non-shadow blocked Access domain, a previously served hostname/listener, or a previously published forwarding virtual host whose physical Listener socket (`address:port`), ordered route-precedence prefix, or same-`Listener` shadowing context (including exact/more-specific non-forwarding hosts overriding a wildcard) changed or disappeared in the desired snapshot is present, in which case Envoy receives a fail-closed deny-only snapshot retaining remaining ports with zero forwarding routes and dropping withdrawn targets when domains remain, or dataplane retraction if no domains remain or publishing fails).

## Version compatibility

| Flareway version | Gateway API Standard CRDs | Kubernetes API / client-go | Envoy data plane | cloudflared connector |
|---|---|---|---|---|
| `v0.4.0` - `v0.5.0` | v1.7.0 (backward-compatible with v1.6.x) | v1.37 (client-go v0.37.1) | `distroless-v1.40.0` | `2026.10.2` |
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

If the older controller cannot reconcile the current objects, upgrade to the newer controller again instead of removing fields by hand. Flareway keeps traffic blocked when it cannot prove that Access, xDS, tunnel configuration, DNS, or private-network prerequisites are applied.
