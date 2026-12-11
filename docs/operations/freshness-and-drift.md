# Drift detection and Cloudflare API budget

Flareway skips Cloudflare reads for converged objects and runs one periodic sweep for out-of-band edits, keeping API traffic inside the account rate limit.

## The trade-off

Flareway gives up detection speed to save Cloudflare reads. Changes made through Kubernetes apply at once, because they bump the object's generation and force a fresh read. Out-of-band changes, meaning any edit made outside Flareway in the Cloudflare dashboard, through Terraform, by another operator, or by a person, are detected after a bounded delay.

For the gated CRD controllers, the gate opens only when the resource has converged at its current generation (`status.observedGeneration` matches `metadata.generation` and Flareway's expected readiness conditions—`Accepted` and `Ready`, or `Accepted` and `Programmed` for `AccessApplication`—are `True` at that generation). For `CloudflareTunnel`, the gate requires verified ownership on the expected account, `Ready=True` at `metadata.generation`, and matching checkpointed `status.dnsRecords` (or `DNSReady=True` at `metadata.generation` with empty `status.dnsRecords` when `dns.mode: External`, including tunnels with public hostnames); converged Gateway-mode tunnels also renew their `"CloudflareTunnel"` in-memory verification past the TTL on subsequent reconciles. For the Gateway-mode `CloudflareTunnelConfig` gate, the gate requires matching `status.configVersion.desiredHash` and `appliedAt`, and stays closed whenever `ConfigApplied` is present with a status other than `True` or a non-zero `observedGeneration` older than `CloudflareTunnel.metadata.generation`, or whenever the parent `"CloudflareTunnel"` key holds an active drift invalidation. Both `"CloudflareTunnel"` and `"CloudflareTunnelConfig"` entries are removed from the latch on tunnel deletion, missing explicit tunnel lookup, and active `Gateway -> Direct` transition, while `"CloudflareTunnelConfig"` is removed on Direct-tunnel rejection and steady-state Direct passes.

Third-party conditions on `status.conditions` do not block any gate and are preserved across status updates. If a pre-gate dependency, credential, or remote check fails or demotes a resource (`Ready=False`, `Accepted=False`, `Programmed=False`, or `ConfigApplied=False`), Flareway discards its cached verification and sweep baseline (`Forget`) so restoring the dependency or secret recovers on the next reconcile without waiting for the TTL.

The delay depends on the kind's freshness grade and on whether the sweep is running; the [detection bounds](#content-confirmation) are listed below. Conditions, events, ownership rules, and fail-closed rules are unaffected.

## What `status.appliedAt` means

`status.appliedAt` records when `status.appliedHash` was last written, so it changes only when the desired state changes. On a `CloudflareTunnel`, `status.configVersion.appliedAt` changes only when a configuration is written to Cloudflare. A re-verify that finds Cloudflare already matching does not touch status, so a converged object produces no status writes and wakes no other controllers.

The time of the last re-verify is kept in operator memory. After a restart or leader change it is gone, and each object's first pass reads Cloudflare again unless its hash was recorded within the last TTL.

References from an `AccessApplication` to Cloudflare objects it does not own (`externalRef` policies, external identity providers and custom pages, and `ObserveOnly` policies and identity providers) are checked on the same schedule: only on passes that go to Cloudflare anyway. A deleted reference is found within the TTL, and the application stops being `Programmed`.

## Freshness grades

Every Cloudflare-backed kind carries a grade chosen by how directly a stale judgement affects a security or traffic outcome. The canonical table lives in `internal/freshness/grades.go`. Both the reconciler gate and the sweep read it, so a kind's read TTL and its drift-detection period always agree.

| Grade | Flag | Default | Kinds |
|---|---|---|---|
| T0 | none | always fresh | Reads before destructive writes, ownership and adoption claims, reads inside the tunnel configuration lock, and all `ObserveOnly` observation. Never gated, not tunable. |
| T1 | `--freshness-authz` | `60s` | `AccessApplication`, `AccessStandaloneApplication`, `AccessPolicy`, `AccessGroup`, `AccessCustomPage`, `AccessInfrastructureTarget`, `ServiceToken`, `IdentityProvider` |
| T2 | `--freshness-traffic` | `300s` | `CloudflareTunnel`, DNS records, `ZeroTrustGatewayPolicy`, `ZeroTrustList`, `VirtualNetwork`, `NetworkRoute`, `HostnameRoute` |
| T3 | `--freshness-indirect` | `1800s` | `DeviceProfile`, `DeviceSettings`, `DevicePostureRule`, `DevicePostureIntegration`, `ZeroTrustOrganization`, `WARPConnector` |
| T4 | `--freshness-display` | `0` | Display-only reads. `0` means no periodic read. |

`CloudflareAccount` has no grade. Its remote calls are the resource's own liveness and authorization evidence rather than convergence reads, and they run on a ten-minute cycle.

The manager rejects a negative duration and requires `--freshness-authz` ≤ `--freshness-traffic` ≤ `--freshness-indirect` among the positive values. A grade set to `0` is on-demand and exempt from that ordering.

### Choosing a profile

| Profile | T1 / T2 / T3 | Character |
|---|---|---|
| Conservative | `30s` / `60s` / `600s` | Fastest detection; smallest saving |
| **Default** | **`60s` / `300s` / `1800s`** | Uses each grade's justified ceiling |
| Aggressive | `300s` / `900s` / `3600s` | Largest saving; a traffic-path change can go unnoticed for 15 minutes |

Under the default profile, an externally deleted or replaced Flareway CNAME is a T2 change and is detected within five minutes.

## The drift sweep

A single leader-elected worker lists each enabled sweep target once per grade period and compares the result against cluster state. It filters targets by controller group before starting the target loops, and fans out drift wakeups per target kind (`EventsForKind`) so every controller subscribed to a kind receives its wakeups without cross-kind contention or sibling starvation (for example, both the `CloudflareTunnel` and `Gateway` controllers receive `CloudflareTunnel` and DNS drift wakeups, and `GatewayReconciler` closes its `CloudflareTunnelConfig` gate whenever `"CloudflareTunnel"` is invalidated so Gateway config recovery runs inside the T2 TTL without clearing `"CloudflareTunnel"`).

| Case | Meaning | Action |
|---|---|---|
| Mismatch | Both sides exist, contents differ | Invalidate the object's gate and wake its reconciler |
| Missing | Kubernetes records a remote ID that does not exist in Cloudflare | Invalidate and wake |
| Orphan | A remote object carries Flareway's ownership marker but no Kubernetes object claims it | Report only |

The sweep reports orphans and never deletes them. Deleting a remote object is destructive and stays with the owning reconciler's teardown path, which re-reads the remote before acting.

### Controller-group sweep selection

The sweep target set follows the five controller group flags:

| Group | Sweep targets |
|---|---|
| Gateway | `DNSRecord`, `CloudflareTunnel` |
| Access | `AccessApplication`, `AccessStandaloneApplication`, `AccessInfrastructureTarget`, `AccessCustomPage`, `AccessPolicy`, `AccessGroup`, `IdentityProvider`, `DevicePostureRule`, `DevicePostureIntegration`, `ServiceToken` |
| Private Network | `VirtualNetwork`, `NetworkRoute`, `HostnameRoute`, `WARPConnector` |
| Device | `DeviceProfile` |
| Organization | `ZeroTrustGatewayPolicy`, `ZeroTrustList` |

`DeviceSettings` and `ZeroTrustOrganization` are singleton APIs, so they are not sweep targets. With every group enabled, the sweep retains all 19 targets. A disabled group stops its reconcilers, contributes no sweep targets, and makes no corresponding remote list calls; its objects remain unverified until the group is re-enabled. Re-enabling it restores the reconcilers and sweep targets. Explicitly disabling every group leaves the target set empty. The sweep API budget counts enabled targets only. `--disable-sweep` remains an all-or-nothing switch for the entire sweep.

### Content confirmation

After a reconciler verifies an object against Cloudflare, it records the desired content it verified. On each pass the sweep compares every listed object against that record, as well as against its name and ownership tags:

- A match counts as a fresh verify. The object's own TTL wake-up finds the gate open and reads nothing.
- A difference is reported as a `mismatch`. The sweep invalidates the object's gate and wakes its reconciler, which re-reads Cloudflare and repairs the object (or holds, under `--drift-policy=Hold`).

A sweep confirmation keeps the gate open for two periods, so a new pass always lands before the last confirmation expires. Detection bounds for an out-of-band change on a confirmed object:

| Sweep state | Detected within |
|---|---|
| Running | The next pass: at most 1.2 × TTL plus the listing time |
| Stopped, failing, or `--disable-sweep` | 2 × TTL, when the object's own verify resumes |

Confirmation requires complete listings for all relevant scopes. For strict-contract account-wide targets, any listing failure aborts the pass and confirms nothing. DNS records (`status.dnsRecords[].zoneId` checkpoints) are judged per listed zone and never run content confirmation. For the four zone-scoped Access targets (`AccessApplication`, `AccessStandaloneApplication`, `AccessGroup`, `ServiceToken`), a pass with isolated zone failures judges and confirms objects whose target `spec.zone` scope and distinct checkpointed `status.zoneId` scope both completed listing (for `AccessGroup`, partial passes also require `Accepted=True`/`Ready=True` aligned with the current generation so inherited or interrupted zone checkpoints are withheld until scoped observation re-establishes them; other targets keep partial-pass judgement even on local conditions such as `ServiceToken` `SecretMissing`); objects touching an unlisted zone or an unverified `AccessGroup` binding remain unconfirmed and are never marked missing, falling back to their own verify (`ServiceToken` is always self-verified and never confirmed by the sweep).

Content confirmation applies only where the listing shows everything the reconciler checks:

| Kind | Confirmed by the sweep unless |
|---|---|
| `AccessApplication` | it is a `ProxyEndpoint` |
| `AccessStandaloneApplication` | it holds a one-time SaaS client secret |
| `AccessPolicy`, `AccessGroup`, `AccessInfrastructureTarget` | always confirmed |
| `IdentityProvider` | SCIM is enabled |
| `VirtualNetwork`, `HostnameRoute`, `ZeroTrustGatewayPolicy` | always confirmed |
| `NetworkRoute` | it uses `ipLookup` |

Every other object keeps its own verify once per TTL. `ServiceToken` is one of them: its verify also checks the credential Secret and refreshes the token before it expires.

An `AccessApplication` is checked against more than its own listed entry:

- Application listings embed each attached policy in full, so a policy deleted out of band shows up as changed content.
- Its bypass children are applications in the same listing. Each one must still match its desired content, and no other application may carry the parent's bypass marker.
- Both the parent application and every recorded `Bypass` child must appear in the scope matching `spec.zone`. The sweep only classifies an object when every required scope (`spec.zone` and any distinct checkpointed `status.zoneId`) completed listing — an incomplete pass skips classification and withholds confirmation. A missing parent is reported before inspecting children, and when the parent matches in `spec.zone`, any recorded `Bypass` child listed in a different scope reports a `mismatch` and withholds confirmation.
- When any `AccessApplication` whose target and prior checkpointed scopes completed listing references identity providers or custom pages, the same pass also lists them. A referenced one missing from that listing is drift. If either reference listing fails, the pass aborts and confirms nothing.

Local state an `AccessApplication` depends on, such as its Gateways, data planes, and the tunnel's forwarding status, is part of the gate's desired hash. A change there runs the full pass without waiting for the sweep.

Confirmations live in operator memory. After a restart or leader change, each object verifies itself once and records its content again.

## API budget and DNS zone scope

The sweep lists each enabled resource kind once per period, regardless of how many objects exist. For kinds whose listing shows everything a reconciler checks, that listing also stands in for each object's own re-verify (see [Content confirmation](#content-confirmation)), so a converged object reads nothing until the sweep reports drift on it or the sweep stops. For those objects, steady-state Cloudflare API traffic does not grow with their number. Every other object reads its remote once per freshness TTL.

The sweep runs on a dedicated `0.5 req/s` budget per Cloudflare account for enabled targets with automatic SDK retries disabled, separate from the `3.5 req/s` reconciler budget, so the two together stay inside Cloudflare's `4.0 req/s` account limit. The budget counts every HTTP request, including additional pages, and `CloudflareAccount` objects that name the same Cloudflare account share both this budget and the per-account 429 cooldown state (and exclude each other's CRs from orphan reports). Gateway list calls also wait on Flareway's per-account Gateway list limiter, which reconcilers share. The sweep starts each enabled kind on a staggered delay so a restart does not produce a burst, and pauses an account's sweep with exponential backoff (15s up to 5m) whenever HTTP 429 rate limiting is hit (older concurrent passes that began before a 429 do not clear that cooldown on completion).

The sweep never treats a partial page as a complete list, because a partial list would make healthy objects look missing. For most kinds, a listing that fails partway through discards the whole pass. Cloudflare API requests use bounded transport timeouts (`60s` total, `10s` TLS handshake, `30s` response headers), cap `Retry-After` waits at `30s`, disable SDK retries on non-idempotent `Create` calls, propagate caller context across paginated reads (`result_info.total_pages`), and fail closed if any paginated page or list item cannot be decoded.

The DNS sweep lists only the zones this installation can own records in: every zone named in the account's `spec.grants[].zones` (all zones when any grant lists `"*"`), plus every zone where a managed `CloudflareTunnel` still has a record in `status.dnsRecords`, which covers zones whose grant was revoked. The zone-scoped Access targets (`AccessApplication`, `AccessStandaloneApplication`, `AccessGroup`, and `ServiceToken`) likewise list account scope (`""`) plus only zones matching the account's `spec.grants[].zones` or referenced by local `spec.zone` / checkpointed `status.zoneId` fields. The sweep never calls unrelated zones in the account, so a least-privilege token that can read only the granted zones produces `result="ok"` when everything is healthy. A zone ID missing from the account inventory is skipped, and its checkpoints are not judged.

DNS records and zone-scoped Access targets (`AccessApplication`, `AccessStandaloneApplication`, `AccessGroup`, and `ServiceToken`) isolate per-zone failures, because a zone in that set can still be unreadable, for example after the token was narrowed or when a DNS-scoped token lacks Zone Access permissions. When listing one zone fails with a per-zone access, missing-zone, server, or transport error (HTTP 403, 404, 5xx, or a transport failure mid-pagination), the sweep classifies the listing failure as partial/transient (`partial`), drops only that scope's incomplete results, and continues through the remaining permitted scopes rather than marking live objects as missing: DNS judges each `status.dnsRecords[].zoneId` checkpoint against its zone's listing (without content confirmation), while zone-scoped Access judges and confirms an object only when both its target `spec.zone` scope and any distinct checkpointed `status.zoneId` scope completed listing. Authentication failures (`401`), rate limiting (`429`), unexpected `4xx` request errors, and context cancellation abort the pass fail-closed instead of masking account-wide errors or discarding completed findings prematurely. `ProxyEndpoint` Access applications omit drift-tag comparison, and built-in `Default` `DeviceProfile` entries are skipped by the profile sweeper.

Zone-scoped Access sweeps first list the account's zones. If `ListZones` returns HTTP 403 or 404, the pass continues as a partial pass over account scope (`""`): it skips zone-scoped drift judgment and suppresses orphan findings for zone-scoped objects so they are not reported as missing. A transient `ListZones` failure (HTTP 5xx or 429) aborts the whole pass instead.

A DNS or zone-scoped Access pass with isolated zone failures reports `result="partial"`, never `ok`, even when every zone was denied. It preserves findings from completed scopes and logs an aggregate diagnostic naming the failed zones and their causes, and `flareway_sweep_last_success_timestamp` does not advance.

## Drift policy

`--drift-policy` controls what happens once drift is detected:

- `Overwrite` (default) restores the desired state.
- `Hold` emits a `Warning` event, keeps previously converged (`Accepted=True`) resources in LKG `Accepted=True` while surfacing `Ready=False` (or `Programmed=False` on `AccessApplication`) with reason `DriftHold`, and skips the remote write until Kubernetes inputs change or the drift is resolved. Across all 21 Cloudflare-backed controllers—`Gateway`/`CloudflareTunnel` (Gateway configuration, Direct configuration, tunnel rename, and out-of-band Cloudflare DNS drift while still applying Kubernetes-driven DNS edits), the remaining orchestrator/aggregate controllers (`AccessApplication` parent and bypass children when local inputs are unchanged and neither revocation nor explicit adoption is active, `IdentityProvider`, `ServiceToken` while allowing manual rotation, `WARPConnector` name and HA configuration, and `DeviceProfile` when local inputs are unchanged while allowing dependent route updates), and the 14 leaf CRUD and singleton controllers (`AccessPolicy`, `AccessGroup`, `AccessCustomPage`, `AccessInfrastructureTarget`, `AccessStandaloneApplication`, `DevicePostureIntegration`, `DevicePostureRule`, `DeviceSettings`, `HostnameRoute`, `NetworkRoute`, `VirtualNetwork`, `ZeroTrustGatewayPolicy`, `ZeroTrustList`, and `ZeroTrustOrganization`)—initial provisioning and Kubernetes-driven updates still proceed to create or update normally, while out-of-band remote mutations at the converged desired state are held in `DriftHold`. Use `Hold` when an operator may have tightened something by hand during an incident and you do not want Flareway to widen it again or break active dependencies.

## Disabling the sweep or gates

`--disable-sweep` stops the sweep worker. Freshness gates keep working, and every object reads its remote once per TTL, so out-of-band drift is detected only when that TTL expires.

Setting every freshness flag to `0` keeps every gate closed, so reconcilers read the remote on every pass:

```
--freshness-authz=0 --freshness-traffic=0 --freshness-indirect=0 --freshness-display=0
```

## Metrics

| Metric | Labels | Reading |
|---|---|---|
| `flareway_gate_total` | `kind`, `decision` | `decision="open"` counts skipped remote reads. A kind stuck at `closed_hash` means its desired hash keeps changing, usually because of an unstable spec input (the Gateway tunnel-config gate reports `kind="CloudflareTunnelConfig"`, separate from `"CloudflareTunnel"` DNS/identity sweep invalidation, and records `decision="closed_invalidated"` when the parent `"CloudflareTunnel"` holds an active sweep invalidation) |
| `flareway_drift_detected_total` | `kind`, `case` | Out-of-band changes found, by `orphan`, `missing`, `mismatch`, or `version` |
| `flareway_sweep_total` | `kind`, `result` | `ok`, `partial`, or `error` per sweep pass |
| `flareway_sweep_last_success_timestamp` | `kind` | Last pass that observed a complete listing. A stale value with rising `partial` counts means drift detection is degraded |
| `flareway_cloudflare_requests_total` | `service`, `status` | Actual API traffic, for confirming the saving |

None of these carry account, object, or namespace labels.

## Setting the flags

`--freshness-authz`, `--freshness-traffic`, `--freshness-indirect`, `--freshness-display`, `--drift-policy`, and `--disable-sweep` are controller-manager arguments. The Helm chart sets them from its `reconcile` values, and the chart defaults match the defaults on this page:

| Value | Flag | Default |
|---|---|---|
| `reconcile.driftPolicy` | `--drift-policy` | `Overwrite` |
| `reconcile.freshness.authz` | `--freshness-authz` | `60s` |
| `reconcile.freshness.traffic` | `--freshness-traffic` | `300s` |
| `reconcile.freshness.indirect` | `--freshness-indirect` | `1800s` |
| `reconcile.freshness.display` | `--freshness-display` | `0s` |
| `reconcile.disableSweep` | `--disable-sweep` | `false` |

To hold drift and shorten the traffic grade on an installed release:

```sh
helm upgrade flareway oci://ghcr.io/isac322/charts/flareway \
  --version <chart-version> \
  --namespace flareway-system \
  --reuse-values \
  --set reconcile.driftPolicy=Hold \
  --set reconcile.freshness.traffic=120s
```

The [chart README](../../charts/flareway/README.md#drift-detection-and-freshness) lists the accepted formats for each value.
