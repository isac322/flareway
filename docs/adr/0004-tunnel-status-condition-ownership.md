# ADR 0004: One field manager for tunnel conditions

- Status: Accepted
- Date: 2026-09-23
- Issue: [#92](https://github.com/isac322/flareway/issues/92)

## Context

Two reconcilers write `CloudflareTunnel` status with server-side apply (SSA). The tunnel reconciler owns the remote tunnel data (`tunnelId`, `dnsRecords`, `clients`, `addresses`, and the identity fields) under the `flareway-tunnel` field manager. In Gateway configuration mode, the Gateway reconciler owns `configVersion`, `hostnames`, `listeners`, and `legacyCarveOuts` under `flareway-gateway`. Both reconcilers also author conditions: the Gateway reconciler reports `ConfigApplied`, and the tunnel reconciler reports `TunnelReady`, `DNSReady`, and the aggregate `Ready`.

`Ready` is a function of `TunnelReady`, `ConfigApplied`, and `DNSReady`. If the two writers each committed their own conditions from their own snapshots, independent commits could expose a `Ready` value inconsistent with its inputs, restore an obsolete transition timestamp, and generate unnecessary watch events (issue #92): a mid-pass `ConfigApplied=False` could reach consumers such as `kubectl wait` and GitOps health checks, a restored `True` could move `lastTransitionTime` backwards, and a `Ready` derived from a stale snapshot could persist alongside `ConfigApplied=False`. Every condition write would also bump `resourceVersion` and wake both reconcilers through their tunnel watches, so a transient `False` would feed its own churn.

Conditions must therefore merge against live state and commit together with `Ready` in one transaction; unchanged conditions must not trigger another write. The design must keep `Ready` consistent with its inputs in every persisted revision, keep a converged tunnel quiet, and keep crash windows around the Cloudflare configuration push fail-closed.

## Decision

All Flareway condition types on `CloudflareTunnel` are owned by one shared SSA field manager, `flareway-tunnel-status` (`internal/controller/tunnel_conditions.go`). Both reconcilers commit conditions through one optimistic-concurrency transaction. The data fields stay with the existing managers.

### Ownership split

| Manager | Owns |
|---|---|
| `flareway-tunnel-status` | `Accepted`, `TunnelReady`, `ConfigApplied`, `DNSReady`, `PrivateListenerDegraded`, `Ready`, `CleanupBlocked`, `Conflict`, `DriftDetected` |
| `flareway-tunnel` | Tunnel-owned data: remote identity, `dnsRecords`, `clients`, `addresses` |
| `flareway-gateway` | `configVersion`, `hostnames`, `listeners`, `legacyCarveOuts` (Gateway mode only) |

Data applies omit `status.conditions`. `status.conditions` is a `+listType=map` list keyed by `type`, so an entry missing from an apply document stays untouched and unowned. The shared manager never places a non-Flareway condition type in its document, and external conditions keep their owners.

The single-writer rule for tunnel configuration (invariant G4) is separate from this split. The shared manager decides who owns Kubernetes status entries; G4 decides who writes the remote Cloudflare configuration. In Direct mode the tunnel reconciler authors `ConfigApplied` through the same transaction, and the Gateway writers refuse Direct-mode tunnels. The tunnel reconciler refuses to author `ConfigApplied` outside Direct mode.

### The conditions transaction

`patchTunnelConditions` runs each attempt in this order:

1. Read the live tunnel through the uncached API reader. The live `resourceVersion` becomes the basis for the write.
2. Check identity: the live object must match the observed UID, `metadata.generation`, and configuration mode. A mismatch aborts without writing.
3. Run the caller's guard, if any, against the live object.
4. Merge the authored deltas onto the live Flareway set. Non-authored Flareway entries are carried from the live object unchanged, including their timestamps. An authored entry whose `status` matches live keeps the live `lastTransitionTime`; a changed entry takes the caller's clock.
5. Derive `Ready` in the same document.
6. Skip the write if the merged set is semantically equal to live and the shared manager already owns every Flareway type in it.
7. Otherwise apply with `ForceOwnership` and the live `resourceVersion` pinned. A 409 Conflict restarts from step 1, up to three attempts. Remote actions are never replayed.

Callers pass only the deltas authored in this pass, never a `Ready` computed elsewhere and never entries copied from a cached read.

### Ready rule

`deriveTunnelReadyCondition` sets `Ready=True` only when `TunnelReady`, `ConfigApplied`, and `DNSReady` are all `True` in the merged document. The clamp runs on every commit, including a commit that authors nothing: a live `Ready=True` with an unmet input becomes `Ready=False` (reason `Pending`) in the same apply. A lifecycle override such as ObserveOnly's `Ready=False` wins over derivation, but no override can produce `Ready=True` while an input is unmet.

### Commit order

Every status update runs the conditions transaction before the data apply. The first commit claims ownership of the Flareway entries for the shared manager. SSA deletes fields that the applying manager owned but omitted, so a data-only apply that ran first could delete condition entries still owned solely by `flareway-tunnel` or `flareway-gateway`.

Promotions wait for their evidence. A `True` value for `Ready` or one of its inputs commits only after the status data that justifies it is durable:

- The tunnel reconciler's `patchOwnedStatus` commits conditions with promotions withheld, applies its data, then commits the withheld promotions.
- A Gateway demotion uses `patchTunnelGatewayStatus`: conditions first, then data.
- A Gateway promotion runs a conditions commit with no deltas (ownership claim and clamp), applies the data (keeping `legacyCarveOuts` while `ShadowOnly` upgrade carve-outs are active), commits `ConfigApplied=True` through `patchTunnelGatewayConditionsValidated` with the promotion guard, and—when `legacyCarveOuts` was populated—runs a follow-up `patchTunnelGatewayData` apply to clear `legacyCarveOuts` once `ConfigApplied=True` is durable.

### Writer guards

The Gateway reconciler re-runs `gatewayTunnelConditionGuard` against the fresh tunnel on every attempt of both its conditions and data writes. The guard requires the live Gateway to exist with the observed UID and no `deletionTimestamp`, the tunnel's remote and owner identity to match what the pass observed, the Gateway to be the selected UID-bound owner with no drain pending, and the tunnel to be managed, verified, not remotely deleted, with a `tunnelId` and connector token Secret.

`gatewayPromotionGuard` (`gatewayPromotionGuardValidated`) adds the evidence check for `ConfigApplied=True`. Each domain is judged in its own units:

- the live `configVersion` still records this pass's desired version, desired hash, and remote version;
- the exact compiled xDS snapshot identity is ACKed;
- when the data-plane convergence gate applies, every active cloudflared Pod reports the desired Cloudflare configuration version;
- live `GatewayClass` / `GatewayClassConfig` validity is verified upfront and re-checked **after** all Pod, xDS ACK, and connector readiness/`ConfigVersion` probes immediately before each promotion SSA Apply on every retry.

Managed DNS and private routing readiness are independent of this `ConfigApplied` checkpoint. Gateway `Programmed` still requires every listener's prerequisites. Public listeners require exactly one managed DNS record with `state: Ready` per canonical normalized DNS hostname; missing, empty, unknown, duplicate, or conflicted entries remain unready. Private listeners use their own VNet, HostnameRoute, and origin-JWT TLS-decryption contract. Missing prerequisites block the affected listener before publication without delaying another listener's applied checkpoint. Account ownership and DeviceSettings remain shared private prerequisites. Tunnel `Ready` retains its documented three-condition formula, so Gateway/listener `Programmed` carries private routing availability. See [Applied hostname status and Access transitions](../reference/api.md#applied-hostname-status-and-access-transitions).

The xDS snapshot identity is a string and the Cloudflare configuration version is an int64. They are never compared with each other. If convergence evidence is lost or gate observation fails between the gate and the commit, the pass demotes `ConfigApplied` (`Pending` or `GateError`) and (for active `ShadowOnly` upgrade migrations) restores pre-promotion `configVersion.applied`, `hostnames`, `listeners`, and `legacyCarveOuts` (keeping `desired`/`desiredHash`). A provenance mismatch aborts without demoting, so a pass never writes to another owner's or another generation's object.

The tunnel reconciler has no ownership guard because it is the authority that sets `ownershipVerified`, `gatewayRef`, and `deletedAt`. Gating on those fields would block provisioning, ObserveOnly, conflict, and teardown writes.

### Steady state

The Gateway reconciler writes `ConfigApplied=False` before the data-plane convergence gate only when the Cloudflare configuration step reports pending, drift, or a drift hold. A converged pass authors the same conditions it finds, so the conditions commits skip and the object keeps its `resourceVersion`.

### Invalidation around the configuration push

Because Kubernetes provides per-object `resourceVersion` CAS rather than cross-object atomic transactions across `Gateway`, `GatewayClass`, `GatewayClassConfig`, `CloudflareTunnel`, `HTTPRoute`, and `BackendTLSPolicy`, the Gateway reconciler pairs Kubernetes optimistic-lock writes with uncached API-reader revalidation and in-process per-Gateway mutex fencing (`publishMu` and `statusWriteMu` with UID-bound monotonic sequence and generation watermarks that transfer authority cleanly to a new replacement `Gateway` UID starting at generation `1` while keeping retired UIDs blocked; in-process mutexes serialize reconciler operations rather than external Kubernetes `GatewayClass`/`GatewayClassConfig` edits, so concurrent class edits after the final synchronous uncached read immediately before `SetSnapshot` or `Status().Patch` converge on the subsequent watch reconcile):

- **Entry & deletion checks**: immediately after the initial `Reconcile` read, `isGatewayIdentityOrGenerationStale` checks the uncached live `Gateway` (`NotFound`, `UID`, `DeletionTimestamp`, and `Generation`) before any default `CloudflareTunnel` provisioning or dataplane retraction. `clearSnapshotIfNotFound` returns a confirmed-deletion boolean so `clearAUDRevocationsForGateway` runs only on confirmed `NotFound` deletion (and revalidates against any live `GatewayUID` before clearing latches). Before translating, the reconciler reads `CloudflareTunnel` via the uncached API reader; after validating inputs and building the candidate xDS snapshot, `validateGatewayTunnelWriter` and `clearCommittedLegacyCarveOuts` clear any committed `status.legacyCarveOuts` (`ConfigApplied=True && applied == desired > 0`) and synchronize `translatedTunnel` if cleared in-pass so `tunnelTranslationStale` (checking `UID`, `Generation`, `tunnelConfigurationMode`, writer provenance, `configVersion`, `hostnames`, `listeners`, `legacyCarveOuts`, and promotion state) requeues without publishing xDS when the tunnel changed mid-pass (while permitting healthy converged `v0.5.0` Tunnels whose `desiredHash` differs from the carve-out migration to proceed).
- **Pre-publication & retraction xDS fence**: normal `SetSnapshot` passes, prevalidation deny-only `SetSnapshot` passes, `ClearSnapshot` passes, and `retractGatewayDataplaneValidated` (`retractGatewayDataplaneForGeneration`) all pass through the per-Gateway `publishMu` fence with their monotonic `reconcileSeq` and UID-bound generation watermarks (`publishGatewaySnapshotValidated` / `clearSnapshotForGatewayValidated` / `retractGatewayDataplaneValidated`). Snapshot publication revalidates live `Gateway` and `CloudflareTunnel` first, then runs `prePublishGuard` (`GatewayClass` / `GatewayClassConfig` existence, UID, `ControllerName`, `ParametersRef`, and config `Generation`/`Spec`) via the uncached API reader immediately before calling `Snapshots.SetSnapshot` (and records each forwarding VirtualHost's physical Listener socket (`address:port`), ordered route-precedence prefix, and same-`Listener` shadowing sibling hosts per UID under `publishMu`—discarded on every snapshot-clear path including `NotFound` deletion via `clearPublishedSnapshotLocked`—so compile/capacity rejections still catch moved or withdrawn listener sockets, route removals, narrowing, higher-priority redirects/direct responses, and exact-or-more-specific virtual hosts overriding wildcard forwarding on the same socket); `ClearSnapshot` and dataplane-retraction rejections (`GatewayClass` missing, foreign `ControllerName`, or invalid `GatewayClassConfig` `parametersRef`, missing explicit Tunnel, Direct-mode Tunnel, and unprogrammed `Tunnel`/`Account` blocks including full `retractDataplane`, `terminal`, and `message` block parity) carry their live predicate through both `clearSnapshotForGatewayValidated` and `retractGatewayDataplaneValidated`; and `retractGatewayDataplaneValidated` reads the Deployment directly, always enters `publishMu` to re-check `reconcileSeq`, retired UIDs, live `Gateway`, and the rejection predicate (even when the Deployment is absent, foreign-owned, or already at `0` replicas), and patches replicas to `0` using `MergeFromWithOptimisticLock{}`.
- **Status write fence & child ordering**: Gateway, `HTTPRoute`, and `BackendTLSPolicy` status writes serialize under the strict lock hierarchy `statusWriteMu -> publishMu` (`withGatewayStatusWriteLock` acquires `statusWriteMu`, checks `lastStatusUID`, `lastStatusGen`, `lastStatusSeq`, and `latestPublishedSeq`, then each `RetryOnConflict` attempt inside `patchGatewayStatusWithOptions` and the child writers acquires `publishMu` around the final live `Gateway` read, `checkStatusAuthorityLocked`, `statusGuard`—including `validateClassAndConfig` on positive Gateway/child commits—and `Status().Patch`, eliminating any publication window between the final check and the API PATCH while `publishMu` never acquires `statusWriteMu`). Child writers pre-filter unchanged `HTTPRoute` / `BackendTLSPolicy` statuses against already-read `Parents` / `Ancestors` before entering `RetryOnConflict`, `publishMu`, or uncached `directReader().Get`, while mutated children read each resource through `directReader()` first, revalidate the live `Gateway` (`NotFound`, non-deleting, `Generation == expectedGeneration`, `checkStatusAuthorityLocked`, and optional `statusGuard`) *after* reading the child inside `publishMu`, and patch with `MergeFromWithOptimisticLock{}`. All Gateway-owned Tunnel data and condition writes validate `validateTunnelProjectionBaseline` (`configVersion`, `TunnelPromotionCommitted`, `hostnames`, `listeners`, and `legacyCarveOuts`) on every attempt. For Step A promotion data writes (`patchTunnelGatewayDataValidated`), ordinary rollouts (`shadowMigration == false`) revalidate `validateClassAndConfig` on every retry and record the `applied` version observed by the outer convergence gate without re-running Pod, xDS ACK, or connector probes, whereas `ShadowOnly` migrations (`shadowMigration == true`) also run the full per-attempt `gatewayPromotionGuardValidated` convergence check. Step B promotion condition writes (`patchTunnelGatewayConditionsValidated`) always run `gatewayPromotionGuardValidated` (fresh Pod, xDS ACK, and connector probes followed by `validateClassAndConfig`) on every retry for both paths, so during an interrupted ordinary rollout `applied` may reflect the last observed version while Step B catches convergence loss and keeps `ConfigApplied=False`, `Ready=False`, and `Programmed=False`.
- **Configuration push lock**: `reconcileCloudflaredConfigurationValidated` checks `prePutGuard` (`validateClassAndConfig`) before returning on an open cached freshness fast path (keeping zero remote Cloudflare reads when fresh) while keeping the pre-lock shortcut closed whenever `ConfigApplied=False` carries `Applying` or `RemoteError`, validates live `GatewayClass` / `GatewayClassConfig` before building a Cloudflare client, then takes `WithTunnelLock` and reads the remote configuration. If the persisted `desiredHash` matches the compiled hash and the remote version equals the persisted desired version, it runs `prePutGuard` again before confirming the recorded version without a push. Otherwise, it clears any committed `status.legacyCarveOuts`, revalidates live `GatewayClass` / `GatewayClassConfig`, commits `ConfigApplied=False` (reason `Applying`, dropping derived `Ready` to `False`; the intended hash rides only in the message while `configVersion.desiredHash` keeps the last pushed hash until checkpointing succeeds), revalidates live `Gateway`, `CloudflareTunnel` baseline, and `GatewayClass` / `GatewayClassConfig` (plus live uncached terminating dataplane Pods and Envoy xDS ACK derived from the uncached API-reader Pod list when a `ShadowOnly` desired hash differs from `status.configVersion.desiredHash`, reverting to `Pending` and `programmedRequeue` with zero PUTs via `holdForShadowDataplaneWait` if Pods join, restart, terminate, or lose ACK) immediately before calling `UpdateTunnelConfiguration`, invalidates the freshness latch before mutating remote state, and—after a successful push—records the provider-assigned version, hash, remote version, `appliedAt`, desired `listeners`, and active `legacyCarveOuts` (aborting the stale `DesiredHash` write without re-enabling the freshness gate if `Gateway` advanced concurrently during or after the PUT). A remote error clears committed carve-outs and demotes `ConfigApplied` before returning.

### Remote identity capture

`CreateTunnel` is not idempotent, and `status.tunnelId` is the only record of the created object. The tunnel reconciler commits its conditions before calling `ensureRemoteTunnel`, so the status subresource exists before any create. `persistRemoteIdentity` then records the identity with an RFC 6902 JSON Patch. The patch has one precondition, a `test` operation on `/metadata/uid`, and adds the identity fields the remote read returns: `tunnelId`, `accountId`, `name`, `tunnelType`, `configSource`, `connectorState`, `createdAt`, `deletedAt`, and `ownershipVerified`. It skips any that are absent rather than writing a JSON null. It carries no generation or `resourceVersion` precondition, so a spec edit or a concurrent status write cannot veto the capture. JSON Patch has no SSA ownership semantics, so the patch cannot delete or claim condition entries.

### Watches

The tunnel reconciler's `For(&CloudflareTunnel{})` and the Gateway reconciler's tunnel watch carry no predicate. Both reconcilers depend on status-only wakeups: the Gateway reads `tunnelId`, `ownershipVerified`, `connectorTokenSecretRef`, `deletedAt`, and `dnsRecords` from tunnel status. Churn is removed at the source by skipping unchanged writes.

## Consequences

- Every persisted revision keeps `Ready` consistent with `TunnelReady`, `ConfigApplied`, and `DNSReady`. The torn pair `(ConfigApplied=False, Ready=True)` can exist only in a writer's memory.
- A converged tunnel produces no condition changes, no `resourceVersion` bumps from conditions, and no self-inflicted watch events.
- `lastTransitionTime` moves only on a real status change.
- `ConfigApplied=False` with reason `Applying` is visible for the duration of a configuration push. Consumers see a real pending state, not a flap.
- A crash after the push and before the checkpoint leaves remote state ahead of status. The next pass sees a remote version different from its baseline and takes the drift path: the default policy re-pushes, and `DriftPolicy: Hold` reports an out-of-band change. Delivery is at least once.
- The optimistic-concurrency check covers only the `CloudflareTunnel` object. A Gateway, `GatewayClass`, or `GatewayClassConfig` edit arriving after the final synchronous uncached read immediately before the SSA Apply can race a tunnel commit; the watch requeues a correcting pass.
- Ordinary status updates cost up to three requests (conditions, data, promotion), each retried at most three times on conflict; a shadow carve-out promotion adds a fourth `patchTunnelGatewayData` request after `ConfigApplied=True` commits to clear `status.legacyCarveOuts`.
- A legacy co-owner that never releases its condition entries (a deleted Gateway, or a tunnel that moved from Gateway to Direct mode) does not force a write every pass. Once the shared manager covers the set, equal content skips.

## Alternatives considered

| Alternative | Reason rejected |
|---|---|
| Fix only the Gateway's early `ConfigApplied=False` write | Stops the flap but leaves `Ready` derived by a different writer from a different snapshot, so the torn pair can still persist. |
| Keep per-writer managers and add a fresh read with a `resourceVersion` check to each | Each writer still commits its half separately. A reader between the two commits can observe a torn pair. |
| Move `Ready` to the Gateway manager | Gateway mode only. Direct mode and ObserveOnly have no Gateway writer, and `Ready`'s inputs `TunnelReady` and `DNSReady` stay with the tunnel reconciler. Switching the owner of a single entry by mode also rewrites `managedFields` on each switch. |
| One shared manager for all tunnel status | Freshness and clear-intent rules for `configVersion`, `dnsRecords`, and `clients` differ per writer. Merging them into one transaction widens every write and couples unrelated data. |
| Record the new desired hash before the push | Breaks the no-change fast path under the tunnel lock. If the push then fails, the persisted hash matches the compiled hash and later passes skip the push indefinitely. |
| Filter tunnel watches to generation changes | The Gateway and tunnel reconcilers depend on status-only events for tunnel ID assignment, ownership, credential, and DNS changes. A filter would trade churn for missed wakeups. |
| Capture remote identity through the conditions transaction | The transaction's generation and `resourceVersion` checks could veto the capture after a non-idempotent create, losing the only record of the remote tunnel. |
