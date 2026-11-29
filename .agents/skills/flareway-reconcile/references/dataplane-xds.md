# Data plane and xDS convergence

How a `Gateway` becomes programmed: the cloudflared remote configuration,
the per-Pod probes, and the Envoy Delta xDS ACK gate. Apply
`rule://flareway-invariants`; Access guard and credential rules live in
`skill://flareway-security`.

## Roles

- **GatewayReconciler** (`internal/controller/gateway_controller.go`,
  `gateway_cloudflare.go`, `gateway_private.go`): collects inputs, runs
  `gatewayapi.Translate` into `ir.Gateway`, builds the xDS snapshot, writes
  the remote cloudflared configuration, reconciles the dataplane resources,
  and gates `Programmed`.
- **cloudflared** (connector container): runs `tunnel run` with
  `TUNNEL_TOKEN` from the controller-owned Secret. It receives its whole
  ingress configuration remotely — the controller writes it via the
  Cloudflare API, never a mounted config file. Exposes `:2000` with
  `/ready` (readiness), `/healthcheck` (liveness), `/metrics`, and `/config`
  (reports the orchestration config version it is running).
- **Envoy**: connects to the leader-elected Delta ADS server
  (`flareway-xds.<operator-ns>.svc.cluster.local:18000`) over mTLS with a
  per-Gateway client certificate. Node identity is `cluster =
  "namespace/name"`; `--service-node` carries the Pod identity. Admin is
  loopback-only on `127.0.0.1:19000`; a static health listener answers
  `/healthz` on `:19001`.
- **dns sidecar** (private listeners only): pod-local CoreDNS answering
  private hostnames; cloudflared is pointed at `127.0.0.1:53` via
  `TUNNEL_DNS_RESOLVER_ADDRS`.

`internal/dataplane/` builds the Deployment (cloudflared + envoy [+ dns]),
bootstrap ConfigMap, Service, PDB, NetworkPolicy, and the private-DNS
ConfigMap. The bootstrap ConfigMap hash lands in the
`flareway.bhyoo.com/config-hash` label/annotation so bootstrap changes roll
the Pods.

## Delta xDS and the AckTracker

`internal/xds/server` serves Delta ADS only (LDS, RDS, CDS, EDS, SDS). The
server requires `NeedLeaderElection` — only the elected manager replica
serves, matching the single-writer snapshot contract. mTLS is mandatory:
`pki.ServerTLSConfig` requires and verifies client certs, and a stream
interceptor authorizes the SPIFFE URI SAN
(`spiffe://flareway.bhyoo.com/ns/<ns>/gateway/<name>`) against the node
cluster the stream claims.

`SetSnapshot(node, snapshot)` validates consistency, builds the Delta
version map, computes one version plus a per-type fingerprint of the
resource version map, records `ExpectSnapshot`, then publishes to the
cache. `ClearSnapshot` drops the snapshot and convergence state.

`AckTracker` (`tracker.go`) semantics — read these before "fixing" a stuck
ACK:

- `ExpectSnapshot` records the current resource fingerprints and required
  types (bootstrap LDS/CDS and referenced resources). Every live stream must
  prove each present type it subscribes to or is required to subscribe to.
  Existing ACK evidence remains valid while its fingerprint is unchanged;
  removed types do not block convergence.
- `OnResponse` binds the response nonce to the stream and proves the stream
  subscribes to that type. `OnRequest` consumes ACK/NACK by nonce and
  records type subscriptions. Requests without a nonce can also prove held
  resources through initial versions.
- **Reconnect initial versions**: a reconnected client that reports
  `initial_resource_versions` matching the current versions gets those
  types accepted without a response. Unchanged named subscriptions can
  produce no response; initial wildcard subscriptions can receive an empty
  response. Initial fingerprints received before the first snapshot are
  retained per stream/type and evaluated once when that snapshot is known.
  A mismatch is discarded. Responses or nonce-bearing requests supersede
  pending initial proof, so later updates or NACKs cannot replay it.
- `OnStreamClosed` forgets that stream's nonces, node ID, subscriptions, ACK/NACK
  records, and pending initial proof, then returns the stream's node cluster key.
  `Server` uses that return value to emit an immediate `XDSEvents` wakeup for the
  affected Gateway whenever the server context is still active. Replacement streams
  start unproven.
- `Forget(node)` drops convergence records and pending initial proof but
  keeps live stream identity (`cluster` and `node.id`) and subscriptions; Delta
  requests carry `Node` only on the first request of a stream, while `auth.go`
  enforces `node.cluster` and `node.id` immutability once non-empty.
- `IsACKedForNodes(node, version, nodeIDs)` requires every active dataplane
  Pod (`EnvoyNodeID(ns, gw, uid)`) to have at least one live stream whose
  subscribed and required present types match the current fingerprints with no
  current NACK. Streams for Pod UIDs outside `nodeIDs` (such as terminating Pods)
  are excluded, while empty `nodeIDs` or UID-less Pods never converge on a
  non-empty snapshot. Envoy's bootstrap configures client HTTP/2
  `connection_keepalive` (`30s`/`5s`/`30s`), and the xDS server enforces
  `KeepaliveEnforcementPolicy.MinTime = 15s` so half-open connections close and
  reconnect promptly without triggering `ENHANCE_YOUR_CALM`.
- `ConvergenceDetailsForNodes`/`ACKDetailsForNodes` explains the wait (connected
  Pod count vs active Pods, missing type, version) without leaking stream or Pod
  UIDs; `LastNACK` returns the earliest live stream's rejection for the currently
  expected snapshot.

## The Cloudflare programming gate

`cloudflareConverged` proves the published configuration reached the data
plane before `configVersion.applied` and applied hostname status advance.
Its checks run in order:

1. `validateGatewayTunnelWriter` — the Gateway still holds UID-bound
   ownership of a verified, non-deleted tunnel.
2. Remote config version parses and is non-zero.
3. Every active dataplane Pod (label `gateway.networking.k8s.io/gateway-name`)
   answers `/ready` with 200 **and** `/config` with the desired version.
   Terminal `Succeeded`/`Failed` Pods are skipped even if finalizers delay
   deletion; for ordinary transitions non-completed terminating Pods are skipped,
   whereas while `ShadowOnly` upgrade-migration domains remain active, live
   non-completed terminating Pods (`DeletionTimestamp` set and phase neither
   `Succeeded` nor `Failed`) both block the pre-PUT Cloudflare write (alongside
   un-ACKed active Envoy Pods, while an empty/terminal-only initial fleet still
   writes) and append `pod.Name+"(terminating)"` to `lagging` to hold `Applied`
   promotion. Active `ShadowOnly` upgrade carve-outs are checkpointed in
   `status.legacyCarveOuts` at PUT time, kept through Step A (`patchTunnelGatewayDataValidated`),
   and cleared in Step C only after Step B (`patchTunnelGatewayConditionsValidated`)
   commits `ConfigApplied=True` (so `TunnelPromotionCommitted` treats `legacyCarveOuts`
   as active whenever `ConfigApplied != True` or `applied != desired`, even across
   a newly persisted sibling listener or crashed rollback; and once committed,
   `clearCommittedLegacyCarveOuts` (with `clearCommittedLegacyCarveOutsVerified`)
   clears any leftover `legacyCarveOuts` before every demotion path—including
   `GatewayInvalid`, `ConfigurationError`, `DriftHold`, `Applying`, `RemoteError`,
   `Pending`, and `GateError`—or new desired-hash push, syncing cleared carve-outs
   on `translatedTunnel` when the pre-clear baseline matched so `tunnelTranslationStale`
   (checking `UID`, `Generation`, `tunnelConfigurationMode`, writer provenance,
   `configVersion`, `hostnames`, `listeners`, `legacyCarveOuts`, and shadow promotion)
   requeues before `SetSnapshot` whenever status or identity moved concurrently while
   still allowing converged `v0.5.0` Tunnels to start new migrations; at `Reconcile`
   entry `isGatewayIdentityOrGenerationStale` vetoes stale/deleted/UID-replaced
   cached `Gateway` reads before provisioning default `CloudflareTunnel` objects, and
   `clearSnapshotIfNotFound` clears `AUDRevocations` only on confirmed `NotFound` deletion
   (with `clearAUDRevocationsForGateway` skipping latches owned by a live `GatewayUID`);
   `publishGatewaySnapshotValidated` (`publishGatewaySnapshot`), `clearSnapshotForGatewayValidated`, and
   `retractGatewayDataplaneValidated` (`retractGatewayDataplaneForGeneration`) fence normal `SetSnapshot`, prevalidation deny-only
   `SetSnapshot`, snapshot clearing, and Deployment scale-down under per-Gateway in-process
   `publishMu` with UID-bound generation/sequence watermarks (retiring deleted/replaced UIDs
   without rejecting a same-name replacement `Gateway` starting at generation `1`),
   revalidating live `Gateway` and `CloudflareTunnel` first and then `prePublishGuard`
   (`GatewayClass` / `GatewayClassConfig` existence, UID, `ControllerName`, `ParametersRef`, and spec)
   via `directReader()` immediately before `SetSnapshot`, plus carrying negative predicates (missing/foreign/`Invalid` class, Direct-mode, missing-tunnel, and unprogrammed-block
   `retractDataplane`/`terminal`/`message` parity) across `clearSnapshotForGatewayValidated`,
   `retractGatewayDataplaneValidated` (entering `publishMu` even when
   the Deployment is absent, foreign-owned, or already at `0` replicas, and patching Deployment
   replicas with `MergeFromWithOptimisticLock{}`), and negative status writes;
   `reconcileCloudflaredConfigurationValidated` (`reconcileCloudflaredConfiguration`) closes the cached pre-lock freshness shortcut across `Applying` /
   `RemoteError` states while running `prePutGuard` before returning on an open freshness path (0 remote reads), before `cloudflareClient`, and inside `WithTunnelLock` on locked matching-version confirmations as well as before `Applying` demotion and `UpdateTunnelConfiguration` (with `ShadowOnly` hash transitions also rechecking `checkShadowDataplaneWait` via `directReader().List` for live uncached terminating Pods and active Envoy ACK node sets inside `WithTunnelLock` before `Applying` and `UpdateTunnelConfiguration`, returning `*shadowDataplaneWaitError` -> `holdForShadowDataplaneWait` instead of issuing a PUT or setting `RemoteError`, and invalidating the
   freshness latch before the remote push); all Tunnel Gateway-owned data/condition
   writes guard `configVersion`, promotion commitment, `hostnames`, `listeners`, and
   `legacyCarveOuts` via `validateTunnelProjectionBaseline`; Step A data writes
   (`patchTunnelGatewayDataValidated`) revalidate `validateClassAndConfig` on every retry and
   record the `applied` version observed by the outer convergence gate for ordinary rollouts
   (`shadowMigration == false`, without re-running Pod/xDS/connector probes), running the full
   `gatewayPromotionGuardValidated` convergence check inside Step A only when `shadowMigration`
   is `true`, while Step B condition writes (`patchTunnelGatewayConditionsValidated`) always run
   `gatewayPromotionGuardValidated` (fresh Pod, xDS ACK, and connector readiness/`ConfigVersion`
   probes followed by `validateClassAndConfig`) on every retry for both paths; and
   `withGatewayStatusWriteLock` serializes Gateway, `HTTPRoute`, and `BackendTLSPolicy`
   status writes per Gateway under strict `statusWriteMu -> publishMu` ordering (with child status writers pre-filtering unchanged `HTTPRoute.Status.Parents` / `BackendTLSPolicy.Status.Ancestors` via `mergeHTTPRouteParents` / `mergeBackendTLSPolicyAncestors` before entering `withGatewayStatusWriteLock`, `RetryOnConflict`, `publishMu`, or uncached `directReader().Get`, and mutated children still enforcing `lastStatusSeq`, `latestPublishedSeq`,
   `checkStatusAuthorityLocked`, and `statusGuard`—including `validateClassAndConfig` on positive writes—inside `publishMu` together with `Status().Patch`
   on every retry in `patchGatewayStatusWithOptions` and child status writers after re-reading each child via `directReader()`, with `patchGatewayAdmissionStatus` preserving same-generation `Programmed`/`Addresses`). Because in-process locks do not serialize external Kubernetes edits across objects, concurrent `GatewayClass`/`GatewayClassConfig` changes after the final uncached read immediately prior to `SetSnapshot` or `Status().Patch` converge on the subsequent watch reconcile. Also when `validateDesiredGatewayCloudflareConfig` fails, `hasBlockedAccessDomain(compiled)`, `hasWithdrawnServedTargets(compiled, tunnel)`, and `hasWithdrawnPublishedRoutes(key, gateway, snapshot)` (catching moved or withdrawn physical Listener sockets, deleted, narrowed, same-VirtualHost precedence-shadowed routes, and same-`Listener` overlapping or exact-over-wildcard shadowing VirtualHosts—including redirect-only, direct-response, local-only, and blocked hosts—while clearing those route checkpoints on every snapshot clear including `NotFound` deletion) trigger fail-closed deny-only xDS publication when domains remain (or `clearSnapshotForGateway` + `retractGatewayDataplaneForGeneration` when `len(compiled.Domains) == 0` or publishing fails). During Step B,
   `errTunnelConvergenceLost` demotes `ConfigApplied=False` (`Pending`, dropping Tunnel
   `Ready=False`) and sets desired Gateway `Programmed=False` before continuing to patch
   Gateway status, whereas `errTunnelGateObservation` demotes `ConfigApplied=False` (`GateError`,
   dropping Tunnel `Ready=False`) and returns the error immediately before the Gateway status
   patch (so a previously persisted `Programmed=True` stays until a subsequent reconcile updates
   it); on either error when `shadowMigration` is `true`, pre-promotion `applied`, `hostnames`,
   and `listeners` (plus `legacyCarveOuts`) are restored (preserving `desired`/`desiredHash`),
   whereas on ordinary rollouts (`shadowMigration == false`), `applied` retains the outer gate's
   last observed version. A Pod with no IP, a failed probe, or a
   stale version is listed by name in the gate message.
4. `Snapshots.IsACKedForNodes(gatewayKey, snapshotVersion, nodeIDs)` — the per-Pod
   Envoy ACK gate across active dataplane Pods, annotated with
   `ACKDetailsForNodes` when available. `ConformanceMode` and teardown deny
   gates (`denySnapshotApplied` / `gatewayPromotionGuard`) use the same per-Pod
   convergence check, with teardown excluding unscheduled `Pending` Pods
   (`PodIP == ""`) that cannot start Envoy.

`cloudflareConverged` also evaluates managed DNS readiness (`publicDNSReady`) as
a separate boolean without blocking the `ConfigApplied` checkpoint; `cloudflareGate`
combines data-plane convergence with managed DNS for callers that need both.

Private prerequisites (`reconcilePrivatePrerequisites`, executed in `Reconcile`
before snapshot build and remote config push) check verified tunnel + account,
`DeviceSettings` `gatewayProxyEnabled` and `gatewayUdpProxyEnabled`, a ready
`VirtualNetwork` per private listener, a ready non-deleting `HostnameRoute`, and
the origin-JWT TLS-decryption contract. These control listener readiness
independently of the applied-configuration checkpoint: a missing
VirtualNetwork, HostnameRoute, or origin-JWT TLS-decryption contract blocks
only its private listener's domains. Shared account ownership or
DeviceSettings proxy failures block all private listeners. Denial retains
the Access binding digest so the applied blocked snapshot can release after
the prerequisite recovers.

Retiring an obsolete generated HostnameRoute also blocks active private
listeners with its hostname and account while cleanup rebinds the Gateway
UID or removes the route. Pre-delete Applied inputs must not satisfy those
listeners' prerequisites. This applies even with automatic creation disabled;
unrelated listeners remain available.

Managed DNS is a separate readiness result: every public listener's required
hostname must have exactly one `state: Ready` entry in `status.dnsRecords`,
matched using canonical normalized DNS hostnames. Missing, empty, unknown, or duplicate entries
remain unready. This check is skipped for `dns.mode: External`.

Gateway `Programmed=True` requires both results and private readiness. Each public listener uses its own
DNS record, so a healthy listener can report `Programmed=True` while another
keeps the Gateway pending. A missing record leaves that listener pending;
a conflict reports `DNSConflict`. `blockDomainsForUnreadyDNS` blocks the
affected listener's actual IR before cloudflared compilation and xDS
publication, preserving the binding digest in the denied configuration.

When a gate fails, `Programmed=False`/`Pending` lists the lagging items;
after the 30s convergence timeout (tracked from `ConfigApplied=False` or from persisted `Gateway.Programmed=False` at the same generation) the message switches to "Timed out".
Once `ConfigApplied=True` (and outside active Access transitions or HostnameRoute mutations), the controller schedules the timeout boundary or falls back to the freshness interval instead of polling every 2s.
Data-plane convergence (or a teardown deny snapshot that Envoy ACKed) sets
`ConfigApplied=True`/`Applied` and stamps `hostnames[].appliedVersion`, even
while managed DNS or private prerequisites are pending. Applied hostname
guards describe the published configuration, including listener-local
blocks. Tunnel `Ready` retains its three-condition formula; use listener
`Programmed` to check private routing availability. `PrivateListenerDegraded=True` (`PodIPFallback`) stays set whenever any active private listener uses Pod-IP fallback, even if a sibling private listener is pending.

## Port stability, freshness latch, and Block-first handoff

Public listeners and public Access protection domains retain recorded
`(listener, protectionDomain) -> envoyPort` bindings from `status.listeners` across
listener additions, removals, and upgrades; unseen domains receive
deterministic unused hash ports in `[18080, 65535]`. The Gateway controller
tracks remote tunnel configuration freshness under `"CloudflareTunnelConfig"`,
separate from the tunnel controller's `"CloudflareTunnel"` DNS/identity sweep
key.

`accessBlockFirstGateway` compares each protected domain's desired Access
binding with its applied `hostnames[].accessBinding`. The digest covers the
application key, canonical AUD set, auth domain and team name,
preflight-bypass setting, and origin-JWT mode. Disabled origin-JWT
enforcement carries its own binding identity without an AUD handoff.

A changed or missing binding first marks that protection domain `Blocked` with
`BlockReasonAccessTransition`, retaining the desired digest while clearing its
Access guard. Any Access block-first transition, unready Access application
(`BlockReasonAccessNotReady`), or revocation hold (`BlockReasonRevocation`)
keeps the affected listener and Gateway `Programmed=False` (`Pending`). Public protected hostnames have separate protection domains, so unrelated hosts keep forwarding. A domain that shares one route table across hosts keeps that table intact during the transition. Once Pods and xDS apply the blocked configuration, status records its guard and digest, and the next pass can publish forwarding. A legacy `Blocked` entry without a digest must complete this one-time handoff too. A public carve-out or backend change does not re-block a hostname whose binding is unchanged.

Debugging a stuck handoff:

1. Compare applied `hostnames[].accessBinding` with the desired binding;
   inspect `ConfigApplied` and `hostnames[].guard`/`appliedVersion` to see
   whether the blocked variant has converged.
2. If `ConfigApplied=False`/`Pending`, run the gate diagnostics below — the
   blocked config converges through the Pod-version and xDS ACK path without
   waiting for another listener's managed DNS record.
3. During teardown (`flareway.bhyoo.com/teardown`), all hostnames are forced
   `Blocked`; the tunnel finalizer waits for that before DNS removal.
4. Never force `guard` fields or delete the tunnel to unstick a handoff —
   find which gate item lags.

## Probe and snapshot convergence diagnostics

Work this list top to bottom; each step names the actual check the
controller performs:

```sh
kubectl describe gateway -n <ns> <name>          # Programmed message lists lagging items
kubectl describe cloudflaretunnel -n <ns> <tunnel>
kubectl get deploy,pods -n <ns> -l gateway.networking.k8s.io/gateway-name=<name>
```

1. **Pods**: every active Pod Ready; `kubectl logs <pod> -c cloudflared`
   for tunnel errors, `-c envoy` for xDS errors.
2. **cloudflared version**: `kubectl exec <pod> -c cloudflared -- wget -qO-
   localhost:2000/config` (or the metrics port) — the reported config
   version must equal `status.configVersion.desired`. A stale version means
   the connector has not pulled the new remote config; check its logs and
   edge connectivity.
3. **xDS ACK**: `Programmed` message shows `Envoy xDS ACK (...)` with the
   tracker detail — which type URL and version is unacknowledged. Check
   `LastNACK` detail in the same message path, then `kubectl logs` the
   manager for the xDS server and the envoy container for NACK reasons.
4. **No stream at all**: verify the xDS client Secret exists
   (`flareway-xds-<gateway>`), the bootstrap ConfigMap is mounted, and the
   envoy container reached the ADS address — mTLS or SAN failures show up
   as gRPC errors in envoy logs, not as NACKs.
5. **DNS**: compare public listener hostnames against
   `status.dnsRecords`; a missing record or `DNSReady=False`/`Conflict`
   means the tunnel controller has not finished (or found a foreign record).
6. **Private listeners**: `PrivateListenerDegraded` and the gate's pending
   message name the missing prerequisite (DeviceSettings flags,
   VirtualNetwork, HostnameRoute, TLS-decryption contract).

## JWKS TLS/DNS diagnostics

Protected domains get an Envoy `jwt_authn` provider (`cloudflare-access`)
with `remote_jwks` pointing at `https://<auth-domain>/cdn-cgi/access/certs`
through a generated `flareway-jwks-<hash>` cluster: `STRICT_DNS`, IPv4-only
lookup, TLS 1.3 upstream context with SAN matching the auth domain. When
protected routes return 401/403 unexpectedly:

1. Confirm the JWKS cluster exists in the snapshot and is ACKed — a NACK on
   the cluster type blocks the whole gate.
2. From the envoy container, check cluster health via the loopback admin
   (`127.0.0.1:19000/clusters`) — `flareway-jwks-*` must have healthy
   endpoints; `STRICT_DNS` resolution failures mean Pod DNS cannot resolve
   the auth domain.
3. TLS failures (SAN mismatch, handshake) appear in envoy logs against the
   JWKS cluster; the SAN is pinned to the normalized auth domain, so a
   wrong `authDomain` value fails validation, not silently passes.
4. `jwt_authn` fails closed: no key, bad `aud`, or unreachable JWKS means
   denied requests, and `OriginJWTEnforced` on the `AccessApplication`
   reports the enforcement state. For private listeners the
   `assumeGatewayTLSDecryption` contract must be explicit before
   programming.
