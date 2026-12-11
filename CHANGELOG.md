# Changelog

## Unreleased

## v0.8.0 - 2026-12-11

### Added

- Add `Reason` (`priority=0`) and `Message` (`priority=1`) CRD `additionalPrinterColumns` across all 21 status-bearing Flareway CRDs, plus `Ready` printcolumns and `kstatus`-compatible `Ready` conditions on `CloudflareAccount` (alongside non-blocking `GrantsValid` for malformed `spec.grants[]` selectors) and `AccessApplication`.
- Document Flux `kstatus` readiness behavior and Argo CD `argocd-cm` custom Lua health check configuration in [Troubleshooting](docs/operations/troubleshooting.md#gitops-health-checks-flux-and-argo-cd).

### Changed

- Require cross-namespace `HTTPRoute`s attached to a shared `Gateway` in Cloudflare mode to be directly authorized by their own namespace's `CloudflareAccount.spec.grants[]` entry for `hostnames`, `exposures` (`Accepted=False`, reason `NotAllowedByListeners`), and `unprotectedHostnames` (dropping denied routes with `UnsupportedValue` and returning HTTP `403` — either `GuardBlocked` when no permitted routes remain or in-place `AccessDenied` routes on shared hosts — instead of inheriting from the `Gateway` namespace); see [the upgrade guide](docs/operations/upgrade.md#before-upgrading) for zero-downtime pre-upgrade grant and GitOps preparation.
- Raise the Helm chart `kubeVersion` floor to `>= 1.30.0-0`, enable `admissionPolicy.enabled: true` by default on Kubernetes `>= 1.30`, and switch Helm `gateway-guardrails` to Option (a) hybrid scoping (`paramKind: GatewayClass` with `paramRef.selector` matching `flareway.bhyoo.com/admission-policy: enabled` and Flareway's `controllerName` when `admissionPolicy.gatewayClassNames` is empty — auto-applied to chart-created `GatewayClass`es when `gatewayClass.create=true` and `conformanceMode=false` — or explicit `matchConditions` allowlist when `gatewayClassNames` is set).
- Index `AccessPolicy`, `AccessGroup`, and `AccessStandaloneApplication` dependency, SCIM `Secret` (both direct and indirect via `ServiceToken.spec.secretRef`), and `Namespace`/`ReferenceGrant` watches using targeted field indexes (`accessPolicyDependencyIndex`, `accessGroupDependencyIndex`, `accessStandaloneApplicationDependencyIndex`, `accessStandaloneApplicationSecretIndex`, `accessStandaloneApplicationNamespaceIndex`, `accessStandaloneServiceTokenSecretIndex`), filter status and metadata-only churn via `desiredStateChangedPredicate`, `accessApplicationConsumerPredicate` (still waking deleting `AccessPolicy` consumers when `status.appliedPolicies` changes), `namespaceLabelsChangedPredicate` (including deletion timestamps), `secretDataChangedPredicate` (including `ServiceToken` binding annotations and `OwnerReferences`), and `accessDependencyWatchPredicate`, and skip `AccessGroup` self-enqueues while preserving peer teardown DAG consumer wakeups (#275).
- Enrich `authz.Evaluate` denial messages (`RefNotPermitted` and `UnsupportedValue`) to name the `CloudflareAccount`, namespace, and required `spec.grants[]` field without leaking grant indices or non-matching tenant grants, report all missing gates per matching grant and the closest matching grant when multiple grants match without combining permissions, unify hand-rolled cross-namespace `AccessPolicy` grant loops (`resolvePolicies` and `resolveBypassPolicyReference`), remove duplicate `RefNotPermitted:` prefixes on Access status messages, propagate underlying `Accepted=False` dependency denial reasons onto `AccessApplication`, and propagate `CloudflareTunnel` `Accepted=False` reason and message onto `Ready=False` (#273).
- Reject `Exact`-match public `HTTPRoute` carve-outs beneath an Access-protected parent path instead of generating a Cloudflare Access bypass rule (dropping the affected rule with `PartiallyInvalid=True`); migrate exact carve-outs to a separate hostname before upgrading (or use `PathPrefix` only when exposing the broader prefix is intended). See [the upgrade guide](docs/operations/upgrade.md#before-upgrading).
- Move the private-listener CoreDNS sidecar to unprivileged port `18053` (dropping `NET_BIND_SERVICE`), reserving `18053` instead of `53` on Private HTTPS listeners (`PortUnavailable`); move any Private HTTPS listener off port `18053` before upgrading.
- Switch `AccessApplication` AUD handoff Secrets to `committed`/`candidate` fields and record `status.appliedGeneration` checkpoints; complete one healthy reconciliation on `v0.8.x` before upgrading to `v0.9.0`, when the legacy `<= v0.7.1` compatibility bridges are scheduled for removal. See [After upgrading](docs/operations/upgrade.md#after-upgrading).

### Fixed

- Decouple `CloudflareAccount` token verification (`Accepted`, `Ready` — with `Ready=True` still requiring `GrantsValid=True`) from non-blocking `ZonesObserved` and `OrganizationObserved` capability probes, so Gateway-only tokens without Zero Trust organization read access are accepted while new managed DNS and zone-scoped Access writes stay fail-closed until `ZonesObserved=True` and new `AccessApplication` mutations stay fail-closed until `OrganizationObserved=True` (account-scoped `ServiceToken` and `AccessGroup` operations do not require `OrganizationObserved=True`); denied or failed organization reads preserve eligible Access last-known-good forwarding, while `InvalidOrganization` clears the contradicted organization identity (`authDomain`, `teamName`) (#294).
- Unify controller error disposition across Access, Private Network, Zero Trust global, `DeviceSettings`, `WARPConnector`, and `DeviceProfile` controllers on `internal/faults` so non-retryable terminal errors (`Invalid`, `InvalidAccountRef`, `Conflict`, `Unsupported`, `RefNotPermitted`, `AccountMismatch`), Kubernetes watch-waits, and polled waits (including remote-state `reconcileDelete` conflicts on `VirtualNetwork`, `NetworkRoute`, `HostnameRoute`, `WARPConnector`, `DeviceProfile`, and `ZeroTrustGatewayPolicy` via bounded requeue) return non-error `ctrl.Result` without workqueue exponential backoff while transient failures keep retrying, merge `CleanupBlocked=True` with no-op status guards on blocked deletions, and preserve `Accepted=True` LKG conditions on transient dependency outages (#271, #274).
- Retry transient Kubernetes API lookup errors (instead of masking them as `RefNotPermitted`, `TargetNotFound`, `SecretNotFound`, `Invalid`, or `errCloudflareAccountUnavailable` watch-waits, including `AccessInfrastructureTarget` `VirtualNetwork` lookups and `CloudflareTunnel` delete-path `CloudflareAccount` reads) and non-`404` external Cloudflare reference lookups, poll missing `ExternalID`/`ExternalRef` Cloudflare references and `ObserveOnly` 0-match name/singleton targets every `30s` (`TargetNotFound`), and requeue unverified account API token Secret revisions on Private Network and Global controllers via `privateNetworkRequeue` while keeping `DeviceProfile` watch-driven (#271, #274, #276).
- Fix remaining label-removal, cross-namespace `Namespace`/`AccessApplication`, `ExternalID`, and delete-unblocking `ObjectOld` watch gaps via `enqueueRequestsFromOldAndNew` across `DeviceProfile`, `AccessCustomPage`, `VirtualNetwork`, `WARPConnector`, and `CloudflareTunnel`, add `accessApplicationNamespaceIndex` / tunnel-namespace indexes for `AccessApplication` cross-namespace `Namespace` wakeups, wake cross-namespace `VirtualNetwork` contenders on `Namespace` label changes, apply `desiredStateChangedPredicate` and peer self-exclusion on global singletons (`ZeroTrustList`, `ZeroTrustOrganization`, `DeviceSettings`, `ZeroTrustGatewayPolicy`), and guard `Namespace` watches with `namespaceLabelsChangedPredicate` (#280).
- Consolidate Access LKG preservation and scheduled LKG audit helpers, eliminate string-based grant matching via structured `authz` capability checks, tighten `ObserveOnly` remote checks and private-route peer grant authorization, and extend out-of-band `DriftHold` policy, CRD CEL/RBAC validation, and outage LKG continuity (#291, #292).
- Poll missing `AccessApplication` `ObserveOnly`/`AdoptById` and `ObserveOnly` `bypass` remote references (`TargetNotFound` every `30s`) without `404` `IsDefiniteNonCreationClientError` shadowing during remote application/bypass failure handling, unify `ObserveOnly` `externalRef` remote `404` handling across all remaining typed controllers on `classifyRemoteRefError` (preserving Managed remote-loss and `ServiceToken` create-`404` `RemoteMissing`), track `CloudflareAccount` terminating state in exploratory state machines, and verify `applyBlockedAfterLatch` SSA handshakes with uncached `testAPIReader.Get`.

## v0.7.1 - 2026-12-05

### Fixed

- Fold the `Update` managedFields entry that a Gateway-owned object still holds next to its `Apply` entry for the `flareway-gateway` field manager (objects first created by Flareway `v0.2.x` or earlier) into the `Apply` entry, so server-side apply removes fields the controller no longer sets. Upgrading such a Cloudflare-mode `Gateway` to `v0.7.0` was rejected as `Invalid` because `envoy` stayed in `containers` after moving to native sidecar `initContainers` (#259).

## v0.7.0 - 2026-12-05

### Added

- Add `CloudflareAccount.status.verified.{accountId,secretResourceVersion}` to bind retained control-plane verification facts (`teamName`, `authDomain`, `zones`) to the verified Cloudflare account and API token Secret revision, `appliedGeneration`/`appliedAccountId` checkpoints (`status.applied.accountId` on routes), `CloudflareTunnel.status.observedDeviceSettings` fallback persistence across controller restarts (for both `Forwarding` and `Unprotected` private listeners), and AUD handoff Secret `accountId` binding with healthy backfill (#219).
- Preserve `Pending` state during dependency recovery on `AccessGroup`, `AccessPolicy`, `DevicePostureRule`, and `AccessStandaloneApplication` (requeue on `Pending` references) with hard-error precedence, close freshness gates on missing `appliedGeneration`/`appliedAccountId` checkpoints, enforce nested `AccessGroup`/`DevicePostureIntegration`/stale-`Accepted` checks across `AccessApplication` resolution with transitive watches (including SCIM and `ServiceToken` credential Secrets), and validate `HostnameRoute`/`NetworkRoute` target `allowedNamespaces`, `privateRoutes` grants, and active non-deleting `CloudflareTunnel`/`WARPConnector` existence before account readiness and on `Pending` LKG (#219).

### Changed

- Move Envoy (and CoreDNS for private listeners) to Kubernetes native sidecars (`initContainers` with `restartPolicy: Always`, requiring Kubernetes `>= 1.29` on control plane and kubelets in `charts/flareway/Chart.yaml` `kubeVersion`, while fresh creation of bundled CEL CRDs requires `>= 1.31`) in Cloudflare mode while keeping `envoy` in `containers` for conformance mode, scale Cloudflare-mode `terminationGracePeriodSeconds` as `max(90, ceil(connector.gracePeriod) + 45s)`, and reserve pod-internal port `8181` for CoreDNS `/ready` startup and readiness probes using local-node kubelet probe semantics with no cluster-peer `NetworkPolicy` ingress (#173).
- Sign the ProxyEndpoint `AccessApplication` ownership checkpoint (`access-proxy-identity-<uid>`) with the cluster ownership key and record its Cloudflare account and zone. Flareway signs an existing checkpoint on the next reconcile when `status.applicationId` names the same application and Flareway resolves its scope (when a zone is requested and a legacy checkpoint with an unrecorded zone cannot be located in either that zone or the account scope, it reports an ownership conflict); an unsigned checkpoint with an empty `status.applicationId`, or a checkpoint whose signature does not verify, now reports an ownership conflict (also on deletion) until you delete it. Flareway no longer creates, replaces, or updates a ProxyEndpoint application while the `flareway-ownership-key` Secret is unreadable, and cleanup of a signed checkpoint waits for it. Changing `spec.accountRef` to another Cloudflare account under a signed checkpoint now reports an ownership conflict instead of leaving the old application behind (#233, #238).
- Create a ProxyEndpoint `AccessApplication` under a per-attempt name, `<name> [<nonce>]`, and rename it to `<name>` right after, so recovery from an ambiguous create claims only an application carrying that exact attempt name instead of any application on the same domain.

### Fixed

- Gate `cloudflared` startup behind Envoy and CoreDNS native-sidecar `startupProbe`s and set `initial_fetch_timeout: 0s` on Envoy bootstrap `cds_config` and `lds_config` (while preserving `adsConfigSource` defaults for SDS/RDS rollout compatibility) so connectors do not register with Cloudflare's edge when xDS is unreachable on cold start; document the Option A probe boundaries under stock distroless images and loopback `:19000`/`:53` invariants (Envoy v1.40 opens `/healthz` on a NACKed first dynamic LDS push while `AckTracker` holds `Gateway.Programmed=False`, and CoreDNS `/ready` on `:8181` starts in `OnStartup` before Caddy binds `127.0.0.1:53` and while `hosts` reads `/etc/hosts`, using local-node kubelet probe semantics with `:8181` closed to cluster peers in `NetworkPolicy`) (#173).
- Preserve live `Programmed` conditions and `status.addresses` during intermediate admission-only `Gateway` status patches by stripping programming fields and reading live state directly instead of republishing a stale reconcile-start snapshot.
- Gate `DeviceProfile` Cloudflare client construction and delete-path cleanup via `verifiedAccountAPIToken`, evaluate namespace `PlatformObjects` grants before account/Secret readiness, surface `InvalidAccountRef` on missing/empty account references in both active and verified-deletion paths, and wait with `Pending` without error backoff on unready accounts or unverified Secret revisions.
- Preserve last-known-good `AccessApplication` AUD handoffs, Envoy xDS enforcement, and converged private listeners during transient `CloudflareAccount` verification or API outages (`AccountUnavailable`) and dependency recovery races, evaluate local grants, rule dependencies, SCIM Secrets, and live route targets before `CloudflareAccount` readiness checks, requeue `AccessApplication` cleanly on transient `cloudflareAccountNotReadyError` client races, fail closed when AUD `accountId` is missing during outage or private listeners lack matching hostname convergence proof (including under Managed `DeviceSettings`), enforce local Envoy `403` blocking on teardown tunnels and fail closed on unprovisioned/unapplied specs while preserving `DriftDetected`, gate `CloudflareTunnel` deletion and `Gateway` remote writes with watch-driven readiness (`CredentialsUnavailable`/`AccountUnavailable`) without error backoff, and stop per-account drift sweepers when the periodic account sync (30s default) detects unverified Secret rotations or account changes (#219).
- Run the drift sweep on its own `0.5 req/s` Cloudflare budget per account instead of also drawing on the `3.5 req/s` reconciler budget (#234).
- Replace a ProxyEndpoint `AccessApplication` whose Cloudflare application was deleted even when a transient error interrupted the replacement, instead of leaving it stuck on the deleted `status.applicationId` (#233).
- Keep a ProxyEndpoint `AccessApplication` bound to its application in the old zone when `spec.zone` changes, reporting an ownership conflict instead of orphaning it untracked; deleting the object removes the application from its recorded zone (#238).
- Roll back pending `ServiceToken` create journals when `CreateServiceToken` fails with client-side `ErrRateLimitWait` before sending (and avoid redundant pre-create `ListServiceTokens` calls on empty scopes), disable SDK retries on `IdentityProvider` creation (`option.WithMaxRetries(0)`), and clear fresh SCIM `prepared -> issued` journal annotations on guaranteed non-creation failures (`ErrRateLimitWait`, definite non-creation `4xx`, or pre-send request-build errors) so retries and deletions do not wedge (#247).
- Disable automatic SDK retries on `CreateAccessApplication` (`WithMaxRetries(0)`), bind create-intent writes to the verified checkpoint Secret version, and roll back newly written `ProxyEndpoint` create intents on client-side `ErrRateLimitWait` using conditional `UID`/`resourceVersion` checks—deleting freshly created Secrets and restoring prior authenticated signed bytes verbatim on replacement or zone switch while preserving existing intents on same-scope recovery retries (#231).
- Delete ownership-verified `AccessStandaloneApplication`, `AccessGroup`, and `ServiceToken` resources in their recorded `status.zoneId` scope (authorizing the recorded zone grant for `AccessStandaloneApplication` and `ServiceToken`, checking recorded-zone membership and any authenticated account binding on the selected `CloudflareAccount` before credential lookup, failing closed when the recorded zone is unverified or the account disagrees, persisting the exact-ID binding with an optimistic lock via an authorized lookup before remote mutation—signed with `flareway-ownership-key` HMAC for `AccessStandaloneApplication`—on unrecorded account-scoped resources with non-empty `spec.zone` so finalizer-patch retries succeed without trusting forged annotations or racing `Orphan` edits, and retaining the finalizer on ambiguous account-scoped `404` responses including whitespace-only `spec.zone`) instead of using edited `spec.zone` and orphaning the old-zone resource, preserve `status.zoneId` across `AccessGroup` failed-update patches, and reap lingering `ServiceToken` journals once `status.tokenId` is recorded (#245).
- Revoke tokens and clean up legacy or `status.zoneId`-empty `ProxyEndpoint` `AccessApplication`s (and their bypass children) in their located or checkpoint-recorded zone across `spec.zone` changes, fail closed on unknown legacy zones instead of marking tokens revoked after a 404, and enforce checkpoint anchoring, zone binding, and pending create intent settlement under `AdoptById` (#246).
- Enforce the recorded-zone ownership invariant across managed tag-capable `AccessApplication` types (`SelfHosted`, `SSH`, `VNC`, `RDP`, `MCP`) and `Bypass` children on `spec.zone` changes (including `"" -> zone` and `AdoptById`), persist `status.zoneId` and `status.type` atomically with ID creation, fix latched active revocation and deletion/invalidation scope resolution so old-scope tokens revoke once without latch churn and old-scope resources delete cleanly, send explicit `"tags": []` on PUT when orphan untagging clears all tags, and flag cross-zone `AccessApplication` and `Bypass` mismatches in the drift sweep and T1 freshness gate (#244).

## v0.6.1 - 2026-12-03

### Fixed

- Verify account-owned API tokens for `CloudflareAccount` while continuing to accept user API tokens (#217).

## v0.6.0 - 2026-11-30

### Changed

- Default Helm `namespace.name` to `""` so templates use `.Release.Namespace`, wire `--operator-namespace` consistently across controller components, and expand `gateway.networking.k8s.io` RBAC (`gateways` `patch`/`update` and `gateways/finalizers`) for `Gateway` finalizer management (#209).
- Add controller-owned `AccessApplication.status.revocation` (`latchDigest`, `observedGeneration`, `acknowledged`, `tokensRevoked`, `released`) and `CloudflareTunnel.status.audRevocations[].{baselineVersion,privateOnly}` fields to gate AUD revocation latch release and tombstone cleanup (#197, #208).
- Enforce whole-host Access coverage by a single `AccessApplication` (without `pathScope` or partial-route splits, covering the hostname and all its routes) per Private HTTPS listener and hostname, and reject pod-internal reserved ports (`53`, `2000`, `18000`, `19000`, `19001`) on Private listeners with `PortUnavailable` (#206).
- Raise `.github/workflows/release.yaml` `quality` job `timeout-minutes` from `20` to `45` so `make lint test test-envoy` completes within CI limits (#211).

### Fixed

- Prevent Access revocation latch deadlocks, release completed revocation tombstones cleanly, and isolate tombstones per `AccessApplication` UID across `Gateway` SSA AUD revocation and target-loss latches (#197, #208).
- Isolate wildcard Access ports, preserve per-listener CoreDNS answers and precedence on overlapping loopback/wildcard listeners, sort `cloudflared` ingress rules by path specificity, and enforce `403` `AccessDenied` direct responses in Envoy ahead of redirects and forwarding (#206).
- Unify tunnel freshness invalidation and clean up stale state during `Direct`/`Gateway` mode transitions (#207).
- Isolate per-kind drift-sweep fan-out, enforce freshness-gate convergence, and allow External-DNS tunnels to pass the freshness gate once `DNSReady=True` is current and `status.dnsRecords` is empty (#204).
- Verify `403` on a removed tunnel before pruning it from `private-tunnels-<uid>` ledgers on multi-tunnel or Worker-shared `AccessApplication`s, fix `DeviceSettings` watches, and expand namespaced Kubernetes label hash suffixes from 32-bit to 64-bit (`NamespacedLabelValue`) (#209).
- Allow ownership-verified (`status.ownershipVerified: true`) resource deletion and Access token revocation after namespace grant revocation, clear `Gateway` platform `HostnameRoute` dependencies via the `flareway.bhyoo.com/gateway` finalizer, and wait on terminating route objects before removing parent tunnel/network references (#209, #210).

## v0.5.0 - 2026-11-26

### Changed

- Tighten `DeviceSettings` and `ZeroTrustOrganization` `spec.deletionPolicy` from `DeletionPolicy` to `OrphanOnlyDeletionPolicy` (`Enum=Orphan`) in `api/v1alpha1` and CRD admission (#185); see [the upgrade guide](docs/operations/upgrade.md) to remove legacy `deletionPolicy: Delete` values before restoring manifests.
- Require non-negative whole-second precision on all three `GatewayOriginRequestSpec` durations (`connectTimeout`, `keepAliveTimeout`, `tcpKeepAlive`) at CRD admission via CEL on `GatewayClassConfig` (`spec.originRequest`) and Gateway-mode `CloudflareTunnel` (`spec.originRequest`) (#182); see [the upgrade guide](docs/operations/upgrade.md) to fix negative or fractional durations before restoring manifests.

### Fixed

- Demote `CloudflareTunnel` `ConfigApplied=False` (`ConfigurationError`) and `Gateway`/`Listener` `Programmed=False` (`Invalid`) if runtime `cloudflared` configuration compilation fails on `GatewayOriginRequestSpec` (#182).
- Prevent invalid top-level `Gateway` specs (`Accepted=False` on `spec.addresses`, `spec.allowedListeners`, or `spec.tls`) from auto-creating a default `CloudflareTunnel` or overwriting `Programmed` `Invalid` with a requeuing `Pending` status (#186).
- Retain verified DNS ownership authorization across `Gateway` detachment, `Gateway -> Direct` switches, and deletion when a `CloudflareTunnel` previously created DNS records under a differently named `Gateway` (#187).
- Roll back the pending `ServiceToken` create journal, empty reserved destination
  Secret, and attempt finalizer when `CreateServiceToken` fails with a
  definite non-creation HTTP `4xx` error (excluding `408`, `409`, and `429`),
  preventing objects from wedging in `RecoveryPending` or `CleanupBlocked` (#181).
- Isolate per-zone listing failures (HTTP `403`, `404`, `5xx`, and transport
  errors) in zone-scoped Access sweeps (`AccessApplication`,
  `AccessStandaloneApplication`, `AccessGroup`, `ServiceToken`) so account-scoped
  and permitted-zone drift detection continue cleanly (#183).
- Bind each `ClusterLoadAssignment` (`EndpointType`) Delta xDS version to its
  owning `Cluster` version in `translator.Build`, eliminating the 15s Envoy EDS
  warming stall and temporary stale-SAN window when `BackendTLSPolicy` or
  cluster settings update without endpoint IP changes (#180).
- Guard optional CRD CEL fields with `has(...)` before calling `size(...)` or
  dereferencing optional booleans on
  `CloudflareTunnelIngressRule.originRequest.ipRules`,
  `DevicePostureRule.input.certificateId`,
  `DevicePostureIntegration.config.{apiUrl,authUrl,clientId,customerId}`, and
  `DeviceProfile.spec.splitTunnel.routeSources.privateHostnameRange` (#184).
- Isolate Access block-first transitions, listener DNS readiness, and private
  routing prerequisites per listener or protection domain while keeping
  persisted public Envoy ports sticky across listener additions, removals, and
  upgrades:
  - Keep `(listener, protectionDomain) -> envoyPort` bindings sticky across
    reconciles and upgrades, and assign deterministic unused hash ports to new
    domains instead of shifting unrelated listeners' ports.
  - Record `CloudflareTunnel.status.hostnames[].accessBinding` digests and run a
    one-time fail-closed `AccessTransition` (`403`) checkpoint for legacy
    protected hostnames lacking `accessBinding` on upgrade, then resume
    forwarding once converged.
  - Model domain blocking with explicit `BlockReason` states so Access
    block-first transitions, unready Access applications, and revocation holds
    keep only the affected listeners and Gateway `Programmed=False` (`Pending`)
    until forwarding resumes, while leaving independent listeners and domains
    forwarding.
  - Restore the 30s convergence timeout when `ConfigApplied=True` and replace
    steady 2s polling with bounded timeout/freshness requeues after
    convergence or timeout.
  - Normalize managed DNS hostnames consistently across DNS readiness checks
    and listener status computation.
  - Ignore synthetic conflict-only `status.dnsRecords[]` entries (empty
    `recordId`) during `CloudflareTunnel` deletion (`Delete` and `Orphan`),
    preventing deletion deadlocks.
  - Preserve `PrivateListenerDegraded=True` (`PodIPFallback`) whenever an
    active private listener uses PodIP fallback while a sibling listener is
    pending, and prefer non-deleting `Applied` `HostnameRoute` objects.
  - Separate the Gateway config freshness gate key (`"CloudflareTunnelConfig"`)
    from the tunnel/DNS drift sweep key (`"CloudflareTunnel"`) (#135).

## v0.4.1 - 2026-11-22

### Fixed

- Close half-open xDS streams faster and prevent stale Envoy dataplane routing
  by enabling client-side HTTP/2 `connection_keepalive` (`30s` interval, `5s`
  timeout, `30s` idle interval) in Envoy bootstrap, lowering xDS server
  `KeepaliveEnforcementPolicy.MinTime` to `15s`, enforcing `node.id`
  immutability on ADS streams, and waking the Gateway controller immediately on
  stream closure.
- Require xDS ACK convergence per active non-terminating dataplane Pod UID
  across `cloudflareGate`, `ConformanceMode`, teardown deny gates (excluding
  unscheduled `Pending` Pods without an IP), and `gatewayPromotionGuard`, and
  avoid reporting false 30s timeouts on immediate post-convergence disconnects
  (#175).

## v0.4.0 - 2026-11-08

### Fixed

- Scope periodic drift-sweep targets and remote list calls to enabled controller
  groups, preserving Gateway DNS and Tunnel checks without requiring permissions
  for disabled features (#163).

- Reject `Gateway.spec.tls` and `Gateway.spec.listeners[].filters` with
  fail-closed status conditions, preserve foreign Gateway status conditions,
  and handle 253-character Gateway and Tunnel names.

### Changed

- Upgrade the Go toolchain to 1.27.3 and refresh Go modules, including the
  Cloudflare SDK v7.13.1 and Envoy API v1.40.0.
- Update build tools and pinned builder images, including controller-tools
  v0.23.0, golangci-lint v2.15.0, cosign v3.1.4, and Helm v4.3.1. Move the
  Go builder and devcontainer base to Debian 13 (`trixie`).
- Update data-plane and test images to cloudflared `2026.10.2`, Envoy
  `distroless-v1.40.0`, CoreDNS `1.15.0`, and agnhost `2.61`.
- Update site dependencies to Bun 1.4.3, Astro 7.4.1, Astro check 0.9.11,
  and Bun types 1.4.3. Retain TypeScript 6.0.3 as the approved compatibility
  exception: Astro check 0.9.11 supports TypeScript 5/6, not 7.
- Use formatter-safe empty string literals in the scheduling CEL markers,
  preserving the existing validation rules when Go formats the source.
- Keep Gateway envtest status writes bounded while live controllers run:
  retry only resource-version conflicts and fail immediately on other errors.

- Upgrade Gateway API to v1.7.0. Controllers remain backward-compatible with
  Gateway API v1.6.x Standard CRDs for v1.6.x resources and fields.
- Add support for `HTTPRouteRetryCodes`, `HTTPRouteRetryConnectionError`,
  `HTTPRouteBackendURLRewrite`,
  `HTTPRouteBackendRequestHeaderModification`, `HTTPRouteNamedRouteRule`, and
  `GatewayRouteHostnameIntersectionPrecedence`.

## v0.3.3 - 2026-10-11

### Changed

- Bump the default data-plane images to cloudflared `2026.10.0` and Envoy
  `distroless-v1.39.3`, and build with Go 1.27.2.
- Target Gateway API v1.6.3. The supported feature published in
  `GatewayClass.status.supportedFeatures` as `GatewayInfrastructurePropagation`
  is now `GatewayInfrastructure`, the name Gateway API v1.6.3 uses for it. The
  conformance report moved to `docs/conformance/v1.6.3/`.
- Update Go modules (including cloudflare-go v7.12.0, controller-runtime
  v0.25.2, and Kubernetes v0.37.1), build tools (golangci-lint v2.14.0,
  kustomize v5.8.3, cloud-provider-kind v0.12.0, cosign v3.1.3, envtest and
  Kind node v1.37.0), GitHub Actions, and site dependencies. Release images
  keep the same cosign signature format as earlier releases.

### Fixed

- Keep a host that a revoked AccessApplication's tombstone still blocks
  blocked until the revocation is acknowledged. A public host is held on every
  public listener of the tunnel, a private host on its own listener, and a
  wildcard host together with every host under it. Another AccessApplication
  claiming a held host stays accepted, but its domain for that host is held
  Blocked and its status names the revoked application. A route left on a
  listener that permits unprotected traffic no longer serves the host ahead of
  the tombstone's block, and a private TLS listener for that host no longer
  fails the Gateway xDS snapshot with a duplicate SNI filter chain (#143).
- Shadow a protected exact host at any subdomain depth inside a covering
  wildcard's Envoy route table, matching how the edge routes it.
- Serve every host of a private TLS listener from one SNI filter chain, with
  each host enforcing its own guard: a blocked host answers 403 and is never
  forwarded, and each Access host requires its own application's JWT. A
  private wildcard listener whose hosts mix guards, such as the listener's
  own blocked wildcard host next to an Access host, two AccessApplications
  with different AUDs, or an Access host whose AUD is not ready yet, no
  longer fails the Gateway xDS snapshot with a duplicate SNI filter chain
  (#145).
- Stop a CloudflareTunnel with a standing conflict, such as a DNS record it
  does not own or an adoption mismatch, from reconciling in a tight loop. Each
  pass cleared `Conflict` or promoted `Accepted` before reading Cloudflare,
  then reverted them afterwards. The two status writes re-queued the Tunnel
  through its own watch and kept spending Cloudflare API budget. Both now
  change only after the remote reads confirm no conflict.
- A NetworkRoute or HostnameRoute no longer records another writer's change
  as `status.applied` or reports Ready when the route changed between the
  controller's update and its read-back. The pass reports `CloudflareError`
  and retries.

## v0.3.2 - 2026-10-08

### Fixed

- Preserve Envoy's initial resource-version proof when it reconnects before
  the first controller snapshot, allowing Gateway xDS convergence after a
  controller restart without restarting Envoy.
- Keep a revoked AccessApplication's blocked tombstone on the Envoy port the
  applied tunnel config still routes to, and allocate live public listener and
  Access host ports around it. Deleting the last route on an Access-protected
  listener no longer fails the Gateway xDS snapshot with a duplicate bind
  (#141). Bind-collision errors now name both protection domains and say
  "cleartext" when neither side uses TLS.
