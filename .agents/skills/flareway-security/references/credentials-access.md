# Credential and Access Procedures

Read `rule://flareway-invariants` first. These procedures apply the credential,
AUD/JWT, and revocation invariants; they do not restate them.

## 1. Secret, UID, and provenance binding

Discovery hints:

- AUD handoff Secrets: `ensureAUDSecrets`, `audSecretIdentityMatches`,
  `verifiedAUDSecrets`, `audIdentityLabel`, `liveAUDSecretBinding` in
  `internal/controller/gateway_controller.go` and
  `accessapplication_controller.go`; key/label constants in
  `api/v1alpha1/accessapplication_types.go`.
- ServiceToken Secret: `rejectServiceTokenSecretCollision`,
  `writeRotatedSecret`, `cleanupPreviousCredentials` in
  `internal/controller/servicetoken_controller.go`; `writeInitialSecret`,
  `reserveServiceTokenDestination`, `committedServiceTokenCredential` in
  `internal/controller/servicetoken_recovery.go`.
- SCIM Secret: `validateSCIMSecretDestination`, `reserveSCIMSecret`,
  `captureSCIMSecret` in `internal/controller/identityprovider_controller.go`.

Procedure:

1. Each Secret kind proves its binding differently — the proof elements are
   kind-specific:
   - AUD handoff Secrets live in the operator namespace and carry no
     controller reference (the owning AccessApplication is in a tenant
     namespace). They bind by the deterministic `aud-<applicationUID>-<digest>`
     name, the `applicationId` data key equal to the remote application ID,
     namespaced-name and UID data keys for both the application and the
     Gateway, and the injective `access-application` / `aud-for-gateway`
     digest labels. `audSecretIdentityMatches` and `liveAUDSecretBinding`
     verify every element against the live objects on each read;
     `liveAUDSecretBinding` additionally rejects any Secret outside the
     operator namespace or whose namespaced key differs from the expected
     `accessAUDSecretKey`.
   - SCIM and ServiceToken Secrets bind by controller reference plus the
     remote-ID annotation (`flareway.bhyoo.com/identity-provider-id`,
     `flareway.bhyoo.com/service-token-id`).
   Never trust a Secret because its name or one label matches.
2. The controller-reference collision rule applies only to the
   controller-owned SCIM and ServiceToken Secrets: a pre-existing Secret at
   `secretRef` that fails the controller-reference check
   (`validateSCIMSecretDestination`, `rejectServiceTokenSecretCollision`) is a
   collision — surface `Conflict` or an error and stop. AUD handoffs carry no
   controller reference, so their guard is `audSecretOwnedByApplication` —
   the deterministic name prefix, identity label, and bound
   namespaced-name/UID data keys — and a foreign Secret at the deterministic
   name fails reconciliation instead of being adopted. Never adopt,
   overwrite, or merge a foreign Secret.
3. For SCIM, a credential without its exact remote-ID binding is invalid state —
   `validateSCIMSecretDestination` and `recoverSCIMProviderID` treat it as an
   error, not as a usable credential.
4. Duplicate handoffs for the same application must poison the result (drop the
   entry entirely), not pick a winner.
5. AUDs and token material never appear in status, conditions, events, logs, or
   labels. The AUD Secret lives only in the operator namespace; the
   AccessApplication status records the application ID, never the AUD.
6. AUD identity labels must be injective: derive them with a digest over
   namespace + name + UID with unambiguous separators (`audIdentityLabel`),
   bounded to the label length limit. Delimiter-joined names that can collide
   are forbidden.

Verification:

- Forged-binding tests: wrong UID, wrong namespaced name, wrong namespace, or a
  duplicate handoff must all be rejected (see the "AUD handoff identity" specs in
  `gateway_controller_test.go`).
- Collision tests: a foreign Secret at `secretRef` must produce `Conflict` and no
  write.

## 2. AUD handoff, origin-JWT enforcement, and revocation

Discovery hints:

- Handoff publication: `ensureAUDSecrets`, `audHandoffsPresent`,
  `listApplicationAUDSecrets` in `internal/controller/accessapplication_controller.go`.
- Revocation latch: `accessApplicationRevocationAnnotation`,
  `revocationAcknowledged`, `revokeApplicationTokens*`,
  `revocationTokensAlreadyRevoked` in the same file;
  `latchAUDRevocation`, `enforceAUDRevocationLatches`,
  `applyAUDRevocationLatches`, `pruneEndedAUDRevocationLatches`,
  `audRevocationApplied`, `clearAUDRevocationsForGateway` in
  `internal/controller/gateway_controller.go`.
- Fail-closed compile: `internal/cloudflared/compile.go` (protected domain with
  no usable AUD compiles to `http_status:403`); AUD tags flow through
  `internal/ir` and `internal/gatewayapi` (`AUDSecrets`, `AccessGuard`).

Procedure:

1. Publish the AUD only through the bound handoff Secret, and only when the
   remote application actually returned an AUD and both the application UID and
   remote ID are known. A missing AUD on a protected application is an error, not
   a reason to skip enforcement.
2. Compile fail-closed: a protected domain with no verified, ready AUD — or with
   a blocked guard — produces a deny rule, never an open pass-through. Keep the
   "requires teamName and at least one non-empty audTag" validation intact.
3. Treat Gateway AUD handoff revocation (`audRevocations` / `audRevocationSequence` on `CloudflareTunnel.status`, owned solely by Gateway controller SSA manager `flareway-gateway-revocations` under `Gateway`-mode, non-`ObserveOnly`, `ownershipVerified`, `GatewayUID`-bound guards) as a latch, not an event. `AccessApplicationReconciler` reads latches via `enforceAUDRevocationLatches` without mutating `CloudflareTunnel.status`. A deleted or distrusted handoff latches the `(gateway, application)` identity together with `baselineVersion` and `privateOnly`; `audRevocationApplied` releases that latch only when `tunnel.Status.ConfigVersion.Applied > 0`, `Desired == Applied`, at least one matching hostname entry exists on the tunnel, and every matching entry reports `Blocked` with `AppliedVersion == Applied` and `AppliedVersion > baselineVersion` (or `>= baselineVersion` for `Private` protection domains). When a multi-Gateway `AccessApplication` drops one Gateway while staying active elsewhere, `pruneEndedAUDRevocationLatches` clears the removed Gateway's latch once its tunnel settles past `baselineVersion` (or `>= baselineVersion` with `ConfigApplied=True` for `PrivateOnly`) with no remaining claims or hostnames for that application. Both release and ended-claim pruning re-validate live `current` tunnel convergence inside `removeAUDRevocationTokens` before writing, `applyAUDRevocationLatches` re-enforces `Ready=false` in memory whenever live re-validation withholds a release or retains an active latch, and `updateAUDRevocationsChecked` re-reads and re-validates ownership/UID after any legacy foreign-manager JSONPatch cleanup (`dropForeignOwnedAUDRevocations`) before issuing SSA `Apply`. `clearAUDRevocationsForGateway` verifies the bound `GatewayUID` is no longer live before clearing latches. Until release, the handoff stays `Ready=false` even if a new Secret appears.
4. Only a Secret that passes the full live-binding check may latch or unlatch —
   a tenant-forged Secret in a tenant namespace must be ignored entirely.
5. For `AccessApplication` lifecycle revocation (`revocationAcknowledged` and deletion/invalidation), `audHandoffsPresent` scopes missing-secret loss detection to Gateways already active in `status.dataPlanes` (so newly added `targetRefs` Gateways receive their handoff Secrets without tripping 403 or token revocation on already `Programmed=True` Gateways). When `tunnel.Status.Hostnames` is not yet populated, `accessStatusHostnames` falls back to both `Public` and `Private` destination hostnames so `latchRevocation` fails closed instead of emitting empty claims. Malformed, empty, or null `access-revocation` annotations (`"manual"`, `""`, `"{}"`, `"null"`) are rejected by `ParseAccessRevocationLatch`, re-latch fail-closed without error loops when active or invalid with `status.dataPlanes`, and clean up normally when empty/unattached. Initial acknowledgment requires `tunnel.Status.ConfigVersion.Desired == tunnel.Status.ConfigVersion.Applied > 0` with each claim on `CloudflareTunnel.status.hostnames` reporting `Blocked` at `AppliedVersion == tunnel.Status.ConfigVersion.Applied` above `baselineVersion` (or equal to `baselineVersion` for a `Private` protection domain) and no `Forwarding` entry for that claim, or converged absence on a `Desired == Applied > 0` tunnel with `Applied > baselineVersion` when the domain is absent from `status.dataPlanes`. Once controller-owned `status.revocation` records `Acknowledged: true` for the UID and latch digest, a transient `Desired != Applied` rollout while `Applied > 0` keeps acknowledgment valid as long as no ready AUD handoff or `Forwarding` entry returns and each absent claim satisfies `Applied >= baselineVersion`. While active recovery waits for acknowledgment or first latches a missing handoff, preserve existing `status.dataPlanes` and `status.destinations`. Token revocation runs only after every protection domain acknowledges revocation, is skipped under `ObserveOnly`, targets the application's recorded scope (never an unapplied `spec.zone` edit), keeps the revocation latch across persistent zone-conflict rejections instead of looping, and skips re-invocation only when controller-owned `status.revocation` proves `TokensRevoked` for the UID and claim digest (annotation `tokensRevoked` alone is never trusted). On `TargetLoss` remote deletion (`Managed` + `Delete`), clear stale `status.dataPlanes` and `status.destinations` alongside `status.applicationId` so subsequent CR deletion does not deadlock on `RevocationPublisherUnavailable`. Controller-owned release eligibility lives in `status.revocation` (bound to application UID, canonical claim digest, `observedGeneration`, acknowledgment, and token revocation — or `ObserveOnly`): `NoTargetsResolved` (zero route claims and zero declared destinations across the whole application) and target-loss applications set `Released=true` on the evaluated generation, whereas configuration, policy, grant, or listener/route-attachment rejections reset `Released=false`. `AccessRevocationTombstones` drops a tombstone only when `status.revocation` proves current-generation release and the tunnel has no remaining `Forwarding` entry for that protection domain and application (an unrelated domain on the same tunnel may continue forwarding). Synthetic listeners retained for removed listeners under revocation tombstones preserve `Private`/`Public` exposure (falling back to `tunnel.Status.Listeners`), Envoy port, and `NET_BIND_SERVICE` without recreating `HostnameRoute`s or blocking on deleted public DNS records, never emit cleartext Envoy listeners for removed Private tombstones without TLS, and never overlap a live listener port in Envoy. Active and deletion-path token revocation evaluates the namespace grant first; when a namespace grant is revoked, an already `ownershipVerified=true` application whose remote ownership markers (or controller-owned ProxyEndpoint checkpoint Secret) verify remains permitted to revoke tokens so grant removal cannot leave Access sessions active, while `ownershipVerified=false` applications remain strictly grant-gated with zero remote calls.
6. Deletion ordering: remove the AUD handoff, wait for `Blocked` acknowledgment,
   then delete bypass children, then the parent. Never delete the remote
   application while a data plane may still serve its AUD.
7. Token revocation and deletion cleanup never bypass `CloudflareAccount`
   readiness, including the ownership-verified cleanup client. Any required
   data-plane acknowledgment is checked first; then, when token
   revocation (invalidation or deletion) or a remote deletion step gets
   `cloudflareAccountNotReadyError` (from `accessAccountAndClient` or
   `accountForDeletion`), treat it as a dependency wait, not a reconcile
   error: keep the latch, tombstones, unrevoked tokens, and finalizer, report
   `CleanupBlocked=True`/`AccountNotReady`, and let the `CloudflareAccount`
   watch requeue the application on recovery. Earlier waits (acknowledgment,
   `RevocationPublisherUnavailable`) keep their own reasons, and recovery only
   triggers a reconcile; acknowledgment, grant, and ownership checks still
   apply. A reconcile error here would grow the per-object failure backoff for
   the whole outage and delay the first retry after it. A Cloudflare failure
   after recovery is reported as `RemoteError`.
8. Account control-plane outage LKG freeze (`CloudflareAccount` `Accepted=False`
   or `CredentialsValid=False`, `AccessApplication` outages where
   `OrganizationObserved` is `False` or `Unknown`, and transient dependency
   recovery races). The organization outage boundary applies to
   `AccessApplication` mutations and Gateway Origin JWT compilation (other
   Access/Zero Trust kinds that do not read `authDomain`/`teamName` remain
   gated on `Accepted`/`CredentialsValid` plus `ZonesObserved` for `spec.zone`):
   committed handoffs, legacy handoffs without a candidate, and candidate
   handoffs matching an applied forwarding entry for the live spec generation
   and canonical `AccessBindingDigest` at `status.configVersion.applied` keep
   LKG forwarding; already-latched revocations and explicit deletion continue;
   unapplied candidate-only handoffs and unapplied candidate-only sibling AUDs
   stay blocked. `InvalidOrganization` clears `authDomain`/`teamName` and fails
   closed.
   `CloudflareAccountReconciler.patchFailure` retains `status.verified` only while
   `status.verified.accountId` matches `spec.accountId` (or legacy empty
   `accountId` when `Accepted.observedGeneration == account.generation`).
   Dependency controllers evaluate namespace authorization before checking
   `cloudflareAccountReady`, preserve `Pending` when referencing a recovering
   dependency (`AccessGroup`, `AccessPolicy`, `DevicePostureRule`,
   `AccessStandaloneApplication` with requeue), close freshness gates when
   `appliedCheckpointCurrent` sees missing `appliedGeneration`/`appliedAccountId`
   so healthy reconciles backfill them, and record `appliedGeneration`/
   `appliedAccountId` (or `status.applied.accountId` on routes) only when true
   remote changes converge. `HostnameRoute` and `NetworkRoute` reconcilers check
   target authorization plus live `CloudflareTunnel`/`WARPConnector` existence,
   non-deletion, and matching `accountRef` via `validatePrivateTunnelTargetLocal`
   before `requirePrivateAccountReady`.
   During outage or dependency recovery, `AccessApplicationReconciler` evaluates
   grants, scope, targets, SCIM Secret credentials (hard-failing missing or
   mismatched credentials before propagating `Pending`, and watching both
   direct SCIM Secrets and referenced `ServiceToken` Secrets), nested local rule
   dependencies (`AccessGroup` recursively, `IdentityProvider`,
   `DevicePostureRule` plus `DevicePostureIntegration`, `ServiceToken`,
   `ZeroTrustList`) at matching `Accepted` generation with watches across direct
   and transitive paths, and applied checkpoints with hard-error precedence over
   `Pending` (failing closed on grant revocation, target loss, deleted/stale
   dependencies, unapplied edits, cross-account mismatches, or missing/empty
   `accountId` on AUD handoffs), freezes converged active applications
   (`Accepted=False`/`Programmed=False` reason `AccountUnavailable`, or
   `Pending` with requeue during dependency recovery) without revoking AUD
   Secrets or latching revocation, requeues on transient `r.cloudflareClient`
   `errCloudflareAccountRevisionChanged` races or routes transient
   `cloudflareAccountNotReadyError` races (including unready or
   stale-generation account conditions where `cloudflareAccountReady` enforces
   current `ObservedGeneration == Generation`, missing/empty
   `APITokenSecretRef` Secret/key, or `Secret.ResourceVersion !=
   status.verified.secretResourceVersion` on unverified in-place rotations in
   both `accessAccountAndClient` and `GatewayReconciler.cloudflareClient` /
   `gatewayAccountReady`) through `reconcileAccountOutage`, and blocks unprovisioned applications with
   `403`. `gatewayapi.Translate` rejects mismatched
   `status.verified.accountId != spec.accountId` or legacy stale
   `Accepted.observedGeneration` even for `OriginJWTModeDisabled`, and
   `accessHandoffMatchesAccount` enforces non-empty AUD handoff and tunnel
   `AccountID` agreement during outage, while `privateRouteTargetActiveAndAllowed`
   (and route-level `validatePrivateTunnelTargetLocal` / `resolvePrivateTunnel`)
   evaluates Pending private routes against target `allowedNamespaces`,
   `privateRoutes` grants, active non-deleting `CloudflareTunnel`/`WARPConnector`
   state, and target `PlatformObjects` grants for `WARPConnector` and `Direct`-mode
   `CloudflareTunnel` targets. For `WARPConnector` targets, any hard rejection
   (`Accepted=False` with a reason other than `Pending` or `AccountUnavailable`,
   such as `RefNotPermitted`, `Conflict`, `Invalid`, or `InvalidAccountRef`) fails
   closed without being masked as `Pending`, while authorized credential-waiting
   connectors (`Pending` or `AccountUnavailable`) preserve applied-route LKG
   fallback. For `AccessApplication`, only genuine security-blacklist conditions (B1–B10: deletion/teardown, security-boundary grant or `allow-origin-jwt-disable` deprivation, missing `CloudflareAccount`, cross-account `accountId` mismatches, ownership tampering/hijack, disappeared active-Gateway AUD handoffs, confirmed deletion/`404` of bound current-generation `AccessPolicy` or `ObserveOnly`/`AdoptById` targets, confirmed target loss / `NoTargetsResolved` at the bound generation, hostname conflict loss, security-weakening `AccessBinding` transitions, and active revocation latches) trigger `403` / token revocation / teardown; post-convergence `#272` `policyRef` typos, cosmetic `AccessCustomPage`/`SCIMConfig` failures, `IdentityProvider` CR deletion, transient Cloudflare `429`/`5xx`/network errors, and live-Deployment invalid config preserve LKG. For `CloudflareTunnel` targets, `RefNotPermitted`, `Conflict`,
   `Invalid`, and `TargetNotFound` fail closed, whereas transient unready-account
   waits (`Pending`, `AccountUnavailable`, and `CloudflareTunnel` `InvalidAccountRef`
   when the account is temporarily unready) can still retain previously applied
   routes during outage. Policy/rule/dependency validation uses the 2-phase
   B1–B10 security lattice (`internal/faults.Audit`) so security violations in
   any entry always dominate earlier non-security errors, while Direct
   `originRequest.access` inherits onto HTTP rules, CORS preflight bypass
   requires `:method=OPTIONS` + `Origin` + `Access-Control-Request-Method` and
   strips `accessIdentityHeaders`, cross-namespace `HTTPRoute`s require the
   route namespace's `CloudflareAccount` grant in non-conformance mode
   (`NotAllowedByListeners`, never inheriting `GuardUnprotected`), SCIM
   cross-namespace `ServiceToken` refs require `ReferenceGrant`, and
   `platformObjects: Allowed` governs `externalRef` and Worker/MCP
   destinations. `GatewayReconciler` preserves `DriftDetected`, forces Envoy
   `403` `Blocked` locally on teardown tunnels during outage (0 CF calls,
   updating `status.hostnames` on Pod ACK), otherwise preserves the last Envoy
   snapshot and demotes `ConfigApplied=False` (`AccountUnavailable`) with zero
   Cloudflare API calls (`gatewayAccountReady` and `errCloudflareAccountUnavailable`
   gate `cloudflared` config writes and `GetDeviceSettings` without `RemoteError`
   backoff), keeps `PrivateListenerDegraded=True` (`PodIPFallback`)
   via `privateActiveUsesPodIPBinding` whenever a PodIP private listener still
   has non-`Blocked` serving domains, and keeps converged private
   `DeviceSettings`/`VirtualNetwork`/`HostnameRoute`/`NetworkRoute` (`Pending` at
   converged `appliedGeneration` and `appliedAccountId`, including
   `VirtualNetwork.status.isDefault == spec.isDefault` and source + target
   namespace grants) forwarding by splitting Private TLS (`listener.TLS != nil`)
   mixed domains per `VirtualHost` in both `accessBlockFirstGateway` and
   `checkPrivateListenerConvergence` (so already-converged `Forwarding` or
   `Unprotected` hosts remain active while unconverged/new hosts in the same
   domain are blocked individually).
   `verifiedAccountAPIToken` routes unverified Secret revisions (`Secret.ResourceVersion !=
   status.verified.secretResourceVersion`) to a `Pending` `privateNetworkRequeue` poll-wait
   (`errUnverifiedAccountSecretRevision`, downgraded to a zero-requeue watch-wait in
   `DeviceProfileReconciler`) and propagates Secret read failures (`NotFound` included) and
   empty-token errors with `Pending` status and zero Cloudflare calls after local grant/target
   checks across `privateNetworkClient` (`HostnameRoute`, `NetworkRoute`, `VirtualNetwork`),
   `globalAccountToken` (Managed `DeviceSettings`, `ZeroTrustList`, `ZeroTrustGatewayPolicy`,
   `ZeroTrustOrganization`), `WARPConnectorReconciler.clientForAccount`, and
   `DeviceProfileReconciler.clientForProfileAccess` (active reconciliation evaluates the
   namespace `PlatformObjects` grant before `verifiedAccountAPIToken` credential checks and
   surfaces `RefNotPermitted`; ownership-verified deletion via `clientForVerifiedDeletion` uses
   the `ownershipVerified` grant exemption while still enforcing `verifiedAccountAPIToken`
   credential readiness; both paths surface `InvalidAccountRef` when `accountRef.name` is empty
   or the `CloudflareAccount` is absent and wait with `Pending` without error backoff on unready
   accounts or unverified Secret revisions), preventing `CloudflareError` disruption on
   established private listeners. `CloudflareTunnelReconciler.reconcileDelete` and
   `cloudflareClient` gate client creation and remote cleanup on `cloudflareAccountReady` plus
   matching `Secret.ResourceVersion == status.verified.secretResourceVersion` and non-empty Secret
   token presence (`CredentialsUnavailable` / `errCloudflareAccountUnavailable` watch wait without
   error backoff when `CloudflareAccount` is `NotFound` or unready, while propagating
   non-`NotFound` Kubernetes `CloudflareAccount` `Get` errors and Secret read errors so
   transient control-plane failures retry).
   Per-account drift
   sweepers stop and refuse restarts when a rotated Secret `resourceVersion` or
   changed `AccountID` has not yet been verified on `CloudflareAccount.status.verified`.

Verification:

- Latch tests: a latched application stays unready until the tunnel acknowledges
  `Blocked` at a newer applied version; a forged Secret cannot latch (see
  `gateway_cloudflare_test.go` revocation specs).
- Compile tests: empty AUD set on a protected domain yields the 403 rule (see
  `compile_test.go` fail-closed cases).

## 3. One-time credential capture: SCIM and ServiceToken

Discovery hints:

- SCIM: `reserveSCIMCreateIntent`, `resumeSCIMCreateIntent`,
  `findOwnedSCIMCreateJournal`, `prepareSCIMSecretForEnable`, `captureSCIMSecret`,
  `recoverSCIMProviderID` in `internal/controller/identityprovider_controller.go`;
  `scimConfig.secretRef` immutability CEL in `api/v1alpha1/identityprovider_types.go`.
- ServiceToken: `writeRotatedSecret`, `cleanupPreviousCredentials`,
  `rotationApplied`, `recoverTokenID` in
  `internal/controller/servicetoken_controller.go`; journal and recovery
  helpers (`createServiceTokenJournal`, `recoverServiceToken`,
  `resumePreparedServiceToken`, `dispatchServiceTokenCreate`,
  `cleanupRejectedServiceTokenAttempt`, `deleteServiceTokenJournalSecret`,
  `resumeDispatchedServiceToken`, `resumeRetiringServiceToken`,
  `reserveServiceTokenDestination`, `writeInitialSecret`,
  `committedServiceTokenCredential`, `cleanupPendingServiceTokenJournal`,
  `cleanupUntrackedServiceTokenAttempts`) in
  `internal/controller/servicetoken_recovery.go`; key/annotation constants in
  `api/v1alpha1/servicetoken_types.go`.

Procedure:

1. Cloudflare returns the SCIM shared secret and the ServiceToken client secret
   exactly once, but the two flows protect the one-time value differently —
   keep them distinct.
2. SCIM journals before creating. `reserveSCIMCreateIntent` writes the pending
   remote name into the destination Secret's annotations *before* issuing the
   remote create (`prepared` -> `issued`), `CreateIdentityProvider` disables SDK
   retries (`option.WithMaxRetries(0)`) and tags pre-send request-build failures
   with `ErrIdentityProviderPreSend`, and the provider is created with SCIM
   disabled. When a fresh `prepared` -> `issued` dispatch (`dispatchPreparedSCIMCreate`)
   fails with a guaranteed non-creation error (`IsDefiniteNonCreationClientError`,
   `ErrRateLimitWait`, or `ErrIdentityProviderPreSend`), `dispatchPreparedSCIMCreate`
   arms per-CR exponential create backoff, `clearSCIMCreateIntent` removes only
   the `scim-create-intent` and `scim-create-state` annotations (never deleting
   the Secret or rolling back an already-`issued` re-entry), and the pass
   requeues after the backoff delay so Secret watch events do not thrash
   Cloudflare discovery and Secret writes; subsequent grant-revoked deletions of
   an unbound provider make zero Cloudflare calls, and later `AdoptById` or
   SCIM-disabled edits resume normal reconciliation (while persistent failures
   stay fail-closed in `issued` if clearing fails). A crashed
   reconcile resumes via `resumeSCIMCreateIntent` instead of creating a
   duplicate remote object whose secret is unrecoverable. The remote identity
   is checkpointed (`checkpointIdentityProvider`) before SCIM is enabled, and
   `captureSCIMSecret` writes the returned secret into the reserved,
   ownership-validated destination. If the Secret already holds a credential
   bound to the same remote ID, do not overwrite it; if bound to a different
   remote ID, fail. If capture fails, SCIM is disabled again so the next
   reconcile retries the enable.
3. ServiceToken journals before creating. A managed fresh create first
   persists a private attempt marker on the CR, then writes a dedicated
   journal Secret (`flareway-st-intent-<cr-uid>`) binding the CR UID, cluster
   UID, account UID/ID, resolved zone ID, destination Secret, `spec.name`,
   and a random per-attempt nonce, and reserves the destination Secret —
   all before the remote create. The remote create name is
   `flareway/<clusterUID>/<namespace>/<crUID>/<specName>-<nonce>`; the journal
   commits `dispatched` before the request is sent, so a crash between the
   remote create and the credential write resumes through
   `recoverServiceToken` instead of blindly re-creating. `CreateServiceToken`
   disables SDK retries (`option.WithMaxRetries(0)`) so non-idempotent POST
   attempts never retry silently after ambiguous errors, and `ListServiceTokens`
   returns a non-nil empty slice so fresh creates do not double-list. Guaranteed
   non-creation failures — definite non-creation `4xx` create responses
   (`IsDefiniteNonCreationClientError`, excluding `408`, `409`, and `429`) and
   client-side `ErrRateLimitWait` before sending — persist journal phase
   `rejected` (retrying transient Kubernetes API errors briefly with a local
   rollback context that detaches any caller deadline for up to 5s via
   `WithoutCancel`, while untimed manager callers preserve parent cancellation
   directly, before falling back to `dispatched`), record per-CR
   exponential backoff (reset when CR generation, `CloudflareAccount` RV, or
   resolved remote name changes) before cleanup, validate `rejected` has
   neither `issuedID` nor `retiringID`, remove any empty reserved destination
   Secret (skipped on `ObserveOnly` deletion), release the attempt finalizer
   with an optimistic-lock fresh read, delete the journal Secret with
   `UID`/`ResourceVersion` preconditions via
   `cleanupRejectedServiceTokenAttempt`, and surface the API error without
   entering `RecoveryPending`. An interrupted `rejected` rollback finishes
   locally in `Reconcile` or `reconcileDelete` with zero remote calls.
   For ambiguous or `dispatched` attempts, resume is fail-closed: `prepared` +
   zero remote candidates is the only state that may send a create;
   `dispatched` + zero candidates blocks with `RecoveryPending` (absence is
   unknown, not absent); multiple or foreign candidates block with `Conflict`.
   Account scope recovers via
   `RotateServiceToken` on the verified token; zone scope has no rotate, so
   the retiring ID/name is journaled and a replacement is created only after
   the delete is confirmed. `writeInitialSecret` captures the credential and
   stamps the `service-token-id` annotation; `committedServiceTokenCredential`
   requires both data keys plus the annotation before any state counts as
   captured. The journal is reaped only after the status checkpoint
   (`tokenID` + `ownershipVerified`). `secretRef` is not immutable for
   ServiceToken — the `secretRef` immutability CEL is SCIM-only — so the
   controller-reference collision check plus the journal's destination
   binding are the destination guards; a `secretRef` edit during a pending
   attempt fails closed with `Conflict`.
4. An immutable destination Secret cannot journal or capture — SCIM detects it
   and fails early rather than losing the one-time value; ServiceToken
   reservation likewise rejects an immutable or foreign destination before
   any remote mutation.
5. On ServiceToken rotation, retain the previous client ID/secret only until
   its recorded expiry, then remove those keys; never accumulate historical
   credentials.
6. For SCIM, the destination binding (`scimConfig.secretRef`) is immutable once
   set — keep the CEL rule and the controller's ownership check aligned so a
   rebound Secret cannot siphon a credential.
7. An established ServiceToken (`status.tokenId` recorded) whose credential
   Secret is lost reports `SecretMissing` and never rotates or re-creates on
   its own; recovery is an explicit `spec.rotation.requestedAt` rotation or
   administrative restore of the Secret. A leftover journal after the status
   checkpoint is reap-only and never grounds a resume or rotation.

Verification:

- SCIM crash-recovery tests: a reconcile interrupted between remote create and
  capture must resume via the journal and still record the credential.
- ServiceToken recovery tests: a reconcile interrupted between remote create
  and capture must resume through the journal (rotate on account scope,
  verified delete+create on zone scope) without a second create; a missing
  established Secret surfaces `SecretMissing` instead of silently re-creating.
- Rotation tests: previous-credential keys disappear after expiry and the Secret
  stays bound to the same token ID annotation.

## 4. xDS client-certificate authorization

Discovery hints:

- `AuthorizeCertificate`, `sanAuthorizationInterceptor`, `authorizedStream` in
  `internal/xds/server/auth.go`; PKI issuance in `internal/xds/pki/pki.go`.

Procedure:

1. Authorize per stream, on the first delta discovery request: the client
   certificate must contain the exact SPIFFE URI for the claimed
   `node.cluster` (`namespace/gateway` form). Exact match only — no wildcard,
   prefix, or substring matching.
2. Reject streams without verified mTLS peer information, non-delta requests,
   any later message that changes `node.cluster`, and any later message that
   changes `node.id` once a non-empty `node.id` has been recorded for the
   stream. Surface rejections (`PermissionDenied`) cleanly to the gRPC caller
   even when the underlying ADS loop exits on `RecvMsg` errors.
3. Keep the SPIFFE trust-domain prefix and the URI shape in lockstep with the PKI
   issuance side; a change on one side without the other silently denies every
   proxy.

Verification:

- Certificate tests: wrong namespace, wrong gateway name, missing URI SAN, and
  mid-stream `node.cluster` or `node.id` changes must all yield
  `PermissionDenied` over gRPC (see `auth_test.go` and
  `keepalive_and_node_test.go`).
