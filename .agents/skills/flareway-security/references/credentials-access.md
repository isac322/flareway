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
5. For `AccessApplication` lifecycle revocation (`revocationAcknowledged` and deletion/invalidation), `audHandoffsPresent` scopes missing-secret loss detection to Gateways already active in `status.dataPlanes` (so newly added `targetRefs` Gateways receive their handoff Secrets without tripping 403 or token revocation on already `Programmed=True` Gateways). When `tunnel.Status.Hostnames` is not yet populated, `accessStatusHostnames` falls back to both `Public` and `Private` destination hostnames so `latchRevocation` fails closed instead of emitting empty claims. Malformed, empty, or null `access-revocation` annotations (`"manual"`, `""`, `"{}"`, `"null"`) are rejected by `ParseAccessRevocationLatch`, re-latch fail-closed without error loops when active or invalid with `status.dataPlanes`, and clean up normally when empty/unattached. Initial acknowledgment requires `tunnel.Status.ConfigVersion.Desired == tunnel.Status.ConfigVersion.Applied > 0` with each claim on `CloudflareTunnel.status.hostnames` reporting `Blocked` at `AppliedVersion == tunnel.Status.ConfigVersion.Applied` above `baselineVersion` (or equal to `baselineVersion` for a `Private` protection domain) and no `Forwarding` entry for that claim, or converged absence on a `Desired == Applied > 0` tunnel with `Applied > baselineVersion` when the domain is absent from `status.dataPlanes`. Once controller-owned `status.revocation` records `Acknowledged: true` for the UID and latch digest, a transient `Desired != Applied` rollout while `Applied > 0` keeps acknowledgment valid as long as no ready AUD handoff or `Forwarding` entry returns and each absent claim satisfies `Applied >= baselineVersion`. While active recovery waits for acknowledgment or first latches a missing handoff, preserve existing `status.dataPlanes` and `status.destinations`. Token revocation runs only after every protection domain acknowledges revocation, is skipped under `ObserveOnly`, and skips re-invocation only when controller-owned `status.revocation` proves `TokensRevoked` for the UID and claim digest (annotation `tokensRevoked` alone is never trusted). On `TargetLoss` remote deletion (`Managed` + `Delete`), clear stale `status.dataPlanes` and `status.destinations` alongside `status.applicationId` so subsequent CR deletion does not deadlock on `RevocationPublisherUnavailable`. Controller-owned release eligibility lives in `status.revocation` (bound to application UID, canonical claim digest, `observedGeneration`, acknowledgment, and token revocation — or `ObserveOnly`): `NoTargetsResolved` (zero route claims and zero declared destinations across the whole application) and target-loss applications set `Released=true` on the evaluated generation, whereas configuration, policy, grant, or listener/route-attachment rejections reset `Released=false`. `AccessRevocationTombstones` drops a tombstone only when `status.revocation` proves current-generation release and the tunnel has no remaining `Forwarding` entry for that protection domain and application (an unrelated domain on the same tunnel may continue forwarding). Synthetic listeners retained for removed listeners under revocation tombstones preserve `Private`/`Public` exposure (falling back to `tunnel.Status.Listeners`), Envoy port, and `NET_BIND_SERVICE` without recreating `HostnameRoute`s or blocking on deleted public DNS records, never emit cleartext Envoy listeners for removed Private tombstones without TLS, and never overlap a live listener port in Envoy. Active and deletion-path token revocation evaluates the namespace grant first; when a namespace grant is revoked, an already `ownershipVerified=true` application whose remote ownership markers (or controller-owned ProxyEndpoint checkpoint Secret) verify remains permitted to revoke tokens so grant removal cannot leave Access sessions active, while `ownershipVerified=false` applications remain strictly grant-gated with zero remote calls.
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
8. `AccessApplication` passes run on several workers, so identity-establishing
   remote writes race across applications. They regain single-worker
   semantics through one lock per Cloudflare account
   (`accountIdentityLocks`), keyed by the account ID the pass's remote client
   was built for (the `CloudflareAccount` read returned with the client, which
   must match the one the pass compiled against). Each of these runs its fresh
   read, check, write, and the record of the bound ID inside one hold: a parent
   create with the owned-application recovery before and after it, a
   ProxyEndpoint create or intent recovery, an adoption by ID of a parent,
   ProxyEndpoint, or bypass child, a bypass child create, and the create of a
   missing shared bypass policy (Cloudflare does not document policy names as
   unique; its 409 adoption stays as defense). An existing bypass policy of
   exactly the operator's shape is found by a read-only list without the
   lock, and a same-name policy of any other shape fails closed. Reads and updates of applications
   already bound, token revocation, and status writes stay outside it, so bulk
   recovery stays parallel. A hold and the wait for it are each bounded
   (`accessIdentityWriteTimeout`): a stalled Cloudflare response ends with a
   deadline error, and a wait that times out requeues without invalidating,
   unless the pass already read its bound parent or checkpointed
   ProxyEndpoint back as `NotFound`. Protection is then already lost, so a
   replacement that cannot proceed (lock wait timeout or cancellation, a
   withheld create, or any other failure) fails closed through
   `reconcileInvalidation` (`accessBoundApplicationLostError`): revocation is
   latched and the AUD handoff withdrawn. Retry-only handling stays for passes
   with no evidence of lost protection.
   Inside the hold every create first re-decides the hostname claim against a
   live (uncached) listing (`createGuardedAccessClient.confirmCreate`); a
   create outside the hold is refused. The check is bound to the object the
   pass compiled: the listing must hold it with the same UID and
   `metadata.generation`, not terminating, and the accepted live compilation
   must carry the scope, destinations, and bypass carve-outs being written.
   `AccessScope` carries only a zone, so the live `CloudflareAccount` and the
   one the live compilation resolved must also be the account the client was
   built for. Otherwise the create is withheld and the pass requeues without a
   status write. A lost claim sends no create and takes the live rejection
   through `reconcileInvalidation`; a withheld parent or bypass child create
   returns before the owned-application fallback lookup, so that lookup cannot
   clear the veto. A ProxyEndpoint decides before it writes its create intent.
   The intent is first staged as `prepared` with the baseline listing and
   then promoted to `dispatched`; only after the promotion is the claim
   decided a final time, so no Kubernetes or Cloudflare I/O separates that
   decision from the POST. A failed promotion, or a final check that
   withholds or fails, sends no POST and withdraws the intent this call
   staged, whether it still reads `prepared` or already `dispatched`. A
   `prepared` intent belongs to no dispatched POST: ownership recovery and
   deletion-time ownership proofs ignore it, and it is deleted on sight. Every
   such deletion (`withdrawUndispatchedIntent`) reads the checkpoint Secret
   uncached, deletes only while it still holds the eligible pending intent,
   and conditions the delete on that exact Secret's UID and resourceVersion,
   so a stale cached `prepared` read can never delete a `dispatched` or bound
   checkpoint; a precondition conflict leaves the Secret. The deletion runs on
   a fresh bounded context (`accessIntentCleanupTimeout`), so an expired hold
   cannot keep the intent. When a create stopped before dispatch cannot
   withdraw its intent (the conditional delete is refused), the pass returns
   an error and requeues instead of finishing as if it were gone. Only a
   withdrawn intent is excluded from recovery: one still `dispatched` live is
   indistinguishable from a POST that may have reached Cloudflare and keeps
   the ambiguous-create recovery semantics. A pending intent is trusted for
   recovery only as read live (uncached), and a cached miss is confirmed live
   before a fresh create is staged; the cache can still show an intent
   already withdrawn or miss one just dispatched. A fresh `prepared` intent
   never replaces a live `dispatched`, stateless, or bound checkpoint: that
   checkpoint's baseline recovers a POST that may have succeeded. Only a
   `dispatched` intent is recovered against the listing;
   intents written before the state field existed carry no state and are
   treated as `dispatched`, since their POST may have been sent. An
   adoption by ID (parent, ProxyEndpoint, or bypass child) also refuses,
   inside the hold and before any remote write, a remote application that
   another `AccessApplication` that still exists and writes owns: its status
   binds the ID as parent or bypass child, or the remote carries one of its
   verified owner markers (legacy plaintext or HMAC tag). When the adopted
   remote is a tagless ProxyEndpoint, the live checkpoint of a ProxyEndpoint
   candidate is also evidence. Every checkpoint write records the Cloudflare
   account ID and scope (zone ID, or account level) it was written in as
   annotations on the checkpoint Secret, and the scan judges a checkpoint in
   that recorded account and scope, so an owner whose zone changed still
   protects the binding it wrote in the old scope. A checkpoint whose
   recorded account or scope differs from the adoption's (the adopter's
   client account and scope) is never decoded, so malformed contents there
   cannot block an unrelated adoption. A checkpoint written before provenance
   was recorded is judged by the candidate's current account alone, never by
   its current zone: its owner may still be writing in the scope it bound in.
   A relevant checkpoint owns the remote when it binds the ID (before status
   may record it) or holds a `dispatched` or stateless intent the remote
   would complete; an unreadable or invalid one withholds the adoption rather
   than reporting no owner. The same scan guards intent recovery: a pending
   intent matches by type, domain, and baseline only, which cannot tell this
   application's endpoint from one a live peer created after a claim
   transfer. Every match therefore runs the ownership scan first, and matches
   another live, writing application owns are dropped: they are never bound
   (the active pass reports the intent unresolved and sends no new POST) nor
   deleted (deletion proceeds as if nothing matched).
   The same namespace and name
   with a different UID is a different owner. An `ObserveOnly` application
   never writes, so the ID it records in status does not block adoption. The
   owner verifies and updates its application outside the lock, so the
   refusal (an adoption conflict, like a failed expectation) keeps one writer
   per ID; adoption from an owner that no longer exists stays allowed. A
   remote that already carries this resource's own name and owner marker is
   its own completed adoption (managed recovery) and is not re-checked. A
   claim change requeues the applications
   sharing its Gateways (`mapApplicationToClaimPeers`). A 409 on any create
   (parent, ProxyEndpoint, or bypass child) fails closed through
   `reconcileInvalidation` once ownership recovery finds no owned application:
   child names derive from the parent name, hostname, and path by default, but
   an explicit bypass declaration can set the name, so distinct applications
   can collide, and a programmed application only creates after its bound
   remote application vanished, possibly deleted to cut access. Update
   conflicts and every other remote failure fail closed the same way.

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
   remote create, and the provider is created with SCIM disabled. A crashed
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
   attempts never retry silently after ambiguous errors. Definite
   non-creation `4xx` create responses (`IsDefiniteNonCreationClientError`,
   excluding `408`, `409`, and `429`) persist journal phase `rejected`
   (retrying transient Kubernetes API errors briefly before falling back to
   `dispatched`), record per-CR exponential backoff (reset when CR
   generation, `CloudflareAccount` RV, or resolved remote name changes) before
   cleanup, validate `rejected` has neither `issuedID` nor `retiringID`, remove
   any empty reserved destination Secret (skipped on `ObserveOnly` deletion),
   release the attempt finalizer with an optimistic-lock fresh read, delete the
   journal Secret with `UID`/`ResourceVersion` preconditions via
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
