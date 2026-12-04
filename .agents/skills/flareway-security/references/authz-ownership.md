# Authorization and Ownership Procedures

Read `rule://flareway-invariants` first. These procedures apply the grant,
cross-namespace, and ownership invariants; they do not restate them.

## 1. Account grant evaluation

Discovery hints:

- Evaluator: `internal/authz/evaluate.go` — `Evaluate`, `evaluateGrant`,
  `Request`, `Decision`, `Reason*` constants.
- Grant schema: `api/v1alpha1/cloudflareaccount_types.go` —
  `CloudflareAccountGrant`, `CloudflareBackendGrant`,
  `CloudflarePrivateRouteGrant`, `GrantPermission`, `Exposure`.
- Gate wrappers: `accessClientForAccount` in `internal/controller/access_common.go`,
  `authorizePrivateNamespace` in `internal/controller/private_network_common.go`.
- Translator-side call: `compileBackendObjectRef` in `internal/gatewayapi/backends.go`.

Procedure:

1. Enumerate every gate the operation needs and populate all of them in one
   `authz.Request` — hostname, zone, exposure, unprotected flag, platform-object
   flag, per-kind reference flags, `PrivateRoute`, `Backend`. A gate left unset is
   a gate skipped; never split one operation into several `Evaluate` calls to
   find a permissive combination.
2. Call `Evaluate` (directly or via a gate wrapper) before reading the credential
   Secret or constructing a remote client. In `accessClientForAccount` the order
   is: load account, require `Accepted` + `CredentialsValid`, load the request
   namespace, evaluate, then read the token Secret. Preserve that order.
3. Rely on single-grant semantics: one namespace-matching grant must permit every
   activated gate. Never merge permissions across grants, never retry with a
   reduced request after a denial, and never treat "some grant matched the
   namespace" as authorization.
4. Denials must surface as status/condition reasons (`RefNotPermitted` and
   friends), not panics, retries, or silent skips.
5. Grant-gated cleanup and deletion paths — for example `ServiceToken` and
   `AccessStandaloneApplication` teardown via `accessClientForRecordedZone`
   and `AccessGroup` teardown via `accessClientForRecordedZoneAccount` — still
   evaluate the namespace grant and verify any recorded `status.appliedAccountId`
   before reading credentials (`AccessStandaloneApplication`
   and `ServiceToken` include the verified zone matching `status.zoneId`;
   `AccessGroup` evaluates `PlatformObject: true` and verifies that a
   non-empty `status.zoneId` belongs to the selected `CloudflareAccount.status.verified.zones`,
   or an empty `authz.Request{}` when no operation-specific gate applies). When an
   account-scoped resource (`status.zoneId` empty) has no recorded account binding
   and `spec.zone` is non-empty (including whitespace), teardown verifies an exact
   remote-ID match via an authorized lookup and persists the account binding with
   an optimistic lock (`status.appliedAccountId` for `AccessGroup`/`ServiceToken`,
   or a `flareway-ownership-key` HMAC-signed delete binding on
   `AccessStandaloneApplication`) before mutating Cloudflare, rejecting forged
   bindings and empty remote IDs and retaining the finalizer on an ambiguous `404`.
   `Evaluate` always requires a
   namespace-matching grant, so an empty request is not a bypass. Do not add a
   "deletion mode" that skips the call for unverified resources.
   Already-verified cleanup and revocation are the narrow exceptions aligned with
   G1: `CloudflareTunnel`, `AccessApplication` (active token revocation and
   deletion), `NetworkRoute`, `HostnameRoute`, `VirtualNetwork`,
   `WARPConnector`, and `DeviceProfile` may proceed past a revoked namespace
   grant **only** when `status.ownershipVerified` is `true` and remote
   ownership markers/provenance are verified (`AccessApplication` owner/bypass
   tags or controller-owned ProxyEndpoint checkpoint Secret, private-route/VNet
   ownership comments, `WARPConnector` `Status.AccountID` plus live
   `GetWARPConnector` `AccountTag`/`TunnelType`/`Name`/non-deleted proof, and
   `DeviceProfile` live `GetCustomDeviceProfile` `!Default`/`PolicyID`/`Name`
   provenance). When `ownershipVerified` is
   `false` (unverified, forged, or unverified adopted), grant revocation still
   blocks remote cleanup with zero remote Cloudflare API calls — `AccessApplication`
   deletion with remote evidence (`flareway.bhyoo.com/access-remote-attempt` or
   recorded IDs) stays grant-gated and reports `CleanupBlocked`. Skipping the
   remote step because nothing remote can exist is not a bypass:
   `AccessApplication` deletion builds no client at all when it has no remote
   evidence (no `access-remote-attempt` annotation and no status application ID,
   bypass children, or `ownershipVerified`). Never widen verified-cleanup
   exemptions to provisioning or to `ownershipVerified=false` objects.

Verification:

- Unit-test `Evaluate` for: no matching namespace grant, one grant covering all
   gates, and two grants that each cover only part of the request (must deny).
- For a new caller, assert the credential Secret is not read and the remote
   client factory is not invoked when the decision denies (see the
  `access_resources_controller_test.go` pattern of counting client calls).

## 2. Cross-namespace references: ReferenceGrant plus backend grant

Discovery hints:

- `IsCrossNamespaceReferencePermitted` in `internal/gatewayapi/refgrant.go`.
- Backend pipeline order in `compileBackendObjectRef`
  (`internal/gatewayapi/backends.go`): kind check → `ReferenceGrant` check →
  Service existence + `ExternalName` rejection → account backend grant → port and
  protocol checks.
- Access-rule references: `resolveAccessRule` / `authorizeAccessReference` in
  `internal/controller/access_common.go`.

Procedure:

1. Keep the two boundaries independent and both mandatory. A `ReferenceGrant` in
   the target namespace authorizes the Kubernetes reference; the account
   `backends` grant is the SSRF boundary on top. Neither substitutes for the
   other — a permitted `ReferenceGrant` must not skip `authz.Evaluate`, and an
   allowed backend grant must not skip `ReferenceGrant` for cross-namespace refs.
2. Reject `ExternalName` Services as backends. They resolve to arbitrary external
   DNS names and would turn a route into an SSRF primitive; the rejection must
   stay on the resolution path, not only in documentation or webhook validation.
3. When adding a new reference kind, mirror the existing order: validate
   group/kind, check `ReferenceGrant` for cross-namespace targets, verify the
   target exists and is an allowed type, then evaluate the account grant for the
   referencing namespace.
4. Denials produce route conditions (`RefNotPermitted`, `BackendNotFound`,
   `InvalidKind`) — the route is dropped from the compiled config, never
   half-programmed.

Verification:

- Exercise a cross-namespace backend with a `ReferenceGrant` but no account
  backend grant (deny), with a backend grant but no `ReferenceGrant` (deny), and
  with both (allow).
- Exercise an `ExternalName` Service backend with both grants present (still
  deny).

## 3. Ownership, adoption, ObserveOnly, Delete/Orphan

Discovery hints:

- Ownership markers: `internal/cloudflare/ledger.go` (`OwnerTag`,
  `DNSRecordComment`, `ManagedByTag`); Access tag helpers in
  `internal/controller/accessapplication_tags.go` (`accessManagedTag`,
  `accessDigestTag`, `accessIdentity`, `accessBypassTag`).
- Adoption/ownership enforcement: `internal/controller/accessapplication_adoption.go`
  (`reconcileRemoteApplication`, `verifyAccessApplicationExpectation`,
  `findOwnedParentApplication`) and `accessapplication_bypass.go`
  (`ownedBypassApplication`, `findOwnedBypassApplication`).
- Policy types: `ManagementPolicy`, `AdoptionMode`, `AdoptionExpect`,
  `DeletionPolicy` in `api/v1alpha1/cloudflaretunnel_types.go`; per-resource
  `externalRef`/`adoption` fields and their CEL rules in each `*_types.go`.
- Deletion ordering: `reconcileDelete` and `accessApplicationDeletionTargets` in
  `internal/controller/accessapplication_controller.go`.

Procedure:
1. Ownership proof is per-resource, not a universal tag:
   - Tag-capable Access applications carry the managed tag plus the
     per-resource owner tag derived from cluster ID, namespace, name, and UID.
     Parent `status.zoneId` (plus `status.type` / `status.ownershipVerified` for
     account scope, and the HMAC-signed `access-remote-attempt` scope annotation
     bound to cluster key, object UID, and Cloudflare account before first
     status persistence, during OOB-deleted cross-zone replacement, or on
     legacy cleanup recovery) binds both parent and `Bypass` children to their
     recorded scope: a `spec.zone` change while any owned parent or `Bypass`
     child remains live there reports an ownership conflict (including
     `AdoptById` and `ProxyEndpoint` with live `Bypass` children even before
     `status.bypassApplications` is persisted), and active revocation/deletion
     target the recorded scope (only revoking owned IDs during `AdoptById`
     transitions).
   - ProxyEndpoint applications cannot carry tags; ownership is the checkpoint
     Secret (`access-proxy-identity-<uid>`) recording the application ID plus
     the type/domain/destinations identity and the pre-create ID baseline.
     The checkpoint also records the account ID, zone ID, `previousId` (the
     status ID when it was written) and, for a pending intent, the
     per-attempt name `<name> [<nonce>]` the create uses. `identity.sig` is an
     HMAC (cluster ownership key, read without creating it) over the object
     UID and the exact `identity.json` bytes. A verified signature is
     ownership proof only while it agrees with the controller-written
     `status.applicationId` (empty, equal to the ID, or equal to
     `previousId`). That refuses replay of an older signed copy once status
     records the current binding; in the gap before the status write the
     previous copy still agrees. A signature that does not verify is a
     conflict. Pending recovery claims only the exact attempt name outside
     the baseline (a name check, not proof of origin); grant-exempt cleanup
     never acts on a pending intent. Absence is checked and deletes run in the recorded
     zone; a zone change with the application still live there, or a
     different account, is an ownership conflict (no move from reconcile).
     An unsigned checkpoint is honored only where status names the same
     completed ID (located in the status zone, or the current then account
     scope when status has no zone), then signed; otherwise it is a conflict
     in reconcile and cleanup alike. Every checkpoint write needs the key
     (fail closed), and a replacement overwrites the old binding with the
     create intent in one conditional write, never a delete-then-create.
     `CreateAccessApplication` runs single-attempt (`option.WithMaxRetries(0)`),
     so `ErrRateLimitWait` proves the current call sent zero HTTP `POST`s;
     overwriting or creating a create intent rejects any Secret whose UID,
     `resourceVersion`, data, or HMAC signature changed since verification (or
     that appeared concurrently when none existed). On `ErrRateLimitWait`
     for a newly written intent (and never on bare context cancellation, remote
     4xx/5xx, or a same-scope retry in `recoverProxyEndpointCreateIntent`,
     where an earlier POST may still commit), rollback uses the authoritative
     Secret's `UID`/`resourceVersion` preconditions to delete a freshly created
     Secret or patch back the prior authenticated signed bytes verbatim on
     replacement or zone switch. `markRemoteAttempt` remains unchanged to
     preserve G1/G3 grant-gated deletion.
   - CloudflareTunnel ownership is explicit adoption plus
     `status.ownershipVerified` bound to `status.tunnelId` — an observed ID
     alone is not ownership.
   - DNS records carry the deterministic ownership comment derived from
     cluster ID, namespace, and owner name.
   A remote object missing its kind's proof is foreign: never update or delete
   it; report an ownership conflict.
2. Adoption is explicit. `AdoptById` requires `externalRef`; when
   `adoption.expect` is set, every declared field must match the observed remote
   object before it is touched. A mismatch is an error, never a silent
   create-or-replace. Keep the CEL rules that tie `ObserveOnly`/`AdoptById` to
   `externalRef` in sync with controller behavior when adding fields.
3. `ObserveOnly` means zero remote mutation: no create, update, delete, or token
   revocation. Report observed state and the would-apply diff instead. Check that
   every remote-write helper on the path is skipped, including revocation and
   orphan-tag stripping.
4. `DeletionPolicy` applies only to objects whose ownership proof matches.
   `Orphan` leaves the remote object in place; marker stripping is limited to
   tag-capable bypass children, which lose the managed/owner/bypass tags so
   they are not re-adopted. `Delete` removes only marker-matching objects.
   Deletion ordering for Access applications is fail-closed: AUD handoff
   first, wait for the data plane to acknowledge `Blocked`, then children,
   then the parent (see the revocation procedure in `credentials-access.md`).
5. Ambiguous creates are recovered through checkpoints/journals (for example the
   proxy-endpoint checkpoint Secret and the SCIM create-intent annotations), not
   by blind retry that could adopt a stranger's object or duplicate a remote
   resource.

Verification:

- Replay tests: a second reconcile after a converged adoption must not re-run the
  expectation check against a mutated remote (see `accessapplication_bypass_replay_test.go`).
- Ownership-conflict tests: a remote object with the right name but missing
  markers must produce a conflict error and no remote write.
- `ObserveOnly` tests: assert zero mutating calls on the fake remote client.
