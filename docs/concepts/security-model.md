# Security model: grants, Access, fail closed

On a shared cluster, Kubernetes RBAC and `CloudflareAccount` grants must both allow every operation. When Flareway cannot prove a state, it blocks traffic.

Platform teams can hand a Cloudflare account to many namespaces without handing each one the whole account.

## Two authorization layers

Kubernetes RBAC decides who can create and change Gateway API and Flareway objects, and what the controller itself can read and write. `CloudflareAccount.spec.grants` decides what a namespace may do with a Cloudflare account: which hostnames, zones, exposures, backends, policy references, and private-route objects it may use.

An operation proceeds only when both layers allow it. Deny is the default:

- A namespace that matches no grant is denied.
- One matching grant must permit every part of an operation. Flareway never combines permissions from two grants to allow a request.

## Account grants

A grant selects namespaces with a label selector and lists what those namespaces may use. [`config/samples/flareway_v1alpha1_cloudflareaccount.yaml`](../../config/samples/flareway_v1alpha1_cloudflareaccount.yaml) declares two grants: one for a tenant namespace and one for a platform namespace. This tenant grant lets the `default` namespace publish public hostnames under `example.com` and reference shared Access objects, but not create them:

```yaml
grants:
- namespaceSelector:
    matchLabels:
      kubernetes.io/metadata.name: default
  hostnames:
  - "*.example.com"
  zones:
  - example.com
  exposures:
  - Public
  unprotectedHostnames:
  - app.example.com
  - public.example.com
  accessPolicyRefs: Allowed
  accessCustomPageRefs: Allowed
  backends:
    namespaces: Same
    kinds:
    - Service
  platformObjects: Denied
```

| Field | Boundary |
|---|---|
| `namespaceSelector` | The namespaces this grant governs. |
| `hostnames` | Exact hostnames, single-label wildcards, or `*`. `*.example.com` matches `api.example.com`, but not `example.com` or `deep.api.example.com`. |
| `zones` | Exact zone names, or `*`. |
| `exposures` | `Public`, `Private`, or both. A listener whose exposure is not listed is rejected. |
| `unprotectedHostnames` | Hostnames that may serve traffic without Cloudflare Access. Any other granted hostname must be protected. |
| `accessPolicyRefs`, `accessCustomPageRefs`, `devicePostureIntegrationRefs`, `accessStandaloneApplicationRefs` | Whether the namespace may reference platform-managed Access objects. Each defaults to `Denied`. |
| `privateRoutes` | Label selectors for the `NetworkRoute` and `HostnameRoute` objects the namespace may reference. Without it, those references are denied. |
| `backends` | Which backend Services a route may reach, on top of any `ReferenceGrant`: `Same` namespace (the default) or namespaces matching a `Selector`. Without it, every backend reference is denied. |
| `platformObjects` | Whether the namespace may create or manage platform-scoped objects: shared Access objects (`AccessPolicy`, `AccessGroup`, `IdentityProvider`, `AccessCustomPage`, `DevicePostureRule`, `ServiceToken`), `ZeroTrustOrganization`, external Cloudflare ID references (`externalRef` / `externalId`), Worker/MCP destinations (`worker`, `previewWorker`, `allWorkers`, `allPreviewWorkers`, `viaMcpServerPortal`), private-network objects (`VirtualNetwork`, `NetworkRoute`, `WARPConnector`), device profiles, and Direct-mode `CloudflareTunnel`s. Defaults to `Denied`. |

Treat `unprotectedHostnames` as a security boundary. Add a hostname only when the platform intends to serve at least one route on it without Access. A public path carve-out under a protected parent also needs its hostname here, even though the parent path stays protected.

Leave `platformObjects: Denied` unless you trust the namespace to manage these shared account resources. The samples give that trust to one namespace, `flareway-platform`, whose grant sets `platformObjects: Allowed`, adds `Private` to `exposures`, and selects private routes by the label `flareway.bhyoo.com/private-route: platform`. Shared Access objects, private networking, WARP connectors, the Direct tunnel, and the private Gateway live there. Tenant namespaces keep `platformObjects: Denied` and reach the shared Access objects through `policyRef.namespace` and `customPageRefs[].objectRef.namespace`, which `accessPolicyRefs` and `accessCustomPageRefs` permit.

The grant fields are defined in the [API reference](../reference/api.md). The Cloudflare API token and the capabilities each feature needs are covered in [Connect a Cloudflare account](../get-started/connect-cloudflare.md).

## Authorize before provisioning

For provisioning and active configuration reconciliation, Flareway evaluates grants before it reads a credential Secret or calls the Cloudflare API. A denied request never reaches Cloudflare. The affected object reports a `False` condition (`Accepted=False` and `Ready=False`) with reason `RefNotPermitted` or `UnsupportedValue`. When a namespace grant denies an operation, the condition message names the `CloudflareAccount`, namespace, and required `spec.grants[]` field (such as `spec.grants[].platformObjects: Allowed` or `spec.grants[].accessPolicyRefs: Allowed`) without exposing grant indices, non-matching grants, allowed hostnames/zones, or verified zones to tenant namespaces. When multiple grants match a namespace and none permits every requested gate, Flareway states that grants cannot be combined and reports the closest matching grant's missing fields. Invalid label selectors inside `spec.grants[]` fail closed in `authz.Evaluate` and are surfaced on `CloudflareAccount` as `GrantsValid=False` and `Ready=False` (`InvalidGrants`) without taking healthy tenants offline (`Accepted` and `CredentialsValid` remain `True` when account verification succeeds).

In Cloudflare mode, cross-namespace `HTTPRoute` attachment also requires the route's own namespace grant on `CloudflareAccount` to cover the route's hostnames and listener exposure (`Accepted=False`, reason `NotAllowedByListeners`, and excluded from listener `AttachedRoutes`), and `unprotectedHostnames` is never inherited from the `Gateway`'s namespace (`ConformanceMode: true` leaves Gateway API `AllowedRoutes` unchanged). Zone-scoped `AccessGroup` and `ZeroTrustOrganization` objects also require the grant's `zones` list to allow `spec.zone`. Cross-namespace SCIM `accessServiceToken` credential references on `AccessApplication` and `AccessStandaloneApplication` require a matching `ReferenceGrant` in the `ServiceToken`'s namespace.

Once a resource's ownership is verified (`status.ownershipVerified: true` together with its remote ownership marker or provenance), active `AccessApplication` token revocation and deletion cleanup for `CloudflareTunnel`, `AccessApplication`, `NetworkRoute`, `HostnameRoute`, `VirtualNetwork`, `WARPConnector`, and `DeviceProfile` remain permitted after a namespace grant is revoked. Unverified objects (`ownershipVerified: false`) make zero Cloudflare API calls on cleanup after grant revocation.

## Access enforcement

Attach an `AccessApplication` to a Gateway listener or `HTTPRoute`, and Flareway creates the Cloudflare Access application and its policy, reads the application's AUD tag, and verifies the Access JWT inside the cluster. Cloudflare Access checks the request at the edge. The Access JWT is then verified again at the origin: by `cloudflared` and Envoy for public hostnames, and by Envoy for private ones.

For a public protected hostname:

- `cloudflared` receives `originRequest.access` with the team name, the AUD tags, and `required: true` for each protected rule — unless `optionsPreflightBypass: true` is enabled or the team auth domain ends with `.fed.cloudflareaccess.com` (FedRAMP), in which cases Flareway omits `originRequest.access` and delegates origin JWT validation to Envoy so unauthenticated CORS `OPTIONS` preflights and FedRAMP issuers work without `cloudflared` rejections.
- Envoy runs a `jwt_authn` filter on that hostname's listener. It defines separate JWT providers for the `Cf-Access-Jwt-Assertion` header and the `CF_Authorization` cookie (so an expired cookie does not shadow a valid header token) combined with `RequiresAny`, and validates against `https://<team auth domain>/cdn-cgi/access/certs` using a `LOGICAL_DNS` cluster (`60s` idle timeout) with async fetch and retry policy. When `optionsPreflightBypass: true` is set, only requests matching all three CORS preflight headers (`:method: OPTIONS`, `Origin`, and `Access-Control-Request-Method`) bypass `jwt_authn`, and Envoy strips the 7 `Cf-Access-*` identity headers from preflight requests before forwarding. Public Cloudflare listeners configure Envoy with `use_remote_address: true`, `xff_num_trusted_hops: 1`, and `skip_xff_append: true` behind `cloudflared`, while private listeners use `use_remote_address: true`, `xff_num_trusted_hops: 0`, and `skip_xff_append: false`.

For a private (WARP) hostname, `cloudflared` has no ingress rule, so Envoy's `jwt_authn` filter is the origin check. Because Flareway private Gateway listeners accept only `HTTPS`, `AccessApplication.spec.originJWT.mode: Required` is permitted only on standard port `:443` with `AccessApplication.spec.originJWT.assumeGatewayTLSDecryption: true` confirming that Cloudflare Gateway TLS decryption is enabled; private `HTTPS` listeners on any port other than `443` (including `:80`) require `AccessApplication.spec.originJWT.mode: Disabled`. If missing on a private listener, Flareway blocks only the offending domain (`403`) rather than denying unrelated domains on the same listener, and reports the Gateway `Programmed=False` with reason `Pending`.

An initially unprovisioned protected hostname is blocked until its Access configuration is ready: while the initial AUD tag or team domain is unknown, `cloudflared` and Envoy answer that hostname with HTTP `403`. Once converged, non-security errors and edits (such as post-convergence `policyRef` typos, cosmetic `AccessCustomPage`/`SCIMConfig` failures, `IdentityProvider` CR deletion, invalid `AccessApplication.spec` edits on `accountRef`, `targetRefs`, `destinations`, `pathScope`, `originJWT`, or `optionsPreflightBypass` before forwarding acknowledgment, transient Cloudflare errors, or invalid `Gateway`/`GatewayClassConfig` edits on a live non-conformance Deployment) preserve last-known-good (LKG) forwarding—falling back to the last forwarding-acknowledged `committed` snapshot inside the AUD handoff Secret—instead of injecting `403`. You never copy an AUD tag by hand; Flareway stores it in a controller-owned Secret.

Origin verification is controlled by `AccessApplication.spec.originJWT.mode`:

- `Required` is the default. Requests without a valid Access JWT for the application's AUD are refused at the origin.
- `Disabled` is an explicit opt-out. Flareway still creates the Access application and forwards traffic once the application is ready, but the origin does not check the JWT.

Routes with no `AccessApplication` carry no JWT check. A granted hostname can serve such routes only if it is listed in `unprotectedHostnames`. In Cloudflare mode, unprotected routes (both public and private) strip any `cf-access-*` header from `RequestHeaderModifier` `set`/`add` filters, and Envoy strips the 7 Cloudflare Access identity headers (`Cf-Access-Jwt-Assertion`, `Cf-Access-Authenticated-User-Email`, `Cf-Access-Authenticated-User-Id`, `Cf-Access-Authenticated-User-Name`, `Cf-Access-Device-Posture`, `Cf-Access-Client-Id`, `Cf-Access-Client-Secret`) from incoming requests.

[Protect a route with Cloudflare Access](../get-started/protect-with-access.md) walks through a full example.

## What "fail closed" means (Security Blacklist & LKG Preservation)

Flareway uses an explicit **security blacklist (B1–B10)** for fail-closed revocation and HTTP `403` blocking, while preserving last-known-good (LKG) traffic across all non-security errors and post-convergence edits:

- **Security blacklist (fail closed: HTTP `403`, AUD Secret removal, token revocation, or remote deletion)**:
  1. **B1**: Explicit deletion (`DeletionTimestamp != nil`) or remote tunnel `status.deletedAt != nil`.
  2. **B2**: Security-boundary `CloudflareAccount.spec.grants[]` deprivation (`AccessApplication` namespace, hostnames, zones, exposures, `AccessPolicyRefs`, `AccessCustomPageRefs`, `PlatformObjects`, private-route grants, backend grants), SCIM `ServiceToken` `ReferenceGrant` or dependency `AccountRef` denials, or removing `flareway.bhyoo.com/allow-origin-jwt-disable: "true"` from an active `originJWT.mode: Disabled` application. (Non-grant cosmetic failures—such as missing, deleting, remote `404`, or duplicate-type `AccessCustomPage`/`SCIMConfig` dependencies—do not tear down active enforcement.)
  3. **B3**: Referenced `CloudflareAccount` explicitly `NotFound`.
  4. **B4**: Cross-account `AccountID` mismatch across Account, Tunnel, AUD Secret, verified attempt annotation, ProxyEndpoint checkpoint, or IdP.
  5. **B5**: Ownership tampering or hijack (`flareway-managed`/owner tag removed remotely, foreign owner markers, tampered ProxyEndpoint checkpoint, malformed `access-revocation` annotation, AUD Secret wrong owner).
  6. **B6**: Active converged Gateway's published AUD Secret removed or corrupted (scoped to Gateways already in `status.dataPlanes`; adding a new Gateway or adding a first Gateway to a Private-only/Worker-only app does not trigger B6).
  7. **B7**: Confirmed permanent deletion (`NotFound`/`Deleting` CR or remote `404`) of an `ObserveOnly`/`AdoptById` target or an already-bound `AccessPolicy` (tracked at the current generation or in `status.appliedPolicies`, including its nested `AccessGroup`/dependency rule chain) even while a newer generation is pending.
  8. **B8**: Confirmed deletion of all bound targets leaving zero targets (`NoTargetsResolved` at the current bound generation or when previously recorded `status.ancestors` are deleted while a newer generation is pending) or `TargetLoss`.
  9. **B9**: Losing hostname collision precedence, initial unprovisioned protected hostnames, or security-weakening `AccessBinding` transitions (`Required -> Disabled` or disjoint AUD replacement where `old ∩ new == ∅`).
  10. **B10**: Completing an already-persisted valid `access-revocation` latch.

`AccessApplication` policy and dependency validation uses a 2-phase full audit (`internal/faults`) so a B1–B10 security denial (such as a B2 grant denial or B7 bound-dependency deletion in any policy entry) always dominates non-security typos or pending items in earlier entries.
- **Last-known-good (LKG) preserved (zero false `403`s)**: Post-convergence `AccessApplication` spec/reference typos on a bumped generation (for example, pointing `policies[].policyRef` at a missing policy or introducing an unapplied edit to `accountRef`, `targetRefs`, `destinations`, `pathScope`, `originJWT`, or `optionsPreflightBypass`), cosmetic `AccessCustomPage`/`SCIMConfig` failures, `IdentityProvider` CR deletion in `allowedIdpRefs` or missing `IdentityProvider` SCIM Secret (never disabling remote SCIM; already-`Accepted` `ObserveOnly` SCIM directory read errors also keep `Accepted=True`), transient Cloudflare `429`/`5xx`/`520–530`/network errors (including `AccessInfrastructureTarget`, `AccessPolicy`, and `AccessGroup`), `--drift-policy=Hold` on already-converged resources, managed DNS readiness/conflict waits, and missing `GatewayClass`, non-security `ListenersNotValid`, pending private-route prerequisites, or invalid top-level `Gateway`/`GatewayClassConfig` edits on a live non-conformance dataplane preserve LKG routing (with `candidate` handoffs admitted per accepted generation and `committed` promoted only after target `CloudflareTunnel` `status.hostnames[]` report `Forwarding` at `appliedVersion == configVersion.applied` with `accessApplicationGeneration >= metadata.generation` so unacknowledged or invalid edits—including protection-domain-preserving `pathScope` or `optionsPreflightBypass` changes—fall back to the last acknowledged snapshot) and emit `Warning` Events while surfacing accurate `Accepted=False` / `Programmed=False` conditions.

| Situation | What Flareway does |
|---|---|
| The API token Secret is missing or the token is invalid | `CloudflareAccount` reports `CredentialsValid=False` and retains `status.verified` only while `spec.accountId` matches the last verified account. Already-converged `AccessApplication`s (`AccountUnavailable`), `Gateway`/`CloudflareTunnel` (`ConfigApplied=False`, reason `AccountUnavailable`), and converged private listeners hold their last-known-good Envoy and `cloudflared` rules with zero Cloudflare API calls; unprovisioned workloads, cross-account changes, security grant revocations (B2), and deletions (B1) still block fail closed (`403` / `CleanupBlocked`). |
| The token is active but zone or Zero Trust organization reads fail, or Cloudflare returns `429`/`5xx` | `CloudflareAccount` keeps `CredentialsValid=True` and `Accepted=True`, because `Accepted` reflects token verification only. `ZonesObserved` and `OrganizationObserved` report the domain metadata probes independently, and transient errors keep the previous observation and retry. While `ZonesObserved` is not `True`, new `CloudflareTunnel` managed DNS reports `DNSReady=False` (`ZonesUnavailable`) and zone-scoped Access resources wait for `ZonesObserved=True`; owned cleanup of recorded zones still proceeds. While `OrganizationObserved` is not `True`, new `AccessApplication` mutations stay fail-closed (other Access/Zero Trust kinds that do not consume `authDomain`/`teamName` stay on `Accepted`/`CredentialsValid`, plus `ZonesObserved` for `spec.zone`); eligible already-converged `AccessApplication` handoffs with a retained organization identity keep last-known-good traffic without revoking AUD Secrets or injecting `403`, and already-latched revocations or explicit deletions continue. `InvalidOrganization` clears `authDomain` and `teamName` and fails closed instead of preserving last-known-good forwarding. |
| A user edits a converged `AccessApplication` with a bad `policyRef`, missing `IdentityProvider` CR, invalid target/originJWT edit, or cosmetic failure | Flareway preserves the existing active AUD Secret (and its `committed` `CommittedAccessHandoff` snapshot) and LKG forwarding, marks `Accepted=False` (`TargetNotFound` or the dependency/validation reason), and emits a `Warning` Event instead of revoking active traffic. Only already-bound (`current-generation` or `status.appliedPolicies`) deletion (`B7`) or grant/permission denial (`B2`) revokes access. |
| A grant or reference rule denies an operation | The affected object reports it in `Accepted=False` (and `Ready=False` on Flareway CRDs) with reason `RefNotPermitted` or `UnsupportedValue`, naming the `CloudflareAccount`, namespace, and required `spec.grants[]` field. An `HTTPRoute` backend denied by a `ReferenceGrant` or the account's backend grant reports `ResolvedRefs=False`, reason `RefNotPermitted`, while its `Accepted` condition can stay `True`. |
| A remote object carries a foreign ownership marker or fails its adoption expectations | The object reports `Accepted=False`, reason `Conflict`. Flareway does not overwrite it. |
| xDS, `cloudflared`, DNS, an initial Access AUD, or a private prerequisite is not ready | The Gateway reports `Programmed=False`, reason `Pending` (or `DNSConflict` for conflicting DNS records), and the message names the missing step. Managed DNS waits do not inject `403` on forwarding listeners. |
| An existing DNS record has a foreign ownership comment | `DNSReady=False`; Flareway leaves the record alone and reports `Programmed=False` (`DNSConflict`) without blocking data-plane routing with `403`. |
| Teardown cannot finish in order | The finalizer stays and the object reports `CleanupBlocked=True`. |
| A service-token create or rotate was sent and is not yet committed | Create recovery sets `Ready=False` (`RecoveryPending`) and re-lists instead of creating a second token; ambiguous rotate failures record a `rotating` journal entry (`Ready=False`, `RotationRecoveryRequired`) so blind retries never double-rotate until recovered or acknowledged with a newer `rotation.requestedAt`; active grace periods emit `RotationDeferred` Events and requeue while keeping `Ready=True` until expiry unless `graceDuration` is `0s` or Cloudflare disabled the leaked remote token (`enabled=false`), in which case manual rotation bypasses grace deferral, rotates before re-enabling, and omits `previous_client_secret_expires_at`. |

Deleting an `AccessApplication` never makes a protected route public. The route stays blocked unless no Access application targets it and the account grant lists the hostname in `unprotectedHostnames`. While an application is being deleted, or after it stops targeting a listener, Flareway keeps a blocked entry for every hostname it protected until the revocation is acknowledged. Once `Blocked` is acknowledged (or absent from a converged tunnel for an orphaned or controller-acknowledged claim with no remaining `Forwarding` entry) and any required token revocation completes (skipped under `ObserveOnly`), Flareway records release eligibility in controller-owned `status.revocation`. A retained application whose targets produce zero route claims and zero resolved declared destinations across the application (such as an empty wildcard listener or deleted sole referenced `HTTPRoute`) or that lost its platform target object releases its hold when no `Forwarding` entry remains for that domain on the tunnel; `allowedRoutes`, configuration, policy, and grant errors keep the hold closed until fixed. Until a hold releases, nothing else serves that hostname: an attached route without Access stays blocked, and another `AccessApplication` that protects the same hostname reports `Programmed=False` with reason `Pending` and a message naming the revoked application. A public hostname is held on every public listener of the tunnel, because the edge routes a public hostname the same way whichever public listener serves it; a private hostname is held on its own listener. A held wildcard hostname also holds every hostname under it.

Token revocation and deletion cleanup need a ready `CloudflareAccount` (neither runs under `ObserveOnly`). When Flareway reaches token revocation or remote cleanup for an application and finds the account not `Accepted` with valid credentials, it reports `CleanupBlocked=True` with reason `AccountNotReady`. Any required data-plane acknowledgment is checked first, and earlier waits such as `RevocationPublisherUnavailable` keep their own reason. While it waits, it keeps the hold, the revocation latch, and its finalizer, and makes no Cloudflare API calls. When the account recovers, Flareway reconciles the application again and it continues, still subject to its remaining cleanup requirements.

Access revocation is not instant. Cloudflare propagates a revoked session to its edge in about 20 to 30 seconds. `cloudflared` and Envoy validate JWT signatures without calling Cloudflare, so a signed token stays valid at the origin until its `exp` time.

[Troubleshooting](../operations/troubleshooting.md) lists every fail-closed condition with the action that clears it.

## Credentials

- Use a scoped API token for each `CloudflareAccount`, never the Global API Key.
- Flareway never writes API tokens to status, Events, or request logs.
- Tunnel connector tokens, WARP Connector tokens, Access AUD tags, and service-token client secrets live only in Kubernetes Secrets. If `flareway-ownership-key` holds a non-empty value with an unexpected byte length, Flareway refuses to overwrite it and fails closed on signing operations until repaired.
- Credentials that Cloudflare returns only once, such as a service-token secret or a SaaS application client secret, are written to a controller-owned Secret before the object reports ready. Flareway cannot recover them from Cloudflare later, so restore a lost one from its original source or rotate it deliberately.

## xDS mTLS and certificate rotation

Envoy connects to the controller's xDS server over TLS 1.3 mutual authentication (`SessionTicketsDisabled` on the server) using a per-Gateway client certificate (`flareway-xds-<gateway>`) signed by the internal 10-year operator CA (`flareway-xds-ca`). Both the in-memory xDS server leaf and each Gateway's client leaf have 90-day lifetimes and rotate automatically at two thirds of their validity interval (day 60): reconciled Gateways schedule their next rotation deadline directly, and a leader-elected background certificate watcher rotates due client Secrets in place for authorized Flareway Gateways (and Gateways preserving an existing dataplane after invalid-parameter errors) whose existing controller-owned client Secret requires rotation or CA re-issuance. Envoy watches `/etc/flareway/xds` via file-SDS `watched_directory` to reload rotated certificates without restarting dataplane Pods. Replacing `flareway-xds-ca` itself out-of-band is a break-glass CA rotation: the controller immediately refreshes the xDS server leaf and re-issues Gateway client Secrets under the new CA, while running Envoy Pods continue serving data-plane traffic from their cached configuration and reconnect once kubelet syncs `/etc/flareway/xds`.

## `Programmed` means converged

A Gateway reports `Programmed=True` only after the tunnel is healthy, Envoy has applied the configuration in every active data-plane Pod, `cloudflared` has applied the desired tunnel configuration, and, with managed DNS, each required hostname has exactly one `state: Ready` record. A listener waiting for an unready Access application, a revocation hold, or an Access block-first transition reports `Programmed=False` with reason `Pending` while independent domains keep forwarding.

Managed DNS readiness is checked per public listener. A missing, empty, unknown, duplicate, or conflicted record keeps `Programmed=False` (with reason `DNSConflict` on conflicts or `Pending` while propagating) and prevents `DNSReady=True`, but does not inject `http_status:403` into Envoy or `cloudflared`. Healthy listeners report `Programmed=True` once DNS and the shared data plane converge, while Gateway `Programmed` stays false until all required records are ready. Security-weakening Access binding changes (`Required -> Disabled`, disjoint AUD swaps with empty overlap, or unready/unprovisioned domains) block the affected protection domain first until the blocked configuration is applied; non-weakening transitions (such as overlapping AUD additions/removals or `Disabled -> Required`) proceed directly to `Forwarding` with zero downtime. Public protected hostnames have separate domains; private hostnames sharing a route table transition together. Independent domains with unchanged bindings keep forwarding. See [Applied hostname status and Access transitions](../reference/api.md#applied-hostname-status-and-access-transitions).

Private VNet, HostnameRoute, and origin-JWT TLS-decryption prerequisites are also checked per listener. A failed prerequisite denies that listener before publication. Shared account or DeviceSettings failures deny all private listeners, except that during a transient CloudflareAccount outage an already-converged private listener keeps last-known-good forwarding when an authorized converged DeviceSettings/default object or a cached or tunnel-persisted healthy DeviceSettings observation (`CloudflareTunnel.status.observedDeviceSettings`) exists for the same account; unprovisioned private listeners and uncached accounts fail closed. Applied configuration status can advance for a snapshot containing these denied rules; Gateway and listener `Programmed` conditions report routing availability.

## Admission guardrails

Every Flareway CRD enforces schema bounds and intra-resource invariants via CRD CEL `x-kubernetes-validations`. On Kubernetes `>= 1.30`, the Helm chart installs three webhook-free `ValidatingAdmissionPolicy` guardrails by default (`admissionPolicy.enabled: true`, or apply `config/admission-policy` standalone) that CRD CEL cannot express on its own:

- **Namespace-scoped origin-JWT disable check**: Rejects `AccessApplication` `originJWT.mode: Disabled` unless `namespaceObject` carries `flareway.bhyoo.com/allow-origin-jwt-disable: "true"` (skipping deleting objects so finalizer teardown stays unblocked).
- **Cloudflare-mode `Gateway` guardrails**: By default (when `admissionPolicy.gatewayClassNames` is empty, matching `config/admission-policy`), binds `paramKind: GatewayClass` via `paramRef.selector` (`parameterNotFoundAction: Allow`) to `GatewayClass` objects labeled `flareway.bhyoo.com/admission-policy: enabled` whose `spec.controllerName` is Flareway's `flareway.bhyoo.com/gateway-controller` (automatically labeled when Helm creates a non-conformance class with `gatewayClass.create=true` and `conformanceMode=false`, and omitted when `conformanceMode=true`); setting explicit `admissionPolicy.gatewayClassNames` switches to an explicit `matchConditions` allowlist without `paramRef`. In both modes, conformance and foreign controllers stay untouched; rejects unsupported top-level `Gateway` fields, invalid listener protocols or empty hostnames, and pod-internal reserved ports (`2000`, `8181`, `18000`, `18053`, `19000`, `19001`).
- **Post-convergence identity immutability**: Rejects `UPDATE` edits that change `CloudflareAccount.spec.accountId` after verification, `spec.accountRef`/`spec.zone` after remote IDs converge, or `CloudflareTunnel.spec.configuration.mode` to `Direct` while `status.gatewayUid` is bound.

Cross-object security checks (`CloudflareAccount.spec.grants[]`, `ReferenceGrant`s, DNS conflicts, and cross-resource hostname collisions) cannot be expressed without cluster lookups and remain controller-enforced.

## Controller RBAC and tenant duties

The Helm chart grants the controller access to:

- Gateway API resources, their status subresources, and `Gateway` finalizers;
- Flareway CRDs, their status, and finalizers;
- Secrets for Cloudflare credentials, tunnel tokens, xDS certificates, Access AUDs, listener certificates, and service tokens;
- Deployments, Services, ConfigMaps, PodDisruptionBudgets, NetworkPolicies, Pods, EndpointSlices, Namespaces, Events, and leader-election Leases.

The controller's ServiceAccount lives in the operator namespace (`flareway-system` by default, or the configured `--operator-namespace` / Helm release namespace), and a ClusterRoleBinding gives it cluster-wide permissions because `GatewayClass`, `GatewayClassConfig`, `CloudflareAccount`, namespace grants, cross-namespace backend checks, and Gateway API watches all cross namespace boundaries. Do not bind the controller's ClusterRole to tenant users.

Split tenant RBAC by duty:

- Application teams manage `Gateway` and `HTTPRoute` in their own namespaces.
- Security teams manage `AccessApplication` and namespaced Access references.
- Platform teams own `CloudflareAccount`, its grants, account-wide settings, and shared private-network resources.
- Only Secret administrators read credential, AUD, tunnel-token, and service-token Secrets.

[Ownership, adoption, and teardown](ownership-and-adoption.md) covers how Flareway claims and releases Cloudflare objects. To report a vulnerability, follow the [security policy](../SECURITY.md).
