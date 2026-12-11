# Flareway API reference

This page covers every Kind in `flareway.bhyoo.com/v1alpha1`, such as `CloudflareTunnel` and `AccessApplication`. The generated CRDs remain authoritative.

The CRDs in `config/crd/bases/` define validation, defaults, limits, and status schemas.

## Conventions

- Enum values use the spelling defined by the CRD schema. Lifecycle and discriminator enums are generally PascalCase; `ZeroTrustGatewayPolicy`, `ZeroTrustList`, and some device-profile fields retain Cloudflare's wire-native spelling.
- Resources that call Cloudflare require `spec.accountRef.name`.
- `managementPolicy` is `Managed` or `ObserveOnly`.
- `adoption.mode` is `None` or `AdoptById`. `AdoptById` requires an `externalRef`; matching a remote name is never enough.
- `deletionPolicy` is `Delete` or `Orphan` (`DeviceSettings` and `ZeroTrustOrganization` singletons permit only `Orphan`).
- A namespaced object reference contains `name` and an optional `namespace`; an omitted namespace means the referencing object's namespace.
- Secret values are accepted only through Secret references or written to controller-owned Secrets. Status never contains API tokens, client secrets, passwords, bearer tokens, Tunnel tokens, WARP Connector tokens, or Access AUDs.

## Shipped resource catalog

Kinds by area:

| Area | Kinds |
|---|---|
| Gateway and account | `GatewayClassConfig`, `CloudflareAccount`, `CloudflareTunnel` |
| Access applications | `AccessApplication`, `AccessStandaloneApplication` |
| Access dependencies | `AccessPolicy`, `AccessGroup`, `IdentityProvider`, `AccessCustomPage`, `DevicePostureRule`, `DevicePostureIntegration`, `AccessInfrastructureTarget`, `ServiceToken` |
| Private network | `VirtualNetwork`, `NetworkRoute`, `HostnameRoute`, `WARPConnector` |
| Device and organization | `DeviceProfile`, `DeviceSettings`, `ZeroTrustOrganization`, `ZeroTrustGatewayPolicy`, `ZeroTrustList` |

## Version compatibility

| Flareway version | Gateway API Standard CRDs | Kubernetes API / client-go | Envoy data plane | cloudflared connector |
|---|---|---|---|---|
| `v0.4.0` - `v0.7.1` | v1.7.0 (backward-compatible with v1.6.x) | v1.37 (client-go v0.37.1) | `distroless-v1.40.0` | `2026.10.2` |
| `v0.3.3` | v1.6.3 | v1.37 (client-go v0.37.1) | `distroless-v1.39.3` | `2026.10.0` |
| `v0.1.0` - `v0.3.1` | v1.6.2 | v1.37 (client-go v0.37.0) | `distroless-v1.39.0` | `2026.9.0` |

A Flareway controller built for Gateway API v1.7.0 remains backward-compatible with clusters running Gateway API v1.6.x Standard CRDs for all v1.6.x resources and fields. Gateway API v1.7.0 Standard CRD features such as `HTTPRoute.spec.rules[].retry` require the v1.7.0 CRDs installed on the cluster. The Helm chart enforces `kubeVersion: ">= 1.30.0-0"` for default `ValidatingAdmissionPolicy` guardrails and native sidecar `initContainers` in Cloudflare-mode data-plane Pods.

## Gateway class configuration

`GatewayClassConfig` is cluster-scoped and is referenced by a Gateway API `GatewayClass.parametersRef`. `spec.accountRef` is required in Cloudflare mode and must be omitted when `conformanceMode: true`.

The resource owns class defaults for the cloudflared `connector`, Envoy `proxy`, private-DNS sidecar, managed or external DNS, origin JWT mode, the Gateway-safe `originRequest` subset, and dataplane pod `scheduling`. Conformance mode instead selects the direct data-plane Service type and performs no Cloudflare account operations.

### Dataplane pod scheduling

`spec.scheduling` places the dataplane pods of every Gateway in the class. It is class-level only: `CloudflareTunnel` has no scheduling override, so per-Gateway placement requires a separate `GatewayClass` and `GatewayClassConfig`.

| Field | Effect |
|---|---|
| `nodeSelector` | Copied verbatim to the pod spec; at most 64 entries. |
| `tolerations` | Copied verbatim; at most 16 entries. |
| `affinity` | Copied verbatim except for the default pod anti-affinity below. |
| `topologySpreadConstraints` | Copied verbatim; at most 8 entries, deduplicated on (`topologyKey`, `whenUnsatisfiable`). |

Unless `affinity.podAntiAffinity` is set, Flareway adds one soft anti-affinity term so replicas prefer distinct nodes:

```yaml
podAntiAffinity:
  preferredDuringSchedulingIgnoredDuringExecution:
    - weight: 100
      podAffinityTerm:
        topologyKey: kubernetes.io/hostname
        labelSelector:
          matchLabels:
            app.kubernetes.io/name: flareway-gateway
            flareway.bhyoo.com/gateway: <namespaced-gateway-label>
        matchLabelKeys: [pod-template-hash]
```

`<namespaced-gateway-label>` is `<namespace>--<gateway-name>` when it fits within 63 characters with no separator ambiguity, or a deterministic hash-suffixed DNS label up to 63 characters otherwise.

`matchLabelKeys` narrows the term to the current ReplicaSet revision, so a rollout surge pod is not repelled by the previous revision's pods. A user-supplied `podAntiAffinity` replaces the default entirely — it is not merged. Setting `affinity.podAntiAffinity: {}` opts out of the default; `affinity: {}`, `affinity: null`, and `podAntiAffinity: null` do not opt out. Flareway adds no default `topologySpreadConstraints`: any pod-level entry disables the scheduler's cluster default constraints, so the field stays absent unless configured.

Soft rules (`preferredDuringScheduling…`, `ScheduleAnyway`) are best effort: they are evaluated only at scheduling time, never make a node infeasible, and are not rebalanced afterwards. Spread improves resilience within the selected topology domain; it is not a guarantee against simultaneous failures inside or outside that domain. Hard rules (`requiredDuringScheduling…`, `DoNotSchedule`) can stall a rollout: the dataplane Deployment uses `maxUnavailable: 0`, so when no node qualifies the surge pod stays `Pending` and the rollout cannot converge. On large clusters, inter-pod affinity scoring adds scheduler work proportional to pods per node; `affinity.podAntiAffinity: {}` opts out where scheduling latency matters more than spread.

The CRD validates toleration operator/effect combinations, `tolerationSeconds` requiring `NoExecute`, `maxSkew > 0`, `whenUnsatisfiable` (`DoNotSchedule` or `ScheduleAnyway`), `minDomains` requiring `DoNotSchedule`, `nodeAffinityPolicy`/`nodeTaintsPolicy` values, `matchLabelKeys` requiring a `labelSelector` without `matchLabels` overlap, at least one `nodeSelectorTerm` in required node affinity, preferred-term weights in 1–100, and non-empty pod affinity `topologyKey`s. Two intentional divergences from the Pod API: `Lt`/`Gt` toleration operators are rejected, and `whenUnsatisfiable` is required even though the Pod API defaults it to `DoNotSchedule`.

Label syntax (nodeSelector keys and values, toleration keys and values, selector internals), `namespaces` format, node selector requirement operator/value cardinality, and pod affinity `topologyKey` syntax are deferred to Deployment admission — the CRD can accept a spec that the dataplane Deployment then rejects. An `Invalid`, `Forbidden`, or `BadRequest` rejection of a Gateway-owned dataplane mutation sets Gateway and listener `Programmed=False` with reason `Invalid` and emits a `DataplaneApplyRejected` Warning Event identifying the object and rejection category. Identical retries do not repeat the Event. The controller keeps retrying without tearing down existing workloads; transient errors and observation failures do not trigger this rejection status. After the configuration is corrected, the normal programming gates must converge before `Programmed=True` is restored.

### Dataplane disruption budget

Flareway owns one PodDisruptionBudget per Gateway dataplane, derived from the effective connector `replicas` (class default 2; a Gateway-mode `CloudflareTunnel.spec.connector.replicas` overrides it per Gateway). The controller updates the same PDB in place when `replicas` changes; the object is not recreated.

- `replicas` of 2 or more: `minAvailable: 1` with `unhealthyPodEvictionPolicy` unset, keeping the default `IfHealthyBudget`. Voluntary eviction keeps at least one dataplane Pod available. The budget stays `minAvailable`-based; it does not switch to `maxUnavailable`.
- `replicas: 1`: `minAvailable: 0` with `unhealthyPodEvictionPolicy: AlwaysAllow`. A singleton has no redundant Pod to keep available, so the budget permits voluntary eviction of the only Pod — healthy or NotReady — instead of the PDB blocking the drain. Evicting it takes the data plane down; that downtime is unavoidable at one replica.

Replica transitions converge rather than switch atomically: the Deployment and PDB updates apply sequentially and `status.disruptionsAllowed` is recomputed asynchronously, so the previous eviction behavior can persist briefly. Scaling the Deployment to zero is unaffected — the ReplicaSet controller terminates Pods directly without the Eviction API.

## Scope and authorization

`CloudflareAccount` is cluster-scoped and defines the credential and tenant boundary:

```yaml
apiVersion: flareway.bhyoo.com/v1alpha1
kind: CloudflareAccount
metadata:
  name: production
spec:
  accountId: "0123456789abcdef0123456789abcdef"
  credentials:
    apiTokenSecretRef:
      name: cloudflare-api
      namespace: flareway-system
      key: token
  grants:
    - namespaceSelector:
        matchLabels:
          flareway.bhyoo.com/tenant: payments
      hostnames: ["*.example.com"]
      zones: ["example.com"]
      exposures: [Public, Private]
      unprotectedHostnames: ["health.example.com"]
      accessPolicyRefs: Allowed
      accessCustomPageRefs: Allowed
      devicePostureIntegrationRefs: Allowed
      accessStandaloneApplicationRefs: Allowed
      privateRoutes:
        networkRouteSelector: {}
        hostnameRouteSelector: {}
      backends:
        namespaces: Same
        kinds: [Service]
      platformObjects: Denied
    - namespaceSelector:
        matchLabels:
          kubernetes.io/metadata.name: flareway-platform
      hostnames: ["app.example.com", "ssh.example.com"]
      zones: ["example.com"]
      exposures: [Public, Private]
      unprotectedHostnames: ["app.example.com", "ssh.example.com"]
      privateRoutes:
        networkRouteSelector: {}
        hostnameRouteSelector: {}
      platformObjects: Allowed
```

For provisioning and active configuration reconciliation, a matching grant is required before a controller reads a referenced Secret or calls Cloudflare; once ownership is verified, active Access token revocation and deletion cleanup for owned resources remain permitted if the grant is later revoked. Grants independently authorize hostname, DNS zone, listener exposure, reusable policy references, custom pages, posture integrations, standalone applications, private routes, platform objects, and Kubernetes backends. When a grant check denies an operation, the `RefNotPermitted` or `UnsupportedValue` message names the `CloudflareAccount`, namespace, and required `spec.grants[]` field (and selects the closest matching grant when multiple grants match and fail, stating that grants cannot be combined). `CloudflareAccount` carries the `flareway.bhyoo.com/cloudflareaccount` finalizer so deletion waits with `CleanupBlocked=True` (`Referenced`) while any dependent resource still references it (keeping `Accepted`, `CredentialsValid`, and verified credentials intact during teardown), and reports `GrantsValid` (`True`/`Valid` or `False`/`InvalidGrants` for malformed label selectors) and `Ready` (`True` only when `Accepted`, `CredentialsValid`, and `GrantsValid` are `True`), keeping `Accepted` and `CredentialsValid` `True` when account verification succeeds so healthy tenants stay unaffected by a typo in another grant.

`CloudflareAccount` conditions:

| Condition | Meaning |
|---|---|
| `CredentialsValid` | The token Secret resolves and Cloudflare token verification succeeds. |
| `Accepted` | Token verification succeeded; independent of zone and organization reads. |
| `GrantsValid` | Every `spec.grants[]` selector parses. |
| `Ready` | `Accepted`, `CredentialsValid`, and `GrantsValid` are `True`. |
| `ZonesObserved` | `True`/`Listed` after a zone listing; `False` with `PermissionDenied`, `NotFound`, or `CloudflareAPIError`; `Unknown`/`TransientError` before the first successful read. While the condition is absent (legacy status written before upgrade), the existing zone list is used for as long as the condition stays absent (repeated transient errors can keep it absent). Once `ZonesObserved` is written, only a current `True` observation permits new managed DNS and zone-scoped Access writes; otherwise `CloudflareTunnel` managed DNS reports `DNSReady=False`/`ZonesUnavailable`, and zone-scoped Access resources wait with their own `Accepted` reason (`RefNotPermitted`, `Pending`, or `Invalid`, depending on kind). Zones retained in `status.verified.zones` from an earlier listing, or carried over in status written by an older release, serve as checkpoints for owned cleanup and teardown of recorded scopes, not as authorization for new writes. |
| `OrganizationObserved` | `True`/`Observed` after a Zero Trust organization read; `False` with `PermissionDenied`, `NotFound`, `InvalidOrganization`, or `CloudflareAPIError`; `Unknown` with `TransientError` or `ControllersDisabled` (Access and organization controllers both disabled). While the condition is absent (legacy status written before upgrade), `AccessApplication` falls back to the retained verified identity; once written, new `AccessApplication` mutations require a current `True` (other Access/Zero Trust kinds that do not read `authDomain`/`teamName`—`AccessGroup`, `AccessStandaloneApplication`, `ServiceToken`, `ZeroTrustOrganization`—continue gating on `Accepted`/`CredentialsValid`, plus `ZonesObserved` when `spec.zone` is set). While it is `False` or `Unknown` with a retained organization identity, eligible `AccessApplication` handoffs (committed handoffs, legacy handoffs without a candidate, and candidates already forwarding for the live spec generation and canonical binding at the tunnel's applied config version) keep last-known-good forwarding. `InvalidOrganization` clears `authDomain` and `teamName`, so Access-protected routes fail closed; existing remote applications are not revoked. |

Access applications and service tokens use the account endpoint when `spec.zone` is omitted. When `zone` is present, Flareway resolves its exact DNS name through `CloudflareAccount.status.verified.zones`; users do not place a zone ID in this field. Successful verification also records `status.verified.accountId` and `status.verified.secretResourceVersion`; if control-plane verification later fails for the same `spec.accountId`, Flareway retains `status.verified` (except that `OrganizationObserved=False`/`InvalidOrganization` clears `authDomain` and `teamName`) so already-converged Access guards keep working, while clearing it when `spec.accountId` changes or before initial verification succeeds. Legacy account status without `status.verified.accountId` holds only non-Gateway LKG state while `Accepted.observedGeneration` matches `metadata.generation`; during any account outage, Gateway and `AccessApplication` require every retained AUD handoff Secret's `accountId` to equal `CloudflareAccount.spec.accountId`. Unverified API token Secret rotations or unverified `spec.accountId` changes stop per-account drift sweepers until the updated credentials or account verify.

Changing `spec.zone` on a managed `AccessApplication` (including tag-capable types and `Bypass` children, as well as `ProxyEndpoint`) keeps its existing Cloudflare applications bound in the scope where they live (`status.zoneId`, or account scope when empty after convergence): the object reports an ownership conflict until you restore `spec.zone`, or you delete the object, which revokes tokens and removes (or orphans under `deletionPolicy: Orphan`) the parent and any `Bypass` children from the recorded scope through normal teardown. If no owned parent or `Bypass` child remains in the recorded scope, Flareway creates the application in the new scope. Deleting a managed, ownership-verified `AccessStandaloneApplication`, `AccessGroup`, or `ServiceToken` with `deletionPolicy: Delete` after changing `spec.zone` also targets the recorded `status.zoneId` scope (or account scope when `status.zoneId` is empty) rather than the edited `spec.zone`; all three fail closed if a non-empty `status.zoneId` is no longer verified in the selected `CloudflareAccount.status.verified.zones`, while `AccessStandaloneApplication` and `ServiceToken` also authorize the grant for that verified zone name and `AccessGroup` authorizes `platformObjects`. For `AccessGroup` and `ServiceToken`, a populated `status.appliedAccountId` must also match the selected `CloudflareAccount` before credential lookup; where the original account binding is unrecorded (`status.appliedAccountId` absent, or no HMAC-authenticated delete binding under `flareway-ownership-key` on `AccessStandaloneApplication`) on an account-scoped resource whose `spec.zone` is non-empty, teardown establishes an exact remote-ID match and persists the authenticated binding with an optimistic lock before mutating Cloudflare (so forged annotations are ignored, concurrent policy edits force a fresh reconcile, and retries after a finalizer-patch failure can complete) while keeping the finalizer on an ambiguous `404`. Changing `spec.accountRef` to a different Cloudflare account is also an ownership conflict, because Flareway cannot reach the application in the previous account. Restore `accountRef` to manage or delete it.

## Access applications

Cloudflare application types are split by Kubernetes ownership model.

| Kind | `spec.type` values |
|---|---|
| `AccessApplication` | `SelfHosted`, `SSH`, `VNC`, `RDP`, `MCP`, `ProxyEndpoint` |
| `AccessStandaloneApplication` | `SaaS`, `Bookmark`, `Infrastructure`, `AppLauncher`, `WARP`, `BISO`, `DashSSO`, `MCPPortal` |

Both Kinds require `accountRef`, immutable `type`, and exactly one variant matching the type.

### `AccessApplication`

`AccessApplication` is a GEP-713 Direct policy attached to Gateway API targets.

```yaml
apiVersion: flareway.bhyoo.com/v1alpha1
kind: AccessApplication
metadata:
  name: admin
  namespace: payments
spec:
  accountRef: {name: production}
  zone: example.com
  type: SelfHosted
  selfHosted: {}
  targetRefs:
    - group: gateway.networking.k8s.io
      kind: HTTPRoute
      name: admin
      sectionName: admin-rule
  pathScope:
    type: PathPrefix
    value: /admin
  application:
    name: payments-admin
    sessionDuration: 8h
    allowAuthenticateViaWarp: true
    autoRedirectToIdentity: true
    allowedIdpRefs:
      - externalId: "00000000-0000-0000-0000-000000000001"
    customPageRefs:
      - objectRef:
          name: access-denied
          namespace: flareway-platform
    serviceAuth401Redirect: true
  policies:
    - policyRef:
        name: employees
        namespace: flareway-platform
  originJWT:
    mode: Required
    audienceScope: Application
  bypass:
    children:
      - hostname: admin.example.com
        path: /admin/healthz
        externalRef: {applicationId: "existing-child-id"}
        adoption:
          mode: AdoptById
          expect: {name: existing-health-bypass}
        deletionPolicy: Orphan
  managementPolicy: Managed
  deletionPolicy: Delete
```

#### Targets and `pathScope`

`targetRefs[]` accepts same-namespace `gateway.networking.k8s.io` `Gateway` and `HTTPRoute` objects. `sectionName` selects a Gateway listener or named HTTPRoute rule. Public destinations are always compiled from these targets; the deprecated Cloudflare `self_hosted_domains` field is not exposed.

`pathScope` requires at least one target. On public listeners, it narrows the target-derived hostname to an `Exact` or `PathPrefix` path; omitted `type` defaults to `PathPrefix`. It creates a more-specific protection domain that consumes routes strictly contained inside its scope and shadows broader routes without changing their backend behavior. Private HTTPS listeners do not support per-path Access (`pathScope` or partial-host rule splits) or multiple `AccessApplication`s on the same hostname; use separate hostnames instead.

`ProxyEndpoint` requires target references and does not accept direct destinations. Other attached application types require targets, destinations, or both.

#### Additional destinations

`destinations[]` is a discriminated union. Each item requires `type` and exactly one matching member.

| `type` | Matching member | Fields |
|---|---|---|
| `Private` | `private` | exactly one of `networkRouteRef` or `hostnameRouteRef`; optional `cidr`, `portRange`, `l4Protocol: TCP|UDP` |
| `ViaMCPServerPortal` | `viaMcpServerPortal` | `mcpServerId` |
| `Worker` | `worker` | `workerId` |
| `PreviewWorker` | `previewWorker` | `workerId` |
| `AllWorkers` | `allWorkers` | `{}` |
| `AllPreviewWorkers` | `allPreviewWorkers` | `{}` |

```yaml
spec:
  destinations:
    - type: Private
      private:
        networkRouteRef: {name: payments-cidr}
        cidr: 10.40.8.12/32
        portRange: "5432"
        l4Protocol: TCP
    - type: Worker
      worker: {workerId: "worker-id"}
```

The referenced route must cover the private destination. `networkRouteRef` and `hostnameRouteRef` name a route in the application's own namespace. The matching account grant must authorize the application namespace for that route kind and labels. The route's `allowedNamespaces` is evaluated against that same namespace: `Same` and `All` always admit it, and `Selector` admits it only when the namespace labels match.

#### Attached variants

- `SelfHosted`, `SSH`, `VNC`, and `MCP` use marker objects.
- `RDP` requires `rdp.targetCriteria[]`; every criterion uses `protocol: RDP` with `port` and non-empty `targetAttributes`.
- `ProxyEndpoint` uses `proxyEndpoint: {}` and target references only.

`AccessApplication` also derives a `Ready` condition (`True` when `Accepted=True`, `Programmed=True`, and `CleanupBlocked!=True`; otherwise `False` carrying the blocking condition's reason and message) for `kstatus` and `kubectl get`, while `status.ancestors[].conditions` keeps the three GEP-713 conditions (`Accepted`, `Programmed`, `OriginJWTEnforced`). When a referenced `AccessPolicy` (`policies[].policyRef` or `bypass.children[].policyRef`), `IdentityProvider` (`application.allowedIdpRefs` or `application.scimConfig.idpRef`), or `AccessCustomPage` (`application.customPageRefs`) is rejected with `Accepted=False` and has not converged a remote ID, `AccessApplication` surfaces that dependency's underlying `Accepted` reason and message. When `AccessPolicy` or `AccessGroup` references an unaccepted `AccessGroup`, `IdentityProvider`, `ServiceToken`, or `DevicePostureRule`, it keeps `Accepted` reason `RefNotPermitted` and embeds the dependency's `Accepted` reason and message in its status message. Missing Cloudflare `ExternalID`/`ExternalRef` references and `ObserveOnly` 0-match targets report `TargetNotFound` and poll every `30s` without error backoff, terminal or watch-driven dependency errors stop error-backoff thrashing, and transient Kubernetes or Cloudflare API lookup errors retry while preserving previously converged `Accepted=True` LKG state (`AccessApplication` likewise preserves LKG enforcement across non-security transient dependency lookups).

#### Origin JWT audience scope

`originJWT.mode` is `Required` by default; `Disabled` requires platform authorization. `audienceScope` defaults to `Application`:

- `Application` accepts only this application's AUD.
- `Hostname` accepts every ready application AUD for the compiled hostname and requires `mode: Required`.

Private Gateway listeners accept only `HTTPS`, so `originJWT.mode: Required` is permitted only on standard port `:443` with `assumeGatewayTLSDecryption: true` recording the platform's assertion that Cloudflare Gateway TLS decryption is active; private `HTTPS` listeners on any port other than `443` (including `:80`) must set `originJWT.mode: Disabled`. Without either prerequisite, Flareway blocks only the offending domain rather than denying unrelated domains on that listener.

#### Explicit bypass-child adoption

Flareway creates more-specific self-hosted child applications for public paths carved out below a protected parent. `status.bypassApplications[]` records each child and whether it was `Created`, `Recovered`, or `Adopted`.

To adopt a child, declare its normalized `hostname` and `path`, `externalRef.applicationId`, `adoption.mode: AdoptById`, and expected attributes. An `ObserveOnly` parent requires an external reference for every child. This preserves existing child IDs and AUDs during migration.

### Shared application settings

The `application` block is shared by attached and standalone applications. It covers:

- `name`, `sessionDuration`, `allowAuthenticateViaWarp`, `allowIframe`, `skipInterstitial`;
- `autoRedirectToIdentity`, `allowedIdpRefs`, `appLauncherVisible`;
- `serviceAuth401Redirect`, binding/HTTP-only/SameSite/path cookie settings;
- `optionsPreflightBypass` or `corsHeaders`;
- `readServiceTokensFromHeader`, custom deny message and URLs;
- `customPageRefs`, `eagerRedirectCookieSetting`, `logoUrl`;
- application MFA and OAuth authorization-server settings;
- outbound `scimConfig`;
- `useClientlessIsolationAppLauncherUrl` and user `tags`.

`AccessStandaloneApplication` type `WARP` is the exception: `application.name` is unsupported because Cloudflare owns the enrollment application's name. To adopt an existing enrollment, identify it with `externalRef.applicationId`, `adoption.mode: AdoptById`, and a non-empty `adoption.expect.name`.

`optionsPreflightBypass: true` and `corsHeaders` cannot be set together. `autoRedirectToIdentity: true` requires exactly one `allowedIdpRef`.

SCIM authentication is one of `HTTPBasic`, `OAuthBearerToken`, `OAuth2`, `AccessServiceToken`, or an ordered `multiple` list. Passwords, bearer tokens, and OAuth client secrets are Secret key references. `AccessServiceToken` refers to a managed `ServiceToken`. `scimConfig` also exposes `idpRef`, `remoteUri`, `deactivateOnDelete`, `enabled`, and ordered mappings with `schema`, `enabled`, `filter`, create/update/delete operations, `Strict|Passthrough`, and `transformJsonata`.

### `AccessStandaloneApplication`

Standalone applications use the same lifecycle, application settings, policy references, account/zone scope, and adoption model without Gateway targets.

```yaml
apiVersion: flareway.bhyoo.com/v1alpha1
kind: AccessStandaloneApplication
metadata:
  name: device-enrollment
  namespace: flareway-platform
spec:
  accountRef: {name: production}
  type: WARP
  application: {}
  warp: {}
  policies:
    - policyRef: {name: managed-devices}
  managementPolicy: Managed
  deletionPolicy: Orphan
```

Variant fields:

| `type` | Variant contract |
|---|---|
| `SaaS` | `saas.authType: OIDC|SAML` and matching `oidc` or `saml` config; auth type is immutable |
| `Bookmark` | `bookmark.url`, optional `logoUrl` |
| `Infrastructure` | SSH `targetCriteria`, optional MFA, and inline `Allow` policies with SSH connection rules |
| `AppLauncher` | colors, logo, landing-page design, footer links, login-page behavior |
| `WARP` | `warp: {}` device-enrollment application |
| `BISO` | `biso: {}` Browser Isolation permissions application |
| `DashSSO` | `dashSso.domain` |
| `MCPPortal` | `mcpPortal.domain` and typed `destinations[]` |

SaaS OIDC supports grant types `AuthorizationCode`, `AuthorizationCodeWithPKCE`, `RefreshTokens`, `Hybrid`, and `Implicit`; scopes are `OpenID`, `Groups`, `Email`, and `Profile`. SaaS SAML supports typed NameID and attribute formats. A create-only SaaS client secret is written to a controller-owned Secret referenced by `status.saas.clientSecretRef` and is never copied into status. Outbound SCIM credential digests are persisted in controller-owned `status.appliedScimCredentialDigest` (never user annotations), so Secret rotations apply cleanly without violating `--drift-policy=Hold`.

## Access dependencies

### Policies and groups

`AccessPolicy.decision` is `Allow`, `Deny`, `NonIdentity`, or `Bypass`. `include` is required; `require` and `exclude` are optional. `AccessGroup` uses the same complete typed rule union and may nest groups through a group reference. Both persist `status.createAttemptName` and `status.createAttemptAccountId` before `POST` so uncheckpointed duplicate names are blocked as `Conflict`, and preserve `Accepted=True` LKG when dependency rule lookups hit `CloudflareError`.

Policy attachments select either a managed `policyRef` or `externalRef.policyId`. Slice order defines remote precedence.

### Identity providers

`IdentityProvider.type` values are `OneTimePIN`, `AzureAD`, `SAML`, `Centrify`, `Facebook`, `GitHub`, `GoogleApps`, `Google`, `LinkedIn`, `OIDC`, `Okta`, `OneLogin`, `PingOne`, `Yandex`, and `Cloudflare`.

Provider credentials use `config.clientSecretRef`. `scimConfig` can enable directory synchronization, configure identity-update and deprovision behavior, and reference the controller-owned SCIM Secret. A missing `scimConfig.secretRef` Secret fails locally without disabling remote SCIM on Cloudflare, and `ObserveOnly` providers that already converged with `Accepted=True` (except remote `404`) preserve `Accepted=True` on SCIM directory read errors while reporting `Ready=False` (fresh unaccepted observers report `Pending`). Status may contain bounded users, groups, and public SAML certificates, but never credentials.

`scimConfig.secretRef` becomes immutable after it is set. Flareway reserves that Secret before enabling SCIM and uses an ownership-bound journal to recover ambiguous Cloudflare create responses without creating a second provider. To move the credential, replace the `IdentityProvider` through an explicit migration instead of changing the reference in place.

### Service tokens

```yaml
apiVersion: flareway.bhyoo.com/v1alpha1
kind: ServiceToken
metadata:
  name: deployment-client
  namespace: flareway-platform
spec:
  accountRef: {name: production}
  name: deployment-client
  enabled: true
  duration: 8760h
  secretRef: {name: deployment-client}
  rotation:
    mode: Manual
    graceDuration: 24h
  deletionPolicy: Delete
```

The Secret uses `CF-Access-Client-Id` and `CF-Access-Client-Secret`. During a grace period it can also contain `CF-Access-Client-Id-Previous` and `CF-Access-Client-Secret-Previous`, with the previous credential expiration stored in the Secret annotation `flareway.bhyoo.com/previous-client-secret-expires-at`. `rotation.requestedAt` requests a manual rotation; while that Secret annotation is in the future and `graceDuration` is positive, rotation is deferred (emitting a `RotationDeferred` Event while keeping `Ready=True`) and requeues until expiry unless `graceDuration` is `0s` (which immediately expires any previous credential in Cloudflare) or Cloudflare has disabled the remote token (`enabled: false`), which triggers an immediate emergency rotation ahead of `UpdateServiceToken`, omits `previous_client_secret_expires_at`, and removes previous credentials from the Secret. Before calling the Cloudflare rotate API, Flareway writes an uncached `rotating` journal Secret (`rotationRequestedAt` / `tokenId`) so an ambiguous remote failure halts automatic double-rotation (`RotationRecoveryRequired`) until resolved, while an already-committed controller-owned target Secret (`metav1.IsControlledBy` and `flareway.bhyoo.com/rotation-requested-at` at or after `spec.rotation.requestedAt`) recovers cleanly. `OnExpiry` refresh is account-scoped.

### Custom pages

`AccessCustomPage.type` is `IdentityDenied`, `Forbidden`, `Login`, or `Interstitial`. `html` contains the HTML/Liquid template; `contractVersion` selects Cloudflare's sanitized template contract (when omitted, Flareway treats Cloudflare's default `1` as converged).

### Device posture integrations

`DevicePostureIntegration.type` is `WorkspaceOne`, `CrowdstrikeS2S`, `Uptycs`, `Intune`, `Kolide`, `TaniumS2S`, `SentinelOneS2S`, or `CustomS2S`. Provider-specific URLs and IDs are plain fields; keys and client credentials use Secret key references. `ObserveOnly` integrations are exempt from the Managed type-specific `config` and `interval` schema checks so external integrations can be observed without supplying placeholder credentials.

### Device posture rules

`DevicePostureRule` owns one reusable posture check. `type` selects the typed `input` contract for file, application, WARP, firewall, OS, certificate, antivirus, serial-number, domain-joined, and supported integration-backed checks. Integration-backed types require `input.integrationRef`; `Firewall`, `CustomS2S`, and `ClientCertificateV2` enforce their type-specific required fields in the CRD schema. The resource also exposes platform matches, scheduling, expiration, explicit adoption, and deletion policy.

### Infrastructure targets

`AccessInfrastructureTarget` registers a hostname with IPv4, IPv6, or both. Each address chooses a namespaced `virtualNetworkRef` or an external `virtualNetworkId`, not both. Transient Cloudflare errors on an already-converged (`Accepted=True`) target preserve `Accepted=True` while reporting `Ready=False` (`CloudflareError`).

## Device enrollment settings

### `DeviceProfile`

`DeviceProfile` is the aggregate writer for one Cloudflare device profile. `profile.kind` is `Default` or `Custom`; custom profiles require `match`, `precedence`, and `fields.name`, while the default profile cannot use `externalRef`, adoption, or custom-profile-only fields (`lanAllowMinutes`, `lanAllowSubnetSize`). `splitTunnel.mode` is `Include` or `Exclude` and owns the complete static list plus selected `NetworkRoute`, `HostnameRoute`, private-hostname-range, and public `AccessApplication` sources. Switching between `Include` and `Exclude` replaces the new active list atomically without pre-clearing the inactive list to an empty array. The same resource owns fallback domains, DNS search suffixes, service mode, tunnel protocol, virtual-network access, and the remaining mutable profile fields.

### `DeviceSettings`

`DeviceSettings` is a namespaced account singleton and must be named `default`. It manages Gateway proxy, UDP proxy, root-certificate installation, Zero Trust virtual IP, and disable-duration settings, and records `status.appliedGeneration` and `status.appliedAccountId` when converged. Its default `managementPolicy` is `ObserveOnly`; status reports observed values and the exact non-secret changes Managed mode would apply. Cloudflare exposes no device-settings delete operation, so `deletionPolicy` is always `Orphan`.

## Tunnel configuration

### Gateway mode

`CloudflareTunnel.spec.configuration.mode` defaults to `Gateway`. The Gateway controller owns the complete Cloudflare configuration and may use these Gateway-mode overrides:

- `connector`: image, replicas, `Auto|QUIC|HTTP2`, grace period (Cloudflare-mode Pod `terminationGracePeriodSeconds` scales dynamically as `max(90, ceil(gracePeriod) + 45s)`), resources;
- `proxy`: image, resources, stream idle timeout, concurrency;
- `privateDNS`: image and resources;
- `originRequest`: `connectTimeout`, `keepAliveTimeout`, `tcpKeepAlive`, `keepAliveConnections`, `noHappyEyeballs`, `disableChunkedEncoding`, and `http2Origin`, the subset valid for a loopback Envoy origin; `connectTimeout`, `keepAliveTimeout`, and `tcpKeepAlive` must be non-negative and use whole-second precision;
- `listeners[]`: listener name, `Public|Private`, optional virtual network, automatic hostname-route creation;
- `dns` and optional `managementToken.resources: [Logs]`.

Dataplane pod placement is not a tunnel override. It is configured at class level through `GatewayClassConfig.spec.scheduling`.

Gateway ownership is sticky and bound to both `status.gatewayRef.name` and `status.gatewayUid`. A later Gateway cannot preempt the live owner. Flareway drains the previous owner’s connector before admitting a successor. `ObserveOnly` Tunnels never issue connector tokens or create connector Secrets, and a non-empty `status.deletedAt` blocks Gateway publication, addresses, private routing, and configuration writes while cleanup drains the data plane.

Invalid top-level `Gateway` specs (`spec.addresses`, `spec.allowedListeners`, or `spec.tls`, which set `Accepted=False`) report `Programmed=False` with reason `Invalid` without provisioning a default `CloudflareTunnel`. If an already-live non-conformance dataplane Deployment is running (replicas > 0), invalid top-level `Gateway`, missing `GatewayClassConfig`, or unsupported `parametersRef` edits preserve the last-known-good dataplane Deployment and xDS snapshot instead of scaling to zero, whereas a missing explicitly referenced `CloudflareTunnel` (target loss, B8) retracts the xDS snapshot and scales an owned dataplane to zero. If `cloudflared` configuration compilation or `CloudflareTunnel.status` schema bounds (`256` `hostnames`, `64` `listeners`, `256` `protectionDomains` per listener) fail before publication, Flareway preserves the last valid snapshot when available unless the oversized configuration introduces or retains a security block affecting an active tunnel (in which case Flareway first publishes a bounded security-priority or fail-closed subset to Envoy and Cloudflare, preserving applied `status.hostnames` until the remote write is confirmed and both Envoy and active `cloudflared` Pods acknowledge the new configuration), demotes `CloudflareTunnel` `ConfigApplied=False` (`ConfigurationError`), and sets the Gateway and its listeners `Programmed=False` (`Invalid`) (teardown passes cap status lists deterministically within CRD bounds instead of blocking deletion).

While a Gateway cannot program its Tunnel (not yet owned, owned by another Gateway, draining, `ObserveOnly`, remotely deleted, waiting for connector credentials, or rejected by the Tunnel controller), the Gateway still reports `Accepted`, `status.listeners`, and HTTPRoute `status.parents` for its current generation. `Programmed=False` names the blocking state; when the Tunnel's own `Accepted=False` condition is current, the message carries its reason and message. Listener grant checks run against the Tunnel's `CloudflareAccount`, so a namespace or hostname that is not granted shows up as listener `Accepted=False`. Nothing is published or written to the Tunnel in this state.

When an active `CloudflareAccount` later loses `Accepted` or `CredentialsValid` (or during recovery while converged dependencies at matching `appliedGeneration`/`appliedAccountId` are still transitioning from `Pending`), controllers switch to watch-driven last-known-good (LKG) preservation instead of revoking active data-plane traffic: `Gateway` demotes `CloudflareTunnel` `ConfigApplied=False` (`AccountUnavailable`) and `Gateway` `Programmed=False` with zero Cloudflare API calls, preserves existing `DriftDetected` conditions, publishes local Envoy `403` `Blocked` enforcement immediately if the tunnel is tearing down (updating `status.hostnames` once active Envoy Pods acknowledge), and otherwise keeps the existing Envoy xDS snapshot and converged `DeviceSettings`/`VirtualNetwork`/`HostnameRoute`/`NetworkRoute` (`Pending` at the converged `appliedGeneration` and `appliedAccountId` or `status.applied.accountId`, with an active non-deleting target `CloudflareTunnel` or `WARPConnector` and an authorized `DeviceSettings/default` or a cached or tunnel-persisted `status.observedDeviceSettings` observation) forwarding when every private listener (`Forwarding` or `Unprotected`) already has converged tunnel hostname proof across restarts; `AccessGroup`, `AccessPolicy`, `AccessStandaloneApplication`, and `DevicePostureRule` preserve `Accepted=False` (`Pending`) while their dependencies finish recovering, and converged `AccessApplication`s report `Accepted=False` (`AccountUnavailable`, or `Pending` during dependency recovery) and `Programmed=False` without revoking remote IDs or account-bound (`accountId`) AUD handoff Secrets. Each AUD handoff Secret embeds both an admitted `candidate` payload and the last forwarding-acknowledged `committed` (`CommittedAccessHandoff`) snapshot pinning `accountRef`, `targetRefs`, `destinations`, `pathScope`, `originJWT`, and `optionsPreflightBypass`. Flareway updates `candidate` when an application generation is accepted, and promotes `committed` only after `forwardingApplied` confirms data-plane acknowledgment on every target `CloudflareTunnel` (`status.hostnames[]` reporting `guard: Forwarding`, `appliedVersion == configVersion.applied`, and `accessApplicationGeneration >= metadata.generation`, preventing premature promotion on edits such as `pathScope` or `optionsPreflightBypass` that retain the protection domain name); `appliedGeneration` advances alongside. While a newer generation is unaccepted, unapplied, or fails before acknowledgment, the Gateway controller enforces the last acknowledged `committed` snapshot (preserving its `committed` generation in `status.hostnames[].accessApplicationGeneration`) instead of the unacknowledged or invalid spec (if a pre-upgrade Secret has `ready="true"` and omits `committed`, the Decision 4A upgrade bridge passes the live `spec` until the first converged reconcile promotes `committed`). Dependency CRDs (`AccessApplication`, `AccessInfrastructureTarget`, `AccessStandaloneApplication`, `DeviceProfile`, `ZeroTrustGatewayPolicy`, `ZeroTrustOrganization`, and `WARPConnector` alongside previously checkpointed resources) record `status.appliedGeneration` (and `status.appliedAccountId` where account-scoped), and freshness gates close automatically whenever `appliedGeneration` or `appliedAccountId` is missing so healthy reconciles backfill checkpoints. Only genuine security-blacklist conditions (deletion/teardown, security-boundary grant or `allow-origin-jwt-disable` deprivation, missing `CloudflareAccount`, cross-account `accountId` mismatches, ownership tampering/hijack, disappeared active-Gateway AUD handoffs, confirmed deletion/404 of bound current-generation or `status.appliedPolicies`-retained policies or `ObserveOnly`/`AdoptById` targets, confirmed target or `status.ancestors` loss leaving zero targets, hostname conflict loss, security-weakening binding changes, and active revocation latches) fail closed (`403` / `CleanupBlocked`). Non-security post-convergence typos (`#272`), invalid post-convergence `AccessApplication.spec` target/path/originJWT edits, cosmetic `AccessCustomPage`/`SCIMConfig` failures, `IdentityProvider` CR deletion, transient Cloudflare `429`/`5xx`/network errors, and live-Deployment invalid config preserve LKG forwarding while surfacing `Accepted=False`/`Programmed=False` and `Warning` Events.

The Tunnel controller and the `AccessApplication` controller check the namespace grant before they resolve zones or targets, so a namespace that no grant selects reports `Accepted=False/RefNotPermitted` (and `Ready=False/RefNotPermitted`, because `CloudflareTunnel` propagates `Accepted=False` reason and message onto `Ready=False`).

#### Applied hostname status and Access transitions

`status.hostnames[]` records each applied hostname's `protectionDomain`, `accessApplication`, `guard` (`Forwarding`, `Blocked`, or `Unprotected`), `appliedVersion`, and optional `accessApplicationGeneration` (the `AccessApplication` `metadata.generation` acknowledged by Envoy and `cloudflared`). Its optional `accessBinding` uses the `v2:` canonical SHA-256 digest of the application's namespaced key, sorted AUD list, team name and auth domain, and origin-JWT mode (`optionsPreflightBypass` does not alter the digest and never triggers a spurious block-first transition). Disabled origin-JWT enforcement uses a `v2:` application-and-mode digest without an AUD handoff. Status exposes the digest, never the AUD values. When no `DeviceSettings/default` CR is used, `CloudflareTunnel.status.observedDeviceSettings` (`accountId`, `gatewayProxyEnabled`, `gatewayUdpProxyEnabled`) persists the latest healthy account fallback read under `flareway-gateway` so converged private listeners keep LKG proof across controller restarts.

When an Access binding change is **security-weakening** (`Required -> Disabled` or disjoint AUD replacement where `old ∩ new == ∅`) or the host was previously unprovisioned, Flareway first applies a blocked configuration for the affected protection domain. Non-weakening transitions (overlapping AUD additions/removals, `Disabled -> Required` strengthening, recovery from `Blocked`, or legacy 64-hex `v1` digest backfills) proceed directly to `Forwarding` with zero `403` downtime. Each public protected hostname has its own domain; private hostnames sharing a route table transition together. Public listeners and protected domains keep their recorded `status.listeners[].protectionDomains[].envoyPort` bindings across listener additions, removals, and upgrades, while newly added domains receive deterministic unused hash ports so unrelated traffic does not shift ports. Adding another target Gateway to a `Programmed=True` `AccessApplication` issues the new Gateway's AUD handoff Secret without tripping revocation across already forwarding Gateways in `status.dataPlanes` (and adding a first Gateway to a previously Private-only/Worker-only app never trips a false B6 revocation). While an Access security block-first transition, unready Access application, or revocation hold keeps a domain blocked, the affected listener and Gateway remain `Programmed=False` (`Pending`). If a listener is removed while its revocation tombstone drains, Flareway preserves its `Private`/`Public` exposure, Envoy port, and `NET_BIND_SERVICE` capability without recreating `HostnameRoute`s or blocking Gateway `Programmed` on deleted public DNS records; private tombstones stay excluded from public `cloudflared` ingress, removed private tombstones without TLS do not bind a cleartext Envoy listener, tombstones never emit Envoy listeners on a port already bound by a live listener, and any live/tombstone private listeners sharing a port unify on `PodIP` whenever any of them requires `PodIP`. Once revocation acknowledgment (`Blocked`, or converged absence with no remaining `Forwarding` entry for orphaned or controller-acknowledged claims) and any required token revocation complete (skipped under `ObserveOnly`), Flareway records controller-owned `status.revocation` proof; retained applications with zero route claims and zero resolved declared destinations across the application or with a lost platform target release their hold once no `Forwarding` entry remains for that domain on the tunnel, clearing that pending condition while remaining gates (DNS, data-plane convergence, and private prerequisites) still govern `Programmed=True`. `TargetLoss` remote deletion under `Managed`/`Delete` clears stale `status.dataPlanes` and `status.destinations` alongside `status.applicationId` so later deletion of the `AccessApplication` CR completes without deadlocking on `RevocationPublisherUnavailable`. `allowedRoutes`, configuration, policy, and grant rejections keep `Released=false` until fixed. Once every active cloudflared Pod reports that configuration version and Envoy acknowledges its snapshot, the controller records the blocked guards and new digests, then publishes the forwarding configuration. Independent protection domains with unchanged bindings keep their guards through unrelated configuration changes.

The same Pod-version and xDS evidence advances `status.configVersion.applied`, `status.hostnames[].appliedVersion`, and `ConfigApplied` independently of managed DNS and private routing prerequisites. These applied checkpoints describe the published configuration, including denied hostnames. Gateway `Programmed` still requires all listener prerequisites. Each public listener requires exactly one managed DNS record with `state: Ready`, matched using canonical normalized DNS hostnames. Missing records, empty or unknown states, and duplicates keep it pending (`Pending`); a conflicted record reports `Programmed=False` with reason `DNSConflict`, without injecting `http_status:403` into Envoy or `cloudflared`. Each private listener requires its own ready VirtualNetwork and HostnameRoute, and private HTTPS listeners on standard port `:443` with `originJWT.mode: Required` require `assumeGatewayTLSDecryption: true` (private `HTTPS` listeners on any port other than `443`, including `:80`, require `originJWT.mode: Disabled`). A missing origin-JWT prerequisite blocks only the offending domain rather than unrelated domains on the same listener. Shared account and DeviceSettings prerequisites affect all private listeners. `dns.mode: External` skips the managed-DNS gate.

When retiring an obsolete generated HostnameRoute, such as after a private listener rename, Flareway also blocks active listeners that could reuse that route. Those listeners remain pending until a current non-deleting route is Applied, including when automatic route creation is disabled. Unrelated listeners keep forwarding.

Tunnel `Ready` requires `TunnelReady`, `ConfigApplied`, and `DNSReady` (and `Accepted` when present) to be `True` at the tunnel's current `metadata.generation` whenever `Ready` is derived or already targets `metadata.generation` (except a no-input pass across a spec generation bump, which carries an earlier-generation `Ready=True` verbatim while every input remains `True` and none has advanced past `Ready`'s `observedGeneration`). It can be true while a private listener is blocked; use Gateway and listener `Programmed` conditions to check private routing availability. Switching from `Direct` to `Gateway` keeps `Ready=False` until the owning Gateway applies `ConfigApplied` at the current generation; switching from `Gateway` to `Direct` after draining the prior Gateway dataplane—as well as unbinding a previously bound Gateway or handing off ownership to a replacement `Gateway` UID—clears stale Gateway-owned fields (`hostnames`, `listeners`, `observedDeviceSettings`, `PrivateListenerDegraded`, `DriftDetected`) via `uid`- and `resourceVersion`-guarded patches (demoting `ConfigApplied=False` on unbind or UID handoff even when the tunnel generation is unchanged), and preserves active `audRevocations` and `audRevocationSequence` (written solely by the Gateway controller under the `flareway-gateway-revocations` SSA field manager with Gateway ownership and mode guards). When an owning Gateway retracts its dataplane upon admission rejection (`GatewayClass` missing/foreign, invalid `GatewayClassConfig`, or `Accepted=False` retraction), the Gateway controller also demotes `ConfigApplied=False` on that Gateway-mode tunnel when ownership verification holds.

`status.dnsRecords[]` also reports newly discovered foreign or ambiguous records as `state: Conflict`. These entries carry the required hostname and zone, with an empty `recordId` and no `ownershipComment`, so reporting a conflict does not claim or modify the foreign record. Deleting a tunnel clears synthetic conflict-only entries locally (including under `deletionPolicy: Orphan`) without attempting remote record deletion. A previously managed record retains its ownership checkpoint for safe cleanup.

### Direct mode

`Direct` is an explicit whole-object alternative. It cannot be combined with Gateway-owned `connector`, `proxy`, `privateDNS`, Gateway-mode `originRequest`, or `listeners`.

```yaml
apiVersion: flareway.bhyoo.com/v1alpha1
kind: CloudflareTunnel
metadata:
  name: direct-origin
  namespace: flareway-platform
spec:
  accountRef: {name: production}
  tunnel: {name: direct-origin}
  configuration:
    mode: Direct
    direct:
      ingress:
        - hostname: app.example.com
          path: ^/api
          service: {https: {address: api.default.svc.cluster.local:8443}}
          originRequest:
            originServerName: api.internal
            http2Origin: true
            connectTimeout: 30
            tlsTimeout: 10
        - hostname: ssh.example.com
          service: {ssh: {address: sshd.default.svc.cluster.local:22}}
          originRequest:
            proxyType: Regular
            tcpKeepAlive: 30
        - service: {httpStatus: {code: 404}}
      originRequest:
        noHappyEyeballs: false
        keepAliveConnections: 100
        keepAliveTimeout: 90
      warpRouting:
        enabled: true
        connectTimeout: 30
        tcpKeepAlive: 30
        maxActiveFlows: 1000
  dns:
    mode: Managed
    proxied: true
    ttl: 1
```

Each ingress rule selects exactly one service:

- address services: `http`, `https`, `tcp`, `ssh`, `rdp`, `smb`;
- socket services: `unix`, `unixTLS`;
- built-ins: `helloWorld`, `httpStatus`, `bastion`.

The final rule must be a catch-all with no hostname or path (non-final `hostname: "*"` with empty `path` is rejected, and hostnames are capped at 253 characters). `originRequest.access` is valid for HTTP, HTTPS, Unix HTTP, and Unix TLS origins. Per-rule `originRequest.ipRules` requires `bastion` or `proxyType: SOCKS5`, and top-level `originRequest.ipRules` requires top-level `proxyType: SOCKS5`. Service `address`, `httpHostHeader`, and `originServerName` reject whitespace, control characters, and URI delimiters, and `unix`/`unixTLS` paths must be non-root absolute paths without whitespace or control characters.

The complete Direct `originRequest` surface is `access` (`audTags`, `teamName`, `required`), `caPool`, `connectTimeout`, `disableChunkedEncoding`, `http2Origin`, `httpHostHeader`, `keepAliveConnections`, `keepAliveTimeout`, `matchSNIToHost`, `noHappyEyeballs`, `noTLSVerify`, `originServerName`, `proxyType: Regular|SOCKS5`, `tcpKeepAlive`, `tlsTimeout`, and `ipRules`. `warpRouting` exposes `enabled`, `connectTimeout`, `tcpKeepAlive`, and `maxActiveFlows`.

### DNS

`dns.mode` is `Managed` or `External` and applies to both configuration modes. Managed DNS exposes `recordComment`, `proxied`, `ttl`, and `settings.ipv4Only|ipv6Only`.

- A proxied record requires automatic TTL (`1`).
- `ipv4Only` and `ipv6Only` are mutually exclusive.
- Either IP-family setting requires `proxied: true`. Clearing `settings` or toggling between `ipv4Only` and `ipv6Only` sends explicit `false` values on update.
- Flareway uses the DNS comment as the ownership ledger and does not overwrite a foreign record.
- When a managed hostname moves from a parent zone to a delegated subzone, Flareway creates the new zone's CNAME before deleting the stale record from the prior zone, and preserves the prior zone's record if the new zone hits a DNS conflict.

## WARP Connector and private routes

`WARPConnector` is a distinct Cloudflare Mesh connector without a Gateway data plane.

`spec.name` is trimmed at its edges before matching or creation; comparison remains case-sensitive, and the name is never an adoption key. A live connector with the same exact normalized name causes `Conflict` unless the object uses `adoption.mode: AdoptById`, supplies `externalRef.tunnelId`, and sets a non-empty `adoption.expect.name` that exactly matches the remote connector. A case difference also requires explicit adoption. For an interrupted create, Flareway recovers only from its controller-owned status checkpoint and only when exactly one live connector matches the checkpointed account, name, WARP Connector type, create-only HA capability, and candidate tunnel ID recorded by the observed HA configuration. Unknown HA configuration modes and user annotations cannot authorize recovery or adoption.

```yaml
apiVersion: flareway.bhyoo.com/v1alpha1
kind: WARPConnector
metadata:
  name: mesh-egress
  namespace: flareway-platform
spec:
  accountRef: {name: production}
  name: mesh-egress
  highAvailability:
    enabled: true
    mode: Local
    local:
      vips:
        - {address: 10.40.0.10}
  managementPolicy: Managed
  deletionPolicy: Orphan
```

`highAvailability.enabled` is create-only. `mode` is `None`, `Disabled`, `AWS`, or `Local`. `AWS` requires `aws.fnrId`; `Local` requires `local.vips[]` and may declare `vipsPrevious[]`. `failover` contains a linked `clientId` and a changing `requestId`. The controller writes the connector token to a Secret and records only bounded clients, edge connections, HA state, and failover status.

`VirtualNetwork` owns one account-scoped virtual network with a remote `name`, default-network flag, and comment. Observe-only or managed adoption uses `externalRef.virtualNetworkId`; a managed external reference requires `AdoptById`. `NetworkRoute` can then select that network through `virtualNetworkRef` (or `ipLookup.virtualNetworkRef`), and Gateway tunnel listeners can select it through `virtualNetworkRef`.

Private routes use a typed tunnel reference:

```yaml
apiVersion: flareway.bhyoo.com/v1alpha1
kind: NetworkRoute
metadata:
  name: payments-cidr
  namespace: flareway-platform
spec:
  accountRef: {name: production}
  network: 10.40.0.0/16
  tunnelRef:
    kind: WARPConnector
    name: mesh-egress
    namespace: flareway-platform
  virtualNetworkRef: {name: production}
  allowedNamespaces:
    from: Same
  deletionPolicy: Orphan
```

`TunnelReference.kind` is `CloudflareTunnel` or `WARPConnector`; omission defaults to `CloudflareTunnel`. `NetworkRoute` and `HostnameRoute` both use this reference and `allowedNamespaces.from: Same|All|Selector` (default `Same`). `HostnameRoute` and `DeviceProfile` private hostnames accept single-label and local private names such as `localhost`, `*.local`, and `*.internal`. The route controller checks the namespace of the referenced tunnel against `allowedNamespaces` and reports `RefNotPermitted` when it is not admitted, so a `Same` route must reference a tunnel in its own namespace. A `DeviceProfile` can include a route only when the route's `allowedNamespaces` admits the profile's namespace. Deleting a `VirtualNetwork` waits with `CleanupBlocked=True` (reason `Referenced`) while any referencing `NetworkRoute` (via `spec.virtualNetworkRef` or `spec.ipLookup.virtualNetworkRef`, active or terminating) remains in the cluster. Deleting a `WARPConnector` waits with `CleanupBlocked=True` (reason `Referenced`) while any referencing `NetworkRoute` or `HostnameRoute` (active or terminating) remains in the cluster.

## Zero Trust organization, Gateway policies, and lists

### `ZeroTrustOrganization`

`ZeroTrustOrganization` is a namespaced singleton and must be named `default`. It manages an account- or zone-scoped Access organization, including session settings, WARP authentication, unmatched-request behavior, custom deny pages, login design, MFA and PIV requirements, user revocation, and account-scoped DoH authentication through a `ServiceToken` reference. `authDomain` is create-only. Cloudflare exposes no organization delete operation, so `deletionPolicy` is always `Orphan`.

### `ZeroTrustList`

`ZeroTrustList` owns one complete Cloudflare Gateway list and all of its items. `type` is `SERIAL`, `URL`, `DOMAIN`, `EMAIL`, or `IP`. Managed replacement and adoption are explicit; ObserveOnly status reports the item-level additions and removals that Managed mode would apply. Deleting a `ZeroTrustList` waits with `CleanupBlocked=True` (reason `Referenced`) while referenced by any `ZeroTrustGatewayPolicy`, `AccessPolicy`, `AccessGroup`, or `AccessStandaloneApplication` (`spec.infrastructure.policies`).

### `ZeroTrustGatewayPolicy`

`ZeroTrustGatewayPolicy` owns one Gateway rule. It accepts exactly one filter, `l4` or `dns`, plus a Cloudflare action, traffic expression, optional identity and device-posture expressions, typed rule settings, and references to same-namespace `ZeroTrustList` objects. DNS `override` and L4-only `l4_override` or `audit_ssh` actions are schema-restricted to the matching filter.

## Ownership and migration safety

Use this sequence when moving an existing remote object under Flareway:

1. Set `managementPolicy: ObserveOnly`, `externalRef`, and `deletionPolicy: Orphan`.
2. Resolve drift shown in conditions or bounded observed/would-apply status.
3. Set `managementPolicy: Managed`, `adoption.mode: AdoptById`, and `adoption.expect` values that identify the intended remote object.
4. Change `deletionPolicy` only after ownership is verified.

Use the same process for bypass-child applications. Do not switch an application's immutable `type`, infer a Tunnel mode, replace a typed route kind, or recreate a missing one-time Secret as part of adoption. These operations can change IDs, AUDs, or credentials and require a deliberate replacement plan.

The remote ownership ledger uses tags where Cloudflare supports tags, deterministic comments for DNS and private-network resources, prefixed names where only names exist, and status remote IDs. A foreign or ambiguous marker produces `Conflict`; the controller does not overwrite the object.

[Ownership and adoption](../concepts/ownership-and-adoption.md) explains how the ledger, adoption, and teardown fit together.

## Parity ledger and intentional exclusions

| Cloudflare API category | Kubernetes representation |
|---|---|
| create/update field | typed `spec` field or typed reference |
| create-only secret | controller-owned Secret or user-provided Secret reference |
| remote identity and mutable observation | bounded `status` |
| connection lists | bounded status collections |
| server-owned timestamps, generated domains/audiences, `read_only` | status only |
| HTTP `success`, `errors`, `messages`, `result` envelope | excluded |
| pagination and result-info | excluded |
| deprecated wire aliases | excluded; canonical fields only |
| mutable field outside Flareway's resource model | excluded from desired configuration and configuration drift detection; generic identity checks and shared response metadata may still apply |

Envelope and read-only exclusions define ownership; they are not feature-availability statements. The controllers consume the envelope internally, surface actionable failures as conditions, and keep response metadata out of desired state.

A mutable field outside Flareway's resource model belongs to a concern no Flareway kind owns. Flareway does not manage that configuration or detect drift in it. These exclusions include the Access application `destinations[].overrides` (per-path Access overrides; Flareway models public carve-outs as bypass applications instead) and the rule-format `target_criteria[].include`, `.require`, and `.exclude` selectors with their `tags` and `target_attributes.hostname` children; `IdentityProvider` `config.google-apps.use_login_hint`; and `ZeroTrustOrganization` `service_token_inactivity` (with `action`, `enabled`, `inactivity_threshold_days`) and `strict_service_token_auth`. The read-only `trusted_accounts` organization list output belongs to the same out-of-model concern and is neither read nor surfaced in status. Excluding a desired variant does not disable generic identity checks or the shared response observations described below.

Access application `user_populations` is also excluded. Flareway models policy-attached applications, not the organization-owned end-user population lifecycle. The `end_user` application variant requires a user population, a canonical allow-everyone policy, and managed OAuth, and is not a supported Flareway application type. Its excluded mutable members are `type`, `user_populations`, `allowed_idps`, `destinations`, `domain`, `name`, and the deprecated `self_hosted_domains`; `destinations[].type`, `.uri`, `.worker_id`, and `.overrides` (including `behavior` and `path_pattern`); and `oauth_configuration`, including `enabled`, `dynamic_client_registration` (`allow_any_on_localhost`, `allow_any_on_loopback`, `allowed_uris`, `enabled`), and `grant` (`access_token_lifetime`, `session_duration`). The CRD rejects `end_user` as a desired type. In the generic `AccessStandaloneApplication` ObserveOnly path, a nameless `end_user` response can record its `id` in `status.applicationId` while reporting `Ready=False` for drift. A named response also projects its unsupported type into `status.type`, so the CRD rejects that status patch. The response `aud` remains excluded. This limited identity observation does not support end-user configuration or ownership adoption; existing application variants retain their shared-field coverage.

The `passkeys` identity-provider variant is excluded from desired configuration and ownership adoption because Access-managed end-user credential enrollment is outside the `IdentityProvider` model. The excluded desired members are `type`, `name`, `config` and `config.login_page_auto_prompt`, `saml_certificate_set_id`, and `scim_config`, including its enablement and behavior settings. The response-only `config.redirect_url` remains excluded. Generic ObserveOnly identity checks and shared metadata observation still apply: `status.idpId` records the response `id` on a Ready observation; `status.readOnly` records `read_only`; and a present certificate-set ID or UID allows `status.samlCertificateSet` to record public certificate metadata. That metadata includes `createdAt`, `updatedAt`, the set `id`, and present `current` and `previous` certificates with `id`, `current`, `notAfter`, and `publicCertificate`. The response `saml_certificate_set_id` maps only to `status.samlCertificateSet.id`. If remote SCIM is already enabled and both user and group list calls succeed, `status.scimDirectory` records the bounded directory and its `baseUrl`; either list failure prevents a new directory snapshot. A returned SCIM secret stays in client memory and is never persisted in status or a Kubernetes Secret by ObserveOnly reconciliation. These observations retain `ownershipVerified=false` and do not add passkeys configuration support. Existing provider variants retain their typed configuration, SCIM, certificate, and status coverage.
