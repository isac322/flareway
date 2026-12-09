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
| `platformObjects` | Whether the namespace may create or manage platform-scoped objects: shared Access objects such as `AccessPolicy`, `AccessGroup`, `IdentityProvider`, `AccessCustomPage`, `DevicePostureRule`, and `ServiceToken`; private-network objects such as `VirtualNetwork`, `NetworkRoute`, and `WARPConnector`; device profiles; and Direct-mode `CloudflareTunnel`s. Defaults to `Denied`. |

Treat `unprotectedHostnames` as a security boundary. Add a hostname only when the platform intends to serve at least one route on it without Access. A public path carve-out under a protected parent also needs its hostname here, even though the parent path stays protected.

Leave `platformObjects: Denied` unless you trust the namespace to manage these shared account resources. The samples give that trust to one namespace, `flareway-platform`, whose grant sets `platformObjects: Allowed`, adds `Private` to `exposures`, and selects private routes by the label `flareway.bhyoo.com/private-route: platform`. Shared Access objects, private networking, WARP connectors, the Direct tunnel, and the private Gateway live there. Tenant namespaces keep `platformObjects: Denied` and reach the shared Access objects through `policyRef.namespace` and `customPageRefs[].objectRef.namespace`, which `accessPolicyRefs` and `accessCustomPageRefs` permit.

The grant fields are defined in the [API reference](../reference/api.md). The Cloudflare API token and the capabilities each feature needs are covered in [Connect a Cloudflare account](../get-started/connect-cloudflare.md).

## Authorize before provisioning

For provisioning and active configuration reconciliation, Flareway evaluates grants before it reads a credential Secret or calls the Cloudflare API. A denied request never reaches Cloudflare. The affected object reports a `False` condition (`Accepted=False` and `Ready=False`) with reason `RefNotPermitted` or `UnsupportedValue`. When a namespace grant denies an operation, the condition message names the `CloudflareAccount`, namespace, and required `spec.grants[]` field (such as `spec.grants[].platformObjects: Allowed` or `spec.grants[].accessPolicyRefs: Allowed`) without exposing grant indices, non-matching grants, allowed hostnames/zones, or verified zones to tenant namespaces. When multiple grants match a namespace and none permits every requested gate, Flareway states that grants cannot be combined and reports the closest matching grant's missing fields. Invalid label selectors inside `spec.grants[]` fail closed in `authz.Evaluate` and are surfaced on `CloudflareAccount` as `GrantsValid=False` and `Ready=False` (`InvalidGrants`) without taking healthy tenants offline (`Accepted` and `CredentialsValid` remain `True` when account verification succeeds).

Once a resource's ownership is verified (`status.ownershipVerified: true` together with its remote ownership marker or provenance), active `AccessApplication` token revocation and deletion cleanup for `CloudflareTunnel`, `AccessApplication`, `NetworkRoute`, `HostnameRoute`, `VirtualNetwork`, `WARPConnector`, and `DeviceProfile` remain permitted after a namespace grant is revoked. Unverified objects (`ownershipVerified: false`) make zero Cloudflare API calls on cleanup after grant revocation.

## Access enforcement

Attach an `AccessApplication` to a Gateway listener or `HTTPRoute`, and Flareway creates the Cloudflare Access application and its policy, reads the application's AUD tag, and verifies the Access JWT inside the cluster. Cloudflare Access checks the request at the edge. The Access JWT is then verified again at the origin: by `cloudflared` and Envoy for public hostnames, and by Envoy for private ones.

For a public protected hostname:

- `cloudflared` receives `originRequest.access` with the team name, the AUD tags, and `required: true` for each protected rule.
- Envoy runs a `jwt_authn` filter on that hostname's listener. It reads the token from the `Cf-Access-Jwt-Assertion` header or the `CF_Authorization` cookie and validates it against the keys at `https://<team auth domain>/cdn-cgi/access/certs`.

For a private (WARP) hostname, `cloudflared` has no ingress rule, so Envoy's `jwt_authn` filter is the origin check. That check depends on Cloudflare Gateway TLS decryption. Set `AccessApplication.spec.originJWT.assumeGatewayTLSDecryption: true` to confirm that decryption is on; until you do, Flareway keeps the private hostname blocked and reports the Gateway `Programmed=False` with reason `Pending`.

A protected hostname is blocked until it is ready. While the AUD tag or the team domain is unknown, both `cloudflared` and Envoy answer that hostname with HTTP `403`. You never copy an AUD tag by hand; Flareway stores it in a controller-owned Secret.

Origin verification is controlled by `AccessApplication.spec.originJWT.mode`:

- `Required` is the default. Requests without a valid Access JWT for the application's AUD are refused at the origin.
- `Disabled` is an explicit opt-out. Flareway still creates the Access application and forwards traffic once the application is ready, but the origin does not check the JWT.

Routes with no `AccessApplication` carry no JWT check. A granted hostname can serve such routes only if it is listed in `unprotectedHostnames`. In Cloudflare mode, unprotected routes (both public and private) strip any `cf-access-*` header from `RequestHeaderModifier` `set`/`add` filters, and Envoy strips the 7 Cloudflare Access identity headers (`Cf-Access-Jwt-Assertion`, `Cf-Access-Authenticated-User-Email`, `Cf-Access-Authenticated-User-Id`, `Cf-Access-Authenticated-User-Name`, `Cf-Access-Device-Posture`, `Cf-Access-Client-Id`, `Cf-Access-Client-Secret`) from incoming requests.

[Protect a route with Cloudflare Access](../get-started/protect-with-access.md) walks through a full example.

## What "fail closed" means

When Flareway cannot prove that the security and routing state has reached the data plane, it blocks traffic instead of guessing.

| Situation | What Flareway does |
|---|---|
| The API token Secret is missing or the token is invalid | `CloudflareAccount` reports `CredentialsValid=False` and retains `status.verified` only while `spec.accountId` matches the last verified account. Already-converged `AccessApplication`s (`AccountUnavailable`), `Gateway`/`CloudflareTunnel` (`ConfigApplied=False`, reason `AccountUnavailable`), and converged private listeners hold their last-known-good Envoy and `cloudflared` rules with zero Cloudflare API calls; unprovisioned workloads, spec edits, cross-account changes, grant revocations (including nested policy dependencies and private-route target grants), deleted or stale dependencies, and deletions still block fail closed (`403` / `CleanupBlocked`). |
| The token is active but zone or Zero Trust organization reads fail | `CredentialsValid=True`, and `Accepted=False` with reason `CloudflareAPIError`; the message names the failed read. Previously converged workloads follow the same last-known-good freeze until control-plane verification recovers. |
| A grant or reference rule denies an operation | The affected object reports it in `Accepted=False` (and `Ready=False` on Flareway CRDs) with reason `RefNotPermitted` or `UnsupportedValue`, naming the `CloudflareAccount`, namespace, and required `spec.grants[]` field. An `HTTPRoute` backend denied by a `ReferenceGrant` or the account's backend grant reports `ResolvedRefs=False`, reason `RefNotPermitted`, while its `Accepted` condition can stay `True`. |
| A remote object carries a foreign ownership marker or fails its adoption expectations | The object reports `Accepted=False`, reason `Conflict`. Flareway does not overwrite it. |
| xDS, `cloudflared`, DNS, an Access AUD, or a private prerequisite is not ready | The Gateway reports `Programmed=False`, reason `Pending`, and the message names the missing step. |
| An existing DNS record has a foreign ownership comment | `DNSReady=False`; Flareway leaves the record alone. |
| Teardown cannot finish in order | The finalizer stays and the object reports `CleanupBlocked=True`. |
| A service-token create was sent but the token is not yet visible | `Ready=False`, reason `RecoveryPending`; Flareway re-lists instead of creating a second token. |

Deleting an `AccessApplication` never makes a protected route public. The route stays blocked unless no Access application targets it and the account grant lists the hostname in `unprotectedHostnames`. While an application is being deleted, or after it stops targeting a listener, Flareway keeps a blocked entry for every hostname it protected until the revocation is acknowledged. Once `Blocked` is acknowledged (or absent from a converged tunnel for an orphaned or controller-acknowledged claim with no remaining `Forwarding` entry) and any required token revocation completes (skipped under `ObserveOnly`), Flareway records release eligibility in controller-owned `status.revocation`. A retained application whose targets produce zero route claims and zero resolved declared destinations across the application (such as an empty wildcard listener or deleted sole referenced `HTTPRoute`) or that lost its platform target object releases its hold when no `Forwarding` entry remains for that domain on the tunnel; `allowedRoutes`, configuration, policy, and grant errors keep the hold closed until fixed. Until a hold releases, nothing else serves that hostname: an attached route without Access stays blocked, and another `AccessApplication` that protects the same hostname reports `Programmed=False` with reason `Pending` and a message naming the revoked application. A public hostname is held on every public listener of the tunnel, because the edge routes a public hostname the same way whichever public listener serves it; a private hostname is held on its own listener. A held wildcard hostname also holds every hostname under it.

Token revocation and deletion cleanup need a ready `CloudflareAccount` (neither runs under `ObserveOnly`). When Flareway reaches token revocation or remote cleanup for an application and finds the account not `Accepted` with valid credentials, it reports `CleanupBlocked=True` with reason `AccountNotReady`. Any required data-plane acknowledgment is checked first, and earlier waits such as `RevocationPublisherUnavailable` keep their own reason. While it waits, it keeps the hold, the revocation latch, and its finalizer, and makes no Cloudflare API calls. When the account recovers, Flareway reconciles the application again and it continues, still subject to its remaining cleanup requirements.

Access revocation is not instant. Cloudflare propagates a revoked session to its edge in about 20 to 30 seconds. `cloudflared` and Envoy validate JWT signatures without calling Cloudflare, so a signed token stays valid at the origin until its `exp` time.

[Troubleshooting](../operations/troubleshooting.md) lists every fail-closed condition with the action that clears it.

## Credentials

- Use a scoped API token for each `CloudflareAccount`, never the Global API Key.
- Flareway never writes API tokens to status, Events, or request logs.
- Tunnel connector tokens, WARP Connector tokens, Access AUD tags, and service-token client secrets live only in Kubernetes Secrets.
- Credentials that Cloudflare returns only once, such as a service-token secret or a SaaS application client secret, are written to a controller-owned Secret before the object reports ready. Flareway cannot recover them from Cloudflare later, so restore a lost one from its original source or rotate it deliberately.

## `Programmed` means converged

A Gateway reports `Programmed=True` only after the tunnel is healthy, Envoy has applied the configuration in every active data-plane Pod, `cloudflared` has applied the desired tunnel configuration, and, with managed DNS, each required hostname has exactly one `state: Ready` record. A listener waiting for an unready Access application, a revocation hold, or an Access block-first transition reports `Programmed=False` with reason `Pending` while independent domains keep forwarding.

Managed DNS readiness is checked per public listener. A missing, empty, unknown, duplicate, or conflicted record blocks that listener's hostnames; a conflict reports listener `Programmed=False` with reason `DNSConflict`. Healthy listeners can forward and report `Programmed=True` once the shared data plane converges, while Gateway `Programmed` stays false until all required records are ready. Access binding changes block the affected protection domain until its blocked configuration is applied. Public protected hostnames have separate domains; private hostnames sharing a route table transition together. Independent domains with unchanged bindings keep forwarding. See [Applied hostname status and Access transitions](../reference/api.md#applied-hostname-status-and-access-transitions).

Private VNet, HostnameRoute, and origin-JWT TLS-decryption prerequisites are also checked per listener. A failed prerequisite denies that listener before publication. Shared account or DeviceSettings failures deny all private listeners, except that during a transient CloudflareAccount outage an already-converged private listener keeps last-known-good forwarding when an authorized converged DeviceSettings/default object or a cached or tunnel-persisted healthy DeviceSettings observation (`CloudflareTunnel.status.observedDeviceSettings`) exists for the same account; unprovisioned private listeners and uncached accounts fail closed. Applied configuration status can advance for a snapshot containing these denied rules; Gateway and listener `Programmed` conditions report routing availability.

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
