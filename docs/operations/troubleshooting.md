# Troubleshooting Flareway

Start with status conditions and Events: `Programmed=False`, `Conflict`, `CleanupBlocked`, and `CredentialsValid=False` each name the gate that blocks traffic.

Flareway blocks traffic when it cannot prove that the requested security and routing state has reached the data plane. All condition-bearing Flareway CRDs expose a `REASON` column in `kubectl get` output and a full `MESSAGE` column with `-o wide`, so you can spot denials before running `kubectl describe`:

```sh
kubectl get gateway,httproute -A
kubectl get cloudflareaccount,cloudflaretunnel -A
kubectl get accessapplication,accesspolicy -A -o wide
kubectl describe gateway -n <namespace> <name>
kubectl describe cloudflaretunnel -n <namespace> <name>
kubectl describe accessapplication -n <namespace> <name>
```

## Fail-closed conditions

| Observation | Meaning and action |
|---|---|
| `CloudflareAccount` `CredentialsValid=False` | The Secret is absent, the token is invalid, or the token lacks verification permission. Fix the Secret reference or token scope. Already-converged workloads keep serving last-known-good rules if `status.verified.accountId` matches; new workloads, security grant revocations (B2), and deletions (B1) stay blocked until verification recovers. |
| `CloudflareAccount` `GrantsValid=False`, reason `InvalidGrants` | One or more label selectors in `spec.grants[]` (`namespaceSelector`, `privateRoutes`, or `backends.selector`) failed to parse. `Ready` becomes `False` (`InvalidGrants`), while `Accepted` and `CredentialsValid` stay `True` so valid grants for other namespaces do not enter an account outage. Fix the named `spec.grants[i]` selector. |
| `Accepted=False` or `Programmed=False`, reason `AccountUnavailable` | The referenced `CloudflareAccount` is not accepted with valid credentials, or, for `AccessApplication`, its `OrganizationObserved` is not `True`. Already-converged `AccessApplication`s and Gateway tunnels keep last-known-good data-plane enforcement with zero Cloudflare API calls; unprovisioned applications report `403`, and pending deletions report `CleanupBlocked=True` with `AccountNotReady` for `AccessApplication` token revocation or remote cleanup (`AccountUnavailable` while waiting for tunnel acknowledgment, `CredentialsUnavailable` on `CloudflareTunnel`) until the account recovers. An organization-only outage (`Accepted=True`, `OrganizationObserved=False`) does not block already-latched revocations, explicit deletions, or other Access kinds that do not read `authDomain`/`teamName`, and `InvalidOrganization` fails closed instead of preserving last-known-good forwarding. |
| `Accepted=False` or `Ready=False`, reason `RefNotPermitted` | A namespace grant, `ReferenceGrant`, backend grant, policy reference grant, or private-route namespace rule denied the reference. The condition message names the `CloudflareAccount`, namespace, and required `spec.grants[]` field (for example, `spec.grants[].platformObjects: Allowed` when creating an `AccessPolicy`). Fix authorization; do not widen unrelated grants. |
| `Accepted=False`, reason `Conflict` | The remote object's ownership marker, expected adoption attributes, DNS record owner, or another policy writer conflicts. Identify the current owner before changing `managementPolicy` or adoption. |
| `Programmed=False`, reason `Pending` | xDS has not been acknowledged, the data plane is not ready, cloudflared has not applied the desired version, DNS is absent, an Access AUD is unavailable, or a private prerequisite is missing. Read the condition message for the exact gate. |
| Listener `Programmed=False`, reason `DNSConflict` | This listener's required managed DNS record is conflicted. Flareway leaves the foreign record alone and surfaces `DNSReady=False`/`Programmed=False` (`DNSConflict`) without injecting `http_status:403` into Envoy or `cloudflared`. Other listeners with ready records report `Programmed=True` after data-plane convergence. |
| `ConfigApplied=False` | Compare `CloudflareTunnel.status.configVersion.desired` and `.applied`; if the reason is `AccountUnavailable`, restore `CloudflareAccount` readiness first; otherwise inspect data-plane Pods and cloudflared `/config` reachability. Flareway does not mark the Gateway programmed until every active Pod converges. |
| `DNSReady=False` | The zone is not granted, the zone was not discovered, the account reports `ZonesObserved=False` (reason `ZonesUnavailable`), or an existing record has a foreign ownership comment. A zone retained in `status.verified.zones` from an earlier listing is not used for new writes until `ZonesObserved=True`, but owned cleanup of recorded records continues. Flareway omits DNS tags and will not overwrite a foreign record. |
| `CleanupBlocked=True` | A finalizer is preserving teardown order. All Access, Private Network (`NetworkRoute`, `HostnameRoute`, `VirtualNetwork`), `WARPConnector`, Zero Trust (`ZeroTrustList`, `ZeroTrustGatewayPolicy`), and `DeviceProfile` controllers surface `CleanupBlocked=True` with the blocking reason (`Referenced`, `DependenciesRemain`, `WaitingForConnectionEviction`, `WaitingForAccessCleanup`, `RefNotPermitted`, `Conflict`, `AccountMismatch`, `Invalid`, `InvalidAccountRef`, `AccountNotReady`, `AccountUnavailable`, `CredentialsUnavailable`, `ReadOnly`, `OwnershipLost`, or remote/lookup failures); terminal and watch-driven blocks do not spin on error backoff, remote-state `Conflict`/`ReadOnly`/`OwnershipLost` blocks poll on a bounded interval, and transient Kubernetes/Cloudflare lookup errors retry automatically. Remove remaining dependents (`CloudflareAccount` deletion waits with `Referenced` for any remaining account-scoped Flareway CR while keeping credentials active; `CloudflareTunnel` deletion waits with `WaitingForConnectionEviction`, `WaitingForAccessCleanup`, and `DependenciesRemain` in order; `AccessPolicy`/`AccessGroup`/`AccessCustomPage`/`ZeroTrustList`/`ServiceToken` wait with `Referenced` while referenced under `Managed` + `Delete`; `VirtualNetwork` and `WARPConnector` wait with `Referenced` for referencing routes) or restore the Cloudflare permission needed for deletion. Deleting a `Gateway` cleans up its auto-generated platform `HostnameRoute`s in the operator namespace via the `flareway.bhyoo.com/gateway` finalizer. When one tunnel is removed from a multi-tunnel or Worker-shared `AccessApplication`, Flareway verifies the `403` block for that removed tunnel and drains it from the operator-namespace `private-tunnels-<uid>` ledger Secret while keeping active tunnels and the remote application intact. Do not strip a finalizer unless you accept remote leaks or exposed traffic. If you strip an `AccessApplication` finalizer, the controller still removes that application's AUD handoff and private-tunnel ledger Secrets from the operator namespace, but the remote Cloudflare objects are left behind. |
| `Ready=False`, reason `RecoveryPending` | A ServiceToken create attempt was journaled as dispatched but the remote token is not yet visible, or a zone-scope recovery is waiting for the retiring token's deletion to be confirmed. The controller treats absence from the remote list as unknown, so it blocks and re-lists instead of issuing a blind create or rotate. This bounded wait is intended fail-closed behavior. |
| `PrivateListenerDegraded=True` | An active private listener uses the Pod-IP fallback instead of loopback (reported even while a sibling private listener is pending). Verify the NetworkPolicy before treating it as ready. |

Deleting an `AccessApplication` never makes a protected route public. The route remains blocked unless no Access application targets it and `CloudflareAccount.spec.grants[].unprotectedHostnames` explicitly permits the hostname.

A hostname that a deleted or retargeted `AccessApplication` protected stays blocked until that revocation is acknowledged: a public hostname on every public listener of the tunnel, a private hostname on its own listener, and a wildcard hostname together with every hostname under it. If the listener itself was removed while the tombstone drains, Flareway preserves its exposure and Envoy port without recreating `HostnameRoute`s or blocking on deleted public DNS records. Once `Blocked` is acknowledged (or absent on a converged tunnel for an orphaned or controller-acknowledged claim with no remaining `Forwarding` entry) and any required token revocation completes (skipped under `ObserveOnly`), Flareway records hold release in `status.revocation` when no route claims and no resolved declared destinations remain across the application (for example, an empty wildcard listener or deleted referenced `HTTPRoute`) or when its platform target was lost. On `TargetLoss` remote deletion (`Managed`/`Delete`), stale `status.dataPlanes` and `status.destinations` are cleared so later CR deletion does not deadlock on `RevocationPublisherUnavailable`. Once no `Forwarding` entry remains for that protection domain on the tunnel, the hold releases so listeners and replacement applications can converge; `allowedRoutes`, configuration, policy, and grant rejections keep the hold until corrected. If another `AccessApplication` protects a held hostname, it reports `Programmed=False`, reason `Pending`, with a message that names the revoked application. It starts forwarding once the revoked application finishes. If the application is revoked before the tunnel reports its hostnames, Flareway can't tell which listener served which destination. It then holds every public and private hostname the application recorded as a destination, so the block can briefly cover more hostnames than the application served.

Token revocation and remote cleanup need a ready `CloudflareAccount` (neither runs under `ObserveOnly`). When Flareway reaches token revocation or remote cleanup for an `AccessApplication` and finds the account not `Accepted` with valid credentials, it reports `CleanupBlocked=True` with reason `AccountNotReady`. Any required data-plane acknowledgment is checked first, and earlier waits such as `RevocationPublisherUnavailable` keep their own reason. While it waits for the account, it keeps its hostnames blocked, its revocation latch, and its finalizer, and makes no Cloudflare API calls. Fix the account credentials; when the account reports `Accepted=True` and `CredentialsValid=True`, Flareway reconciles the application again with no controller restart, and it continues revocation and cleanup under its remaining requirements, such as the namespace grant or verified ownership. If revocation then fails at Cloudflare, the reason changes to `RemoteError` and the latch stays.

Deleting an `AccessApplication` that never reached a Cloudflare write, such as one in a namespace its `CloudflareAccount` does not grant, skips remote cleanup and releases the finalizer. After Flareway has attempted a Cloudflare write without verified ownership (`status.ownershipVerified: false`), deletion still needs the namespace grant: if the grant was removed, the object makes zero Cloudflare API calls and reports `CleanupBlocked=True` with `RefNotPermitted` until the grant is restored. Ownership-verified (`status.ownershipVerified: true` with verified remote ownership markers or ProxyEndpoint checkpoint) instances of `AccessApplication`, `NetworkRoute`, `HostnameRoute`, `VirtualNetwork`, `WARPConnector`, `DeviceProfile`, and `CloudflareTunnel` can still revoke Access tokens and delete their owned remote resources after grant revocation, while unverified (`ownershipVerified: false`) objects remain blocked from remote cleanup with zero Cloudflare API calls.

## A DNS conflict blocks one listener

Compare the listener's hostname with `CloudflareTunnel.status.dnsRecords`.
Readiness requires exactly one `state: Ready` entry per canonical normalized DNS hostname.
Missing records, empty or unknown states, and duplicates keep that listener
pending; a record with `state: Conflict` reports listener `Programmed=False`
with reason `DNSConflict`. None of these inject `http_status:403` into Envoy or
`cloudflared`. Fix the zone grant or foreign ownership conflict rather than
editing status. With `dns.mode: External`, Flareway skips this managed-record
check.

Gateway `Programmed` stays false until every required managed record is ready.
Listeners whose records are ready can still forward after cloudflared and
Envoy converge. `ConfigApplied=True` and matching desired/applied versions
prove the published configuration reached the data plane, including its
blocked rules; they do not prove all managed DNS records or private routing
prerequisites are ready. A missing private VirtualNetwork or HostnameRoute
blocks its listener, while a missing `:443` / `assumeGatewayTLSDecryption`
origin-JWT contract on a private HTTPS listener (`originJWT.mode: Required`)
blocks only the offending domain (private listeners are HTTPS-only on Flareway,
and any private `HTTPS` port other than `443`, including `:80`, must set
`originJWT.mode: Disabled`).
Healthy listeners can still converge. Shared account and DeviceSettings failures
deny unprovisioned and uncached private listeners; during a transient
CloudflareAccount outage, already-converged private listeners keep
last-known-good forwarding only when an authorized converged
`DeviceSettings/default` object or a cached or tunnel-persisted (`CloudflareTunnel.status.observedDeviceSettings`) healthy `DeviceSettings`
observation exists for the same account. Inspect each listener's `Programmed` condition
for its prerequisite message; Tunnel `Ready` alone does not prove private
routing availability.

After renaming a private listener, its old generated HostnameRoute may still
be retiring. Active listeners that could reuse that route stay blocked and
`Programmed=False` until a current route is Applied. This includes unprotected
hostnames and listeners with automatic route creation disabled. Healthy
listeners with unrelated hostnames continue forwarding.

A security-weakening Access binding change (`Required -> Disabled` or disjoint AUD swap where `old ∩ new == empty`) or initially unprovisioned protected domain first blocks its protection domain and keeps the affected listener and Gateway `Programmed=False` (`Pending`) until forwarding resumes; non-weakening transitions (overlapping AUD updates, `Disabled -> Required`, recovery from `Blocked`, and legacy 64-hex `v1` digest backfills) proceed directly to `Forwarding`. Public protected hostnames have separate domains; private hosts sharing a route table transition together. Inspect `status.hostnames[].guard`, `appliedVersion`, and `accessBinding` to follow that handoff. Unchanged bindings in independent domains continue forwarding on sticky Envoy ports through an unrelated domain's transition or listener change.

## xDS convergence after a controller restart

The controller Deployment uses `Recreate`, and its `/readyz` probe waits for informer cache synchronization, xDS PKI initialization, and the leader-elected `:18000` xDS listener before joining `Service/flareway-xds` endpoints (`/healthz` stays `200` on standby replicas so kubelet does not restart pods waiting on leader election, while `/readyz` returns `500` until those gates pass).

Envoy reconnects with the resource versions it already holds. Flareway
retains that initial proof even if it arrives before the controller publishes
its first snapshot. Matching versions count toward convergence separately
for each live stream and resource type. An unchanged named subscription may
produce no xDS response, so a new ACK is not always needed.

Each dataplane Envoy pod uses HTTP/2 keepalives (`30s` interval, `5s` timeout,
`30s` idle interval; server enforcement minimum `15s`) so half-open xDS
streams close quickly and trigger immediate Gateway re-evaluation. Convergence
gates on every active non-terminating pod UID matching a live ACKed stream,
so an ACK from one replica or a leftover stream from a deleted pod cannot mark
the Gateway `Programmed=True`.

If `Programmed=False` names an `Envoy xDS ACK` gate, check the listed missing
types, pod count, and the Envoy logs for a NACK or a disconnected stream. Mismatched or
missing initial versions still require an acknowledged response. Closing a
stream or clearing the Gateway snapshot discards its proof; a replacement
stream cannot inherit another stream's ACK.

New Cloudflare-mode Pods wait in `Init` until the `envoy` native sidecar passes
its `/healthz` `startupProbe` on port `19001` (and `dns` passes `/ready` on port
`8181` using local-node kubelet probe semantics when private listeners exist).
Because Envoy bootstrap `cds_config` and `lds_config` set
`initial_fetch_timeout: 0s`, `:19001/healthz` stays closed while xDS is
unreachable on cold start, preventing `cloudflared` from registering with the
Cloudflare edge. Under unmodified distroless images and loopback `:19000`/`:18053`,
Envoy v1.40 still marks LDS initialized and opens `/healthz` if it receives and
NACKs an invalid first dynamic LDS push (while `AckTracker` keeps `Gateway`
`Programmed=False`), and CoreDNS starts `/ready` in `OnStartup` before Caddy
binds `127.0.0.1:18053` and while `hosts` reads `/etc/hosts`.

## Events

Flareway emits these warning reasons only when entering the corresponding condition state:

- `Conflict`: ownership, adoption, or remote-writer conflict;
- `CleanupBlocked`: ordered cleanup cannot advance;
- `SecurityBlocked`: forwarding was denied because the required security state was not proven.

Event messages are fixed and sanitized. They do not contain API tokens, tunnel tokens, service-token secrets, or Access AUDs.

```sh
kubectl get events -A --field-selector reason=Conflict
kubectl get events -A --field-selector reason=CleanupBlocked
kubectl get events -A --field-selector reason=SecurityBlocked
```

## Metrics

When `metrics.enabled=true`, the chart exposes the controller metrics Service. Secure serving defaults to enabled.

| Metric | Labels | Meaning |
|---|---|---|
| `flareway_reconcile_total` | `controller`, `result` | Reconcile outcomes by controller |
| `flareway_cloudflare_requests_total` | `service`, `status` | Cloudflare API requests by service and response status |
| `flareway_cloudflare_ratelimited_total` | none | Requests rejected or delayed by Cloudflare rate limiting |
| `flareway_gateway_programmed` | `gateway` | Whether a Gateway is currently programmed |
| `flareway_config_version` | `gateway`, `kind=desired|applied` | Desired and applied tunnel configuration versions |

Alert on sustained reconcile errors, rate limiting, a programmed gauge of `0`, or a desired/applied version gap. The metrics NetworkPolicy admits namespaces matching `metrics: enabled` by default; adjust `networkPolicy.metrics.namespaceSelector` for the monitoring namespace.

Drift detection has its own metrics; see [Drift detection and Cloudflare API budget](freshness-and-drift.md#metrics).

## Debug logging

The controller logs JSON to stderr at `info` by default. Enable `debug` to see `V(1)` entries such as the per-request `Cloudflare API request completed` lines:

```sh
helm upgrade flareway oci://ghcr.io/isac322/charts/flareway \
  --version <chart-version> \
  --namespace flareway-system \
  --reuse-values \
  --set logging.level=debug
```

Use the chart version you already run; the `CHART` column of `helm list --namespace flareway-system` shows it. Set `logging.level=info` the same way to turn debug output off.

Filter the JSON logs with `jq`, for example:

```sh
kubectl -n flareway-system logs deployment/flareway-controller-manager -c manager | jq -cR 'fromjson? | select(.level == "error")'
```

Integer levels add more controller-runtime detail: `logging.level=1` enables `V(1)`, and integers `2` or higher also disable the production log sampler. The chart accepts integers `1` through `6`. The raw `--zap-log-level` flag accepts larger integers, but levels `8` and higher make client-go log API request and response bodies (truncated to 1024 bytes at `8` and 10240 bytes at `9`, complete from `10`), including Secret contents; do not use them outside isolated debugging.

Rare client-go (klog) lines keep klog's own text format (`I0923 12:00:00.000000 1 file.go:123] msg`), and gRPC's rare ERROR lines are not JSON either. The `-R` flag and `fromjson?` in the example above skip those lines; plain `jq` stops at the first non-JSON line.

The [Helm chart values](../../charts/flareway/README.md#logging) page lists every logging value.

## Access application checks

### Application type and variant

Both application resources require `spec.accountRef`, an immutable PascalCase `spec.type`, and exactly one matching variant:

- `AccessApplication`: `SelfHosted/selfHosted`, `SSH/ssh`, `VNC/vnc`, `RDP/rdp`, `MCP/mcp`, or `ProxyEndpoint/proxyEndpoint`;
- `AccessStandaloneApplication`: `SaaS/saas`, `Bookmark/bookmark`, `Infrastructure/infrastructure`, `AppLauncher/appLauncher`, `WARP/warp`, `BISO/biso`, `DashSSO/dashSso`, or `MCPPortal/mcpPortal`.

If admission reports that a variant is missing or mismatched, change the discriminator and variant together. Do not replace a type with a lower-case Cloudflare wire value such as `self_hosted` or `app_launcher`.

`AccessApplication.targetRefs[]` accepts same-namespace `gateway.networking.k8s.io` `Gateway` and `HTTPRoute` references. `sectionName` selects a listener or named route rule. `pathScope` can narrow a compiled public region with `Exact` or `PathPrefix`; it cannot create a public destination without a target. Private HTTPS listeners do not support per-path Access (`pathScope` or partial-host rule splits) or multiple `AccessApplication`s on the same hostname (`Invalid` or `Conflicted`); use separate hostnames instead. Direct `destinations[]` entries must use one matching typed member. A `Private` entry requires exactly one of `networkRouteRef` or `hostnameRouteRef`.

### Account and zone scope

For provisioning and active configuration reconciliation, an empty `spec.zone` uses the account-scoped Access endpoint, and a non-empty zone is resolved by exact DNS name from `CloudflareAccount.status.verified.zones`, which must come from a current listing: once `ZonesObserved` is written, new managed DNS and zone-scoped Access writes require a current `ZonesObserved=True`, while legacy status with the condition absent falls back to the existing zone list. If the zone is absent there, fix account token permissions or the zone name; do not copy a zone ID into the DNS-name field. While `ZonesObserved=False`, a retained zone entry is only a checkpoint: new `CloudflareTunnel` managed DNS reports `DNSReady=False` (`ZonesUnavailable`), zone-scoped Access resources wait for `ZonesObserved=True`, and owned cleanup still uses it. During deletion teardown, an empty or edited `spec.zone` can coexist with an already-bound zone-scoped remote resource, so deletion follows the recorded-scope rules in [Scope and authorization](../reference/api.md#scope-and-authorization).

A managed `AccessApplication` (tag-capable types, `Bypass` children, or `ProxyEndpoint`) reporting `Programmed=False` with reason `Pending` and a message containing `lives in zone ..., but spec.zone now resolves zone ...` means `spec.zone` changed while the parent or an owned `Bypass` child still exists in its recorded scope (`status.zoneId` or account scope): restore `spec.zone`, or delete the object to revoke tokens and remove it from the recorded scope and create a new one. A `ProxyEndpoint` application whose `spec.accountRef` now names a different Cloudflare account reports `Programmed=False` with reason `Pending` and a message containing `ProxyEndpoint checkpoint binds Access application ... in Cloudflare account ...`; restore the previous `accountRef`, then delete the object or move it deliberately. A message containing `signature that does not verify` or `unsigned ProxyEndpoint checkpoint` means the `access-proxy-identity-<uid>` Secret was edited or predates signing without a matching `status.applicationId`; delete that Secret once you have checked which Cloudflare application it named. A `ProxyEndpoint` application that reports `ownership key unavailable` cannot read or create the `flareway-ownership-key` Secret in the operator namespace; check the controller's access to it.

`RefNotPermitted` can also mean the matching account grant denies `accessPolicyRefs`, `accessCustomPageRefs`, `devicePostureIntegrationRefs`, `accessStandaloneApplicationRefs`, `platformObjects`, or the selected `privateRoutes`. On a `NetworkRoute` or `HostnameRoute`, it means the route's `allowedNamespaces` does not admit the referenced tunnel's namespace, or the account grant for that namespace denies the route. On a `DeviceProfile`, it means the matching account grant denies `platformObjects` (during active reconciliation), a route's `allowedNamespaces` or the account's `privateRoutes` grant does not admit the profile's namespace, or a referenced `VirtualNetwork` uses a different `CloudflareAccount`. On an `AccessApplication`, the route is read from the application's namespace; the account grant and the route's `allowedNamespaces` must both admit that namespace.

## Secret recovery

One-time values are not recoverable from Cloudflare and never appear in status:

- `ServiceToken` writes `CF-Access-Client-Id` and `CF-Access-Client-Secret`, plus previous keys during a rotation grace period; a pending create is journaled (see [ServiceToken create journal](#servicetoken-create-journal));
- SaaS application creation stores the generated client secret in the controller-owned Secret referenced by `status.saas.clientSecretRef`;
- SCIM HTTP Basic passwords, bearer tokens, OAuth client secrets, and Access service tokens come from Secret or `ServiceToken` references;
- identity-provider and posture-integration credentials use Secret key references;
- WARP Connector and Tunnel connector tokens use controller-owned Secrets.

For `IdentityProvider` SCIM, `spec.scimConfig.secretRef` is immutable after it is set. Flareway reserves the owned Secret before creating or enabling SCIM, disables SDK retries on provider creation (`option.WithMaxRetries(0)`), journals ambiguous create responses, clears fresh `prepared -> issued` journal annotations on guaranteed non-creation failures (client-side `ErrRateLimitWait`, definite non-creation `4xx`, or local request-build errors) while arming per-CR create backoff across Secret-watch churn and keeping the Secret intact so later unbound deletions require zero Cloudflare calls, and verifies that the stored token is bound to the same remote provider ID. If the Secret destination must change, replace the resource deliberately.

If one of these Secrets is missing, restore it from the original secure source or create a deliberate rotation or replacement plan. Adoption does not rotate credentials, and the controller cannot reconstruct a create-only secret from status.

### ServiceToken create journal

A managed fresh create records its intent in a controller-owned journal Secret (`flareway-st-intent-<cr-uid>`) and reserves the credential destination before the remote create. The journal binds the CR UID, cluster UID, account UID and account ID, resolved zone ID, destination Secret, `spec.name`, and a per-attempt nonce; the remote create name is `flareway/<clusterUID>/<namespace>/<crUID>/<specName>-<nonce>`.

- `Ready=False`, reason `RecoveryPending`: a dispatched create is not yet visible in the remote list, or a zone-scope recovery is waiting for the retiring token's confirmed deletion. The controller re-lists and never re-creates blindly; the state resolves on its own once the remote becomes visible. Guaranteed non-creation failures on create — definite non-creation `4xx` responses (excluding `408`, `409`, and `429`, with SDK retries disabled on create) and client-side `ErrRateLimitWait` before sending — mark the journal `rejected` with bounded Kubernetes write retries (detaching any caller deadline for up to 5s while untimed callers preserve explicit cancellation), clean up the empty reserved Secret, attempt finalizer (with optimistic locking), and version-checked journal Secret, surface `RemoteError` (`RemoteMissing` for `404`), and apply per-CR backoff across controller-watch churn. Once `rejected` is persisted, an interrupted rollback finishes locally in reconcile or deletion with zero Cloudflare API calls, removing any remote-cleanup dependency (though transient Kubernetes API failures while finishing local cleanup can still temporarily report `CleanupBlocked` with reason `JournalError`); if bounded retries to persist `rejected` exhaust during a Kubernetes API outage, the journal stays fail-closed in `dispatched`, so reconciliation reports `RecoveryPending` and deletion stays fail-closed in `CleanupBlocked` rather than discarding an unrecorded create.
- `Ready=False`, reason `Conflict` on a pending attempt: the journal's identity tuple drifted (a `spec.zone`, `spec.accountRef`, `spec.name`, or `spec.secretRef` edit, or an account or cluster identity change), the journal or destination Secret is foreign-owned or corrupt, or remote candidates are ambiguous. Recovery is administrative: revert the drifted field, or delete and recreate the ServiceToken so a fresh journal is bound. Flareway never adopts an ambiguous or foreign token.
- Deleting a pending ServiceToken still cleans up journaled remote tokens even when `status.tokenId` is empty. If the journal is missing, a scoped prefix sweep runs; ambiguity or a failed remote delete keeps the finalizer with `CleanupBlocked` rather than leaking the token.
- After the status checkpoint (`status.tokenId` populated), a lingering **create** journal (`phase != "rotating"`) is reap-only and never grounds a resume or rotation. By contrast, manual rotation persists a `rotating` journal (`phase: "rotating"`, binding `tokenId` and `rotationRequestedAt`) prior to calling `RotateServiceToken`; if that remote call fails ambiguously, the `rotating` journal keeps reconciliation halted at `Ready=False` (`RotationRecoveryRequired`) so retries never double-rotate until Cloudflare state is verified or `spec.rotation.requestedAt` advances (or the journal is reaped once `flareway.bhyoo.com/rotation-requested-at` confirms the target Secret was already updated).
- An established ServiceToken whose credential Secret is lost reports `SecretMissing` and never rotates or recreates on its own; restore the Secret from the original secure source or request an explicit rotation via `spec.rotation.requestedAt`.

Cloudflare response envelopes (`success`, `errors`, `messages`, `result`, pagination) and server-owned fields are absent from spec by design. Diagnose them through controller conditions and bounded status rather than adding untyped fields to manifests.

## Other symptoms

- A persistent `Conflict` on adoption or on a bypass child, a Tunnel owned by another Gateway, or teardown stuck at `CleanupBlocked`: see [Ownership, adoption, and teardown](../concepts/ownership-and-adoption.md).
- Admission rejects Gateway fields on a `Direct` tunnel, or a Direct ingress rule or DNS setting is invalid: see [Direct tunnels](../get-started/direct-tunnels.md).
- A private hostname does not resolve or connect over WARP, or a `WARPConnector` HA or route setting is rejected: see [Private services over WARP](../get-started/private-services-over-warp.md).
- Long streams end early at the edge: Cloudflare edge limits still apply, and their behavior with long streams has not been measured live. See [Limits and boundaries](../concepts/limits.md).
- Running the end-to-end suite: see [End-to-end test prerequisites](../CONTRIBUTING.md#end-to-end-test-prerequisites).

## GitOps health checks (Flux and Argo CD)

### Flux (`kstatus`)
All status-bearing Flareway CRDs publish a `Ready` condition (`Accepted`, `Programmed`, and `CleanupBlocked` roll up into `Ready` on `AccessApplication`; `Accepted` and `GrantsValid` roll up into `Ready` on `CloudflareAccount`; and `CloudflareTunnel` propagates `Accepted=False` reason and message onto `Ready=False`). Flux `Kustomization` and `HelmRelease` health checks (`kstatus`) treat `Ready=False` as `InProgress` until the denial or pending dependency clears or the wait timeout fails the sync.

### Argo CD
Argo CD ships built-in health checks for `gateway.networking.k8s.io/Gateway` and `HTTPRoute`, but does not assess third-party CRDs without a custom health script in `argocd-cm`. To surface `RefNotPermitted`, `InvalidGrants`, and pending failures as `Degraded` or `Progressing` in Argo CD (for example, via a wildcard or per-kind `resource.customizations.health` entry):

```yaml
data:
  resource.customizations.health.flareway.bhyoo.com_*: |
    hs = {}
    if obj.status ~= nil and obj.status.conditions ~= nil then
      local byType = {}
      for _, c in ipairs(obj.status.conditions) do
        byType[c.type] = c
      end
      local cond = byType["Ready"] or byType["Accepted"]
      if cond ~= nil then
        if cond.observedGeneration ~= nil and obj.metadata.generation ~= nil and cond.observedGeneration < obj.metadata.generation then
          hs.status = "Progressing"
          hs.message = "Waiting for controller to reconcile generation " .. tostring(obj.metadata.generation)
          return hs
        end
        if cond.status == "True" then
          hs.status = "Healthy"
          hs.message = cond.message or ""
          return hs
        end
        if cond.reason == "Pending" or cond.reason == "RecoveryPending" or cond.reason == "Applying" then
          hs.status = "Progressing"
        else
          hs.status = "Degraded"
        end
        hs.message = (cond.reason or "NotReady") .. ": " .. (cond.message or "")
        return hs
      end
    end
    hs.status = "Progressing"
    hs.message = "Waiting for status conditions"
    return hs
```
