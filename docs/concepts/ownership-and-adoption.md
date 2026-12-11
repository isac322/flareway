# Ownership, adoption, and teardown

Flareway never takes over an existing tunnel, DNS record, or Access application by name. It adopts by ID with expected attributes and tears down in order.

## Lifecycle fields

Resources that represent a distinct Cloudflare object, addressed by ID, use three lifecycle fields:

| Field | Values | Meaning |
|---|---|---|
| `managementPolicy` | `Managed`, `ObserveOnly` | `Managed` permits remote writes. `ObserveOnly` requires an `externalRef`, never claims an object by name, and makes no remote changes; it only reports what it observes in status. |
| `adoption.mode` | `None`, `AdoptById` | `AdoptById` requires an `externalRef` and the `adoption.expect` attributes the remote object must match. A matching name is never enough. |
| `deletionPolicy` | `Delete`, `Orphan` | `Delete` removes the managed remote object (and managed DNS records for `CloudflareTunnel`) when the Kubernetes object is deleted. `Orphan` leaves them in Cloudflare. |

Defaults and the exact reference path differ by kind; the [API reference](../reference/api.md) lists them. A `CloudflareTunnel` takes its reference at `spec.tunnel.externalRef`. The account singletons `DeviceSettings` and `ZeroTrustOrganization` have no `externalRef` or adoption block, default to `ObserveOnly`, and accept only `deletionPolicy: Orphan`.

## The ownership ledger

Flareway records ownership on the Cloudflare side as well as in Kubernetes:

- tags, where Cloudflare supports tags;
- deterministic comments on DNS records and private-network resources;
- a Flareway name prefix, where Cloudflare offers only a name;
- the remote ID in the object's status.

A foreign or ambiguous marker produces `Accepted=False` with reason `Conflict`, and Flareway leaves the remote object untouched. A managed DNS record, for example, is never overwritten when its comment names another owner. For managed `AccessApplication` resources (tag-capable types, `Bypass` children, and `ProxyEndpoint`), ownership is also bound to the recorded scope (`status.zoneId`, account scope, or an HMAC-signed attempt/cleanup scope record bound to the object UID and Cloudflare account before status commits or during cross-zone replacement): changing `spec.zone` while an owned parent or `Bypass` child still lives in the old scope reports an ownership conflict until `spec.zone` is restored or the `AccessApplication` is deleted through ordered teardown.

`ProxyEndpoint` Access applications cannot carry tags. Flareway records their ownership in a controller-owned Secret, `access-proxy-identity-<uid>`, in the application's namespace. The record names the Cloudflare account, zone, and application ID, and it is signed with the cluster ownership key (the `flareway-ownership-key` Secret in the operator namespace) and bound to the object's UID. Editing or copying the record makes its signature fail, which reports an ownership conflict. Restoring an older signed copy is refused once `status.applicationId` records the current binding; in the moment between a new record and the status write that follows it, the previous record still agrees with status. An unsigned record, as written by v0.6.1 and earlier, is trusted only when `status.applicationId` names the same application, and Flareway signs it on the next reconcile; if status names the application but not its zone and Flareway cannot find it in the current zone or the account scope, that is a conflict too. An unsigned record with an empty `status.applicationId` reports an ownership conflict, and deletion keeps the finalizer without touching Cloudflare; delete the Secret to let Flareway start over or finish deleting. Without the ownership key, Flareway cannot sign or verify the record, so it does not create, replace, or update a `ProxyEndpoint` application, and cleanup of a signed one waits, until the key is readable again. If `flareway-ownership-key` already exists with a non-empty value of unexpected length, Flareway refuses to overwrite it so corrupted or externally managed key data is never silently replaced.

When Flareway creates a `ProxyEndpoint` application, it first records a create intent with a random attempt name, then makes one `POST` under `<name> [<nonce>]` (with SDK retries disabled) and renames it to `<name>` right after. If the client-side rate limiter fails before sending a newly prepared `POST` (`ErrRateLimitWait`), Flareway rolls back that pass's checkpoint write using the Secret's `UID` and `resourceVersion`—deleting a freshly created Secret so spec edits and cleanup stay unblocked, or restoring the prior authenticated signed record verbatim on replacement or zone change (a restored pending intent keeps its existing recovery and cleanup requirements); when retrying an existing pending intent in the same scope hits `ErrRateLimitWait`, Flareway preserves the stored intent so a delayed remote create can still be recovered. If the create's outcome is unknown, Flareway keeps the intent and recovers only an application with that exact attempt name that did not exist before the intent. Cloudflare records no creator for an Access application, so this is a name check, not proof of origin: it stops Flareway from claiming another writer's application on the same domain, but a writer who could read the nonce from the Secret and set that exact name could still be mistaken for the attempt. You may briefly see the attempt name in the Cloudflare dashboard.

When a `Conflict` persists, compare:

- the Kubernetes object's UID and the remote ID in its status;
- the remote tag, comment, or Flareway name prefix;
- `adoption.expect.name` or `adoption.expect.domain`;
- other writers, such as Terraform, GitOps tooling, or another controller.

Identify the current owner before you change `managementPolicy` or adoption settings.

## Bringing existing objects under Flareway

Adoption is explicit. For an ID-addressed resource it takes four steps:

1. Set `managementPolicy: ObserveOnly`, `externalRef`, and `deletionPolicy: Orphan`. Flareway reads the object and changes nothing.
2. Resolve the drift that conditions and the bounded observed status report.
3. Set `managementPolicy: Managed`, `adoption.mode: AdoptById`, and `adoption.expect` values that identify the intended remote object. Flareway compares the remote ID and these expectations before it sets `status.ownershipVerified`.
4. Change `deletionPolicy` only after ownership is verified.

Step 1 looks like this sample from [`config/samples/flareway_v1alpha1_accessgroup_observeonly.yaml`](../../config/samples/flareway_v1alpha1_accessgroup_observeonly.yaml):

```yaml
apiVersion: flareway.bhyoo.com/v1alpha1
kind: AccessGroup
metadata:
  name: developers
  namespace: flareway-platform
spec:
  accountRef:
    name: example-account
  name: developers
  include:
  - emailDomain:
      domain: example.com
  managementPolicy: ObserveOnly
  externalRef:
    groupId: "00000000-0000-0000-0000-000000000002"
  deletionPolicy: Orphan
```

Step 3 adds the adoption block, as in [`config/samples/flareway_v1alpha1_accessstandaloneapplication.yaml`](../../config/samples/flareway_v1alpha1_accessstandaloneapplication.yaml):

```yaml
  externalRef:
    applicationId: replace-with-existing-warp-enrollment-application-id
  adoption:
    mode: AdoptById
    expect:
      name: WARP enrollment
  managementPolicy: Managed
  deletionPolicy: Orphan
```

Adoption never switches an application's immutable `type`, infers a tunnel mode, replaces a typed route kind, or recreates a missing one-time Secret. Each of those can change IDs, AUD tags, or credentials, so each needs a deliberate replacement plan.

### Bypass children

When a protected Access application contains a public path carve-out, Flareway creates a more specific child Access application for that path. An existing child is never adopted by hostname or name alone. Declare its normalized `hostname` and `path` under `spec.bypass.children[]`, set `externalRef.applicationId`, and use `adoption.mode: AdoptById` with expected attributes. An `ObserveOnly` parent needs an `externalRef` for every declared child.

A child's ownership conflict appears on the parent: the parent `AccessApplication` reports `Programmed=False` with reason `Pending` and a message that begins `Remote bypass application reconciliation failed:` (or `Remote Access application reconciliation failed:` when `spec.zone` changes while an owned `Bypass` child still lives in the old scope). Compare the remote application ID, the normalized path, the recorded `status.zoneId`, the expected name or domain, and the Flareway ownership tags. Do not delete the protected parent to clear a child conflict: that widens the outage and can change the parent's AUD tag.

## Coexisting with Terraform and GitOps

Keep objects that another tool owns, such as shared Access policies and identity providers managed by Terraform, as `managementPolicy: ObserveOnly` with `deletionPolicy: Orphan`. Flareway reads them, reports their state (preserving an already-verified `status.ownershipVerified: true` on `VirtualNetwork`, `NetworkRoute`, and `HostnameRoute` when `status` still records the observed remote ID), and lets your applications reference them without writing to them.

## Gateway ownership of a tunnel

In Gateway mode, one `Gateway` owns a `CloudflareTunnel`. The tunnel records its owner in `status.gatewayRef` and `status.gatewayUid`, so ownership is bound to that Gateway's UID. A Gateway recreated with the same name does not inherit it, and a second Gateway that references the tunnel is not accepted while the recorded owner exists.

To hand a tunnel to another Gateway, remove or delete the current owner, then wait for its connector Deployment and Pods to drain. Flareway admits the successor only after the drain. Do not force a handoff by changing names or timestamps.

If the tunnel is deleted in Cloudflare, Flareway sets `status.deletedAt`. It keeps the ownership record for cleanup but stops sending xDS updates, scaling up connectors, publishing addresses, and writing private routes or tunnel configuration.

[Direct tunnels](../get-started/direct-tunnels.md) covers the other mode, in which a `CloudflareTunnel` owns its whole `cloudflared` configuration without a Gateway.

## Ordered teardown

A managed tunnel is torn down in this order:

1. Public ingress returns `403`, and private virtual hosts deny all requests.
2. Managed DNS records are removed (skipped when `deletionPolicy: Orphan` or `managementPolicy: ObserveOnly`).
3. Connector Pods drain and stop, and active remote tunnel connections are evicted (`WaitingForConnectionEviction`) before `AccessApplication` cleanup proceeds.
4. `AccessApplication`s mark targets not-found and delete or revoke tokens only when their own `deletionPolicy` permits it. During concurrent deletion (`kubectl delete ns` or simultaneous `Gateway` + `CloudflareTunnel` + `AccessApplication` delete), a terminating `CloudflareTunnel` that has already removed DNS records, drained connector Pods, evicted remote connections, and entered `CleanupBlocked=True` (`WaitingForAccessCleanup`) satisfies `AccessApplication` revocation drain so neither finalizer deadlocks. When a tunnel keeps remote state (`deletionPolicy: Orphan`, `managementPolicy: ObserveOnly`, or unverified ownership), `WaitingForAccessCleanup` only unblocks `AccessApplication`s that likewise preserve remote protection (`Orphan` or `ObserveOnly`); a `Managed` + `Delete` `AccessApplication` stays fail-closed until its Gateway publishes the block. When a single tunnel is removed from a multi-tunnel or Worker-shared `AccessApplication`, Flareway verifies the `403` block only for that removed tunnel, drains it from the operator-namespace `private-tunnels-<uid>` ledger Secret, and leaves the remaining active tunnels and remote application intact.
5. Private routes release the tunnel. Each Flareway `Gateway` carries the `flareway.bhyoo.com/gateway` finalizer, so deleting a `Gateway` deletes any auto-generated platform `HostnameRoute`s it owns in the operator namespace before releasing the `Gateway`, allowing `HostnameRoute` remote cleanup and `CloudflareTunnel` deletion to finish without leaving orphan routes.
6. The managed tunnel is deleted last.

If a step fails, the finalizer stays and the object reports `CleanupBlocked=True`. Restore the missing Cloudflare permission or remove the blocking reference, and reconciliation resumes:

- `VirtualNetwork` deletion waits with `CleanupBlocked=True` (`Referenced`) while any referencing `NetworkRoute` remains in the cluster.
- `WARPConnector` deletion waits with `CleanupBlocked=True` (`Referenced`) while any referencing `NetworkRoute` or `HostnameRoute` remains in the cluster.
- `AccessPolicy`, `AccessGroup`, `AccessCustomPage`, and `ServiceToken` wait with `CleanupBlocked=True` (`Referenced`) before deleting an ownership-verified remote resource under `managementPolicy: Managed` and `deletionPolicy: Delete` while still referenced (`AccessApplication`, `AccessStandaloneApplication`, `AccessPolicy`, `AccessGroup`, or `ZeroTrustOrganization`). `ObserveOnly` and `deletionPolicy: Orphan` release without waiting on consumers.
- `CloudflareAccount` carries the `flareway.bhyoo.com/cloudflareaccount` finalizer and waits with `CleanupBlocked=True` (`Referenced`) while any account-referencing Cloudflare or Access resource (metadata-only `GatewayClassConfig` is excluded) still exists in the cluster, keeping existing `Accepted`, `CredentialsValid`, and verified credentials intact so terminating dependents can finish their Cloudflare cleanup first. Place the `apiTokenSecretRef` Secret in a dedicated operator namespace such as `flareway-system` rather than inside a tenant namespace (Flareway keeps credential Secrets read-only without finalizers so credentials survive tenant namespace deletion without blocking Secret revocation).

Do not strip a finalizer unless you accept leaked remote objects or exposed traffic.

An `AccessApplication` that never reached a Cloudflare write skips remote cleanup when you delete it. Once Flareway has attempted a write without verified ownership (`status.ownershipVerified: false`), deletion still requires the namespace grant: if the grant was removed, the application makes zero Cloudflare API calls and reports `CleanupBlocked=True` with reason `RemoteError` (`RefNotPermitted`), plus `Programmed=False` with reason `CleanupBlocked`, until the grant is restored. By contrast, ownership-verified (`status.ownershipVerified: true` with verified remote ownership markers or ProxyEndpoint checkpoint) instances of `AccessApplication`, `NetworkRoute`, `HostnameRoute`, `VirtualNetwork`, `WARPConnector`, `DeviceProfile`, and `CloudflareTunnel` can still revoke Access tokens and clean up their owned remote objects even after the namespace grant is revoked; unverified (`ownershipVerified: false`) objects remain blocked from remote cleanup with zero Cloudflare API calls.

To uninstall Flareway, delete your application resources first, wait for their teardown to finish, and run `helm uninstall` last. Uninstalling the controller while finalizers are pending leaves cleanup unfinished. Flareway CRDs remain after `helm uninstall`, following Helm's CRD lifecycle.

## Controller groups are an ownership boundary

The chart runs controllers in groups (`controllers.gateway`, `controllers.access`, `controllers.privateNetwork`, `controllers.device`, `controllers.organization`), all enabled by default. Disable a group only when another system owns every object in that area. Before you disable one:

1. Set the affected objects to `managementPolicy: ObserveOnly`, or finish deleting them while the controller still runs.
2. Wait for status to show the observed or deleted state.
3. Confirm no finalizer depends on that controller group.
4. Disable the group in the Helm values.

Re-enable the group before you switch an object back to `Managed`.

Never run two Flareway installations that manage the same Cloudflare object. Ownership markers and `AdoptById` stop a takeover by name, but two writers on one object are not a supported configuration.

[Install Flareway](../get-started/install.md) lists the controllers in each group, and the [security model](security-model.md) covers the authorization checks that run before any of this.
