# Install Flareway from the OCI Helm chart

Install Flareway from `oci://ghcr.io/isac322/charts/flareway` on a cluster with Gateway API v1.7.0 CRDs, then add a Cloudflare account, token, and zone.

## Preview the manifests without a cluster

Rendering the chart needs no cluster and no Cloudflare credentials, so you can read what an install creates before anything runs:

```sh
helm template flareway oci://ghcr.io/isac322/charts/flareway \
  --namespace flareway-system \
  --kube-version 1.30.0 \
  --set gatewayClass.create=true \
  --set gatewayClass.config.accountRefName=example-account
```

The output contains the controller Deployment and its ServiceAccount, the RBAC objects (three ClusterRoles, two ClusterRoleBindings, a Role, and a RoleBinding), the metrics and xDS Services, three NetworkPolicies, and the three default `ValidatingAdmissionPolicy` guardrails. The two `gatewayClass` values add `GatewayClass/flareway` (labeled `flareway.bhyoo.com/admission-policy: enabled` when `conformanceMode=false`) and a `GatewayClassConfig/default` that names the `example-account` CloudflareAccount; [Connect a Cloudflare account](connect-cloudflare.md) sets the same values on a real cluster. Add `--include-crds` to print the Flareway CRDs as well.

## Prerequisites

- A Kubernetes `>= 1.31` cluster for a fresh install that creates Flareway's bundled CRDs (`NetworkRoute` and `CloudflareTunnel` use `isCIDR()`/`cidr()` CEL helpers, which Kubernetes `1.30` rejects under its `1.29` CRD CEL compatibility environment) and upstream Gateway API `v1.7.0` Standard CRDs. Both the control plane and all eligible data-plane nodes (kubelets) must run Kubernetes `>= 1.30` with native sidecars (`SidecarContainers`) enabled (`Chart.yaml` sets `kubeVersion: ">= 1.30.0-0"` for default `ValidatingAdmissionPolicy` guardrails and native sidecar data-plane Pods, so upgrades and `--skip-crds` installs on `1.30` clusters with compatible pre-installed CRDs remain permitted).
- Helm 4.3 or a compatible Helm 3 client (pass `--kube-version 1.30.0` or your target cluster version when rendering offline previews with older Helm 3 clients whose built-in default is `1.28`).
- A Cloudflare account and a scoped API token. [Connect a Cloudflare account](connect-cloudflare.md) lists the token capabilities.
- A DNS zone in that account for public listeners.
- For private listeners, the WARP prerequisites in [Reach private Services over Cloudflare WARP](private-services-over-warp.md).

### Version compatibility

| Flareway version | Gateway API Standard CRDs | Kubernetes API / client-go | Envoy data plane | cloudflared connector |
|---|---|---|---|---|
| `v0.4.0` - `v0.7.1` | v1.7.0 (backward-compatible with v1.6.x) | v1.37 (client-go v0.37.1) | `distroless-v1.40.0` | `2026.10.2` |
| `v0.3.3` | v1.6.3 | v1.37 (client-go v0.37.1) | `distroless-v1.39.3` | `2026.10.0` |
| `v0.1.0` - `v0.3.1` | v1.6.2 | v1.37 (client-go v0.37.0) | `distroless-v1.39.0` | `2026.9.0` |

A Flareway controller built for Gateway API v1.7.0 remains backward-compatible with clusters running Gateway API v1.6.x Standard CRDs for all v1.6.x resources and fields. Gateway API v1.7.0 Standard CRD features such as `HTTPRoute.spec.rules[].retry` require the v1.7.0 CRDs installed on the cluster.

The Flareway Helm chart enforces `kubeVersion: ">= 1.30.0-0"` in `Chart.yaml` on both the API server and eligible data-plane kubelets, covering the default `ValidatingAdmissionPolicy` guardrails (`admissionregistration.k8s.io/v1` GA in `1.30`) and native sidecar data-plane Pods (`initContainers[].restartPolicy: Always`; native sidecars were introduced in Kubernetes `1.29`, so control planes and kubelets >= `1.30` both support them). Fresh creation of Flareway's bundled `NetworkRoute` and `CloudflareTunnel` CRDs requires Kubernetes `>= 1.31` because both use `isCIDR()`/`cidr()` CEL helpers, whereas Kubernetes `1.30` validates new CRD CEL expressions in the `1.29` compatibility environment without the IP/CIDR library. The `>= 1.30.0-0` chart floor permits Helm upgrades and `--skip-crds` installs on `1.30` clusters that already have compatible CRDs installed, as well as offline `helm template --kube-version 1.30.0` previews.

## Install the Gateway API CRDs

The Flareway chart does not bundle Gateway API CRDs. Upstream Gateway API `v1.7.0` `standard-install.yaml` also requires Kubernetes `>= 1.31` (covering `admissionregistration.k8s.io/v1` `ValidatingAdmissionPolicy` objects from `>= 1.30` and `TLSRoute` CEL rules requiring `>= 1.31`; upstream `v1.6.3` `standard-install.yaml` also includes `ValidatingAdmissionPolicy` objects requiring `>= 1.30`). Install the Gateway API `v1.7.0` Standard channel on clusters running Kubernetes `>= 1.31` (or keep compatible pre-installed Gateway API CRDs):

```sh
kubectl apply --server-side \
  -f https://github.com/kubernetes-sigs/gateway-api/releases/download/v1.7.0/standard-install.yaml
```

## Install the chart

The chart installs Flareway's CRDs, the controller, its RBAC, and the xDS Service into the Helm release namespace (`flareway-system` below; override with `--namespace` or `namespace.name`, which sets `--operator-namespace`; custom cluster DNS suffixes can be configured with `clusterDomain` / `--cluster-domain`, defaulting to `cluster.local`):

```sh
helm upgrade --install flareway oci://ghcr.io/isac322/charts/flareway \
  --version <chart-version> \
  --namespace flareway-system \
  --create-namespace
```

`helm show chart oci://ghcr.io/isac322/charts/flareway` prints the latest `version`; release notes are on GitHub Releases.

This install creates no `GatewayClass`. `gatewayClass.create` defaults to `false` so that an install cannot silently take ownership of an existing `GatewayClass`, and a `GatewayClassConfig` must name a `CloudflareAccount` unless it runs in conformance mode. You create `GatewayClass/flareway` and `GatewayClassConfig/default` in [Connect a Cloudflare account](connect-cloudflare.md), after the account exists.

On Kubernetes `>= 1.30`, the chart enables three webhook-free `ValidatingAdmissionPolicy` guardrails by default (`admissionPolicy.enabled: true`) for Cloudflare-mode `Gateway`s, `AccessApplication` `originJWT.mode: Disabled` (requiring namespace label `flareway.bhyoo.com/allow-origin-jwt-disable: "true"`), and converged identity fields. When `admissionPolicy.gatewayClassNames` is empty (the default), `gateway-guardrails` scopes via `paramKind`/`paramRef` to `GatewayClass` objects labeled `flareway.bhyoo.com/admission-policy: enabled` with `controllerName: flareway.bhyoo.com/gateway-controller` (automatically labeled when `gatewayClass.create=true` with `conformanceMode=false`, and left unlabeled when `conformanceMode=true` so foreign and conformance `GatewayClass`es stay untouched); or pass `--set admissionPolicy.gatewayClassNames='{flareway}'` for explicit allowlist matching, or `--set admissionPolicy.enabled=false` to disable. See [Helm chart values](../../charts/flareway/README.md#admission-policies-kubernetes--130).

## Verify the installation

```sh
kubectl -n flareway-system rollout status deployment/flareway-controller-manager
```

The rollout finishes when the controller is ready.

## Controller groups

All controller groups default to enabled. The shared `CloudflareAccount` controller runs whenever any group is enabled.

| Value | Controllers |
|---|---|
| `controllers.gateway` | GatewayClass, Gateway, CloudflareTunnel |
| `controllers.access` | AccessApplication, AccessStandaloneApplication, AccessInfrastructureTarget, AccessCustomPage, AccessPolicy, AccessGroup, IdentityProvider, DevicePostureRule, DevicePostureIntegration, ServiceToken |
| `controllers.privateNetwork` | VirtualNetwork, NetworkRoute, HostnameRoute, WARPConnector |
| `controllers.device` | DeviceProfile, DeviceSettings |
| `controllers.organization` | ZeroTrustOrganization, ZeroTrustGatewayPolicy, ZeroTrustList |

Disable a group only when another system owns every object in that area. A controller group is an ownership boundary; see [Ownership and adoption](../concepts/ownership-and-adoption.md). [Helm chart values](../../charts/flareway/README.md) lists every other setting.

## Namespace ownership

`namespace.create` defaults to `false`; use Helm's `--create-namespace` for a normal installation. If a platform release renders the Namespace through this chart, set `namespace.create=true`, run the release from an existing Helm release namespace, and do not also pass `--create-namespace` for the target operator namespace. The rendered Namespace has `helm.sh/resource-policy: keep`.

## Uninstall

Delete the managed application resources first and wait for their finalizers to finish teardown, then run `helm uninstall flareway --namespace flareway-system` (or your release namespace). Helm keeps the Flareway CRDs and the operator namespace, and uninstalling the chart never contacts Cloudflare or deletes remote objects; [Ownership and adoption](../concepts/ownership-and-adoption.md) explains the teardown order.

Next: [Connect a Cloudflare account](connect-cloudflare.md).
