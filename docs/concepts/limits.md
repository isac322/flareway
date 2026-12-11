# Limits and boundaries

Flareway refuses configuration it cannot serve and reports why in status. This page lists each boundary, how it is refused, and the timing limits.

Most boundaries appear as a condition on the object you applied, with a reason and a message. The rest are timing properties and Cloudflare edge limits that no status condition can show.

## Controller

The controller runs as one replica with leader election enabled, and Gateways are reconciled by one worker, one at a time. Both the Helm chart and Kustomize manager Deployment use the `Recreate` strategy. `/healthz` responds unconditionally for liveness probes, while `/readyz` fails (`500`) until informer caches sync and, when Gateway controllers are enabled, until the active leader initializes the xDS server certificate and binds the `:18000` xDS listener. The `cloudflared` connector is separate: each tunnel runs two connector replicas by default (`connector.replicas` in the Gateway class configuration).

## Gateway API scope

Flareway implements `HTTPRoute`. `GRPCRoute`, `TLSRoute`, `TCPRoute`, and `UDPRoute` are not implemented. A listener whose `allowedRoutes.kinds` names any kind other than `HTTPRoute` reports `ResolvedRefs=False` with reason `InvalidRouteKinds`. To reach private TCP services, use a `NetworkRoute` or a [Direct tunnel](../get-started/direct-tunnels.md).

The controller does not claim these Gateway API Extended features in `GatewayClass.status.supportedFeatures`:

- `ClusterTrustBundle`
- `GatewayAddressEmpty`
- `GatewayAddressRoutability`
- `GatewayAddressRoutabilityCluster`
- `GatewayBackendClientCertificate`
- `GatewayFrontendClientCertificateValidation`
- `GatewayFrontendClientCertificateValidationInsecureFallback`
- `GatewayListenerFilters`
- `GatewayPort8080`
- `GatewayStaticAddresses`
- `ListenerSet`

Some of these are refused with a specific reason:

| Configuration | Result |
|---|---|
| `Gateway.spec.addresses` set, with or without a value (`GatewayAddressEmpty`, `GatewayAddressRoutability`, `GatewayAddressRoutabilityCluster`, `GatewayStaticAddresses`) | `Accepted=False`, reason `UnsupportedAddress`. Cloudflare owns the edge addresses. A Gateway with a public listener reports the tunnel's `<tunnel-id>.cfargotunnel.com` hostname as its address. |
| `Gateway.spec.tls` set | `Accepted=False`, reason `ListenersNotValid`. |
| `Gateway.spec.listeners[].filters` set (`GatewayListenerFilters`) | The listener reports `Accepted=False`, reason `UnsupportedValue`. |
| `Gateway.spec.allowedListeners.namespaces.from: None` | Accepted as a no-op. |
| `Gateway.spec.allowedListeners.namespaces.from: Same`, `All`, or `Selector` (`ListenerSet`) | `Accepted=False`, reason `ListenersNotValid`. |
| An `ExtensionRef` filter on a rule | The rule is invalid with reason `InvalidKind`. Flareway defines no extension filter kinds. |
| A `backendRef` to anything other than a core `Service` | Reason `InvalidKind`. An `ExternalName` Service is treated as not found. |

[HTTPRoute routing](http-routing.md) lists the supported features and what each unsupported one does to a route.

## Public listeners

A public listener is served by Cloudflare's edge, so it follows the edge's rules:

- Only `HTTP` on port 80 and `HTTPS` on port 443. Another port reports reason `PortUnavailable`; another protocol, including `TLS` passthrough, reports reason `UnsupportedProtocol`. In standard (non-conformance) mode, two public listeners (`HTTP` and `HTTPS`) cannot share the same normalized hostname (`Conflicted=True`, reason `HostnameConflict`).
- Every listener needs a `hostname`, and the hostname must be granted to the namespace by the `CloudflareAccount`.
- Cloudflare terminates TLS at the edge. A listener that sets `certificateRefs` is rejected with the message `edge-terminated listener must not reference certificates`. The only accepted TLS option is `flareway.bhyoo.com/edge-tls-mode`, set to `Full` or `Strict`.
- One hostname cannot be both public and private on the same Gateway. The `CloudflareTunnel` reports `hostname exposure must be unique per Gateway`; use separate hostnames.
- Cloudflare Universal SSL covers the zone apex and one level of subdomain. A hostname deeper than that, such as `a.b.example.com`, needs an edge certificate from Cloudflare Advanced Certificate Manager, which Flareway does not provision. A grant wildcard such as `*.example.com` also matches exactly one label.
- `HTTPRoute` redirects to a port other than 80 or 443 on a public hostname are compiled, but Cloudflare's edge does not serve that destination.

## Private listeners

A private listener is reached over WARP, and Envoy terminates TLS:

- Only `HTTPS`, on any port except the pod-internal reserved ports (`2000`, `8181`, `18000`, `18053`, `19000`, `19001`), which report `Accepted=False` with reason `PortUnavailable`. Envoy listens on the listener's declared port, because Cloudflare forwards the original destination port.
- Exactly one `certificateRefs` entry, naming a Secret you supply. Flareway does not issue certificates; use cert-manager or an internal CA.
- The account and devices need WARP setup: `DeviceSettings` with `gatewayProxyEnabled` and `gatewayUdpProxyEnabled` set to `true`, a `HostnameRoute` or `NetworkRoute` to the tunnel, a device profile that includes the private hostname ranges when it uses Include mode, no overlap between a hostname route and a fallback DNS suffix, and a compatible WARP client and Cloudflare plan.
- Origin JWT verification on a private listener with `originJWT.mode: Required` is allowed only on standard port `443` (`HTTPS`) with Cloudflare Gateway TLS decryption confirmed via `AccessApplication.spec.originJWT.assumeGatewayTLSDecryption: true` (private Gateway listeners accept only `HTTPS`, and Cloudflare Access injects `Cf-Access-Jwt-Assertion` over WARP only on standard `:443` HTTPS); private `HTTPS` listeners on any port other than `443` (including `:80`) require `originJWT.mode: Disabled`.
- Public carve-outs beneath a protected `AccessApplication` must use `PathPrefix` matches (`Exact` carve-outs under a protected parent are rejected because Cloudflare Access `Bypass` rules match prefixes).
- Per-path Access (`pathScope` or partial-host rule splits) and multiple `AccessApplication`s on the same hostname are not supported on Private HTTPS listeners (`Accepted=False` with reason `Invalid` or `Conflicted`); use separate hostnames instead.

Not verified live: a CoreDNS sidecar answers each private listener hostname `A` query with `127.0.0.1` (or the Pod IP for listeners recorded with `PodIPFallback`) and answers wildcard `AAAA` queries with empty `NOERROR` (NODATA) so that WARP traffic passes through Envoy without falling through to upstream DNS. That behavior is measured locally, but no live Cloudflare edge and WARP run has confirmed that the edge accepts a `127.0.0.1` answer for a private hostname.

If Envoy crashes or restarts after `cloudflared` has already started while the controller's xDS server is unreachable, `cloudflared` remains connected to Cloudflare's edge until Envoy receives xDS configuration again. On cold start under unmodified distroless images (`envoy` and `coredns`) and loopback-only `:19000`/`:18053`, native sidecar `startupProbe`s gate `cloudflared` on discovery unavailability and CoreDNS process startup: Envoy v1.40 can open `:19001/healthz` if it receives and NACKs an invalid first dynamic LDS push (while `AckTracker` holds `Gateway.Programmed=False`), and CoreDNS starts `:8181/ready` (local-node kubelet probe only, not opened in `NetworkPolicy`) in `OnStartup` before Caddy binds `127.0.0.1:18053` (unprivileged, zero extra Linux capabilities) and while `hosts` reads `/etc/hosts`. Reverse-order termination drains `cloudflared` before Envoy and CoreDNS stop. `cloudflared` also runs a `/healthcheck` `startupProbe` on `:2000`, and reads up to `4 MiB` from `/config`.

Each Gateway's compiled Cloudflare tunnel state must also fit within the `CloudflareTunnel.status` schema bounds (`256` `hostnames`, `64` `listeners`, and `256` `protectionDomains` per listener). Exceeding these bounds in normal operation rejects compilation with `ConfigApplied=False` (`ConfigurationError`) and `Gateway.Programmed=False` (`Invalid`) before publishing the full configuration, preserving any active last-known-good configuration unless the oversized configuration introduces or retains a security block (revocation, grant/Access denial, or disappeared active host) affecting an active tunnel; in that security-block case, Flareway first publishes a status-bounded security-priority (or fail-closed when blocked entries exceed caps) subset to Envoy and Cloudflare (preserving applied `CloudflareTunnel.status.hostnames` until remote push completes and both Envoy and every active `cloudflared` Pod acknowledge the new configuration) before reporting `ConfigurationError`.

[Reach private Services over Cloudflare WARP](../get-started/private-services-over-warp.md) walks through the setup.

## Cloudflare edge limits and long streams

Cloudflare's own limits apply to every public hostname, whatever the origin allows. Cloudflare waits 100 seconds for response headers (Enterprise plans can raise this), caps request bodies by plan (100 MB on Free and Pro), and closes WebSockets idle for 100 seconds. Server-sent events must not be buffered.

For long streams, set `timeouts.request: 0s` on the `HTTPRoute` and raise `proxy.streamIdleTimeout` in the Gateway class configuration (the chart default is `1h`). These settings configure the origin data plane only. Long streams through the edge, such as a 150-second SSE stream or a response whose first byte arrives after 120 seconds, have not been measured live.

## Timing

Access revocation is bounded by token expiry. Cloudflare propagates a revoked session to its edge in about 20 to 30 seconds, but `cloudflared` and Envoy validate Access JWTs without calling Cloudflare, so a signed token stays valid at the origin until its `exp` time.

Out-of-band edits are detected after a delay. Changes made through Kubernetes apply at once. Edits made in the Cloudflare dashboard or by another tool are found by a periodic sweep. Its default intervals are 60 seconds for Access objects, 5 minutes for tunnels, DNS, and private routes, and 30 minutes for device and organization settings. Between completed passes the sweep waits the interval plus up to 20% jitter, and sweep duration, rate limiting, and API failures can delay detection further, so treat these as polling intervals rather than deadlines. The Helm chart sets the intervals with its `reconcile.freshness` values.

Cloudflare API calls share a fixed budget. Reconcilers use 3.5 requests per second and the drift sweep uses 0.5, which keeps both inside Cloudflare's account limit of 4.0 requests per second.

[Drift detection and Cloudflare API budget](../operations/freshness-and-drift.md) explains the freshness grades and how to tune them.

## API and support

The API version is `flareway.bhyoo.com/v1alpha1`. Only the most recent release receives fixes; there is no long-term support line and no backport policy. See the [security policy](../SECURITY.md) for how to report a vulnerability.

Next: [Install Flareway](../get-started/install.md).
