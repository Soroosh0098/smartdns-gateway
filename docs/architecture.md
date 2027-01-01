# Architecture

```text
Authorized client ── DNS UDP/TCP :53 ─┐
                  ───── DoT :853 ─────┤ Go DNS resolver ── authenticated DNS-over-TLS upstream (default)
                  ─ HTTPS/DoH :443 ───┤
                                      │
Browser ── TLS ClientHello :443 ──────┤ SNI router
                   portal hostname ───┴─ Caddy loopback :443 ── Go API :8081
                   selected hostname ── authorization ── exact public IPv4 :443
```

Only the portal can bootstrap before activation. A private code grants the current IPv4 a short lease; a separate DoH code also grants a lease upon a valid DNS request. Optional device mode attributes grants to independently revocable credentials; each managed device roams between addresses and shares IP-level access at NAT. Leases, cache and probes are transient. HTTPS requests for the portal reach Caddy over loopback via a trusted PROXY header. Caddy replaces the internal client-IP header. The host must be dedicated/trusted: another local process able to reach the internal API or loopback listener may bypass this boundary.

Ordinary DNS queries use bounded TTL-aware caching and explicitly configured public IPv4 upstreams, using verified TLS by default. Selected A records are synthesized with the gateway IP; incompatible selected AAAA and HTTPS/SVCB records receive empty responses. Synthetic answers never assert authenticated data. The gateway does not independently validate upstream DNSSEC. The TLS relay never terminates selected sites' TLS connections; it checks the domain suffix, current lease and destination public IPv4, then connects to that exact address. There is no generic HTTP forwarding, QUIC or arbitrary port forwarding.

A status-page probe issues a short-lived random token, asks the browser to resolve the token under the portal's probe subdomain, then checks whether the lookup reached the resolver. A successful probe is not proof of application sign-in or media availability, and a browser can use its own resolver.

## Implementation map

- config.go and service.go: configuration validation, construction and reload.
- access.go, devices.go, limits.go: bounded device/IP leases, local credential management, revocation and connection limits.
- catalog.go, resolver.go, upstream.go, cache.go: suffix selection, DNS handling, verified upstreams and bounded cache.
- relay.go: restricted TLS forwarding and certificate lookup.
- http.go, probe.go, admin.go, management.go, site/: API, connection-check UI, independent read-only administration and opt-in atomic configuration management.
- main.go: listeners, signal handling, and CLI entry points.

This first implementation keeps one Go package and one binary, split by responsibility; independent packages are a later refactor if test boundaries justify them. No database or build toolchain is installed inside the runtime image.
Exact direct-host exceptions are checked before suffix selection for both DNS rewriting and SNI relay. The selected and direct catalogs reload atomically together. This avoids shared-IP HTTP/2 coalescing for directly reachable hosts; it does not inspect encrypted HTTP authority or change TLS.

## Optional dual-stack listener and additional client portal names (0.15 preview)

The default remains exactly the original IPv4 and single-host deployment.
Operators can explicitly set PUBLIC_IPV6 to one assigned global IPv6 address,
and PUBLIC_ALIASES to up to three non-overlapping validated DNS hostnames.
Neither option changes DNS records, firewall rules or certificate issuance by
itself. They must be staged, rehearsed and verified on a host with actual
IPv6 routing and DNS ownership before activation. A client gets an exact
address-scoped roaming grant; static access remains IPv4-only. Unconfigured
IPv6 and private/special IPv6 sources are rejected. The relay's outbound
destination policy remains public IPv4-only, with all prior SSRF and
destination checks retained. For a selected destination, IPv6 clients get
only the synthetic AAAA listener, IPv4 clients get only the synthetic A
listener, and incompatible HTTPS/SVCB hints remain suppressed. This is not
a device firewall or a claim that IPv6-only applications always work.
Ordinary direct resolution still returns upstream answers.

Additional hostnames are protected from destination relay/deny conflicts and
their random probe subdomains are recognized. Current and historical policy
rules are validated against every alias. The Go public TLS router sends each
configured client hostname to Caddy; DoT selects its matching certificate.
Custom mode requires the protected certificate/key pair to validate against
every name. Admin APIs are deliberately restricted to the primary hostname
and client API Origin is pinned to the exact requested configured hostname.
The QR still points to the primary portal.

For an operator-controlled migration, provision DNS-only A records and, only
after successful IPv6 verification, AAAA records for the names you control.
Stage a matching Caddyfile: include each hostname in the HTTPS site address
list, bind the HTTP ACME/redirect listener to both explicitly assigned IPs,
use per-request host in the HTTPS redirect, and include each portal probe
suffix in the restrictive connect-src CSP while preserving all security
headers and the loopback PROXY protocol checks. Verify HTTPS/DoT certificates
for every name, actual network probes, authorization and unactivated negative
controls separately from IPv4 and IPv6. Keep the primary hostname reachable;
rollback with the original config, and reconcile newer grants before using
an older IPv4-only binary. Never open a public unauthenticated resolver or
add an unverified DNS record. Native IPv6 and alias fixtures do not certify
physical mobile networks; operators must verify their own deployment.

Instead of editing the candidate Caddyfile by hand, the local operator can
set the proposed validated configuration and run
`smartdns-gateway gateway-render-caddy NEW_CADDYFILE`. The output is an
exclusive candidate file with per-host CSP, Caddy loopback proxy protocol
and certificate mode. It is not applied. CI validates a synthetic dual-stack,
multi-name candidate through the pinned Caddy image.
