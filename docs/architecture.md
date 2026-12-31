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
