# Security and privacy model

The resolver trusts an IP lease for plain DNS and DoT; a shared NAT address is not a device identity. A mobile network IP change requires reactivation. Authenticated DoH uses a separate high-entropy secret and extends the source lease after a valid DNS request. Per-device mode stores independent activation/DoH digests in a private local catalog; removed or changed tokens cannot renew leases after a valid reload. A managed device has one current IPv4 grant; multiple managed devices behind the same NAT can each grant that IP. Revocation removes only matching grants and closes existing relays when the final grant is gone; sweep closes relays shortly after expiration. Same-IP users still share IP-level access. Legacy mode uses shared credentials; it cannot be enabled together with device mode. Leases exist in memory, are bounded, and expire. DoH clients with the URL can use it until rotation/revocation; do not share screenshots or URLs.

- No general recursion for unauthorized IPs. The exact portal name alone can bootstrap under a small global rate limit.
- Relay only allows configured TLS SNI destinations, resolves a public IPv4 then dials that exact IP, excludes gateway/private/reserved space, and does not decrypt TLS. A permitted remote service can still implement arbitrary functionality: do not grant access to unknown users or generic forwarding endpoints.
- Bound relay handshakes, active relay and resolving concurrency; request limits are coarse, not a substitute for host firewall or DoS protection.
- Do not enable HTTP access logging at Caddy. The provided config excludes HTTP access/error loggers, and gateway avoids logging request URIs and client addresses (including unmatched tcpproxy log output). If modifying config verify with throwaway credentials and both accepted/rejected requests; never log raw DoH paths or DNS questions.
- Default upstream queries (including relay address discovery) use TLS with hostname verification and a host CA bundle; explicit all-plaintext mode is supported, never an automatic downgrade. Upstream operators can still see queries, TLS does not prove DNSSEC validation, and cache data is bounded and transient.
- IPv4-only listener and relay in this version. No ECH, QUIC/UDP relay, or complete anonymity. Do not promise provider availability.
- Restrict root access, run dedicated host, protect .env and device catalog (hashes) and any saved credentials.txt (plaintext), rotate/revoke if exposed. The local device management CLI is operator-only, not a public mutation API. Publish only source, examples and artifacts.

Disclosure: use a private GitHub vulnerability report after repository security reporting is configured; do not post credentials or raw client requests in public issues.

## Optional administration
The read-only status endpoint is disabled unless a separate nonzero ADMIN_SHA256 is configured. The portal uses Bearer authentication over HTTPS, never an admin code in a URL, cookie or browser persistent storage. Admin digests cannot equal legacy or device digests (including on reload). The status view contains aggregate counts and operator-assigned device IDs only, no addresses, queried names, secrets or hashes; it cannot mutate catalogs. Treat machine-local access as trusted and never enable raw authorization logging.

Exact direct-host rules override suffix relay selection, including stale forced SNI requests to the relay. They are operator-controlled; the DNS path returns ordinary upstream answers, not hardcoded IPs. HTTP/2 cross-origin reuse on a shared gateway IP remains an architectural limitation when all overlapping origins require relay access. Existing client connections may need to be reopened after a policy change.

### Optional managed mode

Browser writes are disabled by default. The separate [managed mode](management.md) requires an independent admin digest and a private state directory. Configuration writes are validated, revision-checked, rate-limited and atomically persisted; audit events describe configuration changes only. A privileged administrator or host operator can change policy and revoke grants. Protect the admin credential and state backups. This is not a tamper-proof audit or an independent security certification.
