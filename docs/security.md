# Security and privacy model

The resolver trusts an IP lease for plain DNS and DoT; a shared NAT address is not a device identity. A mobile network IP change requires reactivation. Authenticated DoH uses a separate high-entropy secret and extends the source lease after a valid DNS request. Leases exist in memory, are bounded, and expire. DoH clients with the URL can use it until rotation; do not share screenshots or URLs.

- No general recursion for unauthorized IPs. The exact portal name alone can bootstrap under a small global rate limit.
- Relay only allows configured TLS SNI destinations, resolves a public IPv4 then dials that exact IP, excludes gateway/private/reserved space, and does not decrypt TLS. A permitted remote service can still implement arbitrary functionality: do not grant access to unknown users or generic forwarding endpoints.
- Bound relay handshakes, active relay and resolving concurrency; request limits are coarse, not a substitute for host firewall or DoS protection.
- Do not enable HTTP access logging at Caddy. The provided config excludes HTTP access/error loggers, and gateway avoids logging request URIs and client addresses (including unmatched tcpproxy log output). If modifying config verify with throwaway credentials and both accepted/rejected requests; never log raw DoH paths or DNS questions.
- TLS transport to gateway is not a guarantee of upstream confidentiality. Plain upstream DNS can expose queried names to upstream resolvers.
- IPv4-only listener and relay in this version. No ECH, QUIC/UDP relay, or complete anonymity. Do not promise provider availability.
- Restrict root access, run dedicated host, protect .env (hashes) and credentials.txt (plaintext), rotate if exposed. Publish only source, examples and artifacts.

Disclosure: use a private GitHub vulnerability report after repository security reporting is configured; do not post credentials or raw client requests in public issues.
