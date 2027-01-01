# Security and privacy model

The resolver trusts an IP lease for plain DNS and DoT; a shared NAT address is not a device identity. A mobile network IP change requires reactivation. Authenticated DoH uses a separate high-entropy secret and extends the source lease after a valid DNS request. Per-device mode stores independent activation/DoH digests in a private local catalog; removed or changed tokens cannot renew leases after a valid reload. A managed device has one current roaming IPv4 grant and may additionally have one explicitly operator-approved exact public static IPv4 grant; multiple managed devices behind the same NAT can each grant that IP. Revocation removes only matching grants and closes existing relays when the final grant is gone; sweep closes relays shortly after expiration. Same-IP users still share IP-level access. Legacy mode uses shared credentials; it cannot be enabled together with device mode. Roaming leases are bounded and expire. Managed mode 0.8 checkpoints unexpired roaming grants to a private 0600 file; it contains the device ID, currently authorized address, absolute expiry and a fingerprint derived from credential digests and access generation, never a plaintext credential or query history. Grants are checked against the exact managed revision and credential fingerprint on restart. Static grants are explicit administrator settings, not self-service registration or an unrestricted prefix allowlist. Disable/revoke/rotate and policy changes invalidate prior roaming grants. Checkpoint failures cannot move or extend an uncommitted grant, and mismatched or invalid checkpoints fail closed. DoH clients with the URL can use it until rotation/revocation; do not share screenshots or URLs.

- No general recursion for unauthorized IPs. The exact portal name alone can bootstrap under a small global rate limit.
- Relay only allows configured TLS SNI destinations, resolves a public IPv4 then dials that exact IP, excludes gateway/private/reserved space, and does not decrypt TLS. A permitted remote service can still implement arbitrary functionality: do not grant access to unknown users or generic forwarding endpoints.
- Bound relay handshakes, active relay and resolving concurrency; request limits are coarse, not a substitute for host firewall or DoS protection.
- Do not enable HTTP access logging at Caddy. The provided config excludes HTTP access/error loggers, and gateway avoids logging request URIs and client addresses (including unmatched tcpproxy log output). If modifying config verify with throwaway credentials and both accepted/rejected requests; never log raw DoH paths or DNS questions.
- Default upstream queries (including relay address discovery) use TLS with hostname verification and a host CA bundle; explicit all-plaintext mode is supported, never an automatic downgrade. Upstream operators can still see queries, TLS does not prove DNSSEC validation, and cache data is bounded and transient.
- IPv4-only listener and relay in this version. No ECH, QUIC/UDP relay, or complete anonymity. Do not promise provider availability.
- Restrict root access, run dedicated host, protect .env and device catalog (hashes) and any saved credentials.txt (plaintext), rotate/revoke if exposed. The local device management CLI is operator-only, not a public mutation API. Publish only source, examples and artifacts.

Disclosure: use a private GitHub vulnerability report after repository security reporting is configured; do not post credentials or raw client requests in public issues.

## Optional administration
The read-only status endpoint is disabled unless a separate nonzero ADMIN_SHA256 is configured. The admin page exchanges the independent code over HTTPS for a random opaque, Secure, HttpOnly, SameSite=Strict host-only session cookie. Only SHA-256 digests of session identifiers are held in bounded server memory; cookie-authenticated writes and login/logout require the exact HTTPS Origin. The raw admin code never appears in a URL, cookie or browser storage. Sessions expire after 30 minutes idle or eight hours absolute and are revoked by logout or resolver restart. CLI Bearer authentication remains supported. Admin digests cannot equal legacy or device digests (including on reload). The status view contains aggregate counts, operator-assigned device IDs/labels and access status, no roaming addresses, queried names, secrets or hashes; it cannot mutate catalogs. Only the authenticated management snapshot/editor shows administrator-configured static addresses. Treat machine-local access as trusted and never enable raw authorization logging.

Managed 0.9 policy evaluates protected gateway/probe first; deny exact/suffix before any direct rule, and direct exact/suffix before any selected relay. Within an action the exact host or longest literal suffix wins. Denied queries return REFUSED without upstream lookup and denied/direct SNI cannot start a relay, including stale forced DNS answers. Public suffixes can be direct/deny rules (a deny ancestor of the protected gateway is rejected), never relay rules. Unlisted names stay direct. This is DNS/SNI policy, not a firewall; cached client answers, DNS through another resolver, direct IP connections, aliases and established TLS connections may outlive edits. No unrestricted relay, wildcard destination, or arbitrary port forwarding. HTTP/2 cross-origin reuse on a shared gateway IP remains an architectural limitation when all overlapping origins require relay access. Existing client connections may need to be reopened after a policy change.

### Optional managed mode

Browser writes are disabled by default. The separate [managed mode](management.md) requires an independent admin digest and a private state directory. Configuration writes are validated, revision-checked, rate-limited and atomically persisted; audit events describe configuration changes only. A privileged administrator or host operator can change policy and revoke grants. Protect the admin credential and state backups. This is not a tamper-proof audit or an independent security certification.

## 0.7 defensive request controls

- The HTTP API separates anonymous/public traffic, credential-verified DoH, and authenticated administration into independent bounded per-second budgets. An anonymous request cannot consume the authenticated reservation. Public requests: 120/s aggregate and 30/s per source. Authenticated DoH: 240/s aggregate and 200/s per source, plus the existing DNS lease limits. Authenticated admin: 40/s aggregate and 15/s per source, plus the existing 20/min write limit.
- Activation submissions additionally have a 128/min aggregate and 12/min per source budget. Probe creation has a 256/min aggregate and 12/min per source budget; status polling is separate. This keeps one source from filling all 1024 short-lived probe slots. Counters use bounded, in-memory fixed windows; source addresses are not displayed, persisted, or logged. A shared carrier NAT shares its source budget. A fixed-window boundary permits a short burst; these controls are not protection against all volumetric or distributed denial-of-service attacks.
- Activation accepts JSON with a proper media type, one strict object and no unknown fields or trailing JSON. A structurally valid but prohibited authenticated DoH question returns DNS REFUSED without creating, renewing or roaming an IP grant. Device credential hashing is performed once per authentication and every bounded device entry is compared.
- TCP DNS and DoT each bound accepted connections to 128, including sockets before the TLS handshake. The existing TLS relay limit is separate. Certificate reads are cached for 30 seconds; failed refreshes retry after two seconds, temporarily retaining a still-valid previous certificate, never an expired or hostname-mismatched certificate.
- The admin dashboard exposes aggregate throttling counters only. A slow authenticated configuration request body does not hold the state mutation lock during parsing. Existing revision checking and atomic state persistence still apply.
- No changes are made to OS firewall rules, Caddy logging defaults, TLS verification, or the default empty routing policy. This is a defensive improvement, not an independent security audit or an availability guarantee. Use host-level traffic protections where necessary.

## Operational audit and session containment (0.22)

Privileged controller actions now record bounded typed outcomes (job ID,
action, configuration revision, completion time, success/failure). The runtime
audit similarly records cache clearing, list refresh, routing restoration and
administrator-session revocation. No request bodies, certificate keys,
client addresses or DNS question names are retained. The API exposes only
authenticated aggregate administrative events, not a browsing log. Each worker
retains at most 200 events; the dashboard combines the 200 most recent.
This is not a tamper-proof security audit, and host-level compromise can change
local files. If an audit write fails after a controller action completed, its
durable result prevents reexecution; pending stays visible until audit
persistence can complete. Audit corruption is explicitly surfaced.

Administrators may sign out all browser sessions using the confirmed action
in Operations. It revokes current opaque sessions, clears the requesting
browser cookie and requires reauthentication. It does not rotate the existing
administrator bearer credential, revoke client access or cancel already
authorized in-flight operations. If the administrator code may have been
exposed, separate coordinated credential rotation remains necessary;
do not infer that browser logout resolves stolen bearer credentials.
