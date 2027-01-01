# SmartDNS Gateway

[![Full CI](https://github.com/Soroosh0098/smartdns-gateway/actions/workflows/ci.yml/badge.svg?branch=main&event=push)](https://github.com/Soroosh0098/smartdns-gateway/actions/workflows/ci.yml?query=branch%3Amain+event%3Apush) [![Go quality and coverage gate](https://github.com/Soroosh0098/smartdns-gateway/actions/workflows/quality.yml/badge.svg?branch=main&event=push)](https://github.com/Soroosh0098/smartdns-gateway/actions/workflows/quality.yml?query=branch%3Amain+event%3Apush) [![Dependency security](https://github.com/Soroosh0098/smartdns-gateway/actions/workflows/security.yml/badge.svg?branch=main&event=push)](https://github.com/Soroosh0098/smartdns-gateway/actions/workflows/security.yml?query=branch%3Amain+event%3Apush)

[فارسی](README.fa.md) · [Third-party notices](NOTICE.md)

A small self-hosted DNS gateway for private network access using Go and Caddy. Open-source release candidate, not independently security-certified. See [security model](docs/security.md).

- DNS over UDP/TCP, TLS (DoT) and HTTPS (DoH)
- Explicit, operator-controlled DNS policy, exact direct-host exceptions and optional selective TLS passthrough (no TLS interception).
- Roaming IP leases, optional per-device activation/DoH credentials and revocation.
- Bounded positive/negative DNS caching and authenticated DNS-over-TLS upstreams.
- Optional bilingual dashboard with independent credentials, aggregate health, and explicitly opt-in configuration management.
- Genuine resolver connection test, bounded request/connection resources, hot reload of domain rules.
- Static Go binary; build outside Docker. No database or compiler in the runtime image.

## Automated quality checks

The badges report the latest push to `main` and link to the underlying GitHub Actions results. Full CI runs backend and browser regression tests, validates multi-architecture packages, and rehearses rollback. Go quality checks formatting, module integrity, static analysis (`go vet`), race tests and a minimum **65% aggregate Go statement coverage**; the workflow summary and artifact contain the measured percentage. Dependency security runs `govulncheck` and an npm production dependency audit that fails on high or critical findings. A passing badge is evidence of those checks, not a security certification or proof of defect-free code.

## Recommended installation: managed dashboard

The managed setup is the recommended new-install path. It generates an independent
administrator code, a private empty client/routing configuration and the
isolated gateway and backup controllers. Build and verify the externally
compiled release first, or use the signed published server archive:

1. Verify the archive's exact source commit and build attestation using the
   [release verification and installation guide](docs/release-deployment.md).
2. Prepare a dedicated Linux host and DNS-only A record. Optional AAAA is
   supported only with an assigned global IPv6 address and provider DNS record.
3. Run the verified installer as described in the guide, then keep the generated
   private administrator credential and independent recovery key safe.
4. Sign in at `https://YOUR_DNS_HOST/admin.html`. The Overview setup checklist
   links to real Gateway, Clients, Diagnostics and Operations controls. Create
   a client, select expiry/lease, and share its private activation/DoH details.
5. Verify the real DNS path from an authorized device; download an encrypted
   host recovery bundle and independently protect the key.

The dashboard can manage gateway configuration, TLS certificates, routing,
clients, ad-block exceptions, backup schedule, restoration previews, cache
operations, session revocation and release discovery. To protect the host,
it has no Docker socket or arbitrary shell access; verified host rollouts use
the separate deployment procedure. Compact runtime binaries and static Next.js
assets are built outside Docker. See [release readiness](docs/verification.md)
for test scope and remaining external gates.

## Optional legacy quick start (Linux, public IPv4)


Requirements: Go toolchain matching go.mod for the external build (omit Go and skip step 3 when using a verified prebuilt archive), Docker with Compose, OpenSSL, public IPv4 assigned on the host, a hostname with an A record to that address. Use DNS-only rather than an HTTP CDN proxy. Ports TCP/UDP 53, TCP 80/443/853 must be available; restrict unrelated services. Never deploy with generic public recursion.

1. Clone the source locally. Generate separate random codes:

   `sh scripts/init.sh YOUR_PUBLIC_IP dns.example.net`

2. Review `.env` and save `credentials.txt` privately. Neither belongs in a public repo. Configure `config/domains.txt` (empty by default). Optional examples are not enabled automatically. The operational catalog is kept as an ignored local file pending provenance review.
3. Build **on the host**: run `sh scripts/build-ui.sh`, then `sh scripts/build.sh amd64` (or arm64). Prebuilt release archives already include the static UI.
4. Build the runtime image and validate configuration:

   ```sh
   docker compose build resolver
   docker compose run --rm --no-deps resolver check-config
   docker compose config --quiet
   docker compose up -d
   ```

5. Open HTTPS at your hostname. Activate the current network with your own activation code; set the DNS server IP, or Android Private DNS hostname for DoT. For supported DoH clients, use the separate private URL from credentials.txt. Test via the status page.

Caddy needs a public certificate; verify certificate readiness and all protocols before relying on the service. Host networking is intentionally Linux-only in this deployment.

## Per-device access (recommended for multiple devices)

For a new install, use `sh scripts/init.sh YOUR_PUBLIC_IP dns.example.net --devices` instead of step 1. Build the Linux binary (step 3), then run these local commands on the host. A developer archive already includes the binary.

```sh
./bin/smartdns-gateway-linux device-add config/devices.local.json phone
./bin/smartdns-gateway-linux device-add config/devices.local.json laptop
./bin/smartdns-gateway-linux device-list config/devices.local.json
```

Save the two codes per device privately. Use its activation code in the portal and its separate DoH code in `https://YOUR_DNS_HOST/dns-query/DOH_CODE`. The JSON catalog contains hashes only, is ignored in Git, and is mounted read-only to the service. Start the service after generating at least one device. The device mode is explicitly selected by `DEVICES_PATH=/app/config/devices.local.json`; shared `ACTIVATION_SHA256` and `DOH_SHA256` must be empty in this mode. An empty catalog denies all ordinary traffic.

For an existing legacy deployment, generate a fresh device catalog with `device-add`, set `DEVICES_PATH`, clear both shared hashes in `.env`, validate the new config and recreate only the resolver. This intentionally clears existing legacy leases. Never publish your own `.env`, catalog or generated codes. Manage the file through one local operator at a time (the CLI has an exclusive writer lock). If a crashed writer leaves a lock file, confirm no writer is active before removing it.

To revoke access:

```sh
./bin/smartdns-gateway-linux device-revoke config/devices.local.json phone
docker compose kill -s HUP resolver
```

The resolver loads valid catalog changes without restarting and removes grants from removed/rotated devices immediately, closing active TLS relay connections when the source IP loses its last grant. Expiration closes such connections within the periodic 5-second sweep. One managed device roams to one current authorized IPv4 or IPv6 at a time and may also have an explicitly approved static IPv4; multiple managed devices at a shared carrier IP may retain independent grants, but a shared IP is still not an authenticated individual device. Legacy shared credentials retain their old lease behavior.

## Encrypted upstreams and cache

The default is `UPSTREAMS='tls://1.1.1.1:853#one.one.one.one,tls://8.8.8.8:853#dns.google'`. Each TLS endpoint uses an explicit public IPv4 plus verified certificate hostname. The Linux host CA bundle is mounted read-only (default `/etc/ssl/certs/ca-certificates.crt`, override with `CA_BUNDLE_PATH` for other distributions). The resolver uses the same upstream policy for relay address lookup and normal DNS; no implicit plaintext fallback. If outbound port 853 is unavailable, an operator may explicitly select a plaintext-only list such as `UPSTREAMS=udp://1.1.1.1:53,udp://8.8.8.8:53`; mixing transport types is rejected. Outbound failures return SERVFAIL rather than stale answers. Sources: [Cloudflare DoT](https://developers.cloudflare.com/1.1.1.1/encryption/dns-over-tls/), [Google secure DNS](https://developers.google.com/speed/public-dns/docs/secure-transports).

`CACHE_SIZE=1024` (0 disables, maximum 4096) and `CACHE_MAX_TTL=10m` (1s–1h) control a bounded in-memory LRU cache with an additional approximate 8 MiB memory-cost cap. Record TTLs age; negative entries require an enclosing SOA and use its minimum/TTL ([RFC 2308](https://www.rfc-editor.org/info/rfc2308/)). Truncated responses, zero TTL, excessive size, network/server failures, and EDNS options are not cached. CD/DO/AD request variations are kept separate. The cache is not a DNSSEC validator, does not persist to disk and never caches the synthetic policy/probe responses. The gateway still trusts its configured resolver and does not hide traffic from that resolver.

## Optional DNS ad blocking

Managed installations can install a separately sourced and validated domain list, then explicitly enable filtering in the **Ad blocking** panel. Manual routing and deny policies remain authoritative, private DNS authorization is unchanged, and the filter is off by default. The dashboard offers an exception list, aggregate counts and non-query domain preview. See [operator setup and list updates](docs/management.md#ad-blocking-018-preview).

## Administration dashboard (optional)

Disabled by default. Generate an independent administrator code on the local host:

```sh
./bin/smartdns-gateway-linux admin-token
```

Save the displayed code privately and set **only the displayed `ADMIN_SHA256` digest** in `.env`. It must differ from every activation and DoH digest. Validate the configuration and recreate just the resolver (`docker compose up -d --no-deps resolver`). Visit `https://YOUR_DNS_HOST/admin.html` and enter the admin code. The code is sent once over HTTPS and exchanged for an opaque, Secure, HttpOnly, SameSite=Strict session cookie. Refreshes stay signed in; the server expires sessions after 30 minutes idle or eight hours absolute, or on sign-out or resolver restart. The raw admin code is never stored in the URL, cookies or browser storage. Operator clients may continue using a Bearer header. Sign out when finished. To disable, remove the hash and recreate the resolver.

**Advanced managed domain policy (0.9):** Configure direct, selected TLS relay or deny rules by exact hostname or suffix, compare the saved policy with an unsaved draft, and load recent policy history as a new draft. Deny wins, then direct, then selected relay; within an action exact host wins over the longest matching suffix. Unlisted destinations remain direct. Public suffixes such as `ir` may be direct exceptions, not relay catch-alls. The gateway/probe namespace is protected. A DNS deny rule prevents gateway resolution and new SNI relay connections, not arbitrary client traffic through other resolvers or hardcoded IPs. See [policy precedence and recovery](docs/management.md).

**Managed access settings (0.8):** Device labels, disable/enable, an optional per-device roaming duration, an approved exact static IPv4 with optional expiry, and restart-safe roaming grants. Static access is an IP-level grant, not proof of device identity; approve only addresses the user controls, never a shared mobile/carrier address. See [management and recovery](docs/management.md).

The dashboard shows active managed-device grants, active networks/relay counts, aggregate DNS and upstream attempt counters, cache statistics, rule count and uptime. It does not expose roaming client IPs, DNS query names, credential hashes or browsing history. The authenticated access-settings editor shows only the administrator-configured static address, if any. By default device modifications are operator-only via CLI and the admin API is read-only. A separate opt-in [managed mode](docs/management.md) enables transactional device and policy changes, explicit credential sharing and a bounded configuration audit. The 0.4 preview adds offline migration, validated private backup and restore-candidate commands. Status is an aggregate snapshot, not an individual-device traffic monitor or proof that an external service is available.


## Defensive limits

The 0.7 preview separates validated DoH and administrator request budgets from public traffic, bounds TCP and DoT connections, and limits activation and probe creation. See [security and privacy model](docs/security.md) for precise limits and the shared-NAT trade-off.

## Verified release staging

The 0.6 preview adds a separate [release verifier and rollback rehearsal](docs/release-deployment.md). It checks a trusted archive checksum, exact clean Git build identity, architecture and safe package contents before optionally staging a new private directory. It never deploys automatically.

## Web interface (Next.js)

The complete bilingual portal and admin dashboard are now a statically exported Next.js UI. Build with `sh scripts/build-ui.sh` before packaging from source; prebuilt release archives already include the export. Go and Caddy remain the only runtime services, with no Node server. See [UI build and security guide](docs/ui.md).

## Client diagnostics

The optional separate [smartdns-check CLI](docs/client-diagnostics.md) verifies real UDP, TCP, DoT and opt-in authenticated DoH from the client network. It is cross-built for Linux, Windows and macOS, never changes system DNS, and uses the genuine gateway probe rather than an arbitrary successful response.

## Policy and maintenance

Use `config/direct-hosts.txt` for **exact hostnames** that must resolve normally even if a selected suffix includes them. An example for networks that can reach GitHub directly is `github.com` and `www.github.com` (one line each). `raw.githubusercontent.com` and other selected hosts remain routed. You may instead use an ignored `config/direct-hosts.local.txt` with `DIRECT_HOSTS_PATH=/app/config/direct-hosts.local.txt`. No wildcard or suffix matching is used. Change the catalogs and signal SIGHUP; both are validated before the routing policy is replaced. Invalid configuration preserves the previous policy. Existing leases remain intact.

Why: HTTP/2 clients can reuse a TLS connection for different origins when their DNS destinations and certificate authorities overlap. Sending unrelated origins to one SNI-based gateway address can cause the second origin to reach the first origin's backend. A direct exception prevents that common-IP case for a reachable site without intercepting TLS. It is not a universal fix when direct access is unavailable; use separate routing addresses for overlapping origin groups or a compatible explicit proxy. See [RFC 9113 §9.1.1](https://www.rfc-editor.org/rfc/rfc9113.html#section-9.1.1).

Edit `config/domains.txt` with one exact suffix per line (comments with #). The default catalog is empty so no destination is forwarded by default. A selected A query returns the gateway IPv4; AAAA/HTTPS/SVCB return no records. This is a deliberate local policy, not a DNSSEC-authenticated answer. Other requests use the configured upstream DNS. Default upstreams use authenticated DNS-over-TLS; explicit plaintext configuration is supported without silent downgrade. Use a DNS-only A record for the portal. The gateway is not a full VPN, does not relay QUIC or arbitrary traffic, and cannot guarantee service or account availability. Observe applicable laws and service policies.

Validate changed config before signaling a reload with `docker compose kill -s HUP resolver`. The directory mount permits atomic file replacement; malformed lists retain the last valid configuration. Reload retains active leases. In managed mode 0.8 persists unexpired roaming grants in a protected local checkpoint and reconstructs approved static grants from state; legacy/file-mode leases remain volatile. The first upgrade from older versions requires one reactivation. The next restart may shorten a renewed roaming lease by at most the checkpoint interval. To rotate credentials, regenerate *separately*, coordinate clients, update hashes and recreate resolver, not the database (none). Retain previous images and protected config for rollback.

## Developer archives

Download checksum-verified development archives from a successful `main` run in GitHub Actions, or run `sh scripts/package.sh amd64` (or `arm64`) from the source checkout to create a local development archive and checksum under bin/releases. It includes a prebuilt binary and a fresh empty policy, not your working configuration or credentials. These are development builds, not a stable release.

## Development

```sh
go test ./...
go vet ./...
go test -race ./...  # supported host C compiler required
```

Status: v0.16.0 development preview. A stable release still requires full external integration testing and independent security review. See [roadmap](docs/roadmap.md).

## License

Apache-2.0, with third-party notices in NOTICE.md and third_party/.
