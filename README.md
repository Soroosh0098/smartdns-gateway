# SmartDNS Gateway

[فارسی](README.fa.md) · [Third-party notices](NOTICE.md)

A small self-hosted DNS gateway for private network access using Go and Caddy. Open-source development preview, not security-certified. See [security model](docs/security.md).

- DNS over UDP/TCP, TLS (DoT) and HTTPS (DoH)
- Explicit, operator-controlled DNS policy; optional selective TLS passthrough (no TLS interception).
- Roaming IP leases for native DNS clients, plus a separate DoH credential.
- Genuine resolver connection test, bounded request/connection resources, hot reload of domain rules.
- Static Go binary; build outside Docker. No database or compiler in the runtime image.

## Quick start (Linux, public IPv4)

Requirements: Go toolchain matching go.mod for the external build (omit Go and skip step 3 when using a verified prebuilt archive), Docker with Compose, OpenSSL, public IPv4 assigned on the host, a hostname with an A record to that address. Use DNS-only rather than an HTTP CDN proxy. Ports TCP/UDP 53, TCP 80/443/853 must be available; restrict unrelated services. Never deploy with generic public recursion.

1. Clone the source locally. Generate separate random codes:

   `sh scripts/init.sh YOUR_PUBLIC_IP dns.example.net`

2. Review `.env` and save `credentials.txt` privately. Neither belongs in a public repo. Configure `config/domains.txt` (empty by default). Optional examples are not enabled automatically. The operational catalog is kept as an ignored local file pending provenance review.
3. Build **on the host**: `sh scripts/build.sh amd64` (or arm64).
4. Build the runtime image and validate configuration:

   ```sh
   docker compose build resolver
   docker compose run --rm --no-deps resolver check-config
   docker compose config --quiet
   docker compose up -d
   ```

5. Open HTTPS at your hostname. Activate the current network with your own activation code; set the DNS server IP, or Android Private DNS hostname for DoT. For supported DoH clients, use the separate private URL from credentials.txt. Test via the status page.

Caddy needs a public certificate; verify certificate readiness and all protocols before relying on the service. Host networking is intentionally Linux-only in this deployment.

## Policy and maintenance

Edit `config/domains.txt` with one exact suffix per line (comments with #). The default catalog is empty so no destination is forwarded by default. A selected A query returns the gateway IPv4; AAAA/HTTPS/SVCB return no records. This is a deliberate local policy, not a DNSSEC-authenticated answer. Other requests go to public upstream DNS; upstreams are not yet encrypted. Use a DNS-only A record for the portal. The gateway is not a full VPN, does not relay QUIC or arbitrary traffic, and cannot guarantee service or account availability. Observe applicable laws and service policies.

Validate changed config before signaling a reload with `docker compose kill -s HUP resolver`. The directory mount permits atomic file replacement; malformed lists retain the last valid configuration. Reload retains active leases; restart clears them. To rotate credentials, regenerate *separately*, coordinate clients, update hashes and recreate resolver, not the database (none). Retain previous images and protected config for rollback.

## Developer archives

Run sh scripts/package.sh amd64 (or arm64) from the source checkout to create a local development archive and checksum under bin/releases. It includes a prebuilt binary and a fresh empty policy, not your working configuration or credentials. These are development builds, not a stable release.

## Development

```sh
go test ./...
go vet ./...
go test -race ./...  # supported host C compiler required
```

Status: v0.1 development foundation. A stable release still requires full integration testing and independent security review. See [roadmap](docs/roadmap.md).

## License

Apache-2.0, with third-party notices in NOTICE.md and third_party/.
