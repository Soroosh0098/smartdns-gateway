# Development verification (2026-12-31)

- Windows: 15 top-level regression tests passed (including subtests, real loopback TCP/UDP bootstrap and inactive negative controls, and DoH GET/POST wire parsing). Initial statement coverage 52.1%; go vet, go mod verify, and JavaScript syntax check passed.
- Pinned Caddy image: the actual portable configuration validated with fictional values. An isolated HTTP 200 and reverse-proxy 502 exercised the same logging exclusion; neither throwaway credential path was present in logs.
- Docker: compose configuration, external amd64 runtime image, offline version and config checks passed. No public ports opened for these tests.
- Linux source audit: initial Go 1.27.3 scan reported GO-2026-7052, GO-2026-7038, and GO-2026-6859. Updated Go to 1.27.5 and x/net to v0.64.0. Linux `go test -race -count=1 ./...`, `go vet ./...`, and official govulncheck v1.11.0 all passed after the upgrade, with scanner result `No vulnerabilities found.` The earlier Windows scan could not access the vulnerability database (HTTP 403); the Linux check reached it.

This is scoped verification, not a penetration test or a guarantee of security. Full end-to-end DNS/DoT/HTTPS relay test on the new version, stable release, independent review, and full production connection checks are still pending. The development preview has since been published under Apache-2.0. The existing operational deployment was not changed by this development work.
## 0.2 development validation

- GitHub CI passed the initial public `main` baseline.
- Linux `go test -race -count=1 -coverprofile=... ./...`: 26 top-level tests, 68.1% statement coverage (including subtests). Verified local authenticated DoT upstream, wrong-certificate rejection and verified TLS failover, actual inbound DoT portal/unauthorized behavior, TTL/negative caching, LRU cap, device-mode configuration, roaming with shared NAT, concurrent revocation, closing relay on final grant, CLI persistence and admin authentication/privacy. Node syntax checks, `go vet`, and `govulncheck v1.11.0` passed with no known vulnerabilities reported.
- This validates isolated protocol fixtures, not a particular external upstream's reachability from a production host or end-to-end account/service availability. The optional administrator dashboard is read-only.

Development package smoke: device-mode initialization, actual packaged Linux amd64 executable version, add/list/revoke, and check-config passed. Both architecture archives include root Apache-2.0 and third-party notices, admin assets, explicit empty policy, and checksum files.

External TLS upstream connectivity was not verified from the isolated cloud network; local certificate-verified TLS fixtures passed. The dashboard API and JavaScript syntax passed, but the available browser could not reach the local preview, so visual browser rendering remains unverified.
