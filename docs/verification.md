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

## Exact-host direct policy (0.2.1 development)

- Reproduced the architectural failure using a verified HTTP/2 TLS connection first routed to GitHub raw content, then reused for a different origin covered by the same certificate. The second website request produced Fastly 500 instead of a fresh SNI route. This is connection coalescing, not proof of a DNS poisoning event or a server-account problem.
- Added exact direct-host precedence to both DNS rewriting and SNI selection. Positive tests exercise forwarded DNS for the exact exception and synthetic A records for other selected hosts. Invalid or oversized direct lists cannot partially change the active policy. Linux race tests, vet and govulncheck passed (68.6% coverage in the Linux test profile).
- A direct exception requires the host to be reachable directly. It does not solve all shared-IP coalescing cases, and it does not change or intercept encrypted TLS streams. Existing browser connections can require reopening after a policy update.

## Release-readiness load fixtures (0.21 preview)

`go test -run 'TestBoundedResolutionLoad|TestConcurrentVerifiedUpstreamFailover' -v .`
runs 16,000 internal synthetic DNS resolutions with 32 workers and a
100,000-entry filter, followed by 240 distinct queries with 16 workers
against two actual loopback TLS upstreams (first returns SERVFAIL, second
returns valid answers), then 240 cached lookups. The separate saturation
check fills every upstream slot and verifies a direct policy response still
completes. Assertions check counts/results and safety, not a fragile elapsed
time threshold. These are isolated fixtures, not a public load test or a claim
about production client RTT. The admin reliability view shows the mean and
coarse p95 bucket upper bound of completed in-process requests, plus cache
ratio and upstream capacity pressure; no per-client or per-domain history.

## 1.0 release candidate acceptance

This candidate is intended for final testing, not a declaration of independent
production certification. Release creation is explicitly commit-gated and
requires all normal race, browser, native transport, dependency, packaging,
exact predecessor rehearsal and attestation steps. The RC remains a GitHub
prerelease; the release tag cannot be overwritten by the publisher. Existing
`dev` archive filenames are retained for verifier compatibility. Verify the
exact signed manifest/commit, never the filename or mutable image tag alone.

Before treating the candidate as stable:

- Verify authorized normal and encrypted DNS transports and anonymous negative
  controls; exercise both IPv4 and IPv6 when the client network supports them.
- Observe a representative 24-hour soak with expected DNS traffic, no service
  or worker failure and a fresh authenticated scheduled backup.
- Confirm an independently stored whole-host recovery bundle and separate
  recoverable key; rehearse recovery on an isolated replacement installation.
  Do not auto-authorize historical clients or infer fresh ACME/DNS readiness
  from an offline-only configuration test.
- Obtain representative actual mobile devices, IPv6-capable networks and
  independent security review; record missing tests as unverified, not passed.
- Review known limitations: shared NAT identity, destination services' own
  availability and policies, unsupported UDP relay and ECH, no general public
  resolver, no host execution from the dashboard, external DNS/ACME setup.

This repository's tests and a maintainer's live deployment establish specific
evidence, not independent review or guaranteed device compatibility.
