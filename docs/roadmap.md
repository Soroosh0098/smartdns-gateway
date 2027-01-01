# Roadmap

0.1: portable configuration, safe default empty catalog, separate access/DoH credentials, bounded listeners, tests, external build, deployment documentation, clean Git repository. Before tag: end-to-end testing against isolated DNS/TLS fixtures and Caddy, dependency vulnerability/license review, source and Git secret review, confirm release permissions and naming.

0.2 core implemented: bounded DNS cache, TTL/negative-cache handling, TLS-authenticated configurable upstreams, individual device access/revocation through a local CLI and live reload. Optional independent admin authentication and bilingual read-only aggregate dashboard now implemented. 0.3 preview adds explicitly authorized transactional dashboard editing. 0.4 preview adds validated offline migration, private backup and restore-candidate commands with compiled CLI verification. 0.5 preview adds separately built cross-platform client transport diagnostics with real positive/negative protocol fixtures. 0.6 preview adds verified immutable release staging and isolated package/state/image rollback rehearsal. 0.7 preview hardens request fairness, credential handling, connection limits and certificate caching. 0.7.1 migrates both interfaces to a static Next.js export with bilingual, RTL-aware pages and browser regression coverage. 0.7.2 improves browser/system probe distinction and admin session renewal. 0.8.0 implements device labels, disable/enable, custom roaming duration, explicitly approved static IP grants, and persistent expiring roaming leases with aggregate checkpoint health. 0.9.0 implements six explicit policy rule types, deny/direct/relay precedence, a server-backed decision preview and bounded prior-policy snapshots loaded as drafts. 0.10.0 adds a separated admin workspace, read-only service hostname compatibility preview, certificate metadata, local DNS/certificate preflight and operator-managed custom certificate mode. 0.11.0 adds operational runtime signals, authenticated encrypted managed-state recovery, fail-closed credential restoration, exact deployed predecessor rehearsal and an eight-archive release inventory with main-only build attestations and native Linux/Windows/macOS loopback diagnostic fixture CI. Remaining release gates are independent security review, approved independent off-host recovery and native-device testing; do not claim stable production readiness without them.

1.0 readiness gates: native-device and mobile/IPv6 compatibility evaluation, documented limits, independently recoverable off-host configuration, external security review and signed stable release/registry publication. Do not promote the deployed development build to stable until these checks are established.

- Management preview: opt-in transactional device/policy controls and bounded configuration audit implemented; production migration, independent security review and usability testing remain separate.

## Administration and operational roadmap

1. **Users and devices (0.8.0 implemented).** Operator-assigned devices, labels, enabled/disabled state,
   lease duration and active access revocation; explicit exact public static IPv4
   grants per approved device, persistent only until removal or optional expiry.
   Never self-authorize an arbitrary IP, allow all addresses, or share client
   secrets across devices. Changing/revoking a grant must close its relays and
   prevent new DNS requests; migration and backup restore must preserve that
   decision and existing roaming credentials. Record bounded admin actions,
   not user browsing history. Remaining: roles and individual admin accounts before multi-admin operation, independently recoverable off-host backups and restore drills.
2. **Policy editor (0.9.0 implemented).** Search, add, remove, preview, validate and atomically
   commit domain rules. Explicit actions: direct exact host, direct suffix,
   selected TLS relay suffix, deny. The safe default remains direct DNS; direct
   suffixes such as a country-code domain may be configured without enabling
   a blanket relay. Explicit precedence, portal protections, no arbitrary
   upstream addresses, no TLS interception. Test overlap and DNS/cache behavior
   and provide revision history/rollback before enabling new policy forms.
3. **Gateway hostnames and certificates (0.10 preview).** Separate service hostnames from
   destination routing rules. Add a validated configuration preview for DNS
   ownership, A records, certificate expiry, SAN/chain/key compatibility and
   ACME renewal. Prefer automatic Caddy certificates. Custom certificate
   installation/rotation must stage protected keys and use a narrowly scoped
   local operator action with validation and rollback; never mount the Docker
   socket or give the web process root shell execution. Verify the replacement
   hostname, existing client compatibility and certificate readiness before
   any live switch. Do not let browser uploads overwrite live certificates.
4. **Operations and recovery (0.11 preview).** Health and aggregated rates, bounded audit,
   resource and certificate expiry alerts, independent encrypted configuration
   backups and tested restore; distinguish managed snapshot from full host
   recovery (private environment, admin access and Caddy data). Test a revoked
   device after backup and reconcile before restored service activation.
5. **Compatibility and release engineering (0.11 preview).** Build externally, publish
   signed/checksummed architectures, test exact predecessor and rollback,
   maintain the lightweight scratch runtime and static Next.js export.

Each phase is an incremental preview, not a claim that the listed features
are already available. No current live hostname, certificate, lease limits or
policy is changed by this roadmap.


## Extended roadmap (owner-approved)
- 0.12: implemented accessible, richer bilingual client onboarding and administration.
- 0.13: implemented aggregate upstream health, in-session charts, certificate warnings
  and operator-isolated scheduled encrypted managed-state backups.
- 0.14: intentionally skipped at owner direction (no new admin roles/groups).
- 0.15: implemented opt-in networking compatibility improvements, with explicit migration
  checks before adding IPv6 listeners or service aliases to a live server.
- 0.16: implemented commit-gated signed development distribution, external builds and safe installation
  and upgrade tooling; stable 1.0 remains gated by independent validation.

## Stable-release gates (after 0.19)

- 0.17–0.19: client-sharing and renewal, optional ad-block data, multilingual
  device guides and real gateway/backup/operations controls shipped.
- 0.20: encrypted host recovery bundle, isolated fresh configuration recovery,
  backup/control concurrency hardening; independent off-host bundle/key
  verification and replacement-host start still required.
- Before RC: review authentication, TLS and request boundaries; test bounded
  load and failover; verify upgrades from exact deployed predecessor; prefer
  signed update discovery and narrowly scoped deployment rather than giving
  a public web process a host shell/Docker socket. Complete onboarding and
  monitoring accessibility reviews and document unsupported device paths.
- Before stable: independent review and representative physical-device tests;
  verify independent disaster recovery and signed stable artifacts. No claim
  of independent certification on self-test alone. Phase 0.14 remains skipped.

## 1.0 release candidate

All agreed implementation increments through 0.22 are available in the
candidate. Do not equate development release completion with independent
certification. The remaining gates are a representative soak, real target
devices and networks, independent security review and a deliberate stable
release decision. There is no planned phase 0.14; optional multi-admin role
and device-group expansion remains intentionally excluded.
