# Changelog

## Unreleased (0.2.1 development)

- Exact direct-host routing exceptions overriding selected suffixes in DNS and SNI policy; atomic reload and bounded validation. Addresses shared-IP HTTP/2 cross-origin reuse for directly reachable hosts.

## 0.2.0 development

- Optional per-device activation/DoH tokens, operator-only management CLI, atomic live revocation and roaming grants.
- Configurable authenticated DoT upstreams, explicit plaintext-only mode, no silent fallback and bounded TTL-aware LRU DNS cache.
- Optional independent administrator credential and bilingual read-only dashboard with aggregate resolver health and device grant status (no raw DNS names or IP addresses).
- Verified encrypted upstream and inbound DNS-over-TLS fixtures, wrong-certificate rejection and restricted relay address discovery.

## 0.1.0 development baseline

- Portable hostname and public IP configuration; default empty allowlist.
- Distinct activation and DoH credentials, bounded HTTP and pre-SNI connections.
- Split service source by responsibility, add configuration validation and regression tests.
- External host builds and minimal runtime container.
- Updated Go to 1.27.5 and x/net to v0.64.0 after the scan; Linux race and rescan passed.
