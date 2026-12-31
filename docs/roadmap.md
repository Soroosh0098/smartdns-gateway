# Roadmap

0.1: portable configuration, safe default empty catalog, separate access/DoH credentials, bounded listeners, tests, external build, deployment documentation, clean Git repository. Before tag: end-to-end testing against isolated DNS/TLS fixtures and Caddy, dependency vulnerability/license review, source and Git secret review, confirm release permissions and naming.

0.2 core implemented: bounded DNS cache, TTL/negative-cache handling, TLS-authenticated configurable upstreams, individual device access/revocation through a local CLI and live reload. Optional independent admin authentication and bilingual read-only aggregate dashboard now implemented. 0.3 preview adds explicitly authorized transactional dashboard editing. 0.4 preview adds validated offline migration, private backup and restore-candidate commands with compiled CLI verification. 0.5 preview adds separately built cross-platform client transport diagnostics with real positive/negative protocol fixtures. 0.6 preview adds verified immutable release staging and isolated package/state/image rollback rehearsal. 0.7 preview hardens request fairness, credential handling, connection limits and certificate caching. Next: physical device and independent live deployment validation; external security/release review.

1.0: dual-stack evaluation, tested cross-platform clients, documented compatibility, externally compiled multi-architecture releases, image publishing and tested rollback.

- Management preview: opt-in transactional device/policy controls and bounded configuration audit implemented; production migration, independent security review and usability testing remain separate.
