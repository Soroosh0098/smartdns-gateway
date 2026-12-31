# Changelog

## Unreleased (0.1.0 development)

- Portable hostname and public IP configuration; default empty allowlist.
- Distinct activation and DoH credentials, bounded HTTP and pre-SNI connections.
- Split service source by responsibility, add configuration validation and regression tests.
- External host builds and minimal runtime container.
- Updated Go to 1.27.5 and x/net to v0.64.0 after the scan; Linux race and rescan passed.
