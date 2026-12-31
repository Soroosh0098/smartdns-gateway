# Optional configuration management (development preview)

The default admin dashboard remains read-only. Managed mode is a separate, explicitly enabled configuration model: an administrator can create, rotate and revoke devices and update both routing catalogs in one transaction. It is not a public registration service.

## New installation or deliberate migration

Build the binary outside Docker (or use a checksum-verified matching preview archive). Complete the basic setup in the README, but do not start a new resolver yet. On an existing installation, save the previous private configuration, device catalog and rollback image first. Switching mode recreates the resolver and clears in-memory leases. A newly initialized state begins with **empty** device and routing catalogs. For an existing installation, use the validated offline import commands below to preserve approved policy and individual device credentials where possible.

```sh
umask 077
mkdir -m 700 managed
./bin/smartdns-gateway-linux management-init managed/state.json
./bin/smartdns-gateway-linux admin-token
```

Record the admin code securely; only its independently generated digest belongs in the private `.env` file. Clear `ACTIVATION_SHA256`, `DOH_SHA256` and `DEVICES_PATH`. The override below sets `MANAGED_STATE_PATH` and enables writes; no credentials are included in it. The state directory must be writable by the resolver (the supplied scratch image runs as root), not shared with other services. Keep file mode 0600 and directory mode 0700.

```sh
docker compose -f compose.yaml -f compose.management.yaml build resolver
docker compose -f compose.yaml -f compose.management.yaml config --quiet
docker compose -f compose.yaml -f compose.management.yaml run --rm --no-deps resolver check-config
docker compose -f compose.yaml -f compose.management.yaml up -d
```

Use the same Compose files for subsequent operations. Do not mount the entire configuration writable. To load managed state without browser writes, explicitly set `MANAGEMENT_WRITE_ENABLED: "false"` in a private override (after the management override). The file still supplies rules/devices and authenticated read-only inspection. In managed mode separate file-based policy paths are ignored and SIGHUP does not reload them. Legacy and file-based modes remain available without the override.

Visit `https://YOUR_DNS_HOST/admin.html`. Use the independent admin credential; create devices and privately save each returned activation and DoH code once. If a response is lost, rotate that device rather than searching for a plaintext code in files or logs. Rotation and revocation immediately remove associated grants; an IP retaining a grant from another device retains IP-level access. Already in-flight DNS operations or policy-selected relay connections may finish; the new policy applies to subsequent selection. Cached or browser-held DNS answers can outlive a policy change.

## Persistence, access and failures

- State is a single schema-versioned JSON file. The API validates both catalogs and all credential digests before writing an atomic replacement. A revision check prevents stale edits, and an exclusive writer lock plus disk-state comparison prevents overwriting out-of-band changes through the supported API. Run only one resolver writer per state directory.
- A failed save does not alter runtime policy or device credentials. An interrupted filesystem sync after the atomic rename is logged as a generic durability warning. Keep protected backups off-host and test restoration.
- If the API reports a state lock, verify no writer is running before removing a stale `state.json.lock`. If disk contents changed unexpectedly, inspect the private file and restore a known-good copy or deliberately restart after offline validation. Never modify state concurrently by hand.
- Snapshot/status endpoints require an authenticated opaque admin session or independent bearer token, never a URL token. JSON-only writes have size, revision and rate limits. The browser uses a Secure HttpOnly SameSite=Strict host-only cookie, no raw code persisted in cookies, URL or local/session storage; the input clears on submit. Cookie-authenticated writes, login and logout require the exact HTTPS Origin. Foreign Origin headers are rejected; absence of Origin supports authenticated CLI bearer clients.
- State holds credential digests, operator-chosen IDs, policy rules and up to 200 configuration audit events (UTC time, revision, action and affected device ID). No DNS queries, client IPs, plaintext device codes or admin credential are recorded there. The audit is an operator history, not tamper-proof security evidence. Backups contain sensitive hashes and may contain private policy; never commit or publish them.
- Use only authorized networks and service access; DNS or selective relay routing does not grant platform/account/region eligibility. Keep the independent administrator code private, use a trusted HTTPS connection and disconnect afterwards.

## API

Operator calls use the independent `Authorization: Bearer ADMIN_CODE` header. Browser calls use the authenticated session cookie. The snapshot is `GET /api/admin/management`. Writes require `Content-Type: application/json` and the current snapshot revision.

- `POST /api/admin/management/device`: `{"revision":1,"action":"add","id":"phone"}` (also `rotate` or `revoke`).
- `PUT /api/admin/management/policy`: `{"revision":2,"domains":["example.com"],"directHosts":["www.example.com"]}`.
- Successful mutations return the resulting revision; add/rotate also return one-time codes. 409 means conflict (refresh and reconcile before retrying), 403 means writes disabled, 429 means rate-limited, 503 means change not confirmed. No secret is returned by the snapshot.

Rollback: restore the protected previous `.env`, matching image and file-mode configuration, then recreate the resolver without the management override and validate service health. This is a preview; rehearse migration and rollback before using it on a live installation.


## Offline migration and recovery (0.4 preview)

The operator commands run outside the container using the same state and policy validator as startup. Set the intended `PUBLIC_HOSTNAME` and independent `ADMIN_SHA256` in the operator environment (do not enter plaintext administrator or device codes on the command line). Keep directories mode 0700 and state, device catalog and backup files mode 0600. These commands create new files exclusively and never modify a running resolver, source file, or existing destination.

**Import file-mode devices**: retains individual activation and DoH digests and validates both complete policy files, including public-suffix and portal conflicts. Invalid entries reject the entire import; narrow or remove unsuitable rules after review rather than silently dropping them.

```sh
./bin/smartdns-gateway-linux management-import config/devices.json config/domains.txt config/direct-hosts.txt managed/candidate.json
./bin/smartdns-gateway-linux management-validate managed/candidate.json
```

**Import one legacy shared activation digest**: set `ACTIVATION_SHA256` to the existing digest in the operator environment, not the plaintext code. This creates one named managed device, preserves the activation digest, and generates a new independent DoH code shown once after a successful save. Save it securely. Old shared DoH URLs do not carry over. Multiple distinct active network addresses should use individual devices under managed mode.

```sh
./bin/smartdns-gateway-linux management-import-legacy existing-device config/domains.txt config/direct-hosts.txt managed/candidate.json
./bin/smartdns-gateway-linux management-validate managed/candidate.json
```

Use a new private candidate path; do not overwrite live state. Before cutover, stop the old writer, retain its state and image, and make the reviewed candidate the active state file with the service stopped. Remove legacy credential environment variables and the file-mode device path from its runtime configuration. Verify with the Compose check-config command before startup. Re-activate clients once and use any separately generated DoH code. Never publish actual state or configuration.

**Back up and restore**: a backup is a consistent validated snapshot of one committed revision. A writer may finish a new commit just before or after a backup; the printed revision identifies the snapshot. If the file changes during the read, retry. Backups contain sensitive digests and may contain private policy; encrypt and protect off-host copies appropriately. Preserve the independent admin credential separately.

```sh
./bin/smartdns-gateway-linux management-backup managed/state.json managed/backup-001.json
./bin/smartdns-gateway-linux management-validate managed/backup-001.json
# Example only: 42 is the last known live revision, not a universal value.
./bin/smartdns-gateway-linux management-restore managed/backup-001.json managed/restored-candidate.json 42
./bin/smartdns-gateway-linux management-validate managed/restored-candidate.json
```

The last-known revision must be at least that of the backup and below the revision limit. The restore candidate uses the next revision, so known outstanding edits from the pre-restore state cannot be accepted by revision match. If the last live revision is unknown, ensure all administrator sessions are disconnected before restoring and choose a conservative revision floor above the backup revision. Review the restored policy and device inventory: **a historical snapshot can re-enable credentials revoked after its timestamp**. Rotate or revoke those credentials before relying on the recovered service. Stop the resolver before replacing its live state, preserve the pre-restore file and validate the exact Compose configuration before restart. Do not copy backup files over a running writer. Test recovery in isolation first.

The restore audit action requires 0.4 or newer. For rollback to 0.3 use the preserved pre-upgrade state and matching image, not a 0.4 restore candidate. Existing 0.3 states load on 0.4 without transformation.
