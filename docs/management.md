# Optional configuration management (development preview)

The default admin dashboard remains read-only. Managed mode is a separate, explicitly enabled configuration model: an administrator can create, rotate and revoke devices and update both routing catalogs in one transaction. It is not a public registration service.

## New installation or deliberate migration

Build the binary outside Docker (or use a checksum-verified matching preview archive). Complete the basic setup in the README, but do not start a new resolver yet. On an existing installation, save the previous private configuration, device catalog and rollback image first. Switching mode recreates the resolver, clears in-memory leases and requires newly generated device credentials. The new state begins with **empty** device and routing catalogs. Copy only your approved rules using the dashboard after startup; existing devices and their codes are not imported automatically.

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
- Snapshot/status endpoints need the independent bearer token, never a URL token. JSON-only writes have size, revision and rate limits. Browser requests do not use cookies, local storage or analytics. Foreign Origin headers are rejected; absence of Origin supports authenticated CLI clients.
- State holds credential digests, operator-chosen IDs, policy rules and up to 200 configuration audit events (UTC time, revision, action and affected device ID). No DNS queries, client IPs, plaintext device codes or admin credential are recorded there. The audit is an operator history, not tamper-proof security evidence. Backups contain sensitive hashes and may contain private policy; never commit or publish them.
- Use only authorized networks and service access; DNS or selective relay routing does not grant platform/account/region eligibility. Keep the independent administrator code private, use a trusted HTTPS connection and disconnect afterwards.

## API

All endpoints require the independent `Authorization: Bearer ADMIN_CODE` header. The snapshot is `GET /api/admin/management`. Writes require `Content-Type: application/json` and the current snapshot revision.

- `POST /api/admin/management/device`: `{"revision":1,"action":"add","id":"phone"}` (also `rotate` or `revoke`).
- `PUT /api/admin/management/policy`: `{"revision":2,"domains":["example.com"],"directHosts":["www.example.com"]}`.
- Successful mutations return the resulting revision; add/rotate also return one-time codes. 409 means conflict (refresh and reconcile before retrying), 403 means writes disabled, 429 means rate-limited, 503 means change not confirmed. No secret is returned by the snapshot.

Rollback: restore the protected previous `.env`, matching image and file-mode configuration, then recreate the resolver without the management override and validate service health. This is a preview; rehearse migration and rollback before using it on a live installation.
