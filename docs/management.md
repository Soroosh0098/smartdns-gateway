# Optional configuration management (development preview)

The default admin dashboard remains read-only. Managed mode is a separate, explicitly enabled configuration model: an administrator can create, rotate and revoke devices and update routing catalogs in one transaction. It is not a public registration service.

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

Visit `https://YOUR_DNS_HOST/admin.html`. Use the independent admin credential; create devices and privately save each returned activation and DoH code once. If a response is lost, rotate that device rather than searching for a plaintext code in files or logs. Rotation and revocation immediately remove all associated grants, including static IP grants; an IP retaining a grant from another device retains IP-level access. Already in-flight DNS operations or policy-selected relay connections may finish; the new policy applies to subsequent selection. Cached or browser-held DNS answers can outlive a policy change.

## Persistence, access and failures

- State is a single schema-versioned JSON file. The API validates all policy catalogs and all credential digests before writing an atomic replacement. A revision check prevents stale edits, and an exclusive writer lock plus disk-state comparison prevents overwriting out-of-band changes through the supported API. Run only one resolver writer per state directory.
- A failed save does not alter runtime policy or device credentials. An interrupted filesystem sync after the atomic rename is logged as a generic durability warning. Keep protected backups off-host and test restoration.
- If the API reports a state lock, verify no writer is running before removing a stale `state.json.lock`. If disk contents changed unexpectedly, inspect the private file and restore a known-good copy or deliberately restart after offline validation. Never modify state concurrently by hand.
- Snapshot/status endpoints require an authenticated opaque admin session or independent bearer token, never a URL token. JSON-only writes have size, revision and rate limits. The browser uses a Secure HttpOnly SameSite=Strict host-only cookie, no raw code persisted in cookies, URL or local/session storage; the input clears on submit. Cookie-authenticated writes, login and logout require the exact HTTPS Origin. Foreign Origin headers are rejected; absence of Origin supports authenticated CLI bearer clients.
- State holds credential digests, operator-chosen IDs, policy rules and up to 200 configuration audit events (UTC time, revision, action and affected device ID). No DNS queries, roaming client IPs, plaintext device codes or admin credential are recorded there. An explicitly configured static address is stored as a private access policy, not as traffic history. The audit is an operator history, not tamper-proof security evidence. Backups contain sensitive hashes and may contain private policy; never commit or publish them.
- Use only authorized networks and service access; DNS or selective relay routing does not grant platform/account/region eligibility. Keep the independent administrator code private, use a trusted HTTPS connection and disconnect afterwards.

## Device access and restart-safe roaming (0.8 preview)

Select a device in the access-settings form. Set a label, disable/enable access,
choose a roaming lease length (0 inherits the default; otherwise 60–86400
seconds), and optionally approve one exact public IPv4 address with an absolute
expiry (blank means until revoked). Static addresses must be under the client's
control, may not be the gateway address, private, reserved, a CIDR, IPv6 or a
duplicate assignment. An IP grant authorizes traffic from that entire address,
including unrelated users behind a shared NAT. Do not assign shared carrier
or dynamic mobile addresses as permanent grants. There is no public
self-registration. A device can have one roaming grant alongside its static
grant; roaming does not move its static address. Disabling a device removes
both grants and rejects its activation and DoH credentials. Re-enabling
explicitly reauthorizes its still-configured static address, not old roaming
access. Rotation clears the static address and existing roaming grant; revoke
deletes the device and settings. Editing access duration, static grant or enabled state invalidates existing
roaming access for that device; a label-only edit does not. A revision-checked, audit-recorded edit is required.

Managed mode defaults to persistent roaming. The private sibling file
`state.json.leases.json` is bounded to 128 roaming grants and 64 KiB, mode 0600.
It contains authorized addresses, expiry, device IDs and credential-derived
fingerprints, not DNS queries or plaintext secrets. Static grants are rebuilt
from validated state; roaming grants restore only if the state revision,
fingerprint, enabled device, public IP, expiration and configured lifetime
all match. New grants and IP moves are checkpointed before being accepted.
Repeated renewal writes are coalesced to at most once per minute per device
(or a quarter of a very short TTL); a bounded write budget limits checkpoint
work. A failed write never moves a grant or lengthens it, although an already
valid grant can continue until expiry. Corrupt/private-mode/mismatched
checkpoints are ignored on startup. If activation fails because the file is
unwritable or unsafe, stop the resolver and move that file aside privately;
reactivate rather than restoring unknown old access. The status dashboard
shows aggregate restored grants, checkpoint failures and last successful
checkpoint time. At most 128 independently approved static and 128 roaming
addresses exist in managed mode; ordinary DNS and relay rate limits still
apply. Legacy and file-mode access remains volatile. The first 0.8 upgrade
cannot recover old in-memory grants. Subsequent restarts preserve only
valid unexpired grants and can shorten a renewed lease by the coalescing
interval.

To opt out, stop the resolver, move the private checkpoint out of the
managed directory (do not reuse it), set `PERSIST_ROAMING_LEASES=false` and
restart. Configuration refuses opt-out with an existing active checkpoint
to prevent replay when persistence is re-enabled. If you back up or restore
managed state, **do not restore the transient roaming checkpoint**; require
reactivation, review all static grants and rotate/revoke compromised or
revoked-since-snapshot devices before reconnecting. The 0.8 state remains
compatible with older state files until access settings are committed. Older
versions cannot read newly committed access policies or audit events: for
rollback use the matching preserved pre-upgrade state/image and reconcile
newer revocations/settings before starting; never blindly overwrite newer
state. Use the existing protected managed mount and only one writer.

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

### Access settings API (0.8)

`POST /api/admin/management/device` with the current revision, action
`access`, device ID, and complete access settings object, for example:

```json
{"revision":7,"action":"access","id":"office","access":{"label":"Office network","disabled":false,"leaseSeconds":21600,"staticIp":"","staticUntil":0}}
```

The example leaves static access disabled. `staticUntil` is UTC Unix seconds
(0 means permanent when an approved IP is set). The response contains only
the new revision, not new credentials. Use the authenticated snapshot to
read access settings and `defaultLeaseSeconds`/`roamingPersistent`.

## Advanced policy engine (0.9 preview)

In managed mode the six editable lists are evaluated by one shared backend
decision engine for ordinary DNS and new SNI relay eligibility:

| Priority | Rule | Effect |
| --- | --- | --- |
| 1 | Reserved gateway and probe names | Cannot become user relay/deny destinations |
| 2 | Deny exact host or suffix | DNS REFUSED, no upstream query; no new relay |
| 3 | Direct exact host or suffix | Ordinary upstream DNS; no new relay |
| 4 | Selected relay exact host or suffix | Existing selected TLS relay behavior |
| 5 | No matching rule | Direct |

Within a priority, exact host wins, then the longest matching literal
label suffix. Direct exceptions therefore take priority even over a more
specific selected relay. A suffix matches itself and its subdomains, not
arbitrary substrings. For example, an administrator can use `ir` or `.ir`
as a direct suffix, while explicitly selecting individual permitted
destinations elsewhere. This does not turn the gateway into an all-domain
proxy: a public suffix, wildcard, or broad unlisted relay is not accepted.
Direct suffixes may be public suffixes; deny suffixes may be public
suffixes only when they cannot conflict with the protected gateway.
No raw query names or preview hostnames are logged. This is not a network
firewall or TLS interception. DNS answers cached on clients, established
TLS connections and hardcoded-IP traffic can outlive a policy change.

### Revision-checked editing and preview

`PUT /api/admin/management/policy` accepts `revision`, `domains`
(selected suffixes), `directHosts` (exact), plus `relayHosts`,
`directSuffixes`, `denyHosts` and `denySuffixes` arrays. Legacy clients
that omit a new list preserve it; an explicit empty array clears that
list. Lists are validated, normalized, deduplicated and atomically saved
with the same revision check. The older two-file mode remains unchanged.

`POST /api/admin/management/policy/preview` accepts `revision`,
`hostname` and optionally a complete `rules` object containing all six
arrays. It returns the action, decisive rule type and matched name, with
no outbound query, relay attempt or configuration mutation. Omit
`rules` to preview saved policy. Drafts are validated exactly like saved
rules; an old revision receives 409. The dashboard compares both decisions
and requires a separate save.

Each policy save retains recent prior rule snapshots in protected managed
state, bounded to five entries and 128 KiB compact JSON (oldest dropped
when the state file's global size limit is reached). `GET
/api/admin/management` returns the available history summaries.
`POST /api/admin/management/policy/history` accepts current
`revision` and `restoreRevision`, returning the prior six lists as an
unsaved draft. It does not roll back credentials or access grants. Preview
and explicitly save the draft as a new revision to restore that policy.
Huge histories may be trimmed; use protected independent backups for full
recovery. New committed extended policy/history fields cannot be read by
older strict-schema versions. For rollback preserve the exact matching
pre-upgrade state and reconcile later device revocations or rule edits;
never silently overwrite newer live state.

## Gateway hostname and TLS certificate preflight (0.10 preview)

The Gateway & certificates section reports the resolver's current certificate
source, issuer, expiration and 30-day expiry warning. The metadata describes
the usable DoT certificate, not a public HTTPS handshake or a chain-trust
audit. Hostname previews require a managed state revision, revalidate current
and historical policy rules against the candidate protected hostname and do
not contact it or change configuration. The gateway supports **one active
service hostname**; destination policy rules are separate.

A hostname or certificate change is a privileged local deployment, not a web
write. Never upload private keys to the dashboard, Git, chat, or a webroot.
The resolver cannot execute shell commands or control Docker. To prepare:

1. Back up the current private configuration, managed state/checkpoint, Caddy
   data and exact running image; record rollback steps. Verify ownership of
   the candidate hostname through the DNS provider. Create a DNS-only A record
   to the gateway (no incompatible AAAA record or orange-cloud DNS proxy).
2. On the trusted operator host, run the externally built binary:
   `smartdns-gateway gateway-check NEW_HOST PUBLIC_IPV4`. Its bounded system
   DNS resolution checks all returned addresses against that IPv4; DNS
   ownership and independent public resolution must still be verified.
   Validate the proposed environment and managed catalogs with
   `check-config` using the proposed PUBLIC_HOSTNAME (do not change the live
   environment just to test it).
3. Prefer automatic Caddy certificates. For a manually obtained trusted leaf
   plus intermediates, stage the PEM chain and key in a root-private release
   directory, key mode 0600. Validate with
   `smartdns-gateway gateway-check NEW_HOST PUBLIC_IPV4 FULLCHAIN_PEM KEY_PEM`.
   It checks key compatibility, hostname, current validity and trusted chain.
   Never store PEM keys in source control.
4. For manual TLS, use **the same protected, read-only directory** mounted to
   `/custom-tls` in both resolver and Caddy, with files `fullchain.pem` and
   `key.pem`. In a staged Compose override set resolver
   `CERTIFICATE_MODE: custom` and the read-only mount for both services.
   In the candidate Caddyfile replace its automatic `tls { issuer acme }`
   block with `tls /custom-tls/fullchain.pem /custom-tls/key.pem`. Keep the
   proxy protocol, listener bindings and security headers unchanged. Validate
   Caddy and resolver separately before stopping a live writer. The resolver
   also validates custom TLS at startup and when refreshing its certificate.
   No automatic renewal is provided in custom mode. Automatic mode remains
   the unchanged default; omit the custom mounts and mode or use
   `CERTIFICATE_MODE=automatic` to return to the original Caddyfile.
5. Apply only in an explicitly scheduled cutover, preserving managed state
   and existing device credentials. Update candidate PUBLIC_HOSTNAME for both
   services as one unit. Test externally trusted HTTPS, the actual DoT
   handshake (including SAN and expiration), authenticated DNS, connection
   probe, admin access and device configuration before declaring success.
   Old clients still configured for the old hostname may need reconfiguration.
   If a check fails, roll back the exact old config and image without
   overwriting later administrator state changes. Rotate a custom certificate
   with a new staged directory and the same preflight/rollback process; do
   not overwrite separate live PEM files in place.

Do not mistake DNS resolution for authorization or ownership; do not make a
candidate domain live based on a browser preview alone.

## Authenticated encrypted recovery (0.11 preview)

The new local-only commands preserve a validated managed-state snapshot using
AES-256-GCM and a fresh random nonce per backup. The envelope is authenticated
and bound to the configured gateway hostname. Use a new random private key,
store it separately and test both key and archive recovery. No browser endpoint
receives either file; no operation uploads or modifies the live configuration.

```sh
umask 077
./bin/smartdns-gateway-linux recovery-keygen operator-private/managed.recovery-key
./bin/smartdns-gateway-linux recovery-seal operator-private/managed.recovery-key managed/state.json operator-private/managed-001.sdbackup
./bin/smartdns-gateway-linux recovery-verify operator-private/managed.recovery-key operator-private/managed-001.sdbackup
# Example only: 42 must be at least the last-known live revision and backup revision.
./bin/smartdns-gateway-linux recovery-prepare operator-private/managed.recovery-key operator-private/managed-001.sdbackup managed/state.json 42 managed/recovery-candidate.json
```

Unlike the earlier historical restore command, recovery-prepare restores
**routing rules only** and deliberately retains the latest trustworthy state’s
devices, credential hashes, disabled settings, static grants, and audit.
An older backup never reintroduces its own historical device credentials.
It writes a new offline candidate with a higher revision, clears historical
policy snapshots and does not restore an old roaming checkpoint. If the
latest trusted state is lost, explicitly supply `-` instead of its path: the
candidate has zero devices and zero static grants. Create new device credentials
before granting access. Never silently substitute an old state as the latest.
Keep the writer stopped when taking the final trusted state for a restore.

The key is a raw private 32-byte file created exclusively; the encrypted
archive is bounded, authenticated, and also written exclusively as 0600.
Wrong keys, hostname mismatches, tampering, oversized or non-private files,
invalid revision floors and destinations that already exist are rejected.
Do not place the key in Git, a webroot, a shared directory or a release package.

This is **managed-state recovery, not bare-metal recovery**. Independently
preserve the exact release, protected .env/configuration, Caddy data, custom
certificates if used, and a recoverable administrator credential. Select an
approved off-host destination; keep key material separately accessible even
after host loss. Verify a recovered copy on an isolated host, reissue access
as necessary, and use an explicitly approved maintenance window to activate
it. A local encrypted archive alone does not establish off-host recoverability.

The Operations section displays Go-runtime memory estimates and goroutine
counts (not container RSS), and derives monotonic counter rates on two
refreshes from the same resolver process. Process-lifetime error warnings are
not current-outage claims. Sampled timestamps and aggregate counts contain no
client addresses, hostnames queried or credentials.

## Scheduled encrypted backup worker (0.13 preview)

Use the prebuilt gateway image as a second, isolated **backup worker**, not a
second DNS resolver. Give it no network, ports, Docker socket or write access
to managed state. It accepts a private key, a read-only state file, a private
dedicated output directory, an interval (1–168 hours), and retention (2–90).
Example using already created owner-only directories:

```sh
docker run -d --name smartdns-gateway-backups --restart unless-stopped \
  --network none --read-only --cap-drop ALL --security-opt no-new-privileges:true \
  --env-file /private/backup-worker.env \
  --mount type=bind,src=/private/managed,dst=/app/managed,readonly \
  --mount type=bind,src=/private/recovery-key,dst=/keys,readonly \
  --mount type=bind,src=/private/scheduled-backups,dst=/backups \
  smartdns-gateway:local backup-daemon /keys/managed.recovery-key /app/managed/state.json /backups 24h 14
```

The worker environment needs only PUBLIC_HOSTNAME and ADMIN_SHA256. Generate
the key once using the existing recovery-keygen command and separately protect
an off-host copy. Each snapshot is authenticated and read back before pruning
only authenticated, specially named scheduled archives in this dedicated
directory. Unrelated or invalid files are not removed. Restarts within an hour
reuse a verified snapshot of the same revision. A failed operation exits
nonzero and logs a generic error; monitor worker health and newest verified
backup. This worker does not upload data to another service or alter the
running resolver. Local retention does not replace independent recovery.

The dashboard can sample the authenticated process status every 15 seconds
while viewing Diagnostics or Operations. It retains up to 60 samples in
memory and pauses on other views. Per-upstream aggregates describe actual
resolver attempts rather than synthetic traffic, and never identify client
addresses or queried names. Certificate expiry is a warning, not a claim of
external availability.
