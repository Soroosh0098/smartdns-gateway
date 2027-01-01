# Next.js static UI

Both gateway pages are React components in the Next.js Pages Router:
`ui/pages/index.jsx` is the bilingual connection portal and
`ui/pages/admin.jsx` is the authenticated management dashboard.
The Pages Router's static export with webpack preserves executable assets as
local external scripts; the build rejects executable inline scripts, inline
styles, event handlers and unexpected assets. The existing Go API remains
the only backend for DNS, activation, real probe, admin status and management.
Caddy serves static HTML, JS and CSS on the same origin. The nested UI module boundary keeps npm-bundled Go files out of gateway Go discovery. There are no Next.js
API routes, Server Actions, Node server, analytics, external fonts or runtime
npm dependencies in Docker.

## External build

Use Node.js 24 LTS (see `ui/.node-version`) and the pinned npm lockfile.
Next.js 16.5.2 and React 19.3.1 are pinned. The official
[Next.js static export guide](https://nextjs.org/docs/pages/guides/static-exports)
describes the output model.

```sh
sh scripts/build-ui.sh
sh scripts/build.sh amd64
docker compose build resolver
docker compose up -d
```

The build produces `site/` with generated HTML, local assets, frontend notices,
and a source-revision marker. The script refuses to overwrite a manually
maintained/legacy webroot and does not change running containers. If a previous
installation still has the old static files, retain them in its rollback
directory and stage the new release separately. Prebuilt release archives
include the already built UI; Node.js is **not** required on the deployment
host when using a verified release package.

The unchanged Go/Caddy API endpoints keep old and new clients compatible.
`/` is the connection portal, `/admin.html` is the administrator dashboard,
and `/admin` redirects to the latter. The user-facing pages have language
switches for English and Persian RTL, responsive layout, keyboard focus,
state feedback and ordinary language-appropriate labels.

## Security and verification

The portal generates a new probe, verifies its initial unmarked state and
then requests the unique DNS name with no credentials. It reports connected
only once the real gateway API confirms that exact probe was observed.
Network activation remains an explicit form submission. Browser detection and active network access are distinct. If a browser suppresses the probe or uses a separate DNS provider, use the manual system DNS test, copy the one-time nslookup command, and run it using the configured system resolver within 45 seconds. NXDOMAIN is expected; only the token observed by the resolver yields a confirmed system result.

Administration sends the independent code once over HTTPS and uses an opaque
Secure, HttpOnly, SameSite=Strict host-only browser session, not a local token
or browser storage. Refreshes resume the session. A successful sign-out
revokes it server-side; sessions expire at 30 minutes idle or eight hours
absolute and are cleared on resolver restart. The server stores only hashed
session identifiers, and cookie-authenticated writes require the exact HTTPS
Origin. CLI bearer authentication remains supported. Password fields clear on
submission; newly generated device codes are shown once in memory and cleared
on sign-out, page navigation or the next mutation. Configuration writes
use the same revision, conflict and confirmation rules as the Go API; the six-type policy editor previews both saved and draft backend decisions without making network queries, and prior policy revisions load as an unsaved draft; a stale
draft is retained and cannot overwrite a newer revision. The device access form edits labels, enabled state, roaming duration and an approved exact static public IPv4 with optional expiry through the same revision-checked API. Existing roaming grants are invalidated for the edited device; no self-registration. Read-only and legacy
configuration remain usable. All user-supplied strings are React-escaped.

The supplied Caddy CSP remains `script-src 'self'; style-src 'self'`; static
export uses webpack to avoid executable inline bootstrap JavaScript. The
non-executable Next.js JSON data block contains static, nonsecret metadata.
Do not add inline scripts or weaken CSP to make a frontend build work. The
package verifier recognizes exactly the old legacy or the new static-export
layout, never a mixture; the release requires a clean revision marker matching
the gateway binary's exact source commit.

Tests use a synthetic loopback HTTP fixture with the production-equivalent
CSP, fake credentials, and mocked probe state. This exercises the rendered
Next.js UI in Chromium: connection tests, activation, admin sign-in and
disconnect, device changes, policy conflicts, read-only fallback, language
and secret storage behavior. It does not test a real mobile device or the live
gateway. The existing Go/CLI integration tests verify actual resolver protocol
behavior separately.

```sh
cd ui
npx --no-install playwright install chromium
cd ..
sh scripts/test-ui-browser.sh
```

GitHub CI builds and audits the UI, checks its static export, runs browser
regressions, package verifications, and server tests before retaining the
release archives.

CI runs the browser tests through an isolated pinned Caddy container serving the actual static export with the headers extracted from the production Caddyfile. The API fixture uses only throwaway credentials and binds to loopback; the browser test observes the actual probe fetch invocation and simulates resolver-side observation using the issued token, without faking the fetch result or weakening CSP. Test-only internal TLS certificates are accepted by the browser runner; no production traffic is involved.


## Client onboarding and visual workspace (0.12 preview)

The redesigned responsive English/Persian UI maintains separate DNS observation
and IP-level access status, provides platform-specific setup instructions,
explicit read-only device status or activate/renew actions, and a public
portal URL QR image generated locally by the resolver. The QR encodes only
the configured service URL, never a credential. The private code is cleared
from the form and never stored in localStorage, sessionStorage or URLs.
The administrator workspace adds native accessible dialogs, a searchable
device table and device selection, multiselect rule filters, contextual
tutorials and transient status feedback. Theme preference is non-sensitive
and can be stored in browser localStorage. No analytics, remote fonts or
third-party browser scripts are used. Favicon and QR assets are generated
locally under the existing API route and retain the restrictive CSP.

The read-only POST /api/client/status endpoint requires the activation
credential and returns only its current-network device profile, not other
devices sharing an IP. It does not create, renew or move a grant.

## Device-specific connection guides (0.18 preview)

The portal includes searchable guides for Android, Windows 10/11, iPhone/iPad,
macOS, Linux, standalone Windows Server, Xbox, PlayStation, smart television,
Wi-Fi router, TD-LTE/cellular modem and custom browser DoH. Each guide separates
activation, device settings, actual verification, platform limitations and
steps for restoring the old configuration. The portal uses the configured
gateway IP/hostname, or the current authenticated client's private DoH URL;
it never treats the placeholder as a working credential. Guides are original,
with optional links to applicable official vendor documentation. Physical
devices and firmware versions may expose different menus. A browser or
another device's successful test does not prove that the target device is using
the same resolver. Manual iPhone Wi-Fi DNS does not cover cellular traffic.
DNS is not a full-traffic VPN and does not establish third-party account or
regional eligibility.

## Actual dashboard operations (0.19)

With the private controller containers connected, use Edit configuration in
Gateway & certificates to submit real hostname, address, TLS, lease, cache
and upstream changes. The worker returns a result only after validation and
post-apply health checks. Settings are persisted and the previous hostname
remains an alias. The old read-only preview is still useful for checking
policy conflicts; applying is a distinct confirmed operation.

Operations & recovery contains real backup settings, manual backup,
authenticated verify/download/import, safe routing restore preview and
confirmation, individual archive deletion, cache clear, restart and validated
ad-block refresh. A job marked queued or pending is not yet a verified
success. Older/standalone installs without the control services show an
explicit unavailable state rather than a fake successful action.

The Overview setup checklist uses the actual certificate/controller status,
configured unexpired clients and authenticated host-bundle inventory, with
links to the actionable controls. A browser page opening is never counted
as a genuine DNS probe, and a host bundle remaining on the server is never
counted as independently recoverable. The checklist is initially collapsed
for existing clients and expanded for fresh installations. English/Persian
guidance and RTL layouts are retained. The audit tab has a separate
structured operation history, and Operations provides a confirmed
all-browser-session revoke action.
