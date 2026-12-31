#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
case "${1:-}" in amd64|arm64) arch="$1";; *) echo "Usage: sh scripts/package.sh amd64|arm64" >&2; exit 2;; esac
# Stage explicit source files and fresh empty policy. Never archive the working config.
tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT HUP INT TERM
mkdir -p "$tmp/bin" "$tmp/config" "$tmp/site" "$tmp/scripts" "$tmp/docs"
CGO_ENABLED=0 GOOS=linux GOARCH="$arch" go build -trimpath -ldflags="-s -w" -o "$tmp/bin/smartdns-gateway-linux" .
CGO_ENABLED=0 GOOS=linux GOARCH="$arch" go build -trimpath -ldflags="-s -w" -o "$tmp/bin/smartdns-release-linux" ./cmd/smartdns-release
cp Dockerfile compose.yaml compose.management.yaml Caddyfile .dockerignore .env.example README.md README.fa.md LICENSE NOTICE.md SECURITY.md "$tmp/"
# Only a clean static export of the exact source revision may be packaged.
rev=$(git rev-parse HEAD)
test "$(cat site/.smartdns-next-export)" = "$rev clean" || { echo "Build the Next.js UI from this clean commit first: sh scripts/build-ui.sh" >&2; exit 1; }
cp site/index.html site/admin.html site/404.html site/.smartdns-next-export site/third-party-notices.txt "$tmp/site/"
cp -R site/_next "$tmp/site/"
cp scripts/init.sh "$tmp/scripts/"
cp docs/security.md docs/architecture.md docs/verification.md docs/management.md docs/client-diagnostics.md docs/release-deployment.md docs/ui.md "$tmp/docs/"
cp -R third_party "$tmp/"
printf '# Empty policy by default. Add operator-approved domains.\n' > "$tmp/config/domains.txt"
printf '# Empty direct-host policy by default.\n' > "$tmp/config/direct-hosts.txt"
mkdir -p bin/releases
archive="bin/releases/smartdns-gateway-dev-linux-$arch.tar.gz"
tar -czf "$archive" -C "$tmp" .
sha256sum "$archive" > "$archive.sha256"
