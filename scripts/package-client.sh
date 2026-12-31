#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
case "${1:-}/${2:-}" in
  linux/amd64|linux/arm64|darwin/amd64|darwin/arm64|windows/amd64|windows/arm64) os="$1";arch="$2";;
  *) echo "Usage: sh scripts/package-client.sh linux|darwin|windows amd64|arm64" >&2; exit 2;;
esac
tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT HUP INT TERM
exe=smartdns-check
if [ "$os" = windows ]; then exe="$exe.exe"; fi
CGO_ENABLED=0 GOOS="$os" GOARCH="$arch" go build -trimpath -ldflags="-s -w" -o "$tmp/$exe" ./cmd/smartdns-check
cp LICENSE NOTICE.md docs/client-diagnostics.md "$tmp/"
cp -R third_party "$tmp/"
mkdir -p bin/client-releases
archive="bin/client-releases/smartdns-check-dev-$os-$arch.tar.gz"
tar -czf "$archive" -C "$tmp" .
sha256sum "$archive" > "$archive.sha256"
