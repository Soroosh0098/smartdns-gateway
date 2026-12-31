#!/bin/sh
# Exercise the compiled operator commands with synthetic credentials only.
set -eu
cd "$(dirname "$0")/.."
umask 077
tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT HUP INT TERM
go build -trimpath -o "$tmp/gateway" .
bin="$tmp/gateway"
export PUBLIC_IP=9.9.9.9 PUBLIC_HOSTNAME=dns.example.net
export ADMIN_SHA256="$(printf 'synthetic admin' | sha256sum | cut -d ' ' -f1)"
export ACTIVATION_SHA256="$(printf 'synthetic legacy code' | sha256sum | cut -d ' ' -f1)"
printf 'example.org\n' > "$tmp/domains.txt"
printf 'www.example.org\n' > "$tmp/direct.txt"
"$bin" management-import-legacy phone "$tmp/domains.txt" "$tmp/direct.txt" "$tmp/state.json" > "$tmp/once.txt"
test -s "$tmp/once.txt"
unset ACTIVATION_SHA256
export MANAGED_STATE_PATH="$tmp/state.json" MANAGEMENT_WRITE_ENABLED=true
"$bin" check-config
"$bin" management-validate "$tmp/state.json"
"$bin" management-backup "$tmp/state.json" "$tmp/backup.json"
cmp "$tmp/state.json" "$tmp/backup.json"
"$bin" management-restore "$tmp/backup.json" "$tmp/restored.json" 10
export MANAGED_STATE_PATH="$tmp/restored.json"
"$bin" check-config
"$bin" management-validate "$tmp/restored.json" | grep 'revision 11'
if "$bin" management-backup "$tmp/restored.json" "$tmp/backup.json" 2>/dev/null; then
  echo 'Unexpected backup overwrite' >&2
  exit 1
fi
cmp "$tmp/state.json" "$tmp/backup.json"
printf 'com\n' > "$tmp/bad.txt"
export ACTIVATION_SHA256="$(printf 'synthetic old code' | sha256sum | cut -d ' ' -f1)"
if "$bin" management-import-legacy phone "$tmp/bad.txt" "$tmp/direct.txt" "$tmp/rejected.json" >/dev/null 2>&1; then
  echo 'Unexpected unsafe import' >&2
  exit 1
fi
test ! -e "$tmp/rejected.json"
echo 'Management migration and recovery CLI smoke test passed.'
