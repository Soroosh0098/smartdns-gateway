#!/bin/sh
set -eu
umask 077
cd "$(dirname "$0")/.."
if [ "$#" -ne 2 ]; then
  echo "Usage: sh scripts/init.sh <public-ipv4> <dns-hostname>" >&2; exit 2
fi
if [ -e .env ] || [ -e credentials.txt ]; then
  echo "Existing configuration or credentials found; refusing overwrite." >&2; exit 1
fi
# Strict ASCII input prevents injecting env or shell syntax; binary check-config validates further.
case "$1" in *[!0-9.]*|'') exit 2;; esac
case "$2" in *[!a-z0-9.-]*|'') exit 2;; esac
activation=$(openssl rand -hex 32)
doh=$(openssl rand -hex 32)
hash() { printf '%s' "$1" | openssl dgst -sha256 -r | cut -d ' ' -f1; }
(set -C; printf 'PUBLIC_IP=%s\nPUBLIC_HOSTNAME=%s\nACTIVATION_SHA256=%s\nDOH_SHA256=%s\nLEASE_TTL=6h\n' "$1" "$2" "$(hash "$activation")" "$(hash "$doh")" > .env)
(set -C; printf 'Activation code: %s\nDoH URL: https://%s/dns-query/%s\n' "$activation" "$2" "$doh" > credentials.txt)
echo "Created .env and credentials.txt (private). Review configuration before starting."
