#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
umask 077
tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT HUP INT TERM
go build -trimpath -o "$tmp/gateway" .
export PUBLIC_IP=9.9.9.9 PUBLIC_IPV6=2606:4700:4700::1111 PUBLIC_HOSTNAME=dns.example.net PUBLIC_ALIASES=second.example.net,third.example.org
export ACTIVATION_SHA256="$(printf 'synthetic activation' | sha256sum | cut -d ' ' -f1)" DOH_SHA256="$(printf 'synthetic doh' | sha256sum | cut -d ' ' -f1)"
export DOMAINS_PATH="$tmp/empty.txt"
printf '# Empty policy\n' > "$DOMAINS_PATH"
"$tmp/gateway" gateway-render-caddy "$tmp/Caddyfile"
grep -q 'https://second.example.net' "$tmp/Caddyfile"
grep -q 'https://\*.probe.third.example.org' "$tmp/Caddyfile"
# Pinned upstream validates syntax and listener configuration in isolation;
# no runtime listener, DNS record or certificate issuance is configured here.
docker run --rm --network none --mount "type=bind,source=$tmp/Caddyfile,target=/etc/caddy/Caddyfile,readonly" \
 --entrypoint caddy caddy@sha256:003a97808e781aa9f7e75cc2f43d34d461099031faf5e20faefb9f61126836f0 validate --config /etc/caddy/Caddyfile
echo 'Opt-in dual-stack/alias Caddy candidate validated.'
