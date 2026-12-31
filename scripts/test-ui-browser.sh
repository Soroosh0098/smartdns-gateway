#!/bin/sh
# Browser checks against the actual static export through isolated Caddy.
# All fixture data/credentials are synthetic and all listeners are loopback.
set -eu
cd "$(dirname "$0")/.."
root=$(pwd)
tmp=$(mktemp -d)
container="smartdns-ui-test-$(basename "$tmp" | tr '[:upper:]' '[:lower:]')"
cleanup(){
 docker rm -f "$container" >/dev/null 2>&1 || true
 rm -rf -- "$tmp"
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM
{
 echo '{'
 echo '    admin off'
 echo '    auto_https disable_redirects'
 echo '}'
 echo 'https://localhost:32120 {'
 echo '    bind 127.0.0.1'
 echo '    tls internal'
 # Reuse the exact production headers, rather than a weaker test CSP.
 awk '/^[[:space:]]*header \{/{p=1}p{print}p&&/^[[:space:]]*\}/{exit}' Caddyfile
 sed -n '/^[[:space:]]*redir \/admin /p' Caddyfile
 cat <<'CADDY'
    @fixture path /api/* /__fixture/*
    handle @fixture {
        reverse_proxy localhost:32119
    }
    handle {
        root * /srv
        file_server
    }
}
# Synthetic wildcard TLS target; the real probe hostname uses default HTTPS.
https://*.probe.localhost {
    bind 127.0.0.1
    tls internal
    reverse_proxy localhost:32119
}
CADDY
} > "$tmp/Caddyfile"
grep -q "script-src 'self'" "$tmp/Caddyfile"
grep -q "style-src 'self'" "$tmp/Caddyfile"
docker run -d --name "$container" --network host -e PUBLIC_HOSTNAME=localhost \
 --mount "type=bind,source=$tmp/Caddyfile,target=/etc/caddy/Caddyfile,readonly" \
 --mount "type=bind,source=$root/site,target=/srv,readonly" \
 caddy@sha256:003a97808e781aa9f7e75cc2f43d34d461099031faf5e20faefb9f61126836f0 >/dev/null
# Confirm Caddy actually serves the export and exact restrictive policy.
for i in 1 2 3 4 5 6 7 8 9 10; do
 if curl -k --noproxy '*' -fsS -D "$tmp/headers" https://localhost:32120/ -o /dev/null; then break; fi
 sleep 1
done
grep -i "content-security-policy:.*script-src 'self'" "$tmp/headers"
cd ui
SMARTDNS_BROWSER_BASE_URL=https://localhost:32120 npm test
