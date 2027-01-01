#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
umask 077
tmp=$(mktemp -d)
container="smartdns-dashboard-test-$(basename "$tmp" | tr '[:upper:]' '[:lower:]')"
cleanup(){ docker rm -f "$container" >/dev/null 2>&1 || true; rm -rf -- "$tmp"; }
trap cleanup EXIT
go build -trimpath -o "$tmp/gateway" .
"$tmp/gateway" management-init "$tmp/state.json"
export PUBLIC_IP=9.9.9.9 PUBLIC_HOSTNAME=dns.example.net ADMIN_SHA256="$(printf 'synthetic admin'|sha256sum|cut -d ' ' -f1)" MANAGED_STATE_PATH="$tmp/state.json"
"$tmp/gateway" dashboard-init "$tmp/dashboard"
docker run --rm --network none -v "$tmp/dashboard/gateway:/dashboard-gateway:ro" -v "$tmp/dashboard/socket:/dashboard-socket" --entrypoint caddy caddy@sha256:003a97808e781aa9f7e75cc2f43d34d461099031faf5e20faefb9f61126836f0 validate --config /dashboard-gateway/Caddyfile --adapter caddyfile
# Exercise the exact permissioned socket and text/caddyfile load on an isolated
# synthetic web listener. Do not bind the user's addresses or real ports.
cat > "$tmp/test.Caddyfile" <<'CADDY'
{
 admin unix//dashboard-socket/caddy.sock|0600
 auto_https off
}
http://127.0.0.1:32128 {
 respond "before"
}
CADDY
mkdir -m 700 "$tmp/data" "$tmp/config"
docker run -d --name "$container" --network none --user "$(id -u):$(id -g)" -v "$tmp/data:/data" -v "$tmp/config:/config" -v "$tmp/test.Caddyfile:/etc/caddy/Caddyfile:ro" -v "$tmp/dashboard/socket:/dashboard-socket" caddy@sha256:003a97808e781aa9f7e75cc2f43d34d461099031faf5e20faefb9f61126836f0 >/dev/null
for i in 1 2 3 4 5 6 7 8 9 10; do test -S "$tmp/dashboard/socket/caddy.sock" && break; sleep 1; done
test -S "$tmp/dashboard/socket/caddy.sock"
test "$(stat -c '%a' "$tmp/dashboard/socket/caddy.sock")" = 600
sed s/before/after/ "$tmp/test.Caddyfile" | curl --silent --show-error --fail --unix-socket "$tmp/dashboard/socket/caddy.sock" -H 'Content-Type: text/caddyfile' --data-binary @- http://localhost/load
curl --silent --show-error --fail --unix-socket "$tmp/dashboard/socket/caddy.sock" http://localhost/config/ | grep -q after
echo "Generated dashboard Caddy plan and private socket reload verified."
