#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT HUP INT TERM
{
  echo '{'
  echo 'admin off'
  awk '/log default[[:space:]]*\{/{p=1}p{print}p&&/^[[:space:]]*\}/{exit}' Caddyfile
  echo '}'
  cat <<'EOF'
http://127.0.0.1:8080 {
  handle /dns-query/testtoken-success {
    respond ok 200
  }
  handle {
    reverse_proxy 127.0.0.1:65534
  }
}
EOF
} > "$tmp/Caddyfile"
docker run --rm --network none --mount "type=bind,source=$tmp/Caddyfile,target=/etc/caddy/Caddyfile,readonly" --entrypoint /bin/sh caddy@sha256:003a97808e781aa9f7e75cc2f43d34d461099031faf5e20faefb9f61126836f0 -c '
 caddy run --config /etc/caddy/Caddyfile > /tmp/caddy-test.log 2>&1 &
 pid=$!
 trap "kill $pid 2>/dev/null || true" EXIT
 sleep 2
 wget -q -O /dev/null http://127.0.0.1:8080/dns-query/testtoken-success || exit 3
 if wget -q -O /dev/null http://127.0.0.1:8080/dns-query/testtoken-error; then exit 4; fi
 sleep 1
 if grep -q testtoken /tmp/caddy-test.log; then exit 5; fi
 echo "PASS: successful and failed routes did not log throwaway URL markers"
'
