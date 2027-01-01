#!/bin/sh
# Fresh, explicit installation. Run only from a reviewed matching checkout
# with an independently trusted commit and archive SHA. No curl|shell script.
set -eu
umask 077
if [ "$#" -ne 6 ] && [ "$#" -ne 7 ]; then
 echo "Usage: sh scripts/install-verified.sh ARCHIVE SHA256 COMMIT NEW_DIR PUBLIC_IPV4 HOSTNAME [--start]" >&2; exit 2
fi
root=$(CDPATH= cd -- "$(dirname "$0")/.." && pwd)
case "$(uname -m)" in x86_64) arch=amd64;; aarch64|arm64) arch=arm64;; *) echo "Unsupported native architecture" >&2; exit 2;; esac
archive=$1;sha=$2;commit=$3;dest=$4;ip=$5;host=$6
case "$ip" in *[!0-9.]*|'') exit 2;; esac
case "$host" in *[!a-z0-9.-]*|'') exit 2;; esac
start=false
if [ "$#" -eq 7 ]; then test "$7" = --start || exit 2; start=true; fi
test ! -e "$dest" && test ! -L "$dest"
temp=$(mktemp -d)
trap 'rm -rf -- "$temp"' EXIT HUP INT TERM
# Trust only a pre-existing, verified verifier or build it from the exact
# matching reviewed source, never extract the verifier from an unverified archive.
if [ -n "${SMARTDNS_RELEASE_VERIFIER:-}" ]; then verifier=$SMARTDNS_RELEASE_VERIFIER; test -x "$verifier"
else
 test "$(git -C "$root" rev-parse HEAD)" = "$commit" && test -z "$(git -C "$root" status --porcelain)"
 (cd "$root" && go build -trimpath -o "$temp/verifier" ./cmd/smartdns-release)
 verifier="$temp/verifier"
fi
"$verifier" -archive "$archive" -sha256 "$sha" -commit "$commit" -arch "$arch" -stage "$dest"
cd "$dest"
mkdir -m 700 managed
./bin/smartdns-gateway-linux management-init managed/state.json
./bin/smartdns-gateway-linux admin-token > credentials.txt
admin=$(sed -n 's/^ADMIN_SHA256=//p' credentials.txt)
test "${#admin}" = 64
case "$admin" in *[!a-f0-9]*) exit 1;; esac
(set -C; printf 'PUBLIC_IP=%s\nPUBLIC_HOSTNAME=%s\nADMIN_SHA256=%s\nLEASE_TTL=6h\n' "$ip" "$host" "$admin" > .env)
PUBLIC_IP="$ip" PUBLIC_HOSTNAME="$host" ADMIN_SHA256="$admin" MANAGED_STATE_PATH="$PWD/managed/state.json" MANAGEMENT_WRITE_ENABLED=true ./bin/smartdns-gateway-linux check-config
PUBLIC_IP="$ip" PUBLIC_HOSTNAME="$host" ADMIN_SHA256="$admin" MANAGED_STATE_PATH="$PWD/managed/state.json" MANAGEMENT_WRITE_ENABLED=true ./bin/smartdns-gateway-linux dashboard-init "$PWD/dashboard"
echo "Verified fresh managed setup prepared in $PWD. No devices or selected relay rules are enabled."
echo "Read the private credentials.txt locally; configure the DNS-only A record and firewall before starting."
if [ "$start" = true ]; then
 command -v docker >/dev/null
 test -z "$(docker ps -aq --filter label=com.docker.compose.project=smartdns-gateway)"
 if docker image inspect smartdns-gateway:local >/dev/null 2>&1;then echo "Existing gateway image: refusing to overwrite." >&2;exit 1;fi
 docker compose -p smartdns-gateway -f compose.yaml -f compose.management.yaml -f dashboard/compose.dashboard.yaml config --quiet
 docker build --network none -t smartdns-gateway:local .
 docker compose -p smartdns-gateway -f compose.yaml -f compose.management.yaml -f dashboard/compose.dashboard.yaml up -d --no-build
 echo "Fresh gateway started; verify public HTTPS, DoT and admin access before adding devices."
fi
