#!/bin/sh
# A release rehearsal with synthetic data; never use production state, ports,
# volumes, or a running Compose project. Builds are outside the runtime images.
set -eu
cd "$(dirname "$0")/.."
case "${1:-}" in --docker) docker_test=true;; --without-docker) docker_test=false;; *) echo "Use --docker or --without-docker" >&2; exit 2;; esac
umask 077
root=$(pwd)
prior=577187a781206dfb34c1cc7a34b931a09b06b321 # exact verified v0.20 deployed predecessor
current=$(git rev-parse HEAD)
test -z "$(git status --porcelain)"
git cat-file -e "$prior^{commit}"
test "$(go env GOOS)" = linux
arch=$(go env GOARCH)
case "$arch" in amd64|arm64);; *) exit 2;; esac
tmp=$(mktemp -d)
# Tags are unique, removed only by this isolated drill; never use a real tag.
tag="smartdns-rehearsal:$(basename "$tmp" | tr '[:upper:]' '[:lower:]')"
cleanup(){
 if [ "$docker_test" = true ]; then docker image rm "$tag-old" "$tag-new" >/dev/null 2>&1 || true; fi
 git -C "$root" worktree remove --force "$tmp/previous" >/dev/null 2>&1 || true
 rm -rf -- "$tmp"
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM
git worktree add --detach "$tmp/previous" "$prior" >/dev/null
# Build the trusted operator tool from this already reviewed source.
go build -trimpath -o "$tmp/release-tool" ./cmd/smartdns-release
(cd "$tmp/previous" && sh scripts/build-ui.sh && sh scripts/package.sh "$arch")
# CI builds both current packages before this test. Rebuild native if missing.
candidate="$root/bin/releases/smartdns-gateway-dev-linux-$arch.tar.gz"
if [ ! -f "$candidate" ]; then sh scripts/package.sh "$arch"; fi
# Verify both exact current commit packages (arm64 is inspected, not executed on amd64).
for target in amd64 arm64; do
 archive="$root/bin/releases/smartdns-gateway-dev-linux-$target.tar.gz"
 if [ ! -f "$archive" ]; then sh scripts/package.sh "$target"; fi
 hash=$(cut -d ' ' -f1 "$archive.sha256")
 "$tmp/release-tool" -archive "$archive" -sha256 "$hash" -commit "$current" -arch "$target"
done
previous="$tmp/previous/bin/releases/smartdns-gateway-dev-linux-$arch.tar.gz"
old_hash=$(cut -d ' ' -f1 "$previous.sha256")
new_hash=$(cut -d ' ' -f1 "$candidate.sha256")
"$tmp/release-tool" -archive "$previous" -sha256 "$old_hash" -commit "$prior" -arch "$arch" -stage "$tmp/old"
"$tmp/release-tool" -archive "$candidate" -sha256 "$new_hash" -commit "$current" -arch "$arch" -stage "$tmp/new"
if "$tmp/release-tool" -archive "$candidate" -sha256 "$old_hash" -commit "$current" -arch "$arch" -stage "$tmp/rejected" >/dev/null 2>&1; then
 echo "Wrong checksum accepted" >&2;exit 1
fi
test ! -e "$tmp/rejected"
if "$tmp/release-tool" -archive "$candidate" -sha256 "$new_hash" -commit "$prior" -arch "$arch" -stage "$tmp/rejected" >/dev/null 2>&1; then
 echo "Wrong commit accepted" >&2;exit 1
fi
test ! -e "$tmp/rejected"
old="$tmp/old/bin/smartdns-gateway-linux";new="$tmp/new/bin/smartdns-gateway-linux"
mkdir -m 700 "$tmp/state"
export PUBLIC_IP=9.9.9.9 PUBLIC_HOSTNAME=dns.example.net
export ADMIN_SHA256="$(printf 'rehearsal admin only' | sha256sum | cut -d ' ' -f1)"
export ACTIVATION_SHA256="$(printf 'rehearsal activation only' | sha256sum | cut -d ' ' -f1)"
# Override any ambient service settings for this synthetic test.
export DEVICES_PATH= DOH_SHA256= DIRECT_HOSTS_PATH= DOMAINS_PATH=
printf 'example.org\n' > "$tmp/state/domains.txt"
printf 'www.example.org\n' > "$tmp/state/direct.txt"
"$old" management-import-legacy rehearsal "$tmp/state/domains.txt" "$tmp/state/direct.txt" "$tmp/state/prior.json" > "$tmp/once.txt"
unset ACTIVATION_SHA256
export MANAGEMENT_WRITE_ENABLED=true MANAGED_STATE_PATH="$tmp/state/prior.json"
"$old" check-config
"$old" management-backup "$tmp/state/prior.json" "$tmp/state/rollback.json"
cmp "$tmp/state/prior.json" "$tmp/state/rollback.json"
cp -p "$tmp/state/prior.json" "$tmp/state/candidate.json"
export MANAGED_STATE_PATH="$tmp/state/candidate.json"
"$new" check-config
"$new" management-validate "$tmp/state/candidate.json"
# Force invalid candidate state, not the known-good state. Validate rejection.
printf '{invalid' > "$tmp/state/candidate.json"
if "$new" check-config >/dev/null 2>&1; then echo 'Unsafe candidate accepted' >&2; exit 1; fi
# Rollback uses exact protected pre-upgrade snapshot and prior binary.
export MANAGED_STATE_PATH="$tmp/state/rollback.json"
"$old" check-config
cmp "$tmp/state/prior.json" "$tmp/state/rollback.json"
if [ "$docker_test" = true ]; then
 command -v docker >/dev/null
 # CI files are owned by the runner, not root. Make only the isolated
 # scratch-image entrypoints executable for that same fixture UID.
 chmod 0755 "$old" "$new"
 fixture_user="$(id -u):$(id -g)"
 docker build -q -t "$tag-old" "$tmp/old"
 docker build -q -t "$tag-new" "$tmp/new"
 check_image(){
  docker run --rm --network none --read-only --cap-drop ALL --user "$fixture_user" --security-opt no-new-privileges:true \
   --mount "type=bind,src=$tmp/state,dst=/app/state,readonly" \
   -e "PUBLIC_IP=$PUBLIC_IP" -e "PUBLIC_HOSTNAME=$PUBLIC_HOSTNAME" -e "ADMIN_SHA256=$ADMIN_SHA256" \
   -e MANAGEMENT_WRITE_ENABLED=true -e "MANAGED_STATE_PATH=/app/state/$2" "$1" check-config
 }
 check_image "$tag-old" prior.json
 cp -p "$tmp/state/rollback.json" "$tmp/state/candidate.json"
 check_image "$tag-new" candidate.json
 printf '{invalid' > "$tmp/state/candidate.json"
 if check_image "$tag-new" candidate.json >/dev/null 2>&1; then echo 'Unsafe container candidate accepted' >&2; exit 1; fi
 check_image "$tag-old" rollback.json
 cmp "$tmp/state/prior.json" "$tmp/state/rollback.json"
 echo 'Both externally built scratch images passed isolated checks and rollback validation.'
fi
echo 'Verified release staging, invalid candidate rejection and prior-state rollback rehearsal passed. No live service started.'
