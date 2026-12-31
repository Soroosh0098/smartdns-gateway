#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
root=$(pwd)
rev=$(git rev-parse HEAD)
dirty=clean
if [ -n "$(git status --porcelain -- ui)" ]; then dirty=dirty; fi
# Do not overwrite a manually maintained or old live webroot.
if [ -e site ] || [ -L site ]; then
 test ! -L site && test -d site && test -f site/.smartdns-next-export && test ! -L site/.smartdns-next-export || {
  echo "Existing site is not a generated Next.js export; preserve/move it before building the UI." >&2; exit 1;
 }
fi
export NEXT_TELEMETRY_DISABLED=1
tmp=$(mktemp -d "$root/.ui-stage.XXXXXX")
cleanup(){
 if [ -d "$tmp/previous" ] && [ ! -e "$root/site" ]; then mv "$tmp/previous" "$root/site"; fi
 rm -rf -- "$tmp"
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM
(
 cd ui
 npm ci --ignore-scripts --no-audit --no-fund
 npm run build
 node scripts/stage-export.mjs "$tmp/candidate" "$rev" "$dirty"
)
if [ -d site ]; then mv site "$tmp/previous"; fi
mv "$tmp/candidate" site
echo "Static Next.js export ready in site/; no runtime service was changed."
