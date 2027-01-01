#!/bin/sh
# Explicit trusted candidate preparation only. No live tag or state changes.
set -eu
umask 077
if [ "$#" -ne 4 ];then echo "Usage: SMARTDNS_RELEASE_VERIFIER=/path/to/trusted-verifier sh scripts/stage-upgrade.sh ARCHIVE SHA256 COMMIT NEW_STAGE" >&2;exit 2;fi
verifier=${SMARTDNS_RELEASE_VERIFIER:?use an existing independently trusted release verifier}
test -x "$verifier"
case "$(uname -m)" in x86_64) arch=amd64;; aarch64|arm64) arch=arm64;; *) exit 2;; esac
"$verifier" -archive "$1" -sha256 "$2" -commit "$3" -arch "$arch" -stage "$4"
tag="smartdns-gateway:candidate-$3"
if docker image inspect "$tag" >/dev/null 2>&1;then echo "Candidate tag already exists; refusing overwrite" >&2;exit 1;fi
docker build --network none -t "$tag" "$4"
docker image inspect --format '{{.Id}}' "$tag"
echo "Candidate staged. Rehearse exact private-state compatibility and follow the operator-approved cutover/rollback procedure; no running container changed."
