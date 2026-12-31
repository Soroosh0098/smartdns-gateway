#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
case "${1:-amd64}" in amd64|arm64) arch=${1:-amd64};; *) echo "Use amd64 or arm64" >&2; exit 2;; esac
mkdir -p bin
CGO_ENABLED=0 GOOS=linux GOARCH="$arch" go build -trimpath -ldflags="-s -w" -o bin/smartdns-gateway-linux .
