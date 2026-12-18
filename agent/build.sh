#!/bin/bash
# Builds fleet-agent as a universal (Apple silicon + Intel) binary: build.sh <version> <out>
set -euo pipefail
cd "$(dirname "$0")"
version="${1:-dev}"
out="${2:-bin/fleet-agent}"
mkdir -p "$(dirname "$out")" bin
export CGO_ENABLED=1 MACOSX_DEPLOYMENT_TARGET=13.0
flags=(-trimpath -ldflags "-s -w -X main.version=$version")
GOARCH=arm64 CC="clang -arch arm64" go build "${flags[@]}" -o bin/fleet-agent-arm64 ./cmd/fleet-agent
GOARCH=amd64 CC="clang -arch x86_64" go build "${flags[@]}" -o bin/fleet-agent-amd64 ./cmd/fleet-agent
lipo -create -output "$out" bin/fleet-agent-arm64 bin/fleet-agent-amd64
rm -f bin/fleet-agent-arm64 bin/fleet-agent-amd64
