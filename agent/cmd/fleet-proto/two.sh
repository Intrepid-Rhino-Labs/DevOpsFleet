#!/bin/bash
# Compares both ways between this Mac and a follower, whose screen is looked at: two.sh FOLLOWER stand-in|screen.
# macOS lets only some apps reach the local network. Run this in one that may, such as iTerm.
set -euo pipefail
cd "$(dirname "$0")/../.."
follower=$1 what=$2
out=$(mktemp -d)
go build -o "$out/fp" ./cmd/fleet-proto
echo "Starting the other end on $follower. This takes up to a minute."
offload run --on "$follower" --cwd "$(git rev-parse --show-toplevel)" --needs go --timeout 16m --out "$out/job" -- \
  bash -ec 'cd agent; go build -o "$TMPDIR/fp" ./cmd/fleet-proto; "$TMPDIR/fp" host "$(ipconfig getifaddr en0)" 0s '"$what" > "$out/log" 2>&1 &
running=$!
job='' over=''
finish() {
  if [ -z "$over" ] && [ -n "$job" ]; then offload cancel "$job" > /dev/null 2>&1 || true; fi
  wait "$running" 2>/dev/null || true
  rm -rf "$out"
}
trap finish EXIT
at=''
for _ in $(seq 60); do
  sleep 1
  kill -0 "$running" 2>/dev/null || { cat "$out/log"; over=1; exit 1; }
  job=$(sed -n 's/.*job=\([0-9a-f]\{1,\}\) .*/\1/p' "$out/log" | head -1)
  [ -n "$job" ] || continue
  read -r _ at code < <(offload logs "$job" 2>/dev/null | grep '^JOIN ' || true) || true
  [ -n "$at" ] && break
done
[ -n "$at" ] || { echo "The other end didn't start."; exit 1; }
"$out/fp" view "$at" "$code" "$what"
wait "$running" && over=1
