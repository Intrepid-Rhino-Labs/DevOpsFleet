#!/bin/bash
# Compares both ways on this one Mac: alone.sh DELAY stand-in|greeting. "greeting" uses the real screen, up to its sign-in.
set -euo pipefail
cd "$(dirname "$0")/../.."
out=$(mktemp -d)
go build -o "$out/fp" ./cmd/fleet-proto
what=$2; [ "$what" = greeting ] && what=screen
"$out/fp" host 127.0.0.1 "$1" "$what" > "$out/log" &
hosting=$!
trap 'kill $hosting 2>/dev/null || true; rm -f "$out/fp" "$out/log"; rmdir "$out"' EXIT
for _ in $(seq 100); do
  if read -r word at code < "$out/log" && [ "$word" = JOIN ]; then break; fi
  sleep 0.1
done
"$out/fp" view "$at" "$code" "$2"
wait "$hosting"
