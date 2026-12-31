#!/bin/bash
# Runs both ends of "fleet-proto measure" on this one Mac: alone.sh DELAY stand-in|screen, from the agent folder.
set -euo pipefail
out=$(mktemp -d)
go build -o "$out/fp" ./cmd/fleet-proto
"$out/fp" measure 127.0.0.1 "$1" "$2" > "$out/log" &
measuring=$!
for _ in $(seq 100); do
  if read -r word at code < "$out/log" && [ "$word" = JOIN ]; then break; fi
  sleep 0.1
done
"$out/fp" far "$at" "$code" "$2"
wait "$measuring"
tail -n +2 "$out/log"
