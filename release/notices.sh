#!/bin/bash
# Prints the licences of the third-party code built into Fleet.app or the relay.
#   notices.sh [fleet-agent | fleet-relay]
# fleet-agent (the default): the Go runtime and the Go modules fleet-agent links. Fleet.app's Swift code uses
# only Apple's frameworks, and offload only Python's standard library. macapp/build.sh puts this in Fleet.app
# as Contents/Resources/ThirdPartyNotices.txt.
# fleet-relay: the Go runtime and modules fleet-relay links, and the dashboard's npm packages (its production
# dependencies, from web/ui/node_modules: run npm ci first). relay/build.sh puts it in the tarball and in
# the dashboard, served at /third-party-notices.txt.
# Fails, rather than printing partial notices, if any licence can't be found.
set -euo pipefail
target="${1:-fleet-agent}"
case "$target" in
  fleet-agent) what="Fleet.app" ;;
  fleet-relay) what="The Fleet relay (fleet-relay), with its dashboard," ;;
  *) echo "usage: notices.sh [fleet-agent | fleet-relay]" >&2; exit 2 ;;
esac
cd "$(dirname "$0")/../agent"

licence_in() { # a folder's licence and notice files, in a fixed order; fails unless one is a licence
  local found=0
  for f in LICENSE LICENSE.md LICENSE.txt COPYING NOTICE PATENTS; do
    if [[ -f "$1/$f" ]]; then
      printf '\n--- %s ---\n\n' "$f"
      cat "$1/$f"
      [[ $f == LICENSE* || $f == COPYING ]] && found=1
    fi
  done
  [[ $found == 1 ]]
}

rule() { printf '\n================================================================================\n%s\n' "$1"; }

echo "$what includes the following third-party software, under the licences below."

root="$(go env GOROOT)"
rule "The Go programming language runtime and standard library, $(go env GOVERSION) (https://go.dev)"
# Homebrew's Go keeps its licence one folder above GOROOT.
licence_in "$root" || licence_in "$(dirname "$root")" || { echo "notices.sh: Go's licence isn't in $root" >&2; exit 1; }

go list -deps -f '{{if not .Standard}}{{with .Module}}{{if not .Main}}{{.Path}} {{.Version}} {{.Dir}}{{end}}{{end}}{{end}}' "./cmd/$target" |
  sort -u | while read -r path version dir; do
    rule "$path $version (https://$path)"
    licence_in "$dir" || { echo "notices.sh: no licence found for $path in $dir" >&2; exit 1; }
  done

if [[ "$target" == fleet-relay ]]; then
  ui=../web/ui
  [[ -d "$ui/node_modules" ]] || { echo "notices.sh: no $ui/node_modules: run npm ci there first" >&2; exit 1; }
  python3 -c 'import json, sys
for k, v in sorted(json.load(open(sys.argv[1]))["packages"].items()):
    if k and not v.get("dev") and not v.get("optional"):
        print(k, v.get("version", "?"), v.get("license", "?"))' "$ui/package-lock.json" |
    while read -r dir version licence; do
      name="${dir##*node_modules/}"
      rule "$name $version (npm, $licence)"
      licence_in "$ui/$dir" || { echo "notices.sh: no licence found for $name in $ui/$dir" >&2; exit 1; }
    done
fi
