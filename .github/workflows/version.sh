#!/usr/bin/env bash
# version.sh: avault's version, from build.zig.zon, the one place it is stated
#   version.sh           prints it; fails unless it is MAJOR.MINOR.PATCH
#   version.sh set NEXT  sets it to NEXT, as CI does when it begins the next version
set -euo pipefail
zon=build.zig.zon

check() {
  local version
  version=$(sed -nE 's/^    \.version = "([^"]+)",$/\1/p' "$zon")
  if ! [[ $version =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
    echo "version.sh: $zon's .version must be MAJOR.MINOR.PATCH, found '$version'" >&2
    exit 1
  fi
  echo "$version"
}

case "${1:-}" in
  "") check ;;
  set)
    next=${2:?version.sh set NEXT}
    [[ $next =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || { echo "version.sh: '$next' is not MAJOR.MINOR.PATCH" >&2; exit 1; }
    sed -i -E "s/^(    \.version = \")[^\"]+(\",)$/\1$next\2/" "$zon"
    [ "$(check)" = "$next" ]
    ;;
  *) echo "version.sh: [set NEXT]" >&2; exit 1 ;;
esac
