#!/usr/bin/env bash
# version.sh: prints avault's version, from build.zig.zon, the one place it is stated
set -euo pipefail
version=$(sed -nE 's/^    \.version = "([^"]+)",$/\1/p' build.zig.zon)
if ! [[ $version =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
  echo "version.sh: build.zig.zon's .version must be MAJOR.MINOR.PATCH, found '$version'" >&2
  exit 1
fi
echo "$version"
