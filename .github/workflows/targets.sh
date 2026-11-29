#!/usr/bin/env bash
# targets.sh build OUT: builds avault for each release platform into OUT, named
# as the releases have always been (avault-vVERSION-OS-ARCH, .exe on Windows),
# since scripts pick the binary by that name. Zig compiles them all on one runner.
set -euo pipefail
[ "${1:-}" = build ] || { echo "targets.sh build OUT" >&2; exit 1; }
out=${2:?targets.sh build OUT}
version=$(bash "$(dirname "$0")/version.sh")
mkdir -p "$out"

# zig target, release name
targets=(
  "x86_64-linux-musl linux-amd64"
  "aarch64-linux-musl linux-arm64"
  "x86_64-macos darwin-amd64"
  "aarch64-macos darwin-arm64"
  "x86_64-windows windows-amd64"
  "aarch64-windows windows-arm64"
)
for pair in "${targets[@]}"; do
  read -r target name <<< "$pair"
  prefix=$(mktemp -d)
  zig build -Dtarget="$target" -Doptimize=safe -Dstrip=true --prefix "$prefix"
  ext=
  [[ $target == *windows* ]] && ext=.exe
  cp "$prefix/bin/avault$ext" "$out/avault-v$version-$name$ext"
  rm -r "$prefix"
  echo "$out/avault-v$version-$name$ext"
done
