#!/usr/bin/env bash
# Compares the DLLs inside two sets of WinIPC packages, byte for byte.
# Usage: build/compare-packages.sh <folder with .nupkg files> <other folder with .nupkg files>
# Exit code 0 when every DLL in the first folder has an identical twin in the second (docs/VERIFYING.md).
set -euo pipefail

if [ $# -ne 2 ]; then
  echo "usage: $0 <packages-a> <packages-b>" >&2
  exit 2
fi

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

list() {
  local from=$1 to=$2
  for package in "$from"/*.nupkg; do
    [ -e "$package" ] || { echo "no .nupkg files in $from" >&2; exit 2; }
    local name
    name=$(basename "$package" .nupkg)
    mkdir -p "$to/$name"
    unzip -q -o "$package" 'lib/*' -d "$to/$name"
  done
  (cd "$to" && find . -name '*.dll' -exec sha256sum {} + | sort -k2)
}

list "$1" "$work/a" > "$work/a.txt"
list "$2" "$work/b" > "$work/b.txt"

if diff "$work/a.txt" "$work/b.txt"; then
  echo "Identical: $(wc -l < "$work/a.txt") DLLs."
else
  echo "The packages differ (lines starting with < are from $1, > from $2)." >&2
  exit 1
fi
