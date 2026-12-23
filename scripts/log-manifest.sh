#!/usr/bin/env bash
# Keep crates/plexus-module/doctor-manifest.json in step with the log calls.
#
#   scripts/log-manifest.sh           fail when the committed list is out of date
#   scripts/log-manifest.sh --write   regenerate the list
#   scripts/log-manifest.sh --if-installed
#                                     like no option, but do nothing when the
#                                     generator would have to be built first
#
# The list names every log sentence a public problem report may show. The
# generator only reads the sources, so it takes about a second. The first run
# builds the pinned generator into target/, which CI already caches.
set -euo pipefail

VERSION=0.3.4

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$repo_root"

check=(--check)
install=1
case "${1:-}" in
  '') ;;
  --write) check=() ;;
  --if-installed) install=0 ;;
  *) echo "usage: scripts/log-manifest.sh [--write|--if-installed]" >&2; exit 2 ;;
esac
[ "$#" -le 1 ] || { echo "usage: scripts/log-manifest.sh [--write|--if-installed]" >&2; exit 2; }

# The version is part of the path, so a new pin is never satisfied by an old build.
tool_root="$repo_root/target/tools/cortexkit-log-manifest-$VERSION"
tool="$tool_root/bin/cortexkit-log-manifest"
if [ ! -x "$tool" ]; then
  if [ "$install" -eq 0 ]; then
    echo "    skipped: run scripts/log-manifest.sh once to build the generator; CI runs this check"
    exit 0
  fi
  cargo install cortexkit-log-manifest --version "=$VERSION" --locked --quiet --root "$tool_root"
fi

# Bash 3.2 treats an empty array as unset under `set -u`, hence the expansion form.
status=0
report="$("$tool" ${check[@]+"${check[@]}"} \
  --crate crates/plexus-core --crate crates/plexus-module \
  --out crates/plexus-module/doctor-manifest.json 2>&1)" || status=$?
[ -z "$report" ] || printf '%s\n' "$report" >&2
if [ "$status" -ne 0 ]; then
  echo "refusing: the log calls and crates/plexus-module/doctor-manifest.json differ" >&2
  echo "  run scripts/log-manifest.sh --write and commit the result" >&2
  exit "$status"
fi
# The generator reports a call it cannot read and carries on, which would leave
# that line out of every report. Nothing else catches such a call, or its target.
if [ -n "$report" ]; then
  echo "refusing: the generator cannot read the log calls listed above" >&2
  echo "  write a literal target, named fields and a fixed sentence, outside any other macro;" >&2
  echo "  CONTRIBUTING.md, under \"Log lines\", shows how" >&2
  exit 1
fi
