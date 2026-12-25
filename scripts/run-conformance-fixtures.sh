#!/usr/bin/env bash
# Shared by CI and scripts/prepush.sh. Report every failed fixture.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."
# The gate's test build has made the harness already. When that build failed, for
# example in the tests of another package, the harness is built alone.
if ! build_result="$(cargo test --workspace --features plexus-module/test-support --locked --quiet --no-run --message-format=json)"; then
  build_result="$(cargo build --locked -p plexus-conformance --bin plexus-conformance --message-format=json)"
fi
harness="$(python3 scripts/lib/built-program.py plexus-conformance plexus-conformance program <<<"$build_result")"
fixture_list="$("$harness" list)"
mapfile -t fixtures <<< "$fixture_list"
if [ -z "$fixture_list" ]; then fixtures=(); fi
if [ "${#fixtures[@]}" -eq 0 ]; then
  echo "::error::plexus-conformance list returned no fixtures"
  exit 1
fi
echo "Fixtures: ${fixtures[*]}"
failed=()
for fixture in "${fixtures[@]}"; do
  echo "==> plexus-conformance run --fixture ${fixture}"
  if ! "$harness" run --fixture "$fixture"; then
    echo "::error::conformance fixture ${fixture} failed"
    failed+=("$fixture")
  fi
done
echo "Conformance: $(( ${#fixtures[@]} - ${#failed[@]} )) of ${#fixtures[@]} fixtures passed"
if [ "${#failed[@]}" -gt 0 ]; then
  echo "::error::failed fixtures: ${failed[*]}"
  exit 1
fi
