#!/usr/bin/env bash
# Select the hosted runner's Python without relying on one platform's command name.
set -euo pipefail

script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
if command -v python3 >/dev/null 2>&1; then
  python=python3
elif command -v python >/dev/null 2>&1; then
  python=python
elif command -v py >/dev/null 2>&1; then
  python='py -3'
else
  echo "ci-test-shard: Python 3 is required to enumerate Cargo test targets" >&2
  exit 2
fi
# Word splitting is intentional only for the py launcher's fixed '-3' argument.
# shellcheck disable=SC2086
exec $python "$script_dir/ci_test_shard.py" "$@"
