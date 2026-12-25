#!/usr/bin/env bash
# CI runs this at the end of a test job, just before the job saves its cache.
#
# Our own crates are compiled again on every commit, so only the dependencies
# are worth keeping. GitHub keeps 10 GB of caches for the whole repository, and
# ten jobs share them.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."

cargo clean --locked --workspace

# A cache made with an older Cargo.lock is continued, so versions that nobody
# uses any more pile up in it. Past this size the next train starts from nothing.
# The dependencies of all our crates take about 2300 MiB on Linux.
target="${CARGO_TARGET_DIR:-target}"
limit_mib="${CACHE_LIMIT_MIB:-4096}"
size_mib="$(du -sk "$target" | awk '{print int($1 / 1024)}')"
echo "$target holds $size_mib MiB without our own crates (limit $limit_mib MiB)"
if [ "$size_mib" -gt "$limit_mib" ]; then
  echo "over the limit: dropping it, so that the next cache starts from nothing"
  rm -rf "$target"
  mkdir "$target"
fi
