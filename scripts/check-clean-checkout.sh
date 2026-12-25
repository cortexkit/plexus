#!/usr/bin/env bash
# CI runs this after its checks: they must leave the commit they checked alone.
# A test that rewrites a tracked file, or drops one that git doesn't ignore,
# would otherwise pass here and make every checkout dirty that runs it.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."
head="$(git rev-parse HEAD)"
if [ "$head" != "${GITHUB_SHA:-$head}" ]; then
  echo "refusing: the checkout is at $head, not at the checked commit $GITHUB_SHA" >&2
  exit 1
fi
changed="$(git status --porcelain --untracked-files=normal)"
if [ -n "$changed" ]; then
  echo "refusing: the checks changed files of the checkout:" >&2
  printf '%s\n' "$changed" >&2
  git diff --stat >&2
  exit 1
fi
echo "the checks left $head unchanged"
