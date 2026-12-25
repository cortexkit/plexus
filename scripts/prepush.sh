#!/usr/bin/env bash
# Checks to run on this computer before a push.
#
#   --fast   The quick check: about a minute, compiles nothing. Every push needs
#            its pass for the exact commit, except a push to main and a tag on
#            main. scripts/train-push.sh runs it when the pass is missing.
#   (none)   The quick check, then everything CI runs on Linux, on the build
#            server. No push needs it: it's for knowing before a train. Its pass
#            counts wherever a quick one is asked for.
#   --full   What the build server runs for the line above. Records no pass.
#   --require-pass COMMIT   Say whether COMMIT has a pass from the last 24 hours.
#
# Neither pass moves main: only green CI on the exact commit does.
set -Eeuo pipefail
repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$repo_root"

require_pass() {
  python3 - "$1" <<'PY'
import json, pathlib, subprocess, sys, time

def git(*args):
    return subprocess.check_output(["git", *args], text=True).strip()

try:
    sha = git("rev-parse", "--verify", sys.argv[1] + "^{commit}")
    receipt = pathlib.Path(git("rev-parse", "--git-common-dir")) / "plexus-prepush" / (sha + ".json")
    data = json.loads(receipt.read_text())
    age = time.time() - data["passed_at"]
    if data["sha"] != sha or data["tree"] != git("rev-parse", sha + "^{tree}") or not 0 <= age <= 86400:
        raise ValueError("receipt does not match the commit or freshness window")
except (OSError, ValueError, KeyError, TypeError, subprocess.CalledProcessError):
    sys.exit("prepush: no PASS in the last 24 hours for this commit; check out the commit to push and run scripts/prepush.sh --fast")
print("prepush: recent PASS verified for " + sha)
PY
}

mode="${1:-}"
case "$mode" in
  --require-pass)
    [ "$#" -eq 2 ] || { echo "usage: scripts/prepush.sh --require-pass COMMIT" >&2; exit 2; }
    require_pass "$2"
    exit ;;
  --fast|--full) [ "$#" -eq 1 ] || exit 2 ;;
  '') [ "$#" -eq 0 ] || exit 2 ;;
  *) echo "usage: scripts/prepush.sh [--fast|--full|--require-pass COMMIT]" >&2; exit 2 ;;
esac

sha="$(git rev-parse HEAD)"
step="clean committed source"
trap 'echo "FAIL prepush${mode/--/-}: $sha ($step)" >&2' ERR
if [ -n "$(git status --porcelain --untracked-files=normal)" ]; then
  echo "Commit all intended changes before running the check; a PASS must name the tested commit." >&2
  false
fi

# Shared by all worktrees: the receipt names a commit, and it is often pushed from
# another worktree than the one that tested it.
receipt="$(git rev-parse --git-common-dir)/plexus-prepush/$sha.json"
forget_pass() { rm -f "$receipt"; }
record_pass() {
  mkdir -p "$(dirname "$receipt")"
  python3 - "$receipt" "$sha" <<'PY'
import json, pathlib, subprocess, sys, time
path = pathlib.Path(sys.argv[1])
data = {"sha": sys.argv[2], "tree": subprocess.check_output(
    ["git", "rev-parse", sys.argv[2] + "^{tree}"], text=True).strip(), "passed_at": time.time()}
temporary = path.with_suffix(".partial")
temporary.write_text(json.dumps(data) + "\n")
temporary.replace(path)
PY
}

case "$mode" in
  --fast)
    # A failed retry must not leave an older pass that still allows a push.
    forget_pass
    step="fast local preflight (no compilation)"
    echo "==> $step"
    step="fail-closed shell EXIT traps"
    python3 scripts/check-exit-traps.py
    step="handwritten Rust source line ceilings"
    python3 scripts/check-rust-source-lines.py
    step="fast local preflight (no compilation)"
    bash scripts/rust-test-gate.sh --fast ;;
  --full)
    step="full Linux CI parity gate (failing substep is printed above)"
    bash scripts/rust-test-gate.sh --ci ;;
  '')
    step="fast local preflight"
    bash scripts/prepush.sh --fast
    # The quick check has just recorded its own pass. When the build server then
    # finds a fault, no pass may remain.
    forget_pass
    step="Linux CI parity gate (8 vCPUs; failing substep is printed above)"
    # The default queue wait is 30 minutes. A refused job loses its place, and
    # the queue serves the oldest job first, so wait as long as the job may run.
    # 12 GiB is twice what the gate has used; a larger request waits longer.
    ck motor run --platform linux --vcpus 8 --memory 12 --net --timeout 3600 --queue-wait 7200 \
      --env CARGO_PROFILE_DEV_DEBUG=0 --env CARGO_PROFILE_TEST_DEBUG=0 \
      --env CARGO_INCREMENTAL=0 -- bash scripts/prepush.sh --full ;;
esac

step="source unchanged during gate"
[ "$(git rev-parse HEAD)" = "$sha" ]
[ -z "$(git status --porcelain --untracked-files=normal)" ]
case "$mode" in
  --fast)
    record_pass
    echo "PASS prepush-fast: $sha (local; no compilation; valid 24h)" ;;
  --full) echo "PASS prepush-full: $sha (Linux CI parity)" ;;
  '')
    record_pass
    echo "PASS prepush: $sha (fast local + full Linux CI parity; valid 24h)" ;;
esac
