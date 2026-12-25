#!/usr/bin/env bash
# Maintainer deployment tool; outside contributors do not need to stage binaries.
# Stage release programs for placement: write sidecars, publish a currency
# pointer, and retire the superseded pair. By default it signs target/release ad
# hoc; with --package it takes a release's signed archives without re-signing.
#
# Without --package, run scripts/release-binaries.sh first — it refuses a binary
# whose embedded commit is not HEAD, which catches a stale build-script stamp.
#
# WHY THIS IS A SCRIPT. Otherwise every step here is hand-typed identically on
# each placement. Hand-typed steps drift, and the drift is invisible: a stale
# build-script stamp, which release-binaries.sh now refuses, can reach a
# signed, sidecar-verified artifact precisely because each individual step
# looks right.
#
# WHY THE .current FILE. The placer's currency check otherwise infers which
# artifact is newest from mtime. mtime is a property of the filesystem, not a
# statement by the producer, and it survives a copy that changes nothing else.
# This file is the producer saying which bytes are meant, in a form the placer
# can verify against the artifact rather than trust.

set -euo pipefail
# Bash 3.2 can lose an unset-variable error status in EXIT; success must be explicit.
finished=0

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
STAGING="${PLEXUS_STAGING_DIR:-$HOME/.local/share/cortexkit/staging}"
cd "$REPO_ROOT"

if [ -n "$(git status --porcelain)" ]; then
  echo "refusing to stage from a dirty tree: commit or stash first" >&2
  exit 1
fi

# Marker verification is part of staging rather than a separate hand-run step,
# because doing it by hand is what left the control OPTIONAL: three of the last
# four cards from here carried markers with no control, and the peer placing them
# supplied their own. A marker reading "staged 1 / live 0" is consistent with the
# live image genuinely lacking the string AND with the instrument having failed
# on that file -- `strings` on a missing or non-Mach-O path also counts 0. The
# control is a needle known to be present in BOTH images, so a zero from it means
# the instrument is broken rather than the string is absent.
MARKERS=()
CONTROL=""
MARKER_NONE=0
MARKER_BINARY=daemon
CATALOG_DIR=""
PACKAGE=""
CHECK_DIR=""
while [ $# -gt 0 ]; do
  case "$1" in
    --catalog-dir) CATALOG_DIR="${2:?--catalog-dir needs a path}"; shift 2 ;;
    --package) PACKAGE="${2:?--package needs a folder}"; shift 2 ;;
    --help|-h)
      echo "usage: scripts/stage-binaries.sh [--package <folder>] [--catalog-dir <path>] --marker <string|none> [--control <string>] [--marker-binary daemon|admin]"
      echo "  --catalog-dir overrides PLEXUS_CATALOG_DIR in ~/.config/cortexkit/subc.jsonc"
      echo "  --package takes ck-plexus-darwin-arm64.zip and ck-plexus-admin-darwin-arm64.zip from a release folder"
      finished=1
      exit 0 ;;
    --marker)
      if [ "${2:-}" = "none" ]; then MARKER_NONE=1; else MARKERS+=("${2:?--marker needs a string}"); fi
      shift 2 ;;
    --control) CONTROL="${2:?--control needs a string}"; shift 2 ;;
    --marker-binary) MARKER_BINARY="${2:?--marker-binary needs daemon or admin}"; shift 2 ;;
    *) echo "unknown argument: $1" >&2; exit 2 ;;
  esac
done
if [ ${#MARKERS[@]} -gt 0 ] && [ -z "$CONTROL" ]; then
  echo "refusing: --marker requires --control (a needle present in BOTH images)" >&2
  echo "  without it, a marker reading 0 on the live image cannot be told apart" >&2
  echo "  from the instrument failing on that file" >&2
  exit 1
fi
if [ ${#MARKERS[@]} -eq 0 ] && [ "$MARKER_NONE" -eq 0 ]; then
  echo "refusing: pass --marker <string> --control <string>, or --marker none" >&2
  echo "  --marker none is for a change that adds no literal, where identity" >&2
  echo "  rests on the sidecar chain and LC_UUID instead" >&2
  exit 1
fi

SHA_FULL="$(git rev-parse HEAD)"
SHA="$(git rev-parse --short=7 HEAD)"
if [ "$(uname -s)" != Darwin ]; then
  echo "stage-binaries: this deployment lane requires macOS (codesign and LC_UUID)" >&2
  exit 2
fi

APP_BUNDLE_NAME="Service Connections.app"
APP_STAGE_NAME="SIGNED.plexus-app.$SHA"
PACKAGE_DIR=""
if [ -n "$PACKAGE" ]; then
  if [ ! -d "$PACKAGE" ] || [ ! -r "$PACKAGE" ] || [ ! -x "$PACKAGE" ]; then
    echo "refusing: --package $PACKAGE is not a readable directory" >&2
    exit 1
  fi
  PACKAGE_DIR="$(cd "$PACKAGE" && pwd)"
  # Verify both release checksums before unpacking so a bad download never runs or reaches staging.
  for zip_name in ck-plexus-darwin-arm64.zip ck-plexus-admin-darwin-arm64.zip; do
    if [ ! -f "$PACKAGE_DIR/$zip_name" ] || [ ! -f "$PACKAGE_DIR/$zip_name.sha256" ]; then
      echo "refusing: $PACKAGE_DIR is missing $zip_name or $zip_name.sha256" >&2
      exit 1
    fi
    if ! ( cd "$PACKAGE_DIR" && shasum -c "$zip_name.sha256" >/dev/null ); then
      echo "refusing: $zip_name does not match its checksum $zip_name.sha256" >&2
      exit 1
    fi
  done
fi

if [ -z "$PACKAGE_DIR" ]; then
  for BIN in ck-plexus ck-plexus-admin; do
    if [ ! -x "target/release/$BIN" ]; then
      echo "missing target/release/$BIN: run scripts/release-binaries.sh first" >&2
      exit 1
    fi
  done
  # Read the declared build identity, not a substring which also matches -dirty.
  if ! bash "$REPO_ROOT/scripts/lib/verify-build-commit.sh" target/release/ck-plexus "$SHA_FULL"; then
    echo "target/release/ck-plexus does not carry HEAD $SHA_FULL" >&2
    echo "rebuild with scripts/release-binaries.sh (it refuses this case by name)" >&2
    exit 1
  fi
fi

# Check the candidate, not the running daemon: their manifest schemas can differ.
if [ -z "$CATALOG_DIR" ]; then
  if ! CATALOG_DIR="$(python3 - "$HOME/.config/cortexkit/subc.jsonc" <<'PY'
import json, re, sys
try:
    with open(sys.argv[1]) as stream:
        source = stream.read()
    # Preserve quoted strings while removing JSONC comments and trailing commas.
    token = r'"(?:\\.|[^"\\])*"'
    source = re.sub(token + r'|//[^\n]*|/\*[\s\S]*?\*/',
                    lambda m: m[0] if m[0].startswith('"') else ' ', source)
    source = re.sub(token + r'|,\s*(?=[}\]])',
                    lambda m: m[0] if m[0].startswith('"') else '', source)
    directory = json.loads(source)['modules']['plexus']['env']['PLEXUS_CATALOG_DIR']
    if not isinstance(directory, str) or not directory:
        raise ValueError('PLEXUS_CATALOG_DIR is not a nonempty path')
    print(directory)
except (OSError, ValueError, KeyError, TypeError) as error:
    print(error, file=sys.stderr)
    sys.exit(1)
PY
)"; then
    echo "refusing: cannot check the deployed catalog; configure PLEXUS_CATALOG_DIR or pass --catalog-dir <path>" >&2
    exit 1
  fi
fi
if [ ! -d "$CATALOG_DIR" ] || [ ! -r "$CATALOG_DIR" ] || [ ! -x "$CATALOG_DIR" ]; then
  echo "refusing: cannot check the deployed catalog: $CATALOG_DIR is not a readable directory" >&2
  exit 1
fi
# A signature without hardened runtime runs fine while letting a same-user debugger attach.
# Fail closed on an unreadable signature: the entitlement check is an absence check.
require_hardened() {
  local path="$1" described flags entitlements
  if ! described="$(codesign -dv "$path" 2>&1)"; then
    echo "refusing: cannot read the signature of $path" >&2
    printf '%s\n' "$described" >&2
    exit 1
  fi
  flags="$(printf '%s\n' "$described" | sed -n 's/.*flags=0x[0-9a-fA-F]*(\([^)]*\)).*/\1/p')"
  if [ -z "$flags" ]; then
    echo "refusing: no signature flags found for $path; the check could not run" >&2
    printf '%s\n' "$described" >&2
    exit 1
  fi
  case ",$flags," in
    *,runtime,*) ;;
    *) echo "refusing: $path is not signed with hardened runtime (flags: $flags)" >&2
       echo "  a debugger could attach to it and read the module's launch nonce" >&2
       exit 1 ;;
  esac
  if ! entitlements="$(codesign -d --entitlements - "$path" 2>/dev/null)"; then
    echo "refusing: cannot read the entitlements of $path" >&2
    exit 1
  fi
  case "$entitlements" in
    *get-task-allow*)
      echo "refusing: $path carries get-task-allow, which lets a debugger attach" >&2
      exit 1 ;;
  esac
  printf '==> hardened    %-18s flags=%s\n' "$(basename "$path")" "$flags"
}

run_catalog_check() {
  local binary="$1" output
  if ! output="$("$binary" --check-catalog "$CATALOG_DIR" 2>&1)"; then
    echo "refusing: ck-plexus cannot check the deployed catalog: $CATALOG_DIR" >&2
    printf '%s\n' "$output" >&2
    exit 1
  fi
  printf '%s\n' "$output"
}

cleanup_catalog_check() {
  local status=$?
  local cleanup_status=0
  rm -rf "$CHECK_DIR" || cleanup_status=$?
  if [ "$status" -eq 0 ]; then status=$cleanup_status; fi
  if [ "$status" -eq 0 ] && [ "$finished" -ne 1 ]; then status=1; fi
  exit "$status"
}

cleanup_candidate() {
  local status=$?
  local cleanup_status=0
  rm -rf "$STAGING" || cleanup_status=$?
  if [ -n "$CHECK_DIR" ]; then rm -rf "$CHECK_DIR" || cleanup_status=$?; fi
  if [ -n "$PUBLISH_LOCK" ]; then rmdir "$PUBLISH_LOCK" || cleanup_status=$?; fi
  if [ "$status" -eq 0 ]; then status=$cleanup_status; fi
  if [ "$status" -eq 0 ] && [ "$finished" -ne 1 ]; then status=1; fi
  exit "$status"
}

# A plain binary in target/ may sit on an external volume that macOS prompts about on first
# start. A ckdev- copy on the internal temp volume avoids that prompt and never looks like
# the live daemon in process listings.
if [ -z "$PACKAGE_DIR" ]; then
  source "$REPO_ROOT/scripts/lib/private-copy.sh"
  CHECK_DIR="$(private_executable_copy target/release/ck-plexus)" || {
    echo "refusing: cannot prepare a private catalog-check copy" >&2
    exit 1
  }
  trap cleanup_catalog_check EXIT
  run_catalog_check "$CHECK_DIR/ckdev-plexus"
fi

mkdir -p "$STAGING"
echo "==> staging $SHA into $STAGING"
STAGING_ROOT="$STAGING"
STAGING="$(mktemp -d "$STAGING_ROOT/.candidate.XXXXXX")"
PUBLISH_LOCK=""
trap cleanup_candidate EXIT

if [ -z "$PACKAGE_DIR" ]; then
  for BIN in ck-plexus ck-plexus-admin; do
    DEST="$STAGING/SIGNED.$BIN.$SHA"
    cp "target/release/$BIN" "$DEST"
    # Pin the identifier to the deployed name so the sha in the staging path does
    # not change it, and add hardened runtime with no entitlements so a same-user
    # process cannot attach a debugger to read the launch nonce.
    codesign --force --sign - -o runtime --identifier "$BIN" "$DEST"
    ( cd "$STAGING" && shasum -a 256 "SIGNED.$BIN.$SHA" > "SIGNED.$BIN.$SHA.sha256" )
    ( cd "$STAGING" && shasum -c "SIGNED.$BIN.$SHA.sha256" >/dev/null )
    UUID="$(dwarfdump --uuid "$DEST" | awk '{print $2}')"
    DIGEST="$(cut -d' ' -f1 "$STAGING/SIGNED.$BIN.$SHA.sha256")"
    printf '    %-18s LC_UUID=%s\n' "$BIN" "$UUID"
    printf '    %-18s sha256=%s\n' "" "$DIGEST"
  done
  for BIN in ck-plexus ck-plexus-admin; do
    require_hardened "$STAGING/SIGNED.$BIN.$SHA"
  done
  STAGED_DAEMON_PROGRAM="$STAGING/SIGNED.ck-plexus.$SHA"
else
  for zip_name in ck-plexus-darwin-arm64.zip ck-plexus-admin-darwin-arm64.zip; do
    if ! ditto -x -k "$PACKAGE_DIR/$zip_name" "$STAGING"; then
      echo "refusing: could not unpack $zip_name" >&2
      exit 1
    fi
  done
  UNPACKED_APP="$STAGING/$APP_BUNDLE_NAME"
  if [ ! -d "$UNPACKED_APP" ] || [ ! -f "$UNPACKED_APP/Contents/MacOS/ck-plexus" ] || [ ! -x "$UNPACKED_APP/Contents/MacOS/ck-plexus" ]; then
    echo "refusing: ck-plexus-darwin-arm64.zip lacks executable $APP_BUNDLE_NAME/Contents/MacOS/ck-plexus" >&2
    exit 1
  fi
  if [ ! -f "$STAGING/ck-plexus-admin" ] || [ ! -x "$STAGING/ck-plexus-admin" ]; then
    echo "refusing: ck-plexus-admin-darwin-arm64.zip lacks executable ck-plexus-admin" >&2
    exit 1
  fi
  # Move whole programs on the same volume; never take ck-plexus out of its bundle.
  mkdir "$STAGING/$APP_STAGE_NAME"
  APP_BUNDLE="$STAGING/$APP_STAGE_NAME/$APP_BUNDLE_NAME"
  APP_PROGRAM="$APP_BUNDLE/Contents/MacOS/ck-plexus"
  ADMIN_PROGRAM="$STAGING/SIGNED.ck-plexus-admin.$SHA"
  mv "$UNPACKED_APP" "$APP_BUNDLE"
  mv "$STAGING/ck-plexus-admin" "$ADMIN_PROGRAM"

  # Re-signing would replace the Developer ID signature and Apple's ticket, so only verify.
  if ! codesign --verify --deep --strict "$APP_BUNDLE"; then
    echo "refusing: $APP_BUNDLE_NAME signature does not verify" >&2
    exit 1
  fi
  if ! STAPLE_OUT="$(xcrun stapler validate "$APP_BUNDLE" 2>&1)"; then
    echo "refusing: $APP_BUNDLE_NAME does not carry a valid notarization ticket" >&2
    printf '%s\n' "$STAPLE_OUT" >&2
    exit 1
  fi
  if ! codesign --verify --strict --check-notarization "$ADMIN_PROGRAM"; then
    echo "refusing: ck-plexus-admin signature or notarization does not verify" >&2
    exit 1
  fi
  require_hardened "$APP_BUNDLE"
  require_hardened "$ADMIN_PROGRAM"

  ( cd "$STAGING/$APP_STAGE_NAME" && shasum -a 256 "$APP_BUNDLE_NAME/Contents/MacOS/ck-plexus" > "$APP_BUNDLE_NAME.sha256" )
  ( cd "$STAGING/$APP_STAGE_NAME" && shasum -c "$APP_BUNDLE_NAME.sha256" >/dev/null )
  ( cd "$STAGING" && shasum -a 256 "SIGNED.ck-plexus-admin.$SHA" > "SIGNED.ck-plexus-admin.$SHA.sha256" )
  ( cd "$STAGING" && shasum -c "SIGNED.ck-plexus-admin.$SHA.sha256" >/dev/null )
  APP_UUID="$(dwarfdump --uuid "$APP_PROGRAM" | awk '{print $2}')"
  ADMIN_UUID="$(dwarfdump --uuid "$ADMIN_PROGRAM" | awk '{print $2}')"
  printf '    %-18s LC_UUID=%s\n' "ck-plexus" "$APP_UUID"
  printf '    %-18s LC_UUID=%s\n' "ck-plexus-admin" "$ADMIN_UUID"

  # verify-build-commit.sh copies its argument out of the app before running it,
  # which macOS kills; read --version where the program stands in the bundle.
  if ! VERSION_OUT="$("$APP_PROGRAM" --version 2>&1)"; then
    echo "refusing: cannot run $APP_PROGRAM --version inside its app" >&2
    printf '%s\n' "$VERSION_OUT" >&2
    exit 1
  fi
  if ! python3 -c '
import re, sys
match = re.fullmatch(r"ck-plexus(?:-admin)? \S+ \(commit ([0-9a-f]{40}(?:-dirty)?), lock [0-9a-f]+\)", sys.argv[1])
if not match or match[1] != sys.argv[2]:
    print("refusing: binary must report the exact clean HEAD commit " + sys.argv[2], file=sys.stderr)
    sys.exit(1)
' "$VERSION_OUT" "$SHA_FULL"; then
    echo "refusing: $APP_BUNDLE_NAME program does not carry HEAD $SHA_FULL" >&2
    exit 1
  fi
  run_catalog_check "$APP_PROGRAM"
  STAGED_DAEMON_PROGRAM="$APP_PROGRAM"
fi

# Flags permit execution under hardened runtime but don't prove guests run under it;
# run one guest through the staged daemon with no supervisor environment to prove that.
# The admin binary runs no guests, so it has no smoke run.
if ! SMOKE="$(env -i "$STAGED_DAEMON_PROGRAM" --smoke-probe 2>&1)"; then
  echo "refusing: the staged ck-plexus cannot run a probe guest" >&2
  echo "  (no output usually means the kernel killed it)" >&2
  printf '%s\n' "$SMOKE" >&2
  exit 1
fi
printf '==> %s\n' "$SMOKE"

# Marker verification must finish before the pointer is published or predecessors are
# retired, so a refused marker cannot leave a bad pointer or delete the rollback pair.
# Candidate markers for THIS pair, derived rather than remembered.
#
# The live binary carries its own build commit, so the diff between it and HEAD
# is exactly the set of literals that can discriminate. Reading the commit needs
# care: the image holds several 40-hex strings and the FIRST is a sibling's
# provenance stamp, not ours -- taking `head -1` yields a sha that is not in this
# repo at all. The discriminator is which candidate git resolves HERE.
suggest_markers() {
  local live_sha=""
  # Literals are PACKED, so a sha has no word boundary and a fixed 40-char
  # window lands off by however many characters the neighbour contributed:
  # extracting 40 chars here yielded `0` plus the first 39 of the real sha, a
  # string that resolves nowhere. So take each maximal hex run and slide a
  # window across it, testing every offset against this repo.
  live_sha="$(python3 "$REPO_ROOT/scripts/lib/embedded-commit.py" "$LIVE_DAEMON" "$REPO_ROOT" 40)"
  if [ -z "$live_sha" ]; then
    echo "  (cannot name candidates: no sha in the running image resolves here)" >&2
    return 0
  fi
  echo "  candidate markers, from git diff $(echo "$live_sha" | cut -c1-12)..HEAD:" >&2
  git diff "$live_sha..HEAD" -- 'crates/*/src/*.rs' \
    | grep -E '^\+' | grep -oE '"[a-z][a-z0-9 _:=-]{18,60}"' \
    | tr -d '"' | sort -u | head -5 | sed 's/^/    /' >&2
}

# Default to the daemon pair; --marker-binary admin is for a change that moved only admin.
case "$MARKER_BINARY" in
  daemon)
    LIVE_DAEMON="${PLEXUS_LIVE_BIN:-$HOME/.local/share/cortexkit/bin/ck-plexus}"
    STAGED_DAEMON="$STAGED_DAEMON_PROGRAM"
    ;;
  admin)
    LIVE_DAEMON="${PLEXUS_LIVE_ADMIN_BIN:-$HOME/.local/share/cortexkit/bin/ck-plexus-admin}"
    STAGED_DAEMON="$STAGING/SIGNED.ck-plexus-admin.$SHA"
    ;;
  *)
    echo "refusing: --marker-binary must be daemon or admin, got '$MARKER_BINARY'" >&2
    exit 1
    ;;
esac
if [ "$MARKER_NONE" -eq 1 ]; then
  echo "==> marker: none declared; identity rests on the sidecar chain and LC_UUID"
elif [ ! -f "$LIVE_DAEMON" ]; then
  echo "refusing: no live image at $LIVE_DAEMON to compare against" >&2
  exit 1
else
  # A present control proves the instrument read SOMETHING, not that it read a
  # binary: a text file containing the control word satisfies it and every
  # marker below then reports a confident, meaningless verdict. Found by testing
  # this check against a plain text file, which passed. So check the file KIND
  # first -- that is the precondition the control was standing in for.
  for f in "$STAGED_DAEMON" "$LIVE_DAEMON"; do
    kind="$(file -b "$f" 2>/dev/null || true)"
    case "$kind" in
      *Mach-O*) ;;
      *) echo "refusing: $f is not a Mach-O image (file says: ${kind:-unreadable})" >&2
         echo "  strings on a non-binary still produces counts, so a marker read" >&2
         echo "  against it would be confident and meaningless" >&2
         exit 1 ;;
    esac
  done

  # The control runs on BOTH files: if it reads 0 anywhere, every marker count
  # below is meaningless and the run must stop rather than report.
  # `--` ends grep's options: a marker such as `--carrier <principal>` was read
  # as a flag, grep failed, `|| true` swallowed it, and the empty count printed
  # as "equal on both". Any count that is not a number is refused by name below.
  count_in() { strings "$1" | grep -cF -- "$2" || true; }
  require_count() {
    case "$1" in
      ''|*[!0-9]*) echo "refusing: counting '$2' produced no number ('$1'); the instrument failed, so no verdict" >&2; exit 1 ;;
    esac
  }
  c_staged="$(count_in "$STAGED_DAEMON" "$CONTROL")"
  c_live="$(count_in "$LIVE_DAEMON" "$CONTROL")"
  require_count "$c_staged" "$CONTROL"; require_count "$c_live" "$CONTROL"
  printf '==> control %-38s staged=%s live=%s\n' "$CONTROL" "$c_staged" "$c_live"
  if [ "$c_staged" -eq 0 ] || [ "$c_live" -eq 0 ]; then
    echo "refusing: the control is absent from at least one image, so the" >&2
    echo "  instrument cannot see that file and no marker count can be trusted" >&2
    exit 1
  fi
  fail=0
  for m in "${MARKERS[@]}"; do
    m_staged="$(count_in "$STAGED_DAEMON" "$m")"
    m_live="$(count_in "$LIVE_DAEMON" "$m")"
    require_count "$m_staged" "$m"; require_count "$m_live" "$m"
    if [ "$m_staged" != "$m_live" ]; then verdict="DISCRIMINATES"; else verdict="NO -- equal on both"; fi
    printf '==> marker  %-38s staged=%s live=%s  %s\n' "$m" "$m_staged" "$m_live" "$verdict"
    [ "$verdict" = "DISCRIMINATES" ] || fail=1
  done
  if [ "$fail" -ne 0 ]; then
    # A refused marker leaves the operator guessing, and guessing is how a
    # marker string gets INVENTED rather than read -- which happened here: a
    # plausible message that existed in no binary, refused 0/0. So name the
    # candidates instead, drawn from THIS build's diff against the running
    # image, because a feature list is a list of things true of the running
    # image too.
    suggest_markers
    echo "refusing: a marker that reads the same on both images is not a marker" >&2
    exit 1
  fi
fi

cleanup_published() {
  local status=$?
  local cleanup_status=0
  if [ -n "$CHECK_DIR" ]; then rm -rf "$CHECK_DIR" || cleanup_status=$?; fi
  rmdir "$PUBLISH_LOCK" || cleanup_status=$?
  if [ "$status" -eq 0 ]; then status=$cleanup_status; fi
  if [ "$status" -eq 0 ] && [ "$finished" -ne 1 ]; then status=1; fi
  exit "$status"
}

# The only publishing side effects: called once, after every check that can refuse.
publish_staging() {
  local stamp bin old name stage_path retired=0
  PUBLISH_LOCK="$STAGING_ROOT/.publish.lock"
  if ! mkdir "$PUBLISH_LOCK"; then
    PUBLISH_LOCK=""
    echo "refusing: another staging publisher holds the publication lock" >&2
    exit 1
  fi
  # A commit is staged at most once, whichever of the two daemon layouts holds it.
  for name in "SIGNED.ck-plexus.$SHA" "$APP_STAGE_NAME" "SIGNED.ck-plexus-admin.$SHA"; do
    if [ -e "$STAGING_ROOT/$name" ] || [ -L "$STAGING_ROOT/$name" ]; then
      echo "refusing: immutable staging artifact already exists at $STAGING_ROOT/$name" >&2
      exit 1
    fi
  done
  if [ -n "$PACKAGE_DIR" ]; then
    mv "$STAGING/$APP_STAGE_NAME" "$STAGING_ROOT/"
    mv "$STAGING/SIGNED.ck-plexus-admin.$SHA" "$STAGING_ROOT/"
    mv "$STAGING/SIGNED.ck-plexus-admin.$SHA.sha256" "$STAGING_ROOT/"
  else
    for bin in ck-plexus ck-plexus-admin; do
      mv "$STAGING/SIGNED.$bin.$SHA" "$STAGING_ROOT/"
      mv "$STAGING/SIGNED.$bin.$SHA.sha256" "$STAGING_ROOT/"
    done
  fi
  # Remove leftover unpacked files (such as admin notices) still in the candidate dir.
  rm -rf "$STAGING"
  STAGING="$STAGING_ROOT"
  # The candidate directory is gone; cleanup must never delete the staging root.
  trap cleanup_published EXIT
  stamp="$(date -u '+%Y-%m-%dT%H:%M:%SZ')"
  # Root-level key=value declarations name the current artifact. `stage=` names the
  # app for package staging or the flat file for plain staging; the placer accepts
  # either. Write via temp file and rename so readers never see half a path.
  for bin in ck-plexus ck-plexus-admin; do
    if [ "$bin" = ck-plexus ] && [ -n "$PACKAGE_DIR" ]; then
      stage_path="$STAGING/$APP_STAGE_NAME/$APP_BUNDLE_NAME"
    else
      stage_path="$STAGING/SIGNED.$bin.$SHA"
    fi
    {
      printf 'stage=%s\n' "$stage_path"
      printf 'revision=%s\n' "$SHA_FULL"
      printf 'declared_at=%s\n' "$stamp"
    } > "$STAGING/.$bin.current.tmp.$$"
    mv -f "$STAGING/.$bin.current.tmp.$$" "$STAGING/$bin.current"
  done
  echo "==> currency declared at $stamp (root form, revision ${SHA_FULL})"

  # Retire only superseded SIGNED artifacts this script produces: plain files or
  # whole app stage folders. Currency files never match these globs, and the
  # explicit case check refuses if a future rename ever brings one inside.
  for old in "$STAGING"/SIGNED.ck-plexus.* "$STAGING"/SIGNED.plexus-app.* "$STAGING"/SIGNED.ck-plexus-admin.*; do
    [ -e "$old" ] || [ -L "$old" ] || continue
    case "$old" in
      *.$SHA|*.$SHA.sha256) continue ;;
      *.current|*.current.tmp.*)
        echo "refusing: the retirement glob now reaches a currency declaration" >&2
        echo "  ($old) -- it would be deleted by the run that publishes it" >&2
        exit 1 ;;
    esac
    rm -rf "$old"
    retired=$((retired + 1))
  done
  echo "==> retired $retired superseded staging artifact(s)"

  # Losing a root declaration makes the placer fall back to mtime (INFERRED) and
  # place anyway, so prove both declarations survived retirement.
  for bin in ck-plexus ck-plexus-admin; do
    if [ ! -s "$STAGING/$bin.current" ]; then
      echo "refusing: $bin.current is missing or empty after publication" >&2
      echo "  the placer falls back to mtime when it finds no declaration, and" >&2
      echo "  says INFERRED rather than failing -- so this must stop here" >&2
      exit 1
    fi
  done
}

publish_staging

echo "==> staged pair and pointers:"
ls -1 "$STAGING" | grep -E "^(SIGNED\.ck-plexus(-admin)?\.$SHA(\.sha256)?|SIGNED\.plexus-app\.$SHA|ck-plexus(-admin)?\.current)$" | sed 's/^/    /'
finished=1
