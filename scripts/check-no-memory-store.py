#!/usr/bin/env python3
"""Prefer disk-backed tests; allow only reviewed uses of raw in-memory paths."""

from pathlib import Path
import re
import sys
import tempfile

ROOT = Path(__file__).resolve().parent.parent
LITERAL = '":memory:"'
ALLOWED_LINES = {
    # These comparisons interpret descriptors rather than opening stores.
    "crates/plexus-core/src/storage.rs": re.compile(
        r'^\s*StorageBackend::Sqlite \{ path \} if path != ":memory:" => \{\s*$'
    ),
    "crates/plexus-module/src/engram_catalog.rs": re.compile(
        r'^\s*if path == ":memory:" \{\s*$'
    ),
    # Conformance stubs use disposable private databases. cortexkit-store 0.5.0
    # uses an in-process lease for them, leaving no lease file in the cwd.
    "crates/plexus-conformance/src/runner.rs": re.compile(
        r'^\s*None => ":memory:"\.to_owned\(\),\s*$'
    ),
}


def violations(root, allowed):
    hits = []
    for path in sorted(root.rglob("*.rs")):
        relative = path.relative_to(ROOT).as_posix()
        for number, line in enumerate(path.read_text().splitlines(), 1):
            if LITERAL in line and not (
                relative in allowed and allowed[relative].fullmatch(line)
            ):
                hits.append(f"{relative}:{number}: {line.strip()}")
    return hits


def main():
    scratch = ROOT / "target" / "scratch"
    scratch.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="memory-gate-", dir=scratch) as control:
        Path(control, "control.rs").write_text('let path = ":memory:";\n')
        if len(violations(Path(control), {})) != 1:
            sys.exit("refusing: in-memory store search missed its planted control")
    hits = violations(ROOT / "crates", ALLOWED_LINES)
    if hits:
        print('refusing: raw ":memory:" store path under crates/', file=sys.stderr)
        print("Use test_scratch::store_path() unless a specific in-memory use was reviewed.", file=sys.stderr)
        print("\n".join(hits), file=sys.stderr)
        return 1
    print("in-memory store path check passed (planted control detected)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
