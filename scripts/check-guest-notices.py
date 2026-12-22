#!/usr/bin/env python3
"""Check that release notices cover the embedded guest's locked Rust crates."""

import argparse
import json
from pathlib import Path
import re
import subprocess


REPO = Path(__file__).resolve().parents[1]
GUEST = "crates/plexus-probe/guest"
PREFIX = "probe guest crate: "
ROOT = ("plexus-probe-guest", "0.1.0")

# Cargo.lock includes host-side builds and proc macros, and cannot distinguish
# those from linked crates. The fast check needs no Cargo cache or WASI target,
# so it subtracts this reviewed set of exact host-only packages from the lock.
# Guest CI verifies the result against Cargo's target graph (see --resolved).
HOST_ONLY = {
    ("cc", "1.4.3"),
    ("convert_case", "0.11.0"),
    ("find-msvc-tools", "0.1.11"),
    ("fnv", "1.0.7"),
    ("ident_case", "1.0.1"),
    ("indexmap", "2.14.0"),
    ("proc-macro-crate", "3.5.0"),
    ("proc-macro2", "1.0.107"),
    ("quote", "1.0.47"),
    ("relative-path", "2.0.1"),
    ("rquickjs-macro", "0.12.2"),
    ("serde_derive", "1.0.229"),
    ("shlex", "2.0.1"),
    ("syn", "2.0.119"),
    ("syn", "3.0.3"),
    ("toml_datetime", "1.1.1+spec-1.1.0"),
    ("toml_edit", "0.25.13+spec-1.1.0"),
    ("toml_parser", "1.1.3+spec-1.1.0"),
    ("unicode-ident", "1.0.24"),
    ("unicode-segmentation", "1.13.3"),
    ("winnow", "1.0.4"),
}


def locked_runtime_packages(lock):
    # Cargo emits each package in a [[package]] table with double-quoted name
    # and version. Read only those fields so the check also runs on Python 3.9.
    packages = set()
    for table in re.split(r"(?m)^\[\[package\]\]\s*$", lock)[1:]:
        fields = dict(re.findall(r'^([a-z]+) = "([^"\n]+)"$', table, re.M))
        if not {"name", "version"} <= fields.keys():
            raise ValueError("could not read a name and version from guest Cargo.lock")
        packages.add((fields["name"], fields["version"]))
    stale = (HOST_ONLY | {ROOT}) - packages
    if stale:
        raise ValueError(f"review guest Cargo.lock and update the package exclusions: {labels(stale)}")
    return packages - HOST_ONLY - {ROOT}


def resolved_runtime_packages():
    output = subprocess.check_output([
        "cargo", "tree", "--locked", "--target", "wasm32-wasip1", "--edges", "normal,no-proc-macro",
        "--prefix", "none", "--format", "{p}", "--color", "never",
    ], cwd=REPO / GUEST, text=True)
    packages = set()
    for line in output.splitlines():
        name, version, *_ = line.split()
        packages.add((name, version.removeprefix("v")))
    if ROOT not in packages:
        raise ValueError("Cargo's guest tree did not include the guest root package")
    return packages - {ROOT}


def labels(packages):
    return ", ".join(f"{name} {version}" for name, version in sorted(packages))


def check_packages(expected, actual, label):
    missing, extra = expected - actual, actual - expected
    if missing or extra:
        details = []
        if missing:
            details.append(f"missing: {labels(missing)}")
        if extra:
            details.append(f"unexpected: {labels(extra)}")
        raise ValueError(f"{label}: {'; '.join(details)}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--resolved", action="store_true", help="also resolve the WASI target graph with Cargo")
    options = parser.parse_args()
    try:
        lock = (REPO / GUEST / "Cargo.lock").read_text(encoding="utf-8")
        expected = locked_runtime_packages(lock)
        components = json.loads((REPO / "licenses/components.json").read_text(encoding="utf-8"))
        listed = [(c["name"][len(PREFIX):], c["version"]) for c in components if c["name"].startswith(PREFIX)]
        if len(set(listed)) != len(listed):
            raise ValueError("licenses/components.json has duplicate probe guest crate entries")
        check_packages(expected, set(listed), "licenses/components.json does not match guest Cargo.lock")
        if options.resolved:
            check_packages(resolved_runtime_packages(), expected, "guest lock exclusions do not match Cargo's WASI graph")
    except (OSError, ValueError, KeyError, TypeError, subprocess.CalledProcessError) as error:
        parser.exit(1, f"guest notices: {error}\n")
    detail = " against Cargo's WASI graph" if options.resolved else ""
    print(f"Verified notices for {len(expected)} locked probe guest crates{detail}")


if __name__ == "__main__":
    main()
