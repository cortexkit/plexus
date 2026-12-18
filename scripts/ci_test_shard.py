#!/usr/bin/env python3
"""Run a disjoint Cargo test shard without hand-maintained integration-target lists."""

import argparse
import json
import shlex
import subprocess
import sys

SHARDED_PACKAGES = ("plexus-core", "plexus-module")


def load_metadata():
    result = subprocess.run(
        ["cargo", "metadata", "--locked", "--no-deps", "--format-version", "1"],
        check=True,
        capture_output=True,
        text=True,
    )
    return json.loads(result.stdout)


def non_library_selectors(package):
    """Select every non-library test target Cargo's workspace default selects."""
    selectors = []
    for target in package["targets"]:
        kinds = set(target["kind"])
        if "test" in kinds and target["test"]:
            selectors.extend(("--test", target["name"]))
        elif "bin" in kinds and target["test"]:
            selectors.extend(("--bin", target["name"]))
        elif "example" in kinds and target["test"]:
            # Explicit --example selection runs a harness even when the manifest
            # says test=false. Only test=true examples belong in the test command;
            # the separate cargo build below preserves compile-only coverage for
            # every example without adding tests the workspace default never ran.
            selectors.extend(("--example", target["name"]))
    return selectors


def commands_for(shard, metadata=None):
    unit = {
        "core-lib": ["-p", "plexus-core", "--lib"],
        "module-lib": ["-p", "plexus-module", "--lib"],
    }
    if shard in unit:
        return [["cargo", "test", "--locked", *unit[shard], "--no-fail-fast"]]
    if shard == "workspace":
        # Release keeps its original single native Windows gate.
        return [["cargo", "test", "--locked", "--workspace", "--no-fail-fast"]]
    if shard != "workspace-rest":
        raise ValueError(f"unknown test shard: {shard}")

    metadata = metadata or load_metadata()
    packages = {package["name"]: package for package in metadata["packages"]}
    selectors = []
    for name in SHARDED_PACKAGES:
        package_selectors = non_library_selectors(packages[name])
        if not package_selectors:
            raise RuntimeError(f"cargo metadata selected no non-library test targets for {name}")
        selectors.extend(package_selectors)

    package_flags = [flag for name in SHARDED_PACKAGES for flag in ("-p", name)]
    commands = [
        # All workspace members except the two packages split out below. This
        # automatically includes their unit, integration and documentation tests.
        ["cargo", "test", "--locked", "--workspace", "--exclude", "plexus-core",
         "--exclude", "plexus-module", "--no-fail-fast"],
    ]
    if any("example" in target["kind"]
           for name in SHARDED_PACKAGES for target in packages[name]["targets"]):
        commands.append(["cargo", "build", "--locked", *package_flags, "--examples"])
    commands.extend([
        # Cargo target selectors are additive and cannot negate only a library.
        # Name every other target from metadata so the two library unit-test
        # binaries stay in their own shards while no integration target is lost.
        ["cargo", "test", "--locked", *package_flags, *selectors, "--no-fail-fast"],
        # --doc cannot be mixed with other target selectors. The two --lib shards
        # run unit tests only, so library documentation tests belong here.
        ["cargo", "test", "--locked", *package_flags, "--doc", "--no-fail-fast"],
    ])
    return commands


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("shard", choices=("core-lib", "module-lib", "workspace-rest", "workspace"))
    parser.add_argument("--list", action="store_true", help="list tests instead of running them")
    parser.add_argument("--print-commands", action="store_true", help="print the expanded Cargo commands without running them")
    args = parser.parse_args(argv)

    failed = False
    for command in commands_for(args.shard):
        if args.list:
            command = [*command, "--", "--list"]
        print(f"+ {shlex.join(command)}", flush=True)
        if args.print_commands:
            continue
        result = subprocess.run(command)
        # Preserve cargo --no-fail-fast across the separate target-selection
        # commands too: one red group must not suppress the remaining answers.
        failed = failed or result.returncode != 0
    return int(failed)


if __name__ == "__main__":
    sys.exit(main())
