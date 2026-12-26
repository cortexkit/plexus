#!/usr/bin/env python3
"""Run one of CI's test groups: the library tests of one large crate, or the rest."""

import argparse
import json
import shlex
import subprocess
import sys
from pathlib import Path

# The two crates whose library tests are a group of their own.
SHARDED_PACKAGES = ("plexus-core", "plexus-module")
# The feature of plexus-module switches on the one of plexus-core.
TEST_SUPPORT = ("--features", "plexus-module/test-support")
RUNNER = Path(__file__).resolve().with_name("lib") / "skip-library-tests.py"


def command_for(shard):
    unit = {
        "core-lib": ["-p", "plexus-core", "--features", "plexus-core/test-support", "--lib"],
        "module-lib": ["-p", "plexus-module", *TEST_SUPPORT, "--lib"],
    }
    if shard in unit:
        return ["cargo", "test", "--locked", *unit[shard], "--no-fail-fast"]
    if shard == "workspace":
        # Release keeps its original single native Windows gate.
        return ["cargo", "test", "--locked", "--workspace", *TEST_SUPPORT, "--no-fail-fast"]
    if shard != "workspace-rest":
        raise ValueError(f"unknown test shard: {shard}")

    # Cargo can't leave out one crate's library tests. Selecting the other
    # targets takes several commands, and Cargo picks the features of the
    # dependencies for each command anew, so each builds most of them again.
    # Therefore this builds the whole workspace once, and Cargo starts every
    # test program through a runner that doesn't start the two libraries'.
    # The command also builds every example and runs the documentation tests.
    runner = [sys.executable, str(RUNNER), *SHARDED_PACKAGES, "--"]
    # A list of JSON strings is also a list in TOML.
    return ["cargo", "--config", f"target.'cfg(all())'.runner={json.dumps(runner)}",
            "test", "--locked", "--workspace", *TEST_SUPPORT, "--no-fail-fast"]


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("shard", choices=("core-lib", "module-lib", "workspace-rest", "workspace"))
    parser.add_argument("--list", action="store_true", help="list tests instead of running them")
    parser.add_argument("--print-commands", action="store_true", help="print the expanded Cargo command without running it")
    args = parser.parse_args(argv)

    command = command_for(args.shard)
    if args.list:
        command = [*command, "--", "--list"]
    print(f"+ {shlex.join(command)}", flush=True)
    if args.print_commands:
        return 0
    return int(subprocess.run(command).returncode != 0)


if __name__ == "__main__":
    sys.exit(main())
