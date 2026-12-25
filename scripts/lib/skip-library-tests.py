#!/usr/bin/env python3
"""Start a test program for Cargo, unless it holds the library tests of a named crate.

usage: skip-library-tests.py CRATE... -- PROGRAM [ARGUMENT...]

scripts/ci_test_shard.py sets this as Cargo's runner for the group of tests that
leaves two crates' library tests to groups of their own.
"""
import os
import re
import subprocess
import sys


def library_of(program):
    """The library that a test program belongs to, if it is one of library tests."""
    # Cargo calls the program after the library, plus a hash. A program of
    # another target is called after that target.
    name = os.path.basename(program.replace("\\", "/"))
    return re.sub(r"-[0-9a-f]+(\.exe)?$", "", name).replace("_", "-")


def main(arguments):
    split = arguments.index("--")
    crates, command = arguments[:split], arguments[split + 1:]
    if library_of(command[0]) in crates:
        print(f"left to its own group: the library tests of {library_of(command[0])}", flush=True)
        return 0
    if os.name == "nt":
        # Windows has no exec: the caller would go on without waiting.
        return subprocess.run(command).returncode
    os.execv(command[0], command)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
