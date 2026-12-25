#!/usr/bin/env python3
"""Print the path of one program that the workspace's test build made.

usage: built-program.py PACKAGE TARGET test|program < cargo's JSON messages

Cargo picks the features of every dependency for all packages of one command
together. A command for one package alone therefore compiles most dependencies
once more. Taking a program from the build of the whole workspace needs no
second build.
"""
import json
import sys


def program(messages, package, target, kind):
    found = set()
    for line in messages:
        if not line.startswith("{"):
            continue
        message = json.loads(line)
        if message.get("reason") != "compiler-artifact" or not message.get("executable"):
            continue
        folder = message.get("manifest_path", "").replace("\\", "/").split("/")[-2:-1]
        if folder and folder != [package]:
            continue
        name = message["target"]["name"].replace("-", "_")
        is_test = message.get("profile", {}).get("test", False)
        if name == target.replace("-", "_") and is_test == (kind == "test"):
            found.add(message["executable"])
    if len(found) != 1:
        raise SystemExit(f"built-program: expected one {kind} {package}/{target}, found {sorted(found)}")
    return found.pop()


if __name__ == "__main__":
    if len(sys.argv) != 4 or sys.argv[3] not in ("test", "program"):
        raise SystemExit(__doc__)
    print(program(sys.stdin, *sys.argv[1:]))
