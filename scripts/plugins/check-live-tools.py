#!/usr/bin/env python3
"""Compare the tools that our plugin packages name with the services' live lists.

Most services show their tools only after a sign-in, so the nightly job can't
look at them. This script reads the lists that Service Connections has already
fetched on this computer, for the plugins that are installed here. It opens the
store read-only and asks no service.

It reports a tool that a package names (in its guide, its skills or as an
exception in `mcp.json`) and that the service no longer offers, and exits with 1
if there is one. A name counts only if the service had such a tool once, or if
`mcp.json` states it, because the texts contain many other words in backticks.
"""

import argparse
import json
import re
import sqlite3
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
STORE = Path.home() / ".local/share/cortexkit/plexus/store.db"
WORD = re.compile(r"[A-Za-z][A-Za-z0-9_.-]{2,}")
CODE = re.compile(r"`([^`\n]+)`|^```.*?^```", re.M | re.S)


def named_in_texts(folder):
    """Each word of a code span or block, with the files that have it."""
    found = {}
    for path in sorted(folder.glob("skills/**/*.md")):
        for span in CODE.finditer(path.read_text(encoding="utf-8")):
            for word in WORD.findall(span.group(0)):
                found.setdefault(word, set()).add(str(path.relative_to(folder)))
    return found


def exceptions(folder):
    path = folder / "mcp.json"
    if not path.is_file():
        return set()
    names = set()
    for server in json.loads(path.read_text(encoding="utf-8"))["mcpServers"].values():
        tools = server.get("extensions", {}).get("io.cortexkit", {}).get("tools", {})
        names |= set(tools)
    return names


def check(folder, tools):
    """`tools` maps each name that the store knows to whether it's offered now."""
    gone = {}
    for name, files in named_in_texts(folder).items():
        if tools.get(name) is False:
            gone.setdefault(name, set()).update(files)
    for name in exceptions(folder):
        if not tools.get(name):
            gone.setdefault(name, set()).add("mcp.json")
    return gone


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--store", type=Path, default=STORE)
    args = parser.parse_args()
    store = sqlite3.connect(f"file:{args.store}?mode=ro", uri=True)
    stale = False
    installs = store.execute(
        "SELECT package, connection_id FROM catalog_plugin_installs"
        " WHERE package LIKE '@cortexkit/%' ORDER BY package"
    ).fetchall()
    for package, connection in installs:
        slug = package.removeprefix("@cortexkit/plugin-")
        folder = ROOT / "plugins" / slug
        tools = {
            name: status == "active"
            for name, status in store.execute(
                "SELECT name, status FROM catalog_actions WHERE connection_id = ?",
                (connection,),
            )
        }
        if not folder.is_dir() or not any(tools.values()):
            print(f"{slug}: not checked, no folder or no tool list here")
            continue
        gone = check(folder, tools)
        stale |= bool(gone)
        print(f"{slug}: {sum(tools.values())} tools, {len(gone)} named that are gone")
        for name in sorted(gone):
            print(f"  {name}: {', '.join(sorted(gone[name]))}")
    return 1 if stale else 0


if __name__ == "__main__":
    sys.exit(main())
