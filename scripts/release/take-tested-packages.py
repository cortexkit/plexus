#!/usr/bin/env python3
"""Fetch the packages that a rehearsal of this commit built, so that a release
publishes the very files that somebody installed and tried.

usage: take-tested-packages.py digest FOLDER
       take-tested-packages.py from-tag TAG
       take-tested-packages.py fetch COMMIT DIGEST FOLDER

`digest` names a set of packages by the contents of all its files. Whoever tested
them writes it into the message of the release tag, on a line of its own:

    packages: <64 hex digits>

`from-tag` reads that line from an annotated tag at GitHub. `fetch` looks through
the successful rehearsals of COMMIT for the packages with that digest and leaves
them in FOLDER. It needs gh, with GH_REPO and a token that may read workflow runs.
"""
import hashlib
import json
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile

WORKFLOW = "release.yml"
ARTIFACT = "release-assets"
LINE = re.compile(r"packages: ([0-9a-f]{64})")


def digest(folder):
    """The same for the same files, whatever their order or times."""
    entries = sorted(Path(folder).iterdir())
    if not entries:
        raise ValueError(f"{folder} is empty")
    listing = hashlib.sha256()
    for path in entries:
        if path.is_symlink() or not path.is_file():
            raise ValueError(f"{path} is not a plain file")
        content = hashlib.sha256(path.read_bytes()).hexdigest()
        listing.update(f"{content}  {path.name}\n".encode())
    return listing.hexdigest()


def gh(*arguments):
    return subprocess.check_output(["gh", *arguments], text=True)


def api(path):
    return json.loads(gh("api", f"repos/{{owner}}/{{repo}}/{path}"))


def digest_from_tag(tag):
    # The runner's own checkout replaces an annotated tag by its commit, so the
    # message has to come from GitHub.
    target = api(f"git/ref/tags/{tag}")["object"]
    if target["type"] != "tag":
        raise ValueError(f"{tag} has no message that names the tested packages; make it with git tag -a")
    lines = api(f"git/tags/{target['sha']}")["message"].splitlines()
    named = [match[1] for line in lines if (match := LINE.fullmatch(line.strip()))]
    if len(named) != 1:
        raise ValueError(f"the message of {tag} needs one line `packages: <digest>`, found {len(named)}")
    return named[0]


def fetch(commit, wanted, folder):
    runs = json.loads(gh(
        "run", "list", "--workflow", WORKFLOW, "--commit", commit, "--event", "workflow_dispatch",
        "--status", "success", "--limit", "100", "--json", "databaseId,headSha",
    ))
    found = []
    for run in runs:
        if run["headSha"] != commit:
            continue
        number = str(run["databaseId"])
        with tempfile.TemporaryDirectory() as scratch:
            candidate = Path(scratch) / ARTIFACT
            result = subprocess.run(
                ["gh", "run", "download", number, "--name", ARTIFACT, "--dir", str(candidate)],
                capture_output=True, text=True,
            )
            if result.returncode != 0:
                # GitHub deletes packages after a while. Another run can still have them.
                found.append(f"run {number}: {result.stderr.strip() or 'no packages'}")
                continue
            actual = digest(candidate)
            if actual == wanted:
                shutil.copytree(candidate, folder)
                print(f"took {len(list(Path(folder).iterdir()))} files from run {number}")
                return
            found.append(f"run {number}: {actual}")
    raise ValueError(
        f"no successful rehearsal of {commit} has the packages {wanted}; "
        f"looked at {'; '.join(found) or 'none'}"
    )


def main(arguments):
    command, values = arguments[:1], arguments[1:]
    if command == ["digest"] and len(values) == 1:
        print(digest(*values))
    elif command == ["from-tag"] and len(values) == 1:
        print(digest_from_tag(*values))
    elif command == ["fetch"] and len(values) == 3 and re.fullmatch(r"[0-9a-f]{64}", values[1]):
        fetch(*values)
    else:
        raise SystemExit(__doc__)


if __name__ == "__main__":
    try:
        main(sys.argv[1:])
    except (KeyError, OSError, ValueError, subprocess.SubprocessError) as error:
        raise SystemExit(f"tested packages: {error}")
