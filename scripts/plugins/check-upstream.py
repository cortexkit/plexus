#!/usr/bin/env python3
"""Report updates for pinned vendor plugins and changed lists of hidden tools as JSON."""

import argparse
import importlib.util
import json
import re
import subprocess
import tempfile
from pathlib import Path
from urllib.error import HTTPError
from urllib.parse import quote, urlsplit
from urllib.request import Request, urlopen


ROOT = Path(__file__).resolve().parents[2]


def load_script(name):
    spec = importlib.util.spec_from_file_location(name, Path(__file__).with_name(name + ".py"))
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


UNLISTED = load_script("build-unlisted-tools")
# Both scripts must raise the same BuildError class for CHECK_ERRORS to catch it.
BUILDER = UNLISTED.BUILDER
SHA = re.compile(r"[0-9a-f]{40}")
SLUG = re.compile(r"[a-z0-9]+(?:-[a-z0-9]+)*")
CHECK_ERRORS = (BUILDER.BuildError, OSError, KeyError, TypeError, ValueError,
                subprocess.SubprocessError)


def git(directory, *args, allowed=(0,)):
    result = subprocess.run(["git", "-C", str(directory), *args], capture_output=True, timeout=300)
    if result.returncode not in allowed:
        raise ValueError(f"git {args[0]} failed: {result.stderr.decode(errors='replace').strip()}")
    return result


def github_repository(repository):
    url = urlsplit(repository)
    path = url.path.rstrip("/").removesuffix(".git")
    if url.netloc.lower() == "github.com" and re.fullmatch(r"/[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", path):
        return path
    return None


def github(endpoint):
    # These are public vendor repositories. Do not send Plexus's write token upstream.
    request = Request("https://api.github.com" + endpoint, headers={"Accept": "application/vnd.github+json"})
    with urlopen(request, timeout=30) as reply:
        return json.load(reply)


def tracked_tip(cfg, root):
    repository, ref = cfg["repository"], cfg["ref"]
    if ref == "latest-release":
        project = github_repository(repository)
        if project is None:
            raise ValueError("latest-release requires a github.com repository")
        try:
            tag = github(f"/repos{project}/releases/latest")["tag_name"]
        except HTTPError as error:
            if error.code == 404:
                return None, None
            raise
        ref = f"refs/tags/{tag}"
        git(root, "check-ref-format", ref)
        refs = (ref, ref + "^{}")
    else:
        ref = f"refs/heads/{ref}"
        refs = (ref,)
    result = git(root, "ls-remote", "--exit-code", "--", repository, *refs)
    found = {}
    for line in result.stdout.splitlines():
        sha, name = line.decode().split("\t")
        if name in refs and SHA.fullmatch(sha):
            found[name] = sha
    if ref not in found:
        raise ValueError(f"remote did not return {ref}")
    # An annotated release tag advertises both the tag object and its peeled target.
    return found.get(refs[-1], found[ref]), ref


def is_forward(repository, ref, old, new, scratch):
    project = github_repository(repository)
    if project is not None:
        try:
            comparison = github(f"/repos{project}/compare/{old}...{new}?per_page=1")
        except HTTPError as error:
            if error.code in {404, 409}:
                # GitHub can no longer compare the commits after a history rewrite.
                return False
            raise
        return comparison["status"] == "ahead"

    scratch.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="vendor-history-", dir=scratch) as temporary:
        git(temporary, "init", "--bare", "--quiet")
        # Fetch history only after ls-remote finds a changed tip. Servers that
        # support partial clones can omit blobs from this ancestry check.
        git(temporary, "fetch", "--quiet", "--filter=blob:none", "--no-tags", "--", repository, ref)
        tip = git(temporary, "rev-parse", "FETCH_HEAD^{commit}").stdout.decode().strip()
        if tip != new:
            raise ValueError(f"tracked ref moved during the check (was {new}, now {tip}); retry")
        return git(temporary, "merge-base", "--is-ancestor", old, new, allowed=(0, 1, 128)).returncode == 0


def compare_url(repository, old, new):
    url = repository.rstrip("/").removesuffix(".git")
    view = "-/compare" if urlsplit(repository).hostname == "gitlab.com" else "compare"
    return f"{quote(url, safe=':/%')}/{view}/{old}...{new}"


def check(root, plugins=()):
    report = {"updates": [], "blocked": [], "errors": []}
    packages = root / "plugins"
    names = plugins or sorted(path.parent.name for path in packages.glob("*/upstream.json"))
    for name in names:
        try:
            if not SLUG.fullmatch(name):
                raise ValueError(f"invalid plugin slug: {name!r}")
            cfg = BUILDER.read_config((packages / name / "upstream.json").read_bytes())
            repository, old = cfg["repository"], cfg["commit"]
            new, ref = tracked_tip(cfg, root)
            if new is None or new == old:
                continue
            record = {"plugin": name, "old_sha": old, "new_sha": new,
                      "compare_url": compare_url(repository, old, new)}
            if is_forward(repository, ref, old, new, root / "target" / "scratch"):
                report["updates"].append(record)
            else:
                record["reason"] = "The tracked ref is not a fast-forward from the pinned SHA."
                report["blocked"].append(record)
        except CHECK_ERRORS as error:
            report["errors"].append({"plugin": name, "reason": str(error)})
    return report


def access_changes(root, name, cfg, access):
    """Differences between the shipped list and what the vendor's source says now."""
    path = root / UNLISTED.OUTPUTS / f"{name}.json"
    shipped = {tool["name"]: {key: tool[key] for key in ("allow", "scopes")}
               for tool in BUILDER.json_object(path.read_bytes(), path.name)["tools"]}
    current = {tool: value for tool, value in access.items() if tool not in cfg["left_out"]}
    return {"added": sorted(current.keys() - shipped.keys()),
            "changed": sorted(tool for tool in current.keys() & shipped.keys() if current[tool] != shipped[tool]),
            "removed": sorted(shipped.keys() - current.keys())}


def check_unlisted_tools(root, plugins=()):
    """Records for moved vendors, and lookup errors. A changed form is a record with a reason."""
    records, errors = [], []
    for path in sorted((root / UNLISTED.INPUTS).glob("*.json")):
        name = path.stem
        if plugins and name not in plugins:
            continue
        try:
            cfg = UNLISTED.read_input(path.read_bytes(), name)
            repository, old = cfg["repository"], cfg["commit"]
            new, _ = tracked_tip(cfg, root)
            if new == old:
                continue
            record = {"plugin": name, "old_sha": old, "new_sha": new,
                      "compare_url": compare_url(repository, old, new)}
            scratch = root / "target" / "scratch"
            scratch.mkdir(parents=True, exist_ok=True)
            with tempfile.TemporaryDirectory(prefix="unlisted-tools-", dir=scratch) as temporary:
                tree = UNLISTED.open_tree(temporary, {**cfg, "commit": new})
                try:
                    access, _ = UNLISTED.vendor_access(name, cfg, tree)
                except BUILDER.BuildError as error:
                    record["reason"] = str(error)
                else:
                    record.update(access_changes(root, name, cfg, access))
            records.append(record)
        except CHECK_ERRORS as error:
            errors.append({"plugin": f"{name} (tools that need more access)", "reason": str(error)})
    return records, errors


def check_all(root, plugins=()):
    report = check(root, plugins)
    report["unlisted_tools"], errors = check_unlisted_tools(root, plugins)
    report["errors"] += errors
    return report


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("plugins", nargs="*", help="plugin slugs (default: all with an upstream.json)")
    args = parser.parse_args(argv)
    report = check_all(ROOT, args.plugins)
    print(json.dumps(report, indent=2))
    return int(bool(report["errors"]))


if __name__ == "__main__":
    raise SystemExit(main())
