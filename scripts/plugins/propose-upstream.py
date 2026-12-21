#!/usr/bin/env python3
"""Prepare vendor updates; write to GitHub only with --apply on the runner."""

import argparse
import json
import os
import re
import shutil
import subprocess
import tempfile
from contextlib import contextmanager
from pathlib import Path
from runpy import run_path
from textwrap import indent
from typing import Any
from urllib.parse import urlencode


ROOT = Path(__file__).resolve().parents[2]
CHECKER = run_path(str(Path(__file__).with_name("check-upstream.py")))
BUILDER = CHECKER["BUILDER"]
LABEL = "vendor-update"


def run(root, *args, env=None, input=None, log=False):
    result = subprocess.run(args, cwd=root, env=env, input=input, text=True, capture_output=True)
    details = (result.stdout + result.stderr).strip()
    if log and details:
        print(indent(details, "    "))
    if result.returncode:
        raise ValueError(f"{args[0]} {args[1]} exited {result.returncode}:\n"
                         + indent(details[-3600:], "    "))
    return result.stdout.strip()


def json_bytes(data):
    return (json.dumps(data, indent=2, ensure_ascii=False) + "\n").encode()


def bump(directory):
    ck, portable = (BUILDER.json_object((directory / name).read_bytes(), name)
                    for name in ("ck.json", "plugin.json"))
    version = ck.get("version")
    BUILDER.require(version == portable.get("version") and isinstance(version, str)
                    and re.fullmatch(r"(?:0|[1-9][0-9]*)(?:\.(?:0|[1-9][0-9]*)){2}", version),
                    "ck.json and plugin.json must have the same MAJOR.MINOR.PATCH version")
    major, minor, patch = version.split(".")
    version = f"{major}.{minor}.{int(patch) + 1}"
    for name, manifest in (("ck.json", ck), ("plugin.json", portable)):
        manifest["version"] = version
        (directory / name).write_bytes(json_bytes(manifest))
    return version


def skill_files(files):
    result = {}
    for path, content in files.items():
        parts = path.split("/")
        if len(parts) >= 3 and parts[0] == "skills":
            result.setdefault(parts[1], {})[path] = content
    return {skill: members for skill, members in result.items() if f"skills/{skill}/SKILL.md" in members}


def changes(old, new):
    return {"Added": sorted(new.keys() - old.keys()),
            "Changed": sorted(key for key in old.keys() & new.keys() if old[key] != new[key]),
            "Removed": sorted(old.keys() - new.keys())}


def review_licenses(before, after, default):
    supplemental = {BUILDER.supplemental_license_path(spdx) for spdx in BUILDER.LICENSE_TERMS}

    def licenses(files):
        result = {}
        for path, (data, _) in files.items():
            name = path.rsplit("/", 1)[-1].upper()
            if name in supplemental or BUILDER.LEGAL.fullmatch(name) and not name.startswith("NOTICE"):
                result[path] = data
        return result

    BUILDER.require(licenses(before) == licenses(after), "Packaged LICENSE files changed; review the vendor terms.")
    old_skills, new_skills = skill_files(before), skill_files(after)
    for name in sorted(old_skills.keys() & new_skills.keys()):
        path = f"skills/{name}/SKILL.md"
        old = BUILDER.check_skill(path, before[path][0]) or default
        new = BUILDER.check_skill(path, after[path][0]) or default
        BUILDER.require(old == new, f"{path}: license changed from {old} to {new}")


def pr_body(record, before, after):
    lines = [*upstream_lines(record), ""]
    for title, old, new in (("Skills", skill_files(before), skill_files(after)), ("Files", before, after)):
        lines += [f"## {title}", ""]
        for kind, names in changes(old, new).items():
            lines += [f"### {kind}", ""]
            lines += [f"- `{name}`" for name in names] or ["None."]
            lines.append("")
    lines.append("Publishing is separate and requires human batch approval.")
    return "\n".join(lines)


def upstream_lines(record):
    return [f"Pinned SHA: `{record['old_sha']}`", f"Proposed SHA: `{record['new_sha']}`", "",
            f"[Compare upstream commits]({record['compare_url']})"]


def prepare(source, candidate, record, scratch):
    before = BUILDER.local_files(source)
    shutil.copytree(source, candidate)
    cfg = BUILDER.read_config(before["upstream.json"][0])
    BUILDER.require(cfg["commit"] == record["old_sha"], "the package pin changed after the upstream check")
    previous = dict(cfg)
    cfg["commit"] = record["new_sha"]
    (candidate / "upstream.json").write_bytes(json_bytes(cfg))
    version = bump(candidate)
    new_url = BUILDER.build(candidate, scratch, check=False)
    with tempfile.TemporaryDirectory(prefix="vendor-endpoint-", dir=scratch) as temporary:
        tree = BUILDER.VendorTree(Path(temporary), previous)
        manifest, path = tree.manifest(previous["manifest"], source.name)
        old_url = BUILDER.compare_endpoint(tree, previous, manifest, path, before["mcp.json"][0])
    BUILDER.require(old_url == new_url, f"Vendor MCP server address changed from {old_url!r} to {new_url!r}")
    after = BUILDER.local_files(candidate)
    review_licenses(before, after, cfg["license"])
    for path in after:
        BUILDER.require(not {".git", ".gitattributes"}.intersection(path.lower().split("/")),
                        f"vendor package path would affect Git staging: {path}")
    BUILDER.build(candidate, scratch, check=True)
    body = pr_body(record, before, after)
    BUILDER.require(len(body) <= 65536, "the package changes exceed GitHub's PR body limit")
    return f"vendor-update: {candidate.name} {version}", body


@contextmanager
def checkout_candidate(root, candidate):
    relative = f"plugins/{candidate.name}"
    source = root / relative
    saved = candidate.with_name(".original")
    source.rename(saved)
    try:
        candidate.rename(source)
        yield relative
    finally:
        if source.exists():
            source.rename(candidate)
        saved.rename(source)
        run(root, "git", "reset", "--quiet", "HEAD", "--", relative)


class GitHub:
    def __init__(self, root, repository, base, token):
        self.root, self.repository, self.base = root, repository, base
        self.env = dict(os.environ, GH_TOKEN=token)
        self.remote = f"https://github.com/{repository}.git"
        self.git = ("git", "-c", "credential.helper=", "-c",
                    "credential.https://github.com.helper=!gh auth git-credential")

    def api(self, path, *, method="GET", data=None, pages=False) -> Any:
        args = ["gh", "api", "--hostname", "github.com", "--method", method,
                f"repos/{self.repository}/{path}"]
        if pages:
            args += ["--paginate", "--slurp"]
        if data is not None:
            args += ["--input", "-"]
        raw = run(self.root, *args, env=self.env, input=None if data is None else json.dumps(data))
        response = json.loads(raw)
        return [item for page in response for item in page] if pages else response

    def blocked(self, title, body):
        issues = self.api("issues?state=open&per_page=100", pages=True)
        issue = next((item for item in issues if item["title"] == title and "pull_request" not in item), None)
        if issue is None:
            self.api("issues", method="POST", data={"title": title, "body": body})
        elif issue["body"] != body:
            self.api(f"issues/{issue['number']}", method="PATCH", data={"body": body})

    def branch_tip(self, ref):
        output = run(self.root, *self.git, "ls-remote", "--heads", "--", self.remote, ref, env=self.env)
        return output.split("\t", 1)[0] if output else ""

    def propose(self, plugin, title, body, relative):
        branch = f"vendor-update/{plugin}"
        ref = f"refs/heads/{branch}"
        base = run(self.root, "git", "rev-parse", "HEAD")
        if self.branch_tip(f"refs/heads/{self.base}") != base:
            raise ValueError(f"{self.base} advanced since checkout; retry on the current default branch")
        old = self.branch_tip(ref)
        run(self.root, "git", "add", "--force", "--all", "--", relative)
        tree = run(self.root, "git", "write-tree")
        if old:
            run(self.root, *self.git, "fetch", "--depth=1", "--no-tags", "--", self.remote, ref, env=self.env)
            if run(self.root, "git", "rev-parse", "FETCH_HEAD") != old:
                raise ValueError(f"{branch} advanced during the check; retry")
        owner = self.repository.split("/", 1)[0]
        query = urlencode({"state": "all", "head": f"{owner}:{branch}", "base": self.base})
        pulls = self.api(f"pulls?{query}")
        pr = next((pull for pull in pulls if pull["state"] == "open"), None)
        # A newer default branch alone does not warrant rewriting an identical proposal.
        changed = not old or run(self.root, "git", "diff-tree", "-r", "--name-only", old, tree, "--", relative)
        if not changed and pr is None and any(pull["head"]["sha"] == old for pull in pulls):
            print(f"Leaving the closed PR for {branch} alone; the proposed package is unchanged.")
            return
        if changed:
            commit = run(self.root, "git", "-c", "user.name=github-actions[bot]", "-c",
                         "user.email=41898282+github-actions[bot]@users.noreply.github.com",
                         "commit-tree", tree, "-p", base, "-m", title)
            run(self.root, *self.git, "push", f"--force-with-lease={ref}:{old}", "--",
                self.remote, f"{commit}:{ref}", env=self.env)

        data = {"title": title, "body": body}
        if pr is None:
            pr = self.api("pulls", method="POST", data=dict(data, head=branch, base=self.base))
        elif any(pr[key] != value for key, value in data.items()):
            pr = self.api(f"pulls/{pr['number']}", method="PATCH", data=data)
        if not any(label["name"] == LABEL for label in pr["labels"]):
            if not any(label["name"] == LABEL for label in self.api("labels?per_page=100", pages=True)):
                self.api("labels", method="POST", data={"name": LABEL, "color": "1D76DB"})
            self.api(f"issues/{pr['number']}/labels", method="POST", data={"labels": [LABEL]})
        print(pr["html_url"])


def block(github, record, reason):
    title = f"vendor-update blocked: {record['plugin']}"
    # Render refusal text as a code block, not active Markdown supplied by a vendor.
    body = "\n".join([*upstream_lines(record), "", "Reason:", "", indent(reason[:4000], "    ")])
    if github is None:
        print(f"Would open or update issue: {title}\n\n{body}")
    else:
        github.blocked(title, body)


def propose(root, github, report):
    failed = bool(report["errors"])
    for problem in report["errors"]:
        print("Upstream lookup failed: " + json.dumps(problem))
    if github and report["updates"]:
        run(root, "python3", "-m", "unittest", "discover", "-s", "scripts/plugins", "-p", "test_*.py", log=True)
    for record in report["blocked"] + report["updates"]:
        plugin = record["plugin"]
        try:
            if "reason" in record:
                block(github, record, record["reason"])
                continue
            scratch = root / "target" / "scratch"
            scratch.mkdir(parents=True, exist_ok=True)
            with tempfile.TemporaryDirectory(prefix="vendor-candidate-", dir=scratch) as temporary:
                candidate = Path(temporary) / plugin
                try:
                    title, body = prepare(root / "plugins" / plugin, candidate, record, scratch)
                except CHECKER["CHECK_ERRORS"] as error:
                    block(github, record, str(error))
                    continue
                if github is None:
                    print(f"Would open or update PR: {title} (vendor-update/{plugin}; label: {LABEL})\n\n{body}")
                    continue
                with checkout_candidate(root, candidate) as relative:
                    try:
                        run(root, "cargo", "test", "--locked", "-p", "plexus-module", "--test", "it",
                            "server_listed_plugins::", log=True)
                    except (OSError, ValueError) as error:
                        block(github, record, str(error))
                        continue
                    github.propose(plugin, title, body, relative)
        except CHECKER["CHECK_ERRORS"] as error:
            print(f"Could not report {plugin}:\n" + indent(str(error), "    "))
            failed = True
    return int(failed)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--dry-run", action="store_true", help="print proposals without writing to GitHub (default)")
    mode.add_argument("--apply", action="store_true", help="write proposals from the Actions default-branch checkout")
    parser.add_argument("plugins", nargs="*", help="plugin slugs (default: all with an upstream.json)")
    args = parser.parse_args(argv)
    token = os.environ.pop("GH_TOKEN", None)
    os.environ.pop("GITHUB_TOKEN", None)
    github = None
    if args.apply:
        repository = os.environ.get("GITHUB_REPOSITORY", "")
        base = os.environ.get("VENDOR_BASE_BRANCH", "")
        if (os.environ.get("GITHUB_ACTIONS") != "true" or not token or not base
                or not re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", repository)
                or os.environ.get("GITHUB_REF") != f"refs/heads/{base}"):
            parser.error("--apply requires an Actions checkout of the default branch and GH_TOKEN")
        if run(ROOT, "git", "status", "--porcelain"):
            parser.error("--apply requires a clean checkout")
        github = GitHub(ROOT, repository, base, token)
    return propose(ROOT, github, CHECKER["check"](ROOT, args.plugins))


if __name__ == "__main__":
    raise SystemExit(main())
