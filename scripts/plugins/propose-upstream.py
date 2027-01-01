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


ROOT = Path(__file__).resolve().parents[2]
CHECKER = run_path(str(Path(__file__).with_name("check-upstream.py")))
BUILDER = CHECKER["BUILDER"]
LABEL = "vendor-update"
SUMMARY_TITLE = "Vendor plugin updates are waiting"
BOT_LOGIN = "github-actions[bot]"
BOT_NAME = "github-actions[bot]"
BOT_EMAIL = "41898282+github-actions[bot]@users.noreply.github.com"
BRANCH_PREFIX = "vendor-update/"
ISSUE_BODY_LIMIT = 65536
INTRO = "Review these vendor plugin updates together before publishing."
UNLISTED_NOTE = ("The vendor's source gives another list of the tools that need more access. "
                 "This job doesn't change ours; scripts/plugins/README.md says how to renew it.")
CLOSE_COMMENT = "Nothing is waiting for review any more. Closing this issue."
SHORTENED_NOTE = "Some change lists are shortened to fit this issue. Open the comparison link above for every change."
# Quiet, because the issue shows only the end of what a failed run printed.
PLUGIN_TESTS = ("cargo", "test", "--quiet", "--locked", "-p", "plexus-module",
                "--features", "plexus-module/test-support",
                "--test", "it", "server_listed_plugins::")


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


def notes_line(plugin, version):
    return (f"Before publishing, write in one or two lines under `## {version}` in "
            f"`plugins/{plugin}/{BUILDER.NOTES}` what changed for the people who use the plugin.")


def update_body(record, before, after, version):
    lines = [*upstream_lines(record), "", notes_line(record["plugin"], version), ""]
    for title, old, new in (("Skills", skill_files(before), skill_files(after)), ("Files", before, after)):
        lines += [f"## {title}", ""]
        for kind, names in changes(old, new).items():
            lines += [f"### {kind}", ""]
            lines += [f"- `{name}`" for name in names] or ["None."]
            lines.append("")
    lines.append("Publishing is separate and requires human batch approval.")
    return "\n".join(lines)


def shipped_content(files):
    """Comparable package contents, without version bumps and the digests that follow from them."""
    ck = BUILDER.json_object(files["ck.json"][0], "ck.json")
    plugin = BUILDER.json_object(files["plugin.json"][0], "plugin.json")
    upstream = BUILDER.json_object(files["upstream.json"][0], "upstream.json")
    ck.pop("version", None)
    plugin.pop("version", None)
    # The commit records where upstream was read; the other upstream fields describe what we ship.
    upstream.pop("commit", None)
    # Digests and sizes of these manifests follow from the fields ignored above. Licence files stay in.
    ck["files"] = [entry for entry in ck.get("files", [])
                   if entry.get("path") not in {"ck.json", "plugin.json", "upstream.json"}]
    result = {path: value for path, value in files.items()
              if path not in {"ck.json", "plugin.json", "upstream.json"}}
    result["ck.json"] = (ck, files["ck.json"][1])
    result["plugin.json"] = (plugin, files["plugin.json"][1])
    result["upstream.json"] = (upstream, files["upstream.json"][1])
    return result


def counts_text(old, new):
    return ", ".join(f"{len(names)} {kind.lower()}" for kind, names in changes(old, new).items())


def trim_lists(text, keep):
    lines = text.split("\n")
    out = []
    index = 0
    trimmed = False
    while index < len(lines):
        if lines[index].startswith("- "):
            end = index
            while end < len(lines) and lines[end].startswith("- "):
                end += 1
            run = lines[index:end]
            out.extend(run[:keep])
            if len(run) > keep:
                out.append(f"- ... {len(run) - keep} more (see the comparison link above)")
                trimmed = True
            index = end
        else:
            out.append(lines[index])
            index += 1
    return "\n".join(out), trimmed


def summary_body(items, repository, base, limit=ISSUE_BODY_LIMIT):
    """Render the waiting issue, shortening the largest plugins first to fit GitHub's limit."""
    ordered = sorted(items, key=lambda item: item["plugin"])
    levels = {item["plugin"]: 0 for item in ordered}

    def detail_for(item):
        level = levels[item["plugin"]]
        if level == 0:
            return item["body"]
        if level == 1:
            trimmed, changed = trim_lists(item["body"], 20)
            text = trimmed + "\n\n" + SHORTENED_NOTE if changed else ""
            if changed and len(text) < len(item["body"]):
                return text
        return item["compact"] + "\n\n" + SHORTENED_NOTE

    def render():
        sections = [INTRO]
        for item in ordered:
            if "heading" in item:
                sections.append(f"## {item['heading']}\n\n{detail_for(item)}")
                continue
            name = item["plugin"]
            version = item["version"]
            url = f"https://github.com/{repository}/compare/{base}...vendor-update/{name}"
            heading = f"## {name} {version}"
            link = f"[Compare vendor-update/{name} with {base}]({url})"
            sections.append(heading + "\n\n" + link + "\n\n" + detail_for(item))
        return "\n\n---\n\n".join(sections)

    body = render()
    while len(body.encode("utf-8")) > limit:
        candidates = [item for item in ordered if levels[item["plugin"]] < 2]
        if not candidates:
            # Reachable only with far more plugins than GitHub's own repository limits.
            marker = "\n\n... The rest of this body is omitted to fit GitHub's size limit.\n"
            budget = max(0, limit - len(marker.encode("utf-8")))
            return body.encode("utf-8")[:budget].decode("utf-8", "ignore") + marker
        largest = max(candidates, key=lambda item: (len(detail_for(item).encode("utf-8")), item["plugin"]))
        levels[largest["plugin"]] += 1
        body = render()
    return body


def upstream_lines(record, new="Proposed"):
    return [f"Pinned SHA: `{record['old_sha']}`", f"{new} SHA: `{record['new_sha']}`", "",
            f"[Compare upstream commits]({record['compare_url']})"]


def unlisted_item(record):
    """A summary section for a changed list of hidden tools; None if the list is the same."""
    lines = [*upstream_lines(record, "Current"), "", UNLISTED_NOTE, ""]
    if "reason" in record:
        # As a code block, text from the vendor's files can't become active Markdown.
        body = "\n".join([*lines, "The source no longer has the form we reviewed:", "",
                          indent(record["reason"][:4000], "    ")])
        compact = "\n".join([*lines, "The source no longer has the form we reviewed."])
    else:
        kinds = {kind: record[kind] for kind in ("added", "changed", "removed")}
        if not any(kinds.values()):
            return None
        body = "\n".join([*lines, *(line for kind, names in kinds.items() if names
                                    for line in (f"### {kind.capitalize()}", "",
                                                 *(f"- `{name}`" for name in names), ""))]).rstrip()
        compact = "\n".join([*lines, "Tools: " + ", ".join(f"{len(names)} {kind}"
                                                          for kind, names in kinds.items()) + "."])
    # The key can't equal a plugin slug, so an update of the same plugin keeps its own section.
    return {"plugin": f"{record['plugin']}/unlisted-tools",
            "heading": f"{record['plugin']}: tools that need more access",
            "body": body, "compact": compact}


def prepare(source, candidate, record, scratch):
    before = BUILDER.local_files(source)
    shutil.copytree(source, candidate)
    cfg = BUILDER.read_config(before["upstream.json"][0])
    BUILDER.require(cfg["commit"] == record["old_sha"], "the package pin changed after the upstream check")
    previous = dict(cfg)
    cfg["commit"] = record["new_sha"]
    (candidate / "upstream.json").write_bytes(json_bytes(cfg))
    version = bump(candidate)
    # Nobody has written yet what changed for people; the summary asks for it.
    new_url = BUILDER.build(candidate, scratch, check=False, notes=False)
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
    BUILDER.build(candidate, scratch, check=True, notes=False)
    if shipped_content(before) == shipped_content(after):
        return None
    body = update_body(record, before, after, version)
    compact = "\n".join([
        *upstream_lines(record), "", notes_line(source.name, version), "",
        f"Skills: {counts_text(skill_files(before), skill_files(after))}.",
        f"Files: {counts_text(before, after)}.",
    ])
    return version, body, compact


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

    def own_issue(self, title):
        # A person can open an issue with the same title. Only the bot's own open issue is ours to edit.
        issues = self.api("issues?state=open&per_page=100", pages=True)
        return next((item for item in issues
                     if item.get("title") == title and "pull_request" not in item
                     and (item.get("user") or {}).get("login") == BOT_LOGIN), None)

    def blocked(self, title, body):
        issue = self.own_issue(title)
        if issue is None:
            self.api("issues", method="POST", data={"title": title, "body": body})
        elif issue.get("body") != body:
            self.api(f"issues/{issue['number']}", method="PATCH", data={"body": body})

    def report_summary(self, body, waiting):
        issue = self.own_issue(SUMMARY_TITLE)
        if waiting:
            if issue is None:
                self.ensure_label()
                self.api("issues", method="POST",
                         data={"title": SUMMARY_TITLE, "body": body, "labels": [LABEL]})
            elif issue.get("body") != body:
                self.api(f"issues/{issue['number']}", method="PATCH", data={"body": body})
        elif issue is not None:
            self.api(f"issues/{issue['number']}/comments", method="POST", data={"body": CLOSE_COMMENT})
            self.api(f"issues/{issue['number']}", method="PATCH", data={"state": "closed"})

    def ensure_label(self):
        if not any(label["name"] == LABEL for label in self.api("labels?per_page=100", pages=True)):
            self.api("labels", method="POST", data={"name": LABEL, "color": "1D76DB"})

    def branch_tip(self, ref):
        output = run(self.root, *self.git, "ls-remote", "--heads", "--", self.remote, ref, env=self.env)
        return output.split("\t", 1)[0] if output else ""

    def vendor_branches(self):
        output = run(self.root, *self.git, "ls-remote", "--heads", "--", self.remote, env=self.env)
        branches = {}
        prefix = f"refs/heads/{BRANCH_PREFIX}"
        for line in output.splitlines():
            sha, _, ref = line.partition("\t")
            if ref.startswith(prefix) and CHECKER["SLUG"].fullmatch(ref[len(prefix):]):
                branches[ref[len(prefix):]] = sha
        return branches

    def own_commit(self, sha):
        commit = self.api(f"commits/{sha}").get("commit", {})
        for role in ("author", "committer"):
            person = commit.get(role) or {}
            if (person.get("name"), person.get("email")) == (BOT_NAME, BOT_EMAIL):
                return True
        return False

    def delete_branch(self, plugin):
        ref = f"refs/heads/{BRANCH_PREFIX}{plugin}"
        run(self.root, *self.git, "push", "--delete", "--", self.remote, ref, env=self.env)

    def push_branch(self, plugin, title, relative):
        branch = f"{BRANCH_PREFIX}{plugin}"
        ref = f"refs/heads/{branch}"
        base = run(self.root, "git", "rev-parse", "HEAD")
        old = self.branch_tip(ref)
        run(self.root, "git", "add", "--force", "--all", "--", relative)
        tree = run(self.root, "git", "write-tree")
        if old:
            run(self.root, *self.git, "fetch", "--depth=1", "--no-tags", "--", self.remote, ref, env=self.env)
            if run(self.root, "git", "rev-parse", "FETCH_HEAD") != old:
                raise ValueError(f"{branch} advanced during the check; retry")
        # A newer default branch alone does not warrant rewriting an identical proposal.
        changed = not old or bool(run(self.root, "git", "diff-tree", "-r", "--name-only", old, tree, "--", relative))
        if not changed:
            print(f"Leaving {branch} unchanged; the proposed package is identical.")
            return
        if self.branch_tip(f"refs/heads/{self.base}") != base:
            raise ValueError(f"{self.base} advanced since checkout; retry on the current default branch")
        commit = run(self.root, "git", "-c", f"user.name={BOT_NAME}", "-c",
                     f"user.email={BOT_EMAIL}", "commit-tree", tree, "-p", base, "-m", title)
        run(self.root, *self.git, "push", f"--force-with-lease={ref}:{old}", "--",
            self.remote, f"{commit}:{ref}", env=self.env)
        print(f"Pushed {branch}")


def block(github, record, reason):
    title = f"vendor-update blocked: {record['plugin']}"
    # Render refusal text as a code block, not active Markdown supplied by a vendor.
    body = "\n".join([*upstream_lines(record), "", "Reason:", "", indent(reason[:4000], "    ")])
    if github is None:
        print(f"Would open or update issue: {title}\n\n{body}")
    else:
        github.blocked(title, body)


def summary_target(root):
    """Repository and default branch for comparison links outside --apply."""
    repository = os.environ.get("GITHUB_REPOSITORY", "")
    if not repository:
        result = subprocess.run(["git", "config", "--get", "remote.origin.url"], cwd=root,
                                text=True, capture_output=True, check=False)
        url = result.stdout.strip().removesuffix(".git").rstrip("/")
        tail = url.split("github.com")[-1].lstrip(":/") if "github.com" in url else ""
        repository = tail if re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", tail) else ""
    base = os.environ.get("VENDOR_BASE_BRANCH") or "main"
    return repository, base


def propose(root, github, report, plugins=()):
    failed = bool(report["errors"])
    for problem in report["errors"]:
        print("Upstream lookup failed: " + json.dumps(problem))
    if github and report["updates"]:
        run(root, "python3", "-m", "unittest", "discover", "-s", "scripts/plugins", "-p", "test_*.py", log=True)
    if github is not None:
        checked = set(plugins) if plugins else {path.parent.name for path in (root / "plugins").glob("*/upstream.json")}
        mentioned = {record["plugin"] for record in report["blocked"] + report["updates"] + report["errors"]}
        # Plugins whose tracked tip still equals the default-branch pin have no newer vendor version.
        retire = checked - mentioned
    else:
        retire = set()

    waiting = []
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
                    prepared = prepare(root / "plugins" / plugin, candidate, record, scratch)
                except CHECKER["CHECK_ERRORS"] as error:
                    block(github, record, str(error))
                    continue
                if prepared is None:
                    print(f"{plugin}: upstream moved, nothing we ship changed")
                    retire.add(plugin)
                    continue
                version, body, compact = prepared
                if github is None:
                    waiting.append({"plugin": plugin, "version": version, "body": body, "compact": compact})
                    continue
                with checkout_candidate(root, candidate) as relative:
                    try:
                        # Whoever reviews the update writes its notes.
                        run(root, *PLUGIN_TESTS, log=True,
                            env=dict(os.environ, PLEXUS_PLUGIN_NOTES_FOLLOW=plugin))
                    except (OSError, ValueError) as error:
                        block(github, record, str(error))
                        continue
                    title = f"vendor-update: {plugin} {version}"
                    github.push_branch(plugin, title, relative)
                waiting.append({"plugin": plugin, "version": version, "body": body, "compact": compact})
        except CHECKER["CHECK_ERRORS"] as error:
            print(f"Could not report {plugin}:\n" + indent(str(error), "    "))
            failed = True

    for record in report.get("unlisted_tools", []):
        item = unlisted_item(record)
        if item is None:
            print(f"{record['plugin']}: upstream moved, its tools that need more access are the same")
        else:
            waiting.append(item)

    if github is not None:
        waiting_plugins = {item["plugin"] for item in waiting}
        try:
            remote_branches = github.vendor_branches()
        except CHECKER["CHECK_ERRORS"] as error:
            print("Could not list vendor-update branches:\n" + indent(str(error), "    "))
            remote_branches = {}
            failed = True
        for plugin in sorted(remote_branches.keys() - waiting_plugins):
            if plugin not in retire:
                continue
            branch = f"{BRANCH_PREFIX}{plugin}"
            try:
                if not github.own_commit(remote_branches[plugin]):
                    print(f"Leaving {branch} alone: its tip commit is not from this job.")
                    continue
                github.delete_branch(plugin)
                print(f"Deleted {branch}; its update is no longer waiting.")
            except CHECKER["CHECK_ERRORS"] as error:
                print(f"Could not delete {branch}:\n" + indent(str(error), "    "))
                failed = True
        body = summary_body(waiting, github.repository, github.base)
        try:
            # After a failed lookup an update may still wait, so only a clean run closes the issue.
            if waiting or not failed:
                github.report_summary(body, bool(waiting))
        except CHECKER["CHECK_ERRORS"] as error:
            print(f"Could not report {SUMMARY_TITLE}:\n" + indent(str(error), "    "))
            failed = True
        return int(failed)

    repository, base = summary_target(root)
    if waiting:
        body = summary_body(waiting, repository, base)
        print(f"Would write issue: {SUMMARY_TITLE} (label: {LABEL})\n\n{body}")
    else:
        print(f"Nothing is waiting; would close the issue {SUMMARY_TITLE} if it is open.")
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
    return propose(ROOT, github, CHECKER["check_all"](ROOT, args.plugins), args.plugins)


if __name__ == "__main__":
    raise SystemExit(main())
