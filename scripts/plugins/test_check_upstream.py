import contextlib
import importlib.util
import io
import json
import os
import re
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path
from runpy import run_path
from unittest.mock import Mock, patch

from test_build_from_upstream import MIT, REPO, SKILL, URL, png, put, write_sample_icon


SCRIPT = Path(__file__).with_name("check-upstream.py")
SPEC = importlib.util.spec_from_file_location("upstream_checker", SCRIPT)
assert SPEC is not None and SPEC.loader is not None
CHECKER = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(CHECKER)
PROPOSE = run_path(str(SCRIPT.with_name("propose-upstream.py")))


class LocalVendor(unittest.TestCase):
    def setUp(self):
        scratch = CHECKER.ROOT / "target" / "scratch"
        scratch.mkdir(parents=True, exist_ok=True)
        temporary = tempfile.TemporaryDirectory(dir=scratch)
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.vendor = self.root / "source"
        self.vendor.mkdir()
        self.git("init", "-qb", "main")
        self.git("config", "user.name", "Vendor Fixture")
        self.git("config", "user.email", "fixture@example.test")
        self.package = self.root / "plugins" / "sample"
        self.mcp = json.dumps({"mcpServers": {"example": {"url": URL}}})
        put(self.vendor, "LICENSE", MIT)
        put(self.vendor, "plugin.json", json.dumps({"license": "MIT"}))
        put(self.vendor, "mcp.json", self.mcp)
        put(self.vendor, "skills/example/SKILL.md", SKILL)
        self.old = self.commit()
        self.cfg = {"schema": 1, "repository": REPO, "subdirectory": ".", "manifest": "agent-plugins",
                    "commit": self.old, "ref": "main", "license": "MIT"}
        self.config()

    def config(self, **fields):
        self.cfg.update(fields)
        put(self.package, "upstream.json", json.dumps(self.cfg))
        env = patch.dict(os.environ, {
            "GIT_CONFIG_COUNT": "2",
            "GIT_CONFIG_KEY_0": f"url.{self.vendor.as_uri()}.insteadOf",
            "GIT_CONFIG_VALUE_0": self.cfg["repository"],
            "GIT_CONFIG_KEY_1": "protocol.file.allow",
            "GIT_CONFIG_VALUE_1": "always",
        })
        env.start()
        self.addCleanup(env.stop)

    def git(self, *args):
        return subprocess.check_output(["git", "-C", str(self.vendor), *args], text=True).strip()

    def commit(self):
        self.git("add", ".")
        self.git("commit", "--allow-empty", "-qm", "Vendor fixture")
        return self.git("rev-parse", "HEAD")


class CheckUpstream(LocalVendor):
    def test_equal_branch_ref_only_reads_the_remote_tip(self):
        with patch.object(CHECKER, "git", wraps=CHECKER.git) as git:
            report = CHECKER.check(self.root)
        self.assertEqual(report, {"updates": [], "blocked": [], "errors": []})
        git.assert_called_once_with(self.root, "ls-remote", "--exit-code", "--", REPO, "refs/heads/main")

    def test_branch_fast_forward_and_rollback(self):
        new = self.commit()
        with patch.object(CHECKER, "ROOT", self.root), contextlib.redirect_stdout(io.StringIO()) as output:
            self.assertEqual(CHECKER.main([]), 0)
        report = json.loads(output.getvalue())
        self.assertEqual(report["updates"], [{"plugin": "sample", "old_sha": self.old, "new_sha": new,
                                             "compare_url": f"https://example.test/vendor/compare/{self.old}...{new}"}])
        self.assertEqual(report["blocked"], [])
        self.config(commit=new)
        self.git("reset", "--hard", self.old)
        report = CHECKER.check(self.root)
        self.assertEqual(report["updates"], [])
        self.assertEqual(report["errors"], [])
        self.assertEqual(report["blocked"][0]["old_sha"], new)
        self.assertEqual(report["blocked"][0]["new_sha"], self.old)
        self.assertIn("not a fast-forward", report["blocked"][0]["reason"])

    def test_annotated_release_uses_peeled_commit_instead_of_branch_head(self):
        release = self.commit()
        self.git("tag", "-am", "First release", "v1")
        self.commit()
        self.config(repository="https://github.com/vendor/example.git", ref="latest-release")
        with patch.object(CHECKER, "github", side_effect=[{"tag_name": "v1"}, {"status": "ahead"}]) as api:
            report = CHECKER.check(self.root)
        self.assertEqual(report["updates"][0]["new_sha"], release)
        self.assertEqual([call.args[0] for call in api.call_args_list], [
            "/repos/vendor/example/releases/latest",
            f"/repos/vendor/example/compare/{self.old}...{release}?per_page=1",
        ])

    def test_missing_branch_is_an_error_not_an_update(self):
        self.config(ref="absent")
        report = CHECKER.check(self.root)
        self.assertEqual(report["updates"], [])
        self.assertEqual(report["blocked"], [])
        self.assertEqual(report["errors"][0]["plugin"], "sample")
        self.assertIn("git ls-remote failed", report["errors"][0]["reason"])


class PreviewUpstream(LocalVendor):
    def setUp(self):
        super().setUp()
        write_sample_icon(self.root, png())
        for builder in (CHECKER.BUILDER, PROPOSE["BUILDER"]):
            root = patch.object(builder, "ROOT", self.root)
            root.start()
            self.addCleanup(root.stop)
        put(self.package, "ck.json", json.dumps({"version": "1.2.9", "license": "MIT", "files": [],
                                                 "body": {"capability": {"guide": "skills/guide/SKILL.md"}}}))
        put(self.package, "plugin.json", json.dumps({"version": "1.2.9", "license": "MIT"}))
        put(self.package, "mcp.json", self.mcp)
        put(self.package, "skills/guide/SKILL.md", SKILL.replace("name: example", "name: guide"))
        put(self.vendor, "skills/example/old.txt", "Old file")
        put(self.vendor, "skills/gone/SKILL.md", SKILL.replace("name: example", "name: gone"))
        self.old = self.commit()
        self.config(commit=self.old)
        with contextlib.redirect_stdout(io.StringIO()):
            CHECKER.BUILDER.build(self.package, self.root, check=False)

    def dry_run(self):
        main = PROPOSE["main"]
        env = {"GITHUB_REPOSITORY": "test/plexus", "VENDOR_BASE_BRANCH": "main"}
        with patch.dict(main.__globals__, {"ROOT": self.root}), \
             patch.dict(os.environ, env), contextlib.redirect_stdout(io.StringIO()) as output:
            self.assertEqual(main(["--dry-run"]), 0)
        return output.getvalue()

    def test_preview_lists_skills_files_versions_and_shas_without_writes(self):
        before = CHECKER.BUILDER.local_files(self.package)
        (self.vendor / "skills/example/old.txt").unlink()
        (self.vendor / "skills/gone/SKILL.md").unlink()
        put(self.vendor, "skills/example/SKILL.md", SKILL + "\nNew prose\n")
        put(self.vendor, "skills/added/SKILL.md", SKILL.replace("name: example", "name: added"))
        new = self.commit()
        output = self.dry_run()
        self.assertIn("Would write issue: Vendor plugin updates are waiting (label: vendor-update)", output)
        self.assertIn("## sample 1.2.10\n", output)
        self.assertIn("https://github.com/test/plexus/compare/main...vendor-update/sample", output)
        self.assertIn(f"{self.old}...{new}", output)
        self.assertIn("## Skills\n\n### Added\n\n- `added`\n\n### Changed\n\n- `example`\n\n### Removed\n\n- `gone`", output)
        self.assertIn("### Added\n\n- `skills/added/SKILL.md`", output)
        self.assertIn("### Removed\n\n- `skills/example/old.txt`\n- `skills/gone/SKILL.md`", output)
        self.assertNotIn("Would open or update issue", output)
        self.assertNotIn("Would open or update PR", output)
        self.assertNotIn("assets/icon.png", output)
        self.assertEqual(CHECKER.BUILDER.local_files(self.package), before)

    def test_an_update_is_proposed_without_its_notes_and_the_builder_waits_for_them(self):
        put(self.package, "CHANGELOG.md", "## 1.2.9\n- The guide is shorter.\n")
        with contextlib.redirect_stdout(io.StringIO()):
            CHECKER.BUILDER.build(self.package, self.root, check=False)
        put(self.vendor, "skills/example/SKILL.md", SKILL + "\nNew prose\n")
        self.commit()
        output = self.dry_run()
        self.assertIn("## sample 1.2.10\n", output)
        self.assertIn("write in one or two lines under `## 1.2.10` in `plugins/sample/CHANGELOG.md`", output)
        self.assertNotIn("Would open or update issue: vendor-update blocked", output)

        for name in ("ck.json", "plugin.json"):
            manifest = json.loads((self.package / name).read_text())
            put(self.package, name, json.dumps({**manifest, "version": "1.2.10"}))
        with self.assertRaisesRegex(CHECKER.BUILDER.BuildError, "under `## 1.2.10`"):
            CHECKER.BUILDER.build(self.package, self.root, check=False)
        put(self.package, "CHANGELOG.md", "## 1.2.10\n- New prose.\n\n## 1.2.9\n- The guide is shorter.\n")
        with contextlib.redirect_stdout(io.StringIO()):
            CHECKER.BUILDER.build(self.package, self.root, check=False)
        files = json.loads((self.package / "ck.json").read_text())["files"]
        self.assertIn("CHANGELOG.md", [entry["path"] for entry in files])

    def assert_blocked(self, reason):
        before = CHECKER.BUILDER.local_files(self.package)
        new = self.commit()
        output = self.dry_run()
        self.assertIn("Would open or update issue: vendor-update blocked: sample", output)
        self.assertIn(f"{self.old}...{new}", output)
        self.assertIn(reason, output)
        self.assertNotIn("Would open or update PR", output)
        self.assertNotIn("Would write issue:", output)
        self.assertEqual(CHECKER.BUILDER.local_files(self.package), before)

    def test_preview_blocks_license_text_change_even_with_same_spdx_id(self):
        put(self.vendor, "LICENSE", MIT + b"\nExtra terms\n")
        self.assert_blocked("Packaged LICENSE files changed")

    def test_preview_blocks_address_change_even_if_builder_accepts_root_forms(self):
        put(self.vendor, "mcp.json", self.mcp.replace(URL, URL.removesuffix("/")))
        self.assert_blocked("Vendor MCP server address changed")

    def test_preview_blocks_builder_refusal(self):
        put(self.vendor, "skills/example/SKILL.md", "No front matter")
        self.assert_blocked("missing skill front matter")

    def test_candidate_checkout_restores_original_package_if_checks_fail(self):
        candidate = self.root / "candidate" / "original"
        live = self.root / "plugins" / candidate.name
        put(live, "ck.json", "checked in")
        put(candidate, "ck.json", "candidate")
        checkout = PROPOSE["checkout_candidate"]
        run = Mock()
        with patch.dict(checkout.__wrapped__.__globals__, {"run": run}), \
             self.assertRaisesRegex(ValueError, "check failed"):
            with checkout(self.root, candidate):
                self.assertEqual((live / "ck.json").read_text(), "candidate")
                raise ValueError("check failed")
        self.assertEqual((live / "ck.json").read_text(), "checked in")
        self.assertEqual((candidate / "ck.json").read_text(), "candidate")
        run.assert_called_once_with(self.root, "git", "reset", "--quiet", "HEAD", "--", "plugins/original")

    def test_shipped_content_ignores_pins_and_version_but_counts_licences(self):
        builder = PROPOSE["BUILDER"]
        before = builder.local_files(self.package)
        files = {path: value for path, value in before.items() if path != "ck.json"}
        ck = json.loads(before["ck.json"][0])
        plugin = json.loads(files["plugin.json"][0])
        upstream = json.loads(files["upstream.json"][0])
        ck["version"] = plugin["version"] = "1.2.10"
        upstream["commit"] = "0" * 40
        files["plugin.json"] = (PROPOSE["json_bytes"](plugin), False)
        files["upstream.json"] = (PROPOSE["json_bytes"](upstream), False)
        files["ck.json"] = (builder.package_manifest(ck, files), False)
        self.assertNotEqual(before["ck.json"], files["ck.json"])
        self.assertNotEqual(before["plugin.json"], files["plugin.json"])
        self.assertNotEqual(before["upstream.json"], files["upstream.json"])
        shipped = PROPOSE["shipped_content"]
        self.assertEqual(shipped(before), shipped(files))

        licence_changed = dict(files)
        licence_changed["LICENSE"] = (files["LICENSE"][0] + b"\nExtra terms\n", False)
        self.assertNotEqual(shipped(before), shipped(licence_changed))

        notice_added = dict(files)
        notice_added["NOTICE"] = (b"Vendor notice\n", False)
        self.assertNotEqual(shipped(before), shipped(notice_added))


class StandInGitHub(PROPOSE["GitHub"]):
    """GitHub REST stand-in backed by memory; git branches use the real GitHub methods."""

    def __init__(self, root, repository="test/plexus", base="main"):
        super().__init__(root, repository, base, "fake-token")
        self.issues = []
        self.labels = []
        self.comments = []
        self.writes = []
        self.next_number = 1

    def api(self, path, *, method="GET", data=None, pages=False):
        if path.startswith("pulls"):
            raise AssertionError(f"pull request API must not be used: {method} {path}")
        if method == "GET":
            if path.startswith("issues?state=open"):
                return [issue for issue in self.issues if issue["state"] == "open"]
            if path.startswith("labels?"):
                return [{"name": name} for name in self.labels]
            if path.startswith("commits/"):
                sha = path.split("/", 1)[1]
                raw = subprocess.check_output(
                    ["git", "-C", str(self.root), "show", "-s", "--format=%an%x00%ae%x00%cn%x00%ce", sha],
                    text=True).strip()
                author_name, author_email, committer_name, committer_email = raw.split("\x00")
                return {"commit": {
                    "author": {"name": author_name, "email": author_email},
                    "committer": {"name": committer_name, "email": committer_email},
                }}
        elif method == "POST" and path == "labels":
            self.writes.append((method, path, data))
            if data["name"] not in self.labels:
                self.labels.append(data["name"])
            return data
        elif method == "POST" and path == "issues":
            self.writes.append((method, path, data))
            number = self.next_number
            self.next_number += 1
            issue = {"number": number, "title": data["title"], "body": data.get("body"),
                     "state": "open", "user": {"login": "github-actions[bot]"},
                     "labels": [{"name": name} for name in data.get("labels", [])]}
            self.issues.append(issue)
            return issue
        elif method == "POST" and path.startswith("issues/") and path.endswith("/comments"):
            self.writes.append((method, path, data))
            self.comments.append((int(path.split("/")[1]), data["body"]))
            return {}
        elif method == "PATCH" and path.startswith("issues/"):
            self.writes.append((method, path, data))
            number = int(path.split("/")[1])
            issue = next(item for item in self.issues if item["number"] == number)
            issue.update(data)
            return issue
        raise AssertionError(f"unexpected GitHub API call: {method} {path}")

    def open_summaries(self):
        return [issue for issue in self.issues
                if issue["title"] == "Vendor plugin updates are waiting" and issue["state"] == "open"
                and issue.get("user", {}).get("login") == "github-actions[bot]"]


class BlockedIssues(unittest.TestCase):
    def test_blocked_updates_only_open_bot_issue_with_exact_title(self):
        github = StandInGitHub(Path("."))
        github.issues.extend([
            {"number": 1, "title": "vendor-update blocked: sample", "state": "open",
             "body": "pr", "user": {"login": "github-actions[bot]"}, "pull_request": {}},
            {"number": 2, "title": "vendor-update blocked: sample", "state": "closed",
             "body": "closed", "user": {"login": "github-actions[bot]"}},
            {"number": 3, "title": "vendor-update blocked: sample-other", "state": "open",
             "body": "other", "user": {"login": "github-actions[bot]"}},
            {"number": 4, "title": "vendor-update blocked: sample", "state": "open",
             "body": "previous", "user": {"login": "github-actions[bot]"}},
        ])
        github.blocked("vendor-update blocked: sample", "new reason")
        self.assertEqual([write[1] for write in github.writes], ["issues/4"])
        self.assertEqual(github.issues[0]["body"], "pr")
        self.assertEqual(github.issues[3]["body"], "new reason")

    def test_persons_blocked_issue_is_left_alone_and_bot_issue_opened(self):
        github = StandInGitHub(Path("."))
        github.issues.append({"number": 7, "title": "vendor-update blocked: sample", "state": "open",
                              "body": "person's issue", "user": {"login": "alice"}, "labels": []})
        github.next_number = 8
        github.blocked("vendor-update blocked: sample", "first reason")
        self.assertEqual(github.issues[0]["body"], "person's issue")
        self.assertEqual(len(github.issues), 2)
        bot_issue = github.issues[1]
        self.assertEqual(bot_issue["user"]["login"], "github-actions[bot]")
        self.assertEqual(bot_issue["body"], "first reason")

        github.writes.clear()
        github.blocked("vendor-update blocked: sample", "first reason")
        self.assertEqual(github.writes, [])
        github.blocked("vendor-update blocked: sample", "second reason")
        self.assertEqual(github.issues[0]["body"], "person's issue")
        self.assertEqual(bot_issue["body"], "second reason")
        self.assertFalse(any("issues/7" in path for _, path, _ in github.writes))


class NightlyPropose(unittest.TestCase):
    NAMES = ("alpha", "beta")
    TITLE = "Vendor plugin updates are waiting"

    def setUp(self):
        scratch = CHECKER.ROOT / "target" / "scratch"
        scratch.mkdir(parents=True, exist_ok=True)
        temporary = tempfile.TemporaryDirectory(dir=scratch)
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name) / "checkout"
        self.root.mkdir()
        self.remote_dir = Path(temporary.name) / "remote.git"
        self.mcp = json.dumps({"mcpServers": {"example": {"url": URL}}})
        self.vendor_dirs = {}
        self.vendor_urls = {}
        self.packages = {}
        self.old_pins = {}
        icons = {name: {"none": {"reason": "Fixture has no logo", "link": "https://example.test/brand"}}
                 for name in self.NAMES}
        put(self.root, "scripts/plugins/icons.json", json.dumps(icons))
        for name in self.NAMES:
            vendor = Path(temporary.name) / f"vendor-{name}"
            vendor.mkdir()
            put(vendor, "LICENSE", MIT)
            put(vendor, "plugin.json", json.dumps({"license": "MIT"}))
            put(vendor, "mcp.json", self.mcp)
            put(vendor, "skills/example/SKILL.md", SKILL)
            package = self.root / "plugins" / name
            put(package, "ck.json", json.dumps({"version": "1.2.9", "license": "MIT", "files": [],
                                                "body": {"capability": {"guide": "skills/guide/SKILL.md"}}}))
            put(package, "plugin.json", json.dumps({"version": "1.2.9", "license": "MIT"}))
            put(package, "mcp.json", self.mcp)
            put(package, "skills/guide/SKILL.md", SKILL.replace("name: example", "name: guide"))
            self.vendor_dirs[name] = vendor
            self.vendor_urls[name] = f"https://example.test/{name}.git"
            self.packages[name] = package

        builders = {id(builder): builder for builder in (CHECKER.BUILDER, PROPOSE["BUILDER"])}
        for builder in builders.values():
            root_patch = patch.object(builder, "ROOT", self.root)
            root_patch.start()
            self.addCleanup(root_patch.stop)

        mappings = [(f"url.{self.vendor_dirs[name].as_uri()}.insteadOf", self.vendor_urls[name])
                    for name in self.NAMES]
        mappings.append((f"url.{self.remote_dir.as_uri()}.insteadOf", "https://github.com/test/plexus.git"))
        mappings.append(("protocol.file.allow", "always"))
        env = {"GIT_CONFIG_COUNT": str(len(mappings)), "GIT_TERMINAL_PROMPT": "0"}
        for index, (key, value) in enumerate(mappings):
            env[f"GIT_CONFIG_KEY_{index}"] = key
            env[f"GIT_CONFIG_VALUE_{index}"] = value
        env_patch = patch.dict(os.environ, env)
        env_patch.start()
        self.addCleanup(env_patch.stop)

        for name in self.NAMES:
            vendor = self.vendor_dirs[name]
            self.git(vendor, "init", "-qb", "main")
            self.git(vendor, "config", "user.name", "Vendor Fixture")
            self.git(vendor, "config", "user.email", "fixture@example.test")
            self.old_pins[name] = self.vendor_commit(name)
            cfg = {"schema": 1, "repository": self.vendor_urls[name], "subdirectory": ".",
                   "manifest": "agent-plugins", "commit": self.old_pins[name], "ref": "main", "license": "MIT"}
            put(self.packages[name], "upstream.json", json.dumps(cfg))
            with contextlib.redirect_stdout(io.StringIO()):
                CHECKER.BUILDER.build(self.packages[name], self.root, check=False)

        subprocess.run(["git", "init", "-q", "--bare", str(self.remote_dir)], check=True)
        subprocess.run(["git", "init", "-q", "-b", "main", str(self.root)], check=True)
        put(self.root, ".gitignore", "target/\n")
        self.root_git("add", "-A")
        self.root_git("-c", "user.name=Fixture", "-c", "user.email=fixture@example.test",
                      "commit", "-qm", "Initial checkout")
        self.root_git("push", "-q", "https://github.com/test/plexus.git", "HEAD:refs/heads/main")

        globals_dict = PROPOSE["propose"].__globals__
        real_run = globals_dict["run"]

        def local_run(root_arg, *args, **kwargs):
            if args[0] == "cargo" or tuple(args[:3]) == ("python3", "-m", "unittest"):
                return ""
            return real_run(root_arg, *args, **kwargs)

        run_patch = patch.dict(globals_dict, {"run": local_run})
        run_patch.start()
        self.addCleanup(run_patch.stop)

    def test_the_plugin_tests_run_with_every_feature_that_they_need(self):
        manifest = (Path(__file__).resolve().parents[2] / "crates/plexus-module/Cargo.toml").read_text()
        block = next(block for block in manifest.split("[[test]]") if 'name = "it"' in block)
        needed = re.search(r"required-features = \[(.*?)\]", block.split("\n[")[0], re.S)
        features = re.findall(r'"([^"]+)"', needed.group(1)) if needed else []
        command = PROPOSE["PLUGIN_TESTS"]
        given = command[command.index("--features") + 1].split(",")
        self.assertEqual(given, [f"plexus-module/{name}" for name in features])

    def git(self, cwd, *args):
        return subprocess.check_output(["git", "-C", str(cwd), *args], text=True).strip()

    def root_git(self, *args):
        return self.git(self.root, *args)

    def vendor_git(self, name, *args):
        return self.git(self.vendor_dirs[name], *args)

    def vendor_commit(self, name):
        self.vendor_git(name, "add", "-A")
        self.vendor_git(name, "commit", "--allow-empty", "-qm", "Vendor fixture")
        return self.vendor_git(name, "rev-parse", "HEAD")

    def move_skill(self, name):
        skill = self.vendor_dirs[name] / "skills" / "example" / "SKILL.md"
        skill.write_text(skill.read_text() + "\nNew upstream prose.\n")
        return self.vendor_commit(name)

    def move_unshipped(self, name):
        put(self.vendor_dirs[name], "docs/maintainer-notes.txt", "Only upstream maintainers read this.\n")
        return self.vendor_commit(name)

    def branch_tip(self, plugin):
        ref = f"refs/heads/vendor-update/{plugin}"
        output = self.root_git("ls-remote", "--heads", "--", "https://github.com/test/plexus.git", ref)
        return output.split("\t", 1)[0] if output else ""

    def land(self, *plugins):
        for plugin in plugins:
            self.root_git("fetch", "-q", "https://github.com/test/plexus.git",
                          f"refs/heads/vendor-update/{plugin}")
            self.root_git("checkout", "-q", "FETCH_HEAD", "--", f"plugins/{plugin}")
        self.root_git("-c", "user.name=Maintainer", "-c", "user.email=maintainer@example.test",
                      "commit", "-qm", "Land vendor updates")
        self.root_git("push", "-q", "https://github.com/test/plexus.git", "HEAD:refs/heads/main")

    def run_propose(self, github=None, report=None):
        if github is None:
            github = StandInGitHub(self.root)
        if report is None:
            report = CHECKER.check(self.root)
        with contextlib.redirect_stdout(io.StringIO()) as output:
            code = PROPOSE["propose"](self.root, github, report)
        return github, code, output.getvalue()

    def test_first_run_opens_issue_with_all_waiting_updates(self):
        for name in self.NAMES:
            self.move_skill(name)
        github, code, _ = self.run_propose()
        self.assertEqual(code, 0)
        issues = github.open_summaries()
        self.assertEqual(len(issues), 1)
        issue = issues[0]
        self.assertEqual(issue["user"]["login"], "github-actions[bot]")
        self.assertEqual(issue["labels"], [{"name": "vendor-update"}])
        body = issue["body"]
        for name in self.NAMES:
            self.assertIn(f"## {name} 1.2.10\n", body)
            self.assertIn(f"https://github.com/test/plexus/compare/main...vendor-update/{name}", body)
            self.assertTrue(self.branch_tip(name))
        self.assertIn("## Skills", body)
        self.assertIn("## Files", body)
        self.assertIn("Publishing is separate and requires human batch approval.", body)

    def test_second_run_without_news_writes_nothing(self):
        for name in self.NAMES:
            self.move_skill(name)
        github, code, _ = self.run_propose()
        self.assertEqual(code, 0)
        self.assertTrue(github.writes)
        tips = {name: self.branch_tip(name) for name in self.NAMES}
        body = github.open_summaries()[0]["body"]
        github.writes.clear()

        _, code, output = self.run_propose(github)
        self.assertEqual(code, 0)
        self.assertIn("identical", output)
        self.assertEqual(github.writes, [])
        self.assertEqual(github.comments, [])
        self.assertEqual(github.open_summaries()[0]["body"], body)
        self.assertEqual({name: self.branch_tip(name) for name in self.NAMES}, tips)

    def test_existing_unlanded_branches_without_issue_are_taken_up(self):
        self.move_skill("beta")
        github, code, _ = self.run_propose()
        self.assertEqual(code, 0)
        tip = self.branch_tip("beta")
        # Earlier run pushed the branch, but no summary issue is open on GitHub.
        github.issues.clear()
        github.writes.clear()
        self.assertIn("vendor-update", github.labels)

        _, code, output = self.run_propose(github)
        self.assertEqual(code, 0)
        self.assertIn("identical", output)
        summaries = github.open_summaries()
        self.assertEqual(len(summaries), 1)
        self.assertIn("## beta 1.2.10\n", summaries[0]["body"])
        self.assertEqual(summaries[0]["labels"], [{"name": "vendor-update"}])
        self.assertEqual(self.branch_tip("beta"), tip)
        self.assertNotIn("labels", [write[1] for write in github.writes])

    def test_one_update_landed_leaves_list_and_its_branch_goes(self):
        for name in self.NAMES:
            self.move_skill(name)
        github, code, _ = self.run_propose()
        self.assertEqual(code, 0)
        number = github.open_summaries()[0]["number"]
        self.land("alpha")
        github.writes.clear()

        _, code, _ = self.run_propose(github)
        self.assertEqual(code, 0)
        issues = github.open_summaries()
        self.assertEqual(len(issues), 1)
        self.assertEqual(issues[0]["number"], number)
        self.assertIn("## beta 1.2.10\n", issues[0]["body"])
        self.assertNotIn("## alpha ", issues[0]["body"])
        self.assertEqual(self.branch_tip("alpha"), "")
        self.assertTrue(self.branch_tip("beta"))
        self.assertEqual([write[0] for write in github.writes], ["PATCH"])

        github.writes.clear()
        _, code, _ = self.run_propose(github)
        self.assertEqual(code, 0)
        self.assertEqual(github.writes, [])
        self.assertEqual(self.branch_tip("alpha"), "")

    def test_all_landed_closes_issue_with_comment(self):
        for name in self.NAMES:
            self.move_skill(name)
        github, code, _ = self.run_propose()
        self.assertEqual(code, 0)
        issue = github.open_summaries()[0]
        self.land("alpha", "beta")
        github.writes.clear()

        _, code, _ = self.run_propose(github)
        self.assertEqual(code, 0)
        self.assertEqual(github.open_summaries(), [])
        self.assertEqual(issue["state"], "closed")
        self.assertEqual(len(github.comments), 1)
        self.assertEqual(github.comments[0][0], issue["number"])
        self.assertTrue(github.comments[0][1].strip())
        self.assertEqual(len(github.writes), 2)
        self.assertEqual(self.branch_tip("alpha"), "")
        self.assertEqual(self.branch_tip("beta"), "")

        github.writes.clear()
        _, code, _ = self.run_propose(github)
        self.assertEqual(code, 0)
        self.assertEqual(github.writes, [])
        self.assertEqual(len(github.comments), 1)

    def test_a_failed_lookup_keeps_the_issue_open(self):
        for name in self.NAMES:
            self.move_skill(name)
        github, code, _ = self.run_propose()
        self.assertEqual(code, 0)
        github.writes.clear()

        unread = {"updates": [], "blocked": [],
                  "errors": [{"plugin": name, "reason": "lookup failed"} for name in self.NAMES]}
        _, code, _ = self.run_propose(github, unread)
        self.assertEqual(code, 1)
        self.assertEqual(github.writes, [])
        self.assertEqual(len(github.open_summaries()), 1)

    def test_branch_with_foreign_commit_stays_and_is_logged(self):
        self.move_skill("alpha")
        github, code, _ = self.run_propose()
        self.assertEqual(code, 0)
        self.land("alpha")

        self.root_git("fetch", "-q", "https://github.com/test/plexus.git", "refs/heads/vendor-update/alpha")
        tree = self.root_git("rev-parse", "FETCH_HEAD^{tree}")
        tip = self.root_git("rev-parse", "FETCH_HEAD")
        foreign = self.root_git("-c", "user.name=Alice", "-c", "user.email=alice@example.test",
                                "commit-tree", tree, "-p", tip, "-m", "Human commit on proposal branch")
        self.root_git("push", "-q", "https://github.com/test/plexus.git",
                      f"{foreign}:refs/heads/vendor-update/alpha")
        self.assertEqual(self.branch_tip("alpha"), foreign)

        _, code, output = self.run_propose(github)
        self.assertEqual(code, 0)
        self.assertEqual(self.branch_tip("alpha"), foreign)
        self.assertIn("vendor-update/alpha", output)
        self.assertIn("not from this job", output)
        self.assertEqual(github.open_summaries(), [])
        self.assertEqual(github.issues[0]["state"], "closed")

    def test_persons_issue_is_left_alone_and_separate_one_opened(self):
        github = StandInGitHub(self.root)
        github.issues.append({"number": 41, "title": self.TITLE, "body": "Person's notes", "state": "open",
                              "user": {"login": "alice"}, "labels": []})
        github.next_number = 42
        self.move_skill("alpha")
        _, code, _ = self.run_propose(github)
        self.assertEqual(code, 0)
        person_issue = github.issues[0]
        self.assertEqual(person_issue["body"], "Person's notes")
        self.assertEqual(person_issue["state"], "open")
        self.assertEqual(person_issue["labels"], [])
        summaries = github.open_summaries()
        self.assertEqual(len(summaries), 1)
        self.assertEqual(summaries[0]["number"], 42)
        self.assertEqual(summaries[0]["user"]["login"], "github-actions[bot]")
        self.assertEqual(summaries[0]["labels"], [{"name": "vendor-update"}])
        self.assertIn("## alpha 1.2.10\n", summaries[0]["body"])
        self.assertEqual(len([issue for issue in github.issues if issue["title"] == self.TITLE
                              and issue["state"] == "open"]), 2)
        self.assertFalse(any("issues/41" in path for _, path, _ in github.writes))

        github.writes.clear()
        _, code, _ = self.run_propose(github)
        self.assertEqual(code, 0)
        self.assertEqual(github.writes, [])
        self.assertEqual(person_issue["body"], "Person's notes")
        self.assertEqual(person_issue["state"], "open")

    def test_persons_open_issue_is_not_closed_when_nothing_waits(self):
        github = StandInGitHub(self.root)
        github.issues.append({"number": 5, "title": self.TITLE, "body": "Person's notes", "state": "open",
                              "user": {"login": "alice"}, "labels": []})
        _, code, _ = self.run_propose(github)
        self.assertEqual(code, 0)
        self.assertEqual(github.writes, [])
        self.assertEqual(github.issues[0]["state"], "open")

    def test_own_commit_accepts_bot_author_or_committer_only(self):
        github = StandInGitHub(self.root)
        bot = ("github-actions[bot]", "41898282+github-actions[bot]@users.noreply.github.com")
        human = ("Alice", "alice@example.test")
        tree = self.root_git("rev-parse", "HEAD^{tree}")
        parent = self.root_git("rev-parse", "HEAD")

        def commit_with(author, committer):
            env = dict(os.environ, GIT_AUTHOR_NAME=author[0], GIT_AUTHOR_EMAIL=author[1],
                       GIT_COMMITTER_NAME=committer[0], GIT_COMMITTER_EMAIL=committer[1])
            return subprocess.check_output(
                ["git", "-C", str(self.root), "commit-tree", tree, "-p", parent, "-m", "test"],
                env=env, text=True).strip()

        self.assertTrue(github.own_commit(commit_with(bot, bot)))
        self.assertTrue(github.own_commit(commit_with(bot, human)))
        self.assertTrue(github.own_commit(commit_with(human, bot)))
        self.assertFalse(github.own_commit(commit_with(human, human)))

    def test_one_lookup_failure_does_not_stop_others_and_run_fails(self):
        self.move_skill("alpha")
        self.move_skill("beta")
        cfg = json.loads((self.packages["alpha"] / "upstream.json").read_text())
        cfg["ref"] = "missing-branch"
        put(self.packages["alpha"], "upstream.json", json.dumps(cfg))
        self.root_git("add", "plugins/alpha/upstream.json")
        self.root_git("-c", "user.name=Fixture", "-c", "user.email=fixture@example.test",
                      "commit", "-qm", "Break alpha upstream ref")
        self.root_git("push", "-q", "https://github.com/test/plexus.git", "HEAD:refs/heads/main")

        github, code, output = self.run_propose()
        self.assertEqual(code, 1)
        self.assertIn("Upstream lookup failed:", output)
        self.assertNotIn("Could not report beta", output)
        self.assertTrue(self.branch_tip("beta"))
        self.assertEqual(self.branch_tip("alpha"), "")
        summaries = github.open_summaries()
        self.assertEqual(len(summaries), 1)
        self.assertIn("## beta 1.2.10\n", summaries[0]["body"])
        self.assertNotIn("## alpha ", summaries[0]["body"])

    def test_one_report_failure_does_not_stop_others_and_run_fails(self):
        self.move_skill("alpha")
        self.move_skill("beta")
        github = StandInGitHub(self.root)
        real_push = github.push_branch

        def push_some(plugin, title, relative):
            if plugin == "alpha":
                raise ValueError("simulated push rejection")
            return real_push(plugin, title, relative)

        with patch.object(github, "push_branch", side_effect=push_some):
            _, code, output = self.run_propose(github)
        self.assertEqual(code, 1)
        self.assertIn("Could not report alpha:", output)
        self.assertTrue(self.branch_tip("beta"))
        self.assertEqual(self.branch_tip("alpha"), "")
        summaries = github.open_summaries()
        self.assertEqual(len(summaries), 1)
        self.assertIn("## beta 1.2.10\n", summaries[0]["body"])
        self.assertNotIn("## alpha ", summaries[0]["body"])

    def test_empty_update_creates_no_branch_or_entry_and_logs(self):
        self.move_unshipped("alpha")
        self.move_skill("beta")
        before_pin = json.loads((self.packages["alpha"] / "upstream.json").read_text())["commit"]
        github, code, output = self.run_propose()
        self.assertEqual(code, 0)
        self.assertIn("alpha: upstream moved, nothing we ship changed", output.splitlines())
        self.assertEqual(self.branch_tip("alpha"), "")
        self.assertTrue(self.branch_tip("beta"))
        summaries = github.open_summaries()
        self.assertEqual(len(summaries), 1)
        self.assertIn("## beta 1.2.10\n", summaries[0]["body"])
        self.assertNotIn("## alpha ", summaries[0]["body"])
        self.assertNotIn("vendor-update/alpha", summaries[0]["body"])
        after_pin = json.loads((self.packages["alpha"] / "upstream.json").read_text())["commit"]
        self.assertEqual(before_pin, after_pin)

    def test_empty_update_deletes_existing_bot_branch(self):
        head = self.root_git("rev-parse", "HEAD")
        tree = self.root_git("rev-parse", "HEAD^{tree}")
        tip = self.root_git("-c", "user.name=github-actions[bot]", "-c",
                            "user.email=41898282+github-actions[bot]@users.noreply.github.com",
                            "commit-tree", tree, "-p", head, "-m", "vendor-update: alpha 1.2.10")
        self.root_git("push", "-q", "https://github.com/test/plexus.git", f"{tip}:refs/heads/vendor-update/alpha")
        self.assertEqual(self.branch_tip("alpha"), tip)

        self.move_unshipped("alpha")
        github, code, output = self.run_propose()
        self.assertEqual(code, 0)
        self.assertIn("alpha: upstream moved, nothing we ship changed", output.splitlines())
        self.assertEqual(self.branch_tip("alpha"), "")
        self.assertEqual(github.open_summaries(), [])

    def test_empty_update_branch_with_foreign_commit_stays(self):
        head = self.root_git("rev-parse", "HEAD")
        tree = self.root_git("rev-parse", "HEAD^{tree}")
        tip = self.root_git("-c", "user.name=Alice", "-c", "user.email=alice@example.test",
                            "commit-tree", tree, "-p", head, "-m", "Human commit")
        self.root_git("push", "-q", "https://github.com/test/plexus.git", f"{tip}:refs/heads/vendor-update/alpha")

        self.move_unshipped("alpha")
        github, code, output = self.run_propose()
        self.assertEqual(code, 0)
        self.assertEqual(self.branch_tip("alpha"), tip)
        self.assertIn("vendor-update/alpha", output)
        self.assertIn("not from this job", output)
        self.assertEqual(github.open_summaries(), [])

    def test_licence_notice_change_is_proposed(self):
        notice = "Vendor notice text shipped with the package.\n"
        put(self.vendor_dirs["alpha"], "NOTICE", notice)
        self.vendor_commit("alpha")
        github, code, _ = self.run_propose()
        self.assertEqual(code, 0)
        self.assertTrue(self.branch_tip("alpha"))
        summaries = github.open_summaries()
        self.assertEqual(len(summaries), 1)
        self.assertIn("## alpha 1.2.10\n", summaries[0]["body"])
        self.assertIn("- `NOTICE`", summaries[0]["body"])
        shipped = self.root_git("show", f"{self.branch_tip('alpha')}:plugins/alpha/NOTICE")
        self.assertEqual(shipped, notice.strip())

    def test_license_text_change_is_blocked_without_failing_run(self):
        put(self.vendor_dirs["alpha"], "LICENSE", MIT + b"\nExtra terms\n")
        self.vendor_commit("alpha")
        github, code, _ = self.run_propose()
        self.assertEqual(code, 0)
        self.assertEqual(self.branch_tip("alpha"), "")
        self.assertEqual(github.open_summaries(), [])
        blocked = [issue for issue in github.issues if issue["title"] == "vendor-update blocked: alpha"]
        self.assertEqual(len(blocked), 1)
        self.assertEqual(blocked[0]["user"]["login"], "github-actions[bot]")
        self.assertIn("Packaged LICENSE files changed", blocked[0]["body"])


class SummaryBodyTests(unittest.TestCase):
    def item(self, name, body, compact=None):
        return {"plugin": name, "version": "1.2.10", "body": body,
                "compact": compact or f"Summary for {name}. Open the comparison link above."}

    def test_shortens_largest_plugins_and_keeps_small_ones(self):
        huge = "\n".join(f"- `skills/example/reference-document-{index:04d}.md`" for index in range(3000))
        items = [self.item("small", "SMALL FULL DETAIL\n\n- `a`"),
                 self.item("large", huge, "Large detail shortened; see the comparison link above.")]
        full = PROPOSE["summary_body"](items, "test/plexus", "main", limit=10**9)
        self.assertGreater(len(full), 65536)
        self.assertNotIn("shortened", full.lower())

        body = PROPOSE["summary_body"](items, "test/plexus", "main")
        self.assertLessEqual(len(body), 65536)
        self.assertLessEqual(len(body.encode("utf-8")), 65536)
        self.assertIn("shortened", body.lower())
        self.assertIn("SMALL FULL DETAIL\n\n- `a`", body)
        self.assertIn("more (see the comparison link above)", body)
        self.assertNotIn("reference-document-2999", body)
        for name in ("large", "small"):
            self.assertIn(f"## {name} 1.2.10", body)
            self.assertIn(f"https://github.com/test/plexus/compare/main...vendor-update/{name}", body)

    def test_falls_back_to_compact_summary_when_trimming_is_not_enough(self):
        lists = ["## Files\n"]
        for section in range(100):
            lists.append(f"### List {section}\n")
            lists.extend(f"- `skills/example/reference-document-{section:02d}-{index:04d}.md`"
                         for index in range(30))
        huge = "\n\n".join(lists)
        items = [self.item("huge", huge, "Compact large summary; open the comparison link above.")]
        body = PROPOSE["summary_body"](items, "test/plexus", "main")
        self.assertLessEqual(len(body.encode("utf-8")), 65536)
        self.assertIn("Compact large summary; open the comparison link above.", body)
        self.assertIn("shortened", body.lower())
        self.assertIn("https://github.com/test/plexus/compare/main...vendor-update/huge", body)

    def test_partial_trimming_keeps_largest_notice_with_link(self):
        huge = "## Files\n\n### Added\n\n" + "\n".join(
            f"- `skills/example/reference-document-{index:04d}.md`" for index in range(2000))
        body = PROPOSE["summary_body"]([self.item("huge", huge)], "test/plexus", "main")
        self.assertLessEqual(len(body.encode("utf-8")), 65536)
        self.assertIn("more (see the comparison link above)", body)
        self.assertIn("shortened", body.lower())

    def test_never_fails_or_exceeds_limit_on_extreme_bodies(self):
        items = [self.item(f"plugin-{index:02d}", "é".join(f"- `skills/x/f{j}`" for j in range(500)),
                           compact=f"Compact summary for plugin-{index:02d} with link above.")
                 for index in range(40)]
        body = PROPOSE["summary_body"](items, "test/plexus", "main")
        self.assertLessEqual(len(body.encode("utf-8")), 65536)
        tiny = PROPOSE["summary_body"](items, "test/plexus", "main", limit=3000)
        self.assertLessEqual(len(tiny.encode("utf-8")), 3000)

    def test_order_of_waiting_items_does_not_change_body(self):
        items = [self.item("beta", "body b"), self.item("alpha", "body a")]
        forward = PROPOSE["summary_body"](items, "test/plexus", "main")
        reverse = PROPOSE["summary_body"](list(reversed(items)), "test/plexus", "main")
        self.assertEqual(forward, reverse)
