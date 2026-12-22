import contextlib
import importlib.util
import io
import json
import os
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
        with patch.dict(main.__globals__, {"ROOT": self.root}), contextlib.redirect_stdout(io.StringIO()) as output:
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
        self.assertIn("Would open or update PR: vendor-update: sample 1.2.10", output)
        self.assertIn(f"{self.old}...{new}", output)
        self.assertIn("## Skills\n\n### Added\n\n- `added`\n\n### Changed\n\n- `example`\n\n### Removed\n\n- `gone`", output)
        self.assertIn("### Added\n\n- `skills/added/SKILL.md`", output)
        self.assertIn("### Removed\n\n- `skills/example/old.txt`\n- `skills/gone/SKILL.md`", output)
        self.assertNotIn("Would open or update issue", output)
        self.assertNotIn("assets/icon.png", output)
        self.assertEqual(CHECKER.BUILDER.local_files(self.package), before)

    def assert_blocked(self, reason):
        before = CHECKER.BUILDER.local_files(self.package)
        new = self.commit()
        output = self.dry_run()
        self.assertIn("Would open or update issue: vendor-update blocked: sample", output)
        self.assertIn(f"{self.old}...{new}", output)
        self.assertIn(reason, output)
        self.assertNotIn("Would open or update PR", output)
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


class GitHubProposals(unittest.TestCase):
    def test_new_pr_pushes_to_reserved_branch_and_labels_it(self):
        github = PROPOSE["GitHub"](Path("."), "test/plexus", "main", "fake-token")
        pr = {"number": 5, "labels": [], "html_url": "example"}
        run = Mock(side_effect=["base", "", "tree", "commit", ""])
        with patch.object(github, "branch_tip", side_effect=["base", ""]), \
             patch.object(github, "api", side_effect=[[], pr, [], {}, {}]) as api, \
             patch("builtins.print"), \
             patch.dict(github.propose.__globals__, {"run": run}):
            github.propose("sample", "title", "body", "plugins/sample")
        ref = "refs/heads/vendor-update/sample"
        self.assertEqual(run.call_args.args[-5:], ("push", f"--force-with-lease={ref}:", "--",
                                                  "https://github.com/test/plexus.git", f"commit:{ref}"))
        self.assertEqual(api.call_args_list[1].args, ("pulls",))
        self.assertEqual(api.call_args_list[1].kwargs, {
            "method": "POST", "data": {"title": "title", "body": "body", "head": "vendor-update/sample", "base": "main"},
        })
        self.assertEqual(api.call_args.args, ("issues/5/labels",))
        self.assertEqual(api.call_args.kwargs, {"method": "POST", "data": {"labels": ["vendor-update"]}})

    def test_identical_existing_pr_skips_push_and_api_writes(self):
        github = PROPOSE["GitHub"](Path("."), "test/plexus", "main", "fake-token")
        pr = {"title": "title", "body": "body", "state": "open",
              "labels": [{"name": "vendor-update"}], "html_url": "example"}
        run = Mock(side_effect=["base", "", "tree", "", "old", ""])
        with patch.object(github, "branch_tip", side_effect=["base", "old"]), \
             patch.object(github, "api", return_value=[pr]) as api, \
             patch("builtins.print"), \
             patch.dict(github.propose.__globals__, {"run": run}):
            github.propose("sample", "title", "body", "plugins/sample")
        self.assertEqual(run.call_args_list[-1].args[1:4], ("git", "diff-tree", "-r"))
        api.assert_called_once_with("pulls?state=all&head=test%3Avendor-update%2Fsample&base=main")

    def test_identical_closed_pr_is_not_recreated(self):
        github = PROPOSE["GitHub"](Path("."), "test/plexus", "main", "fake-token")
        run = Mock(side_effect=["base", "", "tree", "", "old", ""])
        with patch.object(github, "branch_tip", side_effect=["base", "old"]), \
             patch.object(github, "api", return_value=[{"state": "closed", "head": {"sha": "old"}}]) as api, \
             patch("builtins.print"), \
             patch.dict(github.propose.__globals__, {"run": run}):
            github.propose("sample", "title", "body", "plugins/sample")
            self.assertEqual(run.call_args_list[-1].args[1:4], ("git", "diff-tree", "-r"))
        api.assert_called_once_with("pulls?state=all&head=test%3Avendor-update%2Fsample&base=main")

    def test_blocked_issue_updates_exact_open_title(self):
        github = PROPOSE["GitHub"](Path("."), "test/plexus", "main", "fake-token")
        with patch.object(github, "api", side_effect=[[
            {"title": "vendor-update blocked: sample", "number": 1, "pull_request": {}},
            {"title": "vendor-update blocked: sample-other", "number": 2},
            {"title": "vendor-update blocked: sample", "number": 3, "body": "previous"},
        ], None]) as api:
            github.blocked("vendor-update blocked: sample", "new reason")
        self.assertEqual(api.call_args.args, ("issues/3",))
        self.assertEqual(api.call_args.kwargs, {"method": "PATCH", "data": {"body": "new reason"}})
