"""Cargo shard selection and fail-closed execution regressions."""

import importlib.util
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

REPO = Path(__file__).resolve().parents[2]
SCRIPT = REPO / "scripts/ci_test_shard.py"
SPEC = importlib.util.spec_from_file_location("ci_test_shard", SCRIPT)
if SPEC is None or SPEC.loader is None:
    raise RuntimeError("could not load the Cargo shard runner")
SHARD = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(SHARD)


class CiTestShardTests(unittest.TestCase):
    def test_library_and_release_commands_keep_their_original_single_target_shape(self):
        self.assertEqual(SHARD.commands_for("core-lib"), [[
            "cargo", "test", "--locked", "-p", "plexus-core",
            "--features", "plexus-core/test-support", "--lib", "--no-fail-fast",
        ]])
        self.assertEqual(SHARD.commands_for("module-lib"), [[
            "cargo", "test", "--locked", "-p", "plexus-module",
            "--features", "plexus-module/test-support", "--lib", "--no-fail-fast",
        ]])
        self.assertEqual(SHARD.commands_for("workspace"), [[
            "cargo", "test", "--locked", "--workspace",
            "--features", "plexus-module/test-support", "--no-fail-fast",
        ]])

    def test_the_rest_is_one_build_of_the_whole_workspace(self):
        commands = SHARD.commands_for("workspace-rest")
        self.assertEqual(len(commands), 1)
        command = commands[0]
        workspace = SHARD.commands_for("workspace")[0]
        # The same command as for all tests, apart from how programs start, so
        # no target can be missing from the selection.
        self.assertEqual(command[:2], ["cargo", "--config"])
        self.assertEqual([command[0], *command[3:]], workspace)
        key, runner = command[2].split("=", 1)
        self.assertEqual(key, "target.'cfg(all())'.runner")
        self.assertEqual(json.loads(runner), [
            sys.executable, str(REPO / "scripts/lib/skip-library-tests.py"),
            "plexus-core", "plexus-module", "--"])

    def test_the_rest_leaves_out_what_the_two_library_groups_run_and_nothing_else(self):
        groups = [SHARD.commands_for(name)[0] for name in ("core-lib", "module-lib")]
        self.assertEqual([group[group.index("-p") + 1] for group in groups], list(SHARD.SHARDED_PACKAGES))
        runner = json.loads(SHARD.commands_for("workspace-rest")[0][2].split("=", 1)[1])
        with tempfile.TemporaryDirectory() as folder:
            for name, starts in [
                ("plexus_core-0123456789abcdef", False),
                ("plexus_module-0123456789abcdef", False),
                ("plexus_probe-0123456789abcdef", True),
                ("plexus_conformance-0123456789abcdef", True),
                ("ck_plexus-0123456789abcdef", True),
                ("ck_plexus_admin-0123456789abcdef", True),
                ("it-0123456789abcdef", True),
                ("governance-0123456789abcdef", True),
                ("migration_rehearsal-0123456789abcdef", True),
                # Names that only begin like a library that is left out.
                ("plexus_core_golden-0123456789abcdef", True),
                ("rust_out", True),
            ]:
                with self.subTest(program=name):
                    program = Path(folder) / name
                    program.write_text('#!/bin/sh\necho "started $*"\nexit 7\n')
                    program.chmod(0o755)
                    result = subprocess.run([*runner, str(program), "--list"], capture_output=True, text=True)
                    self.assertEqual(result.returncode, 7 if starts else 0, result.stderr)
                    # A program that isn't started is named, never left out in silence.
                    self.assertIn("started --list" if starts else "left to its own group", result.stdout)

    def test_the_runner_knows_windows_program_names(self):
        spec = importlib.util.spec_from_file_location("runner", REPO / "scripts/lib/skip-library-tests.py")
        assert spec is not None and spec.loader is not None
        runner = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(runner)
        self.assertEqual(runner.library_of(r"D:\a\target\debug\deps\plexus_core-0123456789abcdef.exe"), "plexus-core")
        self.assertEqual(runner.library_of(r"D:\a\target\debug\deps\ck_plexus-0123456789abcdef.exe"), "ck-plexus")

    def test_no_integration_test_can_be_skipped_for_want_of_the_test_feature(self):
        packages = json.loads(subprocess.run(
            ["cargo", "metadata", "--locked", "--no-deps", "--format-version", "1"],
            check=True, capture_output=True, text=True, cwd=REPO).stdout)["packages"]
        for package in packages:
            if package["name"] not in SHARD.SHARDED_PACKAGES:
                continue
            with self.subTest(package=package["name"]):
                # Naming a test without the feature is then an error of Cargo's,
                # and without a name the library tests stop the command.
                tests = [target for target in package["targets"] if "test" in target["kind"]]
                self.assertTrue(tests)
                for target in tests:
                    self.assertEqual(target.get("required-features"), ["test-support"], target["name"])
                library = (Path(package["manifest_path"]).parent / "src/lib.rs").read_text()
                self.assertIn('#[cfg(all(test, not(feature = "test-support")))]\ncompile_error!(', library)
                self.assertIn(f"-p {package['name']} --features {package['name']}/test-support", library)
                # A crate that names itself is built twice for each run of its tests.
                self.assertNotIn(package["name"], [dependency["name"] for dependency in package["dependencies"]])

    def test_list_mode_only_appends_the_standard_harness_list_flag(self):
        run = Mock(return_value=Mock(returncode=0))
        with patch.object(SHARD.subprocess, "run", run):
            self.assertEqual(SHARD.main(["core-lib", "--list"]), 0)
        self.assertEqual(run.call_args.args[0], [
            "cargo", "test", "--locked", "-p", "plexus-core",
            "--features", "plexus-core/test-support", "--lib", "--no-fail-fast",
            "--", "--list",
        ])

    def test_one_failed_cargo_command_does_not_suppress_the_others(self):
        commands = [["cargo", "one"], ["cargo", "two"], ["cargo", "three"]]
        run = Mock(side_effect=[Mock(returncode=1), Mock(returncode=0), Mock(returncode=2)])
        with patch.object(SHARD, "commands_for", return_value=commands), \
                patch.object(SHARD.subprocess, "run", run):
            self.assertEqual(SHARD.main(["workspace-rest"]), 1)
        self.assertEqual(run.call_count, 3)


if __name__ == "__main__":
    unittest.main()
