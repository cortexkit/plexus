"""Cargo shard selection and fail-closed execution regressions."""

import importlib.util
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
            "cargo", "test", "--locked", "-p", "plexus-core", "--lib", "--no-fail-fast",
        ]])
        self.assertEqual(SHARD.commands_for("module-lib"), [[
            "cargo", "test", "--locked", "-p", "plexus-module", "--lib", "--no-fail-fast",
        ]])
        self.assertEqual(SHARD.commands_for("workspace"), [[
            "cargo", "test", "--locked", "--workspace", "--no-fail-fast",
        ]])

    def test_rest_selectors_cover_every_non_library_target_without_the_two_lib_unit_binaries(self):
        metadata = SHARD.load_metadata()
        commands = SHARD.commands_for("workspace-rest", metadata=metadata)
        self.assertEqual(len(commands), 4)
        self.assertEqual(commands[0], [
            "cargo", "test", "--locked", "--workspace", "--exclude", "plexus-core",
            "--exclude", "plexus-module", "--no-fail-fast",
        ])
        self.assertEqual(commands[1], [
            "cargo", "build", "--locked", "-p", "plexus-core", "-p", "plexus-module", "--examples",
        ])
        selected = commands[2]
        self.assertNotIn("--lib", selected)
        for package in metadata["packages"]:
            if package["name"] not in SHARD.SHARDED_PACKAGES:
                continue
            for target in package["targets"]:
                kinds = set(target["kind"])
                if "test" in kinds and target["test"]:
                    flag = "--test"
                elif "bin" in kinds and target["test"]:
                    flag = "--bin"
                elif "example" in kinds and target["test"]:
                    flag = "--example"
                else:
                    continue
                self.assertIn((flag, target["name"]), list(zip(selected, selected[1:])), package["name"])
        self.assertEqual(commands[3], [
            "cargo", "test", "--locked", "-p", "plexus-core", "-p", "plexus-module",
            "--doc", "--no-fail-fast",
        ])

    def test_planted_metadata_excludes_test_false_launcher_but_compiles_both_example_shapes(self):
        def package(name, targets):
            return {"name": name, "targets": targets}

        def target(name, kind, test):
            return {"name": name, "kind": [kind], "test": test}

        metadata = {"packages": [
            package("plexus-core", [
                target("plexus_core", "lib", True),
                target("core_integration", "test", True),
                target("core_example_compiled", "example", False),
                target("core_example_run", "example", True),
            ]),
            package("plexus-module", [
                target("plexus_module", "lib", True),
                target("module_bin", "bin", True),
                target("test_launcher", "bin", False),
                target("module_integration", "test", True),
            ]),
        ]}
        commands = SHARD.commands_for("workspace-rest", metadata=metadata)
        self.assertEqual(commands[1], [
            "cargo", "build", "--locked", "-p", "plexus-core", "-p", "plexus-module", "--examples",
        ])
        selected = commands[2]
        self.assertEqual(selected[7:], [
            "--test", "core_integration",
            "--example", "core_example_run",
            "--bin", "module_bin",
            "--test", "module_integration",
            "--no-fail-fast",
        ])
        self.assertNotIn("test_launcher", selected)
        self.assertNotIn("core_example_compiled", selected)
        self.assertNotIn("plexus_core", selected)
        self.assertNotIn("plexus_module", selected)

    def test_list_mode_only_appends_the_standard_harness_list_flag(self):
        run = Mock(return_value=Mock(returncode=0))
        with patch.object(SHARD.subprocess, "run", run):
            self.assertEqual(SHARD.main(["core-lib", "--list"]), 0)
        self.assertEqual(run.call_args.args[0], [
            "cargo", "test", "--locked", "-p", "plexus-core", "--lib", "--no-fail-fast",
            "--", "--list",
        ])

    def test_one_failed_cargo_group_does_not_suppress_the_other_rest_groups(self):
        commands = [["cargo", "one"], ["cargo", "two"], ["cargo", "three"]]
        run = Mock(side_effect=[Mock(returncode=1), Mock(returncode=0), Mock(returncode=2)])
        with patch.object(SHARD, "commands_for", return_value=commands), \
                patch.object(SHARD.subprocess, "run", run):
            self.assertEqual(SHARD.main(["workspace-rest"]), 1)
        self.assertEqual(run.call_count, 3)


if __name__ == "__main__":
    unittest.main()
