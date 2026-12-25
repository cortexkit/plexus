"""Public-CI security policy and runner-allocation regressions."""

import json
import unittest

from test_scripts import REPO, load_gates_module


WINDOWS_ACTION = "./.github/actions/windows-tests"


class PublicCiTests(unittest.TestCase):
    def setUp(self):
        parser = load_gates_module().parse_workflow
        self.workflow = parser(str(REPO / ".github/workflows/ci.yml"))
        self.jobs = self.workflow["jobs"]
        self.steps = [step for job in self.jobs.values() for step in job["steps"]]
        self.windows_document = parser(str(REPO / WINDOWS_ACTION / "action.yml"))
        self.windows_action = self.windows_document["runs"]

    def test_workflow_has_read_only_permissions_and_unpersisted_checkout_credentials(self):
        permissions = self.workflow["permissions"]
        self.assertEqual(permissions, {"contents": "read", "actions": "read"})
        for name, job in self.jobs.items():
            with self.subTest(job=name):
                self.assertEqual(job.get("permissions", permissions), permissions)
                checkouts = [step for step in job["steps"] if step.get("uses", "").startswith("actions/checkout@")]
                self.assertTrue(checkouts, "the job must check out the reviewed commit")
                for checkout in checkouts:
                    self.assertEqual(checkout["with"]["persist-credentials"], "false")
                    self.assertNotIn("ref", checkout["with"])
                    self.assertNotIn("repository", checkout["with"])
        for step in self.windows_action["steps"]:
            if step.get("uses", "").startswith("actions/checkout@"):
                self.assertEqual(step["with"]["persist-credentials"], "false")

    def test_every_action_is_sha_pinned(self):
        for step in self.steps:
            action = step.get("uses")
            if action is not None and action != WINDOWS_ACTION:
                self.assertRegex(action, r"^[\w/-]+@[0-9a-f]{40}$")
        # The local entry point is versioned by the checkout. Its external
        # dependencies do not share that pin and must name their own SHAs.
        self.assertEqual(self.windows_action["using"], "composite")
        for step in self.windows_action["steps"]:
            if "uses" in step:
                self.assertRegex(step["uses"], r"^[\w/-]+@[0-9a-f]{40}$")

    def test_train_preconditions_are_separate_and_preserve_the_test_gate(self):
        plan = self.jobs["plan"]
        self.assertEqual(plan["name"], "Train preconditions")
        plan_steps = plan["steps"]
        names = [step.get("name") for step in plan_steps]
        self.assertLess(names.index("Train preconditions"),
                        names.index("Check for an already successful train run"))
        self.assertIn("./scripts/check-train-preconditions.sh", [step.get("run") for step in plan_steps])
        for name in ("test", "windows", "macos"):
            with self.subTest(job=name):
                self.assertEqual(self.jobs[name].get("needs"), "plan")
                self.assertEqual(self.jobs[name].get("if"), "needs.plan.outputs.skip-test != 'true'")
        self.assertEqual(self.jobs["test"]["timeout-minutes"], "40")
        self.assertEqual(set(self.jobs), {"plan", "test", "guest", "windows", "macos"})
        self.assertEqual(load_gates_module().precondition_failures(self.workflow), [])

    def test_windows_runs_three_shards_on_both_native_runners(self):
        job = self.jobs["windows"]
        self.assertEqual(job["name"], "Test (${{ matrix.target }} / ${{ matrix.shard }})")
        self.assertEqual(job["runs-on"], "${{ matrix.runner }}")
        expected = [
            {"target": target, "runner": runner, "shard": shard, "timeout_minutes": timeout}
            for target, runner in (("windows-x64", "windows-latest"), ("windows-arm64", "windows-11-arm"))
            for shard, timeout in (("core-lib", "60"), ("module-lib", "55"), ("workspace-rest", "45"))
        ]
        self.assertCountEqual(job["strategy"]["matrix"]["include"], expected)
        self.assertEqual(job["strategy"]["fail-fast"], "false")
        self.assertEqual(job["timeout-minutes"], "${{ matrix.timeout_minutes }}")
        self.assertNotIn("continue-on-error", job)
        uses = [step.get("uses", "") for step in job["steps"]]
        checkout = next(i for i, action in enumerate(uses) if action.startswith("actions/checkout@"))
        toolchain = next(i for i, action in enumerate(uses) if action.startswith("dtolnay/rust-toolchain@"))
        cache = next(i for i, action in enumerate(uses) if action.startswith("actions/cache@"))
        gate = uses.index(WINDOWS_ACTION)
        self.assertLess(checkout, toolchain)
        self.assertLess(toolchain, cache)
        self.assertLess(cache, gate)
        self.assertIn("target", job["steps"][cache]["with"]["path"])
        self.assertIn("${{ matrix.shard }}", job["steps"][cache]["with"]["key"])
        self.assertEqual(job["steps"][gate]["with"]["shard"], "${{ matrix.shard }}")
        suite = next(step for step in self.windows_action["steps"]
                     if step.get("run") == 'bash scripts/ci-test-shard.sh "$TEST_SHARD"')
        self.assertEqual(suite["shell"], "bash")
        self.assertEqual(suite["env"]["TEST_SHARD"], "${{ inputs.shard }}")
        self.assertEqual(suite["env"]["RUST_TEST_THREADS"], "8")
        self.assertEqual(self.windows_document["inputs"]["shard"]["default"], "workspace")
        for step in (job["steps"][checkout], job["steps"][toolchain], job["steps"][gate], suite):
            self.assertNotIn("if", step)
            self.assertNotIn("continue-on-error", step)

    def test_macos_runs_the_same_shards_with_native_nats_and_cache(self):
        job = self.jobs["macos"]
        self.assertEqual(job["runs-on"], "macos-15")
        self.assertCountEqual(job["strategy"]["matrix"]["include"], [
            {"target": "macos-arm64", "shard": shard, "timeout_minutes": timeout}
            for shard, timeout in (("core-lib", "60"), ("module-lib", "55"), ("workspace-rest", "45"))
        ])
        self.assertEqual(job["steps"][0]["uses"].split("@")[0], "actions/checkout")
        self.assertIn("aarch64-apple-darwin", next(step["run"] for step in job["steps"]
                      if step.get("name") == "Check native Rust architecture"))
        self.assertTrue(any(step.get("run") == "bash scripts/install-nats-server.sh" for step in job["steps"]))
        shard_step = next(step for step in job["steps"] if step.get("name") == "Run the selected workspace tests")
        self.assertEqual(shard_step["env"]["TEST_SHARD"], "${{ matrix.shard }}")
        self.assertEqual(shard_step["run"], 'bash scripts/ci-test-shard.sh "$TEST_SHARD"')
        cache = next(step for step in job["steps"] if step.get("uses", "").startswith("actions/cache@"))
        self.assertIn("${{ matrix.shard }}", cache["with"]["key"])
        self.assertIn("NATS_SERVER_DARWIN_ARM64_SHA256", self.workflow["env"])
        self.assertRegex(self.workflow["env"]["NATS_SERVER_DARWIN_ARM64_SHA256"], r"^[0-9a-f]{64}$")

    def test_required_check_inventory_matches_the_guest_and_every_generated_test_job(self):
        expected = json.loads((REPO / "scripts/ci-test-checks.json").read_text())
        generated = [self.jobs["test"]["name"], self.jobs["guest"]["name"]]
        for job_name in ("windows", "macos"):
            generated.extend(f"Test ({entry['target']} / {entry['shard']})"
                             for entry in self.jobs[job_name]["strategy"]["matrix"]["include"])
        self.assertCountEqual(expected, generated)
        self.assertEqual(len(expected), len(set(expected)))

    def test_ci_proves_what_the_quick_and_the_complete_local_check_prove(self):
        # main moves on CI alone, so a check that only scripts/prepush.sh ran
        # would guard nothing.
        fast = (REPO / "scripts/prepush.sh").read_text()
        plan = [step.get("run") for step in self.jobs["plan"]["steps"]]
        for check in ("python3 scripts/check-exit-traps.py", "python3 scripts/check-rust-source-lines.py"):
            self.assertIn(check, fast)
            self.assertIn(check, plan)
        gate = (REPO / "scripts/rust-test-gate.sh").read_text()
        for job, checks in {
            "test": ("scripts/rust-test-gate.sh", "scripts/run-conformance-fixtures.sh"),
            "guest": ("scripts/build-probe-guest.sh --check",),
        }.items():
            runs = [step.get("run", "") for step in self.jobs[job]["steps"]]
            for check in checks:
                self.assertIn(check.split("/")[1], gate)
                self.assertTrue(any(check in run for run in runs), check)
            left = next(step for step in self.jobs[job]["steps"]
                        if step.get("run") == "bash scripts/check-clean-checkout.sh")
            self.assertNotIn("if", left)
            self.assertNotIn("continue-on-error", left)
            self.assertGreater(runs.index(left["run"]), max(
                index for index, run in enumerate(runs) if any(check in run for check in checks)))

    def test_a_train_finds_the_dependencies_that_the_train_before_it_built(self):
        train = (REPO / "scripts/train-push.sh").read_text()
        self.assertRegex(train, r'(?m)^train_ref="train/[a-z]+"$')
        for name in ("test", "windows", "macos"):
            with self.subTest(job=name):
                steps = self.jobs[name]["steps"]
                cache = next(step for step in steps if step.get("uses", "").startswith("actions/cache@"))["with"]
                key, restore = cache["key"], cache["restore-keys"].split("\n")
                same_lock, any_lock = [line for line in restore if line]
                self.assertEqual(key, same_lock + "${{ github.sha }}")
                self.assertTrue(same_lock.startswith(any_lock))
                self.assertIn("hashFiles", same_lock)
                self.assertNotIn("hashFiles", any_lock)
                # A build for another system, compiler or test group is no use.
                for part in ("runner.os", "runner.arch", "rust-identity.outputs.version"):
                    self.assertIn(part, any_lock)
                self.assertEqual("matrix.shard" in any_lock, name != "test")
                # The cache is saved after the last step.
                self.assertEqual(steps[-1]["run"], "bash scripts/ci-trim-build-cache.sh")
                self.assertNotIn("if", steps[-1])

    def test_vendor_updates_report_issues_and_need_no_pull_request_permission(self):
        parser = load_gates_module().parse_workflow
        workflow = parser(str(REPO / ".github/workflows/vendor-plugins.yml"))
        permissions = workflow["jobs"]["propose"]["permissions"]
        self.assertEqual(permissions, {"contents": "write", "issues": "write"})
        self.assertNotIn("pull-requests", workflow.get("permissions", {}))

    def test_main_test_skip_uses_only_a_read_only_fail_safe_lookup(self):
        self.assertEqual(self.workflow["permissions"]["actions"], "read")
        lookup = next(step for step in self.jobs["plan"]["steps"]
                      if step.get("name") == "Check for an already successful train run")
        self.assertEqual(lookup["env"]["GH_TOKEN"], "${{ github.token }}")
        self.assertEqual(lookup["run"], "python3 scripts/skip_main_tests.py")
        self.assertEqual(self.jobs["plan"]["outputs"]["skip-test"],
                         "${{ steps.main-duplicate.outputs.skip-test }}")

    def test_guest_rebuild_is_pinned_and_compares_without_installing(self):
        job = self.jobs["guest"]
        toolchain = next(step for step in job["steps"] if step.get("uses", "").startswith("dtolnay/rust-toolchain@"))
        self.assertEqual(toolchain["with"]["toolchain"], "1.99.0")
        self.assertIn("bash scripts/build-probe-guest.sh --check", [step.get("run") for step in job["steps"]])

    def test_main_verification_is_not_cancelled_by_a_later_main_push(self):
        self.assertEqual(self.workflow['concurrency']['cancel-in-progress'], "${{ github.ref != 'refs/heads/main' }}")

    def test_test_job_has_nats_setup_and_layout_runs_once_in_the_gate(self):
        installers = [step for step in self.steps if step.get('name') == 'Install pinned nats-server']
        self.assertEqual(len(installers), 2)
        self.assertTrue(all(step.get('run') == 'bash scripts/install-nats-server.sh' for step in installers))
        self.assertNotIn('CortexKit layout', [step.get('name') for step in self.steps])

    def test_the_host_compiler_is_pinned_once_for_every_workflow(self):
        # A new Rust release can fail an unchanged commit, so it comes in with a
        # commit that changes this one version.
        pinned = self.workflow['env']['RUST_TOOLCHAIN']
        self.assertRegex(pinned, r'^1\.\d+\.\d+$')
        hosts = [step for name, job in self.jobs.items() if name != 'guest'
                 for step in job['steps']
                 if step.get('uses', '').startswith('dtolnay/rust-toolchain@')]
        self.assertGreaterEqual(len(hosts), 3)
        for host in hosts:
            self.assertEqual(host['uses'], 'dtolnay/rust-toolchain@686976e191b89faba57d3206551f0f330d8cb249')
            self.assertEqual(host['with']['toolchain'], '${{ env.RUST_TOOLCHAIN }}')
        for name in ('release.yml', 'vendor-plugins.yml'):
            text = (REPO / '.github/workflows' / name).read_text()
            self.assertIn(pinned, text, f'{name} builds with another compiler')
            self.assertNotIn('toolchain: stable', text)
