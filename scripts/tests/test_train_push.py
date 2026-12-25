"""Whole trains against a local bare repository, with GitHub and CI stubbed."""

import json
import shutil

from test_scripts import REPO, SCRIPTS, SYSTEM_PATH, Scratch, run, write_executable

IDENTITY = {"GIT_CONFIG_GLOBAL": "/dev/null", "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_AUTHOR_NAME": "Test", "GIT_AUTHOR_EMAIL": "test@example.invalid",
            "GIT_COMMITTER_NAME": "Test", "GIT_COMMITTER_EMAIL": "test@example.invalid"}


class TrainPushTests(Scratch):
    def setUp(self):
        super().setUp()
        self.origin = self.tmp / "origin.git"
        self.checks = self.tmp / "checked"
        self.watched = self.tmp / "watched"
        self.tools = self.tmp / "bin"
        write_executable(self.tools / "gh", "#!/bin/sh\nexit 1\n")
        self.env = {**IDENTITY, "PATH": f"{self.tools}:{SYSTEM_PATH}", "TMPDIR": str(self.tmp),
                    "CHECK_LOG": str(self.checks), "WATCH_LOG": str(self.watched),
                    "WATCH_CI_WORKFLOW": "ci.yml"}
        self.git("init", "-q", "--bare", "-b", "main", self.origin, cwd=self.tmp)
        self.checkout = self.tmp / "checkout"
        self.make_tree(self.checkout)
        self.git("init", "-q", "-b", "main", ".")
        self.git("remote", "add", "origin", self.origin)
        self.commit("base")
        self.git("push", "-q", "origin", "main")
        self.git("remote", "set-head", "origin", "main")
        self.git("switch", "-q", "-c", "work")
        self.skip_trigger_probe(self.checkout)

    def make_tree(self, checkout):
        """The real landing scripts, with everything that needs GitHub or a compiler replaced."""
        for relative in ["scripts/train-push.sh", "scripts/prepush.sh", "scripts/ci-test-checks.json",
                         "scripts/lib/workflow-gates.py", ".github/workflows/ci.yml", ".githooks/pre-push"]:
            (checkout / relative).parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(REPO / relative, checkout / relative)
        write_executable(checkout / "scripts/lib/repository-identity.sh",
                         "require_github_repository() { echo cortexkit/plexus; }\n")
        write_executable(checkout / "scripts/lib/operator-gh.sh", "OPERATOR_GH=gh\n")
        for check in ["check-path-deps.py", "check-exit-traps.py", "check-rust-source-lines.py"]:
            (checkout / "scripts" / check).write_text("")
        write_executable(checkout / "scripts/rust-test-gate.sh", '''#!/bin/sh
echo "$* $(git rev-parse HEAD)" >> "$CHECK_LOG"
exit "${CHECK_RC:-0}"
''')
        # $WHILE_CI_RUNS stands for whatever happens during the minutes CI needs.
        write_executable(checkout / "scripts/watch-ci.sh", '''#!/bin/sh
echo "$WATCH_CI_BRANCH $1" >> "$WATCH_LOG"
[ -z "${WHILE_CI_RUNS:-}" ] || sh -c "$WHILE_CI_RUNS"
echo "CI_RUN_URL https://example.invalid/run"
exit "${CI_RC:-0}"
''')

    def skip_trigger_probe(self, checkout):
        (checkout / ".git/train-push-proven").write_text("proven\n")

    def git(self, *args, cwd=None):
        result = run(["git", *args], cwd=cwd or self.checkout, env=self.env)
        self.assertEqual(result.returncode, 0, result.stderr)
        return result.stdout.strip()

    def commit(self, name, cwd=None):
        ((cwd or self.checkout) / name).write_text(name)
        self.git("add", ".", cwd=cwd)
        self.git("commit", "-q", "-m", name, cwd=cwd)
        return self.git("rev-parse", "HEAD", cwd=cwd)

    def train(self, name, *args, cwd=None, **env):
        checkout = cwd or self.checkout
        return run(["bash", checkout / "scripts/train-push.sh", name, *args],
                   cwd=checkout, env={**self.env, **env})

    def on_origin(self, branch):
        """The commit that a branch of the shared repository holds, or nothing."""
        return run(["git", "rev-parse", "-q", "--verify", f"refs/heads/{branch}"],
                   cwd=self.origin, env=self.env).stdout.strip()

    def trains_on_origin(self):
        return self.git("for-each-ref", "--format=%(refname:short)", "refs/heads/train", cwd=self.origin).split()

    def lines(self, log):
        return log.read_text().splitlines() if log.exists() else []

    def test_a_train_without_a_pass_runs_the_quick_check_itself_and_lands(self):
        sha = self.commit("change")
        result = self.train("work")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(self.lines(self.checks), [f"--fast {sha}"])
        self.assertEqual(self.on_origin("main"), sha)
        self.assertEqual(self.trains_on_origin(), [])

    def test_a_train_uses_the_pass_that_its_commit_has(self):
        for arguments in [["--fast"], []]:
            with self.subTest(check=arguments):
                sha = self.commit(f"change {arguments}")
                write_executable(self.tools / "ck", "#!/bin/sh\nexit 0\n")
                checked = run(["bash", self.checkout / "scripts/prepush.sh", *arguments],
                              cwd=self.checkout, env=self.env)
                self.assertEqual(checked.returncode, 0, checked.stderr)
                before = self.lines(self.checks)
                result = self.train("work")
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                self.assertEqual(self.lines(self.checks), before)
                self.assertEqual(self.on_origin("main"), sha)
                self.git("branch", "-f", "main", "origin/main")

    def test_a_failed_quick_check_pushes_nothing(self):
        self.commit("change")
        main = self.on_origin("main")
        result = self.train("work", CHECK_RC="1")
        self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
        self.assertIn("the quick local check failed", result.stderr)
        self.assertEqual(self.trains_on_origin(), [])
        self.assertEqual(self.on_origin("main"), main)
        self.assertEqual(self.lines(self.watched), [])

    def test_a_rebase_onto_a_moved_main_is_checked_again_before_its_push(self):
        first = self.commit("change")
        other = self.tmp / "other"
        self.git("clone", "-q", self.origin, other, cwd=self.tmp)
        moved = self.commit("landed meanwhile", cwd=other)
        result = self.train("work", WHILE_CI_RUNS=f"git -C '{other}' push -q origin main")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        rebased = self.on_origin("main")
        self.assertNotIn(rebased, [first, moved])
        self.assertEqual(self.git("rev-parse", f"{rebased}^"), moved)
        self.assertEqual(self.lines(self.checks), [f"--fast {first}", f"--fast {rebased}"])
        self.assertEqual([line.split()[1] for line in self.lines(self.watched)], [first, rebased])

    def test_main_never_moves_to_a_commit_on_which_ci_failed(self):
        self.commit("change")
        main = self.on_origin("main")
        # Not even with a pass of the complete local check.
        write_executable(self.tools / "ck", "#!/bin/sh\nexit 0\n")
        checked = run(["bash", self.checkout / "scripts/prepush.sh"], cwd=self.checkout, env=self.env)
        self.assertEqual(checked.returncode, 0, checked.stderr)
        result = self.train("work", CI_RC="1")
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertEqual(self.on_origin("main"), main)

    def test_every_required_check_reaches_the_ci_watch(self):
        write_executable(self.checkout / "scripts/watch-ci.sh",
                         '#!/bin/sh\nprintf "%s" "$WATCH_CI_REQUIRED_CHECKS_JSON" > "$WATCH_LOG"\nexit 1\n')
        self.commit("change")
        self.assertEqual(self.train("work").returncode, 1)
        required = json.loads(self.watched.read_text())
        self.assertEqual(required, json.loads((SCRIPTS / "ci-test-checks.json").read_text()))
        self.assertIn("Embedded probe guest", required)

    def second_clone(self):
        """Another clone of the same repository, as on another computer."""
        other = self.tmp / "other clone"
        self.git("clone", "-q", self.origin, other, cwd=self.tmp)
        self.git("switch", "-q", "-c", "their-work", cwd=other)
        self.skip_trigger_probe(other)
        return other

    def test_a_train_that_starts_while_another_runs_refuses_and_leaves_its_branch(self):
        other = self.second_clone()
        their_sha = self.commit("their change", cwd=other)
        running = self.commit("change")
        # It starts from another clone while CI checks the first train.
        answer = self.tmp / "answer"
        result = self.train("work", WHILE_CI_RUNS=(
            f"cd '{other}'; env -u TRAIN_PUSH_EXEC_COPY WHILE_CI_RUNS= bash scripts/train-push.sh their-work > '{answer}' 2>&1; "
            f"echo \"exit $?\" >> '{answer}'; git ls-remote '{self.origin}' refs/heads/train/landing >> '{answer}'"))
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        text = answer.read_text()
        self.assertIn("another train, not pushed from this clone, holds origin/train/landing", text)
        self.assertIn("only one train can run at a time", text)
        self.assertIn("exit 2", text)
        self.assertIn(running, text.splitlines()[-1])
        self.assertEqual(self.on_origin("main"), running)
        self.assertEqual([line.split()[1] for line in self.lines(self.watched)], [running])
        # Once the first one has landed, the branch is free again.
        self.git("fetch", "-q", cwd=other)
        self.git("rebase", "-q", "origin/main", cwd=other)
        self.git("branch", "-f", "main", "origin/main", cwd=other)
        second = self.train("their-work", cwd=other)
        self.assertEqual(second.returncode, 0, second.stdout + second.stderr)
        self.assertNotEqual(self.on_origin("main"), their_sha)
        self.assertEqual(self.git("rev-parse", "main^", cwd=self.origin), running)

    def test_a_train_that_loses_the_race_for_the_branch_does_not_move_it(self):
        other = self.second_clone()
        # The other train's commit is an ancestor of this one, so a plain push
        # would fast-forward its branch without a word.
        theirs = self.commit("their change", cwd=other)
        self.git("fetch", "-q", other, "their-work")
        self.git("merge", "-q", "--ff-only", theirs)
        self.commit("change")
        write_executable(self.checkout / "scripts/train-push.local.sh",
                         f"git -C '{other}' push -q origin {theirs}:refs/heads/train/landing\n")
        self.commit("preflight")
        result = self.train("work")
        self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
        self.assertIn("another train has just started", result.stderr)
        self.assertEqual(self.on_origin("train/landing"), theirs)

    def test_a_red_train_goes_on_under_its_name_and_blocks_any_other(self):
        red = self.commit("change")
        self.assertEqual(self.train("work", CI_RC="1").returncode, 1)
        self.assertEqual(self.on_origin("train/landing"), red)
        fixed = self.commit("fix")
        for arguments in [["other"], ["other", "--land"]]:
            with self.subTest(arguments=arguments):
                refused = self.train(*arguments)
                self.assertEqual(refused.returncode, 2, refused.stdout + refused.stderr)
                self.assertIn("train 'work' of this clone holds origin/train/landing", refused.stderr)
                self.assertEqual(self.on_origin("train/landing"), red)
        again = self.train("work")
        self.assertEqual(again.returncode, 0, again.stdout + again.stderr)
        self.assertEqual(self.on_origin("main"), fixed)
        self.assertEqual(self.trains_on_origin(), [])

    def test_the_suggested_command_gives_up_exactly_the_other_train(self):
        self.commit("change")
        self.assertEqual(self.train("work", CI_RC="1").returncode, 1)
        self.git("switch", "-q", "-c", "next", "origin/main")
        landed = self.commit("next change")
        refused = self.train("next")
        command = next(line.strip() for line in refused.stderr.splitlines() if "--force-with-lease" in line)
        given_up = run(["sh", "-c", command], cwd=self.checkout, env=self.env)
        self.assertEqual(given_up.returncode, 0, given_up.stderr)
        self.assertEqual(self.trains_on_origin(), [])
        result = self.train("next")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(self.on_origin("main"), landed)

    def test_a_landed_train_that_kept_its_branch_blocks_nobody(self):
        self.git("push", "-q", "origin", "origin/main:refs/heads/train/landing")
        landed = self.commit("change")
        result = self.train("work")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(self.on_origin("main"), landed)
        self.assertEqual(self.trains_on_origin(), [])
