"""Exact-commit pre-push receipts and no-compile/remote phase ordering."""
import json
import shutil
import time

from test_scripts import REPO, SCRIPTS, SYSTEM_PATH, Scratch, git, run, write_executable


class PrepushTests(Scratch):
    def setUp(self):
        super().setUp()
        self.checkout = self.tmp / 'checkout with spaces'
        (self.checkout / 'scripts').mkdir(parents=True)
        shutil.copy2(SCRIPTS / 'prepush.sh', self.checkout / 'scripts/prepush.sh')
        shutil.copy2(SCRIPTS / 'check-exit-traps.py', self.checkout / 'scripts/check-exit-traps.py')
        shutil.copy2(SCRIPTS / 'check-rust-source-lines.py', self.checkout / 'scripts/check-rust-source-lines.py')
        shutil.copy2(SCRIPTS / 'rust-source-line-exceptions.txt',
                     self.checkout / 'scripts/rust-source-line-exceptions.txt')
        # The line check refuses a checkout with no tracked Rust source, so the
        # stand-in checkout carries one small file.
        (self.checkout / 'src').mkdir()
        (self.checkout / 'src/lib.rs').write_text('fn main() {}\n')
        self.log = self.tmp / 'phases'
        write_executable(self.checkout / 'scripts/rust-test-gate.sh', '''#!/bin/sh
echo "fast $*" >> "$PHASE_LOG"
exit "${FAST_RC:-0}"
''')
        tools = self.tmp / 'bin'
        write_executable(tools / 'ck', '''#!/bin/sh
echo "remote $*" >> "$PHASE_LOG"
if [ "${MOVE_HEAD:-0}" = 1 ]; then
  git -c user.name=Test -c user.email=test@example.invalid commit -q --allow-empty -m moved
fi
exit "${REMOTE_RC:-0}"
''')
        self.env = {'PATH': f'{tools}:{SYSTEM_PATH}', 'PHASE_LOG': str(self.log),
                    'GIT_CONFIG_GLOBAL': '/dev/null', 'GIT_CONFIG_NOSYSTEM': '1'}
        git('init', '-q', cwd=self.checkout)
        self.commit()

    def commit(self):
        git('add', '.', cwd=self.checkout)
        result = git('-c', 'user.name=Test', '-c', 'user.email=test@example.invalid',
                     'commit', '-q', '--allow-empty', '-m', 'source', cwd=self.checkout)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.sha = git('rev-parse', 'HEAD', cwd=self.checkout).stdout.strip()

    def prepush(self, *args, **env):
        return run(['bash', self.checkout / 'scripts/prepush.sh', *args],
                   cwd=self.tmp, env={**self.env, **env})

    def receipt(self):
        return self.checkout / '.git/plexus-prepush' / (self.sha + '.json')

    def test_pass_runs_fast_first_then_linux_at_8c_and_binds_exact_commit(self):
        result = self.prepush()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn(f'PASS prepush: {self.sha}', result.stdout)
        phases = self.log.read_text().splitlines()
        self.assertEqual(phases[0], 'fast --fast')
        self.assertIn('--platform linux --vcpus 8 --memory 12 --net', phases[1])
        self.assertTrue(phases[1].endswith('-- bash scripts/prepush.sh --full'))
        self.assertEqual(self.prepush('--require-pass', self.sha).returncode, 0)
        tag = git('-c', 'user.name=Test', '-c', 'user.email=test@example.invalid',
                  'tag', '-a', 'annotated', '-m', 'tag', cwd=self.checkout)
        self.assertEqual(tag.returncode, 0, tag.stderr)
        self.assertEqual(self.prepush('--require-pass', 'annotated').returncode, 0)
        old = self.sha
        self.commit()
        self.assertNotEqual(self.prepush('--require-pass', self.sha).returncode, 0)
        self.assertEqual(self.prepush('--require-pass', old).returncode, 0)

    def test_a_pass_counts_in_every_worktree_of_the_repository(self):
        other = self.tmp / 'other worktree'
        added = git('worktree', 'add', '-q', '--detach', str(other), cwd=self.checkout)
        self.assertEqual(added.returncode, 0, added.stderr)
        tested = run(['bash', other / 'scripts/prepush.sh'], cwd=self.tmp, env=self.env)
        self.assertEqual(tested.returncode, 0, tested.stdout + tested.stderr)
        required = self.prepush('--require-pass', self.sha)
        self.assertEqual(required.returncode, 0, required.stderr)

    def test_fast_failure_never_dispatches_and_names_the_step(self):
        result = self.prepush(FAST_RC='17')
        self.assertNotEqual(result.returncode, 0)
        self.assertIn(f'FAIL prepush: {self.sha} (fast local preflight)', result.stderr)
        self.assertEqual(self.log.read_text().splitlines(), ['fast --fast'])
        self.assertFalse(self.receipt().exists())

    def test_a_quick_pass_does_not_outlive_a_complete_check_that_failed(self):
        self.assertEqual(self.prepush('--fast').returncode, 0)
        self.assertNotEqual(self.prepush(REMOTE_RC='23').returncode, 0)
        self.assertFalse(self.receipt().exists())

    def test_failed_remote_retry_invalidates_an_older_pass(self):
        self.assertEqual(self.prepush().returncode, 0)
        result = self.prepush(REMOTE_RC='23')
        self.assertNotEqual(result.returncode, 0)
        self.assertIn(f'FAIL prepush: {self.sha} (Linux CI parity gate', result.stderr)
        self.assertFalse(self.receipt().exists())

    def test_fast_entry_point_never_dispatches_and_names_the_commit(self):
        result = self.prepush('--fast')
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn(f'PASS prepush-fast: {self.sha}', result.stdout)
        self.assertEqual(self.log.read_text().splitlines(), ['fast --fast'])
        self.assertEqual(self.prepush('--require-pass', self.sha).returncode, 0)

    def test_failed_quick_retry_invalidates_an_older_pass_of_either_check(self):
        for older in [[], ['--fast']]:
            with self.subTest(older=older):
                self.assertEqual(self.prepush(*older).returncode, 0)
                self.assertNotEqual(self.prepush('--fast', FAST_RC='17').returncode, 0)
                self.assertFalse(self.receipt().exists())

    def test_fast_phase_refuses_unguarded_exit_trap_before_other_checks(self):
        write_executable(self.checkout / 'scripts/unsafe.sh', '#!/bin/bash\nset -euo pipefail\ntrap "true" EXIT\n')
        self.commit()
        result = self.prepush('--fast')
        self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn('controls passed', result.stdout)
        self.assertIn('scripts/unsafe.sh: errexit with an EXIT trap', result.stderr)
        self.assertIn('(fail-closed shell EXIT traps)', result.stderr)
        self.assertFalse(self.log.exists())

    def test_full_entry_point_runs_gate_without_motor_and_names_the_commit(self):
        result = self.prepush('--full')
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn(f'PASS prepush-full: {self.sha}', result.stdout)
        self.assertEqual(self.log.read_text().splitlines(), ['fast --ci'])
        self.assertFalse(self.receipt().exists())
        failed = self.prepush('--full', FAST_RC='7')
        self.assertNotEqual(failed.returncode, 0)
        self.assertIn(f'FAIL prepush-full: {self.sha}', failed.stderr)

    def test_dirty_checkout_and_head_movement_cannot_receive_a_pass(self):
        dirty = self.checkout / 'untracked'
        dirty.write_text('not committed')
        result = self.prepush()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('clean committed source', result.stderr)
        self.assertFalse(self.log.exists(), 'dirty source must refuse before either phase starts')
        dirty.unlink()
        result = self.prepush(MOVE_HEAD='1')
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('source unchanged during gate', result.stderr)
        self.assertFalse(self.receipt().exists())

    def test_missing_stale_future_malformed_and_wrong_tree_receipts_refuse(self):
        self.assertNotEqual(self.prepush('--require-pass', self.sha).returncode, 0)
        self.assertEqual(self.prepush().returncode, 0)
        original = json.loads(self.receipt().read_text())
        for change in [{'passed_at': time.time() - 86401}, {'passed_at': time.time() + 3600},
                       {'tree': '0' * 40}, {'sha': '0' * 40}, {'passed_at': 'not a time'}]:
            with self.subTest(change=change):
                self.receipt().write_text(json.dumps({**original, **change}))
                self.assertNotEqual(self.prepush('--require-pass', self.sha).returncode, 0)
        self.receipt().write_text('not json')
        self.assertNotEqual(self.prepush('--require-pass', self.sha).returncode, 0)

    def prepare_hook(self):
        (self.checkout / '.githooks').mkdir()
        shutil.copy2(REPO / '.githooks/pre-push', self.checkout / '.githooks/pre-push')
        shutil.copy2(SCRIPTS / 'ci-test-checks.json', self.checkout / 'scripts/ci-test-checks.json')
        write_executable(self.checkout / 'scripts/lib/repository-identity.sh',
                         'require_github_repository() { echo cortexkit/plexus; }\n')
        write_executable(self.checkout / 'scripts/lib/operator-gh.sh', 'OPERATOR_GH=gh\n')
        tools = self.tmp / 'bin'
        native_successes = ''.join(
            f"printf '{name}\\tsuccess\\n'\n"
            for name in json.loads((SCRIPTS / 'ci-test-checks.json').read_text())[1:])
        write_executable(tools / 'gh', f'''#!/bin/sh
case "$2" in */actions/workflows/ci.yml/runs*) echo '[1]'; exit 0 ;; esac
printf 'Test (ubuntu)\t%s\n' "${{CI_CONCLUSION:-success}}"
{native_successes}''')
        self.commit()


    def hook(self, updates, **env):
        return run(['bash', self.checkout / '.githooks/pre-push', 'origin'],
                   cwd=self.checkout, env={**self.env, **env}, input_text=updates)

    def test_hook_requires_pass_for_train_and_tags_but_not_deletions(self):
        self.prepare_hook()
        for ref in ['refs/heads/train/work', 'refs/tags/v1']:
            update = f'refs/heads/work {self.sha} {ref} {"0" * 40}\n'
            self.assertNotEqual(self.hook(update).returncode, 0)
        self.assertEqual(self.prepush('--fast').returncode, 0)
        update = f'refs/heads/work {self.sha} refs/heads/train/work {"0" * 40}\n'
        self.assertEqual(self.hook(update).returncode, 0)
        old = self.sha
        self.commit()
        second = f'refs/heads/work {self.sha} refs/heads/other {"0" * 40}\n'
        self.assertNotEqual(self.hook(update + second).returncode, 0)
        deletion = f'(delete) {"0" * 40} refs/heads/train/old {old}\n'
        self.assertEqual(self.hook(deletion).returncode, 0)

    def test_hook_lets_a_tag_on_main_pass_and_asks_for_a_pass_of_any_other(self):
        self.prepare_hook()
        on_main = self.sha
        git('update-ref', 'refs/remotes/origin/main', on_main, cwd=self.checkout)
        tag = git('-c', 'user.name=Test', '-c', 'user.email=test@example.invalid',
                  'tag', '-a', 'annotated', '-m', 'tag', cwd=self.checkout)
        self.assertEqual(tag.returncode, 0, tag.stderr)
        annotated = git('rev-parse', 'annotated', cwd=self.checkout).stdout.strip()
        self.assertNotEqual(annotated, on_main)
        self.commit()
        for tagged, returncode in [(on_main, 0), (annotated, 0), (self.sha, 1)]:
            with self.subTest(tagged=tagged):
                result = self.hook(f'refs/tags/v1 {tagged} refs/tags/v1 {"0" * 40}\n')
                self.assertEqual(result.returncode, returncode, result.stderr)
        # Being on main excuses the tag, not another ref beside it.
        both = self.hook(f'refs/tags/v1 {on_main} refs/tags/v1 {"0" * 40}\n'
                         f'refs/heads/work {self.sha} refs/heads/work {"0" * 40}\n')
        self.assertEqual(both.returncode, 1)
        self.assertIn('no PASS in the last 24 hours', both.stderr)

    def test_green_ci_alone_decides_about_main(self):
        self.prepare_hook()
        update = f'refs/heads/work {self.sha} refs/heads/main {"0" * 40}\n'
        self.assertEqual(self.hook(update).returncode, 0)
        self.assertEqual(self.prepush().returncode, 0)
        failed = self.hook(update, CI_CONCLUSION='failure')
        self.assertNotEqual(failed.returncode, 0)
        self.assertIn('required native test shard did not succeed', failed.stderr)

    def test_train_requires_the_current_sha_on_every_push_round(self):
        self.assertEqual(self.prepush().returncode, 0)
        tested = self.sha
        self.commit()
        source = (SCRIPTS / 'train-push.sh').read_text()
        push_train = source[source.index('push_train() {'):source.index('\n# Rebase the checked-out train')]
        result = run(['bash', '-c', '''set -eu
refuse() { echo "$*" >&2; exit 19; }
say() { :; }
push_to_origin() { echo pushed; }
remote=origin train_ref=train/test train_remote_sha= head_sha="$1" script_dir="$3"
train_name=test train_record="$PHASE_LOG.record"
''' + push_train + '''
push_train
head_sha="$2"
push_train
''', 'test', tested, self.sha, self.checkout / 'scripts'], cwd=self.checkout,
                     env={**self.env, 'REPO': str(self.checkout), 'FAST_RC': '17'})
        self.assertNotEqual(result.returncode, 0)
        self.assertIn(f'recent PASS verified for {tested}', result.stdout)
        self.assertIn(f'the quick local check failed for {self.sha}', result.stderr)
        self.assertEqual(self.log.read_text().splitlines()[-1], 'fast --fast')
        self.assertEqual(result.stdout.splitlines().count('pushed'), 1)


class CiParityTests(Scratch):
    def ci_mode(self):
        checkout = self.tmp / 'checkout'
        (checkout / 'scripts/lib').mkdir(parents=True)
        (checkout / '.github/workflows').mkdir(parents=True)
        for relative in ['scripts/rust-test-gate.sh', 'scripts/lib/workflow-gates.py',
                         '.github/workflows/ci.yml']:
            shutil.copy2(REPO / relative, checkout / relative)
        tools = self.tmp / 'bin'
        log = self.tmp / 'commands'
        # The CI mode refuses any host but Linux; these tests run on every one.
        write_executable(tools / 'uname', '#!/bin/sh\necho Linux\n')
        write_executable(tools / 'rustup', '#!/bin/sh\necho "rustup $* home=$RUSTUP_HOME" >> "$COMMAND_LOG"\n')
        write_executable(tools / 'bash', '''#!/bin/sh
echo "$*" >> "$COMMAND_LOG"
case "$1" in
  *install-nats-server.sh) echo "nats-dir=$NATS_SERVER_INSTALL_DIR" >> "$COMMAND_LOG"; [ "$NATS_SERVER_VERSION" = 2.15.0 ] ;;
  *rust-test-gate.sh) exit 7 ;;
  *run-conformance-fixtures.sh) exit 0 ;;
  *build-probe-guest.sh) [ "$2" = --check ] ;;
  *) exit 99 ;;
esac
''')
        result = run(['/bin/bash', checkout / 'scripts/rust-test-gate.sh', '--ci'],
                     env={'PATH': f'{tools}:{SYSTEM_PATH}', 'COMMAND_LOG': str(log)})
        return result, log.read_text(), checkout

    def test_ci_mode_keeps_conformance_and_guest_answers_after_host_failure(self):
        result, commands, _checkout = self.ci_mode()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('scripts/run-conformance-fixtures.sh', commands)
        self.assertIn('scripts/build-probe-guest.sh --check', commands)
        self.assertIn('FAIL rust-test-gate: Rust workspace gate', result.stderr)

    def test_ci_mode_keeps_tool_installs_in_writable_workspace_output(self):
        _result, commands, checkout = self.ci_mode()
        self.assertIn(f'home={checkout}/target/prepush-tools/rustup', commands)
        self.assertIn(f'nats-dir={checkout}/target/prepush-tools/bin', commands)

    def test_ci_mode_never_self_updates_the_shared_rustup_binary(self):
        _result, commands, _checkout = self.ci_mode()
        installs = [line for line in commands.splitlines() if line.startswith('rustup toolchain install ')]
        self.assertEqual(len(installs), 2)
        for install in installs:
            self.assertIn('--no-self-update', install)


class PinnedFixturesTests(Scratch):
    def setUp(self):
        super().setUp()
        import importlib.util
        spec = importlib.util.spec_from_file_location('pinned', SCRIPTS / 'check-pinned-fixtures.py')
        assert spec is not None and spec.loader is not None
        self.checker = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(self.checker)

    def test_pinned_bytes_are_checked_and_corruption_refuses(self):
        manifest = self.tmp / 'SHA256SUMS'
        fixture = self.tmp / 'records.json'
        fixture.write_bytes(b'abc')
        manifest.write_text('ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad  records.json\n')
        self.assertEqual(self.checker.verify_manifest(manifest), 1)
        fixture.write_bytes(b'corrupted')
        with self.assertRaisesRegex(ValueError, 'mismatch'):
            self.checker.verify_manifest(manifest)
        fixture.unlink()
        with self.assertRaises(OSError):
            self.checker.verify_manifest(manifest)

    def test_permissions_only_checks_the_documented_vendored_subset(self):
        corpus = self.tmp / 'permissions-v1'
        corpus.mkdir()
        (corpus / 'provider-ok.json').write_bytes(b'abc')
        manifest = corpus / 'SHA256SUMS'
        manifest.write_text('0' * 64 + '  list-all-not-vendored.json\n' +
                            'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad  provider-ok.json\n')
        self.assertEqual(self.checker.verify_manifest(manifest), 1)
        manifest.write_text('0' * 64 + '  list-all-not-vendored.json\n')
        with self.assertRaisesRegex(ValueError, 'no copied fixture'):
            self.checker.verify_manifest(manifest)

    def test_corpora_of_every_crate_are_checked_and_known_ones_are_required(self):
        found = self.tmp / 'plexus-core/tests/fixtures/new-corpus/nested/SHA256SUMS'
        found.parent.mkdir(parents=True)
        found.write_text('')
        manifests = self.checker.fixture_manifests(self.tmp)
        self.assertIn(found, manifests)
        required = self.tmp / 'plexus-module/tests/fixtures/permissions-v1/SHA256SUMS'
        self.assertIn(required, manifests)
        self.assertFalse(required.exists())

    def test_malformed_and_empty_manifests_refuse(self):
        manifest = self.tmp / 'SHA256SUMS'
        for content in ['', 'not a checksum\n']:
            with self.subTest(content=content):
                manifest.write_text(content)
                with self.assertRaises(ValueError):
                    self.checker.verify_manifest(manifest)
