"""Regressions for operator tooling.

Cover private executable copies for catalog checks, packed build stamps and the
CI run watcher's workflow and limits.
"""
import hashlib
import json
import os
import shlex
import subprocess
import shutil
import sys
import tempfile
import unittest
from pathlib import Path
from zipfile import ZIP_DEFLATED, ZipFile

from test_scripts import Scratch, SCRIPTS, REPO, SYSTEM_PATH, git, run, write_executable


class OperatorWorkflowTests(Scratch):
    def test_refused_restage_preserves_the_published_artifact(self):
        from test_scripts import git
        if not shutil.which('shasum', path=SYSTEM_PATH):
            self.skipTest('shasum is required by the staging script')
        checkout = self.tmp / 'checkout'
        checkout.mkdir()
        shutil.copytree(SCRIPTS / 'lib', checkout / 'scripts/lib')
        shutil.copy2(SCRIPTS / 'stage-binaries.sh', checkout / 'scripts/stage-binaries.sh')
        (checkout / '.gitignore').write_text('target/\n')
        for args in [('init', '-q'), ('add', '.'), ('-c', 'user.name=Test', '-c', 'user.email=test@example.invalid', 'commit', '-qm', 'fixture')]:
            result = git(*args, cwd=checkout)
            self.assertEqual(result.returncode, 0, result.stderr)
        sha = git('rev-parse', 'HEAD', cwd=checkout).stdout.strip()
        short = git('rev-parse', '--short=7', 'HEAD', cwd=checkout).stdout.strip()
        candidate = checkout / 'target/release/ck-plexus'
        body = f'#!/bin/sh\ncase "$1" in --version) echo "ck-plexus 0.1.0 (commit {sha}, lock 123abc)";; --check-catalog) echo catalog-ok;; --smoke-probe) echo smoke-ok;; esac\n'
        write_executable(candidate, body)
        write_executable(checkout / 'target/release/ck-plexus-admin', '#!/bin/sh\nexit 0\n')
        tools = self.tmp / 'tools'
        write_executable(tools / 'uname', '#!/bin/sh\necho Darwin\n')
        write_executable(tools / 'dwarfdump', '#!/bin/sh\necho "UUID: test"\n')
        write_executable(tools / 'codesign', '#!/bin/sh\ncase "$1" in -dv) echo "flags=0x10000(runtime)" >&2;; esac\n')
        staging = self.tmp / 'staging'
        catalog = self.tmp / 'catalog'
        catalog.mkdir()
        env = {'PATH': f'{tools}:{SYSTEM_PATH}', 'PLEXUS_STAGING_DIR': str(staging)}
        command = ['bash', checkout / 'scripts/stage-binaries.sh', '--catalog-dir', catalog, '--marker', 'none']
        first = run(command, cwd=checkout, env=env)
        self.assertEqual(first.returncode, 0, first.stdout + first.stderr)
        artifact = staging / f'SIGNED.ck-plexus.{short}'
        before = artifact.read_bytes()
        pointer = (staging / 'ck-plexus.current').read_bytes()
        write_executable(candidate, body.replace('echo smoke-ok', 'exit 1'))
        second = run(command, cwd=checkout, env=env)
        self.assertNotEqual(second.returncode, 0)
        self.assertEqual(artifact.read_bytes(), before, 'refusal must not overwrite published bytes')
        self.assertEqual((staging / 'ck-plexus.current').read_bytes(), pointer)
        self.assertEqual(list(staging.glob('.candidate.*')), [])
        write_executable(candidate, body)
        third = run(command, cwd=checkout, env=env)
        self.assertNotEqual(third.returncode, 0, 'same-commit artifacts must be immutable')
        self.assertIn('immutable staging artifact', third.stderr)
        self.assertEqual(artifact.read_bytes(), before)

    def _stage_fixture(self, name):
        if not shutil.which('shasum', path=SYSTEM_PATH):
            self.skipTest('shasum is required by the staging script')
        root = self.tmp / name
        checkout = root / 'checkout'
        checkout.mkdir(parents=True)
        shutil.copytree(SCRIPTS / 'lib', checkout / 'scripts/lib')
        shutil.copy2(SCRIPTS / 'stage-binaries.sh', checkout / 'scripts/stage-binaries.sh')
        (checkout / '.gitignore').write_text('target/\n')
        for args in [('init', '-q'), ('add', '.'),
                     ('-c', 'user.name=Test', '-c', 'user.email=test@example.invalid', 'commit', '-qm', 'fixture'),
                     ('config', 'user.name', 'Test'), ('config', 'user.email', 'test@example.invalid')]:
            result = git(*args, cwd=checkout)
            self.assertEqual(result.returncode, 0, result.stderr)
        logs = {key: root / f'{key}.log' for key in ('starts', 'codesign', 'xcrun', 'ditto', 'strings')}
        tools = root / 'tools'
        write_executable(tools / 'uname', '#!/bin/sh\necho Darwin\n')
        write_executable(tools / 'dwarfdump', '#!/bin/sh\necho "UUID: test-uuid"\n')
        write_executable(tools / 'file', '#!/bin/sh\necho "Mach-O 64-bit executable arm64"\n')
        write_executable(tools / 'codesign', f'''#!{sys.executable}
import json, os, sys
args = sys.argv[1:]
with open({str(logs['codesign'])!r}, "a") as stream:
    stream.write(json.dumps(args) + "\\n")
if ("--force" in args or "--sign" in args) and os.environ.get("FAKE_FORBID_SIGN"):
    sys.stderr.write("package staging must not sign\\n")
    sys.exit(1)
if "--verify" in args:
    fail = os.environ.get("FAKE_CODESIGN_FAIL", "")
    if fail and fail in args[-1]:
        sys.stderr.write("fake signature verification failure: " + args[-1] + "\\n")
        sys.exit(1)
    sys.exit(0)
if args and args[0] == "-dv":
    flags = "0x0(none)" if os.environ.get("FAKE_CODESIGN_NO_RUNTIME") else "0x10000(runtime)"
    sys.stderr.write("Identifier=io.cortexkit.plexus\\nflags=" + flags + "\\n")
    sys.exit(0)
if "--entitlements" in args:
    print("<key>com.apple.security.get-task-allow</key>" if os.environ.get("FAKE_CODESIGN_GET_TASK_ALLOW") else "<plist><dict/></plist>")
sys.exit(0)
''')
        write_executable(tools / 'xcrun', f'''#!{sys.executable}
import json, os, sys
args = sys.argv[1:]
with open({str(logs['xcrun'])!r}, "a") as stream:
    stream.write(json.dumps(args) + "\\n")
if len(args) != 3 or args[:2] != ["stapler", "validate"]:
    sys.exit(2)
if os.environ.get("FAKE_STAPLER_FAIL"):
    sys.stderr.write("fake stapler validation failure\\n")
    sys.exit(1)
print("The validate action worked!")
''')
        write_executable(tools / 'ditto', f'''#!{sys.executable}
import json, sys, zipfile
from pathlib import Path
args = sys.argv[1:]
with open({str(logs['ditto'])!r}, "a") as stream:
    stream.write(json.dumps(args) + "\\n")
if len(args) != 4 or args[:2] != ["-x", "-k"]:
    sys.stderr.write("ditto stub expects -x -k <zip> <dir>\\n")
    sys.exit(2)
dest = Path(args[3])
with zipfile.ZipFile(args[2]) as archive:
    for info in archive.infolist():
        target = dest / info.filename
        if info.is_dir():
            target.mkdir(parents=True, exist_ok=True)
            continue
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(archive.read(info))
        target.chmod((info.external_attr >> 16) & 0o777 or 0o644)
''')
        write_executable(tools / 'strings', f'''#!{sys.executable}
import json, re, sys
path = sys.argv[-1]
with open({str(logs['strings'])!r}, "a") as stream:
    stream.write(json.dumps(path) + "\\n")
with open(path, "rb") as source:
    data = source.read()
for found in re.findall(rb"[ -~]{{4,}}", data):
    print(found.decode("ascii"))
''')
        home = root / 'home'
        (home / '.local/share/cortexkit/bin').mkdir(parents=True)
        tmpdir = root / 'tmp'
        tmpdir.mkdir()
        catalog = root / 'catalog'
        catalog.mkdir()
        return {
            'root': root, 'checkout': checkout, 'tools': tools, 'logs': logs,
            'home': home, 'tmpdir': tmpdir, 'catalog': catalog, 'staging': root / 'staging',
        }

    def _jsonl(self, path):
        if not path.exists():
            return []
        return [json.loads(line) for line in path.read_text().splitlines() if line]

    def _snapshot_tree(self, directory):
        if not directory.exists():
            return None
        return {
            str(p.relative_to(directory)): ('dir' if p.is_dir() else p.read_bytes())
            for p in sorted(directory.rglob('*'))
        }

    def _head(self, checkout):
        sha = git('rev-parse', 'HEAD', cwd=checkout).stdout.strip()
        short = git('rev-parse', '--short=7', 'HEAD', cwd=checkout).stdout.strip()
        return sha, short

    def _next_commit(self, checkout):
        result = git('commit', '--allow-empty', '-qm', 'next fixture commit', cwd=checkout)
        self.assertEqual(result.returncode, 0, result.stderr)
        return self._head(checkout)

    def _run_stage(self, fx, extra_args, env_extra=None):
        env = {
            'PATH': f"{fx['tools']}:{SYSTEM_PATH}",
            'PLEXUS_STAGING_DIR': str(fx['staging']),
            'HOME': str(fx['home']),
            'TMPDIR': str(fx['tmpdir']),
        }
        if env_extra:
            env.update(env_extra)
        command = ['bash', fx['checkout'] / 'scripts/stage-binaries.sh', '--catalog-dir', fx['catalog'], *extra_args]
        return run(command, cwd=fx['checkout'], env=env)

    def _stage_plain(self, fx, extra_args=(), env_extra=None):
        checkout = fx['checkout']
        sha, _ = self._head(checkout)
        body = f'#!/bin/sh\ncase "$1" in --version) echo "ck-plexus 0.1.0 (commit {sha}, lock 123abc)";; --check-catalog) echo catalog-ok;; --smoke-probe) echo smoke-ok;; esac\n'
        write_executable(checkout / 'target/release/ck-plexus', body)
        write_executable(checkout / 'target/release/ck-plexus-admin', '#!/bin/sh\nexit 0\n')
        return self._run_stage(fx, list(extra_args), env_extra)

    def _stage_package(self, fx, package_dir, extra_args=(), env_extra=None):
        merged = {'FAKE_FORBID_SIGN': '1'}
        if env_extra:
            merged.update(env_extra)
        return self._run_stage(fx, ['--package', str(package_dir), *extra_args], merged)

    def _write_package(self, fx, folder, sha, literals=(), smoke_body='echo smoke-ok'):
        folder.mkdir(parents=True, exist_ok=True)
        app_src = Path(tempfile.mkdtemp(prefix='app-src-', dir=str(fx['root'])))
        bundle = app_src / 'Service Connections.app'
        start_log = shlex.quote(str(fx['logs']['starts']))
        literal_lines = ''.join(f'# {item}\n' for item in literals)
        program_body = (
            '#!/bin/sh\n'
            'case "$0" in\n'
            '  *"/Service Connections.app/Contents/MacOS/ck-plexus") ;;\n'
            f'  *) printf "OUTSIDE\\t%s\\t%s\\n" "$0" "${{1:-}}" >> {start_log}; exit 99 ;;\n'
            'esac\n'
            f'printf "START\\t%s\\t%s\\n" "$0" "${{1:-}}" >> {start_log}\n'
            f'{literal_lines}'
            'case "${1:-}" in\n'
            f'  --version) echo "ck-plexus 0.1.0 (commit {sha}, lock 123abc)" ;;\n'
            '  --check-catalog) echo "catalog-ok" ;;\n'
            f'  --smoke-probe) {smoke_body} ;;\n'
            '  *) exit 2 ;;\n'
            'esac\n'
        )
        write_executable(bundle / 'Contents/MacOS/ck-plexus', program_body)
        (bundle / 'Contents/Info.plist').write_text('<plist><dict/></plist>\n')
        (bundle / 'Contents/_CodeSignature').mkdir(parents=True)
        (bundle / 'Contents/_CodeSignature/CodeResources').write_text('<plist/>\n')
        (bundle / 'Contents/Resources').mkdir(parents=True)
        (bundle / 'Contents/Resources/THIRD-PARTY-NOTICES.md').write_text('app notices\n')

        admin_src = Path(tempfile.mkdtemp(prefix='admin-src-', dir=str(fx['root'])))
        write_executable(admin_src / 'ck-plexus-admin', '#!/bin/sh\nexit 0\n')
        (admin_src / 'THIRD-PARTY-NOTICES.md').write_text('admin notices\n')

        for zip_name, src in [('ck-plexus-darwin-arm64.zip', app_src), ('ck-plexus-admin-darwin-arm64.zip', admin_src)]:
            zip_path = folder / zip_name
            with ZipFile(zip_path, 'w', ZIP_DEFLATED) as archive:
                for path in sorted(src.rglob('*')):
                    if path.is_file():
                        archive.write(path, path.relative_to(src).as_posix())
            digest = hashlib.sha256(zip_path.read_bytes()).hexdigest()
            (folder / f'{zip_name}.sha256').write_text(f'{digest}  {zip_name}\n')
        return folder

    def test_package_staging_layout_pointer_and_never_runs_outside_app(self):
        fx = self._stage_fixture('pkg-layout')
        checkout, staging = fx['checkout'], fx['staging']
        sha, short = self._head(checkout)
        pkg = self._write_package(fx, fx['root'] / 'pkg', sha)

        result = self._stage_package(fx, pkg, ['--marker', 'none'])
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

        stage_dir = staging / f'SIGNED.plexus-app.{short}'
        bundle = stage_dir / 'Service Connections.app'
        program = bundle / 'Contents/MacOS/ck-plexus'
        sidecar = stage_dir / 'Service Connections.app.sha256'
        self.assertTrue(bundle.is_dir() and not bundle.is_symlink())
        self.assertTrue(program.is_file() and os.access(program, os.X_OK))
        self.assertTrue(sidecar.is_file())
        expected_sidecar = run(
            ['shasum', '-a', '256', 'Service Connections.app/Contents/MacOS/ck-plexus'], cwd=stage_dir)
        self.assertEqual(sidecar.read_text(), expected_sidecar.stdout)
        self.assertEqual(run(['shasum', '-c', sidecar.name], cwd=stage_dir).returncode, 0)

        admin = staging / f'SIGNED.ck-plexus-admin.{short}'
        admin_sidecar = staging / f'SIGNED.ck-plexus-admin.{short}.sha256'
        self.assertTrue(admin.is_file() and os.access(admin, os.X_OK))
        self.assertEqual(run(['shasum', '-c', admin_sidecar.name], cwd=staging).returncode, 0)
        self.assertFalse((staging / f'SIGNED.ck-plexus.{short}').exists(), 'daemon must not also be staged as a flat file')
        self.assertFalse((staging / 'THIRD-PARTY-NOTICES.md').exists(), 'unpacked notices must not leak into staging root')
        self.assertEqual(list(staging.glob('.candidate.*')), [])
        self.assertFalse((staging / '.publish.lock').exists())
        self.assertFalse((checkout / 'target').exists(), '--package must not need or read target/release')

        daemon_pointer = (staging / 'ck-plexus.current').read_text().splitlines()
        self.assertEqual(len(daemon_pointer), 3)
        self.assertEqual(daemon_pointer[0], f'stage={staging}/SIGNED.plexus-app.{short}/Service Connections.app')
        self.assertEqual(daemon_pointer[1], f'revision={sha}')
        self.assertTrue(daemon_pointer[2].startswith('declared_at='))
        admin_pointer = (staging / 'ck-plexus-admin.current').read_text().splitlines()
        self.assertEqual(admin_pointer[:2], [f'stage={admin}', f'revision={sha}'])

        codesign_calls = self._jsonl(fx['logs']['codesign'])
        self.assertFalse([c for c in codesign_calls if '--force' in c or '--sign' in c], 'package staging re-signed something')
        self.assertTrue(any(c[:-1] == ['--verify', '--deep', '--strict'] and c[-1].endswith('Service Connections.app')
                            for c in codesign_calls), codesign_calls)
        self.assertTrue(any(c[:-1] == ['--verify', '--strict', '--check-notarization'] and c[-1].endswith(admin.name)
                            for c in codesign_calls), codesign_calls)
        self.assertTrue(any('--entitlements' in c for c in codesign_calls), 'entitlements were not checked')
        xcrun_calls = self._jsonl(fx['logs']['xcrun'])
        self.assertTrue(any(c[:2] == ['stapler', 'validate'] and c[2].endswith('Service Connections.app')
                            for c in xcrun_calls), xcrun_calls)

        ditto_calls = self._jsonl(fx['logs']['ditto'])
        self.assertEqual(len(ditto_calls), 2)
        self.assertTrue(all(c[:2] == ['-x', '-k'] for c in ditto_calls), ditto_calls)
        self.assertEqual({Path(c[2]).name for c in ditto_calls},
                         {'ck-plexus-darwin-arm64.zip', 'ck-plexus-admin-darwin-arm64.zip'})

        starts = [line.split('\t') for line in fx['logs']['starts'].read_text().splitlines()]
        self.assertFalse([s for s in starts if s[0] == 'OUTSIDE'], starts)
        self.assertEqual({s[2] for s in starts}, {'--version', '--check-catalog', '--smoke-probe'}, starts)
        self.assertTrue(all('/Service Connections.app/Contents/MacOS/ck-plexus' in s[1] and '/.candidate.' in s[1]
                            for s in starts), starts)

    def test_package_zip_checksum_mismatch_refuses_before_unpack_or_run(self):
        fx = self._stage_fixture('pkg-checksum')
        checkout, staging = fx['checkout'], fx['staging']
        sha1, _ = self._head(checkout)
        first = self._stage_package(fx, self._write_package(fx, fx['root'] / 'pkg1', sha1), ['--marker', 'none'])
        self.assertEqual(first.returncode, 0, first.stdout + first.stderr)
        before = self._snapshot_tree(staging)
        starts_before = len(fx['logs']['starts'].read_text().splitlines())
        ditto_before = len(self._jsonl(fx['logs']['ditto']))

        sha2, _ = self._next_commit(checkout)
        good_pkg2 = self._write_package(fx, fx['root'] / 'pkg2', sha2)
        for index, zip_name in enumerate(('ck-plexus-darwin-arm64.zip', 'ck-plexus-admin-darwin-arm64.zip')):
            with self.subTest(zip_name=zip_name):
                bad_pkg = fx['root'] / f'bad-pkg-{index}'
                shutil.copytree(good_pkg2, bad_pkg)
                with (bad_pkg / zip_name).open('ab') as stream:
                    stream.write(b'tampered')
                result = self._stage_package(fx, bad_pkg, ['--marker', 'none'])
                self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
                self.assertIn('does not match its checksum', result.stderr)
                self.assertEqual(self._snapshot_tree(staging), before, 'checksum refusal changed staging contents')

        self.assertEqual(len(fx['logs']['starts'].read_text().splitlines()), starts_before)
        self.assertEqual(len(self._jsonl(fx['logs']['ditto'])), ditto_before, 'unpacked before verifying checksums')

    def test_package_signature_failure_leaves_pointer_and_pair_before_untouched(self):
        fx = self._stage_fixture('pkg-bad-signature')
        checkout, staging = fx['checkout'], fx['staging']
        plain_first = self._stage_plain(fx, ['--marker', 'none'])
        self.assertEqual(plain_first.returncode, 0, plain_first.stdout + plain_first.stderr)
        before = self._snapshot_tree(staging)

        sha2, _ = self._next_commit(checkout)
        pkg2 = self._write_package(fx, fx['root'] / 'pkg2', sha2)
        cases = [
            ('app signature', {'FAKE_CODESIGN_FAIL': 'Service Connections.app'}, 'Service Connections.app signature'),
            ('app ticket', {'FAKE_STAPLER_FAIL': '1'}, 'notarization ticket'),
            ('admin signature', {'FAKE_CODESIGN_FAIL': 'SIGNED.ck-plexus-admin.'}, 'ck-plexus-admin signature'),
            ('app runtime missing', {'FAKE_CODESIGN_NO_RUNTIME': '1'}, 'hardened runtime'),
            ('app get-task-allow', {'FAKE_CODESIGN_GET_TASK_ALLOW': '1'}, 'get-task-allow'),
        ]
        for label, env_extra, message in cases:
            with self.subTest(case=label):
                result = self._stage_package(fx, pkg2, ['--marker', 'none'], env_extra=env_extra)
                self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
                self.assertIn(message, result.stderr, result.stdout + result.stderr)
                self.assertEqual(self._snapshot_tree(staging), before,
                                 f'{label} refusal changed pointer or the pair before')

    def test_staging_retires_pairs_across_plain_and_app_forms_without_touching_others(self):
        fx = self._stage_fixture('retire-mix')
        checkout, staging = fx['checkout'], fx['staging']
        staging.mkdir()
        (staging / 'notes.txt').write_bytes(b'keep notes')
        (staging / 'keep-dir').mkdir()
        (staging / 'keep-dir/inner').write_bytes(b'keep inner')
        (staging / 'SIGNED.other-tool.abcdef0').write_bytes(b'other module')
        sentinels = {
            'notes.txt': b'keep notes',
            'keep-dir/inner': b'keep inner',
            'SIGNED.other-tool.abcdef0': b'other module',
        }

        def assert_sentinels():
            for rel, content in sentinels.items():
                self.assertEqual((staging / rel).read_bytes(), content, f'sentinel {rel} was touched')

        # Plain first.
        sha1, short1 = self._head(checkout)
        result = self._stage_plain(fx, ['--marker', 'none'])
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        plain1 = [staging / f'SIGNED.ck-plexus.{short1}', staging / f'SIGNED.ck-plexus.{short1}.sha256',
                  staging / f'SIGNED.ck-plexus-admin.{short1}', staging / f'SIGNED.ck-plexus-admin.{short1}.sha256']
        for path in plain1:
            self.assertTrue(path.is_file(), path)
        self.assertTrue((staging / 'ck-plexus.current').read_text().startswith(f'stage={staging}/SIGNED.ck-plexus.{short1}\n'))
        assert_sentinels()

        # App replaces plain.
        sha2, short2 = self._next_commit(checkout)
        pkg2 = self._write_package(fx, fx['root'] / 'pkg2', sha2)
        result = self._stage_package(fx, pkg2, ['--marker', 'none'])
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        for path in plain1:
            self.assertFalse(path.exists(), f'{path.name} was not retired when the app was staged')
        app2_dir = staging / f'SIGNED.plexus-app.{short2}'
        self.assertTrue((app2_dir / 'Service Connections.app/Contents/MacOS/ck-plexus').is_file())
        self.assertTrue((app2_dir / 'Service Connections.app.sha256').is_file())
        self.assertTrue((staging / f'SIGNED.ck-plexus-admin.{short2}').is_file())
        self.assertTrue((staging / f'SIGNED.ck-plexus-admin.{short2}.sha256').is_file())
        self.assertTrue((staging / 'ck-plexus.current').read_text().startswith(
            f'stage={staging}/SIGNED.plexus-app.{short2}/Service Connections.app\n'))
        assert_sentinels()

        # Plain replaces app: the app folder and everything inside it is retired as a whole.
        sha3, short3 = self._next_commit(checkout)
        result = self._stage_plain(fx, ['--marker', 'none'])
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertFalse(app2_dir.exists(), 'old app stage folder must be retired as a whole')
        self.assertFalse((staging / f'SIGNED.ck-plexus-admin.{short2}').exists())
        self.assertFalse((staging / f'SIGNED.ck-plexus-admin.{short2}.sha256').exists())
        for name in (f'SIGNED.ck-plexus.{short3}', f'SIGNED.ck-plexus.{short3}.sha256',
                     f'SIGNED.ck-plexus-admin.{short3}', f'SIGNED.ck-plexus-admin.{short3}.sha256'):
            self.assertTrue((staging / name).is_file(), name)
        self.assertTrue((staging / 'ck-plexus.current').read_text().startswith(f'stage={staging}/SIGNED.ck-plexus.{short3}\n'))
        self.assertTrue((staging / 'ck-plexus-admin.current').read_text().startswith(
            f'stage={staging}/SIGNED.ck-plexus-admin.{short3}\n'))
        assert_sentinels()

        # App replaces plain again.
        sha4, short4 = self._next_commit(checkout)
        pkg4 = self._write_package(fx, fx['root'] / 'pkg4', sha4)
        result = self._stage_package(fx, pkg4, ['--marker', 'none'])
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertFalse((staging / f'SIGNED.ck-plexus.{short3}').exists())
        self.assertFalse((staging / f'SIGNED.ck-plexus.{short3}.sha256').exists())
        self.assertTrue((staging / f'SIGNED.plexus-app.{short4}' / 'Service Connections.app').is_dir())
        assert_sentinels()

    def test_same_commit_cannot_be_staged_twice_in_any_form_mix(self):
        mixes = [('plain', 'plain'), ('plain', 'package'), ('package', 'plain'), ('package', 'package')]
        for first_form, second_form in mixes:
            with self.subTest(first=first_form, second=second_form):
                fx = self._stage_fixture(f'immut-{first_form}-{second_form}')
                pkg = self._write_package(fx, fx['root'] / 'pkg', self._head(fx['checkout'])[0])

                def stage_form(form):
                    if form == 'plain':
                        return self._stage_plain(fx, ['--marker', 'none'])
                    return self._stage_package(fx, pkg, ['--marker', 'none'])

                first = stage_form(first_form)
                self.assertEqual(first.returncode, 0, first.stdout + first.stderr)
                before = self._snapshot_tree(fx['staging'])
                second = stage_form(second_form)
                self.assertNotEqual(second.returncode, 0, f'{first_form} then {second_form} staged one commit twice')
                self.assertIn('immutable staging artifact', second.stderr)
                self.assertEqual(self._snapshot_tree(fx['staging']), before)

        # A leftover daemon from a partial pair must also block the same commit.
        for kind in ('plain', 'app'):
            with self.subTest(leftover=kind):
                fx = self._stage_fixture(f'immut-leftover-{kind}')
                sha, short = self._head(fx['checkout'])
                staging = fx['staging']
                staging.mkdir()
                if kind == 'plain':
                    (staging / f'SIGNED.ck-plexus.{short}').write_text('partial leftover')
                else:
                    (staging / f'SIGNED.plexus-app.{short}').mkdir()
                pkg = self._write_package(fx, fx['root'] / 'pkg', sha)
                before = self._snapshot_tree(staging)
                result = self._stage_package(fx, pkg, ['--marker', 'none'])
                self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
                self.assertIn('immutable staging artifact', result.stderr)
                self.assertEqual(self._snapshot_tree(staging), before)

    def test_package_marker_compares_inner_app_program_with_live_app_link(self):
        fx = self._stage_fixture('pkg-marker')
        checkout = fx['checkout']
        sha, _ = self._head(checkout)
        control = 'control-needle-abc'
        marker = 'marker-only-in-new-build'
        shared = 'shared-common-string'
        pkg = self._write_package(fx, fx['root'] / 'pkg', sha, literals=(control, marker, shared))

        # Live bin/ck-plexus is a relative link into an installed app, as module_app.py makes it.
        live_app = fx['home'] / '.local/share/cortexkit/apps/plexus/Live Connections.app'
        live_program = live_app / 'Contents/MacOS/ck-plexus'
        live_program.parent.mkdir(parents=True)
        live_program.write_text(f'{control}\n{shared}\n')
        live_link = fx['home'] / '.local/share/cortexkit/bin/ck-plexus'
        os.symlink('../apps/plexus/Live Connections.app/Contents/MacOS/ck-plexus', live_link)
        self.assertTrue(live_link.is_symlink())

        result = self._stage_package(fx, pkg, ['--marker', marker, '--control', control])
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn('staged=1 live=1', result.stdout, result.stdout)
        self.assertIn('staged=1 live=0  DISCRIMINATES', result.stdout, result.stdout)

        strings_paths = self._jsonl(fx['logs']['strings'])
        self.assertIn(str(live_link), strings_paths, 'control and marker must read the live path')
        staged_reads = {p for p in strings_paths if p.endswith('/Service Connections.app/Contents/MacOS/ck-plexus')}
        self.assertEqual(len(staged_reads), 1, f'marker and control must read one inner binary, got {strings_paths}')
        staged_read = next(iter(staged_reads))
        self.assertIn('/.candidate.', staged_read, staged_read)

    def test_a_failed_run_with_only_skipped_jobs_is_not_green(self):
        tools = self.tmp / 'bin'
        write_executable(tools / 'gh', '''#!/bin/sh
case "$*" in
  *"--json jobs"*)
    case "$*" in
      *".jobs | length"*) echo 1;;
      *"bad="*) echo bad=;;
      *'select(.conclusion=="success")'*) echo 0;;
    esac;;
  *"--json status"*) echo completed;;
  *"--json conclusion"*) echo failure;;
  *"--json url"*) echo https://example.invalid/run;;
esac
''')
        result = run(['bash', SCRIPTS / 'watch-ci.sh', '12345'],
                     env={'PATH': f'{tools}:{SYSTEM_PATH}', 'REPO': 'owner/repo',
                          'OPERATOR_GH_FALLBACK_PATHS': '', 'WATCH_CI_POLL_SLEEP': '0',
                          'WATCH_CI_VERDICT_RETRY_SLEEP': '0'})
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)

    def test_provenance_requires_the_exact_clean_reported_commit(self):
        sha = 'a' * 40
        binary = self.tmp / 'candidate'
        for name in ['ck-plexus', 'ck-plexus-admin']:
            for stamp, accepted in [(sha, True), (sha + '-dirty', False), ('b' * 40, False),
                                    ('fixture-revision', False), (sha + '0', False), (sha[:12], False)]:
                with self.subTest(binary=name, stamp=stamp):
                    write_executable(binary, f'#!/bin/sh\necho "{name} 0.1.0 (commit {stamp}, lock 123abc)"\n')
                    result = run(['bash', SCRIPTS / 'lib/verify-build-commit.sh', binary, sha])
                    self.assertEqual(result.returncode == 0, accepted, result.stdout + result.stderr)

    def test_conformance_list_failure_cannot_be_hidden_by_partial_output(self):
        from test_scripts import load_gates_module
        step = next(step for step in load_gates_module().parse_workflow(str(REPO / '.github/workflows/ci.yml'))['jobs']['test']['steps']
                    if step.get('name') == 'Conformance fixtures')
        harness = write_executable(self.tmp / 'harness', '#!/bin/sh\necho partial\nexit 1\n')
        self.assertEqual(step['run'], 'bash scripts/run-conformance-fixtures.sh')
        source = (SCRIPTS / 'run-conformance-fixtures.sh').read_text()
        start = source.index('fixture_list=') if 'fixture_list=' in source else source.index('mapfile -t fixtures')
        end = source.index('echo "Fixtures:')
        result = run(['bash', '-c', 'set -euo pipefail\nharness="$1"\n' + source[start:end], 'test', harness])
        self.assertNotEqual(result.returncode, 0, 'a failed catalogue producer must refuse the step')

    def test_packed_build_stamps_use_one_git_batch(self):
        head = subprocess.check_output(['git', '-C', str(REPO), 'rev-parse', 'HEAD'], text=True).strip()
        binary = self.tmp / 'packed-binary'
        binary.write_text('a' * 24 + head + '\n')
        tools = self.tmp / 'bin'
        count = self.tmp / 'git-calls'
        real_git = shutil.which('git', path=SYSTEM_PATH)
        write_executable(tools / 'git', f'#!/bin/sh\necho call >> "{count}"\nexec "{real_git}" "$@"\n')
        result = run(['python3', SCRIPTS / 'lib/embedded-commit.py', binary, REPO, '40'],
                     env={'PATH':f'{tools}:{SYSTEM_PATH}'})
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.strip(), head)
        self.assertEqual(count.read_text().splitlines(), ['call'], "packed stamps must use one Git batch, not one process per window")

    def test_embedded_commit_resolves_dirty_candidates_and_keeps_binary_order(self):
        commits = [subprocess.check_output(['git', '-C', str(REPO), 'rev-parse', ref], text=True).strip()
                   for ref in ['HEAD', 'HEAD~1']]
        binary = self.tmp / 'stamps'
        binary.write_text('0' * 40 + '-dirty\n' + commits[0] + '\n')
        command = ['python3', SCRIPTS / 'lib/embedded-commit.py', binary, REPO, '40']
        result = run(command)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.strip(), commits[0], 'unresolvable dirty stamps must be ignored')
        first, second = sorted(commits, reverse=True)
        binary.write_text(first + '\n' + second + '\n')
        result = run(command)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.strip(), first, 'candidate order must follow the binary, not lexical sorting')

    def test_watch_defaults_to_the_local_ci_workflow(self):
        tools = self.tmp / 'bin'
        write_executable(tools / 'gh', '''#!/bin/sh
case "$*" in
  *"run list"*) case "$*" in *"--workflow ci.yml"*) echo 12345;; esac;;
  *"--json jobs"*) echo '';;
  *status*) echo completed;;
  *conclusion*) echo success;;
  *url*) echo https://example.invalid/run;;
esac
''')
        result = run(['bash', SCRIPTS / 'watch-ci.sh', 'HEAD'], cwd=REPO,
                     env={'PATH':f'{tools}:{SYSTEM_PATH}', 'REPO':'owner/repo',
                          'OPERATOR_GH_FALLBACK_PATHS':'', 'WATCH_CI_RESOLVE_ATTEMPTS':'1',
                          'WATCH_CI_RESOLVE_SLEEP':'0', 'WATCH_CI_POLL_SLEEP':'0', 'TMPDIR':str(self.tmp)})
        self.assertEqual(result.returncode, 0, "default watcher must find ci.yml: " + result.stdout + result.stderr)

    def test_catalog_check_copies_are_private_and_independent(self):
        binary = write_executable(self.tmp / "candidate", "#!/bin/sh\necho candidate\n")
        command = ['sh', '-c', '. "$1"; private_executable_copy "$2"', 'copy',
                   SCRIPTS / 'lib/private-copy.sh', binary]
        copies = []
        try:
            for _ in range(2):
                result = run(command)
                self.assertEqual(result.returncode, 0, result.stderr)
                copies.append(Path(result.stdout.strip()))
            self.assertNotEqual(copies[0], copies[1], "concurrent catalog checks must use independent directories")
            for copy in copies:
                self.assertEqual(copy.stat().st_mode & 0o777, 0o700, "catalog check directory must be owner-only")
                self.assertEqual(run([copy / 'ckdev-plexus']).stdout.strip(), 'candidate')
            shutil.rmtree(copies[0])
            self.assertTrue((copies[1] / 'ckdev-plexus').exists())
        finally:
            for copy in copies:
                shutil.rmtree(copy, ignore_errors=True)

    def test_optional_watch_bounds_are_validated(self):
        for key, name in [("WATCH_CI_RESOLVE_ATTEMPTS", "RESOLVE_ATTEMPTS"),
                          ("WATCH_CI_RESOLVE_SLEEP", "RESOLVE_SLEEP"),
                          ("WATCH_CI_POLL_SLEEP", "POLL_SLEEP")]:
            result = run(['bash', SCRIPTS / 'watch-ci.sh'], env={"REPO":"owner/repo", key:"invalid"})
            self.assertEqual(result.returncode, 2, "invalid watch bounds must be refused by name: " + result.stdout + result.stderr)
            self.assertIn(name + " must be", result.stderr, "invalid watch bounds must be refused by name")



if __name__ == '__main__':
    unittest.main(verbosity=2)
