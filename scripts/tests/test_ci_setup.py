"""The shared CI installer must verify downloaded bytes before installation."""
import hashlib
import io
import tarfile

from test_scripts import SCRIPTS, SYSTEM_PATH, Scratch, run, write_executable


class NatsInstallerTests(Scratch):
    def installer_fixture(self, platform='linux-amd64'):
        archive = self.tmp / f'{platform}.tar.gz'
        payload = b'#!/bin/sh\necho fixture\n'
        with tarfile.open(archive, 'w:gz') as output:
            entry = tarfile.TarInfo(f'nats-server-v2.15.0-{platform}/nats-server')
            entry.size, entry.mode = len(payload), 0o755
            output.addfile(entry, io.BytesIO(payload))
        digest = hashlib.sha256(archive.read_bytes()).hexdigest()
        tools = self.tmp / 'bin'
        calls = self.tmp / 'installation'
        system, architecture = platform.split('-')
        machine = {'amd64': 'x86_64'}.get(architecture, architecture)
        write_executable(tools / 'uname', f'#!/bin/sh\ncase "$1" in -s) echo {system.capitalize()};; -m) echo {machine};; esac\n')
        write_executable(tools / 'curl', '''#!/bin/sh
while [ "$#" -gt 0 ]; do
  if [ "$1" = --output ]; then cp "$NATS_FIXTURE" "$2"; exit 0; fi
  shift
done
exit 99
''')
        write_executable(tools / 'sudo', '#!/bin/sh\nprintf "%s\\n" "$*" > "$NATS_CALLS"\n')
        write_executable(tools / 'nats-server', '#!/bin/sh\necho "nats-server: v2.15.0"\n')
        write_executable(tools / 'shasum', '#!/bin/sh\nprintf "%s  %s\\n" "$NATS_FIXTURE_DIGEST" "$3"\n')
        digest_variable = f"NATS_SERVER_{platform.replace('-', '_').upper()}_SHA256"
        env = {'PATH': f'{tools}:{SYSTEM_PATH}', 'NATS_SERVER_VERSION': '2.15.0',
               digest_variable: digest, 'NATS_FIXTURE': str(archive), 'NATS_FIXTURE_DIGEST': digest,
               'NATS_CALLS': str(calls), 'TMPDIR': str(self.tmp)}
        return env, calls, payload

    def test_archive_checksum_is_checked_before_installation(self):
        env, calls, _payload = self.installer_fixture()
        valid = run(['bash', SCRIPTS / 'install-nats-server.sh'], env=env)
        self.assertEqual(valid.returncode, 0, valid.stdout + valid.stderr)
        self.assertIn('/usr/local/bin/nats-server', calls.read_text())
        calls.unlink()
        invalid = run(['bash', SCRIPTS / 'install-nats-server.sh'], env={**env, 'NATS_SERVER_LINUX_AMD64_SHA256': '0' * 64})
        self.assertNotEqual(invalid.returncode, 0, 'mismatched archive digest must refuse installation')
        self.assertIn('checksum verification failed', invalid.stderr)
        self.assertFalse(calls.exists(), 'checksum refusal must precede sudo install')

    def test_each_mac_uses_its_own_pinned_archive_and_checksum(self):
        for platform in ('darwin-arm64', 'darwin-amd64'):
            with self.subTest(platform):
                env, _calls, payload = self.installer_fixture(platform)
                folder = self.tmp / f'{platform} tools'
                env['NATS_SERVER_INSTALL_DIR'] = str(folder)
                valid = run(['bash', SCRIPTS / 'install-nats-server.sh'], env=env)
                self.assertEqual(valid.returncode, 0, valid.stdout + valid.stderr)
                self.assertEqual((folder / 'nats-server').read_bytes(), payload)
                pin = f"NATS_SERVER_{platform.replace('-', '_').upper()}_SHA256"
                invalid = run(['bash', SCRIPTS / 'install-nats-server.sh'], env={**env, pin: '0' * 64})
                self.assertNotEqual(invalid.returncode, 0)
                self.assertIn(f'{platform}.tar.gz', invalid.stderr)

    def test_private_install_directory_needs_no_sudo_and_preserves_checksum_guard(self):
        env, calls, payload = self.installer_fixture()
        destination = self.tmp / 'private tools'
        env['NATS_SERVER_INSTALL_DIR'] = str(destination)
        valid = run(['bash', SCRIPTS / 'install-nats-server.sh'], env=env)
        self.assertEqual(valid.returncode, 0, valid.stdout + valid.stderr)
        binary = destination / 'nats-server'
        self.assertTrue(binary.exists(), 'the verified binary must land in the requested private directory')
        self.assertEqual(binary.read_bytes(), payload)
        self.assertIn('fixture', valid.stdout)
        self.assertFalse(calls.exists(), 'private installation must not invoke sudo')
        binary.unlink()
        invalid = run(['bash', SCRIPTS / 'install-nats-server.sh'],
                      env={**env, 'NATS_SERVER_LINUX_AMD64_SHA256': '0' * 64})
        self.assertNotEqual(invalid.returncode, 0)
        self.assertFalse(binary.exists(), 'checksum refusal must precede private installation')
