"""Release workflow and macOS signing script rules for the ck-plexus app ZIP."""

import os
import sys
import unittest

from test_scripts import REPO, SCRIPTS, SYSTEM_PATH, Scratch, load_gates_module, run, write_executable


RELEASE_WORKFLOW = REPO / ".github" / "workflows" / "release.yml"
SIGN_SCRIPT = SCRIPTS / "release" / "macos-sign-notarize.sh"
MODULE_APP = "cortexkit/commons/.github/actions/macos-module-app"


class ReleaseWorkflowMacosTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.workflow = load_gates_module().parse_workflow(str(RELEASE_WORKFLOW))
        cls.env = cls.workflow["env"]
        cls.steps = cls.workflow["jobs"]["build"]["steps"]

    def app_action_steps(self):
        steps = [s for s in self.steps if s.get("uses", "").startswith(MODULE_APP + "@")]
        builds = [s for s in steps if s.get("with", {}).get("mode", "build") == "build"]
        checks = [s for s in steps if s.get("with", {}).get("mode") == "check"]
        self.assertEqual((len(steps), len(builds), len(checks)), (2, 1, 1))
        return builds[0], checks[0]

    def indices_matching(self, predicate):
        found = [i for i, step in enumerate(self.steps) if predicate(step)]
        self.assertTrue(found, "workflow no longer has a step matching the invariant")
        return found

    def test_both_app_action_steps_are_macos_only_and_share_the_workflow_pin(self):
        build, check = self.app_action_steps()
        # Read the pin from the workflow so re-pinning the workflow needs no test edit.
        pin = build["uses"].split("@", 1)[1]
        self.assertRegex(pin, r"^[0-9a-f]{40}$")
        for step in (build, check):
            self.assertEqual(step["uses"], f"{MODULE_APP}@{pin}")
            self.assertEqual(step.get("if"), "runner.os == 'macOS'")
            self.assertEqual(step["with"]["module-id"], "plexus")
            self.assertNotIn("continue-on-error", step)

    def test_build_and_check_bracket_zip_handling_and_check_demands_notarization(self):
        build, check = self.app_action_steps()
        cert_import = min(self.indices_matching(
            lambda s: "DEVELOPER_ID_APPLICATION_CERTIFICATE_BASE64" in s.get("env", {})))
        app_build = self.steps.index(build)
        package_checks = [
            i for i in self.indices_matching(
                lambda s: "assets.py verify-target" in s.get("run", "")
                or ("archive" in s.get("with", {}) and s is not check))
        ]
        self.assertLess(cert_import, app_build)
        self.assertLess(app_build, min(package_checks))

        # Nothing may modify or re-pack the app ZIP after mode: check and before upload.
        zip_touches = self.indices_matching(
            lambda s: "assets.py pack" in s.get("run", "")
            or "assets.py verify-target" in s.get("run", "")
            or s is build
            or ("archive" in s.get("with", {}) and s is not check)
        )
        check_index = self.steps.index(check)
        upload = min(self.indices_matching(lambda s: s.get("uses", "").startswith("actions/upload-artifact@")))
        self.assertLess(max(zip_touches), check_index)
        self.assertLess(check_index, upload)

        with_ = check["with"]
        self.assertEqual(with_.get("notarized", "true"), "true")
        self.assertEqual(with_["team-id"], "${{ env.APPLE_TEAM_ID }}")
        self.assertEqual(self.env["APPLE_TEAM_ID"], "5R5846NBPW")

        build_with = build["with"]
        self.assertTrue(build_with.get("api-key-path"), "build must receive the key as a file path to notarize")

    def test_credential_cleanup_always_runs_after_last_use(self):
        cleanup_index = min(self.indices_matching(lambda s: "delete-keychain" in s.get("run", "")))
        cleanup = self.steps[cleanup_index]
        self.assertIn("always()", cleanup.get("if", ""))
        self.assertIn("runner.os == 'macOS'", cleanup["if"])
        self.assertIn("rm -f", cleanup["run"])
        self.assertIn("delete-keychain", cleanup["run"])

        last_use = max(self.indices_matching(
            lambda s: "macos-sign-notarize.sh" in s.get("run", "")
            or "DEVELOPER_ID_APPLICATION_CERTIFICATE_BASE64" in s.get("env", {})
            or "APP_STORE_CONNECT_API_KEY" in s.get("env", {})
            or "APP_STORE_CONNECT_API_KEY_PATH" in s.get("env", {})
            or bool(s.get("with", {}).get("api-key-path"))
        ))
        self.assertLess(last_use, cleanup_index)

    def test_linux_and_windows_never_run_the_macos_signing_or_app_steps(self):
        for job in self.workflow["jobs"].values():
            for step in job["steps"]:
                run = step.get("run", "")
                env = step.get("env", {})
                macos_only = (
                    step.get("uses", "").startswith(MODULE_APP + "@")
                    or "macos-sign-notarize.sh" in run
                    or "delete-keychain" in run
                    or "DEVELOPER_ID_APPLICATION_CERTIFICATE_BASE64" in env
                    or "APP_STORE_CONNECT_API_KEY" in env
                    or "APP_STORE_CONNECT_API_KEY_PATH" in env
                )
                if macos_only:
                    self.assertIn("runner.os == 'macOS'", step.get("if", ""))

        # Plain packing still runs on Linux and Windows (their ZIPs come from assets.py pack).
        pack = self.steps[min(self.indices_matching(lambda s: "assets.py pack" in s.get("run", "")))]
        self.assertNotIn("if", pack)


class MacosSignNotarizeScriptTests(Scratch):
    def setUp(self):
        super().setUp()
        self.bin = self.tmp / "stub-bin"
        self.bin.mkdir()
        self.log = self.tmp / "calls.log"
        self.log.write_text("")
        write_executable(self.bin / "security", """
            #!/bin/sh
            if [ "$1" = "find-identity" ]; then
                printf '%s\n' "$STUB_IDENTITIES"
                exit 0
            fi
            exit 1
        """)
        write_executable(self.bin / "codesign", """
            #!/bin/sh
            printf 'codesign %s\n' "$*" >> "$STUB_LOG"
            exit 0
        """)
        write_executable(self.bin / "xcrun", """
            #!/bin/sh
            printf 'xcrun %s\n' "$*" >> "$STUB_LOG"
            printf '{"status": "%s"}\n' "$STUB_NOTARY_STATUS"
        """)
        os.symlink(sys.executable, self.bin / "python")

    def script(self, *args, env=None):
        merged = {
            "PATH": f"{self.bin}:{SYSTEM_PATH}",
            "STUB_LOG": str(self.log),
            "STUB_IDENTITIES": '  1) AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA "Developer ID Application: Example Corp (TEAM123456)"',
            "STUB_NOTARY_STATUS": "Accepted",
        }
        merged.update(env or {})
        return run(["bash", SIGN_SCRIPT, *args], env=merged)

    def log_lines(self):
        return self.log.read_text().splitlines()

    def test_sign_signs_and_verifies_only_plain_ck_plexus_admin(self):
        source = self.tmp / "release"
        source.mkdir()
        (source / "ck-plexus").write_bytes(b"bare module program")
        (source / "ck-plexus-admin").write_bytes(b"admin program")
        result = self.script("sign", str(source), "darwin-arm64")
        self.assertEqual(result.returncode, 0, result.stderr)
        lines = self.log_lines()
        admin = str(source / "ck-plexus-admin")
        self.assertEqual(lines, [
            f"codesign --force --options runtime --timestamp --sign "
            f"Developer ID Application: Example Corp (TEAM123456) {admin}",
            f"codesign --verify --strict --verbose=2 {admin}",
        ])

    def test_sign_refuses_when_not_exactly_one_developer_id_identity(self):
        for listing in (
            "",
            '  1) AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA "Apple Development: Example (TEAM123456)"',
            '  1) AAAA "Developer ID Application: One (TEAM123456)"\n'
            '  2) BBBB "Developer ID Application: Two (TEAM123456)"',
        ):
            with self.subTest(listing=listing):
                self.log.write_text("")
                result = self.script("sign", str(self.tmp), "darwin-arm64", env={"STUB_IDENTITIES": listing})
                self.assertEqual(result.returncode, 1)
                self.assertIn("exactly one valid Developer ID Application", result.stderr)
                self.assertEqual(self.log_lines(), [])

    def test_notarize_submits_only_admin_zip_and_keeps_zip_bytes(self):
        archives = self.tmp / "archives"
        archives.mkdir()
        module_zip = archives / "ck-plexus-darwin-arm64.zip"
        admin_zip = archives / "ck-plexus-admin-darwin-arm64.zip"
        module_zip.write_bytes(b"stapled app zip bytes")
        admin_zip.write_bytes(b"plain admin zip bytes")
        key = self.tmp / "notary-key.p8"
        key.write_text("test-key")
        env = {
            "APP_STORE_CONNECT_API_KEY_PATH": str(key),
            "APP_STORE_CONNECT_API_KEY_ID": "KEYID12345",
            "APP_STORE_CONNECT_API_ISSUER_ID": "issuer-id",
        }
        result = self.script("notarize", str(archives), "darwin-arm64", env=env)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.log_lines(), [
            f"xcrun notarytool submit {admin_zip} --key {key} --key-id KEYID12345 "
            "--issuer issuer-id --output-format json --wait"
        ])
        self.assertEqual(module_zip.read_bytes(), b"stapled app zip bytes")
        self.assertEqual(admin_zip.read_bytes(), b"plain admin zip bytes")

        self.log.write_text("")
        refused = self.script("notarize", str(archives), "darwin-arm64",
                              env={**env, "STUB_NOTARY_STATUS": "Invalid"})
        self.assertEqual(refused.returncode, 1)
        self.assertIn("notarization was not accepted", refused.stderr)
        self.assertEqual(admin_zip.read_bytes(), b"plain admin zip bytes")


if __name__ == "__main__":
    unittest.main()
