"""Exercise the release-asset CLI with synthetic binaries and a reviewed catalog."""

import hashlib
import json
import shutil
import struct
import sys
from pathlib import Path
from zipfile import ZipFile

from test_scripts import SCRIPTS, SYSTEM_PATH, Scratch, git, run, write_executable


ASSETS = SCRIPTS / "release" / "assets.py"
BINARIES = ("ck-plexus", "ck-plexus-admin")
TARGETS = ("darwin-arm64", "linux-x64", "linux-arm64", "windows-x64", "windows-arm64")
NOTICES = "THIRD-PARTY-NOTICES.md"
NOTICE_BYTES = b"# Fixture notices\n\nExample library\r\n"
VERSION = "0.1.0"
REVISION = "a" * 40
DIGEST = "b" * 64


# PE fixture from Automations (CortexKit/basal, commit 40f7f5b0, script/tests/release_assets.py).
def pe_fixture(*, direct=(), delay=(), by_address=False, pe32=False):
    # One section with room for both tables, their zero terminators, and names.
    image = bytearray(0x600)
    image[:2] = b"MZ"
    struct.pack_into("<I", image, 0x3C, 0x80)
    image[0x80:0x84] = b"PE\0\0"
    optional = 0x98
    optional_size = 0xE0 if pe32 else 0xF0
    machine = 0x14C if pe32 else 0x8664
    struct.pack_into("<HHIIIHH", image, 0x84, machine, 1, 0, 0, 0, optional_size, 2)
    image_base = 0x400000 if pe32 or by_address else 0x140000000
    if pe32:
        struct.pack_into("<H", image, optional, 0x10B)
        struct.pack_into("<I", image, optional + 28, image_base)
        directories = optional + 96
    else:
        struct.pack_into("<H", image, optional, 0x20B)
        struct.pack_into("<Q", image, optional + 24, image_base)
        directories = optional + 112
    struct.pack_into("<I", image, directories - 4, 16)
    struct.pack_into("<I", image, optional + 60, 0x200)
    struct.pack_into("<8sIIII", image, optional + optional_size, b".rdata", 0x400, 0x1000, 0x400, 0x200)

    name_offset = 0x300
    for index, names, offset, stride in ((1, direct, 0x200, 20), (13, delay, 0x280, 32)):
        if not names:
            continue
        struct.pack_into("<II", image, directories + 8 * index, offset + 0xE00, (len(names) + 1) * stride)
        for dll in names:
            name_rva = name_offset + 0xE00
            name = dll.encode("ascii") + b"\0"
            image[name_offset:name_offset + len(name)] = name
            name_offset += len(name)
            if index == 1:
                struct.pack_into("<I", image, offset + 12, name_rva)
            elif by_address:
                struct.pack_into("<II", image, offset, 0, image_base + name_rva)
            else:
                struct.pack_into("<II", image, offset, 1, name_rva)
            offset += stride
    return image


class ReleaseAssetsTests(Scratch):
    def invoke(self, *args, floor=""):
        return run([sys.executable, ASSETS, *args], cwd=self.tmp, env={"PLEXUS_REQUIRES_CORE": floor})

    def git(self, *args):
        result = git(*args, cwd=self.tmp)
        self.assertEqual(result.returncode, 0, result.stderr)
        return result.stdout.strip()

    def assert_checksum(self, path):
        archive = path.read_bytes()
        expected = f"{hashlib.sha256(archive).hexdigest()}  {path.name}\n"
        self.assertEqual(path.with_suffix(".zip.sha256").read_text(), expected)
        return archive

    def pack(self, output, target, binary):
        notices = self.tmp / "generated.md"
        notices.write_bytes(NOTICE_BYTES)
        return self.invoke("pack", self.tmp, output, target, binary, notices)

    def test_pack_includes_generated_notices_unchanged_in_all_program_archives(self):
        output = self.tmp / "assets"
        for target in TARGETS:
            for binary in BINARIES:
                with self.subTest(target=target, binary=binary):
                    member = binary + (".exe" if target.startswith("windows-") else "")
                    (self.tmp / member).write_bytes(b"program")
                    packed = self.pack(output, target, binary)
                    self.assertEqual(packed.returncode, 0, packed.stderr)
                    with ZipFile(output / f"{binary}-{target}.zip") as archive:
                        self.assertCountEqual(archive.namelist(), [member, NOTICES])
                        self.assertEqual(archive.read(NOTICES), NOTICE_BYTES)

    def test_verify_target_refuses_a_program_zip_missing_notices(self):
        executable = write_executable(self.tmp / "ck-plexus", "#!/bin/sh\nexit 2\n")
        path = self.tmp / "ck-plexus-linux-x64.zip"
        with ZipFile(path, "w") as archive:
            archive.write(executable, arcname="ck-plexus")
        result = self.invoke("verify-target", self.tmp, "linux-x64", VERSION, REVISION)
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn(f"expected only nonempty ck-plexus and {NOTICES} at the ZIP root", result.stderr)
        self.assertFalse(list(self.tmp.glob("*.sha256")))

    def test_assembly_copies_only_reviewed_catalog_bytes_to_each_included_target(self):
        self.git("init", "-q")
        catalog = self.tmp / "catalog"
        catalog.mkdir()
        manifests = {"first.jsonc": b"// reviewed\n{}\n", "second.jsonc": b"{\n}\n"}
        for name, contents in manifests.items():
            (catalog / name).write_bytes(contents)
        (catalog / "README.md").write_text("Not a manifest")
        (self.tmp / "LICENSE").write_text("MIT License\n")
        page = self.tmp / "docs" / "module" / "plexus.md"
        page.parent.mkdir(parents=True)
        page_bytes = b"# Service Connections\n\nReviewed page.\n"
        page.write_bytes(page_bytes)
        migrations = self.tmp / "crates" / "plexus-core" / "src" / "store" / "migrations.rs"
        migrations.parent.mkdir(parents=True)
        migrations.write_text("    Migration {\n        version: 8,\n    },\n    Migration {\n        version: 9,\n    },\n")
        self.git("add", "catalog", "docs", "crates", "LICENSE")
        self.git("-c", "user.name=Release Test", "-c", "user.email=test@example.invalid", "commit", "-qm", "catalog")
        revision = self.git("rev-parse", "HEAD")
        (catalog / "first.jsonc").write_text("not committed")
        (catalog / "untracked.jsonc").write_text("not committed")
        page.write_text("not committed")
        migrations.write_text("    Migration {\n        version: 10,\n    },\n")

        built = self.tmp / "built"
        built.mkdir()
        for target in TARGETS:
            for binary in BINARIES:
                member = binary + (".exe" if target.startswith("windows-") else "")
                executable = write_executable(self.tmp / member, "placeholder")
                path = built / f"{binary}-{target}.zip"
                with ZipFile(path, "w") as archive:
                    archive.write(executable, arcname=member)
                    archive.writestr(NOTICES, NOTICE_BYTES)
                digest = hashlib.sha256(path.read_bytes()).hexdigest()
                path.with_suffix(".zip.sha256").write_text(f"{digest}  {path.name}\n")

        cases = [
            ("publish", (), "1.2.3", ("darwin-arm64", "linux-x64", "linux-arm64")),
            ("publish-windows", ("--publish-windows",), "1.2.3", TARGETS),
            ("rehearse", ("--dry-run",), "", TARGETS),
        ]
        for name, flags, floor, targets in cases:
            with self.subTest(name=name):
                output = self.tmp / name
                result = self.invoke("assemble", built, output, revision, *flags, floor=floor)
                self.assertEqual(result.returncode, 0, result.stderr)
                expected = {"release-manifest.json", "module-plexus.md", "module-plexus.md.sha256"}
                # The module page comes from the release commit, not the edited checkout.
                self.assertEqual((output / "module-plexus.md").read_bytes(), page_bytes)
                self.assertEqual(
                    (output / "module-plexus.md.sha256").read_text(),
                    f"{hashlib.sha256(page_bytes).hexdigest()}  module-plexus.md\n",
                )
                copies = []
                for target in targets:
                    for asset in (*BINARIES, "ck-plexus-catalog"):
                        expected.update([f"{asset}-{target}.zip", f"{asset}-{target}.zip.sha256"])
                    archive = output / f"ck-plexus-catalog-{target}.zip"
                    copies.append(self.assert_checksum(archive))
                    with ZipFile(archive) as zip_file:
                        self.assertCountEqual(zip_file.namelist(), [*manifests, NOTICES])
                        self.assertEqual({name: zip_file.read(name) for name in manifests}, manifests)
                        self.assertTrue(zip_file.read(NOTICES).endswith(b"\n\nMIT License\n"))
                self.assertTrue(all(data == copies[0] for data in copies))
                self.assertEqual({path.name for path in output.iterdir()}, expected)
                manifest = {
                    "binaries": {binary: {"reports": revision} for binary in BINARIES},
                    "stores": {"store.db": 9},
                }
                if floor:
                    manifest["requires_core"] = floor
                self.assertEqual(json.loads((output / "release-manifest.json").read_text()), manifest)

    def test_tag_requires_a_confirmed_core_floor(self):
        for floor in ("", "01.2.3", "1.2", "v1.2.3"):
            with self.subTest(floor=floor):
                result = self.invoke("check-floor", floor=floor)
                self.assertEqual(result.returncode, 1)
                self.assertIn("PLEXUS_REQUIRES_CORE must be set", result.stderr)
        result = self.invoke("check-floor", floor="1.2.3")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.strip(), "requires_core: 1.2.3")

    def check_glibc(self, versions):
        # Feed GNU readelf output through the real command without needing ELF
        # binaries from different Linux distributions on the test host.
        readelf = write_executable(self.tmp / "readelf", """
            #!/bin/sh
            test "$#" = 4 && test "$1 $2 $3" = '--wide --version-info --' || exit 2
            cat "$4"
        """)
        for binary, output in versions.items():
            (self.tmp / binary).write_text(output)
        return run([sys.executable, ASSETS, "check-glibc", *versions], cwd=self.tmp, env={"PATH": f"{readelf.parent}:{SYSTEM_PATH}"})

    def test_glibc_requirements_are_compared_numerically(self):
        result = self.check_glibc({
            "ck-plexus": """
Version definition section '.gnu.version_d' contains 1 entry:
  0x0000: Rev: 1  Flags: none  Index: 2  Cnt: 1  Name: GLIBC_2.38

Version needs section '.gnu.version_r' contains 1 entry:
  0x0000: Version: 1  File: libc.so.6  Cnt: 2
  0x0010:   Name: GLIBC_2.28  Flags: none  Version: 3
  0x0020:   Name: GLIBC_2.4  Flags: none  Version: 4
""",
            "ck-plexus-admin": "No version information found in this file.\n",
        })
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.splitlines(), [
            "ck-plexus: requires GLIBC_2.28 (limit GLIBC_2.28)",
            "ck-plexus-admin: no GLIBC version requirements",
        ])

    def test_glibc_gate_rejects_requirements_above_the_floor(self):
        result = self.check_glibc({
            "ck-plexus": "No version information found in this file.\n",
            "ck-plexus-admin": """
Version needs section '.gnu.version_r' contains 1 entry:
  0x0000: Version: 1  File: libc.so.6  Cnt: 2
  0x0010:   Name: GLIBC_2.4  Flags: none  Version: 3
  0x0020:   Name: GLIBC_2.38  Flags: none  Version: 4
""",
        })
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertIn("ck-plexus-admin: requires GLIBC_2.38", result.stdout)
        self.assertIn("glibc requirement exceeds GLIBC_2.28: ck-plexus-admin", result.stderr)

    def check_windows_crt(self, image):
        path = self.tmp / "fixture.zip"
        with ZipFile(path, "w") as archive:
            archive.writestr("fixture.exe", image)
        return self.invoke("check-windows-crt", path)

    def assert_windows_crt_rejected(self, image, message):
        result = self.check_windows_crt(image)
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn(f"fixture.zip: fixture.exe: {message}", result.stderr)

    def test_windows_crt_accepts_system_dlls_and_ucrt(self):
        result = self.check_windows_crt(pe_fixture(
            direct=("KERNEL32.dll", "msvcrt.dll", "ucrtbase.dll"),
            delay=("api-ms-win-crt-runtime-l1-1-0.dll",),
        ))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("PE imports: KERNEL32.dll, msvcrt.dll, ucrtbase.dll, api-ms-win-crt-runtime-l1-1-0.dll",
                      result.stdout)

    def test_windows_crt_refuses_direct_vcruntime(self):
        self.assert_windows_crt_rejected(pe_fixture(direct=("KERNEL32.dll", "VCRUNTIME140.dll")),
                                         "imports Visual C++ runtime DLL(s): VCRUNTIME140.dll")

    def test_windows_crt_refuses_delay_loaded_msvcp(self):
        self.assert_windows_crt_rejected(pe_fixture(delay=("MSVCP140.dll",)),
                                         "imports Visual C++ runtime DLL(s): MSVCP140.dll")

    def test_windows_crt_refuses_by_address_delay_import(self):
        for pe32 in (False, True):
            with self.subTest(pe32=pe32):
                self.assert_windows_crt_rejected(pe_fixture(delay=("mSvCp140_1.DlL",), by_address=True, pe32=pe32),
                                                 "imports Visual C++ runtime DLL(s): mSvCp140_1.DlL")

    def test_windows_crt_refuses_other_redistributable_families(self):
        for dll in ("MSVCR120.dll", "CONCRT140.dll", "VCOMP140.dll", "VCCORLIB140.dll", "UCRTBASED.DLL"):
            with self.subTest(dll=dll):
                self.assert_windows_crt_rejected(pe_fixture(direct=(dll,)), f"imports Visual C++ runtime DLL(s): {dll}")

    def test_windows_crt_refuses_non_pe(self):
        self.assert_windows_crt_rejected(b"not a PE file", "invalid PE: missing PE DOS signature")

    def test_windows_crt_refuses_truncated_delay_directory(self):
        self.assert_windows_crt_rejected(pe_fixture(delay=("KERNEL32.dll",))[:0x290],
                                         "invalid PE: truncated PE import directory 13")

    def test_windows_crt_checks_both_packaged_binaries_before_probes_or_checksums(self):
        for target in ("windows-x64", "windows-arm64"):
            for blocked in BINARIES:
                with self.subTest(target=target, blocked=blocked):
                    built = self.tmp / f"built-{target}-{blocked}"
                    for binary in BINARIES:
                        path = self.tmp / f"{binary}.exe"
                        imports = ("VCRUNTIME140.dll",) if binary == blocked else ("KERNEL32.dll",)
                        path.write_bytes(pe_fixture(direct=imports))
                        packed = self.pack(built, target, binary)
                        self.assertEqual(packed.returncode, 0, packed.stderr)
                        # The check must read the archive member, not the build output.
                        path.write_bytes(pe_fixture())
                    result = self.invoke("verify-target", built, target, VERSION, REVISION)
                    self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
                    self.assertIn(f"{blocked}-{target}.zip: {blocked}.exe: imports Visual C++ runtime DLL(s): VCRUNTIME140.dll",
                                  result.stderr)
                    self.assertFalse(list(built.glob("*.sha256")))

    def test_windows_crt_checks_dll_members_in_the_final_zip(self):
        path = self.tmp / "ck-plexus-windows-x64.zip"
        with ZipFile(path, "w") as archive:
            archive.writestr("ck-plexus.exe", pe_fixture(direct=("KERNEL32.dll",)))
            archive.writestr("bin/helper.DLL", pe_fixture(delay=("MSVCP140.dll",)))
        result = self.invoke("verify-target", self.tmp, "windows-x64", VERSION, REVISION)
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn("ck-plexus-windows-x64.zip: bin/helper.DLL: imports Visual C++ runtime DLL(s): MSVCP140.dll",
                      result.stderr)
        self.assertFalse(list(self.tmp.glob("*.sha256")))

    def verify_archives(self, target, *, result=42, admin_version=VERSION, extra=""):
        output = self.tmp / "assets"
        for binary in BINARIES:
            version = VERSION if binary == "ck-plexus" else admin_version
            smoke = f'echo "ck-plexus smoke-probe ok: sandbox guest returned {result}"'
            if binary == "ck-plexus-admin" or not target.startswith("darwin-"):
                smoke = "exit 2"
            write_executable(self.tmp / binary, f"""
                #!/bin/sh
                test "${{0##*/}}" = 'ckdev-{binary.removeprefix('ck-')}' || exit 2
                case "$1" in
                    --version) echo '{binary} {version} (commit {REVISION}, lock {DIGEST})' ;;
                    --manifest) echo '{{"provenance":{{"build_git_sha":"{REVISION}"}}}}' ;;
                    --smoke-probe) {smoke} ;;
                    *) exit 2 ;;
                esac
                # {extra}
            """)
            packed = self.pack(output, target, binary)
            self.assertEqual(packed.returncode, 0, packed.stderr)
            (self.tmp / binary).unlink()
        return self.invoke("verify-target", output, target, VERSION, REVISION), output

    def test_darwin_probes_extracted_module_and_requires_guest_result(self):
        verified, output = self.verify_archives("darwin-arm64", result=41)
        self.assertEqual(verified.returncode, 1)
        self.assertIn("unexpected --smoke-probe result", verified.stderr)
        self.assertFalse(list(output.glob("*.sha256")))

    def test_darwin_checksums_both_final_archives_after_successful_probes(self):
        verified, output = self.verify_archives("darwin-arm64")
        self.assertEqual(verified.returncode, 0, verified.stderr)
        self.assertIn("sandbox guest returned 42", verified.stdout)
        for binary in BINARIES:
            self.assert_checksum(output / f"{binary}-darwin-arm64.zip")

    def test_linux_requires_the_admin_crate_version_without_running_the_smoke_probe(self):
        verified, output = self.verify_archives("linux-x64", admin_version="9.9.9")
        self.assertEqual(verified.returncode, 1)
        self.assertIn("ck-plexus-admin-linux-x64.zip: unexpected --version", verified.stderr)
        self.assert_checksum(output / "ck-plexus-linux-x64.zip")
        self.assertFalse((output / "ck-plexus-admin-linux-x64.zip.sha256").exists())

    def test_a_program_naming_a_folder_of_the_build_computer_is_refused(self):
        for folder in (Path.home() / ".cargo/registry/src/crate/lib.rs", SCRIPTS.parent / "target/out/settings.rs"):
            with self.subTest(folder=folder):
                shutil.rmtree(self.tmp / "assets", ignore_errors=True)
                verified, output = self.verify_archives("linux-x64", extra=folder)
                self.assertEqual(verified.returncode, 1, verified.stdout)
                self.assertIn(f"names a build folder: {folder}", verified.stderr)
                self.assertFalse(list(output.glob("*.sha256")))
