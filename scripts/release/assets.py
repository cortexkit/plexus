"""Package and verify Plexus's installer assets on the release runners."""

import argparse
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import shutil
import stat
import subprocess
import sys
import tempfile
from zipfile import ZIP_DEFLATED, BadZipFile, ZipFile

from windows_imports import verify_windows_archive


BINARIES = ("ck-plexus", "ck-plexus-admin")
TARGETS = ("darwin-arm64", "darwin-x64", "linux-x64", "linux-arm64", "windows-x64", "windows-arm64")
CATALOG = "ck-plexus-catalog"
NOTICES = "THIRD-PARTY-NOTICES.md"
# The documentation site takes each module's page from its newest release.
MODULE_PAGE_SOURCE = "docs/module/plexus.md"
MODULE_PAGE = "module-plexus.md"
CAUSES = "causes-plexus.json"
# `ck upgrade` copies a database that the release manifest names when its number
# there rises, and an undo puts that copy back. Without this entry, undoing an
# update that moved the schema would start a program that can't open the store.
STORE = "store.db"
MIGRATIONS_SOURCE = "crates/plexus-core/src/store/migrations.rs"
# How core brings our data back when a lost computer returns: it calls `ck-plexus
# restore` after Agents and Projects, whose list says which plugins are installed.
# With an empty list our plugins would be removed. `catalog_dir` is a folder of one
# computer, so the new one keeps its own.
RESTORE = {
    "how": "command",
    "after": ["entorhinal"],
    "copies": True,
    "keep_settings": ["/catalog_dir"],
}
# On macOS the shared macos-module-app action packs ck-plexus inside this app bundle.
MACOS_APP = "Service Connections.app"
MACOS_APP_PROGRAM = f"{MACOS_APP}/Contents/MacOS/ck-plexus"
MACOS_APP_TICKET = f"{MACOS_APP}/Contents/CodeResources"
MACOS_APP_FILES = {
    f"{MACOS_APP}/Contents/Info.plist",
    MACOS_APP_PROGRAM,
    f"{MACOS_APP}/Contents/Resources/CortexKit.icns",
    f"{MACOS_APP}/Contents/Resources/{NOTICES}",
    f"{MACOS_APP}/Contents/_CodeSignature/CodeResources",
}
MACOS_APP_ALLOWED = MACOS_APP_FILES | {MACOS_APP_TICKET}
TRIPLET = r"(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)"
GLIBC_FLOOR = (2, 28)
ROOT = Path(__file__).resolve().parents[2]


def archive_path(directory, target, name):
    return directory / f"{name}-{target}.zip"


def member_name(target, binary):
    return f"{binary}.exe" if target.startswith("windows-") else binary


def is_macos_app(target, binary):
    return target.startswith("darwin-") and binary == "ck-plexus"


def pack(args):
    if is_macos_app(args.target, args.binary):
        raise ValueError("pack does not pack ck-plexus on macOS: use the ZIP from the macos-module-app action")
    name = member_name(args.target, args.binary)
    notices = args.notices.read_bytes()
    if not notices:
        raise ValueError(f"{args.notices}: generated notices are empty")
    args.directory.mkdir(parents=True, exist_ok=True)
    with ZipFile(archive_path(args.directory, args.target, args.binary), "x", ZIP_DEFLATED) as archive:
        archive.write(args.source / name, arcname=name)
        archive.writestr(NOTICES, notices)


def checksum(archive):
    digest = hashlib.sha256()
    with archive.open("rb") as source:
        for chunk in iter(lambda: source.read(1024 * 1024), b""):
            digest.update(chunk)
    return f"{digest.hexdigest()}  {archive.name}\n".encode("ascii")


def macos_app_member(archive):
    allowed_folders = {
        str(parent)
        for name in MACOS_APP_ALLOWED
        for parent in PurePosixPath(name).parents
        if str(parent) != "."
    }
    files = {}
    seen = set()
    for entry in archive.infolist():
        name = entry.filename
        kind = stat.S_IFMT(entry.external_attr >> 16)
        if kind not in (0, stat.S_IFREG, stat.S_IFDIR):
            raise ValueError(f"{archive.filename}: {name} is a link or special file; expected plain files in {MACOS_APP}")
        if name in seen:
            raise ValueError(f"{archive.filename}: {name} appears more than once")
        seen.add(name)
        if entry.is_dir() or kind == stat.S_IFDIR:
            if name.rstrip("/") not in allowed_folders:
                raise ValueError(f"{archive.filename}: unexpected folder {name}; expected only {MACOS_APP}")
            continue
        if name not in MACOS_APP_ALLOWED or not entry.file_size:
            raise ValueError(
                f"{archive.filename}: unexpected or empty entry {name}; expected {MACOS_APP} and its contents only"
            )
        files[name] = entry
    missing = sorted(MACOS_APP_FILES - files.keys())
    if missing:
        raise ValueError(f"{archive.filename}: {MACOS_APP} ZIP lacks {', '.join(missing)}")
    program = files[MACOS_APP_PROGRAM]
    if not (program.external_attr >> 16) & stat.S_IXUSR:
        raise ValueError(f"{archive.filename}: {MACOS_APP_PROGRAM} must be executable")
    return program


def extract_macos_app(archive, scratch):
    # The signature and Info.plist belong to the whole bundle: extract every file
    # and start the program where it stands inside Service Connections.app.
    for entry in archive.infolist():
        relative = PurePosixPath(entry.filename)
        if relative.is_absolute() or ".." in relative.parts:
            raise ValueError(f"{archive.filename}: unsafe member path {entry.filename}")
        if entry.is_dir():
            continue
        target = scratch.joinpath(*relative.parts)
        target.parent.mkdir(parents=True, exist_ok=True)
        with archive.open(entry) as source, target.open("xb") as destination:
            shutil.copyfileobj(source, destination)
        target.chmod(0o755 if entry.filename == MACOS_APP_PROGRAM else 0o644)
    return scratch.joinpath(*PurePosixPath(MACOS_APP_PROGRAM).parts)


def archive_member(archive, target, binary):
    if is_macos_app(target, binary):
        return macos_app_member(archive)
    expected = member_name(target, binary)
    entries = archive.infolist()
    files = {entry.filename: entry for entry in entries}
    if len(entries) != 2 or files.keys() != {expected, NOTICES} or not all(entry.file_size for entry in entries):
        raise ValueError(f"{archive.filename}: expected only nonempty {expected} and {NOTICES} at the ZIP root")
    executable = files[expected]
    if not target.startswith("windows-"):
        mode = executable.external_attr >> 16
        if not stat.S_ISREG(mode) or not mode & stat.S_IXUSR:
            raise ValueError(f"{archive.filename}: {expected} must be a regular executable")
    return executable


def probe(path, flag):
    return subprocess.check_output([str(path), flag], text=True, timeout=15).strip()


def check_glibc(args):
    floor = ".".join(map(str, GLIBC_FLOOR))
    incompatible = []
    for binary in args.binaries:
        version_info = subprocess.check_output(
            ["readelf", "--wide", "--version-info", "--", str(binary)],
            env=dict(os.environ, LC_ALL="C"), text=True,
        )
        # In readelf's version needs entries, Name precedes Flags. Version
        # definitions are exports, not requirements, and have Flags first.
        versions = re.findall(r"^\s*0x[0-9a-f]+:\s+Name: GLIBC_([0-9]+(?:\.[0-9]+)+)\s+Flags:", version_info, re.M)
        required = max((tuple(map(int, version.split("."))) for version in versions), default=None)
        if required is None:
            print(f"{binary}: no GLIBC version requirements")
            continue
        version = ".".join(map(str, required))
        print(f"{binary}: requires GLIBC_{version} (limit GLIBC_{floor})")
        if required > GLIBC_FLOOR:
            incompatible.append(str(binary))
    if incompatible:
        raise ValueError(f"glibc requirement exceeds GLIBC_{floor}: {', '.join(incompatible)}")


def check_macos_libraries(args):
    """Refuse a program that needs a library which macOS itself doesn't have.

    A build computer has Homebrew, so the program would start there all the same.
    """
    foreign = []
    for binary in args.binaries:
        listing = subprocess.check_output(["otool", "-L", str(binary)], text=True)
        # The first line names the program; each following one starts with a library.
        libraries = [line.split()[0] for line in listing.splitlines()[1:]]
        if not libraries:
            raise ValueError(f"{binary}: otool names no library")
        print(f"{binary}: {len(libraries)} libraries")
        foreign += [f"{binary} needs {name}" for name in libraries
                    if not name.startswith(("/usr/lib/", "/System/Library/"))]
    if foreign:
        raise ValueError(f"not part of macOS: {', '.join(foreign)}")


def check_build_folders(executable):
    """Refuse a program that names the folders of the computer that built it.

    This runs on the build computer, so its own folders are the ones to find.
    """
    content = executable.read_bytes()
    # Windows compilers write either separator and any case.
    lowered = content.lower()
    for folder in (Path.home(), ROOT):
        for spelling in {str(folder), folder.as_posix()}:
            at = lowered.find(spelling.lower().encode())
            if at >= 0:
                name = re.match(rb"[\x20-\x7e]*", content[at:at + 200])[0].decode()
                raise ValueError(f"{executable.name} names a build folder: {name}")


def verify_target(args):
    validate_revision(args.revision)
    # Check both Windows ZIPs before executing either binary or writing a checksum.
    if args.target.startswith("windows-"):
        for binary in BINARIES:
            verify_windows_archive(archive_path(args.directory, args.target, binary))
    for binary in BINARIES:
        path = archive_path(args.directory, args.target, binary)
        # Test the extracted release bytes, including the effect of hardened
        # runtime on macOS, not just the pre-signing build in target/release.
        # macOS can hold up a fresh executable in $TMPDIR much longer than in /tmp.
        # Windows can still hold a program open for a moment after it ended, for
        # example for its virus check. That's no reason to refuse the package.
        with ZipFile(path) as archive, tempfile.TemporaryDirectory(
            dir="/tmp" if sys.platform == "darwin" else None,
            # Only from Python 3.10 on, which the Windows runners have.
            **({"ignore_cleanup_errors": True} if sys.platform == "win32" else {}),
        ) as scratch:
            member = archive_member(archive, args.target, binary)
            if is_macos_app(args.target, binary):
                executable = extract_macos_app(archive, Path(scratch))
            else:
                executable = Path(scratch) / f"ckdev-{member.filename.removeprefix('ck-')}"
                with archive.open(member) as source, executable.open("xb") as destination:
                    shutil.copyfileobj(source, destination)
                executable.chmod(0o755)
            check_build_folders(executable)
            version = probe(executable, "--version")
            reported = re.fullmatch(rf"{binary} (\S+) \(commit {args.revision}, lock [0-9a-f]{{64}}\)", version)
            if not reported or reported[1] != args.version:
                raise ValueError(f"{path}: unexpected --version for {args.version} at {args.revision}: {version!r}")
            if binary == "ck-plexus":
                manifest = json.loads(probe(executable, "--manifest"))
                revision = manifest["provenance"]["build_git_sha"]
                if revision != args.revision:
                    raise ValueError(f"{path}: --manifest reports {revision!r}, expected {args.revision}")
                if args.target.startswith("darwin-"):
                    # Start the signed program against this commit's catalog,
                    # with no supervisor, store or network access.
                    catalog = str(ROOT / "catalog")
                    checked = subprocess.run(
                        [str(executable), "--check-catalog", catalog],
                        capture_output=True, text=True, timeout=15,
                    )
                    if checked.returncode != 0:
                        detail = (checked.stdout + checked.stderr).strip()
                        raise ValueError(f"{path}: --check-catalog exited {checked.returncode}: {detail}")
                    print(f"{path.name}: {checked.stdout.strip()}")
            print(f"{path.name}: {version}")
        path.with_suffix(".zip.sha256").write_bytes(checksum(path))


def validate_revision(revision):
    if not re.fullmatch(r"[0-9a-f]{40}", revision):
        raise ValueError("expected a full 40-character Git commit SHA")


def core_floor():
    floor = os.environ.get("PLEXUS_REQUIRES_CORE", "")
    if not re.fullmatch(TRIPLET, floor):
        raise ValueError("PLEXUS_REQUIRES_CORE must be set to the confirmed MAJOR.MINOR.PATCH floor before publishing")
    return floor


def assemble_catalog(output, revision, targets):
    # Read the Git tree and blobs, not the checkout, so no local edits or
    # generated files can enter the reviewed catalog.
    tree = subprocess.check_output(["git", "ls-tree", "-z", f"{revision}:catalog"])
    entries = []
    for entry in tree.split(b"\0"):
        if not entry:
            continue
        metadata, name = entry.split(b"\t", 1)
        if not name.endswith(b".jsonc"):
            continue
        mode, kind, blob = metadata.split()
        if mode not in (b"100644", b"100755") or kind != b"blob" or b"\\" in name:
            raise ValueError(f"catalog/{name!r}: expected a regular manifest with a ZIP root filename")
        entries.append((name.decode("utf-8"), blob.decode("ascii")))
    if not entries:
        raise ValueError(f"{revision}:catalog contains no reviewed JSONC manifests")

    # Setup accepts one file besides the manifests, by this name. The catalog
    # holds nothing by others, so the file only carries Plexus's own license.
    license_text = subprocess.check_output(["git", "show", f"{revision}:LICENSE"])
    if not license_text.strip():
        raise ValueError("LICENSE is empty")
    notices = b"# Plexus catalog\n\nThese files are part of Plexus and come under its license.\n\n" + license_text

    # The release index requires a target in each asset name. Write the ZIP
    # once so every target gets the same bytes, including the ZIP metadata.
    original, *copies = [archive_path(output, target, CATALOG) for target in targets]
    with ZipFile(original, "x", ZIP_DEFLATED) as archive:
        for name, blob in entries:
            content = subprocess.check_output(["git", "cat-file", "blob", blob])
            if not content:
                raise ValueError(f"catalog/{name}: manifest is empty")
            archive.writestr(name, content)
        archive.writestr(NOTICES, notices)
    with ZipFile(original) as archive:
        if archive.testzip() is not None:
            raise ValueError(f"{original}: ZIP integrity check failed")

    sidecar = checksum(original)
    original.with_suffix(".zip.sha256").write_bytes(sidecar)
    for path in copies:
        shutil.copyfile(original, path)
        copy_checksum = checksum(path)
        if copy_checksum.split()[0] != sidecar.split()[0]:
            raise ValueError(f"{path}: catalog ZIP differs from {original.name}")
        path.with_suffix(".zip.sha256").write_bytes(copy_checksum)


def assemble_module_page(output, revision):
    # Like the catalog, read the page from the release commit, not the checkout.
    content = subprocess.check_output(["git", "show", f"{revision}:{MODULE_PAGE_SOURCE}"])
    if not content.strip():
        raise ValueError(f"{MODULE_PAGE_SOURCE}: module page is empty")
    page = output / MODULE_PAGE
    page.write_bytes(content)
    (output / f"{MODULE_PAGE}.sha256").write_bytes(checksum(page))


def assemble_causes(output):
    # The assembly runner is Linux x64. Read the verified release ZIP rather
    # than rebuilding a program or serializing the list again here.
    with ZipFile(archive_path(output, "linux-x64", "ck-plexus")) as archive, tempfile.TemporaryDirectory() as scratch:
        member = archive_member(archive, "linux-x64", "ck-plexus")
        executable = Path(scratch) / "ckdev-plexus"
        with archive.open(member) as source, executable.open("xb") as destination:
            shutil.copyfileobj(source, destination)
        executable.chmod(0o755)
        checked = subprocess.run([str(executable), "--causes"], capture_output=True, timeout=15)
        if checked.returncode != 0:
            detail = checked.stderr.decode(errors="replace").strip()
            raise ValueError(f"ck-plexus-linux-x64 --causes exited {checked.returncode}: {detail}")
    listing = json.loads(checked.stdout)
    if listing["schema"] != "cortexkit.causes/v1" or listing["owner"] != "plexus":
        raise ValueError("ck-plexus-linux-x64 --causes did not report the Plexus causes list")
    path = output / CAUSES
    path.write_bytes(checked.stdout)
    (output / f"{CAUSES}.sha256").write_bytes(checksum(path))


def store_schema(revision):
    """The step of the database that a program has to know to use it.

    `ck upgrade` copies the store only when this number rises, and an undo puts
    that copy back.
    """
    # A Rust test keeps this line equal to what the migration list says.
    source = subprocess.check_output(["git", "show", f"{revision}:{MIGRATIONS_SOURCE}"], text=True)
    needed = re.findall(r"^pub const NEEDED_STEP: u32 = ([0-9]+);$", source, re.MULTILINE)
    if len(needed) != 1:
        raise ValueError(f"{MIGRATIONS_SOURCE}: expected one NEEDED_STEP, found {len(needed)}")
    return int(needed[0])


def assemble(args):
    validate_revision(args.revision)
    floor = core_floor()
    archives = [archive_path(args.directory, target, binary) for target in TARGETS for binary in BINARIES]
    files = {path.name for path in archives} | {f"{path.name}.sha256" for path in archives}
    actual = {path.name for path in args.directory.iterdir()}
    if actual != files:
        raise ValueError(f"wrong asset inventory: missing {sorted(files - actual)}; unexpected {sorted(actual - files)}")
    args.output.mkdir(parents=True)
    publish_targets = [target for target in TARGETS if not target.startswith("windows-") or args.publish_windows]
    for target in TARGETS:
        for binary in BINARIES:
            path = archive_path(args.directory, target, binary)
            sidecar = path.with_suffix(".zip.sha256")
            if sidecar.read_bytes() != checksum(path):
                raise ValueError(f"{sidecar}: checksum does not match the ZIP")
            with ZipFile(path) as archive:
                archive_member(archive, target, binary)
                if archive.testzip() is not None:
                    raise ValueError(f"{path}: ZIP integrity check failed")
            # All targets are verified even when Windows is not yet released.
            if target in publish_targets:
                shutil.copyfile(path, args.output / path.name)
                shutil.copyfile(sidecar, args.output / sidecar.name)

    assemble_catalog(args.output, args.revision, publish_targets)
    assemble_module_page(args.output, args.revision)
    assemble_causes(args.output)
    manifest: dict[str, object] = {
        "binaries": {binary: {"reports": args.revision} for binary in BINARIES},
        "stores": {STORE: store_schema(args.revision)},
        "formats": {"mail-restriction": 1},
        "requires_core": floor,
        "restore": RESTORE,
    }
    (args.output / "release-manifest.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    print(f"Verified {len(archives)} binary ZIPs and sidecars; prepared {len(list(args.output.iterdir()))} files in {args.output}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    packaging = commands.add_parser("pack")
    packaging.add_argument("source", type=Path)
    packaging.add_argument("directory", type=Path)
    packaging.add_argument("target", choices=TARGETS)
    packaging.add_argument("binary", choices=BINARIES)
    packaging.add_argument("notices", type=Path)
    verification = commands.add_parser("verify-target")
    verification.add_argument("directory", type=Path)
    verification.add_argument("target", choices=TARGETS)
    verification.add_argument("version")
    verification.add_argument("revision")
    assembly = commands.add_parser("assemble")
    assembly.add_argument("directory", type=Path)
    assembly.add_argument("output", type=Path)
    assembly.add_argument("revision")
    assembly.add_argument("--publish-windows", action="store_true")
    commands.add_parser("check-floor")
    glibc = commands.add_parser("check-glibc")
    glibc.add_argument("binaries", type=Path, nargs="+")
    macos_libraries = commands.add_parser("check-macos-libraries")
    macos_libraries.add_argument("binaries", type=Path, nargs="+")
    windows_crt = commands.add_parser("check-windows-crt")
    windows_crt.add_argument("archives", type=Path, nargs="+")
    args = parser.parse_args()
    try:
        if args.command == "pack":
            pack(args)
        elif args.command == "verify-target":
            verify_target(args)
        elif args.command == "assemble":
            assemble(args)
        elif args.command == "check-floor":
            print(f"requires_core: {core_floor()}")
        elif args.command == "check-glibc":
            check_glibc(args)
        elif args.command == "check-macos-libraries":
            check_macos_libraries(args)
        elif args.command == "check-windows-crt":
            for archive in args.archives:
                verify_windows_archive(archive)
    except (BadZipFile, KeyError, OSError, TypeError, ValueError, subprocess.SubprocessError) as error:
        parser.exit(1, f"release assets: {error}\n")


if __name__ == "__main__":
    main()
