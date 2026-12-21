#!/usr/bin/env python3
"""Build catalog plugin packages from pinned vendor Git trees."""

import argparse
import hashlib
import json
import re
import stat
import subprocess
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlsplit
from urllib.request import urlopen

ROOT = Path(__file__).resolve().parents[2]
MANIFESTS = {
    "agent-plugins": "plugin.json",
    "codex": ".codex-plugin/plugin.json",
    "claude": ".claude-plugin/plugin.json",
    "gemini": ".gemini-plugin/plugin.json",
}
MAX_ARCHIVE = 10 * 1024 * 1024
MAX_MEMBERS = 1000
MAX_MANIFEST = 64 * 1024
MAX_GUIDE = 16 * 1024
MAX_SKILLS = 64
MAX_FRONT_MATTER = 8192
LEGAL = re.compile(r"(?:LICEN[CS]E|NOTICE)(?:\.(?:txt|md))?", re.IGNORECASE)
SPDX_TEXTS = "https://raw.githubusercontent.com/spdx/license-list-data/d46e94e2c78ceede1cfc63cfa0396472d2798d4c/text"
LICENSE_TERMS = {
    "MIT": ("permission is hereby granted, free of charge", "without restriction, including without limitation"),
    "Apache-2.0": ("apache license", "version 2.0", "apache.org/licenses/license-2.0"),
    "0BSD": ("permission to use, copy, modify, and/or distribute this software for any purpose with or without fee is hereby granted",),
    "BSD-2-Clause": ("redistribution and use in source and binary forms", "redistributions in binary form must reproduce"),
    "BSD-3-Clause": ("redistribution and use in source and binary forms", "redistributions in binary form must reproduce"),
    "ISC": ("permission to use, copy, modify, and/or distribute this software for any purpose with or without fee is hereby granted",),
    "Unlicense": ("this is free and unencumbered software released into the public domain",),
    "CC0-1.0": ("creative commons", "cc0 1.0 universal", "waiver"),
}


class BuildError(Exception):
    pass


def require(condition, message):
    if not condition:
        raise BuildError(message)


def https_url(value):
    if not isinstance(value, str) or not re.fullmatch(r"https://[^\s\\]+", value):
        return False
    url = urlsplit(value)
    return bool(url.hostname and url.username is None and not url.fragment)


def json_object(data, path):
    def unique_object(pairs):
        result = {}
        for key, value in pairs:
            require(key not in result, f"{path}: duplicate JSON key {key!r}")
            result[key] = value
        return result

    try:
        value = json.loads(data, object_pairs_hook=unique_object)
    except (ValueError, UnicodeError) as error:
        raise BuildError(f"{path}: {error}") from error
    require(isinstance(value, dict), f"{path}: expected a JSON object")
    return value


def archive_path(path):
    require(isinstance(path, str) and all(
        part not in {".", ".."} and re.fullmatch(r"[A-Za-z0-9._-]+", part)
        for part in path.split("/")
    ), f"invalid archive path: {path!r}")
    require(len(path) <= 255 and (len(path) <= 100 or any(
        len(prefix) <= 155 and len(path) - len(prefix) - 1 <= 100
        for prefix in parents(path)
    )), f"archive path does not fit ustar: {path}")
    return path


def parents(path):
    while "/" in path:
        path = path.rsplit("/", 1)[0]
        yield path


def relative_path(path):
    require(isinstance(path, str), f"expected a relative path, got {path!r}")
    return archive_path(path.removeprefix("./").removesuffix("/"))


def read_config(data):
    cfg = json_object(data, "upstream.json")
    required = {"schema", "repository", "subdirectory", "manifest", "commit", "ref", "license"}
    require(required <= cfg.keys() <= required | {"skills", "server_url"},
            "upstream.json: missing required or unknown fields")
    require(type(cfg["schema"]) is int and cfg["schema"] == 1, "upstream.json: expected schema 1")
    require(https_url(cfg["repository"]) and all(c not in cfg["repository"] for c in "?#"),
            "upstream.json: repository must be an HTTPS Git URL")
    require(isinstance(cfg["manifest"], str) and cfg["manifest"] in MANIFESTS,
            "upstream.json: unsupported manifest kind")
    require(isinstance(cfg["commit"], str) and re.fullmatch(r"[a-f0-9]{40}", cfg["commit"]),
            "upstream.json: commit must be a full lowercase Git SHA")
    require(isinstance(cfg["ref"], str) and cfg["ref"] and not cfg["ref"].startswith("-"),
            "upstream.json: ref must name a branch or be latest-release")
    if cfg["ref"] != "latest-release":
        git(ROOT, "check-ref-format", f"refs/heads/{cfg['ref']}")
    if cfg["subdirectory"] != ".":
        archive_path(cfg["subdirectory"])
    require(isinstance(cfg["license"], str) and cfg["license"] in LICENSE_TERMS,
            f"upstream.json: license is not allowed: {cfg['license']!r}")
    if "skills" in cfg:
        require(isinstance(cfg["skills"], list) and all(isinstance(s, str) for s in cfg["skills"]),
                "upstream.json: skills must be a list of plugin-relative folders")
        require(len(set(cfg["skills"])) == len(cfg["skills"]), "upstream.json: duplicate skill folders")
        for path in cfg["skills"]:
            archive_path(path)
    if "server_url" in cfg:
        review = cfg["server_url"]
        require(isinstance(review, dict) and review.keys() == {"use", "vendor", "reason"}
                and https_url(review["use"]) and https_url(review["vendor"])
                and isinstance(review["reason"], str) and review["reason"].strip(),
                "upstream.json: server_url needs use, vendor and a non-empty reason")
    return cfg


def git(directory, *args):
    result = subprocess.run(["git", "-C", str(directory), *args], capture_output=True, check=False)
    require(result.returncode == 0, f"git {args[0]} failed: {result.stderr.decode(errors='replace').strip()}")
    return result.stdout


@dataclass(frozen=True)
class GitEntry:
    mode: str
    kind: str
    oid: str
    size: str


class VendorTree:
    def __init__(self, directory, cfg):
        self.directory = directory
        git(directory, "init", "--bare", "--quiet")
        commit = cfg["commit"]
        git(directory, "fetch", "--quiet", "--depth=1", "--no-tags", "--", cfg["repository"], commit)
        require(git(directory, "rev-parse", "FETCH_HEAD^{commit}").strip() == commit.encode(),
                f"vendor did not return commit {commit}")
        self.entries = {}
        for entry in git(directory, "ls-tree", "-rlz", commit).split(b"\0")[:-1]:
            metadata, path = entry.split(b"\t", 1)
            self.entries[path.decode("utf-8", "surrogateescape")] = GitEntry(*metadata.decode().split())
        self.prefix = "" if cfg["subdirectory"] == "." else cfg["subdirectory"] + "/"

    def read(self, path, limit=MAX_ARCHIVE):
        entry = self.entries.get(path)
        if entry is None:
            raise BuildError(f"missing upstream file: {path}")
        require(entry.mode in {"100644", "100755"} and entry.kind == "blob",
                f"upstream path is not a regular file: {path}")
        require(int(entry.size) <= limit, f"upstream file exceeds {limit} bytes: {path}")
        # Object bytes avoid checkout filters, symlink traversal and newline conversion.
        return git(self.directory, "cat-file", "blob", entry.oid)

    def manifest(self, kind):
        for candidate, path in MANIFESTS.items():
            if self.prefix + path in self.entries:
                require(candidate == kind, f"expected {candidate} manifest before {kind}: {self.prefix}{path}")
                return json_object(self.read(self.prefix + path, MAX_MANIFEST), path)
        raise BuildError(f"missing {kind} manifest at plugin root {self.prefix or '.'}")


def license_id(data):
    text = " ".join(data.decode("utf-8-sig").lower().split())
    matches = {name for name, terms in LICENSE_TERMS.items() if all(term in text for term in terms)}
    if {"BSD-2-Clause", "BSD-3-Clause"} <= matches:
        endorsement = "may be used to endorse or promote products derived from this software"
        matches.remove("BSD-2-Clause" if endorsement in text else "BSD-3-Clause")
    if {"ISC", "0BSD"} <= matches:
        notice = "provided that the above copyright notice and this permission notice appear in all copies"
        matches.remove("0BSD" if notice in text else "ISC")
    return next(iter(matches)) if len(matches) == 1 else None


def legal_files(tree, cfg, manifest):
    declared = manifest.get("license", cfg["license"])
    require(declared == cfg["license"],
            f"vendor manifest license {declared!r} does not match pinned license {cfg['license']!r}")
    scopes = [tree.prefix.removesuffix("/"), *parents(tree.prefix.removesuffix("/")), ""]
    by_scope = {scope: [] for scope in scopes}
    for path in tree.entries:
        scope, _, name = path.rpartition("/")
        if scope in by_scope and LEGAL.fullmatch(name):
            by_scope[scope].append((name, path))
    files = {}
    found = False
    for candidates in by_scope.values():
        for name, path in candidates:
            data = tree.read(path, MAX_MANIFEST)
            if not name.upper().startswith("NOTICE"):
                found = True
                actual = license_id(data)
                require(actual == cfg["license"],
                        f"{path}: license is not allowed or does not match {cfg['license']} (found {actual or 'unrecognized terms'})")
            require(name not in files or files[name] == data, f"conflicting upstream legal files named {name}")
            files[name] = data
    require(found, "missing vendor LICENSE file at the plugin root or a parent directory")
    return files


def endpoint(document, path):
    servers = document.get("mcpServers", document)
    require(isinstance(servers, dict) and len(servers) == 1, f"{path}: expected exactly one MCP server")
    server = next(iter(servers.values()))
    require(isinstance(server, dict) and https_url(server.get("url")), f"{path}: expected one HTTPS server URL")
    return server["url"]


def vendor_endpoint(tree, cfg, manifest):
    value = manifest.get("mcpServers")
    if not isinstance(value, dict):
        if value is None:
            candidates = (["mcp.json"] if cfg["manifest"] == "agent-plugins" else [".mcp.json", "mcp.json"])
            value = next((path for path in candidates if tree.prefix + path in tree.entries), candidates[0])
        path = tree.prefix + relative_path(value)
        mcp = json_object(tree.read(path, MAX_MANIFEST), path)
    else:
        path = tree.prefix + MANIFESTS[cfg["manifest"]]
        mcp = {"mcpServers": value}
    return endpoint(mcp, path), path


def compare_endpoint(tree, cfg, manifest, local_mcp):
    plugin_url = endpoint(json_object(local_mcp, "mcp.json"), "mcp.json")
    vendor_url, path = vendor_endpoint(tree, cfg, manifest)
    review = cfg.get("server_url")
    if review is None:
        # An absent HTTPS path sends '/' too. Compare the root forms without rewriting
        # our URL: CortexKit looks up the saved MCP sign-in by the exact address.
        def root_slash(url):
            return url + "/" if re.fullmatch(r"https://[^/?#]+", url) else url

        matched = root_slash(plugin_url) == root_slash(vendor_url)
    else:
        matched = (plugin_url, vendor_url) == (review["use"], review["vendor"])
    require(matched, f"MCP server address mismatch: package {plugin_url!r}; vendor {vendor_url!r} ({path})")
    return vendor_url


def selected_skills(tree, cfg, manifest):
    selectors = manifest.get("skills", "skills")
    if isinstance(selectors, str):
        selectors = [selectors]
    require(isinstance(selectors, list), "vendor manifest: skills must be a path or a list of paths")
    selected = set()
    suffix = "/SKILL.md"
    for selector in selectors:
        path = relative_path(selector)
        if path.endswith(suffix):
            require(tree.prefix + path in tree.entries, f"missing selected skill file: {path}")
            selected.add(path[:-len(suffix)])
        elif tree.prefix + path + suffix in tree.entries:
            selected.add(path)
        else:
            prefix = tree.prefix + path + "/"
            if selector != "skills" or "skills" in manifest:
                require(any(p.startswith(prefix) for p in tree.entries), f"missing selected skills directory: {path}")
            selected.update(p[len(tree.prefix):-len(suffix)] for p in tree.entries
                            if p.startswith(prefix) and p.endswith(suffix) and p[len(prefix):].count("/") == 1)
    subset = set(cfg.get("skills", selected))
    require(subset <= selected, f"skills not selected by the vendor manifest: {', '.join(sorted(subset - selected))}")
    require(len(subset) + 1 <= MAX_SKILLS, f"package exceeds the {MAX_SKILLS}-skill review limit (including the guide)")
    return sorted(subset)


def check_skill(path, data):
    folder = path.split("/")[1]
    text = data.decode("utf-8")
    front = re.match(r"\A---\r?\n([\s\S]*?)\r?\n---(?:\r?\n|\Z)", text)
    if front is None:
        raise BuildError(f"{path}: missing skill front matter")
    require(len(front[1].encode()) <= MAX_FRONT_MATTER,
            f"{path}: skill front matter exceeds {MAX_FRONT_MATTER} bytes")
    keys = re.findall(r"^([A-Za-z0-9_-]+):(?:[ \t\r]|$)", front[1], re.MULTILINE)
    require(len(keys) == len(set(keys)), f"{path}: duplicate skill front matter key")
    require(not re.search(r"^ *(?:[A-Za-z0-9_-]+:|-)[ \t]+[&*!]\S", front[1], re.MULTILINE),
            f"{path}: skill front matter uses a YAML anchor, alias or tag")
    name = re.search(r"^name:[ \t]+([^\r\n]+)", front[1], re.MULTILINE)
    require(name is not None and name[1].strip() in {folder, f"'{folder}'", f'"{folder}"'},
            f"{path}: skill name {name[1].strip() if name else '(missing)'} must match folder {folder!r}")
    license_field = re.search(r"^license:[ \t]*([^\r\n]*)", front[1], re.MULTILINE)
    if license_field is not None:
        value = license_field[1].strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in "'\"":
            value = value[1:-1]
        require(value in LICENSE_TERMS, f"{path}: skill license is not allowed: {value!r}")
        return value
    return None


def canonical_license(spdx_id):
    with urlopen(f"{SPDX_TEXTS}/{spdx_id}.txt", timeout=30) as reply:
        data = reply.read(MAX_MANIFEST + 1)
    require(0 < len(data) <= MAX_MANIFEST, f"invalid canonical {spdx_id} license text size")
    return data


def supplemental_license_path(spdx_id):
    return f"LICENSE-{spdx_id.upper()}"


def vendor_files(tree, cfg, manifest, guide_folder):
    files = legal_files(tree, cfg, manifest)
    executable = set()
    licenses = {cfg["license"]}
    size = sum(map(len, files.values()))
    for source in selected_skills(tree, cfg, manifest):
        folder = source.rsplit("/", 1)[-1]
        destination = f"skills/{folder}"
        require(destination != guide_folder, f"vendor skill would replace the capability guide: {source}")
        prefix = tree.prefix + source + "/"
        for path, entry in sorted(tree.entries.items()):
            if not path.startswith(prefix):
                continue
            member = archive_path(f"{destination}/{path[len(prefix):]}")
            require(member not in files, f"duplicate vendor member: {member}")
            require(len(files) < MAX_MEMBERS, f"package exceeds {MAX_MEMBERS} archive members")
            data = tree.read(path, MAX_ARCHIVE - size)
            if member == destination + "/SKILL.md":
                declared = check_skill(member, data)
                if declared:
                    licenses.add(declared)
            files[member] = data
            size += len(data)
            if entry.mode == "100755":
                executable.add(member)
    for spdx_id in sorted(licenses - {cfg["license"]}):
        files[supplemental_license_path(spdx_id)] = canonical_license(spdx_id)
    return files, executable, licenses


def local_files(directory):
    result = {}
    require(stat.S_ISDIR(directory.lstat().st_mode), f"not a package directory: {directory}")
    for path in sorted(directory.iterdir()):
        mode = path.lstat().st_mode
        if stat.S_ISDIR(mode):
            for name, value in local_files(path).items():
                result[archive_path(f"{path.name}/{name}")] = value
        else:
            require(stat.S_ISREG(mode), f"not a regular package file: {path}")
            require(path.stat().st_size <= MAX_ARCHIVE, f"package file exceeds {MAX_ARCHIVE} bytes: {path}")
            result[archive_path(path.name)] = (path.read_bytes(), bool(mode & stat.S_IXUSR))
    return result


def package_manifest(ck, files):
    entries = []
    names = {"ck.json": ("ck.json", True)}
    for path, (data, _) in sorted(files.items()):
        folded = path.lower()
        require(folded not in names, f"case-colliding or conflicting archive path: {path}")
        names[folded] = (path, True)
        for parent in parents(path):
            require(names.setdefault(parent.lower(), (parent, False)) == (parent, False),
                    f"case-colliding or conflicting archive directory: {parent}")
        entries.append({"path": path, "sha256": hashlib.sha256(data).hexdigest(), "bytes": len(data)})
    ck["files"] = entries
    output = (json.dumps(ck, indent=2, ensure_ascii=False) + "\n").encode()
    require(len(output) <= MAX_MANIFEST, f"ck.json exceeds the {MAX_MANIFEST}-byte install reader limit")
    require(len(files) + 1 <= MAX_MEMBERS, f"package exceeds {MAX_MEMBERS} archive members")
    archive_size = 1024 + sum(512 + (size + 511) // 512 * 512
                              for size in [len(output), *(pin["bytes"] for pin in entries)])
    require(archive_size <= MAX_ARCHIVE, f"package exceeds the {MAX_ARCHIVE}-byte ustar limit")
    return output


def expected_package(directory, scratch):
    present = local_files(directory)
    cfg = read_config(present["upstream.json"][0])
    ck = json_object(present["ck.json"][0], "ck.json")
    guide = archive_path(ck["body"]["capability"]["guide"])
    require(re.fullmatch(r"skills/[^/]+/SKILL\.md", guide), "ck.json: invalid capability guide path")
    require(len(present[guide][0]) <= MAX_GUIDE, f"{guide}: capability guide exceeds {MAX_GUIDE} bytes")
    check_skill(guide, present[guide][0])
    guide_folder = guide.rsplit("/", 1)[0]
    for name in ("plugin.json", "mcp.json"):
        require(len(present[name][0]) <= MAX_MANIFEST, f"{name} exceeds {MAX_MANIFEST} bytes")
    with tempfile.TemporaryDirectory(prefix="vendor-plugin-", dir=scratch) as temporary:
        tree = VendorTree(Path(temporary), cfg)
        manifest = tree.manifest(cfg["manifest"])
        vendor_url = compare_endpoint(tree, cfg, manifest, present["mcp.json"][0])
        vendor, executable, licenses = vendor_files(tree, cfg, manifest, guide_folder)
    licenses.add("MIT")  # The CortexKit overlay is MIT-licensed.
    package_license = ck.get("license")
    require(isinstance(package_license, str) and set(package_license.split(" AND ")) == licenses,
            f"ck.json license must reflect the overlay and vendor terms: {' AND '.join(sorted(licenses))}")
    require(json_object(present["plugin.json"][0], "plugin.json").get("license") == package_license,
            "plugin.json license must match ck.json license")
    supplemental = {supplemental_license_path(spdx_id) for spdx_id in LICENSE_TERMS}
    files = {path: value for path, value in present.items()
             if path != "ck.json" and not LEGAL.fullmatch(path)
             and path.upper() not in supplemental
             and (not path.startswith("skills/") or path.startswith(guide_folder + "/"))}
    for path, data in vendor.items():
        files[path] = (data, path in executable)
    files["ck.json"] = (package_manifest(ck, files), present["ck.json"][1])
    return present, files, vendor_url


def build(directory, scratch, check):
    present, expected, vendor_url = expected_package(directory, scratch)
    changed = sorted(path for path in present.keys() | expected.keys() if present.get(path) != expected.get(path))
    if check:
        require(not changed, f"package drift at {', '.join(changed)}; rerun the builder without --check")
    else:
        # Validate the whole prospective package before replacing any files.
        for path in changed:
            if path not in expected:
                stale = directory / path
                stale.unlink()
                for parent in stale.parents:
                    if parent == directory or any(parent.iterdir()):
                        break
                    parent.rmdir()
        for path in changed:
            if path in expected:
                data, executable = expected[path]
                target = directory / path
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(data)
                target.chmod(0o755 if executable else 0o644)
    print(f"{directory.name}: {'checked' if check else 'built' if changed else 'unchanged'} ({len(expected)} archive members)")
    return vendor_url


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="verify the package without modifying it")
    parser.add_argument("plugins", nargs="*", help="plugin slugs (default: all with an upstream.json)")
    args = parser.parse_args(argv)
    packages = ROOT / "plugins"
    names = args.plugins or sorted(p.parent.name for p in packages.glob("*/upstream.json"))
    if not names:
        parser.error("no upstream packages configured")
    scratch = ROOT / "target" / "scratch"
    scratch.mkdir(parents=True, exist_ok=True)
    failed = False
    for name in names:
        try:
            require(re.fullmatch(r"[a-z0-9]+(?:-[a-z0-9]+)*", name), f"invalid plugin slug: {name!r}")
            build(packages / name, scratch, args.check)
        except (BuildError, OSError, KeyError, ValueError, TypeError) as error:
            print(f"{name}: {error}", file=sys.stderr)
            failed = True
    return int(failed)


if __name__ == "__main__":
    raise SystemExit(main())
