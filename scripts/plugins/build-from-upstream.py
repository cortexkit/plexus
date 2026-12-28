#!/usr/bin/env python3
"""Build catalog plugin packages from pinned vendor Git trees."""

import argparse
import hashlib
import json
import re
import stat
import struct
import subprocess
import sys
import tempfile
import zlib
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
MARKETPLACE = ".claude-plugin/marketplace.json"
MAX_ARCHIVE = 10 * 1024 * 1024
MAX_MEMBERS = 1000
MAX_MANIFEST = 64 * 1024
MAX_GUIDE = 16 * 1024
MAX_SKILLS = 64
MAX_FRONT_MATTER = 8192
ICON_PATH = "assets/icon.png"
NOTES = "CHANGELOG.md"
ICON_PX = 512
MAX_ICON_BYTES = 256 * 1024
PNG_SIGNATURE = b"\x89PNG\r\n\x1a\n"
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
SPDX_IDS = {name.lower(): name for name in LICENSE_TERMS}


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


def spdx_id(value):
    return SPDX_IDS.get(value.lower()) if isinstance(value, str) and value.isascii() else None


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
    license_name = spdx_id(cfg["license"])
    require(license_name is not None, f"upstream.json: license is not allowed: {cfg['license']!r}")
    cfg["license"] = license_name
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
        self.directories = {""}
        for entry in git(directory, "ls-tree", "-rtlz", commit).split(b"\0")[:-1]:
            metadata, path = entry.split(b"\t", 1)
            name = path.decode("utf-8", "surrogateescape")
            obj = GitEntry(*metadata.decode().split())
            if obj.kind == "tree":
                self.directories.add(name)
            else:
                self.entries[name] = obj
        self.prefix = "" if cfg["subdirectory"] == "." else cfg["subdirectory"] + "/"

    def read(self, path, limit=MAX_ARCHIVE):
        resolved = self.resolve_file(path)
        entry = self.entries[resolved]
        require(int(entry.size) <= limit, f"upstream file exceeds {limit} bytes: {path}")
        # Object bytes avoid checkout filters and newline conversion.
        return git(self.directory, "cat-file", "blob", entry.oid)

    def resolve_file(self, path):
        resolved = path
        seen = set()
        while (entry := self.entries.get(resolved)) is not None and entry.mode == "120000":
            require(resolved not in seen, f"upstream path has a cyclic symlink: {path}")
            require(len(seen) < 40, f"upstream path has too many symlink hops: {path}")
            seen.add(resolved)
            require(entry.kind == "blob" and int(entry.size) <= 4096, f"invalid upstream symlink: {resolved}")
            target = git(self.directory, "cat-file", "blob", entry.oid).decode("utf-8", "surrogateescape")
            require(target and not target.startswith("/") and not any(c in target for c in "\0\\:"),
                    f"upstream symlink target is not a relative file path: {resolved}")
            parts = resolved.split("/")[:-1]
            segments = target.split("/")
            # A path such as missing/../file does not resolve through a real directory.
            for index, part in enumerate(segments):
                if part == "..":
                    require(parts, f"upstream symlink escapes the pinned tree: {resolved}")
                    parts.pop()
                elif part not in {"", "."}:
                    parts.append(part)
                if index + 1 < len(segments):
                    require("/".join(parts) in self.directories,
                            f"upstream symlink traverses a path that is not a directory: {resolved}")
            resolved = "/".join(parts)
        require(resolved not in self.directories, f"upstream path is not a regular file: {path}")
        entry = self.entries.get(resolved)
        if entry is None:
            raise BuildError(f"missing upstream file: {path}")
        require(entry.mode in {"100644", "100755"} and entry.kind == "blob",
                f"upstream path is not a regular file: {path}")
        return resolved

    def marketplace_entry(self, name):
        if MARKETPLACE not in self.entries:
            return None, None
        marketplace = json_object(self.read(MARKETPLACE, MAX_MANIFEST), MARKETPLACE)
        plugins = marketplace.get("plugins")
        require(isinstance(plugins, list) and all(isinstance(plugin, dict) for plugin in plugins),
                f"{MARKETPLACE}: expected a plugins list")
        matches = [plugin for plugin in plugins if plugin.get("name") == name]
        require(len(matches) <= 1, f"{MARKETPLACE}: multiple marketplace entries named {name!r}")
        if not matches:
            return None, None
        entry = matches[0]
        source = entry.get("source")
        return entry, "." if source in (".", "./") else relative_path(source)

    def discover(self, name):
        _, source = self.marketplace_entry(name)
        if source is not None:
            return source
        nested = f"plugins/{name}"
        if any(f"{nested}/{path}" in self.entries for path in MANIFESTS.values()):
            return nested
        return "."

    def manifest(self, kind, name):
        for candidate, path in MANIFESTS.items():
            path = self.prefix + path
            if path in self.entries:
                require(candidate == kind, f"expected {candidate} manifest before {kind}: {path}")
                return json_object(self.read(path, MAX_MANIFEST), path), path
        if kind == "claude":
            entry, source = self.marketplace_entry(name)
            # Non-strict Claude entries can supply the manifest themselves, but
            # only at the configured path; a moved source needs another review.
            if entry is not None and source == (self.prefix.rstrip("/") or ".") and entry.get("strict") is False:
                return entry, MARKETPLACE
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
    require(spdx_id(declared) == cfg["license"],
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


def vendor_servers(tree, cfg, manifest, manifest_path):
    value = manifest.get("mcpServers")
    if isinstance(value, dict) and value:
        return value, manifest_path
    if value is None or value == {}:
        candidates = ("mcp.json", ".mcp.json") if cfg["manifest"] == "agent-plugins" else (".mcp.json", "mcp.json")
        value = next((path for path in candidates
                      if tree.prefix + path in tree.entries or tree.prefix + path in tree.directories), candidates[0])
    path = tree.prefix + relative_path(value)
    mcp = json_object(tree.read(path, MAX_MANIFEST), path)
    return mcp.get("mcpServers", mcp), path


def root_slash(url):
    # An absent HTTPS path sends '/' too. Do not rewrite the package URL:
    # CortexKit looks up saved MCP sign-in by the exact address.
    return url + "/" if re.fullmatch(r"https://[^/?#]+", url) else url


def compare_endpoint(tree, cfg, manifest, manifest_path, local_mcp):
    plugin_url = endpoint(json_object(local_mcp, "mcp.json"), "mcp.json")
    servers, path = vendor_servers(tree, cfg, manifest, manifest_path)
    require(isinstance(servers, dict) and all(isinstance(server, dict) for server in servers.values()),
            f"{path}: expected an MCP server map")
    urls = [server["url"] for server in servers.values() if https_url(server.get("url"))]
    if len(servers) == 1:
        require(urls, f"{path}: expected one HTTPS server URL")
    review = cfg.get("server_url")
    if review is None:
        matches = [url for url in urls if root_slash(plugin_url) == root_slash(url)]
    else:
        matches = [url for url in urls if (plugin_url, url) == (review["use"], review["vendor"])]
    require(len(matches) <= 1, f"{path}: more than one matching MCP server for package {plugin_url!r}")
    addresses = ", ".join(repr(url) for url in urls) or "(no HTTPS addresses)"
    require(matches, f"MCP server address mismatch: package {plugin_url!r}; vendor {addresses} ({path})")
    return matches[0]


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
        normalized = spdx_id(value)
        require(normalized is not None, f"{path}: skill license is not allowed: {value!r}")
        return normalized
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


def icon_record(index, name):
    entry = index.get(name)
    require(isinstance(entry, dict), f"icons.json: missing icon record for {name}")
    if entry.keys() == {"none"}:
        reason = entry["none"]
        require(isinstance(reason, dict) and reason.keys() == {"reason", "link"}
                and isinstance(reason["reason"], str) and reason["reason"].strip()
                and https_url(reason["link"]), f"icons.json: invalid no-icon reason for {name}")
    else:
        fields = {"source", "source_sha256", "sha256"}
        require(fields <= entry.keys() <= fields | {"note"} and https_url(entry["source"])
                and all(isinstance(entry[key], str) and re.fullmatch(r"[a-f0-9]{64}", entry[key])
                        for key in ("source_sha256", "sha256"))
                and ("note" not in entry or isinstance(entry["note"], str) and entry["note"].strip()),
                f"icons.json: invalid source or hash for {name}")
    return entry


def png_chunks(data):
    offset = len(PNG_SIGNATURE)
    while offset < len(data):
        require(len(data) - offset >= 12, f"{ICON_PATH}: truncated PNG chunk")
        length, kind = struct.unpack_from(">I4s", data, offset)
        end = offset + 8 + length
        require(end + 4 <= len(data), f"{ICON_PATH}: truncated PNG chunk")
        crc, = struct.unpack_from(">I", data, end)
        require(zlib.crc32(data[offset + 4:end]) == crc, f"{ICON_PATH}: invalid PNG chunk checksum")
        yield kind, data[offset + 8:end]
        offset = end + 4


def validate_png(data):
    require(len(data) <= MAX_ICON_BYTES, f"{ICON_PATH}: exceeds the 256 KiB limit")
    require(data.startswith(PNG_SIGNATURE), f"{ICON_PATH}: not a PNG")
    chunks = iter(png_chunks(data))
    kind, header = next(chunks, (None, b""))
    require(kind == b"IHDR" and len(header) == 13, f"{ICON_PATH}: missing PNG header")
    width, height, depth, color, compression, filtering, interlace = struct.unpack(">IIBBBBB", header)
    require(width == height == ICON_PX, f"{ICON_PATH}: must be {ICON_PX}x{ICON_PX}, got {width}x{height}")
    depths = {0: {1, 2, 4, 8, 16}, 2: {8, 16}, 3: {1, 2, 4, 8}, 4: {8, 16}, 6: {8, 16}}
    require(depth in depths.get(color, ()) and compression == filtering == 0 and interlace in {0, 1},
            f"{ICON_PATH}: invalid PNG header")

    palette = 0
    transparency = False
    compressed = bytearray()
    saw_idat = False
    ended = False
    for kind, body in chunks:
        require(not ended, f"{ICON_PATH}: unexpected data after PNG end")
        if kind == b"PLTE":
            require(not (palette or transparency or saw_idat) and color in {2, 3, 6}
                    and 0 < len(body) <= 3 * (2**depth if color == 3 else 256) and len(body) % 3 == 0,
                    f"{ICON_PATH}: invalid PNG palette")
            palette = len(body) // 3
        elif kind == b"tRNS":
            require(not (transparency or saw_idat) and (
                color == 0 and len(body) == 2 or color == 2 and len(body) == 6
                or color == 3 and 0 < len(body) <= palette), f"{ICON_PATH}: invalid PNG transparency")
            transparency = True
        elif kind == b"IDAT":
            require(color != 3 or palette, f"{ICON_PATH}: indexed PNG has no palette")
            saw_idat = True
            compressed.extend(body)
        elif kind == b"IEND":
            require(saw_idat and not body, f"{ICON_PATH}: invalid PNG end")
            ended = True
        else:
            raise BuildError(f"{ICON_PATH}: unexpected PNG chunk {kind!r}; strip metadata and animation")
    require(ended, f"{ICON_PATH}: missing PNG end")

    # Each scanline has a filter byte. An interlaced PNG stores seven reduced images.
    channels = {0: 1, 2: 3, 3: 1, 4: 2, 6: 4}[color]
    passes = [(0, 0, 1, 1)] if not interlace else [
        (0, 0, 8, 8), (4, 0, 8, 8), (0, 4, 4, 8), (2, 0, 4, 4),
        (0, 2, 2, 4), (1, 0, 2, 2), (0, 1, 1, 2),
    ]
    rows = [(len(range(x, width, dx)) * depth * channels + 7) // 8 + 1
            for x, y, dx, dy in passes for _ in range(y, height, dy)]
    size = sum(rows)
    decoder = zlib.decompressobj()
    try:
        pixels = decoder.decompress(compressed, size + 1)
    except zlib.error as error:
        raise BuildError(f"{ICON_PATH}: invalid PNG image data") from error
    require(len(pixels) == size and decoder.eof and not decoder.unused_data,
            f"{ICON_PATH}: invalid PNG image data length")
    offset = 0
    for size in rows:
        require(pixels[offset] <= 4, f"{ICON_PATH}: invalid PNG row filter")
        offset += size


def validate_icon(directory, present, entry):
    assets = directory / "assets"
    if "none" in entry:
        require(not assets.exists() and not assets.is_symlink(), f"{directory.name}: must not have assets/")
        return
    require(ICON_PATH in present and set(assets.iterdir()) == {directory / ICON_PATH},
            f"{directory.name}: assets/ must contain only icon.png")
    data, executable = present[ICON_PATH]
    require(not executable, f"{ICON_PATH}: must not be executable")
    validate_png(data)
    require(hashlib.sha256(data).hexdigest() == entry["sha256"], f"{ICON_PATH}: does not match icons.json hash")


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


def check_notes(present, version):
    """The first section of the notes for people has to be about the package's version. The
    Catalog checks the rest of the file's form when it's published."""
    if NOTES in present:
        heading = present[NOTES][0].split(b"\n", 1)[0]
        require(heading == f"## {version}".encode(),
                f"{NOTES}: write what changed under `## {version}`, above the earlier versions")


def expected_package(directory, scratch, discover=False, notes=True):
    present = local_files(directory)
    ck = json_object(present["ck.json"][0], "ck.json")
    if notes:
        check_notes(present, ck.get("version"))
    index = json_object((ROOT / "scripts/plugins/icons.json").read_bytes(), "icons.json")
    validate_icon(directory, present, icon_record(index, directory.name))
    if "upstream.json" not in present:
        require(not discover, "--discover requires a package with upstream.json")
        files = {path: value for path, value in present.items() if path != "ck.json"}
        files["ck.json"] = (package_manifest(ck, files), present["ck.json"][1])
        return present, files, None
    upstream = present["upstream.json"][0]
    cfg = read_config(upstream)
    guide = archive_path(ck["body"]["capability"]["guide"])
    require(re.fullmatch(r"skills/[^/]+/SKILL\.md", guide), "ck.json: invalid capability guide path")
    require(len(present[guide][0]) <= MAX_GUIDE, f"{guide}: capability guide exceeds {MAX_GUIDE} bytes")
    check_skill(guide, present[guide][0])
    guide_folder = guide.rsplit("/", 1)[0]
    for name in ("plugin.json", "mcp.json"):
        require(len(present[name][0]) <= MAX_MANIFEST, f"{name} exceeds {MAX_MANIFEST} bytes")
    with tempfile.TemporaryDirectory(prefix="vendor-plugin-", dir=scratch) as temporary:
        tree = VendorTree(Path(temporary), cfg)
        if discover:
            cfg["subdirectory"] = tree.discover(directory.name)
            tree.prefix = "" if cfg["subdirectory"] == "." else cfg["subdirectory"] + "/"
        manifest, manifest_path = tree.manifest(cfg["manifest"], directory.name)
        vendor_url = compare_endpoint(tree, cfg, manifest, manifest_path, present["mcp.json"][0])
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
    if cfg != json_object(upstream, "upstream.json"):
        data = (json.dumps(cfg, indent=2, ensure_ascii=False) + "\n").encode()
        files["upstream.json"] = (data, present["upstream.json"][1])
    files["ck.json"] = (package_manifest(ck, files), present["ck.json"][1])
    return present, files, vendor_url


def build(directory, scratch, check, discover=False, notes=True):
    present, expected, vendor_url = expected_package(directory, scratch, discover, notes)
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
    parser.add_argument("--discover", action="store_true", help="find and record the plugin root for named packages")
    parser.add_argument("plugins", nargs="*", help="plugin slugs (default: all with an upstream.json)")
    args = parser.parse_args(argv)
    packages = ROOT / "plugins"
    if args.discover and not args.plugins:
        parser.error("--discover requires explicit plugin slugs")
    names = args.plugins or sorted(p.parent.name for p in packages.glob("*/upstream.json"))
    if not names:
        parser.error("no upstream packages configured")
    scratch = ROOT / "target" / "scratch"
    scratch.mkdir(parents=True, exist_ok=True)
    failed = False
    for name in names:
        try:
            require(re.fullmatch(r"[a-z0-9]+(?:-[a-z0-9]+)*", name), f"invalid plugin slug: {name!r}")
            build(packages / name, scratch, args.check, args.discover)
        except (BuildError, OSError, KeyError, ValueError, TypeError) as error:
            print(f"{name}: {error}", file=sys.stderr)
            failed = True
    return int(failed)


if __name__ == "__main__":
    raise SystemExit(main())
