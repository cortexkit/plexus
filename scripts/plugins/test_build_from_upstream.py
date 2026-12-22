import contextlib
import hashlib
import importlib.util
import io
import json
import os
import struct
import subprocess
import tempfile
import unittest
import zlib
from pathlib import Path
from unittest.mock import patch


SCRIPT = Path(__file__).with_name("build-from-upstream.py")
SPEC = importlib.util.spec_from_file_location("builder", SCRIPT)
assert SPEC is not None and SPEC.loader is not None
BUILDER = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(BUILDER)

REPO = "https://example.test/vendor.git"
URL = "https://mcp.example.test/"
SKILL = "---\nname: example\ndescription: An example.\n---\n\n# Example\n"
MIT = b"""MIT License

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
"""


def put(root, path, data):
    target = root / path
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(data if isinstance(data, bytes) else data.encode())
    return target


def chunk(kind, body):
    return struct.pack(">I", len(body)) + kind + body + struct.pack(">I", zlib.crc32(kind + body))


def png(width=512, height=512, extra=b"", pixel=b"\0"):
    header = struct.pack(">IIBBBBB", width, height, 8, 0, 0, 0, 0)
    image = zlib.compress((b"\0" + pixel * width) * height)
    return b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", header) + extra + chunk(b"IDAT", image) + chunk(b"IEND", b"")


def write_sample_icon(root, data=None):
    if data is None:
        entry = {"none": {"reason": "Fixture has no logo", "link": "https://example.test/brand"}}
    else:
        put(root / "plugins/sample", "assets/icon.png", data)
        entry = {"source": "https://example.test/logo.svg", "source_sha256": "0" * 64,
                 "sha256": hashlib.sha256(data).hexdigest()}
    put(root, "scripts/plugins/icons.json", json.dumps({"sample": entry}))


class CatalogIcons(unittest.TestCase):
    def test_every_plugin_has_a_valid_pinned_icon_or_a_documented_exception(self):
        root = BUILDER.ROOT
        index = BUILDER.json_object((root / "scripts/plugins/icons.json").read_bytes(), "icons.json")
        packages = {p.name: p for p in (root / "plugins").iterdir() if p.is_dir()}
        self.assertEqual(list(index), sorted(packages))
        for name, directory in sorted(packages.items()):
            with self.subTest(plugin=name):
                entry = BUILDER.icon_record(index, name)
                present = BUILDER.local_files(directory)
                BUILDER.validate_icon(directory, present, entry)
                ck = json.loads(present["ck.json"][0])
                assets = [pin for pin in ck["files"] if pin["path"].startswith("assets/")]
                if "none" in entry:
                    self.assertEqual(assets, [])
                else:
                    self.assertEqual(assets, [{"path": "assets/icon.png", "sha256": entry["sha256"],
                                               "bytes": len(present["assets/icon.png"][0])}])

    def test_invalid_pngs_are_rejected(self):
        valid = png()
        for data, error in [
            (b"not an image", "not a PNG"),
            (png(width=511), "must be 512x512"),
            (png(width=256, height=256), "must be 512x512"),
            (png(extra=chunk(b"acTL", b"\0" * 8)), "strip metadata and animation"),
            (png(extra=chunk(b"tEXt", b"note\0extra")), "strip metadata and animation"),
            (valid[:-1], "truncated PNG chunk"),
            (valid[:-1] + bytes([valid[-1] ^ 1]), "invalid PNG chunk checksum"),
            (valid[:33] + chunk(b"IDAT", b"bad compressed data") + valid[-12:], "invalid PNG image data"),
            (valid + b"\0" * (256 * 1024), "exceeds the 256 KiB limit"),
        ]:
            with self.subTest(error=error), self.assertRaisesRegex(BUILDER.BuildError, error):
                BUILDER.validate_png(data)


class BuildFromUpstream(unittest.TestCase):
    def setUp(self):
        scratch = BUILDER.ROOT / "target" / "scratch"
        scratch.mkdir(parents=True, exist_ok=True)
        temp = tempfile.TemporaryDirectory(dir=scratch)
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.vendor = self.root / "source"
        self.vendor.mkdir()
        self.git("init", "-q")
        self.git("config", "user.name", "Vendor Fixture")
        self.git("config", "user.email", "fixture@example.test")
        self.put_vendor("LICENSE", MIT)
        self.put_vendor("NOTICE.txt", "Example notice\n")
        self.put_vendor("plugin.json", json.dumps({"license": "MIT"}))
        self.put_vendor("mcp.json", self.mcp(URL.removesuffix("/")))
        self.put_vendor("skills/example/SKILL.md", SKILL)
        self.put_vendor("skills/example/ref.txt", b"reference\r\n")
        self.package = self.root / "plugins" / "sample"
        put(self.package, "skills/guide/SKILL.md", SKILL.replace("name: example", "name: guide"))
        put(self.package, "mcp.json", self.mcp(URL))
        self.write_licenses("MIT")
        self.cfg = {"schema": 1, "repository": REPO, "subdirectory": ".", "manifest": "agent-plugins",
                    "ref": "main", "license": "MIT"}
        self.pin()
        write_sample_icon(self.root)
        self.redirect = {"GIT_CONFIG_COUNT": "1", "GIT_CONFIG_KEY_0": f"url.{self.vendor.as_uri()}.insteadOf",
                         "GIT_CONFIG_VALUE_0": REPO}

    def git(self, *args):
        return subprocess.check_output(["git", "-C", str(self.vendor), *args], text=True).strip()

    def write_licenses(self, expression):
        put(self.package, "plugin.json", json.dumps({"license": expression}))
        put(self.package, "ck.json", json.dumps({"license": expression, "files": [],
                                                "body": {"capability": {"guide": "skills/guide/SKILL.md"}}}))

    def pin(self):
        self.git("add", ".")
        self.git("commit", "-qm", "Pin fixture")
        self.cfg["commit"] = self.git("rev-parse", "HEAD")
        self.write_config()

    def write_config(self):
        put(self.package, "upstream.json", json.dumps(self.cfg))

    def put_vendor(self, path, data):
        return put(self.vendor, path, data)

    @staticmethod
    def mcp(url):
        return json.dumps({"mcpServers": {"example": {"url": url}}})

    def run_builder(self, *args, error=None):
        stderr = io.StringIO()
        with patch.object(BUILDER, "ROOT", self.root), patch.dict(os.environ, self.redirect), \
             contextlib.redirect_stderr(stderr), contextlib.redirect_stdout(io.StringIO()):
            code = BUILDER.main(args)
        if error is None:
            self.assertEqual(code, 0, stderr.getvalue())
        else:
            self.assertEqual(code, 1, stderr.getvalue())
            self.assertIn(error, stderr.getvalue())
        return stderr.getvalue()

    def test_local_package_pins_icon_without_vendor_io_and_detects_drift(self):
        (self.package / "upstream.json").unlink()
        write_sample_icon(self.root, png())
        with patch.object(BUILDER, "VendorTree", side_effect=AssertionError("unexpected vendor fetch")):
            self.run_builder("sample")
            self.run_builder("--check", "sample")
            put(self.package, "assets/icon.png", png(pixel=b"\x01"))
            self.run_builder("--check", "sample", error="does not match icons.json hash")

    def test_icon_inventory_refuses_missing_or_extra_assets(self):
        write_sample_icon(self.root, png())
        (self.package / "assets/icon.png").unlink()
        self.run_builder("--check", "sample", error="assets/ must contain only icon.png")
        write_sample_icon(self.root, png())
        (self.package / "assets/empty").mkdir()
        self.run_builder("--check", "sample", error="assets/ must contain only icon.png")
        write_sample_icon(self.root)
        self.run_builder("--check", "sample", error="must not have assets/")

    def test_refuses_unapproved_or_misrepresented_license(self):
        self.cfg["license"] = "PolyForm-Shield-1.0.0"
        self.write_config()
        self.run_builder(error="license is not allowed: 'PolyForm-Shield-1.0.0'")
        self.cfg["license"] = "MIT"
        self.put_vendor("LICENSE", "Internal use only. Redistribution prohibited.\n")
        self.pin()
        self.run_builder(error="LICENSE: license is not allowed")
        self.assertFalse((self.package / "skills/example").exists())

    def test_spdx_matches_regardless_of_case_and_writes_canonical_identifier(self):
        self.cfg["license"] = "mIt"
        self.put_vendor("plugin.json", json.dumps({"license": "Mit"}))
        self.put_vendor("skills/example/SKILL.md", SKILL.replace("name: example\n", "name: example\nlicense: mit\n"))
        self.pin()
        self.run_builder()
        self.assertEqual(json.loads((self.package / "upstream.json").read_bytes())["license"], "MIT")
        self.assertFalse((self.package / "LICENSE-MIT").exists())
        self.run_builder("--check")

    def test_reports_both_addresses_and_rejects_stale_exception(self):
        vendor_url = URL + "?source=vendor"
        self.put_vendor("mcp.json", self.mcp(vendor_url))
        self.pin()
        output = self.run_builder(error="MCP server address mismatch")
        self.assertIn(f"package {URL!r}; vendor {vendor_url!r}", output)
        self.cfg["server_url"] = {"use": URL, "vendor": vendor_url, "reason": "Omit tracking query."}
        self.write_config()
        self.run_builder()
        self.assertEqual((self.package / "mcp.json").read_text(), self.mcp(URL))
        self.put_vendor("mcp.json", self.mcp(URL))
        self.pin()
        self.run_builder(error="MCP server address mismatch")

    def test_templated_address_requires_an_exact_review(self):
        template = "https://${DD_MCP_DOMAIN:-${user_config.mcp_domain}}/v1/mcp"
        self.put_vendor("mcp.json", self.mcp(template))
        self.pin()
        self.run_builder(error="MCP server address mismatch")
        self.cfg["server_url"] = {"use": URL, "vendor": template, "reason": "Keep the package's region."}
        self.write_config()
        self.run_builder()
        self.assertEqual((self.package / "mcp.json").read_text(), self.mcp(URL))
        put(self.package, "mcp.json", self.mcp(URL.removesuffix("/")))
        self.run_builder(error="MCP server address mismatch")

    def test_mcp_pointer_and_inline_map_take_precedence_over_convention(self):
        self.put_vendor("mcp.json", self.mcp("https://other.example.test/"))
        self.put_vendor("settings/servers.json", self.mcp(URL))
        for value in ("./settings/servers.json", json.loads(self.mcp(URL))["mcpServers"]):
            with self.subTest(value=value):
                self.put_vendor("plugin.json", json.dumps({"mcpServers": value}))
                self.pin()
                self.run_builder()
        self.put_vendor("plugin.json", json.dumps({"mcpServers": "./absent.json"}))
        self.pin()
        self.run_builder(error="missing upstream file: absent.json")

    def test_agent_plugins_uses_dot_mcp_when_mcp_json_is_absent(self):
        (self.vendor / "mcp.json").rename(self.vendor / ".mcp.json")
        self.pin()
        self.run_builder()

    def test_empty_mcp_map_uses_vendor_convention(self):
        self.put_vendor("plugin.json", json.dumps({"mcpServers": {}}))
        self.pin()
        self.run_builder()

    def test_selects_exactly_one_matching_vendor_address(self):
        def vendor_urls(*urls):
            self.put_vendor("mcp.json", json.dumps({"mcpServers": {
                str(index): {"url": url} for index, url in enumerate(urls)
            }}))
            self.pin()

        other = "https://other.example.test/"
        bare = URL.removesuffix("/")
        vendor_urls(other, bare)
        self.run_builder()
        self.assertEqual((self.package / "mcp.json").read_text(), self.mcp(URL))
        vendor_urls(other, URL + "not-root")
        self.run_builder(error="MCP server address mismatch")
        vendor_urls(other, bare, URL)
        self.run_builder(error="more than one matching MCP server")
        self.cfg["server_url"] = {"use": URL, "vendor": other, "reason": "Use the production endpoint."}
        self.write_config()
        self.run_builder()
        vendor_urls(other, other, URL)
        self.run_builder(error="more than one matching MCP server")

    def test_discovers_and_records_marketplace_or_nested_subdirectory(self):
        self.cfg["manifest"] = "claude"
        (self.vendor / "plugin.json").unlink()
        self.put_vendor("plugins/sample/.claude-plugin/plugin.json", "{}")
        self.put_vendor("plugins/sample/.mcp.json", self.mcp(URL))
        self.pin()
        self.run_builder(error="missing claude manifest at plugin root .")
        self.run_builder("--discover", "sample")
        self.assertEqual(json.loads((self.package / "upstream.json").read_bytes())["subdirectory"], "plugins/sample")

        source = "offerings/official"
        self.put_vendor(f"{source}/.claude-plugin/plugin.json", "{}")
        self.put_vendor(f"{source}/.mcp.json", self.mcp(URL))
        self.put_vendor(".claude-plugin/marketplace.json", json.dumps({"plugins": [
            {"name": "unrelated", "source": "./plugins/sample"},
            {"name": "sample", "source": f"./{source}/"},
        ]}))
        self.pin()
        self.run_builder("--discover", "--check", "sample", error="package drift at")
        self.assertEqual(json.loads((self.package / "upstream.json").read_bytes())["subdirectory"], ".")
        self.run_builder("--discover", "sample")
        self.assertEqual(json.loads((self.package / "upstream.json").read_bytes())["subdirectory"], source)
        self.run_builder("--check", "sample")

    def test_discovery_refuses_unsafe_or_ambiguous_marketplace_source(self):
        self.cfg["manifest"] = "claude"
        (self.vendor / "plugin.json").unlink()
        for sources, error in ((["../outside"], "invalid archive path"),
                               (["./plugins/one", "./plugins/two"], "multiple marketplace entries")):
            with self.subTest(sources=sources):
                self.put_vendor(".claude-plugin/marketplace.json", json.dumps({"plugins": [
                    {"name": "sample", "source": source} for source in sources
                ]}))
                self.pin()
                self.run_builder("--discover", "sample", error=error)
                self.assertEqual(json.loads((self.package / "upstream.json").read_bytes())["subdirectory"], ".")

    def test_non_strict_marketplace_entry_is_the_manifest_at_its_pinned_source(self):
        self.cfg["manifest"] = "claude"
        (self.vendor / "plugin.json").unlink()
        target = self.put_vendor(".claude-plugin/marketplace.json", json.dumps({"plugins": [
            {"name": "sample", "source": "./", "strict": False, "skills": ["./skills/example"]},
            {"name": "unrelated", "source": "./", "strict": False, "skills": ["./skills/not-selected"]},
        ]}))
        self.put_vendor("skills/not-selected/SKILL.md", SKILL)
        self.pin()
        self.run_builder("--discover", "sample")
        self.run_builder("--check", "sample")
        self.assertTrue((self.package / "skills/example/SKILL.md").is_file())
        self.assertFalse((self.package / "skills/not-selected").exists())
        market = json.loads(target.read_bytes())
        market["plugins"][0]["source"] = "./plugins/sample"
        target.write_text(json.dumps(market))
        self.pin()
        self.run_builder(error="missing claude manifest at plugin root .")

    def test_idempotence_and_check_mode(self):
        self.run_builder("--check", error="package drift")
        self.assertFalse((self.package / "skills/example").exists())
        self.run_builder("sample")
        reference = self.package / "skills/example/ref.txt"
        self.assertEqual(reference.read_bytes(), b"reference\r\n")
        self.assertEqual((self.package / "LICENSE").read_bytes(), MIT)
        self.assertEqual((self.package / "NOTICE.txt").read_bytes(), b"Example notice\n")
        self.assertEqual((self.package / "mcp.json").read_text(), self.mcp(URL))
        before = {p: p.stat().st_mtime_ns for p in self.package.rglob("*") if p.is_file()}
        self.run_builder("sample")
        self.run_builder("--check")
        self.assertEqual({p: p.stat().st_mtime_ns for p in before}, before)
        reference.write_bytes(b"local drift")
        self.run_builder("--check", error="skills/example/ref.txt")
        self.assertEqual(reference.read_bytes(), b"local drift")

    def test_copies_in_tree_symlink_targets_as_regular_files(self):
        (self.vendor / "mcp.json").rename(self.vendor / "mcp-data.json")
        (self.vendor / "mcp.json").symlink_to("mcp-data.json")
        (self.vendor / "skills/example/ref.txt").chmod(0o755)
        (self.vendor / "skills/example/link").symlink_to("../example/ref.txt")
        (self.vendor / "skills/example/chain").symlink_to("link")
        self.pin()
        self.run_builder()
        for name in ("link", "chain"):
            link = self.package / "skills/example" / name
            self.assertFalse(link.is_symlink())
            self.assertEqual(link.read_bytes(), b"reference\r\n")
            self.assertEqual(link.stat().st_mode & 0o111, 0)
        self.run_builder("--check")

    def test_refuses_symlinks_without_a_regular_target_inside_the_pinned_tree(self):
        link = self.vendor / "skills/example/link"
        for target, error in (("../../../source/LICENSE", "escapes the pinned tree"),
                              (str(self.vendor / "LICENSE"), "not a relative file path"),
                              ("..", "not a regular file"), ("ref.txt/", "not a directory"),
                              ("missing/../ref.txt", "not a directory"), ("link", "cyclic symlink")):
            with self.subTest(target=target):
                link.symlink_to(target)
                self.pin()
                self.run_builder(error=error)
                self.assertFalse((self.package / "skills/example").exists())
                link.unlink()

    def test_invalid_archive_member_is_refused_before_writing(self):
        self.put_vendor("skills/example/invalid path.txt", "not an archive path")
        self.pin()
        self.run_builder(error="invalid archive path: 'skills/example/invalid path.txt'")

    def test_rejects_skill_header_over_limit_and_name_mismatch(self):
        self.put_vendor("skills/example/SKILL.md", SKILL.replace("An example.", "x" * 8192))
        self.pin()
        self.run_builder(error="skill front matter exceeds 8192 bytes")
        self.put_vendor("skills/example/SKILL.md", SKILL.replace("name: example", "name: other"))
        self.pin()
        self.run_builder(error="skill name other must match folder 'example'")

    def test_skill_license_is_allowlisted_and_has_its_own_text(self):
        position = "name: example\n"
        self.put_vendor("skills/example/SKILL.md", SKILL.replace(position, position + "license: Proprietary\n"))
        self.pin()
        self.run_builder(error="skill license is not allowed: 'Proprietary'")
        self.put_vendor("skills/example/SKILL.md", SKILL.replace(position, position + "license: Apache-2.0\n"))
        self.pin()
        self.write_licenses("MIT AND Apache-2.0")
        license_bytes = b"Unmodified Apache-2.0 license fixture\n"
        with patch.object(BUILDER, "canonical_license", return_value=license_bytes) as fetch:
            self.run_builder()
        fetch.assert_called_once_with("Apache-2.0")
        self.assertEqual((self.package / "LICENSE-APACHE-2.0").read_bytes(), license_bytes)
