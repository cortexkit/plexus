import contextlib
import importlib.util
import io
import json
import os
import subprocess
import tempfile
import unittest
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

    def test_refuses_unapproved_or_misrepresented_license(self):
        self.cfg["license"] = "PolyForm-Shield-1.0.0"
        self.write_config()
        self.run_builder(error="license is not allowed: 'PolyForm-Shield-1.0.0'")
        self.cfg["license"] = "MIT"
        self.put_vendor("LICENSE", "Internal use only. Redistribution prohibited.\n")
        self.pin()
        self.run_builder(error="LICENSE: license is not allowed")
        self.assertFalse((self.package / "skills/example").exists())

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

    def test_invalid_archive_member_is_refused_before_writing(self):
        (self.vendor / "skills/example/link").symlink_to("ref.txt")
        self.pin()
        self.run_builder(error="not a regular file: skills/example/link")
        self.assertFalse((self.package / "skills/example").exists())
        (self.vendor / "skills/example/link").unlink()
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
