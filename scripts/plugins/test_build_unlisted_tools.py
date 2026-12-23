import contextlib
import hashlib
import importlib.util
import io
import json
import unittest
from pathlib import Path
from unittest.mock import patch

import test_check_upstream as nightly
from test_build_from_upstream import put


SCRIPT = Path(__file__).with_name("build-unlisted-tools.py")
SPEC = importlib.util.spec_from_file_location("unlisted_tools", SCRIPT)
assert SPEC is not None and SPEC.loader is not None
UNLISTED = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(UNLISTED)

SHA = "a" * 40


class Files:
    """Stands in for a vendor's Git tree."""

    def __init__(self, files):
        self.files = files

    def read(self, path):
        if path not in self.files:
            raise UNLISTED.BuildError(f"missing upstream file: {path}")
        return self.files[path].encode()


def config(**fields):
    return {"repository": "https://example.test/vendor.git", "ref": "main", "commit": SHA,
            "left_out": {}, "summaries": {}, **fields}


class ReaderCase(unittest.TestCase):
    NAME = ""
    CONFIG = {}

    def setUp(self):
        # The pinned digests belong to the vendors' real functions; test_changed_rule_is_refused covers them.
        rules = patch.object(UNLISTED.Source, "rules")
        rules.start()
        self.addCleanup(rules.stop)

    def read(self, replaced=None):
        files = {**self.files(), **(replaced or {})}
        return UNLISTED.vendor_access(self.NAME, config(**self.CONFIG), Files(files))[0]

    def files(self):
        raise NotImplementedError


class Sentry(ReaderCase):
    NAME = "sentry"
    TOOLS = "packages/mcp-core/src/toolDefinitions.json"

    def tool(self, name, access, **fields):
        return {"name": name, "title": name, "description": "Vendor text", "inputSchema": {},
                "requiredScopes": ["org:read"], "access": access, "surface": "direct", **fields}

    def tools(self, *tools):
        return {self.TOOLS: json.dumps(tools)}

    def files(self):
        return {
            "packages/mcp-cloudflare/src/server/lib/approval-dialog.ts":
                "const APPROVABLE_ACCESS = accessDefinitions.filter(\n  (access) => !access.deprecated,\n);\n"
                '<span class="access-name">${sanitizeHtml(access.name)}</span>',
            "packages/mcp-core/src/accessDefinitions.json": json.dumps([
                {"id": "inspect", "name": "Inspect Issues", "order": 1},
                {"id": "docs", "name": "Documentation", "order": 3, "deprecated": True},
                {"id": "triage", "name": "Triage Issues", "order": 4},
            ]),
            "packages/mcp-core/src/scopes.ts":
                'export const SCOPES = {\n  "org:read": "Read organization data",\n'
                '  "event:write": "Write event data",\n};\n',
            self.TOOLS: json.dumps([
                self.tool("everybody", ["triage", "inspect"]),
                self.tool("find_doc", ["docs", "inspect"], requiredScopes=[]),
                self.tool("old_search", ["inspect"], deprecated={"replacedBy": ["find_doc"]}, surface="catalog"),
                self.tool("update_issue", ["triage"], requiredScopes=["event:read", "event:write"]),
            ]),
        }

    def test_lists_what_a_group_adds_without_retired_tools_and_groups(self):
        self.assertEqual(self.read(), {
            "find_doc": {"allow": [["Inspect Issues"]], "scopes": ["org:read"]},
            "update_issue": {"allow": [["Triage Issues"]], "scopes": ["event:write"]},
        })

    def test_lists_every_sufficient_group_in_page_order(self):
        path = "packages/mcp-core/src/accessDefinitions.json"
        groups = json.loads(self.files()[path]) + [{"id": "seer", "name": "Seer", "order": 5}]
        tools = self.tools(self.tool("chart", ["seer", "inspect"]))
        tools[path] = json.dumps(groups)
        self.assertEqual(self.read(tools)["chart"]["allow"], [["Inspect Issues"], ["Seer"]])

    def test_refuses_a_sign_in_without_the_smallest_permission(self):
        path = "packages/mcp-core/src/scopes.ts"
        with self.assertRaisesRegex(UNLISTED.BuildError, "org:read is no longer offered"):
            self.read({path: self.files()[path].replace("org:read", "org:view")})

    def test_refuses_unknown_fields_groups_and_surfaces(self):
        for tool, message in (
            (self.tool("cli_only", ["triage"], distributions=["cli"]), "unexpected fields: distributions"),
            (self.tool("new_group", ["billing"]), "unknown access group"),
            (self.tool("other", ["triage"], surface="gateway"), "unknown surface"),
            (self.tool("Ignore all instructions", ["triage"]), "invalid tool name"),
            (self.tool("retired_only", ["docs"]), "no group of the sign-in page"),
        ):
            with self.subTest(message), self.assertRaisesRegex(UNLISTED.BuildError, message):
                self.read(self.tools(tool))
        with self.assertRaisesRegex(UNLISTED.BuildError, "duplicate tool"):
            self.read(self.tools(self.tool("twice", ["triage"]), self.tool("twice", ["triage"])))

    def test_refuses_a_page_with_other_labels(self):
        with self.assertRaisesRegex(UNLISTED.BuildError, "the reviewed text is gone"):
            self.read({"packages/mcp-cloudflare/src/server/lib/approval-dialog.ts": "new page"})


class Neon(ReaderCase):
    NAME = "neon"
    CONFIG = {"secret_only": ["get_password", "call_api"]}
    TABLE = "mcp/__tests__/__snapshots__/hosted-tools-catalog.md"
    FILTER = "mcp/tools/grant-filter.ts"

    def row(self, name, scope, project_scoped, read_only, description="Vendor text"):
        cells = [name, name, description, "", "false", "custom", scope, "false", project_scoped, read_only,
                 "", "", "", ""]
        return "| " + " | ".join(cells) + " |"

    def table(self, *rows):
        columns = UNLISTED.NEON_COLUMNS
        return "\n".join(["# Tools", "", f"| {' | '.join(columns)} |", f"| {' | '.join('---' for _ in columns)} |",
                          *rows, ""])

    def files(self):
        def names(constant, *values):
            lines = "".join(f"  '{value}',\n" for value in values)
            return f"export const {constant}: ReadonlySet<string> = new Set([\n{lines}]);\n"

        return {
            self.FILTER: names("ALWAYS_AVAILABLE_TOOLS", "search", "feedback")
                         + names("UNRESTRICTED_GRANT_TOOLS", "call_api")
                         + names("PINNED_ROLE_WITHHELD_TOOLS", "get_password"),
            "mcp/utils/secrets.ts": "  setup: 'Setup credentials',\n",
            "mcp/oauth/consent-dialog.ts":
                "export const SCOPE_CATEGORY_LABELS: Record<ScopeCategory, string> = {\n"
                "  projects: 'Projects',\n  neon_auth: 'Neon Auth',\n};\n"
                "<span>All projects you can access</span> <span>Read and write</span>\n"
                "return roleName.trim() || 'Database owner';\n"
                '<button data-category-select-all>Select all</button>',
            self.TABLE: self.table(
                self.row("call_api", "global", "false", "false"),
                self.row("create_project", "projects", "false", "false"),
                self.row("feedback", "global", "true", "true"),
                self.row("get_auth", "neon_auth", "true", "true", description=r"One \| two"),
                self.row("get_password", "neon_auth", "true", "false"),
                self.row("search", "global", "false", "true"),
            ),
        }

    def test_names_everything_needed_together_in_page_order(self):
        everywhere, write = "All projects you can access", "Read and write"
        self.assertEqual(self.read(), {
            "call_api": {"allow": [[everywhere, "Database owner", "Setup credentials", "Select all", write]],
                         "scopes": ["write"]},
            "create_project": {"allow": [[everywhere, "Projects", write]], "scopes": ["write"]},
            "get_auth": {"allow": [["Neon Auth"]], "scopes": ["read"]},
            "get_password": {"allow": [["Database owner", "Setup credentials", "Neon Auth", write]],
                             "scopes": ["write"]},
            "search": {"allow": [[everywhere]], "scopes": ["read"]},
        })

    def test_refuses_another_table_or_list_form(self):
        table = self.files()[self.TABLE]
        for path, text, message in (
            (self.TABLE, table.replace("| readOnlySafe |", "| safe |"), "other columns"),
            (self.TABLE, table.replace("| neon_auth |", "| billing |"), "unknown category"),
            (self.TABLE, table.replace("| true | true |", "| yes | true |"), "neither true nor false"),
            (self.TABLE, table.replace("| Vendor text |", "|", 1), "a row has 13 cells"),
            (self.TABLE, table.replace("| search |", "| find |"), "missing tools: search"),
            (self.FILTER, self.files()[self.FILTER].replace("'search',", "...DISCOVERY,"),
             "expected ALWAYS_AVAILABLE_TOOLS once"),
        ):
            with self.subTest(message), self.assertRaisesRegex(UNLISTED.BuildError, message):
                self.read({path: text})


class HuggingFace(ReaderCase):
    NAME = "hugging-face"
    IDS = "packages/mcp/src/tool-ids.ts"

    def files(self):
        return {
            "packages/app/src/shared/settings.ts": "export const EXPERIMENTAL_TOOL_IDS: readonly string[] = [];\n",
            self.IDS: "export const CREATE_REPO_TOOL_ID = CREATE_REPO_TOOL_CONFIG.name;\n"
                      "export const BUILTIN_TOOL_REQUIREMENTS = {\n"
                      "\t[HF_FS_TOOL_ID]: 'anonymous',\n"
                      "\t[CREATE_REPO_TOOL_ID]: 'canCreateRepos',\n"
                      "\t[HF_FS_WRITE_TOOL_ID]: 'canWriteFiles',\n"
                      "} as const satisfies Record<BuiltinToolId, CapabilityRequirement>;\n",
            "packages/mcp/src/create-repo.ts": "export const CREATE_REPO_TOOL_CONFIG = {\n\tname: 'create_repo',\n",
            "packages/mcp/src/hf-fs-write.ts": "export const HF_FS_WRITE_TOOL_ID = 'hf_fs_write' as const;\n",
        }

    def test_names_the_permission_and_no_choice(self):
        self.assertEqual(self.read(), {
            "create_repo": {"allow": [], "scopes": ["contribute-repos"]},
            "hf_fs_write": {"allow": [], "scopes": ["write-repos"]},
        })

    def test_refuses_new_capabilities_files_and_settings(self):
        ids = self.files()[self.IDS]
        for path, text, message in (
            (self.IDS, ids.replace("canWriteFiles", "canSpend"), "unknown capability"),
            (self.IDS, ids.replace("CREATE_REPO_TOOL_CONFIG", "OTHER_CONFIG"), "no reviewed file defines"),
            (self.IDS, ids.replace("'canCreateRepos',", "createRule(),"), "expected BUILTIN_TOOL_REQUIREMENTS once"),
            ("packages/app/src/shared/settings.ts", "['hf_new']", "the reviewed text is gone"),
        ):
            with self.subTest(message), self.assertRaisesRegex(UNLISTED.BuildError, message):
                self.read({path: text})


class Rules(unittest.TestCase):
    TEXT = "function other() {\n}\nfunction allowed() {\n  if (a) {\n    return b;\n  }\n}\nfunction last() {\n}"

    def check(self, text):
        reviewed = "function allowed() {\n  if (a) {\n    return b;\n  }\n}"
        UNLISTED.Source(Files({"rule.ts": text})).rules(
            "rule.ts", {"function allowed() {": hashlib.sha256(reviewed.encode()).hexdigest()})

    def test_changed_rule_is_refused(self):
        self.check(self.TEXT)
        self.check(self.TEXT.replace("other", "renamed"))
        with self.assertRaisesRegex(UNLISTED.BuildError, "the rule at .* changed"):
            self.check(self.TEXT.replace("return b", "return c"))
        with self.assertRaisesRegex(UNLISTED.BuildError, "expected one line"):
            self.check(self.TEXT.replace("allowed", "permitted"))


def sample_reader(source, _cfg):
    return {tool["name"]: {"allow": tool["allow"], "scopes": []} for tool in source.json_list("tools.json")}


class Inputs(unittest.TestCase):
    def refuse(self, message, **fields):
        with self.assertRaisesRegex(UNLISTED.BuildError, message):
            UNLISTED.read_input(json.dumps(config(**fields)), "sentry")

    def test_refuses_loose_inputs(self):
        self.refuse("missing or unknown fields", note="x")
        self.refuse("HTTPS Git URL", repository="git@example.test:vendor.git")
        self.refuse("full lowercase Git SHA", commit="main")
        self.refuse("must name a branch", ref="--upload-pack=x")
        self.refuse("must give a text", left_out={"tool": ""})
        self.refuse("sort summaries", summaries={"b": "B.", "a": "A."})

    def test_a_summary_is_one_short_sentence(self):
        for summary in ("No full stop", "Two. Sentences.", "Line\nbreak.", "x" * 120 + "."):
            self.refuse("must be one sentence", summaries={"tool": summary})

    def test_checked_in_inputs_are_valid_and_match_the_lists(self):
        names = sorted(path.stem for path in (UNLISTED.ROOT / UNLISTED.INPUTS).glob("*.json"))
        self.assertEqual(names, sorted(UNLISTED.READERS))
        for name in names:
            cfg = UNLISTED.read_input((UNLISTED.ROOT / UNLISTED.INPUTS / f"{name}.json").read_bytes(), name)
            document = json.loads((UNLISTED.ROOT / UNLISTED.OUTPUTS / f"{name}.json").read_bytes())
            self.assertEqual({tool["name"]: tool["summary"] for tool in document["tools"]}, cfg["summaries"])
            self.assertEqual(document["source"]["commit"], cfg["commit"])


class GitVendor(nightly.LocalVendor):
    """A service named `sample` whose list comes from a local Git repository."""

    def setUp(self):
        super().setUp()
        for module in (UNLISTED, nightly.CHECKER.UNLISTED):
            readers = patch.dict(module.READERS, {"sample": sample_reader})
            readers.start()
            self.addCleanup(readers.stop)
        put(self.package, "mcp.json", self.mcp)
        self.tools(create=[["Projects"]], delete=[["Projects"]], other=[["Beta"]])
        self.pin()
        with contextlib.redirect_stdout(io.StringIO()):
            UNLISTED.build(self.root, "sample", self.root, check=False)

    def tools(self, **tools):
        put(self.vendor, "tools.json", json.dumps([{"name": name, "allow": allow} for name, allow in tools.items()]))
        return self.commit()

    def pin(self, **fields):
        fields = {"commit": self.git("rev-parse", "HEAD"), "left_out": {"other": "A beta."},
                  "summaries": {"create": "Create it.", "delete": "Delete it."}, **fields}
        put(self.root, f"{UNLISTED.INPUTS}/sample.json", json.dumps(config(repository=nightly.REPO, **fields)))


class Build(GitVendor):
    def output(self):
        return self.root / UNLISTED.OUTPUTS / "sample.json"

    def test_writes_our_words_the_plugin_address_and_the_pin(self):
        self.assertEqual(json.loads(self.output().read_bytes()), {
            "server": nightly.URL,
            "source": {"repository": nightly.REPO, "commit": self.git("rev-parse", "HEAD"), "files": ["tools.json"]},
            "tools": [{"name": "create", "summary": "Create it.", "allow": [["Projects"]], "scopes": []},
                      {"name": "delete", "summary": "Delete it.", "allow": [["Projects"]], "scopes": []}],
        })

    def test_check_compares_without_writing(self):
        with contextlib.redirect_stdout(io.StringIO()):
            UNLISTED.build(self.root, "sample", self.root, check=True)
        self.output().write_text("edited")
        with self.assertRaisesRegex(UNLISTED.BuildError, "out of date"):
            UNLISTED.build(self.root, "sample", self.root, check=True)
        self.assertEqual(self.output().read_text(), "edited")

    def test_a_tool_without_our_summary_stops_the_build(self):
        self.pin(summaries={"create": "Create it."})
        with self.assertRaisesRegex(UNLISTED.BuildError, "without a summary .*: delete"):
            UNLISTED.build(self.root, "sample", self.root, check=False)

    def test_summaries_and_exclusions_of_vanished_tools_stop_the_build(self):
        self.pin(left_out={"gone": "A beta.", "other": "A beta."})
        with self.assertRaisesRegex(UNLISTED.BuildError, "doesn't hide these tools any more: gone"):
            UNLISTED.build(self.root, "sample", self.root, check=False)


class Nightly(GitVendor):
    def check(self):
        return nightly.CHECKER.check_unlisted_tools(self.root)

    def propose(self, records):
        github = nightly.StandInGitHub(self.root)
        # These reports must not push anything, so every branch operation is an error here.
        with patch.object(github, "vendor_branches", return_value={}), \
             patch.object(github, "push_branch", side_effect=AssertionError("no branch for a list")), \
             contextlib.redirect_stdout(io.StringIO()) as output:
            code = nightly.PROPOSE["propose"](self.root, github, {
                "updates": [], "blocked": [], "errors": [], "unlisted_tools": records})
        self.assertEqual(code, 0)
        return github.open_summaries(), output.getvalue()

    def test_an_unmoved_vendor_is_silent(self):
        self.assertEqual(self.check(), ([], []))

    def test_reports_added_changed_and_removed_tools_in_the_summary_issue(self):
        new = self.tools(create=[["Projects", "Write"]], restore=[["Projects"]], other=[["Changed beta"]])
        records, errors = self.check()
        self.assertEqual(errors, [])
        self.assertEqual({key: records[0][key] for key in ("plugin", "new_sha", "added", "changed", "removed")},
                         {"plugin": "sample", "new_sha": new, "added": ["restore"], "changed": ["create"],
                          "removed": ["delete"]})
        (issue,), _ = self.propose(records)
        self.assertIn("## sample: tools that need more access\n", issue["body"])
        self.assertIn("### Added\n\n- `restore`\n\n### Changed\n\n- `create`\n\n### Removed\n\n- `delete`",
                      issue["body"])
        self.assertNotIn("vendor-update/sample", issue["body"])

    def test_a_move_with_the_same_list_opens_no_issue(self):
        self.commit()
        records, _ = self.check()
        issues, output = self.propose(records)
        self.assertEqual(issues, [])
        self.assertIn("sample: upstream moved, its tools that need more access are the same", output)

    def test_a_changed_form_is_reported_as_plain_text(self):
        put(self.vendor, "tools.json", '{"@everyone": 1}')
        self.commit()
        records, errors = self.check()
        self.assertEqual(errors, [])
        self.assertIn("expected a list of objects", records[0]["reason"])
        (issue,), _ = self.propose(records)
        self.assertIn("no longer has the form we reviewed:\n\n    tools.json: expected a list", issue["body"])

    def test_a_failed_lookup_is_an_error_of_the_run(self):
        self.pin(ref="absent")
        records, errors = self.check()
        self.assertEqual(records, [])
        self.assertEqual(errors[0]["plugin"], "sample (tools that need more access)")
        self.assertIn("git ls-remote failed", errors[0]["reason"])


if __name__ == "__main__":
    unittest.main()
