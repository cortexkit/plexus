import importlib.util
import json
import tempfile
import unittest
from pathlib import Path

SPEC = importlib.util.spec_from_file_location(
    "check_live_tools", Path(__file__).with_name("check-live-tools.py")
)
MODULE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MODULE)


class LiveTools(unittest.TestCase):
    def test_reports_only_tools_that_are_gone(self):
        with tempfile.TemporaryDirectory() as folder:
            folder = Path(folder)
            guide = folder / "skills/guide/SKILL.md"
            guide.parent.mkdir(parents=True)
            guide.write_text(
                "Use `save_issue`, then `list_issues` with `state`.\n"
                "Never write old_tool in plain text.\n"
                "```js\nawait tools.demo.delete_issue({id})\n```\n"
            )
            (folder / "mcp.json").write_text(
                json.dumps(
                    {
                        "mcpServers": {
                            "demo": {
                                "extensions": {
                                    "io.cortexkit": {"tools": {"search": {}, "never": {}}}
                                }
                            }
                        }
                    }
                )
            )
            tools = {
                "save_issue": False,
                "list_issues": True,
                "old_tool": False,
                "search": True,
            }
            self.assertEqual(
                MODULE.check(folder, tools),
                {"save_issue": {"skills/guide/SKILL.md"}, "never": {"mcp.json"}},
            )


if __name__ == "__main__":
    unittest.main()
