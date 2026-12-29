"""A release publishes the files that somebody tried, not new ones from the same commit."""

import json
import shutil
import sys
import unittest

from test_scripts import REPO, SCRIPTS, SYSTEM_PATH, Scratch, load_gates_module, run, write_executable


SCRIPT = SCRIPTS / "release" / "take-tested-packages.py"
WORKFLOW = REPO / ".github" / "workflows" / "release.yml"
COMMIT = "a" * 40


class TestedPackagesTests(Scratch):
    def setUp(self):
        super().setUp()
        self.github = self.tmp / "github"
        self.github.mkdir()
        self.bin = self.tmp / "stub-bin"
        self.bin.mkdir()
        # Answers from files: api/<path>, runs.json and runs/<id>/<artifact>.
        write_executable(self.bin / "gh", """
            #!/bin/bash
            case "$1 $2" in
                "api "*) exec cat "$GITHUB_STUB/api/$(basename "$2")" ;;
                "run list") exec cat "$GITHUB_STUB/runs.json" ;;
                "run download")
                    [ -d "$GITHUB_STUB/runs/$3" ] || { echo "no valid artifacts found to download" >&2; exit 1; }
                    exec cp -R "$GITHUB_STUB/runs/$3/$5" "$7" ;;
            esac
            exit 2
        """)

    def invoke(self, *arguments):
        env = {"PATH": f"{self.bin}:{SYSTEM_PATH}", "GITHUB_STUB": str(self.github)}
        return run([sys.executable, SCRIPT, *arguments], cwd=self.tmp, env=env)

    def packages(self, name, **files):
        folder = self.tmp / name
        folder.mkdir()
        for stem, content in files.items():
            (folder / f"{stem}.zip").write_text(content)
        return folder

    def digest(self, folder):
        result = self.invoke("digest", folder)
        self.assertEqual(result.returncode, 0, result.stderr)
        return result.stdout.strip()

    def rehearsals(self, **folders):
        """Successful runs on GitHub, each with its packages. `None` stands for expired ones."""
        rows = []
        for run_name, (commit, folder) in folders.items():
            number = run_name[len("run"):]
            rows.append({"databaseId": int(number), "headSha": commit})
            if folder is not None:
                shutil.copytree(folder, self.github / "runs" / number / "release-assets")
        (self.github / "runs.json").write_text(json.dumps(rows))

    def tag(self, message):
        api = self.github / "api"
        api.mkdir(exist_ok=True)
        kind = "commit" if message is None else "tag"
        (api / "v1.0.0").write_text(json.dumps({"object": {"type": kind, "sha": "b" * 40}}))
        (api / ("b" * 40)).write_text(json.dumps({"message": message}))
        return self.invoke("from-tag", "v1.0.0")

    def test_the_digest_changes_with_every_name_and_byte_and_with_nothing_else(self):
        packages = self.packages("one", program="1", catalog="2")
        same = self.packages("same", catalog="2", program="1")
        self.assertEqual(self.digest(packages), self.digest(same))
        for name, files in {
            "byte": {"program": "1", "catalog": "3"},
            "name": {"program": "1", "catalogs": "2"},
            "swapped": {"program": "2", "catalog": "1"},
            "more": {"program": "1", "catalog": "2", "extra": ""},
            "fewer": {"program": "1"},
        }.items():
            with self.subTest(name=name):
                self.assertNotEqual(self.digest(packages), self.digest(self.packages(name, **files)))
        self.assertNotEqual(self.invoke("digest", self.packages("empty")).returncode, 0)
        (packages / "folder").mkdir()
        self.assertNotEqual(self.invoke("digest", packages).returncode, 0)

    def test_the_tested_packages_are_taken_whichever_run_built_them(self):
        tried = self.packages("tried", program="tried")
        # The same commit gives other bytes in each run, because signatures carry the time.
        later = self.packages("later", program="built again")
        self.rehearsals(run13=(COMMIT, later), run12=(COMMIT, None), run11=(COMMIT, tried))
        result = self.invoke("fetch", COMMIT, self.digest(tried), self.tmp / "taken")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual((self.tmp / "taken" / "program.zip").read_text(), "tried")
        self.assertIn("run 11", result.stdout)

    def test_nothing_else_is_taken_in_their_place(self):
        tried = self.packages("tried", program="tried")
        later = self.packages("later", program="built again")
        self.rehearsals(run13=(COMMIT, later), run12=("c" * 40, tried), run11=(COMMIT, None))
        result = self.invoke("fetch", COMMIT, self.digest(tried), self.tmp / "taken")
        self.assertEqual(result.returncode, 1)
        self.assertFalse((self.tmp / "taken").exists())
        self.assertIn(self.digest(later), result.stderr)
        self.assertIn("run 11: no valid artifacts found", result.stderr)
        self.assertNotIn("run 12", result.stderr)

    def test_a_tag_names_the_packages_once(self):
        first, second = "1" * 64, "2" * 64
        result = self.tag(f"Plexus 1.0.0\n\npackages: {first}\n")
        self.assertEqual((result.returncode, result.stdout.strip()), (0, first), result.stderr)
        for name, message in {
            "not annotated": None,
            "without": "Plexus 1.0.0",
            "short": f"packages: {first[1:]}",
            "within a sentence": f"The packages: {first} are good",
            "two": f"packages: {first}\npackages: {second}",
        }.items():
            with self.subTest(name=name):
                result = self.tag(message)
                self.assertEqual((result.returncode, result.stdout), (1, ""))


class ReleaseWorkflowTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.jobs = load_gates_module().parse_workflow(str(WORKFLOW))["jobs"]

    def step(self, job, text):
        found = [step for step in self.jobs[job]["steps"] if text in step.get("run", "")]
        self.assertEqual(len(found), 1, text)
        return found[0]

    def test_a_run_either_builds_packages_or_takes_tested_ones(self):
        self.assertEqual(self.jobs["build"]["if"], "needs.verify.outputs.packages == ''")
        read = self.step("verify", "take-tested-packages.py from-tag")
        self.assertNotIn("if", read)
        self.assertIn('if [[ "$GITHUB_EVENT_NAME" == push ]]', read["run"])
        take = self.step("assemble", "take-tested-packages.py fetch")
        self.assertEqual(take["if"], "needs.verify.outputs.packages != ''")
        build = self.step("assemble", "assets.py assemble")
        self.assertEqual(build["if"], "needs.verify.outputs.packages == ''")

    def test_packages_wait_for_the_tests_on_an_intel_mac(self):
        tests = self.jobs["intel-mac"]
        self.assertEqual(tests["if"], self.jobs["build"]["if"])
        self.assertTrue(tests["runs-on"].endswith("-intel"))
        self.assertIn("intel-mac", self.jobs["assemble"]["needs"])
        self.assertIn("needs.intel-mac.result == needs.build.result", self.jobs["assemble"]["if"])
        ci = load_gates_module().parse_workflow(str(WORKFLOW.with_name("ci.yml")))
        self.assertEqual(tests["env"]["NATS_SERVER_VERSION"], ci["env"]["NATS_SERVER_VERSION"])
        self.assertCountEqual(tests["strategy"]["matrix"]["shard"],
                              [entry["shard"] for entry in ci["jobs"]["macos"]["strategy"]["matrix"]["include"]])

    def test_publishing_waits_for_every_check_of_tested_packages(self):
        publish = self.jobs["publish"]
        for condition in (
            "needs.verify.outputs.packages != ''",
            "needs.assemble.result == 'success'",
            "needs.oldest-macos.result == 'success'",
        ):
            self.assertIn(condition, publish["if"])
        self.assertNotIn("||", publish["if"])
        writers = [name for name, job in self.jobs.items()
                   if job.get("permissions", {}).get("contents") == "write"]
        self.assertEqual(writers, ["publish"])


class PublishStepTests(Scratch):
    """Runs the step's own script with a stand-in for gh."""

    def publish(self, event, kind, name, stored="tried"):
        step = [step for step in load_gates_module().parse_workflow(str(WORKFLOW))["jobs"]["publish"]["steps"]
                if "gh release create" in step.get("run", "")]
        self.assertEqual(len(step), 1)
        folder = self.tmp / f"{event}-{stored}"
        for path, content in {
            "release-assets/program.zip": "tried",
            "release-text/title.txt": "Service Connections (Plexus) 1.0.0",
            "release-text/text.md": "Text",
        }.items():
            (folder / path).parent.mkdir(parents=True, exist_ok=True)
            (folder / path).write_text(content)
        (folder / "bin").mkdir()
        stub = write_executable(folder / "bin" / "gh", """
            #!/bin/bash
            echo "$1 $2 $3" >> calls
            case "$1 $2" in
                "release download") mkdir draft-assets && printf %s "$STORED" > draft-assets/program.zip ;;
                "api "*) echo "$RELEASE_REVISION" ;;
            esac
        """)
        result = run(["bash", "-eo", "pipefail", "-c", step[0]["run"]], cwd=folder, env={
            "PATH": f"{stub.parent}:{SYSTEM_PATH}", "STORED": stored, "RELEASE_REVISION": COMMIT,
            "GITHUB_EVENT_NAME": event, "GITHUB_REF_TYPE": kind, "GITHUB_REF_NAME": name,
            "GITHUB_RUN_ID": "7", "GITHUB_REPOSITORY": "example/plexus",
        })
        return result.returncode, (folder / "calls").read_text().splitlines()

    def test_a_tag_publishes_what_github_stored(self):
        code, calls = self.publish("push", "tag", "v1.0.0")
        self.assertEqual(code, 0)
        self.assertEqual(calls[-1], "release edit v1.0.0")
        self.assertNotIn("release delete v1.0.0", calls)

    def test_other_bytes_at_github_stay_a_draft(self):
        code, calls = self.publish("push", "tag", "v1.0.0", stored="other")
        self.assertNotEqual(code, 0)
        self.assertEqual(calls, ["release create v1.0.0", "release download v1.0.0"])

    def test_a_rehearsal_deletes_its_draft_and_publishes_nothing(self):
        for stored, expected in [("tried", 0), ("other", 1)]:
            # Also when somebody starts it by hand on a tag.
            code, calls = self.publish("workflow_dispatch", "tag", "v1.0.0", stored=stored)
            self.assertEqual(code, expected)
            self.assertEqual(calls, [f"release {step} rehearsal-7" for step in ("create", "download", "delete")])
