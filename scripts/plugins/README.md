# Building packages from vendor plugins

Run `python3 scripts/plugins/build-from-upstream.py cloudflare` from this
checkout to rebuild one package. Omit the names to rebuild all packages with
an `upstream.json`; pass `--check` to compare with the current tree without
changing any package files. Both modes need Git, Python 3.9 or later, and
network access for packages with an `upstream.json`. Pass an explicit slug to
rebuild or check a local package; the builder verifies its icon and regenerates
the file inventory without contacting a vendor. The builder does not publish packages or
execute vendor scripts. Run its offline tests with
`python3 -m unittest discover -s scripts/plugins -p 'test_*.py'`.

## `plugins/<name>/upstream.json` (version 1)

| Field | Meaning |
| --- | --- |
| `schema` | The integer `1`. |
| `repository` | HTTPS URL of the vendor's official Git repository. |
| `subdirectory` | Repository-relative plugin root, or `.` for the root of the repository. |
| `manifest` | Manifest at the plugin root, in order of preference: `agent-plugins` (`plugin.json`), `codex` (`.codex-plugin/plugin.json`), `claude` (`.claude-plugin/plugin.json`), `gemini` (`.gemini-plugin/plugin.json`). |
| `commit` | Full 40-digit lowercase Git commit SHA. Only this commit supplies files. |
| `ref` | Branch name (e.g. `main`) or `latest-release`, for tracking future updates. It never substitutes for the pin during a build. |
| `license` | SPDX identifier from the upstream plugin's LICENSE. Matching ignores case; generated metadata uses canonical spelling. Allowed: `MIT`, `Apache-2.0`, `BSD-2-Clause`, `BSD-3-Clause`, `ISC`, `0BSD`, `Unlicense`, `CC0-1.0`. |
| `skills` | Optional list of plugin-relative folders, restricted to those selected by the vendor manifest. If omitted, use the whole vendor selection. The builder accepts a skill folder, a `SKILL.md` path, or a containing directory in the vendor manifest's `skills` field; when that field is absent it discovers the direct skill folders under `skills/`. |
| `server_url` | Optional reviewed exception with `use` (exact address in our `mcp.json`), `vendor` (exact vendor address at the pin) and `reason`. If either address changes the build fails, even if the addresses now match. |

For onboarding, `--discover <name>` looks for an entry named `<name>` in
`.claude-plugin/marketplace.json`, then for a manifest under `plugins/<name>/`,
then at the repository root. It records the resolved `subdirectory` in
`upstream.json`; normal and nightly builds use that exact path. A Claude
marketplace entry with `strict: false` supplies the manifest when it names the
package, points at the configured path and has no separate plugin manifest.

The build reads Git objects directly, so Git checkout filters do not change
the files. A symlink must resolve to a regular file in the pinned tree; the
builder copies that file's bytes instead of packaging a symlink. The build
copies whole skill folders to `skills/<folder>/`, preserves the
vendor LICENSE and NOTICE from the plugin root or its Git ancestors, and adds
the [pinned SPDX text][spdx] as `LICENSE-<UPPERCASE-ID>` for any bundled skill that declares
a different allowed SPDX licence. If in doubt about the scope or terms of a
licence, stop and get it reviewed before importing.

`ck.json`, `plugin.json`, `mcp.json`, and the designated capability guide are
local overlays. The builder updates only the `files` inventory in `ck.json`;
maintainers edit versions and licence metadata in both manifests together.
The inventory includes `upstream.json`, which travels with the package as
provenance. Root LICENSE and NOTICE files, supplemental `LICENSE-<UPPERCASE-ID>` files,
and all `skills/` folders except the designated guide folder are generated;
rebuilding removes any stale generated files. Do not edit imported files.

The builder reads a nonempty inline `mcpServers` map or a file named by the
vendor manifest. Otherwise it looks for `mcp.json` or `.mcp.json` at the plugin
root. Exactly one vendor address must match the package address; the builder
does not rewrite either. `https://host` and `https://host/` compare equal since
they send the same root path. A `server_url` review requires both addresses to
match the recorded strings exactly.

The preflight checks the archive's paths, regular file types, member count and
size, reader limits for the manifest and guide, and skill count, front matter
size, and folder/name agreement. It does not replace the catalog's full YAML
and package validation at publish time.

## What changed, for people

`plugins/<name>/CHANGELOG.md` tells the people who use a plugin what a new version changes. The
apps show it when somebody looks at an update, as the publisher's words. It starts with the newest version and
has one to ten lines for each, without an empty line below the heading:

```markdown
## 1.0.4
- The guide for projects links to the current page of the command line tool.

## 1.0.3
- The guides know the new price model.
```

Write what somebody notices, in plain text without links, never a count of changed files. Every version
after a package's first one needs its section. The Catalog knows which versions were published: it refuses
a file that leaves one out after its oldest section, but earlier versions may be missing. The builder
stops when the first heading isn't the package's version. The nightly job can't know what a change means
for people. So it proposes an update without the new section, and its summary asks for it. The package test
fails on such an update until the section is there; only the job itself skips that one check.

## Catalog icons

`scripts/plugins/icons.json` records every plugin, in slug order. An icon entry
has `source` (the official HTTPS asset URL, including its commit for a Git
source), `source_sha256` (the downloaded bytes), and `sha256` (the delivered
PNG). An optional `note` can identify a member of a downloaded archive or
explain a rendering choice. If a usable official mark is unavailable or its
terms do not allow this use, record `none` with `reason` and `link` instead.
That package must not have an `assets/` directory.

Keep the vendor's proportions, colours, any background built into the mark,
and the required clear space around it. Render vector sources; don't enlarge
small bitmaps. The only allowed asset is
`assets/icon.png`: a 512 × 512 static PNG, at most 256 KiB, with no ancillary
chunks except transparency. Check the mark at 16, 20 and 64 px on white and
near-black. The builder verifies the checked-in output without downloading the
logo or running a renderer, and pins it in the `ck.json` inventory. The source
index stays in this checkout; it does not ship with the packages. Nightly
vendor updates carry forward the reviewed icon unchanged.

## Tools that a service hides until the person allows more

Sentry, Neon and Hugging Face leave tools out of their list when the person
didn't allow them at sign-in. An agent then never learns that they exist.
`crates/plexus-module/src/plugin_unlisted_tools/<plugin>.json` names these
tools, and `plugin_unlisted_tools.rs` answers which of them may be hidden at
exactly the address in the plugin's `mcp.json`:

```json
{"name": "create_branch",
 "summary": "Create a branch of a project.",
 "allow": [["Branches", "Read and write"]],
 "scopes": ["write"]}
```

`allow` has the choices of the service's sign-in page, in the page's words.
One inner list is enough, and all its entries are needed together, in the
order of the page. `scopes` has the OAuth permissions that the new sign-in asks
for, only ones that the service offers, and at least one. `allow` is empty for
Hugging Face: no public source shows its page, but its server decides by the
permissions alone. An entry can't give access. If one is wrong, an agent
sees a tool that then can't be used.

A code program and the search by plugin show such a tool while the service's
own list doesn't have it, marked with "Needs more access; using it asks the
person." Three kinds never get this mark: a tool that the service lists or the
person switched off; one that is missing although the service lists others
behind the same choice, because the service has renamed or removed it since our
list was made; and one that returns a credential, such as Neon's
`get_connection_string`. Service Connections holds the last kind back for good
once it is listed, so more access wouldn't make it usable. It can stay on the
list, which only repeats what the vendor hides.

`python3 scripts/plugins/build-unlisted-tools.py` makes the files from the
vendor's public source at the commit in
`scripts/plugins/unlisted-tools/<plugin>.json`; `--check` compares without
writing. It reads only the few tables it needs and runs no vendor code. To
renew a list, set `commit` to the vendor's new one and run the script. It stops
and names what a person has to do:

- **A tool without a summary.** Write one sentence in our own words under
  `summaries`, or give the reason under `left_out`. Leave out what allowing more
  doesn't make usable, such as a beta or a tool for some paid plans.
- **A tool the vendor doesn't hide any more.** Remove its entry.
- **A changed table, page text or rule.** The script restates the vendor's
  filter functions, so it pins each one's checksum. Compare the new function
  with the reader in the script, adjust the reader, then pin the new checksum.

For Neon, `secret_only` names the tools whose result is only a secret. That
fact comes from a package outside the repository. To renew it, compare
`https://mcp.neon.tech/api/list-tools` with the same address plus
`?secrets=none`: the tools missing from the second list belong there.

The nightly job below reads the same tables at the vendor's newest commit. If
a tool was added or removed, needs something else, or the source no longer has
the reviewed form, the summary issue gets a section "`<plugin>`: tools that need
more access". The job proposes no change to these lists.

## Tools that a service took away

The nightly job looks at the vendors' repositories, not at their servers: most
services show their tools only after a sign-in. `python3
scripts/plugins/check-live-tools.py` closes that gap from a computer where the
plugins are installed and signed in. It reads the tool lists that Service
Connections has fetched there, asks no service, and names each tool that one of
our guides, skills or `mcp.json` exceptions mentions and that the service no
longer offers. Run it once a week and before publishing a new version.

## Nightly update proposals

The **Vendor plugin updates** workflow runs nightly at 04:23 UTC on the
default branch and can also be dispatched manually. It resolves branches with
`git ls-remote` and `latest-release` with the latest published GitHub release
and its tag's commit. An unchanged pin requires no fetch. For changed tips it
checks forward ancestry with the GitHub compare API or, for other hosts, with
Git history. The upstream lookups are unauthenticated.

Before proposing an update, the job rebuilds at the new pin, bumps the patch
version in both manifests, and reruns the builder in `--check` mode. It runs
the builder tests and the offline catalog package tests before pushing
branches. It never runs vendor scripts and never opens pull requests.

An update is proposed only when something we ship changed. The job compares
the prepared package with the current package, ignoring `version` in
`ck.json` and `plugin.json`, `commit` in `upstream.json`, and the `ck.json`
digests and sizes that follow from those. Licence and notice files count as
shipped content, so a licence change is a change. If nothing else differs,
the job creates no branch and adds no issue entry. It logs
`<plugin>: upstream moved, nothing we ship changed`. The pin on the default
branch stays unchanged.

Each proposed update lives on a branch `vendor-update/<plugin>`. The
branches are reserved for the job. An existing branch is rewritten only when
its package tree changed; an identical branch is left alone. The job reports
every waiting update in one issue titled `Vendor plugin updates are waiting`
with label `vendor-update`. For each update the body gives the plugin's name
and version as a heading, a link comparing the branch with the default
branch, and the old and new upstream SHAs, the upstream comparison link, and
the added, changed, and removed skills and files. It includes branches an
earlier run pushed and this run found unchanged. If the body would exceed
GitHub's 65,536-character issue limit, the job shortens the largest plugins'
lists and says so with the comparison link.

The job updates an open summary issue only when its body changed, opens a
new one when none is open and something waits, and closes it with a comment
when nothing waits. It only edits or closes open issues whose author is
`github-actions[bot]`, and leaves a person's issue under the same title
alone. A `vendor-update/<plugin>` branch that is no longer waiting — landed
on the default branch, no newer vendor version, or an empty update — is
deleted only when its tip's author or committer is `github-actions[bot]`.
Otherwise the branch is left alone and named in the log.

A non-fast-forward move, changed `LICENSE` text or skill licence, changed
Model Context Protocol server address, builder refusal, or failed package
test opens or updates the issue `vendor-update blocked: <plugin>` instead of
proposing that update, and does not fail the run. Blocked issues follow the
same bot-author rule. An upstream lookup failure or a failure while
reporting a plugin is logged and makes the run fail after the other plugins
finish. Review and close blocked issues manually. The workflow uses
`GITHUB_TOKEN` with `contents: write` and `issues: write`; it needs no pull
request permission, and GitHub's setting that stops Actions from opening
pull requests can stay enabled. It never merges or publishes. Publishing
stays a separate, human-approved batch after the night's updates are
reviewed together.

To inspect updates without writing to GitHub:

```sh
python3 scripts/plugins/check-upstream.py
python3 scripts/plugins/propose-upstream.py --dry-run cloudflare
```

The checker prints JSON with `updates`, `blocked`, `errors`, and
`unlisted_tools` arrays. Omit
the plugin slug to preview every tracked package. The dry run builds in
scratch space and prints the waiting summary issue and any blocked issues it
would write. It skips the workflow's Rust package tests and makes no changes
to branches, issues, or package files. The workflow's `dry_run` input does
the same.

[spdx]: https://github.com/spdx/license-list-data/tree/d46e94e2c78ceede1cfc63cfa0396472d2798d4c/text
