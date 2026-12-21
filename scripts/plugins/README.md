# Building packages from vendor plugins

Run `python3 scripts/plugins/build-from-upstream.py cloudflare` from this
checkout to rebuild one package. Omit the names to rebuild all packages with
an `upstream.json`; pass `--check` to compare with the current tree without
changing any package files. Both modes need Git, Python 3.9 or later, and
network access to the pinned sources. The builder does not publish packages or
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
| `license` | SPDX identifier from the upstream plugin's LICENSE. Allowed: `MIT`, `Apache-2.0`, `BSD-2-Clause`, `BSD-3-Clause`, `ISC`, `0BSD`, `Unlicense`, `CC0-1.0`. |
| `skills` | Optional list of plugin-relative folders, restricted to those selected by the vendor manifest. If omitted, use the whole vendor selection. The builder accepts a skill folder, a `SKILL.md` path, or a containing directory in the vendor manifest's `skills` field; when that field is absent it discovers the direct skill folders under `skills/`. |
| `server_url` | Optional reviewed exception with `use` (exact address in our `mcp.json`), `vendor` (exact vendor address at the pin) and `reason`. If either address changes the build fails, even if the addresses now match. |

The build reads Git objects directly, so Git checkout filters do not change
the files. It copies whole skill folders to `skills/<folder>/`, preserves the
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

The builder checks the configured and vendor MCP addresses without changing
either one. `https://host` and `https://host/` compare equal since they send the
same root path. All other differences require an explicit `server_url` review.

The preflight checks the archive's paths, regular file types, member count and
size, reader limits for the manifest and guide, and skill count, front matter
size, and folder/name agreement. It does not replace the catalog's full YAML
and package validation at publish time.

[spdx]: https://github.com/spdx/license-list-data/tree/d46e94e2c78ceede1cfc63cfa0396472d2798d4c/text
