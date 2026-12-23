#!/usr/bin/env python3
"""List the plugin tools that a service hides until the person allows more."""

import argparse
import hashlib
import importlib.util
import json
import re
import sys
import tempfile
from pathlib import Path


def load_builder():
    path = Path(__file__).with_name("build-from-upstream.py")
    spec = importlib.util.spec_from_file_location("build-from-upstream", path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


BUILDER = load_builder()
BuildError = BUILDER.BuildError
require = BUILDER.require

ROOT = Path(__file__).resolve().parents[2]
INPUTS = "scripts/plugins/unlisted-tools"
OUTPUTS = "crates/plexus-module/src/plugin_unlisted_tools"
MAX_TOOLS = 200
MAX_OUTPUT = 64 * 1024
MAX_SUMMARY = 120
TOOL_NAME = re.compile(r"[a-z][a-z0-9_]{0,63}")
SCOPE = re.compile(r"[a-z][a-z0-9:_.-]{0,63}")


class Source:
    """The vendor files that a list was made from, read from one Git tree."""

    def __init__(self, tree):
        self.tree = tree
        self.files = set()

    def text(self, path):
        self.files.add(path)
        try:
            return self.tree.read(path).decode("utf-8")
        except UnicodeError as error:
            raise BuildError(f"{path}: {error}") from error

    def json_list(self, path):
        # The wrapper lets the shared reader check a list for duplicate keys too.
        value = BUILDER.json_object('{"list":' + self.text(path) + "}", path)["list"]
        require(isinstance(value, list) and all(isinstance(item, dict) for item in value),
                f"{path}: expected a list of objects")
        return value

    def match(self, path, pattern, what):
        found = re.findall(pattern, self.text(path))
        require(len(found) == 1, f"{path}: expected {what} once in the reviewed form, found {len(found)}")
        return found[0]

    def wording(self, path, *texts):
        text = self.text(path)
        for wanted in texts:
            require(wanted in text, f"{path}: the reviewed text is gone: {wanted!r}")

    def rules(self, path, reviewed):
        """Refuse functions that differ from the ones the readers below restate in Python.

        A new condition in one of them can hide a tool for a reason that no
        table names, so a person has to compare it with the reader first.
        """
        lines = self.text(path).split("\n")
        for first, digest in reviewed.items():
            starts = [index for index, line in enumerate(lines) if line == first]
            require(len(starts) == 1, f"{path}: expected one line {first!r}, found {len(starts)}")
            margin = first[:len(first) - len(first.lstrip())]
            ends = (index for index in range(starts[0] + 1, len(lines))
                    if lines[index] in {margin + "}", margin + "};"})
            end = next(ends, None)
            require(end is not None, f"{path}: no end found for {first!r}")
            actual = hashlib.sha256("\n".join(lines[starts[0]:end + 1]).encode()).hexdigest()
            require(actual == digest, f"{path}: the rule at {first!r} changed; review it and the reader "
                                      f"in build-unlisted-tools.py, then pin sha256 {actual}")


def names_of(value, pattern, what):
    require(isinstance(value, list) and all(isinstance(item, str) and pattern.fullmatch(item) for item in value)
            and len(set(value)) == len(value), f"{what}: expected a list of distinct names")
    return value


def sentry_access(source, _cfg):
    core = "packages/mcp-core/src"
    source.rules(f"{core}/access.ts", {
        "export function isEnabledByAccess(": "195af4d7ede78337d24989f95a5a3e1520f30df30085e6347477be9183a748bc",
    })
    source.rules(f"{core}/tools/catalog-runtime/availability.ts", {
        "function isAllowedByAccess({": "a82bf1b410af47984ffca07359cf7eaaf6f4ba7f4975e9e1352527dc6a9b8170",
        "export function getAvailableTools({": "c45aecd78286496d1ba4ffde78d3a5bd3157b7ebda27040432ba04cf1d418cba",
    })
    # The page has one box per group that isn't deprecated, labelled with the group's name.
    source.wording("packages/mcp-cloudflare/src/server/lib/approval-dialog.ts",
                   "const APPROVABLE_ACCESS = accessDefinitions.filter(\n  (access) => !access.deprecated,\n);",
                   '<span class="access-name">${sanitizeHtml(access.name)}</span>')
    path = f"{core}/accessDefinitions.json"
    groups, retired = {}, set()
    previous = 0
    for group in source.json_list(path):
        name, label, order = group.get("id"), group.get("name"), group.get("order")
        require(isinstance(name, str) and isinstance(label, str) and label and type(order) is int
                and order > previous and group.get("deprecated") in (None, True),
                f"{path}: unexpected form of an access group")
        previous = order
        if group.get("deprecated"):
            retired.add(name)
        else:
            groups[name] = label

    # Sentry offers fewer permissions at sign-in than its tools name. The person's
    # choice of groups decides, so asking for the ones it doesn't offer gains nothing
    # and could make the sign-in fail.
    body = source.match(f"{core}/scopes.ts", r'export const SCOPES = \{\n((?:  "[a-z_:]+": "[^"\n]+",\n)+)\};', "SCOPES")
    offered = set(re.findall(r'  "([a-z_:]+)":', body))
    smallest = "org:read"
    require(smallest in offered, f"{core}/scopes.ts: {smallest} is no longer offered")

    path = f"{core}/toolDefinitions.json"
    required = {"name", "title", "description", "inputSchema", "requiredScopes", "access", "surface"}
    result = {}
    for tool in source.json_list(path):
        # An unknown field may restrict who gets the tool, for example `distributions`.
        require(required <= tool.keys() <= required | {"outputSchema", "deprecated"},
                f"{path}: unexpected fields: {', '.join(sorted(tool.keys() ^ required))}")
        require(tool["surface"] in ("direct", "catalog"), f"{path}: unknown surface {tool['surface']!r}")
        if tool["surface"] != "direct" or "deprecated" in tool:
            continue
        access = names_of(tool["access"], re.compile(r"[a-z-]+"), f"{path}: access")
        require(set(access) <= groups.keys() | retired, f"{path}: unknown access group in {access!r}")
        # A sign-in without any group is refused, so everybody has these.
        if groups.keys() <= set(access):
            continue
        allow = [[label] for name, label in groups.items() if name in access]
        require(allow, f"{path}: no group of the sign-in page gives {tool['name']!r}")
        scopes = names_of(tool["requiredScopes"], SCOPE, f"{path}: requiredScopes")
        add(result, path, tool["name"], allow, [scope for scope in scopes if scope in offered] or [smallest])
    return result


NEON_COLUMNS = ["name", "title", "description", "arguments", "public", "kind", "scope", "alwaysAvailable",
                "projectScoped", "readOnlySafe", "readOnlyHint", "destructiveHint", "idempotentHint",
                "openWorldHint"]


def neon_set(source, name):
    body = source.match("mcp/tools/grant-filter.ts",
                        rf"export const {name}: ReadonlySet<string> = new Set\(\[\n((?:  '[a-z_]+',\n)+)\]\);", name)
    return set(re.findall(r"'([a-z_]+)'", body))


def neon_access(source, cfg):
    source.rules("mcp/tools/grant-filter.ts", {
        "export const isUnrestrictedGrant = ({": "e6cb6a88d26c07f59bdff73d3419d772df7cd0f9968df2246680fca381128721",
        "export function filterToolsForGrant(": "c50ad98b067029041a72d07ba26263fc5c7c9fb96db17eada48e8d4a1ada8405",
        "function applyScopeCategoryFilter(": "0e0164fed1decd68d3a560a2dc578c5771a06d9ce9f839948f6597af1f3e138a",
        "function applyProjectScopeFilter(": "94c1632a3038720eb45ba6d0e32dd187fdfa71cab93a81e628112cd579c01d5c",
        "export function getFilteredTools(": "dd56bdf16147d2249c8feb17cea1c361dfc08c060503d630f12eddaeffd989fa",
    })
    source.rules("mcp/utils/secrets.ts", {
        "export const withoutWithheldSecretTools = <": "511fa2e545bb44b23e374a3bf2c272edc7774d1d08cc70e731938be41e9fe732",
    })
    dialog = "mcp/oauth/consent-dialog.ts"
    all_projects, owner, select_all, write = (
        "All projects you can access", "Database owner", "Select all", "Read and write")
    source.wording(dialog, f"<span>{all_projects}</span>", f"roleName.trim() || '{owner}'",
                   f"data-category-select-all>{select_all}</button>", f"<span>{write}</span>")
    # The page also offers "All secrets". The smaller choice is enough for every tool.
    credentials = "Setup credentials"
    source.wording("mcp/utils/secrets.ts", f"  setup: '{credentials}',\n")
    body = source.match(dialog, r"export const SCOPE_CATEGORY_LABELS: Record<ScopeCategory, string> = "
                                r"\{\n((?:  [a-z_]+: '[^'\\\n]+',\n)+)\};", "SCOPE_CATEGORY_LABELS")
    labels = dict(re.findall(r"  ([a-z_]+): '([^'\\\n]+)',\n", body))
    always = neon_set(source, "ALWAYS_AVAILABLE_TOOLS")
    unrestricted = neon_set(source, "UNRESTRICTED_GRANT_TOOLS")
    owner_only = neon_set(source, "PINNED_ROLE_WITHHELD_TOOLS")
    secret_only = set(cfg["secret_only"])

    # The vendor's own tests keep this table equal to the tools the server registers.
    path = "mcp/__tests__/__snapshots__/hosted-tools-catalog.md"
    table = [line for line in source.text(path).split("\n") if line.startswith("|")]
    require(table[:2] == [f"| {' | '.join(NEON_COLUMNS)} |", f"| {' | '.join('---' for _ in NEON_COLUMNS)} |"],
            f"{path}: the table has other columns than the reviewed ones")
    result, seen = {}, set()
    for line in table[2:]:
        cells = [cell.strip() for cell in re.split(r"(?<!\\)\|", line)[1:-1]]
        require(len(cells) == len(NEON_COLUMNS), f"{path}: a row has {len(cells)} cells")
        row = dict(zip(NEON_COLUMNS, cells))
        flags = [row[column] for column in ("projectScoped", "readOnlySafe")]
        require(all(flag in ("true", "false") for flag in flags), f"{path}: a flag is neither true nor false")
        project_scoped, read_only = (flag == "true" for flag in flags)
        name, category = row["name"], row["scope"]
        require(category == "global" or category in labels, f"{path}: unknown category {category!r}")
        seen.add(name)
        everything = name in unrestricted
        # In the order of the page, from top to bottom.
        needs = []
        if everything or not project_scoped:
            needs.append(all_projects)
        if everything or name in owner_only:
            needs.append(owner)
        if name in secret_only:
            needs.append(credentials)
        if everything:
            needs.append(select_all)
        elif category != "global" and name not in always:
            needs.append(labels[category])
        # A read-only connection never shows a secret, whatever was chosen for secrets.
        writes = not read_only or name in secret_only
        if writes:
            needs.append(write)
        if needs:
            add(result, path, name, [needs], ["write"] if writes else ["read"])
    unknown = (always | unrestricted | owner_only | secret_only) - seen
    require(not unknown, f"{path}: missing tools: {', '.join(sorted(unknown))}")
    return result


HUGGING_FACE_CONFIGS = {
    "CREATE_REPO_TOOL_CONFIG": "create-repo.ts",
    "HF_FS_WRITE_TOOL_ID": "hf-fs-write.ts",
    "HF_JOBS_TOOL_CONFIG": "jobs/jobs-tool.ts",
    "HF_SANDBOX_TOOL_CONFIG": "sandbox-tool.ts",
    "HF_SANDBOX_EXEC_TOOL_CONFIG": "sandbox-tool.ts",
    "HF_SANDBOX_FS_TOOL_CONFIG": "sandbox-tool.ts",
}
# `contribute-repos` shows the file tool too, but reaches only repositories this app created.
HUGGING_FACE_SCOPES = {
    "canCreateRepos": ["contribute-repos"],
    "canWriteFiles": ["write-repos"],
    "canReadJobs": ["jobs"],
    "canManageJobsAndSandboxes": ["jobs"],
}


def hugging_face_access(source, _cfg):
    core, app = "packages/mcp/src", "packages/app/src"
    source.rules(f"{core}/whoami/capabilities.ts", {
        "export function hasCapability(requirement: CapabilityRequirement, capabilities: AuthCapabilities): boolean {":
            "885ffb5deb40aa25ddbeb93e99e05acbffbfa04790c4296f105abaaca0844210",
        "function oauthCapabilities(hfToken: string): AuthCapabilities {": "60b9bbc5051f63108f9176dcac557fc57f6e2615ecb13c99180fb3ebfb3157ad",
    })
    source.rules(f"{app}/server/utils/tool-selection-strategy.ts", {
        "\tprivate applyCapabilityVisibility(enabledToolIds: string[], capabilities: AuthCapabilities): string[] {":
            "54415ff684ed76b816cbf53e72d11d124a4573145cbfddc3e4ffa03b3a865ee4",
    })
    # With experimental tools the server would start from the person's settings, not from all tools.
    source.wording(f"{app}/shared/settings.ts", "export const EXPERIMENTAL_TOOL_IDS: readonly string[] = [];\n")
    path = f"{core}/tool-ids.ts"
    body = source.match(path, r"export const BUILTIN_TOOL_REQUIREMENTS = \{\n((?:\t\[[A-Z_]+\]: '[A-Za-z]+',\n)+)"
                              r"\} as const satisfies Record<BuiltinToolId, CapabilityRequirement>;",
                        "BUILTIN_TOOL_REQUIREMENTS")
    result = {}
    for constant, capability in re.findall(r"\t\[([A-Z_]+)\]: '([A-Za-z]+)',\n", body):
        if capability in {"anonymous", "authenticated", "verified"}:
            continue
        require(capability in HUGGING_FACE_SCOPES, f"{path}: unknown capability {capability!r}")
        if constant in HUGGING_FACE_CONFIGS:
            config, pattern = constant, rf"export const {constant} = '([a-z_]+)' as const;"
        else:
            config = source.match(path, rf"export const {constant} = ([A-Z_]+)\.name;", constant)
            pattern = rf"export const {config} = \{{\n\tname: '([a-z_]+)',"
        require(config in HUGGING_FACE_CONFIGS, f"{path}: no reviewed file defines {config}")
        name = source.match(f"{core}/{HUGGING_FACE_CONFIGS[config]}", pattern, config)
        # No public source has the words of this sign-in page, and it offers no documented choice.
        add(result, path, name, [], HUGGING_FACE_SCOPES[capability])
    return result


def add(result, path, name, allow, scopes):
    require(isinstance(name, str) and TOOL_NAME.fullmatch(name), f"{path}: invalid tool name {name!r}")
    require(name not in result, f"{path}: duplicate tool {name}")
    names_of(scopes, SCOPE, f"{path}: permissions of {name}")
    require(scopes, f"{path}: no permission to ask for at the sign-in that gives {name}")
    result[name] = {"allow": allow, "scopes": scopes}


READERS = {"hugging-face": hugging_face_access, "neon": neon_access, "sentry": sentry_access}


def read_input(data, name):
    require(name in READERS, f"no reader for the service {name!r}")
    cfg = BUILDER.json_object(data, name)
    fields = {"repository", "ref", "commit", "left_out", "summaries"} | ({"secret_only"} if name == "neon" else set())
    require(cfg.keys() == fields, f"{name}: missing or unknown fields: {', '.join(sorted(cfg.keys() ^ fields))}")
    require(BUILDER.https_url(cfg["repository"]), f"{name}: repository must be an HTTPS Git URL")
    require(isinstance(cfg["commit"], str) and re.fullmatch(r"[a-f0-9]{40}", cfg["commit"]),
            f"{name}: commit must be a full lowercase Git SHA")
    require(isinstance(cfg["ref"], str) and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._/-]*", cfg["ref"]),
            f"{name}: ref must name a branch")
    for field in ("left_out", "summaries"):
        texts = cfg[field]
        require(isinstance(texts, dict) and all(isinstance(text, str) and text.strip() for text in texts.values()),
                f"{name}: {field} must give a text for each tool")
        require(list(texts) == sorted(texts), f"{name}: sort {field} by tool name")
    for tool, summary in cfg["summaries"].items():
        require(len(summary) <= MAX_SUMMARY and summary.isprintable() and summary.endswith(".")
                and not re.search(r"[.!?]\s", summary),
                f"{name}: the summary of {tool} must be one sentence of at most {MAX_SUMMARY} characters")
    if "secret_only" in cfg:
        names_of(cfg["secret_only"], TOOL_NAME, f"{name}: secret_only")
    return cfg


def open_tree(directory, cfg):
    return BUILDER.VendorTree(Path(directory), {**cfg, "subdirectory": "."})


def vendor_access(name, cfg, tree):
    """What each hidden tool needs at this vendor commit, and the files that say so."""
    source = Source(tree)
    try:
        return READERS[name](source, cfg), sorted(source.files)
    except (KeyError, TypeError, ValueError) as error:
        raise BuildError(f"unexpected form of the vendor's source: {error!r}") from error


def output(root, name, scratch):
    cfg = read_input((root / INPUTS / f"{name}.json").read_bytes(), name)
    with tempfile.TemporaryDirectory(prefix="unlisted-tools-", dir=scratch) as temporary:
        access, files = vendor_access(name, cfg, open_tree(temporary, cfg))
    summaries, left_out = cfg["summaries"], cfg["left_out"]
    both = summaries.keys() & left_out.keys()
    require(not both, f"both summarized and left out: {', '.join(sorted(both))}")
    # The vendor's own text isn't a fallback: agents read these sentences, so a person writes them.
    missing = access.keys() - summaries.keys() - left_out.keys()
    require(not missing, f"tools without a summary or a reason to leave them out: {', '.join(sorted(missing))}")
    stale = (summaries.keys() | left_out.keys()) - access.keys()
    require(not stale, f"the vendor doesn't hide these tools any more: {', '.join(sorted(stale))}")
    tools = [{"name": tool, "summary": summary, **access[tool]} for tool, summary in summaries.items()]
    require(0 < len(tools) <= MAX_TOOLS, f"expected 1 to {MAX_TOOLS} tools, got {len(tools)}")
    server = BUILDER.endpoint(BUILDER.json_object((root / "plugins" / name / "mcp.json").read_bytes(), "mcp.json"),
                              "mcp.json")
    document = {"server": server,
                "source": {"repository": cfg["repository"], "commit": cfg["commit"], "files": files},
                "tools": tools}
    data = (json.dumps(document, indent=2, ensure_ascii=False) + "\n").encode()
    require(len(data) <= MAX_OUTPUT, f"the list has {len(data)} bytes, more than {MAX_OUTPUT}")
    return data, len(tools)


def build(root, name, scratch, check):
    data, count = output(root, name, scratch)
    target = root / OUTPUTS / f"{name}.json"
    changed = not target.is_file() or target.read_bytes() != data
    if check:
        require(not changed, f"{target.relative_to(root)} is out of date; rerun without --check")
    elif changed:
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)
    print(f"{name}: {'checked' if check else 'built' if changed else 'unchanged'} ({count} tools)")


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="compare the lists without writing them")
    parser.add_argument("plugins", nargs="*", help=f"plugin slugs (default: {', '.join(sorted(READERS))})")
    args = parser.parse_args(argv)
    scratch = ROOT / "target" / "scratch"
    scratch.mkdir(parents=True, exist_ok=True)
    failed = False
    for name in args.plugins or sorted(READERS):
        try:
            build(ROOT, name, scratch, args.check)
        except (BuildError, OSError, KeyError, TypeError, ValueError) as error:
            print(f"{name}: {error}", file=sys.stderr)
            failed = True
    return int(failed)


if __name__ == "__main__":
    raise SystemExit(main())
