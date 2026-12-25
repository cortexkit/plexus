# tool-catalog-dynamic/v1 sample

Service Connections declares `tool-catalog-dynamic/v1` in its HELLO manifest's
`capabilities.provides`. The token means: tool names this provider lists in its
live `tool.catalog` with a `plugin:` tag may be called from code programs even
though the static tool list does not name them. Automations decides which
programs may call them; Service Connections still checks every grant on each
call.

`catalog.json` is one real `tool.catalog` reply from Plexus's
`handle_tool_request`, after `handle_control_request` accepted the recorded
daemon `route.bind` stamp: a code program (`call_mode: codemode`, an ephemeral
run scope owned by `reserved:prefrontal`) asks for preset `head` with
`params.tools` naming the static `web_search` tool and the synthetic plugin tag
`plugin:zeta/v1`. The plugin `@cortexkit/plugin-zeta` lists its tools from its
server (`tools: "from_server"`), so `zeta_*` appear only in the live catalog,
each with `modes: ["codemode"]` and `capabilities: ["plugin:zeta/v1"]`. The
`web_search` entry is the same as before any plugin was installed. The test
uses an in-memory store and a mock vendor transport; every name is invented.

The test is
`facade::plugin_tests::codemode::dynamic_catalog_lists_server_tools_for_code_programs`.

## Preset-less reads on a code program's route

Automations admits a plugin tool in a program only if the program's own
route lists it. It reads the catalog there with no preset: `tool.catalog`
with `{"params":{}}` on a route that principal `reserved:basal` opened for
the run (`call_mode: codemode`, a run-stamped scope owned by
`reserved:prefrontal` with the run's `agent_id`, no flow, not federated).
On that route Plexus answers with the tools the program may call:
`web_search` and `github_code_search` as preset `head` serves them, then
every advertised plugin tool whose plugin the stamped Fonso may use now,
by the same Fonso plugin grant each call checks before dispatch. The reply
keeps `presets`, sets the `call_key` capability and carries no capability
guides. Listing grants nothing: every call still checks both the Fonso's
plugin grant and the module grant of the principal that carries it.

- `discovery-granted.json`: Fonso `agent-a` holds the `@cortexkit/plugin-zeta`
  grant, so the reply lists the two search tools and the `zeta_*` tools.
- `discovery-ungranted.json`: Fonso `agent-not-picked` has no grant, so the
  reply lists only the two search tools.

The same request on any other route (unscoped, flow, Prefrontal's own
routes, federated, Chat Views) keeps its earlier answer. The test is
`facade::plugin_tests::codemode::code_program_discovery_lists_the_fonsos_granted_plugin_tools`;
`discovery_on_other_routes_lists_no_tools` pins the unchanged answer.

## Regenerating

Regenerate with
`PLEXUS_REGENERATE_PLUGIN_ACCESS_FIXTURES=1 cargo test --locked -p plexus-module --features plexus-module/test-support --lib -- dynamic_catalog_lists_server_tools_for_code_programs code_program_discovery_lists_the_fonsos_granted_plugin_tools`,
then run `shasum -a 256 *.json > SHA256SUMS` in this directory.
