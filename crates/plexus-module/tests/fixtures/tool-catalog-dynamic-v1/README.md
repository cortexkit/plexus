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
Regenerate with
`PLEXUS_REGENERATE_PLUGIN_ACCESS_FIXTURES=1 cargo test --locked -p plexus-module --lib dynamic_catalog_lists_server_tools_for_code_programs`,
then run `shasum -a 256 catalog.json > SHA256SUMS` in this directory.
