# Plugin tools in code programs

The call samples are JSON frame bodies from Plexus's `handle_tool_request`,
after `handle_control_request` accepted the illustrated daemon `route.bind`
stamp. The test uses an in-memory store and a mock vendor transport.

Each sample records the route's principal, scope stamp and call mode beside the
request and reply. `catalog.json` is the historical catalog before plugin
rows declared `result_format`; the [current catalog](../plugin-codemode-v2/)
includes that field. The historical catalog uses preset `head` with two
granted plugin tags in `params.tools`.
`read.json` is a completed call on behalf of an agent with the plugin turned on;
`unpicked.json` is refused because the agent named in the stamp has no grant.
Both use `reserved:basal` as the caller and `reserved:prefrontal` as the run
scope owner: Prefrontal publishes the scope, and Basal calls the tools directly.
`classic.json` records the same named call refused outside a code program.
All three call replies use `tool-result/v1` without declaring it on the bind.
`catalog.json` and `classic.json` still use Prefrontal as their caller.
The catalog digests include the built-in tools, so they also reflect the
rename to `github_code_search` even though the plugin tool list is unchanged.

Regenerate with `PLEXUS_REGENERATE_PLUGIN_ACCESS_FIXTURES=1 cargo test --locked
-p plexus-module --features plexus-module/test-support facade::plugin_tests::codemode::recorded_plugin_read_uses_the_stamped_fonso`.
Then run `shasum -a 256 *.json > SHA256SUMS` in this directory.
