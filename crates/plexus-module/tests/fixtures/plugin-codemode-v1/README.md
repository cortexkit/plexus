# Plugin tools in code programs

These are JSON frame bodies from Plexus's `handle_tool_request` and
`facade_tool_reply`, after `handle_control_request` accepted the illustrated
daemon `route.bind` stamp. The handler revision is
`5ef3260abdea8b42a244ffa5226567d5266d3685`. The test uses an in-memory store and
a mock vendor transport. The reservation ID is fixed by the existing test-only
reply helper.

Each sample records the route's principal, scope stamp and call mode beside the
request and reply. `catalog.json` uses preset `head` with two granted plugin tags
in `params.tools`. It includes reviewed and server-listed tools, their `codemode`
declaration, and server description normalization, truncation and fallbacks.
`read.json` is a completed call from a Fonso with the plugin turned on;
`classic.json` is the same named call outside a code program; `unpicked.json`
uses a code program stamped for a Fonso without the grant.

Regenerate with `PLEXUS_REGENERATE_PLUGIN_ACCESS_FIXTURES=1 cargo test --locked
-p plexus-module facade::plugin_tests::codemode::recorded_plugin_read_uses_the_stamped_fonso`.
Then run `shasum -a 256 *.json > SHA256SUMS` in this directory.
