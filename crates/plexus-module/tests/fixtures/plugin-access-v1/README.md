# Plugin access v1

`check.json` and `review-refusals.json` pin catalog consumer check replies.
`activation.json` records the card status inputs and resulting access events.
The fleet entries use the checked-in [Entorhinal fleet identity reply][fleet].
The activation suite consumes the [tagged install review replies][review] and
uses synthetic variants for cases the tagged samples do not cover.

To regenerate these three files, run
`PLEXUS_REGENERATE_PLUGIN_ACCESS_FIXTURES=1 cargo test --locked -p plexus-module catalog_consumer::activation::tests::access::`.

`tools-catalog.json` pins a head catalog with REST and remote MCP tools.
`tools-retired-tag-catalog.json` shows that selecting a removed plugin's tag
alongside `web_search` still returns the search tool. The other `tools-*.json`
files pin the corresponding facade refusals.

To regenerate the tool replies, run
`PLEXUS_REGENERATE_PLUGIN_ACCESS_FIXTURES=1 cargo test --locked -p plexus-module facade::plugin_tests::`.

`list.json` pins the list replies: no installs, two installs with one granted, a Direct revoke of that grant, and the refusal for a list that names a package.

`switch.json` pins the grant, get and revoke replies and a version 1
`plugin_access_changed` event with its filter headers. `switch-*.json` pins
refusals and the admin revoke reply. `migration.json` pins the legacy permissions
row before and after capability metadata backfill, and its revoke reply.

`revoke-confirmation-refusals.json` pins the same refusal bytes as grant
confirmation for direct plugin, Permissions, and admin grant revokes.

To regenerate the switch and migration replies, run
`PLEXUS_REGENERATE_PLUGIN_ACCESS_FIXTURES=1 cargo test --locked -p plexus-module --lib plugin_access::tests::`.
Refresh `SHA256SUMS` with `shasum -a 256 *.json entorhinal/*.json > SHA256SUMS`
in this directory after any regeneration. Do not edit the vendored samples.

[fleet]: ../../../../plexus-core/tests/fixtures/agent-identity-reads-v1/fleet-identity.json
[review]: entorhinal/PROVENANCE.md
