# Plugin access v1

`check.json` and `review-refusals.json` pin catalog consumer check replies.
`activation.json` records the card status inputs and resulting access events.
The fleet entries use the checked-in [Entorhinal fleet identity reply][fleet].
The activation suite consumes the [tagged install review replies][review] and
uses synthetic variants for cases the tagged samples do not cover.

To regenerate these three files, run
`PLEXUS_REGENERATE_PLUGIN_ACCESS_FIXTURES=1 cargo test --locked -p plexus-module --features plexus-module/test-support catalog_consumer::activation::tests::access::`.

`tools-catalog.json` pins a head catalog with REST and remote MCP tools.
`tools-retired-tag-catalog.json` shows that selecting a removed plugin's tag
alongside `web_search` still returns the search tool. The other `tools-*.json`
files pin the corresponding facade refusals.

The Classic call examples predate [plugin tools in code programs](../plugin-codemode-v1/).
The facade suite still checks the unchanged unknown, retired and connector-home
refusals.

`list.json` pins the list replies: no installs, two installs with one granted,
a Direct revoke of that grant, and the refusal for a list that names a package.
Each row has the plugin's `title`, the name for people from its package. An
install from before packages had one leaves `title` and `tag` out.
`list-mail-limit.json` shows Gmail's row for a Fonso that a person limited to assigned mail:
`limited` stands beside `state`, which stays the Fonso's ordinary permission. The service that
assigned mail comes from is switched off in every version up to 0.1.23, so no row has it yet.

`list-two-grants.json` pins two grants for one Fonso and plugin collapsing to
one `permission_id` that `permissions.revoke` uses to remove both grants. The
plugin stays listed with `state: "none"` and no `permission_id` after the revoke.
A list row has a `permission_id` only when there is a matching Permissions row.
When that row shows a permission that the person signed for several computers, the
list row also has its `fleet`, as recorded in
[`shared-permissions-writing-v1`](../shared-permissions-writing-v1/).
`list-partial-grant.json` shows a legacy time-limited grant: the plugin has
`state: "none"` and a `permission_id`. Current plugin grant operations never
mint this shape. It can only remain from older grants. Governance's
[`check_plugin_pair`](../../../../plexus-core/src/governance/gates.rs)
refuses every invoke on that pair, even for an action the grant names. The id
is a removal handle, not evidence that the plugin can be used.

`switch.json` pins the grant, get and revoke replies and a version 1
`plugin_access_changed` event with its filter headers. The event body carries
the install's stored `title` and `summary` beside `state`; either member is left
out when the install has none stored. `switch-*.json` pins
refusals and the admin revoke reply. `migration.json` pins the legacy permissions
row before and after capability metadata backfill, and its revoke reply.

`notice-publish.json` captures the declared v1 event on the event stream, not
a live subject: `ck.<acct>.event.plexus.plugin_access_changed.v1`.

`grant-instances.json` captures replies and broker publications for a grant,
a reread, a revoke, and a regrant, then a shared module grant revoke and
restoration. A granted `plugin_access.get` reply names the current pair of
live grant rows with `grant_instance`; an off reply omits it. Notices with
`cause: "granted"` name the new instance and notices with `cause: "revoked"`
name the withdrawn one. `offer-change-publish.json` captures an upgrade's
offer notice with `cause: "tools_changed"` and the live instance. Older
notices lack both members. An authority-preserving upgrade changes the
instance without its own grant notice, so compare a notice with
`plugin_access.get` and treat a different instance as stale. Instances are
for equality comparison only, not request inputs or authority. The switch
samples use placeholders for instances minted from random request IDs.

To recapture the publications, run `PLEXUS_REGENERATE_PLUGIN_ACCESS_FIXTURES=1 cargo test --locked -p plexus-module --features plexus-module/test-support --lib plugin_access_grant_instances_match_captured_publications`
and `PLEXUS_REGENERATE_PLUGIN_ACCESS_FIXTURES=1 cargo test --locked -p plexus-module --features plexus-module/test-support --lib upgrade_offered_tools_publish_tools_changed_with_the_new_instance`.

`revoke-confirmation-refusals.json` pins the refusals for direct plugin and
Permissions revokes. The admin path keeps the earlier reply without causes.

`paired-grant.json` and `paired-revoke.json` record `plugin_access.grant` and
`plugin_access.revoke` after the person completes Verify it's you for each
operation from a paired desktop. The handler test uses the recorded `app` bind from
[`provider-route-binds-v1`](../provider-route-binds-v1/cases.json), with no
`peer_build` field. Only a phone grant requires `peer_build` to be `production`.
Phones still revoke through Cingulate's `permissions.revoke`.

To regenerate the list, switch and migration replies, run
`PLEXUS_REGENERATE_PLUGIN_ACCESS_FIXTURES=1 cargo test --locked -p plexus-module --features plexus-module/test-support --lib plugin_access::tests::`.
Refresh `SHA256SUMS` with `shasum -a 256 *.json entorhinal/*.json > SHA256SUMS`
in this directory after any regeneration. Do not edit the vendored samples.

[fleet]: ../../../../plexus-core/tests/fixtures/agent-identity-reads-v1/fleet-identity.json
[review]: entorhinal/PROVENANCE.md
