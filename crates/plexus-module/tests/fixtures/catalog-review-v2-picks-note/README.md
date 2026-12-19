# Pick section note samples

`plugin-update-picks-note-consumer.json` and `plugin-update-picks-note.json`
were copied byte for byte from the Agents and Projects (`cortexkit/entorhinal`)
export of `catalog-review-v2`.

- Upstream commit: `12911778` (before its tag).
- Upstream tag: pending.
- Upstream folder `SHA256SUMS` SHA-256:
  `eb56fdb23b9c46be1f3b66d121bc72efe6dba6e9cdf0665b02e5ec146b717988`.

`SHA256SUMS` here holds the upstream lines for these two files. Verify them
with `shasum -a 256 -c SHA256SUMS` from this directory.

Both record a Linear 1.0.0 to 1.1.0 update that Agents and Projects treats as
keeping existing access: 1.1.0 drops `update_issue_status`, a write action
recorded as not asking first.
`plugin-update-picks-note-consumer.json` holds the `catalog_consumer.check`
exchange with Service Connections. `request_bytes` is the exact request Agents
and Projects sends, with `accepts: ["picks.note"]` and the installed 1.0.0
package under `replaces`. `reply_bytes` is the reply it expects from a build
that sends a pick section `note`. `plugin-update-picks-note.json` is Agents and
Projects' own prepare and apply flow for that update; no test here reads it.

The recorded `update` fact (`keeps_access: true`, with the removed write
action at `ask_first: false`) follows an older Plexus rule, under which a
write action did not ask first unless it said so. Plexus now treats that
action as asking first, so removing it ends access, and for that exact update
Plexus sends the revoking pick section without a note.

The package archives behind the request's digests are not published, so
`src/catalog_consumer/activation/tests/access.rs` replays the request with
its four digests pointed at signed test copies of the same two versions,
whose 1.1.0 keeps the connector unchanged and so keeps access. Every other
member is replayed as recorded. The test checks that the `card_picks` bytes
and `picks_digest` match the recording exactly; it does not compare the
update facts. `src/catalog_consumer/tests/replaces_v1.rs` runs the recorded
request unchanged through the request decoder and check handler.
