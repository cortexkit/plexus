# Pick section note sample

`plugin-update-picks-note-consumer.json` was copied byte for byte from the
Agents and Projects (`cortexkit/entorhinal`) export of `catalog-review-v2`.

- Upstream commit: `94b9e331f45e0b8523b467c7e98b505f335474b8` (before its tag).
- Upstream tag: pending.
- Upstream folder `SHA256SUMS` SHA-256:
  `8421f6855ffd4fae37823515e938e6dc5f3d1e76533c9d9bf7470c486147032d`.

`SHA256SUMS` here holds the upstream line for this one file. Verify it with
`shasum -a 256 -c SHA256SUMS` from this directory.

The sample holds one `catalog_consumer.check` exchange. `request_bytes` is the
exact request Agents and Projects sends, with
`accepts: ["picks.note"]`. `reply_bytes` was edited by hand upstream: it is not
a Service Connections recording, and it is not what Service Connections sends
for that request. The request updates Linear from 1.0.0, which has no
connector, to 2.0.0, which adds one. Service Connections keeps no install
record for a plugin without a connector, so there is no access to keep. It
sends the first-install label `Which Fonsos may use Linear?` with no note. The
request's package archives are not part of the export either.

The tests therefore use the sample in two places:

- `src/catalog_consumer/tests/replaces_v1.rs` runs its request through the
  request decoder and check handler.
- `src/catalog_consumer/activation/tests/access.rs` checks that a preserving
  update of a plugin titled Linear, with Ada as the one Fonso offered, produces
  the recorded `card_picks` bytes and `picks_digest` exactly.
