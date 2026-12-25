# Plugin update review samples: disclosing tool changes

These are complete `catalog_consumer.check` replies with `review: "compact/v2"`,
serialized as Agents and Projects passes them to readers (with `asks` removed).
The eight recordings come from the real handler; the test peer serves pinned
package bytes without contacting any connector server.

| Recording | Change |
| --- | --- |
| `email-send-added.json` | The Example Mail `send_message` tool gains `email_send`. |
| `email-send-and-input-limits-added.json` | The same tool gains `email_send` and `limited_inputs` together. |
| `blocked-state-changed.json` | `reply_message` is unavailable before the update and returns credentials after it. |
| `inputs-changed.json` | A fixed argument changes. The two sides are equal and `also_changed` is `["inputs"]`. |
| `scopes-widened.json` | The Gmail compose scope is added. There are no tool rows. |
| `same-provider-sign-in-changed.json` | Sign-in switches from OAuth to an API key on the same provider. |
| `email-tools-update.json` | The same Example Mail update as `plugin-review-v3.1/email-tools-update.json`; this recording supersedes that frozen reply, which did not disclose the changes. |
| `skills-only-update.json` | Neither version of Notes has a connector. There is an update with `keeps_access: true` and no rows. |

A `sign_in` row with equal sides means the way of signing in changed while the
provider stayed the same. Readers show it as a sign-in change.

The files prefixed `reader-only-` are derived from the recordings, not replies from
the handler:

- `reader-only-both-blocked-members.json` has both `unavailable` and
  `returns_credentials` on one side. The members are independent on the wire, so
  readers must handle both being true, even though package validation does not
  produce that combination today.
- `reader-only-refuse-unknown-reason.json` has an unrecognized `also_changed` value.
- `reader-only-refuse-equal-sides-without-reason.json` has equal sides and omits
  `also_changed`. Readers must block approval for this and the unknown-reason case.

Regenerate from the repository root:

```sh
PLEXUS_REGENERATE_PLUGIN_REVIEW_V3_2_REPLIES=1 cargo test --locked -p plexus-module --features plexus-module/test-support --lib catalog_consumer::tests::review_v3_2::recorded_update_replies_disclose_changes -- --exact
(cd crates/plexus-module/tests/fixtures/plugin-review-v3.2 && shasum -a 256 README.md *.json > SHA256SUMS)
```
