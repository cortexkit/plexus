# "Always allow" on a page, for all of a person's computers

Recorded from Plexus's own handlers, for the people who write the apps. A person adds an "Always
allow" for one tool on a plugin's page, and signs it once for all of
their computers. `rules.prepare` draws up what they sign and stores nothing. `rules.add` takes it
back signed. The form follows `plugin_access.prepare` and `plugin_access.grant`; the
folder `../shared-permissions-writing-v1` has samples of those.

**Plexus takes signatures since 0.1.21.** Before that, `rules.prepare` always answers with an empty
`records`, and `container_b64url` is an unknown field of `rules.add`.

Each file holds `{request, reply}`.

| File | What happens |
| --- | --- |
| `prepare-tool.json` | Cedar may use one tool |
| `prepare-stays-here.json` | The person has other computers, but this kind of rule counts on one only |
| `prepare-stays-here-until.json` | A removal keeps this rule on one computer until `from_ms` |
| `prepare-only-this-computer.json` | No other computer is known, so nothing has to be said about computers |
| `add-tool.json` | The signed permission for the tool counts at once |
| `add-tool-again.json` | The same container once more, because the first answer got lost |
| `add-tool-other-record.json` | A second record of the same permission, for example from another phone. `rule_id` then names the first one: with several records of one permission the pages list the one with the smallest id. So don't compare the id with the record that you sent; `outcome` and `shared` say that it was taken |
| `add-tool-taken-away.json` | The same container after the person took the permission away: it doesn't come back |
| `permissions-list.json` | The Permissions page while it counts. `rule_id` in the reply of `rules.add` is the `id` of its row |
| `add-grant-changed.json` | The service changed the tool after `rules.prepare` |
| `add-stopped-by-deny.json` | A "Don't allow" arrived after `rules.prepare` |

## What an app does, in this order

1. **Prepare.** Call `rules.prepare` with exactly the parameters of `rules.add` with
   `effect: "allow"`. It refuses what `rules.add` would refuse before its check, with the same codes
   and details. `unknown_method` means an older Service Connections: go on with step 5.
2. **Show** `lines`, and the computers in `computers`. For one with `name_source: "unknown"`, say
   "another computer".
3. **Sign** the one record as `signing` says, and call `rules.add` with the same parameters and
   `container_b64url`. `tap` is the key that signs after a tap: the person's setting takes one for
   everyday permissions, and one tool is such a permission. `check` is "Verify it's you", which is
   also taken where a tap is enough. Nothing is asked a second time.
4. **Publish** the container with `fleet.record_publish`, with `subject_names` if `publish_accepts`
   lists them. Do it for `unchanged`, too: the answer that got lost came before the publishing.
5. **Without a record,** call `rules.add` as before, without a container. Service Connections then
   asks for "Verify it's you", and the rule counts on this computer. With `reason: "stays_here"`, say
   beside the button that it counts on this computer only. With `this_computer_only`, say nothing.
   If `from_ms` is present, say “Counts on this computer only. From <time> you can allow it on all your computers.” Nothing changes by itself at that time: what was given before stays on this computer. Format the Unix milliseconds in the reader's time zone, rounding up to the next full minute and including the day when it isn't today.

**The reply of `rules.add`** has the form that it always had: `outcome`, `rule_id` and
`shared: true`. The outcome is `added`, or `unchanged` if this permission already counted.

**Refusals** are error frames like those of every operation of the app, so `reply` holds `code`,
`message` and sometimes `detail`:

| Code | What the app does |
| --- | --- |
| `grant_changed` | Prepare again and show the new `lines` |
| `signer_unknown`, `resync_pending`, `state_full` | `detail.retryable` is `true`: send the same again later |
| `invalid_request` with `detail.field: "container_b64url"` | The container isn't exactly this permission, for this computer and its group. `detail.reason` says more |
| `stopped_by_deny` | As without a container: a "Don't allow" is in force |

Nothing is kept of a refused container.

`names` has the Fonso's name if it's known. A member without a known name is missing.

The records are really signed, with the made-up keys in
`../fleet-guard-replies-v1/keybook.json`. All names, ids and
addresses are invented, and the clock stood at `1800000000000`.

A test compares the files byte for byte and checks `SHA256SUMS`. To write them again on purpose:

```sh
PLEXUS_REGENERATE_RULES_PREPARE=1 cargo test --locked -p plexus-module --features plexus-module/test-support --lib -- rules_prepare_samples_are_recorded
```
