# Held calls of code programs, v1

What Automations (Basal) sees when a program of the Fonso Cedar calls a plugin's tool that needs
the person's yes. JSON frame bodies from Plexus's own request handling, after the daemon's bind
stamp in `route`, with an in-memory store, a mock service and a stand-in for Approvals. They follow
`tool-provider/v1`, sections 4.1, 5 and 7 (`cortexkit-role-tool-provider`).

Service Connections holds calls from 0.1.2 on (`HOLDS_PROGRAM_CALLS` in `late_calls.rs`) and says so
with the capability `late_results` in the tool list of a program's route and with the operations
`late_results` and `late_results.ack` in `role.describe`.

| File | What happens |
|---|---|
| `hold.json` | The first reply. The program goes on waiting. |
| `yes.json` | The person said yes, and Plexus made the call. `result` has the bytes of a direct reply. |
| `no.json` | The person said no. Nothing was sent. |
| `expiry.json` | Nobody answered within a day. Nothing was sent. |
| `withdrawal-before-the-claim.json` | The program took its call back in time: it never runs. |
| `withdrawal-after-a-stop.json` | The person stopped the program. The answer is the same, and the card closes. |
| `withdrawal-after-the-claim.json` | It came too late: the call has started, with its outcome. |
| `acknowledgement.json` | The entries up to the cursor are deleted. |

What a reader can rely on:

- A hold comes only on a program's own route that declares `tool-result/v1` and `held-reply/v1`,
  and only for a call with a `call_key`.
- Each held call that wasn't withdrawn gets exactly one entry. `event_id` is
  `held:<carrier>:<call_key>` and never changes, also not over a restart.
- `not_started` names why in `reason`: `denied`, `expired`, `withdrawn` or `scope_ended`.
  `detail.consent` repeats it, except for `outdated` beside `withdrawn`: the card's "Always allow"
  was out of date, the person hasn't decided, and the same call with a new key asks again.
- `result` with `reduced: true` and an `outcome` means that Plexus sent the call, or can't rule it
  out, and lost the reply. It is never sent again.
- After `withdrawn` the card stays open for the Fonso. A later yes sends nothing by itself. With
  `reason: "person_stopped"` (from 0.1.24 on) the card closes, unless another program of the Fonso
  waits for it, and a yes that nobody has used counts no more. The answer never depends on the
  reason, and a word that Plexus doesn't know changes nothing.
- Every entry is announced as `late_result_ready` v1 with the reader `basal`. A lost notice loses
  no entry.

`settled_at` and `provider_incarnation` differ from run to run and are replaced.

Record with:

```sh
PLEXUS_REGENERATE_PLUGIN_ACCESS_FIXTURES=1 cargo test --locked -p plexus-module --features plexus-module/test-support --lib held_calls::held_calls_are_recorded_for_automations
```

Then run `shasum -a 256 *.json > SHA256SUMS` in this folder.
