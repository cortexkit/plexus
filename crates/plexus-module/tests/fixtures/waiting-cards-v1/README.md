# Cards that wait for a day, v1

What Plexus sends to Approvals (Cingulate) when a program of the Fonso Cedar asks, ends without the
answer, and the next program asks the same. Each file has the request and `session`, the scope of
the route on which it was sent; `null` is Plexus's own route. The stand-in for Approvals declares
`consent-own-cards/v1` and `consent-take-over/v1`.

| File | What happens |
|---|---|
| `filing.json` | The first program's card. It waits for 24 hours. |
| `detach.json` | That program is over: nobody waits any more, but the card stays. |
| `refiling.json` | The next program asks the same, with the same `dedup_key`, on its own route. |

What a reader can rely on:

- `dedup_key` names the Fonso's call: the module that asks, the Fonso, the connection, the action
  and the arguments. It is the same from every chat and program of this Fonso.
- A filing for an open question sends the time that is left, not a new day.
- `session_ended: true` is sent only for a program that is over, and only while Approvals declares
  `consent-take-over/v1`. A chat that goes on never sends it.
- Without `consent-own-cards/v1` a program's card waits five minutes, as before.

`requester_ref` is replaced, and so is `expires_in_ms`: `86400000` for the first filing and
`86100000` for the second.

Record with:

```sh
PLEXUS_REGENERATE_PLUGIN_ACCESS_FIXTURES=1 cargo test --locked -p plexus-module --features plexus-module/test-support --lib held_calls::a_waiting_card_is_recorded_for_approvals
```

Then run `shasum -a 256 *.json > SHA256SUMS` in this folder.
