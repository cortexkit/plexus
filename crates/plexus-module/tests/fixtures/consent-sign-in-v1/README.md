# A card whose button opens a service's sign-in again (0.74.0)

Cloudflare refused a call, because the saved sign-in lacks a permission. The
module that runs the service filed a card about it, recorded from the real
consent handler. Its button "Add access…" (`sign_in`) is no answer; both
answers, "Not now" and "Don't ask again", are declines. The
[filing](../../docs/contracts/consent-requester-v2.md#sign-in-button-0740) and
[reading](../../docs/contracts/consent-phone-v2.md#sign-in-button-0740) rules
are in the contracts.

- `filed.json` records the filing, and the card in `consent.get` and
  `consent.list_pending` for the local desktop, a paired phone and a paired
  desktop. No app declares a client feature. `requester_get` is what the
  filing module reads.
- `change-in-place.json` records a second filing with the same `dedup_key`,
  which names one more permission. The reply has the same id. `watch_item` is
  what an open `consent.watch_pending` sent for it, and `apps_after` and
  `requester_get_after` are the reads after it.
- `closed-access-added.json` records `consent.withdraw` with
  `reason: "access_added"`: the reply, the watch item, and the settled card for
  each app and for the requester. `closed-without-reason.json` records the same
  without a reason.
- `answered-not-now.json` and `answered-dont-ask.json` record each answer from
  the phone, and what the requester reads then.
- `refusals.json` records one refusal of each kind with the filing that caused
  it. `route` says who filed: `requester` is the module's own route,
  `requester_on_agent_scope` and `requester_on_paired_computer_scope` are the
  same module on a route with a scope, and `direct` is an unverified local
  process. The two `withdraw_` cases record a refused reason.

All names, addresses and ids are invented. To regenerate the files and
`SHA256SUMS`, run:

```sh
cargo run -p cingulate-vectors --example generate_consent_sign_in_vectors --locked
```

Append `-- --check` to compare without writing.
