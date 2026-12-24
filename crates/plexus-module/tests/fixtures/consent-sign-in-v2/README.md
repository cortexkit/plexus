# A card whose button opens a Google or Slack sign-in again (0.77.0)

Gmail refused a call, because the saved Google sign-in lacks a permission. The
module that runs the service filed a card about it, recorded from the real
consent handler. Unlike the `mcp` form in `consent-sign-in-v1`, the button
(`sign_in`) names `provider: "google-workspace"` or `"slack"` and carries no
`resource`, because the vault already knows where that sign-in lives. Its `id` is
`oauth:<provider>` or `oauth:<provider>:<label>` and it has 1–64 scopes. The button
is no answer; both answers, "Not now" and "Don't ask again", are declines. The
[filing](../../docs/contracts/consent-requester-v2.md#sign-in-button-0740) and
[reading](../../docs/contracts/consent-phone-v2.md#sign-in-button-0740) rules are
in the contracts.

- `filed.json` records the Google filing with `id: "oauth:google-workspace"`, and
  the card in `consent.get`, `consent.list_pending` and `consent.watch_pending`
  for the local desktop, a paired phone and a paired desktop (`watch_item` is the
  watch's `changed` item for the filing, read on the phone). No app declares a
  client feature. `requester_get` is what the filing module reads.
- `slack-labelled.json` records the same for Slack with a label in its id,
  `oauth:slack:acme`.
- `change-in-place.json` records a second Google filing with the same `dedup_key`,
  which names one more scope. The reply has the same id. `watch_item` is what an
  open `consent.watch_pending` sent for it, and `apps_after` and
  `requester_get_after` are the reads after it.
- `closed-access-added.json` records `consent.withdraw` with
  `reason: "access_added"`: the reply, the watch item, and the settled card for
  each app and for the requester.
- `refusals.json` records one refusal of each kind with the filing that caused
  it: `resource` on a Google or Slack button (or missing on `mcp`), an id of
  another provider or a malformed id, 65 scopes on Google or Slack (and 513 on
  `mcp`), and the rules every `sign_in` card follows. `route` says who filed:
  `requester` is the module's own route, `requester_on_agent_scope` and
  `requester_on_paired_computer_scope` are the same module on a route with a
  scope, and `direct` is an unverified local process. The two `withdraw_` cases
  record a refused reason.

All names, addresses and ids are invented. To regenerate the files and
`SHA256SUMS`, run:

```sh
cargo run -p cingulate-vectors --example generate_consent_sign_in_v2_vectors --locked
```

Append `-- --check` to compare without writing.
