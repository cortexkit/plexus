# Unavailable actions in connection permissions

`unavailable-actions.json` records replies from the Plexus app handlers. `send`
and `navigate` are quarantined. `policies.list` keeps the per-action row for
`send` because it has an exact saved `allow`; `available: false` tells the app
that the action cannot run. `navigate` has no saved setting and only a deny
rule. Its per-action policy row is absent, but its rule still appears with
`available: false` and can be revoked. The active `inspect` and wildcard `*`
policy rows have no `available` field.

`policies.set` and `rules.add` refuse an `allow` for `send` with
`action_unavailable`, without sending `operator.confirm`. Setting `ask_first`
instead of the saved `allow` succeeds without a check. The next `policies.list`
omits `send`: a narrowed setting does not keep an unavailable policy row
visible. A live allow rule would keep it visible until revoked.

Only the generated deny rule ID is replaced with a fixed value. The remaining
reply fields come from the handlers unchanged. Regenerate on Linux with:

```sh
PLEXUS_REGENERATE_UNAVAILABLE_ACTION_FIXTURE=1 cargo test --locked -p plexus-module --lib connections_app_tests::app_ops::unavailable_action::unavailable_action_samples
```
