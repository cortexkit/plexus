# Service Connections: removing a "Don't allow" rule, v1

These are Service Connections' (`plexus`) own samples for Verify it's you
before a standing denial is removed. Approvals' samples are vendored beside
them in `../permissions-deny-revoke-v1/`. Every id, label, address and domain
is invented.

The contract is Cingulate's permissions/v1, "Removing a denial needs the device
check", and grant-revoke/v1, "Device check for denials".

## Rows

| Id | Row |
| --- | --- |
| `plxr_allow` | A generic rule: agent `agent-alf` may send mail to `anyone.example.test` (an allow). |
| `plxr_deny` | A generic "Don't allow" rule: `agent-alf` may not send mail to `example.test` (`effect: "deny"`). |
| `plxe_block` | A Gmail Block rule for `agent-alf` to `example.test` (`effect: "deny"` on the list). |
| `plxf_deny` | A paired computer's standing denial of web search (`effect: "deny"`). |

Every row has `granted_at_ms` 1000000. The fleet names no agent here, so the
holder label is the listing's fallback.

## Direct revoke cases

A direct `permissions.revoke` (the local operator's `direct` route, such as the
Desktop's Rules dialog). Each case records `request`, the `operator.confirm`
request body the daemon received (`operator_confirm`), the fake daemon's
answer (`daemon_answer`), the reply frame type (`reply_frame_type`), the reply
frame body byte for byte as the caller receives it (`reply_body`), and whether
the row is still live afterwards.

| Case | What it shows |
| --- | --- |
| `direct-revoke-deny-checked` | A denial asks with `operation: "permissions.unblock"`, which is not in the manifest's `confirm_operations`, so the daemon always asks the person. The summary names the row as `permissions.list` shows it. Confirmed: `revoked`. |
| `direct-revoke-deny-declined` | The person declined: refused, nothing removed or journaled. |
| `direct-revoke-deny-check-unavailable` | The check could not complete (the daemon answered `operator_presence_unavailable`): the same refusal as a decline. |
| `direct-revoke-email-block` | A Gmail Block row gets the same Verify it's you step. |
| `direct-revoke-federated-deny` | A paired computer's denial gets the same Verify it's you step. |
| `direct-revoke-allow` | An allow keeps the declared `permissions.revoke` confirmation, which the daemon may answer silently for the trusted Desktop: no Verify it's you step. |
| `approvals-revoke-deny` | A revoke from Approvals (`reserved:cingulate`) was already checked there: no `operator.confirm`, `revoked`. |

### Refusal wire shape

A declined or unavailable check is not a frame-level error. The reply is a
`Response` frame whose body is the management error envelope, not an object
inside `result`:

```json
{"error":{"code":"operator_confirmation_declined","message":"<daemon code>: <daemon message>"}}
```

`message` carries the daemon's refusal code and message for logs; callers
branch on `error.code` only. `reply_body` in `cases.json` is the exact body for
both cases.

## Event cases

`grant-revoke/v1` events applied by the module's durable revoke reader. Each
case records the `event`, the `grant_revoke_applied` confirmation body without
`applied_at_ms` (the guard's own clock), and the `permissions.list` rows before
and after (left `null` for the federated row, whose listing needs the paired
computer's liveness).

| Case | What it shows |
| --- | --- |
| `event-deny-unchecked` | A denial without `check: "device"` stays: `check_required`, listed under the same id exactly as before, so it can be removed again. |
| `event-deny-checked` | With `check: "device"` the denial is removed: `revoked`. |
| `event-email-block-unchecked` | A Gmail Block row without the check: `check_required`. |
| `event-federated-deny-unchecked` | A paired computer's denial without the check: `check_required`. |
| `event-allow-unchecked` | An allow is applied as before, without the check: `revoked`. |

Service Connections does not declare `deny-revoke-check/v1`: Approvals
declares it, because Approvals sends the `check` member.

The test is
`permissions_tests::deny_revoke_tests::own_cases_check_denials_and_match_the_recorded_samples`.
Regenerate with
`PLEXUS_REGENERATE_DENY_REVOKE_SAMPLES=1 cargo test --locked -p plexus-module --features plexus-module/test-support --lib permissions_tests::deny_revoke_tests::own_cases`,
then run `shasum -a 256 cases.json > SHA256SUMS` in this directory.
