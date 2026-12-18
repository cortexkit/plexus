# Removing a "Don't allow" rule: device check samples, v1 (next)

These samples use the serving Approvals (Cingulate) handler with a fake daemon
and a fake Service Connections holder (`plexus`) that declares
`permissions/v1` and `grant-revoke/v1`. The daemon records the exact
`operator.confirm` request Approvals sends and answers it as each case
scripts. All ids, labels, fingerprints and domains are invented. Each case
starts from a fresh store, so its first published event is `rvk_1`.

The contract is in
[permissions/v1](../../docs/contracts/permissions-v1.md#removing-a-denial-needs-the-device-check-next)
and [grant-revoke/v1](../../docs/contracts/grant-revoke-v1.md#device-check-for-denials-next).
Approvals declares `deny-revoke-check/v1` when it sends `check: "device"`.

`provider.rows` in `cases.json` is the holder's listing used by every case:

| Row | Effect | Confirmation when revoked |
| --- | --- | --- |
| `plxr_allow` | none (an allow) | `operation: "permissions.revoke"`, the declared confirmation, as before |
| `plxr_deny` | `deny` | `operation: "permissions.unblock"`, the device check |
| `plxr_hold` | `hold_for_review`, unknown to readers | `operation: "permissions.unblock"`, the device check |

`permissions.unblock` is not in Approvals' `confirm_operations`, so the daemon
never confirms it without asking the person.

## Routes

| Route name | Stamp | Where the daemon asks for the device check |
| --- | --- | --- |
| `phone` | `reserved:callosum`, harness `fed-phone:<fingerprint>`, production phone build | Face ID, Touch ID or the passcode on that phone |
| `paired-desktop` | `reserved:callosum`, harness `fed-app:<fingerprint>` | The paired Alfonso Desktop's system check, through Connected Devices |
| `local-desktop` | `direct`, verified local `alfonso-desktop` app | The local prompt (Touch ID or the password) |
| `ck` | `direct`, no app | The local prompt. A daemon that refuses dangerous terminal requests refuses before any prompt |

A development phone build's `fed-phone:` route is not a device route and gets
no presence path for this check. The fake daemon only scripts the answer, so
every route records the same request shape; where the check runs is the
daemon's part.

## Cases

Each case records `route`, `request`, `operator_confirm` (the control request
body sent to the daemon), `daemon_answer`, `provider_calls` (every call
Approvals made to the holder), `published` (every `grant-revoke/v1` event) and
`reply`.

| Case | What it shows |
| --- | --- |
| `revoke-allow-<route>` | An allow keeps the declared `permissions.revoke` confirmation and its event has no `check`. |
| `revoke-deny-<route>` | A denial gets the device check with a summary naming the module and the row; its event carries `check: "device"`. |
| `revoke-unknown-effect-<route>` | A row with an unknown `effect` is treated like a denial. |
| `revoke-deny-check-declined` | The person declined: `operator_confirmation_declined`; only the read reached the holder and nothing was published. |
| `revoke-deny-check-failed` | The check couldn't complete (`operator_presence_unavailable`): the same refusal and nothing sent. Apps say "Not removed. The device check didn't complete." |
| `revoke-inventory-read-failed` | The holder's listing couldn't be read: the device check is asked first, then the revoke is queued as before and answers `pending`; the event carries `check: "device"`. |
| `targets-allow-and-deny` | One device check covers a batch with an allow and a denial; only the denial's event carries `check`. |
| `targets-long-labels-shortened` | Long row labels are shortened evenly with `…` so the summary stays within 200 characters. |
| `targets-too-long-counted` | When even short labels don't fit, the summary counts the rows and names their modules. |
| `all-computers-unchecked-revoke-pending` | An older Approvals queued a removal of a denial on all computers without `check`, and it is still pending. A removal on all computers that passes the device check sends the same `rvk_older` again, now with `check: "device"`; the kept row still names it. |
| `all-computers-after-check-required` | The guard already answered that unchecked removal `check_required`. A removal on all computers that passes the device check publishes a new revoke with `check: "device"`, and the kept row now names it. |
| `guard-confirms-check-required` | A revoke of the denial queued by an older Approvals, without `check`. The guard keeps the denial and confirms `check_required`. The inventory before the request, while `revoke_pending` shows, and after the confirmation: the same `plxr_deny` row with `revoke_pending` cleared, and a `version` equal to the one before the request. |

Allow about 300 seconds for a revoke reply: Approvals waits up to 290 seconds
for the device check.

Regenerate `cases.json` and `SHA256SUMS` from the repository root:

```sh
cargo run -q -p cingulate-vectors --example generate_permissions_deny_revoke_vectors --locked
```

Append `-- --check` to compare with the committed files without writing.
