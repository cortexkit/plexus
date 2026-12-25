# A "Don't allow" that is said here and counts on all computers

Recorded from Plexus's own handlers, for the people who write the apps, Approvals and Connected
Devices. `shared-dont-allow-v1` shows one that was said on another computer.

| File | What it shows |
| --- | --- |
| `rules-add-tool.json` | "No Fonso may use this tool", said in the app: `{request, reply}` |
| `fleet-deny-sign.json` | `calls`: what Plexus then sends to Connected Devices, one call for each "Don't allow". The second one was here before: "Cedar may not email this address" |
| `permissions-list.json` | The Permissions page afterwards: `{request, reply}` |

**`rules.add` for a tool** answers `shared: true` when the "Don't allow" counts on all computers.
`rule_id` is then the id of its row in `policies.list` and `permissions.list`. `outcome` is
`unchanged` when a shared one said the same already; `rule_id` names that one. Without `shared`,
it counts on this computer only, and everything is as before. That happens while Approvals or
Connected Devices can't do their part, without a group, while this computer catches up with its
group, and for what a shared record can't say: something on a connection that isn't a plugin from
the catalog, a tool together with a website, or an address that isn't plain, such as one with
letters outside ASCII before the `@`.

**A "Don't allow" for email** can't be added in the app. One that is here already is shared like the
others. Its row in `permissions.list` has `fleet`, and no `email_scope`: it's about every account
of the plugin.

**It counts on this computer at once,** before anybody has signed it. `permissions.record`
answers `not_found` until Connected Devices has delivered the signed record, so nobody can take
it back in the first moments.

**A rule of this computer can turn into a shared one later,** for example when the second computer
comes. Its `plxr_` or `plxe_` row goes, and the shared row takes its place. When this computer
leaves the group, the row is there again under its old id. So don't keep ids: read the list again.
`permissions.revoke` and the `grant_revoke` event with the old id answer `lift_required` while the
shared one counts.

**The call to Connected Devices** is `callosum.fleet_deny_sign`. `record` and `payload_b64url` are
exactly what the vault signs. Connected Devices answers `{"queued": true, "record_id": "…"}`; its
own samples have that reply and the refusals. Plexus repeats the call until it's taken, except
after `fed_bad_request` with `deny_not_requested` or `deny_not_addressed` in `detail.reason`.

All names, ids and addresses are invented, and the clock stood at `1800000000000`.

A test compares the files byte for byte and checks `SHA256SUMS`. To write them again on purpose:

```sh
PLEXUS_REGENERATE_SHARED_DONT_ALLOW_WRITING=1 cargo test --locked -p plexus-module --features plexus-module/test-support --lib -- shared_dont_allow_writing_samples_are_recorded
```
