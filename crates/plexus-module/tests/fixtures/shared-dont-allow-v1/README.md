# A "Don't allow" that counts on several computers

Recorded from Plexus's own handlers, for the people who write the apps and Approvals. Another
computer made and signed these records. Plexus obeys them, shows them, and never takes them back.

Each file holds `{request, reply}`.

| File | What it shows |
| --- | --- |
| `permissions-list.json` | The Permissions page: two shared "Don't allow", a shared permission for Birch, and an "Always allow" for Cedar that has no effect |
| `permissions-list-older-approvals.json` | The same while Approvals doesn't announce `permissions-sign/v1`: no shared "Don't allow", and so no `stopped_by` either |
| `policies-list.json` | The rules on the plugin's page. The shared ones are always there |
| `rules-add-stopped.json` | "Always allow" for something that a shared "Don't allow" covers: refused before the person verifies |
| `permissions-record-deny.json`, `permissions-record-permission.json` | The signed record behind a shared row, for Approvals only |
| `permissions-record-not-found.json` | The same for a rule of this computer. An unknown row and a record that nobody could check yet get this answer, too |
| `permissions-revoke-lift-required.json` | Removing a shared "Don't allow" is refused. Show `message` as it is |

**In `permissions.list`** such a row has `effect: "deny"` and `fleet` with `deny_id`, `record_digest`,
`row_key` and `computers`, which is a list or `"fleet"`. There's one row for each row of the record.
A lift ends all rows of a record at once. `granted_at_ms` is when the person signed it; the member
is missing in the rare case that the record can't be read. The holder is `every_agent` with the
label "Every Fonso", or `agent`.

**In `policies.list`** such a rule has `shared: true`; the member is missing otherwise. The shared
ones come first. `holder` and `target` have the form of the other rules. `action` is the name of the tool,
`email.send` for everything that sends email, or `*` when the record names several actions or all.
`title` and `action_label` always say what is forbidden, and `scope_label` is the whole sentence.
`policies.list` was recorded without Agents and Projects, so it names Cedar by its id.

**`stopped_by`** holds the `id` of the row in the same list that leaves nothing of a permission. It's
missing when that row isn't in the list. The permission stays stored and works again after the lift.

**A refused call** names the "Don't allow" in the audit as `fleet-deny:<deny_id>`. `rules.add` gives
the same in `detail.rule_id`. The Fonso gets `target_denied`, as for any "Don't allow".

**To take one back,** the app asks Approvals to prepare the lift (`permissions.prepare`), and the
person verifies on one of their devices. `permissions.revoke` and the `grant_revoke` event answer
`lift_required`, whatever they name.

The records are really signed, with the made-up keys of `fleet-guard-replies-v1`. All names, ids
and addresses are invented, and the clock stood at `1800000000000`. The id `plxr_fixture` stands
for the random id of a rule.

A test compares the files byte for byte and checks `SHA256SUMS`. To write them again on purpose:

```sh
PLEXUS_REGENERATE_SHARED_DONT_ALLOW=1 cargo test --locked -p plexus-module --features plexus-module/test-support --lib -- shared_dont_allow_samples_are_recorded
```
