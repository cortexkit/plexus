# An "Always allow" that counts on several computers

Recorded from Plexus's own handlers, for the people who write the apps and Approvals. A person
signed that Cedar may use one tool of a plugin without asking, and may send email from one account
to one address without asking.

The files about the pages hold `{request, reply}`, those about cards `{request}`.

| File | What it shows |
| --- | --- |
| `card-tool.json`, `card-email.json` | A card as Plexus files it when the person can sign. The lasting choice has `grant` and `local_label` |
| `card-tool-this-computer.json`, `card-email-this-computer.json` | The same cards when it can't be signed, here because Approvals doesn't declare `option-grant/v1`. The label says "on this computer" |
| `answer-signed.json` | What Approvals answers when the person took the choice and their device signed it, and what follows: the call was sent, the next one ran without a card, and the page has the permission |
| `permissions-list.json` | The Permissions page with both |
| `permissions-list-catching-up.json` | The page after a restore, while this computer is catching up: access to a plugin, a tool and an address, each with `problem`, and a "Don't allow" without it |
| `policies-list.json` | The rules on the plugin's page. The one for the tool is there with `shared: true`; permissions for email aren't rules of this list, whether shared or not |
| `permissions-record.json` | The signed record behind a shared row, for Approvals only. `subject_names` names the account together with its plugin |
| `permissions-revoke-here.json` | Taking it away on this computer. For all computers, Approvals sends the `grant_revoke` event with `fleet`, as for access to a plugin |

**What is signed:** one row for each permission, and one Fonso as its holder.

| | Subject | Action | Label | Resource |
| --- | --- | --- | --- | --- |
| A tool | `package`, the plugin | `tool.unasked:<tool>` | `Always use <tool>` | none |
| Email | `connection`, `<package>:<address in lower case>` | `email.send_unasked` | `Always send email` | `email`, `exact:…`, `domain:…` or `anyone` |

**In `permissions.list`** such a row has `fleet` with `grant_id`, `record_digest`, `row_key` and
`computers`, like a shared access to a plugin. Its `id` is `fleet-allow:<grant_id>:<16 hex>`, because
access to a plugin and each of its tools have the same `row_key`. If two records give the same
permission, there's one row, which names the smaller `grant_id`. `granted_at_ms` is when the person
signed. The other members are those of a rule of this computer of the same kind, with one difference:
a shared permission for email has no `email_scope`. `scope_label` names the account and the address.

**`problem`** is on a row that doesn't count yet, because this computer is still catching up with the
person's other computers, for example after a restore: `reason` is `catching_up`, and `text` is a
sentence for the person. The row is otherwise the same, with the same `id`, and it can be removed and
its record read. Once the permission counts again, `problem` is gone; the digest of
`connections.overview` moves both times. Shared access to a plugin has `problem` in the same way. A
"Don't allow" never has it, because it counts all the while. `policies.list` and the `plugin_access`
operations leave such a permission out.

Otherwise a row is there only while it counts here. When the service changes a tool, the Fonso asks again at
once and the row goes. It comes back if the service takes the change back.

**`stopped_by`** works as for any other permission: a "Don't allow" leaves nothing of it.

**On a card,** the record is made once for a call. A card that is filed again for the same call keeps
it. Plexus goes by the content of the container that comes back, never by the id that it filed last.
Without a container the choice is a rule of this computer. One about anything else than the choice
allows this one call and leaves nothing behind. One that can't be checked yet waits; the call runs
all the same. A "Don't allow" that arrived meanwhile refuses the call.

- **A tool** gets a record whatever `consent.card_check` answers. Approvals tells the app whether a
  tap is enough to sign it. An email address always needs "Verify it's you", and its choice has
  `require_presence`.
- **No record** for a tool that the person calls destructive, for a server that they added, for a
  connection made by hand, and while this computer catches up with the others.
- **Only this computer:** without a second one that is paired, the card says nothing about computers
  and has no record.
- `requester_ref`, `dedup_key` and `expires_in_ms` differ each time and are replaced here.

The records are really signed, with the made-up keys of `fleet-guard-replies-v1`. All names, ids and
addresses are invented, and the clock stood at `1800000000000`.

A test compares the files byte for byte and checks `SHA256SUMS`. To write them again on purpose:

```sh
PLEXUS_REGENERATE_SHARED_ALWAYS_ALLOW=1 cargo test --locked -p plexus-module --features plexus-module/test-support --lib -- shared_always_allow_samples_are_recorded
```
