# "Keep these permissions?" for plugins

Recorded from Plexus's own code, for Approvals and the people who write the apps. Somebody has
CortexKit on one computer and lets some Fonsos use plugins. When a second computer joins, those
permissions count on the first one only. One card asks about them, and one "Verify it's you" makes
them count on both.

**Plexus files no such card yet.** The switch in its code is off, together with everything else that
is signed for all computers. Only what is said below under "Moving to another group" holds already.

| File | What it holds |
| --- | --- |
| `card-three.json` | `request`: the card with three permissions. `lines`: what the apps show, one sentence for each |
| `answer-three.json` | The person's yes, as Plexus reads it: one container for each record, all with one signature |
| `list-before.json`, `list-after.json` | The Permissions page before the card and after the yes |
| `card-one.json`, `answer-one.json` | The same with one permission: a single record, and one container without `digests` |
| `card-after-one-ended.json` | The first card again, after the person took one permission away while it was open |
| `card-after-update.json` | The next card after a yes to a permission that a plugin update had changed meanwhile |
| `move-list-before.json`, `move-list-after.json` | The Permissions page before and after this computer moved directly to another group |
| `move-card.json` | The card that follows in the new group |

## The card

- An ordinary permission card (`kind: "grant"`) with `decision: "keep_existing"`, filed on Plexus's
  own route. So Approvals makes its words and always asks for "Verify it's you".
- `grant.records` with **one record for each permission,** at most 32. A card about a single
  permission has `record_b64url` and `payload_b64url` instead.
- What runs without asking says so: "Cedar may always use save_note with Mail.", "Birch may always
  send email with Mail (me@example.com) to anna@example.com."
- `subject_names` has the names of the plugins and accounts, if Approvals declares
  `grant-subject-names/v1`.
- Sorted by the Fonso's name, then by the plugin's, then by what: the plugin itself, its tools, email.
- `dedup_key` is the same for this computer and this group each time. When something on the card
  changes, it's filed again under that key with all that is left. A permission that stayed the
  same keeps its record.
- `expires_in_ms` is a day at most. A card that is filed again keeps the end of the one before.

**Approvals has to declare** `grant-payload-v2/v1`, `grant-card-alternatives/v1`,
`grant-card-batch/v1`, `consent-app-features/v1` and `consent-get-by-key/v1`. Every app in the reply of
`consent.app_features` has to know `grant-card` and `grant-card-batch`, and there has to be one.

**Plexus declares `signature-list/v1`,** because an app offers no approval of a card with several
permissions otherwise.

## What is asked, and when

- What counts on this computer only: a Fonso may use a plugin from the Catalog, may use one of its
  tools without asking, or may send email from one account to an address or a domain without asking.
- Not what no record can say (any Fonso, all tools, a website, any address, a server that the person
  added), what a "Don't allow" stops, what is shared already, and what belongs to a Fonso that doesn't
  live any more or can't use the plugin.
- **Not an email permission that is older than one of the plugin's email tools.** It names the tools
  of its day, and the signed one covers all of them. It stays on this computer.
- The list is written once for each group, when a card could be filed for the first time. Nothing is
  added later: a new permission is signed when it's given.
- A card is filed after a minute in which nothing changed. That's also so for a card that changes,
  because a computer joined or a permission ended: it changes once, a minute after the last change.
- A device with a wrong clock can date a removal ahead. Until that time a new permission for the
  same thing would give nothing, so nobody is asked about it. It stays on the list and comes on a
  later card.
- An open card gets nothing new. What didn't fit comes on the next one, after the answer.

## The answer

- **Yes:** each permission counts on all named computers, and the one of this computer alone ends.
- **No** counts for what was on that card. It stays on this computer, and nobody asks about it again.
  If there were more than 32, the rest still comes on the next card.
- **No answer:** the card comes again an hour after it ended, at the earliest, for two weeks from the
  first one that asked about these permissions. An answer starts the two weeks anew for the next card.
- **A permission that ended while the card was open** stays ended after a yes, whatever ended it.
  Approvals has published its record by then, so Plexus writes a removal of it for all computers.
- **One that is still here in another form,** because an update of the plugin asks for more: the yes
  counts where the plugin is as the person read it, so there is no removal. Here the old permission
  stays, and the next card asks about it as it is now. Its record names the signed one in `replaces`
  (`card-after-update.json`), so it stays one row on the page.

## Moving to another group

When this computer moves directly from one group to another, the shared permissions of the old group
end. Those that counted here become permissions of this computer in the same step, so no Fonso loses
anything. The card then asks about them like about any other.

- Email needs the vault: a record names an account by its address only. If the vault doesn't answer in
  that moment, the email permissions end with the old group, and the Fonso asks again.
- When there was no group in between, nothing is kept. The computer was removed from the account then
  and may belong to somebody else.

The replies in `answer-three.json` and `answer-one.json` have the members that Plexus reads, in the form of Approvals'
contract. They weren't recorded from Approvals. The records are really signed, with the made-up keys of
`../fleet-guard-replies-v1`. All names, ids and addresses are invented, and the clock starts at
`1800000000000`.

A test compares the files byte for byte and checks `SHA256SUMS`. To write them again on purpose:

```sh
PLEXUS_REGENERATE_KEEP_PERMISSIONS=1 cargo test --locked -p plexus-module --features plexus-module/test-support --lib -- samples_of_keep_these_permissions_are_recorded
```
