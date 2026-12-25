# A tap is enough for an everyday permission on all computers

Recorded from Plexus's own handlers, for the people who write the apps and Approvals. A person can
have two settings for everyday permissions, and Approvals says which one a computer has
(`consent.card_check`):

- **"Tap to approve":** a tap gives a Fonso a plugin, or lets it use one tool of a plugin without
  asking, on all of the person's computers. The device signs with its second key.
- **"Verify it's you":** the device signs with its first key, after the check.

A computer that asks for "Verify it's you" can get a permission that was given with a tap on
another one. It doesn't count there until the person has confirmed it. Email always needs the
check, so a tapped permission for email counts nowhere, and nobody is asked to confirm it.

Each file holds `{request, reply}`.

| File | What happens |
| --- | --- |
| `switch-prepare-tap.json` | The switch on a plugin's page, where a tap is enough: `signing` is `"tap"` |
| `switch-grant-tap.json` | The permission comes back, signed with the second key, and counts at once |
| `switch-prepare-check.json` | The same switch where the person has to verify that it's them: `signing` is `"check"` |
| `switch-grant-needs-check.json` | The setting became stricter between `prepare` and the tap |
| `permissions-list-waiting.json` | The Permissions page with a plugin and a tool that wait for the check |
| `permissions-record-plugin.json`, `permissions-record-tool.json` | The signed record behind each of the two, for Approvals only |
| `permissions-list-confirmed.json` | The page after "Confirm…": new records took the place of the two old ones |

**`signing`** in `plugin_access.prepare`: with `"tap"` the app may sign with the second key after a
tap. With `"check"` only the first key is good enough. It's `"check"` as well when Approvals
doesn't answer. An app that can't sign without the check may always sign with the first key.
`rules.prepare` always says `"check"`.

**`grant_changed`** in `switch-grant-needs-check.json`: nothing was kept. Call `prepare` again. It
says `"check"` then, and the person verifies that it's them.

**A row with `waiting`** is a permission that gives nothing on this computer.

- `waiting.reason` is always `needs_check`. Show "Needs your confirmation on this computer" and
  "Confirm…".
- Everything else is as in a row that counts. Access to a plugin keeps its `id` when it's
  confirmed. The one for a tool gets another, because that `id` holds the `grant_id`.
- It never has `problem`, also not while this computer is catching up with the others.
- It's removed like any other shared permission, on this computer or on all of them.
- Plexus lists it only where Approvals declares `permissions-sign/v1`. It isn't in
  `plugin_access.list`, `plugin_access.get` or `policies.list`, and an install card doesn't tick
  its Fonso in advance.
- It says what this computer found when it last looked at its permissions. After a change of the
  setting that can be a minute ago. While Approvals doesn't tell the setting, the row can be missing.
- A permission that the person has here all the same, for example from another record, has one row,
  the one that counts.

**To confirm,** Approvals reads the container (`permissions.record`) and prepares a new record with
the same rows, computers and end, which names the old one in `replaces`. The device signs it with
the first key. The page then shows the new `grant_id` and `record_digest`, and no `waiting`.

Nothing that Plexus offers with a tap is sent yet: the switch for writing in its code is off, and
until then `plugin_access.prepare` answers `this_computer_only`. **Reading isn't behind that
switch.** A tapped permission from another computer counts or waits as soon as this version runs.

The records are really signed, with made-up keys. All names, ids and addresses are invented, and the
clock stood at `1800000000000`.

A test compares the files byte for byte and checks `SHA256SUMS`. To write them again on purpose:

```sh
PLEXUS_REGENERATE_SHARED_PERMISSIONS_BY_TAP=1 cargo test --locked -p plexus-module --features plexus-module/test-support --lib -- samples_of_permissions_after_a_tap_are_recorded
```
