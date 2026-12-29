# A person's yes for all of their computers

Recorded from Plexus's own handlers, for the apps and for Agents and Projects. They show how a
person lets a Fonso use a plugin on several computers with one signature: on the card that
installs the plugin, and with the switch on its page.

**Plexus sends this since 0.1.21.** Before that, `plugin_access.prepare` always answers as in
`switch-prepare-only-this-computer.json`, `container_b64url` is an unknown field, and no section
has `grant`.

Each file holds `{request, reply}` unless the table says something else.

| File | What happens |
| --- | --- |
| `check-one-plugin.json` | A check whose `accepts` lists `picks.grant`: the section has `grant` |
| `check-two-plugins.json` | The same for two plugins in one question: two entries in `access`, one record |
| `install-answer.json` | `card_status`: the approved answer to the second check, with one signed permission. `signed_record`: its record, readable. `access_after_the_installation`: Ada may use both plugins, on both computers |
| `switch-prepare.json` | What the switch lets the person sign |
| `switch-prepare-only-this-computer.json` | No group, so the app goes on with `plugin_access.grant` as before |
| `switch-prepare-stays-here-until.json` | A removal keeps this permission on one computer until `from_ms`; the app can grant it here as before |
| `switch-grant.json` | The signed permission comes back and counts at once |
| `switch-grant-changed.json` | The plugin was updated after `prepare`. Read `prepare` again and show the new lines |
| `switch-grant-signer-unknown.json` | This computer doesn't know the signing device yet. Send the same again later |
| `access-list.json` | `shared: true` and `fleet` on access that comes from such a permission. Both members are missing otherwise |

`picks_digest` leaves out `grant`, because its ids and times differ at each check. Nothing else in
`grant` differs between two checks of the same state.

A refusal with `retryable: true` can go away by itself. `plugin_access.grant` has two more of
them, which are rare: `resync_pending`, while this computer hasn't heard of all removals yet, and
`state_full`. A permission that isn't exactly for this Fonso, this plugin, this computer and its
group gets `invalid_request` with the field `container_b64url`.

If `from_ms` is present, say “Counts on this computer only. From <time> you can allow it on all your computers.” Nothing changes by itself at that time: what was given before stays on this computer. Format the Unix milliseconds in the reader's time zone, rounding up to the next full minute and including the day when it isn't today.

`computers` names a computer with `name_source: "paired"`. For one whose name Connected Devices
doesn't know, `name` is missing and `name_source` is `"unknown"`; an app then says "another
computer". Only `card`, which the library `cingulate-grant` makes, has "Unknown computer ‹short id›"
there.

`fleet` in a row of `plugin_access.list` is the same object as in the row of `permissions.list`
whose `id` is the `permission_id`, and it's there under the same conditions. To turn the plugin off
on all computers, name `grant_id` and `row_key` together with the `permission_id` (as `id`) in the
removal that Approvals takes. A row with `shared: true` but without `fleet` comes from an older
Service Connections, or from a computer that can't read its signed records just now. There's no
record to name then.

`publish_accepts: ["subject_names"]` in the reply of `plugin_access.prepare` says that Approvals on
this computer takes the names together with the signed permission (`fleet.record_publish`), for its
history. Without the member, send only the permission.

The records are really signed, with the made-up keys of `fleet-guard-replies-v1`. All names, ids
and addresses are invented, and the clock stood at `1800000000000`.

Two tests compare the files byte for byte and check `SHA256SUMS`. To write them again on purpose,
one after the other because both write `SHA256SUMS`:

```sh
PLEXUS_REGENERATE_SHARED_PERMISSIONS_WRITING=1 cargo test --locked -p plexus-module --features plexus-module/test-support --lib -- shared_install_samples shared_switch_samples --test-threads=1
```
