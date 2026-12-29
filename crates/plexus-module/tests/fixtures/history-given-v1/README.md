# Calls that report what a person gave

`reports.jsonl` captures the outbox bodies produced by the real store operations
when a person gives something on a page or in the terminal:

1. the switch on a plugin's page, pressed on a phone;
2. an added server with two Fonsos picked for it, from a paired computer;
3. an "Always allow" added on a page;
4. a "Don't allow" for one website added on a page, for this computer;
5. a "Don't allow" added on a page that counts on all computers;
6. a permission given to a module with `ck plexus-admin grant`, with no verification recorded;
7. the same grant through the admin command, after the daemon checked the press with Verify it's you.

The rows are as `permissions.list` has them after the press. A press that gives
nothing new isn't reported. Nothing is reported for a permission signed for
several computers, because Approvals publishes it itself, and nothing for what an
approval card gave.

`by.device` in the first two is the fingerprint out of the route that Connected
Devices opened for the phone or the paired computer. It is left out where the
route names none.

Only the last report has `by.verified: true`, because the daemon asked the
person to verify that press and the person confirmed.

The agents, servers and signed records are fixtures. The generator substitutes
only nondeterministic ids and timestamps.

To regenerate these calls and their checksum:

```sh
PLEXUS_REGENERATE_HISTORY=1 cargo test --locked -p plexus-module --features plexus-module/test-support --lib given_history_wire_samples
```

Set `PLEXUS_HISTORY_OUTPUT_DIR` to write the regenerated files below another
directory without overwriting the checked-in copies.
