# Permission removal history calls

`reports.jsonl` captures the outbox bodies produced by the real store operations:
switching off local and signed access, removing an added server, accepting a
changed program, revoking a grant, deleting a connection, and removing a server
with 66 rules. The store chooses the first 64 rows and counts the other two.
The final report shows a connection deletion through the admin command after
the daemon checked that press with Verify it's you. Only that report has
`by.verified: true`.

That report names the Fonso by its id, because Agents and Projects doesn't run
in this test. A real command asks for the name before the check begins and waits
for it up to a second after the check. So an id stands there only while Agents
and Projects doesn't answer; `agent_id` is in the row either way.
The agents, servers and signed records are fixtures. The generator substitutes
only nondeterministic ids and timestamps; row order, names, scope and all other
wire members are what the store produced.

To regenerate these calls and their checksum:

```sh
PLEXUS_REGENERATE_HISTORY=1 cargo test --locked -p plexus-module --features plexus-module/test-support --lib removal_history_wire_samples
```

Set `PLEXUS_HISTORY_OUTPUT_DIR` to write the regenerated files below another
directory without overwriting the checked-in copies.
