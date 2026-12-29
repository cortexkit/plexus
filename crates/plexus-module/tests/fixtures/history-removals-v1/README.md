# Permission removal history calls

`reports.jsonl` captures the outbox bodies produced by the real store operations:
switching off local and signed access, removing an added server, accepting a
changed program, revoking a grant, deleting a connection, and removing a server
with 66 rules. The store chooses the first 64 rows and counts the other two.
The final report shows a connection deletion through the admin command after
the daemon checked that press with Verify it's you. Only that report has
`by.verified: true`.
The agents, servers and signed records are fixtures. The generator substitutes
only nondeterministic ids and timestamps; row order, names, scope and all other
wire members are what the store produced.

To regenerate these calls and their checksum:

```sh
PLEXUS_REGENERATE_HISTORY=1 cargo test --locked -p plexus-module --features plexus-module/test-support --lib removal_history_wire_samples
```

Set `PLEXUS_HISTORY_OUTPUT_DIR` to write the regenerated files below another
directory without overwriting the checked-in copies.
