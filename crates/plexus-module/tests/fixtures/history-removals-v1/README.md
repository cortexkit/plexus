# Permission removal history calls

`reports.jsonl` captures the command sent to Approvals for each Service Connections
press, plus a command with more than 64 rows and a switch that ends a signed
permission. All ids, names and computer labels are invented. The rows use the
Permissions wire shape: an allowance omits `effect`, while a denial has
`"effect":"deny"`.

To regenerate these calls and their checksum:

```sh
PLEXUS_REGENERATE_HISTORY_REMOVALS=1 cargo test --locked -p plexus-module --features plexus-module/test-support --lib removal_history_wire_samples
```
