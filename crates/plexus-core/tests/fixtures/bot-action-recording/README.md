# GitHub bot action recording

`recording.json` pins the facade's mapping, fingerprint, ordered reads and
writes, and reply for mutation vectors from the `gh` command shim and refusals that
apply to any action, such as a missing scope or stale binding. The recorder
uses a mock GitHub and calls the `v22` HTTP replay test for the reply contract.
The `plexus-module` action-digest contract test rejects unknown tool fields
before the facade is called.

To record an intentional change on Linux, run:

```sh
PLEXUS_REGENERATE_BOT_ACTION_RECORDING=1 cargo test --locked -p plexus-core --features plexus-core/test-support --test it github_bot_action_recording_matches
```
