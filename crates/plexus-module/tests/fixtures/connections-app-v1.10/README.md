# Reviewing server tools from a phone

Each sample records the bind, request and reply from the Service Connections
handler. The phone needs daemon-stamped production build proof for all three
tool operations. These samples keep the same reply shapes as the desktop.

- `phone-tools-pinned.json` shows the approved baseline of `remove` in
  `connections.tools`. `phone-tools-held.json` shows the same tool after the
  server changes it: `status` is `held`, the reason is
  `tool_changed_requires_approval`, and `revision` identifies the newly seen
  revision. Compare the two replies to see both revisions.
- `phone-tools-stale-revision.json` shows `connections.tools.approve` refusing
  the old revision with `tool_revision_changed`. Read `connections.tools`
  again before asking the person to approve the current revision.
- `phone-tools-approve.json` approves the current held revision and
  `phone-tools-set.json` re-enables the tool after it was switched off. Both
  writes call `operator.confirm` before applying the change.
- `development-phone-tools-approve.json` and `development-phone-tools-set.json`
  show the `caller_not_allowed` refusals for a development phone build.

Regenerate these samples and `SHA256SUMS` with:

```sh
PLEXUS_REGENERATE_PHONE_TOOLS_FIXTURES=1 cargo test --locked -p plexus-module --lib connections_app_tests::tools::production_phone_can_review_and_change_server_tools -- --exact
```
