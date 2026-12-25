# Installed plugin skills wire samples, v1

These are replies from the Plexus route handler using a real store and plugin
grants, synthetic agent (Fonso) and package identities, and a fixture Entorhinal
peer serving digest-pinned archive members. `inventory.json` includes a captured
post-revoke notice body and an inventory with same-name skills, capability
guides, and a malformed skill. `read.json` includes verified reads and all four
read refusal codes.

`bind.json` records the reserved prefrontal route bind and a list call;
`refused-caller.json` records the same call by a direct principal.
`notice-publish.json` captures the broker publication including its exact
payload bytes and non-secret headers; the generated message id is redacted.
`read.json` and `inventory.json` come from separate test runs with independently
populated stores and different revisions, so their tokens are not interchangeable.

To regenerate on Linux from the workspace root:

```sh
PLEXUS_REGENERATE_PLUGIN_SKILLS_FIXTURES=1 cargo test --locked -p plexus-module --features plexus-module/test-support plugin_access::tests::skills::
PLEXUS_REGENERATE_PLUGIN_SKILLS_FIXTURES=1 cargo test --locked -p plexus-module --features plexus-module/test-support bus::live_tests::plugin_skills_notice_matches_captured_publication
(cd crates/plexus-module/tests/fixtures/plugin-skills-v1 && sha256sum bind.json refused-caller.json notice-publish.json inventory.json read.json > SHA256SUMS)
```
