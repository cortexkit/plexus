# Installed plugin skills wire samples, v1

These are replies from the Plexus route handler using a real store and plugin
grants, synthetic agent (Fonso) and package identities, and a fixture Entorhinal
peer serving digest-pinned archive members. `inventory.json` includes a captured
post-revoke notice body and an inventory with same-name skills, capability
guides, and a malformed skill. `read.json` includes verified reads and all four
read refusal codes.

To regenerate on Linux from the workspace root:

```sh
PLEXUS_REGENERATE_PLUGIN_SKILLS_FIXTURES=1 cargo test --locked -p plexus-module plugin_access::tests::skills::
(cd crates/plexus-module/tests/fixtures/plugin-skills-v1 && sha256sum inventory.json read.json > SHA256SUMS)
```
