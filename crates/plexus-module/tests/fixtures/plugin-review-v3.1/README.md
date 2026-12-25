# Agent Plugins email tools install-check samples

These are complete replies from the real `catalog_consumer.check` handler with
`review: "compact/v2"`. Both use `valid-email-tools`, the Example Mail source
package in the Agent Coordination (`prefrontal`) repository's
`ck-catalog-v1-agent-plugins-r5` vector corpus (commit
`cdbdb7cfd6e2314f339eeaf030827905c7667e31`).

- `email-tools-first-install.json` is a first install.
- `email-tools-update.json` updates from an otherwise identical 0.9.0 version
  built in the test without the four email tool members. The prior version has
  already been granted access; the reply reports whether that access is kept.

To record these samples and pin their bytes again:

```sh
PLEXUS_REGENERATE_PLUGIN_REVIEW_V3_1_REPLIES=1 cargo test --locked -p plexus-module --features plexus-module/test-support --lib catalog_consumer::tests::agent_plugins::email_tools_review_samples_match_the_real_handler -- --exact
(cd crates/plexus-module/tests/fixtures/plugin-review-v3.1 && sha256sum *.json > SHA256SUMS)
```
