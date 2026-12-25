# Agent Plugins install-check samples

These are complete replies from the real `catalog_consumer.check` handler with
`review: "compact/v2"`. The Linear, third-party, API key and skills-only
samples use the Agents and Projects (`prefrontal`) repository's
`ck-catalog-v1-agent-plugins-r4` vector tag (`c44f7af2ed`). Gmail
uses the published 1.0.1 package, copied to `../google-plugins-1.0.1`, and shows
its draft exceptions. Older samples are historical captures and are not regenerated.

To record these samples and pin their bytes again:

```sh
PLEXUS_REGENERATE_PLUGIN_REVIEW_V3_REPLIES=1 cargo test --locked -p plexus-module --features plexus-module/test-support --lib catalog_consumer::tests::agent_plugins::agent_plugins_review_samples_match_the_real_handler -- --exact
(cd crates/plexus-module/tests/fixtures/plugin-review-v3 && sha256sum *.json > SHA256SUMS)
```
