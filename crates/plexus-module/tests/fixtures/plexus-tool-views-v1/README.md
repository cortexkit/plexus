# Plexus search tool views and display records v1

These samples come from Service Connections' real `tool.catalog`, `tool.views`,
`web_search`, and `code_search` route handlers. The view request asks for the
pins of the web and code search definitions Plexus serves:

- `tp1:web_search:9c6179e29664abe50038a65ecaf48cdd29f97f2b55c5f3f3a8a19ea5c86fcd51:2`
- `tp1:code_search:3679ba1a9176b57ac0b1d211c5c63a63f49cc87eec690a690d8777328c244a7f:2`

`catalog.request.json` is the named request Chat Views sends as
`reserved:occipital`, without a preset or selectors. `catalog.reply.json`
is the full provider reply, including `generation` and the current definitions
for both tools with views. Other callers' preset-less discovery still lists
presets but no tools.

`views.reply.json` is the bare `tool.views` reply. Each view has an empty
`template`, no reads, a revision-1 record schema, and the pinned tool definition.
The record fields use `cortexkit-role-tool-display` 0.1.17 exactly:

- Both tools declare `refusal` (`code`) and `retryable` (`boolean`).
- Web search declares `results` (`integer`) and `provider` (`code`).
- Code search declares `matches` (`integer`).
- Reserved `durationMs` and `outcome` are validated by the contract, not
  redeclared as extension fields.

Query and free-text filters are intentionally absent for now. Version 0.1.17 has
no bounded general-text field kind; using an identifier or path kind would reject
valid searches. They can follow when that contract gains a suitable text kind.
No sample contains credentials, provider keys, internal URLs, or internal paths.

The other six files are the complete `DisplayWrite` argument objects sent as
`display.write` on the selected module's unscoped tool-provider route. The test
catalog selects `occipital` because it alone declares `tool-display/v1`. The
runner is `direct` and the call keys are deterministic. Each tool has a results,
zero-results, and refused (`invalid_query`, not retryable) case.

Files are compact JSON with no trailing newline. `SHA256SUMS` covers the nine
JSON files in filename order. Handler timings vary, so verification checks that
`durationMs` is a non-negative integer and substitutes the current capture's
value into the expected sample before comparing every other byte-equivalent JSON
value. The committed durations are real measurements from the capture run.

Verify all samples and their behavior tests with:

```sh
cargo test --locked -p plexus-module tool_display
```

To intentionally recapture the samples in a writable Linux checkout, run:

```sh
PLEXUS_REGENERATE_TOOL_VIEW_SAMPLES=1 cargo test --locked -p plexus-module tool_provider::tests::tool_display_catalog_sample_matches_chat_views_request
PLEXUS_REGENERATE_TOOL_VIEW_SAMPLES=1 cargo test --locked -p plexus-module tool_provider::tests::tool_display_view_sample_matches_the_provider_route
PLEXUS_REGENERATE_TOOL_VIEW_SAMPLES=1 cargo test --locked -p plexus-module code_search_tests::tool_display_code_search_samples_come_from_the_real_handler
PLEXUS_REGENERATE_TOOL_VIEW_SAMPLES=1 cargo test --locked -p plexus-module web_search_tests::tool_display_web_search_samples_come_from_the_real_handler
cd crates/plexus-module/tests/fixtures/plexus-tool-views-v1
sha256sum catalog.reply.json catalog.request.json code-search-refused.json code-search-results.json code-search-zero.json views.reply.json web-search-refused.json web-search-results.json web-search-zero.json > SHA256SUMS
```

Review the captures and checksums, then rerun the verification without the
regeneration variable.
