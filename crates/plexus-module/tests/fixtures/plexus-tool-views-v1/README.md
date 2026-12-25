# Plexus search tool views and display records v1

These samples come from Service Connections' real `tool.catalog`, `tool.views`,
`web_search`, and `code_search` route handlers. The view request asks for the
pins of the web and code search definitions Plexus serves:

- `tp1:web_search:9c6179e29664abe50038a65ecaf48cdd29f97f2b55c5f3f3a8a19ea5c86fcd51:2`
- `tp1:code_search:3679ba1a9176b57ac0b1d211c5c63a63f49cc87eec690a690d8777328c244a7f:2`

`catalog.request.json` is the named request Chat Views sends as
`reserved:occipital`, without a preset or selectors. `catalog.reply.json`
is the full provider reply, including `generation`, `"capabilities":{"call_key":true}`,
and the current definitions for both tools with views. Other callers' preset-less
discovery still lists presets but no tools or session capabilities.

`views.reply.json` is the bare `tool.views` reply. Each view has an empty
`template`, a `template_revision` of 1, no reads, a revision-2 record schema,
and the same pinned tool definition. The template revision lets a reader
replace a cached view with the expanded record schema. The record fields use
`cortexkit-role-tool-display` 0.1.18:

- Both tools declare `query` (`label`), `refusal` (`code`), and `retryable`
  (`boolean`).
- Web search declares `results` (`integer`) and `provider` (`code`).
- Code search declares `matches` (`integer`).
- Reserved `durationMs` and `outcome` are validated by the contract, not
  redeclared as extension fields.

Only the caller's query supplies the label. Credential-shaped words are
redacted, whitespace is normalized, and queries longer than 200 Unicode scalars
are shortened with a trailing `…` within that limit. An empty label is omitted.
Free-text filters, result titles, and snippets are not recorded. No sample
contains credentials, provider keys, internal URLs, or internal paths.

The other seven files are the complete `DisplayWrite` argument objects sent as
`display.write` on the selected module's unscoped tool-provider route. The test
catalog selects `occipital` because it alone declares `tool-display/v1`. The
runner is `direct` and the call keys are deterministic. Each tool has a results,
zero-results, and refused (`invalid_query`, not retryable) case. An extra web
search refusal shows `[redacted]` in the label for a credential-shaped word.

Files are compact JSON with no trailing newline. `SHA256SUMS` covers the ten
JSON files in filename order. Handler timings vary, so verification checks that
`durationMs` is a non-negative integer and substitutes the current capture's
value into the expected sample before comparing every other byte-equivalent JSON
value. The committed durations are real measurements from the capture run.

Verify all samples and their behavior tests with:

```sh
cargo test --locked -p plexus-module --features plexus-module/test-support tool_display
```

To intentionally recapture the samples in a writable Linux checkout, run:

```sh
PLEXUS_REGENERATE_TOOL_VIEW_SAMPLES=1 cargo test --locked -p plexus-module --features plexus-module/test-support tool_provider::tests::tool_display_catalog_sample_matches_chat_views_request
PLEXUS_REGENERATE_TOOL_VIEW_SAMPLES=1 cargo test --locked -p plexus-module --features plexus-module/test-support tool_provider::tests::tool_display_view_sample_matches_the_provider_route
PLEXUS_REGENERATE_TOOL_VIEW_SAMPLES=1 cargo test --locked -p plexus-module --features plexus-module/test-support code_search_tests::tool_display_code_search_samples_come_from_the_real_handler
PLEXUS_REGENERATE_TOOL_VIEW_SAMPLES=1 cargo test --locked -p plexus-module --features plexus-module/test-support web_search_tests::tool_display_web_search_samples_come_from_the_real_handler
cd crates/plexus-module/tests/fixtures/plexus-tool-views-v1
export LC_ALL=C
sha256sum *.json > SHA256SUMS
```

Review the captures and checksums, then rerun the verification without the
regeneration variable.
