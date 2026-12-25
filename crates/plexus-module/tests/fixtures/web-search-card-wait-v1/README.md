These samples come from Plexus's frame handler with a priced Exa route, a
stand-in budget/v1 owner, and an in-process vendor response. The clock moves
without sleeping. The sample replaces the generated resume id and result
fetch times with fixed values; every other field comes from the handler.

Regenerate with `PLEXUS_REGENERATE_SEARCH_CARD_WAIT_FIXTURES=1 cargo test
--locked -p plexus-module --features plexus-module/test-support web_search_tests::card_wait::handler_samples`.
Only the flow, head and worker `tool.catalog` presets serve `web_search`.
`schema.json` independently pins the HELLO argument schema: `resume_id` is
optional in the schema, and `query` is required only for a fresh search.
