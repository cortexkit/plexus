# Plexus tool.catalog replies after web search card waits

Captured from Plexus's existing preset, selector, and Core compatibility
fixture tests. Web search now advertises `reply.max_ms: 300000` and the
`resume_id` schema property instead of requiring a query in the schema.
The provider-wide `generation` identifies the full set of tool definitions,
so it and the affected catalog digests change with the served definition.
The public GitHub code search definition is served as `github_code_search`.
The tagged `tool-catalog-call-key-v1` fixtures are unchanged.

The tests in `tool_provider::tests` regenerate the subfolders with
`PLEXUS_REGENERATE_CATALOG_PRESET_FIXTURES=1` (presets),
`PLEXUS_REGENERATE_CATALOG_SELECTION_FIXTURES=1` (selection), and
`PLEXUS_REGENERATE_CATALOG_FIXTURES=1` (Core replies; requests are replayed
unchanged from the original fixtures).
