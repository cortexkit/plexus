# Plexus search tool views and display records v2.1

Captured from the real `tool.catalog`, `tool.views`, `web_search` and
`code_search` handlers. Compared with `plexus-tool-views-v2`, the web search
schema accepts `resume_id` on its own and `tool.catalog` advertises a 300 s
reply deadline. The new input schema changes the web search schema identifier
carried by the view and its start/end records. Code search and both record schemas keep
their existing fields, summaries and pins. Tagged v1 and v2 samples are unchanged.

Capture with `PLEXUS_REGENERATE_TOOL_VIEW_SAMPLES_V2_1=1 cargo test --locked
-p plexus-module --lib tool_display` on Linux. `SHA256SUMS` covers the JSON
files. Comparison of live end records allows `durationMs` to vary.
