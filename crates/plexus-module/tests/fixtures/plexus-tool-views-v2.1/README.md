# Plexus search tool views and display records v2.1

Captured from the real `tool.catalog`, `tool.views`, `web_search` and
`github_code_search` handlers. Compared with the tag
`plexus-tool-views-v2`, the web search
schema accepts `resume_id` on its own and `tool.catalog` advertises a 300 s
reply deadline. The new input schema changes the web search schema identifier
carried by the view and its start/end records. The GitHub code search pin and
record schema name use the new tool name, but the input schema, record fields
and summaries are unchanged. Tagged v1 and v2 samples are unchanged.

`sample-web-card-pending-record.json` ends the original call with
`outcome: "error"` and `refusal: "spend_approval_pending"`. A resume is a
separate call with its own call key and its own start and end records
(`sample-web-card-resume-start.json` and `sample-web-card-resume-record.json`).
The resume's arguments contain only `resume_id`; both records show the stored
query, not the resume ID.

Capture with `PLEXUS_REGENERATE_TOOL_VIEW_SAMPLES_V2_1=1 cargo test --locked
-p plexus-module --features plexus-module/test-support --lib tool_display` on Linux. In this directory, regenerate
`SHA256SUMS` with `LC_ALL=C sha256sum *.json > SHA256SUMS`. Comparison of live
end records allows `durationMs` to vary.
