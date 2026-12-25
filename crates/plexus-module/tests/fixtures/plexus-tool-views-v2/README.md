# Plexus search tool views and display records v2

These samples come from Service Connections' real `tool.catalog`, `tool.views`,
`web_search` and `code_search` handlers. The v1 samples are frozen. The
`catalog.*.json` bytes and both schema pins are unchanged. The views still have
an empty template, no reads and a revision-2 record schema; template revision 2
adds one unconditional `read` summary case per tool. Its `what` points to the
existing `query` label.

The `*-start.json` files are complete `display.write` arguments captured while
the corresponding searches are running, before contacting the backend. The
test display server advertises `start: true`. A start body contains only the
query label; it has no duration or outcome. The paired `*-record.json` files
use the same runner, call key, pin and query. One search succeeds; the backend
refuses the other. The end record supersedes the start in both cases. The
other end records are recaptures of the corresponding v1 cases, including zero
results, invalid queries and query redaction.

JSON files are compact with no trailing newline. End records contain the
measured `durationMs`; verification allows only that measurement to vary.
`SHA256SUMS` covers the committed JSON files in filename order.

Verify the samples in a Linux checkout:

```sh
cargo test --locked -p plexus-module --features plexus-module/test-support --lib tool_display
(cd crates/plexus-module/tests/fixtures/plexus-tool-views-v2 && sha256sum -c SHA256SUMS)
```

To intentionally recapture the v2 samples without writing v1:

```sh
PLEXUS_REGENERATE_TOOL_VIEW_SAMPLES_V2=1 cargo test --locked -p plexus-module --features plexus-module/test-support --lib tool_display
(cd crates/plexus-module/tests/fixtures/plexus-tool-views-v2 && LC_ALL=C sha256sum *.json > SHA256SUMS)
```
