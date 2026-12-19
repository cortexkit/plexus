# Plugin tools in code programs, tool-result/v1

These are JSON frame bodies from Plexus's `handle_tool_request`, after
`handle_control_request` accepted the illustrated daemon `route.bind` stamp. The
test uses an in-memory store and a mock vendor transport. The reservation ID
is fixed by the test-only reply helper. Each sample records
the route's principal, scope stamp, call mode and the `consumer_capabilities`
its bind declared, beside the request and Plexus's reply. Version 1 of these
samples, in `plugin-codemode-v1`, stays as it was recorded.

Every plugin tool's catalog row now declares `result_format: "tool-result/v1"`.
On a route whose bind declared `tool-result/v1`, a plugin call's reply is a
`tool-result/v1` body. On every other route the reply is byte for byte what it
was before (`success-not-negotiated.json`, and `read.json` in version 1).

## What Plexus receives from a vendor

The MCP transports decode the vendor's CallToolResult before Plexus builds a
reply: they keep the vendor's `structuredContent`, else the JSON in a single
text block, else the whole result. The samples whose `vendor_reply` member is
present show the CallToolResult the vendor sent; the mock transport answers with
that decoder's output, so the reply is what a real MCP server's reply produces.

- A success with a structured answer has `structuredContent` set to that
  answer and `content` set to one text block with its compact JSON. The
  vendor's own `content` is not kept: programs read `structuredContent`, and the
  transport no longer has the vendor's text by the time Plexus replies.
- A success without a structured answer, such as prose, returns the vendor's
  own `content` and no `structuredContent`.
- A success carries no `result`, `reservation_id`, `retryability` or
  `transmission`.
- A failure is `isError: true` with `errorCode` set to Plexus's refusal code.
  Its `structuredContent` holds the refusal's members, including
  `transmission`, `retryability` and `reservation_id` for a call that was
  dispatched. A call whose outcome is unknown uses `errorCode`
  `outcome_unknown`.
- A tool error the vendor reports itself (`isError: true`) is the fixed
  `mcp_tool_error` refusal. Callers get Plexus's fixed message; the vendor's
  text goes only to the operator log, as for every vendor error.

## Samples

- `success-structured.json`: the vendor sent `structuredContent`.
- `success-json-text.json`: the vendor sent its answer as one JSON text block.
- `success-prose.json`: the vendor sent prose only.
- `vendor-error.json`: the vendor reported a tool error.
- `outcome-unknown.json`: the connection dropped after the call was sent.
- `success-not-negotiated.json`: the structured success on a route that did not
  declare `tool-result/v1`, with today's legacy body.
- `card-declined.json`: a destructive tool's card declined by the person.
- `catalog.json`: the head catalog after one successful call. `zeta_search`
  declares `result_format` and its description ends with a `Returns:` line
  learned from that call's answer: field names only, never values.

Regenerate with `PLEXUS_REGENERATE_PLUGIN_ACCESS_FIXTURES=1 cargo test --locked
-p plexus-module --lib facade::plugin_tests::codemode::v2::`. Then run
`shasum -a 256 *.json > SHA256SUMS` in this directory.
