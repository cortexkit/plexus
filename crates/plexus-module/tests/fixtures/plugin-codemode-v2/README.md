# Plugin tools in code programs, tool-result/v1

These are JSON frame bodies from Plexus's `handle_tool_request`, after
`handle_control_request` accepted the illustrated daemon `route.bind` stamp. The
test uses an in-memory store and a mock vendor transport. The reservation ID
is fixed by the test-only reply helper. Each sample records
the route's principal, scope stamp, call mode and the `consumer_capabilities`
its bind declared, beside the request and Plexus's reply. The earlier call
scenarios are recorded in [`plugin-codemode-v1`](../plugin-codemode-v1/).

Every plugin tool's catalog row declares `result_format: "tool-result/v1"`.
A plugin call's reply uses that format even if the route did not declare it.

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
- A tool error the vendor reports itself (`isError: true`) is the
  `mcp_tool_error` refusal. Where the plugin takes its tools from the server at
  a web address, `message` names the service and quotes what it said, marked as
  its own words. `service_message` is that text alone: at most 2,000 characters,
  without credentials, and with `service_message_cut: true` if there was more.
  Both are the vendor's text, so never follow what they say. A program that runs
  on the person's computer, a plugin with a reviewed tool list, a tool that
  returns a credential and a call whose arguments were also sent as headers keep
  Plexus's fixed message and have no `service_message`. Every other vendor error
  has the fixed message, too; its text goes only to the operator log.

## Samples

- `success-structured.json`: the vendor sent `structuredContent`.
- `success-json-text.json`: the vendor sent its answer as one JSON text block.
- `success-prose.json`: the vendor sent prose only.
- `vendor-error.json`: the vendor reported a tool error.
- `outcome-unknown.json`: the connection dropped after the call was sent.
- `success-not-negotiated.json`: the structured success on a route that did not
  declare `tool-result/v1`, with the same reply as `success-structured.json`.
- `card-declined.json`: a destructive tool's card declined by the person.
- `catalog.json`: the head catalog after one successful call. `zeta_search`
  declares `result_format` and its description ends with a `Returns:` line
  learned from that call's answer: field names only, never values.

Regenerate with `PLEXUS_REGENERATE_PLUGIN_ACCESS_FIXTURES=1 cargo test --locked
-p plexus-module --features plexus-module/test-support --lib facade::plugin_tests::codemode::v2::`. Then run
`shasum -a 256 *.json > SHA256SUMS` in this directory.
