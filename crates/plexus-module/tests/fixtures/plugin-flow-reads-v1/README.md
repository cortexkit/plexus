# plugin-flow-reads-v1 samples

Flows may call a plugin's read tools as the Fonso the flow belongs to. These
are real replies from Plexus's handlers, recorded by the tests in
`crates/plexus-module/src/facade/plugin_tests/flow_reads.rs` against an
in-memory store and a mock vendor transport. Every name and id is invented.

Each file holds the route (carrier, daemon scope stamp, call mode and any
capabilities the route declared), the request and the reply.

The fixture plugin is `@cortexkit/plugin-zeta` (title `Zeta`, tag
`plugin:zeta/v1`). Its server lists three tools: `zeta_list_issues`
(read-only, titled "List issues."), `zeta_create_issue` (a write) and
`zeta_list_projects` (read-only, but listed after the first discovery, so it
is held for review). Fonso `agent-a` may use the plugin.

## Offer: `tool.catalog` with preset `flow`

- `catalog-fonso-flow.json`: a flow scope stamped with Fonso `agent-a`. The
  reply lists the tools flows already had, then `zeta_list_issues` only: the
  write tool and the held tool are not offered. The plugin row has
  `modes: ["flow"]`, `read_only: true` (Automations reads it as a query), the
  plugin's capability tag, `result_format: "tool-result/v1"`, and a
  description whose first sentence is the card's access line,
  `Zeta: List issues.` The access line is always its own sentence: a title
  or server text that ends a sentence early is trimmed.
- `catalog-fonsoless-flow.json`: a flow scope with no Fonso. No plugin rows.
- `catalog-install-check.json`: Automations on its own unscoped route
  (`reserved:basal`, no scope), checking a flow version's ops at install.
  Every active plugin's read tools are listed, whichever Fonso may use them;
  each call still checks the Fonso's permission.

Other callers' `flow` replies, and every other preset, list no plugin rows.

## Calls from a Fonso's flow

Plugin replies use `tool-result/v1` even though these flow routes do not
declare it. A failure has `isError: true` and an `errorCode`;
`structuredContent` holds the refusal details.

- `read.json`: a successful read. `structuredContent` holds the vendor's
  answer without a Plexus dispatch record. `vendor_reply` is what the vendor
  sent.
- `refused-needs-fonso.json`: the flow names no Fonso: `plugin_needs_fonso`,
  `transmission: "not_sent"`.
- `refused-not-read-only.json`: the tool is not marked read (here a write; the
  same refusal follows a person relabelling a read tool):
  `tool_not_read_only`, `transmission: "not_sent"`.
- `refused-permission-revoked.json`: the Fonso's permission for the plugin was
  revoked after an earlier read in the same flow succeeded. The refusal is the
  one code programs get.
- `timed-out.json`: the vendor had not answered when the read's deadline
  passed. A flow's read answers within 25 seconds, below Automations' 30-second
  limit: `request_deadline_exceeded`, `retryable: true`, and `transmission`
  `failed` once the request was handed to the vendor (`not_sent` before). A
  read never answers `outcome_unknown`. The test shortens the request's
  deadline and records the rendered reply. When the answer was lost before the
  deadline, because the connection broke or a program on this computer ended,
  the code is `read_interrupted`, with the same members.
- `cancelled.json`: CANCEL arrived while the vendor was working. The reply is
  sent at once: `cancelled`, `retryable: true`, with `transmission` as above.
  The test cancels the request's budget directly and records the rendered
  reply.

A read tool that asks first is refused `consent_unavailable` in a flow; no
approval card is ever filed for a flow's call.

## Regenerating

Regenerate with
`PLEXUS_REGENERATE_PLUGIN_ACCESS_FIXTURES=1 cargo test --locked -p plexus-module --features plexus-module/test-support --lib facade::plugin_tests::flow_reads::`,
then run `shasum -a 256 *.json > SHA256SUMS` in this directory.
