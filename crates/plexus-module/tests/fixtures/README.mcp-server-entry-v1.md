# Local MCP adapter management and tool reply vectors

`mcp-server-entry-v1/` is copied byte for byte from SubC's
`vectors/mcp-server-entry-v1/` (subconscious commit `ba259af83671a73125a1ff57c5dd5491a1697965`, before its
tag, for core 0.25.51). Its own `README.md` describes each request and reply.

The upstream `SHA256SUMS` has SHA-256
`6570cfb4454359120d5d4a5da6f6859abaafb0e0de57a059ba49ba5e4a0c8221`.
Run `shasum -a 256 -c SHA256SUMS` from `mcp-server-entry-v1/` to verify the
JSON samples. Plexus tests read these replies to check that Service
Connections parses the adapter's entry and recomputes `server_digest` over the
RFC 8785 bytes of `entry`, sends the `mcp.server_list` request as recorded,
and decodes the list and its refusals.

The `expect-digest-*` samples check that Service Connections puts the
reviewed digest in `expect_digest` at the top level of each `tools/list` and
`tools/call` request. The recorded request has no `payload.params`; Plexus
always sends `params`, `{}` on a first `tools/list` page, which MCP allows,
so the tests compare the request bytes without it. The tests read the
accepted reply's `payload` as the server's bare MCP `result`. They also
check that the stale refusal (`server_changed`) holds the server and its
tools, is not retried, and reaches the caller and the overview row under
that code. Plexus never sends the malformed (uppercase) digest, because it
refuses such a digest when reading the entry. The adapter's `invalid_params`
refusal is final and nothing is sent.

The tool reply samples distinguish `payload_kind: "result"` (the bare MCP
result) from `payload_kind: "error"` (the bare JSON-RPC error). Plexus tests
replay those replies through the route reader, including both live and cached
list pages. A server's RPC error gets the same sanitized caller-facing reply
as a remote MCP error; it is not an adapter refusal. An absent marker is still
read as a bare result for older adapters.

The `tools-list-fresh-*` samples show how an app's page has the program itself
asked for its tools. Older adapters ignore `fresh`.

To update the pin, copy the upstream directory unchanged and record its tag,
commit, and checksum here.
