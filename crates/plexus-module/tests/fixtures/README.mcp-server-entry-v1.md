# Local MCP adapter `mcp.server_entry`, `mcp.server_list` and `expect_digest` vectors

`mcp-server-entry-v1/` is copied byte for byte from SubC's
`vectors/mcp-server-entry-v1/` at tag `mcp-server-entry-v1-v1.2`
(subconscious commit `81aaf7dc10cb084eb3f45db7a2f6f48ce5578528`,
`ck-mcp-stdio-adapter` 0.8.38). Its own `README.md` describes each request
and reply.

The upstream `SHA256SUMS` has SHA-256
`c6ae3ae6eb68180f7e49864d2650b4098d49bb181c966c7f45f1e2ff0aca27c7`.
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

To update the pin, copy the upstream directory unchanged and record its tag,
commit, and checksum here.
