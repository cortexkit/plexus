# Local MCP adapter `mcp.server_entry` and `mcp.server_list` vectors

`mcp-server-entry-v1/` is copied byte for byte from SubC's
`vectors/mcp-server-entry-v1/` at tag `mcp-server-entry-v1-v1.1`
(subconscious commit `80b894ac8`, `ck-mcp-stdio-adapter` 0.8.37). Its own
`README.md` describes each request and reply.

The upstream `SHA256SUMS` has SHA-256
`73e14db72100412a8d8a173d0425b8e75c549b507518205793a37759b779d805`.
Run `shasum -a 256 -c SHA256SUMS` from `mcp-server-entry-v1/` to verify the
JSON samples. Plexus tests read these replies to check that Service
Connections parses the adapter's entry and recomputes `server_digest` over the
RFC 8785 bytes of `entry`, sends the `mcp.server_list` request as recorded,
and decodes the list and its refusals. To update the pin, copy the upstream
directory unchanged and record its tag, commit, and checksum here.
