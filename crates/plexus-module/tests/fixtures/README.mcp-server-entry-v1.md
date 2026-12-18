# Local MCP adapter `mcp.server_entry` vectors

`mcp-server-entry-v1/` is copied byte for byte from SubC's
`vectors/mcp-server-entry-v1/` at tag `mcp-server-entry-v1-v1.0`
(subconscious commit `23c66a78e`, `ck-mcp-stdio-adapter` 0.8.36). Its own
`README.md` describes each reply.

The upstream `SHA256SUMS` has SHA-256
`ffca04e9de99db4f0720e377d2c172846f17c5e4b52df03cef919d8d32f43952`.
Run `shasum -a 256 -c SHA256SUMS` from `mcp-server-entry-v1/` to verify the
JSON samples. Plexus tests read these replies to check that Service
Connections parses the adapter's entry and recomputes `server_digest` over the
RFC 8785 bytes of `entry`. To update the pin, copy the upstream directory
unchanged and record its tag, commit, and checksum here.
