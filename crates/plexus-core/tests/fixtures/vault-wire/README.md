# Vault wire fixture

`enrollment_wire_contract.json` comes from claustrum commit
`c5b8ee7e66f7853eac6807aa6e5607e536b09212` (tag `list-scoped-vectors-v2`,
tag object `9a5ed8aec45d953b86392f5511138fe29c5bea11`).
Original SHA-256:
`1f9a48ce76b03cbea143fcdb7f83b940e32884d890dc51f9bdc594045962a941`.
The local copy omits the `credential.open` cases for the removed sent-text key.
All other vectors are unchanged.
Besides the scoped list/watch additions, this version includes additive
`admin.enroll_approve`, `admin.enroll_revoke` and enrollment display-name examples.

`list-scoped-v2.json` is copied byte for byte from claustrum tag
`list-scoped-vectors-v2.2`, commit `e4d06ea81e3fb31c969012ac374cb92e04745c11`
(tag object `2f58937c1c0a4cf0872f395abe8e61e114d1ec3e`), at
`crates/credentials-module/tests/vectors/list-scoped-v2.json`. SHA-256:
`23ffce58ba90532171bc5661d8d4afda7659eab3f33a63a291b1ccebdfe6ed36`.
Its cases pin scoped provider/incarnation metadata, opening and changed watch
notices, terminal revocation, an older vault's refusal, and GitHub App identity
metadata. The GitHub App cases include a decimal-string App ID beyond JavaScript's
safe integer limit and distinguish vault-created Apps, whose listing metadata
names the agent recorded by the vault at creation, from hand-added Apps.
Tests decode `reply_b64url` and verify each `reply_sha256`, not reconstructed JSON.

`list-scoped-mcp-v1.json` is copied byte for byte from Claustrum tag
`list-scoped-mcp-v1`, at `crates/credentials-module/tests/vectors/list-scoped-mcp-v1.json`.
SHA-256: `c64f26a8d7dfc6b678ac8c3d506ca7832373ee3e7403377a7c49527d5768271a`.
The vector grants `list` and `read` for just `oauth:mcp:team`, the credential
chosen by a different caller. Plugin binding tests pass the vendored rows
verbatim through the real decoder inside the connector category `list` and
`read` grant envelope that Service Connections requires.

`mcp-remote-key-v1/` pins the vault's remote header key samples, copied byte
for byte from Claustrum tag `mcp-remote-key-v1` (commit `204a8c5f`), at
`crates/credentials-module/tests/vectors/mcp-remote-key.json`. SHA-256:
`mcp-remote-key.json: dd47999690a637f448886204b41226784f5afffdcdedf38e6a4957ff4cc0dee0`,
`README.md: c337b36931dc311e43d531417ce08dec92c71419f1ecacedb2f314e50954172b`.
`SHA256SUMS` pins both files
(`cceca88b626cce0afc1c8e1b02a1ff890e1ef10124af2abef9770e43374645e8`).
The vector records a trusted desktop `apikey.create` for one remote MCP
server, its `connectors.list` row, and the `credential.get_scoped` and
`credential.list_scoped` replies scoped to `reserved:plexus` with only
category grants for `connector`, plus the `invalid_name` replies for malformed
labels and the `exists` refusal for a second create under the same name.
Plexus tests decode the scoped list and read rows through the connector
decoder, check the sample id grammar against `mcp_remote_key_matches_url`,
and check the bad-label refusals where they apply.

`login-providers.gateway.json` is copied byte for byte from Claustrum `master`,
at `crates/credentials-module/tests/vectors/vault-access-approval-vectors-v1/login-providers.gateway.json`.
SHA-256: `cb7ea9b6d8f1907d37eaef52e5e1887b3747da47e876f027f191d236cc3d3eb8`.
Its `mcp` provider row requires a resource for browser sign-in.

The signed-policy inputs and their provenance are in [agent-policy-v1](agent-policy-v1/README.md).
