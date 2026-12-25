# Local MCP servers in Service Connections

Plexus records these samples by sending requests to its route handlers. A
stand-in for the local MCP adapter (`mcp-stdio-adapter`) answers
`mcp.server_entry` and lists two tools. The server slug `acme-files`, its
program, the folder path, the vault reference `apikey:mcp-env-acme-files:FILES_TOKEN`
and the Fonso (agent) ids are synthetic. Labels and `type`/`body` wrappers describe
the recorded frames, not additional fields on the wire.

A local server is a program on this computer that the person approved into
the adapter's settings through the daemon's settings review
(`config.plan`, then `config.apply`). Service Connections reads
those settings and never writes them. `server_digest` is the lowercase
SHA-256 hex of the RFC 8785 bytes of the adapter's settings entry, as
`mcp.server_entry` reports it (see `../mcp-server-entry-v1/`).

- `adopt.json`: `connections.add_mcp {name, server, server_digest, picks}`.
  With no picks the add asks nothing, because the settings approval already
  covered the program and no Fonso can use it yet. With picks, one Verify it's you
  step covers all of them and names the program. The reply is
  `{connection_id, state}`; discovery follows while this computer holds the connector-home lease
  (the lease that lets one computer contact connected servers).
- `adopt-refusals.json`: `server_not_configured` (the adapter has no entry for
  the slug), `server_changed` (the entry's digest is not the reviewed one),
  `adapter_unavailable` (the adapter's route could not be used;
  `detail.retryable` is true), `adapter_protocol_error` (the reply's digest
  does not describe its own entry; `detail.retryable` is false),
  `server_already_added` (a connection already uses this slug),
  `server_name_in_use` (a remote server the person added already holds the
  `@local/plugin-<slug>` package; `detail.connection_id` names it),
  `local_server_needs_this_computer` (the request came from a paired desktop,
  recorded with its bind; local servers are added only from the desktop app
  on the computer that runs them), and
  `invalid_request` for a malformed digest, a slug that is not lowercase
  letters and digits in words joined by single hyphens (at most 64
  characters), or a request mixing the remote and local forms. None is
  retried automatically and none writes anything.
- `overview.json`: the body of `connections.overview {}` with an added local
  row: `origin: "added"`, `kind: "local"`, `server`, the program as `command`
  and `args` from the adapter's entry, and `server_digest`. The row never
  carries the entry's environment: neither plain values nor vault references.
  Like every plugin install row it has `enabled_for`, how many Fonsos may use
  the server; the `not_added` row below has none, since nothing is installed.
  Next to it is a server in the adapter's settings that no connection uses
  (`acme-notes`): `origin: "adapter"`, `state: "not_added"`, `kind: "local"`,
  `server`, the program as `command` and `args` from its `mcp.server_entry`
  read, and `server_digest`, so the person sees the program before adding it
  with the adopt form. Service Connections reads the adapter's list with
  `mcp.server_list`, reuses it for at most a minute, and reads each listed
  server's entry, whose digest must be the listed one. A server the settings
  turn off, a server a connection already uses, and a server whose entry
  cannot be read or has another digest get no such row. An adapter without
  `mcp.server_list`, or one that cannot be reached or answers wrongly, gives
  no such rows and the overview still answers. The overview watch reads the
  list again every minute, so the digest changes within a minute when the
  adapter's settings gain or lose a server.
- `start-errors.json`: the row after each adapter start failure. The
  connection's `state` is `degraded` and `start_error` says why:
  `credential_unavailable` (a vault value the program reads could not be
  resolved; `env_var` names the variable, never its value),
  `start_failed` (the program could not start or initialize),
  `server_disabled`, `server_not_configured` (the adapter no longer has
  the entry), or `server_changed` (the entry is not the one the person
  reviewed; see `rehold.json`). `recovered` is the row after the next successful tool list.
- `rehold.json`: the adapter's entry changed (a new argument). The next read
  of the entry records the new digest and holds every tool with
  `tool_changed_requires_approval`, tools seen for the first time included.
  New and changed tools of a server the person added always wait for
  approval, unlike those of a plugin installed from the catalog.
  `connections.tools` reports `listing: "listed"` after the changed program's
  tools were successfully listed, even though the tools are held and
  the row reads `degraded` with `start_error: "server_changed"`. An approval
  at the revision shown before the change is refused with
  `tool_revision_changed`. Approving a tool at its current revision is the
  person's review of the changed program: the next list clears
  `server_changed`, and tools not approved stay held. The entry is read on
  every tool list, at startup before the server is reachable, and once after
  a tool call starts the program. When the adapter advertises
  `mcp-expect-digest/v1`, every list and call also carries the reviewed
  digest as `expect_digest`, and the adapter refuses `server_changed` before
  starting the program. Until a catalog read has shown whether the adapter
  checks the digest, local calls are refused as not sent with
  `adapter_unavailable`; once the adapter has advertised the check, it is
  always sent.
- Accepting a changed program: approving a held tool of a local server
  whose entry is not the reviewed one records the new digest as reviewed.
  Only this computer's own desktop app may do that; any other route,
  including a paired desktop or a phone, is refused with
  `local_server_needs_this_computer` before Verify it's you. That check
  names the program being accepted. An approval that activates no held tool,
  or a declined check, leaves the reviewed digest unchanged.
- Recovering when the first list is refused with `server_changed`: the
  adapter checked the reviewed digest and refused before listing anything,
  so the connection has no tool rows to approve. Either restore the
  reviewed settings entry in the adapter's settings, after which the next
  list succeeds, or remove the server with `connections.remove_mcp` and add
  it again with the adopt form at the new digest.
- `remove.json`: `connections.remove_mcp` after Verify it's you removes the
  connection, its grants and its rules. The adapter's settings are untouched;
  the Desktop removes the entry with its own settings change.
- `grant.json`: `plugin_access.grant {agent_id, package, server_digest}` for a
  local server. `server_digest` is the digest the person saw on the overview
  row and is required (`missing_digest`). A digest that is not the recorded
  one, or a recorded one the adapter's entry no longer matches
  (`entry_changed`), is refused with `server_changed`; reading the changed
  entry also holds the tools.

## Regenerating samples

Regenerate on Linux from the repository root:

```sh
PLEXUS_REGENERATE_LOCAL_MCP_FIXTURES=1 cargo test --locked -p plexus-module --features plexus-module/test-support --lib connections_app_tests::local_mcp::local_mcp_samples -- --exact
```

The test rewrites the samples and `SHA256SUMS`. In compare mode it checks its
captures byte for byte.
