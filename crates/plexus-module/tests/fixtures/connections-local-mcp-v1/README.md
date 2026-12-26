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
  Only the names of its variables can stand in `change` (see below).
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
  no such rows and the overview still answers. While an app has an overview
  watch open, the list is read again when it is a minute old, so the digest
  changes within a minute when the adapter's settings gain or lose a server.
  Without a watch nothing is read.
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
- `accept-change.json`: the person accepts the changed program with
  `connections.accept_mcp_change`. See "Accepting a changed program" below.
- `remove.json`: `connections.remove_mcp` after Verify it's you removes the
  connection, its grants and its rules. The adapter's settings are untouched;
  the Desktop removes the entry with its own settings change. See "Removing a
  server" below.
- `grant.json`: `plugin_access.grant {agent_id, package, server_digest}` for a
  local server. `server_digest` is the digest the person saw on the overview
  row and is required (`missing_digest`). A digest that is not the recorded
  one, or a recorded one the adapter's entry no longer matches
  (`entry_changed`), is refused with `server_changed`; reading the changed
  entry also holds the tools.

## Accepting a changed program

While the adapter's entry is not the one that the person reviewed, every tool
of the server is held and no call reaches the program. The person can accept
the changed program, or put the reviewed entry back in the adapter's settings.

### `change` in the overview row

`change` says that the program waits to be accepted; every member in it can be
missing. A member of `change` is missing when Plexus does not know it. The
row's `command` and `args` are the present ones.

- `reviewed`: the program that the person accepted last, with its `command`,
  its `args` and in `env_names` the names of its variables. Values are never
  shown.
- `differs`: the names of the entry's members that are not the reviewed ones:
  `command`, `args`, `cwd`, `env`, and what the adapter adds to its entries
  later. `env` also stands there when only a variable's value changed.

A version of Plexus without `change` kept less about a server. If the server
was added by such a version, `env_names` and `differs` are missing until the
person has accepted a program once more. If the entry also changed under that
version, `reviewed` is missing, too, and `change` is `{}`. The server can be
accepted all the same.

The overview's digest moves when `change` or the row's `server_digest` does.

### `connections.accept_mcp_change {connection_id, server_digest}`

`server_digest` is the one from the row that the person saw. Plexus reads the
entry again, before it asks and once more after the answer. One Verify it's you
step names the program and the Fonsos that can use it; when there are too many
names, or one is unknown, it says how many they are. The replies:

- `{"outcome": "accepted"}`: the entry is the reviewed one now. Every tool stays
  held until the program's own tool list has been read. A tool that was held
  only because the program changed is active then, if that list gives it the
  approved input schema and annotations (such as `readOnlyHint`). A tool that
  the person switched off
  stays off, and one that is held for another reason stays held. The
  connection, its name, its Fonsos and every "Don't allow" stay. An "Always
  allow" that names a tool of this server and the open requests for one are
  withdrawn, because the person gave them for the earlier program.
- `{"outcome": "declined"}`: nothing changed.
- `{"outcome": "unchanged"}`: the entry is already the reviewed one. Nothing
  was asked.

After `accepted` Plexus reads the tool list at once. A tool that is new or
defined differently waits for approval. If the server never had a complete
list, this is its first one, and its tools are active as after an installation.

Each refusal leaves the reviewed program and the tools as they were. They all
come before the question. Those about the entry and the adapter can also come
after the person's answer, because Plexus reads the entry again then:

- `local_server_needs_this_computer`: the request did not come from the desktop
  app on the computer that runs the server. A paired desktop (recorded with its
  bind), a phone, a Fonso and a flow all get it.
- `server_changed`: the entry has another digest than `server_digest`. The
  overview has the present entry.
- `server_not_configured`, `adapter_unavailable` and `adapter_protocol_error`,
  as when a server is added.
- `not_added_server`: the connection is not a local server that the person
  added. `unknown_connection`: there is no such connection.
- `invalid_request` for a malformed digest.

### When the list has been read

An app that shows "Reading its tools" after `accepted` looks at `listing` in
the reply of `connections.tools`:

- `pending`: the list is not read yet. The row's `state` is `active`, or
  `degraded` when the adapter already could not be reached. It has no `change`,
  and no `tools` with the numbers of tools.
- `listed`: the list was read. `state` is `active`, also when the list is the
  same as before.
- `failed`: the list could not be read, and `state` is `degraded`. `start_error`
  says why when the program did not start, and is missing when the adapter could
  not be reached. The tools known from before are still listed, and Plexus tries
  again by itself.

While `listing` is `pending` or `failed`, the tools known from before are `held`
with the reason `tool_changed_requires_approval`. They wait for the list, so the
person has nothing to approve yet.

Whichever way the reading ends, `listing` changes, so the overview's digest
moves and `connections.watch` sends the new one.

If the entry changes again before the list is read, the row has `change` again.
Then the app shows that instead of waiting for the list.

### What `accept-change.json` has

- `corrected_after_tools_were_listed`: the program was corrected after its tools
  had been listed. `before`, `while_reading` and `after` have the overview row
  and the reply of `connections.tools` at each step.
- `corrected_before_the_first_list`: the same for a server that never listed a
  tool, because its program was mistyped (`npxx`). `before_the_correction` is
  what the person saw first.
- `accepted_program_does_not_start`: the row and the tools after the accepted
  program failed to start.
- `approving_one_tool`: one tool was approved with `connections.tools.approve`
  when the changed program hadn't listed its tools. `tools_while_reading` is the
  reply of `connections.tools` right after that.
- `declined`, `unchanged` and `refusals`: the other replies.
- `rows`: a row in which only a variable's value differs, one of a server that
  an older version added, and one whose entry changed under that version.

### Other ways

Approving a held tool with `connections.tools.approve` accepts the program,
too, for apps that do not know this operation. Only this computer's own desktop
app may do that; any other route is refused with
`local_server_needs_this_computer` before Verify it's you, and that check names
the program. The tools that were not approved stay held at every later list, and
an "Always allow" for a tool of the server is withdrawn as above. An approval
that activates no held tool, or a declined check, accepts nothing.

If the changed program hasn't listed its tools yet (`listing` isn't `listed`),
the page shows them as the program before defined them. The approval is then
saved and the list is read at once, but the approved tool is still `held` until
the list has it in the approved form. If the list has it in another form, it
stays held, and the person can approve the new form.

When the reviewed entry is back in the adapter's settings, Plexus makes the
tools that were in use with it active again in the step in which it reads that
entry, if their schema and annotations are the approved ones. A tool that the
person left held stays held. Every rule, setting and open request is as it
was before the change.

## Removing a server

`connections.remove_mcp {connection_id}` asks for Verify it's you and removes
the connection, the access of all Fonsos, their rules and their open requests.
It does not ask the adapter, so it also works when the entry is already gone
from the settings.

An app that removes both the server and its entry first calls
`connections.remove_mcp` and then removes the entry from the settings. If the
person declines, nothing has changed. If the second step fails, the overview
shows the server as `not_added`, and the person can add it again or remove it
from the settings.

## Regenerating samples

Regenerate on Linux from the repository root:

```sh
PLEXUS_REGENERATE_LOCAL_MCP_FIXTURES=1 cargo test --locked -p plexus-module --features plexus-module/test-support --lib connections_app_tests::local_mcp::local_mcp_samples -- --exact
```

The test rewrites the samples and `SHA256SUMS`. In compare mode it checks its
captures byte for byte.
