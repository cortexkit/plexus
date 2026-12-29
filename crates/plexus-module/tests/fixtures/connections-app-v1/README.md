# Connections and search settings for the Alfonso app

Plexus records these samples by sending requests to its route and operation
handlers against a fixed store fixture and a fixed UTC search clock. IDs and
repositories are synthetic. Labels and `type`/`body` wrappers describe the
recorded frames, not additional fields on the wire.

- `overview.json`: the body of `connections.overview {}`. The digest covers
  canonical JSON without `digest` or `used_this_month`, plus a private fingerprint
  of the listing state and tools when the server lists tools. A count is per
  connection owner, not per caller. Connection rows have a reviewed manifest `name` (or
  `app_key` when no name is available) and an `account` only for references
  with an account label. The `account` contains only that label. A label that
  only repeats the MCP server's address (`oauth:mcp:mcp.example.com` or
  `oauth:mcp:mcp.example.com-0123abcd`) names no account, so such a row has no
  `account`. Several rows can share `name` and `credential`: they are separate
  connections that use one sign-in. Such a row can have a `purpose`, a short
  text for a person that tells it from the others (`overview-github-purposes.json`).
  Every other row has no `purpose`.
  Credential IDs in `credential` are vault references, never secrets. Server-listed plugin and
  added-server rows include `url`, the connector's unmodified transport address.
  Every row that is a plugin install (catalog plugins and the MCP servers the
  person added, remote or on this computer) has `enabled_for`: how many Fonsos
  hold access to that plugin, counted as `plugin_access.list` reports
  `granted`. Other rows have no `enabled_for`.
- `overview-tools-held.json` and `overview-tools-none-held.json`: the same
  connection after discovery holds 135 tools, then after the person approves
  them. `tools.usable` counts active tools that are neither switched off nor
  left out (see `tools-not-offered.json`). `tools.held`
  counts tools that need approval and can be approved; it excludes tools
  switched off, tools the server removed, and holds that an approval cannot
  clear. Only a server-listed connection with a completed listing has `tools`.
  This includes a completed empty listing, with both counts zero. Desktop,
  phone, and paired-computer overviews show the same counts.
  `tools.last_change` is the newest change of the server's list: `at_ms` and
  how many tools it `added`, `changed` and `removed`. It is absent while the
  list is still the one first found. Approving a tool, switching one off or
  relabelling one is not such a change. The samples set `at_ms` to a fixed time.
- `overview-tools-changed.json`: the service behind a plugin installed from the
  catalog replaced its whole list, 81 tools gone and 135 new. The new tools are
  usable at once, without an approval: `usable` is 135 and `held` is 0.
- `overview-enabled-for.json`: the body of `connections.overview {}` with a
  catalog plugin no Fonso may use (`plugin-ck__linear`, 0), a catalog plugin
  enabled for three Fonsos (`plugin-ck__notes`, 3), a program on this computer
  added with no Fonso picked (`plugin-added__acme_files`, 0) and a remote MCP
  server added for one Fonso (`plugin-added__teamdocs`, 1). A grant or revoke
  that changes a count changes the digest, so `connections.watch` reports it.
- `overview-github-app.json`: the body of `connections.overview {}` on a computer
  with a sign-in for CortexKit's GitHub app. `github_app.status` is `connected`,
  or `needs_sign_in` when CortexKit's server refused the sign-in and the person
  has to connect the app again. `repositories` counts what the app may see and
  `watched` how many of them belong to at least one project here. Both are absent
  until this computer has read the list completely for the first time. Every
  computer with the sign-in reads it, so two computers can differ for up to about
  an hour. The whole member is absent without a sign-in; a client must read an
  unknown `status` as one it doesn't know. A change of any of them changes the
  digest, so `connections.watch` reports it.
- `overview-github-app-ended.json`: `github_app.ended` names the accounts whose
  app connections ended, newest first by `ended_at_ms`. `reason` is present only
  when the relay gave a known reason. With no ended accounts, `ended` is omitted.
  A change to this list changes the digest even when both counts stay the same.
- `overview-github-app-held.json`: `github_app.held` names the organizations that
  another CortexKit account had already connected when the person last connected
  GitHub, since 0.1.18. It stays until the person connects GitHub again. With none,
  `held` is omitted.
- `overview-problems.json`: the body of `connections.overview {}` on a computer
  whose proxy doesn't answer and whose network inspects connections. While a row
  is `degraded` because its service couldn't be used for one of these causes, it
  has `problem: {code, text}`. `text` is finished: show it as it is. `code` is one of
  `proxy_unreachable`, `proxy_sign_in`, `proxy_refused`, `certificate_untrusted`,
  `certificate_expired`, `certificate_wrong_host` and `sign_in_elsewhere` (the
  sign-in is kept on another of the person's computers, which can't be reached; not
  in this sample); for one you don't know, `text` still counts. Every other row has no `problem`, also a degraded one with another
  cause. It goes with the next health check that gets through. A problem that
  comes, changes or goes changes the digest, so `connections.watch` reports it.
- `phone-overview.json`: the bind, request and response for the same overview
  on a paired phone whose pairing carries `peer_build: production` (Connected
  Devices' proof that the phone runs a release build). Phone reads do not
  depend on that proof. A phone cannot set a monthly limit.
- `phone-watch.json`: a phone that has read the overview starts
  `connections.watch` with the digest it got. Nothing is sent until a sign-in
  runs out; then one frame brings the new digest, and the phone reads the
  overview again. `CANCEL` ends it.
- `watch.json`: `connections.watch {digest}` with a stale digest, followed by a
  committed connection health change, a search count change, and cancellation.
  The third `StreamData` has the same digest as the second; clients re-read the
  overview for counts. `StreamEnd` has no wire body (`null` in the capture).
- `plugin-sign-in-watch.json`: an installed server-listed plugin
  (`https://mcp.example.test/mcp`) waits for sign-in (`auth_required`). The
  app reads `connections.overview {}` and opens `connections.watch` with its
  digest, so no frame is sent at first. Each entry in `steps` is one change
  and what the app sees after it: the watch `frame`, a fresh `overview`
  whose digest equals the frame's, and the `connections.tools` reply read
  just after it. In the first step the vault listing
  (`credential.list_scoped`) gains an `mcp` row whose `resource` is the
  plugin's exact address; reconcile binds it, so the row reads `active` with
  that `credential`, and the tool list is still `pending` and empty. In the
  second step discovery stores the server's `tools/list` result: one read-only
  tool and one that is not; the list is now `listed`. `setup` holds the vault
  listing before sign-in. The labels `setup`, `steps`, `change`, `credential.list_scoped` and
  `tools/list` name the recorded inputs; they are not wire fields.
- `plugin-tools-listing.json`: an empty first `tools/list` returns `listed`
  and `tools: []`. The watch sends a new digest and the overview row gains
  zero counts. A failed first attempt returns `failed`; read
  the overview row's `state` for the reason. Changing the server address puts
  the list back in `pending` until discovery completes for that address.
- `monthly-limit.json`: set, replace and clear results, and all refusals. The
  store failure comes from a SQLite trigger rejecting the audit row; the limit
  and audit roll back together. `detail.retryable` describes that refusal.
- `admission.json`: request and bind refusals plus one successful paired app
  write without build proof. The paired app bind is Callosum's recorded `app`
  case from `../provider-route-binds-v1/` (tag
  `provider-route-binds-vectors-v1.1`). A simulated
  peer or a paired-app harness claiming the computer class is refused at bind
  with `principal_denied`; other refused routes bind but cannot start the watch.
- `tools.json`: a server-listed inventory with an active read and a held tool.
  `listing` is `pending` before the first completed listing, `failed` if the most
  recent attempt failed and none has completed, and `listed` after any successful
  listing. A failed refresh or credential replacement does not undo a completed
  listing. A refresh that returns no tools when the catalog still has known
  tools is rejected; it does not clear the last completed list.
  The opaque revision covers the current schema and annotations hashes and the
  exact server URL, not the tool's title or description. Removed tools are not listed.
- `tools-not-offered.json`: two plugins whose servers list tools that no Fonso
  gets. In the `connections.tools` reply such a row has the member
  `not_offered`, a string with the reason: `name_taken` (another tool
  goes by the same name; when both come from servers, neither is offered),
  `invalid_name` (the name is too long or has characters a Fonso can't call),
  `invalid_schema` (Fonsos can't use the form in which it describes its
  arguments) or `too_large` (this server's tools alone don't fit one reply
  to a Fonso, so all of them are left out; no sample shows it). Every other row lacks the member. It says nothing about approval: `status` and
  `held_reason` are as they would be without it, so a row can be `active` and
  still not offered. Show a reason you don't know as "not offered".
  `overview_row` is the same connection's row in `connections.overview`: its
  `tools.usable` leaves these tools out. The digest moves when a reason comes,
  goes or changes.
- `tools-approve.json`: approval of a held tool at its displayed revision, after
  the operator completes Verify it's you. A batch checks every revision before approving any.
  An already active tool at the requested revision counts as approved without a change.
- `tools-approve-many.json`: a 135-tool approval with one Verify it's you
  request. When individual names do not fit, the summary counts tools by the
  effective labels shown in the app. At most 1,024 tools can be approved in
  one request; larger selections must be sent in separate batches, each with
  its own confirmation.
- `tools-set.json`: switch a tool off or label it write or destructive without a
  revision or Verify it's you. Turning it back on or marking it read requires both.
  Labelling a tool write whose label is destructive asks for Verify it's you, too,
  because such a tool asks each time and can't be allowed. There the revision is
  optional; one that is sent has to be current. `tools-set-less-strict.json` shows
  it with its check. A declined check answers `{"outcome":"declined"}`, as with the
  other changes.
- `tools-stale-revision.json`: discovery changes the requested tool while
  Verify it's you is open, so the approval refuses with `tool_revision_changed`.
- `mcp-add.json`: add an OAuth, API-key, or anonymous MCP server. The first
  waits for sign-in at its exact address. The other two queue discovery. The API
  key request contains only the scoped vault reference and its header name. The
  reference is an `apikey:mcp-remote:` key whose label is the server's host
  (its first 55 characters, with `-` for anything but ASCII letters, digits,
  `.`, `_` and `-`), then `-` and the first 8 lowercase hex digits of the
  SHA-256 of the exact `url` string, so the key names the server address it may
  be sent to. A key with the right digits and another host is refused.
- `mcp-add-refusals.json`: validation, address-bound key mismatch
  (`wrong_prefix`, `wrong_address`), an unknown picked Fonso
  (`unknown_pick`), duplicate address, and Verify it's you outcomes. The
  address check runs before the vault listing and Verify it's you. The
  unknown-pick refusal is recorded through the real fleet handler with a
  stand-in listing two Fonsos: one picked id is not in the fleet, so the add
  is refused with `unknown_agent` and nothing is written. The duplicate
  refusal includes the existing connection ID.
- `mcp-add-two-picks.json`: a successful OAuth add with two picked Fonsos,
  recorded through the real handler with a fleet stand-in listing two Fonsos
  under synthetic ids and labels. It shows the request with both ids in
  `picks`, the Verify it's you summary naming both, the reply, and the
  resulting `plugin_access.list` rows for both Fonsos (both `granted`;
  `permission_id` values are redacted to stable `plx_fixture_*` placeholders).
- `mcp-remove.json`: remove an added server after Verify it's you. A
  connection that was not added by the person is refused without a check.
- `mcp-overview-row.json`: an added server carries `origin: "added"` and its
  unmodified `url`. Its local plugin identity is not a catalog package.
- `mcp-access.json`: the row shown to a Fonso without access, and the
  notices for a Fonso who was picked and then lost access on removal. Both
  notices name the server as the person did.
- `overview-two-addresses.json`: the body of `connections.overview {}` with two
  installed server-listed MCP plugins whose transport addresses differ only in
  path: `https://Mcp.example.com/team-a` and `https://Mcp.example.com/team-b`,
  the exact `resource` strings Agents and Projects' install review records in
  `needs: [{provider: "mcp", resource}]`. The vault stand-in lists a single
  `oauth:mcp:team-a` record in the `credential.list_scoped` row shape pinned by
  the `list-scoped-mcp-v1` vault sample
  (`plexus-core/tests/fixtures/vault-wire/list-scoped-mcp-v1.json`), with `resource`
  address byte for byte, so that row reads connected/active with that
  credential while the team-b row reads `auth_required`. A trailing slash
  would be a different address and does not bind. A companion test checks that
  a lone record for `https://Mcp.example.com/team-c` leaves both rows
  `auth_required`.

`paste-parse/` contains app-only examples. `paste` represents the parsed
JSON object from the pasted text; `preview` is the information the app shows
before it submits any requests. The app lists one row per entry, never runs a
command, and adds only one selected remote server at a time. For an inline
header, `needs_vault_key` means the app must send the value to the vault first.
The preview and the Service Connections request never carry that value.

## Which tools wait for approval

New and changed tools of a plugin installed from the catalog are usable at once,
under the same rules as on the day of installation. A tool that changed asks
again even if the person had chosen "Always allow" for its earlier form. New
and changed tools of a server the person added wait for approval, as the held
tools in these samples do. Tools that return credentials, and tools whose
reviewed recipients no longer match, are held on every connection.

## Server tool review from a phone

`phone-tools-pinned.json` and `phone-tools-held.json` are two `connections.tools`
replies for the same tool: the approved baseline and the newly seen revision with
`tool_changed_requires_approval`. `phone-tools-stale-revision.json` shows
`connections.tools.approve` refusing the old revision with `tool_revision_changed`.
Read `connections.tools` again before asking the person to approve the current revision.

`phone-tools-approve.json` approves the current revision, and `phone-tools-set.json`
shows `connections.tools.set` re-enabling the tool. Both call `operator.confirm`
before applying changes. For all three tool operations, the daemon must put
`"peer_build": "production"` in the phone's route bind.
`development-phone-tools-approve.json` and
`development-phone-tools-set.json` show the `caller_not_allowed` refusals.

## Regenerating samples

Regenerate on Linux from the repository root:

```sh
PLEXUS_REGENERATE_CONNECTIONS_APP_FIXTURES=1 cargo test --locked -p plexus-module --features plexus-module/test-support --lib connections_app_tests::connections_app_samples -- --exact
PLEXUS_REGENERATE_PHONE_TOOLS_FIXTURES=1 cargo test --locked -p plexus-module --features plexus-module/test-support --lib connections_app_tests::tools::production_phone_can_review_and_change_server_tools -- --exact
```

Each test regenerates its own samples and refreshes the shared `SHA256SUMS`.
In compare mode the tests check their captures byte for byte.
Existing overview and watch captures changed only by adding the `tools`
member to listed connection rows, then `last_change` to rows whose list
changed, and updating the digests derived from them.
