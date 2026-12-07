# Served agent session and claim reads v1

The original records were captured through entorhinal **0.1.26**'s real `ProjectsHandler`
request path. Successful replies contain the exact UTF-8 JSON bytes returned by
the handler, including the `result` envelope; refusals contain the handler's
`code`, `message`, and `detail` (`null` when no detail was supplied). Each
`request` is the complete request frame `{method, params}`, not just its params.
The recorded `principal` is the module ID stamped on the request route; it is not
a capability name. The fixture's fake daemon catalog lists `prefrontal` as
the provider of both `agent-host/v1` and `agent-orchestrator/v1`, and the
registration route carries principal `prefrontal`. Admission compares the
caller principal with whichever module the catalog lists for either role; it
does not compare against a fixed module name. Since one module provides both
roles here, it is admitted as the orchestrator. Read calls use the reserved
`phone` route, and the refusal vector uses `plexus`, which provides neither
role. Claim records and machine display names are fixed in the scratch registry; no
network or machine-local state is used.

The original fixture imports seven live agents with fixed IDs, uses clock `700`
and incarnation `0123456789abcdef`. Reference kinds and harnesses are open
strings, not closed enums; familiar kinds include `pi-session`,
`opencode-session`, `claude-code-session`, `broca-session`, and `agent` for core's
own rows. These vectors pair `pi-session` with harness `pi` and
`opencode-session` with harness `opencode`. `cortexkit-role-llm-runner` is not in
entorhinal's dependency graph, so `ref` uses a fixed 32-lowercase-hex value
`0123456789abcdef0123456789abcdef`, not a computed `session_ref`. The re-key
sample uses opaque fixed references for its new keys; entorhinal does not
compute references from the project root or interpret their contents.

The whereabouts samples no longer include replies that came only from
the legacy agent claim cache. Hub samples use the live hub test rig; use
the files below for confirmed holders, hub startup, and in-progress moves.

## Params schemas

Fields are required JSON strings unless marked optional. These operation request
objects deny unknown fields; a field outside the listed schema is an
`invalid_request`.

- `agent.register_session`: exactly
  `{agent_id, ref_kind, ref, harness, session_id, runner, project_root?, role?}`. The reference
  kind is 1–64 bytes, reference 1–512 bytes, harness 1–32 bytes, session ID
  1–256 bytes, and a supplied project root 1–4096 bytes (not null). Omitting the
  root keeps a stored root on re-registration or re-key; a new binding without
  one stores unknown, which reads as null in `agent.session_for_ref`,
  `agent.sessions` and `agent.session_for_runner`. The success records register an
  unclaimed live agent as `orchestrator`, then register the same reference again
  for that agent. A separate OpenCode registration uses `opencode-session` and
  the `opencode` harness. Refusals cover `ref_bound_elsewhere`, a cached
  `held_elsewhere` claim with the other machine's name, a `caller_forbidden` request
  from `plexus`, and an unknown field.
  A different reference for the same agent, reference kind and host session
  re-keys that binding in place, keeping its caller role
  and network history, recording the required runner, and clearing its end time. A different agent still
  refuses `session_bound_elsewhere`; an occupied re-key destination refuses
  `ref_bound_elsewhere`. Open moves and claim checks still apply.
- `agent.for_session`: exactly `{harness, session_id}`. Harness is 1–32 bytes
  and session ID 1–256 bytes. The file includes a found binding and `not_found`.
- `agent.session_for_ref`: exactly `{ref_kind, ref}`. Reference kind is 1–64
  bytes and reference 1–512 bytes. The file includes a binding with its current
  `project_root`, a migrated legacy row represented by schema 9's empty-root
  backfill for a binding predating `project_root` (whose reply has
  `project_root: null`), and `not_found`. The reply carries `runner`, the
  module ID of the llm-runner hosting the session, only when the binding has
  one recorded; a binding without one omits the key rather than sending
  `null`. Historical bindings without a runner remain readable; every new
  registration, including re-registration, must name a runner.
- `agent.where`: exactly `{agent_id}`, where the string has entorhinal's form
  `agent_` followed by 8 or 16 lowercase hexadecimal digits. `where.json`
  covers `unclaimed` before hub residence is selected and `unknown_agent`;
  `where-sharing-off.json` covers confirmed `unclaimed` with sharing off.
  The hub files below cover remote holders and non-terminal moves.
- `agent.register_session` requires `runner`: the module ID
  of the llm-runner hosting the session, 1–64 bytes with no control
  characters. It is taken out before the strict decode above, so the
  unknown-field refusal is unchanged, and it is never echoed in the reply.
  Missing, null or empty runners refuse `invalid_request` before any write;
  `register-session-missing-runner.json` records the missing-field refusal.
- `agent.end_session`: exactly `{harness, session, runner?}`. Harness is 1–32
  bytes, session 1–256 bytes, runner as above. Accepted only from the sole
  provider of `agent-orchestrator/v1`. The end time is the handler's clock.
- `agent.register_session` may also carry an optional `network`: `yes`,
  `no` or `unknown`, whether the session's agent can reach the network. It
  is taken out before the strict decode like `runner`, `null` reads as
  absent, any other value is an `invalid_request` naming `network`, and it
  is never echoed in the reply. A value that differs from the binding's
  current one is appended to its network history, stamped with the
  handler's clock when it commits.
- `agent.register_session` may carry `role: "head" | "delegated"`. Absent stores
  `head`; null, a non-string or another value refuses `invalid_request` before
  writing. Re-registration and re-keying update it in place. Binding replies
  and session-list/watch rows include `role` only for `delegated`, so all older
  samples remain byte-identical. Delegated refs and records stay on the origin
  computer when the head agent moves.
- `agent.set_session_network`: exactly `{harness, session, network}`.
  Harness is 1–32 bytes, session 1–256 bytes, network as above. Accepted
  only from the sole provider of `agent-orchestrator/v1`. Replies
  `{network, since_ms}`: the new entry, or the current one when the value
  is already current (nothing written). `since_ms` is the handler's clock at
  commit, raised to the previous entry's time plus one if the clock is not
  past it. An unknown session is `not_found`; a binding already holding
  1,024 entries refuses another value `network_history_full`.
- `agent.sessions`: exactly `{agent_id, cursor?, limit?, open?}`. Optional boolean
  `open: true` selects only bindings with no end time; omitted or false preserves
  the full list and existing bytes. Cursors are filter-specific: cross-filter
  use refuses `invalid_request`. `limit` is 1–500
  and defaults to 100; `cursor` is the opaque `next_cursor` of the previous
  page. Rows run newest registration first, ties in `(ref_kind, ref)` order.
  Each row carries `network`, the current value, `unknown` with no history.
- `agent.sessions_watch`: exactly `{agent_id, open?}`, open to every principal.
  Opens with `{kind:"resync", sessions:[...]}` using the same rows and order as
  the default `agent.sessions` page. If more than 100 rows match, it sends only
  `{kind:"resync", truncated:true}` and the client reads `agent.sessions`.
  Committed binding changes send `{kind:"changes", sessions:[...],
  removed:[{harness,session}]}`; with `open:true`, an ended binding is removed.
  Lag or a notice above 192 KiB forces resync. The watch shares the 16-watch
  cap, debounces at 200 ms quiet / 1 s ceiling, and ends on cancellation or drain.
- `agent.session_for_runner`: exactly `{runner, session}`. A session
  registered without a runner is `not_found` here; look it up with
  `agent.for_session`. The reply carries `network`, the current value
  (`unknown` with no history), and `network_history`, every
  `{network, since_ms}` oldest first (empty with no history).
- `agent.where_many`: exactly `{agentIds}`, with 1–64 unique valid agent IDs.
  Results preserve request order and omit unknown and retired agents. Use
  `agent.resolve` to discover retirement. A single `agent.where` still
  refuses `gone` for a retired agent in hub mode.

Moved finished sessions retain metadata on the receiving machine while their data
stays on the source (or its recorded earlier holder). The three session reads
include `heldOn` only for such remote data. Registration, including re-keying,
refuses `session_on_other_machine` with `{machine_id}` and writes nothing until
a backfill makes the data local.

## Files

- **`sessions-watch.json`**: real served StreamData frames from one `open:true`
  subscription: opening resync, one registration change, then one end reported
  as removed. Unlike unary samples, the request is the watch params object,
  frames contain exact notice bodies, and the read route is `callosum`.
- **`sessions-open.json`**: two open-only pages skip the ended worker and show
  the filter-specific cursor.
- **`sessions-held-on.json`**: lists a finished worker with `heldOn`, followed by
  a served `session_on_other_machine` registration refusal. All older JSON
  samples remain byte-identical.

- **`register-session.json`**: orchestrator registration success, same-reference
  re-registration, a distinct OpenCode session registration, `ref_bound_elsewhere`,
  `held_elsewhere`, `caller_forbidden` from `plexus`, and rejection of an
  unknown registration field.
- **`for-session.json`**: Pi and OpenCode lookups of registered sessions and a
  missing harness/session key.
- **`session-for-ref.json`**: Pi and OpenCode registrations with
  `project_root` and no runner (no `runner` key), a migrated legacy row with a
  null root, a Broca session registered with runner `broca` (whose reply
  carries `runner: "broca"`), and a missing reference. Releases after 0.1.46
  added the Broca record; the other four records are byte-identical to
  before, but the file has a new hash, so consumers that pin it must re-pin.
- **`where.json`**: before the hub residence watch is selected, a live agent
  is unclaimed with `known: false`, and an unknown agent is refused.
- **`node-self.json`**: this machine's identity-log author, own member name and
  sharing state: sharing disabled (null author and name), enabled with the name
  `Workshop machine`, and enabled with no name. The enabled cases include a
  differently named member so another machine's name cannot stand in for this
  machine's own record.
- **`node-self-box.json`**: `node.self` with the daemon id supplied as `box_id`.
- **`where-sharing-off.json`**: on a machine that has never turned sharing on, an
  agent with no claim is a verified `unclaimed` (`known: true`), because no
  other machine can hold it.
- **`where-hub.json`**: two `held_elsewhere` replies, one with a daemon ID in
  `holder_box` and one with only an identity-log member key in `holder`.
- **`where-many-hub.json`**: the same two remote agents in one batch.
- **`where-many-hub-mixed.json`**: one batch requests a confirmed local holder,
  a confirmed remote holder with `holder_box` and a display name in
  `holder_name`, then an unknown ID. Only the first two appear in the reply,
  in request order.
- **`where-archived.json`**: a signed hub claim at generation 2 names an
  archive rather than a computer. The real handler returns `status: "archived"`,
  `agent_id`, `known: true`, `epoch`, `stale` and `archive_id`, but does not
  send `holder`, `holder_box` or `holder_name`. `archived_on` is the box ID of
  the signed writer, and `archived_on_name` is null because it has no known
  member name.
- **`where-many-archived.json`**: the same archived location, followed by
  confirmed `held_here` and `held_elsewhere` rows in request order.
- **`where-many-retired.json`**: after a hub retirement and a watch `resync`,
  a batch requests the retired agent first and a live agent second. Only the
  live agent's confirmed `held_here` row appears in the reply.
- **`session-residence-archived.json`**: the archived agent's previously bound
  session returns the existing read-only `unknown` state with its agent ID,
  claim epoch and read time. It has no `held_on` or computer holder fields.
- **`where-archived-cut.json`**: the archive is sealed by `cut_id`, which equals
  `archive_id`. The reader is not the writer. It resolves the writer's box ID
  in `archived_on` to `Workshop machine` in `archived_on_name`.
- **`where-many-hub-startup.json`**: two reads while membership loading is
  parked after restart. Before residence is installed, the local agent is
  `unclaimed` with `known: false`. Once residence knows its own box ID, the
  same agent is `held_here`; the remote agent is `held_elsewhere` without
  `holder_box`. All three rows have `stale: true`.
- **`where-held-here-hub.json`**: one `agent.where` request for a live agent
  this computer holds over the hub, with no move open. The reply is
  `status: "held_here"` with `holder` and `holder_box` set to this
  computer's box ID and `holder_name` set to its display name.
- **`where-moving-hub-source.json`**: while the receiver has staged the move,
  the source reports top-level `held_here` with `moving.side: "source"` and
  `moving.step: "published"`.
- **`where-moving-hub-receiver.json`**: at the same point, the receiver
  reports top-level `held_elsewhere` with `moving.side: "receiver"` and
  `moving.step: "staged"`. Both move records include `peer`, `peer_name`,
  and `cut_id` in `moving`. The rig fixes the source worker's clock at `650`
  and the reply clock at `700`; it does not rewrite any reply fields.
- **`where-moving-hold-message.json`**: the source is `held_here` and its move
  remains `preparing` after the `data` participant refuses `agent_data.export`
  with retryable `unavailable`. `moving.hold.message` gives the participant's
  reason. Hold messages are capped at 512 UTF-8 bytes, with control characters
  replaced by spaces; a refusal without a message omits the member.
- **`register-session-runner.json`**: a Broca worker registration naming
  runner `broca`; the reply bytes have the same shape as a registration
  without one.
- **`register-session-rekey.json`**: captured from the real handler on the
  unreleased session re-key implementation after 0.1.42, with a separate
  two-agent fixture and the same fixed clock. Four records show the initial
  binding, its same-agent re-key without a root and with the required runner,
  another agent's refused re-key, and a new registration without `project_root`
  (null in the reply). Each reply keeps the bytes it had before `runner`
  became required; only the requests gained a runner.
- **`end-session.json`**: ending a worker (`found: true` with the end time),
  the repeat (the same first end time, nothing written), an unknown session
  (`found: false`), and `runner_mismatch` for a runner other than the
  recorded one.
- **`sessions.json`**: one agent's two pages at `limit: 2`: a live Broca worker
  (`active` from the reconciled liveness bucket, network `no` after `yes`) and
  an ended worker (`gone`, network `unknown` with no history), then a Pi
  historical session inserted directly without a runner (`gone`: prefrontal's
  session-liveness bucket is reconciled and doesn't list it, network
  `unknown`),
  whose page has `next_cursor: null`.
- **`session-for-runner.json`**: the live worker found by `{runner, session}`
  with its history `yes` at 700 then `no` at 710, the ended worker with no
  history (`unknown`, `[]`), an unknown pair, and a session registered
  without a runner, both `not_found` with the same shape as
  `agent.for_session`'s miss.
- **`set-session-network.json`**: the live worker's `yes` (a new entry at
  700), the same `yes` again (nothing written, the same 700), `no` at 710
  after the clock moved on, `network_history_full` for the ended worker once
  the handler filled its history with 1,024 alternating entries, and
  `not_found` for an unknown session.
- **`session-lookup-cases.json`**: nineteen additional session and fleet lookup
  records from real orchestrator registrations, without changing any older JSON
  file. The fixture imports invented head agent `agent_0000000000000201`
  (`Lookup Explorer`) with a versioned avatar, registers a rooted project through
  a Direct route, and uses the
  same fixed clock/incarnation, and registers three sessions. The populated
  session is ended through `agent.end_session`; production move export and
  receiver activation carry its metadata with `heldOn: "lookup-source-machine"`.
  No session rows are created or altered with raw SQL. The source and receiver
  origins are initialized through `check_store_origin` with fixed invented IDs.
  The project root is a canonical scratch directory at registration (including
  macOS's `/private/var` spelling); its entire JSON-escaped path is explicitly
  mapped to `/fixture/session-lookups/populated`, so Windows cannot leave a
  backslash in a suffix.

  | Record | Operation | Case / reply |
  | --- | --- | --- |
  | 1 | `agent.session_for_ref` | Found, all fields populated: runner, project root and `heldOn`. |
  | 2 | `agent.session_for_ref` | Found, root omitted at registration → `project_root: null`; no recorded runner → key omitted, not null. |
  | 3 | `agent.session_for_ref` | Unknown reference → `not_found`. |
  | 4 | `agent.session_for_ref` | Missing `ref` → `invalid_request`. |
  | 5 | `agent.session_for_ref` | Numeric `ref` → `invalid_request`. |
  | 6 | `agent.session_for_ref` | Extra `unexpected` member → `invalid_request`. |
  | 7 | `agent.session_for_runner` | Found, all fields populated: runner, root, end time, current `yes`, nonempty history and `heldOn`. |
  | 8 | `agent.session_for_runner` | Found, `project_root` and `ended_at_ms` null, current `unknown`, empty history; runner remains required. |
  | 9 | `agent.session_for_runner` | Unknown pair → `not_found`. |
  | 10 | `agent.session_for_runner` | Missing `session` → `invalid_request`. |
  | 11 | `agent.session_for_runner` | Numeric `session` → `invalid_request`. |
  | 12 | `agent.session_for_runner` | Extra `session_id` → `invalid_request`, proving it is not an alias for `session`. |
  | 13 | `agent.session_for_runner` | Existing session registered without a runner → `not_found`. |
  | 14 | `agent.fleet_identity` | Full `{}` reply: versioned avatar fingerprint, nonempty tag/labels, rooted project/workspace placement, and `logPosition: 0`. |
  | 15 | `agent.fleet_identity` | Current issued token → `unchanged: true`, no `agents` member. |
  | 16 | `agent.fleet_identity` | Previously issued token after real `agent.update_tag` → full reply with new token/generation, not a stale-token refusal. |
  | 17 | `agent.fleet_identity` | Extra `unexpected` member → `invalid_request`. |
  | 18 | `agent.fleet_identity` | Numeric `token` → full reply, **not** `invalid_request`; non-string tokens are cache misses. |
  | 19 | `agent.fleet_identity` | Bad opaque string token → full reply, not a bad-token refusal. |

  The session replies are **not the same row type**: the ref read has nullable
  `session_id` and optional/omitted `runner`; the runner read has required
  `session`, required `runner`, and adds `ended_at_ms`, `network` and
  `network_history`. Both include `incarnation`. `heldOn` is omitted unless
  finished data is remote. No reply field remains without a populated example
  for either op. Null harness/session-ID placeholder cases are not produced by
  registration, which requires both strings
  (`crates/entorhinal-module/src/sessions.rs:361-364`). Placeholders created by
  move activation have null harness/session ID and no runner
  (`crates/entorhinal-core/src/session_carry.rs:372-389`), so they cannot be
  found by runner/session. Neither lookup ever returns `runner: null`.
  Fleet identity accepts `{}` or `{token: <any JSON value>}` and denies extra
  members. Only an exact current string token returns the unchanged shape;
  stale, bad, null and non-string tokens all return the full shape. Sharing is
  off in this fixture, so `logPosition` honestly remains `0`, distinct from the
  local journal `generation`. The existing
  `test-vectors/agent-identity-reads-v1/fleet-identity.json` stays unchanged.
  It already covers absent/unversioned avatars and rootless placement; the new
  records add a populated `project.canonicalRoot`, tag and labels. No fleet
  field lacks a populated example after these additions. Nonzero log position,
  wild avatars, workspace-head/hiree roles and an empty fleet remain unsampled.
- **`register-session-head.json`**: Two OpenCode session registrations name
  their runners. Their reply shape is unchanged and does not echo the runner.
- **`sessions-head-runners.json`**: Historical rows inserted directly for a
  project's designated agent (its head) have two OpenCode sessions. The first
  `agent.sessions` read shows the core-plugin session with `runner: null`
  and the hosted session with `runner: "thalamus-harness"`. Re-registering the
  plugin session with the same harness/session ID, a new ref and that runner
  replaces its runner and re-keys its ref in place; the second read still has
  exactly two rows. All three records use clock `700` and incarnation
  `0123456789abcdef`; the complete canonical scratch root is mapped explicitly
  to `/fixture/head-project`, including in registration requests.
- **`SHA256SUMS`**: SHA-256 hashes of every JSON vector file, with
  names relative to this directory, verified by
  `served_vectors::agent_session_samples_keep_their_pinned_bytes_and_checksums`.
- **`register-session-delegated.json`**: delegated registration and reply,
  captured from the real served handler with clock `700`.
- **`sessions-delegated.json`**: the registered delegated binding returned by
  `agent.sessions`, `agent.session_for_ref`, `agent.session_for_runner` and
  `agent.session_for_harness`; every row includes `role: "delegated"`.
- **`register-session-unknown-role.json`**: unknown role `worker` refuses
  `invalid_request`, leaving the binding and its network history unchanged.
- **`sessions-open-roles.json`**: one agent's `agent.sessions` page with
  `open: true` holding a head session and a delegated session side by side.
- **`sessions-watch-roles.json`**: the same pair behind
  `agent.sessions_watch` with `open: true`: the opening resync lists both
  rows, then ending the delegated session reports it as removed.

List and watch rows carry `role` only as `"delegated"`; head rows omit the
member entirely instead of sending `null`. Every row carries
`registered_at_ms`; the head row registers first (older) while the
newest-first order lists the delegated row first, so readers must use `role`,
not position.

## SHA-256 hashes

| File | SHA-256 |
| --- | --- |
| `for-session.json` | `dd41914934a9b85b35670a815bef17de84752d8da7d05a1bf8833f3edbd1996b` |
| `register-session.json` | `588c130a747d1fcbd4fac6d765ae09cac4ab15f8b54328e8562f64379dc90335` |
| `session-for-ref.json` | `3e9e99950c167a2b2c5b3315fca35d353f50bc29e8ad93afe616c15e7cb703f6` |
| `where.json` | `cb9931afebf82037605a860ec4133a67782b3a3ac61904469a3a0a97c03d10e4` |
| `where-sharing-off.json` | `0b8fe82664439e2eb38e0816f900c08f7822bdfe29373a77579cfbbd080c6b63` |
| `end-session.json` | `7d03afb09ac7a666435b4f0e6d4c47ee5a9219ad0d222c7e7ff7eccad830aff1` |
| `register-session-runner.json` | `d339d3fb4f05b87b05a779be0a3898cc43f58a2f32ae45bfc7fa17216321745d` |
| `session-for-runner.json` | `b62878e6c91d98cc81ff0f993205edd4a88b5eaf49d649bab81feca02696203e` |
| `sessions.json` | `e9b77127661e0352b508d923c5cd2e718c0b14c63662b8b2cb8e2f8b872f79e1` |
| `set-session-network.json` | `f2e4ff6c3739bb925ea2dde0500b81ebd2037dba1854f08a36af6eb1b4a40274` |
| `register-session-rekey.json` | `f6e3f17df91604b9d5fabbe41892552d66ea3a099dc299ad70bb159e8fd629ff` |
| `sessions-held-on.json` | `12d112208ca459bd80dab2f1956a8ad1a4661e7d8f4210a64c6733199b8c5329` |
| `sessions-open.json` | `01d785e934526b457d9f958ac94d8a0829526729e0f418e114ea8faab3a86af7` |
| `session-lookup-cases.json` | `5e2a306b6a05bd4ab1c922c0c57541d16e3fb33c2c403a797fe5a34edb774107` |
| `sessions-head-runners.json` | `456de5746366ed03ada08c35716f042393fe5e3cac00a018db10687a6f72f99e` |
| `node-self.json` | `bda136c8fd751a28a70d452f8cf4b48bf1700774fc5eeffde8abe39d96b38e08` |
| `sessions-watch.json` | `980cd6b43063981601f7b7e325d9108f120aa8e075df67355a2d1b93efb0af1e` |
| `register-session-head.json` | `38d4b5ac7070f44856422f535fb4ace19c7fe00c9d68c607d71db5a6b907a52f` |
| `register-session-missing-runner.json` | `7267f45c056a0f4943d7a7f4008782b75d151095ecc8e2f046ed0714b6554d29` |
| `node-self-box.json` | `00bcf6099d11a10ce63c551c24cd49f6dfc536d1dd3169d9a4500f0605894efd` |
| `register-session-delegated.json` | `515608c3f46f5a8ac20a9dca47e7cd9d79cc13c43d2459434694b41bccf6660e` |
| `sessions-delegated.json` | `b210b3e6b3e0530cf0cb0cf8be597a2ea76ef72dea342a7de3d294abb2511c16` |
| `register-session-unknown-role.json` | `f238eded045694910731007b61e3af2842b244be9fc3b166e26725b9092f00ee` |
| `where-moving-hold-message.json` | `3fa915d8449a8314526d7961b11a9fd01920f8b911be64bc9d57d7435de08a8f` |
| `where-archived.json` | `d2597648a3618289a8aa819f338117827ae261213657677dc355f843b08cf160` |
| `where-many-archived.json` | `f9a481e446dd06aa1e377b47a2191fe6099e69cd4e82ab2eca1970f7ee59ad53` |
| `where-many-retired.json` | `5dcd90991b978c0d4ff8133adf67016a0c4529ba1dc774e288785eea306458f0` |
| `session-residence-archived.json` | `609e68cfc2ee4ab81680028cd40751b36190f95c351aeecad4ef85a0373119b0` |
| `where-archived-cut.json` | `22ceacf52c5057a742bf8f090fa98d6f7040cd78db20838547117a9c76937544` |
| `where-held-here-hub.json` | `37643e6eb8d128a89a49fe171f13e5254f324c483a4580d7ce58142df520bc65` |

## Reproduce and verify

The delegated lookup replies are also decoded and re-encoded through
`cortexkit-agent-identity` 0.1.3 in
`served_vectors::session_role_published_identity_types_drop_role`. Its
`AgentSessionForRefReply`, `AgentSessionForRunnerReply` and
`AgentSessionForHarnessReply` types accept the replies but drop `role` on
re-encoding. They do not round-trip these new records exactly. The existing
exact-roundtrip checks are unchanged; no dependency or reply is altered to
hide the missing field.
`served_vectors::agent_identity_published_records_roundtrip_exactly` does not
cover `agent.sessions`.

From the repository root, generate the vector files with:

```sh
ENTO_WRITE_SERVED_VECTORS=1 cargo test --workspace --all-targets --locked session_records_match_published_files -- --nocapture
ENTO_WRITE_SERVED_VECTORS=1 cargo test --workspace --all-targets --locked session_lifecycle_records_match_published_files -- --nocapture
ENTO_WRITE_SERVED_VECTORS=1 cargo test --workspace --all-targets --locked session_rekey_records_match_published_files -- --nocapture
ENTO_WRITE_SERVED_VECTORS=1 cargo test --workspace --all-targets --locked served_vectors::session_lookup_cases_match_published_file -- --exact --nocapture
ENTO_WRITE_SERVED_VECTORS=1 cargo test --workspace --all-targets --locked served_vectors::sessions_head_runners_match_published_file -- --exact --nocapture
ENTO_WRITE_SERVED_VECTORS=1 cargo test --workspace --all-targets --locked served_vectors::node_self_records_match_published_file -- --exact --nocapture
ENTO_WRITE_SERVED_VECTORS=1 cargo test --workspace --all-targets --locked served_vectors::node_self_box_record_matches_published_file -- --exact --nocapture
ENTO_WRITE_SERVED_VECTORS=1 cargo test --workspace --all-targets --locked served_vectors_sessions_watch_records_match_published_file -- --nocapture
ENTO_WRITE_SERVED_VECTORS=1 cargo test --workspace --all-targets --locked session_role_records_match_published_files -- --nocapture
```

The live hub samples require `nats-server` on `PATH`. Regenerate the new
hub location files and the hub location watch under `fleet-watch-v1` with:

```sh
ENTO_WRITE_SERVED_VECTORS=1 cargo test --workspace --all-targets --locked hub_residence_ -- --nocapture
```

Without the write flag, these live tests compare the captured bytes with the
published files.

`where-archived.json`, `where-many-archived.json`, and `where-archived-cut.json`
were re-recorded to include the writer fields on archived locations. Neither
field is sent if the verified record lacks a writer box ID. The held rows in
the batch and the session-residence sample are unchanged.

To regenerate the two archive location samples without a cut and the
session-residence sample, use the narrower filter:

```sh
ENTO_WRITE_SERVED_VECTORS=1 cargo test --workspace --all-targets --locked -- hub_residence_archived_reads_match_served_vectors
```

The archived location with a cut has its own test:

```sh
ENTO_WRITE_SERVED_VECTORS=1 cargo test --workspace --all-targets --locked -- hub_residence_archived_with_cut_reads_match_served_vector
```

`agent.where_watch` keeps its cursor-only `resync` notice when a location becomes
archived; reread `agent.where_many` for the archived row. See the
[archive watch recording](../fleet-watch-v1/where-watch-archived.json).

To regenerate the batch sample that omits a retired agent:

```sh
ENTO_WRITE_SERVED_VECTORS=1 cargo test --workspace --all-targets --locked -- hub_residence_where_many_omits_retired_agent_after_watch_resync
```

Refresh their hashes from the repository root with:

```sh
python3 - <<'PY'
import hashlib
from pathlib import Path
root = Path('test-vectors/agent-sessions-v1')
names = [line.split()[1] for line in root.joinpath('SHA256SUMS').read_text().splitlines()]
root.joinpath('SHA256SUMS').write_text(''.join(
    f'{hashlib.sha256(root.joinpath(name).read_bytes()).hexdigest()}  {name}\n'
    for name in names), encoding='utf-8')
PY
```

Without `ENTO_WRITE_SERVED_VECTORS=1`, the non-ignored session, lifecycle,
re-key, lookup-case and node-self tests regenerate their JSON from the real handler and
compare the bytes against the published files on each run. Verify the new file
with both Cargo's test runner and nextest:

```sh
cargo test --workspace --all-targets --locked served_vectors::session_lookup_cases_match_published_file -- --exact
cargo test --workspace --all-targets --locked served_vectors::node_self_records_match_published_file -- --exact
cargo nextest run --workspace --all-targets --locked -E 'test(served_vectors::session_lookup_cases_match_published_file)'
```

## Harness session lookup

`agent.session_for_harness` accepts exactly `{harness, session}`: a 1–32-byte
harness and a 1–256-byte session id. Unknown fields, missing or wrongly typed
fields, and out-of-bounds strings refuse `invalid_request`. An unknown pair
refuses `not_found`. Reads are open to every principal and do not require a
recorded runner.

**`session-for-harness.json`** contains five real-handler records, in order:

1. A runner-bearing Pi session, with current network `no` and history `yes`
   at 700 then `no` at 701. Its reply is identical to the runner lookup reply.
2. A historical OpenCode session with ID `head`, inserted directly without
   a runner: the reply includes `runner: null`.
3. An ended session whose data is held on `source-machine`, with `heldOn`
   and `ended_at_ms: 710`.
4. An unknown session (`not_found`).
5. An extra `session_id` field (`invalid_request`).

The reply has exactly the `agent.session_for_runner` shape: `agent_id`, `runner`,
`session`, `harness`, `ref_kind`, `ref`, `project_root`, `ended_at_ms`, `network`,
`network_history`, `incarnation`, and optional `heldOn`. Every project path in
this file is normalized to `/fixture/project`, including JSON escaping of native
paths, so the published bytes do not depend on the operating system.

Runner-bearing replies round-trip through
`cortexkit-agent-identity::AgentSessionForRunnerReply`. Version 0.1.1 of that
crate requires a runner and cannot decode the null-runner success record; the
test asserts that record's exact shape instead. The crate needs a nullable-runner
reply type for this operation. No dependency is changed.

Generate only the new file, leaving the earlier samples untouched:

```sh
ENTO_WRITE_SERVED_VECTORS=1 cargo test --workspace --all-targets --locked served_vectors::session_for_harness_records_match_published_file -- --exact --nocapture
```

Run the same command without `ENTO_WRITE_SERVED_VECTORS=1` to compare the
handler's bytes against the published file. Its checksum is appended to
`SHA256SUMS` and included in the refresh script above.

SHA-256: `32ec4b73a8571b8d534b76c4858d4d0190063c8343fe5aea5f2630e50a2c9544`.
