# Connector home

Plexus uses Entorhinal's `watch.github` lease for fleet-wide GitHub polling and
webhook relays, and the `connector_home` lease for acting as the GitHub bots.
Each lease limits its work to one computer, so it isn't done twice. Catalog
plugins, added MCP servers and search use each computer's own sign-ins and owe
nothing to the fleet, so they run on every computer without the lease (see
[Effect-path census](#effect-path-census)). Plexus opens one management route
to the exact module id `entorhinal` as `reserved:plexus` and keeps a watch open
on it:

```
{"method":"role.lease","params":{"role":"connector_home"}}
```

Each notice carries `seq`, `gen`, `holding`, `issued_at_ms` and
`valid_for_ms`, plus `handback: true` when another computer asks for the role
(a missing `handback` means false). Plexus acks every notice, `holding: false`
included, with `role.lease.ack {role, seq}` on the same route; Entorhinal renews
the holder's record only while it receives those acks. Notices arrive about
every 20 seconds. On the shared hub, `role.read` answers `held_here: true` only
while such a lease is live, so reading the role without holding the lease is
never enough.

The acting window ends at `issued_at_ms + valid_for_ms` on the OS boot clock
Entorhinal uses: `CLOCK_BOOTTIME` on Linux, `CLOCK_MONOTONIC` on macOS and
`GetTickCount64()` on Windows, in milliseconds. Plexus never uses wall time
or Rust's `Instant`, which on macOS does not count sleep. A notice admits
effects only after Plexus has acked it and journaled its generation. The
highest generation seen is kept in the store's `connector_home_generation`
table, so a restarted Plexus refuses to act under an older generation.

An act is one outgoing vendor leg (a REST or MCP request, an installation-token
fetch, a relay connect). Right before a leg is sent, the gate asks the store
whether the leg's connection needs the lease (`connector_home_lease`, the one
shared check; see the census). A leg on a connection that needs it requires a
holding lease with at least 5 seconds left and takes a permit for the leg's
lifetime. That leg's timeout is then the smaller of its configured timeout (for
example the 30-second REST timeout) and the time left on the lease, so no leased
leg outlives the acting window. A leg on a connection that needs no lease goes
out with neither a permit nor the clamp. While renewals arrive, the window stays
above about 25 seconds; it only runs down when renewals stop, which is when
Plexus must stop its leased acts. Waiting
(approval holds, the search chain, gaps between polls) is not an act. The
relay's established-socket controls (ack, ping, pong, close) are transport
control, not acts. The relay socket is dropped as soon as the lease stops
holding.

On `handback: true`, Plexus acks, starts no new leased leg, waits for in-flight
permits to settle or for the deadline, then calls
`role.lease.yield {role, gen}` on the watch's route. `yielded: true` stops
service at once; `yielded: false` keeps the lease, and service resumes only on a
fresh holding notice. If the watch ends, a reply is malformed or the store cannot
journal a generation, Plexus stops admitting and reopens the watch after three
seconds.

### Which computers ask for the lease

Entorhinal gives an unheld role to the first computer that asks, so Plexus asks
only while this computer has a GitHub credential it could use. Any one of these
is enough:

- The vault's `credential.list_scoped` lists an active `github_app:*` record
  that an enabled handle uses, or one whose App metadata is valid. The App
  doesn't have to be imported yet.
- The credential of a live operator GitHub connection resolves.
- `apikey:github` resolves, even before a connection uses it.

A credential that isn't set up in Plexus yet counts because importing the first
App and adding the first operator GitHub connection both need the role.

A computer that doesn't qualify never opens the lease route. Health's
`connectorHome` and `connector-home status` then report `candidate: false` with
a `candidateReason`: `github_credentials_unavailable` when there is no such
credential, or `github_credentials_unreadable` when the store or the vault gave
no answer. Not being a candidate does not degrade health.

Plexus checks again every 30 seconds, when a GitHub handle is imported,
enabled, disabled or deleted, and when GitHub watching becomes ready or stops
being ready. After a failed read it checks again after 3 seconds. While this
computer holds the role, a failed read changes nothing, so a vault restart
doesn't move the role. A definite answer that no credential is left stops new
leased acts at once and closes the route. Calls already sent finish within the
lease time they started with.

The separate `watch.github` lease controls polling and both webhook relays. To
ask for it, the computer needs a ready watch mirror, the GitHub and relay keys,
and the connections and poll grants for the watches. A failed key or store read
while the computer holds `watch.github` leaves its admission and health
unchanged. Plexus warns once during consecutive failed checks and retries after
three seconds instead of thirty. Without a grant of the lease, the same failed
reads keep the route closed; `metrics.watchGithub` reports `candidate: false`
with `github_keys_unreadable` or `watch_state_unreadable` as `candidateReason`.
Definite losses, such as a removed key, required sign-in or missing poll grant,
still close the lease route and stop admitting new work.

An Entorhinal that answers `role.lease` with `unknown_method` or `unsupported`
predates leases. Plexus then logs once and falls back, for the rest of the
process, to the earlier admission rule: `role.read` read at boot and every 30
seconds, admitting only `known: true`, `held_here: true`, `stale: false`. Any
other refusal or a transport failure means not holding, never the fallback.

`role.read` still serves `ck-plexus-admin connector-home status` and the
health report. Health's `connectorHome` metric includes the role-read state
(`held`, `not_held`, `unknown`, `integrity_failed`), epoch, source,
`holder_name`, integrity `code` and `checkedAt`, plus
`lease: {holding, gen, deadline_in_ms, handback, yield_pending}`. Plugins,
added servers and search run with or without the lease, so the summary names
only GitHub watching. When Entorhinal confirms that a peer holds a live lease,
health is not degraded and reads "Standing by: <holder> watches GitHub."
("another computer" when the holder has no name). In every other state without
the lease (nobody holds it, unknown, `integrity_failed`) nobody may be watching
GitHub, so health is degraded with `connector_home_not_held` and reads "Not
watching GitHub yet: Agents and Projects hasn't given this computer the GitHub
watching role." State transitions are logged.

## Rollout — pending: run at deploy

Leases need Entorhinal 0.1.82 or later; the earlier role-read rule needs
0.1.25 or later. Deploy Plexus with this cutover. Then **the
operator runs `ck roles take connector_home` within the minute**, on the machine
that should be the connector home; the command asks you to verify it's you. Plexus refuses outside
effects until it holds the lease. Plexus no longer reads or takes claims
through Engram; only Entorhinal serves its connector-home reads.

```
ck-plexus-admin connector-home status --subc <connection-file>
ck roles take connector_home
```

Status is answered only to the operator's own local connection (`direct`), not
to a call carried by another module. It reads `role.read` and prints the reply and the current gate, including the
lease and `admitted`: whether Plexus would send an outside effect right now. The
role read can say `held` while Plexus still refuses, for example before its first
lease notice is acknowledged. `ck-plexus-admin connector-home claim` is
removed and refuses by name, directing the operator to `ck roles take
connector_home`. Plexus never takes the role: Entorhinal's `role.take` is
Direct-only, asks you to verify it's you, and refuses `reserved:plexus`.

Moving connector state still requires carrying `store.db` and
`grant-revocations.jsonl` together; taking a role does not transfer the store.

## Effect-path census

One store check, `PlexusStore::connector_home_lease`, decides whether an act
needs the lease, by the connection the act belongs to. A connection needs no
lease only when every stored row with its id is either a catalog plugin install
(a `catalog_plugin_installs` row whose connection is owned by
`catalog_plugins::OWNER` under the installed key, which covers added MCP
servers) or a search-provider connection (an app key of a web search provider
or of grep.app). An unknown connection, a shared id with any other row, or a
store failure needs the lease. Tools are decided by the lease column of
`TOOL_EFFECTS`; a tool missing from it, or a call whose connection cannot be
found, needs the lease.

### Needs the lease

While this machine does not hold the connector-home lease, each entry point below
refuses before doing any work. The refusal is `connector_home_not_held`, with the
state, epoch and holder name where known, and `transmission: not_sent`:

| Entry point | Effects behind the gate |
| --- | --- |
| Scheduler pass, GitHub-watching tasks | Trigger-subscription polls, outside-repository watch housekeeping, repository-ownership reconciliation, bot receipt sweeps |
| Bus-woken repository-ownership reconciliation | Same reconciliation, woken by a registry change |
| Webhook relays (main and GitHub Apps) | Relay connect |
| `github.bot_request` | Receipt reservation, ownership pre-reads, governed write legs |
| `github_read` | Governed vendor reads; `github.bindings.list` only reads Plexus's store and is exempt |
| `github_react`, `github_watch` | Bot reactions; watch reads and polls |
| `github.handle.import`, `.probe`, `.bind` | Installation reads and credential resolution |
| `plexus.admin.issue_ticket`, `.rebind_credential` | Vault credential proof |
| GitHub App import, turning on automatic policy changes, manifest binding | Vault App import and the relay's App ID check, `plexus.admin.agent_policy.enable`, manifest binding passes |
| Acts on operator GitHub connections (`conn-github-*`) and any unclassified connection | `invoke.call`, approval execution, `requests.deny`, `tool.withdraw`, health probes, write reconciliation read-backs and every vendor leg on them |

### Runs on every computer

These acts use the computer's own sign-ins, take no lease permit, and keep
their configured timeouts:

| Entry point | Effects |
| --- | --- |
| Named plugin tools and `invoke.call` on a plugin or search-provider connection | Catalog freshness and discovery, authorization and reservation, vendor dispatch |
| `requests.approve`, `requests.deny`, `tool.withdraw` on such a connection's request | Approval decision and execution, consent-card withdrawal |
| `connections.connect` with a ticket for such a connection | Ticket consumption and connection discovery |
| `web_search`, `github_code_search` | Backend, cache and rate-limiter admission, provider and public search |
| Search provider connections | Vault-key auto-connect, `plexus.admin.add_web_search_provider`, search-card withdrawal retries |
| Added MCP server discovery | Tool listing after an add or sign-in |
| Fonso bot policy and bot grants | Reads and watches of this computer's vault, catalog rechecks, and applying the result to this computer's store |
| Scheduler pass, per-connection tasks | Health probes, write reconciliation read-backs and waiting-approval retries on such connections |
| Scheduler pass, local tasks | Event, search-card, ceremony, audit and reservation retention, the retired-Fonso sweep, store health, search-declaration reconcile, transport pool sweeps |
| Bus outbox session | Event publishing, plugin-access notices, search route facts, Entorhinal change wakes, card settlements and grant revocations (read from this computer's own JetStream); plugin use reports to Agents and Projects |

The scheduler pass classifies every task (`PassTask::lease`): GitHub-watching
tasks skip without the lease, per-connection tasks ask the governance guard for
each connection, and local tasks always run.

Vendor reads, discovery, handle setup, vault proof and consent-card withdrawal
are effects too, even when they do not write to a vendor. Core governance asks
the guard with the act's connection before reservation, approval execution and
revalidated dispatch, so a long scheduler pass cannot continue reserving or
sending leased calls after the lease stops holding. This is an admission fence,
not cancellation of a call already sent.

Store-only operations remain available: connections/catalog/request/event
list/show, bindings reads, event registration and acknowledgment, grant/policy
management and action review. Startup catalog ingest and transport endpoint
registration perform local setup without vendor dispatch. The connector-home
management status remains open even while the daemon is unknown.

Tests use a peer double for every reply state and failure, and the conformance
harness supplies an Entorhinal management-surface double over real subc
RouteBind and route calls. It admits only daemon-attested `reserved:plexus`,
checks the exact `role.read` wire body, and exercises status and refusal of the
removed claim operation. A source scan checks that the removed claim
operations stay absent, and its own tests prove it catches one put back. Entorhinal's published lease samples (tag `role-lease-v1.4`)
are vendored byte for byte in `crates/plexus-module/tests/fixtures/role-lease-v1/`
and driven through plexus's real lease client. Entorhinal will publish `role.read` replies produced by its
own handler; they go, byte for byte, in
`crates/plexus-module/tests/fixtures/entorhinal-roles/` so plexus's decoding is
checked against real output. Until that file exists, the loader test skips with
a message.
