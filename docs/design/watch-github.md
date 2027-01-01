# One computer watches GitHub

Plexus uses Entorhinal's `watch.github` lease to keep fleet-wide GitHub work on
one computer, so it isn't done twice: trigger-subscription polls of GitHub
connections, both webhook relays, outside-repository watches, the watch mirror
and hub events, and repository-ownership reconciliation. It is the only role
Plexus declares. Everything else runs on every computer (see
[Work that needs no role](#work-that-needs-no-role)).

Plexus opens one management route to the exact module id `entorhinal` as
`reserved:plexus` and keeps a watch open on it:

```
{"method":"role.lease","params":{"role":"watch.github"}}
```

Each notice carries `seq`, `gen`, `holding`, `issued_at_ms` and
`valid_for_ms`, plus `handback: true` when another computer asks for the role
(a missing `handback` means false). Plexus acks every notice, `holding: false`
included, with `role.lease.ack {role, seq}` on the same route; Entorhinal renews
the holder's record only while it receives those acks. Notices arrive about
every 20 seconds.

The acting window ends at `issued_at_ms + valid_for_ms` on the OS boot clock
Entorhinal uses: `CLOCK_BOOTTIME` on Linux, `CLOCK_MONOTONIC` on macOS and
`GetTickCount64()` on Windows, in milliseconds. Plexus never uses wall time
or Rust's `Instant`, which on macOS does not count sleep. A notice admits
work only after Plexus has acked it and journaled its generation. The
highest generation seen is kept in the store's `connector_home_generation`
table, one row per role, so a restarted Plexus refuses to act under an older
generation. The table's name and any row for a role Plexus no longer uses are
left as they are, because removing them would need a store migration.

A leg is one outgoing request (a REST or MCP request, an installation-token
fetch, a relay connect). Right before a leg is sent, the gate asks whether it
serves GitHub watching. A watching leg needs a holding lease with at least 5
seconds left and takes a permit for its lifetime. Its timeout is then the
smaller of its configured timeout (for example the 30-second REST timeout) and
the time left on the lease, so no watching leg outlives the acting window. Any
other leg goes out with neither a permit nor the shorter timeout. While renewals
arrive, the window stays above about 25 seconds; it only runs down when renewals
stop, which is when Plexus must stop watching. Waiting between polls is not a
leg. The relay's established-socket controls (ack, ping, pong, close) aren't
either. The relay socket is dropped as soon as the lease stops holding.

Without the lease a watching call is refused with `github_watch_not_held` and
nothing is sent. The poll is deferred: its subscription stays active and its
cursor doesn't move. Core governance asks the same guard before reservation and
dispatch, so a long scheduler pass can't keep polling after the lease stops
holding. This is an admission fence, not cancellation of a call already sent.

On `handback: true`, Plexus acks, starts no new watching leg, waits for in-flight
permits to settle or for the deadline, then calls
`role.lease.yield {role, gen}` on the watch's route. `yielded: true` stops
service at once; `yielded: false` keeps the lease, and service resumes only on a
fresh holding notice. If the watch ends, a reply is malformed or the store cannot
journal a generation, Plexus stops admitting and reopens the watch after three
seconds.

## Which computers ask for the lease

Entorhinal gives an unheld role to the first computer that asks, so Plexus asks
only while this computer could do the work. It needs a ready watch mirror (its
local copy of the watches every computer shares), the GitHub and relay keys, and
the connections and poll grants for the watches. A connection counts while it is
active or degraded: a later health probe can clear `degraded` without anyone
acting, so one failed probe must not move the role. A connection that needs a new
sign-in, is pending or revoked, or is missing makes the computer ineligible.

Where the watching connections were made from the person's own GitHub key in the
vault, and at least one of them is in use, only that key is required. Polling
alone is the normal way there; relay keys are used as soon as they exist. Such a
computer also stays eligible without a connection that the person removed.

A computer without the key can ask as well when it has the sign-in for the events
of CortexKit's GitHub app (`relay-own:github`, or the shared `relay:github`), and then needs no connections or poll
grants. It asks only while no active watch, in the shared list or its own, needs a
key, because it couldn't go on with that watch. A watch made for a key that this
computer saw leave the vault doesn't count: it ends when somebody holds the role.
When the key is there but needs a new sign-in, no computer can poll with it, so the
app is enough even though the key's watches are still active. The known limit is two
computers with different keys under `apikey:github`: the one with the refused key
can then take the role from the other one.

[Provisioning](../rollout/github-watch-provisioning.md) sets the connections up on another
computer. A computer that doesn't qualify never opens the lease route; health
then reports `candidate: false` with a `candidateReason`.

Plexus checks again every 30 seconds and when the watch mirror becomes ready or
stops being ready. After a failed key or store read it checks again after 3
seconds. While this computer holds the role, a failed read changes nothing, so a
vault restart doesn't move the role; Plexus warns once during consecutive
failures. Without the lease, a failed read keeps the route closed with
`github_keys_unreadable` or `watch_state_unreadable` as the reason. Definite
losses, such as a removed key, a required sign-in or a missing poll grant, close
the lease route and stop new watching legs. Calls already sent finish within the
lease time they started with.

## Following one item for an automation

An automation can ask to be told about one issue, one pull request or a
repository's releases, for example when a pull request is merged. Automations
calls `github_watch ensure` for it once and then only waits, so the reply has to
be a promise that holds. Every computer answers it, also one that doesn't watch
GitHub. The checks run in this order:

1. The automation follows the item already. It gets the expiry of that watch
   back. The watch is a shared record, so this needs neither a key nor a
   permission on the computer that is asked.
2. The Fonso hears of the repository anyway: `existing`, and nothing is created.
   This is the verdict of `github.repository.coverage`, but for the asked kind
   alone, because a polled watch reads one kind. CortexKit's GitHub app brings
   all three. It is a yes exactly when `events_get` shows this Fonso those
   events.
   A former name of a repository that CortexKit's GitHub app sees is refused with
   `repository_renamed`. The app's events carry the present name, and a change
   has one notice, so an automation that waits for the former name would miss it.
   `current_name` says the present one if the repository belongs to the Fonso.
3. Everything else gets an outside watch, which is a watch of single items for
   one flow. That includes a repository that only other projects of the same
   person have, whose events only the Fonsos of those projects see. An outside watch needs a GitHub
   key on the computer that is asked, a public repository and an item that
   exists, and there can be 5 of them per Fonso and 25 overall. It lasts at most
   30 days. A private repository is refused at once.

When Agents and Projects doesn't answer, for example while it is updated, the
question waits up to 12 seconds, because an automation asks once and can't wait
by itself.

Sometimes Agents and Projects can't say what belongs to the Fonso, for days if a
project has a folder that can't be looked into. Then the third step is tried,
too, because a public repository can be followed whoever has it, and a watch
that turns out not to be needed does no harm. Only where it ends in a refusal
that would be wrong for a repository of the Fonso's own, the answer is
`agent_projects_unavailable`, which is retryable. These are
`repository_not_public`, `grant_missing` and the limit of 30 days: such a
repository may be private, needs no key on this computer and can be followed for
longer.

So the same issue can have an outside watch and an ordinary one of the whole
repository. While the ordinary one is active on a connection that is still
polled, the outside one isn't polled. It only gives the flow the right to read
the events, whoever found them. The ordinary poll reads every item anyway, and it
also finds out who acted. When the ordinary watch stops, the outside one is due
at once and goes on from its own position. It reads changes again that the
ordinary one found meanwhile, but a change has one key and therefore one notice.
CortexKit's GitHub app doesn't replace the poll. Its watch has no poll that could
make up for events the relay lost.

The question whether the repository is still public goes on in any case. It is
due again after 50 minutes, before the answer stops counting at one hour. If the
only thing blocking an event read is the fresh answer, `events_get` returns
`public_check_pending` with `retryable: true`. Unknown events and events the flow
isn't entitled to read still return `event_not_visible`. Without an answer, for
example because the computer was off, the watch only pauses. It ends early when
GitHub says that the repository is private or that the name belongs to another
one. The relay delivers to
the ordinary watch and never to an outside one. An outside watch never tells of
what happened before it was made.

## A repository in several projects

A person can have folders of one repository in several projects, on the same
computer or on different ones. The Fonsos of each hear about it. Nobody chooses
among the projects, and none of them is asked.

- A watch has one project as its label, `project_id`, and the others beside it in
  `other_projects`, a sorted list. A new watch takes the first in alphabetical
  order as its label, or the label that the repository's other watches have. A
  label stays as long as its project has the repository. Then another one takes
  its place, and the watch goes on where it was.
- A project joins at once. It leaves at once when its folder on this computer has
  another `origin` or is gone, after three days when only another computer had the
  repository, and not at all while one of its folders can't be read. Only when the
  last one leaves does the watch end, or lose its label if it doesn't rest on the
  key alone.
- A label that a person set with `events op=set_project` stands alone while
  several projects have the repository.
- The shared record of a polled watch has `other_projects` as an optional member.
  An older computer that watches GitHub leaves it out, and it takes a second
  project for a reason to end the watch. The next pass of a newer computer puts
  both right.
- The watch for builds follows the watch for issues. CortexKit's GitHub app has
  watches of its own, which every computer makes by itself by the same rules.
- What a repository was called before counts too, as far as the app's list knows
  it. When one project has the old address and another one the new address, the
  app has one watch for both. With a key each address is polled, and both watches
  belong to both projects.

An event keeps the projects that its watch had when it was stored, and it carries
them to the other computers in `headers.other_projects`. It never changes later: a
project that joins hears about the next event. The
[event page](github-event-envelope-v2.md) says how it is announced to each.

Writing is different. A repository has at most one bot, so one that several
projects have is offered to none of their bots by itself.

## Taking the role

The operator moves the role with `ck roles take watch.github --reason "…"` on
the computer that should watch GitHub. Plexus never takes it: Entorhinal's `role.take` is
Direct-only, asks for Verify it's you, and refuses `reserved:plexus`.

## Health

Plexus reads `role.read` at boot and every 30 seconds, for health only; the
answer never admits work. `metrics.watchGithub` includes the role's state (`held`,
`not_held`, `unknown`, `integrity_failed`), epoch, source, `holder_name`,
`held_elsewhere`, integrity `code`, `checkedAt`, `candidate`, `candidateReason`
and `lease: {holding, gen, deadline_in_ms, handback, yield_pending}`. SUBC's
placement scripts read `candidate`, `lease.holding` and `state`.

When Entorhinal confirms that a peer holds a live lease, health is not degraded
and reads "Standing by: <holder> watches GitHub." ("another computer" when the
holder has no name). When this computer is a candidate and nobody is confirmed
to hold the lease, health is degraded with `github_watch_not_held` and reads "Not
watching GitHub yet: Agents and Projects hasn't given this computer the GitHub
watching role." A computer that isn't a candidate is not degraded by this. State
transitions are logged.

## Work that needs no role

| Work | Rule |
| --- | --- |
| Calls, approvals and health probes on operator GitHub connections (`conn-github-*`) | This computer's own store and sign-in; grants, policy and approval apply as for any connection |
| `issue_ticket`, `add_write_connection`, `add_poll_connection`, `grant_label`, `rebind_credential` and the other ceremonies | Same |
| Reading the vault's view of the bots and applying it | Same |
| Catalog plugins, added MCP servers, `web_search`, `github_code_search` | Same |
| Write reconciliation, waiting approvals, receipt sweeps, retention and polls of connections other than GitHub | Same |
| A Fonso's GitHub bot work | Runs where the Fonso lives |
| Setting up a Fonso's GitHub bot: `github.handle.import`, `.probe`, `.bind`, `onboard_github_bot`, the automatic import of vault-created Apps, repository cards and bindings | Runs where the Fonso lives |

Where a Fonso lives comes from `AgentRegistry::bot_residence`, read fresh from
Agents and Projects. Only `Local` admits, and this store's own record of a move
must agree. App keys can be in the vaults of several computers; because a Fonso
lives on one at a time, one computer sets up its bot and asks for its
repositories: it sends the vault one complete list per bot, and the vault files one
card for it. A bot whose Fonso isn't known to live here gets no list, because an
empty one withdraws its open card.

A Fonso without a residence record gets the status `unclaimed`. When that answer is
known, fresh, at epoch 0 and without a holder or an open move, Plexus also asks
`node.self`. With `sharing: "disabled"` no other computer can hold the Fonso, and it
counts as `Local`. With sharing on, every computer can get the same `unclaimed`
answer, so it says nothing about where the Fonso lives.

While a Fonso is moving, neither computer sets its bot up. The old one has frozen
or released it. The new one keeps it staged until the move is activated or
aborted, although Agents and Projects can already place the Fonso there: a row
written in between would make the activation refuse for good. The end of the move
wakes the App import, the repository cards and the grants view.

A command a person runs refuses before it asks for Verify it's you: `agent_moved` when
the Fonso lives elsewhere or its bot was archived, `agent_moving` (retryable)
during a move, and `stale_authority` (retryable) when Agents and Projects can't
answer or doesn't list the Fonso here. Import, bind and onboard check again after
the confirmation.

Background setup skips the bot, logs the first skip per bot and tries again: the
App import after 15 minutes when the Fonso isn't here, or when agents change, and
after a minute when it is moving or can't be placed. Each call to Agents and
Projects is bounded to 3 seconds, and a pass stops asking after the first call
that gets no answer. A refused or unreadable answer for one Fonso doesn't stop
the others.

A vault grants view may list a bot that isn't set up on this computer. Plexus
leaves a bot out when its Fonso lives elsewhere, was deleted or is unknown to
Agents and Projects, and applies the rest. A bot that is moving keeps the bindings
it has. A listed bot whose Fonso lives here but has no enabled handle refuses the
view, because its setup is incomplete. If Agents and Projects can't say where the Fonso lives, the previous
bindings stay and the next pass tries again.

## Fixtures

Entorhinal's published lease samples (tag `role-lease-v1.4`) are vendored byte
for byte in `crates/plexus-module/tests/fixtures/role-lease-v1/`, and its
`role.read` samples in `crates/plexus-module/tests/fixtures/entorhinal-roles/`.
Some were recorded for the role `connector_home`; replies have the same shape
for every role, so tests change only the name before they drive Plexus's reader
and lease client with them.
