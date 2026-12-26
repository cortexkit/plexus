# GitHub webhook relay consumer

Plexus connects outward to the GitHub webhook relay's WebSocket endpoint while
holding the `watch.github` lease, and authenticates with a relay credential read through
the existing scoped vault credential reader. The credential is opaque: neither
application diagnostics nor WebSocket transport tracing may print it. The relay
URL has no environment override; local WebSocket fixtures supply an explicit URL
in tests.

## Delivery and reconciliation

Migration 46 adds only `relay_cursor(source, stream_id, committed_seq)`. A hello
must match the dialled source before events or acknowledgments are accepted. A
new stream resets the cursor and schedules a full reconcile. The relay retains
unacknowledged frames for seven days; if its oldest buffered sequence skips past
Plexus's committed sequence, or its last ack is ahead of the local store, Plexus
also schedules a reconcile, including when an older store has been restored.

Each received frame is processed serially. Event insertion, the existing outbox
marker, the closed drop ledger counters and the relay cursor advance commit in
one fenced transaction. Only then is that received sequence acknowledged. A
crash before commit permits redelivery; a lost ack after commit replays the
cursor without inserting another event. Webhook projections use the same six
semantic event keys and the same insertion helper as polling. The first inserted
copy retains its body and project headers.

Only repositories with active issue/PR watches are admitted, using the issue
watch's project stamp and the payload's repository id. If that payload id differs
from the id in `github_repo_id_cache` for the same repository name, Plexus
suspends the repository's active watches rather than publishing under a reused
name. Polling resolves repository names to numeric ids with `get_repository`;
a failed initial lookup can leave that cache row's id null. A webhook fills
that unknown id from its verified payload, so the polled copy can derive the
same key without overwriting a known identity.
The `github-apps` source carries the webhooks of the Fonsos' own GitHub Apps. An
App known here needs an enabled handle bound to the repository. An App without a
handle here belongs to a Fonso on another computer; its events count when this
computer watches the repository and has no bot of its own bound to it.
Other refusals increment closed `relay_drop_*` counters in
`event_outbox_counters`; they still advance the relay cursor and are acked. The
one exception is a computer that has just taken over: until it has read the
list of CortexKit's app again and matched it with the projects, an event of a
repository without a watch stays unacknowledged at the relay, for ten minutes at
most.

Oversized and rate-limited stubs never publish. They make existing watches for
the repository due now; an absent repository conservatively makes the whole
watch set due. A stub names the kind of event. Where CortexKit's app watches a
repository and no poll of the whole repository reads that kind, nothing can
read the change again, so the stub is recorded as a gap. The gap belongs to the
app's watch, so right after a takeover a stub of a repository without one stays
at the relay like any other event. An overflow marker
reports GitHub deliveries dropped for an installation, and doesn't say which. It
is a gap where issues and pull requests aren't both polled. These markers and installation-bound frames with null
repositories make all repository watches due. Fonso bot App installations are
not the relay App's installations, and there is no authoritative installation
mapping in the store: a learned subset could miss repositories that never sent
a webhook. Installation-bound repository lists instead match names
case-insensitively and check any recorded repository id.

Reconciliation clears each watch's `last_polled_at_ms` timestamp, making it
eligible for the scheduler's next due-watch selection. It creates no new poller,
does not alter cadence, and still passes through the scheduler's existing
600-GitHub-Actions-requests-per-hour admission budget.

### Delivery-evidenced slow polling

A connected WebSocket alone is not evidence that GitHub deliveries reach the
relay. Issue, PR and CI watches use the 30-minute polling floor only after a
clean hour of actual deliveries, with no silence of fifteen minutes or more.
Every committed frame counts, including unsupported and unwatched events that
Plexus drops. A quiet installation keeps normal polling, which is safe. Release
watches always poll at their normal cadence, and CI quota spacing is unchanged.

A poll's deduplicating insert outcomes also check the pipe: a newly inserted
completed workflow run or completed workflow job is a relay miss if its
activity is more than two minutes older than the poll's start and happened
during the current uninterrupted connection. GitHub sends exactly one
"completed" webhook for each run and job, so a poll finding one first means the
relay lost it. Issue and PR inserts never count: their `updated_at` also moves
on activity no stored webhook carries (a comment on a pull request becomes a
re-read, not an event), so a polled change proves nothing. Relay duplicates,
pre-connection history, releases and unresolved repository identities do not
count either. Eligibility is checked in the existing poll-insert transaction,
once per repository/action only when inserting a new event. The grace allows
for the 60-second relay receive watchdog, 30-second HTTP request budget and
30-second credential read; it is a conservative fallback policy, not a hosted
delivery guarantee.

A run and its jobs come in separate webhooks. When a run that failed or timed
out is known by its webhook alone and no failed job of it is stored, the next
poll that starts at least three minutes after its end reads its jobs once,
within the cycle's eight requests. Jobs found that way are stored like any
others. A run that never had a job, for example because its workflow file is
invalid or nobody approved it, stays without one and isn't read again. The jobs
of other runs aren't read.

A miss immediately restores normal polling with reason `relay_missed_events`,
logs a WARN with the miss count, and queues reconciliation. Slow polling needs
resumed deliveries and another clean hour. Silence expires delivery evidence
with reason `relay_delivery_stale`. Brief same-stream reconnects still preserve
slow mode for up to five minutes, but do not extend the delivery-silence limit;
resets, gaps and overflow still fall back. So do this machine losing its
`watch.github` role (the machine allowed to connect to the relay), another
machine superseding its relay socket, absent or refused credentials, and the
relay refusing to serve GitHub events for this account.
Miss detection uses the poll transaction's existing outcomes and timestamps,
not per-watch scheduler queries.

## Operator status and failures

The read-only management operation is `relay.status`, invoked as
`{"method":"relay.status","params":{}}` on an authenticated operator route
bound as the `direct` principal, not as a Fonso or module. Its result is
`{"sources":[{"source":"github","state":"no_credential","last_event_at":null,"message":"Plexus has no relay credential for GitHub. Use Connect GitHub."}]}`
on a poll-only boot. It does not read or return the credential.

Missing credentials are checked again after five minutes. HTTP 401 or close
4001 stops connection attempts until a five-minute scoped reread returns
different bytes; neither reports a vendor auth failure to the vault. HTTP 404
with exact body `{"error":"unknown_source"}`, specified by the vendored wire
contract and HTTP vectors, stops retrying as `source_not_served`.
Close 4009 rechecks the `watch.github` lease; Plexus reconnects only while it holds it.
Other drops and protocol errors back off exponentially, capped at five minutes.
Protocol pings are sent every thirty seconds. Unknown frame types close 4400.

Rejected credentials and an unserved source degrade health with the same
operator sentence shown by status. Poll-only `no_credential` is healthy. A
superseded socket also degrades health while reconnecting, as required by the
wire contract; ordinary transient network reconnects do not.
If the relay can't be reached because of the computer's proxy or a certificate,
status and a note in health name that cause, still without degrading health.

Health's `githubPolling` metrics retain the mode and `last_clock_reset` reason
and add `delivering`, `last_delivery_age_ms` (null before the first delivery),
and the process-lifetime `missed_events` count. After a miss, health is degraded
and `relay.status` says the relay is connected but not delivering until another
delivery arrives. `healthy_for_ms` is null until delivery evidence starts again.

Binary rollback leaves the additive cursor table in place. The migration test
opens the upgraded store with the prior binary's migration chain (through
migration 45, before the relay cursor table), checks
`store_ahead()` with no migrations applied, writes an old-schema audit row,
then re-forwards and verifies both the cursor and old-schema writes survive.

## Offline verification

The module tests replay the vendored JSONL frame bytes through loopback
WebSockets, substituting only the three permitted placeholders. Supplemental
GitHub payloads exercise projection, deduplication, transactional failure,
redelivery, ordering and the 64-frame window. Run crate tests and all-target
clippy on Linux.
The full CI gate remains separate.
