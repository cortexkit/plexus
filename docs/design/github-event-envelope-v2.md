# GitHub event envelope v2

Plexus publishes v2 notices beside v1 on
`ck.<acct>.event.plexus.<event_name>.v2`. The versions share an event key and
filter labels, but each notice has its own digest and publication acknowledgement.
V1's transport message id remains the bare `event_key`.
V2's transport id (`Nats-Msg-Id`, also the bus message id) is `<event_key>.v2`,
and its extra `event_key` header carries the unchanged bare fetch key. JetStream
deduplicates ids across an entire stream, not per subject; equal ids would silently
suppress the second version. V2 consumers must fetch using its `event_key` header,
not the version-qualified transport id. The manifest declares this v2-only header
beside the per-event filter labels.

An event whose repository is in several projects of the person is announced once
for each of them, with the same subject and the same `Ck-Content-Digest`. In
version 1 only the first of these notices goes out, for the project on the label
of the watch, so whoever wants to hear for every project reads version 2. An
event that has only version 1, such as a security report, is announced for the
label's project alone. Only these parts of the notices of version 2 differ:

| | first notice | every other project |
|---|---|---|
| `Nats-Msg-Id` | `<event_key>.v2` | `<event_key>.v2.<project>` |
| `project` | the project on the label of the watch | that project |

The first notice is byte for byte the one that an event of a single project has. A
reader that knows only that form goes on hearing for the first project. One that
reads all of them takes the key from the header `event_key`. `events_get` answers
the Fonsos of each project, whichever notice they got. A consumer that wants each
event once recognizes it by subject and event key. The event counts as announced
in a version when all its notices of that version are out; if the program stops
before that, all of them go out again with the same ids.

Both versions of `github_issue_changed` and `github_pr_changed` declare the
`agent` filter header. It names the Fonso whose enabled bot handle the repository
was bound to when Plexus first stored the event. Migration 70 adds the nullable
binding snapshot to the outbox without backfilling existing rows. The notice omits
the header for those rows and for events stored without an enabled binding. It is routing
metadata only: it does not grant visibility in `events_get` or permission to
react. Version 1 of `github_security_report_submitted` also declares and emits
`agent` from the same binding lookup (including the local binding when a hub
event is consumed). No other event declares or emits it.
V1 subjects, previously stored bodies, list responses, and the default fetch remain
unchanged. Legacy v1 vendor objects are not enriched; normalized v1 notices have
the observation timestamp described below.

A v1 body that is GitHub's own object is stored without the parts that nobody
reads: a job's `steps`, `_links`, and everything about an account or a repository
except its identity (`id`, `login`, `type`; `id`, `name`, `full_name`, `private`,
`fork`). Every member that the v1 schema names stays. The v2 envelope is built
from the whole object. Bodies stored before this change keep all members.

## Publish receipts and retries

The bus 0.3.0 publisher returns a `PublishReceipt` with `stream_sequence()` and
`duplicate()`. Plexus preserves that receipt through its NATS adapter. The outbox
drain treats a duplicate acknowledgement as idempotent success for both versions:
it logs at DEBUG through the `plexus.bus` shadow logger, including subject,
transport id, event key, and stored stream sequence, then stamps that version
published. A crash after publishing but before stamping therefore leaves one
stream entry and a pending marker that the next drain can finish.

Each canonical row is unique by event key; insertion preserves the first stored
body, digest, event name, and labels. The only production publisher is the outbox
drain, which deterministically uses the bare event key for v1 and
`<event_key>.v2` for v2. Within this publisher, a duplicate on either id can only
be a retry of the same immutable notice, not a second event sharing a reusable
id. A receipt contains no prior body or digest to diagnose an externally injected
id collision, so Plexus does not invent a retry-versus-collision distinction.
Transport errors still leave the version pending. Duplicate suppression applies
only within the stream's configured window (two minutes by default); after that
window, a retry can create another entry with the same stable notice id.

## Stored representation

The first committed copy of a change owns its envelope, whether it arrived by
webhook or polling. Plexus normalizes it at insertion, serializes it once using
JCS, and stores that string. The v2 digest is SHA-256 of exactly those UTF-8 bytes;
fetch returns that same string, without reconstructing it from the v1 body.

Each field listed for a kind is always present. Unknown values are JSON `null`,
not omitted. Fields belonging only to another kind are not included. There are
no labels in the envelope, and normalization adds no GitHub requests. CI-job
envelopes stored before `workflow_name` was added do not contain that field; their
stored bytes and digests remain unchanged. Likewise, CI-job and CI-run envelopes
stored before `actor`, `triggering_actor`, `event` and `head_repo_is_fork` were
added do not contain those fields, and keep their stored bytes and digests.
Previously stored CI-job envelopes likewise do not acquire the subsequently
added `runner_name` or `steps_run` fields; their stored bytes and digests remain
unchanged.

Events stored before the release that introduced `observed_at` do not acquire
that field. Both normalized v1 notices and v2 envelopes retain their exact stored
bytes and digests; reads, retries, and redeliveries never backfill timestamps.

## Fields

All kinds contain:

| Field | Type | Meaning |
| --- | --- | --- |
| `event_key` | string | Stable shared event key |
| `kind` | string | `issue`, `pull_request`, `ci_job`, `ci_run`, or `release` |
| `repo` | string | Lowercase `owner/name` |
| `observed_at` | string | When the item first reached CortexKit: webhook relay receipt time, or Plexus poll time. RFC 3339 UTC with exactly three fractional digits, e.g. `2026-10-24T02:28:14.123Z`. |
| `earlier_changes_may_be_missing` (optional) | `true` | Only after CortexKit's relay lost events that no poll of the repository reads again: changes before this one may never have been reported. Absent otherwise. |
| `action` | string or null | Source action, as described below |
| `actor_logins` | array of strings or null | Issue/PR actor attribution; null for CI and release |
| `actor_unknown` | object or null | Issue/PR unknown-actor reason; null for CI and release |

### Observation time and delivery delay

`observed_at` is the event's `observed_at_ms` formatted at insertion, not the
outbox insertion or publication time. Webhooks use the relay's `received_at`,
including when a relay replay reaches Plexus much later. Polls use the poll's
observation time. The first committed copy owns this value; a later poll,
redelivery, or publication retry cannot replace it.

A consumer can compare `observed_at` to the activity time (`updated_at`,
`completed_at`, `published_at`, `submitted_at`, or `created_at`, as appropriate)
to see where a delay came from. An item observed promptly but published hours
later was delayed in delivery. An item whose activity is hours older than its
observation was first seen late, usually because every computer was off: a poll
then asks for everything since the last one, and each issue or pull request comes
once, in its latest state. That isn't old news, and a consumer that drops it loses
what happened overnight. A new watch starts at the moment it is made and never
announces what existed before. If an older stored event lacks `observed_at`, consumers must
handle the missing value rather than treating it as the current time.

### Normalized v1 notices

`github_pr_review_submitted`, `github_pr_review_comment_created`,
`github_pr_dequeued`, and `github_security_report_submitted` publish normalized
**v1-only** bodies, not v2 envelopes. Newly stored bodies carry the same non-null
string `observed_at`, sourced from the relay receipt time. It is absent on bodies
stored before observation timestamps were introduced.
This does not add fields to legacy v1 bodies that are GitHub's own objects,
and it does not change any event key.

#### Private security report notices (`github_security_report_submitted` v1)

Only `repository_advisory` webhooks with `action` `reported` produce this notice;
`published` and every other or unknown action are unsupported. Delivery goes to
the same paired `list_issues` watches as `github_issue_changed` in that
repository. Its filter headers are `repo` (lowercase), `project` (from the watch)
and `agent` (the bound Fonso when an enabled bot binding exists locally, as above).
Its event key hashes `kind`, the integer `repo_id` and the `ghsa_id`,
so a redelivery or a second delivery id produces no second notice. An unknown App
id (no row in `github_app_handle`) is admitted for `repository_advisory` when the
repository is watched, even when one of our bots is bound to it; a known App that
is disabled, mismatching or not bound to the repository is still refused, and
other events from unknown Apps keep their usual rules.

Every body member is always present, with null for unknown optional values:

| Field | Type (or null) | Source |
| --- | --- | --- |
| `event_key` | string | Stable key derived from `repo_id` and `ghsa_id` |
| `kind` | string | Always `security_report` |
| `repo` | string | Lowercase `owner/name` |
| `ghsa_id` | string | Validated `GHSA-` id with three groups of four characters from `[23456789cfghjmpqrvwx]`; anything else drops the delivery as invalid payload |
| `url` | string | Built by Plexus as `https://github.com/<lowercase repo>/security/advisories/<ghsa_id>` |
| `severity` | string or null | `critical`, `high`, `medium` or `low`; any other value is null |
| `reported_at` | string or null | `repository_advisory.created_at` copied when it is a readable timestamp, otherwise null |
| `observed_at` | string | Relay receipt time formatted as RFC 3339 UTC with milliseconds |

**Deliberately left out, never stored, logged or published:** the report's title
(`summary`), `description`, reporter (`author` and `sender`, including
`sender.login`), `credits`, `cwes`, `vulnerabilities`, GitHub's `html_url` and
every other member of `repository_advisory` or `sender`. An unpublished security
hole must not leak through Plexus's database (`trigger_events`, `event_outbox`),
logs, hub event stream or NATS notice. `url` is rebuilt from the repository and
validated id rather than copied from `html_url`, and no actor attribution is
recorded so the sender's login never enters `actor_logins` either. On NATS the
notice is an ordinary outbox v1 publication (empty payload, `Nats-Msg-Id` equal
to `event_key`, `Ck-Content-Digest` hashing the body); consumers fetch the body
with `events_get` (`version: 1`, the default) under the same visibility rules as
review notices. Requesting `version: 2` refuses `event_not_visible`.

### Issue and pull request

| Field | Type (or null) | Meaning |
| --- | --- | --- |
| `number` | integer | Issue or PR number |
| `title` | string | Title |
| `state` | string | Lowercase state |
| `url` | string | HTML URL; derived from repo and number when absent |
| `author` | string | Author login only |
| `author_is_agent_bot` | boolean | Whether the item was authored by the GitHub bot of the Fonso named in the notice. Null when there was no enabled binding. |
| `updated_at` | string | Source update timestamp |
| `actor_logins` | array of strings | Actors found by existing enrichment |
| `actor_unknown` | object | Existing structured unknown-actor reason |
| `comment_url` | string | URL of an identified conversation comment |
| `comment_author` | string | Comment author login only |
| `comment_excerpt` | string | First nonblank line of the same comment, limited to 280 UTF-8 bytes |
| `comment_created_at` | string | GitHub's creation timestamp for the identified comment, copied as sent |
| `comment_updated_at` | string | GitHub's last update timestamp for the identified comment, copied as sent |

For issue and PR envelopes, exactly one of `actor_logins` and `actor_unknown` is
non-null, including an empty actor list when enrichment knows there were no
actors. Unbound enrichment uses the existing structured `actor_source_unbound`
reason in v2 only, with class `unexpected` (`ActorSourceUnbound`); v1 retains its existing both-null representation. CI and
release envelopes always have both actor fields null. The comment fields are
null for non-comment changes or when the comment cannot be identified. The
comment's target is the envelope's own `kind` and `number`.

The first insert uses one repository binding lookup for both `agent` and
`author_is_agent_bot`. The latter is true only when GitHub marks the item's
author as `Bot` and the login matches the bound bot's login (ASCII case-insensitively,
as for own-comment edits). Otherwise it is false for a bound repository. Older
stored bodies lack the field and retain their original bytes and digest.

One computer watches GitHub for all of them, but a Fonso's bot is bound only on
the computer where that Fonso lives. So each computer decides both values again
when it takes the event from the shared stream: its own enabled binding for the
repository wins, and without one the watching computer's values stay. The digest
covers the bytes stored there, so the v2 body and digest of one event can differ
between computers. The record on the stream doesn't change. From then on, the
labels and envelope never change when a binding changes or a publish is retried.

Pull requests additionally always contain `draft` and `merged` (boolean or null),
and `head_ref` and `base_ref` (string or null), taken from the source when known.

PR conversation-comment webhooks do not directly publish a change; they make the
PR watch due, preserving exactly one polled `github_pr_changed` notice per
version. When existing actor enrichment reads conversation comments in its
window, the newest comment supplies the URL, author, excerpt and comment
timestamps. A direct issue-comment webhook uses the
comment it already carries. No additional requests are made.
The excerpt is the first nonblank line after trimming whitespace, without a
CR or LF. If the line exceeds 280 UTF-8 bytes, it is cut at a character
boundary with `…` included in the limit. The excerpt is null when `comment_url`
is null or the body is missing or has no nonblank line. Each comment timestamp
is null if `comment_url` is null or that timestamp is unavailable; neither is
inferred from the issue or PR's `updated_at` or Plexus's `observed_at`. Older
stored bodies are unchanged; readers must also accept an absent excerpt or
comment timestamp.

### CI job and CI run

Each field is present in CI-job and CI-run envelopes and nullable when the source lacks it:

| Field | Type (or null) |
| --- | --- |
| `id` | integer |
| `name` | string |
| `conclusion` | string |
| `status` | string |
| `head_branch` | string |
| `head_sha` | string |
| `url` | string (source `html_url`) |
| `run_id` | integer |
| `run_attempt` | integer |
| `completed_at` | string |

For CI jobs, `completed_at` comes from the job's `completed_at`. For CI runs,
GitHub provides no `completed_at`, so both webhook and polling envelopes use the
run's `updated_at` when `status` is `completed`; otherwise the field is `null`.
This normalization applies only to newly inserted envelopes. Previously stored
envelopes remain byte-identical, including any `completed_at: null` value.

CI-run envelopes additionally always contain:

| Field | Type (or null) | Source |
| --- | --- | --- |
| `workflow_id` | integer | The run object's `workflow_id`, identifying the workflow independently of its display name. |
| `workflow_path` | string | The run object's `path`, for example `.github/workflows/ci.yml`. |
| `created_at` | string | The run object's `created_at`, copied exactly as GitHub sent it. |
| `run_started_at` | string | The run object's `run_started_at` (when this run attempt started), copied exactly as GitHub sent it. |

Both webhook and polling envelopes copy these values from the GitHub run object
already available, without additional requests or fallback values. Missing fields
are `null`. Only newly inserted envelopes gain these fields; stored bodies and
their digests, event keys, and v1 bodies remain unchanged.

CI-job envelopes additionally always contain:

| Field | Type (or null) | Source |
| --- | --- | --- |
| `workflow_name` | string | Webhooks: `workflow_job.workflow_name`; polling: `workflow_name` on the job object. Missing, empty, or non-string values are `null`. |
| `runner_name` | string or null | The job object's `runner_name`. Missing, empty, or non-string values are `null`. |
| `steps_run` | integer | Number of entries in the job object's `steps` array whose `conclusion` is a non-null string. Missing, empty, or non-array `steps` produce `0`. |
| `started_at` | string | The job object's own `started_at`, copied exactly as GitHub sent it. |
| `run_created_at` | string | The `created_at` of the workflow run the job belongs to, copied exactly as GitHub sent it. Not the job's own `created_at`, which is not included. |

Both webhook and polling job objects carry `runner_name` and `steps`; these
fields are normalized from the stored job without additional GitHub requests.

#### CI times

GitHub can leave a workflow run unfinished for weeks and then end it, often as
a failure. Such a run is published as a new completion because its completion
time is recent. The run's `created_at` and `run_started_at`, and on a job its
own `started_at` and its run's `run_created_at`, let a consumer recognise a run
that finished long after it was created.

A missing, `null`, empty or non-string source value is `null`. The run fields
and the job's `started_at` are read from the stored run or job object, by
webhook and by polling. A job object does not carry its run's `created_at`, so
`run_created_at` comes from the same run values as the job's `actor` (see
below): the run read before the jobs when polling, the relay's remembered
`workflow_run` webhook otherwise, and `null` when that run was not remembered.
No GitHub request is added. These fields are not part of the event key, and
envelopes stored before they were added do not acquire them; their stored bytes
and digests remain unchanged.

#### Run actor, event and fork status

CI-job and CI-run envelopes both always contain these four fields, describing
the workflow run (for a job, the run attempt the job belongs to). Other kinds
never contain them. They let a consumer tell runs started by its own accounts
from runs on outside contributors' branches.

| Field | Type (or null) | Value |
| --- | --- | --- |
| `actor` | string | The run's `actor.login`: the account whose push or pull request started the workflow. |
| `triggering_actor` | string | The run's `triggering_actor.login`: the account that started this run attempt. A re-run changes this field and leaves `actor` alone. |
| `event` | string | The run's `event`, for example `push`, `pull_request`, `pull_request_target`, `merge_group`, `schedule` or `workflow_dispatch`. |
| `head_repo_is_fork` | boolean | `true` when the run's `head_repository.full_name` differs from its `repository.full_name`, compared ASCII case-insensitively; `false` when they are equal. |

Null rules: a missing, `null`, empty or non-string source value is `null`.
`actor` and `triggering_actor` are read independently; neither ever falls back
to the other. `head_repo_is_fork` is `null` when either repository name is
missing or empty.

Sources:

- **CI run, webhook and polling.** The stored item is GitHub's full workflow-run
  object (`workflow_run` in the webhook, the `get_workflow_run` response when
  polling), so the values are read from it directly.
- **CI job, polling.** The poller reads each run attempt (`get_workflow_run`)
  before listing its jobs, and passes that run's values to the job envelopes.
  No request is added. The values are not stored in the job's v1 body or in the
  CI cursor: both hold the run metadata object, which older binaries read with
  unknown fields refused, so it is unchanged.
- **CI job, webhook.** A `workflow_job` delivery does not carry these values.
  The relay remembers them, in memory, from every `workflow_run` webhook
  (`requested`, `in_progress` and `completed`), keyed by lowercase repository
  full name, run id and run attempt. A later job webhook for that run attempt
  takes its values from there. A job whose run attempt was not remembered gets
  `null` for all four. The cache holds at most 10,000 run attempts, evicting the
  oldest first, and forgets an attempt 24 hours (by relay receipt time) after
  its latest `workflow_run` webhook. It is empty after a restart. Remembering a
  run does not admit it: `workflow_run` webhooks that are not `completed` still
  publish nothing.

The first stored copy of an event owns its envelope, so a job first seen by
webhook without a remembered run keeps `null` values even if a later poll could
have supplied them.

### Release

The deployed GitHub App deliberately has no Contents permission and receives no
release webhooks. Release envelopes currently come only from polling; the
normalizer also accepts the release item shape if permissions change later.

| Field | Type (or null) |
| --- | --- |
| `id` | integer |
| `tag` | string (source `tag_name`) |
| `name` | string |
| `url` | string (source `html_url`) |
| `published_at` | string |

## Action semantics by source

Issue and pull request envelopes report `opened` when the item's `created_at`
is a string equal to `updated_at`, regardless of the webhook action. GitHub can
send an issue's default status change before its opening webhook. Deliveries
for the same item and update second share an event key, so both label the new
item `opened` even when the status change commits first.

Otherwise, an issue or pull request whose `state` is `closed` reports `closed`
when `closed_at` and `updated_at` fall in the same second. Webhook and
poll deliveries use the same payload rule, including for merged pull requests.
A later edit or label change with an earlier `closed_at` does not count as a
close. Neither rule changes event keys or previously stored bodies.

When neither rule applies, webhooks preserve GitHub's action, such as `edited`,
`reopened`, `synchronize`, `created` for comments, or `completed`. GitHub's
polled issue list carries no `closed_at`, so polling also compares the state with
the newest version that the same watch has stored, whether a poll or a webhook
brought it, and reports `closed` or `reopened` when it differs. Polling reports `updated` for other issue and pull request
changes, and also for the first change it sees of an item; polled releases
report `published`. Consumers must not use `action` as an exact record of every
GitHub transition. Comment fields may also depend on which source saw the change
first and which comments existing enrichment could identify.

## Versioning, visibility, and retention

`events_get` and `events op:get` accept only `event_key`, `event_name`, and the
optional integer `version` (`1` or `2`). Omitting it selects v1. Visibility is
checked exactly as before. A v2 request for an old row without an envelope
refuses `event_not_visible`, as does an inaccessible key; there is no fallback
to v1. Unknown keys are also `event_not_visible` once hub recovery is done, or
immediately on a computer without a hub.

Every `events_get` refusal includes a boolean `error.retryable`. The legacy
`events op:get` surface carries the same field. This is additive: existing error
codes, messages, details, and successful replies do not change. Consumers such as
Basal should retain the event and retry when it is `true`, rather than dropping
the event because a transient read failed.

| `retryable` | Refusal codes |
| --- | --- |
| `true` | `flow_audience_unavailable`, `agent_projects_unavailable`, `event_not_yet_available`, `public_check_pending`, `store_failure`, `resource_exhausted`, `route_not_bound`, `request_deadline_exceeded`, `internal_error` |
| `false` | `invalid_request`, `argument_undeclared`, `secret_input_rejected`, `events_get_carrier_refused`, `event_not_visible`, `event_name_mismatch`, `flow_audience_mismatch`, `flow_unknown`, `flow_not_approved`, `flow_audience_conflict`, `call_mode_unsupported`, `flow_carrier_not_admitted`, `flow_scope_required` |

`flow_audience_unavailable` includes an unreachable core, a malformed audience
reply, and an unknown refusal from core. `agent_projects_unavailable` means that
Entorhinal could not say which projects a flow's Fonso belongs to, which decides
whether the flow may read the event. `route_not_bound` is retryable because
the route can be stale after a Plexus restart; the next attempt opens a new one.
`event_not_yet_available` means the key is unknown and Plexus is still checking
or replaying acknowledged events from the hub. An event stored for another
flow or Fonso still returns `event_not_visible` during recovery.
All other refusals default to `false`, so a newly introduced code still carries
the field and needs an explicit transient classification to enable retries.

The field also covers validation and admission before the event-read handler:
oversized, undecodable, or non-object requests; missing arguments; retired
identity fields; invalid presets, call keys, or relay origins; unbound routes;
unsupported call modes; unadmitted flow carriers; missing flow scopes; expired
request budgets; exhausted admission or work capacity; and internal route/worker
failures. Admission saturation uses a terminal ERROR frame with `retryable` next
to `code`, rather than a facade response's `error` object, as before.

Workspace-audience filtering of an event returns `event_not_visible`, not
`flow_audience_excludes_repository`, to hide excluded events' existence. The
latter code is terminal (`retryable: false`) if encountered, but is currently
emitted only for tools with caller-supplied repository selectors.

Migration 47 adds three nullable columns on `event_outbox`: `envelope_v2`,
`digest_v2`, and `published_v2_at_ms`. This minimal shape reuses the existing v1
marker row and its routing labels without changing its primary key or v1 ack.
The digest is saved alongside the canonical string at insertion. Migration 47
is additive and does not backfill old rows. The v1 publication
marker remains in place; a separate nullable v2 acknowledgement tracks the
second notice. A missing v2 envelope means no v2 work, not pending work. Pending
work in either version protects the body from retention. The body is saved
before publication and each marker is acknowledged only after its own JetStream
ack, so a failed version does not prevent publication of the other. The shared
event catalog drives both publication subjects and manifest declarations.

## Verification prerequisite

The real-stream regression test
`bus::tests::real_nats_stream_stores_both_versions_with_distinct_transport_ids`
requires `nats-server` on PATH (JetStream support, version 2.10 or newer). It
starts a temporary server bound only to loopback, creates an isolated event
stream, and reads its stored messages after publishing through the production
NATS adapter. CI installs the pinned, checksum-verified release declared in its
workflow before module tests. The test checks that both
versions are stored under distinct ids, and that publishing those same notices
again yields duplicate receipts with their original stream sequences and no
additional entries. The in-memory regression
`bus::tests::duplicate_retry_after_publish_before_stamp_finishes_both_versions`
checks the publish-before-stamp crash/retry claim and the DEBUG diagnostic using
bus 0.3.0's in-memory stream: the drain stamps both pending versions without
adding entries. The NATS server child is killed and reaped on success, failure,
or timeout. Server startup has its own named three-second deadline. Cleanup
kills the service and reaps it through the shared bounded child helper, with a
two-second deadline, so a stuck child cannot hang an async test destructor.
