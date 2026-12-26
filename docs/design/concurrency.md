# Plexus: concurrency and time limits

This is plexus's section of the fleet concurrency spec (`subconscious/docs/specs/ck-concurrency.md`, section 3). Limits below cite source files and symbols rather than unstable line numbers. This page is maintained manually; source and committed dependency lockfiles are authoritative. Measured values are marked as such.

## Admission

| Limit | Value | Source |
|---|---|---|
| Requests at the same time | 256, of which one calling module can hold 64. One more is refused with `resource_exhausted` and `retry_after_ms` 1,000. The daemon has its own limits for each connection, which come first. | `MAX_IN_FLIGHT_REQUESTS`, `MAX_PRINCIPAL_REQUESTS`, `crates/plexus-module/src/routes.rs` |
| Tool requests being worked on | 32. A call that waits for a person's answer on a card gives its work slot back meanwhile. | `MAX_BLOCKING_REQUESTS`, same file |
| Wait for a work slot | 5 s, then `resource_exhausted`; nothing was sent. The wait counts against the call's own time. | `handle_frame`, `crates/plexus-module/src/tool_dispatch.rs` |
| Plugin read of a flow | 25 s from the request's arrival, with the wait for a slot and every check in it. CANCEL is answered at once, also during that wait. | `FLOW_READ_LIMIT`, `crates/plexus-module/src/flow_plugin.rs` |
| `web_search` per caller | 30 calls/min by default (token bucket, starts full, refills over 60 s) | `DEFAULT_PER_CALLER_PER_MINUTE`, `crates/plexus-core/src/web_search/limiter.rs` |
| `web_search` per backend | 120 calls/min by default, shared by all callers of that backend | `DEFAULT_PER_BACKEND_PER_MINUTE`, same file |
| `web_search` operator override | 1 to 100,000 per minute, per backend, stored in `web_search_limits`; takes effect on the next search | `MAX_WEB_SEARCH_LIMIT`, `crates/plexus-module/src/ceremony.rs` |
| `web_search` result cache | 10 min, 1,000 entries, in memory, shared across callers; a hit still checks grants, policy and the rate limit | `CACHE_TTL_MS`, `CACHE_CAPACITY`, `crates/plexus-core/src/web_search/cache.rs` |

A refused `web_search` over its limit carries `retry_after`. Bucket state is in memory and resets on restart.

## A governed call

| Step | Limit | Source |
|---|---|---|
| Reservation (authorize to dispatch) | 60 s | `RESERVATION_TTL_MS`, `crates/plexus-core/src/governance.rs` |
| Approval request (`ask_first`) | expires after 5 min | `APPROVAL_TTL_MS`, `crates/plexus-core/src/governance.rs` |
| Vault credential read | 30 s, no plexus retry | the locked `subc-client-rs` `DEFAULT_CALL_TIMEOUT` via `CallOptions::default()`, `crates/plexus-core/src/credentials.rs` |
| Vendor HTTP connect | 10 s | `DEFAULT_CONNECT_TIMEOUT`, `crates/plexus-core/src/http_support.rs` |
| Vendor HTTP request, whole | 30 s | `DEFAULT_REQUEST_TIMEOUT`, `crates/plexus-core/src/http_support.rs` |
| HTTP connection pool idle eviction | 300 s | `DEFAULT_IDLE_TIMEOUT`, `crates/plexus-core/src/http_support.rs` |

Retries:
- **REST never re-sends a request.** A `Retry-After` from the vendor delays the next dispatch; it does not replay this one (`rest_api.rs`, `337-365`).
- **MCP remote re-sends once, only after an auth or session rejection,** which means the vendor refused before acting (`mcp_remote.rs`). A timeout is never re-sent; it reports `outcome_unknown` (test at `mcp_remote.rs`).
- **A write whose outcome is unknown is never retried automatically.** The caller is told `outcome_unknown`, and governance never turns it into a resend.

## GitHub bot writes

| Limit | Value | Source |
|---|---|---|
| Receipt claim lease | 120 s fixed production lease | `DEFAULT_CLAIM_LEASE_SECONDS`, `crates/plexus-core/src/github/receipt.rs` |
| Pre-dispatch read budget | 120 s (reuses the claim lease), so the walk ends before a retry could take over the receipt | `crates/plexus-core/src/github/pagination.rs` |
| Comment page walk | 100 pages of 100; a full walk reports `incomplete`, never "not found" | `MAX_PAGES`, `PER_PAGE`, `crates/plexus-core/src/github/pagination.rs` |
| Terminal receipt retention | 30 days | `RETENTION_MS`, `crates/plexus-core/src/github/receipt.rs` |

A retry with the same request id while the first attempt holds the lease is answered "in flight"; it never sends a second time.

## Identity

Fonso identity is read from the daemon route's session stamp (`scope.rs`). There is no assertion verifier, signing-key lookup, negative-generation cache or assertion clock-skew budget. A bot write requires an authorized delegating scope and rechecks it with `scope.describe` before each write; an unavailable scope refuses rather than falling back.

## Scheduler

| Limit | Value | Source |
|---|---|---|
| Tick | 1 s | `SCHEDULER_TICK`, `crates/plexus-module/src/lib.rs` |
| Poll order | sequential, one subscription at a time, so no two polls of one feed overlap | `crates/plexus-core/src/scheduler.rs`, `258-303` |
| Failure backoff | `cadence × 2^n`, capped at 3,600 s; a cadence above 3,600 s stays the floor | `BACKOFF_BASE`, `BACKOFF_CEILING_S`, `crates/plexus-core/src/scheduler.rs` |
| Circuit breaker | 5 consecutive vendor failures suspend the watch (resumable) | `CIRCUIT_BREAKER_FAILURES`, `crates/plexus-core/src/scheduler.rs` |
| Actor enrichment | 32 governed reads per poll cycle | `ACTOR_ENRICHMENT_MAX_CALLS_PER_CYCLE`, `crates/plexus-core/src/poller.rs` |
| Ordered-timestamp pages | 5 per poll, then a coverage gap row | `ORDERED_TIMESTAMP_MAX_PAGES_PER_POLL`, `crates/plexus-core/src/poller.rs` |
| Health probes | every 60 s, one after the other in a task of their own; after a start they begin once the first poll pass is through, or after 60 s; a connection that keeps failing waits 2, 4, 8, then 15 min, until a call to it succeeds | `HEALTH_PROBE_INTERVAL`, `LONGEST_WAIT`, `crates/plexus-module/src/health_probes.rs` |
| Tool list of one server | 60 s for all its pages, at most 100 pages | `TOOL_LIST_LIMIT`, `crates/plexus-core/src/mcp_payload.rs` |
| Retired Fonso sweep | Entorhinal `agents` changes (coalesced to at most one per 60 s), plus hourly backstop; one Entorhinal lookup per Fonso holding grants or a GitHub handle, stopping at the first unanswered lookup | `AGENT_RETIREMENT_SWEEP_INTERVAL_MS`, `crates/plexus-core/src/agent_retirement.rs` |
| Reconciliation sweep | At most 8 queued records per pass; retryable reads and completion-store failures back off | `GovernanceEngine::sweep_write_reconciliations`, `crates/plexus-core/src/reconciliation.rs` |
| Retention prunes | at most 1,000 rows per call, per pass | `AUDIT_RETENTION_BATCH_ROWS`, `RESERVATION_RETENTION_BATCH_ROWS`, `crates/plexus-core/src/storage.rs` |

Poll failures never retry within a pass. The next attempt is the next due time under backoff.

Under the fleet spec's rule 6, polling, health probes, the retired Fonso sweep and retention prunes are plexus's owned background work. Each is durable or deduplicated: a poll commits its cursor and events in one transaction, and events are deduplicated on (connection, subscription, vendor id, payload hash). Each is bounded by the limits in the table above.

## Setup and maintenance boundaries

Every Fonso-requested connector action passes through `GovernanceEngine` before credentialed dispatch. Connector metadata discovery, periodic health probes, and operator-authorized GitHub handle import/probe/bind validation are setup and maintenance exceptions: they may contact vendors with credentials outside the action-governance pipeline. These exceptions do not authorize ordinary Fonso actions, and their setup/health/control checks and available audit records are separate from invocation decision/dispatch audit pairs.

## Audit retention

Runtime audit rows are immutable, and ordinary retention cannot delete rows within the seven-day SQL floor; the default retention window is thirty days. Migration 40 was a one-time historical exception: for eligible revoked connections it temporarily removed the deletion triggers, purged associated audit and grant-revocation rows, and restored the triggers. Runtime connection deletion leaves both audit evidence and revocation snapshots intact; audit retention removes only sufficiently old audit rows, while revocation snapshots are otherwise retained indefinitely.

## How this nests in the fleet's timeouts (fleet spec section 2)

- **A tool call:** vault read (30 s) and vendor request (30 s) run one after the other, inside a 60 s reservation. So a governed call can take up to about 60 s plus approval time. A caller whose own timeout is shorter gets its reply dropped, and the call itself still completes and is audited. For writes, that's why an unanswered caller must treat the outcome as unknown, never as "not sent".
- **Owned-task shutdown has a bounded grace period.** On EOF the module signals all background work at once and waits for all of it at the same time, up to `TASK_SHUTDOWN_GRACE` (5 s) altogether, then aborts remaining tasks (`BackgroundTasks::stop` in `crates/plexus-module/src/background.rs`). That bounds the wait for the tasks, not blocking work that is already running. Sequential polls or blocking HTTP work may outlast that grace; aborting an async wrapper does not cancel an already-running blocking request. Cursor/event transactions and receipt leases provide crash safety, not a promise that all vendor work drains before exit. An unanswered write must be treated as outcome unknown, never automatically resent.
- **Retired Fonso sweep inside a pass:** at most one Entorhinal call timeout (30 s) per sweep, because it stops at the first unanswered lookup.
