//! Schema generations and the frozen migration backfills.

use super::*;

pub(super) const PLUGIN_OAUTH_SCOPES_MIGRATION: Migration = Migration {
    version: 84,
    // The scopes belong to the verified package, not the connector file.
    // Existing installs did not declare scopes and therefore need no backfill.
    statements: "ALTER TABLE catalog_plugin_installs ADD COLUMN oauth_scopes TEXT;",
};

/// The connector schema, beginning with the complete fresh-store schema.
///
/// The base schema is numbered 23 because migration versions are schema
/// generation markers, not a count of steps in the current binary. Stores that
/// completed the fresh-schema cutover already record generation 23.
pub const MIGRATIONS: &[Migration] = &[
    // `policies.rate_limit_json` and `policies.trust_rule_json` below are
    // reserved columns: no policy write sets them, policy evaluation never
    // reads them, and plexus enforces no per-policy rate limit or trust rule.
    Migration {
        version: 23,
        statements: r#"
CREATE TABLE app_manifests (
    principal        TEXT NOT NULL,
    key              TEXT NOT NULL,
    schema_version   INTEGER NOT NULL,
    content_hash     TEXT NOT NULL,
    manifest_json    TEXT NOT NULL,
    ingested_at_ms   INTEGER NOT NULL,
    status           TEXT NOT NULL DEFAULT 'active',
    PRIMARY KEY (principal, key)
);

CREATE TABLE connections (
    connection_id              TEXT NOT NULL,
    principal                  TEXT NOT NULL,
    app_key                    TEXT NOT NULL,
    status                     TEXT NOT NULL CHECK (status IN
        ('pending','active','degraded','auth_required','disabled','revoked')),
    transport_config           TEXT NOT NULL DEFAULT '{}',
    credential_binding         BLOB,
    resource_filters           TEXT NOT NULL DEFAULT '{}',
    health_state               TEXT NOT NULL DEFAULT '{}',
    pending_ttl_s              INTEGER,
    pending_expires_at         INTEGER,
    generation                 INTEGER NOT NULL DEFAULT 0,
    created_at_ms              INTEGER NOT NULL,
    updated_at_ms              INTEGER NOT NULL,
    ceiling_risk               TEXT,
    ceiling_selectors          TEXT,
    PRIMARY KEY (principal, connection_id)
);
CREATE INDEX idx_connections_principal ON connections (principal, updated_at_ms);

CREATE TABLE catalog_actions (
    connection_id       TEXT NOT NULL,
    principal           TEXT NOT NULL,
    name                TEXT NOT NULL,
    title               TEXT,
    schema_json         TEXT NOT NULL,
    schema_hash         TEXT NOT NULL,
    risk                TEXT NOT NULL CHECK (risk IN ('read','write','destructive')),
    severity            TEXT NOT NULL,
    status              TEXT NOT NULL CHECK (status IN ('active','quarantined','disabled')),
    quarantine_reason   TEXT,
    reconciliation_json TEXT,
    first_seen_at_ms    INTEGER NOT NULL,
    last_seen_at_ms     INTEGER NOT NULL,
    generation          INTEGER NOT NULL DEFAULT 0,
    ask_first           INTEGER NOT NULL DEFAULT 1,
    reviewed_schema_json TEXT,
    PRIMARY KEY (principal, connection_id, name)
);

CREATE TABLE "grants" (
    grant_id             TEXT NOT NULL,
    principal            TEXT NOT NULL,
    connection_id        TEXT NOT NULL,
    grantee_principal    TEXT NOT NULL,
    risk_ceiling         TEXT NOT NULL,
    action_selectors     TEXT NOT NULL DEFAULT '[]',
    authority_kind       TEXT NOT NULL CHECK (authority_kind IN
        ('invoke','connection_admin','poll','events_consume')),
    expires_at           INTEGER,
    generation           INTEGER NOT NULL DEFAULT 0,
    created_at_ms        INTEGER NOT NULL,
    PRIMARY KEY (principal, grant_id)
);

CREATE TABLE policies (
    policy_id            TEXT NOT NULL,
    principal            TEXT NOT NULL,
    connection_id        TEXT NOT NULL,
    action_selector      TEXT NOT NULL,
    effect               TEXT NOT NULL CHECK (effect IN ('allow','ask_first','block')),
    rate_limit_json      TEXT,
    trust_rule_json      TEXT,
    expires_at           INTEGER,
    generation           INTEGER NOT NULL DEFAULT 0,
    updated_at_ms        INTEGER NOT NULL,
    PRIMARY KEY (principal, policy_id)
);

CREATE TABLE action_requests (
    request_id            TEXT NOT NULL,
    principal             TEXT NOT NULL,
    connection_id         TEXT NOT NULL,
    action                TEXT NOT NULL,
    args_snapshot         TEXT NOT NULL,
    schema_hash           TEXT NOT NULL,
    requester             TEXT NOT NULL,
    status                TEXT NOT NULL CHECK (status IN ('pending','approved','denied','expired')),
    decision              TEXT,
    decider               TEXT,
    expires_at            INTEGER NOT NULL,
    created_at_ms         INTEGER NOT NULL,
    args_hash             TEXT NOT NULL DEFAULT '',
    reconciliation_status TEXT,
    decision_id           TEXT,
    PRIMARY KEY (principal, request_id)
);

CREATE TABLE reservations (
    reservation_id        TEXT NOT NULL,
    principal             TEXT NOT NULL,
    connection_id         TEXT NOT NULL,
    action                TEXT NOT NULL,
    snapshot_generations  TEXT NOT NULL,
    approved_args_hash    TEXT NOT NULL,
    schema_hash           TEXT NOT NULL,
    expires_at            INTEGER NOT NULL,
    status                TEXT NOT NULL CHECK (status IN ('reserved','invalidated','dispatched','expired')),
    created_at_ms         INTEGER NOT NULL,
    grant_id              TEXT,
    PRIMARY KEY (principal, reservation_id)
);

CREATE TABLE binding_tickets (
    ticket_id             TEXT NOT NULL,
    principal             TEXT NOT NULL,
    connection_id         TEXT NOT NULL,
    ref_role              TEXT NOT NULL,
    expires_at            INTEGER NOT NULL,
    status                TEXT NOT NULL CHECK (status IN ('issued','consumed','expired','revoked')),
    created_at_ms         INTEGER NOT NULL,
    risk_ceiling          TEXT NOT NULL DEFAULT 'read',
    action_selectors      TEXT NOT NULL DEFAULT '[]',
    PRIMARY KEY (principal, ticket_id)
);

CREATE TABLE audit_journal (
    journal_id                    INTEGER PRIMARY KEY AUTOINCREMENT,
    ts                            INTEGER NOT NULL,
    principal                     TEXT NOT NULL,
    actor                         TEXT NOT NULL,
    acting_principal              TEXT NOT NULL,
    connection_id                 TEXT,
    app_key                       TEXT,
    action                        TEXT,
    risk                          TEXT,
    severity                      TEXT,
    decision                      TEXT NOT NULL,
    reason_code                   TEXT NOT NULL,
    gate                          TEXT,
    args_redaction_summary        TEXT,
    outcome                       TEXT,
    latency_ms                    INTEGER,
    request_id                    TEXT,
    credential_fingerprint        TEXT,
    provider_account_fingerprint  TEXT,
    attempt_no                    INTEGER,
    vendor_request_id             TEXT,
    idempotency_key_fingerprint   TEXT,
    response_class                TEXT,
    reconciliation_of             TEXT,
    agent_id                      TEXT,
    agent_handle                  TEXT
);
CREATE INDEX idx_audit_principal_ts ON audit_journal (principal, ts);
CREATE TRIGGER audit_journal_append_only_update
BEFORE UPDATE ON audit_journal
BEGIN
    SELECT RAISE(ABORT, 'audit_journal is append-only');
END;
CREATE TRIGGER audit_journal_append_only_delete
BEFORE DELETE ON audit_journal
BEGIN
    SELECT RAISE(ABORT, 'audit_journal is append-only');
END;

CREATE TABLE oauth_flows (
    flow_handle    TEXT NOT NULL,
    connection_id  TEXT NOT NULL,
    principal      TEXT NOT NULL,
    expires_at     INTEGER NOT NULL,
    ux_status      TEXT NOT NULL,
    PRIMARY KEY (principal, flow_handle)
);

CREATE TABLE "trigger_subscriptions" (
    subscription_id             TEXT PRIMARY KEY,
    principal                   TEXT NOT NULL,
    connection_id               TEXT NOT NULL,
    action                      TEXT NOT NULL,
    cadence_s                   INTEGER NOT NULL CHECK (cadence_s > 0),
    cursor_kind                 TEXT NOT NULL CHECK (cursor_kind IN
        ('sync_token','ordered_timestamp','snapshot_diff','scalar_diff','sorted_head','probe')),
    cursor_state                TEXT NOT NULL DEFAULT '{}',
    schema_hash                 TEXT NOT NULL,
    status                      TEXT NOT NULL CHECK (status IN ('active','suspended','retired')),
    suspended_reason            TEXT,
    last_polled_at_ms           INTEGER,
    last_success_at_ms          INTEGER,
    consecutive_vendor_failures INTEGER NOT NULL DEFAULT 0
                                CHECK (consecutive_vendor_failures >= 0),
    generation                  INTEGER NOT NULL DEFAULT 0,
    created_at_ms               INTEGER NOT NULL,
    fixed_args                  TEXT NOT NULL DEFAULT '{}',
    project_id                  TEXT,
    actor_source_json           TEXT,
    deliver_to                  TEXT
);
CREATE INDEX idx_trigger_subscriptions_principal
    ON trigger_subscriptions (principal, created_at_ms);
CREATE INDEX idx_trigger_subscriptions_connection
    ON trigger_subscriptions (principal, connection_id, status);

CREATE TABLE trigger_events (
    event_id                    TEXT PRIMARY KEY,
    principal                   TEXT NOT NULL,
    connection_id               TEXT NOT NULL,
    subscription_id             TEXT NOT NULL,
    vendor_event_id             TEXT,
    payload_hash                TEXT NOT NULL,
    payload                     TEXT NOT NULL,
    kind                        TEXT NOT NULL CHECK (kind IN ('event','gap')),
    gap_from_ms                 INTEGER,
    gap_to_ms                   INTEGER,
    gap_reason                  TEXT,
    observed_at_ms              INTEGER NOT NULL,
    acked_at_ms                 INTEGER,
    created_at_ms               INTEGER NOT NULL,
    item_kind                   TEXT,
    activity_at_ms              INTEGER,
    actor_logins                TEXT,
    CHECK (
        (kind = 'event' AND vendor_event_id IS NOT NULL
            AND gap_from_ms IS NULL AND gap_to_ms IS NULL AND gap_reason IS NULL)
        OR
        (kind = 'gap' AND vendor_event_id IS NULL
            AND gap_from_ms IS NOT NULL AND gap_to_ms IS NOT NULL
            AND gap_reason IS NOT NULL)
    )
);
CREATE UNIQUE INDEX idx_trigger_events_dedupe
    ON trigger_events (connection_id, subscription_id, vendor_event_id, payload_hash)
    WHERE kind = 'event' AND vendor_event_id IS NOT NULL;
CREATE INDEX idx_trigger_events_delivery
    ON trigger_events (principal, acked_at_ms, created_at_ms);
CREATE INDEX idx_trigger_events_subscription
    ON trigger_events (principal, subscription_id, created_at_ms);

CREATE TABLE probe_subscriptions (
    subscription_id  TEXT PRIMARY KEY,
    name             TEXT NOT NULL,
    actions          TEXT NOT NULL,
    script_source    TEXT NOT NULL,
    return_schema    TEXT NOT NULL,
    rearm            TEXT NOT NULL CHECK (rearm IN ('once','always')),
    registered_by    TEXT NOT NULL
);
"#,
    },
    // Generation 23 has already run on existing stores, so removing this unused table
    // requires a later migration rather than an edit to the fresh-store schema.
    Migration {
        version: 24,
        statements: "DROP TABLE IF EXISTS oauth_flows;",
    },
    Migration {
        version: 25,
        statements: r#"
CREATE TABLE grant_revocations (
    revocation_id     TEXT PRIMARY KEY,
    grant_id          TEXT NOT NULL,
    principal         TEXT NOT NULL,
    connection_id     TEXT NOT NULL,
    grantee_principal TEXT NOT NULL,
    authority_kind    TEXT NOT NULL,
    risk_ceiling      TEXT NOT NULL,
    action_selectors  TEXT NOT NULL,
    expires_at        INTEGER NULL,
    generation        INTEGER NOT NULL,
    created_at_ms     INTEGER NOT NULL,
    revoked_at_ms     INTEGER NOT NULL,
    revoked_by        TEXT NOT NULL
);
CREATE INDEX idx_grant_revocations_principal_connection
    ON grant_revocations (principal, connection_id);
CREATE TRIGGER grant_revocations_no_update BEFORE UPDATE ON grant_revocations
BEGIN
    SELECT RAISE(ABORT, 'grant revocations are immutable');
END;
CREATE TRIGGER grant_revocations_no_delete BEFORE DELETE ON grant_revocations
BEGIN
    SELECT RAISE(ABORT, 'grant revocations are immutable');
END;
"#,
    },
    // Generations through 25 are already recorded in existing stores. Narrow the
    // delete trigger in a new migration so existing stores actually receive the
    // retention policy; the unconditional update trigger remains untouched.
    Migration {
        version: 26,
        statements: r#"
CREATE INDEX idx_audit_ts ON audit_journal (ts, journal_id);
DROP TRIGGER audit_journal_append_only_delete;
CREATE TRIGGER audit_journal_append_only_delete
BEFORE DELETE ON audit_journal
WHEN OLD.ts > (CAST(strftime('%s', 'now') AS INTEGER) * 1000 - 604800000)
BEGIN
    SELECT RAISE(ABORT, 'audit_journal is append-only inside the 7-day delete floor');
END;
"#,
    },
    // Generation 26 is recorded in existing stores. The scheduler visits retention
    // every second, so terminal-age selection must not scan the growing table.
    Migration {
        version: 27,
        statements: r#"
CREATE INDEX idx_reservations_terminal_created_at
    ON reservations (created_at_ms, principal, reservation_id)
    WHERE status IN ('invalidated', 'dispatched', 'expired');
"#,
    },
    // Each catalog refresh invalidates the live reservations of a quarantined
    // action again, even when the action was already quarantined. Index only
    // live reservations so these repeated checks never walk spent history.
    Migration {
        version: 28,
        statements: r#"
CREATE INDEX idx_reservations_reserved_lookup
    ON reservations (principal, connection_id, action)
    WHERE status = 'reserved';
"#,
    },
    Migration {
        version: 29,
        statements: r#"
CREATE TABLE pending_write_reconciliations (
    principal TEXT NOT NULL,
    request_id TEXT NOT NULL,
    record_json TEXT NOT NULL,
    intent_id TEXT,
    expires_at_ms INTEGER NOT NULL,
    PRIMARY KEY (principal, request_id)
);
CREATE INDEX idx_pending_write_reconciliations_expiry
    ON pending_write_reconciliations (expires_at_ms);
CREATE TABLE write_reconciliation_results (
    principal TEXT NOT NULL,
    request_id TEXT NOT NULL,
    acting_principal TEXT NOT NULL,
    connection_id TEXT NOT NULL,
    action TEXT NOT NULL,
    status TEXT NOT NULL,
    reason TEXT,
    updated_at_ms INTEGER NOT NULL,
    PRIMARY KEY (principal, request_id)
);
CREATE INDEX idx_write_reconciliation_results_age ON write_reconciliation_results (updated_at_ms);
"#,
    },
    Migration {
        version: 30,
        statements: r#"
ALTER TABLE grants ADD COLUMN agent_id TEXT;
CREATE TABLE action_requests_v30 (
    request_id TEXT NOT NULL,
    principal TEXT NOT NULL,
    connection_id TEXT NOT NULL,
    action TEXT NOT NULL,
    args_snapshot TEXT NOT NULL,
    schema_hash TEXT NOT NULL,
    requester TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('pending','approved','denied','expired','consumed')),
    decision TEXT,
    decider TEXT,
    expires_at INTEGER NOT NULL,
    created_at_ms INTEGER NOT NULL,
    args_hash TEXT NOT NULL DEFAULT '',
    reconciliation_status TEXT,
    decision_id TEXT,
    agent_id TEXT,
    PRIMARY KEY (principal, request_id)
);
INSERT INTO action_requests_v30 (
    request_id, principal, connection_id, action, args_snapshot, schema_hash,
    requester, status, decision, decider, expires_at, created_at_ms,
    args_hash, reconciliation_status, decision_id
) SELECT request_id, principal, connection_id, action, args_snapshot, schema_hash,
    requester, status, decision, decider, expires_at, created_at_ms,
    args_hash, reconciliation_status, decision_id FROM action_requests;
DROP TABLE action_requests;
ALTER TABLE action_requests_v30 RENAME TO action_requests;
ALTER TABLE audit_journal ADD COLUMN app_handle_id TEXT;
CREATE INDEX idx_grants_agent ON grants (principal, connection_id, agent_id);
CREATE TABLE github_app_handle (
    app_handle_id TEXT PRIMARY KEY,
    agent_id TEXT NOT NULL UNIQUE,
    app_id INTEGER NOT NULL,
    installation_id INTEGER,
    credential_reference TEXT NOT NULL UNIQUE
        CHECK (credential_reference LIKE 'github_app:%' AND length(credential_reference) > 11),
    credential_generation INTEGER NOT NULL DEFAULT 0,
    status TEXT NOT NULL CHECK (status IN ('enabled','disabled')),
    proven_at INTEGER,
    app_handle_generation INTEGER NOT NULL DEFAULT 1,
    connection_principal TEXT NOT NULL,
    connection_id TEXT NOT NULL,
    UNIQUE (connection_principal, connection_id)
);
CREATE TRIGGER github_app_handle_generation AFTER UPDATE ON github_app_handle
WHEN NEW.app_handle_generation = OLD.app_handle_generation
BEGIN
    UPDATE github_app_handle SET app_handle_generation = OLD.app_handle_generation + 1
    WHERE app_handle_id = NEW.app_handle_id;
END;
CREATE TABLE github_repo_binding_generation (
    singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
    generation INTEGER NOT NULL DEFAULT 0
);
INSERT INTO github_repo_binding_generation (singleton, generation) VALUES (1, 0);
CREATE TABLE github_repo_binding (
    repository TEXT PRIMARY KEY,
    app_handle_id TEXT NOT NULL REFERENCES github_app_handle(app_handle_id)
);
CREATE TRIGGER github_repo_binding_insert AFTER INSERT ON github_repo_binding BEGIN
    UPDATE github_repo_binding_generation SET generation = generation + 1 WHERE singleton = 1;
END;
CREATE TRIGGER github_repo_binding_update AFTER UPDATE ON github_repo_binding BEGIN
    UPDATE github_repo_binding_generation SET generation = generation + 1 WHERE singleton = 1;
END;
CREATE TRIGGER github_repo_binding_delete AFTER DELETE ON github_repo_binding BEGIN
    UPDATE github_repo_binding_generation SET generation = generation + 1 WHERE singleton = 1;
END;
CREATE TABLE github_bot_receipt (
    agent_id TEXT NOT NULL,
    request_nonce TEXT NOT NULL,
    request_fingerprint TEXT NOT NULL,
    state TEXT NOT NULL CHECK (state IN ('pending','pending_approval','completed','refused','outcome_unknown')),
    claim_owner TEXT,
    claim_lease_expires_at INTEGER,
    authority_baseline TEXT,
    effects TEXT NOT NULL DEFAULT '[]' CHECK (json_valid(effects) AND json_type(effects) = 'array'),
    action_request_id TEXT,
    outcome TEXT,
    refusal_code TEXT,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL,
    PRIMARY KEY (agent_id, request_nonce)
);
"#,
    },
    // Why actor enrichment left an event's actors unknown, as a bare reason
    // code. Additive: rows written earlier keep NULL here and are served as
    // `unrecorded` when their subscription has an actor source.
    Migration {
        version: 31,
        statements: "ALTER TABLE trigger_events ADD COLUMN actor_unknown_reason TEXT;",
    },
    // The `web_search` tool. Additive only, so a binary built before this
    // generation keeps reading and writing the store after a rollback: it never
    // names the new audit columns (its INSERT lists its columns explicitly, so
    // they stay NULL) and never reads the new table.
    //
    // `query_text` and `result_count` are written only by `web_search` rows. The
    // query is stored as text, an exception to the hash-only argument policy,
    // because a search cannot be reviewed without the words searched for and
    // search terms are not credentials. It ages out with the rest of the
    // journal under the normal audit retention window.
    //
    // `web_search_limits` holds one operator-set row per backend. A backend with
    // no row uses the defaults compiled into the web_search module.
    Migration {
        version: 32,
        statements: r#"
ALTER TABLE audit_journal ADD COLUMN query_text TEXT;
ALTER TABLE audit_journal ADD COLUMN result_count INTEGER;
CREATE TABLE web_search_limits (
    backend                 TEXT PRIMARY KEY,
    per_caller_per_minute   INTEGER NOT NULL CHECK (per_caller_per_minute > 0),
    per_backend_per_minute  INTEGER NOT NULL CHECK (per_backend_per_minute > 0),
    updated_at_ms           INTEGER NOT NULL
);
"#,
    },
    // Revoked bearer bindings no longer confer authority. Keep reference bytes
    // intact so the preceding reference-aware binary can still serve a rollback.
    Migration {
        version: 33,
        statements: "UPDATE connections SET credential_binding = NULL WHERE status = 'revoked' AND credential_binding IS NOT NULL AND substr(credential_binding, 1, 26) != X'706c657875733a7661756c742d7265666572656e63653a763100';",
    },
    // The ordinary approval a reservation was authorized under, so claiming the
    // reservation for dispatch can consume that approval in the same
    // transaction. Additive: rows written earlier, and rows a prior binary
    // writes after a rollback (its INSERT names its columns), keep NULL, which
    // means "no approval to consume".
    Migration {
        version: 34,
        statements: "ALTER TABLE reservations ADD COLUMN approval_request_id TEXT;",
    },
    // The daemon scope a governed call's route was bound under: the binding's
    // scope owner, scope reference, and epoch. There is deliberately no relay or
    // carrier column: a scope identifies the session, while the module that
    // carried the call is already `acting_principal`.
    //
    // - audit_journal: written on both rows of a governed call made under a
    //   scope, NULL otherwise. `scope_parent` is `owner/ref@epoch`.
    // - action_requests: the scope an approval request was raised under, so the
    //   approval can be re-checked against the daemon when it executes, and
    //   `scope_outcome`, what that re-check decided (`approved_waiting` while
    //   held, `not_run:<reason>` when refused).
    // - reservations: the agent grant a call made as an agent was authorized
    //   under, pinned at claim like the module grant.
    //
    // Additive only: every column is nullable, and a binary from before this
    // generation names its columns on INSERT, so after a rollback it keeps
    // writing NULL here and never reads these columns.
    Migration {
        version: 35,
        statements: r#"
ALTER TABLE audit_journal ADD COLUMN scope_owner TEXT;
ALTER TABLE audit_journal ADD COLUMN scope_ref TEXT;
ALTER TABLE audit_journal ADD COLUMN scope_epoch INTEGER;
ALTER TABLE audit_journal ADD COLUMN scope_kind TEXT;
ALTER TABLE audit_journal ADD COLUMN scope_parent TEXT;
ALTER TABLE audit_journal ADD COLUMN scope_parent_state TEXT;
ALTER TABLE audit_journal ADD COLUMN scope_delegates INTEGER;
ALTER TABLE audit_journal ADD COLUMN scope_owner_authorized INTEGER;
ALTER TABLE action_requests ADD COLUMN scope_owner TEXT;
ALTER TABLE action_requests ADD COLUMN scope_ref TEXT;
ALTER TABLE action_requests ADD COLUMN scope_epoch INTEGER;
ALTER TABLE action_requests ADD COLUMN scope_delegates INTEGER;
ALTER TABLE action_requests ADD COLUMN scope_owner_authorized INTEGER;
ALTER TABLE action_requests ADD COLUMN scope_outcome TEXT;
ALTER TABLE reservations ADD COLUMN agent_grant_id TEXT;
"#,
    },
    // Withdrawing a held call by its key (`tool.withdraw`).
    //
    // - `call_key`: the key the carrier gave the call that raised the request,
    //   NULL for a call sent without one. It is unique per carrier: the carrier
    //   is the module that carried the call, already stored as `requester`, so
    //   the unique index is on `(requester, call_key)` and needs no new carrier
    //   column. Two carriers may use the same key for different calls.
    // - `claimed_request_id`: the request id of the dispatch attempt whose claim
    //   consumed the approval. That attempt's `dispatch` audit row holds how the
    //   call settled, which is what a withdrawal arriving after the claim reports.
    // - status `cancelled`: a withdrawn request. Nothing claims, decides or
    //   retries a row in this status, so a withdrawn call can never be sent.
    //
    // SQLite cannot widen a CHECK constraint in place, so the table is rebuilt
    // the way generation 30 rebuilt it, copying every row and column unchanged.
    // Nothing is removed or rewritten, and the new columns are nullable. A binary
    // from before this generation names its columns on INSERT and never matches
    // `cancelled` in any status test, so after a rollback it treats a withdrawn
    // request as spent.
    Migration {
        version: 36,
        statements: r#"
CREATE TABLE action_requests_v36 (
    request_id TEXT NOT NULL,
    principal TEXT NOT NULL,
    connection_id TEXT NOT NULL,
    action TEXT NOT NULL,
    args_snapshot TEXT NOT NULL,
    schema_hash TEXT NOT NULL,
    requester TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN
        ('pending','approved','denied','expired','consumed','cancelled')),
    decision TEXT,
    decider TEXT,
    expires_at INTEGER NOT NULL,
    created_at_ms INTEGER NOT NULL,
    args_hash TEXT NOT NULL DEFAULT '',
    reconciliation_status TEXT,
    decision_id TEXT,
    agent_id TEXT,
    scope_owner TEXT,
    scope_ref TEXT,
    scope_epoch INTEGER,
    scope_delegates INTEGER,
    scope_owner_authorized INTEGER,
    scope_outcome TEXT,
    call_key TEXT,
    claimed_request_id TEXT,
    PRIMARY KEY (principal, request_id)
);
INSERT INTO action_requests_v36 (
    request_id, principal, connection_id, action, args_snapshot, schema_hash,
    requester, status, decision, decider, expires_at, created_at_ms,
    args_hash, reconciliation_status, decision_id, agent_id,
    scope_owner, scope_ref, scope_epoch, scope_delegates, scope_owner_authorized,
    scope_outcome
) SELECT request_id, principal, connection_id, action, args_snapshot, schema_hash,
    requester, status, decision, decider, expires_at, created_at_ms,
    args_hash, reconciliation_status, decision_id, agent_id,
    scope_owner, scope_ref, scope_epoch, scope_delegates, scope_owner_authorized,
    scope_outcome FROM action_requests;
DROP TABLE action_requests;
ALTER TABLE action_requests_v36 RENAME TO action_requests;
CREATE UNIQUE INDEX idx_action_requests_call_key
    ON action_requests (requester, call_key) WHERE call_key IS NOT NULL;
"#,
    },
    // The settled outcome of a claimed approval's send, kept on the request.
    //
    // - `settled_outcome`: the outcome of the first `dispatch` audit row the
    //   claiming attempt (`claimed_request_id`) wrote, copied in the same
    //   transaction as that row. A withdrawal arriving after the claim answers
    //   from here, so its answer no longer depends on the audit row, which
    //   audit retention deletes. NULL until the send settles, and for every
    //   request that settled before this generation (those still answer from
    //   their audit row while it exists).
    // - The partial index finds the request a dispatch row belongs to.
    //
    // Additive only: a binary from before this generation names its columns on
    // INSERT and never reads the new one.
    Migration {
        version: 37,
        statements: r#"
ALTER TABLE action_requests ADD COLUMN settled_outcome TEXT;
CREATE INDEX idx_action_requests_claimed_request
    ON action_requests (principal, claimed_request_id) WHERE claimed_request_id IS NOT NULL;
"#,
    },
    // The call a relayed call came from, as its relay stated it (the tool
    // call's top-level `origin`; see [`RelayOrigin`]).
    //
    // - `origin_carrier`: the principal that carried the original call, in
    //   its stored form (`reserved:broca`).
    // - `origin_call_key`: that carrier's key for the original call.
    //
    // Written on both audit rows of a relayed call and on the approval request
    // it raises. Attribution only: no index, uniqueness rule or lookup reads
    // them. A held request stays keyed on `(requester, call_key)`.
    //
    // Additive only: both pairs are nullable, NULL for every call that stated
    // no origin. A binary from before this generation names its columns on
    // INSERT and never reads these.
    Migration {
        version: 38,
        statements: r#"
ALTER TABLE audit_journal ADD COLUMN origin_carrier TEXT;
ALTER TABLE audit_journal ADD COLUMN origin_call_key TEXT;
ALTER TABLE action_requests ADD COLUMN origin_carrier TEXT;
ALTER TABLE action_requests ADD COLUMN origin_call_key TEXT;
"#,
    },
    // Consent cards: a call held for approval (a pending action request) is
    // also filed with Prefrontal core as a card the user can answer from
    // their phone.
    //
    // - `action_requests.elicitation_id`: the id Prefrontal core returned when
    //   the request's card was filed. NULL for a request with no card (stored
    //   before migration version 39, or its filing failed). The card's answer
    //   is awaited with the id read from the request row. No query looks a
    //   request up by a particular id (one only checks that the column is not
    //   NULL), so the partial index below speeds up nothing. It stays because
    //   migrations are append-only; a later migration may drop it.
    // - `elicitation_answers_cursor`: one row, the position in Prefrontal
    //   core's answer feed up to which every answer has been acted on. It is
    //   written in the same transaction as those answers' outcomes, so a
    //   restart neither acts on an answer twice nor skips one.
    //
    // Additive only: the column is nullable and the table is new. A binary
    // whose migration chain ends at 38 names its columns on INSERT and never
    // reads either.
    Migration {
        version: 39,
        statements: r#"
ALTER TABLE action_requests ADD COLUMN elicitation_id TEXT;
CREATE INDEX idx_action_requests_elicitation
    ON action_requests (elicitation_id) WHERE elicitation_id IS NOT NULL;
CREATE TABLE elicitation_answers_cursor (
    singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
    answers_cursor INTEGER NOT NULL CHECK (answers_cursor >= 0),
    updated_at_ms INTEGER NOT NULL
);
"#,
    },
    // A one-time purge of ended connections and lapsed authority. Revoked
    // connections used to be kept forever with everything keyed by them;
    // nothing reads that data, so it is deleted here, and from now on an
    // operator ends a connection for good with `delete_connection`.
    //
    // - Delete revoked connections and their rows from `probe_subscriptions`,
    //   `trigger_events`, `trigger_subscriptions`, `catalog_actions`, `grants`,
    //   `policies`, `action_requests`, `reservations`, `binding_tickets`,
    //   `write_reconciliation_results`, `pending_write_reconciliations`,
    //   `audit_journal`, and `grant_revocations`, then from `connections` itself.
    //   Revoked connections named by a `github_app_handle` row are excluded:
    //   the handle owns the connection, and `github_repo_binding` holds a
    //   foreign key to the handle.
    // - Every grant whose `expires_at` has passed, on any connection. An
    //   expired grant authorizes nothing.
    //
    // The audit and revocation delete triggers refuse these deletes, so they
    // are dropped and then recreated with SQL copied byte for byte from the
    // migrations that last defined them (`audit_journal_append_only_delete`
    // from migration version 26, `grant_revocations_no_delete` from 25); a
    // schema test compares `sqlite_master` before and after. The runner wraps the whole batch in one transaction.
    //
    // The grant revocation journal (`grant-revocations.jsonl`) is left alone:
    // replaying an entry only acts on a row still in `grants`, and this purge
    // removes every grant of a purged connection, so replay recreates
    // nothing (see `grant_journal::apply`).
    //
    // On a fresh store every statement matches no row.
    Migration {
        version: 40,
        statements: r#"
CREATE TEMP TABLE migration_40_purged_connections AS
    SELECT principal, connection_id FROM connections AS c
    WHERE c.status = 'revoked'
      AND NOT EXISTS (SELECT 1 FROM github_app_handle AS h
                      WHERE h.connection_principal = c.principal
                        AND h.connection_id = c.connection_id);
DELETE FROM probe_subscriptions WHERE subscription_id IN (
    SELECT subscription_id FROM trigger_subscriptions
    WHERE (principal, connection_id) IN (SELECT principal, connection_id FROM migration_40_purged_connections));
DELETE FROM trigger_events
    WHERE (principal, connection_id) IN (SELECT principal, connection_id FROM migration_40_purged_connections);
DELETE FROM trigger_subscriptions
    WHERE (principal, connection_id) IN (SELECT principal, connection_id FROM migration_40_purged_connections);
DELETE FROM catalog_actions
    WHERE (principal, connection_id) IN (SELECT principal, connection_id FROM migration_40_purged_connections);
DELETE FROM grants
    WHERE (principal, connection_id) IN (SELECT principal, connection_id FROM migration_40_purged_connections);
DELETE FROM policies
    WHERE (principal, connection_id) IN (SELECT principal, connection_id FROM migration_40_purged_connections);
DELETE FROM action_requests
    WHERE (principal, connection_id) IN (SELECT principal, connection_id FROM migration_40_purged_connections);
DELETE FROM reservations
    WHERE (principal, connection_id) IN (SELECT principal, connection_id FROM migration_40_purged_connections);
DELETE FROM binding_tickets
    WHERE (principal, connection_id) IN (SELECT principal, connection_id FROM migration_40_purged_connections);
DELETE FROM write_reconciliation_results
    WHERE (principal, connection_id) IN (SELECT principal, connection_id FROM migration_40_purged_connections);
DELETE FROM pending_write_reconciliations
    WHERE (principal, CASE WHEN json_valid(record_json)
                           THEN json_extract(record_json, '$.connection_id') END)
          IN (SELECT principal, connection_id FROM migration_40_purged_connections);
DROP TRIGGER audit_journal_append_only_delete;
DROP TRIGGER grant_revocations_no_delete;
DELETE FROM audit_journal
    WHERE (principal, connection_id) IN (SELECT principal, connection_id FROM migration_40_purged_connections);
DELETE FROM grant_revocations
    WHERE (principal, connection_id) IN (SELECT principal, connection_id FROM migration_40_purged_connections);
CREATE TRIGGER audit_journal_append_only_delete
BEFORE DELETE ON audit_journal
WHEN OLD.ts > (CAST(strftime('%s', 'now') AS INTEGER) * 1000 - 604800000)
BEGIN
    SELECT RAISE(ABORT, 'audit_journal is append-only inside the 7-day delete floor');
END;
CREATE TRIGGER grant_revocations_no_delete BEFORE DELETE ON grant_revocations
BEGIN
    SELECT RAISE(ABORT, 'grant revocations are immutable');
END;
DELETE FROM connections
    WHERE (principal, connection_id) IN (SELECT principal, connection_id FROM migration_40_purged_connections);
DROP TABLE migration_40_purged_connections;
DELETE FROM grants
    WHERE expires_at IS NOT NULL
      AND expires_at <= CAST(strftime('%s', 'now') AS INTEGER) * 1000;
"#,
    },
    Migration {
        version: 41,
        statements: "ALTER TABLE audit_journal ADD COLUMN scope_flow_id TEXT;
              ALTER TABLE action_requests ADD COLUMN scope_flow_id TEXT;",
    },
    Migration {
        version: 42,
        statements: r#"
ALTER TABLE trigger_subscriptions ADD COLUMN project_source TEXT
    CHECK (project_source IN ('hand', 'entorhinal') OR project_source IS NULL);
UPDATE trigger_subscriptions SET project_source = 'hand' WHERE project_id IS NOT NULL;
CREATE TRIGGER subscription_project_source_insert BEFORE INSERT ON trigger_subscriptions
WHEN (NEW.project_id IS NULL) != (NEW.project_source IS NULL)
BEGIN SELECT RAISE(ABORT, 'project and source must be set together'); END;
CREATE TRIGGER subscription_project_source_update BEFORE UPDATE OF project_id, project_source ON trigger_subscriptions
WHEN (NEW.project_id IS NULL) != (NEW.project_source IS NULL)
BEGIN SELECT RAISE(ABORT, 'project and source must be set together'); END;
"#,
    },
    Migration {
        version: 43,
        statements: r#"
CREATE TABLE recipient_allowlist (
    connection_id TEXT NOT NULL,
    agent_id TEXT,
    recipient TEXT NOT NULL CHECK (length(recipient) > 0)
);
CREATE UNIQUE INDEX recipient_allowlist_agent ON recipient_allowlist(connection_id, agent_id, recipient) WHERE agent_id IS NOT NULL;
CREATE UNIQUE INDEX recipient_allowlist_module ON recipient_allowlist(connection_id, recipient) WHERE agent_id IS NULL;
"#,
    },
    Migration {
        version: 44,
        statements: r#"
ALTER TABLE trigger_events ADD COLUMN event_key TEXT;
ALTER TABLE trigger_events ADD COLUMN delivery_id TEXT;
CREATE UNIQUE INDEX idx_trigger_events_key ON trigger_events(subscription_id, event_key)
    WHERE event_key IS NOT NULL;
CREATE UNIQUE INDEX idx_trigger_events_delivery_id ON trigger_events(delivery_id)
    WHERE delivery_id IS NOT NULL;
CREATE TABLE event_outbox (
    event_key TEXT PRIMARY KEY,
    event_id TEXT NOT NULL UNIQUE,
    event_name TEXT NOT NULL,
    repo_id INTEGER NOT NULL,
    change TEXT,
    repo TEXT NOT NULL,
    project TEXT,
    pr TEXT,
    branch TEXT,
    conclusion TEXT,
    created_at_ms INTEGER NOT NULL,
    published_at_ms INTEGER
);
CREATE INDEX idx_event_outbox_pending ON event_outbox(published_at_ms, created_at_ms);
CREATE TABLE github_repo_id_cache (
    repo TEXT PRIMARY KEY CHECK (repo = lower(repo)),
    repo_id INTEGER,
    last_attempt_at_ms INTEGER NOT NULL,
    resolved_at_ms INTEGER
);
CREATE TABLE github_actions_quota (
    reservation_id TEXT PRIMARY KEY,
    reserved_at_ms INTEGER NOT NULL,
    requests INTEGER NOT NULL CHECK (requests IN (1, 8))
);
CREATE INDEX idx_github_actions_quota_time ON github_actions_quota(reserved_at_ms);
CREATE TABLE event_outbox_counters (
    name TEXT PRIMARY KEY,
    value INTEGER NOT NULL DEFAULT 0
);
"#,
    },
    Migration {
        version: 45,
        statements: r#"
DROP TRIGGER subscription_project_source_insert;
DROP TRIGGER subscription_project_source_update;
CREATE TABLE trigger_subscriptions_widened (
    subscription_id TEXT PRIMARY KEY,
    principal TEXT NOT NULL,
    connection_id TEXT NOT NULL,
    action TEXT NOT NULL,
    cadence_s INTEGER NOT NULL CHECK (cadence_s > 0),
    cursor_kind TEXT NOT NULL CHECK (cursor_kind IN
        ('sync_token','ordered_timestamp','snapshot_diff','scalar_diff','sorted_head','probe','ci_runs')),
    cursor_state TEXT NOT NULL DEFAULT '{}',
    schema_hash TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('active','suspended','retired')),
    suspended_reason TEXT,
    last_polled_at_ms INTEGER,
    last_success_at_ms INTEGER,
    consecutive_vendor_failures INTEGER NOT NULL DEFAULT 0 CHECK (consecutive_vendor_failures >= 0),
    generation INTEGER NOT NULL DEFAULT 0,
    created_at_ms INTEGER NOT NULL,
    fixed_args TEXT NOT NULL DEFAULT '{}',
    project_id TEXT,
    actor_source_json TEXT,
    deliver_to TEXT,
    project_source TEXT CHECK (project_source IN ('hand','entorhinal') OR project_source IS NULL)
);
INSERT INTO trigger_subscriptions_widened SELECT * FROM trigger_subscriptions;
DROP TABLE trigger_subscriptions;
ALTER TABLE trigger_subscriptions_widened RENAME TO trigger_subscriptions;
CREATE INDEX idx_trigger_subscriptions_principal ON trigger_subscriptions(principal, created_at_ms);
CREATE INDEX idx_trigger_subscriptions_connection ON trigger_subscriptions(principal, connection_id, status);
CREATE TRIGGER subscription_project_source_insert BEFORE INSERT ON trigger_subscriptions
WHEN (NEW.project_id IS NULL) != (NEW.project_source IS NULL)
BEGIN SELECT RAISE(ABORT, 'project and source must be set together'); END;
CREATE TRIGGER subscription_project_source_update BEFORE UPDATE OF project_id, project_source ON trigger_subscriptions
WHEN (NEW.project_id IS NULL) != (NEW.project_source IS NULL)
BEGIN SELECT RAISE(ABORT, 'project and source must be set together'); END;
"#,
    },
    Migration {
        version: 46,
        statements: r#"
CREATE TABLE relay_cursor (
    source TEXT PRIMARY KEY,
    stream_id TEXT NOT NULL,
    committed_seq INTEGER NOT NULL CHECK (committed_seq BETWEEN 0 AND 9007199254740991)
);
"#,
    },
    Migration {
        version: 47,
        statements: r#"
ALTER TABLE event_outbox ADD COLUMN envelope_v2 TEXT;
ALTER TABLE event_outbox ADD COLUMN digest_v2 TEXT;
ALTER TABLE event_outbox ADD COLUMN published_v2_at_ms INTEGER;
"#,
    },
    // Connection ids are unique only per owning principal, so a recipient
    // allowlist keyed by the id alone was shared by every owner of that id.
    // Each existing row is copied once for every principal that owns a
    // connection with its id, which keeps what each owner could send to
    // before; rows for an id no connection has any more are inert and dropped.
    // The column is nullable so an older binary can still insert its rows;
    // this binary never reads a row without a principal.
    Migration {
        version: 48,
        statements: RECIPIENT_ALLOWLIST_PRINCIPAL_MIGRATION,
    },
    // One policy per (owner, connection, selector). Without the index two
    // concurrent set_policy calls could each find no row and both insert, and
    // the duplicate's effect and expiry would then depend on which row a
    // reader happened to pick. Existing duplicates are resolved first by
    // keeping the row with the lowest policy id, which is the row both
    // set_policy and the governing-policy query already chose. An older binary
    // keeps working: the index only refuses a second row for a scope.
    Migration {
        version: 49,
        statements: r#"
DELETE FROM policies WHERE EXISTS (
    SELECT 1 FROM policies AS kept
    WHERE kept.principal = policies.principal
      AND kept.connection_id = policies.connection_id
      AND kept.action_selector = policies.action_selector
      AND kept.policy_id < policies.policy_id
);
CREATE UNIQUE INDEX policies_scope ON policies(principal, connection_id, action_selector);
"#,
    },
    Migration {
        version: 50,
        statements: r#"
CREATE INDEX idx_event_outbox_pending_v1 ON event_outbox(created_at_ms, event_key)
    WHERE published_at_ms IS NULL;
CREATE INDEX idx_event_outbox_pending_v2 ON event_outbox(created_at_ms, event_key)
    WHERE envelope_v2 IS NOT NULL AND published_v2_at_ms IS NULL;
DROP INDEX idx_event_outbox_pending;
CREATE INDEX idx_github_receipts_pending_lease ON github_bot_receipt(claim_lease_expires_at)
    WHERE state = 'pending';
CREATE INDEX idx_github_receipts_terminal_updated ON github_bot_receipt(updated_at, claim_lease_expires_at)
    WHERE state IN ('completed','refused');
CREATE INDEX idx_trigger_subscriptions_active_due ON trigger_subscriptions(principal, created_at_ms, subscription_id)
    WHERE status = 'active';
"#,
    },
    Migration {
        version: 51,
        statements: r#"
CREATE TABLE consent_call_keys (
    requester TEXT NOT NULL,
    call_key TEXT NOT NULL,
    principal TEXT NOT NULL,
    request_id TEXT NOT NULL,
    PRIMARY KEY (requester, call_key),
    FOREIGN KEY (principal, request_id) REFERENCES action_requests (principal, request_id)
);
"#,
    },
    Migration {
        version: 52,
        statements: r#"
ALTER TABLE event_outbox ADD COLUMN body_v1 TEXT;
ALTER TABLE event_outbox ADD COLUMN digest_v1 TEXT;
CREATE INDEX idx_grants_grantee_kind ON grants(grantee_principal, authority_kind);
CREATE INDEX idx_grants_agent_global ON grants(agent_id) WHERE agent_id IS NOT NULL;
CREATE INDEX idx_connections_app ON connections(app_key, principal, connection_id);
CREATE INDEX idx_connections_id ON connections(connection_id);
CREATE INDEX idx_action_requests_id ON action_requests(request_id);
CREATE INDEX idx_action_requests_call_scope ON action_requests(call_key,scope_owner,scope_ref,scope_epoch) WHERE call_key IS NOT NULL;
CREATE INDEX idx_action_requests_shape ON action_requests(principal,connection_id,action,args_hash);
ALTER TABLE action_requests ADD COLUMN scope_checked_at_ms INTEGER NOT NULL DEFAULT 0;
CREATE INDEX idx_action_requests_waiting ON action_requests(scope_checked_at_ms,created_at_ms,principal,request_id) WHERE status='approved' AND scope_outcome='approved_waiting';
CREATE INDEX idx_trigger_events_global_key ON trigger_events(event_key) WHERE event_key IS NOT NULL;
CREATE INDEX idx_write_results_actor ON write_reconciliation_results(acting_principal,updated_at_ms);
CREATE INDEX idx_github_binding_handle ON github_repo_binding(app_handle_id);
CREATE INDEX idx_subscription_repo ON trigger_subscriptions(lower(json_extract(fixed_args,'$.owner') || '/' || json_extract(fixed_args,'$.repo')));
ALTER TABLE pending_write_reconciliations ADD COLUMN next_attempt_at_ms INTEGER NOT NULL DEFAULT 0;
ALTER TABLE pending_write_reconciliations ADD COLUMN retry_attempts INTEGER NOT NULL DEFAULT 0;
CREATE INDEX idx_reconciliation_next_attempt ON pending_write_reconciliations(next_attempt_at_ms);
ALTER TABLE action_requests ADD COLUMN settled_at_ms INTEGER;
UPDATE action_requests SET settled_at_ms=CAST(round(unixepoch('subsec')*1000) AS INTEGER) WHERE status IN ('consumed','denied','expired','cancelled');
CREATE TRIGGER action_request_settlement_clock AFTER UPDATE OF status ON action_requests
WHEN NEW.status IN ('consumed','denied','expired','cancelled') AND NEW.status <> OLD.status
BEGIN UPDATE action_requests SET settled_at_ms=CAST(round(unixepoch('subsec')*1000) AS INTEGER) WHERE principal=NEW.principal AND request_id=NEW.request_id; END;
CREATE INDEX idx_action_request_live_expiry ON action_requests(expires_at) WHERE status IN ('pending','approved');
CREATE INDEX idx_action_request_retention ON action_requests(settled_at_ms) WHERE status IN ('consumed','denied','expired','cancelled');
ALTER TABLE binding_tickets ADD COLUMN settled_at_ms INTEGER;
UPDATE binding_tickets SET settled_at_ms=CAST(round(unixepoch('subsec')*1000) AS INTEGER) WHERE status IN ('consumed','expired','revoked');
CREATE TRIGGER binding_ticket_settlement_clock AFTER UPDATE OF status ON binding_tickets
WHEN NEW.status IN ('consumed','expired','revoked') AND NEW.status <> OLD.status
BEGIN UPDATE binding_tickets SET settled_at_ms=CAST(round(unixepoch('subsec')*1000) AS INTEGER) WHERE principal=NEW.principal AND ticket_id=NEW.ticket_id; END;
CREATE INDEX idx_binding_ticket_live_expiry ON binding_tickets(expires_at) WHERE status='issued';
CREATE INDEX idx_binding_ticket_retention ON binding_tickets(settled_at_ms) WHERE status IN ('consumed','expired','revoked');
CREATE INDEX idx_github_receipt_unsettled_retention ON github_bot_receipt(updated_at) WHERE state IN ('outcome_unknown','pending','pending_approval');
"#,
    },
    Migration {
        version: 53,
        statements: r#"
CREATE TABLE web_search_order (
    singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
    providers TEXT NOT NULL CHECK (json_valid(providers) AND json_type(providers) = 'array' AND json_array_length(providers) > 0)
);
CREATE TABLE web_search_allowances (
    provider TEXT PRIMARY KEY NOT NULL,
    allowance INTEGER NOT NULL CHECK (allowance BETWEEN 1 AND 10000000)
);
CREATE TABLE web_search_allowance_counts (
    principal TEXT NOT NULL,
    provider TEXT NOT NULL,
    month_utc TEXT NOT NULL CHECK (month_utc GLOB '[0-9][0-9][0-9][0-9]-[0-1][0-9]' AND substr(month_utc, 6, 2) BETWEEN '01' AND '12'),
    used INTEGER NOT NULL CHECK (used >= 0),
    PRIMARY KEY (principal, provider, month_utc)
);
"#,
    },
    Migration {
        version: 54,
        statements: r#"
ALTER TABLE action_requests ADD COLUMN routing_context TEXT;
ALTER TABLE grant_revocations ADD COLUMN agent_id TEXT;
"#,
    },
    Migration {
        version: 55,
        statements: r#"
CREATE TABLE event_outbox_failures (
    event_key TEXT NOT NULL REFERENCES event_outbox(event_key) ON DELETE CASCADE,
    version INTEGER NOT NULL CHECK(version IN (1,2)),
    failed_at_ms INTEGER NOT NULL,
    failure_reason TEXT NOT NULL,
    PRIMARY KEY(event_key,version)
);
CREATE INDEX idx_github_binding_lower_repo ON github_repo_binding(lower(repository));
"#,
    },
    // GitHub bot reads share each App installation's 5,000-request hourly
    // quota with that bot's writes. The ledger counts the read requests each
    // installation's handle sent in the trailing hour, so reads can be capped
    // below the quota and writes always keep headroom. The rate-limit row
    // keeps the last `x-ratelimit-remaining` and reset GitHub reported for
    // the handle. The audit column records the agent a worker scope works
    // for, kept apart from `agent_id`, which only ever names the acting or
    // attributed agent.
    Migration {
        version: 56,
        statements: r#"
CREATE TABLE github_bot_read_ledger (
    app_handle_id TEXT NOT NULL,
    reserved_at_ms INTEGER NOT NULL,
    units INTEGER NOT NULL CHECK (units BETWEEN 1 AND 16)
);
CREATE INDEX idx_github_bot_read_ledger_handle_time ON github_bot_read_ledger(app_handle_id, reserved_at_ms);
CREATE TABLE github_bot_rate_limit (
    app_handle_id TEXT PRIMARY KEY NOT NULL,
    remaining INTEGER NOT NULL CHECK (remaining >= 0),
    reset_at_ms INTEGER NOT NULL,
    observed_at_ms INTEGER NOT NULL
);
ALTER TABLE audit_journal ADD COLUMN scope_on_behalf_of_agent TEXT;
"#,
    },
    Migration {
        version: 57,
        statements: "ALTER TABLE connections ADD COLUMN instance_url TEXT;
                     ALTER TABLE binding_tickets ADD COLUMN instance_url TEXT;",
    },
    Migration {
        version: 58,
        statements: r#"
CREATE TABLE gmail_accounts (
    principal TEXT NOT NULL, connection_id TEXT NOT NULL, mailbox TEXT NOT NULL,
    next_send_ms INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (principal, connection_id)
);
CREATE TABLE sent_text (
    row_id TEXT PRIMARY KEY, principal TEXT NOT NULL, connection_id TEXT NOT NULL,
    recipient_hash TEXT NOT NULL, key_id TEXT NOT NULL, enc BLOB NOT NULL,
    ciphertext BLOB NOT NULL, expires_at_ms INTEGER NOT NULL, created_at_ms INTEGER NOT NULL
);
CREATE INDEX sent_text_expiry ON sent_text(expires_at_ms);
CREATE TABLE sent_text_settings (
    singleton INTEGER PRIMARY KEY CHECK(singleton=1),
    retention_days INTEGER NOT NULL CHECK(retention_days BETWEEN 1 AND 3650)
);
INSERT INTO sent_text_settings VALUES (1,30);
ALTER TABLE action_requests ADD COLUMN terminal_args_snapshot TEXT;
CREATE TRIGGER scrub_gmail_terminal_text AFTER UPDATE OF status ON action_requests
WHEN NEW.action='gmail.send' AND NEW.status IN ('consumed','denied','expired','cancelled')
     AND NEW.terminal_args_snapshot IS NOT NULL
BEGIN
    UPDATE action_requests SET args_snapshot=NEW.terminal_args_snapshot,
        terminal_args_snapshot=NULL
    WHERE principal=NEW.principal AND request_id=NEW.request_id;
END;
"#,
    },
    Migration {
        version: 59,
        statements: r#"
CREATE TABLE web_search_auto_connections (
    principal TEXT NOT NULL,
    provider TEXT NOT NULL,
    credential_id TEXT NOT NULL,
    incarnation TEXT NOT NULL,
    record_version INTEGER NOT NULL CHECK(record_version > 0),
    connection_id TEXT NOT NULL,
    appended_at_ms INTEGER,
    revoked_at_ms INTEGER,
    PRIMARY KEY (principal, provider, credential_id, incarnation, record_version)
);
"#,
    },
    Migration {
        version: 60,
        statements: r#"
CREATE TABLE github_manifest_binding (
    app_handle_id TEXT NOT NULL REFERENCES github_app_handle(app_handle_id) ON DELETE CASCADE,
    repository TEXT NOT NULL,
    agent_id TEXT NOT NULL,
    proposal_id TEXT,
    manifest_version INTEGER,
    manifest_sha256 TEXT,
    statement_b64url TEXT,
    expires_at_ms INTEGER,
    state TEXT NOT NULL CHECK(state IN ('observed','pending','card_conflict','awaiting_active','declined','expired','terminal','bound')),
    card_id TEXT,
    present INTEGER NOT NULL CHECK(present IN (0,1)),
    revision INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY(app_handle_id, repository)
);
CREATE UNIQUE INDEX github_manifest_proposal_id ON github_manifest_binding(proposal_id)
    WHERE proposal_id IS NOT NULL;
"#,
    },
    // Federated authority is separate from local grants. Existing writers name
    // their columns, leaving the new audit and reservation fields NULL.
    Migration {
        version: 61,
        statements: include_str!("../federated_schema.sql"),
    },
    Migration {
        version: 62,
        statements: r#"
CREATE TABLE route_fact_outbox (
    msg_id TEXT PRIMARY KEY NOT NULL,
    body TEXT NOT NULL CHECK(length(CAST(body AS BLOB)) <= 4096),
    created_at_ms INTEGER NOT NULL
);
CREATE INDEX route_fact_outbox_age ON route_fact_outbox(created_at_ms, msg_id);
"#,
    },
    // Keep the old identity's grants for rollback binaries without bumping
    // grant or connection generations or writing audit/revocation records.
    // Opening a restored older database runs this before journal replay, so
    // `PlexusStore::open` revokes the copies of grants the journal had already
    // revoked.
    // Deterministic copy ids let later journal entries remove those same
    // copies after a backup restore.
    Migration {
        version: 63,
        statements: PREFRONTAL_GRANT_BACKFILL,
    },
    Migration {
        version: 64,
        statements: r#"
CREATE TABLE policy_apply_switch (
    service TEXT PRIMARY KEY NOT NULL,
    enabled INTEGER NOT NULL CHECK(enabled IN (0, 1))
);
CREATE TABLE policy_applied (
    service TEXT NOT NULL,
    agent TEXT NOT NULL,
    policy_version INTEGER NOT NULL CHECK(policy_version > 0),
    policy_sha256 TEXT NOT NULL,
    manifest_version INTEGER NOT NULL CHECK(manifest_version > 0),
    grant_ids TEXT NOT NULL,
    applied_at_ms INTEGER NOT NULL,
    PRIMARY KEY (service, agent)
);
"#,
    },
    Migration {
        version: 65,
        statements: r#"
CREATE TABLE github_attested_probe (
    app_handle_id TEXT PRIMARY KEY NOT NULL REFERENCES github_app_handle(app_handle_id) ON DELETE CASCADE,
    next_probe_at_ms INTEGER NOT NULL
);

-- A status write to disabled is intentional even if the handle was already disabled.
CREATE TRIGGER github_attested_probe_handle_disabled AFTER UPDATE OF status ON github_app_handle
WHEN NEW.status = 'disabled' BEGIN
    DELETE FROM github_attested_probe WHERE app_handle_id = NEW.app_handle_id;
END;

CREATE TRIGGER github_attested_probe_connection_disabled AFTER UPDATE OF status ON connections
WHEN NEW.status <> 'active' BEGIN
    DELETE FROM github_attested_probe WHERE app_handle_id IN (
        SELECT app_handle_id FROM github_app_handle
        WHERE connection_principal = NEW.principal AND connection_id = NEW.connection_id
    );
END;

CREATE TRIGGER github_attested_probe_connection_deleted AFTER DELETE ON connections BEGIN
    DELETE FROM github_attested_probe WHERE app_handle_id IN (
        SELECT app_handle_id FROM github_app_handle
        WHERE connection_principal = OLD.principal AND connection_id = OLD.connection_id
    );
END;
"#,
    },
    Migration {
        version: 66,
        statements: r#"
CREATE TABLE connector_home_generation (
    role TEXT PRIMARY KEY,
    highest_gen TEXT NOT NULL
);
"#,
    },
    Migration {
        version: 67,
        statements: r#"
CREATE TABLE github_outside_watches (
    flow_id                   TEXT NOT NULL,
    agent_id                  TEXT NOT NULL,
    repository                TEXT NOT NULL CHECK(repository = lower(repository)),
    kind                      TEXT NOT NULL,
    number                    INTEGER NOT NULL,
    expires_at_ms             INTEGER NOT NULL,
    subscription_id           TEXT NOT NULL REFERENCES trigger_subscriptions(subscription_id) ON DELETE CASCADE,
    created_at_ms             INTEGER NOT NULL,
    last_public_check_at_ms   INTEGER NOT NULL,
    last_public_attempt_at_ms INTEGER NOT NULL,
    repo_id                   INTEGER NOT NULL,
    PRIMARY KEY (flow_id, repository, kind, number),
    CHECK ((kind = 'release' AND number = 0) OR (kind IN ('issue', 'pull_request') AND number > 0))
);
CREATE INDEX idx_github_outside_watches_subscription ON github_outside_watches (subscription_id);
CREATE INDEX idx_github_outside_watches_repository ON github_outside_watches (repository, kind);
"#,
    },
    Migration {
        version: 68,
        statements: r#"
CREATE TABLE connection_labels (
    principal TEXT NOT NULL,
    connection_id TEXT NOT NULL,
    label TEXT NOT NULL CHECK(length(label) BETWEEN 2 AND 32
        AND label GLOB '[a-z]*' AND label NOT GLOB '*[^a-z0-9-]*'),
    membership_id TEXT NOT NULL UNIQUE,
    PRIMARY KEY (principal, connection_id, label),
    FOREIGN KEY (principal, connection_id) REFERENCES connections(principal, connection_id) ON DELETE CASCADE
);
CREATE INDEX idx_connection_labels_label ON connection_labels(principal, label, connection_id);

CREATE TABLE label_grants (
    grant_id TEXT NOT NULL CHECK(grant_id GLOB 'lg_*'),
    principal TEXT NOT NULL,
    grantee_principal TEXT NOT NULL CHECK(grantee_principal GLOB 'reserved:?*' AND instr(grantee_principal, '*') = 0),
    label TEXT NOT NULL CHECK(length(label) BETWEEN 2 AND 32
        AND label GLOB '[a-z]*' AND label NOT GLOB '*[^a-z0-9-]*'),
    authority_kind TEXT NOT NULL CHECK(authority_kind IN ('invoke','poll','events_consume')),
    action_selectors TEXT NOT NULL CHECK(json_valid(action_selectors) AND json_type(action_selectors) = 'array'),
    expires_at INTEGER,
    generation INTEGER NOT NULL DEFAULT 0,
    created_at_ms INTEGER NOT NULL,
    PRIMARY KEY (principal, grant_id)
);
CREATE INDEX idx_label_grants_label ON label_grants(principal, label);
CREATE INDEX idx_label_grants_grantee ON label_grants(grantee_principal, authority_kind);

ALTER TABLE binding_tickets ADD COLUMN label_grant_snapshot TEXT;

-- Project label authority onto the connection as it exists now, never onto bot
-- handles. Only named actions within the current connection ceiling survive.
-- Leave temporary connection states to the same gates that check per-connection grants.
CREATE VIEW call_grants AS
SELECT grant_id, principal, connection_id, grantee_principal, risk_ceiling,
       action_selectors, authority_kind, expires_at, generation, agent_id, 0 AS label_priority
FROM grants
UNION ALL
SELECT g.grant_id, c.principal, c.connection_id, g.grantee_principal, c.ceiling_risk,
       (SELECT json_group_array(a.value) FROM json_each(g.action_selectors) a
        JOIN catalog_actions ca ON ca.principal=c.principal AND ca.connection_id=c.connection_id
                                AND ca.name=a.value
        WHERE a.type='text' AND a.value<>'' AND instr(a.value, '*')=0
          AND EXISTS (SELECT 1 FROM json_each(c.ceiling_selectors) s WHERE s.value IN (a.value, '*'))
          AND (ca.risk='read' OR (ca.risk='write' AND c.ceiling_risk IN ('write','destructive'))
                              OR (ca.risk='destructive' AND c.ceiling_risk='destructive'))),
       g.authority_kind, g.expires_at, g.generation, NULL, 1
FROM label_grants g
JOIN connection_labels l ON l.principal=g.principal AND l.label=g.label
JOIN connections c ON c.principal=l.principal AND c.connection_id=l.connection_id
WHERE c.status <> 'revoked'
  -- Pending and older connections can lack a valid recorded risk ceiling.
  AND c.ceiling_risk IN ('read','write','destructive')
  AND c.connection_id NOT GLOB 'github-handle-*'
  AND NOT EXISTS (SELECT 1 FROM github_app_handle h
                  WHERE h.connection_principal=c.principal AND h.connection_id=c.connection_id);
"#,
    },
    Migration {
        version: 69,
        statements: r#"
ALTER TABLE app_manifests ADD COLUMN plugin_package TEXT;

CREATE TABLE catalog_plugin_installs (
    package TEXT NOT NULL PRIMARY KEY,
    version TEXT NOT NULL,
    manifest_sha256 TEXT NOT NULL,
    archive_sha256 TEXT NOT NULL,
    key TEXT NOT NULL UNIQUE,
    connection_id TEXT NOT NULL UNIQUE,
    generation_id TEXT NOT NULL,
    key_provider TEXT,
    credential_id TEXT
);
"#,
    },
    Migration {
        version: 70,
        statements: "ALTER TABLE event_outbox ADD COLUMN agent TEXT;",
    },
    Migration {
        version: 71,
        statements: r#"
ALTER TABLE catalog_plugin_installs ADD COLUMN capability_tag TEXT;
ALTER TABLE catalog_plugin_installs ADD COLUMN capability_title TEXT;
ALTER TABLE catalog_plugin_installs ADD COLUMN capability_guide TEXT;

CREATE TABLE catalog_plugin_pick_offers (
    picks_digest TEXT NOT NULL PRIMARY KEY,
    package TEXT NOT NULL,
    manifest_sha256 TEXT NOT NULL,
    option_ids TEXT NOT NULL CHECK(json_valid(option_ids) AND json_type(option_ids) = 'array'),
    created_at_ms INTEGER NOT NULL
);
CREATE INDEX idx_catalog_plugin_pick_offers_package ON catalog_plugin_pick_offers(package);

CREATE TABLE catalog_plugin_retired_tool_names (
    name TEXT NOT NULL PRIMARY KEY,
    package TEXT NOT NULL
);

CREATE TABLE plugin_grant_sources (
    grant_id TEXT NOT NULL PRIMARY KEY,
    source_kind TEXT NOT NULL CHECK(source_kind IN ('install_review', 'grant_request')),
    source_id TEXT NOT NULL
);
"#,
    },
    Migration {
        version: 72,
        statements: r#"
CREATE TABLE github_bot_package_decision (
    agent_id      TEXT NOT NULL PRIMARY KEY,
    decision      TEXT NOT NULL CHECK (decision IN ('ensure', 'remove')),
    version       INTEGER NOT NULL CHECK (version > 0),
    generation    INTEGER NOT NULL CHECK (generation > 0),
    acked         INTEGER NOT NULL CHECK (acked IN (0, 1)),
    last_code     TEXT,
    updated_at_ms INTEGER NOT NULL
);
"#,
    },
    Migration {
        version: 73,
        statements: r#"
CREATE TABLE target_rules (
    rule_id       TEXT NOT NULL PRIMARY KEY,
    owner         TEXT NOT NULL,
    holder_kind   TEXT NOT NULL CHECK (holder_kind IN ('agent','module','any_local','paired')),
    holder_id     TEXT,
    connection_id TEXT NOT NULL,
    action        TEXT NOT NULL CHECK (action <> ''),
    kind          TEXT,
    scope         TEXT,
    value         TEXT,
    effect        TEXT NOT NULL CHECK (effect IN ('allow','deny')),
    made_by       TEXT NOT NULL CHECK (made_by IN ('app','migration') OR made_by GLOB 'card:?*'),
    created_at_ms INTEGER NOT NULL,
    revoked_at_ms INTEGER,
    CHECK ((holder_kind IN ('agent','paired') AND holder_id IS NOT NULL AND holder_id <> '')
        OR (holder_kind IN ('module','any_local') AND holder_id IS NULL)),
    CHECK ((kind IS NULL AND scope IS NULL AND value IS NULL AND holder_kind <> 'paired')
        OR (kind IS NOT NULL AND kind IN ('email','web.host')
            AND scope IS NOT NULL AND scope IN ('exact','domain')
            AND value IS NOT NULL AND value <> '')),
    FOREIGN KEY (owner, connection_id) REFERENCES connections (principal, connection_id)
);
CREATE INDEX target_rules_connection ON target_rules(owner, connection_id, action);
-- SQLite treats NULLs as distinct in unique indices. Empty strings are
-- disallowed in these fields, so they can stand for absent key components.
CREATE UNIQUE INDEX target_rules_live_key ON target_rules(
    owner, connection_id, action, holder_kind, coalesce(holder_id, ''),
    coalesce(kind, ''), coalesce(scope, ''), coalesce(value, ''), effect
) WHERE revoked_at_ms IS NULL;

CREATE TABLE upgrade_card_withdrawals (request_id TEXT NOT NULL PRIMARY KEY);
ALTER TABLE action_requests ADD COLUMN offered_rules_json TEXT;
ALTER TABLE federated_card_records ADD COLUMN offered_rules_json TEXT;
ALTER TABLE audit_journal ADD COLUMN rule_id TEXT;
ALTER TABLE audit_journal ADD COLUMN held_request_id TEXT;
"#,
    },
    Migration {
        version: 74,
        statements: r#"
ALTER TABLE action_requests ADD COLUMN usage_owner_json TEXT;
CREATE TABLE usage_outbox (
    sequence           INTEGER PRIMARY KEY,
    producer_ref       TEXT NOT NULL UNIQUE,
    params_json        TEXT NOT NULL,
    next_attempt_at_ms INTEGER NOT NULL DEFAULT 0,
    failures           INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX usage_outbox_due ON usage_outbox(next_attempt_at_ms, sequence);
"#,
    },
    Migration {
        version: 75,
        statements: r#"
ALTER TABLE connection_labels ADD COLUMN default_search_action TEXT
    CHECK(default_search_action IS NULL OR (principal='direct' AND label='web-search'
                                          AND default_search_action IN ('search','searchGitHub')));
ALTER TABLE label_grants ADD COLUMN is_default_search INTEGER NOT NULL DEFAULT 0
    CHECK(is_default_search=0 OR (is_default_search=1 AND principal='direct' AND label='web-search'
                                AND authority_kind='invoke' AND expires_at IS NULL));

CREATE TABLE label_grant_revocations (
    principal TEXT NOT NULL,
    grant_id TEXT NOT NULL,
    revoked_at_ms INTEGER NOT NULL,
    PRIMARY KEY (principal, grant_id)
);

DROP VIEW call_grants;
CREATE VIEW call_grants AS
SELECT grant_id, principal, connection_id, grantee_principal, risk_ceiling,
       action_selectors, authority_kind, expires_at, generation, agent_id, 0 AS label_priority
FROM grants
UNION ALL
SELECT g.grant_id, c.principal, c.connection_id, g.grantee_principal, c.ceiling_risk,
       (SELECT json_group_array(a.value) FROM json_each(g.action_selectors) a
        JOIN catalog_actions ca ON ca.principal=c.principal AND ca.connection_id=c.connection_id
                                AND ca.name=a.value
        WHERE a.type='text' AND a.value<>'' AND instr(a.value, '*')=0
          AND (g.is_default_search=0 OR a.value=l.default_search_action)
          AND EXISTS (SELECT 1 FROM json_each(c.ceiling_selectors) s WHERE s.value IN (a.value, '*'))
          AND (ca.risk='read' OR (g.is_default_search=0
                  AND ((ca.risk='write' AND c.ceiling_risk IN ('write','destructive'))
                       OR (ca.risk='destructive' AND c.ceiling_risk='destructive'))))),
       g.authority_kind, g.expires_at, g.generation, NULL, 1
FROM label_grants g
JOIN connection_labels l ON l.principal=g.principal AND l.label=g.label
JOIN connections c ON c.principal=l.principal AND c.connection_id=l.connection_id
WHERE (g.is_default_search=0 OR l.default_search_action IS NOT NULL)
  AND c.status <> 'revoked'
  AND c.ceiling_risk IN ('read','write','destructive')
  AND c.connection_id NOT GLOB 'github-handle-*'
  AND NOT EXISTS (SELECT 1 FROM github_app_handle h
                  WHERE h.connection_principal=c.principal AND h.connection_id=c.connection_id);
"#,
    },
    Migration {
        version: 76,
        statements: r#"
ALTER TABLE label_grants ADD COLUMN is_default_github INTEGER NOT NULL DEFAULT 0
    CHECK(is_default_github=0 OR (is_default_github=1 AND principal='direct' AND label='github'
                                AND grantee_principal='reserved:basal' AND expires_at IS NULL));

DROP VIEW call_grants;
CREATE VIEW call_grants AS
SELECT grant_id, principal, connection_id, grantee_principal, risk_ceiling,
       action_selectors, authority_kind, expires_at, generation, agent_id, 0 AS label_priority
FROM grants
UNION ALL
SELECT g.grant_id, c.principal, c.connection_id, g.grantee_principal, c.ceiling_risk,
       (SELECT json_group_array(a.value) FROM json_each(g.action_selectors) a
        JOIN catalog_actions ca ON ca.principal=c.principal AND ca.connection_id=c.connection_id
                                AND ca.name=a.value
        WHERE a.type='text' AND a.value<>'' AND instr(a.value, '*')=0
          AND (g.is_default_search=0 OR a.value=l.default_search_action)
          AND EXISTS (SELECT 1 FROM json_each(c.ceiling_selectors) s WHERE s.value IN (a.value, '*'))
          AND (ca.risk='read' OR (g.is_default_search=0 AND g.is_default_github=0
                  AND ((ca.risk='write' AND c.ceiling_risk IN ('write','destructive'))
                       OR (ca.risk='destructive' AND c.ceiling_risk='destructive'))))),
       g.authority_kind, g.expires_at, g.generation, NULL, 1
FROM label_grants g
JOIN connection_labels l ON l.principal=g.principal AND l.label=g.label
JOIN connections c ON c.principal=l.principal AND c.connection_id=l.connection_id
WHERE (g.is_default_search=0 OR l.default_search_action IS NOT NULL)
  AND c.status <> 'revoked'
  AND c.ceiling_risk IN ('read','write','destructive')
  AND c.connection_id NOT GLOB 'github-handle-*'
  AND NOT EXISTS (SELECT 1 FROM github_app_handle h
                  WHERE h.connection_principal=c.principal AND h.connection_id=c.connection_id);
"#,
    },
    Migration {
        version: 77,
        statements: "ALTER TABLE github_manifest_binding ADD COLUMN card_approved INTEGER NOT NULL DEFAULT 0 CHECK(card_approved IN (0,1));",
    },
    Migration {
        version: 78,
        statements: r#"
ALTER TABLE catalog_actions ADD COLUMN tool_label TEXT;
ALTER TABLE catalog_actions ADD COLUMN tool_tags_json TEXT;
ALTER TABLE catalog_actions ADD COLUMN tool_annotations_json TEXT;
ALTER TABLE catalog_actions ADD COLUMN tool_label_source TEXT;
ALTER TABLE catalog_actions ADD COLUMN tool_description TEXT;
ALTER TABLE catalog_actions ADD COLUMN tool_annotations_hash TEXT;
ALTER TABLE catalog_actions ADD COLUMN tool_pinned_schema_hash TEXT;
ALTER TABLE catalog_actions ADD COLUMN tool_pinned_annotations_hash TEXT;
ALTER TABLE catalog_actions ADD COLUMN tool_read_ask_first INTEGER;

CREATE TABLE connection_tool_choices (
    principal TEXT NOT NULL,
    connection_id TEXT NOT NULL,
    action TEXT NOT NULL,
    off INTEGER NOT NULL CHECK(off IN (0, 1)),
    label_override TEXT CHECK(label_override IN ('read', 'write', 'destructive')),
    set_at_ms INTEGER NOT NULL,
    set_by TEXT NOT NULL,
    PRIMARY KEY (principal, connection_id, action),
    FOREIGN KEY (principal, connection_id) REFERENCES connections (principal, connection_id) ON DELETE CASCADE
);
"#,
    },
    Migration {
        version: 79,
        statements: concat!(
            include_str!("github/vault_owner_policy_backfill.sql"),
            r#"
INSERT INTO policies (policy_id, principal, connection_id, action_selector, effect, generation, updated_at_ms)
SELECT 'policy:github-owner:' || connection_id || ':' || action, principal, connection_id,
       action, 'allow', 1, unixepoch() * 1000
FROM missing_owner_policies;
"#,
        ),
    },
    Migration {
        version: 80,
        statements: r#"
CREATE TABLE web_search_card_wait (
    resume_id TEXT NOT NULL PRIMARY KEY,
    caller TEXT NOT NULL,
    payload TEXT NOT NULL,
    budget_owner TEXT NOT NULL,
    request_id TEXT NOT NULL UNIQUE,
    first_pending_at_ms INTEGER NOT NULL,
    expires_at_ms INTEGER NOT NULL,
    next_check_at_ms INTEGER NOT NULL,
    state TEXT NOT NULL CHECK(state IN ('in_flight', 'ready', 'withdraw'))
);
CREATE INDEX web_search_card_wait_expiry ON web_search_card_wait(expires_at_ms);
CREATE INDEX web_search_card_wait_state ON web_search_card_wait(state, next_check_at_ms);
"#,
    },
    Migration {
        version: 81,
        statements: "ALTER TABLE catalog_plugin_installs ADD COLUMN capability_summary TEXT;",
    },
    Migration {
        version: 82,
        statements: r#"
CREATE TABLE github_bot_grants_observation (
    singleton INTEGER PRIMARY KEY CHECK(singleton = 1),
    mode TEXT NOT NULL CHECK(mode IN ('policy', 'grants')),
    generation INTEGER,
    CHECK((mode = 'policy') = (generation IS NULL))
);
"#,
    },
    // Gmail moved to Google's MCP server. The removed send path no longer
    // pins mailboxes, archives sent text or stores a second argument snapshot.
    Migration {
        version: 83,
        statements: r#"
DROP INDEX sent_text_expiry;
DROP TABLE gmail_accounts;
DROP TABLE sent_text;
DROP TABLE sent_text_settings;
DROP TRIGGER scrub_gmail_terminal_text;
ALTER TABLE action_requests DROP COLUMN terminal_args_snapshot;
"#,
    },
    PLUGIN_OAUTH_SCOPES_MIGRATION,
    // Calls to server-listed plugin tools are approved on cards that show the
    // call's own arguments as a temporary preview, which Approvals keeps only
    // in memory. Plexus keeps such a call's arguments only until it settles:
    // the trigger replaces them with JSON null on every terminal status, so
    // operator approval, expiry sweeps and withdrawal all clear them too, and
    // only `args_hash` remains. It first overwrites them with spaces of the
    // same byte length: SQLite rewrites a same-size row in place, so the
    // stored bytes are overwritten rather than left in the page's free space.
    // The `transient_preview_refiles` column also counts the one refiling
    // allowed when Approvals restarts and withdraws a pending card.
    Migration {
        version: 85,
        statements: r#"
ALTER TABLE action_requests ADD COLUMN transient_preview_refiles INTEGER;
ALTER TABLE federated_card_records ADD COLUMN transient_preview_refiles INTEGER;
CREATE TRIGGER clear_transient_preview_args AFTER UPDATE OF status ON action_requests
WHEN NEW.transient_preview_refiles IS NOT NULL
     AND NEW.status NOT IN ('pending','approved')
     AND NEW.args_snapshot <> 'null'
BEGIN
    UPDATE action_requests
    SET args_snapshot=printf('%*s', length(CAST(NEW.args_snapshot AS BLOB)), '')
    WHERE principal=NEW.principal AND request_id=NEW.request_id;
    UPDATE action_requests SET args_snapshot='null'
    WHERE principal=NEW.principal AND request_id=NEW.request_id;
END;
"#,
    },
    Migration {
        version: 86,
        statements: PLUGIN_CARRIER_MOVE,
    },
    Migration {
        version: 87,
        statements: r#"
CREATE TABLE email_rules (
    rule_id TEXT PRIMARY KEY NOT NULL,
    owner TEXT NOT NULL,
    connection_id TEXT NOT NULL,
    agent_id TEXT NOT NULL,
    credential_id TEXT NOT NULL,
    account_id TEXT NOT NULL,
    address TEXT NOT NULL,
    actions_json TEXT NOT NULL CHECK(json_valid(actions_json) AND json_type(actions_json)='array'),
    recipient_kind TEXT NOT NULL CHECK(recipient_kind IN ('exact','domain','anyone')),
    recipient_value TEXT,
    effect TEXT NOT NULL CHECK(effect IN ('allow','block')),
    created_at_ms INTEGER NOT NULL,
    revoked_at_ms INTEGER,
    CHECK((recipient_kind='anyone') = (recipient_value IS NULL)),
    FOREIGN KEY (owner, connection_id) REFERENCES connections (principal, connection_id)
);
CREATE INDEX email_rules_live ON email_rules (owner, connection_id, agent_id)
    WHERE revoked_at_ms IS NULL;
"#,
    },
    // What a server-listed tool's answers look like, for the `Returns:` line
    // its description ends with. `tool_output_schema_json` is the server's
    // own `outputSchema` from its latest tool listing. The other two hold
    // the field names learned from successful answers, and the tool's pinned
    // schema and annotations hashes at the time they were learned. A reader
    // ignores a learned shape whose pins no longer match, so approving a
    // changed tool starts learning again. None of the three is part of a
    // pin, so changing them never holds a tool. Existing rows start empty.
    Migration {
        version: 88,
        statements: r#"
ALTER TABLE catalog_actions ADD COLUMN tool_output_schema_json TEXT;
ALTER TABLE catalog_actions ADD COLUMN tool_answer_shape_json TEXT;
ALTER TABLE catalog_actions ADD COLUMN tool_answer_shape_pins TEXT;
"#,
    },
    // A successful empty listing leaves no tool rows to infer completion from.
    // Before this column existed, only discovered tool rows prove a listing.
    Migration {
        version: 89,
        statements: r#"
ALTER TABLE connections ADD COLUMN tool_listing TEXT NOT NULL DEFAULT 'pending'
    CHECK(tool_listing IN ('pending', 'listed', 'failed'));
UPDATE connections AS c SET tool_listing='listed'
WHERE EXISTS (
    SELECT 1 FROM catalog_actions AS a
    WHERE a.principal=c.principal AND a.connection_id=c.connection_id
      AND a.tool_annotations_hash IS NOT NULL
);
"#,
    },
    Migration {
        version: 90,
        statements: "ALTER TABLE trigger_subscriptions ADD COLUMN relay_poll_retry_s INTEGER;",
    },
    Migration {
        version: 91,
        statements: r#"
-- 0: awaiting hub publish; 1: awaiting hub delivery; 2: local notices eligible.
ALTER TABLE event_outbox ADD COLUMN hub_phase INTEGER NOT NULL DEFAULT 0
    CHECK(hub_phase IN (0, 1, 2));
ALTER TABLE event_outbox ADD COLUMN hub_omitted_bodies INTEGER NOT NULL DEFAULT 0;
ALTER TABLE event_outbox ADD COLUMN hub_item_number INTEGER;
UPDATE event_outbox SET hub_phase=2
    WHERE (published_at_ms IS NOT NULL OR EXISTS (
        SELECT 1 FROM event_outbox_failures f WHERE f.event_key=event_outbox.event_key AND f.version=1))
      AND (digest_v2 IS NULL OR published_v2_at_ms IS NOT NULL OR EXISTS (
        SELECT 1 FROM event_outbox_failures f WHERE f.event_key=event_outbox.event_key AND f.version=2));
CREATE INDEX idx_event_outbox_pending_hub ON event_outbox(created_at_ms, event_key)
    WHERE hub_phase=0;
DROP INDEX idx_event_outbox_pending_v2;
CREATE INDEX idx_event_outbox_pending_v2 ON event_outbox(created_at_ms, event_key)
    WHERE digest_v2 IS NOT NULL AND published_v2_at_ms IS NULL;
CREATE INDEX idx_event_outbox_local_v1 ON event_outbox(created_at_ms, event_key)
    WHERE hub_phase=2 AND published_at_ms IS NULL;
CREATE INDEX idx_event_outbox_local_v2 ON event_outbox(created_at_ms, event_key)
    WHERE hub_phase=2 AND digest_v2 IS NOT NULL AND published_v2_at_ms IS NULL;
"#,
    },
    Migration {
        version: 92,
        statements: "CREATE INDEX idx_trigger_events_ci_run_subscription
            ON trigger_events(principal, subscription_id, created_at_ms,
                json_extract(payload,'$.id'), json_extract(payload,'$.run_attempt'), event_key)
            WHERE item_kind='ci_run';",
    },
    Migration {
        version: 93,
        statements: include_str!("migrations/github_fleet_watches.sql"),
    },
    Migration {
        version: 94,
        statements: "CREATE TABLE fleet_watch_local_only (
            key TEXT PRIMARY KEY,
            definition_missing INTEGER NOT NULL CHECK(definition_missing IN (0,1))
        );",
    },
    Migration {
        version: 95,
        statements: include_str!("migrations/github_agent_moves.sql"),
    },
    Migration {
        version: 96,
        statements: "ALTER TABLE catalog_plugin_installs ADD COLUMN skill_inventory_json TEXT
            CHECK(skill_inventory_json IS NULL OR json_valid(skill_inventory_json));",
    },
    // One row for each change of a server-listed connection's tool list after
    // its first listing. The three columns are JSON arrays of tool names.
    // Stores that already hold tools start without history: nothing records
    // when their current lists changed.
    Migration {
        version: 97,
        statements: r#"
CREATE TABLE connection_tool_changes (
    change_id INTEGER PRIMARY KEY,
    principal TEXT NOT NULL,
    connection_id TEXT NOT NULL,
    changed_at_ms INTEGER NOT NULL,
    added TEXT NOT NULL CHECK(json_valid(added) AND json_type(added)='array'),
    changed TEXT NOT NULL CHECK(json_valid(changed) AND json_type(changed)='array'),
    removed TEXT NOT NULL CHECK(json_valid(removed) AND json_type(removed)='array'),
    FOREIGN KEY (principal, connection_id) REFERENCES connections (principal, connection_id) ON DELETE CASCADE
);
CREATE INDEX connection_tool_changes_newest
    ON connection_tool_changes (principal, connection_id, change_id);
"#,
    },
    // Readers keep a bindings list until its generation moves, and the list
    // names only enabled bots. A bot that is enabled or disabled therefore
    // changes it, just as a binding does.
    Migration {
        version: 98,
        statements: "
CREATE TRIGGER github_app_handle_status AFTER UPDATE OF status ON github_app_handle
WHEN NEW.status <> OLD.status
BEGIN
    UPDATE github_repo_binding_generation SET generation = generation + 1 WHERE singleton = 1;
END;
",
    },
    // Which connection Plexus started to make by itself for a service. It tells
    // an unfinished one apart from a connection the operator made.
    Migration {
        version: 99,
        statements: "
CREATE TABLE built_in_connections (
    app_key TEXT PRIMARY KEY NOT NULL,
    connection_id TEXT NOT NULL
);
",
    },
    // What the person's GitHub key in the vault set up on this computer: which
    // keys were handled, what became of each connection made for one, and
    // which repository watches rest on the key alone.
    Migration {
        version: 100,
        statements: "
CREATE TABLE github_key_setups (
    credential_id TEXT NOT NULL,
    incarnation TEXT NOT NULL,
    record_version INTEGER NOT NULL CHECK(record_version > 0),
    outcome TEXT NOT NULL CHECK(outcome IN ('connected','left_alone')),
    handled_at_ms INTEGER NOT NULL,
    key_gone_at_ms INTEGER,
    PRIMARY KEY (credential_id, incarnation)
);
CREATE TABLE github_key_connections (
    connection_id TEXT PRIMARY KEY NOT NULL,
    state TEXT NOT NULL CHECK(state IN ('live','key_gone','person_removed')),
    changed_at_ms INTEGER NOT NULL
);
CREATE TABLE github_key_watches (
    subscription_id TEXT PRIMARY KEY NOT NULL
);
-- When GitHub last answered that the key may not see the repository. A failed
-- lookup without an answer from GitHub leaves it as it is.
ALTER TABLE github_repo_id_cache ADD COLUMN refused_at_ms INTEGER;
",
    },
    // One permission card can ask for several repositories of a bot, so their
    // records share its proposal id. The refusal code is kept so that a refusal
    // that lasts is audited once and not after every start.
    Migration {
        version: 101,
        statements: "
DROP INDEX github_manifest_proposal_id;
ALTER TABLE github_manifest_binding ADD COLUMN refusal_code TEXT;
",
    },
    // A service can refuse a plugin's call because the sign-in lacks a
    // permission, or leave a tool out of its list for that reason. The person
    // gets one card per connection for it; these tables hold what it says, who
    // asked, the person's answers, and what is still to be said to Approvals
    // and the Fonsos once a request has ended.
    Migration {
        version: 102,
        statements: "
CREATE TABLE access_requests (
    principal TEXT NOT NULL,
    connection_id TEXT NOT NULL,
    request_id TEXT NOT NULL UNIQUE,
    credential_id TEXT NOT NULL,
    resource TEXT NOT NULL,
    signed_in_at_ms INTEGER,
    missing TEXT NOT NULL,
    challenged TEXT NOT NULL,
    signed_in_without INTEGER NOT NULL DEFAULT 0 CHECK(signed_in_without IN (0, 1)),
    -- The tools that the service doesn't list yet, by name. A tool list says
    -- whether they are there, the vault's listing says it for permissions, and
    -- the two come at different times. So each has a sign-in time of its own.
    wanted TEXT NOT NULL DEFAULT '{}',
    wanted_signed_in_at_ms INTEGER,
    listed_without INTEGER NOT NULL DEFAULT 0 CHECK(listed_without IN (0, 1)),
    card_id TEXT,
    revision INTEGER NOT NULL DEFAULT 1,
    sent_revision INTEGER NOT NULL DEFAULT 0,
    sent_missing TEXT NOT NULL DEFAULT '[]',
    sent_wanted TEXT NOT NULL DEFAULT '[]',
    created_at_ms INTEGER NOT NULL,
    PRIMARY KEY (principal, connection_id),
    FOREIGN KEY (principal, connection_id) REFERENCES connections (principal, connection_id) ON DELETE CASCADE
);
CREATE TABLE access_request_askers (
    request_id TEXT NOT NULL REFERENCES access_requests (request_id) ON DELETE CASCADE,
    agent_id TEXT NOT NULL,
    grant_instance TEXT NOT NULL,
    tool TEXT NOT NULL,
    permissions TEXT NOT NULL,
    notice_id TEXT NOT NULL,
    PRIMARY KEY (request_id, agent_id)
);
CREATE TABLE access_asks_off (
    principal TEXT NOT NULL,
    connection_id TEXT NOT NULL,
    PRIMARY KEY (principal, connection_id),
    FOREIGN KEY (principal, connection_id) REFERENCES connections (principal, connection_id) ON DELETE CASCADE
);
CREATE TABLE access_declines (
    principal TEXT NOT NULL,
    connection_id TEXT NOT NULL,
    kind TEXT NOT NULL CHECK(kind IN ('permission', 'tool')),
    name TEXT NOT NULL,
    declined_at_ms INTEGER NOT NULL,
    PRIMARY KEY (principal, connection_id, kind, name),
    FOREIGN KEY (principal, connection_id) REFERENCES connections (principal, connection_id) ON DELETE CASCADE
);
-- The person's newest sign-in that a plugin's connection was seen with, and
-- the server address whose tool list was read completely with it.
CREATE TABLE access_sign_ins (
    principal TEXT NOT NULL,
    connection_id TEXT NOT NULL,
    credential_id TEXT NOT NULL,
    signed_in_at_ms INTEGER,
    listed_address TEXT,
    PRIMARY KEY (principal, connection_id),
    FOREIGN KEY (principal, connection_id) REFERENCES connections (principal, connection_id) ON DELETE CASCADE
);
-- No foreign key: the card still has to be closed after its connection is gone.
CREATE TABLE access_card_closings (
    card_id TEXT PRIMARY KEY NOT NULL,
    connection_id TEXT NOT NULL,
    reason TEXT CHECK(reason IN ('access_added')),
    created_at_ms INTEGER NOT NULL
);
CREATE TABLE access_notices (
    request_id TEXT NOT NULL,
    agent_id TEXT NOT NULL,
    package TEXT NOT NULL,
    grant_instance TEXT NOT NULL,
    added INTEGER NOT NULL CHECK(added IN (0, 1)),
    permissions TEXT NOT NULL,
    created_at_ms INTEGER NOT NULL,
    PRIMARY KEY (request_id, agent_id)
);
-- Whatever deletes a request, its card must not stay open.
CREATE TRIGGER access_request_deleted AFTER DELETE ON access_requests
WHEN OLD.card_id IS NOT NULL
BEGIN
    INSERT INTO access_card_closings(card_id, connection_id, created_at_ms)
    VALUES (OLD.card_id, OLD.connection_id, unixepoch() * 1000)
    ON CONFLICT DO NOTHING;
END;
CREATE TRIGGER access_connection_revoked AFTER UPDATE OF status ON connections
WHEN NEW.status = 'revoked' AND OLD.status <> 'revoked'
BEGIN
    DELETE FROM access_requests
    WHERE principal = NEW.principal AND connection_id = NEW.connection_id;
END;
",
    },
    Migration {
        version: 103,
        statements: include_str!("migrations/github_watching_state.sql"),
    },
    Migration {
        version: 104,
        statements: "
-- The built-in search permission can't cover a provider whose search action has
-- a name of its own, so its holders get a grant on that one connection. Those
-- grants end with the permission, whatever deletes it: a person, the replay
-- after a restored backup, or an older version of this program. A migration
-- that rebuilds label_grants has to create this trigger again.
CREATE TRIGGER default_search_permission_ended AFTER DELETE ON label_grants
WHEN OLD.is_default_search = 1
BEGIN
    DELETE FROM grants
    WHERE principal = OLD.principal AND grantee_principal = OLD.grantee_principal
      AND grant_id GLOB 'default-search:*';
END;

-- The rows a history page shows, newest last: all of one owner's, and those of
-- one connection. Without these a page reads and sorts every row of the owner.
CREATE INDEX idx_audit_decisions ON audit_journal(principal, journal_id)
    WHERE outcome IS NULL AND gate IS NOT NULL;
CREATE INDEX idx_audit_connection_decisions
    ON audit_journal(principal, connection_id, journal_id)
    WHERE outcome IS NULL AND gate IS NOT NULL;
-- The events of one connection that no consumer has acknowledged yet.
CREATE INDEX idx_trigger_events_unacked
    ON trigger_events(principal, connection_id, created_at_ms, event_id)
    WHERE acked_at_ms IS NULL;
",
    },
    // Which plugins, at which manifests, an answer about their Fonsos can count
    // for. A digest covers only the question and its options, so the same
    // question about newer versions has the same digest: one digest has an offer
    // for each exact set of plugins it was asked about. An offer has one row for
    // each plugin. The older table catalog_plugin_pick_offers holds one plugin
    // for each digest; its rows are still read, and nothing new goes there.
    Migration {
        version: 105,
        statements: "
CREATE TABLE catalog_plugin_pick_offer_packages (
    picks_digest TEXT NOT NULL,
    offer_id TEXT NOT NULL,
    package TEXT NOT NULL,
    manifest_sha256 TEXT NOT NULL,
    section_key TEXT NOT NULL,
    option_ids TEXT NOT NULL CHECK(json_valid(option_ids) AND json_type(option_ids) = 'array'),
    created_at_ms INTEGER NOT NULL,
    consumed INTEGER NOT NULL DEFAULT 0 CHECK(consumed IN (0, 1)),
    PRIMARY KEY (picks_digest, offer_id, package)
);
CREATE INDEX idx_catalog_plugin_pick_offer_packages_package
    ON catalog_plugin_pick_offer_packages(package);
",
    },
    // Whether the last complete look at a bot's installation found a repository
    // to ask the person about. The records of repositories can't say that:
    // without any, the installation may just as well not have been read yet. It
    // isn't a column of the handle, because every write there counts as a change
    // of the bot. A disabled bot is looked at afresh once it is enabled again.
    Migration {
        version: 106,
        statements: "
CREATE TABLE github_installation_look (
    app_handle_id TEXT PRIMARY KEY NOT NULL REFERENCES github_app_handle(app_handle_id) ON DELETE CASCADE,
    nothing_to_ask INTEGER NOT NULL CHECK(nothing_to_ask IN (0,1))
);
CREATE TRIGGER github_installation_look_handle_disabled AFTER UPDATE OF status ON github_app_handle
WHEN NEW.status = 'disabled' BEGIN
    DELETE FROM github_installation_look WHERE app_handle_id = NEW.app_handle_id;
END;
",
    },
    // What CortexKit's public GitHub app may see, and the watches that rest on
    // it alone. Nobody polls these watches, so they have no cadence, cursor or
    // connection, and each computer makes its own.
    Migration {
        version: 107,
        statements: "
CREATE TABLE github_app_repositories (
    repo_id INTEGER PRIMARY KEY NOT NULL,
    full_name TEXT NOT NULL,
    installation_id INTEGER NOT NULL
);
CREATE TABLE github_app_state (
    id INTEGER PRIMARY KEY NOT NULL CHECK(id = 1),
    -- When the list above was last read completely.
    read_at_ms INTEGER,
    -- Why the last reading failed. Empty after one that succeeded.
    error_code TEXT,
    error_at_ms INTEGER
);
CREATE TABLE github_app_watches (
    repo_id INTEGER PRIMARY KEY NOT NULL,
    repository TEXT NOT NULL,
    project_id TEXT NOT NULL,
    subscription_id TEXT NOT NULL UNIQUE,
    since_ms INTEGER NOT NULL,
    -- Changes since then may be missing, and no Fonso was told so yet.
    gap_since_ms INTEGER
);
",
    },
    // Permissions that a person signed once for several computers.
    //
    // `fleet_guard` has at most one row: the signed records as one document of
    // `cortexkit-fleet-guard`, and the group and machine id this computer had
    // last. The group is kept because Connected Devices can start after Plexus,
    // and until it does nothing says that the group has changed. The grants that
    // come from the records are ordinary rows in `grants`, worked out again from
    // the document each time.
    //
    // `fleet_revoke_requests` holds which removal record answered a request from
    // the Permissions page, because the same request can arrive again and has to
    // name the same record.
    Migration {
        version: 108,
        statements: "
CREATE TABLE fleet_guard (
    only_row INTEGER PRIMARY KEY NOT NULL DEFAULT 1 CHECK(only_row = 1),
    state_json TEXT NOT NULL,
    fleet_id TEXT,
    machine_id TEXT
);
CREATE TABLE plugin_accepted_reach (
    package TEXT NOT NULL,
    digest TEXT NOT NULL,
    PRIMARY KEY (package, digest)
);
CREATE TABLE fleet_retired_agents (
    agent_id TEXT PRIMARY KEY NOT NULL
);
CREATE TABLE fleet_revoke_requests (
    revoke_id TEXT PRIMARY KEY NOT NULL,
    record_id TEXT NOT NULL,
    record_digest TEXT NOT NULL
);
CREATE TABLE plugin_grant_sources_next (
    grant_id TEXT NOT NULL PRIMARY KEY,
    source_kind TEXT NOT NULL CHECK(source_kind IN ('install_review', 'grant_request', 'fleet_record')),
    source_id TEXT NOT NULL
);
INSERT INTO plugin_grant_sources_next SELECT grant_id, source_kind, source_id FROM plugin_grant_sources;
DROP TABLE plugin_grant_sources;
ALTER TABLE plugin_grant_sources_next RENAME TO plugin_grant_sources;
",
    },
    // What a person doesn't allow on several computers, worked out from the document in
    // `fleet_guard` like the grants above. `payload` is the JSON text that was signed. A record
    // about several plugins has a row for each of them. `restored` marks one that the journal
    // beside the store has and the document doesn't know yet.
    //
    // `fleet_deny_origins` holds which rules of this computer went into a shared one, because
    // they have to count again here when the group is gone.
    //
    // `fleet_allows` holds each "Always allow" that counts on several computers, worked out the
    // same way. `account`, `resource_kind` and `resource_key` are set for email only.
    // `definition_digest` names the tool as the person allowed it, and the check of a call
    // compares it with the tool as it is then.
    Migration {
        version: 109,
        statements: "
CREATE TABLE fleet_denies (
    package TEXT NOT NULL,
    deny_id TEXT NOT NULL,
    record_digest TEXT NOT NULL,
    payload TEXT NOT NULL,
    restored INTEGER NOT NULL DEFAULT 0 CHECK(restored IN (0, 1)),
    PRIMARY KEY (package, deny_id)
);
CREATE TABLE fleet_deny_origins (
    deny_id TEXT NOT NULL,
    owner TEXT NOT NULL,
    rule_id TEXT NOT NULL,
    PRIMARY KEY (deny_id, owner, rule_id)
);
CREATE TABLE fleet_allows (
    package TEXT NOT NULL,
    agent_id TEXT NOT NULL,
    action TEXT NOT NULL,
    account TEXT,
    resource_kind TEXT,
    resource_key TEXT,
    definition_digest TEXT NOT NULL,
    grant_id TEXT NOT NULL,
    record_digest TEXT NOT NULL,
    row_key TEXT NOT NULL,
    PRIMARY KEY (package, agent_id, action, grant_id, row_key),
    CHECK((account IS NULL) = (resource_key IS NULL)
        AND (resource_kind IS NULL) = (resource_key IS NULL))
);
",
    },
    // "Keep these permissions?": what counted on this computer only when it got other computers.
    //
    // `fleet_keep_groups` has a row for each group whose list was written, also an empty one: the
    // list is made once and nothing is added later. `asked_since_ms` is when the first card about
    // what is still open was filed, and `not_before_ms` when the next one may be. An answer clears
    // both.
    //
    // `fleet_keep` is the list. `action` is `access` for the use of a plugin, else it is as in
    // `fleet_allows`, and so are `account` and `resource_key`. `ended` is a permission that this
    // computer doesn't have any more, or that no card can ask about. `unclear` marks one that a
    // store from a backup lacks: it stays open until all records have been delivered again.
    //
    // `fleet_keep_cards` holds the cards that nobody has answered yet. `card_id` is empty until
    // Approvals has confirmed the filing, and `grants` is the JSON list of the grant ids on it.
    // `fleet_keep_records` holds what was drawn up for a card, and in `container` what came back
    // signed. `taken` says that nothing is left to do with it.
    Migration {
        version: 110,
        statements: "
CREATE TABLE fleet_keep_groups (
    fleet_id TEXT PRIMARY KEY NOT NULL,
    asked_since_ms INTEGER,
    not_before_ms INTEGER
);
CREATE TABLE fleet_keep (
    keep_id INTEGER PRIMARY KEY NOT NULL,
    fleet_id TEXT NOT NULL,
    package TEXT NOT NULL,
    agent_id TEXT NOT NULL,
    action TEXT NOT NULL,
    account TEXT,
    resource_key TEXT,
    state TEXT NOT NULL DEFAULT 'open'
        CHECK(state IN ('open', 'shared', 'declined', 'unanswered', 'ended')),
    unclear INTEGER NOT NULL DEFAULT 0 CHECK(unclear IN (0, 1)),
    CHECK((account IS NULL) = (resource_key IS NULL))
);
CREATE TABLE fleet_keep_cards (
    card_no INTEGER PRIMARY KEY NOT NULL,
    fleet_id TEXT NOT NULL,
    card_id TEXT,
    ends_at_ms INTEGER NOT NULL,
    grants TEXT NOT NULL
);
CREATE TABLE fleet_keep_records (
    grant_id TEXT PRIMARY KEY NOT NULL,
    keep_id INTEGER NOT NULL,
    record BLOB NOT NULL,
    payload BLOB NOT NULL,
    drawn_at_ms INTEGER NOT NULL,
    container BLOB,
    taken INTEGER NOT NULL DEFAULT 0 CHECK(taken IN (0, 1))
);
",
    },
    // The settings entries of the local MCP servers, so that the overview can say what differs from
    // the entry that the person reviewed (`catalog_plugins/local_reviews.rs`). `entry` is the entry
    // without `env`, and `env_names` the names of its variables: their values are never kept, also
    // not as a digest. `env_names` is NULL when only the program and its arguments are known.
    // `differs` lists the members that aren't the reviewed ones, on the row of an entry that nobody
    // has accepted yet. The table starts empty; the connection's own record keeps its form, because
    // an older version refuses one with other members.
    Migration {
        version: 111,
        statements: "
CREATE TABLE local_server_reviews (
    principal TEXT NOT NULL,
    connection_id TEXT NOT NULL,
    server_digest TEXT NOT NULL,
    entry TEXT NOT NULL,
    env_names TEXT,
    differs TEXT,
    PRIMARY KEY (principal, connection_id, server_digest),
    FOREIGN KEY (principal, connection_id) REFERENCES connections (principal, connection_id) ON DELETE CASCADE
);
",
    },
    // The history page of one Fonso. Without this index the page of a Fonso with few decisions, or
    // none, reads every decision of the owner. Calls from paired computers are on no Fonso's page.
    // The two indexes on events served pages of events for consumers, which are gone.
    Migration {
        version: 112,
        statements: "
CREATE INDEX idx_audit_agent_decisions ON audit_journal(principal, agent_id, journal_id)
    WHERE outcome IS NULL AND gate IS NOT NULL AND agent_id IS NOT NULL
      AND peer_fingerprint IS NULL AND pairing_id IS NULL;
DROP INDEX idx_trigger_events_delivery;
DROP INDEX idx_trigger_events_unacked;
",
    },
    // The ids that MCP servers added by the person had, so that a new one never gets the id of a
    // removed one (`catalog_plugins/added.rs`). Without this index each added server reads the
    // owner's whole history.
    Migration {
        version: 113,
        statements: "
CREATE INDEX idx_audit_added_servers ON audit_journal(principal, connection_id)
    WHERE connection_id GLOB 'plugin-added__*';
",
    },
    // Which held tools of a local MCP server may come back without being approved one by one
    // (`catalog/server_tools.rs`). `tool_return_digest` is the digest of the reviewed settings entry
    // for which the tool may come back; it counts only while the connection has that reviewed digest.
    // `tool_return_needs_list` says that the tool list of that program must be read first. Tools that
    // an older version held have no digest and wait for an approval, because nothing says whether the
    // person had left them held.
    Migration {
        version: 114,
        statements: "
ALTER TABLE catalog_actions ADD COLUMN tool_return_digest TEXT;
ALTER TABLE catalog_actions ADD COLUMN tool_return_needs_list INTEGER NOT NULL DEFAULT 0
    CHECK(tool_return_needs_list IN (0, 1));
",
    },
    // A card for more access whose filing got no answer. `filing` is what the card says, written
    // before it is sent and taken away with Approvals' answer. While it is there the card can be
    // open, or answered, under an id that nobody here knows. A request that ends meanwhile leaves
    // such a card in `access_unanswered_filings`, whatever deletes it, also an older version.
    Migration {
        version: 115,
        statements: "
ALTER TABLE access_requests ADD COLUMN filing TEXT;
-- No foreign key: the card still has to be found and closed after its connection is gone.
CREATE TABLE access_unanswered_filings (
    request_id TEXT PRIMARY KEY NOT NULL,
    connection_id TEXT NOT NULL,
    created_at_ms INTEGER NOT NULL,
    request_created_at_ms INTEGER NOT NULL
);
CREATE TRIGGER access_request_deleted_while_filing AFTER DELETE ON access_requests
WHEN OLD.filing IS NOT NULL
BEGIN
    INSERT INTO access_unanswered_filings(request_id, connection_id, created_at_ms, request_created_at_ms)
    VALUES (OLD.request_id, OLD.connection_id, unixepoch() * 1000, OLD.created_at_ms)
    ON CONFLICT DO NOTHING;
END;
",
    },
    // When the hub took an event that hasn't come back from there. It is NULL for what an older
    // version sent, which leaves the time the event was stored.
    Migration {
        version: 116,
        statements: "
ALTER TABLE event_outbox ADD COLUMN hub_sent_at_ms INTEGER;
",
    },
    // The names that repositories had in earlier lists of CortexKit's GitHub app, in lower case,
    // each with GitHub's number of the repository that had it last (`github_app.rs`). A folder's
    // address keeps the old name after a rename. The table starts empty: an older version didn't
    // note the names that it replaced.
    Migration {
        version: 117,
        statements: "
CREATE TABLE github_former_names (
    former_name TEXT PRIMARY KEY NOT NULL,
    repo_id INTEGER NOT NULL,
    -- When a list came that didn't have the name for this repository any more.
    since_ms INTEGER NOT NULL
);
",
    },
    // The tools that a plugin's service refused because the person's sign-in is too narrow, each
    // with the sign-in that it was refused with (`refused_tools.rs`). `granted` is what the vault
    // said about the permissions of that sign-in then. `worked` says that the tool also worked
    // with it. The table starts empty: an older version didn't note which tool was refused.
    Migration {
        version: 118,
        statements: "
CREATE TABLE access_refused_tools (
    principal TEXT NOT NULL,
    connection_id TEXT NOT NULL,
    tool TEXT NOT NULL,
    credential_id TEXT NOT NULL,
    signed_in_at_ms INTEGER,
    granted TEXT,
    worked INTEGER NOT NULL CHECK(worked IN (0, 1)),
    PRIMARY KEY (principal, connection_id, tool),
    FOREIGN KEY (principal, connection_id) REFERENCES connections (principal, connection_id) ON DELETE CASCADE
);
",
    },
    // Until now a connection that Plexus had finished by itself was noted in the journal like one
    // that somebody removed, so a lost database never got it back. Those notes stay.
    Migration {
        version: 119,
        statements: "
ALTER TABLE built_in_connections ADD COLUMN finished INTEGER NOT NULL DEFAULT 0 CHECK(finished IN (0, 1));
",
    },
    // A question that waits for the person longer than the call that raised it: which session its
    // card belongs to, the calls of code programs that were answered with `held`, their late
    // results, and the cards that are still to be closed.
    Migration {
        version: 120,
        statements: OPEN_QUESTIONS,
    },
    // The other projects of a watch and of an event, because a repository can be in several projects
    // of the person (`watch_projects.rs`). They start empty: the next look at the projects adds them
    // to the watches, and events that are stored already keep the one project they had.
    Migration {
        version: 121,
        statements: include_str!("migrations/several_projects.sql"),
    },
    // Older versions revoked refused search keys. Mark only known automatic
    // removals for recovery; an unexplained old revocation stays in force.
    Migration {
        version: 122,
        statements: "
ALTER TABLE web_search_auto_connections ADD COLUMN ended_reason TEXT;
UPDATE web_search_auto_connections AS a SET ended_reason = COALESCE((
    SELECT CASE action WHEN 'auto_key_removed' THEN 'legacy_key_removed' ELSE 'person_removed' END
    FROM audit_journal j WHERE j.principal=a.principal AND j.connection_id=a.connection_id
      AND j.ts>=a.revoked_at_ms AND j.actor='plexus'
      AND j.action IN ('auto_key_removed','auto_person_revoked')
    ORDER BY j.journal_id DESC LIMIT 1), 'unknown')
WHERE a.revoked_at_ms IS NOT NULL;
",
    },
    Migration {
        version: 123,
        statements: "
CREATE TABLE hub_event_progress (
    id INTEGER PRIMARY KEY CHECK(id=1),
    consumed_sequence INTEGER NOT NULL,
    replay_next INTEGER,
    replay_through INTEGER
);
",
    },
    // Retire stored script watches so no poll picks them up. The table and the
    // 'probe' cursor kind stay so an older binary can still open this database.
    Migration {
        version: 124,
        statements: "
UPDATE trigger_subscriptions SET status = 'retired', suspended_reason = 'wake_scripts_removed'
WHERE cursor_kind = 'probe';
",
    },
    Migration {
        version: 125,
        statements: "CREATE TABLE restored_keys (credential_id TEXT PRIMARY KEY NOT NULL);",
    },
    Migration {
        version: 126,
        statements: "
CREATE TABLE removal_reports (
    press_id TEXT PRIMARY KEY NOT NULL,
    removed_at_ms INTEGER NOT NULL,
    body TEXT NOT NULL,
    try_at_ms INTEGER NOT NULL,
    tries INTEGER NOT NULL
);",
    },
    Migration {
        version: 127,
        statements: "
CREATE TABLE web_search_spend_memory (
    id INTEGER PRIMARY KEY CHECK(id=1),
    state TEXT NOT NULL
);",
    },
    Migration {
        version: 128,
        statements: "
CREATE TABLE github_app_ended (
    installation_id INTEGER PRIMARY KEY,
    account TEXT NOT NULL,
    former_names TEXT NOT NULL,
    reason TEXT,
    ended_at_ms INTEGER NOT NULL
);",
    },
    // The bots that came out of a backup and haven't tried to write anything on
    // this computer since. See `agent_move::restored`.
    Migration {
        version: 129,
        statements: "
CREATE TABLE restored_bots (agent_id TEXT PRIMARY KEY NOT NULL) WITHOUT ROWID;
CREATE TRIGGER restored_bot_wrote AFTER INSERT ON github_bot_receipt BEGIN
    DELETE FROM restored_bots WHERE agent_id=NEW.agent_id;
END;
CREATE TRIGGER restored_bot_wrote_again AFTER UPDATE OF claim_owner ON github_bot_receipt
WHEN NEW.claim_owner IS NOT NULL BEGIN
    DELETE FROM restored_bots WHERE agent_id=NEW.agent_id;
END;",
    },
    Migration {
        version: 130,
        statements: "
CREATE TABLE given_reports (
    press_id TEXT PRIMARY KEY NOT NULL,
    given_at_ms INTEGER NOT NULL,
    body TEXT NOT NULL,
    try_at_ms INTEGER NOT NULL,
    tries INTEGER NOT NULL
);",
    },
    Migration {
        version: 131,
        statements: "
CREATE TABLE github_app_held (
    installation_id INTEGER PRIMARY KEY,
    account TEXT NOT NULL
);",
    },
    Migration {
        version: 132,
        statements: "
ALTER TABLE fleet_guard ADD COLUMN awaits_book INTEGER NOT NULL DEFAULT 0 CHECK(awaits_book IN (0,1));
ALTER TABLE fleet_guard ADD COLUMN hold TEXT;",
    },
    Migration {
        version: 133,
        statements: "
CREATE TABLE mail_limits (
    agent_id TEXT PRIMARY KEY NOT NULL,
    restriction_revision TEXT NOT NULL,
    limited INTEGER NOT NULL CHECK(limited IN (0,1)),
    since_ms INTEGER NOT NULL
) WITHOUT ROWID;
ALTER TABLE action_requests ADD COLUMN mail_scope_recorded INTEGER NOT NULL DEFAULT 0;",
    },
    Migration {
        version: 134,
        statements: "
CREATE TABLE fleet_left (
    fleet_id TEXT NOT NULL,
    next_fleet_id TEXT,
    kind TEXT NOT NULL CHECK(kind IN ('access','allow','deny')),
    package TEXT NOT NULL,
    agent_id TEXT,
    account TEXT,
    data TEXT NOT NULL
);
-- Older versions don't know the table. Don't let a note survive a group change they made.
CREATE TRIGGER fleet_left_changed AFTER UPDATE OF fleet_id ON fleet_guard
WHEN OLD.fleet_id IS NOT NEW.fleet_id BEGIN
    DELETE FROM fleet_left;
END;
CREATE TRIGGER fleet_left_removed AFTER DELETE ON fleet_guard BEGIN
    DELETE FROM fleet_left;
END;",
    },
];

/// The steps after which the version before can go on with the store, so that
/// undoing an update loses nothing. A step that isn't here counts as one that a
/// program has to know: then `ck upgrade` copies the store first, and an undo
/// puts the copy back. The README of `cortexkit-store` says what may stand here.
const HARMLESS: &[HarmlessStep] = &[
    HarmlessStep {
        version: 124,
        because: "An older program leaves a retired watch alone. One that it makes itself after \
                  this step is refused by itself when it is due, and no other watch notices.",
    },
    HarmlessStep {
        version: 125,
        because: "Only a restore fills the table. An older program takes such a key for a new \
                  one, as it would with the copy from before the update, which doesn't know the \
                  restored removals either. If it recorded the key itself, the mark is dropped.",
    },
    HarmlessStep {
        version: 126,
        because: "An older program leaves the queued history reports alone.",
    },
    HarmlessStep {
        version: 127,
        because: "The table only remembers what the local Spending Tracker said. An older \
                  program can ignore it without losing changes to rules or searches.",
    },
    HarmlessStep {
        version: 128,
        because: "An older program can ignore ended GitHub app installations. The next \
                  repository list refreshes what the relay reports about them.",
    },
    HarmlessStep {
        version: 129,
        because: "Only a restore fills the table. An older program asks which copy of a restored \
                  bot to keep, as it did before. When that bot writes, the triggers drop its \
                  mark under an older program, too.",
    },
    HarmlessStep {
        version: 130,
        because: "An older program leaves the queued history reports alone.",
    },
    HarmlessStep {
        version: 131,
        because: "An older program can ignore which GitHub accounts another CortexKit account \
                  holds. The next repository list says it again.",
    },
    HarmlessStep {
        version: 132,
        because: "An older program ignores the new columns and still reads the same saved \
                  document and grant tables. The hold saves a pause in the document's existing \
                  format, and the first-book wait does not write or remove grant rows.",
    },
    HarmlessStep {
        version: 134,
        because: "An older program ignores the note, which gives no permissions by itself. \
                  The triggers clear it when that program changes or removes the saved group.",
    },
];

pub const CHAIN: MarkedChain<'static> = MarkedChain::new(MIGRATIONS, HARMLESS);

/// The step that a program has to know to use a store of this version. The
/// release script reads this line for `stores` in the release manifest, and a
/// test keeps it equal to what `CHAIN` says.
// An earlier binary cannot enforce mail restrictions, even though its SQL still works.
pub const NEEDED_STEP: u32 = 133;

const OPEN_QUESTIONS: &str = include_str!("migrations/open_questions.sql");

const PLUGIN_CARRIER_MOVE: &str = include_str!("migrations/plugin_carrier_move.sql");

#[cfg(test)]
#[path = "migrations/plugin_carrier_tests.rs"]
mod plugin_carrier_tests;

/// Copies each grant of prefrontal's old module name to its new one. Existing
/// copies and their metadata stay untouched.
const PREFRONTAL_GRANT_BACKFILL: &str = r#"
INSERT OR IGNORE INTO grants (grant_id, principal, connection_id, grantee_principal,
                    risk_ceiling, action_selectors, authority_kind, expires_at,
                    generation, created_at_ms, agent_id)
SELECT CASE WHEN old.grant_id GLOB 'github-import:*:prefrontal'
            THEN substr(old.grant_id, 1, length(old.grant_id) - length('prefrontal')) || 'reserved-prefrontal'
            ELSE old.grant_id || '-reserved-prefrontal' END,
       old.principal, old.connection_id, 'reserved:prefrontal', old.risk_ceiling,
       old.action_selectors, old.authority_kind, old.expires_at, old.generation,
       old.created_at_ms, old.agent_id
FROM grants old
WHERE old.grantee_principal = 'reserved:prefrontal-core'
  AND NOT EXISTS (
      SELECT 1 FROM grants new
      WHERE new.principal = old.principal
        AND new.connection_id = old.connection_id
        AND new.grantee_principal = 'reserved:prefrontal'
        AND new.authority_kind = old.authority_kind
        AND new.action_selectors = old.action_selectors
  );
"#;

/// The id `PREFRONTAL_GRANT_BACKFILL` would give its copy of one grant, named
/// by owner (?1) and grant id (?2). No row means the backfill would copy
/// nothing for that grant: it is absent or not held by the legacy identity, a
/// matching renamed grant already exists, or another row already holds the
/// copy's id. These conditions repeat the backfill's own, so this answer is
/// exact only when read before the backfill runs.
pub(crate) const PREFRONTAL_GRANT_COPY_ID: &str = r#"
SELECT candidate.copy_id FROM (
    SELECT old.principal AS principal,
           CASE WHEN old.grant_id GLOB 'github-import:*:prefrontal'
                THEN substr(old.grant_id, 1, length(old.grant_id) - length('prefrontal')) || 'reserved-prefrontal'
                ELSE old.grant_id || '-reserved-prefrontal' END AS copy_id
    FROM grants old
    WHERE old.principal = ?1
      AND old.grant_id = ?2
      AND old.grantee_principal = 'reserved:prefrontal-core'
      AND NOT EXISTS (
          SELECT 1 FROM grants new
          WHERE new.principal = old.principal
            AND new.connection_id = old.connection_id
            AND new.grantee_principal = 'reserved:prefrontal'
            AND new.authority_kind = old.authority_kind
            AND new.action_selectors = old.action_selectors
      )
) candidate
WHERE NOT EXISTS (
    SELECT 1 FROM grants taken
    WHERE taken.principal = candidate.principal AND taken.grant_id = candidate.copy_id
);
"#;

/// The backfill half of migration 48.
macro_rules! recipient_allowlist_principal_backfill {
    () => {
        r#"
INSERT INTO recipient_allowlist (principal, connection_id, agent_id, recipient)
    SELECT DISTINCT c.principal, r.connection_id, r.agent_id, r.recipient
    FROM recipient_allowlist r JOIN connections c ON c.connection_id = r.connection_id
    WHERE r.principal IS NULL;
DELETE FROM recipient_allowlist WHERE principal IS NULL;
"#
    };
}

const RECIPIENT_ALLOWLIST_PRINCIPAL_MIGRATION: &str = concat!(
    r#"
ALTER TABLE recipient_allowlist ADD COLUMN principal TEXT;
DROP INDEX recipient_allowlist_agent;
DROP INDEX recipient_allowlist_module;
CREATE UNIQUE INDEX recipient_allowlist_owner_agent
    ON recipient_allowlist(principal, connection_id, agent_id, recipient) WHERE agent_id IS NOT NULL;
CREATE UNIQUE INDEX recipient_allowlist_owner_module
    ON recipient_allowlist(principal, connection_id, recipient) WHERE agent_id IS NULL;
"#,
    recipient_allowlist_principal_backfill!()
);

#[cfg(test)]
#[path = "prefrontal_rename_tests.rs"]
mod tests;
