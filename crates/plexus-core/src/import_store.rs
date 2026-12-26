//! Offline cutover: preserve durable authority and undelivered work, not spent authority.

use std::collections::{BTreeMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use cortexkit_store::{open_sqlite, StorageDescriptor};
use rusqlite::{params, types::Value, Connection, OptionalExtension};

use crate::storage::{allowlist_upgrade, plexus_store_descriptor, CATALOG_PRINCIPAL, MIGRATIONS};
use crate::{restriction_journal, rule_journal, shared_deny_journal};

type Result<T> = std::result::Result<T, String>;
type Record = BTreeMap<String, Value>;

/// `recomputed` counts carried rows with rewritten hashes, not hash columns.
/// Thus read = carried + scrubbed, and recomputed <= carried.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TableSummary {
    pub table: String,
    pub read: u64,
    pub carried: u64,
    pub scrubbed: u64,
    pub recomputed: u64,
}

const TABLES: &[&str] = &[
    "app_manifests",
    "connections",
    "catalog_plugin_installs",
    "catalog_plugin_pick_offers",
    "catalog_plugin_pick_offer_packages",
    "catalog_plugin_retired_tool_names",
    "connection_labels",
    "target_rules",
    "email_rules",
    "grants",
    "plugin_grant_sources",
    // Shared permissions travel with the grants worked out from them. The mark
    // file isn't imported, so they pause until this computer has caught up.
    "fleet_guard",
    // So that a "Don't allow" counts from the first call on, before the first step of the guard.
    "fleet_denies",
    // So that a rule that was shared counts on its own again when the group is gone.
    "fleet_deny_origins",
    "plugin_accepted_reach",
    "fleet_retired_agents",
    "fleet_revoke_requests",
    // Without these an open "Keep these permissions?" would have nobody to read its answer, and
    // the person would be asked again.
    "fleet_keep_groups",
    "fleet_keep",
    "fleet_keep_cards",
    "fleet_keep_records",
    "label_grants",
    "label_grant_revocations",
    "policies",
    "catalog_actions",
    "connection_tool_choices",
    "connection_tool_changes",
    // What the person reviewed of a local server's program. Without it a page couldn't say what
    // changed.
    "local_server_reviews",
    "probe_subscriptions",
    "trigger_subscriptions",
    "github_outside_watches",
    "trigger_events",
    // Publishing markers for the events carried above, so an unacked event
    // that was not yet published is still published from the new store.
    "event_outbox",
    "event_outbox_failures",
    // Router reports have no connection authority or foreign keys to scrub.
    "route_fact_outbox",
    // Undelivered spending reports (including each report's retry deadline).
    "usage_outbox",
    // Where the webhook relay stream was committed, so delivery resumes
    // instead of replaying or skipping.
    "relay_cursor",
    // Undelivered watch changes must still be sent after cutover.
    "fleet_watch_edits",
    // Pending checkpoints keep their payload and original compare-and-set revision.
    "fleet_watch_cursors",
    // The last replicated record is the baseline for edits and checkpoint comparisons.
    "fleet_watch_seen",
    // Local-only markers protect local watch definitions and progress from the mirror.
    "fleet_watch_local_only",
    // Retain the completed seed check so a cutover does not seed a second time.
    "fleet_watch_sync",
    // GitHub App handles, their repository bindings and their bot-request
    // receipts. The handle carries authority; a receipt is what stops a
    // replayed request nonce from acting twice.
    "github_app_handle",
    "github_attested_probe",
    "github_repo_binding",
    "github_bot_package_decision",
    // Only an older version uses these two. Its own store move carried them, so
    // it must find them again if it runs on this store once more.
    "policy_apply_switch",
    "policy_applied",
    // Whether the vault ever gave its view of the bots, and the generation of
    // the last one.
    "github_bot_grants_observation",
    // What the vault answered about each bot's repositories. The next look asks
    // again, but until then the settings page tells from these how far a bot is.
    "github_manifest_binding",
    "github_installation_look",
    "github_bot_receipt",
    "action_requests",
    "consent_call_keys",
    // Writes whose outcome is still being reconciled (with the arguments the
    // read-back needs), and the settled results callers can still read, which
    // keep only the status and never the arguments.
    "pending_write_reconciliations",
    "write_reconciliation_results",
    // Chain configuration and counts survive cutover, including counts for an
    // allowance that was cleared and may be set again in the same month.
    "web_search_order",
    "web_search_allowances",
    "web_search_allowance_counts",
    // Operator-set per-minute limits for each web search backend.
    "web_search_limits",
    // Which stored vault key created which search connection, and whether the
    // person revoked it. Without these rows the new store would reconnect a
    // provider the person revoked, or append it to the order again.
    "web_search_auto_connections",
    // Connections Plexus started by itself. Without these rows the new store
    // would take an unfinished one for the operator's own and never finish it.
    "built_in_connections",
    // Which GitHub keys were handled, what became of the connections made for
    // one, and which watches rest on the key. Without these rows the new store
    // would take the connections for the operator's own and leave them behind
    // when the key is removed.
    "github_key_setups",
    "github_key_connections",
    "github_key_watches",
    // Which computer had a watched repository, and since when it is missing.
    "watched_repository_places",
    // What CortexKit's GitHub app may see, its watches, and since when changes
    // may be missing there without anyone having been told.
    "github_app_repositories",
    "github_app_state",
    "github_app_watches",
    // The answer cursor from when plexus read card answers from prefrontal.
    // Nothing reads or advances it now (Cingulate answers each held call
    // directly), but the table stays because migrations are additive, so an
    // import copies it like every other table.
    "elicitation_answers_cursor",
    // Repository ids already resolved for the carried watches. A watch
    // detects a deleted-and-recreated repository by comparing against the
    // recorded id, which an empty cache would forget.
    "github_repo_id_cache",
    // The trailing hour's GitHub Actions request reservations. The token's
    // hourly budget is spent at GitHub whatever store records it, so the new
    // store must count the same hour; rows older than an hour are dropped by
    // the next admission anyway.
    "github_actions_quota",
    // Preserve the cumulative counts reported by the health interface: events
    // dropped on deletion and relay drops by reason. Switching stores must not
    // reset the reported history to zero.
    "event_outbox_counters",
    "reservations",
    "binding_tickets",
    "audit_journal",
    // Paired computers' standing permissions and denials, and their open cards.
    // The person's answers are authority and must survive the move.
    "federated_rows",
    "federated_card_records",
    // Card refs already acted on. Without them an old answer could mint a
    // permission again on the new store after its row was revoked.
    "federated_processed_cards",
    // An imported store must not accept a lease generation the source rejected.
    "connector_home_generation",
    // Open requests for more access at a service, the person's answers to them,
    // and what is still to be said to Approvals and the Fonsos. Without them the
    // card already filed would stay open and nothing would react to it.
    "access_requests",
    "access_request_askers",
    "access_asks_off",
    "access_declines",
    "access_sign_ins",
    "access_card_closings",
    "access_notices",
    // Install the ordinary rows first, before restoring their write fences.
    // The writer cutover must keep move replies, freezes and tombstones.
    "agent_moves",
    "agent_move_replies",
    "agent_move_repositories",
];

/// Tables of the current schema that `import_store` deliberately does not
/// copy, each with the reason. Every table a migration creates must be in
/// [`TABLES`] or here; a test fails on a table that is in neither. Read only
/// by that test: the import has nothing to do for these tables.
#[cfg(test)]
pub(crate) const EXCLUDED_TABLES: &[(&str, &str)] = &[
    (
        "fleet_allows",
        "the first step of the guard works it out from fleet_guard, which pauses first; until \
         then the Fonso asks",
    ),
    (
        "fleet_relay_legs",
        "a relay leg belongs to an open connection; the next hello opens a fresh leg",
    ),
    (
        "web_search_card_wait",
        "spending cards belong to searches on the source; a copied store cannot resume them",
    ),
    (
        "upgrade_card_withdrawals",
        "ordinary consent requests are scrubbed, so their cards expire on the consent peer without a withdrawal",
    ),
    (
        "cortexkit_schema_version",
        "the migration ledger belongs to the destination, which records its own migrations",
    ),
    (
        "cortexkit_fence",
        "the writer fence belongs to the destination file and its own lease",
    ),
    (
        "cortexkit_owner",
        "the destination writer claims its own owner row when it opens the file",
    ),
    ("sqlite_sequence", "SQLite's own AUTOINCREMENT bookkeeping"),
    (
        "github_bot_read_ledger",
        "the bot read budget's trailing-hour counts restart after a cutover; a cutover stops \
         the module, and GitHub's own remaining count, recorded again from the first replies, \
         still holds reads back while the installation's real quota is low",
    ),
    (
        "github_bot_rate_limit",
        "the last rate-limit headers GitHub reported for each bot; the next bot read reply \
         reports them again",
    ),
    (
        "github_repo_binding_generation",
        "a fence counter compared only against snapshots held in a running module; a cutover \
         starts from a stopped module, the destination's migration creates the counter, and \
         every carried binding insert advances it",
    ),
    (
        "grant_revocations",
        "revocation snapshots are audit evidence and, like audit_journal, are not carried; the \
         revocation journal beside the store stays the durable record and is replayed on import",
    ),
];

fn descriptor(path: &Path) -> Result<StorageDescriptor> {
    Ok(plexus_store_descriptor(
        path.to_str().ok_or("store path is not UTF-8")?,
    ))
}

struct TemporaryDirectory(PathBuf);
impl Drop for TemporaryDirectory {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Import into a distinct, previously absent path. No key is loaded or moved.
/// The source is opened by cortexkit-store, whose path-derived lease refuses a
/// running module before SQLite reads the database. No source migrations run.
pub fn import_store(from: &Path, to: &Path) -> Result<Vec<TableSummary>> {
    let from = from
        .canonicalize()
        .map_err(|e| format!("source {}: {e}", from.display()))?;
    if !from.is_file() {
        return Err(format!("source {} is not a file", from.display()));
    }
    let parent = to
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let parent = parent
        .canonicalize()
        .map_err(|e| format!("destination directory: {e}"))?;
    let to = parent.join(to.file_name().ok_or("destination needs a filename")?);
    if to.symlink_metadata().is_ok() {
        return Err(format!(
            "destination {} already exists; choose a new path",
            to.display()
        ));
    }
    let destination_journal = parent.join(crate::grant_journal::NAME);
    let mut revocations = crate::grant_journal::read(&destination_journal)?;
    let source_journal = from
        .parent()
        .ok_or("source needs a parent directory")?
        .join(crate::grant_journal::NAME);
    if source_journal != destination_journal {
        revocations.extend(crate::grant_journal::read(&source_journal)?);
    }
    let destination_rules = parent.join(rule_journal::NAME);
    let source_rules = source_journal.with_file_name(rule_journal::NAME);
    let mut rule_revocations = Vec::new();
    rule_journal::scan(&destination_rules, |entry| {
        rule_revocations.push(entry);
        Ok(())
    })?;
    let existing_rule_revocations = rule_revocations.len();
    if source_rules != destination_rules {
        let mut seen: HashSet<_> = rule_revocations.iter().map(|r| r.rule_id.clone()).collect();
        rule_journal::scan(&source_rules, |entry| {
            if seen.insert(entry.rule_id.clone()) {
                rule_revocations.push(entry);
            }
            Ok(())
        })?;
    }
    let destination_labels = parent.join(crate::label_journal::NAME);
    let source_labels = source_journal.with_file_name(crate::label_journal::NAME);
    let mut label_narrowings = Vec::new();
    crate::label_journal::scan(&destination_labels, |entry| {
        label_narrowings.push(entry);
        Ok(())
    })?;
    let existing_narrowings = label_narrowings.len();
    if source_labels != destination_labels {
        crate::label_journal::scan(&source_labels, |entry| {
            if !label_narrowings[..existing_narrowings].contains(&entry) {
                label_narrowings.push(entry);
            }
            Ok(())
        })?;
    }
    // Only the last entry for a subject counts. The source is the store in use
    // until now, so what it adds goes after the destination's own entries. The
    // destination's first open replays them before it serves a call.
    let destination_restrictions = parent.join(restriction_journal::NAME);
    let source_restrictions = source_journal.with_file_name(restriction_journal::NAME);
    let mut existing_restrictions = Vec::new();
    restriction_journal::scan(&destination_restrictions, |entry| {
        existing_restrictions.push(entry);
        Ok(())
    })?;
    let mut added_restrictions = Vec::new();
    if source_restrictions != destination_restrictions {
        restriction_journal::scan(&source_restrictions, |entry| {
            if !existing_restrictions.contains(&entry) {
                added_restrictions.push(entry);
            }
            Ok(())
        })?;
    }
    // The same for what counts on several computers.
    let destination_shared = parent.join(shared_deny_journal::NAME);
    let source_shared = source_journal.with_file_name(shared_deny_journal::NAME);
    let mut existing_shared = Vec::new();
    shared_deny_journal::scan(&destination_shared, |entry| {
        existing_shared.push(entry);
        Ok(())
    })?;
    let mut added_shared = Vec::new();
    if source_shared != destination_shared {
        shared_deny_journal::scan(&source_shared, |entry| {
            if !existing_shared.contains(&entry) {
                added_shared.push(entry);
            }
            Ok(())
        })?;
    }
    let source = open_sqlite(&descriptor(&from)?).map_err(|e| {
        format!("cannot acquire source store: {e}; stop the plexus module before import-store")
    })?;
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let scratch = parent.join(format!(
        ".plexus-import-{}-{}-{}",
        std::process::id(),
        crate::storage::now_ms(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    let mut builder = std::fs::DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder
        .create(&scratch)
        .map_err(|e| format!("create import staging directory: {e}"))?;
    let temporary = TemporaryDirectory(scratch);
    let staged = temporary.0.join("store.db");
    let destination = open_sqlite(&descriptor(&staged)?).map_err(|e| e.to_string())?;
    destination
        .migrate("plexus", MIGRATIONS)
        .map_err(|e| e.to_string())?;
    // Nested results retain row-specific errors without changing the store's SQL error API.
    let summary = source
        .with_conn(|old| {
            old.execute_batch("PRAGMA query_only = ON; BEGIN")?;
            let result = destination.with_conn(|new| {
                Ok(copy_store(
                    old,
                    new,
                    &revocations,
                    &label_narrowings,
                    &rule_revocations,
                ))
            });
            old.execute_batch("ROLLBACK")?;
            Ok(result)
        })
        .map_err(|e| e.to_string())?
        .map_err(|e| e.to_string())??;
    // A published SQLite file must not depend on sidecars in the staging directory.
    destination
        .with_conn(|conn| {
            conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE); PRAGMA journal_mode=DELETE;")
        })
        .map_err(|e| e.to_string())?;
    drop(destination);
    #[cfg(not(windows))]
    let staged_file = std::fs::File::open(&staged);
    #[cfg(windows)]
    // A read-only handle cannot flush file data with FlushFileBuffers.
    let staged_file = std::fs::OpenOptions::new().write(true).open(&staged);
    staged_file
        .and_then(|f| f.sync_all())
        .map_err(|e| e.to_string())?;
    // Persist the union before publishing the database. A later restore in this
    // directory must replay source-side revocations too. Append, never replace,
    // so existing destination revocations survive an interrupted import.
    crate::grant_journal::ensure(&destination_journal).map_err(|e| e.to_string())?;
    let existing = crate::grant_journal::read(&destination_journal)?;
    for entry in &revocations {
        if !existing
            .iter()
            .any(|old| old.principal == entry.principal && old.grant_id == entry.grant_id)
        {
            crate::grant_journal::append(&destination_journal, entry).map_err(|e| e.to_string())?;
        }
    }
    crate::grant_journal::ensure(&destination_labels).map_err(|e| e.to_string())?;
    crate::label_journal::append(
        &destination_labels,
        &label_narrowings[existing_narrowings..],
    )
    .map_err(|e| e.to_string())?;
    crate::grant_journal::ensure(&destination_rules).map_err(|e| e.to_string())?;
    rule_journal::append(
        &destination_rules,
        &rule_revocations[existing_rule_revocations..],
    )
    .map_err(|e| e.to_string())?;
    crate::grant_journal::ensure(&destination_restrictions).map_err(|e| e.to_string())?;
    restriction_journal::append(&destination_restrictions, &added_restrictions)
        .map_err(|e| e.to_string())?;
    crate::grant_journal::ensure(&destination_shared).map_err(|e| e.to_string())?;
    shared_deny_journal::append(&destination_shared, &added_shared).map_err(|e| e.to_string())?;
    // Reserve the final name with a hard link to the COMPLETE database. Unlike
    // an exists-then-rename check this cannot overwrite a concurrent creator.
    // Both names contain the same complete file even if the final rename fails.
    std::fs::hard_link(&staged, &to)
        .map_err(|e| format!("publish {} without overwriting: {e}", to.display()))?;
    std::fs::remove_file(&staged)
        .map_err(|e| format!("remove staging link {}: {e}", staged.display()))?;
    #[cfg(not(windows))]
    let synced = std::fs::File::open(&parent).and_then(|f| f.sync_all());
    #[cfg(windows)]
    // FlushFileBuffers syncs the newly published name via a directory handle.
    let synced = crate::sync_directory(&parent);
    synced.map_err(|e| format!("sync destination directory: {e}"))?;
    Ok(summary)
}

fn copy_store(
    old: &Connection,
    new: &Connection,
    revocations: &[crate::grant_journal::Revocation],
    label_narrowings: &[crate::label_journal::Narrowing],
    rule_revocations: &[rule_journal::Revocation],
) -> Result<Vec<TableSummary>> {
    let tx = new.unchecked_transaction().map_err(|e| e.to_string())?;
    // Copying subscriptions and attachments is not a new edit. The source
    // already recorded the changes still awaiting publication.
    tx.execute("UPDATE fleet_watch_sync SET applying=1 WHERE id=1", [])
        .map_err(|e| e.to_string())?;
    let imported_at = crate::storage::now_ms();
    let mut summaries = Vec::new();
    for &table in TABLES {
        // An older store may lack this table. Skip it without creating missing
        // rows. In particular, do not infer permitted targets from grants or
        // past approvals when the table of explicitly permitted targets is absent.
        if old
            .query_row(
                "SELECT 1 FROM sqlite_master WHERE type='table' AND name=?1",
                [table],
                |r| r.get::<_, i64>(0),
            )
            .optional()
            .map_err(|e| e.to_string())?
            .is_none()
        {
            summaries.push(TableSummary {
                table: table.into(),
                ..Default::default()
            });
            continue;
        }
        let mut summary = TableSummary {
            table: table.into(),
            ..Default::default()
        };
        let count: i64 = old
            .query_row(&format!("SELECT count(*) FROM {table}"), [], |r| r.get(0))
            .map_err(|e| format!("{table}: {e}"))?;
        summary.read = u64::try_from(count).map_err(|e| format!("{table}: {e}"))?;
        let predicate = match table {
            "reservations" | "binding_tickets" | "audit_journal" => {
                summary.scrubbed = summary.read;
                summaries.push(summary);
                continue;
            }
            // Every event row is copied, acknowledged or not. A stored event's
            // payload and hash are how a later poll recognizes the same item
            // version as a duplicate, so dropping acknowledged rows would let
            // the new store record those items again.
            "trigger_events" => "",
            "event_outbox" => " WHERE event_id IN (SELECT event_id FROM trigger_events)",
            "event_outbox_failures" => " WHERE event_key IN (SELECT event_key FROM event_outbox WHERE event_id IN (SELECT event_id FROM trigger_events))",
            "action_requests" => {
                let receipts: bool = old.query_row("SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name='github_bot_receipt')", [], |row| row.get(0)).map_err(|e| e.to_string())?;
                if receipts { " WHERE reconciliation_status IS NOT NULL OR request_id IN (SELECT action_request_id FROM github_bot_receipt WHERE action_request_id IS NOT NULL)" }
                else { " WHERE reconciliation_status IS NOT NULL" }
            },
            "consent_call_keys" => " WHERE request_id IN (SELECT request_id FROM action_requests WHERE reconciliation_status IS NOT NULL)",
            _ => "",
        };
        // A revoke compares times from this computer. An old computer's fast
        // clock must not make a moved grant look newer than a revoke here.
        let grant_time = match table {
            "grants" | "label_grants" | "target_rules" | "email_rules" => Some("created_at_ms"),
            "federated_rows" => Some("granted_at_ms"),
            _ => None,
        };
        let mut statement = old
            .prepare(&format!("SELECT * FROM {table}{predicate}"))
            .map_err(|e| format!("{table}: {e}"))?;
        let columns = statement
            .column_names()
            .map(str::to_owned)
            .collect::<Vec<_>>();
        let legacy_project_source =
            table == "trigger_subscriptions" && !columns.iter().any(|c| c == "project_source");
        let mut insert_columns = columns.clone();
        // Schema 58 through 82 stored a second argument snapshot for Gmail.
        // Keep the request and its primary snapshot without copying that column.
        if table == "action_requests" {
            insert_columns.retain(|column| column != "terminal_args_snapshot");
        }
        if legacy_project_source {
            insert_columns.push("project_source".into());
        }
        let names = insert_columns
            .iter()
            .map(|c| format!("\"{}\"", c.replace('"', "\"\"")))
            .collect::<Vec<_>>()
            .join(",");
        let placeholders = vec!["?"; insert_columns.len()].join(",");
        let on_conflict = if table == "fleet_watch_sync" {
            // The destination migration has already inserted its singleton.
            " ON CONFLICT(id) DO UPDATE SET seed_checked=excluded.seed_checked,
                 hub_id=excluded.hub_id"
        } else {
            ""
        };
        let mut insert = tx
            .prepare(&format!(
                "INSERT INTO {table} ({names}) VALUES ({placeholders}){on_conflict}"
            ))
            .map_err(|e| format!("{table}: {e}"))?;
        let mut rows = statement.query([]).map_err(|e| format!("{table}: {e}"))?;
        while let Some(row) = rows.next().map_err(|e| format!("{table}: {e}"))? {
            let mut record = Record::new();
            for (i, column) in columns.iter().enumerate() {
                // SQLite values preserve BLOB, NULL, and empty BLOB distinctly.
                record.insert(
                    column.clone(),
                    row.get(i).map_err(|e| format!("{table}.{column}: {e}"))?,
                );
            }
            let id = identity(table, &record);
            let recomputed =
                transform(old, &tx, table, &mut record).map_err(|e| format!("{id}: {e}"))?;
            if let Some(Value::Integer(time)) = grant_time.and_then(|column| record.get_mut(column))
            {
                *time = (*time).min(imported_at);
            }
            // Legacy imports have project labels but no provenance column.
            // Mark those labels as operator-written to preserve their meaning.
            if legacy_project_source {
                let source = match record.get("project_id") {
                    Some(Value::Text(_)) => Value::Text("hand".into()),
                    _ => Value::Null,
                };
                record.insert("project_source".into(), source);
            }
            insert
                .execute(rusqlite::params_from_iter(
                    insert_columns.iter().map(|c| &record[c]),
                ))
                .map_err(|e| format!("{id}: {e}"))?;
            summary.carried += 1;
            summary.recomputed += u64::from(recomputed);
        }
        summary.scrubbed = summary.read - summary.carried;
        summaries.push(summary);
    }
    // Probe subscriptions are copied before their corresponding trigger rows,
    // whose pins are computed from the probe return schemas. Validate that each
    // probe has a matching trigger row after both tables have been copied.
    let orphan: Option<String> = tx.query_row("SELECT p.subscription_id FROM probe_subscriptions p LEFT JOIN trigger_subscriptions s ON s.subscription_id=p.subscription_id AND s.cursor_kind='probe' WHERE s.subscription_id IS NULL LIMIT 1", [], |r| r.get(0)).optional().map_err(|e| e.to_string())?;
    if let Some(id) = orphan {
        return Err(format!(
            "probe_subscriptions {id}: missing probe trigger subscription"
        ));
    }
    for entry in revocations {
        let removed = crate::grant_journal::apply(&tx, entry).map_err(|e| e.to_string())?;
        if let Some(summary) = summaries.iter_mut().find(|s| s.table == "grants") {
            summary.carried -= removed as u64;
            summary.scrubbed += removed as u64;
        }
    }
    // Source grants must be present before the alias backfill, and revoked
    // source grants must be gone so they cannot create new authority.
    tx.execute_batch(crate::storage::PREFRONTAL_GRANT_BACKFILL)
        .map_err(|e| format!("prefrontal grant backfill: {e}"))?;
    let added = tx.changes();
    if let Some(summary) = summaries.iter_mut().find(|s| s.table == "grants") {
        summary.carried += added;
    }
    // A journal may also revoke a deterministic alias synthesized above.
    // Replay again so moving an older backup cannot resurrect that alias.
    for entry in revocations {
        let removed = crate::grant_journal::apply(&tx, entry).map_err(|e| e.to_string())?;
        if let Some(summary) = summaries.iter_mut().find(|s| s.table == "grants") {
            summary.carried -= removed as u64;
            summary.scrubbed += removed as u64;
        }
    }
    // The destination was migrated before the plugin installs and grants were
    // copied. Move the surviving grants in place now, without changing counts.
    tx.execute_batch(crate::storage::PLUGIN_CARRIER_MOVE)
        .map_err(|e| format!("plugin carrier move: {e}"))?;
    for entry in label_narrowings {
        let removed = entry.apply(&tx).map_err(|e| e.to_string())?;
        if let Some(summary) = summaries.iter_mut().find(|s| s.table == entry.table()) {
            summary.carried -= removed as u64;
            summary.scrubbed += removed as u64;
        }
    }
    if allowlist_upgrade::has_allowlist(old).map_err(|e| e.to_string())? {
        allowlist_upgrade::convert_rules(old, &tx)
            .map_err(|e| format!("convert recipient allowlist: {e}"))?;
        // Ordinary local approvals were scrubbed above. Explicitly close the
        // copied consent cards for calls from paired computers.
        allowlist_upgrade::retire_paired_cards(&tx).map_err(|e| e.to_string())?;
    }
    tx.execute_batch("DROP TABLE recipient_allowlist")
        .map_err(|e| e.to_string())?;
    for entry in rule_revocations {
        crate::storage::target_rules::replay_rule_revocation(&tx, entry)
            .map_err(|e| e.to_string())?;
    }
    tx.execute("UPDATE fleet_watch_sync SET applying=0 WHERE id=1", [])
        .map_err(|e| e.to_string())?;
    tx.commit().map_err(|e| e.to_string())?;
    Ok(summaries)
}

fn text<'a>(row: &'a Record, key: &str) -> Result<&'a str> {
    match row.get(key) {
        Some(Value::Text(value)) => Ok(value),
        _ => Err(format!("{key} must be text")),
    }
}

fn identity(table: &str, row: &Record) -> String {
    let keys = match table {
        "app_manifests" => vec!["principal", "key"],
        "catalog_plugin_installs" => vec!["package"],
        "catalog_actions" => vec!["principal", "connection_id", "name"],
        "connection_tool_choices" => vec!["principal", "connection_id", "action"],
        "local_server_reviews" => vec!["principal", "connection_id", "server_digest"],
        "connections" | "connection_tool_changes" => vec!["principal", "connection_id"],
        "web_search_auto_connections" => {
            vec!["principal", "provider", "credential_id", "incarnation"]
        }
        "target_rules" | "email_rules" => vec!["owner", "rule_id"],
        "grants" => vec!["principal", "grant_id"],
        "policies" => vec!["principal", "policy_id"],
        "action_requests" => vec!["principal", "request_id"],
        "consent_call_keys" => vec!["requester", "call_key"],
        "trigger_events" => vec!["event_id"],
        "event_outbox" => vec!["event_key"],
        "event_outbox_failures" => vec!["event_key", "version"],
        "relay_cursor" => vec!["source"],
        "github_app_handle" | "github_attested_probe" | "github_installation_look" => {
            vec!["app_handle_id"]
        }
        "github_repo_binding" => vec!["repository"],
        "github_bot_package_decision" => vec!["agent_id"],
        "github_bot_grants_observation" => vec![],
        "github_manifest_binding" => vec!["app_handle_id", "repository"],
        "github_bot_receipt" => vec!["agent_id", "request_nonce"],
        "pending_write_reconciliations" | "write_reconciliation_results" => {
            vec!["principal", "request_id"]
        }
        "web_search_limits" => vec!["backend"],
        "built_in_connections" => vec!["app_key"],
        "github_key_setups" => vec!["credential_id", "incarnation"],
        "github_key_connections" => vec!["connection_id"],
        "github_app_repositories" => vec!["full_name"],
        "github_app_state" => vec![],
        "web_search_order" => vec![],
        "web_search_allowances" => vec!["provider"],
        "web_search_allowance_counts" => vec!["principal", "provider", "month_utc"],
        "github_repo_id_cache" => vec!["repo"],
        "github_actions_quota" => vec!["reservation_id"],
        "event_outbox_counters" => vec!["name"],
        "elicitation_answers_cursor" => vec![],
        "federated_rows" | "federated_card_records" => vec!["id"],
        "federated_processed_cards" => vec!["card_ref"],
        "access_requests" | "access_asks_off" | "access_sign_ins" => {
            vec!["principal", "connection_id"]
        }
        "access_request_askers" | "access_notices" => vec!["request_id", "agent_id"],
        "access_declines" => vec!["principal", "connection_id", "kind", "name"],
        "access_card_closings" => vec!["card_id"],
        _ => vec!["subscription_id"],
    };
    format!(
        "{table} [{}]",
        keys.iter()
            .map(|k| match row.get(*k) {
                Some(Value::Integer(version))
                    if table == "event_outbox_failures" && *k == "version" =>
                    version.to_string(),
                _ => text(row, k).unwrap_or("<invalid id>").to_owned(),
            })
            .collect::<Vec<_>>()
            .join(", ")
    )
}

fn hash(json: &str) -> Result<String> {
    let value = serde_json::from_str(json).map_err(|e| format!("invalid JSON: {e}"))?;
    crate::jcs::jcs_sha256(&value).map_err(|e| e.to_string())
}

fn action_hash(new: &Connection, row: &Record) -> Result<String> {
    new.query_row("SELECT schema_hash FROM catalog_actions WHERE principal=?1 AND connection_id=?2 AND name=?3", params![text(row, "principal")?, text(row, "connection_id")?, text(row, "action")?], |r| r.get(0)).optional().map_err(|e| e.to_string())?.ok_or_else(|| format!("missing catalog action {}", text(row, "action").unwrap_or("<invalid>")))
}

/// Whether the row is an event of CortexKit's GitHub app, which has neither a
/// connection nor a row among the subscriptions.
fn is_app_event(table: &str, row: &Record) -> bool {
    table == "trigger_events"
        && text(row, "connection_id").is_ok_and(|id| id == crate::storage::github_app::CONNECTION)
}

fn transform(old: &Connection, new: &Connection, table: &str, row: &mut Record) -> Result<bool> {
    for column in [
        "manifest_json",
        "transport_config",
        "resource_filters",
        "health_state",
        "ceiling_selectors",
        "action_selectors",
        "rate_limit_json",
        "trust_rule_json",
        "schema_json",
        "reviewed_schema_json",
        "reconciliation_json",
        "cursor_state",
        "fixed_args",
        "actor_source_json",
        "payload",
        "actor_logins",
        "args_snapshot",
        "actions",
        "return_schema",
        "providers",
    ] {
        if let Some(value) = row.get(column) {
            if !matches!(value, Value::Null) {
                let body = text(row, column)?;
                serde_json::from_str::<serde_json::Value>(body)
                    .map_err(|e| format!("{column}: invalid JSON: {e}"))?;
            }
        }
    }
    if table == "connections" {
        // Manifests are ingested once per host and shared by every principal's
        // connections, so resolve the app key in the system-scoped catalog.
        let exists: bool = new
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM app_manifests WHERE principal=?1 AND key=?2)",
                params![CATALOG_PRINCIPAL, text(row, "app_key")?],
                |r| r.get(0),
            )
            .map_err(|e| e.to_string())?;
        if !exists {
            return Err("missing app manifest".into());
        }
        if !matches!(
            row.get("credential_binding"),
            Some(Value::Blob(_) | Value::Null)
        ) {
            return Err("credential_binding must be BLOB or NULL".into());
        }
        if let Some(Value::Blob(binding)) = row.get("credential_binding") {
            if !crate::storage::is_reference_binding(binding) {
                if text(row, "status")? != "revoked" {
                    return Err(crate::storage::removed_binding_error(text(
                        row,
                        "connection_id",
                    )?));
                }
                row.insert("credential_binding".into(), Value::Null);
            }
        }
    } else if table == "github_app_handle" {
        let exists: bool = new
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM connections WHERE principal=?1 AND connection_id=?2)",
                params![
                    text(row, "connection_principal")?,
                    text(row, "connection_id")?
                ],
                |r| r.get(0),
            )
            .map_err(|e| e.to_string())?;
        if !exists {
            return Err("missing connection".into());
        }
    } else if table == "write_reconciliation_results"
        && text(row, "connection_id")?.is_empty()
        && text(row, "status")? == "unreconcilable"
    {
        // A deleted handle can leave an unreconcilable result with no connection
        // ID. It records the uncertain write, but cannot authorize another call.
    } else if table == "web_search_auto_connections" {
        // These rows deliberately outlive a deleted connection: a missing
        // connection is how the person's revoke is remembered. They grant
        // nothing themselves, so a dangling connection id is carried as is.
    } else if table == "built_in_connections" {
        // Written before the connection exists and kept after it is deleted.
    } else if table == "github_key_connections" {
        // Kept after the person deletes the connection, so that the key doesn't
        // make it again.
    } else if is_app_event(table, row) {
        // It names the app where others name a connection.
    } else if table == "access_card_closings" {
        // Kept until its card is closed, also after the connection is deleted.
    } else if table == "catalog_plugin_installs" {
        // Keep the installed pin even if the operator deleted its connection.
        // Replaying the same pin must not recreate a deleted connection.
        let owns_manifest: bool = new
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM app_manifests
                  WHERE principal=?1 AND key=?2 AND plugin_package=?3)",
                params![CATALOG_PRINCIPAL, text(row, "key")?, text(row, "package")?],
                |r| r.get(0),
            )
            .map_err(|e| e.to_string())?;
        if !owns_manifest {
            return Err("missing plugin manifest".into());
        }
    } else if row.contains_key("connection_id") {
        let principal_column = if matches!(table, "target_rules" | "email_rules") {
            "owner"
        } else {
            "principal"
        };
        let exists: bool = new
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM connections WHERE principal=?1 AND connection_id=?2)",
                params![text(row, principal_column)?, text(row, "connection_id")?],
                |r| r.get(0),
            )
            .map_err(|e| e.to_string())?;
        if !exists {
            return Err("missing connection".into());
        }
    }
    match table {
        "catalog_actions" => {
            row.insert(
                "schema_hash".into(),
                Value::Text(hash(text(row, "schema_json")?)?),
            );
        }
        "trigger_subscriptions" => {
            let schema_hash = if text(row, "cursor_kind")? == "probe" {
                let schema: String = new
                    .query_row(
                        "SELECT return_schema FROM probe_subscriptions WHERE subscription_id=?1",
                        [text(row, "subscription_id")?],
                        |r| r.get(0),
                    )
                    .optional()
                    .map_err(|e| e.to_string())?
                    .ok_or("missing probe return_schema")?;
                hash(&schema)?
            } else {
                action_hash(new, row)?
            };
            row.insert("schema_hash".into(), Value::Text(schema_hash));
        }
        "trigger_events" => {
            let exists: bool = new.query_row("SELECT EXISTS(SELECT 1 FROM trigger_subscriptions WHERE subscription_id=?1 AND principal=?2 AND connection_id=?3)", params![text(row,"subscription_id")?,text(row,"principal")?,text(row,"connection_id")?], |r| r.get(0)).map_err(|e| e.to_string())?;
            if !exists && !is_app_event(table, row) {
                return Err("missing trigger subscription".into());
            }
            row.insert(
                "payload_hash".into(),
                Value::Text(hash(text(row, "payload")?)?),
            );
        }
        "action_requests" => {
            // Requests store arguments but no schema snapshot. Only the catalog
            // body with the original pin can justify rewriting that pin; using
            // a newer schema would invent provenance for an unknown outcome.
            let original: Option<String> = old.query_row(
                "SELECT schema_hash FROM catalog_actions WHERE principal=?1 AND connection_id=?2 AND name=?3",
                params![text(row, "principal")?, text(row, "connection_id")?, text(row, "action")?],
                |r| r.get(0),
            ).optional().map_err(|e| e.to_string())?;
            if original.as_deref() != Some(text(row, "schema_hash")?) {
                return Err(
                    "missing catalog schema matching the reconciliation request's original pin"
                        .into(),
                );
            }
            row.insert("schema_hash".into(), Value::Text(action_hash(new, row)?));
            row.insert(
                "args_hash".into(),
                Value::Text(hash(text(row, "args_snapshot")?)?),
            );
        }
        "probe_subscriptions" => {
            hash(text(row, "return_schema")?)?;
            return Ok(false);
        }
        _ => return Ok(false),
    }
    Ok(true)
}

#[cfg(test)]
mod tests;
