//! Plexus storage schema and the transactional persistence boundary for governance.
//!
//! Connection credentials are non-secret vault references stored in
//! `connections.credential_binding`, or NULL for credential-free vendors.
//! No projection or audit API exposes that column. Authorization writers
//! update state and invalidate reservations
//! in one transaction, preventing revocation or quarantine from leaving an
//! active reservation behind.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use cortexkit_store::{HarmlessStep, MarkedChain, Migration, StorageDescriptor, StoreError};
use cortexkit_store_types::{Isolation, StorageBackend};
use queued_store::{open_sqlite, SqliteStore};
use rusqlite::{Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use serde_json::Value;

#[path = "restore/rest.rs"]
pub(crate) mod restore_data;

use crate::actor_attribution::ActorAttribution;
#[cfg(any(test, feature = "test-support"))]
use crate::actor_attribution::{served_actor_fields, ActorUnknown};
use crate::grant_journal;
use crate::manifest::{AppManifest, CursorKind, PollShape, Risk};
use crate::scope::CallScope;
use crate::withdraw::{
    WithdrawAnswer, WITHDRAW_OUTCOME_UNKNOWN, WITHDRAW_REFUSED_DENIED, WITHDRAW_REFUSED_EXPIRED,
    WITHDRAW_REFUSED_SCOPE_ENDED,
};

/// Build the writer descriptor for a live Plexus store or an offline copy.
/// The supervisor daemon launches Plexus as module `plexus` with storage
/// namespace `default`, and every offline tool must claim the same pair.
/// Both values are part of the persisted owner and the writer lease key.
pub fn plexus_store_descriptor(path: impl Into<String>) -> StorageDescriptor {
    const MODULE_ID: &str = "plexus";
    const STORAGE_NAMESPACE: &str = "default";
    StorageDescriptor {
        module_id: MODULE_ID.into(),
        storage_namespace: STORAGE_NAMESPACE.into(),
        isolation: Isolation::Module,
        backend: StorageBackend::Sqlite { path: path.into() },
    }
}

/// A journal beside the database that cannot be replayed. A malformed record has a
/// one-based line number; a file that cannot be opened or read may not.
pub struct JournalIssue {
    pub path: PathBuf,
    pub malformed_line: Option<usize>,
}

/// A malformed record is different from a journal that could not be opened or read.
#[derive(Debug)]
pub enum OpenError {
    Store(StoreError),
    DamagedJournal { path: PathBuf, message: String },
}

impl std::fmt::Display for OpenError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Store(error) => error.fmt(formatter),
            Self::DamagedJournal { message, .. } => formatter.write_str(message),
        }
    }
}

impl From<StoreError> for OpenError {
    fn from(error: StoreError) -> Self {
        Self::Store(error)
    }
}

impl From<OpenError> for StoreError {
    fn from(error: OpenError) -> Self {
        match error {
            OpenError::Store(error) => error,
            OpenError::DamagedJournal { message, .. } => Self::Backend(message),
        }
    }
}

fn journal_open_error(path: &Path, error: crate::grant_journal::ScanError) -> OpenError {
    if error.malformed_line.is_some() {
        OpenError::DamagedJournal {
            path: path.to_owned(),
            message: error.message,
        }
    } else {
        StoreError::Backend(error.message).into()
    }
}

fn read_startup_journal<T: Default>(
    path: Option<&Path>,
    read: impl FnOnce(&Path) -> Result<T, crate::grant_journal::ScanError>,
) -> Result<T, OpenError> {
    match path {
        Some(path) => read(path).map_err(|error| journal_open_error(path, error)),
        None => Ok(T::default()),
    }
}

fn count_journal<T>(
    path: Option<&Path>,
    parse: impl Fn(&[u8]) -> Result<T, String>,
) -> Result<usize, OpenError> {
    read_startup_journal(path, |path| {
        grant_journal::scan_records(path, parse, |_| Ok(()))
    })
}

struct ReplayJournal<'a> {
    path: &'a Path,
    error: Option<OpenError>,
}

impl ReplayJournal<'_> {
    fn scan<T>(
        &mut self,
        parse: impl Fn(&[u8]) -> Result<T, String>,
        visit: impl FnMut(T) -> rusqlite::Result<()>,
    ) -> rusqlite::Result<usize> {
        use crate::grant_journal::ScanFailure;
        grant_journal::try_scan_records(self.path, parse, visit).map_err(|error| match error {
            ScanFailure::Visit(error) => error,
            ScanFailure::Read(error) => {
                let rollback =
                    rusqlite::Error::ToSqlConversionFailure(error.message.clone().into());
                // Roll back SQL, but keep the journal error outside SQLite's error mapping.
                self.error = Some(journal_open_error(self.path, error));
                rollback
            }
        })
    }
}

fn replay_journal<T>(
    path: Option<&Path>,
    work: impl FnOnce(&mut ReplayJournal<'_>) -> Result<T, StoreError>,
) -> Result<T, OpenError> {
    let mut journal = ReplayJournal {
        path: path.expect("journal was scanned"),
        error: None,
    };
    let result = work(&mut journal);
    match journal.error {
        Some(error) => Err(error),
        None => result.map_err(OpenError::from),
    }
}

/// Run the startup parsers without applying records or creating sidecars.
pub fn check_revocation_journals(directory: &Path) -> Vec<JournalIssue> {
    use crate::{
        federated_journal, label_journal, paired_deny_journal, restriction_journal, rule_journal,
        shared_deny_journal, shared_removal_journal,
    };

    fn check<T>(
        directory: &Path,
        name: &str,
        parse: impl Fn(&[u8]) -> Result<T, String>,
    ) -> Option<JournalIssue> {
        let path = directory.join(name);
        let malformed_line = match std::fs::symlink_metadata(&path) {
            Ok(metadata) if metadata.is_file() => {
                grant_journal::scan_records(&path, parse, |_| Ok(()))
                    .err()?
                    .malformed_line
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return None,
            // Do not follow a link out of the store directory or read a special file.
            _ => None,
        };
        Some(JournalIssue {
            path,
            malformed_line,
        })
    }

    [
        check(directory, grant_journal::NAME, grant_journal::parse_record),
        check(directory, rule_journal::NAME, rule_journal::parse_record),
        check(
            directory,
            federated_journal::NAME,
            federated_journal::parse_record,
        ),
        check(directory, label_journal::NAME, label_journal::parse),
        check(
            directory,
            restriction_journal::NAME,
            restriction_journal::parse,
        ),
        check(directory, limits_journal::NAME, limits_journal::parse),
        check(directory, mail_limits::JOURNAL, mail_limits::parse),
        check(
            directory,
            shared_deny_journal::NAME,
            shared_deny_journal::parse,
        ),
        check(
            directory,
            paired_deny_journal::NAME,
            paired_deny_journal::parse,
        ),
        check(
            directory,
            shared_removal_journal::NAME,
            shared_removal_journal::parse,
        ),
    ]
    .into_iter()
    .flatten()
    .collect()
}

/// A scope epoch is an unsigned 64-bit number and SQLite stores signed 64-bit
/// integers, so the bits are stored as they are. The round trip through
/// [`epoch_from_sql`] is exact for every value.
fn epoch_to_sql(epoch: u64) -> i64 {
    epoch as i64
}

fn epoch_from_sql(stored: i64) -> u64 {
    stored as u64
}

/// Milliseconds in one policy day.
pub const AUDIT_MILLIS_PER_DAY: i64 = 24 * 60 * 60 * 1000;
/// Recent audit evidence cannot be deleted inside this floor, even by retention.
/// The SQL floor in migrations 26 and 40 is frozen; changing it needs a new migration.
pub const AUDIT_DELETE_FLOOR_DAYS: i64 = 7;
/// Safe deployment-wide retention policy when no environment override is stated.
pub const DEFAULT_AUDIT_RETENTION_DAYS: i64 = 30;
/// Maximum audit rows removed by one scheduler pass.
const AUDIT_RETENTION_BATCH_ROWS: usize = 1_000;
/// Terminal reservations remain inspectable for one day after their short fence.
pub(crate) const RESERVATION_RETENTION_MS: i64 = AUDIT_MILLIS_PER_DAY;
/// Reservation pruning shares the audit pass's transaction-size bound.
const RESERVATION_RETENTION_BATCH_ROWS: usize = AUDIT_RETENTION_BATCH_ROWS;
const CEREMONY_RETENTION_BATCH_ROWS: i64 = AUDIT_RETENTION_BATCH_ROWS as i64;
const RECONCILIATION_BATCH_ROWS: i64 = 1_000;

/// How long a write reconciliation waits before its next retry after
/// `attempts` earlier retries: five seconds, doubling, at most one minute. The
/// stored count never exceeds four. A negative count, which only a hand-edited
/// row could hold, waits nothing, as the SQL formula this replaced did.
pub(crate) fn reconciliation_retry_delay_ms(attempts: i64) -> i64 {
    if attempts < 0 {
        return 0;
    }
    crate::backoff::doubling_ms(5_000, attempts.min(4) as u32, 4, 60_000) as i64
}
const SUBSCRIPTION_EVENTS_PREDICATE: &str = "principal = ?1 AND subscription_id = ?2";
const BINDING_TICKET_TTL_MS: i64 = 60_000;
const MAX_DIAGNOSTIC_ACTION_CHARS: usize = 80;

/// True for a `catalog_actions` row whose connection's app is retired from the
/// reviewed catalog. Written for a query that reads `catalog_actions` without
/// an alias. `'system'` is [`CATALOG_PRINCIPAL`]; a test pins the two together.
macro_rules! app_retired_predicate {
    () => {
        "EXISTS (SELECT 1 FROM connections AS retired_connection
            JOIN app_manifests AS retired_manifest
              ON retired_manifest.principal = 'system'
             AND retired_manifest.key = retired_connection.app_key
            WHERE retired_connection.principal = catalog_actions.principal
              AND retired_connection.connection_id = catalog_actions.connection_id
              AND retired_manifest.status = 'retired')"
    };
}

const APP_RETIRED_PREDICATE: &str = app_retired_predicate!();

#[path = "store/migrations.rs"]
mod migrations_store;
use migrations_store::PREFRONTAL_GRANT_COPY_ID;
pub use migrations_store::{CHAIN, MIGRATIONS, NEEDED_STEP};

#[path = "store/types.rs"]
mod types_store;
pub use types_store::*;

#[path = "store/connections.rs"]
mod connections_store;
#[path = "store/role_generation.rs"]
mod role_generation;
use connections_store::{
    connection_admin_grant_on_conn, encode_reference_binding, revoke_connection_on_conn,
};
#[cfg(test)]
use connections_store::{decode_connection_binding, CONNECTION_KEYED_TABLES};
use connections_store::{is_reference_binding, removed_binding_error};

#[path = "store/ceremony.rs"]
mod ceremony_store;

#[path = "store/catalog_plugins.rs"]
pub mod catalog_plugins;
#[path = "store/catalog.rs"]
mod catalog_store;
use catalog_store::{map_catalog_action_row, wider_than_recorded, CATALOG_ACTION_COLUMNS};
pub(crate) use catalog_store::{
    seed_catalog_actions_from_manifest_on_conn, seed_catalog_from_manifest_on_conn, SeedMode,
};
pub(crate) use catalog_store::{ServerObservation, CHANGED_TOOL_HOLD};
pub use catalog_store::{
    ServerToolAnswerShape, ServerToolRow, ServerToolsListing, ToolChoice, ToolChoiceLabel,
    ToolListChange, ToolRefusal, ToolRemoval, ToolRevision,
};

#[path = "store/github_outside_watches.rs"]
mod github_outside_watches_store;
#[path = "store/subscriptions.rs"]
mod subscriptions_store;
use github_outside_watches_store::outside_watch_poll_on_conn;
pub(crate) use subscriptions_store::json_type_matches;
#[cfg(test)]
use subscriptions_store::{validate_fixed_args, DUE_SUBSCRIPTIONS_SELECT};

#[path = "store/events.rs"]
mod events_store;
use events_store::{insert_gap_row, insert_keyed_event_row, merge_intervals};

#[path = "store/default_github.rs"]
mod default_github;
#[path = "store/default_grants.rs"]
mod default_grants;
#[path = "store/default_search.rs"]
mod default_search;
pub(crate) use default_github::{BASAL, BOT_ACTIONS as DEFAULT_GITHUB_BOT_ACTIONS};
pub(crate) use default_search::extends_default as extends_default_search;
#[path = "store/grants.rs"]
mod grants_store;
#[path = "store/labels.rs"]
pub mod labels;
use grants_store::{governing_policy, grant_ceiling_on_conn, map_grant_row, PollGrants};
pub(crate) use grants_store::{insert_policy_on_conn, mint_grants_bounded_on_conn};

#[path = "store/requests.rs"]
mod requests_store;
pub(crate) use audit_store::RuleAudit;
pub(crate) use requests_store::{AuthorityLoss, ClaimTerms, EnsuredRequest, ReservationClaim};
#[path = "store/held_calls.rs"]
pub mod held_calls;
#[path = "store/history_reports.rs"]
pub mod history_reports;
#[path = "store/open_questions.rs"]
pub mod open_questions;

#[path = "store/audit.rs"]
mod audit_store;
use audit_store::{append_audit_for, append_audit_on_conn, AuditFor};
#[path = "invoke_audit.rs"]
pub mod invoke_audit;

#[path = "store/reconciliation.rs"]
mod reconciliation_store;

#[cfg(test)]
#[path = "store/reference_binding_tests.rs"]
mod reference_binding_tests;

#[cfg(test)]
#[path = "store/exact_argument_tests.rs"]
mod exact_argument_tests;

#[cfg(test)]
#[path = "store/counted_store_tests.rs"]
mod counted_store;

#[path = "store/access_requests.rs"]
pub mod access_requests;
#[path = "store/connections_overview.rs"]
mod connections_overview;
#[path = "store/granted_scopes.rs"]
pub mod granted_scopes;
#[path = "store/queued_store.rs"]
mod queued_store;
#[path = "store/refused_tools.rs"]
pub mod refused_tools;
#[path = "store/service_tool_lists.rs"]
pub mod service_tool_lists;
#[path = "store/sign_in_words.rs"]
mod sign_in_words;
pub use connections_overview::{connection_display_name, ConnectionsOverview, OverviewChanges};

#[path = "store/relay.rs"]
pub mod relay;

#[path = "store/event_notices.rs"]
pub mod event_notices;
#[path = "store/event_outbox.rs"]
pub mod event_outbox;
#[path = "store/fleet_allows.rs"]
pub mod fleet_allows;
#[path = "store/fleet_denies.rs"]
pub mod fleet_denies;
#[path = "store/fleet_guard.rs"]
pub mod fleet_guard;
#[path = "store/fleet_watches.rs"]
pub mod fleet_watches;
#[path = "store/github_watch_provision.rs"]
pub mod github_watch_provision;
#[path = "store/hub_events.rs"]
pub mod hub_events;
#[path = "store/route_fact_outbox.rs"]
pub mod route_fact_outbox;
#[path = "store/usage_outbox.rs"]
pub(crate) mod usage_outbox;
pub use event_outbox::{
    EventHeaders, KeyedEventIdentity, KeyedPollEventInput, OutboxVersion, PollGapInput,
};

#[path = "store/repository_ownership.rs"]
mod repository_ownership_store;
pub(crate) use repository_ownership_store::WatchConsent;
#[path = "store/repository_coverage.rs"]
pub mod repository_coverage;
#[path = "store/watch_projects.rs"]
mod watch_projects;
pub(crate) use watch_projects::WatchProjects;

#[path = "store/allowlist_upgrade.rs"]
pub(crate) mod allowlist_upgrade;
#[cfg(test)]
#[path = "store/allowlist_upgrade_tests.rs"]
mod allowlist_upgrade_tests;
#[path = "store/recipients.rs"]
mod recipients_store;

#[cfg(test)]
#[path = "store/grant_journal_tests.rs"]
mod grant_journal_tests;
#[cfg(test)]
#[path = "store/rule_journal_tests.rs"]
mod rule_journal_tests;
#[path = "store/target_rules.rs"]
pub mod target_rules;

#[path = "store/restrictions.rs"]
mod restrictions;

#[path = "store/paired_denies.rs"]
mod paired_denies;

#[path = "store/ceiling.rs"]
mod ceiling_store;

#[path = "store/web_search.rs"]
pub mod web_search_store;

#[path = "store/web_search_card_wait.rs"]
pub(crate) mod web_search_card_wait;

#[path = "store/assigned_mail.rs"]
pub(crate) mod assigned_mail;
#[path = "store/limits_journal.rs"]
mod limits_journal;
#[path = "store/mail_limits.rs"]
mod mail_limits;
pub(crate) use mail_limits::READ_IN as MAIL_LIMITS_READ_IN;
#[path = "store/web_search_auto.rs"]
pub mod web_search_auto;

#[path = "store/built_in_connections.rs"]
pub mod built_in_connections;

#[path = "store/own_tools.rs"]
pub mod own_tools;

#[path = "store/github_key_auto.rs"]
pub mod github_key_auto;

#[path = "store/github_app.rs"]
pub mod github_app;

#[path = "store/github/mod.rs"]
pub mod github_store;

#[path = "store/github_bot_grants.rs"]
pub mod github_bot_grants;

#[path = "store/github_bot_reads.rs"]
pub mod github_bot_reads_store;

#[path = "store/github_bot_state.rs"]
pub mod github_bot_state;

#[path = "store/github_bot_package.rs"]
pub mod github_bot_package;

#[path = "store/github_manifest_binding.rs"]
pub mod github_manifest_binding;

#[path = "store/permissions.rs"]
pub mod permissions_store;

#[path = "store/federated.rs"]
pub(crate) mod federated_store;
pub use federated_store::FederatedRevokeRow;

#[cfg(test)]
#[path = "store/connection_delete_tests.rs"]
mod connection_delete_tests;

#[cfg(test)]
#[path = "store/connection_restore_tests.rs"]
mod connection_restore_tests;

#[cfg(test)]
#[path = "store/federated_tests.rs"]
mod federated_tests;

/// A test's code to run at one named point, and the point's name.
#[cfg(test)]
type RaceHook = (&'static str, Box<dyn FnOnce()>);

#[cfg(test)]
thread_local! {
    /// A test's code to run at one named point between a write's checks and
    /// its transaction, to stand in for a concurrent writer landing there.
    static RACE_HOOK: std::cell::RefCell<Option<RaceHook>> =
        const { std::cell::RefCell::new(None) };
}

/// Run the test hook registered for `point`, once. A write whose checks run
/// before its transaction calls this between the two, so a test can change
/// the state those checks read and prove the transaction checks again.
fn race_point(point: &'static str) {
    #[cfg(test)]
    {
        let hook = RACE_HOOK.with(|slot| {
            let mut slot = slot.borrow_mut();
            match slot.as_ref() {
                Some((name, _)) if *name == point => slot.take().map(|(_, hook)| hook),
                _ => None,
            }
        });
        if let Some(hook) = hook {
            hook();
        }
    }
    #[cfg(not(test))]
    let _ = point;
}

struct CachedManifest {
    /// Of the stored document that `manifest` was read from.
    content_hash: String,
    manifest: std::sync::Arc<AppManifest>,
    /// The rules that this document passed, if they were checked. They depend
    /// on nothing else, so the same document passes them again. Who may use the
    /// app is never kept here.
    valid_from: Option<crate::manifest::ManifestSource>,
}

/// By principal and app key.
type ManifestCache = std::collections::BTreeMap<(String, String), CachedManifest>;

/// Lease-guarded store for the plexus domain.
pub struct PlexusStore {
    inner: SqliteStore,
    manifest_cache: std::sync::Mutex<ManifestCache>,
    grant_journal: Option<PathBuf>,
    plugin_recovery: catalog_plugins::RecoveryFence,
    fleet_mark: fleet_guard::MarkFile,
    fleet_recheck: tokio::sync::Notify,
    outbox_ready: tokio::sync::Notify,
    hub_events_ready: tokio::sync::Notify,
    /// When the hub got the newest event that it delivered here since the start,
    /// from any computer. 0 before the first.
    hub_delivered_up_to_ms: std::sync::atomic::AtomicI64,
    pub(crate) usage_outbox: usage_outbox::Wake,
    github_bot_binding_changed: tokio::sync::Notify,
    github_vault_view: std::sync::RwLock<github_bot_grants::VaultView>,
    github_move_dispatches: github_store::agent_move::Dispatches,
    /// Resume removal of outbox markers whose trigger event is gone; restart on open.
    orphan_sweep_after: std::sync::Mutex<Option<String>>,
    /// Run values from recent `workflow_run` webhooks, for later job webhooks.
    /// In memory only; empty after a restart.
    ci_runs: relay::CiRunCache,
}

impl PlexusStore {
    pub fn restored_key_pending(&self, credential_id: &str) -> Result<bool, StoreError> {
        self.inner
            .with_read(|conn| restored_key_on_conn(conn, credential_id))
    }

    #[cfg(test)]
    pub(crate) fn count_store_calls_for_test(&self, work: impl FnOnce()) -> usize {
        counted_store::count_calls(work)
    }

    /// Run SQL against the store's own connection, for tests outside the
    /// storage module that must set up or inspect rows no API exposes.
    #[cfg(any(test, feature = "test-support"))]
    pub fn sql_for_test<T>(
        &self,
        work: impl FnOnce(&rusqlite::Connection) -> rusqlite::Result<T>,
    ) -> T {
        self.inner
            .with_conn_fenced(|conn| work(conn))
            .expect("test SQL")
    }

    pub fn open(descriptor: &StorageDescriptor) -> Result<Self, StoreError> {
        Self::open_for_startup(descriptor).map_err(StoreError::from)
    }

    pub fn open_for_startup(descriptor: &StorageDescriptor) -> Result<Self, OpenError> {
        Self::open_with(grant_journal_path(descriptor), || open_sqlite(descriptor))
    }

    fn open_with(
        grant_journal: Option<PathBuf>,
        open: impl FnOnce() -> Result<SqliteStore, StoreError>,
    ) -> Result<Self, OpenError> {
        let federated_journal = grant_journal
            .as_ref()
            .map(|path| path.with_file_name(crate::federated_journal::NAME));
        let label_journal = grant_journal
            .as_ref()
            .map(|path| path.with_file_name(crate::label_journal::NAME));
        let rule_journal = grant_journal
            .as_ref()
            .map(|path| path.with_file_name(crate::rule_journal::NAME));
        // Parse before opening SQLite: malformed restore evidence must cause no writes.
        let revocations =
            count_journal(grant_journal.as_deref(), crate::grant_journal::parse_record)?;
        let deletions = count_journal(
            federated_journal.as_deref(),
            crate::federated_journal::parse_record,
        )?;
        let label_narrowings =
            count_journal(label_journal.as_deref(), crate::label_journal::parse)?;
        let rule_revocations =
            count_journal(rule_journal.as_deref(), crate::rule_journal::parse_record)?;
        let restriction_journal = grant_journal
            .as_ref()
            .map(|path| path.with_file_name(crate::restriction_journal::NAME));
        let restrictions = read_startup_journal(
            restriction_journal.as_deref(),
            crate::restriction_journal::LastWords::read,
        )?;
        let limits_journal = grant_journal
            .as_ref()
            .map(|path| path.with_file_name(limits_journal::NAME));
        let limits =
            read_startup_journal(limits_journal.as_deref(), limits_journal::LastWords::read)?;
        let mail_journal = grant_journal
            .as_ref()
            .map(|path| path.with_file_name(mail_limits::JOURNAL));
        let mail_limits = read_startup_journal(mail_journal.as_deref(), mail_limits::read_journal)?;
        let shared_deny_journal = grant_journal
            .as_ref()
            .map(|path| path.with_file_name(crate::shared_deny_journal::NAME));
        let shared_denies = read_startup_journal(
            shared_deny_journal.as_deref(),
            crate::shared_deny_journal::read,
        )?;
        let paired_deny_journal = grant_journal
            .as_ref()
            .map(|path| path.with_file_name(crate::paired_deny_journal::NAME));
        let paired_denies = read_startup_journal(
            paired_deny_journal.as_deref(),
            crate::paired_deny_journal::read,
        )?;
        let shared_removal_journal = grant_journal
            .as_ref()
            .map(|path| path.with_file_name(crate::shared_removal_journal::NAME));
        let shared_removals = read_startup_journal(
            shared_removal_journal.as_deref(),
            crate::shared_removal_journal::read,
        )?;
        let store = open()?;
        #[cfg(any(test, feature = "test-support"))]
        if crate::test_scratch::opening_test_store() {
            store.never_wait_for_the_disk()?;
        }
        if let Some(path) = &grant_journal {
            crate::grant_journal::ensure(path).map_err(|e| StoreError::Backend(e.to_string()))?;
        }
        if let Some(path) = &federated_journal {
            crate::grant_journal::ensure(path).map_err(|e| StoreError::Backend(e.to_string()))?;
        }
        if let Some(path) = &label_journal {
            crate::grant_journal::ensure(path).map_err(|e| StoreError::Backend(e.to_string()))?;
        }
        if let Some(path) = &rule_journal {
            crate::grant_journal::ensure(path).map_err(|e| StoreError::Backend(e.to_string()))?;
        }
        if let Some(path) = &restriction_journal {
            crate::grant_journal::ensure(path).map_err(|e| StoreError::Backend(e.to_string()))?;
        }
        if let Some(path) = &limits_journal {
            crate::grant_journal::ensure(path).map_err(|e| StoreError::Backend(e.to_string()))?;
        }
        if let Some(path) = &shared_deny_journal {
            crate::grant_journal::ensure(path).map_err(|e| StoreError::Backend(e.to_string()))?;
        }
        if let Some(path) = &paired_deny_journal {
            crate::grant_journal::ensure(path).map_err(|e| StoreError::Backend(e.to_string()))?;
        }
        if let Some(path) = &shared_removal_journal {
            crate::grant_journal::ensure(path).map_err(|e| StoreError::Backend(e.to_string()))?;
        }
        // Migration 63 copies every legacy prefrontal grant to the renamed
        // identity. When this open applies it to a restored older database, a
        // grant the journal has since revoked is still present and gets copied,
        // and replay below removes only the exact revoked id. Before migration
        // 63 runs, find the copies it will make of journal-revoked grants, so
        // replay revokes them too. A store already past 63 is left alone: its
        // renamed grants stand on their own and are revoked by their own ids.
        let mut revoked_copies = Vec::new();
        if revocations != 0 {
            let rename = MIGRATIONS
                .iter()
                .position(|migration| migration.version == 63)
                .expect("the chain carries migration 63");
            if store.migrate("plexus", &MIGRATIONS[..rename])?.recorded < 63 {
                revoked_copies = replay_journal(grant_journal.as_deref(), |journal| {
                    store.with_read(|conn| {
                        let mut copy_id = conn.prepare(PREFRONTAL_GRANT_COPY_ID)?;
                        let mut copies = Vec::new();
                        journal.scan(crate::grant_journal::parse_record, |entry| {
                            let id: Option<String> = copy_id
                                .query_row((&entry.principal, &entry.grant_id), |row| row.get(0))
                                .optional()?;
                            if let Some(grant_id) = id {
                                copies.push(crate::grant_journal::Revocation { grant_id, ..entry });
                            }
                            Ok(())
                        })?;
                        Ok(copies)
                    })
                })?;
            }
        }
        let outcome = store.migrate_marked("plexus", CHAIN)?;
        if !outcome.can_serve() {
            return Err(StoreError::Migration(format!(
                "a newer version of Service Connections changed the database (step {}, needed \
                 {}), and this version knows steps up to {}. Update Service Connections, or put \
                 back the database from before that update.",
                outcome.migrated.recorded,
                outcome
                    .needed
                    .map_or_else(|| "unknown".into(), |step| step.to_string()),
                outcome.migrated.chain_max,
            ))
            .into());
        }
        if store.with_read(allowlist_upgrade::has_allowlist)? {
            store.with_conn_fenced(allowlist_upgrade::finish_open_upgrade)?;
        }
        if outcome.migrated.store_ahead() {
            // This is the program from before an update that was undone. The
            // newer one wrote into the database that this one can go on with
            // it. Whoever reads the log for another reason should know, though.
            tracing::warn!(
                target: "storage",
                store_version = outcome.migrated.recorded,
                binary_chain_version = outcome.migrated.chain_max,
                "store schema is ahead of this binary, and its writer says that this one can use it"
            );
        }
        // What the replay below takes from "Keep these permissions?" can have ended because it
        // became shared, so it's compared with what was missing before.
        let replays = revocations != 0 || rule_revocations != 0;
        let missing_before = if replays {
            store.with_read(|conn| fleet_guard::missing_on_conn(conn, now_ms()))?
        } else {
            Default::default()
        };
        // A store restore replaces store.db but not the revocation journal beside
        // it, so a restored database can be missing revocations the journal still
        // holds. Replay them before returning any handle that grants authority,
        // under the same writer fence. An empty replay needs no fence: a copied
        // store can record a higher writer epoch than its new lease file, and
        // opening it must not take the writer role when there is nothing to apply.
        if revocations != 0 {
            replay_journal(grant_journal.as_deref(), |journal| {
                store.with_conn_fenced(|conn| {
                    journal.scan(crate::grant_journal::parse_record, |entry| {
                        crate::grant_journal::apply(conn, &entry)
                            .and_then(|_| default_github::remember_handle_revocation(conn, &entry))
                    })?;
                    // Revoke each copy as replay revokes any journal entry: the
                    // deleted row is kept in grant_revocations, and no audit row
                    // is written.
                    for copy in &revoked_copies {
                        crate::grant_journal::apply(conn, copy)?;
                    }
                    access_requests::follow_grants_on_conn(conn)?;
                    Ok(())
                })
            })?;
        }
        if deletions != 0 {
            replay_journal(federated_journal.as_deref(), |journal| {
                store.with_conn_fenced(|conn| {
                    journal.scan(crate::federated_journal::parse_record, |entry| {
                        crate::federated_journal::apply(conn, &entry).map(|_| ())
                    })?;
                    Ok(())
                })
            })?;
        }
        if label_narrowings != 0 {
            replay_journal(label_journal.as_deref(), |journal| {
                store.with_conn_fenced(|conn| {
                    journal.scan(crate::label_journal::parse, |entry| {
                        entry.apply(conn).map(|_| ())
                    })?;
                    Ok(())
                })
            })?;
            connections_store::revoke_restored_connections(&store)?;
            web_search_auto::restore_removed_search_keys(&store)?;
        }
        if rule_revocations != 0 {
            replay_journal(rule_journal.as_deref(), |journal| {
                store.with_conn_fenced(|tx| {
                    journal.scan(crate::rule_journal::parse_record, |entry| {
                        target_rules::replay_rule_revocation(tx, &entry)
                    })?;
                    Ok(())
                })
            })?;
        }
        if replays {
            let mut missing =
                store.with_read(|conn| fleet_guard::missing_on_conn(conn, now_ms()))?;
            missing.retain(|keep_id| !missing_before.contains(keep_id));
            if !missing.is_empty() {
                store.with_conn_fenced(|conn| {
                    fleet_guard::wait_for_records_on_conn(conn, &missing)
                })?;
            }
        }
        if let Some(path) = &restriction_journal {
            restrictions::restore(&store, path, &restrictions)?;
        }
        limits.restore(&store)?;
        if let Some(path) = &mail_journal {
            crate::grant_journal::ensure(path)
                .map_err(|error| StoreError::Backend(error.to_string()))?;
            mail_limits::restore(&store, path, mail_limits)?;
        }
        if let Some(path) = &shared_deny_journal {
            fleet_denies::restore(&store, path, &shared_denies)?;
        }
        if let Some(path) = &paired_deny_journal {
            paired_denies::restore(&store, path, &paired_denies)?;
        }
        let invalid = store.with_read(|conn| {
            let mut query = conn.prepare("SELECT connection_id, credential_binding FROM connections WHERE status != 'revoked' AND credential_binding IS NOT NULL ORDER BY connection_id")?;
            let rows = query.query_map([], |row| Ok((row.get::<_, String>(0)?, row.get::<_, rusqlite::types::Value>(1)?)))?;
            let mut invalid = Vec::new();
            for row in rows {
                let (id, binding) = row?;
                if !matches!(binding, rusqlite::types::Value::Blob(ref bytes) if is_reference_binding(bytes)) {
                    invalid.push(id);
                }
            }
            Ok(invalid)
        })?;
        if !invalid.is_empty() {
            return Err(StoreError::Backend(removed_binding_error(&invalid.join(", "))).into());
        }
        fleet_watches::repair_local_watch_suspensions(&store)?;
        let removals =
            fleet_guard::unsent::Journal::restore(&store, shared_removal_journal, shared_removals)?;
        store.watch_committed_changes()?;
        Ok(Self {
            inner: store,
            fleet_mark: fleet_guard::MarkFile::beside(grant_journal.as_deref(), removals),
            fleet_recheck: tokio::sync::Notify::new(),
            grant_journal,
            plugin_recovery: Default::default(),
            outbox_ready: tokio::sync::Notify::new(),
            hub_events_ready: tokio::sync::Notify::new(),
            hub_delivered_up_to_ms: Default::default(),
            usage_outbox: Default::default(),
            github_bot_binding_changed: Default::default(),
            github_vault_view: Default::default(),
            github_move_dispatches: Default::default(),
            orphan_sweep_after: Default::default(),
            ci_runs: Default::default(),
            manifest_cache: Default::default(),
        })
    }

    /// Apply the schema to an already-open sqlite connection. This is useful for
    /// deterministic migration tests and keeps the migration list inspectable.
    #[cfg(any(test, feature = "test-support"))]
    pub fn apply_migrations(conn: &rusqlite::Connection) -> rusqlite::Result<()> {
        for migration in MIGRATIONS {
            conn.execute_batch(migration.statements)?;
        }
        Ok(())
    }
}

fn jcs_store_hash(value: &Value) -> Result<String, StoreError> {
    crate::jcs::jcs_sha256(value).map_err(|error| StoreError::Backend(error.to_string()))
}

fn restored_key_on_conn(conn: &Connection, credential_id: &str) -> rusqlite::Result<bool> {
    conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM restored_keys WHERE credential_id=?1)",
        [credential_id],
        |row| row.get(0),
    )
}

fn jcs_sqlite_hash(value: &Value) -> rusqlite::Result<String> {
    crate::jcs::jcs_sha256(value)
        .map_err(|error| rusqlite::Error::ToSqlConversionFailure(Box::new(error)))
}

fn parse_json_column<T: serde::de::DeserializeOwned>(value: &str) -> rusqlite::Result<T> {
    serde_json::from_str(value).map_err(|error| {
        rusqlite::Error::FromSqlConversionFailure(0, rusqlite::types::Type::Text, Box::new(error))
    })
}

fn parse_string_list(value: &str) -> rusqlite::Result<Vec<String>> {
    parse_json_column(value)
}

fn grant_journal_path(descriptor: &StorageDescriptor) -> Option<PathBuf> {
    match &descriptor.backend {
        StorageBackend::Sqlite { path } if path != ":memory:" => {
            let database = PathBuf::from(path);
            let parent = database
                .parent()
                .unwrap_or_else(|| std::path::Path::new("."));
            Some(parent.join(crate::grant_journal::NAME))
        }
        _ => None,
    }
}

/// Generate an unguessable ID for a ticket, grant, approval, reservation, or
/// other row whose ID can confer authority or must remain unpredictable.
///
/// Panic if the operating system cannot supply random bytes. Never substitute
/// the clock, process ID, or a counter: someone who knows roughly when creation
/// occurred could guess such an ID and gain the authority it represents.
pub(crate) fn new_id(prefix: &str) -> String {
    new_id_from(prefix, |bytes| {
        getrandom::fill(bytes).map_err(|error| std::io::Error::other(error.to_string()))
    })
}

/// Generate an ID like [`new_id`] using `fill` to supply all 12 random bytes.
/// Inject the filler so tests can simulate a random-source failure and check
/// that ID creation panics rather than substituting predictable bytes.
fn new_id_from(prefix: &str, fill: impl FnOnce(&mut [u8]) -> std::io::Result<()>) -> String {
    let mut bytes = [0_u8; 12];
    if let Err(error) = fill(&mut bytes) {
        panic!("the system random source could not be read ({error}); refusing to mint a guessable {prefix} id");
    }
    format!("{prefix}_{}", hex::encode(bytes))
}

pub fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_millis().min(i64::MAX as u128) as i64)
        // A clock before 1970 is hardware- or configuration-level failure.
        // The previous arm substituted epoch ZERO, which travels into every
        // authority comparison treating expired authority as live: with now = 0,
        // an expired grant reads live (0 < expires_at) and an approval window never lapses.
        // A module that cannot read its clock cannot enforce time-bounded
        // authority; refusing to run is the honest failure. The supervisor stops
        // restarting a module that keeps failing and reports it to the operator.
        .expect(
            "system clock reads before the Unix epoch; refusing to serve time-bounded authority",
        )
}

#[cfg(test)]
#[path = "store/store_contract_tests.rs"]
mod store_contract_tests;

#[path = "store/email_rules.rs"]
pub mod email_rules;
#[cfg(test)]
#[path = "store/storage_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "store/wrong_clock_tests.rs"]
mod wrong_clock_tests;
