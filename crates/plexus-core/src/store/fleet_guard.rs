//! Permissions that a person signed for several computers, as this computer keeps them.
//!
//! The document in `fleet_guard` is what counts. Each step reads it, lets
//! `cortexkit-fleet-guard` decide, and saves the new document together with the grants
//! worked out from it, in one transaction. Only then is the mark file written, and only after
//! that may the caller answer. Everything that can change the document takes the same lock,
//! also a person's removals, so that the mark file never falls behind a step that others
//! have already seen.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use cortexkit_fleet_guard::cingulate_grant::{valid_row_key, Holder};
use cortexkit_fleet_guard::cortexkit_fleet_records::{fingerprint, Record};
use cortexkit_fleet_guard::{
    Answer, AnswerState, Cancel, CarrierBook, Env, Guard, InEffect, InventoryPage, Mark, Page,
    PageLimit, RecordToSign, Refusal, Rules, Scope, State, Step, Tap, MARK_FILE,
};

use super::catalog_plugins::{
    described_plugins_on_conn, follow_records_on_conn, package_for_row_on_conn,
    record_agents_on_conn, Followed, PluginPairChange, Wanted, WantedPairs,
};
use super::fleet_allows;
use super::fleet_denies::{restored_on_conn, Decided};
use super::*;
use crate::email::SignIn;
use crate::fleet_guard::{is_access, AnyRow, PluginRules};
use crate::permissions::DurableRevokeOutcome;

#[path = "fleet_guard/allows.rs"]
mod allows;
#[path = "fleet_guard/catching_up.rs"]
pub(crate) mod catching_up;
#[path = "fleet_guard/from_page.rs"]
mod from_page;
pub use from_page::{PageAllow, PageAllowRefused, PageAllowTaken};
#[path = "fleet_guard/signed.rs"]
mod signed;
pub(super) use signed::is_overtaken_on_conn;
pub(crate) use signed::SignedChoice;
pub use signed::{GrantRefused, InstallAnswer, SignedAnswer};
#[path = "fleet_guard/keeping.rs"]
mod keeping;
pub(super) use keeping::{missing_on_conn, wait_for_records_on_conn};
pub use keeping::{KeepAnswer, KeepCard, KeepDraft, KeepItem, KeepList};
#[path = "fleet_guard/moving.rs"]
pub(super) mod moving;
pub(super) use moving::count_new_local_tools;
#[path = "fleet_guard/sharing.rs"]
pub(super) mod sharing;
pub use sharing::PlaceForDenies;
pub(super) use sharing::SharedRows;
#[path = "fleet_guard/unsent.rs"]
pub(in crate::storage) mod unsent;

/// The most grants that one removal record can name.
const MAX_CANCELS: usize = 64;

/// Who removes a permission on all computers: the Permissions page, which Approvals serves.
const PERMISSIONS_PAGE: AuditActor<'static> = AuditActor {
    kind: "cingulate",
    principal: "reserved:cingulate",
};

/// The file beside the store that tells a restored store from the one that was here last.
///
/// It holds a value that changes with every removal. A `store.db` from a backup is older than
/// the file, so the two differ then, and what the records allow pauses until this computer
/// has heard of all removals again.
#[derive(Default)]
pub(super) struct MarkFile {
    path: Option<PathBuf>,
    /// One step at a time, from reading the document to writing the file.
    steps: Mutex<Steps>,
}

/// A Fonso's grant (aliased `g`) can authorize a call before the first book only if it is local.
/// The carrier grant gives no Fonso access by itself; a local Fonso grant can still use it.
/// Lists and revocations read the real rows without this predicate.
pub(super) const GRANT_COUNTS_FOR_CALL: &str = "(g.agent_id IS NULL OR NOT EXISTS (
    SELECT 1 FROM plugin_grant_sources s, fleet_guard b
    WHERE s.grant_id=g.grant_id AND s.source_kind='fleet_record' AND b.awaits_book=1
))";

pub(crate) fn awaits_book_on_conn(conn: &Connection) -> rusqlite::Result<bool> {
    conn.query_row(
        "SELECT EXISTS (SELECT 1 FROM fleet_guard WHERE awaits_book=1)",
        [],
        |row| row.get(0),
    )
}

#[derive(Default)]
struct Steps {
    /// Until the first step has compared the file with the document, the file must stay as it
    /// is: a new one would hide that the store is older.
    compared: bool,
    written: Option<Mark>,
    removals: unsent::Journal,
}

impl MarkFile {
    pub(super) fn beside(journal: Option<&Path>, removals: unsent::Journal) -> Self {
        Self {
            path: journal.map(|journal| journal.with_file_name(MARK_FILE)),
            steps: Mutex::new(Steps {
                removals,
                ..Steps::default()
            }),
        }
    }

    /// A missing or damaged file counts the same: nothing is known about the last step.
    fn read(&self) -> Option<Mark> {
        Mark::parse(&std::fs::read_to_string(self.path.as_ref()?).ok()?)
    }

    fn write(&self, mark: &Mark) -> std::io::Result<()> {
        use std::io::Write as _;

        let Some(path) = &self.path else {
            return Ok(());
        };
        let temporary = path.with_extension("mark.tmp");
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options.open(&temporary)?;
        file.write_all(mark.as_str().as_bytes())?;
        // Before the file gets its name, so that no backup can catch it without the mark.
        #[cfg(target_os = "macos")]
        leave_out_of_time_machine(&file)?;
        file.sync_all()?;
        drop(file);
        std::fs::rename(&temporary, path)?;
        // Persists the new name as well.
        crate::grant_journal::ensure(path)
    }
}

/// Time Machine leaves out what carries this attribute. If it saved the file, a restore would
/// bring back the file and the old store together, and the two would match.
#[cfg(target_os = "macos")]
fn leave_out_of_time_machine(file: &std::fs::File) -> std::io::Result<()> {
    // The string "com.apple.backupd" as a binary property list, as `tmutil addexclusion`
    // writes it.
    const VALUE: &[u8] = b"bplist00\x5f\x10\x11com.apple.backupd\
        \x08\0\0\0\0\0\0\x01\x01\0\0\0\0\0\0\0\x01\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\x1c";
    rustix::fs::fsetxattr(
        file,
        "com.apple.metadata:com_apple_backup_excludeItem",
        VALUE,
        rustix::fs::XattrFlags::empty(),
    )
    .map_err(Into::into)
}

/// What a caller knows about this moment.
#[derive(Clone, Copy)]
pub struct FleetMoment<'a> {
    /// The trusted keys and the group, as Connected Devices named them last. With `None` there
    /// are no keys, and the group that the store knows stays.
    pub book: Option<&'a CarrierBook>,
    /// Whether a tap of the person is enough on this computer. It's asked anew for each step
    /// and before the step's transaction, so that no permission counts by an older answer.
    pub tap: Tap,
    /// The accounts that the vault knows now. They're needed only when this computer moves from
    /// one group directly to another; see `keep_after_move_on_conn`.
    pub sign_ins: &'a [SignIn],
    pub now_ms: i64,
}

/// What Connected Devices and the vault could answer for a possible move.
#[derive(Clone, Copy, Default)]
pub struct FleetMove<'a> {
    pub account_move_asked: bool,
    /// `None` means the vault didn't answer, unlike an empty list of accounts.
    pub sign_ins: Option<&'a [SignIn]>,
}

impl FleetMoment<'_> {
    /// For everything that only reads the records or takes a permission away. Without keys and
    /// without the person's setting nothing new can start to count.
    pub fn at(now_ms: i64) -> Self {
        Self {
            book: None,
            tap: Tap::Unknown,
            sign_ins: &[],
            now_ms,
        }
    }
}

pub enum FleetCall<'a> {
    /// The first one after a start. `machine_id` is the id that the daemon gave this computer.
    Opened {
        machine_id: Option<&'a str>,
    },
    Deliver {
        container: &'a [u8],
    },
    CaughtUp {
        through: u64,
        fleet_id: Option<&'a str>,
    },
    /// Something around the records changed: plugins, retired Fonsos, keys, or time.
    Recheck,
    /// Connected Devices sent the key book of this moment, which also names this computer.
    KeyBook {
        machine_id: Option<&'a str>,
    },
    /// Connected Devices has taken an answer over.
    Answered {
        answer: &'a Answer,
    },
    /// Connected Devices has taken a record of this computer over for signing.
    Signed {
        record_id: &'a str,
    },
}

/// What a step leaves to do once it's saved.
#[derive(Debug, Default)]
pub struct FleetStep {
    /// The answers that Connected Devices should hear.
    pub answers: Vec<Answer>,
    pub pair_changes: Vec<PluginPairChange>,
    /// When a recheck is due because of time alone.
    pub next_change_ms: Option<i64>,
    /// What the records allow is paused until this computer has caught up with its group.
    pub paused: bool,
    /// Something waits until all records of the group have been delivered again: the pause, or a
    /// permission on the list of "Keep these permissions?" that a store from a backup lacks.
    pub needs_records: bool,
    /// Connected Devices has to deliver all records again: this store may be older than what
    /// it believes to have delivered, or the group is another one.
    pub all_records_wanted: bool,
    pub fleet_changed: bool,
    pub in_fleet: bool,
    /// Calls cannot use the materialized rows until the first key book is saved.
    pub awaits_book: bool,
    pub hold: Option<String>,
    /// Some permission was given with a tap and waits only because of the person's setting: it
    /// asks for more, or nobody could read it.
    pub waits_for_setting: bool,
}

/// Names a removal record, for the confirmation to the Permissions page.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct FleetRevokeRef {
    pub id: String,
    pub digest: String,
}

/// A shared permission behind a row of the Permissions page.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct FleetRow {
    pub grant_id: String,
    pub record_digest: String,
    pub row_key: String,
    pub computers: Vec<String>,
}

struct Document {
    state: State,
    fleet_id: Option<String>,
    machine_id: Option<String>,
    awaits_book: bool,
    hold: Option<String>,
    /// Whether the step that uses this document changed `fleet_id`.
    group_changed: bool,
    carried_denies: Vec<super::fleet_denies::StoredRow>,
}

fn backend(error: impl std::fmt::Display) -> rusqlite::Error {
    rusqlite::Error::ToSqlConversionFailure(error.to_string().into())
}

/// The document itself can't be read: written by a later version, or damaged. Trying again
/// doesn't help, unlike after a failure of the database.
fn is_unreadable(error: &rusqlite::Error) -> bool {
    matches!(error, rusqlite::Error::ToSqlConversionFailure(_))
}

fn random(bytes: &mut [u8]) {
    // Someone who can guess an id could make a record under it first.
    getrandom::fill(bytes).expect("the system random source can't be read");
}

impl Document {
    fn read(conn: &Connection) -> rusqlite::Result<Self> {
        let row = conn
            .query_row(
                "SELECT state_json, fleet_id, machine_id, awaits_book, hold FROM fleet_guard",
                [],
                |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get(1)?,
                        row.get(2)?,
                        row.get(3)?,
                        row.get(4)?,
                    ))
                },
            )
            .optional()?;
        let Some((state, fleet_id, machine_id, awaits_book, hold)) = row else {
            return Ok(Self {
                state: State::default(),
                fleet_id: None,
                machine_id: None,
                awaits_book: false,
                hold: None,
                group_changed: false,
                carried_denies: Vec::new(),
            });
        };
        Ok(Self {
            state: serde_json::from_str(&state).map_err(backend)?,
            fleet_id,
            machine_id,
            awaits_book,
            hold,
            group_changed: false,
            carried_denies: Vec::new(),
        })
    }

    fn save(&self, conn: &Connection) -> rusqlite::Result<()> {
        conn.execute(
            "INSERT INTO fleet_guard (only_row, state_json, fleet_id, machine_id, awaits_book, hold)
             VALUES (1, ?1, ?2, ?3, ?4, ?5)
             ON CONFLICT(only_row) DO UPDATE SET state_json=excluded.state_json,
                 fleet_id=excluded.fleet_id, machine_id=excluded.machine_id,
                 awaits_book=excluded.awaits_book, hold=excluded.hold",
            (
                serde_json::to_string(&self.state).map_err(backend)?,
                &self.fleet_id,
                &self.machine_id,
                self.awaits_book,
                &self.hold,
            ),
        )?;
        Ok(())
    }

    fn env<'a>(&'a self, moment: FleetMoment<'a>) -> Env<'a> {
        // No record names a computer without an id, so nothing counts then.
        let machine_id = self.machine_id.as_deref().unwrap_or_default();
        let now_ms = u64::try_from(moment.now_ms).unwrap_or_default();
        let mut env = match moment.book {
            Some(book) => book.env(machine_id, now_ms),
            None => Env::new(self.fleet_id.as_deref(), machine_id, None, now_ms),
        };
        // Keep the materialized grants and rules until the carrier answers. Call reads check
        // the saved flag without revoking access, withdrawing cards, or changing grant ids.
        env.awaits_first_book = false;
        if moment.book.is_none_or(CarrierBook::awaits_first_book) && env.hold.is_none() {
            env.hold = self.hold.as_deref();
        }
        env.tap = moment.tap;
        env
    }

    /// The permissions that wait only because of the person's setting, whatever it says now.
    ///
    /// The library gives the reason `needs_check` only to one whose signature is good and that
    /// a tap can give at all. So the person may see these and confirm one.
    fn waiting_for_setting<R: Rules>(
        &self,
        guard: &Guard<R>,
        moment: FleetMoment<'_>,
    ) -> BTreeSet<String> {
        let moment = FleetMoment {
            tap: Tap::NeedsCheck,
            ..moment
        };
        guard
            .waiting(&self.state, &self.env(moment))
            .into_iter()
            .filter(|waiting| waiting.proven && waiting.reason == "needs_check")
            .map(|waiting| waiting.id)
            .collect()
    }

    /// The rows that those permissions would give here if they counted. They give nothing now,
    /// so no check of a call may read them.
    fn waiting_rows(&self, guard: &Guard<PluginRules>, moment: FleetMoment<'_>) -> InEffect {
        let waiting = self.waiting_for_setting(guard, moment);
        if waiting.is_empty() {
            return InEffect::default();
        }
        let moment = FleetMoment {
            tap: Tap::Allowed,
            ..moment
        };
        let mut in_effect = guard
            .recheck(&self.state, &self.env(moment))
            .in_effect
            .unwrap_or_default();
        for row in &mut in_effect.rows {
            row.grants.retain(|grant| waiting.contains(&grant.id));
        }
        in_effect.rows.retain(|row| !row.grants.is_empty());
        in_effect
    }

    fn proven_container(&self, record_id: &str, now: i64) -> Option<Vec<u8>> {
        let env = self.env(FleetMoment::at(now));
        Guard::new(AnyRow)
            .record(&self.state, record_id, &env)
            .filter(|record| record.proven)
            .map(|record| record.container)
    }

    /// Which of these "Don't allow" the state knows, in force or lifted.
    fn knows(&self, mut denies: BTreeSet<String>, moment: FleetMoment<'_>) -> BTreeSet<String> {
        let mut known = BTreeSet::new();
        if denies.is_empty() {
            return known;
        }
        let env = self.env(moment);
        let guard = Guard::new(AnyRow);
        denies.retain(|id| {
            let proven = guard
                .record(&self.state, id, &env)
                .is_some_and(|record| record.proven);
            if proven {
                known.insert(id.clone());
            }
            !proven
        });
        if denies.is_empty() {
            return known;
        }
        // A lift can come before what it lifts. Its signature was checked when its answer is
        // `applied`, or says `deny_unknown` as the reason to wait. Any other answer says nothing
        // about the signature, so the lift could be anybody's.
        let checked: BTreeSet<String> = guard
            .opened(&self.state, None, &env, &mut random)
            .answers
            .into_iter()
            .filter(|answer| {
                answer.state == AnswerState::Applied
                    || answer.reason.as_deref() == Some("deny_unknown")
            })
            .map(|answer| answer.record_id)
            .collect();
        let all = PageLimit {
            containers: usize::MAX,
            bytes: usize::MAX,
        };
        let held = guard.records_held(&self.state, None, all, &env);
        for container in held.into_iter().flat_map(|page| page.containers) {
            let lift = serde_json::from_slice::<serde_json::Value>(&container)
                .ok()
                .and_then(|container| crate::jcs::canonicalize(&container["record"]).ok())
                .and_then(|record| Record::decode(&record).ok());
            if let Some(Record::DenyLift(lift)) = lift {
                if checked.contains(&lift.id) {
                    let ids = lift.lifts.into_iter().map(|lifted| lifted.deny_id);
                    known.extend(ids.filter(|id| denies.contains(id)));
                }
            }
        }
        known
    }

    fn in_effect(&self, rules: impl Rules, moment: FleetMoment<'_>) -> InEffect {
        Guard::new(rules)
            .recheck(&self.state, &self.env(moment))
            .in_effect
            .unwrap_or_default()
    }

    /// Every grant that gives these Fonsos something of this plugin on any computer, with the
    /// key of its row. That includes grants that count only elsewhere, and paused ones.
    fn grants_of(
        &self,
        conn: &Connection,
        agent_ids: &BTreeSet<String>,
        package: &str,
        moment: FleetMoment<'_>,
    ) -> rusqlite::Result<BTreeSet<(String, String)>> {
        let mut rows = Vec::new();
        // One that was given with a tap can wait here and count on another computer.
        for tap in [moment.tap, Tap::Allowed] {
            let moment = FleetMoment { tap, ..moment };
            let rules = PluginRules::new(described_plugins_on_conn(conn)?);
            // A grant that doesn't count here can replace one that does, so neither of the two
            // answers holds all of them.
            rows.extend(self.in_effect(rules, moment).rows);
            rows.extend(self.in_effect(AnyRow, moment).rows);
        }
        Ok(rows
            .into_iter()
            .filter(|row| {
                matches!(&row.holder, Holder::Agent { agent_id, .. } if agent_ids.contains(agent_id))
                    && row.subject.id == package
                    && row.resource.is_none()
                    // An "Always allow" stays, as one of this computer does: it counts again
                    // when the Fonso gets the plugin back.
                    && is_access(&row.actions)
            })
            .flat_map(|row| {
                let row_key = row.row_key;
                row.grants
                    .into_iter()
                    .map(move |grant| (grant.id, row_key.clone()))
            })
            .collect())
    }

    /// Take a plugin away from these Fonsos in the document. The caller saves it and works out
    /// the grants. `None` when no record gives them anything.
    fn remove(
        &mut self,
        conn: &Connection,
        guard: &Guard<PluginRules>,
        agent_ids: &BTreeSet<String>,
        package: &str,
        reach: Scope,
        moment: FleetMoment<'_>,
    ) -> rusqlite::Result<Option<Step<String>>> {
        let named: Vec<_> = self
            .grants_of(conn, agent_ids, package, moment)?
            .into_iter()
            .collect();
        let mut last = None;
        for cancels in named.chunks(MAX_CANCELS) {
            let cancels = cancels
                .iter()
                .map(|(grant_id, row_key)| cancel(grant_id, row_key))
                .collect();
            let step = guard
                .remove(&self.state, cancels, reach, &self.env(moment), &mut random)
                .map_err(backend)?;
            if let Some(state) = &step.state {
                self.state = state.clone();
            }
            last = Some(step);
        }
        Ok(last)
    }

    /// What an applied step leaves to do. The caller knows whether the group changed.
    fn stepped(
        &self,
        conn: &Connection,
        guard: &Guard<PluginRules>,
        (answers, followed): (Vec<Answer>, Followed),
        moment: FleetMoment<'_>,
    ) -> rusqlite::Result<FleetStep> {
        let env = self.env(moment);
        let paused = guard.paused(&self.state, &env);
        let list_waits = match &self.fleet_id {
            Some(fleet_id) => keeping::waits_for_records_on_conn(conn, fleet_id)?,
            None => false,
        };
        Ok(FleetStep {
            next_change_ms: guard
                .next_expiry(&self.state, &env)
                .and_then(|at| i64::try_from(at).ok()),
            paused,
            needs_records: paused || list_waits || self.hold.is_some(),
            in_fleet: self.fleet_id.is_some(),
            awaits_book: self.awaits_book,
            hold: self.hold.clone(),
            waits_for_setting: !self.waiting_for_setting(guard, moment).is_empty(),
            answers,
            pair_changes: followed.pair_changes,
            ..FleetStep::default()
        })
    }

    /// Whether another grant took this one's place. It's asked for what each record would be
    /// answered with, because the guard tells that only about records it still has to report.
    fn is_replaced(&self, rules: PluginRules, grant_id: &str, moment: FleetMoment<'_>) -> bool {
        Guard::new(rules)
            .opened(&self.state, None, &self.env(moment), &mut random)
            .answers
            .iter()
            .any(|answer| answer.record_id == grant_id && answer.state == AnswerState::Superseded)
    }
}

/// One Fonso and one plugin that the records allow, and by which grants.
struct AllowedPair {
    agent_id: String,
    package: String,
    row_key: String,
    grants: Vec<(String, String)>,
    paused: bool,
}

impl AllowedPair {
    /// Of several records, the one with the smallest id is named.
    fn fleet_row(&self, rules: &PluginRules) -> Option<FleetRow> {
        let (grant_id, record_digest) = self.grants.first()?.clone();
        let computers = rules.seen(&grant_id)?.computers;
        Some(FleetRow {
            grant_id,
            record_digest,
            row_key: self.row_key.clone(),
            computers,
        })
    }

    /// When the person signed the newest of the grants.
    fn granted_at_ms(&self, rules: &PluginRules) -> i64 {
        self.grants
            .iter()
            .filter_map(|(id, _)| rules.seen(id))
            .map(|grant| i64::try_from(grant.issued_at_ms).unwrap_or(i64::MAX))
            .max()
            .unwrap_or_default()
    }
}

/// The pairs of the rows that count here now.
///
/// A record can hold rows of several plugins, and those of a plugin that isn't installed as
/// they describe it are in effect all the same: the guard can't tell. They're left out here,
/// and count once their plugin fits.
///
/// A person can take away a single action on another computer, but a plugin has no smaller
/// unit of access here, so all of its actions are needed.
fn allowed_pairs(in_effect: InEffect, rules: &PluginRules) -> Vec<AllowedPair> {
    let mut pairs = BTreeMap::<(String, String), (AllowedPair, BTreeSet<String>)>::new();
    for row in in_effect.rows {
        // An "Always allow" gives no access, and removing the access must not name its grant.
        if !is_access(&row.actions) {
            continue;
        }
        let Holder::Agent { agent_id, .. } = row.holder else {
            continue;
        };
        let grants: Vec<_> = row
            .grants
            .into_iter()
            .filter(|grant| rules.counts_here(&grant.id, &row.row_key))
            .map(|grant| (grant.id, grant.digest))
            .collect();
        if grants.is_empty() {
            continue;
        }
        let (pair, actions) = pairs
            .entry((row.subject.id.clone(), agent_id.clone()))
            .or_insert_with(|| {
                (
                    AllowedPair {
                        agent_id,
                        package: row.subject.id,
                        row_key: row.row_key,
                        grants: Vec::new(),
                        paused: row.paused,
                    },
                    BTreeSet::new(),
                )
            });
        actions.extend(row.actions.into_iter().map(|action| action.id));
        pair.grants.extend(grants);
    }
    pairs
        .into_values()
        .filter(|(pair, actions)| {
            rules
                .installed
                .get(&pair.package)
                .is_some_and(|plugin| plugin.action_ids().iter().all(|id| actions.contains(*id)))
        })
        .map(|(mut pair, _)| {
            pair.grants.sort();
            pair.grants.dedup();
            pair
        })
        .collect()
}

impl PlexusStore {
    /// Wakes the task that rechecks the records, after a plugin or a Fonso changed.
    pub fn wake_fleet_recheck(&self) {
        self.fleet_recheck.notify_one();
    }

    pub async fn fleet_recheck_due(&self) {
        self.fleet_recheck.notified().await;
    }

    /// Run one write that can change the document, and write the mark file after it.
    pub(crate) fn fleet_write<T>(
        &self,
        work: impl FnOnce(&Connection) -> rusqlite::Result<T>,
    ) -> Result<T, StoreError> {
        let mut steps = self.fleet_mark.steps.lock().expect("fleet guard lock");
        self.fleet_write_locked(&mut steps, false, |conn, _, _| work(conn))
    }

    /// The same for a write that installs plugins, which the connections overview shows.
    pub(super) fn fleet_install_write<T>(
        &self,
        work: impl FnOnce(&Connection) -> rusqlite::Result<T>,
    ) -> Result<T, StoreError> {
        let mut steps = self.fleet_mark.steps.lock().expect("fleet guard lock");
        self.fleet_write_locked(&mut steps, true, |conn, _, _| work(conn))
    }

    fn fleet_write_locked<T>(
        &self,
        steps: &mut Steps,
        changes_overview: bool,
        work: impl FnOnce(&Connection, &unsent::Waiting, &mut BTreeSet<String>) -> rusqlite::Result<T>,
    ) -> Result<T, StoreError> {
        let (value, mark, removals) = self.plugin_write(changes_overview, |conn| {
            let mut ended = BTreeSet::new();
            let value = work(conn, steps.removals.waiting(), &mut ended)?;
            // A document that can't be read hasn't been changed either.
            let Ok(document) = Document::read(conn) else {
                return Ok((value, None, None));
            };
            // Some removals are made while finishing a different step. Look at the final
            // document, and sync its journal before the transaction can commit.
            let removals = steps.removals.follow(&document, &ended)?;
            Ok((value, document.state.mark(), removals))
        })?;
        steps.removals.committed(removals);
        if let Some(mark) =
            mark.filter(|mark| steps.compared && steps.written.as_ref() != Some(mark))
        {
            match self.fleet_mark.write(&mark) {
                Ok(()) => steps.written = Some(mark),
                // The next start then finds an older mark and pauses. That's the safe side.
                Err(error) => tracing::warn!(
                    target: "governance",
                    %error,
                    "the mark of shared permissions could not be written"
                ),
            }
        }
        Ok(value)
    }

    /// Run one step of the guard. An inner refusal changed nothing.
    pub fn fleet_step(
        &self,
        call: FleetCall<'_>,
        moment: FleetMoment<'_>,
    ) -> Result<Result<FleetStep, Refusal>, StoreError> {
        self.fleet_step_with_denies(call, moment, None)
    }

    /// The same, and share the "Don't allow" of this computer when the step names the group or
    /// says that this computer has caught up with it. `place` is `None` while none can be
    /// shared.
    pub fn fleet_step_with_denies(
        &self,
        call: FleetCall<'_>,
        moment: FleetMoment<'_>,
        place: Option<PlaceForDenies>,
    ) -> Result<Result<FleetStep, Refusal>, StoreError> {
        self.fleet_step_with_move(
            call,
            moment,
            place,
            FleetMove {
                sign_ins: Some(moment.sign_ins),
                ..FleetMove::default()
            },
        )
    }

    pub fn fleet_step_with_move(
        &self,
        call: FleetCall<'_>,
        moment: FleetMoment<'_>,
        place: Option<PlaceForDenies>,
        moving: FleetMove<'_>,
    ) -> Result<Result<FleetStep, Refusal>, StoreError> {
        let mut steps = self.fleet_mark.steps.lock().expect("fleet guard lock");
        let mark = match call {
            FleetCall::Opened { .. } => {
                let mark = self.fleet_mark.read();
                steps.compared = true;
                mark
            }
            _ => None,
        };
        self.fleet_write_locked(&mut steps, false, |conn, waiting, ended| {
            let mut document = match Document::read(conn) {
                Ok(document) => document,
                Err(error) if matches!(call, FleetCall::Opened { .. }) && is_unreadable(&error) => {
                    // What it allows can't be checked any more, so it ends here. The document
                    // stays for whoever can read it, and what it forbade stays in force.
                    tracing::error!(
                        target: "governance",
                        %error,
                        "shared permissions can't be read; access that came from them is off"
                    );
                    let ended =
                        follow_records_on_conn(self, conn, &WantedPairs::new(), moment.now_ms)?;
                    fleet_allows::end_on_conn(conn)?;
                    return Ok(Ok(FleetStep {
                        pair_changes: ended.pair_changes,
                        ..FleetStep::default()
                    }));
                }
                Err(error) => return Err(error),
            };
            let known = (document.fleet_id.clone(), document.machine_id.clone());
            if let FleetCall::Opened {
                machine_id: Some(id),
            }
            | FleetCall::KeyBook {
                machine_id: Some(id),
            } = &call
            {
                document.machine_id = Some((*id).to_owned());
            }
            // Every step that works out what counts takes the group over, not only the one for
            // the key book: that one can fail to be saved. The other two change no permission,
            // so they must not hide from the next step that the group is another one.
            let works_out = !matches!(call, FleetCall::Answered { .. } | FleetCall::Signed { .. });
            let awaited = document.awaits_book;
            let held = document.hold.clone();
            if matches!(call, FleetCall::Opened { .. }) {
                document.awaits_book = document.fleet_id.is_some();
            }
            if let Some(book) = moment.book.filter(|_| works_out) {
                document.fleet_id = book.fleet_id().map(str::to_owned);
                if !book.awaits_first_book() {
                    document.awaits_book = false;
                }
                // A partial book can announce a hold, but its silence cannot end one.
                if !book.awaits_first_book() || book.hold().is_some() {
                    document.hold = book.hold().map(str::to_owned);
                }
            }
            let fleet_changed = known.0 != document.fleet_id;
            let delivered = match &call {
                FleetCall::Deliver { container } => keeping::grant_in(container),
                _ => None,
            };
            // The same comparison with which the guard pauses.
            let restored = matches!(call, FleetCall::Opened { .. })
                && (mark.is_none() || document.state.mark() != mark);
            if restored {
                moving::forget_allows(conn)?;
                let missing = missing_on_conn(conn, moment.now_ms)?;
                wait_for_records_on_conn(conn, &missing)?;
            }
            // What the list of another group says is compared only after the permissions of the
            // old group have ended or stayed here.
            if works_out && !fleet_changed {
                self.settle_keep_on_conn(conn, &mut document, delivered.as_deref(), moment)?;
            }
            let guard = Guard::new(PluginRules::new(described_plugins_on_conn(conn)?));
            let departure = if let (Some(from), None) = (&known.0, &document.fleet_id) {
                let mut old = Env::new(
                    Some(from),
                    known.1.as_deref().unwrap_or_default(),
                    None,
                    u64::try_from(moment.now_ms).unwrap_or_default(),
                );
                old.hold = held.as_deref();
                old.tap = moment.tap;
                Some(moving::leaving_on_conn(
                    conn,
                    &guard,
                    &document.state,
                    old,
                    awaited,
                    moment.now_ms,
                )?)
            } else {
                None
            };
            let opened = matches!(call, FleetCall::Opened { .. });
            let mut replayed_ends = BTreeSet::new();
            let mut save_replay = false;
            if works_out && !opened {
                if let Some(replayed) =
                    waiting.replay(&document, &guard, moment, &mut replayed_ends)?
                {
                    if let Some(state) = replayed.state {
                        document.state = state;
                        save_replay = true;
                    }
                }
            }
            let env = document.env(moment);
            let mut step = match &call {
                FleetCall::Opened { .. } => {
                    guard.opened(&document.state, mark.as_ref(), &env, &mut random)
                }
                FleetCall::Deliver { container } => {
                    match guard.record_deliver(&document.state, container, &env) {
                        Ok(step) => step,
                        Err(refusal) => return Ok(Err(refusal)),
                    }
                }
                FleetCall::CaughtUp { through, fleet_id } => {
                    // Nobody has asked for the records of a group that this very step finds out
                    // about. So this can't be the answer, and the group stays paused.
                    let fleet_id = fleet_id.filter(|_| known.0 == document.fleet_id);
                    match guard.records_caught_up(&document.state, *through, fleet_id, &env) {
                        Ok(step) => step,
                        Err(refusal) => return Ok(Err(refusal)),
                    }
                }
                FleetCall::Recheck | FleetCall::KeyBook { .. } => {
                    guard.recheck(&document.state, &env)
                }
                FleetCall::Answered { answer } => guard.answered(&document.state, answer),
                FleetCall::Signed { record_id } => guard.signed(&document.state, record_id),
            };
            if opened {
                // Compare the mark before replay changes it, but only save what counts after
                // both steps. Unlike delivery, opening has no incoming record to answer.
                if let Some(state) = step.state.take() {
                    document.state = state;
                    save_replay = true;
                }
                if let Some(replayed) =
                    waiting.replay(&document, &guard, moment, &mut replayed_ends)?
                {
                    step.state = replayed.state;
                    step.in_effect = replayed.in_effect;
                    step.answers = replayed.answers;
                }
            }
            ended.extend(replayed_ends);
            let identity_changed = fleet_changed || known.1 != document.machine_id;
            document.group_changed = fleet_changed;
            let mut note = moving::Note::default();
            let mut pending = Vec::new();
            if let Some(to) = document.fleet_id.as_deref().filter(|_| fleet_changed) {
                if known.0.is_some() {
                    document.carried_denies = super::fleet_denies::foreign_on_conn(conn)?;
                    pending = self.keep_direct_on_conn(
                        conn,
                        guard.rules(),
                        moment.now_ms,
                        moving.sign_ins,
                    )?;
                } else {
                    note = moving::Note::joining_on_conn(
                        conn,
                        guard.rules(),
                        to,
                        moving.account_move_asked,
                    )?;
                    document.carried_denies = std::mem::take(&mut note.denies);
                }
            }
            let metadata_changed =
                identity_changed || awaited != document.awaits_book || held != document.hold;
            let mut carried_access = Vec::new();
            if fleet_changed {
                // Changing the group clears the note, even in an older binary. Save its
                // replacement before following the step, which can write the journals.
                if let Some(state) = step.state.take() {
                    document.state = state;
                }
                document.save(conn)?;
                if let (Some(from), Some(departure)) = (&known.0, departure) {
                    departure.save(conn, from)?;
                }
                if let Some(to) = document.fleet_id.as_deref() {
                    moving::defer_email_on_conn(conn, to, pending)?;
                    carried_access =
                        note.keep_on_conn(self, conn, to, moment.now_ms, moving.sign_ins)?;
                }
            }
            let mut applied = self.apply_step_on_conn(
                conn,
                &mut document,
                guard.rules(),
                step,
                !fleet_changed && (metadata_changed || save_replay),
                moment,
            )?;
            if !fleet_changed && works_out {
                if let (Some(to), Some(sign_ins)) = (&document.fleet_id, moving.sign_ins) {
                    moving::retry_email_on_conn(conn, guard.rules(), to, moment.now_ms, sign_ins)?;
                }
            }
            applied.1.pair_changes.extend(carried_access);
            if let (Some(mut place), FleetCall::KeyBook { .. } | FleetCall::CaughtUp { .. }) =
                (place, &call)
            {
                self.share_denies_on_conn(conn, &mut document, &mut place)?;
            }
            if let (
                Some(fleet_id),
                FleetCall::CaughtUp {
                    fleet_id: named, ..
                },
            ) = (&document.fleet_id, &call)
            {
                if !fleet_changed && document.hold.is_none() && *named == Some(fleet_id) {
                    keeping::has_all_records_on_conn(conn, fleet_id)?;
                }
            }
            if works_out {
                self.settle_keep_on_conn(conn, &mut document, delivered.as_deref(), moment)?;
            }
            let step = document.stepped(conn, &guard, applied, moment)?;
            Ok(Ok(FleetStep {
                all_records_wanted: restored || (fleet_changed && step.paused),
                fleet_changed,
                ..step
            }))
        })
    }

    /// Save what a step decided, and the grants and denies that follow from it.
    fn apply_step_on_conn<T>(
        &self,
        conn: &Connection,
        document: &mut Document,
        rules: &PluginRules,
        step: Step<T>,
        save_anyway: bool,
        moment: FleetMoment<'_>,
    ) -> rusqlite::Result<(Vec<Answer>, Followed)> {
        let save = step.state.is_some() || save_anyway;
        if let Some(state) = step.state {
            document.state = state;
        }
        if save {
            document.save(conn)?;
        }
        let applied = match step.in_effect {
            Some(in_effect) => {
                // Also while the records are paused: a pause stops permissions, never a no.
                let decided = Decided {
                    settled: document.knows(restored_on_conn(conn)?, moment),
                    group_changed: document.group_changed,
                    now: moment.now_ms,
                };
                super::fleet_denies::follow_with_carried_on_conn(
                    self,
                    conn,
                    &in_effect.denies,
                    decided,
                    std::mem::take(&mut document.carried_denies),
                )?;
                let retired = retired_on_conn(conn)?;
                fleet_allows::follow_on_conn(
                    self,
                    conn,
                    &in_effect.rows,
                    rules,
                    &retired,
                    moment.now_ms,
                )?;
                let mut wanted = WantedPairs::new();
                for pair in allowed_pairs(in_effect, rules) {
                    if pair.paused || retired.contains(&pair.agent_id) {
                        continue;
                    }
                    let granted_at_ms = pair.granted_at_ms(rules);
                    let (record_id, _) = pair
                        .grants
                        .into_iter()
                        .next()
                        .expect("a row in effect names a grant");
                    wanted.entry(pair.package).or_default().insert(
                        pair.agent_id,
                        Wanted {
                            record_id,
                            granted_at_ms,
                        },
                    );
                }
                follow_records_on_conn(self, conn, &wanted, moment.now_ms)?
            }
            None => Followed::default(),
        };
        Ok((step.answers, applied))
    }

    /// Take a plugin away from these Fonsos in the records, in the caller's write and after
    /// the caller removed their grants here. Nothing is recorded when no record gives this
    /// access, or when this computer is in no group.
    pub(super) fn remove_from_records_on_conn(
        &self,
        conn: &Connection,
        agent_ids: &BTreeSet<String>,
        package: &str,
        reach: Scope,
        now: i64,
    ) -> rusqlite::Result<Vec<PluginPairChange>> {
        for agent in agent_ids {
            moving::forget_on_conn(conn, Some(package), Some(agent))?;
        }
        let moment = FleetMoment::at(now);
        let mut document = match Document::read(conn) {
            Ok(document) => document,
            Err(error) if !is_unreadable(&error) => return Err(error),
            Err(error) => {
                // A person's removal has to work on this computer at least.
                tracing::error!(
                    target: "governance",
                    %error,
                    "shared permissions can't be read; a removal counts only on this computer"
                );
                return Ok(Vec::new());
            }
        };
        if document.fleet_id.is_none() {
            return Ok(Vec::new());
        }
        let guard = Guard::new(PluginRules::new(described_plugins_on_conn(conn)?));
        let Some(step) = document.remove(conn, &guard, agent_ids, package, reach, moment)? else {
            return Ok(Vec::new());
        };
        let (_, applied) =
            self.apply_step_on_conn(conn, &mut document, guard.rules(), step, false, moment)?;
        // The next step sends the removal and what became of the grants.
        self.wake_fleet_recheck();
        Ok(applied.pair_changes)
    }

    /// The same for every Fonso that has the plugin on this connection from a record.
    pub(super) fn remove_records_of_connection_on_conn(
        &self,
        conn: &Connection,
        connection_id: &str,
        package: &str,
        now: i64,
    ) -> rusqlite::Result<Vec<PluginPairChange>> {
        moving::forget_on_conn(conn, Some(package), None)?;
        let agents = record_agents_on_conn(conn, connection_id)?;
        self.remove_from_records_on_conn(conn, &agents, package, Scope::ThisComputer, now)
    }

    /// Remove exactly one shared permission on all computers, as the Permissions page asked.
    ///
    /// It also works for a grant that doesn't count here any more, for example because the
    /// person removed it on this computer before. A repeated request gets the same record.
    /// Without a group there's nobody to tell and nothing from records that could count.
    pub(crate) fn apply_fleet_revoke(
        &self,
        revoke_id: &str,
        grant_id: &str,
        row_key: &str,
        now: i64,
    ) -> Result<FleetRevokeApplied, StoreError> {
        let moment = FleetMoment::at(now);
        self.fleet_write(|conn| {
            moving::forget_row_on_conn(conn, grant_id, row_key)?;
            let known = conn
                .query_row(
                    "SELECT record_id, record_digest FROM fleet_revoke_requests WHERE revoke_id=?1",
                    [revoke_id],
                    |row| {
                        Ok(FleetRevokeRef {
                            id: row.get(0)?,
                            digest: row.get(1)?,
                        })
                    },
                )
                .optional()?;
            if known.is_some() {
                return Ok(FleetRevokeApplied {
                    record: known,
                    ..FleetRevokeApplied::not_found()
                });
            }
            let mut document = match Document::read(conn) {
                Ok(document) => document,
                // Access from records is off already. Without a record to name, the page says
                // that nobody knows about the other computers, and the person can ask again.
                // Failing instead would hold up every other removal from the bus.
                Err(error) if is_unreadable(&error) => {
                    tracing::error!(
                        target: "governance",
                        %error,
                        "shared permissions can't be read; a removal on all computers wasn't made"
                    );
                    return Ok(FleetRevokeApplied::not_found());
                }
                Err(error) => return Err(error),
            };
            let rules =
                || Ok::<_, rusqlite::Error>(PluginRules::new(described_plugins_on_conn(conn)?));
            // Another grant under the same row of the page isn't the one that was reviewed,
            // and removing the older one would take the newer one with it.
            if document.fleet_id.is_none() || document.is_replaced(rules()?, grant_id, moment) {
                return Ok(FleetRevokeApplied::not_found());
            }
            let guard = Guard::new(rules()?);
            // The same permission can have been saved here since the last step. It must not be
            // left over once this one is gone.
            let shared = fleet_allows::read_on_conn(conn)?;
            fleet_allows::fold_twins_on_conn(self, conn, &shared, now)?;
            let mut in_effect = guard
                .recheck(&document.state, &document.env(moment))
                .in_effect
                .unwrap_or_default();
            // The page also lists a permission that waits for the person's check.
            let waiting = document.waiting_rows(&guard, moment);
            in_effect.rows.extend(waiting.rows);
            let allowed = fleet_allows::allows_in(&in_effect.rows, |id, key| {
                id == grant_id && key == row_key && guard.rules().counts_here(id, key)
            });
            let counted = !allowed.is_empty()
                || allowed_pairs(in_effect, guard.rules()).iter().any(|pair| {
                    pair.row_key == row_key && pair.grants.iter().any(|(id, _)| id == grant_id)
                });
            let step = guard
                .remove(
                    &document.state,
                    vec![cancel(grant_id, row_key)],
                    Scope::Fleet,
                    &document.env(moment),
                    &mut random,
                )
                .map_err(backend)?;
            let id = step.reply.clone();
            let (_, applied) =
                self.apply_step_on_conn(conn, &mut document, guard.rules(), step, false, moment)?;
            let record = guard
                .records_to_sign(&document.state, &document.env(moment))
                .into_iter()
                .find(|removal| removal.id == id)
                .map(|removal| FleetRevokeRef {
                    id,
                    digest: fingerprint(&removal.record),
                })
                .ok_or_else(|| backend("a new removal is missing from its own state"))?;
            conn.execute(
                "INSERT INTO fleet_revoke_requests (revoke_id, record_id, record_digest)
                 VALUES (?1, ?2, ?3)",
                (revoke_id, &record.id, &record.digest),
            )?;
            for (allow, _) in &allowed {
                fleet_allows::record_removal_on_conn(conn, allow, PERMISSIONS_PAGE, now)?;
            }
            self.wake_fleet_recheck();
            Ok(FleetRevokeApplied {
                outcome: if counted {
                    DurableRevokeOutcome::Revoked
                } else {
                    DurableRevokeOutcome::NotFound
                },
                record: Some(record),
                revoked_grants: applied.revoked_grants,
                pair_changes: applied.pair_changes,
            })
        })
    }

    /// The Fonso and the plugin behind an access row of the page whose permission is paused or
    /// waits for the person's check, so that no grant stands for it now.
    pub(crate) fn pair_without_grant_on_conn(
        &self,
        conn: &Connection,
        now: i64,
        is_row: impl Fn(&str, &str) -> bool,
    ) -> rusqlite::Result<Option<PairWithoutGrant>> {
        let Ok(document) = Document::read(conn) else {
            return Ok(None);
        };
        let moment = FleetMoment::at(now);
        let guard = Guard::new(PluginRules::new(described_plugins_on_conn(conn)?));
        let in_effect = guard
            .recheck(&document.state, &document.env(moment))
            .in_effect
            .unwrap_or_default();
        let waiting = document.waiting_rows(&guard, moment);
        let paused = allowed_pairs(in_effect, guard.rules())
            .into_iter()
            .filter(|pair| pair.paused);
        for pair in paused.chain(allowed_pairs(waiting, guard.rules())) {
            let Some((package, _)) =
                package_for_row_on_conn(conn, |connection| is_row(&pair.agent_id, connection))?
            else {
                continue;
            };
            if package == pair.package {
                return Ok(Some(PairWithoutGrant {
                    granted_at_ms: pair.granted_at_ms(guard.rules()),
                    agent_id: pair.agent_id,
                    package,
                }));
            }
        }
        Ok(None)
    }

    /// Find a signed plugin permission by the same criteria as the switch's removal.
    pub(crate) fn plugin_access_signed_at_on_conn(
        &self,
        conn: &Connection,
        agent: &str,
        package: &str,
        now: i64,
    ) -> rusqlite::Result<Option<i64>> {
        let document = Document::read(conn)?;
        if document.fleet_id.is_none() {
            return Ok(None);
        }
        let moment = FleetMoment::at(now);
        let named =
            document.grants_of(conn, &BTreeSet::from([agent.to_owned()]), package, moment)?;
        if named.is_empty() {
            return Ok(None);
        }
        // The rules remember when a record was signed even if its version doesn't count here.
        let guard = Guard::new(PluginRules::new(described_plugins_on_conn(conn)?));
        let _ = guard.recheck(
            &document.state,
            &document.env(FleetMoment {
                tap: Tap::Allowed,
                ..moment
            }),
        );
        Ok(Some(
            named
                .iter()
                .filter_map(|(id, _)| guard.rules().seen(id))
                .map(|grant| i64::try_from(grant.issued_at_ms).unwrap_or(i64::MAX))
                .max()
                .unwrap_or(now),
        ))
    }

    /// The shared permission behind each pair of a Fonso and a package that has one.
    pub(crate) fn fleet_rows_on_conn(
        &self,
        conn: &Connection,
        now: i64,
    ) -> rusqlite::Result<BTreeMap<(String, String), FleetRow>> {
        // Without the document the rows are still listed, and can be removed here.
        let Ok(document) = Document::read(conn) else {
            return Ok(BTreeMap::new());
        };
        let guard = Guard::new(PluginRules::new(described_plugins_on_conn(conn)?));
        let moment = FleetMoment::at(now);
        let in_effect = guard
            .recheck(&document.state, &document.env(moment))
            .in_effect
            .unwrap_or_default();
        Ok(allowed_pairs(in_effect, guard.rules())
            .into_iter()
            .filter(|pair| !pair.paused)
            .filter_map(|pair| {
                let row = pair.fleet_row(guard.rules())?;
                Some(((pair.agent_id, pair.package), row))
            })
            .collect())
    }

    /// The last known group of this computer, also when the records themselves can't be read.
    pub fn fleet_last_group(&self) -> Result<Option<String>, StoreError> {
        self.inner.with_read(|conn| {
            let group = conn
                .query_row("SELECT fleet_id FROM fleet_guard", [], |row| row.get(0))
                .optional()?;
            Ok(group.flatten())
        })
    }

    /// Whether there is a saved permission that the first key book could let count.
    /// With no agent or plugin, check all records for the operator's permissions page.
    pub fn awaits_book_for_permissions(
        &self,
        agent: Option<&str>,
        plugin: Option<&str>,
    ) -> Result<bool, StoreError> {
        self.inner.with_read(|conn| {
            conn.query_row(
                "SELECT EXISTS (SELECT 1 FROM fleet_guard WHERE awaits_book=1) AND (
                   EXISTS (SELECT 1 FROM grants g JOIN plugin_grant_sources s USING (grant_id)
                           JOIN catalog_plugin_installs i ON i.connection_id=g.connection_id
                           WHERE s.source_kind='fleet_record' AND g.agent_id IS NOT NULL
                             AND (?1 IS NULL OR g.agent_id=?1)
                             AND (?2 IS NULL OR ?2 IN (i.connection_id,i.package)))
                   OR EXISTS (SELECT 1 FROM fleet_allows a JOIN catalog_plugin_installs i USING (package)
                              WHERE (?1 IS NULL OR a.agent_id=?1) AND (?2 IS NULL OR ?2 IN (i.connection_id,i.package))))",
                (agent, plugin),
                |row| row.get(0),
            )
        })
    }

    /// One page of the records that this computer can hand back.
    pub fn fleet_records_held(
        &self,
        cursor: Option<&str>,
        limit: PageLimit,
        now: i64,
    ) -> Result<Result<Page, Refusal>, StoreError> {
        self.inner.with_read(|conn| {
            let document = Document::read(conn)?;
            let env = document.env(FleetMoment::at(now));
            Ok(Guard::new(AnyRow).records_held(&document.state, cursor, limit, &env))
        })
    }

    /// Only the carrier recovering the stored group and hold can read its inventory.
    pub fn fleet_recovery_inventory(
        &self,
        hold: &str,
        fleet_id: &str,
        snapshot: Option<&str>,
        cursor: Option<&str>,
        limit: PageLimit,
        now: i64,
    ) -> Result<Option<Result<InventoryPage, Refusal>>, StoreError> {
        self.inner.with_read(|conn| {
            let document = Document::read(conn)?;
            if document.hold.as_deref() != Some(hold)
                || document.fleet_id.as_deref() != Some(fleet_id)
            {
                return Ok(None);
            }
            let env = document.env(FleetMoment::at(now));
            Ok(Some(Guard::new(AnyRow).inventory(
                &document.state,
                snapshot,
                cursor,
                limit,
                &env,
            )))
        })
    }

    /// What a person decided on this computer and nobody has taken over for signing yet, oldest
    /// first, each with the time of the decision.
    pub fn fleet_records_to_sign(&self) -> Result<Vec<(i64, RecordToSign)>, StoreError> {
        self.inner.with_read(|conn| {
            let document = Document::read(conn)?;
            let env = document.env(FleetMoment::at(0));
            let mut records: Vec<_> = Guard::new(AnyRow)
                .records_to_sign(&document.state, &env)
                .into_iter()
                .map(|own| (issued_at_ms(&own.record).unwrap_or_default(), own))
                .collect();
            records.sort_by(|a, b| (a.0, &a.1.id).cmp(&(b.0, &b.1.id)));
            Ok(records)
        })
    }

    /// How many shared "Don't allow" would count here, but came in a form that only a later
    /// version of Plexus can read. Nothing here can tell what they forbid.
    pub fn fleet_unread_denies(&self, now: i64) -> Result<usize, StoreError> {
        self.inner.with_read(|conn| {
            let in_effect = Document::read(conn)?.in_effect(AnyRow, FleetMoment::at(now));
            Ok(in_effect.unread_denies.len())
        })
    }

    /// When the person said each of these denies, as far as their records can be read.
    pub(crate) fn fleet_deny_times_on_conn(
        &self,
        conn: &Connection,
        denies: &[super::fleet_denies::SharedDeny],
        now: i64,
    ) -> BTreeMap<String, i64> {
        let Ok(document) = Document::read(conn) else {
            return BTreeMap::new();
        };
        let env = document.env(FleetMoment::at(now));
        // One that was said here has no signed record at first: it waits to be sent, and then
        // for Connected Devices to bring it back.
        let mut waiting: BTreeMap<_, _> = Guard::new(AnyRow)
            .records_to_sign(&document.state, &env)
            .into_iter()
            .filter_map(|own| Some((own.id, issued_at_ms(&own.record)?)))
            .collect();
        denies
            .iter()
            .filter_map(|deny| {
                let signed = || {
                    let container = document.proven_container(&deny.deny_id, now)?;
                    let container: serde_json::Value = serde_json::from_slice(&container).ok()?;
                    container["record"]["issued_at_ms"].as_i64()
                };
                let issued_at_ms = signed()
                    .or_else(|| waiting.remove(&deny.deny_id))
                    .or_else(|| super::fleet_denies::shared_at_on_conn(conn, &deny.deny_id))?;
                Some((deny.deny_id.clone(), issued_at_ms))
            })
            .collect()
    }

    /// The signed container of one permission or one "Don't allow", byte for byte as it was
    /// delivered. `None` also while nobody could check its signature: it's then only a claim of
    /// whoever sent it.
    pub(crate) fn fleet_container_on_conn(
        &self,
        conn: &Connection,
        record_id: &str,
        now: i64,
    ) -> rusqlite::Result<Option<Vec<u8>>> {
        Ok(Document::read(conn)?.proven_container(record_id, now))
    }

    /// Whether Agents and Projects called this Fonso retired, as far as shared permissions
    /// have to know it: a record can still give a retired Fonso access.
    pub fn fleet_retired_agents(&self) -> Result<BTreeSet<String>, StoreError> {
        self.inner.with_read(retired_on_conn)
    }

    /// Returns whether this is news.
    pub fn set_fleet_agent_retired(
        &self,
        agent_id: &str,
        retired: bool,
    ) -> Result<bool, StoreError> {
        let changed = self.inner.with_conn_fenced(|conn| {
            if retired {
                moving::forget_on_conn(conn, None, Some(agent_id))?;
            }
            conn.execute(
                if retired {
                    "INSERT OR IGNORE INTO fleet_retired_agents (agent_id) VALUES (?1)"
                } else {
                    "DELETE FROM fleet_retired_agents WHERE agent_id=?1"
                },
                [agent_id],
            )
            .map(|rows| rows != 0)
        })?;
        if changed {
            self.wake_fleet_recheck();
        }
        Ok(changed)
    }
}

/// What a removal on all computers did.
pub(crate) struct FleetRevokeApplied {
    pub outcome: DurableRevokeOutcome,
    pub record: Option<FleetRevokeRef>,
    /// Grant id, connection and agent.
    pub revoked_grants: Vec<(String, String, Option<String>)>,
    pub pair_changes: Vec<PluginPairChange>,
}

impl FleetRevokeApplied {
    fn not_found() -> Self {
        Self {
            outcome: DurableRevokeOutcome::NotFound,
            record: None,
            revoked_grants: Vec::new(),
            pair_changes: Vec::new(),
        }
    }
}

/// A pair of a record that doesn't count yet.
pub(crate) struct PairWithoutGrant {
    pub agent_id: String,
    pub package: String,
    pub granted_at_ms: i64,
}

/// Whether a request names a shared permission in the form that records use.
pub fn is_shared_row(grant_id: &str, row_key: &str) -> bool {
    grant_id.len() == 32
        && grant_id
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        && valid_row_key(row_key)
}

fn cancel(grant_id: &str, row_key: &str) -> Cancel {
    Cancel::Grant {
        grant_id: grant_id.to_owned(),
        row_key: Some(row_key.to_owned()),
        action_id: None,
    }
}

fn issued_at_ms(record: &[u8]) -> Option<i64> {
    let at = match Record::decode(record).ok()? {
        Record::Revoke(revoke) => revoke.issued_at_ms,
        Record::Deny(deny) => deny.issued_at_ms,
        _ => return None,
    };
    Some(i64::try_from(at).unwrap_or(i64::MAX))
}

fn retired_on_conn(conn: &Connection) -> rusqlite::Result<BTreeSet<String>> {
    let mut query = conn.prepare("SELECT agent_id FROM fleet_retired_agents")?;
    let agents = query.query_map([], |row| row.get(0))?;
    agents.collect()
}

#[cfg(test)]
#[path = "../../tests/support/fleet_records.rs"]
pub(crate) mod samples;
#[cfg(test)]
#[path = "fleet_guard_tests.rs"]
mod tests;
