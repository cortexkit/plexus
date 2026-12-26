//! The GitHub watching connections Service Connections makes from the person's
//! own GitHub key.
//!
//! Storing the key in the vault is the consent, so nobody is asked again. In
//! return, each key is handled once, and only connections recorded here are
//! ever touched: a computer whose operator made these connections by hand
//! keeps them exactly as they are. A connection the person removed stays
//! removed for the key they have. A key that is removed and stored again is a
//! new consent and sets up everything that is missing.

use super::github_watch_provision::{
    self as provision, Checked, GithubWatchPlan, ProvisionStatus, WatchConnection, WatchGrant,
};
use super::*;
use crate::github_watch::OWNER;
use crate::label_journal::Narrowing;

/// The only vault record that starts this. A labelled key
/// (`apikey:github:work`) names an account the person chose for something else.
pub const CREDENTIAL_ID: &str = "apikey:github";

struct Watching {
    connection_id: &'static str,
    app_key: &'static str,
    ceiling: &'static [&'static str],
    invoke: &'static [&'static str],
    poll: &'static [&'static str],
}

/// The reviewed plan, sorted by connection id. The poller, the repository
/// ownership pass and `github_watch` name these ids, so they are part of it.
const PLAN: [Watching; 6] = [
    Watching {
        connection_id: "conn-github",
        app_key: "github",
        ceiling: &["issue_read", "list_issues"],
        invoke: &["list_issues"],
        poll: &["list_issues"],
    },
    Watching {
        connection_id: crate::poller::GITHUB_ACTIONS_CONNECTION,
        app_key: "github_actions",
        ceiling: &[
            "get_job",
            "get_repository",
            "get_workflow_run",
            "get_workflow_run_metadata",
            "github.actions.artifact_file",
            "github.actions.job_log",
            "list_jobs_for_workflow_run_attempt",
            "list_workflow_run_artifacts",
            "list_workflow_runs",
            "list_workflow_runs_for_workflow",
        ],
        invoke: &[],
        poll: &[
            "get_repository",
            "get_workflow_run",
            "list_jobs_for_workflow_run_attempt",
            "list_workflow_runs",
        ],
    },
    Watching {
        connection_id: "conn-github-comments",
        app_key: "github",
        ceiling: &["issue_read"],
        invoke: &["issue_read"],
        poll: &["issue_read"],
    },
    Watching {
        connection_id: "conn-github-pr-comments",
        app_key: "github",
        ceiling: &["pull_request_read"],
        invoke: &["pull_request_read"],
        poll: &["pull_request_read"],
    },
    Watching {
        connection_id: "conn-github-prs",
        app_key: "github",
        ceiling: &["list_pull_requests", "pull_request_read"],
        invoke: &[],
        poll: &["list_pull_requests"],
    },
    Watching {
        connection_id: "conn-github-releases",
        app_key: "github",
        ceiling: &["get_latest_release"],
        invoke: &[],
        poll: &["get_latest_release"],
    },
];

/// The connections a GitHub key sets up, in the form the operator's command
/// installs.
pub fn plan() -> GithubWatchPlan {
    let names = |names: &[&str]| names.iter().map(|name| (*name).to_owned()).collect();
    GithubWatchPlan {
        version: provision::PLAN_VERSION,
        connections: PLAN
            .iter()
            .map(|watching| WatchConnection {
                connection_id: watching.connection_id.into(),
                app_key: watching.app_key.into(),
                credential_id: CREDENTIAL_ID.into(),
                ceiling_risk: "read".into(),
                ceiling_selectors: names(watching.ceiling),
                resource_filters: Value::Object(Default::default()),
                grants: [("invoke", watching.invoke), ("poll", watching.poll)]
                    .into_iter()
                    .filter(|(_, actions)| !actions.is_empty())
                    .map(|(kind, actions)| WatchGrant {
                        grantee: OWNER.into(),
                        authority_kind: kind.into(),
                        risk_ceiling: "read".into(),
                        action_selectors: names(actions),
                        expires_at_ms: None,
                    })
                    .collect(),
            })
            .collect(),
    }
}

/// One version of the stored key. A key that is removed and stored again gets
/// a new incarnation; one that is replaced keeps it and raises the version.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GithubKey {
    pub incarnation: String,
    pub record_version: u64,
}

/// What applying a key changed.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct KeyApplied {
    /// Connections that can be used from now on: new ones, ones that came back
    /// with the key, and ones that waited for a key that works.
    pub usable: Vec<String>,
    /// The key itself is new or was replaced, so what an older one was refused
    /// is worth asking again.
    pub renewed: bool,
}

/// What became of a connection made for the key. A connection without a record
/// was made by someone else.
#[derive(Clone, Copy, PartialEq, Eq)]
enum State {
    /// It serves, or waits for a key that works.
    Live,
    /// Revoked here because the key left the vault. It comes back with it.
    KeyGone,
    /// The person revoked, disabled or deleted it. Final for the key they had.
    PersonRemoved,
}

impl State {
    fn as_str(self) -> &'static str {
        match self {
            Self::Live => "live",
            Self::KeyGone => "key_gone",
            Self::PersonRemoved => "person_removed",
        }
    }
}

/// Both decisions are kept the way a built-in connection keeps its own: as the
/// revocation of a grant that never existed. The journal beside the database
/// then replays them into a restored older store. Each names the key it was
/// made under, so that it doesn't bind one that is stored anew.
fn removal_id(connection_id: &str, incarnation: &str) -> String {
    format!("lg_github-key:{incarnation}:{connection_id}")
}

fn left_alone_id(key: &GithubKey) -> String {
    format!("lg_github-key-left-alone:{}", key.incarnation)
}

fn decided(conn: &Connection, id: &str) -> rusqlite::Result<bool> {
    conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM label_grant_revocations WHERE principal=?1 AND grant_id=?2)",
        (OWNER, id),
        |row| row.get(0),
    )
}

fn records(conn: &Connection, state: State) -> rusqlite::Result<Vec<String>> {
    conn.prepare("SELECT connection_id FROM github_key_connections WHERE state=?1 ORDER BY 1")?
        .query_map([state.as_str()], |row| row.get(0))?
        .collect()
}

fn recorded_state(conn: &Connection, id: &str) -> rusqlite::Result<Option<State>> {
    for state in [State::Live, State::KeyGone, State::PersonRemoved] {
        if conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM github_key_connections
             WHERE connection_id=?1 AND state=?2)",
            (id, state.as_str()),
            |row| row.get(0),
        )? {
            return Ok(Some(state));
        }
    }
    Ok(None)
}

/// The incarnation of the key that was handled last, also after it left. That's
/// the row added last, because its time can be wrong.
fn last_key(conn: &Connection) -> rusqlite::Result<Option<String>> {
    conn.query_row(
        "SELECT incarnation FROM github_key_setups
         WHERE credential_id=?1 AND outcome='connected'
         ORDER BY rowid DESC LIMIT 1",
        [CREDENTIAL_ID],
        |row| row.get(0),
    )
    .optional()
}

fn set_state(conn: &Connection, id: &str, state: State, now: i64) -> rusqlite::Result<()> {
    conn.execute(
        "INSERT INTO github_key_connections(connection_id,state,changed_at_ms) VALUES (?1,?2,?3)
         ON CONFLICT(connection_id) DO UPDATE SET state=excluded.state,
            changed_at_ms=excluded.changed_at_ms",
        (id, state.as_str(), now),
    )?;
    Ok(())
}

/// The status and binding of one of the planned connections.
fn stored(conn: &Connection, id: &str) -> rusqlite::Result<Option<(String, bool)>> {
    let own = connections_store::encode_reference_binding(CREDENTIAL_ID)
        .map_err(|_| rusqlite::Error::InvalidQuery)?;
    conn.query_row(
        "SELECT status, credential_binding IS ?3 FROM connections
         WHERE principal=?1 AND connection_id=?2",
        (OWNER, id, own),
        |row| Ok((row.get(0)?, row.get(1)?)),
    )
    .optional()
}

/// Give the connection back to a key that works. Its permissions and labels
/// stay as the person left them.
fn activate(conn: &Connection, id: &str, from: &str, now: i64) -> rusqlite::Result<bool> {
    let changed = conn.execute(
        "UPDATE connections SET status='active', health_state='{}', generation=generation+1,
                updated_at_ms=?4
         WHERE principal=?1 AND connection_id=?2 AND status=?3",
        (OWNER, id, from, now),
    )?;
    Ok(changed != 0)
}

/// Make a connection of the plan with its permissions and labels.
fn make(conn: &Connection, spec: &WatchConnection, now: i64) -> rusqlite::Result<()> {
    let labels = labels::binding_labels_on_conn(conn, OWNER, &spec.connection_id, &spec.app_key)?;
    provision::create(conn, spec, now, attribute)?;
    labels::seed_binding_labels(conn, OWNER, &spec.connection_id, &spec.app_key, &labels)?;
    audit(conn, &spec.connection_id, "auto_connected")?;
    set_state(conn, &spec.connection_id, State::Live, now)
}

/// Permissions the person took away together with the connection. One that is
/// still there stays as it is.
fn restore_grants(conn: &Connection, spec: &WatchConnection, now: i64) -> rusqlite::Result<()> {
    for grant in &spec.grants {
        let held: bool = conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM grants WHERE principal=?1 AND connection_id=?2
                AND grantee_principal=?3 AND authority_kind=?4 AND agent_id IS NULL
                AND (expires_at IS NULL OR expires_at>?5))",
            (
                OWNER,
                &spec.connection_id,
                &grant.grantee,
                &grant.authority_kind,
                now,
            ),
            |row| row.get(0),
        )?;
        if !held {
            provision::install_grant(conn, spec, grant, attribute)?;
        }
    }
    Ok(())
}

fn attribute(audit: &mut AuditRecord) {
    audit.actor = "plexus".into();
    audit.gate = Some("stored_github_key".into());
}

fn audit(conn: &Connection, id: &str, operation: &str) -> rusqlite::Result<()> {
    let mut row = AuditRecord::ceremony(OWNER, None, Some(id), operation, "read", None);
    attribute(&mut row);
    append_audit_on_conn(conn, &row, None, None, None, None)
}

/// Whether this connection was made for the person's key and can be used now.
/// While it can, the key is the consent to watch what it reads.
pub(super) fn serves(conn: &Connection, connection_id: &str) -> rusqlite::Result<bool> {
    conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM github_key_connections k JOIN connections c
            ON c.principal=?1 AND c.connection_id=k.connection_id
         WHERE k.connection_id=?2 AND k.state='live' AND c.status IN ('active','degraded'))",
        (OWNER, connection_id),
        |row| row.get(0),
    )
}

/// The connections the person removed. Watching goes on without them.
pub(super) fn person_removed(conn: &Connection) -> rusqlite::Result<BTreeSet<String>> {
    Ok(records(conn, State::PersonRemoved)?.into_iter().collect())
}

/// End every watch on a connection made for the key that is no longer in use.
/// Watches are shared between the person's computers, so a computer that
/// doesn't watch GitHub ends only the ones it alone knows: the others still
/// belong to the computer that polls them.
fn end_watches(conn: &Connection, id: &str, watches_github: bool) -> rusqlite::Result<()> {
    const ENDED: &str = concat!(
        "principal='direct' AND connection_id=?1 AND status<>'retired' AND (?2 OR NOT ",
        fleet_watches::mirrored_fleet_watch!(""),
        ")"
    );
    github_outside_watches_store::retire_after_removing(
        conn,
        &format!(
            "subscription_id IN (SELECT subscription_id FROM trigger_subscriptions WHERE {ENDED})"
        ),
        (id, watches_github),
    )?;
    conn.execute(
        &format!(
            "UPDATE trigger_subscriptions SET status='retired', generation=generation+1 WHERE {ENDED}"
        ),
        (id, watches_github),
    )?;
    Ok(())
}

/// Poll again at once what an older key was refused, and forget repositories
/// it couldn't name.
fn retry_watches(conn: &Connection) -> rusqlite::Result<()> {
    const SERVED: &str = "principal='direct' AND connection_id IN
        (SELECT connection_id FROM github_key_connections WHERE state='live')";
    conn.execute("DELETE FROM github_repo_id_cache WHERE repo_id IS NULL", [])?;
    conn.execute("UPDATE github_repo_id_cache SET refused_at_ms=NULL", [])?;
    conn.execute(
        &format!(
            "UPDATE trigger_subscriptions SET last_polled_at_ms=NULL, consecutive_vendor_failures=0
             WHERE {SERVED} AND status='active'"
        ),
        [],
    )?;
    conn.execute(
        &format!(
            "UPDATE trigger_subscriptions SET status='active', suspended_reason=NULL,
                last_polled_at_ms=NULL, consecutive_vendor_failures=0, generation=generation+1
             WHERE {SERVED} AND status='suspended' AND suspended_reason=?1"
        ),
        [CIRCUIT_BREAKER_SUSPENSION_REASON],
    )?;
    Ok(())
}

/// How long a watch that failed too often is left alone before one more look.
const STOPPED_RETRY_MS: i64 = 3_600_000;

/// The connection of watch `s` was made for the key and is in use.
macro_rules! served_watch {
    () => {
        "s.principal='direct' AND EXISTS (SELECT 1 FROM github_key_connections k JOIN connections c
            ON c.principal=s.principal AND c.connection_id=k.connection_id
            WHERE k.connection_id=s.connection_id AND k.state='live'
              AND c.status IN ('active','degraded'))"
    };
}

/// A suspended watch `s` on a connection made for the key and in use, where
/// only failed reads stopped it.
const STOPPED_WATCH: &str = concat!(
    served_watch!(),
    " AND s.status='suspended' AND s.suspended_reason=?1"
);

/// The same for a repository of the person, where GitHub's refusal of the
/// repository itself is what stopped it.
const REFUSED_WATCH: &str = concat!(
    served_watch!(),
    " AND s.status='suspended' AND s.suspended_reason=?1 AND s.outside_github_watch=0"
);

/// A watch `s` that is stopped, or that one more failed read stops. It is read
/// once an hour, and between two such reads it is one or the other. A flow's
/// watch doesn't count while an ordinary one reads the same: nobody polls it, so
/// its old failures would stay for good and say nothing.
pub(super) const FAILING_WATCH: &str = concat!(
    "(",
    served_watch!(),
    " AND (s.status='active' AND s.consecutive_vendor_failures>=4
          OR s.status='suspended' AND s.suspended_reason='circuit_breaker_vendor_failures')
      AND NOT ",
    github_outside_watches_store::polled_by_ordinary_watch!("s"),
    ")"
);
const _: () = assert!(crate::scheduler::CIRCUIT_BREAKER_FAILURES == 5);

/// A watch `s` of a repository whose number can't be read, because the person
/// removed the only connection of the plan that reads it. It waits.
pub(super) const NUMBERLESS_WATCH: &str = concat!(
    "(",
    served_watch!(),
    " AND s.status='active' AND s.outside_github_watch=0 AND json_valid(s.fixed_args)
      AND s.connection_id<>'conn-github-actions'
      AND NOT EXISTS (SELECT 1 FROM connections c WHERE c.principal=s.principal
          AND c.connection_id='conn-github-actions' AND c.status NOT IN ('revoked','disabled'))
      AND NOT EXISTS (SELECT 1 FROM github_repo_id_cache r WHERE r.repo_id IS NOT NULL
          AND r.repo=lower(s.fixed_args->>'owner' || '/' || (s.fixed_args->>'repo'))))"
);

/// Poll the watch once. One more failure suspends it again.
fn look_again(conn: &Connection, watch: &str) -> rusqlite::Result<()> {
    conn.execute(
        "UPDATE trigger_subscriptions SET status='active', suspended_reason=NULL,
            last_polled_at_ms=NULL, consecutive_vendor_failures=?2, generation=generation+1
         WHERE subscription_id=?1",
        (watch, crate::scheduler::CIRCUIT_BREAKER_FAILURES - 1),
    )?;
    // Every suspension records a gap from the last success until then. Keep the
    // first and let the next one replace the last, or they would pile up hourly.
    conn.execute(
        "DELETE FROM trigger_events WHERE subscription_id=?1 AND kind='gap'
           AND gap_reason=?2 AND acked_at_ms IS NULL AND rowid>(
             SELECT min(rowid) FROM trigger_events WHERE subscription_id=?1
               AND kind='gap' AND gap_reason=?2)",
        (watch, CIRCUIT_BREAKER_SUSPENSION_REASON),
    )?;
    Ok(())
}

/// The lowercase `owner/name` that watch `s` is for.
pub(super) const WATCHED_REPOSITORY: &str =
    "lower(s.fixed_args->>'owner' || '/' || (s.fixed_args->>'repo'))";

/// The key was just shown a repository it had been refused before. Resume its
/// other suspended watches too, so that one successful look is enough for all.
pub(super) fn resume_readable(conn: &Connection, repository: &str) -> rusqlite::Result<()> {
    let was_refused = conn.execute(
        "UPDATE github_repo_id_cache SET refused_at_ms=NULL
         WHERE repo=lower(?1) AND refused_at_ms IS NOT NULL",
        [repository],
    )?;
    if was_refused != 0 {
        conn.execute(
            &format!(
                "UPDATE trigger_subscriptions AS s SET status='active', suspended_reason=NULL,
                    last_polled_at_ms=NULL, consecutive_vendor_failures=0, generation=generation+1
                 WHERE {REFUSED_WATCH} AND {WATCHED_REPOSITORY}=lower(?2)"
            ),
            (CIRCUIT_BREAKER_SUSPENSION_REASON, repository),
        )?;
    }
    Ok(())
}

impl PlexusStore {
    /// Look once more at what failed too often an hour or longer ago. The person
    /// can add a repository or a permission to the key they already have, and an
    /// outage ends, and nothing tells us. Of a repository that GitHub refuses one
    /// watch gets a single poll, and an answer resumes the others as well. Where
    /// the repository itself can be read, each watch gets its own, except a
    /// flow's watch while an ordinary one reads the same: it only becomes active
    /// again, which the flow needs to read the events. Only the computer that
    /// watches GitHub may call this.
    pub fn retry_stopped_watches(&self, now: i64) -> Result<(), StoreError> {
        // A workflow-run poll reserves the most requests, and a repository
        // without a release gives the same answer as one that isn't shown. So an
        // issue or pull-request watch asks when the repository has one.
        let due = format!(
            "SELECT r.repo, s.subscription_id FROM github_repo_id_cache r
             JOIN trigger_subscriptions s ON {WATCHED_REPOSITORY}=r.repo
             WHERE {REFUSED_WATCH}
               -- A time later than now was written with a wrong clock.
               AND (r.refused_at_ms<=?2 OR r.refused_at_ms>?3)
             ORDER BY s.action IN ('list_workflow_runs','get_latest_release') DESC,
                 s.subscription_id DESC"
        );
        let failed = format!(
            "SELECT s.subscription_id FROM trigger_subscriptions s
             WHERE {STOPPED_WATCH}
               -- A time later than now was written with a wrong clock.
               AND (COALESCE(s.last_polled_at_ms,0)<=?2 OR s.last_polled_at_ms>?3)
               AND (s.outside_github_watch=1 OR NOT EXISTS (SELECT 1 FROM github_repo_id_cache r
                   WHERE r.repo={WATCHED_REPOSITORY} AND r.refused_at_ms IS NOT NULL))"
        );
        let before = now.saturating_sub(STOPPED_RETRY_MS);
        let candidates = |conn: &Connection| {
            // The last one of a repository wins.
            let refused = conn
                .prepare(&due)?
                .query_map((CIRCUIT_BREAKER_SUSPENSION_REASON, before, now), |row| {
                    Ok((row.get(0)?, row.get(1)?))
                })?
                .collect::<rusqlite::Result<std::collections::BTreeMap<String, String>>>()?;
            let failed = conn
                .prepare(&failed)?
                .query_map((CIRCUIT_BREAKER_SUSPENSION_REASON, before, now), |row| {
                    row.get(0)
                })?
                .collect::<rusqlite::Result<Vec<String>>>()?;
            Ok((refused, failed))
        };
        let (refused, failed) = self.inner.with_read(candidates)?;
        if refused.is_empty() && failed.is_empty() {
            return Ok(());
        }
        self.inner.with_conn_fenced(|conn| {
            let (refused, failed) = candidates(conn)?;
            for watch in &failed {
                look_again(conn, watch)?;
            }
            for (repository, watch) in refused {
                // Counts as a refusal until GitHub says otherwise. The repository
                // stays named in health, and the next look is an hour away even
                // if this one gets no answer.
                conn.execute(
                    "UPDATE github_repo_id_cache SET refused_at_ms=?2 WHERE repo=?1",
                    (&repository, now),
                )?;
                look_again(conn, &watch)?;
            }
            Ok(())
        })
    }

    /// Whether this connection was made for the person's key and is in use.
    pub(crate) fn github_key_serves(&self, connection_id: &str) -> Result<bool, StoreError> {
        self.inner.with_read(|conn| serves(conn, connection_id))
    }

    /// Repositories that can't be watched because the person removed the
    /// connection that reads a repository's number.
    pub fn repositories_without_number(&self) -> Result<Vec<String>, StoreError> {
        self.inner.with_read(|conn| {
            conn.prepare(&format!(
                "SELECT DISTINCT {WATCHED_REPOSITORY} FROM trigger_subscriptions s
                 WHERE {NUMBERLESS_WATCH} ORDER BY 1"
            ))?
            .query_map([], |row| row.get(0))?
            .collect()
        })
    }

    /// What is read only once an hour because it failed too often, as the
    /// action and the repository. Repositories that the key can't read at all
    /// are in [`Self::unreadable_repositories`] instead.
    pub fn failing_watches(&self) -> Result<Vec<(String, String)>, StoreError> {
        self.inner.with_read(|conn| {
            conn.prepare(&format!(
                "SELECT DISTINCT s.action, {WATCHED_REPOSITORY} FROM trigger_subscriptions s
                 WHERE {FAILING_WATCH} AND json_valid(s.fixed_args)
                   AND NOT {} ORDER BY 1,2",
                subscriptions_store::UNREADABLE_REPOSITORY
            ))?
            .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))?
            .collect()
        })
    }

    fn record_github_key_decision(
        &self,
        conn: &Connection,
        id: String,
        now: i64,
    ) -> rusqlite::Result<()> {
        self.journal_label_narrowing(
            conn,
            &Narrowing::RevokeGrant {
                principal: OWNER.into(),
                grant_id: id,
                at_ms: now,
            },
        )?;
        Ok(())
    }

    fn remove_for_person(&self, conn: &Connection, id: &str, now: i64) -> rusqlite::Result<()> {
        if let Some(key) = last_key(conn)? {
            self.record_github_key_decision(conn, removal_id(id, &key), now)?;
        }
        set_state(conn, id, State::PersonRemoved, now)
    }

    /// Record that someone revoked, disabled or deleted a connection made for
    /// the key, in the same transaction, so that it isn't made again. Called by
    /// every such operation and does nothing for other connections.
    pub(super) fn note_github_key_removal(
        &self,
        conn: &Connection,
        principal: &str,
        id: &str,
        now: i64,
    ) -> rusqlite::Result<()> {
        let ours: bool = conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM github_key_connections
             WHERE connection_id=?1 AND state<>'person_removed')",
            [id],
            |row| row.get(0),
        )?;
        if ours && principal == OWNER {
            self.remove_for_person(conn, id, now)?;
        }
        Ok(())
    }

    /// Set up watching for `key`, or bring back what an earlier one had set up.
    /// Everything commits together with the record that this key was handled.
    ///
    /// A refusal, such as a manifest that isn't loaded yet, changes nothing and
    /// may be tried again.
    pub fn apply_github_key(
        &self,
        key: &GithubKey,
    ) -> Result<Result<KeyApplied, provision::ProvisionRefusal>, StoreError> {
        let version = i64::try_from(key.record_version)
            .map_err(|_| StoreError::Backend("vault record version is out of range".into()))?;
        self.inner
            .with_overview_write(|conn| self.apply_key_on_conn(conn, key, version, now_ms()))
    }

    /// Keep a listed but unusable restored key from losing its removal decisions
    /// before the vault lists it as usable.
    pub fn reconcile_restored_github_key(&self, key: &GithubKey) -> Result<(), StoreError> {
        if !self.restored_key_pending(CREDENTIAL_ID)? {
            return Ok(());
        }
        let version = i64::try_from(key.record_version)
            .map_err(|error| StoreError::Backend(error.to_string()))?;
        self.inner.with_overview_write(|conn| {
            self.restore_key_on_conn(conn, key, version, now_ms())
                .map(drop)
        })
    }

    fn restore_key_on_conn(
        &self,
        conn: &Connection,
        key: &GithubKey,
        version: i64,
        now: i64,
    ) -> rusqlite::Result<bool> {
        if !super::restored_key_on_conn(conn, CREDENTIAL_ID)? {
            return Ok(false);
        }
        let latest: Option<(String, String)> = conn
            .query_row(
                "SELECT incarnation,outcome FROM github_key_setups WHERE credential_id=?1
             ORDER BY rowid DESC LIMIT 1",
                [CREDENTIAL_ID],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()?;
        if latest
            .as_ref()
            .is_some_and(|(incarnation, _)| incarnation == &key.incarnation)
        {
            conn.execute(
                "DELETE FROM restored_keys WHERE credential_id=?1",
                [CREDENTIAL_ID],
            )?;
            return Ok(false);
        }
        self.note_removals(conn, now)?;
        let old = last_key(conn)?;
        for spec in plan().connections {
            let id = &spec.connection_id;
            let removed = recorded_state(conn, id)? == Some(State::PersonRemoved)
                || old
                    .as_ref()
                    .map(|old| decided(conn, &removal_id(id, old)))
                    .transpose()?
                    .unwrap_or(false);
            if removed {
                self.record_github_key_decision(conn, removal_id(id, &key.incarnation), now)?;
            }
        }
        // An existing setup is treated as handled, never as a new key that can
        // provision connections or put back permissions a person took away.
        let outcome = latest
            .as_ref()
            .map_or("left_alone", |(_, outcome)| outcome.as_str());
        // The last handled key is read by insertion order, not wall time.
        conn.execute(
            "DELETE FROM github_key_setups WHERE credential_id=?1 AND incarnation=?2",
            (CREDENTIAL_ID, &key.incarnation),
        )?;
        conn.execute(
            "INSERT INTO github_key_setups (credential_id,incarnation,record_version,outcome,handled_at_ms)
             VALUES (?1,?2,?3,?4,?5)",
            (CREDENTIAL_ID, &key.incarnation, version, outcome, now),
        )?;
        conn.execute(
            "DELETE FROM restored_keys WHERE credential_id=?1",
            [CREDENTIAL_ID],
        )?;
        Ok(true)
    }

    fn apply_key_on_conn(
        &self,
        conn: &Connection,
        key: &GithubKey,
        version: i64,
        now: i64,
    ) -> Checked<KeyApplied> {
        let restored = self.restore_key_on_conn(conn, key, version, now)?;
        type Setup = (String, i64, bool);
        let setup: Option<Setup> = conn
            .query_row(
                "SELECT outcome, record_version, key_gone_at_ms IS NOT NULL FROM github_key_setups
                 WHERE credential_id=?1 AND incarnation=?2",
                (CREDENTIAL_ID, &key.incarnation),
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .optional()?;
        if setup
            .as_ref()
            .is_some_and(|(outcome, ..)| outcome == "left_alone")
        {
            return Ok(Ok(KeyApplied::default()));
        }
        let mut applied = KeyApplied {
            renewed: restored
                || setup
                    .as_ref()
                    .is_none_or(|(_, known, gone)| version > *known || *gone),
            ..Default::default()
        };
        let set_up_before: bool = conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM github_key_connections)",
            [],
            |row| row.get(0),
        )?;
        let mut outcome = "connected";
        if set_up_before {
            self.bring_back(conn, key, setup.is_none(), now, &mut applied)?;
        } else if self.leaves_alone(conn, key)? {
            self.record_github_key_decision(conn, left_alone_id(key), now)?;
            outcome = "left_alone";
            applied.renewed = false;
        } else {
            match self.set_up(conn, key, now)? {
                Ok(usable) => applied.usable = usable,
                Err(refusal) => return Ok(Err(refusal)),
            }
        }
        if setup.is_none() || applied.renewed {
            conn.execute(
                "INSERT INTO github_key_setups
                    (credential_id,incarnation,record_version,outcome,handled_at_ms)
                 VALUES (?1,?2,?3,?4,?5)
                 ON CONFLICT(credential_id,incarnation) DO UPDATE SET
                    record_version=excluded.record_version, key_gone_at_ms=NULL",
                (CREDENTIAL_ID, &key.incarnation, version, outcome, now),
            )?;
        }
        if applied.renewed {
            retry_watches(conn)?;
        }
        Ok(Ok(applied))
    }

    /// Whether someone already set up watching on this computer: one of the
    /// planned ids exists, under any owner, or existed when a store restored
    /// since then first saw this key.
    fn leaves_alone(&self, conn: &Connection, key: &GithubKey) -> rusqlite::Result<bool> {
        if decided(conn, &left_alone_id(key))? {
            return Ok(true);
        }
        for watching in &PLAN {
            let exists: bool = conn.query_row(
                "SELECT EXISTS(SELECT 1 FROM connections WHERE connection_id=?1)",
                [watching.connection_id],
                |row| row.get(0),
            )?;
            if exists {
                return Ok(true);
            }
        }
        Ok(false)
    }

    fn set_up(&self, conn: &Connection, key: &GithubKey, now: i64) -> Checked<Vec<String>> {
        let mut plan = plan();
        let mut removed = Vec::new();
        // In a store restored from before the setup, only the journal still
        // knows what the person removed.
        plan.connections = plan
            .connections
            .into_iter()
            .map(|spec| {
                let removal = removal_id(&spec.connection_id, &key.incarnation);
                Ok((decided(conn, &removal)?, spec))
            })
            .collect::<rusqlite::Result<Vec<_>>>()?
            .into_iter()
            .filter_map(|(gone, spec)| {
                if gone {
                    removed.push(spec.connection_id);
                    return None;
                }
                Some(spec)
            })
            .collect();
        let checked = match provision::check(conn, &plan, now)? {
            Ok(checked) => checked,
            Err(refusal) => return Ok(Err(refusal)),
        };
        debug_assert!(checked
            .connections
            .iter()
            .all(|status| *status == ProvisionStatus::Create));
        let mut usable = Vec::new();
        for spec in plan.connections {
            make(conn, &spec, now)?;
            self.carry_restrictions_over(conn, OWNER, &spec.connection_id)?;
            usable.push(spec.connection_id);
        }
        for id in removed {
            set_state(conn, &id, State::PersonRemoved, now)?;
        }
        Ok(Ok(usable))
    }

    /// Give `key` the connections an earlier one had. `anew` says that this key
    /// was never handled here: it also gets back what the person had removed
    /// under another key.
    fn bring_back(
        &self,
        conn: &Connection,
        key: &GithubKey,
        anew: bool,
        now: i64,
        applied: &mut KeyApplied,
    ) -> rusqlite::Result<()> {
        self.note_removals(conn, now)?;
        for spec in plan().connections {
            let id = &spec.connection_id;
            let Some(state) = recorded_state(conn, id)? else {
                continue;
            };
            // In a restored store, only the journal knows that the person
            // removed it under this key.
            if decided(conn, &removal_id(id, &key.incarnation))? {
                if state != State::PersonRemoved {
                    connections_store::revoke_connection_on_conn(conn, OWNER, id, now)?;
                    set_state(conn, id, State::PersonRemoved, now)?;
                }
                continue;
            }
            if state == State::Live {
                if activate(conn, id, "auth_required", now)? {
                    applied.usable.push(id.clone());
                }
                continue;
            }
            if state == State::PersonRemoved && !anew {
                continue;
            }
            match stored(conn, id)? {
                Some((status, true)) if matches!(&*status, "revoked" | "disabled") => {
                    if state == State::PersonRemoved {
                        // What happened since the removal isn't news.
                        end_watches(conn, id, false)?;
                        restore_grants(conn, &spec, now)?;
                    }
                    activate(conn, id, &status, now)?;
                    set_state(conn, id, State::Live, now)?;
                    audit(conn, id, "auto_connected")?;
                }
                None if anew => make(conn, &spec, now)?,
                // Somebody else made it anew, or the person deleted it while
                // this very key was away.
                _ if state == State::KeyGone => {
                    self.remove_for_person(conn, id, now)?;
                    continue;
                }
                _ => continue,
            }
            applied.usable.push(id.clone());
        }
        Ok(())
    }

    /// Notice connections that were removed in another way than through the
    /// operations that record it, and remove the ones a restored store brought
    /// back although the person had removed them.
    fn note_removals(&self, conn: &Connection, now: i64) -> rusqlite::Result<()> {
        let Some(key) = last_key(conn)? else {
            return Ok(());
        };
        for id in records(conn, State::Live)? {
            let status = stored(conn, &id)?.map(|(status, _)| status);
            let in_use = status
                .as_deref()
                .is_some_and(|status| !matches!(status, "revoked" | "disabled"));
            if in_use && !decided(conn, &removal_id(&id, &key))? {
                continue;
            }
            connections_store::revoke_connection_on_conn(conn, OWNER, &id, now)?;
            self.remove_for_person(conn, &id, now)?;
        }
        Ok(())
    }

    /// GitHub refused the key, or the person signed it out. The connections
    /// wait for one that works.
    pub fn github_key_needs_attention(&self) -> Result<(), StoreError> {
        self.inner.with_overview_write(|conn| {
            self.note_removals(conn, now_ms())?;
            for id in records(conn, State::Live)? {
                conn.execute(
                    "UPDATE connections SET status='auth_required', health_state=?3,
                            generation=generation+1, updated_at_ms=?4
                     WHERE principal=?1 AND connection_id=?2 AND status IN ('active','degraded')",
                    (OWNER, &id, r#"{"reason":"credential_rejected"}"#, now_ms()),
                )?;
            }
            Ok(())
        })
    }

    /// The key left the vault: revoke the connections made for it. Returns the
    /// revoked ids, whose transports the caller drops.
    pub fn remove_github_key(&self) -> Result<Vec<String>, StoreError> {
        self.inner.with_overview_write(|conn| {
            let now = now_ms();
            self.note_removals(conn, now)?;
            let live = records(conn, State::Live)?;
            for id in &live {
                connections_store::revoke_connection_on_conn(conn, OWNER, id, now)?;
                set_state(conn, id, State::KeyGone, now)?;
                audit(conn, id, "auto_key_removed")?;
            }
            conn.execute(
                "UPDATE github_key_setups SET key_gone_at_ms=?1
                 WHERE outcome='connected' AND key_gone_at_ms IS NULL",
                [now],
            )?;
            Ok(live)
        })
    }

    /// Follow what happened to the connections since the last look: end the
    /// watches of the ones no longer in use. `watches_github` says whether this
    /// computer holds the GitHub watching role.
    pub fn end_github_key_watches(&self, watches_github: bool) -> Result<(), StoreError> {
        let any: bool = self.inner.with_read(|conn| {
            conn.query_row(
                "SELECT EXISTS(SELECT 1 FROM github_key_connections)",
                [],
                |row| row.get(0),
            )
        })?;
        if !any {
            return Ok(());
        }
        self.inner.with_overview_write(|conn| {
            self.note_removals(conn, now_ms())?;
            for state in [State::KeyGone, State::PersonRemoved] {
                for id in records(conn, state)? {
                    // An id in use again belongs to whoever made it anew.
                    let unused = stored(conn, &id)?
                        .is_none_or(|(status, _)| matches!(&*status, "revoked" | "disabled"));
                    if unused {
                        end_watches(conn, &id, watches_github)?;
                    }
                }
            }
            Ok(())
        })
    }

    /// The usable connections made for the key, with their app keys, and
    /// whether discovery has pinned every action they are polled or called for.
    pub fn github_key_connections(&self) -> Result<Vec<(String, String, bool)>, StoreError> {
        self.inner.with_read(|conn| {
            let mut found = Vec::new();
            for watching in &PLAN {
                if !serves(conn, watching.connection_id)? {
                    continue;
                }
                let mut pinned = true;
                for action in watching.invoke.iter().chain(watching.poll) {
                    pinned &=
                        built_in_connections::action_pinned(conn, watching.connection_id, action)?;
                }
                found.push((
                    watching.connection_id.to_owned(),
                    watching.app_key.to_owned(),
                    pinned,
                ));
            }
            Ok(found)
        })
    }

    /// Whether this connection was made for the person's key. A discovery that
    /// GitHub answers with 401 then reports the key to the vault.
    pub(crate) fn is_github_key_connection(
        &self,
        principal: &str,
        connection_id: &str,
    ) -> Result<bool, StoreError> {
        if principal != OWNER {
            return Ok(false);
        }
        self.inner.with_read(|conn| serves(conn, connection_id))
    }
}

#[cfg(test)]
#[path = "github_key_auto_tests.rs"]
mod tests;
