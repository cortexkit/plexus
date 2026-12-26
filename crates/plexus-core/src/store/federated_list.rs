use crate::federated::canonicalize_claim;
use crate::permissions::ListError;
use crate::scope::{ScopeReader, ScopeStatus};
use crate::storage::{parse_json_column, PlexusStore};
use crate::thread_protection::protect_current_thread;
use cortexkit_store::StoreError;
use rusqlite::OptionalExtension;
use serde_json::{json, Value};
use std::collections::BTreeSet;
use std::sync::Mutex;
use std::time::{Duration, Instant};
use subc_protocol::scope::RemoteClaim;

/// How many paired computers are asked about at once.
const PAIRINGS_AT_ONCE: usize = 4;
/// How long that may take for all of them together. A person waits for the list.
const PAIRINGS_BUDGET: Duration = Duration::from_secs(5);

/// By the peer's fingerprint and the pairing's id.
type Pairing = (String, String);

/// Which pairings have surely ended, and whether the state of any other is
/// unknown, because the daemon didn't answer in time or doesn't know it, or
/// because no thread could ask about it.
fn ended_pairings(
    reader: Option<&dyn ScopeReader>,
    pairings: BTreeSet<Pairing>,
    budget: Duration,
    protect: fn() -> std::io::Result<()>,
) -> (BTreeSet<Pairing>, bool) {
    let Some(reader) = reader else {
        return (BTreeSet::new(), !pairings.is_empty());
    };
    let deadline = Instant::now() + budget;
    let workers = pairings.len().min(PAIRINGS_AT_ONCE);
    let waiting = Mutex::new(pairings.into_iter());
    let result = Mutex::new((BTreeSet::new(), false));
    let not_started = |error: std::io::Error| {
        tracing::warn!(target: "governance", %error, "a thread that asks about pairings could not start");
    };
    let work = || loop {
        let next = waiting.lock().expect("pairings to ask about").next();
        let Some(pairing) = next else {
            return;
        };
        let description = (Instant::now() < deadline).then(|| {
            reader.describe_until(
                "reserved:callosum",
                &format!("fed-base:{}:{}", pairing.0, pairing.1),
                deadline,
            )
        });
        let mut result = result.lock().expect("answers about pairings");
        match description {
            Some(Ok(description)) if description.status == ScopeStatus::Live => {}
            Some(Ok(description))
                if description.status == ScopeStatus::Ended
                    || (description.status == ScopeStatus::NotLive
                        && description.owner_synced
                        && description.owner_configured) =>
            {
                result.0.insert(pairing);
            }
            _ => result.1 = true,
        }
    };
    std::thread::scope(|scope| {
        for _ in 0..workers {
            let started = std::thread::Builder::new()
                .name("plexus-pairings".into())
                .spawn_scoped(scope, || match protect() {
                    Ok(()) => work(),
                    Err(error) => not_started(error),
                });
            if let Err(error) = started {
                not_started(error);
            }
        }
    });
    let (ended, unknown) = result.into_inner().expect("answers about pairings");
    let mut waiting = waiting.into_inner().expect("pairings to ask about");
    (ended, unknown || waiting.next().is_some())
}

struct Row {
    id: String,
    fingerprint: String,
    pairing: String,
    peer_class: String,
    selector: String,
    claim: Option<RemoteClaim>,
    peer_name: String,
    owner: String,
    subject: String,
    scope: String,
    effect: String,
    granted_at_ms: i64,
    card_ref: String,
}

impl PlexusStore {
    /// Read labels for one revoke, without checking peer liveness or retiring
    /// any rows. Unavailable metadata must not prevent an operator from revoking.
    pub fn federated_revoke_labels(
        &self,
        id: &str,
    ) -> Result<Option<(String, String, String)>, StoreError> {
        let row: Option<(String, String, String, String, Option<String>)> =
            self.inner.with_read(|conn| {
                conn.query_row(
                    "SELECT f.peer_name, f.scope, f.effect, f.subject, c.app_key
                     FROM federated_rows f LEFT JOIN connections c
                       ON c.principal=f.owner_principal AND c.connection_id=f.subject
                     WHERE f.id=?1",
                    [id],
                    |row| {
                        Ok((
                            row.get(0)?,
                            row.get(1)?,
                            row.get(2)?,
                            row.get(3)?,
                            row.get(4)?,
                        ))
                    },
                )
                .optional()
            })?;
        Ok(row.map(|(peer, scope, effect, subject, app)| {
            let subject = match subject.as_str() {
                "web_search" => "Web search".into(),
                "code_search" => crate::code_search::DISPLAY_LABEL.into(),
                _ => app.map_or(subject, |app| {
                    crate::consent_card::service_label(self, &app)
                }),
            };
            let scope = if effect == "deny" {
                format!("block on {scope}")
            } else {
                scope
            };
            (peer, scope, subject)
        }))
    }

    pub(crate) fn list_federated_permissions(
        &self,
        reader: Option<&dyn ScopeReader>,
        now: i64,
    ) -> Result<Vec<Value>, ListError> {
        // Release the connection before describing: a revoke must never wait
        // for the daemon while holding the store's writer fence.
        let rows = self.federated_rows(None)?;
        let pairings = rows
            .iter()
            .map(|row| (row.fingerprint.clone(), row.pairing.clone()))
            .collect();
        let (ended, unavailable) =
            ended_pairings(reader, pairings, PAIRINGS_BUDGET, protect_current_thread);
        // Check every pairing before deciding the result. Confirmed-ended
        // rows must be journaled even if a different pairing is indeterminate.
        for row in &rows {
            if ended.contains(&(row.fingerprint.clone(), row.pairing.clone())) {
                self.inner.with_conn_fenced(|conn| {
                    self.delete_federated_row_on_conn(conn, &row.id, None, now)
                })?;
            }
        }
        if unavailable {
            return Err(ListError::LivenessUnavailable);
        }
        rows.into_iter()
            .filter(|row| !ended.contains(&(row.fingerprint.clone(), row.pairing.clone())))
            .map(|row| row.to_wire(self))
            .collect()
    }

    /// One federated row as `permissions.list` shows it, read without
    /// checking peer liveness, so a revoke can tell whether it removes a
    /// standing denial. `None` when no row has this id.
    pub fn federated_revoke_row(&self, id: &str) -> Result<Option<FederatedRevokeRow>, ListError> {
        let Some(row) = self.federated_rows(Some(id))?.into_iter().next() else {
            return Ok(None);
        };
        if row.effect != "deny" {
            return Ok(Some(FederatedRevokeRow::Allow));
        }
        row.to_wire(self)
            .map(|wire| Some(FederatedRevokeRow::Deny(wire)))
    }

    /// Every federated row, or the one with `id`, in id order.
    fn federated_rows(&self, id: Option<&str>) -> Result<Vec<Row>, StoreError> {
        self.inner.with_read(|conn| {
            conn.prepare(
                "SELECT id,peer_fingerprint,pairing_id,peer_class,selector,claim_json,
                    peer_name,owner_principal,subject,scope,effect,granted_at_ms,card_ref
                 FROM federated_rows WHERE ?1 IS NULL OR id=?1 ORDER BY id",
            )?
            .query_map([id], |row| {
                let claim: Option<String> = row.get(5)?;
                Ok(Row {
                    id: row.get(0)?,
                    fingerprint: row.get(1)?,
                    pairing: row.get(2)?,
                    peer_class: row.get(3)?,
                    selector: row.get(4)?,
                    claim: claim.as_deref().map(parse_json_column).transpose()?,
                    peer_name: row.get(6)?,
                    owner: row.get(7)?,
                    subject: row.get(8)?,
                    scope: row.get(9)?,
                    effect: row.get(10)?,
                    granted_at_ms: row.get(11)?,
                    card_ref: row.get(12)?,
                })
            })?
            .collect()
        })
    }
}

/// What a revoke of one federated row would remove.
pub enum FederatedRevokeRow {
    /// A standing allow.
    Allow,
    /// A standing denial, with its `permissions.list` row.
    Deny(Value),
}

impl Row {
    fn to_wire(&self, store: &PlexusStore) -> Result<Value, ListError> {
        let claim = canonicalize_claim(self.claim.as_ref()).map_err(|_| {
            crate::storage::StoreError::Backend("unsupported stored federated claim".into())
        })?;
        let mut holder = json!({
            "kind": "federated", "peer_fingerprint": self.fingerprint,
            "pairing_id": self.pairing, "peer_class": self.peer_class,
            "selector": self.selector,
        });
        if let Some(label) = claim.holder_label(&self.peer_name, &self.selector) {
            holder["label"] = json!(label);
        }
        if let Some(claim) = claim.claim {
            holder["claim"] = json!(claim);
        }
        let (subject, scope): (String, String) = match (self.owner.as_str(), self.subject.as_str())
        {
            ("", "web_search") => ("Web search".into(), "search the web".into()),
            ("", "code_search") => (
                crate::code_search::DISPLAY_LABEL.into(),
                "search public code".into(),
            ),
            _ => {
                let connection =
                    store
                        .connection(&self.owner, &self.subject)?
                        .ok_or_else(|| {
                            crate::storage::StoreError::Backend(
                                "federated subject connection missing".into(),
                            )
                        })?;
                let subject = crate::consent_card::service_label(store, &connection.app_key);
                let verb = if self.scope == "read" {
                    "read from"
                } else {
                    "make changes in"
                };
                let scope = format!("{verb} {subject}");
                (subject, scope)
            }
        };
        let mut wire = json!({
            "id": self.id, "holder": holder, "module": "plexus",
            "subject_label": subject, "scope": self.scope,
            "scope_label": if self.effect == "deny" { format!("never {scope}") } else { scope },
            "granted_at_ms": self.granted_at_ms, "card_ref": self.card_ref,
        });
        if self.effect == "deny" {
            wire["effect"] = json!("deny");
        }
        Ok(wire)
    }
}

#[cfg(test)]
#[path = "federated_list_tests.rs"]
mod tests;
