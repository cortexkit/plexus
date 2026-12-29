//! Deliver one complete press at a time, keeping its id across uncertain replies.

use super::{blocking_section, catalog_consumer, DaemonScopeReader, ModuleState};
use cortexkit_store::StoreError;
use plexus_core::storage::history_reports::{ReportKind, RuleNames};
use plexus_core::{consent_card::ConsentCards, storage::PlexusStore};
use std::{collections::BTreeMap, sync::Arc, time::Duration};
use tokio::sync::mpsc;

const BACKOFF_SECONDS: [i64; 5] = [5, 15, 30, 60, 300];

pub(super) struct RuleNameLookup {
    agents: tokio::task::JoinHandle<BTreeMap<String, String>>,
    pairings: tokio::task::JoinHandle<BTreeMap<(String, String), String>>,
    computer: Option<String>,
}

impl RuleNameLookup {
    pub(super) fn start(
        state: &ModuleState,
        connection: &str,
        reader: DaemonScopeReader,
        known_agents: BTreeMap<String, String>,
    ) -> Self {
        let holders = blocking_section(|| state.store().rule_holders_before_removal(connection))
            .unwrap_or_default();
        let file = state.runtime.catalog_consumer_connection_file.clone();
        let pairings =
            tokio::spawn(async move { reader.pairing_names(holders.pairings.into_iter()).await });
        let agents = tokio::spawn(async move {
            let fleet = catalog_consumer::EntorhinalFleet(file.as_deref());
            let ids: Vec<_> = holders
                .agents
                .iter()
                .map(String::as_str)
                .filter(|id| !known_agents.contains_key(*id))
                .collect();
            catalog_consumer::card_fleet_labels(&fleet, &ids).await
        });
        Self {
            agents,
            pairings,
            computer: state.runtime.machine_id.clone(),
        }
    }

    pub(super) async fn after_confirmation(mut self) -> RuleNames {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(1);
        let (agents, pairings) = tokio::join!(
            tokio::time::timeout_at(deadline, &mut self.agents),
            tokio::time::timeout_at(deadline, &mut self.pairings),
        );
        RuleNames {
            agents: agents.ok().and_then(Result::ok).unwrap_or_default(),
            pairings: pairings.ok().and_then(Result::ok).unwrap_or_default(),
            computer: self.computer.take(),
        }
    }
}

impl Drop for RuleNameLookup {
    fn drop(&mut self) {
        self.agents.abort();
        self.pairings.abort();
    }
}

fn pass(
    store: &PlexusStore,
    approvals: Option<&ConsentCards>,
    kind: ReportKind,
    now: i64,
) -> Result<Option<Duration>, StoreError> {
    let Some(report) = store.first_history_report(kind, now)? else {
        return Ok(None);
    };
    if report.try_at_ms > now {
        return Ok(Some(Duration::from_millis(
            report.try_at_ms.saturating_sub(now) as u64,
        )));
    }
    let declaration = approvals.and_then(|approvals| approvals.can_record_history(kind));
    if declaration == Some(false) {
        store.discard_history_reports(kind)?;
        return Ok(None);
    }
    let Some(approvals) = approvals.filter(|_| declaration == Some(true)) else {
        return retry(store, kind, &report.id, report.tries, now);
    };
    let Ok(body) = serde_json::from_str(&report.body) else {
        tracing::warn!(target: "consent", "An unreadable permission history report was dropped");
        store.finish_history_report(kind, &report.id)?;
        return Ok(Some(Duration::ZERO));
    };
    match approvals.report_history(kind, body) {
        Ok(reply) if reply["recorded"] == true => store.finish_history_report(kind, &report.id)?,
        // Only these two mean that the same bytes are refused again.
        Err(error)
            if matches!(
                error.code(),
                "invalid_params" | "elicitation_requester_refused"
            ) =>
        {
            tracing::warn!(target: "consent", code = %error.code(), "Approvals refused a permission history report for good");
            store.finish_history_report(kind, &report.id)?;
        }
        _ => {
            return retry(
                store,
                kind,
                &report.id,
                report.tries,
                plexus_core::storage::now_ms().max(now),
            )
        }
    }
    Ok(Some(Duration::ZERO))
}

fn retry(
    store: &PlexusStore,
    kind: ReportKind,
    id: &str,
    tries: u32,
    now: i64,
) -> Result<Option<Duration>, StoreError> {
    let seconds = BACKOFF_SECONDS[(tries as usize).min(BACKOFF_SECONDS.len() - 1)];
    store.retry_history_report(kind, id, now.saturating_add(seconds * 1000))?;
    Ok(Some(Duration::from_secs(seconds as u64)))
}

pub(super) fn spawn(
    state: Arc<ModuleState>,
    mut stop: mpsc::Receiver<()>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let store = state.store();
        let approvals = state.runtime.engine.consent_card_client();
        loop {
            let waits = blocking_section(|| {
                ReportKind::ALL.map(|kind| {
                    match pass(store, approvals, kind, plexus_core::storage::now_ms()) {
                        Ok(wait) => wait,
                        Err(_) => {
                            tracing::warn!(target: "consent", "Permission history could not be updated");
                            Some(Duration::from_secs(60))
                        }
                    }
                })
            });
            let wait = waits.into_iter().flatten().min();
            tokio::select! {
                biased;
                _ = stop.recv() => break,
                _ = store.history_report_ready() => {},
                _ = async {
                    match wait {
                        Some(wait) => tokio::time::sleep(wait).await,
                        None => std::future::pending::<()>().await,
                    }
                } => {},
            }
        }
    })
}

#[cfg(test)]
pub(crate) fn take_test_report(store: &PlexusStore, kind: ReportKind) -> Option<serde_json::Value> {
    let report = store
        .first_history_report(kind, plexus_core::storage::now_ms())
        .unwrap()?;
    store.finish_history_report(kind, &report.id).unwrap();
    Some(serde_json::from_str(&report.body).unwrap())
}

#[cfg(test)]
#[path = "history_reports_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "history_reports_samples.rs"]
mod samples;
