//! Reconcile the Basal-owned flow instance for each linked GitHub bot.

mod assets;
mod worker;

use crate::connector_home::ConnectorHome;
use cortexkit_store::StoreError;
use plexus_core::agent_registry::{AgentLookup, AgentRegistry, Residence};
use plexus_core::diag;
use plexus_core::github_identity::SubcPrefrontalRoutePeer;
use plexus_core::storage::{
    github_bot_package::{Decision, DecisionRow},
    PlexusStore,
};
use serde::Serialize;
use serde_json::{json, Value};
use std::{
    collections::{BTreeSet, HashMap},
    time::Duration,
};
use subc_protocol::ErrorBody;
use tokio::time::Instant;

pub(crate) use worker::{spawn, Runtime};

const CALL_BOUND: Duration = Duration::from_secs(3);
const HOUR: Duration = Duration::from_secs(3600);

trait Peer: Sync {
    fn call(&self, op: &str, params: Value, timeout: Duration) -> Result<Value, ErrorBody>;
}

impl Peer for SubcPrefrontalRoutePeer {
    fn call(&self, op: &str, params: Value, timeout: Duration) -> Result<Value, ErrorBody> {
        self.call_service_with_timeout(op, params, timeout)
    }
}

#[derive(Clone, Debug)]
struct Refusal {
    code: String,
    detail: Value,
}

impl Refusal {
    fn from_reply(reply: Value) -> Option<Self> {
        let body = reply
            .get("error")
            .or_else(|| reply.get("code").map(|_| &reply))?;
        Some(Self {
            code: body
                .get("code")
                .and_then(Value::as_str)
                .unwrap_or("malformed_refusal")
                .into(),
            detail: body.get("detail").cloned().unwrap_or(Value::Null),
        })
    }

    fn retryable(&self) -> bool {
        Self::retryable_code(&self.code) || self.detail["retryable"] == true
    }

    fn retryable_code(code: &str) -> bool {
        matches!(
            code,
            "version_pending"
                | "agent_moved"
                | "agent_archived"
                | "generation_conflict"
                | "generation_stale"
                | "not_found"
                | "unavailable"
        )
    }
}

enum Call {
    Applied,
    Refused(Refusal),
    NotHome,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize)]
struct Counts {
    ensured: usize,
    removed: usize,
    pending: usize,
    failing: usize,
}

impl Counts {
    fn include(&mut self, row: &DecisionRow) {
        match (row.acked, row.decision, row.last_code.as_deref()) {
            (true, Decision::Ensure, _) => self.ensured += 1,
            (true, Decision::Remove, _) => self.removed += 1,
            (false, _, None | Some("version_pending" | "agent_moved" | "agent_archived")) => {
                self.pending += 1
            }
            (false, _, _) => self.failing += 1,
        }
    }
}

#[derive(Default)]
struct Progress {
    registered: bool,
    reported_pending: bool,
    warned: HashMap<(String, String), Instant>,
}

impl Progress {
    fn report_refusal(&mut self, agent: &str, code: &str) {
        match code {
            "version_pending" => {
                if !self.reported_pending {
                    diag!(info governance: "GitHub bot package version is awaiting Basal approval");
                    self.reported_pending = true;
                }
            }
            "agent_moved" | "agent_archived" => {}
            _ => {
                let key = (agent.to_owned(), code.to_owned());
                if let std::collections::hash_map::Entry::Vacant(entry) = self.warned.entry(key) {
                    entry.insert(Instant::now());
                    diag!(warn governance: "GitHub bot package decision for {agent} refused by Basal: {code}");
                }
            }
        }
    }
}

struct Pass<'a> {
    store: &'a PlexusStore,
    registry: &'a dyn AgentRegistry,
    home: &'a ConnectorHome,
    peer: &'a dyn Peer,
    progress: &'a mut Progress,
    registration_refusal: Option<Refusal>,
    retry: bool,
}

impl Pass<'_> {
    fn run(&mut self) -> Result<(Counts, bool), StoreError> {
        if !self.home.held() {
            return Ok((Counts::default(), false));
        }
        self.progress.warned.retain(|_, at| at.elapsed() < HOUR);
        let linked = self.store.github_bot_package_linked_agents()?;
        let mut rows = self.store.github_bot_package_decisions()?;
        let candidates: BTreeSet<_> = linked.iter().chain(rows.keys()).cloned().collect();
        for agent in candidates {
            if !self.home.held() {
                break;
            }
            let row = rows.get(&agent);
            let has_link = linked.contains(&agent);
            if !has_link && row.is_none_or(|row| row.decision == Decision::Remove && row.acked) {
                continue;
            }
            let Some(desired) = self.desired(&agent, has_link) else {
                // A missing verdict is not a removal, even when a binding disappeared.
                self.retry |= row.is_some_and(|row| {
                    !row.acked && row.last_code.as_deref().is_none_or(Refusal::retryable_code)
                });
                continue;
            };
            let version = match desired {
                Decision::Ensure => assets::CURRENT.number,
                Decision::Remove => {
                    let Some(row) = row else { continue };
                    if row.decision == Decision::Remove && row.acked {
                        continue;
                    }
                    row.version
                }
            };
            let mut row = match row {
                Some(row) if row.decision == desired && row.version == version => row.clone(),
                old => {
                    let Some(generation) = old.map_or(Some(1), |row| row.generation.checked_add(1))
                    else {
                        self.progress.report_refusal(&agent, "generation_exhausted");
                        continue;
                    };
                    let row = DecisionRow {
                        decision: desired,
                        version,
                        generation,
                        acked: false,
                        last_code: None,
                    };
                    if !self.home.held() {
                        break;
                    }
                    self.store.save_github_bot_package_decision(&agent, &row)?;
                    row
                }
            };
            if !row.acked {
                self.apply(&agent, &mut row)?;
            }
            rows.insert(agent, row);
        }
        let mut counts = Counts::default();
        rows.values().for_each(|row| counts.include(row));
        Ok((counts, self.retry))
    }

    fn desired(&self, agent: &str, linked: bool) -> Option<Decision> {
        let status = self.registry.lookup(agent);
        if matches!(status, AgentLookup::Unknown | AgentLookup::Unavailable) || !self.home.held() {
            return None;
        }
        match self.registry.residence(agent) {
            Residence::Unknown => None,
            Residence::Local if linked && status == AgentLookup::Known => Some(Decision::Ensure),
            Residence::Local | Residence::Remote | Residence::Archived => Some(Decision::Remove),
        }
    }

    fn call(&self, op: &str, params: Value) -> Call {
        let started = Instant::now();
        let Ok(permit) = self.home.begin_act() else {
            return Call::NotHome;
        };
        let timeout = permit.as_ref().map_or(CALL_BOUND, |(_, remaining)| {
            CALL_BOUND.min(remaining.saturating_sub(started.elapsed()))
        });
        if timeout.is_zero() {
            return Call::NotHome;
        }
        let result = self.peer.call(op, params, timeout);
        drop(permit);
        match result {
            Ok(reply) => Refusal::from_reply(reply).map_or(Call::Applied, Call::Refused),
            Err(error) => Call::Refused(Refusal {
                code: error.code,
                detail: error.detail.unwrap_or(Value::Null),
            }),
        }
    }

    fn register(&mut self) -> Call {
        if self.progress.registered {
            return Call::Applied;
        }
        if let Some(refusal) = self.registration_refusal.clone() {
            return Call::Refused(refusal);
        }
        let call = self.call(
            "package.register",
            json!({
                "manifest": assets::CURRENT.manifest, "script": assets::CURRENT.script,
            }),
        );
        match &call {
            Call::Applied => self.progress.registered = true,
            Call::Refused(refusal) => self.registration_refusal = Some(refusal.clone()),
            Call::NotHome => {}
        }
        call
    }

    fn apply(&mut self, agent: &str, row: &mut DecisionRow) -> Result<(), StoreError> {
        let mut retried_stale = false;
        let mut retried_conflict = false;
        let mut retried_not_found = false;
        loop {
            let call = match row.decision {
                Decision::Ensure => {
                    match self.register() {
                        Call::Applied => {}
                        Call::Refused(refusal) => {
                            self.retry = true;
                            return self.record_refusal(agent, row, &refusal);
                        }
                        Call::NotHome => return Ok(()),
                    }
                    self.call(
                        "flow.instance.ensure",
                        json!({
                            "package": assets::PACKAGE, "agent_id": agent,
                            "version": row.version, "generation": row.generation,
                        }),
                    )
                }
                Decision::Remove => self.call(
                    "flow.instance.remove",
                    json!({
                        "package": assets::PACKAGE, "agent_id": agent, "generation": row.generation,
                    }),
                ),
            };
            let refusal = match call {
                Call::Applied => {
                    row.acked = true;
                    row.last_code = None;
                    self.store.save_github_bot_package_decision(agent, row)?;
                    diag!(info governance: "GitHub bot package applied for {agent}: {} v{} generation {}",
                        row.decision.as_str(), row.version, row.generation);
                    return Ok(());
                }
                Call::NotHome => return Ok(()),
                Call::Refused(refusal) => refusal,
            };
            let new_generation = match refusal.code.as_str() {
                "generation_stale" => refusal.detail["current"]
                    .as_i64()
                    .filter(|&current| current >= row.generation)
                    .and_then(|current| current.checked_add(1)),
                "generation_conflict" if !retried_conflict => row.generation.checked_add(1),
                "not_found" if row.decision == Decision::Ensure => {
                    self.progress.registered = false;
                    if !retried_not_found {
                        retried_not_found = true;
                        continue;
                    }
                    None
                }
                _ => None,
            };
            if let Some(generation) = new_generation {
                // Persist the replacement generation before it can reach Basal.
                row.generation = generation;
                row.last_code = None;
                self.store.save_github_bot_package_decision(agent, row)?;
                if refusal.code == "generation_conflict" {
                    retried_conflict = true;
                    continue;
                }
                if !retried_stale {
                    retried_stale = true;
                    continue;
                }
            }
            self.retry |= refusal.retryable();
            return self.record_refusal(agent, row, &refusal);
        }
    }

    fn record_refusal(
        &mut self,
        agent: &str,
        row: &mut DecisionRow,
        refusal: &Refusal,
    ) -> Result<(), StoreError> {
        self.progress.report_refusal(agent, &refusal.code);
        if row.last_code.as_deref() != Some(&refusal.code) {
            row.last_code = Some(refusal.code.clone());
            self.store.save_github_bot_package_decision(agent, row)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests;
