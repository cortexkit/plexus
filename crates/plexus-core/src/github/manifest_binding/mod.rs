//! Repository discovery and the durable propose → card → activation → bind
//! sequence. The approving device (phone or desktop) never authorizes a bind
//! here: only the vault's stored version and its fleet activation verdict do.

pub mod wire;

use crate::{
    credentials::{CkcredRoutePeer, InstallationRepositoriesFailure},
    github::control::InstallationReader,
    storage::{
        github_bot_grants::RoutingMode, github_bot_reads_store::BotReadAdmission,
        github_manifest_binding::BindingRecord, github_store::GithubHandle, PlexusStore,
    },
};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use wire::{ActiveStatus, Failure, GrantsProposal, Notice, Proposal, Remedy};

pub const DISCOVERY_INTERVAL: std::time::Duration = std::time::Duration::from_secs(15 * 60);

pub enum CardRequest<'a> {
    Available,
    File {
        handle: &'a GithubHandle,
        proposal: &'a Proposal,
    },
    Get {
        card_id: &'a str,
        statement_b64url: &'a str,
    },
    Await {
        card_id: &'a str,
        statement_b64url: &'a str,
        timeout_ms: u64,
    },
    Withdraw {
        card_id: &'a str,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CardState {
    Pending,
    Approved,
    Declined,
    Expired,
    Withdrawn,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CardReply {
    KindNotAvailable,
    Available,
    Filed(String),
    Conflict,
    State(CardState),
    Withdrawn,
}

pub trait BindingCards {
    /// Filing must deduplicate by statement bytes, including across a lost reply
    /// or a crash before the returned card id is saved locally. Reads must
    /// verify the card's statement bytes before returning its state.
    fn manifest_binding_card(&self, request: CardRequest<'_>) -> Result<CardReply, String>;
}

fn card_error(reply: Result<CardReply, String>) -> String {
    reply
        .err()
        .unwrap_or_else(|| "manifest_binding_card_reply_invalid".into())
}

#[derive(Default)]
pub struct Progress {
    disabled_logged_at: Option<i64>,
    logged: BTreeSet<String>,
    card_retries: BTreeMap<(CardOp, String), CardRetry>,
    // Keep the last proposal time for each identity mismatch streak. Wakes
    // can trigger discovery before the regular timer, but cannot rush a retry.
    stopped_agents: BTreeMap<String, i64>,
    stopped: bool,
    ask_again_soon: bool,
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum CardOp {
    File,
    Read,
    Withdraw,
}

impl CardOp {
    fn label(self) -> &'static str {
        match self {
            Self::File => "file",
            Self::Read => "read",
            Self::Withdraw => "withdraw",
        }
    }
}

struct CardRetry {
    delay_ms: i64,
    next_at: i64,
}

impl Progress {
    pub fn stopped(&self) -> bool {
        self.stopped
    }

    /// Whether the last grants-mode discovery got a refusal that ends by
    /// itself, so that the next one shouldn't wait for the regular interval.
    pub fn ask_again_soon(&self) -> bool {
        self.ask_again_soon
    }
}

pub struct ApprovalPass<'a> {
    pub store: &'a PlexusStore,
    pub vault: &'a dyn CkcredRoutePeer,
    pub cards: &'a dyn BindingCards,
    pub reader: &'a dyn InstallationReader,
    /// Whether Agents and Projects confirms that this Fonso lives on this
    /// computer now, and no move has frozen its bot here. A bot whose Fonso
    /// lives elsewhere, or can't be placed, is skipped, so that only one
    /// computer reads its installation or files its cards.
    pub lives_here: &'a dyn Fn(&str) -> bool,
    pub progress: &'a mut Progress,
}

/// The routing mode changed, or a definite vault refusal stopped the pass.
const PASS_STOPPED: &str = "binding_pass_stopped";

enum InstallationFailure {
    Stopped,
    NotLocal,
    Store,
    Repository(String),
}

impl InstallationFailure {
    fn code(&self) -> &str {
        match self {
            Self::Stopped => PASS_STOPPED,
            Self::NotLocal => crate::github::control::AGENT_NOT_LOCAL,
            Self::Store => "store_error",
            Self::Repository(code) => code,
        }
    }
}

impl From<String> for InstallationFailure {
    fn from(code: String) -> Self {
        Self::Repository(code)
    }
}

impl From<&str> for InstallationFailure {
    fn from(code: &str) -> Self {
        Self::Repository(code.into())
    }
}

impl ApprovalPass<'_> {
    fn admitted(&self) -> bool {
        match self.store.github_bot_routing_mode() {
            RoutingMode::Policy => !self.progress.stopped,
            RoutingMode::Fenced => false,
            RoutingMode::Grants => true,
        }
    }

    /// Log a bot's installation problem, or the problem of one of its
    /// repositories, once per process.
    fn log_once(&mut self, key: String, handle: &str, repository: Option<&str>, code: &str) {
        if self.progress.logged.insert(key) {
            match repository {
                Some(repository) => {
                    tracing::warn!(
                        target: "governance",
                        refusal_code = %code,
                        app_handle_id = %handle,
                        %repository,
                        "manifest binding refused for a repository"
                    )
                }
                None => tracing::warn!(
                    target: "governance",
                    refusal_code = %code,
                    app_handle_id = %handle,
                    "manifest binding refused for a bot"
                ),
            }
        }
    }

    fn failure(
        &mut self,
        failure: Failure,
        record: Option<&mut BindingRecord>,
        now: i64,
    ) -> Result<(), String> {
        if failure.code() == "one_tap_disabled" {
            if self
                .progress
                .disabled_logged_at
                .is_none_or(|last| now.saturating_sub(last) >= 3_600_000)
            {
                tracing::info!(target: "governance", "manifest binding is off: one_tap_disabled");
                self.progress.disabled_logged_at = Some(now);
            }
            return Ok(());
        }
        match failure.remedy() {
            Remedy::Retry => {}
            Remedy::TerminalRepository => {
                if let Some(record) = record {
                    record.state = "terminal".into();
                    self.save(record, None)?;
                    self.log_once(
                        format!(
                            "{}:{}:{}",
                            record.app_handle_id,
                            record.repository,
                            failure.code()
                        ),
                        &record.app_handle_id,
                        Some(&record.repository),
                        failure.code(),
                    );
                }
            }
            Remedy::StopAgent => {
                if let Some(record) = record.filter(|record| {
                    self.progress
                        .stopped_agents
                        .insert(record.agent_id.clone(), now)
                        .is_none()
                }) {
                    tracing::error!(
                        target: "governance",
                        app_handle_id = %record.app_handle_id,
                        refusal_code = %failure.code(),
                        "manifest binding stopped for a bot"
                    );
                }
            }
            Remedy::Stop => {
                self.progress.stopped = true;
                tracing::error!(
                    target: "governance",
                    refusal_code = %failure.code(),
                    "manifest binding stopped"
                );
            }
        }
        Ok(())
    }

    fn clear_agent_stop(&mut self, record: &BindingRecord) {
        if self
            .progress
            .stopped_agents
            .remove(&record.agent_id)
            .is_some()
        {
            tracing::info!(
                target: "governance",
                app_handle_id = %record.app_handle_id,
                "manifest binding stop cleared"
            );
        }
    }

    fn call<T: serde::de::DeserializeOwned>(
        &self,
        method: &str,
        params: Value,
    ) -> Result<T, Failure> {
        if !self.admitted() {
            return Err(Failure::Transport(PASS_STOPPED.into()));
        }
        let reply = self
            .vault
            .manifest_call(method, params)
            .map_err(|_| Failure::Transport("vault_unavailable".into()))?;
        wire::response(reply)
    }

    fn save(&self, record: &mut BindingRecord, event: Option<&str>) -> Result<(), String> {
        if !self.admitted() {
            return Err(PASS_STOPPED.into());
        }
        if !self
            .store
            .save_github_manifest_binding(record, event)
            .map_err(|_| "store_error")?
        {
            return Err("proposal_changed".into());
        }
        record.revision += 1;
        Ok(())
    }

    fn close_policy_bound(&mut self, record: &BindingRecord) -> Result<bool, String> {
        if self
            .store
            .github_manifest_repository_handle(&record.repository)
            .map_err(|_| "store_error")?
            .as_deref()
            != Some(&record.app_handle_id)
            || !self.admitted()
            || !self
                .store
                .close_policy_bound_manifest(record)
                .map_err(|_| "store_error")?
        {
            return Ok(false);
        }
        self.clear_card_retries(record);
        tracing::info!(
            target: "governance",
            repository = %record.repository,
            agent_id = %record.agent_id,
            card_id = %record.card_id.as_deref().unwrap_or("none"),
            "manifest binding: policy already bound the repository"
        );
        Ok(true)
    }

    fn card_due(&self, op: CardOp, id: &str, now: i64) -> bool {
        self.progress
            .card_retries
            .get(&(op, id.into()))
            .is_none_or(|retry| now >= retry.next_at)
    }

    fn clear_card_retries(&mut self, record: &BindingRecord) {
        if let Some(id) = &record.card_id {
            self.progress
                .card_retries
                .remove(&(CardOp::Read, id.clone()));
            self.progress
                .card_retries
                .remove(&(CardOp::Withdraw, id.clone()));
        }
        if let Some(id) = &record.proposal_id {
            self.progress
                .card_retries
                .remove(&(CardOp::File, id.clone()));
        }
    }

    fn card_recovered(&mut self, op: CardOp, id: &str, record: &BindingRecord) {
        if self
            .progress
            .card_retries
            .remove(&(op, id.into()))
            .is_some()
        {
            tracing::info!(
                target: "governance",
                operation = op.label(),
                repository = %record.repository,
                card = %id,
                agent_id = %record.agent_id,
                "manifest binding card recovered"
            );
        }
    }

    fn card_failed(
        &mut self,
        op: CardOp,
        record: &mut BindingRecord,
        code: &str,
        now: i64,
    ) -> Result<(), String> {
        let expired = op != CardOp::File && code == "elicitation_not_found";
        if expired || code == "manifest_binding_card_reply_invalid" {
            record.state = if expired { "expired" } else { "terminal" }.into();
            let event = if expired {
                "github_manifest_expired"
            } else {
                code
            };
            self.save(record, Some(event))?;
            self.clear_card_retries(record);
            tracing::warn!(
                target: "governance",
                operation = op.label(),
                repository = %record.repository,
                card_id = %record.card_id.as_deref().unwrap_or("none"),
                agent_id = %record.agent_id,
                refusal_code = %code,
                "manifest binding card settled without an answer"
            );
            return Ok(());
        }

        let id = match op {
            CardOp::File => record.proposal_id.as_deref(),
            CardOp::Read | CardOp::Withdraw => record.card_id.as_deref(),
        }
        .ok_or("manifest_binding_card_identity_missing")?;
        let key = (op, id.to_owned());
        let delay_ms = if let Some(retry) = self.progress.card_retries.get(&key) {
            (2 * retry.delay_ms).min(600_000)
        } else {
            tracing::warn!(
                target: "governance",
                operation = op.label(),
                repository = %record.repository,
                card = %id,
                agent_id = %record.agent_id,
                refusal_code = %code,
                "manifest binding card failed; retrying with backoff"
            );
            30_000
        };
        self.progress.card_retries.insert(
            key,
            CardRetry {
                delay_ms,
                next_at: now.saturating_add(delay_ms),
            },
        );
        Ok(())
    }

    /// A complete installation snapshot from one vault read. `None` means
    /// all-repository access and must never be treated as an empty list.
    fn installation(
        &mut self,
        handle: &GithubHandle,
        now: i64,
    ) -> Result<Option<Vec<String>>, InstallationFailure> {
        if !self.admitted() {
            return Err(InstallationFailure::Stopped);
        }
        if !matches!(
            self.store
                .reserve_github_bot_read(&handle.app_handle_id, 1, now)
                .map_err(|_| InstallationFailure::Store)?,
            BotReadAdmission::Reserved
        ) {
            return Err("bot_read_budget_exhausted".into());
        }
        let listing = self
            .reader
            .repositories(&handle.credential_reference)
            .map_err(|code| {
                if code == InstallationRepositoriesFailure::TooMany.code() {
                    // The wire samples require `installation_too_large` when
                    // the installation listing exceeds the repository cap.
                    InstallationFailure::from("installation_too_large")
                } else {
                    InstallationFailure::from(code)
                }
            })?;
        if !self.admitted() {
            return Err(InstallationFailure::Stopped);
        }
        // The vault read can last long enough for the Fonso to move away.
        if !(self.lives_here)(&handle.agent_id) {
            return Err(InstallationFailure::NotLocal);
        }
        match listing.repository_selection.as_str() {
            "all" => {
                self.log_once(
                    format!("all:{}", handle.app_handle_id),
                    &handle.app_handle_id,
                    None,
                    "installation_all",
                );
                return Ok(None);
            }
            "selected" => {}
            _ => return Err("installation_selection_missing".into()),
        }
        if listing.total_count > 1000 || listing.total_count != listing.repositories.len() as u64 {
            return Err("installation_count_invalid".into());
        }
        let mut repositories = BTreeSet::new();
        for repository in listing.repositories {
            let name = repository.full_name;
            crate::github::resolver::split_repository(&name)
                .map_err(|_| "installation_repository_invalid")?;
            if !repositories.insert(crate::github::canonical_repository(&name)) {
                return Err("installation_duplicate".into());
            }
        }
        Ok(Some(repositories.into_iter().collect()))
    }

    pub fn discover(&mut self, now: i64) -> Result<(), String> {
        match self.store.github_bot_routing_mode() {
            RoutingMode::Grants => return self.discover_grants(now),
            RoutingMode::Fenced => return Ok(()),
            RoutingMode::Policy => {}
        }
        if !self.admitted() {
            return Ok(());
        }
        // A conflict may have no local card to check for expiry. Retire it
        // before selecting a waiter, even if its installation cannot be read.
        for mut record in self
            .store
            .github_manifest_bindings()
            .map_err(|_| "store_error")?
        {
            if record.present
                && record.state == "card_conflict"
                && record.expires_at_ms.is_some_and(|expiry| expiry <= now)
            {
                record.state = "expired".into();
                self.save(&mut record, Some("github_manifest_expired"))?;
            }
        }
        let available = matches!(
            self.cards.manifest_binding_card(CardRequest::Available),
            Ok(CardReply::Available)
        );
        let handles = self
            .store
            .github_manifest_handles()
            .map_err(|_| "store_error")?;
        // An unanswered proposal of a bot that isn't set up here must not hold
        // back this computer's own bots, so place those Fonsos too.
        let proposed = self
            .store
            .github_manifest_bindings()
            .map_err(|_| "store_error")?
            .into_iter()
            .filter(|r| r.present && matches!(r.state.as_str(), "pending" | "card_conflict"))
            .map(|r| r.agent_id);
        let elsewhere: BTreeSet<_> = handles
            .iter()
            .map(|handle| handle.agent_id.clone())
            .chain(proposed)
            .collect::<BTreeSet<_>>()
            .into_iter()
            .filter(|agent| !(self.lives_here)(agent))
            .collect();
        for handle in handles {
            if !self.admitted() {
                break;
            }
            if elsewhere.contains(&handle.agent_id) {
                continue;
            }
            let installation = match self.installation(&handle, now) {
                Ok(Some(repositories)) => repositories,
                Ok(None) | Err(InstallationFailure::NotLocal) => continue,
                Err(error) => {
                    let code = error.code();
                    self.log_once(
                        format!("{}:{code}", handle.app_handle_id),
                        &handle.app_handle_id,
                        None,
                        code,
                    );
                    continue;
                }
            };
            if !self.admitted() {
                break;
            }
            self.store
                .observe_github_manifest_installation(&handle, &installation)
                .map_err(|_| "store_error")?;
            let records = self
                .store
                .github_manifest_bindings()
                .map_err(|_| "store_error")?;
            for repository in &installation {
                let mut record = records
                    .iter()
                    .find(|r| {
                        r.app_handle_id == handle.app_handle_id && r.repository == *repository
                    })
                    .cloned()
                    .unwrap_or_else(|| BindingRecord::observed(&handle, repository));
                let owner = self
                    .store
                    .github_manifest_repository_handle(&record.repository)
                    .map_err(|_| "store_error")?;
                if let Some(owner) = owner {
                    // An App may be installed on a repository that belongs to
                    // another Fonso's bot. Nobody has to act on that.
                    if owner != handle.app_handle_id
                        && record.state != "terminal"
                        && self.progress.logged.insert(format!(
                            "other:{}:{}",
                            handle.app_handle_id, record.repository
                        ))
                    {
                        tracing::info!(
                            target: "governance",
                            app_handle_id = %handle.app_handle_id,
                            repository = %record.repository,
                            holder_app_handle_id = %owner,
                            "manifest binding: repository_bound_elsewhere"
                        );
                    }
                    continue;
                }
                if record.agent_id != handle.agent_id
                    || matches!(
                        record.state.as_str(),
                        "declined" | "expired" | "terminal" | "bound"
                    )
                {
                    continue;
                }
                if record.state == "awaiting_active" {
                    continue;
                }
                if self.card_settlement(&mut record, now)? || record.card_approved {
                    continue;
                }
                if self
                    .progress
                    .stopped_agents
                    .get(&record.agent_id)
                    .is_some_and(|last| {
                        now.saturating_sub(*last) < DISCOVERY_INTERVAL.as_millis() as i64
                    })
                {
                    continue;
                }
                // Proposals share a base manifest version, so approving one
                // supersedes the others. Keep one owner decision outstanding;
                // the store orders existing waiters by handle and repository.
                // A stopped agent's unfiled proposal cannot reach the owner,
                // but a filed or conflicted card can still settle.
                let waiting = self
                    .store
                    .github_manifest_bindings()
                    .map_err(|_| "store_error")?
                    .into_iter()
                    .find(|r| {
                        r.present
                            && !elsewhere.contains(&r.agent_id)
                            && match r.state.as_str() {
                                "card_conflict" => true,
                                "pending" => {
                                    r.card_id.is_some()
                                        || !self.progress.stopped_agents.contains_key(&r.agent_id)
                                }
                                _ => false,
                            }
                    });
                if waiting.is_some_and(|r| {
                    r.app_handle_id != record.app_handle_id || r.repository != record.repository
                }) {
                    continue;
                }
                // Do not create a vault proposal unless its statement can be
                // put in front of the owner. No generic card can substitute.
                if (record.state == "card_conflict" && record.card_id.is_none())
                    || (record.card_id.is_none()
                        && record
                            .proposal_id
                            .as_deref()
                            .is_some_and(|id| !self.card_due(CardOp::File, id, now)))
                    || !available
                    || !self.admitted()
                    || !(self.lives_here)(&handle.agent_id)
                {
                    continue;
                }
                let slug = handle
                    .credential_reference
                    .strip_prefix("github_app:")
                    .filter(|s| !s.is_empty())
                    .ok_or("app_slug_missing")?;
                let params = json!({
                    "agent_id": handle.agent_id,
                    "app_id": handle.app_id,
                    "app_slug": slug,
                    "repo": record.repository,
                });
                if let Some(last) = self.progress.stopped_agents.get_mut(&record.agent_id) {
                    *last = now;
                }
                match self.call::<Proposal>("manifest.propose_binding", params) {
                    Ok(proposal) => {
                        let statement_matches = proposal
                            .statement(&handle.agent_id, slug, &record.repository)
                            .is_ok();
                        if !statement_matches || proposal.expires_at_ms <= now {
                            self.failure(Failure::InvalidReply, None, now)?;
                            break;
                        }
                        self.clear_agent_stop(&record);
                        if record.proposal_id.as_deref() != Some(&proposal.proposal_id) {
                            if record.card_id.is_some() && !self.withdraw_card(&mut record, now)? {
                                continue;
                            }
                            self.clear_card_retries(&record);
                            record.proposal_id = Some(proposal.proposal_id.clone());
                            record.manifest_version = Some(proposal.manifest_version);
                            record.manifest_sha256 = Some(proposal.manifest_sha256.clone());
                            record.statement_b64url = Some(proposal.statement_b64url.clone());
                            record.expires_at_ms = Some(proposal.expires_at_ms);
                            record.state = "pending".into();
                            record.card_id = None;
                            record.card_approved = false;
                            self.save(&mut record, Some("github_manifest_proposed"))?;
                        }
                        if record.card_id.is_none()
                            && record.state != "card_conflict"
                            && self.admitted()
                            && self.store.github_bot_routing_mode() == RoutingMode::Policy
                            && (self.lives_here)(&handle.agent_id)
                        {
                            let filed = self.cards.manifest_binding_card(CardRequest::File {
                                handle: &handle,
                                proposal: &proposal,
                            });
                            match filed {
                                Ok(CardReply::Filed(id)) if !id.is_empty() => {
                                    self.card_recovered(
                                        CardOp::File,
                                        &proposal.proposal_id,
                                        &record,
                                    );
                                    record.card_id = Some(id);
                                    self.save(&mut record, Some("github_manifest_card_filed"))?;
                                }
                                Ok(CardReply::Conflict) => {
                                    self.card_recovered(
                                        CardOp::File,
                                        &proposal.proposal_id,
                                        &record,
                                    );
                                    // Another session already holds the card for
                                    // this statement. Filing again cannot help. If
                                    // the owner approves, the vault stores a new
                                    // manifest version and its `manifest.watch`
                                    // notice carries that version, which `notice`
                                    // matches against this record.
                                    record.state = "card_conflict".into();
                                    self.save(&mut record, None)?;
                                    self.log_once(
                                        format!(
                                            "card-conflict:{}:{}",
                                            handle.app_handle_id, record.repository
                                        ),
                                        &handle.app_handle_id,
                                        Some(&record.repository),
                                        "elicitation_request_conflict",
                                    );
                                }
                                reply => self.card_failed(
                                    CardOp::File,
                                    &mut record,
                                    &card_error(reply),
                                    now,
                                )?,
                            }
                        }
                    }
                    // The vault already maps this repository to this agent in a
                    // stored version, so no card is needed: bind once that
                    // version is active everywhere.
                    Err(Failure::Domain(ref refusal))
                        if refusal.code == "already_bound" && refusal.remedy() == Remedy::Retry =>
                    {
                        self.clear_agent_stop(&record);
                        // A card cannot attest to a different vault commitment.
                        if record.card_id.is_some()
                            && (record.manifest_version != refusal.version
                                || record.manifest_sha256 != refusal.manifest_sha256)
                            && !self.withdraw_card(&mut record, now)?
                        {
                            continue;
                        }
                        self.clear_card_retries(&record);
                        record.manifest_version = refusal.version;
                        record.manifest_sha256 = refusal.manifest_sha256.clone();
                        record.state = "awaiting_active".into();
                        self.save(&mut record, None)?;
                    }
                    Err(failure) => self.failure(failure, Some(&mut record), now)?,
                }
            }
        }
        self.follow_ready(now)
    }

    fn discover_grants(&mut self, now: i64) -> Result<(), String> {
        let store = self.store;
        let grants_mode = || store.github_bot_routing_mode() == RoutingMode::Grants;
        self.progress.ask_again_soon = false;
        if !grants_mode() {
            return Ok(());
        }
        for handle in self
            .store
            .github_manifest_handles()
            .map_err(|_| "store_error")?
        {
            if !(self.lives_here)(&handle.agent_id) {
                continue;
            }
            let installation = match self.installation(&handle, now) {
                Ok(Some(repositories)) => repositories,
                Ok(None) | Err(InstallationFailure::NotLocal) => continue,
                Err(error) => {
                    tracing::warn!(
                        target: "governance",
                        refusal_code = %error.code(),
                        "manifest binding could not read a bot's installation"
                    );
                    continue;
                }
            };
            if !grants_mode() {
                break;
            }
            self.store
                .observe_github_manifest_installation(&handle, &installation)
                .map_err(|_| "store_error")?;
            let records = self
                .store
                .github_manifest_bindings()
                .map_err(|_| "store_error")?;
            let slug = handle
                .credential_reference
                .strip_prefix("github_app:")
                .filter(|s| !s.is_empty())
                .ok_or("app_slug_missing")?;
            for repository in installation {
                if !grants_mode() {
                    return Ok(());
                }
                if self
                    .store
                    .github_manifest_repository_handle(&repository)
                    .map_err(|_| "store_error")?
                    .as_deref()
                    == Some(&handle.app_handle_id)
                {
                    continue;
                }
                let mut record = records
                    .iter()
                    .find(|r| r.app_handle_id == handle.app_handle_id && r.repository == repository)
                    .cloned()
                    .unwrap_or_else(|| BindingRecord::observed(&handle, &repository));
                if !(self.lives_here)(&handle.agent_id) {
                    break;
                }
                let reply = self
                    .vault
                    .manifest_call(
                        "manifest.propose_binding",
                        json!({
                            "agent_id": handle.agent_id,
                            "app_id": handle.app_id,
                            "app_slug": slug,
                            "repo": repository,
                        }),
                    )
                    .map_err(|_| Failure::Transport("vault_unavailable".into()))
                    .and_then(GrantsProposal::decode);
                if !grants_mode() {
                    return Ok(());
                }
                let previous = record.clone();
                record.proposal_id = None;
                record.card_id = None;
                record.manifest_version = None;
                record.manifest_sha256 = None;
                record.statement_b64url = None;
                record.expires_at_ms = None;
                record.card_approved = false;
                self.progress.ask_again_soon |= match &reply {
                    Ok(_) | Err(Failure::InvalidReply) => false,
                    // By class, not by code: the vault may add codes.
                    Err(Failure::Domain(refusal)) => refusal.class == "transient",
                    Err(failure) => failure.remedy() == Remedy::Retry,
                };
                let event = match reply {
                    Ok(GrantsProposal::Pending {
                        proposal_id,
                        card_id,
                        ..
                    }) => {
                        record.proposal_id = Some(proposal_id);
                        record.card_id = card_id;
                        record.state = "pending".into();
                        Some("github_manifest_proposed".to_owned())
                    }
                    Ok(GrantsProposal::AlreadyBound) => {
                        record.state = "awaiting_active".into();
                        None
                    }
                    Err(Failure::Domain(refusal)) => {
                        record.state = "observed".into();
                        Some(match refusal.code.as_str() {
                            "holder_not_bound" => "github_manifest_proposal_refused:holder_not_bound",
                            "bound_to_other_agent" => "github_manifest_proposal_refused:bound_to_other_agent",
                            "repository_pending_other_agent" => "github_manifest_proposal_refused:repository_pending_other_agent",
                            _ => "github_manifest_proposal_refused",
                        }.to_owned())
                    }
                    Err(error) => {
                        tracing::warn!(
                            target: "governance",
                            refusal_code = %error.code(),
                            "manifest binding proposal failed"
                        );
                        continue;
                    }
                };
                if record != previous || record.revision == -1 || record.state == "observed" {
                    self.store
                        .save_github_grants_proposal(&record, event.as_deref())
                        .map_err(|_| "store_error")?;
                }
            }
        }
        Ok(())
    }

    fn reset_withdrawn_card(&mut self, record: &mut BindingRecord) -> Result<(), String> {
        self.clear_card_retries(record);
        record.proposal_id = None;
        record.manifest_version = None;
        record.manifest_sha256 = None;
        record.statement_b64url = None;
        record.expires_at_ms = None;
        record.card_id = None;
        record.card_approved = false;
        record.state = "observed".into();
        self.save(record, Some("github_manifest_card_withdrawn"))
    }

    fn withdraw_card(&mut self, record: &mut BindingRecord, now: i64) -> Result<bool, String> {
        let Some(id) = record.card_id.as_deref() else {
            return Ok(false);
        };
        if record.card_approved || !self.admitted() || !self.card_due(CardOp::Withdraw, id, now) {
            return Ok(false);
        }
        match self
            .cards
            .manifest_binding_card(CardRequest::Withdraw { card_id: id })
        {
            Ok(CardReply::Withdrawn) => {
                self.card_recovered(CardOp::Withdraw, id, record);
                self.reset_withdrawn_card(record)?;
                Ok(true)
            }
            reply => {
                self.card_failed(CardOp::Withdraw, record, &card_error(reply), now)?;
                Ok(false)
            }
        }
    }

    fn card_settlement(&mut self, record: &mut BindingRecord, now: i64) -> Result<bool, String> {
        if record.card_approved {
            return Ok(false);
        }
        let Some(id) = record.card_id.as_deref() else {
            return Ok(false);
        };
        if !self.admitted()
            || !self.card_due(CardOp::Read, id, now)
            || !self.card_due(CardOp::Withdraw, id, now)
        {
            return Ok(true);
        }
        let statement_b64url = record
            .statement_b64url
            .as_deref()
            .ok_or("proposal_statement_missing")?;
        let request = if record.state == "awaiting_active" {
            CardRequest::Await {
                card_id: id,
                statement_b64url,
                timeout_ms: 0,
            }
        } else {
            CardRequest::Get {
                card_id: id,
                statement_b64url,
            }
        };
        let state = match self.cards.manifest_binding_card(request) {
            Ok(CardReply::State(state)) => state,
            reply => {
                self.card_failed(CardOp::Read, record, &card_error(reply), now)?;
                return Ok(true);
            }
        };
        self.card_recovered(CardOp::Read, id, record);
        match state {
            CardState::Approved => {
                record.card_approved = true;
                record.state = "awaiting_active".into();
                self.save(record, None)?;
                self.clear_card_retries(record);
                Ok(false)
            }
            CardState::Declined => {
                record.state = "declined".into();
                self.save(record, Some("github_manifest_declined"))?;
                self.clear_card_retries(record);
                Ok(true)
            }
            CardState::Expired => {
                record.state = "expired".into();
                self.save(record, Some("github_manifest_expired"))?;
                self.clear_card_retries(record);
                Ok(true)
            }
            CardState::Withdrawn => {
                // Cingulate may have withdrawn the card before Plexus saved
                // the reset, for example if the reply was lost or Plexus restarted.
                self.reset_withdrawn_card(record)?;
                Ok(true)
            }
            CardState::Pending => Ok(false),
        }
    }

    pub fn notice(&mut self, value: Value, now: i64) -> Result<(), String> {
        if !self.admitted() || self.store.github_bot_routing_mode() != RoutingMode::Policy {
            return Ok(());
        }
        let notice = match Notice::decode(value.clone()) {
            Ok(notice) => notice,
            Err(_) => {
                let failure = wire::response::<Value>(value)
                    .err()
                    .unwrap_or(Failure::InvalidReply);
                return self.failure(failure, None, now);
            }
        };
        let policy_binds = self
            .store
            .github_policy_apply_enabled()
            .map_err(|_| "store_error")?;
        for mut record in self
            .store
            .github_manifest_bindings()
            .map_err(|_| "store_error")?
        {
            if !record.present || !matches!(record.state.as_str(), "pending" | "card_conflict") {
                continue;
            }
            if policy_binds && self.close_policy_bound(&record)? {
                continue;
            }
            if record.manifest_version == notice.version
                && record.manifest_sha256 == notice.manifest_sha256
            {
                // Remember the vault notice even if the card route is down.
                // Follow-up still checks an unsettled card before legacy binding.
                record.state = "awaiting_active".into();
                self.save(&mut record, None)?;
            } else if record.card_id.is_some()
                && record
                    .manifest_version
                    .zip(notice.version)
                    .is_some_and(|(proposed, stored)| proposed <= stored)
            {
                if !(self.lives_here)(&record.agent_id)
                    || self.card_settlement(&mut record, now)?
                    || record.card_approved
                {
                    continue;
                }
                self.withdraw_card(&mut record, now)?;
            }
        }
        self.follow_ready(now)
    }

    pub fn follow_ready(&mut self, now: i64) -> Result<(), String> {
        if !self.admitted() || self.store.github_bot_routing_mode() != RoutingMode::Policy {
            return Ok(());
        }
        let policy_binds = self
            .store
            .github_policy_apply_enabled()
            .map_err(|_| "store_error")?;
        let handles = self
            .store
            .github_manifest_handles()
            .map_err(|_| "store_error")?;
        for mut record in self
            .store
            .github_manifest_bindings()
            .map_err(|_| "store_error")?
        {
            if !self.admitted() {
                break;
            }
            if !record.present
                || !matches!(
                    record.state.as_str(),
                    "pending" | "card_conflict" | "awaiting_active"
                )
            {
                continue;
            }
            if policy_binds && self.close_policy_bound(&record)? {
                continue;
            }
            if record.state != "awaiting_active"
                || !(self.lives_here)(&record.agent_id)
                || self.card_settlement(&mut record, now)?
                || policy_binds
            {
                continue;
            }
            let Some(handle) = handles
                .iter()
                .find(|h| h.app_handle_id == record.app_handle_id && h.agent_id == record.agent_id)
            else {
                continue;
            };
            let (Some(version), Some(hash)) =
                (record.manifest_version, record.manifest_sha256.as_deref())
            else {
                return Err("proposal_commitment_missing".into());
            };
            match self.call::<ActiveStatus>("manifest.active_status", json!({"version":version})) {
                Ok(status) if status.ready_for(version, hash) => {
                    let installation = match self.installation(handle, now) {
                        Ok(Some(installation)) => installation,
                        Ok(None) | Err(InstallationFailure::NotLocal) => continue,
                        Err(InstallationFailure::Repository(code)) if self.admitted() => {
                            self.log_once(
                                format!(
                                    "ready-installation:{}:{}:{code}",
                                    record.app_handle_id, record.repository
                                ),
                                &record.app_handle_id,
                                Some(&record.repository),
                                &code,
                            );
                            continue;
                        }
                        Err(error) => return Err(error.code().into()),
                    };
                    if !self.admitted() {
                        break;
                    }
                    if let Err(code) = self
                        .store
                        .bind_github_manifest_repository(&record, installation)
                        .map_err(|_| "store_error")?
                    {
                        self.log_once(
                            format!(
                                "ready-bind:{}:{}:{code}",
                                record.app_handle_id, record.repository
                            ),
                            &record.app_handle_id,
                            Some(&record.repository),
                            &code,
                        );
                    }
                }
                Ok(_) => {}
                Err(failure) => self.failure(failure, None, now)?,
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests;
