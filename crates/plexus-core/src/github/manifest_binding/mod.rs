//! Repository discovery and the durable propose → card → activation → bind
//! sequence. The approving device (phone or desktop) never authorizes a bind
//! here: only the vault's stored version and its fleet activation verdict do.
//!
//! That sequence belongs to policy mode. Once permission cards decide what bots
//! may do, the vault files and settles the cards. This module then only tells
//! it, per bot, the complete list of repositories that need a permission, and
//! records its answers.

pub mod wire;

use crate::{
    agent_projects::AgentProjects,
    credentials::{CkcredRoutePeer, InstallationRepositories, InstallationRepositoriesFailure},
    github::control::InstallationReader,
    repository_ownership::{repositories_of, RepositoryRegistry},
    storage::{
        github_bot_grants::RoutingMode, github_bot_reads_store::BotReadAdmission,
        github_manifest_binding::BindingRecord, github_store::GithubHandle, PlexusStore,
    },
};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use wire::{
    ActiveStatus, BindingsProposal, Failure, GroupsProposal, GroupsStatus, Notice, Proposal,
    Remedy, RepositoryAnswer,
};

pub const DISCOVERY_INTERVAL: std::time::Duration = std::time::Duration::from_secs(15 * 60);

/// The most repositories the vault takes for one card.
const MAX_ASKED: usize = 64;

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
    /// The vault is too old for `manifest.propose_groups`, so it isn't asked
    /// again until this module's next start.
    groups_unsupported: bool,
    groups_status: Option<GroupsStatus>,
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
    /// Which projects a Fonso has, and which repositories belong to them. With
    /// permission cards, a bot whose App can see every repository of an account
    /// asks only for those of its Fonso's own projects.
    pub agent_projects: &'a AgentProjects,
    pub repository_registry: Option<&'a dyn RepositoryRegistry>,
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

/// Every listed repository by its lowercase name, and whether it is archived.
/// One bad row makes the whole listing unusable, because a shorter list would
/// say that the missing repositories are gone.
fn listed_repositories(
    listing: InstallationRepositories,
) -> Result<BTreeMap<String, bool>, InstallationFailure> {
    if listing.total_count > 1000 || listing.total_count != listing.repositories.len() as u64 {
        return Err("installation_count_invalid".into());
    }
    let mut repositories = BTreeMap::new();
    for repository in listing.repositories {
        let name = repository.full_name;
        crate::github::resolver::split_repository(&name)
            .map_err(|_| "installation_repository_invalid")?;
        let name = crate::github::canonical_repository(&name);
        if repositories.insert(name, repository.archived).is_some() {
            return Err("installation_duplicate".into());
        }
    }
    Ok(repositories)
}

/// The audit event for a refused repository. Only codes known here become part
/// of the event name; the record keeps the vault's own text.
fn refusal_event(code: &str) -> &'static str {
    match code {
        "holder_not_bound" => "github_manifest_proposal_refused:holder_not_bound",
        "bound_to_other_agent" => "github_manifest_proposal_refused:bound_to_other_agent",
        "repository_pending_other_agent" => {
            "github_manifest_proposal_refused:repository_pending_other_agent"
        }
        "not_installed" => "github_manifest_proposal_refused:not_installed",
        "archived" => "github_manifest_proposal_refused:archived",
        _ => "github_manifest_proposal_refused",
    }
}

/// `previous` without anything a proposal, a card or a refusal left on it. In
/// grants mode the vault files and settles the cards, so the members that only
/// this computer's own cards need stay empty.
fn cleared(previous: &BindingRecord) -> BindingRecord {
    BindingRecord {
        proposal_id: None,
        manifest_version: None,
        manifest_sha256: None,
        statement_b64url: None,
        expires_at_ms: None,
        state: "observed".into(),
        card_id: None,
        card_approved: false,
        refusal_code: None,
        ..previous.clone()
    }
}

/// The record of a repository the vault refused, and the event to audit if it
/// wasn't refused for the same reason before.
fn refused(previous: &BindingRecord, code: &str) -> (BindingRecord, Option<&'static str>) {
    let record = BindingRecord {
        refusal_code: Some(crate::text::refusal_echo(code).into_owned()),
        ..cleared(previous)
    };
    let news = previous.state != record.state || previous.refusal_code != record.refusal_code;
    (record, news.then(|| refusal_event(code)))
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
        // These operations belong to policy mode. A look that meets a switch to
        // permission cards must not file through them any more.
        if !self.admitted() || self.store.github_bot_routing_mode() != RoutingMode::Policy {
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

    /// One vault read of a bot's installation, as the vault listed it.
    fn read_installation(
        &self,
        handle: &GithubHandle,
        now: i64,
    ) -> Result<InstallationRepositories, InstallationFailure> {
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
        Ok(listing)
    }

    /// A complete installation snapshot from one vault read. `None` means
    /// all-repository access and must never be treated as an empty list.
    fn installation(
        &mut self,
        handle: &GithubHandle,
        now: i64,
    ) -> Result<Option<Vec<String>>, InstallationFailure> {
        let listing = self.read_installation(handle, now)?;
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
        Ok(Some(listed_repositories(listing)?.into_keys().collect()))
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

    fn grants_mode(&self) -> bool {
        self.store.github_bot_routing_mode() == RoutingMode::Grants
    }

    /// Tell the vault, for every bot whose Fonso lives here, the complete list
    /// of repositories it can see and has no permission for. The vault keeps
    /// one open card for that list, and withdraws it when the list is empty.
    /// So a bot whose list can't be established gets no call at all.
    fn discover_grants(&mut self, now: i64) -> Result<(), String> {
        self.progress.ask_again_soon = false;
        for handle in self
            .store
            .github_manifest_handles()
            .map_err(|_| "store_error")?
        {
            if !self.grants_mode() {
                break;
            }
            if !(self.lives_here)(&handle.agent_id) {
                continue;
            }
            let Some(requested) = self.repositories_to_ask_for(&handle, now)? else {
                continue;
            };
            let slug = handle
                .credential_reference
                .strip_prefix("github_app:")
                .filter(|s| !s.is_empty())
                .ok_or("app_slug_missing")?;
            // The questions above can take long enough for the Fonso to move
            // away or for the vault to change its mode.
            if !(self.lives_here)(&handle.agent_id) {
                continue;
            }
            if !self.grants_mode() {
                break;
            }
            self.store
                .note_github_installation_look(&handle.app_handle_id, requested.is_empty())
                .map_err(|_| "store_error")?;
            let reply = self
                .vault
                .manifest_call(
                    "manifest.propose_bindings",
                    json!({
                        "agent_id": handle.agent_id,
                        "app_id": handle.app_id,
                        "app_slug": slug,
                        "repos": requested,
                    }),
                )
                .map_err(|_| Failure::Transport("vault_unavailable".into()))
                .and_then(|reply| BindingsProposal::decode(reply, &requested));
            if !self.grants_mode() {
                break;
            }
            match reply {
                Ok(proposal) => {
                    let failures = format!("propose:{}:", handle.app_handle_id);
                    self.progress
                        .logged
                        .retain(|logged| !logged.starts_with(&failures));
                    self.record_answers(&handle, &requested, &proposal)?;
                }
                Err(failure) => self.proposal_failed(&handle, &requested, &failure)?,
            }
        }
        self.propose_groups();
        Ok(())
    }

    /// Let the vault ask the person once, for all its bots together, for the
    /// permission groups that are newer than the permissions they gave. The
    /// vault knows which those are, so this only gives it the occasion.
    fn propose_groups(&mut self) {
        const METHOD: &str = "manifest.propose_groups";
        if self.progress.groups_unsupported || !self.grants_mode() {
            return;
        }
        let reply = self
            .vault
            .manifest_call(METHOD, json!({}))
            .map_err(|_| Failure::Transport("vault_unavailable".into()))
            .and_then(GroupsProposal::decode);
        let failures = format!("{METHOD}:");
        match reply {
            Ok(None) => self.progress.groups_unsupported = true,
            Ok(Some(proposal)) => {
                self.progress
                    .logged
                    .retain(|logged| !logged.starts_with(&failures));
                let before = self.progress.groups_status.replace(proposal.status);
                if before.unwrap_or(GroupsStatus::None) != proposal.status {
                    tracing::info!(
                        target: "governance",
                        status = proposal.status.label(),
                        card_id = proposal.card_id.as_deref().unwrap_or_default(),
                        rows = proposal.rows,
                        "the vault's card for new bot permission groups changed"
                    );
                }
            }
            Err(failure) => {
                self.progress.ask_again_soon |= failure.ends_by_itself();
                if self
                    .progress
                    .logged
                    .insert(format!("{failures}{}", failure.code()))
                {
                    tracing::warn!(
                        target: "governance",
                        refusal_code = %failure.code(),
                        "the vault couldn't look for new bot permission groups"
                    );
                }
            }
        }
    }

    /// The complete list for one bot: every repository its App can see that has
    /// no permission yet and isn't archived, or, for an App that can see all of
    /// an account's repositories, those of them in the Fonso's own projects.
    /// `None` means that this can't be told now.
    fn repositories_to_ask_for(
        &mut self,
        handle: &GithubHandle,
        now: i64,
    ) -> Result<Option<Vec<String>>, String> {
        let listing = self.read_installation(handle, now).and_then(|listing| {
            let every = match listing.repository_selection.as_str() {
                "all" => true,
                "selected" => false,
                _ => return Err("installation_selection_missing".into()),
            };
            Ok((every, listed_repositories(listing)?))
        });
        let (every, visible) = match listing {
            Ok(listing) => listing,
            Err(InstallationFailure::NotLocal) => return Ok(None),
            Err(error) => {
                tracing::warn!(
                    target: "governance",
                    refusal_code = %error.code(),
                    "manifest binding could not read a bot's installation"
                );
                return Ok(None);
            }
        };
        if !self.grants_mode() {
            return Ok(None);
        }
        let names: Vec<_> = visible.keys().cloned().collect();
        self.store
            .observe_github_manifest_installation(handle, &names)
            .map_err(|_| "store_error")?;
        let mut unbound = BTreeSet::new();
        for (repository, archived) in visible {
            let holder = self
                .store
                .github_manifest_repository_handle(&repository)
                .map_err(|_| "store_error")?;
            if !archived && holder.as_deref() != Some(&handle.app_handle_id) {
                unbound.insert(repository);
            }
        }
        let own = if unbound.is_empty() || (!every && unbound.len() <= MAX_ASKED) {
            // Nothing is left to choose from, or everything fits on the list.
            Some(BTreeSet::new())
        } else {
            self.own_repositories(&handle.agent_id, &unbound)
        };
        let requested = match own {
            Some(own) if every => own.into_iter().take(MAX_ASKED).collect(),
            None if every => return Ok(None),
            own => {
                let own = own.unwrap_or_default();
                let others = unbound.difference(&own).cloned();
                own.iter().cloned().chain(others).take(MAX_ASKED).collect()
            }
        };
        Ok(Some(requested))
    }

    /// Which of `among` belong to the Fonso's own projects, or `None` if Agents
    /// and Projects can't be asked.
    fn own_repositories(&self, agent: &str, among: &BTreeSet<String>) -> Option<BTreeSet<String>> {
        // A failure of this first question is logged where it is asked.
        let projects = self.agent_projects.of(agent).ok()?;
        if projects.is_empty() {
            return Some(BTreeSet::new());
        }
        let own = self
            .repository_registry
            .and_then(|registry| repositories_of(registry, &projects, among));
        if own.is_none() {
            tracing::warn!(
                target: "governance",
                agent_id = %agent,
                "could not read which repositories belong to a Fonso's projects"
            );
        }
        own
    }

    /// Save what the vault decided about each repository on the list. A record
    /// that says the same as before is left alone, so a look without news
    /// writes neither a row nor an audit event.
    fn record_answers(
        &mut self,
        handle: &GithubHandle,
        requested: &[String],
        proposal: &BindingsProposal,
    ) -> Result<(), String> {
        let records = self.records_of(handle)?;
        let open_proposal = proposal.card.as_ref().map(|card| &card.proposal_id);
        for (repository, answer) in requested.iter().zip(&proposal.repositories) {
            let previous = records
                .get(repository)
                .cloned()
                .unwrap_or_else(|| BindingRecord::observed(handle, repository));
            let mut record = cleared(&previous);
            let event = match answer {
                RepositoryAnswer::Pending => {
                    record.state = "pending".into();
                    if let Some(card) = &proposal.card {
                        record.proposal_id = Some(card.proposal_id.clone());
                        record.card_id = card.card_id.clone();
                    }
                    // A new proposal is a new question to the person. A card id
                    // that Approvals supplied later is not.
                    (previous.state != record.state || previous.proposal_id != record.proposal_id)
                        .then_some("github_manifest_proposed")
                }
                RepositoryAnswer::AlreadyBound => {
                    // The binding itself comes with the vault's next grants view.
                    record.state = "awaiting_active".into();
                    None
                }
                RepositoryAnswer::Declined => {
                    record.state = "declined".into();
                    (previous.state != record.state).then_some("github_manifest_declined")
                }
                RepositoryAnswer::Refused { code, class } => {
                    // By class, not by code: the vault may add codes.
                    self.progress.ask_again_soon |= class == "transient";
                    let (refusal, event) = refused(&previous, code);
                    record = refusal;
                    event
                }
            };
            self.save_if_changed(&previous, &record, event)?;
        }
        // A visible repository can leave the list, for example because it was
        // archived or left the Fonso's projects. The vault then no longer asks
        // for it and forgets a "no". Its record must not keep a card that is
        // gone, which would hold up a move of the Fonso. An answered card that
        // isn't settled yet stays open, and the reply still names it.
        for (repository, previous) in &records {
            let pending = previous.state == "pending";
            if requested.contains(repository)
                || !previous.present
                || (pending && previous.proposal_id.as_ref() == open_proposal)
                || !(pending || previous.state == "declined" || previous.refusal_code.is_some())
            {
                continue;
            }
            let event = pending.then_some("github_manifest_card_withdrawn");
            self.save_if_changed(previous, &cleared(previous), event)?;
        }
        Ok(())
    }

    /// The vault gave no answer about single repositories. An open card stays
    /// open meanwhile, so a failure that ends by itself changes no record.
    fn proposal_failed(
        &mut self,
        handle: &GithubHandle,
        requested: &[String],
        failure: &Failure,
    ) -> Result<(), String> {
        if wire::is_unknown_operation(failure.code()) {
            if self.progress.logged.insert("propose_bindings".into()) {
                tracing::warn!(
                    target: "governance",
                    refusal_code = %failure.code(),
                    "the vault can't take a bot's repositories in one request; update the vault"
                );
            }
            return Ok(());
        }
        let transient = failure.ends_by_itself();
        self.progress.ask_again_soon |= transient;
        self.log_once(
            format!("propose:{}:{}", handle.app_handle_id, failure.code()),
            &handle.app_handle_id,
            None,
            failure.code(),
        );
        if transient || !matches!(failure, Failure::Domain(_)) {
            return Ok(());
        }
        let records = self.records_of(handle)?;
        for repository in requested {
            let previous = records
                .get(repository)
                .cloned()
                .unwrap_or_else(|| BindingRecord::observed(handle, repository));
            let (record, event) = refused(&previous, failure.code());
            self.save_if_changed(&previous, &record, event)?;
        }
        Ok(())
    }

    fn records_of(&self, handle: &GithubHandle) -> Result<BTreeMap<String, BindingRecord>, String> {
        Ok(self
            .store
            .github_manifest_bindings()
            .map_err(|_| "store_error")?
            .into_iter()
            .filter(|record| record.app_handle_id == handle.app_handle_id)
            .map(|record| (record.repository.clone(), record))
            .collect())
    }

    /// The store refuses the row if the mode or the record changed meanwhile;
    /// the next look then decides again.
    fn save_if_changed(
        &self,
        previous: &BindingRecord,
        record: &BindingRecord,
        event: Option<&str>,
    ) -> Result<(), String> {
        if record != previous {
            self.store
                .save_github_grants_proposal(record, event)
                .map_err(|_| "store_error")?;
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
