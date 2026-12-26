//! Repository discovery. The vault files and settles the cards on which a
//! person lets a bot use repositories. This module tells it, per bot, the
//! complete list of repositories that need a permission, and records its
//! answers.

pub mod wire;

use crate::{
    agent_projects::AgentProjects,
    credentials::{CkcredRoutePeer, InstallationRepositories, InstallationRepositoriesFailure},
    github::control::InstallationReader,
    repository_ownership::{repositories_of, RepositoryRegistry},
    storage::{
        github_bot_grants::VaultView, github_bot_reads_store::BotReadAdmission,
        github_manifest_binding::BindingRecord, github_store::GithubHandle, PlexusStore,
    },
};
use cortexkit_project_identity::EnumerateReply;
use serde_json::json;
use std::collections::{BTreeMap, BTreeSet};
use wire::{BindingsProposal, Failure, GroupsProposal, GroupsStatus, RepositoryAnswer};

pub const DISCOVERY_INTERVAL: std::time::Duration = std::time::Duration::from_secs(15 * 60);

/// The most repositories on one card.
const ON_ONE_CARD: usize = 64;

/// The most names that a vault with long lists takes. It asks for those that
/// don't fit on the card with the next one.
const ON_A_LONG_LIST: usize = 1_000;

#[derive(Default)]
pub struct Progress {
    logged: BTreeSet<String>,
    ask_again_soon: bool,
    groups_status: Option<GroupsStatus>,
    first: BTreeSet<String>,
}

impl Progress {
    /// Whether the last discovery got a refusal that ends by
    /// itself, so that the next one shouldn't wait for the regular interval.
    pub fn ask_again_soon(&self) -> bool {
        self.ask_again_soon
    }

    /// Bots whose card a person just answered. The next discovery begins with
    /// them, because every bot takes a read of its installation and a question
    /// to the vault, and one behind many others would wait for all of them.
    pub fn look_first(&mut self, app_handle_ids: BTreeSet<String>) {
        self.first = app_handle_ids;
    }
}

pub struct DiscoveryPass<'a> {
    pub store: &'a PlexusStore,
    pub vault: &'a dyn CkcredRoutePeer,
    pub reader: &'a dyn InstallationReader,
    /// Whether Agents and Projects confirms that this Fonso lives on this
    /// computer now, and no move has frozen its bot here. A bot whose Fonso
    /// lives elsewhere, or can't be placed, is skipped, so that only one
    /// computer reads its installation or asks for its repositories.
    pub lives_here: &'a dyn Fn(&str) -> bool,
    /// Which projects a Fonso has, and which repositories belong to them. A bot
    /// whose App can see every repository of an account asks only for those of
    /// its Fonso's own projects.
    pub agent_projects: &'a AgentProjects,
    pub repository_registry: Option<&'a dyn RepositoryRegistry>,
    pub progress: &'a mut Progress,
}

enum InstallationFailure {
    /// The vault no longer answers with its bot grants.
    Waiting,
    NotLocal,
    Store,
    Repository(String),
}

impl InstallationFailure {
    fn code(&self) -> &str {
        match self {
            Self::Waiting => "vault_view_not_current",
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

/// `previous` without anything a proposal, a card or a refusal left on it.
fn cleared(previous: &BindingRecord) -> BindingRecord {
    BindingRecord {
        proposal_id: None,
        state: "observed".into(),
        card_id: None,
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

impl DiscoveryPass<'_> {
    /// One vault read of a bot's installation, as the vault listed it.
    fn read_installation(
        &self,
        handle: &GithubHandle,
        now: i64,
    ) -> Result<InstallationRepositories, InstallationFailure> {
        if !self.view_is_current() {
            return Err(InstallationFailure::Waiting);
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
        if !self.view_is_current() {
            return Err(InstallationFailure::Waiting);
        }
        // The vault read can last long enough for the Fonso to move away.
        if !(self.lives_here)(&handle.agent_id) {
            return Err(InstallationFailure::NotLocal);
        }
        Ok(listing)
    }

    fn view_is_current(&self) -> bool {
        self.store.github_vault_view() == VaultView::Current
    }

    /// Tell the vault, for every bot whose Fonso lives here, the complete list
    /// of repositories it can see and has no permission for. The vault keeps
    /// one open card for that list, and withdraws it when the list is empty.
    /// So a bot whose list can't be established gets no call at all.
    pub fn discover(&mut self, now: i64) -> Result<(), String> {
        self.progress.ask_again_soon = false;
        let first = std::mem::take(&mut self.progress.first);
        let mut handles = self
            .store
            .github_manifest_handles()
            .map_err(|_| "store_error")?;
        handles.sort_by_key(|handle| !first.contains(&handle.app_handle_id));
        let mut projects = None;
        for handle in handles {
            if !self.view_is_current() {
                break;
            }
            if !(self.lives_here)(&handle.agent_id) {
                continue;
            }
            let Some(requested) = self.repositories_to_ask_for(&handle, &mut projects, now)? else {
                continue;
            };
            let slug = handle
                .credential_reference
                .strip_prefix("github_app:")
                .filter(|s| !s.is_empty())
                .ok_or("app_slug_missing")?;
            // The questions above can take long enough for the Fonso to move
            // away or for the vault to stop answering with bot grants.
            if !(self.lives_here)(&handle.agent_id) {
                continue;
            }
            if !self.view_is_current() {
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
            if !self.view_is_current() {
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
        if !self.view_is_current() {
            return;
        }
        let reply = self
            .vault
            .manifest_call(METHOD, json!({}))
            .map_err(|_| Failure::Transport("vault_unavailable".into()))
            .and_then(GroupsProposal::decode);
        let failures = format!("{METHOD}:");
        match reply {
            // The vault is too old for it. It can be updated without a new
            // start of this module, so the next look asks again.
            Ok(None) => {}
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
    /// `None` means that this can't be told now. `projects` is what Agents and
    /// Projects said about the repositories in this round.
    fn repositories_to_ask_for(
        &mut self,
        handle: &GithubHandle,
        projects: &mut Option<EnumerateReply>,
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
        if !self.view_is_current() {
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
        let own = if unbound.is_empty() || (!every && unbound.len() <= ON_ONE_CARD) {
            // Nothing is left to choose from, or everything fits on the card.
            Some(BTreeSet::new())
        } else {
            self.own_repositories(&handle.agent_id, &unbound, projects)
        };
        let mut requested: Vec<String> = match own {
            Some(own) if every => own.into_iter().collect(),
            None if every => return Ok(None),
            own => {
                let own = own.unwrap_or_default();
                let others = unbound.difference(&own).cloned();
                own.iter().cloned().chain(others).collect()
            }
        };
        if requested.len() > ON_ONE_CARD {
            requested.truncate(if self.vault.takes_long_binding_lists() {
                ON_A_LONG_LIST
            } else {
                ON_ONE_CARD
            });
        }
        Ok(Some(requested))
    }

    /// Which of `among` belong to the Fonso's own projects, or `None` if Agents
    /// and Projects can't be asked.
    fn own_repositories(
        &self,
        agent: &str,
        among: &BTreeSet<String>,
        listed: &mut Option<EnumerateReply>,
    ) -> Option<BTreeSet<String>> {
        // A failure of this first question is logged where it is asked.
        let projects = self.agent_projects.of(agent).ok()?;
        if projects.is_empty() {
            return Some(BTreeSet::new());
        }
        // Without an answer the next bot asks again.
        if listed.is_none() {
            *listed = self
                .repository_registry
                .and_then(|registry| registry.enumerate());
        }
        let own = listed
            .as_ref()
            .and_then(|reply| repositories_of(reply, &projects, among));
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
        if self.progress.logged.insert(format!(
            "propose:{}:{}",
            handle.app_handle_id,
            failure.code()
        )) {
            tracing::warn!(
                target: "governance",
                refusal_code = %failure.code(),
                app_handle_id = %handle.app_handle_id,
                "manifest binding refused for a bot"
            );
        }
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

    /// The store refuses the row if it changed meanwhile. The next look at the
    /// bot's installation then decides again.
    fn save_if_changed(
        &self,
        previous: &BindingRecord,
        record: &BindingRecord,
        event: Option<&str>,
    ) -> Result<(), String> {
        if record != previous {
            self.store
                .save_github_manifest_binding(record, event)
                .map_err(|_| "store_error")?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests;
