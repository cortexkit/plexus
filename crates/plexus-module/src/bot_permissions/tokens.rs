use super::Snapshot;
use crate::{composition::ModuleRuntime, health::HealthState};
use plexus_core::credentials::{CkcredRoutePeer, PolicyTokenFailure};
use plexus_core::github::bot_permissions::SuffixMatch;
use plexus_core::github::credential::{
    BotCredentialDenial, BotCredentialFailure, GithubPolicyTokens, RepoGetFailure,
};
use plexus_core::github::vocabulary::{self, ActionBinding};
use plexus_core::storage::github_bot_grants::VaultView;
use plexus_core::{PlexusStore, ResolvedCredential};
use serde::Serialize;
use serde_json::Value;
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, MutexGuard, Once};
use std::time::{Duration, Instant};

const MAX_LOGGED_AGENTS: usize = 256;
const REFUSAL_LOG_WINDOW: Duration = Duration::from_secs(60);
static WARN_ACTION_REQUIRED: Once = Once::new();

#[derive(Default, Serialize)]
pub(super) struct LegCounts {
    narrowed: u64,
    // Keep the health field for readers of the existing leg counts.
    broad: u64,
    /// Key requests that named no action, by kind. The vault refuses these.
    without_action: BTreeMap<String, u64>,
}

pub(crate) fn configure_tokens(runtime: &mut ModuleRuntime, health: &Arc<HealthState>) {
    runtime.engine.set_github_policy_tokens(Arc::new(Tokens {
        peer: runtime.vault_peer.clone(),
        store: Arc::clone(&runtime.store),
        health: Arc::clone(health),
        logged_refusals: Mutex::default(),
    }));
}

struct Tokens {
    peer: Option<Arc<dyn CkcredRoutePeer>>,
    store: Arc<PlexusStore>,
    health: Arc<HealthState>,
    logged_refusals: Mutex<BTreeMap<String, Instant>>,
}

#[derive(Clone, Copy)]
enum TokenUse<'a> {
    Bot(Option<&'a ActionBinding>),
    HandleRead,
}

impl Tokens {
    fn snapshot(&self) -> MutexGuard<'_, Snapshot> {
        self.health
            .bot_permissions
            .lock()
            .unwrap_or_else(|p| p.into_inner())
    }

    /// Refuse a request for now, and let the reader look at the vault again.
    fn wait(&self, agent: &str, reason: &str, usage: TokenUse<'_>) -> BotCredentialFailure {
        self.health.bot_permissions_wakes.read.notify_one();
        // Dispatch logs the failures of handle reads, including local refusals,
        // under one rate limit.
        if matches!(usage, TokenUse::Bot(_)) {
            self.log_refusal(agent, reason);
        }
        BotCredentialDenial::Transient.into()
    }

    fn log_refusal(&self, agent: &str, reason: &str) {
        let now = Instant::now();
        let mut last = self
            .logged_refusals
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        last.retain(|_, time| now.duration_since(*time) < REFUSAL_LOG_WINDOW);
        if last.len() < MAX_LOGGED_AGENTS && !last.contains_key(agent) {
            last.insert(agent.to_owned(), now);
            drop(last);
            tracing::warn!(target: "governance", agent_id = %agent, reason, "GitHub bot credential refused for an agent");
        }
    }

    /// Refuse while the vault's view of the bots isn't there.
    fn require_view(&self, agent: &str, usage: TokenUse<'_>) -> Result<(), BotCredentialFailure> {
        match self.store.github_vault_view() {
            VaultView::Current => Ok(()),
            VaultView::Waiting => {
                Err(self.wait(agent, "waiting for the vault bot grants view", usage))
            }
        }
    }

    fn prepare_selected(
        &self,
        agent: &str,
        identity: &str,
        kind: &str,
        repository: &str,
        usage: TokenUse<'_>,
    ) -> Result<ResolvedCredential, BotCredentialFailure> {
        use PolicyTokenFailure::*;
        let peer = self.peer.as_ref().ok_or(BotCredentialDenial::Transient)?;
        let internal_binding = match usage {
            TokenUse::Bot(_) => None,
            TokenUse::HandleRead => vocabulary::internal_read_binding(kind),
        };
        let binding = match usage {
            TokenUse::Bot(binding) => binding,
            TokenUse::HandleRead if internal_binding.is_none() => {
                return Err(BotCredentialDenial::KindNotServed.into())
            }
            TokenUse::HandleRead => internal_binding.as_ref(),
        };
        if binding.is_some_and(|binding| !binding.covers(kind)) {
            return Err(BotCredentialDenial::ActionDigestUnsupported.into());
        }
        if binding.is_none() {
            let counts = &mut self.snapshot().token_legs.without_action;
            let count = counts.entry(kind.to_owned()).or_default();
            *count = count.saturating_add(1);
        }
        match peer.policy_token(identity, kind, repository, binding) {
            Ok(credential) => {
                // The vault may have waited for GitHub. Don't use its answer if
                // the view was lost or the catalog changed meanwhile.
                self.require_view(agent, usage)?;
                if self.snapshot().serves_kind(kind) != Some(true) {
                    return Err(self.wait(
                        agent,
                        "the served requests changed during credential preparation",
                        usage,
                    ));
                }
                if credential
                    .expires_at_ms
                    .is_none_or(|expiry| expiry <= plexus_core::now_ms())
                {
                    return Err(BotCredentialDenial::Transient.into());
                }
                Ok(credential)
            }
            Err(failure) => {
                if matches!(usage, TokenUse::Bot(_)) && failure.is_action_required() {
                    WARN_ACTION_REQUIRED.call_once(|| {
                        tracing::warn!(
                            target: "governance",
                            code = "action_required",
                            permission_kind = %kind,
                            "vault requires an action binding"
                        );
                    });
                }
                let denial = match failure.error {
                    Unsupported | NotInGrantsMode => {
                        self.wait(agent, "vault did not serve a grants-mode token", usage);
                        BotCredentialDenial::Transient
                    }
                    Unavailable => BotCredentialDenial::Transient,
                    AuthRequired => BotCredentialDenial::AuthRequired,
                    NotGiven => BotCredentialDenial::NotGiven,
                    AppScopeUnavailable => BotCredentialDenial::AppScopeUnavailable,
                    ActionDigestUnsupported if binding.is_some() => {
                        BotCredentialDenial::ActionDigestUnsupported
                    }
                    NotFound
                    | NotInstalled
                    | ApprovalRequired
                    | ScopeUnavailable
                    | ActionDigestUnsupported
                    | InvalidReply => BotCredentialDenial::Permanent,
                };
                Err(failure.map_error(|_| denial))
            }
        }
    }
}

impl GithubPolicyTokens for Tokens {
    fn prepare_handle_read(
        &self,
        agent: &str,
        identity: &str,
        action: &str,
        repository: &str,
        args: &Value,
    ) -> Result<ResolvedCredential, BotCredentialFailure> {
        use BotCredentialDenial::{KindNotServed, Transient};
        self.require_view(agent, TokenUse::HandleRead)?;
        let rules = vocabulary::rules();
        // A repo.get suffix does not use the repository-root kind. Match its
        // actual path and query before asking the vault for anything.
        let kind = if action == "github.repo.get"
            && args
                .get("path")
                .is_some_and(|path| path.as_str() != Some(""))
        {
            match rules.match_repo_get_suffix(repository, args) {
                SuffixMatch::Unique(kind) => kind,
                SuffixMatch::None | SuffixMatch::Ambiguous => return Err(KindNotServed.into()),
            }
        } else {
            action
        };
        let served = self.snapshot().serves_kind(kind).ok_or(Transient)?;
        if !served || !rules.is_agent_read(kind) {
            return Err(KindNotServed.into());
        }
        self.prepare_selected(agent, identity, kind, repository, TokenUse::HandleRead)
    }

    fn prepare(
        &self,
        agent: &str,
        identity: &str,
        kind: &str,
        repository: &str,
        binding: Option<&ActionBinding>,
    ) -> Result<ResolvedCredential, BotCredentialFailure> {
        let usage = TokenUse::Bot(binding);
        self.require_view(agent, usage)?;
        let served = {
            let snapshot = self.snapshot();
            let served = snapshot
                .serves_kind(kind)
                .ok_or(BotCredentialDenial::Transient)?;
            if let Some(binding) =
                binding.filter(|binding| binding.requires_explicit_vault_action())
            {
                if binding
                    .kinds()
                    .any(|kind| snapshot.serves_kind(kind) != Some(true))
                {
                    return Err(BotCredentialDenial::ActionDigestUnsupported.into());
                }
            }
            served
        };
        if !served {
            return Err(BotCredentialDenial::KindNotServed.into());
        }
        self.prepare_selected(agent, identity, kind, repository, usage)
    }

    fn bind_repo_get_suffix(
        &self,
        repository: &str,
        args: &Value,
        digest: Option<&str>,
    ) -> Result<ActionBinding, &'static str> {
        match vocabulary::rules().match_repo_get_suffix(repository, args) {
            SuffixMatch::Unique(kind) if self.snapshot().serves_kind(kind) == Some(true) => {
                vocabulary::check_suffix(kind, digest, repository, args)
            }
            _ => Err(vocabulary::UNSUPPORTED),
        }
    }

    fn prepare_repo_get_suffix(
        &self,
        agent: &str,
        identity: &str,
        repository: &str,
        args: &Value,
        binding: Option<&ActionBinding>,
    ) -> Result<ResolvedCredential, RepoGetFailure> {
        let refused = |denial: BotCredentialDenial| RepoGetFailure::new(denial.into(), None);
        let usage = TokenUse::Bot(binding);
        self.require_view(agent, usage)
            .map_err(|failure| RepoGetFailure::new(failure, None))?;
        let kind = {
            let snapshot = self.snapshot();
            if snapshot.checked.is_none() {
                return Err(refused(BotCredentialDenial::Transient));
            }
            match vocabulary::rules().match_repo_get_suffix(repository, args) {
                SuffixMatch::Unique(kind) if snapshot.serves_kind(kind) == Some(true) => Some(kind),
                _ => None,
            }
        };
        if binding.is_some_and(|binding| {
            !kind.is_some_and(|kind| binding.action() == kind && binding.covers(kind))
        }) {
            return Err(refused(BotCredentialDenial::ActionDigestUnsupported));
        }
        // The kind names the fixed catalog entry for the narrowed attempt, so
        // report it with a vault refusal and never log path segments.
        let kind = kind.ok_or_else(|| refused(BotCredentialDenial::KindNotServed))?;
        self.prepare_selected(agent, identity, kind, repository, usage)
            .map_err(|failure| RepoGetFailure::new(failure, Some(kind.to_owned())))
    }

    fn record_leg(&self) {
        let count = &mut self.snapshot().token_legs.narrowed;
        *count = count.saturating_add(1);
    }
}
