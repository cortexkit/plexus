use super::{ActivePolicy, Snapshot};
use crate::{composition::ModuleRuntime, health::HealthState};
use plexus_core::credentials::{CkcredRoutePeer, PolicyTokenFailure, PolicyTokenMode};
use plexus_core::github::agent_policy::SuffixMatch;
use plexus_core::github::credential::{
    BotCredentialDenial, BotCredentialFailure, GithubPolicyTokens, RepoGetFailure,
};
use plexus_core::github::vocabulary::{self, ActionBinding};
use plexus_core::storage::github_bot_grants::RoutingMode;
use plexus_core::{PlexusStore, ResolvedCredential};
use serde::Serialize;
use serde_json::Value;
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, MutexGuard, Once};
use std::time::{Duration, Instant};

const MAX_LOGGED_AGENTS: usize = 256;
const REFUSAL_LOG_WINDOW: Duration = Duration::from_secs(60);
static WARN_GRANTS_ACTION_REQUIRED: Once = Once::new();

#[derive(Default, Serialize)]
pub(super) struct LegCounts {
    narrowed: u64,
    // Keep the health field for readers of the existing leg counts.
    broad: u64,
    /// Key requests that named no action, by policy kind. A vault in grants
    /// mode refuses these.
    without_action: BTreeMap<String, u64>,
}

pub(crate) fn configure_tokens(runtime: &mut ModuleRuntime, health: &Arc<HealthState>) {
    runtime.engine.set_github_policy_tokens(Arc::new(Tokens {
        peer: runtime.vault_peer.clone(),
        store: Arc::clone(&runtime.store),
        health: Arc::clone(health),
        policy_refusals: Mutex::default(),
    }));
}

struct Tokens {
    peer: Option<Arc<dyn CkcredRoutePeer>>,
    store: Arc<PlexusStore>,
    health: Arc<HealthState>,
    policy_refusals: Mutex<BTreeMap<String, Instant>>,
}

#[derive(Clone, Copy)]
enum TokenUse<'a> {
    Bot(Option<&'a ActionBinding>),
    HandleRead,
}

impl Tokens {
    fn snapshot(&self) -> MutexGuard<'_, Snapshot> {
        self.health
            .agent_policy
            .lock()
            .unwrap_or_else(|p| p.into_inner())
    }

    fn refuse_policy(&self, agent: &str, reason: &str) {
        self.health.agent_policy_wakes.read.notify_one();
        let log = {
            let now = Instant::now();
            let mut last = self
                .policy_refusals
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            last.retain(|_, time| now.duration_since(*time) < REFUSAL_LOG_WINDOW);
            if last.len() < MAX_LOGGED_AGENTS && !last.contains_key(agent) {
                last.insert(agent.to_owned(), now);
                true
            } else {
                false
            }
        };
        if log {
            tracing::warn!(target: "governance", agent_id = %agent, reason, "GitHub bot credential refused for an agent");
        }
    }

    fn policy_unavailable(&self, agent: &str, reason: &str, usage: TokenUse<'_>) {
        match usage {
            TokenUse::Bot(_) => self.refuse_policy(agent, reason),
            // Dispatch logs handle failures, including local refusals, under
            // one rate limit. Still wake the reader to refresh stale policy.
            TokenUse::HandleRead => self.health.agent_policy_wakes.read.notify_one(),
        }
    }

    fn applied_version(
        &self,
        agent: &str,
        usage: TokenUse<'_>,
    ) -> Result<Option<(i64, String)>, BotCredentialFailure> {
        self.store
            .github_policy_applied_version(agent)
            .map_err(|_| {
                self.policy_unavailable(agent, "could not read applied agent policy", usage);
                BotCredentialDenial::Transient.into()
            })
    }

    fn unserved_kind(
        &self,
        agent: &str,
        reason: &str,
        active: &ActivePolicy,
    ) -> BotCredentialFailure {
        self.refuse_policy(agent, reason);
        // Only the applied policy can definitively rule out a kind. An
        // unapplied or mismatched policy may catch up on the next refresh.
        match self.applied_version(agent, TokenUse::Bot(None)) {
            Ok(Some((version, sha256)))
                if active.policy.version == version && active.policy_sha256 == sha256 =>
            {
                BotCredentialDenial::KindNotServed.into()
            }
            _ => BotCredentialDenial::Transient.into(),
        }
    }

    fn prepare_selected(
        &self,
        agent: &str,
        identity: &str,
        kind: &str,
        repository: &str,
        selected: (RoutingMode, &ActivePolicy),
        usage: TokenUse<'_>,
    ) -> Result<ResolvedCredential, BotCredentialFailure> {
        let (mode, active) = selected;
        let version = active.policy.version;
        let matches_active = |(applied_version, sha256): (i64, String)| {
            applied_version == version && sha256 == active.policy_sha256
        };
        if mode == RoutingMode::Policy {
            let Some(applied) = self.applied_version(agent, usage)? else {
                if matches!(usage, TokenUse::Bot(_)) {
                    self.refuse_policy(agent, "loaded agent policy is not applied");
                }
                return Err(BotCredentialDenial::Transient.into());
            };
            if !matches_active(applied) {
                self.policy_unavailable(
                    agent,
                    "loaded agent policy does not match applied policy",
                    usage,
                );
                return Err(BotCredentialDenial::Transient.into());
            }
        }
        // Minting may wait on GitHub. Do not use its answer if the
        // checked policy or the applied row moved during that wait.
        let require_current = || -> Result<(), BotCredentialFailure> {
            let current = self.snapshot().rules(mode).is_some_and(|c| {
                c.active.policy_sha256 == active.policy_sha256 && c.github.serves_kind(kind)
            });
            if !current
                || self.store.github_bot_routing_mode() != mode
                || (mode == RoutingMode::Policy
                    && !self
                        .applied_version(agent, usage)?
                        .is_some_and(matches_active))
            {
                self.policy_unavailable(
                    agent,
                    "agent policy changed during credential preparation",
                    usage,
                );
                return Err(BotCredentialDenial::Transient.into());
            }
            Ok(())
        };
        let resource = if kind == "node_repository" && mode == RoutingMode::Policy {
            "binding"
        } else {
            repository
        };
        use PolicyTokenFailure::*;
        let peer = self.peer.as_ref().ok_or(BotCredentialDenial::Transient)?;
        let internal_binding = match usage {
            TokenUse::Bot(_) => None,
            TokenUse::HandleRead => vocabulary::internal_read_binding(kind),
        };
        let binding = match usage {
            TokenUse::Bot(binding) => binding,
            TokenUse::HandleRead if internal_binding.is_none() && mode == RoutingMode::Grants => {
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
        // The vocabulary has no policy version for the vault to compare.
        let policy_version = (mode == RoutingMode::Policy).then_some(version);
        match peer.policy_token(identity, kind, resource, policy_version, binding) {
            Ok(token) => {
                require_current()?;
                if mode == RoutingMode::Grants && token.mode != PolicyTokenMode::Grants {
                    self.policy_unavailable(
                        agent,
                        "vault token mode changed during credential preparation",
                        usage,
                    );
                    return Err(BotCredentialDenial::Transient.into());
                }
                let credential = token.credential;
                if credential
                    .expires_at_ms
                    .is_none_or(|expiry| expiry <= plexus_core::now_ms())
                {
                    return Err(BotCredentialDenial::Transient.into());
                }
                Ok(credential)
            }
            Err(failure) => {
                if matches!(usage, TokenUse::Bot(_)) && failure.is_grants_action_required() {
                    WARN_GRANTS_ACTION_REQUIRED.call_once(|| {
                        tracing::warn!(
                            target: "governance",
                            code = "action_required",
                            permission_kind = %kind,
                            "vault requires an action binding"
                        );
                    });
                }
                let denial = match failure.error.failure {
                    Unsupported => {
                        require_current()?;
                        if mode == RoutingMode::Grants {
                            self.policy_unavailable(
                                agent,
                                "vault did not serve a grants-mode token",
                                usage,
                            );
                        }
                        BotCredentialDenial::Transient
                    }
                    VersionNotActive => {
                        self.health.agent_policy_wakes.read.notify_one();
                        BotCredentialDenial::Transient
                    }
                    Unavailable => BotCredentialDenial::Transient,
                    AuthRequired => BotCredentialDenial::AuthRequired,
                    ActionDigestUnsupported if binding.is_some() => {
                        BotCredentialDenial::ActionDigestUnsupported
                    }
                    NotFound
                    | NotInstalled
                    | ApprovalRequired
                    | ApprovalPolicyChanged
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
        let mode = self.store.github_bot_routing_mode();
        if mode == RoutingMode::Fenced {
            self.policy_unavailable(
                agent,
                "waiting for the vault bot grants view",
                TokenUse::HandleRead,
            );
            return Err(Transient.into());
        }
        let (active, kind) = {
            let snapshot = self.snapshot();
            let checked = snapshot.rules(mode).ok_or(Transient)?;
            // A repo.get suffix does not use the repository-root kind. Match
            // its actual path and query before asking the vault for anything.
            let kind = if action == "github.repo.get"
                && args
                    .get("path")
                    .is_some_and(|path| path.as_str() != Some(""))
            {
                match checked
                    .active
                    .policy
                    .match_repo_get_suffix(repository, args)
                {
                    SuffixMatch::Unique(kind) => kind,
                    SuffixMatch::None | SuffixMatch::Ambiguous => return Err(KindNotServed.into()),
                }
            } else {
                action
            };
            if !checked.github.serves_kind(kind)
                || !checked.active.policy.is_github_agent_read(kind)
            {
                return Err(KindNotServed.into());
            }
            (Arc::clone(&checked.active), kind.to_owned())
        };
        self.prepare_selected(
            agent,
            identity,
            &kind,
            repository,
            (mode, &active),
            TokenUse::HandleRead,
        )
    }

    fn prepare(
        &self,
        agent: &str,
        identity: &str,
        kind: &str,
        repository: &str,
        binding: Option<&ActionBinding>,
    ) -> Result<ResolvedCredential, BotCredentialFailure> {
        let mode = self.store.github_bot_routing_mode();
        if mode == RoutingMode::Fenced {
            self.refuse_policy(agent, "waiting for the vault bot grants view");
            return Err(BotCredentialDenial::Transient.into());
        }
        let checked = self.snapshot().rules(mode).map(|checked| {
            (
                Arc::clone(&checked.active),
                checked.github.serves_kind(kind),
            )
        });
        match checked {
            Some((active, true)) => self.prepare_selected(
                agent,
                identity,
                kind,
                repository,
                (mode, &active),
                TokenUse::Bot(binding),
            ),
            // The rules can't serve what no carried vocabulary defines yet. A
            // retry can't change that, unlike with a policy that catches up.
            Some((_, false)) if vocabulary::awaits_release(kind) => {
                Err(BotCredentialDenial::ActionDigestUnsupported.into())
            }
            Some((_, false)) if mode == RoutingMode::Grants => {
                Err(BotCredentialDenial::KindNotServed.into())
            }
            None if mode == RoutingMode::Grants => Err(BotCredentialDenial::Transient.into()),
            Some((active, false)) => Err(self.unserved_kind(
                agent,
                "loaded agent policy does not serve this kind",
                &active,
            )),
            None => {
                self.refuse_policy(agent, "agent policy not loaded");
                Err(BotCredentialDenial::Transient.into())
            }
        }
    }

    fn bind_repo_get_suffix(
        &self,
        repository: &str,
        args: &Value,
        digest: Option<&str>,
    ) -> Result<ActionBinding, &'static str> {
        let mode = self.store.github_bot_routing_mode();
        let snapshot = self.snapshot();
        let checked = snapshot.rules(mode).ok_or(vocabulary::UNSUPPORTED)?;
        match checked
            .active
            .policy
            .match_repo_get_suffix(repository, args)
        {
            SuffixMatch::Unique(kind) if checked.github.serves_kind(kind) => {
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
        let mode = self.store.github_bot_routing_mode();
        let transient = || RepoGetFailure::new(BotCredentialDenial::Transient.into(), None);
        if mode == RoutingMode::Fenced {
            self.refuse_policy(agent, "waiting for the vault bot grants view");
            return Err(transient());
        }
        let unsupported =
            || RepoGetFailure::new(BotCredentialDenial::ActionDigestUnsupported.into(), None);
        let (active, kind) = {
            let snapshot = self.snapshot();
            let Some(checked) = snapshot.rules(mode) else {
                if mode == RoutingMode::Grants {
                    return Err(transient());
                }
                if binding.is_some() {
                    return Err(unsupported());
                }
                drop(snapshot);
                self.refuse_policy(agent, "agent policy not loaded");
                return Err(transient());
            };
            let kind = match checked
                .active
                .policy
                .match_repo_get_suffix(repository, args)
            {
                SuffixMatch::Unique(kind) => {
                    Some((kind.to_owned(), checked.github.serves_kind(kind)))
                }
                SuffixMatch::None | SuffixMatch::Ambiguous => None,
            };
            (Arc::clone(&checked.active), kind)
        };
        if binding.is_some_and(|binding| {
            !matches!(&kind, Some((kind, true)) if binding.action() == kind && binding.covers(kind))
        }) {
            return Err(unsupported());
        }
        // Use the exact policy that selected the kind, not a fresh snapshot.
        // The kind names the fixed catalog entry for the narrowed attempt, so
        // report it with a vault refusal and never log path segments.
        if let Some((kind, served)) = kind {
            if served {
                return self
                    .prepare_selected(
                        agent,
                        identity,
                        &kind,
                        repository,
                        (mode, &active),
                        TokenUse::Bot(binding),
                    )
                    .map_err(|failure| RepoGetFailure::new(failure, Some(kind)));
            } else if mode == RoutingMode::Policy {
                return Err(self
                    .unserved_kind(
                        agent,
                        "loaded agent policy does not serve this suffix kind",
                        &active,
                    )
                    .into());
            }
        }
        Err(BotCredentialFailure::from(BotCredentialDenial::KindNotServed).into())
    }

    fn record_leg(&self) {
        let count = &mut self.snapshot().token_legs.narrowed;
        *count = count.saturating_add(1);
    }
}
