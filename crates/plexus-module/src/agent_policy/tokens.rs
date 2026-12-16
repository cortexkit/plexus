use super::{ActivePolicy, Snapshot};
use crate::{composition::ModuleRuntime, health::HealthState};
use plexus_core::credentials::{CkcredRoutePeer, PolicyTokenFailure, PolicyTokenMode};
use plexus_core::diag;
use plexus_core::github::agent_policy::{repo_get_suffix_template, SuffixMatch};
use plexus_core::github::credential::{
    BotCredentialDenial, BotCredentialFailure, BroadSuffix, GithubPolicyTokens, RepoGetFailure,
    RepoGetToken,
};
use plexus_core::github::vocabulary::{self, ActionBinding};
use plexus_core::storage::github_bot_grants::RoutingMode;
use plexus_core::{PlexusStore, ResolvedCredential};
use serde::Serialize;
use serde_json::Value;
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, MutexGuard, Once};
use std::time::{Duration, Instant};

const MAX_SUFFIX_TEMPLATES: usize = 32;
const MAX_LOGGED_AGENTS: usize = 256;
const REFUSAL_LOG_WINDOW: Duration = Duration::from_secs(60);
static WARN_AMBIGUOUS_SUFFIX: Once = Once::new();
static WARN_GRANTS_ACTION_REQUIRED: Once = Once::new();

#[derive(Default, Serialize)]
pub(super) struct LegCounts {
    narrowed: u64,
    broad: u64,
}

#[derive(Default)]
pub(super) struct SuffixLegCounts {
    pub(super) templates: BTreeMap<String, TemplateCount>,
    pub(super) overflow: u64,
}

#[derive(Default, Serialize)]
#[serde(transparent)]
pub(super) struct TemplateCount {
    count: u64,
    #[serde(skip)]
    logged_unmatched: bool,
}

impl SuffixLegCounts {
    fn record(&mut self, template: &str, unmatched: bool) -> bool {
        let count = if let Some(count) = self.templates.get_mut(template) {
            count
        } else if self.templates.len() < MAX_SUFFIX_TEMPLATES {
            self.templates.entry(template.into()).or_default()
        } else {
            self.overflow = self.overflow.saturating_add(1);
            return false;
        };
        count.count = count.count.saturating_add(1);
        unmatched && !std::mem::replace(&mut count.logged_unmatched, true)
    }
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
            diag!(warn governance: "GitHub bot credential refused: agent={agent:?} reason={reason}");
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

    fn allow_broad_without_policy(
        &self,
        agent: &str,
        reason: &str,
        unserved_by: Option<&ActivePolicy>,
    ) -> Result<(), BotCredentialFailure> {
        // After a restart the vault may report no active policy, but the
        // agent's policy-derived permissions are still applied in the store.
        if let Some((version, sha256)) = self.applied_version(agent, TokenUse::Bot(None))? {
            self.refuse_policy(agent, reason);
            // Only the applied policy can definitively rule out a kind. A
            // missing or mismatched snapshot may catch up on the next refresh.
            let denial = if unserved_by.is_some_and(|active| {
                active.policy.version == version && active.policy_sha256 == sha256
            }) {
                BotCredentialDenial::KindNotServed
            } else {
                BotCredentialDenial::Transient
            };
            return Err(denial.into());
        }
        Ok(())
    }

    fn prepare_selected(
        &self,
        agent: &str,
        identity: &str,
        kind: &str,
        repository: &str,
        selected: (RoutingMode, &ActivePolicy),
        usage: TokenUse<'_>,
    ) -> Result<Option<ResolvedCredential>, BotCredentialFailure> {
        let (mode, active) = selected;
        let version = active.policy.version;
        let matches_active = |(applied_version, sha256): (i64, String)| {
            applied_version == version && sha256 == active.policy_sha256
        };
        if mode == RoutingMode::Policy {
            let Some(applied) = self.applied_version(agent, usage)? else {
                return Ok(None);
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
            let current = self.snapshot().checked.as_ref().is_some_and(|c| {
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
        let internal_binding;
        let binding = match usage {
            TokenUse::Bot(binding) => binding,
            TokenUse::HandleRead if mode == RoutingMode::Grants => {
                internal_binding = vocabulary::internal_read_binding(kind)
                    .ok_or(BotCredentialDenial::KindNotServed)?;
                Some(&internal_binding)
            }
            TokenUse::HandleRead => None,
        };
        if binding.is_some_and(|binding| !binding.covers(kind)) {
            return Err(BotCredentialDenial::ActionDigestUnsupported.into());
        }
        match peer.policy_token(identity, kind, resource, version, binding) {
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
                Ok(Some(credential))
            }
            Err(failure) => {
                if matches!(usage, TokenUse::Bot(_)) && failure.is_grants_action_required() {
                    WARN_GRANTS_ACTION_REQUIRED.call_once(|| {
                        diag!(warn governance: "vault requires an action binding: code=action_required kind={kind:?}");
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
                            return Err(failure.map_error(|_| BotCredentialDenial::Transient));
                        }
                        return Ok(None);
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
            let checked = snapshot.checked.as_ref().ok_or(Transient)?;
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
        )?
        .ok_or_else(|| Transient.into())
    }

    fn prepare(
        &self,
        agent: &str,
        identity: &str,
        kind: &str,
        repository: &str,
        binding: Option<&ActionBinding>,
    ) -> Result<Option<ResolvedCredential>, BotCredentialFailure> {
        let mode = self.store.github_bot_routing_mode();
        if mode == RoutingMode::Fenced {
            self.refuse_policy(agent, "waiting for the vault bot grants view");
            return Err(BotCredentialDenial::Transient.into());
        }
        let checked = self.snapshot().checked.as_ref().map(|checked| {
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
            Some((_, false)) if mode == RoutingMode::Grants => {
                Err(BotCredentialDenial::KindNotServed.into())
            }
            None if mode == RoutingMode::Grants => Err(BotCredentialDenial::Transient.into()),
            other => {
                self.allow_broad_without_policy(
                    agent,
                    "no loaded agent policy serves this kind",
                    other.as_ref().map(|(active, _)| active.as_ref()),
                )?;
                Ok(None)
            }
        }
    }

    fn bind_repo_get_suffix(
        &self,
        repository: &str,
        args: &Value,
        digest: &str,
    ) -> Result<ActionBinding, &'static str> {
        let snapshot = self.snapshot();
        let checked = snapshot.checked.as_ref().ok_or(vocabulary::UNSUPPORTED)?;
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
    ) -> Result<RepoGetToken, RepoGetFailure> {
        let mode = self.store.github_bot_routing_mode();
        let transient = || RepoGetFailure::new(BotCredentialDenial::Transient.into(), None);
        if mode == RoutingMode::Fenced {
            self.refuse_policy(agent, "waiting for the vault bot grants view");
            return Err(transient());
        }
        let unsupported =
            || RepoGetFailure::new(BotCredentialDenial::ActionDigestUnsupported.into(), None);
        let (active, catalog, kind, unmatched) = {
            let snapshot = self.snapshot();
            let Some(checked) = &snapshot.checked else {
                if mode == RoutingMode::Grants {
                    return Err(transient());
                }
                if binding.is_some() {
                    return Err(unsupported());
                }
                drop(snapshot);
                self.allow_broad_without_policy(agent, "agent policy not loaded", None)?;
                let catalog = self.store.cached_manifest(super::GITHUB_CATALOG).ok();
                return Ok(RepoGetToken::Broad(BroadSuffix {
                    template: repo_get_suffix_template(
                        catalog.as_ref().map_or(&[], |c| &c.actions_baseline),
                        None,
                        args,
                    ),
                    unmatched: true,
                }));
            };
            let (kind, unmatched) = match checked
                .active
                .policy
                .match_repo_get_suffix(repository, args)
            {
                SuffixMatch::Unique(kind) => (
                    Some((kind.to_owned(), checked.github.serves_kind(kind))),
                    false,
                ),
                SuffixMatch::None => (None, true),
                SuffixMatch::Ambiguous => {
                    WARN_AMBIGUOUS_SUFFIX.call_once(|| diag!(warn governance: "multiple agent policy kinds match a GitHub repo.get suffix; using the scoped installation token"));
                    (None, false)
                }
            };
            (
                Arc::clone(&checked.active),
                Arc::clone(&checked.catalog),
                kind,
                unmatched,
            )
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
                match self.prepare_selected(
                    agent,
                    identity,
                    &kind,
                    repository,
                    (mode, &active),
                    TokenUse::Bot(binding),
                ) {
                    Ok(Some(token)) => return Ok(RepoGetToken::Narrowed(token)),
                    Ok(None) => {}
                    Err(failure) => {
                        return Err(RepoGetFailure::new(failure, Some(kind)));
                    }
                }
            } else if mode == RoutingMode::Policy {
                self.allow_broad_without_policy(
                    agent,
                    "loaded agent policy does not serve this suffix kind",
                    Some(&active),
                )?;
            }
        }
        if binding.is_some() {
            return Err(unsupported());
        }
        if mode == RoutingMode::Grants {
            return Err(RepoGetFailure::new(
                BotCredentialDenial::KindNotServed.into(),
                None,
            ));
        }
        Ok(RepoGetToken::Broad(BroadSuffix {
            template: repo_get_suffix_template(
                &catalog.actions_baseline,
                Some(&active.policy),
                args,
            ),
            unmatched,
        }))
    }

    fn record_leg(&self, narrowed: bool, broad_suffix: Option<BroadSuffix>) {
        let mut snapshot = self.snapshot();
        let counts = &mut snapshot.token_legs;
        let count = if narrowed {
            &mut counts.narrowed
        } else {
            &mut counts.broad
        };
        *count = count.saturating_add(1);
        if let Some(BroadSuffix {
            template,
            unmatched,
        }) = broad_suffix
        {
            let log = snapshot.broad_suffix_legs.record(&template, unmatched);
            drop(snapshot);
            if log {
                diag!(info governance: "unmatched GitHub repo.get suffix: {template}");
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn suffix_telemetry_counts_overflow_without_forgetting_tracked_templates() {
        let mut counts = SuffixLegCounts::default();
        assert!(!counts.record("issues/{}", false));
        assert!(counts.record("issues/{}", true));
        assert!(!counts.record("issues/{}", true));
        for index in 1..32 {
            assert!(counts.record(&"{}/".repeat(index), true));
        }
        assert!(!counts.record("commits/{}", true));
        assert!(!counts.record("issues/{}", true));
        assert!(!counts.record("commits/{}", true));
        assert_eq!(counts.templates.len(), 32);
        assert_eq!(counts.overflow, 2);
        assert_eq!(counts.templates["issues/{}"].count, 4);
    }
}
