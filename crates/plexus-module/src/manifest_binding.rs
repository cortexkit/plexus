//! Repository discovery and manifest activation follow-up for the bots whose
//! Fonso lives on this computer. The vault manifest watch and the pass run on
//! every computer; installation reads, proposals, cards and repository binds
//! skip a bot whose Fonso lives elsewhere or can't be placed.

use crate::{blocking_section, ModuleState};
use plexus_core::github::manifest_binding::{
    ApprovalPass, BindingCards, CardReply, CardRequest, Progress, DISCOVERY_INTERVAL,
};
use plexus_core::storage::github_bot_grants::RoutingMode;
use std::{sync::Arc, time::Duration};
use tokio::sync::mpsc;

/// How soon to discover again after Agents and Projects didn't answer, or the
/// vault refused a proposal for now. The vault's wait doubles with each such
/// pass until it reaches the regular interval.
const FIRST_RETRY: Duration = Duration::from_secs(60);

struct NoCards;

impl BindingCards for NoCards {
    fn manifest_binding_card(&self, _: CardRequest<'_>) -> Result<CardReply, String> {
        Ok(CardReply::KindNotAvailable)
    }
}

pub(crate) fn spawn(
    state: Arc<ModuleState>,
    stop: mpsc::Receiver<()>,
) -> tokio::task::JoinHandle<()> {
    spawn_every(state, stop, Duration::from_secs(5))
}

fn spawn_every(
    state: Arc<ModuleState>,
    mut stop: mpsc::Receiver<()>,
    interval: Duration,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let Some(peer) = state.runtime.vault_peer.as_ref() else {
            return;
        };
        let cards = state.runtime.engine.consent_card_client();
        let mut progress = Progress::default();
        let mut last_mode = None;
        let mut watch: Option<plexus_core::credentials::CkcredWatch> = None;
        let mut last_discovery = None;
        let mut refusal_retry = FIRST_RETRY;
        let mut last_watch_attempt = None;
        let mut last_bus_pass = None;
        let mut bus_pending = false;
        let mut tick = tokio::time::interval(interval);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            let event = tokio::select! {
                biased;
                _ = stop.recv() => break,
                _ = state.runtime.manifest_binding_wake.notified() => {
                    bus_pending = true;
                    continue;
                },
                _ = tokio::time::sleep_until(last_bus_pass.unwrap_or_else(tokio::time::Instant::now)), if bus_pending => {
                    bus_pending = false;
                    last_bus_pass = Some(tokio::time::Instant::now() + Duration::from_secs(10));
                    last_discovery = None;
                    None
                },
                _ = tick.tick() => None,
                value = async {
                    match watch.as_mut() {
                        Some(watch) => watch.events.recv().await,
                        None => std::future::pending().await,
                    }
                } => {
                    match value {
                        Some(value) => Some(value),
                        None => { watch = None; continue; }
                    }
                }
            };
            blocking_section(|| {
                let mode = state.store().github_bot_routing_mode();
                if last_mode != Some(mode) {
                    last_mode = Some(mode);
                    progress = Progress::default();
                    last_discovery = None;
                    refusal_retry = FIRST_RETRY;
                    last_watch_attempt = None;
                    watch = None;
                }
                if mode == RoutingMode::Fenced || (mode == RoutingMode::Policy && cards.is_none()) {
                    return;
                }
                let Some(reader) = crate::github_control_reader(&state) else {
                    return;
                };
                let placements = crate::bot_setup::Placements::new(&state, "repository binding");
                let lives_here = |agent: &str| placements.admits(agent);
                let now = plexus_core::storage::now_ms();
                let mut pass = ApprovalPass {
                    store: state.store(),
                    vault: peer.as_ref(),
                    cards: cards.map_or(&NoCards as &dyn BindingCards, |cards| cards),
                    reader: reader.as_ref(),
                    lives_here: &lives_here,
                    agent_projects: &state.runtime.agent_projects,
                    repository_registry: state
                        .runtime
                        .repository_registry
                        .as_deref()
                        .map(|r| r as _),
                    progress: &mut progress,
                };
                let result = if let Some(event) = event.filter(|_| mode == RoutingMode::Policy) {
                    pass.notice(event, now)
                } else if due(last_discovery, now, DISCOVERY_INTERVAL) {
                    let result = pass.discover(now);
                    let mut wait = DISCOVERY_INTERVAL;
                    if placements.unanswered() {
                        wait = FIRST_RETRY;
                    }
                    if progress.ask_again_soon() {
                        wait = wait.min(refusal_retry);
                        refusal_retry = (refusal_retry * 2).min(DISCOVERY_INTERVAL);
                    } else {
                        refusal_retry = FIRST_RETRY;
                    }
                    last_discovery = Some(discovered_at(now, wait));
                    result
                } else {
                    pass.follow_ready(now)
                };
                if let Err(code) = result {
                    tracing::warn!(target: "governance", refusal_code = %code, "manifest binding pass failed");
                }
                if progress.stopped() {
                    watch = None;
                }
                if mode == RoutingMode::Policy
                    && !progress.stopped()
                    && watch.is_none()
                    && due(last_watch_attempt, now, Duration::from_secs(30))
                {
                    last_watch_attempt = Some(now);
                    watch = peer.watch_manifest().ok();
                }
            });
        }
    })
}

/// The time to count the next discovery from, so that it is due after `wait`.
fn discovered_at(now: i64, wait: Duration) -> i64 {
    now.saturating_sub(DISCOVERY_INTERVAL.saturating_sub(wait).as_millis() as i64)
}

fn due(last: Option<i64>, now: i64, interval: Duration) -> bool {
    last.is_none_or(|last| now.saturating_sub(last) >= interval.as_millis() as i64)
}

#[cfg(test)]
mod tests {
    use super::*;
    use plexus_core::credentials::{CkcredRouteError, CkcredRoutePeer, CkcredWatch};
    use serde_json::{json, Value};
    use std::sync::{
        atomic::{AtomicUsize, Ordering},
        Mutex,
    };
    #[test]
    fn discovery_is_due_on_start_and_every_fifteen_minutes() {
        assert!(due(None, 0, DISCOVERY_INTERVAL));
        assert!(!due(Some(1), 900_000, DISCOVERY_INTERVAL));
        assert!(due(Some(1), 900_001, DISCOVERY_INTERVAL));
        for wait in [900_000, 60_000] {
            let last = Some(discovered_at(1_000_000, Duration::from_millis(wait)));
            let wait = wait as i64;
            assert!(!due(last, 1_000_000 + wait - 1, DISCOVERY_INTERVAL));
            assert!(due(last, 1_000_000 + wait, DISCOVERY_INTERVAL));
        }
    }

    struct Vault {
        watches: Mutex<Vec<mpsc::Sender<Value>>>,
    }
    impl CkcredRoutePeer for Vault {
        fn call(&self, method: &str, _: Value) -> Result<Value, CkcredRouteError> {
            assert_eq!(method, "manifest.propose_binding");
            Ok(json!({"result":{"error":{"code":"one_tap_disabled","class":"transient"}}}))
        }
        fn watch_manifest(&self) -> Result<CkcredWatch, CkcredRouteError> {
            let (sender, receiver) = mpsc::channel(16);
            self.watches.lock().unwrap().push(sender);
            Ok(CkcredWatch::from_events(receiver))
        }
    }
    struct Reader(AtomicUsize);
    impl plexus_core::github::control::InstallationReader for Reader {
        fn repositories(
            &self,
            _: &str,
        ) -> Result<plexus_core::credentials::InstallationRepositories, String> {
            self.0.fetch_add(1, Ordering::SeqCst);
            Ok(plexus_core::credentials::InstallationRepositories::selected(["org/repo"]))
        }
    }
    async fn until(predicate: impl Fn() -> bool) {
        tokio::time::timeout(crate::bounded::HANG_GUARD, async {
            while !predicate() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn bus_wake_runs_one_coalesced_discovery_pass_before_the_timer() {
        let store = Arc::new(crate::test_support::open_memory_store(
            "manifest-bus-worker",
        ));
        store
            .put_github_handle(&plexus_core::storage::github_store::GithubHandle {
                app_handle_id: "test-app".into(),
                agent_id: "test-agent".into(),
                app_id: 7,
                installation_id: None,
                credential_reference: "github_app:test-app".into(),
                credential_generation: 1,
                status: "enabled".into(),
                proven_at: None,
                connection_principal: "direct".into(),
                connection_id: "test-connection".into(),
            })
            .unwrap();
        let mut runtime = crate::runtime_for_test(store);
        let reader = Arc::new(Reader(AtomicUsize::new(0)));
        runtime.vault_peer = Some(Arc::new(Vault {
            watches: Mutex::new(vec![]),
        }));
        runtime.github_control_reader = Some(reader.clone());
        runtime.github_handle_credentials =
            Some(crate::consent_test_support::anonymous_handle_credentials());
        runtime.engine = runtime
            .engine
            .with_consent_cards(crate::consent_test_support::pending_cards());
        let state = Arc::new(ModuleState {
            runtime,
            health: Arc::new(crate::health::HealthState::new()),
        });
        let (stop, rx) = mpsc::channel(1);
        let task = spawn_every(state.clone(), rx, Duration::from_secs(60 * 60));
        until(|| reader.0.load(Ordering::SeqCst) == 1).await;
        state.runtime.manifest_binding_wake.notify_one();
        state.runtime.manifest_binding_wake.notify_one();
        until(|| reader.0.load(Ordering::SeqCst) == 2).await;
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(
            reader.0.load(Ordering::SeqCst),
            2,
            "one discovery consumes a burst"
        );
        stop.send(()).await.unwrap();
        task.await.unwrap();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn worker_reads_a_bot_only_while_its_fonso_lives_here() {
        use plexus_core::agent_registry::{BotResidence, StubAgentRegistry};
        let store = Arc::new(crate::test_support::open_memory_store("manifest-worker"));
        store
            .put_github_handle(&plexus_core::storage::github_store::GithubHandle {
                app_handle_id: "test-app".into(),
                agent_id: "test-agent".into(),
                app_id: 7,
                installation_id: None,
                credential_reference: "github_app:test-app".into(),
                credential_generation: 1,
                status: "enabled".into(),
                proven_at: None,
                connection_principal: "direct".into(),
                connection_id: "test-connection".into(),
            })
            .unwrap();
        let mut runtime = crate::runtime_for_test(store);
        let peer = Arc::new(Vault {
            watches: Mutex::new(vec![]),
        });
        let reader = Arc::new(Reader(AtomicUsize::new(0)));
        let registry = Arc::new(StubAgentRegistry::default().with_local_bots());
        registry.set_bot_residence("test-agent", BotResidence::Unavailable);
        runtime.vault_peer = Some(peer.clone());
        runtime.github_control_reader = Some(reader.clone());
        runtime.github_handle_credentials =
            Some(crate::consent_test_support::anonymous_handle_credentials());
        runtime.engine = runtime
            .engine
            .with_consent_cards(crate::consent_test_support::pending_cards());
        runtime.without_a_role();
        runtime.agent_registry = registry.clone();
        let state = Arc::new(ModuleState {
            health: Arc::new(crate::health::HealthState::new()),
            runtime,
        });
        let (stop, receiver) = mpsc::channel(1);
        let discovered = || {
            let state = state.clone();
            async move {
                // Clear the wake throttle by restarting the worker instead of
                // waiting for the next timed discovery.
                let (stop, receiver) = mpsc::channel(1);
                let task = spawn_every(state, receiver, Duration::from_millis(10));
                tokio::time::sleep(Duration::from_millis(100)).await;
                stop.send(()).await.unwrap();
                task.await.unwrap();
            }
        };
        for elsewhere in [
            BotResidence::Unavailable,
            BotResidence::Moving,
            BotResidence::Remote(None),
        ] {
            registry.set_bot_residence("test-agent", elsewhere);
            discovered().await;
            assert_eq!(reader.0.load(Ordering::SeqCst), 0);
        }
        registry.set_bot_residence("test-agent", BotResidence::Local);
        crate::test_support::stage_arriving_bot(state.store(), "test-agent");
        discovered().await;
        assert_eq!(reader.0.load(Ordering::SeqCst), 0, "its move isn't over");
        crate::test_support::abort_arriving_bot(state.store(), "test-agent");
        let task = spawn_every(state.clone(), receiver, Duration::from_millis(10));
        until(|| reader.0.load(Ordering::SeqCst) == 1).await;
        assert!(!peer.watches.lock().unwrap().is_empty());
        assert!(state.store().github_manifest_bindings().unwrap().is_empty());
        stop.send(()).await.unwrap();
        task.await.unwrap();
    }
}
