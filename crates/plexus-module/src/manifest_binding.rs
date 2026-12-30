//! Repository discovery for the bots whose Fonso lives on this computer. The
//! pass runs on every computer; installation reads and the questions to the
//! vault skip a bot whose Fonso lives elsewhere or can't be placed.

use crate::ModuleState;
use plexus_core::clock::wait_is_over;
use plexus_core::github::manifest_binding::{DiscoveryPass, Progress, DISCOVERY_INTERVAL};
use plexus_core::storage::github_bot_grants::VaultView;
use std::{
    collections::BTreeSet,
    sync::{Arc, Mutex, PoisonError},
    time::Duration,
};
use tokio::sync::{futures::Notified, mpsc, Notify};

/// How soon to discover again after Agents and Projects didn't answer, or the
/// vault refused a proposal for now. The vault's wait doubles with each such
/// pass until it reaches the regular interval.
const FIRST_RETRY: Duration = Duration::from_secs(60);

/// Wakes the discovery, and says which bots it begins with.
#[derive(Default)]
pub(crate) struct Wake {
    notify: Notify,
    first: Mutex<BTreeSet<String>>,
}

impl Wake {
    pub(crate) fn notify_one(&self) {
        self.notify.notify_one();
    }

    pub(crate) fn notified(&self) -> Notified<'_> {
        self.notify.notified()
    }

    /// A person answered the card of these bots.
    pub(crate) fn card_settled(&self, app_handle_ids: BTreeSet<String>) {
        self.first
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .extend(app_handle_ids);
        self.notify.notify_one();
    }

    pub(crate) fn take_first(&self) -> BTreeSet<String> {
        std::mem::take(&mut *self.first.lock().unwrap_or_else(PoisonError::into_inner))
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
        if state.runtime.vault_peer.is_none() {
            return;
        }
        let mut discovery = Discovery::default();
        let mut next_woken_pass = tokio::time::Instant::now();
        let mut woken = false;
        let mut tick = tokio::time::interval(interval);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tokio::select! {
                biased;
                _ = stop.recv() => break,
                _ = state.runtime.manifest_binding_wake.notified() => {
                    woken = true;
                    continue;
                },
                _ = tokio::time::sleep_until(next_woken_pass), if woken => {
                    woken = false;
                    next_woken_pass = tokio::time::Instant::now() + Duration::from_secs(10);
                    discovery.last = None;
                },
                _ = tick.tick() => {},
            }
            // A pass asks other modules about every bot, and each question can
            // take until its own timeout when that module is away.
            let state = Arc::clone(&state);
            let pass = move || {
                discovery.look(&state);
                discovery
            };
            match crate::unless_stopped(&mut stop, pass).await {
                Some(looked) => discovery = looked,
                None => break,
            }
        }
    })
}

/// What one pass leaves for the next.
struct Discovery {
    progress: Progress,
    was_current: bool,
    last: Option<i64>,
    refusal_retry: Duration,
}

impl Default for Discovery {
    fn default() -> Self {
        Self {
            progress: Progress::default(),
            was_current: false,
            last: None,
            refusal_retry: FIRST_RETRY,
        }
    }
}

impl Discovery {
    /// Look at every bot if it's time to.
    fn look(&mut self, state: &ModuleState) {
        let current = state.store().github_vault_view() == VaultView::Current;
        if self.was_current != current {
            *self = Self {
                was_current: current,
                ..Self::default()
            };
        }
        let now = plexus_core::storage::now_ms();
        if !current || !due(self.last, now, DISCOVERY_INTERVAL) {
            return;
        }
        let (Some(peer), Some(reader)) = (
            &state.runtime.vault_peer,
            crate::github_control_reader(state),
        ) else {
            return;
        };
        let placements = crate::bot_setup::Placements::new(state, "repository binding");
        self.progress
            .look_first(state.runtime.manifest_binding_wake.take_first());
        let result = DiscoveryPass {
            store: state.store(),
            vault: peer.as_ref(),
            reader: reader.as_ref(),
            lives_here: &|agent| placements.admits(agent),
            agent_projects: &state.runtime.agent_projects,
            repository_registry: state.runtime.repository_registry.as_deref().map(|r| r as _),
            progress: &mut self.progress,
        }
        .discover(now);
        let mut wait = DISCOVERY_INTERVAL;
        if placements.unanswered() {
            wait = FIRST_RETRY;
        }
        if self.progress.ask_again_soon() {
            wait = wait.min(self.refusal_retry);
            self.refusal_retry = (self.refusal_retry * 2).min(DISCOVERY_INTERVAL);
        } else {
            self.refusal_retry = FIRST_RETRY;
        }
        self.last = Some(discovered_at(now, wait));
        if let Err(code) = result {
            tracing::warn!(target: "governance", refusal_code = %code, "manifest binding pass failed");
        }
    }
}

/// The time to count the next discovery from, so that it is due after `wait`.
fn discovered_at(now: i64, wait: Duration) -> i64 {
    now.saturating_sub(DISCOVERY_INTERVAL.saturating_sub(wait).as_millis() as i64)
}

fn due(last: Option<i64>, now: i64, interval: Duration) -> bool {
    last.is_none_or(|last| wait_is_over(last, interval.as_millis() as i64, now))
}

#[cfg(test)]
mod tests {
    use super::*;
    use plexus_core::agent_registry::BotResidence;
    use plexus_core::credentials::{CkcredRouteError, CkcredRoutePeer};
    use plexus_core::github::bot_permissions::vault_view::ActiveBotGrants;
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
        // The last one was while the clock was ahead.
        assert!(due(Some(86_400_000), 1, DISCOVERY_INTERVAL));
        for wait in [900_000, 60_000] {
            let last = Some(discovered_at(1_000_000, Duration::from_millis(wait)));
            let wait = wait as i64;
            assert!(!due(last, 1_000_000 + wait - 1, DISCOVERY_INTERVAL));
            assert!(due(last, 1_000_000 + wait, DISCOVERY_INTERVAL));
        }
    }

    /// A vault that has no time for a list now, and the lists it was sent.
    #[derive(Default)]
    struct Vault(Mutex<Vec<Value>>);
    impl CkcredRoutePeer for Vault {
        fn call(&self, method: &str, params: Value) -> Result<Value, CkcredRouteError> {
            if method == "manifest.propose_groups" {
                return Ok(json!({"code":"unknown_method"}));
            }
            assert_eq!(method, "manifest.propose_bindings");
            self.0.lock().unwrap().push(params["repos"].clone());
            Ok(json!({"code":"unknown_method"}))
        }
    }
    fn store_with_a_bot(name: &str) -> Arc<plexus_core::PlexusStore> {
        let store = Arc::new(crate::test_support::open_memory_store(name));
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
        store
    }
    /// The vault answers with a view that names no bot.
    fn view_arrives(store: &plexus_core::PlexusStore) {
        let view = ActiveBotGrants {
            generation: 1,
            bindings: vec![],
        };
        store
            .observe_github_bot_grants(&view, &|_| BotResidence::Local)
            .unwrap()
            .unwrap();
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
        let store = store_with_a_bot("manifest-bus-worker");
        view_arrives(&store);
        let mut runtime = crate::runtime_for_test(store);
        let reader = Arc::new(Reader(AtomicUsize::new(0)));
        runtime.vault_peer = Some(Arc::new(Vault::default()));
        runtime.github_control_reader = Some(reader.clone());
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
    async fn a_stop_does_not_wait_for_a_pass() {
        struct Stuck(Mutex<Option<std::sync::mpsc::Receiver<()>>>, Arc<Notify>);
        impl plexus_core::github::control::InstallationReader for Stuck {
            fn repositories(
                &self,
                _: &str,
            ) -> Result<plexus_core::credentials::InstallationRepositories, String> {
                self.1.notify_one();
                let answer = self.0.lock().unwrap().take().unwrap();
                let _ = answer.recv_timeout(crate::bounded::HANG_GUARD);
                Err("nobody answered".into())
            }
        }
        let store = store_with_a_bot("manifest-stop");
        view_arrives(&store);
        let mut runtime = crate::runtime_for_test(store);
        let (answer, waits) = std::sync::mpsc::channel();
        let asked = Arc::new(Notify::new());
        runtime.vault_peer = Some(Arc::new(Vault::default()));
        runtime.github_control_reader =
            Some(Arc::new(Stuck(Mutex::new(Some(waits)), asked.clone())));
        let state = Arc::new(ModuleState {
            runtime,
            health: Arc::new(crate::health::HealthState::new()),
        });
        let (stop, receiver) = mpsc::channel(1);
        let task = spawn_every(state, receiver, Duration::from_millis(10));
        asked.notified().await;
        drop(stop);
        tokio::time::timeout(crate::bounded::HANG_GUARD / 2, task)
            .await
            .unwrap()
            .unwrap();
        drop(answer);
    }

    /// Nothing is asked until the vault's view is there, and the first look
    /// then doesn't wait for the regular interval.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_first_look_waits_for_the_vaults_view() {
        let store = store_with_a_bot("manifest-waiting");
        let mut runtime = crate::runtime_for_test(store.clone());
        let reader = Arc::new(Reader(AtomicUsize::new(0)));
        let peer = Arc::new(Vault::default());
        runtime.vault_peer = Some(peer.clone());
        runtime.github_control_reader = Some(reader.clone());
        let state = Arc::new(ModuleState {
            runtime,
            health: Arc::new(crate::health::HealthState::new()),
        });
        let (stop, rx) = mpsc::channel(1);
        let task = spawn_every(state, rx, Duration::from_millis(10));
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(reader.0.load(Ordering::SeqCst), 0);
        assert!(peer.0.lock().unwrap().is_empty());
        view_arrives(&store);
        until(|| peer.0.lock().unwrap().len() == 1).await;
        stop.send(()).await.unwrap();
        task.await.unwrap();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn worker_reads_a_bot_only_while_its_fonso_lives_here() {
        use plexus_core::agent_registry::StubAgentRegistry;
        let store = store_with_a_bot("manifest-worker");
        view_arrives(&store);
        let mut runtime = crate::runtime_for_test(store);
        let peer = Arc::new(Vault::default());
        let reader = Arc::new(Reader(AtomicUsize::new(0)));
        let registry = Arc::new(StubAgentRegistry::default().with_local_bots());
        registry.set_bot_residence("test-agent", BotResidence::Unavailable);
        runtime.vault_peer = Some(peer.clone());
        runtime.github_control_reader = Some(reader.clone());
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
        // A stop doesn't wait for a pass, so one from before can still be running here. The move
        // has to stand before the Fonso lives here, or that pass would rightly read the bot.
        crate::test_support::stage_arriving_bot(state.store(), "test-agent");
        registry.set_bot_residence("test-agent", BotResidence::Local);
        discovered().await;
        assert_eq!(reader.0.load(Ordering::SeqCst), 0, "its move isn't over");
        crate::test_support::abort_arriving_bot(state.store(), "test-agent");
        let task = spawn_every(state.clone(), receiver, Duration::from_millis(10));
        until(|| peer.0.lock().unwrap().len() == 1).await;
        assert_eq!(*peer.0.lock().unwrap(), [json!(["org/repo"])]);
        assert!(state.store().github_manifest_bindings().unwrap().is_empty());
        stop.send(()).await.unwrap();
        task.await.unwrap();
    }
}
