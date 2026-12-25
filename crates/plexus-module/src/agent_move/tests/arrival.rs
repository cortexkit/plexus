//! The computer that receives a bot, between the staged import and the end of
//! the move. Agents and Projects already places the Fonso here by then, and the
//! vault lists its App.

use super::*;
use plexus_core::agent_registry::{AgentLookup, StubAgentRegistry};
use plexus_core::credentials::{
    CkcredRouteError, CkcredRoutePeer, CkcredWatch, InstallationRepositories,
};
use plexus_core::github::control::InstallationReader;
use plexus_core::storage::github_store::{GithubHandle, GithubImportRow};
use tokio::sync::mpsc;

const ARRIVING: &str = "agent_0123456789abcdef";
const SLUG: &str = "arriving-bot";
const CONNECTION: &str = "github-handle-arriving-bot";

#[derive(Default)]
struct ListingVault {
    listed: AtomicUsize,
    watches: Mutex<Vec<mpsc::Sender<Value>>>,
}

impl CkcredRoutePeer for ListingVault {
    fn call(&self, method: &str, _: Value) -> Result<Value, CkcredRouteError> {
        assert_eq!(method, "credential.list_scoped");
        self.listed.fetch_add(1, Ordering::SeqCst);
        Ok(json!({"result":{"credentials":[{
            "id":format!("github_app:{SLUG}"), "state":"active", "provider":null,
            "categories":[], "incarnation":"one", "record_version":1,
            "github_app":{"created_by":"vault","slug":SLUG,"app_id":"42","agent":ARRIVING}
        }]}}))
    }

    fn watch_scoped(&self) -> Result<CkcredWatch, CkcredRouteError> {
        let (sender, receiver) = mpsc::channel(16);
        self.watches.lock().unwrap().push(sender);
        Ok(CkcredWatch::from_events(receiver))
    }
}

struct Installation(bool);

impl InstallationReader for Installation {
    fn repositories(&self, _: &str) -> Result<InstallationRepositories, String> {
        if self.0 {
            Ok(InstallationRepositories::selected(["org/one"]))
        } else {
            Err("installation_repositories_github_unavailable".into())
        }
    }
}

fn store_with_catalog() -> (Arc<PlexusStore>, Scratch) {
    let (store, scratch) = empty_store();
    let catalog = include_str!("../../../../../catalog/github_rest.jsonc");
    let manifest = plexus_core::ingest_value(
        serde_json::from_str(&subc_jsonc::jsonc_to_json(catalog).unwrap()).unwrap(),
    )
    .unwrap();
    store.upsert_manifest("system", &manifest).unwrap();
    (store, scratch)
}

fn body(op: Op, params: &Value) -> Vec<u8> {
    serde_json::to_vec(&json!({"method":op.method(),"params":params})).unwrap()
}

/// Every row an import would write for the arriving bot.
fn bot_rows(scratch: &Scratch) -> i64 {
    rusqlite::Connection::open(scratch)
        .unwrap()
        .query_row(
            "SELECT (SELECT COUNT(*) FROM github_app_handle)+(SELECT COUNT(*) FROM connections)
                  +(SELECT COUNT(*) FROM grants)+(SELECT COUNT(*) FROM github_attested_probe)",
            [],
            |row| row.get(0),
        )
        .unwrap()
}

async fn until(what: &str, condition: impl Fn() -> bool) {
    tokio::time::timeout(crate::bounded::HANG_GUARD, async {
        while !condition() {
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("{what}"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_importer_leaves_an_arriving_bot_alone_until_its_move_ends() {
    for (installation_readable, end) in [
        (true, Op::Activate),
        (false, Op::Activate),
        (true, Op::Abort),
    ] {
        let (source, _source_scratch) = store_with_catalog();
        source
            .import_github_handles(&[GithubImportRow {
                handle: GithubHandle {
                    app_handle_id: SLUG.into(),
                    agent_id: ARRIVING.into(),
                    app_id: 42,
                    installation_id: None,
                    credential_reference: format!("github_app:{SLUG}"),
                    credential_generation: 0,
                    status: "enabled".into(),
                    proven_at: None,
                    connection_principal: "direct".into(),
                    connection_id: CONNECTION.into(),
                },
                repositories: vec!["org/one".into()],
                grants: vec![],
                module_actions: vec!["github.repo.get".into()],
                policies: vec![],
            }])
            .unwrap();
        let peers = PeersFixture::default();
        peers.present.store(true, Ordering::SeqCst);
        let cut = params(CUT, ARRIVING);
        let _: PrepareReply = accepted(&source, &peers, Op::Prepare, &cut).await;
        let _: ExportReply = accepted(&source, &peers, Op::Export, &cut).await;

        let (destination, scratch) = store_with_catalog();
        let vault = Arc::new(ListingVault::default());
        let mut runtime = crate::runtime_for_test(destination.clone());
        runtime.vault_peer = Some(vault.clone());
        runtime.agent_registry = Arc::new(
            StubAgentRegistry::with_default_response(AgentLookup::Known).with_local_bots(),
        );
        runtime.github_control_reader = Some(Arc::new(Installation(installation_readable)));
        let state = Arc::new(ModuleState {
            health: Arc::new(crate::health::HealthState::new()),
            runtime,
        });
        dispatch_live(&state, &peers, &body(Op::Import, &cut))
            .await
            .unwrap();
        let staged = bot_rows(&scratch);

        let (stop, receiver) = mpsc::channel(1);
        let importer = crate::web_search_auto::spawn(state.clone(), receiver);
        until("the importer watches the vault", || {
            !vault.watches.lock().unwrap().is_empty()
        })
        .await;
        let watch = vault.watches.lock().unwrap()[0].clone();
        // The key turns active in this vault. The second listing starts only
        // after the pass over the first one is complete.
        for listed in 1..=2 {
            watch.send(json!({"kind":"changed"})).await.unwrap();
            until("the importer lists the vault", || {
                vault.listed.load(Ordering::SeqCst) >= listed
            })
            .await;
        }
        assert_eq!(bot_rows(&scratch), staged, "the importer wrote to it");
        assert_eq!(
            crate::bot_setup::refusal(&state, ARRIVING).unwrap()["error"]["code"],
            "agent_moving"
        );

        let ended = std::time::Instant::now();
        dispatch_live(&state, &peers, &body(end, &cut))
            .await
            .unwrap_or_else(|error| panic!("{}: {error:?}", end.method()));
        // The end of the move, not the next retry, makes the importer look again.
        until("the importer finds the bot complete", || {
            let report = serde_json::to_value(state.health.report()).unwrap();
            report["metrics"]["botPermissions"]["imports"]["imported"] == json!([SLUG])
        })
        .await;
        assert!(
            ended.elapsed() < std::time::Duration::from_secs(50),
            "only the minute's retry found it"
        );
        let (handle, bound) = destination
            .github_handle_and_bindings(SLUG)
            .unwrap()
            .unwrap();
        assert_eq!(handle.status, "enabled");
        // An activated bot brings its bindings; an import starts without any.
        let expected: &[&str] = if end == Op::Activate {
            &["org/one"]
        } else {
            &[]
        };
        assert_eq!(bound, expected);
        assert_eq!(crate::bot_setup::refusal(&state, ARRIVING), None);
        stop.send(()).await.unwrap();
        importer.await.unwrap();
    }
}

/// Both computers know from their own store that the bot is on its way, also the
/// one that has none of its rows yet.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn both_computers_say_how_far_a_moving_bot_is() {
    use plexus_core::storage::github_bot_state::BotStage;
    let (source, _source_scratch) = store_with_catalog();
    source
        .import_github_handles(&[GithubImportRow {
            handle: GithubHandle {
                app_handle_id: SLUG.into(),
                agent_id: ARRIVING.into(),
                app_id: 42,
                installation_id: None,
                credential_reference: format!("github_app:{SLUG}"),
                credential_generation: 0,
                status: "enabled".into(),
                proven_at: None,
                connection_principal: "direct".into(),
                connection_id: CONNECTION.into(),
            },
            repositories: vec!["org/one".into()],
            grants: vec![],
            module_actions: vec!["github.repo.get".into()],
            policies: vec![],
        }])
        .unwrap();
    let (destination, _scratch) = store_with_catalog();
    let states = || {
        [&source, &destination].map(|store| {
            let bot = store.github_bot_state(ARRIVING).unwrap();
            assert_eq!(bot.slug.is_none(), bot.stage == BotStage::None);
            assert!(bot.slug.is_none_or(|slug| slug == SLUG));
            assert_eq!(bot.usable.is_empty(), bot.stage != BotStage::Ready);
            bot.stage
        })
    };
    assert_eq!(states(), [BotStage::Ready, BotStage::None]);
    let peers = PeersFixture::default();
    peers.present.store(true, Ordering::SeqCst);
    let cut = params(CUT, ARRIVING);
    let _: PrepareReply = accepted(&source, &peers, Op::Prepare, &cut).await;
    assert_eq!(states(), [BotStage::Moving, BotStage::None]);
    let _: ExportReply = accepted(&source, &peers, Op::Export, &cut).await;
    run(&destination, &peers, Op::Import, &cut).await.unwrap();
    assert_eq!(states(), [BotStage::Moving, BotStage::Moving]);
    let mut release = cut.clone();
    release["holder"] = json!(BOX);
    release["holderBox"] = json!(BOX);
    run(&source, &peers, Op::Release, &release).await.unwrap();
    run(&destination, &peers, Op::Activate, &cut).await.unwrap();
    assert_eq!(states(), [BotStage::Elsewhere, BotStage::Ready]);
}

/// A Fonso without a bot moves as well. That must not look like a bot.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_fonso_that_moves_without_a_bot_has_none() {
    use plexus_core::storage::github_bot_state::BotStage;
    let (store, _scratch) = store_with_catalog();
    crate::test_support::stage_arriving_bot(&store, ARRIVING);
    assert_eq!(
        store.github_bot_state(ARRIVING).unwrap().stage,
        BotStage::None
    );
}
