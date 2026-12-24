//! `github.bot` over rows that the real import, look, approval and move wrote.

use super::*;
use crate::connections_app::{GITHUB_BOT, GITHUB_COVERAGE};
use plexus_core::agent_projects::AgentProjects;
use plexus_core::agent_registry::BotResidence;
use plexus_core::credentials::InstallationRepositories;
use plexus_core::github::agent_policy::bot_grants::decode_active;
use plexus_core::github::control::{AttestedApp, AttestedImport, InstallationReader};
use plexus_core::github::manifest_binding::{
    ApprovalPass, BindingCards, CardReply, CardRequest, Progress,
};
use std::sync::Mutex;

const AGENT: &str = "agent_0123456789abcdef";
const SLUG: &str = "ada-bot";
const APP: AttestedApp<'static> = AttestedApp {
    slug: SLUG,
    agent: AGENT,
    app_id: 42,
};
const ALPHA: &str = "example-org/alpha";
const BETA: &str = "example-org/beta";
/// Longer than the wait between two looks for an installation.
const LATER_MS: i64 = NOW_MS + 3_600_000;

/// What GitHub says about the App's installation; nothing while it has none.
#[derive(Default)]
struct Installation(Mutex<Option<InstallationRepositories>>);

impl InstallationReader for Installation {
    fn repositories(&self, _: &str) -> Result<InstallationRepositories, String> {
        self.0
            .lock()
            .unwrap()
            .clone()
            .ok_or_else(|| "installation_repositories_github_unavailable".into())
    }
}

/// The vault, with one card for every repository it hasn't decided about.
#[derive(Default)]
struct Vault {
    decided: Mutex<BTreeMap<String, Value>>,
    card: Mutex<Option<String>>,
}

impl CkcredRoutePeer for Vault {
    fn call(&self, method: &str, params: Value) -> Result<Value, CkcredRouteError> {
        if method == "manifest.propose_groups" {
            // A vault from before there were groups of permissions.
            return Ok(json!({"code":"unknown_method"}));
        }
        assert_eq!(method, "manifest.propose_bindings");
        let decided = self.decided.lock().unwrap();
        let mut pending = false;
        let repos: Vec<Value> = params["repos"]
            .as_array()
            .unwrap()
            .iter()
            .map(|repo| {
                let answer = decided.get(repo.as_str().unwrap()).cloned();
                pending |= answer.is_none();
                let mut entry = answer.unwrap_or_else(|| json!({"status":"pending"}));
                entry["repo"] = repo.clone();
                entry
            })
            .collect();
        Ok(if pending {
            json!({"result":{"status":"pending","proposal_id":"0".repeat(26),"grant_id":"0".repeat(32),
                "card_id":*self.card.lock().unwrap(),"repos":repos}})
        } else {
            json!({"result":{"status":"none","repos":repos}})
        })
    }
}

struct NoCards;
impl BindingCards for NoCards {
    fn manifest_binding_card(&self, _: CardRequest<'_>) -> Result<CardReply, String> {
        panic!("the vault files the cards")
    }
}

#[derive(Default)]
struct World {
    installation: Installation,
    vault: Vault,
    progress: Progress,
}

impl World {
    fn installed(&self, repositories: &[&str]) {
        let listing = InstallationRepositories::selected(repositories.iter().copied());
        *self.installation.0.lock().unwrap() = Some(listing);
    }

    /// The person or the vault answers for one repository.
    fn decide(&self, repository: &str, answer: Value) {
        self.vault
            .decided
            .lock()
            .unwrap()
            .insert(repository.into(), answer);
    }

    fn look(&mut self, store: &PlexusStore) {
        ApprovalPass {
            store,
            vault: &self.vault,
            cards: &NoCards,
            reader: &self.installation,
            lives_here: &|_| true,
            agent_projects: &AgentProjects::new(None),
            repository_registry: None,
            progress: &mut self.progress,
        }
        .discover(LATER_MS)
        .unwrap();
    }
}

/// The vault's list of what this bot may write in.
fn permit(store: &PlexusStore, repositories: &[&str]) {
    let bindings = if repositories.is_empty() {
        json!([])
    } else {
        json!([{"service":"github","agent":AGENT,"identity":format!("github_app:{SLUG}"),
            "resources":repositories}])
    };
    let view =
        decode_active(json!({"result":{"mode":"grants","generation":1,"bindings":bindings}}))
            .unwrap();
    store
        .observe_github_bot_grants(&view, None, &|_| BotResidence::Local)
        .unwrap()
        .unwrap();
}

/// Everything up to the release of a bot that moves to another computer.
fn move_away(store: &PlexusStore) {
    use cortexkit_role_agent_data::{request::Request, Op};
    let request = |op: Op| {
        let mut params = json!({"cutId":"1234567890abcdef1234567890abcdef",
            "refs":[{"ref_kind":"agent","ref":AGENT}]});
        if matches!(op, Op::Release) {
            for member in ["holder", "holderBox"] {
                params[member] = json!("fedcba9876543210fedcba9876543210");
            }
        }
        Request::decode(op.method(), &params).unwrap()
    };
    let prepare = request(Op::Prepare);
    store.github_move_freeze(&prepare).unwrap();
    store.github_move_seal_document(&prepare, true).unwrap();
    for op in [prepare, request(Op::Export)] {
        store.github_move_finish_source_op(&op, json!({})).unwrap();
    }
    store.github_move_release(&request(Op::Release)).unwrap();
}

#[tokio::test]
async fn each_state_of_a_bot_is_told_from_the_rows_of_its_setup() {
    let mut rig = Rig::new();
    let store = rig.state.store().clone();
    store
        .upsert_manifest(
            plexus_core::CATALOG_PRINCIPAL,
            &crate::test_fixtures::github_manifest(),
        )
        .unwrap();
    rig.bind(Some("alfonso-desktop")).await;
    let mut world = World::default();
    let mut samples = Vec::new();
    // `None` for a step that is checked but gives no sample.
    macro_rules! says {
        ($sample:expr, $expected:expr) => {{
            let params = json!({"agent_id":AGENT});
            let reply = rig.call(GITHUB_BOT, params.clone()).await;
            assert_eq!(reply.header.ty, FrameType::Response);
            assert_eq!(body(&reply), $expected);
            if let Some(name) = $sample {
                samples.push((
                    name,
                    json!({"request":{"method":GITHUB_BOT,"params":params},"reply":sample_frame(&reply)}),
                ));
            }
        }};
    }
    let setting_up = json!({"state":"setting_up","slug":SLUG});
    let declined = json!({"status":"declined"});

    permit(&store, &[]);
    says!(Some("none.json"), json!({"state":"none"}));

    let imported = APP.import(&store, &world.installation, NOW_MS, &|| true);
    assert!(matches!(
        imported,
        Ok(AttestedImport::Imported { proven: false })
    ));
    says!(Some("setting-up.json"), setting_up);

    world.installed(&[]);
    assert!(APP
        .reprobe(&store, &world.installation, LATER_MS, &|| true)
        .unwrap());
    says!(None::<&str>, setting_up);

    if let Some(listing) = world.installation.0.lock().unwrap().as_mut() {
        *listing = InstallationRepositories::selected([ALPHA]);
        listing.repositories[0].archived = true;
    }
    world.look(&store);
    says!(
        Some("no-repository.json"),
        json!({"state":"no_repository","slug":SLUG})
    );

    world.installed(&[BETA, ALPHA]);
    world.look(&store);
    says!(
        Some("waiting-for-approval-card-not-filed.json"),
        json!({"state":"waiting_for_approval","slug":SLUG,"card_id":null,"repositories":[ALPHA,BETA]})
    );
    *world.vault.card.lock().unwrap() = Some("card-1".into());
    world.look(&store);
    says!(
        Some("waiting-for-approval.json"),
        json!({"state":"waiting_for_approval","slug":SLUG,"card_id":"card-1","repositories":[ALPHA,BETA]})
    );

    // Approved, but the vault's list hasn't come yet.
    world.installed(&[ALPHA]);
    world.decide(ALPHA, json!({"status":"already_bound"}));
    world.look(&store);
    says!(None::<&str>, setting_up);
    permit(&store, &[ALPHA]);
    says!(
        Some("ready.json"),
        json!({"state":"ready","slug":SLUG,"repositories":[ALPHA]})
    );
    world.installed(&[ALPHA, BETA, "example-org/gamma"]);
    world.decide(
        "example-org/gamma",
        json!({"status":"refused","code":"bound_to_other_agent","class":"permanent"}),
    );
    world.look(&store);
    says!(
        Some("ready-and-waiting.json"),
        json!({"state":"ready","slug":SLUG,"repositories":[ALPHA],
            "waiting":{"card_id":"card-1","repositories":[BETA]},
            "refused":[{"repository":"example-org/gamma","code":"bound_to_other_agent"}]})
    );

    // A "no" leaves neither a wait nor a permission.
    world.decide(ALPHA, declined.clone());
    world.decide(BETA, declined);
    world.installed(&[ALPHA, BETA]);
    permit(&store, &[]);
    world.look(&store);
    says!(
        Some("declined.json"),
        json!({"state":"no_repository","slug":SLUG,"refused":[
            {"repository":ALPHA,"code":"declined"},{"repository":BETA,"code":"declined"}]})
    );

    crate::test_support::stage_arriving_bot(&store, AGENT);
    says!(Some("moving.json"), json!({"state":"moving","slug":SLUG}));
    crate::test_support::abort_arriving_bot(&store, AGENT);
    move_away(&store);
    says!(
        Some("elsewhere.json"),
        json!({"state":"elsewhere","slug":SLUG})
    );

    // As the bot of a deleted Fonso.
    let mut switched_off = Rig::new();
    seed(switched_off.state.store());
    switched_off.bind(Some("alfonso-desktop")).await;
    let params = json!({"agent_id":"agent-bot-off"});
    let reply = switched_off.call(GITHUB_BOT, params.clone()).await;
    assert_eq!(body(&reply), json!({"state":"disabled","slug":"bot-off"}));
    samples.push((
        "disabled.json",
        json!({"request":{"method":GITHUB_BOT,"params":params},"reply":sample_frame(&reply)}),
    ));

    crate::test_fixtures::check_captured_samples(
        "github-bot-state-v1",
        "PLEXUS_REGENERATE_GITHUB_BOT_STATE_SAMPLES",
        samples,
    );
}

/// The person's own desktop app reads both, on this computer or paired. Nobody
/// else does, not even a phone that may read the overview.
#[tokio::test]
async fn only_a_desktop_app_reads_a_bot_and_a_projects_coverage() {
    let mut rig = Rig::new();
    let calls = [
        (GITHUB_BOT, json!({"agent_id":AGENT})),
        (GITHUB_COVERAGE, json!({"repositories":[ALPHA]})),
    ];
    for (caller, bind, admitted) in [
        ("desktop app", local_bind(Some("alfonso-desktop")), true),
        ("paired app", paired_bind("fed-app", "app"), true),
        ("direct", local_bind(None), false),
        ("another app", local_bind(Some("another-app")), false),
        ("Fonso", scoped_bind(false), false),
        ("flow", scoped_bind(true), false),
        ("phone", phone_bind(None), false),
        ("production phone", phone_bind(Some("production")), false),
        ("computer", paired_bind("fed-computer", "computer"), false),
    ] {
        assert_eq!(rig.bind_wire(bind).await.header.ty, FrameType::Response);
        for (method, params) in &calls {
            let reply = rig.call(method, params.clone()).await;
            if admitted {
                assert_eq!(reply.header.ty, FrameType::Response, "{caller} {method}");
            } else {
                refused(&reply, "caller_not_allowed");
            }
        }
        // Whoever reads the overview but isn't on this list is a phone.
        let overview = rig.call(OVERVIEW, json!({})).await.header.ty == FrameType::Response;
        assert_eq!(overview, admitted || caller.contains("phone"), "{caller}");
    }
    for bind in [
        paired_bind("fed-sim", "sim"),
        paired_bind("fed-app", "computer"),
    ] {
        refused(&rig.bind_wire(bind).await, "principal_denied");
    }

    rig.bind(Some("alfonso-desktop")).await;
    for (method, params) in [
        (GITHUB_BOT, json!({})),
        (GITHUB_BOT, json!({"agent_id":null})),
        (GITHUB_BOT, json!({"agent_id":AGENT,"slug":SLUG})),
        (GITHUB_COVERAGE, json!({})),
        (
            GITHUB_COVERAGE,
            json!({"repositories":[ALPHA],"agent_id":AGENT}),
        ),
    ] {
        refused(&rig.call(method, params).await, "invalid_request");
    }
}
