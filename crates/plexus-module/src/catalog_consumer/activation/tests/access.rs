use super::*;
use crate::catalog_consumer::{dispatch, picks::Fleet, CHECK};
use plexus_core::now_ms;
use plexus_core::storage::catalog_plugins::{
    PluginAccessState, PluginPickOffer, PluginPickSection,
};
use std::sync::Mutex;

mod several_picks;

const A: &str = "agent_0000000000000001";
const B: &str = "agent_0000000000000002";
const REVIEW: &str = "install-review-1";
const NOTION: &str = "@cortexkit/plugin-notion";

struct Peer<'a> {
    signed: &'a [&'a Signed],
    generation: Value,
    number: Option<u64>,
    prior_active: Option<Value>,
    status: Result<Value, &'static str>,
    calls: Mutex<Vec<&'static str>>,
}

impl<'a> Peer<'a> {
    fn new(id: &str, signed: &'a [&'a Signed]) -> Self {
        Self {
            signed,
            generation: generation(
                id,
                "ready",
                100,
                signed.iter().map(|s| s.pin.clone()).collect(),
            ),
            number: None,
            prior_active: None,
            status: Err("card_not_found"),
            calls: Mutex::default(),
        }
    }

    fn active(mut self) -> Self {
        self.generation["state"] = json!("active");
        self
    }

    fn card(self, status: Result<Value, &'static str>) -> Self {
        self.review(REVIEW, status)
    }

    fn review(mut self, card_id: &str, status: Result<Value, &'static str>) -> Self {
        self.generation["card_id"] = json!(card_id);
        self.status = status;
        self
    }

    fn calls(&self, method: &str) -> usize {
        self.calls
            .lock()
            .unwrap()
            .iter()
            .filter(|call| **call == method)
            .count()
    }

    async fn apply(
        &self,
        activation: &mut Activation,
        store: &PlexusStore,
        events: &Events,
    ) -> Result<(), Refusal> {
        activation.reconcile(store, self, |_, _| {}, events).await
    }
}

impl CatalogPeer for Peer<'_> {
    async fn call(&self, method: &'static str, params: Value) -> Result<Value, Refusal> {
        self.calls.lock().unwrap().push(method);
        let bytes = match method {
            INSTALL_GENERATION => {
                return Ok(if self.generation["state"] == "active" {
                    json!({"generation":self.number,"active":self.generation,"ready":[]})
                } else {
                    json!({"generation":self.number,"active":self.prior_active,"ready":[self.generation]})
                });
            }
            ACK_ACTIVATION => {
                assert_eq!(
                    params,
                    json!({"target":"install","generation":self.generation["generation_id"]})
                );
                return Ok(json!({"generation":self.generation}));
            }
            picks::CARD_STATUS => {
                assert_eq!(params, json!({"card_id":self.generation["card_id"]}));
                return self
                    .status
                    .clone()
                    .map_err(|code| Refusal::new(code, "test status refusal"));
            }
            "catalog.read_blob" => self.signed.iter()
                .find(|s| s.pin["manifest_sha256"] == params["sha256"]),
            "catalog.read_member" => self.signed.iter()
                .find(|s| s.pin["archive_sha256"] == params["archive_sha256"]),
            _ => panic!("unexpected method: {method}"),
        }.ok_or_else(|| Refusal::new("catalog_read_failed", "test peer has no matching pin"))?;
        bytes.folder.read(method, &params)
    }
}

#[derive(Default)]
struct Events(Mutex<Vec<Value>>);

impl PluginAccessSink for Events {
    fn changed(&self, changes: &[PluginPairChange]) {
        assert!(!changes.is_empty());
        self.0.lock().unwrap().extend(changes.iter().map(|change| json!({
            "agent_id":change.agent_id, "package":change.package,
            "state":match change.state { PluginAccessState::Granted => "granted", PluginAccessState::None => "none" },
        })));
    }
}

impl Events {
    fn take(&self) -> Vec<Value> {
        std::mem::take(&mut *self.0.lock().unwrap())
    }
}

struct FleetReply(Result<Value, Refusal>);

impl Fleet for FleetReply {
    async fn identity(&self) -> Result<Value, Refusal> {
        match &self.0 {
            Ok(value) => Ok(value.clone()),
            Err(error) => Err(Refusal::new(error.code, &error.detail)),
        }
    }
}

struct NoFleetLookup;

impl Fleet for NoFleetLookup {
    async fn identity(&self) -> Result<Value, Refusal> {
        panic!("no fleet lookup without a question to ask");
    }
}

fn fleet() -> FleetReply {
    let vectors: Value = serde_json::from_str(include_str!(
        "../../../../../plexus-core/tests/fixtures/agent-identity-reads-v1/fleet-identity.json"
    ))
    .unwrap();
    let mut result = vectors[0]["reply"]["result"].clone();
    result["agents"][1]["displayName"] = json!("Ada");
    result["agents"].as_array_mut().unwrap().reverse();
    FleetReply(Ok(result))
}

async fn check(store: &PlexusStore, signed: &[&Signed], fleet: &impl Fleet) -> Value {
    let peer = Peer::new("check", signed);
    let packages: Vec<_> = signed.iter().map(|s| s.pin.clone()).collect();
    dispatch(
        CHECK,
        &json!({"plan_id":"plan-1","packages":packages}),
        &peer,
        store,
        fleet,
    )
    .await
}

fn approved(digest: &str, ids: &[&str]) -> Value {
    json!({"state":"approved","picks_digest":digest,"selections":{"plexus":{"alfonsos":ids}}})
}

fn event(agent: &str, state: &str) -> Value {
    json!({"agent_id":agent,"package":PACKAGE,"state":state})
}

/// The offer watch's granted notice for `agent`, which also carries the
/// install's stored title and summary.
fn offered(store: &PlexusStore, agent: &str) -> Value {
    let install = store
        .catalog_plugin_installs()
        .unwrap()
        .into_iter()
        .find(|install| install.package == PACKAGE)
        .unwrap();
    let mut body = event(agent, "granted");
    body["cause"] = json!("tools_changed");
    body["grant_instance"] = json!(store
        .catalog_plugin_grant_instance(agent, PACKAGE)
        .unwrap()
        .unwrap());
    body["title"] = json!(install.capability_title.expect("stored title"));
    body["summary"] = json!(install.capability_summary.expect("stored summary"));
    assert_eq!(body["summary"], "Review issues.");
    body
}

fn assert_fixture(file: &str, actual: Value) {
    assert_fixture_in("plugin-access-v1", file, actual);
}

fn assert_fixture_in(folder: &str, file: &str, actual: Value) {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(folder)
        .join(file);
    let bytes = format!("{}\n", serde_json::to_string_pretty(&actual).unwrap());
    if std::env::var("PLEXUS_REGENERATE_PLUGIN_ACCESS_FIXTURES").as_deref() == Ok("1") {
        std::fs::write(path, bytes).unwrap();
    } else {
        assert_eq!(bytes, std::fs::read_to_string(path).unwrap());
    }
}

fn variant(signed: &Signed, version: &str, change: impl FnOnce(&mut Value)) -> Signed {
    let mut connector: Value = serde_json::from_slice(&signed.connector).unwrap();
    change(&mut connector);
    Signed::with_changes(
        signed.pin["name"].as_str().unwrap(),
        version,
        AuthMode::None,
        connector,
        |_| {},
    )
}

fn stored_offer(store: &PlexusStore, reply: &Value) -> PluginPickOffer {
    let digest = reply["result"]["picks_digest"]
        .as_str()
        .expect("check returned picks");
    store
        .catalog_plugin_pick_offers(digest)
        .unwrap()
        .into_iter()
        .next()
        .expect("check stored picks")
}

/// The one section of an offer that asks about one plugin, with that plugin's
/// name and manifest hash.
fn only_offered(offer: &PluginPickOffer) -> (&PluginPickSection, &str, &str) {
    let [section] = &offer.sections[..] else {
        panic!("expected one section: {offer:?}");
    };
    assert_eq!(section.key, "alfonsos");
    assert_eq!(section.packages.len(), 1, "{offer:?}");
    let (package, manifest) = section.packages.first_key_value().unwrap();
    (section, package, manifest)
}

#[tokio::test]
async fn check_pins_labels_sorting_and_candidate_counts() {
    let store = crate::test_support::open_memory_store("catalog-plugin-check-picks");
    let v1 = Signed::new(PACKAGE, "1.0.0", AuthMode::None);
    let preserving = variant(&v1, "1.1.0", |connector| {
        connector["name"] = json!("Linear issues");
    });
    let breaking = Signed::new(PACKAGE, "2.0.0", AuthMode::None);
    let notion = variant(
        &Signed::new(NOTION, "1.0.0", AuthMode::None),
        "1.0.0",
        |connector| {
            connector["name"] = json!("Notion");
        },
    );
    let install = check(&store, &[&v1], &fleet()).await;
    let offer = stored_offer(&store, &install);
    let (section, package, manifest) = only_offered(&offer);
    assert_eq!(package, PACKAGE);
    assert_eq!(manifest, v1.pin["manifest_sha256"]);
    assert_eq!(
        section.option_ids,
        [A.into(), B.into(), "agent_0000000000000003".into()].into()
    );
    let empty = check(&store, &[&v1], &FleetReply(Ok(json!({"agents":[]})))).await;
    let mut many = check(&store, &[&v1, &notion], &fleet()).await;
    let unavailable = check(&store, &[&v1], &FleetReply(Err(picks::fleet_unavailable()))).await;
    let mut activation = Activation::default();
    let events = Events::default();
    Peer::new("first", &[&notion])
        .apply(&mut activation, &store, &events)
        .await
        .unwrap();
    let one_with_unchanged = check(&store, &[&notion, &v1], &fleet()).await;
    assert_eq!(
        only_offered(&stored_offer(&store, &one_with_unchanged)).1,
        PACKAGE
    );
    assert_eq!(
        one_with_unchanged["result"]["picks_digest"],
        install["result"]["picks_digest"]
    );
    Peer::new("second", &[&v1])
        .apply(&mut activation, &store, &events)
        .await
        .unwrap();
    let unchanged = check(&store, &[&v1], &NoFleetLookup).await;
    assert_eq!(unchanged.to_string(), empty.to_string());
    assert!(events.take().is_empty());
    let preserve = check(&store, &[&preserving], &fleet()).await;
    assert_eq!(
        only_offered(&stored_offer(&store, &preserve)).2,
        preserving.pin["manifest_sha256"]
    );
    let breaks = check(&store, &[&breaking], &fleet()).await;
    assert_eq!(
        only_offered(&stored_offer(&store, &breaks)).2,
        breaking.pin["manifest_sha256"]
    );
    assert_eq!(
        install["result"]["card_picks"]["sections"][0]["options"],
        json!([
            {"id":B,"label":format!("Ada ({B})")},
            {"id":A,"label":"Ada (served-workspace)"},
            {"id":"agent_0000000000000003","label":"Sam"},
        ])
    );
    // This sample was recorded when a card with two new plugins asked nothing.
    // The question it asks now is recorded in plugin-picks-several-v1; the
    // rest of the reply is unchanged.
    let question = many["result"].as_object_mut().unwrap();
    assert!(question.remove("card_picks").is_some());
    assert!(question.remove("picks_digest").is_some());
    for without_offer in [&empty, &many] {
        assert_eq!(without_offer["result"]["ok"], true);
        assert!(without_offer["result"].get("card_picks").is_none());
    }
    assert_eq!(
        unavailable["result"]["refusals"][0]["reason"],
        "fleet_unavailable: could not read the Fonso fleet"
    );
    let preserving_label = preserve["result"]["card_picks"]["sections"][0]["label"].clone();
    // The first-install, revoking-update and other replies in this sample
    // must stay byte-identical; only the preserving update's section changed.
    assert_fixture_in(
        "plugin-access-v1.7",
        "check.json",
        json!({
            "install":install, "upgrade_preserving":preserve, "upgrade_revoking":breaks,
            "unchanged_and_new":one_with_unchanged, "empty_fleet":empty,
            "two_candidates":many, "unchanged":unchanged, "fleet_unavailable":unavailable,
        }),
    );
    assert_eq!(preserving_label, PRESERVING_LABEL);
}

const PRESERVING_LABEL: &str = "Give more Fonsos access to Linear issues? \
    Fonsos that already use it keep their access.";

/// Installs version 1.0.0 with the given Fonsos picked, then checks the
/// 1.1.0 update, which only renames the connector and so keeps every grant.
async fn check_preserving_update_after_picks(name: &str, picked: &[&str]) -> (PlexusStore, Value) {
    let store = crate::test_support::open_memory_store(name);
    let v1 = Signed::new(PACKAGE, "1.0.0", AuthMode::None);
    let v2 = variant(&v1, "1.1.0", |connector| {
        connector["name"] = json!("Linear issues");
    });
    let offer = stored_offer(&store, &check(&store, &[&v1], &fleet()).await);
    let events = Events::default();
    Peer::new("install", &[&v1])
        .card(Ok(approved(&offer.picks_digest, picked)))
        .apply(&mut Activation::default(), &store, &events)
        .await
        .unwrap();
    assert_eq!(events.take().len(), picked.len());
    let reply = check(&store, &[&v2], &fleet()).await;
    (store, reply)
}

#[tokio::test]
async fn preserving_update_offers_only_fonsos_without_access() {
    let (store, reply) = check_preserving_update_after_picks("preserving-picks-some", &[A]).await;
    let card_picks = &reply["result"]["card_picks"];
    // A keeps access through the update, so only B and Sam are offered. B's
    // label no longer needs its id because the other "Ada" is not listed.
    assert_eq!(
        card_picks,
        &json!({"sections":[{
            "key":"alfonsos","kind":"alfonso","label":PRESERVING_LABEL,"min":0,"max":2,
            "options":[{"id":B,"label":"Ada"},{"id":"agent_0000000000000003","label":"Sam"}],
        }]})
    );
    let digest = plexus_core::jcs::sha256_hex(&plexus_core::jcs::canonicalize(card_picks).unwrap());
    assert_eq!(reply["result"]["picks_digest"], digest);
    let offer = stored_offer(&store, &reply);
    assert_eq!(offer.picks_digest, digest);
    assert_eq!(
        only_offered(&offer).0.option_ids,
        [B.into(), "agent_0000000000000003".into()].into()
    );
    let section = &card_picks["sections"][0];
    let options = section["options"].as_array().unwrap();
    assert_eq!(section["max"], options.len());
    assert!(options.iter().all(|option| option["id"] != A));
    assert_fixture_in("plugin-access-v1.7", "check-partial-access.json", reply);
}

#[tokio::test]
async fn preserving_update_offers_no_section_when_every_fonso_has_access() {
    let (_store, reply) = check_preserving_update_after_picks(
        "preserving-picks-all",
        &[A, B, "agent_0000000000000003"],
    )
    .await;
    assert_eq!(reply["result"]["ok"], true, "{reply}");
    assert!(reply["result"].get("card_picks").is_none(), "{reply}");
    assert!(reply["result"].get("picks_digest").is_none(), "{reply}");
}

/// Agents and Projects' sample of the compact check it sends for a Linear
/// 1.0.0 to 1.1.0 update, with the pick section reply it expects from a build
/// that sends notes on an update that keeps access.
const PICKS_NOTE_SAMPLE: &[u8] = include_bytes!(
    "../../../../tests/fixtures/catalog-review-v2-picks-note/plugin-update-picks-note-consumer.json"
);

const NOTE_LABEL: &str = "Give more Fonsos access to Linear?";
const KEEPS_ACCESS_NOTE: &str = "Fonsos that already use it keep their access.";

async fn check_with(
    store: &PlexusStore,
    signed: &[&Signed],
    fleet: &impl Fleet,
    members: Value,
) -> Value {
    let peer = Peer::new("check", signed);
    let packages: Vec<_> = signed.iter().map(|s| s.pin.clone()).collect();
    let mut params = json!({"plan_id":"plan-1","packages":packages});
    params
        .as_object_mut()
        .unwrap()
        .extend(members.as_object().unwrap().clone());
    dispatch(CHECK, &params, &peer, store, fleet).await
}

/// A Linear 1.1.0 update whose connector is unchanged, so it keeps every
/// grant. Ada (A) and Bo (B) are the fleet, with Bo picked at install, so only
/// Ada is offered.
struct NoteUpdate {
    store: PlexusStore,
    v1: Signed,
    v2: Signed,
    fleet: FleetReply,
}

async fn note_update(name: &str) -> NoteUpdate {
    note_update_with(name, &[B]).await
}

async fn note_update_with(name: &str, picked: &[&str]) -> NoteUpdate {
    let store = crate::test_support::open_memory_store(name);
    let fleet = FleetReply(Ok(json!({"agents":[
        {"agentId":A,"displayName":"Ada"},
        {"agentId":B,"displayName":"Bo"},
    ]})));
    let v1 = Signed::new(PACKAGE, "1.0.0", AuthMode::None);
    let v2 = variant(&v1, "1.1.0", |_| {});
    let offer = stored_offer(&store, &check(&store, &[&v1], &fleet).await);
    let events = Events::default();
    Peer::new("install", &[&v1])
        .card(Ok(approved(&offer.picks_digest, picked)))
        .apply(&mut Activation::default(), &store, &events)
        .await
        .unwrap();
    assert_eq!(events.take().len(), picked.len());
    NoteUpdate {
        store,
        v1,
        v2,
        fleet,
    }
}

fn only_section(reply: &Value) -> &Value {
    let sections = reply["result"]["card_picks"]["sections"]
        .as_array()
        .unwrap_or_else(|| panic!("no pick sections: {reply}"));
    assert_eq!(sections.len(), 1, "{reply}");
    &sections[0]
}

#[tokio::test]
async fn recorded_request_gets_the_recorded_note_section_on_an_update_that_keeps_access() {
    let update = note_update("preserving-picks-note").await;
    let [exchange]: [Value; 1] = serde_json::from_slice(PICKS_NOTE_SAMPLE).unwrap();
    let mut request: Value =
        serde_json::from_str(exchange["request_bytes"].as_str().unwrap()).unwrap();
    assert_eq!(request["method"], CHECK);
    let mut params = request["params"].take();
    // The sample's archives are not published, so its pins name this test's
    // signed copies of the same two versions. Every other member is replayed
    // as recorded. The recorded update removes a write action that does not
    // ask first, which an older Plexus rule counted as keeping access; Plexus
    // now treats that action as asking first and the update as revoking. So
    // the copies keep the connector unchanged, and only the pick section and
    // digest are compared, not the update facts.
    let swap = |pin: &mut Value, signed: &Signed| {
        assert_eq!(pin["version"], signed.pin["version"]);
        for digest in ["manifest_sha256", "archive_sha256"] {
            pin[digest] = signed.pin[digest].clone();
        }
    };
    let next = &mut params["packages"][0];
    swap(&mut next["replaces"], &update.v1);
    swap(next, &update.v2);
    let signed = [&update.v2, &update.v1];
    let peer = Peer::new("check", &signed);
    let reply = dispatch(CHECK, &params, &peer, &update.store, &update.fleet).await;
    assert_eq!(only_fact(&reply)["update"]["keeps_access"], true, "{reply}");

    let recorded_bytes = exchange["reply_bytes"].as_str().unwrap();
    let recorded: Value = serde_json::from_str(recorded_bytes).unwrap();
    let card_picks = &reply["result"]["card_picks"];
    let canonical = String::from_utf8(plexus_core::jcs::canonicalize(card_picks).unwrap()).unwrap();
    // The recorded reply is canonical JSON, so the section bytes appear in it
    // exactly as Plexus canonicalizes them.
    assert!(
        recorded_bytes.contains(&format!("\"card_picks\":{canonical},")),
        "{canonical}\n{recorded_bytes}"
    );
    assert_eq!(card_picks, &recorded["result"]["card_picks"]);
    assert_eq!(
        reply["result"]["picks_digest"],
        recorded["result"]["picks_digest"]
    );
    assert_eq!(
        only_offered(&stored_offer(&update.store, &reply))
            .0
            .option_ids,
        [A.into()].into()
    );
}

#[tokio::test]
async fn preserving_update_sends_the_note_and_ignores_unknown_features() {
    let update = note_update("preserving-picks-note-unknown").await;
    let reply = check_with(
        &update.store,
        &[&update.v2],
        &update.fleet,
        json!({"accepts":["other.feature","picks.note"],"review":"compact/v2"}),
    )
    .await;
    assert_eq!(
        only_section(&reply),
        &json!({"key":"alfonsos","kind":"alfonso","label":NOTE_LABEL,"note":KEEPS_ACCESS_NOTE,
            "min":0,"max":1,"options":[{"id":A,"label":"Ada"}]})
    );
}

fn only_fact(reply: &Value) -> &Value {
    let facts = reply["result"]["facts"]
        .as_array()
        .unwrap_or_else(|| panic!("no facts: {reply}"));
    assert_eq!(facts.len(), 1, "{reply}");
    &facts[0]
}

#[tokio::test]
async fn preserving_update_keeps_the_single_label_unless_a_compact_check_accepts_notes() {
    let update = note_update("preserving-picks-no-note").await;
    let single = format!("{NOTE_LABEL} {KEEPS_ACCESS_NOTE}");
    for members in [
        json!({"review":"compact/v2"}),
        json!({"accepts":[],"review":"compact/v2"}),
        json!({"accepts":["other.feature"],"review":"compact/v2"}),
        // The consent card refuses a note, so only the compact review gets one.
        json!({"accepts":["picks.note"]}),
        json!({}),
    ] {
        let reply = check_with(&update.store, &[&update.v2], &update.fleet, members.clone()).await;
        let section = only_section(&reply);
        assert_eq!(section["label"], single, "{members}: {reply}");
        assert!(section.get("note").is_none(), "{members}: {reply}");
    }
}

#[tokio::test]
async fn first_install_and_revoking_sections_never_carry_a_note() {
    let accepts = json!({"accepts":["picks.note"],"review":"compact/v2"});
    let fresh = crate::test_support::open_memory_store("first-install-picks-note");
    let v1 = Signed::new(PACKAGE, "1.0.0", AuthMode::None);
    let install = check_with(&fresh, &[&v1], &fleet(), accepts.clone()).await;
    assert_eq!(
        only_section(&install)["label"],
        "Which Fonsos may use Linear?",
        "{install}"
    );
    assert!(only_section(&install).get("note").is_none(), "{install}");

    let update = note_update("revoking-picks-note").await;
    // A 2.x package moves to another server address, which ends every grant.
    let revoking = Signed::new(PACKAGE, "2.0.0", AuthMode::None);
    let reply = check_with(&update.store, &[&revoking], &update.fleet, accepts).await;
    assert_eq!(
        only_section(&reply)["label"],
        "Which Fonsos may use Linear after this update? Access ends for anyone not picked.",
        "{reply}"
    );
    assert!(only_section(&reply).get("note").is_none(), "{reply}");
}

#[tokio::test]
async fn revoking_update_names_the_fonsos_with_access_when_the_check_accepts_it() {
    let accepts = json!({"accepts":["picks.preselected"],"review":"compact/v2"});
    // A 2.x package moves to another server address, which ends every grant.
    let revoking = Signed::new(PACKAGE, "2.0.0", AuthMode::None);
    for (name, picked, expected) in [
        ("revoking-preselects-one", &[B][..], json!([B])),
        // The ids follow the options, not the order of the grants.
        ("revoking-preselects-all", &[B, A][..], json!([A, B])),
    ] {
        let update = note_update_with(name, picked).await;
        let reply = check_with(&update.store, &[&revoking], &update.fleet, accepts.clone()).await;
        let section = only_section(&reply);
        assert_eq!(section["preselected"], expected, "{reply}");
        assert_eq!(section["options"].as_array().unwrap().len(), 2, "{reply}");
        let offer = stored_offer(&update.store, &reply);
        assert_eq!(
            only_offered(&offer).0.option_ids,
            [A.into(), B.into()].into()
        );
        assert_eq!(
            offer.picks_digest,
            plexus_core::jcs::sha256_hex(
                &plexus_core::jcs::canonicalize(&reply["result"]["card_picks"]).unwrap()
            )
        );
    }
}

/// Records the request Agents and Projects sends for an update that ends
/// access, and Plexus's reply to it, for the readers of `preselected`.
#[tokio::test]
async fn preselected_samples_are_recorded() {
    const SAM: &str = "agent_0000000000000003";
    let next = Signed::new(PACKAGE, "2.0.0", AuthMode::None);
    let mut samples = Vec::new();
    for (case, picked, features) in [
        (
            "one_of_three",
            &[B][..],
            &["picks.note", "picks.preselected"][..],
        ),
        (
            "all_three",
            &[SAM, B, A][..],
            &["picks.note", "picks.preselected"][..],
        ),
        ("not_accepted", &[B][..], &["picks.note"][..]),
    ] {
        let store = crate::test_support::open_memory_store(format!("preselected-{case}"));
        let v1 = Signed::new(PACKAGE, "1.0.0", AuthMode::None);
        let offer = stored_offer(&store, &check(&store, &[&v1], &fleet()).await);
        Peer::new("install", &[&v1])
            .card(Ok(approved(&offer.picks_digest, picked)))
            .apply(&mut Activation::default(), &store, &Events::default())
            .await
            .unwrap();
        let mut package = next.pin.clone();
        package["replaces"] = v1.pin.clone();
        let params = json!({"plan_id":"plan-preselected","packages":[package],
            "accepts":features,"review":"compact/v2"});
        let pins = [&next, &v1];
        let peer = Peer::new("check", &pins);
        let reply = dispatch(CHECK, &params, &peer, &store, &fleet()).await;
        assert_eq!(
            only_fact(&reply)["update"]["keeps_access"],
            false,
            "{reply}"
        );
        let section = only_section(&reply);
        assert_eq!(section["max"], 3, "{reply}");
        let named = section
            .get("preselected")
            .map_or(0, |ids| ids.as_array().unwrap().len());
        assert_eq!(
            named,
            if case == "not_accepted" {
                0
            } else {
                picked.len()
            },
            "{reply}"
        );
        samples.push(json!({"case":case,"request":{"method":CHECK,"params":params},"reply":reply}));
    }
    assert_fixture_in("plugin-picks-preselected-v1", "check.json", json!(samples));
}

#[tokio::test]
async fn no_other_check_names_options_to_start_ticked() {
    let accepts = json!({"accepts":["picks.preselected"],"review":"compact/v2"});
    let update = note_update("no-preselected").await;
    let revoking = Signed::new(PACKAGE, "2.0.0", AuthMode::None);
    let only_ada = FleetReply(Ok(json!({"agents":[{"agentId":A,"displayName":"Ada"}]})));
    let fresh = crate::test_support::open_memory_store("no-preselected-install");
    for (why, store, signed, fleet, members) in [
        (
            "not accepted",
            &update.store,
            &revoking,
            &update.fleet,
            json!({"accepts":["picks.note"],"review":"compact/v2"}),
        ),
        (
            "the consent card",
            &update.store,
            &revoking,
            &update.fleet,
            json!({"accepts":["picks.preselected"]}),
        ),
        (
            "the update keeps access",
            &update.store,
            &update.v2,
            &update.fleet,
            accepts.clone(),
        ),
        (
            "the Fonso with access is gone",
            &update.store,
            &revoking,
            &only_ada,
            accepts.clone(),
        ),
        (
            "a first install",
            &fresh,
            &update.v1,
            &update.fleet,
            accepts,
        ),
    ] {
        let reply = check_with(store, &[signed], fleet, members).await;
        assert!(
            only_section(&reply).get("preselected").is_none(),
            "{why}: {reply}"
        );
    }
}

#[tokio::test]
async fn transport_is_registered_after_sign_in() {
    use plexus_core::{McpRemoteTransport, StubCredentialSource};

    let signed = Signed::new(PACKAGE, "1.0.0", AuthMode::Oauth);
    let (_scratch, store) = fixture();
    let transport = Arc::new(McpRemoteTransport::default());
    let runtime = crate::ModuleRuntime::with_stub_credentials_and_mcp_transport(
        Arc::clone(&store),
        Arc::new(StubCredentialSource::default()),
        Arc::clone(&transport),
        None,
    );
    let state = ModuleState {
        health: Arc::new(crate::health::HealthState::default()),
        runtime,
    };
    let reply = check(&store, &[&signed], &fleet()).await;
    let offer = stored_offer(&store, &reply);
    let pins = [&signed];
    let peer = Peer::new("install", &pins).card(Ok(approved(&offer.picks_digest, &[A])));
    Activation::default()
        .reconcile(
            &store,
            &peer,
            |ids, refresh| refresh_tools(&state, ids, refresh),
            &Events::default(),
        )
        .await
        .unwrap();
    assert_binding(&state, "auth_required", None, None);
    assert!(!transport.has_connection(ID));

    let credential = "oauth:linear";
    vault::Reconcile::default()
        .reconcile(&state, Some(&vault(vec![oauth(credential, "active")])))
        .unwrap();
    assert_binding(&state, "active", Some(credential), Some(credential));
    assert!(transport.has_connection(ID));
}

#[tokio::test]
async fn server_listed_install_discovers_labels_and_serves_only_its_pick() {
    use crate::facade::plugin_tests::{call, mock_module, routes};
    use cortexkit_role_tool_provider::ops::TOOL_CATALOG;
    use plexus_core::storage::ToolChoice;
    use subc_protocol::call_mode::CallMode;

    let signed = Signed::server_listed(PACKAGE, "https://example.test/mcp");
    let (state, _) = mock_module();
    let store = state.store();
    let pins = [&signed];
    let reply = check(store, &pins, &fleet()).await;
    let offer = stored_offer(store, &reply);
    let peer = Peer::new("install", &pins).card(Ok(approved(&offer.picks_digest, &[A])));
    Activation::default()
        .reconcile(
            store,
            &peer,
            |ids, refresh| refresh_tools(&state, ids, refresh),
            state.as_ref(),
        )
        .await
        .unwrap();
    assert_eq!(peer.calls(ACK_ACTIVATION), 1);
    super::status::observe(&state, &signed, &["find-page", "hidden"]);
    let route_a = routes(CallMode::Codemode, "ephemeral", Some(A), false, false);
    let route_b = routes(CallMode::Codemode, "ephemeral", Some(B), false, false);
    let service = routes(CallMode::Classic, "head", None, false, false);
    let catalog = |route| {
        call(
            &state,
            route,
            TOOL_CATALOG,
            json!({"preset":"head","params":{"tools":["plugin:cortexkit.linear/v1"]}}),
        )
    };
    let names = |reply: Value| {
        reply["tools"]
            .as_array()
            .unwrap()
            .iter()
            .map(|tool| tool["name"].as_str().unwrap().to_owned())
            .collect::<BTreeSet<_>>()
    };
    assert!(names(catalog(&service)).contains("linear_find-page"));
    let tool = store
        .server_tools(OWNER, ID)
        .unwrap()
        .unwrap()
        .into_iter()
        .find(|tool| tool.name == "find-page")
        .unwrap();
    store
        .set_server_tool(
            OWNER,
            ID,
            ToolChoice {
                name: "find-page",
                off: None,
                label: Some(plexus_core::storage::ToolChoiceLabel::Read),
                revision: Some(&tool.revision),
            },
            OWNER,
        )
        .unwrap()
        .unwrap();
    let picked = call(&state, &route_a, "linear_find-page", json!({}));
    assert_eq!(picked["result"]["transmission"], "completed", "{picked}");
    let unpicked = call(&state, &route_b, "linear_find-page", json!({}));
    assert_eq!(
        unpicked["error"]["code"], "agent_grant_absent",
        "{unpicked}"
    );
    store
        .set_server_tool(
            OWNER,
            ID,
            ToolChoice {
                name: "hidden",
                off: Some(true),
                label: None,
                revision: None,
            },
            OWNER,
        )
        .unwrap()
        .unwrap();
    assert!(!names(catalog(&service)).contains("linear_hidden"));
}

#[tokio::test]
async fn server_listed_offer_watch_notifies_each_pick_when_the_service_adds_tools_but_not_noop() {
    use crate::tool_provider::offer_watch::OfferWatch;
    use std::cell::RefCell;

    let signed = Signed::server_listed(PACKAGE, "https://example.test/mcp");
    let (state, _) = crate::facade::plugin_tests::mock_module();
    let store = state.store();
    let pins = [&signed];
    let offer = stored_offer(store, &check(store, &pins, &fleet()).await);
    Peer::new("install", &pins)
        .card(Ok(approved(&offer.picks_digest, &[A, B])))
        .apply(&mut Activation::default(), store, &Events::default())
        .await
        .unwrap();
    status::observe(&state, &signed, &["first"]);

    let notices = RefCell::new(Vec::new());
    let publish = |change: PluginPairChange| {
        notices
            .borrow_mut()
            .push(crate::plugin_access::event_body(&change));
        std::future::ready(Ok(()))
    };
    let mut watch = OfferWatch::default();
    assert_eq!(
        watch
            .refresh(&state, async |_| Err("route_fact_session_absent"))
            .await,
        Err("route_fact_session_absent")
    );
    watch.refresh(&state, publish).await.unwrap();
    let picked = [offered(store, A), offered(store, B)];
    assert_eq!(
        notices.take(),
        picked,
        "startup retries until the bus is ready"
    );

    let tools = ["first", "new_one", "new_two"];
    status::observe(&state, &signed, &tools);
    watch.refresh(&state, publish).await.unwrap();
    assert_eq!(
        notices.take(),
        picked,
        "one notice per picked pair, not per added tool"
    );

    status::observe(&state, &signed, &tools);
    watch.refresh(&state, publish).await.unwrap();
    assert!(
        notices.take().is_empty(),
        "a no-op vendor refresh does not recompose plans"
    );
}

/// Linear's change arrived at a scheduled health probe, long after the
/// install. The catalog a Fonso reads and the notice that makes its plan
/// recompose must follow without a restart.
#[tokio::test]
async fn a_scheduled_discovery_refreshes_the_catalog_and_notifies_the_pick() {
    use crate::facade::plugin_tests::{call, mock_module, routes};
    use crate::tool_provider::offer_watch;
    use cortexkit_role_tool_provider::ops::TOOL_CATALOG;
    use std::sync::Mutex;
    use subc_protocol::call_mode::CallMode;
    use tokio::sync::mpsc;

    crate::test_support::assert_loopback_is_not_proxied();
    let listed = Arc::new(Mutex::new("old_find"));
    let served = Arc::clone(&listed);
    // Dropping the server stops it, whatever the number of requests.
    let (url, _vendor) = crate::test_http::FixedRequestServer::start(
        1_000,
        "changing MCP",
        move |_, request| {
            let (_, body) = request.split_once("\r\n\r\n").unwrap();
            let body: Value = serde_json::from_str(body).unwrap_or_default();
            let result = match body["method"].as_str() {
                Some("initialize") => json!({"protocolVersion":"2025-03-26",
                    "capabilities":{"tools":{}},"serverInfo":{"name":"fixture","version":"1"}}),
                Some("notifications/initialized") => {
                    return "HTTP/1.1 202 Accepted\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".into()
                }
                Some("tools/list") => json!({"tools":[{"name":*served.lock().unwrap(),
                    "inputSchema":{"type":"object"},"annotations":{"readOnlyHint":true}}]}),
                _ => {
                    return "HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".into()
                }
            };
            let reply = json!({"jsonrpc":"2.0","id":body["id"],"result":result}).to_string();
            format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{reply}", reply.len())
        },
    );

    let signed = Signed::server_listed(PACKAGE, "https://example.test/mcp");
    let (state, _) = mock_module();
    let pins = [&signed];
    let offer = stored_offer(state.store(), &check(state.store(), &pins, &fleet()).await);
    let peer = Peer::new("install", &pins).card(Ok(approved(&offer.picks_digest, &[A])));
    Activation::default()
        .reconcile(
            state.store(),
            &peer,
            |ids, refresh| refresh_tools(&state, ids, refresh),
            state.as_ref(),
        )
        .await
        .unwrap();
    let endpoint = format!("{url}/mcp");
    let probe = || {
        let state = Arc::clone(&state);
        let endpoint = endpoint.clone();
        async move {
            // What a scheduled health probe runs, sent to the local server.
            tokio::task::spawn_blocking(move || {
                state
                    .runtime
                    .reconciler
                    .discover_for_connection(
                        OWNER,
                        ID,
                        state.runtime.credential_source().as_ref(),
                        Some(&endpoint),
                    )
                    .unwrap();
            })
            .await
            .unwrap();
        }
    };
    let names = || {
        let service = routes(CallMode::Classic, "head", None, false, false);
        let catalog = call(
            &state,
            &service,
            TOOL_CATALOG,
            json!({"preset":"head","params":{"tools":["plugin:cortexkit.linear/v1"]}}),
        );
        assert!(
            catalog["capability_guides"]["plugin:cortexkit.linear/v1"].is_object(),
            "{catalog}"
        );
        catalog["tools"]
            .as_array()
            .unwrap()
            .iter()
            .map(|tool| tool["name"].as_str().unwrap().to_owned())
            .filter(|name| name.starts_with("linear_"))
            .collect::<Vec<_>>()
    };

    let expected = offered(state.store(), A);
    probe().await;
    assert_eq!(names(), ["linear_old_find"]);
    let (notice_sink, mut notices) = mpsc::unbounded_channel();
    let (shutdown, stop) = mpsc::channel(1);
    let task = offer_watch::spawn_for_test(Arc::clone(&state), stop, move |change| {
        let sent = notice_sink.send(crate::plugin_access::event_body(&change));
        std::future::ready(sent.map_err(|_| "test_notice_sink_closed"))
    });
    for tool in ["old_find", "new_find"] {
        *listed.lock().unwrap() = tool;
        // The first notice reports the offer found at startup.
        if tool == "new_find" {
            probe().await;
        }
        let notice = tokio::time::timeout(crate::bounded::HANG_GUARD, notices.recv())
            .await
            .unwrap_or_else(|_| panic!("no notice for {tool}"))
            .unwrap();
        assert_eq!(notice, expected);
        assert_eq!(names(), [format!("linear_{tool}")]);
    }
    let run = routes(CallMode::Codemode, "ephemeral", Some(A), false, false);
    let refused = call(&state, &run, "linear_old_find", json!({}));
    assert!(
        refused["error"]["message"]
            .as_str()
            .unwrap()
            .contains(" removed this tool on "),
        "{refused}"
    );
    drop(shutdown);
    tokio::time::timeout(crate::bounded::HANG_GUARD, task)
        .await
        .expect("offer watch shutdown")
        .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn upgrade_offered_tools_publish_tools_changed_with_the_new_instance() {
    use crate::tool_provider::offer_watch::OfferWatch;

    let old = Signed::server_listed(PACKAGE, "https://example.test/mcp");
    let next = variant(&old, "1.1.0", |connector| {
        // The plugin name appears in the default tool description but does not
        // change its authority.
        connector["name"] = json!("Linear issues");
    });
    let (state, _) = crate::facade::plugin_tests::mock_module();
    let store = state.store();
    let mut activation = Activation::default();
    let events = Events::default();
    let offer = stored_offer(store, &check(store, &[&old], &fleet()).await);
    Peer::new("install", &[&old])
        .card(Ok(approved(&offer.picks_digest, &[A])))
        .apply(&mut activation, store, &events)
        .await
        .unwrap();
    assert_eq!(events.take(), [event(A, "granted")]);
    status::observe(&state, &old, &["first"]);
    let mut watch = OfferWatch::default();
    watch.refresh(&state, async |_| Ok(())).await.unwrap();
    let first = store
        .catalog_plugin_grant_instance(A, PACKAGE)
        .unwrap()
        .unwrap();

    Peer::new("upgrade", &[&next])
        .apply(&mut activation, store, &events)
        .await
        .unwrap();
    assert!(
        events.take().is_empty(),
        "reminting does not cause a grant transition"
    );
    let second = store
        .catalog_plugin_grant_instance(A, PACKAGE)
        .unwrap()
        .unwrap();
    assert_ne!(first, second);
    status::observe(&state, &next, &["first"]);
    let mut changes = Vec::new();
    watch
        .refresh(&state, |change| {
            changes.push(change);
            std::future::ready(Ok(()))
        })
        .await
        .unwrap();
    let [change]: [_; 1] = changes.try_into().unwrap();
    assert_eq!(change.grant_instance, second);
    assert_eq!(crate::plugin_access::event_body(&change), offered(store, A));
    crate::bus::live_tests::pin_plugin_access_offer_change(&change).await;
}

#[tokio::test(flavor = "current_thread")]
async fn startup_offer_notice_is_held_until_session_opens_without_warning() {
    use crate::tool_provider::offer_watch;
    use std::sync::atomic::{AtomicBool, Ordering};
    use tokio::sync::mpsc;
    use tracing_subscriber::prelude::*;

    let signed = Signed::server_listed(PACKAGE, "https://example.test/mcp");
    let (state, _) = crate::facade::plugin_tests::mock_module();
    let store = state.store();
    let pins = [&signed];
    let offer = stored_offer(store, &check(store, &pins, &fleet()).await);
    Peer::new("install", &pins)
        .card(Ok(approved(&offer.picks_digest, &[A])))
        .apply(&mut Activation::default(), store, &Events::default())
        .await
        .unwrap();
    status::observe(&state, &signed, &["first"]);

    let logs = Scratch::directory("startup-plugin-offer-notice");
    let mut log_config = cortexkit_log::Config::in_dir("plexus", logs.path());
    log_config.spec = Some("warn".into());
    let (layer, handle) = crate::bus::safe_log_layer(log_config).unwrap();
    let _subscriber =
        tracing::subscriber::set_default(tracing_subscriber::Registry::default().with(layer));

    let session_open = Arc::new(AtomicBool::new(false));
    let attempted = Arc::new(tokio::sync::Notify::new());
    let (notice_sink, mut notices) = mpsc::unbounded_channel();
    let (shutdown, stop) = mpsc::channel(1);
    let task = offer_watch::spawn_for_test(Arc::clone(&state), stop, {
        let session_open = Arc::clone(&session_open);
        let attempted = Arc::clone(&attempted);
        move |change| {
            let body = crate::plugin_access::event_body(&change);
            let session_open = Arc::clone(&session_open);
            let attempted = Arc::clone(&attempted);
            let notice_sink = notice_sink.clone();
            async move {
                if !session_open.load(Ordering::SeqCst) {
                    attempted.notify_one();
                    return Err("route_fact_session_absent");
                }
                notice_sink
                    .send(body)
                    .map_err(|_| "test_notice_sink_closed")?;
                Ok(())
            }
        }
    });

    tokio::time::timeout(crate::bounded::HANG_GUARD, attempted.notified())
        .await
        .expect("startup offer observation");
    assert!(
        notices.try_recv().is_err(),
        "the offer notice must be held before the session opens"
    );
    let log = std::fs::read_to_string(handle.path()).unwrap();
    assert!(
        !log.contains(" WARN "),
        "an expected absent session must not warn at startup: {log}"
    );

    session_open.store(true, Ordering::SeqCst);
    state.runtime.plugin_tools.wake_offer_watch();
    let notice = tokio::time::timeout(crate::bounded::HANG_GUARD, notices.recv())
        .await
        .expect("held notice publishes when the session opens")
        .unwrap();
    assert_eq!(notice, offered(store, A));
    tokio::task::yield_now().await;
    assert!(
        notices.try_recv().is_err(),
        "the newly observed offer must publish only once"
    );

    drop(shutdown);
    tokio::time::timeout(crate::bounded::HANG_GUARD, task)
        .await
        .expect("offer watch shutdown")
        .unwrap();
}

#[tokio::test]
async fn identical_picks_cannot_rebind_another_packages_approval() {
    let first = Signed::new(PACKAGE, "1.0.0", AuthMode::None);
    let other = Signed::new(NOTION, "1.0.0", AuthMode::None);
    let store = crate::test_support::open_memory_store("catalog-plugin-pick-collision");
    let separate = crate::test_support::open_memory_store("catalog-plugin-other-pick");

    let first_reply = check(&store, &[&first], &fleet()).await;
    let other_reply = check(&separate, &[&other], &fleet()).await;
    assert_eq!(
        first_reply["result"]["card_picks"],
        other_reply["result"]["card_picks"]
    );
    let digest = stored_offer(&store, &first_reply).picks_digest;
    assert_eq!(other_reply["result"]["picks_digest"], digest);

    let status = approved(&digest, &[A]);
    // The other package was never offered in this store, so the approval of
    // the first one must not count for it.
    let events = Events::default();
    let mut activation = Activation::default();
    Peer::new("other-package", &[&other])
        .card(Ok(status.clone()))
        .apply(&mut activation, &store, &events)
        .await
        .unwrap();
    assert!(events.take().is_empty());
    assert_eq!(
        store.catalog_plugin_access_state(A, NOTION).unwrap(),
        PluginAccessState::None
    );
    Peer::new("without-other", &[])
        .active()
        .apply(&mut activation, &store, &events)
        .await
        .unwrap();

    // Its own check is not refused because of the first package's offer, and
    // each package then gets what was picked on its own card.
    assert_eq!(
        check(&store, &[&other], &fleet()).await["result"],
        other_reply["result"]
    );
    Peer::new("first-package", &[&first])
        .card(Ok(status))
        .apply(&mut activation, &store, &events)
        .await
        .unwrap();
    assert_eq!(events.take(), [event(A, "granted")]);
    assert_eq!(
        store.catalog_plugin_access_state(A, NOTION).unwrap(),
        PluginAccessState::None
    );
    let offers = store.catalog_plugin_pick_offers(&digest).unwrap();
    assert_eq!(offers.len(), 1, "the first package's offer is used up");
    assert_eq!(only_offered(&offers[0]).1, NOTION);
    Peer::new("other-package-asked", &[&other])
        .card(Ok(approved(&digest, &[B])))
        .apply(&mut activation, &store, &events)
        .await
        .unwrap();
    assert_eq!(
        events.take(),
        [json!({"agent_id":B,"package":NOTION,"state":"granted"})]
    );
}

#[tokio::test]
async fn activation_pins_card_decisions_and_ordered_pair_changes() {
    let fixture_title = |connector: &mut Value| connector["name"] = json!("Linear issues");
    let signed = variant(
        &Signed::new(PACKAGE, "1.0.0", AuthMode::None),
        "1.0.0",
        fixture_title,
    );
    let different_manifest = variant(&signed, "1.1.0", fixture_title);
    let mut fixture = serde_json::Map::new();
    for (case, expected) in [
        ("approved", vec![event(A, "granted"), event(B, "granted")]),
        ("duplicates", vec![event(A, "granted")]),
        ("outsider", vec![]),
        ("digest_mismatch", vec![]),
        ("unknown_digest", vec![]),
        ("expired", vec![]),
        ("declined", vec![]),
        ("card_not_found", vec![]),
        ("no_card_id", vec![]),
        ("unchanged_package", vec![]),
    ] {
        let store = crate::test_support::open_memory_store(case);
        let mut activation = Activation::default();
        let events = Events::default();
        let offered = if case == "digest_mismatch" {
            &different_manifest
        } else {
            &signed
        };
        let mut offer = stored_offer(&store, &check(&store, &[offered], &fleet()).await);
        if case == "expired" {
            offer.created_at_ms = now_ms() - 8 * 24 * 60 * 60 * 1000;
            store.save_catalog_plugin_pick_offer(&offer).unwrap();
        }
        if case == "unchanged_package" {
            Peer::new("prior", &[&signed])
                .apply(&mut activation, &store, &events)
                .await
                .unwrap();
            store.save_catalog_plugin_pick_offer(&offer).unwrap();
        }
        let digest = offer.picks_digest.as_str();
        let status = match case {
            "approved" => Ok(approved(digest, &[B, A])),
            "duplicates" => Ok(approved(digest, &[A, A])),
            "outsider" => Ok(approved(digest, &[A, "agent_not_offered"])),
            "unknown_digest" => Ok(approved(&"0".repeat(64), &[A])),
            "declined" => Ok(json!({"state":"declined","picks_digest":digest})),
            "card_not_found" => Err("card_not_found"),
            _ => Ok(approved(digest, &[A])),
        };
        let pins = [&signed];
        let peer = if case == "no_card_id" {
            Peer::new(case, &pins)
        } else {
            Peer::new(case, &pins).card(status.clone())
        };
        peer.apply(&mut activation, &store, &events).await.unwrap();
        let actual = events.take();
        assert_eq!(actual, expected, "{case}");
        let grants = store.list_all_grants(OWNER).unwrap();
        assert_eq!(
            grants.len(),
            expected.len() + usize::from(!expected.is_empty()),
            "{case}"
        );
        assert_eq!(
            store.catalog_plugin_access_state(A, PACKAGE).unwrap(),
            if expected.is_empty() {
                PluginAccessState::None
            } else {
                PluginAccessState::Granted
            }
        );
        assert_eq!(peer.calls(ACK_ACTIVATION), 1, "{case}");
        assert_eq!(
            peer.calls(picks::CARD_STATUS),
            usize::from(case != "no_card_id")
        );
        let reply = match status {
            _ if case == "no_card_id" => Value::Null,
            Ok(result) => json!({"result":result}),
            Err(code) => json!({"error":{"code":code,"message":"Review not found"}}),
        };
        fixture.insert(case.into(), json!({"card_status":reply,"events":actual}));
    }
    assert_fixture("activation.json", Value::Object(fixture));
}

fn tagged_vectors(body: &str, case: &str) -> Value {
    let vectors: Vec<Value> = serde_json::from_str(body).unwrap();
    vectors
        .into_iter()
        .find(|vector| vector["case"] == case)
        .unwrap()
}

#[tokio::test]
async fn tagged_approved_install_review_grants_only_its_pick() {
    let review = tagged_vectors(
        include_str!("../../../../tests/fixtures/plugin-access-v1/entorhinal/reviews.json"),
        "review-changed",
    );
    let review = &review["error"]["detail"];
    let vector = tagged_vectors(
        include_str!(
            "../../../../tests/fixtures/plugin-access-v1/entorhinal/install-target-reviews.json"
        ),
        "approved",
    );
    let request: Value = serde_json::from_str(vector["request_bytes"].as_str().unwrap()).unwrap();
    let reply: Value = serde_json::from_str(vector["reply_bytes"].as_str().unwrap()).unwrap();
    let card_id = request["params"]["card_id"].as_str().unwrap();
    assert_eq!(request["method"], picks::CARD_STATUS);
    assert_eq!(review["review_id"], card_id);
    let package = review["subject"]["name"].as_str().unwrap();
    let signed = Signed::new(
        package,
        review["subject"]["version"].as_str().unwrap(),
        AuthMode::None,
    );
    let options = review["picks"]["sections"][0]["options"]
        .as_array()
        .unwrap();
    let ids: Vec<_> = options
        .iter()
        .map(|option| option["id"].as_str().unwrap())
        .collect();
    let store = crate::test_support::open_memory_store("tagged-install-review");
    // The digest belongs to Entorhinal's tagged review, not our synthetic signed plugin.
    store
        .save_catalog_plugin_pick_offer(&PluginPickOffer {
            picks_digest: reply["result"]["picks_digest"].as_str().unwrap().into(),
            sections: vec![PluginPickSection {
                key: "alfonsos".into(),
                option_ids: ids.iter().map(|id| (*id).into()).collect(),
                packages: [(
                    package.into(),
                    signed.pin["manifest_sha256"].as_str().unwrap().into(),
                )]
                .into(),
            }],
            created_at_ms: now_ms(),
        })
        .unwrap();
    let pins = [&signed];
    let peer = Peer::new("tagged-review", &pins).review(card_id, Ok(reply["result"].clone()));
    let events = Events::default();
    peer.apply(&mut Activation::default(), &store, &events)
        .await
        .unwrap();
    assert_eq!(peer.calls(ACK_ACTIVATION), 1);
    assert_eq!(
        events.take(),
        [json!({"agent_id":ids[0], "package":package, "state":"granted"})]
    );
    assert_eq!(
        store.catalog_plugin_access_state(ids[0], package).unwrap(),
        PluginAccessState::Granted
    );
    assert_eq!(
        store.catalog_plugin_access_state(ids[1], package).unwrap(),
        PluginAccessState::None
    );
}

#[tokio::test]
async fn malformed_card_status_leaves_the_generation_unapplied_and_unacked() {
    let signed = Signed::new(PACKAGE, "1.0.0", AuthMode::None);
    let pins = [&signed];
    let store = crate::test_support::open_memory_store("malformed-card-status");
    let offer = stored_offer(&store, &check(&store, &pins, &fleet()).await);
    let events = Events::default();
    let mut activation = Activation::default();
    for bad_reply in [
        json!({"status":"approved","picks_digest":offer.picks_digest,"selections":{"alfonsos":[A]}}),
        json!({"state":"approved","picks_digest":offer.picks_digest,"selections":{"alfonsos":[A]}}),
    ] {
        let peer = Peer::new("retry", &pins).card(Ok(bad_reply));
        assert_eq!(
            peer.apply(&mut activation, &store, &events)
                .await
                .unwrap_err()
                .code,
            "catalog_card_status_invalid"
        );
        assert_eq!(peer.calls(ACK_ACTIVATION), 0);
        assert!(store.catalog_plugin_installs().unwrap().is_empty());
        assert!(events.take().is_empty());
    }
    let peer = Peer::new("retry", &pins).card(Ok(approved(&offer.picks_digest, &[A])));
    peer.apply(&mut activation, &store, &events).await.unwrap();
    assert_eq!(peer.calls(ACK_ACTIVATION), 1);
    assert_eq!(events.take(), [event(A, "granted")]);
}

#[tokio::test]
async fn transient_card_read_retries_without_apply_and_revoked_picks_stay_revoked() {
    let (scratch, store) = fixture();
    let signed = Signed::new(PACKAGE, "1.0.0", AuthMode::None);
    let signed = [&signed];
    let offer = stored_offer(&store, &check(&store, &signed, &fleet()).await);
    let backup = Scratch::database("catalog-checked-before-activation");
    rusqlite::Connection::open(scratch.as_ref())
        .unwrap()
        .execute("VACUUM INTO ?1", [backup.to_string_lossy().as_ref()])
        .unwrap();
    let mut activation = Activation::default();
    let events = Events::default();
    let peer = Peer::new("install", &signed).card(Err("catalog_unavailable"));
    assert_eq!(
        peer.apply(&mut activation, &store, &events)
            .await
            .unwrap_err()
            .code,
        "catalog_unavailable"
    );
    assert_eq!(peer.calls("catalog.read_blob"), 0);
    assert_eq!(peer.calls(ACK_ACTIVATION), 0);
    assert!(events.take().is_empty());
    assert!(store.catalog_plugin_installs().unwrap().is_empty());
    assert!(!store
        .catalog_plugin_pick_offers(&offer.picks_digest)
        .unwrap()
        .is_empty());

    let peer = Peer::new("install", &signed).card(Ok(approved(&offer.picks_digest, &[A])));
    peer.apply(&mut activation, &store, &events).await.unwrap();
    assert_eq!(events.take(), [event(A, "granted")]);
    assert_eq!(peer.calls(ACK_ACTIVATION), 1);
    assert!(store
        .catalog_plugin_pick_offers(&offer.picks_digest)
        .unwrap()
        .is_empty());
    assert_eq!(
        store
            .revoke_catalog_plugin_access(A, PACKAGE, OWNER)
            .unwrap()
            .len(),
        1
    );
    peer.apply(&mut Activation::default(), &store, &events)
        .await
        .unwrap();
    assert!(events.take().is_empty());
    assert_eq!(
        store.catalog_plugin_access_state(A, PACKAGE).unwrap(),
        PluginAccessState::None
    );
    assert!(store
        .list_all_grants(OWNER)
        .unwrap()
        .iter()
        .all(|grant| grant.state == "revoked"));

    let journal = "grant-revocations.jsonl";
    std::fs::copy(
        scratch.with_file_name(journal),
        backup.with_file_name(journal),
    )
    .unwrap();
    let restored = PlexusStore::open(&plexus_core::storage::plexus_store_descriptor(
        backup.to_string_lossy().into_owned(),
    ))
    .unwrap();
    assert!(!restored
        .catalog_plugin_pick_offers(&offer.picks_digest)
        .unwrap()
        .is_empty());
    let mut activation = Activation::default();
    peer.apply(&mut activation, &restored, &events)
        .await
        .unwrap();
    assert!(events.take().is_empty());
    assert_eq!(
        restored.catalog_plugin_access_state(A, PACKAGE).unwrap(),
        PluginAccessState::None
    );

    Peer::new("remove", &[])
        .active()
        .apply(&mut activation, &restored, &events)
        .await
        .unwrap();
    let fresh = stored_offer(&restored, &check(&restored, &signed, &fleet()).await);
    assert_eq!(fresh.picks_digest, offer.picks_digest);
    let mut new_review =
        Peer::new("fresh-install", &signed).card(Ok(approved(&fresh.picks_digest, &[A])));
    new_review.generation["card_id"] = json!("new-card");
    new_review
        .apply(&mut activation, &restored, &events)
        .await
        .unwrap();
    assert_eq!(events.take(), [event(A, "granted")]);
}

#[tokio::test]
async fn upgrade_preserves_and_replaces_then_revokes_on_transport_change() {
    let (scratch, store) = fixture();
    let v1 = Signed::new(PACKAGE, "1.0.0", AuthMode::None);
    let v2 = variant(&v1, "1.1.0", |connector| {
        connector["name"] = json!("Linear issues");
    });
    let v3 = variant(&v2, "1.2.0", |connector| {
        connector["transport"]["url"] = json!("https://other.example.test/mcp");
    });
    let mut activation = Activation::default();
    let events = Events::default();
    let offer = stored_offer(&store, &check(&store, &[&v1], &fleet()).await);
    Peer::new("install", &[&v1])
        .card(Ok(approved(&offer.picks_digest, &[A])))
        .apply(&mut activation, &store, &events)
        .await
        .unwrap();
    let v1_grants = store.list_all_grants(OWNER).unwrap();
    assert_eq!(events.take(), [event(A, "granted")]);
    let offer = stored_offer(&store, &check(&store, &[&v2], &fleet()).await);
    let pins = [&v2];
    // A already has access, so the preserving update offers only the others.
    let mut peer = Peer::new("preserving", &pins).card(Ok(approved(&offer.picks_digest, &[B])));
    peer.generation["card_id"] = json!("upgrade-review");
    peer.apply(&mut activation, &store, &events).await.unwrap();
    assert_eq!(events.take(), [event(B, "granted")]);
    let conn = rusqlite::Connection::open(scratch.as_ref()).unwrap();
    let rows = conn.prepare("SELECT g.grant_id, g.agent_id, s.source_id FROM grants g JOIN plugin_grant_sources s USING (grant_id) ORDER BY g.agent_id")
        .unwrap().query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, Option<String>>(1)?, r.get::<_, String>(2)?)))
        .unwrap().collect::<Result<Vec<_>, _>>().unwrap();
    assert_eq!(rows.len(), 3);
    for (row, (holder, source)) in rows.iter().zip([
        (None, REVIEW),
        (Some(A), REVIEW),
        (Some(B), "upgrade-review"),
    ]) {
        assert!(v1_grants.iter().all(|previous| previous.grant_id != row.0));
        assert_eq!((row.1.as_deref(), row.2.as_str()), (holder, source));
    }
    Peer::new("transport-changed", &[&v3])
        .apply(&mut activation, &store, &events)
        .await
        .unwrap();
    assert_eq!(events.take(), [event(A, "none"), event(B, "none")]);
    assert!(store
        .list_all_grants(OWNER)
        .unwrap()
        .iter()
        .all(|grant| grant.state == "revoked"));
}

#[tokio::test]
async fn ready_omission_preserves_access_until_the_same_generation_is_active() {
    let (_scratch, store) = fixture();
    let mut activation = Activation::default();
    let events = Events::default();
    let linear = Signed::new(PACKAGE, "1.0.0", AuthMode::None);
    let offer = stored_offer(&store, &check(&store, &[&linear], &fleet()).await);
    let pins = [&linear];
    let installed = Peer::new("install", &pins).card(Ok(approved(&offer.picks_digest, &[A, B])));
    installed
        .apply(&mut activation, &store, &events)
        .await
        .unwrap();
    assert_eq!(events.take(), [event(A, "granted"), event(B, "granted")]);
    let connection = store.connection(OWNER, ID).unwrap().unwrap();
    let installed = installed.active();
    installed
        .apply(&mut activation, &store, &events)
        .await
        .unwrap();

    let notion = Signed::new(NOTION, "1.0.0", AuthMode::None);
    let notion = Signed::with_changes(
        NOTION,
        "1.0.0",
        AuthMode::None,
        serde_json::from_slice(&notion.connector).unwrap(),
        |package| package["title"] = json!("Notion pages"),
    );
    let pins = [&notion];
    let offer = stored_offer(&store, &check(&store, &pins, &fleet()).await);
    let mut proposal = Peer::new("replace", &pins).review(
        "replacement-review",
        Ok(approved(&offer.picks_digest, &[A])),
    );
    proposal.number = Some(8);
    proposal.prior_active = Some(installed.generation);
    proposal
        .apply(&mut activation, &store, &events)
        .await
        .unwrap();
    assert_eq!(proposal.calls(ACK_ACTIVATION), 1);
    assert_eq!(
        store
            .connection(OWNER, ID)
            .unwrap()
            .map(|row| row.generation),
        Some(connection.generation),
        "a ready omission must leave the existing connection unchanged"
    );
    assert!(!store.manifest_is_retired(KEY).unwrap());
    assert_eq!(
        store.granted_catalog_plugin_pairs().unwrap(),
        [
            (PACKAGE.into(), A.into()),
            (PACKAGE.into(), B.into()),
            (NOTION.into(), A.into())
        ]
        .into()
    );
    assert_eq!(
        events.take(),
        [json!({"agent_id":A,"package":NOTION,"state":"granted"})]
    );

    let mut promoted = proposal.active();
    promoted.calls.get_mut().unwrap().clear();
    promoted
        .apply(&mut activation, &store, &events)
        .await
        .unwrap();
    assert_eq!(*promoted.calls.lock().unwrap(), [INSTALL_GENERATION]);
    assert!(store.connection(OWNER, ID).unwrap().is_none());
    assert!(store.manifest_is_retired(KEY).unwrap());
    assert_eq!(
        store.granted_catalog_plugin_pairs().unwrap(),
        [(NOTION.into(), A.into())].into()
    );
    assert_eq!(events.take(), [event(A, "none"), event(B, "none")]);
    promoted
        .apply(&mut activation, &store, &events)
        .await
        .unwrap();
    assert!(events.take().is_empty());
}

#[tokio::test]
async fn active_omission_without_plexus_keeps_the_installed_plugin() {
    replace_using_active_generation(Some(json!(["prefrontal", "zeta"])), true).await;
    replace_using_active_generation(Some(json!([])), true).await;
}

#[tokio::test]
async fn active_omission_with_plexus_retires_the_installed_plugin() {
    replace_using_active_generation(Some(json!(["plexus", "prefrontal"])), false).await;
}

#[tokio::test]
async fn active_omission_with_unrecorded_consumers_retires_the_installed_plugin() {
    replace_using_active_generation(None, false).await;
}

async fn replace_using_active_generation(consumers: Option<Value>, should_keep: bool) {
    let (_scratch, store) = fixture();
    let mut activation = Activation::default();
    let events = Events::default();
    let linear = Signed::new(PACKAGE, "1.0.0", AuthMode::None);
    Peer::new("install", &[&linear])
        .active()
        .apply(&mut activation, &store, &events)
        .await
        .unwrap();
    let original = store.connection(OWNER, ID).unwrap().unwrap();

    let notion = Signed::new(NOTION, "1.0.0", AuthMode::None);
    let pins = [&notion];
    let mut replacement = Peer::new("replace", &pins).active();
    if let Some(consumers) = consumers {
        replacement.generation["consumers"] = consumers;
    }
    replacement
        .apply(&mut activation, &store, &events)
        .await
        .unwrap();

    assert_eq!(
        store
            .connection(OWNER, ID)
            .unwrap()
            .map(|row| row.generation),
        should_keep.then_some(original.generation),
        "unexpected retirement decision for the omitted plugin"
    );
    assert_eq!(store.manifest_is_retired(KEY).unwrap(), !should_keep);
    assert!(store
        .catalog_plugin_installs()
        .unwrap()
        .iter()
        .any(|row| row.package == NOTION));
}

#[tokio::test]
async fn ready_connectorless_update_retires_the_connection_only_on_promotion() {
    let (_scratch, store) = fixture();
    let mut activation = Activation::default();
    let events = Events::default();
    let signed = Signed::new(PACKAGE, "1.0.0", AuthMode::None);
    Peer::new("install", &[&signed])
        .apply(&mut activation, &store, &events)
        .await
        .unwrap();
    let connectorless = Signed::with_changes(
        PACKAGE,
        "2.0.0",
        AuthMode::None,
        serde_json::from_slice(&signed.connector).unwrap(),
        |manifest| {
            let body = manifest["body"].as_object_mut().unwrap();
            body.remove("connector");
            body.remove("capability");
        },
    );
    let pins = [&connectorless];
    let proposal = Peer::new("connectorless", &pins);
    proposal
        .apply(&mut activation, &store, &events)
        .await
        .unwrap();
    assert_eq!(proposal.calls(ACK_ACTIVATION), 1);
    assert!(store.connection(OWNER, ID).unwrap().is_some());
    assert_eq!(store.catalog_plugin_installs().unwrap()[0].version, "1.0.0");

    proposal
        .active()
        .apply(&mut activation, &store, &events)
        .await
        .unwrap();
    assert!(store.connection(OWNER, ID).unwrap().is_none());
    assert!(store.catalog_plugin_installs().unwrap().is_empty());
}

#[tokio::test]
async fn unreadable_install_state_never_retires_an_install() {
    let (_scratch, store) = fixture();
    let signed = Signed::new(PACKAGE, "1.0.0", AuthMode::None);
    let mut activation = Activation::default();
    let events = Events::default();
    let offer = stored_offer(&store, &check(&store, &[&signed], &fleet()).await);
    Peer::new("install", &[&signed])
        .card(Ok(approved(&offer.picks_digest, &[A])))
        .apply(&mut activation, &store, &events)
        .await
        .unwrap();
    events.take();

    for (field, invalid) in [("closure", json!({})), ("state", json!("unknown"))] {
        let mut missing = Peer::new("remove", &[]).active();
        missing.generation.as_object_mut().unwrap().remove(field);
        for peer in [missing, {
            let mut peer = Peer::new("remove", &[]).active();
            peer.generation[field] = invalid;
            peer
        }] {
            assert_eq!(
                peer.apply(&mut activation, &store, &events)
                    .await
                    .unwrap_err()
                    .code,
                "catalog_generation_invalid"
            );
        }
    }
    assert!(store.connection(OWNER, ID).unwrap().is_some());
    assert_eq!(
        store.granted_catalog_plugin_pairs().unwrap(),
        [(PACKAGE.into(), A.into())].into()
    );
    assert!(events.take().is_empty());
}

#[tokio::test]
async fn added_server_is_untouched_by_ready_and_active_omission() {
    use plexus_core::storage::catalog_plugins::{
        AddMcpOutcome, AddedMcpManifest, InstallPicks, McpAuth,
    };

    let (_scratch, store) = fixture();
    let AddMcpOutcome::Added(applied) = store
        .add_mcp(
            AddedMcpManifest::new("Team docs", "https://example.test/mcp", McpAuth::None).unwrap(),
            None,
            InstallPicks {
                review_id: "added-test".into(),
                agent_ids: [A.into()].into(),
            },
            |name| cortexkit_role_tool_provider::plugin_capability_tag(name, 1),
        )
        .unwrap()
    else {
        panic!("expected a new server");
    };
    let id = &applied.changed_connections[0];
    let local = store.catalog_plugin_installs().unwrap();
    assert!(local[0].package.starts_with("@local/"));
    let connection = store.connection(OWNER, id).unwrap().unwrap();
    let pairs = store.granted_catalog_plugin_pairs().unwrap();
    assert_eq!(pairs, [(local[0].package.clone(), A.into())].into());

    let mut activation = Activation::default();
    let events = Events::default();
    for peer in [Peer::new("empty", &[]), Peer::new("empty", &[]).active()] {
        peer.apply(&mut activation, &store, &events).await.unwrap();
        assert_eq!(store.catalog_plugin_installs().unwrap(), local);
        assert_eq!(
            store.connection(OWNER, id).unwrap().unwrap().generation,
            connection.generation
        );
        assert_eq!(store.granted_catalog_plugin_pairs().unwrap(), pairs);
        assert!(events.take().is_empty());
    }
}

#[tokio::test]
async fn failed_active_removal_commit_recovers_and_publishes_once() {
    let (scratch, store) = fixture();
    let signed = Signed::new(PACKAGE, "1.0.0", AuthMode::None);
    let mut activation = Activation::default();
    let events = Events::default();
    let offer = stored_offer(&store, &check(&store, &[&signed], &fleet()).await);
    Peer::new("install", &[&signed])
        .card(Ok(approved(&offer.picks_digest, &[B, A])))
        .apply(&mut activation, &store, &events)
        .await
        .unwrap();
    assert_eq!(events.take(), [event(A, "granted"), event(B, "granted")]);

    let conn = rusqlite::Connection::open(scratch.as_ref()).unwrap();
    conn.execute_batch("CREATE TABLE test_parent (id INTEGER PRIMARY KEY);
        CREATE TABLE test_child (id INTEGER REFERENCES test_parent(id) DEFERRABLE INITIALLY DEFERRED);
        CREATE TRIGGER fail_removal_commit AFTER DELETE ON catalog_plugin_installs
            BEGIN INSERT INTO test_child VALUES (7); END;").unwrap();
    let removal = Peer::new("removal", &[]).active();
    let error = removal
        .apply(&mut activation, &store, &events)
        .await
        .unwrap_err();
    assert!(error.detail.contains("FOREIGN KEY"), "{error:?}");
    assert_eq!(removal.calls(ACK_ACTIVATION), 0);
    assert!(store.connection(OWNER, ID).unwrap().is_some());
    assert!(store
        .catalog_plugin_retired_tool_names()
        .unwrap()
        .is_empty());
    assert_eq!(events.take(), [event(A, "none"), event(B, "none")]);
    assert!(store
        .list_all_grants(OWNER)
        .unwrap()
        .iter()
        .all(|grant| grant.state == "revoked"));

    conn.execute_batch("DROP TRIGGER fail_removal_commit")
        .unwrap();
    drop(conn);
    drop(store);
    let reopened = PlexusStore::open(&plexus_core::storage::plexus_store_descriptor(
        scratch.to_string_lossy().into_owned(),
    ))
    .unwrap();
    assert_eq!(
        reopened.catalog_plugin_access_state(A, PACKAGE).unwrap(),
        PluginAccessState::None
    );
    removal
        .apply(&mut Activation::default(), &reopened, &events)
        .await
        .unwrap();
    assert_eq!(removal.calls(ACK_ACTIVATION), 0);
    assert!(events.take().is_empty());
    assert!(reopened.connection(OWNER, ID).unwrap().is_none());
    // Server-listed packages do not own undeclared tool names.
    assert!(reopened
        .catalog_plugin_retired_tool_names()
        .unwrap()
        .is_empty());
}

#[tokio::test]
async fn review_refuses_a_capability_tag_owned_by_another_package() {
    let store = crate::test_support::open_memory_store("catalog-review-refusals");
    let folder = Signed::with_changes(
        PACKAGE,
        "1.0.0",
        AuthMode::None,
        parse_catalog_manifest(&linear(KEY)).unwrap().json,
        |ck| ck["body"]["capability"]["tag"] = json!("plugin:cortexkit.notion/v1"),
    );
    let reply = check(&store, &[&folder], &NoFleetLookup).await;
    assert!(
        reply["result"]["refusals"][0]["reason"]
            .as_str()
            .unwrap()
            .starts_with("capability_name_mismatch:"),
        "{reply}"
    );
}
