//! Cards that install or update several plugins at once.

use super::*;

const ADA: &str = A;
const GRACE: &str = B;
const ALPHA: &str = "@example/plugin-alpha";
const BETA: &str = "@example/plugin-beta";
const GAMMA: &str = "@example/plugin-gamma";
const FIXTURES: &str = "plugin-picks-several-v1";

fn fonsos() -> FleetReply {
    FleetReply(Ok(json!({"agents":[
        {"agentId":ADA,"displayName":"Ada"},
        {"agentId":GRACE,"displayName":"Grace"},
    ]})))
}

/// A signed plugin titled after its name. A 2.x version moves to another server
/// address, which ends every grant; a 1.x version keeps them.
fn plugin(name: &str, version: &str) -> Signed {
    let title = name.rsplit('-').next().unwrap();
    let title = format!("{}{}", title[..1].to_uppercase(), &title[1..]);
    variant(
        &Signed::new(name, version, AuthMode::None),
        version,
        |connector| connector["name"] = json!(title),
    )
}

/// The check that Agents and Projects sends for these versions.
fn request(next: &[(&Signed, Option<&Signed>)]) -> Value {
    let packages: Vec<_> = next
        .iter()
        .map(|(next, replaces)| {
            let mut package = next.pin.clone();
            if let Some(replaces) = replaces {
                package["replaces"] = replaces.pin.clone();
            }
            package
        })
        .collect();
    json!({"plan_id":"plan-several","packages":packages,
        "accepts":["picks.note","picks.preselected"],"review":"compact/v2"})
}

async fn ask(
    store: &PlexusStore,
    next: &[(&Signed, Option<&Signed>)],
    fleet: &impl Fleet,
) -> Value {
    let signed: Vec<_> = next.iter().map(|(next, _)| *next).collect();
    let peer = Peer::new("check", &signed);
    dispatch(CHECK, &request(next), &peer, store, fleet).await
}

fn sections(reply: &Value) -> &[Value] {
    reply["result"]["card_picks"]["sections"]
        .as_array()
        .unwrap_or_else(|| panic!("no pick sections: {reply}"))
}

fn labels(reply: &Value) -> Vec<(&str, &str)> {
    sections(reply)
        .iter()
        .map(|section| {
            (
                section["key"].as_str().unwrap(),
                section["label"].as_str().unwrap(),
            )
        })
        .collect()
}

fn answer(reply: &Value, selections: Value) -> Value {
    json!({"state":"approved","picks_digest":reply["result"]["picks_digest"],
        "selections":{"plexus":selections}})
}

async fn activate(store: &PlexusStore, id: &str, signed: &[&Signed], status: &Value) -> Vec<Value> {
    let events = Events::default();
    Peer::new(id, signed)
        .review(&format!("card-{id}"), Ok(status.clone()))
        .apply(&mut Activation::default(), store, &events)
        .await
        .unwrap();
    events.take()
}

/// Installs one plugin on its own card.
async fn install(store: &PlexusStore, signed: &Signed, picked: &[&str]) {
    let reply = ask(store, &[(signed, None)], &fonsos()).await;
    let name = signed.pin["name"].as_str().unwrap();
    let id = format!("install-{name}");
    activate(
        store,
        &id,
        &[signed],
        &answer(&reply, json!({"alfonsos":picked})),
    )
    .await;
    assert_eq!(who(store, name), picked);
}

/// The Fonsos that may use a plugin now.
fn who(store: &PlexusStore, package: &str) -> Vec<String> {
    store
        .granted_catalog_plugin_pairs()
        .unwrap()
        .into_iter()
        .filter(|(granted, _)| granted == package)
        .map(|(_, agent)| agent)
        .collect()
}

fn store(name: &str) -> PlexusStore {
    crate::test_support::open_memory_store(name)
}

/// The replies that apps draw and Entorhinal checks. To record them again, see
/// the README beside them.
#[tokio::test]
async fn several_plugin_samples_are_recorded() {
    let alpha = plugin(ALPHA, "1.0.0");
    let beta = plugin(BETA, "1.0.0");
    let gamma = plugin(GAMMA, "1.0.0");
    let alpha_ends = plugin(ALPHA, "2.0.0");
    let beta_ends = plugin(BETA, "2.0.0");
    let beta_keeps = plugin(BETA, "1.1.0");
    let ends = |names: &str| {
        format!(
            "Which Fonsos may use {names} after this update? Access ends for anyone not picked."
        )
    };
    let mut samples = Vec::new();
    let mut record = |case: &str, next: &[(&Signed, Option<&Signed>)], reply: &Value| {
        samples.push(json!({"case":case,
            "request":{"method":CHECK,"params":request(next)},"reply":reply}));
    };

    let next = [(&alpha, None), (&beta, None), (&gamma, None)];
    let reply = ask(&store("several-new"), &next, &fonsos()).await;
    assert_eq!(
        labels(&reply),
        [(
            "alfonsos",
            "Which Fonsos may use Alpha (@example), Beta (@example) and Gamma (@example)?"
        )]
    );
    record("three_new", &next, &reply);

    let one_ends = store("several-one-ends");
    install(&one_ends, &beta, &[GRACE]).await;
    // The new plugin's question comes first, whatever the order of the check.
    let next = [(&beta_ends, Some(&beta)), (&alpha, None)];
    let reply = ask(&one_ends, &next, &fonsos()).await;
    assert_eq!(
        labels(&reply),
        [
            ("alfonsos", "Which Fonsos may use Alpha (@example)?"),
            ("alfonsos-2", &ends("Beta (@example)")),
        ]
    );
    assert_eq!(sections(&reply)[0].get("preselected"), None);
    assert_eq!(sections(&reply)[1]["preselected"], json!([GRACE]));
    record("one_new_and_one_update_that_ends_access", &next, &reply);

    let next = [(&alpha_ends, Some(&alpha)), (&beta_ends, Some(&beta))];
    let same = store("several-same-holders");
    install(&same, &alpha, &[GRACE]).await;
    install(&same, &beta, &[GRACE]).await;
    let reply = ask(&same, &next, &fonsos()).await;
    assert_eq!(
        labels(&reply),
        [("alfonsos", &*ends("Alpha (@example) and Beta (@example)"))]
    );
    assert_eq!(sections(&reply)[0]["preselected"], json!([GRACE]));
    record("two_updates_end_access_same_fonsos", &next, &reply);

    let different = store("several-different-holders");
    install(&different, &alpha, &[ADA]).await;
    install(&different, &beta, &[ADA, GRACE]).await;
    let reply = ask(&different, &next, &fonsos()).await;
    assert_eq!(
        labels(&reply),
        [
            ("alfonsos", &*ends("Alpha (@example)")),
            ("alfonsos-2", &ends("Beta (@example)")),
        ]
    );
    assert_eq!(sections(&reply)[0]["preselected"], json!([ADA]));
    assert_eq!(sections(&reply)[1]["preselected"], json!([ADA, GRACE]));
    record("two_updates_end_access_different_fonsos", &next, &reply);

    let next = [(&alpha_ends, Some(&alpha)), (&beta_keeps, Some(&beta))];
    let reply = ask(&different, &next, &fonsos()).await;
    assert_eq!(
        labels(&reply),
        [("alfonsos", &*ends("Alpha (@example)"))],
        "an update that keeps access asks nothing beside others"
    );
    record("one_update_ends_access_and_one_keeps_it", &next, &reply);

    let next = [(&alpha_ends, Some(&alpha)), (&beta_ends, Some(&beta))];
    let reply = ask(&different, &next, &fleet_of(251)).await;
    assert_eq!(
        reply["result"]["refusals"],
        json!([ALPHA, BETA].map(|package| json!({"package":package,
            "reason":"card_picks_too_many_options: Update fewer plugins at once."})))
    );
    record("over_the_limit", &next, &reply);

    assert_fixture_in(FIXTURES, "check.json", json!(samples));
}

/// One answer with a section for each question, and one whose last section is
/// missing, with what each plugin got.
#[tokio::test]
async fn several_plugin_activation_samples_are_recorded() {
    let alpha = plugin(ALPHA, "1.0.0");
    let beta = [plugin(BETA, "1.0.0"), plugin(BETA, "2.0.0")];
    let gamma = [plugin(GAMMA, "1.0.0"), plugin(GAMMA, "2.0.0")];
    let mut samples = Vec::new();
    for (case, selections, expected) in [
        (
            "every_section_answered",
            json!({"alfonsos":[ADA, GRACE],"alfonsos-2":[GRACE],"alfonsos-3":[]}),
            [&[ADA, GRACE][..], &[GRACE], &[]],
        ),
        (
            "one_section_missing",
            json!({"alfonsos":[ADA],"alfonsos-2":[ADA]}),
            [&[ADA][..], &[ADA], &[]],
        ),
    ] {
        let store = store(case);
        install(&store, &beta[0], &[ADA]).await;
        install(&store, &gamma[0], &[ADA, GRACE]).await;
        let next = [
            (&alpha, None),
            (&beta[1], Some(&beta[0])),
            (&gamma[1], Some(&gamma[0])),
        ];
        let reply = ask(&store, &next, &fonsos()).await;
        assert_eq!(sections(&reply).len(), 3, "{reply}");
        let status = answer(&reply, selections);
        let events = activate(&store, case, &[&alpha, &beta[1], &gamma[1]], &status).await;
        let got: serde_json::Map<_, _> = [ALPHA, BETA, GAMMA]
            .into_iter()
            .zip(expected)
            .map(|(package, expected)| {
                assert_eq!(who(&store, package), expected, "{case}: {package}");
                (package.into(), json!(expected))
            })
            .collect();
        samples.push(json!({"case":case,
            "check":{"request":{"method":CHECK,"params":request(&next)},"reply":reply},
            "card_status":{
                "request":{"method":picks::CARD_STATUS,"params":{"card_id":format!("card-{case}")}},
                "reply":{"result":status}},
            "access_after_activation":got,"access_changes":events}));
    }
    assert_fixture_in(FIXTURES, "activation.json", json!(samples));
}

fn fleet_of(size: usize) -> FleetReply {
    let agents: Vec<_> = (1..=size)
        .map(|n| json!({"agentId":format!("agent_{n:016}"),"displayName":format!("Fonso {n:03}")}))
        .collect();
    FleetReply(Ok(json!({"agents":agents})))
}

#[tokio::test]
async fn updates_that_all_keep_access_ask_nothing_and_do_not_read_the_fleet() {
    let store = store("several-keep");
    let old = [plugin(ALPHA, "1.0.0"), plugin(BETA, "1.0.0")];
    for signed in &old {
        install(&store, signed, &[ADA]).await;
    }
    let next = [plugin(ALPHA, "1.1.0"), plugin(BETA, "1.1.0")];
    let pins = [(&next[0], Some(&old[0])), (&next[1], Some(&old[1]))];
    let reply = ask(&store, &pins, &NoFleetLookup).await;
    assert_eq!(reply["result"]["ok"], true, "{reply}");
    assert_eq!(reply["result"].get("card_picks"), None, "{reply}");
}

#[tokio::test]
async fn a_new_plugin_beside_an_update_that_keeps_access_asks_as_if_it_were_alone() {
    let store = store("several-new-and-keep");
    let beta = plugin(BETA, "1.0.0");
    install(&store, &beta, &[ADA]).await;
    let alpha = plugin(ALPHA, "1.0.0");
    let alone = ask(&store, &[(&alpha, None)], &fonsos()).await;
    let beta_keeps = plugin(BETA, "1.1.0");
    let beside = ask(
        &store,
        &[(&alpha, None), (&beta_keeps, Some(&beta))],
        &fonsos(),
    )
    .await;
    assert_eq!(
        beside["result"]["card_picks"],
        alone["result"]["card_picks"]
    );
    assert_eq!(
        beside["result"]["picks_digest"],
        alone["result"]["picks_digest"]
    );
}

#[tokio::test]
async fn the_card_limits_count_over_all_sections() {
    let store = store("several-limits");
    let old = [plugin(ALPHA, "1.0.0"), plugin(BETA, "1.0.0")];
    install(&store, &old[0], &[ADA]).await;
    install(&store, &old[1], &[GRACE]).await;
    let next = [plugin(ALPHA, "2.0.0"), plugin(BETA, "2.0.0")];
    let pins = [(&next[0], Some(&old[0])), (&next[1], Some(&old[1]))];
    let full = ask(&store, &pins, &fleet_of(250)).await;
    assert_eq!(sections(&full).len(), 2, "250 options twice are allowed");

    // Fewer plugins would not help when the fleet alone is too large.
    let refused = ask(&store, &pins, &fleet_of(501)).await;
    assert_eq!(
        refused["result"]["refusals"][0]["reason"],
        "card_picks_too_many_options: the Fonso fleet exceeds the 500-option limit for an install card"
    );
}

/// Five Fonsos make enough different groups of holders for 17 questions.
#[tokio::test]
async fn a_card_never_has_more_than_16_sections() {
    let store = store("several-sections");
    let five = |n: usize| format!("agent_{:016}", n + 1);
    let mut old = Vec::new();
    for n in 0..17_usize {
        let signed = plugin(
            &format!("@example/plugin-p{}", (b'a' + n as u8) as char),
            "1.0.0",
        );
        let reply = ask(&store, &[(&signed, None)], &fleet_of(5)).await;
        let holders: Vec<_> = (0..5).filter(|bit| n >> bit & 1 == 1).map(five).collect();
        let status = answer(&reply, json!({"alfonsos":holders}));
        activate(&store, &format!("install-{n}"), &[&signed], &status).await;
        old.push(signed);
    }
    let next: Vec<_> = old
        .iter()
        .map(|old| plugin(old.pin["name"].as_str().unwrap(), "2.0.0"))
        .collect();
    let pins: Vec<_> = next.iter().zip(&old).map(|(n, o)| (n, Some(o))).collect();
    let allowed = ask(&store, &pins[..16], &fleet_of(5)).await;
    assert_eq!(sections(&allowed)[15]["key"], "alfonsos-16");
    let refused = ask(&store, &pins, &fleet_of(5)).await;
    assert_eq!(
        refused["result"]["refusals"].as_array().unwrap().len(),
        17,
        "{refused}"
    );
    assert_eq!(
        refused["result"]["refusals"][16]["reason"],
        "card_picks_too_many_options: Update fewer plugins at once."
    );
}

#[tokio::test]
async fn repeated_activation_neither_repeats_nor_undoes_what_the_person_changed() {
    let (_scratch, store) = fixture();
    let pins = [plugin(ALPHA, "1.0.0"), plugin(BETA, "1.0.0")];
    let signed = [&pins[0], &pins[1]];
    let reply = ask(&store, &[(signed[0], None), (signed[1], None)], &fonsos()).await;
    let status = answer(&reply, json!({"alfonsos":[ADA]}));
    assert_eq!(activate(&store, "both", &signed, &status).await.len(), 2);
    store
        .revoke_catalog_plugin_access(ADA, ALPHA, OWNER)
        .unwrap();
    // A restarted Plexus reads the same generation and the same answer again.
    assert!(activate(&store, "both", &signed, &status).await.is_empty());
    assert_eq!(who(&store, ALPHA), [""; 0]);
    assert_eq!(who(&store, BETA), [ADA]);
}

#[tokio::test]
async fn a_plugin_that_became_active_at_another_version_gets_nothing_and_the_others_do() {
    let store = store("several-partial");
    let alpha = plugin(ALPHA, "1.0.0");
    let beta = plugin(BETA, "1.0.0");
    let reply = ask(&store, &[(&alpha, None), (&beta, None)], &fonsos()).await;
    let other = plugin(ALPHA, "1.1.0");
    let status = answer(&reply, json!({"alfonsos":[GRACE]}));
    activate(&store, "partial", &[&other, &beta], &status).await;
    assert_eq!(who(&store, ALPHA), [""; 0]);
    assert_eq!(who(&store, BETA), [GRACE]);
}

#[tokio::test]
async fn a_plugin_installed_on_another_card_first_does_not_spoil_the_rest_of_the_answer() {
    let store = store("several-consumed");
    let beta = plugin(BETA, "1.0.0");
    install(&store, &beta, &[ADA]).await;
    let alpha = plugin(ALPHA, "1.0.0");
    let beta_ends = plugin(BETA, "2.0.0");
    let pins = [(&alpha, None), (&beta_ends, Some(&beta))];
    let reply = ask(&store, &pins, &fonsos()).await;
    let alone = ask(&store, &[(&beta_ends, Some(&beta))], &fonsos()).await;
    let status = answer(&alone, json!({"alfonsos":[ADA]}));
    activate(&store, "beta-alone", &[&beta_ends], &status).await;

    let status = answer(&reply, json!({"alfonsos":[ADA],"alfonsos-2":[GRACE]}));
    activate(&store, "both", &[&alpha, &beta_ends], &status).await;
    assert_eq!(who(&store, ALPHA), [ADA]);
    assert_eq!(who(&store, BETA), [ADA], "its own card had decided already");
}

#[tokio::test]
async fn a_fonso_that_one_section_did_not_offer_invalidates_the_whole_answer() {
    for (case, selections, alpha_gets) in [
        (
            "outsider",
            json!({"alfonsos":[ADA],"alfonsos-2":[ADA, "agent_not_offered"]}),
            &[][..],
        ),
        (
            // Nobody was asked this question, so it says nothing about the others.
            "unknown-section",
            json!({"alfonsos":[ADA],"alfonsos-9":["agent_not_offered"]}),
            &[ADA][..],
        ),
    ] {
        let store = store(case);
        let beta = plugin(BETA, "1.0.0");
        install(&store, &beta, &[ADA]).await;
        let alpha = plugin(ALPHA, "1.0.0");
        let beta_ends = plugin(BETA, "2.0.0");
        let pins = [(&alpha, None), (&beta_ends, Some(&beta))];
        let reply = ask(&store, &pins, &fonsos()).await;
        let status = answer(&reply, selections);
        activate(&store, case, &[&alpha, &beta_ends], &status).await;
        assert_eq!(who(&store, ALPHA), alpha_gets, "{case}");
        assert_eq!(who(&store, BETA), [""; 0], "{case}");
    }
}

/// The same question about a newer version has the same digest. Each open card
/// stays good for the version it shows.
#[tokio::test]
async fn a_newer_version_is_not_refused_and_each_answer_counts_for_offered_versions_only() {
    let versions = ["1.0.0", "1.1.0", "1.2.0"].map(|version| plugin(ALPHA, version));
    for (offered, name) in [(0, "older-card"), (1, "newer-card"), (2, "never-offered")] {
        let store = store(name);
        let first = ask(&store, &[(&versions[0], None)], &fonsos()).await;
        let second = ask(&store, &[(&versions[1], None)], &fonsos()).await;
        assert_eq!(second["result"]["ok"], true, "{second}");
        assert_eq!(
            first["result"]["picks_digest"],
            second["result"]["picks_digest"]
        );
        let status = answer(&first, json!({"alfonsos":[ADA]}));
        activate(&store, name, &[&versions[offered]], &status).await;
        let expected: &[&str] = if offered == 2 { &[] } else { &[ADA] };
        assert_eq!(who(&store, ALPHA), expected, "{name}");
    }
}

#[tokio::test]
async fn plugins_from_two_offers_are_not_put_together() {
    let store = store("several-mixed-offers");
    let alpha = [plugin(ALPHA, "1.0.0"), plugin(ALPHA, "1.1.0")];
    let beta = [plugin(BETA, "1.0.0"), plugin(BETA, "1.1.0")];
    ask(&store, &[(&alpha[0], None), (&beta[0], None)], &fonsos()).await;
    let reply = ask(&store, &[(&alpha[1], None), (&beta[1], None)], &fonsos()).await;
    let status = answer(&reply, json!({"alfonsos":[ADA]}));
    activate(&store, "mixed", &[&alpha[0], &beta[1]], &status).await;
    let got = [ALPHA, BETA].map(|package| who(&store, package).len());
    assert_eq!(got.iter().sum::<usize>(), 1, "{got:?}");
}

/// Before one card could ask about several plugins, an offer had one plugin and
/// lived in its own table.
#[tokio::test]
async fn an_offer_stored_by_an_older_build_still_counts_once() {
    let (scratch, store) = fixture();
    let alpha = plugin(ALPHA, "1.0.0");
    let digest = "a".repeat(64);
    rusqlite::Connection::open(scratch.as_ref())
        .unwrap()
        .execute(
            "INSERT INTO catalog_plugin_pick_offers
                 (picks_digest, package, manifest_sha256, option_ids, created_at_ms)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            (
                &digest,
                ALPHA,
                alpha.pin["manifest_sha256"].as_str().unwrap(),
                json!([ADA, GRACE]).to_string(),
                now_ms(),
            ),
        )
        .unwrap();
    activate(&store, "older", &[&alpha], &approved(&digest, &[ADA])).await;
    assert_eq!(who(&store, ALPHA), [ADA]);
    assert!(store
        .catalog_plugin_pick_offers(&digest)
        .unwrap()
        .is_empty());
}
