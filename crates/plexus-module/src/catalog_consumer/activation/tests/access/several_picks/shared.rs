//! Install cards whose answer counts on all of a person's computers.

use super::*;
use crate::catalog_consumer::picks::ModuleFleet;
use crate::fleet_guard::tests::{
    call_step, cancel_row, samples::*, set_time, signed, signed_with, SharingRig, REMOVED_AT,
};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use cortexkit_fleet_guard::cortexkit_fleet_records::Record;

const FIXTURES: &str = "shared-permissions-writing-v1";

fn listing(agents: &[(&str, &str)]) -> Value {
    let agents: Vec<_> = agents
        .iter()
        .map(|(id, name)| json!({"agentId": id, "displayName": name}))
        .collect();
    json!({"agents": agents})
}

fn two_fonsos() -> Value {
    listing(&[(ADA, "Ada"), (GRACE, "Grace")])
}

fn rig(label: &str) -> SharingRig {
    SharingRig::writing(label, two_fonsos())
}

/// The check that Agents and Projects sends once it and Approvals know these permissions.
fn sharing_request(plugins: &[&Signed]) -> Value {
    let next: Vec<_> = plugins.iter().map(|plugin| (*plugin, None)).collect();
    let mut request = request(Shared, &next);
    request["accepts"]
        .as_array_mut()
        .unwrap()
        .push(json!("picks.grant"));
    request
}

async fn check_as(rig: &SharingRig, plugins: &[&Signed], params: &Value) -> Value {
    let peer = Peer::new("check", plugins);
    let state = &rig.state;
    dispatch(CHECK, params, &peer, state.store(), &ModuleFleet(state)).await
}

async fn check(rig: &SharingRig, plugins: &[&Signed]) -> Value {
    check_as(rig, plugins, &sharing_request(plugins)).await
}

fn grant_of(reply: &Value) -> &Value {
    let grant = &sections(reply)[0]["grant"];
    assert!(grant.is_object(), "nothing to sign: {reply}");
    grant
}

/// The approved card, with these signed permissions under the first question.
fn status(reply: &Value, ticked: &[&str], containers: &[Vec<u8>]) -> Value {
    let mut status = answer(reply, json!({"alfonsos": ticked}));
    if !containers.is_empty() {
        let containers: Vec<_> = containers
            .iter()
            .map(|container| {
                let signed: Value = serde_json::from_slice(container).unwrap();
                json!({"grant_id": signed["record"]["id"], "section": "alfonsos",
                       "container_b64url": URL_SAFE_NO_PAD.encode(container)})
            })
            .collect();
        status["grant_containers"] = json!(containers);
    }
    status
}

async fn activate(rig: &SharingRig, id: &str, plugins: &[&Signed], status: &Value) {
    Activation::default()
        .reconcile(
            rig.state.store(),
            &Peer::new(id, plugins).review(&format!("card-{id}"), Ok(status.clone())),
            |_, _| {},
            &*rig.state,
        )
        .await
        .unwrap();
}

/// A record that a person signed on the other computer, for a plugin that isn't here yet.
async fn sign_elsewhere(rig: &SharingRig, plugin: &Signed, agents: &[&str]) -> Vec<String> {
    let reply = check(rig, &[plugin]).await;
    signed(grant_of(&reply), agents)
        .iter()
        .map(|container| {
            rig.deliver(container);
            let signed: Value = serde_json::from_slice(container).unwrap();
            signed["record"]["id"].as_str().unwrap().to_owned()
        })
        .collect()
}

const HERE_ONLY: &str =
    "Counts on this computer only. Your other computers have their own switch on the plugin's page.";

/// Until the switch is turned on, nobody can tell that this version could do more. The card lists
/// the Fonsos of all computers, so it says that a tick doesn't reach the others.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn what_ships_offers_no_permission_for_several_computers() {
    let rig = SharingRig::new("shared-off", two_fonsos());
    assert!(!rig.state.runtime.fleet_guard.writes());
    let alpha = plugin(ALPHA, "1.0.0");
    let today = check_as(&rig, &[&alpha], &request(Shared, &[(&alpha, None)])).await;
    assert!(sections(&today)[0].get("grant").is_none());
    assert_eq!(sections(&today)[0]["note"], HERE_ONLY);
    assert_eq!(check(&rig, &[&alpha]).await, today);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_question_offers_a_signature_only_where_one_can_count() {
    let alpha = plugin(ALPHA, "1.0.0");
    let rig = rig("shared-when");
    let today = check_as(&rig, &[&alpha], &request(Shared, &[(&alpha, None)])).await;
    assert!(
        sections(&today)[0].get("grant").is_none(),
        "only for a reader that knows it"
    );
    assert_eq!(sections(&today)[0]["note"], HERE_ONLY);

    let reply = check(&rig, &[&alpha]).await;
    let grant = grant_of(&reply);
    assert!(sections(&reply)[0].get("note").is_none());
    // The computer that left the group has a row in the key book, too, and isn't named.
    assert_eq!(grant["computers"], json!([HERE, ELSEWHERE]));
    assert_eq!(grant["fleet_id"], FLEET);
    assert_eq!(grant["issuer"], "plexus");
    assert_eq!(grant["expires_at_ms"], Value::Null);
    let time = |member: &str| grant[member].as_i64().unwrap();
    assert_eq!(
        time("deliver_until_ms") - time("issued_at_ms"),
        7 * 86_400_000
    );
    assert_eq!(grant["subject_names"], json!({(ALPHA): "Alpha (@example)"}));
    assert_eq!(grant["access"].as_array().unwrap().len(), 1);
    assert_eq!(
        grant["records"][0]["holders"],
        json!({
            (ADA): {"holder": {"kind": "agent", "agent_id": ADA}},
            (GRACE): {"holder": {"kind": "agent", "agent_id": GRACE}},
        })
    );
    // The card of somebody with one computer. The digest covers the note, too.
    let mut alone = reply.clone();
    alone["result"]["card_picks"]["sections"][0]
        .as_object_mut()
        .unwrap()
        .remove("grant");
    let mut here_only = alone.clone();
    here_only["result"]["card_picks"]["sections"][0]["note"] = json!(HERE_ONLY);
    here_only["result"]["picks_digest"] = today["result"]["picks_digest"].clone();
    assert_eq!(here_only, today);

    let nothing_to_sign = |case: &'static str, card: &Value| {
        let (rig, alpha, card) = (&rig, &alpha, card.clone());
        async move { assert_eq!(check(rig, &[alpha]).await, card, "{case}") }
    };
    // How the person signs is between Approvals and the app.
    for card_check in [Some(json!({"card_check": "tap"})), None] {
        rig.approvals.now().card_check = card_check;
        grant_of(&check(&rig, &[&alpha]).await);
    }
    rig.approvals.now().card_check = Some(json!({"card_check": "tap_and_check"}));
    rig.approvals.now().takes_grants = false;
    nothing_to_sign("Approvals doesn't know such cards", &here_only).await;
    rig.approvals.now().takes_grants = true;
    grant_of(&check(&rig, &[&alpha]).await);
    rig.key_book(|book| {
        book.as_object_mut().unwrap().remove("box_id");
    });
    nothing_to_sign("this computer has no id yet", &alone).await;
    rig.key_book(|book| book["fleet_id"] = json!("fleet-other"));
    nothing_to_sign("not caught up with the new group", &here_only).await;
    rig.key_book(|book| book["fleet_id"] = Value::Null);
    nothing_to_sign("no group", &alone).await;
}

/// Agents and Projects checks again at the press and compares it with what the person saw.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn two_checks_differ_only_in_ids_and_times() {
    let rig = rig("shared-twice");
    let [alpha, beta] = [plugin(ALPHA, "1.0.0"), plugin(BETA, "1.0.0")];
    let mut replies = Vec::new();
    let mut ids = BTreeSet::new();
    for plugins in [[&alpha, &beta], [&beta, &alpha]] {
        let mut reply = check(&rig, &plugins).await;
        for section in reply["result"]["card_picks"]["sections"]
            .as_array_mut()
            .unwrap()
        {
            let grant = section["grant"].as_object_mut().unwrap();
            grant.remove("issued_at_ms").unwrap();
            grant.remove("deliver_until_ms").unwrap();
            for record in grant["records"].as_array_mut().unwrap() {
                let id = record.as_object_mut().unwrap().remove("grant_id").unwrap();
                assert!(ids.insert(id.as_str().unwrap().to_owned()), "a used id");
            }
        }
        replies.push(reply["result"]["card_picks"].clone());
        tokio::time::sleep(Duration::from_millis(2)).await;
    }
    assert_eq!(replies[0], replies[1]);
}

/// More plugins than a permission can name. The person still gets the card.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_question_that_is_too_long_to_sign_is_asked_without() {
    let rig = rig("shared-too-long");
    let plugins: Vec<_> = (10..27)
        .map(|n| plugin(&format!("@example/plugin-n{n}"), "1.0.0"))
        .collect();
    let plugins: Vec<_> = plugins.iter().collect();
    let reply = check(&rig, &plugins).await;
    assert_eq!(reply["result"]["ok"], true, "{reply}");
    assert!(sections(&reply)[0].get("grant").is_none());
    grant_of(&check(&rig, &plugins[..16]).await);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_signed_answer_counts_from_the_installation_and_only_once() {
    let rig = rig("shared-install");
    let alpha = plugin(ALPHA, "1.0.0");
    // What the person signed can come from an earlier check than the last one.
    let seen = check(&rig, &[&alpha]).await;
    let status = status(&seen, &[ADA], &signed(grant_of(&seen), &[ADA]));
    check(&rig, &[&alpha]).await;

    activate(&rig, "one", &[&alpha], &status).await;
    assert!(rig.is_shared(ADA, ALPHA));
    assert!(!rig.may_use(GRACE, ALPHA));
    let instances = || {
        let store = rig.state.store();
        store.granted_catalog_plugin_pair_instances().unwrap()
    };
    let first = instances();
    activate(&rig, "one", &[&alpha], &status).await;
    call_step(&rig.state);
    assert_eq!(instances(), first);

    // It's one permission: taken away here, it ends on all computers, and the same answer
    // doesn't bring it back.
    let store = rig.state.store();
    store
        .revoke_catalog_plugin_access(ADA, ALPHA, "direct")
        .unwrap();
    assert_eq!(rig.removals(), [json!("fleet")]);
    activate(&rig, "one", &[&alpha], &status).await;
    call_step(&rig.state);
    assert!(!rig.may_use(ADA, ALPHA));
}

/// Everybody ticked for nine plugins at once.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_full_card_counts_for_every_fonso_and_plugin() {
    let agents: Vec<_> = (0..45).map(|n| format!("agent_{n:016}")).collect();
    let named: Vec<_> = agents.iter().map(|id| (id.as_str(), id.as_str())).collect();
    let rig = SharingRig::writing("shared-full", listing(&named));
    let plugins: Vec<_> = (1..10)
        .map(|n| plugin(&format!("@example/plugin-n{n}"), "1.0.0"))
        .collect();
    let plugins: Vec<_> = plugins.iter().collect();
    let reply = check(&rig, &plugins).await;
    let agents: Vec<_> = agents.iter().map(String::as_str).collect();
    let containers = signed(grant_of(&reply), &agents);
    assert_eq!(containers.len(), 7);
    activate(
        &rig,
        "full",
        &plugins,
        &status(&reply, &agents, &containers),
    )
    .await;
    let list = |agent| {
        let list = rig.state.store().catalog_plugin_access_list(agent).unwrap();
        list.iter().filter(|row| row.shared).count()
    };
    assert!(agents.iter().all(|agent| list(agent) == 9));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_tick_that_nobody_signed_counts_on_this_computer_only() {
    let rig = rig("shared-partly");
    let alpha = plugin(ALPHA, "1.0.0");
    let reply = check(&rig, &[&alpha]).await;
    let containers = signed(grant_of(&reply), &[ADA]);
    let status = status(&reply, &[ADA, GRACE], &containers);
    activate(&rig, "one", &[&alpha], &status).await;
    assert!(rig.is_shared(ADA, ALPHA));
    assert!(rig.may_use(GRACE, ALPHA) && !rig.is_shared(GRACE, ALPHA));
}

fn remove_beta_ahead(rig: &SharingRig, agents: &[&str]) {
    let cancels = agents.iter().map(|agent| {
        cancel_row(
            &format!("package:{BETA}"),
            row_key(agent, BETA),
            Some("plugin.read"),
        )
    });
    rig.deliver(&removal_with(90, cancels.collect(), REMOVED_AT));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_ahead_removal_keeps_just_that_fonsos_install_picks_here() {
    let rig = rig("shared-removal-ahead");
    rig.for_samples();
    let plugins = [&plugin(ALPHA, "1.0.0"), &plugin(BETA, "1.0.0")];
    remove_beta_ahead(&rig, &[GRACE]);
    let reply = check(&rig, &plugins).await;
    let grant = grant_of(&reply);
    let holders = grant["records"][0]["holders"].as_object().unwrap();
    assert_eq!(
        holders.keys().map(String::as_str).collect::<Vec<_>>(),
        [ADA]
    );
    let containers = signed(grant, &[ADA, GRACE]);
    let answer = status(&reply, &[ADA, GRACE], &containers);

    set_time(&rig.state, REMOVED_AT);
    let after = check(&rig, &plugins).await;
    assert!(grant_of(&after)["records"][0]["holders"][GRACE].is_object());

    set_time(&rig.state, REMOVED_AT - 1);
    activate(&rig, "partly-shared", &plugins, &answer).await;
    for package in [ALPHA, BETA] {
        assert!(rig.is_shared(ADA, package));
        assert!(rig.may_use(GRACE, package) && !rig.is_shared(GRACE, package));
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn one_question_without_a_signable_pick_keeps_the_whole_install_card_here() {
    let rig = rig("shared-question-removed-ahead");
    rig.for_samples();
    let (alpha, beta) = (plugin(ALPHA, "1.0.0"), plugin(BETA, "1.0.0"));
    let mut params = sharing_request(&[&alpha, &beta]);
    params["accepts"]
        .as_array_mut()
        .unwrap()
        .retain(|accept| accept != "picks.packages");
    remove_beta_ahead(&rig, &[ADA, GRACE]);
    let local = check_as(&rig, &[&alpha, &beta], &params).await;
    assert_eq!(sections(&local).len(), 2);
    assert!(sections(&local)
        .iter()
        .all(|section| section.get("grant").is_none()));

    set_time(&rig.state, REMOVED_AT);
    let shared = check_as(&rig, &[&alpha, &beta], &params).await;
    assert_eq!(sections(&shared).len(), 2);
    assert!(sections(&shared)
        .iter()
        .all(|section| section["grant"].is_object()));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_unknown_signer_gives_a_fonso_nothing_until_the_key_is_there() {
    let rig = rig("shared-stranger");
    let alpha = plugin(ALPHA, "1.0.0");
    let reply = check(&rig, &[&alpha]).await;
    let containers = signed_with(grant_of(&reply), &[ADA], &stranger());
    let status = status(&reply, &[ADA, GRACE], &containers);
    activate(&rig, "one", &[&alpha], &status).await;
    assert!(!rig.may_use(ADA, ALPHA), "not even here");
    assert!(rig.may_use(GRACE, ALPHA));
    rig.meet_the_stranger();
    assert!(rig.is_shared(ADA, ALPHA));
}

/// Where the person's check is needed, a tapped permission isn't turned into one for this
/// computer alone either.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_tap_on_an_install_card_counts_where_the_setting_takes_it() {
    for (card_check, counts) in [("tap", true), ("tap_and_check", false)] {
        let rig = rig("shared-tapped");
        rig.know_second_key();
        rig.approvals.now().card_check = Some(json!({"card_check": card_check}));
        let alpha = plugin(ALPHA, "1.0.0");
        let reply = check(&rig, &[&alpha]).await;
        let containers = signed_with(grant_of(&reply), &[ADA], &phone_after_a_tap());
        let status = status(&reply, &[ADA, GRACE], &containers);
        activate(&rig, "one", &[&alpha], &status).await;
        assert_eq!(rig.is_shared(ADA, ALPHA), counts, "{card_check}");
        assert_eq!(rig.may_use(ADA, ALPHA), counts, "{card_check}");
        assert!(rig.may_use(GRACE, ALPHA));
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_worthless_signature_neither_counts_nor_stops_the_installation() {
    let rig = rig("shared-worthless");
    let [alpha, beta] = [plugin(ALPHA, "1.0.0"), plugin(BETA, "1.0.0")];
    let about_beta = check(&rig, &[&beta]).await;
    let about_beta = signed(grant_of(&about_beta), &[ADA]).remove(0);
    let reply = check(&rig, &[&alpha]).await;
    let own = grant_of(&reply);
    let mut damaged: Value = serde_json::from_slice(&signed(own, &[ADA])[0]).unwrap();
    damaged["signature"] = json!(URL_SAFE_NO_PAD.encode([7; 70]));
    let damaged = serde_json::to_vec(&damaged).unwrap();
    let mut other_group = own.clone();
    other_group["fleet_id"] = json!("fleet-other");
    let other_group = signed(&other_group, &[ADA]).remove(0);

    let mut status = status(
        &reply,
        &[GRACE],
        &[about_beta.clone(), damaged, other_group, about_beta],
    );
    let containers = status["grant_containers"].as_array_mut().unwrap();
    containers[3]["section"] = json!("alfonsos-2");
    containers.push(json!({"section": "alfonsos", "container_b64url": "?"}));
    containers.push(json!(null));
    activate(&rig, "one", &[&alpha], &status).await;
    assert!(rig.may_use(GRACE, ALPHA));
    assert!(!rig.may_use(ADA, ALPHA));
    assert_eq!(rig.records_held(), 0);
}

/// The person was quicker on another computer: the removal is here before the installation.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_permission_that_was_taken_away_before_the_installation_stays_away() {
    let rig = rig("shared-removed-first");
    let alpha = plugin(ALPHA, "1.0.0");
    let reply = check(&rig, &[&alpha]).await;
    let containers = signed(grant_of(&reply), &[ADA]);
    let grant = &grant_of(&reply)["records"][0]["grant_id"];
    let removal = removal_of(90, &[grant.as_str().unwrap().to_owned()], now_ms() as u64);
    rig.deliver(&removal);
    let status = status(&reply, &[ADA], &containers);
    activate(&rig, "one", &[&alpha], &status).await;
    assert!(!rig.may_use(ADA, ALPHA));
}

/// A plugin comes to the second computer. Whoever may use this version already is ticked in
/// advance, and a Fonso left unticked loses it here only, not on the other computers.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_fonso_left_unticked_loses_a_shared_plugin_on_this_computer_only() {
    let rig = rig("shared-unticked");
    let alpha = plugin(ALPHA, "1.0.0");
    let beta = plugin(BETA, "1.0.0");
    sign_elsewhere(&rig, &alpha, &[ADA, GRACE]).await;

    // Not for a version that can do something else, and beside another plugin on its own.
    let other = check(&rig, &[&plugin(ALPHA, "2.0.0")]).await;
    assert_eq!(sections(&other)[0].get("preselected"), None);
    let both = check(&rig, &[&alpha, &beta]).await;
    assert_eq!(named(&both), [[(ALPHA, "1.0.0")], [(BETA, "1.0.0")]]);
    assert_eq!(sections(&both)[0]["preselected"], json!([ADA, GRACE]));
    assert_eq!(sections(&both)[1].get("preselected"), None);

    let reply = check(&rig, &[&alpha]).await;
    assert_eq!(sections(&reply)[0]["preselected"], json!([ADA, GRACE]));
    activate(&rig, "one", &[&alpha], &status(&reply, &[ADA], &[])).await;
    assert!(rig.is_shared(ADA, ALPHA));
    assert!(!rig.may_use(GRACE, ALPHA));
    assert_eq!(rig.removals(), [json!([HERE])]);
    call_step(&rig.state);
    assert!(!rig.may_use(GRACE, ALPHA));
}

/// The other computer was updated first, and the person allowed the new version there.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_update_that_ends_access_asks_about_a_shared_permission_for_it_too() {
    let rig = rig("shared-update");
    let [first, second] = [plugin(ALPHA, "1.0.0"), plugin(ALPHA, "2.0.0")];
    let reply = check(&rig, &[&first]).await;
    activate(&rig, "one", &[&first], &status(&reply, &[ADA], &[])).await;
    sign_elsewhere(&rig, &second, &[GRACE]).await;
    assert!(!rig.may_use(GRACE, ALPHA));

    let reply = check(&rig, &[&second]).await;
    assert_eq!(sections(&reply)[0]["preselected"], json!([ADA, GRACE]));
    let containers = signed(grant_of(&reply), &[ADA]);
    let status = status(&reply, &[ADA], &containers);
    activate(&rig, "two", &[&second], &status).await;
    assert!(rig.is_shared(ADA, ALPHA));
    assert!(!rig.may_use(GRACE, ALPHA));
    assert_eq!(rig.removals(), [json!([HERE])]);
}

/// The card was open for a while, and meanwhile the person said yes somewhere else.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_later_permission_outlives_an_older_question() {
    let rig = rig("shared-later");
    let alpha = plugin(ALPHA, "1.0.0");
    let reply = check(&rig, &[&alpha]).await;
    tokio::time::sleep(Duration::from_millis(5)).await;
    let mut grant = grant_of(&reply).clone();
    let now = now_ms();
    grant["issued_at_ms"] = json!(now);
    grant["deliver_until_ms"] = json!(now + 1_000_000);
    rig.deliver(&signed(&grant, &[GRACE])[0]);
    activate(&rig, "one", &[&alpha], &status(&reply, &[ADA], &[])).await;
    assert!(rig.is_shared(GRACE, ALPHA));
    assert!(rig.removals().is_empty());
}

/// Catches a Fonso that keeps a plugin although the person left it unticked, because its
/// permission is dated a little ahead of this computer's clock.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_permission_from_the_future_doesnt_outlive_the_question() {
    let rig = rig("shared-ahead");
    let alpha = plugin(ALPHA, "1.0.0");
    let reply = check(&rig, &[&alpha]).await;
    let mut grant = grant_of(&reply).clone();
    let ahead = now_ms() + 240_000;
    grant["issued_at_ms"] = json!(ahead);
    grant["deliver_until_ms"] = json!(ahead + 1_000_000);
    rig.deliver(&signed(&grant, &[GRACE])[0]);
    activate(&rig, "one", &[&alpha], &status(&reply, &[ADA], &[])).await;
    assert!(!rig.may_use(GRACE, ALPHA));
    assert_eq!(rig.removals(), [json!([HERE])]);
}

/// The replies for the apps and for Agents and Projects. See the README beside them.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn shared_install_samples_are_recorded() {
    let rig = rig("shared-install-samples");
    rig.for_samples();
    let [alpha, beta] = [plugin(ALPHA, "1.0.0"), plugin(BETA, "1.0.0")];
    let checked = |plugins: &[&Signed], reply: &Value| json!({"request": {"method": CHECK, "params": sharing_request(plugins)}, "reply": reply});
    let one = check(&rig, &[&alpha]).await;
    let two = check(&rig, &[&alpha, &beta]).await;
    let mut samples = vec![
        ("check-one-plugin.json", checked(&[&alpha], &one)),
        ("check-two-plugins.json", checked(&[&alpha, &beta], &two)),
    ];

    let containers = signed(grant_of(&two), &[ADA]);
    let mut status = status(&two, &[ADA], &containers);
    status["card_id"] = json!("card-two");
    activate(&rig, "two", &[&alpha, &beta], &status).await;
    let record = serde_json::from_slice::<Value>(&containers[0]).unwrap()["record"].clone();
    assert!(Record::decode(&serde_json::to_vec(&record).unwrap()).is_ok());
    let access: Vec<_> = [ADA, GRACE]
        .iter()
        .flat_map(|agent| {
            [ALPHA, BETA].map(|package| {
                json!({"agent_id": agent, "package": package,
                       "state": if rig.may_use(agent, package) { "granted" } else { "none" },
                       "shared": rig.is_shared(agent, package)})
            })
        })
        .collect();
    samples.push((
        "install-answer.json",
        json!({
            "card_status": {"request": {"method": picks::CARD_STATUS,
                                        "params": {"card_id": "card-two"}},
                            "reply": {"result": status}},
            "signed_record": record,
            "access_after_the_installation": access,
        }),
    ));
    crate::test_fixtures::check_captured_samples(
        FIXTURES,
        "PLEXUS_REGENERATE_SHARED_PERMISSIONS_WRITING",
        samples,
    );
}
