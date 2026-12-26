use serde_json::json;

use super::*;
use crate::web_search::routing::{routing_provider, DiscoveryFailure};

fn running() -> Value {
    json!({
        "module_id": "striatum", "roles": [], "control_ops": [],
        "state": "running", "nonce_verified": true,
        "incarnation": "incumbent", "origin": "other",
        "capabilities": {"provides": ["routing/v1"]}
    })
}

fn draining(state: &str) -> Value {
    json!({
        "module_id": "striatum", "roles": [], "control_ops": [],
        "state": state, "ready": false,
        "capabilities": {"provides": ["routing/v1"]}
    })
}

fn observe(marks: &mut CatalogMarks, mut entries: Vec<Value>) -> Value {
    marks.apply(&mut entries);
    Value::Array(entries)
}

#[test]
fn restarting_routing_keeps_last_running_verification() {
    let mut marks = CatalogMarks::default();
    let selected = Ok("striatum".to_owned());
    assert_eq!(
        routing_provider(&observe(&mut marks, vec![running()])),
        selected
    );
    for state in ["restarting", "starting", "restarting"] {
        let projected = observe(&mut marks, vec![draining(state)]);
        assert_eq!(routing_provider(&projected), selected, "{state}");
        assert_eq!(projected[0]["nonce_verified"], true);
        assert_eq!(projected[0]["ready"], false);
    }
}

#[test]
fn a_module_first_seen_draining_is_present_but_not_verified() {
    let mut marks = CatalogMarks::default();
    for state in ["restarting", "starting"] {
        let entry = draining(state);
        let projected = observe(&mut marks, vec![entry.clone()]);
        assert_eq!(projected, json!([entry]), "{state} must remain present");
        assert_eq!(routing_provider(&projected), Err(DiscoveryFailure::None));

        // A transitional entry cannot supply its own verification marks.
        let mut claimed = entry;
        claimed["nonce_verified"] = json!(true);
        let projected = observe(&mut marks, vec![claimed]);
        assert!(projected[0].get("nonce_verified").is_none());
        assert_eq!(routing_provider(&projected), Err(DiscoveryFailure::None));
    }
}

#[test]
fn terminal_states_and_disappearance_clear_all_kept_marks() {
    for state in ["stopped", "failed", "disabled", "hibernating", "omitted"] {
        let mut marks = CatalogMarks::default();
        observe(&mut marks, vec![running()]);
        let restart = draining("restarting");
        let before = observe(&mut marks, vec![restart.clone()]);
        assert_eq!(routing_provider(&before), Ok("striatum".into()));

        let absent = if state == "omitted" {
            vec![]
        } else {
            let mut terminal = running();
            terminal["state"] = json!(state);
            vec![terminal]
        };
        assert_eq!(observe(&mut marks, absent), json!([]), "{state}");
        let after = observe(&mut marks, vec![restart.clone()]);
        assert_eq!(after, json!([restart]), "marks survived {state}");
        assert_eq!(routing_provider(&after), Err(DiscoveryFailure::None));
    }
}

#[test]
fn a_new_running_incarnation_cannot_inherit_old_marks() {
    let mut marks = CatalogMarks::default();
    observe(&mut marks, vec![running()]);
    let restart = draining("restarting");
    let before = observe(&mut marks, vec![restart.clone()]);
    assert_eq!(before[0]["incarnation"], "incumbent");
    assert_eq!(routing_provider(&before), Ok("striatum".into()));

    let mut replacement = draining("running");
    replacement["incarnation"] = json!("replacement");
    replacement["origin"] = json!("builtin");
    let current = observe(&mut marks, vec![replacement.clone()]);
    assert_eq!(current, json!([replacement]));
    let after = observe(&mut marks, vec![restart]);
    assert_eq!(after[0]["incarnation"], "replacement");
    assert_eq!(after[0]["origin"], "builtin");
    assert!(after[0].get("nonce_verified").is_none());
    assert_eq!(routing_provider(&after), Err(DiscoveryFailure::None));
}

#[test]
fn subc_catalog_samples_keep_the_incumbent_present_through_both_drain_phases() {
    macro_rules! list_reply {
        ($phase:literal) => {
            include_str!(concat!(
                "../../../plexus-module/tests/fixtures/catalog-state-v1/catalog-list.",
                $phase,
                ".reply.json"
            ))
        };
    }
    let mut marks = CatalogMarks::default();
    let mut running = None;
    for (sample, state, ready, version) in [
        (list_reply!("running"), "running", true, "0.1.0"),
        (list_reply!("accepting"), "restarting", false, "0.1.0"),
        (list_reply!("warming"), "restarting", false, "0.1.0"),
        (list_reply!("replaced"), "running", true, "0.1.1"),
    ] {
        let body: Value = serde_json::from_str(sample).unwrap();
        let entries = body["modules"].as_array().unwrap().clone();
        let raw_entry = entries[0].clone();
        let modules = observe(&mut marks, entries);
        assert_eq!(modules.as_array().unwrap().len(), 1, "{state}");
        let entry = &modules[0];
        assert_eq!(entry["module_id"], "sample-reader");
        assert_eq!(entry["state"], state);
        assert_eq!(entry["ready"], ready);
        assert_eq!(entry["module_version"], version);
        assert!(entry.get("nonce_verified").is_none());
        if state == "running" {
            assert_eq!(entry, &raw_entry);
            running = Some(raw_entry);
        } else {
            let running = running.as_ref().unwrap();
            for key in [
                "first_party",
                "origin",
                "incarnation",
                "requested_declarations_digest",
                "approved_declarations_digest",
            ] {
                assert!(raw_entry.get(key).is_none(), "recording contains {key}");
                assert_eq!(entry.get(key), Some(&running[key]), "{key}");
            }
        }
    }
}

#[test]
fn observations_are_shared_per_connection_file_and_module_id() {
    let scratch = crate::test_scratch::Scratch::directory("catalog-discovery");
    let daemon = scratch.path().join("connection.json");
    let other_daemon = scratch.path().join("other.json");
    project_for_discovery(&daemon, &mut vec![running()]);

    let entry = draining("restarting");
    let mut peer = entry.clone();
    peer["module_id"] = json!("peer");
    let mut same_catalog = vec![entry.clone(), peer.clone()];
    project_for_discovery(&daemon, &mut same_catalog);
    assert_eq!(same_catalog[0]["nonce_verified"], true);
    assert_eq!(same_catalog[1], peer);

    let mut other_catalog = vec![entry.clone()];
    project_for_discovery(&other_daemon, &mut other_catalog);
    assert_eq!(other_catalog, vec![entry]);
}

#[test]
fn an_answer_about_one_module_leaves_what_is_known_of_the_others() {
    let approvals = |state: &str| {
        let mut entry = running();
        entry["module_id"] = json!("cingulate");
        entry["state"] = json!(state);
        entry
    };
    let mut marks = CatalogMarks::default();
    observe(&mut marks, vec![running(), approvals("running")]);

    // An entry nobody asked about counts for nothing.
    let mut answer = vec![approvals("running"), draining("stopped")];
    marks.apply_one("cingulate", &mut answer);
    assert_eq!(answer, vec![approvals("running")]);
    let mut none = vec![];
    marks.apply_one("cingulate", &mut none);

    // The answer said that Approvals is gone, so it has to be verified again.
    let after = observe(
        &mut marks,
        vec![draining("restarting"), approvals("restarting")],
    );
    assert_eq!(routing_provider(&after), Ok("striatum".into()));
    assert!(after[1].get("nonce_verified").is_none());
}

#[test]
fn an_answer_about_a_restarting_module_keeps_its_own_marks() {
    let mut marks = CatalogMarks::default();
    observe(&mut marks, vec![running()]);
    for _ in 0..2 {
        let mut answer = vec![draining("restarting")];
        marks.apply_one("striatum", &mut answer);
        assert_eq!(answer[0]["nonce_verified"], true);
    }
}
