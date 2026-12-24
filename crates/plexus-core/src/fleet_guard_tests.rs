use super::*;
use crate::manifest::ingest_value;
use crate::storage::fleet_guard::samples::{
    may_use, may_use_unasked, Book, GrantSpec, FLEET, HERE,
};
use cortexkit_fleet_guard::cingulate_grant::{Resource, ResourceKind, RowInput};
use cortexkit_fleet_guard::cortexkit_fleet_records::KeyBook;
use cortexkit_fleet_guard::{Env, Guard, State};
use serde_json::json;

const PACKAGE: &str = "@example/plugin-notes";
const NOW: u64 = 1_800_000_000_000;

fn manifest(tools: Value) -> AppManifest {
    ingest_value(json!({
        "schema_version": 1, "key": "example__notes", "name": "Notes", "description": "Notes",
        "reuse_path": "mcp_direct", "reuse_rationale": "fixture", "tier": "S2",
        "transport": {"kind": "mcp_remote", "url": "https://notes.example.com/mcp"},
        "auth": {"mode": "oauth", "oauth": {"profile_id": "mcp"}},
        "credential_bindings": [{"ref_role": "access_token", "placement": "header",
            "key": "Authorization", "prefix": "Bearer ", "required": true}],
        "resource_filters": {"required": [], "optional": [], "write_enabling": []},
        "tools": "from_server", "actions_baseline": tools,
        "defaults": {"ask_first_risk": ["write", "destructive"]}, "availability": "ga",
    }))
    .unwrap()
    .manifest
}

fn unasked_tools() -> Value {
    json!([
        {"name": "update_draft", "risk": "write", "ask_first": false},
        {"name": "create_draft", "risk": "write", "ask_first": false},
        {"name": "send", "risk": "write", "ask_first": true},
    ])
}

fn digest(manifest: &AppManifest) -> String {
    reach_digest(manifest, None, &BTreeSet::new()).unwrap()
}

/// The guard's answer about a grant with these rows, as `state` or `state: reason`.
fn answer(rules: PluginRules, spec: &GrantSpec) -> String {
    let book = Book::new();
    let env = Env::new(Some(FLEET), HERE, Some(&book as &dyn KeyBook), NOW);
    let step = Guard::new(rules)
        .record_deliver(&State::default(), &spec.sign(), &env)
        .unwrap();
    in_words(&step.answers[0])
}

/// What a later version answers that knows every kind of row, after this one had the grant.
fn answer_after_update(rules: PluginRules, spec: &GrantSpec) -> String {
    let book = Book::new();
    let env = Env::new(Some(FLEET), HERE, Some(&book as &dyn KeyBook), NOW);
    let old = Guard::new(rules)
        .record_deliver(&State::default(), &spec.sign(), &env)
        .unwrap();
    let step = Guard::new(AnyRow).recheck(&old.state.unwrap(), &env);
    in_words(&step.answers[0])
}

fn in_words(answer: &cortexkit_fleet_guard::Answer) -> String {
    let state = serde_json::to_value(answer.state).unwrap();
    match &answer.reason {
        Some(reason) => format!("{}: {reason}", state.as_str().unwrap()),
        None => state.as_str().unwrap().to_owned(),
    }
}

fn installed(manifest: &AppManifest) -> PluginRules {
    let plugin = InstalledPlugin::new(manifest, BTreeSet::from([digest(manifest)]));
    PluginRules::new(BTreeMap::from([(PACKAGE.to_owned(), plugin)]))
}

fn grant(rows: Vec<RowInput>) -> GrantSpec {
    GrantSpec::new(1, rows, NOW - 1_000)
}

#[test]
fn a_permission_has_to_describe_the_installed_plugin_in_plexus_words() {
    let plain = manifest(json!([]));
    let own = digest(&plain);
    let row = || may_use("agent_a", PACKAGE, &own);
    let ask = |rows| answer(installed(&plain), &grant(rows));

    assert_eq!(
        ask(vec![row(), may_use("agent_b", PACKAGE, &own)]),
        "applied"
    );
    assert_eq!(
        answer(PluginRules::new(BTreeMap::new()), &grant(vec![row()])),
        "refused: plugin_not_installed"
    );
    assert_eq!(
        ask(vec![may_use("agent_a", PACKAGE, &"0".repeat(64))]),
        "refused: definition_unknown"
    );
    let mut only_read = row();
    only_read.actions.truncate(1);
    assert_eq!(ask(vec![only_read]), "refused: definition_unknown");

    let mut other_words = row();
    other_words.actions[0].label = "Read everything".into();
    assert_eq!(ask(vec![other_words]), "refused: display_mismatch");
    let mut other_effect = row();
    other_effect.actions[1].effect = Effect::Read;
    assert_eq!(ask(vec![other_effect]), "refused: display_mismatch");

    let mut new_action = row();
    new_action.actions[0].id = "plugin.dance".into();
    let mut resource = row();
    resource.resource = Some(Resource {
        kind: ResourceKind::Host,
        key: "example.com".into(),
        label: "example.com".into(),
    });
    let mut project = row();
    project.holder = Holder::Project {
        project_root: "/work/example".into(),
    };
    for rows in [vec![new_action], vec![resource], vec![project]] {
        assert_eq!(ask(rows.clone()), "refused: row_unsupported");
        assert_eq!(
            answer_after_update(installed(&plain), &grant(rows)),
            "applied"
        );
    }
    // A row about another plugin that isn't here waits, unless it can never count.
    let other = || may_use("agent_a", "@example/plugin-other", &own);
    assert_eq!(ask(vec![row(), other()]), "applied");
    assert_eq!(ask(vec![other()]), "refused: plugin_not_installed");
    let mut never = other();
    never.actions[0].label = "Read everything".into();
    assert_eq!(ask(vec![row(), never]), "refused: display_mismatch");
    let mut ending = grant(vec![row()]);
    ending.expires_at_ms = Some(NOW as i64 + 1);
    assert_eq!(
        answer(installed(&plain), &ending),
        "refused: row_unsupported"
    );
    assert_eq!(answer_after_update(installed(&plain), &ending), "applied");
}

#[test]
fn an_added_server_is_never_the_plugin_that_was_signed() {
    let manifest = manifest(json!([]));
    let own = digest(&manifest);
    let plugin = InstalledPlugin::new(&manifest, BTreeSet::from([own.clone()]));
    let rules = PluginRules::new(BTreeMap::from([("@local/notes".to_owned(), plugin)]));
    let spec = grant(vec![may_use("agent_a", "@local/notes", &own)]);
    assert_eq!(answer(rules, &spec), "refused: plugin_not_installed");
}

#[test]
fn tools_that_change_things_unasked_have_to_be_named_as_the_package_has_them() {
    let manifest = manifest(unasked_tools());
    let own = digest(&manifest);
    let ask = |label: &str| {
        let row = may_use_unasked("agent_a", PACKAGE, &own, label);
        answer(installed(&manifest), &grant(vec![row]))
    };
    assert_eq!(
        ask("Use create_draft and update_draft without asking you"),
        "applied"
    );
    // Words Plexus can have written for another version of the package.
    assert_eq!(
        ask("Use create_draft without asking you"),
        "refused: definition_unknown"
    );
    assert_eq!(
        ask("Use a, b and c without asking you"),
        "refused: definition_unknown"
    );
    for label in [
        "Use update_draft and create_draft without asking you",
        "Use every tool without asking you",
        "Use  without asking you",
        "Create drafts",
    ] {
        assert_eq!(ask(label), "refused: display_mismatch", "{label}");
    }
    // The person has to have seen that some tools don't ask.
    assert_eq!(
        answer(
            installed(&manifest),
            &grant(vec![may_use("agent_a", PACKAGE, &own)])
        ),
        "refused: definition_unknown"
    );
}

#[test]
fn the_digest_follows_what_a_plugin_can_do_and_not_its_words() {
    let base = manifest(unasked_tools());
    let own = digest(&base);
    let mut reworded = base.clone();
    reworded.name = "Notes 2".into();
    reworded.description = "Better notes".into();
    reworded.actions_baseline.reverse();
    assert_eq!(digest(&reworded), own);

    let mut address = base.clone();
    address.transport.url = "https://other.example.com/mcp".into();
    let mut sign_in = base.clone();
    sign_in.auth.oauth.as_mut().unwrap().profile_id = "example".into();
    let mut tool = base.clone();
    tool.actions_baseline[2].ask_first = Some(false);
    let mut fixed = base.clone();
    fixed.actions_baseline[2].args_fixed =
        Some(BTreeMap::from([("folder".to_owned(), json!("example"))]));
    for other in [address, sign_in, tool, fixed] {
        assert_ne!(digest(&other), own);
    }
    assert_ne!(
        reach_digest(&base, Some("example"), &BTreeSet::new()).unwrap(),
        own
    );
    assert_ne!(
        reach_digest(&base, None, &BTreeSet::from(["notes.read".to_owned()])).unwrap(),
        own
    );
    let mut listed = base;
    listed.tools = None;
    assert_eq!(reach_digest(&listed, None, &BTreeSet::new()), None);
}
