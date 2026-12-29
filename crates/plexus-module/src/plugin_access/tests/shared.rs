//! The switch on a plugin's page, when the person signs for all of their computers.

use super::*;
use crate::fleet_guard::tests::{
    call_step, cancel_row, install as install_notes, install_version, plugin_at, samples::*,
    set_time, signed, SharingRig, PACKAGE as NOTES, REMOVED_AT,
};
use plexus_core::storage::history_reports::ReportKind;

const ADA: &str = A;
const GRACE: &str = B;

struct Page {
    rig: SharingRig,
    routes: Arc<RouteBindings>,
}

impl Page {
    async fn new(label: &str) -> Self {
        let fonsos = json!({"agents": [
            {"agentId": ADA, "displayName": "Ada"},
            {"agentId": GRACE, "displayName": "Grace"},
        ]});
        let rig = SharingRig::writing(label, fonsos);
        install_notes(rig.state.store());
        let routes = bind(&rig.state, Principal::Direct, CallMode::Classic, None).await;
        Self { rig, routes }
    }

    /// Calls an operation. A question to the person would fail the test.
    async fn call(&self, body: &Value) -> Value {
        Call::start(&self.rig.state, &self.routes, body.clone())
            .reply()
            .await
    }

    async fn prepare(&self, agent: &str) -> Value {
        self.call(&prepare_request(agent)).await
    }

    async fn sign(&self, agent: &str) -> Vec<u8> {
        sign_prepared(&self.prepare(agent).await, &phone())
    }

    async fn grant(&self, agent: &str, container: &[u8]) -> Value {
        self.call(&grant_request(agent, container)).await
    }
}

fn prepare_request(agent: &str) -> Value {
    request_for(PREPARE, agent, NOTES)
}

fn grant_request(agent: &str, container: &[u8]) -> Value {
    let mut request = request_for(GRANT, agent, NOTES);
    request["params"]["container_b64url"] = json!(URL_SAFE_NO_PAD.encode(container));
    request
}

fn record_of(prepared: &Value, member: &str) -> Vec<u8> {
    let text = prepared["result"]["records"][0][member].as_str();
    let text = text.unwrap_or_else(|| panic!("nothing was prepared: {prepared}"));
    URL_SAFE_NO_PAD.decode(text).unwrap()
}

fn sign_prepared(prepared: &Value, key: &p256::ecdsa::SigningKey) -> Vec<u8> {
    let record = record_of(prepared, "record_b64url");
    sign_drawn(&record, &record_of(prepared, "payload_b64url"), key)
}

/// An offer that says what was prepared, to change it before it's signed.
fn as_offer(prepared: &Value, agent: &str) -> Value {
    let json = |member| serde_json::from_slice::<Value>(&record_of(prepared, member)).unwrap();
    let (record, payload) = (json("record_b64url"), json("payload_b64url"));
    let row = &payload["rows"][0];
    json!({
        "issuer": "plexus", "fleet_id": record["fleet_id"], "computers": record["computers"],
        "issued_at_ms": record["issued_at_ms"], "deliver_until_ms": record["deliver_until_ms"],
        "expires_at_ms": null,
        "access": [{"subject": row["subject"], "actions": row["actions"]}],
        "records": [{"grant_id": record["id"], "holders": {(agent): {"holder": row["holder"]}}}],
    })
}

fn granted() -> Value {
    json!({"result": {"state": "granted"}})
}

fn only_here() -> Value {
    json!({"result": {"records": [], "reason": "this_computer_only"}})
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn what_ships_prepares_nothing_and_takes_no_signature() {
    let rig = SharingRig::new("switch-off", json!({"agents": []}));
    install_notes(rig.state.store());
    let routes = bind(&rig.state, Principal::Direct, CallMode::Classic, None).await;
    let page = Page { rig, routes };
    assert_eq!(page.prepare(ADA).await, only_here());
    assert_eq!(
        page.grant(ADA, b"{}").await,
        invalid("container_b64url", "unknown_field")
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_signed_permission_counts_without_a_second_question() {
    let page = Page::new("switch-signed").await;
    let prepared = page.prepare(ADA).await;
    let result = &prepared["result"];
    let line = "Ada may read, and change things after asking you, with Notes (@example).";
    assert_eq!(result["records"][0]["lines"], json!([line]));
    assert_eq!(result["records"][0]["signing"], "check");
    assert_eq!(result["names"], json!({(ADA): "Ada"}));
    assert_eq!(
        result["subject_names"],
        json!({(NOTES): "Notes (@example)"})
    );
    // Connected Devices didn't name the computers. They are still all there.
    assert_eq!(result["computers"].as_object().unwrap().len(), 2);
    assert_eq!(
        result["computers"][ELSEWHERE],
        json!({"name_source": "unknown"})
    );
    assert_eq!(result["publish_accepts"], json!(["subject_names"]));
    page.rig.approvals.now().takes_names = false;
    let older = page.prepare(ADA).await;
    assert_eq!(older["result"].get("publish_accepts"), None);
    assert_eq!(page.rig.records_held(), 0, "preparing stores nothing");
    assert!(!page.rig.may_use(ADA, NOTES));

    let container = sign_prepared(&prepared, &phone());
    assert_eq!(page.grant(ADA, &container).await, granted());
    assert_eq!(page.grant(ADA, &container).await, granted());
    assert_eq!(page.rig.records_held(), 1);
    let list = list(&page.rig.state, &page.routes, ADA).await;
    assert_eq!(list["result"]["plugins"][0]["shared"], true);
    let store = page.rig.state.store();
    let given = store.first_history_report(ReportKind::Given, plexus_core::storage::now_ms());
    assert!(
        given.unwrap().is_none(),
        "Approvals publishes the record and writes it down"
    );

    // It's taken away by a person, so sending it again can't bring it back.
    store
        .revoke_catalog_plugin_access(ADA, NOTES, "direct")
        .unwrap();
    let reply = page.grant(ADA, &container).await;
    assert_eq!(reply["error"]["code"], "grant_changed", "{reply}");
    call_step(&page.rig.state);
    assert!(!page.rig.may_use(ADA, NOTES));
}

/// A phone turns a plugin off on all computers with what its row names. Without the record in
/// this list it could only do that from the Permissions page.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_list_names_the_signed_record_as_the_permissions_page_does() {
    let page = Page::new("switch-record").await;
    let state = &page.rig.state;
    let install = state.store().catalog_plugin_installs().unwrap().remove(0);
    state
        .store()
        .grant_catalog_plugin_access(GRACE, NOTES, &install.manifest_sha256, "request")
        .unwrap();
    let prepared = page.prepare(ADA).await;
    let container = sign_prepared(&prepared, &phone());
    assert_eq!(page.grant(ADA, &container).await, granted());

    let approvals = bind(state, reserved("cingulate"), CallMode::Classic, None).await;
    for (agent, signed) in [(ADA, true), (GRACE, false)] {
        let listed = list(state, &page.routes, agent).await["result"]["plugins"][0].take();
        assert_eq!(listed["state"], "granted", "{agent}");
        let permissions = plugin_permission_rows(state, &approvals, agent).await;
        assert_eq!(permissions.len(), 1, "{agent}");
        assert_eq!(listed["permission_id"], permissions[0]["id"], "{agent}");
        assert_eq!(listed.get("fleet"), permissions[0].get("fleet"), "{agent}");
        assert_eq!(listed.get("fleet").is_some(), signed, "{listed}");
        if signed {
            let record: Value =
                serde_json::from_slice(&record_of(&prepared, "record_b64url")).unwrap();
            assert_eq!(listed["fleet"]["grant_id"], record["id"]);
            assert_eq!(listed["fleet"]["row_key"], json!(row_key(ADA, NOTES)));
        }
    }

    state
        .store()
        .revoke_catalog_plugin_access(ADA, NOTES, "direct")
        .unwrap();
    let listed = list(state, &page.routes, ADA).await["result"]["plugins"][0].take();
    assert_eq!(listed["state"], "none");
    assert!(listed.get("fleet").is_none(), "{listed}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_permission_for_the_version_before_an_update_is_refused_and_not_kept() {
    let page = Page::new("switch-updated").await;
    let container = page.sign(ADA).await;
    install_version(
        page.rig.state.store(),
        plugin_at("2.0.0", "https://other.example.com/mcp"),
    );
    let reply = page.grant(ADA, &container).await;
    assert_eq!(reply["error"]["code"], "grant_changed", "{reply}");
    assert_eq!(page.rig.records_held(), 0);
    let container = page.sign(ADA).await;
    assert_eq!(page.grant(ADA, &container).await, granted());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn removal_history_switch_route_checks_signed_access_without_a_local_grant() {
    for paused in [true, false] {
        let page = Page::new("switch-only-signed-access").await;
        let state = &page.rig.state;
        let store = state.store();
        let signed = page.sign(ADA).await;
        if paused {
            page.rig.deliver(&signed);
            assert!(page.rig.may_use(ADA, NOTES));
            page.rig.pause_after_restore();
        } else {
            install_version(store, plugin_at("2.0.0", "https://other.example.com/mcp"));
            page.rig.deliver(&signed);
        }
        assert_eq!(page.rig.records_held(), 1);
        assert!(!page.rig.may_use(ADA, NOTES));
        assert!(!store
            .list_all_grants("direct")
            .unwrap()
            .iter()
            .any(|grant| {
                grant.agent_id.as_deref() == Some(ADA) && grant.revoked_at_ms.is_none()
            }));
        let request = request_for(REVOKE, ADA, NOTES);
        let mut call = Call::start(state, &page.routes, request.clone());
        let prompt = recv_within(
            call.replies.recv(),
            crate::bounded::HANG_GUARD,
            "signed-only revocation prompt",
        )
        .await;
        assert_eq!(
            prompt.header.channel, 0,
            "signed-only switch returned without asking"
        );
        assert_eq!(prompt.header.ty, FrameType::Request);
        let check: OperatorConfirmRequest = serde_json::from_slice(&prompt.body).unwrap();
        assert_eq!(check.operation.as_deref(), Some(REVOKE));
        call.answer(prompt, None);
        assert_eq!(call.reply().await, state_reply(PluginAccessState::None));
        assert_eq!(page.rig.removals(), [json!("fleet")]);
        let now = plexus_core::storage::now_ms();
        let report = store
            .first_history_report(ReportKind::Removed, now)
            .unwrap()
            .unwrap();
        let body: Value = serde_json::from_str(&report.body).unwrap();
        assert_eq!(body["pressed"], "plugin_off");
        assert_eq!(body["scope"], "all_computers");
        assert_eq!(body["rows"].as_array().unwrap().len(), 1);
        assert_eq!(body["rows"][0]["holder"]["agent_id"], ADA);
        store
            .finish_history_report(ReportKind::Removed, &report.id)
            .unwrap();
        assert_eq!(
            page.call(&request).await,
            state_reply(PluginAccessState::None)
        );
        assert!(store
            .first_history_report(ReportKind::Removed, now)
            .unwrap()
            .is_none());
    }
}

fn remove_access_ahead(rig: &SharingRig, action_id: Option<&str>) {
    let cancel = cancel_row(&format!("package:{NOTES}"), row_key(ADA, NOTES), action_id);
    rig.deliver(&removal_with(90, vec![cancel], REMOVED_AT));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_ahead_removal_of_one_action_keeps_the_switch_here_until_its_time() {
    let page = Page::new("switch-removal-ahead").await;
    page.rig.for_samples();
    remove_access_ahead(&page.rig, Some("plugin.change"));
    assert_eq!(
        page.prepare(ADA).await,
        json!({"result": {
            "records": [], "reason": "stays_here", "from_ms": REMOVED_AT
        }})
    );
    assert!(page.prepare(GRACE).await["result"]["records"][0].is_object());
    set_time(&page.rig.state, REMOVED_AT);
    assert!(page.prepare(ADA).await["result"]["records"][0].is_object());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_ahead_removal_between_prepare_and_signing_keeps_nothing() {
    let page = Page::new("switch-removal-race").await;
    page.rig.for_samples();
    let prepared = page.prepare(ADA).await;
    remove_access_ahead(&page.rig, None);
    let before = page.rig.records_held();
    let signed = sign_prepared(&prepared, &phone());
    let reply = page.grant(ADA, &signed).await;
    assert_eq!(reply["error"]["code"], "grant_changed", "{reply}");
    assert_eq!(page.rig.records_held(), before);
    assert!(!page.rig.may_use(ADA, NOTES));
    assert_eq!(
        page.prepare(ADA).await,
        json!({"result": {
            "records": [], "reason": "stays_here", "from_ms": REMOVED_AT
        }})
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn only_exactly_this_permission_is_taken() {
    let page = Page::new("switch-exact").await;
    let prepared = page.prepare(ADA).await;
    let offer = as_offer(&prepared, ADA);
    let mut wrong = Vec::new();
    let mut change = |case: &'static str, change: &dyn Fn(&mut Value)| {
        let mut offer = offer.clone();
        change(&mut offer);
        let agents = offer["records"][0]["holders"].as_object().unwrap().clone();
        let agents: Vec<_> = agents.keys().map(String::as_str).collect();
        wrong.push((case, signed(&offer, &agents).remove(0)));
    };
    change("a second Fonso", &|offer| {
        offer["records"][0]["holders"][GRACE] =
            json!({"holder": {"kind": "agent", "agent_id": GRACE}});
    });
    change("a second plugin", &|offer| {
        let mut other = offer["access"][0].clone();
        other["subject"]["id"] = json!("@example/plugin-other");
        offer["access"].as_array_mut().unwrap().push(other);
    });
    change("another plugin", &|offer| {
        offer["access"][0]["subject"]["id"] = json!("@example/plugin-other");
    });
    change("another group", &|offer| {
        offer["fleet_id"] = json!("fleet-other");
    });
    change("without this computer", &|offer| {
        offer["computers"] = json!([ELSEWHERE]);
    });
    change("another issuer", &|offer| {
        offer["issuer"] = json!("claustrum");
    });
    wrong.push(("not a permission", removal(90, &[1], 1)));
    let refused = invalid("container_b64url", "not_this_permission");
    for (case, container) in &wrong {
        assert_eq!(page.grant(ADA, container).await, refused, "{case}");
    }
    let container = sign_prepared(&prepared, &phone());
    assert_eq!(page.grant(GRACE, &container).await, refused);
    assert_eq!(page.rig.records_held(), 0);
    assert_eq!(page.grant(ADA, &container).await, granted());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_unknown_signer_is_asked_to_try_again_and_leaves_nothing() {
    let page = Page::new("switch-stranger").await;
    let container = sign_prepared(&page.prepare(ADA).await, &stranger());
    let reply = page.grant(ADA, &container).await;
    assert_eq!(reply["error"]["code"], "signer_unknown", "{reply}");
    assert_eq!(reply["error"]["retryable"], true);
    assert_eq!(page.rig.records_held(), 0);
    page.rig.meet_the_stranger();
    assert!(!page.rig.may_use(ADA, NOTES), "it wasn't kept");
    assert_eq!(page.grant(ADA, &container).await, granted());
}

/// Records from another group can't be trusted before this computer has heard of all removals.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_computer_that_is_catching_up_asks_for_the_signature_later() {
    let page = Page::new("switch-catching-up").await;
    let mut offer = as_offer(&page.prepare(ADA).await, ADA);
    page.rig
        .key_book(|book| book["fleet_id"] = json!("fleet-other"));
    assert_eq!(page.prepare(ADA).await, only_here());
    offer["fleet_id"] = json!("fleet-other");
    let reply = page.grant(ADA, &signed(&offer, &[ADA])[0]).await;
    assert_eq!(reply["error"]["code"], "resync_pending", "{reply}");
    assert_eq!(reply["error"]["retryable"], true);
    assert_eq!(page.rig.records_held(), 0);
}

/// Access given here becomes shared without changing for the Fonso. The page still has to
/// notice, because turning the plugin off then means all computers.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_overview_digest_moves_when_access_becomes_shared() {
    let page = Page::new("switch-digest").await;
    let state = &page.rig.state;
    let install = state.store().catalog_plugin_installs().unwrap().remove(0);
    state
        .store()
        .grant_catalog_plugin_access(ADA, NOTES, &install.manifest_sha256, "request")
        .unwrap();
    let read = || {
        let request = json!({"method": crate::connections_app::OVERVIEW, "params": {}});
        crate::connections_app::execute(state, &Principal::Direct, request).unwrap()
    };
    let changes = state.store().subscribe_connections_overview();
    let (before, seen) = (read(), changes.borrow().structure);
    assert!(!page.rig.is_shared(ADA, NOTES));
    let container = page.sign(ADA).await;
    assert_eq!(page.grant(ADA, &container).await, granted());
    assert!(page.rig.is_shared(ADA, NOTES));
    let after = read();
    assert_ne!(after["digest"], before["digest"]);
    assert_eq!(after["connections"], before["connections"]);
    assert!(changes.borrow().structure != seen, "the watches wake");
}

/// The replies for the apps. See the README beside them.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn shared_switch_samples_are_recorded() {
    let page = Page::new("switch-samples").await;
    page.rig.for_samples();
    let mut samples = Vec::new();
    let mut record = |name: &'static str, request: Value, reply: &Value| {
        samples.push((name, json!({"request": request, "reply": reply})));
    };
    let prepared = page.prepare(ADA).await;
    record("switch-prepare.json", prepare_request(ADA), &prepared);
    let container = sign_prepared(&prepared, &phone());
    let reply = page.grant(ADA, &container).await;
    record("switch-grant.json", grant_request(ADA, &container), &reply);
    let request = json!({"method": LIST, "params": {"agent_id": ADA}});
    record(
        "access-list.json",
        request.clone(),
        &page.call(&request).await,
    );

    let unknown = sign_prepared(&page.prepare(GRACE).await, &stranger());
    let reply = page.grant(GRACE, &unknown).await;
    record(
        "switch-grant-signer-unknown.json",
        grant_request(GRACE, &unknown),
        &reply,
    );
    let outdated = page.sign(GRACE).await;
    install_version(
        page.rig.state.store(),
        plugin_at("2.0.0", "https://other.example.com/mcp"),
    );
    let reply = page.grant(GRACE, &outdated).await;
    record(
        "switch-grant-changed.json",
        grant_request(GRACE, &outdated),
        &reply,
    );
    remove_access_ahead(&page.rig, Some("plugin.change"));
    record(
        "switch-prepare-stays-here-until.json",
        prepare_request(ADA),
        &page.prepare(ADA).await,
    );
    page.rig.key_book(|book| book["fleet_id"] = Value::Null);
    record(
        "switch-prepare-only-this-computer.json",
        prepare_request(ADA),
        &page.prepare(ADA).await,
    );
    crate::test_fixtures::check_captured_samples(
        "shared-permissions-writing-v1",
        "PLEXUS_REGENERATE_SHARED_PERMISSIONS_WRITING",
        samples,
    );
}
