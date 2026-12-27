//! "Always allow" for several computers: on the pages, and taken away again.

use super::denies::{app, cingulate, listed, mail_rig, permission, BIRCH, CEDAR, CONNECTION, MAIL};
use super::*;

pub(super) const ME: &str = "me@example.com";
/// What the plugin's server says about its tools.
const MARKS: &str = r#"{"destructiveHint":false}"#;

fn hash(value: &Value) -> String {
    plexus_core::jcs::jcs_sha256(value).unwrap()
}

/// The digest that a person signs for a tool, worked out from its published form.
pub(super) fn tool_digest(tool: &str) -> String {
    let marks: Value = serde_json::from_str(MARKS).unwrap();
    let form = json!({
        "version": 1, "server": "https://mail.example.com/mcp", "tool": tool,
        "input_schema": "schema", "marks": hash(&marks),
    });
    hash(&form)["sha256:".len()..].to_owned()
}

pub(super) fn email_digest() -> String {
    let form = json!({"version": 1, "tools": {
        "send_message": {"args_allowed": ["bcc", "body", "cc", "subject", "to"]}}});
    hash(&form)["sha256:".len()..].to_owned()
}

/// Cedar may save notes, and send email to Anna, without asking.
fn saves_notes() -> GrantSpec {
    let row = always_tool(CEDAR, MAIL, "save_note", &tool_digest("save_note"));
    GrantSpec::new(1, vec![row], NOW - 3_000)
}

fn writes_to_anna() -> GrantSpec {
    let anna = "exact:anna@example.com";
    let row = always_email(CEDAR, MAIL, ME, anna, &email_digest());
    GrantSpec::new(2, vec![row], NOW - 2_000)
}

/// What the first tool list of the service leaves behind.
pub(super) fn list_tools(rig: &SharingRig) {
    let marks: Value = serde_json::from_str(MARKS).unwrap();
    rusqlite::Connection::open(&*rig.database)
        .unwrap()
        .execute(
            "UPDATE catalog_actions SET tool_annotations_json=?1, tool_annotations_hash=?2
             WHERE connection_id=?3",
            (MARKS, hash(&marks), CONNECTION),
        )
        .unwrap();
}

fn rig(label: &str) -> SharingRig {
    let rig = mail_rig(label);
    list_tools(&rig);
    rig.deliver(&saves_notes().sign());
    rig.deliver(&writes_to_anna().sign());
    rig
}

pub(super) fn shared_rows(list: &Value) -> Vec<Value> {
    let rows = list["result"]["grants"].as_array().unwrap();
    rows.iter()
        .filter(|row| row.get("fleet").is_some())
        .cloned()
        .collect()
}

/// The removal of a row on all computers, as Approvals sends it over the bus.
pub(super) async fn remove_everywhere(rig: &SharingRig, revoke_id: &str, row: &Value) -> Value {
    let event = json!({
        "revoke_id": revoke_id, "module": "plexus", "grant_id": row["id"],
        "requested_at_ms": NOW, "fleet": {"scope": "all_computers",
            "grant_id": row["fleet"]["grant_id"], "row_key": row["fleet"]["row_key"]},
    });
    let event = serde_json::from_value(event).unwrap();
    let confirmation = crate::bus_revokes::apply_revoke(&rig.state, event)
        .await
        .unwrap();
    serde_json::to_value(confirmation).unwrap()
}

/// Catches a removal that looks as if it worked everywhere and reached this computer only.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_permissions_page_removes_one_here_or_everywhere() {
    let rig = rig("always-remove");
    let rows = shared_rows(&listed(&rig, None).await);
    assert_eq!(rows.len(), 2);
    let approvals = cingulate(&rig).await;
    let request = json!({"method": "permissions.revoke", "params": {"id": rows[0]["id"]}});
    let reply = ask(&rig.state, &approvals, request.clone()).await;
    assert_eq!(reply["result"]["outcome"], "revoked");
    assert_eq!(rig.removals(), [json!([HERE])]);
    let again = ask(&rig.state, &approvals, request).await;
    assert_eq!(again["result"]["outcome"], "not_found");

    let confirmation = remove_everywhere(&rig, "revoke-1", &rows[1]).await;
    assert_eq!(confirmation["outcome"], "revoked");
    assert!(confirmation["fleet_revoke"]["id"].is_string());
    assert!(rig.removals().contains(&json!("fleet")));
    assert!(shared_rows(&listed(&rig, None).await).is_empty());
}

/// Starts again as after a restore from a backup, which has no mark file: the records may lack
/// removals, so they're paused.
pub(super) fn restore(rig: &SharingRig) {
    let mark = rig
        .database
        .with_file_name(cortexkit_fleet_guard::MARK_FILE);
    std::fs::remove_file(mark).unwrap();
    opened(&rig.state).unwrap();
}

/// Connected Devices has delivered all records again.
pub(super) fn catch_up(rig: &SharingRig) {
    let shared = &rig.state.runtime.fleet_guard;
    shared.all_records_wanted.store(false, Ordering::Release);
    assert_eq!(call(&rig.state, RECORDS_CAUGHT_UP, caught_up_now()), done());
}

/// Everything signed for this computer: access, a tool, an address and a "Don't allow".
fn everything(label: &str) -> SharingRig {
    let rig = rig(label);
    rig.deliver(&permission(3, CEDAR).sign());
    let no = may_not(Some(BIRCH), MAIL, ("tool:save_note", "Use save_note"), None);
    rig.deliver(&deny(4, vec![no], NOW - 1_000));
    rig
}

/// Catches a page that hides a paused permission or doesn't hear when it counts again.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_page_open_after_a_restore_hears_when_the_permissions_count_again() {
    let rig = everything("always-restored");
    let digest = || {
        let request = json!({"method": crate::connections_app::OVERVIEW, "params": {}});
        crate::connections_app::execute(&rig.state, &Principal::Direct, request).unwrap()["digest"]
            .clone()
    };
    let changes = rig.state.store().subscribe_connections_overview();
    let (before, first) = (listed(&rig, None).await, digest());
    let seen = changes.borrow().structure;

    restore(&rig);
    assert_ne!(changes.borrow().structure, seen);
    assert_ne!(digest(), first);
    assert!(!rig.may_use(CEDAR, MAIL));
    let mut paused = listed(&rig, None).await;
    let rows = paused["result"]["grants"].as_array_mut().unwrap();
    assert_eq!(rows.len(), 4);
    for row in rows {
        let row = row.as_object_mut().unwrap();
        let problem = row.remove("problem");
        assert_eq!(
            problem.is_none(),
            row.get("effect") == Some(&json!("deny")),
            "{row:?}"
        );
        // The words for the apps say it, too.
        let said = row
            .get_mut("words")
            .and_then(Value::as_object_mut)
            .and_then(|words| words.remove("problem"));
        assert_eq!(said.is_some(), problem.is_some(), "{row:?}");
    }
    assert_eq!(paused, before);

    let seen = changes.borrow().structure;
    catch_up(&rig);
    assert_ne!(changes.borrow().structure, seen);
    assert_eq!(digest(), first);
    assert_eq!(listed(&rig, None).await, before);
    assert!(rig.may_use(CEDAR, MAIL));
}

/// Catches a "Remove" that answers that there is nothing to remove.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_permissions_page_removes_what_is_still_catching_up() {
    let rig = everything("always-restored-remove");
    restore(&rig);
    let approvals = cingulate(&rig).await;
    let rows = shared_rows(&listed(&rig, None).await);
    let (denies, allows): (Vec<_>, Vec<_>) =
        rows.into_iter().partition(|row| row["effect"] == "deny");
    let everywhere = allows
        .iter()
        .position(|row| row["scope"] == "email_send")
        .unwrap();
    for (index, row) in allows.iter().enumerate() {
        let of_row = |method| json!({"method": method, "params": {"id": row["id"]}});
        let record = ask(&rig.state, &approvals, of_row("permissions.record")).await;
        assert!(record["result"]["container_b64url"].is_string(), "{record}");
        if index == everywhere {
            let confirmation = remove_everywhere(&rig, "revoke-1", row).await;
            assert_eq!(confirmation["outcome"], "revoked");
            continue;
        }
        let reply = ask(&rig.state, &approvals, of_row("permissions.revoke")).await;
        assert_eq!(reply, json!({"result": {"outcome": "revoked"}}), "{row}");
    }
    assert_eq!(shared_rows(&listed(&rig, None).await), denies);
    catch_up(&rig);
    assert_eq!(shared_rows(&listed(&rig, None).await), denies);
}

/// The replies for the apps. See the README beside them.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn shared_always_allow_samples_are_recorded() {
    let rig = rig("always-samples");
    let mut samples = Vec::new();
    let mut record = |name: &'static str, request: Value, reply: Value| {
        samples.push((name, json!({"request": request, "reply": reply})));
    };
    let page = listed(&rig, None).await;
    let rows = shared_rows(&page);
    let request = json!({"method": "permissions.list", "params": {}});
    record("permissions-list.json", request, page);

    let desktop = app(&rig).await;
    let request = json!({"method": "policies.list", "params": {"connection_id": CONNECTION}});
    let reply = ask(&rig.state, &desktop, request.clone()).await;
    record("policies-list.json", request, reply);

    let approvals = cingulate(&rig).await;
    let of_email = rows
        .iter()
        .find(|row| row["scope"] == "email_send")
        .unwrap();
    for (name, method) in [
        ("permissions-record.json", "permissions.record"),
        ("permissions-revoke-here.json", "permissions.revoke"),
    ] {
        let request = json!({"method": method, "params": {"id": of_email["id"]}});
        let reply = ask(&rig.state, &approvals, request.clone()).await;
        record(name, request, reply);
    }
    let restored = everything("always-samples-restored");
    restore(&restored);
    let request = json!({"method": "permissions.list", "params": {}});
    record(
        "permissions-list-catching-up.json",
        request,
        listed(&restored, None).await,
    );
    samples.extend(super::on_cards::samples().await);
    crate::test_fixtures::check_captured_samples(
        "shared-always-allow-v1",
        "PLEXUS_REGENERATE_SHARED_ALWAYS_ALLOW",
        samples,
    );
}
