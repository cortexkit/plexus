//! Ask-first cards: whatever the service, the call's own arguments are filed as
//! a temporary preview, the approved digest is checked before dispatch, and the
//! held arguments are cleared when the call settles.

use super::*;
use crate::consent_card::{
    Declared, ElicitationCallError, ElicitationRoute, CONSENT_AWAIT, CONSENT_DETACH, CONSENT_GET,
    CONSENT_REPORT_EXECUTION, CONSENT_REQUEST, CONSENT_WITHDRAW,
};
use crate::scope::{ScopeDescription, ScopeReadError, ScopeReader, ScopeStatus};
use crate::test_scratch::Scratch;
use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Mutex;
use std::time::Duration;

const MARKER: &str = "transient-preview-marker-6f1d0c";

/// A fake Approvals: records filings and answers reads from a queue of
/// outcomes (`approve`, `deny`, `expired`, `withdrawn`, `lost`, `pending`).
struct Approvals {
    advertised: AtomicBool,
    filed: Mutex<Vec<Value>>,
    outcomes: Mutex<VecDeque<&'static str>>,
    /// The cards that were told how their call ended, and how.
    reports: Mutex<Vec<(String, String)>>,
    withdrawn: Mutex<Vec<String>>,
    /// Takes no card.
    fails: AtomicBool,
}

impl Approvals {
    fn new(advertised: bool) -> Arc<Self> {
        Arc::new(Self {
            advertised: advertised.into(),
            filed: Mutex::default(),
            outcomes: Mutex::default(),
            reports: Mutex::default(),
            withdrawn: Mutex::default(),
            fails: false.into(),
        })
    }

    fn then(&self, outcomes: &[&'static str]) {
        self.outcomes.lock().unwrap().extend(outcomes);
    }

    fn filed(&self) -> Vec<Value> {
        self.filed.lock().unwrap().clone()
    }

    fn reports(&self) -> Vec<(String, String)> {
        self.reports.lock().unwrap().clone()
    }
}

fn digest_of(preview: &Value) -> String {
    jcs::sha256_hex(&jcs::canonicalize(preview).unwrap())
}

/// A requester read of the last filed card in the given outcome.
fn record(filed: &Value, id: &str, outcome: &str) -> Value {
    let mut record = json!({"elicitation_id": id, "kind": "consent",
        "args_digest": filed["args_digest"], "requester_ref": filed["requester_ref"]});
    if let Some(preview) = filed.get("transient_preview") {
        record["preview_digest"] = json!(digest_of(preview));
    }
    match outcome {
        "approve" | "deny" => {
            record["state"] = json!("answered");
            record["answered_choice_id"] = json!(outcome);
        }
        "lost" => {
            record["state"] = json!("withdrawn");
            record["withdrawn_reason"] = json!("preview_unavailable");
        }
        state => record["state"] = json!(state),
    }
    record
}

impl ElicitationRoute for Approvals {
    fn supports_transient_preview(&self) -> bool {
        self.advertised.load(Ordering::SeqCst)
    }

    fn call_scoped(
        &self,
        _: &CallScope,
        operation: &str,
        params: Value,
        _: Duration,
    ) -> Result<Value, ElicitationCallError> {
        let mut filed = self.filed.lock().unwrap();
        if operation == CONSENT_REQUEST {
            if self.fails.load(Ordering::SeqCst) {
                return Err(ElicitationCallError::NotSent);
            }
            filed.push(params);
            return Ok(json!({"elicitation_id": format!("card-{}", filed.len())}));
        }
        if matches!(operation, CONSENT_AWAIT | CONSENT_GET | CONSENT_DETACH) {
            let outcome = self
                .outcomes
                .lock()
                .unwrap()
                .pop_front()
                .unwrap_or("pending");
            let id = params["elicitation_id"].as_str().unwrap();
            return Ok(record(filed.last().unwrap(), id, outcome));
        }
        let text = |member: &str| params[member].as_str().unwrap().to_owned();
        match operation {
            CONSENT_REPORT_EXECUTION => self
                .reports
                .lock()
                .unwrap()
                .push((text("elicitation_id"), text("execution"))),
            CONSENT_WITHDRAW => self.withdrawn.lock().unwrap().push(text("elicitation_id")),
            other => panic!("unexpected call {other}"),
        }
        Ok(Value::Null)
    }
}

struct Agent(ScopeStatus);

impl ScopeReader for Agent {
    fn describe(&self, _: &str, _: &str) -> Result<ScopeDescription, ScopeReadError> {
        Ok(ScopeDescription {
            parent: None,
            expires_at_ms: None,
            status: self.0,
            owner_synced: true,
            owner_configured: true,
            live: (self.0 == ScopeStatus::Live).then(|| agent_scope("agent-a", true)),
        })
    }
}

/// Keep the same destination override whether or not the package still names the
/// tool's preview, which once was how a tool opted in.
fn server_listed(store: &PlexusStore, transient_preview: bool) {
    let mut baseline = json!({"name": "write_item", "risk": "write",
        "targets": [{"pointer": "/repo", "kind": "email"}],
        "words": {"to": "send to", "does": "sends"}});
    if transient_preview {
        baseline["transient_preview"] = json!(true);
    }
    let manifest = crate::ingest_value(json!({
        "schema_version": 1, "key": "mock", "name": "Plugin fixture",
        "description": "A server-listed test connector", "tools": "from_server",
        "reuse_path": "mcp_direct", "reuse_rationale": "test fixture", "tier": "S1",
        "transport": {"kind": "mcp_remote", "url": "https://example.invalid/mcp"},
        "auth": {"mode": "none"}, "credential_bindings": [],
        "resource_filters": {"required": [], "optional": [], "write_enabling": []},
        "actions_baseline": [baseline],
        "defaults": {"ask_first_risk": ["write"], "rate_limit": {"calls_per_min": 60}},
        "availability": "ga"
    }))
    .unwrap();
    store
        .upsert_manifest(crate::storage::CATALOG_PRINCIPAL, &manifest)
        .unwrap();
}

/// Whether the package of a server-listed plugin sets `transient_preview` on the
/// tool, which must make no difference. `None` is a reviewed connector.
const SERVICES: [Option<bool>; 3] = [Some(false), Some(true), None];

/// The connector whose actions a reviewed catalog file lists.
fn reviewed(store: &PlexusStore) {
    // Both connectors share the catalog schema; `body` carries the call's text.
    manifest_with(store, true, "Mail fixture", |baseline| {
        baseline["input_schema"]["properties"]["body"] = json!({"type": "string"});
    });
}

struct Plugin {
    engine: Engine,
    approvals: Arc<Approvals>,
    database: Scratch,
}

fn plugin_with(advertised: bool, server_preview: Option<bool>) -> Plugin {
    let database = Scratch::database("transient-preview");
    let engine = hash_test_engine_at(database.path().to_str().unwrap());
    reviewed(engine.store());
    if let Some(transient_preview) = server_preview {
        server_listed(engine.store(), transient_preview);
    }
    set_policy(&engine, "ask_first");
    engine
        .transport()
        .set_response(crate::MockResponse::Success(json!({"id": "sent"})));
    let approvals = Approvals::new(advertised);
    let engine = engine
        .with_scope_reader(Arc::new(Agent(ScopeStatus::Live)))
        .with_consent_cards(Arc::new(ConsentCards::new(approvals.clone())));
    Plugin {
        engine,
        approvals,
        database,
    }
}

fn plugin() -> Plugin {
    plugin_with(true, Some(true))
}

fn send(text: &str) -> AuthorizationRequest {
    AuthorizationRequest::new(
        "direct",
        "connection",
        "write_item",
        json!({"repo": ["bob@example.com"], "agent_id": "agent-a", "body": text}),
    )
    .with_scope_attribution_only(agent_scope("agent-a", true))
}

fn stored(plugin: &Plugin, id: &str) -> ActionRequestRecord {
    plugin
        .engine
        .store()
        .action_request("direct", id)
        .unwrap()
        .unwrap()
}

fn settle(plugin: &Plugin, id: &str, outcome: &str) -> Result<DispatchOutcome, Denial> {
    let row = stored(plugin, id);
    let filed = plugin.approvals.filed();
    let record = record(
        filed.last().unwrap(),
        row.elicitation_id.as_deref().unwrap(),
        outcome,
    );
    settle_with(plugin, row, record)
}

fn settle_with(
    plugin: &Plugin,
    row: ActionRequestRecord,
    record: Value,
) -> Result<DispatchOutcome, Denial> {
    plugin
        .engine
        .finish_consent(row, &agent_scope("agent-a", false), record)
}

fn sent(plugin: &Plugin) -> usize {
    plugin.engine.transport().requests().len()
}

fn holds(file: &std::path::Path, needle: &str) -> bool {
    std::fs::read(file)
        .map(|bytes| {
            bytes
                .windows(needle.len())
                .any(|window| window == needle.as_bytes())
        })
        .unwrap_or(false)
}

/// Whether the main database file holds `needle` after a normal (passive)
/// checkpoint has copied the write-ahead log into it.
///
/// Only the main file is checked. The write-ahead log keeps the frames that
/// first stored the arguments until SQLite recycles them on a later
/// checkpoint cycle; Plexus does not force that, so a scan of the log right
/// after settlement could still find them.
fn database_holds(plugin: &Plugin, needle: &str) -> bool {
    plugin.engine.store().checkpoint_for_test();
    holds(plugin.database.path(), needle)
}

/// Whether the held arguments are anywhere in the store's files.
fn store_holds(plugin: &Plugin, needle: &str) -> bool {
    std::fs::read_dir(plugin.database.owned_directory())
        .unwrap()
        .any(|entry| holds(&entry.unwrap().path(), needle))
}

fn assert_cleared(plugin: &Plugin, id: &str) {
    let row = stored(plugin, id);
    assert!(row.args_snapshot.is_null(), "{row:?}");
    assert!(row.args_hash.starts_with("sha256:"), "{row:?}");
}

#[test]
fn every_call_files_its_arguments_as_a_temporary_preview() {
    for service in SERVICES {
        let plugin = plugin_with(true, service);
        // Nobody reviewed how the card of a server-listed tool reads, so its
        // heading names the tool.
        let label = if service.is_some() {
            "Write item in Plugin fixture"
        } else {
            "Will send"
        };
        let id = held(&plugin.engine, send("line one\nline two"));
        let card = &plugin.approvals.filed()[0];
        assert!(card.get("preview").is_none(), "{card}");
        assert_eq!(
            card["transient_preview"],
            json!({"label": label,
                "text": "repo: [\"bob@example.com\"]\nagent_id: agent-a\nbody: line one\nline two"})
        );
        assert_eq!(stored(&plugin, &id).transient_preview_refiles, Some(0));
        assert_eq!(
            settle(&plugin, &id, "approve").unwrap().transmission,
            TransmissionState::Sent
        );
        assert_cleared(&plugin, &id);
    }
}

/// An ordinary preview is stored by Approvals, so it can't stand in for the
/// temporary one: the call is refused and its text leaves the store too.
#[test]
fn a_call_is_refused_when_approvals_has_no_temporary_previews() {
    for service in SERVICES {
        let plugin = plugin_with(false, service);
        let mut result = None;
        let logs = crate::test_log_capture::capture_logs(|| {
            result = Some(plugin.engine.authorize(send(MARKER)));
        });
        assert_eq!(
            result.unwrap().unwrap_err(),
            Denial::ConsentUnavailable {
                action: "write_item".into()
            }
        );
        assert_eq!(logs.lines().count(), 1, "{logs}");
        assert!(
            logs.contains("missing_capability=transient-preview/v1"),
            "{logs}"
        );
        assert!(!logs.contains(MARKER), "{logs}");
        assert!(plugin.approvals.filed().is_empty());
        assert_eq!(sent(&plugin), 0);
        let rows = plugin
            .engine
            .store()
            .list_action_requests("direct")
            .unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].status, "cancelled");
        assert_cleared(&plugin, &rows[0].request_id);
        assert!(!database_holds(&plugin, MARKER));

        // The same call works again once Approvals has the ability.
        plugin.approvals.advertised.store(true, Ordering::SeqCst);
        let id = held(&plugin.engine, send(MARKER));
        assert_eq!(
            settle(&plugin, &id, "approve").unwrap().transmission,
            TransmissionState::Sent
        );
    }
}

/// An older version stored the call without the mark and filed its card with a
/// stored preview. Its answer still counts, and a card filed from now on is a
/// temporary one.
#[test]
fn a_call_held_by_an_older_version_is_answered_or_filed_again() {
    let older = || {
        let plugin = plugin_with(true, None);
        let id = held(&plugin.engine, send("hello"));
        plugin.engine.store().sql_for_test(|conn| {
            conn.execute_batch("UPDATE action_requests SET transient_preview_refiles = NULL")
        });
        (plugin, id)
    };
    let (plugin, id) = older();
    let row = stored(&plugin, &id);
    let mut answer = record(&plugin.approvals.filed()[0], "card-1", "approve");
    answer.as_object_mut().unwrap().remove("preview_digest");
    assert_eq!(
        settle_with(&plugin, row, answer).unwrap().transmission,
        TransmissionState::Sent
    );

    let (plugin, id) = older();
    assert_eq!(held(&plugin.engine, send("hello")), id);
    assert_eq!(stored(&plugin, &id).transient_preview_refiles, Some(0));
    assert_eq!(
        settle(&plugin, &id, "approve").unwrap().transmission,
        TransmissionState::Sent
    );
    assert_cleared(&plugin, &id);
}

/// The words around the arguments change with a version. An update, or one that
/// is undone, doesn't take back the yes to a card that was open meanwhile.
#[test]
fn a_yes_counts_for_a_card_with_the_words_of_another_version() {
    // Up to 0.1.5, nothing was stored about the card's text.
    let plugin = plugin_with(true, None);
    let id = held(&plugin.engine, send(&"x".repeat(100_000)));
    plugin.engine.store().sql_for_test(|conn| {
        conn.execute_batch(
            "UPDATE action_requests
             SET offered_rules_json = json_remove(offered_rules_json, '$.preview_digest')",
        )
    });
    let mut filed = plugin.approvals.filed()[0].clone();
    let shown = filed["transient_preview"]["text"].as_str().unwrap();
    let (_, start) = shown.split_once("\n\n").unwrap();
    let notice = "Showing the first 80 KiB of 98 KiB\n\n";
    // The older sentence is shorter, so more of the start fitted.
    let more = "x".repeat(shown.len() - notice.len() - start.len());
    filed["transient_preview"]["text"] = json!(format!("{notice}{start}{more}"));
    let answer = record(&filed, "card-1", "approve");
    assert_eq!(
        settle_with(&plugin, stored(&plugin, &id), answer)
            .unwrap()
            .transmission,
        TransmissionState::Sent
    );

    // From then on, the request knows the card's digest, whatever its words were.
    let plugin = plugin_with(true, None);
    let id = held(&plugin.engine, send("hello"));
    let mut filed = plugin.approvals.filed()[0].clone();
    filed["transient_preview"]["text"] = json!("A later version writes: hello");
    let answer = record(&filed, "card-1", "approve");
    plugin.engine.store().sql_for_test(|conn| {
        conn.execute(
            "UPDATE action_requests
             SET offered_rules_json = json_set(offered_rules_json, '$.preview_digest', ?1)",
            [answer["preview_digest"].as_str().unwrap()],
        )?;
        Ok(())
    });
    assert_eq!(
        settle_with(&plugin, stored(&plugin, &id), answer)
            .unwrap()
            .transmission,
        TransmissionState::Sent
    );
}

/// Without a card there is nobody to show the arguments to, so no call waits for
/// an operator with them.
#[test]
fn a_call_whose_card_could_not_be_filed_is_refused_and_forgotten() {
    for service in SERVICES {
        let plugin = plugin_with(true, service);
        plugin.approvals.fails.store(true, Ordering::SeqCst);
        assert_eq!(
            plugin.engine.authorize(send(MARKER)),
            Err(Denial::ConsentUnavailable {
                action: "write_item".into()
            })
        );
        let rows = plugin
            .engine
            .store()
            .list_action_requests("direct")
            .unwrap();
        assert_eq!(rows[0].status, "cancelled");
        assert_cleared(&plugin, &rows[0].request_id);
    }
}

/// A caller that withdrew its call, or whose time ran out, hears that instead of
/// a mismatch with arguments that were cleared in the meantime.
#[test]
fn an_answer_to_a_call_that_ended_meanwhile_says_how_it_ended() {
    for (change, reason) in [
        ("status='cancelled'", PolicyDenial::ApprovalWithdrawn),
        ("status='expired'", PolicyDenial::ApprovalExpired),
    ] {
        let plugin = plugin_with(true, None);
        let id = held(&plugin.engine, send("hello"));
        let row = stored(&plugin, &id);
        plugin.engine.store().sql_for_test(|conn| {
            conn.execute_batch(&format!("UPDATE action_requests SET {change}"))
        });
        assert_cleared(&plugin, &id);
        let answer = record(&plugin.approvals.filed()[0], "card-1", "approve");
        assert_eq!(
            settle_with(&plugin, row, answer),
            Err(Denial::Policy(reason)),
            "{change}"
        );
        assert_eq!(sent(&plugin), 0);
    }
}

#[test]
fn a_tool_renamed_while_its_card_is_open_still_runs_when_approved() {
    let plugin = plugin();
    let id = held(&plugin.engine, send("hello"));
    plugin.engine.store().sql_for_test(|conn| {
        conn.execute("UPDATE catalog_actions SET title = 'Send it'", [])?;
        Ok(())
    });
    assert_eq!(
        settle(&plugin, &id, "approve").unwrap().transmission,
        TransmissionState::Sent
    );
}

#[test]
fn an_approval_dispatches_only_with_the_digest_of_the_held_arguments_preview() {
    let digests = [
        ("wrong", Some(json!("0".repeat(64)))),
        ("absent", None),
        (
            "other text",
            Some(json!(digest_of(
                &json!({"label": "What it sends", "text": "body: other"})
            ))),
        ),
    ];
    for (service, (case, digest)) in [Some(true), None]
        .into_iter()
        .flat_map(|service| digests.clone().map(|digest| (service, digest)))
    {
        let plugin = plugin_with(true, service);
        let id = held(&plugin.engine, send("hello"));
        let row = stored(&plugin, &id);
        let mut answer = record(
            &plugin.approvals.filed()[0],
            row.elicitation_id.as_deref().unwrap(),
            "approve",
        );
        match digest {
            Some(digest) => answer["preview_digest"] = digest,
            None => {
                answer.as_object_mut().unwrap().remove("preview_digest");
            }
        }
        assert_eq!(
            settle_with(&plugin, row, answer),
            Err(Denial::ConsentUnavailable {
                action: "write_item".into()
            }),
            "{case}"
        );
        assert_eq!(sent(&plugin), 0, "{case}");
        assert_eq!(stored(&plugin, &id).status, "cancelled", "{case}");
        assert_cleared(&plugin, &id);
    }

    let plugin = plugin();
    let id = held(&plugin.engine, send("hello"));
    let outcome = settle(&plugin, &id, "approve").unwrap();
    assert_eq!(outcome.transmission, TransmissionState::Sent);
    assert_eq!(sent(&plugin), 1);
    assert_eq!(stored(&plugin, &id).status, "consumed");
    assert_cleared(&plugin, &id);
    // A repeated call still finds the request it settled, by digest.
    let held = plugin
        .engine
        .store()
        .matching_consent_request(&send("hello"), crate::storage::now_ms())
        .unwrap()
        .unwrap();
    assert_eq!(held.request_id, id);
    assert_eq!(
        settle(&plugin, &id, "approve"),
        Err(Denial::Policy(PolicyDenial::ApprovalConsumed))
    );
    assert_eq!(sent(&plugin), 1);
}

#[test]
fn only_the_credential_is_withheld_and_the_digest_check_still_passes() {
    let plugin = plugin();
    let token = format!("ghp_{}", "Z".repeat(36));
    let message = format!("publish {token} everywhere");
    let id = held(&plugin.engine, send(&message));
    let card = &plugin.approvals.filed()[0];
    assert_eq!(
        card["transient_preview"]["text"],
        "repo: [\"bob@example.com\"]\nagent_id: agent-a\nbody: publish [withheld] everywhere"
    );
    assert!(!card.to_string().contains(&token));
    assert_eq!(
        settle(&plugin, &id, "approve").unwrap().transmission,
        TransmissionState::Sent
    );
    assert_eq!(
        plugin.engine.transport().requests()[0].args["body"],
        message
    );
}

#[test]
fn a_settled_call_leaves_no_copy_of_its_arguments_in_the_database_file() {
    for (service, outcome) in [Some(true), None].into_iter().flat_map(|service| {
        ["approve", "deny", "expired", "withdrawn"].map(|outcome| (service, outcome))
    }) {
        let plugin = plugin_with(true, service);
        let id = held(&plugin.engine, send(&format!("{MARKER}\nsecond line")));
        assert!(
            store_holds(&plugin, MARKER),
            "{outcome}: the scan must see held arguments"
        );
        assert!(
            database_holds(&plugin, MARKER),
            "{outcome}: the checkpoint must copy them"
        );
        let _ = settle(&plugin, &id, outcome);
        assert!(
            !matches!(stored(&plugin, &id).status.as_str(), "pending" | "approved"),
            "{outcome}"
        );
        assert_cleared(&plugin, &id);
        assert!(
            !database_holds(&plugin, MARKER),
            "{outcome}: the store kept the arguments"
        );
    }
}

#[test]
fn a_lost_preview_is_refiled_once_with_the_same_preview() {
    for service in SERVICES {
        let plugin = plugin_with(true, service);
        let id = held(&plugin.engine, send("hello"));
        plugin.approvals.then(&["approve"]);
        let outcome = settle(&plugin, &id, "lost").unwrap();
        assert_eq!(outcome.transmission, TransmissionState::Sent);
        let filed = plugin.approvals.filed();
        assert_eq!(filed.len(), 2);
        assert_eq!(filed[0]["transient_preview"], filed[1]["transient_preview"]);
        assert_eq!(filed[0]["dedup_key"], filed[1]["dedup_key"]);
        assert_eq!(filed[0]["args_digest"], filed[1]["args_digest"]);
        let row = stored(&plugin, &id);
        assert_eq!(row.elicitation_id.as_deref(), Some("card-2"));
        assert_eq!(row.transient_preview_refiles, Some(1));
        assert_cleared(&plugin, &id);
    }
}

/// Every filing rings the person's phone. A call nobody waits for stays quiet,
/// and repeating it while the request lives asks again.
#[test]
fn a_card_lost_after_the_caller_gave_up_is_filed_again_only_for_a_repeat() {
    let mut plugin = plugin();
    let waits = Arc::new(AtomicBool::new(false));
    let caller = waits.clone();
    plugin.engine = plugin
        .engine
        .clone()
        .with_caller_waits(Arc::new(move || caller.load(Ordering::SeqCst)));
    let id = held(&plugin.engine, send("hello"));
    let unheard = Err(Denial::ConsentRefused {
        code: "consent_withdrawn",
        elicitation_id: "card-1".into(),
    });
    assert_eq!(settle(&plugin, &id, "lost"), unheard);

    // The caller is there, but its time is up.
    waits.store(true, Ordering::SeqCst);
    let row = stored(&plugin, &id);
    let lost = record(&plugin.approvals.filed()[0], "card-1", "lost");
    assert_eq!(
        plugin.engine.finish_consent_until(
            row,
            &agent_scope("agent-a", false),
            lost,
            std::time::Instant::now(),
        ),
        unheard
    );
    assert_eq!(plugin.approvals.filed().len(), 1);
    assert_eq!(stored(&plugin, &id).status, "pending");

    plugin.approvals.then(&["approve"]);
    assert_eq!(
        settle(&plugin, &id, "lost").unwrap().transmission,
        TransmissionState::Sent
    );
    assert_eq!(plugin.approvals.filed().len(), 2);
}

#[test]
fn a_card_lost_after_its_session_ended_is_not_filed_again() {
    for status in [ScopeStatus::Ended, ScopeStatus::NotLive] {
        let mut plugin = plugin();
        let id = held(&plugin.engine, send("hello"));
        plugin.engine = plugin
            .engine
            .clone()
            .with_scope_reader(Arc::new(Agent(status)));
        assert_eq!(
            settle(&plugin, &id, "lost"),
            Err(Denial::ConsentRefused {
                code: "consent_withdrawn",
                elicitation_id: "card-1".into()
            })
        );
        assert_eq!(plugin.approvals.filed().len(), 1);
        assert_eq!(sent(&plugin), 0);
        assert_cleared(&plugin, &id);
    }
}

#[test]
fn a_lost_preview_cannot_refile_as_a_card_that_approvals_would_store() {
    let plugin = plugin();
    let id = held(&plugin.engine, send("hello"));
    plugin.approvals.advertised.store(false, Ordering::SeqCst);

    assert_eq!(
        settle(&plugin, &id, "lost"),
        Err(Denial::ConsentUnavailable {
            action: "write_item".into()
        })
    );
    assert_eq!(plugin.approvals.filed().len(), 1);
    assert_eq!(sent(&plugin), 0);
    assert_eq!(stored(&plugin, &id).status, "cancelled");
    assert_cleared(&plugin, &id);
}

#[test]
fn a_lost_preview_is_refiled_unchanged_once_the_tools_are_reviewed() {
    let plugin = plugin();
    let id = held(&plugin.engine, send("hello"));
    reviewed(plugin.engine.store());

    // Nobody answers the second card.
    let refusal = settle(&plugin, &id, "lost").unwrap_err();
    assert_eq!(refusal.reason_code(), "access_pending");
    let filed = plugin.approvals.filed();
    let [first, second] = filed.as_slice() else {
        panic!("{filed:?}")
    };
    assert_eq!(second["transient_preview"], first["transient_preview"]);
    assert!(second.get("preview").is_none(), "{second}");
}

#[test]
fn a_second_lost_preview_ends_the_call_unsent() {
    let plugin = plugin();
    let id = held(&plugin.engine, send("hello"));
    plugin.approvals.then(&["lost"]);
    assert_eq!(
        settle(&plugin, &id, "lost"),
        Err(Denial::ConsentRefused {
            code: "consent_withdrawn",
            elicitation_id: "card-2".into()
        })
    );
    assert_eq!(plugin.approvals.filed().len(), 2);
    assert_eq!(sent(&plugin), 0);
    assert_eq!(stored(&plugin, &id).status, "cancelled");
    assert_cleared(&plugin, &id);
}

#[test]
fn a_lost_preview_after_the_approval_window_closed_ends_as_an_expiry() {
    let plugin = plugin();
    let id = held(&plugin.engine, send("hello"));
    plugin.engine.store().sql_for_test(|conn| {
        conn.execute(
            "UPDATE action_requests SET expires_at = 1 WHERE request_id = ?1",
            [&id],
        )?;
        Ok(())
    });
    assert_eq!(
        settle(&plugin, &id, "lost"),
        Err(Denial::ConsentRefused {
            code: "consent_expired",
            elicitation_id: "card-1".into()
        })
    );
    assert_eq!(plugin.approvals.filed().len(), 1);
    assert_eq!(sent(&plugin), 0);
    assert_eq!(stored(&plugin, &id).status, "expired");
    assert_cleared(&plugin, &id);
}

/// Stands for a program that stops right after it stored the call: no later
/// write to the request gets through, but the row is there after the restart.
#[test]
fn a_stop_right_after_the_call_was_stored_leaves_no_arguments_behind() {
    for call_key in [None, Some("call-1")] {
        let plugin = plugin();
        plugin.engine.store().sql_for_test(|conn| {
            conn.execute_batch(
                "CREATE TRIGGER stopped BEFORE UPDATE ON action_requests
                 BEGIN SELECT RAISE(ABORT, 'stopped'); END;",
            )
        });
        let call = match call_key {
            Some(key) => send(MARKER).with_call_key(key),
            None => send(MARKER),
        };
        plugin.engine.authorize(call).unwrap_err();
        plugin
            .engine
            .store()
            .sql_for_test(|conn| conn.execute_batch("DROP TRIGGER stopped;"));

        let rows = plugin
            .engine
            .store()
            .list_action_requests("direct")
            .unwrap();
        assert_eq!(rows.len(), 1, "{call_key:?}");
        let id = rows[0].request_id.clone();
        assert_eq!(rows[0].status, "pending", "{call_key:?}");
        assert!(
            plugin
                .engine
                .store()
                .action_request_routing("direct", &id)
                .unwrap()
                .is_some(),
            "{call_key:?}: an approval must know how to dispatch the call"
        );

        // The minute sweep ends it, and nobody ever calls again.
        plugin
            .engine
            .store()
            .prune_ceremony_history(rows[0].expires_at + 1, 30 * 86_400_000)
            .unwrap();
        assert_eq!(stored(&plugin, &id).status, "expired", "{call_key:?}");
        assert_cleared(&plugin, &id);
        assert!(!database_holds(&plugin, MARKER), "{call_key:?}");
    }
}

/// The mark also counts the one refiling, so a repeat of the call must not
/// give it back.
#[test]
fn a_repeated_call_keeps_the_refiling_that_was_used() {
    let plugin = plugin();
    let id = held(&plugin.engine, send("hello"));
    assert!(plugin
        .engine
        .store()
        .claim_transient_preview_refile("direct", &id, 1, crate::storage::now_ms())
        .unwrap());
    assert_eq!(held(&plugin.engine, send("hello")), id);
    assert_eq!(stored(&plugin, &id).transient_preview_refiles, Some(1));
}

/// Approvals as the daemon's catalog shows it: one answer has everything that
/// it declares, `always` and what its stand-in advertises now.
struct Declaring {
    approvals: Arc<Approvals>,
    always: &'static [&'static str],
    readings: AtomicUsize,
    /// The first so many readings get no answer.
    unanswered: usize,
}

impl Declaring {
    /// Put this in front of the plugin's stand-in.
    fn before(
        plugin: &mut Plugin,
        always: &'static [&'static str],
        unanswered: usize,
    ) -> Arc<Self> {
        let route = Arc::new(Self {
            approvals: plugin.approvals.clone(),
            always,
            readings: 0.into(),
            unanswered,
        });
        plugin.engine = plugin
            .engine
            .clone()
            .with_consent_cards(Arc::new(ConsentCards::new(route.clone())));
        route
    }
}

impl ElicitationRoute for Declaring {
    fn declared_by(&self, module_id: &str) -> Declared {
        assert_eq!(module_id, "cingulate");
        if self.readings.fetch_add(1, Ordering::SeqCst) < self.unanswered {
            return Declared::Unread;
        }
        let mut declared: Vec<_> = self.always.iter().map(|&known| known.to_owned()).collect();
        if self.approvals.advertised.load(Ordering::SeqCst) {
            declared.push("transient-preview/v1".into());
        }
        Declared::Read(declared)
    }

    fn module_provides(&self, _: &str, capability: &str) -> bool {
        panic!("asked the daemon again for {capability}");
    }

    fn call_scoped(
        &self,
        scope: &CallScope,
        operation: &str,
        params: Value,
        timeout: Duration,
    ) -> Result<Value, ElicitationCallError> {
        self.approvals
            .call_scoped(scope, operation, params, timeout)
    }
}

/// The person's card waits for each reading, so one filing needs only one. The
/// next filing reads again, because Approvals can be another one by then.
#[test]
fn a_card_is_filed_after_one_reading_of_what_approvals_declares() {
    let mut plugin = plugin();
    let route = Declaring::before(&mut plugin, &["card-check-setting/v1"], 0);
    held(&plugin.engine, send("hello"));
    let card = &plugin.approvals.filed()[0];
    assert!(card.get("transient_preview").is_some(), "{card}");
    assert_eq!(card["everyday"], true);
    assert_eq!(route.readings.load(Ordering::SeqCst), 1);

    plugin.approvals.advertised.store(false, Ordering::SeqCst);
    assert_eq!(
        plugin.engine.authorize(send("other text")),
        Err(Denial::ConsentUnavailable {
            action: "write_item".into()
        })
    );
    assert_eq!(plugin.approvals.filed().len(), 1);
    assert_eq!(route.readings.load(Ordering::SeqCst), 2);
}

/// A daemon that is restarting may not say what Approvals declares, and say it a
/// moment later.
#[test]
fn a_reading_that_failed_is_repeated_once() {
    const EVERYDAY: &[&str] = &["card-check-setting/v1"];
    const NOTHING: &[&str] = &[];
    for (always, unanswered, readings, everyday) in [
        (EVERYDAY, 1, 2, true),
        (NOTHING, 1, 2, false),
        (NOTHING, 0, 1, false),
    ] {
        let case = format!("{always:?}, {unanswered} without an answer");
        let mut plugin = plugin();
        let route = Declaring::before(&mut plugin, always, unanswered);
        held(&plugin.engine, send("hello"));
        let card = &plugin.approvals.filed()[0];
        assert_eq!(card.get("everyday").is_some(), everyday, "{case}: {card}");
        assert!(card.get("require_presence").is_none(), "{case}: {card}");
        assert_eq!(route.readings.load(Ordering::SeqCst), readings, "{case}");
    }
}

/// Approvals would store the call's text if it can't show it for a while only,
/// so without an answer the call is refused, as it is without the capability.
#[test]
fn a_temporary_preview_is_refused_when_approvals_could_not_be_read() {
    let mut plugin = plugin();
    let route = Declaring::before(&mut plugin, &["card-check-setting/v1"], 2);
    assert_eq!(
        plugin.engine.authorize(send("hello")),
        Err(Denial::ConsentUnavailable {
            action: "write_item".into()
        })
    );
    assert!(plugin.approvals.filed().is_empty());
    assert_eq!(route.readings.load(Ordering::SeqCst), 2);
}

/// A daemon that may not answer, as during its restart.
#[derive(Default)]
struct Daemon(Mutex<Option<ScopeStatus>>);

impl Daemon {
    fn says(&self, status: Option<ScopeStatus>) {
        *self.0.lock().unwrap() = status;
    }
}

impl ScopeReader for Daemon {
    fn describe(&self, owner: &str, scope: &str) -> Result<ScopeDescription, ScopeReadError> {
        match *self.0.lock().unwrap() {
            Some(status) => Agent(status).describe(owner, scope),
            None => Err(ScopeReadError("the daemon is restarting".into())),
        }
    }
}

/// A plugin whose call the person approved while the daemon didn't answer.
fn approved_without_an_answer(call_key: &str) -> (Plugin, Arc<Daemon>, String) {
    let mut plugin = plugin();
    let daemon = Arc::new(Daemon::default());
    daemon.says(Some(ScopeStatus::Live));
    plugin.engine = plugin.engine.clone().with_scope_reader(daemon.clone());
    let id = held(&plugin.engine, send("hello").with_call_key(call_key));
    daemon.says(None);
    let outcome = settle(&plugin, &id, "approve").unwrap();
    assert_eq!(outcome.transmission, TransmissionState::NotSent);
    assert_eq!(stored(&plugin, &id).status, "approved");
    (plugin, daemon, id)
}

fn retry(plugin: &Plugin) {
    plugin.engine.store().sql_for_test(|conn| {
        conn.execute("UPDATE action_requests SET scope_checked_at_ms = 0", [])?;
        Ok(())
    });
    assert_eq!(plugin.engine.retry_waiting_approvals(10), 1);
}

fn told(execution: &str) -> Vec<(String, String)> {
    vec![("card-1".into(), execution.into())]
}

/// The person must not read "not executed" while the call can still run: they
/// may do the work a second time.
#[test]
fn a_card_says_how_a_call_ended_only_when_no_retry_is_left() {
    for (status, sends, execution) in [
        (ScopeStatus::Live, 1, "executed"),
        (ScopeStatus::Ended, 0, "approved_not_executed"),
    ] {
        let (plugin, daemon, id) = approved_without_an_answer("call-1");
        assert!(plugin.approvals.reports().is_empty(), "{status:?}");
        retry(&plugin);
        assert!(plugin.approvals.reports().is_empty(), "{status:?}");

        daemon.says(Some(status));
        retry(&plugin);
        assert_eq!(sent(&plugin), sends, "{status:?}");
        assert_eq!(plugin.approvals.reports(), told(execution));
        assert_cleared(&plugin, &id);

        assert_eq!(plugin.engine.retry_waiting_approvals(10), 0);
        assert_eq!(sent(&plugin), sends, "{status:?}");
        assert_eq!(plugin.approvals.reports().len(), 1);
    }
}

/// The minute sweep would end the approval without a word to the card.
#[test]
fn a_card_hears_that_its_approval_ran_out_while_it_waited() {
    let (plugin, _, id) = approved_without_an_answer("call-1");
    plugin.engine.store().sql_for_test(|conn| {
        conn.execute("UPDATE action_requests SET expires_at = 1", [])?;
        Ok(())
    });
    plugin
        .engine
        .store()
        .prune_ceremony_history(crate::storage::now_ms(), 30 * 86_400_000)
        .unwrap();
    retry(&plugin);
    assert_eq!(sent(&plugin), 0);
    assert_eq!(plugin.approvals.reports(), told("approved_not_executed"));
    assert_eq!(stored(&plugin, &id).status, "consumed");
    assert_cleared(&plugin, &id);
}

/// The person's answer came when the caller's time was over, so the call wasn't
/// sent. The approval stays good for a repeat of the call.
fn approved_too_late() -> (Plugin, String) {
    let plugin = plugin();
    let id = held(&plugin.engine, send("hello").with_call_key("call-1"));
    let row = stored(&plugin, &id);
    let answer = record(&plugin.approvals.filed()[0], "card-1", "approve");
    let refused = plugin
        .engine
        .clone()
        .with_dispatch_guard(Arc::new(|_| Some(Denial::RequestDeadlineExceeded)))
        .finish_consent(row, &agent_scope("agent-a", false), answer)
        .unwrap_err();
    assert_eq!(refused, Denial::RequestDeadlineExceeded);
    assert_eq!(stored(&plugin, &id).status, "approved");
    (plugin, id)
}

/// The approval's time is over and the minute sweep ends it.
fn runs_out(plugin: &Plugin, id: &str) {
    plugin.engine.store().sql_for_test(|conn| {
        conn.execute("UPDATE action_requests SET expires_at = 1", [])?;
        Ok(())
    });
    plugin
        .engine
        .store()
        .prune_ceremony_history(crate::storage::now_ms(), 30 * 86_400_000)
        .unwrap();
    assert_eq!(stored(plugin, id).status, "expired");
    assert_cleared(plugin, id);
}

#[test]
fn a_card_approved_too_late_says_only_what_the_repeated_call_did() {
    let (plugin, id) = approved_too_late();
    assert!(plugin.approvals.reports().is_empty());
    assert_eq!(
        settle(&plugin, &id, "approve").unwrap().transmission,
        TransmissionState::Sent
    );
    assert_eq!(plugin.approvals.reports(), told("executed"));
}

#[test]
fn a_card_approved_too_late_says_that_nobody_repeated_the_call() {
    let (plugin, id) = approved_too_late();
    // The scheduler leaves the approval to the caller.
    assert_eq!(plugin.engine.retry_waiting_approvals(10), 0);
    assert!(plugin.approvals.reports().is_empty());

    runs_out(&plugin, &id);
    for _ in 0..2 {
        assert_eq!(plugin.engine.retry_waiting_approvals(10), 0);
        assert_eq!(plugin.approvals.reports(), told("approved_not_executed"));
    }
    assert_eq!(sent(&plugin), 0);
}

/// The store fails to note that an approval waits for the retry. So no retry
/// finds it, and the sweep has to tell the card.
#[test]
fn a_card_hears_of_an_approval_that_no_retry_could_find() {
    let mut plugin = plugin();
    let daemon = Arc::new(Daemon::default());
    daemon.says(Some(ScopeStatus::Live));
    plugin.engine = plugin.engine.clone().with_scope_reader(daemon.clone());
    let id = held(&plugin.engine, send("hello"));
    plugin.engine.store().sql_for_test(|conn| {
        conn.execute_batch(
            "CREATE TRIGGER stopped BEFORE UPDATE OF scope_outcome ON action_requests
             WHEN NEW.scope_outcome = 'approved_waiting'
             BEGIN SELECT RAISE(ABORT, 'stopped'); END;",
        )
    });
    daemon.says(None);
    let outcome = settle(&plugin, &id, "approve").unwrap();
    assert_eq!(outcome.transmission, TransmissionState::NotSent);
    daemon.says(Some(ScopeStatus::Live));
    assert_eq!(plugin.engine.retry_waiting_approvals(10), 0);
    assert!(plugin.approvals.reports().is_empty());

    runs_out(&plugin, &id);
    assert_eq!(plugin.engine.retry_waiting_approvals(10), 0);
    assert_eq!(plugin.approvals.reports(), told("approved_not_executed"));
    assert_eq!(sent(&plugin), 0);
}

/// Nobody approved this card, so it has nothing to say about a call. It ends by
/// itself at the same time.
#[test]
fn a_card_that_nobody_answered_is_not_told_about_its_end() {
    let plugin = plugin();
    let id = held(&plugin.engine, send("hello"));
    runs_out(&plugin, &id);
    assert_eq!(plugin.engine.retry_waiting_approvals(10), 0);
    assert!(plugin.approvals.reports().is_empty());
    assert!(plugin.approvals.withdrawn.lock().unwrap().is_empty());
}

#[test]
fn a_card_hears_that_its_approved_call_was_withdrawn() {
    let (plugin, _, _) = approved_without_an_answer("call-1");
    let scope = agent_scope("agent-a", true);
    let answer = plugin
        .engine
        .withdraw_call(&crate::withdraw::WithdrawCall {
            caller: "direct",
            call_key: "call-1",
            carrier: None,
            scope: Some(&scope),
            person_stopped: false,
        })
        .unwrap();
    assert_eq!(answer, crate::withdraw::WithdrawAnswer::Withdrawn);
    assert_eq!(plugin.approvals.reports(), told("approved_not_executed"));
    assert_eq!(plugin.engine.retry_waiting_approvals(10), 0);
    assert_eq!(sent(&plugin), 0);
}

/// Two attempts can meet on one approval. The one that finds it taken knows
/// nothing about the call, so it leaves the card to the other.
#[test]
fn an_attempt_that_lost_the_approval_says_nothing_about_the_call() {
    let (plugin, daemon, id) = approved_without_an_answer("call-1");
    let waiting = stored(&plugin, &id);
    daemon.says(Some(ScopeStatus::Live));
    retry(&plugin);
    let late = plugin
        .engine
        .dispatch_approved(waiting, "consent_card:card-1");
    assert!(!late.ended, "{:?}", late.result);
    assert_eq!(sent(&plugin), 1);
    assert_eq!(plugin.approvals.reports(), told("executed"));
}
