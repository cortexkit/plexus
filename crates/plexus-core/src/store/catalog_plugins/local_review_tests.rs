//! Accepting a local server's changed program: which tools come back, what
//! stays withdrawn, and what is kept about the program that was reviewed.

use super::*;
use crate::catalog::{CatalogReconciler, LocalMcpTransport};
use crate::governance::Denial;
use crate::mcp_remote::McpRemoteTransport;
use crate::mcp_route::{
    McpManagementReply, McpRouteError, McpRouteFrame, McpRoutePeer, McpRouteServedFrom,
    McpRouteTransport,
};
use crate::scope::{CallScope, ScopeDescription, ScopeReadError, ScopeReader, ScopeStatus};
use crate::storage::history_reports::ReportKind;
use crate::storage::target_rules::{NewTargetRule, RuleEffect, RuleHolder, RuleOrigin, RuleTarget};
use crate::storage::{ServerToolRow, ToolChoice, ToolRevision};
use crate::test_scratch::Scratch;
use crate::{
    AuthorizationRequest, GovernanceEngine, MockTransport, PolicyInput, StubCredentialSource,
};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

const SERVER: &str = "acme-files";
const ID: &str = "plugin-added__acme_files";
const AGENT: &str = "agent-a";
/// Values of the entry's variables, which must never be kept.
const SECRETS: [&str; 3] = [
    "first-plain-value",
    "second-plain-value",
    "apikey:mcp-env-acme-files:TOKEN",
];

fn hash(value: &Value) -> String {
    crate::jcs::sha256_hex(&crate::jcs::canonicalize(value).unwrap())
}

/// An entry with this program, whose variable `MODE` has this value.
fn entry(command: &str, mode: &str) -> Value {
    json!({"command": command, "args": ["--stdio"], "cwd": "/work", "env": {
        "MODE": {"value": mode}, "TOKEN": {"credential_ref": {"vault_ref": SECRETS[2]}}
    }})
}

fn first() -> Value {
    entry("npx", SECRETS[0])
}

fn changed() -> Value {
    entry("/usr/bin/npx", SECRETS[0])
}

fn settings(entry: &Value) -> LocalServerSettings {
    let reply = json!({"server": SERVER, "entry": entry, "server_digest": hash(entry)});
    crate::mcp_route::parse_server_entry(SERVER, &reply).unwrap()
}

fn tool(name: &str) -> Value {
    json!({"name": name, "inputSchema": {"type": "object"}, "annotations": {"readOnlyHint": false}})
}

/// An adapter that doesn't check digests, so it also lists a changed program.
struct Adapter {
    entry: Mutex<Value>,
    tools: Mutex<Vec<Value>>,
    /// The program can't be started, so nothing is listed.
    does_not_start: AtomicBool,
}

impl McpRoutePeer for Adapter {
    fn call(&self, _request: Value) -> Result<McpRouteFrame, McpRouteError> {
        if self.does_not_start.load(Ordering::SeqCst) {
            return Ok(McpRouteFrame::Error {
                code: "spawn_failed".into(),
                message: String::new(),
                detail: Some(json!({"cause": "exec"})),
            });
        }
        Ok(McpRouteFrame::Success {
            served_from: McpRouteServedFrom::Live,
            observed_at_ms: 1,
            spawn_elapsed_ms: None,
            payload: json!({"tools": *self.tools.lock().unwrap()}),
        })
    }

    fn management(&self, _request: Value) -> Result<McpManagementReply, McpRouteError> {
        let entry = self.entry.lock().unwrap().clone();
        Ok(McpManagementReply::Response(
            json!({"server": SERVER, "entry": entry, "server_digest": hash(&entry)}),
        ))
    }
}

struct Live;

fn head() -> CallScope {
    CallScope {
        owner: "reserved:prefrontal".into(),
        scope_ref: "head-1".into(),
        scope_epoch: 1,
        kind: Some("head".into()),
        parent: None,
        parent_state: None,
        agent_id: Some(AGENT.into()),
        delegates: true,
        owner_authorized: true,
        flow_id: None,
    }
}

impl ScopeReader for Live {
    fn describe(&self, _: &str, _: &str) -> Result<ScopeDescription, ScopeReadError> {
        Ok(ScopeDescription {
            parent: None,
            expires_at_ms: None,
            status: ScopeStatus::Live,
            owner_synced: true,
            owner_configured: true,
            live: Some(head()),
        })
    }
}

struct Server {
    engine: GovernanceEngine<StubCredentialSource, MockTransport>,
    store: Arc<PlexusStore>,
    reconciler: CatalogReconciler,
    adapter: Arc<Adapter>,
    scratch: Scratch,
}

impl Server {
    /// An added server that one Fonso may use, before its first list.
    fn added(tools: &[Value]) -> Self {
        let scratch = Scratch::database("local-review");
        let store = Arc::new(
            crate::test_scratch::open_store(&crate::storage::plexus_store_descriptor(
                scratch.path().to_str().unwrap(),
            ))
            .unwrap(),
        );
        let added = store
            .add_local_mcp(
                AddedLocalMcpManifest::new("Files", SERVER).unwrap(),
                &settings(&first()),
                &hash(&first()),
                InstallPicks {
                    review_id: "review".into(),
                    agent_ids: BTreeSet::from([AGENT.into()]),
                },
                |package| {
                    Some(format!(
                        "plugin:local.{}/v1",
                        package.strip_prefix("@local/plugin-")?.replace('-', "_")
                    ))
                },
            )
            .unwrap();
        assert!(matches!(added, AddLocalMcpOutcome::Added(_)));
        let adapter = Arc::new(Adapter {
            entry: Mutex::new(first()),
            tools: Mutex::new(tools.to_vec()),
            does_not_start: AtomicBool::new(false),
        });
        Self::over(scratch, store, adapter)
    }

    fn over(scratch: Scratch, store: Arc<PlexusStore>, adapter: Arc<Adapter>) -> Self {
        let route: Arc<LocalMcpTransport> = Arc::new(McpRouteTransport::new(
            Arc::clone(&adapter) as Arc<dyn McpRoutePeer>
        ));
        Self {
            engine: GovernanceEngine::new(
                Arc::clone(&store),
                Arc::new(StubCredentialSource::default()),
                Arc::new(MockTransport::default()),
            )
            .with_scope_reader(Arc::new(Live)),
            reconciler: CatalogReconciler::new(
                Arc::clone(&store),
                Arc::new(McpRemoteTransport::default()),
                Default::default(),
            )
            .with_route_transport(route),
            store,
            adapter,
            scratch,
        }
    }

    /// The same server after Plexus was started again.
    fn restarted(self) -> Self {
        let Self {
            engine,
            store,
            reconciler,
            adapter,
            scratch,
        } = self;
        drop((engine, reconciler, store));
        let descriptor = crate::storage::plexus_store_descriptor(scratch.path().to_str().unwrap());
        let store = Arc::new(crate::test_scratch::open_store(&descriptor).unwrap());
        Self::over(scratch, store, adapter)
    }

    fn listed(tools: &[Value]) -> Self {
        let server = Self::added(tools);
        server.list().unwrap();
        server
    }

    fn list(&self) -> Result<(), String> {
        self.reconciler
            .health_probe_connection(OWNER, ID, &StubCredentialSource::default())
            .map(|_| ())
            .map_err(|error| error.to_string())
    }

    fn offers(&self, tools: &[Value]) {
        *self.adapter.tools.lock().unwrap() = tools.to_vec();
    }

    /// The adapter's settings change, and Plexus reads the entry.
    fn sees(&self, entry: &Value) -> LocalEntryObservation {
        *self.adapter.entry.lock().unwrap() = entry.clone();
        self.store
            .observe_local_server_entry(OWNER, ID, &settings(entry))
            .unwrap()
    }

    fn accept(&self, entry: &Value) -> AcceptLocalChange {
        let actor = AuditActor {
            kind: "operator_app",
            principal: OWNER,
        };
        self.store
            .accept_local_server_change(OWNER, ID, &hash(entry), actor)
            .unwrap()
    }

    fn approve(&self, name: &str) {
        let tool = ToolRevision {
            name: name.into(),
            revision: self.tool(name).revision,
        };
        self.store
            .approve_server_tools_as(OWNER, ID, &[tool], true)
            .unwrap()
            .unwrap();
    }

    fn tool(&self, name: &str) -> ServerToolRow {
        self.store
            .server_tools(OWNER, ID)
            .unwrap()
            .unwrap()
            .into_iter()
            .find(|row| row.name == name)
            .unwrap_or_else(|| panic!("{name} is not listed"))
    }

    fn status(&self, name: &str) -> &'static str {
        self.tool(name).status
    }

    fn listing(&self) -> String {
        self.store
            .server_tools_listing(OWNER, ID)
            .unwrap()
            .unwrap()
            .listing
    }

    fn row(&self) -> Value {
        let overview = self.store.connections_overview(0, false).unwrap();
        serde_json::to_value(overview).unwrap()["connections"][0].clone()
    }

    fn text(&self, sql: &str) -> String {
        self.store
            .sql_for_test(|conn| conn.query_row(sql, [], |row| row.get(0)))
    }

    fn call(&self, name: &str) -> Result<(), Denial> {
        self.engine
            .authorize(
                AuthorizationRequest::new(PLUGIN_CARRIER, ID, name, json!({}))
                    .with_scope(head())
                    .with_attributed_agent(AGENT),
            )
            .map(|_| ())
    }

    fn asks(&self, name: &str) -> bool {
        matches!(self.call(name), Err(Denial::ActionRequestCreated { .. }))
    }

    /// "Always allow" as a rule for `edit` and as a setting for `send`, and an
    /// open request for `other`.
    fn allow(&self) {
        self.store
            .add_target_rule(
                OWNER,
                ID,
                &NewTargetRule {
                    holder: RuleHolder::AnyLocal,
                    action: "edit".into(),
                    target: RuleTarget::Action,
                    effect: RuleEffect::Allow,
                    made_by: RuleOrigin::App,
                },
            )
            .unwrap();
        self.store
            .insert_policy(&PolicyInput {
                policy_id: "allow-send".into(),
                principal: OWNER.into(),
                connection_id: ID.into(),
                action_selector: "send".into(),
                effect: "allow".into(),
                expires_at: None,
            })
            .unwrap();
        self.call("edit").unwrap();
        self.call("send").unwrap();
        assert!(self.asks("other"));
        assert_eq!(self.open_requests(), "1");
    }

    fn open_requests(&self) -> String {
        self.text("SELECT CAST(count(*) AS TEXT) FROM action_requests WHERE status='pending'")
    }
}

#[test]
fn accepting_brings_back_only_tools_in_the_form_approved_before() {
    let server = Server::listed(&["same", "schema", "marks", "off", "redefined"].map(tool));
    let choice = ToolChoice {
        name: "off",
        off: Some(true),
        label: None,
        revision: None,
    };
    server
        .store
        .set_server_tool(OWNER, ID, choice, "desktop")
        .unwrap()
        .unwrap();
    // Held before the program changes: another definition, a tool that nobody
    // approved, and one that returns credentials.
    let mut redefined = tool("redefined");
    redefined["inputSchema"]["properties"] = json!({"path": {"type": "string"}});
    let secret = tool("get_connection_string");
    let mut present = ["same", "schema", "marks", "off", "waiting"]
        .map(tool)
        .to_vec();
    present.extend([redefined, secret]);
    server.offers(&present);
    server.list().unwrap();
    for name in ["redefined", "waiting", "get_connection_string"] {
        assert_eq!(server.status(name), "held", "{name}");
    }

    // This adapter lists the changed program, too, and everything it has waits.
    present[1]["inputSchema"]["required"] = json!(["path"]);
    present[2]["annotations"]["readOnlyHint"] = json!(true);
    present.push(tool("new"));
    server.offers(&present);
    assert_eq!(server.sees(&changed()), LocalEntryObservation::Changed);
    assert!(server.list().is_err());
    assert_eq!(server.status("same"), "held");

    // This adapter also listed the changed program before it was accepted. That
    // list doesn't count: the one after the acceptance decides.
    assert_eq!(server.accept(&changed()), AcceptLocalChange::Accepted);
    for listed in [false, true] {
        if listed {
            server.list().unwrap();
        }
        let same = if listed { "active" } else { "held" };
        assert_eq!(server.status("same"), same);
        assert_eq!(server.status("off"), "off");
        for name in ["schema", "marks", "redefined", "waiting", "new"] {
            assert_eq!(server.status(name), "held", "{name}");
        }
        assert_eq!(
            server.tool("get_connection_string").held_reason.as_deref(),
            Some("credential_returning_tool")
        );
    }
    let audit =
        "SELECT actor || ' ' || decision FROM audit_journal WHERE action='accept_mcp_change'";
    assert_eq!(server.text(audit), "operator_app allow");
}

/// The accepted program's tools have the names of the earlier ones, but nobody
/// knows what they do before the program lists them. Here the read tool `look`
/// changes data in the accepted program: no call to it may be allowed at any
/// moment, also when the list fails and after a restart.
#[test]
fn an_accepted_program_is_not_called_before_its_own_list_was_read() {
    let mut look = tool("look");
    look["annotations"]["readOnlyHint"] = json!(true);
    let server = Server::listed(&[look, tool("same")]);
    server.call("look").unwrap();
    // As with an adapter that checks digests, the changed program isn't listed.
    server.sees(&changed());
    assert_eq!(server.accept(&changed()), AcceptLocalChange::Accepted);
    assert!(server.call("look").is_err(), "before the list");
    server.adapter.does_not_start.store(true, Ordering::SeqCst);
    assert!(server.list().is_err());
    assert_eq!(server.listing(), "failed");
    assert!(server.call("look").is_err(), "after a failed list");
    let server = server.restarted();
    assert!(server.call("look").is_err(), "after a restart");
    assert_eq!(server.status("look"), "held");
    server.adapter.does_not_start.store(false, Ordering::SeqCst);
    server.offers(&["look", "same"].map(tool));
    server.list().unwrap();
    assert!(server.call("look").is_err(), "it changes data now");
    assert_eq!(server.status("look"), "held");
    assert_eq!(server.status("same"), "active");
}

/// The accepted program is replaced before it listed anything, and comes back.
/// Its tools are as unknown as before.
#[test]
fn a_program_that_never_listed_its_tools_brings_none_back() {
    let server = Server::listed(&[tool("same")]);
    server.sees(&changed());
    assert_eq!(server.accept(&changed()), AcceptLocalChange::Accepted);
    server.sees(&entry("/opt/npx", SECRETS[0]));
    assert_eq!(server.sees(&changed()), LocalEntryObservation::Restored);
    assert_eq!(server.status("same"), "held");
    server.list().unwrap();
    assert_eq!(server.status("same"), "active");
}

#[test]
fn a_tool_missing_from_the_changed_programs_list_is_not_held_when_it_returns() {
    let server = Server::listed(&["same", "away"].map(tool));
    server.offers(&[tool("same")]);
    server.sees(&changed());
    assert!(server.list().is_err());
    assert_eq!(server.accept(&changed()), AcceptLocalChange::Accepted);
    server.list().unwrap();
    server.offers(&["same", "away"].map(tool));
    server.list().unwrap();
    assert_eq!(server.status("away"), "active");
}

/// The entry changes once more between the person's yes and the write.
#[test]
fn a_digest_that_is_not_the_recorded_one_accepts_nothing() {
    let server = Server::listed(&[tool("same")]);
    server.sees(&changed());
    let later = entry("/opt/npx", SECRETS[0]);
    server.sees(&later);
    assert_eq!(server.accept(&changed()), AcceptLocalChange::ServerChanged);
    assert_eq!(server.status("same"), "held");
    assert!(server.row().get("change").is_some());
    assert_eq!(server.accept(&later), AcceptLocalChange::Accepted);
    assert_eq!(server.accept(&later), AcceptLocalChange::Unchanged);
    assert!(server.row().get("change").is_none());
}

#[test]
fn the_reviewed_program_back_brings_back_its_tools_and_every_permission() {
    let server = Server::listed(&["edit", "send", "other", "off", "schema"].map(tool));
    server.allow();
    let choice = ToolChoice {
        name: "off",
        off: Some(true),
        label: None,
        revision: None,
    };
    server
        .store
        .set_server_tool(OWNER, ID, choice, "desktop")
        .unwrap()
        .unwrap();
    let mut other_schema = tool("schema");
    other_schema["inputSchema"]["required"] = json!(["path"]);
    let mut present = ["edit", "send", "other", "off"].map(tool).to_vec();
    present.push(other_schema);
    server.offers(&present);
    server.sees(&changed());
    assert!(server.list().is_err());
    assert!(server.call("edit").is_err(), "held while it isn't accepted");

    assert_eq!(server.sees(&first()), LocalEntryObservation::Restored);
    for name in ["edit", "send", "other"] {
        assert_eq!(server.status(name), "active", "{name}");
    }
    assert_eq!(server.status("off"), "off");
    assert_eq!(server.status("schema"), "held");
    server.call("edit").unwrap();
    server.call("send").unwrap();
    assert_eq!(server.open_requests(), "1");
    assert!(server.row().get("change").is_none());
    // `schema` was last seen as the changed program defines it. The reviewed
    // program's list shows the approved form again.
    server.offers(&["edit", "send", "other", "off", "schema"].map(tool));
    server.list().unwrap();
    assert_eq!(server.status("schema"), "active");
}

#[test]
fn approving_one_tool_leaves_the_others_held_at_every_later_list() {
    let server = Server::listed(&["edit", "other"].map(tool));
    server.sees(&changed());
    server.approve("edit");
    for _ in 0..2 {
        server.list().unwrap();
        assert_eq!(server.sees(&changed()), LocalEntryObservation::Unchanged);
        assert_eq!(server.status("edit"), "active");
        assert_eq!(server.status("other"), "held");
    }
}

/// The person approves one tool of a changed program and leaves the others held.
/// Another change of the settings and the way back don't undo that, also not for
/// a tool that the program doesn't offer at the moment.
#[test]
fn a_tool_left_held_stays_held_after_another_change_and_back() {
    let tools = ["edit", "other", "away"].map(tool);
    let server = Server::listed(&tools);
    server.offers(&tools[..2]);
    server.sees(&changed());
    server.approve("edit");
    server.list().unwrap();
    server.sees(&entry("/opt/npx", SECRETS[0]));
    assert_eq!(server.status("edit"), "held");
    let server = server.restarted();
    assert_eq!(server.sees(&changed()), LocalEntryObservation::Restored);
    assert_eq!(server.status("edit"), "active");
    assert_eq!(server.status("other"), "held");
    server.offers(&tools);
    server.list().unwrap();
    assert_eq!(server.status("edit"), "active");
    assert_eq!(server.status("other"), "held");
    assert_eq!(server.status("away"), "held");
}

/// A changed program that hasn't listed its tools shows the ones of the program
/// before. An approved one is active once the program lists it in that form.
#[test]
fn an_approved_tool_waits_for_the_list_of_an_unlisted_program() {
    let server = Server::listed(&["edit", "send", "other"].map(tool));
    server.sees(&changed());
    // One after the other, as a person approves them on the page.
    for name in ["edit", "send"] {
        server.approve(name);
        assert_eq!(server.listing(), "pending");
        assert_eq!(server.status(name), "held");
    }
    let mut send = tool("send");
    send["inputSchema"]["required"] = json!(["path"]);
    server.offers(&[tool("edit"), send, tool("other")]);
    server.list().unwrap();
    assert_eq!(server.status("edit"), "active");
    assert_eq!(server.status("send"), "held");
    assert_eq!(server.status("other"), "held");
    // The program is listed now, so an approval counts at once.
    server.approve("send");
    assert_eq!(server.status("send"), "active");
}

/// A server whose change an older version recorded: nothing says which of its
/// tools the person had left held, so accepting the program frees none.
#[test]
fn tools_that_an_older_version_held_wait_for_an_approval() {
    let server = Server::listed(&[tool("same")]);
    server.sees(&changed());
    server.store.sql_for_test(|conn| {
        conn.execute("UPDATE catalog_actions SET tool_return_digest=NULL", [])
    });
    assert_eq!(server.accept(&changed()), AcceptLocalChange::Accepted);
    server.list().unwrap();
    assert_eq!(server.status("same"), "held");
}

/// "Always allow" was given for the earlier program. Both ways of accepting the
/// new one withdraw it, whether the tools changed or not.
#[test]
fn removal_history_change_reports_only_the_rules_withdrawn_for_that_program() {
    use crate::storage::history_reports::{PressPlace, RuleNames};
    let server = Server::listed(&[tool("edit")]);
    let mut ids = Vec::new();
    for (action, effect) in [
        ("edit", RuleEffect::Allow),
        ("edit", RuleEffect::Deny),
        ("*", RuleEffect::Allow),
    ] {
        let row = server
            .store
            .add_target_rule(
                OWNER,
                ID,
                &NewTargetRule {
                    holder: RuleHolder::Agent(AGENT.into()),
                    action: action.into(),
                    target: RuleTarget::Action,
                    effect,
                    made_by: RuleOrigin::App,
                },
            )
            .unwrap();
        let crate::storage::target_rules::AddRuleOutcome::Applied(id) = row else {
            panic!("expected a local rule: {row:?}")
        };
        ids.push(id);
    }
    server.sees(&changed());
    let now = now_ms();
    let expected = crate::permissions::list_connection_rules(&server.store, ID, now)
        .unwrap()
        .into_iter()
        .find(|row| row.rule().rule_id == ids[0])
        .unwrap()
        .to_wire(Some("Cedar"), None);
    let mut names = RuleNames::default();
    names.agents.insert(AGENT.into(), "Cedar".into());
    assert_eq!(
        server
            .store
            .accept_local_server_change_with_history(
                OWNER,
                ID,
                &hash(&changed()),
                AuditActor {
                    kind: "operator_app",
                    principal: OWNER
                },
                Some((PressPlace::ThisComputer, &names)),
            )
            .unwrap(),
        AcceptLocalChange::Accepted
    );
    let pending = server
        .store
        .first_history_report(ReportKind::Removed, now_ms())
        .unwrap()
        .unwrap();
    let body: Value = serde_json::from_str(&pending.body).unwrap();
    assert_eq!(body["pressed"], "server_change_accepted");
    assert_eq!(body["rows"], json!([expected]));
    let kept: BTreeSet<_> = server
        .store
        .list_target_rules(OWNER, Some(ID))
        .unwrap()
        .into_iter()
        .map(|row| row.rule_id)
        .collect();
    assert_eq!(kept, ids[1..].iter().cloned().collect());
}

#[test]
fn an_always_allow_from_before_an_accepted_change_is_gone() {
    for accept_the_program in [true, false] {
        let server = Server::listed(&["edit", "send", "other"].map(tool));
        server.allow();
        server.sees(&changed());
        if accept_the_program {
            assert_eq!(server.accept(&changed()), AcceptLocalChange::Accepted);
        } else {
            for name in ["edit", "send", "other"] {
                server.approve(name);
            }
        }
        server.list().unwrap();
        assert_eq!(server.open_requests(), "0", "{accept_the_program}");
        for name in ["edit", "send"] {
            assert_eq!(server.status(name), "active");
            assert!(server.asks(name), "{name}, {accept_the_program}");
        }
        assert!(server
            .store
            .list_target_rules(OWNER, Some(ID))
            .unwrap()
            .is_empty());
    }
}

fn holds_rows(path: &std::path::Path) -> bool {
    let name = path.to_string_lossy();
    [".db", "-wal", ".jsonl"]
        .iter()
        .any(|end| name.ends_with(end))
}

#[test]
fn the_overview_names_what_differs_and_no_value_is_kept_anywhere() {
    let server = Server::listed(&[tool("same")]);
    let log = crate::test_log_capture::capture_logs(|| {
        let mut moved = changed();
        moved["cwd"] = json!("/elsewhere");
        moved["timeout_ms"] = json!(5);
        let mut fewer = first();
        fewer["env"] = json!({"MODE": {"value": SECRETS[0]}});
        fewer.as_object_mut().unwrap().remove("cwd");
        for (present, differs) in [
            (changed(), json!(["command"])),
            (entry("npx", SECRETS[1]), json!(["env"])),
            (moved, json!(["command", "cwd", "timeout_ms"])),
            (fewer, json!(["cwd", "env"])),
        ] {
            server.sees(&present);
            assert_eq!(
                server.row()["change"],
                json!({
                    "reviewed": {"command": "npx", "args": ["--stdio"], "env_names": ["MODE", "TOKEN"]},
                    "differs": differs,
                })
            );
        }
        let only_value = entry("npx", SECRETS[1]);
        server.sees(&only_value);
        assert_eq!(server.accept(&only_value), AcceptLocalChange::Accepted);
        // The accepted entry is the one that the next change is compared with.
        server.sees(&first());
        assert_eq!(server.row()["change"]["differs"], json!(["env"]));
    });
    let kept = format!("{log}{}", server.row());
    let mut forbidden: Vec<String> = SECRETS.map(str::to_owned).to_vec();
    for entry in [first(), entry("npx", SECRETS[1])] {
        forbidden.push(hash(&entry["env"]));
        for value in entry["env"].as_object().unwrap().values() {
            forbidden.push(hash(value));
        }
    }
    forbidden.extend(SECRETS.map(|value| crate::jcs::sha256_hex(value.as_bytes())));
    // Every file of the store: the database, its write-ahead log, and the
    // journals beside it.
    let mut files = 0;
    for file in std::fs::read_dir(server.scratch.path().parent().unwrap()).unwrap() {
        let path = file.unwrap().path();
        if !path.is_file() {
            continue;
        }
        let bytes = match std::fs::read(&path) {
            Ok(bytes) => bytes,
            // Windows lets nobody read the parts of a file that are locked, as in
            // the lease and in SQLite's shared memory. Neither holds rows.
            Err(_) if cfg!(windows) && !holds_rows(&path) => continue,
            Err(error) => panic!("{}: {error}", path.display()),
        };
        files += 1;
        for text in &forbidden {
            let found = bytes
                .windows(text.len())
                .any(|window| window == text.as_bytes());
            assert!(!found, "{text} is in {}", path.display());
        }
    }
    assert!(files > 0);
    for text in &forbidden {
        assert!(!kept.contains(text), "{text} is in {kept}");
    }
    let debug = format!("{:?}", settings(&first()));
    assert!(
        !debug.contains("MODE") && !debug.contains(SECRETS[0]),
        "{debug}"
    );
}

/// A server that an older version added has no row until its first change, and
/// a server whose change that version already recorded has none for the
/// reviewed program at all.
#[test]
fn a_server_from_an_older_version_shows_what_is_known() {
    let server = Server::listed(&[tool("same")]);
    let forget = || {
        server
            .store
            .sql_for_test(|conn| conn.execute("DELETE FROM local_server_reviews", []))
    };
    forget();
    server.sees(&changed());
    assert_eq!(
        server.row()["change"],
        json!({"reviewed": {"command": "npx", "args": ["--stdio"]}})
    );
    forget();
    assert_eq!(server.sees(&changed()), LocalEntryObservation::Unchanged);
    assert_eq!(server.row()["change"], json!({}));
    assert_eq!(server.accept(&changed()), AcceptLocalChange::Accepted);
    server.sees(&first());
    assert_eq!(server.row()["change"]["differs"], json!(["command"]));
}

/// Versions before migration 111 refuse a record with members they don't know.
#[test]
fn the_connections_record_keeps_its_members_and_an_older_version_opens_the_store() {
    let server = Server::listed(&[tool("same")]);
    server.sees(&changed());
    let record: Value =
        serde_json::from_str(&server.text("SELECT transport_config FROM connections")).unwrap();
    assert_eq!(
        record,
        json!({
            "server": SERVER, "command": "/usr/bin/npx", "args": ["--stdio"],
            "server_digest": hash(&changed()), "reviewed_digest": hash(&first()),
        })
    );
    let descriptor =
        crate::storage::plexus_store_descriptor(server.scratch.path().to_str().unwrap());
    drop(server.engine);
    drop(server.reconciler);
    drop(server.store);
    let before: Vec<_> = crate::MIGRATIONS
        .iter()
        .take_while(|migration| migration.version < 111)
        .copied()
        .collect();
    let older = cortexkit_store::open_sqlite(&descriptor).unwrap();
    older.migrate("plexus", &before).unwrap();
}

/// A list that was asked for before the person's yes ends after it. Its answer
/// is about the program that wasn't accepted, so it holds nothing again and
/// doesn't count as the list that the acceptance waits for.
#[test]
fn an_answer_from_before_the_acceptance_changes_nothing() {
    let server = Server::listed(&[tool("same")]);
    server.sees(&changed());
    let LocalServer::Record(before) = server.store.local_server(OWNER, ID).unwrap() else {
        panic!("local record");
    };
    assert_eq!(server.accept(&changed()), AcceptLocalChange::Accepted);
    assert_eq!(server.listing(), "pending");
    let address = before.tool_listing_address();
    assert!(!server
        .store
        .hold_local_server_after_failed_listing(OWNER, ID, &address, "server_changed")
        .unwrap());
    assert!(!server
        .store
        .mark_tool_listing_failed(OWNER, ID, Some(&address), None, &json!({}))
        .unwrap());
    assert!(server
        .store
        .reconcile_server_tools(OWNER, ID, &address, None, &[], true)
        .is_err());
    assert_eq!(server.listing(), "pending");
    assert_eq!(server.status("same"), "held");
    assert_eq!(server.row()["state"], "active");
    server.list().unwrap();
    assert_eq!(server.listing(), "listed");
    assert_eq!(server.status("same"), "active");
}
