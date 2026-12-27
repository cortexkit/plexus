//! The whole way for a tool that the service leaves out of its list: the row,
//! the call, the card, the new sign-in and the list that is read after it.

use super::*;
use plexus_core::invoke_audit::InvokeAuditFilter;

const PLUGIN: &str = "@cortexkit/plugin-sentry";
const SENTRY: &str = "plugin-cortexkit__sentry";
const ADDRESS: &str = "https://mcp.sentry.dev/mcp";
const SENTRY_SIGN_IN: &str = "oauth:mcp:mcp.sentry.dev";
/// Both need "Triage Issues".
const UPDATE: &str = "sentry_update_issue";
const NOTE: &str = "sentry_add_issue_note";
/// Needs "Manage Projects & Teams".
const RULE: &str = "sentry_create_alert_rule";
/// What Sentry lists after a sign-in with the ticks its page starts with.
const FEW: [&str; 2] = ["get_issue_details", "search_issues"];
const MARK: &str = "Needs more access; using it asks the person.";

/// One release of the plugin, as our catalog signed it.
struct Release {
    version: &'static str,
    package: &'static str,
    address: &'static str,
    /// Reviewed exceptions for tools of the server.
    baseline: Value,
}

const FIRST: Release = Release {
    version: "1.0.0",
    package: PLUGIN,
    address: ADDRESS,
    baseline: Value::Null,
};

fn install_release(store: &PlexusStore, release: &Release) {
    let slug = release.package.split_once("plugin-").unwrap().1;
    let baseline = match &release.baseline {
        Value::Null => json!([]),
        baseline => baseline.clone(),
    };
    let manifest = plexus_core::ingest_value(json!({
        "schema_version":1, "key":format!("cortexkit__{slug}"), "name":"Sentry",
        "description":"Plugin fixture", "tier":"S2", "reuse_path":"mcp_direct",
        "reuse_rationale":"Local fixture",
        "transport":{"kind":"mcp_remote","url":release.address}, "tools":"from_server",
        "auth":{"mode":"oauth","oauth":{"profile_id":"mcp"}},
        "credential_bindings":[{"ref_role":"access_token","placement":"header","key":"Authorization","prefix":"Bearer ","required":true}],
        "resource_filters":{"required":[],"optional":[],"write_enabling":[]},
        "actions_baseline":baseline,
        "defaults":{"ask_first_risk":["write"]}, "availability":"ga",
    }))
    .unwrap();
    let access = PluginPackageAccess {
        capability: PluginCapability {
            tag: format!("plugin:cortexkit.{slug}/v1"),
            title: "Sentry".into(),
            summary: "Finds what goes wrong in your apps.".into(),
            guide: "Work with Sentry.".into(),
        },
        tool_names: BTreeSet::new(),
        picks: Some(InstallPicks {
            review_id: format!("review {}", release.version),
            agent_ids: [CEDAR, BIRCH].map(String::from).into(),
        }),
    };
    let plugin = ReviewedPlugin {
        package: release.package.into(),
        version: release.version.into(),
        manifest_sha256: format!("{slug}:{}", release.version),
        archive_sha256: "archive".into(),
        key_provider: None,
        scopes: Default::default(),
        manifest,
    };
    let installed = store.catalog_plugin_installs().unwrap();
    let kept = installed.iter().map(|row| row.package.as_str());
    store
        .apply_catalog_plugins_with_access(
            "install",
            &[plugin],
            &kept.filter(|package| *package != release.package).collect(),
            &BTreeMap::from([(release.package.to_owned(), access)]),
        )
        .unwrap();
}

/// The vault's recorded listing, with its one sign-in moved to `address`.
fn sentry_listing(id: &str, address: &str) -> Value {
    let mut listing = listing("more_access_added", "listings_before");
    let row = &mut listing["result"]["credentials"][0];
    row["id"] = json!(id);
    row["resource"] = json!(address);
    row["scopes"] = json!(["event:read", "org:read"]);
    listing
}

impl Rig {
    fn sentry() -> Self {
        Self::hiding(&FIRST)
    }

    /// An installed plugin whose service lists `FEW` with the first sign-in.
    fn hiding(release: &Release) -> Self {
        let mut rig = Self::without_plugin(sentry_listing(SENTRY_SIGN_IN, release.address));
        rig.connection = SENTRY;
        rig.service_lists(&FEW);
        install_release(rig.state.store(), release);
        rig.list();
        rig
    }

    fn service_lists(&self, names: &[&str]) {
        self.service.lock().unwrap().listed = set(names);
    }

    fn list_reads(&self) -> usize {
        self.service.lock().unwrap().list_reads
    }

    /// Sign in again; the service then lists `FEW` and `more`.
    fn sign_in_with(&self, more: &[&str]) {
        self.service_lists(&[&FEW, more].concat());
        self.sign_in(&["event:read", "org:read"]);
    }

    /// The probe of a pass, long after the last reading of the list.
    fn probe(&self) {
        blocking_section(|| crate::test_support::run_health_probes(&self.state));
    }

    /// The same, while the service takes its time: the probe has asked, and the
    /// answer it will get is ready.
    fn slow_probe(&self) -> (tokio::task::JoinHandle<()>, HeldAnswer) {
        let (held, answers) = std::sync::mpsc::channel();
        self.service.lock().unwrap().holds_list = Some(held);
        let state = self.state.clone();
        let probe =
            tokio::task::spawn_blocking(move || crate::test_support::run_health_probes(&state));
        let answer = blocking_section(|| answers.recv_timeout(crate::bounded::HANG_GUARD).unwrap());
        (probe, answer)
    }

    /// The tools that a call can reach.
    fn active_tools(&self) -> BTreeSet<String> {
        let actions = self.state.store().list_catalog_actions(OWNER, SENTRY);
        actions.unwrap().into_iter().map(|tool| tool.name).collect()
    }

    async fn catalog(&self, agent: &str) -> Value {
        self.catalog_with(run_of(agent), CallMode::Codemode, json!({}))
            .await
    }

    async fn catalog_with(&self, scope: ScopeStamp, mode: CallMode, arguments: Value) -> Value {
        let request = json!({"name":"tool.catalog","arguments":arguments});
        let reply = self.request_on(scope, mode, &request).await;
        assert!(reply["tools"].is_array(), "{reply}");
        reply
    }

    /// The rows of hidden tools that Cedar's code program sees.
    async fn marked(&self) -> Vec<String> {
        marked(&self.catalog(CEDAR).await)
    }

    async fn generation(&self) -> String {
        self.catalog(CEDAR).await["generation"]
            .as_str()
            .unwrap()
            .to_owned()
    }

    fn switch(&self, on: bool) {
        let store = self.state.store();
        assert!(store.set_ask_for_access(SENTRY, on, now_ms()).unwrap());
    }

    fn prompt(&self) -> String {
        let filing = filed(&self.approvals);
        filing["params"]["prompt"].as_str().unwrap().to_owned()
    }

    fn fact(&self, index: usize) -> String {
        let filing = filed(&self.approvals);
        filing["params"]["facts"][index]["value"]
            .as_str()
            .unwrap()
            .to_owned()
    }
}

fn row<'a>(catalog: &'a Value, name: &str) -> Option<&'a Value> {
    let tools = catalog["tools"].as_array().unwrap();
    tools.iter().find(|tool| tool["name"] == name)
}

fn marked(catalog: &Value) -> Vec<String> {
    let tools = catalog["tools"].as_array().unwrap();
    tools
        .iter()
        .filter(|tool| {
            let description = tool["description"].as_str().unwrap_or_default();
            description.ends_with(MARK)
        })
        .map(|tool| tool["name"].as_str().unwrap().to_owned())
        .collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_hidden_tool_brings_the_card_until_the_service_lists_it() {
    let mut rig = Rig::sentry();
    assert_eq!(
        rig.list_reads(),
        1,
        "read at once, not with the next minute"
    );
    let catalog = rig.catalog(CEDAR).await;
    let hidden = row(&catalog, UPDATE).unwrap();
    assert_eq!(
        hidden["capabilities"],
        json!(["plugin:cortexkit.sentry/v1"])
    );
    assert_eq!(hidden["modes"], json!(["codemode"]));
    assert_eq!(hidden.get("read_only"), None);
    let search = row(&catalog, "sentry_search_issues").unwrap();
    pin(
        "catalog-hidden-tool.json",
        json!({"tools": [hidden, search]}),
    );
    // The search by plugin finds the same rows.
    let found = rig
        .catalog_with(
            run_of(CEDAR),
            CallMode::Codemode,
            json!({"preset":"head","params":{"tools":["plugin:cortexkit.sentry/v1"]}}),
        )
        .await;
    assert_eq!(row(&found, UPDATE), Some(hidden));
    assert_eq!(marked(&found), marked(&catalog));

    let refusal = rig.call(CEDAR, UPDATE).await;
    let error = &refusal["structuredContent"];
    assert_eq!(error["message"], "Sentry needs more access for this: Triage Issues. The person was asked. You'll be told when it's there; don't repeat the call before that.", "{refusal}");
    assert_eq!(error["transmission"], "not_sent");
    assert_eq!(error["retryable"], false);
    assert_eq!(
        error["detail"],
        json!({"connection_id":SENTRY,"scopes":["Triage Issues"],"card":"filed"})
    );
    pin("refusal-hidden-tool.json", refusal);
    let filter = InvokeAuditFilter {
        agent_id: Some(CEDAR),
        ..Default::default()
    };
    let rows = rig.state.store().invoke_audit_rows(OWNER, filter).unwrap();
    let page = serde_json::to_value(rows.render(&Default::default())).unwrap();
    let tried = &page["entries"][0];
    assert_eq!(tried["reason_code"], "needs_more_access", "{page}");
    assert_eq!(tried["action_label"], "update_issue");
    assert_eq!(tried["verdict_code"], "refused");

    rig.pass(false, 0).await;
    let card = filed(&rig.approvals);
    assert_eq!(card["params"]["sign_in"]["scopes"], json!(["event:write"]));
    assert_eq!(card["params"]["sign_in"]["resource"], ADDRESS);
    assert_eq!(rig.fact(0), "Triage Issues");
    assert_eq!(
        rig.fact(2),
        "Tick “Triage Issues”, and again what you allowed before. The page may not remember it."
    );
    assert!(rig.prompt().starts_with(
        "Cedar wants to use “Update issue” in Sentry. The sign-in doesn't allow that yet."
    ));
    pin("card-hidden-tool-filed.json", card);
    let desktop = crate::connections_app_tests::AppRoute::desktop(&rig.state).await;
    let (_, overview) = desktop.call("connections.overview", json!({})).await;
    assert_eq!(
        overview["connections"][0]["needs_access"]["scopes"],
        json!(["Triage Issues"])
    );
    pin("overview-hidden-tool.json", overview);

    // Signed in without the tick.
    rig.sign_in_with(&[]);
    assert_eq!(rig.list_reads(), 2);
    rig.pass(false, 0).await;
    assert!(rig.prompt().starts_with(
        "You signed in at Sentry, but this isn't ticked there yet: Triage Issues. Cedar wants"
    ));
    pin("card-hidden-tool-not-ticked.json", filed(&rig.approvals));
    assert_eq!(rig.approvals.states(), ["pending"], "the same card");

    // Birch wants a tool that needs another choice.
    assert_eq!(rig.refused(BIRCH, RULE).await, "filed");
    rig.pass(false, 0).await;
    assert_eq!(rig.fact(0), "Manage Projects & Teams\nTriage Issues");
    pin("card-hidden-tool-extended.json", filed(&rig.approvals));
    assert_eq!(rig.published(), [] as [Value; 0]);

    // One of the two is there now, and the card names the other.
    rig.sign_in_with(&["update_issue"]);
    rig.pass(false, 0).await;
    assert_eq!(rig.fact(0), "Manage Projects & Teams");
    pin("card-hidden-tool-one-left.json", filed(&rig.approvals));
    // Cedar has what it asked for, and only Birch still waits.
    let told = rig.published();
    assert_eq!(told.len(), 1, "{told:?}");
    assert_eq!(told[0]["agent_id"], CEDAR);
    assert_eq!(told[0]["permissions"], json!(["Triage Issues"]));
    assert_eq!(told[0]["cause"], "access_added");
    pin("event-hidden-tool-added.json", sentry_event(&told[0]));
    rig.sign_in_with(&["update_issue", "create_alert_rule"]);
    rig.pass(false, 0).await;
    assert_eq!(rig.approvals.states(), ["withdrawn"]);
    assert_eq!(rig.approvals.cards()[0]["withdrawn_reason"], "access_added");
    let told = rig.published();
    assert_eq!(told.last().unwrap()["agent_id"], BIRCH, "{told:?}");
    assert_eq!(
        told.last().unwrap()["permissions"],
        json!(["Manage Projects & Teams"])
    );

    // An ordinary tool now, which asks before it changes data like any other.
    let catalog = rig.catalog(CEDAR).await;
    let listed = row(&catalog, UPDATE).unwrap();
    assert!(!listed["description"].as_str().unwrap().ends_with(MARK));
    assert!(!marked(&catalog).contains(&UPDATE.to_owned()));
    assert_eq!(rig.service.lock().unwrap().called, [] as [&str; 0]);
    assert_eq!(rig.pass(true, 0).await, None, "nothing is left to do");
}

fn sentry_event(body: &Value) -> Value {
    let headers: BTreeMap<_, _> =
        crate::bus::plugin_access_headers(body["agent_id"].as_str().unwrap(), PLUGIN)
            .unwrap()
            .into();
    json!({"event": plexus_core::event_key::PLUGIN_ACCESS_CHANGED, "version": 1,
        "headers": headers, "body": body})
}

/// The same way with this program started anew before every step.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_restart_between_any_two_steps_keeps_a_hidden_tools_request() {
    let mut rig = Rig::sentry();
    rig.restart();
    assert_eq!(rig.list_reads(), 1, "the list was read with this sign-in");
    assert!(rig.marked().await.contains(&UPDATE.to_owned()));
    assert_eq!(rig.refused(CEDAR, UPDATE).await, "filed");
    rig.restart();
    rig.pass(true, 0).await;
    rig.restart();
    rig.pass(true, 0).await;
    assert_eq!(rig.approvals.calls(CONSENT_REQUEST).len(), 1);

    // The sign-in arrives while this program is away.
    let mut listing = rig.vault.0.lock().unwrap().clone();
    listing["result"]["credentials"][0]["signed_in_at_ms"] = json!(1_755_000_060_000_i64);
    rig.set_vault(listing);
    rig.restart();
    assert_eq!(rig.list_reads(), 2);
    rig.restart();
    rig.pass(true, 0).await;
    assert!(rig.prompt().contains("isn't ticked there yet"));
    rig.restart();
    rig.pass(true, 0).await;
    assert_eq!(rig.approvals.calls(CONSENT_REQUEST).len(), 2);

    rig.approvals.away(true);
    rig.sign_in_with(&["update_issue"]);
    rig.restart();
    assert!(rig.pass(true, 0).await.is_some());
    rig.approvals.away(false);
    rig.restart();
    rig.pass(true, 0).await;
    rig.restart();
    rig.pass(true, 0).await;
    assert_eq!(rig.approvals.states(), ["withdrawn"]);
    assert_eq!(rig.approvals.calls(CONSENT_WITHDRAW).len(), 1);
    assert_eq!(rig.published().len(), 1);
}

/// One permission that the service refused a call for and one hidden tool. The
/// vault says when the permission is there, the list says it for the tool.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_permission_and_a_hidden_tool_share_one_card() {
    let mut rig = Rig::sentry();
    rig.needs("search_issues", &["team:read"]);
    assert_eq!(rig.refused(CEDAR, "sentry_search_issues").await, "filed");
    assert_eq!(rig.refused(CEDAR, UPDATE).await, "filed");
    rig.pass(false, 0).await;
    assert_eq!(rig.approvals.calls(CONSENT_REQUEST).len(), 1);
    let card = filed(&rig.approvals);
    assert_eq!(rig.fact(0), "Triage Issues\nteam:read");
    assert_eq!(
        rig.fact(2),
        "Tick what is missing, and again what you allowed before. The page may not remember it."
    );
    assert_eq!(
        card["params"]["sign_in"]["scopes"],
        json!(["event:read", "event:write", "org:read", "team:read"])
    );
    pin("card-hidden-tool-and-permission.json", card);
    assert_eq!(
        rig.overview_row()["needs_access"]["scopes"],
        json!(["Triage Issues", "team:read"])
    );

    // The permission is there, and the list can't be read yet.
    rig.service.lock().unwrap().list_fails = true;
    rig.sign_in(&["event:read", "org:read", "team:read"]);
    rig.pass(false, 0).await;
    assert_eq!(rig.fact(0), "Triage Issues");
    assert!(!rig.prompt().contains("ticked"), "{}", rig.prompt());
    assert_eq!(rig.approvals.states(), ["pending"]);
    rig.service.lock().unwrap().list_fails = false;
    rig.service_lists(&["search_issues", "update_issue"]);
    rig.probe();
    rig.pass(false, 0).await;
    assert_eq!(rig.approvals.states(), ["withdrawn"]);
    let told = rig.published();
    assert_eq!(told.len(), 1);
    assert_eq!(
        told[0]["permissions"],
        json!(["Triage Issues", "team:read"])
    );
}

/// A list that can't be read says nothing: the card waits for the next one.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_failed_list_after_the_sign_in_never_says_not_ticked() {
    let mut rig = Rig::sentry();
    rig.refused(CEDAR, UPDATE).await;
    rig.pass(false, 0).await;
    rig.service.lock().unwrap().list_fails = true;
    rig.sign_in_with(&[]);
    rig.probe();
    rig.pass(true, 0).await;
    assert_eq!(rig.approvals.calls(CONSENT_REQUEST).len(), 1, "no change");
    // Without a list for this sign-in nobody knows what is hidden.
    assert_eq!(rig.marked().await, [] as [&str; 0]);
    // A call still gets its answer.
    assert_eq!(rig.refused(CEDAR, UPDATE).await, "filed");

    let reads = rig.list_reads();
    rig.list();
    assert_eq!(
        rig.list_reads(),
        reads,
        "the vault's next notice asks nobody again"
    );
    rig.service.lock().unwrap().list_fails = false;
    rig.probe();
    rig.pass(false, 0).await;
    assert!(rig
        .prompt()
        .contains("this isn't ticked there yet: Triage Issues"));
    assert!(rig.marked().await.contains(&UPDATE.to_owned()));
}

/// The probe asked before the person signed in again, and its answer comes
/// after the list of the new sign-in.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_late_list_of_the_earlier_sign_in_takes_no_tool_away() {
    let rig = Rig::sentry();
    let (probe, late) = rig.slow_probe();
    rig.sign_in_with(&["update_issue"]);
    let now = set(&[&FEW[..], &["update_issue"][..]].concat());
    assert_eq!(rig.active_tools(), now);
    late.send();
    probe.await.unwrap();
    assert_eq!(rig.active_tools(), now);
    assert_eq!(rig.overview_row()["state"], "active");
    // The list of the new sign-in was read just now, so the next pass doesn't
    // ask again.
    let reads = rig.list_reads();
    blocking_section(|| {
        let principals = crate::health_probe_principals(&rig.state);
        crate::health_probes::run_health_probes_for(&rig.state, &principals, false, || false);
    });
    assert_eq!(rig.list_reads(), reads);

    // Its error doesn't make the new sign-in look broken either.
    rig.service.lock().unwrap().list_fails = true;
    let (probe, late) = rig.slow_probe();
    rig.service.lock().unwrap().list_fails = false;
    rig.sign_in_with(&["update_issue"]);
    late.send();
    probe.await.unwrap();
    assert_eq!(rig.active_tools(), now);
    assert_eq!(rig.overview_row()["state"], "active");
}

/// A plugin that is signed out waits for the person, whatever a server still
/// answers to a question from before.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_late_answer_leaves_a_signed_out_plugin_signed_out() {
    for fails in [true, false] {
        let rig = Rig::sentry();
        rig.service.lock().unwrap().list_fails = fails;
        let (probe, late) = rig.slow_probe();
        let mut listing = rig.vault.0.lock().unwrap().clone();
        listing["result"]["credentials"] = json!([]);
        rig.set_vault(listing);
        rig.list();
        let status = || {
            let row = rig.state.store().connection(OWNER, SENTRY).unwrap();
            row.unwrap().status
        };
        assert_eq!(status(), "auth_required");
        late.send();
        probe.await.unwrap();
        assert_eq!(status(), "auth_required", "list fails: {fails}");
    }
}

/// The call falls between the person's sign-in and the reading of the list.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_request_that_begins_after_the_sign_in_is_not_blamed_on_it() {
    for ticked in [false, true] {
        let mut rig = Rig::sentry();
        let mut listing = rig.vault.0.lock().unwrap().clone();
        listing["result"]["credentials"][0]["signed_in_at_ms"] = json!(1_755_000_060_000_i64);
        rig.set_vault(listing);
        rig.refused(CEDAR, UPDATE).await;
        rig.pass(false, 0).await;
        if ticked {
            rig.service_lists(&["search_issues", "update_issue"]);
        }
        rig.list();
        rig.pass(false, 0).await;
        assert_eq!(rig.approvals.calls(CONSENT_REQUEST).len(), 1, "{ticked}");
        let state = if ticked { "withdrawn" } else { "pending" };
        assert_eq!(rig.approvals.states(), [state]);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_switch_takes_the_rows_away_and_brings_them_back() {
    let rig = Rig::sentry();
    let before = rig.generation().await;
    let rows = rig.marked().await;
    assert!(rows.len() > 60, "{rows:?}");
    // Nothing changed, so nothing moves: another vault notice, the same list
    // read again, and the switch set to what it already is.
    rig.list();
    rig.probe();
    rig.switch(true);
    assert_eq!(rig.generation().await, before);
    assert_eq!(rig.list_reads(), 2, "only by the minute's reading");

    let (stop, stopped) = mpsc::channel(1);
    let (send, mut sent) = mpsc::unbounded_channel();
    let task = crate::tool_provider::offer_watch::spawn_for_test(
        rig.state.clone(),
        stopped,
        move |change| {
            let send = send.clone();
            async move { send.send(change).map_err(|_| "closed") }
        },
    );
    let mut notices = async || {
        let mut told = BTreeSet::new();
        while told.len() < 2 {
            let change = crate::bounded::recv_within(
                sent.recv(),
                crate::bounded::HANG_GUARD,
                "tools changed",
            )
            .await;
            assert_eq!(change.package, PLUGIN);
            told.insert(change.agent_id);
        }
    };
    notices().await;
    rig.switch(false);
    notices().await;
    let off = rig.generation().await;
    assert_ne!(off, before);
    assert_eq!(rig.marked().await, [] as [&str; 0]);
    assert!(row(&rig.catalog(CEDAR).await, "sentry_search_issues").is_some());
    // A program that still has the older list reads why.
    let refusal = rig.call(CEDAR, UPDATE).await;
    assert_eq!(refusal["structuredContent"]["detail"]["card"], "off");
    assert_eq!(refusal["structuredContent"]["message"], "Sentry needs more access for this: Triage Issues. The person doesn't want to be asked for more access there. Don't repeat the call; go on without it.");
    pin("refusal-hidden-tool-off.json", refusal);

    rig.switch(true);
    notices().await;
    assert_eq!(rig.generation().await, before);
    assert_eq!(rig.marked().await, rows);
    stop.send(()).await.unwrap();
    task.await.unwrap();
}

/// A tool that the service lists and refuses. Once the person doesn't want to be
/// asked, it leaves every list, and one that worked with this sign-in stays.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_refused_tool_leaves_the_lists_while_nobody_is_asked() {
    const REFUSED: &str = "sentry_search_issues";
    const WORKED: &str = "sentry_get_issue_details";
    let mut rig = Rig::sentry();
    assert_eq!(rig.call(CEDAR, WORKED).await["isError"], false);
    rig.needs("search_issues", &["team:read"]);
    rig.needs("get_issue_details", &["team:read"]);
    let before = rig.generation().await;
    assert_eq!(rig.refused(CEDAR, REFUSED).await, "filed");
    assert_eq!(rig.refused(CEDAR, WORKED).await, "filed");
    assert_eq!(rig.generation().await, before, "the person is asked");

    rig.switch(false);
    let off = rig.generation().await;
    let preset = |scope, mode, preset: &str| {
        let arguments = if preset == "head" {
            json!({"preset":"head","params":{"tools":["plugin:cortexkit.sentry/v1"]}})
        } else {
            json!({"preset":preset})
        };
        rig.catalog_with(scope, mode, arguments)
    };
    for catalog in [
        rig.catalog(CEDAR).await,
        preset(run_of(CEDAR), CallMode::Codemode, "head").await,
        preset(flow_of(CEDAR), CallMode::Flow, "flow").await,
    ] {
        assert_eq!(row(&catalog, REFUSED), None, "{catalog}");
        assert!(row(&catalog, WORKED).is_some(), "{catalog}");
    }
    // A program that still has the older list gets the same answer as ever, and
    // that moves nothing.
    let refusal = rig.call(CEDAR, REFUSED).await;
    assert_eq!(refusal["structuredContent"]["detail"]["card"], "off");
    assert_eq!(refusal["structuredContent"]["message"], "Sentry needs more access for this: team:read. The person doesn't want to be asked for more access there. Don't repeat the call; go on without it.");
    rig.list();
    assert_eq!(rig.generation().await, off);
    rig.restart();
    assert_eq!(rig.generation().await, off);

    rig.switch(true);
    assert_eq!(rig.generation().await, before);
    rig.switch(false);
    // Signed in anew, still without the permission: nothing is known yet.
    rig.sign_in(&["event:read", "org:read"]);
    assert!(row(&rig.catalog(CEDAR).await, REFUSED).is_some());
    assert_eq!(rig.refused(CEDAR, REFUSED).await, "off");
    assert_eq!(row(&rig.catalog(CEDAR).await, REFUSED), None);
    // It works for something else.
    rig.needs("search_issues", &[]);
    assert_eq!(rig.call(CEDAR, REFUSED).await["isError"], false);
    assert!(row(&rig.catalog(CEDAR).await, REFUSED).is_some());
}

/// "Not now" counts for the tool, not for everything behind the same choice.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn not_now_holds_a_day_for_the_wanted_tool() {
    let mut rig = Rig::sentry();
    rig.refused(CEDAR, UPDATE).await;
    rig.pass(false, 0).await;
    rig.approvals.answer(0, "not_now");
    rig.pass(true, 0).await;
    let told = rig.published();
    assert_eq!(told[0]["cause"], "access_declined");
    assert_eq!(told[0]["permissions"], json!(["Triage Issues"]));
    assert_eq!(rig.refused(BIRCH, UPDATE).await, "declined");
    assert_eq!(rig.refused(BIRCH, NOTE).await, "filed");
    rig.pass(false, 0).await;
    rig.approvals.answer(1, "not_now");
    rig.pass(true, -DECLINED_FOR_MS - 1_000).await;
    assert_eq!(rig.refused(BIRCH, NOTE).await, "filed");
}

/// Whatever the service lists is an ordinary tool, although our list names it,
/// and so is one that the person switched off.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_services_own_list_always_wins() {
    let rig = Rig::sentry();
    let rows = rig.marked().await;
    // Both are on our list, too.
    assert!(!rows.contains(&"sentry_search_issues".to_owned()));
    assert!(!rows.contains(&"sentry_get_issue_details".to_owned()));
    // Every choice that lists them lists this one, too, so it is gone at Sentry.
    assert!(!rows.contains(&"sentry_search_errors".to_owned()));
    let store = rig.state.store();
    store
        .set_server_tool(
            OWNER,
            SENTRY,
            plexus_core::storage::ToolChoice {
                name: "search_issues",
                off: Some(true),
                label: None,
                revision: None,
            },
            "person",
        )
        .unwrap()
        .unwrap();
    assert_eq!(rig.marked().await, rows);
    assert_eq!(
        rig.call(CEDAR, "sentry_search_issues").await["errorCode"],
        "catalog_action_disabled"
    );
    // Also when the service stops listing the tool: the person's choice stays.
    // Nothing that is listed proves a choice, so the other one gets its mark.
    rig.service_lists(&["vendor_extra"]);
    rig.sign_in(&["event:read"]);
    let marked = rig.marked().await;
    assert!(!marked.contains(&"sentry_search_issues".to_owned()));
    assert!(marked.contains(&"sentry_get_issue_details".to_owned()));

    // A program with the older list calls a tool that the service lists now.
    let old = rig.state.runtime.plugin_tools.current();
    let tool = old.tool(UPDATE).unwrap();
    let hidden = tool.hidden().unwrap();
    rig.service_lists(&["get_issue_details", "update_issue"]);
    rig.probe();
    assert_eq!(not_listed(&rig.state, tool, hidden, Some(CEDAR)), None);
    // `update_issue` proves that the person ticked "Triage Issues". A tool that
    // needs only this and isn't listed is gone at Sentry, so it gets no mark.
    // Nothing proves "Manage Projects & Teams", so its tool keeps the mark.
    let marked = rig.marked().await;
    assert!(!marked.contains(&NOTE.to_owned()));
    assert!(marked.contains(&RULE.to_owned()));
    assert_eq!(store.access_requests().unwrap(), []);
}

/// A sign-in that allows less takes tools away. They aren't gone from the
/// service, so a code program sees them marked and not as removed.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_tool_with_a_mark_is_not_among_the_removed_ones() {
    let rig = Rig::sentry();
    rig.sign_in_with(&["update_issue", "vendor_extra", "get_replay_details"]);
    rig.sign_in_with(&[]);
    let removed = |catalog: &Value| -> Vec<String> {
        let rows = catalog["removed"].as_array().into_iter().flatten();
        rows.map(|row| row["name"].as_str().unwrap().to_owned())
            .collect()
    };
    let read = json!({"params":{"removed":true}});
    let catalog = rig
        .catalog_with(run_of(CEDAR), CallMode::Codemode, read.clone())
        .await;
    assert!(marked(&catalog).contains(&UPDATE.to_owned()));
    assert_eq!(removed(&catalog), ["sentry_vendor_extra"]);
    // Flows get no marked rows and read of the removal as before.
    let mut flow = read.clone();
    flow["preset"] = json!("flow");
    let catalog = rig.catalog_with(flow_of(CEDAR), CallMode::Flow, flow).await;
    assert_eq!(marked(&catalog), [] as [&str; 0]);
    assert_eq!(removed(&catalog), ["sentry_get_replay_details"]);

    rig.switch(false);
    let catalog = rig
        .catalog_with(run_of(CEDAR), CallMode::Codemode, read)
        .await;
    assert_eq!(
        removed(&catalog),
        ["sentry_get_replay_details", UPDATE, "sentry_vendor_extra"]
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_flow_neither_sees_nor_calls_a_hidden_tool() {
    let mut rig = Rig::sentry();
    let catalog = rig
        .catalog_with(flow_of(CEDAR), CallMode::Flow, json!({"preset":"flow"}))
        .await;
    assert!(row(&catalog, "sentry_search_issues").is_some());
    assert_eq!(marked(&catalog), [] as [&str; 0]);
    let refusal = rig.call_on(flow_of(CEDAR), CallMode::Flow, UPDATE).await;
    assert_eq!(refusal["errorCode"], "tool_not_read_only", "{refusal}");
    assert_eq!(rig.pass(true, 0).await, None);
}

/// The Fonso's permission for the plugin is judged before anybody is asked.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_fonso_without_the_plugin_brings_no_card() {
    let mut rig = Rig::sentry();
    rig.state
        .store()
        .revoke_catalog_plugin_access(BIRCH, PLUGIN, "reserved:prefrontal")
        .unwrap();
    assert_eq!(marked(&rig.catalog(BIRCH).await), [] as [&str; 0]);
    let refusal = rig.call(BIRCH, UPDATE).await;
    assert_eq!(refusal["errorCode"], "agent_grant_absent", "{refusal}");
    assert_eq!(rig.pass(true, 0).await, None);
    assert_eq!(rig.approvals.cards(), [] as [Value; 0]);
}

/// Installing, updating, another sign-in and removing, each with its rows.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_rows_follow_the_plugin_and_its_sign_in() {
    let rig = Rig::sentry();
    let first = rig.generation().await;
    // A reviewed label for a tool that isn't listed yet changes nothing.
    let labelled = Release {
        version: "1.1.0",
        baseline: json!([{"name":"update_issue","risk":"read"}]),
        ..FIRST
    };
    install_release(rig.state.store(), &labelled);
    let ids = vec![SENTRY.to_owned()];
    crate::catalog_consumer::activation::refresh_tools(&rig.state, ids, false);
    rig.list();
    assert_eq!(rig.generation().await, first);
    assert!(rig.marked().await.contains(&UPDATE.to_owned()));
    let refusal = rig.call_on(flow_of(CEDAR), CallMode::Flow, UPDATE).await;
    assert_eq!(refusal["errorCode"], "tool_not_read_only", "{refusal}");

    // Another account: its own list counts, read at once.
    rig.service_lists(&["search_issues", "update_issue"]);
    rig.set_vault(sentry_listing("oauth:mcp:work", ADDRESS));
    rig.list();
    assert_eq!(
        rig.marked().await,
        [] as [&str; 0],
        "the old account is remembered"
    );
    let install = rig
        .state
        .store()
        .catalog_plugin_installs()
        .unwrap()
        .remove(0);
    assert_eq!(install.credential_id.as_deref(), Some(SENTRY_SIGN_IN));
    rig.set_vault(sentry_listing(SENTRY_SIGN_IN, ADDRESS));
    rig.list();
    let rows = rig.marked().await;
    assert!(rows.contains(&RULE.to_owned()), "{rows:?}");

    let gone = rig
        .state
        .store()
        .apply_catalog_plugins("uninstall", &[], &Default::default());
    assert_eq!(gone.unwrap(), [SENTRY]);
    assert_eq!(rig.marked().await, [] as [&str; 0]);
    let unknown = rig.call(CEDAR, UPDATE).await;
    assert_eq!(unknown["error"]["code"], "unknown_method", "{unknown}");
}

/// Our lists were reviewed for one address each.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn another_address_gets_no_rows() {
    let elsewhere = Release {
        address: "https://mcp.sentry.dev/mcp/acme",
        ..FIRST
    };
    let rig = Rig::hiding(&elsewhere);
    rig.probe();
    assert!(row(&rig.catalog(CEDAR).await, "sentry_search_issues").is_some());
    assert_eq!(rig.marked().await, [] as [&str; 0]);
    let unknown = rig.call(CEDAR, UPDATE).await;
    assert_eq!(unknown["error"]["code"], "unknown_method", "{unknown}");
    // An update to the reviewed address counts once its list was read.
    install_release(
        rig.state.store(),
        &Release {
            version: "1.1.0",
            ..FIRST
        },
    );
    rig.set_vault(sentry_listing(SENTRY_SIGN_IN, ADDRESS));
    let ids = vec![SENTRY.to_owned()];
    crate::catalog_consumer::activation::refresh_tools(&rig.state, ids, false);
    rig.list();
    assert_eq!(
        rig.marked().await,
        [] as [&str; 0],
        "its list wasn't read yet"
    );
    rig.probe();
    assert!(rig.marked().await.contains(&UPDATE.to_owned()));
}

/// A name that another plugin's tool has is left out, and that tool stays.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_hidden_tool_never_takes_another_tools_name() {
    let rig = Rig::sentry();
    let other = Release {
        package: "@cortexkit/plugin-sentry_update",
        address: "https://mcp.example.test/other",
        ..FIRST
    };
    install_release(rig.state.store(), &other);
    let other = "plugin-cortexkit__sentry_update";
    let mut listing = sentry_listing(SENTRY_SIGN_IN, ADDRESS);
    let mut second = listing["result"]["credentials"][0].clone();
    second["id"] = json!("oauth:mcp:mcp.example.test");
    second["resource"] = json!("https://mcp.example.test/other");
    listing["result"]["credentials"]
        .as_array_mut()
        .unwrap()
        .push(second);
    rig.set_vault(listing);
    rig.service_lists(&["issue"]);
    let ids = vec![other.to_owned()];
    crate::catalog_consumer::activation::refresh_tools(&rig.state, ids, false);
    rig.list();
    blocking_section(|| {
        let source = rig.state.runtime.credential_source();
        rig.state
            .runtime
            .reconciler
            .health_probe_connection(OWNER, other, source.as_ref())
            .unwrap()
    });
    let catalog = rig.catalog(CEDAR).await;
    let ours = row(&catalog, UPDATE).unwrap();
    assert_eq!(
        ours["capabilities"],
        json!(["plugin:cortexkit.sentry_update/v1"])
    );
    assert!(!marked(&catalog).contains(&UPDATE.to_owned()));
    assert!(marked(&catalog).contains(&RULE.to_owned()));
}

/// We hold a tool that returns a credential for good, so more access wouldn't
/// make it usable.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_tool_that_returns_a_credential_gets_no_row() {
    let neon = Release {
        package: "@cortexkit/plugin-neon",
        address: "https://mcp.neon.tech/mcp",
        ..FIRST
    };
    let rig = Rig::hiding(&neon);
    let rows = rig.marked().await;
    assert!(rows.contains(&"neon_create_branch".to_owned()), "{rows:?}");
    assert!(!rows.contains(&"neon_get_connection_string".to_owned()));
}

/// The loop that reads lists after new sign-ins also installs and removes
/// plugins, so each of its passes waits for one server at most. The rest
/// follows without another notice from the vault.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn one_pass_reads_one_list_and_asks_for_the_next() {
    let rig = Rig::sentry();
    let other = Release {
        package: "@cortexkit/plugin-other",
        address: "https://mcp.example.test/other",
        ..FIRST
    };
    install_release(rig.state.store(), &other);
    let mut listing = sentry_listing(SENTRY_SIGN_IN, ADDRESS);
    let mut second = listing["result"]["credentials"][0].clone();
    second["id"] = json!("oauth:mcp:mcp.example.test");
    second["resource"] = json!(other.address);
    let rows = listing["result"]["credentials"].as_array_mut().unwrap();
    rows.push(second);
    rig.set_vault(listing.clone());
    let ids = vec!["plugin-cortexkit__other".to_owned()];
    crate::catalog_consumer::activation::refresh_tools(&rig.state, ids, false);
    rig.list();

    // The person signs in at both services anew.
    for row in listing["result"]["credentials"].as_array_mut().unwrap() {
        row["signed_in_at_ms"] = json!(row["signed_in_at_ms"].as_i64().unwrap() + 60_000);
    }
    rig.set_vault(listing);
    let next_pass = &rig.state.runtime.catalog_plugin_wakes.vault;
    let mut asked_again = Vec::new();
    let mut reads = Vec::new();
    for _ in 0..3 {
        let before = rig.list_reads();
        rig.list();
        reads.push(rig.list_reads() - before);
        let wake = tokio::time::timeout(std::time::Duration::ZERO, next_pass.notified());
        asked_again.push(wake.await.is_ok());
    }
    assert_eq!(reads, [1, 1, 0]);
    assert_eq!(asked_again, [true, false, false]);
}
