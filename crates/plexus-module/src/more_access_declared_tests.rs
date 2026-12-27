//! Plugins that declare the permissions they need and share one sign-in, as
//! Google's do. The person made the sign-in for the first of them.

use super::*;
use crate::connections_app_tests::AppRoute;
use plexus_core::invoke_audit::InvokeAuditFilter;

const OVERVIEW_SET: &str = "connections-missing-scopes-v1";
const CARD_SET: &str = "plugin-more-access-google-v1";
const GOOGLE: &str = "oauth:google-workspace";
const CALENDAR: &str = "plugin-cortexkit__google_calendar";
const GMAIL: &str = "plugin-cortexkit__google_gmail";
/// Asks the person first, because it changes data.
const SEND: &str = "google_gmail_send_message";
/// Only reads, so no approval card comes before the call.
const FIND: &str = "google_gmail_search_threads";
const MODIFY: &str = "https://www.googleapis.com/auth/gmail.modify";
const SETTINGS: &str = "https://www.googleapis.com/auth/gmail.settings.basic";
const LABELS: &str = "https://www.googleapis.com/auth/gmail.labels";
const EVENTS: &str = "https://www.googleapis.com/auth/calendar.events";
const CALENDARS: &str = "https://www.googleapis.com/auth/calendar.calendarlist.readonly";
/// What Google adds to every sign-in.
const ALWAYS: [&str; 2] = ["https://www.googleapis.com/auth/userinfo.email", "openid"];
/// Every permission that would do for the refused call, as Google names them.
const GOOGLE_NAMES: [&str; 12] = [
    "https://mail.google.com/",
    "http://mail.google.com/",
    "https://mail.google.com/mail",
    "http://mail.google.com/mail",
    "https://mail.google.com/mail/",
    "http://mail.google.com/mail/",
    "https://mail.google.com/mail/feed/atom",
    "http://mail.google.com/mail/feed/atom",
    "https://www.googleapis.com/auth/gmail.compose",
    MODIFY,
    "https://www.googleapis.com/auth/gmail.send",
    "https://www.googleapis.com/auth/gmail.send.self",
];
const TOLD: &str =
    "The person was asked. You'll be told when it's there; don't repeat the call before that.";
const IN_ALFONSO: &str = "Gmail's sign-in doesn't have the permission for this yet. \
     The person can add it in Alfonso: Catalog, Gmail, \"Add permission\".";

struct Plugin<'a> {
    slug: &'a str,
    title: &'a str,
    profile: Option<&'a str>,
    scopes: &'a [&'a str],
    version: &'a str,
    address: &'a str,
}

const GMAIL_PLUGIN: Plugin<'static> = Plugin {
    slug: "google-gmail",
    title: "Gmail",
    profile: Some("google-workspace"),
    scopes: &[MODIFY, SETTINGS],
    version: "1.0.0",
    address: "https://gmail.example.test/mcp",
};

const CALENDAR_PLUGIN: Plugin<'static> = Plugin {
    slug: "google-calendar",
    title: "Google Calendar",
    profile: Some("google-workspace"),
    scopes: &[CALENDARS, EVENTS],
    version: "1.0.0",
    address: "https://calendar.example.test/mcp",
};

fn add(store: &PlexusStore, plugin: &Plugin<'_>) -> Vec<String> {
    let auth = match plugin.profile {
        Some(profile) => json!({"mode":"oauth","oauth":{"profile_id":profile}}),
        None => json!({"mode":"none"}),
    };
    let bindings = match plugin.profile {
        Some(_) => {
            json!([{"ref_role":"access_token","placement":"header","key":"Authorization","prefix":"Bearer ","required":true}])
        }
        None => json!([]),
    };
    let key = plugin.slug.replace('-', "_");
    let manifest = plexus_core::ingest_value(json!({
        "schema_version":1, "key":format!("cortexkit__{key}"), "name":plugin.title,
        "description":"Plugin fixture", "tier":"S2", "reuse_path":"mcp_direct",
        "reuse_rationale":"Local fixture",
        "transport":{"kind":"mcp_remote","url":plugin.address}, "tools":"from_server",
        "auth":auth, "credential_bindings":bindings,
        "resource_filters":{"required":[],"optional":[],"write_enabling":[]},
        "actions_baseline":[], "defaults":{"ask_first_risk":["write"]}, "availability":"ga",
    }))
    .unwrap();
    let package = format!("@cortexkit/plugin-{}", plugin.slug);
    let access = PluginPackageAccess {
        capability: PluginCapability {
            tag: format!("plugin:cortexkit.{}/v1", plugin.slug),
            title: plugin.title.into(),
            summary: "Plugin fixture.".into(),
            guide: "Plugin fixture.".into(),
        },
        tool_names: BTreeSet::new(),
        picks: Some(InstallPicks {
            review_id: format!("review {} {}", plugin.slug, plugin.version),
            agent_ids: [CEDAR, BIRCH].map(String::from).into(),
        }),
    };
    let reviewed = ReviewedPlugin {
        package: package.clone(),
        version: plugin.version.into(),
        manifest_sha256: format!("{}:{}", plugin.slug, plugin.version),
        archive_sha256: "archive".into(),
        key_provider: None,
        scopes: set(plugin.scopes),
        manifest,
    };
    let installed = store.catalog_plugin_installs().unwrap();
    let kept = installed.iter().map(|row| row.package.as_str());
    store
        .apply_catalog_plugins_with_access(
            "install",
            &[reviewed],
            &kept.filter(|kept| *kept != package).collect(),
            &BTreeMap::from([(package.clone(), access)]),
        )
        .unwrap()
        .changed_connections
}

/// The vault's recorded row for a sign-in at Google, granted `scopes`.
fn google_listing(scopes: &[&str]) -> Value {
    let mut listing =
        sample("google-workspace-identity-v1", "list-scoped.json")["reply"]["body"].clone();
    listing["result"]["credentials"]
        .as_array_mut()
        .unwrap()
        .retain(|row| row["id"] == GOOGLE);
    listing["result"]["credentials"][0]["scopes"] = json!([scopes, &ALWAYS].concat());
    listing
}

/// `WWW-Authenticate` in the form that Google sends.
fn google_challenge(names: &[&str]) -> String {
    format!(
        r#"Bearer error="insufficient_scope", scope="{}""#,
        names.join(" ")
    )
}

impl Rig {
    /// Calendar and Gmail with one sign-in, and an Approvals that can open it
    /// from a card.
    fn google(scopes: &[&str]) -> Self {
        let rig = Self::google_without_cards(scopes);
        rig.approvals.declare(DECLARED);
        rig
    }

    fn google_without_cards(scopes: &[&str]) -> Self {
        let mut rig = Self::without_plugin(google_listing(scopes));
        rig.approvals.declare(&[CAPABILITY, NOTICES_CAPABILITY]);
        rig.connection = GMAIL;
        rig.service.lock().unwrap().listed = set(&["search_threads", "send_message"]);
        add(rig.state.store(), &CALENDAR_PLUGIN);
        add(rig.state.store(), &GMAIL_PLUGIN);
        rig.list();
        rig.asked_probes();
        rig
    }

    /// The probe task's turn for the connections that were asked for, without
    /// its pass over all of them that comes once a minute.
    fn asked_probes(&self) {
        blocking_section(|| {
            crate::health_probes::run_health_probes_for(&self.state, &[OWNER.into()], true, || {
                false
            })
        });
        self.state.runtime.plugin_tools.replace(self.state.store());
    }

    /// The vault says what the sign-in has now, and not when that changed.
    fn grant(&self, scopes: &[&str]) {
        let mut listing = self.vault.0.lock().unwrap().clone();
        listing["result"]["credentials"][0]["scopes"] = json!([scopes, &ALWAYS].concat());
        self.set_vault(listing);
        self.list();
    }

    fn row_of(&self, connection: &str) -> Value {
        let overview = self.state.store().connections_overview(1, false).unwrap();
        let overview = serde_json::to_value(overview).unwrap();
        let rows = overview["connections"].as_array().unwrap();
        rows.iter()
            .find(|row| row["connection_id"] == connection)
            .unwrap_or(&Value::Null)
            .clone()
    }

    fn called(&self) -> Vec<String> {
        self.service.lock().unwrap().called.clone()
    }

    fn newest_audit_reason(&self) -> Value {
        let filter = InvokeAuditFilter {
            agent_id: Some(CEDAR),
            ..Default::default()
        };
        let rows = self.state.store().invoke_audit_rows(OWNER, filter).unwrap();
        let page = serde_json::to_value(rows.render(&Default::default())).unwrap();
        page["entries"][0]["reason_code"].clone()
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_overview_names_what_a_shared_sign_in_lacks_until_it_is_there() {
    let rig = Rig::google(&[CALENDARS, EVENTS]);
    let desktop = AppRoute::desktop(&rig.state).await;
    let (_, before) = desktop.call("connections.overview", json!({})).await;
    let rows = before["connections"].as_array().unwrap();
    assert_eq!(rows.len(), 2, "{before}");
    let (calendar, gmail) = (&rows[0], &rows[1]);
    assert_eq!(calendar["connection_id"], CALENDAR);
    assert_eq!(calendar["credential"], gmail["credential"]);
    assert_eq!(calendar.get("missing_scopes"), None);
    assert_eq!(calendar.get("missing_access"), None);
    assert_eq!(gmail["state"], "active", "older readers see no change");
    assert_eq!(gmail["missing_scopes"], json!([MODIFY, SETTINGS]));
    assert_eq!(
        gmail["missing_access"],
        json!([
            {"scope":MODIFY,"label":"Read and change your email, and send email"},
            {"scope":SETTINGS,"label":"See and change your email settings and filters"},
        ])
    );
    pin_in(OVERVIEW_SET, "overview.json", before.clone());

    let mut frames = desktop.watch(&before["digest"]).await;
    rig.grant(&[CALENDARS, EVENTS, MODIFY, SETTINGS]);
    let frame =
        crate::bounded::recv_within(frames.recv(), crate::bounded::HANG_GUARD, "watch").await;
    assert_eq!(frame.header.ty, FrameType::StreamData);
    let notice: Value = serde_json::from_slice(&frame.body).unwrap();
    let (_, after) = desktop.call("connections.overview", json!({})).await;
    assert_eq!(notice["digest"], after["digest"]);
    assert_ne!(after["digest"], before["digest"]);
    for row in after["connections"].as_array().unwrap() {
        assert_eq!(row.get("missing_scopes"), None, "{row}");
        assert_eq!(row.get("missing_access"), None, "{row}");
    }
    pin_in(
        OVERVIEW_SET,
        "watch-permission-added.json",
        json!({"frame": {"type":"StreamData","body":notice}, "overview": after}),
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn missing_permissions_follow_the_plugin_and_the_vault() {
    let mut rig = Rig::google(&[MODIFY, SETTINGS]);
    let missing = |rig: &Rig, id: &str| rig.row_of(id).get("missing_scopes").cloned();
    assert_eq!(missing(&rig, GMAIL), None);
    assert_eq!(missing(&rig, CALENDAR), Some(json!([CALENDARS, EVENTS])));

    // An update can declare more, and one can take it back. No listing of the
    // vault is needed for either.
    let more = Plugin {
        version: "1.1.0",
        scopes: &[MODIFY, SETTINGS, LABELS],
        ..GMAIL_PLUGIN
    };
    add(rig.state.store(), &more);
    let row = rig.row_of(GMAIL);
    assert_eq!(row["missing_scopes"], json!([LABELS]));
    assert_eq!(row["missing_access"], json!([{"scope": LABELS}]), "{row}");
    // Another name for one that Google lists is not missing.
    let other_name = Plugin {
        version: "1.2.0",
        scopes: &[MODIFY, "email"],
        ..GMAIL_PLUGIN
    };
    add(rig.state.store(), &other_name);
    assert_eq!(missing(&rig, GMAIL), None);

    // The same after a restart, and nothing where the vault doesn't know.
    rig.restart();
    assert_eq!(missing(&rig, CALENDAR), Some(json!([CALENDARS, EVENTS])));
    let mut unknown = rig.vault.0.lock().unwrap().clone();
    unknown["result"]["credentials"][0]
        .as_object_mut()
        .unwrap()
        .remove("scopes");
    rig.set_vault(unknown);
    rig.list();
    assert_eq!(missing(&rig, CALENDAR), None);
    rig.grant(&[MODIFY]);
    assert_eq!(missing(&rig, CALENDAR), Some(json!([CALENDARS, EVENTS])));
    let kept = ["@cortexkit/plugin-google-gmail"].into();
    let store = rig.state.store();
    let gone = store.apply_catalog_plugins("remove", &[], &kept).unwrap();
    assert_eq!(gone, [CALENDAR]);
    assert_eq!(rig.row_of(CALENDAR), Value::Null);
    assert_eq!(missing(&rig, GMAIL), None);
}

/// The person must not approve a call that the service can only refuse. A call
/// that went on to its own approval would end here as `consent_unavailable`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn without_any_permission_no_call_leaves_and_none_asks_for_approval() {
    let mut rig = Rig::google_without_cards(&[CALENDARS, EVENTS]);
    let refusal = rig.call(CEDAR, SEND).await;
    let error = &refusal["structuredContent"];
    assert_eq!(error["code"], "needs_more_access", "{refusal}");
    assert_eq!(error["message"], IN_ALFONSO);
    assert_eq!(error["transmission"], "not_sent");
    assert_eq!(
        error["detail"],
        json!({"connection_id":GMAIL,"scopes":[MODIFY, SETTINGS],"card":"unavailable"})
    );
    pin_in(OVERVIEW_SET, "refusal-before-card.json", refusal);
    assert_eq!(rig.newest_audit_reason(), "needs_more_access");
    // Reads are refused as well, also those of a flow.
    assert_eq!(rig.refused(CEDAR, FIND).await, "unavailable");
    let flow = rig.call_on(flow_of(CEDAR), CallMode::Flow, FIND).await;
    assert_eq!(flow["errorCode"], "needs_more_access", "{flow}");
    assert_eq!(rig.called(), [] as [&str; 0]);
    assert_eq!(rig.pass(true, 0).await, None);
    assert!(rig.approvals.0.lock().unwrap().calls.is_empty());
    // Who may not use the plugin learns nothing about its sign-in.
    let stranger = rig.call("agent_stranger", FIND).await;
    assert_ne!(stranger["errorCode"], "needs_more_access", "{stranger}");
    assert_eq!(stranger["isError"], true);

    // The person added one just now, and the vault's notice isn't read yet.
    rig.set_vault(google_listing(&[SETTINGS]));
    assert_eq!(rig.call(CEDAR, FIND).await["isError"], false);
    // Some of the permissions are enough to try.
    rig.list();
    assert_eq!(rig.call(CEDAR, FIND).await["isError"], false);
    // An older vault doesn't say what is granted.
    let mut unknown = google_listing(&[]);
    unknown["result"]["credentials"][0]
        .as_object_mut()
        .unwrap()
        .remove("scopes");
    rig.set_vault(unknown);
    rig.list();
    assert_eq!(rig.call(CEDAR, FIND).await["isError"], false);
    assert_eq!(rig.called().len(), 3);
}

/// Before a flow's read, the vault can be asked what the sign-in has now, and
/// it can be slow. A CANCEL gets its answer meanwhile, and the read isn't sent
/// afterwards, although the vault then says that it may be.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_flows_read_can_be_cancelled_while_the_vault_is_asked() {
    let rig = Rig::google_without_cards(&[CALENDARS, EVENTS]);
    let (asked, was_asked) = std::sync::mpsc::channel();
    let (release, answer) = std::sync::mpsc::channel();
    *rig.vault.1.lock().unwrap() = Some(SlowAnswer { asked, answer });
    rig.set_vault(google_listing(&[MODIFY]));

    let routes = Arc::new(RouteBindings::new());
    let scope = Some(flow_of(CEDAR));
    let mode = Some(CallMode::Flow);
    let bind = bind_route(&rig.state, &routes, principal("basal"), scope, mode).await;
    assert_eq!(bind.header.ty, FrameType::Response, "{:?}", bind.body);
    let users_of_the_module = Arc::strong_count(&rig.state);
    let budget =
        crate::request_execution::RequestBudget::for_tool(std::time::Instant::now(), false);
    let cancel = budget.cancel.clone().unwrap();
    let canceller = std::thread::spawn(move || {
        was_asked.recv_timeout(crate::bounded::HANG_GUARD).unwrap();
        cancel.cancel();
    });
    let request = json!({"name":FIND,"arguments":{}});
    let frame = Frame::build(
        FrameType::Request,
        Flags::new(false, Priority::Interactive, false),
        17,
        3,
        5,
        serde_json::to_vec(&request).unwrap(),
    )
    .unwrap();
    let (writer, mut replies) = mpsc::channel(1);
    crate::tool_dispatch::handle_tool_request_with_budget(
        frame, &writer, &rig.state, &routes, budget,
    )
    .await
    .unwrap();
    canceller.join().unwrap();
    let reply: Value = serde_json::from_slice(&replies.try_recv().unwrap().body).unwrap();
    assert_eq!(reply["errorCode"], "cancelled", "{reply}");
    assert_eq!(
        reply["structuredContent"]["transmission"], "not_sent",
        "{reply}"
    );

    release.send(()).unwrap();
    tokio::time::timeout(crate::bounded::HANG_GUARD, async {
        // The read's thread keeps the module until it ends.
        while Arc::strong_count(&rig.state) > users_of_the_module {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    assert_eq!(rig.called(), [] as [&str; 0]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn of_googles_long_list_only_the_plugins_own_permissions_are_missing() {
    let rig = Rig::google_without_cards(&[SETTINGS]);
    rig.needs("search_threads", &[MODIFY]);
    let challenge = google_challenge(&GOOGLE_NAMES);
    rig.service.lock().unwrap().challenge = Some(challenge.clone());
    let refusal = rig.call(CEDAR, FIND).await;
    let error = &refusal["structuredContent"];
    assert_eq!(error["message"], IN_ALFONSO, "{refusal}");
    assert_eq!(error["transmission"], "failed");
    assert_eq!(
        error["detail"],
        json!({"connection_id":GMAIL,"scopes":[MODIFY],"card":"unavailable"})
    );
    pin_in(
        OVERVIEW_SET,
        "refusal-after-google.json",
        json!({
            "google": {"status":403,"headers":{"WWW-Authenticate":challenge}},
            "reply": refusal,
        }),
    );

    // Named permissions that the plugin doesn't declare are all there is.
    let other = "https://www.googleapis.com/auth/gmail.addons";
    rig.service.lock().unwrap().challenge = Some(google_challenge(&[other]));
    let refusal = rig.call(CEDAR, FIND).await;
    assert_eq!(
        refusal["structuredContent"]["detail"]["scopes"],
        json!([other]),
        "{refusal}"
    );
}

/// The whole way from a call that can't work to the permission.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_call_without_permission_at_google_brings_the_card() {
    let mut rig = Rig::google(&[CALENDARS, EVENTS]);
    let refusal = rig.call(CEDAR, SEND).await;
    let error = &refusal["structuredContent"];
    assert_eq!(error["message"], format!("Gmail needs permission at Google for this: “Read and change your email, and send email” and “See and change your email settings and filters”. {TOLD}"), "{refusal}");
    assert_eq!(error["transmission"], "not_sent");
    assert_eq!(
        error["detail"],
        json!({"connection_id":GMAIL,"scopes":[MODIFY, SETTINGS],"card":"filed"})
    );
    pin_in(CARD_SET, "refusal-filed.json", refusal);
    assert_eq!(rig.called(), [] as [&str; 0]);

    rig.restart();
    rig.pass(false, 0).await;
    let card = filed(&rig.approvals);
    let params = &card["params"];
    assert_eq!(params["title"], "Gmail needs permission at Google");
    assert_eq!(params["prompt"], "Cedar wants to use “Send message” in Gmail. Your Google sign-in doesn't allow that yet. You decide on Google's own page, and only there a permission is added.");
    assert_eq!(
        params["facts"],
        json!([
            {"label":"Missing","value":"“Read and change your email, and send email” and “See and change your email settings and filters”"},
            {"label":"Counts for","value":"Every Fonso that may use Gmail"},
            {"label":"On that page","value":"Tick the box for each permission; Google may not do it by itself"},
        ])
    );
    assert_eq!(
        params["sign_in"],
        json!({"label":"Add permission…","provider":"google-workspace","id":GOOGLE,
            "scopes":[MODIFY, SETTINGS]})
    );
    pin_in(CARD_SET, "card-filed.json", card);
    assert_eq!(rig.row_of(GMAIL)["needs_access"]["card_id"], "el_1");
    assert_eq!(rig.row_of(CALENDAR).get("needs_access"), None);

    // Another Fonso joins the same card.
    assert_eq!(rig.refused(BIRCH, FIND).await, "filed");
    rig.pass(false, 0).await;
    pin_in(CARD_SET, "card-extended.json", filed(&rig.approvals));

    // The person signed in and ticked nothing, then only one of the two.
    rig.sign_in(&[CALENDARS, EVENTS]);
    rig.pass(false, 0).await;
    let prompt = |rig: &Rig| {
        let card = filed(&rig.approvals);
        card["params"]["prompt"].as_str().unwrap().to_owned()
    };
    assert!(prompt(&rig).starts_with("You signed in at Google, but this isn't ticked there yet: “Read and change your email, and send email” and “See and change your email settings and filters”. "));
    rig.sign_in(&[CALENDARS, EVENTS, SETTINGS]);
    rig.pass(false, 0).await;
    assert!(prompt(&rig).starts_with("You signed in at Google, but this isn't ticked there yet: “Read and change your email, and send email”. Cedar wants to use "));
    let card = filed(&rig.approvals);
    assert_eq!(card["params"]["sign_in"]["scopes"], json!([MODIFY]));
    pin_in(CARD_SET, "card-signed-in-without.json", card);
    assert_eq!(rig.approvals.states(), ["pending"], "the same card");
    assert_eq!(rig.published(), [] as [Value; 0]);

    rig.sign_in(&[CALENDARS, EVENTS, MODIFY, SETTINGS]);
    rig.pass(false, 0).await;
    assert_eq!(rig.approvals.states(), ["withdrawn"]);
    pin_in(
        CARD_SET,
        "card-closed-access-added.json",
        closed(&rig.approvals),
    );
    let told = rig.published();
    assert_eq!(told.len(), 2, "{told:?}");
    assert_eq!(told[0]["cause"], "access_added");
    assert_eq!(told[0]["permissions"], json!([MODIFY, SETTINGS]));
    assert_eq!(rig.call(CEDAR, FIND).await["isError"], false);
    assert_eq!(rig.pass(true, 0).await, None, "nothing is left to do");
}

/// Rows of Google and Slack may say what was granted and not when.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_new_grant_alone_moves_the_card() {
    let mut rig = Rig::google(&[EVENTS]);
    assert_eq!(rig.refused(CEDAR, SEND).await, "filed");
    rig.pass(false, 0).await;
    // A renewed token, or another permission: nothing new for this card.
    rig.list();
    rig.grant(&[EVENTS, CALENDARS]);
    rig.pass(false, 0).await;
    assert_eq!(rig.approvals.calls(CONSENT_REQUEST).len(), 1);
    rig.grant(&[EVENTS, MODIFY]);
    rig.pass(false, 0).await;
    let card = filed(&rig.approvals);
    assert!(card["params"]["prompt"].as_str().unwrap().starts_with("You signed in at Google, but this isn't ticked there yet: “See and change your email settings and filters”. "), "{card}");
    rig.grant(&[EVENTS, MODIFY, SETTINGS]);
    rig.pass(false, 0).await;
    assert_eq!(rig.approvals.states(), ["withdrawn"]);
    assert_eq!(rig.approvals.cards()[0]["withdrawn_reason"], "access_added");
    assert_eq!(rig.published().len(), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_refusal_of_google_brings_a_card_for_the_plugins_permission() {
    let mut rig = Rig::google(&[SETTINGS]);
    rig.needs("search_threads", &[MODIFY]);
    rig.service.lock().unwrap().challenge = Some(google_challenge(&GOOGLE_NAMES));
    // A flow asks nobody.
    let flow = rig.call_on(flow_of(CEDAR), CallMode::Flow, FIND).await;
    let error = &flow["structuredContent"];
    assert_eq!(error["detail"]["card"], "unavailable", "{flow}");
    assert_eq!(error["message"], IN_ALFONSO);
    assert_eq!(rig.pass(true, 0).await, None);

    let refusal = rig.call(CEDAR, FIND).await;
    let error = &refusal["structuredContent"];
    assert_eq!(error["message"], format!("Gmail needs permission at Google for this: Read and change your email, and send email. {TOLD}"), "{refusal}");
    assert_eq!(error["detail"]["scopes"], json!([MODIFY]));
    assert_eq!(error["detail"]["card"], "filed");
    pin_in(CARD_SET, "refusal-after-google-filed.json", refusal);
    rig.pass(false, 0).await;
    let card = filed(&rig.approvals);
    assert_eq!(card["params"]["sign_in"]["scopes"], json!([MODIFY]));
    assert_eq!(
        card["params"]["facts"][0]["value"],
        "“Read and change your email, and send email”"
    );
    pin_in(CARD_SET, "card-after-google-filed.json", card);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_persons_no_at_google_holds_as_elsewhere() {
    let mut rig = Rig::google(&[EVENTS]);
    assert_eq!(rig.row_of(GMAIL)["ask_for_access"], true);
    rig.refused(CEDAR, SEND).await;
    rig.pass(false, 0).await;
    rig.approvals.answer(0, "not_now");
    rig.pass(true, 0).await;
    let declined = rig.call(BIRCH, SEND).await;
    assert_eq!(
        declined["structuredContent"]["detail"]["card"], "declined",
        "{declined}"
    );
    pin_in(CARD_SET, "refusal-declined.json", declined);
    assert!(rig
        .state
        .store()
        .set_ask_for_access(GMAIL, true, now_ms())
        .unwrap());
    rig.refused(CEDAR, SEND).await;
    rig.pass(false, 0).await;
    rig.approvals.answer(1, "dont_ask");
    rig.pass(true, 0).await;
    let off = rig.call(CEDAR, SEND).await;
    assert_eq!(off["structuredContent"]["detail"]["card"], "off", "{off}");
    pin_in(CARD_SET, "refusal-off.json", off);
    assert_eq!(rig.row_of(GMAIL)["ask_for_access"], false);
    assert_eq!(rig.row_of(CALENDAR)["ask_for_access"], true);
    assert_eq!(rig.called(), [] as [&str; 0]);
}

/// While nobody is asked, a plugin whose sign-in has none of its permissions
/// shows no tools. The other plugin with the same sign-in keeps its own.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_plugin_without_any_permission_shows_no_tools_while_nobody_is_asked() {
    async fn listed(rig: &Rig, plugin: &str) -> Vec<String> {
        let request = json!({"name":"tool.catalog","arguments":{}});
        let run = run_of(CEDAR);
        let catalog = rig.request_on(run, CallMode::Codemode, &request).await;
        let tools = catalog["tools"].as_array().unwrap().iter();
        tools
            .map(|tool| tool["name"].as_str().unwrap().to_owned())
            .filter(|name| name.starts_with(plugin))
            .collect()
    }
    let rig = Rig::google(&[CALENDARS, EVENTS]);
    let switch = |on: bool| {
        let store = rig.state.store();
        assert!(store.set_ask_for_access(GMAIL, on, now_ms()).unwrap());
    };
    let both = [FIND, SEND];
    assert_eq!(listed(&rig, "google_gmail_").await, both);
    switch(false);
    assert_eq!(listed(&rig, "google_gmail_").await, [] as [&str; 0]);
    assert_eq!(listed(&rig, "google_calendar_").await.len(), 2);
    let off = rig.call(CEDAR, FIND).await;
    assert_eq!(off["structuredContent"]["detail"]["card"], "off", "{off}");
    switch(true);
    assert_eq!(listed(&rig, "google_gmail_").await, both);
    switch(false);

    // One of the permissions is enough to try, and then each tool counts alone.
    // This vault doesn't say when the person signed in.
    let mut listing = google_listing(&[SETTINGS]);
    listing["result"]["credentials"][0]
        .as_object_mut()
        .unwrap()
        .remove("signed_in_at_ms");
    rig.set_vault(listing);
    rig.list();
    assert_eq!(listed(&rig, "google_gmail_").await, both);
    rig.needs("search_threads", &[MODIFY]);
    rig.service.lock().unwrap().challenge = Some(google_challenge(&GOOGLE_NAMES));
    assert_eq!(rig.refused(CEDAR, FIND).await, "off");
    assert_eq!(listed(&rig, "google_gmail_").await, [SEND]);
    rig.list();
    assert_eq!(listed(&rig, "google_gmail_").await, [SEND]);
    // Another permission can only come from a new sign-in.
    rig.grant(&[SETTINGS, LABELS]);
    assert_eq!(listed(&rig, "google_gmail_").await, both);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn slack_gets_the_same_card_with_its_own_name() {
    let mut listing = google_listing(&[]);
    let row = &mut listing["result"]["credentials"][0];
    row["id"] = json!("oauth:slack:team");
    row["provider"] = json!("slack");
    row["refresh_adapter"] = json!("slack");
    row["categories"] = json!(["connector", "slack-native"]);
    row["scopes"] = json!(["users:read"]);
    let mut rig = Rig::without_plugin(listing);
    rig.approvals.declare(&[
        HOSTED_CAPABILITY,
        ASKED_BY_CAPABILITY,
        TARGET_ID,
        NOTICES_CAPABILITY,
    ]);
    rig.service.lock().unwrap().listed = set(&["send_message"]);
    let slack = Plugin {
        slug: "slack",
        title: "Slack",
        profile: Some("slack"),
        scopes: &["chat:write"],
        ..GMAIL_PLUGIN
    };
    add(rig.state.store(), &slack);
    rig.list();
    rig.asked_probes();
    assert_eq!(rig.refused(CEDAR, "slack_send_message").await, "filed");
    rig.pass(false, 0).await;
    let card = filed(&rig.approvals);
    assert_eq!(card["params"]["title"], "Slack needs another permission");
    assert_eq!(card["params"]["sign_in"]["provider"], "slack");
    assert_eq!(card["params"]["sign_in"]["id"], "oauth:slack:team");
    assert_eq!(
        card["params"]["facts"][0]["value"],
        "“Send messages as you”"
    );
    pin_in(CARD_SET, "card-filed-slack.json", card);
}

/// The probe task's own pass comes once a minute, and until it had listed the
/// tools the apps showed that they were still waiting for them.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_new_plugins_tools_are_read_at_once() {
    let rig = Rig::without_plugin(google_listing(&[EVENTS]));
    let asked = || rig.state.runtime.probe_waits.asked_for_test();
    let apply = |plugin: &Plugin<'_>| {
        let ids = add(rig.state.store(), plugin);
        crate::catalog_consumer::activation::installs_applied(&rig.state, ids, false);
    };
    rig.service.lock().unwrap().listed = set(&["search_events"]);
    apply(&CALENDAR_PLUGIN);
    assert_eq!(asked(), [] as [&str; 0], "no sign-in is bound yet");
    rig.list();
    assert_eq!(rig.row_of(CALENDAR).get("tools"), None);
    rig.asked_probes();
    assert_eq!(rig.service.lock().unwrap().list_reads, 1);
    assert_eq!(rig.row_of(CALENDAR)["tools"], json!({"usable":1,"held":0}));
    rig.list();
    assert_eq!(asked(), [] as [&str; 0], "the list was read");

    // A server without a sign-in, and an update that moves the server while
    // the sign-in stays bound, have no later step that could ask.
    apply(&Plugin {
        slug: "docs",
        title: "Docs",
        profile: None,
        scopes: &[],
        ..GMAIL_PLUGIN
    });
    assert_eq!(asked(), ["plugin-cortexkit__docs"]);
    apply(&Plugin {
        version: "1.1.0",
        address: "https://calendar.example.test/v2",
        ..CALENDAR_PLUGIN
    });
    assert_eq!(asked(), [CALENDAR]);
}
