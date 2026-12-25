//! "Always allow" from a page of an app, signed for all of the person's computers.

use super::always::{email_digest, list_tools, restore, shared_rows, ME};
use super::denies::{
    app, listed, mail_plugin, mail_rig, permission, BIRCH, CEDAR, CONNECTION, MAIL,
};
use super::*;
use cortexkit_fleet_guard::cingulate_grant::{ResourceKind, RowInput};
use plexus_core::credentials::{CredentialError, CredentialSource};
use plexus_core::email::SignIn;
use plexus_core::storage::fleet_guard::{PageAllow, PageAllowRefused, PageChoice};
use plexus_core::storage::target_rules::{
    NewTargetRule, RuleEffect, RuleHolder, RuleOrigin, RuleTarget,
};
use plexus_core::storage::AuditActor;
use plexus_core::{CatalogActionInput, GovernanceEngine, MockTransport};

/// A second plugin that sends email, from another account.
pub(super) const POST: &str = "@example/plugin-post";
pub(super) const POST_CONNECTION: &str = "plugin-example__post";
pub(super) const WORK: &str = "work@example.com";
pub(super) const ANNA: &str = "anna@example.com";
pub(super) const OPERATOR: AuditActor<'static> = AuditActor {
    kind: "operator_app",
    principal: "direct",
};

pub(super) struct Mailboxes;

impl CredentialSource for Mailboxes {
    fn email_sign_ins(&self) -> Result<Vec<SignIn>, CredentialError> {
        let sign_in = |name: &str, address: &str| SignIn {
            credential_id: Some(format!("oauth:{name}")),
            account_id: Some(format!("account-{name}")),
            address: Some(address.into()),
        };
        Ok(vec![
            sign_in("mail", "Me@example.com"),
            sign_in("post", WORK),
        ])
    }
}

pub(super) struct Page {
    pub(super) rig: SharingRig,
    routes: Arc<RouteBindings>,
}

impl Page {
    pub(super) async fn switched_off(label: &str) -> Self {
        let mut rig = mail_rig(label);
        install_post(&rig);
        list_tools(&rig);
        let runtime = &mut Arc::get_mut(&mut rig.state).unwrap().runtime;
        runtime.engine = GovernanceEngine::new(
            Arc::clone(&runtime.store),
            Arc::new(Mailboxes) as Arc<dyn CredentialSource>,
            Arc::new(MockTransport::default()) as Arc<dyn plexus_core::Transport>,
        )
        .with_consent_cards(Arc::new(ConsentCards::new(rig.approvals.clone())));
        let routes = app(&rig).await;
        let page = Self { rig, routes };
        page.sql(
            "UPDATE connections SET status='active';
             UPDATE catalog_actions SET tool_label='write',
                 tool_annotations_json=(SELECT a.tool_annotations_json FROM catalog_actions a
                     WHERE a.connection_id='plugin-example__mail' AND a.name='save_note'),
                 tool_annotations_hash=(SELECT a.tool_annotations_hash FROM catalog_actions a
                     WHERE a.connection_id='plugin-example__mail' AND a.name='save_note')
             WHERE connection_id='plugin-example__post'",
        );
        let store = page.rig.state.store();
        for (connection, credential) in
            [(CONNECTION, "oauth:mail"), (POST_CONNECTION, "oauth:post")]
        {
            let generation = store
                .connection("direct", connection)
                .unwrap()
                .unwrap()
                .generation;
            assert!(store
                .rebind_credential_reference("direct", connection, generation, credential)
                .unwrap());
        }
        page
    }

    pub(super) async fn new(label: &str) -> Self {
        let page = Self::switched_off(label).await;
        page.rig.state.runtime.fleet_guard.writes.turn_on();
        page
    }

    pub(super) fn sql(&self, sql: &str) {
        rusqlite::Connection::open(&*self.rig.database)
            .unwrap()
            .execute_batch(sql)
            .unwrap();
    }

    pub(super) fn count(&self, what: &str) -> i64 {
        rusqlite::Connection::open(&*self.rig.database)
            .unwrap()
            .query_row(&format!("SELECT count(*) FROM {what}"), [], |row| {
                row.get(0)
            })
            .unwrap()
    }

    /// Shared permissions, and those of this computer alone for a tool and for email.
    pub(super) fn allows(&self) -> (i64, i64, i64) {
        let live = "WHERE effect='allow' AND revoked_at_ms IS NULL";
        (
            self.count("fleet_allows"),
            self.count(&format!("target_rules {live}")),
            self.count(&format!("email_rules {live}")),
        )
    }

    /// What the audit says about rules, from the oldest on: who, what, why, and which rule.
    pub(super) fn audit(&self) -> Vec<[String; 4]> {
        rusqlite::Connection::open(&*self.rig.database)
            .unwrap()
            .prepare(
                "SELECT actor, action, reason_code, rule_id FROM audit_journal
                 WHERE action IN ('rule_add','rule_revoke') ORDER BY rowid",
            )
            .unwrap()
            .query_map([], |row| {
                Ok([row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?])
            })
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap()
    }

    /// Calls an operation. A question to the person would come back in the place of the reply.
    async fn call(&self, method: &str, params: &Value) -> Value {
        let request = json!({"method": method, "params": params});
        ask(&self.rig.state, &self.routes, request).await
    }

    async fn prepare(&self, params: &Value) -> Value {
        self.call("rules.prepare", params).await
    }

    async fn add(&self, params: &Value, container: &[u8]) -> Value {
        self.call("rules.add", &with_container(params, container))
            .await
    }

    async fn sign(&self, params: &Value) -> Vec<u8> {
        sign(&self.prepare(params).await, &phone())
    }

    /// Both permissions as they are for this computer alone.
    fn allow_here(&self) {
        let store = self.rig.state.store();
        let rule = NewTargetRule {
            holder: RuleHolder::Agent(CEDAR.into()),
            action: "save_note".into(),
            target: RuleTarget::Action,
            effect: RuleEffect::Allow,
            made_by: RuleOrigin::App,
        };
        store
            .add_target_rule_audited("direct", CONNECTION, &rule, OPERATOR, None)
            .unwrap();
        let of_page = to_anna();
        store
            .add_email_rules(
                "direct",
                &serde_json::from_value::<Vec<_>>(of_page["email"]["accounts"].clone()).unwrap(),
                &Mailboxes.email_sign_ins().unwrap(),
                CEDAR,
                &serde_json::from_value(of_page["email"]["recipients"].clone()).unwrap(),
                RuleEffect::Allow,
                OPERATOR,
                None,
            )
            .unwrap()
            .unwrap();
        assert_eq!(self.allows(), (0, 1, 1));
    }

    /// The rows of `permissions.list` that count on several computers.
    pub(super) async fn rows(&self) -> Vec<Value> {
        shared_rows(&listed(&self.rig, None).await)
    }
}

fn install_post(rig: &SharingRig) {
    let mut manifest = mail_plugin().manifest.json;
    manifest["key"] = json!("example__post");
    manifest["name"] = json!("Post");
    manifest["transport"]["url"] = json!("https://post.example.com/mcp");
    manifest["actions_baseline"].as_array_mut().unwrap().push(
        json!({"name": "open_page", "risk": "write",
                     "words": {"to": "open", "does": "opens a page"},
                     "targets": [{"pointer": "/url", "kind": "web.host"}]}),
    );
    let plugin = ReviewedPlugin {
        package: POST.into(),
        manifest: plexus_core::ingest_value(manifest).unwrap(),
        ..mail_plugin()
    };
    let access = PluginPackageAccess {
        capability: PluginCapability {
            tag: "plugin:example.post/v1".into(),
            title: "Post".into(),
            summary: "Sends email.".into(),
            guide: "Guide".into(),
        },
        tool_names: Default::default(),
        picks: None,
    };
    let store = rig.state.store();
    store
        .apply_catalog_plugins_with_access(
            "post",
            &[plugin],
            &[MAIL].into(),
            &BTreeMap::from([(POST.to_owned(), access)]),
        )
        .unwrap();
    for name in ["send_message", "open_page"] {
        store
            .upsert_catalog_action(&CatalogActionInput {
                connection_id: POST_CONNECTION.into(),
                principal: "direct".into(),
                name: name.into(),
                title: None,
                schema_hash: "schema".into(),
                schema: json!({"type": "object"}),
                risk: "write".into(),
                severity: "S2".into(),
                ask_first: true,
                status: "active".into(),
                quarantine_reason: None,
                reconciliation: None,
            })
            .unwrap();
    }
}

fn saving(holder: Value) -> Value {
    json!({"connection_id": CONNECTION, "action": "save_note", "holder": holder, "effect": "allow"})
}

fn fonso(agent: &str) -> Value {
    json!({"kind": "agent", "agent_id": agent})
}

pub(super) fn my_account() -> Value {
    json!({"connection_id": CONNECTION, "credential_id": "oauth:mail",
           "account_id": "account-mail", "address": "Me@example.com"})
}

fn work_account() -> Value {
    json!({"connection_id": POST_CONNECTION, "credential_id": "oauth:post",
           "account_id": "account-post", "address": WORK})
}

fn mailing(accounts: Vec<Value>, recipients: Value) -> Value {
    json!({"holder": fonso(CEDAR), "effect": "allow",
           "email": {"accounts": accounts, "recipients": recipients}})
}

pub(super) fn anna() -> Value {
    json!({"kind": "exact", "value": ANNA})
}

fn to_anna() -> Value {
    mailing(vec![my_account()], anna())
}

fn from_both() -> Value {
    let anybody = json!({"kind": "domain", "value": "example.org"});
    mailing(vec![work_account(), my_account()], anybody)
}

fn with_container(params: &Value, container: &[u8]) -> Value {
    let mut params = params.clone();
    params["container_b64url"] = json!(URL_SAFE_NO_PAD.encode(container));
    params
}

/// What the person's device does with the one record.
fn sign(prepared: &Value, key: &p256::ecdsa::SigningKey) -> Vec<u8> {
    let records = prepared["result"]["records"].as_array();
    let [record] = records.map(Vec::as_slice).unwrap_or_default() else {
        panic!("not one record: {prepared}");
    };
    let part = |name: &str| {
        URL_SAFE_NO_PAD
            .decode(record[name].as_str().unwrap())
            .unwrap()
    };
    sign_drawn(&part("record_b64url"), &part("payload_b64url"), key)
}

fn nothing(reason: &str) -> Value {
    json!({"result": {"records": [], "reason": reason}})
}

fn wrong_container(reason: &str) -> Value {
    json!({"code": "invalid_request", "message": format!("{reason}: container_b64url"),
           "detail": {"field": "container_b64url", "reason": reason}})
}

fn code(reply: &Value) -> &str {
    reply["code"].as_str().unwrap_or_else(|| panic!("{reply}"))
}

fn save_from_page() -> PageAllow {
    PageAllow {
        agent_id: CEDAR.into(),
        what: PageChoice::Tool {
            connection: CONNECTION.into(),
            name: "save_note".into(),
        },
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn what_ships_draws_nothing_up_and_takes_no_signature() {
    let page = Page::switched_off("page-off").await;
    for params in [saving(fonso(CEDAR)), to_anna()] {
        assert_eq!(page.prepare(&params).await, nothing("stays_here"));
        assert_eq!(
            page.add(&params, b"{}").await,
            wrong_container("unknown_field")
        );
    }
    page.rig
        .key_book(|book| book["computers"].as_array_mut().unwrap().clear());
    let params = saving(fonso(CEDAR));
    assert_eq!(page.prepare(&params).await, nothing("this_computer_only"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_signed_tool_counts_at_once_and_ends_the_rule_of_this_computer() {
    let page = Page::new("page-tool").await;
    page.allow_here();
    let params = saving(fonso(CEDAR));
    // The person verifies that it's them on this page at every level.
    page.rig.approvals.now().card_check = Some(json!({"card_check": "tap"}));
    let prepared = page.prepare(&params).await;
    let result = &prepared["result"];
    let record = &result["records"][0];
    assert_eq!(
        record["lines"],
        json!(["Cedar may always use save_note with Mail."])
    );
    assert_eq!(record["signing"], "check");
    assert_eq!(result["names"], json!({CEDAR: "Cedar"}));
    assert_eq!(result["subject_names"], json!({MAIL: "Mail"}));
    assert_eq!(result["computers"][ELSEWHERE]["name"], "Laptop");
    assert_eq!(result["publish_accepts"], json!(["subject_names"]));
    assert_eq!(page.rig.records_held(), 0, "preparing stores nothing");
    assert_eq!(page.allows(), (0, 1, 1));
    let local = page.audit()[0][3].clone();

    let container = sign(&prepared, &phone());
    let reply = page.add(&params, &container).await;
    let id = reply["rule_id"].as_str().unwrap().to_owned();
    assert_eq!(
        reply,
        json!({"outcome": "added", "rule_id": id, "shared": true})
    );
    assert_eq!(page.allows(), (1, 0, 1));
    let list = json!({"connection_id": CONNECTION});
    let rules = page.call("policies.list", &list).await["rules"].clone();
    assert_eq!(rules.as_array().unwrap().len(), 1);
    assert_eq!(rules[0]["id"], id.as_str());
    assert_eq!(rules[0]["shared"], true);
    let said = |row: [&str; 4]| row.map(str::to_owned);
    assert_eq!(
        page.audit()[2..],
        [
            said(["operator_app", "rule_add", "applied", &id]),
            said(["plexus", "rule_revoke", "became_shared", &local]),
        ]
    );
}

/// Catches a call that fails because its first answer got lost, and one that gives back what the
/// person took away.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_same_container_again_changes_nothing_until_the_permission_is_taken_away() {
    let page = Page::new("page-again").await;
    let tool = saving(fonso(CEDAR));
    let (note, mail) = (page.sign(&tool).await, page.sign(&from_both()).await);
    let first = page.add(&tool, &note).await;
    let mails = page.add(&from_both(), &mail).await;
    let mut again = first.clone();
    again["outcome"] = json!("unchanged");
    for _ in 0..2 {
        assert_eq!(page.add(&tool, &note).await, again);
        assert_eq!(page.add(&from_both(), &mail).await, mails);
    }
    // A record can be delivered for a week. This one is here already.
    set_time(&page.rig.state, NOW + 30 * 86_400_000);
    assert_eq!(page.add(&tool, &note).await, again);
    assert_eq!((page.rig.records_held(), page.allows()), (0, (3, 0, 0)));
    set_time(&page.rig.state, NOW);
    assert_eq!(page.rig.records_held(), 2);

    let approvals = super::denies::cingulate(&page.rig).await;
    for row in page.rows().await {
        let request = json!({"method": "permissions.revoke", "params": {"id": row["id"]}});
        let reply = ask(&page.rig.state, &approvals, request).await;
        assert_eq!(reply["result"]["outcome"], "revoked");
    }
    assert_eq!(code(&page.add(&tool, &note).await), "grant_changed");
    assert_eq!(code(&page.add(&from_both(), &mail).await), "grant_changed");
    call_step(&page.rig.state);
    assert_eq!(page.allows(), (0, 0, 0));
    // Asking anew gives another record, and that one counts.
    let note = page.sign(&tool).await;
    assert_eq!(page.add(&tool, &note).await["outcome"], "added");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn several_accounts_are_rows_of_one_record() {
    let page = Page::new("page-mail").await;
    page.allow_here();
    let prepared = page.prepare(&from_both()).await;
    let result = &prepared["result"];
    assert_eq!(
        result["records"][0]["lines"],
        json!([
            "Cedar may always send email with Mail (me@example.com) to anyone at example.org.",
            "Cedar may always send email with Post (work@example.com) to anyone at example.org.",
        ])
    );
    assert_eq!(
        result["subject_names"],
        json!({format!("{MAIL}:{ME}"): "Mail (me@example.com)",
               format!("{POST}:{WORK}"): "Post (work@example.com)"})
    );
    let reply = page.add(&from_both(), &sign(&prepared, &phone())).await;
    // In the order in which the person chose the accounts.
    let rules = reply["rules"].as_array().unwrap();
    let labels: Vec<_> = rules.iter().map(|row| row["scope_label"].clone()).collect();
    assert_eq!(
        labels,
        [
            "Cedar may send email from work@example.com to anyone at example.org",
            "Cedar may send email from me@example.com to anyone at example.org",
        ]
    );
    assert!(rules
        .iter()
        .all(|row| row["fleet"]["computers"] == json!([HERE, ELSEWHERE])));
    let listed = page.rows().await;
    assert_eq!(listed.len(), 2);
    assert!(rules.iter().all(|row| listed.contains(row)));
    assert_eq!(
        page.allows(),
        (2, 1, 1),
        "one to Anna is another permission"
    );

    let container = page.sign(&to_anna()).await;
    page.add(&to_anna(), &container).await;
    assert_eq!(page.allows(), (3, 1, 0));

    let anyone = mailing(vec![my_account()], json!({"kind": "anyone"}));
    let prepared = page.prepare(&anyone).await;
    assert_eq!(
        prepared["result"]["records"][0]["lines"],
        json!(["Cedar may always send email with Mail (me@example.com) to anyone."])
    );
    let reply = page.add(&anyone, &sign(&prepared, &phone())).await;
    assert_eq!(reply["rules"].as_array().unwrap().len(), 1, "{reply}");
}

/// Catches an app that lets a person sign what then counts here only, or nowhere.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn what_can_only_count_here_says_so() {
    let of_tool = |field: &str, value: Value| {
        let mut params = saving(fonso(CEDAR));
        params[field] = value;
        params
    };
    let every_tool = of_tool("action", json!("*"));
    let mut website = of_tool("action", json!("open_page"));
    website["connection_id"] = json!(POST_CONNECTION);
    // Its card only offers single websites, so the tool as a whole is never signed either.
    let any_website = website.clone();
    website["target"] = json!({"kind": "web.host", "scope": "domain", "value": "example.com"});
    let every_fonso = saving(json!({"kind": "any_local"}));
    let tool = saving(fonso(CEDAR));

    type Change = fn(&Page);
    let as_it_is: Change = |_| {};
    let cases: [(&str, Change, Vec<Value>); 7] = [
        (
            "never signed",
            as_it_is,
            vec![every_tool, website, any_website, every_fonso],
        ),
        (
            "an older Approvals",
            |page| page.rig.approvals.now().takes_grants = false,
            vec![tool.clone(), to_anna()],
        ),
        (
            "catching up",
            |page| {
                page.sql("UPDATE fleet_guard SET state_json=json_remove(state_json,'$.caught_up')")
            },
            vec![tool.clone(), to_anna()],
        ),
        (
            "the person calls sending destructive",
            |page| {
                page.sql(
                    "UPDATE catalog_actions SET tool_label='destructive', tool_label_source='you'
                         WHERE name='send_message' AND connection_id='plugin-example__post'",
                )
            },
            vec![from_both()],
        ),
        (
            "a server that the person added",
            |page| {
                page.sql(
                    "UPDATE catalog_plugin_installs SET package='@local/plugin-mail'
                         WHERE package='@example/plugin-mail';
                     UPDATE app_manifests SET plugin_package='@local/plugin-mail'
                         WHERE plugin_package='@example/plugin-mail'",
                )
            },
            vec![tool.clone(), to_anna(), from_both()],
        ),
        (
            "a connection made by hand",
            |page| {
                page.sql(
                    "UPDATE catalog_plugin_installs SET connection_id='another'
                         WHERE package='@example/plugin-mail'",
                )
            },
            vec![tool.clone(), to_anna()],
        ),
        (
            "a tool that nobody has listed",
            |page| page.sql("UPDATE catalog_actions SET tool_annotations_hash=NULL"),
            vec![tool.clone()],
        ),
    ];
    for (case, change, all) in cases {
        let page = Page::new("page-here").await;
        change(&page);
        for params in &all {
            let reply = page.prepare(params).await;
            assert_eq!(reply, nothing("stays_here"), "{case}: {params}");
        }
        page.rig
            .key_book(|book| book["computers"].as_array_mut().unwrap().clear());
        let reply = page.prepare(&all[0]).await;
        assert_eq!(reply, nothing("this_computer_only"), "{case}");
    }
}

/// Catches a check that only one of the two calls makes.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn both_calls_refuse_the_same_before_they_ask() {
    let page = Page::new("page-refusals").await;
    page.sql(
        "UPDATE catalog_actions SET tool_label='destructive', tool_label_source='you'
             WHERE connection_id='plugin-example__post' AND name='open_page'",
    );
    let place = Some((ResourceKind::Email, "exact:press@example.com"));
    let press = may_not(None, MAIL, ("email.send", "Send email"), place);
    let birch = may_not(Some(BIRCH), MAIL, ("tool:save_note", "Use save_note"), None);
    page.rig.deliver(&deny(1, vec![press], NOW - 2_000));
    page.rig.deliver(&deny(2, vec![birch], NOW - 1_000));

    let of_tool = |connection: &str, action: &str| {
        let mut params = saving(fonso(CEDAR));
        params["connection_id"] = json!(connection);
        params["action"] = json!(action);
        params
    };
    let to = |kind: &str, value: &str| {
        mailing(vec![my_account()], json!({"kind": kind, "value": value}))
    };
    let mut changed = my_account();
    changed["account_id"] = json!("account-other");
    let mut unknown = saving(fonso(CEDAR));
    unknown["example"] = json!(1);
    let cases = [
        ("stopped_by_deny", saving(fonso(BIRCH))),
        ("stopped_by_deny", to("exact", "press@example.com")),
        ("unknown_connection", of_tool("example", "save_note")),
        ("unknown_action", of_tool(CONNECTION, "example")),
        ("email_rule_required", of_tool(CONNECTION, "send_message")),
        (
            "destructive_tool_allow_forbidden",
            of_tool(POST_CONNECTION, "open_page"),
        ),
        ("invalid_target_value", to("exact", "nobody")),
        ("public_mail_domain", to("domain", "gmail.com")),
        ("email_scope_changed", mailing(vec![changed], anna())),
        ("invalid_request", mailing(vec![], anna())),
        ("invalid_request", unknown),
    ];
    for (expected, params) in cases {
        let refused = page.prepare(&params).await;
        assert_eq!(code(&refused), expected, "{params}");
        assert_eq!(page.call("rules.add", &params).await, refused);
        assert_eq!(page.add(&params, b"{}").await, refused);
    }
    // A "Don't allow" needs no signature.
    let mut no = saving(fonso(CEDAR));
    no["effect"] = json!("deny");
    let refused = page.prepare(&no).await;
    assert_eq!(refused["detail"]["field"], "effect", "{refused}");
    assert_eq!(page.add(&no, b"{}").await, wrong_container("unknown_field"));
    let mut container = saving(fonso(CEDAR));
    container["container_b64url"] = json!("e30");
    assert_eq!(code(&page.prepare(&container).await), "invalid_request");
}

/// Catches trust in the request: only what was signed says what the person allowed.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn only_exactly_these_rows_are_taken() {
    let page = Page::new("page-exact").await;
    let refused = wrong_container("not_this_permission");
    let signed = |rows: Vec<RowInput>| GrantSpec::new(50, rows, NOW - 1_000).sign();
    let tool = |agent, name| always_tool(agent, MAIL, name, &super::always::tool_digest(name));
    let mail = |package, account, to: &str| {
        always_email(
            CEDAR,
            package,
            account,
            &format!("exact:{to}"),
            &email_digest(),
        )
    };
    let saves = || tool(CEDAR, "save_note");
    let mine = || mail(MAIL, ME, ANNA);
    let work = || mail(POST, WORK, ANNA);
    let plain = GrantSpec::new(50, vec![saves()], NOW - 1_000);
    let mut ends = plain.clone();
    ends.expires_at_ms = Some(NOW as i64 + 1_000_000);

    let both = mailing(vec![my_account(), work_account()], anna());
    let note = saving(fonso(CEDAR));
    let cases = [
        (
            "another Fonso",
            &note,
            signed(vec![tool(BIRCH, "save_note")]),
        ),
        (
            "another tool",
            &note,
            signed(vec![tool(CEDAR, "send_message")]),
        ),
        ("one more", &note, signed(vec![saves(), mine()])),
        ("access", &note, permission(50, CEDAR).sign()),
        ("a time", &note, ends.sign()),
        ("a replacement", &note, plain.clone().replacing(1).sign()),
        ("not a permission", &note, removal(90, &[1], 1)),
        ("no record at all", &note, b"{}".to_vec()),
        ("an address", &note, signed(vec![mine()])),
        ("an account too few", &both, signed(vec![mine()])),
        (
            "an account too many",
            &to_anna(),
            signed(vec![mine(), work()]),
        ),
        (
            "another account",
            &to_anna(),
            signed(vec![mail(MAIL, WORK, ANNA)]),
        ),
        (
            "another plugin",
            &to_anna(),
            signed(vec![mail(POST, ME, ANNA)]),
        ),
        (
            "another address",
            &to_anna(),
            signed(vec![mail(MAIL, ME, "ben@example.com")]),
        ),
        (
            "one of two is another",
            &both,
            signed(vec![mine(), mail(POST, WORK, "ben@example.com")]),
        ),
        // Such a rule is never signed at all.
        (
            "any Fonso",
            &saving(json!({"kind": "any_local"})),
            plain.sign(),
        ),
    ];
    for (case, params, container) in cases {
        assert_eq!(page.add(params, &container).await, refused, "{case}");
    }
    let mut unreadable = note.clone();
    unreadable["container_b64url"] = json!("?");
    let reply = page.call("rules.add", &unreadable).await;
    assert_eq!(reply, wrong_container("base64url_required"));
    assert_eq!((page.rig.records_held(), page.allows()), (0, (0, 0, 0)));

    let reply = page.add(&note, &plain.sign()).await;
    assert_eq!(reply["outcome"], "added", "{reply}");
    let signed = GrantSpec::new(51, vec![work(), mine()], NOW - 1_000).sign();
    let reply = page.add(&both, &signed).await;
    assert_eq!(reply["rules"].as_array().unwrap().len(), 2, "{reply}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_signature_that_doesnt_count_now_leaves_nothing() {
    let page = Page::new("page-later").await;
    let note = saving(fonso(CEDAR));
    let by_stranger = sign(&page.prepare(&note).await, &stranger());
    let refused = page.add(&note, &by_stranger).await;
    assert_eq!(code(&refused), "signer_unknown");
    assert_eq!(refused["detail"], json!({"retryable": true}));
    assert_eq!(page.rig.records_held(), 0);
    page.rig.meet_the_stranger();
    assert_eq!(page.allows(), (0, 0, 0), "it wasn't kept");
    assert_eq!(page.add(&note, &by_stranger).await["outcome"], "added");

    // The service changes the tool, and one of the two plugins gets another email tool.
    let page = Page::new("page-changed").await;
    let (saved, mailed) = (page.sign(&note).await, page.sign(&from_both()).await);
    page.sql("UPDATE catalog_actions SET schema_hash='other' WHERE name='save_note'");
    page.sql(
        "UPDATE app_manifests SET manifest_json=json_set(manifest_json,
             '$.actions_baseline[0].args_allowed', json('[\"to\"]')) WHERE key='example__post'",
    );
    for (params, container) in [(&note, &saved), (&from_both(), &mailed)] {
        let refused = page.add(params, container).await;
        assert_eq!(code(&refused), "grant_changed");
        assert!(refused.get("detail").is_none(), "{refused}");
    }
    assert_eq!((page.rig.records_held(), page.allows()), (0, (0, 0, 0)));

    let page = Page::new("page-paused").await;
    let container = page.sign(&note).await;
    page.rig.deliver(&permission(3, CEDAR).sign());
    restore(&page.rig);
    let refused = page.add(&note, &container).await;
    assert_eq!(code(&refused), "resync_pending");
    assert_eq!(refused["detail"], json!({"retryable": true}));
    assert_eq!(page.rig.records_held(), 1);
}

/// A permission to send email always needs the check, whatever the person's setting is.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_email_permission_that_was_signed_after_a_tap_is_refused_and_not_kept() {
    let page = Page::new("page-tapped-email").await;
    page.rig.know_second_key();
    page.rig.approvals.now().card_check = Some(json!({"card_check": "tap"}));
    let prepared = page.prepare(&to_anna()).await;
    assert_eq!(prepared["result"]["records"][0]["signing"], "check");
    let refused = page
        .add(&to_anna(), &sign(&prepared, &phone_after_a_tap()))
        .await;
    assert_eq!(code(&refused), "grant_changed");
    assert_eq!((page.rig.records_held(), page.allows()), (0, (0, 0, 0)));
}

/// Catches a good signature that is stronger than a "no" from another computer, both before the
/// call and between its first look and its write.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_dont_allow_that_arrives_after_preparing_wins() {
    let page = Page::new("page-denied").await;
    let note = saving(fonso(CEDAR));
    let (saved, mailed) = (page.sign(&note).await, page.sign(&from_both()).await);
    let sends = may_not(None, POST, ("email.send", "Send email"), None);
    let saves = may_not(Some(CEDAR), MAIL, ("tool:save_note", "Use save_note"), None);
    page.rig.deliver(&deny(60, vec![sends, saves], NOW - 1_000));
    for (params, container) in [(&note, &saved), (&from_both(), &mailed)] {
        assert_eq!(code(&page.add(params, container).await), "stopped_by_deny");
    }
    let late = |allow: PageAllow, container: &[u8]| {
        let sign_ins = Mailboxes.email_sign_ins().unwrap();
        writing::take_page_allow(&page.rig.state, container, &allow, &sign_ins, OPERATOR)
            .unwrap()
            .unwrap_err()
    };
    assert!(matches!(
        late(save_from_page(), &saved),
        PageAllowRefused::StoppedByDeny(_)
    ));
    let email = from_both()["email"].clone();
    let what = PageChoice::Email {
        accounts: serde_json::from_value(email["accounts"].clone()).unwrap(),
        to: serde_json::from_value(email["recipients"].clone()).unwrap(),
    };
    let agent_id = CEDAR.to_owned();
    assert!(matches!(
        late(PageAllow { agent_id, what }, &mailed),
        PageAllowRefused::Email(
            plexus_core::storage::email_rules::SaveEmailRulesError::StoppedByDeny(_)
        )
    ));
    assert_eq!((page.rig.records_held(), page.allows()), (1, (0, 0, 0)));
}

/// Catches a permission without its audit row, or one that took the rule of this computer away
/// and then wasn't saved.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_write_that_fails_anywhere_leaves_everything_as_it_was() {
    for (label, fails) in [
        (
            "page-no-audit",
            "BEFORE INSERT ON audit_journal WHEN NEW.action='rule_add'",
        ),
        ("page-no-table", "BEFORE INSERT ON fleet_allows"),
        ("page-no-end", "BEFORE UPDATE ON target_rules"),
    ] {
        let page = Page::new(label).await;
        page.allow_here();
        let before = page.audit();
        let note = saving(fonso(CEDAR));
        let container = page.sign(&note).await;
        page.sql(&format!(
            "CREATE TRIGGER example {fails} BEGIN SELECT RAISE(ABORT, 'example'); END"
        ));
        let refused = page.add(&note, &container).await;
        assert_eq!(code(&refused), "store_failure", "{label}");
        assert_eq!(page.rig.records_held(), 0, "{label}");
        assert_eq!(page.allows(), (0, 1, 1), "{label}");
        assert_eq!(page.audit(), before, "{label}");
        page.sql("DROP TRIGGER example");
        assert_eq!(page.add(&note, &container).await["outcome"], "added");
        assert_eq!(page.allows(), (1, 0, 1), "{label}");
    }
}

fn remove_notes_ahead(rig: &SharingRig) {
    let cancel = cancel_row(
        &format!("package:{MAIL}"),
        row_key(CEDAR, MAIL),
        Some("tool.unasked:save_note"),
    );
    rig.deliver(&removal_with(90, vec![cancel], REMOVED_AT));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_removal_dated_ahead_keeps_a_rule_here_until_its_time() {
    let page = Page::new("page-removal-ahead").await;
    let note = saving(fonso(CEDAR));
    remove_notes_ahead(&page.rig);
    assert_eq!(
        page.prepare(&note).await,
        json!({"result": {
            "records": [], "reason": "stays_here", "from_ms": REMOVED_AT
        }})
    );
    assert!(page.prepare(&saving(fonso(BIRCH))).await["result"]["records"][0].is_object());
    set_time(&page.rig.state, REMOVED_AT);
    assert!(page.prepare(&note).await["result"]["records"][0].is_object());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_rule_for_two_accounts_waits_for_the_later_removal() {
    let page = Page::new("page-two-removals-ahead").await;
    for (number, package, account, time) in
        [(90, MAIL, ME, REMOVED_AT + 1), (91, POST, WORK, REMOVED_AT)]
    {
        let subject = format!("connection:{package}:{account}");
        let key = format!("agent:{CEDAR}|{subject}|email:domain:example.org");
        let cancel = cancel_row(&subject, key, Some("email.send_unasked"));
        page.rig.deliver(&removal_with(number, vec![cancel], time));
    }
    assert_eq!(
        page.prepare(&from_both()).await,
        json!({"result": {
            "records": [], "reason": "stays_here", "from_ms": REMOVED_AT + 1
        }})
    );
    set_time(&page.rig.state, REMOVED_AT + 1);
    assert!(page.prepare(&from_both()).await["result"]["records"][0].is_object());
}

/// The calls and replies for the apps. See the README beside them.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rules_prepare_samples_are_recorded() {
    let page = Page::new("page-samples").await;
    let mut samples = Vec::new();
    let mut record = |name: &'static str, method: &str, params: &Value, reply: &Value| {
        let request = json!({"method": method, "params": params});
        samples.push((name, json!({"request": request, "reply": reply})));
    };
    let (note, birch) = (saving(fonso(CEDAR)), saving(fonso(BIRCH)));

    let prepared = page.prepare(&note).await;
    record("prepare-tool.json", "rules.prepare", &note, &prepared);
    let container = sign(&prepared, &phone());
    for (name, outcome) in [
        ("add-tool.json", "added"),
        ("add-tool-again.json", "unchanged"),
    ] {
        let reply = page.add(&note, &container).await;
        assert_eq!(reply["outcome"], outcome);
        record(
            name,
            "rules.add",
            &with_container(&note, &container),
            &reply,
        );
    }

    let prepared = page.prepare(&to_anna()).await;
    record("prepare-email.json", "rules.prepare", &to_anna(), &prepared);
    let both = from_both();
    let prepared = page.prepare(&both).await;
    let name = "prepare-email-two-accounts.json";
    record(name, "rules.prepare", &both, &prepared);
    let mailed = sign(&prepared, &phone());
    for name in ["add-email.json", "add-email-again.json"] {
        let reply = page.add(&both, &mailed).await;
        record(name, "rules.add", &with_container(&both, &mailed), &reply);
    }
    let list = listed(&page.rig, None).await;
    record(
        "permissions-list.json",
        "permissions.list",
        &json!({}),
        &list,
    );

    // The person takes the first one away again, and the app sends its container once more.
    let approvals = super::denies::cingulate(&page.rig).await;
    let rows = shared_rows(&list);
    let row = rows.iter().find(|row| row["scope"] == "action_rule");
    let request = json!({"method": "permissions.revoke", "params": {"id": row.unwrap()["id"]}});
    ask(&page.rig.state, &approvals, request).await;
    let reply = page.add(&note, &container).await;
    assert_eq!(code(&reply), "grant_changed");
    let sent = with_container(&note, &container);
    record("add-tool-taken-away.json", "rules.add", &sent, &reply);

    let stopped = page.sign(&birch).await;
    let no = may_not(Some(BIRCH), MAIL, ("tool:save_note", "Use save_note"), None);
    // The permissions above have the numbers from 1 on.
    page.rig.deliver(&deny(60, vec![no], NOW - 1_000));
    let reply = page.add(&birch, &stopped).await;
    assert_eq!(code(&reply), "stopped_by_deny");
    let sent = with_container(&birch, &stopped);
    record("add-stopped-by-deny.json", "rules.add", &sent, &reply);

    let outdated = page.sign(&note).await;
    page.sql("UPDATE catalog_actions SET schema_hash='other' WHERE name='save_note'");
    let reply = page.add(&note, &outdated).await;
    assert_eq!(code(&reply), "grant_changed");
    let sent = with_container(&note, &outdated);
    record("add-grant-changed.json", "rules.add", &sent, &reply);

    let every_fonso = saving(json!({"kind": "any_local"}));
    let reply = page.prepare(&every_fonso).await;
    let name = "prepare-stays-here.json";
    record(name, "rules.prepare", &every_fonso, &reply);
    page.rig.key_book(|book| book["fleet_id"] = Value::Null);
    let reply = page.prepare(&note).await;
    let name = "prepare-only-this-computer.json";
    record(name, "rules.prepare", &note, &reply);

    let page = Page::new("page-samples-removal").await;
    remove_notes_ahead(&page.rig);
    record(
        "prepare-stays-here-until.json",
        "rules.prepare",
        &note,
        &page.prepare(&note).await,
    );
    crate::test_fixtures::check_captured_samples(
        "rules-prepare-v1",
        "PLEXUS_REGENERATE_RULES_PREPARE",
        samples,
    );
}
