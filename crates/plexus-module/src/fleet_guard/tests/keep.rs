//! "Keep these permissions?": what is on the card, how it's answered, and what a restart or a
//! move to another group leaves behind.

use super::always::{list_tools, restore, tool_digest, ME};
use super::denies::{listed, permission, BIRCH, CEDAR, CONNECTION, MAIL};
use super::from_page::{anna, my_account, Mailboxes, Page, OPERATOR, POST, POST_CONNECTION};
use super::*;
use crate::keep_permissions::Follow;
use cortexkit_fleet_guard::cingulate_grant::{permission_lines, GrantPayload, Name, Names};
use plexus_core::credentials::{CredentialError, CredentialSource};
use plexus_core::email::{Recipients, SignIn};
use plexus_core::storage::target_rules::{
    AddRuleOutcome, NewTargetRule, RuleEffect, RuleHolder, RuleOrigin, RuleTarget,
};
use plexus_core::{CatalogActionInput, GovernanceEngine, MockTransport};
use std::collections::BTreeSet;

const MINUTE: u64 = 60_000;
const HOUR: u64 = 60 * MINUTE;
const DAY: u64 = 24 * HOUR;
/// A third computer.
const THIRD: &str = "0000000000000000000000000000000d";
const NEW_FLEET: &str = "fleet-of-another-computer";

/// One card at Approvals.
pub(crate) struct Card {
    id: String,
    params: Value,
    state: &'static str,
    signed: Vec<Vec<u8>>,
}

impl Card {
    /// The record and the payload of each permission.
    fn drawn(&self) -> Vec<(Vec<u8>, Vec<u8>)> {
        let grant = &self.params["grant"];
        let entries = grant["records"].as_array().cloned();
        entries
            .unwrap_or_else(|| vec![grant.clone()])
            .iter()
            .map(|entry| {
                let part = |name: &str| {
                    let text = entry[name].as_str().unwrap();
                    URL_SAFE_NO_PAD.decode(text).unwrap()
                };
                (part("record_b64url"), part("payload_b64url"))
            })
            .collect()
    }

    fn ids(&self) -> Vec<String> {
        let id = |(record, _): &(Vec<u8>, Vec<u8>)| {
            let record: Value = serde_json::from_slice(record).unwrap();
            record["id"].as_str().unwrap().to_owned()
        };
        self.drawn().iter().map(id).collect()
    }

    fn reply(&self) -> Value {
        let mut reply = json!({
            "elicitation_id": self.id, "kind": "grant", "state": self.state,
            "grant": self.params["grant"], "created_at_ms": NOW,
        });
        if self.state == "approved" {
            reply["state"] = json!("answered");
            reply["answered_choice_id"] = json!("approve");
            let signed: Vec<_> = self
                .signed
                .iter()
                .map(|c| URL_SAFE_NO_PAD.encode(c))
                .collect();
            if let [only] = signed.as_slice() {
                reply["grant_container_b64url"] = json!(only);
            } else {
                let entry =
                    |(id, container)| json!({"grant_id": id, "container_b64url": container});
                reply["grant_containers"] = self.ids().into_iter().zip(signed).map(entry).collect();
            }
        }
        if self.state == "declined" {
            reply["state"] = json!("answered");
            reply["answered_choice_id"] = json!("decline");
        }
        reply
    }
}

type InBetween = Box<dyn FnOnce(&mut Vec<Card>) + Send>;

/// Approvals, as far as it holds the cards that Plexus files by itself. It checks each filing as
/// its contract says.
#[derive(Default)]
pub(crate) struct Desk {
    up_to_date: bool,
    /// What each app that looked lately doesn't know.
    apps: Vec<Vec<&'static str>>,
    /// Approvals and each app know a card with 64 permissions.
    long_cards: bool,
    cards: Vec<Card>,
    /// The next filing gets no answer: it arrived, or it didn't.
    loses_reply: bool,
    loses_filing: bool,
    /// Runs right before the next filing.
    before_filing: Option<InBetween>,
}

fn refused(code: &str) -> ElicitationCallError {
    ElicitationCallError::Refused {
        code: code.into(),
        message: code.into(),
    }
}

impl Desk {
    pub(crate) fn provides(&self, capability: &str) -> bool {
        self.up_to_date
            && [
                "grant-payload-v2/v1",
                "grant-card-alternatives/v1",
                "grant-card-batch/v1",
                "grant-subject-names/v1",
                "consent-app-features/v1",
                "consent-get-by-key/v1",
            ]
            .contains(&capability)
            || self.long_cards && capability == "grant-card-batch-64/v1"
    }

    pub(crate) fn call(
        &mut self,
        operation: &str,
        params: &Value,
    ) -> Result<Value, ElicitationCallError> {
        match operation {
            "consent.app_features" if params["features"] == json!(["grant-card-batch-64"]) => {
                assert!(self.long_cards, "Approvals doesn't know such a card");
                Ok(json!({"apps": [{"kind": "phone", "lacks": []}]}))
            }
            "consent.app_features" => {
                assert_eq!(
                    params["features"],
                    json!(["grant-card", "grant-card-batch"])
                );
                let app = |lacks: &Vec<&str>| json!({"kind": "phone", "lacks": lacks});
                let apps: Vec<_> = self.apps.iter().map(app).collect();
                Ok(json!({"apps": apps}))
            }
            "consent.request" => self.file(params),
            "consent.get" => {
                let card = match params["dedup_key"].as_str() {
                    Some(key) => self
                        .cards
                        .iter()
                        .rfind(|card| card.params["dedup_key"] == key),
                    None => self.card(params),
                };
                card.map(Card::reply)
                    .ok_or_else(|| refused("elicitation_not_found"))
            }
            "consent.withdraw" => {
                let id = params["elicitation_id"].as_str().unwrap();
                let card = self.cards.iter_mut().find(|card| card.id == id).unwrap();
                if card.state == "pending" {
                    card.state = "withdrawn";
                }
                let mut reply = card.reply();
                let reply_fields = reply.as_object_mut().unwrap();
                reply_fields.remove("grant_containers");
                reply_fields.remove("grant_container_b64url");
                Ok(reply)
            }
            _ => panic!("{operation} isn't about a card of Plexus's own"),
        }
    }

    fn card(&self, params: &Value) -> Option<&Card> {
        let id = &params["elicitation_id"];
        self.cards.iter().find(|card| *id == card.id.as_str())
    }

    fn file(&mut self, params: &Value) -> Result<Value, ElicitationCallError> {
        if let Some(run) = self.before_filing.take() {
            run(&mut self.cards);
        }
        if std::mem::take(&mut self.loses_filing) {
            return Err(ElicitationCallError::NotSent);
        }
        let members: Vec<_> = params.as_object().unwrap().keys().collect();
        assert_eq!(members, ["dedup_key", "expires_in_ms", "grant", "kind"]);
        assert_eq!(params["kind"], "grant");
        assert!((1..=86_400_000).contains(&params["expires_in_ms"].as_u64().unwrap()));
        let card = Card {
            id: format!("el_{}", self.cards.len() + 1),
            params: params.clone(),
            state: "pending",
            signed: Vec::new(),
        };
        let list = params["grant"]["records"].as_array();
        let most = if self.long_cards { 64 } else { 32 };
        assert!(list.is_none_or(|records| (2..=most).contains(&records.len())));
        for (record, payload) in card.drawn() {
            assert_eq!(read(&record, &payload).decision().as_str(), "keep_existing");
        }
        let ids: BTreeSet<_> = card.ids().into_iter().collect();
        let key = params["dedup_key"].as_str().unwrap();
        for other in &self.cards {
            let shares = other.ids().iter().any(|id| ids.contains(id));
            let is_open = other.state == "pending";
            if shares && (other.state == "approved" || is_open && other.params["dedup_key"] != key)
            {
                return Err(refused("elicitation_request_conflict"));
            }
            if is_open && other.ids().into_iter().collect::<BTreeSet<_>>() == ids {
                return Ok(json!({"elicitation_id": other.id}));
            }
        }
        for other in &mut self.cards {
            if other.state == "pending" && other.params["dedup_key"] == key {
                other.state = "withdrawn";
            }
        }
        let reply = json!({"elicitation_id": card.id});
        self.cards.push(card);
        if std::mem::take(&mut self.loses_reply) {
            return Err(ElicitationCallError::OutcomeUnknown);
        }
        Ok(reply)
    }
}

/// Reads a record as Approvals does before it shows it.
fn read(record: &[u8], payload: &[u8]) -> GrantPayload {
    let record: Value = serde_json::from_slice(record).unwrap();
    let computers: Vec<String> = serde_json::from_value(record["computers"].clone()).unwrap();
    GrantPayload::decode(
        payload,
        cingulate_grant::RecordFacts {
            id: record["id"].as_str().unwrap(),
            computers: &computers,
            payload_digest: record["payload_digest"].as_str().unwrap(),
            issued_at_ms: record["issued_at_ms"].as_i64().unwrap(),
        },
    )
    .unwrap()
}

/// The person's yes: one signature for the whole card.
fn sign(card: &mut Card) {
    let drawn = card.drawn();
    card.signed = match drawn.as_slice() {
        [(record, payload)] => vec![sign_drawn(record, payload, &phone())],
        several => sign_list(several, &phone()),
    };
    card.state = "approved";
}

/// A vault that is away while the computer changes its group.
struct NoVault;

impl CredentialSource for NoVault {
    fn email_sign_ins(&self) -> Result<Vec<SignIn>, CredentialError> {
        Err(CredentialError::Transient(
            plexus_core::credentials::TransientCredentialError::VaultLocked,
        ))
    }
}

/// A computer with two plugins, where the person allowed some things before a second one came.
struct Rig {
    page: Page,
    follow: Follow,
    now: u64,
}

impl Rig {
    async fn new(label: &str) -> Self {
        let mut page = Page::new(label).await;
        let approvals = page.rig.approvals.clone();
        {
            let desk = &mut approvals.now().desk;
            desk.up_to_date = true;
            desk.apps = vec![vec![]];
        }
        let names = |_: &[&str]| -> BTreeMap<String, String> {
            [
                (CEDAR.into(), "Cedar".into()),
                (BIRCH.into(), "Birch".into()),
            ]
            .into()
        };
        let runtime = &mut Arc::get_mut(&mut page.rig.state).unwrap().runtime;
        runtime.engine = runtime.engine.clone().with_consent_cards(Arc::new(
            ConsentCards::new(approvals).with_fleet_labels(names),
        ));
        Self {
            page,
            follow: Follow::default(),
            now: NOW,
        }
    }

    /// Cedar may use Post and save notes with Mail, and Birch may write to Anna. Both may use
    /// Mail already, on all computers.
    async fn with_three(label: &str) -> Self {
        let rig = Self::new(label).await;
        rig.allow_three();
        rig
    }

    fn allow_three(&self) {
        self.share_mail();
        self.allow_access(CEDAR, POST);
        self.allow_tool(CEDAR, "save_note");
        self.allow_mail(BIRCH, anna());
    }

    fn share_mail(&self) {
        self.page.rig.deliver(&permission(901, CEDAR).sign());
        self.page.rig.deliver(&permission(902, BIRCH).sign());
    }

    fn state(&self) -> &Arc<ModuleState> {
        &self.page.rig.state
    }

    fn desk<T>(&self, use_it: impl FnOnce(&mut Desk) -> T) -> T {
        use_it(&mut self.page.rig.approvals.now().desk)
    }

    fn allow_access(&self, agent: &str, package: &str) {
        self.state()
            .store()
            .grant_catalog_plugin_access(agent, package, "manifest", "request")
            .unwrap();
        assert!(self.page.rig.may_use(agent, package));
    }

    fn take_access(&self, agent: &str, package: &str) {
        self.state()
            .store()
            .revoke_catalog_plugin_access(agent, package, "direct")
            .unwrap();
        assert!(!self.page.rig.may_use(agent, package));
    }

    fn add_rule(&self, holder: RuleHolder, tool: &str, effect: RuleEffect) -> String {
        let rule = NewTargetRule {
            holder,
            action: tool.into(),
            target: RuleTarget::Action,
            effect,
            made_by: RuleOrigin::App,
        };
        let store = self.state().store();
        match store.add_target_rule_audited("direct", CONNECTION, &rule, OPERATOR, None) {
            Ok(AddRuleOutcome::Applied(id)) => id,
            other => panic!("{other:?}"),
        }
    }

    fn allow_tool(&self, agent: &str, tool: &str) -> String {
        self.add_rule(RuleHolder::Agent(agent.into()), tool, RuleEffect::Allow)
    }

    fn allow_mail(&self, agent: &str, to: Recipients) {
        self.state()
            .store()
            .put_email_rule(CONNECTION, &my_account(), agent, &to, RuleEffect::Allow)
            .unwrap();
    }

    /// Tools that the service of Mail lists, too.
    fn list_more_tools(&self, count: usize) {
        for number in 0..count {
            self.state()
                .store()
                .upsert_catalog_action(&CatalogActionInput {
                    connection_id: CONNECTION.into(),
                    principal: "direct".into(),
                    name: format!("tool_{number:02}"),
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
        self.page
            .sql("UPDATE catalog_actions SET tool_label='write'");
        list_tools(&self.page.rig);
    }

    /// An update of Post that asks for more, for which the person ticked Cedar again: what was
    /// signed for the version before doesn't count here any more.
    fn update_post(&self) {
        self.page.sql(&format!(
            "UPDATE app_manifests SET manifest_json=
                 json_set(manifest_json,'$.transport.url','https://post.example.org/mcp')
             WHERE plugin_package='{POST}';
             DELETE FROM plugin_accepted_reach WHERE package='{POST}'"
        ));
    }

    fn pass(&mut self) -> Duration {
        set_time(&self.page.rig.state, self.now);
        self.follow
            .pass(&self.page.rig.state, true, self.now as i64)
    }

    fn later(&mut self, ms: u64) -> Duration {
        self.now += ms;
        self.pass()
    }

    /// Nothing changes for a minute, so what there is to ask is asked.
    fn quiet(&mut self) {
        self.pass();
        self.later(MINUTE);
        self.pass();
    }

    /// The program starts again. Everything that it knows comes from the store.
    fn restart(&mut self) {
        self.stop();
        self.page.rig.key_book(|_| {});
    }

    fn stop(&mut self) {
        self.follow = Follow::default();
        let shared = &self.state().runtime.fleet_guard;
        *shared.book.lock().unwrap() = None;
        *shared.group.lock().unwrap() = None;
        opened(self.state()).unwrap();
    }

    fn filed(&self) -> usize {
        self.desk(|desk| desk.cards.len())
    }

    /// What the open card says, one sentence for each permission.
    fn card(&self) -> Vec<String> {
        self.desk(|desk| {
            let mut open = desk.cards.iter().filter(|card| card.state == "pending");
            let card = open.next();
            assert!(open.next().is_none(), "two cards ask at the same time");
            card.map(lines).unwrap_or_default()
        })
    }

    fn answer(&self, answer: impl FnOnce(&mut Card)) {
        self.desk(|desk| answer(desk.cards.last_mut().unwrap()));
    }

    fn yes(&self) {
        self.answer(sign);
    }

    fn no(&self) {
        self.answer(|card| card.state = "declined");
    }

    /// Hands over what was signed on the last card like another computer's record.
    fn deliver_from_hub(&self, card: usize) {
        let signed = self.desk(|desk| desk.cards[card].signed.clone());
        for container in signed {
            self.page.rig.deliver(&container);
        }
    }

    fn states(&self) -> Vec<String> {
        self.strings("SELECT state FROM fleet_keep ORDER BY keep_id")
    }

    fn strings(&self, sql: &str) -> Vec<String> {
        rusqlite::Connection::open(&*self.page.rig.database)
            .unwrap()
            .prepare(sql)
            .unwrap()
            .query_map([], |row| row.get(0))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap()
    }

    /// The grants that this computer took away, with the computers that have to hear of it.
    fn removed(&self) -> Vec<(Value, String)> {
        let removals = self.state().store().fleet_records_to_sign().unwrap();
        let of = |removal: &Value| {
            let cancels = removal["cancels"].as_array().unwrap().clone();
            let computers = removal["computers"].clone();
            cancels.into_iter().map(move |cancel| {
                let id = cancel["grant_id"].as_str().unwrap().to_owned();
                (computers.clone(), id)
            })
        };
        removals
            .iter()
            .map(|(_, own)| serde_json::from_slice(&own.record).unwrap())
            .flat_map(|removal: Value| of(&removal).collect::<Vec<_>>())
            .collect()
    }

    fn move_to(&self, fleet: Option<&str>) {
        self.page
            .rig
            .key_book(|book| book["fleet_id"] = json!(fleet));
    }

    fn catch_up_with(&self, fleet: &str) {
        let shared = &self.state().runtime.fleet_guard;
        shared.all_records_wanted.store(false, Ordering::Release);
        let said = json!({"through": 7, "fleet_id": fleet});
        assert_eq!(call(self.state(), RECORDS_CAUGHT_UP, said), done());
    }

    /// Shared "Always allow", and those of this computer alone for tools and for email.
    fn allows(&self) -> (i64, i64, i64) {
        self.page.allows()
    }
}

/// What the person reads on a card, as every app shows it.
fn lines(card: &Card) -> Vec<String> {
    let name = |(id, name): (&str, &str)| {
        let (name, source) = (name.to_owned(), "directory".to_owned());
        (id.to_owned(), Name { name, source })
    };
    let subjects: BTreeMap<String, String> =
        serde_json::from_value(card.params["grant"]["subject_names"].clone()).unwrap();
    let names = Names {
        agents: [(CEDAR, "Cedar"), (BIRCH, "Birch")].map(name).into(),
        subjects: subjects
            .iter()
            .map(|(id, text)| name((id.as_str(), text.as_str())))
            .collect(),
        ..Names::default()
    };
    card.drawn()
        .iter()
        .flat_map(|(record, payload)| {
            let lines = permission_lines(&read(record, payload), &names);
            assert_eq!(lines.len(), 1, "one record for each permission");
            lines
        })
        .collect()
}

const BIRCH_WRITES: &str =
    "Birch may always send email with Mail (me@example.com) to anna@example.com.";
const CEDAR_SAVES: &str = "Cedar may always use save_note with Mail.";
const CEDAR_USES_POST: &str = "Cedar may read, and change things after asking you, with Post.";

fn paired(book: &mut Value, id: &str) {
    let row = json!({"box_id": id, "public_keys_b64url": [], "paired": true});
    book["computers"].as_array_mut().unwrap().push(row);
}

/// Catches a card in another order, a permission that is on it although it's shared, and a yes
/// that leaves the local ones behind.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn one_yes_makes_them_count_on_all_computers() {
    let mut rig = Rig::with_three("keep-yes").await;
    rig.quiet();
    assert_eq!(rig.card(), [BIRCH_WRITES, CEDAR_SAVES, CEDAR_USES_POST]);
    assert_eq!(rig.allows(), (0, 1, 1));
    assert!(!rig.page.rig.is_shared(CEDAR, POST));

    rig.yes();
    rig.pass();
    assert_eq!(rig.states(), ["shared"; 3]);
    assert_eq!(rig.allows(), (2, 0, 0));
    assert!(rig.page.rig.is_shared(CEDAR, POST));
    let ended = rig
        .strings("SELECT reason_code FROM audit_journal WHERE action='rule_revoke' ORDER BY rowid");
    assert_eq!(ended, ["became_shared"; 2]);
    // The same records from the hub change nothing, and nobody is asked again.
    rig.deliver_from_hub(0);
    rig.later(2 * DAY);
    rig.quiet();
    assert_eq!(rig.filed(), 1);
    assert_eq!(rig.allows(), (2, 0, 0));
    assert_eq!(rig.removed(), []);
}

/// Catches a list signature that only one of the two ways can read.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn records_of_one_signed_list_count_from_the_hub_too() {
    let mut rig = Rig::with_three("keep-hub-first").await;
    rig.quiet();
    rig.yes();
    rig.deliver_from_hub(0);
    assert_eq!(rig.allows(), (2, 0, 0));
    assert!(rig.page.rig.is_shared(CEDAR, POST));
    assert_eq!(rig.states(), ["shared"; 3]);
    let held = rig.page.rig.records_held();
    rig.pass();
    assert_eq!(rig.states(), ["shared"; 3]);
    assert_eq!(rig.page.rig.records_held(), held);
    assert_eq!(rig.removed(), []);
}

/// Without the declaration no app offers to approve a card with several permissions.
#[test]
fn the_module_says_that_it_reads_signed_lists() {
    let manifest: Value = serde_json::from_str(&crate::runtime_loop::printed_manifest()).unwrap();
    let provides = manifest["capabilities"]["provides"].as_array().unwrap();
    assert!(provides.contains(&json!("signature-list/v1")));
}

/// Catches a card that asks for more than this computer allows, or about what it can't sign.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn what_no_record_can_say_isnt_on_the_card() {
    let mut rig = Rig::new("keep-not-on-it").await;
    rig.list_more_tools(3);
    rig.share_mail();
    // Any Fonso, every tool, a place on the web, anybody's address.
    rig.add_rule(RuleHolder::AnyLocal, "tool_00", RuleEffect::Allow);
    rig.allow_tool(CEDAR, "*");
    let website = NewTargetRule {
        holder: RuleHolder::Agent(CEDAR.into()),
        action: "open_page".into(),
        target: serde_json::from_value(json!({"type": "target", "kind": "web.host",
                                               "scope": "exact", "value": "example.com"}))
        .unwrap(),
        effect: RuleEffect::Allow,
        made_by: RuleOrigin::App,
    };
    let store = rig.state().store();
    store
        .add_target_rule_audited("direct", POST_CONNECTION, &website, OPERATOR, None)
        .unwrap();
    rig.allow_mail(CEDAR, Recipients::Anyone);
    // Stopped by a "Don't allow".
    rig.allow_tool(CEDAR, "tool_01");
    let cedar = || RuleHolder::Agent(CEDAR.into());
    rig.add_rule(cedar(), "tool_01", RuleEffect::Deny);
    // Of a Fonso without the plugin, and of one that doesn't live any more.
    rig.allow_tool("agent_elm", "save_note");
    rig.allow_access("agent_oak", MAIL);
    rig.allow_tool("agent_oak", "save_note");
    rig.state()
        .store()
        .set_fleet_agent_retired("agent_oak", true)
        .unwrap();
    // Shared already, and stored here a second time.
    let digest = tool_digest("save_note");
    let shared = always_tool(BIRCH, MAIL, "save_note", &digest);
    rig.page
        .rig
        .deliver(&GrantSpec::new(903, vec![shared], NOW - 5_000).sign());
    rig.allow_tool(BIRCH, "save_note");
    // The person calls it destructive here, so it asks each time.
    rig.allow_tool(CEDAR, "tool_02");
    rig.page
        .sql("UPDATE catalog_actions SET tool_label='destructive' WHERE name='tool_02'");
    // It was given before the plugin got another tool that sends email.
    rig.allow_mail(CEDAR, anna());
    rig.page
        .sql(r#"UPDATE email_rules SET actions_json='["reply"]' WHERE recipient_kind='exact'"#);

    rig.quiet();
    assert_eq!(rig.filed(), 0, "{:?}", rig.card());
    assert_eq!(rig.states(), Vec::<String>::new());
    // The list was written, so what is allowed from now on isn't asked about.
    rig.allow_tool(CEDAR, "save_note");
    rig.later(2 * DAY);
    rig.quiet();
    assert_eq!(rig.filed(), 0);
}

/// A server that the person added has the same name everywhere and can be another program.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_server_that_the_person_added_isnt_on_the_card() {
    let mut rig = Rig::with_three("keep-added").await;
    // The name under which the store keeps such a server.
    let local = "@local/post";
    assert!(plexus_core::storage::catalog_plugins::is_local_plugin(
        local
    ));
    rig.page.sql(&format!(
        "UPDATE catalog_plugin_installs SET package='{local}' WHERE package='{POST}';
         UPDATE app_manifests SET plugin_package='{local}' WHERE plugin_package='{POST}'"
    ));
    rig.quiet();
    assert_eq!(rig.card(), [BIRCH_WRITES, CEDAR_SAVES]);
}

/// Catches a list that grows, and a card that comes for each new permission.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_list_is_written_once_for_each_group() {
    let mut rig = Rig::with_three("keep-once").await;
    rig.list_more_tools(1);
    rig.quiet();
    rig.allow_tool(CEDAR, "tool_00");
    rig.quiet();
    assert_eq!(rig.card().len(), 3);
    rig.yes();
    rig.quiet();
    rig.restart();
    rig.later(DAY);
    rig.quiet();
    assert_eq!(rig.filed(), 1);
    assert_eq!(rig.allows(), (2, 1, 0));
    assert_eq!(rig.states().len(), 3);
}

/// Catches a "No" that also answers for what nobody has seen yet.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn at_most_32_are_on_a_card_and_the_rest_comes_after_the_answer() {
    let mut rig = Rig::new("keep-many").await;
    rig.list_more_tools(40);
    rig.share_mail();
    for number in 0..40 {
        rig.allow_tool(CEDAR, &format!("tool_{number:02}"));
    }
    rig.quiet();
    let first = rig.card();
    assert_eq!(first.len(), 32);
    assert_eq!(first[0], "Cedar may always use tool_00 with Mail.");
    rig.quiet();
    assert_eq!(rig.filed(), 1);
    rig.no();
    rig.quiet();
    let rest = rig.card();
    assert_eq!(rest.len(), 8);
    assert_eq!(rest[0], "Cedar may always use tool_32 with Mail.");
    rig.yes();
    rig.quiet();
    assert_eq!(rig.filed(), 2);
    assert_eq!(rig.allows(), (8, 32, 0));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_card_has_up_to_64_where_all_apps_can_show_that() {
    let mut rig = Rig::new("keep-long").await;
    rig.desk(|desk| desk.long_cards = true);
    rig.list_more_tools(70);
    rig.share_mail();
    for number in 0..70 {
        rig.allow_tool(CEDAR, &format!("tool_{number:02}"));
    }
    rig.quiet();
    assert_eq!(rig.card().len(), 64);
    // An older app was opened meanwhile: on it, the person could only say no.
    rig.desk(|desk| desk.long_cards = false);
    rig.quiet();
    assert_eq!(rig.card().len(), 32);
    rig.yes();
    rig.quiet();
    assert_eq!(rig.card().len(), 32);
    rig.yes();
    rig.quiet();
    assert_eq!(rig.card().len(), 6);
    assert_eq!(rig.allows(), (64, 6, 0));
}

/// Catches a "No" that is forgotten, and one that takes something away.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_no_leaves_everything_as_it_is_and_is_remembered() {
    let mut rig = Rig::with_three("keep-no").await;
    rig.quiet();
    rig.no();
    for _ in 0..3 {
        rig.quiet();
        rig.restart();
        rig.later(DAY);
    }
    assert_eq!(rig.filed(), 1);
    assert_eq!(rig.states(), ["declined"; 3]);
    assert_eq!(rig.allows(), (0, 1, 1));
    assert!(rig.page.rig.may_use(CEDAR, POST));
    assert!(!rig.page.rig.is_shared(CEDAR, POST));
    assert_eq!(rig.removed(), []);
}

/// Catches a card that comes back at once, or for good.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn without_an_answer_it_asks_again_for_two_weeks() {
    let mut rig = Rig::with_three("keep-silence").await;
    rig.quiet();
    let first_at = rig.now;
    let expires = |rig: &Rig| {
        rig.desk(|desk| desk.cards.last().unwrap().params["expires_in_ms"].as_u64())
            .unwrap()
    };
    assert_eq!(expires(&rig), DAY);
    rig.later(DAY);
    rig.answer(|card| card.state = "expired");
    rig.pass();
    rig.later(59 * MINUTE);
    rig.pass();
    assert_eq!(rig.filed(), 1);
    rig.later(MINUTE);
    rig.pass();
    assert_eq!(rig.filed(), 2);
    assert_eq!(rig.card().len(), 3);

    while rig.now < first_at + 14 * DAY {
        rig.answer(|card| card.state = "expired");
        rig.pass();
        rig.later(2 * HOUR);
        rig.later(2 * MINUTE);
    }
    let filed = rig.filed();
    // The last card ends with the two weeks.
    let last = first_at + 14 * DAY - expires(&rig);
    assert!(last <= rig.now, "{last}");
    rig.answer(|card| card.state = "expired");
    for _ in 0..3 {
        rig.later(DAY);
        rig.quiet();
    }
    assert_eq!(rig.filed(), filed);
    assert_eq!(rig.states(), ["unanswered"; 3]);
    assert_eq!(rig.allows(), (0, 1, 1));
}

/// Catches cards that come a day late after the clock was a day ahead: the first one, and the
/// one after a card that nobody answered.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_clock_that_was_ahead_holds_no_card_back() {
    let mut rig = Rig::with_three("keep-clock").await;
    rig.later(DAY);
    rig.now -= DAY;
    rig.quiet();
    assert_eq!(rig.filed(), 1);

    rig.answer(|card| card.state = "expired");
    rig.later(DAY);
    rig.now -= DAY;
    rig.quiet();
    assert_eq!(rig.filed(), 2);
}

/// Catches an answer late in the two weeks after which nobody has time for the next card.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_answer_starts_the_two_weeks_anew() {
    let mut rig = Rig::new("keep-anew").await;
    rig.list_more_tools(33);
    rig.share_mail();
    for number in 0..33 {
        rig.allow_tool(CEDAR, &format!("tool_{number:02}"));
    }
    rig.quiet();
    for _ in 0..13 {
        rig.later(DAY);
        rig.answer(|card| card.state = "expired");
        rig.pass();
        rig.later(HOUR);
        rig.quiet();
    }
    rig.yes();
    rig.quiet();
    assert_eq!(rig.card(), ["Cedar may always use tool_32 with Mail."]);
    rig.later(DAY);
    rig.answer(|card| card.state = "expired");
    rig.pass();
    rig.later(DAY);
    rig.quiet();
    assert_eq!(rig.card(), ["Cedar may always use tool_32 with Mail."]);
}

/// Catches a card that goes on asking about what is gone, and one that changes at once.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_change_files_the_card_again_after_a_quiet_minute() {
    let mut rig = Rig::with_three("keep-refile").await;
    rig.quiet();
    let ids = rig.desk(|desk| desk.cards[0].ids());
    rig.take_access(CEDAR, POST);
    rig.pass();
    rig.later(MINUTE / 2);
    assert_eq!(rig.filed(), 1);
    // Another change starts the minute anew.
    let id = rig.strings("SELECT rule_id FROM target_rules WHERE revoked_at_ms IS NULL");
    rig.state()
        .store()
        .revoke_target_rule("direct", &id[0])
        .unwrap();
    rig.pass();
    rig.later(MINUTE / 2);
    assert_eq!(rig.filed(), 1);
    rig.later(MINUTE / 2);
    assert_eq!(rig.filed(), 2);
    assert_eq!(rig.card(), [BIRCH_WRITES]);
    // What stayed the same keeps its record.
    assert_eq!(rig.desk(|desk| desk.cards[1].ids()), ids[..1]);
    rig.pass();
    rig.yes();
    rig.pass();
    assert_eq!(rig.states(), ["ended", "ended", "shared"]);
    assert_eq!(rig.removed(), []);

    // With nothing left the card is closed.
    let mut rig = Rig::new("keep-empty").await;
    rig.allow_access(CEDAR, POST);
    rig.quiet();
    assert_eq!(rig.card(), [CEDAR_USES_POST]);
    rig.take_access(CEDAR, POST);
    rig.quiet();
    assert_eq!(rig.card(), Vec::<String>::new());
    assert_eq!(rig.filed(), 1);
    assert_eq!(rig.count_cards(), 0);
}

impl Rig {
    /// The cards whose answer is still waited for.
    fn count_cards(&self) -> i64 {
        self.page.count("fleet_keep_cards")
    }
}

/// Catches a permission that comes back after the person took it away: with the answer, or with
/// the record that another computer sends.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn what_was_taken_away_meanwhile_stays_away_and_goes_everywhere() {
    for hub_first in [false, true] {
        let mut rig = Rig::with_three("keep-gone").await;
        rig.quiet();
        let ids = rig.desk(|desk| desk.cards[0].ids());
        rig.take_access(CEDAR, POST);
        rig.yes();
        if hub_first {
            rig.deliver_from_hub(0);
            assert!(!rig.page.rig.may_use(CEDAR, POST));
        }
        rig.pass();
        if !hub_first {
            rig.deliver_from_hub(0);
        }
        rig.page.rig.key_book(|_| {});
        assert!(!rig.page.rig.may_use(CEDAR, POST), "{hub_first}");
        assert_eq!(rig.removed(), [(json!("fleet"), ids[2].clone())]);
        assert_eq!(rig.allows(), (2, 0, 0));
        rig.quiet();
        assert_eq!(rig.filed(), 1);
    }
}

/// Catches a "No" in the last moment that a new card asks away.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_answer_in_the_moment_of_a_new_filing_counts() {
    let answers: [fn(&mut Card); 2] = [sign, |card| card.state = "declined"];
    for (number, answer) in answers.into_iter().enumerate() {
        let mut rig = Rig::with_three("keep-race").await;
        rig.quiet();
        rig.take_access(CEDAR, POST);
        rig.pass();
        rig.desk(|desk| {
            desk.before_filing = Some(Box::new(move |cards| answer(&mut cards[0])));
        });
        rig.later(MINUTE);
        rig.pass();
        rig.quiet();
        assert_eq!(rig.card(), Vec::<String>::new());
        assert_eq!(rig.count_cards(), 0);
        let expected = [
            ["ended", "shared", "shared"],
            ["ended", "declined", "declined"],
        ];
        assert_eq!(rig.states(), expected[number]);
        assert_eq!(rig.removed().len(), 1 - number);
    }
}

/// A larger update of the plugin while the card is open. The person said yes to what they read,
/// and that counts where the plugin is still like that.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_changed_permission_stays_here_and_is_asked_about_as_it_is_now() {
    let mut rig = Rig::new("keep-changed").await;
    rig.allow_access(CEDAR, POST);
    rig.quiet();
    let old = rig.desk(|desk| desk.cards[0].ids());
    rig.update_post();
    rig.yes();
    rig.pass();
    assert!(rig.page.rig.may_use(CEDAR, POST));
    assert!(!rig.page.rig.is_shared(CEDAR, POST));
    assert_eq!(rig.page.rig.records_held(), 1);
    assert_eq!(rig.removed(), []);
    assert_eq!(rig.states(), ["open"]);
    rig.quiet();
    assert_eq!(rig.card(), [CEDAR_USES_POST]);
    let replaces = rig.desk(|desk| {
        let (record, payload) = desk.cards[1].drawn().remove(0);
        read(&record, &payload).replaces().to_vec()
    });
    assert_eq!(replaces, old);
    rig.yes();
    rig.pass();
    assert!(rig.page.rig.is_shared(CEDAR, POST));
    assert_eq!(rig.states(), ["shared"]);
    let rows = rig.page.rows().await;
    assert_eq!(rows.len(), 1);
    let new = rig.desk(|desk| desk.cards[1].ids());
    assert_eq!(rows[0]["fleet"]["grant_id"], json!(new[0]));
}

/// Cedar's "Always allow" for saving notes, removed by a device whose clock is ahead.
fn remove_notes_at(rig: &Rig, at: u64) {
    let cancel = cancel_row(
        &format!("package:{MAIL}"),
        row_key(CEDAR, MAIL),
        Some("tool.unasked:save_note"),
    );
    rig.page.rig.deliver(&removal_with(90, vec![cancel], at));
}

/// Catches a card about a permission that would give nothing after the yes, and one that is
/// forgotten because it had to wait when the list was written.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn what_a_removal_dated_ahead_would_take_away_is_asked_later() {
    let mut rig = Rig::with_three("keep-ahead").await;
    let at = NOW + 90_000;
    remove_notes_at(&rig, at);
    rig.quiet();
    assert_eq!(rig.card(), [BIRCH_WRITES, CEDAR_USES_POST]);
    assert_eq!(rig.states(), ["open"; 3]);
    rig.yes();
    let next = rig.pass();
    assert_eq!(rig.states(), ["shared", "open", "shared"]);
    assert_eq!(next, Duration::from_millis(at - rig.now));
    rig.quiet();
    rig.quiet();
    assert_eq!(rig.card(), [CEDAR_SAVES]);
    rig.yes();
    rig.pass();
    assert_eq!(rig.states(), ["shared"; 3]);
    assert_eq!(rig.allows(), (2, 0, 0));
    assert_eq!(rig.removed(), []);
}

/// The same when the removal arrives while the person is answering.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_yes_that_a_removal_dated_ahead_takes_away_is_asked_again() {
    let mut rig = Rig::with_three("keep-ahead-late").await;
    rig.quiet();
    assert_eq!(rig.card().len(), 3);
    let at = rig.now + 90_000;
    remove_notes_at(&rig, at);
    rig.yes();
    rig.pass();
    assert_eq!(rig.states(), ["shared", "open", "shared"]);
    assert_eq!(rig.allows(), (1, 1, 0), "the rule of this computer stays");
    rig.later(at - rig.now);
    rig.quiet();
    assert_eq!(rig.card(), [CEDAR_SAVES]);
    rig.yes();
    rig.pass();
    assert_eq!(rig.states(), ["shared"; 3]);
    assert_eq!(rig.allows(), (2, 0, 0));
    assert_eq!(rig.removed(), []);
}

/// Catches the end of the two weeks that also ends what can't be asked about at that moment.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn what_has_to_wait_outlives_the_two_weeks() {
    let mut rig = Rig::with_three("keep-ahead-long").await;
    rig.quiet();
    let end = rig.now + 14 * DAY;
    while rig.now < end - DAY {
        rig.later(DAY);
        rig.answer(|card| card.state = "expired");
        rig.pass();
        rig.later(HOUR);
        rig.quiet();
    }
    remove_notes_at(&rig, end + HOUR);
    rig.quiet();
    assert_eq!(rig.card(), [BIRCH_WRITES, CEDAR_USES_POST]);
    rig.later(end - rig.now);
    rig.answer(|card| card.state = "expired");
    rig.pass();
    rig.pass();
    assert_eq!(rig.states(), ["unanswered", "open", "unanswered"]);
    rig.quiet();
    assert_eq!(rig.card(), Vec::<String>::new());
    rig.later(HOUR);
    rig.quiet();
    assert_eq!(rig.card(), [CEDAR_SAVES]);
}

/// Catches a card that is filed twice, and an answer that gets lost, wherever the program stops.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_restart_files_nothing_twice_and_loses_no_answer() {
    // The reply to the filing got lost, and the person answers before anybody asks again.
    let mut rig = Rig::with_three("keep-lost-reply").await;
    rig.desk(|desk| desk.loses_reply = true);
    rig.quiet();
    assert_eq!(rig.filed(), 1);
    rig.restart();
    rig.yes();
    rig.quiet();
    assert_eq!(rig.filed(), 1);
    assert_eq!(rig.states(), ["shared"; 3]);

    // The filing never arrived.
    let mut rig = Rig::with_three("keep-lost-filing").await;
    rig.desk(|desk| desk.loses_filing = true);
    rig.quiet();
    assert_eq!(rig.filed(), 0);
    rig.restart();
    rig.quiet();
    rig.quiet();
    assert_eq!(rig.filed(), 1);
    assert_eq!(rig.card().len(), 3);

    // The answer came while the program was away. Without a key book nobody can check it, and
    // the card stays although the group isn't known again yet.
    rig.stop();
    rig.pass();
    assert_eq!(rig.card().len(), 3);
    rig.yes();
    rig.stop();
    rig.pass();
    assert_eq!(rig.count_cards(), 0, "the answer is in the store");
    assert_eq!(rig.allows(), (0, 1, 1));
    // Approvals keeps an answer for a day.
    rig.desk(|desk| desk.cards.clear());
    rig.stop();
    rig.later(2 * DAY);
    assert_eq!(rig.states(), ["open"; 3]);
    rig.page.rig.key_book(|_| {});
    rig.later(HOUR);
    assert_eq!(rig.states(), ["shared"; 3]);
    assert_eq!(rig.allows(), (2, 0, 0));
    assert_eq!(rig.filed(), 0);
}

/// Catches something that is written down or filed although nothing can be asked yet.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn nothing_happens_until_everything_is_there() {
    let nothing = |rig: &Rig, case: &str| {
        assert_eq!(rig.filed(), 0, "{case}");
        for table in ["groups", "cards", "records"] {
            assert_eq!(rig.page.count(&format!("fleet_keep_{table}")), 0, "{case}");
        }
        assert_eq!(rig.page.count("fleet_keep"), 0, "{case}");
    };
    let mut rig = Rig::with_three("keep-not-yet").await;
    rig.page
        .rig
        .key_book(|book| book["computers"].as_array_mut().unwrap().truncate(1));
    rig.quiet();
    nothing(&rig, "alone");
    rig.move_to(None);
    rig.quiet();
    nothing(&rig, "in no group");

    let mut rig = Rig::with_three("keep-later").await;
    restore(&rig.page.rig);
    rig.page.rig.key_book(|_| {});
    rig.quiet();
    nothing(&rig, "catching up");
    rig.catch_up_with(FLEET);
    rig.desk(|desk| desk.up_to_date = false);
    rig.quiet();
    nothing(&rig, "an older Approvals");
    rig.desk(|desk| desk.up_to_date = true);
    for apps in [vec![], vec![vec![], vec!["grant-card-batch"]]] {
        rig.desk(|desk| desk.apps = apps);
        rig.quiet();
        nothing(&rig, "an app that can't show it, or none");
    }
    rig.desk(|desk| desk.apps = vec![vec![], vec![]]);
    rig.quiet();
    assert_eq!(rig.card().len(), 3);
}

/// Catches a card for each of two computers that join one after the other.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn another_computer_changes_the_card_once() {
    let mut rig = Rig::with_three("keep-third").await;
    rig.quiet();
    rig.page.rig.key_book(|book| paired(book, THIRD));
    rig.pass();
    rig.later(MINUTE / 2);
    rig.page.rig.key_book(|book| {
        paired(book, THIRD);
        paired(book, &id(0xe));
    });
    rig.pass();
    rig.later(MINUTE / 2);
    assert_eq!(rig.filed(), 1);
    rig.later(MINUTE / 2);
    assert_eq!(rig.filed(), 2);
    assert_eq!(rig.card().len(), 3);
    let computers = rig.desk(|desk| {
        let (record, payload) = desk.cards[1].drawn().remove(0);
        read(&record, &payload).computers().to_vec()
    });
    assert_eq!(computers, [HERE, ELSEWHERE, THIRD, &id(0xe)]);
    // Without any other computer there's nothing to say yes to.
    rig.page
        .rig
        .key_book(|book| book["computers"].as_array_mut().unwrap().truncate(1));
    rig.pass();
    assert_eq!(rig.card(), Vec::<String>::new());
    assert_eq!(rig.count_cards(), 0);
    rig.page.rig.key_book(|_| {});
    rig.quiet();
    assert_eq!(rig.card().len(), 3);
}

/// Cedar may use Mail, save notes and write to Anna, all of it by records.
fn share_three(rig: &Rig) {
    rig.page.rig.deliver(&permission(901, CEDAR).sign());
    let notes = always_tool(CEDAR, MAIL, "save_note", &tool_digest("save_note"));
    let email = always_email(
        CEDAR,
        MAIL,
        ME,
        "exact:anna@example.com",
        &super::always::email_digest(),
    );
    for (number, row) in [(903, notes), (904, email)] {
        rig.page
            .rig
            .deliver(&GrantSpec::new(number, vec![row], NOW - 3_000).sign());
    }
    assert!(rig.page.rig.is_shared(CEDAR, MAIL));
    assert_eq!(rig.allows(), (2, 0, 0));
}

/// The move from one group directly to another.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_direct_move_keeps_what_counted_on_this_computer() {
    let mut rig = Rig::new("keep-move").await;
    share_three(&rig);
    let grants = "SELECT grant_id FROM grants WHERE agent_id='agent_cedar'";
    let before = rig.strings(grants);
    rig.move_to(Some(NEW_FLEET));
    assert!(rig.page.rig.may_use(CEDAR, MAIL));
    assert!(!rig.page.rig.is_shared(CEDAR, MAIL));
    assert_eq!(rig.strings(grants), before, "Cedar never lost the plugin");
    assert_eq!(rig.allows(), (0, 1, 1));
    let account = "SELECT credential_id || ' ' || account_id FROM email_rules";
    assert_eq!(rig.strings(account), ["oauth:mail account-mail"]);
    let added =
        rig.strings("SELECT reason_code FROM audit_journal WHERE action='rule_add' ORDER BY rowid");
    assert_eq!(added, ["group_left"; 2]);
    // The step for the same key book again changes nothing.
    rig.move_to(Some(NEW_FLEET));
    assert_eq!(rig.allows(), (0, 1, 1));

    // Then the card asks about them like about any other.
    rig.catch_up_with(NEW_FLEET);
    rig.quiet();
    assert_eq!(rig.card().len(), 3);
    // An open card of the old group is closed, and the new group has its own.
    rig.move_to(Some("fleet-third"));
    rig.pass();
    assert_eq!(rig.card(), Vec::<String>::new());
    rig.catch_up_with("fleet-third");
    rig.quiet();
    assert_eq!(rig.card().len(), 3);
    let keys = rig.desk(|desk| {
        let keys = desk
            .cards
            .iter()
            .map(|card| card.params["dedup_key"].clone());
        keys.collect::<Vec<_>>()
    });
    assert_ne!(keys[0], keys[1]);
}

/// The computer was removed from the account, so it may belong to somebody else now.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_move_through_no_group_keeps_nothing() {
    let rig = Rig::new("keep-left").await;
    share_three(&rig);
    rig.move_to(None);
    assert!(!rig.page.rig.may_use(CEDAR, MAIL));
    assert_eq!(rig.allows(), (0, 0, 0));
    rig.move_to(Some(NEW_FLEET));
    assert!(!rig.page.rig.may_use(CEDAR, MAIL));
    assert_eq!(rig.allows(), (0, 0, 0));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_move_through_no_group_after_an_account_check_keeps_what_counted() {
    let rig = Rig::new("keep-checked-move").await;
    share_three(&rig);
    rig.page.rig.approvals.now().asks_before_move = true;
    let old = rig.strings("SELECT grant_id FROM grants WHERE agent_id='agent_cedar'");
    rig.move_to(None);
    assert!(!rig.page.rig.may_use(CEDAR, MAIL));
    assert_eq!(rig.allows(), (0, 0, 0));

    rig.move_to(Some(NEW_FLEET));
    assert!(rig.page.rig.may_use(CEDAR, MAIL));
    assert!(!rig.page.rig.is_shared(CEDAR, MAIL));
    assert_eq!(rig.allows(), (0, 1, 1));
    assert_ne!(
        rig.strings("SELECT grant_id FROM grants WHERE agent_id='agent_cedar'"),
        old
    );
    assert_eq!(
        rig.strings("SELECT reason_code FROM audit_journal WHERE action='rule_add' ORDER BY rowid"),
        ["group_left"; 2]
    );
}

struct UnlockableVault(std::sync::atomic::AtomicBool);

impl CredentialSource for UnlockableVault {
    fn email_sign_ins(&self) -> Result<Vec<SignIn>, CredentialError> {
        if self.0.load(Ordering::Acquire) {
            Mailboxes.email_sign_ins()
        } else {
            NoVault.email_sign_ins()
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_checked_move_retries_email_when_the_vault_answers_later() {
    let mut rig = Rig::new("keep-checked-vault").await;
    share_three(&rig);
    rig.page.rig.approvals.now().asks_before_move = true;
    let vault = Arc::new(UnlockableVault(false.into()));
    let cards = Arc::new(ConsentCards::new(rig.page.rig.approvals.clone()));
    let runtime = &mut Arc::get_mut(&mut rig.page.rig.state).unwrap().runtime;
    runtime.engine = GovernanceEngine::new(
        Arc::clone(&runtime.store),
        Arc::clone(&vault) as Arc<dyn CredentialSource>,
        Arc::new(MockTransport::default()) as Arc<dyn plexus_core::Transport>,
    )
    .with_consent_cards(cards);

    rig.move_to(None);
    rig.move_to(Some(NEW_FLEET));
    assert_eq!(rig.allows(), (0, 1, 0));
    rig.catch_up_with(NEW_FLEET);
    assert_eq!(rig.allows(), (0, 1, 0));

    vault.0.store(true, Ordering::Release);
    step(rig.state(), FleetCall::Recheck).unwrap().unwrap();
    assert_eq!(rig.allows(), (0, 1, 1));
    assert_eq!(
        rig.strings("SELECT credential_id || ' ' || account_id FROM email_rules"),
        ["oauth:mail account-mail"]
    );
}

/// Catches a permission that starts to count with the move.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_move_keeps_only_what_counted() {
    // Nothing of it counts while this computer catches up.
    let rig = Rig::new("keep-paused").await;
    share_three(&rig);
    restore(&rig.page.rig);
    assert!(!rig.page.rig.may_use(CEDAR, MAIL));
    rig.move_to(Some(NEW_FLEET));
    assert!(!rig.page.rig.may_use(CEDAR, MAIL));
    assert_eq!(rig.allows(), (0, 0, 0));

    // The service changed the tool, and no step has run since.
    let rig = Rig::new("keep-stale").await;
    share_three(&rig);
    rig.page
        .sql("UPDATE catalog_actions SET schema_hash='another' WHERE name='save_note'");
    rig.move_to(Some(NEW_FLEET));
    assert!(rig.page.rig.may_use(CEDAR, MAIL));
    assert_eq!(rig.allows(), (0, 0, 1));
}

/// Without the vault nobody knows which account the address belongs to.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_move_without_the_vault_ends_only_the_permissions_for_email() {
    let mut rig = Rig::new("keep-no-vault").await;
    share_three(&rig);
    let cards = Arc::new(ConsentCards::new(rig.page.rig.approvals.clone()));
    let runtime = &mut Arc::get_mut(&mut rig.page.rig.state).unwrap().runtime;
    runtime.engine = GovernanceEngine::new(
        Arc::clone(&runtime.store),
        Arc::new(NoVault) as Arc<dyn CredentialSource>,
        Arc::new(MockTransport::default()) as Arc<dyn plexus_core::Transport>,
    )
    .with_consent_cards(cards);
    rig.move_to(Some(NEW_FLEET));
    assert!(rig.page.rig.may_use(CEDAR, MAIL));
    assert_eq!(rig.allows(), (0, 1, 0));
}

/// The bus says that the card was settled, and the task reads the answer.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_task_is_woken_by_the_answer() {
    let mut rig = Rig::with_three("keep-woken").await;
    rig.quiet();
    let store = rig.state().store();
    assert!(store.is_keep_card("el_1").unwrap());
    let (stop, stopped) = mpsc::channel(1);
    let task = crate::keep_permissions::spawn(Arc::clone(rig.state()), stopped);
    tokio::time::sleep(Duration::from_millis(200)).await;
    rig.yes();
    rig.state().runtime.keep_card_settled.notify_one();
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    while rig.states() != ["shared"; 3] {
        assert!(std::time::Instant::now() < deadline, "{:?}", rig.states());
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(!store.is_keep_card("el_1").unwrap());
    drop(stop);
    task.await.unwrap();
}

/// The Permissions page. The store dates and numbers what a person allows on this computer by
/// itself, so that is made the same each time.
async fn permissions_page(rig: &Rig) -> Value {
    rig.page.sql(&format!(
        "UPDATE grants SET created_at_ms={0} WHERE created_at_ms<>{1};
         UPDATE target_rules SET rule_id='plxr_example', created_at_ms={0};
         UPDATE email_rules SET rule_id='plxe_example', created_at_ms={0}",
        NOW - 8_000,
        // Of the access that the records give from the beginning.
        NOW - 9_000,
    ));
    json!({"request": {"method": "permissions.list", "params": {}},
           "reply": listed(&rig.page.rig, None).await})
}

/// The cards and what follows, for Approvals and the apps. See the README beside them.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn samples_of_keep_these_permissions_are_recorded() {
    let mut samples = Vec::new();
    let filing = |rig: &Rig, number: usize| {
        rig.desk(|desk| {
            let card = &desk.cards[number];
            json!({"request": {"method": "consent.request", "params": card.params},
                   "lines": lines(card)})
        })
    };
    let answer = |rig: &Rig, number: usize| {
        rig.desk(|desk| {
            let card = &desk.cards[number];
            json!({"request": {"method": "consent.get",
                               "params": {"elicitation_id": card.id}},
                   "reply": card.reply()})
        })
    };
    let mut rig = Rig::with_three("keep-samples").await;
    samples.push(("list-before.json", permissions_page(&rig).await));
    rig.quiet();
    samples.push(("card-three.json", filing(&rig, 0)));
    rig.yes();
    samples.push(("answer-three.json", answer(&rig, 0)));
    rig.pass();
    samples.push(("list-after.json", permissions_page(&rig).await));

    let mut rig = Rig::new("keep-samples-one").await;
    rig.allow_access(CEDAR, POST);
    rig.quiet();
    samples.push(("card-one.json", filing(&rig, 0)));
    rig.yes();
    samples.push(("answer-one.json", answer(&rig, 0)));

    let mut rig = Rig::with_three("keep-samples-less").await;
    rig.quiet();
    rig.take_access(CEDAR, POST);
    rig.quiet();
    samples.push(("card-after-one-ended.json", filing(&rig, 1)));

    let mut rig = Rig::new("keep-samples-changed").await;
    rig.allow_access(CEDAR, POST);
    rig.quiet();
    rig.update_post();
    rig.yes();
    rig.quiet();
    samples.push(("card-after-update.json", filing(&rig, 1)));

    let mut rig = Rig::new("keep-samples-move").await;
    share_three(&rig);
    samples.push(("move-list-before.json", permissions_page(&rig).await));
    rig.move_to(Some(NEW_FLEET));
    samples.push(("move-list-after.json", permissions_page(&rig).await));
    rig.catch_up_with(NEW_FLEET);
    rig.quiet();
    samples.push(("move-card.json", filing(&rig, 0)));

    crate::test_fixtures::check_captured_samples(
        "keep-permissions-v1",
        "PLEXUS_REGENERATE_KEEP_PERMISSIONS",
        samples,
    );
}
