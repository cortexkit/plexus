use cortexkit_fleet_guard::cingulate_grant::{
    DenyHolder, DenyRowInput, DenySubject, ResourceKind, SubjectKind,
};
use cortexkit_fleet_guard::cortexkit_fleet_records::{DeviceKey, KeyBook};
use cortexkit_fleet_guard::{Env, Forbid, Grant, Guard, InEffect, Review, Rules, Scope, State};
use serde_json::{json, Value};

use super::super::catalog_plugins::ReviewedPlugin;
use super::super::fleet_guard::samples::*;
use super::super::fleet_guard::{CurrentFleet, FleetCall, FleetMoment, FleetStep};
use super::super::target_rules::{
    CoveringDeny, NewTargetRule, RuleCaller, RuleEffect, RuleHolder, RuleOrigin, RuleTarget,
    TargetRuleMatches,
};
use super::*;
use crate::email::Account;
use crate::governance::Denial;
use crate::manifest::TargetKind;
use crate::targets::TargetScope;
use crate::test_scratch::Scratch;

pub(crate) const GMAIL: &str = "@cortexkit/plugin-gmail";
const CONNECTION: &str = "plugin-ck__gmail";
const SEND: &str = "send_message";
const OPEN: &str = "open_page";
const CEDAR: &str = "agent_cedar";
const BIRCH: &str = "agent_birch";
const EMAIL: (&str, &str) = (SEND_EMAIL, "Send email");

/// Take in a signed record the way Connected Devices brings it. This computer hasn't caught up
/// with its group, so permissions from records are paused all the while.
pub(crate) fn deliver(store: &PlexusStore, container: &[u8]) -> FleetStep {
    let book = Book::new();
    let moment = FleetMoment {
        keys: Some(&book),
        now_ms: now_ms(),
    };
    let step = |call| store.fleet_step(call, moment).unwrap().unwrap();
    let fleet = CurrentFleet::Is(FLEET.into());
    step(FleetCall::KeyBook {
        fleet: &fleet,
        machine_id: Some(HERE),
    });
    let step = step(FleetCall::Deliver { container });
    assert!(step.paused);
    step
}

fn now() -> u64 {
    now_ms() as u64
}

fn gmail_store() -> (Scratch, PlexusStore) {
    let scratch = Scratch::database("shared-denies");
    let store =
        crate::test_scratch::open_store(&plexus_store_descriptor(scratch.to_string_lossy()))
            .unwrap();
    let manifest = crate::manifest::ingest_value(json!({
        "schema_version": 1, "key": "ck__gmail", "name": "Gmail", "description": "Fixture",
        "tier": "S1", "reuse_path": "mcp_direct", "reuse_rationale": "Fixture",
        "tools": "from_server",
        "transport": {"kind": "mcp_remote", "url": "https://example.test/mcp"},
        "auth": {"mode": "oauth", "oauth": {"profile_id": "google-workspace"}},
        "credential_bindings": [{"key": "Authorization", "prefix": "Bearer ",
            "placement": "header", "ref_role": "primary", "required": true}],
        "resource_filters": {"required": [], "optional": [], "write_enabling": []},
        "actions_baseline": [
            {"name": SEND, "risk": "write", "ask_first": true, "email_send": true,
             "words": {"to": "send email to", "does": "sends email"},
             "args_allowed": ["to", "cc", "bcc", "subject", "body"]},
            {"name": OPEN, "risk": "read", "words": {"to": "open pages on", "does": "opens pages"},
             "targets": [{"pointer": "/url", "kind": "web.host"}]},
        ],
        "defaults": {"ask_first_risk": ["write"]}, "availability": "ga",
    }))
    .unwrap();
    store
        .apply_catalog_plugins(
            "install",
            &[ReviewedPlugin {
                package: GMAIL.into(),
                version: "1.0.0".into(),
                manifest_sha256: "manifest".into(),
                archive_sha256: "archive".into(),
                key_provider: None,
                scopes: Default::default(),
                manifest,
            }],
            &BTreeSet::new(),
        )
        .unwrap();
    for name in [SEND, OPEN, "search"] {
        store
            .upsert_catalog_action(&CatalogActionInput {
                connection_id: CONNECTION.into(),
                principal: OWNER.into(),
                name: name.into(),
                title: None,
                schema_hash: "schema".into(),
                schema: json!({"type": "object"}),
                risk: "write".into(),
                severity: "S2".into(),
                ask_first: false,
                status: "active".into(),
                quarantine_reason: None,
                reconciliation: None,
            })
            .unwrap();
    }
    (scratch, store)
}

fn sender() -> Account {
    Account {
        credential_id: "oauth:google-workspace".into(),
        account_id: "account".into(),
        address: "me@example.com".into(),
    }
}

fn to(kind: TargetKind, value: &str) -> Target {
    Target {
        kind,
        value: value.into(),
    }
}

/// Which rule refuses an email from this Fonso to these addresses.
fn refuses_email(store: &PlexusStore, agent: Option<&str>, addresses: &[&str]) -> Option<String> {
    let targets: Vec<_> = addresses
        .iter()
        .map(|address| to(TargetKind::Email, address))
        .collect();
    named(
        store
            .match_email_rules(OWNER, CONNECTION, SEND, agent, &sender(), &targets, None)
            .unwrap(),
    )
}

/// Which rule refuses a call of this tool.
fn refuses(store: &PlexusStore, holder: &RuleHolder, tool: &str, at: &[Target]) -> Option<String> {
    named(
        store
            .match_target_rules(OWNER, CONNECTION, tool, holder, at)
            .unwrap(),
    )
}

fn named(matches: TargetRuleMatches) -> Option<String> {
    matches.first_deny().map(|deny| deny.rule_id.clone())
}

fn agent(id: &str) -> RuleHolder {
    RuleHolder::Agent(id.into())
}

fn no(number: u64) -> Option<String> {
    Some(format!("fleet-deny:{}", id(number)))
}

#[test]
fn a_shared_no_about_a_tool_stops_it_for_whom_it_names() {
    let (_scratch, store) = gmail_store();
    let search = ("tool:search", "Use search");
    let one = deny(
        1,
        vec![may_not(Some(CEDAR), GMAIL, search, None)],
        now() - 2_000,
    );
    deliver(&store, &one);
    assert_eq!(refuses(&store, &agent(CEDAR), "search", &[]), no(1));
    for (holder, tool) in [
        (agent(CEDAR), OPEN),
        (agent(BIRCH), "search"),
        (RuleHolder::Module, "search"),
    ] {
        assert_eq!(refuses(&store, &holder, tool, &[]), None, "{holder:?}");
    }

    let all = deny(2, vec![may_not(None, GMAIL, search, None)], now() - 1_000);
    deliver(&store, &all);
    for holder in [agent(BIRCH), RuleHolder::Module] {
        assert_eq!(refuses(&store, &holder, "search", &[]), no(2));
    }
    // A paired caller is asked about by the Fonso in its claim, also when its rules here go by
    // a worker's name.
    let paired = RuleHolder::Paired {
        caller: crate::federated::card::CallerIdentity {
            peer_fingerprint: "fp".into(),
            pairing_id: "pair".into(),
            peer_class: "computer".into(),
            claim_kind: "worker".into(),
            canonical_claim_identity: r#"{"owner_module_id":"core","worker_ref":"w"}"#.into(),
        },
        selector: "exact_claim".into(),
    };
    deliver(&store, &lift(3, &all, now()));
    let paired_call = |fonso| {
        let caller = RuleCaller {
            holder: &paired,
            fonso,
        };
        named(
            store
                .match_generic_denies(OWNER, CONNECTION, "search", caller, &[])
                .unwrap(),
        )
    };
    assert_eq!(paired_call(Some(CEDAR)), no(1));
    assert_eq!(paired_call(Some(BIRCH)), None);
    assert_eq!(paired_call(None), None);

    deliver(&store, &lift(4, &one, now()));
    assert_eq!(refuses(&store, &agent(CEDAR), "search", &[]), None);
}

#[test]
fn a_shared_no_about_an_address_or_a_domain_stops_every_email_there() {
    let (_scratch, store) = gmail_store();
    let place = |key| Some((ResourceKind::Email, key));
    let press = deny(
        1,
        vec![may_not(
            None,
            GMAIL,
            EMAIL,
            place("exact:press@example.com"),
        )],
        now() - 2_000,
    );
    deliver(&store, &press);
    for (addresses, refused) in [
        (&["press@example.com"][..], no(1)),
        (&["press+news@example.com"], no(1)),
        (&["anna@example.org", "press@example.com"], no(1)),
        (&["anna@example.com"], None),
    ] {
        for agent in [Some(CEDAR), None] {
            assert_eq!(
                refuses_email(&store, agent, addresses),
                refused,
                "{addresses:?}"
            );
        }
    }
    // Tools without an address are asked about by their own name only.
    assert_eq!(refuses(&store, &agent(CEDAR), "search", &[]), None);

    // A permission for exactly this address doesn't win against it, and isn't lost.
    store.sql_for_test(|conn| {
        conn.execute(
            "INSERT INTO email_rules (owner,connection_id,agent_id,credential_id,account_id,address,
                actions_json,recipient_kind,recipient_value,effect,rule_id,created_at_ms)
             VALUES (?1,?2,?3,'oauth:google-workspace','account','me@example.com',
                '[\"send_message\"]','exact','press@example.com','allow','plxe_press',1)",
            (OWNER, CONNECTION, CEDAR),
        )
    });
    assert_eq!(
        refuses_email(&store, Some(CEDAR), &["press@example.com"]),
        no(1)
    );
    let stopped = store.stopped_email_rules(OWNER).unwrap();
    assert!(stopped["plxe_press"].starts_with(&format!("{}:", no(1).unwrap())));
    deliver(&store, &lift(2, &press, now()));
    assert!(store.stopped_email_rules(OWNER).unwrap().is_empty());
    assert!(store
        .match_email_rules(
            OWNER,
            CONNECTION,
            SEND,
            Some(CEDAR),
            &sender(),
            &[to(TargetKind::Email, "press@example.com")],
            None,
        )
        .unwrap()
        .covers_call());

    let domain = deny(
        3,
        vec![may_not(None, GMAIL, EMAIL, place("domain:example.com"))],
        now() - 1_000,
    );
    deliver(&store, &domain);
    assert_eq!(
        refuses_email(&store, None, &["anna@mail.example.com"]),
        no(3)
    );
    assert_eq!(refuses_email(&store, None, &["anna@example.org"]), None);
}

#[test]
fn a_shared_no_about_a_website_stops_the_tool_there_and_covers_its_permission() {
    let (_scratch, store) = gmail_store();
    let site = |host| to(TargetKind::WebHost, host);
    deliver(
        &store,
        &deny(
            1,
            vec![may_not(
                None,
                GMAIL,
                ("tool:open_page", "Open pages"),
                Some((ResourceKind::Website, "domain:example.com")),
            )],
            now(),
        ),
    );
    assert_eq!(
        refuses(&store, &agent(CEDAR), OPEN, &[site("www.example.com")]),
        no(1)
    );
    assert_eq!(
        refuses(&store, &agent(CEDAR), OPEN, &[site("example.org")]),
        None
    );
    let allow = |action: &str, scope, value: &str| NewTargetRule {
        holder: agent(CEDAR),
        action: action.into(),
        target: RuleTarget::Target {
            kind: TargetKind::WebHost,
            scope,
            value: value.into(),
        },
        effect: RuleEffect::Allow,
        made_by: RuleOrigin::App,
    };
    let covering = |rule: &NewTargetRule| -> Option<CoveringDeny> {
        store.covering_target_deny(OWNER, CONNECTION, rule).unwrap()
    };
    for covered in [
        allow(OPEN, TargetScope::Exact, "www.example.com"),
        allow(OPEN, TargetScope::Domain, "example.com"),
    ] {
        let deny = covering(&covered).unwrap();
        assert_eq!(Some(deny.rule_id), no(1));
        assert!(deny.shared);
        assert_eq!(deny.scope, "example.com and everything below it");
    }
    for free in [
        allow(OPEN, TargetScope::Domain, "example.org"),
        allow("*", TargetScope::Domain, "example.com"),
        NewTargetRule {
            target: RuleTarget::Action,
            ..allow(OPEN, TargetScope::Exact, "www.example.com")
        },
    ] {
        assert_eq!(covering(&free), None, "{free:?}");
    }
}

#[test]
fn servers_that_a_person_added_and_other_owners_are_not_asked_about() {
    let (_scratch, store) = gmail_store();
    let search = ("tool:search", "Use search");
    deliver(
        &store,
        &deny(1, vec![may_not(None, GMAIL, search, None)], now()),
    );
    assert_eq!(refuses(&store, &agent(CEDAR), "search", &[]), no(1));
    assert!(store
        .match_target_rules("someone-else", CONNECTION, "search", &agent(CEDAR), &[])
        .unwrap()
        .first_deny()
        .is_none());
    deliver(
        &store,
        &deny(
            2,
            vec![may_not(None, "@local/plugin-notes", search, None)],
            now(),
        ),
    );
    store.sql_for_test(|conn| {
        conn.execute_batch("UPDATE catalog_plugin_installs SET package='@local/plugin-notes'")
    });
    assert_eq!(refuses(&store, &agent(CEDAR), "search", &[]), None);
}

#[test]
fn one_record_has_a_row_for_each_plugin_and_goes_as_a_whole() {
    let (_scratch, store) = gmail_store();
    let search = ("tool:search", "Use search");
    let both = deny(
        1,
        vec![
            may_not(None, GMAIL, search, None),
            may_not(Some(CEDAR), GMAIL, search, None),
            may_not(None, "@cortexkit/plugin-linear", search, None),
        ],
        now() - 1_000,
    );
    deliver(&store, &both);
    let rows = || -> Vec<(String, String)> {
        store.sql_for_test(|conn| {
            conn.prepare("SELECT package, deny_id FROM fleet_denies ORDER BY package")?
                .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))?
                .collect()
        })
    };
    assert_eq!(
        rows(),
        [
            (GMAIL.to_owned(), id(1)),
            ("@cortexkit/plugin-linear".to_owned(), id(1))
        ]
    );
    let changes = store.subscribe_connections_overview();
    deliver(&store, &both);
    assert!(!changes.has_changed().unwrap(), "nothing new for the apps");
    let before = store.connections_overview(1, false).unwrap();
    deliver(&store, &lift(2, &both, now()));
    assert!(changes.has_changed().unwrap());
    let after = store.connections_overview(1, false).unwrap();
    assert_ne!(
        before.stopped_rules_fingerprint,
        after.stopped_rules_fingerprint
    );
    assert!(rows().is_empty());
}

#[test]
fn a_row_that_cannot_be_read_refuses_the_call() {
    let (_scratch, store) = gmail_store();
    let search = ("tool:search", "Use search");
    let record = deny(1, vec![may_not(None, GMAIL, search, None)], now());
    deliver(&store, &record);
    store.sql_for_test(|conn| conn.execute_batch("UPDATE fleet_denies SET payload='{}'"));
    assert_eq!(
        store.match_target_rules(OWNER, CONNECTION, OPEN, &agent(CEDAR), &[]),
        Err(Denial::StoreFailure)
    );
    // The next step works the table out again.
    deliver(&store, &record);
    assert_eq!(refuses(&store, &agent(CEDAR), "search", &[]), no(1));
}

/// The answer to a local "Don't allow" and to a local "Always allow" for the same address.
#[test]
fn a_local_block_reads_an_address_as_widely_and_a_local_permission_does_not() {
    let (_scratch, store) = gmail_store();
    for (effect, refused, allowed) in [("block", true, false), ("allow", false, false)] {
        store.sql_for_test(|conn| {
            conn.execute("DELETE FROM email_rules", [])?;
            conn.execute(
                "INSERT INTO email_rules (owner,connection_id,agent_id,credential_id,account_id,
                    address,actions_json,recipient_kind,recipient_value,effect,rule_id,created_at_ms)
                 VALUES (?1,?2,?3,'oauth:google-workspace','account','me@example.com',
                    '[\"send_message\"]','exact','press@example.com',?4,'plxe_press',1)",
                (OWNER, CONNECTION, CEDAR, effect),
            )
        });
        let matches = store
            .match_email_rules(
                OWNER,
                CONNECTION,
                SEND,
                Some(CEDAR),
                &sender(),
                &[to(TargetKind::Email, "press+news@example.com")],
                None,
            )
            .unwrap();
        assert_eq!(matches.first_deny().is_some(), refused, "{effect}");
        assert_eq!(matches.covers_call(), allowed, "{effect}");
    }
}

#[path = "fleet_guard/sharing_tests.rs"]
mod sharing;

struct Toolshed;

impl Rules for Toolshed {
    const ISSUER: &'static str = "toolshed";

    /// The cases say what their own module answers. For a "Don't allow" it makes no difference.
    fn review(&self, _: &Grant) -> Review {
        Review::Known
    }
}

struct CaseKeys {
    devices: BTreeMap<String, DeviceKey>,
    computers: BTreeMap<String, Vec<[u8; 32]>>,
}

impl KeyBook for CaseKeys {
    fn device(&self, fingerprint: &str) -> Option<DeviceKey> {
        self.devices.get(fingerprint).cloned()
    }

    fn computer(&self, box_id: &str) -> Vec<[u8; 32]> {
        self.computers.get(box_id).cloned().unwrap_or_default()
    }
}

fn text(value: &Value) -> &str {
    value.as_str().unwrap()
}

/// The published cases of the library, with the answer of the table beside the library's own.
#[test]
fn the_table_answers_like_the_library() {
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};

    const ROOT: &str = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/fleet-guard-deny-v1/"
    );
    let sums = std::fs::read_to_string(format!("{ROOT}SHA256SUMS")).unwrap();
    for line in sums.lines() {
        let (sum, name) = line.split_once("  ").unwrap();
        let bytes = std::fs::read(format!("{ROOT}{name}")).unwrap();
        assert_eq!(crate::jcs::sha256_hex(&bytes), sum, "{name}");
    }
    let file: Value =
        serde_json::from_slice(&std::fs::read(format!("{ROOT}cases.json")).unwrap()).unwrap();
    let decoded = |value: &Value| URL_SAFE_NO_PAD.decode(text(value)).unwrap();
    let guard = Guard::new(Toolshed);
    fn env_of<'a>(file: &'a Value, keys: Option<&'a dyn KeyBook>, now_ms: u64) -> Env<'a> {
        Env::new(
            file["fleet_id"].as_str(),
            text(&file["machine_id"]),
            keys,
            now_ms,
        )
    }
    let mut asked = 0;
    let mut refused = 0;
    for case in file["cases"].as_array().unwrap() {
        let name = text(&case["name"]);
        let (_scratch, store) = gmail_store();
        let mut keys = CaseKeys {
            devices: file["keys"]["devices"]
                .as_array()
                .unwrap()
                .iter()
                .map(|device| {
                    let key = DeviceKey {
                        public_key: decoded(&device["public_key_b64url"]),
                        registered_at_ms: device["registered_at_ms"].as_u64().unwrap(),
                        removed_after: None,
                    };
                    (text(&device["fingerprint"]).to_owned(), key)
                })
                .collect(),
            computers: file["keys"]["computers"]
                .as_array()
                .unwrap()
                .iter()
                .map(|computer| {
                    let keys = computer["public_keys_b64url"].as_array().unwrap();
                    let keys = keys.iter().map(|key| decoded(key).try_into().unwrap());
                    (text(&computer["box_id"]).to_owned(), keys.collect())
                })
                .collect(),
        };
        let mut now_ms = file["now_ms"].as_u64().unwrap();
        let mut key_book = true;
        let mut state = State::default();
        if case["caught_up"] == true {
            let step = guard
                .records_caught_up(
                    &state,
                    1,
                    file["fleet_id"].as_str(),
                    &env_of(&file, None, now_ms),
                )
                .unwrap();
            state = step.state.unwrap_or(state);
        }
        for step in case["steps"].as_array().unwrap() {
            now_ms = step["now_ms"].as_u64().unwrap_or(now_ms);
            key_book = step["key_book"].as_bool().unwrap_or(key_book);
            for (fingerprint, removed) in step["removed"].as_object().into_iter().flatten() {
                keys.devices.get_mut(fingerprint).unwrap().removed_after = removed.as_u64();
            }
            let book = key_book.then_some(&keys as &dyn KeyBook);
            let env = env_of(&file, book, now_ms);
            let call = &step["call"];
            let done: Result<(Option<State>, Option<InEffect>), _> =
                if let Some(container) = call["deliver"].as_str() {
                    guard
                        .record_deliver(&state, container.as_bytes(), &env)
                        .map(|step| (step.state, step.in_effect))
                } else if let Some(forbid) = call.get("forbid") {
                    let rows = forbid["rows"].as_array().unwrap().iter().map(|row| {
                        assert_eq!(row["holder"], json!({"kind": "every_agent"}));
                        DenyRowInput {
                            holder: DenyHolder::EveryAgent,
                            subject: DenySubject {
                                kind: SubjectKind::Package,
                                id: text(&row["subject"]["id"]).into(),
                            },
                            resource: None,
                            actions: None,
                        }
                    });
                    let random = hex::decode(text(&forbid["random_hex"])).unwrap();
                    let no = Forbid {
                        rows: rows.collect(),
                        scope: Scope::Fleet,
                    };
                    guard
                        .forbid(&state, no, &env, &mut |bytes| {
                            bytes.copy_from_slice(&random)
                        })
                        .map(|step| (step.state, step.in_effect))
                } else if call.get("caught_up").is_some() {
                    guard
                        .records_caught_up(&state, 1, call["caught_up"]["fleet_id"].as_str(), &env)
                        .map(|step| (step.state, step.in_effect))
                } else {
                    assert_eq!(call, "recheck");
                    let step = guard.recheck(&state, &env);
                    Ok((step.state, step.in_effect))
                };
            let expected = &step["expected"];
            let (next, in_effect) = match done {
                Ok(done) => done,
                Err(refusal) => {
                    assert_eq!(expected["refused"]["code"], refusal.code(), "{name}");
                    continue;
                }
            };
            state = next.unwrap_or(state);
            let in_effect = in_effect.unwrap();
            let decided = Decided {
                settled: BTreeSet::new(),
                group_changed: false,
                now: now_ms as i64,
            };
            store.sql_for_test(|conn| follow_on_conn(&store, conn, &in_effect.denies, decided));
            for (what, request) in file["requests"].as_object().unwrap() {
                if request["subject"]["kind"] != "package" {
                    continue;
                }
                let package = text(&request["subject"]["id"]);
                let request = AccessRequest {
                    agent_id: text(&request["agent_id"]),
                    project_root: request["project_root"].as_str(),
                    subject: RequestedSubject {
                        kind: SubjectKind::Package,
                        id: package,
                    },
                    resource: None,
                    action_id: text(&request["action_id"]),
                };
                let table = store.sql_for_test(|conn| read_on_conn(conn, Some(package)));
                let ours = deciding(&table, &[request]);
                let theirs = in_effect.denied(&request);
                assert_eq!(
                    ours.map(|deny| (&deny.deny_id, &deny.record_digest, &deny.payload)),
                    theirs.map(|deny| (&deny.id, &deny.digest, &deny.payload)),
                    "{name}: {what}"
                );
                assert_eq!(
                    json!(ours.map(|deny| &deny.deny_id)),
                    expected["denied"][what],
                    "{name}: {what}"
                );
                asked += 1;
                refused += usize::from(ours.is_some());
            }
        }
    }
    assert!(
        asked > 100 && refused > 30,
        "{asked} asked, {refused} refused"
    );
}
