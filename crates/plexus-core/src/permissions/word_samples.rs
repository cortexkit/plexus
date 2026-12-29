//! Invented permission rows for the app's translation fixture.

use super::*;
use crate::email::{Account, Recipients};
use crate::federated::card::CallerIdentity;
use crate::manifest::TargetKind;
use crate::storage::email_rules::EmailRule;
use crate::storage::labels::LabelGrant;
use crate::storage::target_rules::NewTargetRule;
use crate::targets::TargetScope;

const WHEN: i64 = 1000;
const CEDAR: &str = "agent-cedar";
const PEER: &str = "abcdef0123456789abcdef0123456789";

fn rule(
    holder: RuleHolder,
    effect: RuleEffect,
    all: bool,
    reviewed: bool,
    target: RuleTarget,
) -> RuleRow {
    let plugin = if reviewed {
        Thing::new("mail", "Mail")
    } else {
        Thing::new("files", "Files")
    };
    let tool = if reviewed { "Send mail" } else { "Write note" };
    RuleRow {
        rule: TargetRule {
            rule_id: "plxr_sample".into(),
            connection_id: plugin.id.clone(),
            rule: NewTargetRule {
                holder,
                effect,
                target,
                action: if all {
                    "*"
                } else if reviewed {
                    "send_mail"
                } else {
                    "write_note"
                }
                .into(),
                made_by: RuleOrigin::App,
            },
            created_at_ms: WHEN,
        },
        stopped_by: None,
        shared: None,
        heading: plugin.clone(),
        heading_tool: tool.into(),
        plugin,
        tool: tool.into(),
        reviewed_action: reviewed.then(|| "send mail to".into()),
        heading_cut: false,
        tool_cut: false,
        reviewed_cut: false,
    }
}

fn holder() -> RuleHolder {
    RuleHolder::Agent(CEDAR.into())
}

fn target(kind: TargetKind, scope: TargetScope, value: &str) -> RuleTarget {
    RuleTarget::Target {
        kind,
        scope,
        value: value.into(),
    }
}

fn bot(capability: Capability, login: Option<&str>, repositories: Vec<String>) -> PermissionRow {
    PermissionRow {
        id: row_id(CEDAR, "bot", capability),
        agent_id: CEDAR.into(),
        connection_id: "bot".into(),
        capability,
        bot_login: login.map(str::to_owned),
        repositories,
        granted_at_ms: WHEN,
        expires_at_ms: None,
        grants: vec![],
    }
}

fn rule_rows() -> Vec<Value> {
    use RuleEffect::{Allow, Deny};
    use TargetKind::{Email, WebHost};
    use TargetScope::{Domain, Exact};
    let mut rows = Vec::new();
    for who in [holder(), RuleHolder::AnyLocal, RuleHolder::Module] {
        for effect in [Allow, Deny] {
            for all in [false, true] {
                rows.push(
                    rule(who.clone(), effect, all, false, RuleTarget::Action)
                        .to_wire(Some("Cedar"), None),
                );
                for destination in [
                    target(WebHost, Exact, "example.com"),
                    target(WebHost, Domain, "example.com"),
                    target(Email, Domain, "example.com"),
                ] {
                    rows.push(
                        rule(who.clone(), effect, all, false, destination)
                            .to_wire(Some("Cedar"), None),
                    );
                }
            }
            rows.push(
                rule(
                    who.clone(),
                    effect,
                    false,
                    true,
                    target(Email, Exact, "anna@example.com"),
                )
                .to_wire(Some("Cedar"), None),
            );
        }
    }
    let mut no_target = rule(holder(), Allow, false, true, RuleTarget::Action);
    no_target.reviewed_action = Some("save a draft".into());
    rows.push(no_target.to_wire(Some("Cedar"), None));
    rows.push(rule(holder(), Allow, false, false, RuleTarget::Action).to_wire(None, None));
    let paired = RuleHolder::Paired {
        caller: CallerIdentity {
            peer_fingerprint: PEER.into(),
            pairing_id: "pairing-sample".into(),
            peer_class: "computer".into(),
            claim_kind: "agent".into(),
            canonical_claim_identity: CEDAR.into(),
        },
        selector: "exact_claim".into(),
    };
    rows.push(rule(paired, Deny, false, false, RuleTarget::Action).to_wire(None, Some("Birch")));
    rows.push(
        rule(holder(), Allow, false, false, RuleTarget::Action)
            .to_wire(Some(&"Cedar ".repeat(12)), None),
    );
    rows
}

fn email_rows() -> Vec<Value> {
    let mut rows = Vec::new();
    for effect in [RuleEffect::Allow, RuleEffect::Deny] {
        for recipients in [
            Recipients::Exact("anna@example.com".into()),
            Recipients::Domain("example.com".into()),
            Recipients::Anyone,
        ] {
            let email = EmailRule {
                rule_id: "plxe_sample".into(),
                connection_id: "mail".into(),
                agent_id: CEDAR.into(),
                account: Account {
                    credential_id: "oauth:sample".into(),
                    account_id: "mail-sample".into(),
                    address: "me@example.com".into(),
                },
                actions: vec!["send_mail".into()],
                recipients,
                effect,
                created_at_ms: WHEN,
            };
            rows.push(email_rule_row(&email, "sample-computer", Some("Cedar")));
        }
    }
    rows
}

fn grant_rows() -> Vec<Value> {
    let mut rows = vec![ListedRow::GithubBotDefault(GithubBotDefaultRow {
        id: "plx_bot_default_sample".into(),
        login: "speak-bot[bot]".into(),
        created_at_ms: WHEN,
        grant: HeldGrant {
            principal: "direct".into(),
            grant_id: "bot-sample".into(),
            connection_id: "bot".into(),
        },
    })
    .to_wire()];
    for held_back in [None, Some(HeldBack::CatchingUp), Some(HeldBack::NeedsCheck)] {
        rows.push(
            ListedRow::PluginAccess(PluginAccessRow {
                id: "plx_plugin_sample".into(),
                agent_id: CEDAR.into(),
                package: "@example/plugin-files".into(),
                connection_id: "files".into(),
                title: "Files".into(),
                granted_at_ms: WHEN,
                expires_at_ms: None,
                // Only a permission for several computers can be held back.
                fleet: held_back.map(|_| FleetRow {
                    grant_id: "00000000000000000000000000000001".into(),
                    record_digest: "0".repeat(64),
                    row_key: "agent:agent-cedar|package:@example/plugin-files|*".into(),
                    computers: vec![PEER.into()],
                }),
                held_back,
            })
            .to_wire(),
        );
    }
    for capability in [
        Capability::Speak,
        Capability::OpenIssues,
        Capability::OpenPullRequests,
    ] {
        for repositories in [
            vec![],
            vec!["cedar/files".into()],
            vec!["cedar/files".into(), "birch/mail".into()],
        ] {
            rows.push(bot(capability, Some("speak-bot[bot]"), repositories).to_wire());
        }
    }
    rows.push(bot(Capability::Speak, None, vec![]).to_wire());
    rows.push(
        bot(
            Capability::Speak,
            Some("speak-bot[bot]"),
            (0..21).map(|i| format!("cedar/repo-{i}")).collect(),
        )
        .to_wire(),
    );
    for capability in [SearchCapability::Web, SearchCapability::Code] {
        rows.push(
            ListedRow::Module(ModuleSearchRow {
                id: module_row_id("basal", capability),
                module_id: "basal".into(),
                capability,
                granted_at_ms: WHEN,
                expires_at_ms: None,
                grants: vec![],
            })
            .to_wire(),
        );
    }
    for (kind, actions, connections) in [
        ("invoke", 6, 6),
        ("invoke", 1, 1),
        ("poll", 2, 2),
        ("poll", 1, 1),
        ("events_consume", 1, 2),
        ("events_consume", 1, 1),
    ] {
        rows.push(
            ListedRow::Label(
                "plx_label_sample".into(),
                LabelGrant {
                    grant_id: "label-sample".into(),
                    principal: "direct".into(),
                    grantee_principal: "reserved:basal".into(),
                    label: "github".into(),
                    authority_kind: kind.into(),
                    action_selectors: vec!["sample".into(); actions],
                    expires_at: None,
                    generation: 1,
                    created_at_ms: WHEN,
                    connection_count: connections,
                },
            )
            .to_wire(),
        );
    }
    rows
}

fn paired_rows() -> Vec<Value> {
    let mut rows = Vec::new();
    for deny in [false, true] {
        let texts = [
            (
                "read",
                paired_service_words(Thing::new("files", "Files"), true, deny),
            ),
            (
                "write",
                paired_service_words(Thing::new("files", "Files"), false, deny),
            ),
            ("read", paired_search_words(SearchCapability::Web, deny)),
            ("read", paired_search_words(SearchCapability::Code, deny)),
        ];
        for (access, (heading, scope)) in texts {
            let mut row = json!({
                "id":"fed_sample", "module":MODULE, "scope":access, "granted_at_ms":WHEN, "card_ref":"card-sample",
                "holder":{"kind":"federated", "label":"Birch", "peer_fingerprint":PEER, "pairing_id":"pairing-sample", "peer_class":"computer", "selector":"all_claims"},
            });
            if deny {
                row["effect"] = json!("deny");
            }
            write_row_words(&mut row, heading, scope.into(), None);
            rows.push(row);
        }
    }
    rows
}

pub fn list() -> Value {
    let mut rows = rule_rows();
    rows.extend(email_rows());
    rows.extend(grant_rows());
    rows.extend(paired_rows());
    for (i, row) in rows.iter_mut().enumerate() {
        let id = row["id"].as_str().unwrap();
        let (prefix, _) = id.split_once('_').unwrap();
        row["id"] = json!(format!("{prefix}_sample_{i}"));
    }
    limit_list_words(&mut rows);
    json!({"result":{"grants":rows}})
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unknown_bot_and_shortened_name_keep_their_english_without_words() {
        let unknown = bot(Capability::OpenIssues, None, vec![]).to_wire();
        assert_eq!(
            unknown["subject_label"],
            "Create issues as an unknown GitHub bot"
        );
        assert_eq!(
            unknown["scope_label"],
            "an unknown GitHub bot can open new issues. It has no repository at the moment."
        );
        assert!(unknown.get("words").is_none());

        let row = rule(
            holder(),
            RuleEffect::Allow,
            false,
            false,
            RuleTarget::Action,
        );
        let name = format!("{}Extra", "C".repeat(47));
        let wire = row.to_wire(Some(&name), None);
        assert_eq!(
            wire["scope_label"],
            format!(
                "{}… may use “Write note” in Files without asking",
                "C".repeat(47)
            )
        );
        assert!(wire.get("words").is_none());
        assert!(row
            .to_wire(Some(&"C".repeat(48)), None)
            .get("words")
            .is_some());
    }

    #[test]
    fn row_words_stop_at_one_kib_without_shortening_english() {
        let mut grant = bot(
            Capability::OpenIssues,
            Some("speak-bot[bot]"),
            (0..16)
                .map(|i| format!("cedar/repo-{i}-{}", "x".repeat(20)))
                .collect(),
        );
        let wire = grant.to_wire();
        let mut room = 1024 - wire.get("words").unwrap().to_string().len();
        for repository in &mut grant.repositories {
            let extra = room.min(30);
            repository.push_str(&"x".repeat(extra));
            room -= extra;
        }
        let exact = grant.to_wire();
        assert_eq!(exact.get("words").unwrap().to_string().len(), 1024);
        let english = exact["scope_label"].as_str().unwrap();
        grant.repositories[0].push('x');
        let too_large = grant.to_wire();
        assert!(too_large.get("words").is_none());
        assert_eq!(
            too_large["scope_label"].as_str().unwrap().len(),
            english.len() + 1
        );
    }

    #[test]
    fn list_words_stop_at_one_mib_and_keep_every_row() {
        let small = bot(Capability::OpenIssues, Some("speak-bot[bot]"), vec![]).to_wire();
        let mut rows = vec![small.clone(), small];
        let occupied = json!({"result":{"grants":rows}}).to_string().len();
        let pad = "x".repeat(1024 * 1024 - occupied);
        let label = rows[0]["scope_label"].as_str().unwrap().to_owned();
        rows[0]["scope_label"] = json!(format!("{label}{pad}"));
        let exact = rows.clone();
        limit_list_words(&mut rows);
        assert_eq!(rows, exact);
        rows[0]["scope_label"] = json!(format!("{label}{pad}x"));
        let mut english = rows.clone();
        for row in &mut english {
            row.as_object_mut().unwrap().remove("words");
        }
        limit_list_words(&mut rows);
        assert_eq!(rows, english);
    }
}
