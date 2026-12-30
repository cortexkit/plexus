//! Captures from the same builders used by `consent.request`.

use super::*;
use crate::fleet_guard::{
    draw_always_allow,
    unasked::{Unasked, What},
    PlaceForRecords,
};
use crate::storage::access_requests::{AccessAsker, AccessRequest, WantedTool};
use crate::storage::target_rules::{
    Declaration, LocalRuleHolder, Reach, RuleOffer, SignableChoice, ALWAYS_ACTION,
};
use std::collections::BTreeSet;

const AGENT: &str = "agent_0123456789abcdef";
const CONNECTION: &str = "conn-cedar";
const PLUGIN: &str = "@cortexkit/plugin-cedar";

fn parked<'a>(preview: &'a CardPreview, args: &'a Value, risk: &'a str) -> ParkedApproval<'a> {
    ParkedApproval {
        request_id: "req-cedar",
        dedup_key: "reserved:broca:call-cedar",
        action_label: "Read events",
        service_label: "Cedar",
        risk,
        args,
        preview,
        reads_complete: true,
        args_digest: "sha256:0000000000000000000000000000000000000000000000000000000000000000",
        expires_in_ms: 300_000,
        email: false,
        email_scope: None,
    }
}

fn captured(
    parked: &ParkedApproval<'_>,
    offer: &RuleOffer,
    labels: Option<&BTreeMap<String, String>>,
) -> Value {
    let make = || {
        let mut card = local_options::offered_request_body(parked, offer, labels, PLUGIN);
        local_options::add_record(&mut card.body, offer);
        card
    };
    let card = make();
    let mut localized = card.with_words(true);
    let words = localized
        .as_object_mut()
        .unwrap()
        .remove("words")
        .expect("complete words");
    assert_eq!(localized, make().with_words(false));
    localized["words"] = words;
    localized
}

/// A tool card with each kind of effect, optional preview notes and lasting choice.
fn tool_samples() -> Vec<(&'static str, Value)> {
    let agent = LocalRuleHolder::new(Some(AGENT));
    let mut offer = RuleOffer::once(agent, &Declaration::default());
    let labels = BTreeMap::from([(AGENT.into(), "Birch".into())]);
    let no_args = json!({});
    let old = CardPreview::build(preview::UNSTORED_LABEL, &no_args, &[]).unwrap();
    let read = captured(&parked(&old, &no_args, "read"), &offer, None);
    let unmarked = captured(&parked(&old, &no_args, "unclassified"), &offer, None);

    offer = offer.local_card("direct", CONNECTION, "read_events", std::iter::empty());
    let args =
        json!({"message":"Cedar\u{202e}", "password":"not shown", "long":"x".repeat(82_000)});
    let preview = CardPreview::build(
        &preview::local_tool_label("Read events", "Cedar"),
        &args,
        &[],
    )
    .unwrap();
    assert!(preview.cut && preview.withheld);
    offer.service_asked = true;
    let named = captured(
        &parked(&preview, &args, "destructive"),
        &offer,
        Some(&labels),
    );
    offer.service_asked = false;
    let store = crate::test_scratch::open_store(&crate::storage::plexus_store_descriptor(
        crate::test_scratch::store_path(),
    ))
    .unwrap();
    let place = PlaceForRecords {
        fleet_id: "fleet-example".into(),
        computers: BTreeSet::from([
            "0000000000000000000000000000000a".into(),
            "0000000000000000000000000000000b".into(),
        ]),
    };
    let unasked = Unasked {
        agent_id: AGENT.into(),
        package: PLUGIN.into(),
        what: What::Tool("read_events".into()),
        definition_digest: "0".repeat(64),
    };
    let signed = draw_always_allow(
        &store,
        &place,
        &unasked,
        false,
        1_800_000_000_000,
        &mut || "00000000000000000000000000000001".into(),
    )
    .expect("sample offer to sign");
    offer.reach = Some(Reach {
        signed: Some(SignableChoice {
            choice: ALWAYS_ACTION.into(),
            record_b64url: signed.record_b64url,
            payload_b64url: signed.payload_b64url,
            subject_names: BTreeMap::from([(PLUGIN.into(), "Cedar".into())]),
        }),
    });
    let args = json!({"event": "Monday"});
    let preview = CardPreview::build(preview::LABEL, &args, &[]).unwrap();
    let no_name = captured(&parked(&preview, &args, "write"), &offer, None);
    assert_eq!(
        no_name["options"][1]["local_label"],
        "Always allow this Fonso to use this tool on this computer"
    );
    vec![
        ("tool-read", read),
        ("tool-cut-secret-service-asked", named),
        ("tool-its-service-does-not-mark", unmarked),
        ("tool-unnamed-local-label", no_name),
    ]
}

fn email_samples() -> Vec<(&'static str, Value)> {
    let sender = crate::email::Account {
        credential_id: "oauth:google-workspace:cedar".into(),
        account_id: "cedar".into(),
        address: "cedar@example.com".into(),
    };
    let args = json!({"to": ["birch@example.com"], "subject": "Hello\u{202e}", "body": "Greetings", "includeSignature": false});
    let (preview, _) = email::build(&args, &sender, "send_message").unwrap();
    let mut parked = parked(&preview, &args, "write");
    parked.email = true;
    parked.email_scope = Some(email::EmailScope {
        connection_id: CONNECTION,
        computer: "computer_cedar",
    });
    let mut offer = RuleOffer::once(LocalRuleHolder::new(Some(AGENT)), &Declaration::default());
    let send = captured(&parked, &offer, None);
    offer.email_sender = Some(sender);
    offer.offer_email_rule(
        "direct",
        CONNECTION,
        "send_message",
        "birch@example.com".into(),
    );
    offer.reach = Some(Reach::default());
    let with_rule = captured(&parked, &offer, None);
    assert_eq!(
        with_rule["words"]["options"]["always_exact"]["label"]["values"],
        json!({"address": "birch@example.com", "where": "this_computer"})
    );
    vec![("email-send", send), ("email-lasting", with_rule)]
}

fn access(scopes: &[&str]) -> AccessRequest {
    let missing: BTreeSet<_> = scopes.iter().map(|scope| (*scope).into()).collect();
    AccessRequest {
        connection_id: CONNECTION.into(),
        request_id: "access-cedar".into(),
        created_at_ms: 10,
        credential_id: "oauth:mcp:example.com".into(),
        resource: "https://example.com/mcp".into(),
        signed_in_at_ms: None,
        missing: missing.clone(),
        challenged: missing,
        signed_in_without: false,
        wanted: BTreeMap::new(),
        wanted_signed_in_at_ms: None,
        listed_without: false,
        card_id: None,
        revision: 1,
        sent_revision: 0,
        unanswered_filing: false,
        askers: vec![AccessAsker {
            agent_id: AGENT.into(),
            grant_instance: "instance-cedar".into(),
            tool: "Read events".into(),
            permissions: BTreeSet::new(),
            notice_id: "notice-cedar".into(),
        }],
        service: "Cedar".into(),
        bound_credential_id: None,
    }
}

fn access_samples() -> Vec<(&'static str, Value)> {
    let ask = |request: &AccessRequest, labels: &BTreeMap<String, String>| {
        let body = sign_in::build_card(request, labels, true, PLUGIN).with_words(true);
        assert!(body.get("words").is_some());
        body
    };
    let labels = BTreeMap::from([(AGENT.into(), "Birch".into())]);
    let unnamed = BTreeMap::new();
    let mut mcp = access(&["events:read", "events:write"]);
    let before = ask(&mcp, &labels);
    let scopes: Vec<_> = (0..35).map(|n| format!("s{n:02}")).collect();
    let scopes: Vec<_> = scopes.iter().map(String::as_str).collect();
    let many = ask(&access(&scopes), &labels);
    mcp.signed_in_without = true;
    let missing = ask(&mcp, &unnamed);
    mcp.wanted.insert(
        "read_events".into(),
        WantedTool {
            words: "Read calendar".into(),
            scopes: BTreeSet::new(),
        },
    );
    mcp.listed_without = true;
    let tools = ask(&mcp, &labels);
    mcp.missing.clear();
    mcp.askers.push(AccessAsker {
        agent_id: "agent_0000000000000002".into(),
        ..mcp.askers[0].clone()
    });
    let one_tool = ask(&mcp, &labels);
    let named_waiters = BTreeMap::from([
        (AGENT.into(), "Birch".into()),
        ("agent_0000000000000002".into(), "Cedar".into()),
    ]);
    let waiting = ask(&mcp, &named_waiters);
    mcp.askers.clear();
    let no_asker = ask(&mcp, &labels);

    let mut google = access(&[
        "https://www.googleapis.com/auth/gmail.readonly",
        "https://www.googleapis.com/auth/drive.readonly",
    ]);
    google.credential_id = "oauth:google-workspace:cedar".into();
    let hosted_before = ask(&google, &labels);
    google.signed_in_without = true;
    let google = ask(&google, &labels);
    let mut slack = access(&["chat:write"]);
    slack.credential_id = "oauth:slack:cedar".into();
    slack.service = "Slack".into();
    slack.signed_in_without = true;
    let slack = ask(&slack, &labels);

    vec![
        ("access-mcp", before),
        ("access-mcp-overflow", many),
        ("access-mcp-missing", missing),
        ("access-mcp-tools", tools),
        ("access-one-tool", one_tool),
        ("access-waiting", waiting),
        ("access-no-asker", no_asker),
        ("access-hosted-before-sign-in", hosted_before),
        ("access-google", google),
        ("access-slack", slack),
    ]
}

pub fn samples() -> Vec<(&'static str, Value)> {
    tool_samples()
        .into_iter()
        .chain(email_samples())
        .chain(access_samples())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_manifest_verb_prevents_words_for_the_whole_card() {
        use crate::manifest::{ActionWords, TargetKind};
        let declaration = Declaration {
            targets: Some(Vec::new()),
            words: Some(ActionWords {
                to: "send mail to".into(),
                does: "sends mail".into(),
            }),
            ..Default::default()
        };
        let target = crate::targets::Target {
            kind: TargetKind::Email,
            value: "birch@example.com".into(),
        };
        let offer = RuleOffer::once(LocalRuleHolder::new(Some(AGENT)), &declaration).local_card(
            "direct",
            CONNECTION,
            "send_email",
            std::iter::once(&target),
        );
        let args = json!({"recipient": "birch@example.com"});
        let preview = CardPreview::build(preview::LABEL, &args, &[]).unwrap();
        let parked = parked(&preview, &args, "write");
        let body =
            local_options::offered_request_body(&parked, &offer, None, PLUGIN).with_words(true);
        assert!(body["options"][1]["label"]
            .as_str()
            .unwrap()
            .contains("birch@example.com"));
        assert!(body.get("words").is_none());
    }

    #[test]
    fn an_unknown_permission_prevents_words_for_the_whole_card() {
        let mut request = access(&["chat:write", "new:permission"]);
        request.credential_id = "oauth:slack:cedar".into();
        let labels = BTreeMap::new();
        let body = sign_in::build_card(&request, &labels, true, PLUGIN).with_words(true);
        assert_eq!(body, sign_in::request_body(&request, &labels, true));
        assert!(body["facts"][0]["value"]
            .as_str()
            .unwrap()
            .contains("new:permission"));
        assert!(body.get("words").is_none());
    }

    #[test]
    fn a_card_without_space_for_words_still_fits_in_english() {
        let args = json!({"event": "Monday"});
        let preview = CardPreview::build(preview::LABEL, &args, &[]).unwrap();
        let parked = parked(&preview, &args, "read");
        let mut card = local_request_body(
            &parked,
            PLUGIN,
            local_options::once_options(false),
            false,
            false,
        );
        let bare = card.body.clone();
        let limit = json_len(&json!({"method": CONSENT_REQUEST, "params": bare}));
        card.words.attach(&mut card.body, limit);
        assert_eq!(card.body, bare);
    }

    #[test]
    fn words_must_fit_the_approvals_request_limit() {
        let args = json!({});
        let preview = CardPreview::build(preview::LABEL, &args, &[]).unwrap();
        let parked = parked(&preview, &args, "read");
        let make = || {
            local_request_body(
                &parked,
                PLUGIN,
                local_options::once_options(false),
                false,
                false,
            )
        };

        let mut body = make().with_words(true);
        body["test_padding"] = json!("");
        let encoded_size = json_len(&json!({"method": CONSENT_REQUEST, "params": body}));
        for extra in [0, 1] {
            let mut card = make();
            card.body["test_padding"] = json!("x".repeat(1_310_720 - encoded_size + extra));
            let body = card.with_words(true);
            assert_eq!(body.get("words").is_some(), extra == 0);
        }
    }

    #[test]
    fn a_stored_heading_stays_unchanged_and_disables_words_if_it_does_not_match() {
        let args = json!({"event": "Monday"});
        let mut preview = CardPreview::build("Older preview heading", &args, &[]).unwrap();
        let stored = preview.digest().unwrap();
        let old = parked(&preview, &args, "write");
        let card = local_request_body(
            &old,
            PLUGIN,
            local_options::once_options(false),
            false,
            false,
        )
        .with_words(true);
        assert_eq!(card["transient_preview"]["label"], "Older preview heading");
        assert!(card.get("words").is_none());
        assert_eq!(preview.digest().unwrap(), stored);

        let tool = "a".repeat(150);
        let service = "b".repeat(150);
        preview.label = preview::local_tool_label(&tool, &service);
        let parked = ParkedApproval {
            action_label: &tool,
            service_label: &service,
            ..parked(&preview, &args, "write")
        };
        let body = local_request_body(
            &parked,
            PLUGIN,
            local_options::once_options(false),
            false,
            false,
        )
        .with_words(true);
        assert_eq!(body["title"].as_str().unwrap().chars().count(), 194);
        let long = &body["words"]["transient_preview"]["label"];
        let tool = long["values"]["tool"].as_str().unwrap();
        let plugin = long["values"]["plugin"]["name"].as_str().unwrap();
        assert_eq!(plugin.chars().count(), 50);
        assert_eq!(preview.label, format!("{tool} in {plugin}"));
        assert!(preview.label.chars().count() <= 120);
    }
}
