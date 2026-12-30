use super::*;
use cortexkit_mail_source::{Address, SubjectFilter};
use plexus_mail::google;
use serde_json::Value;

#[test]
fn shared_matching_fixture() {
    let data: Value = serde_json::from_str(include_str!("../fixtures/matching.json")).unwrap();
    let address = data["address"].as_str().unwrap();
    for pair in data["addresses"].as_array().unwrap() {
        assert_eq!(
            Address::parse(pair[0].as_str().unwrap())
                .is_ok_and(|other| other == Address::parse(address).unwrap()),
            pair[1].as_bool().unwrap(),
            "{pair}"
        );
    }
    for invalid in data["invalid_addresses"].as_array().unwrap() {
        assert!(
            History::new(
                invalid.as_str().unwrap().into(),
                0,
                vec![version("1", 0, None, Rule::all_new())]
            )
            .is_none(),
            "{invalid}"
        );
    }
    for pair in data["subjects"].as_array().unwrap() {
        assert_eq!(
            SubjectFilter::parse(pair[1].as_str().unwrap())
                .unwrap()
                .matches(pair[0].as_str()),
            pair[2].as_bool().unwrap(),
            "{pair}"
        );
    }
    for invalid in data["invalid_rules"].as_array().unwrap() {
        assert!(
            serde_json::from_value::<Rule>(invalid.clone()).is_err(),
            "{invalid}"
        );
    }
    for case in data["cases"].as_array().unwrap() {
        let fields = overlay(&data["defaults"], &case[1]);
        let revision = fields["current_revision"].as_str().unwrap();
        let precision = fields["precision_ms"].as_i64().unwrap();
        let mut versions = Vec::new();
        for entry in data["history"].as_array().unwrap() {
            let mut ver: Version = serde_json::from_value(entry.clone()).unwrap();
            // Gmail has millisecond precision. For the shared second-precision
            // cases express dates in whole ticks before applying the same rule.
            ver.effective_ms /= precision;
            ver.until_ms = ver.until_ms.map(|until| until / precision);
            if ver.revision == revision {
                ver.until_ms = None;
                versions.push(ver);
                break;
            }
            versions.push(ver);
        }
        let start = versions[0].effective_ms;
        if fields["history_missing"] == true {
            versions.remove(0);
        }
        assert_eq!(
            fixture_fits(&fields, address, start, versions, precision),
            case[2].as_bool().unwrap(),
            "{}",
            case[0]
        );
    }
}

#[test]
fn shared_optional_headers_fixture() {
    let data: Value =
        serde_json::from_str(include_str!("../fixtures/optional-headers.json")).unwrap();
    for case in data["cases"].as_array().unwrap() {
        let fields = overlay(&data["defaults"], &case[2]);
        let start = fields["effective_ms"].as_i64().unwrap();
        let rule = serde_json::from_value(case[1].clone()).unwrap();
        assert_eq!(
            fixture_fits(
                &fields,
                data["address"].as_str().unwrap(),
                start,
                vec![version("1", start, None, rule)],
                1
            ),
            case[3].as_bool().unwrap(),
            "{}",
            case[0]
        );
    }
}

fn overlay(base: &Value, changes: &Value) -> Value {
    let mut result = base.as_object().unwrap().clone();
    result.extend(changes.as_object().unwrap().clone());
    Value::Object(result)
}

fn fixture_fits(
    fields: &Value,
    address: &str,
    start: i64,
    versions: Vec<Version>,
    precision: i64,
) -> bool {
    let mut labels = Vec::new();
    if fields["inbox"] == true {
        labels.push("INBOX");
    }
    if fields["sent"] == true {
        labels.push("SENT");
    }
    let mut reply = json!({"id":"m1","labelIds":labels,"toRecipients":fields["to"],"ccRecipients":fields["cc"],"subject":fields["subject"]});
    if let Some(from) = fields["from"].as_str() {
        reply["sender"] = json!(from);
    }
    if let Some(received) = fields["received_at_ms"].as_i64() {
        reply["internalDate"] = json!((received / precision).to_string());
    }
    let allowance = fields["uncertainty_ms"].as_u64().unwrap_or_default() as u32;
    let message = google::get_message(reply, false).unwrap().unwrap();
    let history = History::new(address.into(), start, versions).unwrap();
    // The crate is only called for a selected account with current authority.
    fields["selected_account"] == true
        && fields["sync_state"] != "stale"
        && history.fits(&message, 4_000_000, allowance)
}

#[test]
fn trial_headers_in_googles_parsed_form() {
    let standard = rule(&[ADA, BO], Some("Invoice"));
    let ada_only = rule(&[ADA], Some("Invoice"));
    let base = json!({"id":"m1","internalDate":(START + MINUTE).to_string(),"labelIds":["INBOX"],"sender":ADA,"toRecipients":[ADDRESS],"subject":"Invoice 2041"});
    // The trial feeds raw mail to an RFC 5322 parser. Gmail supplies the
    // parsed addresses and decoded subject instead, so names and comments are
    // separate and ambiguous fields below carry no usable parsed fact.
    let cases = [
        ("matching invoice", json!({}), true, &standard),
        (
            "second mail of same conversation",
            json!({"sender":BO,"subject":"Re: Payment terms"}),
            false,
            &standard,
        ),
        (
            "reply subject",
            json!({"subject":"Re: Invoice 2041"}),
            true,
            &standard,
        ),
        (
            "address capitals",
            json!({"sender":"ADA@EXAMPLE.ORG","toRecipients":["Billing@Example.COM"]}),
            true,
            &standard,
        ),
        (
            "Cc alone",
            json!({"toRecipients":["other@example.org"],"ccRecipients":[ADDRESS]}),
            true,
            &standard,
        ),
        (
            "Bcc or group",
            json!({"toRecipients":["team@example.com"],"bccRecipients":[ADDRESS]}),
            false,
            &standard,
        ),
        (
            "recipient display name",
            json!({"toRecipients":["other@example.org"],"addressDisplayNames":[{"emailAddress":"other@example.org","displayName":ADDRESS}]}),
            false,
            &standard,
        ),
        (
            "plus recipient",
            json!({"toRecipients":["billing+q4@example.com"]}),
            false,
            &standard,
        ),
        (
            "sender subdomain",
            json!({"sender":"ada@mail.example.org"}),
            false,
            &standard,
        ),
        (
            "sender suffix",
            json!({"sender":"ada@notexample.org"}),
            false,
            &standard,
        ),
        (
            "sender longer domain",
            json!({"sender":"ada@example.org.example.com"}),
            false,
            &standard,
        ),
        (
            "sender display name",
            json!({"sender":"eve@example.org","addressDisplayNames":[{"emailAddress":"eve@example.org","displayName":ADA}]}),
            false,
            &standard,
        ),
        (
            "two senders",
            json!({"sender":"ada@example.org, eve@example.org"}),
            false,
            &standard,
        ),
        (
            "two From lines with no unambiguous parsed field",
            json!({"sender":[ADA,"eve@example.org"]}),
            false,
            &standard,
        ),
        ("no sender", json!({"sender":null}), false, &standard),
        (
            "sender comment parsed out",
            json!({"addressDisplayNames":[{"emailAddress":ADA,"displayName":"Ada"}]}),
            true,
            &standard,
        ),
        (
            "lookalike",
            json!({"sender":"ada@exаmple.org"}),
            false,
            &standard,
        ),
        (
            "decoded subject",
            json!({"subject":"Re: Invoice 2041"}),
            true,
            &standard,
        ),
        (
            "two decoded parts",
            json!({"subject":"Re: Invoice 2041"}),
            true,
            &standard,
        ),
        (
            "unfolded subject",
            json!({"subject":"Your Invoice 2041"}),
            true,
            &standard,
        ),
        (
            "unknown encoding",
            json!({"subject":"=?x-unknown?B?Invoice?="}),
            false,
            &standard,
        ),
        ("no subject", json!({"subject":""}), false, &standard),
        (
            "two Subjects with no unambiguous parsed field",
            json!({"subject":["Invoice 2041","Invoice"]}),
            false,
            &standard,
        ),
        (
            "lowercase subject",
            json!({"subject":"invoice 7"}),
            true,
            &standard,
        ),
        (
            "group isn't a recipient",
            json!({"toRecipients":["undisclosed-recipients:;"]}),
            false,
            &standard,
        ),
        (
            "only Ada allows Ada",
            json!({"sender":ADA}),
            true,
            &ada_only,
        ),
        (
            "only Ada excludes Bo",
            json!({"sender":BO}),
            false,
            &ada_only,
        ),
        (
            "two allowed senders include Ada",
            json!({"sender":ADA}),
            true,
            &standard,
        ),
        (
            "two allowed senders include Bo",
            json!({"sender":BO}),
            true,
            &standard,
        ),
        (
            "Cleo excluded",
            json!({"sender":"cleo@example.org"}),
            false,
            &standard,
        ),
        (
            "plus sender",
            json!({"sender":"ada+x@example.org"}),
            false,
            &ada_only,
        ),
        (
            "longer local part",
            json!({"sender":"nada@example.org"}),
            false,
            &ada_only,
        ),
        (
            "another domain",
            json!({"sender":"ada@example.com"}),
            false,
            &ada_only,
        ),
        (
            "exact sender case insensitive",
            json!({"sender":"ADA@Example.org"}),
            true,
            &ada_only,
        ),
        (
            "Ada only in the label",
            json!({"sender":BO,"addressDisplayNames":[{"emailAddress":BO,"displayName":ADA}]}),
            false,
            &ada_only,
        ),
        (
            "both listed as one sender",
            json!({"sender":"ada@example.org, bo@example.org"}),
            false,
            &standard,
        ),
        (
            "correct sender wrong subject",
            json!({"subject":"Lunch"}),
            false,
            &ada_only,
        ),
        (
            "Ada only as the Sender header",
            json!({"sender":BO,"Sender":ADA}),
            false,
            &ada_only,
        ),
        (
            "Ada only in Reply-To",
            json!({"sender":BO,"replyTo":ADA}),
            false,
            &ada_only,
        ),
    ];
    assert_eq!(cases.len(), 39);
    for (name, changes, want, rule) in cases {
        let message = google::get_message(overlay(&base, &changes), false)
            .unwrap()
            .unwrap();
        assert_eq!(
            history(rule.clone()).fits(&message, START + HOUR, 1_000),
            want,
            "{name}"
        );
    }
}

#[test]
fn unclear_required_facts_do_not_become_defaults() {
    let base = json!({"id":"m1","internalDate":(START + MINUTE).to_string(),"labelIds":["INBOX"],"toRecipients":[ADDRESS]});
    let check = |reply| {
        history(Rule::all_new()).fits(
            &google::get_message(reply, false).unwrap().unwrap(),
            START + HOUR,
            1_000,
        )
    };
    assert!(check(base.clone()));
    for changes in [
        json!({"id":""}),
        json!({"internalDate":START+MINUTE}),
        json!({"internalDate":format!("+{}",START+MINUTE)}),
        json!({"internalDate":"9223372036854775808"}),
        json!({"internalDate":"1e15"}),
        json!({"internalDate":null,"date":"2027-01-15T12:00:00Z"}),
        json!({"labelIds":["INBOX",23]}),
        json!({"labelIds":["INBOX","TRASH"]}),
        json!({"labelIds":["INBOX","SENT"]}),
        json!({"toRecipients":["broken"]}),
        json!({"toRecipients":null}),
    ] {
        assert!(!check(overlay(&base, &changes)), "{changes}");
    }
    // What the rule doesn't ask for can't hide a mail that is surely to this address.
    for changes in [
        json!({"ccRecipients":["broken"]}),
        json!({"toRecipients":["müller@example.org", ADDRESS]}),
        json!({"ccRecipients":null}),
        json!({"sender":"broken"}),
        json!({"subject":3}),
        json!({"subject":"=?x-unknown?B?SW52b2ljZQ==?="}),
    ] {
        assert!(check(overlay(&base, &changes)), "{changes}");
    }
    assert!(google::search_page(json!({})).is_ok());
    assert!(google::search_page(json!({"nextPageToken":"more"})).is_ok());
    assert!(google::search_page(json!({"threads":[]})).is_ok());
    assert!(google::search_page(json!({"notGoogle":"yes"})).is_err());
    assert!(
        google::search_page(json!({"threads":[{"id":"t1","messageCount":"one","messages":[]}]}))
            .is_err()
    );
    assert!(google::get_thread(json!({})).unwrap().is_none());
    // Google may leave the number out. The search then opens the conversation to be sure.
    assert!(google::get_thread(json!({"id":"t1","messages":[]})).is_ok());
    assert!(google::search_page(json!({"threads":[{"id":"t1","messages":[]}]})).is_ok());
    assert!(google::get_message(json!({}), false).unwrap().is_none());
}

#[test]
fn refusing_limits_never_widens_a_rule() {
    let mut addresses: Vec<_> = (0..32).map(|i| format!("p{i}@example.org")).collect();
    let accepted = |rule: Value| serde_json::from_value::<Rule>(rule).is_ok();
    assert!(accepted(
        json!({"from":addresses,"subject_contains":"é".repeat(256)})
    ));
    addresses.push("extra@example.org".into());
    assert!(!accepted(json!({"from":addresses})));
    assert!(!accepted(json!({"subject_contains":"é".repeat(257)})));
    let too_long = format!("{}@example.org", "a".repeat(89));
    assert!(!accepted(json!({"from":[too_long]})));
    assert!(serde_json::from_str::<Rule>(r#"{"all_new":true,"all_new":true}"#).is_err());
}
