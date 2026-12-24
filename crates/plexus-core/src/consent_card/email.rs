//! Gmail's complete send preview and the Approvals Send-once wire members.

use super::preview::{TEXT_MAX_BYTES, UNSEEN_NOTICE};
use super::{CardPreview, OPTION_APPROVE, OPTION_DENY};
use crate::email::Account;
use crate::governance::Denial;
use crate::manifest::TargetKind;
use crate::storage::target_rules::ALWAYS_EXACT;
use crate::targets::{Target, TargetScope};
use crate::text::{bounded_label, show_unseen};
use serde_json::{json, Value};

pub(crate) const CAPABILITY: &str = "transient-preview-once/v1";
/// Approvals advertises this when a single option of a card can require the
/// person's check, so that "Send" on the same card stays one press.
pub(crate) const OPTION_PRESENCE_CAPABILITY: &str = "option-presence/v1";
pub(crate) const LABEL: &str = "Email";
const HEADERS: [(&str, &str); 3] = [("to", "To"), ("cc", "Cc"), ("bcc", "Bcc")];

/// The opaque routing facts Approvals stores for a local Gmail send card.
#[derive(Debug, Clone, Copy)]
pub(crate) struct EmailScope<'a> {
    pub(crate) connection_id: &'a str,
    pub(crate) computer: &'a str,
}

/// Build the complete email preview and its normalized recipient targets.
///
/// The desktop and phone apps parse the first lines: `From`, `To`, `Cc`, `Bcc` and
/// `Subject` in that order. `From`, `To` and `Subject` are always present; `Cc` and
/// `Bcc` are left out when nobody is in them. Recipient lists are joined with `, `,
/// and an empty line separates the subject from the body. The line that explains
/// the codes for unseen characters therefore comes last.
pub(crate) fn build(
    args: &Value,
    account: &Account,
    action: &str,
) -> Result<(CardPreview, Vec<Target>), Denial> {
    let invalid = |field| Denial::RecipientArgumentInvalid {
        pointer: format!("/{field}"),
    };
    let mut recipients = Vec::new();
    let mut text = format!("From: {}\n", account.address);
    for (field, label) in HEADERS {
        let values = match args.get(field) {
            None if field != "to" => &[][..],
            Some(Value::Array(values)) if field != "to" || !values.is_empty() => values.as_slice(),
            _ => return Err(invalid(field)),
        };
        let addresses = values
            .iter()
            .map(|value| {
                let address = value.as_str().ok_or_else(|| invalid(field))?;
                let normalized = TargetKind::Email
                    .normalize(address)
                    .ok_or_else(|| invalid(field))?;
                recipients.push(Target {
                    kind: TargetKind::Email,
                    value: normalized,
                });
                Ok(address)
            })
            .collect::<Result<Vec<_>, Denial>>()?;
        if addresses.is_empty() {
            continue;
        }
        use std::fmt::Write;
        writeln!(text, "{label}: {}", addresses.join(", "))
            .expect("writing to String is infallible");
    }
    let scalar = |field: &str| match args.get(field) {
        None => Ok(""),
        Some(Value::String(text)) => Ok(text.as_str()),
        _ => Err(Denial::EmailArgumentUnsupported {
            field: field.into(),
        }),
    };
    let subject = scalar("subject")?;
    if subject.contains(['\n', '\r']) {
        return Err(Denial::EmailArgumentUnsupported {
            field: "subject".into(),
        });
    }
    text.push_str("Subject: ");
    text.push_str(subject);
    text.push_str("\n\n");
    text.push_str(scalar("body")?);
    let shown = show_unseen(&text);
    if shown != text {
        text = format!("{shown}\n\n({UNSEEN_NOTICE})");
    }
    let limit = TEXT_MAX_BYTES;
    if text.len() > limit {
        return Err(Denial::ApprovalPreviewTooLong {
            action: action.into(),
            length: text.len(),
            limit,
        });
    }
    recipients.sort();
    recipients.dedup();
    let preview = CardPreview {
        label: LABEL.into(),
        text,
        cut: false,
        withheld: false,
    };
    Ok((preview, recipients))
}

pub(super) fn choices(transient: bool) -> Value {
    let mut send = json!({"id":OPTION_APPROVE,"label":"Send","effect":"grant"});
    if transient {
        send["once"] = json!(true);
    }
    json!([send, {"id":OPTION_DENY,"label":"Don't send","effect":"decline"}])
}

/// The normalized address of a message that goes to exactly one recipient: one
/// entry in `to` and none in `cc` or `bcc`.
pub(crate) fn sole_recipient(args: &Value) -> Option<String> {
    let copied = ["cc", "bcc"].iter().any(|field| {
        args.get(field)
            .is_some_and(|value| value.as_array().is_none_or(|list| !list.is_empty()))
    });
    let [Value::String(address)] = args.get("to")?.as_array()?.as_slice() else {
        return None;
    };
    if copied {
        return None;
    }
    TargetKind::Email.normalize_rule_value(TargetScope::Exact, address)
}

/// The option that saves a lasting rule for `address`. Answers None when the
/// label could not show the whole address unchanged: the person must read
/// exactly the address the rule will name.
pub(crate) fn always_option(address: &str) -> Option<Value> {
    let label = format!("Always allow emails to {address}");
    (bounded_label(&label, super::local_options::LABEL_CHARS).as_ref() == Some(&label)).then(
        || json!({"id":ALWAYS_EXACT, "label":label, "effect":"grant", "require_presence":true}),
    )
}

pub(crate) fn apply(
    body: &mut Value,
    args: &Value,
    transient: bool,
    local: Option<(EmailScope<'_>, &str)>,
) {
    // Only a local card is worded here. A paired caller's card keeps its prompt,
    // which Approvals reads as an action phrase.
    if let Some((scope, service_label)) = local {
        body["prompt"] = json!(format!("Send this email with {service_label}?"));
        body["title"] = json!(format!("Send email with {service_label}"));
        // The title already says what happens; "Action" and "Effect" repeat it.
        body["facts"] = json!([]);
        body["scope"] = json!({
            "operation": "gmail.send",
            "connection_id": scope.connection_id,
            "computer": scope.computer,
        });
    }
    body["options"] = choices(transient);
    body["default"] = json!(OPTION_DENY);
    if args.get("includeSignature") == Some(&Value::Bool(false)) {
        body["facts"]
            .as_array_mut()
            .expect("card facts array")
            .push(json!({"label":"Signature", "value":"None added"}));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn preview_header_layout_is_stable_for_app_readers() {
        let account = Account {
            credential_id: "credential".into(),
            account_id: "account".into(),
            address: "sender@example.com".into(),
        };
        let args = json!({
            "to": ["one@example.com", "two@example.com"],
            "bcc": ["three@example.com", "four@example.com"],
            "subject": "Status",
            "body": "First line.\nSecond line."
        });
        let (preview, _) = build(&args, &account, "send_message").unwrap();
        assert_eq!(preview.label, "Email");
        assert_eq!(
            preview.text,
            "From: sender@example.com\nTo: one@example.com, two@example.com\nBcc: three@example.com, four@example.com\nSubject: Status\n\nFirst line.\nSecond line."
        );
        let args = json!({"to":["one@example.com"],"cc":["two@example.com"],"bcc":[]});
        let (preview, _) = build(&args, &account, "send_message").unwrap();
        assert_eq!(
            preview.text,
            "From: sender@example.com\nTo: one@example.com\nCc: two@example.com\nSubject: \n\n"
        );
    }

    #[test]
    fn unseen_characters_in_a_mail_are_shown_without_moving_its_header() {
        let account = Account {
            credential_id: "credential".into(),
            account_id: "account".into(),
            address: "sender@example.com".into(),
        };
        let args = json!({
            "to": ["one@example.com"],
            "subject": "Pay\u{2028}Cc: two@example.com",
            "body": "Do\u{200b} it.\r\nBye",
        });
        let (preview, _) = build(&args, &account, "send_message").unwrap();
        assert_eq!(
            preview.text,
            "From: sender@example.com\nTo: one@example.com\nSubject: Pay\\u2028Cc: two@example.com\n\nDo\\u200b it.\r\nBye\n\n(Characters that can't be seen are shown as codes, such as \\u202e.)"
        );
    }

    #[test]
    fn a_sole_recipient_is_one_address_in_to_and_no_copies() {
        for (args, expected) in [
            (
                json!({"to":["Zoe <Zoe@Example.com>"]}),
                Some("zoe@example.com"),
            ),
            (
                json!({"to":["zoe@example.com"],"cc":[],"bcc":[]}),
                Some("zoe@example.com"),
            ),
            (json!({"to":[]}), None),
            (json!({"to":["zoe@example.com","sam@example.com"]}), None),
            (json!({"to":["zoe@example.com","zoe@example.com"]}), None),
            (
                json!({"to":["zoe@example.com"],"cc":["zoe@example.com"]}),
                None,
            ),
            (
                json!({"to":["zoe@example.com"],"bcc":["sam@example.com"]}),
                None,
            ),
        ] {
            assert_eq!(sole_recipient(&args).as_deref(), expected, "{args}");
        }
    }

    #[test]
    fn the_always_option_shows_the_whole_address_or_is_left_out() {
        let prefix = "Always allow emails to ";
        let fits = "a".repeat(200 - prefix.len());
        assert_eq!(
            always_option(&fits).unwrap(),
            json!({"id":"always_exact","label":format!("{prefix}{fits}"),"effect":"grant","require_presence":true})
        );
        assert_eq!(always_option(&format!("{fits}a")), None);
        // A character that reverses the text direction can make the label read
        // as another address.
        assert_eq!(always_option("zoe\u{202e}@example.com"), None);
    }
}
