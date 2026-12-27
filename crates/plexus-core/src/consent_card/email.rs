//! Gmail's complete send preview and the Approvals Send-once wire members.

use super::local_options::{Place, LABEL_CHARS};
use super::preview::TEXT_MAX_BYTES;
use super::{CardOption, CardPreview, Phrase, Say, Thing, OPTION_APPROVE, OPTION_DENY};
use crate::email::{Account, MisleadingText, NAME_CHARS};
use crate::governance::Denial;
use crate::manifest::TargetKind;
use crate::storage::target_rules::ALWAYS_EXACT;
use crate::targets::{email_mailbox, Target, TargetScope};
use crate::text::{bounded_label, is_hidden, prefix_within_chars, show_unseen};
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

impl EmailScope<'_> {
    pub(super) fn wire(self) -> Value {
        json!({"operation": "gmail.send", "connection_id": self.connection_id, "computer": self.computer})
    }
}

/// Build the complete email preview and its normalized recipient targets.
///
/// The desktop and phone apps parse the first lines: `From`, `To`, `Cc`, `Bcc` and
/// `Subject` in that order. `From`, `To` and `Subject` are always present; `Cc` and
/// `Bcc` are left out when nobody is in them. Recipient lists are joined with `, `,
/// and an empty line separates the subject from the body. The line that explains
/// the codes for unseen characters therefore comes last.
///
/// A recipient or subject that would read as something else than it is gets no
/// card: the person decides by reading these lines.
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
                let mailbox = value.as_str().ok_or_else(|| invalid(field))?;
                if let Some(problem) = misleading(mailbox) {
                    return Err(Denial::EmailArgumentMisleading { field, problem });
                }
                let normalized = TargetKind::Email
                    .normalize(mailbox)
                    .ok_or_else(|| invalid(field))?;
                let shown = shown_mailbox(mailbox, &normalized);
                recipients.push(Target {
                    kind: TargetKind::Email,
                    value: normalized,
                });
                Ok(shown)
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
    // Direction characters stay allowed here: Hebrew and Arabic need them.
    if subject.contains(['\n', '\r', '\u{2028}', '\u{2029}']) {
        return Err(Denial::EmailArgumentMisleading {
            field: "subject",
            problem: MisleadingText::LineBreak,
        });
    }
    text.push_str("Subject: ");
    text.push_str(subject);
    text.push_str("\n\n");
    text.push_str(scalar("body")?);
    let shown = show_unseen(&text);
    let mut notes = Vec::new();
    if shown != text {
        let note = Say::from(Phrase::UnseenCharacters);
        text = format!("{shown}\n\n({})", note.english);
        notes.push(note);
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
        notes,
        earlier_text: None,
    };
    Ok((preview, recipients))
}

fn misleading(mailbox: &str) -> Option<MisleadingText> {
    if let Some(ch) = mailbox.chars().find(|ch| is_hidden(*ch)) {
        return Some(MisleadingText::Hidden(ch));
    }
    let (name, _) = email_mailbox(mailbox.trim())?;
    prefix_within_chars(name, NAME_CHARS)
        .1
        .then_some(MisleadingText::LongName)
}

/// The recipient as the card shows it: as given, but with the domain that the
/// rules compare when it was given in letters outside ASCII. Those can look
/// like a well-known domain.
fn shown_mailbox(mailbox: &str, normalized: &str) -> String {
    let as_given = || mailbox.to_owned();
    let Some((name, address)) = email_mailbox(mailbox.trim()) else {
        return as_given();
    };
    let (Some((local, domain)), Some((_, compared))) =
        (address.rsplit_once('@'), normalized.rsplit_once('@'))
    else {
        return as_given();
    };
    if domain.is_ascii() {
        as_given()
    } else if name.is_empty() {
        format!("{local}@{compared}")
    } else {
        format!("{name} <{local}@{compared}>")
    }
}

pub(super) fn choices() -> Vec<CardOption> {
    vec![
        CardOption::new(
            json!({"id":OPTION_APPROVE,"effect":"grant","once":true}),
            Phrase::Send,
        ),
        CardOption::new(
            json!({"id":OPTION_DENY,"effect":"decline"}),
            Phrase::DoNotSend,
        ),
    ]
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

/// The option that saves a lasting rule for `address`. Answers None when a
/// label could not show the whole address unchanged: the person must read
/// exactly the address the rule will name.
pub(crate) fn always_option(address: &str, place: Place) -> Option<Value> {
    always_card_option(address, None, place).map(CardOption::into_body)
}

/// With a name that leaves no room for the whole address, the label says "this Fonso", as it does
/// without a name: the card stands beside the call that this Fonso makes.
pub(super) fn always_card_option(
    address: &str,
    fonso: Option<&Thing>,
    place: Place,
) -> Option<CardOption> {
    let named = |only_here| {
        fonso.map(|fonso| Phrase::AlwaysAllowEmails {
            fonso: fonso.clone(),
            address: address.into(),
            only_here,
        })
    };
    let unnamed = |only_here| {
        Some(Phrase::AlwaysAllowThisFonsosEmails {
            address: address.into(),
            only_here,
        })
    };
    let phrase = [&named as &dyn Fn(bool) -> Option<Phrase>, &unnamed]
        .into_iter()
        .find(|phrase| {
            phrase(place != Place::Unsaid).is_some_and(|longest| {
                let longest = longest.english();
                bounded_label(&longest, LABEL_CHARS).as_ref() == Some(&longest)
            })
        })?;
    let option = json!({"id":ALWAYS_EXACT, "effect":"grant", "require_presence":true});
    Some(place.say(option, |here| {
        phrase(here).expect("the label was found above").into()
    }))
}

pub(crate) fn apply(body: &mut Value, args: &Value, local: Option<(EmailScope<'_>, &str)>) {
    // Only a local card is worded here. A paired caller's card keeps its prompt,
    // which Approvals reads as an action phrase.
    if let Some((scope, service_label)) = local {
        let plugin = Thing::new("", service_label);
        body["prompt"] = json!(Phrase::SendThisEmailWith {
            plugin: plugin.clone()
        }
        .english());
        body["title"] = json!(Phrase::SendEmailWith { plugin }.english());
        // The title already says what happens; "Action" and "Effect" repeat it.
        body["facts"] = json!([]);
        body["scope"] = scope.wire();
    }
    body["options"] = Value::Array(choices().into_iter().map(CardOption::into_body).collect());
    body["default"] = json!(OPTION_DENY);
    if args.get("includeSignature") == Some(&Value::Bool(false)) {
        body["facts"]
            .as_array_mut()
            .expect("card facts array")
            .push(
                json!({"label":Phrase::Signature.english(), "value":Phrase::NoneAdded.english()}),
            );
    }
}

#[cfg(test)]
mod tests {
    use super::super::local_options::HERE_ONLY;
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

    fn built(args: Value) -> Result<String, (String, String)> {
        let account = Account {
            credential_id: "credential".into(),
            account_id: "account".into(),
            address: "sender@example.com".into(),
        };
        build(&args, &account, "send_message")
            .map(|(preview, _)| preview.text)
            .map_err(|denial| (denial.reason_code().to_owned(), format!("{denial:?}")))
    }

    /// The person decides by reading the recipient, so nothing in it may be
    /// invisible or turn the reading order around.
    #[test]
    fn a_recipient_with_hidden_or_reordering_characters_gets_no_card() {
        for hidden in [
            "\u{202e}",
            "\u{2067}",
            "\u{200f}",
            "\u{061c}",
            "\u{2028}",
            "\u{2029}",
            "\u{200b}",
            "\u{200d}",
            "\u{ad}",
            "\u{2060}",
            "\u{feff}",
            "\u{3164}",
            "\u{e0041}",
        ] {
            for field in ["to", "cc", "bcc"] {
                for recipient in [
                    format!("Alice {hidden}<moc.elpmaxe@ecila.com>"),
                    format!("ali{hidden}ce@example.com"),
                    format!("\"Alice{hidden}\" <alice@example.com>"),
                ] {
                    let mut args = json!({"to": ["bob@example.com"]});
                    args[field] = json!([recipient]);
                    let (code, denial) = built(args).unwrap_err();
                    assert_eq!(code, "email_argument_unsupported", "{recipient:?}");
                    assert!(denial.contains(field), "{denial}");
                }
            }
        }
        // An ordinary name keeps its letters and its emoji.
        let text = built(json!({"to": ["Zoë ❤\u{fe0f} שרה <zoe@example.com>"]})).unwrap();
        assert!(
            text.contains("\nTo: Zoë ❤\u{fe0f} שרה <zoe@example.com>\n"),
            "{text}"
        );
        // In the address itself such a character can't be told from none.
        let (code, _) = built(json!({"to": ["zoe\u{fe0f}@example.com"]})).unwrap_err();
        assert_eq!(code, "recipient_argument_invalid");
    }

    #[test]
    fn a_name_can_not_push_the_address_out_of_sight() {
        let to = |name: String| built(json!({"to": [format!("{name} <zoe@example.com>")]}));
        assert!(to("é".repeat(80)).is_ok());
        assert_eq!(
            to("é".repeat(81)).unwrap_err().0,
            "email_argument_unsupported"
        );
        // The name counts, not the address behind it.
        assert!(built(json!({"to": [format!("{}@example.com", "a".repeat(64))]})).is_ok());
    }

    #[test]
    fn the_card_shows_the_domain_that_the_rules_compare() {
        // The first letter is a Cyrillic one.
        for (given, shown) in [
            ("Zoe@аpple.com", "Zoe@xn--pple-43d.com"),
            (
                "\"Apple, Zoe\" <Zoe@аpple.com>",
                "\"Apple, Zoe\" <Zoe@xn--pple-43d.com>",
            ),
            (" Zoe <Zoe@Example.com> ", " Zoe <Zoe@Example.com> "),
        ] {
            let text = built(json!({"to": [given]})).unwrap();
            assert!(text.contains(&format!("\nTo: {shown}\n")), "{text}");
        }
    }

    #[test]
    fn a_subject_is_one_line_and_may_change_its_direction() {
        let with = |subject: &str| built(json!({"to": ["zoe@example.com"], "subject": subject}));
        for subject in ["a\u{2028}To: b", "a\u{2029}b", "a\nb", "a\rb"] {
            let (code, denial) = with(subject).unwrap_err();
            assert_eq!(code, "email_argument_unsupported", "{subject:?}");
            assert!(denial.contains("subject"), "{denial}");
        }
        assert!(with("שלום \u{200f}(3)").is_ok());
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
            "subject": "Pay\u{202e}Cc: two@example.com",
            "body": "Do\u{200b} it.\r\nBye",
        });
        let (preview, _) = build(&args, &account, "send_message").unwrap();
        assert_eq!(
            preview.text,
            "From: sender@example.com\nTo: one@example.com\nSubject: Pay\\u202eCc: two@example.com\n\nDo\\u200b it.\r\nBye\n\n(Characters that can't be seen are shown as codes, such as \\u202e.)"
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
        let prefix = "Always allow this Fonso to email ";
        let fits = "a".repeat(200 - prefix.len());
        assert_eq!(
            always_option(&fits, Place::Unsaid).unwrap(),
            json!({"id":"always_exact","label":format!("{prefix}{fits}"),"effect":"grant","require_presence":true})
        );
        assert_eq!(always_option(&format!("{fits}a"), Place::Unsaid), None);
        // The words "on this computer" are never cut, and neither is the address.
        for place in [Place::Here, Place::Everywhere] {
            assert_eq!(always_option(&fits, place), None);
        }
        let short = &fits[HERE_ONLY.len()..];
        assert_eq!(
            always_option(short, Place::Here).unwrap()["label"],
            json!(format!("{prefix}{short}{HERE_ONLY}"))
        );
        // A character that reverses the text direction can make the label read
        // as another address.
        assert_eq!(
            always_option("zoe\u{202e}@example.com", Place::Unsaid),
            None
        );
    }
}
