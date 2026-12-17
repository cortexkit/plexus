//! Gmail's complete send preview and the Approvals Send-once wire members.

use super::{TransientPreview, OPTION_APPROVE, OPTION_DENY};
use crate::email::Account;
use crate::governance::Denial;
use crate::manifest::TargetKind;
use crate::targets::Target;
use serde_json::{json, Value};

pub(crate) const CAPABILITY: &str = "transient-preview-once/v1";
const HEADERS: [(&str, &str); 3] = [("to", "To"), ("cc", "Cc"), ("bcc", "Bcc")];

pub(crate) fn build(
    args: &Value,
    account: &Account,
    action: &str,
) -> Result<(TransientPreview, Vec<Target>), Denial> {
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
    let limit = super::transient_preview::TEXT_MAX_BYTES;
    if text.len() > limit {
        return Err(Denial::ApprovalPreviewTooLong {
            action: action.into(),
            length: text.len(),
            limit,
        });
    }
    recipients.sort();
    recipients.dedup();
    Ok((
        TransientPreview {
            label: super::transient_preview::LABEL,
            text,
        },
        recipients,
    ))
}

pub(super) fn choices(transient: bool) -> Value {
    let mut send = json!({"id":OPTION_APPROVE,"label":"Send","effect":"grant"});
    if transient {
        send["once"] = json!(true);
    }
    json!([send, {"id":OPTION_DENY,"label":"Don't send","effect":"decline"}])
}

pub(crate) fn apply(body: &mut Value, args: &Value, preview: &TransientPreview, transient: bool) {
    body["options"] = choices(transient);
    body["default"] = json!(OPTION_DENY);
    let mut preview = preview.to_wire();
    if transient {
        preview["complete"] = json!(true);
        body.as_object_mut()
            .expect("card body object")
            .remove("preview");
        body["transient_preview"] = preview;
    } else {
        body["preview"] = preview;
    }
    if args.get("includeSignature") == Some(&Value::Bool(false)) {
        body["facts"]
            .as_array_mut()
            .expect("card facts array")
            .push(json!({"label":"Signature", "value":"None added"}));
    }
}
