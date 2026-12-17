use super::ManifestError;
use serde_json::{Map, Value};
use std::collections::BTreeSet;

/// A refusal at a JSON pointer relative to the tool object.
#[derive(Debug, PartialEq, Eq)]
pub struct ServerToolOverrideError {
    pub field: String,
    pub reason: &'static str,
}

fn error(field: impl Into<String>, reason: &'static str) -> ServerToolOverrideError {
    ServerToolOverrideError {
        field: field.into(),
        reason,
    }
}

/// Check the argument guards, email policy, and hold code on a package tool.
pub fn validate_server_tool_overrides(
    tool: &Map<String, Value>,
) -> Result<(), ServerToolOverrideError> {
    validate_overrides(tool, |_, _| false)
}

pub(super) fn validate_manifest_actions(value: &Value) -> Result<(), ManifestError> {
    // Validate the source object so an explicit false or null is still visible
    // when a held tool names a member it may not carry.
    if !value.is_object() {
        return Err(ManifestError::InvalidField(
            "a server-listed manifest must be an object".into(),
        ));
    }
    for action in value["actions_baseline"].as_array().into_iter().flatten() {
        let tool = action.as_object().ok_or_else(|| {
            ManifestError::InvalidField("actions_baseline entries must be objects".into())
        })?;
        validate_overrides(tool, |name, value| match name {
            "name" | "use_server_risk" => true,
            // These defaults appear when an AppManifest is serialized again.
            "facade_only" => value.as_bool() == Some(false),
            "reconciliation" | "idempotency" => value.is_null(),
            _ => false,
        })
        .map_err(|error| {
            ManifestError::InvalidField(format!(
                "actions_baseline.{}{}: {}",
                tool["name"].as_str().unwrap_or_default(),
                error.field.replace('/', "."),
                error.reason
            ))
        })?;
    }
    Ok(())
}

fn validate_overrides(
    tool: &Map<String, Value>,
    is_manifest_metadata: impl Fn(&str, &Value) -> bool,
) -> Result<(), ServerToolOverrideError> {
    let allowed = tool.get("args_allowed").map(allowed_names).transpose()?;
    let fixed = tool.get("args_fixed").map(fixed_values).transpose()?;
    let email_send = tool.contains_key("email_send");
    if let Some(value) = tool.get("email_send") {
        match value.as_bool() {
            Some(true) => {}
            Some(false) => return Err(error("/email_send", "value_unknown")),
            None => return Err(error("/email_send", "wrong_type")),
        }
    }
    let unavailable = tool.contains_key("unavailable");
    if let Some(value) = tool.get("unavailable") {
        let code = value
            .as_str()
            .ok_or_else(|| error("/unavailable", "wrong_type"))?;
        if !(1..=64).contains(&code.len()) {
            return Err(error("/unavailable", "length_out_of_range"));
        }
        if !code
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
        {
            return Err(error("/unavailable", "pattern_mismatch"));
        }
    }

    // Report invalid individual members before comparing fields.
    if let (Some(allowed), Some(fixed)) = (allowed, fixed) {
        if let Some(key) = fixed.keys().find(|key| !allowed.contains(key.as_str())) {
            return Err(error(format!("/args_fixed/{key}"), "value_unknown"));
        }
    }
    if email_send
        && (tool.get("ask_first").and_then(Value::as_bool) == Some(false)
            || tool.get("risk").and_then(Value::as_str) == Some("read")
            || tool.contains_key("targets"))
    {
        return Err(error("/email_send", "value_unknown"));
    }
    if unavailable
        && tool.iter().any(|(name, value)| {
            !matches!(name.as_str(), "unavailable" | "risk" | "words")
                && !is_manifest_metadata(name, value)
        })
    {
        return Err(error("", "member_unknown"));
    }
    Ok(())
}

fn name_pattern(name: &str) -> bool {
    name.bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
}

fn allowed_names(value: &Value) -> Result<BTreeSet<&str>, ServerToolOverrideError> {
    let names = value
        .as_array()
        .ok_or_else(|| error("/args_allowed", "wrong_type"))?;
    if !(1..=64).contains(&names.len()) {
        return Err(error("/args_allowed", "count_out_of_range"));
    }
    let mut seen = BTreeSet::new();
    let mut duplicate = None;
    for (index, value) in names.iter().enumerate() {
        let invalid = |reason| error(format!("/args_allowed/{index}"), reason);
        let name = value.as_str().ok_or_else(|| invalid("wrong_type"))?;
        if !(1..=64).contains(&name.len()) {
            return Err(invalid("length_out_of_range"));
        }
        if !name_pattern(name) {
            return Err(invalid("pattern_mismatch"));
        }
        if !seen.insert(name) && duplicate.is_none() {
            duplicate = Some(index);
        }
    }
    if let Some(index) = duplicate {
        return Err(error(format!("/args_allowed/{index}"), "not_unique"));
    }
    Ok(seen)
}

fn fixed_values(value: &Value) -> Result<&Map<String, Value>, ServerToolOverrideError> {
    let fixed = value
        .as_object()
        .ok_or_else(|| error("/args_fixed", "wrong_type"))?;
    if !(1..=16).contains(&fixed.len()) {
        return Err(error("/args_fixed", "count_out_of_range"));
    }
    for (key, value) in fixed {
        if !(1..=64).contains(&key.len()) || !name_pattern(key) {
            return Err(error("/args_fixed", "pattern_mismatch"));
        }
        let invalid = |reason| error(format!("/args_fixed/{key}"), reason);
        if !within_depth(value, 8) {
            return Err(invalid("length_out_of_range"));
        }
        let bytes = crate::jcs::canonicalize(value).map_err(|_| invalid("value_unknown"))?;
        if bytes.len() > 1024 {
            return Err(invalid("length_out_of_range"));
        }
    }
    Ok(fixed)
}

fn within_depth(value: &Value, remaining: usize) -> bool {
    match value {
        Value::Array(values) => {
            remaining > 0
                && values
                    .iter()
                    .all(|value| within_depth(value, remaining - 1))
        }
        Value::Object(values) => {
            remaining > 0
                && values
                    .values()
                    .all(|value| within_depth(value, remaining - 1))
        }
        _ => true,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::manifest::{ingest_value, tests::rest_manifest_value};
    use serde_json::json;

    fn manifest(actions: Value) -> Value {
        let mut value = rest_manifest_value();
        value["tools"] = json!("from_server");
        value["transport"] = json!({"kind":"mcp_remote", "url":"https://example.test/mcp"});
        value["actions_baseline"] = actions;
        value
    }

    #[test]
    fn server_listed_overrides_validate_at_manifest_ingest() {
        for (mut action, message) in [
            (
                json!({"args_allowed": []}),
                "args_allowed: count_out_of_range",
            ),
            (
                json!({"args_allowed": ["To", "To"]}),
                "args_allowed.1: not_unique",
            ),
            (
                json!({"args_fixed": {"To/cc": []}}),
                "args_fixed: pattern_mismatch",
            ),
            (
                json!({"args_allowed": ["to"], "args_fixed": {"cc": []}}),
                "args_fixed.cc: value_unknown",
            ),
            (
                json!({"args_allowed": ["to"], "args_fixed": {"cc": []}, "email_send": false}),
                "email_send: value_unknown",
            ),
            (
                json!({"email_send": true, "targets": []}),
                "email_send: value_unknown",
            ),
            (
                json!({"email_send": true, "ask_first": false}),
                "email_send: value_unknown",
            ),
            (
                json!({"email_send": true, "risk": "read"}),
                "email_send: value_unknown",
            ),
            (
                json!({"unavailable": "Held"}),
                "unavailable: pattern_mismatch",
            ),
            (
                json!({"unavailable": "held", "email_send": true}),
                "send: member_unknown",
            ),
            (
                json!({"unavailable": "held", "returns_credentials": false}),
                "send: member_unknown",
            ),
        ] {
            action["name"] = json!("send");
            if action.get("risk").is_none() {
                action["risk"] = json!("write");
            }
            let error = ingest_value(manifest(json!([action]))).unwrap_err();
            assert!(error.to_string().contains(message), "{error}");
        }

        let accepted = ingest_value(manifest(json!([
            {"name":"send", "risk":"write", "email_send":true, "ask_first":true,
             "args_allowed":["includeSignature"], "args_fixed":{"includeSignature":false}},
            {"name":"reply", "risk":"write", "use_server_risk":true, "unavailable":"held",
             "words":{"to":"reply to", "does":"replies to email"}}
        ])))
        .unwrap();
        let serialized = serde_json::to_value(&accepted.manifest).unwrap();
        assert_eq!(
            ingest_value(serialized).unwrap().manifest,
            accepted.manifest
        );
    }

    #[test]
    fn fixed_values_measure_canonical_utf8_and_container_depth() {
        // JCS writes 1e-6 as 0.000001. Including brackets, comma and quotes,
        // the array occupies 1,024 bytes with 505 two-byte characters and an x.
        let tool = |count, depth| {
            let nested = (0..depth).fold(Value::Null, |value, level| {
                if level % 2 == 0 {
                    json!([value])
                } else {
                    json!({"nested": value})
                }
            });
            json!({"args_fixed": {"text":[1e-6, "£".repeat(count) + "x"], "nest":nested}})
        };
        for (count, depth, field) in [
            (505, 8, None),
            (506, 8, Some("/args_fixed/text")),
            (505, 9, Some("/args_fixed/nest")),
        ] {
            let tool = tool(count, depth);
            let result = validate_server_tool_overrides(tool.as_object().unwrap());
            match field {
                Some(field) => assert_eq!(result, Err(error(field, "length_out_of_range"))),
                None => assert_eq!(result, Ok(())),
            }
        }
    }
}
