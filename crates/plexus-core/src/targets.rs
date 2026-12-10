//! Reviewed target pointers and argument collection.

use crate::manifest::{TargetDeclaration, TargetKind};
use serde_json::Value;

mod kinds;
pub use kinds::TargetScope;

/// A kind and its normalized invocation value.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Target {
    pub kind: TargetKind,
    pub value: String,
}

struct TargetPointer {
    path: Vec<String>,
    projection: Option<String>,
}

impl TargetPointer {
    fn parse(pointer: &str) -> Option<Self> {
        let mut path = pointer
            .strip_prefix('/')?
            .split('/')
            .map(decode_token)
            .collect::<Option<Vec<_>>>()?;
        let projection = if let [.., wildcard, field] = path.as_slice() {
            (wildcard == "*" && field != "*").then(|| field.clone())
        } else {
            None
        };
        if projection.is_some() {
            path.truncate(path.len() - 2);
        }
        if path.iter().any(|token| token == "*") {
            return None;
        }
        Some(Self { path, projection })
    }
}

fn decode_token(token: &str) -> Option<String> {
    // Numeric pointer segments can select just one element, leaving other
    // destinations unchecked. Arrays of objects require a whole-array projection.
    if !token.is_empty() && token.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    let mut decoded = String::new();
    let mut chars = token.chars();
    while let Some(ch) = chars.next() {
        decoded.push(if ch == '~' {
            match chars.next()? {
                '0' => '~',
                '1' => '/',
                _ => return None,
            }
        } else {
            ch
        });
    }
    Some(decoded)
}

/// A pointer must lead through reviewed object properties to a string or an
/// array of strings. A final `/*/field` checks that field on every array item.
pub fn target_pointer_valid(schema: &Value, pointer: &str) -> bool {
    fn property<'a>(node: &'a Value, field: &str) -> Option<&'a Value> {
        if node.get("type")?.as_str()? != "object" {
            return None;
        }
        node.get("properties")?.get(field)
    }

    let Some(pointer) = TargetPointer::parse(pointer) else {
        return false;
    };
    let mut node = schema;
    for field in &pointer.path {
        let Some(child) = property(node, field) else {
            return false;
        };
        node = child;
    }
    if let Some(field) = &pointer.projection {
        if node.get("type").and_then(Value::as_str) != Some("array") {
            return false;
        }
        let Some(child) = node.get("items").and_then(|item| property(item, field)) else {
            return false;
        };
        node = child;
    }
    match node.get("type").and_then(Value::as_str) {
        Some("string") => true,
        Some("array") => node.pointer("/items/type").and_then(Value::as_str) == Some("string"),
        _ => false,
    }
}

/// Resolve every declaration, refusing missing, non-string or unparseable values.
pub(crate) fn collect_targets(
    declarations: &[TargetDeclaration],
    args: &Value,
) -> Result<Vec<Target>, String> {
    let mut targets = Vec::new();
    for declaration in declarations {
        let invalid = || declaration.pointer.clone();
        let pointer = TargetPointer::parse(&declaration.pointer).ok_or_else(invalid)?;
        let node = pointer
            .path
            .iter()
            .try_fold(args, |node, field| node.get(field.as_str()))
            .ok_or_else(invalid)?;
        if let Some(field) = pointer.projection {
            for item in node.as_array().ok_or_else(invalid)? {
                let value = item.get(field.as_str()).ok_or_else(invalid)?;
                append_values(&mut targets, declaration.kind, value).ok_or_else(invalid)?;
            }
        } else {
            append_values(&mut targets, declaration.kind, node).ok_or_else(invalid)?;
        }
    }
    // Empty optional arrays are valid alongside actual targets, but an entirely
    // empty declaration must not admit a provider's default destination.
    if targets.is_empty() {
        return Err(declarations
            .first()
            .map(|target| target.pointer.clone())
            .unwrap_or_default());
    }
    targets.sort();
    targets.dedup();
    Ok(targets)
}

fn append_values(targets: &mut Vec<Target>, kind: TargetKind, node: &Value) -> Option<()> {
    let mut push = |value: &Value| {
        let value = kind.normalize(value.as_str()?)?;
        targets.push(Target { kind, value });
        Some(())
    };
    if let Some(values) = node.as_array() {
        values.iter().try_for_each(push)
    } else {
        push(node)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn email(pointer: &str) -> TargetDeclaration {
        TargetDeclaration {
            pointer: pointer.into(),
            kind: TargetKind::Email,
        }
    }

    fn email_values(
        declarations: &[TargetDeclaration],
        args: &Value,
    ) -> Result<Vec<String>, String> {
        collect_targets(declarations, args).map(|targets| {
            targets
                .into_iter()
                .map(|target| {
                    assert_eq!(target.kind, TargetKind::Email);
                    target.value
                })
                .collect()
        })
    }

    #[test]
    fn target_declaration_projects_every_attendee_and_refuses_bad_elements() {
        let schema = json!({"type":"object","properties":{"attendees":{"type":"array","items":{
            "type":"object","properties":{"email":{"type":"string"}}
        }}}});
        let pointer = "/attendees/*/email";
        let declarations = [email(pointer)];
        assert_eq!(
            email_values(
                &declarations,
                &json!({"attendees":[{"email":"A@B.COM"},{"email":"c@d.com"}]})
            ),
            Ok(vec!["a@b.com".into(), "c@d.com".into()])
        );
        assert!(target_pointer_valid(&schema, pointer));
        for bad in [
            "/attendees/0/email",
            "/attendees/*",
            "/attendees/*/missing",
            "/attendees/*/email/*",
        ] {
            assert!(!target_pointer_valid(&schema, bad), "{bad}");
        }
        for bad in [json!({}), json!({"email":42}), json!({"email":"  "})] {
            assert_eq!(
                email_values(
                    &declarations,
                    &json!({"attendees":[{"email":"a@b.com"},bad]})
                ),
                Err(pointer.into())
            );
        }
    }

    #[test]
    fn empty_arrays_are_allowed_only_when_other_declarations_collect_targets() {
        let declarations = [email("/to"), email("/cc"), email("/bcc")];
        assert_eq!(
            email_values(&declarations, &json!({"to":["a@b.com"],"cc":[],"bcc":[]})),
            Ok(vec!["a@b.com".into()])
        );
        assert_eq!(
            email_values(&declarations, &json!({"to":[],"cc":[],"bcc":[]})),
            Err("/to".into())
        );
        for args in [
            json!({"to":"a@b.com","cc":[]}),
            json!({"to":"a@b.com","cc":[],"bcc":[42]}),
            json!({"to":"a@b.com","cc":[],"bcc":["  "]}),
        ] {
            assert_eq!(email_values(&declarations, &args), Err("/bcc".into()));
        }
    }

    #[test]
    fn collection_deduplicates_both_kinds_after_normalizing() {
        let declarations = [
            email("/to"),
            TargetDeclaration {
                pointer: "/urls".into(),
                kind: TargetKind::WebHost,
            },
        ];
        let args = json!({
            "to": ["Name <A@BÜCHER.DE>", "a@xn--bcher-kva.de"],
            "urls": ["https://BÜCHER.DE/", "https://xn--bcher-kva.de:8443/path"],
        });
        assert_eq!(
            collect_targets(&declarations, &args).unwrap(),
            vec![
                Target {
                    kind: TargetKind::Email,
                    value: "a@xn--bcher-kva.de".into()
                },
                Target {
                    kind: TargetKind::WebHost,
                    value: "xn--bcher-kva.de".into()
                },
            ]
        );
    }

    #[test]
    fn pointers_resolve_nested_escaped_properties_and_arrays() {
        let schema = json!({"type":"object","properties":{"a/b":{"type":"object","properties":{"~to":{"type":"array","items":{"type":"string"}}}}}});
        assert!(target_pointer_valid(&schema, "/a~1b/~0to"));
        for pointer in [
            "/a~2b",
            "/missing",
            "/a~1b",
            "",
            "to",
            "/a~1b/~0to/0",
            "/a~1b/~0to/01",
            "/a~1b/~0to/+1",
        ] {
            assert!(!target_pointer_valid(&schema, pointer), "{pointer}");
        }
        let args = json!({"a/b":{"~to":["A@B.COM", " a@b.com ", "C@D.COM"]}});
        assert_eq!(
            email_values(&[email("/a~1b/~0to")], &args),
            Ok(vec!["a@b.com".into(), "c@d.com".into()])
        );
        assert_eq!(
            email_values(&[email("/a~1b/~0to/0")], &args),
            Err("/a~1b/~0to/0".into())
        );
    }
}
