use std::collections::HashSet;

use reqwest::header::{HeaderMap, HeaderName, HeaderValue};
use serde_json::Value;

use super::modern::encode_header_value;

const KEYWORD: &str = "x-mcp-header";
const MAX_SAFE_INTEGER: i64 = (1 << 53) - 1;

#[derive(Clone, Copy)]
enum Primitive {
    String,
    Integer,
    Boolean,
}

struct Declaration<'a> {
    name: HeaderName,
    path: Vec<&'a str>,
    kind: Primitive,
}

pub(super) fn validate(schema: &Value) -> Result<(), &'static str> {
    declarations(schema).map(|_| ())
}

pub(super) fn mirror(schema: &Value, arguments: &Value) -> Result<HeaderMap, ()> {
    let mut headers = HeaderMap::new();
    for Declaration { name, path, kind } in declarations(schema).map_err(|_| ())? {
        // Streamable HTTP / Custom Headers: read the exact instance path, not
        // a JSON Pointer or a search through similarly named properties.
        let value = path
            .iter()
            .try_fold(arguments, |value, key| value.get(*key));
        let Some(value) = value.filter(|value| !value.is_null()) else {
            continue;
        };
        let text = match kind {
            Primitive::String => encode_header_value(value.as_str().ok_or(())?),
            Primitive::Integer => safe_integer(value).ok_or(())?.to_string().into(),
            Primitive::Boolean => value.as_bool().ok_or(())?.to_string().into(),
        };
        let mut header = HeaderValue::from_str(&text).map_err(|_| ())?;
        header.set_sensitive(true);
        headers.try_insert(name, header).map_err(|_| ())?;
    }
    Ok(headers)
}

fn safe_integer(value: &Value) -> Option<i64> {
    let number = value.as_f64()?;
    // JSON Schema integers include integral values written as e.g. 42.0.
    (number.fract() == 0.0 && number.abs() <= MAX_SAFE_INTEGER as f64).then_some(number as i64)
}

fn declarations(schema: &Value) -> Result<Vec<Declaration<'_>>, &'static str> {
    let mut headers = Vec::new();
    visit(
        schema,
        true,
        &mut Vec::new(),
        &mut HashSet::new(),
        &mut headers,
    )?;
    Ok(headers)
}

fn visit<'a>(
    schema: &'a Value,
    reachable: bool,
    path: &mut Vec<&'a str>,
    seen: &mut HashSet<HeaderName>,
    headers: &mut Vec<Declaration<'a>>,
) -> Result<(), &'static str> {
    let Some(keywords) = schema.as_object() else {
        return Ok(());
    };
    if let Some(annotation) = keywords.get(KEYWORD) {
        if !reachable || path.is_empty() {
            return Err("x-mcp-header is not on a statically reachable property");
        }
        let suffix = annotation
            .as_str()
            .filter(|suffix| !suffix.is_empty())
            .ok_or("x-mcp-header must be a non-empty HTTP field-name token")?;
        let name = HeaderName::from_bytes(format!("Mcp-Param-{suffix}").as_bytes())
            .map_err(|_| "x-mcp-header is not a valid HTTP field-name token")?;
        if !seen.insert(name.clone()) {
            return Err("x-mcp-header names must be case-insensitively unique");
        }
        let kind = match schema.get("type").and_then(Value::as_str) {
            Some("string") => Primitive::String,
            Some("integer") => Primitive::Integer,
            Some("boolean") => Primitive::Boolean,
            _ => return Err("x-mcp-header requires type string, integer or boolean"),
        };
        headers.push(Declaration {
            name,
            path: path.clone(),
            kind,
        });
    }
    // Streamable HTTP / Schema Extension: only `properties` extends the
    // static path. Inspect other subschemas for misplaced declarations, but
    // don't mistake instance data (e.g. examples) for schema keywords.
    for (keyword, child) in keywords {
        match keyword.as_str() {
            "properties" | "patternProperties" | "$defs" | "definitions" | "dependentSchemas"
            | "dependencies" => {
                if let Some(schemas) = child.as_object() {
                    for (key, subschema) in schemas {
                        path.push(key);
                        visit(
                            subschema,
                            reachable && keyword == "properties",
                            path,
                            seen,
                            headers,
                        )?;
                        path.pop();
                    }
                }
            }
            "allOf" | "anyOf" | "oneOf" | "prefixItems" | "items" if child.is_array() => {
                for subschema in child.as_array().into_iter().flatten() {
                    visit(subschema, false, path, seen, headers)?;
                }
            }
            "items"
            | "additionalItems"
            | "contains"
            | "unevaluatedItems"
            | "additionalProperties"
            | "unevaluatedProperties"
            | "propertyNames"
            | "not"
            | "if"
            | "then"
            | "else"
            | "contentSchema" => visit(child, false, path, seen, headers)?,
            _ => {}
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn declaration_constraints_reject_bad_names_types_duplicates_and_schema_paths() {
        let annotated = json!({"type":"string","x-mcp-header":"Route"});
        for invalid in [
            json!({"x-mcp-header":"Root"}),
            json!({"properties":{"a":{"type":"string","x-mcp-header":""}}}),
            json!({"properties":{"a":{"type":"string","x-mcp-header":9}}}),
            json!({"properties":{"a":{"type":"string","x-mcp-header":"a\rb"}}}),
            json!({"properties":{"a":{"type":"string","x-mcp-header":"has space"}}}),
            json!({"properties":{"a":{"type":"number","x-mcp-header":"A"}}}),
            json!({"properties":{"a":{"x-mcp-header":"A"}}}),
            json!({"properties":{"a":annotated,"b":{"properties":{
                "child":{"type":"string","x-mcp-header":"rOuTe"}
            }}}}),
            json!({"properties":{"a":{"items":annotated}}}),
            json!({"allOf":[{"properties":{"a":annotated}}]}),
            json!({"if":{"properties":{"a":annotated}}}),
            json!({"$defs":{"a":annotated},"properties":{"a":{"$ref":"#/$defs/a"}}}),
            json!({"patternProperties":{".*":annotated}}),
        ] {
            assert!(validate(&invalid).is_err(), "accepted {invalid}");
        }
        assert!(validate(&json!({"properties":{"x-mcp-header":annotated},
                                "examples":[{"x-mcp-header":"data, not an annotation"}]}))
        .is_ok());
    }

    #[test]
    fn wire_values_are_sensitive_and_preserve_encoding_and_integer_boundaries() {
        let schema = json!({"properties":{
            "text":{"type":"string","x-mcp-header":"Text"},
            "count":{"type":"integer","x-mcp-header":"Count"}
        }});
        for (text, expected) in [
            ("", ""),
            ("line1\nline2", "=?base64?bGluZTEKbGluZTI=?="),
            (" padded ", "=?base64?IHBhZGRlZCA=?="),
            ("=?base64?literal?=", "=?base64?PT9iYXNlNjQ/bGl0ZXJhbD89?="),
        ] {
            let headers = mirror(&schema, &json!({"text":text, "count":42.0})).unwrap();
            assert_eq!(headers["mcp-param-text"], expected);
            assert!(headers["mcp-param-text"].is_sensitive());
            assert_eq!(headers["mcp-param-count"], "42");
        }
        for count in [-9007199254740991i64, 9007199254740991] {
            let headers = mirror(&schema, &json!({"count":count})).unwrap();
            assert_eq!(headers["mcp-param-count"], count.to_string());
        }
        for count in [
            json!(-9007199254740992i64),
            json!(9007199254740992i64),
            json!(4.2),
        ] {
            assert!(mirror(&schema, &json!({"count":count})).is_err());
        }
    }
}
