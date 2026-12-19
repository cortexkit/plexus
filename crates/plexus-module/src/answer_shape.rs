//! The `Returns:` outline at the end of a server-listed plugin tool's
//! description: the field names of the tool's answer, never their values.
//!
//! The outline comes from the server's `outputSchema` when it declares one.
//! Otherwise Plexus learns it from the structured answers of successful calls:
//! a learned shape is the union of every field name seen so far, and it is
//! stored only when that union changes what the outline says.

use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Objects nested deeper than this below the answer's top level show their
/// name only.
const MAX_DEPTH: usize = 3;
/// An object with more keys than this is probably a map keyed by data.
const MAX_KEYS: usize = 30;
/// How many elements of an array are merged into its element shape.
const ARRAY_SAMPLE: usize = 5;
/// The outline's length limit in characters, including the closing `…`.
const MAX_OUTLINE_CHARS: usize = 300;

/// The field structure of an answer.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum Shape {
    /// A scalar, a `null`, or an object below `MAX_DEPTH`.
    Value,
    /// An object whose keys are field names, in the order first seen.
    Object(Vec<(String, Shape)>),
    /// An object rendered as `{…}`: too many keys, or a key that does not
    /// look like a field name, so its keys are probably data.
    Map,
    /// An array, with the merged shape of its elements.
    List(Box<Shape>),
}

/// Whether `key` may appear in an outline. Anything else is treated as data.
fn field_name(key: &str) -> bool {
    let mut bytes = key.bytes();
    bytes
        .next()
        .is_some_and(|first| first.is_ascii_alphabetic() || first == b'_')
        && key.len() <= 64
        && bytes.all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
}

/// Whether an object's keys look like field names rather than data.
fn named_fields(fields: &serde_json::Map<String, Value>) -> bool {
    fields.len() <= MAX_KEYS && fields.keys().all(|key| field_name(key))
}

impl Shape {
    /// The shape of one answer.
    pub(super) fn of(value: &Value) -> Self {
        Self::of_at(value, 0)
    }

    fn of_at(value: &Value, depth: usize) -> Self {
        match value {
            Value::Object(_) if depth > MAX_DEPTH => Self::Value,
            Value::Object(fields) if !named_fields(fields) => Self::Map,
            Value::Object(fields) => Self::Object(
                fields
                    .iter()
                    .map(|(key, child)| (key.clone(), Self::of_at(child, depth + 1)))
                    .collect(),
            ),
            Value::Array(items) => Self::List(Box::new(
                items
                    .iter()
                    .take(ARRAY_SAMPLE)
                    .map(|item| Self::of_at(item, depth))
                    .reduce(Self::merge)
                    .unwrap_or(Self::Value),
            )),
            _ => Self::Value,
        }
    }

    /// The shape an answer's JSON Schema promises, read from `properties`
    /// and `items` only. Other schema keywords leave a field as a value.
    pub(super) fn of_schema(schema: &Value) -> Self {
        Self::of_schema_at(schema, 0)
    }

    fn of_schema_at(schema: &Value, depth: usize) -> Self {
        let declares = |kind: &str| match schema.get("type") {
            Some(Value::String(declared)) => declared == kind,
            Some(Value::Array(declared)) => declared.iter().any(|item| item == kind),
            _ => false,
        };
        if let Some(properties) = schema.get("properties").and_then(Value::as_object) {
            if depth > MAX_DEPTH {
                return Self::Value;
            }
            if !named_fields(properties) {
                return Self::Map;
            }
            return Self::Object(
                properties
                    .iter()
                    .map(|(key, child)| (key.clone(), Self::of_schema_at(child, depth + 1)))
                    .collect(),
            );
        }
        if declares("array") || schema.get("items").is_some() {
            return Self::List(Box::new(
                schema
                    .get("items")
                    .map_or(Self::Value, |items| Self::of_schema_at(items, depth)),
            ));
        }
        if declares("object") && depth <= MAX_DEPTH {
            // An object schema without properties lists no field names.
            return Self::Map;
        }
        Self::Value
    }

    /// The union of two shapes. Field names are added, never removed, and a
    /// field keeps its first-seen kind unless it was a plain value.
    pub(super) fn merge(self, other: Self) -> Self {
        match (self, other) {
            (Self::Map, _) | (_, Self::Map) => Self::Map,
            (Self::Value, other) => other,
            (Self::Object(mut fields), Self::Object(more)) => {
                for (key, shape) in more {
                    match fields.iter_mut().find(|(name, _)| *name == key) {
                        Some((_, existing)) => {
                            *existing = std::mem::replace(existing, Self::Value).merge(shape);
                        }
                        None => fields.push((key, shape)),
                    }
                }
                if fields.len() > MAX_KEYS {
                    Self::Map
                } else {
                    Self::Object(fields)
                }
            }
            (Self::List(items), Self::List(more)) => Self::List(Box::new(items.merge(*more))),
            (kept, _) => kept,
        }
    }

    /// The outline line's body, such as
    /// `{ id, body, author { id, name }, createdAt, attachments[] }`, cut to
    /// `MAX_OUTLINE_CHARS` characters ending in `…`.
    pub(super) fn outline(&self) -> String {
        let mut text = String::new();
        self.render(&mut text);
        if text.chars().count() > MAX_OUTLINE_CHARS {
            text = text.chars().take(MAX_OUTLINE_CHARS - 1).collect();
            text.push('…');
        }
        text
    }

    fn render(&self, text: &mut String) {
        match self {
            Self::Value => {}
            Self::Map => text.push_str("{…}"),
            Self::Object(fields) if fields.is_empty() => text.push_str("{}"),
            Self::Object(fields) => {
                text.push_str("{ ");
                for (index, (name, shape)) in fields.iter().enumerate() {
                    if index > 0 {
                        text.push_str(", ");
                    }
                    text.push_str(name);
                    shape.render_field(text);
                }
                text.push_str(" }");
            }
            Self::List(items) => {
                text.push_str("[]");
                items.render_field(text);
            }
        }
    }

    /// The part after a field's name: nothing for a value, ` { … }` for an
    /// object and `[]` (with the elements' fields) for an array.
    fn render_field(&self, text: &mut String) {
        match self {
            Self::Value => {}
            Self::List(_) => self.render(text),
            Self::Object(_) | Self::Map => {
                text.push(' ');
                self.render(text);
            }
        }
    }
}

#[cfg(test)]
#[path = "answer_shape_tests.rs"]
mod tests;
