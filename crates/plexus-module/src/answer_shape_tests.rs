use super::*;
use serde_json::json;

fn outline(answer: Value) -> String {
    Shape::of(&answer).outline()
}

#[test]
fn outline_names_fields_and_never_values() {
    let answer = json!({
        "attachments": [{"id": "a1", "url": "https://example.test/secret"}],
        "author": {"id": "u1", "name": "Secret Person"},
        "body": "secret body",
        "createdAt": "2024-01-01",
        "id": "c1",
        "tags": ["secret-tag"],
    });
    let line = outline(answer);
    assert_eq!(
        line,
        "{ attachments[] { id, url }, author { id, name }, body, createdAt, id, tags[] }"
    );
    assert!(!line.contains("ecret"), "{line}");
}

#[test]
fn data_keyed_objects_render_opaque() {
    let wide: serde_json::Map<String, Value> = (0..31)
        .map(|index| (format!("field_{index:02}"), json!(index)))
        .collect();
    let answer = json!({
        "by_id": {"8f2e-11": {"name": "x"}},
        "digits": {"0abc": 1},
        "long": {"a".repeat(65): 1},
        "wide": wide,
        "fine": {"name": "x"},
    });
    assert_eq!(
        outline(answer),
        "{ by_id {…}, digits {…}, fine { name }, long {…}, wide {…} }"
    );
    assert_eq!(outline(json!({"a b": 1})), "{…}");
}

#[test]
fn objects_nest_three_levels_below_the_answer() {
    let answer = json!({"a": {"b": {"c": {"d": {"e": 1}}}}});
    assert_eq!(outline(answer), "{ a { b { c { d } } } }");
}

#[test]
fn arrays_merge_their_first_five_elements() {
    let answer = json!({"items": [
        {"a": 1}, {"b": 1}, {"c": 1}, {"d": 1}, {"e": 1}, {"sixth": 1}
    ]});
    assert_eq!(outline(answer), "{ items[] { a, b, c, d, e } }");
    assert_eq!(outline(json!({"items": []})), "{ items[] }");
}

#[test]
fn learning_adds_new_fields_and_keeps_known_ones() {
    let first = Shape::of(&json!({"id": 1, "author": {"id": 1}, "list": []}));
    let second = Shape::of(&json!({"author": {"name": "n"}, "extra": true, "list": [{"x": 1}]}));
    let merged = first.clone().merge(second);
    assert_eq!(
        merged.outline(),
        "{ author { id, name }, id, list[] { x }, extra }"
    );
    assert_eq!(merged.clone().merge(first), merged);
    // A field that changes kind keeps the kind it was first seen with.
    let kind = Shape::of(&json!({"a": [1]})).merge(Shape::of(&json!({"a": {"b": 1}})));
    assert_eq!(kind.outline(), "{ a[] }");
}

#[test]
fn outline_is_cut_at_three_hundred_characters() {
    let answer: serde_json::Map<String, Value> = (0..30)
        .map(|index| (format!("a_rather_long_field_name_{index:02}"), json!(1)))
        .collect();
    let line = outline(Value::Object(answer));
    assert_eq!(line.chars().count(), 300, "{line}");
    assert!(line.ends_with('…'), "{line}");
    assert!(
        line.starts_with("{ a_rather_long_field_name_00, "),
        "{line}"
    );
}

#[test]
fn output_schema_renders_the_same_outline() {
    let schema = json!({
        "type": "object",
        "properties": {
            "id": {"type": "string"},
            "items": {"type": "array", "items": {"type": "object", "properties": {"name": {}}}},
            "meta": {"type": "object"},
            "nested": {"type": ["object", "null"], "properties": {"when": {"type": "string"}}},
        }
    });
    assert_eq!(
        Shape::of_schema(&schema).outline(),
        "{ id, items[] { name }, meta {…}, nested { when } }"
    );
}

#[test]
fn stored_shapes_round_trip() {
    let shape = Shape::of(&json!({"a": [{"b": 1}], "c": {"d": 1}, "e": {"x-y": 1}}));
    let stored = serde_json::to_string(&shape).unwrap();
    assert_eq!(serde_json::from_str::<Shape>(&stored).unwrap(), shape);
}
