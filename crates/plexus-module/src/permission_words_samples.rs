use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

const FIXTURE: &str = "permission-words-v1";
const ENGLISH: &str = include_str!("../tests/fixtures/permission-words-v1/en.ftl");

fn show(value: &Value) -> String {
    match value {
        Value::String(text) => text.clone(),
        Value::Number(number) => number.to_string(),
        Value::Object(object) if object.contains_key("id") => object
            .get("name")
            .unwrap_or(&object["id"])
            .as_str()
            .unwrap()
            .into(),
        Value::Object(object) if object.contains_key("names") => {
            let names = object["names"].as_array().unwrap();
            assert_eq!(names.len() as u64, object["total"].as_u64().unwrap());
            let names: Vec<_> = names.iter().map(|name| name.as_str().unwrap()).collect();
            match names.split_last() {
                Some((last, [])) => (*last).into(),
                Some((last, rest)) => format!("{} and {last}", rest.join(", ")),
                None => String::new(),
            }
        }
        _ => panic!("unsupported permission fact: {value}"),
    }
}

// The English fixture uses only variables and selects with one line per arm.
fn render(mut template: &str, values: &Value) -> String {
    let mut english = String::new();
    while let Some((literal, rest)) = template.split_once('{') {
        english.push_str(literal);
        let close = rest
            .char_indices()
            .scan(1_usize, |depth, (index, ch)| {
                match ch {
                    '{' => *depth += 1,
                    '}' => *depth -= 1,
                    _ => {}
                }
                Some((index, *depth))
            })
            .find(|&(_, depth)| depth == 0)
            .unwrap()
            .0;
        let expression = rest[..close].trim();
        template = &rest[close + 1..];
        if let Some((selector, choices)) = expression.split_once("->") {
            let value = &values[selector.trim().strip_prefix('$').unwrap()];
            let selected = match value {
                Value::Number(n) => {
                    if n.as_u64() == Some(1) {
                        "one"
                    } else {
                        "other"
                    }
                }
                _ => value.as_str().unwrap_or("other"),
            };
            let mut arm = None;
            let mut default = None;
            for choice in choices
                .lines()
                .map(str::trim)
                .filter(|line| !line.is_empty())
            {
                let (key, text) = choice.split_once(']').unwrap();
                let text = text.trim();
                if key.starts_with('*') {
                    default = Some(text);
                }
                if key.trim_start_matches('*').strip_prefix('[') == Some(selected) {
                    arm = Some(text);
                }
            }
            english.push_str(&render(arm.or(default).unwrap(), values));
        } else {
            english.push_str(&show(&values[expression.strip_prefix('$').unwrap()]));
        }
    }
    english.push_str(template);
    english
}

fn check_rows(
    value: &Value,
    phrases: &BTreeMap<&str, &str>,
    causes: &cortexkit_causes::CauseList,
    used: &mut BTreeSet<String>,
) {
    if let Some(row) = value.as_object() {
        if value["module"] == "plexus"
            && row.contains_key("subject_label")
            && row.contains_key("scope_label")
        {
            let Some(words) = row.get("words") else {
                return;
            };
            assert!(words.to_string().len() <= 1024);
            let fields = [
                "subject_label",
                "scope_label",
                "removal_note",
                "problem",
                "line",
            ];
            let words = words.as_object().unwrap();
            assert_eq!(
                words.len(),
                fields.iter().filter(|&&key| row.contains_key(key)).count(),
                "{}",
                value["id"]
            );
            for field in fields.into_iter().filter(|field| row.contains_key(*field)) {
                let english = if field == "problem" {
                    &row[field]["text"]
                } else {
                    &row[field]
                };
                let text = &words[field];
                if text == "as_written" {
                    assert_eq!(field, "subject_label");
                    continue;
                }
                let cortexkit_causes::Text::Phrase(phrase) =
                    serde_json::from_value(text.clone()).unwrap()
                else {
                    panic!("expected a phrase: {text}");
                };
                assert_eq!(text["module"], "plexus");
                causes.allows_phrase(&phrase).unwrap();
                assert_eq!(
                    render(phrases[phrase.code.as_str()], &text["values"]),
                    english.as_str().unwrap(),
                    "{} ({field})",
                    phrase.code
                );
                used.insert(phrase.code);
            }
        } else {
            for child in row.values() {
                check_rows(child, phrases, causes, used);
            }
        }
    } else if let Some(array) = value.as_array() {
        for child in array {
            check_rows(child, phrases, causes, used);
        }
    }
}

fn check_captures(
    dir: &Path,
    phrases: &BTreeMap<&str, &str>,
    causes: &cortexkit_causes::CauseList,
) {
    let mut used = BTreeSet::new();
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            check_captures(&path, phrases, causes);
        } else if path.extension().is_some_and(|ext| ext == "jsonl") {
            let bytes = std::fs::read(&path).unwrap();
            for line in bytes.split(|byte| *byte == b'\n') {
                if let Ok(sample) = serde_json::from_slice(line) {
                    check_rows(&sample, phrases, causes, &mut used);
                }
            }
        } else if path
            .extension()
            .is_some_and(|ext| ext == "json" || ext == "jcs")
        {
            let bytes = std::fs::read(&path).unwrap();
            // Some fixture files are deliberately unreadable plugin inputs,
            // not recorded replies from a route.
            if let Ok(sample) = serde_json::from_slice(&bytes) {
                check_rows(&sample, phrases, causes, &mut used);
            }
        }
    }
}

#[test]
fn permission_row_words_match_the_recorded_rows() {
    let causes = plexus_core::causes::list();
    let sample = plexus_core::permissions::word_samples::list();
    let phrases: BTreeMap<_, _> = ENGLISH
        .split("\n\n")
        .filter_map(|block| {
            let block = block.trim();
            if block.starts_with('#') {
                return None;
            }
            block.split_once(" = ")
        })
        .collect();
    let expected: BTreeSet<_> = causes
        .phrases
        .iter()
        .filter(|def| def.code.starts_with("row_"))
        .map(|def| def.code.clone())
        .collect();
    assert_eq!(
        phrases.keys().copied().collect::<BTreeSet<_>>(),
        expected.iter().map(String::as_str).collect()
    );
    let mut actual = BTreeSet::new();
    check_rows(&sample, &phrases, &causes, &mut actual);
    assert_eq!(actual, expected);

    crate::test_fixtures::check_captured_samples(
        FIXTURE,
        "PLEXUS_REGENERATE_PERMISSION_WORDS",
        vec![
            ("list.json", sample),
            // In the published order, by code: an app's build refuses another one.
            (
                "causes.json",
                serde_json::from_str(&causes.to_json()).unwrap(),
            ),
        ],
    );
    check_captures(
        &Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures"),
        &phrases,
        &causes,
    );
}
