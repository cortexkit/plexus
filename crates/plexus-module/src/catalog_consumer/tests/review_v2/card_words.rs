use super::*;
use cortexkit_causes::Text;
use std::fmt::Write as _;

fn text_shape(text: &Value) -> Option<Value> {
    text.as_str()
        .filter(|text| !text.is_empty())
        .map(|_| json!(true))
}

fn object_shape(source: &Value, fields: &[&str]) -> Value {
    Value::Object(
        fields
            .iter()
            .filter_map(|field| text_shape(&source[*field]).map(|text| ((*field).to_owned(), text)))
            .collect(),
    )
}

// Test the paths from the filing rather than reusing the producer's collector:
// otherwise both could omit the same visible text.
fn filed_words_cover_all_texts(body: &Value) -> Result<(), String> {
    let mut expected = object_shape(body, &["title", "prompt", "no_answer"]);
    for field in [
        "target",
        "sign_in",
        "preview",
        "transient_preview",
        "explanation",
        "changes",
    ] {
        let shape = object_shape(&body[field], &["label"]);
        if shape != json!({}) {
            expected[field] = shape;
        }
    }
    if let Some(facts) = body["facts"].as_array().filter(|facts| !facts.is_empty()) {
        expected["facts"] = Value::Array(
            facts
                .iter()
                .map(|fact| object_shape(fact, &["label", "value"]))
                .collect(),
        );
    }
    for (field, fields) in [
        ("options", &["label", "local_label", "detail"][..]),
        ("inputs", &["label"][..]),
    ] {
        if let Some(items) = body[field].as_array() {
            for item in items {
                let shape = object_shape(item, fields);
                if shape != json!({}) {
                    expected[field][item["id"].as_str().ok_or("id")?] = shape;
                }
            }
        }
    }
    // Tool, email and access filings do not use these other display fields.
    for field in [
        "picks",
        "warnings",
        "comparison",
        "capabilities",
        "dry_run_text",
    ] {
        if body.get(field).is_some() {
            return Err(format!("Add {field} to the filing coverage test"));
        }
    }
    let mut words = body.get("words").cloned().ok_or("missing words")?;
    if let Some(notes) = words
        .as_object_mut()
        .ok_or("words is not an object")?
        .remove("preview_notes")
    {
        if body.get("preview").is_none() && body.get("transient_preview").is_none() {
            return Err("notes without a preview".into());
        }
        let notes = notes
            .as_array()
            .filter(|notes| (1..=8).contains(&notes.len()))
            .ok_or("invalid preview notes")?;
        if !notes
            .iter()
            .all(|note| matches!(Text::from_json(note), Ok(Text::Phrase(_))))
        {
            return Err("a preview note isn't a phrase".into());
        }
    }
    let actual = words_shape(&words)?;
    if actual != expected {
        return Err(format!("expected text paths {expected}; got {actual}"));
    }
    Ok(())
}

fn words_shape(words: &Value) -> Result<Value, String> {
    if Text::from_json(words).is_ok() {
        return Ok(json!(true));
    }
    match words {
        Value::Array(items) => Ok(Value::Array(
            items.iter().map(words_shape).collect::<Result<_, _>>()?,
        )),
        Value::Object(fields) => Ok(Value::Object(
            fields
                .iter()
                .map(|(key, value)| words_shape(value).map(|shape| (key.clone(), shape)))
                .collect::<Result<_, _>>()?,
        )),
        other => Err(format!("not a text: {other}")),
    }
}

#[test]
fn rejects_missing_and_extra_texts() {
    let mut card = json!({"title": "Cedar", "options": [{"id": "allow", "label": "Allow once"}],
        "words": {"title": "as_written", "options": {"allow": {"label": {"code": "allow_once"}}}}});
    assert!(filed_words_cover_all_texts(&card).is_ok());
    card["words"]["options"]["allow"]
        .as_object_mut()
        .unwrap()
        .remove("label");
    assert!(filed_words_cover_all_texts(&card)
        .unwrap_err()
        .contains("expected text paths"));
    card["words"]["options"]["allow"] =
        json!({"label": {"code": "allow_once"}, "detail": "as_written"});
    assert!(filed_words_cover_all_texts(&card)
        .unwrap_err()
        .contains("expected text paths"));
}

struct SampleFleet;

impl picks::Fleet for SampleFleet {
    async fn identity(&self) -> Result<Value, Refusal> {
        Ok(json!({"agents":[{"agentId":"agent_0123456789abcdef","displayName":"Birch"}]}))
    }
}

fn plugin(slug: &str, title: &str, version: &str, url: &str, exempt: bool) -> SignedPackage {
    let package = format!("@cortexkit/plugin-{slug}");
    let mut connector = mcp_connector(&connector_key(&package).unwrap(), url);
    connector["name"] = json!(title);
    if exempt {
        connector["actions_baseline"] =
            json!([{"name": "create_draft", "risk": "write", "ask_first": false}]);
    }
    SignedPackage::new(
        &package,
        version,
        connector,
        json!({"method":"oauth","oauth_profile":"mcp"}),
    )
}

fn strip_words(reply: &mut Value) {
    let result = reply["result"].as_object_mut().unwrap();
    result.remove("card_section_words");
    if let Some(picks) = result.get_mut("card_picks") {
        for section in picks["sections"].as_array_mut().unwrap() {
            section.as_object_mut().unwrap().remove("words");
        }
    }
}

fn install_words_cover_sections(reply: &Value) {
    let result = &reply["result"];
    assert_eq!(result["ok"], true, "{reply}");
    let Text::Joined { join, of } = Text::from_json(&result["card_section_words"]).unwrap() else {
        panic!("expected paragraphs")
    };
    assert_eq!(join.as_str(), "paragraphs");
    let english = result["card_section"].as_str().unwrap();
    assert_eq!(of.len(), english.split("\n\n").count());
    for (part, english) in of.into_iter().zip(english.split("\n\n")) {
        let Text::Joined { join, of } = part else {
            panic!("expected lines")
        };
        assert_eq!(join.as_str(), "lines");
        assert_eq!(of.len(), english.lines().count());
        assert!(of
            .iter()
            .flat_map(Text::phrases)
            .all(|phrase| phrase.module.as_deref() == Some("plexus")));
    }
    for section in result["card_picks"]["sections"]
        .as_array()
        .into_iter()
        .flatten()
    {
        assert_eq!(
            words_shape(&section["words"]).unwrap(),
            json!({"label": true})
        );
        let label = Text::from_json(&section["words"]["label"]).unwrap();
        assert!(label
            .phrases()
            .all(|phrase| phrase.module.as_deref() == Some("plexus")));
    }
}

async fn install_samples() -> Vec<Value> {
    let store = memory_store();
    let old = plugin(
        "birch",
        "Birch",
        "1.0.0",
        "https://old.example.com/mcp",
        false,
    );
    let next = plugin(
        "birch",
        "Birch",
        "2.0.0",
        "https://birch.example.com/mcp",
        false,
    );
    let cedar = plugin(
        "cedar",
        "Cedar",
        "1.0.0",
        "https://cedar.example.com/mcp",
        true,
    );
    let fir = plugin("fir", "Fir", "1.0.0", "https://fir.example.com/mcp", false);
    install(&store, &old).await;
    let mut params = update_params(&old, &next);
    params["packages"]
        .as_array_mut()
        .unwrap()
        .extend([cedar.pin.clone(), fir.pin.clone()]);
    let packages = [&next, &cedar, &fir];
    let peer = PackagesPeer(&packages);
    params["accepts"] = json!(["picks.packages"]);
    let english = dispatch(CHECK, &params, &peer, &store, &SampleFleet).await;
    params["accepts"] = json!(["picks.packages", "card.words"]);
    let localized = dispatch(CHECK, &params, &peer, &store, &SampleFleet).await;
    install_words_cover_sections(&localized);
    let card = localized["result"]["card_section"].as_str().unwrap();
    assert!(
        card.contains("non-destructive writes: Create draft."),
        "{card}"
    );
    assert_eq!(card.split("\n\n").count(), 3);
    let mut stripped = localized.clone();
    strip_words(&mut stripped);
    assert_eq!(stripped, english);
    let no_picks = dispatch(CHECK, &params, &peer, &store, &EmptyFleet).await;
    install_words_cover_sections(&no_picks);
    assert!(no_picks["result"].get("card_picks").is_none());

    // The installer that asks for words doesn't ask which package a section is for.
    let mut params = update_params(&old, &next);
    params["accepts"] = json!(["card.words"]);
    let one = dispatch(CHECK, &params, &peer, &store, &SampleFleet).await;
    install_words_cover_sections(&one);
    let sections = one["result"]["card_picks"]["sections"].as_array().unwrap();
    assert!(!sections.is_empty());
    for member in ["package", "version", "packages"] {
        assert!(sections.iter().all(|section| section.get(member).is_none()));
    }
    vec![localized, no_picks, one]
}

#[tokio::test]
async fn capture_card_words() {
    let filings: serde_json::Map<_, _> = plexus_core::consent_card::word_samples::samples()
        .into_iter()
        .map(|(name, body)| {
            filed_words_cover_all_texts(&body).unwrap_or_else(|error| panic!("{name}: {error}"));
            (name.to_owned(), body)
        })
        .collect();
    let sample = json!({"filings": filings, "install_checks": install_samples().await});
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/card-words-v1/README.md");
    let mut readme = String::from("# Approval card words\n\n`cards.json` holds `consent.request` bodies and Catalog install-check replies.\n\nRegenerate with `PLEXUS_REGENERATE_CARD_WORDS=1 cargo test --locked -p plexus-module --features plexus-module/test-support capture_card_words`.\n\nList placeholders stand for the full list, including quotes around each permission name. Sizes are rounded up to KiB.\n\n| Code | `as` | When | English |\n|---|---|---|---|\n");
    for (code, position, form, english) in plexus_core::card_words::translation_rows() {
        writeln!(
            readme,
            "| `{code}` | `{position}` | {form} | {} |",
            english.replace('|', "\\|")
        )
        .unwrap();
    }
    if std::env::var("PLEXUS_REGENERATE_CARD_WORDS").as_deref() == Ok("1") {
        std::fs::write(&path, &readme).unwrap();
    } else {
        assert_eq!(std::fs::read_to_string(path).unwrap(), readme);
    }
    crate::test_fixtures::check_captured_samples(
        "card-words-v1",
        "PLEXUS_REGENERATE_CARD_WORDS",
        vec![("cards.json", sample)],
    );
}
