use cortexkit_causes::{Phrase, Text};
use plexus_core::card_words::questions::english_from_words;
use serde_json::Value;

use crate::RouteBindings;

pub(crate) fn enable(bindings: &RouteBindings) {
    bindings
        .control_replies
        .set_subc_capabilities(&[subc_protocol::session::OPERATOR_CONFIRM_WORDS_CAPABILITY.into()]);
}

pub(crate) fn check(request: &Value, code: &str) -> Phrase {
    assert_eq!(request["op"], "operator.confirm");
    assert_eq!(request["words"]["code"], code, "{request}");
    let Text::Phrase(words) = Text::from_json(&request["words"]).unwrap() else {
        panic!("the question must carry exactly one phrase");
    };
    plexus_core::causes::list().allows_phrase(&words).unwrap();
    let summary = request["summary"].as_str().unwrap();
    assert!(crate::operator_confirmation::valid_summary(summary));
    assert_eq!(english_from_words(&words).as_deref(), Some(summary));
    words
}

pub(crate) fn record(request: &Value, code: &str) {
    check(request, code);
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/operator-questions-v1");
    let path = dir.join(format!("{code}.json"));
    let json = format!("{}\n", serde_json::to_string_pretty(request).unwrap());
    let pinned = std::fs::read_to_string(&path);
    if std::env::var("PLEXUS_REGENERATE_OPERATOR_QUESTIONS").as_deref() == Ok("1")
        && !pinned.as_ref().is_ok_and(|bytes| bytes == &json)
    {
        std::fs::create_dir_all(dir).unwrap();
        std::fs::write(path, json).unwrap();
    } else {
        assert_eq!(pinned.unwrap(), json, "{code}");
    }
}
