use super::*;
use crate::manifest::{TargetDeclaration, TargetKind};
use serde_json::json;

const SAMPLES: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../plexus-module/tests/fixtures/cingulate-consent-requester/vectors/transient-preview-v1/"
);

fn sample(name: &str) -> Value {
    serde_json::from_slice(&std::fs::read(format!("{SAMPLES}{name}")).unwrap()).unwrap()
}

fn target(pointer: &str) -> TargetDeclaration {
    TargetDeclaration {
        pointer: pointer.into(),
        kind: TargetKind::Email,
        optional: false,
    }
}

fn text(args: Value, targets: &[TargetDeclaration]) -> String {
    let preview = CardPreview::build("Create page in Notion", &args, targets).unwrap();
    assert_eq!(preview.label, "Create page in Notion");
    preview.text
}

#[test]
fn a_call_without_arguments_says_so() {
    assert_eq!(text(json!({}), &[]), "(nothing is sent)");
    assert_eq!(text(Value::Null, &[]), "(nothing is sent)");
}

#[test]
fn targets_come_first_in_declared_order_then_short_then_long_by_name() {
    let args = json!({
        "body": "Hello\nsecond line\n\n\tindented \"quoted\"",
        "bcc": "b@example.com",
        "cc": "c@example.com",
        "to": "t@example.com",
        "subject": "Café",
        "attachments": [{"name": "a.txt", "size": 2.0}],
        "zeta": true,
    });
    let targets = [
        target("/to"),
        target("/cc"),
        target("/to"),
        target("/missing"),
    ];
    assert_eq!(
        text(args, &targets),
        "to: t@example.com\n\
         cc: c@example.com\n\
         attachments: [{\"name\":\"a.txt\",\"size\":2}]\n\
         bcc: b@example.com\n\
         subject: Café\n\
         zeta: true\n\
         body: Hello\nsecond line\n\n\tindented \"quoted\""
    );
}

#[test]
fn a_projected_or_escaped_target_pointer_names_its_top_level_argument() {
    let args = json!({"a": 1, "recipients": [{"address": "x@example.com"}], "x/y": "z"});
    assert_eq!(
        text(args, &[target("/x~1y"), target("/recipients/*/address")]),
        "x/y: z\nrecipients: [{\"address\":\"x@example.com\"}]\na: 1"
    );
}

#[test]
fn short_means_at_most_200_bytes_without_a_line_break() {
    let exactly = "é".repeat(100);
    let over = format!("{exactly}x");
    assert_eq!(exactly.len(), 200);
    assert_eq!(over.len(), 201);
    let args =
        json!({"a_over": over, "b_broken": "one\ntwo", "c_exact": exactly, "d_return": "x\ry"});
    assert_eq!(
        text(args, &[]),
        format!(
            "Characters that can't be seen are shown as codes, such as \\u202e.\n\nc_exact: {exactly}\na_over: {over}\nb_broken: one\ntwo\nd_return: x\\u000dy"
        )
    );
}

#[test]
fn other_values_are_canonical_json_with_exact_integers() {
    let args = json!({"n": 1e21, "f": 0.5, "o": {"b": [null, false], "a": "\u{1}"},
        "id": 9_007_199_254_740_993_u64, "ids": [u64::MAX]});
    assert_eq!(
        text(args, &[]),
        "f: 0.5\nid: 9007199254740993\nids: [18446744073709551615]\nn: 1e+21\no: {\"a\":\"\\u0001\",\"b\":[null,false]}"
    );
}

#[test]
fn unseen_characters_are_shown_and_explained_once() {
    let args = json!({"a\nto": "x", "body": "pay\u{202e}001", "list": ["\u{200b}"]});
    assert_eq!(
        text(args.clone(), &[]),
        "Characters that can't be seen are shown as codes, such as \\u202e.\n\n\
         a\\u000ato: x\nbody: pay\\u202e001\nlist: [\"\\u200b\"]"
    );
    assert_eq!(
        one_line(&args, &[]).unwrap(),
        "a\\u000ato: x; body: pay\\u202e001; list: [\"\\u200b\"]"
    );
}

#[test]
fn one_line_joins_the_arguments_and_their_line_breaks() {
    let args = json!({"to": "t@example.com", "body": "Hello\n\n  there"});
    assert_eq!(
        one_line(&args, &[target("/to")]).unwrap(),
        "to: t@example.com; body: Hello there"
    );
    assert_eq!(one_line(&json!({}), &[]).unwrap(), "");
}

#[test]
fn a_tool_heading_names_the_tool_and_the_service_within_the_limit() {
    assert_eq!(tool_label("Create page", "Notion"), "Create page in Notion");
    let long = tool_label(&"t".repeat(200), "Notion");
    assert_eq!(long.chars().count(), 120);
    assert!(long.ends_with('…'));
}

#[test]
fn only_the_credential_is_withheld() {
    let token = format!("ghp_{}", "Z".repeat(36));
    let args = json!({"api_key": "secret value", "to": "t@example.com",
        "note": format!("delete all of it {token} today")});
    let preview = CardPreview::build(LABEL, &args, &[target("/to")]).unwrap();
    assert_eq!(
        preview.text,
        "to: t@example.com\napi_key: [withheld]\nnote: delete all of it [withheld] today"
    );
    assert!(preview.withheld && !preview.cut && !preview.shows_everything());

    // A caller that writes the marker itself hides nothing.
    let args = json!({"note": "[withheld]"});
    let preview = CardPreview::build(LABEL, &args, &[]).unwrap();
    assert!(preview.shows_everything());
}

#[test]
fn text_at_the_limit_is_kept_whole() {
    let body = "x".repeat(TEXT_MAX_BYTES - "body: ".len());
    let preview = CardPreview::build(LABEL, &json!({"body": body}), &[]).unwrap();
    assert_eq!(preview.text.len(), TEXT_MAX_BYTES);
    assert!(preview.text.starts_with("body: x"));
    assert!(preview.shows_everything());
}

#[test]
fn oversized_text_starts_with_the_cut_line_and_cuts_on_a_character() {
    let body = "é".repeat(105_000);
    let full = format!("body: {body}");
    let preview = CardPreview::build(LABEL, &json!({"body": body}), &[]).unwrap();
    assert!(preview.cut && !preview.shows_everything());
    let shown = preview.text;
    assert!(shown.len() <= TEXT_MAX_BYTES);
    assert!(shown.len() >= TEXT_MAX_BYTES - 1, "{}", shown.len());
    let notice =
        "Not everything is shown here, only the first 82 KB of 210 KB. All of it is sent.\n\n";
    assert_eq!(&shown[..notice.len()], notice);
    assert!(full.starts_with(&shown[notice.len()..]));

    // One byte too many must not read "82 KB of 82 KB".
    let body = "x".repeat(TEXT_MAX_BYTES + 1 - "body: ".len());
    let preview = CardPreview::build(LABEL, &json!({"body": body}), &[]).unwrap();
    assert!(preview
        .text
        .starts_with("Not everything is shown here, only the first 82 KB of 83 KB. "));
}

#[test]
fn the_digest_matches_the_one_approvals_records() {
    let draft = |filed: &Value| CardPreview {
        label: "Draft".into(),
        text: filed["text"].as_str().unwrap().into(),
        cut: false,
        withheld: false,
        notes: Vec::new(),
        earlier_text: None,
    };
    let reads = sample("requester-reads.json");
    let filed = &reads["file"]["params"]["transient_preview"];
    let preview = draft(filed);
    assert_eq!(preview.to_wire(), *filed);
    assert_eq!(
        preview.digest().unwrap(),
        reads["get_pending"]["reply"]["result"]["preview_digest"]
    );
    let cut = sample("cut-notice.json");
    let filed = &cut["file"]["params"]["transient_preview"];
    let preview = draft(filed);
    assert_eq!(
        preview.digest().unwrap(),
        cut["requester_get"]["reply"]["result"]["preview_digest"]
    );
}

/// Service Connections 0.1.0 to 0.1.5 wrote these two sentences differently, and
/// their cards can be answered after the update.
#[test]
fn a_card_in_the_words_of_an_earlier_version_is_recognized() {
    let card = |text: &str| {
        let shown = json!({"label": LABEL, "text": text});
        json!({"preview_digest": jcs::sha256_hex(&jcs::canonicalize(&shown).unwrap())})
    };
    let nothing = CardPreview::build(LABEL, &json!({}), &[]).unwrap();
    for text in ["(no arguments)", "(nothing is sent)"] {
        assert!(nothing.is_on(&card(text)).unwrap(), "{text}");
    }
    assert!(!nothing.is_on(&card("body: hello")).unwrap());
    assert!(!nothing.is_on(&json!({})).unwrap());

    let long = "x".repeat(100_000);
    let cut = CardPreview::build(LABEL, &json!({"body": long}), &[]).unwrap();
    let notice = "Showing the first 80 KiB of 98 KiB\n\nbody: ";
    let filed = format!("{notice}{}", &long[..TEXT_MAX_BYTES - notice.len()]);
    assert!(cut.is_on(&card(&filed)).unwrap());
    assert!(cut.is_on(&card(&cut.text)).unwrap());

    let short = CardPreview::build(LABEL, &json!({"body": "hello"}), &[]).unwrap();
    assert!(short.is_on(&card("body: hello")).unwrap());
    assert!(!short.is_on(&card("(no arguments)")).unwrap());
}
