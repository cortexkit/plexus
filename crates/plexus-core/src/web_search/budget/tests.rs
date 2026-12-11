use serde_json::json;

use super::{read_verdict_reply, reply_result, Decision, Value};

macro_rules! reply {
    ($name:literal) => {
        serde_json::from_slice::<Value>(include_bytes!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../plexus-module/tests/fixtures/budget-owner-v1.2/",
            $name,
            ".reply.json"
        )))
        .unwrap()
    };
}

fn verdict(body: Value) -> Option<Decision> {
    read_verdict_reply(body, |field, value| {
        panic!("unexpected limit {field} {value:?}")
    })
}

#[test]
fn reads_pinned_owner_verdict_replies() {
    for (name, body, hold_id) in [
        ("allow-no-hold", reply!("allow-no-hold"), None),
        ("extend", reply!("extend"), Some("example-hold")),
        (
            "retry-no-hold",
            reply!("retry-no-hold"),
            Some("example-hold"),
        ),
        (
            "retry-refuse",
            reply!("retry-refuse"),
            Some("example-fresh-hold"),
        ),
        ("repeat-allow", reply!("repeat-allow"), Some("example-hold")),
        (
            "repeat-extension",
            reply!("repeat-extension"),
            Some("example-hold"),
        ),
    ] {
        assert_eq!(
            verdict(body),
            Some(Decision::Allow(hold_id.map(str::to_owned))),
            "{name}"
        );
    }

    for (name, body, limit_nanos, card_id) in [
        ("refuse", reply!("refuse"), 10_000_000_000_u64, None),
        (
            "pending",
            reply!("pending"),
            11_000_000_000,
            Some("example-card"),
        ),
        (
            "repeat-pending",
            reply!("repeat-pending"),
            11_000_000_000,
            Some("example-card"),
        ),
    ] {
        let decision = verdict(body);
        let Some(Decision::Refuse(Some(detail))) = decision else {
            panic!("{name}: expected a refusal with limit details, got {decision:?}");
        };
        assert_eq!(detail.card_id.as_deref(), card_id, "{name}");
        assert_eq!(
            json!(detail)["limit"],
            json!({
                "scope": "overall",
                "period": "day",
                "limit_nanos": limit_nanos,
                "spent_nanos": 9_000_000_000_u64,
                "resets_at_ms": 1_767_312_000_000_u64,
            }),
            "{name}",
        );
    }
}

#[test]
fn reads_pinned_owner_release_reply() {
    assert_eq!(
        reply_result(reply!("release")),
        Some(json!({"released": true}))
    );
}

#[test]
fn bare_verdict_is_not_a_valid_reply() {
    assert_eq!(verdict(json!({"decision": "allow"})), None);
}
