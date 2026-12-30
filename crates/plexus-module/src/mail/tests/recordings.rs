use super::*;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

struct Samples {
    files: BTreeMap<String, String>,
    tokens: BTreeMap<String, String>,
}

impl Samples {
    fn new() -> Self {
        Self {
            files: BTreeMap::new(),
            tokens: BTreeMap::new(),
        }
    }

    fn normalize(&mut self, value: &mut Value) {
        match value {
            Value::String(s)
                if (s.len() == 36
                    && s.bytes().filter(|b| *b == b'-').count() == 4
                    && s.bytes().all(|b| b.is_ascii_hexdigit() || b == b'-'))
                    || s.strip_prefix("adr-").is_some_and(|id| {
                        id.len() == 64 && id.bytes().all(|b| b.is_ascii_hexdigit())
                    }) =>
            {
                let counter = self.tokens.len() + 1;
                *s = self
                    .tokens
                    .entry(s.clone())
                    .or_insert_with(|| format!("opaque-{counter}"))
                    .clone();
            }
            Value::Array(values) => values
                .iter_mut()
                .for_each(|element| self.normalize(element)),
            Value::Object(object) => object
                .values_mut()
                .for_each(|element| self.normalize(element)),
            _ => {}
        }
    }

    fn capture(&mut self, name: &str, mut value: Value) {
        self.normalize(&mut value);
        let output = self.files.entry(name.into()).or_default();
        if name.ends_with(".jsonl") {
            output.push_str(&value.to_string());
        } else {
            assert!(output.is_empty(), "duplicate sample {name}");
            output.push_str(&serde_json::to_string_pretty(&value).unwrap());
        }
        output.push('\n');
    }

    async fn call(&mut self, rig: &mut Rig, channel: u16, name: &str, request: Value) -> Value {
        let frame = rig.call(channel, request.clone()).await;
        let reply = body(&frame);
        self.capture(name, json!({"request":request,"reply":{"type":format!("{:?}",frame.header.ty),"body":reply}}));
        reply
    }

    fn check(mut self) {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/mail-source-v1");
        let regenerate = std::env::var("PLEXUS_REGENERATE_MAIL_SOURCE_REPLIES").unwrap_or_default();
        self.files.insert(
            "README.md".into(),
            std::fs::read_to_string(root.join("README.md")).unwrap(),
        );
        for entry in std::fs::read_dir(root.join("registry")).unwrap() {
            let path = entry.unwrap().path();
            self.files.insert(
                format!("registry/{}", path.file_name().unwrap().to_str().unwrap()),
                std::fs::read_to_string(&path).unwrap(),
            );
        }
        let mut sums = String::new();
        for (name, value) in &self.files {
            use std::fmt::Write as _;
            writeln!(&mut sums, "{:x}  {name}", Sha256::digest(value.as_bytes())).unwrap();
        }
        self.files.insert("SHA256SUMS".into(), sums);
        if regenerate == "print" {
            // Sandboxed test binaries cannot update the checkout. The command
            // running the test can write the same bytes from this recording.
            println!(
                "PLEXUS_MAIL_RECORDINGS={}",
                serde_json::to_string(&self.files).unwrap()
            );
            return;
        }
        for (name, value) in self.files {
            let path = root.join(&name);
            if regenerate == "1" && name != "README.md" && !name.starts_with("registry/") {
                std::fs::write(&path, &value).unwrap();
            }
            assert_eq!(std::fs::read_to_string(&path).unwrap(), value, "{name}");
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn wire_recordings() {
    let mut samples = Samples::new();
    let mut rig = Rig::new();
    rig.standard_binds().await;
    rig.assign();
    samples
        .call(
            &mut rig,
            1,
            "source-addresses.json",
            op("mail.source_addresses", json!({})),
        )
        .await;
    samples
        .call(&mut rig, 1, "state-starting.json", source_state("7"))
        .await;
    samples
        .call(&mut rig, 2, "stale-revision.json", batch("6", Value::Null))
        .await;
    rig.clock.advance(MINUTE);
    let archived = rig.message();
    rig.gmail.mailbox.lock().unwrap().put(
        "thread-2",
        json!({"sender":{"name":"Ada","email":"ada@example.org"}}),
    );
    let (_, admitted) = rig.mail().look_once(START);
    assert_eq!(admitted.len(), 1);
    samples.capture(
        "hint.json",
        json!({"request":null,"reply":{"subject":"ck.{account}.live.plexus.mail_matches_changed.v1",
        "body":super::super::background::hint(&admitted[0])}}),
    );
    samples
        .call(&mut rig, 1, "state-ok.json", source_state("7"))
        .await;
    let initial = samples
        .call(&mut rig, 2, "batch.json", batch("7", Value::Null))
        .await;
    assert_eq!(initial["result"]["count"], 2);
    let again = samples
        .call(&mut rig, 2, "batch-repeated.json", batch("7", Value::Null))
        .await;
    assert_eq!(initial, again);
    let mut read = list();
    read["arguments"]["batch_ref"] = initial["result"]["batch_ref"].clone();
    let listed = samples.call(&mut rig, 3, "list.json", read).await;
    samples
        .call(
            &mut rig,
            3,
            "open.json",
            open(&listed["structuredContent"]["messages"][0]["message_ref"]),
        )
        .await;
    let long = "A line of a long email.\n".repeat(4_000);
    rig.gmail.mailbox.lock().unwrap().replace_reply(
        0,
        json!({
            "id":archived,"threadId":"thread-1","internalDate":rig.clock.now_ms().to_string(),
            "labelIds":["INBOX"],"sender":SENDER,"toRecipients":[ADDRESS],
            "subject":SUBJECT,"plaintextBody":long,
        }),
    );
    let shortened = samples
        .call(
            &mut rig,
            3,
            "open-shortened.json",
            open(&listed["structuredContent"]["messages"][0]["message_ref"]),
        )
        .await;
    assert_eq!(shortened["structuredContent"]["text_shortened"], true);
    let mut stale = list();
    stale["arguments"]["revision"] = json!("6");
    samples.call(&mut rig, 3, "tool-refused.json", stale).await;

    rig.gmail
        .mailbox
        .lock()
        .unwrap()
        .set_labels(&archived, &["TRASH"]);
    samples
        .call(&mut rig, 2, "batch-changed.json", batch("7", Value::Null))
        .await;
    let mut discard = batch("7", Value::Null);
    discard["params"]["discard_batch_ref"] = initial["result"]["batch_ref"].clone();
    let replacement = samples
        .call(&mut rig, 2, "batch-discarded.json", discard)
        .await;
    assert_eq!(replacement["result"]["count"], 1);
    let position = replacement["result"]["position"].clone();
    samples
        .call(&mut rig, 2, "nothing.json", batch("7", position.clone()))
        .await;
    samples
        .call(
            &mut rig,
            2,
            "position-reset.json",
            batch("7", json!("foreign-position")),
        )
        .await;
    let with_gap = samples
        .call(&mut rig, 1, "state-gap.json", source_state("7"))
        .await;
    samples
        .call(
            &mut rig,
            1,
            "gap-seen.json",
            op(
                "mail.gap_seen",
                json!({"assignment_id":ASSIGNMENT,
        "expected_revision":"7","gap_id":with_gap["result"]["gap"]["gap_id"]}),
            ),
        )
        .await;

    rig.gmail
        .mailbox
        .lock()
        .unwrap()
        .set_server_offset(60 * MINUTE);
    rig.mail().look_once(START - 10 * MINUTE);
    samples
        .call(&mut rig, 1, "state-clock-wrong.json", source_state("7"))
        .await;
    rig.gmail.mailbox.lock().unwrap().set_server_offset(0);
    rig.gmail
        .mailbox
        .lock()
        .unwrap()
        .fail_call(0, CallError::PermissionMissing);
    rig.mail().look_once(START - 10 * MINUTE);
    samples
        .call(
            &mut rig,
            1,
            "state-permission-missing.json",
            source_state("7"),
        )
        .await;
    rig.gmail
        .mailbox
        .lock()
        .unwrap()
        .fail_call(0, CallError::SignInNeeded);
    rig.mail().look_once(START - 10 * MINUTE);
    samples
        .call(&mut rig, 1, "state-sign-in-here.json", source_state("7"))
        .await;
    rig.owner.state("residence", json!("elsewhere"));
    rig.owner.state("residence_revision", json!("1"));
    samples
        .call(
            &mut rig,
            1,
            "state-sign-in-elsewhere.json",
            source_state("7"),
        )
        .await;
    rig.owner.state("residence", json!("here"));
    rig.owner.state("residence_revision", json!("2"));
    rig.gmail
        .mailbox
        .lock()
        .unwrap()
        .fail_call(0, CallError::Quota);
    rig.mail().look_once(START - 10 * MINUTE);
    samples
        .call(&mut rig, 1, "state-limit-reached.json", source_state("7"))
        .await;
    rig.vault.0.lock().unwrap()["result"]["credentials"] = json!([]);
    assert!(rig.mail().refresh_once());
    samples
        .call(&mut rig, 1, "state-sign-in-removed.json", source_state("7"))
        .await;
    samples
        .call(&mut rig, 2, "not-now.json", batch("7", position))
        .await;

    edit_samples(&mut samples).await;
    samples.check();
}

async fn edit_samples(samples: &mut Samples) {
    for (disposition, file) in [
        ("accepted", "accepted.jsonl"),
        ("discard", "discard.jsonl"),
        ("expired", "expired.jsonl"),
    ] {
        let mut rig = Rig::new();
        rig.assign();
        rig.standard_binds().await;
        rig.clock.advance(MINUTE);
        rig.message();
        rig.gmail
            .mailbox
            .lock()
            .unwrap()
            .put("thread-2", json!({"sender":"other-sender@example.org"}));
        rig.mail().look_once(START);
        let old = body(&rig.call(2, batch("7", Value::Null)).await);
        assert_eq!(old["result"]["count"], 2);
        rig.clock.advance(MINUTE);
        let middle = rig.clock.now_ms();
        rig.clock.advance(MINUTE);
        let edited = rig.clock.now_ms();
        {
            let mut answer = rig.owner.access.lock().unwrap();
            let row = &mut answer["result"]["assignments"][0];
            row["revision"] = json!("9");
            row["effective_ms"] = json!(edited);
            row["history"] = json!([
                {"revision":"7","effective_ms":START,"until_ms":middle,"rule":{"all_new":true}},
                {"revision":"8","effective_ms":middle,"until_ms":edited,"rule":{"all_new":true}},
            ]);
            row["rule"] = json!({"from":[SENDER]});
        }
        assert!(rig.mail().refresh_once());
        let mut request = batch("9", Value::Null);
        if disposition == "expired" {
            rig.clock.advance(30 * 24 * 60 * MINUTE);
            let reply = body(&rig.call(2, request.clone()).await);
            assert_eq!(reply["result"]["state"]["code"], "position_reset");
            samples.capture(
                file,
                json!({"case":"expired-proof","request":request,"response":reply}),
            );
            continue;
        }
        if disposition == "accepted" {
            let reply = body(&rig.call(2, request.clone()).await);
            assert_eq!(reply["result"]["state"]["revision"], "7");
            samples.capture(
                "common.jsonl",
                json!({"case":"edited-twice","request":request,"response":reply}),
            );
            let mut wrong = request.clone();
            wrong["params"]["settle_previous"] = json!({"revision":"7","position":old["result"]["position"],
                "batch_ref":"batch-other","disposition":"discard"});
            let repeated = body(&rig.call(2, wrong.clone()).await);
            assert_eq!(reply, repeated);
            samples.capture(
                "common.jsonl",
                json!({"case":"wrong-old-reference","request":wrong,"response":repeated}),
            );
        }
        request["params"]["settle_previous"] = json!({"revision":"7","position":old["result"]["position"],
            "batch_ref":old["result"]["batch_ref"],"disposition":disposition});
        let case = if disposition == "accepted" {
            "delivered"
        } else {
            "withdrawn-or-closed"
        };
        let reply = body(&rig.call(2, request.clone()).await);
        assert_eq!(
            reply["result"]["outcome"],
            if disposition == "accepted" {
                "nothing"
            } else {
                "batch"
            }
        );
        if disposition == "discard" {
            assert_eq!(reply["result"]["count"], 1);
        }
        samples.capture(
            file,
            json!({"case":case,"request":request,"response":reply}),
        );
        let repeated = body(&rig.call(2, request.clone()).await);
        assert_eq!(repeated, reply);
        samples.capture(
            file,
            json!({"case":format!("{case}-repeat"),"request":request,"response":repeated}),
        );
        if disposition == "accepted" {
            let mut refused = request.clone();
            refused["params"]["settle_previous"]["disposition"] = json!("discard");
            let reply = body(&rig.call(2, refused.clone()).await);
            assert_eq!(reply["error"]["code"], "settlement_refused");
            samples.capture(
                file,
                json!({"case":"settlement-refused","request":refused,"response":reply}),
            );
        }
    }
}
