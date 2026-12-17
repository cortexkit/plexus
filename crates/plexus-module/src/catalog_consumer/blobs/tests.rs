use super::*;

const MEMBER_RECORDS: &str = include_str!("../../../tests/fixtures/catalog-member-v1/records.json");
const MEMBER_BYTES: &[u8] = b"Read me.\n";

#[derive(Deserialize)]
struct MemberRecord {
    case: String,
    request_bytes: String,
    outcome: String,
    reply_bytes: String,
}

fn record(case: &str) -> MemberRecord {
    serde_json::from_str::<Vec<MemberRecord>>(MEMBER_RECORDS)
        .unwrap()
        .into_iter()
        .find(|record| record.case == case)
        .unwrap_or_else(|| panic!("missing member fixture: {case}"))
}

impl MemberRecord {
    fn reply(&self) -> Result<Vec<u8>, CallError> {
        match self.outcome.as_str() {
            "response" => Ok(self.reply_bytes.as_bytes().to_vec()),
            // The fixture stores the handler error body, which this test parses into a `CallError::Module`.
            "error" => Err(CallError::Module(
                serde_json::from_str(&self.reply_bytes).unwrap(),
            )),
            outcome => panic!("unexpected member fixture outcome: {outcome}"),
        }
    }
}

async fn read_fixture_member(record: MemberRecord) -> Result<Vec<u8>, Refusal> {
    let request: Value = serde_json::from_str(&record.request_bytes).unwrap();
    let package = Package {
        name: "member-fixture".into(),
        kind: "skill".into(),
        version: Value::Null,
        manifest_sha256: String::new(),
        archive_sha256: request["params"]["archive_sha256"].as_str().unwrap().into(),
    };
    let file = body::File {
        path: request["params"]["path"].as_str().unwrap(),
        sha256: &sha256_hex(MEMBER_BYTES),
        bytes: MEMBER_BYTES.len() as u64,
    };
    let peer = |method, params| {
        let actual: Value = serde_json::from_slice(&catalog_request(method, params)).unwrap();
        assert_eq!(actual, request, "{} request", record.case);
        catalog_reply(READ_MEMBER, record.reply())
    };
    read_member(&package, &file, MAX_MANIFEST_BYTES, &peer).await
}

#[tokio::test]
async fn published_whole_member_request_and_reply() {
    assert_eq!(
        read_fixture_member(record("whole_member")).await.unwrap(),
        MEMBER_BYTES
    );
}

#[test]
fn published_member_chunk_decodes_requested_range() {
    let response = catalog_reply(READ_MEMBER, record("member_chunk").reply()).unwrap();
    let chunk: Chunk = serde_json::from_value(response).unwrap();
    assert_eq!(chunk.offset, 5);
    assert_eq!(chunk.total, MEMBER_BYTES.len() as u64);
    assert_eq!(chunk.decode(5, 2).unwrap(), b"me");
}

#[tokio::test]
async fn published_member_refusals_name_entorhinal_codes() {
    for code in ["member_not_found", "catalog_consumer_required"] {
        let refusal = read_fixture_member(record(code)).await.unwrap_err();
        assert_eq!(refusal.code, "catalog_read_failed");
        assert_eq!(
            refusal.detail,
            format!("Entorhinal refused the read ({code})")
        );
    }
}

#[test]
fn card_status_only_treats_card_not_found_as_a_missing_card() {
    for (code, expected) in [
        ("card_not_found", "card_not_found"),
        ("unavailable", "catalog_read_failed"),
    ] {
        let body = json!({"code":code,"message":"Entorhinal refused card status"});
        let error_frame = CallError::Module(serde_json::from_value(body.clone()).unwrap());
        let envelope = serde_json::to_vec(&json!({"error":body})).unwrap();
        for reply in [Err(error_frame), Ok(envelope)] {
            assert_eq!(
                catalog_reply(crate::catalog_consumer::picks::CARD_STATUS, reply)
                    .unwrap_err()
                    .code,
                expected
            );
        }
    }
}

#[test]
fn use_report_keeps_the_stale_refusal_from_either_wire_error_path() {
    let vectors: Vec<Value> = serde_json::from_str(include_str!(
        "../../../tests/fixtures/catalog-use-v1/served.json"
    ))
    .unwrap();
    let vector = vectors
        .iter()
        .find(|vector| vector["case"] == "stale-incarnation")
        .unwrap();
    let frame = CallError::Module(serde_json::from_value(vector["error"].clone()).unwrap());
    let envelope = serde_json::to_vec(&json!({"error": vector["error"]})).unwrap();
    for reply in [Err(frame), Ok(envelope)] {
        let refusal = peer_reply(reply).unwrap_err();
        assert_eq!(refusal.code, "use_stale");
        assert_eq!(refusal.detail.as_ref(), Some(&vector["error"]["detail"]));
    }
}
