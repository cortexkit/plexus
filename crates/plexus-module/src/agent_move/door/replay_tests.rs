use super::*;
use std::{
    collections::{BTreeSet, VecDeque},
    fs,
    path::PathBuf,
    sync::Mutex,
};

const CUT_PAGE: &str = "read-cut-page.json";
const CUT_ITEM_MISSING: &str = "read-cut-item-missing.json";

#[derive(Clone, Copy)]
enum CutOutcome {
    Retry,
    Stop,
}

const CUT_REFUSALS: &[(&str, CutOutcome)] = &[
    ("read-cut-closed-aborted.json", CutOutcome::Stop),
    ("read-cut-closed-released.json", CutOutcome::Stop),
    ("read-cut-closed-source-aborted.json", CutOutcome::Stop),
    ("read-cut-digest-mismatch.json", CutOutcome::Stop),
    ("read-cut-import-pending.json", CutOutcome::Retry),
    (CUT_ITEM_MISSING, CutOutcome::Stop),
    // The door also uses this code when a hub cut is not yet readable.
    // The move contract retries that publication lag within the current step.
    ("read-cut-not-published.json", CutOutcome::Retry),
    ("read-cut-range-not-local.json", CutOutcome::Stop),
    ("read-cut-takeover-closed.json", CutOutcome::Stop),
];

const PREFIX_READS: &[(&str, Result<(), RefusalCode>)] = &[
    ("read-mid-stream.json", Ok(())),
    ("read-below-floor.json", Err(RefusalCode::Unavailable)),
    ("read-end.json", Err(RefusalCode::ParticipantFailed)),
    ("read-out-of-range.json", Err(RefusalCode::Unavailable)),
];

const UNUSED: &[&str] = &[
    // The move client doesn't call the retention methods.
    "checkpoint-no-cloud.json",
    "discard-local-floor.json",
    "trim-no-cloud.json",
    // The sealed read supplies the digest; the client doesn't call session.digest.
    "digest-below-floor.json",
    "digest-durable-end.json",
    "digest-earlier-end.json",
    "digest-empty.json",
    "digest-out-of-range.json",
    "digest-unindexed.json",
    // The move code derives session references and bounds read limits to 1 MiB.
    "read-invalid-session.json",
    "read-too-large.json",
];

fn fixtures() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/engram-session-door-v1")
}

fn load(file: &str) -> Value {
    let bytes = fs::read(fixtures().join(file)).unwrap_or_else(|error| panic!("{file}: {error}"));
    serde_json::from_slice(&bytes).unwrap_or_else(|error| panic!("{file}: {error}"))
}

#[test]
fn tagged_bytes_and_sample_classifications_match_the_fixture_directory() {
    let root = fixtures();
    let classified: BTreeSet<_> = CUT_REFUSALS
        .iter()
        .map(|(file, _)| *file)
        .chain(PREFIX_READS.iter().map(|(file, _)| *file))
        .chain(UNUSED.iter().copied())
        .chain([CUT_PAGE, "README.md"])
        .collect();
    let files: BTreeSet<_> = fs::read_dir(&root)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .filter(|file| file != "SHA256SUMS")
        .collect();
    assert_eq!(
        files.iter().map(String::as_str).collect::<BTreeSet<_>>(),
        classified,
        "every recorded sample needs an explicit classification"
    );

    let manifest = fs::read(root.join("SHA256SUMS")).unwrap();
    assert_eq!(
        sha256_hex(&manifest),
        "a497aa62e96fe3d052c5b5893d2abd13c59f650afbfecc8a22d40bf051245ed7",
        "Backup and Restore tag engram-session-door-v1.2 SHA256SUMS"
    );
    let covered: BTreeSet<_> = std::str::from_utf8(&manifest)
        .unwrap()
        .lines()
        .map(|line| {
            let (digest, file) = line.split_once("  ").unwrap();
            assert_eq!(
                sha256_hex(&fs::read(root.join(file)).unwrap()),
                digest,
                "{file}"
            );
            file
        })
        .collect();
    assert_eq!(
        covered, classified,
        "every classified file must be byte-pinned"
    );
}

fn decode_recorded_reply(reply: Value) -> Result<Value, ErrorBody> {
    let bytes = serde_json::to_vec(&reply).unwrap();
    if reply.get("code").is_some() {
        let body = serde_json::from_slice::<subc_protocol::ErrorBody>(&bytes).unwrap();
        decode_reply(Err(CallError::Module(body)))
    } else {
        decode_reply(Ok(bytes))
    }
}

struct Replay<'a> {
    file: &'a str,
    request: &'a Value,
    replies: Mutex<VecDeque<Value>>,
}

impl<'a> Replay<'a> {
    fn new(file: &'a str, sample: &'a Value, replies: impl IntoIterator<Item = Value>) -> Self {
        Self {
            file,
            request: &sample["request"],
            replies: Mutex::new(replies.into_iter().collect()),
        }
    }

    fn assert_drained(&self) {
        assert!(
            self.replies.lock().unwrap().is_empty(),
            "{}: unused reply",
            self.file
        );
    }
}

impl Peers for Replay<'_> {
    async fn call(
        &self,
        target: Target,
        method: &'static str,
        params: Value,
    ) -> Result<Value, ErrorBody> {
        assert!(
            matches!(target, Target::Door),
            "{}: wrong target",
            self.file
        );
        assert_eq!(
            self.request["method"].as_str(),
            Some(method),
            "{}",
            self.file
        );
        let names = |value: &Value| {
            value
                .as_object()
                .unwrap()
                .keys()
                .cloned()
                .collect::<BTreeSet<_>>()
        };
        assert_eq!(
            names(&params),
            names(&self.request["params"]),
            "{}",
            self.file
        );
        let reply = self
            .replies
            .lock()
            .unwrap()
            .pop_front()
            .unwrap_or_else(|| panic!("{}: unexpected {method}", self.file));
        decode_recorded_reply(reply)
    }
}

fn synthetic_page(sample: &Value, offset: u64, bytes: &[u8]) -> Value {
    let mut reply = sample["reply"].clone();
    reply["result"]["fromOffset"] = json!(offset);
    reply["result"]["endOffset"] = json!(offset + bytes.len() as u64);
    reply["result"]["bytes"] = json!(hex::encode(bytes));
    reply
}

fn cut_request(sample: &Value) -> (String, &str) {
    let params = &sample["request"]["params"];
    (
        params["sessionRef"].as_str().unwrap().to_owned(),
        params["cutId"].as_str().unwrap(),
    )
}

#[tokio::test]
async fn cut_page_yields_data_and_the_downloader_completes_the_stream() {
    let sample = load(CUT_PAGE);
    let offset = sample["request"]["params"]["fromOffset"].as_u64().unwrap();
    let wire = decode_recorded_reply(sample["reply"].clone()).unwrap();
    let page = decode_page(&wire, offset, Op::Import).unwrap();
    assert_eq!(page.bytes, b"cde");
    assert_eq!(page.end, 5);
    assert_eq!(page.header.stream_end, 7);

    // The recording covers just the middle page. Supply its neighbors so the
    // real downloader sends the cut-bound request and verifies the whole item.
    let replay = Replay::new(
        CUT_PAGE,
        &sample,
        [
            synthetic_page(&sample, 0, b"ab"),
            sample["reply"].clone(),
            synthetic_page(&sample, 5, b"fg"),
        ],
    );
    let (session, cut) = cut_request(&sample);
    let item = download(&replay, Op::Import, session.clone(), cut)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(item.session, session);
    assert_eq!(item.body, b"abcdefg");
    assert_eq!(
        item.digest,
        "7d1a54127b222502f5b79b5fb0803061152a44f92b37e23c6527baf665d4da9a"
    );
    assert_eq!(item.source_cut, None);
    replay.assert_drained();
}

#[tokio::test]
async fn cut_refusals_tell_import_and_diverged_to_retry_or_stop() {
    let page = load(CUT_PAGE);
    for &(file, outcome) in CUT_REFUSALS {
        let sample = load(file);
        let (session, cut) = cut_request(&sample);
        for op in [Op::Import, Op::Diverged] {
            // The samples record refusals at offset 2. A synthetic opening page
            // gets download there, where a missing item is treated as an error.
            let replay = Replay::new(
                file,
                &sample,
                [synthetic_page(&page, 0, b"ab"), sample["reply"].clone()],
            );
            let Err(error) = download(&replay, op, session.clone(), cut).await else {
                panic!("{file} {}: expected a refusal", op.method());
            };
            let expected = match outcome {
                CutOutcome::Retry => RefusalCode::CutNotReady,
                CutOutcome::Stop if op == Op::Import => RefusalCode::DigestMismatch,
                CutOutcome::Stop => RefusalCode::InvalidRequest,
            };
            assert_eq!(error.code, expected, "{file} {}", op.method());
            replay.assert_drained();
        }
    }
}

#[tokio::test]
async fn missing_cut_item_on_the_first_read_means_there_is_no_stream() {
    let sample = load(CUT_ITEM_MISSING);
    let (session, cut) = cut_request(&sample);
    for op in [Op::Import, Op::Diverged] {
        let replay = Replay::new(CUT_ITEM_MISSING, &sample, [sample["reply"].clone()]);
        assert!(download(&replay, op, session.clone(), cut)
            .await
            .unwrap()
            .is_none());
        replay.assert_drained();
    }
}

#[tokio::test]
async fn unbound_reads_confirm_or_refuse_the_previously_admitted_record() {
    for (file, expected) in PREFIX_READS {
        let sample = load(file);
        let replay = Replay::new(file, &sample, [sample["reply"].clone()]);
        let params = &sample["request"]["params"];
        let session = params["sessionRef"].as_str().unwrap();
        let offset = params["fromOffset"].as_u64().unwrap() as usize;
        let end = offset + 3;
        // Upload only checks nonempty records that admit reported as durable.
        // EOF and out-of-range replies would contradict that earlier report.
        let result =
            verify_admitted_record(&replay, session, offset..end, "636465", end as u64, 11)
                .await
                .map_err(|error| error.code);
        assert_eq!(&result, expected, "{file}");
        replay.assert_drained();
    }
}
