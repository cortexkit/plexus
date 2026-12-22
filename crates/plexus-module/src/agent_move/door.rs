use cortexkit_role_agent_data::{
    errors::{ErrorBody, RefusalCode},
    Op,
};
use plexus_core::jcs::sha256_hex;
use plexus_core::storage::github_store::agent_move::unavailable;
use serde_json::{json, Value};
use std::{future::Future, path::Path, time::Duration};
use subc_client_rs::{CallError, CallOptions, SubcConsumer};
use subc_protocol::{BindIdentity, RouteTarget};
use tokio::sync::OnceCell;

#[cfg(test)]
mod replay_tests;

const PEER_BOUND: Duration = Duration::from_secs(30);
const MAX_RECORD_BYTES: usize = 1_048_576;

#[derive(Clone, Copy)]
pub(super) enum Target {
    Door,
    Vault,
    Driver,
}

pub(super) trait Peers: Sync {
    fn call(
        &self,
        target: Target,
        method: &'static str,
        params: Value,
    ) -> impl Future<Output = Result<Value, ErrorBody>> + Send;
}

pub(super) struct Local<'a> {
    path: Option<&'a Path>,
    consumer: OnceCell<SubcConsumer>,
}

impl<'a> Local<'a> {
    pub(super) fn new(path: Option<&'a Path>) -> Self {
        Self {
            path,
            consumer: OnceCell::new(),
        }
    }
}

impl Peers for Local<'_> {
    async fn call(
        &self,
        target: Target,
        method: &'static str,
        params: Value,
    ) -> Result<Value, ErrorBody> {
        let target = match target {
            Target::Door => RouteTarget::InternalService {
                module_id: "engram".into(),
                service_id: "session-door".into(),
            },
            Target::Vault => RouteTarget::ManagementSurface {
                module_id: plexus_core::credentials::CLAUSTRUM_MODULE_ID.into(),
            },
            Target::Driver => RouteTarget::ManagementSurface {
                module_id: "entorhinal".into(),
            },
        };
        let consumer = self
            .consumer
            .get_or_try_init(|| async {
                let path = self.path.ok_or_else(unavailable)?;
                tokio::time::timeout(PEER_BOUND, SubcConsumer::connect(path, Default::default()))
                    .await
                    .map_err(|_| unavailable())?
                    .map_err(|_| unavailable())
            })
            .await?;
        let body = serde_json::to_vec(&json!({"method":method,"params":params}))
            .expect("serialize move call");
        let reply = consumer
            .call(
                target,
                BindIdentity::new(crate::DEFAULT_MODULE_ID, "module"),
                body,
                CallOptions {
                    timeout: PEER_BOUND,
                    route_retry_deadline: PEER_BOUND,
                    ..Default::default()
                },
            )
            .await;
        decode_reply(reply)
    }
}

fn decode_reply(reply: Result<Vec<u8>, CallError>) -> Result<Value, ErrorBody> {
    let reply = reply.map_err(|error| match error {
        CallError::Module(body) => {
            let mut error = ErrorBody::new(RefusalCode::from_code(&body.code), body.message);
            error.detail = body.detail;
            error
        }
        _ => unavailable(),
    })?;
    let mut wire: Value = serde_json::from_slice(&reply).map_err(|_| unavailable())?;
    wire.as_object_mut()
        .and_then(|object| object.remove("result"))
        .filter(Value::is_object)
        .ok_or_else(unavailable)
}

pub(super) async fn upload(
    peers: &impl Peers,
    session: &str,
    body: &[u8],
) -> Result<(), ErrorBody> {
    let mut offset = 0;
    for record in body.chunks(MAX_RECORD_BYTES) {
        let bytes = hex::encode(record);
        let end = offset + record.len();
        let params = json!({"sessionRef":session,"fromOffset":offset,"bytes":bytes});
        match peers.call(Target::Door, "session.admit", params).await {
            Ok(reply) if reply["durableOffset"].as_u64() == Some(end as u64) => (),
            Err(error) if error.code.as_str() == "offset_mismatch" => {
                let expected = error
                    .detail
                    .as_ref()
                    .and_then(|detail| detail["expectedOffset"].as_u64());
                let Some(durable) =
                    expected.filter(|prior| *prior >= end as u64 && *prior <= body.len() as u64)
                else {
                    return Err(different_prefix());
                };
                verify_admitted_record(peers, session, offset..end, &bytes, durable, body.len())
                    .await?;
            }
            _ => return Err(unavailable()),
        }
        offset = end;
    }
    cover(peers, session, body.len()).await
}

async fn verify_admitted_record(
    peers: &impl Peers,
    session: &str,
    range: std::ops::Range<usize>,
    bytes: &str,
    durable: u64,
    body_len: usize,
) -> Result<(), ErrorBody> {
    let reply = peers
        .call(
            Target::Door,
            "session.read",
            json!({"sessionRef":session,"fromOffset":range.start,"limit":range.len()}),
        )
        .await
        .map_err(|_| unavailable())?;
    if reply["fromOffset"].as_u64() != Some(range.start as u64)
        || reply["endOffset"].as_u64() != Some(range.end as u64)
        || !reply["streamEnd"]
            .as_u64()
            .is_some_and(|len| len >= durable && len <= body_len as u64)
        || reply["bytes"].as_str() != Some(bytes)
    {
        return Err(different_prefix());
    }
    Ok(())
}

fn different_prefix() -> ErrorBody {
    ErrorBody::new(
        RefusalCode::ParticipantFailed,
        "The previously admitted GitHub bot cut differs",
    )
}

pub(super) async fn cover(peers: &impl Peers, session: &str, len: usize) -> Result<(), ErrorBody> {
    let result = peers
        .call(Target::Door, "session.cover", json!({"sessionRef":session}))
        .await
        .map_err(|_| unavailable())?;
    let end = len as u64;
    if result["durableOffset"].as_u64() != Some(end)
        || match result["cloudBackup"].as_bool() {
            Some(false) => false,
            Some(true) => result["cloudOffset"].as_u64().unwrap_or(0) < end,
            None => true,
        }
    {
        return Err(unavailable());
    }
    Ok(())
}

pub(super) struct Item {
    pub session: String,
    pub body: Vec<u8>,
    pub digest: String,
    pub source_cut: Option<String>,
}

#[derive(PartialEq)]
struct Header {
    stream_end: u64,
    digest: String,
    source_cut: Option<String>,
    midstate: serde_json::Map<String, Value>,
}

struct Page {
    end: u64,
    header: Header,
    bytes: Vec<u8>,
}

fn read_error(op: Op) -> ErrorBody {
    ErrorBody::new(
        if op == Op::Import {
            RefusalCode::DigestMismatch
        } else {
            RefusalCode::InvalidRequest
        },
        "The sealed GitHub bot cut could not be verified",
    )
}

pub(super) async fn download(
    peers: &impl Peers,
    op: Op,
    session: String,
    cut: &str,
) -> Result<Option<Item>, ErrorBody> {
    let mut body = Vec::new();
    let mut header = None;
    loop {
        let offset = body.len() as u64;
        let wire = match peers.call(Target::Door, "session.read",
            json!({"sessionRef":session,"fromOffset":offset,"limit":MAX_RECORD_BYTES,"cutId":cut})).await {
            Ok(reply) => reply,
            Err(error) => match error.code.as_str() {
                "cut_item_missing" if offset == 0 => return Ok(None),
                "cut_import_pending" | "cut_not_published" => return Err(ErrorBody::new(
                    RefusalCode::CutNotReady, "The sealed GitHub bot cut is not ready to read")),
                "cut_takeover_closed" | "cut_digest_mismatch" | "cut_range_not_local"
                | "offset_out_of_range" | "verify_failed" | "below_floor"
                | "cut_item_missing" => return Err(read_error(op)),
                _ => return Err(unavailable()),
            },
        };
        let page = decode_page(&wire, offset, op)?;
        if header.as_ref().is_some_and(|prior| prior != &page.header) {
            return Err(read_error(op));
        }
        body.try_reserve(page.bytes.len())
            .map_err(|_| unavailable())?;
        body.extend(page.bytes);
        if page.end == page.header.stream_end {
            if sha256_hex(&body) != page.header.digest {
                return Err(read_error(op));
            }
            return Ok(Some(Item {
                session,
                body,
                digest: page.header.digest,
                source_cut: page.header.source_cut,
            }));
        }
        header.get_or_insert(page.header);
    }
}

fn decode_page(wire: &Value, offset: u64, op: Op) -> Result<Page, ErrorBody> {
    let invalid = || read_error(op);
    let stream_end = wire["streamEnd"].as_u64().ok_or_else(invalid)?;
    let end = wire["endOffset"]
        .as_u64()
        .filter(|end| {
            *end > offset && *end <= stream_end && *end - offset <= MAX_RECORD_BYTES as u64
        })
        .ok_or_else(invalid)?;
    if wire["floor"].as_u64() != Some(0) || wire["fromOffset"].as_u64() != Some(offset) {
        return Err(invalid());
    }
    let midstate = wire["midstate"].as_object().ok_or_else(invalid)?;
    let digest = wire["digest"]
        .as_str()
        .filter(|d| d.len() == 64 && lowercase_hex(d))
        .ok_or_else(invalid)?;
    let source_cut = match wire.get("sourceCutId") {
        None => None,
        Some(source) => Some(
            source
                .as_str()
                .filter(|id| id.len() == 32 && lowercase_hex(id))
                .ok_or_else(invalid)?
                .to_owned(),
        ),
    };
    let bytes = wire["bytes"]
        .as_str()
        .filter(|text| text.len() as u64 == 2 * (end - offset) && lowercase_hex(text))
        .and_then(|text| hex::decode(text).ok())
        .ok_or_else(invalid)?;
    Ok(Page {
        end,
        header: Header {
            stream_end,
            digest: digest.into(),
            source_cut,
            midstate: midstate.clone(),
        },
        bytes,
    })
}

fn lowercase_hex(text: &str) -> bool {
    text.bytes()
        .all(|byte| byte.is_ascii_digit() || matches!(byte, b'a'..=b'f'))
}
