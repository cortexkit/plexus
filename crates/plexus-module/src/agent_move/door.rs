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
            .await
            .map_err(|error| match error {
                CallError::Module(body) => {
                    let mut error =
                        ErrorBody::new(RefusalCode::from_code(&body.code), body.message);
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
                let reply = peers
                    .call(
                        Target::Door,
                        "session.read",
                        json!({"sessionRef":session,"fromOffset":offset,"limit":record.len()}),
                    )
                    .await
                    .map_err(|_| unavailable())?;
                if reply["fromOffset"].as_u64() != Some(offset as u64)
                    || reply["endOffset"].as_u64() != Some(end as u64)
                    || !reply["streamEnd"]
                        .as_u64()
                        .is_some_and(|len| len >= durable && len <= body.len() as u64)
                    || reply["bytes"].as_str() != Some(bytes.as_str())
                {
                    return Err(different_prefix());
                }
            }
            _ => return Err(unavailable()),
        }
        offset = end;
    }
    cover(peers, session, body.len()).await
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

pub(super) async fn download(
    peers: &impl Peers,
    op: Op,
    session: String,
    cut: &str,
) -> Result<Option<Item>, ErrorBody> {
    let read_error = || {
        ErrorBody::new(
            if op == Op::Import {
                RefusalCode::DigestMismatch
            } else {
                RefusalCode::InvalidRequest
            },
            "The sealed GitHub bot cut could not be verified",
        )
    };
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
                | "cut_item_missing" => return Err(read_error()),
                _ => return Err(unavailable()),
            },
        };
        let stream_end = wire["streamEnd"].as_u64().ok_or_else(read_error)?;
        let page_end = wire["endOffset"]
            .as_u64()
            .filter(|end| {
                *end > offset && *end <= stream_end && *end - offset <= MAX_RECORD_BYTES as u64
            })
            .ok_or_else(read_error)?;
        if wire["floor"].as_u64() != Some(0) || wire["fromOffset"].as_u64() != Some(offset) {
            return Err(read_error());
        }
        let midstate = wire["midstate"].as_object().ok_or_else(read_error)?;
        let digest = wire["digest"]
            .as_str()
            .filter(|d| d.len() == 64 && lowercase_hex(d))
            .ok_or_else(read_error)?;
        let source = match wire.get("sourceCutId") {
            None => None,
            Some(source) => Some(
                source
                    .as_str()
                    .filter(|id| id.len() == 32 && lowercase_hex(id))
                    .ok_or_else(read_error)?,
            ),
        };
        let current = (
            stream_end,
            digest.to_owned(),
            source.map(str::to_owned),
            midstate.clone(),
        );
        if header.get_or_insert_with(|| current.clone()) != &current {
            return Err(read_error());
        }
        let bytes = wire["bytes"]
            .as_str()
            .filter(|text| text.len() as u64 == 2 * (page_end - offset) && lowercase_hex(text))
            .and_then(|text| hex::decode(text).ok())
            .ok_or_else(read_error)?;
        body.try_reserve(bytes.len()).map_err(|_| unavailable())?;
        body.extend(bytes);
        if page_end == stream_end {
            if sha256_hex(&body) != digest {
                return Err(read_error());
            }
            return Ok(Some(Item {
                session,
                body,
                digest: digest.into(),
                source_cut: source.map(str::to_owned),
            }));
        }
    }
}

fn lowercase_hex(text: &str) -> bool {
    text.bytes()
        .all(|byte| byte.is_ascii_digit() || matches!(byte, b'a'..=b'f'))
}
