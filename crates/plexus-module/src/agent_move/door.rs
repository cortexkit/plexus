use cortexkit_role_agent_data::{
    errors::{ErrorBody, RefusalCode},
    Op,
};
use plexus_core::jcs::sha256_hex;
use plexus_core::storage::github_store::agent_move::{unavailable, MAX_BYTES};
use serde_json::{json, Value};
use std::{future::Future, path::Path, time::Duration};
use subc_client_rs::{CallError, CallOptions, SubcConsumer};
use subc_protocol::{BindIdentity, RouteTarget};
use tokio::sync::OnceCell;

const PEER_BOUND: Duration = Duration::from_secs(30);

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
    let bytes = hex::encode(body);
    let end = Some(body.len() as u64);
    let params = json!({"sessionRef":session,"fromOffset":0,"bytes":bytes});
    match peers.call(Target::Door, "session.admit", params).await {
        Ok(reply) if reply["durableOffset"].as_u64() == end => (),
        Err(error)
            if error.code.as_str() == "offset_mismatch"
                && error
                    .detail
                    .as_ref()
                    .and_then(|detail| detail["expectedOffset"].as_u64())
                    == end =>
        {
            let reply = peers
                .call(
                    Target::Door,
                    "session.read",
                    json!({"sessionRef":session,"fromOffset":0,"limit":body.len()}),
                )
                .await
                .map_err(|_| unavailable())?;
            if reply["streamEnd"].as_u64() != end || reply["bytes"].as_str() != Some(&bytes) {
                return Err(ErrorBody::new(
                    RefusalCode::ParticipantFailed,
                    "The previously admitted GitHub bot cut differs",
                ));
            }
        }
        _ => return Err(unavailable()),
    }
    cover(peers, session, body.len()).await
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
}

pub(super) async fn download(
    peers: &impl Peers,
    op: Op,
    session: String,
    cut: &str,
) -> Result<Option<Item>, ErrorBody> {
    let read_error = |mismatch| {
        ErrorBody::new(
            if mismatch && op == Op::Import {
                RefusalCode::DigestMismatch
            } else {
                RefusalCode::CutNotReady
            },
            "The sealed GitHub bot cut could not be verified",
        )
    };
    let wire = match peers
        .call(
            Target::Door,
            "session.read",
            json!({"sessionRef":session,"fromOffset":0,"limit":MAX_BYTES,"cutId":cut}),
        )
        .await
    {
        Ok(reply) => reply,
        Err(error) if error.code.as_str() == "cut_item_missing" => return Ok(None),
        Err(error) => {
            return Err(read_error(matches!(
                error.code.as_str(),
                "verify_failed" | "below_floor"
            )))
        }
    };
    let end = wire["streamEnd"]
        .as_u64()
        .filter(|len| *len > 0 && *len <= MAX_BYTES as u64)
        .ok_or_else(|| read_error(true))?;
    if wire["floor"].as_u64() != Some(0)
        || wire["fromOffset"].as_u64() != Some(0)
        || wire["endOffset"].as_u64() != Some(end)
    {
        return Err(read_error(true));
    }
    let body = wire["bytes"]
        .as_str()
        .filter(|text| {
            text.len() as u64 == 2 * end
                && text
                    .bytes()
                    .all(|byte| byte.is_ascii_digit() || matches!(byte, b'a'..=b'f'))
        })
        .and_then(|text| hex::decode(text).ok())
        .ok_or_else(|| read_error(true))?;
    let digest = sha256_hex(&body);
    if wire["digest"].as_str() != Some(&digest) {
        return Err(read_error(true));
    }
    Ok(Some(Item {
        session,
        body,
        digest,
    }))
}
