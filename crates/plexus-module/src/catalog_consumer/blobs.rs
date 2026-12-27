use super::{body, Package, Refusal};
use base64::{engine::general_purpose::STANDARD, Engine as _};
use plexus_core::jcs::sha256_hex;
use serde::Deserialize;
use serde_json::{json, Value};
use std::{future::Future, path::Path, time::Duration};
use subc_client_rs::{CallError, CallOptions, SubcConsumer};
use subc_protocol::{BindIdentity, ErrorBody, RouteTarget};
use tokio::sync::OnceCell;

const READ_BLOB: &str = "catalog.read_blob";
const READ_MEMBER: &str = "catalog.read_member";
const CHUNK_BYTES: u64 = 64 * 1024;
const DEFAULT_MEMBER_CHUNK_BYTES: u64 = 1024 * 1024;
const MAX_MANIFEST_BYTES: u64 = crate::MAX_REQUEST_BYTES as u64;
const PEER_BOUND: Duration = Duration::from_secs(3);

pub(crate) trait CatalogPeer: Sync {
    fn call(
        &self,
        method: &'static str,
        params: Value,
    ) -> impl Future<Output = Result<Value, Refusal>> + Send;
}

#[cfg(test)]
impl<F> CatalogPeer for F
where
    F: Fn(&'static str, Value) -> Result<Value, Refusal> + Sync,
{
    async fn call(&self, method: &'static str, params: Value) -> Result<Value, Refusal> {
        self(method, params)
    }
}

pub(super) struct Entorhinal<'a> {
    connection_file: Option<&'a Path>,
    consumer: OnceCell<SubcConsumer>,
}

impl<'a> Entorhinal<'a> {
    pub(super) fn new(connection_file: Option<&'a Path>) -> Self {
        Self {
            connection_file,
            consumer: OnceCell::new(),
        }
    }
    async fn exchange(&self, method: &'static str, params: Value) -> Result<Vec<u8>, CallError> {
        let consumer = self
            .consumer
            .get_or_try_init(|| async {
                let path = self.connection_file.ok_or_else(unavailable)?;
                tokio::time::timeout(PEER_BOUND, SubcConsumer::connect(path, Default::default()))
                    .await
                    .map_err(|_| unavailable())?
                    .map_err(|_| unavailable())
            })
            .await
            .map_err(|_| {
                CallError::Module(peer_error(
                    "catalog_read_failed",
                    "Entorhinal route unavailable",
                ))
            })?;
        consumer
            .call(
                RouteTarget::ManagementSurface {
                    module_id: "entorhinal".into(),
                },
                BindIdentity::new(crate::DEFAULT_MODULE_ID, "module"),
                catalog_request(method, params),
                CallOptions {
                    timeout: PEER_BOUND,
                    route_retry_deadline: PEER_BOUND,
                    ..Default::default()
                },
            )
            .await
    }

    pub(super) async fn call_with_refusal(
        &self,
        method: &'static str,
        params: Value,
    ) -> Result<Value, ErrorBody> {
        peer_reply(self.exchange(method, params).await)
    }
}

impl CatalogPeer for Entorhinal<'_> {
    async fn call(&self, method: &'static str, params: Value) -> Result<Value, Refusal> {
        catalog_reply(method, self.exchange(method, params).await)
    }
}

fn catalog_request(method: &'static str, params: Value) -> Vec<u8> {
    serde_json::to_vec(&json!({"method": method, "params": params})).expect("serialize JSON value")
}

pub(super) fn catalog_reply(
    method: &str,
    reply: Result<Vec<u8>, CallError>,
) -> Result<Value, Refusal> {
    peer_reply(reply).map_err(|error| {
        match error.code.as_str() {
            "catalog_read_failed" => unavailable(),
            "catalog_reply_malformed" => malformed(),
            code => operation_refusal(method, code),
        }
        .with_upstream(&error)
    })
}

fn peer_reply(reply: Result<Vec<u8>, CallError>) -> Result<Value, ErrorBody> {
    let reply = reply.map_err(|error| match error {
        CallError::Module(body) => body,
        _ => peer_error("catalog_read_failed", "Entorhinal route unavailable"),
    })?;
    let reply = serde_json::from_slice(&reply).map_err(|_| {
        peer_error(
            "catalog_reply_malformed",
            "Entorhinal returned malformed JSON",
        )
    })?;
    crate::role_lease::role_reply(reply)
}

fn peer_error(code: &str, message: &str) -> ErrorBody {
    ErrorBody {
        code: code.into(),
        message: message.into(),
        detail: None,
    }
}

fn unavailable() -> Refusal {
    Refusal::new("catalog_read_failed", "Entorhinal route unavailable")
        .with_why(plexus_core::causes::Why::PluginUnreadable)
}

fn peer_refusal(code: &str) -> Refusal {
    Refusal::new(
        "catalog_read_failed",
        format!(
            "Entorhinal refused the read ({})",
            crate::replies::diagnostic_label(code)
        ),
    )
    .with_why(plexus_core::causes::Why::PluginUnreadable)
}

fn operation_refusal(method: &str, code: &str) -> Refusal {
    if method == super::picks::CARD_STATUS && code == "card_not_found" {
        return Refusal::new(
            "card_not_found",
            "Entorhinal could not find the review card",
        );
    }
    if method == super::activation::ACK_ACTIVATION {
        match code {
            "activation_blocked" => {
                return Refusal::new(
                    "activation_blocked",
                    "Entorhinal refused to activate the generation",
                );
            }
            // A caller_forbidden ack is final for that generation id: this
            // consumer is not required for it, so there is nothing to retry.
            "caller_forbidden" => {
                return Refusal::new(
                    "caller_forbidden",
                    "Entorhinal refused the ack (caller_forbidden)",
                );
            }
            // The install set moved while the ack was in flight; the caller
            // re-reads it in the same pass.
            "invalid_transition" => {
                return Refusal::new(
                    "invalid_transition",
                    "Entorhinal refused the ack (invalid_transition)",
                );
            }
            "plan_stale" => {
                return Refusal::new("plan_stale", "Entorhinal refused the ack (plan_stale)");
            }
            _ => {}
        }
    }
    peer_refusal(code)
}

fn malformed() -> Refusal {
    Refusal::new(
        "catalog_read_failed",
        "Entorhinal returned a malformed chunk",
    )
    .with_why(plexus_core::causes::Why::PluginUnreadable)
}

pub(super) async fn manifest(
    package: &Package,
    peer: &impl CatalogPeer,
) -> Result<Vec<u8>, Refusal> {
    read(
        peer,
        READ_BLOB,
        json!({"sha256": package.manifest_sha256}),
        &package.manifest_sha256,
        None,
        MAX_MANIFEST_BYTES,
    )
    .await
}

pub(super) async fn archived_manifest(
    package: &Package,
    peer: &impl CatalogPeer,
) -> Result<Vec<u8>, Refusal> {
    read(
        peer,
        READ_MEMBER,
        json!({"archive_sha256": package.archive_sha256, "path": "ck.json"}),
        &package.manifest_sha256,
        None,
        MAX_MANIFEST_BYTES,
    )
    .await
}

pub(super) async fn read_member(
    package: &Package,
    file: &body::File<'_>,
    limit: u64,
    peer: &impl CatalogPeer,
) -> Result<Vec<u8>, Refusal> {
    read_archive_member(&package.archive_sha256, file, limit, peer).await
}

pub(super) async fn read_archive_member(
    archive_sha256: &str,
    file: &body::File<'_>,
    limit: u64,
    peer: &impl CatalogPeer,
) -> Result<Vec<u8>, Refusal> {
    read(
        peer,
        READ_MEMBER,
        json!({"archive_sha256": archive_sha256, "path": file.path}),
        file.sha256,
        Some(file.bytes),
        limit,
    )
    .await
}

#[derive(Deserialize)]
struct Chunk {
    bytes: String,
    offset: u64,
    total: u64,
}

impl Chunk {
    fn decode(&self, offset: u64, length: u64) -> Result<Vec<u8>, Refusal> {
        if self.offset != offset {
            return Err(malformed());
        }
        let len = self
            .total
            .checked_sub(offset)
            .ok_or_else(malformed)?
            .min(length) as usize;
        if self.bytes.len() != len.div_ceil(3) * 4 {
            return Err(malformed());
        }
        let decoded = STANDARD.decode(&self.bytes).map_err(|_| malformed())?;
        if decoded.len() != len {
            return Err(malformed());
        }
        Ok(decoded)
    }
}

async fn read(
    peer: &impl CatalogPeer,
    method: &'static str,
    mut params: Value,
    digest: &str,
    expected_size: Option<u64>,
    limit: u64,
) -> Result<Vec<u8>, Refusal> {
    if !valid_digest(digest) {
        let refusal = Refusal::new("manifest_invalid", "expected a lowercase SHA-256 digest");
        return Err(if expected_size.is_some() {
            refusal.with_why(plexus_core::causes::Why::PluginInvalid)
        } else {
            refusal
        });
    }
    let mut bytes = Vec::new();
    let mut total = expected_size;
    loop {
        let offset = bytes.len() as u64;
        let length = if method == READ_MEMBER && offset == 0 {
            // With no range, Entorhinal starts at zero and serves up to 1 MiB.
            DEFAULT_MEMBER_CHUNK_BYTES
        } else {
            params["offset"] = json!(offset);
            params["length"] = json!(CHUNK_BYTES);
            CHUNK_BYTES
        };
        let reply = peer.call(method, params.clone()).await?;
        let chunk: Chunk = serde_json::from_value(reply).map_err(|_| malformed())?;
        if chunk.total > limit {
            return Err(Refusal::new(
                "catalog_read_failed",
                format!("catalog file exceeds {limit} bytes"),
            )
            .with_why(plexus_core::causes::Why::PluginInvalid));
        }
        if total.is_some_and(|total| total != chunk.total) {
            return Err(malformed().with_why(plexus_core::causes::Why::PluginDamaged));
        }
        bytes.extend_from_slice(&chunk.decode(offset, length)?);
        if bytes.len() as u64 == chunk.total {
            break;
        }
        total = Some(chunk.total);
    }
    if sha256_hex(&bytes) != digest {
        return Err(Refusal::new(
            "sha_mismatch",
            "catalog file does not match its signed SHA-256 digest",
        )
        .with_why(plexus_core::causes::Why::PluginDamaged));
    }
    Ok(bytes)
}

pub(super) fn valid_digest(digest: &str) -> bool {
    digest.len() == 64
        && digest
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
}

#[cfg(test)]
mod tests;
