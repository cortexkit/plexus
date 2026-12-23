//! Service Connections' agent-data participant. Only the daemon-stamped move
//! driver reaches this internal service; no tool can initiate a bot transfer.

mod door;
#[cfg(test)]
mod tests;

use super::*;
use cortexkit_role_agent_data::{
    busy::BusyReply,
    describe::{self, DescribeReply, Formats, Store},
    diverged::{DivergedEntry, DivergedReply, DivergedState},
    errors::{
        BusyDetail, BusyRef, Detail, ErrorBody, IncompatibleVersionDetail, ParticipantFailedDetail,
        RefusalCode,
    },
    export::{ExportReply, ExportedItem},
    import::{ImportReply, ImportedItem},
    prepare::{PrepareReply, PreparedItem},
    request::Request,
    status::StatusReply,
    Op,
};
use door::{Peers, Target};
use plexus_core::storage::github_store::agent_move::{
    session_ref, unavailable, Document, DocumentError, Work, FORMAT,
};
use serde::{Deserialize, Serialize};

pub(super) fn provider_role() -> subc_protocol::manifest::ProviderRole {
    subc_protocol::manifest::ProviderRole::InternalService {
        service_id: cortexkit_role_agent_data::SERVICE_ID.into(),
        transport: subc_protocol::manifest::InternalTransport::Bulk,
        agent_facing: false,
        operations: cortexkit_role_agent_data::REQUIRED_OPS
            .iter()
            .map(|op| (*op).into())
            .collect(),
    }
}

pub(super) fn caller_error() -> subc_protocol::ErrorBody {
    subc_protocol::ErrorBody {
        code: "caller_forbidden".into(),
        message: "Only Agents and Projects may move the GitHub bot".into(),
        detail: None,
    }
}

pub(super) fn admitted(principal: Option<&Principal>) -> bool {
    matches!(principal, Some(Principal::Reserved { module_id })
        if cortexkit_role_agent_data::caller_admitted(&format!("reserved:{module_id}")))
}

pub(super) async fn serve(
    state: &Arc<ModuleState>,
    writer: &mpsc::Sender<Frame>,
    frame: &Frame,
) -> Result<(), ModuleError> {
    let peers = door::Local::new(state.runtime.catalog_consumer_connection_file.as_deref());
    let result = dispatch_live(state, &peers, &frame.body)
        .await
        .map(|body| json!({"result":body}))
        .map_err(|error| subc_protocol::ErrorBody {
            code: error.code.as_str().into(),
            message: error.message,
            detail: error.detail,
        });
    connections_app::reply(writer, frame, result).await
}

async fn dispatch_live(
    state: &Arc<ModuleState>,
    peers: &impl Peers,
    body: &[u8],
) -> Result<Value, ErrorBody> {
    let result = dispatch(state.store(), peers, body).await?;
    let envelope: Envelope = serde_json::from_slice(body).expect("dispatch decoded the envelope");
    if envelope.method == Op::Activate.method() || envelope.method == Op::Abort.method() {
        crate::bot_setup::move_settled(state);
    }
    // Either reply can settle a lost activation reply in the driver. Repair
    // an installed cut's router entry before reporting that it is ready.
    let activating =
        envelope.method == Op::Activate.method() || envelope.method == Op::Status.method();
    if activating || envelope.method == Op::Release.method() {
        let cut = envelope.params["cutId"]
            .as_str()
            .expect("dispatch validated the cut")
            .to_owned();
        let candidate = with_store(state.store(), {
            let cut = cut.clone();
            move |store| store.github_move_transport(&cut, activating)
        })
        .await?;
        if let Some((_, connection, _)) = candidate {
            reconcile_transport(state, cut, connection, activating).await?;
        }
    }
    Ok(result)
}

async fn reconcile_transport(
    state: &Arc<ModuleState>,
    cut: String,
    connection: String,
    activating: bool,
) -> Result<(), ErrorBody> {
    let lock = move_lock(MoveLock::Transport, &connection);
    let live = state.clone();
    let guard = lock.lock_owned().await;
    with_store(state.store(), move |store| {
        // The cut may have been superseded while waiting for an earlier
        // router update. Decide from the current store state under the lock.
        let _guard = guard;
        let Some((owner, current, enabled)) = store.github_move_transport(&cut, activating)? else {
            return Ok(());
        };
        if current != connection {
            return Err(unavailable());
        }
        let runtime = &live.runtime;
        if enabled {
            runtime
                .reconciler
                .register_connection_transport(
                    &owner,
                    &connection,
                    runtime.endpoint_override.as_deref(),
                )
                .map_err(|error| {
                    tracing::error!(
                        target: "catalog",
                        connection_id = %connection,
                        %error,
                        "Moved bot transport registration failed"
                    );
                    unavailable()
                })?;
            if !runtime.rest_transport.has_connection(&connection) {
                return Err(unavailable());
            }
        } else {
            runtime
                .reconciler
                .unregister_connection_transport(&connection)
                .map_err(|error| {
                    tracing::error!(
                        target: "catalog",
                        connection_id = %connection,
                        %error,
                        "Moved bot transport unregistration failed"
                    );
                    unavailable()
                })?;
        }
        Ok(())
    })
    .await
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Envelope {
    method: String,
    params: Value,
}

fn invalid_request(message: &'static str) -> ErrorBody {
    ErrorBody::new(RefusalCode::InvalidRequest, message)
}

fn reply(body: impl Serialize) -> Result<Value, ErrorBody> {
    serde_json::to_value(body).map_err(|_| unavailable())
}

async fn with_store<T: Send + 'static>(
    store: &Arc<PlexusStore>,
    run: impl FnOnce(&PlexusStore) -> Result<T, ErrorBody> + Send + 'static,
) -> Result<T, ErrorBody> {
    let store = Arc::clone(store);
    tokio::task::spawn_blocking(move || run(&store))
        .await
        .map_err(|_| unavailable())?
}

async fn dispatch(
    store: &Arc<PlexusStore>,
    peers: &impl Peers,
    body: &[u8],
) -> Result<Value, ErrorBody> {
    let envelope: Envelope = serde_json::from_slice(body)
        .map_err(|_| invalid_request("Expected an agent-data method and params"))?;
    let request = Request::decode(&envelope.method, &envelope.params)?;
    let refs = request.refs();
    if let Some(invalid) =
        refs.and_then(|refs| refs.iter().find(|reference| reference.ref_kind != "agent"))
    {
        if matches!(
            request.op(),
            Op::Busy | Op::Prepare | Op::Export | Op::Release
        ) {
            return Err(ErrorBody::with_typed_detail(
                Detail::UnknownRef(cortexkit_role_agent_data::errors::UnknownRefDetail::new(
                    invalid.ref_kind.clone(),
                    invalid.r#ref.clone(),
                )),
                "Service Connections only holds agent refs",
            ));
        }
        return Err(invalid_request("Service Connections only holds agent refs"));
    }
    if !matches!(request.op(), Op::Busy | Op::Diverged | Op::Status)
        && refs.is_some_and(|refs| refs.len() > 1)
    {
        return Err(invalid_request("A GitHub bot cut can name only one Fonso"));
    }
    if envelope.params.get("carried").is_some() {
        return Err(invalid_request(
            "Service Connections does not carry waiting streams",
        ));
    }
    let agent = refs
        .and_then(|refs| refs.iter().next())
        .map(|r| r.r#ref.clone());
    let cut = request.cut_id().map(|cut| cut.as_str().to_owned());
    match request {
        Request::Describe(_) => reply(
            DescribeReply::new(
                vec!["agent".into()],
                vec![Store::new("github-bot", describe::sync_class::AGENT)],
                false,
            )
            .with_archive(true)
            .with_formats(Formats::new(
                [("agent".into(), FORMAT.into())].into(),
                vec![FORMAT.into()],
            )),
        ),
        Request::Busy(_) => {
            let agents: Vec<_> = refs
                .into_iter()
                .flatten()
                .map(|reference| reference.r#ref.clone())
                .collect();
            with_store(store, move |store| {
                let entries = agents
                    .iter()
                    .map(|agent| store.github_move_busy(agent))
                    .collect::<Result<_, _>>()?;
                reply(BusyReply::new(entries))
            })
            .await
        }
        Request::Status(_) => {
            with_store(store, move |store| {
                reply(StatusReply::new(
                    store.github_move_step(&cut.expect("cut"))?,
                ))
            })
            .await
        }
        Request::Prepare(_) => {
            prepare(store, peers, request, agent.as_deref(), &cut.expect("cut")).await
        }
        Request::Export(_) => {
            export(store, peers, request, agent.as_deref(), &cut.expect("cut")).await
        }
        Request::Diverged(_) => {
            let agents: Vec<_> = refs
                .into_iter()
                .flatten()
                .map(|reference| reference.r#ref.clone())
                .collect();
            with_store(store, move |store| {
                let entries = agents
                    .iter()
                    .map(|agent| diverged(store, agent))
                    .collect::<Result<_, _>>()?;
                reply(DivergedReply::new(entries))
            })
            .await
        }
        Request::Import(ref importing) => {
            let cut = cut.expect("cut");
            let stream_cut = importing
                .source_cut_id
                .as_ref()
                .map_or(cut.as_str(), |source| source.as_str())
                .to_owned();
            import(store, peers, request, agent, &cut, &stream_cut).await
        }
        Request::Activate(ref activating) => {
            let restoring = activating.source_cut_id.is_some();
            activate(
                store,
                peers,
                request,
                agent.as_deref(),
                &cut.expect("cut"),
                restoring,
            )
            .await
        }
        Request::Abort(_) => {
            with_store(store, move |store| store.github_move_abort(&request)).await
        }
        Request::Release(_) => {
            with_store(store, move |store| store.github_move_release(&request)).await
        }
    }
}

async fn app_present(peers: &impl Peers, app_id: i64) -> Result<bool, ErrorBody> {
    peers
        .call(
            Target::Vault,
            "github_app.present",
            json!({"app_id":app_id}),
        )
        .await
        .map_err(|_| unavailable())?["present"]
        .as_bool()
        .ok_or_else(unavailable)
}

fn document_error(error: DocumentError, op: Op) -> ErrorBody {
    match error {
        DocumentError::Version(found) if matches!(op, Op::Diverged | Op::Import) => {
            ErrorBody::with_typed_detail(
                Detail::IncompatibleVersion(IncompatibleVersionDetail::new(found, FORMAT)),
                "This GitHub bot cut uses a different format",
            )
        }
        _ => ErrorBody::new(
            match op {
                Op::Import | Op::Activate => RefusalCode::DigestMismatch,
                Op::Diverged => RefusalCode::CutNotReady,
                _ => RefusalCode::ParticipantFailed,
            },
            "The GitHub bot cut document is invalid",
        ),
    }
}

async fn prepare(
    store: &Arc<PlexusStore>,
    peers: &impl Peers,
    request: Request,
    agent: Option<&str>,
    cut: &str,
) -> Result<Value, ErrorBody> {
    let work = with_store(store, {
        let request = request.clone();
        move |store| store.github_move_freeze(&request)
    })
    .await?;
    let work = if let Work::Continue {
        body: Some(body),
        digest: None,
        ..
    } = &work
    {
        let document = Document::decode(body, agent.expect("snapshot agent"))
            .map_err(|error| document_error(error, Op::Prepare))?;
        let present = app_present(peers, document.app_id()).await?;
        with_store(store, {
            let request = request.clone();
            move |store| store.github_move_seal_document(&request, present)
        })
        .await?
    } else {
        work
    };
    let items = match work {
        Work::Replay(reply) => return Ok(reply),
        Work::Continue {
            body: Some(body),
            digest: Some(digest),
            ..
        } => {
            let agent = agent.expect("snapshot agent");
            let session = session_ref(agent, cut);
            door::upload(peers, &session, &body).await?;
            vec![PreparedItem::new(
                "agent",
                agent,
                session,
                DEFAULT_MODULE_PRINCIPAL,
                body.len() as u64,
                digest,
                FORMAT,
                true,
            )]
        }
        Work::Continue { body: None, .. } => vec![],
        Work::Continue { .. } => return Err(unavailable()),
    };
    let response = reply(PrepareReply::new(items, vec![]))?;
    with_store(store, move |store| {
        store.github_move_finish_source_op(&request, response)
    })
    .await
}

const DEFAULT_MODULE_PRINCIPAL: &str = "reserved:plexus";

async fn export(
    store: &Arc<PlexusStore>,
    peers: &impl Peers,
    request: Request,
    agent: Option<&str>,
    cut: &str,
) -> Result<Value, ErrorBody> {
    let work = with_store(store, {
        let request = request.clone();
        move |store| store.github_move_work(&request)
    })
    .await?;
    let items = match work {
        Work::Replay(reply) => return Ok(reply),
        Work::Continue {
            body: Some(body), ..
        } => {
            let agent = agent.expect("snapshot agent");
            let doc = Document::decode(&body, agent)
                .map_err(|error| document_error(error, Op::Export))?;
            if app_present(peers, doc.app_id()).await? != doc.key_live {
                return Err(ErrorBody::with_participant_failed_detail(
                    ParticipantFailedDetail::new("key_state_changed"),
                    "The GitHub App key changed before the vault froze it. Retry the move.",
                ));
            }
            let session = session_ref(agent, cut);
            door::cover(peers, &session, body.len()).await?;
            vec![ExportedItem::new(session, body.len() as u64)]
        }
        Work::Continue { body: None, .. } => vec![],
    };
    let response = reply(ExportReply::new(items))?;
    with_store(store, move |store| {
        store.github_move_finish_source_op(&request, response)
    })
    .await
}

fn diverged(store: &PlexusStore, agent: &str) -> Result<DivergedEntry, ErrorBody> {
    // Neither a live move nor an archive restore identifies the incoming
    // stream here. Import is the first op that can compare both copies.
    let conflict = store.github_move_checkpoint_conflict(agent)?;
    let entry = if let Some(conflict) = conflict {
        let reason: String = conflict
            .chars()
            .filter(|ch| !ch.is_control())
            .scan(0, |bytes, ch| {
                *bytes += ch.len_utf8();
                (*bytes <= 256).then_some(ch)
            })
            .collect();
        DivergedEntry::with_reason(DivergedState::Advanced, reason).map_err(|_| unavailable())?
    } else {
        DivergedEntry::new(DivergedState::AtCut)
    };
    Ok(entry)
}

async fn import(
    store: &Arc<PlexusStore>,
    peers: &impl Peers,
    request: Request,
    agent: Option<String>,
    cut: &str,
    stream_cut: &str,
) -> Result<Value, ErrorBody> {
    let work = with_store(store, {
        let request = request.clone();
        move |store| store.github_move_work(&request)
    })
    .await?;
    if let Work::Replay(replay) = work {
        return Ok(replay);
    }
    let item = if let Some(agent) = agent {
        match door::download(peers, Op::Import, session_ref(&agent, stream_cut), cut).await? {
            Some(item) => {
                let source_cut = match &request {
                    Request::Import(request) => {
                        request.source_cut_id.as_ref().map(|source| source.as_str())
                    }
                    _ => unreachable!(),
                };
                if item.source_cut.as_deref() != source_cut {
                    return Err(ErrorBody::new(
                        RefusalCode::DigestMismatch,
                        "The door reported a different source cut",
                    ));
                }
                let document = Document::decode(&item.body, &agent)
                    .map_err(|error| document_error(error, Op::Import))?;
                Some((document, item))
            }
            None => None,
        }
    } else {
        None
    };
    let response = reply(ImportReply::new(
        item.iter()
            .map(|(_, item)| ImportedItem::new(&item.session, item.body.len() as u64, &item.digest))
            .collect(),
    ))?;
    with_store(store, move |store| {
        store.github_move_import(
            &request,
            item.as_ref()
                .map(|(document, item)| (document, item.body.as_slice(), item.digest.as_str())),
            response,
        )
    })
    .await
}

async fn activate(
    store: &Arc<PlexusStore>,
    peers: &impl Peers,
    request: Request,
    agent: Option<&str>,
    cut: &str,
    restoring: bool,
) -> Result<Value, ErrorBody> {
    // Duplicate activation calls share the status read. The store also keeps
    // its answer so a retry after a daemon restart does not read losses again.
    let _admission = move_lock(MoveLock::Activation, cut).lock_owned().await;
    let work = with_store(store, {
        let request = request.clone();
        move |store| store.github_move_work(&request)
    })
    .await?;
    let without_key = match work {
        Work::Replay(reply) => return Ok(reply),
        Work::Continue {
            body: Some(body),
            digest,
            vault_loss,
        } => {
            let agent = agent.expect("staged agent");
            if digest.as_deref() != Some(&plexus_core::jcs::sha256_hex(&body)) {
                return Err(ErrorBody::new(
                    RefusalCode::DigestMismatch,
                    "The staged GitHub bot cut does not match its digest",
                ));
            }
            let document = Document::decode(&body, agent)
                .map_err(|error| document_error(error, Op::Activate))?;
            if !document.key_live || app_present(peers, document.app_id()).await? {
                false
            } else {
                let lost = if restoring {
                    match vault_loss {
                        Some(lost) => lost,
                        None => {
                            let status = peers
                                .call(Target::Driver, "agent.move_status", json!({"cut_id":cut}))
                                .await
                                .map_err(|_| unavailable())?;
                            let lost = match status.get("losses") {
                                None => false,
                                Some(losses) => losses
                                    .as_array()
                                    .ok_or_else(unavailable)?
                                    .iter()
                                    .any(|entry| {
                                        entry["participant"] == "claustrum"
                                            && entry["reason"] == "fleet_key_unavailable"
                                    }),
                            };
                            with_store(store, {
                                let request = request.clone();
                                move |store| store.github_move_remember_vault_loss(&request, lost)
                            })
                            .await?
                        }
                    }
                } else {
                    false
                };
                if !lost {
                    return Err(ErrorBody::with_typed_detail(
                        Detail::Busy(BusyDetail::new(vec![BusyRef::new(
                            "agent",
                            agent,
                            "Waiting for the local vault to activate the GitHub App key",
                        )
                        .with_reason_code("vault_key_pending")])),
                        "The GitHub App key has not arrived yet",
                    ));
                }
                true
            }
        }
        Work::Continue { body: None, .. } => false,
    };
    let response = with_store(store, move |store| {
        store.github_move_activate(&request, without_key)
    })
    .await?;
    if without_key {
        tracing::warn!(
            target: "wire",
            agent_id = %agent.expect("staged agent"),
            %cut,
            "Restored Fonso without an active GitHub bot because the archive's fleet key is unavailable"
        );
    }
    Ok(response)
}

#[derive(Clone, Copy, Eq, Hash, PartialEq)]
enum MoveLock {
    Activation,
    Transport,
}

fn move_lock(kind: MoveLock, id: &str) -> Arc<tokio::sync::Mutex<()>> {
    use std::{
        collections::HashMap,
        sync::{Mutex, OnceLock, Weak},
    };
    type Locks = Mutex<HashMap<(MoveLock, String), Weak<tokio::sync::Mutex<()>>>>;
    static LOCKS: OnceLock<Locks> = OnceLock::new();
    let mut locks = LOCKS
        .get_or_init(Mutex::default)
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    locks.retain(|_, lock| lock.strong_count() > 0);
    let key = (kind, id.to_owned());
    if let Some(lock) = locks.get(&key).and_then(Weak::upgrade) {
        return lock;
    }
    let lock = Arc::new(tokio::sync::Mutex::new(()));
    locks.insert(key, Arc::downgrade(&lock));
    lock
}
