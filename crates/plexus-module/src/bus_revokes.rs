//! Durable application of Cingulate's Permissions-page revokes.

use std::{sync::Arc, time::Duration};

use cortexkit_bus_client::{BusClient, EventItem, EventReader};
use cortexkit_bus_naming::AccountNames;
use plexus_core::{
    permissions::{
        apply_durable_fleet_revoke, apply_durable_revoke, DurableRevokeOutcome, FleetRevokeRequest,
        GrantRevokeDrain, RowKind,
    },
    storage::{
        fleet_guard::{is_shared_row, FleetRevokeRef},
        now_ms,
    },
};
use serde::{Deserialize, Serialize};

use crate::ModuleState;

pub(super) const DURABLE: &str = "m_plexus_revokes";

#[derive(Deserialize)]
pub(super) struct Revoke {
    revoke_id: String,
    module: String,
    grant_id: String,
    // The sender's optional snapshot timestamp is not used to compare grants.
    requested_at_ms: i64,
    /// `"device"` when the person passed the device check before Cingulate
    /// accepted this revoke. Any other value, or none, removes no denial.
    #[serde(default)]
    check: Option<String>,
    /// Present when the person chose "On all computers".
    #[serde(default)]
    fleet: Option<FleetTarget>,
}

/// One exact signed permission. The row on the page can already stand for
/// another one by now.
#[derive(Deserialize)]
struct FleetTarget {
    scope: String,
    grant_id: String,
    row_key: String,
}

impl FleetTarget {
    /// The shared permissions of this module are access to plugins and "Always
    /// allow". A rule of this computer or a paired computer's permission is
    /// never one, so its removal goes the usual way, with the device check for
    /// a denial.
    fn applies_to(row_id: &str) -> bool {
        match RowKind::of(row_id) {
            RowKind::Grants | RowKind::SharedAllow => true,
            RowKind::Rule(_) | RowKind::Paired | RowKind::SharedDeny | RowKind::Unknown => false,
        }
    }

    /// A shared "Don't allow" is never removed, so what the event names doesn't matter. The
    /// page still has to hear why.
    fn may_go_on(&self, row_id: &str) -> bool {
        RowKind::of(row_id) == RowKind::SharedDeny || self.valid()
    }

    fn valid(&self) -> bool {
        self.scope == "all_computers" && is_shared_row(&self.grant_id, &self.row_key)
    }
}

#[derive(Serialize)]
pub(super) struct Confirmation {
    revoke_id: String,
    grant_id: String,
    outcome: DurableRevokeOutcome,
    applied_at_ms: i64,
    /// The record that removes the permission on the other computers.
    #[serde(skip_serializing_if = "Option::is_none")]
    fleet_revoke: Option<FleetRevokeRef>,
}

pub(super) struct RevokeTask {
    task: tokio::task::JoinHandle<()>,
    _drain: GrantRevokeDrain,
}

impl Drop for RevokeTask {
    fn drop(&mut self) {
        self.task.abort();
    }
}

pub(super) fn spawn(
    state: Arc<ModuleState>,
    client: Arc<BusClient>,
    account: &AccountNames,
    drain: GrantRevokeDrain,
) -> RevokeTask {
    let finished = drain.completion();
    let stream = account.streams().event.clone();
    let task = tokio::spawn(async move {
        let mut drained = false;
        let mut failures = 0u32;
        loop {
            let result = async {
                let mut reader = client.event_reader(DURABLE).await.map_err(|_| "bind")?;
                loop {
                    if !drained {
                        match durable_empty(&client, &stream).await {
                            Ok(true) => {
                                finished();
                                drained = true;
                            }
                            Ok(false) => (),
                            Err(step) => break Err::<(), _>(step),
                        }
                    }
                    if let Err(step) = apply_next(&state, &client, &mut reader).await {
                        break Err(step);
                    }
                    failures = 0;
                }
            }
            .await;
            if let Err(step) = result {
                if failures == 0 {
                    tracing::info!(target: "bus", %step, "durable grant revoke reader will retry");
                }
                let delay = plexus_core::backoff::doubling_ms(1_000, failures, 9, 300_000);
                failures = failures.saturating_add(1);
                tokio::time::sleep(Duration::from_millis(delay)).await;
            }
        }
    });
    RevokeTask {
        task,
        _drain: drain,
    }
}

async fn durable_empty(client: &BusClient, stream: &str) -> Result<bool, &'static str> {
    // EventReader::next long-polls through empty pulls. Ask JetStream for the
    // durable's counts instead; an idle timeout is not evidence of a drain.
    let consumer: async_nats::jetstream::consumer::PullConsumer =
        async_nats::jetstream::new(client.connection().client())
            .get_consumer_from_stream(DURABLE, stream)
            .await
            .map_err(|_| "consumer info")?;
    let info = consumer.cached_info();
    Ok(info.num_pending == 0 && info.num_ack_pending == 0)
}

pub(super) async fn apply_next(
    state: &Arc<ModuleState>,
    client: &BusClient,
    reader: &mut EventReader,
) -> Result<(), &'static str> {
    let event = match reader.next().await.map_err(|_| "receive")? {
        EventItem::Delivery(event) => event,
        EventItem::Malformed(event) => return event.term().await.map_err(|_| "terminate"),
        _ => return Err("unknown delivery"),
    };
    let subject = &event.subject;
    if subject.module != "cingulate"
        || subject.event != "grant_revoke"
        || subject.version != 1
        || subject.reader.as_deref() != Some("plexus")
    {
        return event.term().await.map_err(|_| "terminate");
    }
    let Ok(revoke) = serde_json::from_slice::<Revoke>(&event.body) else {
        return event.term().await.map_err(|_| "terminate");
    };
    if revoke.module != "plexus" {
        tracing::warn!(target: "bus", "dropping a grant revoke addressed to another module");
        return event.term().await.map_err(|_| "terminate");
    }
    // Removing the row only here would look to the person as if it were gone
    // everywhere.
    if revoke
        .fleet
        .as_ref()
        .is_some_and(|fleet| !fleet.may_go_on(&revoke.grant_id))
    {
        tracing::warn!(
            target: "bus",
            "dropping a removal on all computers that names no shared permission"
        );
        return event.term().await.map_err(|_| "terminate");
    }
    let confirm = apply_revoke(state, revoke).await?;
    let body = serde_json::to_vec(&confirm).map_err(|_| "encode confirmation")?;
    // Each delivery gets its own confirmation, even when a prior attempt
    // applied this revoke and the repeated attempt now finds no live row.
    let receipt = client
        .publish_event(
            "grant_revoke_applied",
            1,
            Some("cingulate"),
            &crate::fresh_request_id(),
            body,
        )
        .await
        .map_err(|_| "publish confirmation")?;
    if receipt.duplicate() {
        return Err("confirmation id collision");
    }
    event.ack().await.map_err(|_| "acknowledge")
}

/// Apply one revoke addressed to this module and build its confirmation. A
/// standing denial is removed only when the event says the person passed the
/// device check; otherwise it stays and is confirmed `check_required`, which
/// clears the page's pending state so the person can remove it again.
pub(super) async fn apply_revoke(
    state: &Arc<ModuleState>,
    revoke: Revoke,
) -> Result<Confirmation, &'static str> {
    crate::permissions::check_computer(state, RowKind::of(&revoke.grant_id))
        .map_err(|_| "email rule computer identity")?;
    let device_checked = revoke.check.as_deref() == Some("device");
    let state = state.clone();
    tokio::task::spawn_blocking(move || {
        let publish = |changes, recovery| {
            crate::permissions::publish_changes(&state, changes, recovery);
        };
        let fleet = revoke
            .fleet
            .as_ref()
            .filter(|_| FleetTarget::applies_to(&revoke.grant_id));
        let (outcome, fleet_revoke) = match fleet {
            Some(fleet) => apply_durable_fleet_revoke(
                state.store(),
                &FleetRevokeRequest {
                    revoke_id: &revoke.revoke_id,
                    row_id: &revoke.grant_id,
                    fleet_grant_id: &fleet.grant_id,
                    row_key: &fleet.row_key,
                },
                now_ms(),
                publish,
            ),
            None => apply_durable_revoke(
                state.store(),
                &revoke.grant_id,
                revoke.requested_at_ms,
                now_ms(),
                device_checked,
                publish,
            )
            .map(|outcome| (outcome, None)),
        }
        .map_err(|_| "apply")?;
        Ok::<_, &'static str>(Confirmation {
            revoke_id: revoke.revoke_id,
            grant_id: revoke.grant_id,
            outcome,
            applied_at_ms: now_ms(),
            fleet_revoke,
        })
    })
    .await
    .map_err(|_| "apply task")?
}
