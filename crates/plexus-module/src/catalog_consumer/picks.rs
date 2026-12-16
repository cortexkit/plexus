use super::{blobs::CatalogPeer, Package, Refusal, ReviewedConnector};
use crate::blocking_section;
use futures_util::{stream::FuturesUnordered, StreamExt};
use plexus_core::jcs::{canonicalize, sha256_hex};
use plexus_core::storage::catalog_plugins::{
    preserves_plugin_authority, Install, InstallPicks, PluginPickOffer,
};
use plexus_core::{now_ms, PlexusStore, SubcPrefrontalRoutePeer};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;
use std::path::Path;
use std::time::Duration;
use subc_protocol::BindIdentity;

const FLEET_IDENTITY: &str = "agent.fleet_identity";
pub(super) const CARD_STATUS: &str = "catalog.card_status";
const ALFONSOS: &str = "alfonsos";
const MAX_CARD_OPTIONS: usize = 500;
const MAX_CARD_LABEL_BYTES: usize = 200;

pub(crate) trait Fleet: Sync {
    fn identity(&self) -> impl Future<Output = Result<Value, Refusal>> + Send;

    fn display_name(&self, agent_id: &str) -> impl Future<Output = Result<String, Refusal>> + Send {
        async move {
            let FleetIdentity { agents } = decode_fleet(self.identity().await?)?;
            agents
                .into_iter()
                .find(|agent| agent.id == agent_id)
                .map(|agent| agent.label)
                .ok_or_else(|| Refusal::new("unknown_agent", "the Alfonso is not in the fleet"))
        }
    }
}

pub(crate) struct EntorhinalFleet<'a>(pub(crate) Option<&'a Path>);

impl Fleet for EntorhinalFleet<'_> {
    async fn identity(&self) -> Result<Value, Refusal> {
        // Use Plexus's existing management route and identity for Entorhinal agent reads.
        let path = self.0.ok_or_else(fleet_unavailable)?.to_owned();
        tokio::task::spawn_blocking(move || {
            let peer = SubcPrefrontalRoutePeer::connect(
                &path,
                "entorhinal",
                BindIdentity::new("plexus", "module"),
            )
            .map_err(|_| fleet_unavailable())?
            .with_call_timeout(Duration::from_secs(3));
            let reply = peer
                .call_service(FLEET_IDENTITY, json!({}))
                .map_err(|_| fleet_unavailable())?;
            crate::connector_home::role_reply(reply).map_err(|_| fleet_unavailable())
        })
        .await
        .map_err(|_| fleet_unavailable())?
    }
}

/// A slow lookup must not delay the other names or extend a card's budget.
/// Missing names are left absent for Plexus core to render consistently.
pub(crate) async fn card_fleet_labels(
    fleet: &impl Fleet,
    agents: &[&str],
) -> BTreeMap<String, String> {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    let mut pending = agents
        .iter()
        .copied()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .map(|agent| async move { (agent, fleet.display_name(agent).await) })
        .collect::<FuturesUnordered<_>>();
    let mut labels = BTreeMap::new();
    while let Ok(Some((agent, result))) = tokio::time::timeout_at(deadline, pending.next()).await {
        if let Ok(label) = result {
            labels.insert(agent.to_owned(), label);
        }
    }
    labels
}

#[cfg(test)]
mod card_fleet_tests {
    use super::*;

    #[derive(Default)]
    struct Stub(std::sync::Mutex<Vec<String>>);

    impl Fleet for Stub {
        async fn identity(&self) -> Result<Value, Refusal> {
            unreachable!()
        }

        async fn display_name(&self, agent: &str) -> Result<String, Refusal> {
            self.0.lock().unwrap().push(agent.into());
            match agent {
                "ALF" => Ok("Alf the writer".into()),
                "gone" => Err(fleet_unavailable()),
                _ => std::future::pending().await,
            }
        }
    }

    #[tokio::test(start_paused = true)]
    async fn deduplicates_lookups_and_keeps_only_names_returned_within_one_budget() {
        let stub = Stub::default();
        let start = tokio::time::Instant::now();
        let names =
            card_fleet_labels(&stub, &["hang", "ALF", "ALF", "hang", "gone", "stuck"]).await;
        assert_eq!(names, [("ALF".into(), "Alf the writer".into())].into());
        assert_eq!(start.elapsed(), Duration::from_secs(2));
        let mut looked_up = stub.0.into_inner().unwrap();
        looked_up.sort();
        assert_eq!(looked_up, ["ALF", "gone", "hang", "stuck"]);
    }
}

pub(super) fn fleet_unavailable() -> Refusal {
    Refusal::new("fleet_unavailable", "could not read the Alfonso fleet")
}

#[derive(Deserialize)]
struct FleetIdentity {
    agents: Vec<OptionLabel>,
}

#[derive(Deserialize, Serialize)]
struct OptionLabel {
    #[serde(rename(deserialize = "agentId"))]
    id: String,
    #[serde(rename(deserialize = "displayName"))]
    label: String,
}

fn decode_fleet(value: Value) -> Result<FleetIdentity, Refusal> {
    serde_json::from_value(value).map_err(|_| fleet_unavailable())
}

pub(crate) async fn picked_names(
    fleet: &impl Fleet,
    picks: &BTreeSet<String>,
) -> Result<Vec<String>, Refusal> {
    if picks.is_empty() {
        return Ok(Vec::new());
    }
    let agents: BTreeMap<_, _> = decode_fleet(fleet.identity().await?)?
        .agents
        .into_iter()
        .map(|agent| (agent.id, agent.label))
        .collect();
    picks
        .iter()
        .map(|id| {
            agents.get(id).cloned().ok_or_else(|| {
                Refusal::new("unknown_agent", "an Alfonso in picks is not in the fleet")
            })
        })
        .collect()
}

pub(super) struct Offer {
    pub card_picks: Value,
    pub choices: Value,
    pub digest: String,
}

fn pick_label(label: &str) -> String {
    let mut label = super::card_label(label.trim());
    let mut end = label.len().min(MAX_CARD_LABEL_BYTES);
    while !label.is_char_boundary(end) {
        end -= 1;
    }
    label.truncate(end);
    label.truncate(label.trim_end().len());
    label
}

fn pick_id(id: &str) -> bool {
    (1..=64).contains(&id.len())
        && id.bytes().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'_' | b'.' | b'-')
        })
}

pub(super) async fn offer(
    package: &Package,
    connector: &ReviewedConnector,
    prior: Option<&Install>,
    store: &PlexusStore,
    fleet: &impl Fleet,
) -> Result<Option<Offer>, Refusal> {
    let FleetIdentity { mut agents } = decode_fleet(fleet.identity().await?)?;
    if agents.is_empty() {
        return Ok(None);
    }
    if agents.len() > MAX_CARD_OPTIONS {
        return Err(Refusal::new(
            "card_picks_too_many_options",
            "the Alfonso fleet exceeds the 500-option limit for an install card",
        ));
    }
    let option_ids: BTreeSet<_> = agents.iter().map(|option| option.id.clone()).collect();
    if option_ids.len() != agents.len() || !option_ids.iter().all(|id| pick_id(id)) {
        return Err(fleet_unavailable());
    }
    agents.sort_by(|a, b| (&a.label, &a.id).cmp(&(&b.label, &b.id)));
    let title = &connector.capability.title;
    let label = if let Some(prior) = prior {
        let old = blocking_section(|| store.cached_manifest(&prior.key))
            .map_err(super::claims::store_read_failure)?;
        if preserves_plugin_authority(
            &old,
            &connector.manifest.manifest,
            prior.key_provider.as_deref(),
            connector.key_provider.as_deref(),
        ) {
            format!("Which other Alfonsos may use {title}? Alfonsos with access keep it.")
        } else {
            format!("Which Alfonsos may use {title} after this update? Access ends for anyone not picked.")
        }
    } else {
        format!("Which Alfonsos may use {title}?")
    };
    // Compact plugin facts have their own legacy choices layout.
    let choices = json!([{"id":ALFONSOS,"label":label,"min":0,"options":agents}]);
    let options: Vec<_> = agents
        .iter()
        .map(|option| {
            let label = pick_label(&option.label);
            let label = if label.is_empty() { &option.id } else { &label };
            json!({"id":option.id,"label":label})
        })
        .collect();
    let card_picks = json!({"sections":[{
        "key":ALFONSOS,"kind":"alfonso","label":pick_label(&label),
        "min":0,"max":options.len(),"options":options,
    }]});
    let digest = sha256_hex(&canonicalize(&card_picks).map_err(|_| fleet_unavailable())?);
    let saved = blocking_section(|| {
        store.save_catalog_plugin_pick_offer(&PluginPickOffer {
            picks_digest: digest.clone(),
            package: package.name.clone(),
            manifest_sha256: package.manifest_sha256.clone(),
            option_ids,
            created_at_ms: now_ms(),
        })
    })
    .map_err(super::claims::store_read_failure)?;
    if !saved {
        return Err(Refusal::new(
            "card_picks_digest_collision",
            "these Alfonso choices are already bound to another package or manifest",
        ));
    }
    Ok(Some(Offer {
        card_picks,
        choices,
        digest,
    }))
}

pub(super) async fn read_status(
    card_id: Option<&str>,
    peer: &impl CatalogPeer,
) -> Result<Result<Value, &'static str>, Refusal> {
    let Some(card_id) = card_id.filter(|id| !id.is_empty()) else {
        return Ok(Err("no card_id"));
    };
    match peer.call(CARD_STATUS, json!({"card_id":card_id})).await {
        Ok(status) => {
            let invalid = || {
                Refusal::new(
                    "catalog_card_status_invalid",
                    "invalid install review status reply",
                )
            };
            let state = status["state"]
                .as_str()
                .filter(|state| !state.is_empty())
                .ok_or_else(invalid)?;
            if state == "approved" && status.get("picks_digest").is_some() {
                if status["picks_digest"].as_str().is_none() {
                    return Err(invalid());
                }
                selections(&status).ok_or_else(invalid)?;
            }
            Ok(Ok(status))
        }
        Err(error) if error.code == "card_not_found" => Ok(Err("card not found")),
        Err(error) => Err(error),
    }
}

fn selections(status: &Value) -> Option<BTreeSet<String>> {
    let ids = status["selections"]["plexus"][ALFONSOS].as_array()?;
    ids.iter()
        .map(|id| id.as_str().map(str::to_owned))
        .collect()
}

pub(super) fn approved(
    card_id: &str,
    status: Value,
    store: &PlexusStore,
    changed: impl FnOnce(&PluginPickOffer) -> bool,
) -> Result<Result<(String, InstallPicks), &'static str>, cortexkit_store::StoreError> {
    if status["state"] != "approved" {
        return Ok(Err("card not approved"));
    }
    let Some(digest) = status["picks_digest"].as_str() else {
        return Ok(Err("missing picks digest"));
    };
    let Some(offer) = store.catalog_plugin_pick_offer(digest)? else {
        return Ok(Err("unknown or expired picks digest"));
    };
    if !changed(&offer) {
        return Ok(Err(
            "offered package is not changed to the offered manifest",
        ));
    }
    let Some(agent_ids) = selections(&status) else {
        return Ok(Err("invalid Alfonso selections"));
    };
    if !agent_ids.is_subset(&offer.option_ids) {
        return Ok(Err("Alfonso selection was not offered"));
    }
    Ok(Ok((
        offer.package,
        InstallPicks {
            review_id: card_id.into(),
            agent_ids,
        },
    )))
}
