//! The connector home's vault snapshot and wake-up stream for GitHub bot grants.

use super::{model::lower_hex, wire::refuse, ReadFailure};
use crate::credentials::CkcredRoutePeer;
use serde::Deserialize;
use serde_json::Value;

pub use super::model::Binding;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "snake_case")]
enum Mode {
    Policy,
    Grants,
}

#[derive(Debug)]
pub enum ActiveBotGrants {
    Policy,
    Grants {
        generation: u64,
        bindings: Vec<Binding>,
    },
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Fields {
    mode: Mode,
    #[serde(deserialize_with = "Deserialize::deserialize")]
    generation: Option<u64>,
    #[serde(deserialize_with = "Deserialize::deserialize")]
    bindings: Option<Vec<Binding>>,
}

pub fn read_active(peer: &dyn CkcredRoutePeer) -> Result<ActiveBotGrants, ReadFailure> {
    decode_active(
        peer.bot_grants_active()
            .map_err(|_| ReadFailure::Unreadable)?,
    )
}

pub fn decode_active(value: Value) -> Result<ActiveBotGrants, ReadFailure> {
    refuse(&value)?;
    let result = value
        .as_object()
        .filter(|outer| outer.len() == 1)
        .and_then(|outer| outer.get("result"))
        .filter(|result| result.is_object())
        .ok_or(ReadFailure::Unreadable)?;
    let fields = Fields::deserialize(result).map_err(|_| ReadFailure::Unreadable)?;
    match (fields.mode, fields.generation, fields.bindings) {
        (Mode::Policy, None, None) => Ok(ActiveBotGrants::Policy),
        (Mode::Grants, Some(generation), Some(bindings)) if bindings.iter().all(valid_binding) => {
            Ok(ActiveBotGrants::Grants {
                generation,
                bindings,
            })
        }
        _ => Err(ReadFailure::Unreadable),
    }
}

fn valid_binding(binding: &Binding) -> bool {
    !binding.agent.is_empty()
        && binding
            .identity
            .strip_prefix("github_app:")
            .is_some_and(|slug| !slug.is_empty())
        && binding.resources.windows(2).all(|pair| pair[0] < pair[1])
        && binding.resources.iter().all(|repo| {
            crate::github::resolver::split_repository(repo).is_ok()
                && repo
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"/._-".contains(&b))
        })
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WatchNotice {
    mode: Mode,
    #[serde(deserialize_with = "Deserialize::deserialize")]
    pub generation: Option<u64>,
    kind: WatchKind,
    pub epoch: String,
    pub seq: u64,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "snake_case")]
enum WatchKind {
    Changed,
}

impl WatchNotice {
    pub fn decode(value: Value) -> Result<Self, ReadFailure> {
        refuse(&value)?;
        if !value.is_object() {
            return Err(ReadFailure::Unreadable);
        }
        let notice = Self::deserialize(value).map_err(|_| ReadFailure::Unreadable)?;
        if matches!(notice.kind, WatchKind::Changed)
            && matches!(
                (&notice.mode, notice.generation),
                (Mode::Policy, None) | (Mode::Grants, Some(_))
            )
            && lower_hex(&notice.epoch, 32)
            && notice.seq > 0
        {
            Ok(notice)
        } else {
            Err(ReadFailure::Unreadable)
        }
    }
}
