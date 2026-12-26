//! This computer's vault snapshot and wake-up stream for GitHub bot grants.
//!
//! A vault can be newer than Plexus. Members that Plexus doesn't know are
//! ignored, because one of them must not stop every bot. The vault checks each
//! key request itself, so nothing is given away by that.

use super::rules::lower_hex;
use crate::credentials::{CkcredRouteError, CkcredRoutePeer};
use serde::Deserialize;
use serde_json::Value;

pub use super::rules::Binding;

/// Why there is no view of the vault's bot grants.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReadFailure {
    /// The vault doesn't know the call.
    Unsupported,
    /// The vault doesn't decide by its grants.
    NotInGrantsMode,
    /// It didn't answer, or not in a form that can be read. This says nothing
    /// about its grants. The code is the vault's refusal, or `not_sent`,
    /// `outcome_unknown` or `transport` for a call without an answer, or
    /// `invalid_response`.
    Unreadable(String),
}

fn invalid_response() -> ReadFailure {
    ReadFailure::Unreadable("invalid_response".to_owned())
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Mode {
    Policy,
    Grants,
}

/// Which bot has which repositories.
#[derive(Debug)]
pub struct ActiveBotGrants {
    pub generation: u64,
    pub bindings: Vec<Binding>,
}

#[derive(Deserialize)]
struct Fields {
    mode: Mode,
    #[serde(deserialize_with = "Deserialize::deserialize")]
    generation: Option<u64>,
    #[serde(deserialize_with = "Deserialize::deserialize")]
    bindings: Option<Vec<Value>>,
}

pub fn read_active(peer: &dyn CkcredRoutePeer) -> Result<ActiveBotGrants, ReadFailure> {
    decode_active(peer.bot_grants_active().map_err(|error| {
        let code = match error {
            CkcredRouteError::NotSent => "not_sent",
            CkcredRouteError::OutcomeUnknown => "outcome_unknown",
            CkcredRouteError::Transport => "transport",
        };
        ReadFailure::Unreadable(code.to_owned())
    })?)
}

pub fn decode_active(value: Value) -> Result<ActiveBotGrants, ReadFailure> {
    refuse(&value)?;
    let result = value
        .get("result")
        .filter(|result| result.is_object())
        .ok_or_else(invalid_response)?;
    let fields = Fields::deserialize(result).map_err(|_| invalid_response())?;
    match (fields.mode, fields.generation, fields.bindings) {
        (Mode::Policy, None, None) => Err(ReadFailure::NotInGrantsMode),
        (Mode::Grants, Some(generation), Some(bindings)) => {
            let bindings = bindings
                .into_iter()
                // Bots of another service, which a newer vault may list.
                .filter(|binding| {
                    !binding["service"]
                        .as_str()
                        .is_some_and(|name| name != "github")
                })
                .map(serde_json::from_value::<Binding>)
                .collect::<Result<Vec<_>, _>>()
                .ok()
                .filter(|bindings| bindings.iter().all(valid_binding))
                .ok_or_else(invalid_response)?;
            Ok(ActiveBotGrants {
                generation,
                bindings,
            })
        }
        _ => Err(invalid_response()),
    }
}

fn refuse(value: &Value) -> Result<(), ReadFailure> {
    for path in ["/code", "/error", "/result/error"] {
        if let Some(error) = value.pointer(path) {
            let code = error.as_str().or_else(|| error["code"].as_str());
            return Err(match code {
                Some("unknown_method" | "unsupported_method") => ReadFailure::Unsupported,
                // Health and the log show it, so it has to look like a code.
                Some(code)
                    if (1..=64).contains(&code.len())
                        && code
                            .bytes()
                            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_') =>
                {
                    ReadFailure::Unreadable(code.to_owned())
                }
                _ => invalid_response(),
            });
        }
    }
    Ok(())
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
            return Err(invalid_response());
        }
        let notice = Self::deserialize(value).map_err(|_| invalid_response())?;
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
            Err(invalid_response())
        }
    }
}
