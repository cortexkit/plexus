//! The vault's replies about the repositories and permission groups of bots. Error frames and domain
//! refusals stay separate: a malformed request is not a repository verdict.

use serde::{de::DeserializeOwned, Deserialize};
use serde_json::Value;

#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Refusal {
    pub code: String,
    pub class: String,
    pub version: Option<i64>,
    pub manifest_sha256: Option<String>,
    pub remedy_member: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Failure {
    Domain(Refusal),
    Transport(String),
    InvalidReply,
}

impl Failure {
    pub fn code(&self) -> &str {
        match self {
            Self::Domain(refusal) => &refusal.code,
            Self::Transport(code) => code,
            Self::InvalidReply => "invalid_manifest_reply",
        }
    }

    /// Whether asking again soon can help.
    pub(super) fn ends_by_itself(&self) -> bool {
        match self {
            Self::InvalidReply => false,
            // By class, not by code: the vault may add codes.
            Self::Domain(refusal) => refusal.class == "transient",
            Self::Transport(code) => !matches!(
                code.as_str(),
                "unknown_method"
                    | "invalid_params"
                    | "invalid_request"
                    | "flow_scopes_unsupported"
                    | "invalid_control_body"
                    | "unknown_module"
            ),
        }
    }
}

pub fn response<T: DeserializeOwned>(value: Value) -> Result<T, Failure> {
    if value.get("code").is_some() && value.get("result").is_none() {
        return Err(Failure::Transport(
            value["code"].as_str().ok_or(Failure::InvalidReply)?.into(),
        ));
    }
    let result = value.get("result").ok_or(Failure::InvalidReply)?;
    if let Some(error) = result.get("error") {
        return Err(Failure::Domain(
            serde_json::from_value(error.clone()).map_err(|_| Failure::InvalidReply)?,
        ));
    }
    serde_json::from_value(result.clone()).map_err(|_| Failure::InvalidReply)
}

/// The vault's answer to `manifest.propose_bindings`: what it decided about
/// each repository on a bot's complete list, and the bot's one open card.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BindingsProposal {
    pub card: Option<OpenCard>,
    /// One answer per requested repository, in the order of the request.
    pub repositories: Vec<RepositoryAnswer>,
}

/// The vault's answer to `manifest.propose_groups`: whether a card is open that
/// asks for the permission groups its existing bot permissions lack.
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
pub struct GroupsProposal {
    pub status: GroupsStatus,
    #[serde(default)]
    pub card_id: Option<String>,
    /// How many bot and repository pairs the card lists.
    pub rows: u64,
}

#[derive(Debug, Clone, Copy, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum GroupsStatus {
    None,
    Pending,
}

impl GroupsStatus {
    pub fn label(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Pending => "pending",
        }
    }
}

impl GroupsProposal {
    /// `None` is the answer of a vault that is too old for this question.
    pub fn decode(value: Value) -> Result<Option<Self>, Failure> {
        let old = ["/code", "/error/code", "/result/error/code"]
            .iter()
            .filter_map(|path| value.pointer(path).and_then(Value::as_str))
            .any(|code| {
                matches!(
                    code,
                    "method_not_found" | "unknown_method" | "unsupported_method"
                )
            });
        if old {
            return Ok(None);
        }
        response(value).map(Some)
    }
}

/// The card on which the person is asked for all of a bot's repositories.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpenCard {
    pub proposal_id: String,
    /// Absent until Approvals has taken the card.
    pub card_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RepositoryAnswer {
    /// The open card asks for it, or a later one will: while an answered card
    /// isn't settled yet, the vault still names that card, which may not list
    /// this repository.
    Pending,
    /// A live permission of this bot covers it.
    AlreadyBound,
    /// The person said no to it.
    Declined,
    Refused {
        code: String,
        class: String,
    },
}

#[derive(Deserialize)]
#[serde(tag = "status", rename_all = "snake_case", deny_unknown_fields)]
enum BindingsReply {
    Pending {
        proposal_id: String,
        grant_id: String,
        // Deserialized explicitly so that the member may be null but not absent.
        #[serde(deserialize_with = "Deserialize::deserialize")]
        card_id: Option<String>,
        repos: Vec<RepositoryReply>,
    },
    None {
        repos: Vec<RepositoryReply>,
    },
}

#[derive(Deserialize)]
#[serde(tag = "status", rename_all = "snake_case", deny_unknown_fields)]
enum RepositoryReply {
    Pending {
        repo: String,
    },
    AlreadyBound {
        repo: String,
    },
    Declined {
        repo: String,
    },
    Refused {
        repo: String,
        code: String,
        class: String,
    },
}

impl RepositoryReply {
    fn answer(self) -> (String, RepositoryAnswer) {
        match self {
            Self::Pending { repo } => (repo, RepositoryAnswer::Pending),
            Self::AlreadyBound { repo } => (repo, RepositoryAnswer::AlreadyBound),
            Self::Declined { repo } => (repo, RepositoryAnswer::Declined),
            Self::Refused { repo, code, class } => {
                (repo, RepositoryAnswer::Refused { code, class })
            }
        }
    }
}

impl BindingsProposal {
    /// Decode the answer to a request for `requested`. An answer that doesn't
    /// name exactly these repositories, in this order, is invalid as a whole,
    /// because nothing says which of its parts could be trusted.
    pub fn decode(value: Value, requested: &[String]) -> Result<Self, Failure> {
        if let Some(code) = unknown_operation(&value) {
            return Err(Failure::Transport(code.to_owned()));
        }
        if let Some(result) = value.get("result") {
            let result = result.as_object().ok_or(Failure::InvalidReply)?;
            if value.as_object().is_some_and(|outer| outer.len() != 1)
                || (result.contains_key("error") && result.len() != 1)
            {
                return Err(Failure::InvalidReply);
            }
        }
        let (card, repos) = match response(value)? {
            BindingsReply::Pending {
                proposal_id,
                grant_id,
                card_id,
                repos,
            } => {
                if !valid_proposal_id(&proposal_id)
                    || !crate::github::bot_permissions::valid_grant_id(&grant_id)
                    || card_id.as_ref().is_some_and(String::is_empty)
                {
                    return Err(Failure::InvalidReply);
                }
                let card = OpenCard {
                    proposal_id,
                    card_id,
                };
                (Some(card), repos)
            }
            BindingsReply::None { repos } => (None, repos),
        };
        let (names, repositories): (Vec<_>, Vec<_>) =
            repos.into_iter().map(RepositoryReply::answer).unzip();
        let valid = names == requested
            && repositories.iter().all(|answer| match answer {
                RepositoryAnswer::Pending => card.is_some(),
                RepositoryAnswer::Refused { code, class } => !code.is_empty() && !class.is_empty(),
                RepositoryAnswer::AlreadyBound | RepositoryAnswer::Declined => true,
            });
        if !valid {
            return Err(Failure::InvalidReply);
        }
        Ok(Self { card, repositories })
    }
}

/// The code with which a vault says that it doesn't serve an operation, or
/// doesn't serve it in its present mode. It can come as an error frame or
/// inside the result, so look in every place where a vault puts a code.
fn unknown_operation(reply: &Value) -> Option<&str> {
    ["/code", "/error/code", "/result/error/code"]
        .iter()
        .filter_map(|path| reply.pointer(path).and_then(Value::as_str))
        .find(|code| is_unknown_operation(code))
}

pub(super) fn is_unknown_operation(code: &str) -> bool {
    matches!(code, "unknown_method" | "unsupported_method" | "not_found")
}

fn valid_proposal_id(id: &str) -> bool {
    id.len() == 26
        && id
            .bytes()
            .all(|b| b"0123456789ABCDEFGHJKMNPQRSTVWXYZ".contains(&b))
}
