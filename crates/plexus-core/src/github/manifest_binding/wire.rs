//! The manifest-binding ManagementSurface replies. Error frames and domain
//! refusals stay separate: a malformed request is not a repository verdict.

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use serde::{de::DeserializeOwned, Deserialize, Deserializer};
use serde_json::Value;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Remedy {
    Retry,
    TerminalRepository,
    StopAgent,
    Stop,
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Refusal {
    pub code: String,
    pub class: String,
    pub version: Option<i64>,
    pub manifest_sha256: Option<String>,
    pub remedy_member: Option<String>,
}

impl Refusal {
    pub fn remedy(&self) -> Remedy {
        let (class, remedy) = match self.code.as_str() {
            "one_tap_disabled"
            | "identity_unavailable"
            | "github_unavailable"
            | "stale_base"
            | "store_error"
            | "pairing_unavailable"
            | "home_unavailable"
            | "unknown_version" => ("transient", Remedy::Retry),
            // already_bound carries a stored version to follow to readiness;
            // superseded needs a fresh proposal on the next discovery pass.
            "already_bound" | "superseded" => ("permanent", Remedy::Retry),
            "not_installed" | "installation_all" | "bound_to_other_agent" | "expired" => {
                ("permanent", Remedy::TerminalRepository)
            }
            "identity_mismatch" => ("permanent", Remedy::StopAgent),
            "not_found"
            | "manifest_setup_incomplete"
            | "installation_unusable"
            | "installation_too_large"
            | "not_reproducible"
            | "phone_not_registered"
            | "secret_home_elsewhere"
            | "remote_setup_incomplete"
            | "approval_invalid"
            | "secret_setup_incomplete" => ("permanent", Remedy::Stop),
            _ => return Remedy::Stop,
        };
        if self.class != class {
            return Remedy::Stop;
        }
        if self.code == "already_bound"
            && !matches!((&self.version, &self.manifest_sha256), (Some(v), Some(h)) if *v > 0 && valid_hash(h))
        {
            return Remedy::Stop;
        }
        remedy
    }
}

pub fn transport_remedy(code: &str) -> Remedy {
    match code {
        "unknown_method"
        | "invalid_params"
        | "invalid_request"
        | "flow_scopes_unsupported"
        | "invalid_control_body"
        | "unknown_module" => Remedy::Stop,
        _ => Remedy::Retry,
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Failure {
    Domain(Refusal),
    Transport(String),
    InvalidReply,
}

impl Failure {
    pub fn remedy(&self) -> Remedy {
        match self {
            Self::Domain(refusal) => refusal.remedy(),
            Self::Transport(code) => transport_remedy(code),
            Self::InvalidReply => Remedy::Stop,
        }
    }
    pub fn code(&self) -> &str {
        match self {
            Self::Domain(refusal) => &refusal.code,
            Self::Transport(code) => code,
            Self::InvalidReply => "invalid_manifest_reply",
        }
    }
    /// Whether asking again soon can help, for the grants-mode questions.
    pub(super) fn ends_by_itself(&self) -> bool {
        match self {
            Self::InvalidReply => false,
            // By class, not by code: the vault may add codes.
            Self::Domain(refusal) => refusal.class == "transient",
            Self::Transport(_) => self.remedy() == Remedy::Retry,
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

pub fn valid_hash(hash: &str) -> bool {
    hash.len() == 64
        && hash
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Proposal {
    pub status: String,
    pub proposal_id: String,
    pub statement_b64url: String,
    pub manifest_version: i64,
    pub manifest_sha256: String,
    pub expires_at_ms: i64,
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
                    || !crate::github::agent_policy::valid_grant_id(&grant_id)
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

#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Statement {
    pub v: String,
    pub proposal_id: String,
    pub agent_id: String,
    pub app_slug: String,
    pub repo: String,
    pub installation_permissions: std::collections::BTreeMap<String, String>,
    pub manifest_version: i64,
    pub manifest_sha256: String,
    pub prior_version: i64,
    pub prior_sha256: String,
    pub expires_at_ms: i64,
}

impl Proposal {
    pub fn statement(&self, agent: &str, slug: &str, repo: &str) -> Result<Statement, Failure> {
        let bytes = URL_SAFE_NO_PAD
            .decode(&self.statement_b64url)
            .map_err(|_| Failure::InvalidReply)?;
        let statement: Statement =
            serde_json::from_slice(&bytes).map_err(|_| Failure::InvalidReply)?;
        if self.status != "approval_required"
            || self.proposal_id.len() != 26
            || !self
                .proposal_id
                .bytes()
                .all(|b| b"0123456789ABCDEFGHJKMNPQRSTVWXYZ".contains(&b))
            || self.manifest_version <= 0
            || !valid_hash(&self.manifest_sha256)
            || statement.v != "ck-manifest-binding-statement/v1"
            || statement.proposal_id != self.proposal_id
            || statement.agent_id != agent
            || statement.app_slug != slug
            || !statement.repo.eq_ignore_ascii_case(repo)
            || statement.manifest_version != self.manifest_version
            || statement.manifest_sha256 != self.manifest_sha256
            || statement.expires_at_ms != self.expires_at_ms
            || statement.prior_version <= 0
            || statement.prior_version.checked_add(1) != Some(self.manifest_version)
            || !valid_hash(&statement.prior_sha256)
            || statement
                .installation_permissions
                .values()
                .any(|v| !matches!(v.as_str(), "read" | "write" | "admin"))
        {
            return Err(Failure::InvalidReply);
        }
        Ok(statement)
    }
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Notice {
    pub kind: String,
    pub epoch: String,
    pub seq: u64,
    pub version: Option<i64>,
    pub manifest_sha256: Option<String>,
}

impl Notice {
    pub fn decode(value: Value) -> Result<Self, Failure> {
        let notice: Self = serde_json::from_value(value).map_err(|_| Failure::InvalidReply)?;
        if notice.kind != "changed"
            || notice.seq == 0
            || notice.epoch.is_empty()
            || !matches!(
                (&notice.version, &notice.manifest_sha256),
                (None, None) | (Some(1..), Some(_))
            )
            || notice
                .manifest_sha256
                .as_deref()
                .is_some_and(|h| !valid_hash(h))
        {
            return Err(Failure::InvalidReply);
        }
        Ok(notice)
    }
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ActiveStatus {
    pub version: i64,
    pub manifest_sha256: String,
    pub ready: bool,
    pub computers: Vec<Computer>,
    /// The signed agent policy the vault pairs with this manifest version. It is
    /// reported for information only: whether plexus binds a newly approved
    /// repository to its bot after the approving device (phone or desktop) gives
    /// its one-tap approval still depends only on the manifest version being
    /// active on every computer.
    #[serde(default, deserialize_with = "deserialize_policy_pairing")]
    pub policy: PolicyPairing,
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub enum PolicyPairing {
    /// The vault has not signed its first policy yet.
    #[default]
    Absent,
    /// The queried manifest version has no paired policy.
    Unpaired,
    Paired(PairedPolicy),
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct PairedPolicy {
    pub version: i64,
    pub policy_sha256: String,
}

fn deserialize_policy_pairing<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<PolicyPairing, D::Error> {
    match Value::deserialize(deserializer)? {
        Value::Null => Ok(PolicyPairing::Unpaired),
        value @ Value::Object(_) => {
            let policy: PairedPolicy =
                serde_json::from_value(value).map_err(serde::de::Error::custom)?;
            if !valid_hash(&policy.policy_sha256) {
                return Err(serde::de::Error::custom("invalid policy_sha256"));
            }
            Ok(PolicyPairing::Paired(policy))
        }
        _ => Err(serde::de::Error::custom("policy must be an object or null")),
    }
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Computer {
    pub member_id: String,
    pub version: Option<i64>,
    pub payload_sha256: Option<String>,
    pub verdict: Option<String>,
    pub reason: Option<String>,
    pub reported_at_ms: Option<i64>,
}

impl ActiveStatus {
    pub fn ready_for(&self, version: i64, hash: &str) -> bool {
        self.ready
            && self.version == version
            && self.manifest_sha256 == hash
            && valid_hash(hash)
            && !self.computers.is_empty()
            && self
                .computers
                .windows(2)
                .all(|w| w[0].member_id < w[1].member_id)
            && self.computers.iter().all(|c| {
                !c.member_id.is_empty()
                    && c.version == Some(version)
                    && c.payload_sha256.as_deref() == Some(hash)
                    && c.verdict.as_deref() == Some("valid")
                    && c.reported_at_ms.is_some()
                    && c.reason.is_none()
            })
    }
}
