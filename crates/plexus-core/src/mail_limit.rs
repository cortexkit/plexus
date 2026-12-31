//! The local limit on a Fonso's ordinary access to Gmail.

pub(crate) const LIMITED_CODE: &str = "limited_to_assigned_mail";
pub(crate) const LIMITED_NOT_RUN: &str = "not_run:limited_to_assigned_mail";
pub(crate) const LIMITED_MESSAGE: &str =
    "Your person limited your mail to the assigned addresses. Use mail_gmail.";
pub(crate) const UNKNOWN_CODE: &str = "mail_limits_unknown";
pub(crate) const UNKNOWN_MESSAGE: &str = "Mail restrictions are not known yet. Try again shortly.";

/// A restriction decision from the assignment owner, not a tool argument.
pub struct Entry {
    pub agent_id: String,
    pub restriction_revision: String,
    pub broad_access_restricted: bool,
}

/// What the reader could establish about the owner's list.
pub enum OwnerSnapshot<'a> {
    NoFeature,
    Restrictions {
        entries: &'a [Entry],
        complete: bool,
        state: OwnerState,
        /// This computer's group as it was before the list was asked for
        /// (`PlexusStore::fleet_last_group`). If it changed since, the list may
        /// still be the one of the earlier group.
        group: Option<&'a str>,
    },
}

/// How the owner's list stands to the one that all computers share.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OwnerState {
    Current,
    /// It's connected and still has changes to read.
    Stale,
    /// It can't reach the other computers.
    Offline,
}

/// A tool catalog pin and the connections it must leave out.
pub struct CatalogLimit {
    pub revision: String,
    pub limited: bool,
    pub hidden: std::collections::BTreeSet<String>,
}

/// Match the address that the connection uses, not the plugin or action name.
pub fn is_gmail(address: &str) -> bool {
    reqwest::Url::parse(address)
        .ok()
        .and_then(|url| {
            url.host_str().map(|host| {
                host.strip_suffix('.')
                    .unwrap_or(host)
                    .eq_ignore_ascii_case("gmailmcp.googleapis.com")
            })
        })
        .unwrap_or(false)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Refusal {
    Limited,
    Unknown,
}

impl Refusal {
    pub(crate) fn code(self) -> &'static str {
        match self {
            Self::Limited => LIMITED_CODE,
            Self::Unknown => UNKNOWN_CODE,
        }
    }

    pub(crate) fn message(self) -> &'static str {
        match self {
            Self::Limited => LIMITED_MESSAGE,
            Self::Unknown => UNKNOWN_MESSAGE,
        }
    }

    pub(crate) fn denial(self) -> crate::Denial {
        match self {
            Self::Limited => crate::Denial::LimitedToAssignedMail,
            Self::Unknown => crate::Denial::MailLimitsUnknown,
        }
    }
}

/// A refusal of ordinary Gmail access, shared by authorization and dispatch replies.
pub fn refusal_details(code: &str) -> Option<(&'static str, bool, crate::causes::Why)> {
    use crate::causes::Why;
    match code {
        LIMITED_CODE => Some((LIMITED_MESSAGE, false, Why::LimitedToAssignedMail)),
        UNKNOWN_CODE => Some((UNKNOWN_MESSAGE, true, Why::MailLimitsUnknown)),
        _ => None,
    }
}

pub(crate) fn agents(
    scope: Option<&crate::scope::CallScope>,
    worker_for: Option<&str>,
    paired: Option<&crate::federated::FederatedCaller>,
) -> Vec<String> {
    if let Some(paired) = paired {
        return crate::federated::acting_fonso(paired.claim.claim.as_ref())
            .filter(|agent| !agent.is_empty())
            .map(str::to_owned)
            .into_iter()
            .collect();
    }
    // A trusted owner names the Fonso of a run or flow even when that scope
    // doesn't delegate the Fonso's own ordinary connector authority.
    let local = scope
        .filter(|scope| scope.owner_authorized)
        .and_then(|scope| scope.agent_id.as_deref());
    local
        .into_iter()
        .chain(worker_for.filter(|agent| Some(*agent) != local))
        .filter(|agent| !agent.is_empty())
        .map(str::to_owned)
        .collect()
}
