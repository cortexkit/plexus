//! Verified Gmail senders and recipient scopes. Mail content never goes to the vault.

use crate::credentials::{CkcredRoutePeer, CredentialError, TransientCredentialError};
use crate::manifest::TargetKind;
use crate::targets::{RuleValueError, TargetScope};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

/// The longest name that may stand before a recipient's address. A longer one
/// can push the address out of the person's sight.
pub const NAME_CHARS: usize = 80;

/// Why the person couldn't judge a recipient or subject by reading the card.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MisleadingText {
    Hidden(char),
    LongName,
    LineBreak,
}

impl MisleadingText {
    /// What to change in the argument `field`. The argument's own text is
    /// never repeated: a hidden character is given by its number.
    pub fn advice(self, field: &str) -> String {
        match self {
            Self::Hidden(ch) => format!(
                "`{field}` contains U+{:04X}, a character that can't be seen or that changes the \
                 reading direction, so the person couldn't check the recipient. Remove it, or give \
                 only the address.",
                u32::from(ch)
            ),
            Self::LongName => format!(
                "A name in `{field}` is longer than {NAME_CHARS} characters. Shorten it, or give \
                 only the address."
            ),
            Self::LineBreak => {
                format!("`{field}` must be a single line. Remove the line break.")
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Account {
    pub credential_id: String,
    pub account_id: String,
    pub address: String,
}

#[derive(Clone, Default)]
pub struct SignIn {
    pub credential_id: Option<String>,
    pub account_id: Option<String>,
    pub address: Option<String>,
}

impl SignIn {
    pub fn account(&self) -> Option<Account> {
        Some(Account {
            credential_id: self.credential_id.clone()?,
            account_id: self.account_id.clone()?,
            address: self.address.clone()?,
        })
    }

    pub fn reason(&self) -> Option<&'static str> {
        if self.credential_id.is_none() {
            Some("sign_in_missing")
        } else if self.account_id.is_none() || self.address.is_none() {
            Some("sender_unverified")
        } else {
            None
        }
    }
}

/// A metadata-only read of the active sign-in rows under the existing connector grant.
pub fn list_sign_ins(peer: &dyn CkcredRoutePeer) -> Result<Vec<SignIn>, CredentialError> {
    let unavailable = || CredentialError::Transient(TransientCredentialError::VaultLocked);
    let reply = peer
        .call("credential.list_scoped", json!({}))
        .map_err(|_| unavailable())?;
    let rows = reply
        .pointer("/result/credentials")
        .and_then(Value::as_array)
        .ok_or_else(unavailable)?;
    let mut sign_ins = std::collections::BTreeMap::new();
    for row in rows {
        // Other OAuth providers do not attest to the account that sends Gmail.
        if row["type"] != "oauth"
            || row["state"] != "active"
            || row["provider"] != "google-workspace"
        {
            continue;
        }
        let text = |name| {
            row.get(name)
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
        };
        let Some(id) = text("id") else { continue };
        let address = text("email").filter(|s| TargetKind::Email.normalize(s).is_some());
        let sign_in = SignIn {
            credential_id: Some(id.into()),
            account_id: text("account_id").map(str::to_owned),
            address: address.map(str::to_owned),
        };
        if sign_ins.insert(id, sign_in).is_some() {
            return Err(unavailable());
        }
    }
    Ok(sign_ins.into_values().collect())
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(
    tag = "kind",
    content = "value",
    rename_all = "snake_case",
    deny_unknown_fields
)]
pub enum Recipients {
    Exact(String),
    Domain(String),
    Anyone,
}

impl Recipients {
    pub fn normalized(&self) -> Result<Self, RuleValueError> {
        let email = TargetKind::Email;
        Ok(match self {
            Self::Exact(s) => Self::Exact(email.validate_rule_value(TargetScope::Exact, s)?),
            Self::Domain(s) => Self::Domain(email.validate_rule_value(TargetScope::Domain, s)?),
            Self::Anyone => Self::Anyone,
        })
    }

    pub(crate) fn rank(&self, address: &str) -> Option<u8> {
        match self {
            Self::Exact(s) => (s == address).then_some(2),
            Self::Domain(s) => TargetKind::Email
                .matches_rule_value(TargetScope::Domain, s, address)
                .then_some(1),
            Self::Anyone => Some(0),
        }
    }

    /// The same for a block, which reaches further than a permission; see `targets/refused.rs`.
    pub(crate) fn refusal_rank(&self, address: &str) -> Option<u8> {
        let email = TargetKind::Email;
        match self {
            Self::Exact(s) => email.refuses(TargetScope::Exact, s, address).then_some(2),
            Self::Domain(s) => email.refuses(TargetScope::Domain, s, address).then_some(1),
            Self::Anyone => Some(0),
        }
    }

    pub fn label(&self) -> String {
        match self {
            Self::Exact(address) => address.clone(),
            Self::Domain(domain) => format!("anyone at {domain}"),
            Self::Anyone => "anyone".into(),
        }
    }
}
