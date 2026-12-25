//! Stable capability names for grant refusals and restoration checks.
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use serde::{Deserialize, Serialize};
use serde_json::Value;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Layer {
    Module,
    Agent,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Cause {
    Missing,
    Expired,
    ActionSelector,
    RiskCeiling,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GrantTarget {
    pub layer: Layer,
    pub grantee: String,
    pub tool: String,
    pub connection: Option<String>,
    pub action: String,
}

impl GrantTarget {
    pub fn new(
        layer: Layer,
        grantee: &str,
        tool: &str,
        connection: Option<&str>,
        action: &str,
    ) -> Self {
        Self {
            layer,
            grantee: grantee.into(),
            tool: tool.into(),
            connection: connection.map(str::to_owned),
            action: action.into(),
        }
    }
    pub fn reference(&self) -> String {
        let bytes =
            crate::jcs::canonicalize(&serde_json::to_value(self).expect("grant target JSON"));
        // The tuple is non-secret metadata. Encoding it lets a restoration check
        // resolve a deleted grant without writing a separate lookup table.
        format!(
            "g1.{}",
            encode(&bytes.expect("grant target canonical JSON"))
        )
    }
    pub fn decode(reference: &str) -> Option<Self> {
        let bytes = decode(reference.strip_prefix("g1.")?)?;
        let target: Self = serde_json::from_slice(&bytes).ok()?;
        (target.reference() == reference).then_some(target)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct GrantDetail {
    pub grant: String,
    pub grant_label: String,
    pub layer: Layer,
    pub connection: Option<String>,
    pub action: String,
    pub cause: Cause,
    #[serde(skip)]
    waiting_for_drain: bool,
}

/// A layer code cannot be constructed separately from its mandatory detail.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GrantRefusal {
    detail: GrantDetail,
}
impl GrantRefusal {
    pub fn new(target: GrantTarget, cause: Cause) -> Self {
        let layer = match target.layer {
            Layer::Module => "module",
            Layer::Agent => "agent",
        };
        let capability = if target.tool == "web_search" {
            "web search".into()
        } else {
            let tool_label = match target.tool.as_str() {
                "code_search" => crate::code_search::TOOL_NAME,
                tool => tool,
            };
            format!(
                "{}: {} on {}",
                tool_label,
                target.action,
                target.connection.as_deref().unwrap_or("unknown connection")
            )
        };
        Self {
            detail: GrantDetail {
                grant: target.reference(),
                grant_label: format!("{capability} ({layer} grant for {})", target.grantee),
                layer: target.layer,
                connection: target.connection,
                action: target.action,
                cause,
                waiting_for_drain: false,
            },
        }
    }
    pub fn code(&self) -> &'static str {
        match self.detail.layer {
            Layer::Module => "module_grant_absent",
            Layer::Agent => "agent_grant_absent",
        }
    }
    pub fn detail(&self) -> &GrantDetail {
        &self.detail
    }
    pub(crate) fn while_waiting_for_drain(mut self) -> Self {
        self.detail.waiting_for_drain = true;
        self
    }
    pub fn waiting_for_drain(&self) -> bool {
        self.detail.waiting_for_drain
    }
    pub fn wire(&self) -> Value {
        serde_json::json!({"code":self.code(), "detail":self.detail})
    }
}

/// Grant references use base64url without padding, decoded strictly: padding,
/// characters outside the URL-safe alphabet, impossible lengths and non-zero
/// trailing bits are all refused, so each reference has exactly one spelling.
fn encode(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}
fn decode(text: &str) -> Option<Vec<u8>> {
    URL_SAFE_NO_PAD.decode(text).ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn grant_refs_use_canonical_base64url_and_round_trip() {
        for (bytes, expected) in [
            (b"f".as_slice(), "Zg"),
            (b"fo".as_slice(), "Zm8"),
            (b"foo".as_slice(), "Zm9v"),
            (b"foob".as_slice(), "Zm9vYg"),
        ] {
            assert_eq!(encode(bytes), expected);
            assert_eq!(decode(expected).unwrap(), bytes);
        }
        let target = GrantTarget::new(
            Layer::Agent,
            "agent_unicode_ü",
            "github",
            Some("conn/with spaces"),
            "create_issue",
        );
        assert_eq!(
            GrantTarget::decode(&target.reference()),
            Some(target.clone())
        );
        assert_eq!(decode("Zg="), None);
        assert_eq!(decode("Zh"), None);
        assert!(GrantTarget::decode("g1.e30").is_none());
        let decoded = decode(target.reference().strip_prefix("g1.").unwrap()).unwrap();
        assert_eq!(String::from_utf8(decoded).unwrap(), "{\"action\":\"create_issue\",\"connection\":\"conn/with spaces\",\"grantee\":\"agent_unicode_ü\",\"layer\":\"agent\",\"tool\":\"github\"}");
    }
}
