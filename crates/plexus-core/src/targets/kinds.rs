//! Normalization, rule scopes, and wording for reviewed target kinds.

use crate::manifest::TargetKind;
use crate::text::{is_hidden, is_variation_selector};
use email_address::{EmailAddress, Options};
use reqwest::Url;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// A kind-specific rule covers one exact destination or a wider domain.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TargetScope {
    Exact,
    Domain,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RuleValueError {
    InvalidValue,
    PublicMailDomain,
}

impl TargetKind {
    /// Normalize an invocation argument to the value used for matching.
    pub fn normalize(self, value: &str) -> Option<String> {
        match self {
            Self::Email => normalize_email(value),
            Self::WebHost => normalize_web_url(value),
        }
    }

    /// Derive the wider scope, if offered, for a normalized invocation target.
    pub fn domain_scope(self, normalized: &str) -> Option<&str> {
        match self {
            Self::Email => email_domain_scope(email_domain(normalized)?).ok(),
            Self::WebHost => registered_domain(normalized),
        }
    }

    /// Normalize and validate a proposed rule. An exact web rule takes a bare
    /// host, not a URL; a web domain rule must already name the registered domain.
    pub fn normalize_rule_value(self, scope: TargetScope, value: &str) -> Option<String> {
        self.validate_rule_value(scope, value).ok()
    }

    /// Normalize a proposed rule, distinguishing public mail domains from invalid values.
    pub fn validate_rule_value(
        self,
        scope: TargetScope,
        value: &str,
    ) -> Result<String, RuleValueError> {
        use RuleValueError::InvalidValue;
        match (self, scope) {
            (Self::Email, TargetScope::Exact) => normalize_email(value).ok_or(InvalidValue),
            (Self::Email, TargetScope::Domain) => {
                let domain =
                    idna::domain_to_ascii_strict(value.trim()).map_err(|_| InvalidValue)?;
                email_domain_scope(&domain)?;
                Ok(domain)
            }
            (Self::WebHost, TargetScope::Exact) => normalize_bare_host(value).ok_or(InvalidValue),
            (Self::WebHost, TargetScope::Domain) => {
                let host = normalize_bare_host(value).ok_or(InvalidValue)?;
                (registered_domain(&host) == Some(host.as_str()))
                    .then_some(host)
                    .ok_or(InvalidValue)
            }
        }
    }

    /// Compare a normalized invocation target to a stored rule of this kind.
    /// The public suffix list and public-mail list govern new rules only: consulting them here
    /// could change the reach of a rule the person already approved.
    pub fn matches_rule_value(self, scope: TargetScope, stored: &str, normalized: &str) -> bool {
        match (self, scope) {
            (_, TargetScope::Exact) => stored == normalized,
            (Self::Email, TargetScope::Domain) => email_domain(normalized) == Some(stored),
            (Self::WebHost, TargetScope::Domain) => {
                normalized == stored
                    || normalized
                        .strip_suffix(stored)
                        .is_some_and(|prefix| prefix.ends_with('.'))
            }
        }
    }

    /// The singular and plural nouns for this kind's destinations.
    pub fn nouns(self) -> (&'static str, &'static str) {
        match self {
            Self::Email => ("address", "addresses"),
            Self::WebHost => ("host", "hosts"),
        }
    }

    /// Read a canonical value in words appropriate to its scope.
    pub fn format_rule_value(self, scope: TargetScope, value: &str) -> String {
        match (self, scope) {
            (_, TargetScope::Exact) => value.to_owned(),
            (Self::Email, TargetScope::Domain) => format!("anyone at {value}"),
            (Self::WebHost, TargetScope::Domain) => format!("{value} and its subdomains"),
        }
    }
}

fn normalize_email(value: &str) -> Option<String> {
    // The person reads this text on a card, so it must not read as another
    // address than the one the rules compare.
    if value.chars().any(|ch| ch.is_control() || is_hidden(ch)) {
        return None;
    }
    let (_, address) = email_mailbox(value.trim())?;
    if address.contains(is_variation_selector) {
        return None;
    }
    let (local, domain) = address.rsplit_once('@')?;
    let domain = if let Some(literal) = domain.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
        // The mailbox parser checks literal syntax, but not the IP inside it.
        let literal = literal.to_ascii_lowercase();
        if let Some(ip) = literal.strip_prefix("ipv6:") {
            ip.parse::<Ipv6Addr>().ok()?;
        } else {
            literal.parse::<Ipv4Addr>().ok()?;
        }
        domain.to_ascii_lowercase()
    } else {
        idna::domain_to_ascii_strict(domain).ok()?
    };
    let normalized = format!("{}@{domain}", local.to_lowercase());
    EmailAddress::parse_with_options(&normalized, Options::default().without_display_text())
        .ok()?;
    Some(normalized)
}

/// The display name and the address of one trimmed mailbox. The name is empty
/// when the text is the address alone. Neither part is checked here.
pub(crate) fn email_mailbox(value: &str) -> Option<(&str, &str)> {
    let Some(bracketed) = value.strip_suffix('>') else {
        return Some(("", value));
    };
    // Find the opening bracket outside quoted display text. A mailbox list or
    // group is not a display name; discarding one would leave targets unchecked.
    let mut quoted = false;
    let mut escaped = false;
    for (i, ch) in bracketed.char_indices() {
        if escaped {
            escaped = false;
        } else if quoted && ch == '\\' {
            escaped = true;
        } else if ch == '"' {
            quoted = !quoted;
        } else if !quoted {
            match ch {
                '<' => return Some((bracketed[..i].trim(), bracketed[i + 1..].trim())),
                '>' | '@' | ',' | ':' | ';' | '(' | ')' | '[' | ']' | '\\' => return None,
                _ => {}
            }
        }
    }
    None
}

fn email_domain(value: &str) -> Option<&str> {
    value.rsplit_once('@').map(|(_, domain)| domain)
}

fn email_domain_scope(domain: &str) -> Result<&str, RuleValueError> {
    let registered = registered_domain(domain).ok_or(RuleValueError::InvalidValue)?;
    if public_mail_domains().any(|entry| entry == domain || entry == registered) {
        return Err(RuleValueError::PublicMailDomain);
    }
    Ok(domain)
}

fn public_mail_domains() -> impl Iterator<Item = &'static str> {
    include_str!("kinds/public-mail-domains.txt")
        .lines()
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
}

fn normalize_web_url(value: &str) -> Option<String> {
    let url = Url::parse(value).ok()?;
    if !matches!(url.scheme(), "http" | "https") {
        return None;
    }
    // URL parsing already converts HTTP(S) hosts to lowercase ASCII or a
    // canonical IP literal. No part of the authority other than the host remains.
    let host = url.host_str()?.trim_end_matches('.');
    (!host.is_empty()).then(|| host.to_owned())
}

fn normalize_bare_host(value: &str) -> Option<String> {
    let host = value.trim();
    if host.contains(|c: char| {
        c.is_whitespace() || c.is_control() || matches!(c, '/' | '\\' | '?' | '#' | '@')
    }) || (host.contains(':') && !(host.starts_with('[') && host.ends_with(']')))
    {
        return None;
    }
    normalize_web_url(&format!("https://{host}"))
}

fn registered_domain(host: &str) -> Option<&str> {
    if host.parse::<IpAddr>().is_ok()
        || host.split('.').any(|label| {
            label.is_empty()
                || !label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
    {
        return None;
    }
    // An IP literal, a single label, and the suffix itself have no wider scope.
    psl::domain_str(host)
}

#[cfg(test)]
mod tests;
