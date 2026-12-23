//! A service's refusal that names the permissions a call needs.
//!
//! An OAuth resource server answers a call its sign-in is too narrow for with
//! `WWW-Authenticate: Bearer error="insufficient_scope", scope="…"` (RFC 6750
//! section 3.1). MCP servers send it as an HTTP 403 header or repeat the header
//! value in a tool's error result. Only the permission names are kept: the
//! challenge's description and address are the service's own text and stay out
//! of every reply, card and log.

use std::collections::BTreeSet;

use reqwest::header::{HeaderMap, WWW_AUTHENTICATE};
use serde_json::Value;

/// The member of a tool result's `_meta` that holds the header values.
const RESULT_MEMBER: &str = "mcp/www_authenticate";
const MAX_NAMES: usize = 512;
const MAX_NAME_BYTES: usize = 256;
const MAX_NAMES_BYTES: usize = 16 * 1024;
/// One header value longer than this is not read. It leaves room for the
/// longest permitted list of names beside the challenge's other parameters.
const MAX_HEADER_BYTES: usize = 64 * 1024;

/// The permissions a service says a call needs, sorted and distinct: those the
/// sign-in already has together with the missing ones. Never empty.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScopeChallenge(BTreeSet<String>);

impl ScopeChallenge {
    /// The first readable `insufficient_scope` challenge of an HTTP refusal.
    pub(crate) fn from_headers(headers: &HeaderMap) -> Option<Self> {
        headers
            .get_all(WWW_AUTHENTICATE)
            .iter()
            .find_map(|value| Self::from_header(&String::from_utf8_lossy(value.as_bytes())))
    }

    /// The challenge a tool's error result carries, as one header value or a
    /// list of them. A list with anything but text in it is not a challenge.
    pub(crate) fn from_tool_result(result: &Value) -> Option<Self> {
        match result.get("_meta")?.get(RESULT_MEMBER)? {
            Value::String(header) => Self::from_header(header),
            Value::Array(headers) => {
                let headers = headers
                    .iter()
                    .map(Value::as_str)
                    .collect::<Option<Vec<_>>>()?;
                headers.into_iter().find_map(Self::from_header)
            }
            _ => None,
        }
    }

    fn from_header(header: &str) -> Option<Self> {
        if header.len() > MAX_HEADER_BYTES {
            return None;
        }
        challenges(header)?
            .into_iter()
            .filter(|challenge| challenge.scheme.eq_ignore_ascii_case("bearer"))
            .filter(|challenge| challenge.param("error") == Some("insufficient_scope"))
            .find_map(|challenge| {
                Self::from_names(
                    challenge
                        .param("scope")?
                        .split(' ')
                        .filter(|n| !n.is_empty()),
                )
            })
    }

    /// `None` when there is no name, when one breaks the grammar of permission
    /// names, or when they exceed the limits of [`within_bounds`].
    pub fn from_names<'a>(names: impl IntoIterator<Item = &'a str>) -> Option<Self> {
        let names = names
            .into_iter()
            .map(|name| valid_name(name).then(|| name.to_owned()))
            .collect::<Option<BTreeSet<_>>>()?;
        within_bounds(&names).then_some(Self(names))
    }

    pub fn names(&self) -> &BTreeSet<String> {
        &self.0
    }
}

/// Whether one sign-in can ask for these names. The vault, which starts the
/// sign-in, and Approvals, whose card carries the names to it, both refuse more
/// than 512 names or 16 KiB of them.
pub fn within_bounds(names: &BTreeSet<String>) -> bool {
    let bytes: usize = names.iter().map(|name| name.len() + 1).sum();
    !names.is_empty() && names.len() <= MAX_NAMES && bytes <= MAX_NAMES_BYTES + 1
}

/// The `scope-token` grammar of RFC 6749 section 3.3.
fn valid_name(name: &str) -> bool {
    (1..=MAX_NAME_BYTES).contains(&name.len())
        && name
            .bytes()
            .all(|byte| matches!(byte, 0x21 | 0x23..=0x5b | 0x5d..=0x7e))
}

struct Challenge {
    scheme: String,
    params: Vec<(String, String)>,
}

impl Challenge {
    /// The parameter's value; `None` also when it is repeated, because then
    /// nothing says which of them counts.
    fn param(&self, name: &str) -> Option<&str> {
        let mut found = self
            .params
            .iter()
            .filter(|(key, _)| key.eq_ignore_ascii_case(name));
        let (_, value) = found.next()?;
        found.next().is_none().then_some(value.as_str())
    }
}

/// The challenges of one header value (RFC 9110 section 11.6.1), or `None` if
/// it does not follow the grammar. A comma separates parameters as well as
/// challenges, so a name counts as a scheme only when no `=` follows it.
fn challenges(header: &str) -> Option<Vec<Challenge>> {
    let mut rest = header;
    let mut found: Vec<Challenge> = Vec::new();
    loop {
        rest = rest.trim_start_matches([' ', '\t', ',']);
        if rest.is_empty() {
            return Some(found);
        }
        let (name, after) = token(rest)?;
        if let Some(value) = trim(after).strip_prefix('=') {
            let (value, after) = param_value(trim(value))?;
            found.last_mut()?.params.push((name.to_owned(), value));
            rest = list_end(after)?;
            continue;
        }
        found.push(Challenge {
            scheme: name.to_owned(),
            params: Vec::new(),
        });
        rest = match list_end(after) {
            Some(end) => end,
            // Something follows the scheme on the same list element: a single
            // opaque value, or the first parameter, read by the next turn.
            None if after.starts_with(' ') => after_token68(trim(after)).unwrap_or(after),
            None => return None,
        };
    }
}

fn trim(text: &str) -> &str {
    text.trim_start_matches([' ', '\t'])
}

/// The rest of the list when nothing but its separator comes next.
fn list_end(text: &str) -> Option<&str> {
    let text = trim(text);
    (text.is_empty() || text.starts_with(',')).then_some(text)
}

fn token(text: &str) -> Option<(&str, &str)> {
    let end = text
        .find(|ch: char| !(ch.is_ascii_alphanumeric() || "!#$%&'*+-.^_`|~".contains(ch)))
        .unwrap_or(text.len());
    (end > 0).then(|| text.split_at(end))
}

fn after_token68(text: &str) -> Option<&str> {
    let end = text
        .find(|ch: char| !(ch.is_ascii_alphanumeric() || "-._~+/".contains(ch)))
        .unwrap_or(text.len());
    (end > 0)
        .then(|| list_end(text[end..].trim_start_matches('=')))
        .flatten()
}

fn param_value(text: &str) -> Option<(String, &str)> {
    let Some(quoted) = text.strip_prefix('"') else {
        return token(text).map(|(value, rest)| (value.to_owned(), rest));
    };
    let mut value = String::new();
    let mut chars = quoted.char_indices();
    while let Some((at, ch)) = chars.next() {
        let ch = match ch {
            '"' => return Some((value, &quoted[at + 1..])),
            '\\' => chars.next()?.1,
            ch => ch,
        };
        if ch.is_control() && ch != '\t' {
            return None;
        }
        value.push(ch);
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn names(header: &str) -> Option<Vec<String>> {
        ScopeChallenge::from_header(header).map(|found| found.0.into_iter().collect())
    }

    #[test]
    fn reads_the_challenge_whatever_surrounds_it() {
        for header in [
            r#"Bearer error="insufficient_scope", scope="b a""#,
            r#"bearer SCOPE="b a",Error=insufficient_scope"#,
            r#"Bearer error = "insufficient_scope" , scope = "a  b""#,
            r#"Basic realm="x, Bearer error=\"no\"", Bearer realm="r", error="insufficient_scope", scope="b a""#,
            r#"Negotiate YWJj==, Bearer error="insufficient_scope", scope="a b a", error_description="Say \"please\", ok""#,
            r#"Negotiate, Bearer error="invalid_token", scope="c", Bearer error="insufficient_scope", scope="a b""#,
            r#"Bearer error="insufficient\_scope", scope="a \b", DPoP algs="ES256""#,
        ] {
            assert_eq!(
                names(header),
                Some(vec!["a".into(), "b".into()]),
                "{header}"
            );
        }
    }

    #[test]
    fn anything_else_is_no_challenge() {
        for header in [
            "",
            "Bearer",
            r#"Bearer error="insufficient_scope""#,
            r#"Bearer error="insufficient_scope", scope="""#,
            r#"Bearer error="insufficient_scope", scope=" ""#,
            r#"Bearer error="invalid_token", scope="a""#,
            r#"Bearer error="INSUFFICIENT_SCOPE", scope="a""#,
            r#"DPoP error="insufficient_scope", scope="a""#,
            r#"error="insufficient_scope", scope="a""#,
            r#"Bearer error="insufficient_scope", scope="a"#,
            r#"Bearer error="insufficient_scope", scope="a\"#,
            r#"Bearer error="insufficient_scope" scope="a""#,
            r#"Bearer error="insufficient_scope", scope="a", scope="b""#,
            r#"Bearer error="insufficient_scope", scope="a é""#,
            r#"Bearer error="insufficient_scope", scope="a\\b""#,
            "Bearer error=\"insufficient_scope\", scope=\"a\tb\"",
            "Bearer error=\"insufficient_scope\", scope=\"a\u{7}\"",
            r#"Bearer error="insufficient_scope", scope="a", @"#,
        ] {
            assert_eq!(names(header), None, "{header}");
        }
    }

    #[test]
    fn names_are_bounded_in_length_number_and_total() {
        let read = |scope: String| {
            names(&format!(
                r#"Bearer error="insufficient_scope", scope="{scope}""#
            ))
        };
        let list = |count: usize, width: usize| {
            (0..count)
                .map(|n| format!("{n:0width$}"))
                .collect::<Vec<_>>()
                .join(" ")
        };
        assert_eq!(read("x".repeat(256)).unwrap().len(), 1);
        assert_eq!(read("x".repeat(257)), None);
        assert_eq!(read(list(512, 4)).unwrap().len(), 512);
        assert_eq!(read(list(513, 4)), None);
        // 64 names of 255 bytes and their separators are 16 KiB less one byte.
        assert_eq!(read(list(64, 255)).unwrap().len(), 64);
        assert_eq!(read(format!("{} x", list(64, 255))), None);
    }

    #[test]
    fn a_tool_result_carries_one_value_or_a_list() {
        let header = r#"Bearer error="insufficient_scope", scope="a""#;
        let read = |member: Value| {
            ScopeChallenge::from_tool_result(
                &json!({"isError": true, "_meta": {"mcp/www_authenticate": member}}),
            )
        };
        assert!(read(json!(header)).is_some());
        assert!(read(json!(["Basic realm=x", header])).is_some());
        for other in [
            json!(null),
            json!({}),
            json!([]),
            json!([header, 1]),
            json!("x"),
        ] {
            assert_eq!(read(other), None);
        }
        assert_eq!(ScopeChallenge::from_tool_result(&json!({})), None);
    }
}
