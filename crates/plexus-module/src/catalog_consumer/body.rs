use super::Refusal;
use plexus_core::manifest::AuthMode;
use serde_json::{Map, Value};
use std::collections::BTreeSet;

pub(super) const GUIDE_LIMIT: u64 = 16_384;
// Signed catalog documents use integers exactly representable in ECMAScript.
const MAX_SAFE_INTEGER: u64 = (1 << 53) - 1;

#[derive(Debug)]
pub(super) struct Connector<'a> {
    pub(super) manifest: File<'a>,
    pub(super) auth: AuthMode,
    pub(super) oauth_profile: Option<&'a str>,
    pub(super) scopes: BTreeSet<String>,
    pub(super) key_provider: Option<&'a str>,
    pub(super) actions: Actions,
    pub(super) capability: Capability<'a>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Actions {
    Listed { reads: u64, writes: u64 },
    FromServer,
}

#[derive(Debug)]
pub(super) struct Capability<'a> {
    pub(super) tag: &'a str,
    pub(super) title: &'a str,
    pub(super) summary: &'a str,
    pub(super) guide: File<'a>,
}

#[derive(Debug)]
pub(super) struct File<'a> {
    pub(super) path: &'a str,
    pub(super) sha256: &'a str,
    pub(super) bytes: u64,
}

pub(super) fn parse(manifest: &Value) -> Result<Option<Connector<'_>>, Refusal> {
    let body = object(
        &manifest["body"],
        "body",
        &["connector", "capability", "skills", "flows"],
    )?;
    references(
        body.get("skills"),
        &manifest["requires"]["packages"],
        "body.skills",
    )?;
    references(
        body.get("flows"),
        &manifest["requires"]["packages"],
        "body.flows",
    )?;
    let (connector, capability) = match (body.get("connector"), body.get("capability")) {
        (None, None) => return Ok(None),
        (Some(connector), Some(capability)) => (connector, capability),
        _ => {
            return Err(invalid(
                "body.capability",
                "connector and capability must appear together",
            ))
        }
    };
    let connector = object(
        connector,
        "body.connector",
        &["manifest", "auth", "actions", "tools"],
    )?;
    let file = listed_file(
        connector.get("manifest"),
        &manifest["files"],
        "body.connector.manifest",
    )?;
    let auth = object(
        connector.get("auth").unwrap_or(&Value::Null),
        "body.connector.auth",
        &["method", "oauth_profile", "key_provider", "scopes"],
    )?;
    let method = auth.get("method").and_then(Value::as_str);
    let scopes = oauth_scopes(method, auth.get("scopes"))?;
    let method = match method {
        Some("oauth") => AuthMode::Oauth,
        Some("api_key") => AuthMode::ApiKey,
        Some("none") => AuthMode::None,
        _ => {
            return Err(invalid(
                "body.connector.auth.method",
                "expected oauth, api_key or none",
            ))
        }
    };
    let oauth_profile = match (method, auth.get("oauth_profile")) {
        (AuthMode::Oauth, profile) => Some(text(profile, "body.connector.auth.oauth_profile")?),
        (_, Some(_)) => {
            return Err(invalid(
                "body.connector.auth.oauth_profile",
                "allowed only for oauth",
            ))
        }
        (_, None) => None,
    };
    let key_provider_field = "body.connector.auth.key_provider";
    let key_provider = match (method, auth.get("key_provider")) {
        (AuthMode::ApiKey, provider) => {
            let provider = text(provider, key_provider_field)?;
            if provider.len() > 64
                || !provider
                    .bytes()
                    .all(|byte| matches!(byte, b'a'..=b'z' | b'0'..=b'9' | b'_' | b'-' | b'.'))
            {
                return Err(invalid(
                    key_provider_field,
                    "expected 1-64 bytes of a-z, 0-9, _, -, or .",
                ));
            }
            // Personal server keys name one added server (`mcp-remote`) or one
            // local environment value (`mcp-env-*`). A plugin declaring one
            // would have its connection bound to the person's own server keys.
            if provider == "mcp-remote" || provider.starts_with("mcp-env-") {
                return Err(invalid(
                    key_provider_field,
                    "mcp-remote and mcp-env-* providers are reserved for personal server keys",
                ));
            }
            Some(provider)
        }
        (_, Some(_)) => return Err(invalid(key_provider_field, "allowed only for api_key")),
        (_, None) => None,
    };
    let actions = if let Some(tools) = connector.get("tools") {
        if tools.as_str() != Some("from_server") {
            return Err(invalid("body.connector.tools", "expected from_server"));
        }
        if connector.contains_key("actions") {
            return Err(invalid(
                "body.connector.actions",
                "must be absent when tools are listed by the server",
            ));
        }
        Actions::FromServer
    } else {
        let actions = object(
            connector.get("actions").unwrap_or(&Value::Null),
            "body.connector.actions",
            &["reads", "writes"],
        )?;
        Actions::Listed {
            reads: count(actions.get("reads"), "body.connector.actions.reads")?,
            writes: count(actions.get("writes"), "body.connector.actions.writes")?,
        }
    };

    let capability = object(
        capability,
        "body.capability",
        &["tag", "title", "summary", "guide"],
    )?;
    let tag = capability
        .get("tag")
        .and_then(Value::as_str)
        .filter(|tag| tag.starts_with("plugin:"))
        .ok_or_else(|| {
            Refusal::new(
                "capability_tag_invalid",
                "body.capability.tag: expected a tag in the plugin namespace",
            )
        })?;
    if cortexkit_role_tool_provider::check_capability_tag(tag).is_err() {
        return Err(Refusal::new(
            "capability_name_mismatch",
            "body.capability.tag: malformed capability tag",
        ));
    }
    let title = text(capability.get("title"), "body.capability.title")?;
    if title.len() > 40 {
        return Err(invalid("body.capability.title", "exceeds 40 bytes"));
    }
    let summary = text(capability.get("summary"), "body.capability.summary")?;
    if summary.contains(['\n', '\r', '\u{2028}', '\u{2029}']) {
        return Err(invalid("body.capability.summary", "must be one line"));
    }
    let guide = listed_file(
        capability.get("guide"),
        &manifest["files"],
        "body.capability.guide",
    )?;
    if guide.bytes > GUIDE_LIMIT {
        return Err(invalid("body.capability.guide", "exceeds 16,384 bytes"));
    }
    Ok(Some(Connector {
        manifest: file,
        auth: method,
        oauth_profile,
        scopes,
        key_provider,
        actions,
        capability: Capability {
            tag,
            title,
            summary,
            guide,
        },
    }))
}

fn oauth_scopes(method: Option<&str>, scopes: Option<&Value>) -> Result<BTreeSet<String>, Refusal> {
    const FIELD: &str = "body.connector.auth.scopes";
    let Some(scopes) = scopes else {
        return Ok(BTreeSet::new());
    };
    if method != Some("oauth") {
        return Err(invalid(FIELD, "allowed only for oauth"));
    }
    let scopes = scopes
        .as_array()
        .filter(|scopes| !scopes.is_empty())
        .ok_or_else(|| invalid(FIELD, "expected a non-empty array"))?;
    if scopes.len() > 64 {
        return Err(invalid(FIELD, "exceeds 64 entries"));
    }

    // A malformed token takes precedence over duplicates anywhere in the array.
    let mut set = BTreeSet::new();
    let mut duplicate = None;
    for (index, scope) in scopes.iter().enumerate() {
        let scope = scope
            .as_str()
            .filter(|s| {
                (1..=256).contains(&s.len())
                    && s.bytes()
                        .all(|b| matches!(b, 0x21 | 0x23..=0x5b | 0x5d..=0x7e))
            })
            .ok_or_else(|| {
                invalid(
                    &format!("{FIELD}[{index}]"),
                    "expected a 1-256 byte OAuth scope token",
                )
            })?;
        if !set.insert(scope) && duplicate.is_none() {
            duplicate = Some(index);
        }
    }
    if let Some(index) = duplicate {
        return Err(invalid(&format!("{FIELD}[{index}]"), "duplicate scope"));
    }
    Ok(set.into_iter().map(str::to_owned).collect())
}

fn object<'a>(
    value: &'a Value,
    field: &str,
    allowed: &[&str],
) -> Result<&'a Map<String, Value>, Refusal> {
    let object = value
        .as_object()
        .ok_or_else(|| invalid(field, "expected an object"))?;
    if let Some(key) = object.keys().find(|key| !allowed.contains(&key.as_str())) {
        return Err(invalid(&format!("{field}.{key}"), "unknown field"));
    }
    Ok(object)
}

fn text<'a>(value: Option<&'a Value>, field: &str) -> Result<&'a str, Refusal> {
    value
        .and_then(Value::as_str)
        .filter(|text| !text.trim().is_empty())
        .ok_or_else(|| invalid(field, "expected non-empty text"))
}

fn count(value: Option<&Value>, field: &str) -> Result<u64, Refusal> {
    value
        .and_then(Value::as_u64)
        .filter(|count| *count <= MAX_SAFE_INTEGER)
        .ok_or_else(|| invalid(field, "expected a non-negative safe integer"))
}

fn listed_file<'a>(
    path: Option<&'a Value>,
    files: &'a Value,
    field: &str,
) -> Result<File<'a>, Refusal> {
    let path = text(path, field)?;
    let mut matching = files
        .as_array()
        .into_iter()
        .flatten()
        .filter(|file| file["path"].as_str() == Some(path));
    let file = matching
        .next()
        .filter(|_| matching.next().is_none())
        .ok_or_else(|| invalid(field, "must name one file in the signed inventory"))?;
    Ok(File {
        path,
        sha256: text(file.get("sha256"), field)?,
        bytes: count(file.get("bytes"), field)?,
    })
}

fn references(value: Option<&Value>, requires: &Value, field: &str) -> Result<(), Refusal> {
    let names = value
        .and_then(Value::as_array)
        .ok_or_else(|| invalid(field, "expected an array"))?;
    let mut seen = BTreeSet::new();
    for name in names {
        let name = name
            .as_str()
            .filter(|name| package_name_parts(name).is_some() && requires.get(name).is_some())
            .ok_or_else(|| {
                invalid(
                    &format!("{field}[]"),
                    "expected a package listed in requires.packages",
                )
            })?;
        if !seen.insert(name) {
            return Err(invalid(field, "duplicate package"));
        }
    }
    Ok(())
}

pub(super) fn package_name_parts(name: &str) -> Option<(&str, &str)> {
    let (scope, name) = name.strip_prefix('@')?.split_once('/')?;
    let valid = |part: &str, max: usize| {
        part.len() <= max
            && part.split('-').all(|segment| {
                !segment.is_empty()
                    && segment
                        .bytes()
                        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
            })
    };
    (valid(scope, 39) && valid(name, 64)).then_some((scope, name))
}

fn invalid(field: &str, detail: &str) -> Refusal {
    Refusal::new("manifest_invalid", format!("{field}: {detail}"))
}
