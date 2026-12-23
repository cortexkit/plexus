use super::{
    body::{invalid, object, text, Capability},
    Refusal,
};
use plexus_core::manifest::{
    catalog_plugin_url_is_acceptable, ingest_value, server_tool_target_pointer_syntax,
    validate_server_tool_overrides, IngestedManifest, Risk,
};
use serde::{
    de::{self, MapAccess, SeqAccess, Visitor},
    Deserialize, Deserializer,
};
use serde_json::{json, Map, Value};
use std::collections::BTreeSet;

/// Server addresses whose own approval question Service Connections may answer
/// with "allow once", when the person already consented to that exact call:
/// `(address, form property, allow-once value)`. The whole address must match.
///
/// This applies only to signed catalog plugins. A server added by hand gets
/// nothing from it, whatever its address. There is no package member for it,
/// because only Google asks this way so far and every catalog reader would have
/// to accept the member first.
///
/// Source, read 23 December 2026:
/// <https://developers.google.com/workspace/guides/mcp-elicitation>. Google's
/// contacts server is absent because Google says it never asks.
const APPROVAL_QUESTIONS: [(&str, &str, &str); 2] = [
    (
        "https://gmailmcp.googleapis.com/mcp/v1",
        "approval_choice",
        "ALLOW_ONCE",
    ),
    (
        "https://calendarmcp.googleapis.com/mcp/v1",
        "approval_choice",
        "ALLOW_ONCE",
    ),
];

pub(super) const DOCUMENT_LIMIT: u64 = 64 * 1024;
const PLUGIN_SCHEMA: &str = "https://agent-plugins.org/schemas/1.1.0/plugin.schema.json";
const MCP_SCHEMA: &str = "https://agent-plugins.org/schemas/1.1.0/mcp.schema.json";

pub(super) fn document(bytes: &[u8], path: &str) -> Result<Value, Refusal> {
    serde_json::from_slice::<UniqueJson>(bytes)
        .map(|value| value.0)
        .map_err(|error| {
            invalid(
                path,
                &format!("expected UTF-8 JSON with unique keys ({error})"),
            )
        })
}

// Value's map decoder silently keeps the last value. Reject duplicate keys in
// signed documents so two readers cannot interpret the same bytes differently.
struct UniqueJson(Value);

impl<'de> Deserialize<'de> for UniqueJson {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct UniqueVisitor;
        impl<'de> Visitor<'de> for UniqueVisitor {
            type Value = UniqueJson;

            fn expecting(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                out.write_str("a JSON value")
            }
            fn visit_map<M: MapAccess<'de>>(self, mut access: M) -> Result<UniqueJson, M::Error> {
                let mut members = Map::new();
                while let Some((name, UniqueJson(value))) = access.next_entry()? {
                    if members.insert(name, value).is_some() {
                        return Err(de::Error::custom("duplicate object member"));
                    }
                }
                Ok(UniqueJson(Value::Object(members)))
            }
            fn visit_seq<S: SeqAccess<'de>>(self, mut access: S) -> Result<UniqueJson, S::Error> {
                let mut values = Vec::new();
                while let Some(UniqueJson(value)) = access.next_element()? {
                    values.push(value);
                }
                Ok(UniqueJson(Value::Array(values)))
            }
            fn visit_bool<E: de::Error>(self, value: bool) -> Result<UniqueJson, E> {
                Ok(UniqueJson(value.into()))
            }
            fn visit_i64<E: de::Error>(self, value: i64) -> Result<UniqueJson, E> {
                Ok(UniqueJson(value.into()))
            }
            fn visit_u64<E: de::Error>(self, value: u64) -> Result<UniqueJson, E> {
                Ok(UniqueJson(value.into()))
            }
            fn visit_f64<E: de::Error>(self, value: f64) -> Result<UniqueJson, E> {
                Ok(UniqueJson(value.into()))
            }
            fn visit_str<E: de::Error>(self, value: &str) -> Result<UniqueJson, E> {
                Ok(UniqueJson(value.into()))
            }
            fn visit_unit<E: de::Error>(self) -> Result<UniqueJson, E> {
                Ok(UniqueJson(Value::Null))
            }
        }
        deserializer.deserialize_any(UniqueVisitor)
    }
}

pub(super) fn check_manifest(plugin: &Value, slug: &str, ck: &Value) -> Result<(), Refusal> {
    const DOC: &str = "plugin.json";
    let plugin = object(
        plugin,
        DOC,
        &[
            "$schema",
            "name",
            "displayName",
            "description",
            "version",
            "license",
            "author",
            "homepage",
            "repository",
            "privacyPolicyUrl",
            "termsOfServiceUrl",
            "keywords",
            "extensions",
        ],
    )?;
    if plugin.get("$schema").and_then(Value::as_str) != Some(PLUGIN_SCHEMA) {
        return Err(invalid(
            "plugin.json.$schema",
            "expected the Agent Plugins 1.1.0 plugin schema",
        ));
    }
    if plugin.get("name").and_then(Value::as_str) != Some(slug) {
        return Err(invalid("plugin.json.name", "must match the plugin slug"));
    }
    for (field, signed) in [
        ("displayName", "title"),
        ("description", "summary"),
        ("version", "version"),
        ("license", "license"),
    ] {
        if let Some(value) = plugin.get(field) {
            if !value.is_string() || value != &ck[signed] {
                return Err(invalid(
                    &format!("{DOC}.{field}"),
                    &format!("must match ck.json {signed}"),
                ));
            }
        }
    }
    for field in [
        "homepage",
        "repository",
        "privacyPolicyUrl",
        "termsOfServiceUrl",
    ] {
        if plugin.get(field).is_some_and(|value| !value.is_string()) {
            return Err(invalid(&format!("{DOC}.{field}"), "expected a string"));
        }
    }
    if let Some(author) = plugin.get("author") {
        let author = object(author, "plugin.json.author", &["name", "email", "url"])?;
        if author.values().any(|value| !value.is_string()) {
            return Err(invalid("plugin.json.author", "expected string members"));
        }
    }
    if let Some(keywords) = plugin.get("keywords") {
        if !keywords
            .as_array()
            .is_some_and(|array| array.iter().all(Value::is_string))
        {
            return Err(invalid(
                "plugin.json.keywords",
                "expected an array of strings",
            ));
        }
    }
    if let Some(value) = plugin.get("extensions") {
        extensions(value, "plugin.json.extensions")?;
    }
    Ok(())
}

fn extensions<'a>(value: &'a Value, field: &str) -> Result<&'a Map<String, Value>, Refusal> {
    value
        .as_object()
        .filter(|map| map.values().all(Value::is_object))
        .ok_or_else(|| invalid(field, "expected an object of extension objects"))
}

pub(super) struct Server<'a> {
    url: &'a str,
    auth: Auth<'a>,
    actions: Vec<Value>,
}

enum Auth<'a> {
    Oauth {
        profile: &'a str,
        scopes: BTreeSet<String>,
    },
    ApiKey {
        provider: &'a str,
        header: &'a str,
        prefix: &'a str,
    },
    None,
}

pub(super) struct BuiltConnector<'a> {
    pub(super) manifest: IngestedManifest,
    pub(super) key_provider: Option<&'a str>,
    pub(super) scopes: BTreeSet<String>,
    pub(super) oauth_profile: Option<&'a str>,
}

impl<'a> Server<'a> {
    pub(super) fn parse(doc: &'a Value) -> Result<Self, Refusal> {
        let mcp = object(doc, "mcp.json", &["$schema", "mcpServers"])?;
        if mcp.get("$schema").and_then(Value::as_str) != Some(MCP_SCHEMA) {
            return Err(invalid(
                "mcp.json.$schema",
                "expected the Agent Plugins 1.1.0 MCP schema",
            ));
        }
        let servers = mcp
            .get("mcpServers")
            .and_then(Value::as_object)
            .filter(|map| map.len() == 1)
            .ok_or_else(|| invalid("mcp.json.mcpServers", "expected exactly one server"))?;
        let (name, server) = servers.iter().next().expect("one server");
        let field = &format!("mcp.json.mcpServers.{name}");
        let server = object(server, field, &["type", "url", "extensions"])?;
        if server.get("type").and_then(Value::as_str) != Some("streamable-http") {
            return Err(invalid(
                &format!("{field}.type"),
                "only streamable-http is supported",
            ));
        }
        let url = server
            .get("url")
            .and_then(Value::as_str)
            .filter(|url| catalog_plugin_url_is_acceptable(url))
            .ok_or_else(|| {
                invalid(
                    &format!("{field}.url"),
                    "expected an absolute HTTPS URL without user information or a fragment",
                )
            })?;
        let field = &format!("{field}.extensions");
        let extensions = extensions(server.get("extensions").unwrap_or(&Value::Null), field)?;
        let field = &format!("{field}.io.cortexkit");
        let extension = object(
            extensions.get("io.cortexkit").unwrap_or(&Value::Null),
            field,
            &["auth", "tools"],
        )?;
        let auth = parse_auth(
            extension.get("auth").unwrap_or(&Value::Null),
            &format!("{field}.auth"),
        )?;
        let actions = extension
            .get("tools")
            .map(|tools| parse_tools(tools, &format!("{field}.tools"), name))
            .transpose()?
            .unwrap_or_default();
        Ok(Self { url, auth, actions })
    }

    pub(super) fn build(
        self,
        key: &str,
        capability: &Capability<'_>,
    ) -> Result<BuiltConnector<'a>, Refusal> {
        let binding = |role: &str, key: &str, prefix: &str| {
            json!({
                "ref_role":role, "placement":"header", "key":key, "prefix":prefix, "required":true,
            })
        };
        let (auth, keys, key_provider, oauth_profile, scopes) = match self.auth {
            Auth::Oauth { profile, scopes } => (
                json!({"mode":"oauth","oauth":{"profile_id":profile}}),
                vec![binding("access_token", "Authorization", "Bearer ")],
                None,
                Some(profile),
                scopes,
            ),
            Auth::ApiKey {
                provider,
                header,
                prefix,
            } => (
                json!({"mode":"api_key"}),
                vec![binding("api_key", header, prefix)],
                Some(provider),
                None,
                BTreeSet::new(),
            ),
            Auth::None => (json!({"mode":"none"}), vec![], None, None, BTreeSet::new()),
        };
        let mut transport = json!({"kind":"mcp_remote","url":self.url});
        if let Some((_, property, allow_once)) = APPROVAL_QUESTIONS
            .iter()
            .find(|(address, _, _)| *address == self.url)
        {
            transport["approval_challenge"] = json!({"property":property,"allow_once":allow_once});
        }
        let manifest = ingest_value(json!({
            "schema_version":1, "key":key, "name":capability.title, "description":capability.summary,
            "reuse_path":"mcp_direct", "reuse_rationale":"The plugin declares its remote MCP server.",
            "tier":"S2", "transport":transport, "auth":auth,
            "credential_bindings":keys, "resource_filters":{"required":[],"optional":[],"write_enabling":[]},
            "tools":"from_server",
            "actions_baseline":self.actions, "defaults":{"ask_first_risk":["write","destructive"]},
            "availability":"ga",
        })).map_err(|error| Refusal::new("connector_manifest_invalid", error.to_string()))?;
        Ok(BuiltConnector {
            manifest,
            key_provider,
            scopes,
            oauth_profile,
        })
    }
}

fn parse_auth<'a>(auth: &'a Value, field: &str) -> Result<Auth<'a>, Refusal> {
    match auth["method"].as_str() {
        Some("none") => {
            object(auth, field, &["method"])?;
            Ok(Auth::None)
        }
        Some("oauth") => {
            let auth = object(auth, field, &["method", "oauth_profile", "scopes"])?;
            let profile = text(auth.get("oauth_profile"), &format!("{field}.oauth_profile"))?;
            let scopes = auth
                .get("scopes")
                .map(|scopes| oauth_scopes(scopes, &format!("{field}.scopes")))
                .transpose()?
                .unwrap_or_default();
            Ok(Auth::Oauth { profile, scopes })
        }
        Some("api_key") => {
            let auth = object(auth, field, &["method", "key_provider", "header", "prefix"])?;
            let provider = text(auth.get("key_provider"), &format!("{field}.key_provider"))?;
            if provider.len() > 64
                || !provider
                    .bytes()
                    .all(|byte| matches!(byte, b'a'..=b'z' | b'0'..=b'9' | b'_' | b'-' | b'.'))
            {
                return Err(invalid(
                    &format!("{field}.key_provider"),
                    "expected 1-64 bytes of a-z, 0-9, _, -, or .",
                ));
            }
            // Catalog plugins must not bind to a user's personal server keys.
            if provider == "mcp-remote" || provider.starts_with("mcp-env-") {
                return Err(invalid(
                    &format!("{field}.key_provider"),
                    "provider is reserved for personal server keys",
                ));
            }
            let header = auth
                .get("header")
                .and_then(Value::as_str)
                .filter(|header| valid_header(header))
                .ok_or_else(|| {
                    invalid(
                        &format!("{field}.header"),
                        "expected a 1-64 byte HTTP field name not owned by the transport",
                    )
                })?;
            let prefix = auth
                .get("prefix")
                .and_then(Value::as_str)
                .filter(|prefix| {
                    prefix.len() <= 64 && prefix.bytes().all(|byte| matches!(byte, b' '..=b'~'))
                })
                .ok_or_else(|| {
                    invalid(
                        &format!("{field}.prefix"),
                        "expected up to 64 bytes of visible ASCII or space",
                    )
                })?;
            Ok(Auth::ApiKey {
                provider,
                header,
                prefix,
            })
        }
        _ => Err(invalid(
            &format!("{field}.method"),
            "expected oauth, api_key or none",
        )),
    }
}

fn valid_header(header: &str) -> bool {
    (1..=64).contains(&header.len())
        && header
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&byte))
        && !["Host", "Content-Length", "Transfer-Encoding", "Connection"]
            .iter()
            .any(|name| header.eq_ignore_ascii_case(name))
}

fn oauth_scopes(scopes: &Value, field: &str) -> Result<BTreeSet<String>, Refusal> {
    let scopes = scopes
        .as_array()
        .filter(|scopes| (1..=64).contains(&scopes.len()))
        .ok_or_else(|| invalid(field, "expected an array of 1-64 scopes"))?;
    let mut set = BTreeSet::new();
    let mut duplicate = None;
    for (index, scope) in scopes.iter().enumerate() {
        let scope = scope
            .as_str()
            .filter(|scope| {
                (1..=256).contains(&scope.len())
                    && scope
                        .bytes()
                        .all(|b| matches!(b, 0x21 | 0x23..=0x5b | 0x5d..=0x7e))
            })
            .ok_or_else(|| {
                invalid(
                    &format!("{field}[{index}]"),
                    "expected a 1-256 byte OAuth scope token",
                )
            })?;
        if !set.insert(scope) && duplicate.is_none() {
            duplicate = Some(index);
        }
    }
    if let Some(index) = duplicate {
        return Err(invalid(&format!("{field}[{index}]"), "duplicate scope"));
    }
    Ok(set.into_iter().map(str::to_owned).collect())
}

fn parse_tools(tools: &Value, field: &str, server_name: &str) -> Result<Vec<Value>, Refusal> {
    let tools = tools
        .as_object()
        .filter(|tools| tools.len() <= 256)
        .ok_or_else(|| invalid(field, "expected an object with at most 256 tools"))?;
    tools
        .iter()
        .map(|(name, value)| {
            if !(1..=64).contains(&name.len())
                || !name
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
            {
                return Err(invalid(
                    field,
                    "tool names must be 1-64 bytes of A-Z, a-z, 0-9, _ or -",
                ));
            }
            parse_tool(name, value, &format!("{field}.{name}"), server_name)
        })
        .collect()
}

fn parse_tool(name: &str, value: &Value, field: &str, server_name: &str) -> Result<Value, Refusal> {
    let tool = object(
        value,
        field,
        &[
            "risk",
            "ask_first",
            "transient_preview",
            "targets",
            "words",
            "returns_credentials",
            "args_allowed",
            "args_fixed",
            "email_send",
            "unavailable",
        ],
    )?;
    let risk = tool
        .get("risk")
        .map(|risk| {
            risk.as_str().and_then(Risk::parse).ok_or_else(|| {
                invalid(
                    &format!("{field}.risk"),
                    "expected read, write or destructive",
                )
            })
        })
        .transpose()?;
    for member in ["ask_first", "transient_preview", "returns_credentials"] {
        if tool.get(member).is_some_and(|value| !value.is_boolean()) {
            return Err(invalid(&format!("{field}.{member}"), "expected a boolean"));
        }
    }
    if let Some(targets) = tool.get("targets") {
        check_targets(targets, &format!("{field}.targets"))?;
    }
    if let Some(words) = tool.get("words") {
        let field = &format!("{field}.words");
        let words = object(words, field, &["to", "does"])?;
        for member in ["to", "does"] {
            if !words
                .get(member)
                .and_then(Value::as_str)
                .is_some_and(|words| {
                    (1..=64).contains(&words.len()) && !words.chars().any(char::is_control)
                })
            {
                return Err(invalid(
                    &format!("{field}.{member}"),
                    "expected 1-64 bytes of text without control characters",
                ));
            }
        }
    }
    validate_server_tool_overrides(tool).map_err(|error| {
        let server_name = server_name.replace('~', "~0").replace('/', "~1");
        invalid(
            &format!(
                "mcp.json /mcpServers/{server_name}/extensions/io.cortexkit/tools/{name}{}",
                error.field
            ),
            error.reason,
        )
    })?;
    if tool.get("ask_first").and_then(Value::as_bool) == Some(false)
        && (risk != Some(Risk::Write) || tool.contains_key("targets"))
    {
        return Err(invalid(
            &format!("{field}.ask_first"),
            "false requires write risk and no targets",
        ));
    }
    if tool.contains_key("targets") && !tool.contains_key("words") {
        return Err(invalid(&format!("{field}.words"), "required with targets"));
    }
    let mut action = value.clone();
    action["name"] = json!(name);
    // AppManifest stores a risk even when MCP server annotations supply the label.
    if risk.is_none() {
        action["risk"] = json!(Risk::Write);
        action["use_server_risk"] = json!(true);
    }
    Ok(action)
}

fn check_targets(targets: &Value, field: &str) -> Result<(), Refusal> {
    let targets = targets
        .as_array()
        .filter(|targets| (1..=8).contains(&targets.len()))
        .ok_or_else(|| invalid(field, "expected an array of 1-8 targets"))?;
    let mut pointers = BTreeSet::new();
    for (index, target) in targets.iter().enumerate() {
        let field = &format!("{field}[{index}]");
        let target = object(target, field, &["pointer", "kind", "optional"])?;
        let pointer = target
            .get("pointer")
            .and_then(Value::as_str)
            .filter(|pointer| server_tool_target_pointer_syntax(pointer))
            .ok_or_else(|| {
                invalid(
                    &format!("{field}.pointer"),
                    "expected a valid 2-256 byte target pointer",
                )
            })?;
        if !pointers.insert(pointer) {
            return Err(invalid(
                &format!("{field}.pointer"),
                "duplicate target pointer",
            ));
        }
        if !matches!(
            target.get("kind").and_then(Value::as_str),
            Some("email" | "web.host")
        ) {
            return Err(invalid(
                &format!("{field}.kind"),
                "expected email or web.host",
            ));
        }
        if target
            .get("optional")
            .is_some_and(|value| !value.is_boolean())
        {
            return Err(invalid(&format!("{field}.optional"), "expected a boolean"));
        }
    }
    Ok(())
}
