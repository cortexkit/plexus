use super::Refusal;
use serde_json::{Map, Value};
use std::collections::{BTreeMap, BTreeSet};

pub(super) const GUIDE_LIMIT: u64 = 16_384;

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

#[derive(Debug)]
pub(super) struct Plugin<'a> {
    pub(super) slug: &'a str,
    pub(super) manifest: File<'a>,
    pub(super) server: Option<(File<'a>, Capability<'a>)>,
}

pub(super) fn parse(manifest: &Value) -> Result<Plugin<'_>, Refusal> {
    let package = manifest["name"].as_str().unwrap_or_default();
    let slug = package_name_parts(package)
        .and_then(|(_, name)| name.strip_prefix("plugin-"))
        .filter(|slug| !slug.is_empty())
        .ok_or_else(|| invalid("name", "expected a canonical plugin name"))?;
    let body = object(
        &manifest["body"],
        "body",
        &["capability", "skills", "flows"],
    )?;
    for (member, field) in [("skills", "body.skills"), ("flows", "body.flows")] {
        references(body.get(member), &manifest["requires"]["packages"], field)?;
    }
    let mut inventory = files(manifest)?;
    let plugin = inventory
        .remove("plugin.json")
        .ok_or_else(|| invalid("plugin.json", "not listed in the signed inventory"))?;
    let mcp = inventory.remove("mcp.json");
    let max_title = if mcp.is_some() { 40 } else { 64 };
    let title = manifest
        .get("title")
        .map(|value| plugin_title(value, max_title))
        .transpose()?;
    let server = match (mcp, body.get("capability")) {
        (None, None) => None,
        (Some(mcp), Some(capability)) => {
            let capability = object(capability, "body.capability", &["tag", "guide"])?;
            let tag = text(capability.get("tag"), "body.capability.tag")?;
            if cortexkit_role_tool_provider::plugin_package_for_tag(tag).as_deref() != Some(package)
            {
                return Err(Refusal::new(
                    "capability_name_mismatch",
                    "body.capability.tag: expected a tag derived from the package name",
                )
                .with_why(plexus_core::causes::Why::PluginInvalid));
            }
            let title = title.ok_or_else(|| invalid("title", "required with mcp.json"))?;
            let summary = text(manifest.get("summary"), "summary")?;
            if summary.contains(['\n', '\r', '\u{2028}', '\u{2029}']) {
                return Err(invalid("summary", "must be one line"));
            }
            let guide = text(capability.get("guide"), "body.capability.guide")?;
            let guide = inventory
                .remove(guide)
                .filter(|file| is_skill(file.path) && file.bytes <= GUIDE_LIMIT)
                .ok_or_else(|| {
                    invalid(
                        "body.capability.guide",
                        "must name a listed skills/<folder>/SKILL.md of at most 16,384 bytes",
                    )
                })?;
            Some((
                mcp,
                Capability {
                    tag,
                    title,
                    summary,
                    guide,
                },
            ))
        }
        _ => {
            return Err(invalid(
                "body.capability",
                "required with mcp.json and forbidden without it",
            ))
        }
    };
    Ok(Plugin {
        slug,
        manifest: plugin,
        server,
    })
}

pub(super) fn files(manifest: &Value) -> Result<BTreeMap<&str, File<'_>>, Refusal> {
    let files = manifest["files"]
        .as_array()
        .ok_or_else(|| invalid("files", "expected an array"))?;
    let mut inventory = BTreeMap::new();
    for entry in files {
        let entry = object(entry, "files[]", &["path", "sha256", "bytes"])?;
        let path = text(entry.get("path"), "files[].path")?;
        if path == "hooks.json" || path.starts_with("hooks/") {
            return Err(invalid(path, "plugin hooks are unsupported"));
        }
        let file = File {
            path,
            sha256: text(entry.get("sha256"), "files[].sha256")?,
            // Catalog documents use integers exactly representable in ECMAScript.
            bytes: entry
                .get("bytes")
                .and_then(Value::as_u64)
                .filter(|bytes| *bytes < (1 << 53))
                .ok_or_else(|| invalid("files[].bytes", "expected a non-negative safe integer"))?,
        };
        if inventory.insert(path, file).is_some() {
            return Err(invalid("files", "duplicate path"));
        }
    }
    Ok(inventory)
}

fn plugin_title(value: &Value, max: usize) -> Result<&str, Refusal> {
    let title = text(Some(value), "title")?;
    if title.len() > max || title.trim() != title || title.chars().any(|ch| {
        ch.is_control() || matches!(ch, '\u{061c}' | '\u{200e}' | '\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
    }) {
        return Err(invalid("title", &format!("expected 1-{max} bytes of display text")));
    }
    Ok(title)
}

pub(super) fn is_skill(path: &str) -> bool {
    path.strip_prefix("skills/")
        .and_then(|path| path.strip_suffix("/SKILL.md"))
        .is_some_and(|folder| {
            !folder.is_empty() && folder != "." && folder != ".." && !folder.contains(['/', '\\'])
        })
}

pub(super) fn object<'a>(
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

pub(super) fn text<'a>(value: Option<&'a Value>, field: &str) -> Result<&'a str, Refusal> {
    value
        .and_then(Value::as_str)
        .filter(|text| !text.trim().is_empty())
        .ok_or_else(|| invalid(field, "expected non-empty text"))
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

pub(super) fn invalid(field: &str, detail: &str) -> Refusal {
    Refusal::new("manifest_invalid", format!("{field}: {detail}"))
        .with_why(plexus_core::causes::Why::PluginInvalid)
}
