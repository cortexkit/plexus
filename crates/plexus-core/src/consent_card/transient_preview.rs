//! Temporary previews for ask-first cards on server-listed plugin tools.
//!
//! A server-listed tool has no reviewed card wording, so its card shows the
//! call's own arguments. Approvals (Cingulate) keeps that text only in memory
//! while the card is pending and records only its digest; Plexus recomputes the
//! digest from the held arguments when the card settles, so the person is known
//! to have approved exactly what will be sent.

use serde_json::{json, Value};

use crate::jcs::{self, JcsError};
use crate::manifest::TargetDeclaration;
use crate::secret_input::withhold_from_preview;

/// The `catalog.list` capability Approvals advertises when it accepts
/// `transient_preview` filings.
pub const CAPABILITY: &str = "transient-preview/v1";
/// The label every plugin card's temporary preview carries.
pub const LABEL: &str = "What it sends";
/// The largest text Approvals accepts, in UTF-8 bytes.
pub const TEXT_MAX_BYTES: usize = 81_920;
/// Shown for a call that sends no arguments.
const NO_ARGUMENTS: &str = "(no arguments)";
/// Separates the cut line from the content it introduces, as in Approvals'
/// published cut sample.
const CUT_SEPARATOR: &str = "\n\n";
/// A rendered value longer than this, in bytes, is listed after the short ones.
const SHORT_VALUE_MAX_BYTES: usize = 200;

/// The label and text filed as a card's `transient_preview`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransientPreview {
    pub label: &'static str,
    pub text: String,
}

impl TransientPreview {
    /// Build the preview for one call from its arguments and the action's
    /// reviewed destination declarations (empty when none are declared).
    pub fn build(args: &Value, targets: &[TargetDeclaration]) -> Result<Self, JcsError> {
        let full = full_text(args, targets)?;
        Ok(Self {
            label: LABEL,
            text: cut_to_limit(full),
        })
    }

    /// The `transient_preview` member of a `consent.request` body.
    pub fn to_wire(&self) -> Value {
        json!({"label": self.label, "text": self.text})
    }

    /// The digest Approvals records as `preview_digest`: lowercase hex
    /// SHA-256 of the RFC 8785 bytes of `{"label":…,"text":…}`.
    pub fn digest(&self) -> Result<String, JcsError> {
        Ok(jcs::sha256_hex(&jcs::canonicalize(&self.to_wire())?))
    }
}

/// One `name: value` line per argument, in this order:
/// 1. the reviewed destination arguments, in their declared order;
/// 2. every other argument whose rendered value is short (no line break and at
///    most 200 bytes), sorted by name;
/// 3. the remaining long arguments, sorted by name.
///
/// The tool's own `input_schema` property order cannot be used: Plexus parses
/// schemas with serde_json maps that sort keys, so the server's order is gone
/// before a card is built. Putting long values last keeps the short facts, such
/// as recipients and subjects, at the top of the card.
fn full_text(args: &Value, targets: &[TargetDeclaration]) -> Result<String, JcsError> {
    let object = match args {
        Value::Object(object) if object.is_empty() => return Ok(NO_ARGUMENTS.into()),
        Value::Object(object) => object,
        Value::Null => return Ok(NO_ARGUMENTS.into()),
        other => return render("", other),
    };
    let mut lines = Vec::with_capacity(object.len());
    let mut listed = Vec::new();
    for name in targets
        .iter()
        .filter_map(|target| top_level_name(&target.pointer))
    {
        if listed.contains(&name) {
            continue;
        }
        if let Some(value) = object.get(&name) {
            lines.push(format!("{name}: {}", render(&name, value)?));
            listed.push(name);
        }
    }
    let mut short = Vec::new();
    let mut long = Vec::new();
    for (name, value) in object {
        if listed.iter().any(|done| done == name) {
            continue;
        }
        let rendered = render(name, value)?;
        let line = format!("{name}: {rendered}");
        if is_short(&rendered) {
            short.push(line);
        } else {
            long.push(line);
        }
    }
    // serde_json maps iterate in name order already; both lists stay sorted.
    lines.extend(short);
    lines.extend(long);
    Ok(lines.join("\n"))
}

/// A string is shown in full, line breaks included, so the person reads what
/// is sent. Any other value is its RFC 8785 JSON. An argument the secret filter
/// flags (a secret-looking name or a credential-shaped value) is withheld, as
/// on every other card: devices must never display a credential.
fn render(name: &str, value: &Value) -> Result<String, JcsError> {
    if withhold_from_preview(name, value) {
        return Ok(super::PREVIEW_WITHHELD.into());
    }
    match value {
        Value::String(text) => Ok(text.clone()),
        other => {
            Ok(String::from_utf8(jcs::canonicalize(other)?).expect("RFC 8785 output is UTF-8"))
        }
    }
}

fn is_short(rendered: &str) -> bool {
    rendered.len() <= SHORT_VALUE_MAX_BYTES && !rendered.contains(['\n', '\r'])
}

/// The argument a reviewed destination pointer such as `/to` or
/// `/recipients/*/address` names at the top level.
fn top_level_name(pointer: &str) -> Option<String> {
    let token = pointer.strip_prefix('/')?.split('/').next()?;
    (!token.is_empty()).then(|| token.replace("~1", "/").replace("~0", "~"))
}

/// Approvals refuses text over its limit, and the person must know when they
/// see less than everything. An oversized text therefore starts with Approvals'
/// published cut line (`Showing the first 80 KiB of <N> KiB`, then a blank
/// line) and keeps as much of the start as fits, cut on a character boundary.
/// `<N>` is the full text's size in KiB, rounded up so it never understates it.
fn cut_to_limit(full: String) -> String {
    if full.len() <= TEXT_MAX_BYTES {
        return full;
    }
    let notice = format!(
        "Showing the first 80 KiB of {} KiB{CUT_SEPARATOR}",
        full.len().div_ceil(1024)
    );
    let mut end = TEXT_MAX_BYTES - notice.len();
    while !full.is_char_boundary(end) {
        end -= 1;
    }
    notice + &full[..end]
}

#[cfg(test)]
#[path = "transient_preview_tests.rs"]
mod tests;
