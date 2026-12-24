//! What an approval card shows of the call it asks about.
//!
//! Every card shows the call's own arguments, so that a person who says yes can
//! read all that will be sent. Only a credential is left out, and the text says
//! where. For a tool from a server's own list the card files them as a temporary
//! preview: Approvals (Cingulate) keeps that text only in memory while the card
//! is pending and records only its digest. Plexus recomputes the digest from the
//! held arguments when the card settles, so the person is known to have approved
//! exactly what will be sent.

use serde_json::{json, Value};

use crate::jcs::{self, JcsError};
use crate::manifest::TargetDeclaration;
use crate::secret_input::shown_on_card;
use crate::text::{bounded_label, prefix_within_bytes, show_unseen};

/// The `catalog.list` capability Approvals advertises when it accepts
/// `transient_preview` filings.
pub const CAPABILITY: &str = "transient-preview/v1";
/// The heading over the arguments of a reviewed action.
pub const LABEL: &str = "Will send";
/// The heading of every temporary preview filed before the heading was stored
/// with the request.
pub(crate) const UNSTORED_LABEL: &str = "What it sends";
/// The longest heading Approvals accepts, in characters.
const LABEL_MAX_CHARS: usize = 120;
/// The largest text Approvals accepts as a temporary preview, in UTF-8 bytes.
/// An ordinary preview keeps to it too: Approvals stores that text and sends it
/// to every app with every list of cards.
pub const TEXT_MAX_BYTES: usize = 81_920;
/// Shown for a call that sends no arguments.
const NO_ARGUMENTS: &str = "(no arguments)";
/// Says once why codes such as `\u202e` are in the text.
pub(crate) const UNSEEN_NOTICE: &str =
    "Characters that can't be seen are shown as codes, such as \\u202e.";
/// Separates a line about the text from the text, as in Approvals' published
/// cut sample.
const NOTICE_SEPARATOR: &str = "\n\n";
/// A rendered value longer than this, in bytes, is listed after the short ones.
const SHORT_VALUE_MAX_BYTES: usize = 200;

/// The heading and text a card shows for its call.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CardPreview {
    pub label: String,
    pub text: String,
    /// The end of the text didn't fit and was left out.
    pub cut: bool,
    /// A credential was left out of the text.
    pub withheld: bool,
}

impl CardPreview {
    /// Build the preview for one call from its arguments and the action's
    /// reviewed destination declarations (empty when none are declared).
    pub fn build(
        label: &str,
        args: &Value,
        targets: &[TargetDeclaration],
    ) -> Result<Self, JcsError> {
        let mut preview = Self::uncut(label, args, targets)?;
        if preview.text.len() > TEXT_MAX_BYTES {
            preview.text = cut_to_limit(&preview.text);
            preview.cut = true;
        }
        Ok(preview)
    }

    /// The same preview with the whole text, however long, to measure a call
    /// whose card must fit a request. No card is filed with it.
    pub(crate) fn uncut(
        label: &str,
        args: &Value,
        targets: &[TargetDeclaration],
    ) -> Result<Self, JcsError> {
        let arguments = Arguments::read(args, targets)?;
        let mut text = if arguments.lines.is_empty() {
            NO_ARGUMENTS.to_owned()
        } else {
            arguments.lines.join("\n")
        };
        if arguments.coded {
            text = format!("{UNSEEN_NOTICE}{NOTICE_SEPARATOR}{text}");
        }
        Ok(Self {
            label: label.into(),
            text,
            cut: false,
            withheld: arguments.withheld,
        })
    }

    /// Whether the text holds everything that will be sent.
    pub fn shows_everything(&self) -> bool {
        !self.cut && !self.withheld
    }

    /// The `preview` or `transient_preview` member of a `consent.request` body.
    pub fn to_wire(&self) -> Value {
        json!({"label": self.label, "text": self.text})
    }

    /// The digest Approvals records as `preview_digest`: lowercase hex
    /// SHA-256 of the RFC 8785 bytes of `{"label":…,"text":…}`.
    pub fn digest(&self) -> Result<String, JcsError> {
        Ok(jcs::sha256_hex(&jcs::canonicalize(&self.to_wire())?))
    }
}

/// The heading for a tool from a server's own list, for example "Create page in
/// Notion": nobody reviewed how its card reads, so the heading names what runs.
pub(crate) fn tool_label(action_label: &str, service_label: &str) -> String {
    bounded_label(
        &format!("{action_label} in {service_label}"),
        LABEL_MAX_CHARS,
    )
    .unwrap_or_else(|| LABEL.into())
}

/// The arguments on one line, for a sentence that has no room for a preview.
/// Empty for a call that sends none.
pub fn one_line(args: &Value, targets: &[TargetDeclaration]) -> Result<String, JcsError> {
    let lines = Arguments::read(args, targets)?.lines;
    Ok(lines
        .iter()
        .map(|line| line.split_whitespace().collect::<Vec<_>>().join(" "))
        .collect::<Vec<_>>()
        .join("; "))
}

/// A call's arguments as a person reads them.
struct Arguments {
    /// One `name: value` entry per argument, in this order:
    /// 1. the reviewed destination arguments, in their declared order;
    /// 2. every other argument whose rendered value is short (no line break and
    ///    at most 200 bytes), sorted by name;
    /// 3. the remaining long arguments, sorted by name.
    ///
    /// The tool's own `input_schema` property order cannot be used: Plexus
    /// parses schemas with serde_json maps that sort keys, so the server's order
    /// is gone before a card is built. Putting long values last keeps the short
    /// facts, such as recipients and subjects, at the top of the card.
    lines: Vec<String>,
    withheld: bool,
    /// Some character is written as its code.
    coded: bool,
}

impl Arguments {
    fn read(args: &Value, targets: &[TargetDeclaration]) -> Result<Self, JcsError> {
        let mut read = Self {
            lines: Vec::new(),
            withheld: false,
            coded: false,
        };
        let object = match args {
            Value::Object(object) => object,
            Value::Null => return Ok(read),
            other => {
                let value = read.render("", other)?;
                let line = read.show(&value);
                read.lines.push(line);
                return Ok(read);
            }
        };
        let mut listed = Vec::new();
        for name in targets
            .iter()
            .filter_map(|target| top_level_name(&target.pointer))
        {
            if listed.contains(&name) {
                continue;
            }
            if let Some(value) = object.get(&name) {
                let value = read.render(&name, value)?;
                let line = read.line(&name, &value);
                read.lines.push(line);
                listed.push(name);
            }
        }
        let mut long = Vec::new();
        // serde_json maps iterate in name order, so both groups stay sorted.
        for (name, value) in object {
            if listed.iter().any(|done| done == name) {
                continue;
            }
            let value = read.render(name, value)?;
            let line = read.line(name, &value);
            if is_short(&value) {
                read.lines.push(line);
            } else {
                long.push(line);
            }
        }
        read.lines.extend(long);
        Ok(read)
    }

    /// A string is shown in full, line breaks included, so the person reads what
    /// is sent. Any other value is its canonical JSON with every integer exact:
    /// RFC 8785 alone would round a long id to another one.
    fn render(&mut self, name: &str, value: &Value) -> Result<String, JcsError> {
        let shown = shown_on_card(name, value);
        self.withheld |= shown != *value;
        Ok(match shown {
            Value::String(text) => text,
            other => String::from_utf8(jcs::canonicalize_exact_integers(&other)?)
                .expect("canonical JSON is UTF-8"),
        })
    }

    fn line(&mut self, name: &str, value: &str) -> String {
        // A line break in a name could pass for the start of another argument.
        let shown = show_unseen(name)
            .replace('\n', "\\u000a")
            .replace('\r', "\\u000d")
            .replace('\t', "\\u0009");
        self.coded |= shown != name;
        format!("{shown}: {}", self.show(value))
    }

    fn show(&mut self, text: &str) -> String {
        let shown = show_unseen(text);
        self.coded |= shown != text;
        shown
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

/// The person must know when they see less than everything. An oversized text
/// therefore starts with Approvals' published cut line (`Showing the first 80 KiB
/// of <N> KiB`, then a blank line) and keeps as much of the start as fits, cut on
/// a character boundary. `<N>` is the full text's size in KiB, rounded up so it
/// never understates it.
fn cut_to_limit(full: &str) -> String {
    let notice = format!(
        "Showing the first 80 KiB of {} KiB{NOTICE_SEPARATOR}",
        full.len().div_ceil(1024)
    );
    let kept = prefix_within_bytes(full, TEXT_MAX_BYTES - notice.len());
    notice + kept
}

#[cfg(test)]
#[path = "preview_tests.rs"]
mod tests;
