//! What an approval card shows of the call it asks about.
//!
//! Every card shows the call's own arguments, so that a person who says yes can
//! read all that will be sent. Only a credential is left out, and the text says
//! where. The card files them as a temporary preview, whatever the service:
//! Approvals (Cingulate) keeps that text only in memory while the card is pending
//! and records only its digest. Plexus recomputes the digest from the held
//! arguments when the card settles, so the person is known to have approved
//! exactly what will be sent.

use serde_json::{json, Value};

use crate::card_words::{Phrase, Say, Thing};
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
pub const TEXT_MAX_BYTES: usize = 81_920;
/// Separates a line about the text from the text, as in Approvals' published
/// cut sample.
const NOTICE_SEPARATOR: &str = "\n\n";
/// A rendered value longer than this, in bytes, is listed after the short ones.
const SHORT_VALUE_MAX_BYTES: usize = 200;

/// The heading and text a card shows for its call.
#[derive(Debug, Clone, PartialEq)]
pub struct CardPreview {
    pub label: String,
    pub text: String,
    /// The end of the text didn't fit and was left out.
    pub cut: bool,
    /// A credential was left out of the text.
    pub withheld: bool,
    /// Notes generated while the preview is rendered, never read from its text.
    pub notes: Vec<Say>,
    /// The text as Service Connections 0.1.0 to 0.1.5 wrote it, if it differs.
    /// Their cards can still be open after an update, and the person's answer
    /// counts for the text that they read.
    pub earlier_text: Option<String>,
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
            preview.earlier_text = Some(cut_to_limit(
                &preview.text,
                &format!(
                    "Showing the first 80 KiB of {} KiB",
                    preview.text.len().div_ceil(1024)
                ),
            ));
            let note = Say::from(Phrase::PreviewIsCut {
                shown: TEXT_MAX_BYTES as u64,
                // Rounded to KB, a text that is just too long would read "82 KB of 82 KB".
                total: preview.text.len().max(TEXT_MAX_BYTES + 1_000) as u64,
            });
            preview.text = cut_to_limit(&preview.text, &note.english);
            preview.notes.insert(0, note);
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
        let mut notes = Vec::new();
        let mut earlier_text = None;
        let mut text = if arguments.lines.is_empty() {
            earlier_text = Some("(no arguments)".to_owned());
            let note = Say::from(Phrase::SendsNothing);
            let english = note.english.clone();
            notes.push(note);
            english
        } else {
            arguments.lines.join("\n")
        };
        if arguments.coded {
            let note = Say::from(Phrase::UnseenCharacters);
            text = format!("{}{NOTICE_SEPARATOR}{text}", note.english);
            notes.push(note);
        }
        Ok(Self {
            label: label.into(),
            text,
            cut: false,
            withheld: arguments.withheld,
            notes,
            earlier_text,
        })
    }

    /// Whether the text holds everything that will be sent.
    pub fn shows_everything(&self) -> bool {
        !self.cut && !self.withheld
    }

    /// The `label` and `text` of a `transient_preview` in a `consent.request` body.
    pub fn to_wire(&self) -> Value {
        json!({"label": self.label, "text": self.text})
    }

    /// The digest Approvals records as `preview_digest`: lowercase hex
    /// SHA-256 of the RFC 8785 bytes of `{"label":…,"text":…}`.
    pub fn digest(&self) -> Result<String, JcsError> {
        self.digest_of(&self.text)
    }

    fn digest_of(&self, text: &str) -> Result<String, JcsError> {
        let wire = json!({"label": self.label, "text": text});
        Ok(jcs::sha256_hex(&jcs::canonicalize(&wire)?))
    }

    /// Whether a requester read shows that the card had this preview, in the
    /// words of this version or of an earlier one.
    pub fn is_on(&self, record: &Value) -> Result<bool, JcsError> {
        for text in [Some(&self.text), self.earlier_text.as_ref()]
            .into_iter()
            .flatten()
        {
            if super::preview_digest_matches(record, &self.digest_of(text)?) {
                return Ok(true);
            }
        }
        Ok(false)
    }

    pub(super) fn heading(&self, tool: &str, plugin: Thing) -> Say {
        let phrase = match self.label.as_str() {
            LABEL => Phrase::WillSend,
            UNSTORED_LABEL => Phrase::WhatItSends,
            super::email::LABEL => Phrase::Email,
            _ => tool_heading(tool, plugin),
        };
        let said = Say::from(phrase);
        // A stored heading belongs to the preview's digest, even if an older
        // release wrote it differently or the service has since changed names.
        if said.english == self.label {
            said
        } else {
            Say::english_only(&self.label)
        }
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

pub(crate) fn local_tool_label(action_label: &str, service_label: &str) -> String {
    let (tool, plugin) = super::card_names(action_label, service_label);
    tool_heading(&tool, Thing::new("", plugin)).english()
}

fn tool_heading(tool: &str, mut plugin: Thing) -> Phrase {
    use crate::text::shorten_label;
    let mut tool = tool.to_owned();
    if tool.chars().count() + " in ".len() + plugin.name.chars().count() > LABEL_MAX_CHARS {
        plugin.name = shorten_label(&plugin.name, 50);
        tool = shorten_label(
            &tool,
            LABEL_MAX_CHARS - " in ".len() - plugin.name.chars().count(),
        );
    }
    Phrase::ToolInPlugin { tool, plugin }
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
fn cut_to_limit(full: &str, notice: &str) -> String {
    let kept = prefix_within_bytes(full, TEXT_MAX_BYTES - notice.len() - NOTICE_SEPARATOR.len());
    format!("{notice}{NOTICE_SEPARATOR}{kept}")
}

#[cfg(test)]
#[path = "preview_tests.rs"]
mod tests;
