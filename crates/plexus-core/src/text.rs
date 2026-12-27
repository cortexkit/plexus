//! Cutting text to a size limit without splitting a UTF-8 character.
//!
//! Callers keep their own limits and markers: a log line, an agent-visible
//! preview and an operator diagnostic each say differently that text was cut.
//! What they share is finding the cut point, which lives here once.

/// The longest prefix of `text` that is at most `max_bytes` bytes and ends on
/// a character boundary.
pub fn prefix_within_bytes(text: &str, max_bytes: usize) -> &str {
    let mut end = max_bytes.min(text.len());
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    &text[..end]
}

/// Maximum UTF-8 bytes in one caller-supplied refusal echo, including its marker.
/// Keeping each echo small leaves room for context and JSON escaping within a
/// provider's 64 KiB model-visible result limit.
pub const REFUSAL_ECHO_BYTES: usize = 256;

/// Preserve ordinary argument names verbatim, but visibly shorten large echoes.
pub fn refusal_echo(text: &str) -> std::borrow::Cow<'_, str> {
    const MARKER: &str = "[shortened]";
    if text.len() <= REFUSAL_ECHO_BYTES {
        return std::borrow::Cow::Borrowed(text);
    }
    std::borrow::Cow::Owned(format!(
        "{}{MARKER}",
        prefix_within_bytes(text, REFUSAL_ECHO_BYTES - MARKER.len())
    ))
}

/// The first `max_chars` characters of `text`, and whether any were left out.
pub fn prefix_within_chars(text: &str, max_chars: usize) -> (&str, bool) {
    match text.char_indices().nth(max_chars) {
        Some((cut, _)) => (&text[..cut], true),
        None => (text, false),
    }
}

/// Most characters a stored tool title may have and still count as a name.
const SHORT_TITLE_CHARS: usize = 60;

/// The stored title of a tool when it can stand where people expect its name:
/// nonblank, one line and short. The catalog keeps the description of a tool
/// that has no title in the same column, and a server can send any text as title.
pub fn short_title(title: Option<&str>) -> Option<&str> {
    title.map(str::trim).filter(|title| {
        !title.is_empty()
            && !title.contains(char::is_control)
            && !prefix_within_chars(title, SHORT_TITLE_CHARS).1
    })
}

/// Whether a reader can't see `ch`, or sees the text around it in another order
/// than it has: text-direction characters, line and paragraph separators, and
/// characters without a shape of their own, such as zero-width ones, the soft
/// hyphen and tags. Variation selectors aren't among them, because emoji and
/// some Japanese names are written with them.
pub fn is_hidden(ch: char) -> bool {
    matches!(ch,
        '\u{00ad}' | '\u{034f}' | '\u{061c}' | '\u{115f}' | '\u{1160}' | '\u{17b4}' | '\u{17b5}'
        | '\u{180e}' | '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{206f}'
        | '\u{3164}' | '\u{feff}' | '\u{ffa0}' | '\u{fff0}'..='\u{fffb}'
        | '\u{1bca0}'..='\u{1bca3}' | '\u{1d173}'..='\u{1d17a}' | '\u{e0000}'..='\u{e00ff}' | '\u{e01f0}'..='\u{e0fff}')
}

/// Whether `ch` only chooses a variant of the character before it. An address
/// with one looks the same as the address without it.
pub fn is_variation_selector(ch: char) -> bool {
    matches!(ch,
        '\u{180b}'..='\u{180d}' | '\u{180f}' | '\u{fe00}'..='\u{fe0f}' | '\u{e0100}'..='\u{e01ef}')
}

/// A nonblank, single-line operator label. Strip characters that can split
/// or reorder the line before measuring it in Unicode scalar values.
pub fn bounded_label(text: &str, max_chars: usize) -> Option<String> {
    bounded_label_with_cut(text, max_chars).map(|(label, _)| label)
}

pub(crate) fn bounded_label_with_cut(text: &str, max_chars: usize) -> Option<(String, bool)> {
    let clean: String = text
        .chars()
        .map(|ch| {
            if ch.is_control()
                || matches!(ch, '\u{061c}' | '\u{200e}' | '\u{200f}'
            | '\u{2028}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
            {
                ' '
            } else {
                ch
            }
        })
        .collect();
    let clean = clean.trim();
    if clean.is_empty() || max_chars == 0 {
        return None;
    }
    Some((
        shorten_label(clean, max_chars),
        clean.chars().count() > max_chars,
    ))
}

/// `text` with every character that nobody could see written as its code, such
/// as `\u202e`. A character without width, or one that turns the reading
/// direction, can make a person approve something else than they read. Line
/// breaks and tabs stay. So does one variation selector after a visible
/// character, as in many emoji: it only picks how that character is drawn.
/// A joiner stays where writing needs it: between the parts of one emoji, and
/// between two letters of Arabic script (Persian, Urdu) or an Indic script,
/// whose shapes it changes.
pub(crate) fn show_unseen(text: &str) -> String {
    use std::fmt::Write;
    let mut shown = String::with_capacity(text.len());
    let mut chars = text.chars().peekable();
    let mut can_be_varied = false;
    // The last character that is drawn, for a joiner after it.
    let mut before = None;
    while let Some(ch) = chars.next() {
        let selector = is_variation_selector(ch);
        let joiner = matches!(ch, '\u{200c}' | '\u{200d}');
        let seen = match ch {
            '\n' | '\t' => true,
            '\r' => chars.peek() == Some(&'\n'),
            _ if selector => can_be_varied,
            _ if joiner => before
                .zip(chars.peek())
                .is_some_and(|(before, after)| joins(ch, before, *after)),
            _ => !is_hidden(ch) && subc_protocol::manifest::is_display_safe_char(ch),
        };
        can_be_varied = seen && !selector && !joiner && !ch.is_whitespace();
        if !(seen && selector) {
            before = (seen && !joiner).then_some(ch);
        }
        if seen {
            shown.push(ch);
        } else if u32::from(ch) > 0xffff {
            write!(shown, "\\u{{{:x}}}", u32::from(ch)).expect("writing to String is infallible");
        } else {
            write!(shown, "\\u{:04x}", u32::from(ch)).expect("writing to String is infallible");
        }
    }
    shown
}

/// Whether writing puts `joiner` between these two characters, so that it
/// changes what a reader sees.
fn joins(joiner: char, before: char, after: char) -> bool {
    let emoji = |ch| {
        matches!(ch, '\u{2190}'..='\u{21ff}' | '\u{2600}'..='\u{27bf}'
            | '\u{2b00}'..='\u{2bff}' | '\u{1f000}'..='\u{1faff}')
    };
    let arabic = |ch| {
        matches!(ch, '\u{0620}'..='\u{064a}' | '\u{0671}'..='\u{06d3}'
            | '\u{0750}'..='\u{077f}' | '\u{08a0}'..='\u{08c7}')
    };
    // From Devanagari to Sinhala. A joiner there follows a vowel killer.
    let indic = |ch| matches!(ch, '\u{0900}'..='\u{0dff}');
    (joiner == '\u{200d}' && emoji(before) && emoji(after))
        || (joiner == '\u{200c}' && arabic(before) && arabic(after))
        || (indic(before) && indic(after))
}

pub(crate) fn shorten_label(text: &str, max_chars: usize) -> String {
    if prefix_within_chars(text, max_chars).1 {
        let (prefix, _) = prefix_within_chars(text, max_chars.saturating_sub(1));
        format!("{prefix}…")
    } else {
        text.to_owned()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_description_is_no_short_title() {
        for title in ["Search Notion", " Search Notion ", &"é".repeat(60)] {
            assert_eq!(short_title(Some(title)), Some(title.trim()));
        }
        let description =
            "Find real-world code examples from over a million public GitHub repositories.";
        for title in [description, "Two\nlines", " ", "", &"é".repeat(61)] {
            assert_eq!(short_title(Some(title)), None, "{title}");
        }
        assert_eq!(short_title(None), None);
    }

    #[test]
    fn unseen_characters_are_shown_as_codes_and_all_others_stay() {
        for (text, shown) in [
            ("a\u{202e}b\u{200b}c", "a\\u202eb\\u200bc"),
            ("soft\u{ad}hyphen \u{3164}", "soft\\u00adhyphen \\u3164"),
            ("tag\u{e0041}", "tag\\u{e0041}"),
            ("lone\rreturn\0", "lone\\u000dreturn\\u0000"),
            // A run of selectors can carry data. One after a visible character
            // can't.
            ("❤\u{fe0f}\u{fe0f} \u{fe0f}", "❤\u{fe0f}\\ufe0f \\ufe0f"),
            // A joiner where nothing joins, or a second one, can carry data too.
            ("a\u{200d}b", "a\\u200db"),
            ("👩\u{200d}\u{200d}💻\u{200d}", "👩\\u200d\\u200d💻\\u200d"),
            ("👩\u{200c}💻", "👩\\u200c💻"),
            (
                "می\u{200c}\u{200c}روم \u{200c}",
                "می\\u200c\\u200cروم \\u200c",
            ),
        ] {
            assert_eq!(show_unseen(text), shown);
        }
        for text in [
            "",
            "Zoë ❤\u{fe0f} 日本 שלום",
            "one\ntwo\r\n\tthree",
            "👩\u{200d}💻 🏳\u{fe0f}\u{200d}🌈 👩🏽\u{200d}❤\u{fe0f}\u{200d}👨 🏃\u{200d}♀\u{fe0f}",
            "می\u{200c}روم",
            "क्\u{200d}ष क्\u{200c}ष",
        ] {
            assert_eq!(show_unseen(text), text);
        }
    }

    #[test]
    fn byte_prefix_never_splits_a_character() {
        // "é" is two bytes and "😀" four, so most limits land inside one.
        let text = "aé😀b";
        let expected = [
            "", "a", "a", "aé", "aé", "aé", "aé", "aé😀", "aé😀b", "aé😀b",
        ];
        for (limit, want) in expected.iter().enumerate() {
            assert_eq!(
                prefix_within_bytes(text, limit),
                *want,
                "limit {limit}: cut on a character boundary"
            );
        }
        assert_eq!(prefix_within_bytes("", 3), "");
    }

    #[test]
    fn char_prefix_counts_characters_and_reports_a_cut() {
        let text = "aé😀b";
        let counted = "cut after a character count";
        assert_eq!(prefix_within_chars(text, 0), ("", true), "{counted}");
        assert_eq!(prefix_within_chars(text, 2), ("aé", true), "{counted}");
        assert_eq!(prefix_within_chars(text, 3), ("aé😀", true), "{counted}");
        assert_eq!(prefix_within_chars(text, 4), ("aé😀b", false), "{counted}");
        assert_eq!(prefix_within_chars(text, 9), ("aé😀b", false), "{counted}");
        assert_eq!(prefix_within_chars("", 0), ("", false), "{counted}");
    }
}

#[cfg(test)]
mod refusal_echo_tests {
    use super::refusal_echo;

    #[test]
    fn ordinary_echoes_are_identical_and_large_echoes_keep_utf8_and_a_marker() {
        for text in ["", "typo", &"x".repeat(256), &"🦀".repeat(64)] {
            assert_eq!(refusal_echo(text), text);
        }
        for text in ["x".repeat(70_000), "🦀".repeat(17_500), "\0".repeat(70_000)] {
            let echo = refusal_echo(&text);
            assert!(echo.len() <= 256);
            let prefix = echo.strip_suffix("[shortened]").unwrap();
            assert!(text.starts_with(prefix));
            assert!(prefix.len() >= 241);
        }
    }
}
