//! Shared facade and durable-argument secret-input screening.
//!
//! Credential material may only enter Plexus through the binding-ticket
//! ceremony, so an argument whose NAME says it carries a credential is
//! refused. The decision is by name, matched on whole words, because a
//! substring match both refuses ordinary arguments (`page_token`,
//! `max_tokens`) and misses real credentials (`api_key`, `authorization`).
//!
//! Values are never grounds for refusing a call: a legitimate write may quote
//! something that looks like a token. They are only grounds for leaving that
//! token out of a consent-card preview; see [`shown_on_card`].

use serde_json::Value;

/// True when `key` names a credential, or `child` holds an entry that does.
pub fn contains_secret_entry(key: &str, child: &Value) -> bool {
    is_secret_key(key) || contains_secret_input(child)
}

/// True when any object key anywhere inside `value` names a credential.
pub fn contains_secret_input(value: &Value) -> bool {
    match value {
        Value::Object(object) => object
            .iter()
            .any(|(key, child)| contains_secret_entry(key, child)),
        Value::Array(values) => values.iter().any(contains_secret_input),
        _ => false,
    }
}

/// Shown on a card in place of a credential.
pub(crate) const WITHHELD: &str = "[withheld]";

/// What a consent card shows of `child` under `key`: all of it, except a value
/// whose name says it is a credential and each word shaped like one. Leaving out
/// more would let a caller hide a whole message behind one such word. Never used
/// to refuse a call.
pub(crate) fn shown_on_card(key: &str, child: &Value) -> Value {
    if is_secret_key(key) {
        return Value::String(WITHHELD.into());
    }
    match child {
        Value::String(text) => Value::String(replace_secret_shaped_words(text, WITHHELD).0),
        Value::Array(values) => values
            .iter()
            .map(|value| shown_on_card("", value))
            .collect(),
        Value::Object(object) => object
            .iter()
            .map(|(key, value)| (key.clone(), shown_on_card(key, value)))
            .collect(),
        other => other.clone(),
    }
}

/// Whole keys that name a credential, after normalization (lowercased, words
/// joined with no separator, so `api_key`, `apiKey` and `API-KEY` are all
/// `apikey`).
const SECRET_KEYS: &[&str] = &[
    "token",
    "secret",
    "password",
    "passwd",
    "passphrase",
    "credential",
    "credentials",
    "credentialhandle",
    "ckh",
    "apikey",
    "xapikey",
    "privatekey",
    "secretkey",
    "accesskey",
    "signingkey",
    "accesstoken",
    "refreshtoken",
    "idtoken",
    "authtoken",
    "bearertoken",
    "sessiontoken",
    "apitoken",
    "privatetoken",
    "clientsecret",
    "authorization",
    "proxyauthorization",
    "cookie",
    "setcookie",
];

/// A key whose LAST word is one of these names a credential
/// (`client_password`, `session_cookie`).
const SECRET_LAST_WORDS: &[&str] = &[
    "secret",
    "password",
    "passwd",
    "passphrase",
    "credential",
    "credentials",
    "cookie",
    "authorization",
];

/// A key whose last TWO words are one of these names a credential
/// (`stripe_api_key`, `github_access_token`). Pagination and limit names
/// (`page_token`, `sync_token`, `max_tokens`) are deliberately absent.
const SECRET_LAST_PAIRS: &[(&str, &str)] = &[
    ("api", "key"),
    ("private", "key"),
    ("secret", "key"),
    ("access", "key"),
    ("signing", "key"),
    ("access", "token"),
    ("refresh", "token"),
    ("id", "token"),
    ("auth", "token"),
    ("bearer", "token"),
    ("session", "token"),
    ("client", "secret"),
];

/// A key ending in the word `token` names a credential (`github_token`,
/// `bot_token`) unless the word before it is one of these, which make it a
/// pagination cursor or a size limit (`page_token`, `next_page_token`,
/// `sync_token`, `max_token`).
const NON_SECRET_TOKEN_QUALIFIERS: &[&str] = &[
    "page",
    "next",
    "prev",
    "previous",
    "sync",
    "continuation",
    "cursor",
    "max",
    "min",
    "num",
    "count",
];

/// True when the argument name `key` says it carries a credential.
pub fn is_secret_key(key: &str) -> bool {
    let words = key_words(key);
    if words.is_empty() {
        return false;
    }
    if SECRET_KEYS.contains(&words.concat().as_str()) {
        return true;
    }
    let last = words[words.len() - 1].as_str();
    if SECRET_LAST_WORDS.contains(&last) {
        return true;
    }
    let before = (words.len() >= 2).then(|| words[words.len() - 2].as_str());
    if last == "token" {
        return !before.is_some_and(|word| NON_SECRET_TOKEN_QUALIFIERS.contains(&word));
    }
    before.is_some_and(|before| {
        SECRET_LAST_PAIRS
            .iter()
            .any(|(first, second)| *first == before && *second == last)
    })
}

/// Split a key into lowercase words at any non-alphanumeric character and at
/// camelCase boundaries: `xApiKey` and `X-API-Key` both give `x`, `api`,
/// `key`, and `APIKey` gives `api`, `key`.
fn key_words(key: &str) -> Vec<String> {
    let chars: Vec<char> = key.chars().collect();
    let mut words = Vec::new();
    let mut current = String::new();
    for (index, &ch) in chars.iter().enumerate() {
        if !ch.is_alphanumeric() {
            if !current.is_empty() {
                words.push(std::mem::take(&mut current));
            }
            continue;
        }
        let boundary = ch.is_uppercase()
            && index > 0
            && (chars[index - 1].is_lowercase()
                || chars[index - 1].is_ascii_digit()
                || (chars[index - 1].is_uppercase()
                    && chars.get(index + 1).is_some_and(|next| next.is_lowercase())));
        if boundary && !current.is_empty() {
            words.push(std::mem::take(&mut current));
        }
        current.extend(ch.to_lowercase());
    }
    if !current.is_empty() {
        words.push(current);
    }
    words
}

/// Redact credential-shaped words before storing caller text. Also redact
/// credentials with recognized prefixes inside larger words, without losing
/// surrounding text such as the field names and delimiters in a pasted URL.
pub fn redact_secret_shaped_words(text: &str) -> (String, bool) {
    replace_secret_shaped_words(text, "[redacted]")
}

fn replace_secret_shaped_words(text: &str, marker: &str) -> (String, bool) {
    let mut redacted = String::with_capacity(text.len());
    let mut any = false;
    let mut rest = text;
    while !rest.is_empty() {
        let word_start = rest
            .find(|ch: char| !ch.is_whitespace())
            .unwrap_or(rest.len());
        redacted.push_str(&rest[..word_start]);
        rest = &rest[word_start..];
        let word_end = rest.find(char::is_whitespace).unwrap_or(rest.len());
        let word = &rest[..word_end];
        any |= redact_word(word, marker, &mut redacted);
        rest = &rest[word_end..];
    }
    (redacted, any)
}

const SECRET_TEXT_PREFIXES: &[&str] = &[
    "ckh_",
    "ghp_",
    "gho_",
    "ghu_",
    "ghs_",
    "ghr_",
    "github_pat_",
    "sk-",
    "sk_live_",
    "xoxb-",
    "xoxp-",
];

const MIN_PREFIX_SUFFIX_BYTES: usize = 9;

fn trim_credential_word(word: &str) -> &str {
    word.trim_matches(|ch: char| matches!(ch, '"' | '\'' | '`' | ',' | ';'))
}

fn prefixed_credential_span(text: &str) -> Option<(usize, usize)> {
    for (start, _) in text.char_indices() {
        // A prefix can follow a URL or assignment delimiter, but not the
        // letters of an ordinary word such as "task-scheduler".
        if start != 0 && text.as_bytes()[start - 1].is_ascii_alphanumeric() {
            continue;
        }
        let tail = &text[start..];
        for prefix in SECRET_TEXT_PREFIXES {
            if let Some(suffix) = tail.strip_prefix(prefix) {
                let length = suffix
                    .bytes()
                    .take_while(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
                    .count();
                if length >= MIN_PREFIX_SUFFIX_BYTES {
                    let length = length + signed_part(&suffix[length..]);
                    return Some((start, start + prefix.len() + length));
                }
            }
        }
    }
    None
}

/// The length of the `.payload.signature` that follows when the token before
/// `rest` carries a JSON Web Token, as GitHub's newer `ghs_` tokens do.
fn signed_part(rest: &str) -> usize {
    let mut length = 0;
    for _ in 0..2 {
        let Some(segment) = rest[length..].strip_prefix('.') else {
            return 0;
        };
        let segment = segment
            .bytes()
            .take_while(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
            .count();
        if segment < MIN_PREFIX_SUFFIX_BYTES {
            return 0;
        }
        length += 1 + segment;
    }
    length
}

fn redact_word(mut word: &str, marker: &str, redacted: &mut String) -> bool {
    let trimmed = trim_credential_word(word);
    let mut span = prefixed_credential_span(word);
    if looks_like_unprefixed_secret(trimmed)
        || span.is_some_and(|(start, end)| &word[start..end] == trimmed)
    {
        redacted.push_str(marker);
        return true;
    }

    let mut any = false;
    while let Some((start, end)) = span {
        redacted.push_str(&word[..start]);
        redacted.push_str(marker);
        word = &word[end..];
        span = prefixed_credential_span(word);
        any = true;
    }
    redacted.push_str(word);
    any
}

fn looks_like_unprefixed_secret(word: &str) -> bool {
    // AWS access key id: AKIA followed by 16 upper-case letters or digits.
    if word.len() == 20
        && word.starts_with("AKIA")
        && word[4..]
            .chars()
            .all(|ch| ch.is_ascii_uppercase() || ch.is_ascii_digit())
    {
        return true;
    }
    // A JSON Web Token: three base64url segments, the header starting `eyJ`.
    let segments: Vec<&str> = word.split('.').collect();
    segments.len() == 3
        && segments[0].starts_with("eyJ")
        && segments.iter().all(|segment| {
            segment.len() >= 4
                && segment
                    .chars()
                    .all(|ch| ch.is_ascii_alphanumeric() || ch == '-' || ch == '_')
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn credential_names_are_refused_whatever_their_spelling() {
        for key in [
            "token",
            "secret",
            "password",
            "passwd",
            "passphrase",
            "credential",
            "credentials",
            "credential_handle",
            "api_key",
            "apiKey",
            "API-KEY",
            "x-api-key",
            "xApiKey",
            "private_key",
            "secret_key",
            "access_key",
            "signing_key",
            "access_token",
            "refresh_token",
            "id_token",
            "auth_token",
            "bearer_token",
            "session_token",
            "api_token",
            "private-token",
            "client_secret",
            "authorization",
            "Authorization",
            "proxy-authorization",
            "cookie",
            "Set-Cookie",
            "stripe_api_key",
            "github_access_token",
            "admin_password",
            "session_cookie",
            "oauth_client_secret",
            "db_credentials",
            "github_token",
            "bot_token",
            "gh_token",
            "npm_token",
            "slackToken",
        ] {
            assert!(is_secret_key(key), "{key} names a credential");
            assert!(
                contains_secret_input(&json!({"outer": {key: "x"}})),
                "{key} is found nested too"
            );
        }
    }

    #[test]
    fn ordinary_argument_names_pass() {
        for key in [
            // A vendor's username or product handle is not a credential. Only
            // credential-specific handle names are refused; previews still
            // redact values shaped like secret credential references.
            "handle",
            "user_handle",
            "page_token",
            "sync_token",
            "next_page_token",
            "nextPageToken",
            "continuation_token",
            "max_tokens",
            "maxTokens",
            "max_token",
            "prev_page_token",
            "previous_token",
            "cursor_token",
            "call_key",
            "event_key",
            "app_key",
            "key",
            "credential_id",
            "ticket_id",
            "author",
            "keyword",
            "passage",
            "secretary",
            "cookie_count",
            "tokenizer",
        ] {
            assert!(!is_secret_key(key), "{key} is an ordinary argument");
        }
    }

    #[test]
    fn only_the_credential_is_left_out_of_a_card_and_the_call_is_never_refused() {
        let quoted = json!(format!("rotate ghp_{} today", "a".repeat(36)));
        assert_eq!(
            shown_on_card("body", &quoted),
            "rotate [withheld] today",
            "one token-shaped word must not hide the text around it"
        );
        assert_eq!(
            shown_on_card("api_key", &json!({"note": "plain"})),
            WITHHELD
        );
        assert_eq!(
            shown_on_card(
                "login",
                &json!({"user": "ada", "password": "x", "n": [1, "sk-"]})
            ),
            json!({"user": "ada", "password": WITHHELD, "n": [1, "sk-"]})
        );
        // Text can hang on to a token without a space, for example in SQL.
        assert_eq!(
            shown_on_card(
                "query",
                &json!(format!("ghp_{}';DROP/**/TABLE/**/t", "a".repeat(9)))
            ),
            "[withheld]';DROP/**/TABLE/**/t"
        );
        let signed = format!(
            "ghs_{}.{}.{}",
            "a".repeat(12),
            "b".repeat(20),
            "c".repeat(20)
        );
        assert_eq!(
            shown_on_card("note", &json!(format!("use {signed}. Then stop."))),
            "use [withheld]. Then stop."
        );
        assert!(
            !contains_secret_entry("body", &quoted),
            "the same value under an innocent key does not refuse the call"
        );
        for shaped in [
            json!(format!("github_pat_{}", "b".repeat(40))),
            json!(format!("sk-{}", "c".repeat(40))),
            json!(format!("sk_live_{}", "d".repeat(24))),
            json!(format!("xoxb-{}", "1".repeat(30))),
            json!(format!("AKIA{}", "EXAMPLE123456789")),
            json!([
                "eyJhbGciOiJIUzI1NiJ9",
                "eyJzdWIiOiIxIn0",
                "EXAMPLEsignature"
            ]
            .join(".")),
            json!({"nested": [format!("gho_{}", "e".repeat(36))]}),
        ] {
            let shown = shown_on_card("note", &shaped);
            assert!(
                shown == WITHHELD || shown == json!({"nested": [WITHHELD]}),
                "{shaped} is shown as {shown}"
            );
            assert!(
                !contains_secret_entry("note", &shaped),
                "{shaped} is not refused"
            );
        }
        for plain in [
            json!("an ordinary comment about sk- prefixes"),
            json!("version 1.2.3"),
            json!(42),
            json!({"title": "AKIA is a prefix"}),
        ] {
            assert_eq!(shown_on_card("note", &plain), plain);
        }
    }

    #[test]
    fn free_text_redaction_replaces_only_credential_shaped_words() {
        assert_eq!(
            redact_secret_shaped_words("is  ghp_abcdefghijklmnop leaked?\tAKIAABCDEFGHIJKLMNOP"),
            ("is  [redacted] leaked?\t[redacted]".to_string(), true),
            "credential-shaped words are replaced and spacing is kept"
        );
        assert_eq!(
            redact_secret_shaped_words("rust async book"),
            ("rust async book".to_string(), false)
        );
    }
}
