//! Plain words for the permissions that Google and Slack plugins ask for.
//!
//! The install review, the overview and the cards all read them here, so that a
//! person sees the same words for a permission everywhere.

use std::collections::BTreeMap;
use std::sync::OnceLock;

/// The words for one permission of a sign-in through `provider`, if we have any.
pub fn scope_label(provider: Option<&str>, scope: &str) -> Option<&'static str> {
    static GOOGLE_WORKSPACE: OnceLock<BTreeMap<&str, &str>> = OnceLock::new();
    static SLACK: OnceLock<BTreeMap<&str, &str>> = OnceLock::new();
    let (labels, source) = match provider {
        Some("google-workspace") => (
            &GOOGLE_WORKSPACE,
            include_str!("scope_labels/google-workspace.tsv"),
        ),
        Some("slack") => (&SLACK, include_str!("scope_labels/slack.tsv")),
        _ => return None,
    };
    labels
        .get_or_init(|| {
            source
                .lines()
                .filter(|line| !line.is_empty() && !line.starts_with('#'))
                .map(|line| {
                    line.split_once('\t')
                        .expect("scope and label separated by tab")
                })
                .collect()
        })
        .get(scope)
        .copied()
}

/// The words for a permission, or the last part of its name in brackets.
pub fn scope_words(provider: Option<&str>, scope: &str) -> String {
    scope_label(provider, scope).map_or_else(
        || {
            let name = scope.trim_end_matches('/');
            format!("({})", name.rsplit('/').next().unwrap_or(name))
        },
        str::to_owned,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_permission_without_words_shows_the_end_of_its_name() {
        let google = Some("google-workspace");
        for (scope, words) in [
            (
                "https://www.googleapis.com/auth/gmail.readonly",
                "Read your email",
            ),
            ("https://www.googleapis.com/auth/gmail.send", "(gmail.send)"),
            ("https://mail.google.com/", "(mail.google.com)"),
            ("openid", "(openid)"),
        ] {
            assert_eq!(scope_words(google, scope), words);
        }
        assert_eq!(
            scope_words(Some("slack"), "chat:write"),
            "Send messages as you"
        );
        assert_eq!(scope_words(None, "chat:write"), "(chat:write)");
    }
}
