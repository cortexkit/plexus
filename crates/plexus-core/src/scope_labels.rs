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

#[derive(Clone, Debug)]
pub struct PermissionWord {
    pub label: String,
    pub(crate) code: Option<&'static str>,
}

impl PermissionWord {
    pub fn new(provider: Option<&str>, scope: &str) -> Self {
        Self {
            label: scope_words(provider, scope),
            code: scope_label(provider, scope).and_then(|_| permission_code(scope)),
        }
    }

    pub fn known(&self) -> bool {
        self.code.is_some()
    }
}

fn permission_code(scope: &str) -> Option<&'static str> {
    let word = scope.rsplit('/').next()?.replace(['.', ':'], "_");
    PERMISSION_CODES.iter().copied().find(|code| *code == word)
}

// Published options are stable even if the labels in the tables are reworded.
pub(crate) const PERMISSION_CODES: &[&str] = &[
    "gmail_compose",
    "gmail_modify",
    "gmail_readonly",
    "gmail_settings_basic",
    "drive_file",
    "drive_readonly",
    "documents",
    "documents_readonly",
    "spreadsheets",
    "spreadsheets_readonly",
    "presentations",
    "presentations_readonly",
    "calendar_calendarlist_readonly",
    "calendar_events_freebusy",
    "calendar_events_readonly",
    "calendar_events",
    "chat_memberships",
    "chat_memberships_readonly",
    "chat_messages_create",
    "chat_messages_readonly",
    "chat_spaces",
    "chat_spaces_readonly",
    "chat_users_readstate",
    "chat_users_spacesettings",
    "tasks",
    "tasks_readonly",
    "contacts_readonly",
    "directory_readonly",
    "userinfo_profile",
    "canvases_read",
    "canvases_write",
    "channels_history",
    "channels_read",
    "channels_write",
    "chat_write",
    "emoji_read",
    "files_read",
    "files_write",
    "groups_history",
    "groups_read",
    "groups_write",
    "im_history",
    "im_read",
    "im_write",
    "lists_read",
    "lists_write",
    "mpim_history",
    "mpim_read",
    "mpim_write",
    "pins_read",
    "pins_write",
    "reactions_read",
    "reactions_write",
    "search_read_files",
    "search_read_im",
    "search_read_mpim",
    "search_read_private",
    "search_read_public",
    "search_read_users",
    "todos_read",
    "todos_write",
    "users_read",
    "users_read_email",
];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_permission_has_one_unique_choice_word() {
        let mut words = std::collections::BTreeSet::new();
        for (provider, source) in [
            (
                "google-workspace",
                include_str!("scope_labels/google-workspace.tsv"),
            ),
            ("slack", include_str!("scope_labels/slack.tsv")),
        ] {
            for line in source
                .lines()
                .filter(|line| !line.is_empty() && !line.starts_with('#'))
            {
                let (scope, label) = line.split_once('\t').unwrap();
                let permission = PermissionWord::new(Some(provider), scope);
                assert_eq!(permission.label, label);
                let code = permission
                    .code
                    .unwrap_or_else(|| panic!("No choice for {scope}"));
                assert!(code.split('_').all(|part| !part.is_empty()
                    && part
                        .bytes()
                        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())));
                assert!(words.insert(code), "Repeated choice {code}");
            }
        }
        assert_eq!(words, PERMISSION_CODES.iter().copied().collect());
        assert_eq!(words.len(), PERMISSION_CODES.len());
        crate::causes::list().check().unwrap();
    }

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
