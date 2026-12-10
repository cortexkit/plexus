//! Shared allowlist key normalization.

/// Trim surrounding whitespace and lowercase email addresses (strings containing
/// `@`). Other identifiers retain their case. Phone numbers are stored as given
/// after trimming; no country-code, punctuation, or phone canonicalization is
/// attempted yet. Use this function for both management writes and send checks.
pub fn normalize_recipient(recipient: &str) -> String {
    let recipient = recipient.trim();
    if recipient.contains('@') {
        recipient.to_lowercase()
    } else {
        recipient.to_owned()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalization_trims_emails_but_preserves_phone_and_chat_identifiers() {
        assert_eq!(
            normalize_recipient(" Alice@Example.COM \n"),
            "alice@example.com"
        );
        assert_eq!(
            normalize_recipient(" +1 (555) 001-0023 "),
            "+1 (555) 001-0023"
        );
        assert_eq!(normalize_recipient(" ChannelAbC "), "ChannelAbC");
    }
}
