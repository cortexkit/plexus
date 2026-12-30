//! The matching operations shared with other mail sources.

use unicode_normalization::UnicodeNormalization;

/// Compare entire parsed addresses without interpreting dots or aliases.
pub fn address_eq(left: &str, right: &str) -> bool {
    left.eq_ignore_ascii_case(right)
}

/// Find the literal filter in a decoded, unfolded subject.
pub fn subject_contains(subject: &str, filter: &str) -> bool {
    fn normalized(value: &str) -> String {
        value
            .nfc()
            .collect::<String>()
            .to_lowercase()
            .nfc()
            .collect()
    }
    normalized(subject).contains(&normalized(filter))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn whole_ascii_address_without_aliases() {
        assert!(address_eq("Ada@Example.Org", "ada@example.org"));
        for different in [
            "ada+x@example.org",
            "a.da@example.org",
            "ada@mail.example.org",
            "ada@example.org.example.com",
            "näme@example.org",
        ] {
            assert!(!address_eq("ada@example.org", different));
        }
        assert!(!address_eq("Äda@example.org", "äda@example.org"));
    }

    #[test]
    fn nfc_lowercase_and_literal_substring() {
        assert!(subject_contains("Re: Re\u{301}SUMÉ", "résumé"));
        assert!(subject_contains("Invoice (Q4)+", " (q4)+"));
        assert!(!subject_contains("Invoice (Q4)+", "invoice.*"));
        assert!(!subject_contains("Résumé", "resume"));
        assert!(!subject_contains("Invoice  due", "invoice due"));
        assert!(!subject_contains("Straße", "STRASSE"));
        assert!(subject_contains("İ", "i\u{307}"));
    }
}
