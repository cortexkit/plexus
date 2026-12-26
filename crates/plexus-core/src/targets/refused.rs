//! How far a "Don't allow" about an address or a website reaches.
//!
//! A permission covers exactly what it names. A "Don't allow" also covers what may be the same
//! place under another name: `press+news@example.com` reaches the mailbox of
//! `press@example.com`. `cingulate-grant` decides this for the ones that count on several
//! computers. A person can't see which kind they are looking at, so a "Don't allow" of this
//! computer asks the same library.

use cortexkit_fleet_guard::cingulate_grant::{
    may_be_one_mailbox, resource_covers, resource_label, Covers, ResourceKind,
};

use super::TargetScope;
use crate::manifest::TargetKind;

/// A destination that no person writes down. It stands for all the others in its domain.
const MADE_UP: &str = "any-destination-in-this-domain";

impl TargetKind {
    pub(crate) fn resource_kind(self) -> ResourceKind {
        match self {
            Self::Email => ResourceKind::Email,
            Self::WebHost => ResourceKind::Website,
        }
    }

    /// The library's name for the one destination of a call.
    pub(crate) fn requested_key(self, normalized: &str) -> String {
        match self {
            Self::Email => format!("exact:{normalized}"),
            Self::WebHost => format!("site:https://{normalized}"),
        }
    }

    /// Whether a "Don't allow" of this computer for `stored` stands against a call to
    /// `normalized`.
    pub fn refuses(self, scope: TargetScope, stored: &str, normalized: &str) -> bool {
        let kind = self.resource_kind();
        let refused = match scope {
            TargetScope::Exact => self.requested_key(stored),
            TargetScope::Domain => format!("domain:{stored}"),
        };
        // The library has no form for some destinations, such as an address with letters
        // outside ASCII before the `@`. About a refusal of one it can never tell, and "can't
        // tell" is a no: that one rule would then stop every email. Whether two addresses may
        // reach one mailbox it can say for these, too.
        if resource_label(kind, &refused).is_none() {
            return self.matches_rule_value(scope, stored, normalized)
                || (matches!((self, scope), (Self::Email, TargetScope::Exact))
                    && may_be_one_mailbox(stored, normalized));
        }
        resource_covers(kind, &refused, &self.requested_key(normalized)) != Covers::No
    }

    /// One destination to ask about when the question is whether everything in this scope is
    /// refused.
    pub(crate) fn any_within(self, scope: TargetScope, value: &str) -> String {
        match (scope, self) {
            (TargetScope::Exact, _) => value.to_owned(),
            (TargetScope::Domain, Self::Email) => format!("{MADE_UP}@{value}"),
            (TargetScope::Domain, Self::WebHost) => format!("{MADE_UP}.{value}"),
        }
    }

    /// The same for a permission that names no destination at all.
    pub(crate) fn anywhere(self) -> String {
        self.any_within(TargetScope::Domain, "any-domain.example")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use TargetKind::{Email, WebHost};
    use TargetScope::{Domain, Exact};

    #[test]
    fn a_no_about_an_address_reaches_its_mailbox_and_a_yes_only_the_address() {
        for (scope, stored, requested, refused, allowed) in [
            (
                Exact,
                "press@example.com",
                "press+news@example.com",
                true,
                false,
            ),
            (
                Exact,
                "press@example.com",
                "press@mail.example.com",
                false,
                false,
            ),
            (
                Exact,
                "pressoffice@gmail.com",
                "press.office@googlemail.com",
                true,
                false,
            ),
            (
                Exact,
                "press-office@yandex.com",
                "press.office@ya.ru",
                true,
                false,
            ),
            (Domain, "example.com", "anna@mail.example.com", true, false),
            (Domain, "example.com", "anna@example.com", true, true),
            (Domain, "example.com", "anna@notexample.com", false, false),
            (Domain, "icloud.com", "anna@me.com", true, false),
        ] {
            assert_eq!(
                Email.refuses(scope, stored, requested),
                refused,
                "{stored} against {requested}"
            );
            assert_eq!(
                Email.matches_rule_value(scope, stored, requested),
                allowed,
                "{stored} against {requested}"
            );
        }
        assert!(WebHost.refuses(Domain, "example.com", "www.example.com"));
        assert!(!WebHost.refuses(Exact, "example.com", "www.example.com"));
    }

    #[test]
    fn a_refusal_that_the_library_has_no_form_for_reaches_its_mailbox_only() {
        for (scope, stored, requested, refused) in [
            // Outside ASCII before the `@`, on either side.
            (Exact, "press@example.com", "jörg@example.org", false),
            (Domain, "example.com", "jörg@example.org", false),
            (Domain, "example.org", "jörg@example.org", true),
            (Exact, "jörg@example.org", "anna@example.org", false),
            (Exact, "jörg@example.org", "jörg@example.org", true),
            (Exact, "jörg@example.org", "jörg+news@example.org", true),
            (Exact, "jörg+news@example.org", "jörg@example.org", true),
            (Exact, "jörg@example.org", "jörgen@example.org", false),
            (Exact, "jörg@example.org", "jörg+news@example.com", false),
            (Exact, "jörg@example.org", "jorg+news@example.org", false),
            (Exact, "jö.rg@gmail.com", "jörg+news@googlemail.com", true),
            // The library reads it widely where it can.
            (Domain, "example.org", "jörg@mail.example.org", true),
            // At an IP number. Nobody can tell which domain that mailbox belongs to.
            (Exact, "press@example.com", "anna@[192.0.2.1]", true),
            (Exact, "anna@[192.0.2.1]", "press@example.com", false),
            (Exact, "anna@[192.0.2.1]", "anna@[192.0.2.1]", true),
        ] {
            assert_eq!(
                Email.refuses(scope, stored, requested),
                refused,
                "{stored} against {requested}"
            );
        }
        // A permission covers the one address, whatever its letters.
        assert!(!Email.matches_rule_value(Exact, "jörg@example.org", "jörg+news@example.org"));
        assert!(WebHost.refuses(Exact, "192.0.2.1", "192.0.2.1"));
        assert!(!WebHost.refuses(Exact, "192.0.2.1", "example.com"));
        assert!(!WebHost.refuses(Domain, "example.com", "192.0.2.1"));
        assert!(!WebHost.refuses(Domain, "example.com", "router"));
    }

    #[test]
    fn a_made_up_destination_stands_for_its_whole_domain() {
        for kind in [Email, WebHost] {
            let within = kind.any_within(Domain, "example.com");
            assert!(kind.matches_rule_value(Domain, "example.com", &within));
            assert!(kind.refuses(Domain, "example.com", &within));
            assert!(!kind.refuses(Domain, "example.com", &kind.anywhere()));
        }
        assert!(!WebHost.refuses(
            Exact,
            "example.com",
            &WebHost.any_within(Domain, "example.com")
        ));
        assert_eq!(Email.any_within(Exact, "a@example.com"), "a@example.com");
    }
}
