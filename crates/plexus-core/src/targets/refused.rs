//! How far a "Don't allow" about an address or a website reaches.
//!
//! A permission covers exactly what it names. A "Don't allow" also covers what may be the same
//! place under another name: `press+news@example.com` reaches the mailbox of
//! `press@example.com`. `cingulate-grant` decides this for the ones that count on several
//! computers. A person can't see which kind they are looking at, so a "Don't allow" of this
//! computer asks the same library.

use cortexkit_fleet_guard::cingulate_grant::{
    covers, resource_label, AccessRequest, Covers, DenyComputers, DenyHolder, DenyInput,
    DenyPayload, DenyRowInput, DenySubject, RequestedResource, RequestedSubject, Resource,
    ResourceKind, SubjectKind,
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
        let requested = self.requested_key(normalized);
        // The library has no form for some destinations, such as an address with letters
        // outside ASCII before the `@`. About those it can't tell, whatever the other side is,
        // and "can't tell" is a no: one rule would then stop every email.
        if resource_label(kind, &refused).is_none() || resource_label(kind, &requested).is_none() {
            return self.matches_rule_value(scope, stored, normalized);
        }
        resource_covers(kind, &refused, &requested) != Covers::No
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

/// Whether the refused place contains the requested one.
///
/// The library's own function for this isn't public before 0.6.2, so the question goes through
/// a "Don't allow" with a single row.
fn resource_covers(kind: ResourceKind, refused_key: &str, requested_key: &str) -> Covers {
    const PACKAGE: &str = "@example/any";
    let Some(label) = resource_label(kind, refused_key) else {
        return Covers::CannotTell;
    };
    let deny = DenyPayload::encode(DenyInput {
        deny_id: "0".repeat(32),
        issuer: crate::fleet_guard::ISSUER.into(),
        computers: DenyComputers::Fleet,
        rows: vec![DenyRowInput {
            holder: DenyHolder::EveryAgent,
            subject: DenySubject {
                kind: SubjectKind::Package,
                id: PACKAGE.into(),
            },
            resource: Some(Resource {
                kind,
                key: refused_key.into(),
                label,
            }),
            actions: None,
        }],
    });
    let Ok(deny) = deny else {
        return Covers::CannotTell;
    };
    covers(
        &deny,
        &AccessRequest {
            agent_id: "",
            project_root: None,
            subject: RequestedSubject {
                kind: SubjectKind::Package,
                id: PACKAGE,
            },
            resource: Some(RequestedResource {
                kind,
                key: requested_key,
            }),
            action_id: "",
        },
    )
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
    fn what_the_library_has_no_form_for_is_compared_as_it_stands() {
        for (scope, stored, requested, refused) in [
            // Outside ASCII before the `@`, on either side.
            (Exact, "press@example.com", "jörg@example.org", false),
            (Domain, "example.com", "jörg@example.org", false),
            (Domain, "example.org", "jörg@example.org", true),
            (Exact, "jörg@example.org", "anna@example.org", false),
            (Exact, "jörg@example.org", "jörg@example.org", true),
            // At an IP number.
            (Exact, "press@example.com", "anna@[192.0.2.1]", false),
            (Exact, "anna@[192.0.2.1]", "press@example.com", false),
            (Exact, "anna@[192.0.2.1]", "anna@[192.0.2.1]", true),
        ] {
            assert_eq!(
                Email.refuses(scope, stored, requested),
                refused,
                "{stored} against {requested}"
            );
        }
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
