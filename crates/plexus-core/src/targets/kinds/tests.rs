use super::{public_mail_domains, TargetKind, TargetScope::*};

const EMAIL: TargetKind = TargetKind::Email;
const WEB: TargetKind = TargetKind::WebHost;

#[test]
fn email_normalizes_a_single_mailbox() {
    for (raw, expected) in [
        ("Name <a@b.com>", "a@b.com"),
        (" ALICE+tag@EXAMPLE.COM ", "alice+tag@example.com"),
        ("\"Doe, Jane\" <Jane@BÜCHER.DE>", "jane@xn--bcher-kva.de"),
        (
            "\"Ops <east>\"<\"Ab@Cd\"@EXAMPLE.COM>",
            "\"ab@cd\"@example.com",
        ),
        ("jane@xn--bcher-kva.de", "jane@xn--bcher-kva.de"),
        ("x@INTRANET", "x@intranet"),
        ("X@[IPv6:2001:DB8::1]", "x@[ipv6:2001:db8::1]"),
    ] {
        assert_eq!(EMAIL.normalize(raw).as_deref(), Some(expected), "{raw}");
    }
    assert_eq!(
        EMAIL
            .normalize_rule_value(Exact, "Bob <BOB@example.com>")
            .as_deref(),
        Some("bob@example.com")
    );
}

#[test]
fn email_refuses_malformed_and_multiple_mailboxes() {
    for raw in [
        "not an address",
        "Name <> ",
        "Name <a@b.com> garbage",
        "Name <a@b.com",
        "a@b..com",
        "x@[999.1.1.1]",
        "a@b.com, c@d.com",
        "Name <a@b.com>, Other <c@d.com>",
        "a@b.com\r\nBcc: other@d.com",
        // A card shows this text, and nobody can see these characters in it.
        "Alice \u{202e}<moc.b@a.com>",
        "a\u{200b}@b.com",
        "a@b\u{ad}.com",
        "a\u{fe0f}@b.com",
    ] {
        assert_eq!(EMAIL.normalize(raw), None, "{raw:?}");
    }
}

#[test]
fn email_domain_scope_is_the_full_domain_and_matches_only_that_domain() {
    assert_eq!(
        EMAIL.domain_scope("abc@mail.example.com"),
        Some("mail.example.com")
    );
    assert_eq!(
        EMAIL
            .normalize_rule_value(Domain, "BÜCHER.EXAMPLE.COM")
            .as_deref(),
        Some("xn--bcher-kva.example.com")
    );
    assert!(EMAIL.matches_rule_value(Domain, "example.com", "x@example.com"));
    assert!(!EMAIL.matches_rule_value(Domain, "example.com", "x@eng.example.com"));
    assert!(EMAIL.matches_rule_value(Exact, "x@example.com", "x@example.com"));
    assert!(!EMAIL.matches_rule_value(Exact, "x@example.com", "y@example.com"));
}

#[test]
fn email_domain_scope_is_never_offered_or_accepted_for_shared_domains() {
    for domain in [
        "co.uk",
        "github.io",
        "intranet",
        "[127.0.0.1]",
        "gmail.com",
        "mail.yahoo.com",
        "gmx.de",
        "gmx.net",
        "gmx.at",
        "gmx.ch",
        "gmx.com",
        "gmx.co.uk",
    ] {
        let address = format!("x@{domain}");
        assert_eq!(EMAIL.normalize(&address).as_deref(), Some(address.as_str()));
        assert_eq!(EMAIL.domain_scope(&address), None, "{domain}");
        assert_eq!(EMAIL.normalize_rule_value(Domain, domain), None, "{domain}");
    }
    assert_eq!(EMAIL.normalize_rule_value(Domain, "MAIL.YAHOO.COM"), None);
    assert_eq!(EMAIL.normalize_rule_value(Domain, "x@example.com"), None);
    assert_eq!(EMAIL.domain_scope("x@notgmail.com"), Some("notgmail.com"));
}

#[test]
fn public_mail_data_has_only_distinct_concrete_domains() {
    let domains = public_mail_domains().collect::<Vec<_>>();
    assert!(!domains.is_empty());
    assert!(domains.windows(2).all(|pair| pair[0] < pair[1]));
    for domain in domains {
        assert!(domain.contains('.') && !domain.ends_with('.') && !domain.contains('*'));
        assert_eq!(
            idna::domain_to_ascii_strict(domain).ok().as_deref(),
            Some(domain)
        );
        assert_eq!(EMAIL.normalize_rule_value(Domain, domain), None, "{domain}");
    }
}

#[test]
fn web_normalizes_to_just_the_host() {
    for (raw, expected) in [
        (
            "https://u:p@WWW.EXAMPLE.com:8443/x?q=1#frag",
            "www.example.com",
        ),
        ("HTTP://WWW.EXAMPLE.com./x", "www.example.com"),
        ("https://BÜCHER.DE./x", "xn--bcher-kva.de"),
        ("https://xn--bcher-kva.de/", "xn--bcher-kva.de"),
        ("http://[2001:0DB8::1]:8080/", "[2001:db8::1]"),
    ] {
        assert_eq!(WEB.normalize(raw).as_deref(), Some(expected), "{raw}");
    }
    assert_eq!(
        WEB.normalize_rule_value(Exact, "BÜCHER.DE.").as_deref(),
        Some("xn--bcher-kva.de")
    );
}

#[test]
fn web_refuses_non_http_urls_and_non_url_invocation_inputs() {
    for raw in [
        "ftp://example.com",
        "//example.com",
        "example.com",
        "http://",
    ] {
        assert_eq!(WEB.normalize(raw), None, "{raw}");
    }
    for non_host in [
        "https://example.com",
        "example.com/path",
        "example.com:8080",
        "x@example.com",
    ] {
        assert_eq!(
            WEB.normalize_rule_value(Exact, non_host),
            None,
            "{non_host}"
        );
    }
}

#[test]
fn web_domain_scope_includes_private_suffixes_and_matches_on_labels() {
    assert_eq!(WEB.domain_scope("www.example.com"), Some("example.com"));
    assert_eq!(WEB.domain_scope("a.foo.github.io"), Some("foo.github.io"));
    assert_eq!(
        WEB.domain_scope("www.xn--bcher-kva.de"),
        Some("xn--bcher-kva.de")
    );
    assert_eq!(
        WEB.normalize_rule_value(Domain, "FOO.GITHUB.IO.")
            .as_deref(),
        Some("foo.github.io")
    );
    assert_eq!(WEB.normalize_rule_value(Domain, "www.example.com"), None);

    assert!(WEB.matches_rule_value(Domain, "foo.github.io", "a.foo.github.io"));
    assert!(!WEB.matches_rule_value(Domain, "foo.github.io", "bar.github.io"));
    assert!(WEB.matches_rule_value(Domain, "example.com", "example.com"));
    assert!(WEB.matches_rule_value(Domain, "example.com", "a.example.com"));
    assert!(!WEB.matches_rule_value(Domain, "example.com", "xexample.com"));
    assert!(WEB.matches_rule_value(
        Exact,
        "xn--bcher-kva.de",
        &WEB.normalize("https://bücher.de").unwrap()
    ));
    assert!(!WEB.matches_rule_value(Exact, "example.com", "a.example.com"));
}

#[test]
fn web_domain_scope_is_never_offered_or_accepted_for_non_registrable_hosts() {
    for host in [
        "127.0.0.1",
        "[::1]",
        "localhost",
        "intranet",
        "github.io",
        "co.uk",
    ] {
        assert_eq!(
            WEB.normalize(&format!("http://{host}/")).as_deref(),
            Some(host)
        );
        assert_eq!(WEB.domain_scope(host), None, "{host}");
        assert_eq!(WEB.normalize_rule_value(Domain, host), None, "{host}");
    }
}

#[test]
fn stored_rule_matching_does_not_consult_the_live_domain_policy() {
    assert_eq!(EMAIL.normalize_rule_value(Domain, "gmail.com"), None);
    assert!(EMAIL.matches_rule_value(Domain, "gmail.com", "x@gmail.com"));

    assert_eq!(WEB.normalize_rule_value(Domain, "github.io"), None);
    assert!(WEB.matches_rule_value(Domain, "github.io", "foo.github.io"));

    // Applying today's PSL to the stored scope would widen the old rule.
    assert_eq!(WEB.domain_scope("www.example.com"), Some("example.com"));
    assert!(WEB.matches_rule_value(Domain, "www.example.com", "a.www.example.com"));
    assert!(!WEB.matches_rule_value(Domain, "www.example.com", "example.com"));
}

#[test]
fn kind_words_describe_exact_and_domain_rules() {
    assert_eq!(EMAIL.nouns(), ("address", "addresses"));
    assert_eq!(
        EMAIL.format_rule_value(Exact, "x@example.com"),
        "x@example.com"
    );
    assert_eq!(
        EMAIL.format_rule_value(Domain, "mail.example.com"),
        "anyone at mail.example.com"
    );
    assert_eq!(WEB.nouns(), ("host", "hosts"));
    assert_eq!(
        WEB.format_rule_value(Exact, "www.example.com"),
        "www.example.com"
    );
    assert_eq!(
        WEB.format_rule_value(Domain, "example.com"),
        "example.com and its subdomains"
    );
}
