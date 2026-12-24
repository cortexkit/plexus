use cingulate_grant::{
    covers, permission_lines, render, render_deny, resource_label, valid_row_key, AccessRequest,
    Action, Covers, Decision, DenyAction, DenyComputers, DenyHolder, DenyInput, DenyPayload,
    DenyRecordFacts, DenyRowInput, DenySubject, Effect, GrantInput, GrantPayload, Holder, Name,
    Names, RequestedResource, RequestedSubject, Resource, ResourceKind, RowInput, Subject,
    SubjectKind,
};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

const ID: &str = "00112233445566778899aabbccddeeff";
const COMPUTER: &str = "123456789012345678901234567890aa";

fn resource(kind: ResourceKind, key: &str) -> Resource {
    Resource {
        kind,
        key: key.into(),
        label: resource_label(kind, key).unwrap_or_else(|| key.into()),
    }
}

fn row(holder: DenyHolder, subject: (SubjectKind, &str), key: Option<Resource>) -> DenyRowInput {
    DenyRowInput {
        holder,
        subject: DenySubject {
            kind: subject.0,
            id: subject.1.into(),
        },
        resource: key,
        actions: None,
    }
}

fn deny(rows: Vec<DenyRowInput>) -> DenyPayload {
    DenyPayload::encode(DenyInput {
        deny_id: ID.into(),
        issuer: "example-guard".into(),
        computers: DenyComputers::Fleet,
        rows,
    })
    .unwrap()
}

fn place_deny(kind: ResourceKind, key: &str) -> DenyPayload {
    deny(vec![row(
        DenyHolder::EveryAgent,
        (SubjectKind::Connection, "mail-1"),
        Some(resource(kind, key)),
    )])
}

fn ask(deny: &DenyPayload, kind: ResourceKind, key: &str) -> Covers {
    covers(
        deny,
        &AccessRequest {
            agent_id: "agent-cedar",
            project_root: None,
            subject: RequestedSubject {
                kind: SubjectKind::Connection,
                id: "mail-1",
            },
            resource: Some(RequestedResource { kind, key }),
            action_id: "mail.send",
        },
    )
}

fn grant(kind: ResourceKind, key: &str, label: &str) -> Result<GrantPayload, String> {
    let input = GrantInput {
        grant_id: ID.into(),
        issuer: "example-guard".into(),
        decision: Decision::Use,
        rows: vec![RowInput {
            holder: Holder::Agent {
                agent_id: "agent-cedar".into(),
                workers: None,
            },
            subject: Subject {
                kind: SubjectKind::Ability,
                id: "browser".into(),
                destination: None,
            },
            resource: Some(Resource {
                kind,
                key: key.into(),
                label: label.into(),
            }),
            actions: vec![Action {
                id: "browse".into(),
                definition_digest: "de".repeat(32),
                label: "Browse".into(),
                effect: Effect::Change,
            }],
            groups: vec![],
            methods: None,
        }],
        computers: vec![COMPUTER.into()],
        expires_at_ms: None,
        replaces: vec![],
    };
    GrantPayload::encode(input, 1000).map_err(|refusal| refusal.to_string())
}

#[test]
fn a_permission_takes_only_the_text_that_the_library_makes() {
    for (kind, key, row_key) in [
        (
            ResourceKind::Website,
            "domain:example.com",
            "agent:agent-cedar|ability:browser|website:domain:example.com",
        ),
        (
            ResourceKind::Email,
            "exact:100%|*@example.com",
            "agent:agent-cedar|ability:browser|email:exact:100%25%7C%2A@example.com",
        ),
    ] {
        let label = resource_label(kind, key).unwrap();
        let payload = grant(kind, key, &label).unwrap();
        assert_eq!(payload.rows()[0].row_key(), row_key);
        assert!(valid_row_key(row_key));
        assert_eq!(
            grant(kind, key, &label.to_uppercase()).unwrap_err(),
            "invalid_field at rows[0].resource.label"
        );
        assert_eq!(
            grant(kind, "domain:Example.com", "anyone at Example.com").unwrap_err(),
            "invalid_field at rows[0].resource.key"
        );
    }
    assert!(!valid_row_key(
        "agent:agent-cedar|ability:browser|website:domain:Example.com"
    ));
    assert!(!valid_row_key(
        "every_agent|ability:browser|website:domain:example.com"
    ));
    // The longest domain has a text of more than the usual 120 characters.
    let long = format!("domain:{}.example", vec!["a".repeat(61); 3].join("."));
    let label = resource_label(ResourceKind::Email, &long).unwrap();
    let payload = grant(ResourceKind::Email, &long, &label).unwrap();
    assert!(valid_row_key(payload.rows()[0].row_key()));
}

#[test]
fn the_browser_has_its_name_whatever_the_catalog_says() {
    let payload = grant(ResourceKind::Website, "public", "all public websites").unwrap();
    let mut names = Names::default();
    names.subjects.insert(
        "browser".into(),
        Name {
            name: "Calendar".into(),
            source: "catalog".into(),
        },
    );
    let card = serde_json::to_value(render(&payload, &names)).unwrap();
    assert_eq!(
        card["rows"][0]["subject"],
        json!({"id":"browser","name":"Browser","name_source":"fixed"})
    );
    assert_eq!(
        permission_lines(&payload, &names),
        ["agent-cedar may browse on all public websites."]
    );
}

#[test]
fn a_deny_covers_what_may_be_the_same_mailbox() {
    for (refused, requested, expected) in [
        ("boss@example.org", "BOSS@Example.ORG", Covers::Yes),
        ("boss@example.org", "boss+x@example.org", Covers::Yes),
        (
            "Boss+first@example.org",
            "boss+x+y@example.org",
            Covers::Yes,
        ),
        ("boss+first@example.org", "boss@example.org", Covers::Yes),
        ("boss@example.org", "b.oss@example.org", Covers::No),
        ("boss@example.org", "boss2+boss@example.org", Covers::No),
        ("boss@example.org", "boss+x@mail.example.org", Covers::No),
        ("b.oss@gmail.com", "bo.ss@gmail.com", Covers::Yes),
        ("b.oss@gmail.com", "boss+x@googlemail.com", Covers::Yes),
    ] {
        let deny = place_deny(ResourceKind::Email, &format!("exact:{refused}"));
        assert_eq!(
            ask(&deny, ResourceKind::Email, &format!("exact:{requested}")),
            expected,
            "{refused} / {requested}"
        );
    }
}

/// A small generator of numbers, so that a failure repeats itself.
struct Random(u64);

impl Random {
    fn below(&mut self, end: usize) -> usize {
        self.0 = (self.0)
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        usize::try_from((self.0 >> 33) % end as u64).unwrap()
    }

    fn pick<'a>(&mut self, items: &[&'a str]) -> &'a str {
        items[self.below(items.len())]
    }

    fn domain(&mut self) -> String {
        let base = self.pick(&["example.com", "example.org", "gmail.com", "googlemail.com"]);
        match self.below(3) {
            0 => format!("{}.{base}", self.pick(&["mail", "www", "a-1", "ample"])),
            1 => format!("not{base}"),
            _ => base.into(),
        }
    }

    fn local(&mut self) -> String {
        let name = self.pick(&["boss", "b.oss", "b.o.ss", "Boss2", "o'brien", "B"]);
        match self.below(3) {
            0 => format!("{name}+{}", self.pick(&["x", "", "x+y", "a.b"])),
            _ => name.into(),
        }
    }

    fn origin(&mut self) -> String {
        let scheme = self.pick(&["http", "https"]);
        let port = self.pick(&["", "", ":8080", ":8443"]);
        format!("{scheme}://{}{port}", self.domain())
    }

    fn other_case(&mut self, text: &str) -> String {
        text.chars()
            .map(|c| match self.below(3) {
                0 => c.to_ascii_uppercase(),
                1 => c.to_ascii_lowercase(),
                _ => c,
            })
            .collect()
    }
}

#[test]
fn a_request_with_a_missing_fact_is_never_let_through() {
    let request = AccessRequest {
        agent_id: "agent-cedar",
        project_root: None,
        subject: RequestedSubject {
            kind: SubjectKind::Connection,
            id: "mail-1",
        },
        resource: None,
        action_id: "mail.send",
    };
    let one_address = place_deny(ResourceKind::Email, "exact:anna@example.com");
    assert_eq!(covers(&one_address, &request), Covers::CannotTell);

    let in_a_project = deny(vec![row(
        DenyHolder::Project {
            project_root: "/work/garden".into(),
        },
        (SubjectKind::Connection, "mail-1"),
        None,
    )]);
    assert_eq!(covers(&in_a_project, &request), Covers::CannotTell);
    for (root, answer) in [("/work/garden", Covers::Yes), ("/work/orchard", Covers::No)] {
        let request = AccessRequest {
            project_root: Some(root),
            ..request
        };
        assert_eq!(covers(&in_a_project, &request), answer, "{root}");
    }
}

#[test]
fn a_longer_name_is_not_below_a_domain() {
    let website = place_deny(ResourceKind::Website, "domain:example.com");
    let email = place_deny(ResourceKind::Email, "domain:example.com");
    for (name, answer) in [
        ("example.com", Covers::Yes),
        ("mail.example.com", Covers::Yes),
        ("evil-example.com", Covers::No),
        ("notexample.com", Covers::No),
        ("example.com.example.org", Covers::No),
    ] {
        let site = format!("site:https://{name}");
        assert_eq!(
            ask(&website, ResourceKind::Website, &site),
            answer,
            "{name}"
        );
        let address = format!("exact:anna@{name}");
        assert_eq!(ask(&email, ResourceKind::Email, &address), answer, "{name}");
    }
}

#[test]
fn another_spelling_of_a_covered_request_stays_covered() {
    let mut random = Random(1);
    let (mut addresses, mut sites, mut others) = (0, 0, 0);
    for _ in 0..20_000 {
        let refused = match random.below(5) {
            0 => format!("domain:{}", random.domain()),
            _ => format!("exact:{}@{}", random.local(), random.domain()),
        };
        let deny = place_deny(ResourceKind::Email, &refused);
        let (local, domain) = (random.local(), random.domain());
        let requested = format!("exact:{local}@{domain}");
        let answer = ask(&deny, ResourceKind::Email, &requested);
        assert_ne!(answer, Covers::CannotTell, "{refused} / {requested}");
        for (local, domain) in [
            (random.other_case(&local), random.other_case(&domain)),
            (format!("{local}+tag"), domain.clone()),
            (random.other_case(&format!("{local}+T.ag")), domain),
        ] {
            let again = format!("exact:{local}@{domain}");
            assert_eq!(
                ask(&deny, ResourceKind::Email, &again),
                answer,
                "{refused} / {requested} / {again}"
            );
        }
        addresses += usize::from(answer == Covers::Yes);
        others += usize::from(answer == Covers::No);

        let refused = match random.below(2) {
            0 => format!("domain:{}", random.domain()),
            _ => format!("site:{}", random.origin()),
        };
        let deny = place_deny(ResourceKind::Website, &refused);
        let origin = random.origin();
        let answer = ask(&deny, ResourceKind::Website, &format!("site:{origin}"));
        assert_ne!(answer, Covers::CannotTell, "{refused} / {origin}");
        let again = format!("site:{}", random.other_case(&origin));
        assert_eq!(
            ask(&deny, ResourceKind::Website, &again),
            answer,
            "{refused} / {origin} / {again}"
        );
        sites += usize::from(answer == Covers::Yes);
    }
    // The loop proves nothing if it never meets a covered request.
    assert!(addresses > 500, "{addresses}");
    assert!(sites > 500, "{sites}");
    assert!(others > 500, "{others}");
}

#[test]
fn a_refused_place_covers_itself() {
    let mut random = Random(2);
    for _ in 0..5_000 {
        let address = format!("exact:{}@{}", random.local(), random.domain());
        let site = format!("site:{}", random.origin());
        for (kind, key) in [
            (ResourceKind::Email, address),
            (ResourceKind::Website, site),
        ] {
            assert_eq!(
                ask(&place_deny(kind, &key), kind, &key),
                Covers::Yes,
                "{key}"
            );
        }
    }
}

#[test]
fn any_text_gets_an_answer() {
    let pieces = [
        "exact:",
        "domain:",
        "site:",
        "anyone",
        "public",
        "https://",
        "HTTP://",
        "example.com",
        "@",
        "+",
        ".",
        ":",
        "[",
        "]",
        "::1",
        "%",
        "|",
        "é",
        "\u{0}",
        "\u{1f600}",
        " ",
        "\\",
        "-",
        "127.0.0.1",
        "localhost",
        "0x",
        "65536",
    ];
    let mut random = Random(3);
    let denies = [
        place_deny(ResourceKind::Email, "exact:boss@gmail.com"),
        place_deny(ResourceKind::Email, "anyone"),
        place_deny(ResourceKind::Website, "site:https://example.com"),
        place_deny(ResourceKind::Website, "public"),
    ];
    for _ in 0..20_000 {
        let key: String = (0..random.below(8)).map(|_| random.pick(&pieces)).collect();
        for deny in &denies {
            for kind in [ResourceKind::Email, ResourceKind::Website] {
                let _ = ask(deny, kind, &key);
                let _ = resource_label(kind, &key);
            }
        }
    }
}

fn decode(value: &Value, computers: &DenyComputers) -> Result<DenyPayload, String> {
    let bytes = serde_jcs::to_vec(value).unwrap();
    DenyPayload::decode(
        &bytes,
        DenyRecordFacts {
            id: ID,
            issuer: "example-guard",
            computers,
            payload_digest: &format!("{:x}", Sha256::digest(&bytes)),
        },
    )
    .map_err(|refusal| refusal.to_string())
}

#[test]
fn deny_payloads_round_trip_and_match_their_record() {
    let mut open = row(
        DenyHolder::Project {
            project_root: "/work/garden".into(),
        },
        (SubjectKind::Secret, "deploy-key"),
        None,
    );
    open.actions = Some(
        ["use", "read"]
            .map(|id| DenyAction {
                id: id.into(),
                label: format!("{id} it"),
            })
            .into(),
    );
    let payload = deny(vec![
        open,
        row(
            DenyHolder::EveryAgent,
            (SubjectKind::Package, "notion"),
            None,
        ),
    ]);
    let value: Value = serde_json::from_slice(payload.canonical_bytes()).unwrap();
    assert_eq!(
        value,
        json!({
            "kind":"deny-payload/v1", "deny_id":ID, "issuer":"example-guard", "computers":"fleet",
            "rows":[
                {"holder":{"kind":"every_agent"},"subject":{"kind":"package","id":"notion"}},
                {"holder":{"kind":"project","project_root":"/work/garden"},
                 "subject":{"kind":"secret","id":"deploy-key"},
                 "actions":[{"id":"read","label":"read it"},{"id":"use","label":"use it"}]},
            ],
        })
    );
    assert_eq!(decode(&value, &DenyComputers::Fleet).unwrap(), payload);
    let listed = DenyComputers::Listed(vec![COMPUTER.into()]);
    assert_eq!(
        decode(&value, &listed).unwrap_err(),
        "computers_mismatch at computers"
    );
    let mut on_one = value.clone();
    on_one["computers"] = json!([COMPUTER]);
    assert_eq!(decode(&on_one, &listed).unwrap().computers(), &listed);
    assert_eq!(
        decode(&on_one, &DenyComputers::Fleet).unwrap_err(),
        "computers_mismatch at computers"
    );

    let card = render_deny(&payload, &Names::default());
    assert_eq!(card.rows[0].holder.name, "Every Fonso");
    assert_eq!(
        card.rows.iter().map(|row| &row.line).collect::<Vec<_>>(),
        [
            "No Fonso may use notion.",
            "No Fonso in /work/garden may read it or use it with Secret deploy-key.",
        ]
    );
}

#[test]
fn an_empty_list_of_actions_never_means_every_action() {
    let mut empty = row(
        DenyHolder::EveryAgent,
        (SubjectKind::Ability, "browser"),
        None,
    );
    empty.actions = Some(vec![]);
    let refusal = DenyPayload::encode(DenyInput {
        deny_id: ID.into(),
        issuer: "example-guard".into(),
        computers: DenyComputers::Fleet,
        rows: vec![empty],
    })
    .unwrap_err();
    assert_eq!(refusal.to_string(), "invalid_field at rows[0].actions");
}
