use super::*;
use crate::test_scratch::Scratch;
use rusqlite::params;

const OWNER: &str = "owner-a";
const OTHER: &str = "owner-b";
const CONNECTION: &str = "same-connection";
const ACTION: &str = "gmail.send";
const BOB: &str = "bob@example.org";

#[test]
fn rule_schema_upgrades_once_and_leaves_existing_audit_append_only() {
    let scratch = Scratch::database("rule-schema");
    let inner = open_sqlite(&plexus_store_descriptor(
        scratch.to_string_lossy().into_owned(),
    ))
    .unwrap();
    let before = MIGRATIONS
        .iter()
        .position(|migration| migration.version == 72)
        .unwrap()
        + 1;
    let triggers = |conn: &Connection| -> rusqlite::Result<Vec<String>> {
        conn.prepare("SELECT sql FROM sqlite_master WHERE type='trigger' AND tbl_name='audit_journal' ORDER BY name")?
            .query_map([], |row| row.get(0))?.collect()
    };
    inner.migrate("plexus", &MIGRATIONS[..before]).unwrap();
    let old_triggers = inner.with_conn(triggers).unwrap();
    assert_eq!(old_triggers.len(), 2);
    inner
        .with_conn_fenced(|conn| {
            conn.execute_batch(
        "INSERT INTO audit_journal(ts,principal,actor,acting_principal,decision,reason_code)
         VALUES(4102444800000,'owner-a','agent','agent','allow','old');"
    )
        })
        .unwrap();

    let rule_schema = MIGRATIONS
        .get(..=before)
        .expect("target rule migration must follow version 72");
    let first = inner.migrate("plexus", rule_schema).unwrap();
    assert_eq!((first.applied, first.recorded), (1, 73));
    let second = inner.migrate("plexus", rule_schema).unwrap();
    assert_eq!((second.applied, second.recorded), (0, 73));
    inner.with_conn_fenced(|conn| {
        assert_eq!(triggers(conn)?, old_triggers);
        assert!(conn.query_row(
            "SELECT rule_id IS NULL AND held_request_id IS NULL FROM audit_journal WHERE reason_code='old'",
            [], |row| row.get::<_, bool>(0),
        )?);
        for sql in ["UPDATE audit_journal SET rule_id='old'", "DELETE FROM audit_journal"] {
            assert!(conn.execute(sql, []).unwrap_err().to_string().contains("append-only"));
        }
        for (table, column) in [
            ("action_requests", "offered_rules_json"),
            ("federated_card_records", "offered_rules_json"),
        ] {
            assert_eq!(conn.query_row(
                "SELECT type, [notnull] FROM pragma_table_info(?1) WHERE name=?2",
                params![table, column], |row| Ok((row.get::<_, String>(0)?, row.get::<_, bool>(1)?)),
            )?, ("TEXT".into(), false));
        }
        conn.prepare("SELECT request_id FROM upgrade_card_withdrawals")?;
        let columns = conn.prepare("SELECT * FROM target_rules")?.column_names()
            .map(|column| column.to_string()).collect::<Vec<_>>();
        assert_eq!(columns, ["rule_id", "owner", "holder_kind", "holder_id", "connection_id", "action", "kind", "scope", "value", "effect", "made_by", "created_at_ms", "revoked_at_ms"]);
        Ok(())
    }).unwrap();
}

fn open() -> (Scratch, PlexusStore) {
    let scratch = Scratch::database("target-rules");
    let store = crate::test_scratch::open_store(&plexus_store_descriptor(
        scratch.to_string_lossy().into_owned(),
    ))
    .unwrap();
    for owner in [OWNER, OTHER] {
        store
            .insert_connection(
                owner,
                CONNECTION,
                "fixture",
                "active",
                &serde_json::json!({}),
            )
            .unwrap();
    }
    (scratch, store)
}

fn bob() -> Target {
    Target {
        kind: TargetKind::Email,
        value: BOB.into(),
    }
}

fn agent(id: &str) -> RuleHolder {
    RuleHolder::Agent(id.into())
}

#[test]
fn email_claim_rechecks_generic_denies_even_against_specific_allows() {
    let (_scratch, store) = open();
    let holder = agent("agent-a");
    for (action, target, effect) in [
        ("*", RuleTarget::Action, RuleEffect::Deny),
        (
            ACTION,
            RuleTarget::Target {
                kind: TargetKind::Email,
                scope: TargetScope::Exact,
                value: BOB.into(),
            },
            RuleEffect::Allow,
        ),
    ] {
        store
            .add_target_rule(
                OWNER,
                CONNECTION,
                &NewTargetRule {
                    holder: holder.clone(),
                    action: action.into(),
                    target,
                    effect,
                    made_by: RuleOrigin::App,
                },
            )
            .unwrap();
    }
    let check = TargetRuleCheck {
        holder,
        fonso: None,
        watch: false,
        targets: vec![bob()],
        email_sender: Some(crate::email::Account {
            credential_id: "credential".into(),
            account_id: "account".into(),
            address: "sender@example.com".into(),
        }),
        requires_rule_allow: false,
        include_card_allows: false,
    };
    let reservation = ReservationRecord {
        reservation_id: "reservation".into(),
        principal: OWNER.into(),
        connection_id: CONNECTION.into(),
        action: ACTION.into(),
        grant_id: "grant".into(),
        snapshot: SnapshotGenerations {
            connection: 0,
            catalog_action: 0,
            grant: 0,
            policy: 0,
            policy_id: None,
        },
        approved_args_hash: String::new(),
        schema_hash: String::new(),
        expires_at: 0,
        status: "reserved".into(),
        agent_grant: None,
    };
    let matched = store
        .inner
        .with_read(|conn| check.evaluate(conn, &reservation))
        .unwrap();
    assert_eq!(matched.first_deny().unwrap().effect, RuleEffect::Deny);
}

fn email_rule(
    holder: RuleHolder,
    action: &str,
    scope: TargetScope,
    value: &str,
    effect: RuleEffect,
) -> NewTargetRule {
    NewTargetRule {
        holder,
        action: action.into(),
        target: RuleTarget::Target {
            kind: TargetKind::Email,
            scope,
            value: value.into(),
        },
        effect,
        made_by: RuleOrigin::App,
    }
}

fn apply(store: &PlexusStore, owner: &str, rule: &NewTargetRule) -> String {
    let outcome = store.add_target_rule(owner, CONNECTION, rule).unwrap();
    let AddRuleOutcome::Applied(id) = outcome else {
        panic!("expected applied rule, got {outcome:?}")
    };
    id
}

fn seed_reservations(store: &PlexusStore) {
    store.sql_for_test(|conn| conn.execute_batch(
        "INSERT INTO reservations(reservation_id,principal,connection_id,action,snapshot_generations,approved_args_hash,schema_hash,expires_at,status,created_at_ms)
         VALUES ('reservation','owner-a','same-connection','gmail.send','{}','args','schema',1,'reserved',1),
                ('dispatched','owner-a','same-connection','gmail.send','{}','args','schema',1,'dispatched',1),
                ('reservation','owner-b','same-connection','gmail.send','{}','args','schema',1,'reserved',1);"
    ));
}

fn generation_and_reservation(store: &PlexusStore, owner: &str) -> (i64, String) {
    store.sql_for_test(|conn| conn.query_row(
        "SELECT c.generation,r.status FROM connections c JOIN reservations r USING(principal,connection_id)
         WHERE c.principal=?1 AND c.connection_id=?2 AND r.reservation_id='reservation'",
        params![owner, CONNECTION], |row| Ok((row.get(0)?, row.get(1)?)),
    ))
}

#[test]
fn mutations_are_idempotent_owner_scoped_and_fence_only_reserved_calls() {
    let (_scratch, store) = open();
    seed_reservations(&store);
    let rule = email_rule(
        agent("alf"),
        ACTION,
        TargetScope::Exact,
        "Bob <BOB@example.org>",
        RuleEffect::Allow,
    );
    let id = apply(&store, OWNER, &rule);
    let suffix = id.strip_prefix("plxr_").unwrap();
    assert_eq!(suffix.len(), 24);
    assert!(suffix.bytes().all(|byte| byte.is_ascii_hexdigit()));
    assert!(store.list_target_rules(OTHER, None).unwrap().is_empty());
    assert_eq!(
        store.revoke_target_rule(OTHER, &id).unwrap(),
        RevokeRuleOutcome::NotFound
    );
    assert_eq!(
        store.add_target_rule("absent", CONNECTION, &rule).unwrap(),
        AddRuleOutcome::ConnectionNotFound
    );
    assert_eq!(
        generation_and_reservation(&store, OWNER),
        (1, "invalidated".into())
    );
    assert_eq!(
        generation_and_reservation(&store, OTHER),
        (0, "reserved".into())
    );

    let mut same_rule = email_rule(
        agent("alf"),
        ACTION,
        TargetScope::Exact,
        BOB,
        RuleEffect::Allow,
    );
    same_rule.made_by = RuleOrigin::Card("card-1".into());
    store.sql_for_test(|conn| conn.execute_batch("UPDATE reservations SET status='reserved' WHERE principal='owner-a' AND reservation_id='reservation'"));
    assert_eq!(
        store
            .add_target_rule(OWNER, CONNECTION, &same_rule)
            .unwrap(),
        AddRuleOutcome::Unchanged(id.clone())
    );
    assert_eq!(
        generation_and_reservation(&store, OWNER),
        (1, "reserved".into())
    );
    let listed = store.list_target_rules(OWNER, Some(CONNECTION)).unwrap();
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].rule_id, id);
    assert_eq!(listed[0].rule.target, same_rule.target);
    assert_eq!(listed[0].rule.made_by, RuleOrigin::App);

    assert_eq!(
        store.revoke_target_rule(OWNER, &id).unwrap(),
        RevokeRuleOutcome::Applied
    );
    assert_eq!(
        generation_and_reservation(&store, OWNER),
        (2, "invalidated".into())
    );
    assert_eq!(
        store.revoke_target_rule(OWNER, &id).unwrap(),
        RevokeRuleOutcome::Unchanged
    );
    assert_eq!(
        generation_and_reservation(&store, OWNER),
        (2, "invalidated".into())
    );
    assert_eq!(
        generation_and_reservation(&store, OTHER),
        (0, "reserved".into())
    );
    assert!(store.list_target_rules(OWNER, None).unwrap().is_empty());
    assert_eq!(
        store
            .match_target_rules(OWNER, CONNECTION, ACTION, &agent("alf"), &[bob()])
            .unwrap(),
        TargetRuleMatches::Targets(vec![None])
    );
    store.sql_for_test(|conn| {
        assert!(conn.query_row("SELECT revoked_at_ms IS NOT NULL FROM target_rules WHERE owner=?1 AND rule_id=?2", params![OWNER, id], |row| row.get::<_, bool>(0))?);
        assert_eq!(conn.query_row("SELECT status FROM reservations WHERE principal=?1 AND reservation_id='dispatched'", [OWNER], |row| row.get::<_, String>(0))?, "dispatched");
        let rows: Vec<(String, String, String, String, String)> = conn.prepare(
            "SELECT principal,connection_id,action,reason_code,rule_id FROM audit_journal WHERE gate='ceremony' ORDER BY journal_id"
        )?.query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?, row.get(4)?)))?.collect::<rusqlite::Result<_>>()?;
        assert_eq!(rows, [
            ("rule_add", "applied"), ("rule_add", "unchanged"),
            ("rule_revoke", "applied"), ("rule_revoke", "unchanged"),
        ].map(|(action, reason)| (OWNER.into(), CONNECTION.into(), action.into(), reason.into(), id.clone())));
        Ok(())
    });
    assert_ne!(
        apply(&store, OWNER, &rule),
        id,
        "re-adding a revoked rule gets a fresh id"
    );
}

#[test]
fn ceremony_failure_rolls_back_insert_and_revoke_with_their_fences() {
    let (_scratch, store) = open();
    seed_reservations(&store);
    let rule = email_rule(
        RuleHolder::Module,
        ACTION,
        TargetScope::Exact,
        BOB,
        RuleEffect::Deny,
    );
    store.sql_for_test(|conn| {
        conn.execute_batch(
            "CREATE TRIGGER reject_rule_audit BEFORE INSERT ON audit_journal
         WHEN NEW.gate='ceremony' BEGIN SELECT RAISE(ABORT,'audit failure'); END;",
        )
    });
    assert!(store.add_target_rule(OWNER, CONNECTION, &rule).is_err());
    assert!(store.list_target_rules(OWNER, None).unwrap().is_empty());
    assert_eq!(
        generation_and_reservation(&store, OWNER),
        (0, "reserved".into())
    );
    store.sql_for_test(|conn| conn.execute_batch("DROP TRIGGER reject_rule_audit"));
    let id = apply(&store, OWNER, &rule);
    store.sql_for_test(|conn| conn.execute_batch(
        "UPDATE reservations SET status='reserved' WHERE principal='owner-a' AND reservation_id='reservation';
         CREATE TRIGGER reject_rule_audit BEFORE INSERT ON audit_journal
         WHEN NEW.gate='ceremony' BEGIN SELECT RAISE(ABORT,'audit failure'); END;"
    ));
    assert!(store.revoke_target_rule(OWNER, &id).is_err());
    assert_eq!(store.list_target_rules(OWNER, None).unwrap()[0].rule_id, id);
    assert_eq!(
        generation_and_reservation(&store, OWNER),
        (1, "reserved".into())
    );
}

fn winner(id: &str, effect: RuleEffect) -> Option<RuleMatch> {
    Some(RuleMatch {
        rule_id: id.into(),
        effect,
    })
}

#[test]
fn denies_win_before_comparing_scope_action_and_holder() {
    let (_scratch, store) = open();
    store.sql_for_test(|conn| conn.execute_batch(
        "INSERT INTO target_rules VALUES
          ('plxr_1','owner-a','agent','alf','same-connection','*','email','exact','bob@example.org','deny','app',1,NULL),
          ('plxr_2','owner-a','any_local',NULL,'same-connection','gmail.send','email','exact','bob@example.org','allow','app',1,NULL),
          ('plxr_3','owner-a','any_local',NULL,'same-connection','*','email','domain','example.org','deny','app',1,NULL),
          ('plxr_4','owner-a','agent','alf','same-connection','gmail.send',NULL,NULL,NULL,'allow','app',1,NULL),
          ('plxr_5','owner-a','agent','alf','same-connection','other.send','email','exact','bob@example.org','deny','app',1,NULL),
          ('plxr_6','owner-b','agent','alf','same-connection','gmail.send','email','exact','bob@example.org','deny','app',1,NULL),
          ('plxr_7','owner-a','agent','alf','same-connection','gmail.send','email','exact','bob@example.org','deny','app',1,5);"
    ));
    let match_bob = || {
        store
            .match_target_rules(OWNER, CONNECTION, ACTION, &agent("alf"), &[bob()])
            .unwrap()
    };
    assert_eq!(
        match_bob(),
        // A named-action allow must not override a prohibition for all actions.
        TargetRuleMatches::Targets(vec![winner("plxr_1", RuleEffect::Deny)])
    );
    store.sql_for_test(|conn| conn.execute_batch(
        "INSERT INTO target_rules VALUES
          ('plxr_8','owner-a','agent','alf','same-connection','gmail.send','email','exact','bob@example.org','deny','app',1,NULL);"
    ));
    assert_eq!(
        match_bob(),
        TargetRuleMatches::Targets(vec![winner("plxr_8", RuleEffect::Deny)])
    );
    store.sql_for_test(|conn| conn.execute_batch(
        "INSERT INTO target_rules VALUES
          ('plxr_0','owner-a','agent','alf','same-connection','gmail.send','email','exact','bob@example.org','allow','app',1,NULL);"
    ));
    assert_eq!(
        match_bob(),
        TargetRuleMatches::Targets(vec![winner("plxr_8", RuleEffect::Deny)])
    );
    let targets = [
        "other@example.org",
        "other@eng.example.org",
        "other@example.net",
    ]
    .map(|value| Target {
        kind: TargetKind::Email,
        value: value.into(),
    });
    assert_eq!(
        store
            .match_target_rules(OWNER, CONNECTION, ACTION, &agent("alf"), &targets)
            .unwrap(),
        TargetRuleMatches::Targets(vec![
            winner("plxr_3", RuleEffect::Deny),
            // A "Don't allow" for a domain also stops the domains below it.
            winner("plxr_3", RuleEffect::Deny),
            winner("plxr_4", RuleEffect::Allow)
        ])
    );
    assert_eq!(
        store
            .match_target_rules(OWNER, CONNECTION, ACTION, &agent("alf"), &[])
            .unwrap(),
        TargetRuleMatches::Action(winner("plxr_4", RuleEffect::Allow))
    );
    for deny in ["plxr_8", "plxr_1", "plxr_3"] {
        assert_eq!(
            store.revoke_target_rule(OWNER, deny).unwrap(),
            RevokeRuleOutcome::Applied
        );
    }
    assert_eq!(
        match_bob(),
        TargetRuleMatches::Targets(vec![winner("plxr_0", RuleEffect::Allow)])
    );
}

#[test]
fn deny_wins_on_overlap_but_only_complete_coverage_stops_an_allow() {
    let (_scratch, store) = open();
    let exact = email_rule(
        agent("alf"),
        ACTION,
        TargetScope::Exact,
        BOB,
        RuleEffect::Allow,
    );
    let domain = email_rule(
        agent("alf"),
        ACTION,
        TargetScope::Domain,
        "example.org",
        RuleEffect::Allow,
    );
    let whole = NewTargetRule {
        target: RuleTarget::Action,
        ..exact.clone()
    };
    let wildcard = NewTargetRule {
        action: "*".into(),
        ..exact.clone()
    };
    let any = NewTargetRule {
        holder: RuleHolder::AnyLocal,
        ..exact.clone()
    };
    for (narrow, wide) in [
        (&exact, &domain),
        (&domain, &whole),
        (&exact, &wildcard),
        (&exact, &any),
    ] {
        for (allow, deny, completely) in [(narrow, wide, true), (wide, narrow, false)] {
            let deny = NewTargetRule {
                effect: RuleEffect::Deny,
                ..deny.clone()
            };
            let allow_id = apply(&store, OWNER, allow);
            let deny_id = apply(&store, OWNER, &deny);
            let after_deny = store
                .match_target_rules(OWNER, CONNECTION, ACTION, &agent("alf"), &[bob()])
                .unwrap();
            assert_eq!(
                after_deny,
                TargetRuleMatches::Targets(vec![winner(&deny_id, RuleEffect::Deny)]),
                "{allow:?} against {deny:?}"
            );
            assert_eq!(
                store
                    .covering_target_deny(OWNER, CONNECTION, allow)
                    .unwrap()
                    .map(|row| row.rule_id),
                completely.then_some(deny_id.clone()),
                "{allow:?} against {deny:?}",
            );
            if wide.holder == RuleHolder::AnyLocal && !completely {
                assert_eq!(
                    store
                        .match_target_rules(OWNER, CONNECTION, ACTION, &agent("other"), &[bob()])
                        .unwrap(),
                    TargetRuleMatches::Targets(vec![winner(&allow_id, RuleEffect::Allow)])
                );
            }
            assert_eq!(
                store.revoke_target_rule(OWNER, &deny_id).unwrap(),
                RevokeRuleOutcome::Applied
            );
            assert_eq!(
                store
                    .match_target_rules(OWNER, CONNECTION, ACTION, &agent("alf"), &[bob()])
                    .unwrap(),
                TargetRuleMatches::Targets(vec![winner(&allow_id, RuleEffect::Allow)])
            );
            assert!(store
                .covering_target_deny(OWNER, CONNECTION, allow)
                .unwrap()
                .is_none());
            assert_eq!(
                store.revoke_target_rule(OWNER, &allow_id).unwrap(),
                RevokeRuleOutcome::Applied
            );
        }
    }
}

#[test]
fn equal_rank_and_effect_choose_smallest_id_without_revalidating_stored_domains() {
    let (_scratch, store) = open();
    // Both stored domains cover the first host, even though today's public
    // suffix list would not offer inner.example.org as a new domain rule.
    store.sql_for_test(|conn| conn.execute_batch(
        "INSERT INTO target_rules VALUES
          ('plxr_z','owner-a','agent','alf','same-connection','*','web.host','domain','example.org','allow','app',1,NULL),
          ('plxr_a','owner-a','agent','alf','same-connection','*','web.host','domain','inner.example.org','allow','app',1,NULL);"
    ));
    let targets = ["x.inner.example.org", "x.example.org", "xexample.org"].map(|value| Target {
        kind: TargetKind::WebHost,
        value: value.into(),
    });
    assert_eq!(
        store
            .match_target_rules(OWNER, CONNECTION, "navigate", &agent("alf"), &targets)
            .unwrap(),
        TargetRuleMatches::Targets(vec![
            winner("plxr_a", RuleEffect::Allow),
            winner("plxr_z", RuleEffect::Allow),
            None
        ])
    );
}

fn paired() -> RuleHolder {
    RuleHolder::Paired {
        caller: CallerIdentity {
            peer_fingerprint: "fp".into(),
            pairing_id: "pair".into(),
            peer_class: "computer".into(),
            claim_kind: "agent".into(),
            canonical_claim_identity: r#"{"agent_id":"alf"}"#.into(),
        },
        selector: "exact_claim".into(),
    }
}

#[test]
fn a_denial_for_any_fonso_covers_an_allow_for_calls_without_one() {
    let (_scratch, store) = open();
    let allow = NewTargetRule {
        holder: RuleHolder::Module,
        action: ACTION.into(),
        target: RuleTarget::Action,
        effect: RuleEffect::Allow,
        made_by: RuleOrigin::App,
    };
    let covering = || {
        store
            .covering_target_deny(OWNER, CONNECTION, &allow)
            .unwrap()
            .map(|row| row.rule_id)
    };
    assert_eq!(covering(), None);
    let deny = NewTargetRule {
        holder: RuleHolder::AnyLocal,
        effect: RuleEffect::Deny,
        ..allow.clone()
    };
    let id = apply(&store, OWNER, &deny);
    assert_eq!(covering(), Some(id));
}

#[test]
fn holders_match_only_their_own_calls_and_paired_identity_uses_all_six_fields() {
    let (_scratch, store) = open();
    store.sql_for_test(|conn| {
        conn.execute_batch(
            "INSERT INTO target_rules VALUES
              ('plxr_1','owner-a','agent','alf','same-connection','*','email','exact','bob@example.org','allow','app',1,NULL),
              ('plxr_2','owner-a','module',NULL,'same-connection','*','email','exact','bob@example.org','allow','app',1,NULL),
              ('plxr_3','owner-a','any_local',NULL,'same-connection','*','email','exact','bob@example.org','allow','app',1,NULL),
              ('plxr_4','owner-a','any_local',NULL,'same-connection','gmail.send',NULL,NULL,NULL,'deny','app',1,NULL);"
        )?;
        conn.execute(
            "INSERT INTO target_rules VALUES ('plxr_5','owner-a','paired',?1,'same-connection','*','email','exact','bob@example.org','allow','app',1,NULL)",
            [r#"["fp","pair","computer","exact_claim","agent","{\"agent_id\":\"alf\"}"]"#],
        )?;
        Ok(())
    });
    let find = |holder: &RuleHolder| {
        store
            .match_target_rules(OWNER, CONNECTION, ACTION, holder, &[bob()])
            .unwrap()
    };
    // The local action deny wins even over an exact allow, also for a call
    // that names no Fonso. It cannot apply to the paired caller.
    for (holder, id, effect) in [
        (agent("alf"), "plxr_4", RuleEffect::Deny),
        (RuleHolder::Module, "plxr_4", RuleEffect::Deny),
        (agent("bob"), "plxr_4", RuleEffect::Deny),
        (paired(), "plxr_5", RuleEffect::Allow),
    ] {
        assert_eq!(
            find(&holder),
            TargetRuleMatches::Targets(vec![winner(id, effect)])
        );
    }
    for field in 0..6 {
        let mut holder = paired();
        let RuleHolder::Paired { caller, selector } = &mut holder else {
            unreachable!()
        };
        let key = [
            &mut caller.peer_fingerprint,
            &mut caller.pairing_id,
            &mut caller.peer_class,
            selector,
            &mut caller.claim_kind,
            &mut caller.canonical_claim_identity,
        ];
        key.into_iter().nth(field).unwrap().push('x');
        assert_eq!(find(&holder), TargetRuleMatches::Targets(vec![None]));
    }
    assert_eq!(
        store
            .match_target_rules(OWNER, CONNECTION, ACTION, &paired(), &[])
            .unwrap(),
        TargetRuleMatches::Action(None)
    );
    let paired_action = NewTargetRule {
        holder: paired(),
        action: ACTION.into(),
        target: RuleTarget::Action,
        effect: RuleEffect::Deny,
        made_by: RuleOrigin::App,
    };
    assert_eq!(
        store
            .add_target_rule(OWNER, CONNECTION, &paired_action)
            .unwrap(),
        AddRuleOutcome::InvalidRule
    );
    let action = NewTargetRule {
        holder: RuleHolder::Module,
        ..paired_action
    };
    let id = apply(&store, OWNER, &action);
    assert_eq!(
        store.add_target_rule(OWNER, CONNECTION, &action).unwrap(),
        AddRuleOutcome::Unchanged(id)
    );
    let paired_rule = email_rule(paired(), ACTION, TargetScope::Exact, BOB, RuleEffect::Allow);
    let id = apply(&store, OWNER, &paired_rule);
    assert_eq!(
        store
            .list_target_rules(OWNER, None)
            .unwrap()
            .into_iter()
            .find(|row| row.rule_id == id)
            .unwrap()
            .rule,
        paired_rule
    );
}

#[test]
fn rule_read_errors_fail_closed_instead_of_returning_no_winner() {
    let (_scratch, store) = open();
    store.sql_for_test(|conn| conn.execute_batch("DROP TABLE target_rules"));
    assert!(matches!(
        store.match_target_rules(OWNER, CONNECTION, ACTION, &agent("alf"), &[bob()]),
        Err(Denial::StoreFailure)
    ));
    assert!(store.list_target_rules(OWNER, None).is_err());
}

#[test]
fn connection_delete_counts_and_removes_only_its_owners_rules() {
    let (_scratch, store) = open();
    let DeleteConnectionOutcome::WouldDelete { rows, .. } =
        store.delete_connection(OWNER, CONNECTION, false).unwrap()
    else {
        panic!("expected a preview")
    };
    assert!(!rows.iter().any(|(table, _)| *table == "target_rules"));
    store.sql_for_test(|conn| conn.execute_batch(
        "INSERT INTO target_rules VALUES
          ('plxr_live','owner-a','module',NULL,'same-connection','*',NULL,NULL,NULL,'allow','app',1,NULL),
          ('plxr_revoked','owner-a','module',NULL,'same-connection','*',NULL,NULL,NULL,'allow','app',1,2),
          ('plxr_other','owner-b','module',NULL,'same-connection','*',NULL,NULL,NULL,'allow','app',1,NULL);"
    ));
    let DeleteConnectionOutcome::WouldDelete { rows, .. } =
        store.delete_connection(OWNER, CONNECTION, false).unwrap()
    else {
        panic!("expected a preview")
    };
    assert!(rows.contains(&("target_rules", 2)));
    let DeleteConnectionOutcome::Deleted { rows, .. } =
        store.delete_connection(OWNER, CONNECTION, true).unwrap()
    else {
        panic!("expected a delete")
    };
    assert!(rows.contains(&("target_rules", 2)));
    store.sql_for_test(|conn| {
        assert!(!conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM target_rules WHERE owner=?1)",
            [OWNER],
            |row| row.get::<_, bool>(0)
        )?);
        assert!(conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM target_rules WHERE owner=?1 AND rule_id='plxr_other')",
            [OTHER],
            |row| row.get::<_, bool>(0)
        )?);
        Ok(())
    });
}
