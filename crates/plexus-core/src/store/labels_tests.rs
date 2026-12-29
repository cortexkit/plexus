use super::*;

const OWNER: &str = "direct";
const MODULE: &str = "reserved:basal";

fn test_store() -> PlexusStore {
    crate::test_scratch::open_store(&plexus_store_descriptor(crate::test_scratch::store_path()))
        .unwrap()
}

fn connection(store: &PlexusStore, owner: &str, id: &str) {
    store
        .insert_connection(owner, id, "sample", "active", &serde_json::json!({}))
        .unwrap();
    store.sql_for_test(|conn| {
        conn.execute("UPDATE connections SET ceiling_risk='read', ceiling_selectors='[\"named\",\"other\",\"write\"]'
                      WHERE principal=?1 AND connection_id=?2", (owner, id))?;
        for (name, risk) in [("named", "read"), ("other", "read"), ("outside", "read"), ("write", "write")] {
            conn.execute("INSERT INTO catalog_actions(principal,connection_id,name,schema_json,schema_hash,risk,severity,status,first_seen_at_ms,last_seen_at_ms)
                          VALUES (?1,?2,?3,'{}','hash',?4,'S1','active',0,0)", (owner, id, name, risk))?;
        }
        Ok(())
    });
}

fn change(id: &str, kind: &str, expiry: Option<i64>) -> LabelChange {
    LabelChange {
        label: "github".into(),
        label_connections: BTreeSet::from([id.into()]),
        widen: BTreeMap::new(),
        grant: Some(LabelGrantSpec {
            grantee_principal: MODULE.into(),
            authority_kind: kind.into(),
            actions: vec!["named".into(), "outside".into(), "write".into()],
            expires_at: expiry,
        }),
    }
}

fn apply(store: &PlexusStore, owner: &str, change: &LabelChange) -> Option<String> {
    let plan = store.plan_label_change(owner, change).unwrap().unwrap();
    store
        .apply_label_change(
            &plan,
            crate::storage::history_reports::PressBy::command(false),
        )
        .unwrap()
        .unwrap()
}

fn selected(
    store: &PlexusStore,
    owner: &str,
    id: &str,
    action: &str,
    kind: &str,
) -> Option<GrantRecord> {
    store
        .matching_grant(owner, id, MODULE, action, kind, now_ms(), None)
        .unwrap()
        .filter(|grant| grant.authorizes(action, now_ms()))
}

#[test]
fn named_actions_match_only_their_owners_current_labels_and_ceiling() {
    let store = test_store();
    connection(&store, OWNER, "lane");
    connection(&store, "other-owner", "lane");
    let grant = apply(&store, OWNER, &change("lane", "invoke", None)).unwrap();
    let label_only = LabelChange {
        grant: None,
        ..change("lane", "invoke", None)
    };
    apply(&store, "other-owner", &label_only);
    assert_eq!(
        selected(&store, OWNER, "lane", "named", "invoke")
            .unwrap()
            .grant_id,
        grant
    );
    for action in ["other", "outside", "write"] {
        assert!(
            selected(&store, OWNER, "lane", action, "invoke").is_none(),
            "{action}"
        );
    }
    assert!(selected(&store, "other-owner", "lane", "named", "invoke").is_none());
    assert!(store
        .remove_connection_label(OWNER, "lane", "github")
        .unwrap());
    assert!(selected(&store, OWNER, "lane", "named", "invoke").is_none());
}

#[test]
fn per_connection_grants_win_and_expired_label_grants_never_admit() {
    let store = test_store();
    connection(&store, OWNER, "lane");
    apply(&store, OWNER, &change("lane", "invoke", Some(1)));
    assert!(selected(&store, OWNER, "lane", "named", "invoke").is_none());
    apply(&store, OWNER, &change("lane", "invoke", None));
    store
        .insert_grant(&GrantInput {
            grant_id: "zz-per-connection".into(),
            principal: OWNER.into(),
            connection_id: "lane".into(),
            grantee_principal: MODULE.into(),
            risk_ceiling: "read".into(),
            action_selectors: vec!["named".into()],
            authority_kind: "invoke".into(),
            expires_at: None,
        })
        .unwrap();
    assert_eq!(
        selected(&store, OWNER, "lane", "named", "invoke")
            .unwrap()
            .grant_id,
        "zz-per-connection"
    );
}

#[test]
fn bot_labels_are_refused_and_corrupt_membership_never_matches() {
    let store = test_store();
    connection(&store, OWNER, "github-handle-bot");
    let attempted = change("github-handle-bot", "invoke", None);
    assert!(matches!(
        store.plan_label_change(OWNER, &attempted).unwrap(),
        Err(LabelRefusal::BotConnection)
    ));
    let orphan_grant = LabelChange {
        label_connections: BTreeSet::new(),
        ..attempted
    };
    apply(&store, OWNER, &orphan_grant);
    store.sql_for_test(|conn| {
        conn.execute(
            "INSERT INTO connection_labels(principal,connection_id,label,membership_id)
             VALUES ('direct','github-handle-bot','github','bad')",
            [],
        )
    });
    assert!(selected(&store, OWNER, "github-handle-bot", "named", "invoke").is_none());
}

#[test]
fn poll_and_event_consumption_share_current_label_bounds() {
    let store = test_store();
    connection(&store, OWNER, "lane");
    let poll = apply(&store, OWNER, &change("lane", "poll", None)).unwrap();
    apply(&store, OWNER, &change("lane", "events_consume", None));
    assert_eq!(
        selected(&store, OWNER, "lane", "named", "poll")
            .unwrap()
            .grant_id,
        poll
    );
    assert_eq!(
        store.poll_connections(MODULE, now_ms()).unwrap(),
        [(OWNER.into(), "lane".into(), vec!["named".into()])]
    );
    store.sql_for_test(|conn| conn.execute_batch("INSERT INTO trigger_subscriptions
        (subscription_id,principal,connection_id,action,cadence_s,cursor_kind,cursor_state,fixed_args,schema_hash,status,created_at_ms)
        VALUES ('named-sub','direct','lane','named',60,'ordered_timestamp','{}','{}','hash','active',0),
               ('other-sub','direct','lane','other',60,'ordered_timestamp','{}','{}','hash','active',0)"));
    let visible = store
        .list_subscriptions_including_granted(MODULE, None, None, now_ms())
        .unwrap();
    assert_eq!(visible.len(), 1);
    assert_eq!(visible[0].subscription_id, "named-sub");
    store
        .remove_connection_label(OWNER, "lane", "github")
        .unwrap();
    assert!(store
        .list_subscriptions_including_granted(MODULE, None, None, now_ms())
        .unwrap()
        .is_empty());
    assert!(store.poll_connections(MODULE, now_ms()).unwrap().is_empty());
}

#[test]
fn restored_store_replays_revokes_and_removals_without_erasing_readds() {
    let scratch = crate::test_scratch::Scratch::directory("label-journal-restore");
    let db = scratch.path().join("store.db");
    let backup = scratch.path().join("backup.db");
    let descriptor = plexus_store_descriptor(db.to_str().unwrap());
    let store = PlexusStore::open(&descriptor).unwrap();
    connection(&store, OWNER, "lane");
    connection(&store, OWNER, "another-lane");
    let id = apply(&store, OWNER, &change("lane", "invoke", None)).unwrap();
    let add_again = LabelChange {
        grant: None,
        ..change("another-lane", "invoke", None)
    };
    apply(&store, OWNER, &add_again);
    drop(store);
    std::fs::copy(&db, &backup).unwrap();
    let store = PlexusStore::open(&descriptor).unwrap();
    let audit = AuditRecord::ceremony(OWNER, None, None, "revoke_label_grant", "read", None);
    assert!(store.revoke_label_grant(OWNER, &id, &audit).unwrap());
    assert!(store
        .remove_connection_label(OWNER, "lane", "github")
        .unwrap());
    assert!(store
        .remove_connection_label(OWNER, "another-lane", "github")
        .unwrap());
    apply(&store, OWNER, &add_again);
    drop(store);
    let store = PlexusStore::open(&descriptor).unwrap();
    assert_eq!(
        store.connection_labels(OWNER, "another-lane").unwrap(),
        ["github".into()].into()
    );
    drop(store);
    std::fs::copy(backup, &db).unwrap();
    let restored = PlexusStore::open(&descriptor).unwrap();
    assert!(restored
        .list_label_grants(Some(OWNER), None)
        .unwrap()
        .is_empty());
    for id in ["lane", "another-lane"] {
        assert!(restored.connection_labels(OWNER, id).unwrap().is_empty());
    }
    assert_eq!(
        std::fs::read(scratch.path().join(crate::grant_journal::NAME)).unwrap(),
        b""
    );
}

#[test]
fn malformed_label_journal_refuses_startup() {
    let scratch = crate::test_scratch::Scratch::directory("label-journal-malformed");
    let db = scratch.path().join("store.db");
    std::fs::write(
        scratch.path().join(crate::label_journal::NAME),
        b"{\"op\":\"unknown\"}\n",
    )
    .unwrap();
    let result = PlexusStore::open(&plexus_store_descriptor(db.to_str().unwrap()));
    assert!(
        matches!(result, Err(StoreError::Backend(message)) if message.contains("label-narrowings.jsonl line 1"))
    );
    assert!(
        !db.exists(),
        "invalid evidence must be refused before opening SQLite"
    );
}

#[test]
fn catalog_labels_seed_once_and_new_grants_stale_the_ticket() {
    let store = test_store();
    let catalog = crate::manifest::catalog_fixture("github.jsonc");
    let mut catalog = catalog;
    catalog["labels"] = serde_json::json!(["github", "github"]);
    store
        .upsert_manifest(
            CATALOG_PRINCIPAL,
            &crate::ingest_value(catalog.clone()).unwrap(),
        )
        .unwrap();
    let ceiling = store
        .ceiling_within_manifest("github", "read", &["list_issues".into()])
        .unwrap()
        .unwrap();
    let ticket = store
        .issue_binding_ticket(
            OWNER,
            "new",
            "github",
            "credential_reference",
            b"apikey:github",
            &ceiling,
        )
        .unwrap()
        .unwrap();
    assert_eq!(
        store.connection_labels(OWNER, "new").unwrap(),
        ["github".into()].into()
    );
    catalog["labels"] = serde_json::json!(["fresh-label"]);
    store
        .upsert_manifest(CATALOG_PRINCIPAL, &crate::ingest_value(catalog).unwrap())
        .unwrap();
    assert_eq!(
        store.connection_labels(OWNER, "new").unwrap(),
        ["github".into()].into()
    );
    let grant = LabelChange {
        label_connections: BTreeSet::new(),
        ..change("new", "invoke", None)
    };
    apply(&store, OWNER, &grant);
    assert!(store
        .connect_with_ticket(OWNER, &ticket.ticket_id)
        .unwrap()
        .is_none());
    let preview = store.binding_labels(OWNER, "new", "github").unwrap();
    assert_eq!(preview.grants.len(), 1);
    let renewed = store
        .issue_binding_ticket_with_labels(
            OWNER,
            "new",
            "github",
            "credential_reference",
            b"apikey:github",
            &ceiling,
            &|_| AuditRecord::ceremony(OWNER, None, Some("new"), "issue_ticket", "read", None),
            None,
            Some(&preview),
        )
        .unwrap()
        .unwrap();
    assert!(store
        .connect_with_ticket(OWNER, &renewed.ticket_id)
        .unwrap()
        .is_some());
}

#[test]
fn the_history_hears_what_a_command_gave_and_that_it_lasts_longer() {
    use crate::storage::history_reports::ReportKind;
    let store = test_store();
    connection(&store, OWNER, "lane");
    let reported = || {
        let kind = ReportKind::Given;
        let pending = store.first_history_report(kind, now_ms()).unwrap()?;
        store.finish_history_report(kind, &pending.id).unwrap();
        let report: serde_json::Value = serde_json::from_str(&pending.body).unwrap();
        assert_eq!(report["pressed"], "command_line");
        Some(report["rows"].as_array().unwrap().clone())
    };
    let label_only = LabelChange {
        grant: None,
        ..change("lane", "invoke", None)
    };
    apply(&store, OWNER, &label_only);
    assert_eq!(reported(), None);
    apply(&store, OWNER, &change("lane", "invoke", None)).unwrap();
    let rows = reported().unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0]["scope"], "label_invoke");

    store
        .insert_connection(OWNER, "exa", "exa_rest", "active", &serde_json::json!({}))
        .unwrap();
    store.sql_for_test(|conn| {
        conn.execute(
            "UPDATE connections SET ceiling_risk='read', ceiling_selectors='[\"*\"]'
             WHERE connection_id='exa'",
            [],
        )
    });
    let grant = |expires_at| {
        store
            .mint_grant_bounded_audited(
                &GrantMintRequest {
                    principal: OWNER,
                    connection_id: "exa",
                    grantee_principal: "reserved:broca",
                    authority_kind: "invoke",
                    requested_risk: "read",
                    requested_selectors: &["*".into()],
                    expires_at,
                },
                &|_| AuditRecord::ceremony(OWNER, None, Some("exa"), "grant", "read", None),
                crate::storage::history_reports::PressBy::command(false),
            )
            .unwrap()
            .unwrap();
        reported()
    };
    let soon = now_ms() + 60_000;
    let first = grant(Some(soon)).unwrap();
    assert_eq!(first.len(), 1);
    assert_eq!(first[0]["expires_at_ms"], soon);
    assert_eq!(grant(Some(soon - 1)), None, "it lasted longer already");
    let longer = grant(None).unwrap();
    assert_eq!(longer[0]["id"], first[0]["id"]);
    assert!(longer[0].get("expires_at_ms").is_none());
    assert_eq!(grant(None), None);
}
