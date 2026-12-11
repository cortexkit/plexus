use super::*;

const CALLERS: [&str; 5] = [
    "reserved:basal",
    "reserved:broca",
    "reserved:prefrontal",
    "reserved:striatum",
    "reserved:thalamus",
];

fn test_store() -> PlexusStore {
    PlexusStore::open(&plexus_store_descriptor(crate::test_scratch::store_path())).unwrap()
}

fn reviewed_connection(store: &PlexusStore, owner: &str, app: &str, id: &str, action: &str) {
    let raw = serde_json::json!({"actions_baseline":[{"name":action,"risk":"read"}]}).to_string();
    store
        .insert_connection(owner, id, app, "active", &serde_json::json!({}))
        .unwrap();
    store.sql_for_test(|conn| {
        conn.execute("INSERT OR IGNORE INTO app_manifests(principal,key,manifest_json,schema_version,content_hash,ingested_at_ms,status)
                      VALUES (?1,?2,?3,1,'fixture',1,'active')", (CATALOG_PRINCIPAL, app, &raw))?;
        conn.execute("UPDATE connections SET ceiling_risk='read',ceiling_selectors='[\"*\"]' WHERE principal=?1 AND connection_id=?2", (owner, id))?;
        for name in [action, "other"] {
            conn.execute("INSERT INTO catalog_actions(principal,connection_id,name,schema_json,schema_hash,risk,severity,status,first_seen_at_ms,last_seen_at_ms)
                          VALUES (?1,?2,?3,'{}','hash','read','S1','active',1,1)", (owner, id, name))?;
        }
        Ok(())
    });
}

fn authorized(
    store: &PlexusStore,
    owner: &str,
    id: &str,
    caller: &str,
    action: &str,
    kind: &str,
) -> bool {
    let now = now_ms();
    store
        .matching_grant(owner, id, caller, action, kind, now, Some("read"))
        .unwrap()
        .is_some_and(|grant| grant.authorizes(action, now))
}

#[test]
fn fresh_defaults_apply_only_to_the_five_stamped_modules_and_reviewed_search_actions() {
    let store = test_store();
    reviewed_connection(&store, OWNER, "exa_rest", "web", "search");
    reviewed_connection(&store, OWNER, "grep_app", "code", "searchGitHub");
    reviewed_connection(&store, OWNER, "gmail", "mail", "search");
    reviewed_connection(&store, "reserved:prefrontal", "exa_rest", "owned", "search");
    reviewed_connection(&store, OWNER, "zai", "zai", "web_search_prime");
    // Giving the label to a different app must not make its identically named
    // action a target of the built-in grants.
    store.sql_for_test(|conn| labels::add_label_on_conn(conn, OWNER, "mail", LABEL));
    store.ensure_default_search_grants().unwrap();
    let grants = store.list_label_grants(Some(OWNER), None).unwrap();
    assert_eq!(
        grants
            .iter()
            .map(|g| g.grantee_principal.as_str())
            .collect::<BTreeSet<_>>(),
        BTreeSet::from(CALLERS)
    );
    assert!(grants.iter().all(|grant| grant.connection_count == 2));
    assert!(store
        .list_label_grants_for_connection(OWNER, "mail")
        .unwrap()
        .is_empty());
    assert!(store.connection_labels(OWNER, "zai").unwrap().is_empty());
    assert!(store
        .connection_labels("reserved:prefrontal", "owned")
        .unwrap()
        .is_empty());
    for caller in CALLERS {
        assert!(authorized(&store, OWNER, "web", caller, "search", "invoke"));
        assert!(authorized(
            &store,
            OWNER,
            "code",
            caller,
            "searchGitHub",
            "invoke"
        ));
        assert!(!authorized(&store, OWNER, "web", caller, "search", "poll"));
        assert!(!authorized(&store, OWNER, "web", caller, "other", "invoke"));
        assert!(!authorized(
            &store, OWNER, "mail", caller, "search", "invoke"
        ));
        assert!(!authorized(
            &store,
            "reserved:prefrontal",
            "owned",
            caller,
            "search",
            "invoke"
        ));
    }
    for outsider in [
        "direct",
        "reserved:aft",
        "thalamus",
        "reserved:thalamus-spoof",
    ] {
        assert!(!authorized(
            &store, OWNER, "web", outsider, "search", "invoke"
        ));
    }
}

#[test]
fn permissions_revoke_survives_restart_and_restore_even_before_first_seed() {
    use crate::permissions::{self, ListedRow, RevokeOutcome};

    let scratch = crate::test_scratch::Scratch::directory("search-default-restore");
    let path = scratch.join("store.db");
    let before_seed = scratch.join("before-seed.db");
    let after_seed = scratch.join("after-seed.db");
    let descriptor = plexus_store_descriptor(path.to_str().unwrap());
    let store = PlexusStore::open(&descriptor).unwrap();
    reviewed_connection(&store, OWNER, "exa_rest", "web", "search");
    let backup = |store: &PlexusStore, path: &std::path::Path| {
        store
            .inner
            .with_conn(|conn| conn.execute("VACUUM INTO ?1", [path.to_str().unwrap()]))
            .unwrap();
    };
    backup(&store, &before_seed);
    store.ensure_default_search_grants().unwrap();
    backup(&store, &after_seed);
    let holder = "reserved:thalamus";
    let row = permissions::list(&store, None, now_ms())
        .unwrap()
        .into_iter()
        .find(|row| matches!(row, ListedRow::Label(_, grant) if grant.grantee_principal == holder))
        .unwrap();
    assert!(authorized(&store, OWNER, "web", holder, "search", "invoke"));
    assert_eq!(
        permissions::revoke(&store, "reserved:cingulate", row.id(), now_ms()).unwrap(),
        RevokeOutcome::LabelRevoked
    );
    drop(store);

    let journal = scratch.join(crate::label_journal::NAME);
    let stashed = scratch.join("stashed.jsonl");
    std::fs::rename(&journal, &stashed).unwrap();
    let restart = PlexusStore::open(&descriptor).unwrap();
    restart.ensure_default_search_grants().unwrap();
    assert!(
        !authorized(&restart, OWNER, "web", holder, "search", "invoke"),
        "database tombstone alone"
    );
    drop(restart);
    std::fs::rename(stashed, journal).unwrap();

    for prior in [after_seed, before_seed] {
        std::fs::copy(prior, &path).unwrap();
        let restored = PlexusStore::open(&descriptor).unwrap();
        restored.ensure_default_search_grants().unwrap();
        assert!(!authorized(
            &restored, OWNER, "web", holder, "search", "invoke"
        ));
        assert!(authorized(
            &restored,
            OWNER,
            "web",
            "reserved:broca",
            "search",
            "invoke"
        ));
    }
}

#[test]
fn cutover_adopts_thalamus_and_revokes_only_redundant_grants_once() {
    let store = test_store();
    reviewed_connection(&store, OWNER, "exa_rest", "web", "search");
    reviewed_connection(&store, OWNER, "exa_rest", "filtered", "search");
    reviewed_connection(&store, OWNER, "grep_app", "code", "searchGitHub");
    store.sql_for_test(|conn| conn.execute_batch(
        "UPDATE connections SET resource_filters='{\"host\":[\"example.com\"]}' WHERE connection_id='filtered';
         INSERT INTO label_grants(grant_id,principal,grantee_principal,label,authority_kind,action_selectors,created_at_ms)
         VALUES ('lg_e205e510e4e54e63edbe0ae6','direct','reserved:thalamus','web-search','invoke','[\"searchGitHub\",\"search\"]',42);"
    ));
    let add = |id: &str, connection: &str, caller: &str, kind: &str, actions: &[&str], expires| {
        store
            .insert_grant(&GrantInput {
                grant_id: id.into(),
                principal: OWNER.into(),
                connection_id: connection.into(),
                grantee_principal: caller.into(),
                authority_kind: kind.into(),
                risk_ceiling: "read".into(),
                action_selectors: actions.iter().map(|action| (*action).into()).collect(),
                expires_at: expires,
            })
            .unwrap();
    };
    let holder = "reserved:thalamus";
    add("web-only", "web", holder, "invoke", &["search"], None);
    add(
        "code-only",
        "code",
        holder,
        "invoke",
        &["searchGitHub"],
        None,
    );
    add(
        "expires",
        "web",
        holder,
        "invoke",
        &["search"],
        Some(i64::MAX),
    );
    add("limited", "filtered", holder, "invoke", &["search"], None);
    add("more", "web", holder, "invoke", &["search", "other"], None);
    add("poll", "web", holder, "poll", &["search"], None);
    add(
        "other-holder",
        "web",
        "reserved:aft",
        "invoke",
        &["search"],
        None,
    );

    store.ensure_default_search_grants().unwrap();
    let thalamus: Vec<_> = store
        .list_label_grants(Some(OWNER), None)
        .unwrap()
        .into_iter()
        .filter(|grant| grant.grantee_principal == holder)
        .collect();
    assert_eq!(thalamus.len(), 1);
    assert_eq!(thalamus[0].grant_id, "lg_e205e510e4e54e63edbe0ae6");
    assert_eq!(thalamus[0].created_at_ms, 42);
    let check = |id: &str, revoker: Option<&str>| {
        let row = store
            .list_all_grants(OWNER)
            .unwrap()
            .into_iter()
            .find(|row| row.grant_id == id)
            .unwrap();
        assert_eq!(row.revoked_by.as_deref(), revoker, "{row:?}");
    };
    check("web-only", Some("system"));
    check("code-only", Some("system"));
    for kept in ["expires", "limited", "more", "poll", "other-holder"] {
        check(kept, None);
    }
    add(
        "new-explicit-grant",
        "web",
        holder,
        "invoke",
        &["search"],
        None,
    );
    store.ensure_default_search_grants().unwrap();
    check("new-explicit-grant", None);
}
