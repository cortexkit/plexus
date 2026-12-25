//! The person deleted the GitHub App of a Fonso's bot and made a new one.

use super::*;

const NEW_APP: i64 = 4711;

fn attested_row(slug: &str, app_id: i64) -> Value {
    let reply = vault_case("github_app_attestation");
    let mut row = reply["result"]["credentials"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["id"] == RECORD)
        .unwrap()
        .clone();
    row["id"] = json!(format!("github_app:{slug}"));
    row["github_app"]["slug"] = json!(slug);
    row["github_app"]["app_id"] = json!(app_id.to_string());
    row
}

fn list(rows: impl IntoIterator<Item = Value>) -> Value {
    let mut reply = vault_case("github_app_attestation");
    reply["result"]["credentials"] = rows.into_iter().collect();
    reply
}

fn notes(f: &Fixture) -> Value {
    f.state.health.bot_permissions.lock().unwrap().status()["notes"].clone()
}

fn bot(f: &Fixture) -> (String, i64) {
    let store = f.state.store();
    let handles = store.github_handles_for_agent(AGENT).unwrap();
    assert_eq!(handles.len(), 1);
    let handle = store
        .github_handle_and_bindings(&handles[0].app_handle_id)
        .unwrap()
        .unwrap()
        .0;
    (handle.app_handle_id, handle.app_id)
}

/// Everything an import or a replacement writes.
fn stored(f: &Fixture) -> impl PartialEq + std::fmt::Debug {
    let store = f.state.store();
    let handles = store.github_handles_for_agent(AGENT).unwrap();
    let handle = store
        .github_handle_and_bindings(&handles[0].app_handle_id)
        .unwrap();
    (
        format!("{handle:?}"),
        store.list_all_grants(OWNER).unwrap(),
        store.list_audit(OWNER).unwrap().len(),
        store.github_repo_binding_generation().unwrap(),
    )
}

#[tokio::test]
async fn a_new_app_takes_over_when_the_old_one_is_gone_from_the_same_list() {
    for slug in ["successor", SLUG] {
        let mut f = Fixture::new(AgentLookup::Known, true);
        f.attest();
        let wake = f.state.runtime.manifest_binding_wake.clone();
        let woken = || tokio::time::timeout(Duration::ZERO, wake.notified());
        assert!(woken().await.is_ok(), "a normal import wakes the cards");
        assert!(woken().await.is_err());

        let new_list = list([attested_row(slug, NEW_APP)]);
        f.reconcile(&new_list);
        assert_eq!(bot(&f), (slug.to_owned(), NEW_APP));
        assert_eq!(f.imports()["imported"], json!([slug]));
        assert_eq!(f.imports()["conflicts"], json!([]));
        assert_eq!(notes(&f), json!([]));
        assert!(woken().await.is_ok(), "the new bot's cards are asked for");
        let transports = &f.state.runtime.rest_transport;
        assert!(transports.has_connection(&control::handle_connection_id(slug)));
        assert_eq!(transports.has_connection(CONNECTION), slug == SLUG);

        // The same list again, also after a restart.
        let before = stored(&f);
        f.reconcile(&new_list);
        f.watcher = Reconciler::default();
        f.reconcile(&new_list);
        assert_eq!(stored(&f), before);

        // The old App is back beside the new one: a second App for a Fonso
        // that has a bot. With the same slug there is only one record.
        if slug != SLUG {
            f.reconcile(&list([
                attested_row(slug, NEW_APP),
                attested_row(SLUG, APP_ID),
            ]));
            assert_eq!(stored(&f), before);
            assert_eq!(f.imports()["conflicts"][0]["slug"], SLUG);
            assert_eq!(
                notes(&f),
                json!([format!(
                    "the GitHub bot \"{SLUG}\" can't be used: its Fonso ({AGENT}) already has \
                     the bot \"successor\", and a Fonso can have one. Delete the one that isn't \
                     wanted in \"Sign-ins & keys\""
                )])
            );
        }
    }
}

#[test]
fn a_list_that_doesnt_prove_the_change_changes_nothing() {
    let old = || attested_row(SLUG, APP_ID);
    let new = || attested_row("successor", NEW_APP);
    let with = |mut row: Value, path: &str, value: Value| {
        *row.pointer_mut(path).unwrap() = value;
        row
    };
    let sealed = json!({"id": Value::Null, "credential_id": RECORD, "state": "corrupt"});
    let sealed_by_id = json!({"id": RECORD, "state": "corrupt"});
    let twice = format!(
        "its Fonso ({AGENT}) already has the bot \"{SLUG}\", and a Fonso can have one. Delete the \
         one that isn't wanted in \"Sign-ins & keys\""
    );
    let several = format!(
        "its Fonso ({AGENT}) has several new GitHub Apps, and a Fonso can have one bot. Delete \
         the ones that aren't wanted in \"Sign-ins & keys\""
    );
    let busy = "the vault doesn't list its GitHub App as active".to_owned();
    for (case, reply, note) in [
        ("an empty list", list([]), None),
        ("no list", json!({"result": {}}), None),
        ("the old App is there", list([old(), new()]), Some(&twice)),
        (
            "the old App is on its way to another computer",
            list([with(old(), "/state", json!("moving")), new()]),
            Some(&twice),
        ),
        (
            "the old record is damaged",
            list([sealed, new()]),
            Some(&twice),
        ),
        (
            "the old record is damaged and keeps its id",
            list([sealed_by_id, new()]),
            Some(&twice),
        ),
        (
            "two new Apps",
            list([new(), attested_row("third", 4712)]),
            Some(&several),
        ),
        (
            "two new Apps, one with the old slug",
            list([attested_row(SLUG, 4712), new()]),
            Some(&several),
        ),
        (
            "an App that the vault didn't make",
            list([with(new(), "/github_app/created_by", json!("import"))]),
            None,
        ),
        (
            "a new App that isn't active",
            list([with(new(), "/state", json!("moving"))]),
            Some(&busy),
        ),
    ] {
        let mut f = Fixture::new(AgentLookup::Known, true);
        f.attest();
        let before = stored(&f);
        f.reconcile(&reply);
        f.reconcile(&reply);
        assert_eq!(stored(&f), before, "{case}");
        assert!(
            f.state.runtime.rest_transport.has_connection(CONNECTION),
            "{case}"
        );
        let notes = notes(&f);
        match note {
            None => assert_eq!(notes, json!([]), "{case}"),
            Some(note) => assert!(
                notes[0].as_str().unwrap().ends_with(note.as_str()),
                "{case}: {notes}"
            ),
        }
    }
}

#[test]
fn a_bot_is_replaced_only_where_its_fonso_lives() {
    let new_list = list([attested_row("successor", NEW_APP)]);
    for elsewhere in [
        BotResidence::Remote(None),
        BotResidence::Archived(None),
        BotResidence::NotHere,
        BotResidence::Moving,
        BotResidence::Unavailable,
    ] {
        let mut f = Fixture::new(AgentLookup::Known, true);
        f.attest();
        let before = stored(&f);
        f.registry.set_bot_residence(AGENT, elsewhere.clone());
        f.reconcile(&new_list);
        assert_eq!(stored(&f), before, "{elsewhere:?}");
        assert_eq!(notes(&f), json!([]), "{elsewhere:?}");

        f.registry.set_bot_residence(AGENT, BotResidence::Local);
        f.reconcile(&new_list);
        assert_eq!(bot(&f), ("successor".to_owned(), NEW_APP));
    }
    for lookup in [
        AgentLookup::Retired,
        AgentLookup::Unknown,
        AgentLookup::Unavailable,
    ] {
        let mut f = Fixture::new(AgentLookup::Known, true);
        f.attest();
        let before = stored(&f);
        f.registry.set_response(AGENT, lookup);
        f.reconcile(&new_list);
        assert_eq!(stored(&f), before, "{lookup:?}");
    }
}

/// The old bot can't get a key any more, so waiting for the installation would
/// help nobody.
#[test]
fn a_new_app_that_isnt_installed_yet_replaces_the_bot_as_not_proven() {
    let mut f = Fixture::new(AgentLookup::Known, true);
    f.attest();
    f.reader.0.store(false, Ordering::SeqCst);
    let new_list = list([attested_row(SLUG, NEW_APP)]);
    f.watcher.reconcile(&f.state, &new_list, 17, true).unwrap();
    assert_eq!(bot(&f), (SLUG.to_owned(), NEW_APP));
    assert_eq!(f.handle().unwrap().0.status, "disabled");
    assert_eq!(f.imports()["pending"][0]["slug"], SLUG);

    f.reader.0.store(true, Ordering::SeqCst);
    f.watcher
        .reconcile(&f.state, &new_list, 17 + 15 * 60 * 1000, true)
        .unwrap();
    assert_eq!(f.handle().unwrap().0.status, "enabled");
}
