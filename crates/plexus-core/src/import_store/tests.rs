use super::*;

const BODY: &str = r#"{"number":1.0,"\ue000":1,"😀":2}"#;
const LEGACY_HASH: &str = "sha256:0c7b15c538e300d7538923c11a6c3bf905197b3d66498688e84a75d4810ff80b";
const CREDENTIAL: &[u8] = b"plexus:vault-reference:v1\0apikey:fixture";

#[test]
fn the_generation_of_the_vaults_last_view_survives_store_import() {
    let f = Fixture::new();
    let source = open_sqlite(&descriptor(&f.from).unwrap()).unwrap();
    source.migrate("plexus", MIGRATIONS).unwrap();
    drop(source);
    f.mutate_source("INSERT INTO github_bot_grants_observation VALUES (1,'grants',32)");
    let report = f.import();
    let carried = report
        .iter()
        .find(|row| row.table == "github_bot_grants_observation")
        .unwrap();
    assert_eq!((carried.read, carried.carried, carried.scrubbed), (1, 1, 0));
    let dest = f.destination();
    let (mode, generation): (String, i64) = dest
        .query_row(
            "SELECT mode,generation FROM github_bot_grants_observation WHERE singleton=1",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    assert_eq!((mode.as_str(), generation), ("grants", 32));
}

#[test]
fn manifest_card_approval_survives_import_and_defaults_false_on_old_stores() {
    let before_approval = MIGRATIONS.iter().position(|m| m.version == 77).unwrap();
    for approved in [false, true] {
        let f = Fixture::new();
        let source = open_sqlite(&descriptor(&f.from).unwrap()).unwrap();
        source
            .migrate("plexus", &MIGRATIONS[..before_approval])
            .unwrap();
        source.with_conn(|conn| conn.execute_batch(
            "INSERT INTO github_app_handle(app_handle_id,agent_id,app_id,credential_reference,status,connection_principal,connection_id)
                 VALUES ('app','agent',7,'github_app:app','enabled','direct','c');
             INSERT INTO github_manifest_binding(app_handle_id,repository,agent_id,statement_b64url,state,card_id,present)
                 VALUES ('app','org/repo','agent','statement','awaiting_active','el_7',1);"
        )).unwrap();
        if approved {
            assert_eq!(
                source
                    .migrate("plexus", &MIGRATIONS[..=before_approval])
                    .unwrap()
                    .applied,
                1
            );
            source
                .with_conn(|conn| {
                    conn.execute_batch("UPDATE github_manifest_binding SET card_approved=1")
                })
                .unwrap();
        }
        drop(source);
        f.import();
        let dest = f.destination();
        let (card, approval): (String, bool) = dest.query_row(
            "SELECT card_id,card_approved FROM github_manifest_binding WHERE repository='org/repo'",
            [], |r| Ok((r.get(0)?, r.get(1)?)),
        ).unwrap();
        assert_eq!((card.as_str(), approval), ("el_7", approved));
    }
}

#[test]
fn shared_proposals_and_refusal_codes_survive_import() {
    let before_codes = MIGRATIONS.iter().position(|m| m.version == 101).unwrap();
    for has_codes in [false, true] {
        let f = Fixture::new();
        let source = open_sqlite(&descriptor(&f.from).unwrap()).unwrap();
        let steps = before_codes + usize::from(has_codes);
        source.migrate("plexus", &MIGRATIONS[..steps]).unwrap();
        source.with_conn(|conn| conn.execute_batch(
            "INSERT INTO github_app_handle(app_handle_id,agent_id,app_id,credential_reference,status,connection_principal,connection_id)
                 VALUES ('app','agent',7,'github_app:app','enabled','direct','c');
             INSERT INTO github_manifest_binding(app_handle_id,repository,agent_id,proposal_id,state,card_id,present)
                 VALUES ('app','org/a','agent','proposal','pending','card',1),
                        ('app','org/c','agent',NULL,'observed',NULL,1);"
        )).unwrap();
        if has_codes {
            source.with_conn(|conn| conn.execute_batch(
                "INSERT INTO github_manifest_binding(app_handle_id,repository,agent_id,proposal_id,state,card_id,present)
                     VALUES ('app','org/b','agent','proposal','pending','card',1);
                 UPDATE github_manifest_binding SET refusal_code='archived' WHERE repository='org/c';"
            )).unwrap();
        }
        drop(source);
        f.import();
        let dest = f.destination();
        let read = |sql: &str| -> Option<String> { dest.query_row(sql, [], |r| r.get(0)).unwrap() };
        assert_eq!(
            read("SELECT group_concat(repository) FROM github_manifest_binding WHERE proposal_id='proposal' AND card_id='card'"),
            Some(if has_codes { "org/a,org/b" } else { "org/a" }.into())
        );
        assert_eq!(
            read("SELECT refusal_code FROM github_manifest_binding WHERE repository='org/c'"),
            has_codes.then(|| "archived".into())
        );
    }
}

#[test]
fn target_rules_survive_store_cutover_but_local_card_withdrawals_do_not() {
    let f = Fixture::new();
    let source = open_sqlite(&descriptor(&f.from).unwrap()).unwrap();
    source.migrate("plexus", MIGRATIONS).unwrap();
    drop(source);
    f.mutate_source(
        "INSERT INTO target_rules VALUES
          ('plxr_fixture','direct','module',NULL,'c','*',NULL,NULL,NULL,'allow','app',1,2);
         INSERT INTO upgrade_card_withdrawals (request_id) VALUES ('unknown');",
    );
    let report = f.import();
    let carried = report
        .iter()
        .find(|row| row.table == "target_rules")
        .unwrap();
    assert_eq!((carried.read, carried.carried, carried.scrubbed), (1, 1, 0));
    assert!(!report
        .iter()
        .any(|row| row.table == "upgrade_card_withdrawals"));
    let dest = f.destination();
    assert_eq!(scalar::<i64>(&dest, "SELECT revoked_at_ms FROM target_rules WHERE owner='direct' AND rule_id='plxr_fixture'"), 2);
    assert_eq!(
        scalar::<i64>(&dest, "SELECT count(*) FROM upgrade_card_withdrawals"),
        0
    );
}

#[test]
fn email_rules_keep_the_reviewed_account_and_actions_on_import() {
    let f = Fixture::new();
    let source = open_sqlite(&descriptor(&f.from).unwrap()).unwrap();
    source.migrate("plexus", MIGRATIONS).unwrap();
    drop(source);
    f.mutate_source(
        r#"INSERT INTO email_rules VALUES ('plxe_fixture','direct','c','agent-mail','oauth:google-workspace:work',
          'google-account','ana@work.example','["send_message"]','domain','work.example','allow',1,NULL);"#,
    );
    let report = f.import();
    let carried = report
        .iter()
        .find(|row| row.table == "email_rules")
        .unwrap();
    assert_eq!((carried.read, carried.carried, carried.scrubbed), (1, 1, 0));
    let dest = f.destination();
    assert_eq!(
        scalar::<i64>(
            &dest,
            r#"SELECT count(*) FROM email_rules
        WHERE rule_id='plxe_fixture' AND owner='direct' AND connection_id='c' AND agent_id='agent-mail'
          AND credential_id='oauth:google-workspace:work' AND account_id='google-account' AND address='ana@work.example'
          AND actions_json='["send_message"]' AND recipient_kind='domain' AND recipient_value='work.example'
          AND effect='allow' AND revoked_at_ms IS NULL"#
        ),
        1
    );
}

#[test]
fn route_fact_reports_survive_store_cutover() {
    let f = Fixture::new();
    let source = open_sqlite(&descriptor(&f.from).unwrap()).unwrap();
    source.migrate("plexus", MIGRATIONS).unwrap();
    let body = r#"{"op":"route.report","params":{"decision_id":"d","outcome":"completed"}}"#;
    source.with_conn(|conn| {
        conn.execute("INSERT INTO route_fact_outbox(msg_id,body,created_at_ms) VALUES('d:outcome',?1,123)", [body])?;
        Ok(())
    }).unwrap();
    drop(source);
    let report = f.import();
    let carried = report
        .iter()
        .find(|row| row.table == "route_fact_outbox")
        .unwrap();
    assert_eq!((carried.read, carried.carried, carried.scrubbed), (1, 1, 0));
    assert_eq!(
        scalar::<String>(
            &f.destination(),
            "SELECT body FROM route_fact_outbox WHERE msg_id='d:outcome'"
        ),
        body
    );
}

#[test]
fn waiting_searches_do_not_survive_store_copy() {
    let f = Fixture::new();
    let source = open_sqlite(&descriptor(&f.from).unwrap()).unwrap();
    source.migrate("plexus", MIGRATIONS).unwrap();
    drop(source);
    f.mutate_source(
        "INSERT INTO web_search_card_wait VALUES
          ('resume-source','caller','{}','tracker','request-source',1,86400001,2001,'ready');",
    );
    let report = f.import();
    assert!(!report.iter().any(|row| row.table == "web_search_card_wait"));
    assert_eq!(
        scalar::<i64>(
            &f.destination(),
            "SELECT count(*) FROM web_search_card_wait"
        ),
        0
    );
}

#[test]
fn role_generation_survives_store_cutover() {
    let f = Fixture::new();
    let source = open_sqlite(&descriptor(&f.from).unwrap()).unwrap();
    source.migrate("plexus", MIGRATIONS).unwrap();
    source
        .with_conn(|conn| {
            // Create the source row even against a binary that predates the journal.
            conn.execute_batch(
                "CREATE TABLE IF NOT EXISTS connector_home_generation (
                    role TEXT PRIMARY KEY, highest_gen TEXT NOT NULL
                );
                INSERT INTO connector_home_generation VALUES ('connector_home', '18446744073709551615');",
            )
        })
        .unwrap();
    drop(source);

    let report = f.import();
    let journal = report
        .iter()
        .find(|row| row.table == "connector_home_generation")
        .expect("the generation journal must be included in the import");
    assert_eq!((journal.read, journal.carried, journal.scrubbed), (1, 1, 0));
    assert_eq!(
        scalar::<String>(
            &f.destination(),
            "SELECT highest_gen FROM connector_home_generation WHERE role = 'connector_home'"
        ),
        u64::MAX.to_string()
    );
}

#[test]
fn role_generation_refuses_regression_after_reopen() {
    let f = Fixture::new();
    let descriptor = descriptor(&f.from).unwrap();
    let store = crate::storage::PlexusStore::open(&descriptor).unwrap();
    assert!(store
        .observe_role_generation("watch.github", u64::MAX - 1)
        .unwrap());
    drop(store);
    let store = crate::storage::PlexusStore::open(&descriptor).unwrap();
    assert!(!store.observe_role_generation("watch.github", 0).unwrap());
    assert!(store
        .observe_role_generation("watch.github", u64::MAX - 1)
        .unwrap());
    assert!(store
        .observe_role_generation("watch.github", u64::MAX)
        .unwrap());
    assert!(!store
        .observe_role_generation("watch.github", u64::MAX - 1)
        .unwrap());
}

struct Fixture {
    // Under the shared test scratch root, so a killed run's leftovers are swept
    // by age like every other test's and never land in the source tree.
    directory: crate::test_scratch::Scratch,
    from: PathBuf,
    to: PathBuf,
}

#[test]
fn fleet_watch_sync_state_survives_cutover_without_new_edits_or_relay_legs() {
    let f = Fixture::new();
    let source = open_sqlite(&descriptor(&f.from).unwrap()).unwrap();
    source.migrate("plexus", MIGRATIONS).unwrap();
    drop(source);
    f.mutate_source(
        r#"UPDATE app_manifests SET key='github' WHERE principal='system' AND key='app';
           UPDATE connections SET app_key='github' WHERE principal='direct' AND connection_id='c';
           UPDATE fleet_watch_sync SET seed_checked=1 WHERE id=1;
           INSERT INTO fleet_watch_seen(key,revision,body)
               SELECT key,'42',body FROM fleet_watch_subscription_records WHERE key='s.sub';
           INSERT INTO fleet_watch_edits(serial,key,seed) VALUES (19,'a.removed',0);
           INSERT INTO fleet_watch_cursors(key,revision,body) VALUES ('s.sub','42','{"cursor_state":{"watermark":456}}');
           INSERT INTO fleet_watch_local_only(key,definition_missing) VALUES ('s.sub',0);
           INSERT INTO fleet_relay_legs(source,revision) VALUES ('github','16');"#,
    );

    f.import();
    let imported = f.destination();
    assert_eq!(
        scalar::<i64>(&imported, "SELECT count(*) FROM fleet_watch_edits"),
        1
    );
    assert_eq!(
        scalar::<i64>(
            &imported,
            "SELECT serial FROM fleet_watch_edits WHERE key='a.removed'"
        ),
        19
    );
    assert_eq!(
        scalar::<String>(
            &imported,
            "SELECT revision FROM fleet_watch_seen WHERE key='s.sub'"
        ),
        "42"
    );
    assert_eq!(
        scalar::<String>(
            &imported,
            "SELECT revision FROM fleet_watch_cursors WHERE key='s.sub'"
        ),
        "42"
    );
    assert_eq!(
        scalar::<i64>(
            &imported,
            "SELECT body->>'$.cursor_state.watermark' FROM fleet_watch_cursors WHERE key='s.sub'"
        ),
        456
    );
    assert_eq!(
        scalar::<i64>(
            &imported,
            "SELECT definition_missing FROM fleet_watch_local_only WHERE key='s.sub'"
        ),
        0
    );
    assert_eq!(
        scalar::<i64>(&imported, "SELECT count(*) FROM fleet_relay_legs"),
        0
    );
    assert_eq!(
        scalar::<i64>(
            &imported,
            "SELECT seed_checked FROM fleet_watch_sync WHERE id=1"
        ),
        1
    );
    assert_eq!(
        scalar::<i64>(
            &imported,
            "SELECT applying FROM fleet_watch_sync WHERE id=1"
        ),
        0
    );
}

#[test]
fn outside_watch_moves_with_subscription_and_public_check() {
    let f = Fixture::new();
    let source = open_sqlite(&descriptor(&f.from).unwrap()).unwrap();
    source.migrate("plexus", MIGRATIONS).unwrap();
    drop(source);
    f.mutate_source(
        "INSERT INTO github_outside_watches VALUES
        ('flow-a','agent-x','outside/repo','issue',7,100,'sub',1,2,3,101)",
    );
    f.import();
    let watch: (String, i64, i64, i64) = f.destination().query_row(
        "SELECT s.subscription_id, w.number, w.last_public_check_at_ms, w.last_public_attempt_at_ms
         FROM github_outside_watches w JOIN trigger_subscriptions s ON s.subscription_id=w.subscription_id
         WHERE w.flow_id='flow-a' AND w.agent_id='agent-x' AND w.repository='outside/repo'",
        [], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
    ).unwrap();
    assert_eq!(watch, ("sub".into(), 7, 2, 3));
}

impl Fixture {
    fn new() -> Self {
        let directory = crate::test_scratch::Scratch::directory("import-store");
        let fixture = Self {
            from: directory.join("old.db"),
            to: directory.join("new.db"),
            directory,
        };
        let source = open_sqlite(&descriptor(&fixture.from).unwrap()).unwrap();
        source.migrate("plexus", &MIGRATIONS[..1]).unwrap();
        source.with_conn(|c| {
            c.execute_batch(r#"
INSERT INTO app_manifests(principal,key,schema_version,content_hash,manifest_json,ingested_at_ms,status) VALUES ('system','app',1,'manifest-byte-hash','{}',1,'retired');
INSERT INTO connections(principal,connection_id,app_key,status,created_at_ms,updated_at_ms) VALUES ('direct','c','app','active',1,2);
INSERT INTO grants(principal,grant_id,connection_id,grantee_principal,risk_ceiling,authority_kind,created_at_ms) VALUES ('direct','g','c','consumer','read','poll',1);
INSERT INTO policies(principal,policy_id,connection_id,action_selector,effect,updated_at_ms) VALUES ('direct','policy','c','a','allow',1);
INSERT INTO catalog_actions(principal,connection_id,name,schema_json,schema_hash,risk,severity,status,first_seen_at_ms,last_seen_at_ms) VALUES ('direct','c','a','{}','legacy','read','low','active',1,2);
INSERT INTO trigger_subscriptions(subscription_id,principal,connection_id,action,cadence_s,cursor_kind,cursor_state,schema_hash,status,created_at_ms,fixed_args,project_id,deliver_to,actor_source_json) VALUES ('sub','direct','c','a',60,'ordered_timestamp','{"watermark":123}','legacy','active',1,'{"x":42}','project','reserved:consumer','{"action":"actors"}');
INSERT INTO trigger_subscriptions(subscription_id,principal,connection_id,action,cadence_s,cursor_kind,schema_hash,status,created_at_ms) VALUES ('probe','direct','c','__probe__',60,'probe','legacy','active',1);
INSERT INTO probe_subscriptions(subscription_id,name,actions,script_source,return_schema,rearm,registered_by) VALUES ('probe','check','["a"]','return true','{}','always','operator');
INSERT INTO trigger_events(event_id,principal,connection_id,subscription_id,vendor_event_id,payload_hash,payload,kind,observed_at_ms,created_at_ms) VALUES ('unacked','direct','c','sub','vendor1','legacy','{}','event',1,1);
INSERT INTO trigger_events(event_id,principal,connection_id,subscription_id,vendor_event_id,payload_hash,payload,kind,observed_at_ms,created_at_ms,acked_at_ms) VALUES ('acked','direct','c','sub','vendor2','legacy','{}','event',1,1,2);
INSERT INTO action_requests(request_id,principal,connection_id,action,args_snapshot,schema_hash,requester,status,expires_at,created_at_ms,reconciliation_status) VALUES ('unknown','direct','c','a','{}','legacy','operator','pending',1,1,'outcome_unknown');
INSERT INTO action_requests(request_id,principal,connection_id,action,args_snapshot,schema_hash,requester,status,expires_at,created_at_ms) VALUES ('approval','direct','c','a','{}','legacy','operator','pending',1,1);
INSERT INTO reservations(reservation_id,principal,connection_id,action,snapshot_generations,approved_args_hash,schema_hash,expires_at,status,created_at_ms) VALUES ('r','direct','c','a','{}','legacy','legacy',1,'reserved',1);
INSERT INTO binding_tickets(ticket_id,principal,connection_id,ref_role,expires_at,status,created_at_ms) VALUES ('ticket','direct','c','credential',1,'issued',1);
INSERT INTO audit_journal(ts,principal,actor,acting_principal,decision,reason_code) VALUES (1,'direct','operator','direct','allow','test');
"#)?;
            c.execute("UPDATE connections SET credential_binding=?1", [CREDENTIAL])?;
            let legacy = LEGACY_HASH;
            c.execute("UPDATE catalog_actions SET schema_json=?1,schema_hash=?2", params![BODY,legacy])?;
            c.execute("UPDATE trigger_subscriptions SET schema_hash=?1", [&legacy])?;
            c.execute("UPDATE trigger_events SET payload=?1,payload_hash=?2", params![BODY,legacy])?;
            c.execute("UPDATE action_requests SET args_snapshot=?1,args_hash=?2,schema_hash=?2", params![BODY,legacy])?;
            c.execute("UPDATE probe_subscriptions SET return_schema=?1", [BODY])?;
            Ok(())
        }).unwrap();
        drop(source);
        fixture
    }

    fn mutate_source(&self, sql: &str) {
        let source = open_sqlite(&descriptor(&self.from).unwrap()).unwrap();
        source.with_conn(|c| c.execute_batch(sql)).unwrap();
    }

    fn import(&self) -> Vec<TableSummary> {
        import_store(&self.from, &self.to).unwrap()
    }
    fn destination(&self) -> Connection {
        Connection::open(&self.to).unwrap()
    }
}

#[test]
fn server_tools_import_keeps_choices_and_pending_pins() {
    let f = Fixture::new();
    let source = open_sqlite(&descriptor(&f.from).unwrap()).unwrap();
    source.migrate("plexus", MIGRATIONS).unwrap();
    drop(source);
    f.mutate_source(
        "INSERT INTO connection_tool_choices VALUES ('direct','c','a',1,'destructive',42,'desktop');
         UPDATE catalog_actions SET status='quarantined', quarantine_reason='tool_changed_requires_approval',
           tool_annotations_hash='observed', tool_pinned_annotations_hash='pinned' WHERE name='a'",
    );
    f.import();
    let db = f.destination();
    let choice: (bool, String, i64, String) = db.query_row(
        "SELECT off,label_override,set_at_ms,set_by FROM connection_tool_choices WHERE connection_id='c' AND action='a'",
        [], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
    ).unwrap();
    assert_eq!(choice, (true, "destructive".into(), 42, "desktop".into()));
    let pins: (String, String, String) = db.query_row(
        "SELECT status,tool_annotations_hash,tool_pinned_annotations_hash FROM catalog_actions WHERE name='a'",
        [], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
    ).unwrap();
    assert_eq!(
        pins,
        ("quarantined".into(), "observed".into(), "pinned".into())
    );
}

fn scalar<T: rusqlite::types::FromSql>(c: &Connection, sql: &str) -> T {
    c.query_row(sql, [], |r| r.get(0)).unwrap()
}

#[test]
fn imported_future_grant_is_revocable_on_the_destination_clock() {
    use crate::permissions::{apply_durable_revoke, list, DurableRevokeOutcome};
    let f = Fixture::new();
    f.mutate_source("INSERT INTO app_manifests(principal,key,schema_version,content_hash,manifest_json,ingested_at_ms,status)
      SELECT principal,'exa_rest',schema_version,content_hash,manifest_json,ingested_at_ms,status FROM app_manifests WHERE key='app';
      INSERT INTO connections(principal,connection_id,app_key,status,created_at_ms,updated_at_ms)
      VALUES ('direct','exa','exa_rest','active',1,1);
      INSERT INTO grants(principal,grant_id,connection_id,grantee_principal,risk_ceiling,authority_kind,created_at_ms)
      VALUES ('direct','future','exa','reserved:broca','read','invoke',4102444800000);");
    let before_import = crate::storage::now_ms();
    f.import();
    let requested = crate::storage::now_ms();
    let destination = f.destination();
    assert_eq!(
        scalar::<i64>(
            &destination,
            "SELECT created_at_ms FROM grants WHERE grant_id='g'"
        ),
        1
    );
    let source_time = scalar::<i64>(
        &destination,
        "SELECT created_at_ms FROM grants WHERE grant_id='future'",
    );
    assert!((before_import..=requested).contains(&source_time));
    drop(destination);
    let store = crate::PlexusStore::open(&descriptor(&f.to).unwrap()).unwrap();
    let row = list(&store, None, requested)
        .unwrap()
        .into_iter()
        .find(|row| row.to_wire()["scope"] == "web_search")
        .unwrap();
    assert_eq!(
        apply_durable_revoke(&store, row.id(), requested, requested, false, |_, _| {}).unwrap(),
        DurableRevokeOutcome::Revoked
    );
    assert!(store.grant_by_id("direct", "future").unwrap().is_none());
}

#[test]
fn import_carries_usage_payload_and_retry_state() {
    let fixture = Fixture::new();
    let source = open_sqlite(&descriptor(&fixture.from).unwrap()).unwrap();
    source.migrate("plexus", MIGRATIONS).unwrap();
    source.with_conn_fenced(|conn| conn.execute(
        "INSERT INTO usage_outbox VALUES (21, 'usage-ref', '{\"producer_ref\":\"usage-ref\"}', 345, 3)", [],
    )).unwrap();
    drop(source);
    let rows = fixture.import();
    let summary = rows.iter().find(|row| row.table == "usage_outbox").unwrap();
    assert_eq!((summary.read, summary.carried, summary.scrubbed), (1, 1, 0));
    let imported: (i64, String, String, i64, i64) = fixture.destination().query_row(
        "SELECT sequence, producer_ref, params_json, next_attempt_at_ms, failures FROM usage_outbox",
        [], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?, row.get(4)?)),
    ).unwrap();
    assert_eq!(
        imported,
        (
            21,
            "usage-ref".into(),
            "{\"producer_ref\":\"usage-ref\"}".into(),
            345,
            3
        )
    );
}

#[test]
fn connection_labels_and_grants_survive_cutover_without_revived_authority() {
    let f = Fixture::new();
    let source = open_sqlite(&descriptor(&f.from).unwrap()).unwrap();
    source.migrate("plexus", MIGRATIONS).unwrap();
    source
        .with_conn(|conn| {
            conn.execute_batch(
                "INSERT INTO connection_labels(principal,connection_id,label,membership_id) VALUES
        ('direct','c','github','keep'), ('direct','c','removed','discard');
         INSERT INTO label_grants(grant_id,principal,grantee_principal,label,authority_kind,
                                 action_selectors,expires_at,generation,created_at_ms) VALUES
        ('lg_keep','direct','reserved:basal','github','poll','[\"a\"]',NULL,4,123),
        ('lg_revoked','direct','reserved:basal','github','invoke','[\"a\"]',NULL,0,124);",
            )
        })
        .unwrap();
    drop(source);
    let source_journal = f.directory.join(crate::label_journal::NAME);
    crate::grant_journal::ensure(&source_journal).unwrap();
    crate::label_journal::append(
        &source_journal,
        &[
            crate::label_journal::Narrowing::RevokeGrant {
                principal: "direct".into(),
                grant_id: "lg_revoked".into(),
                at_ms: 200,
            },
            crate::label_journal::Narrowing::RemoveLabel {
                principal: "direct".into(),
                connection_id: "c".into(),
                label: "removed".into(),
                membership_id: "discard".into(),
                at_ms: 200,
            },
        ],
    )
    .unwrap();
    let destination = crate::test_scratch::Scratch::directory("label-import-destination");
    let to = destination.path().join("store.db");
    let report = import_store(&f.from, &to).unwrap();
    for table in ["connection_labels", "label_grants"] {
        let summary = report.iter().find(|row| row.table == table).unwrap();
        assert_eq!((summary.read, summary.carried, summary.scrubbed), (2, 1, 1));
    }
    let store = Connection::open(to).unwrap();
    assert_eq!(
        scalar::<String>(&store, "SELECT membership_id FROM connection_labels"),
        "keep"
    );
    assert_eq!(
        scalar::<String>(&store, "SELECT grant_id FROM label_grants"),
        "lg_keep"
    );
    assert_eq!(
        scalar::<i64>(&store, "SELECT generation FROM label_grants"),
        4
    );
    assert_eq!(
        std::fs::read(destination.path().join(crate::label_journal::NAME)).unwrap(),
        std::fs::read(source_journal).unwrap()
    );
}

#[test]
fn allowlist_upgrade_import_converts_rules_retires_paired_and_scrubs_local_cards() {
    let f = Fixture::new();
    let source = open_sqlite(&descriptor(&f.from).unwrap()).unwrap();
    let boundary = MIGRATIONS.iter().position(|m| m.version == 73).unwrap();
    source.migrate("plexus", &MIGRATIONS[..boundary]).unwrap();
    source.with_conn(|conn| conn.execute_batch(r#"
        INSERT INTO recipient_allowlist (principal,connection_id,agent_id,recipient) VALUES
          ('direct','c',NULL,'Alice <ALICE@bücher.example>'),('direct','c','agent','bob@example.com');
        UPDATE action_requests SET elicitation_id='card-local' WHERE request_id='approval';
        INSERT INTO consent_call_keys (requester,call_key,principal,request_id)
          VALUES ('operator','legacy-key','direct','approval');
        INSERT INTO federated_card_records (id,peer_fingerprint,pairing_id,peer_class,claim_kind,canonical_claim_identity,owner_principal,subject,action,args_digest,selector,scope,filed_scope_json,state,card_ref,standing_choices_offered)
          VALUES ('paired','fp','pair','computer','agent','{}','direct','invoke:c','a','digest','agent','write','{}','pending','card-paired',1);
    "#)).unwrap();
    drop(source);
    let before = std::fs::read(&f.from).unwrap();
    let report = f.import();
    assert!(!report.iter().any(|r| r.table == "recipient_allowlist"));
    let new = f.destination();
    assert_eq!(scalar::<i64>(&new,"SELECT COUNT(*) FROM target_rules WHERE owner='direct' AND connection_id='c' AND holder_kind='module' AND holder_id IS NULL AND value='alice@xn--bcher-kva.example' AND made_by='migration'"),1);
    assert_eq!(scalar::<i64>(&new,"SELECT COUNT(*) FROM target_rules WHERE owner='direct' AND connection_id='c' AND holder_kind='agent' AND holder_id='agent' AND value='bob@example.com' AND made_by='migration'"),1);
    assert_eq!(
        scalar::<i64>(
            &new,
            "SELECT count(*) FROM action_requests WHERE request_id='approval'"
        ),
        0
    );
    assert_eq!(
        scalar::<i64>(
            &new,
            "SELECT count(*) FROM consent_call_keys WHERE call_key='legacy-key'"
        ),
        0
    );
    assert_eq!(
        scalar::<i64>(&new, "SELECT count(*) FROM upgrade_card_withdrawals"),
        0
    );
    assert_eq!(
        scalar::<String>(
            &new,
            "SELECT state FROM federated_card_records WHERE id='paired'"
        ),
        "retired"
    );
    assert_eq!(std::fs::read(&f.from).unwrap(), before);
}

#[test]
fn web_search_order_allowances_and_counts_survive_store_cutover() {
    let f = Fixture::new();
    let source = open_sqlite(&descriptor(&f.from).unwrap()).unwrap();
    source.migrate("plexus", MIGRATIONS).unwrap();
    source.with_conn_fenced(|conn| conn.execute_batch(r#"
INSERT INTO web_search_order (singleton, providers) VALUES (1, '["tavily","exa"]');
INSERT INTO web_search_allowances (provider, allowance) VALUES ('exa', 2);
INSERT INTO web_search_allowance_counts (principal, provider, month_utc, used) VALUES ('direct','exa','2024-02',2), ('direct','tavily','2024-02',1), ('direct','exa','2024-03',1), ('former-owner','exa','2024-02',1);
"#)).unwrap();
    drop(source);
    let report = f.import();
    for (table, count) in [
        ("web_search_order", 1),
        ("web_search_allowances", 1),
        ("web_search_allowance_counts", 4),
    ] {
        let row = report.iter().find(|row| row.table == table).unwrap();
        assert_eq!((row.read, row.carried, row.scrubbed), (count, count, 0));
    }
    let new = f.destination();
    assert_eq!(
        scalar::<String>(
            &new,
            "SELECT providers FROM web_search_order WHERE singleton=1"
        ),
        r#"["tavily","exa"]"#
    );
    assert_eq!(
        scalar::<i64>(
            &new,
            "SELECT allowance FROM web_search_allowances WHERE provider='exa'"
        ),
        2
    );
    assert_eq!(scalar::<i64>(&new, "SELECT used FROM web_search_allowance_counts WHERE principal='direct' AND provider='exa' AND month_utc='2024-02'"), 2);
    assert_eq!(scalar::<i64>(&new, "SELECT used FROM web_search_allowance_counts WHERE principal='direct' AND provider='exa' AND month_utc='2024-03'"), 1);
    assert_eq!(scalar::<i64>(&new, "SELECT used FROM web_search_allowance_counts WHERE principal='direct' AND provider='tavily' AND month_utc='2024-02'"), 1);
    assert_eq!(scalar::<i64>(&new, "SELECT used FROM web_search_allowance_counts WHERE principal='former-owner' AND provider='exa' AND month_utc='2024-02'"), 1);
}

/// A person's revoke of an automatically connected search provider is kept
/// in these rows. If a cutover dropped them, the next vault notice on the new
/// store would reconnect that provider and append it to the order again.
#[test]
fn stored_search_key_records_survive_store_cutover() {
    let f = Fixture::new();
    let source = open_sqlite(&descriptor(&f.from).unwrap()).unwrap();
    source.migrate("plexus", MIGRATIONS).unwrap();
    source.with_conn_fenced(|conn| conn.execute_batch(r#"
INSERT INTO web_search_auto_connections (principal, provider, credential_id, incarnation, record_version, connection_id, appended_at_ms, revoked_at_ms)
VALUES ('direct','tavily','apikey:tavily','00000000000000000000000000000001',2,'conn-web-search-tavily',1000,2000),
       ('direct','brave','apikey:brave','00000000000000000000000000000002',1,'conn-web-search-brave',3000,NULL);
"#)).unwrap();
    drop(source);
    let report = f.import();
    let row = report
        .iter()
        .find(|row| row.table == "web_search_auto_connections")
        .unwrap();
    assert_eq!((row.read, row.carried, row.scrubbed), (2, 2, 0));
    let new = f.destination();
    assert_eq!(scalar::<i64>(&new, "SELECT revoked_at_ms FROM web_search_auto_connections WHERE provider='tavily' AND incarnation='00000000000000000000000000000001' AND record_version=2 AND connection_id='conn-web-search-tavily'"), 2000);
    assert_eq!(scalar::<i64>(&new, "SELECT appended_at_ms FROM web_search_auto_connections WHERE provider='brave' AND revoked_at_ms IS NULL"), 3000);
}

/// Without its row, the new store would take an unfinished built-in connection
/// for the operator's own and never finish it. The row can name a connection
/// that doesn't exist yet.
#[test]
fn a_started_built_in_connection_survives_store_cutover() {
    let f = Fixture::new();
    let source = open_sqlite(&descriptor(&f.from).unwrap()).unwrap();
    source.migrate("plexus", MIGRATIONS).unwrap();
    source
        .with_conn_fenced(|conn| {
            conn.execute(
                "INSERT INTO built_in_connections VALUES ('grep_app','conn-grep-app')",
                [],
            )
        })
        .unwrap();
    drop(source);
    f.import();
    assert_eq!(
        scalar::<String>(
            &f.destination(),
            "SELECT connection_id FROM built_in_connections WHERE app_key='grep_app'"
        ),
        "conn-grep-app"
    );
}

/// Without these rows the new store would take the connections made for the
/// person's GitHub key for the operator's own, and make one again that the
/// person deleted.
#[test]
fn github_key_records_survive_store_cutover() {
    let f = Fixture::new();
    let source = open_sqlite(&descriptor(&f.from).unwrap()).unwrap();
    source.migrate("plexus", MIGRATIONS).unwrap();
    source
        .with_conn_fenced(|conn| {
            conn.execute_batch(
                "INSERT INTO github_key_setups VALUES ('apikey:github','inc',2,'connected',3,4);
                 INSERT INTO github_key_connections VALUES ('conn-github','person_removed',5);
                 INSERT INTO github_key_watches VALUES ('subscription_1');",
            )
        })
        .unwrap();
    drop(source);
    f.import();
    let new = f.destination();
    assert_eq!(
        scalar::<String>(
            &new,
            "SELECT s.incarnation || s.record_version || s.outcome || s.key_gone_at_ms
                 || c.connection_id || c.state || w.subscription_id
             FROM github_key_setups s, github_key_connections c, github_key_watches w"
        ),
        "inc2connected4conn-githubperson_removedsubscription_1"
    );
}

/// The events of CortexKit's GitHub app have neither a connection nor a
/// subscription row, and must not stop the import.
#[test]
fn github_app_watches_and_their_events_survive_store_cutover() {
    let f = Fixture::new();
    let source = open_sqlite(&descriptor(&f.from).unwrap()).unwrap();
    source.migrate("plexus", MIGRATIONS).unwrap();
    source
        .with_conn_fenced(|conn| {
            conn.execute_batch(
                "INSERT INTO github_app_repositories VALUES (7,'org/repo',42);
                 INSERT INTO github_app_state VALUES (1,5,NULL,NULL);
                 INSERT INTO github_app_watches VALUES (7,'org/repo','project','github-app:7',6,8);
                 INSERT INTO trigger_events (event_id,principal,connection_id,subscription_id,
                    vendor_event_id,payload_hash,payload,kind,observed_at_ms,created_at_ms)
                 VALUES ('app-event','direct','github-app','github-app:7','delivery','hash','{}',
                    'event',1,1);",
            )
        })
        .unwrap();
    drop(source);
    f.import();
    let new = f.destination();
    assert_eq!(
        scalar::<String>(
            &new,
            "SELECT r.full_name || s.read_at_ms || w.project_id || w.gap_since_ms || e.connection_id
             FROM github_app_repositories r, github_app_state s, github_app_watches w
             JOIN trigger_events e ON e.subscription_id=w.subscription_id"
        ),
        "org/repo5project8github-app"
    );
}

#[test]
fn github_bot_package_decision_survives_store_cutover() {
    let f = Fixture::new();
    let source = open_sqlite(&descriptor(&f.from).unwrap()).unwrap();
    source.migrate("plexus", MIGRATIONS).unwrap();
    source
        .with_conn_fenced(|conn| {
            conn.execute_batch(
                "INSERT INTO github_bot_package_decision VALUES
                    ('agent-a', 'ensure', 1, 7, 0, 'version_pending', 100),
                    ('agent-b', 'remove', 1, 3, 1, NULL, 200);",
            )
        })
        .unwrap();
    drop(source);

    let report = f.import();
    let row = report
        .iter()
        .find(|row| row.table == "github_bot_package_decision")
        .unwrap();
    assert_eq!((row.read, row.carried, row.scrubbed), (2, 2, 0));
    let new = f.destination();
    assert_eq!(
        scalar::<String>(&new, "SELECT decision||'/'||version||'/'||generation||'/'||acked||'/'||last_code||'/'||updated_at_ms FROM github_bot_package_decision WHERE agent_id='agent-a'"),
        "ensure/1/7/0/version_pending/100"
    );
    assert_eq!(
        scalar::<String>(&new, "SELECT decision||'/'||version||'/'||generation||'/'||acked||'/'||coalesce(last_code, '-')||'/'||updated_at_ms FROM github_bot_package_decision WHERE agent_id='agent-b'"),
        "remove/1/3/1/-/200"
    );
}

#[test]
fn plugin_install_and_retired_manifest_origin_survive_store_cutover() {
    let f = Fixture::new();
    let source = open_sqlite(&descriptor(&f.from).unwrap()).unwrap();
    source.migrate("plexus", MIGRATIONS).unwrap();
    source.with_conn_fenced(|conn| conn.execute_batch(r#"
INSERT INTO app_manifests (principal, key, schema_version, content_hash, manifest_json, ingested_at_ms, status, plugin_package)
SELECT 'system', 'ck__active', schema_version, content_hash, manifest_json, 10, 'active', '@ck/plugin-active'
  FROM app_manifests LIMIT 1;
INSERT INTO app_manifests (principal, key, schema_version, content_hash, manifest_json, ingested_at_ms, status, plugin_package)
SELECT 'system', 'ck__retired', schema_version, content_hash, manifest_json, 20, 'retired', '@ck/plugin-retired'
  FROM app_manifests LIMIT 1;
INSERT INTO connections (principal, connection_id, app_key, status, resource_filters, created_at_ms, updated_at_ms)
VALUES ('direct','plugin-ck__active','ck__active','auth_required','{}',1,1);
INSERT INTO catalog_plugin_installs (package, version, manifest_sha256, archive_sha256, key, connection_id, generation_id, key_provider, credential_id)
VALUES ('@ck/plugin-active','2.1.0','manifest-digest','archive-digest','ck__active','plugin-ck__active','generation-two','active','apikey:active:work');
"#)).unwrap();
    drop(source);
    let report = f.import();
    let row = report
        .iter()
        .find(|row| row.table == "catalog_plugin_installs")
        .unwrap();
    assert_eq!((row.read, row.carried, row.scrubbed), (1, 1, 0));
    let new = f.destination();
    assert_eq!(scalar::<String>(&new, "SELECT version||'/'||manifest_sha256||'/'||archive_sha256||'/'||key||'/'||connection_id||'/'||generation_id||'/'||key_provider||'/'||credential_id FROM catalog_plugin_installs WHERE package='@ck/plugin-active'"),
        "2.1.0/manifest-digest/archive-digest/ck__active/plugin-ck__active/generation-two/active/apikey:active:work");
    assert_eq!(
        scalar::<String>(
            &new,
            "SELECT plugin_package FROM app_manifests WHERE key='ck__active'"
        ),
        "@ck/plugin-active"
    );
    assert_eq!(
        scalar::<String>(
            &new,
            "SELECT plugin_package FROM app_manifests WHERE key='ck__retired' AND status='retired'"
        ),
        "@ck/plugin-retired"
    );
}

/// Paired computers' permissions and the card refs already acted on are
/// authority. If a cutover dropped the processed refs, an old answer could mint
/// a revoked permission again on the new store.
#[test]
fn federated_permissions_and_processed_cards_survive_store_cutover() {
    let f = Fixture::new();
    let source = crate::storage::PlexusStore::open(&descriptor(&f.from).unwrap()).unwrap();
    source.sql_for_test(|conn| conn.execute_batch(r#"
INSERT INTO federated_rows (id, peer_fingerprint, pairing_id, peer_class, selector, claim_kind, canonical_claim_identity, owner_principal, subject, scope, claim_json, peer_name, effect, granted_at_ms, card_ref, card_refs_json)
VALUES ('plxf_1','fp','pair','computer','agent','agent','{"agent_id":"a"}','direct','invoke:conn-x','read',NULL,'Laptop','allow',1000,'el_1','["el_1","el_2"]');
INSERT INTO federated_card_records (id, peer_fingerprint, pairing_id, peer_class, claim_kind, canonical_claim_identity, owner_principal, subject, action, args_digest, selector, scope, filed_scope_json, schema_hash, state, card_ref, standing_choices_offered)
VALUES ('rec_1','fp','pair','computer','agent','{"agent_id":"a"}','direct','invoke:conn-x','read_thing','digest','agent','read','{}',NULL,'pending','el_3',0);
INSERT INTO federated_processed_cards (card_ref) VALUES ('el_1'), ('el_2'), ('el_9');
"#));
    drop(source);
    let report = f.import();
    for (table, count) in [
        ("federated_rows", 1),
        ("federated_card_records", 1),
        ("federated_processed_cards", 3),
    ] {
        let row = report.iter().find(|row| row.table == table).unwrap();
        assert_eq!(
            (row.read, row.carried, row.scrubbed),
            (count, count, 0),
            "{table}"
        );
    }
    let new = f.destination();
    assert_eq!(
        scalar::<i64>(
            &new,
            "SELECT standing_choices_offered FROM federated_card_records WHERE id='rec_1'"
        ),
        0
    );
    assert_eq!(
        scalar::<String>(
            &new,
            "SELECT card_refs_json FROM federated_rows WHERE id='plxf_1'"
        ),
        r#"["el_1","el_2"]"#
    );
    assert_eq!(
        scalar::<String>(
            &new,
            "SELECT state FROM federated_card_records WHERE id='rec_1'"
        ),
        "pending"
    );
    assert_eq!(
        scalar::<i64>(
            &new,
            "SELECT count(*) FROM federated_processed_cards WHERE card_ref='el_9'"
        ),
        1
    );
}

#[test]
fn outbox_failures_follow_only_retained_publication_markers_on_import() {
    assert_eq!(
        identity(
            "event_outbox_failures",
            &Record::from([
                ("event_key".into(), Value::Text("retained".into())),
                ("version".into(), Value::Integer(2))
            ])
        ),
        "event_outbox_failures [retained, 2]"
    );
    let f = Fixture::new();
    let source = open_sqlite(&descriptor(&f.from).unwrap()).unwrap();
    source.migrate("plexus", MIGRATIONS).unwrap();
    source.with_conn(|conn| conn.execute_batch("INSERT INTO event_outbox(event_key,event_id,event_name,repo_id,repo,created_at_ms)
        VALUES ('retained','unacked','github_issue_changed',1,'org/repo',1),('orphan','missing','github_issue_changed',1,'org/repo',1);
        INSERT INTO event_outbox_failures(event_key,version,failed_at_ms,failure_reason)
        VALUES ('retained',1,11,'invalid_headers'),('retained',2,12,'invalid_body'),('orphan',1,13,'invalid_body');")).unwrap();
    drop(source);
    f.import();
    let new = f.destination();
    let failures: Vec<(String,i64,i64,String)> = new.prepare("SELECT event_key,version,failed_at_ms,failure_reason FROM event_outbox_failures ORDER BY version").unwrap()
        .query_map([],|row| Ok((row.get(0)?,row.get(1)?,row.get(2)?,row.get(3)?))).unwrap().collect::<rusqlite::Result<_>>().unwrap();
    assert_eq!(
        failures,
        vec![
            ("retained".into(), 1, 11, "invalid_headers".into()),
            ("retained".into(), 2, 12, "invalid_body".into())
        ],
        "cutover must retain terminal publication status only for surviving markers"
    );
    assert_eq!(
        scalar::<i64>(
            &new,
            "SELECT COUNT(*) FROM event_outbox WHERE event_key='orphan'"
        ),
        0
    );
    assert_eq!(
        scalar::<i64>(&new, "SELECT COUNT(*) FROM pragma_foreign_key_check"),
        0
    );
}

/// Durable GitHub handle authority, bot-request receipts, the relay cursor,
/// publishing markers of carried events and writes still being reconciled
/// all survive the cutover; the marker of an acked (dropped) event does not.
#[test]
fn handles_receipts_markers_cursor_and_reconciliations_are_carried() {
    let f = Fixture::new();
    let source = open_sqlite(&descriptor(&f.from).unwrap()).unwrap();
    source.migrate("plexus", MIGRATIONS).unwrap();
    source
        .with_conn(|conn| {
            conn.execute_batch(
                r#"
INSERT INTO connections (principal, connection_id, app_key, status, created_at_ms, updated_at_ms)
    VALUES ('direct', 'c-pending', 'app', 'active', 1, 2);
INSERT INTO github_app_handle (app_handle_id, agent_id, app_id, credential_reference, status, connection_principal, connection_id)
    VALUES ('handle', 'agent', 1, 'github_app:handle', 'enabled', 'direct', 'c'),
           ('pending', 'agent-pending', 2, 'github_app:pending', 'disabled', 'direct', 'c-pending');
INSERT INTO github_attested_probe (app_handle_id, next_probe_at_ms) VALUES ('pending', 900001);
INSERT INTO github_repo_binding (repository, app_handle_id) VALUES ('org/repo', 'handle');
INSERT INTO github_installation_look (app_handle_id, nothing_to_ask) VALUES ('handle', 1);
INSERT INTO policy_apply_switch (service, enabled) VALUES ('github', 1);
INSERT INTO policy_applied (service, agent, policy_version, policy_sha256, manifest_version, grant_ids, applied_at_ms)
    VALUES ('github', 'agent', 2, 'signed-policy-hash', 3, '["policy:github:agent:c:v2"]', 4);
INSERT INTO github_bot_receipt (agent_id, request_nonce, request_fingerprint, state, created_at, updated_at)
    VALUES ('agent', 'nonce-1', 'fingerprint', 'completed', 1, 1);
INSERT INTO event_outbox (event_key, event_id, event_name, repo_id, repo, created_at_ms, agent)
    VALUES ('key-unacked', 'unacked', 'github_issue_changed', 1, 'org/repo', 1, 'snapshot-agent'),
           ('key-acked', 'acked', 'github_issue_changed', 1, 'org/repo', 1, NULL);
INSERT INTO relay_cursor (source, stream_id, committed_seq) VALUES ('github', 'stream', 7);
INSERT INTO pending_write_reconciliations (principal, request_id, record_json, intent_id, expires_at_ms)
    VALUES ('direct', 'unknown-write', '{}', 'unknown', 9);
INSERT INTO write_reconciliation_results (principal, request_id, acting_principal, connection_id, action, status, updated_at_ms)
    VALUES ('direct', 'unknown-write', 'direct', 'c', 'a', 'pending', 1);
"#,
            )
        })
        .unwrap();
    drop(source);
    let report = f.import();
    let carried = |table: &str| {
        let row = report
            .iter()
            .find(|row| row.table == table)
            .unwrap_or_else(|| panic!("{table} must be carried"));
        (row.read, row.carried)
    };
    assert_eq!(carried("github_app_handle"), (2, 2));
    assert_eq!(carried("github_attested_probe"), (1, 1));
    assert_eq!(carried("github_repo_binding"), (1, 1));
    assert_eq!(carried("github_installation_look"), (1, 1));
    assert_eq!(carried("policy_applied"), (1, 1));
    assert_eq!(carried("policy_apply_switch"), (1, 1));
    assert_eq!(carried("github_bot_receipt"), (1, 1));
    assert_eq!(
        carried("event_outbox"),
        (2, 2),
        "acked retained bodies still need their pending publication markers"
    );
    assert_eq!(carried("relay_cursor"), (1, 1));
    assert_eq!(carried("pending_write_reconciliations"), (1, 1));
    assert_eq!(carried("write_reconciliation_results"), (1, 1));
    let new = f.destination();
    assert_eq!(
        scalar::<i64>(
            &new,
            "SELECT next_probe_at_ms FROM github_attested_probe WHERE app_handle_id='pending'"
        ),
        900001
    );
    assert_eq!(
        scalar::<String>(&new, "SELECT grant_ids FROM policy_applied WHERE service='github' AND agent='agent' AND policy_version=2 AND policy_sha256='signed-policy-hash' AND manifest_version=3 AND applied_at_ms=4"),
        r#"["policy:github:agent:c:v2"]"#
    );
    assert_eq!(
        scalar::<i64>(
            &new,
            "SELECT enabled FROM policy_apply_switch WHERE service='github'"
        ),
        1
    );
    assert_eq!(
        scalar::<i64>(
            &new,
            "SELECT COUNT(*) FROM trigger_events WHERE event_id='acked'"
        ),
        1,
        "acked retained body must survive cutover, not just its orphaned marker"
    );
    assert_eq!(
        scalar::<String>(
            &new,
            "SELECT event_id FROM event_outbox WHERE event_key='key-unacked'"
        ),
        "unacked"
    );
    assert_eq!(
        scalar::<String>(
            &new,
            "SELECT agent FROM event_outbox WHERE event_key='key-unacked'"
        ),
        "snapshot-agent",
        "transfer must preserve the stored header rather than look up the current binding"
    );
    assert_eq!(
        scalar::<i64>(
            &new,
            "SELECT committed_seq FROM relay_cursor WHERE source = 'github'"
        ),
        7
    );
    assert_eq!(
        scalar::<String>(
            &new,
            "SELECT app_handle_id FROM github_repo_binding WHERE repository = 'org/repo'"
        ),
        "handle"
    );
}

#[test]
fn pre_70_event_marker_transfers_without_inventing_an_agent() {
    let f = Fixture::new();
    let source = open_sqlite(&descriptor(&f.from).unwrap()).unwrap();
    let boundary = MIGRATIONS.iter().position(|m| m.version == 70).unwrap();
    source.migrate("plexus", &MIGRATIONS[..boundary]).unwrap();
    source.with_conn(|conn| conn.execute_batch(
        "INSERT INTO event_outbox(event_key,event_id,event_name,repo_id,repo,created_at_ms,envelope_v2,digest_v2)
         VALUES ('legacy','unacked','github_issue_changed',1,'org/repo',1,'{}','legacy-digest');",
    )).unwrap();
    drop(source);
    f.import();
    let new = f.destination();
    let preserved: (Option<String>, String, String) = new
        .query_row(
            "SELECT agent, envelope_v2, digest_v2 FROM event_outbox WHERE event_key='legacy'",
            [],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .unwrap();
    assert_eq!(preserved, (None, "{}".into(), "legacy-digest".into()));
}

#[test]
fn previous_migrator_can_open_the_policy_apply_tables() {
    let f = Fixture::new();
    let descriptor = descriptor(&f.from).unwrap();
    let current = open_sqlite(&descriptor).unwrap();
    current.migrate("plexus", MIGRATIONS).unwrap();
    current
        .with_conn(|conn| {
            conn.execute_batch(
                "INSERT INTO policy_apply_switch(service, enabled) VALUES ('github', 1);",
            )
        })
        .unwrap();
    drop(current);

    let old_schema = MIGRATIONS
        .split_at(MIGRATIONS.iter().position(|m| m.version == 64).unwrap())
        .0;
    let previous = open_sqlite(&descriptor).unwrap();
    previous.migrate("plexus", old_schema).unwrap();
    assert_eq!(
        scalar::<i64>(
            &Connection::open(&f.from).unwrap(),
            "SELECT enabled FROM policy_apply_switch WHERE service='github'"
        ),
        1
    );
}

/// Every table of the current schema is either copied by the import or on the
/// documented exclusion list with a reason, and neither list names a table
/// the schema no longer has. A migration that adds a table fails this until
/// someone decides whether a cutover carries it.
#[test]
fn every_schema_table_is_imported_or_deliberately_excluded() {
    let scratch = crate::test_scratch::Scratch::database("import-table-coverage");
    let store = crate::storage::PlexusStore::open(&crate::storage::plexus_store_descriptor(
        scratch.to_string_lossy().into_owned(),
    ))
    .unwrap();
    // Writes that create SQLite's own bookkeeping tables lazily (for example
    // `sqlite_sequence` on the first AUTOINCREMENT insert).
    store
        .append_audit(&crate::storage::AuditRecord::ceremony(
            "direct", None, None, "coverage", "read", None,
        ))
        .unwrap();
    drop(store);
    let conn = Connection::open(scratch.path()).unwrap();
    let schema: std::collections::BTreeSet<String> = conn
        .prepare("SELECT name FROM sqlite_master WHERE type = 'table'")
        .unwrap()
        .query_map([], |row| row.get(0))
        .unwrap()
        .collect::<rusqlite::Result<_>>()
        .unwrap();
    let excluded: Vec<&str> = EXCLUDED_TABLES.iter().map(|(table, _)| *table).collect();
    let unaccounted: Vec<&String> = schema
        .iter()
        .filter(|table| !TABLES.contains(&table.as_str()) && !excluded.contains(&table.as_str()))
        .collect();
    assert!(
        unaccounted.is_empty(),
        "tables neither imported nor excluded with a reason: {unaccounted:?}"
    );
    let stale: Vec<&&str> = TABLES
        .iter()
        .chain(excluded.iter())
        .filter(|table| !schema.contains(**table))
        .collect();
    assert!(
        stale.is_empty(),
        "listed tables the schema does not have: {stale:?}"
    );
    let both: Vec<&&str> = TABLES
        .iter()
        .filter(|table| excluded.contains(table))
        .collect();
    assert!(
        both.is_empty(),
        "tables both imported and excluded: {both:?}"
    );
    assert!(
        EXCLUDED_TABLES
            .iter()
            .all(|(_, reason)| !reason.trim().is_empty()),
        "every exclusion needs its reason"
    );
}

/// Operator web search limits, the consent-answer cursor, recorded repository
/// ids, the trailing hour's GitHub Actions reservations and the health
/// counters survive the cutover unchanged.
#[test]
fn limits_cursor_repo_ids_quota_and_counters_are_carried() {
    let f = Fixture::new();
    let source = open_sqlite(&descriptor(&f.from).unwrap()).unwrap();
    source.migrate("plexus", MIGRATIONS).unwrap();
    const ROWS: &str = r#"
INSERT INTO web_search_limits (backend, per_caller_per_minute, per_backend_per_minute, updated_at_ms) VALUES ('exa', 3, 30, 1);
INSERT INTO elicitation_answers_cursor (singleton, answers_cursor, updated_at_ms) VALUES (1, 42, 1);
INSERT INTO github_repo_id_cache (repo, repo_id, last_attempt_at_ms, resolved_at_ms) VALUES ('org/repo', 101, 1, 1);
INSERT INTO github_actions_quota (reservation_id, reserved_at_ms, requests) VALUES ('quota-1', 5, 8);
INSERT INTO event_outbox_counters (name, value) VALUES ('dropped_on_delete', 3);
"#;
    source.with_conn(|conn| conn.execute_batch(ROWS)).unwrap();
    drop(source);
    let report = f.import();
    for table in [
        "web_search_limits",
        "elicitation_answers_cursor",
        "github_repo_id_cache",
        "github_actions_quota",
        "event_outbox_counters",
    ] {
        let row = report
            .iter()
            .find(|row| row.table == table)
            .unwrap_or_else(|| panic!("{table} must be carried"));
        assert_eq!((row.read, row.carried), (1, 1), "{table} must be carried");
    }
    let new = f.destination();
    assert_eq!(
        scalar::<i64>(
            &new,
            "SELECT per_backend_per_minute FROM web_search_limits WHERE backend = 'exa'"
        ),
        30
    );
    assert_eq!(
        scalar::<i64>(
            &new,
            "SELECT answers_cursor FROM elicitation_answers_cursor"
        ),
        42
    );
    assert_eq!(
        scalar::<i64>(
            &new,
            "SELECT repo_id FROM github_repo_id_cache WHERE repo = 'org/repo'"
        ),
        101
    );
    assert_eq!(
        scalar::<i64>(
            &new,
            "SELECT requests FROM github_actions_quota WHERE reservation_id = 'quota-1'"
        ),
        8
    );
    assert_eq!(
        scalar::<i64>(
            &new,
            "SELECT value FROM event_outbox_counters WHERE name = 'dropped_on_delete'"
        ),
        3
    );
}

/// A source from before recipient lists had an owner gives every row to the
/// principal that owns the connection, the same backfill the in-place schema
/// migration does.
#[test]
fn recipient_allowlist_without_an_owner_is_given_to_the_connection_owner_on_import() {
    let f = Fixture::new();
    let source = open_sqlite(&descriptor(&f.from).unwrap()).unwrap();
    let before_owner = MIGRATIONS.iter().position(|m| m.version == 48).unwrap();
    source
        .migrate("plexus", &MIGRATIONS[..before_owner])
        .unwrap();
    source
        .with_conn(|conn| {
            conn.execute_batch(
                "INSERT INTO recipient_allowlist VALUES ('c',NULL,'alice@example.com')",
            )
        })
        .unwrap();
    drop(source);
    f.import();
    let new = f.destination();
    assert_eq!(scalar::<i64>(&new, "SELECT COUNT(*) FROM target_rules"), 1);
    assert_eq!(
        scalar::<String>(
            &new,
            "SELECT owner FROM target_rules WHERE connection_id='c' AND value='alice@example.com'"
        ),
        "direct",
        "an owner-less row must be given to the connection's owner"
    );
}

#[test]
fn production_v23_round_trip_dispositions_and_routing() {
    let f = Fixture::new();
    let report = f.import();
    let new = f.destination();
    for row in report {
        let (read, carried, recomputed) = match row.table.as_str() {
            "trigger_subscriptions" => (2, 2, 2),
            // Acknowledged bodies remain dedupe evidence across cutover.
            "trigger_events" => (2, 2, 2),
            "action_requests" => (2, 1, 1),
            "catalog_actions" => (1, 1, 1),
            "reservations" | "binding_tickets" | "audit_journal" => (1, 0, 0),
            // Tables added after generation 23 are absent from this fixture.
            "event_outbox"
            | "connection_labels"
            | "connection_tool_choices"
            | "connection_tool_changes"
            | "local_server_reviews"
            | "label_grants"
            | "label_grant_revocations"
            | "event_outbox_failures"
            | "consent_call_keys"
            | "relay_cursor"
            | "fleet_watch_edits"
            | "fleet_watch_cursors"
            | "fleet_watch_seen"
            | "fleet_watch_local_only"
            | "fleet_watch_sync"
            | "github_app_handle"
            | "github_attested_probe"
            | "github_repo_binding"
            | "policy_apply_switch"
            | "policy_applied"
            | "github_bot_grants_observation"
            | "github_manifest_binding"
            | "github_installation_look"
            | "github_bot_receipt"
            | "pending_write_reconciliations"
            | "write_reconciliation_results"
            | "web_search_limits"
            | "web_search_order"
            | "web_search_allowances"
            | "web_search_allowance_counts"
            | "elicitation_answers_cursor"
            | "github_repo_id_cache"
            | "github_outside_watches"
            | "github_actions_quota"
            | "event_outbox_counters"
            | "web_search_auto_connections"
            | "built_in_connections"
            | "github_key_setups"
            | "github_key_connections"
            | "github_key_watches"
            | "watched_repository_places"
            | "github_app_repositories"
            | "github_app_state"
            | "github_app_watches"
            | "catalog_plugin_installs"
            | "catalog_plugin_pick_offers"
            | "catalog_plugin_pick_offer_packages"
            | "catalog_plugin_retired_tool_names"
            | "plugin_grant_sources"
            | "fleet_guard"
            | "fleet_denies"
            | "fleet_deny_origins"
            | "plugin_accepted_reach"
            | "fleet_retired_agents"
            | "fleet_revoke_requests"
            | "fleet_keep_groups"
            | "fleet_keep"
            | "fleet_keep_cards"
            | "fleet_keep_records"
            | "github_bot_package_decision"
            | "federated_rows"
            | "federated_card_records"
            | "federated_processed_cards"
            | "connector_home_generation"
            | "access_requests"
            | "access_request_askers"
            | "access_asks_off"
            | "access_declines"
            | "access_sign_ins"
            | "access_card_closings"
            | "access_notices"
            | "target_rules"
            | "email_rules"
            | "usage_outbox"
            | "route_fact_outbox"
            | "agent_moves"
            | "agent_move_replies"
            | "agent_move_repositories" => (0, 0, 0),
            _ => (1, 1, 0),
        };
        assert_eq!(
            (row.read, row.carried, row.recomputed),
            (read, carried, recomputed),
            "{}",
            row.table
        );
        assert_eq!(row.read, row.carried + row.scrubbed);
        // The destination migration initializes the sync row. A source from
        // before fleet watching has not had a chance to seed a bucket yet.
        let destination_count = if row.table == "fleet_watch_sync" {
            assert_eq!(
                scalar::<i64>(&new, "SELECT seed_checked FROM fleet_watch_sync"),
                0
            );
            1
        } else {
            i64::try_from(carried).unwrap()
        };
        assert_eq!(
            scalar::<i64>(&new, &format!("SELECT count(*) FROM {}", row.table)),
            destination_count
        );
    }
    let old = Connection::open(&f.from).unwrap();
    for column in [
        "cursor_state",
        "fixed_args",
        "project_id",
        "deliver_to",
        "actor_source_json",
    ] {
        let sql = format!("SELECT {column} FROM trigger_subscriptions WHERE subscription_id='sub'");
        assert_eq!(scalar::<String>(&new, &sql), scalar::<String>(&old, &sql));
    }
    assert_eq!(
        scalar::<String>(&new, "SELECT status FROM app_manifests"),
        "retired"
    );
    assert_eq!(
        scalar::<String>(&new, "SELECT content_hash FROM app_manifests"),
        "manifest-byte-hash"
    );
    assert_eq!(
        scalar::<String>(&new, "SELECT request_id FROM action_requests"),
        "unknown"
    );
    assert_eq!(
        scalar::<String>(
            &new,
            "SELECT event_id FROM trigger_events WHERE event_id='unacked'"
        ),
        "unacked"
    );
    assert_eq!(scalar::<i64>(&old, "SELECT count(*) FROM audit_journal"), 1);
    assert_eq!(
        std::fs::read_dir(f.directory.path())
            .unwrap()
            .filter(|e| e
                .as_ref()
                .unwrap()
                .file_name()
                .to_string_lossy()
                .starts_with(".plexus-import"))
            .count(),
        0
    );
}

#[test]
fn credential_binding_is_byte_identical() {
    let f = Fixture::new();
    f.import();
    let bytes: Vec<u8> = scalar(
        &f.destination(),
        "SELECT credential_binding FROM connections",
    );
    assert_eq!(bytes, CREDENTIAL);
}

#[test]
fn import_refuses_non_revoked_legacy_and_drops_revoked_legacy() {
    for status in ["active", "pending", "degraded", "auth_required", "disabled"] {
        let f = Fixture::new();
        f.mutate_source(&format!(
            "UPDATE connections SET status='{status}',credential_binding=x'00ff804100fe'"
        ));
        let error = import_store(&f.from, &f.to).unwrap_err();
        assert!(error.contains("handle_bindings_removed"), "{error}");
        assert!(error.contains("connection(s) c"), "{error}");
        assert!(
            error.contains("ck plexus-admin rebind-credential"),
            "{error}"
        );
        assert!(!f.to.exists());
    }
    let f = Fixture::new();
    f.mutate_source("UPDATE connections SET status='revoked',credential_binding=x'00ff804100fe'");
    f.import();
    assert_eq!(
        scalar::<Option<Vec<u8>>>(
            &f.destination(),
            "SELECT credential_binding FROM connections"
        ),
        None
    );
}

#[test]
fn stored_hashes_are_jcs_and_not_legacy() {
    let f = Fixture::new();
    f.import();
    let expected = hash(BODY).unwrap();
    let legacy = LEGACY_HASH;
    assert_ne!(
        expected, legacy,
        "fixture must distinguish the canonicalizers"
    );
    let new = f.destination();
    for sql in [
        "SELECT schema_hash FROM catalog_actions",
        "SELECT payload_hash FROM trigger_events",
        "SELECT schema_hash FROM action_requests",
        "SELECT args_hash FROM action_requests",
    ] {
        let actual: String = scalar(&new, sql);
        assert_eq!(actual, expected, "{sql}");
        assert_ne!(actual, legacy, "{sql}");
    }
}

#[test]
fn subscription_repin_matches_its_action_and_probe_return_schema() {
    let f = Fixture::new();
    f.import();
    let new = f.destination();
    let catalog: String = scalar(&new, "SELECT schema_hash FROM catalog_actions");
    assert_eq!(
        scalar::<String>(
            &new,
            "SELECT schema_hash FROM trigger_subscriptions WHERE subscription_id='sub'"
        ),
        catalog
    );
    assert_eq!(
        scalar::<String>(
            &new,
            "SELECT schema_hash FROM trigger_subscriptions WHERE subscription_id='probe'"
        ),
        hash(BODY).unwrap()
    );
}

#[test]
fn missing_action_refuses_and_names_subscription() {
    let f = Fixture::new();
    f.mutate_source("INSERT INTO trigger_subscriptions(subscription_id,principal,connection_id,action,cadence_s,cursor_kind,schema_hash,status,created_at_ms) VALUES ('absent-sub','direct','c','absent',60,'ordered_timestamp','legacy','active',1)");
    let error = import_store(&f.from, &f.to).expect_err("missing action must refuse, never skip");
    assert!(
        error.contains("trigger_subscriptions [absent-sub]") && error.contains("absent"),
        "{error}"
    );
    assert!(!f.to.exists());
}

#[test]
fn invalid_json_and_missing_referents_abort_without_publication() {
    for (sql, name) in [
        (
            "UPDATE catalog_actions SET schema_json='not json'",
            "catalog_actions [direct, c, a]",
        ),
        (
            "UPDATE trigger_events SET payload='not json' WHERE event_id='unacked'",
            "trigger_events [unacked]",
        ),
        (
            "UPDATE action_requests SET args_snapshot='not json' WHERE request_id='unknown'",
            "action_requests [direct, unknown]",
        ),
        (
            "UPDATE grants SET connection_id='absent'",
            "grants [direct, g]",
        ),
        (
            "UPDATE connections SET transport_config='not json'",
            "connections [direct, c]",
        ),
        (
            "UPDATE action_requests SET schema_hash='lost-schema' WHERE request_id='unknown'",
            "action_requests [direct, unknown]",
        ),
        (
            "UPDATE trigger_events SET subscription_id='absent' WHERE event_id='unacked'",
            "trigger_events [unacked]",
        ),
    ] {
        let f = Fixture::new();
        f.mutate_source(sql);
        let error = import_store(&f.from, &f.to).unwrap_err();
        assert!(error.contains(name), "{error}");
        assert!(!f.to.exists());
    }
}

#[test]
fn source_lease_refuses_before_reading_and_existing_destination_is_untouched() {
    let f = Fixture::new();
    let lease = open_sqlite(&descriptor(&f.from).unwrap()).unwrap();
    let error = import_store(&f.from, &f.to).unwrap_err();
    assert!(
        error.to_lowercase().contains("lease") && error.contains("stop the plexus module"),
        "{error}"
    );
    assert!(!f.to.exists());
    drop(lease);
    std::fs::write(&f.to, b"do not overwrite").unwrap();
    assert!(import_store(&f.from, &f.to)
        .unwrap_err()
        .contains("already exists"));
    assert_eq!(std::fs::read(&f.to).unwrap(), b"do not overwrite");
    assert!(import_store(&f.from, &f.from)
        .unwrap_err()
        .contains("already exists"));
}

fn journal_path(f: &Fixture) -> PathBuf {
    f.to.with_file_name(crate::grant_journal::NAME)
}

fn write_revocation(f: &Fixture, id: &str) {
    std::fs::write(
        journal_path(f),
        format!("{{\"principal\":\"direct\",\"grant_id\":\"{id}\",\"revoked_at_ms\":123}}\n"),
    )
    .unwrap();
}

#[test]
fn journal_append_is_durable_before_delete() {
    let f = Fixture::new();
    f.mutate_source("CREATE TRIGGER fail_delete BEFORE DELETE ON grants BEGIN SELECT RAISE(ABORT, 'injected failure after journal sync'); END;");
    let store = crate::storage::PlexusStore::open(&descriptor(&f.from).unwrap()).unwrap();
    assert!(store.revoke_grant("direct", "g").is_err());
    let entries = crate::grant_journal::read(&journal_path(&f)).unwrap();
    assert_eq!(
        entries.len(),
        1,
        "durable append must precede the failing delete"
    );
    assert_eq!(entries[0].grant_id, "g");
    let conn = Connection::open(&f.from).unwrap();
    assert_eq!(scalar::<i64>(&conn, "SELECT count(*) FROM grants"), 1);
    assert_eq!(
        scalar::<i64>(&conn, "SELECT count(*) FROM grant_revocations"),
        0
    );
    conn.execute_batch("DROP TRIGGER fail_delete").unwrap();
    assert!(store.revoke_grant("direct", "g").unwrap());
    assert_eq!(scalar::<i64>(&conn, "SELECT count(*) FROM grants"), 0);
    assert_eq!(
        scalar::<i64>(&conn, "SELECT count(*) FROM grant_revocations"),
        1
    );
    assert_eq!(
        crate::grant_journal::read(&journal_path(&f)).unwrap().len(),
        2
    );
}

#[test]
fn journal_import_reapplies_revocation() {
    let f = Fixture::new();
    write_revocation(&f, "g");
    let report = f.import();
    let conn = f.destination();
    assert_eq!(scalar::<i64>(&conn, "SELECT count(*) FROM grants"), 0);
    assert_eq!(
        scalar::<i64>(&conn, "SELECT count(*) FROM grant_revocations"),
        1
    );
    let grants = report.iter().find(|s| s.table == "grants").unwrap();
    assert_eq!((grants.carried, grants.scrubbed), (0, 1));
}

#[test]
fn cross_directory_import_carries_source_and_destination_revocations() {
    let f = Fixture::new();
    write_revocation(&f, "g");
    let destination = crate::test_scratch::Scratch::directory("import-revocations");
    let journal = destination.join(crate::grant_journal::NAME);
    crate::grant_journal::ensure(&journal).unwrap();
    crate::grant_journal::append(
        &journal,
        &crate::grant_journal::Revocation {
            principal: "direct".into(),
            grant_id: "destination-only".into(),
            revoked_at_ms: 2,
        },
    )
    .unwrap();
    let to = destination.join("store.db");
    import_store(&f.from, &to).unwrap();
    let conn = Connection::open(&to).unwrap();
    assert_eq!(scalar::<i64>(&conn, "SELECT count(*) FROM grants"), 0);
    let entries = crate::grant_journal::read(&journal).unwrap();
    assert!(entries.iter().any(|entry| entry.grant_id == "g"));
    assert!(entries
        .iter()
        .any(|entry| entry.grant_id == "destination-only"));
    assert_eq!(
        crate::grant_journal::read(&journal_path(&f)).unwrap().len(),
        1,
        "source journal is not modified"
    );
}

#[test]
fn journal_malformed_import_leaves_target_untouched() {
    let f = Fixture::new();
    write_revocation(&f, "g");
    use std::io::Write;
    std::fs::OpenOptions::new()
        .append(true)
        .open(journal_path(&f))
        .unwrap()
        .write_all(b"not json\n")
        .unwrap();
    let before = std::fs::read(&f.from).unwrap();
    let journal = std::fs::read(journal_path(&f)).unwrap();
    let entries_before = std::fs::read_dir(f.directory.path()).unwrap().count();
    let error = import_store(&f.from, &f.to).unwrap_err();
    assert!(error.contains("line 2"), "{error}");
    assert!(!f.to.exists(), "absent target must remain absent");
    assert_eq!(std::fs::read(&f.from).unwrap(), before);
    assert_eq!(std::fs::read(journal_path(&f)).unwrap(), journal);
    assert_eq!(
        std::fs::read_dir(f.directory.path()).unwrap().count(),
        entries_before
    );
}

#[test]
fn journal_absent_grant_is_harmless() {
    let f = Fixture::new();
    write_revocation(&f, "missing");
    f.import();
    assert_eq!(
        scalar::<i64>(&f.destination(), "SELECT count(*) FROM grants"),
        1
    );
}

#[test]
fn journal_fresh_open_creates_empty_file() {
    let f = Fixture::new();
    let store = crate::storage::PlexusStore::open(&descriptor(&f.to).unwrap()).unwrap();
    assert_eq!(std::fs::read(journal_path(&f)).unwrap(), b"");
    drop(store);
}

#[test]
fn journal_canonical_restore_reapplies_before_serving() {
    let f = Fixture::new();
    write_revocation(&f, "g");
    let store = crate::storage::PlexusStore::open(&descriptor(&f.from).unwrap()).unwrap();
    let conn = Connection::open(&f.from).unwrap();
    assert_eq!(scalar::<i64>(&conn, "SELECT count(*) FROM grants"), 0);
    assert_eq!(
        scalar::<i64>(&conn, "SELECT count(*) FROM grant_revocations"),
        1
    );
    drop(store);
    let reopened = crate::storage::PlexusStore::open(&descriptor(&f.from).unwrap()).unwrap();
    assert_eq!(
        scalar::<i64>(&conn, "SELECT count(*) FROM grant_revocations"),
        1
    );
    drop(reopened);
}

#[test]
fn journal_malformed_canonical_restore_leaves_database_unchanged() {
    let f = Fixture::new();
    std::fs::write(journal_path(&f), b"bad\n").unwrap();
    let before = std::fs::read(&f.from).unwrap();
    let error = crate::storage::PlexusStore::open(&descriptor(&f.from).unwrap())
        .err()
        .expect("must refuse malformed journal");
    assert!(error.to_string().contains("line 1"));
    assert_eq!(std::fs::read(&f.from).unwrap(), before);
}

#[test]
fn journal_absent_or_empty_open_takes_no_write_fence() {
    for empty_file in [false, true] {
        let f = Fixture::new();
        // The copy already completed its migration. Only journal replay is
        // allowed to write the fence when it is opened again.
        drop(crate::storage::PlexusStore::open(&descriptor(&f.from).unwrap()).unwrap());
        std::fs::remove_file(journal_path(&f)).unwrap();
        f.mutate_source("UPDATE cortexkit_fence SET epoch=98 WHERE id=0");
        Connection::open_with_flags(&f.from, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)
            .unwrap()
            .execute("VACUUM INTO ?1", [f.to.to_str().unwrap()])
            .unwrap();
        assert!(!journal_path(&f).exists());
        if empty_file {
            std::fs::write(journal_path(&f), b"").unwrap();
        }
        // A database copy keeps its fence epoch (98). Opening a store with no
        // revocations to replay must write nothing, so that epoch must still
        // read 98 afterwards: any fenced write stamps the writer's own epoch.
        let store = crate::storage::PlexusStore::open(&descriptor(&f.to).unwrap())
            .expect("opening without revocations must not take the write fence");
        let conn = f.destination();
        assert_eq!(
            scalar::<i64>(&conn, "SELECT epoch FROM cortexkit_fence WHERE id=0"),
            98
        );
        assert_eq!(scalar::<i64>(&conn, "SELECT count(*) FROM grants"), 1);
        assert_eq!(std::fs::read(journal_path(&f)).unwrap(), b"");
        drop(conn);
        drop(store);
        // Prove the epoch check above can fail: a real fenced write on the same
        // copy succeeds (the store raises a copied lease past the database's
        // epoch on open) and moves the epoch past 98.
        let raw = open_sqlite(&descriptor(&f.to).unwrap()).unwrap();
        raw.with_conn_fenced(|_| Ok(()))
            .expect("a fenced write on a copied store succeeds");
        drop(raw);
        let conn = f.destination();
        assert!(
            scalar::<i64>(&conn, "SELECT epoch FROM cortexkit_fence WHERE id=0") > 98,
            "a fenced write must move the copied epoch, or the check above proves nothing"
        );
    }
}

#[test]
fn cutover_keeps_receipt_approvals_and_unreconcilable_deleted_handle_results() {
    let f = Fixture::new();
    let source = open_sqlite(&descriptor(&f.from).unwrap()).unwrap();
    source.migrate("plexus", MIGRATIONS).unwrap();
    source.with_conn(|conn|conn.execute_batch("INSERT INTO github_bot_receipt(agent_id,request_nonce,request_fingerprint,state,action_request_id,created_at,updated_at) VALUES ('agent','nonce','fingerprint','pending_approval','approval',1,1); INSERT INTO write_reconciliation_results(principal,request_id,acting_principal,connection_id,action,status,reason,updated_at_ms) VALUES ('reserved:aft','orphan','reserved:aft','','github.issue_create','unreconcilable','reconciliation_class_missing',1);")).unwrap();
    drop(source);
    f.import();
    let destination = f.destination();
    assert_eq!(scalar::<i64>(&destination,"SELECT COUNT(*) FROM action_requests WHERE request_id='approval' AND reconciliation_status IS NULL"),1,"a carried pending receipt must retain its approval row");
    assert_eq!(scalar::<i64>(&destination,"SELECT COUNT(*) FROM write_reconciliation_results WHERE request_id='orphan' AND connection_id=''"),1,"deleted-handle results must not abort the cutover");
}

#[test]
fn schema_82_import_omits_retired_gmail_tables_and_keeps_reconcilable_requests() {
    let f = Fixture::new();
    let source = open_sqlite(&descriptor(&f.from).unwrap()).unwrap();
    let before_removal = MIGRATIONS.iter().position(|m| m.version == 82).unwrap();
    assert_eq!(
        source
            .migrate("plexus", &MIGRATIONS[..=before_removal])
            .unwrap()
            .recorded,
        82
    );
    source
        .with_conn(|conn| {
            conn.execute(
                "UPDATE action_requests SET terminal_args_snapshot='{}' WHERE request_id='unknown'",
                [],
            )
        })
        .unwrap();
    drop(source);
    let report = f.import();
    for table in ["gmail_accounts", "sent_text", "sent_text_settings"] {
        assert!(!report.iter().any(|row| row.table == table), "{table}");
    }
    let new = f.destination();
    assert_eq!(
        scalar::<i64>(
            &new,
            "SELECT count(*) FROM sqlite_master WHERE name IN ('gmail_accounts', 'sent_text', 'sent_text_settings')"
        ),
        0
    );
    assert_eq!(
        scalar::<String>(
            &new,
            "SELECT args_snapshot FROM action_requests WHERE request_id='unknown' AND reconciliation_status='outcome_unknown'"
        ),
        BODY
    );
}
