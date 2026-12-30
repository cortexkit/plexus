use super::*;
use crate::test_scratch::Scratch;
use cortexkit_store_types::{Isolation, StorageBackend, StorageDescriptor};
use rusqlite::{params, Connection};
use serde_json::{json, Value};

fn fixture() -> (Scratch, PlexusStore, Connection) {
    let scratch = Scratch::database("invoke-audit");
    let descriptor = StorageDescriptor {
        module_id: "plexus".into(),
        storage_namespace: "invoke-audit".into(),
        isolation: Isolation::Module,
        backend: StorageBackend::Sqlite {
            path: scratch.to_string_lossy().into_owned(),
        },
    };
    let store = crate::test_scratch::open_store(&descriptor).unwrap();
    let db = Connection::open(scratch.as_ref()).unwrap();
    (scratch, store, db)
}

fn page(store: &PlexusStore, filter: InvokeAuditFilter<'_>) -> InvokeAuditPage {
    store
        .invoke_audit_rows("owner", filter)
        .unwrap()
        .render(&InvokeAuditNames::default())
}

#[test]
fn selects_invoke_decisions_and_names_only_their_stamped_holders() {
    let (_scratch, store, db) = fixture();
    db.execute_batch(
        "INSERT INTO connections (principal,connection_id,app_key,status,created_at_ms,updated_at_ms)
            VALUES ('owner','mail','mail-app','active',1,1), ('other','deleted','wrong-app','active',1,1);
         INSERT INTO app_manifests (principal,key,schema_version,content_hash,manifest_json,ingested_at_ms)
            VALUES ('system','mail-app',1,'hash','{\"name\":\"Work Mail\",\"actions_baseline\":[{\"name\":\"send\",\"words\":{\"to\":\"send mail\",\"does\":\"sends mail\"}}]}',1);
         INSERT INTO catalog_actions (principal,connection_id,name,title,schema_json,schema_hash,risk,severity,status,first_seen_at_ms,last_seen_at_ms)
            VALUES ('owner','mail','send','Send mail','{}','hash','write','S2','active',1,1);
         INSERT INTO audit_journal (ts,principal,actor,acting_principal,agent_id,peer_fingerprint,pairing_id,connection_id,action,decision,reason_code,gate,request_id,args_redaction_summary,rule_id)
            VALUES (1,'owner','other','other','agent-1',NULL,NULL,'mail','send','deny','new_code','policy','attempt-1',NULL,'plxr_deleted'),
                   (2,'owner','other','other','agent-1','fingerprint','pair-1','mail','send','deny','policy_blocked','policy','attempt-2',NULL,NULL),
                   (3,'owner','other','other',NULL,'fingerprint','pair-removed','mail','read','allow','credential_resolved','credential','attempt-3',NULL,NULL),
                   (4,'owner','other','other',NULL,NULL,NULL,'deleted','send','allow','credential_resolved','credential','attempt-4','args_hash:x recipients:[\"b@example.test\",\"a@example.test\"]',NULL),
                   (5,'other','owner','owner','agent-1',NULL,NULL,'mail','send','allow','credential_resolved','credential','attempt-5',NULL,NULL);"
    ).unwrap();
    for gate in [
        "ceremony",
        "web_search",
        "code_search",
        "diagnostic",
        "github_resolver",
        "dispatch",
        "decision_plane",
    ] {
        assert!(!INVOKE_GATES.contains(&gate), "{gate}");
        db.execute("INSERT INTO audit_journal (ts,principal,actor,acting_principal,connection_id,action,decision,reason_code,gate,request_id)
                    VALUES (6,'owner','owner','owner','mail','send','allow','credential_resolved',?1,'non-invoke')", [gate]).unwrap();
    }
    db.execute("INSERT INTO audit_journal (ts,principal,actor,acting_principal,action,decision,reason_code,gate,outcome)
                VALUES (7,'owner','owner','owner','github.search','deny','repository_unbound','resolver','not_sent')", []).unwrap();
    let rows = store
        .invoke_audit_rows("owner", InvokeAuditFilter::default())
        .unwrap();
    assert_eq!(rows.agent_ids(), BTreeSet::from(["agent-1"]));
    assert_eq!(rows.pairing_keys().len(), 2);
    let result = rows.render(&InvokeAuditNames {
        agents: BTreeMap::from([("agent-1".into(), "Cedar\n\u{202e} Doe".into())]),
        pairings: BTreeMap::from([(("fingerprint".into(), "pair-1".into()), "Juniper".into())]),
    });
    assert_eq!(
        result.entries.iter().map(|e| e.ts).collect::<Vec<_>>(),
        [4, 3, 2, 1]
    );
    let [module, former_peer, peer, agent] = result.entries.as_slice() else {
        unreachable!()
    };
    assert_eq!(
        (
            &module.connection_label[..],
            &module.action_label[..],
            &module.holder_name[..]
        ),
        ("deleted", "send", "calls made without a Fonso")
    );
    assert_eq!(
        serde_json::to_value(&module.targets).unwrap(),
        json!([
            {"kind":"email", "value":"a@example.test", "rule_id":null},
            {"kind":"email", "value":"b@example.test", "rule_id":null}
        ])
    );
    assert_eq!(former_peer.holder_name, "a paired computer");
    assert_eq!(peer.holder_name, "Juniper");
    assert_eq!(agent.holder_name, "Cedar   Doe");
    assert_eq!(
        (&agent.connection_label[..], &agent.action_label[..]),
        ("Work Mail", "Send mail")
    );
    assert_eq!(agent.title, "Send mail");
    assert_eq!(peer.title, "Send mail");
    assert_eq!(former_peer.title, "Read");
    assert_eq!(module.title, "Send");
    assert_eq!(agent.reason, "Stopped by a safety check (new_code)");
    assert_eq!(agent.rule_id.as_deref(), Some("plxr_deleted"));
    assert_eq!(agent.outcome, "no outcome recorded");
    assert!(agent.request_id.is_none());

    let [module, former_peer, peer, agent] =
        [module, former_peer, peer, agent].map(|entry| serde_json::to_value(entry).unwrap());
    assert_eq!(module["holder"], json!({"kind":"module"}));
    assert_eq!(former_peer["holder"], json!({"kind":"paired"}));
    assert_eq!(peer["holder"], json!({"kind":"paired"}));
    assert_eq!(
        agent["holder"],
        json!({"kind":"agent","agent_id":"agent-1"})
    );
    assert_eq!(module["verdict_code"], "allowed");
    assert_eq!(peer["verdict_code"], "refused");
    assert_eq!(peer["reason_code"], "policy_blocked");
    assert_eq!(agent["reason_code"], "new_code");
    assert_eq!(agent.get("outcome_code"), Some(&Value::Null));
    assert_eq!(
        agent["words"],
        json!({"to":"send mail","does":"sends mail"})
    );
    assert_eq!(agent["title"], "Send mail");
    assert_eq!(peer["title"], "Send mail");
    assert_eq!(former_peer["title"], "Read");
    assert_eq!(module["title"], "Send");
    assert!(former_peer.get("words").is_none());

    let result = page(
        &store,
        InvokeAuditFilter {
            connection_id: Some("mail"),
            agent_id: Some("agent-1"),
            ..Default::default()
        },
    );
    assert_eq!(result.entries.len(), 1);
    assert_eq!(result.entries[0].holder_name, "a Fonso (agent-1)");
    assert!(page(
        &store,
        InvokeAuditFilter {
            connection_id: Some("deleted"),
            agent_id: Some("agent-1"),
            ..Default::default()
        }
    )
    .entries
    .is_empty());
}

/// Catches a call whose result is never shown, because the clock was set back
/// between the decision and the sending.
#[test]
fn a_result_from_before_the_decision_is_found() {
    for (back_ms, expected) in [(30_000, "succeeded"), (90_000, "no outcome recorded")] {
        let (_scratch, store, db) = fixture();
        let decided = 1_000_000;
        db.execute_batch(&format!(
            "INSERT INTO action_requests (principal,request_id,connection_id,action,args_snapshot,schema_hash,requester,status,expires_at,created_at_ms,claimed_request_id)
                VALUES ('owner','held','mail','send','{{}}','hash','owner','consumed',10,1,'claim');
             INSERT INTO audit_journal (ts,principal,actor,acting_principal,connection_id,action,decision,reason_code,gate,request_id,held_request_id,outcome)
                VALUES ({decided},'owner','owner','owner','mail','send','allow','credential_resolved','credential','direct',NULL,NULL),
                       ({decided},'owner','owner','owner','mail','send','deny','action_request_created','policy','attempt','held',NULL),
                       ({sent},'owner','owner','owner','mail','send','allow','sent','dispatch','direct',NULL,'succeeded'),
                       ({sent},'owner','owner','owner','mail','send','allow','sent','dispatch','claim',NULL,'succeeded');",
            sent = decided - back_ms,
        ))
        .unwrap();
        let entries = page(&store, InvokeAuditFilter::default()).entries;
        assert_eq!(entries.len(), 2);
        for entry in entries {
            assert_eq!(
                entry.outcome, expected,
                "{back_ms} ms: {}",
                entry.reason_code
            );
        }
    }
}

#[test]
fn joins_held_and_direct_outcomes_by_their_distinct_attempt_ids() {
    let (_scratch, store, db) = fixture();
    db.execute_batch(
        "INSERT INTO action_requests (principal,request_id,connection_id,action,args_snapshot,schema_hash,requester,status,expires_at,created_at_ms,claimed_request_id,settled_outcome)
            VALUES ('owner','held','conn','send','{}','hash','owner','consumed',10,1,'claim','not_sent'),
                   ('owner','legacy-held','conn','send','{}','hash','owner','consumed',10,1,'legacy-claim',NULL),
                   ('other','no-local-hold','conn','send','{}','hash','other','consumed',10,1,'claim','completed');
         INSERT INTO audit_journal (ts,principal,actor,acting_principal,connection_id,action,decision,reason_code,gate,request_id,held_request_id,outcome)
            VALUES (1,'owner','owner','owner','conn','send','deny','action_request_created','policy','attempt-1','held',NULL),
                   (2,'owner','owner','owner','conn','send','deny','action_request_created','policy','attempt-2','held',NULL),
                   (3,'owner','owner','owner','conn','send','deny','action_request_created','policy','attempt-3','legacy-held',NULL),
                   (4,'owner','owner','owner','conn','send','deny','consent_unavailable','policy','attempt-4','no-local-hold',NULL),
                   (5,'owner','owner','owner','conn','send','allow','credential_resolved','credential','direct',NULL,NULL),
                   (6,'owner','owner','owner','conn','send','deny','policy_blocked','policy','direct',NULL,NULL),
                   (7,'owner','owner','owner','conn','send','allow','x','dispatch','claim',NULL,'completed'),
                   (8,'owner','owner','owner','conn','send','allow','x','dispatch','legacy-claim',NULL,NULL),
                   (9,'other','other','other','conn','send','allow','x','dispatch','legacy-claim',NULL,'completed'),
                   (10,'owner','owner','owner','conn','send','allow','x','dispatch','legacy-claim',NULL,'unknown'),
                   (11,'owner','owner','owner','conn','send','allow','x','dispatch','legacy-claim',NULL,'completed'),
                   (12,'owner','owner','owner','conn','send','allow','x','dispatch','direct',NULL,'failed'),
                   (13,'owner','owner','owner','conn','send','allow','x','dispatch','direct',NULL,'completed'),
                   (14,'owner','owner','owner','conn','send','allow','x','dispatch','attempt-4',NULL,'completed');"
    ).unwrap();
    let entries = page(&store, InvokeAuditFilter::default()).entries;
    let actual: Vec<_> = entries
        .iter()
        .rev()
        .map(|e| (e.request_id.as_deref(), e.outcome.as_str()))
        .collect();
    assert_eq!(
        actual,
        [
            (Some("held"), "not_sent"),
            (Some("held"), "not_sent"),
            (Some("legacy-held"), "unknown"),
            (Some("no-local-hold"), "no outcome recorded"),
            (None, "failed"),
            (None, "no outcome recorded"),
        ]
    );
    let held = serde_json::to_value(&entries[5]).unwrap();
    assert_eq!(held["verdict"], "Allowed");
    assert_eq!(held["verdict_code"], "allowed");
    assert_eq!(held["reason_code"], "approved_by_person");
    assert_eq!(held["outcome_code"], "not_sent");
    let allowed = serde_json::to_value(&entries[1]).unwrap();
    assert_eq!(allowed["outcome_code"], "failed");
}

#[test]
fn bounded_fields_fit_an_entry_without_targets() {
    // Control bytes take six JSON bytes per character; display labels use
    // printable characters and can take up to four UTF-8 bytes per character.
    let id = "\u{1}".repeat(LABEL_CHARS);
    let label = "🪶".repeat(LABEL_CHARS);
    let mut entry = InvokeAuditEntry {
        journal_id: i64::MIN,
        ts: i64::MIN,
        holder: AuditHolder::Agent {
            agent_id: id.clone(),
        },
        holder_name: label.clone(),
        connection_label: label.clone(),
        action_label: label.clone(),
        title: label.clone(),
        words: Some(ActionWords {
            to: label.clone(),
            does: label,
        }),
        verdict_code: "refused",
        verdict: "Held for approval",
        reason_code: id.clone(),
        reason: reason(&id),
        targets: Vec::new(),
        targets_omitted: usize::MAX,
        rule_id: Some(id.clone()),
        card_ref: Some(id.clone()),
        request_id: Some(id.clone()),
        outcome_code: Some(id.clone()),
        outcome: id,
    };
    let bytes = json_bytes(&entry);
    assert!(bytes <= ENTRY_BYTES, "{bytes} bytes with no targets");
    assert_eq!(entry.fit(), bytes);
}

#[test]
fn limits_count_and_serialized_bytes_without_skipping_rows() {
    let (_scratch, store, db) = fixture();
    let oversized: Vec<_> = (0..20)
        .map(|i| {
            json!({
                "kind": "email", "value": format!("{i:02}{}", "\0".repeat(252)), "rule_id": null,
            })
        })
        .collect();
    let summary = format!("args_hash:x targets:{} targets_omitted:7", json!(oversized));
    assert!(summary.len() > 16 * 1024);
    for i in 1..=113 {
        db.execute("INSERT INTO audit_journal (ts,principal,actor,acting_principal,action,decision,reason_code,gate,request_id,args_redaction_summary)
                    VALUES (?1,'owner','owner','owner','send','allow','credential_resolved','credential','test',?2)",
            params![i, ((102..=111).contains(&i) || i == 113).then_some(&summary)]).unwrap();
    }
    let first = page(
        &store,
        InvokeAuditFilter {
            limit: Some(0),
            ..Default::default()
        },
    );
    assert_eq!(first.entries.len(), 1);
    let oversized = &first.entries[0];
    assert_eq!(oversized.ts, 113);
    assert_eq!(oversized.targets.len() + oversized.targets_omitted, 27);
    assert!(oversized.targets_omitted > 7);
    assert!(json_bytes(oversized) <= 16 * 1024);
    let second = page(
        &store,
        InvokeAuditFilter {
            cursor: first.next_cursor,
            limit: Some(1),
            ..Default::default()
        },
    );
    assert_eq!(second.entries[0].ts, 112);

    let mut cursor = None;
    let mut seen = Vec::new();
    loop {
        let results = page(
            &store,
            InvokeAuditFilter {
                cursor,
                limit: Some(100),
                ..Default::default()
            },
        );
        assert!(json_bytes(&results) <= 60 * 1024);
        assert!(!results.entries.is_empty());
        seen.extend(results.entries.iter().map(|e| e.ts));
        if let Some(next) = results.next_cursor {
            assert_ne!(cursor, Some(next));
            assert_eq!(next, results.entries.last().unwrap().journal_id);
            cursor = Some(next);
        } else {
            break;
        }
    }
    assert_eq!(seen, (1..=113).rev().collect::<Vec<_>>());
    let default = page(
        &store,
        InvokeAuditFilter {
            cursor: Some(102),
            ..Default::default()
        },
    );
    assert_eq!(default.entries.len(), 50);
    let clamped = page(
        &store,
        InvokeAuditFilter {
            cursor: Some(102),
            limit: Some(101),
            ..Default::default()
        },
    );
    assert_eq!(clamped.entries.len(), 100);
    assert_eq!(clamped.next_cursor, Some(2));
}

/// The dispatch outcome lookup runs once per listed row. `request_id` has no
/// index, so it must seek by owner and time; a scan of the whole journal per
/// row made one history page take tens of seconds on a 1.2 million row store.
#[test]
fn dispatch_outcome_lookup_seeks_by_owner_and_time() {
    let (_scratch, _store, db) = fixture();
    for (connection, agent) in FILTERS {
        let plan = page_plan(&db, connection, agent);
        assert!(
            plan.iter().any(|line| line.contains(
                "SEARCH sent USING INDEX idx_audit_principal_ts (principal=? AND ts>? AND ts<?)"
            )),
            "{plan:?}"
        );
        assert!(
            !plan.iter().any(|line| line.starts_with("SCAN sent")),
            "{plan:?}"
        );
    }
}

/// A page must stop after its own rows. Sorting first means reading every
/// decision of the owner for fifty of them.
#[test]
fn a_page_walks_an_index_and_sorts_nothing_first() {
    let (_scratch, _store, db) = fixture();
    let one_agent = "SEARCH d USING INDEX idx_audit_agent_decisions (principal=? AND agent_id=? AND journal_id<?)";
    for ((connection, agent), index) in FILTERS.into_iter().zip([
        "SEARCH d USING INDEX idx_audit_decisions (principal=? AND journal_id<?)",
        "SEARCH d USING INDEX idx_audit_connection_decisions (principal=? AND connection_id=? AND journal_id<?)",
        one_agent,
        one_agent,
    ]) {
        let plan = page_plan(&db, connection, agent);
        assert!(plan.iter().any(|line| line == index), "{plan:?}");
        // The two outcome lookups read a few rows of one time span and sort
        // those. A third sort would be the page's own.
        let sorts = plan.iter().filter(|line| line.contains("ORDER BY"));
        assert_eq!(sorts.count(), 2, "the page itself must not sort: {plan:?}");
    }
}

/// The connection and the Fonso of each form of the page's query.
const FILTERS: [(Option<&str>, Option<&str>); 4] = [
    (None, None),
    (Some("mail"), None),
    (None, Some("agent")),
    (Some("mail"), Some("agent")),
];

fn page_plan(db: &Connection, connection: Option<&str>, agent: Option<&str>) -> Vec<String> {
    let text = |value: &str| rusqlite::types::Value::Text(value.into());
    let parameters = [
        text("owner"),
        connection.map_or(rusqlite::types::Value::Null, text),
        agent.map_or(rusqlite::types::Value::Null, text),
        rusqlite::types::Value::Integer(i64::MAX),
        text("system"),
        rusqlite::types::Value::Integer(51),
    ]
    .into_iter()
    .chain(INVOKE_GATES.iter().map(|gate| text(gate)));
    db.prepare(&format!(
        "EXPLAIN QUERY PLAN {}",
        invoke_audit_sql(connection.is_some(), agent.is_some())
    ))
    .unwrap()
    .query_map(rusqlite::params_from_iter(parameters), |row| row.get(3))
    .unwrap()
    .collect::<rusqlite::Result<_>>()
    .unwrap()
}

#[test]
fn dispatch_outcome_is_found_within_its_window_only() {
    let (_scratch, store, db) = fixture();
    let window = DISPATCH_WINDOW_MS;
    db.execute_batch(&format!(
        "INSERT INTO connections (principal,connection_id,app_key,status,created_at_ms,updated_at_ms)
            VALUES ('owner','mail','mail-app','active',1,1);
         INSERT INTO audit_journal (ts,principal,actor,acting_principal,connection_id,action,decision,reason_code,gate,request_id)
            VALUES (1000,'owner','owner','owner','mail','send','allow','credential_resolved','credential','near'),
                   (2000,'owner','owner','owner','mail','send','allow','credential_resolved','credential','late'),
                   (3000,'owner','owner','owner','mail','send','deny','policy_blocked','policy','refused');
         INSERT INTO audit_journal (ts,principal,actor,acting_principal,connection_id,action,decision,reason_code,gate,request_id,outcome)
            VALUES (6000,'owner','owner','owner','mail','send','allow','sent','dispatch','near','succeeded'),
                   ({late},'owner','owner','owner','mail','send','allow','sent','dispatch','late','succeeded'),
                   (3500,'owner','owner','owner','mail','send','allow','sent','dispatch','refused','succeeded');",
        late = 2000 + window + 1,
    ))
    .unwrap();
    let page = serde_json::to_value(page(&store, InvokeAuditFilter::default())).unwrap();
    // A direct call's entry carries no request id; find it by its time.
    let outcome = |request: &str| {
        let ts = match request {
            "near" => 1000,
            "late" => 2000,
            _ => 3000,
        };
        page["entries"]
            .as_array()
            .unwrap()
            .iter()
            .find(|entry| entry["ts"] == ts)
            .unwrap_or_else(|| panic!("no entry for {request}: {page}"))["outcome_code"]
            .clone()
    };
    assert_eq!(outcome("near"), json!("succeeded"), "{page}");
    assert_eq!(outcome("late"), Value::Null, "{page}");
    assert_eq!(outcome("refused"), Value::Null, "{page}");
}

#[test]
fn a_card_without_an_answer_and_a_missing_sign_in_have_their_own_words() {
    for (code, words) in [
        ("consent_expired", "The approval expired"),
        ("approval_expired", "The approval expired"),
        ("consent_withdrawn", "The approval was withdrawn"),
        ("approval_withdrawn", "The approval was withdrawn"),
        ("sign_in_needed", "It needs a sign-in"),
        ("connection_disabled", "The connection is turned off"),
    ] {
        assert_eq!(reason(code), words, "{code}");
    }
}

/// Catches one answered call listed twice, as a question and as a sending, and a
/// question that reads as waiting although its request was cleared long ago.
#[test]
fn an_answered_call_has_one_row() {
    let (_scratch, store, db) = fixture();
    db.execute_batch(
        "INSERT INTO action_requests (principal,request_id,connection_id,action,args_snapshot,schema_hash,requester,status,expires_at,created_at_ms,claimed_request_id,settled_outcome)
            VALUES ('owner','held','mail','send','{}','hash','owner','consumed',10,1,'claim','completed');
         INSERT INTO audit_journal (ts,principal,actor,acting_principal,connection_id,action,decision,reason_code,gate,request_id,held_request_id,outcome)
            VALUES (1,'owner','owner','owner','mail','send','deny','action_request_created','policy','attempt','held',NULL),
                   (2,'owner','owner','owner','mail','send','allow','credential_resolved','credential','claim',NULL,NULL),
                   (2,'owner','owner','owner','mail','send','allow','sent','dispatch','claim',NULL,'completed'),
                   (3,'owner','owner','owner','mail','send','deny','action_request_created','policy','cleared','gone',NULL);",
    )
    .unwrap();
    let entries = page(&store, InvokeAuditFilter::default()).entries;
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].request_id.as_deref(), Some("held"));
    assert_eq!(entries[0].verdict_code, "allowed");
    assert_eq!(entries[0].outcome, "completed");
}

/// Catches a declined call listed twice, as a question and as its end. Without its request only the
/// end says something, so then it stands there.
#[test]
fn a_question_that_ended_without_a_yes_has_one_row() {
    let (_scratch, store, db) = fixture();
    db.execute_batch(
        "INSERT INTO action_requests (principal,request_id,connection_id,action,args_snapshot,schema_hash,requester,status,expires_at,created_at_ms)
            VALUES ('owner','held','mail','send','{}','hash','owner','denied',10,1);
         INSERT INTO audit_journal (ts,principal,actor,acting_principal,connection_id,action,decision,reason_code,gate,request_id,held_request_id)
            VALUES (1,'owner','owner','owner','mail','send','deny','action_request_created','policy','attempt','held'),
                   (2,'owner','person','owner','mail','send','deny','consent_denied','policy','held',NULL);",
    )
    .unwrap();
    let rows = || {
        let entries = page(&store, InvokeAuditFilter::default()).entries;
        let row = |entry: &InvokeAuditEntry| (entry.ts, entry.reason_code.clone());
        entries.iter().map(row).collect::<Vec<_>>()
    };
    assert_eq!(rows(), [(1, "consent_denied".to_owned())]);
    db.execute("DELETE FROM action_requests", []).unwrap();
    assert_eq!(rows(), [(2, "consent_denied".to_owned())]);
}

/// Catches a call that still reads as waiting after its card was answered or ended.
#[test]
fn a_held_call_says_how_its_card_ended() {
    let (_scratch, store, db) = fixture();
    for (status, verdict, reason) in [
        ("pending", "held", "action_request_created"),
        ("approved", "allowed", "approved_by_person"),
        ("consumed", "allowed", "approved_by_person"),
        ("denied", "refused", "consent_denied"),
        ("expired", "refused", "approval_expired"),
        ("cancelled", "refused", "approval_withdrawn"),
    ] {
        db.execute_batch(&format!(
            "DELETE FROM action_requests;
             INSERT INTO action_requests (principal,request_id,connection_id,action,args_snapshot,schema_hash,requester,status,expires_at,created_at_ms)
                VALUES ('owner','{status}','mail','send','{{}}','hash','owner','{status}',10,1);
             INSERT INTO audit_journal (ts,principal,actor,acting_principal,connection_id,action,decision,reason_code,gate,request_id,held_request_id,outcome)
                VALUES (1,'owner','owner','owner','mail','send','deny','action_request_created','policy','attempt','{status}',NULL);",
        ))
        .unwrap();
        let entry = &page(&store, InvokeAuditFilter::default()).entries[0];
        assert_eq!(
            (entry.verdict_code, entry.reason_code.as_str()),
            (verdict, reason),
            "{status}"
        );
    }
}
