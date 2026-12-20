use super::tests::{count, process_cpu_ms, store};
use super::*;

#[test]
fn outbox_health_depth_matches_old_pending_predicate() {
    for seed in [42_u64, 719, 24_049, 65_537] {
        let store = store();
        store
            .inner
            .with_conn_fenced(|conn| {
                let mut marker = conn.prepare(
                    "INSERT INTO event_outbox (event_key,event_id,event_name,repo_id,repo,
                        created_at_ms,published_at_ms,envelope_v2,published_v2_at_ms)
                     VALUES (?1,?2,'github_issue_changed',101,'acme/repo',?3,?4,?5,?6)",
                )?;
                let mut failure =
                    conn.prepare("INSERT INTO event_outbox_failures VALUES (?1,?2,1,'seed')")?;
                let mut rng = seed;
                for i in 0..512 {
                    // Cover every state combination, then vary its frequency by seed.
                    rng = rng.wrapping_mul(6364136223846793005).wrapping_add(1);
                    let state = if i < 32 { i } else { (rng >> 59) as i32 };
                    let key = format!("key-{i}");
                    marker.execute(rusqlite::params![
                        key,
                        format!("event-{i}"),
                        i64::from(i - 256),
                        (state & 1 != 0).then_some(1),
                        (state & 2 != 0).then_some("{}"),
                        (state & 4 != 0).then_some(1),
                    ])?;
                    for (flag, version) in [(8, 1), (16, 2)] {
                        if state & flag != 0 {
                            failure.execute((&key, version))?;
                        }
                    }
                }
                // Legacy SQLite rows can have NULL keys or non-integer timestamps.
                for event_id in ["null-a", "null-b"] {
                    marker.execute(rusqlite::params![
                        None::<String>,
                        event_id,
                        f64::NEG_INFINITY,
                        None::<i64>,
                        "{}",
                        None::<i64>,
                    ])?;
                }
                Ok(())
            })
            .unwrap();
        let old_depth: i64 = store
            .inner
            .with_read(|conn| {
                conn.query_row(
                    &format!("SELECT COUNT(*) FROM event_outbox o WHERE {PENDING_NOTICE}"),
                    [],
                    |row| row.get(0),
                )
            })
            .unwrap();
        assert_eq!(
            store.event_outbox_health().unwrap().depth,
            old_depth,
            "seed {seed}"
        );
    }
}

#[test]
fn outbox_health_depth_seeks_both_pending_indexes() {
    let store = store();
    let plan = store
        .inner
        .with_read(|conn| {
            conn.prepare(&format!("EXPLAIN QUERY PLAN {PENDING_NOTICE_COUNT}"))?
                .query_map([PENDING_NOTICE_BEGIN], |r| r.get::<_, String>(3))?
                .collect::<rusqlite::Result<Vec<_>>>()
        })
        .unwrap();
    assert!(
        !plan.iter().any(|step| step.starts_with("SCAN o")),
        "pending depth must not scan outbox history: {plan:?}"
    );
    for version in [1, 2] {
        assert!(
            plan.iter().any(|step| step.contains(&format!(
                "SEARCH o USING INDEX idx_event_outbox_pending_v{version}"
            ))),
            "pending depth must seek its v{version} partial index: {plan:?}"
        );
    }
}

#[test]
#[ignore = "measurement: production-scale outbox health queries"]
fn measure_event_outbox_health_at_production_scale() {
    let store = store();
    store
        .inner
        .with_conn_fenced(|conn| {
            conn.execute_batch(
                "WITH RECURSIVE n(i) AS (VALUES(0) UNION ALL SELECT i+1 FROM n WHERE i<199)
                 INSERT INTO trigger_subscriptions
                     (subscription_id, principal, connection_id, action, cadence_s,
                      cursor_kind, schema_hash, status, created_at_ms)
                 SELECT printf('sub-%d',i), 'direct', 'c', 'list_issues', 300,
                     'sorted_head', 'hash', CASE WHEN i%5=0 THEN 'retired' ELSE 'active' END, 0
                 FROM n;
                 WITH RECURSIVE n(i) AS (VALUES(1) UNION ALL SELECT i+1 FROM n WHERE i<250000)
                 INSERT INTO trigger_events
                     (event_id, principal, connection_id, subscription_id, vendor_event_id,
                      payload_hash, payload, kind, observed_at_ms, created_at_ms, event_key)
                 SELECT printf('eid-%x',(i*2246822519)%4294967296), 'direct', 'c',
                     printf('sub-%d',i%200), CAST(i AS TEXT), 'hash',
                     json_object('body',hex(zeroblob(256))), 'event', i, i,
                     printf('%064x',(i*2654435761)%4294967296) FROM n;
                 INSERT INTO event_outbox
                     (event_key,event_id,event_name,repo_id,repo,created_at_ms,published_at_ms,
                      body_v1,envelope_v2,digest_v2,published_v2_at_ms)
                 SELECT event_key,event_id,'github_issue_changed',101,'acme/repo',created_at_ms,
                     CASE WHEN created_at_ms NOT IN (1,3,4,6,7,9,10,12) THEN 1 END,
                     payload, CASE WHEN created_at_ms%10!=9 OR created_at_ms<=12 THEN payload END,
                     -- A stored v2 body always has its digest, and a row without v2
                     -- has neither (only a hub row whose v2 didn't fit keeps the digest alone).
                     CASE WHEN created_at_ms%10!=9 OR created_at_ms<=12 THEN 'digest' END, CASE WHEN created_at_ms NOT IN (2,3,5,6,7,8,11,12)
                         AND (created_at_ms%10!=9 OR created_at_ms<=12) THEN 1 END
                 FROM trigger_events;
                 INSERT INTO trigger_events
                     (event_id,principal,connection_id,subscription_id,vendor_event_id,
                      payload_hash,payload,kind,observed_at_ms,created_at_ms,event_key)
                 SELECT event_id||'-overlap',principal,connection_id,
                     printf('sub-%d',(created_at_ms+1)%200),vendor_event_id,payload_hash,
                     payload,kind,observed_at_ms,created_at_ms,event_key
                 FROM trigger_events WHERE created_at_ms%99=0;
                 INSERT INTO event_outbox_failures
                 SELECT event_key,1,1,'seed' FROM event_outbox WHERE created_at_ms IN (4,6,7,10,12)
                 UNION ALL
                 SELECT event_key,2,1,'seed' FROM event_outbox WHERE created_at_ms IN (5,7,8,11);
                 INSERT INTO event_outbox_counters VALUES ('dropped_on_unsubscribe',7),
                     ('dropped_on_delete',8),('orphaned_markers',9),
                     ('repository_identity_changed',10),('relay_drop_invalid_payload',11);",
            )
        })
        .unwrap();
    assert_eq!(count(&store, "event_outbox"), 250_000);
    assert_eq!(count(&store, "trigger_events"), 252_525);
    assert_eq!(count(&store, "trigger_subscriptions"), 200);
    assert_eq!(count(&store, "event_outbox_failures"), 9);

    let health = store.event_outbox_health().unwrap();
    assert_eq!(health.depth, 6);
    assert_eq!(store.outbox_overlapping_key_rows().unwrap(), 2020);
    store
        .inner
        .with_read(|conn| {
            let old_pending = format!("SELECT COUNT(*) FROM event_outbox o WHERE {PENDING_NOTICE}");
            let measure = |name, sql: &str, params: &[&dyn rusqlite::ToSql], expected| {
                median_outbox_query(name, || {
                    assert_eq!(
                        conn.query_row(sql, params, |r| r.get::<_, i64>(0)).unwrap(),
                        expected
                    );
                });
            };
            measure("depth before", &old_pending, &[], 6);
            measure(
                "depth after",
                PENDING_NOTICE_COUNT,
                &[&PENDING_NOTICE_BEGIN],
                6,
            );
            measure("overlap (unchanged)", OVERLAPPING_KEY_ROWS, &[], 2020);
            for (name, value) in [
                ("dropped_on_unsubscribe", 7),
                ("dropped_on_delete", 8),
                ("orphaned_markers", 9),
                ("repository_identity_changed", 10),
            ] {
                measure(name, OUTBOX_COUNTER_VALUE, &[&name], value);
            }
            median_outbox_query("relay_drops", || {
                let drops = conn
                    .prepare(RELAY_DROP_COUNTERS)
                    .unwrap()
                    .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
                    .unwrap()
                    .collect::<rusqlite::Result<_>>()
                    .unwrap();
                assert_eq!(health.relay_drops, drops);
            });
            Ok(())
        })
        .unwrap();
}

fn median_outbox_query(name: &str, mut work: impl FnMut()) {
    work();
    let mut wall = [0; 9];
    let mut cpu = [0; 9];
    for (wall, cpu) in wall.iter_mut().zip(&mut cpu) {
        let cpu_before = process_cpu_ms();
        let start = std::time::Instant::now();
        work();
        *wall = start.elapsed().as_micros();
        *cpu = process_cpu_ms()
            .zip(cpu_before)
            .map_or(0, |(after, before)| after - before);
    }
    wall.sort_unstable();
    cpu.sort_unstable();
    println!(
        "outbox health {name}: median wall={}us cpu={}ms",
        wall[4], cpu[4]
    );
}
