use super::*;

#[test]
fn expired_pass_budget_never_dispatches_or_stamps_an_attempt() {
    let (store, engine, transport) = poll_engine(json!({"items":[]}));
    let sub = store
        .subscribe("direct", "connection", "read_action", 30)
        .unwrap()
        .unwrap();
    let cycle = Poller::new(engine).poll_loaded("direct", &sub, Some(std::time::Instant::now()));
    assert!(matches!(cycle, PollCycle::Deferred { reason } if reason == "poll_pass_budget"));
    assert!(transport.requests().is_empty());
    assert_eq!(
        store
            .subscription("direct", &sub.subscription_id)
            .unwrap()
            .unwrap()
            .last_polled_at_ms,
        None
    );
    budget::with_deadline(Some(std::time::Instant::now()), || {
        assert!(CallBudget::new(32).try_take(1).is_none());
    });
}

#[test]
fn mixed_tiebreaker_ids_have_a_transitive_order() {
    let ids = ["2", "02", "10", "1a", "z"];
    for a in ids {
        for b in ids {
            for c in ids {
                if tiebreaker_id_is_greater(a, Some(b)) && tiebreaker_id_is_greater(b, Some(c)) {
                    assert!(
                        tiebreaker_id_is_greater(a, Some(c)),
                        "{a} > {b} > {c} must be transitive"
                    );
                }
            }
        }
    }
}

/// Passes every request to `inner`. While the watched read (`read_action`)
/// is on the wire it records the leg the scheduler sees and then raises the
/// stop flag, standing in for shutdown arriving mid-leg.
struct StopDuringWatchedRead {
    inner: MockTransport,
    stop: Arc<std::sync::atomic::AtomicBool>,
    legs: VendorLegWatch,
    seen_leg: Mutex<Option<LegInFlight>>,
}

impl crate::transport::Transport for StopDuringWatchedRead {
    fn dispatch(
        &self,
        request: crate::transport::TransportRequest,
        credential: &crate::credentials::ResolvedCredential,
    ) -> crate::transport::TransportResponse {
        if request.action == "read_action" {
            *self.seen_leg.lock().unwrap() = self.legs.current();
            self.stop.store(true, Ordering::Relaxed);
        }
        self.inner.dispatch(request, credential)
    }
}

/// An ordered-timestamp issue watch with comment-read actor enrichment, so
/// one poll sends two legs: the watched read, then the actor read.
fn enriched_watch(
    transport: Arc<StopDuringWatchedRead>,
) -> (
    Arc<PlexusStore>,
    GovernanceEngine<StubCredentialSource, StopDuringWatchedRead>,
    String,
) {
    let (store, credentials) = poll_store_with_shape(json!({
        "item_kind": "issue",
        "cursor_kind": "ordered_timestamp",
        "timestamp_field": "updated_at",
        "tiebreaker_id_field": "id",
        "request_constants": {}
    }));
    for (name, schema, schema_hash) in [
        ("issue_read", json!({"type": "object"}), "hash-issue-read"),
        (
            "read_action",
            json!({
                "type": "object",
                "properties": {
                    "owner": {"type": "string"},
                    "repo": {"type": "string"},
                    "since": {"type": "string"}
                }
            }),
            "hash-read-repository",
        ),
    ] {
        store
            .upsert_catalog_action(&CatalogActionInput {
                connection_id: "connection".to_string(),
                principal: "direct".to_string(),
                name: name.to_string(),
                title: Some(name.to_string()),
                schema,
                schema_hash: schema_hash.to_string(),
                risk: "read".to_string(),
                severity: "S2".to_string(),
                ask_first: false,
                status: "active".to_string(),
                quarantine_reason: None,
                reconciliation: None,
            })
            .expect("catalog action");
    }
    let id = store
        .subscribe_with_cursor_state(
            "direct",
            "connection",
            "read_action",
            30,
            &json!({}),
            &json!({"owner": "cortexkit", "repo": "plexus"}),
        )
        .expect("subscribe")
        .expect("subscription")
        .subscription_id;
    store
        .set_subscription_actor_source(
            "direct",
            &id,
            Some(&ActorSource {
                connection_id: "connection".to_string(),
                action: "issue_read".to_string(),
                methods: vec!["get_comments".to_string()],
            }),
        )
        .expect("actor source");
    transport
        .inner
        .set_response(MockResponse::Success(json!({"items": [{
            "id": "issue-17",
            "number": 17,
            "updated_at": "2026-08-20T12:00:00Z",
            "title": "new"
        }]})));
    transport.inner.set_response_for_method(
        "issue_read",
        "get_comments",
        MockResponse::Success(json!([])),
    );
    let engine = GovernanceEngine::new(store.clone(), Arc::new(credentials), transport);
    (store, engine, id)
}

fn stop_transport(stop: &Arc<std::sync::atomic::AtomicBool>) -> Arc<StopDuringWatchedRead> {
    Arc::new(StopDuringWatchedRead {
        inner: MockTransport::default(),
        stop: Arc::clone(stop),
        legs: VendorLegWatch::default(),
        seen_leg: Mutex::new(None),
    })
}

fn sent(transport: &StopDuringWatchedRead, action: &str) -> usize {
    transport
        .inner
        .requests()
        .iter()
        .filter(|request| request.action == action)
        .count()
}

/// A scheduler that is already stopping when a poll reaches its first leg
/// sends nothing: the poll defers without failing, committing, or moving the
/// failure streak.
#[test]
fn a_stopping_scheduler_sends_no_leg_and_commits_nothing() {
    let stop = Arc::new(std::sync::atomic::AtomicBool::new(true));
    let transport = stop_transport(&stop);
    let (store, engine, id) = enriched_watch(Arc::clone(&transport));
    let sub = store.subscription("direct", &id).unwrap().unwrap();
    let cycle = Poller::new(engine).poll_scheduled("direct", &sub, None, &stop, &transport.legs);
    assert_eq!(
        cycle,
        PollCycle::Deferred {
            reason: SCHEDULER_STOPPING.into()
        }
    );
    assert!(transport.inner.requests().is_empty(), "no leg may be sent");
    let after = store.subscription("direct", &id).unwrap().unwrap();
    assert_eq!(after.consecutive_vendor_failures, 0);
    assert_eq!(after.cursor_state, sub.cursor_state);
    assert!(store
        .list_events("direct", None, Some(&id))
        .unwrap()
        .is_empty());
}

/// Stop arriving while the watched read is on the wire lets that read finish,
/// but the actor read after it is never sent, and the items the watched read
/// returned are not committed with an unattributed actor.
#[test]
fn stop_during_the_watched_read_holds_back_the_next_leg_and_commits_nothing() {
    let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let transport = stop_transport(&stop);
    let (store, engine, id) = enriched_watch(Arc::clone(&transport));
    let sub = store.subscription("direct", &id).unwrap().unwrap();
    let cycle = Poller::new(engine).poll_scheduled("direct", &sub, None, &stop, &transport.legs);
    assert_eq!(
        cycle,
        PollCycle::Deferred {
            reason: SCHEDULER_STOPPING.into()
        }
    );
    assert_eq!(
        sent(&transport, "read_action"),
        1,
        "the in-flight read ends"
    );
    assert_eq!(
        sent(&transport, "issue_read"),
        0,
        "the next leg is not sent"
    );
    let after = store.subscription("direct", &id).unwrap().unwrap();
    assert_eq!(after.consecutive_vendor_failures, 0);
    assert_eq!(after.cursor_state, sub.cursor_state);
    assert!(store
        .list_events("direct", None, Some(&id))
        .unwrap()
        .is_empty());
    let seen = transport
        .seen_leg
        .lock()
        .unwrap()
        .clone()
        .expect("leg named in flight");
    assert_eq!(
        (
            seen.purpose.as_str(),
            seen.connection_id.as_str(),
            seen.action.as_str()
        ),
        (
            format!("subscription {id}").as_str(),
            "connection",
            "read_action"
        )
    );
    assert_eq!(
        transport.legs.current(),
        None,
        "the leg clears when it ends"
    );
}

/// Without a stop the same scheduled poll sends both legs and commits.
#[test]
fn a_scheduled_poll_without_stop_sends_every_leg_and_commits() {
    let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let transport = Arc::new(StopDuringWatchedRead {
        inner: MockTransport::default(),
        // A flag nothing reads, so the watched read leaves `stop` alone.
        stop: Arc::new(std::sync::atomic::AtomicBool::new(false)),
        legs: VendorLegWatch::default(),
        seen_leg: Mutex::new(None),
    });
    let (store, engine, id) = enriched_watch(Arc::clone(&transport));
    let sub = store.subscription("direct", &id).unwrap().unwrap();
    let cycle = Poller::new(engine).poll_scheduled("direct", &sub, None, &stop, &transport.legs);
    assert_eq!(
        cycle,
        PollCycle::Completed {
            inserted: 1,
            duplicates: 0
        }
    );
    assert_eq!(sent(&transport, "read_action"), 1);
    assert_eq!(sent(&transport, "issue_read"), 1);
    assert_eq!(
        store.list_events("direct", None, Some(&id)).unwrap().len(),
        1
    );
}
