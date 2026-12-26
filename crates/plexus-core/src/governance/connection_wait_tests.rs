//! Calls that wait behind another call on the same connection are judged again
//! when the wait ends. Each test holds the connection's real pooled entry,
//! starts a call, changes something once that call is waiting, and then
//! releases the entry, so nothing depends on timing.

use super::*;
use crate::mcp_remote::{McpRemoteConfig, McpRemoteTransport};
use crate::rest_api::{RestConfig, RestTransport};
use crate::test_http::KeepAliveServer;
use std::sync::atomic::{AtomicI64, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

type Waiting<T> = GovernanceEngine<StubCredentialSource, T>;

/// A transport that keeps one pooled entry per connection.
trait Pooled: Transport {
    fn while_busy<R>(&self, work: impl FnOnce(&dyn Fn() -> bool) -> R) -> R;
}

impl Pooled for RestTransport {
    fn while_busy<R>(&self, work: impl FnOnce(&dyn Fn() -> bool) -> R) -> R {
        self.while_busy_for_test("connection", work)
    }
}

impl Pooled for McpRemoteTransport {
    fn while_busy<R>(&self, work: impl FnOnce(&dyn Fn() -> bool) -> R) -> R {
        self.while_busy_for_test("connection", work)
    }
}

/// A vendor that answers every request and counts them all, handshakes
/// included.
struct Vendor {
    server: KeepAliveServer,
    requests: Arc<AtomicUsize>,
}

impl Vendor {
    fn start() -> Self {
        let requests = Arc::new(AtomicUsize::new(0));
        let seen = Arc::clone(&requests);
        let server = KeepAliveServer::start(Duration::from_secs(60), move |raw| {
            seen.fetch_add(1, Ordering::SeqCst);
            let body: Value = raw
                .split_once("\r\n\r\n")
                .and_then(|(_, body)| serde_json::from_str(body).ok())
                .unwrap_or_default();
            let (status, reply) = match body["method"].as_str() {
                Some("server/discover") => ("404 Not Found", String::new()),
                Some("notifications/initialized") => ("202 Accepted", String::new()),
                Some("initialize") => (
                    "200 OK",
                    json!({"jsonrpc":"2.0","id":body["id"],"result":{}}).to_string(),
                ),
                Some("tools/call") => (
                    "200 OK",
                    json!({"jsonrpc":"2.0","id":body["id"],
                        "result":{"content":[{"type":"text","text":"done"}]}})
                    .to_string(),
                ),
                _ => ("200 OK", json!({"id":"sent"}).to_string()),
            };
            format!(
                "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{reply}",
                reply.len()
            )
        });
        Self { server, requests }
    }

    fn url(&self) -> String {
        format!("http://{}", self.server.address())
    }

    fn requests(&self) -> usize {
        self.requests.load(Ordering::SeqCst)
    }

    fn rest(&self) -> RestTransport {
        let operation = serde_json::from_value(json!({
            "method":"POST", "path":"/items", "args_schema":{"type":"object"}
        }))
        .unwrap();
        RestTransport::new(
            RestConfig::new(self.url()).with_actions([("write_item".into(), operation)].into()),
        )
    }

    fn mcp(&self) -> McpRemoteTransport {
        McpRemoteTransport::for_test("connection", McpRemoteConfig::new(self.url()))
    }
}

/// `engine`'s store and credentials over a pooled transport.
fn over<T: Pooled>(engine: &Engine, transport: T) -> Waiting<T> {
    GovernanceEngine::new(
        Arc::clone(engine.store()),
        Arc::clone(engine.credential_source()),
        Arc::new(transport),
    )
}

/// Start `call` while the connection is busy, run `change` once it is waiting
/// for the connection, then free the connection and return the call's answer.
fn change_while_waiting<T: Pooled, R: Send>(
    engine: &Waiting<T>,
    vendor: &Vendor,
    call: impl FnOnce() -> R + Send,
    change: impl FnOnce(),
) -> R {
    std::thread::scope(|scope| {
        let call = engine.transport().while_busy(|waiting| {
            let call = scope.spawn(call);
            let deadline = Instant::now() + crate::bounded::HANG_GUARD;
            while !waiting() {
                assert!(
                    !call.is_finished(),
                    "the call ended without waiting for the busy connection"
                );
                assert!(Instant::now() < deadline, "the call never reached the pool");
                std::thread::yield_now();
            }
            change();
            assert_eq!(vendor.requests(), 0, "nothing leaves while waiting");
            call
        });
        call.join().unwrap()
    })
}

fn code(outcome: &DispatchOutcome) -> &str {
    match &outcome.outcome {
        TransportOutcome::NotSent { code, .. } => code,
        other => panic!("the call was not refused: {other:?}"),
    }
}

fn reservation_status(store: &PlexusStore, reservation: &Reservation) -> String {
    store
        .reservation("direct", &reservation.reservation_id)
        .unwrap()
        .unwrap()
        .status
}

fn refused_after<T: Pooled>(transport: impl Fn(&Vendor) -> T, change: fn(&PlexusStore)) {
    let vendor = Vendor::start();
    let engine = over(&fixture(false, "allow"), transport(&vendor));
    let store = engine.store();
    let reservation = engine.authorize(call(&["a@example.test"])).unwrap();
    let outcome = change_while_waiting(
        &engine,
        &vendor,
        || engine.revalidate_and_dispatch(&reservation),
        || {
            assert_eq!(
                reservation_status(store, &reservation),
                "dispatched",
                "the claim must have passed before the change"
            );
            change(store);
        },
    );
    assert_eq!(outcome.transmission, TransmissionState::NotSent);
    assert_eq!(code(&outcome), "aborted_stale_authorization");
    assert_eq!(vendor.requests(), 0);
    assert_eq!(reservation_status(store, &reservation), "invalidated");
    let rows: Vec<_> = store
        .list_audit("direct")
        .unwrap()
        .into_iter()
        .filter(|row| row.gate.as_deref() == Some("dispatch"))
        .collect();
    assert_eq!(rows.len(), 1, "{rows:?}");
    assert_eq!(rows[0].decision, "deny");
    assert_eq!(rows[0].reason_code, "aborted_stale_authorization");
    assert_eq!(rows[0].outcome.as_deref(), Some("not_sent"));
}

fn revoke_grant(store: &PlexusStore) {
    assert!(store.revoke_grant("direct", "grant").unwrap());
}

fn disable_connection(store: &PlexusStore) {
    assert!(store.revoke_connection("direct", "connection").unwrap());
}

#[test]
fn a_write_whose_grant_is_revoked_while_it_waits_is_not_sent() {
    refused_after(Vendor::rest, revoke_grant);
    refused_after(Vendor::mcp, revoke_grant);
}

#[test]
fn a_write_whose_connection_is_disabled_while_it_waits_is_not_sent() {
    refused_after(Vendor::rest, disable_connection);
    refused_after(Vendor::mcp, disable_connection);
}

fn waits_past<T: Pooled>(
    transport: impl Fn(&Vendor) -> T,
    grant_expires_in: Option<i64>,
) -> (DispatchOutcome, usize) {
    let vendor = Vendor::start();
    let now = Arc::new(AtomicI64::new(crate::storage::now_ms()));
    let clock = Arc::clone(&now);
    let engine = over(&fixture(false, "allow"), transport(&vendor))
        .with_clock(Arc::new(move || clock.load(Ordering::SeqCst)));
    if let Some(expires_in) = grant_expires_in {
        let expires_at = now.load(Ordering::SeqCst) + expires_in;
        engine.store().sql_for_test(|conn| {
            conn.execute("UPDATE grants SET expires_at=?1", [expires_at])?;
            Ok(())
        });
    }
    let reservation = engine.authorize(call(&["a@example.test"])).unwrap();
    let outcome = change_while_waiting(
        &engine,
        &vendor,
        || engine.revalidate_and_dispatch(&reservation),
        || {
            now.fetch_add(RESERVATION_TTL_MS + 1, Ordering::SeqCst);
        },
    );
    (outcome, vendor.requests())
}

/// The reservation's own window is for claiming it. A claimed call that waits
/// longer than that still goes out, unless its grant ended meanwhile.
#[test]
fn a_write_with_unchanged_authority_goes_out_after_a_long_wait() {
    let (rest, rest_requests) = waits_past(Vendor::rest, None);
    assert_eq!(rest.transmission, TransmissionState::Sent, "{rest:?}");
    assert_eq!(rest_requests, 1);
    let (mcp, mcp_requests) = waits_past(Vendor::mcp, None);
    assert_eq!(mcp.transmission, TransmissionState::Sent, "{mcp:?}");
    assert!(mcp_requests > 0);

    let (expired, requests) = waits_past(Vendor::rest, Some(RESERVATION_TTL_MS));
    assert_eq!(code(&expired), "aborted_stale_authorization");
    assert_eq!(requests, 0);
}

fn grant(id: &str, kind: &str) -> GrantInput {
    GrantInput {
        grant_id: id.into(),
        principal: "direct".into(),
        connection_id: "connection".into(),
        grantee_principal: "direct".into(),
        risk_ceiling: "write".into(),
        action_selectors: vec!["write_item".into()],
        authority_kind: kind.into(),
        expires_at: None,
    }
}

/// The person is not asked again for a call that never went out. The approval
/// alone authorizes nothing: the retry needs a valid grant of its own.
#[test]
fn a_refused_waiting_write_leaves_its_approval_for_an_authorized_retry() {
    // The arguments are cleared when the claim consumes the approval, so the undo
    // must also bring them back. Only a request that an older version stored for a
    // card with a stored preview keeps them.
    for temporary_preview in [false, true] {
        let vendor = Vendor::start();
        let engine = over(&fixture(false, "ask_first"), vendor.rest());
        let store = engine.store();
        store
            .insert_grant(&grant("admin", "connection_admin"))
            .unwrap();
        let request = call(&["a@example.test"]);
        let Err(Denial::ActionRequestCreated { request_id: id }) =
            engine.authorize(request.clone())
        else {
            panic!("the call must be held for approval");
        };
        if !temporary_preview {
            store.sql_for_test(|conn| {
                conn.execute_batch("UPDATE action_requests SET transient_preview_refiles=NULL")
            });
        }
        let approval = || store.action_request("direct", &id).unwrap().unwrap();
        let outcome = change_while_waiting(
            &engine,
            &vendor,
            || engine.approve_request("direct", &id, "direct").unwrap(),
            || {
                assert_eq!(approval().status, "consumed");
                assert_eq!(approval().args_snapshot.is_null(), temporary_preview);
                revoke_grant(store);
            },
        );
        assert_eq!(code(&outcome), "aborted_stale_authorization");
        assert_eq!(approval().status, "approved");
        assert_eq!(approval().args_snapshot, request.args);

        let retry = || engine.authorize(request.clone().approved_from(id.clone()));
        assert!(
            matches!(retry(), Err(Denial::Grant(_))),
            "an approval must not stand in for the revoked grant"
        );
        assert_eq!(vendor.requests(), 0);
        assert_eq!(approval().status, "approved");

        store
            .insert_grant(&grant("new-grant", AUTHORITY_INVOKE))
            .unwrap();
        let sent = engine.revalidate_and_dispatch(&retry().unwrap());
        assert_eq!(sent.transmission, TransmissionState::Sent, "{sent:?}");
        assert_eq!(vendor.requests(), 1);
        assert_eq!(approval().status, "consumed");
        assert_eq!(
            retry(),
            Err(Denial::Policy(PolicyDenial::ApprovalConsumed)),
            "a sent approval stays spent"
        );
    }
}

#[test]
fn a_target_denied_while_its_approved_write_waits_retires_the_approval() {
    let vendor = Vendor::start();
    let fixture = fixture(true, "ask_first");
    let engine = over(&fixture, vendor.rest());
    let store = engine.store();
    store
        .insert_grant(&grant("admin", "connection_admin"))
        .unwrap();
    let Err(Denial::ActionRequestCreated { request_id: id }) =
        engine.authorize(call(&["a@example.test"]))
    else {
        panic!("the call must be held for approval");
    };
    let outcome = change_while_waiting(
        &engine,
        &vendor,
        || engine.approve_request("direct", &id, "direct").unwrap(),
        || {
            add(
                &fixture,
                RuleHolder::Module,
                RuleEffect::Deny,
                email(TargetScope::Exact, "a@example.test"),
            );
        },
    );
    assert_eq!(code(&outcome), TARGET_DENIED_CODE);
    assert_eq!(vendor.requests(), 0);
    let approval = store.action_request("direct", &id).unwrap().unwrap();
    assert_eq!(approval.status, "consumed");
    assert_eq!(
        approval.scope_outcome.as_deref(),
        Some("not_run:target_denied")
    );
}

#[test]
fn a_github_bot_write_whose_policy_changes_while_it_waits_is_not_sent() {
    let vendor = Vendor::start();
    let (fixture, seams) = facade_test_engine();
    fixture.credential_source().set_default_response(
        crate::credentials::StubCredentialResponse::Success {
            payload: b"token".to_vec(),
            expires_at_ms: None,
            record_version: 1,
        },
    );
    let engine = over(&fixture, vendor.rest()).with_governance_seams(seams.clone());
    let reservation = claimed_facade_reservation(
        &engine,
        &seams,
        "waiting-nonce",
        "worker",
        crate::storage::now_ms(),
    );
    let attempted = || {
        engine
            .store()
            .github_receipt("agent-a", "waiting-nonce")
            .unwrap()
            .unwrap()
            .effects[0]
            .dispatch_attempted_at
    };
    let outcome = change_while_waiting(
        &engine,
        &vendor,
        || engine.revalidate_and_dispatch(&reservation),
        || {
            assert!(attempted().is_some(), "the write is marked before it waits");
            seams.0.lock().unwrap().module_effect = Some("block".into());
        },
    );
    assert_eq!(code(&outcome), "stale_authority{policy_changed}");
    assert_eq!(vendor.requests(), 0);
    assert_eq!(attempted(), None, "a retry must not find a possible send");
}
