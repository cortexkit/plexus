//! Approvals restarts while a call waits for its card and loses what the card
//! showed. Filing the card again rings the person's phone, so it happens only
//! while the caller still waits for the call.

use super::*;
use crate::bounded::{recv_within, HANG_GUARD};
use plexus_core::consent_card::{
    ConsentCards, ElicitationCallError, ElicitationRoute, CONSENT_AWAIT, CONSENT_REQUEST,
    OPTION_APPROVE, PREVIEW_UNAVAILABLE,
};
use plexus_core::scope::{ScopeDescription, ScopeReadError, ScopeReader, ScopeStatus};
use std::sync::{Condvar, Mutex};
use std::time::Duration;

/// Holds the wait for the first card until the test restarts it, and then
/// answers that the card is gone. Every later card is allowed at once.
#[derive(Default)]
struct RestartingApprovals {
    filed: Mutex<Vec<Value>>,
    waits: Mutex<bool>,
    restarted: Mutex<bool>,
    restart: Condvar,
}

impl RestartingApprovals {
    fn restart(&self) {
        *self.restarted.lock().unwrap() = true;
        self.restart.notify_all();
    }
}

impl ElicitationRoute for RestartingApprovals {
    fn supports_transient_preview(&self) -> bool {
        true
    }

    fn call_scoped(
        &self,
        _: &CallScope,
        operation: &str,
        params: Value,
        _: Duration,
    ) -> Result<Value, ElicitationCallError> {
        if operation == CONSENT_REQUEST {
            let mut filed = self.filed.lock().unwrap();
            filed.push(params);
            return Ok(json!({"elicitation_id": format!("card-{}", filed.len())}));
        }
        let id = params["elicitation_id"].as_str().unwrap();
        let first = id == "card-1";
        if first && operation == CONSENT_AWAIT {
            *self.waits.lock().unwrap() = true;
            let restarted = self.restarted.lock().unwrap();
            let (restarted, _) = self
                .restart
                .wait_timeout_while(restarted, HANG_GUARD, |restarted| !*restarted)
                .unwrap();
            assert!(*restarted, "the test never restarted Approvals");
        }
        let filed = self.filed.lock().unwrap();
        let card = &filed[id.strip_prefix("card-").unwrap().parse::<usize>().unwrap() - 1];
        let preview = plexus_core::jcs::canonicalize(&card["transient_preview"]).unwrap();
        let mut record = json!({"elicitation_id": id, "kind": "consent",
            "args_digest": card["args_digest"], "requester_ref": card["requester_ref"],
            "preview_digest": plexus_core::jcs::sha256_hex(&preview)});
        if first {
            record["state"] = json!("withdrawn");
            record["withdrawn_reason"] = json!(PREVIEW_UNAVAILABLE);
        } else {
            record["state"] = json!("answered");
            record["answered_choice_id"] = json!(OPTION_APPROVE);
        }
        Ok(record)
    }
}

struct Live(CallScope);

impl ScopeReader for Live {
    fn describe(&self, _: &str, _: &str) -> Result<ScopeDescription, ScopeReadError> {
        Ok(ScopeDescription {
            parent: None,
            expires_at_ms: None,
            status: ScopeStatus::Live,
            owner_synced: true,
            owner_configured: true,
            live: Some(self.0.clone()),
        })
    }
}

fn frame(kind: FrameType, corr: u64, body: Vec<u8>) -> Frame {
    Frame::build(kind, wire::control_flags(), 1, 1, corr, body).unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_lost_card_is_filed_again_only_while_the_caller_waits() {
    for (label, leaves, cards) in [
        ("waits", None, 2),
        ("cancels", Some(FrameType::Cancel), 1),
        ("route-closes", Some(FrameType::Goodbye), 1),
    ] {
        let mut fixture = crate::withdraw_tests::Fixture::new(&format!("lost-card-{label}"));
        let approvals = Arc::new(RestartingApprovals::default());
        fixture.cards = Arc::new(ConsentCards::new(approvals.clone()));
        // Only a tool from a server's own list has a preview that can be lost.
        let manifest = plexus_core::ingest_value(json!({
            "schema_version": 1, "key": "held_service", "name": "Held service",
            "description": "A server-listed test connector", "tools": "from_server",
            "reuse_path": "mcp_direct", "reuse_rationale": "test fixture", "tier": "S1",
            "transport": {"kind": "mcp_remote", "url": "https://example.invalid/mcp"},
            "auth": {"mode": "none"}, "credential_bindings": [],
            "resource_filters": {"required": [], "optional": [], "write_enabling": []},
            "actions_baseline": [],
            "defaults": {"ask_first_risk": ["write"], "rate_limit": {"calls_per_min": 60}},
            "availability": "ga"
        }))
        .unwrap();
        fixture
            .store
            .upsert_manifest(plexus_core::storage::CATALOG_PRINCIPAL, &manifest)
            .unwrap();
        rusqlite::Connection::open(fixture.path.path())
            .unwrap()
            .execute(
                "UPDATE connections SET app_key='held_service' WHERE connection_id='conn-held'",
                [],
            )
            .unwrap();
        let scope =
            CallScope::from_stamp(&crate::consent_test_support::worker_stamp("worker-7", 4));
        let mut runtime = fixture.runtime();
        runtime.engine = runtime
            .engine
            .with_scope_reader(Arc::new(Live(scope.clone())));
        fixture
            .transport
            .set_response(plexus_core::MockResponse::Success(json!({"results": []})));
        let state = Arc::new(ModuleState {
            health: Arc::new(health::HealthState::new()),
            runtime,
        });
        let routes = Arc::new(RouteBindings::new());
        let aft = Principal::Reserved {
            module_id: "aft".into(),
        };
        routes.insert_scoped(1, 1, aft, Some(scope)).unwrap();
        let (writer, mut replies) = mpsc::channel(4);
        let call = json!({"name": "invoke", "call_key": "held-1", "arguments": {
            "op": "call", "connection": "conn-held", "action": "search",
            "args": {"query": "held query"}}});
        let call = frame(FrameType::Request, 7, serde_json::to_vec(&call).unwrap());
        handle_frame(call, &writer, &state, &routes).await.unwrap();
        tokio::time::timeout(HANG_GUARD, async {
            while !*approvals.waits.lock().unwrap() {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .unwrap_or_else(|_| panic!("{label}: the call never waited for its card"));

        if let Some(kind) = leaves {
            let leave = frame(kind, 7, Vec::new());
            handle_frame(leave, &writer, &state, &routes).await.unwrap();
        }
        approvals.restart();
        let reply = recv_within(replies.recv(), HANG_GUARD, label).await;
        let body: Value = serde_json::from_slice(&reply.body).unwrap();
        assert_eq!(
            approvals.filed.lock().unwrap().len(),
            cards,
            "{label}: {body}"
        );
        assert_eq!(
            fixture.transport.requests().len(),
            cards - 1,
            "{label}: {body}"
        );
    }
}
