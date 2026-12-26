use std::sync::{Arc, Condvar, Mutex};

use plexus_core::credentials::{
    CkcredCredentialSource, CkcredRouteError, CkcredRoutePeer, CredentialError, CredentialSource,
    PermanentCredentialError,
};
use serde_json::{json, Value};

/// A reply in the vault's real `credential.get_scoped` shape: the same body as
/// `credential.get`, with the token as a JSON array of byte integers, plus the
/// `credential_id` the vault actually resolved (claustrum read_surface.rs and
/// wire-contract-v1 §3). The token is deliberately neither `ghs_`-prefixed nor
/// 40 characters: a vault can serve a much longer, multi-segment token, and
/// plexus must treat the bytes as opaque.
fn vault_reply(credential_id: &str, token: &str) -> Value {
    json!({"result": {
        "payload": token.as_bytes(),
        "expires_at_ms": 3_600_000,
        "record_version": 767,
        "credential_id": credential_id,
    }})
}

const TOKEN: &str = "opaque.test.credential";
const CREDENTIAL_ID: &str = "oauth:test";

#[derive(Default)]
struct Peer {
    calls: Mutex<Vec<(String, Value)>>,
    response: Mutex<Option<Value>>,
    changed: Condvar,
}

impl Peer {
    /// Wait until a 401 report for `credential_id` has reached this peer.
    fn wait_for_401_report(&self, credential_id: &str) {
        let calls = self.calls.lock().unwrap();
        let has_401 = |calls: &Vec<(String, Value)>| {
            calls.iter().any(|(operation, params)| {
                operation == "credential.report_auth_failure"
                    && params["provider_status"] == 401
                    && params["credential_id"] == credential_id
            })
        };
        let (calls, _) = self
            .changed
            .wait_timeout_while(calls, crate::bounded::HANG_GUARD, |calls| !has_401(calls))
            .unwrap();
        assert!(
            has_401(&calls),
            "known 401 report must reach the vault peer"
        );
    }
}

impl CkcredRoutePeer for Peer {
    fn call(&self, operation: &str, params: Value) -> Result<Value, CkcredRouteError> {
        self.calls.lock().unwrap().push((operation.into(), params));
        self.changed.notify_all();
        Ok(self
            .response
            .lock()
            .unwrap()
            .clone()
            .unwrap_or_else(|| vault_reply(CREDENTIAL_ID, TOKEN)))
    }
}

#[test]
fn scoped_credential_reports_401_but_not_403() {
    let peer = Arc::new(Peer::default());
    let source = CkcredCredentialSource::new(peer.clone());
    source.report_id_auth_failure(CREDENTIAL_ID, 766, 403);
    source.report_id_auth_failure(CREDENTIAL_ID, 767, 401);
    // The report queue is ordered. Once the unrelated report arrives, the
    // vault has seen every report queued for the test credential.
    const BARRIER_ID: &str = "oauth:report-barrier";
    source.report_id_auth_failure(BARRIER_ID, 1, 401);
    peer.wait_for_401_report(BARRIER_ID);
    let calls = peer.calls.lock().unwrap();
    assert_eq!(
        calls
            .iter()
            .filter(|(name, params)| name == "credential.report_auth_failure"
                && params["credential_id"] == CREDENTIAL_ID)
            .map(|(_, params)| params.clone())
            .collect::<Vec<_>>(),
        [json!({"credential_id": CREDENTIAL_ID, "record_version": 767, "provider_status": 401})],
        "only the 401 may be reported to the vault, never the 403"
    );
}

#[test]
fn scoped_read_decodes_the_vault_byte_array_and_refuses_an_access_token_string() {
    let peer = Arc::new(Peer::default());
    let source = CkcredCredentialSource::new(peer.clone());
    assert_eq!(
        source.get_by_id(CREDENTIAL_ID).unwrap().payload(),
        TOKEN.as_bytes()
    );
    *peer.response.lock().unwrap() = Some(json!({"result": {
        "credential_id": CREDENTIAL_ID,
        "access_token": "ghs_invented",
        "expires_at_ms": 3_600_000
    }}));
    assert_eq!(
        source.get_by_id(CREDENTIAL_ID),
        Err(CredentialError::Permanent(
            PermanentCredentialError::Corrupt
        ))
    );
}

#[test]
fn scoped_read_rejects_a_different_resolved_credential() {
    let peer = Arc::new(Peer::default());
    let source = CkcredCredentialSource::new(peer.clone());
    *peer.response.lock().unwrap() = Some(vault_reply("oauth:other", TOKEN));
    assert_eq!(
        source.get_by_id(CREDENTIAL_ID),
        Err(CredentialError::Permanent(
            PermanentCredentialError::Corrupt
        ))
    );
}
