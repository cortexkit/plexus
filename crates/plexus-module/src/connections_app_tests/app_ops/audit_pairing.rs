use super::*;
use subc_protocol::scope::ScopeStatus;
use subc_protocol::session::{ModuleControlRequestFromModule, ModuleControlResponseToModule};

#[tokio::test]
async fn audit_names_the_live_pairing_but_never_treats_it_as_a_local_agent() {
    let scratch = Scratch::database("app-audit-pairing");
    let mut rig = Rig::with_store(crate::test_fixtures::open_file_store(&scratch));
    rig.bind(Some("alfonso-desktop")).await;
    seed_app(rig.state.store(), "direct", SHARED);
    let bind = paired_bind("fed-computer", "computer");
    let stamp = &bind["scope"];
    let attrs = &stamp["attributes"]["federated"];
    let fingerprint = attrs["peer_fingerprint"].as_str().unwrap();
    let live_pairing = attrs["pairing_id"].as_str().unwrap();
    let peer = attrs["peer_name"].as_str().unwrap();
    let db = rusqlite::Connection::open(&scratch).unwrap();
    for (time, pairing) in [(1, live_pairing), (2, "old-pairing")] {
        db.execute("INSERT INTO audit_journal (ts,principal,actor,acting_principal,agent_id,peer_fingerprint,pairing_id,connection_id,action,decision,reason_code,gate)
            VALUES (?1,'direct','direct','direct','agent-a',?2,?3,'shared','send','deny','policy_blocked','policy')",
            (time, fingerprint, pairing)).unwrap();
    }
    assert_eq!(
        body(&rig.call(AUDIT, json!({"agent_id":"agent-a"})).await),
        json!({"entries":[],"next_cursor":null})
    );
    let id = rig.request(17, 3, json!({"method":AUDIT})).await;
    let expected = [
        format!("fed-base:{fingerprint}:{live_pairing}"),
        format!("fed-base:{fingerprint}:old-pairing"),
    ];
    let mut looked_up = Vec::new();
    for _ in 0..2 {
        let query = bounded::recv_within(
            rig.replies.recv(),
            std::time::Duration::from_secs(5),
            "audit pairing lookup",
        )
        .await;
        assert_eq!(
            (query.header.channel, query.header.ty),
            (0, FrameType::Request)
        );
        let ModuleControlRequestFromModule::ScopeDescribe { owner, scope_ref } =
            serde_json::from_slice(&query.body).unwrap()
        else {
            panic!("expected scope.describe")
        };
        assert_eq!(
            owner,
            Principal::Reserved {
                module_id: "callosum".into()
            }
        );
        looked_up.push(scope_ref);
        // Even a live response cannot name the previously replaced pairing.
        let response = ModuleControlResponseToModule::ScopeDescribe {
            status: ScopeStatus::Live,
            scope_epoch: Some(2),
            daemon_incarnation: "fixture".into(),
            owner_synced: true,
            owner_configured: true,
            scope: Some(serde_json::from_value(stamp.clone()).unwrap()),
        };
        let reply = Frame::build_with_version(
            query.header.ver,
            FrameType::Response,
            wire::control_flags(),
            0,
            0,
            query.header.corr,
            serde_json::to_vec(&response).unwrap(),
        )
        .unwrap();
        assert!(rig.routes.control_replies.complete(reply));
    }
    looked_up.sort();
    assert_eq!(looked_up, expected);
    let page = body(&rig.frame(id).await);
    assert_eq!(page["entries"][0]["holder_name"], "a paired computer");
    assert_eq!(page["entries"][1]["holder_name"], peer);
}
