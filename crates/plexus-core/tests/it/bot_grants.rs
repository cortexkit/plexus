use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use plexus_core::credentials::{
    CkcredRouteError, CkcredRoutePeer, PolicyTokenFailure, PolicyTokenMode,
};
use plexus_core::github::{
    agent_policy::bot_grants::{decode_active, ActiveBotGrants, WatchNotice},
    manifest_binding::wire::{Failure, GrantsProposal},
};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{fs, path::Path};

fn fixtures() -> &'static Path {
    Path::new(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/bot-grants-switch-v1"
    ))
}

fn sample(name: &str) -> Value {
    serde_json::from_slice(&fs::read(fixtures().join(name)).unwrap()).unwrap()
}

#[test]
fn producer_samples_match_the_pinned_sha256sums() {
    let sums = fs::read_to_string(fixtures().join("SHA256SUMS")).unwrap();
    assert_eq!(
        format!("{:x}", Sha256::digest(&sums)),
        "52edc31c1ecdb6a4d67a5c218e3ea1599fa4ba677642a7e2be0068a56e849af4"
    );
    assert_eq!(sums.lines().count(), 56);
    for line in sums.lines() {
        let (expected, file) = line.split_once("  ").unwrap();
        assert_eq!(
            format!(
                "{:x}",
                Sha256::digest(fs::read(fixtures().join(file)).unwrap())
            ),
            expected,
            "{file}"
        );
    }
}

#[test]
fn producer_snapshots_and_notices_use_the_exact_wire_shapes() {
    assert!(matches!(
        decode_active(sample("bot-grants-active-policy.json")),
        Ok(ActiveBotGrants::Policy)
    ));
    let ActiveBotGrants::Grants {
        generation,
        bindings,
    } = decode_active(sample("bot-grants-active-grants.json")).unwrap()
    else {
        panic!("expected grants mode")
    };
    assert_eq!(generation, 1);
    assert_eq!(bindings.len(), 1);
    assert_eq!(bindings[0].agent, "agent_example_a");
    assert_eq!(bindings[0].identity, "github_app:plex-alfonso");
    assert_eq!(bindings[0].resources, ["org/r"]);
    for (name, generation) in [("switch", 1), ("use", 2), ("revoke", 3)] {
        let notice = WatchNotice::decode(sample(&format!("bot-grants-watch-{name}.json"))).unwrap();
        assert_eq!(notice.generation, Some(generation));
        assert_eq!(notice.seq, generation + 1);
    }
    for bad in [
        json!({"result":{"mode":"policy","generation":null}}),
        json!({"result":{"mode":"policy","generation":0,"bindings":null}}),
        json!({"result":{"mode":"policy","generation":null,"bindings":[]}}),
        json!({"result":{"mode":"future","generation":null,"bindings":null}}),
        json!({"result":{"mode":"grants","generation":1,"bindings":[],"unknown":true}}),
        json!({"result":["policy",null,null]}),
    ] {
        assert!(decode_active(bad.clone()).is_err(), "{bad}");
    }
    for resources in [
        json!(["Org/x"]),
        json!(["org/z", "org/a"]),
        json!(["org/a", "org/a"]),
        json!(["org/a/b"]),
    ] {
        let mut bad = sample("bot-grants-active-grants.json");
        bad["result"]["bindings"][0]["resources"] = resources;
        assert!(decode_active(bad.clone()).is_err(), "{bad}");
    }
    let mut bad = sample("bot-grants-watch-switch.json");
    bad["bindings"] = json!([]);
    assert!(WatchNotice::decode(bad).is_err());
}

#[test]
fn producer_proposal_replies_and_vault_owned_card_decode() {
    for (name, card) in [("pending", None), ("filed", Some("grant-card-1"))] {
        assert_eq!(
            GrantsProposal::decode(sample(&format!("proposal-{name}.json"))).unwrap(),
            GrantsProposal::Pending {
                proposal_id: "00000000000000000000000000".into(),
                grant_id: "00000000000000000000000000000000".into(),
                card_id: card.map(str::to_owned)
            }
        );
    }
    assert_eq!(
        GrantsProposal::decode(sample("proposal-already-bound.json")),
        Ok(GrantsProposal::AlreadyBound)
    );
    for name in [
        "bound_to_other_agent",
        "holder_not_bound",
        "repository_pending_other_agent",
    ] {
        let Err(Failure::Domain(refusal)) =
            GrantsProposal::decode(sample(&format!("proposal-refused-{name}.json")))
        else {
            panic!("expected a domain refusal: {name}")
        };
        assert_eq!(refusal.code, name);
        assert_eq!(refusal.class, "permanent");
    }
    let mut bad = sample("proposal-pending.json");
    bad["result"].as_object_mut().unwrap().remove("card_id");
    assert_eq!(GrantsProposal::decode(bad), Err(Failure::InvalidReply));

    // This is the vault's outbound card, not a reply that Plexus may file or handle.
    let grant_card = sample("proposal-consent-request.json");
    assert_eq!(grant_card["kind"], "grant");
    let decode = |key| {
        URL_SAFE_NO_PAD
            .decode(grant_card["grant"][key].as_str().unwrap())
            .unwrap()
    };
    let payload_bytes = decode("payload_b64url");
    let payload: Value = serde_json::from_slice(&payload_bytes).unwrap();
    let record: Value = serde_json::from_slice(&decode("record_b64url")).unwrap();
    assert_eq!(payload["kind"], "grant-payload/v2");
    assert_eq!(record["kind"], "fleet-grant/v1");
    assert_eq!(
        record["payload_digest"],
        format!("{:x}", Sha256::digest(&payload_bytes))
    );
    assert_eq!(record["id"], grant_card["dedup_key"]);
    assert_eq!(payload["grant_id"], record["id"]);
}

#[test]
fn producer_once_refusal_is_permanent_and_keeps_vault_grants_mode() {
    struct Vault;
    impl CkcredRoutePeer for Vault {
        fn call(&self, method: &str, _: Value) -> Result<Value, CkcredRouteError> {
            assert_eq!(method, "credential.policy_token");
            Ok(sample("policy-token-once-refused.json"))
        }
    }
    let failure = Vault
        .policy_token("github_app:plex-alfonso", "comment", "org/r", None, None)
        .unwrap_err();
    assert_eq!(failure.error.mode, PolicyTokenMode::Grants);
    assert_eq!(failure.error.failure, PolicyTokenFailure::ApprovalRequired);
}
