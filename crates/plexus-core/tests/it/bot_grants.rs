use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use plexus_core::credentials::{CkcredRouteError, CkcredRoutePeer, PolicyTokenFailure};
use plexus_core::github::{
    bot_permissions::vault_view::{decode_active, ActiveBotGrants, ReadFailure, WatchNotice},
    manifest_binding::wire::{BindingsProposal, Failure, GroupsProposal, RepositoryAnswer},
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
        "87762ffbe88c23bba54f4d0f1d5a07639fe46d614505f537ad93c4ce3196fb5b"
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
    // A vault in another mode, or one that doesn't know the call, has no view.
    // Anything else that isn't a view says nothing about it.
    for (reply, failure) in [
        (
            sample("bot-grants-active-policy.json"),
            ReadFailure::NotInGrantsMode,
        ),
        (json!({"code":"unknown_method"}), ReadFailure::Unsupported),
        (
            json!({"result":{"error":{"code":"unsupported_method"}}}),
            ReadFailure::Unsupported,
        ),
        (
            json!({"result":{"error":{"code":"store_error","class":"transient"}}}),
            ReadFailure::Unreadable("store_error".into()),
        ),
        (
            json!({"code":"Not a code: <text>"}),
            ReadFailure::Unreadable("invalid_response".into()),
        ),
    ] {
        assert_eq!(
            decode_active(reply.clone()).unwrap_err(),
            failure,
            "{reply}"
        );
    }
    let ActiveBotGrants {
        generation,
        bindings,
    } = decode_active(sample("bot-grants-active-grants.json")).unwrap();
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
        json!({"result":["policy",null,null]}),
        json!({"result":{"mode":"grants","generation":1,"bindings":[
            ["github", "agent_example_a", "github_app:plex-alfonso", ["org/r"]]
        ]}}),
    ] {
        assert_eq!(
            decode_active(bad.clone()).unwrap_err(),
            ReadFailure::Unreadable("invalid_response".into()),
            "{bad}"
        );
    }
    for resources in [
        json!(["Org/x"]),
        json!(["org/z", "org/a"]),
        json!(["org/a", "org/a"]),
        json!(["org/a/b"]),
    ] {
        let mut bad = sample("bot-grants-active-grants.json");
        bad["result"]["bindings"][0]["resources"] = resources;
        assert_eq!(
            decode_active(bad.clone()).unwrap_err(),
            ReadFailure::Unreadable("invalid_response".into()),
            "{bad}"
        );
    }
}

/// An update of the vault can come before one of Plexus. What it adds must not
/// stop the bots.
#[test]
fn a_newer_vault_may_add_members_and_bots_of_another_service() {
    let mut view = sample("bot-grants-active-grants.json");
    view["added"] = json!(1);
    view["result"]["added"] = json!({"a":1});
    let bindings = view["result"]["bindings"].as_array_mut().unwrap();
    bindings[0]["added"] = json!(true);
    bindings.push(json!({"service":"another","agent":"agent_example_a","account":"x"}));
    let view = decode_active(view).unwrap();
    assert_eq!(view.bindings.len(), 1);
    assert_eq!(view.bindings[0].resources, ["org/r"]);

    let mut notice = sample("bot-grants-watch-switch.json");
    notice["added"] = json!([]);
    assert_eq!(WatchNotice::decode(notice).unwrap().generation, Some(1));

    struct Vault(Value);
    impl CkcredRoutePeer for Vault {
        fn call(&self, _: &str, _: Value) -> Result<Value, CkcredRouteError> {
            Ok(self.0.clone())
        }
    }
    let ask =
        |reply| Vault(reply).policy_token("github_app:plex-alfonso", "comment", "org/r", None);
    let key = json!({"result":{"token":"fixture-token","expires_at_ms":4102444800000_i64,
        "permissions":{},"repositories":[],"mode":"grants","added":1}});
    assert!(ask(key).is_ok());
    let refused = json!({"result":{"added":1,"error":{"code":"grant_not_in_effect",
        "class":"permanent","mode":"grants","added":1}}});
    assert_eq!(
        ask(refused).unwrap_err().error,
        PolicyTokenFailure::NotGiven
    );

    let answer = json!({"result":{"status":"none","added":1,
        "repos":[{"repo":"org/r","status":"already_bound","added":1}]}});
    let answer = BindingsProposal::decode(answer, &["org/r".into()]).unwrap();
    assert_eq!(answer.repositories, [RepositoryAnswer::AlreadyBound]);
}

#[test]
fn producer_refusals_and_vault_owned_card_decode() {
    // A refusal of the whole request has the same shape for one repository
    // and for a list.
    for name in [
        "bound_to_other_agent",
        "holder_not_bound",
        "repository_pending_other_agent",
    ] {
        let reply = sample(&format!("proposal-refused-{name}.json"));
        let Err(Failure::Domain(refusal)) = BindingsProposal::decode(reply, &[]) else {
            panic!("expected a domain refusal: {name}")
        };
        assert_eq!(refusal.code, name);
        assert_eq!(refusal.class, "permanent");
    }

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
fn a_refused_approval_proof_reads_as_a_missing_approval() {
    struct Vault;
    impl CkcredRoutePeer for Vault {
        fn call(&self, method: &str, _: Value) -> Result<Value, CkcredRouteError> {
            assert_eq!(method, "credential.policy_token");
            Ok(sample("policy-token-once-refused.json"))
        }
    }
    let failure = Vault
        .policy_token("github_app:plex-alfonso", "comment", "org/r", None)
        .unwrap_err();
    assert_eq!(failure.error, PolicyTokenFailure::ApprovalRequired);
}

/// The samples of `folder`, whose checksum list has `file`.
fn recorded_by_the_vault(folder: &str, file: &str) -> Vec<Value> {
    let folder = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/vault-wire")
        .join(folder);
    let bytes = fs::read(folder.join(file)).unwrap();
    assert_eq!(
        fs::read_to_string(folder.join("SHA256SUMS")).unwrap(),
        format!("{:x}  {file}\n", Sha256::digest(&bytes))
    );
    serde_json::from_slice(&bytes).unwrap()
}

/// What we read in one reply of `manifest.propose_bindings`: the open card's
/// id, then one answer per repository.
fn read_bindings_reply(sample: &Value) -> String {
    let requested: Vec<String> = sample["request"]["params"]["repos"]
        .as_array()
        .map(|names| {
            names
                .iter()
                .map(|name| name.as_str().unwrap().to_owned())
                .collect()
        })
        .unwrap_or_default();
    match BindingsProposal::decode(sample["body"].clone(), &requested) {
        Ok(proposal) => {
            let card = match &proposal.card {
                None => "none",
                Some(card) => card.card_id.as_deref().unwrap_or("not filed yet"),
            };
            let answers = proposal.repositories.iter().map(|answer| match answer {
                RepositoryAnswer::Pending => "pending",
                RepositoryAnswer::AlreadyBound => "already_bound",
                RepositoryAnswer::Declined => "declined",
                RepositoryAnswer::Refused { code, .. } => code,
            });
            std::iter::once(card)
                .chain(answers)
                .collect::<Vec<_>>()
                .join(" ")
        }
        Err(Failure::Domain(refusal)) => format!("{} {}", refusal.class, refusal.code),
        Err(Failure::Transport(code)) => format!("not answered: {code}"),
        Err(failure) => format!("{failure:?}"),
    }
}

/// Every reply the vault recorded for `manifest.propose_bindings`, in the
/// order of its samples: the open card's id, and one answer per repository.
#[test]
fn recorded_replies_about_a_bots_repositories_are_read_as_the_vault_means_them() {
    let samples = recorded_by_the_vault("propose-bindings-v1", "samples.json");
    let found: Vec<_> = samples
        .iter()
        .map(|sample| {
            (
                sample["case"].as_str().unwrap(),
                read_bindings_reply(sample),
            )
        })
        .collect();
    let expected = [
        ("empty-list-without-a-card", "none"),
        ("several-pending", "card-1 pending pending"),
        ("same-list-again-keeps-the-card", "card-1 pending pending"),
        ("changed-list-replaces-the-card", "card-2 pending pending pending"),
        ("answered-card-waits-for-its-record", "card-2 pending pending pending pending"),
        ("answered-card-and-an-empty-list", "card-2"),
        ("record-arrived-and-the-rest-is-asked", "card-3 already_bound already_bound already_bound pending"),
        ("empty-list-takes-the-card-back", "none"),
        ("every-repository-status", "card-5 pending already_bound declined not_installed archived bound_to_other_agent repository_pending_other_agent"),
        ("nothing-left-to-ask", "none already_bound declined not_installed archived bound_to_other_agent repository_pending_other_agent"),
        ("approvals-has-not-taken-the-card", "not filed yet pending"),
        ("repository-that-cards-cannot-name", "card-1 pending repository_unsupported pending"),
        ("refused-another-caller", "not answered: not_found"),
        ("refused-invalid-params", "not answered: invalid_params"),
        ("refused-not-found-in-policy-mode", "not answered: not_found"),
        ("refused-store-error", "transient store_error"),
        ("refused-holder-not-bound", "permanent holder_not_bound"),
        ("refused-fleet-unnamed", "transient fleet_unnamed"),
        ("refused-identity-mismatch", "permanent identity_mismatch"),
        ("refused-identity-unavailable", "transient identity_unavailable"),
        ("refused-github-unavailable", "transient github_unavailable"),
        ("refused-not-installed", "permanent not_installed"),
        ("refused-installation-unusable", "permanent installation_unusable"),
        ("refused-installation-too-large", "permanent installation_too_large"),
        ("refused-installation-permissions-invalid", "permanent installation_permissions_invalid"),
    ];
    assert_eq!(
        found
            .iter()
            .map(|(case, answer)| (*case, answer.as_str()))
            .collect::<Vec<_>>(),
        expected
    );
}

/// A vault with long lists answers about each name, also about those that wait
/// for the next card.
#[test]
fn recorded_replies_about_more_repositories_than_one_card_holds_are_read_as_the_vault_means_them() {
    let samples = recorded_by_the_vault("propose-bindings-1000-v1", "cases.json");
    let found: Vec<_> = samples.iter().map(read_bindings_reply).collect();
    let all_wait = format!("card-1{}", " pending".repeat(66));
    let two_wait = format!("card-2{}{}", " declined".repeat(64), " pending".repeat(2));
    assert_eq!(found, [all_wait, two_wait]);
}

/// The same for `manifest.propose_groups`, the vault's one card about new
/// permission groups for the bots that have a permission already.
#[test]
fn recorded_replies_about_new_permission_groups_are_read_as_the_vault_means_them() {
    let folder = Path::new(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/vault-wire/propose-groups-v1"
    ));
    let bytes = fs::read(folder.join("samples.json")).unwrap();
    assert_eq!(
        fs::read_to_string(folder.join("SHA256SUMS")).unwrap(),
        format!("{:x}  samples.json\n", Sha256::digest(&bytes))
    );
    let samples: Vec<Value> = serde_json::from_slice(&bytes).unwrap();
    let (groups, others): (Vec<_>, Vec<_>) = samples
        .iter()
        .partition(|sample| sample["request"]["method"] == "manifest.propose_groups");

    let read = |sample: &Value| match GroupsProposal::decode(sample["body"].clone()) {
        Ok(Some(proposal)) => format!(
            "{} {} {}",
            proposal.status.label(),
            proposal.card_id.as_deref().unwrap_or("-"),
            proposal.rows
        ),
        Ok(None) => "an older vault".into(),
        Err(Failure::Domain(refusal)) => format!("{} {}", refusal.class, refusal.code),
        Err(Failure::Transport(code)) => format!("not answered: {code}"),
        Err(failure) => format!("{failure:?}"),
    };
    let found: Vec<_> = groups
        .iter()
        .map(|sample| (sample["case"].as_str().unwrap(), read(sample)))
        .collect();
    let expected = [
        ("nothing-to-ask", "none - 0"),
        ("one-card-for-three-bots", "pending card-4 3"),
        ("same-call-keeps-the-open-card", "pending card-4 3"),
        ("added-bot-replaces-the-card", "pending card-4 2"),
        ("before-the-no", "pending card-2 1"),
        ("after-the-no", "none - 0"),
        ("before-the-yes", "pending card-2 1"),
        ("answered-card-waits-for-its-record", "pending card-2 1"),
        ("after-the-yes", "none - 0"),
        ("installation-without-actions-write", "none - 0"),
        ("more-than-64-rows", "pending card-3 64"),
        ("the-rest-after-the-first-64", "pending card-4 10"),
        ("approvals-has-not-taken-the-card", "pending - 1"),
        (
            "refused-grant-revocations-pending",
            "transient grant_revocations_pending",
        ),
        ("refused-another-caller", "permanent not_found"),
        ("refused-invalid-params", "not answered: invalid_params"),
        ("refused-not-found-in-policy-mode", "permanent not_found"),
    ];
    assert_eq!(
        found
            .iter()
            .map(|(case, answer)| (*case, answer.as_str()))
            .collect::<Vec<_>>(),
        expected
    );

    // The yes changes nothing about which repositories a bot has.
    let [active] = others.as_slice() else {
        panic!("one other call: {others:?}");
    };
    assert_eq!(active["case"], "bot-grants-active-after-the-yes");
    assert!(matches!(
        decode_active(active["body"].clone()),
        Ok(ActiveBotGrants { generation: 2, bindings }) if bindings.len() == 1
    ));
}
