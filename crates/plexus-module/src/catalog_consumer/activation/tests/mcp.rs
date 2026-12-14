use super::*;
use crate::catalog_consumer::tests::mcp_connector;

const RESOURCE: &str = "https://server.example.test/other/mcp";
const OTHER_PATH: &str = "https://server.example.test/mcp";
const ID: &str = "oauth:mcp:team";

fn signed(version: &str, url: &str) -> Signed {
    Signed::with_changes(
        PACKAGE,
        version,
        AuthMode::Oauth,
        mcp_connector(KEY, url),
        |package| {
            let body = package["body"]["connector"].as_object_mut().unwrap();
            body.remove("actions");
            body.insert("tools".into(), json!("from_server"));
            body.insert(
                "auth".into(),
                json!({"method":"oauth","oauth_profile":"mcp"}),
            );
        },
    )
}

fn listing() -> Vec<Value> {
    let sample: Value = serde_json::from_str(include_str!(
        "../../../../../plexus-core/tests/fixtures/vault-wire/list-scoped-mcp-v1.json"
    ))
    .unwrap();
    sample["result"]["credentials"].as_array().unwrap().clone()
}

#[tokio::test]
async fn binds_the_exact_resource_over_the_provider_default() {
    let (_scratch, state) = credential_fixture_for(&signed("1.0.0", RESOURCE)).await;
    let mut rows = listing();
    let mut other = rows[0].clone();
    other["id"] = json!("oauth:mcp");
    other["resource"] = json!(OTHER_PATH);
    rows.push(other);
    vault::Reconcile::default()
        .reconcile(&state, Some(&vault(rows)))
        .unwrap();
    assert_binding(&state, "active", Some(ID), Some(ID));
}

#[tokio::test]
async fn same_host_and_trailing_slash_mismatches_do_not_bind() {
    for url in [OTHER_PATH, "https://server.example.test/other/mcp/"] {
        let (_scratch, state) = credential_fixture_for(&signed("1.0.0", url)).await;
        let mut reconcile = vault::Reconcile::default();
        reconcile
            .reconcile(&state, Some(&vault(listing())))
            .unwrap();
        assert_binding(&state, "auth_required", None, None);

        let mut rows = listing();
        rows[0]["resource"] = json!(url);
        reconcile.reconcile(&state, Some(&vault(rows))).unwrap();
        assert_binding(&state, "active", Some(ID), Some(ID));
    }
}

#[tokio::test]
async fn multiple_matching_accounts_wait_but_keep_the_bound_account() {
    let (_scratch, state) = credential_fixture_for(&signed("1.0.0", RESOURCE)).await;
    let mut reconcile = vault::Reconcile::default();
    let mut matching = listing();
    let mut second = matching[0].clone();
    second["id"] = json!("oauth:mcp:another-team");
    matching.push(second.clone());
    reconcile
        .reconcile(&state, Some(&vault(matching.clone())))
        .unwrap();
    assert_binding(&state, "auth_required", None, None);

    reconcile
        .reconcile(&state, Some(&vault(listing())))
        .unwrap();
    reconcile.reconcile(&state, Some(&vault(matching))).unwrap();
    assert_binding(&state, "active", Some(ID), Some(ID));

    reconcile
        .reconcile(&state, Some(&vault(vec![second])))
        .unwrap();
    assert_binding(&state, "auth_required", None, Some(ID));
}

#[tokio::test]
async fn a_removed_or_retargeted_login_unbinds() {
    let (_scratch, state) = credential_fixture_for(&signed("1.0.0", RESOURCE)).await;
    let mut reconcile = vault::Reconcile::default();
    let mut retargeted = listing();
    retargeted[0]["resource"] = json!(OTHER_PATH);
    for rows in [vec![], retargeted] {
        reconcile
            .reconcile(&state, Some(&vault(listing())))
            .unwrap();
        assert_binding(&state, "active", Some(ID), Some(ID));
        reconcile.reconcile(&state, Some(&vault(rows))).unwrap();
        assert_binding(&state, "auth_required", None, Some(ID));
    }
}

#[tokio::test]
async fn a_url_upgrade_unbinds_before_the_next_listing() {
    let (_scratch, state) = credential_fixture_for(&signed("1.0.0", RESOURCE)).await;
    let mut reconcile = vault::Reconcile::default();
    reconcile
        .reconcile(&state, Some(&vault(listing())))
        .unwrap();
    assert_binding(&state, "active", Some(ID), Some(ID));

    ready(
        &mut Activation::default(),
        state.store(),
        "upgrade",
        Some(&signed("2.0.0", OTHER_PATH)),
        || {
            assert_binding(&state, "auth_required", None, Some(ID));
        },
    )
    .await
    .unwrap();
    reconcile
        .reconcile(&state, Some(&vault(listing())))
        .unwrap();
    assert_binding(&state, "auth_required", None, Some(ID));

    let mut retargeted = listing();
    retargeted[0]["resource"] = json!(OTHER_PATH);
    reconcile
        .reconcile(&state, Some(&vault(retargeted)))
        .unwrap();
    assert_binding(&state, "active", Some(ID), Some(ID));
}
