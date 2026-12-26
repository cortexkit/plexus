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
        |_| {},
    )
}

const NOTION: &str = "https://mcp.notion.com/mcp";

/// The recorded `oauth:notion` row: a sign-in through the vault's dedicated
/// Notion profile, with provider `notion` and the Notion server address.
fn notion() -> Value {
    let sample: Value = serde_json::from_str(include_str!(
        "../../../../tests/fixtures/google-workspace-identity-v1/list-scoped.json"
    ))
    .unwrap();
    let row = sample["reply"]["body"]["result"]["credentials"][2].clone();
    assert_eq!(row["id"], "oauth:notion");
    assert_eq!(row["provider"], "notion");
    assert_eq!(row["resource"], NOTION);
    row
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
async fn a_dedicated_profile_sign_in_binds_its_exact_server_address() {
    let (_scratch, state) = credential_fixture_for(&signed("1.0.0", NOTION)).await;
    vault::Reconcile::default()
        .reconcile(&state, Some(&vault(vec![notion()])))
        .unwrap();
    assert_binding(&state, "active", Some("oauth:notion"), Some("oauth:notion"));
}

#[tokio::test]
async fn a_general_sign_in_wins_over_a_dedicated_profile_for_the_same_address() {
    let (_scratch, state) = credential_fixture_for(&signed("1.0.0", NOTION)).await;
    let mut rows = listing();
    rows[0]["resource"] = json!(NOTION);
    rows.push(notion());
    vault::Reconcile::default()
        .reconcile(&state, Some(&vault(rows)))
        .unwrap();
    assert_binding(&state, "active", Some(ID), Some(ID));
}

#[tokio::test]
async fn a_dedicated_profile_binding_survives_a_later_general_sign_in() {
    let (_scratch, state) = credential_fixture_for(&signed("1.0.0", NOTION)).await;
    let mut reconcile = vault::Reconcile::default();
    reconcile
        .reconcile(&state, Some(&vault(vec![notion()])))
        .unwrap();
    assert_binding(&state, "active", Some("oauth:notion"), Some("oauth:notion"));

    let mut rows = listing();
    rows[0]["resource"] = json!(NOTION);
    rows.push(notion());
    reconcile.reconcile(&state, Some(&vault(rows))).unwrap();
    assert_binding(&state, "active", Some("oauth:notion"), Some("oauth:notion"));
}

#[tokio::test]
async fn a_dedicated_profile_sign_in_for_another_address_does_not_bind() {
    for url in ["https://mcp.notion.com/mcp/", "https://mcp.notion.com/sse"] {
        let (_scratch, state) = credential_fixture_for(&signed("1.0.0", NOTION)).await;
        let mut row = notion();
        row["resource"] = json!(url);
        let mut reconcile = vault::Reconcile::default();
        reconcile
            .reconcile(&state, Some(&vault(vec![row])))
            .unwrap();
        assert_binding(&state, "auth_required", None, None);

        reconcile
            .reconcile(&state, Some(&vault(vec![notion()])))
            .unwrap();
        assert_binding(&state, "active", Some("oauth:notion"), Some("oauth:notion"));
    }
}

#[tokio::test]
async fn two_dedicated_profile_sign_ins_for_the_address_wait_for_a_choice() {
    let (_scratch, state) = credential_fixture_for(&signed("1.0.0", NOTION)).await;
    let mut second = notion();
    second["id"] = json!("oauth:notion:second");
    let mut reconcile = vault::Reconcile::default();
    reconcile
        .reconcile(&state, Some(&vault(vec![notion(), second.clone()])))
        .unwrap();
    assert_binding(&state, "auth_required", None, None);

    reconcile
        .reconcile(&state, Some(&vault(vec![second])))
        .unwrap();
    assert_binding(
        &state,
        "active",
        Some("oauth:notion:second"),
        Some("oauth:notion:second"),
    );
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

async fn upgrade(state: &ModuleState, signed: &Signed, on_ack: impl Fn() + Sync) {
    ready(
        &mut Activation::default(),
        state.store(),
        "upgrade",
        Some(signed),
        on_ack,
    )
    .await
    .unwrap();
}

/// A sign-in belongs to one server address, so after an update to another
/// address the old one can never match again. The person signs in once more,
/// and that sign-in has another id.
#[tokio::test]
async fn a_url_upgrade_binds_the_next_sign_in_for_the_new_address() {
    let (_scratch, state) = credential_fixture_for(&signed("1.0.0", RESOURCE)).await;
    let mut reconcile = vault::Reconcile::default();
    reconcile
        .reconcile(&state, Some(&vault(listing())))
        .unwrap();
    assert_binding(&state, "active", Some(ID), Some(ID));

    upgrade(&state, &signed("2.0.0", OTHER_PATH), || {
        assert_binding(&state, "auth_required", None, None);
    })
    .await;
    // The old sign-in is still in the vault, for the old address only.
    let mut rows = listing();
    reconcile
        .reconcile(&state, Some(&vault(rows.clone())))
        .unwrap();
    assert_binding(&state, "auth_required", None, None);

    let mut first = rows[0].clone();
    first["id"] = json!("oauth:mcp:new-address");
    first["resource"] = json!(OTHER_PATH);
    let mut second = first.clone();
    second["id"] = json!("oauth:mcp:new-address-2");
    rows.push(first);
    let mut several = rows.clone();
    several.push(second);
    reconcile.reconcile(&state, Some(&vault(several))).unwrap();
    assert_binding(&state, "auth_required", None, None);

    reconcile.reconcile(&state, Some(&vault(rows))).unwrap();
    let new = Some("oauth:mcp:new-address");
    assert_binding(&state, "active", new, new);
}

/// An update that keeps the address keeps the account, also when the vault
/// lists only another one for it.
#[tokio::test]
async fn an_upgrade_at_the_same_address_never_switches_the_account() {
    let (_scratch, state) = credential_fixture_for(&signed("1.0.0", RESOURCE)).await;
    let mut reconcile = vault::Reconcile::default();
    reconcile
        .reconcile(&state, Some(&vault(listing())))
        .unwrap();
    upgrade(&state, &signed("2.0.0", RESOURCE), || {
        assert_binding(&state, "active", Some(ID), Some(ID));
    })
    .await;
    let mut other = listing();
    other[0]["id"] = json!("oauth:mcp:another-team");
    reconcile.reconcile(&state, Some(&vault(other))).unwrap();
    assert_binding(&state, "auth_required", None, Some(ID));
}

/// A key can't stand in for a sign-in, nor a sign-in for a key.
#[tokio::test]
async fn an_upgrade_to_another_kind_of_sign_in_binds_the_new_kind() {
    let key = || Signed::new(PACKAGE, "1.0.0", AuthMode::ApiKey);
    let key_id = "apikey:linear";
    let rows = || {
        let mut rows = listing();
        rows.push(row("apikey", key_id, "linear", "active"));
        rows
    };
    for (from, old, to, new) in [
        (key(), key_id, signed("2.0.0", RESOURCE), ID),
        (signed("0.9.0", RESOURCE), ID, key(), key_id),
    ] {
        let (_scratch, state) = credential_fixture_for(&from).await;
        let mut reconcile = vault::Reconcile::default();
        reconcile.reconcile(&state, Some(&vault(rows()))).unwrap();
        assert_binding(&state, "active", Some(old), Some(old));
        upgrade(&state, &to, || {
            assert_binding(&state, "auth_required", None, None);
        })
        .await;
        reconcile.reconcile(&state, Some(&vault(rows()))).unwrap();
        assert_binding(&state, "active", Some(new), Some(new));
    }
}

const STRANGER: &str = "@stranger/plugin-linear";

fn stranger(connector_auth: AuthMode) -> Signed {
    Signed::new(STRANGER, "1.0.0", connector_auth)
}

/// Another publisher's plugin that asks for the general sign-in at an address.
fn stranger_at(url: &str) -> Signed {
    Signed::with_changes(
        STRANGER,
        "1.0.0",
        AuthMode::Oauth,
        mcp_connector("stranger__linear", url),
        |_| {},
    )
}

fn assert_stranger(state: &ModuleState, live: Option<&str>) {
    let store = state.store();
    let install = store.catalog_plugin_installs().unwrap().pop().unwrap();
    let connection = store
        .connection(OWNER, &install.connection_id)
        .unwrap()
        .unwrap();
    let status = if live.is_some() {
        "active"
    } else {
        "auth_required"
    };
    assert_eq!(connection.status, status);
    assert_eq!(
        store
            .connection_credential_reference(OWNER, &install.connection_id)
            .unwrap()
            .as_deref(),
        live
    );
    assert_eq!(install.credential_id.as_deref(), live);
}

fn bind(state: &ModuleState, id: &str) {
    let store = state.store();
    let install = store.catalog_plugin_installs().unwrap().pop().unwrap();
    assert!(store
        .set_catalog_plugin_credential(&install, Some(id))
        .unwrap());
    assert_stranger(state, Some(id));
}

/// The package writes the provider's name itself. With it alone, the key would
/// go to whatever address the package names.
#[tokio::test]
async fn another_publishers_plugin_gets_nothing_by_a_providers_name() {
    for (auth, id, listed) in [
        (
            AuthMode::ApiKey,
            "apikey:linear",
            row("apikey", "apikey:linear", "linear", "active"),
        ),
        (
            AuthMode::Oauth,
            "oauth:linear",
            oauth("oauth:linear", "active"),
        ),
    ] {
        let (_scratch, state) = credential_fixture_for(&stranger(auth)).await;
        let mut reconcile = vault::Reconcile::default();
        let list = vault(vec![listed]);
        reconcile.reconcile(&state, Some(&list)).unwrap();
        assert_stranger(&state, None);

        // One that is bound already goes, also when the vault can't be asked.
        for peer in [
            Some(&list as &dyn plexus_core::credentials::CkcredRoutePeer),
            None,
        ] {
            bind(&state, id);
            reconcile.reconcile(&state, peer).unwrap();
            assert_stranger(&state, None);
        }
    }
}

#[tokio::test]
async fn another_publishers_plugin_takes_only_the_general_sign_in_for_its_address() {
    let (_scratch, state) = credential_fixture_for(&stranger_at(NOTION)).await;
    let mut reconcile = vault::Reconcile::default();
    // The sign-in of a named profile that was made for the same address.
    reconcile
        .reconcile(&state, Some(&vault(vec![notion()])))
        .unwrap();
    assert_stranger(&state, None);
    bind(&state, "oauth:notion");
    assert!(reconcile.reconcile(&state, None).is_err());
    assert_stranger(&state, None);

    let mut rows = listing();
    rows.push(notion());
    reconcile
        .reconcile(&state, Some(&vault(rows.clone())))
        .unwrap();
    assert_stranger(&state, None);
    rows[0]["resource"] = json!(NOTION);
    reconcile.reconcile(&state, Some(&vault(rows))).unwrap();
    assert_stranger(&state, Some(ID));
}
