use super::*;
use plexus_core::storage::history_reports::ReportKind;

fn samples() -> Vec<Value> {
    let vectors: Value = serde_json::from_str(include_str!(
        "../../../tests/fixtures/provider-route-binds-v1/cases.json"
    ))
    .unwrap();
    vectors["cases"].as_array().unwrap().clone()
}

async fn bind_sample(state: &Arc<ModuleState>, mut bind: Value) -> (Arc<RouteBindings>, Frame) {
    bind["route_channel"] = json!(17);
    bind["epoch"] = json!(3);
    bind["target"]["module_id"] = json!(DEFAULT_MODULE_ID);
    let routes = Arc::new(RouteBindings::new());
    let reply = bind_wire(state, &routes, serde_json::to_vec(&bind).unwrap()).await;
    (routes, reply)
}

/// Where the oldest waiting history report says that the person pressed, and on which device.
fn reported_press(state: &ModuleState, kind: ReportKind) -> Value {
    let pending = state
        .store()
        .first_history_report(kind, plexus_core::storage::now_ms())
        .unwrap()
        .expect("the press is reported");
    serde_json::from_str::<Value>(&pending.body).unwrap()["by"].take()
}

#[tokio::test]
async fn sampled_phone_routes_keep_the_plugin_switch_limits() {
    let store = Arc::new(test_support::open_memory_store("phone-plugin-switch"));
    install(&store, "v1", true);
    let (state, _, _) = module(store, FixtureFleet(Ok(fleet())));
    let refused = federated::caller_not_allowed();
    let list_request = json!({"method":LIST,"params":{"agent_id":A}});
    let connections = json!({"name":"connections","arguments":{"op":"list"}});

    for sample in samples() {
        let name = sample["case"].as_str().unwrap();
        if name == "app" {
            continue;
        }
        let (routes, reply) = bind_sample(&state, sample["binds"][0].clone()).await;
        assert_eq!(
            reply.header.ty,
            FrameType::Response,
            "{name}: {}",
            String::from_utf8_lossy(&reply.body)
        );
        let binding = routes.binding(17, 3).unwrap().unwrap();
        assert_eq!(binding.federated_caller.is_some(), name == "computer");
        assert_eq!(
            Call::on_wire(&state, &routes, sample["call"].clone())
                .reply()
                .await,
            refused
        );
        let discovery = Call::on_wire(&state, &routes, connections.clone())
            .reply()
            .await;
        let listed = Call::on_wire(&state, &routes, list_request.clone())
            .reply()
            .await;
        if name == "computer" {
            assert_ne!(discovery, refused);
            assert!(discovery.get("result").is_some(), "{discovery}");
            assert_eq!(listed, refused);
            let mut agent_bind = sample["binds"][0].clone();
            agent_bind["scope"]["attributes"]["federated"]["remote_claim"] =
                json!(subc_protocol::scope::RemoteClaim::agent(A));
            let (agent_routes, reply) = bind_sample(&state, agent_bind).await;
            assert_eq!(reply.header.ty, FrameType::Response);
            for request in [list_request.clone(), request(GRANT, A), request(REVOKE, A)] {
                assert_eq!(
                    Call::on_wire(&state, &agent_routes, request).reply().await,
                    refused
                );
            }
        } else {
            assert_eq!(discovery, refused);
            assert_eq!(
                listed,
                json!({"result":{"plugins":[{"package":PACKAGE,"state":"none","tag":"plugin:notion/v1","title":TITLE}]}})
            );
            assert_eq!(
                Call::on_wire(&state, &routes, request(GET, A))
                    .reply()
                    .await,
                refused
            );
        }

        if name == "phone_production" {
            let mut grant = Call::on_wire(&state, &routes, request(GRANT, A));
            let prompt = grant.prompt(GRANT, "let Ada use Notion workspace").await;
            assert_eq!(
                state
                    .store()
                    .catalog_plugin_access_state(A, PACKAGE)
                    .unwrap(),
                PluginAccessState::None
            );
            grant.answer(prompt, None);
            assert_eq!(grant.reply().await, json!({"result":{"state":"granted"}}));
            assert_eq!(
                reported_press(&state, ReportKind::Given),
                json!({"place": "phone", "device": "5eb94746bbabfdb0835f9ea91fe36f6c", "verified": true})
            );
            // The phone revokes through Cingulate's permissions.revoke under
            // the shared permission model, so its own revoke is refused and
            // changes nothing; the Prefrontal service route still revokes.
            assert_eq!(
                Call::on_wire(&state, &routes, request(REVOKE, A))
                    .reply()
                    .await,
                refused
            );
            assert_eq!(
                state
                    .store()
                    .catalog_plugin_access_state(A, PACKAGE)
                    .unwrap(),
                PluginAccessState::Granted
            );
            let service = bind(&state, reserved("prefrontal"), CallMode::Classic, None).await;
            assert_eq!(
                Call::on_wire(&state, &service, request(REVOKE, A))
                    .reply()
                    .await,
                json!({"result":{"state":"none"}})
            );
        } else {
            for method in [GRANT, REVOKE] {
                assert_eq!(
                    Call::on_wire(&state, &routes, request(method, A))
                        .reply()
                        .await,
                    refused
                );
            }
        }
        assert_eq!(
            state
                .store()
                .catalog_plugin_access_state(A, PACKAGE)
                .unwrap(),
            PluginAccessState::None
        );
    }
}

#[tokio::test]
async fn paired_app_can_list_grant_and_revoke() {
    let path = Scratch::database("paired-app-plugin-switch");
    let store = Arc::new(test_support::open_file_store(&path));
    install(&store, "v1", true);
    let (state, _, _) = module(store.clone(), FixtureFleet(Ok(fleet())));
    let app = samples()
        .into_iter()
        .find(|sample| sample["case"] == "app")
        .unwrap();
    let (routes, reply) = bind_sample(&state, app["binds"][0].clone()).await;
    assert_eq!(reply.header.ty, FrameType::Response);
    assert!(routes.binding(17, 3).unwrap().unwrap().peer_build.is_none());

    let call = |body| Call::on_wire(&state, &routes, body);
    let list_request = json!({"method":LIST,"params":{"agent_id":A}});
    let listed = call(list_request.clone()).reply().await;
    assert_eq!(
        listed,
        json!({"result":{"plugins":[{"package":PACKAGE,"state":"none","tag":"plugin:notion/v1","title":TITLE}]}})
    );
    for request in [app["call"].clone(), request(GET, A)] {
        assert_eq!(call(request).reply().await, federated::caller_not_allowed());
    }

    let grant_request = request(GRANT, A);
    let mut grant = call(grant_request.clone());
    let prompt = grant.prompt(GRANT, "let Ada use Notion workspace").await;
    assert_eq!(
        store.catalog_plugin_access_state(A, PACKAGE).unwrap(),
        PluginAccessState::None
    );
    grant.answer(prompt, None);
    let granted = grant.reply().await;
    assert_eq!(granted, json!({"result":{"state":"granted"}}));
    let paired = json!({"place": "paired_computer", "device": "f05fcd1fe8d7be51f79bf91c6b7cf285"});
    let mut confirmed = paired.clone();
    confirmed["verified"] = json!(true);
    assert_eq!(reported_press(&state, ReportKind::Given), confirmed);
    assert_eq!(
        call(list_request.clone()).reply().await["result"]["plugins"][0]["state"],
        "granted"
    );

    let revoke_request = request(REVOKE, A);
    let mut revoke = call(revoke_request.clone());
    let prompt = revoke
        .prompt(REVOKE, "stop Ada using Notion workspace")
        .await;
    assert_eq!(
        store.catalog_plugin_access_state(A, PACKAGE).unwrap(),
        PluginAccessState::Granted
    );
    revoke.answer(prompt, None);
    let revoked = revoke.reply().await;
    assert_eq!(revoked, json!({"result":{"state":"none"}}));
    assert_eq!(reported_press(&state, ReportKind::Removed), paired);
    assert_eq!(revoked_by(&path, A), ["reserved:callosum"]);
    assert_eq!(call(list_request).reply().await, listed);
    assert_eq!(call(revoke_request.clone()).reply().await, revoked);
    pin(
        "paired-grant.json",
        json!({"request":grant_request,"reply":granted}),
    );
    pin(
        "paired-revoke.json",
        json!({"request":revoke_request,"reply":revoked}),
    );
}

#[tokio::test]
async fn phone_harness_and_scope_class_must_agree() {
    let store = Arc::new(test_support::open_memory_store(
        "phone-route-contradictions",
    ));
    let (state, _, _) = module(store, FixtureFleet(Ok(fleet())));
    let samples = samples();
    let phone = &samples
        .iter()
        .find(|sample| sample["case"] == "phone_production")
        .unwrap()["binds"][0];
    let computer = &samples
        .iter()
        .find(|sample| sample["case"] == "computer")
        .unwrap()["binds"][0];

    for (sample, harness) in [
        (computer, phone["identity"]["harness"].as_str().unwrap()),
        (phone, computer["identity"]["harness"].as_str().unwrap()),
        (phone, "fed-phone:5EB94746BBABFDB0835F9EA91FE36F6C"),
        (phone, "fed-phone:5eb94746bbabfdb0835f9ea91fe36f6"),
        (phone, "fed-phone:5eb94746bbabfdb0835f9ea91fe36f6cc"),
        (phone, "fed-phone:5eb94746bbabfdb0835f9ea91fe36f6z"),
    ] {
        let mut bind = sample.clone();
        bind["identity"]["harness"] = json!(harness);
        let (routes, reply) = bind_sample(&state, bind).await;
        assert_eq!(reply.header.ty, FrameType::Error, "{harness}");
        let body: Value = serde_json::from_slice(&reply.body).unwrap();
        assert_eq!(body["code"], "principal_denied", "{harness}");
        assert!(routes.binding(17, 3).unwrap().is_none());
    }
}

/// Connected Devices forwards plugin list and grant for phones and paired
/// desktops, but forwards plugin revoke only for paired desktops. Phones
/// revoke through Cingulate's permissions.revoke instead.
#[tokio::test]
async fn declared_callosum_audiences_match_phone_and_paired_app_operations() {
    let store = Arc::new(test_support::open_memory_store("phone-declared-operations"));
    install(&store, "v1", true);
    let (state, _, _) = module(store, FixtureFleet(Ok(fleet())));
    let wire =
        serde_json::to_value(manifest::build(DEFAULT_MODULE_ID)).expect("manifest serializes");
    let declared = &wire["provider_declarations"]["callosum"];
    assert_eq!(declared["version"], json!(1));
    let operations = declared["phone_operations"]
        .as_array()
        .expect("callosum declares phone_operations as a list");
    let mut declared_phone = Vec::new();
    let mut declared_app = Vec::new();
    for operation in operations {
        assert_eq!(operation["surface"], "management");
        let name = operation["name"].as_str().expect("operation has a name");
        let expected = match name {
            LIST | GRANT | PREPARE | crate::connections_app::GITHUB_BOT => json!(["phone", "app"]),
            REVOKE | crate::connections_app::GITHUB_COVERAGE => json!(["app"]),
            _ => json!(["phone"]),
        };
        let audience = &operation["audience"];
        assert_eq!(*audience, expected, "{name}");
        let audience = audience.as_array().unwrap();
        if audience.iter().any(|entry| entry == "phone") {
            declared_phone.push(name);
        }
        if audience.iter().any(|entry| entry == "app") {
            declared_app.push(name);
        }
    }
    declared_app.sort_unstable();
    let mut for_paired_apps = [
        GRANT,
        LIST,
        PREPARE,
        REVOKE,
        crate::connections_app::GITHUB_BOT,
        crate::connections_app::GITHUB_COVERAGE,
    ];
    for_paired_apps.sort_unstable();
    assert_eq!(declared_app, for_paired_apps);
    declared_phone.sort_unstable();
    // The approved phone surface, spelled with the same constants the
    // admission functions match on so a rename cannot drift.
    let mut approved: Vec<&str> = vec![
        GRANT,
        PREPARE,
        LIST,
        crate::connections_app::OVERVIEW,
        crate::connections_app::WATCH,
        crate::connections_app::SIGN_IN_SCOPES,
        crate::connections_app::GITHUB_BOT,
        crate::app_ops::Method::ListPolicies.name(),
        crate::app_ops::Method::ListAudit.name(),
        crate::app_ops::Method::AddRule.name(),
        crate::app_ops::Method::PrepareRule.name(),
        crate::app_ops::Method::SetPolicy.name(),
        crate::app_ops::Method::ListTools.name(),
        crate::app_ops::Method::ApproveTools.name(),
        crate::app_ops::Method::SetTool.name(),
        crate::app_ops::Method::SetAskForAccess.name(),
        crate::mail::ADDRESSES,
        crate::mail::GAP,
        crate::mail::STATE,
        crate::mail::WATCH,
    ];
    approved.sort_unstable();
    assert_eq!(declared_phone, approved);

    // Every candidate the phone could reach, admitted through the same
    // functions that gate the live routes: the plugin switch, the
    // Connections app surface and the operator-app methods.
    let plugin_methods = [GET, LIST, GRANT, PREPARE, REVOKE];
    let connections_methods = [
        crate::connections_app::OVERVIEW,
        crate::connections_app::SIGN_IN_SCOPES,
        crate::connections_app::WATCH,
        crate::connections_app::LIMIT,
        crate::connections_app::GITHUB_COVERAGE,
        crate::connections_app::GITHUB_BOT,
    ];
    let app_methods = [
        crate::app_ops::Method::AddRule,
        crate::app_ops::Method::PrepareRule,
        crate::app_ops::Method::ListPolicies,
        crate::app_ops::Method::SetPolicy,
        crate::app_ops::Method::ListAudit,
        crate::app_ops::Method::ListTools,
        crate::app_ops::Method::ApproveTools,
        crate::app_ops::Method::SetTool,
        crate::app_ops::Method::AddMcp,
        crate::app_ops::Method::RemoveMcp,
        crate::app_ops::Method::AcceptMcpChange,
        crate::app_ops::Method::SetAskForAccess,
    ];
    let mail_methods = [
        crate::mail::ADDRESSES,
        crate::mail::GAP,
        crate::mail::STATE,
        crate::mail::WATCH,
        "mail.next_batch",
    ];
    let mut admitted_by_case: Vec<(String, Vec<&str>)> = Vec::new();
    for case in ["phone_production", "phone_no_proof"] {
        let sample = samples()
            .into_iter()
            .find(|sample| sample["case"] == case)
            .expect("phone sample exists");
        let (routes, reply) = bind_sample(&state, sample["binds"][0].clone()).await;
        assert_eq!(reply.header.ty, FrameType::Response, "{case}");
        let binding = routes.binding(17, 3).unwrap().unwrap();
        assert!(binding.phone_route, "{case}");
        let mut admitted: Vec<&str> = plugin_methods
            .into_iter()
            .filter(|method| phone_serves(&binding, Some(method)))
            .collect();
        admitted.extend(
            connections_methods
                .into_iter()
                .filter(|method| crate::connections_app::admitted(method, &binding)),
        );
        admitted.extend(
            app_methods
                .into_iter()
                .filter(|method| method.admitted(&binding))
                .map(|method| method.name()),
        );
        admitted.extend(
            mail_methods
                .into_iter()
                .filter(|method| crate::mail::admitted(method, &binding)),
        );
        admitted.sort_unstable();
        admitted_by_case.push((case.to_owned(), admitted));
    }
    let production = admitted_by_case
        .iter()
        .find(|(case, _)| case == "phone_production")
        .expect("production phone case ran");
    let no_proof = admitted_by_case
        .iter()
        .find(|(case, _)| case == "phone_no_proof")
        .expect("proof-less phone case ran");
    // The following reads are open even without production proof.
    let mut open_to_any_phone = vec![
        LIST,
        crate::connections_app::OVERVIEW,
        crate::connections_app::WATCH,
        crate::connections_app::SIGN_IN_SCOPES,
        crate::connections_app::GITHUB_BOT,
        crate::app_ops::Method::ListPolicies.name(),
        crate::app_ops::Method::ListAudit.name(),
    ];
    open_to_any_phone.sort_unstable();
    assert_eq!(no_proof.1, open_to_any_phone, "phone_no_proof");
    assert_eq!(production.1, approved, "phone_production");
    // The declaration must name every operation admitted from any phone
    // route. A future admission change fails here unless the declaration
    // changes with it.
    let mut union: Vec<&str> = production.1.clone();
    for admitted in no_proof.1.iter() {
        if !union.contains(admitted) {
            union.push(admitted);
        }
    }
    union.sort_unstable();
    assert_eq!(declared_phone, union);
}
