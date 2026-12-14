use super::*;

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

#[tokio::test]
async fn sampled_phone_routes_expose_only_the_plugin_switch() {
    let store = Arc::new(test_support::open_memory_store("phone-plugin-switch"));
    install(&store, "v1", true);
    let (state, _, _) = module(store, FixtureFleet(Ok(fleet())));
    let refused = federated::caller_not_allowed();
    let list_request = json!({"method":LIST,"params":{"agent_id":A}});
    let connections = json!({"name":"connections","arguments":{"op":"list"}});

    for sample in samples() {
        let name = sample["case"].as_str().unwrap();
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
        } else if name == "app" {
            // A paired app cannot reach the phone's plugin switch: the app
            // route serves only the connections app surface.
            assert_eq!(discovery, refused);
            assert_eq!(listed, refused);
        } else {
            assert_eq!(discovery, refused);
            assert_eq!(
                listed,
                json!({"result":{"plugins":[{"package":PACKAGE,"state":"none","tag":"plugin:notion/v1"}]}})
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
            let prompt = grant.prompt(GRANT, "Let Ada use Notion workspace").await;
            assert_eq!(
                state
                    .store()
                    .catalog_plugin_access_state(A, PACKAGE)
                    .unwrap(),
                PluginAccessState::None
            );
            grant.answer(prompt, None);
            assert_eq!(grant.reply().await, json!({"result":{"state":"granted"}}));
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

/// The Callosum declaration names exactly what a phone route admits: the
/// plugin list is open, while granting and the operator-app writes need the
/// production release proof (a production peer_build); the Connections
/// overview and the policy and audit reads are open to any phone route.
/// Revoke stays out of both,
/// because the phone revokes through Cingulate's permissions.revoke under
/// the shared permission model. Watch and the tools operations stay out
/// too: Service Connections does not admit them from a phone route.
#[tokio::test]
async fn declared_phone_operations_equal_admitted_phone_operations() {
    let store = Arc::new(test_support::open_memory_store("phone-declared-operations"));
    install(&store, "v1", true);
    let (state, _, _) = module(store, FixtureFleet(Ok(fleet())));
    let wire =
        serde_json::to_value(manifest::build(DEFAULT_MODULE_ID)).expect("manifest serializes");
    let declared = &wire["provider_declarations"]["callosum"];
    assert_eq!(declared["version"], json!(1));
    let mut declared_names: Vec<&str> = declared["phone_operations"]
        .as_array()
        .expect("callosum declares phone_operations as a list")
        .iter()
        .map(|operation| {
            assert_eq!(operation["surface"], "management");
            assert_eq!(operation["audience"], json!(["phone"]));
            operation["name"]
                .as_str()
                .expect("phone operation has a name")
        })
        .collect();
    declared_names.sort_unstable();
    // The approved phone surface, spelled with the same constants the
    // admission functions match on so a rename cannot drift.
    let mut approved: Vec<&str> = vec![
        GRANT,
        LIST,
        crate::connections_app::OVERVIEW,
        crate::app_ops::Method::ListPolicies.name(),
        crate::app_ops::Method::ListAudit.name(),
        crate::app_ops::Method::AddRule.name(),
        crate::app_ops::Method::SetPolicy.name(),
    ];
    approved.sort_unstable();
    assert_eq!(declared_names, approved);

    // Every candidate the phone could reach, admitted through the same
    // functions that gate the live routes: the plugin switch, the
    // Connections app surface and the operator-app methods.
    let plugin_methods = [GET, LIST, GRANT, REVOKE];
    let connections_methods = [
        crate::connections_app::OVERVIEW,
        crate::connections_app::WATCH,
        crate::connections_app::LIMIT,
    ];
    let app_methods = [
        crate::app_ops::Method::AddRule,
        crate::app_ops::Method::ListPolicies,
        crate::app_ops::Method::SetPolicy,
        crate::app_ops::Method::ListAudit,
        crate::app_ops::Method::ListTools,
        crate::app_ops::Method::ApproveTools,
        crate::app_ops::Method::SetTool,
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
    // Reads are open to any phone route; writes need the production proof.
    // Spelled with the same constants, so a renamed operation cannot drift.
    let mut open_to_any_phone = vec![
        LIST,
        crate::connections_app::OVERVIEW,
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
    assert_eq!(declared_names, union);
}
