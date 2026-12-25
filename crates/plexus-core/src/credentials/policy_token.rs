use super::{
    run_on, CredentialFailure, ResolvedCredential, SubcCkcredRoutePeer, VaultRefusal, WipingValue,
};
use crate::github::vocabulary::ActionBinding;
use serde_json::{json, Value};
use subc_client_rs::CatalogEntry;
use zeroize::Zeroizing;

pub(super) const OPERATION: &str = "credential.policy_token";
pub(super) const ACTION_CAPABILITY: &str = "policy-token-action/v1";
const ACTION_REQUIRED: &str = "action_required";

pub(super) fn params(identity: &str, kind: &str, resource: &str) -> Value {
    json!({"identity":identity, "service":"github", "kind":kind, "resource":resource})
}

pub(super) fn include_action(params: &mut Value, binding: Option<&ActionBinding>, supported: bool) {
    if let Some(binding) = binding.filter(|_| supported) {
        params["action"] = json!(binding.action());
        params["action_digest"] = json!(binding.digest());
    }
}

fn catalog_supports_action(modules: &[CatalogEntry], module_id: &str) -> bool {
    modules.iter().any(|entry| {
        entry.is_present()
            && entry.module_id == module_id
            && entry.capabilities.as_ref().is_some_and(|capabilities| {
                capabilities
                    .provides
                    .iter()
                    .any(|cap| cap == ACTION_CAPABILITY)
            })
    })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PolicyTokenFailure {
    Unsupported,
    /// The vault decided in another way than by its bot grants.
    NotInGrantsMode,
    NotFound,
    /// The person hasn't given the bot this permission, or took it back.
    NotGiven,
    ApprovalRequired,
    ScopeUnavailable,
    ActionDigestUnsupported,
    Unavailable,
    AuthRequired,
    NotInstalled,
    InvalidReply,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode {
    Unnamed,
    Policy,
    Grants,
}

impl Mode {
    fn decode(member: Option<&Value>) -> Result<Self, PolicyTokenFailure> {
        match member.map(Value::as_str) {
            None => Ok(Self::Unnamed),
            Some(Some("policy")) => Ok(Self::Policy),
            Some(Some("grants")) => Ok(Self::Grants),
            Some(_) => Err(PolicyTokenFailure::InvalidReply),
        }
    }
}

impl CredentialFailure<PolicyTokenFailure> {
    pub fn is_action_required(&self) -> bool {
        self.error == PolicyTokenFailure::ScopeUnavailable
            && self
                .vault_refusal
                .as_ref()
                .and_then(|refusal| refusal.code.as_deref())
                == Some(ACTION_REQUIRED)
    }
}

fn unsupported(code: &str) -> bool {
    matches!(code, "unknown_method" | "unsupported_method")
}

pub(super) fn decode(
    reply: WipingValue,
) -> Result<ResolvedCredential, CredentialFailure<PolicyTokenFailure>> {
    use PolicyTokenFailure::*;
    let body = &reply.0;
    if body.get("result").is_none() && body["code"].as_str().is_some_and(unsupported) {
        return Err(Unsupported.into());
    }
    let result = body["result"].as_object().ok_or_else(|| {
        CredentialFailure::from_vault(InvalidReply, VaultRefusal::from_error(body))
    })?;
    if let Some(error) = result.get("error") {
        let refusal = VaultRefusal::from_error(error);
        let failure = match Mode::decode(error.get("mode")) {
            Err(failure) => failure,
            Ok(Mode::Policy) => NotInGrantsMode,
            Ok(mode) => match (refusal.code.as_deref(), refusal.class.as_deref()) {
                (Some("not_found"), Some("permanent")) => NotFound,
                (Some("approval_required"), Some("permanent")) => ApprovalRequired,
                (Some("policy_token_scope_unavailable"), Some("permanent")) => ScopeUnavailable,
                (Some(crate::github::vocabulary::UNSUPPORTED), Some("permanent")) => {
                    ActionDigestUnsupported
                }
                (Some("github_unavailable" | "store_error"), Some("transient")) => Unavailable,
                (Some("needs_reauth"), Some("auth_required")) => AuthRequired,
                (Some("not_installed"), Some("permanent")) => NotInstalled,
                (Some("grant_not_in_effect"), Some("permanent")) if mode == Mode::Grants => {
                    NotGiven
                }
                (Some("grant_paused"), Some("transient")) if mode == Mode::Grants => Unavailable,
                (Some(ACTION_REQUIRED), Some("permanent")) if mode == Mode::Grants => {
                    ScopeUnavailable
                }
                (Some("once_approval_unavailable"), Some("permanent")) if mode == Mode::Grants => {
                    ApprovalRequired
                }
                _ => InvalidReply,
            },
        };
        return Err(CredentialFailure::from_vault(failure, refusal));
    }
    if Mode::decode(result.get("mode"))? != Mode::Grants {
        return Err(NotInGrantsMode.into());
    }
    // Members that only a newer vault knows are ignored: GitHub enforces what the
    // key may do, and a refusal here would stop every bot.
    if !body["result"]["permissions"]
        .as_object()
        .is_some_and(|permissions| permissions.values().all(Value::is_string))
        || !body["result"]["repositories"]
            .as_array()
            .is_some_and(|repositories| repositories.iter().all(Value::is_string))
    {
        return Err(InvalidReply.into());
    }
    let token = body["result"]["token"]
        .as_str()
        .filter(|token| !token.is_empty())
        .ok_or(InvalidReply)?;
    let expiry = body["result"]["expires_at_ms"]
        .as_i64()
        .ok_or(InvalidReply)?;
    // The reply carries no version of the vault's `github_app:` record, so the
    // version slot is 0. Nothing reads it: plexus asks the vault again for every
    // GitHub request it sends (each step of a bot write, each pre-read) and keeps
    // no copy, so a replaced or revoked record is refused by the vault on the
    // next request.
    Ok(ResolvedCredential::new(
        token.as_bytes().to_vec(),
        Some(expiry),
        0,
    ))
}

impl SubcCkcredRoutePeer {
    pub(super) fn call_policy_token(
        &self,
        mut params: Value,
        binding: Option<&ActionBinding>,
    ) -> Result<ResolvedCredential, CredentialFailure<PolicyTokenFailure>> {
        use PolicyTokenFailure::{Unavailable, Unsupported};
        let runtime = self.runtime.as_ref().ok_or(Unavailable)?;
        let consumer = self.consumer.clone();
        let target = self.target.clone();
        let identity = self.identity.clone();
        let carries_action = binding.is_some();
        let (route, consumer, supported) = run_on(runtime, async move {
            let route = consumer
                .open_route(target.clone(), identity.clone(), Default::default())
                .await
                .map_err(|_| super::CkcredRouteError::NotSent)?;
            let supported = if carries_action {
                let subc_protocol::RouteTarget::ManagementSurface { module_id } = &target else {
                    unreachable!("vault uses the management surface");
                };
                tokio::time::timeout(std::time::Duration::from_secs(2), consumer.catalog_list())
                    .await
                    .ok()
                    .and_then(Result::ok)
                    .is_some_and(|list| catalog_supports_action(&list.modules, module_id))
            } else {
                false
            };
            Ok((route, consumer, supported))
        })
        .map_err(|_| Unavailable)?;
        request_unless_unsupported(&self.unsupported_policy_token_route, route, || {
            include_action(&mut params, binding, supported);
            let body = serde_json::to_vec(&json!({"method": OPERATION, "params": params}))
                .map_err(|_| Unavailable)?;
            run_on(runtime, async move {
                Ok(
                    match consumer.request(&route, body, Default::default()).await {
                        Ok(bytes) => {
                            let bytes = Zeroizing::new(bytes);
                            serde_json::from_slice(&bytes)
                                .map_err(|_| Unavailable.into())
                                .and_then(|reply| decode(WipingValue(reply)))
                        }
                        Err(subc_client_rs::CallError::Module(error))
                            if unsupported(&error.code) =>
                        {
                            Err(Unsupported.into())
                        }
                        Err(subc_client_rs::CallError::Module(error)) => {
                            Err(CredentialFailure::from_vault(
                                Unavailable,
                                VaultRefusal {
                                    code: Some(error.code),
                                    class: None,
                                },
                            ))
                        }
                        Err(_) => Err(Unavailable.into()),
                    },
                )
            })
            .map_err(|_| Unavailable)?
        })
    }
}

fn request_unless_unsupported<R: Copy + Eq>(
    unsupported_route: &std::sync::Mutex<Option<R>>,
    route: R,
    request: impl FnOnce() -> Result<ResolvedCredential, CredentialFailure<PolicyTokenFailure>>,
) -> Result<ResolvedCredential, CredentialFailure<PolicyTokenFailure>> {
    use PolicyTokenFailure::{Unavailable, Unsupported};
    if *unsupported_route.lock().map_err(|_| Unavailable)? == Some(route) {
        return Err(Unsupported.into());
    }
    let response = request();
    if matches!(
        response,
        Err(CredentialFailure {
            error: Unsupported,
            ..
        })
    ) {
        // The base method has no capability advertisement. Remember the
        // probe's answer until the vault reconnects with a new route.
        let mut previous = unsupported_route.lock().map_err(|_| Unavailable)?;
        if *previous != Some(route) {
            tracing::warn!(
                target: "transport",
                "vault does not serve credential.policy_token; refusing policy token requests until the vault route reconnects"
            );
            *previous = Some(route);
        }
    }
    response
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn a_known_unsupported_route_does_not_repeat_the_policy_token_probe() {
        let cached = std::sync::Mutex::new(None);
        let request = || decode(WipingValue(json!({"code":"unknown_method"})));
        let first = request_unless_unsupported(&cached, 1, request).unwrap_err();
        assert_eq!(first.error, PolicyTokenFailure::Unsupported);

        let cached_failure = request_unless_unsupported(&cached, 1, || {
            panic!("must not send a credential request after the route answers unsupported")
        })
        .unwrap_err();
        assert_eq!(cached_failure.error, PolicyTokenFailure::Unsupported);

        let mut sent = false;
        let failure = request_unless_unsupported(&cached, 2, || {
            sent = true;
            request()
        })
        .unwrap_err();
        assert!(sent);
        assert_eq!(failure.error, PolicyTokenFailure::Unsupported);
    }

    #[test]
    fn action_pair_matches_published_sample_only_for_the_advertising_vault() {
        let vectors: Value = serde_json::from_str(include_str!(
            "../../../plexus-module/tests/fixtures/claustrum-broker-action/cases.json"
        ))
        .unwrap();
        let sample = vectors["cases"]
            .as_array()
            .unwrap()
            .iter()
            .find(|case| case["name"] == "issue_action_valid")
            .unwrap();
        let kind = "add_issue_comment";
        let binding = crate::github::vocabulary::check(
            "comment",
            sample["params"]["action_digest"].as_str(),
            [kind],
        )
        .unwrap();
        let plain = params("github_app:plex-alfonso", kind, "org/r");
        let catalog = serde_json::from_value::<Vec<CatalogEntry>>(json!([
            {"module_id":"claustrum", "roles":[], "control_ops":[], "state":"stopped", "capabilities":{"provides":[ACTION_CAPABILITY]}},
            {"module_id":"other-module", "roles":[], "control_ops":[], "state":"running", "capabilities":{"provides":[ACTION_CAPABILITY]}}
        ]))
        .unwrap();
        let mut wire = plain.clone();
        include_action(
            &mut wire,
            Some(&binding),
            catalog_supports_action(&catalog, "claustrum"),
        );
        assert_eq!(wire, plain);
        let mut catalog = catalog;
        catalog[0].state = Some(subc_client_rs::CatalogState::Running);
        include_action(
            &mut wire,
            Some(&binding),
            catalog_supports_action(&catalog, "claustrum"),
        );
        let mut expected = sample["params"].clone();
        expected.as_object_mut().unwrap().remove("policy_version");
        assert_eq!(wire, expected);
    }

    #[test]
    fn decodes_every_vendored_policy_token_case() {
        use PolicyTokenFailure::*;
        let vectors: Value = serde_json::from_str(include_str!(
            "../../tests/fixtures/vault-policy-token-v1/cases.json"
        ))
        .unwrap();
        let cases = vectors["cases"].as_array().unwrap();
        assert_eq!(cases.len(), 14);
        for case in cases {
            assert_eq!(case["method"], "credential.policy_token");
            let name = case["name"].as_str().unwrap();
            let result = decode(WipingValue(case["body"].clone()));
            let expected = match name {
                // These replies name no mode, and only the vault's grants count.
                "issue_none_kind" | "issue_record_replaced_during_mint" => {
                    assert_eq!(result.unwrap_err().error, NotInGrantsMode, "{name}");
                    continue;
                }
                "issue_needs_reauth" | "issue_retired" => AuthRequired,
                "issue_deleted_record" => NotInstalled,
                "issue_record_changed_twice" => Unavailable,
                "issue_ungranted"
                | "issue_wrong_service"
                | "issue_unbound_resource_without_approval" => NotFound,
                "issue_no_approval_members" => ApprovalRequired,
                "issue_old_policy_without_proof" | "issue_policy_changed" => InvalidReply,
                "issue_provider_error" | "issue_store_error" => Unavailable,
                _ => panic!("unrecognized vector {name}"),
            };
            let failure = result.unwrap_err();
            assert_eq!(failure.error, expected, "{name}");
            let refusal = failure.vault_refusal.expect("vault refusal fields");
            let error = &case["body"]["result"]["error"];
            assert_eq!(refusal.code.as_deref(), error["code"].as_str(), "{name}");
            assert_eq!(refusal.class.as_deref(), error["class"].as_str(), "{name}");
        }
    }

    #[test]
    fn decodes_every_vendored_policy_token_mode_case() {
        use PolicyTokenFailure::*;
        let vectors: Value = serde_json::from_str(include_str!(
            "../../tests/fixtures/vault-policy-token-mode-v1/cases.json"
        ))
        .unwrap();
        let cases = vectors["cases"].as_array().unwrap();
        assert_eq!(cases.len(), 9);
        for case in cases {
            assert_eq!(case["method"], OPERATION);
            let name = case["name"].as_str().unwrap();
            let result = decode(WipingValue(case["body"].clone()));
            let expected = match name {
                "grants_mint" => {
                    let case_params = &case["params"];
                    let mut sent = params(
                        case_params["identity"].as_str().unwrap(),
                        case_params["kind"].as_str().unwrap(),
                        case_params["resource"].as_str().unwrap(),
                    );
                    sent["action"] = case_params["action"].clone();
                    sent["action_digest"] = case_params["action_digest"].clone();
                    assert_eq!(&sent, case_params);
                    let token = result.unwrap_or_else(|failure| panic!("{name}: {failure:?}"));
                    assert!(token.payload() == b"fixture-token-1", "{name}");
                    assert_eq!(token.expires_at_ms, Some(4102444800000), "{name}");
                    assert!(!format!("{token:?}").contains("fixture-token-1"));
                    continue;
                }
                "policy_mint" => {
                    assert_eq!(result.unwrap_err().error, NotInGrantsMode);
                    continue;
                }
                "policy_without_version" | "policy_needs_reauth" => NotInGrantsMode,
                "grants_not_in_effect" => NotGiven,
                "grants_paused" => Unavailable,
                "grants_action_required" | "grants_scope_unavailable" => ScopeUnavailable,
                "grants_once_approval_unavailable" => ApprovalRequired,
                _ => panic!("unrecognized vector {name}"),
            };
            let failure = result.unwrap_err();
            assert_eq!(failure.error, expected, "{name}");
            assert_eq!(
                failure.is_action_required(),
                name == "grants_action_required",
                "{name}"
            );
            let refusal = failure.vault_refusal.expect("vault refusal fields");
            let error = &case["body"]["result"]["error"];
            assert_eq!(refusal.code.as_deref(), error["code"].as_str(), "{name}");
            assert_eq!(refusal.class.as_deref(), error["class"].as_str(), "{name}");
        }
    }

    #[test]
    fn rejects_invalid_policy_token_modes() {
        for mode in [json!("unknown"), json!(null), json!(42)] {
            let mint = json!({"result": {
                "token": "fixture-token",
                "expires_at_ms": 4102444800000_i64,
                "permissions": {},
                "repositories": [],
                "mode": mode,
            }});
            let refusal = json!({"result": {"error": {
                "code": "grant_not_in_effect",
                "class": "permanent",
                "mode": mode,
            }}});
            for reply in [mint, refusal] {
                let failure = decode(WipingValue(reply)).unwrap_err();
                assert_eq!(failure.error, PolicyTokenFailure::InvalidReply, "{mode}");
            }
        }
    }

    #[test]
    fn malformed_secret_reply_has_only_a_fixed_error() {
        const TEST: &str =
            "credentials::policy_token::tests::malformed_secret_reply_has_only_a_fixed_error";
        const CANARY: &str = "canary-never-print-me";
        if std::env::var_os("PLEXUS_LOG_STDERR_CHILD").is_none() {
            let output = crate::test_http::bounded::child_test_output(
                TEST,
                &[("PLEXUS_LOG_STDERR_CHILD", "1")],
                "policy token diagnostic",
            );
            assert!(output.status.success());
            let stderr = String::from_utf8_lossy(&output.stderr);
            let stdout = String::from_utf8_lossy(&output.stdout);
            assert!(
                stderr.contains("policy token diagnostic control failure=")
                    && stderr.contains("InvalidReply")
            );
            assert!(!stderr.contains(CANARY) && !stdout.contains(CANARY));
            return;
        }
        crate::test_logging::init_child();
        let reply = WipingValue(
            json!({"result":{"token":"canary-never-print-me", "expires_at_ms":"bad",
            "permissions":{}, "repositories":[], "mode":"grants"}}),
        );
        let failure = decode(reply).unwrap_err();
        assert_eq!(failure.error, PolicyTokenFailure::InvalidReply);
        tracing::warn!(target: "transport", ?failure, "policy token diagnostic control");
    }
}
