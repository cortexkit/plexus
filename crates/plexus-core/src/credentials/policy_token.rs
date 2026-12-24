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

/// `policy_version` is the signed policy the caller applied. A vault in grants
/// mode has none to compare, so the member is left out then.
pub(super) fn params(
    identity: &str,
    kind: &str,
    resource: &str,
    policy_version: Option<i64>,
) -> Value {
    let mut params =
        json!({"identity":identity, "service":"github", "kind":kind, "resource":resource});
    if let Some(version) = policy_version {
        params["policy_version"] = json!(version);
    }
    params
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
    NotFound,
    VersionNotActive,
    ApprovalRequired,
    ApprovalPolicyChanged,
    ScopeUnavailable,
    ActionDigestUnsupported,
    Unavailable,
    AuthRequired,
    NotInstalled,
    InvalidReply,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum PolicyTokenMode {
    #[default]
    Policy,
    Grants,
}

impl PolicyTokenMode {
    fn decode(member: Option<&Value>) -> Result<Self, PolicyTokenFailure> {
        match member {
            None => Ok(Self::Policy),
            Some(value) => match value.as_str() {
                Some("policy") => Ok(Self::Policy),
                Some("grants") => Ok(Self::Grants),
                _ => Err(PolicyTokenFailure::InvalidReply),
            },
        }
    }
}

#[derive(Debug)]
pub struct PolicyToken {
    pub credential: ResolvedCredential,
    pub mode: PolicyTokenMode,
}

#[derive(Clone, Copy)]
pub struct PolicyTokenRejection {
    pub failure: PolicyTokenFailure,
    pub mode: PolicyTokenMode,
}

impl From<PolicyTokenFailure> for PolicyTokenRejection {
    fn from(failure: PolicyTokenFailure) -> Self {
        Self {
            failure,
            mode: PolicyTokenMode::default(),
        }
    }
}

impl std::fmt::Debug for PolicyTokenRejection {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.failure.fmt(f)
    }
}

impl CredentialFailure<PolicyTokenRejection> {
    pub fn is_grants_action_required(&self) -> bool {
        self.error.mode == PolicyTokenMode::Grants
            && self.error.failure == PolicyTokenFailure::ScopeUnavailable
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
) -> Result<PolicyToken, CredentialFailure<PolicyTokenRejection>> {
    use PolicyTokenFailure::*;
    let body = &reply.0;
    if body.get("result").is_none() && body["code"].as_str().is_some_and(unsupported) {
        return Err(PolicyTokenRejection::from(Unsupported).into());
    }
    let result = body["result"].as_object().ok_or_else(|| {
        CredentialFailure::from_vault(InvalidReply.into(), VaultRefusal::from_error(body))
    })?;
    if let Some(error) = result.get("error") {
        let refusal = VaultRefusal::from_error(error);
        let mode = match PolicyTokenMode::decode(error.get("mode")) {
            Ok(mode) => mode,
            Err(failure) => return Err(CredentialFailure::from_vault(failure.into(), refusal)),
        };
        let failure = if result.len() == 1 {
            match (refusal.code.as_deref(), refusal.class.as_deref()) {
                (Some("not_found"), Some("permanent")) => NotFound,
                (Some("policy_version_not_active"), Some("permanent")) => VersionNotActive,
                (Some("approval_required"), Some("permanent")) => ApprovalRequired,
                (Some("approval_policy_changed"), Some("permanent")) => ApprovalPolicyChanged,
                (Some("policy_token_scope_unavailable"), Some("permanent")) => ScopeUnavailable,
                (Some(crate::github::vocabulary::UNSUPPORTED), Some("permanent")) => {
                    ActionDigestUnsupported
                }
                (Some("github_unavailable" | "store_error"), Some("transient")) => Unavailable,
                (Some("needs_reauth"), Some("auth_required")) => AuthRequired,
                (Some("not_installed"), Some("permanent")) => NotInstalled,
                (Some("grant_not_in_effect"), Some("permanent"))
                    if mode == PolicyTokenMode::Grants =>
                {
                    NotFound
                }
                (Some("grant_paused"), Some("transient")) if mode == PolicyTokenMode::Grants => {
                    Unavailable
                }
                (Some(ACTION_REQUIRED), Some("permanent")) if mode == PolicyTokenMode::Grants => {
                    ScopeUnavailable
                }
                (Some("once_approval_unavailable"), Some("permanent"))
                    if mode == PolicyTokenMode::Grants =>
                {
                    ApprovalRequired
                }
                _ => InvalidReply,
            }
        } else {
            InvalidReply
        };
        return Err(CredentialFailure::from_vault(
            PolicyTokenRejection { failure, mode },
            refusal,
        ));
    }
    let mode_member = result.get("mode");
    let mode = PolicyTokenMode::decode(mode_member).map_err(PolicyTokenRejection::from)?;
    let invalid = PolicyTokenRejection {
        failure: InvalidReply,
        mode,
    };
    if result.len() != 4 + usize::from(mode_member.is_some())
        || !body["result"]["permissions"]
            .as_object()
            .is_some_and(|permissions| permissions.values().all(Value::is_string))
        || !body["result"]["repositories"]
            .as_array()
            .is_some_and(|repositories| repositories.iter().all(Value::is_string))
    {
        return Err(invalid.into());
    }
    let token = body["result"]["token"]
        .as_str()
        .filter(|token| !token.is_empty())
        .ok_or(invalid)?;
    let expiry = body["result"]["expires_at_ms"].as_i64().ok_or(invalid)?;
    // The reply carries no version of the vault's `github_app:` record, so the
    // version slot is 0. Nothing reads it: plexus asks the vault again for every
    // GitHub request it sends (each step of a bot write, each pre-read) and keeps
    // no copy, so a replaced or revoked record is refused by the vault on the
    // next request.
    Ok(PolicyToken {
        credential: ResolvedCredential::new(token.as_bytes().to_vec(), Some(expiry), 0),
        mode,
    })
}

impl SubcCkcredRoutePeer {
    pub(super) fn call_policy_token(
        &self,
        mut params: Value,
        binding: Option<&ActionBinding>,
    ) -> Result<PolicyToken, CredentialFailure<PolicyTokenRejection>> {
        use PolicyTokenFailure::{Unavailable, Unsupported};
        let unavailable = PolicyTokenRejection::from(Unavailable);
        let unsupported_reply = PolicyTokenRejection::from(Unsupported);
        let runtime = self.runtime.as_ref().ok_or(unavailable)?;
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
        .map_err(|_| unavailable)?;
        request_unless_unsupported(&self.unsupported_policy_token_route, route, || {
            include_action(&mut params, binding, supported);
            let body = serde_json::to_vec(&json!({"method": OPERATION, "params": params}))
                .map_err(|_| unavailable)?;
            run_on(runtime, async move {
                Ok(
                    match consumer.request(&route, body, Default::default()).await {
                        Ok(bytes) => {
                            let bytes = Zeroizing::new(bytes);
                            serde_json::from_slice(&bytes)
                                .map_err(|_| unavailable.into())
                                .and_then(|reply| decode(WipingValue(reply)))
                        }
                        Err(subc_client_rs::CallError::Module(error))
                            if unsupported(&error.code) =>
                        {
                            Err(unsupported_reply.into())
                        }
                        Err(subc_client_rs::CallError::Module(error)) => {
                            Err(CredentialFailure::from_vault(
                                unavailable,
                                VaultRefusal {
                                    code: Some(error.code),
                                    class: None,
                                },
                            ))
                        }
                        Err(_) => Err(unavailable.into()),
                    },
                )
            })
            .map_err(|_| unavailable)?
        })
    }
}

fn request_unless_unsupported<R: Copy + Eq>(
    unsupported_route: &std::sync::Mutex<Option<R>>,
    route: R,
    request: impl FnOnce() -> Result<PolicyToken, CredentialFailure<PolicyTokenRejection>>,
) -> Result<PolicyToken, CredentialFailure<PolicyTokenRejection>> {
    let unavailable = PolicyTokenRejection::from(PolicyTokenFailure::Unavailable);
    let unsupported = PolicyTokenRejection::from(PolicyTokenFailure::Unsupported);
    if *unsupported_route.lock().map_err(|_| unavailable)? == Some(route) {
        return Err(unsupported.into());
    }
    let response = request();
    if matches!(
        response,
        Err(CredentialFailure {
            error: PolicyTokenRejection {
                failure: PolicyTokenFailure::Unsupported,
                ..
            },
            ..
        })
    ) {
        // The base method has no capability advertisement. Remember the
        // probe's answer until the vault reconnects with a new route.
        let mut previous = unsupported_route.lock().map_err(|_| unavailable)?;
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
        assert_eq!(first.error.failure, PolicyTokenFailure::Unsupported);

        let cached_failure = request_unless_unsupported(&cached, 1, || {
            panic!("must not send a credential request after the route answers unsupported")
        })
        .unwrap_err();
        assert_eq!(
            cached_failure.error.failure,
            PolicyTokenFailure::Unsupported
        );

        let mut sent = false;
        let failure = request_unless_unsupported(&cached, 2, || {
            sent = true;
            request()
        })
        .unwrap_err();
        assert!(sent);
        assert_eq!(failure.error.failure, PolicyTokenFailure::Unsupported);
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
        let legacy = params("github_app:plex-alfonso", kind, "org/r", Some(2));
        let catalog = serde_json::from_value::<Vec<CatalogEntry>>(json!([
            {"module_id":"claustrum", "roles":[], "control_ops":[], "state":"stopped", "capabilities":{"provides":[ACTION_CAPABILITY]}},
            {"module_id":"other-module", "roles":[], "control_ops":[], "state":"running", "capabilities":{"provides":[ACTION_CAPABILITY]}}
        ]))
        .unwrap();
        let mut wire = legacy.clone();
        include_action(
            &mut wire,
            Some(&binding),
            catalog_supports_action(&catalog, "claustrum"),
        );
        assert_eq!(wire, legacy);
        let mut catalog = catalog;
        catalog[0].state = Some(subc_client_rs::CatalogState::Running);
        include_action(
            &mut wire,
            Some(&binding),
            catalog_supports_action(&catalog, "claustrum"),
        );
        assert_eq!(wire, sample["params"]);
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
                "issue_none_kind" => {
                    assert_eq!(
                        params(
                            "github_app:plex-alfonso",
                            "add_issue_comment",
                            "org/r",
                            Some(2)
                        ),
                        case["params"]
                    );
                    let token = result.unwrap();
                    assert_eq!(token.mode, PolicyTokenMode::Policy);
                    assert!(token.credential.payload() == b"fixture-token-3");
                    assert_eq!(token.credential.expires_at_ms, Some(4102444800000));
                    assert!(!format!("{token:?}").contains("fixture-token-3"));
                    continue;
                }
                "issue_record_replaced_during_mint" => {
                    let token = result.unwrap();
                    assert_eq!(token.mode, PolicyTokenMode::Policy);
                    assert_eq!(token.credential.payload(), b"fixture-token-6");
                    assert_eq!(token.credential.expires_at_ms, Some(4102444800000));
                    continue;
                }
                "issue_needs_reauth" | "issue_retired" => AuthRequired,
                "issue_deleted_record" => NotInstalled,
                "issue_record_changed_twice" => Unavailable,
                "issue_ungranted"
                | "issue_wrong_service"
                | "issue_unbound_resource_without_approval" => NotFound,
                "issue_old_policy_without_proof" => VersionNotActive,
                "issue_no_approval_members" => ApprovalRequired,
                "issue_policy_changed" => ApprovalPolicyChanged,
                "issue_provider_error" | "issue_store_error" => Unavailable,
                _ => panic!("unrecognized vector {name}"),
            };
            let failure = result.unwrap_err();
            assert_eq!(failure.error.failure, expected, "{name}");
            assert_eq!(failure.error.mode, PolicyTokenMode::Policy, "{name}");
            let refusal = failure.vault_refusal.expect("vault refusal fields");
            let error = &case["body"]["result"]["error"];
            assert_eq!(refusal.code.as_deref(), error["code"].as_str(), "{name}");
            assert_eq!(refusal.class.as_deref(), error["class"].as_str(), "{name}");
        }
    }

    #[test]
    fn decodes_every_vendored_policy_token_mode_case() {
        use PolicyTokenFailure::*;
        use PolicyTokenMode::{Grants, Policy};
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
            let (mode, expected) = match name {
                "policy_mint" | "grants_mint" => {
                    let token = result.unwrap_or_else(|failure| panic!("{name}: {failure:?}"));
                    let mode = if name == "policy_mint" {
                        Policy
                    } else {
                        Grants
                    };
                    assert_eq!(token.mode, mode, "{name}");
                    assert!(token.credential.payload() == b"fixture-token-1", "{name}");
                    assert_eq!(
                        token.credential.expires_at_ms,
                        Some(4102444800000),
                        "{name}"
                    );
                    continue;
                }
                "policy_without_version" => (Policy, VersionNotActive),
                "policy_needs_reauth" => (Policy, AuthRequired),
                "grants_not_in_effect" => (Grants, NotFound),
                "grants_paused" => (Grants, Unavailable),
                "grants_action_required" | "grants_scope_unavailable" => (Grants, ScopeUnavailable),
                "grants_once_approval_unavailable" => (Grants, ApprovalRequired),
                _ => panic!("unrecognized vector {name}"),
            };
            let failure = result.unwrap_err();
            assert_eq!(failure.error.mode, mode, "{name}");
            assert_eq!(failure.error.failure, expected, "{name}");
            assert_eq!(
                failure.is_grants_action_required(),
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
                "code": "policy_version_not_active",
                "class": "permanent",
                "mode": mode,
            }}});
            for reply in [mint, refusal] {
                let failure = decode(WipingValue(reply)).unwrap_err();
                assert_eq!(
                    failure.error.failure,
                    PolicyTokenFailure::InvalidReply,
                    "{mode}"
                );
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
        let reply =
            WipingValue(json!({"result":{"token":"canary-never-print-me", "expires_at_ms":"bad"}}));
        let failure = decode(reply).unwrap_err();
        assert_eq!(failure.error.failure, PolicyTokenFailure::InvalidReply);
        tracing::warn!(target: "transport", ?failure, "policy token diagnostic control");
    }
}
