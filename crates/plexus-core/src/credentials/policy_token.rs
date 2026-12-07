use super::{
    run_on, CredentialFailure, ResolvedCredential, SubcCkcredRoutePeer, VaultRefusal, WipingValue,
};
use serde_json::{json, Value};
use zeroize::Zeroizing;

pub(super) const OPERATION: &str = "credential.policy_token";

pub(super) fn params(identity: &str, kind: &str, resource: &str, policy_version: i64) -> Value {
    json!({"identity":identity, "service":"github", "kind":kind, "resource":resource,
        "policy_version":policy_version})
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PolicyTokenFailure {
    Unsupported,
    NotFound,
    VersionNotActive,
    ApprovalRequired,
    ApprovalPolicyChanged,
    ScopeUnavailable,
    Unavailable,
    AuthRequired,
    NotInstalled,
    InvalidReply,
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
        let failure = if result.len() == 1 {
            match (refusal.code.as_deref(), refusal.class.as_deref()) {
                (Some("not_found"), Some("permanent")) => NotFound,
                (Some("policy_version_not_active"), Some("permanent")) => VersionNotActive,
                (Some("approval_required"), Some("permanent")) => ApprovalRequired,
                (Some("approval_policy_changed"), Some("permanent")) => ApprovalPolicyChanged,
                (Some("policy_token_scope_unavailable"), Some("permanent")) => ScopeUnavailable,
                (Some("github_unavailable" | "store_error"), Some("transient")) => Unavailable,
                (Some("needs_reauth"), Some("auth_required")) => AuthRequired,
                (Some("not_installed"), Some("permanent")) => NotInstalled,
                _ => InvalidReply,
            }
        } else {
            InvalidReply
        };
        return Err(CredentialFailure::from_vault(failure, refusal));
    }
    if result.len() != 4
        || !body["result"]["permissions"]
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
        params: Value,
    ) -> Result<ResolvedCredential, CredentialFailure<PolicyTokenFailure>> {
        use PolicyTokenFailure::{Unavailable, Unsupported};
        let runtime = self.runtime.as_ref().ok_or(Unavailable)?;
        let consumer = self.consumer.clone();
        let target = self.target.clone();
        let identity = self.identity.clone();
        let (route, consumer) = run_on(runtime, async move {
            let route = consumer
                .open_route(target.clone(), identity.clone(), Default::default())
                .await
                .map_err(|_| super::CkcredRouteError::NotSent)?;
            Ok((route, consumer))
        })
        .map_err(|_| Unavailable)?;
        if *self
            .unsupported_policy_token_route
            .lock()
            .map_err(|_| Unavailable)?
            == Some(route)
        {
            return Err(Unsupported.into());
        }
        let body = serde_json::to_vec(&json!({"method": OPERATION, "params": params}))
            .map_err(|_| Unavailable)?;
        let response = run_on(runtime, async move {
            Ok(
                match consumer.request(&route, body, Default::default()).await {
                    Ok(bytes) => {
                        let bytes = Zeroizing::new(bytes);
                        serde_json::from_slice(&bytes)
                            .map_err(|_| Unavailable.into())
                            .and_then(|reply| decode(WipingValue(reply)))
                    }
                    Err(subc_client_rs::CallError::Module(error)) if unsupported(&error.code) => {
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
        .map_err(|_| Unavailable)?;
        if matches!(
            response,
            Err(CredentialFailure {
                error: Unsupported,
                ..
            })
        ) {
            // The route handle changes when the vault reconnects; only this
            // connection is allowed to fall back without probing again.
            let mut previous = self
                .unsupported_policy_token_route
                .lock()
                .map_err(|_| Unavailable)?;
            if *previous != Some(route) {
                crate::diag!(warn transport: "vault does not serve credential.policy_token; using scoped credentials until the vault route reconnects");
                *previous = Some(route);
            }
        }
        response
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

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
                        params("github_app:plex-alfonso", "add_issue_comment", "org/r", 2),
                        case["params"]
                    );
                    let token = result.unwrap();
                    assert!(token.payload() == b"fixture-token-3");
                    assert_eq!(token.expires_at_ms, Some(4102444800000));
                    assert!(!format!("{token:?}").contains("fixture-token-3"));
                    continue;
                }
                "issue_record_replaced_during_mint" => {
                    let token = result.unwrap();
                    assert_eq!(token.payload(), b"fixture-token-6");
                    assert_eq!(token.expires_at_ms, Some(4102444800000));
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
            assert_eq!(failure.error, expected, "{name}");
            let refusal = failure.vault_refusal.expect("vault refusal fields");
            let error = &case["body"]["result"]["error"];
            assert_eq!(refusal.code.as_deref(), error["code"].as_str(), "{name}");
            assert_eq!(refusal.class.as_deref(), error["class"].as_str(), "{name}");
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
            assert!(stderr.contains("policy token diagnostic control: InvalidReply"));
            assert!(!stderr.contains(CANARY) && !stdout.contains(CANARY));
            return;
        }
        crate::test_logging::init_child();
        let reply =
            WipingValue(json!({"result":{"token":"canary-never-print-me", "expires_at_ms":"bad"}}));
        let failure = decode(reply).unwrap_err();
        assert_eq!(failure.error, PolicyTokenFailure::InvalidReply);
        crate::diag!(warn transport: "policy token diagnostic control: {failure:?}");
    }
}
