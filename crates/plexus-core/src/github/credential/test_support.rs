use super::{
    BotCredentialFailure, BroadSuffix, GithubPolicyTokens, RepoGetFailure, RepoGetToken,
    ResolvedCredential,
};
use crate::github::vocabulary::{self, ActionBinding};
use serde_json::Value;

/// Stands in for a checked policy in tests of routing, not policy selection.
/// Bot legs still use the fixture's existing scoped credential provider.
pub struct FixedHandleReadToken(pub ResolvedCredential);

impl GithubPolicyTokens for FixedHandleReadToken {
    fn prepare_handle_read(
        &self,
        _: &str,
        _: &str,
        _: &str,
        _: &str,
        _: &Value,
    ) -> Result<ResolvedCredential, BotCredentialFailure> {
        Ok(self.0.clone())
    }

    fn prepare(
        &self,
        _: &str,
        _: &str,
        _: &str,
        _: &str,
        _: Option<&ActionBinding>,
    ) -> Result<Option<ResolvedCredential>, BotCredentialFailure> {
        Ok(None)
    }

    fn prepare_repo_get_suffix(
        &self,
        _: &str,
        _: &str,
        _: &str,
        _: &Value,
        _: Option<&ActionBinding>,
    ) -> Result<RepoGetToken, RepoGetFailure> {
        Ok(RepoGetToken::Broad(BroadSuffix {
            template: "-".into(),
            unmatched: false,
        }))
    }

    fn bind_repo_get_suffix(
        &self,
        _: &str,
        _: &Value,
        _: &str,
    ) -> Result<ActionBinding, &'static str> {
        Err(vocabulary::UNSUPPORTED)
    }

    fn record_leg(&self, _: bool, _: Option<BroadSuffix>) {}
}
