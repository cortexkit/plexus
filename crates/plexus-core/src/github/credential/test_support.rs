use super::{
    BotCredentialDenial, BotCredentialFailure, GithubPolicyTokens, RepoGetFailure,
    ResolvedCredential,
};
use crate::github::vocabulary::{self, ActionBinding};
use serde_json::Value;

/// Stands in for a successful policy mint in tests of routing, not policy selection.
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
    ) -> Result<ResolvedCredential, BotCredentialFailure> {
        Ok(self.0.clone())
    }

    fn prepare_repo_get_suffix(
        &self,
        _: &str,
        _: &str,
        _: &str,
        _: &Value,
        _: Option<&ActionBinding>,
    ) -> Result<ResolvedCredential, RepoGetFailure> {
        Ok(self.0.clone())
    }

    fn bind_repo_get_suffix(
        &self,
        _: &str,
        _: &Value,
        _: Option<&str>,
    ) -> Result<ActionBinding, &'static str> {
        Err(vocabulary::UNSUPPORTED)
    }

    fn record_leg(&self) {}
}

/// Supplies a scripted mint to tests that pause or fail credential preparation.
pub struct ScriptedPolicyToken<F>(pub F);

impl<F> GithubPolicyTokens for ScriptedPolicyToken<F>
where
    F: Fn() -> Result<ResolvedCredential, BotCredentialDenial> + Send + Sync,
{
    fn prepare_handle_read(
        &self,
        _: &str,
        _: &str,
        _: &str,
        _: &str,
        _: &Value,
    ) -> Result<ResolvedCredential, BotCredentialFailure> {
        (self.0)().map_err(Into::into)
    }

    fn prepare(
        &self,
        _: &str,
        _: &str,
        _: &str,
        _: &str,
        _: Option<&ActionBinding>,
    ) -> Result<ResolvedCredential, BotCredentialFailure> {
        (self.0)().map_err(Into::into)
    }

    fn prepare_repo_get_suffix(
        &self,
        _: &str,
        _: &str,
        _: &str,
        _: &Value,
        _: Option<&ActionBinding>,
    ) -> Result<ResolvedCredential, RepoGetFailure> {
        (self.0)().map_err(|denial| BotCredentialFailure::from(denial).into())
    }

    fn bind_repo_get_suffix(
        &self,
        _: &str,
        _: &Value,
        _: Option<&str>,
    ) -> Result<ActionBinding, &'static str> {
        Err(vocabulary::UNSUPPORTED)
    }

    fn record_leg(&self) {}
}
