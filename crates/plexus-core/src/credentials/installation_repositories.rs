use super::{CredentialFailure, VaultRefusal};
use serde::Deserialize;
use serde_json::Value;

pub(super) const OPERATION: &str = "credential.installation_repositories";
const MAX_REPOSITORIES: usize = 1_000;

/// A complete, token-free installation snapshot returned by the vault. A newer
/// vault may report more about a repository; what isn't read here is ignored,
/// so that such a vault doesn't cut a bot off from its repositories.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct InstallationRepositories {
    pub repository_selection: String,
    pub total_count: u64,
    pub repositories: Vec<InstallationRepository>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct InstallationRepository {
    pub full_name: String,
    pub private: bool,
    /// GitHub allows no writes to an archived repository. A vault that doesn't
    /// report this yet leaves it out.
    #[serde(default)]
    pub archived: bool,
}

#[cfg(any(test, feature = "test-support"))]
impl InstallationRepositories {
    pub fn selected<I, S>(names: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        Self::for_test("selected", names)
    }

    pub fn all<I, S>(names: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        Self::for_test("all", names)
    }

    fn for_test<I, S>(selection: &str, names: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        let repositories = names
            .into_iter()
            .map(|full_name| InstallationRepository {
                full_name: full_name.into(),
                private: false,
                archived: false,
            })
            .collect::<Vec<_>>();
        Self {
            repository_selection: selection.into(),
            total_count: repositories.len() as u64,
            repositories,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InstallationRepositoriesFailure {
    Unsupported,
    NotFound,
    NotInstalled,
    NeedsReauth,
    InstallationUnusable,
    GithubUnavailable,
    TooMany,
    ListingChanged,
    Unavailable,
    InvalidReply,
}

impl InstallationRepositoriesFailure {
    pub fn code(self) -> &'static str {
        use InstallationRepositoriesFailure::*;
        match self {
            Unsupported => "installation_repositories_unsupported",
            NotFound => "installation_repositories_not_found",
            NotInstalled => "installation_repositories_not_installed",
            NeedsReauth => "installation_repositories_needs_reauth",
            InstallationUnusable => "installation_repositories_installation_unusable",
            GithubUnavailable => "installation_repositories_github_unavailable",
            TooMany => "installation_repositories_too_many",
            ListingChanged => "installation_repositories_listing_changed",
            Unavailable => "installation_repositories_unavailable",
            InvalidReply => "installation_response_invalid",
        }
    }

    /// Whether repeating the same vault read can succeed without a person
    /// repairing the App, its grant, or the installed vault version.
    pub fn retryable(self) -> bool {
        matches!(
            self,
            Self::GithubUnavailable | Self::ListingChanged | Self::Unavailable
        )
    }
}

pub(super) fn unsupported(code: &str) -> bool {
    matches!(code, "unknown_method" | "unsupported_method")
}

pub(super) fn decode(
    reply: Value,
) -> Result<InstallationRepositories, CredentialFailure<InstallationRepositoriesFailure>> {
    use InstallationRepositoriesFailure::*;
    if reply.get("result").is_none() && reply["code"].as_str().is_some_and(unsupported) {
        return Err(Unsupported.into());
    }
    let result = reply["result"].as_object().ok_or_else(|| {
        CredentialFailure::from_vault(InvalidReply, VaultRefusal::from_error(&reply))
    })?;
    if let Some(error) = result.get("error") {
        let refusal = VaultRefusal::from_error(error);
        let failure = if result.len() == 1 {
            match (refusal.code.as_deref(), refusal.class.as_deref()) {
                (Some("not_found"), Some("permanent")) => NotFound,
                (Some("not_installed"), Some("permanent")) => NotInstalled,
                (Some("needs_reauth"), Some("auth_required")) => NeedsReauth,
                (Some("installation_unusable"), Some("permanent")) => InstallationUnusable,
                (Some("github_unavailable"), Some("transient")) => GithubUnavailable,
                (Some("too_many"), Some("permanent")) => TooMany,
                (Some("listing_changed"), Some("transient")) => ListingChanged,
                _ => InvalidReply,
            }
        } else {
            InvalidReply
        };
        return Err(CredentialFailure::from_vault(failure, refusal));
    }
    let listing: InstallationRepositories =
        serde_json::from_value(Value::Object(result.clone())).map_err(|_| InvalidReply)?;
    if !matches!(listing.repository_selection.as_str(), "selected" | "all")
        || listing.repositories.len() > MAX_REPOSITORIES
        || listing.total_count != listing.repositories.len() as u64
    {
        return Err(InvalidReply.into());
    }
    Ok(listing)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use sha2::{Digest, Sha256};
    use InstallationRepositoriesFailure::*;

    const SAMPLES: &str =
        include_str!("../../tests/fixtures/vault-wire/installation-repositories-v1/samples.json");
    /// The same cases from a vault that also reports which repositories are archived.
    const SAMPLES_WITH_ARCHIVED: &str =
        include_str!("../../tests/fixtures/vault-wire/installation-repositories-v1.1/samples.json");

    #[test]
    fn vendored_samples_keep_their_pinned_bytes() {
        for (samples, digest) in [
            (
                SAMPLES,
                "39b9ed3ae3166bdc10062cfc931697f1eba2e7649bffda2845c002b1087019bf",
            ),
            (
                SAMPLES_WITH_ARCHIVED,
                "87a2c30f920371901005377a734ade7874b2bf4b5196589b29e012a6368ee3cf",
            ),
        ] {
            assert_eq!(hex::encode(Sha256::digest(samples.as_bytes())), digest);
        }
    }

    #[test]
    fn decodes_every_vendored_installation_repositories_sample() {
        assert_samples(SAMPLES, false);
    }

    #[test]
    fn decodes_which_repositories_the_vault_reports_as_archived() {
        assert_samples(SAMPLES_WITH_ARCHIVED, true);
    }

    fn assert_samples(samples: &str, reports_archived: bool) {
        let samples: Value = serde_json::from_str(samples).unwrap();
        let samples = samples.as_array().unwrap();
        assert_eq!(samples.len(), 6);
        for sample in samples {
            let case = sample["case"].as_str().unwrap();
            assert_eq!(sample["request"]["method"], OPERATION);
            assert_eq!(
                sample["request"]["params"],
                json!({"credential_id":"github_app:example-app"})
            );
            let decoded = decode(sample["response"].clone());
            let expected = match case {
                "selected" => {
                    let listing = decoded.unwrap();
                    assert_eq!(listing.repository_selection, "selected");
                    assert_eq!(listing.total_count, 2);
                    assert_eq!(listing.repositories[0].full_name, "example-org/alpha");
                    assert!(listing.repositories[0].private);
                    assert_eq!(listing.repositories[1].full_name, "example-org/beta");
                    assert!(!listing.repositories[1].private);
                    assert_eq!(listing.repositories[0].archived, reports_archived);
                    assert!(!listing.repositories[1].archived);
                    continue;
                }
                "all-two-pages" => {
                    let listing = decoded.unwrap();
                    assert_eq!(listing.repository_selection, "all");
                    assert_eq!(listing.total_count, 101);
                    assert_eq!(listing.repositories.len(), 101);
                    assert_eq!(listing.repositories[100].full_name, "example-org/last");
                    let archived = listing.repositories.iter().filter(|r| r.archived);
                    assert_eq!(archived.count(), if reports_archived { 34 } else { 0 });
                    continue;
                }
                "too-many" => TooMany,
                "listing-changed" => ListingChanged,
                "no-grant" => NotFound,
                "upstream-failure" => GithubUnavailable,
                _ => panic!("unrecognized sample {case}"),
            };
            let failure = decoded.unwrap_err();
            assert_eq!(failure.error, expected, "{case}");
            assert_eq!(
                failure.error.retryable(),
                matches!(case, "listing-changed" | "upstream-failure"),
                "{case}"
            );
            let error = &sample["response"]["result"]["error"];
            let refusal = failure.vault_refusal.unwrap();
            assert_eq!(refusal.code.as_deref(), error["code"].as_str());
            assert_eq!(refusal.class.as_deref(), error["class"].as_str());
        }
    }

    #[test]
    fn archived_is_optional_but_must_be_a_boolean() {
        let listing = |repository: Value| {
            decode(
                json!({"result":{"repository_selection":"all","total_count":1,
                "repositories":[repository]}}),
            )
        };
        for (repository, archived) in [
            (json!({"full_name":"org/repo","private":true}), false),
            (
                json!({"full_name":"org/repo","private":true,"archived":false}),
                false,
            ),
            (
                json!({"full_name":"org/repo","private":true,"archived":true}),
                true,
            ),
        ] {
            assert_eq!(
                listing(repository).unwrap().repositories[0].archived,
                archived
            );
        }
        let failure =
            listing(json!({"full_name":"org/repo","private":true,"archived":null})).unwrap_err();
        assert_eq!(failure.error, InvalidReply);
    }

    #[test]
    fn a_newer_vault_may_report_more() {
        let listing = decode(
            json!({"result":{"repository_selection":"all","total_count":1,
            "listed_at_ms":1, "repositories":[
                {"full_name":"org/repo","private":true,"visibility":"internal"}]}}),
        )
        .unwrap();
        assert_eq!(listing.repositories[0].full_name, "org/repo");
    }

    #[test]
    fn maps_every_documented_refusal_to_its_final_or_retryable_code() {
        for (vault_code, class, expected, retryable) in [
            ("not_found", "permanent", NotFound, false),
            ("not_installed", "permanent", NotInstalled, false),
            ("needs_reauth", "auth_required", NeedsReauth, false),
            (
                "installation_unusable",
                "permanent",
                InstallationUnusable,
                false,
            ),
            ("github_unavailable", "transient", GithubUnavailable, true),
            ("too_many", "permanent", TooMany, false),
            ("listing_changed", "transient", ListingChanged, true),
        ] {
            let failure = decode(json!({"result":{"error":{
                "code":vault_code,"class":class
            }}}))
            .unwrap_err();
            assert_eq!(failure.error, expected, "{vault_code}");
            assert_eq!(failure.error.retryable(), retryable, "{vault_code}");
            assert_eq!(
                failure.error.code(),
                format!("installation_repositories_{vault_code}")
            );
        }
        assert!(Unavailable.retryable());
        assert_eq!(Unavailable.code(), "installation_repositories_unavailable");
        assert!(!InvalidReply.retryable());
        assert_eq!(InvalidReply.code(), "installation_response_invalid");
    }

    #[test]
    fn rejects_unsupported_methods_and_malformed_snapshots_without_a_fallback() {
        for code in ["unknown_method", "unsupported_method"] {
            let failure = decode(json!({"code":code})).unwrap_err();
            assert_eq!(failure.error, Unsupported);
            assert_eq!(
                failure.error.code(),
                "installation_repositories_unsupported"
            );
            assert!(!failure.error.retryable());
        }
        for reply in [
            json!({"result":{"repository_selection":"selected","total_count":1,"repositories":[]}}),
            json!({"result":{"repository_selection":"selected","total_count":0,"repositories":[{"full_name":"org/repo"}]}}),
            json!({"result":{"repository_selection":"unknown","total_count":0,"repositories":[]}}),
            json!({"result":{"error":{"class":"transient","code":"too_many"}}}),
        ] {
            assert_eq!(decode(reply).unwrap_err().error, InvalidReply);
        }
    }
}
