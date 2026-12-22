//! The vault's released GitHub action definitions, independent of local grants.
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::LazyLock;

pub const CAPABILITY: &str = "plexus:github.action-digest/v1";
pub const UNSUPPORTED: &str = "action_digest_unsupported";

// Old definitions remain available to older callers. Keep the newest release last.
const RELEASES: &[&str] = &[
    include_str!(
        "../../../plexus-module/tests/fixtures/github-vocabulary-v1/github-vocabulary.json"
    ),
    include_str!(
        "../../../plexus-module/tests/fixtures/github-vocabulary-v1.1/github-vocabulary.json"
    ),
];

#[derive(Deserialize)]
struct Vocabulary {
    actions: Vec<Definition>,
    kinds: Vec<Kind>,
}

#[derive(Deserialize)]
struct Definition {
    id: String,
    definition_digest: String,
    definition: BTreeSet<String>,
}

#[derive(Deserialize)]
struct Kind {
    kind: String,
    class: super::agent_policy::Class,
    approval: super::agent_policy::Approval,
    requests: Vec<super::agent_policy::Request>,
    #[serde(default, deserialize_with = "super::agent_policy::only_true")]
    fallback: bool,
}

static VERSIONS: LazyLock<Vec<Vocabulary>> = LazyLock::new(|| {
    RELEASES
        .iter()
        .map(|release| serde_json::from_str(release).expect("pinned GitHub vocabulary parses"))
        .collect()
});

/// An action and the digest of one released definition of it, bound to the
/// kinds that definition covers. Only these pairs may reach credential.policy_token.
#[derive(Clone, Debug)]
pub struct ActionBinding {
    action: String,
    digest: String,
    kinds: BTreeSet<String>,
}

impl ActionBinding {
    pub fn action(&self) -> &str {
        &self.action
    }

    pub fn digest(&self) -> &str {
        &self.digest
    }

    pub fn covers(&self, kind: &str) -> bool {
        self.kinds.contains(kind)
    }
}

pub fn parse(value: Option<&Value>) -> Result<Option<&str>, &'static str> {
    value
        .map(|value| {
            value
                .as_str()
                .filter(|s| {
                    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
                })
                .ok_or("action_digest")
        })
        .transpose()
}

/// The released definition of `action` that covers `kinds`: the one the caller's
/// digest names, or the newest for a caller that sent none. A vault in grants
/// mode refuses a key request that names no action, and a request without a
/// digest still says what it does.
pub fn check<'a>(
    action: &str,
    digest: Option<&str>,
    kinds: impl IntoIterator<Item = &'a str>,
) -> Result<ActionBinding, &'static str> {
    check_versions(VERSIONS.iter().rev(), action, digest, kinds)
}

/// Internal handle reads have no caller-supplied digest. Use the vocabulary's
/// own action entry for that kind; a different action covering it is not authority.
pub fn internal_read_binding(kind: &str) -> Option<ActionBinding> {
    check(kind, None, [kind]).ok()
}

/// A suffix's active policy kind must also be the unique match under the
/// released definition, not merely have the same name as a released kind.
pub fn check_suffix(
    kind: &str,
    digest: Option<&str>,
    repository: &str,
    args: &Value,
) -> Result<ActionBinding, &'static str> {
    use super::agent_policy::{match_suffix_kinds, SuffixKind, SuffixMatch};
    let versions = VERSIONS.iter().rev().filter(|release| {
        let matched = match_suffix_kinds(
            repository,
            args,
            release.kinds.iter().map(|kind| SuffixKind {
                kind: &kind.kind,
                class: kind.class,
                approval: kind.approval,
                fallback: kind.fallback,
                requests: &kind.requests,
            }),
        );
        matches!(matched, SuffixMatch::Unique(matched) if matched == kind)
    });
    check_versions(versions, kind, digest, [kind])
}

fn check_versions<'a, 'v>(
    versions: impl IntoIterator<Item = &'v Vocabulary>,
    action: &str,
    digest: Option<&str>,
    kinds: impl IntoIterator<Item = &'a str>,
) -> Result<ActionBinding, &'static str> {
    let kinds: Vec<_> = kinds.into_iter().collect();
    versions
        .into_iter()
        .flat_map(|version| &version.actions)
        .find(|entry| {
            entry.id == action
                && digest.is_none_or(|digest| entry.definition_digest == digest)
                && kinds.iter().all(|kind| entry.definition.contains(*kind))
        })
        .map(|entry| ActionBinding {
            action: entry.id.clone(),
            digest: entry.definition_digest.clone(),
            kinds: entry.definition.clone(),
        })
        .ok_or(UNSUPPORTED)
}

pub fn invalid_request() -> Value {
    json!({"error":{"code":"invalid_request","field":"action_digest","transmission":"not_sent"}})
}

pub fn refusal() -> Value {
    json!({"error":{"code":UNSUPPORTED,"transmission":"not_sent","retryable":false}})
}

/// Only reads using an agent's policy token contribute to rollout coverage.
/// Public read wrappers on operator connections don't mint a narrowed bot key.
fn coverage_gaps(versions: &[Vocabulary]) -> BTreeMap<&str, BTreeSet<&str>> {
    let Some(newest) = versions.last() else {
        return BTreeMap::from([(CAPABILITY, BTreeSet::from(["no vocabulary"]))]);
    };
    let mut gaps = BTreeMap::<_, BTreeSet<_>>::new();
    let mut check = |action, kind| {
        if !newest
            .actions
            .iter()
            .any(|entry| entry.id == action && entry.definition.contains(kind))
        {
            gaps.entry(action).or_default().insert(kind);
        }
    };
    use super::{facade::effects, reads::bot};
    for action in effects::REQUEST_KINDS {
        for kind in effects::effects_for_kind(action)
            .iter()
            .chain(effects::reads_for_kind(action).unwrap_or_default())
        {
            check(*action, *kind);
        }
    }
    for action in bot::ACTIONS.iter().chain(bot::BULK_ACTIONS) {
        for kind in bot::kinds_for_read(action) {
            check(action, kind);
        }
    }
    // A repo.get suffix routes through a named, repository-relative GET kind.
    // A new release must not silently drop one carried by an older release.
    for kind in versions.iter().flat_map(|release| &release.kinds) {
        if kind.requests.iter().any(super::agent_policy::is_suffix_get) {
            check(&kind.kind, &kind.kind);
        }
    }
    gaps
}

pub fn complete_coverage() -> bool {
    static COMPLETE: LazyLock<bool> = LazyLock::new(|| coverage_gaps(&VERSIONS).is_empty());
    *COMPLETE
}

#[cfg(test)]
mod tests {
    use super::*;

    const V1_COMMENT: &str = "050bff41fb2c09da3e0554b5d32d0de0c3b865a568cfaea81eba4a20d079619c";

    #[test]
    fn internal_reads_use_their_own_pinned_action_not_an_alias() {
        const TIMELINE: &str = "github.issue_timeline.list";
        const DIGEST: &str = "aeabe3beee7581ebae14e88f4c932bc9b8e36191840c4c57548ddaf17e39cbf2";
        for release in VERSIONS.iter() {
            let binding = check_versions([release], TIMELINE, None, [TIMELINE]).unwrap();
            assert_eq!(binding.action(), TIMELINE);
            assert_eq!(binding.digest(), DIGEST);
            assert!(binding.covers(TIMELINE));
            // The vocabulary covers this kind under `comment`, not an action
            // with the kind's name. Do not borrow the other action's authority.
            assert!(check_versions(
                [release],
                "comment",
                Some(V1_COMMENT),
                ["add_issue_comment"]
            )
            .is_ok());
            assert!(
                check_versions([release], "add_issue_comment", None, ["add_issue_comment"])
                    .is_err()
            );
        }
        let next = Vocabulary {
            kinds: vec![],
            actions: vec![Definition {
                id: TIMELINE.into(),
                definition_digest: "f".repeat(64),
                definition: BTreeSet::from([TIMELINE.into()]),
            }],
        };
        let newest = check_versions(
            std::iter::once(&next).chain(VERSIONS.iter().rev()),
            TIMELINE,
            None,
            [TIMELINE],
        )
        .unwrap();
        assert_eq!(newest.digest(), next.actions[0].definition_digest);
    }

    #[test]
    fn carried_versions_validate_their_own_kind_sets() {
        let next_digest = "f".repeat(64);
        let next = Vocabulary {
            kinds: vec![],
            actions: vec![Definition {
                id: "comment".into(),
                definition_digest: next_digest.clone(),
                definition: BTreeSet::from(["add_issue_comment".into(), "github.issue.get".into()]),
            }],
        };
        let versions = [serde_json::from_str(RELEASES[0]).unwrap(), next];
        let old = check_versions(
            &versions,
            "comment",
            Some(V1_COMMENT),
            ["add_issue_comment"],
        )
        .unwrap();
        assert_eq!(old.digest(), V1_COMMENT);
        assert!(!old.covers("github.issue.get"));
        let legs = ["add_issue_comment", "github.issue.get"];
        assert!(check_versions(&versions, "comment", Some(V1_COMMENT), legs).is_err());
        assert!(check_versions(&versions, "comment", Some(&next_digest), legs).is_ok());
    }

    #[test]
    fn comment_edit_pre_read_requires_the_v1_1_digest() {
        const V1_EDIT: &str = "534260a04c7617a26b2896263e41a98c67bd649b67d665ca477a0a449aab0796";
        const V1_1_EDIT: &str = "b492833683507127022588b204ac39525a42cf9ec176106e09184fb212a15d92";
        let v1: Vocabulary = serde_json::from_str(RELEASES[0]).unwrap();
        let v1_1: Vocabulary = serde_json::from_str(RELEASES[1]).unwrap();
        // Each digest passes against its own release.
        assert!(check_versions(
            std::slice::from_ref(&v1),
            "comment_edit",
            Some(V1_EDIT),
            ["update_issue_comment"]
        )
        .is_ok());
        assert!(check_versions(
            std::slice::from_ref(&v1_1),
            "comment_edit",
            Some(V1_1_EDIT),
            ["update_issue_comment", "github.issue_comment.get"]
        )
        .is_ok());
        // The v1 digest does not gain the v1.1 pre-read, even with both
        // releases loaded.
        assert!(check("comment_edit", Some(V1_EDIT), ["update_issue_comment"]).is_ok());
        assert!(check(
            "comment_edit",
            Some(V1_EDIT),
            ["update_issue_comment", "github.issue_comment.get"]
        )
        .is_err());
        assert!(check(
            "comment_edit",
            Some(V1_1_EDIT),
            ["update_issue_comment", "github.issue_comment.get"]
        )
        .is_ok());
    }

    #[test]
    fn suffix_requires_released_match_as_well_as_the_policy_kind_name() {
        const DIGEST: &str = "f1b5b722c455cee2c8a00420c04c6bbe34751fb3545ba470f3a6721d8293d0fb";
        let args = |path| json!({"owner":"org","repo":"repo","path":path});
        assert!(check_suffix(
            "github.issue.get",
            Some(DIGEST),
            "org/repo",
            &args("issues/42")
        )
        .is_ok());
        assert!(check_suffix(
            "github.issue.get",
            Some(DIGEST),
            "org/repo",
            &args("not-issues/42")
        )
        .is_err());
    }

    #[test]
    fn coverage_reports_missing_narrowed_legs_and_uses_the_newest_version() {
        let gaps = coverage_gaps(&VERSIONS);
        for (action, kinds) in &gaps {
            println!(
                "{action}: {}",
                kinds.iter().copied().collect::<Vec<_>>().join(", ")
            );
        }
        assert_eq!(complete_coverage(), gaps.is_empty());
        let v1: Vocabulary = serde_json::from_str(RELEASES[0]).unwrap();
        assert_eq!(
            coverage_gaps(std::slice::from_ref(&v1))["comment_edit"],
            BTreeSet::from(["github.issue_comment.get"]),
        );
        assert_eq!(
            coverage_gaps(std::slice::from_ref(&v1))["github.actions.job_log"],
            BTreeSet::from(["github.actions.job.get"]),
        );

        let mut complete: Vocabulary = serde_json::from_str(RELEASES[0]).unwrap();
        for (action, kinds) in coverage_gaps(std::slice::from_ref(&v1)) {
            complete
                .actions
                .iter_mut()
                .find(|entry| entry.id == action)
                .unwrap()
                .definition
                .extend(kinds.into_iter().map(str::to_owned));
        }
        assert!(coverage_gaps(&[v1, complete]).is_empty());
    }
}
