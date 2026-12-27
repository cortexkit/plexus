//! The vault's released GitHub action definitions, independent of local grants.
use super::bot_action::{BotAction, Description};
use super::bot_permissions::{Action, Extractor, Leg, Rules};
use super::facade::effects::vocabulary_kind;
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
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
    include_str!(
        "../../../plexus-module/tests/fixtures/github-vocabulary-v1.3/github-vocabulary.json"
    ),
    include_str!(
        "../../../plexus-module/tests/fixtures/github-vocabulary-v1.4/github-vocabulary.json"
    ),
    include_str!(
        "../../../plexus-module/tests/fixtures/github-vocabulary-v1.5/github-vocabulary.json"
    ),
    include_str!(
        "../../../plexus-module/tests/fixtures/github-vocabulary-v1.6/github-vocabulary.json"
    ),
    include_str!(
        "../../../plexus-module/tests/fixtures/github-vocabulary-v1.7/github-vocabulary.json"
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
    class: super::bot_permissions::Class,
    approval: super::bot_permissions::Approval,
    requests: Vec<super::bot_permissions::Request>,
    #[serde(default, deserialize_with = "super::bot_permissions::only_true")]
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

    pub fn requires_explicit_vault_action(&self) -> bool {
        self.action() == BotAction::IssueLabel.description().name
    }

    pub fn kinds(&self) -> impl Iterator<Item = &str> {
        self.kinds.iter().map(String::as_str)
    }
}

/// The rules of the newest carried vocabulary.
pub fn rules() -> &'static Rules {
    static RULES: LazyLock<Rules> = LazyLock::new(|| rules_of(RELEASES.len() - 1));
    &RULES
}

fn rules_of(release: usize) -> Rules {
    let text = RELEASES[release];
    #[derive(Deserialize)]
    struct Document {
        #[serde(rename = "matcher_version")]
        _matcher: Extractor,
        kinds: Vec<super::bot_permissions::Kind>,
    }
    let document: Document = serde_json::from_str(text).expect("pinned GitHub vocabulary parses");
    let version = &VERSIONS[release];
    let actions = BotAction::ALL
        .iter()
        .map(|action| action.description())
        .filter(|description| {
            check_versions(
                [version],
                description.name,
                None,
                definition_kinds(description),
            )
            .is_ok()
        })
        .map(|description| Action {
            action: description.name.to_owned(),
            legs: description
                .writes
                .iter()
                .map(|leg| Leg {
                    kind: vocabulary_kind(leg.action).to_owned(),
                    optional: leg.may_be_left_out,
                })
                .collect(),
        })
        .collect();
    Rules::new(
        format!("{:x}", Sha256::digest(text)),
        document.kinds,
        actions,
    )
    .expect("the pinned GitHub vocabulary is valid")
}

fn definition_kinds(description: &Description) -> impl Iterator<Item = &'static str> {
    description
        .writes
        .iter()
        .map(|leg| leg.action)
        .chain(description.reads.iter().copied())
        .map(vocabulary_kind)
}

/// The kinds of the newest carried vocabulary as it writes them.
#[cfg(test)]
pub(super) fn newest_kinds() -> Value {
    serde_json::from_str::<Value>(RELEASES[RELEASES.len() - 1]).unwrap()["kinds"].take()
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
/// digest names, or the newest for a caller that sent none. The vault refuses a
/// key request that names no action, and a request without a digest still says
/// what it does.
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

/// The kind that a suffix selects must also be the unique match under the
/// released definition, not merely have the same name as a released kind.
pub fn check_suffix(
    kind: &str,
    digest: Option<&str>,
    repository: &str,
    args: &Value,
) -> Result<ActionBinding, &'static str> {
    use super::bot_permissions::{match_suffix_kinds, SuffixKind, SuffixMatch};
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
    use super::reads::bot;
    for action in BotAction::ALL {
        let description = action.description();
        for kind in definition_kinds(description) {
            check(description.name, kind);
        }
    }
    for action in bot::ACTIONS.iter().chain(bot::BULK_ACTIONS) {
        for kind in bot::kinds_for_read(action) {
            check(action, kind);
        }
    }
    // A repo.get suffix routes through a named, repository-relative GET kind.
    // A new release must not silently drop one carried by an older release.
    // A denied kind names paths that nobody reads, so no action has it.
    for kind in versions.iter().flat_map(|release| &release.kinds) {
        if !super::bot_action::facade_read_only(&kind.kind)
            && kind.class != super::bot_permissions::Class::Denied
            && kind
                .requests
                .iter()
                .any(super::bot_permissions::is_suffix_get)
        {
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

    /// The vault decides by digests, so the newest version must not change one
    /// that a caller may still send.
    #[test]
    fn a_newer_version_keeps_every_digest_of_the_one_before() {
        let [.., before, newest] = VERSIONS.as_slice() else {
            panic!("two versions are carried");
        };
        for action in &before.actions {
            let kinds = action.definition.iter().map(String::as_str);
            let digest = Some(action.definition_digest.as_str());
            assert!(
                check_versions([newest], &action.id, digest, kinds).is_ok(),
                "{}",
                action.id
            );
        }
    }

    fn catalog() -> Vec<crate::manifest::ActionBaseline> {
        let json = subc_jsonc::jsonc_to_json(include_str!("../../../../catalog/github_rest.jsonc"))
            .unwrap();
        serde_json::from_str::<crate::manifest::AppManifest>(&json)
            .unwrap()
            .actions_baseline
    }

    /// Every bot request Plexus knows is served, and a read by its own kind
    /// before the one for all other repository paths.
    #[test]
    fn the_vocabularys_rules_serve_every_bot_request_and_read() {
        use crate::github::bot_permissions::{check_github, SuffixMatch};
        // Compare with the release itself: `rules()` derives its leg order and
        // optionality locally, while the vault publishes an unordered set.
        let release: Value = serde_json::from_str(RELEASES.last().unwrap()).unwrap();
        let mut released_writes: BTreeMap<_, _> = release["actions"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|action| action["effect"] != "read")
            .map(|action| (action["id"].as_str().unwrap(), &action["definition"]))
            .collect();
        for action in BotAction::ALL {
            let description = action.description();
            let definition = released_writes.remove(description.name).unwrap_or_else(|| {
                panic!("{} is missing in the newest vocabulary", description.name)
            });
            let released: BTreeSet<_> = definition
                .as_array()
                .unwrap()
                .iter()
                .map(|kind| kind.as_str().unwrap())
                .collect();
            assert_eq!(
                released,
                definition_kinds(description).collect(),
                "{}",
                description.name
            );
        }
        assert!(
            released_writes.is_empty(),
            "unrouted releases: {released_writes:?}"
        );

        // Compare local ownership checks with the release's kind definitions,
        // not with the action legs assembled by rules_of.
        let rules = rules();
        let checked = check_github(rules, &catalog());
        let mut every: Vec<_> = BotAction::ALL
            .iter()
            .map(|kind| kind.description().name.to_owned())
            .collect();
        every.sort_unstable();
        assert_eq!(checked.served, every, "{:?}", checked.unserved);
        for (path, kind) in [
            ("commits/6f1c2e0/status", "github.commit.status"),
            ("compare/main...topic", "github.repo.read_other"),
        ] {
            let args = json!({"owner":"org","repo":"repo","path":path});
            assert_eq!(
                rules.match_repo_get_suffix("org/repo", &args),
                SuffixMatch::Unique(kind)
            );
            assert!(checked.serves_kind(kind), "{kind}");
            let binding = check_suffix(kind, None, "org/repo", &args).unwrap();
            assert_eq!(binding.action(), kind);
        }
    }

    #[test]
    fn denied_paths_stay_closed_whatever_the_query_and_their_neighbours_open() {
        use crate::github::bot_permissions::{check_github, SuffixMatch};
        let rules = rules();
        let served = check_github(rules, &catalog());
        let selects = |path: &str, query: Value| {
            let args = json!({"owner":"org","repo":"repo","path":path,"query":query});
            match rules.match_repo_get_suffix("org/repo", &args) {
                SuffixMatch::Unique(kind) if served.serves_kind(kind) => Some(kind),
                _ => None,
            }
        };
        for path in [
            "actions/secrets",
            "actions/secrets/DEPLOY_KEY",
            "actions/variables",
            "environments/production/secrets",
            "secret-scanning/alerts",
            "dependabot/alerts/3",
            "security-advisories",
            "collaborators",
            "collaborators/someone",
            "keys",
            "hooks/7/deliveries",
            "actions/runners",
            "traffic/views",
        ] {
            for query in [json!({}), json!({"per_page":"100"}), json!({"x":"y"})] {
                assert_eq!(selects(path, query.clone()), None, "{path} {query}");
            }
        }
        for path in [
            "collaborators/someone/permission",
            "branches/main/protection",
            "git/ref/heads/main",
        ] {
            assert_eq!(
                selects(path, json!({})),
                Some("github.repo.read_other"),
                "{path}"
            );
        }
    }

    #[test]
    fn reads_select_the_kind_that_the_gh_shim_selects() {
        use crate::github::bot_permissions::SuffixMatch;
        let samples: Value = serde_json::from_str(include_str!(
            "../../tests/fixtures/github-read-selection-v1.3/github-read-selection-v1.3.json"
        ))
        .unwrap();
        // The samples were recorded with v1.3.
        let rules = rules_of(2);
        assert_eq!(samples["vocabulary_sha256"], rules.sha256);
        let repository = samples["repository"].as_str().unwrap();
        let (owner, repo) = repository.split_once('/').unwrap();
        let cases = samples["cases"].as_array().unwrap();
        assert_eq!(cases.len(), 67);
        for case in cases {
            // The repository itself has its own catalog action; only the paths
            // below it are matched.
            if case["path"] == "" {
                assert_eq!(case["expected"], "github.repo.get");
                continue;
            }
            let args = json!({"owner":owner,"repo":repo,"path":case["path"],"query":case["query"]});
            let selected = match rules.match_repo_get_suffix(repository, &args) {
                SuffixMatch::Unique(kind) => kind,
                SuffixMatch::None => "refused",
                SuffixMatch::Ambiguous => "ambiguous",
            };
            // The shim never sends an encoded colon. Plexus also serves callers
            // that encode a label or a file name, and decodes it once.
            let encoded_colon = case["path"].as_str().unwrap().contains("%3A");
            let expected = if encoded_colon {
                "github.repo.read_other"
            } else {
                case["expected"].as_str().unwrap()
            };
            assert_eq!(selected, expected, "{} {}", case["path"], case["query"]);
        }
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
        // With a gap Plexus takes back CAPABILITY, and callers stop sending the
        // digests that the vault asks for.
        assert!(gaps.is_empty(), "{gaps:?}");
        assert!(complete_coverage());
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
            let kinds = kinds.into_iter().map(str::to_owned);
            match complete.actions.iter_mut().find(|entry| entry.id == action) {
                Some(entry) => entry.definition.extend(kinds),
                // Requests that came after the first release.
                None => complete.actions.push(Definition {
                    id: action.into(),
                    definition_digest: "f".repeat(64),
                    definition: kinds.collect(),
                }),
            }
        }
        assert!(coverage_gaps(&[v1, complete]).is_empty());
    }
}
