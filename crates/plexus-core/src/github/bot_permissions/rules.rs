use serde::de::{self, MapAccess, Visitor};
use serde::{Deserialize, Deserializer};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

pub(super) const MAX_INTEGER: i64 = (1 << 53) - 1;

/// Which GitHub requests exist for a bot, and how the vault narrows the key for
/// each. They come from the vocabulary that this version carries, never from
/// the vault.
#[derive(Clone, Debug)]
pub struct Rules {
    /// The digest of the vocabulary they were made from.
    pub sha256: String,
    pub kinds: Vec<Kind>,
    pub actions: Vec<Action>,
}

impl Rules {
    pub(in crate::github) fn new(
        sha256: String,
        kinds: Vec<Kind>,
        actions: Vec<Action>,
    ) -> Result<Self, String> {
        let rules = Self {
            sha256,
            kinds,
            actions,
        };
        rules.validate_names()?;
        rules.validate_fallback()?;
        Ok(rules)
    }

    /// Whether this is a read that a bot makes with its own key, without a
    /// question to the person.
    pub fn is_agent_read(&self, kind: &str) -> bool {
        self.kinds.iter().any(|entry| {
            entry.kind == kind
                && entry.class == Class::Read
                && entry.approval == Approval::None
                && matches!(entry.identity, Identity::Agent)
        })
    }

    fn validate_names(&self) -> Result<(), String> {
        for names in [
            self.kinds
                .iter()
                .map(|k| k.kind.as_str())
                .collect::<Vec<_>>(),
            self.actions.iter().map(|a| a.action.as_str()).collect(),
        ] {
            let mut unique = BTreeSet::new();
            if let Some(invalid) = names
                .into_iter()
                .find(|name| name.is_empty() || !unique.insert(*name))
            {
                return Err(format!("empty or duplicate name: {invalid:?}"));
            }
        }
        Ok(())
    }

    /// A fallback kind reads any repository path that no other kind names, so
    /// it can only be the one reviewed read, never a wider or a writing one.
    fn validate_fallback(&self) -> Result<(), String> {
        let mut fallbacks = self.kinds.iter().filter(|kind| kind.fallback);
        let Some(kind) = fallbacks.next() else {
            return Ok(());
        };
        let reviewed = kind.class == Class::Read
            && kind.approval == Approval::None
            && kind.ownership.is_none()
            && matches!(kind.requests.as_slice(), [Request::Rest(rest)]
                if rest.method == "GET"
                    && rest.host == "api.github.com"
                    && rest.path == FALLBACK_PATH
                    && rest.body.is_none()
                    && rest.query.is_none());
        if !reviewed || fallbacks.next().is_some() {
            return Err(format!("invalid fallback kind: {:?}", kind.kind));
        }
        Ok(())
    }
}

const FALLBACK_PATH: &str = "/repos/{owner}/{repo}/{path*}";

pub(crate) fn lower_hex(value: &str, len: usize) -> bool {
    value.len() == len
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

#[derive(Debug, Clone, Deserialize)]
#[serde(remote = "Self")]
pub struct Binding {
    pub service: Service,
    pub agent: String,
    pub identity: String,
    pub resources: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Service {
    Github,
}

/// The vocabulary writes `fallback` only as `true`.
pub(in crate::github) fn only_true<'de, D: Deserializer<'de>>(d: D) -> Result<bool, D::Error> {
    if bool::deserialize(d)? {
        Ok(true)
    } else {
        Err(de::Error::custom("must be true or omitted"))
    }
}

/// The version of the request matching that the vocabulary was written for.
#[derive(Debug, Deserialize)]
pub enum Extractor {
    #[serde(rename = "github-rest-graphql/v1")]
    GitHubV1,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(remote = "Self", deny_unknown_fields)]
pub struct Kind {
    pub kind: String,
    pub class: Class,
    pub approval: Approval,
    pub identity: Identity,
    #[serde(deserialize_with = "Deserialize::deserialize")]
    pub credential: Option<Credential>,
    #[serde(deserialize_with = "Deserialize::deserialize")]
    pub ownership: Option<Ownership>,
    pub requests: Vec<Request>,
    #[serde(deserialize_with = "Deserialize::deserialize")]
    pub consent: Option<Consent>,
    /// Matches a read only when no other kind does.
    #[serde(default, deserialize_with = "only_true")]
    pub fallback: bool,
}

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Class {
    Read,
    Speech,
    Operator,
    Denied,
}

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Approval {
    None,
    Once,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Identity {
    Agent,
    Anonymous,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(remote = "Self", deny_unknown_fields)]
pub struct Credential {
    pub github_permissions: BTreeMap<String, Permission>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Permission {
    Read,
    Write,
    Admin,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(remote = "Self", deny_unknown_fields)]
pub struct Ownership {
    pub check: OwnershipCheck,
    pub reads: Vec<String>,
}

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum OwnershipCheck {
    OwnComment,
    OwnLastComment,
    StrangersComment,
    OwnIssue,
    IssueInRepository,
    OwnPullRequest,
    OwnPullRequests,
    OwnStackPullRequests,
    OwnThreadPullRequest,
    ThreadInRepository,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(remote = "Self", deny_unknown_fields)]
pub struct Consent {
    pub fields: Vec<String>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Request {
    Rest(Box<RestRequest>),
    Graphql(GraphqlRequest),
}

#[derive(Clone, Debug, Deserialize)]
#[serde(remote = "Self", deny_unknown_fields)]
pub struct RestRequest {
    pub method: String,
    pub host: String,
    pub path: String,
    pub body: Option<Constraints<Scalar>>,
    pub query: Option<Constraints<String>>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(
    remote = "Self",
    deny_unknown_fields,
    bound(deserialize = "T: Deserialize<'de>")
)]
pub struct Constraints<T> {
    #[serde(default)]
    pub required: Vec<String>,
    #[serde(default)]
    pub optional: Vec<String>,
    #[serde(default)]
    pub fixed: BTreeMap<String, T>,
    #[serde(default)]
    pub forbidden: Vec<String>,
    #[serde(default)]
    pub additional: Additional,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(untagged)]
pub enum Scalar {
    String(String),
    Integer(i64),
    Boolean(bool),
    Null,
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Additional {
    #[default]
    Deny,
    Allow,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(remote = "Self", deny_unknown_fields)]
pub struct GraphqlRequest {
    pub operation: Operation,
    pub fields: Vec<String>,
    #[serde(default)]
    pub arguments: BTreeMap<String, Predicate>,
}

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Operation {
    Query,
    Mutation,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Predicate {
    RepositoryInScope,
    NodeInScope,
}

#[derive(Clone, Debug)]
#[cfg_attr(test, derive(Deserialize, serde::Serialize))]
pub struct Action {
    pub action: String,
    pub legs: Vec<Leg>,
}

#[derive(Clone, Debug)]
#[cfg_attr(test, derive(Deserialize, serde::Serialize))]
pub struct Leg {
    pub kind: String,
    pub optional: bool,
}

// Serde normally accepts both named objects and positional arrays for structs.
// Pass only a map to the derived field decoder; the vault uses named objects.
macro_rules! object_only {
    ($($model:ty),+ $(,)?) => {$ (
        impl<'de> Deserialize<'de> for $model {
            fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
                struct Object;

                impl<'de> Visitor<'de> for Object {
                    type Value = $model;

                    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                        f.write_str("an object with named fields")
                    }

                    fn visit_map<A: MapAccess<'de>>(self, map: A) -> Result<Self::Value, A::Error> {
                        <$model>::deserialize(de::value::MapAccessDeserializer::new(map))
                    }
                }

                d.deserialize_map(Object)
            }
        }
    )+};
}

object_only!(
    Binding,
    Kind,
    Credential,
    Ownership,
    Consent,
    RestRequest,
    Constraints<Scalar>,
    Constraints<String>,
    GraphqlRequest,
);
