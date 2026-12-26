//! "Always allow", as a person signs it for several computers.
//!
//! One Fonso may use one tool of a plugin, or send email from one account to one address or
//! domain, without asking each time. Its signed form is defined here for both directions:
//! [`Unasked::row`] draws a permission up and [`Unasked::read`] reads one back. A row that isn't
//! exactly in this form counts for nothing, because whatever counts here runs without a question.

use std::collections::{BTreeMap, BTreeSet};

use cortexkit_fleet_guard::cingulate_grant::{
    resource_label, Action, Effect, Holder, Resource, ResourceKind, RowInput, Subject, SubjectKind,
};
use cortexkit_fleet_guard::Review;
use serde::Serialize;
use serde_json::Value;

use crate::email::Recipients;
use crate::manifest::{ActionBaseline, AppManifest, TargetKind, Tools};
use crate::targets::TargetScope;

/// What the id of a permission for one tool begins with. The tool's name follows.
const USE_TOOL: &str = "tool.unasked:";
const SEND_EMAIL: &str = "email.send_unasked";

/// Every wording this action ever had. Plexus writes the first one; see `READ_WORDS`.
const SEND_EMAIL_WORDS: &[&str] = &["Always send email"];

/// What the use of this tool is called. "Always", as on the card's choice: these run without a
/// question, and access to a plugin has its own words for what asks first.
fn use_words(tool: &str) -> String {
    format!("Always use {tool}")
}

/// Changed only together with the forms below, because then every digest changes and each
/// permission signed until then stops counting.
const DEFINITION_VERSION: u32 = 1;

/// What a Fonso may do without asking.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum What {
    /// One tool, by the name that its server gives it.
    Tool(String),
    Email {
        /// The address that sends, in lower case. A computer can have another account signed in
        /// with the same plugin, so the address is part of what the person signed.
        account: String,
        to: Recipients,
    },
}

/// One "Always allow" for several computers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Unasked {
    pub agent_id: String,
    pub package: String,
    pub what: What,
    /// Names the tool, or the package's email tools, as they were when the person signed.
    pub definition_digest: String,
}

/// Whether an action of a signed row belongs to this kind of permission.
pub(super) fn is_unasked(action_id: &str) -> bool {
    action_id == SEND_EMAIL || action_id.starts_with(USE_TOOL)
}

/// The account as it's signed and compared.
pub(crate) fn account_key(address: &str) -> String {
    address.to_lowercase()
}

/// The id of a sending account in a signed row. An npm package name has no colon.
pub(crate) fn account_subject(package: &str, account: &str) -> String {
    format!("{package}:{account}")
}

fn recipients_key(to: &Recipients) -> String {
    match to {
        Recipients::Exact(address) => format!("exact:{address}"),
        Recipients::Domain(domain) => format!("domain:{domain}"),
        Recipients::Anyone => "anyone".into(),
    }
}

/// `None` for a key that isn't in the form in which the addresses of a call are compared: it
/// could never fit one.
fn recipients_of(key: &str) -> Option<Recipients> {
    if key == "anyone" {
        return Some(Recipients::Anyone);
    }
    if let Some(domain) = key.strip_prefix("domain:") {
        return Some(Recipients::Domain(domain.to_owned()));
    }
    let address = key.strip_prefix("exact:")?;
    (TargetKind::Email
        .normalize_rule_value(TargetScope::Exact, address)
        .as_deref()
        == Some(address))
    .then(|| Recipients::Exact(address.to_owned()))
}

impl What {
    pub(crate) fn action_id(&self) -> String {
        match self {
            Self::Tool(name) => format!("{USE_TOOL}{name}"),
            Self::Email { .. } => SEND_EMAIL.into(),
        }
    }

    /// The account and the key of the place, for the table that a call is checked against.
    pub(crate) fn place(&self) -> Option<(&str, String)> {
        match self {
            Self::Tool(_) => None,
            Self::Email { account, to } => Some((account, recipients_key(to))),
        }
    }

    /// The reverse of [`Self::action_id`] and [`Self::place`].
    pub(crate) fn from_parts(action_id: &str, place: Option<(&str, &str)>) -> Option<Self> {
        match place {
            // "Every tool" is never signed, and no tool has this name.
            None => action_id
                .strip_prefix(USE_TOOL)
                .filter(|name| !matches!(*name, "" | "*"))
                .map(|name| Self::Tool(name.to_owned())),
            Some((account, key)) => {
                let own_form = account.contains('@') && account_key(account) == account;
                (action_id == SEND_EMAIL && own_form)
                    .then(|| recipients_of(key))
                    .flatten()
                    .map(|to| Self::Email {
                        account: account.to_owned(),
                        to,
                    })
            }
        }
    }
}

impl Unasked {
    /// The signed row. `reads` says that the tool only reads things.
    ///
    /// `None` when the library has no form for the address.
    pub(crate) fn row(&self, reads: bool) -> Option<RowInput> {
        let (subject, resource, label, effect) = match &self.what {
            What::Tool(name) => (
                (SubjectKind::Package, self.package.clone()),
                None,
                use_words(name),
                if reads { Effect::Read } else { Effect::Change },
            ),
            What::Email { account, to } => {
                let kind = ResourceKind::Email;
                let key = recipients_key(to);
                (
                    (
                        SubjectKind::Connection,
                        account_subject(&self.package, account),
                    ),
                    Some(Resource {
                        kind,
                        label: resource_label(kind, &key)?,
                        key,
                    }),
                    SEND_EMAIL_WORDS[0].to_owned(),
                    Effect::Send,
                )
            }
        };
        Some(RowInput {
            holder: Holder::Agent {
                agent_id: self.agent_id.clone(),
                workers: None,
            },
            subject: Subject {
                kind: subject.0,
                id: subject.1,
                destination: None,
            },
            resource,
            actions: vec![Action {
                id: self.what.action_id(),
                definition_digest: self.definition_digest.clone(),
                label,
                effect,
            }],
            groups: Vec::new(),
            methods: None,
        })
    }

    /// Read one signed row. The second value says whether the person read that it only reads.
    pub(crate) fn read(
        holder: &Holder,
        subject: &Subject,
        resource: Option<&Resource>,
        actions: &[Action],
    ) -> Result<(Self, bool), Review> {
        // A later version may know such a row, so it isn't refused for good.
        const UNSUPPORTED: Review = Review::NotYet("row_unsupported");

        let (
            Holder::Agent {
                agent_id,
                workers: None,
            },
            [action],
        ) = (holder, actions)
        else {
            return Err(UNSUPPORTED);
        };
        let (package, place) = match (subject.kind, resource) {
            (SubjectKind::Package, None) => (subject.id.as_str(), None),
            // Without an address it would allow every email, and nobody is ever asked that.
            (SubjectKind::Connection, Some(resource)) if resource.kind == ResourceKind::Email => {
                let (package, account) = subject.id.split_once(':').ok_or(UNSUPPORTED)?;
                (package, Some((account, resource.key.as_str())))
            }
            _ => return Err(UNSUPPORTED),
        };
        let what = What::from_parts(&action.id, place).ok_or(UNSUPPORTED)?;
        let label = action.label.as_str();
        // The person has to have read words that Plexus uses, and what it does to things outside.
        let shown_right = match &what {
            What::Tool(name) => {
                label == use_words(name) && matches!(action.effect, Effect::Read | Effect::Change)
            }
            What::Email { .. } => {
                SEND_EMAIL_WORDS.contains(&label) && action.effect == Effect::Send
            }
        };
        if !shown_right {
            return Err(Review::Never("display_mismatch"));
        }
        let unasked = Self {
            agent_id: agent_id.clone(),
            package: package.to_owned(),
            what,
            definition_digest: action.definition_digest.clone(),
        };
        Ok((unasked, action.effect == Effect::Read))
    }

    /// Whether both allow the same, also when a tool changed between the two.
    pub(crate) fn same_permission(&self, other: &Self) -> bool {
        self.agent_id == other.agent_id && self.package == other.package && self.what == other.what
    }
}

/// A tool that the plugin's server lists now.
pub(crate) struct ListedTool {
    digest: String,
    /// Going by the server's marks and the package's review only. A label that the person changed
    /// is theirs on this computer: a permission that was signed for "it only reads" because of it
    /// would count on no other computer.
    reads: bool,
}

impl ListedTool {
    /// `schema_hash` and `marks_hash` name the input schema and the annotations that the server
    /// gives the tool. `only_tightens` is for a plugin of another publisher, whose package can't
    /// call a tool less risky than its server does. `None` when no digest can be made of them.
    pub(crate) fn new(
        manifest: &AppManifest,
        name: &str,
        schema_hash: &str,
        marks_hash: &str,
        marks: &Value,
        only_tightens: bool,
    ) -> Option<Self> {
        #[derive(Serialize)]
        struct Tool<'a> {
            version: u32,
            server: &'a str,
            tool: &'a str,
            input_schema: &'a str,
            marks: &'a str,
        }
        let reviewed = manifest
            .actions_baseline
            .iter()
            .find(|action| action.name == name);
        Some(Self {
            digest: digest(&Tool {
                version: DEFINITION_VERSION,
                server: &manifest.transport.url,
                tool: name,
                input_schema: schema_hash,
                marks: marks_hash,
            })?,
            reads: crate::catalog::server_label(reviewed, marks, only_tightens).1 == "read",
        })
    }

    pub(crate) fn digest(&self) -> &str {
        &self.digest
    }

    pub(crate) fn reads(&self) -> bool {
        self.reads
    }
}

/// The tools with which a package sends email now.
pub(crate) fn mail_tools(manifest: &AppManifest) -> Vec<String> {
    mail_actions(manifest)
        .map(|action| action.name.clone())
        .collect()
}

fn mail_actions(manifest: &AppManifest) -> impl Iterator<Item = &ActionBaseline> {
    manifest
        .actions_baseline
        .iter()
        .filter(|action| action.email_send == Some(true) && action.unavailable.is_none())
}

/// The digest of the tools with which a package sends email, and of what their arguments are
/// limited to. A package version with another such tool or another limit has another digest, so
/// the person is asked once more. `None` for a package that sends no email.
pub(crate) fn email_digest(manifest: &AppManifest) -> Option<String> {
    #[derive(Serialize)]
    struct EmailTools<'a> {
        version: u32,
        tools: BTreeMap<&'a str, Limits<'a>>,
    }
    #[derive(Serialize)]
    struct Limits<'a> {
        #[serde(skip_serializing_if = "Option::is_none")]
        args_allowed: Option<BTreeSet<&'a str>>,
        #[serde(skip_serializing_if = "Option::is_none")]
        args_fixed: Option<&'a BTreeMap<String, Value>>,
    }
    if manifest.tools != Some(Tools::FromServer) {
        return None;
    }
    let tools: BTreeMap<_, _> = mail_actions(manifest)
        .map(|action| {
            let limits = Limits {
                args_allowed: action
                    .args_allowed
                    .as_ref()
                    .map(|args| args.iter().map(String::as_str).collect()),
                args_fixed: action.args_fixed.as_ref(),
            };
            (action.name.as_str(), limits)
        })
        .collect();
    (!tools.is_empty())
        .then(|| {
            digest(&EmailTools {
                version: DEFINITION_VERSION,
                tools,
            })
        })
        .flatten()
}

/// The tools of the package that a permission for one tool never covers: those that send email or
/// have other destinations, because it names none, and those that return credentials.
pub(super) fn never_unasked(manifest: &AppManifest) -> BTreeSet<String> {
    manifest
        .actions_baseline
        .iter()
        .filter(|action| {
            action.email_send == Some(true)
                || action.targets.is_some()
                || action.returns_credential_material()
        })
        .map(|action| action.name.clone())
        .collect()
}

fn digest(form: &impl Serialize) -> Option<String> {
    let form = serde_json::to_value(form).ok()?;
    let hash = crate::jcs::jcs_sha256(&form).ok()?;
    hash.strip_prefix("sha256:").map(str::to_owned)
}
