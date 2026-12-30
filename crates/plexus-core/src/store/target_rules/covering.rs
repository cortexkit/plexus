//! Whether a "Don't allow" leaves anything of a permission.
//!
//! A permission that is covered completely has no effect. The pages say so (`stopped_by`), and
//! nobody can add one. The question is the same for a rule about a tool or an address, for an
//! email rule, and for a "Don't allow" from this computer or from another one.

use std::borrow::Cow;

use cortexkit_fleet_guard::cingulate_grant::{
    AccessRequest, DenyRow, RequestedResource, RequestedSubject, SubjectKind,
};

use super::super::catalog_plugins::mail_tools_on_conn;
use super::super::email_rules::{self, EmailRule};
use super::super::fleet_allows::{self, SharedAllow};
use super::super::fleet_denies::{self, tool_action, SharedDeny, SEND_EMAIL};
use super::*;
use crate::email::{Account, Recipients};
use crate::fleet_guard::unasked::{account_key, What};

/// The account that a permission lets email out from.
#[derive(Clone, Copy)]
enum Sender<'a> {
    SignIn(&'a Account),
    /// A shared permission knows only the address, in the form of [`account_key`].
    Address(&'a str),
}

impl Sender<'_> {
    /// The address of a sign-in is only shown. The other two say which sign-in it is.
    fn is(self, account: &Account) -> bool {
        match self {
            Self::SignIn(sender) => {
                sender.credential_id == account.credential_id
                    && sender.account_id == account.account_id
            }
            Self::Address(address) => account_key(&account.address) == address,
        }
    }
}

/// A permission, as far as the question needs it.
pub(in crate::storage) struct Allowed<'a> {
    connection: &'a str,
    holder: Cow<'a, RuleHolder>,
    /// `None` for every tool.
    tools: Option<&'a [String]>,
    /// One destination that stands for all of them. `None` when the permission is about calls
    /// without one, too.
    destination: Option<Target>,
    /// The account that sends, when this permission lets email out.
    sender: Option<Sender<'a>>,
}

impl<'a> Allowed<'a> {
    pub fn by_rule(connection: &'a str, rule: &'a NewTargetRule) -> Self {
        Self {
            connection,
            holder: Cow::Borrowed(&rule.holder),
            tools: (rule.action != "*").then(|| std::slice::from_ref(&rule.action)),
            destination: match &rule.target {
                RuleTarget::Action => None,
                RuleTarget::Target { kind, scope, value } => Some(Target {
                    kind: *kind,
                    value: kind.any_within(*scope, value),
                }),
            },
            sender: None,
        }
    }

    pub fn by_email_rule(
        connection: &'a str,
        agent: &str,
        sender: &'a Account,
        tools: &'a [String],
        recipients: &Recipients,
    ) -> Self {
        Self::by_email(connection, agent, Sender::SignIn(sender), tools, recipients)
    }

    /// `mail_tools` are the tools with which the plugin sends email.
    fn by_shared(connection: &'a str, allow: &'a SharedAllow, mail_tools: &'a [String]) -> Self {
        let agent = &allow.unasked.agent_id;
        match &allow.unasked.what {
            What::Tool(tool) => Self {
                connection,
                holder: Cow::Owned(RuleHolder::Agent(agent.clone())),
                tools: Some(std::slice::from_ref(tool)),
                destination: None,
                sender: None,
            },
            What::Email { account, to } => {
                Self::by_email(connection, agent, Sender::Address(account), mail_tools, to)
            }
        }
    }

    fn by_email(
        connection: &'a str,
        agent: &str,
        sender: Sender<'a>,
        tools: &'a [String],
        recipients: &Recipients,
    ) -> Self {
        let kind = TargetKind::Email;
        Self {
            connection,
            holder: Cow::Owned(RuleHolder::Agent(agent.into())),
            tools: Some(tools),
            destination: Some(Target {
                kind,
                value: match recipients {
                    Recipients::Exact(address) => kind.any_within(TargetScope::Exact, address),
                    Recipients::Domain(domain) => kind.any_within(TargetScope::Domain, domain),
                    Recipients::Anyone => kind.anywhere(),
                },
            }),
            sender: Some(sender),
        }
    }

    /// Whether every tool of this permission is one that the test accepts.
    fn all_tools(&self, test: impl Fn(&str) -> bool) -> bool {
        match self.tools {
            // No tool has this name, so only a "Don't allow" about all tools accepts it.
            None => test("*"),
            Some(tools) => !tools.is_empty() && tools.iter().all(|tool| test(tool)),
        }
    }

    /// The Fonso that this permission is for. A "Don't allow" about one Fonso covers no
    /// permission for several.
    fn fonso(&self) -> String {
        match &*self.holder {
            RuleHolder::Agent(id) => id.clone(),
            RuleHolder::Paired { caller, selector } if selector == "exact_claim" => {
                serde_json::from_str::<Value>(&caller.canonical_claim_identity)
                    .ok()
                    .and_then(|claim| claim["agent_id"].as_str().map(str::to_owned))
                    .unwrap_or_default()
            }
            _ => String::new(),
        }
    }
}

/// A "Don't allow" of any kind.
enum No<'a> {
    Rule(&'a TargetRule),
    /// A block for email, which stops every tool that sends it.
    Mail(&'a EmailRule),
    /// One row of a shared one.
    Shared(&'a SharedDeny, &'a DenyRow),
}

impl No<'_> {
    fn covers_completely(&self, allow: &Allowed<'_>, packages: &BTreeMap<String, String>) -> bool {
        match self {
            Self::Rule(row) => {
                let deny = &row.rule;
                row.connection_id == allow.connection
                    && allow.all_tools(|tool| deny.action == "*" || deny.action == tool)
                    && (deny.holder == *allow.holder
                        || (deny.holder == RuleHolder::AnyLocal
                            && matches!(*allow.holder, RuleHolder::Agent(_) | RuleHolder::Module)))
                    && match (&deny.target, &allow.destination) {
                        (RuleTarget::Action, _) => true,
                        (RuleTarget::Target { kind, scope, value }, Some(target)) => {
                            *kind == target.kind && kind.refuses(*scope, value, &target.value)
                        }
                        (RuleTarget::Target { .. }, None) => false,
                    }
            }
            Self::Mail(block) => {
                block.connection_id == allow.connection
                    && matches!(&*allow.holder, RuleHolder::Agent(id) if *id == block.agent_id)
                    && allow.sender.is_some_and(|sender| sender.is(&block.account))
                    && allow
                        .destination
                        .as_ref()
                        .is_some_and(|to| block.recipients.refusal_rank(&to.value).is_some())
            }
            Self::Shared(deny, row) => {
                let Some(package) = packages.get(allow.connection) else {
                    return false;
                };
                let fonso = allow.fonso();
                let key = allow
                    .destination
                    .as_ref()
                    .map(|target| (target.kind, target.kind.requested_key(&target.value)));
                let resource = key.as_ref().map(|(kind, key)| RequestedResource {
                    kind: kind.resource_kind(),
                    key,
                });
                let refused = |action_id: &str| {
                    deny.row_covers(
                        row,
                        &AccessRequest {
                            agent_id: &fonso,
                            project_root: None,
                            subject: RequestedSubject {
                                kind: SubjectKind::Package,
                                id: package,
                            },
                            resource,
                            action_id,
                        },
                    )
                };
                (allow.sender.is_some() && refused(SEND_EMAIL))
                    || allow.all_tools(|tool| refused(&tool_action(tool)))
            }
        }
    }
}

/// The "Don't allow" that leaves nothing of a permission.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CoveringDeny {
    /// The rule that a refused call would name.
    pub rule_id: String,
    /// Its row on the pages, which differs from the rule for a shared one: that can have several.
    pub row_id: String,
    /// What it's about, for a person.
    pub scope: String,
    /// An address, host or domain, as distinct from the English name of an action.
    pub target: Option<String>,
    /// It counts on several computers, so it can't be removed here.
    pub shared: bool,
}

impl CoveringDeny {
    fn new(no: &No<'_>) -> Self {
        let local = |id: &str, scope: String, target| Self {
            rule_id: id.to_owned(),
            row_id: id.to_owned(),
            scope,
            target,
            shared: false,
        };
        match no {
            No::Rule(row) => {
                let action = &row.rule.action;
                match &row.rule.target {
                    RuleTarget::Action => local(
                        &row.rule_id,
                        crate::permissions::rule_short_title(action, action, None),
                        None,
                    ),
                    RuleTarget::Target { value, .. } => {
                        local(&row.rule_id, value.clone(), Some(value.clone()))
                    }
                }
            }
            No::Mail(block) => {
                let target = match &block.recipients {
                    crate::email::Recipients::Exact(value)
                    | crate::email::Recipients::Domain(value) => Some(value.clone()),
                    crate::email::Recipients::Anyone => None,
                };
                local(&block.rule_id, block.recipients.label(), target)
            }
            No::Shared(deny, row) => Self {
                rule_id: deny.rule_id(),
                row_id: deny.row_id(row),
                scope: match (row.resource(), row.actions()) {
                    (Some(resource), _) => resource.label.clone(),
                    (None, Some(actions)) => {
                        let labels: Vec<_> =
                            actions.iter().map(|action| action.label.clone()).collect();
                        crate::permissions::joined(&labels)
                    }
                    (None, None) => "all actions".into(),
                },
                target: row.resource().map(|resource| resource.label.clone()),
                shared: true,
            },
        }
    }
}

/// Everything that can leave a permission without effect.
struct Denies {
    rules: Vec<TargetRule>,
    mail: Vec<EmailRule>,
    shared: Vec<SharedDeny>,
    packages: BTreeMap<String, String>,
}

impl Denies {
    fn read_on_conn(
        conn: &Connection,
        owner: &str,
        connection: Option<&str>,
    ) -> rusqlite::Result<Self> {
        let mut rules = live_rules_on_conn(conn, owner, connection, None)?;
        rules.retain(|row| row.rule.effect == RuleEffect::Deny);
        let mut mail = email_rules::live_rules_on_conn(conn, owner, None)?;
        mail.retain(|rule| rule.effect == RuleEffect::Deny);
        Ok(Self {
            rules,
            mail,
            shared: fleet_denies::read_on_conn(conn, None)?,
            packages: fleet_denies::packages_on_conn(conn, owner, connection)?,
        })
    }

    /// Of several, one of this computer is named first: the person can remove it right here.
    fn covering(&self, allow: &Allowed<'_>) -> Option<CoveringDeny> {
        let covers = |no: &No<'_>| no.covers_completely(allow, &self.packages);
        let rule = self
            .rules
            .iter()
            .filter(|row| covers(&No::Rule(row)))
            .max_by_key(|row| (rule_specificity(&row.rule), std::cmp::Reverse(&row.rule_id)))
            .map(No::Rule);
        let mail = || self.mail.iter().map(No::Mail).find(covers);
        let shared = || {
            self.shared
                .iter()
                .flat_map(|deny| {
                    let rows = deny.payload.rows().iter();
                    rows.map(move |row| No::Shared(deny, row))
                })
                .find(covers)
        };
        rule.or_else(mail)
            .or_else(shared)
            .map(|no| CoveringDeny::new(&no))
    }
}

pub(in crate::storage) fn covering_deny_on(
    conn: &Connection,
    owner: &str,
    allow: &Allowed<'_>,
) -> rusqlite::Result<Option<CoveringDeny>> {
    Ok(Denies::read_on_conn(conn, owner, Some(allow.connection))?.covering(allow))
}

impl PlexusStore {
    /// For prompt wording only: whether another denial would still cover the
    /// target after removing this local rule.
    pub fn target_deny_remains(&self, owner: &str, row: &TargetRule) -> Result<bool, StoreError> {
        self.inner.with_read(|conn| {
            let mut denies = Denies::read_on_conn(conn, owner, Some(&row.connection_id))?;
            denies.rules.retain(|deny| deny.rule_id != row.rule_id);
            Ok(denies
                .covering(&Allowed::by_rule(&row.connection_id, &row.rule))
                .is_some())
        })
    }

    /// For prompt wording only: whether another denial would still cover any
    /// of the mail tools of this rule for the same recipient.
    pub fn email_deny_remains(&self, owner: &str, row: &EmailRule) -> Result<bool, StoreError> {
        self.inner.with_read(|conn| {
            let mut denies = Denies::read_on_conn(conn, owner, Some(&row.connection_id))?;
            denies.mail.retain(|deny| deny.rule_id != row.rule_id);
            Ok(row.actions.iter().any(|tool| {
                denies
                    .covering(&Allowed::by_email_rule(
                        &row.connection_id,
                        &row.agent_id,
                        &row.account,
                        std::slice::from_ref(tool),
                        &row.recipients,
                    ))
                    .is_some()
            }))
        })
    }
}

/// The permissions that have no effect, each with the row of the "Don't allow" that covers it.
pub(crate) fn stopped_rules_on_conn(
    conn: &Connection,
    owner: &str,
    connection: Option<&str>,
) -> rusqlite::Result<BTreeMap<String, String>> {
    let denies = Denies::read_on_conn(conn, owner, connection)?;
    let mut stopped = BTreeMap::new();
    for row in live_rules_on_conn(conn, owner, connection, None)? {
        if row.rule.effect == RuleEffect::Allow {
            let covering = denies.covering(&Allowed::by_rule(&row.connection_id, &row.rule));
            stopped.extend(covering.map(|deny| (row.rule_id, deny.row_id)));
        }
    }
    let mut shared = fleet_allows::permissions_on_conn(conn)?;
    shared.retain(|allow| matches!(allow.unasked.what, What::Tool(_)));
    stopped.extend(stopped_shared_on_conn(conn, &denies, connection, &shared)?);
    Ok(stopped)
}

/// The same for shared permissions that aren't in the table, because they're paused.
pub(crate) fn stopped_while_paused_on_conn<'a>(
    conn: &Connection,
    owner: &str,
    allows: impl IntoIterator<Item = &'a SharedAllow>,
) -> rusqlite::Result<BTreeMap<String, String>> {
    let denies = Denies::read_on_conn(conn, owner, None)?;
    stopped_shared_on_conn(conn, &denies, None, allows)
}

/// Which of these shared permissions have no effect here.
fn stopped_shared_on_conn<'a>(
    conn: &Connection,
    denies: &Denies,
    connection: Option<&str>,
    allows: impl IntoIterator<Item = &'a SharedAllow>,
) -> rusqlite::Result<BTreeMap<String, String>> {
    let mut stopped = BTreeMap::new();
    let connections = fleet_allows::connections_on_conn(conn)?;
    for allow in allows {
        let Some(here) = connections
            .get(&allow.unasked.package)
            .filter(|here| connection.is_none_or(|wanted| *here == wanted))
        else {
            continue;
        };
        let mail_tools = match &allow.unasked.what {
            What::Email { .. } => mail_tools_on_conn(conn, &allow.unasked.package)?,
            What::Tool(_) => Vec::new(),
        };
        let covering = denies.covering(&Allowed::by_shared(here, allow, &mail_tools));
        stopped.extend(covering.map(|deny| (allow.id(), deny.row_id)));
    }
    Ok(stopped)
}

/// The same for permissions to send email.
pub(crate) fn stopped_email_rules_on_conn(
    conn: &Connection,
    owner: &str,
) -> rusqlite::Result<BTreeMap<String, String>> {
    let denies = Denies::read_on_conn(conn, owner, None)?;
    let mut stopped = BTreeMap::new();
    for rule in email_rules::live_rules_on_conn(conn, owner, None)? {
        if rule.effect == RuleEffect::Allow {
            let covering = denies.covering(&Allowed::by_email_rule(
                &rule.connection_id,
                &rule.agent_id,
                &rule.account,
                &rule.actions,
                &rule.recipients,
            ));
            stopped.extend(covering.map(|deny| (rule.rule_id, deny.row_id)));
        }
    }
    let mut shared = fleet_allows::permissions_on_conn(conn)?;
    shared.retain(|allow| matches!(allow.unasked.what, What::Email { .. }));
    stopped.extend(stopped_shared_on_conn(conn, &denies, None, &shared)?);
    Ok(stopped)
}

impl PlexusStore {
    /// The rules of the operator that have no effect, with the row that stops each.
    pub(crate) fn stopped_rules(
        &self,
        owner: &str,
        connection: Option<&str>,
    ) -> Result<BTreeMap<String, String>, StoreError> {
        self.inner
            .with_read(|conn| stopped_rules_on_conn(conn, owner, connection))
    }

    /// The email rules of the operator that have no effect, with the row that stops each.
    pub fn stopped_email_rules(&self, owner: &str) -> Result<BTreeMap<String, String>, StoreError> {
        self.inner
            .with_read(|conn| stopped_email_rules_on_conn(conn, owner))
    }
}
