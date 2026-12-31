//! "Keep these permissions?": what a person gave on this computer before it had others, put on
//! one card so that they can sign it once for all of them.
//!
//! The list is written once for each group and never grows. A permission that is given later is
//! signed when it's given, so there is nothing to ask about it. Everything that a card needs is
//! in the store: which cards nobody has answered yet, what was drawn up for them, and what came
//! back signed. So a restart loses no answer and files nothing twice. The task in
//! `plexus-module` (`keep_permissions.rs`) talks to Approvals.
//!
//! Each permission has a record of its own. A person can take one away while the card is open,
//! and Approvals sends a signed record to the other computers by itself. So whoever finds that
//! the permission isn't here any more writes a removal of its record for all computers.

use rusqlite::params;

use super::signed::content;
use super::*;
use crate::clock::due_or_now;
use crate::email::Recipients;
use crate::fleet_guard::unasked::{account_key, account_subject, Unasked, What};
use crate::fleet_guard::{
    draft_to_keep, draw_to_keep, PlaceForRecords, SignedGrant, DELIVER_WITHIN_MS,
};
use crate::storage::catalog_plugins::{
    mail_tools_on_conn, pairs_with_access_on_conn, shared_pairs_on_conn, unreadable_on_conn, OWNER,
};
use crate::storage::email_rules::{self, EmailRule};
use crate::storage::fleet_allows::SharedAllow;
use crate::storage::fleet_denies::packages_on_conn;
use crate::storage::target_rules::{
    self, covering_deny_on, destructive_tool_allow_forbidden_on, Allowed, NewTargetRule,
    RuleEffect, RuleHolder, RuleOrigin, RuleTarget, TargetRule,
};
use cortexkit_fleet_guard::cingulate_grant::RowInput;
use cortexkit_fleet_guard::{Class, Draft};

/// Approvals keeps a card for a day at most.
const CARD_LASTS_MS: i64 = 24 * 60 * 60 * 1_000;
const ASK_AGAIN_AFTER_MS: i64 = 60 * 60 * 1_000;
/// Nobody has answered for this long, so the permissions stay on this computer.
const ASK_FOR_MS: i64 = 14 * CARD_LASTS_MS;
/// A card that ends within a minute isn't changed any more.
const LEAVE_ALONE_MS: i64 = 60 * 1_000;
/// The most older permissions that a record can name in `replaces`.
const MAX_REPLACES: usize = 16;

/// `fleet_keep.action` for the use of a plugin.
const ACCESS: &str = "access";

/// One permission of the list.
struct Item {
    keep_id: i64,
    agent_id: String,
    package: String,
    /// `None` for the use of the plugin itself.
    what: Option<What>,
    /// It was missing when a store from a backup was opened, and nobody knows yet why.
    unclear: bool,
}

impl Item {
    fn same_permission(&self, other: &Self) -> bool {
        self.agent_id == other.agent_id && self.package == other.package && self.what == other.what
    }

    fn pair(&self) -> (String, String) {
        (self.package.clone(), self.agent_id.clone())
    }

    fn subject(&self) -> String {
        match &self.what {
            Some(What::Email { account, .. }) => account_subject(&self.package, account),
            _ => self.package.clone(),
        }
    }

    /// Where it stands among the permissions of its Fonso for its plugin.
    fn order(&self) -> (u8, String) {
        match &self.what {
            None => (0, String::new()),
            Some(What::Tool(name)) => (1, name.clone()),
            Some(what @ What::Email { .. }) => {
                let (account, to) = what.place().expect("email has an account");
                (2, format!("{account} {to}"))
            }
        }
    }
}

/// A permission that a card can ask about now.
pub struct KeepItem {
    pub keep_id: i64,
    pub agent_id: String,
    package: String,
    /// Its name.
    plugin: String,
    order: (u8, String),
    /// What the person would sign, without the id of the record.
    content: serde_json::Value,
}

/// A card that nobody has answered yet, as far as Plexus knows.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeepCard {
    pub card_no: i64,
    pub fleet_id: String,
    /// `None` until Approvals has confirmed that it's filed.
    pub card_id: Option<String>,
    pub ends_at_ms: i64,
    /// The ids of the records on it, in their order.
    pub grants: Vec<String>,
}

/// What is still to be asked in a group.
pub struct KeepList {
    items: Vec<KeepItem>,
    /// What nobody is asked about yet, because a removal that is dated ahead would still take
    /// the signed permission away, and from when on it wouldn't.
    later: Vec<(i64, i64)>,
    /// The newest open card, and what it shows.
    card: Option<(KeepCard, Vec<(i64, serde_json::Value)>)>,
    /// No card may be filed before this moment.
    pub not_before_ms: Option<i64>,
    asked_since_ms: Option<i64>,
}

impl KeepList {
    pub fn agents(&self) -> BTreeSet<String> {
        self.items
            .iter()
            .map(|item| item.agent_id.clone())
            .collect()
    }

    pub fn open_card(&self) -> Option<&KeepCard> {
        self.card.as_ref().map(|(card, _)| card)
    }

    /// When the first of those can be asked that have to wait now.
    pub fn next_later_ms(&self) -> Option<i64> {
        self.later.iter().map(|(_, from_ms)| *from_ms).min()
    }

    /// Nobody has answered for two weeks.
    pub fn is_over(&self, now: i64) -> bool {
        self.card.is_none()
            && self
                .asked_since_ms
                .is_some_and(|since| now >= since + ASK_FOR_MS)
    }

    /// What the card should ask about, sorted as the person reads it: by the Fonso's name, then
    /// by the plugin's, then by what the Fonso may do with it.
    ///
    /// An open card only loses what can't be asked any more. The rest waits for the next one, so
    /// that nothing new appears on a card that the person may be reading. `most` is how many a
    /// card can have.
    pub fn wanted(&self, names: &BTreeMap<String, String>, most: usize) -> Vec<i64> {
        let name = |item: &KeepItem| {
            let name = names.get(&item.agent_id).unwrap_or(&item.agent_id);
            (name.to_lowercase(), item.agent_id.clone())
        };
        let on_card = |item: &&KeepItem| {
            self.card
                .as_ref()
                .is_none_or(|(_, shown)| shown.iter().any(|(id, _)| *id == item.keep_id))
        };
        let mut items: Vec<_> = self.items.iter().filter(on_card).collect();
        items.sort_by_cached_key(|item| {
            let plugin = (item.plugin.to_lowercase(), item.package.clone());
            (name(item), plugin, item.order.clone())
        });
        items
            .into_iter()
            .take(most)
            .map(|item| item.keep_id)
            .collect()
    }

    /// Everything that a person would sign for these. Two equal ones are the same card.
    pub fn content(&self, wanted: &[i64]) -> String {
        let of = |id: &i64| self.items.iter().find(|item| item.keep_id == *id);
        let mut content: Vec<_> = wanted
            .iter()
            .filter_map(of)
            .map(|item| (item.keep_id, item.content.to_string()))
            .collect();
        content.sort();
        serde_json::to_string(&content).expect("strings are JSON")
    }

    /// What the open card shows, in the form of [`Self::content`].
    pub fn shown(&self) -> Option<String> {
        let (_, shown) = self.card.as_ref()?;
        let mut content: Vec<_> = shown
            .iter()
            .map(|(id, content)| (*id, content.to_string()))
            .collect();
        content.sort();
        Some(serde_json::to_string(&content).expect("strings are JSON"))
    }

    /// Whether the open card has so little time left that it stays as it is.
    pub fn card_ends_soon(&self, now: i64) -> bool {
        self.open_card()
            .is_some_and(|card| card.ends_at_ms - now < LEAVE_ALONE_MS)
    }
}

/// A card that is about to be filed. It's in the store already.
#[derive(Debug)]
pub struct KeepDraft {
    pub card_no: i64,
    /// The record and the payload of each permission.
    pub records: Vec<(Vec<u8>, Vec<u8>)>,
    /// The names of the plugins and accounts on it.
    pub subject_names: BTreeMap<String, String>,
    pub expires_in_ms: i64,
}

/// How a card ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KeepAnswer {
    /// The signed container of each record, by grant id.
    Approved(Vec<(String, Vec<u8>)>),
    Declined,
    /// Nobody answered it in time, or Approvals doesn't have it any more.
    Ended,
    /// It was never filed, or this computer closed it.
    Closed,
}

/// A record that was drawn up for a card, with the state of its permission.
struct Drawn {
    keep_id: i64,
    fleet_id: String,
    state: String,
    payload: Vec<u8>,
    container: Option<Vec<u8>>,
    taken: bool,
}

/// What counts on this computer now, and from where.
struct Here {
    pairs: BTreeSet<(String, String)>,
    shared_pairs: BTreeSet<(String, String)>,
    allows: Vec<SharedAllow>,
    rules: Vec<TargetRule>,
    emails: Vec<EmailRule>,
    /// By connection.
    packages: BTreeMap<String, String>,
    /// Plugins whose manifest this version can't read, so that nobody has access to them now.
    unreadable: BTreeSet<String>,
}

impl Here {
    fn read(conn: &Connection, now: i64) -> rusqlite::Result<Self> {
        let mut rules = target_rules::live_rules_on_conn(conn, OWNER, None, None)?;
        rules.retain(|rule| {
            rule.rule.effect == RuleEffect::Allow && rule.rule.target == RuleTarget::Action
        });
        let mut emails = email_rules::live_rules_on_conn(conn, OWNER, None)?;
        emails.retain(|rule| rule.effect == RuleEffect::Allow);
        Ok(Self {
            pairs: pairs_with_access_on_conn(conn, now)?,
            shared_pairs: shared_pairs_on_conn(conn)?,
            allows: fleet_allows::read_on_conn(conn)?,
            rules,
            emails,
            packages: packages_on_conn(conn, OWNER, None)?,
            unreadable: unreadable_on_conn(conn)?,
        })
    }

    fn is_on(&self, connection: &str, package: &str) -> bool {
        self.packages.get(connection).map(String::as_str) == Some(package)
    }

    /// Whether a record gives it here.
    fn is_shared(&self, item: &Item) -> bool {
        match &item.what {
            None => self.shared_pairs.contains(&item.pair()),
            Some(what) => self.allows.iter().any(|allow| {
                let unasked = &allow.unasked;
                unasked.agent_id == item.agent_id
                    && unasked.package == item.package
                    && unasked.what == *what
            }),
        }
    }

    /// The rules of this computer that say it, for email.
    fn emails_for<'a>(
        &'a self,
        item: &'a Item,
        account: &'a str,
        to: &'a Recipients,
    ) -> impl Iterator<Item = &'a EmailRule> {
        self.emails.iter().filter(move |rule| {
            rule.agent_id == item.agent_id
                && self.is_on(&rule.connection_id, &item.package)
                && account_key(&rule.account.address) == account
                && rule.recipients == *to
        })
    }

    /// Whether this computer has it for itself.
    fn stands(&self, item: &Item) -> bool {
        match &item.what {
            None => self.pairs.contains(&item.pair()) && !self.is_shared(item),
            Some(What::Tool(tool)) => self.rules.iter().any(|rule| {
                rule.rule.holder == RuleHolder::Agent(item.agent_id.clone())
                    && rule.rule.action == *tool
                    && self.is_on(&rule.connection_id, &item.package)
            }),
            Some(What::Email { account, to }) => {
                self.emails_for(item, account, to).next().is_some()
            }
        }
    }

    /// Whether it can be missing for a while only. The journals beside a store from a backup end
    /// what ended after that backup, also what ended because it became shared. Until all records
    /// have been delivered again, nobody can tell that from what the person took away.
    fn may_come_back(&self, item: &Item) -> bool {
        item.unclear || (item.what.is_none() && self.unreadable.contains(&item.package))
    }

    /// Everything that counts on this computer only and that a record can say.
    fn candidates(&self) -> Vec<Item> {
        let item = |agent_id: &str, package: &str, what| Item {
            keep_id: 0,
            agent_id: agent_id.to_owned(),
            package: package.to_owned(),
            what,
            unclear: false,
        };
        let access = self
            .pairs
            .iter()
            .map(|(package, agent)| item(agent, package, None));
        let tools = self.rules.iter().filter_map(|rule| {
            // "Every tool", and a rule for any Fonso, have no form that can be signed.
            let RuleHolder::Agent(agent) = &rule.rule.holder else {
                return None;
            };
            let tool = Some(&rule.rule.action).filter(|action| *action != "*")?;
            let package = self.packages.get(&rule.connection_id)?;
            Some(item(agent, package, Some(What::Tool(tool.clone()))))
        });
        let emails = self.emails.iter().filter_map(|rule| {
            if rule.recipients == Recipients::Anyone {
                return None;
            }
            let what = What::Email {
                account: account_key(&rule.account.address),
                to: rule.recipients.clone(),
            };
            let package = self.packages.get(&rule.connection_id)?;
            Some(item(&rule.agent_id, package, Some(what)))
        });
        let mut found = Vec::<Item>::new();
        for item in access.chain(tools).chain(emails) {
            let known = found.iter().any(|other| other.same_permission(&item));
            // Of a permission that is stored here a second time, the shared one is enough.
            if !known && !self.is_shared(&item) {
                found.push(item);
            }
        }
        found
    }
}

/// What it takes to say whether a person can be asked about a permission.
struct Asking<'a> {
    conn: &'a Connection,
    document: &'a Document,
    here: &'a Here,
    plugins: PluginRules,
    retired: BTreeSet<String>,
}

/// What the person would be asked about one permission now.
struct Question {
    draft: Draft,
    /// The same as a whole record, without its id.
    content: serde_json::Value,
    /// A removal that is dated ahead takes it away until then, so it isn't asked yet.
    from_ms: Option<i64>,
}

impl<'a> Asking<'a> {
    fn read(
        conn: &'a Connection,
        document: &'a Document,
        here: &'a Here,
    ) -> rusqlite::Result<Self> {
        Ok(Self {
            conn,
            document,
            here,
            plugins: PluginRules::new(described_plugins_on_conn(conn)?),
            retired: retired_on_conn(conn)?,
        })
    }

    /// The row that the person would sign now. `None` when it doesn't count at the moment, or
    /// when signing it would give more than this computer does.
    fn row(&self, item: &Item) -> rusqlite::Result<Option<RowInput>> {
        if self.retired.contains(&item.agent_id)
            || !self.here.pairs.contains(&item.pair())
            || !self.here.stands(item)
        {
            return Ok(None);
        }
        let Some(plugin) = self.plugins.installed.get(&item.package) else {
            return Ok(None);
        };
        let Some((connection, _)) = self
            .here
            .packages
            .iter()
            .find(|(_, package)| **package == item.package)
        else {
            return Ok(None);
        };
        let Some(what) = &item.what else {
            if self.is_stopped(connection, item, "*")? {
                return Ok(None);
            }
            return Ok(plugin.access_row(&item.package, &item.agent_id));
        };
        let tools = match what {
            What::Tool(tool) => {
                if self.is_stopped(connection, item, tool)? {
                    return Ok(None);
                }
                vec![tool.clone()]
            }
            What::Email { account, to } => {
                let tools = mail_tools_on_conn(self.conn, &item.package)?;
                let mut counts = false;
                for rule in self.here.emails_for(item, account, to) {
                    // The signed one covers every tool that sends email. A rule from before one
                    // of them came would be wider then than what the person allowed.
                    let covers = tools.iter().all(|tool| rule.actions.contains(tool));
                    let allowed = Allowed::by_email_rule(
                        connection,
                        &item.agent_id,
                        &rule.account,
                        &rule.actions,
                        to,
                    );
                    counts |= covers && covering_deny_on(self.conn, OWNER, &allowed)?.is_none();
                }
                if !counts {
                    return Ok(None);
                }
                tools
            }
        };
        for tool in &tools {
            if destructive_tool_allow_forbidden_on(self.conn, OWNER, connection, tool)? {
                return Ok(None);
            }
        }
        let Some((digest, reads)) = plugin.definition(what) else {
            return Ok(None);
        };
        let unasked = Unasked {
            agent_id: item.agent_id.clone(),
            package: item.package.clone(),
            what: what.clone(),
            definition_digest: digest.to_owned(),
        };
        Ok(unasked.row(reads).filter(|row| {
            // Such as an address in a form in which no call is compared: signed, it would never
            // count.
            let read = Unasked::read(
                &row.holder,
                &row.subject,
                row.resource.as_ref(),
                &row.actions,
            );
            read.is_ok_and(|(read, _)| read == unasked)
        }))
    }

    /// Whether a "Don't allow" leaves nothing of it. `tool` is `*` for the whole plugin.
    fn is_stopped(&self, connection: &str, item: &Item, tool: &str) -> rusqlite::Result<bool> {
        let rule = NewTargetRule {
            holder: RuleHolder::Agent(item.agent_id.clone()),
            action: tool.to_owned(),
            target: RuleTarget::Action,
            effect: RuleEffect::Allow,
            made_by: RuleOrigin::App,
        };
        let allowed = Allowed::by_rule(connection, &rule);
        Ok(covering_deny_on(self.conn, OWNER, &allowed)?.is_some())
    }

    /// `None` when there is nothing to sign, see [`Self::row`].
    fn question(
        &self,
        place: &PlaceForRecords,
        item: &Item,
        now: i64,
    ) -> rusqlite::Result<Option<Question>> {
        let Some(row) = self.row(item)? else {
            return Ok(None);
        };
        let replaces = signed_before_on_conn(self.conn, item.keep_id)?;
        let draft = draft_to_keep(place, row, replaces);
        let env = self.document.env(FleetMoment::at(now));
        let from_ms = Guard::new(AnyRow)
            .counts_from(&self.document.state, &draft, &env)
            .into_iter()
            .flatten()
            .max()
            .map(|from_ms| i64::try_from(from_ms).unwrap_or(i64::MAX));
        let drawn = draw_to_keep(place, draft.clone(), now, &mut || "0".repeat(32));
        let content = drawn.and_then(|drawn| content(&drawn.payload));
        Ok(content.map(|content| Question {
            draft,
            content,
            from_ms,
        }))
    }
}

/// What is still open on the list of this group, or on every list.
fn open_items_on_conn(conn: &Connection, fleet_id: Option<&str>) -> rusqlite::Result<Vec<Item>> {
    let rows = conn
        .prepare_cached(
            "SELECT keep_id, agent_id, package, action, account, resource_key, unclear
             FROM fleet_keep
             WHERE (?1 IS NULL OR fleet_id=?1) AND state='open' ORDER BY keep_id",
        )?
        .query_map([fleet_id], |row| {
            let action: String = row.get(3)?;
            let (account, key): (Option<String>, Option<String>) = (row.get(4)?, row.get(5)?);
            let what = What::from_parts(&action, account.as_deref().zip(key.as_deref()));
            let readable = action == ACCESS || what.is_some();
            Ok(readable.then_some(Item {
                keep_id: row.get(0)?,
                agent_id: row.get(1)?,
                package: row.get(2)?,
                what,
                unclear: row.get(6)?,
            }))
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(rows.into_iter().flatten().collect())
}

fn set_state_on_conn(conn: &Connection, keep_id: i64, state: &str) -> rusqlite::Result<()> {
    conn.execute(
        "UPDATE fleet_keep SET state=?2 WHERE keep_id=?1 AND state='open'",
        (keep_id, state),
    )?;
    Ok(())
}

fn set_unclear_on_conn(conn: &Connection, keep_id: i64, unclear: bool) -> rusqlite::Result<()> {
    conn.execute(
        "UPDATE fleet_keep SET unclear=?2 WHERE keep_id=?1",
        (keep_id, unclear),
    )?;
    Ok(())
}

/// The permissions of every list that nobody has answered and that aren't here.
pub(in crate::storage) fn missing_on_conn(
    conn: &Connection,
    now: i64,
) -> rusqlite::Result<BTreeSet<i64>> {
    let items = open_items_on_conn(conn, None)?;
    if items.is_empty() {
        return Ok(BTreeSet::new());
    }
    let here = Here::read(conn, now)?;
    let missing = items
        .iter()
        .filter(|item| !here.stands(item) && !here.is_shared(item));
    Ok(missing.map(|item| item.keep_id).collect())
}

/// Leave these open until all records have been delivered again.
pub(in crate::storage) fn wait_for_records_on_conn(
    conn: &Connection,
    missing: &BTreeSet<i64>,
) -> rusqlite::Result<()> {
    for keep_id in missing {
        set_unclear_on_conn(conn, *keep_id, true)?;
    }
    Ok(())
}

pub(super) fn waits_for_records_on_conn(
    conn: &Connection,
    fleet_id: &str,
) -> rusqlite::Result<bool> {
    let items = open_items_on_conn(conn, Some(fleet_id))?;
    Ok(items.iter().any(|item| item.unclear))
}

/// All records of this group have been delivered, so what is still missing has ended.
pub(super) fn has_all_records_on_conn(conn: &Connection, fleet_id: &str) -> rusqlite::Result<()> {
    conn.execute(
        "UPDATE fleet_keep SET unclear=0 WHERE fleet_id=?1 AND unclear=1",
        [fleet_id],
    )?;
    Ok(())
}

fn set_taken_on_conn(conn: &Connection, grant_id: &str) -> rusqlite::Result<()> {
    conn.execute(
        "UPDATE fleet_keep_records SET taken=1 WHERE grant_id=?1",
        [grant_id],
    )?;
    Ok(())
}

/// What the person signed for this permission before it changed, newest first.
fn signed_before_on_conn(conn: &Connection, keep_id: i64) -> rusqlite::Result<Vec<String>> {
    conn.prepare_cached(
        "SELECT grant_id FROM fleet_keep_records
         WHERE keep_id=?1 AND taken=1 AND container IS NOT NULL
         ORDER BY drawn_at_ms DESC, grant_id LIMIT ?2",
    )?
    .query_map((keep_id, MAX_REPLACES as i64), |row| row.get(0))?
    .collect()
}

fn waits_to_be_taken_on_conn(conn: &Connection, keep_id: i64) -> rusqlite::Result<bool> {
    conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM fleet_keep_records
             WHERE keep_id=?1 AND container IS NOT NULL AND taken=0)",
        [keep_id],
        |row| row.get(0),
    )
}

fn drawn_on_conn(conn: &Connection, grant_id: &str) -> rusqlite::Result<Option<Drawn>> {
    conn.query_row(
        "SELECT r.keep_id, k.fleet_id, k.state, r.payload, r.container, r.taken
         FROM fleet_keep_records r JOIN fleet_keep k ON k.keep_id=r.keep_id
         WHERE r.grant_id=?1",
        [grant_id],
        |row| {
            Ok(Drawn {
                keep_id: row.get(0)?,
                fleet_id: row.get(1)?,
                state: row.get(2)?,
                payload: row.get(3)?,
                container: row.get(4)?,
                taken: row.get(5)?,
            })
        },
    )
    .optional()
}

fn cards_on_conn(conn: &Connection) -> rusqlite::Result<Vec<KeepCard>> {
    conn.prepare_cached(
        "SELECT card_no, fleet_id, card_id, ends_at_ms, grants FROM fleet_keep_cards
         ORDER BY card_no",
    )?
    .query_map([], |row| {
        Ok(KeepCard {
            card_no: row.get(0)?,
            fleet_id: row.get(1)?,
            card_id: row.get(2)?,
            ends_at_ms: row.get(3)?,
            grants: parse_json_column(&row.get::<_, String>(4)?)?,
        })
    })?
    .collect()
}

/// The newest card of the group that nobody has answered.
fn open_card_on_conn(conn: &Connection, fleet_id: &str) -> rusqlite::Result<Option<KeepCard>> {
    let mut cards = cards_on_conn(conn)?;
    cards.retain(|card| card.fleet_id == fleet_id);
    Ok(cards.pop())
}

/// Let go of what no answer can bring back signed any more.
fn forget_old_records_on_conn(conn: &Connection, now: i64) -> rusqlite::Result<()> {
    conn.execute(
        "DELETE FROM fleet_keep_records WHERE container IS NULL AND drawn_at_ms<=?1
             AND grant_id NOT IN (SELECT value FROM fleet_keep_cards, json_each(grants))",
        [now - DELIVER_WITHIN_MS],
    )?;
    Ok(())
}

impl Document {
    /// Whether this computer belongs to the group of `place` and has caught up with it.
    fn is_in(&self, place: &PlaceForRecords, now: i64) -> bool {
        let env = self.env(FleetMoment::at(now));
        self.fleet_id.as_ref() == Some(&place.fleet_id)
            && !Guard::new(AnyRow).paused(&self.state, &env)
    }
}

impl PlexusStore {
    /// Whether the list of this group was written.
    pub fn keep_is_listed(&self, fleet_id: &str) -> Result<bool, StoreError> {
        self.inner.with_read(|conn| {
            conn.query_row(
                "SELECT EXISTS(SELECT 1 FROM fleet_keep_groups WHERE fleet_id=?1)",
                [fleet_id],
                |row| row.get(0),
            )
        })
    }

    /// Write the list of this group, if there is none, and say what a card should ask now.
    ///
    /// `None` when this computer isn't in the group or hasn't caught up with it. Nothing is
    /// written then.
    pub fn keep_list(
        &self,
        place: &PlaceForRecords,
        now: i64,
    ) -> Result<Option<KeepList>, StoreError> {
        self.fleet_write(|conn| {
            let mut document = Document::read(conn)?;
            if !document.is_in(place, now) {
                return Ok(None);
            }
            let fleet_id = &place.fleet_id;
            let is_new = conn.execute(
                "INSERT OR IGNORE INTO fleet_keep_groups (fleet_id) VALUES (?1)",
                [fleet_id],
            )? != 0;
            self.settle_keep_on_conn(conn, &mut document, None, FleetMoment::at(now))?;
            forget_old_records_on_conn(conn, now)?;
            let here = Here::read(conn, now)?;
            let asking = Asking::read(conn, &document, &here)?;
            if is_new {
                for item in here.candidates() {
                    // What has to wait belongs on the list, too: nothing is added later.
                    if asking.question(place, &item, now)?.is_none() {
                        continue;
                    }
                    let place = item.what.as_ref().and_then(What::place);
                    conn.execute(
                        "INSERT INTO fleet_keep
                             (fleet_id, package, agent_id, action, account, resource_key)
                         VALUES (?1,?2,?3,?4,?5,?6)",
                        params![
                            fleet_id,
                            item.package,
                            item.agent_id,
                            item.what
                                .as_ref()
                                .map_or_else(|| ACCESS.to_owned(), What::action_id),
                            place.as_ref().map(|(account, _)| *account),
                            place.as_ref().map(|(_, key)| key),
                        ],
                    )?;
                }
            }
            let titles = crate::permissions::plugin_titles_on_conn(conn)?;
            let mut items = Vec::new();
            let mut later = Vec::new();
            for item in open_items_on_conn(conn, Some(fleet_id))? {
                if waits_to_be_taken_on_conn(conn, item.keep_id)? {
                    continue;
                }
                if let Some(question) = asking.question(place, &item, now)? {
                    if let Some(from_ms) = question.from_ms {
                        later.push((item.keep_id, from_ms));
                        continue;
                    }
                    let title = titles.get(&item.package).unwrap_or(&item.package).clone();
                    items.push(KeepItem {
                        plugin: title,
                        order: item.order(),
                        package: item.package,
                        keep_id: item.keep_id,
                        agent_id: item.agent_id,
                        content: question.content,
                    });
                }
            }
            let card = match open_card_on_conn(conn, fleet_id)? {
                Some(card) => {
                    let mut shown = Vec::new();
                    for grant_id in &card.grants {
                        if let Some(drawn) = drawn_on_conn(conn, grant_id)? {
                            shown
                                .push((drawn.keep_id, content(&drawn.payload).unwrap_or_default()));
                        }
                    }
                    Some((card, shown))
                }
                None => None,
            };
            let (asked_since_ms, not_before_ms): (Option<i64>, Option<i64>) = conn.query_row(
                "SELECT asked_since_ms, not_before_ms FROM fleet_keep_groups WHERE fleet_id=?1",
                [fleet_id],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )?;
            Ok(Some(KeepList {
                items,
                later,
                card,
                not_before_ms: not_before_ms.map(|at| due_or_now(at, ASK_AGAIN_AFTER_MS, now)),
                asked_since_ms,
            }))
        })
    }

    /// Draw up a card about these permissions and keep it, before anybody is asked.
    ///
    /// What the open card shows in the same words keeps its record. If the person answers that
    /// card in this moment, Approvals refuses the new one, because one of its records was
    /// approved. `None` when none of them can be asked about any more.
    pub fn keep_draft_card(
        &self,
        place: &PlaceForRecords,
        wanted: &[i64],
        now: i64,
        new_id: &mut dyn FnMut() -> String,
    ) -> Result<Option<KeepDraft>, StoreError> {
        self.fleet_write(|conn| {
            let document = Document::read(conn)?;
            if !document.is_in(place, now) {
                return Ok(None);
            }
            let here = Here::read(conn, now)?;
            let asking = Asking::read(conn, &document, &here)?;
            let items = open_items_on_conn(conn, Some(&place.fleet_id))?;
            let open = open_card_on_conn(conn, &place.fleet_id)?;
            let shown = open.as_ref().map_or(&[][..], |card| &card.grants);
            let mut grants = Vec::new();
            let mut subjects = BTreeSet::new();
            for id in wanted {
                let Some(item) = items.iter().find(|item| item.keep_id == *id) else {
                    continue;
                };
                let question = asking.question(place, item, now)?;
                let Some(question) = question.filter(|question| question.from_ms.is_none()) else {
                    continue;
                };
                let mut same = None;
                for grant_id in shown {
                    let drawn = drawn_on_conn(conn, grant_id)?;
                    if drawn.is_some_and(|drawn| {
                        drawn.keep_id == *id
                            && content(&drawn.payload).as_ref() == Some(&question.content)
                    }) {
                        same = Some(grant_id.clone());
                    }
                }
                let grant_id = match same {
                    Some(grant_id) => grant_id,
                    None => {
                        let Some(drawn) = draw_to_keep(place, question.draft, now, &mut *new_id)
                        else {
                            continue;
                        };
                        conn.execute(
                            "INSERT INTO fleet_keep_records
                                 (grant_id, keep_id, record, payload, drawn_at_ms)
                             VALUES (?1,?2,?3,?4,?5)",
                            params![drawn.id, id, drawn.record, drawn.payload, now],
                        )?;
                        drawn.id
                    }
                };
                grants.push(grant_id);
                subjects.insert(item.subject());
            }
            if grants.is_empty() {
                return Ok(None);
            }
            let ends_at_ms = match &open {
                Some(card) => card.ends_at_ms,
                None => {
                    let since: Option<i64> = conn.query_row(
                        "SELECT asked_since_ms FROM fleet_keep_groups WHERE fleet_id=?1",
                        [&place.fleet_id],
                        |row| row.get(0),
                    )?;
                    (now + CARD_LASTS_MS).min(since.unwrap_or(now) + ASK_FOR_MS)
                }
            };
            conn.execute(
                "INSERT INTO fleet_keep_cards (fleet_id, ends_at_ms, grants) VALUES (?1,?2,?3)",
                params![
                    place.fleet_id,
                    ends_at_ms,
                    serde_json::to_string(&grants).expect("ids are JSON")
                ],
            )?;
            let card_no = conn.last_insert_rowid();
            let records = grants
                .iter()
                .map(|grant_id| {
                    conn.query_row(
                        "SELECT record, payload FROM fleet_keep_records WHERE grant_id=?1",
                        [grant_id],
                        |row| Ok((row.get(0)?, row.get(1)?)),
                    )
                })
                .collect::<rusqlite::Result<_>>()?;
            Ok(Some(KeepDraft {
                card_no,
                records,
                subject_names: crate::permissions::subject_names_on_conn(conn, subjects)?,
                expires_in_ms: (ends_at_ms - now).max(1),
            }))
        })
    }

    /// Every card that nobody has answered, of any group, from the oldest on.
    pub fn keep_cards(&self) -> Result<Vec<KeepCard>, StoreError> {
        self.inner.with_read(cards_on_conn)
    }

    /// Whether an answer to this card is waited for.
    pub fn is_keep_card(&self, card_id: &str) -> Result<bool, StoreError> {
        self.inner.with_read(|conn| {
            conn.query_row(
                "SELECT EXISTS(SELECT 1 FROM fleet_keep_cards WHERE card_id=?1)",
                [card_id],
                |row| row.get(0),
            )
        })
    }

    /// Approvals shows the card under this id.
    pub fn keep_card_filed(&self, card_no: i64, card_id: &str, now: i64) -> Result<(), StoreError> {
        self.inner.with_conn_fenced(|conn| {
            conn.execute(
                "UPDATE fleet_keep_cards SET card_id=?2 WHERE card_no=?1",
                (card_no, card_id),
            )?;
            conn.execute(
                "UPDATE fleet_keep_groups SET asked_since_ms=COALESCE(asked_since_ms, ?2)
                 WHERE fleet_id=(SELECT fleet_id FROM fleet_keep_cards WHERE card_no=?1)",
                (card_no, now),
            )?;
            Ok(())
        })
    }

    /// Keep what became of a card. What the person signed is stored first and taken in later,
    /// each record by itself ([`Self::fleet_take_kept`]).
    pub fn keep_card_answered(
        &self,
        card_no: i64,
        answer: &KeepAnswer,
        now: i64,
    ) -> Result<(), StoreError> {
        self.inner.with_conn_fenced(|conn| {
            let cards = cards_on_conn(conn)?;
            let Some(card) = cards.iter().find(|card| card.card_no == card_no) else {
                return Ok(());
            };
            let fleet_id = &card.fleet_id;
            let replaced = cards
                .iter()
                .any(|other| other.fleet_id == *fleet_id && other.card_no > card_no);
            match answer {
                KeepAnswer::Approved(containers) => {
                    for (grant_id, container) in containers {
                        conn.execute(
                            "UPDATE fleet_keep_records SET container=?2
                             WHERE grant_id=?1 AND container IS NULL",
                            params![grant_id, container],
                        )?;
                    }
                }
                KeepAnswer::Declined => {
                    // A "No" is about what the person saw, not about what is left for later.
                    conn.execute(
                        "UPDATE fleet_keep SET state='declined' WHERE state='open' AND keep_id IN
                             (SELECT r.keep_id FROM fleet_keep_records r
                                 JOIN json_each(?1) shown ON shown.value=r.grant_id)",
                        [serde_json::to_string(&card.grants).expect("ids are JSON")],
                    )?;
                }
                KeepAnswer::Ended if !replaced => {
                    conn.execute(
                        "UPDATE fleet_keep_groups SET not_before_ms=?2 WHERE fleet_id=?1",
                        (fleet_id, now + ASK_AGAIN_AFTER_MS),
                    )?;
                }
                KeepAnswer::Ended | KeepAnswer::Closed => {}
            }
            if matches!(answer, KeepAnswer::Approved(_) | KeepAnswer::Declined) {
                conn.execute(
                    "UPDATE fleet_keep_groups SET asked_since_ms=NULL, not_before_ms=NULL
                     WHERE fleet_id=?1",
                    [fleet_id],
                )?;
            }
            conn.execute("DELETE FROM fleet_keep_cards WHERE card_no=?1", [card_no])?;
            Ok(())
        })
    }

    /// Nobody answered for two weeks: what is still open stays on this computer. What has to
    /// wait because of a removal dated ahead stays open: it comes on a later card.
    pub fn keep_give_up(&self, fleet_id: &str, list: &KeepList) -> Result<(), StoreError> {
        let later: Vec<_> = list.later.iter().map(|(keep_id, _)| *keep_id).collect();
        self.inner.with_conn_fenced(|conn| {
            conn.execute(
                "UPDATE fleet_keep_groups SET asked_since_ms=NULL, not_before_ms=NULL
                 WHERE fleet_id=?1",
                [fleet_id],
            )?;
            conn.execute(
                "UPDATE fleet_keep SET state='unanswered' WHERE fleet_id=?1 AND state='open'
                     AND keep_id NOT IN (SELECT value FROM json_each(?2))
                     AND NOT EXISTS (SELECT 1 FROM fleet_keep_records r
                         WHERE r.keep_id=fleet_keep.keep_id AND r.container IS NOT NULL
                           AND r.taken=0)",
                (
                    fleet_id,
                    serde_json::to_string(&later).expect("numbers are JSON"),
                ),
            )?;
            Ok(())
        })
    }

    /// What the person signed for the group of this computer and that isn't taken in yet.
    pub fn keep_to_take(&self) -> Result<Vec<String>, StoreError> {
        self.inner.with_read(|conn| {
            conn.prepare(
                "SELECT r.grant_id FROM fleet_keep_records r
                     JOIN fleet_keep k ON k.keep_id=r.keep_id
                     JOIN fleet_guard g ON g.fleet_id=k.fleet_id
                 WHERE r.container IS NOT NULL AND r.taken=0 ORDER BY r.keep_id, r.grant_id",
            )?
            .query_map([], |row| row.get(0))?
            .collect()
        })
    }

    /// Take in one signed permission from the answer to a card. The one of this computer alone
    /// ends with it.
    ///
    /// If this computer doesn't have the permission any more, the record isn't taken, and a
    /// removal is written for all computers. If the permission is here in another form, for
    /// example after a larger update of the plugin, the record is taken in like one that another
    /// computer sent: it counts where the plugin has that form. The permission of this computer
    /// stays, and the next card asks about it as it is now.
    ///
    /// A refusal leaves everything as it was. The same call can be made again later.
    pub fn fleet_take_kept(
        &self,
        grant_id: &str,
        moment: FleetMoment<'_>,
    ) -> Result<Result<FleetStep, GrantRefused>, StoreError> {
        self.fleet_write(|conn| {
            let mut document = Document::read(conn)?;
            let Some(kept) = drawn_on_conn(conn, grant_id)?
                .filter(|kept| document.fleet_id.as_ref() == Some(&kept.fleet_id))
            else {
                return Ok(Err(GrantRefused::Invalid));
            };
            if Guard::new(AnyRow).paused(&document.state, &document.env(moment)) {
                return Ok(Err(GrantRefused::CatchingUp));
            }
            self.settle_keep_on_conn(conn, &mut document, Some(grant_id), moment)?;
            let kept = drawn_on_conn(conn, grant_id)?.unwrap_or(kept);
            let open = open_items_on_conn(conn, Some(&kept.fleet_id))?;
            if open
                .iter()
                .any(|item| item.keep_id == kept.keep_id && item.unclear)
            {
                return Ok(Err(GrantRefused::CatchingUp));
            }
            let guard = Guard::new(PluginRules::new(described_plugins_on_conn(conn)?));
            let mut step = None;
            if let (Some(container), "open", false) =
                (&kept.container, kept.state.as_str(), kept.taken)
            {
                match guard.record_deliver(&document.state, container, &document.env(moment)) {
                    Ok(delivered) => {
                        let waits = delivered.answers.iter().any(|answer| {
                            answer.record_id == grant_id && answer.state == AnswerState::Waiting
                        });
                        let state = delivered.state.as_ref().unwrap_or(&document.state);
                        let proven = guard
                            .record(state, grant_id, &document.env(moment))
                            .is_some_and(|record| record.proven);
                        if waits && !proven {
                            return Ok(Err(GrantRefused::SignerUnknown));
                        }
                        step = Some(delivered);
                    }
                    Err(Refusal::StateFull) => return Ok(Err(GrantRefused::Full)),
                    Err(Refusal::RecordUnsettled) => return Ok(Err(GrantRefused::SignerUnknown)),
                    Err(refusal) if refusal.class() == Class::Retry => {
                        return Ok(Err(GrantRefused::CatchingUp));
                    }
                    Err(refusal) => {
                        tracing::warn!(
                            target: "governance",
                            %grant_id,
                            refusal_code = refusal.code(),
                            "a signed permission from \"Keep these permissions?\" was refused; it stays on this computer"
                        );
                        set_state_on_conn(conn, kept.keep_id, "ended")?;
                    }
                }
            }
            let step = match step {
                Some(step) => step,
                None => guard.recheck(&document.state, &document.env(moment)),
            };
            let applied =
                self.apply_step_on_conn(conn, &mut document, guard.rules(), step, false, moment)?;
            set_taken_on_conn(conn, grant_id)?;
            self.settle_keep_on_conn(conn, &mut document, None, moment)?;
            self.end_if_asked_the_same_on_conn(conn, &document, &kept, grant_id, moment.now_ms)?;
            Ok(Ok(document.stepped(conn, &guard, applied, moment)?))
        })
    }

    /// A record that was taken in and doesn't count, although the permission still looks exactly
    /// as the person signed it. The next card would ask the same again, and again. Only when a
    /// removal that is dated ahead took it away does asking again help, once its time has come.
    fn end_if_asked_the_same_on_conn(
        &self,
        conn: &Connection,
        document: &Document,
        kept: &Drawn,
        grant_id: &str,
        now: i64,
    ) -> rusqlite::Result<()> {
        let items = open_items_on_conn(conn, Some(&kept.fleet_id))?;
        let Some(item) = items.iter().find(|item| item.keep_id == kept.keep_id) else {
            return Ok(());
        };
        let rows = |payload: &[u8]| content(payload).map(|content| content["rows"].clone());
        let here = Here::read(conn, now)?;
        let place = PlaceForRecords {
            fleet_id: kept.fleet_id.clone(),
            // Only the rows are compared, so the other computers don't matter.
            computers: document.machine_id.iter().cloned().collect(),
        };
        let question = Asking::read(conn, document, &here)?.question(&place, item, now)?;
        if question.is_some_and(|question| {
            question.from_ms.is_none()
                && Some(&question.content["rows"]) == rows(&kept.payload).as_ref()
        }) {
            tracing::warn!(
                target: "governance",
                %grant_id,
                "a signed permission from \"Keep these permissions?\" doesn't count here; it stays on this computer"
            );
            set_state_on_conn(conn, kept.keep_id, "ended")?;
        }
        Ok(())
    }

    /// Look which permissions of the list are shared by now, and which this computer doesn't
    /// have any more.
    ///
    /// It runs around each step of the guard, so that nothing comes back that the person took
    /// away: what they signed for it can come from another computer before anybody has read the
    /// answer to the card. `delivered` is the grant that arrives with this step.
    ///
    /// What can be missing for a while only stays open until that is clear. While the grants of
    /// a plugin are being recovered after a failed write, no step runs at all.
    pub(super) fn settle_keep_on_conn(
        &self,
        conn: &Connection,
        document: &mut Document,
        delivered: Option<&str>,
        moment: FleetMoment<'_>,
    ) -> rusqlite::Result<()> {
        let Some(fleet_id) = document.fleet_id.clone() else {
            return Ok(());
        };
        let mut gone = BTreeSet::new();
        let items = open_items_on_conn(conn, Some(&fleet_id))?;
        if !items.is_empty() {
            let here = Here::read(conn, moment.now_ms)?;
            for item in &items {
                if here.is_shared(item) {
                    set_state_on_conn(conn, item.keep_id, "shared")?;
                } else if here.stands(item) {
                    if item.unclear {
                        set_unclear_on_conn(conn, item.keep_id, false)?;
                    }
                } else if !here.may_come_back(item) {
                    set_state_on_conn(conn, item.keep_id, "ended")?;
                    gone.extend(document.signed_for(conn, item, moment)?);
                }
            }
        }
        if let Some(grant_id) = delivered {
            let drawn = drawn_on_conn(conn, grant_id)?;
            if drawn.is_some_and(|drawn| {
                drawn.fleet_id == fleet_id && drawn.state == "ended" && !drawn.taken
            }) {
                gone.insert(grant_id.to_owned());
            }
        }
        if gone.is_empty() {
            return Ok(());
        }
        let gone: Vec<_> = gone.into_iter().collect();
        for grants in gone.chunks(MAX_CANCELS) {
            let cancels = grants
                .iter()
                .map(|grant_id| Cancel::Grant {
                    grant_id: grant_id.clone(),
                    row_key: None,
                    action_id: None,
                })
                .collect();
            let step = Guard::new(AnyRow)
                .remove(
                    &document.state,
                    cancels,
                    Scope::Fleet,
                    &document.env(moment),
                    &mut random,
                )
                .map_err(backend)?;
            if let Some(state) = step.state {
                document.state = state;
            }
        }
        for grant_id in &gone {
            set_taken_on_conn(conn, grant_id)?;
        }
        // The step around this can still be refused, and the removal must not get lost with it.
        document.save(conn)?;
        // The next step sends the removal.
        self.wake_fleet_recheck();
        Ok(())
    }
}

impl Document {
    /// The records of this permission that the person signed, as far as this computer knows.
    fn signed_for(
        &self,
        conn: &Connection,
        item: &Item,
        moment: FleetMoment<'_>,
    ) -> rusqlite::Result<Vec<String>> {
        let drawn: Vec<(String, bool)> = conn
            .prepare_cached(
                "SELECT grant_id, container IS NOT NULL FROM fleet_keep_records WHERE keep_id=?1",
            )?
            .query_map([item.keep_id], |row| Ok((row.get(0)?, row.get(1)?)))?
            .collect::<rusqlite::Result<_>>()?;
        let guard = Guard::new(AnyRow);
        let env = self.env(moment);
        Ok(drawn
            .into_iter()
            .filter(|(id, signed)| *signed || guard.record(&self.state, id, &env).is_some())
            .map(|(id, _)| id)
            .collect())
    }
}

/// The id of the permission in this container, if it's one.
pub(super) fn grant_in(container: &[u8]) -> Option<String> {
    SignedGrant::read(container).map(|grant| grant.id)
}

#[cfg(test)]
#[path = "keeping_tests.rs"]
mod tests;
