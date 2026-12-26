//! Open requests to a person for more access at a plugin's service.
//!
//! A connection has at most one open request. It holds what the card says and
//! who asked, so a restart can change or close the card and tell the Fonsos.
//! A request is about permissions that the service refused a call for, about
//! tools that the service leaves out of its list, or about both.
//! Everything still owed to another program after a request ends (closing the
//! card, telling a Fonso) is a row of its own until it is done. A database
//! trigger adds the closing row when a request with a card is deleted, so that
//! an uninstall, a deletion and a revocation close the card, too.

use super::catalog_plugins::{agents_with_access_on_conn, map_scopes, OWNER};
use super::connections_store::decode_connection_binding;
use super::granted_scopes::split_scopes;
use super::{new_id, parse_json_column, PlexusStore, CATALOG_PRINCIPAL};
use crate::credentials::ConnectionCredentialBinding;
use crate::scope_challenge::within_bounds;
use cortexkit_store::StoreError;
use rusqlite::{params, Connection, OptionalExtension};
use std::collections::{BTreeMap, BTreeSet};

/// How long "Not now" keeps the same permissions and tools from being asked for
/// again.
pub const DECLINED_FOR_MS: i64 = 24 * 60 * 60 * 1000;
/// How long a notice waits for an Agent Coordination that can take it.
const NOTICE_LIFETIME_MS: i64 = 7 * 24 * 60 * 60 * 1000;
/// A general MCP sign-in in the vault.
pub const MCP_SIGN_IN_PREFIX: &str = "oauth:mcp:";
/// The most permissions that Approvals takes for a sign-in at Google or Slack.
const HOSTED_NAMES: usize = 64;

/// The kinds of sign-in that a card can widen.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CardSignIn {
    /// At the MCP server itself, whose address the card carries.
    Mcp,
    Google,
    Slack,
}

impl CardSignIn {
    /// The kind of this vault credential, `None` when it never gets a card.
    pub fn of(credential_id: &str) -> Option<Self> {
        if credential_id.starts_with(MCP_SIGN_IN_PREFIX) {
            return Some(Self::Mcp);
        }
        let mut parts = credential_id.splitn(3, ':');
        match (parts.next()?, parts.next()?) {
            ("oauth", "google-workspace") => Some(Self::Google),
            ("oauth", "slack") => Some(Self::Slack),
            _ => None,
        }
    }

    /// The provider's name in the vault and on the card.
    pub fn provider(self) -> &'static str {
        match self {
            Self::Mcp => crate::manifest::MCP_OAUTH_PROFILE,
            Self::Google => "google-workspace",
            Self::Slack => "slack",
        }
    }

    /// Whose page the person signs in at, when that isn't the service of the
    /// plugin: several plugins share one sign-in at Google.
    pub fn host(self) -> Option<&'static str> {
        match self {
            Self::Mcp => None,
            Self::Google => Some("Google"),
            Self::Slack => Some("Slack"),
        }
    }

    /// Whether one card can ask for all these permissions.
    pub fn fits(self, names: &BTreeSet<String>) -> bool {
        within_bounds(names) && (self == Self::Mcp || names.len() <= HOSTED_NAMES)
    }
}

type Names = BTreeSet<String>;

/// A tool that the service lists only after the person allowed more there.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct WantedTool {
    /// What the person has to choose on the service's sign-in page. It comes
    /// from our own reviewed list, never from the service.
    pub words: String,
    /// The permissions that the new sign-in asks for.
    pub scopes: Names,
}

type Wanted = BTreeMap<String, WantedTool>;

/// What a request, a Fonso's refusal and its notice name as not there yet:
/// permissions by their names, tools by the page's words for them. Tools that
/// need the same choice make one entry.
pub fn lacking<'a>(
    missing: &Names,
    wanted: impl IntoIterator<Item = &'a WantedTool>,
) -> BTreeSet<String> {
    let words = wanted.into_iter().map(|tool| tool.words.clone());
    missing.iter().cloned().chain(words).collect()
}

/// What a plugin's connection signs in with now.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PluginSignIn {
    pub package: String,
    /// The service's name in its manifest.
    pub service: String,
    pub credential_id: Option<String>,
    /// The permissions that the plugin declares. Empty for most plugins.
    pub declared: BTreeSet<String>,
}

/// One call that needs more access, as far as the person has to know about it:
/// the service refused it for `missing`, or doesn't list the `wanted` tool.
#[derive(Debug, Clone)]
pub struct AccessAsk<'a> {
    pub connection_id: &'a str,
    pub credential_id: &'a str,
    /// The address the vault recorded for this sign-in, empty at Google and
    /// Slack.
    pub resource: &'a str,
    /// When the person's present sign-in was saved, if the vault knows it.
    pub signed_in_at_ms: Option<i64>,
    pub missing: &'a Names,
    /// Everything a new sign-in has to ask for. For a refused call that is all
    /// the service named.
    pub challenged: &'a Names,
    /// The tool's name at the service.
    pub wanted: Option<(&'a str, &'a WantedTool)>,
    pub agent_id: &'a str,
    pub grant_instance: &'a str,
    pub tool: &'a str,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AccessAnswer {
    /// A card is there or on its way.
    Asked,
    /// The person said "Not now" to this less than a day ago.
    Declined,
    /// The person doesn't want to be asked for this connection.
    Off,
    /// No card can be shown.
    Unavailable,
    /// The service lists the wanted tool by now, so there is nothing to ask.
    Listed,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccessAsker {
    pub agent_id: String,
    pub grant_instance: String,
    pub tool: String,
    /// What this Fonso was refused for, as [`lacking`] names it.
    pub permissions: Names,
    /// The id that its one notice carries. A Fonso can leave an open request
    /// and come back to it with a new need, so this isn't the request's id.
    pub notice_id: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccessRequest {
    pub connection_id: String,
    pub request_id: String,
    pub created_at_ms: i64,
    pub credential_id: String,
    pub resource: String,
    pub signed_in_at_ms: Option<i64>,
    pub missing: Names,
    pub challenged: Names,
    /// The person has signed in since the request began, and `missing` still
    /// wasn't granted.
    pub signed_in_without: bool,
    /// The tools that the service doesn't list yet, by name.
    pub wanted: BTreeMap<String, WantedTool>,
    /// The person's sign-in that `wanted` was last compared with.
    pub wanted_signed_in_at_ms: Option<i64>,
    /// The service's tool list was read after a newer sign-in, and `wanted`
    /// still wasn't in it.
    pub listed_without: bool,
    pub card_id: Option<String>,
    /// Counts changes to what the card says; `sent_revision` is what the card
    /// said when Approvals last confirmed it, zero before that.
    pub revision: i64,
    pub sent_revision: i64,
    /// The card was sent, and Approvals' answer never came. It can be there
    /// under an id that isn't known here.
    pub unanswered_filing: bool,
    /// Those who asked, in the order in which they did.
    pub askers: Vec<AccessAsker>,
    pub service: String,
    /// The sign-in the connection uses now, if it has one.
    pub bound_credential_id: Option<String>,
}

impl AccessRequest {
    pub fn lacking(&self) -> BTreeSet<String> {
        lacking(&self.missing, self.wanted.values())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccessCardClosing {
    pub card_id: String,
    pub connection_id: String,
    pub reason: Option<String>,
}

/// A request that ended while its card was on the way to Approvals.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnansweredFiling {
    pub request_id: String,
    pub connection_id: String,
    pub request_created_at_ms: Option<i64>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccessNotice {
    /// [`AccessAsker::notice_id`], under the name that the event has for it.
    pub request_id: String,
    pub agent_id: String,
    pub package: String,
    pub grant_instance: String,
    pub added: bool,
    pub permissions: Names,
}

/// What the overview shows of a connection's requests.
#[derive(Debug, serde::Serialize)]
pub(super) struct AccessFacts {
    ask_for_access: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    needs_access: Option<NeedsAccess>,
}

#[derive(Debug, serde::Serialize)]
struct NeedsAccess {
    scopes: Names,
    card_id: String,
    asked_at_ms: i64,
}

/// The facts of one plugin connection, `None` when its sign-in never gets a
/// card.
pub(super) fn facts_on_conn(
    conn: &Connection,
    connection_id: &str,
    credential_id: Option<&str>,
) -> rusqlite::Result<Option<AccessFacts>> {
    if credential_id.and_then(CardSignIn::of).is_none() {
        return Ok(None);
    }
    // A request whose card isn't filed yet has nothing the person can open.
    let needs_access = conn
        .query_row(
            "SELECT missing, card_id, created_at_ms, wanted FROM access_requests
             WHERE principal=?1 AND connection_id=?2 AND card_id IS NOT NULL",
            (OWNER, connection_id),
            |row| {
                Ok(NeedsAccess {
                    scopes: lacking(&names(row.get(0)?)?, wanted(row.get(3)?)?.values()),
                    card_id: row.get(1)?,
                    asked_at_ms: row.get(2)?,
                })
            },
        )
        .optional()?;
    Ok(Some(AccessFacts {
        ask_for_access: asks_on_conn(conn, connection_id)?,
        needs_access,
    }))
}

fn names(json: String) -> rusqlite::Result<Names> {
    parse_json_column(&json)
}

fn wanted(json: String) -> rusqlite::Result<Wanted> {
    parse_json_column(&json)
}

fn json(value: &impl serde::Serialize) -> String {
    serde_json::to_string(value).expect("names are JSON")
}

pub(super) fn asks_on_conn(conn: &Connection, connection_id: &str) -> rusqlite::Result<bool> {
    conn.query_row(
        "SELECT NOT EXISTS(SELECT 1 FROM access_asks_off WHERE principal=?1 AND connection_id=?2)",
        (OWNER, connection_id),
        |row| row.get(0),
    )
}

fn set_asks_on_conn(conn: &Connection, connection_id: &str, on: bool) -> rusqlite::Result<bool> {
    let changed = if on {
        // The person wants to be asked again, so an earlier "Not now" ends.
        conn.execute(
            "DELETE FROM access_declines WHERE principal=?1 AND connection_id=?2",
            (OWNER, connection_id),
        )?;
        conn.execute(
            "DELETE FROM access_asks_off WHERE principal=?1 AND connection_id=?2",
            (OWNER, connection_id),
        )?
    } else {
        conn.execute(
            "INSERT INTO access_asks_off(principal, connection_id) VALUES (?1,?2)
             ON CONFLICT DO NOTHING",
            (OWNER, connection_id),
        )?
    };
    Ok(changed != 0)
}

pub(super) fn sign_in_on_conn(
    conn: &Connection,
    connection_id: &str,
) -> rusqlite::Result<Option<PluginSignIn>> {
    conn.query_row(
        "SELECT i.key, CASE WHEN json_valid(m.manifest_json)
                        THEN json_extract(m.manifest_json,'$.name') END, c.credential_binding, i.package,
             i.oauth_scopes
         FROM catalog_plugin_installs i
         JOIN connections c ON c.principal=?1 AND c.connection_id=i.connection_id AND c.app_key=i.key
         LEFT JOIN app_manifests m ON m.principal=?2 AND m.key=i.key
         WHERE i.connection_id=?3 AND c.status<>'revoked'",
        (OWNER, CATALOG_PRINCIPAL, connection_id),
        |row| {
            let (key, name, binding): (String, Option<String>, Option<Vec<u8>>) =
                (row.get(0)?, row.get(1)?, row.get(2)?);
            Ok(PluginSignIn {
                package: row.get(3)?,
                service: super::connection_display_name(&key, name.as_deref()),
                credential_id: binding
                    .and_then(|binding| decode_connection_binding(&binding).ok())
                    .map(|ConnectionCredentialBinding::Reference(id)| id),
                declared: map_scopes(row.get(4)?)?,
            })
        },
    )
    .optional()
}

fn askers_on_conn(conn: &Connection, request_id: &str) -> rusqlite::Result<Vec<AccessAsker>> {
    conn.prepare(
        "SELECT agent_id, grant_instance, tool, permissions, notice_id FROM access_request_askers
         WHERE request_id=?1 ORDER BY rowid",
    )?
    .query_map([request_id], |row| {
        Ok(AccessAsker {
            agent_id: row.get(0)?,
            grant_instance: row.get(1)?,
            tool: row.get(2)?,
            permissions: names(row.get(3)?)?,
            notice_id: row.get(4)?,
        })
    })?
    .collect()
}

/// The open requests, or the one a connection or request id names.
fn requests_on_conn(conn: &Connection, id: Option<&str>) -> rusqlite::Result<Vec<AccessRequest>> {
    let mut requests: Vec<AccessRequest> = conn
        .prepare(
            "SELECT connection_id, request_id, credential_id, resource, signed_in_at_ms, missing,
                challenged, signed_in_without, card_id, revision, sent_revision,
                wanted, wanted_signed_in_at_ms, listed_without, filing IS NOT NULL, created_at_ms
             FROM access_requests WHERE principal=?1 AND (?2 IS NULL OR ?2 IN (connection_id, request_id))
             ORDER BY connection_id",
        )?
        .query_map((OWNER, id), |row| {
            Ok(AccessRequest {
                connection_id: row.get(0)?,
                request_id: row.get(1)?,
                created_at_ms: row.get(15)?,
                credential_id: row.get(2)?,
                resource: row.get(3)?,
                signed_in_at_ms: row.get(4)?,
                missing: names(row.get(5)?)?,
                challenged: names(row.get(6)?)?,
                signed_in_without: row.get(7)?,
                wanted: wanted(row.get(11)?)?,
                wanted_signed_in_at_ms: row.get(12)?,
                listed_without: row.get(13)?,
                card_id: row.get(8)?,
                revision: row.get(9)?,
                sent_revision: row.get(10)?,
                unanswered_filing: row.get(14)?,
                askers: Vec::new(),
                service: String::new(),
                bound_credential_id: None,
            })
        })?
        .collect::<rusqlite::Result<_>>()?;
    for request in &mut requests {
        request.askers = askers_on_conn(conn, &request.request_id)?;
        if let Some(sign_in) = sign_in_on_conn(conn, &request.connection_id)? {
            request.service = sign_in.service;
            request.bound_credential_id = sign_in.credential_id;
        }
    }
    Ok(requests)
}

fn request_on_conn(conn: &Connection, id: &str) -> rusqlite::Result<Option<AccessRequest>> {
    Ok(requests_on_conn(conn, Some(id))?.pop())
}

/// Leave a notice for each Fonso that asked. A plugin that is gone has nobody
/// to tell: its Fonsos hear about the removal itself.
fn notify_on_conn(
    conn: &Connection,
    request: &AccessRequest,
    added: bool,
    now: i64,
) -> rusqlite::Result<()> {
    let lacking = request.lacking();
    for asker in &request.askers {
        // What the person allowed before they declined isn't declined.
        let left = &asker.permissions & &lacking;
        let permissions = if added || left.is_empty() {
            &asker.permissions
        } else {
            &left
        };
        notify_asker_on_conn(conn, request, asker, added, permissions, now)?;
    }
    Ok(())
}

/// A part of what the request is about is there now, and `left` isn't. A Fonso
/// that waits for nothing in `left` is told at once and leaves the request: the
/// card must not name it any more, and a later "Not now" isn't about it.
fn settle_askers_on_conn(
    conn: &Connection,
    request: &AccessRequest,
    left: &Names,
    now: i64,
) -> rusqlite::Result<()> {
    let before = request.lacking();
    for asker in &request.askers {
        let waited_for = &asker.permissions & &before;
        if waited_for.is_empty() || !waited_for.is_disjoint(left) {
            continue;
        }
        notify_asker_on_conn(conn, request, asker, true, &asker.permissions, now)?;
        remove_asker_on_conn(conn, request, asker)?;
    }
    Ok(())
}

/// Grants changed in this transaction. A Fonso that may no longer use a plugin
/// leaves its open request, because the card would go on saying that it wants
/// to use it, and with nobody left the request ends. It gets no notice: it
/// hears about the removal itself. An update that keeps the access gives it
/// new grants, and what is still to be said to the Fonso must name those.
pub(super) fn follow_grants_on_conn(conn: &Connection) -> rusqlite::Result<()> {
    for request in requests_on_conn(conn, None)? {
        let allowed = agents_with_access_on_conn(conn, &request.connection_id)?;
        let (stay, leave): (Vec<_>, Vec<_>) = request
            .askers
            .iter()
            .partition(|asker| allowed.contains_key(&asker.agent_id));
        for asker in &stay {
            conn.execute(
                "UPDATE access_request_askers SET grant_instance=?3
                 WHERE request_id=?1 AND agent_id=?2 AND grant_instance<>?3",
                (
                    &request.request_id,
                    &asker.agent_id,
                    &allowed[&asker.agent_id],
                ),
            )?;
        }
        for asker in &leave {
            remove_asker_on_conn(conn, &request, asker)?;
        }
        if !leave.is_empty() {
            narrow_on_conn(conn, &request, &stay)?;
        }
    }
    let notices = conn
        .prepare(
            "SELECT n.request_id, n.agent_id, i.connection_id FROM access_notices n
             LEFT JOIN catalog_plugin_installs i ON i.package=n.package",
        )?
        .query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))?
        .collect::<rusqlite::Result<Vec<(String, String, Option<String>)>>>()?;
    for (request, agent, connection) in notices {
        let instance = match connection {
            Some(connection) => agents_with_access_on_conn(conn, &connection)?.remove(&agent),
            None => None,
        };
        match instance {
            Some(instance) => conn.execute(
                "UPDATE access_notices SET grant_instance=?3 WHERE request_id=?1 AND agent_id=?2",
                (request, agent, instance),
            )?,
            None => conn.execute(
                "DELETE FROM access_notices WHERE request_id=?1 AND agent_id=?2",
                (request, agent),
            )?,
        };
    }
    Ok(())
}

/// Only `askers` still wait for something, so the card asks for no more than
/// they need. A part that nobody needs any more ends the request with the rest.
fn narrow_on_conn(
    conn: &Connection,
    request: &AccessRequest,
    askers: &[&AccessAsker],
) -> rusqlite::Result<()> {
    let needed: Names = askers
        .iter()
        .flat_map(|asker| asker.permissions.iter().cloned())
        .collect();
    let missing = &request.missing & &needed;
    let (wanted, dropped): (Wanted, Wanted) = request
        .wanted
        .clone()
        .into_iter()
        .partition(|(_, tool)| needed.contains(&tool.words));
    if missing.is_empty() && wanted.is_empty() {
        return end_on_conn(conn, request, CardEnd::Closed, super::now_ms());
    }
    let scopes = |tools: &Wanted| -> Names {
        let scopes = tools.values().flat_map(|tool| tool.scopes.iter().cloned());
        scopes.collect()
    };
    let not_needed = &(&request.missing - &missing) | &scopes(&dropped);
    let challenged = &(&request.challenged - &not_needed) | &(&missing | &scopes(&wanted));
    conn.execute(
        "UPDATE access_requests SET missing=?2, wanted=?3, challenged=?4, revision=revision+1,
             signed_in_without=signed_in_without AND ?5, listed_without=listed_without AND ?6
         WHERE request_id=?1",
        params![
            request.request_id,
            json(&missing),
            json(&wanted),
            json(&challenged),
            !missing.is_empty(),
            !wanted.is_empty()
        ],
    )?;
    Ok(())
}

fn remove_asker_on_conn(
    conn: &Connection,
    request: &AccessRequest,
    asker: &AccessAsker,
) -> rusqlite::Result<()> {
    conn.execute(
        "DELETE FROM access_request_askers WHERE request_id=?1 AND agent_id=?2",
        (&request.request_id, &asker.agent_id),
    )?;
    Ok(())
}

fn notify_asker_on_conn(
    conn: &Connection,
    request: &AccessRequest,
    asker: &AccessAsker,
    added: bool,
    permissions: &Names,
    now: i64,
) -> rusqlite::Result<()> {
    conn.execute(
        "INSERT INTO access_notices(request_id, agent_id, package, grant_instance, added,
                 permissions, created_at_ms)
             SELECT ?1,?2,package,?3,?4,?5,?6 FROM catalog_plugin_installs WHERE connection_id=?7
             ON CONFLICT DO NOTHING",
        params![
            asker.notice_id,
            asker.agent_id,
            asker.grant_instance,
            added,
            json(permissions),
            now,
            request.connection_id
        ],
    )?;
    Ok(())
}

/// End a request. Its card is closed unless the person already settled it.
fn end_on_conn(
    conn: &Connection,
    request: &AccessRequest,
    card: CardEnd,
    now: i64,
) -> rusqlite::Result<()> {
    match (card, &request.card_id) {
        (CardEnd::Settled, _) => {
            conn.execute(
                "UPDATE access_requests SET card_id=NULL, filing=NULL WHERE request_id=?1",
                [&request.request_id],
            )?;
        }
        (CardEnd::Added, Some(card_id)) => close_on_conn(
            conn,
            card_id,
            &request.connection_id,
            Some("access_added"),
            now,
        )?,
        _ => {}
    }
    conn.execute(
        "DELETE FROM access_requests WHERE request_id=?1",
        [&request.request_id],
    )?;
    Ok(())
}

/// The person signed in again, and `missing` still isn't granted.
fn still_missing_on_conn(
    conn: &Connection,
    request: &AccessRequest,
    missing: &Names,
    signed_in_at_ms: Option<i64>,
    now: i64,
) -> rusqlite::Result<()> {
    let without = !missing.is_empty();
    if !without && request.wanted.is_empty() {
        notify_on_conn(conn, request, true, now)?;
        return end_on_conn(conn, request, CardEnd::Added, now);
    }
    let left = lacking(missing, request.wanted.values());
    settle_askers_on_conn(conn, request, &left, now)?;
    conn.execute(
        "UPDATE access_requests SET signed_in_at_ms=COALESCE(?2, signed_in_at_ms), missing=?3,
             signed_in_without=?4, revision=revision+?5 WHERE request_id=?1",
        params![
            request.request_id,
            signed_in_at_ms,
            json(missing),
            without,
            without || *missing != request.missing
        ],
    )?;
    Ok(())
}

enum CardEnd {
    Settled,
    Added,
    Closed,
}

fn close_on_conn(
    conn: &Connection,
    card_id: &str,
    connection_id: &str,
    reason: Option<&str>,
    now: i64,
) -> rusqlite::Result<()> {
    conn.execute(
        "INSERT INTO access_card_closings(card_id, connection_id, reason, created_at_ms)
         VALUES (?1,?2,?3,?4) ON CONFLICT DO NOTHING",
        params![card_id, connection_id, reason, now],
    )?;
    Ok(())
}

/// Turn asking off and end the open request, as "Don't ask again" does.
fn stop_asking_on_conn(
    conn: &Connection,
    connection_id: &str,
    card: CardEnd,
    now: i64,
) -> rusqlite::Result<bool> {
    let changed = set_asks_on_conn(conn, connection_id, false)?;
    let Some(request) = request_on_conn(conn, connection_id)? else {
        return Ok(changed);
    };
    notify_on_conn(conn, &request, false, now)?;
    end_on_conn(conn, &request, card, now)?;
    Ok(true)
}

/// Which sign-ins, by credential and time, were known here before the vault was
/// asked for its list.
///
/// The person's next sign-in can have an earlier time: the clock was ahead when
/// they signed in before, perhaps on another computer. But an earlier time can
/// also mean that the list is an older one, because a refused call asks the vault
/// by itself and can get a newer answer meanwhile. So an earlier time counts only
/// against a sign-in that was known before the vault was asked.
#[derive(Debug, Default)]
pub struct KnownSignIns(BTreeSet<(String, i64)>);

impl KnownSignIns {
    /// Whether the vault's `listed` time is a new sign-in after the `known` one.
    pub(super) fn is_new(&self, credential_id: &str, known: i64, listed: i64) -> bool {
        listed > known || self.is_replaced(credential_id, known, listed)
    }

    /// Whether `known` is later than the time of the person's sign-in now.
    fn is_replaced(&self, credential_id: &str, known: i64, listed: i64) -> bool {
        listed < known && self.0.contains(&(credential_id.to_owned(), known))
    }

    /// Whether one of them is later than what `listed` says about its credential.
    pub fn any_later_than(&self, listed: impl Fn(&str) -> Option<i64>) -> bool {
        self.0
            .iter()
            .any(|(id, known)| listed(id).is_some_and(|listed| listed < *known))
    }
}

impl PlexusStore {
    /// The sign-ins that open requests and refused tools are compared with.
    pub fn known_sign_ins(&self) -> Result<KnownSignIns, StoreError> {
        self.inner.with_read(|conn| {
            conn.prepare(
                "SELECT credential_id, signed_in_at_ms FROM access_requests
                     WHERE principal=?1 AND signed_in_at_ms IS NOT NULL
                 UNION SELECT credential_id, wanted_signed_in_at_ms FROM access_requests
                     WHERE principal=?1 AND wanted_signed_in_at_ms IS NOT NULL
                 UNION SELECT credential_id, signed_in_at_ms FROM access_refused_tools
                     WHERE principal=?1 AND signed_in_at_ms IS NOT NULL",
            )?
            .query_map([OWNER], |row| Ok((row.get(0)?, row.get(1)?)))?
            .collect::<rusqlite::Result<_>>()
            .map(KnownSignIns)
        })
    }

    /// What an installed plugin's connection signs in with. `None` when the
    /// connection belongs to no plugin or was revoked.
    pub fn plugin_sign_in(&self, connection_id: &str) -> Result<Option<PluginSignIn>, StoreError> {
        self.inner
            .with_read(|conn| sign_in_on_conn(conn, connection_id))
    }

    /// Record a call that needs more access: open a request, extend the open
    /// one, or say why nobody is asked. `can_file` says whether Approvals can
    /// show the card.
    pub fn ask_for_access(
        &self,
        ask: &AccessAsk<'_>,
        can_file: bool,
        now: i64,
    ) -> Result<AccessAnswer, StoreError> {
        self.inner.with_overview_write(|conn| {
            if let Some((tool, _)) = ask.wanted {
                if names_listed_on_conn(conn, ask.connection_id)?.contains(tool)
                    || names_switched_off_on_conn(conn, ask.connection_id)?.contains(tool)
                {
                    return Ok(AccessAnswer::Listed);
                }
            }
            if !asks_on_conn(conn, ask.connection_id)? {
                return Ok(AccessAnswer::Off);
            }
            let open = request_on_conn(conn, ask.connection_id)?;
            let on_card = open.as_ref().is_some_and(|open| {
                ask.missing.is_subset(&open.missing)
                    && ask.wanted.is_none_or(|(tool, _)| open.wanted.contains_key(tool))
            });
            if !on_card && declined_on_conn(conn, ask, now)? {
                return Ok(AccessAnswer::Declined);
            }
            if !can_file && open.as_ref().is_none_or(|open| open.card_id.is_none())
                || sign_in_on_conn(conn, ask.connection_id)?.is_none()
                // The Fonso can have lost the plugin while its call was away.
                || !agents_with_access_on_conn(conn, ask.connection_id)?.contains_key(ask.agent_id)
            {
                return Ok(AccessAnswer::Unavailable);
            }
            match open {
                Some(open) => extend_on_conn(conn, open, ask)?,
                None => {
                    let request_id = new_id("access");
                    conn.execute(
                        "INSERT INTO access_requests(principal, connection_id, request_id, credential_id,
                             resource, signed_in_at_ms, missing, challenged, created_at_ms, wanted,
                             wanted_signed_in_at_ms)
                         VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?6)",
                        params![OWNER, ask.connection_id, request_id, ask.credential_id, ask.resource,
                            ask.signed_in_at_ms, json(ask.missing), json(ask.challenged), now,
                            json(&wanted_by(ask))],
                    )?;
                    put_asker_on_conn(conn, &request_id, ask, &refused_for(ask))?;
                }
            }
            Ok(AccessAnswer::Asked)
        })
    }

    pub fn access_requests(&self) -> Result<Vec<AccessRequest>, StoreError> {
        self.inner.with_read(|conn| requests_on_conn(conn, None))
    }

    /// Whether this card belongs to an open request.
    pub fn is_access_card(&self, card_id: &str) -> Result<bool, StoreError> {
        self.inner.with_read(|conn| {
            conn.query_row(
                "SELECT EXISTS(SELECT 1 FROM access_requests WHERE card_id=?1)",
                [card_id],
                |row| row.get(0),
            )
        })
    }

    /// The card for `request` is about to be sent. Written first, so that a card
    /// whose answer gets lost is looked for and never filed twice. `false` when
    /// the request has ended.
    pub fn access_card_filing(&self, request: &AccessRequest) -> Result<bool, StoreError> {
        let filing = serde_json::json!({
            "revision": request.revision,
            "missing": request.missing,
            "wanted": request.wanted.keys().collect::<Vec<_>>(),
        });
        self.inner.with_conn_fenced(|conn| {
            Ok(conn.execute(
                "UPDATE access_requests SET filing=?2 WHERE request_id=?1",
                (&request.request_id, filing.to_string()),
            )? != 0)
        })
    }

    /// Approvals has the card of an earlier filing whose answer never came. It
    /// says what was sent then, so a "Not now" on it counts for just that.
    pub fn access_card_found(
        &self,
        request: &AccessRequest,
        card_id: &str,
        now: i64,
    ) -> Result<(), StoreError> {
        self.inner.with_overview_write(|conn| {
            let kept = conn.execute(
                "UPDATE access_requests SET card_id=?2, sent_revision=filing->>'$.revision',
                     sent_missing=filing->'$.missing', sent_wanted=filing->'$.wanted', filing=NULL
                 WHERE request_id=?1 AND filing IS NOT NULL",
                (&request.request_id, card_id),
            )?;
            if kept == 0 {
                close_on_conn(conn, card_id, &request.connection_id, None, now)?;
            }
            Ok(())
        })
    }

    /// The requests that ended before the answer to their filing came.
    pub fn unanswered_filings(&self) -> Result<Vec<UnansweredFiling>, StoreError> {
        self.inner.with_read(|conn| {
            conn.prepare(
                "SELECT request_id, connection_id, request_created_at_ms FROM access_unanswered_filings
                 ORDER BY created_at_ms, request_id",
            )?
            .query_map([], |row| {
                Ok(UnansweredFiling {
                    request_id: row.get(0)?,
                    connection_id: row.get(1)?,
                    request_created_at_ms: row.get(2)?,
                })
            })?
            .collect()
        })
    }

    /// Approvals was asked for the card of such a request. The one that it has
    /// is closed like any other.
    pub fn unanswered_filing_looked_up(
        &self,
        filing: &UnansweredFiling,
        card_id: Option<&str>,
        now: i64,
    ) -> Result<(), StoreError> {
        self.inner.with_conn_fenced(|conn| {
            conn.execute(
                "DELETE FROM access_unanswered_filings WHERE request_id=?1",
                [&filing.request_id],
            )?;
            if let Some(card_id) = card_id {
                close_on_conn(conn, card_id, &filing.connection_id, None, now)?;
            }
            Ok(())
        })
    }

    /// Approvals shows `sent` on this card. If the request ended meanwhile, the
    /// card has nobody to answer to any more and is closed.
    pub fn access_card_sent(
        &self,
        sent: &AccessRequest,
        card_id: &str,
        now: i64,
    ) -> Result<(), StoreError> {
        self.inner.with_overview_write(|conn| {
            let kept = conn.execute(
                "UPDATE access_requests SET card_id=?2, sent_revision=?3, sent_missing=?4,
                     sent_wanted=?5, filing=NULL WHERE request_id=?1",
                params![
                    sent.request_id,
                    card_id,
                    sent.revision,
                    json(&sent.missing),
                    json(&sent.wanted.keys().collect::<Vec<_>>())
                ],
            )?;
            if kept == 0 {
                close_on_conn(conn, card_id, &sent.connection_id, None, now)?;
                conn.execute(
                    "DELETE FROM access_unanswered_filings WHERE request_id=?1",
                    [&sent.request_id],
                )?;
            } else if let Some(replaced) = sent.card_id.as_deref().filter(|id| *id != card_id) {
                close_on_conn(conn, replaced, &sent.connection_id, None, now)?;
            }
            Ok(())
        })
    }

    /// Approvals no longer has this card open, and nobody answered it: file the
    /// request anew.
    pub fn access_card_lost(&self, request_id: &str, card_id: &str) -> Result<(), StoreError> {
        self.inner.with_overview_write(|conn| {
            conn.execute(
                "UPDATE access_requests SET card_id=NULL, sent_revision=0
                 WHERE request_id=?1 AND card_id=?2",
                (request_id, card_id),
            )?;
            Ok(())
        })
    }

    /// The person answered the card. "Not now" counts for the permissions and
    /// tools that the card named, not for one that was still on its way to it.
    pub fn access_declined(
        &self,
        request_id: &str,
        dont_ask: bool,
        now: i64,
    ) -> Result<(), StoreError> {
        self.inner.with_overview_write(|conn| {
            let Some(request) = request_on_conn(conn, request_id)? else {
                return Ok(());
            };
            if dont_ask {
                stop_asking_on_conn(conn, &request.connection_id, CardEnd::Settled, now)?;
                return Ok(());
            }
            conn.execute(
                "INSERT INTO access_declines(principal, connection_id, kind, name, declined_at_ms)
                 SELECT r.principal, r.connection_id, 'permission', shown.value, ?2
                     FROM access_requests r, json_each(r.sent_missing) shown WHERE r.request_id=?1
                 UNION ALL
                 SELECT r.principal, r.connection_id, 'tool', shown.value, ?2
                     FROM access_requests r, json_each(r.sent_wanted) shown WHERE r.request_id=?1
                 ON CONFLICT DO UPDATE SET declined_at_ms=excluded.declined_at_ms",
                (request_id, now),
            )?;
            notify_on_conn(conn, &request, false, now)?;
            end_on_conn(conn, &request, CardEnd::Settled, now)
        })
    }

    /// The person signed in again and the service granted `scopes`. `known` says
    /// what was known before the vault was asked for `signed_in_at_ms`. The request
    /// ends when nothing it asked for is missing any more. A sign-in whose
    /// permissions nobody knows counts as if it had them: the next refusal says
    /// better what is missing. Whether a wanted tool is there now is said by
    /// the service's tool list alone, which is read later.
    pub fn access_signed_in(
        &self,
        request_id: &str,
        signed_in_at_ms: i64,
        scopes: Option<&Names>,
        known: &KnownSignIns,
        now: i64,
    ) -> Result<(), StoreError> {
        self.inner.with_overview_write(|conn| {
            let Some(request) = request_on_conn(conn, request_id)? else {
                return Ok(());
            };
            let id = request.credential_id.as_str();
            if request
                .wanted_signed_in_at_ms
                .is_some_and(|before| known.is_replaced(id, before, signed_in_at_ms))
            {
                // Any list that is read from now on belongs to a newer sign-in.
                conn.execute(
                    "UPDATE access_requests SET wanted_signed_in_at_ms=NULL WHERE request_id=?1",
                    [request_id],
                )?;
            }
            if request
                .signed_in_at_ms
                .is_some_and(|before| !known.is_new(id, before, signed_in_at_ms))
            {
                return Ok(());
            }
            let missing = scopes
                .map(|scopes| split_scopes(&request.missing, scopes).1)
                .unwrap_or_default();
            still_missing_on_conn(conn, &request, &missing, Some(signed_in_at_ms), now)
        })
    }

    /// The vault says what the sign-in at Google or Slack was granted, but not
    /// when the person signed in. Then only a permission that wasn't there
    /// before shows a new sign-in. One without any of them can't be told from
    /// the old one, and the card stays as it is.
    pub fn access_granted(
        &self,
        request_id: &str,
        scopes: &Names,
        now: i64,
    ) -> Result<(), StoreError> {
        self.inner.with_overview_write(|conn| {
            let Some(request) = request_on_conn(conn, request_id)? else {
                return Ok(());
            };
            let (added, missing) = split_scopes(&request.missing, scopes);
            if added.is_empty() {
                return Ok(());
            }
            still_missing_on_conn(conn, &request, &missing, None, now)
        })
    }

    /// The sign-in the request is about is gone or no longer used here.
    pub fn access_sign_in_gone(&self, request_id: &str, now: i64) -> Result<(), StoreError> {
        self.inner
            .with_overview_write(|conn| match request_on_conn(conn, request_id)? {
                Some(request) => end_on_conn(conn, &request, CardEnd::Closed, now),
                None => Ok(()),
            })
    }

    /// Turn asking on or off for one plugin connection. Turning it off ends an
    /// open request, because its card asks just what the person doesn't want
    /// to be asked. `false` when the connection's sign-in never gets a card.
    pub fn set_ask_for_access(
        &self,
        connection_id: &str,
        on: bool,
        now: i64,
    ) -> Result<bool, StoreError> {
        self.inner.with_overview_write(|conn| {
            let known = sign_in_on_conn(conn, connection_id)?
                .and_then(|sign_in| sign_in.credential_id)
                .is_some_and(|id| CardSignIn::of(&id).is_some());
            if known && on {
                set_asks_on_conn(conn, connection_id, true)?;
            } else if known {
                stop_asking_on_conn(conn, connection_id, CardEnd::Closed, now)?;
            }
            Ok(known)
        })
    }

    pub fn access_card_closings(&self) -> Result<Vec<AccessCardClosing>, StoreError> {
        self.inner.with_read(|conn| {
            conn.prepare(
                "SELECT card_id, connection_id, reason FROM access_card_closings
                 ORDER BY created_at_ms, card_id",
            )?
            .query_map([], |row| {
                Ok(AccessCardClosing {
                    card_id: row.get(0)?,
                    connection_id: row.get(1)?,
                    reason: row.get(2)?,
                })
            })?
            .collect()
        })
    }

    /// The card is settled. When the person answered before it could be closed,
    /// that answer counts: "Don't ask again" still turns asking off.
    pub fn access_card_closed(
        &self,
        closing: &AccessCardClosing,
        dont_ask: bool,
        now: i64,
    ) -> Result<(), StoreError> {
        self.inner.with_overview_write(|conn| {
            conn.execute(
                "DELETE FROM access_card_closings WHERE card_id=?1",
                [&closing.card_id],
            )?;
            if dont_ask && sign_in_on_conn(conn, &closing.connection_id)?.is_some() {
                stop_asking_on_conn(conn, &closing.connection_id, CardEnd::Closed, now)?;
            }
            Ok(())
        })
    }

    /// Notices still to send. One that no Agent Coordination could take for a
    /// week is dropped: by then the Fonso has long met the service again.
    pub fn access_notices(&self, now: i64) -> Result<Vec<AccessNotice>, StoreError> {
        self.inner.with_read(|conn| {
            conn.prepare(
                "SELECT request_id, agent_id, package, grant_instance, added, permissions
                 FROM access_notices WHERE created_at_ms>?1 ORDER BY created_at_ms, rowid",
            )?
            .query_map([now - NOTICE_LIFETIME_MS], |row| {
                Ok(AccessNotice {
                    request_id: row.get(0)?,
                    agent_id: row.get(1)?,
                    package: row.get(2)?,
                    grant_instance: row.get(3)?,
                    added: row.get(4)?,
                    permissions: names(row.get(5)?)?,
                })
            })?
            .collect()
        })
    }

    /// The notice was sent, or nobody is left to read it.
    pub fn access_notice_done(&self, notice: &AccessNotice, now: i64) -> Result<(), StoreError> {
        self.inner.with_conn_fenced(|conn| {
            conn.execute(
                "DELETE FROM access_notices WHERE (request_id=?1 AND agent_id=?2) OR created_at_ms<=?3",
                params![notice.request_id, notice.agent_id, now - NOTICE_LIFETIME_MS],
            )?;
            Ok(())
        })
    }
}

/// What the service lists at this connection, held back by us or not. A tool
/// that the person switched off is missing here, listed or not.
pub(super) fn names_listed_on_conn(
    conn: &Connection,
    connection_id: &str,
) -> rusqlite::Result<Names> {
    conn.prepare(
        "SELECT name FROM catalog_actions WHERE principal=?1 AND connection_id=?2
             AND tool_annotations_hash IS NOT NULL AND status<>'disabled'",
    )?
    .query_map((OWNER, connection_id), |row| row.get(0))?
    .collect()
}

/// The tools that the person switched off at this connection.
pub(super) fn names_switched_off_on_conn(
    conn: &Connection,
    connection_id: &str,
) -> rusqlite::Result<Names> {
    conn.prepare(
        "SELECT action FROM connection_tool_choices
             WHERE principal=?1 AND connection_id=?2 AND off=1",
    )?
    .query_map((OWNER, connection_id), |row| row.get(0))?
    .collect()
}

/// Whether the person said "Not now" to everything this call needs less than a
/// day ago.
fn declined_on_conn(conn: &Connection, ask: &AccessAsk<'_>, now: i64) -> rusqlite::Result<bool> {
    conn.execute(
        "DELETE FROM access_declines WHERE declined_at_ms<=?1",
        [now - DECLINED_FOR_MS],
    )?;
    // A time later than now was written with a wrong clock. The person did say
    // no, so it counts for a day from now.
    conn.execute(
        "UPDATE access_declines SET declined_at_ms=?1 WHERE declined_at_ms>?1",
        [now],
    )?;
    let declined = |kind: &str| -> rusqlite::Result<Names> {
        conn.prepare(
            "SELECT name FROM access_declines WHERE principal=?1 AND connection_id=?2 AND kind=?3",
        )?
        .query_map((OWNER, ask.connection_id, kind), |row| row.get(0))?
        .collect()
    };
    Ok(ask.missing.is_subset(&declined("permission")?)
        && match ask.wanted {
            Some((tool, _)) => declined("tool")?.contains(tool),
            None => true,
        })
}

/// The service's tool list was read completely with the person's sign-in of
/// `signed_in_at_ms` at `credential_id`, and has `listed`. A wanted tool in
/// that list is there now, whenever the person signed in. One that isn't in it
/// is called "not ticked" on the card only after a sign-in that is newer than
/// the one the request began with: before that nobody had a chance to tick it.
pub(super) fn tools_listed_on_conn(
    conn: &Connection,
    connection_id: &str,
    credential_id: &str,
    signed_in_at_ms: Option<i64>,
    listed: &Names,
    now: i64,
) -> rusqlite::Result<()> {
    let Some(request) = request_on_conn(conn, connection_id)? else {
        return Ok(());
    };
    if request.wanted.is_empty() || request.credential_id != credential_id {
        return Ok(());
    }
    let mut wanted = request.wanted.clone();
    wanted.retain(|tool, _| !listed.contains(tool));
    if wanted.is_empty() && request.missing.is_empty() {
        notify_on_conn(conn, &request, true, now)?;
        return end_on_conn(conn, &request, CardEnd::Added, now);
    }
    let newer = signed_in_at_ms > request.wanted_signed_in_at_ms;
    let without = !wanted.is_empty() && (newer || request.listed_without);
    if !newer && wanted == request.wanted {
        return Ok(());
    }
    let left = lacking(&request.missing, wanted.values());
    settle_askers_on_conn(conn, &request, &left, now)?;
    conn.execute(
        "UPDATE access_requests SET wanted=?2, wanted_signed_in_at_ms=?3, listed_without=?4,
             revision=revision+1 WHERE request_id=?1",
        params![
            request.request_id,
            json(&wanted),
            signed_in_at_ms.max(request.wanted_signed_in_at_ms),
            without
        ],
    )?;
    Ok(())
}

fn wanted_by(ask: &AccessAsk<'_>) -> Wanted {
    let wanted = ask.wanted.into_iter();
    wanted
        .map(|(tool, wanted)| (tool.to_owned(), wanted.clone()))
        .collect()
}

fn refused_for(ask: &AccessAsk<'_>) -> Names {
    lacking(ask.missing, ask.wanted.map(|(_, wanted)| wanted))
}

fn put_asker_on_conn(
    conn: &Connection,
    request_id: &str,
    ask: &AccessAsk<'_>,
    permissions: &Names,
) -> rusqlite::Result<()> {
    conn.execute(
        "INSERT INTO access_request_askers(request_id, agent_id, grant_instance, tool, permissions,
             notice_id)
         VALUES (?1,?2,?3,?4,?5,?6)
         ON CONFLICT DO UPDATE SET grant_instance=excluded.grant_instance, tool=excluded.tool,
             permissions=excluded.permissions",
        params![
            request_id,
            ask.agent_id,
            ask.grant_instance,
            ask.tool,
            json(permissions),
            new_id("access")
        ],
    )?;
    Ok(())
}

/// Add one call to the open request. The card changes only when a permission, a
/// tool or a Fonso is new.
fn extend_on_conn(
    conn: &Connection,
    open: AccessRequest,
    ask: &AccessAsk<'_>,
) -> rusqlite::Result<()> {
    let asker = open
        .askers
        .iter()
        .find(|asker| asker.agent_id == ask.agent_id);
    let refused_for = asker.map_or_else(
        || refused_for(ask),
        |asker| &asker.permissions | &refused_for(ask),
    );
    put_asker_on_conn(conn, &open.request_id, ask, &refused_for)?;
    if open.credential_id != ask.credential_id {
        // The connection signs in with another account now, so what the first
        // one lacked says nothing any more.
        conn.execute(
            "UPDATE access_requests SET credential_id=?2, resource=?3, signed_in_at_ms=?4, missing=?5,
                 challenged=?6, signed_in_without=0, wanted=?7, wanted_signed_in_at_ms=?4,
                 listed_without=0, revision=revision+1 WHERE request_id=?1",
            params![open.request_id, ask.credential_id, ask.resource, ask.signed_in_at_ms,
                json(ask.missing), json(ask.challenged), json(&wanted_by(ask))],
        )?;
        return Ok(());
    }
    let mut missing = &open.missing | ask.missing;
    let mut wanted = open.wanted.clone();
    wanted.extend(wanted_by(ask));
    let mut challenged = &open.challenged | ask.challenged;
    let fits = |names: &Names| {
        CardSignIn::of(ask.credential_id).map_or(within_bounds(names), |kind| kind.fits(names))
    };
    if !fits(&challenged) {
        // The vault adds what the sign-in already has, so what is missing is
        // enough. Without room even for that, the newest call counts.
        let for_tools = wanted.values().flat_map(|tool| &tool.scopes);
        challenged = missing.iter().chain(for_tools).cloned().collect();
    }
    if !fits(&challenged) {
        missing = ask.missing.clone();
        wanted = wanted_by(ask);
        challenged = ask.challenged.clone();
    }
    let same = missing == open.missing
        && wanted == open.wanted
        && challenged == open.challenged
        && asker.is_some_and(|asker| asker.tool == ask.tool);
    if !same {
        // The first permission or the first tool starts its own comparison
        // with the sign-in it was asked for at.
        let first =
            |empty: bool, known: Option<i64>| if empty { ask.signed_in_at_ms } else { known };
        conn.execute(
            // The person's last sign-in was about what the card named then, so
            // something new starts with the ordinary text.
            "UPDATE access_requests SET missing=?2, challenged=?3, revision=revision+1,
                 signed_in_without=signed_in_without AND ?4, signed_in_at_ms=?5,
                 wanted=?6, listed_without=listed_without AND ?7, wanted_signed_in_at_ms=?8
             WHERE request_id=?1",
            params![
                open.request_id,
                json(&missing),
                json(&challenged),
                missing == open.missing,
                first(open.missing.is_empty(), open.signed_in_at_ms),
                json(&wanted),
                wanted == open.wanted,
                first(open.wanted.is_empty(), open.wanted_signed_in_at_ms),
            ],
        )?;
    }
    Ok(())
}

#[cfg(test)]
#[path = "access_requests_tests.rs"]
mod tests;
