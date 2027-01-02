use super::tool_changes::{record_tool_list_change, ToolNames};
use super::*;
use crate::storage::service_tool_lists::{access_on_conn, list_read_on_conn, ListAccess, ListRead};
use std::collections::{BTreeMap, BTreeSet};

const NEW_TOOL: &str = "new_tool_requires_approval";
const CHANGED_TOOL: &str = "tool_changed_requires_approval";
/// The hold reason for a tool whose server changed since it was approved.
pub(crate) const CHANGED_TOOL_HOLD: &str = CHANGED_TOOL;
use crate::manifest::CREDENTIAL_TOOL_HOLD as CREDENTIAL_TOOL;

/// CortexKit's plugins whose service can send email, by package name without `plugin-`. Sending an
/// email asks at every safety level. A package can mark single tools for that, but the tools of
/// these services aren't known before somebody signs in, so every change in them asks.
const EMAIL_PLUGINS: &[&str] = &[
    "agentmail",
    "amplemarket",
    "apollo",
    "bird",
    "brevo",
    "clarify",
    "close",
    "constant-contact",
    "customerio",
    "fastmail",
    "gojiberry",
    "instantly",
    "kit",
    "klaviyo",
    "lemlist",
    "mailchimp",
    "mailerlite",
    "omnisend",
    "repliqo",
    "resend",
    "smartlead",
    "superhuman",
];

/// CortexKit's plugins whose service can pay, trade or order. Every change in them asks,
/// because it often can't be taken back.
const MONEY_PLUGINS: &[&str] = &[
    "1inch",
    "aave",
    "adspirer",
    "adwave",
    "airwallex",
    "brex",
    "call4me",
    "courier-by-autolane",
    "creem",
    "era",
    "etoro",
    "futu",
    "hostinger",
    "ibkr",
    "longbridge",
    "mayar",
    "mercury",
    "monid",
    "moomoo",
    "navan",
    "omneky",
    "paypal",
    "public",
    "qonto",
    "robinhood",
    "ryze",
    "shop",
    "stripe",
    "webull",
    "whop",
];

/// CortexKit's plugins that write in the person's name where a Fonso can have a bot of its own.
/// A message there could pass for the person's request to another Fonso, so each one asks.
const CHAT_PLUGINS: &[&str] = &["slack"];

/// Whether every change in this plugin asks first, also with a setting that skips the question.
fn changes_always_ask(connection_id: &str) -> bool {
    connection_id
        .strip_prefix("plugin-cortexkit__")
        .is_some_and(|key| {
            EMAIL_PLUGINS
                .iter()
                .chain(MONEY_PLUGINS)
                .chain(CHAT_PLUGINS)
                .any(|name| name.replace('-', "_") == key)
        })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ToolChoiceLabel {
    Read,
    Write,
    Destructive,
}

impl ToolChoiceLabel {
    fn as_str(self) -> &'static str {
        match self {
            Self::Read => "read",
            Self::Write => "write",
            Self::Destructive => "destructive",
        }
    }
}

#[derive(Debug, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ToolRevision {
    pub name: String,
    pub revision: String,
}

#[derive(Debug)]
pub struct ToolChoice<'a> {
    pub name: &'a str,
    pub off: Option<bool>,
    pub label: Option<ToolChoiceLabel>,
    pub revision: Option<&'a str>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum ToolRefusal {
    UnknownConnection,
    NotServerListed,
    UnknownTool(String),
    NotHeld(String),
    RevisionChanged(String),
    CredentialReturning(String),
    /// Approving would accept a changed local program, which only this
    /// computer's own desktop app may do.
    LocalChangeNeedsThisComputer,
}

#[derive(Debug, serde::Serialize)]
pub struct ServerToolRow {
    pub name: String,
    pub title: String,
    pub description: Option<String>,
    pub label: String,
    pub tags: Vec<String>,
    pub status: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub held_reason: Option<String>,
    pub label_source: String,
    pub revision: String,
    /// Why no Fonso gets this tool, whatever its status. The store can't know
    /// it, so it is filled in where tools get the names that Fonsos see.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub not_offered: Option<&'static str>,
}

#[derive(Debug, serde::Serialize)]
pub struct ServerToolsListing {
    pub listing: String,
    pub tools: Vec<ServerToolRow>,
}

/// One tool's answer descriptions, from `PlexusStore::server_tool_answer_shapes`.
#[derive(Debug, Default, PartialEq)]
pub struct ServerToolAnswerShape {
    /// The `outputSchema` from the server's latest tool listing.
    pub output_schema: Option<Value>,
    /// The learned shape as its caller stored it, still under current pins.
    pub learned: Option<String>,
}

/// The pins a learned answer shape belongs to: the tool's approved schema
/// and annotations hashes. A held tool keeps its old pins until it is
/// approved, so this changes exactly when a new revision becomes active.
const ANSWER_SHAPE_PINS: &str = "(tool_pinned_schema_hash || ' ' || tool_pinned_annotations_hash)";

pub(crate) struct ServerObservation {
    pub action: CatalogActionInput,
    pub description: Option<String>,
    /// The server's `outputSchema`. Like the description, it is stored but is
    /// part of neither pin, so a change never holds the tool.
    pub output_schema: Option<Value>,
    pub annotations: Value,
    pub annotations_hash: String,
    pub label: &'static str,
    pub label_source: &'static str,
    pub tags: Vec<&'static str>,
    pub read_ask_first: bool,
    pub policy_hold: Option<&'static str>,
}

fn revision(schema: &str, annotations: &str, url: &str) -> rusqlite::Result<String> {
    jcs_sqlite_hash(&serde_json::json!([schema, annotations, url]))
}

fn server_url(
    conn: &rusqlite::Connection,
    principal: &str,
    connection: &str,
) -> rusqlite::Result<Result<String, ToolRefusal>> {
    // A local server has no address; its server name and the digest of the
    // settings entry the person reviewed stand in for one, so a changed
    // entry moves every revision the same way a changed address does.
    let url: Option<Option<String>> = conn.query_row(
        "SELECT CASE WHEN m.status='active' AND json_extract(m.manifest_json,'$.tools')='from_server'
                     THEN CASE WHEN json_extract(m.manifest_json,'$.transport.kind')='mcp_stdio'
                          THEN CASE WHEN json_valid(c.transport_config) THEN
                              'mcp_stdio:' || json_extract(c.transport_config,'$.server')
                              || '#' || json_extract(c.transport_config,'$.server_digest') END
                          ELSE json_extract(m.manifest_json,'$.transport.url') END END
         FROM connections c LEFT JOIN app_manifests m ON m.principal=?3 AND m.key=c.app_key
         WHERE c.principal=?1 AND c.connection_id=?2 AND c.status<>'revoked'",
        (principal, connection, CATALOG_PRINCIPAL), |row| row.get(0),
    ).optional()?;
    Ok(match url {
        None => Err(ToolRefusal::UnknownConnection),
        Some(None) => Err(ToolRefusal::NotServerListed),
        Some(Some(url)) => Ok(url),
    })
}

/// What an answer to a tool list belongs to: [`server_url`] and, for a local
/// server, also the digest of the reviewed entry. A list that was asked for
/// before the person accepted a changed program is refused or held by then, and
/// must not count as the first answer of the accepted one.
pub(in crate::storage) fn listing_address(
    conn: &rusqlite::Connection,
    principal: &str,
    connection: &str,
) -> rusqlite::Result<Result<String, ToolRefusal>> {
    let url = match server_url(conn, principal, connection)? {
        Ok(url) => url,
        Err(refusal) => return Ok(Err(refusal)),
    };
    Ok(Ok(match reviewed_digest(conn, principal, connection)? {
        Some(reviewed) => format!("{url}@{reviewed}"),
        None => url,
    }))
}

/// The digest of the settings entry that the person reviewed, or `None` when
/// the connection isn't a local server or its record can't be read.
fn reviewed_digest(
    conn: &rusqlite::Connection,
    principal: &str,
    connection: &str,
) -> rusqlite::Result<Option<String>> {
    conn.query_row(
        "SELECT CASE WHEN json_valid(transport_config)
                THEN CASE json_type(transport_config,'$.reviewed_digest') WHEN 'text'
                     THEN json_extract(transport_config,'$.reviewed_digest') END END
         FROM connections WHERE principal=?1 AND connection_id=?2",
        (principal, connection),
        |row| row.get(0),
    )
    .optional()
    .map(Option::flatten)
}

/// The reviewed program is back in the settings: make active again each tool
/// that was in use with it, if its schema and annotations are the approved
/// ones. A tool that the person left held stays held. So does one that still
/// waits for the program's first list, or was last seen in another form: the
/// next list decides about them. A tool that the server doesn't offer stays
/// absent, but is no longer held when it reappears.
pub(in crate::storage) fn release_tools_of_returned_program(
    conn: &rusqlite::Connection,
    principal: &str,
    connection: &str,
    reviewed_digest: &str,
) -> rusqlite::Result<()> {
    let tools: Vec<(String, bool)> = conn
        .prepare(
            "SELECT name, status='quarantined' FROM catalog_actions
             WHERE principal=?1 AND connection_id=?2 AND status IN ('quarantined','disabled')
               AND quarantine_reason=?3 AND tool_pinned_schema_hash=schema_hash
               AND tool_pinned_annotations_hash=tool_annotations_hash
               AND tool_return_digest=?4 AND NOT tool_return_needs_list",
        )?
        .query_map(
            (principal, connection, CHANGED_TOOL, reviewed_digest),
            |row| Ok((row.get(0)?, row.get(1)?)),
        )?
        .collect::<rusqlite::Result<_>>()?;
    for (name, offered) in tools {
        if crate::manifest::credential_returning_tool(&name) {
            continue;
        }
        if offered {
            activate_held_tool(conn, principal, connection, &name)?;
        } else {
            conn.execute(
                "UPDATE catalog_actions SET quarantine_reason=NULL, tool_return_digest=NULL,
                    generation=generation+1
                 WHERE principal=?1 AND connection_id=?2 AND name=?3",
                (principal, connection, &name),
            )?;
        }
    }
    Ok(())
}

/// The person accepted the changed program of a local server. The tools that
/// were in use with the program reviewed before may come back, but only once
/// the accepted program's own list shows them as approved: until then nobody
/// knows what a tool of the same name does there. Every other tool waits for
/// an approval of its own.
pub(in crate::storage) fn let_tools_return_with_accepted_program(
    conn: &rusqlite::Connection,
    principal: &str,
    connection: &str,
    reviewed_before: &str,
    accepted: &str,
) -> rusqlite::Result<()> {
    conn.execute(
        "UPDATE catalog_actions SET
            tool_return_digest=CASE WHEN tool_return_digest=?3 THEN ?4 END,
            tool_return_needs_list=(tool_return_digest=?3)
         WHERE principal=?1 AND connection_id=?2 AND tool_return_digest IS NOT NULL",
        (principal, connection, reviewed_before, accepted),
    )?;
    Ok(())
}

/// The reviewed program's list was read, and it has decided about every tool
/// that it offers. One that it doesn't offer is no longer held when it
/// reappears; its form is compared with the approved one then.
fn finish_returns(
    conn: &rusqlite::Connection,
    principal: &str,
    connection: &str,
    reviewed_digest: &str,
) -> rusqlite::Result<()> {
    conn.execute(
        "UPDATE catalog_actions SET
            quarantine_reason=CASE WHEN status='disabled' AND quarantine_reason=?3
                AND tool_return_digest=?4 THEN NULL ELSE quarantine_reason END,
            tool_return_digest=NULL, tool_return_needs_list=0, generation=generation+1
         WHERE principal=?1 AND connection_id=?2 AND tool_return_digest IS NOT NULL",
        (principal, connection, CHANGED_TOOL, reviewed_digest),
    )?;
    Ok(())
}

/// Make a held tool active in the form last seen, which becomes the approved
/// one.
fn activate_held_tool(
    conn: &rusqlite::Connection,
    principal: &str,
    connection: &str,
    name: &str,
) -> rusqlite::Result<()> {
    conn.execute(
        "UPDATE catalog_actions SET status='active', quarantine_reason=NULL,
            tool_pinned_schema_hash=schema_hash, tool_pinned_annotations_hash=tool_annotations_hash,
            tool_return_digest=NULL, tool_return_needs_list=0,
            generation=generation+1 WHERE principal=?1 AND connection_id=?2 AND name=?3",
        (principal, connection, name),
    )?;
    invalidate(conn, principal, connection, name)
}

/// The person approved a held tool of a local program whose own list wasn't
/// read yet, so the form they saw comes from the program before. It becomes
/// the approved form, and the tool is active once the program lists it so.
fn activate_after_list(
    conn: &rusqlite::Connection,
    principal: &str,
    connection: &str,
    name: &str,
    program: &str,
) -> rusqlite::Result<()> {
    conn.execute(
        "UPDATE catalog_actions SET quarantine_reason=?4,
            tool_pinned_schema_hash=schema_hash, tool_pinned_annotations_hash=tool_annotations_hash,
            tool_return_digest=?5, tool_return_needs_list=1,
            generation=generation+1 WHERE principal=?1 AND connection_id=?2 AND name=?3",
        (principal, connection, name, CHANGED_TOOL, program),
    )?;
    Ok(())
}

/// Hold every tool. On a local server, each one that wasn't held yet may come
/// back with the program reviewed now; one that was held already keeps what it
/// had, because the person may have left it held.
pub(in crate::storage) fn hold_tools_for_url_change(
    conn: &rusqlite::Connection,
    principal: &str,
    connection: &str,
    now: i64,
) -> rusqlite::Result<()> {
    let reviewed = reviewed_digest(conn, principal, connection)?;
    // Keep absent tools absent, but require review if they reappear. A tool
    // that can return credentials must keep its non-approvable hold.
    let tools = {
        let mut query = conn.prepare(
            "UPDATE catalog_actions SET
                status=CASE WHEN status='disabled' THEN status ELSE 'quarantined' END,
                tool_return_digest=CASE WHEN quarantine_reason IS NULL THEN ?6
                    ELSE tool_return_digest END,
                tool_return_needs_list=CASE WHEN quarantine_reason IS NULL THEN 0
                    ELSE tool_return_needs_list END,
                quarantine_reason=?3, generation=generation+1
             WHERE principal=?1 AND connection_id=?2 AND tool_annotations_hash IS NOT NULL
               AND quarantine_reason IS NOT ?4 AND quarantine_reason IS NOT ?5
             RETURNING name, status='quarantined'",
        )?;
        let rows = query.query_map(
            (
                principal,
                connection,
                CHANGED_TOOL,
                CREDENTIAL_TOOL,
                crate::targets::SCHEMA_REVIEW_REASON,
                reviewed,
            ),
            |row| Ok((row.get::<_, String>(0)?, row.get::<_, bool>(1)?)),
        )?;
        rows.collect::<rusqlite::Result<Vec<_>>>()?
    };
    for (name, held) in tools {
        if held {
            suspend_subscriptions_for_action(
                conn,
                principal,
                connection,
                &name,
                Some("quarantined"),
                now,
            )?;
        }
    }
    Ok(())
}

/// Whether new and changed tools on this connection become active at once.
///
/// They do for a plugin installed from the catalog: the person chose the
/// service, and its tools follow the same rules as on the day it was
/// installed. A server the person added by hand (`@local/`) and a connection
/// without a readable install record keep every such tool held for approval.
fn follows_service_changes(conn: &rusqlite::Connection, principal: &str, connection: &str) -> bool {
    if principal != crate::storage::catalog_plugins::OWNER {
        return false;
    }
    conn.query_row(
        "SELECT i.package FROM catalog_plugin_installs i
         JOIN connections c ON c.connection_id=i.connection_id AND c.app_key=i.key
         JOIN app_manifests m ON m.principal=?3 AND m.key=i.key AND m.plugin_package=i.package
         WHERE c.principal=?1 AND c.connection_id=?2",
        (principal, connection, CATALOG_PRINCIPAL),
        |row| row.get::<_, String>(0),
    )
    .is_ok_and(|package| !crate::storage::catalog_plugins::is_local_plugin(&package))
}

/// An observation in the form that its row has. It is made before the writer is
/// taken: a list can have thousands of tools with long schemas, it's read again
/// and again, and other writes must not wait while it's turned into text.
struct EncodedObservation<'a> {
    seen: &'a ServerObservation,
    /// Without the schema, which is in `schema`.
    action: CatalogActionInput,
    schema: String,
    reconciliation: Option<String>,
    tags: String,
    annotations: Option<String>,
    output_schema: Option<String>,
}

impl<'a> EncodedObservation<'a> {
    fn new(seen: &'a ServerObservation) -> serde_json::Result<Self> {
        let encode = |value: &Value| serde_json::to_string(value);
        let mut action = seen.action.clone();
        let schema = encode(&std::mem::take(&mut action.schema))?;
        Ok(Self {
            seen,
            schema,
            reconciliation: action.reconciliation.as_ref().map(encode).transpose()?,
            tags: serde_json::to_string(&seen.tags)?,
            annotations: seen
                .annotations
                .is_object()
                .then(|| encode(&seen.annotations))
                .transpose()?,
            output_schema: seen.output_schema.as_ref().map(encode).transpose()?,
            action,
        })
    }
}

/// What the store has about a connection's tools, read once for a whole list.
struct StoredTools {
    rows: BTreeMap<String, PreviousTool>,
    /// Whether the person switched a tool off, and their label for it.
    choices: BTreeMap<String, (bool, Option<String>)>,
    subscriptions: HashMap<String, Vec<ActiveSubscription>>,
}

impl StoredTools {
    fn read(
        conn: &rusqlite::Connection,
        principal: &str,
        connection: &str,
        reviewed_program: Option<&str>,
    ) -> rusqlite::Result<Self> {
        let rows = conn
            .prepare_cached(
                "SELECT name, tool_pinned_schema_hash, tool_pinned_annotations_hash,
                    quarantine_reason, schema_hash, tool_annotations_hash, status='disabled',
                    tool_return_digest
                 FROM catalog_actions WHERE principal=?1 AND connection_id=?2",
            )?
            .query_map((principal, connection), |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    PreviousTool {
                        schema_pin: row.get(1)?,
                        annotations_pin: row.get(2)?,
                        reason: row.get(3)?,
                        schema_hash: row.get(4)?,
                        annotations_hash: row.get(5)?,
                        disabled: row.get(6)?,
                        may_return: reviewed_program.is_some()
                            && row.get::<_, Option<String>>(7)?.as_deref() == reviewed_program,
                    },
                ))
            })?
            .collect::<rusqlite::Result<BTreeMap<_, _>>>()?;
        let choices = conn
            .prepare_cached(
                "SELECT action, off, label_override FROM connection_tool_choices
                 WHERE principal=?1 AND connection_id=?2",
            )?
            .query_map((principal, connection), |row| {
                Ok((row.get::<_, String>(0)?, (row.get(1)?, row.get(2)?)))
            })?
            .collect::<rusqlite::Result<BTreeMap<_, _>>>()?;
        Ok(Self {
            rows,
            choices,
            subscriptions: active_subscriptions_by_action(conn, principal, connection)?,
        })
    }
}

/// A tool's row as the previous observation left it.
struct PreviousTool {
    schema_pin: Option<String>,
    annotations_pin: Option<String>,
    reason: Option<String>,
    schema_hash: String,
    annotations_hash: Option<String>,
    disabled: bool,
    /// The tool is held only until the reviewed program of a local server
    /// lists it in the approved form, and this list is that program's.
    may_return: bool,
}

/// What one observation did to its tool.
#[derive(Default)]
struct Observed {
    /// The server did not offer the tool before.
    added: bool,
    /// The server offered it before, in another form or at another address.
    changed: bool,
    /// The tool became active in a form nobody approved, so permissions given
    /// for its earlier form must be withdrawn.
    replaced: bool,
    /// The person's label was dropped because the service's is now stricter.
    label_dropped: bool,
}

fn observe(
    conn: &rusqlite::Connection,
    encoded: &EncodedObservation<'_>,
    stored: &StoredTools,
    first: bool,
    follows_service: bool,
    now: i64,
) -> rusqlite::Result<Observed> {
    let observation = encoded.seen;
    let mut action = encoded.action.clone();
    let previous = stored.rows.get(&action.name);
    let same_as_last_seen = previous.is_some_and(|previous| {
        previous.schema_hash == action.schema_hash
            && previous.annotations_hash.as_ref() == Some(&observation.annotations_hash)
    });
    let was_offered = previous.is_some_and(|previous| !previous.disabled);
    let known = previous.is_some();
    let (mut pins, previous_reason) = previous.map_or(((None, None), None), |previous| {
        (
            (
                previous.schema_pin.clone(),
                previous.annotations_pin.clone(),
            ),
            previous.reason.as_deref(),
        )
    });
    let pinned = pins.0.as_ref() == Some(&action.schema_hash)
        && pins.1.as_ref() == Some(&observation.annotations_hash);
    let current_pins = || {
        (
            Some(action.schema_hash.clone()),
            Some(observation.annotations_hash.clone()),
        )
    };
    let mut replaced = false;
    // A held tool keeps its approved pins until the current revision is
    // approved or, for a catalog plugin, observed without a hold. Reverting
    // the observation alone does not clear a hold, except on a local server,
    // for a tool that only waited for the reviewed program's list.
    let reason = if previous_reason == Some(CREDENTIAL_TOOL)
        || crate::manifest::credential_returning_tool(&action.name)
    {
        Some(CREDENTIAL_TOOL.into())
    } else if let Some(reason) = observation.policy_hold {
        Some(reason.into())
    } else if follows_service
        && matches!(
            previous_reason,
            None | Some(NEW_TOOL | CHANGED_TOOL | crate::targets::SCHEMA_REVIEW_REASON)
        )
    {
        // A tool that was never active has no pins. If it also looks the same
        // as when last seen, nothing the person chose for it is out of date.
        replaced = known
            && match previous_reason {
                Some(CHANGED_TOOL | crate::targets::SCHEMA_REVIEW_REASON) => true,
                _ if pins.0.is_none() => !same_as_last_seen,
                _ => !pinned,
            };
        pins = current_pins();
        None
    } else if previous_reason == Some(crate::targets::SCHEMA_REVIEW_REASON) {
        // Once the server supplies a matching schema, the new revision can be reviewed.
        Some(CHANGED_TOOL.into())
    } else if first {
        pins = current_pins();
        None
    } else if pinned
        && previous_reason == Some(CHANGED_TOOL)
        && previous.is_some_and(|previous| previous.may_return)
    {
        None
    } else if let Some(reason) = previous_reason {
        Some(reason.into())
    } else if !pinned {
        Some(
            if pins.0.is_none() {
                NEW_TOOL
            } else {
                CHANGED_TOOL
            }
            .into(),
        )
    } else {
        None
    };
    let mut label = observation.label.to_owned();
    let mut source = observation.label_source;
    let mut label_dropped = false;
    if replaced {
        // The person marked the tool as less risky than its server now does.
        // That judgement was about the tool as it was.
        label_dropped = conn.execute(
            "UPDATE connection_tool_choices SET label_override=NULL
             WHERE principal=?1 AND connection_id=?2 AND action=?3
               AND CASE label_override WHEN 'read' THEN 0 WHEN 'write' THEN 1 ELSE 2 END
                 < CASE ?4 WHEN 'read' THEN 0 WHEN 'destructive' THEN 2 ELSE 1 END",
            (
                &action.principal,
                &action.connection_id,
                &action.name,
                observation.label,
            ),
        )? != 0;
    }
    let (off, label_override) = match stored.choices.get(&action.name) {
        Some((off, label)) => (*off, label.as_deref().filter(|_| !label_dropped)),
        None => (false, None),
    };
    if let Some(override_label) = label_override {
        action.risk = risk_for_choice(override_label).into();
        action.ask_first = action.risk != "read" || observation.read_ask_first;
        label = override_label.to_owned();
        source = "you";
    }
    if reason.is_some() {
        action.status = "quarantined".into();
        action.quarantine_reason = reason;
    }
    upsert_catalog_action_row(
        conn,
        &action,
        &encoded.schema,
        encoded.reconciliation.as_deref(),
        None,
        now,
    )?;
    conn.prepare_cached(
        "UPDATE catalog_actions SET tool_label=?4, tool_label_source=?5, tool_tags_json=?6,
            tool_annotations_json=?7, tool_annotations_hash=?8, tool_description=?9,
            tool_pinned_schema_hash=?10, tool_pinned_annotations_hash=?11, tool_read_ask_first=?12,
            tool_output_schema_json=?13, last_seen_at_ms=?14,
            generation=generation + (tool_label IS NOT ?4 OR tool_annotations_hash IS NOT ?8)
         WHERE principal=?1 AND connection_id=?2 AND name=?3
           AND (tool_label IS NOT ?4 OR tool_label_source IS NOT ?5 OR tool_tags_json IS NOT ?6
             OR tool_annotations_json IS NOT ?7 OR tool_annotations_hash IS NOT ?8
             OR tool_description IS NOT ?9 OR tool_pinned_schema_hash IS NOT ?10
             OR tool_pinned_annotations_hash IS NOT ?11 OR tool_read_ask_first IS NOT ?12
             OR tool_output_schema_json IS NOT ?13)",
    )?
    .execute(rusqlite::params![
        action.principal,
        action.connection_id,
        action.name,
        label,
        source,
        encoded.tags,
        encoded.annotations,
        observation.annotations_hash,
        observation.description,
        pins.0,
        pins.1,
        observation.read_ask_first,
        encoded.output_schema,
        now
    ])?;
    // From here on also for a tool whose row didn't change: a call can have been
    // reserved, or a watch resumed, since the tool was held or switched off.
    if off || replaced || action.status == "quarantined" {
        invalidate(conn, &action.principal, &action.connection_id, &action.name)?;
    }
    if let Some(subscriptions) = stored.subscriptions.get(&action.name) {
        suspend_subscriptions(
            conn,
            &action.principal,
            &action.connection_id,
            subscriptions,
            &action.schema_hash,
            if off {
                Some("disabled")
            } else {
                catalog_suspension_reason(&action)
            },
            now,
        )?;
    }
    Ok(Observed {
        added: !was_offered,
        changed: was_offered && (replaced || !same_as_last_seen),
        replaced,
        label_dropped,
    })
}

fn risk_for_choice(label: &str) -> &'static str {
    if label == "read" {
        "read"
    } else {
        "write"
    }
}

fn invalidate(
    conn: &rusqlite::Connection,
    owner: &str,
    connection: &str,
    name: &str,
) -> rusqlite::Result<()> {
    conn.prepare_cached(
        "UPDATE reservations SET status='invalidated' WHERE principal=?1 AND connection_id=?2
         AND action=?3 AND status='reserved'",
    )?
    .execute((owner, connection, name))?;
    Ok(())
}

impl PlexusStore {
    /// Mark a connection whose tools couldn't be read. A server with a list of
    /// its own was asked at `address`, and `access` is what the reading began
    /// with. A failure from another address or an earlier access says nothing
    /// about the connection as it is now, so it changes nothing. Returns
    /// whether the failure counts.
    pub(crate) fn mark_tool_listing_failed(
        &self,
        principal: &str,
        connection: &str,
        address: Option<&str>,
        access: Option<&ListAccess>,
        health: &Value,
    ) -> Result<bool, StoreError> {
        self.inner.with_overview_write(|conn| {
            if let Some(address) = address {
                if listing_address(conn, principal, connection)?.as_deref() != Ok(address) {
                    return Ok(false);
                }
            }
            if let Some(access) = access {
                if access_on_conn(conn, principal, connection)? != *access {
                    return Ok(false);
                }
            }
            conn.execute(
                "UPDATE connections SET status='degraded', health_state=?3,
                    generation=generation+1, updated_at_ms=?4,
                    tool_listing=CASE WHEN ?5 AND tool_listing<>'listed'
                        THEN 'failed' ELSE tool_listing END
                 WHERE principal=?1 AND connection_id=?2 AND status<>'revoked'",
                (
                    principal,
                    connection,
                    health.to_string(),
                    now_ms(),
                    address.is_some(),
                ),
            )?;
            Ok(true)
        })
    }

    /// Store a server's complete tool list. `read` is `None` for a server that
    /// is used without any credential.
    pub(crate) fn reconcile_server_tools(
        &self,
        principal: &str,
        connection: &str,
        address: &str,
        read: Option<&ListRead<'_>>,
        observations: &[ServerObservation],
        local_changed: bool,
    ) -> Result<(), StoreError> {
        let observations = observations
            .iter()
            .map(EncodedObservation::new)
            .collect::<serde_json::Result<Vec<_>>>()
            .map_err(|error| StoreError::Backend(error.to_string()))?;
        let accepted = self.inner.with_overview_write(|conn| {
            // A response from the previous address cannot finish the new listing.
            if listing_address(conn, principal, connection)?.as_deref() != Ok(address) {
                return Ok(None);
            }
            // Neither can one that was asked for with an earlier sign-in. It
            // can come later than the list of the present one.
            if let Some(read) = read {
                if access_on_conn(conn, principal, connection)? != *read.access {
                    return Ok(None);
                }
            }
            // A changed program's list says nothing about the reviewed one.
            let reviewed_program = if local_changed {
                None
            } else {
                reviewed_digest(conn, principal, connection)?
            };
            let stored =
                StoredTools::read(conn, principal, connection, reviewed_program.as_deref())?;
            let first = stored.rows.is_empty();
            let listed_before: bool = conn.query_row(
                "SELECT tool_listing='listed' OR EXISTS(SELECT 1 FROM catalog_actions a
                    WHERE a.principal=?1 AND a.connection_id=?2 AND a.tool_annotations_hash IS NOT NULL)
                 FROM connections WHERE principal=?1 AND connection_id=?2",
                (principal, connection),
                |row| row.get(0),
            )?;
            if observations.is_empty() && stored.rows.values().any(|row| !row.disabled) {
                return Ok(None);
            }
            let now = now_ms();
            let follows_service = follows_service_changes(conn, principal, connection);
            let mut names = ToolNames::default();
            let mut replaced = Vec::new();
            let mut dropped_labels = Vec::new();
            for observation in &observations {
                let name = observation.action.name.as_str();
                let observed = observe(conn, observation, &stored, first, follows_service, now)?;
                if observed.added {
                    names.added.insert(name);
                } else if observed.changed {
                    names.changed.insert(name);
                }
                if observed.replaced {
                    replaced.push(name);
                }
                if observed.label_dropped {
                    dropped_labels.push(restrictions::dropped_label_entry(
                        conn, principal, connection, name,
                    )?);
                }
            }
            let present = observations
                .iter()
                .map(|o| o.action.name.as_str())
                .collect::<std::collections::HashSet<_>>();
            for (name, row) in &stored.rows {
                if !row.disabled && !present.contains(name.as_str()) {
                    disable_catalog_action_on_conn(conn, principal, connection, name, now)?;
                    names.removed.insert(name);
                }
            }
            if let Some(reviewed) = &reviewed_program {
                finish_returns(conn, principal, connection, reviewed)?;
            }
            conn.execute(
                "UPDATE connections SET tool_listing='listed'
                 WHERE principal=?1 AND connection_id=?2 AND tool_listing<>'listed'",
                (principal, connection),
            )?;
            if local_changed {
                conn.execute(
                    "UPDATE connections SET status='degraded', health_state=?3,
                        generation=generation+1, updated_at_ms=?4
                     WHERE principal=?1 AND connection_id=?2
                       AND (status IS NOT 'degraded' OR health_state IS NOT ?3)",
                    (
                        principal,
                        connection,
                        r#"{"reason":"catalog_refresh_failed","start_error":"server_changed"}"#,
                        now,
                    ),
                )?;
            } else {
                crate::storage::connections_store::clear_connection_degraded_on_conn(
                    conn, principal, connection, now,
                )?;
            }
            let tools_differ =
                !(names.added.is_empty() && names.changed.is_empty() && names.removed.is_empty());
            let change = if listed_before {
                record_tool_list_change(conn, principal, connection, &names, now)?
            } else {
                None
            };
            if let Some(sign_in) = read.and_then(|read| read.sign_in) {
                let listed = present.iter().map(|name| (*name).to_owned()).collect();
                list_read_on_conn(conn, connection, address, sign_in, &listed)?;
            }
            let listing = complete_listing_on_conn(conn, principal, connection, now)?;
            // Withdraw standing permissions last: each one is journaled
            // outside the database, so nothing after it should be able to
            // fail and leave the journal ahead of the store.
            restrictions::record(self.restriction_journal().as_deref(), &dropped_labels)?;
            for name in replaced {
                crate::storage::requests_store::withdraw_requests_for_changed_tool(
                    conn, principal, connection, name,
                )?;
                self.withdraw_allows_for_changed_tool(conn, principal, connection, name)?;
            }
            crate::storage::open_questions::end_unfounded_questions_on_conn(conn)?;
            Ok(Some((change, listing, tools_differ)))
        })?;
        let Some((change, listing, tools_differ)) = accepted else {
            return Err(StoreError::Backend(
                "server tool observation refused: address or access changed, or observation was empty"
                    .into(),
            ));
        };
        self.remember_listing(principal, connection, listing);
        if tools_differ {
            // Whether an "Always allow" for several computers fits a tool can have changed. The
            // check of a call knows it already; the other computers and the pages hear it from
            // the next step, and one that fits again counts from then on.
            self.wake_fleet_recheck();
        }
        if let Some(change) = change {
            tracing::info!(
                target: "catalog",
                connection_id = %connection,
                added_count = change.added,
                changed_count = change.changed,
                removed_count = change.removed,
                "connection changed its tools"
            );
        }
        Ok(())
    }

    pub fn server_tools(
        &self,
        principal: &str,
        connection: &str,
    ) -> Result<Result<Vec<ServerToolRow>, ToolRefusal>, StoreError> {
        Ok(self
            .server_tools_listing(principal, connection)?
            .map(|listing| listing.tools))
    }

    /// Whether this connection can be used and its server's tools were never
    /// listed completely at the present address.
    pub fn waits_for_first_tool_list(
        &self,
        principal: &str,
        connection_id: &str,
    ) -> Result<bool, StoreError> {
        self.inner.with_read(|conn| {
            conn.query_row(
                "SELECT EXISTS(SELECT 1 FROM connections
                     WHERE principal=?1 AND connection_id=?2
                       AND status IN ('active','degraded') AND tool_listing<>'listed')",
                (principal, connection_id),
                |row| row.get(0),
            )
        })
    }

    pub fn server_tools_listing(
        &self,
        principal: &str,
        connection: &str,
    ) -> Result<Result<ServerToolsListing, ToolRefusal>, StoreError> {
        self.inner.with_read(|conn| {
            let url = match server_url(conn, principal, connection)? {
                Ok(url) => url,
                Err(refusal) => return Ok(Err(refusal)),
            };
            let listing = conn.query_row(
                "SELECT tool_listing FROM connections WHERE principal=?1 AND connection_id=?2",
                (principal, connection),
                |row| row.get(0),
            )?;
            let off = tool_off_predicate!();
            let mut query = conn.prepare(&format!(
                "SELECT name, title, tool_description, tool_label, tool_tags_json, status,
                    quarantine_reason, tool_label_source, schema_hash, tool_annotations_hash, {off}
                 FROM catalog_actions WHERE principal=?1 AND connection_id=?2
                    AND status<>'disabled' AND tool_annotations_hash IS NOT NULL ORDER BY name"
            ))?;
            let tools = query
                .query_map((principal, connection), |row| {
                    let name: String = row.get(0)?;
                    let held = row.get::<_, String>(5)? == "quarantined";
                    let off: bool = row.get(10)?;
                    Ok(ServerToolRow {
                        title: row
                            .get::<_, Option<String>>(1)?
                            .unwrap_or_else(|| name.replace(['_', '-'], " ")),
                        name,
                        description: row.get(2)?,
                        label: row.get(3)?,
                        tags: parse_json_column(&row.get::<_, String>(4)?)?,
                        status: if off {
                            "off"
                        } else if held {
                            "held"
                        } else {
                            "active"
                        },
                        held_reason: if held { row.get(6)? } else { None },
                        label_source: row.get(7)?,
                        revision: revision(
                            &row.get::<_, String>(8)?,
                            &row.get::<_, String>(9)?,
                            &url,
                        )?,
                        not_offered: None,
                    })
                })?
                .collect::<rusqlite::Result<_>>()?;
            Ok(Ok(ServerToolsListing { listing, tools }))
        })
    }

    /// What each server-listed tool of one connection says about its answers:
    /// the server's declared `outputSchema`, and the shape learned from its
    /// successful answers. A learned shape is returned only while the tool's
    /// pins are the ones it was learned under. Tools without either are left
    /// out.
    pub fn server_tool_answer_shapes(
        &self,
        principal: &str,
        connection: &str,
    ) -> Result<std::collections::BTreeMap<String, ServerToolAnswerShape>, StoreError> {
        self.inner.with_read(|conn| {
            let mut query = conn.prepare(&format!(
                "SELECT name, tool_output_schema_json,
                    CASE WHEN tool_answer_shape_pins IS {ANSWER_SHAPE_PINS} THEN tool_answer_shape_json END
                 FROM catalog_actions WHERE principal=?1 AND connection_id=?2
                    AND tool_annotations_hash IS NOT NULL
                    AND (tool_output_schema_json IS NOT NULL OR tool_answer_shape_json IS NOT NULL)"
            ))?;
            let shapes = query
                .query_map((principal, connection), |row| {
                    let output_schema = row
                        .get::<_, Option<String>>(1)?
                        .map(|text| parse_json_column(&text))
                        .transpose()?;
                    Ok((
                        row.get::<_, String>(0)?,
                        ServerToolAnswerShape {
                            output_schema,
                            learned: row.get(2)?,
                        },
                    ))
                })?
                .collect::<rusqlite::Result<_>>()?;
            Ok(shapes)
        })
    }

    /// Record a server-listed tool's learned answer shape. `merge` gets the
    /// stored shape (none when it was learned under other pins) and returns
    /// the shape to store, or `None` to leave the row untouched. Nothing is
    /// read or written for a tool that is held, switched off, gone or
    /// declares an `outputSchema`. Returns whether a shape was written.
    pub fn learn_server_tool_answer_shape(
        &self,
        principal: &str,
        connection: &str,
        name: &str,
        merge: impl FnOnce(Option<&str>) -> Option<String>,
    ) -> Result<bool, StoreError> {
        self.inner.with_overview_write(|conn| {
            let off = tool_off_predicate!();
            let current: Option<Option<String>> = conn
                .query_row(
                    &format!(
                        "SELECT CASE WHEN tool_answer_shape_pins IS {ANSWER_SHAPE_PINS}
                                THEN tool_answer_shape_json END
                         FROM catalog_actions WHERE principal=?1 AND connection_id=?2 AND name=?3
                            AND status='active' AND tool_annotations_hash IS NOT NULL
                            AND tool_output_schema_json IS NULL AND NOT {off}"
                    ),
                    (principal, connection, name),
                    |row| row.get(0),
                )
                .optional()?;
            let Some(current) = current else {
                return Ok(false);
            };
            let Some(shape) = merge(current.as_deref()) else {
                return Ok(false);
            };
            conn.execute(
                &format!(
                    "UPDATE catalog_actions SET tool_answer_shape_json=?4,
                        tool_answer_shape_pins={ANSWER_SHAPE_PINS}
                     WHERE principal=?1 AND connection_id=?2 AND name=?3"
                ),
                (principal, connection, name, shape),
            )?;
            Ok(true)
        })
    }

    /// The changing tools of a server's own list that may run without a card if the person's
    /// setting says so for changes. The server has to say that the tool deletes nothing, or the
    /// person has labelled it themselves, and the package doesn't want a question for it. In a
    /// plugin that can send email or move money, every change asks.
    pub fn tools_that_may_skip_asking(
        &self,
        principal: &str,
        connection_id: &str,
    ) -> Result<BTreeSet<String>, StoreError> {
        if changes_always_ask(connection_id) {
            return Ok(BTreeSet::new());
        }
        self.inner.with_read(|conn| {
            conn.prepare_cached(
                "SELECT name FROM catalog_actions
                 WHERE principal=?1 AND connection_id=?2 AND tool_label='write'
                   AND NOT tool_read_ask_first
                   AND (tool_label_source='you' OR (tool_label_source='server'
                     AND json_extract(tool_annotations_json,'$.destructiveHint')=0))",
            )?
            .query_map((principal, connection_id), |row| row.get(0))?
            .collect()
        })
    }

    pub fn approve_server_tools(
        &self,
        principal: &str,
        connection: &str,
        tools: &[ToolRevision],
    ) -> Result<Result<(), ToolRefusal>, StoreError> {
        self.approve_server_tools_as(principal, connection, tools, false)
    }

    /// Approve held tools at their revisions. For a local server whose
    /// settings entry is not the one the person reviewed, activating a held
    /// revision accepts the changed program: that needs
    /// `accept_local_change` (the caller is this computer's own desktop app)
    /// and records the entry's digest as reviewed. An approval that activates
    /// nothing leaves the reviewed digest as it is.
    ///
    /// While a local server's present program hasn't listed its tools, what the
    /// person sees of them comes from the program before. An approved tool then
    /// stays held until the program's own list has it in the approved form.
    pub fn approve_server_tools_as(
        &self,
        principal: &str,
        connection: &str,
        tools: &[ToolRevision],
        accept_local_change: bool,
    ) -> Result<Result<(), ToolRefusal>, StoreError> {
        self.inner.with_overview_write(|conn| {
            let url = match server_url(conn, principal, connection)? {
                Ok(url) => url,
                Err(refusal) => return Ok(Err(refusal)),
            };
            // Validate every revision before writing anything, in the same writer
            // transaction as the repin. Discovery can change while a card is open.
            let mut activate = Vec::new();
            for tool in tools {
                let Some(current) = current_tool(conn, principal, connection, &tool.name, &url)?
                else {
                    return Ok(Err(ToolRefusal::UnknownTool(tool.name.clone())));
                };
                if current.reason.as_deref() == Some(CREDENTIAL_TOOL)
                    || crate::manifest::credential_returning_tool(&tool.name)
                {
                    return Ok(Err(ToolRefusal::CredentialReturning(tool.name.clone())));
                }
                if current.reason.as_deref() == Some(crate::targets::SCHEMA_REVIEW_REASON) {
                    return Ok(Err(ToolRefusal::RevisionChanged(tool.name.clone())));
                }
                if current.revision != tool.revision {
                    return Ok(Err(if current.held {
                        ToolRefusal::RevisionChanged(tool.name.clone())
                    } else {
                        ToolRefusal::NotHeld(tool.name.clone())
                    }));
                }
                if current.held {
                    activate.push(&tool.name);
                }
            }
            let local: Option<(String, bool, bool)> = conn
                .query_row(
                    "SELECT json_extract(transport_config,'$.server_digest'),
                            json_extract(transport_config,'$.server_digest')
                                IS NOT json_extract(transport_config,'$.reviewed_digest'),
                            tool_listing='listed'
                     FROM connections WHERE principal=?1 AND connection_id=?2
                       AND json_valid(transport_config)
                       AND json_type(transport_config,'$.reviewed_digest')='text'",
                    (principal, connection),
                    |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
                )
                .optional()?;
            if activate.is_empty() {
                return Ok(Ok(()));
            }
            let accepts_change = matches!(local, Some((_, true, _)));
            if accepts_change && !accept_local_change {
                return Ok(Err(ToolRefusal::LocalChangeNeedsThisComputer));
            }
            if let Some((program, _, _)) = &local {
                // Choosing single tools leaves the others held, also after a
                // later change of the program and back. A tool that already
                // waits for this program's list was approved or accepted with
                // this very program and goes on waiting.
                conn.execute(
                    "UPDATE catalog_actions SET tool_return_digest=NULL, tool_return_needs_list=0
                     WHERE principal=?1 AND connection_id=?2 AND tool_return_digest IS NOT NULL
                       AND NOT (tool_return_digest=?3 AND tool_return_needs_list)",
                    (principal, connection, program),
                )?;
            }
            let unlisted_program = match &local {
                Some((program, _, false)) => Some(program.as_str()),
                _ => None,
            };
            for name in activate {
                match unlisted_program {
                    Some(program) => {
                        activate_after_list(conn, principal, connection, name, program)?
                    }
                    None => activate_held_tool(conn, principal, connection, name)?,
                }
            }
            if unlisted_program.is_some() {
                conn.execute(
                    "UPDATE connections SET tool_listing='pending'
                     WHERE principal=?1 AND connection_id=?2",
                    (principal, connection),
                )?;
            }
            // Each revision covers a local server's current settings digest,
            // so activating a held revision is the person's review of that
            // program.
            if accepts_change {
                crate::storage::catalog_plugins::accept_recorded_entry(
                    conn,
                    (principal, connection),
                )?;
                self.withdraw_permissions_for_accepted_program(conn, principal, connection)?;
            }
            Ok(Ok(()))
        })
    }

    /// Withdraw what let a Fonso use one of this server's tools without asking,
    /// and its open requests, because the person accepted another program than
    /// the one they allowed it for. As after any change of a tool, what holds
    /// for all tools (`*`) stays, and so does everything that restricts one.
    /// Call it last in the transaction: each withdrawal is journaled outside
    /// the database.
    pub(in crate::storage) fn withdraw_permissions_for_accepted_program(
        &self,
        conn: &rusqlite::Transaction<'_>,
        principal: &str,
        connection: &str,
    ) -> rusqlite::Result<()> {
        for name in Self::tools_of_accepted_program(conn, principal, connection)? {
            crate::storage::requests_store::withdraw_requests_for_changed_tool(
                conn, principal, connection, &name,
            )?;
            self.withdraw_allows_for_changed_tool(conn, principal, connection, &name)?;
        }
        Ok(())
    }

    pub(in crate::storage) fn tools_of_accepted_program(
        conn: &rusqlite::Connection,
        principal: &str,
        connection: &str,
    ) -> rusqlite::Result<BTreeSet<String>> {
        conn.prepare(
            "SELECT name FROM catalog_actions WHERE principal=?1 AND connection_id=?2
                   AND tool_annotations_hash IS NOT NULL ORDER BY name",
        )?
        .query_map((principal, connection), |row| row.get(0))?
        .collect()
    }

    /// Store the person's choices for one tool. A choice that lets Fonsos do more
    /// with it (switching it on, or a label that is less strict) needs the
    /// `revision` that the person verified, so pass one only after they did.
    pub fn set_server_tool(
        &self,
        principal: &str,
        connection: &str,
        choice: ToolChoice<'_>,
        actor: &str,
    ) -> Result<Result<(), ToolRefusal>, StoreError> {
        self.inner.with_overview_write(|conn| {
            let url = match server_url(conn, principal, connection)? {
                Ok(url) => url,
                Err(refusal) => return Ok(Err(refusal)),
            };
            let Some(current) = current_tool(conn, principal, connection, choice.name, &url)?
            else {
                return Ok(Err(ToolRefusal::UnknownTool(choice.name.into())));
            };
            // A destructive tool asks each time and can't be allowed. Calling it
            // less than that lets a standing "allow" cover it.
            let lowers =
                choice.label == Some(ToolChoiceLabel::Write) && current.label == "destructive";
            if (choice.label == Some(ToolChoiceLabel::Read) || choice.off == Some(false) || lowers)
                && choice.revision != Some(current.revision.as_str())
            {
                return Ok(Err(ToolRefusal::RevisionChanged(choice.name.into())));
            }
            let tool = (principal, connection, choice.name);
            let label = choice.label.map(ToolChoiceLabel::as_str);
            // Read before the write below replaces the service's own label.
            let entries = restrictions::tool_choice_entries(conn, tool, choice.off, label, actor)?;
            write_tool_choice(conn, tool, choice.off, label, actor, now_ms())?;
            restrictions::record(self.restriction_journal().as_deref(), &entries)?;
            Ok(Ok(()))
        })
    }
}

/// Store the person's choices for one tool and make them govern its next call.
/// A field that is `None` keeps its stored choice.
pub(in crate::storage) fn write_tool_choice(
    conn: &rusqlite::Connection,
    (principal, connection, name): (&str, &str, &str),
    off: Option<bool>,
    label: Option<&str>,
    actor: &str,
    now: i64,
) -> rusqlite::Result<()> {
    conn.execute(
        "INSERT INTO connection_tool_choices(principal,connection_id,action,off,label_override,set_at_ms,set_by)
         VALUES (?1,?2,?3,COALESCE(?4,0),?5,?6,?7)
         ON CONFLICT(principal,connection_id,action) DO UPDATE SET
            off=COALESCE(?4,off), label_override=COALESCE(?5,label_override),
            set_at_ms=excluded.set_at_ms, set_by=excluded.set_by",
        rusqlite::params![principal, connection, name, off, label, now, actor],
    )?;
    if let Some(label) = label {
        let risk = risk_for_choice(label);
        conn.execute(
            "UPDATE catalog_actions SET tool_label=?4, tool_label_source='you', risk=?5,
               ask_first=(?5<>'read' OR tool_read_ask_first), generation=generation+1
             WHERE principal=?1 AND connection_id=?2 AND name=?3",
            (principal, connection, name, label, risk),
        )?;
    } else {
        conn.execute(
            "UPDATE catalog_actions SET generation=generation+1
             WHERE principal=?1 AND connection_id=?2 AND name=?3",
            (principal, connection, name),
        )?;
    }
    invalidate(conn, principal, connection, name)?;
    let reason = if off == Some(true) {
        Some("disabled")
    } else if label.is_some_and(|label| risk_for_choice(label) != "read") {
        Some("risk_drift")
    } else {
        None
    };
    suspend_subscriptions_for_action(conn, principal, connection, name, reason, now)?;
    crate::storage::open_questions::end_unfounded_questions_on_conn(conn)
}

struct CurrentTool {
    revision: String,
    /// The label in force: the person's own, or else the service's.
    label: String,
    held: bool,
    reason: Option<String>,
}

fn current_tool(
    conn: &rusqlite::Connection,
    principal: &str,
    connection: &str,
    name: &str,
    url: &str,
) -> rusqlite::Result<Option<CurrentTool>> {
    conn.query_row(
        "SELECT schema_hash, tool_annotations_hash, status, quarantine_reason,
                COALESCE(tool_label,'') FROM catalog_actions
         WHERE principal=?1 AND connection_id=?2 AND name=?3
           AND status<>'disabled' AND tool_annotations_hash IS NOT NULL",
        (principal, connection, name),
        |row| {
            Ok(CurrentTool {
                revision: revision(&row.get::<_, String>(0)?, &row.get::<_, String>(1)?, url)?,
                held: row.get::<_, String>(2)? == "quarantined",
                reason: row.get(3)?,
                label: row.get(4)?,
            })
        },
    )
    .optional()
}
