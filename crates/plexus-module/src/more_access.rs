//! A plugin's call needs more access than the sign-in has.
//!
//! Either the service refuses it and names the permissions, or the service
//! leaves the tool out of its list. In the second case our own list says what
//! the person has to choose, and the call never leaves this program.
//!
//! The call returns at once and tells the Fonso what is missing. The
//! person gets one card per connection, whose button opens the service's
//! sign-in. A task of its own files, changes and closes that card and tells the
//! Fonsos how it ended, all from the store's rows, so nothing is lost when this
//! program or one of the others restarts. The vault says when the person has
//! signed in and what the service granted then; for a tool the service's own
//! list says it, which is read again after each such sign-in.
//!
//! A plugin can declare the permissions it needs. When its sign-in has none of
//! them, no call to its tools can work, and none leaves this program or asks the
//! person to approve it.
//!
//! When the person doesn't want to be asked any more, the tools that lack access
//! leave the lists of the Fonsos (`refused_tools.rs`). A call that names one
//! anyway, for example from an older list, is still answered here.
//!
//! Nothing of this is sent to a program that doesn't declare that it can take
//! it: without such an Approvals nobody is asked, and notices wait for an
//! Agent Coordination that knows them.

use super::*;
use crate::card_retries::Retries;
use crate::catalog_consumer::activation;
use crate::plugin_unlisted_tools::{unlisted_tools, UnlistedTool};
use plexus_core::clock::wait_is_over;
use plexus_core::consent_card::sign_in::{
    card_accepts, hosted_card_accepts, listed_scopes, listed_words, SignInCardState,
};
use plexus_core::consent_card::{ConsentCards, ElicitationCallError};
use plexus_core::scope_challenge::ScopeChallenge;
use plexus_core::storage::access_requests::{
    lacking, AccessAnswer, AccessAsk, AccessNotice, AccessRequest, CardSignIn, PluginSignIn,
    WantedTool,
};
use plexus_core::storage::catalog_plugins::OWNER;
use plexus_core::storage::granted_scopes::{split_scopes, Scopes};
use plexus_core::storage::refused_tools::RefusedSignIn;
use plexus_core::storage::service_tool_lists::PersonSignIn;
use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;
use std::time::Duration;

const NEEDS_MORE_ACCESS: &str = "needs_more_access";
/// How often an open card is read although no event said that it was
/// answered: the bus can be away, or have lost one.
const CARD_CHECK: Duration = Duration::from_secs(60);
/// The most permissions one notice names.
const NOTICE_PERMISSIONS: usize = 20;

/// The vault's row for one sign-in, as far as it matters here.
struct SignInRow {
    /// The provider of an OAuth sign-in; empty for a key.
    provider: String,
    retired: bool,
    resource: String,
    /// What the service granted; `None` when the vault doesn't know.
    scopes: Option<Scopes>,
    /// When a person's sign-in was saved. A token renewal doesn't change it.
    signed_in_at_ms: Option<i64>,
}

impl SignInRow {
    /// This sign-in, as the store keeps it beside a tool that it was too narrow
    /// for.
    fn refused(&self, credential_id: &str) -> RefusedSignIn {
        RefusedSignIn {
            credential_id: credential_id.to_owned(),
            signed_in_at_ms: self.signed_in_at_ms,
            granted: self.scopes.clone(),
        }
    }
}

/// The permissions of one row of the vault's listing; `None` when it has none
/// because the vault doesn't know them, or is too old to say.
fn row_scopes(row: &Value) -> Option<Scopes> {
    let scopes = row["scopes"].as_array()?.iter();
    Some(
        scopes
            .filter_map(Value::as_str)
            .map(str::to_owned)
            .collect(),
    )
}

/// What a complete listing says about every sign-in that it knows a grant for.
pub(crate) fn granted_scopes(listing: &Value) -> BTreeMap<String, Scopes> {
    let rows = listing.pointer("/result/credentials");
    rows.and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|row| Some((row["id"].as_str()?.to_owned(), row_scopes(row)?)))
        .collect()
}

fn sign_in_row(listing: &Value, credential_id: &str) -> Option<SignInRow> {
    let row = listing
        .pointer("/result/credentials")?
        .as_array()?
        .iter()
        .find(|row| row["id"] == credential_id)?;
    Some(SignInRow {
        provider: row["provider"]
            .as_str()
            .filter(|_| row["type"] == "oauth")
            .unwrap_or_default()
            .to_owned(),
        retired: row["state"] == "retired",
        resource: row["resource"].as_str().unwrap_or_default().to_owned(),
        scopes: row_scopes(row),
        signed_in_at_ms: row["signed_in_at_ms"].as_i64(),
    })
}

fn read_sign_in(state: &ModuleState, credential_id: &str) -> Option<SignInRow> {
    let listing = state
        .runtime
        .vault_peer
        .as_ref()?
        .call("credential.list_scoped", json!({}))
        .ok()?;
    sign_in_row(&listing, credential_id)
}

/// The answer to a call the service refused with `challenge`, and the start of
/// the card for it. `agent` is the Fonso that can be told later; a flow has
/// nobody to ask, so it names none. `refusal` is the ordinary reply for the same
/// outcome: its `transmission` is kept, and all of it when the challenge names
/// only what the sign-in already has.
pub(crate) fn refused(
    state: &ModuleState,
    tool: &tool_provider::PluginTool,
    agent: Option<&str>,
    challenge: &ScopeChallenge,
    mut refusal: Value,
) -> Value {
    let connection_id = tool.connection.as_str();
    let sign_in = match state.store().plugin_sign_in(connection_id) {
        Ok(Some(sign_in)) => sign_in,
        Ok(None) => return refusal,
        Err(error) => {
            log_store_failure(&error);
            return refusal;
        }
    };
    let row = sign_in
        .credential_id
        .as_deref()
        .and_then(|id| read_sign_in(state, id));
    // Some services, such as Google, name every permission that would do. The
    // person chose this plugin's own, so those are the ones to add.
    let (declared, _) = split_scopes(&sign_in.declared, challenge.names());
    let needed = if declared.is_empty() {
        challenge.names()
    } else {
        &declared
    };
    let missing = match row.as_ref().and_then(|row| row.scopes.as_ref()) {
        Some(granted) => split_scopes(needed, granted).1,
        None => needed.clone(),
    };
    let service = &sign_in.service;
    if missing.is_empty() {
        // Asking for more access can't help here.
        refusal["result"]["message"] = json!(format!(
            "{service} refused this although the sign-in has the permissions that it names. \
             The cause is something else there, for example the person's role."
        ));
        return refusal;
    }
    // A key can't be widened, so nobody is ever asked for more access there.
    let widened = sign_in.credential_id.as_deref();
    if let (Some(id), Some(row)) = (widened.filter(|id| CardSignIn::of(id).is_some()), &row) {
        let refused = row.refused(id);
        if let Err(error) = state
            .store()
            .note_refused_tool(connection_id, &tool.action, &refused)
        {
            log_store_failure(&error);
        }
    }
    let need = Need {
        missing: &missing,
        challenged: needed,
        wanted: None,
    };
    let answer = listed_title(state, tool)
        .and_then(|title| ask(state, tool, agent, &sign_in, row, &need, &title))
        .unwrap_or_else(|error| {
            log_store_failure(&error);
            AccessAnswer::Unavailable
        });
    let transmission = refusal["result"]["transmission"].take();
    needs_more_access(state, tool, &sign_in, &missing, answer, transmission)
}

/// A call to `tool` worked. If the service refused it before with the same
/// sign-in, the tool does more than what it was refused for, so it stays in the
/// lists.
pub(crate) fn worked(state: &ModuleState, tool: &tool_provider::PluginTool) {
    let noted = state
        .store()
        .note_working_tool(&tool.connection, &tool.action);
    if let Err(error) = noted {
        log_store_failure(&error);
    }
}

/// A plugin's sign-in that has none of the permissions that the plugin
/// declares, so that no call of its tools can work.
pub(crate) struct NoPermission {
    sign_in: PluginSignIn,
    row: Option<SignInRow>,
}

/// Whether `tool` belongs to such a plugin. With only some of the permissions
/// its calls go on: the person may have left others out on purpose, and nothing
/// says which tool needs which.
pub(crate) fn no_permission(
    state: &ModuleState,
    tool: &tool_provider::PluginTool,
) -> Option<NoPermission> {
    // A tool that the service hides brings a card of its own.
    if tool.hidden().is_some() {
        return None;
    }
    no_permission_at(state, &tool.connection)
}

/// [`no_permission`] for the connection of a tool that the service lists. It can
/// ask the vault, so it can take as long as the vault does.
pub(crate) fn no_permission_at(state: &ModuleState, connection_id: &str) -> Option<NoPermission> {
    let sign_in = match state.store().plugin_sign_in(connection_id) {
        Ok(sign_in) => sign_in.filter(|sign_in| !sign_in.declared.is_empty())?,
        Err(error) => {
            log_store_failure(&error);
            return None;
        }
    };
    let credential_id = sign_in.credential_id.as_deref()?;
    let has_some = |granted: &Scopes| !split_scopes(&sign_in.declared, granted).0.is_empty();
    let noted = state.store().granted_scopes(credential_id);
    if noted.as_ref().is_some_and(has_some) {
        return None;
    }
    // The person can have added the permission a moment ago, before the vault's
    // notice was read here, so a refusal needs the vault's present answer.
    let row = read_sign_in(state, credential_id);
    let granted = match &row {
        Some(row) => row.scopes.as_ref(),
        None => noted.as_ref(),
    }?;
    if has_some(granted) {
        return None;
    }
    Some(NoPermission { sign_in, row })
}

impl NoPermission {
    /// The answer to a call, and the start of the card for it. Everything that
    /// the plugin declares is missing, and the person can allow it at once.
    pub(crate) fn refuse(
        self,
        state: &ModuleState,
        tool: &tool_provider::PluginTool,
        agent: Option<&str>,
    ) -> Value {
        let Self { sign_in, row } = self;
        let need = Need {
            missing: &sign_in.declared,
            challenged: &sign_in.declared,
            wanted: None,
        };
        let answer = listed_title(state, tool)
            .and_then(|title| ask(state, tool, agent, &sign_in, row, &need, &title))
            .unwrap_or_else(|error| {
                log_store_failure(&error);
                AccessAnswer::Unavailable
            });
        needs_more_access(
            state,
            tool,
            &sign_in,
            &sign_in.declared,
            answer,
            json!("not_sent"),
        )
    }
}

/// The answer to a call to a tool that the service leaves out of its list, and
/// the start of the card for it. `None` when the service lists the tool by now.
pub(crate) fn not_listed(
    state: &ModuleState,
    tool: &tool_provider::PluginTool,
    unlisted: &UnlistedTool,
    agent: Option<&str>,
) -> Option<Value> {
    let sign_in = match state.store().plugin_sign_in(&tool.connection) {
        Ok(Some(sign_in)) => sign_in,
        Ok(None) => return Some(denial_response(&plexus_core::Denial::PluginToolUnavailable)),
        Err(error) => {
            log_store_failure(&error);
            return Some(denial_response(&plexus_core::Denial::StoreFailure));
        }
    };
    let row = sign_in
        .credential_id
        .as_deref()
        .and_then(|id| read_sign_in(state, id));
    let wanted = WantedTool {
        words: unlisted.missing_words(),
        scopes: unlisted.scopes.iter().cloned().collect(),
    };
    let need = Need {
        missing: &BTreeSet::new(),
        challenged: &wanted.scopes,
        wanted: Some((&unlisted.name, &wanted)),
    };
    // Only our own words reach the card: the service may have listed this tool
    // before, and its title is still stored.
    let title = plexus_core::governance::name_in_words(&unlisted.name);
    let answer = ask(state, tool, agent, &sign_in, row, &need, &title).unwrap_or_else(|error| {
        log_store_failure(&error);
        AccessAnswer::Unavailable
    });
    if answer == AccessAnswer::Listed {
        return None;
    }
    let names = lacking(&BTreeSet::new(), [&wanted]);
    let transmission = json!("not_sent");
    Some(needs_more_access(
        state,
        tool,
        &sign_in,
        &names,
        answer,
        transmission,
    ))
}

/// The reply that names what is missing and says whether the person was asked.
fn needs_more_access(
    state: &ModuleState,
    tool: &tool_provider::PluginTool,
    sign_in: &PluginSignIn,
    missing: &BTreeSet<String>,
    answer: AccessAnswer,
    transmission: Value,
) -> Value {
    let service = &sign_in.service;
    let hosted = sign_in
        .credential_id
        .as_deref()
        .and_then(CardSignIn::of)
        .and_then(|kind| Some((kind.provider(), kind.host()?)));
    let card = match answer {
        AccessAnswer::Asked => "filed",
        AccessAnswer::Declined => "declined",
        AccessAnswer::Off => "off",
        AccessAnswer::Unavailable | AccessAnswer::Listed => "unavailable",
    };
    let rest = match answer {
        AccessAnswer::Asked if tells_fonsos(state) => {
            "The person was asked. You'll be told when it's there; don't repeat the call before that.".to_owned()
        }
        AccessAnswer::Asked => {
            "The person was asked. Don't repeat the call before the access is there.".to_owned()
        }
        AccessAnswer::Declined => {
            "The person was asked less than a day ago and said not now. Don't repeat the call; go on without it.".to_owned()
        }
        AccessAnswer::Off => {
            "The person doesn't want to be asked for more access there. Don't repeat the call; go on without it.".to_owned()
        }
        AccessAnswer::Unavailable | AccessAnswer::Listed => {
            let place = hosted.map_or(service.as_str(), |(_, host)| host);
            format!("Nobody was asked. The person can add it at {place}; don't repeat the call before that.")
        }
    };
    let message = if card == "unavailable" && !sign_in.declared.is_empty() {
        // The catalog page adds what a plugin declares. A plugin's connector is
        // named by the plugin's title, so both places here have the same name.
        format!(
            "{service}'s sign-in doesn't have the permission for this yet. \
             The person can add it in Alfonso: Catalog, {service}, \"Add permission\"."
        )
    } else if let Some((provider, host)) = hosted {
        let words = listed_words(provider, missing);
        format!("{service} needs permission at {host} for this: {words}. {rest}")
    } else {
        let names = listed_scopes(missing);
        format!("{service} needs more access for this: {names}. {rest}")
    };
    json!({"error": {
        "code": NEEDS_MORE_ACCESS,
        "message": message,
        "transmission": transmission,
        "retryable": false,
        "detail": {"connection_id": tool.connection, "scopes": missing, "card": card},
    }})
}

fn cards(state: &ModuleState) -> Option<&ConsentCards> {
    state.runtime.engine.consent_card_client()
}

fn tells_fonsos(state: &ModuleState) -> bool {
    cards(state).is_some_and(ConsentCards::takes_access_notices)
}

/// What one call needs, in the terms of [`AccessAsk`].
struct Need<'a> {
    missing: &'a BTreeSet<String>,
    challenged: &'a BTreeSet<String>,
    wanted: Option<(&'a str, &'a WantedTool)>,
}

/// A listed tool's title, as the card quotes it.
fn listed_title(
    state: &ModuleState,
    tool: &tool_provider::PluginTool,
) -> Result<String, cortexkit_store::StoreError> {
    let action = state
        .store()
        .catalog_action(OWNER, &tool.connection, &tool.action)?;
    Ok(action.map_or_else(
        || tool.action.clone(),
        |mut action| {
            // A reviewed tool without a title of its own is listed under its
            // bare name; the card reads better with ordinary words.
            action.title = action.title.filter(|title| *title != tool.action);
            plexus_core::governance::action_label(&action, &tool.action).into_owned()
        },
    ))
}

fn ask(
    state: &ModuleState,
    tool: &tool_provider::PluginTool,
    agent: Option<&str>,
    sign_in: &PluginSignIn,
    row: Option<SignInRow>,
    need: &Need<'_>,
    title: &str,
) -> Result<AccessAnswer, cortexkit_store::StoreError> {
    // Without the vault's row nobody could tell later whether the person signed
    // in again, so no card starts from such a call; the next one can.
    let (Some(agent), Some(row), Some(credential_id)) = (agent, row, &sign_in.credential_id) else {
        return Ok(AccessAnswer::Unavailable);
    };
    let Some(kind) = CardSignIn::of(credential_id) else {
        return Ok(AccessAnswer::Unavailable);
    };
    let accepted = match kind {
        CardSignIn::Mcp => card_accepts(credential_id, &row.resource),
        // Without the grants of this sign-in in the vault's listing nobody
        // could tell when the card is done.
        CardSignIn::Google | CardSignIn::Slack => {
            row.scopes.is_some() && hosted_card_accepts(credential_id, need.missing)
        }
    };
    if row.provider != kind.provider() || row.retired || !accepted {
        return Ok(AccessAnswer::Unavailable);
    }
    // The vault itself adds what a sign-in at Google or Slack already has.
    let challenged = match kind {
        CardSignIn::Mcp => need.challenged,
        CardSignIn::Google | CardSignIn::Slack => need.missing,
    };
    let store = state.store();
    let Some(grant_instance) = store.catalog_plugin_grant_instance(agent, &sign_in.package)? else {
        return Ok(AccessAnswer::Unavailable);
    };
    store.ask_for_access(
        &AccessAsk {
            connection_id: &tool.connection,
            credential_id,
            resource: &row.resource,
            signed_in_at_ms: row.signed_in_at_ms,
            missing: need.missing,
            challenged,
            wanted: need.wanted,
            agent_id: agent,
            grant_instance: &grant_instance,
            tool: title,
        },
        cards(state).is_some_and(|cards| cards.supports_sign_in(credential_id)),
        plexus_core::storage::now_ms(),
    )
}

fn log_store_failure(error: &cortexkit_store::StoreError) {
    tracing::warn!(
        target: "storage",
        %error,
        "a request for more access could not be read or saved"
    );
}

/// The vault listed its sign-ins completely: look whether the person signed in
/// for an open request, or whether its sign-in is gone. A renewed token is no
/// new sign-in. A vault that doesn't say when a person signed in leaves the
/// request open, except at Google and Slack, where a new grant says it. What an
/// earlier sign-in was refused is forgotten.
///
/// `ask_again` asks the vault for one more complete listing. That happens when
/// this one has an earlier time than what is known here: either it is older, or
/// the person signed in again after the clock was set back. Only a listing that
/// was asked for now can say which.
pub(crate) fn sign_ins_listed(
    state: &ModuleState,
    listing: &Value,
    ask_again: impl FnOnce() -> Option<Value>,
) {
    let store = state.store();
    let mut known = match store.known_sign_ins() {
        Ok(known) => known,
        Err(error) => return log_store_failure(&error),
    };
    let time_of = |id: &str| sign_in_row(listing, id)?.signed_in_at_ms;
    let mut again = None;
    if known.any_later_than(time_of) {
        again = ask_again();
        if again.is_none() {
            // An earlier time says nothing for now. The next pass asks again.
            known = Default::default();
            state.runtime.catalog_plugin_wakes.vault.notify_one();
        }
    }
    let listing = again.as_ref().unwrap_or(listing);
    let forgotten = store.forget_refusals_of_earlier_sign_ins(&known, |id| {
        let row = sign_in_row(listing, id).filter(|row| !row.retired)?;
        Some(row.refused(id))
    });
    if let Err(error) = forgotten {
        log_store_failure(&error);
    }
    let now = plexus_core::storage::now_ms();
    let looked = store.access_requests().and_then(|requests| {
        for request in requests {
            let elsewhere = request
                .bound_credential_id
                .as_ref()
                .is_some_and(|bound| *bound != request.credential_id);
            match sign_in_row(listing, &request.credential_id) {
                Some(row) if !row.retired && !elsewhere => {
                    let id = &request.request_id;
                    let hosted = CardSignIn::of(&request.credential_id)
                        .is_some_and(|kind| kind.host().is_some());
                    match (row.signed_in_at_ms, &row.scopes) {
                        (Some(at), scopes) => {
                            store.access_signed_in(id, at, scopes.as_ref(), &known, now)?;
                        }
                        (None, Some(scopes)) if hosted => store.access_granted(id, scopes, now)?,
                        (None, _) => {}
                    }
                }
                _ => store.access_sign_in_gone(&request.request_id, now)?,
            }
        }
        Ok(())
    });
    if let Err(error) = looked.and_then(|()| read_lists_after_sign_ins(state, listing)) {
        log_store_failure(&error);
    }
}

/// Read a plugin's tool list again when the person signed in anew: only the
/// list says which tools the service shows now. The first sign-in seen at a
/// connection needs it only where our list names tools that may be hidden.
///
/// One call reads one server's list and asks for another pass if more are due,
/// because the calling loop also installs and removes plugins.
fn read_lists_after_sign_ins(
    state: &ModuleState,
    listing: &Value,
) -> Result<(), cortexkit_store::StoreError> {
    let mut read_one = false;
    for plugin in state.store().listed_plugins()? {
        let Some(row) = sign_in_row(listing, &plugin.credential_id)
            .filter(|row| row.provider == CardSignIn::Mcp.provider() && !row.retired)
        else {
            continue;
        };
        let sign_in = PersonSignIn {
            credential_id: plugin.credential_id,
            signed_in_at_ms: row.signed_in_at_ms,
        };
        if plugin.known.as_ref() == Some(&sign_in) {
            continue;
        }
        let read = plugin.known.is_some() || !unlisted_tools(&plugin.address).is_empty();
        if read && std::mem::replace(&mut read_one, true) {
            state.runtime.catalog_plugin_wakes.vault.notify_one();
            return Ok(());
        }
        // The sign-in is kept only after the list was tried, so that a restart
        // in between tries it again. After a failure the next ordinary reading
        // of the list says what the card waits for. The health probe tries it
        // within a minute, and less often while the server keeps failing.
        if !read || !activation::discover_after_sign_in(state, &plugin.connection_id, &sign_in) {
            state
                .runtime
                .probe_waits
                .forget(OWNER, &plugin.connection_id);
            state
                .store()
                .sign_in_without_list(&plugin.connection_id, &sign_in)?;
        }
    }
    Ok(())
}

/// The task's memory between passes: when to try again what failed, and when
/// it last read the open cards. Everything else is in the store.
#[derive(Default)]
pub(crate) struct Follow {
    retries: Retries,
    read_at: Option<i64>,
}

impl Follow {
    fn failed(&mut self, key: &str, step: &str, error: &ElicitationCallError, now: i64) {
        if self.retries.wait(key, now) {
            tracing::warn!(
                target: "consent",
                operation = step,
                connection_id = key,
                refusal_code = %error.code(),
                "access card call failed; retrying with backoff"
            );
        }
    }

    /// Bring Approvals and the Fonsos up to what the store says. `read` also
    /// asks for the answers of open cards. Returns when to look again without
    /// being woken; `None` when nothing is open.
    pub(crate) async fn pass<F>(
        &mut self,
        state: &ModuleState,
        read: bool,
        now: i64,
        publish: impl Fn(AccessNotice, Vec<u8>) -> F,
    ) -> Option<Duration>
    where
        F: Future<Output = Result<(), &'static str>>,
    {
        // Other changes can wake the task again and again before the time to
        // read has come.
        let read = read
            || self
                .read_at
                .is_none_or(|at| wait_is_over(at, CARD_CHECK.as_millis() as i64, now));
        if read {
            self.read_at = Some(now);
        }
        let looked = blocking_section(|| self.follow_cards(state, read, now));
        let open = match looked {
            Ok(open) => open,
            Err(error) => {
                log_store_failure(&error);
                true
            }
        };
        let waiting = match self.send_notices(state, now, publish).await {
            Ok(waiting) => waiting,
            Err(error) => {
                log_store_failure(&error);
                true
            }
        };
        if !open && !waiting {
            self.retries.clear();
            return None;
        }
        let next_retry = self.retries.next(now);
        Some(next_retry.unwrap_or(CARD_CHECK).min(CARD_CHECK))
    }

    /// Whether a card is still to be filed, followed or closed.
    fn follow_cards(
        &mut self,
        state: &ModuleState,
        read: bool,
        now: i64,
    ) -> Result<bool, cortexkit_store::StoreError> {
        let store = state.store();
        let Some(cards) = cards(state) else {
            return Ok(false);
        };
        let mut open = self.find_unanswered(store, cards, now)?;
        let closings = store.access_card_closings()?;
        let requests = store.access_requests()?;
        for closing in closings {
            if !self.retries.due(&closing.card_id, now) {
                open = true;
                continue;
            }
            match cards.close_sign_in(&closing.card_id, closing.reason.as_deref()) {
                Ok(SignInCardState::Open) => {
                    open = true;
                    self.retries.wait(&closing.card_id, now);
                }
                Ok(settled) => {
                    self.retries.remove(&closing.card_id);
                    store.access_card_closed(&closing, settled == SignInCardState::DontAsk, now)?;
                }
                Err(error) => {
                    open = true;
                    self.failed(&closing.card_id, "close", &error, now);
                }
            }
        }
        for request in requests {
            open = true;
            self.follow_card(state, cards, &request, read, now)?;
        }
        Ok(open)
    }

    /// A request ended while its card was on the way: find out whether there is
    /// one to close. Whether some are still to be looked for.
    fn find_unanswered(
        &mut self,
        store: &PlexusStore,
        cards: &ConsentCards,
        now: i64,
    ) -> Result<bool, cortexkit_store::StoreError> {
        let mut open = false;
        for filing in store.unanswered_filings()? {
            let key = filing.request_id.as_str();
            if !self.retries.due(key, now) {
                open = true;
                continue;
            }
            match cards.find_sign_in_card(key, &filing.connection_id, filing.request_created_at_ms)
            {
                Ok(card_id) => {
                    self.retries.remove(key);
                    store.unanswered_filing_looked_up(&filing, card_id.as_deref(), now)?;
                }
                Err(error) => {
                    open = true;
                    self.failed(key, "find", &error, now);
                }
            }
        }
        Ok(open)
    }

    fn follow_card(
        &mut self,
        state: &ModuleState,
        cards: &ConsentCards,
        request: &AccessRequest,
        read: bool,
        now: i64,
    ) -> Result<(), cortexkit_store::StoreError> {
        let key = request.connection_id.as_str();
        let store = state.store();
        let changed = request.revision != request.sent_revision;
        if !self.retries.due(key, now) || !(changed || read) {
            return Ok(());
        }
        // Read before a change: filing on an answered card would open a new one
        // right after the person said no.
        if let Some(card_id) = request.card_id.as_deref() {
            match cards.sign_in_card(request, card_id) {
                Ok(SignInCardState::Open) => {
                    self.retries.remove(key);
                }
                Ok(SignInCardState::Ended) => {
                    // Approvals lost the card, or somebody closed it for it.
                    // File it again, but later each time that this happens.
                    self.retries.wait(key, now);
                    tracing::warn!(
                        target: "consent",
                        connection_id = key,
                        %card_id,
                        "access card ended without an answer; filing it again"
                    );
                    return store.access_card_lost(&request.request_id, card_id);
                }
                Ok(answer) => {
                    self.retries.remove(key);
                    let dont_ask = answer == SignInCardState::DontAsk;
                    return store.access_declined(&request.request_id, dont_ask, now);
                }
                Err(error) => {
                    self.failed(key, "read", &error, now);
                    return Ok(());
                }
            }
        }
        if !changed {
            return Ok(());
        }
        if !cards.supports_sign_in(&request.credential_id) {
            // A restarting Approvals declares nothing for a moment.
            self.retries.wait(key, now);
            return Ok(());
        }
        if request.unanswered_filing && request.card_id.is_none() {
            // The card of the earlier filing can be there, and even answered.
            match cards.find_sign_in_card(&request.request_id, key, Some(request.created_at_ms)) {
                Ok(Some(card_id)) => {
                    store.access_card_found(request, &card_id, now)?;
                    let requests = store.access_requests()?;
                    let found = requests
                        .iter()
                        .find(|found| found.request_id == request.request_id);
                    return match found {
                        Some(found) => self.follow_card(state, cards, found, true, now),
                        None => Ok(()),
                    };
                }
                Ok(None) => {}
                Err(error) => {
                    self.failed(key, "find", &error, now);
                    return Ok(());
                }
            }
        }
        if !store.access_card_filing(request)? {
            return Ok(());
        }
        match cards.file_sign_in(store, request) {
            Ok(card_id) => store.access_card_sent(request, &card_id, now),
            Err(error) => {
                self.failed(key, "file", &error, now);
                Ok(())
            }
        }
    }

    /// Whether notices are still to be sent. Each is kept until the bus took it.
    async fn send_notices<F>(
        &mut self,
        state: &ModuleState,
        now: i64,
        publish: impl Fn(AccessNotice, Vec<u8>) -> F,
    ) -> Result<bool, cortexkit_store::StoreError>
    where
        F: Future<Output = Result<(), &'static str>>,
    {
        const KEY: &str = "notices";
        let store = state.store();
        let notices = blocking_section(|| store.access_notices(now))?;
        if notices.is_empty() {
            self.retries.remove(KEY);
            return Ok(false);
        }
        if !self.retries.due(KEY, now) {
            return Ok(true);
        }
        if !blocking_section(|| tells_fonsos(state)) {
            self.retries.wait(KEY, now);
            return Ok(true);
        }
        let (live, installs) = blocking_section(|| {
            Ok::<_, cortexkit_store::StoreError>((
                store.granted_catalog_plugin_pair_instances()?,
                store.catalog_plugin_installs()?,
            ))
        })?;
        if installs
            .iter()
            .any(|install| store.catalog_plugin_awaiting_recovery(&install.connection_id))
        {
            // Access that is being restored reads as absent for a moment.
            self.retries.wait(KEY, now);
            return Ok(true);
        }
        let mut waiting = false;
        for notice in notices {
            let pair = (notice.package.clone(), notice.agent_id.clone());
            if live.get(&pair) == Some(&notice.grant_instance) {
                let install = installs.iter().find(|row| row.package == notice.package);
                let labels = install.map(|row| {
                    [
                        ("title", row.capability_title.as_deref()),
                        ("summary", row.capability_summary.as_deref()),
                    ]
                });
                let body = notice_body(&notice, labels.unwrap_or_default());
                if let Err(code) = publish(notice.clone(), body.to_string().into_bytes()).await {
                    waiting = true;
                    if self.retries.wait(KEY, now) {
                        tracing::warn!(
                            target: "bus",
                            %code,
                            "access notice not published; retrying with backoff"
                        );
                    }
                    continue;
                }
            }
            blocking_section(|| store.access_notice_done(&notice, now))?;
        }
        Ok(waiting)
    }
}

/// A `plugin_access_changed` body. The bus refuses more than its limit, so
/// permissions and then the plugin's name are left out rather than the notice.
pub(crate) fn notice_body(
    notice: &AccessNotice,
    labels: [(&'static str, Option<&str>); 2],
) -> Value {
    let mut body = json!({
        "agent_id": notice.agent_id, "package": notice.package, "state": "granted",
        "grant_instance": notice.grant_instance,
        "cause": if notice.added { "access_added" } else { "access_declined" },
        "request_id": notice.request_id,
    });
    let fits = |body: &Value| body.to_string().len() <= crate::bus::PLUGIN_ACCESS_BODY_LIMIT;
    let named = notice.permissions.iter().take(NOTICE_PERMISSIONS);
    let mut permissions: Vec<&String> = named.collect();
    while !permissions.is_empty() {
        body["permissions"] = json!(permissions);
        if fits(&body) {
            break;
        }
        permissions.pop();
    }
    if permissions.is_empty() {
        body.as_object_mut()
            .expect("a notice is an object")
            .remove("permissions");
    }
    for (member, text) in labels {
        if let Some(text) = text.filter(|text| !text.trim().is_empty()) {
            let mut named = body.clone();
            named[member] = json!(text);
            if fits(&named) {
                body = named;
            }
        }
    }
    body
}

pub(crate) fn spawn(
    state: Arc<ModuleState>,
    stop: mpsc::Receiver<()>,
) -> tokio::task::JoinHandle<()> {
    let bus = Arc::clone(&state.runtime.route_facts);
    spawn_with_publisher(state, stop, move |notice, body| {
        let bus = Arc::clone(&bus);
        async move {
            bus.publish_plugin_access(&notice.agent_id, &notice.package, body)
                .await
        }
    })
}

fn spawn_with_publisher<F>(
    state: Arc<ModuleState>,
    mut stop: mpsc::Receiver<()>,
    publish: impl Fn(AccessNotice, Vec<u8>) -> F + Send + Sync + 'static,
) -> tokio::task::JoinHandle<()>
where
    F: Future<Output = Result<(), &'static str>> + Send + 'static,
{
    // Every change to a request, and a connection's end, moves the overview.
    let mut changes = state.store().subscribe_connections_overview();
    tokio::spawn(async move {
        let mut follow = Follow::default();
        // Answers given while this program was away have to be read first.
        let mut read = true;
        loop {
            let structure = changes.borrow_and_update().structure;
            let now = plexus_core::storage::now_ms();
            let next = tokio::select! {
                _ = stop.recv() => return,
                next = follow.pass(&state, read, now, &publish) => next,
            };
            let changed = async {
                while changes.changed().await.is_ok() {
                    if changes.borrow_and_update().structure != structure {
                        return true;
                    }
                }
                false
            };
            read = tokio::select! {
                _ = stop.recv() => return,
                still_open = changed => if still_open { false } else { return },
                () = state.runtime.access_card_settled.notified() => true,
                () = tokio::time::sleep(next.unwrap_or_default()), if next.is_some() => true,
            };
        }
    })
}

#[cfg(test)]
#[path = "more_access_tests.rs"]
mod tests;
