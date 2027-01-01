//! Assigned Gmail uses the registry for live authority and a separate, local
//! store for message references. Tool replies go straight to the live caller;
//! none are kept for delivery after the caller disconnects.

mod background;
mod gmail;
mod operations;
pub(crate) mod registry;
#[cfg(test)]
mod tests;
mod tool;

use std::{
    collections::{BTreeMap, BTreeSet},
    path::PathBuf,
    sync::{Arc, Mutex},
};

use plexus_core::{
    credentials::CkcredRoutePeer,
    email::{self, SignIn},
    storage::now_ms,
};
use plexus_mail::{look, rule::History, store::Store};
use tokio::sync::{watch, Notify};

use crate::composition::FacadeEngine;

use self::{
    gmail::Factory,
    registry::{Assignment, Feature, Owner, Registry},
};

/// Offers Gmail addresses, and the tool that reads their mail. Off until it
/// has been tried with a real mailbox. While it's off, the service behaves as
/// if the Gmail plugin weren't installed: it enforces and confirms the limits
/// on a Fonso's mail access, which an address of any other source needs from
/// each computer with Service Connections, but it keeps no mail store. The
/// picker lists the addresses as `not_yet`.
pub(crate) const OFFERS_GMAIL_ADDRESSES: bool = false;
pub(crate) const SOURCE_CAPABILITY: &str = "mail-source/v1";
/// Tells the app that a Gmail address can be chosen here. Without it, and
/// without another source, the app doesn't show its Mail page.
pub(crate) const GMAIL_CAPABILITY: &str = "gmail-addresses/v1";
pub(crate) use background::spawn;
pub(crate) use operations::{
    admitted, is_method, operation, operation_reply, phone_serves, serve, unadmitted, watch_method,
    watch_request, ADDRESSES, GAP, STATE, WATCH,
};
pub(crate) use tool::{call_tool, offer, tool_declaration, GUIDE, TOOL, TOOL_CAPABILITY};

pub(crate) struct Identity {
    pub module_id: String,
    pub computer_id: String,
}

#[derive(Clone, PartialEq, Eq)]
struct Binding {
    row: Assignment,
    address_id: String,
    history: Option<History>,
    account: Option<String>,
    active: bool,
    state_code: String,
    residence: registry::Residence,
    signed_in: bool,
}

struct Book {
    feature: Feature,
    plugin_present: bool,
    generation: u64,
    ever_complete: bool,
    ready: BTreeSet<String>,
    routes: BTreeMap<String, Binding>,
}

pub(crate) struct Service {
    identity: Identity,
    directory: PathBuf,
    registry: Registry,
    vault: Arc<dyn CkcredRoutePeer>,
    engine: FacadeEngine,
    require_plugin: bool,
    offers_gmail: bool,
    gmail: Factory,
    lane: gmail::Lane,
    clock: Clock,
    book: Mutex<Book>,
    store: Mutex<Option<Arc<Store>>>,
    omitted_sign_ins: Mutex<usize>,
    refresh: Notify,
    changed: watch::Sender<u64>,
}

struct Clock(Arc<dyn Fn() -> i64 + Send + Sync>);

impl look::Clock for Clock {
    fn now_ms(&self) -> i64 {
        (self.0)()
    }
}

#[derive(Clone, Copy)]
enum Refusal {
    Assignment,
    Temporary,
    Closed,
    Elsewhere,
    SignIn,
}

#[derive(PartialEq, Eq)]
struct Proof {
    restriction: String,
    residence: registry::Residence,
    residence_revision: Option<String>,
}

impl Service {
    pub(crate) fn new(
        identity: Identity,
        directory: PathBuf,
        owner: Arc<dyn Owner>,
        vault: Arc<dyn CkcredRoutePeer>,
        engine: FacadeEngine,
    ) -> Self {
        Self {
            identity,
            directory,
            registry: Registry(owner),
            vault,
            gmail: gmail::governed(engine.clone()),
            engine,
            require_plugin: true,
            offers_gmail: OFFERS_GMAIL_ADDRESSES,
            lane: gmail::Lane::default(),
            clock: Clock(Arc::new(now_ms)),
            book: Mutex::new(Book {
                feature: Feature::Unread,
                plugin_present: false,
                generation: 0,
                ever_complete: false,
                ready: BTreeSet::new(),
                routes: BTreeMap::new(),
            }),
            store: Mutex::new(None),
            omitted_sign_ins: Mutex::new(0),
            refresh: Notify::new(),
            changed: watch::channel(0).0,
        }
    }

    /// Invalidations remove cached offers immediately, even if a scan is
    /// waiting on Google. The marker itself never makes an assignment usable.
    pub(crate) fn invalidate(&self) {
        if let Ok(mut book) = self.book.lock() {
            book.ready.clear();
            book.generation = book.generation.wrapping_add(1);
        }
        self.signal();
        self.refresh.notify_one();
    }

    fn signal(&self) {
        self.changed
            .send_modify(|current| *current = current.wrapping_add(1));
    }

    pub(crate) fn changes(&self) -> watch::Receiver<u64> {
        self.changed.subscribe()
    }

    fn sign_ins(&self) -> Result<Vec<SignIn>, Refusal> {
        let rows = email::list_sign_ins(self.vault.as_ref()).map_err(|_| Refusal::Temporary)?;
        let omitted = rows
            .iter()
            .filter(|row| row.address.is_some() && row.account_id.is_none())
            .count();
        if let Ok(mut previous) = self.omitted_sign_ins.lock() {
            if *previous != omitted && omitted != 0 {
                tracing::warn!(target: "mail", count = omitted, "Gmail addresses without an account identity were omitted");
            }
            *previous = omitted;
        }
        Ok(rows)
    }

    fn plugin_present(&self) -> Result<bool, Refusal> {
        Ok(self.offers_gmail && self.plugin_installed()?)
    }

    fn plugin_installed(&self) -> Result<bool, Refusal> {
        if !self.require_plugin {
            return Ok(true);
        }
        let installs = self
            .engine
            .store()
            .catalog_plugin_installs()
            .map_err(|_| Refusal::Temporary)?;
        Ok(installs
            .iter()
            .any(|install| install.package == "@cortexkit/plugin-google-gmail"))
    }

    fn bound_account(&self, rows: &[SignIn]) -> Result<Option<String>, Refusal> {
        use plexus_core::governance::assigned_mail::AssignedMailRefusal;
        if !self.require_plugin {
            return Ok(rows.first().and_then(|row| row.account_id.clone()));
        }
        match self.engine.assigned_mail_check_account() {
            Ok(id) if rows.iter().any(|row| row.account_id.as_ref() == Some(&id)) => Ok(Some(id)),
            Ok(_) => Err(Refusal::Temporary),
            Err(AssignedMailRefusal::SignInNeeded | AssignedMailRefusal::AccountGone) => Ok(None),
            Err(_) => Err(Refusal::Temporary),
        }
    }

    fn open_store(&self) -> Result<Arc<Store>, Refusal> {
        let mut slot = self.store.lock().map_err(|_| Refusal::Temporary)?;
        if let Some(store) = slot.as_ref() {
            return Ok(store.clone());
        }
        let store = Arc::new(Store::open(&self.directory).map_err(|_| Refusal::Temporary)?);
        *slot = Some(store.clone());
        Ok(store)
    }

    fn read_store(&self) -> Result<Arc<Store>, Refusal> {
        let book = self.book.lock().map_err(|_| Refusal::Temporary)?;
        match book.feature {
            Feature::Advertised if !book.plugin_present => Err(Refusal::Closed),
            Feature::Advertised => self
                .store
                .lock()
                .map_err(|_| Refusal::Temporary)?
                .clone()
                .ok_or(Refusal::Temporary),
            Feature::Absent => Err(Refusal::Closed),
            Feature::Unread => Err(Refusal::Temporary),
        }
    }

    fn client(&self, assignment_id: &str, foreground: bool) -> gmail::Client<'_> {
        gmail::Client {
            gmail: (self.gmail)(assignment_id),
            lane: &self.lane,
            foreground,
            contacted: false,
            allowed: None,
        }
    }

    fn local_limit(&self, agent: &str, revision: &str, limited: bool) -> bool {
        self.engine
            .store()
            .catalog_mail_limit(agent)
            .is_ok_and(|row| {
                row.is_some_and(|row| row.revision == revision && row.limited == limited)
            })
    }

    fn locate(
        &self,
        assignment_id: &str,
        revision: &str,
        agent: Option<&str>,
    ) -> Result<(Binding, u64), Refusal> {
        let book = self.book.lock().map_err(|_| Refusal::Temporary)?;
        if book.feature == Feature::Absent
            || (book.feature == Feature::Advertised && !book.plugin_present)
        {
            return Err(Refusal::Closed);
        }
        let Some(binding) = book.routes.get(assignment_id) else {
            return Err(
                if book.ever_complete && book.feature == Feature::Advertised {
                    Refusal::Assignment
                } else {
                    Refusal::Temporary
                },
            );
        };
        if !book.ready.contains(&binding.row.agent_id) || book.feature != Feature::Advertised {
            return Err(Refusal::Temporary);
        }
        if binding.row.revision != revision || agent.is_some_and(|id| id != binding.row.agent_id) {
            return Err(Refusal::Assignment);
        }
        Ok((binding.clone(), book.generation))
    }

    fn fresh(&self, binding: &Binding, generation: u64, read_mail: bool) -> Result<Proof, Refusal> {
        let access = self
            .registry
            .access(&binding.row.agent_id)
            .ok_or(Refusal::Temporary)?;
        self.prove(binding, generation, read_mail, &access)
    }

    fn prove(
        &self,
        binding: &Binding,
        generation: u64,
        read_mail: bool,
        access: &registry::Access,
    ) -> Result<Proof, Refusal> {
        if !access.broad_access_restricted
            || !self.local_limit(&binding.row.agent_id, &access.restriction_revision, true)
        {
            return Err(Refusal::Temporary);
        }
        let row = access
            .assignments
            .iter()
            .find(|row| row.row.assignment_id == binding.row.assignment_id)
            .ok_or(Refusal::Assignment)?;
        if row.row != binding.row || row.address_id != binding.address_id {
            return Err(Refusal::Assignment);
        }
        if read_mail
            && (!binding.active || row.state != "active" || row.history() != binding.history)
        {
            return Err(Refusal::Assignment);
        }
        let residence = access.residence();
        if read_mail {
            match residence {
                registry::Residence::Here => {}
                registry::Residence::Elsewhere => return Err(Refusal::Elsewhere),
                registry::Residence::Wait => return Err(Refusal::Temporary),
            }
            if binding.account.is_none() {
                return Err(Refusal::Closed);
            }
            let actual = self.bound_account(&self.sign_ins()?)?;
            if !binding.signed_in || actual.is_none() || actual != binding.account {
                return Err(Refusal::SignIn);
            }
        }
        let book = self.book.lock().map_err(|_| Refusal::Temporary)?;
        if book.generation != generation || !book.ready.contains(&binding.row.agent_id) {
            return Err(Refusal::Temporary);
        }
        Ok(Proof {
            restriction: access.restriction_revision.clone(),
            residence,
            residence_revision: access.residence_revision.clone(),
        })
    }

    fn account_gone(&self, account_id: &str, store: &Store) {
        self.invalidate();
        if self
            .sign_ins()
            .and_then(|rows| self.bound_account(&rows))
            .is_ok_and(|bound| bound.as_deref().is_some_and(|id| id != account_id))
        {
            let _ = store.remove_account(account_id);
        }
    }
}
