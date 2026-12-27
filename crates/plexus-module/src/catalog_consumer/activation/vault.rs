use super::{ask_for_first_list, refresh_connection, wait_after, ModuleState, BACKSTOP};
use plexus_core::credentials::{valid_credential_id, vault_start, CkcredRoutePeer};
use plexus_core::manifest::{AuthMode, MCP_OAUTH_PROFILE};
use plexus_core::storage::catalog_plugins::{
    is_from_another_publisher, is_general_mcp_sign_in, is_local_plugin, may_use_its_sign_in,
    Install, OWNER,
};
use plexus_core::PlexusStore;
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use tokio::time::Instant;

const CATEGORY: &str = "connector";
const NOT_GRANTED: &str = "scoped vault requires a connector category grant with list and read";
const INVALID_LIST: &str = "scoped vault credential listing is incomplete; no bindings changed";

// Personal server keys live in the connector group Service Connections can
// read, but each one names a single added server (`mcp-remote`) or a single
// local environment value (`mcp-env-*`). The plugin check refuses these
// providers; the filters below are defense in depth so an install reviewed
// before that check still never binds one to a plugin connection. Added
// servers keep their own listed-key path and are unaffected.
fn is_personal_server_key(id: &str) -> bool {
    id.starts_with("apikey:mcp-remote:") || id.starts_with("apikey:mcp-env-")
}

/// Take every stored sign-in off a plugin of another publisher that mustn't have
/// it. A listing of the vault never binds one, but the store can hold one from
/// before that rule, or from a backup.
pub(crate) fn take_off_borrowed_sign_ins(
    store: &PlexusStore,
) -> Result<Vec<Install>, cortexkit_store::StoreError> {
    let taken = store.take_off_borrowed_sign_ins()?;
    for install in &taken {
        tracing::warn!(
            target: "catalog",
            package = %install.package,
            "stored sign-in taken off a plugin of another publisher"
        );
    }
    Ok(taken)
}

// Crate-visible so the connections-app overview samples bind through this
// same vault path instead of a second hand-rolled binding.
#[derive(Default)]
pub(crate) struct Reconcile {
    last_error: Option<&'static str>,
    ambiguous: BTreeSet<String>,
    /// When to look again without a notice: an hour after the last look that
    /// worked, or sooner after one that failed.
    next: Option<Instant>,
    /// How many looks failed one after the other.
    failures: usize,
    /// A refusal isn't believed yet, because this module has just started
    /// ([`vault_start`]). Without `started` every answer is believed.
    settling: bool,
    started: Option<Instant>,
}

impl Reconcile {
    pub(super) fn starting_at(now: Instant) -> Self {
        Self {
            started: Some(now),
            next: Some(now),
            ..Self::default()
        }
    }

    /// When [`Self::apply`] has to run again without a notice.
    pub(super) fn next_check(&self) -> Option<Instant> {
        self.next
    }

    /// Bind the sign-ins, and set the time of the next look. A look that failed
    /// is repeated until one works: the vault sends no notice when it's only
    /// unlocked again, or when the store was what failed. Right after a start
    /// the checks of [`vault_start`] are those repeats.
    pub(super) fn apply(&mut self, state: &ModuleState) {
        let began = Instant::now();
        let start_check = self.started.and_then(|started| {
            vault_start::next_check(began.saturating_duration_since(started))
                .map(|check| started + check)
        });
        self.settling = start_check.is_some();
        let error = self
            .reconcile(state, state.runtime.vault_peer.as_deref())
            .err();
        if error.is_none() {
            self.failures = 0;
            self.next = Some(began + BACKSTOP);
        } else {
            self.failures += 1;
            self.next =
                Some(start_check.unwrap_or_else(|| Instant::now() + wait_after(self.failures)));
            if self.settling {
                // Expected right after a start. The last check logs what is left.
                return;
            }
        }
        if error != self.last_error {
            if let Some(error) = error {
                tracing::warn!(
                    target: "catalog",
                    %error,
                    "plugin credential reconciliation deferred"
                );
            }
            self.last_error = error;
        }
    }

    pub(crate) fn reconcile(
        &mut self,
        state: &ModuleState,
        peer: Option<&dyn CkcredRoutePeer>,
    ) -> Result<(), &'static str> {
        let store = state.store();
        // Before anything that can fail, such as asking a locked vault.
        for install in take_off_borrowed_sign_ins(store)
            .map_err(|_| "could not take a sign-in off a plugin")?
        {
            refresh_connection(state, &install.connection_id);
        }
        let mut plugins = Vec::new();
        for install in store
            .catalog_plugin_installs()
            .map_err(|_| "could not read installs")?
        {
            let manifest = store
                .cached_manifest(&install.key)
                .map_err(|_| "could not read plugin manifest")?;
            if !may_use_its_sign_in(&install.package, &manifest) {
                continue;
            }
            let target = match manifest.auth.mode {
                AuthMode::None => continue,
                AuthMode::Oauth => manifest
                    .auth
                    .oauth
                    .as_ref()
                    .map(|auth| ("oauth", auth.profile_id.clone())),
                AuthMode::ApiKey if is_local_plugin(&install.package) => {
                    Some(("apikey", String::new()))
                }
                AuthMode::ApiKey => install
                    .key_provider
                    .clone()
                    .map(|provider| ("apikey", provider)),
                _ => None,
            };
            let Some((kind, provider)) = target else {
                return Err("plugin has no reviewed vault provider");
            };
            let resource = manifest.mcp_oauth_resource().map(str::to_owned);
            plugins.push((install, kind, provider, resource));
        }
        if plugins.is_empty() {
            self.ambiguous.clear();
            return Ok(());
        }
        let peer = peer.ok_or("scoped vault route is unavailable")?;
        let reply = peer
            .call("credential.list_scoped", json!({}))
            .map_err(|_| "scoped vault list is unavailable")?;
        let granted = connector_grant(&reply)?;
        if !granted && self.settling {
            return Err(NOT_GRANTED);
        }
        let keys = if granted {
            active_credentials(&reply)?
        } else {
            // A complete reply confirms the grant is missing. Stop using live
            // bindings, but keep the remembered ids for when access returns.
            ActiveCredentials::default()
        };
        if granted {
            // Before the bindings, so that a plugin never shows as connected
            // without the permissions that its sign-in lacks.
            store.note_granted_scopes(crate::more_access::granted_scopes(&reply));
        }
        let mut ambiguous = BTreeSet::new();
        let mut bound = Vec::new();
        for (install, kind, provider, resource) in plugins {
            let added = is_local_plugin(&install.package);
            let another_publisher = is_from_another_publisher(&install.package);
            // A reserved provider never contributes candidates, so an install
            // that still names one stays unbound.
            let both;
            let ids = if provider == "mcp-remote" || provider.starts_with("mcp-env-") {
                None
            } else {
                // Rows of the manifest's own provider win whenever any record
                // this server address. Only without them may a sign-in through
                // another vault profile, such as a dedicated hosted one, that
                // recorded the same exact address become a candidate, and
                // never for a plugin of another publisher.
                let own = keys
                    .by_provider
                    .get(&(kind, provider.as_str(), resource.as_deref()));
                let other = resource
                    .as_deref()
                    .filter(|_| kind == "oauth" && !another_publisher)
                    .and_then(|resource| keys.by_resource.get(resource));
                match (own, other) {
                    // That precedence only decides a new binding. A plugin
                    // already bound to another profile's active sign-in for
                    // this address keeps it when a row of the manifest's own
                    // provider for the address appears, just as a binding
                    // never switches accounts on its own.
                    (Some(own), Some(other))
                        if install
                            .credential_id
                            .as_deref()
                            .is_some_and(|id| other.contains(id)) =>
                    {
                        both = own | other;
                        Some(&both)
                    }
                    (own, other) => own.or(other),
                }
            };
            let default = resource.is_none().then(|| format!("{kind}:{provider}"));
            let selection = if added && kind == "apikey" {
                // An added server uses the specific key the operator picked,
                // even if the vault gives that key no vendor provider name.
                Ok(match install.credential_id.as_deref() {
                    Some(id) if granted && listed_key(&reply, id)? => Some(id),
                    _ => None,
                })
            } else {
                select(&install, ids, default.as_deref())
            };
            let id = match selection {
                Ok(id) => id,
                Err(count) => {
                    if !self.ambiguous.contains(&install.package) {
                        if resource.is_some() {
                            tracing::info!(
                                target: "catalog",
                                package = %install.package,
                                record_count = count,
                                "plugin has several active vault records for its server address; choose a record before it can connect"
                            );
                        } else {
                            tracing::warn!(
                                target: "catalog",
                                package = %install.package,
                                "plugin has multiple active vault records and no default; choose a record before it can connect"
                            );
                        }
                    }
                    ambiguous.insert(install.package.clone());
                    None
                }
            };
            // Even if a personal key reached the candidate set, never bind it
            // to a plugin connection. Added servers return above and keep
            // their listed-key binding.
            let id = if added {
                id
            } else {
                id.filter(|id| {
                    !is_personal_server_key(id)
                        && (!another_publisher || is_general_mcp_sign_in(id))
                })
            };
            if store
                .set_catalog_plugin_credential(&install, id)
                .map_err(|_| "could not update plugin credential")?
            {
                refresh_connection(state, &install.connection_id);
                // The probe reads the tool list. This loop also installs and
                // removes plugins, so it doesn't wait for a server.
                if added && id.is_some() {
                    state.runtime.probe_waits.ask(OWNER, &install.connection_id);
                } else if id.is_some() {
                    bound.push(install.connection_id);
                }
            }
        }
        self.ambiguous = ambiguous;
        if granted {
            crate::more_access::sign_ins_listed(state, &reply, || {
                let again = peer.call("credential.list_scoped", json!({})).ok()?;
                // Without the permission to list them, every sign-in would look
                // as if it were gone.
                connector_grant(&again).ok()?.then_some(again)
            });
            // Only now, because that has already read some of these lists.
            for connection_id in &bound {
                ask_for_first_list(state, connection_id);
            }
            Ok(())
        } else {
            Err(NOT_GRANTED)
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum ScopedKey {
    Active,
    Missing,
    NotGranted,
}

pub(crate) fn scoped_key_is_listed(
    peer: &dyn CkcredRoutePeer,
    id: &str,
) -> Result<ScopedKey, Option<cortexkit_causes::Causes>> {
    let reply = peer
        .call_with_refusal("credential.list_scoped", json!({}))
        .map_err(|error| error.scoped_list_causes().cloned())?;
    if let Some(error) = reply.get("error") {
        return Err(error
            .get("detail")
            .and_then(cortexkit_causes::Causes::from_detail));
    }
    if !connector_grant(&reply).map_err(|_| None)? {
        return Ok(ScopedKey::NotGranted);
    }
    if listed_key(&reply, id).map_err(|_| None)? {
        Ok(ScopedKey::Active)
    } else {
        Ok(ScopedKey::Missing)
    }
}

fn listed_key(reply: &Value, id: &str) -> Result<bool, &'static str> {
    let rows = reply
        .pointer("/result/credentials")
        .and_then(Value::as_array)
        .ok_or(INVALID_LIST)?;
    let mut matching = rows.iter().filter(|row| row["id"] == id);
    let Some(row) = matching.next() else {
        return Ok(false);
    };
    if matching.next().is_some() {
        return Err(INVALID_LIST);
    }
    Ok(row["type"] == "apikey"
        && row["state"] == "active"
        && row["categories"]
            .as_array()
            .is_some_and(|categories| categories.iter().any(|category| category == CATEGORY)))
}

#[derive(Default)]
struct ActiveCredentials<'a> {
    /// Active ids by `(kind, provider, resource)`. The resource is kept only
    /// for general MCP sign-ins, so every other row is keyed by provider alone.
    by_provider: BTreeMap<(&'a str, &'a str, Option<&'a str>), BTreeSet<&'a str>>,
    /// Active OAuth ids of providers other than the general MCP one that
    /// record a server address, keyed by that address exactly as listed.
    by_resource: BTreeMap<&'a str, BTreeSet<&'a str>>,
}

fn connector_grant(reply: &Value) -> Result<bool, &'static str> {
    Ok(
        category_granted(reply, CATEGORY, "list").ok_or(INVALID_LIST)?
            && category_granted(reply, CATEGORY, "read").ok_or(INVALID_LIST)?,
    )
}

/// Whether a scoped list was made with this permission on a whole category,
/// typed by hand or declared in the manifest. Only then does a record's absence
/// from it mean anything. `None` when the reply is no list, such as a refusal.
pub(crate) fn category_granted(reply: &Value, category: &str, operation: &str) -> Option<bool> {
    Some(
        reply
            .pointer("/result/grant_tuples")?
            .as_array()?
            .iter()
            .any(|grant| {
                grant["operation"] == operation
                    && grant["selector_kind"] == "category"
                    && grant["selector"] == category
            }),
    )
}

fn active_credentials(reply: &Value) -> Result<ActiveCredentials<'_>, &'static str> {
    let rows = reply
        .pointer("/result/credentials")
        .and_then(Value::as_array)
        .ok_or(INVALID_LIST)?;
    let mut keys = ActiveCredentials::default();
    let mut seen = BTreeSet::new();
    for row in rows {
        let categories = row["categories"].as_array().ok_or(INVALID_LIST)?;
        if !categories.iter().any(|category| category == CATEGORY) {
            continue;
        }
        // A missing provider field means an older response format. Null means
        // the vault has no provider for this row. Never guess one from the id.
        let provider = row.get("provider").ok_or(INVALID_LIST)?;
        if provider.is_null() {
            continue;
        }
        let provider = provider
            .as_str()
            .filter(|provider| !provider.is_empty())
            .ok_or(INVALID_LIST)?;
        let kind = row["type"].as_str().ok_or(INVALID_LIST)?;
        if !matches!(kind, "oauth" | "apikey") {
            continue;
        }
        let id = row["id"].as_str().ok_or(INVALID_LIST)?;
        if !valid_credential_id(id) {
            continue;
        }
        if is_personal_server_key(id) {
            continue;
        }
        let valid_incarnation = row["incarnation"]
            .as_str()
            .is_some_and(|value| !value.is_empty());
        let valid_version = row["record_version"]
            .as_u64()
            .is_some_and(|value| value > 0 && value <= i64::MAX as u64);
        if !valid_incarnation || !valid_version || !seen.insert(id) {
            return Err(INVALID_LIST);
        }
        // Only an active record can be used now. The others are signed out or
        // damaged, or in a state that a later version of the vault adds, and
        // say nothing about the rest of the list.
        if row["state"].as_str().ok_or(INVALID_LIST)? != "active" {
            continue;
        }
        let resource = row["resource"].as_str();
        let general = (kind, provider) == ("oauth", MCP_OAUTH_PROFILE);
        keys.by_provider
            .entry((kind, provider, resource.filter(|_| general)))
            .or_default()
            .insert(id);
        if let ("oauth", false, Some(resource)) = (kind, general, resource) {
            keys.by_resource.entry(resource).or_default().insert(id);
        }
    }
    Ok(keys)
}

fn select<'a>(
    install: &'a Install,
    ids: Option<&BTreeSet<&'a str>>,
    default: Option<&str>,
) -> Result<Option<&'a str>, usize> {
    let Some(ids) = ids else { return Ok(None) };
    if let Some(id) = install.credential_id.as_deref() {
        return match ids.get(id).copied() {
            None if default.is_none() && ids.len() > 1 => Err(ids.len()),
            binding => Ok(binding),
        };
    }
    if let Some(id) = default.and_then(|default| ids.get(default)) {
        return Ok(Some(id));
    }
    if ids.len() == 1 {
        return Ok(ids.first().copied());
    }
    Err(ids.len())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> Value {
        let bytes = include_bytes!(
            "../../../../plexus-core/tests/fixtures/vault-wire/mcp-remote-key-v1/mcp-remote-key.json"
        );
        assert_eq!(
            plexus_core::jcs::sha256_hex(bytes),
            "dd47999690a637f448886204b41226784f5afffdcdedf38e6a4957ff4cc0dee0"
        );
        serde_json::from_slice(bytes).unwrap()
    }

    struct Reply(Value);

    impl CkcredRoutePeer for Reply {
        fn call(
            &self,
            method: &str,
            params: Value,
        ) -> Result<Value, plexus_core::credentials::CkcredRouteError> {
            assert_eq!(method, "credential.list_scoped");
            assert_eq!(params, json!({}));
            Ok(self.0.clone())
        }
    }

    #[test]
    fn personal_server_key_ids_never_enter_the_candidate_set() {
        assert!(is_personal_server_key(
            "apikey:mcp-remote:example.com-0123abcd"
        ));
        assert!(is_personal_server_key("apikey:mcp-env-foo:API_KEY"));
        assert!(!is_personal_server_key("apikey:linear"));
        assert!(!is_personal_server_key("oauth:mcp:team"));
    }

    #[test]
    fn mcp_remote_key_samples_list_through_the_connector_decoder() {
        // The pinned scoped list grants `list` and `read` for the connector
        // category, and its single row is the sample header key.
        let sample = sample();
        let reply = sample["credential.list_scoped"]["body"].clone();
        assert!(connector_grant(&reply).unwrap());
        let id = "apikey:mcp-remote:example.com-0123abcd";
        assert!(listed_key(&reply, id).unwrap());
        assert!(!listed_key(&reply, "apikey:linear").unwrap());
        assert_eq!(
            scoped_key_is_listed(&Reply(reply.clone()), id).unwrap(),
            ScopedKey::Active
        );
        // The row carries no vault provider, so plugin candidate selection
        // sees no one to bind; personal keys are excluded either way.
        let keys = active_credentials(&reply).unwrap();
        assert!(keys.by_provider.is_empty() && keys.by_resource.is_empty());
    }
}
