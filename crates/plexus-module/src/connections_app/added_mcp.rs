use super::*;
use crate::catalog_consumer::activation::{
    discover_added, refresh_tools,
    vault::{scoped_key_is_listed, ScopedKey},
};
use cortexkit_role_tool_provider::{plugin_capability_tag, plugin_package_for_tag};
use plexus_core::credentials::valid_credential_id;
use plexus_core::storage::catalog_plugins::{
    mcp_remote_key_label, AcceptLocalChange, AddLocalMcpOutcome, AddMcpOutcome,
    AddedLocalMcpManifest, AddedMcpManifest, InstallPicks, LocalServer, McpAuth, PagePicks,
};
use plexus_core::storage::history_reports::PressPlace;
use plexus_core::{LocalServerEntry, LocalServerSettings};

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum Auth {
    None,
    Oauth,
    Key,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Add {
    name: String,
    url: String,
    auth: Auth,
    header_name: Option<String>,
    credential_id: Option<String>,
    picks: BTreeSet<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Remove {
    connection_id: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct AcceptChange {
    connection_id: String,
    /// The digest of the entry that the page showed.
    server_digest: String,
}

/// A local server's entry as the adapter has it now, recorded in the store.
struct PresentProgram {
    name: String,
    entry: LocalServerEntry,
    reviewed: bool,
    /// The Fonsos that may use the server.
    agents: Vec<String>,
}

/// The adopt form: connect a server already in the local MCP adapter's
/// settings, at the settings digest the person reviewed.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct AdoptLocal {
    name: String,
    server: String,
    server_digest: String,
    picks: BTreeSet<String>,
}

/// `connections.add_mcp` takes a remote address or an adapter server name.
#[derive(Deserialize)]
#[serde(untagged)]
pub(super) enum AddForm {
    Remote(Add),
    Local(AdoptLocal),
}

fn local_refusal(refusal: crate::local_mcp::LocalRefusal) -> ErrorBody {
    let body = ErrorBody::new(refusal.code, refusal.message);
    let body = match refusal.detail() {
        Some(detail) => body.with_detail(detail),
        None => body,
    };
    RefusalCause::before_change(refusal.why.clone()).error(body)
}

fn local_duplicate(id: String) -> ErrorBody {
    RefusalCause::before_change(Why::ServerAlreadyAdded).error(
        ErrorBody::new(
            "server_already_added",
            "this local server was already added",
        )
        .with_detail(json!({"connection_id":id})),
    )
}

fn name_in_use(id: String) -> ErrorBody {
    RefusalCause::before_change(Why::ServerNameTaken).error(
        ErrorBody::new(
            "server_name_in_use",
            "another added server already uses this name",
        )
        .with_detail(json!({"connection_id":id})),
    )
}

/// The presence check for picks names the program they will be able to use.
fn local_summary(name: &str, entry: &LocalServerEntry, labels: &[String]) -> String {
    let program = crate::local_mcp::program_line(&entry.command, &entry.args);
    let tail = format!(" use the local program “{name}” ({program})");
    let names = labels
        .iter()
        .filter_map(|name| bounded_label(name, 48))
        .collect::<Vec<_>>();
    let summary = format!("Let {}{tail}", names.join(", "));
    if names.len() == labels.len() && summary.chars().count() <= 200 {
        summary
    } else {
        format!("Let {} Fonsos{tail}", labels.len())
    }
}

/// The presence check for a changed program names it and who uses it.
/// `labels` has the names that the fleet answered for the `users` Fonsos.
fn change_summary(name: &str, entry: &LocalServerEntry, labels: &[String], users: usize) -> String {
    let program = crate::local_mcp::program_line(&entry.command, &entry.args);
    let head = format!("Accept the changed local program “{name}” ({program})");
    let names = labels
        .iter()
        .filter_map(|name| bounded_label(name, 48))
        .collect::<Vec<_>>();
    let summary = format!("{head} for {}", names.join(", "));
    match users {
        0 => head,
        _ if names.len() == users && operator_confirmation::valid_summary(&summary) => summary,
        1 => format!("{head} for 1 Fonso"),
        _ => format!("{head} for {users} Fonsos"),
    }
}

fn invalid_server_digest() -> ErrorBody {
    invalid("server_digest must be a lowercase SHA-256 hex digest")
}

pub(super) fn refuse_local_commands(body: &Value) -> Result<(), ErrorBody> {
    if ["command", "args", "env"]
        .iter()
        .any(|field| body.get(*field).is_some() || body["params"].get(*field).is_some())
    {
        return Err(ErrorBody::new(
            "local_servers_not_supported_yet",
            "local MCP commands are not supported",
        ));
    }
    Ok(())
}

fn duplicate(id: String) -> ErrorBody {
    RefusalCause::before_change(Why::ServerAlreadyAdded).error(
        ErrorBody::new(
            "server_already_added",
            "this exact server address was already added",
        )
        .with_detail(json!({"connection_id":id})),
    )
}

fn not_added() -> ErrorBody {
    ErrorBody::new(
        "not_added_server",
        "this connection is not an added MCP server",
    )
}

fn not_local() -> ErrorBody {
    ErrorBody::new(
        "not_added_server",
        "this connection is not an added local MCP server",
    )
}

// The desktop creates one header key per remote server as this prefix and the
// address's `mcp_remote_key_label`. The vault only lists that service in the
// connector group Service Connections can read, so an `add_mcp` key must name
// the server it will be sent to: its host and its exact address.
const MCP_REMOTE_KEY_PREFIX: &str = "apikey:mcp-remote:";

fn mcp_remote_key_matches_url(id: &str, url: &str) -> bool {
    let label = id.strip_prefix(MCP_REMOTE_KEY_PREFIX);
    label.is_some() && label == mcp_remote_key_label(url).as_deref()
}

fn invalid_mcp_key() -> ErrorBody {
    invalid("credential_id must be an apikey:mcp-remote key for this server address")
}

pub(super) fn after_add(state: &Arc<ModuleState>, id: String, waiting_for_auth: bool) {
    if waiting_for_auth {
        state.runtime.catalog_plugin_wakes.vault.notify_one();
    } else {
        let state = Arc::clone(state);
        tokio::task::spawn_blocking(move || discover_added(&state, &id));
    }
}

fn add_summary(manifest: &AddedMcpManifest, labels: &[String]) -> String {
    let address = manifest.url().split('?').next().unwrap_or(manifest.url());
    let address = bounded_label(address, 72).unwrap_or_default();
    let mut summary = format!("Add the MCP server “{}” ({address})", manifest.name());
    if labels.is_empty() {
        summary.push_str(" with no Fonsos selected");
    } else {
        let names = labels
            .iter()
            .filter_map(|name| bounded_label(name, 48))
            .collect::<Vec<_>>();
        let list = names.join(", ");
        if names.len() == labels.len() && summary.chars().count() + 5 + list.chars().count() <= 200
        {
            summary.push_str(" for ");
            summary.push_str(&list);
        } else {
            summary.push_str(&format!(" for {} Fonsos", labels.len()));
        }
    }
    summary
}

impl Request {
    fn press_place(&self) -> Option<PressPlace> {
        match &self.principal {
            Principal::Direct => Some(PressPlace::ThisComputer),
            principal if crate::federated::is_callosum(Some(principal)) => {
                Some(PressPlace::PairedComputer)
            }
            _ => None,
        }
    }

    fn removal_names(
        &self,
        state: &ModuleState,
        connection: &str,
        known_agents: BTreeMap<String, String>,
    ) -> crate::history_reports::RuleNameLookup {
        crate::history_reports::RuleNameLookup::start(
            state,
            connection,
            DaemonScopeReader::new(
                self.writer.clone(),
                self.route.version,
                Arc::clone(&self.bindings.control_replies),
            ),
            known_agents,
        )
    }
    pub(super) async fn add_mcp_form(
        &self,
        state: &Arc<ModuleState>,
        form: AddForm,
    ) -> Result<Value, ErrorBody> {
        match form {
            AddForm::Remote(params) => self.add_mcp(state, params).await,
            AddForm::Local(params) => self.adopt_local_mcp(state, params).await,
        }
    }

    /// Whether this request came on this computer's own desktop app route:
    /// the person, unscoped, in classic mode, and not through a paired device.
    pub(super) fn on_this_computers_app(&self) -> Result<bool, ErrorBody> {
        let binding = self
            .bindings
            .binding(self.route.channel, self.route.epoch)
            .map_err(|error| operation_failure(&error))?;
        Ok(matches!(self.principal, Principal::Direct)
            && binding.is_some_and(|binding| {
                binding.connections_app
                    && matches!(binding.principal, Principal::Direct)
                    && binding.scope.is_none()
                    && binding.federated_caller.is_none()
                    && !binding.phone_route
                    && binding.mode == subc_protocol::call_mode::CallMode::Classic
            }))
    }

    async fn read_reviewed_entry(
        &self,
        state: &Arc<ModuleState>,
        server: &str,
        digest: &str,
    ) -> Result<LocalServerSettings, ErrorBody> {
        let store = Arc::clone(state.store());
        let (state, server, digest) = (Arc::clone(state), server.to_owned(), digest.to_owned());
        self.store_work(&store, move |_| {
            crate::local_mcp::reviewed_entry(&state, &server, &digest).map_err(local_refusal)
        })
        .await
    }

    /// Connect a server the person already approved into the local MCP
    /// adapter's settings. Its entry must still have the reviewed digest. No
    /// picks asks nothing more: the program is approved and no agent can use
    /// it yet. Picks take one presence check for all of them.
    async fn adopt_local_mcp(
        &self,
        state: &Arc<ModuleState>,
        params: AdoptLocal,
    ) -> Result<Value, ErrorBody> {
        // A local server is a program on this computer, so only this
        // computer's own desktop app may connect it: never a paired desktop,
        // a phone, an agent's scope or code program, or another computer.
        if !self.on_this_computers_app()? {
            return Err(RefusalCause::before_change(Why::OnlyOnThisComputer).error(
                ErrorBody::new(
                    "local_server_needs_this_computer",
                    "local servers can be added only from the desktop app on this computer",
                ),
            ));
        }
        if !crate::local_mcp::valid_server_digest(&params.server_digest) {
            return Err(invalid_server_digest());
        }
        let manifest = AddedLocalMcpManifest::new(&params.name, &params.server).map_err(invalid)?;
        let server = params.server.clone();
        self.store_work(state.store(), move |store| {
            match store
                .added_local_mcp_conflict(&server)
                .map_err(|error| store_read_failure(&error, true))?
            {
                Some(AddLocalMcpOutcome::Duplicate(id)) => Err(local_duplicate(id)),
                Some(AddLocalMcpOutcome::NameInUse(id)) => Err(name_in_use(id)),
                _ => Ok(()),
            }
        })
        .await?;
        let mut entry = self
            .read_reviewed_entry(state, &params.server, &params.server_digest)
            .await?;
        let fleet = catalog_consumer::EntorhinalFleet(
            state.runtime.catalog_consumer_connection_file.as_deref(),
        );
        let labels = catalog_consumer::picked_names(&fleet, &params.picks)
            .await
            .map_err(|refusal| refusal.app_error())?;
        let mut nonce = [0; 16];
        getrandom::fill(&mut nonce).map_err(|error| operation_failure(&error))?;
        let review_id = plexus_core::jcs::sha256_hex(&nonce);
        if !params.picks.is_empty() {
            let summary = local_summary(manifest.name(), entry.entry(), &labels);
            if !self.confirm(Method::AddMcp, "-", &[], &summary).await? {
                return Ok(json!({"outcome":"declined"}));
            }
            // The settings can change while the person answers.
            entry = self
                .read_reviewed_entry(state, &params.server, &params.server_digest)
                .await?;
        }
        let picks = PagePicks {
            picks: InstallPicks {
                review_id,
                agent_ids: params.picks,
            },
            place: self.press_place(),
        };
        let reviewed_digest = params.server_digest;
        let applied = self
            .write(state.store(), Method::AddMcp, move |store, _| {
                match store
                    .add_local_mcp(manifest, &entry, &reviewed_digest, picks, |package| {
                        plugin_capability_tag(package, 1)
                            .filter(|tag| plugin_package_for_tag(tag).as_deref() == Some(package))
                    })
                    .map_err(|error| store_failure(&error))?
                {
                    AddLocalMcpOutcome::Duplicate(id) => Err(local_duplicate(id)),
                    AddLocalMcpOutcome::NameInUse(id) => Err(name_in_use(id)),
                    AddLocalMcpOutcome::ServerChanged => {
                        Err(local_refusal(crate::local_mcp::SERVER_CHANGED))
                    }
                    AddLocalMcpOutcome::Added(applied) => Ok(applied),
                }
            })
            .await?;
        let id = applied.changed_connections[0].clone();
        blocking_section(|| refresh_tools(state, applied.changed_connections, true));
        plugin_access::publish_changes(state, &applied.pair_changes);
        Ok(json!({"connection_id":id,"state":"pending"}))
    }

    /// Read the adapter's entry of an added local server and record it, so the
    /// overview has it, and require the digest that the person's page showed.
    async fn present_program(
        &self,
        state: &Arc<ModuleState>,
        connection_id: &str,
        digest: &str,
    ) -> Result<PresentProgram, ErrorBody> {
        let store = Arc::clone(state.store());
        let (state, id, digest) = (
            Arc::clone(state),
            connection_id.to_owned(),
            digest.to_owned(),
        );
        self.store_work(&store, move |store| {
            let connection = operator_connection(store, &id, true)?;
            let local = || {
                store
                    .local_server(OPERATOR_OWNER, &id)
                    .map_err(|error| store_failure(&error))
            };
            let LocalServer::Record(record) = local()? else {
                return Err(not_local());
            };
            let settings =
                crate::local_mcp::present_entry(&state, &record.server).map_err(local_refusal)?;
            plexus_core::catalog::try_record_local_server_entry(
                store,
                OPERATOR_OWNER,
                &id,
                &settings,
            )
            .map_err(|error| {
                let body =
                    operation_failure(&format_args!("catalog store operation failed: {error}"));
                crate::app_causes::store_error(body, &error, StorePhase::Unproven)
            })?
            .ok_or_else(|| operation_failure(&plexus_core::CatalogError::Manifest))?;
            let entry = settings.entry().clone();
            if entry.server_digest != digest {
                return Err(local_refusal(crate::local_mcp::SERVER_CHANGED));
            }
            let LocalServer::Record(record) = local()? else {
                return Err(not_local());
            };
            Ok(PresentProgram {
                name: reviewed_manifest(store, &connection)?.name.clone(),
                entry,
                reviewed: record.reviewed(),
                agents: store
                    .added_server_agents(&id)
                    .map_err(|error| store_failure(&error))?,
            })
        })
        .await
    }

    /// Accept the changed program of a local server at the digest that the
    /// page showed, after one presence check. The server's connection, name,
    /// Fonsos, switched-off tools and "Don't allow" stay.
    pub(super) async fn accept_mcp_change(
        &self,
        state: &Arc<ModuleState>,
        params: AcceptChange,
    ) -> Result<Value, ErrorBody> {
        if !self.on_this_computers_app()? {
            return Err(tools::local_change_elsewhere());
        }
        let AcceptChange {
            connection_id,
            server_digest,
        } = params;
        if !crate::local_mcp::valid_server_digest(&server_digest) {
            return Err(invalid_server_digest());
        }
        let shown = self
            .present_program(state, &connection_id, &server_digest)
            .await?;
        if shown.reviewed {
            return Ok(json!({"outcome":"unchanged"}));
        }
        let fleet = catalog_consumer::EntorhinalFleet(
            state.runtime.catalog_consumer_connection_file.as_deref(),
        );
        let agents: Vec<_> = shown.agents.iter().map(String::as_str).collect();
        let known_agents = catalog_consumer::card_fleet_labels(&fleet, &agents).await;
        let labels: Vec<_> = known_agents.values().cloned().collect();
        let summary = change_summary(&shown.name, &shown.entry, &labels, agents.len());
        let names = self.removal_names(state, &connection_id, known_agents.clone());
        if !self
            .confirm(Method::AcceptMcpChange, &connection_id, &[], &summary)
            .await?
        {
            return Ok(json!({"outcome":"declined"}));
        }
        let place = self.press_place();
        let mut names = names.after_confirmation().await;
        names.agents.extend(known_agents);
        // The settings can change while the person answers.
        self.present_program(state, &connection_id, &server_digest)
            .await?;
        let id = connection_id.clone();
        let accepted = self
            .write(
                state.store(),
                Method::AcceptMcpChange,
                move |store, actor| {
                    store
                        .accept_local_server_change_with_history(
                            OPERATOR_OWNER,
                            &id,
                            &server_digest,
                            actor,
                            place.map(|place| (place, &names)),
                        )
                        .map_err(|error| store_failure(&error))
                },
            )
            .await?;
        match accepted {
            AcceptLocalChange::Missing => Err(unknown_connection(false)),
            AcceptLocalChange::ServerChanged => {
                Err(local_refusal(crate::local_mcp::SERVER_CHANGED))
            }
            AcceptLocalChange::Unchanged => Ok(json!({"outcome":"unchanged"})),
            AcceptLocalChange::Accepted => {
                blocking_section(|| refresh_tools(state, vec![connection_id.clone()], true));
                after_add(state, connection_id, false);
                Ok(json!({"outcome":"accepted"}))
            }
        }
    }

    async fn add_mcp(&self, state: &Arc<ModuleState>, params: Add) -> Result<Value, ErrorBody> {
        let auth = match (
            &params.auth,
            params.header_name.as_deref(),
            params.credential_id.as_deref(),
        ) {
            (Auth::None, None, None) => McpAuth::None,
            (Auth::Oauth, None, None) => McpAuth::Oauth,
            (Auth::Key, Some(header_name), Some(id))
                if id.starts_with("apikey:") && valid_credential_id(id) =>
            {
                McpAuth::Key { header_name }
            }
            (Auth::Key, _, _) => {
                return Err(invalid(
                    "key auth requires header_name and a well-formed API key credential_id",
                ))
            }
            _ => {
                return Err(invalid(
                    "header_name and credential_id are only accepted with key auth",
                ))
            }
        };
        let manifest = AddedMcpManifest::new(&params.name, &params.url, auth).map_err(invalid)?;
        if let (Auth::Key, Some(id)) = (&params.auth, params.credential_id.as_deref()) {
            if !mcp_remote_key_matches_url(id, &params.url) {
                return Err(invalid_mcp_key());
            }
        }
        let url = params.url;
        self.store_work(state.store(), move |store| {
            if let Some(id) = store
                .added_mcp_duplicate(&url)
                .map_err(|error| store_read_failure(&error, true))?
            {
                return Err(duplicate(id));
            }
            Ok(())
        })
        .await?;
        let fleet = catalog_consumer::EntorhinalFleet(
            state.runtime.catalog_consumer_connection_file.as_deref(),
        );
        let labels = catalog_consumer::picked_names(&fleet, &params.picks)
            .await
            .map_err(|refusal| refusal.app_error())?;
        let key = params.credential_id;
        self.check_mcp_key(state, key.clone()).await?;
        let mut nonce = [0; 16];
        getrandom::fill(&mut nonce).map_err(|error| operation_failure(&error))?;
        let review_id = plexus_core::jcs::sha256_hex(&nonce);
        if !self
            .confirm(Method::AddMcp, "-", &[], &add_summary(&manifest, &labels))
            .await?
        {
            return Ok(json!({"outcome":"declined"}));
        }
        self.check_mcp_key(state, key.clone()).await?;
        let waiting_for_auth = matches!(params.auth, Auth::Oauth);
        let picks = PagePicks {
            picks: InstallPicks {
                review_id,
                agent_ids: params.picks,
            },
            place: self.press_place(),
        };
        let applied = self
            .write(state.store(), Method::AddMcp, move |store, _| {
                match store
                    .add_mcp(manifest, key.as_deref(), picks, |package| {
                        plugin_capability_tag(package, 1)
                            .filter(|tag| plugin_package_for_tag(tag).as_deref() == Some(package))
                    })
                    .map_err(|error| store_failure(&error))?
                {
                    AddMcpOutcome::Duplicate(id) => Err(duplicate(id)),
                    AddMcpOutcome::Added(applied) => Ok(applied),
                }
            })
            .await?;
        let id = applied.changed_connections[0].clone();
        blocking_section(|| refresh_tools(state, applied.changed_connections, true));
        plugin_access::publish_changes(state, &applied.pair_changes);
        Ok(
            json!({"connection_id":id,"state":if waiting_for_auth { "auth_required" } else { "pending" }}),
        )
    }

    async fn check_mcp_key(
        &self,
        state: &ModuleState,
        key: Option<String>,
    ) -> Result<(), ErrorBody> {
        let Some(id) = key else { return Ok(()) };
        let unavailable = |causes: Option<&cortexkit_causes::Causes>| {
            RefusalCause::before_change(Why::KeysUnavailable).error_from(
                ErrorBody::new(
                    "credential_unresolved",
                    "the scoped vault key list is unavailable",
                ),
                causes.map(|causes| (causes, plexus_core::credentials::CLAUSTRUM_MODULE_ID)),
            )
        };
        let peer = state
            .runtime
            .vault_peer
            .clone()
            .ok_or_else(|| unavailable(None))?;
        self.store_work(state.store(), move |_| {
            let why = match scoped_key_is_listed(peer.as_ref(), &id) {
                Ok(ScopedKey::Active) => return Ok(()),
                Ok(ScopedKey::Missing) => Why::KeyGone,
                Ok(ScopedKey::NotGranted) => Why::KeysNotAllowed,
                Err(causes) => return Err(unavailable(causes.as_ref())),
            };
            Err(RefusalCause::before_change(why).error(invalid(
                "credential_id is not an active API key listed for Service Connections",
            )))
        })
        .await
    }

    pub(super) async fn remove_mcp(
        &self,
        state: &ModuleState,
        params: Remove,
    ) -> Result<Value, ErrorBody> {
        let id = params.connection_id;
        let target = self
            .store_work(state.store(), move |store| {
                store
                    .added_mcp_target(&id)
                    .map_err(|error| store_read_failure(&error, true))?
                    .ok_or_else(not_added)
            })
            .await?;
        let summary = format!(
            "Remove the MCP server “{}” and revoke its permissions",
            target.name
        );
        let names = self.removal_names(state, &target.install.connection_id, BTreeMap::new());
        if !self
            .confirm(
                Method::RemoveMcp,
                &target.install.connection_id,
                &[],
                &summary,
            )
            .await?
        {
            return Ok(json!({"outcome":"declined"}));
        }
        let place = self.press_place();
        let names = names.after_confirmation().await;
        let applied = self
            .write(state.store(), Method::RemoveMcp, move |store, actor| {
                store
                    .remove_mcp_with_history(
                        &target,
                        actor.principal,
                        place.map(|place| (place, &names)),
                    )
                    .map_err(|error| store_failure(&error))?
                    .ok_or_else(not_added)
            })
            .await?;
        blocking_section(|| refresh_tools(state, applied.changed_connections, true));
        plugin_access::publish_changes(state, &applied.pair_changes);
        Ok(json!({"outcome":"removed"}))
    }
}

#[cfg(test)]
mod tests {
    use super::mcp_remote_key_matches_url;
    use plexus_core::credentials::valid_credential_id;

    fn sample() -> serde_json::Value {
        let bytes = include_bytes!(
            "../../../plexus-core/tests/fixtures/vault-wire/mcp-remote-key-v1/mcp-remote-key.json"
        );
        assert_eq!(
            plexus_core::jcs::sha256_hex(bytes),
            "dd47999690a637f448886204b41226784f5afffdcdedf38e6a4957ff4cc0dee0"
        );
        serde_json::from_slice(bytes).unwrap()
    }

    #[test]
    fn sample_id_grammar_matches_and_bad_labels_are_refused_where_they_apply() {
        let sample = sample();
        // The sample id is a well-formed vault id whose label is one host plus
        // 8 lowercase hex digits.
        let name = sample["apikey.create"]["name"].as_str().unwrap();
        assert_eq!(name, "mcp-remote:example.com-0123abcd");
        let id = format!("apikey:{name}");
        assert!(valid_credential_id(&id));
        let (host, hash) = name
            .strip_prefix("mcp-remote:")
            .unwrap()
            .rsplit_once('-')
            .unwrap();
        assert!(!host.is_empty() && host.len() <= 55);
        assert!(
            host.bytes().all(|byte| matches!(
                byte,
                b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' | b'.' | b'_' | b'-'
            )),
            "{host}"
        );
        assert_eq!(hash.len(), 8);
        assert!(hash.bytes().all(|byte| byte.is_ascii_hexdigit()));
        // The address check covers the exact `url` string. A correctly
        // suffixed key for the known address passes; any other suffix fails.
        let url = "https://192.168.10.8/mcp";
        let good = format!(
            "apikey:mcp-remote:192.168.10.8-{}",
            &plexus_core::jcs::sha256_hex(url.as_bytes())[..8]
        );
        assert!(mcp_remote_key_matches_url(&good, url));
        assert!(!mcp_remote_key_matches_url(&id, url));
        assert!(!mcp_remote_key_matches_url("apikey:team-docs", url));
        assert!(!mcp_remote_key_matches_url("apikey:mcp-remote", url));
        assert!(!mcp_remote_key_matches_url(
            &good.replace(
                &plexus_core::jcs::sha256_hex(url.as_bytes())[..8],
                "477e0ad"
            ),
            url
        ));
        assert!(!mcp_remote_key_matches_url(
            &good.replace("477e0add", "477E0ADD"),
            url
        ));
        // The hash of the address with another server's host in front.
        for host in ["docs.example.test", "192.168.10.80", "a-192.168.10.8", ""] {
            assert!(
                !mcp_remote_key_matches_url(&good.replace("192.168.10.8", host), url),
                "{host}"
            );
        }
        // The names that the desktop app makes, worked out apart from this code.
        for (url, label) in [
            (
                "https://Docs.Example.test:443/MCP?team=dev",
                "docs.example.test-7c95f1ba",
            ),
            ("http://[::1]:8080/mcp", "---1--3d1c1798"),
            (
                "https://bbbbbbbbbbbbbbbbbbbbbbbbbbbbbb.cccccccccccccccccccccccccccccc.test/MCP",
                "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbb.cccccccccccccccccccccccc-45708bfe",
            ),
        ] {
            let id = format!("apikey:mcp-remote:{label}");
            assert!(mcp_remote_key_matches_url(&id, url), "{url}");
        }
        // The vault pins the bad-label refusals; the address check refuses
        // the ones that change the prefix or the suffix.
        let refusals = sample["apikey.create"]["refusals"].as_object().unwrap();
        assert_eq!(refusals.len(), 5);
        for (case, expected) in [
            ("colon_in_label", "mcp-remote:example:com-0123abcd"),
            (
                "long_host",
                "mcp-remote:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-0123abcd",
            ),
            ("missing_label", "mcp-remote"),
            ("short_hash", "mcp-remote:example.com-0123abc"),
            ("uppercase_hash", "mcp-remote:example.com-0123ABCd"),
        ] {
            let entry = &refusals[case];
            assert_eq!(entry["name"], expected, "{case}");
            assert_eq!(
                entry["reply"]["body"]["result"]["error"]["code"], "invalid_name",
                "{case}"
            );
        }
        // A bare `mcp-remote` name carries no label, so it never matches.
        assert!(!mcp_remote_key_matches_url("apikey:mcp-remote", url));
    }
}
