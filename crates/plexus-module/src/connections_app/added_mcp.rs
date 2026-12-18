use super::*;
use crate::catalog_consumer::activation::{
    discover_added, refresh_tools, vault::scoped_key_is_listed,
};
use cortexkit_role_tool_provider::{plugin_capability_tag, plugin_package_for_tag};
use plexus_core::credentials::valid_credential_id;
use plexus_core::storage::catalog_plugins::{
    AddLocalMcpOutcome, AddMcpOutcome, AddedLocalMcpManifest, AddedMcpManifest, InstallPicks,
    McpAuth,
};
use plexus_core::LocalServerEntry;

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
    match refusal.detail() {
        Some(detail) => body.with_detail(detail),
        None => body,
    }
}

fn local_duplicate(id: String) -> ErrorBody {
    ErrorBody::new(
        "server_already_added",
        "this local server was already added",
    )
    .with_detail(json!({"connection_id":id}))
}

fn name_in_use(id: String) -> ErrorBody {
    ErrorBody::new(
        "server_name_in_use",
        "another added server already uses this name",
    )
    .with_detail(json!({"connection_id":id}))
}

/// The presence check for picks names the program they will be able to use.
fn local_summary(name: &str, entry: &LocalServerEntry, labels: &[String]) -> String {
    let line = std::iter::once(entry.command.as_str())
        .chain(entry.args.iter().map(String::as_str))
        .collect::<Vec<_>>()
        .join(" ");
    let program = bounded_label(&line, 72).unwrap_or_default();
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
    ErrorBody::new(
        "server_already_added",
        "this exact server address was already added",
    )
    .with_detail(json!({"connection_id":id}))
}

fn not_added() -> ErrorBody {
    ErrorBody::new(
        "not_added_server",
        "this connection is not an added MCP server",
    )
}

// The desktop creates one header key per remote server as
// `apikey:mcp-remote:<sanitized host>-<address hash>`, where the hash is the
// first 8 lowercase hex digits of the SHA-256 of the exact `url` string. The
// vault only lists that service in the connector group Service Connections
// can read, so an `add_mcp` key must name the server it will be sent to.
const MCP_REMOTE_KEY_PREFIX: &str = "apikey:mcp-remote:";

fn mcp_remote_key_matches_url(id: &str, url: &str) -> bool {
    let Some(label) = id.strip_prefix(MCP_REMOTE_KEY_PREFIX) else {
        return false;
    };
    let digest = plexus_core::jcs::sha256_hex(url.as_bytes());
    let Some(expected) = digest.get(..8) else {
        return false;
    };
    label.ends_with(&format!("-{expected}"))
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
    fn on_this_computers_app(&self) -> Result<bool, ErrorBody> {
        let binding = self
            .bindings
            .binding(self.route.channel, self.route.epoch)
            .map_err(|error| store_failure(&error))?;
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
    ) -> Result<LocalServerEntry, ErrorBody> {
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
            return Err(ErrorBody::new(
                "local_server_needs_this_computer",
                "local servers can be added only from the desktop app on this computer",
            ));
        }
        if !crate::local_mcp::valid_server_digest(&params.server_digest) {
            return Err(invalid(
                "server_digest must be a lowercase SHA-256 hex digest",
            ));
        }
        let manifest = AddedLocalMcpManifest::new(&params.name, &params.server).map_err(invalid)?;
        let server = params.server.clone();
        self.store_work(state.store(), move |store| {
            match store
                .added_local_mcp_conflict(&server)
                .map_err(|error| store_failure(&error))?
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
            .map_err(|refusal| ErrorBody::new(refusal.code, &refusal.detail))?;
        let mut nonce = [0; 16];
        getrandom::fill(&mut nonce).map_err(|error| store_failure(&error))?;
        let review_id = plexus_core::jcs::sha256_hex(&nonce);
        if !params.picks.is_empty() {
            let summary = local_summary(manifest.name(), &entry, &labels);
            if !self.confirm(Method::AddMcp, "-", &[], &summary).await? {
                return Ok(json!({"outcome":"declined"}));
            }
            // The settings can change while the person answers.
            entry = self
                .read_reviewed_entry(state, &params.server, &params.server_digest)
                .await?;
        }
        let picks = InstallPicks {
            review_id,
            agent_ids: params.picks,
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
                .map_err(|error| store_failure(&error))?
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
            .map_err(|refusal| ErrorBody::new(refusal.code, &refusal.detail))?;
        let key = params.credential_id;
        self.check_mcp_key(state, key.clone()).await?;
        let mut nonce = [0; 16];
        getrandom::fill(&mut nonce).map_err(|error| store_failure(&error))?;
        let review_id = plexus_core::jcs::sha256_hex(&nonce);
        if !self
            .confirm(Method::AddMcp, "-", &[], &add_summary(&manifest, &labels))
            .await?
        {
            return Ok(json!({"outcome":"declined"}));
        }
        self.check_mcp_key(state, key.clone()).await?;
        let waiting_for_auth = matches!(params.auth, Auth::Oauth);
        let picks = InstallPicks {
            review_id,
            agent_ids: params.picks,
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
        let unavailable = || {
            ErrorBody::new(
                "credential_unresolved",
                "the scoped vault key list is unavailable",
            )
        };
        let peer = state.runtime.vault_peer.clone().ok_or_else(unavailable)?;
        self.store_work(state.store(), move |_| {
            if !scoped_key_is_listed(peer.as_ref(), &id).map_err(|_| unavailable())? {
                return Err(invalid(
                    "credential_id is not an active API key listed for Service Connections",
                ));
            }
            Ok(())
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
                    .map_err(|error| store_failure(&error))?
                    .ok_or_else(not_added)
            })
            .await?;
        let summary = format!(
            "Remove the MCP server “{}” and revoke its permissions",
            target.name
        );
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
        let applied = self
            .write(state.store(), Method::RemoveMcp, move |store, actor| {
                store
                    .remove_mcp(&target, actor.principal)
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
