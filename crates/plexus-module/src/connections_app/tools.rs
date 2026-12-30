use super::*;
use plexus_core::storage::catalog_plugins::{LocalServer, LocalServerRecord};
use plexus_core::storage::{
    connection_display_name, ServerToolRow, ServerToolsListing, ToolChoice, ToolChoiceLabel,
    ToolRefusal, ToolRevision,
};

const MAX_APPROVAL_TOOLS: usize = 1024;
/// The rest of what the daemon delivers is for the envelope of the reply.
const MAX_LISTING_BYTES: usize = subc_protocol::MAX_DELIVERED_FRAME_LEN - 64 * 1024;
/// How a question ends that lowers a tool's label from "destructive" to "write".
const LOWERED: &str = " as one that changes data, no longer as destructive";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ListTools {
    connection_id: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ApproveTools {
    connection_id: String,
    tools: Vec<ToolRevision>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct SetTool {
    connection_id: String,
    tool: String,
    off: Option<bool>,
    label: Option<ToolChoiceLabel>,
    revision: Option<String>,
}

pub(super) fn decode_named<T: serde::de::DeserializeOwned>(value: Value) -> Result<T, ErrorBody> {
    serde_json::from_value(value).map_err(|error| invalid(&error.to_string()))
}

fn refuse(refusal: ToolRefusal) -> ErrorBody {
    match refusal {
        ToolRefusal::UnknownConnection => unknown_connection(true),
        ToolRefusal::NotServerListed => ErrorBody::new(
            "tools_not_from_server",
            "this connection does not list tools from its server",
        ),
        ToolRefusal::UnknownTool(name) => {
            let body = named(
                "unknown_tool",
                "the server does not list this tool",
                name.clone(),
            );
            RefusalCause::before_change(Why::ToolGone { tool: name }).error(body)
        }
        ToolRefusal::NotHeld(name) => {
            RefusalCause::before_change(Why::ChangedMeanwhile).error(named(
                "tool_not_held",
                "this revision of the tool is not held",
                name,
            ))
        }
        ToolRefusal::RevisionChanged(name) => {
            RefusalCause::before_change(Why::ToolChanged { tool: name.clone() }).error(named(
                "tool_revision_changed",
                "the tool changed; read its current revision",
                name,
            ))
        }
        ToolRefusal::CredentialReturning(name) => RefusalCause::before_change(
            Why::ToolReturnsSecrets { tool: name.clone() },
        )
        .error(named(
            "credential_returning_tool",
            "tools that return credentials cannot be approved",
            name,
        )),
        ToolRefusal::LocalChangeNeedsThisComputer => local_change_elsewhere(),
    }
}

pub(super) fn local_change_elsewhere() -> ErrorBody {
    RefusalCause::before_change(Why::OnlyOnThisComputer).error(ErrorBody::new(
        "local_server_needs_this_computer",
        "a changed local program can be accepted only from the desktop app on this computer",
    ))
}

#[derive(Default)]
struct LabelCounts([usize; 4]);

impl LabelCounts {
    fn add(&mut self, label: &str) {
        self.0[match label {
            "read" => 0,
            "write" => 1,
            "destructive" => 2,
            _ => 3,
        }] += 1;
    }

    // A long list of names would hide what most of the tools can do. Keep
    // the total and risk breakdown in the plain question for a large batch.
    fn approval_question(&self, name: &str) -> Question {
        let count = self.0.iter().sum::<usize>();
        let head = format!("Approve {count} tools on ");
        let description = self
            .0
            .into_iter()
            .zip(["read only", "changes data", "destructive", "not labelled"])
            .filter(|(count, _)| *count != 0)
            .map(|(count, label)| format!("{count} {label}"))
            .collect::<Vec<_>>()
            .join(", ");
        Question::plain(crate::loosening::fit(
            &head,
            name,
            &format!(": {description}"),
        ))
    }
}

fn local_change_summary(plugin: String, record: &LocalServerRecord, count: u64) -> Question {
    QuestionPhrase::AcceptProgramAndTools {
        plugin,
        command: crate::local_mcp::program_line(&record.command, &record.args),
        count,
    }
    .into()
}

fn read_would_skip_asking(store: &PlexusStore, connection: &str, tool: &str) -> bool {
    store
        .list_policies(OPERATOR_OWNER, Some(connection))
        .is_ok_and(|rows| {
            let live = |selector| {
                rows.iter()
                    .find(|row| row.action_selector == selector && row.state != "expired")
            };
            live(tool)
                .or_else(|| live("*"))
                .is_none_or(|policy| policy.effect == "allow")
        })
}

fn named(code: &str, message: &str, name: String) -> ErrorBody {
    ErrorBody::new(code, message).with_detail(json!({"tool": name}))
}

fn rows(store: &PlexusStore, connection: &str) -> Result<Vec<ServerToolRow>, ErrorBody> {
    store
        .server_tools(OPERATOR_OWNER, connection)
        .map_err(|error| store_read_failure(&error, true))?
        .map_err(refuse)
}

/// Shorten the texts of a server that says so much about its tools that the daemon
/// couldn't deliver the page. All get the same length, so that a person can still
/// tell the tools apart. What Fonsos read stays whole.
fn shorten_texts(listing: &mut ServerToolsListing, limit: usize) {
    for most in [2_000, 500, 100, 0] {
        if crate::replies::json_fits(&listing, limit) {
            return;
        }
        for row in &mut listing.tools {
            // Some servers send their description as the title.
            shorten(&mut row.title, most.max(100));
            if let Some(description) = &mut row.description {
                shorten(description, most);
            }
        }
    }
}

fn shorten(text: &mut String, most: usize) {
    if let (kept, true) = plexus_core::text::prefix_within_chars(text, most) {
        *text = format!("{}\u{2026}", kept.trim_end());
    }
}

impl Request {
    pub(super) async fn list_tools(
        &self,
        state: &ModuleState,
        params: ListTools,
    ) -> Result<Value, ErrorBody> {
        let connection = params.connection_id.clone();
        let mut listing = self
            .store_work(state.store(), move |store| {
                store
                    .server_tools_listing(OPERATOR_OWNER, &params.connection_id)
                    .map_err(|error| store_failure(&error))?
                    .map_err(|why| match why {
                        ToolRefusal::UnknownConnection => unknown_connection(false),
                        other => refuse(other),
                    })
            })
            .await?;
        crate::health_probes::page_opened(state, OPERATOR_OWNER, &connection);
        let plugins = blocking_section(|| state.runtime.plugin_tools.refresh(state.store()));
        if let Some(left_out) = plugins.left_out().get(&connection) {
            for row in &mut listing.tools {
                row.not_offered = left_out.get(&row.name).map(|tool| tool.reason.code());
            }
        }
        shorten_texts(&mut listing, MAX_LISTING_BYTES);
        Ok(json!(listing))
    }

    pub(super) async fn approve_tools(
        &self,
        state: &Arc<ModuleState>,
        params: ApproveTools,
    ) -> Result<Value, ErrorBody> {
        let on_this_computer = self.on_this_computers_app()?;
        if params.tools.is_empty() {
            return Err(invalid("tools must list at least one tool"));
        }
        if params.tools.len() > MAX_APPROVAL_TOOLS {
            return Err(invalid(&format!(
                "tools must list at most {MAX_APPROVAL_TOOLS} tools"
            )));
        }
        let (params, summary, accepts_change) = self
            .store_work(state.store(), move |store| {
                let rows = rows(store, &params.connection_id)?;
                let by_name: BTreeMap<_, _> =
                    rows.iter().map(|row| (row.name.as_str(), row)).collect();
                let mut names = BTreeSet::new();
                let mut counts = LabelCounts::default();
                let mut any_held = false;
                for entry in &params.tools {
                    if !names.insert(&entry.name) {
                        return Err(invalid("tools must not repeat a name"));
                    }
                    let row = by_name
                        .get(entry.name.as_str())
                        .ok_or_else(|| refuse(ToolRefusal::UnknownTool(entry.name.clone())))?;
                    if row.held_reason.as_deref() == Some("credential_returning_tool") {
                        return Err(refuse(ToolRefusal::CredentialReturning(entry.name.clone())));
                    }
                    if row.revision != entry.revision {
                        return Err(refuse(
                            if row.status == "held" || row.held_reason.is_some() {
                                ToolRefusal::RevisionChanged(entry.name.clone())
                            } else {
                                ToolRefusal::NotHeld(entry.name.clone())
                            },
                        ));
                    }
                    any_held |= row.status == "held";
                    counts.add(&row.label);
                }
                // Activating a held tool of a local server whose settings
                // changed accepts the changed program.
                let change = match store
                    .local_server(OPERATOR_OWNER, &params.connection_id)
                    .map_err(|error| store_read_failure(&error, true))?
                {
                    LocalServer::Record(record) if any_held && !record.reviewed() => Some(record),
                    _ => None,
                };
                let connection = operator_connection(store, &params.connection_id, true)?;
                let manifest = reviewed_manifest_for(store, &connection, true)?;
                let name = connection_display_name(&connection.app_key, Some(&manifest.name));
                let summary = match &change {
                    Some(record) => local_change_summary(name, record, names.len() as u64),
                    None if names.len() > plexus_core::card_words::MAX_LISTED => {
                        counts.approval_question(&name)
                    }
                    None => QuestionPhrase::ApproveTools {
                        plugin: name,
                        tools: plexus_core::card_words::Names::all(
                            names.into_iter().cloned().collect(),
                        ),
                    }
                    .into(),
                };
                Ok((params, summary, change.is_some()))
            })
            .await?;
        if accepts_change && !on_this_computer {
            return Err(local_change_elsewhere());
        }
        let names: Vec<_> = params.tools.iter().map(|tool| tool.name.as_str()).collect();
        if !self
            .confirm(
                Method::ApproveTools,
                &params.connection_id,
                &names,
                &summary,
            )
            .await?
        {
            return Ok(json!({"outcome":"declined"}));
        }
        let connection_id = params.connection_id.clone();
        let (reply, unlisted_program) = self
            .write(state.store(), Method::ApproveTools, move |store, _actor| {
                store
                    .approve_server_tools_as(
                        OPERATOR_OWNER,
                        &params.connection_id,
                        &params.tools,
                        on_this_computer,
                    )
                    .map_err(|error| {
                        store_failure_at(
                            &error,
                            if on_this_computer {
                                StorePhase::Unproven
                            } else {
                                StorePhase::SingleTransaction
                            },
                        )
                    })?
                    .map_err(refuse)?;
                // The approval is saved. If these reads fail, the next regular
                // list decides about the tools.
                let local = store.local_server(OPERATOR_OWNER, &params.connection_id);
                let unlisted_program = matches!(local, Ok(LocalServer::Record(_)))
                    && store
                        .waits_for_first_tool_list(OPERATOR_OWNER, &params.connection_id)
                        .unwrap_or(false);
                let names = params
                    .tools
                    .into_iter()
                    .map(|entry| entry.name)
                    .collect::<Vec<_>>();
                Ok((
                    json!({"outcome":"approved", "tools":names}),
                    unlisted_program,
                ))
            })
            .await?;
        if unlisted_program {
            // The approved tools stay held until the program's own list has
            // been read, so read it now. Each failed list makes the wait until
            // the next one longer. The lists that failed before this approval
            // must not delay the ones after it, so forget them.
            state
                .runtime
                .probe_waits
                .forget(OPERATOR_OWNER, &connection_id);
            super::added_mcp::after_add(state, connection_id, false);
        }
        Ok(reply)
    }

    pub(super) async fn set_tool(
        &self,
        state: &ModuleState,
        params: SetTool,
    ) -> Result<Value, ErrorBody> {
        if params.off.is_none() && params.label.is_none() {
            return Err(invalid("off or label is required"));
        }
        let read = params.label == Some(ToolChoiceLabel::Read);
        let write = params.label == Some(ToolChoiceLabel::Write);
        let enabling = params.off == Some(false);
        if read || write || enabling {
            let (params, summary) = self
                .store_work(state.store(), move |store| {
                    let mut params = params;
                    let row = rows(store, &params.connection_id)?
                        .into_iter()
                        .find(|row| row.name == params.tool)
                        .ok_or_else(|| refuse(ToolRefusal::UnknownTool(params.tool.clone())))?;
                    // A destructive tool asks each time and can't be allowed, so
                    // the label "write" lifts something only there.
                    let lowers = write && row.label == "destructive";
                    if !(read || enabling || lowers) {
                        // The store takes a revision as the person's agreement.
                        params.revision = None;
                        return Ok((params, None));
                    }
                    let revision = match &params.revision {
                        Some(revision) => revision,
                        None if read || enabling => {
                            return Err(invalid("revision is required"));
                        }
                        // Apps may send this label without a revision.
                        None => &row.revision,
                    };
                    if row.revision != *revision {
                        return Err(refuse(ToolRefusal::RevisionChanged(params.tool.clone())));
                    }
                    params.revision = Some(row.revision.clone());
                    let (verb, tail) = match (read, enabling, lowers) {
                        (true, true, _) => ("Re-enable and mark as read", ""),
                        (true, false, _) => ("Mark as read", ""),
                        (false, true, false) => ("Re-enable", ""),
                        (false, true, true) => ("Re-enable", LOWERED),
                        (false, false, _) => ("Treat", LOWERED),
                    };
                    let connection = operator_connection(store, &params.connection_id, true)?;
                    let manifest = reviewed_manifest_for(store, &connection, true)?;
                    let name = connection_display_name(&connection.app_key, Some(&manifest.name));
                    let plugin = confirmation_plugin(store, &connection, name.clone());
                    let tool = plexus_core::text::short_title(Some(&row.title))
                        .unwrap_or(&row.name)
                        .to_owned();
                    let summary = match (read, enabling, lowers) {
                        (true, true, _) if row.status == "off" => {
                            QuestionPhrase::TurnOnAndMarkRead { tool, plugin }.into()
                        }
                        (true, false, _)
                            if params.off != Some(true)
                                && row.status == "active"
                                && read_would_skip_asking(
                                    store,
                                    &params.connection_id,
                                    &row.name,
                                ) =>
                        {
                            QuestionPhrase::MarkRead { tool, plugin }.into()
                        }
                        (false, true, false) if row.status == "off" => {
                            QuestionPhrase::TurnOnTool { tool, plugin }.into()
                        }
                        _ => Question::plain(crate::loosening::fit(
                            &format!("{verb} tool "),
                            &format!("{:?} on {name:?}", params.tool),
                            tail,
                        )),
                    };
                    Ok((params, Some(summary)))
                })
                .await?;
            let Some(summary) = summary else {
                return self.write_tool(state, params).await;
            };
            if !self
                .confirm(
                    Method::SetTool,
                    &params.connection_id,
                    &[&params.tool],
                    &summary,
                )
                .await?
            {
                return Ok(json!({"outcome":"declined"}));
            }
            return self.write_tool(state, params).await;
        }
        self.write_tool(state, params).await
    }

    async fn write_tool(&self, state: &ModuleState, params: SetTool) -> Result<Value, ErrorBody> {
        self.write(state.store(), Method::SetTool, move |store, actor| {
            store
                .set_server_tool(
                    OPERATOR_OWNER,
                    &params.connection_id,
                    ToolChoice {
                        name: &params.tool,
                        off: params.off,
                        label: params.label,
                        revision: params.revision.as_deref(),
                    },
                    actor.principal,
                )
                .map_err(|error| store_failure(&error))?
                .map_err(refuse)?;
            Ok(json!({"outcome":"updated","tool":params.tool}))
        })
        .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn local_approval_cuts_the_name_not_the_program_or_tool_count() {
        let record = LocalServerRecord {
            server: "demo".into(),
            command: "demo-mcp".into(),
            args: vec!["--project=demo".into()],
            server_digest: "seen".into(),
            reviewed_digest: "previous".into(),
        };
        let question = local_change_summary("Long name ".repeat(30), &record, 3);
        assert!(question.words.is_none());
        let summary = question.summary;
        assert!(operator_confirmation::valid_summary(&summary));
        assert_eq!(summary.chars().count(), 200);
        assert!(
            summary.ends_with("…” (demo-mcp --project=demo) and approve 3 tools"),
            "{summary}"
        );
    }
}
