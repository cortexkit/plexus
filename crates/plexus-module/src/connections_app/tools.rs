use super::*;
use plexus_core::storage::catalog_plugins::{LocalServer, LocalServerRecord};
use plexus_core::storage::{ServerToolRow, ToolChoice, ToolChoiceLabel, ToolRefusal, ToolRevision};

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
        ToolRefusal::UnknownConnection => unknown_connection(),
        ToolRefusal::NotServerListed => ErrorBody::new(
            "tools_not_from_server",
            "this connection does not list tools from its server",
        ),
        ToolRefusal::UnknownTool(name) => {
            named("unknown_tool", "the server does not list this tool", name)
        }
        ToolRefusal::NotHeld(name) => named(
            "tool_not_held",
            "this revision of the tool is not held",
            name,
        ),
        ToolRefusal::RevisionChanged(name) => named(
            "tool_revision_changed",
            "the tool changed; read its current revision",
            name,
        ),
        ToolRefusal::CredentialReturning(name) => named(
            "credential_returning_tool",
            "tools that return credentials cannot be approved",
            name,
        ),
        ToolRefusal::LocalChangeNeedsThisComputer => local_change_elsewhere(),
    }
}

fn local_change_elsewhere() -> ErrorBody {
    ErrorBody::new(
        "local_server_needs_this_computer",
        "a changed local program can be accepted only from the desktop app on this computer",
    )
}

/// The presence check for an approval that accepts a changed local program
/// names that program, as the adopt summary does.
fn local_change_summary(
    name: &str,
    record: &LocalServerRecord,
    tools: &str,
    count: usize,
) -> String {
    let program = crate::local_mcp::program_line(&record.command, &record.args);
    let head =
        format!("Accept the changed local program \u{201c}{name}\u{201d} ({program}) and approve");
    let summary = format!("{head} {tools}");
    if summary.chars().count() <= 200 {
        summary
    } else {
        format!("{head} {count} tools")
    }
}

fn named(code: &str, message: &str, name: String) -> ErrorBody {
    ErrorBody::new(code, message).with_detail(json!({"tool": name}))
}

fn rows(store: &PlexusStore, connection: &str) -> Result<Vec<ServerToolRow>, ErrorBody> {
    store
        .server_tools(OPERATOR_OWNER, connection)
        .map_err(|error| store_failure(&error))?
        .map_err(refuse)
}

impl Request {
    pub(super) async fn list_tools(
        &self,
        state: &ModuleState,
        params: ListTools,
    ) -> Result<Value, ErrorBody> {
        let listing = self
            .store_work(state.store(), move |store| {
                store
                    .server_tools_listing(OPERATOR_OWNER, &params.connection_id)
                    .map_err(|error| store_failure(&error))?
                    .map_err(refuse)
            })
            .await?;
        Ok(json!(listing))
    }

    pub(super) async fn approve_tools(
        &self,
        state: &ModuleState,
        params: ApproveTools,
    ) -> Result<Value, ErrorBody> {
        let on_this_computer = self.on_this_computers_app()?;
        let (params, summary, accepts_change) = self
            .store_work(state.store(), move |store| {
                if params.tools.is_empty() {
                    return Err(invalid("tools must list at least one tool"));
                }
                let rows = rows(store, &params.connection_id)?;
                let mut names = BTreeSet::new();
                let mut any_held = false;
                for entry in &params.tools {
                    if !names.insert(&entry.name) {
                        return Err(invalid("tools must not repeat a name"));
                    }
                    let row = rows
                        .iter()
                        .find(|row| row.name == entry.name)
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
                }
                // Activating a held tool of a local server whose settings
                // changed accepts the changed program.
                let change = match store
                    .local_server(OPERATOR_OWNER, &params.connection_id)
                    .map_err(|error| store_failure(&error))?
                {
                    LocalServer::Record(record) if any_held && !record.reviewed() => Some(record),
                    _ => None,
                };
                let names = names
                    .into_iter()
                    .map(|name| format!("{name:?}"))
                    .collect::<Vec<_>>()
                    .join(", ");
                let summary = match &change {
                    Some(record) => {
                        let name = reviewed_manifest(
                            store,
                            &operator_connection(store, &params.connection_id)?,
                        )?
                        .name
                        .clone();
                        local_change_summary(&name, record, &names, params.tools.len())
                    }
                    None => format!("Approve tools {names} on {:?}", params.connection_id),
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
        self.write(state.store(), Method::ApproveTools, move |store, _actor| {
            store
                .approve_server_tools_as(
                    OPERATOR_OWNER,
                    &params.connection_id,
                    &params.tools,
                    on_this_computer,
                )
                .map_err(|error| store_failure(&error))?
                .map_err(refuse)?;
            let names = params
                .tools
                .into_iter()
                .map(|entry| entry.name)
                .collect::<Vec<_>>();
            Ok(json!({"outcome":"approved", "tools":names}))
        })
        .await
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
        let enabling = params.off == Some(false);
        if read || enabling {
            let (params, summary) = self
                .store_work(state.store(), move |store| {
                    let revision = params
                        .revision
                        .as_deref()
                        .ok_or_else(|| invalid("revision is required"))?;
                    let row = rows(store, &params.connection_id)?
                        .into_iter()
                        .find(|row| row.name == params.tool)
                        .ok_or_else(|| refuse(ToolRefusal::UnknownTool(params.tool.clone())))?;
                    if row.revision != revision {
                        return Err(refuse(ToolRefusal::RevisionChanged(params.tool.clone())));
                    }
                    let verb = match (read, enabling) {
                        (true, true) => "Re-enable and mark as read",
                        (false, true) => "Re-enable",
                        _ => "Mark as read",
                    };
                    let summary = format!(
                        "{verb} tool {:?} on {:?}",
                        params.tool, params.connection_id
                    );
                    Ok((params, summary))
                })
                .await?;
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
