//! Read-only tool-provider role metadata, derived from the advertised facade.

pub(crate) mod offer_watch;

use cortexkit_role_tool_provider::{
    call::VersionedSchemaPin,
    catalog::{
        check_direct_param, check_flat_schema, check_modes, check_removed_param, schema_digest,
        select_direct, select_removed, select_tools_omitting, serves_call_mode,
        session_capabilities, CapabilityGuide, CatalogAnswer, CatalogRequest, CatalogTool,
        GuideSection, RemovedTool, ToolVersion, MAX_GUIDE_BYTES, MAX_REMOVED_MESSAGE_BYTES,
        MAX_REMOVED_TOOLS,
    },
    describe::{Major, RoleDescribe},
    ops, CATALOG_DIRECT, CATALOG_REMOVED, CATALOG_TOOLS, CATALOG_TOOLS_OMIT, PROVIDES,
};
use plexus_core::{
    manifest::{AppManifest, Risk, TransportKind},
    storage::catalog_plugins::{is_local_plugin, Install},
    text::refusal_echo,
    PlexusStore,
};
use serde_json::{json, Map, Value};
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::{Arc, Mutex, OnceLock, RwLock},
};
use subc_protocol::{
    call_mode::CallMode,
    manifest::{ProviderRole, Tool},
    ErrorBody, HEADER_LEN, MAX_DELIVERED_FRAME_LEN,
};

use crate::answer_shape::Shape;
use crate::manifest::{self, CODE_SEARCH_CAPABILITY, CODE_SEARCH_TOOL, WEB_SEARCH_TOOL};
use crate::plugin_unlisted_tools::{hidden_by_access, unlisted_tools, UnlistedTool};
use cortexkit_role_tool_provider::result::ResultFormat;

fn invalid_request(field: &str, message: impl Into<String>) -> ErrorBody {
    cortexkit_role_tool_provider::errors::invalid_request(
        &refusal_echo(field),
        refusal_echo(&message.into()).into_owned(),
    )
}

const PRESETS: [&str; 4] = ["head", "worker", "reader", "flow"];
const WEB_SEARCH_TAG: &str = "web.search/v1";
const CODE_SEARCH_TAG: &str = "code.search.public/v1";
const LOCAL_CODE_SEARCH_TAG: &str = "code.search/v1";
const MAX_CAPABILITY_GUIDES: usize = 32;
/// Most bytes that the capability guides take in one reply. The extra KiB per
/// guide is for its tag, title and summary and for the escaping of its text.
const MAX_GUIDES_BYTES: usize = MAX_CAPABILITY_GUIDES * (MAX_GUIDE_BYTES + 1024);
/// Most bytes that the reasons for tools that aren't listed take in one reply.
/// JSON can double a message, and a tool's name with the keys takes the rest.
const MAX_REMOVED_BYTES: usize = MAX_REMOVED_TOOLS * (2 * MAX_REMOVED_MESSAGE_BYTES + 128);
/// Space for our own tools, twice what all of them take today.
const FACADE_TOOLS_BYTES: usize = 32 * 1024;
/// Space for the digests, the presets and the names that the reader asked for
/// and we don't serve.
const REST_OF_REPLY_BYTES: usize = 128 * 1024;
/// Most bytes that the plugins' tools take in one `tool.catalog` reply. Instead
/// of a reply that is bigger than `MAX_DELIVERED_FRAME_LEN` the daemon delivers
/// an error, and then the reader gets no tool at all.
const MAX_PLUGIN_TOOLS_BYTES: usize = MAX_DELIVERED_FRAME_LEN
    - HEADER_LEN
    - MAX_GUIDES_BYTES
    - MAX_REMOVED_BYTES
    - FACADE_TOOLS_BYTES
    - REST_OF_REPLY_BYTES;
const _: () = assert!(
    HEADER_LEN
        + MAX_PLUGIN_TOOLS_BYTES
        + MAX_CAPABILITY_GUIDES * MAX_GUIDE_BYTES
        + MAX_REMOVED_TOOLS * MAX_REMOVED_MESSAGE_BYTES
        + FACADE_TOOLS_BYTES
        + REST_OF_REPLY_BYTES
        <= MAX_DELIVERED_FRAME_LEN
        // The plugins keep most of a reply, whatever else it has to carry.
        && MAX_PLUGIN_TOOLS_BYTES >= 3 * 1024 * 1024
);
/// The binding reads (`bindings.read_for_agent`, `github.bindings.list`) say on
/// their own which Fonso's bot may work in a repository, so AFT's `gh` shim needs
/// no repository list of its own.
const GITHUB_BINDINGS_AUTHORITY: &str = "plexus:github.bindings-authority/v1";

// Tags describe the tool's contract, not the caller's authority. Keep the
// mapping explicit so consumers can discover providers by capability.
const TOOL_CAPABILITIES: &[(&str, &[&str])] = &[
    ("connections", &["plexus:connections/v1"]),
    ("catalog", &["plexus:catalog.read/v1"]),
    ("invoke", &["plexus:connector.invoke/v1"]),
    ("requests", &["plexus:approval.requests/v1"]),
    ("github", &["plexus:github.facade/v1"]),
    ("github_read", &["github.read/v1", "plexus:github.read/v1"]),
    ("github_react", &["plexus:github.react/v1"]),
    (manifest::GITHUB_WATCH_TOOL, &["plexus:github.watch/v1"]),
    ("events_get", &["plexus:events.get/v1"]),
    ("events", &["plexus:events/v1"]),
    (WEB_SEARCH_TOOL, &["plexus:web.search/v1", WEB_SEARCH_TAG]),
    (CODE_SEARCH_TOOL, &[CODE_SEARCH_TAG, CODE_SEARCH_CAPABILITY]),
];

const CAPABILITY_GUIDES: [(&str, &str, (&str, &str)); 2] = [
    (
        WEB_SEARCH_TAG,
        r#"Searches public web pages and returns ranked results with title, address, date when known, and a short excerpt. Use it for documentation, release notes, error messages, vendor changes and news.
- Web search refuses queries that look like code lookups.
- Private repositories, pinned versions and local files are not on the web. Read them from disk.
- Filters: `include_domains` (bare hostnames such as `docs.github.com`) and `recency` (`day`, `week`, `month`, `year`).
- Never put a key, token or password in a query. Queries are kept in the audit record, with secret-looking words redacted.
- A `rate_limited` refusal carries `retry_after_ms`. Wait that long before you search again."#,
        (
            CODE_SEARCH_TAG,
            "- For code in public GitHub repositories, use `github_code_search` instead.",
        ),
    ),
    (
        CODE_SEARCH_TAG,
        r#"Finds literal code patterns across about a million public GitHub repositories, on their default branch. Replies give the repository, path and numbered lines.
- Narrow with `language` (for example `["Rust"]`), `repo` (a partial owner/name) and `path`. Use `regex: true` for a pattern, and `whole_words` or `match_case` to tighten it.
- A reply holds at most 20 file matches, 100 lines per file and 32 KiB of text. If yours is cut, narrow the query instead of paging.
- It can't see private repositories, other branches, a pinned version or tag, or docs.rs. Read those from disk."#,
        (
            LOCAL_CODE_SEARCH_TAG,
            "- For code in the current project, use `search`.",
        ),
    ),
];

fn modes_for(name: &str) -> Vec<CallMode> {
    match name {
        manifest::GITHUB_WATCH_TOOL => vec![CallMode::Flow],
        WEB_SEARCH_TOOL
        | CODE_SEARCH_TOOL
        | "github_read"
        | "events_get"
        | "catalog"
        | ops::TOOL_CATALOG
        | ops::ROLE_DESCRIBE
        | ops::TOOL_WITHDRAW
        | ops::LATE_RESULTS
        | ops::LATE_RESULTS_ACK
        | ops::TOOL_VIEWS => {
            vec![CallMode::Classic, CallMode::Codemode, CallMode::Flow]
        }
        // github_react posts as the bot of the agent named in the caller's
        // session scope. A codemode run's stamp does not authorize GitHub bot
        // writes or generic invoke, so these tools are not served in codemode.
        "github" | "github_react" | "invoke" => vec![CallMode::Classic, CallMode::Flow],
        _ => vec![CallMode::Classic],
    }
}

pub(crate) fn mode_refusal(
    name: &str,
    mode: &CallMode,
    plugin: Option<&PluginTool>,
) -> Option<ErrorBody> {
    // Use the same declaration for admission and catalog publication. Role
    // operations are not facade catalog entries, but still reject unknown modes.
    let builtin;
    let tool = if let Some(plugin) = plugin {
        &plugin.definition.tool
    } else {
        builtin = CatalogTool::new(name, "", 1, Value::Null).with_modes(modes_for(name));
        &builtin
    };
    if serves_call_mode(tool, mode) {
        None
    } else {
        Some(
            ErrorBody::new(
                cortexkit_role_tool_provider::errors::CALL_MODE_UNSUPPORTED,
                "plexus does not serve this tool in the route's call mode",
            )
            .with_detail(serde_json::json!({"tool": name, "mode": mode})),
        )
    }
}

pub(crate) fn is_metadata_op(name: &str) -> bool {
    matches!(
        name,
        ops::TOOL_CATALOG | ops::ROLE_DESCRIBE | ops::TOOL_VIEWS
    )
}

/// The tools that every reader's catalog lists. The mail tool isn't among them: the manifest
/// declares it, because a program takes no other tool, but only an assigned Fonso gets it listed.
fn advertised_tools() -> Vec<Tool> {
    manifest::build_with_mail(crate::DEFAULT_MODULE_ID, None, false)
        .provides
        .into_iter()
        .flat_map(|role| match role {
            ProviderRole::ToolProvider { tools, .. } => tools,
            _ => Vec::new(),
        })
        .collect()
}

/// Every capability tag any plexus tool carries, sorted bytewise with no
/// repeats: the `tool_capabilities` list `role.describe` reports.
fn tool_capability_union() -> Vec<String> {
    let mut tags: Vec<String> = TOOL_CAPABILITIES
        .iter()
        .flat_map(|(_, tags)| tags.iter().map(|tag| (*tag).to_owned()))
        .collect();
    if crate::mail::OFFERS_GMAIL_ADDRESSES {
        tags.push(crate::mail::TOOL_CAPABILITY.to_owned());
    }
    tags.sort_unstable();
    tags.dedup();
    tags
}

fn catalog_tools(definitions: &[Tool]) -> Vec<CatalogTool> {
    definitions
        .iter()
        .map(|definition| {
            let mut capabilities: Vec<_> = TOOL_CAPABILITIES
                .iter()
                .find(|(name, _)| *name == definition.name)
                .expect("every advertised tool has capability tags")
                .1
                .iter()
                .map(|tag| (*tag).to_owned())
                .collect();
            capabilities.sort_unstable();
            capabilities.dedup();
            for tag in &capabilities {
                cortexkit_role_tool_provider::check_capability_tag(tag)
                    .expect("facade capability tags are valid");
            }
            // Semantics starts at 1; bump it when behavior changes without a
            // structural schema change so consumers can detect stale call pins.
            let search_content =
                matches!(definition.name.as_str(), WEB_SEARCH_TOOL | CODE_SEARCH_TOOL);
            let mut tool = CatalogTool::new(
                &definition.name,
                schema_digest(&definition.schema).expect("facade schemas are JCS-compatible"),
                if search_content { 2 } else { 1 },
                definition.schema.clone(),
            )
            .with_capabilities(capabilities)
            .with_modes(modes_for(&definition.name));
            check_modes(&tool).expect("facade call modes are valid");
            if search_content {
                tool = tool
                    .with_result_format(
                        cortexkit_role_tool_provider::result::ResultFormat::ToolResultV1,
                    )
                    .with_version(SEARCH_TOOL_VERSION);
            }
            if definition.name == WEB_SEARCH_TOOL {
                use cortexkit_role_tool_provider::catalog::{check_reply, Reply};
                tool =
                    tool.with_reply(Reply::new(plexus_core::web_search::WEB_SEARCH_REPLY_MAX_MS));
                check_reply(&tool).expect("web_search declares a valid reply deadline");
                check_flat_schema(&tool.input_schema).expect("web_search declares a flat schema");
            }
            tool.description = definition.description.clone();
            tool
        })
        .collect()
}

fn generation(tools: &[CatalogTool]) -> String {
    // Hash full definitions, not structural schema digests: descriptions and
    // capability promises are catalog content even when call pins stay valid.
    let definitions = wire_tools(tools);
    plexus_core::jcs_sha256(&definitions).expect("facade definitions are JCS-compatible")
}

pub(crate) type RevokedPlugins = BTreeSet<(String, String)>;

/// How often one call builds a snapshot if the store changes each time.
const MAX_BUILD_TRIES: usize = 5;

pub(super) struct PluginTools {
    state: RwLock<PluginToolState>,
    /// Held while a snapshot is built, so that calls that need the same one
    /// wait for it instead of building their own.
    building: Mutex<()>,
    status_changed: tokio::sync::Notify,
    /// Called after each build, before it's published.
    #[cfg(test)]
    after_build: Mutex<Option<AfterBuild>>,
}

#[cfg(test)]
type AfterBuild = Box<dyn FnMut() + Send>;

struct PluginToolState {
    revoked: RevokedPlugins,
    snapshot: Arc<PluginSnapshot>,
}

impl PluginTools {
    pub(super) fn new(store: &PlexusStore) -> Self {
        let revoked = RevokedPlugins::new();
        let snapshot = PluginSnapshot::load_or_disable(store, &revoked);
        snapshot.log_new_issues(&BTreeSet::new());
        Self {
            state: RwLock::new(PluginToolState {
                revoked,
                snapshot: Arc::new(snapshot),
            }),
            building: Mutex::new(()),
            status_changed: tokio::sync::Notify::new(),
            #[cfg(test)]
            after_build: Mutex::new(None),
        }
    }

    /// Wake offer publication when its bus session becomes ready.
    pub(crate) fn wake_offer_watch(&self) {
        self.status_changed.notify_one();
    }

    /// Build the snapshot again, also when the store reported no change: a
    /// guide that is added to an older install isn't reported.
    pub(super) fn replace(&self, store: &PlexusStore) {
        self.build(store, true);
    }

    pub(super) fn set_revoked(&self, store: &PlexusStore, revoked: &RevokedPlugins) {
        // Nobody may get the earlier snapshot once a plugin is revoked, so
        // this one build does make the readers wait. A build that runs beside
        // it notices the new set and starts again.
        let mut state = self.state.write().expect("plugin snapshot lock");
        state.replace(PluginSnapshot::load_or_disable(store, revoked));
        let changed = state.revoked != *revoked;
        state.revoked.clone_from(revoked);
        if changed {
            self.status_changed.notify_one();
        }
    }

    /// The snapshot of the store's present state, built only if nobody else
    /// built it yet.
    pub(super) fn refresh(&self, store: &PlexusStore) -> Arc<PluginSnapshot> {
        self.build(store, false)
    }

    /// Reading all definitions takes a while, so it happens without the lock on
    /// the state, and calls that can use the present snapshot go on. What was
    /// read may be a mix of two states if something changed meanwhile. Then it
    /// is thrown away and read again. A store that changes all the time must not
    /// keep the caller waiting for ever, so the last try counts anyway. It has
    /// the store's state from before the reading, so the next caller builds
    /// again. What was built for other revoked plugins never counts.
    fn build(&self, store: &PlexusStore, always: bool) -> Arc<PluginSnapshot> {
        let _building = self.building.lock().expect("plugin snapshot build lock");
        let structure = || store.subscribe_connections_overview().borrow().structure;
        let mut tries = 0;
        loop {
            tries += 1;
            let before = structure();
            let revoked = {
                let state = self.state.read().expect("plugin snapshot lock");
                let current = &state.snapshot;
                if !always && current.structure == before && !current.unavailable {
                    return Arc::clone(current);
                }
                state.revoked.clone()
            };
            let snapshot = PluginSnapshot::load_or_disable(store, &revoked);
            #[cfg(test)]
            if let Some(after_build) = &mut *self.after_build.lock().unwrap() {
                after_build();
            }
            let mut state = self.state.write().expect("plugin snapshot lock");
            if state.revoked == revoked && (structure() == before || tries >= MAX_BUILD_TRIES) {
                state.replace(snapshot);
                return Arc::clone(&state.snapshot);
            }
        }
    }

    #[cfg(test)]
    pub(super) fn on_build(&self, after_build: impl FnMut() + Send + 'static) {
        *self.after_build.lock().unwrap() = Some(Box::new(after_build));
    }

    pub(super) fn current(&self) -> Arc<PluginSnapshot> {
        Arc::clone(&self.state.read().expect("plugin snapshot lock").snapshot)
    }

    pub(super) fn current_for_store(&self, store: &PlexusStore) -> Arc<PluginSnapshot> {
        let current = self.current();
        let structure = store.subscribe_connections_overview().borrow().structure;
        if !current.server_offers.is_empty() && current.structure != structure {
            self.refresh(store)
        } else {
            current
        }
    }

    pub(super) fn connection_is_revoked(
        &self,
        store: &PlexusStore,
        connection: &str,
    ) -> Result<bool, cortexkit_store::StoreError> {
        let state = self.state.read().expect("plugin snapshot lock");
        if !state.snapshot.unavailable || state.revoked.is_empty() {
            return Ok(state.snapshot.revoked_connection(connection));
        }
        // Loading a bad tool definition must not let a raw invoke bypass the
        // fence just because building the advertisement failed.
        Ok(store.catalog_plugin_installs()?.into_iter().any(|install| {
            install.connection_id == connection
                && state.revoked.contains(&(install.package, install.version))
        }))
    }
}

impl PluginToolState {
    fn replace(&mut self, mut snapshot: PluginSnapshot) {
        snapshot.log_new_issues(&self.snapshot.issues);
        snapshot.logged_left_out = Arc::clone(&self.snapshot.logged_left_out);
        self.snapshot = Arc::new(snapshot);
    }
}

/// The Fonsos, each with a set of connections, for which a log line already
/// said that a reply left these connections out.
type LoggedLeftOut = Mutex<BTreeSet<(Option<String>, BTreeSet<String>)>>;

#[derive(Default)]
pub(super) struct PluginSnapshot {
    /// Shared with the calls that are on their way, so that such a call keeps
    /// its own tool and not all of them.
    tools: BTreeMap<String, Arc<PluginTool>>,
    guides: BTreeMap<String, CapabilityGuide>,
    guide_limit_warned: OnceLock<()>,
    /// Shared by all snapshots, so a new one doesn't repeat the log line.
    logged_left_out: Arc<LoggedLeftOut>,
    retired: BTreeSet<String>,
    connections: BTreeSet<String>,
    revoked_tools: BTreeMap<String, String>,
    revoked_connections: BTreeSet<String>,
    generation: Option<String>,
    unavailable: bool,
    structure: u64,
    server_offers: BTreeMap<String, String>,
    /// The plugins' titles by connection.
    titles: BTreeMap<String, String>,
    left_out: LeftOutTools,
    issues: BTreeSet<OfferIssue>,
}

/// Why no Fonso gets a tool that its server lists.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum NotOffered {
    /// Another tool goes by the same name, and a call couldn't tell the two
    /// apart.
    NameTaken,
    /// The name is too long, or has characters that a Fonso can't call.
    InvalidName,
    /// The tool describes its arguments in a form that a Fonso can't use.
    InvalidSchema,
    /// This server's tools alone are too big for one reply.
    TooLarge,
}

impl NotOffered {
    /// The reason as `connections.tools` gives it to the apps.
    pub(super) fn code(self) -> &'static str {
        match self {
            Self::NameTaken => "name_taken",
            Self::InvalidName => "invalid_name",
            Self::InvalidSchema => "invalid_schema",
            Self::TooLarge => "too_large",
        }
    }
}

pub(super) struct LeftOutTool {
    pub(super) reason: NotOffered,
    /// Neither held nor switched off, so the store counts it as usable.
    pub(super) active: bool,
}

/// By connection id, then by the tool's name at its server.
pub(super) type LeftOutTools = BTreeMap<String, BTreeMap<String, LeftOutTool>>;

/// One entry of a reply's tool list, with the bytes that it takes there. The
/// size is needed for every reply and the entry never changes, so it is
/// measured once.
#[derive(Clone)]
struct Row {
    tool: CatalogTool,
    bytes: usize,
}

impl Row {
    fn new(tool: CatalogTool) -> Self {
        let bytes = row_bytes(&tool);
        Self { tool, bytes }
    }
}

/// The form of a tool in flows. It has the schema of the tool's definition, so
/// only what differs is kept, and [`flow_row`] makes the row for a reply.
struct FlowForm {
    /// See [`access_line`].
    access: String,
    /// See [`Row::bytes`].
    bytes: usize,
}

impl FlowForm {
    fn new(definition: &CatalogTool, access: String) -> Self {
        let bytes = row_bytes(&flow_row(definition, &access));
        Self { access, bytes }
    }
}

/// A row that a reply can list. It's made only when the reply does.
#[derive(Clone, Copy)]
struct ListedRow<'a> {
    /// The tool itself, or for a flow the definition that the row is made from.
    tool: &'a CatalogTool,
    bytes: usize,
    /// Only for a flow: the access line.
    access: Option<&'a str>,
}

impl ListedRow<'_> {
    fn make(&self) -> CatalogTool {
        match self.access {
            Some(access) => flow_row(self.tool, access),
            None => self.tool.clone(),
        }
    }
}

impl Row {
    fn listed(&self) -> ListedRow<'_> {
        ListedRow {
            tool: &self.tool,
            bytes: self.bytes,
            access: None,
        }
    }
}

pub(super) struct PluginTool {
    definition: Row,
    /// What the `flow` preset offers for this tool, present only when the
    /// tool's effective label is `read`.
    flow: Option<FlowForm>,
    pub(super) connection: String,
    pub(super) action: String,
    advertised: bool,
    /// The tool needs more access, and the person doesn't want to be asked for
    /// it. So no list has it; a call that names it is still answered.
    unasked: bool,
    pub(super) learning: AnswerLearning,
    /// The service may hide this tool because the sign-in is too narrow, and
    /// its list doesn't have it. A tool the service once listed keeps its
    /// other members, which say what a flow reads about its removal.
    hidden: Option<HiddenTool>,
}

/// A tool that the service leaves out of its list, from our reviewed lists.
struct HiddenTool {
    tool: &'static UnlistedTool,
    /// The row for code programs and for the search by plugin.
    row: Row,
    /// Whether that row is shown. A call that names the tool is answered
    /// either way, because a program can still have an older list.
    shown: bool,
}

impl HiddenTool {
    fn new(name: &str, tag: &str, tool: &'static UnlistedTool, shown: bool) -> Self {
        // The real schema is known only once the service lists the tool.
        let schema = json!({"type": "object", "properties": {}, "additionalProperties": true});
        let digest = schema_digest(&schema).expect("the schema is JCS-compatible");
        let mut row = CatalogTool::new(name, digest, 1, schema)
            .with_capabilities(vec![tag.to_owned()])
            .with_modes(vec![CallMode::Codemode])
            .with_result_format(ResultFormat::ToolResultV1);
        row.description = Some(format!(
            "{} Needs more access; using it asks the person.",
            tool.summary
        ));
        Self {
            tool,
            row: Row::new(row),
            shown,
        }
    }
}

impl PluginTool {
    /// The row a code program sees for this tool now, if any.
    fn program_row(&self) -> Option<ListedRow<'_>> {
        match &self.hidden {
            Some(hidden) => hidden.shown.then(|| hidden.row.listed()),
            None => (self.advertised && !self.unasked).then(|| self.definition.listed()),
        }
    }

    /// The row a flow sees for this tool now, if any. Flows get no hidden
    /// tools: they run without a person who could be asked.
    fn listed_flow_row(&self) -> Option<ListedRow<'_>> {
        let flow = self
            .flow
            .as_ref()
            .filter(|_| self.advertised && !self.unasked)?;
        Some(ListedRow {
            tool: &self.definition.tool,
            bytes: flow.bytes,
            access: Some(&flow.access),
        })
    }

    /// The entry of our list for a tool that the service hides.
    pub(super) fn hidden(&self) -> Option<&'static UnlistedTool> {
        self.hidden.as_ref().map(|hidden| hidden.tool)
    }

    /// Whether the plugin's tool is active: not held for review and not
    /// switched off.
    pub(super) fn active(&self) -> bool {
        self.advertised
    }

    /// Whether the tool's effective label is `read`, as the snapshot saw it.
    pub(super) fn reads(&self) -> bool {
        self.flow.is_some()
    }
}

/// One part of a flow card's access line: words joined by single spaces,
/// with no sentence end inside, cut at `limit` characters. The line must
/// stay one sentence, because Automations reads only a row's first sentence.
fn access_part(text: &str, limit: usize) -> String {
    let words: Vec<String> = text
        .split(|c: char| c.is_control() || c.is_whitespace())
        .filter(|word| !word.is_empty())
        .map(|word| word.trim_end_matches(['.', '!', '?']).to_owned())
        .filter(|word| !word.is_empty())
        .collect();
    let joined = words.join(" ");
    if joined.chars().count() <= limit {
        return joined;
    }
    let mut cut: String = joined.chars().take(limit - 1).collect();
    cut.truncate(cut.trim_end().len());
    cut.push('…');
    cut
}

/// The line Automations shows under "Can read" on a flow's approval card:
/// the plugin's title and the tool's title, such as "Linear: List issues".
/// A tool without a title of its own uses its action name in words.
fn access_line(plugin: &str, tool_title: Option<&str>, action: &str) -> String {
    let tool = tool_title
        .map(|title| access_part(title, 80))
        .filter(|title| !title.is_empty())
        .unwrap_or_else(|| {
            let words = access_part(&action.replace(['_', '-'], " "), 80);
            let mut chars = words.chars();
            chars
                .next()
                .map(|first| first.to_uppercase().chain(chars).collect())
                .unwrap_or_default()
        });
    format!("{}: {tool}", access_part(plugin, 60))
}

/// The `flow` preset's row for a plugin tool whose effective label is
/// `read`. It keeps the code-program row's name, schema and reply format,
/// is served only in flows, and is marked `read_only`, which Automations
/// reads as a query. Its description starts with the card's access line as a
/// sentence of its own, which Automations shows on the approval card.
fn flow_row(definition: &CatalogTool, access: &str) -> CatalogTool {
    let mut row = definition
        .clone()
        .with_modes(vec![CallMode::Flow])
        .with_read_only();
    row.description = Some(match &definition.description {
        Some(text) => format!("{access}. {text}"),
        None => format!("{access}."),
    });
    row
}

/// Whether Plexus learns a plugin tool's answer outline from its replies.
pub(super) enum AnswerLearning {
    /// A reviewed tool, or a server-listed tool whose server declares an
    /// `outputSchema`.
    Off,
    /// A server-listed tool without an `outputSchema`, with the shape learned
    /// so far under its current pins, if any.
    Learning(Option<Shape>),
}

type ServerTools = BTreeMap<String, Vec<(PluginTool, bool)>>;

/// The tools that the service installed as `install` may be hiding now, by
/// their names there, and whether to show them. Our list counts only for a
/// signed plugin at exactly the address it was reviewed for, and whatever the
/// service lists itself is never in it.
fn hidden_tools(
    store: &PlexusStore,
    install: &Install,
    manifest: &AppManifest,
) -> Result<(BTreeMap<&'static str, &'static UnlistedTool>, bool), cortexkit_store::StoreError> {
    let tools = if is_local_plugin(&install.package) {
        &[]
    } else {
        unlisted_tools(&manifest.transport.url)
    };
    if tools.is_empty() {
        return Ok(Default::default());
    }
    let Some(service) = store.service_tools(&install.connection_id, &manifest.transport.url)?
    else {
        return Ok(Default::default());
    };
    let hidden = hidden_by_access(tools, &service.listed)
        .into_iter()
        .filter(|tool| !service.switched_off.contains(&tool.name))
        // More access wouldn't make such a tool usable.
        .filter(|tool| !manifest.holds_credential_tool(&tool.name))
        .map(|tool| (tool.name.as_str(), tool))
        .collect();
    Ok((hidden, service.asks && service.list_read))
}

/// The server's own description, normalized and capped, followed by one
/// sentence of ours saying what the call does. The sentence follows the row's
/// ask-first bit, not only the label: a package can turn asking off for a named
/// write tool (Gmail drafts), and a read can be made to ask.
fn server_tool_description(text: &str, label: &str, ask_first: bool) -> Option<String> {
    const LIMIT: usize = 1_024;
    let mut chars = text
        .split(|c: char| c.is_control() || c.is_whitespace())
        .filter(|word| !word.is_empty())
        .enumerate()
        .flat_map(|(i, word)| (i > 0).then_some(' ').into_iter().chain(word.chars()));
    let mut description: String = chars.by_ref().take(LIMIT).collect();
    if description.is_empty() {
        return None;
    }
    if chars.next().is_some() {
        description.pop();
        description.push('…');
    }
    description.push_str(match (label, ask_first) {
        ("destructive", _) => " Changes data; asks every time.",
        ("read", false) => " Reads data.",
        ("read", true) => " Reads data; asks first.",
        (_, true) => " Changes data; asks first.",
        (_, false) => " Changes data.",
    });
    Some(description)
}

#[derive(PartialEq, Eq, PartialOrd, Ord)]
enum OfferIssue {
    Invalid { name: String, connection: String },
    Collision { name: String, connections: String },
    TooLarge { connection: String },
}

impl PluginSnapshot {
    fn log_new_issues(&self, previous: &BTreeSet<OfferIssue>) {
        for issue in self.issues.difference(previous) {
            match issue {
                OfferIssue::Invalid { name, connection } => {
                    tracing::warn!(
                        target: "catalog",
                        tool = %name,
                        %connection,
                        "omitting invalid plugin tool"
                    );
                }
                OfferIssue::Collision { name, connections } => {
                    tracing::warn!(
                        target: "catalog",
                        tool = %name,
                        %connections,
                        "omitting server-listed plugin tool: name collision"
                    );
                }
                OfferIssue::TooLarge { connection } => {
                    tracing::warn!(
                        target: "catalog",
                        %connection,
                        "omitting all tools of a server: too big for one catalog reply"
                    );
                }
            }
        }
    }

    fn load_or_disable(store: &PlexusStore, revoked: &RevokedPlugins) -> Self {
        Self::load(store, revoked).unwrap_or_else(|error| {
            tracing::warn!(target: "catalog", %error, "could not refresh the plugin tool snapshot");
            // Routing from a superseded snapshot could target an install that
            // no longer owns the connection.
            Self {
                unavailable: true,
                ..Self::default()
            }
        })
    }

    fn load(
        store: &PlexusStore,
        revoked: &RevokedPlugins,
    ) -> Result<Self, cortexkit_store::StoreError> {
        Self::load_within(store, revoked, MAX_PLUGIN_TOOLS_BYTES)
    }

    pub(super) fn load_within(
        store: &PlexusStore,
        revoked: &RevokedPlugins,
        max_bytes: usize,
    ) -> Result<Self, cortexkit_store::StoreError> {
        let structure = store.subscribe_connections_overview().borrow().structure;
        let retired_claims = store.catalog_plugin_retired_tool_names()?;
        let mut snapshot = Self {
            retired: retired_claims.keys().cloned().collect(),
            structure,
            ..Self::default()
        };
        let mut server_tools = ServerTools::new();
        let mut never_listed = ServerTools::new();
        let mut server_packages = BTreeMap::new();
        for install in store.catalog_plugin_installs()? {
            snapshot.connections.insert(install.connection_id.clone());
            let is_revoked = revoked.contains(&(install.package.clone(), install.version.clone()));
            if is_revoked {
                snapshot
                    .revoked_connections
                    .insert(install.connection_id.clone());
            }
            // Older installs can lack a tag until package review backfills it.
            // A tagged tool can still be advertised without a guide.
            if let Some(tag) = &install.capability_tag {
                if snapshot.add_install(
                    store,
                    &install,
                    tag,
                    is_revoked,
                    &mut server_tools,
                    &mut never_listed,
                )? {
                    server_packages.insert(install.connection_id.clone(), install.package.clone());
                }
                if is_revoked {
                    continue;
                }
                if let Some(title) = &install.capability_title {
                    snapshot
                        .titles
                        .insert(install.connection_id.clone(), title.clone());
                }
                if let Some(guide) = plugin_guide(&install, tag) {
                    snapshot.guides.insert(tag.clone(), guide);
                }
            }
        }
        let listed_names: BTreeSet<_> = server_tools.keys().cloned().collect();
        snapshot.add_server_tools(server_tools, &retired_claims);
        snapshot.add_never_listed(never_listed, &listed_names, &retired_claims);
        snapshot.leave_out_too_big(&server_packages, max_bytes);
        snapshot.record_server_offers(server_packages);
        if !snapshot.connections.is_empty() {
            let mut tools = facade_catalog().0.clone();
            tools.extend(
                snapshot
                    .tools
                    .values()
                    .filter_map(|tool| Some(tool.program_row()?.make())),
            );
            let guides: Vec<_> = snapshot.guides.iter().collect();
            snapshot.generation = Some(
                plexus_core::jcs_sha256(&json!({
                    "tools": wire_tools(&tools),
                    "guides": guides,
                }))
                .expect("reviewed plugin definitions are JCS-compatible"),
            );
        }
        Ok(snapshot)
    }

    fn add_install(
        &mut self,
        store: &PlexusStore,
        install: &Install,
        tag: &str,
        revoked: bool,
        server_tools: &mut ServerTools,
        never_listed: &mut ServerTools,
    ) -> Result<bool, cortexkit_store::StoreError> {
        let invalid = || {
            cortexkit_store::StoreError::Backend(format!(
                "invalid reviewed tools for package {:?}",
                install.package
            ))
        };
        let manifest = store.cached_manifest(&install.key)?;
        let prefix = tool_prefix(&install.package).ok_or_else(invalid)?;
        let unasked = store.unasked_tools(&install.connection_id)?;
        if manifest.tools.is_some() {
            let (mut hidden, shown) = hidden_tools(store, install, &manifest)?;
            let descriptions: BTreeMap<_, _> = store
                .server_tools(
                    plexus_core::storage::catalog_plugins::OWNER,
                    &install.connection_id,
                )?
                .unwrap_or_default()
                .into_iter()
                .filter_map(|row| row.description.map(|text| (row.name, text)))
                .collect();
            let answers = store.server_tool_answer_shapes(
                plexus_core::storage::catalog_plugins::OWNER,
                &install.connection_id,
            )?;
            for action in store.list_catalog_actions_all(
                plexus_core::storage::catalog_plugins::OWNER,
                &install.connection_id,
            )? {
                let Some(label) = action.tool_label.as_deref() else {
                    continue;
                };
                let name = format!("{prefix}_{}", action.name);
                let active = action.status == "active";
                let digest = if !valid_server_tool_name(&name) {
                    Err(NotOffered::InvalidName)
                } else if check_flat_schema(&action.schema).is_err() {
                    Err(NotOffered::InvalidSchema)
                } else {
                    schema_digest(&action.schema).map_err(|_| NotOffered::InvalidSchema)
                };
                let digest = match digest {
                    Ok(digest) => digest,
                    Err(reason) => {
                        self.leave_out(&install.connection_id, action.name, active, reason);
                        self.issues.insert(OfferIssue::Invalid {
                            name,
                            connection: install.connection_id.clone(),
                        });
                        continue;
                    }
                };
                let mut definition = CatalogTool::new(&name, digest, 1, action.schema)
                    .with_capabilities(vec![tag.to_owned()])
                    .with_modes(vec![CallMode::Codemode])
                    .with_result_format(ResultFormat::ToolResultV1);
                let effect = if action.risk == "read" {
                    "Reads"
                } else {
                    "Changes"
                };
                let answer = answers.get(&action.name);
                let declared = answer
                    .and_then(|answer| answer.output_schema.as_ref())
                    .map(Shape::of_schema);
                let learning = if declared.is_some() {
                    AnswerLearning::Off
                } else {
                    AnswerLearning::Learning(
                        answer
                            .and_then(|answer| answer.learned.as_deref())
                            .and_then(|stored| serde_json::from_str::<Shape>(stored).ok()),
                    )
                };
                let returns = match (&declared, &learning) {
                    (Some(shape), _) | (None, AnswerLearning::Learning(Some(shape))) => {
                        Some(shape.outline()).filter(|outline| !outline.is_empty())
                    }
                    _ => None,
                };
                let mut description = descriptions
                    .get(&action.name)
                    .and_then(|text| server_tool_description(text, label, action.ask_first))
                    .unwrap_or_else(|| {
                        format!(
                            "{}: {}. {effect} data.",
                            manifest.name,
                            action.name.replace('_', " ")
                        )
                    });
                // The answer outline comes last, on its own line, after the
                // server's text and our sentence about what the call does.
                if let Some(outline) = returns {
                    description.push_str("\nReturns: ");
                    description.push_str(&outline);
                }
                definition.description = Some(description);
                let flow = (label == "read").then(|| {
                    let access = access_line(&manifest.name, action.title.as_deref(), &action.name);
                    FlowForm::new(&definition, access)
                });
                let hidden = hidden
                    .remove(action.name.as_str())
                    .map(|tool| HiddenTool::new(&name, tag, tool, shown));
                let tool = PluginTool {
                    definition: Row::new(definition),
                    flow,
                    connection: install.connection_id.clone(),
                    unasked: unasked.contains(&action.name),
                    action: action.name,
                    advertised: active,
                    learning,
                    hidden,
                };
                server_tools.entry(name).or_default().push((tool, revoked));
            }
            for (action, tool) in hidden {
                let name = format!("{prefix}_{action}");
                if !valid_server_tool_name(&name) {
                    continue;
                }
                let hidden = HiddenTool::new(&name, tag, tool, shown);
                let tool = PluginTool {
                    definition: hidden.row.clone(),
                    flow: None,
                    connection: install.connection_id.clone(),
                    action: action.to_owned(),
                    advertised: false,
                    // `hidden` says whether this one is shown.
                    unasked: false,
                    learning: AnswerLearning::Off,
                    hidden: Some(hidden),
                };
                never_listed.entry(name).or_default().push((tool, revoked));
            }
            return Ok(true);
        }
        for action in manifest
            .actions_baseline
            .iter()
            .filter(|action| !action.facade_only)
        {
            let name = format!("{prefix}_{}", action.name);
            if revoked {
                self.revoked_tools
                    .insert(name, install.connection_id.clone());
                continue;
            }
            let schema = match manifest.transport.kind {
                TransportKind::McpRemote => action.input_schema.as_ref(),
                TransportKind::RestApi => action.http.as_ref().map(|http| &http.args_schema),
                _ => None,
            }
            .ok_or_else(invalid)?;
            let digest = schema_digest(schema).map_err(|_| invalid())?;
            let mut definition = CatalogTool::new(&name, digest, 1, schema.clone())
                .with_capabilities(vec![tag.to_owned()])
                .with_modes(vec![CallMode::Codemode])
                .with_result_format(ResultFormat::ToolResultV1);
            let effect = if action.risk == Risk::Read {
                "Reads"
            } else {
                "Changes"
            };
            definition.description = Some(format!(
                "{}: {}. {effect} data.",
                manifest.name,
                action.name.replace('_', " ")
            ));
            let flow = (action.risk == Risk::Read).then(|| {
                FlowForm::new(&definition, access_line(&manifest.name, None, &action.name))
            });
            if self
                .tools
                .insert(
                    name,
                    Arc::new(PluginTool {
                        definition: Row::new(definition),
                        flow,
                        connection: install.connection_id.clone(),
                        action: action.name.clone(),
                        advertised: true,
                        unasked: unasked.contains(&action.name),
                        learning: AnswerLearning::Off,
                        hidden: None,
                    }),
                )
                .is_some()
            {
                return Err(invalid());
            }
        }
        Ok(false)
    }

    fn leave_out(&mut self, connection: &str, tool: String, active: bool, reason: NotOffered) {
        self.left_out
            .entry(connection.to_owned())
            .or_default()
            .insert(tool, LeftOutTool { reason, active });
    }

    /// Leave out each server whose tools alone don't fit one reply, because
    /// nobody could get them. Whether several servers fit together is decided
    /// for each reply, by [`split_off_biggest`].
    fn leave_out_too_big(&mut self, servers: &BTreeMap<String, String>, max_bytes: usize) {
        let mut sizes: BTreeMap<String, usize> = BTreeMap::new();
        for tool in self.tools.values() {
            // A reply has one of these rows, never both.
            let rows = [tool.program_row(), tool.listed_flow_row()];
            let size = rows.into_iter().flatten().map(|row| row.bytes).max();
            *sizes.entry(tool.connection.clone()).or_default() += size.unwrap_or_default();
        }
        sizes.retain(|connection, size| servers.contains_key(connection) && *size > max_bytes);
        if sizes.is_empty() {
            return;
        }
        let (left_out, kept) = std::mem::take(&mut self.tools)
            .into_iter()
            .partition(|(_, tool)| sizes.contains_key(&tool.connection));
        self.tools = kept;
        for tool in BTreeMap::into_values(left_out) {
            self.leave_out(
                &tool.connection,
                tool.action.clone(),
                tool.advertised,
                NotOffered::TooLarge,
            );
        }
        self.issues.extend(
            sizes
                .into_keys()
                .map(|connection| OfferIssue::TooLarge { connection }),
        );
    }

    /// Say once per Fonso which connections a reply left out. A Fonso reads the
    /// catalog again and again, and the line would be the same each time.
    fn log_left_out(&self, fonso: Option<&str>, left_out: &[PluginRow<'_>]) {
        let connections: BTreeSet<_> = left_out
            .iter()
            .map(|(connection, _)| (*connection).to_owned())
            .collect();
        let names = connections.iter().cloned().collect::<Vec<_>>().join(", ");
        let new = self
            .logged_left_out
            .lock()
            .expect("left-out log lock")
            .insert((fonso.map(str::to_owned), connections));
        if new {
            tracing::warn!(
                target: "catalog",
                agent_id = fonso,
                connections = %names,
                "omitting the biggest servers from a catalog reply: all tools together don't fit it"
            );
        }
    }

    /// The tools that the servers list and no Fonso gets.
    pub(super) fn left_out(&self) -> &LeftOutTools {
        &self.left_out
    }

    /// Who already uses this tool name.
    fn name_owner<'a>(
        &'a self,
        name: &str,
        retired: &'a BTreeMap<String, String>,
    ) -> Option<&'a str> {
        self.tools
            .get(name)
            .map(|tool| tool.connection.as_str())
            .or_else(|| self.revoked_tools.get(name).map(String::as_str))
            .or_else(|| retired.get(name).map(String::as_str))
            .or_else(|| {
                let facade = &facade_catalog().0;
                let taken = facade.iter().any(|tool| tool.name == name);
                taken.then_some("Plexus facade")
            })
    }

    /// Add the tools that no service has listed yet. Such a tool never takes a
    /// name from another one: where the name doesn't tell the two apart, it is
    /// left out.
    fn add_never_listed(
        &mut self,
        candidates: ServerTools,
        listed: &BTreeSet<String>,
        retired: &BTreeMap<String, String>,
    ) {
        for (name, mut tools) in candidates {
            if tools.len() > 1
                || listed.contains(&name)
                || self.name_owner(&name, retired).is_some()
            {
                continue;
            }
            let (tool, revoked) = tools.pop().expect("at least one tool per name");
            if revoked {
                self.revoked_tools.insert(name, tool.connection);
            } else {
                self.tools.insert(name, Arc::new(tool));
            }
        }
    }

    fn add_server_tools(&mut self, candidates: ServerTools, retired: &BTreeMap<String, String>) {
        for (name, mut tools) in candidates {
            let reserved = self.name_owner(&name, retired);
            // Names must not depend on install order. A held or switched-off
            // tool still occupies its name so an old call cannot target a peer.
            if reserved.is_some() || tools.len() > 1 {
                let connections = tools
                    .iter()
                    .map(|(tool, _)| tool.connection.as_str())
                    .chain(reserved)
                    .collect::<Vec<_>>()
                    .join(", ");
                self.issues
                    .insert(OfferIssue::Collision { name, connections });
                for (tool, _) in tools {
                    self.leave_out(
                        &tool.connection,
                        tool.action,
                        tool.advertised,
                        NotOffered::NameTaken,
                    );
                }
                continue;
            }
            let (tool, revoked) = tools.pop().expect("at least one server tool per name");
            if revoked {
                self.revoked_tools.insert(name, tool.connection);
            } else {
                self.tools.insert(name, Arc::new(tool));
            }
        }
    }

    fn record_server_offers(&mut self, packages: BTreeMap<String, String>) {
        let mut offers: BTreeMap<_, Vec<_>> =
            packages.values().map(|name| (name, Vec::new())).collect();
        for tool in self.tools.values() {
            if let (Some(package), Some(row)) = (packages.get(&tool.connection), tool.program_row())
            {
                offers
                    .get_mut(package)
                    .expect("server-listed install")
                    .push(row.make());
            }
        }
        self.server_offers = offers
            .into_iter()
            .map(|(package, definitions)| (package.clone(), generation(&definitions)))
            .collect();
    }

    pub(super) fn tool(&self, name: &str) -> Option<&Arc<PluginTool>> {
        self.tools.get(name)
    }

    /// Whether `name` is a plugin tool's name, including one whose installed
    /// version is revoked.
    pub(super) fn names_plugin_tool(&self, name: &str) -> bool {
        self.tools.contains_key(name) || self.revoked_tools.contains_key(name)
    }

    pub(super) fn retired(&self, name: &str) -> bool {
        self.retired.contains(name)
    }

    pub(super) fn has_connection(&self, connection: &str) -> bool {
        self.connections.contains(connection)
    }

    pub(super) fn revoked_tool(&self, name: &str) -> bool {
        self.revoked_tools.contains_key(name)
    }

    pub(super) fn revoked_connection(&self, connection: &str) -> bool {
        self.revoked_connections.contains(connection)
    }
}

/// The first part of the names of a plugin's tools.
///
/// A server that the person added by hand gets `local_` before its name,
/// whatever else is installed. Otherwise its tools would be called like those
/// of the signed plugin for the same service, and a tool's name must neither
/// depend on what is installed beside it nor change with that. A long name is
/// shortened, because a tool name may have 64 characters. The shortened form
/// ends with a part of the whole name's hash: it stays the same for one server,
/// and servers whose names only begin alike get different ones.
pub(super) fn tool_prefix(package: &str) -> Option<String> {
    const LOCAL_NAME_BYTES: usize = 16;
    const HASH_BYTES: usize = 5;
    let slug = package
        .split('/')
        .next_back()?
        .strip_prefix("plugin-")?
        .replace('-', "_");
    if !is_local_plugin(package) {
        return Some(slug);
    }
    if slug.len() <= LOCAL_NAME_BYTES {
        return Some(format!("local_{slug}"));
    }
    let kept = plexus_core::text::prefix_within_bytes(&slug, LOCAL_NAME_BYTES - HASH_BYTES - 1);
    let hash = plexus_core::jcs::sha256_hex(slug.as_bytes());
    Some(format!(
        "local_{}_{}",
        kept.trim_end_matches('_'),
        &hash[..HASH_BYTES]
    ))
}

fn valid_server_tool_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-'))
}

/// The `emits_events` member of a tool's catalog entry, when it has one.
///
/// `false` promises that no call to the tool, whatever its arguments, makes
/// plexus emit a bus event, either directly or by relaying an upstream
/// notification the call caused. Absent means plexus makes no promise either
/// way.
fn emits_events(name: &str) -> Option<bool> {
    match name {
        // github_react only adds a reaction, through the bot request path,
        // which writes receipts and audit rows but no event. The two ways a
        // reaction could come back as a plexus event are both closed:
        // - polling: adding a reaction does not change an issue's
        //   `updated_at` (measured on six issues), and the issue and pull
        //   request event keys include `updated_at`, so no poll sees a new
        //   change;
        // - the webhook relay admits no reaction webhook types.
        // If either stops holding, this promise must be withdrawn.
        manifest::GITHUB_REACT_TOOL => Some(false),
        // github_watch writes only plexus's own watch state and audit rows.
        // A watch publishes only for GitHub activity after it was created.
        manifest::GITHUB_WATCH_TOOL => Some(false),
        _ => None,
    }
}

/// Catalog tools as plexus serves them: the pinned role crate's encoding,
/// plus `emits_events` on the tools that declare it (see [`emits_events`]).
/// Generation, catalog digest and the reply all use this encoding, so the
/// digests cover exactly what is served.
fn wire_tools(tools: &[CatalogTool]) -> Value {
    let mut wire = serde_json::to_value(tools).expect("catalog tools serialize");
    add_emits_events(&mut wire);
    wire
}

fn add_emits_events(tools: &mut Value) {
    for tool in tools
        .as_array_mut()
        .expect("catalog tools serialize as a list")
    {
        let fields = tool.as_object_mut().expect("a catalog tool is an object");
        let name = fields
            .get("name")
            .and_then(Value::as_str)
            .expect("a catalog tool has a name");
        if let Some(emits) = emits_events(name) {
            fields.insert("emits_events".to_owned(), Value::Bool(emits));
        }
    }
}

pub(crate) fn serves_preset(preset: &str) -> bool {
    PRESETS.contains(&preset)
}

/// A plugin tool's row, with the connection that it comes from.
type PluginRow<'a> = (&'a str, ListedRow<'a>);

/// What a row takes in a reply, with the comma after it.
fn row_bytes(row: &CatalogTool) -> usize {
    serde_json::to_vec(row).map_or(0, |bytes| bytes.len()) + 1
}

/// Take out of `rows` what doesn't fit one reply, and return it. A whole server
/// goes at a time, the biggest first: that leaves the most plugins complete, and
/// half a list would look like all that a plugin can do.
fn split_off_biggest<'a>(rows: &mut Vec<PluginRow<'a>>) -> Vec<PluginRow<'a>> {
    let mut sizes: BTreeMap<&str, usize> = BTreeMap::new();
    for (connection, row) in rows.iter() {
        *sizes.entry(connection).or_default() += row.bytes;
    }
    let mut total: usize = sizes.values().sum();
    while total > MAX_PLUGIN_TOOLS_BYTES {
        let (&connection, &size) = sizes
            .iter()
            .max_by_key(|(_, size)| **size)
            .expect("no servers take no bytes");
        sizes.remove(connection);
        total -= size;
    }
    let (kept, left_out) = std::mem::take(rows)
        .into_iter()
        .partition(|(connection, _)| sizes.contains_key(connection));
    *rows = kept;
    left_out
}

struct SelectedTools<'a> {
    tools: Vec<CatalogTool>,
    omitted: Option<Vec<String>>,
    /// The plugin tools that the reply would list if all of them fitted.
    left_out: Vec<PluginRow<'a>>,
}

fn tools_for<'a>(
    preset: Option<&str>,
    params: &Map<String, Value>,
    mut tools: Vec<CatalogTool>,
    plugins: &'a PluginSnapshot,
    visible: &impl Fn(&str) -> bool,
) -> Result<SelectedTools<'a>, ErrorBody> {
    if preset.is_some_and(|preset| !serves_preset(preset)) {
        return Err(invalid_request("preset", "unknown plexus catalog preset"));
    }
    // Older callers may still send capabilities. Ignore the member regardless
    // of its value, but keep refusing other unsupported parameters.
    if let Some(field) = params.keys().find(|field| {
        !matches!(
            field.as_str(),
            "capabilities" | "tools" | "tools_missing" | "direct" | "removed"
        )
    }) {
        return Err(invalid_request(
            &format!("params.{field}"),
            "unknown plexus catalog parameter",
        ));
    }
    tools.retain(|tool| match preset {
        Some("head") => {
            matches!(
                tool.name.as_str(),
                WEB_SEARCH_TOOL | CODE_SEARCH_TOOL | crate::mail::TOOL
            )
        }
        Some("worker") => {
            matches!(tool.name.as_str(), WEB_SEARCH_TOOL | CODE_SEARCH_TOOL)
        }
        // Read-only lanes get code search alone; a lane that also needs web
        // search asks for `worker`.
        Some("reader") => tool.name == CODE_SEARCH_TOOL,
        Some("flow") => serves_call_mode(tool, &CallMode::Flow),
        // A request without a preset is for discovery, not tool selection.
        _ => false,
    });
    if !params.contains_key("tools") && !params.contains_key("tools_missing") {
        check_direct_param(params)?;
        return Ok(SelectedTools {
            tools,
            omitted: None,
            left_out: Vec::new(),
        });
    }
    let plugin_tags: BTreeSet<_> = params
        .get("tools")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .filter(|name| is_plugin_tag(name))
        .collect();
    if !plugin_tags.is_empty() {
        return select_with_plugin_tags(
            params,
            tools,
            plugin_tags,
            (preset == Some("head")).then_some(plugins),
            visible,
        );
    }
    let selected = select_tools_omitting(params, &tools)?;
    Ok(SelectedTools {
        tools: select_direct(params, &selected.tools)?
            .into_iter()
            .cloned()
            .collect(),
        omitted: selected.omitted,
        left_out: Vec::new(),
    })
}

fn is_plugin_tag(name: &str) -> bool {
    name.starts_with("plugin:") && cortexkit_role_tool_provider::check_capability_tag(name).is_ok()
}

fn plugin_guide(install: &Install, tag: &str) -> Option<CapabilityGuide> {
    let title = install.capability_title.as_deref()?;
    let summary = install.capability_summary.as_deref()?;
    let guide = install.capability_guide.as_deref().unwrap_or_default();
    let valid_line = |text: &str, max_chars| {
        !text.trim().is_empty()
            && !text.contains(['\n', '\r', '\u{2028}', '\u{2029}'])
            && text.chars().count() <= max_chars
    };
    if !is_plugin_tag(tag)
        || !valid_line(title, 40)
        || !valid_line(summary, 120)
        || guide.len() > MAX_GUIDE_BYTES
    {
        return None;
    }
    let mut entry = CapabilityGuide::titled(title, summary);
    entry.guide = guide.to_owned();
    Some(entry)
}

fn select_with_plugin_tags<'a>(
    params: &Map<String, Value>,
    mut tools: Vec<CatalogTool>,
    plugin_tags: BTreeSet<&str>,
    plugins: Option<&'a PluginSnapshot>,
    visible: &impl Fn(&str) -> bool,
) -> Result<SelectedTools<'a>, ErrorBody> {
    let facade_count = tools.len();
    // Validate selector names in request order, with placeholders for plugin
    // tags. Expand selected tags in provider order after direct selection.
    // An uninstalled plugin tag remains a valid selector that expands to nothing.
    tools.extend(
        plugin_tags
            .into_iter()
            .map(|name| CatalogTool::new(name, "", 1, Value::Null)),
    );
    let selection = select_tools_omitting(params, &tools)?;
    let selected: BTreeSet<_> = select_direct(params, &selection.tools)?
        .into_iter()
        .map(|tool| tool.name.clone())
        .collect();
    let omitted = selection.omitted;

    tools.truncate(facade_count);
    tools.retain(|tool| selected.contains(&tool.name));
    let mut rows: Vec<PluginRow<'a>> = plugins
        .into_iter()
        .flat_map(|plugins| plugins.tools.values())
        .filter(|tool| visible(&tool.connection))
        .filter_map(|tool| Some((tool.connection.as_str(), tool.program_row()?)))
        .filter(|(_, row)| {
            row.tool
                .capabilities
                .iter()
                .any(|tag| selected.contains(tag))
        })
        .collect();
    let left_out = split_off_biggest(&mut rows);
    tools.extend(rows.into_iter().map(|(_, row)| row.make()));
    Ok(SelectedTools {
        tools,
        omitted,
        left_out,
    })
}

/// Who reads a `tool.catalog`, where that changes what a request without a
/// preset lists.
#[derive(Clone, Copy)]
enum CatalogReader<'a> {
    /// Every reader not named below: a request without a preset discovers
    /// presets and lists no tools.
    Default,
    /// Chat Views, which finds the tools whose views it can join.
    Display,
    /// A local code program run by Automations. The function says whether
    /// the run's Fonso may use the plugin installed on a connection now.
    CodeProgram(&'a dyn Fn(&str) -> bool),
    /// A flow stamped with the Fonso it acts as. The `flow` preset adds the
    /// read tools of the plugins that Fonso may use now, as the function
    /// says per connection.
    FonsoFlow(&'a dyn Fn(&str) -> bool),
    /// Automations on its own unscoped route, checking a flow version's ops
    /// at install, often before any Fonso's copy exists. The `flow` preset
    /// adds every active plugin's read tools. These are install-time facts
    /// only: each call still checks the Fonso's plugin permission.
    FlowInstall,
}

enum PluginRows<'a> {
    Program(&'a dyn Fn(&str) -> bool),
    Flow(Option<&'a dyn Fn(&str) -> bool>),
}

impl PluginRows<'_> {
    /// Whether a tool that isn't listed now would be, if it were active.
    fn covers(&self, tool: &PluginTool) -> bool {
        match self {
            Self::Program(_) => true,
            Self::Flow(_) => tool.reads(),
        }
    }

    /// The row to list for this tool now.
    fn offered<'a>(&self, tool: &'a PluginTool) -> Option<ListedRow<'a>> {
        match self {
            Self::Program(_) => tool.program_row(),
            Self::Flow(_) => tool.listed_flow_row(),
        }
    }

    fn allows(&self, connection: &str) -> bool {
        match self {
            Self::Program(granted) | Self::Flow(Some(granted)) => granted(connection),
            Self::Flow(None) => true,
        }
    }
}

/// Admit the same plugin connections for live rows and removal notices. A
/// plugin can have notices even if none of its tools is still advertised.
fn append_plugin_rows<'a>(
    selection: &mut SelectedTools<'a>,
    plugins: &'a PluginSnapshot,
    rows: &PluginRows<'_>,
    want_removed: bool,
    visible: &impl Fn(&str) -> bool,
) -> BTreeSet<&'a str> {
    let offered = || {
        plugins.tools.values().filter_map(|tool| {
            rows.offered(tool)
                .map(|row| (tool.connection.as_str(), row))
        })
    };
    // Check each plugin once, not once per tool: each check reads the store.
    let usable: BTreeSet<&str> = offered()
        .map(|(connection, _)| connection)
        .chain(
            want_removed
                .then(|| plugins.titles.keys().map(String::as_str))
                .into_iter()
                .flatten(),
        )
        .collect::<BTreeSet<_>>()
        .into_iter()
        .filter(|connection| visible(connection) && rows.allows(connection))
        .collect();
    let mut rows: Vec<PluginRow<'a>> = offered()
        .filter(|(connection, _)| usable.contains(connection))
        .collect();
    selection.left_out = split_off_biggest(&mut rows);
    selection
        .tools
        .extend(rows.into_iter().map(|(_, row)| row.make()));
    usable
}

pub(super) fn removed_tool_message(title: &str, day: &str) -> Option<String> {
    let suffix = format!(" removed this tool on {day}. Read the plugin's current tool list.");
    message_about(title, &suffix)
}

/// The reason for a tool that is missing only because its plugin didn't fit the
/// reply.
fn left_out_tool_message(title: &str) -> Option<String> {
    message_about(
        title,
        "'s tools aren't listed, because the plugins you may use have too many tools for one \
         list. Ask the person to turn off a plugin that you don't need.",
    )
}

/// A message that starts with the plugin's title, which is cut if the message
/// would otherwise be too long for a [`RemovedTool`].
fn message_about(title: &str, suffix: &str) -> Option<String> {
    let mut title = plexus_core::text::bounded_label(title, 200)?;
    let mut limit = title
        .len()
        .min(MAX_REMOVED_MESSAGE_BYTES.checked_sub(suffix.len())?);
    while !title.is_char_boundary(limit) {
        limit -= 1;
    }
    title.truncate(limit);
    Some(format!("{}{suffix}", title.trim_end()))
}

fn removal_candidates(
    store: &PlexusStore,
    plugins: &PluginSnapshot,
    rows: &PluginRows<'_>,
    usable: &BTreeSet<&str>,
) -> Vec<RemovedTool> {
    let connections: Vec<_> = usable
        .iter()
        .copied()
        .filter(|connection| plugins.titles.contains_key(*connection))
        .collect();
    if connections.is_empty() {
        return Vec::new();
    }
    let removals = store.tool_removals_for_connections(
        plexus_core::storage::catalog_plugins::OWNER,
        &connections,
        plexus_core::storage::now_ms(),
        "localtime",
    );
    let removals = match removals {
        Ok(removals) => removals,
        Err(error) => {
            tracing::warn!(target: "catalog", %error, "could not read removed plugin tools");
            return Vec::new();
        }
    };
    let tools: BTreeMap<_, _> = plugins
        .tools
        .values()
        .filter(|tool| usable.contains(tool.connection.as_str()))
        .map(|tool| ((tool.connection.as_str(), tool.action.as_str()), tool))
        .collect();
    removals
        .into_iter()
        .filter_map(|(connection, action, removal)| {
            let tool = tools.get(&(connection.as_str(), action.as_str()))?;
            if rows.offered(tool).is_some() || !rows.covers(tool) {
                return None;
            }
            let title = plugins.titles.get(&connection)?;
            Some(RemovedTool::new(
                &tool.definition.tool.name,
                removed_tool_message(title, &removal.day)?,
            ))
        })
        .collect()
}

#[cfg(test)]
fn catalog(request: &CatalogRequest, definitions: &[Tool]) -> Result<CatalogAnswer, ErrorBody> {
    let tools = catalog_tools(definitions);
    let digest = generation(&tools);
    catalog_answer(
        request,
        tools,
        digest,
        &PluginSnapshot::default(),
        CatalogReader::Default,
        None,
        None,
    )
    .map(|wire| serde_json::from_value(wire).expect("catalog answer decodes"))
}

fn facade_catalog() -> &'static (Vec<CatalogTool>, String) {
    static DEFINITIONS: OnceLock<(Vec<CatalogTool>, String)> = OnceLock::new();
    DEFINITIONS.get_or_init(|| {
        let tools = catalog_tools(&advertised_tools());
        let digest = generation(&tools);
        (tools, digest)
    })
}

/// The version both search tools declare in the catalog. A running chat keeps
/// the definition it started with, and its runner fetches a newer one only when
/// this version is higher and has the same first number. So every change to
/// what the catalog says about these tools raises it:
/// - the last number, if neither a caller nor a model sees the change;
/// - the middle number for changed text, a new optional argument, or a removed
///   argument or value;
/// - the first number if a remaining argument means or accepts something else,
///   and whenever you can't tell. Every search from a running chat is then
///   refused with `tool_major_changed`.
pub(crate) const SEARCH_TOOL_VERSION: ToolVersion = ToolVersion::new(1, 0, 0);

/// The digest of what the catalog says about both search tools at
/// [`SEARCH_TOOL_VERSION`], without the version itself. It makes a test fail
/// when a definition changes. Raise the version first, then update this line.
#[cfg(test)]
const SEARCH_TOOL_DEFINITIONS: &str =
    "sha256:493ad4c89dcceda50f946ca831c357a7b3da0a7c7bdf2c6a7040137ef9560271";

/// The unversioned (`tp1:`) pins that releases served before the search tools
/// declared a version, each with the version its definition counts as. Chats
/// that started back then still send them, and a paid search must keep waiting
/// while a person is asked to approve its cost.
///
/// An entry may go only when no chat can hold its pin any more: each one that
/// started before the first release with a version has ended or fetched its
/// tools again. The display view of the pin has to stay even then, because
/// recorded calls keep naming it.
const SHIPPED_UNVERSIONED_PINS: [(&str, ToolVersion); 2] = [
    (
        crate::tool_display::WEB_SEARCH_PIN,
        ToolVersion::new(1, 0, 0),
    ),
    (
        crate::tool_display::CODE_SEARCH_PIN,
        ToolVersion::new(1, 0, 0),
    ),
];

/// What a call's `schema_pin` says about the definition its runner holds.
#[derive(Debug, PartialEq)]
pub(super) enum SearchPin {
    /// A definition with the major version served today.
    Current,
    /// Missing, malformed, for another tool, or an unversioned definition that
    /// isn't in [`SHIPPED_UNVERSIONED_PINS`]. The tool-provider contract lets a
    /// provider refuse such a call. We run it, because a refused search helps
    /// nobody and the arguments are checked against the served schema anyway.
    Unknown,
    /// Another major of the same tool, beside the pin served today.
    OtherMajor { held: String, current: String },
}

pub(super) fn search_pin(tool: &str, pin: Option<&str>) -> SearchPin {
    let served = matches!(tool, WEB_SEARCH_TOOL | CODE_SEARCH_TOOL)
        .then(|| facade_catalog().0.iter().find(|served| served.name == tool))
        .flatten();
    let (Some(pin), Some(served)) = (pin, served) else {
        return SearchPin::Unknown;
    };
    let major = match VersionedSchemaPin::parse(pin) {
        Ok(VersionedSchemaPin::Tp2(held)) if held.tool == tool => Some(held.major),
        Ok(VersionedSchemaPin::Tp1(held)) if held.tool == tool => SHIPPED_UNVERSIONED_PINS
            .iter()
            .find(|(shipped, _)| *shipped == pin)
            .map(|(_, version)| version.major),
        _ => None,
    };
    match major {
        None => SearchPin::Unknown,
        Some(major) if major == SEARCH_TOOL_VERSION.major => SearchPin::Current,
        Some(_) => SearchPin::OtherMajor {
            held: pin.to_owned(),
            current: served
                .schema_pin()
                .encode()
                .expect("search tools have a valid pin"),
        },
    }
}

fn catalog_answer(
    request: &CatalogRequest,
    tools: Vec<CatalogTool>,
    generation: String,
    plugins: &PluginSnapshot,
    reader: CatalogReader<'_>,
    fonso: Option<&str>,
    store: Option<&PlexusStore>,
) -> Result<Value, ErrorBody> {
    let want_removed = check_removed_param(&request.params)? && request.digest_only != Some(true);
    let mail_limit = match (store, fonso) {
        (Some(store), Some(fonso)) => store.catalog_mail_limit(fonso).map_err(|_| {
            ErrorBody::new(
                "connector_catalog_unavailable",
                "could not read the connector catalog",
            )
        })?,
        _ => None,
    };
    let visible = |connection: &str| {
        mail_limit
            .as_ref()
            .is_none_or(|limit| !limit.hidden.contains(connection))
    };
    // Generation identifies the full advertised definitions, independent of
    // tool selection. The Fonso's restriction also changes what those
    // definitions advertise to them. The digest covers the actual answer.
    let generation = match &mail_limit {
        Some(limit) => plexus_core::jcs_sha256(&json!([
            generation,
            limit.revision,
            limit.limited,
            limit.hidden
        ]))
        .expect("mail restriction pins are JCS-compatible"),
        None => generation,
    };
    let display_discovery = matches!(reader, CatalogReader::Display)
        && request.preset.is_none()
        && request.params.keys().all(|key| key == "removed");
    // A code program's request without a preset or explicit selection asks
    // for the tools that program may call. Other selections keep their
    // ordinary answer on every route.
    let plugin_rows = match reader {
        CatalogReader::CodeProgram(granted)
            if request.preset.is_none()
                && !request.params.contains_key("tools")
                && !request.params.contains_key("direct") =>
        {
            Some(PluginRows::Program(granted))
        }
        CatalogReader::FonsoFlow(granted)
            if request.preset.as_deref() == Some("flow")
                && !request.params.contains_key("tools") =>
        {
            Some(PluginRows::Flow(Some(granted)))
        }
        CatalogReader::FlowInstall
            if request.preset.as_deref() == Some("flow")
                && !request.params.contains_key("tools") =>
        {
            Some(PluginRows::Flow(None))
        }
        _ => None,
    };
    let code_program = matches!(plugin_rows, Some(PluginRows::Program(_)));
    let mut selection = if display_discovery {
        // Chat Views uses the default catalog to find the tools whose views it
        // can join. Other callers use that catalog to discover presets only.
        SelectedTools {
            tools: tools
                .into_iter()
                .filter(|tool| crate::tool_display::has_search_view(&tool.name))
                .collect(),
            omitted: None,
            left_out: Vec::new(),
        }
    } else {
        let preset = if code_program {
            Some("head")
        } else {
            request.preset.as_deref()
        };
        tools_for(preset, &request.params, tools, plugins, &visible)?
    };
    let usable = plugin_rows
        .as_ref()
        .map(|rows| append_plugin_rows(&mut selection, plugins, rows, want_removed, &visible));
    if !selection.left_out.is_empty() {
        plugins.log_left_out(fonso, &selection.left_out);
    }
    let mut answer = CatalogAnswer::new(generation, "").with_tools(selection.tools);
    if display_discovery
        || code_program
        || request.preset.is_some()
        || request.params.contains_key("tools")
        || request.params.contains_key("direct")
    {
        let mut capabilities =
            Map::from_iter([(session_capabilities::CALL_KEY.to_owned(), Value::Bool(true))]);
        if code_program && crate::late_calls::HOLDS_PROGRAM_CALLS {
            capabilities.insert(
                session_capabilities::LATE_RESULTS.to_owned(),
                Value::Bool(true),
            );
        }
        answer = answer.with_capabilities(capabilities);
    }
    let selected = |tag: &str| {
        answer
            .tools
            .iter()
            .any(|tool| tool.capabilities.iter().any(|capability| capability == tag))
    };
    let mail_guide = selected(crate::mail::TOOL_CAPABILITY).then(|| {
        (
            crate::mail::TOOL_CAPABILITY.to_owned(),
            CapabilityGuide::new(crate::mail::GUIDE.trim_end()),
        )
    });
    // Guides are hashed catalog content. Serve them with explicit tool
    // selection so existing callers keep exactly the catalog they pinned.
    if request.params.contains_key("tools") {
        let guides = CAPABILITY_GUIDES
            .into_iter()
            .filter(|(tag, ..)| selected(tag))
            .map(|(tag, guide, (requires, text))| {
                let section = GuideSection::new(vec![requires.to_owned()], text);
                (
                    tag.to_owned(),
                    CapabilityGuide::new(guide).with_section(section),
                )
            })
            .chain(mail_guide)
            .chain(
                plugins
                    .guides
                    .iter()
                    .filter(|(tag, _)| selected(tag))
                    .map(|(tag, guide)| (tag.clone(), guide.clone())),
            );
        // The tool.catalog contract allows tagged tools without guides. Keep
        // every selected tool even when there isn't room for every guide.
        let mut served = BTreeMap::new();
        let mut served_bytes = 0;
        let mut omitted = 0;
        for guide in guides {
            let bytes = serde_json::to_vec(&guide).map_or(0, |bytes| bytes.len());
            if served.len() == MAX_CAPABILITY_GUIDES || served_bytes + bytes > MAX_GUIDES_BYTES {
                omitted += 1;
            } else {
                served_bytes += bytes;
                served.extend([guide]);
            }
        }
        if omitted != 0 {
            plugins.guide_limit_warned.get_or_init(|| {
                tracing::warn!(
                    target: "catalog",
                    omitted_count = omitted,
                    limit_count = MAX_CAPABILITY_GUIDES,
                    "omitting capability guides over the catalog limit"
                );
            });
        }
        answer = answer.with_capability_guides(served);
    } else if let Some(guide) = mail_guide {
        // Agent Coordination doesn't know the name of the mail tool before it
        // has read this list, and it finds the guide by the capability, too.
        answer = answer.with_capability_guides(BTreeMap::from([guide]));
    }
    if request.preset.is_none() {
        answer = answer.with_presets(PRESETS);
    }
    if let Some(composition) = &request.composition {
        answer.composition_digest = Some(
            cortexkit_role_tool_provider::catalog::composition_digest(&Value::Object(
                composition.clone(),
            ))
            .expect("decoded composition is JCS-compatible"),
        );
    }
    // A digest cannot include itself. Hash the full answer before shortening a
    // digest-only reply, so both fetch modes report exactly the same digest.
    let mut wire = serde_json::to_value(&answer).expect("catalog answer serializes");
    add_emits_events(&mut wire["tools"]);
    if let Some(omitted) = selection.omitted {
        wire["omitted"] = json!(omitted);
    }
    wire.as_object_mut().unwrap().remove("catalog_digest");
    let digest = plexus_core::jcs_sha256(&wire).expect("catalog content is JCS-compatible");
    wire["catalog_digest"] = json!(digest);
    if let (true, Some(store), Some(rows), Some(usable)) =
        (want_removed, store, plugin_rows, usable)
    {
        // The list holds only so many tools, and a tool that is gone for good
        // is worth more there than one that comes back.
        let mut candidates = removal_candidates(store, plugins, &rows, &usable);
        candidates.extend(selection.left_out.iter().filter_map(|(connection, row)| {
            let message = left_out_tool_message(plugins.titles.get(*connection)?)?;
            Some(RemovedTool::new(&row.tool.name, message))
        }));
        let removed = select_removed(
            request,
            &candidates,
            answer.tools.iter().map(|tool| tool.name.as_str()),
        )?;
        if !removed.is_empty() {
            wire["removed"] = json!(removed);
        }
    }
    Ok(wire)
}

#[cfg(test)]
pub(crate) fn reply(name: &str, arguments: &Map<String, Value>) -> Result<Value, ErrorBody> {
    reply_for_snapshot(name, arguments, &PluginSnapshot::default(), None, None)
}

/// A stamped Fonso's mail restriction can narrow their catalog.
pub(super) fn reply_for_snapshot(
    name: &str,
    arguments: &Map<String, Value>,
    plugins: &PluginSnapshot,
    fonso: Option<&str>,
    store: Option<&PlexusStore>,
) -> Result<Value, ErrorBody> {
    if name == ops::ROLE_DESCRIBE {
        if let Some(field) = arguments.keys().next() {
            return Err(invalid_request(field, "role.describe takes no arguments"));
        }
        let mut capabilities = [
            "plexus:github.read.bulk/v1",
            GITHUB_BINDINGS_AUTHORITY,
            CATALOG_TOOLS,
            CATALOG_TOOLS_OMIT,
            CATALOG_REMOVED,
            CATALOG_DIRECT,
            cortexkit_role_tool_provider::TOOL_VIEWS_CAPABILITY,
        ]
        .map(str::to_owned)
        .to_vec();
        if plexus_core::github::vocabulary::complete_coverage() {
            capabilities.push(plexus_core::github::vocabulary::CAPABILITY.to_owned());
        }
        let mut served = vec![
            ops::ROLE_DESCRIBE.to_owned(),
            ops::TOOL_CATALOG.to_owned(),
            ops::TOOL_WITHDRAW.to_owned(),
            ops::TOOL_VIEWS.to_owned(),
            plexus_core::github::reads::bot::BULK_METHOD.to_owned(),
        ];
        if crate::late_calls::HOLDS_PROGRAM_CALLS {
            served.extend([ops::LATE_RESULTS, ops::LATE_RESULTS_ACK].map(str::to_owned));
        }
        let describe = RoleDescribe::new(
            vec![Major {
                version: PROVIDES.to_owned(),
                ops: served,
                stability: "alpha".to_owned(),
            }],
            env!("CARGO_PKG_VERSION"),
        )
        .with_capabilities(capabilities)
        .with_tool_capabilities(tool_capability_union());
        return Ok(serde_json::to_value(describe).expect("role description serializes"));
    }
    if name == ops::TOOL_VIEWS {
        return crate::tool_display::views_reply(arguments);
    }
    catalog_reply(
        arguments,
        plugins,
        CatalogReader::Default,
        fonso,
        store,
        false,
    )
}

pub(super) fn display_catalog_reply(
    arguments: &Map<String, Value>,
    plugins: &PluginSnapshot,
) -> Result<Value, ErrorBody> {
    catalog_reply(
        arguments,
        plugins,
        CatalogReader::Display,
        None,
        None,
        false,
    )
}

/// Answer `tool.catalog` on a local code-program route. `granted` says
/// whether the run's Fonso may use the plugin installed on a connection now.
pub(super) fn code_program_catalog_reply(
    arguments: &Map<String, Value>,
    plugins: &PluginSnapshot,
    store: &PlexusStore,
    fonso: &str,
    granted: &dyn Fn(&str) -> bool,
) -> Result<Value, ErrorBody> {
    catalog_reply(
        arguments,
        plugins,
        CatalogReader::CodeProgram(granted),
        Some(fonso),
        Some(store),
        false,
    )
}

pub(super) fn assigned_mail_catalog_reply(
    arguments: &Map<String, Value>,
    plugins: &PluginSnapshot,
    store: &PlexusStore,
    fonso: Option<&str>,
    program: Option<&dyn Fn(&str) -> bool>,
) -> Result<Value, ErrorBody> {
    let reader = program.map_or(CatalogReader::Default, CatalogReader::CodeProgram);
    catalog_reply(arguments, plugins, reader, fonso, Some(store), true)
}

/// A flow's Fonso, and whether they may use the plugin installed on a
/// connection now.
type FlowFonso<'a> = (&'a str, &'a dyn Fn(&str) -> bool);

/// Answer `tool.catalog` for Automations' flows: on a flow route stamped with
/// its Fonso, `fonso` is that Fonso; on Automations' own unscoped route it is
/// `None`.
pub(super) fn flow_catalog_reply(
    arguments: &Map<String, Value>,
    plugins: &PluginSnapshot,
    store: &PlexusStore,
    fonso: Option<FlowFonso<'_>>,
) -> Result<Value, ErrorBody> {
    let reader = match fonso {
        Some((_, granted)) => CatalogReader::FonsoFlow(granted),
        None => CatalogReader::FlowInstall,
    };
    let fonso = fonso.map(|(agent, _)| agent);
    catalog_reply(arguments, plugins, reader, fonso, Some(store), false)
}

fn catalog_reply(
    arguments: &Map<String, Value>,
    plugins: &PluginSnapshot,
    reader: CatalogReader<'_>,
    fonso: Option<&str>,
    store: Option<&PlexusStore>,
    mail: bool,
) -> Result<Value, ErrorBody> {
    // The wire type permits additive members; this provider refuses axes it
    // cannot implement rather than silently returning the default catalog.
    if let Some(field) = arguments.keys().find(|field| {
        !matches!(
            field.as_str(),
            "params" | "preset" | "composition" | "system_text" | "digest_only"
        )
    }) {
        return Err(invalid_request(field, "unknown catalog argument"));
    }
    let request: CatalogRequest = serde_json::from_value(Value::Object(arguments.clone()))
        .map_err(|error| invalid_request("arguments", error.to_string()))?;
    if request.system_text.is_some() {
        return Err(invalid_request(
            "system_text",
            "plexus serves no system text",
        ));
    }
    if plugins.unavailable {
        return Err(ErrorBody::new(
            "connector_catalog_unavailable",
            "could not read the connector catalog",
        ));
    }
    let (tools, facade_generation) = facade_catalog();
    let mut generation = plugins
        .generation
        .as_ref()
        .unwrap_or(facade_generation)
        .clone();
    let mut tools = tools.clone();
    let requested_direct = request
        .params
        .get("direct")
        .and_then(Value::as_array)
        .is_some_and(|tools| tools.iter().any(|name| name == crate::mail::TOOL));
    if mail && !requested_direct {
        let declared = crate::mail::tool_declaration();
        let digest = schema_digest(&declared.schema).expect("mail tool schema is JCS-compatible");
        let mut row = CatalogTool::new(crate::mail::TOOL, digest, 1, declared.schema)
            .with_modes(vec![CallMode::Classic, CallMode::Codemode])
            .with_capabilities(vec![crate::mail::TOOL_CAPABILITY.to_owned()])
            .with_result_format(ResultFormat::ToolResultV1);
        row.description = declared.description;
        generation = plexus_core::jcs_sha256(&json!([generation, row]))
            .expect("mail catalog definition is JCS-compatible");
        tools.push(row);
    }
    let mut wire = catalog_answer(&request, tools, generation, plugins, reader, fonso, store)?;
    if request.digest_only == Some(true) {
        // CatalogAnswer decodes omitted tools but serializes an empty list;
        // the role's digest-only wire shape contains only these two members.
        wire.as_object_mut()
            .unwrap()
            .retain(|key, _| matches!(key.as_str(), "generation" | "catalog_digest"));
    }
    Ok(wire)
}

#[cfg(test)]
#[path = "tool_provider_tests.rs"]
mod tests;
