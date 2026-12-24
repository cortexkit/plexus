//! Fixtures shared by this crate's unit tests.

/// Keeps a test's own subscriber from missing events.
///
/// With only one subscriber registered, tracing asks the current thread whether
/// anybody wants an event it meets for the first time, and keeps the answer for
/// the whole process. A test on another thread, which has no subscriber, then
/// silences that event for the test that is watching for it. A second
/// registered subscriber makes tracing ask all of them. This one is nobody's
/// default and wants nothing itself.
pub(crate) fn hear_events_first_met_on_other_threads() {
    use tracing_subscriber::{filter::LevelFilter, layer::SubscriberExt};
    static SECOND: std::sync::LazyLock<tracing::Dispatch> = std::sync::LazyLock::new(|| {
        tracing::Dispatch::new(tracing_subscriber::registry().with(LevelFilter::OFF))
    });
    std::sync::LazyLock::force(&SECOND);
}

/// An `http://127.0.0.1:<port><path>` URL on which nothing listens.
///
/// For tests that need a transport to try a vendor and fail at once. A closed
/// loopback port refuses the connection locally, whereas an unresolvable name
/// such as `vendor.invalid` still sends a DNS query (or, behind a proxy, a
/// CONNECT) off the machine. The port comes from binding port 0 and closing
/// the listener, so it was free a moment ago and no fixed port is assumed.
pub(crate) fn closed_loopback_url(path: &str) -> String {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind a loopback port");
    let address = listener.local_addr().expect("loopback port address");
    drop(listener);
    format!("http://{address}{path}")
}

/// Fail unless an HTTP request to `127.0.0.1` would go straight to loopback.
///
/// The vendor transports honour the standard proxy variables. With
/// `HTTP_PROXY` or `ALL_PROXY` set and loopback not exempted by `NO_PROXY`, a
/// request meant for a test's loopback stub is sent to the proxy instead: the
/// test leaves the machine, and a stub that counts contacts sees none, so a
/// "no vendor contact" assertion passes even when a request was sent. Tests
/// that dial a loopback stub call this first so that environment fails loudly
/// rather than quietly testing nothing.
pub(crate) fn assert_loopback_is_not_proxied() {
    if let Some(variable) = loopback_proxy_variable(|name| std::env::var(name).ok()) {
        panic!(
            "{variable} is set and NO_PROXY does not exempt 127.0.0.1, so this test's \
             loopback stub would be reached through a proxy; unset {variable} or add \
             127.0.0.1 to NO_PROXY for the test run"
        );
    }
}

/// The proxy variable that would carry a plain-HTTP request for `127.0.0.1`,
/// if any. Mirrors how the HTTP client reads its environment: the first set
/// spelling of each variable wins (upper case before lower case, even when
/// empty), `HTTP_PROXY` before `ALL_PROXY`, and `NO_PROXY` exempts an address
/// only by an exact IP or a CIDR block containing it. A `*` entry exempts
/// host names, not addresses, so it does not protect the stubs.
fn loopback_proxy_variable(lookup: impl Fn(&str) -> Option<String>) -> Option<&'static str> {
    let first_set = |names: [&'static str; 2]| {
        names
            .into_iter()
            .find_map(|name| lookup(name).map(|value| (name, value)))
    };
    let variable = [["HTTP_PROXY", "http_proxy"], ["ALL_PROXY", "all_proxy"]]
        .into_iter()
        .filter_map(first_set)
        .find(|(_, value)| !value.trim().is_empty())
        .map(|(name, _)| name)?;
    let exemptions = first_set(["NO_PROXY", "no_proxy"])
        .map(|(_, value)| value)
        .unwrap_or_default();
    let exempt = exemptions
        .split(',')
        .map(str::trim)
        .any(|entry| entry == "127.0.0.1" || cidr_holds_loopback(entry));
    (!exempt).then_some(variable)
}

fn cidr_holds_loopback(entry: &str) -> bool {
    let Some((network, prefix)) = entry.split_once('/') else {
        return false;
    };
    let (Ok(network), Ok(prefix)) = (network.parse::<std::net::Ipv4Addr>(), prefix.parse::<u32>())
    else {
        return false;
    };
    if prefix > 32 {
        return false;
    }
    let mask = u32::MAX.checked_shl(32 - prefix).unwrap_or(0);
    u32::from(network) & mask == u32::from(std::net::Ipv4Addr::LOCALHOST) & mask
}

#[test]
fn loopback_proxy_detection_follows_the_client_rules() {
    let env = |pairs: &'static [(&'static str, &'static str)]| {
        move |name: &str| {
            pairs
                .iter()
                .find(|(key, _)| *key == name)
                .map(|(_, value)| value.to_string())
        }
    };
    assert_eq!(loopback_proxy_variable(env(&[])), None);
    // An HTTPS-only proxy never carries the plain-HTTP loopback stubs.
    assert_eq!(
        loopback_proxy_variable(env(&[("HTTPS_PROXY", "http://proxy:3128")])),
        None
    );
    assert_eq!(
        loopback_proxy_variable(env(&[("HTTP_PROXY", "http://proxy:3128")])),
        Some("HTTP_PROXY")
    );
    assert_eq!(
        loopback_proxy_variable(env(&[("all_proxy", "socks5://proxy:1080")])),
        Some("all_proxy")
    );
    for exemption in ["127.0.0.1", "10.0.0.0/8, 127.0.0.0/8", "127.0.0.1/32"] {
        assert_eq!(
            loopback_proxy_variable(|name: &str| match name {
                "HTTP_PROXY" => Some("http://proxy:3128".to_string()),
                "no_proxy" => Some(exemption.to_string()),
                _ => None,
            }),
            None,
            "{exemption}"
        );
    }
    // `*` and `localhost` exempt host names, and the stubs dial an address.
    for not_an_exemption in ["128.0.0.0/8", "*", "localhost"] {
        assert_eq!(
            loopback_proxy_variable(|name: &str| match name {
                "ALL_PROXY" => Some("http://proxy:3128".to_string()),
                "NO_PROXY" => Some(not_an_exemption.to_string()),
                _ => None,
            }),
            Some("ALL_PROXY"),
            "{not_an_exemption}"
        );
    }
    // The upper-case spelling shadows the lower-case one even when empty.
    assert_eq!(
        loopback_proxy_variable(env(&[
            ("HTTP_PROXY", "http://proxy:3128"),
            ("NO_PROXY", ""),
            ("no_proxy", "127.0.0.1")
        ])),
        Some("HTTP_PROXY")
    );
    assert_eq!(
        loopback_proxy_variable(env(&[
            ("HTTP_PROXY", ""),
            ("http_proxy", "http://proxy:3128")
        ])),
        None
    );
}

/// Fail unless `output`, from re-running this test binary with
/// `--exact <test>`, shows that exactly one test ran and passed.
///
/// `--exact` with a name that matches nothing runs zero tests and exits 0. A
/// parent whose own checks are only absences (no secret in the log) would then
/// pass without its scenario ever running, for example after the test or its
/// module is renamed.
pub(crate) fn assert_exactly_one_test_passed(test: &str, output: &std::process::Output) {
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout
            .lines()
            .any(|line| line.starts_with("test result: ok. 1 passed; 0 failed;")),
        "child run of {test} did not run exactly one test, or it did not pass: {stdout}"
    );
}

/// The scheduler tick unit tests run: short enough that waiting for a few
/// passes takes milliseconds, where the module's one-second tick would make
/// each wait a second.
pub(crate) const TEST_SCHEDULER_TICK: std::time::Duration = std::time::Duration::from_millis(20);

/// Generous on purpose: it only has to catch a scheduler that never runs, and
/// a tight bound would fail on a loaded machine instead.
const SCHEDULER_WAIT: std::time::Duration = crate::bounded::HANG_GUARD;

/// The real scheduler task, ticking every `TEST_SCHEDULER_TICK`.
pub(crate) fn spawn_test_scheduler(
    state: std::sync::Arc<crate::ModuleState>,
    stop: tokio::sync::mpsc::Receiver<()>,
) -> tokio::task::JoinHandle<()> {
    crate::spawn_trigger_scheduler_every(
        TEST_SCHEDULER_TICK,
        state,
        stop,
        crate::DEFAULT_AUDIT_RETENTION_DAYS * crate::AUDIT_MILLIS_PER_DAY,
    )
}

/// Wait until the scheduler has begun `passes` more passes, and say whether
/// it did within `SCHEDULER_WAIT`.
///
/// Passes never overlap (the next tick is taken only after a pass returns),
/// so once two passes have begun after this call, the first of them has also
/// finished: waiting for two means one whole pass ran after the call.
pub(crate) async fn scheduler_passes(health: &crate::health::HealthState, passes: usize) -> bool {
    let mut last = health.last_scheduler_pass_ms_for_test();
    let mut seen = 0;
    tokio::time::timeout(SCHEDULER_WAIT, async {
        while seen < passes {
            tokio::time::sleep(std::time::Duration::from_millis(2)).await;
            let stamp = health.last_scheduler_pass_ms_for_test();
            if stamp != last {
                seen += 1;
                last = stamp;
            }
        }
    })
    .await
    .is_ok()
}

/// Poll `ready` every few milliseconds until it holds or `limit` passes, and
/// say whether it held.
pub(crate) async fn eventually(
    limit: std::time::Duration,
    mut ready: impl FnMut() -> bool,
) -> bool {
    tokio::time::timeout(limit, async {
        while !ready() {
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
    })
    .await
    .is_ok()
}

// Test-only entry points and fixtures for the crate root's private machinery.
// They live here rather than beside the production code they call, and lib.rs
// re-exports them to its test modules.

/// The route-binding shortcuts tests use to seat a principal on a channel.
impl crate::RouteBindings {
    pub(crate) fn insert(
        &self,
        channel: u16,
        epoch: u32,
        principal: subc_protocol::Principal,
    ) -> Result<(), crate::ModuleError> {
        self.insert_scoped(channel, epoch, principal, None)
    }

    pub(crate) fn insert_scoped(
        &self,
        channel: u16,
        epoch: u32,
        principal: subc_protocol::Principal,
        scope: Option<plexus_core::scope::CallScope>,
    ) -> Result<(), crate::ModuleError> {
        let mode = if scope.as_ref().is_some_and(|scope| scope.flow_id.is_some()) {
            subc_protocol::call_mode::CallMode::Flow
        } else {
            subc_protocol::call_mode::CallMode::Classic
        };
        self.insert_mode(channel, epoch, principal, scope, mode)
    }

    pub(crate) fn get(
        &self,
        channel: u16,
        epoch: u32,
    ) -> Result<Option<subc_protocol::Principal>, crate::ModuleError> {
        self.binding(channel, epoch)
            .map(|binding| binding.map(|binding| binding.principal))
    }
}

/// `facade_tool_reply_with_budget` with a fresh request budget.
pub(crate) fn facade_tool_reply(
    frame: &subc_protocol::Frame,
    object: &serde_json::Map<String, serde_json::Value>,
    state: &std::sync::Arc<crate::ModuleState>,
    route_bindings: &std::sync::Arc<crate::RouteBindings>,
) -> Result<serde_json::Value, crate::ModuleError> {
    crate::facade_tool_reply_with_budget(
        frame,
        object,
        state,
        route_bindings,
        crate::request_execution::RequestBudget::new(),
    )
    .map(|reply| reply.body)
}

/// One health-probe pass over every principal the scheduler would probe.
pub(crate) fn run_health_probes(state: &crate::ModuleState) {
    let principals = crate::health_probe_principals(state);
    // Each call stands for the pass that follows the one before it.
    state.runtime.probe_waits.pass_interval_for_test();
    crate::health_probes::count_connections(state, &principals);
    crate::health_probes::run_health_probes_for(state, &principals, false, || false);
}

/// `with_call_tool_result_with_repo` for a reply that names no repository.
pub(crate) fn with_call_tool_result(
    tool: Option<&str>,
    reply: serde_json::Value,
) -> serde_json::Value {
    crate::with_call_tool_result_with_repo(tool, reply, None, false)
}

/// Fail unless `frame` accepts a `route.bind`.
pub(crate) fn assert_bind_ack(frame: &subc_protocol::Frame) {
    assert_eq!(
        frame.header.ty,
        subc_protocol::FrameType::Response,
        "bind must be accepted"
    );
    let reply: serde_json::Value = serde_json::from_slice(&frame.body).expect("bind ACK JSON");
    assert!(
        reply.get("error").is_none(),
        "bind must not carry an error: {reply}"
    );
}

pub(crate) fn catalog_manifest_value(file: &str) -> serde_json::Value {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../catalog")
        .join(file);
    let source = std::fs::read_to_string(&path).unwrap_or_else(|error| panic!("{file}: {error}"));
    serde_json::from_str(&subc_jsonc::jsonc_to_json(&source).expect("normalize manifest"))
        .expect("parse manifest")
}

pub(crate) fn install_catalog_manifest(
    store: &plexus_core::PlexusStore,
    file: &str,
) -> plexus_core::manifest::AppManifest {
    let manifest =
        plexus_core::ingest_value(catalog_manifest_value(file)).expect("manifest ingests");
    store
        .upsert_manifest(plexus_core::storage::CATALOG_PRINCIPAL, &manifest)
        .expect("store reviewed manifest");
    manifest.manifest
}

/// A credential-free manifest for an MCP write whose schema can be refreshed
/// without resolving credentials.
pub(crate) fn test_mcp_manifest(
    key: &str,
    url: &str,
    schema: &serde_json::Value,
) -> plexus_core::IngestedManifest {
    let mut value = catalog_manifest_value("deepwiki.jsonc");
    value["key"] = serde_json::json!(key);
    value["transport"]["url"] = serde_json::json!(url);
    value["resource_filters"]["write_enabling"] = serde_json::json!(["team"]);
    value["actions_baseline"] = serde_json::json!([{
        "name": "held_write", "risk": "write", "input_schema": schema
    }]);
    plexus_core::ingest_value(value).expect("ingest test manifest")
}

/// Create an MCP manifest under `key` at `url` with the fixture write
/// `held_write`, restricted by the `team` filter. The app declares S1, the
/// lowest severity tier, making its write S2. Only S3 and S4 require the separate
/// approval service, so an ordinary grant can authorize this write. Require an
/// `api_key` credential; the pre-write catalog check must resolve the connection's
/// bound credential before refreshing the catalog.
pub(crate) fn test_write_manifest(key: &str, url: &str) -> plexus_core::IngestedManifest {
    plexus_core::ingest_value(serde_json::json!({
        "schema_version": 1,
        "key": key,
        "name": key,
        "description": "test vendor with one write",
        "reuse_path": "mcp_direct",
        "reuse_rationale": "test fixture",
        "tier": "S1",
        "transport": {"kind": "mcp_remote", "url": url},
        "auth": {"mode": "api_key"},
        "credential_bindings": [{
            "ref_role": "api_key", "placement": "header", "key": "Authorization",
            "prefix": "Bearer ", "required": true
        }],
        "resource_filters": {"required": [], "optional": ["team"], "write_enabling": ["team"]},
        "actions_baseline": [{"name": "held_write", "risk": "write", "input_schema":{
            "type":"object", "properties":{"team":{"type":"string"}}
        }}],
        "defaults": {"ask_first_risk": ["write", "destructive"], "rate_limit": {"calls_per_min": 30}},
        "availability": "ga"
    }))
    .expect("ingest test write manifest")
}

/// Send one facade tool call, `{name, arguments}`, through `handle_tool_request`
/// on a route bound to `principal`, and return the reply body.
///
/// `scope` is the daemon scope the bind carried. `mode` is the call mode the
/// bind recorded; `None` derives it the way `RouteBindings::insert_scoped`
/// does, from whether the scope names a flow.
pub(crate) async fn send_tool_call(
    state: &std::sync::Arc<crate::ModuleState>,
    principal: subc_protocol::Principal,
    scope: Option<plexus_core::scope::CallScope>,
    mode: Option<subc_protocol::call_mode::CallMode>,
    name: &str,
    arguments: serde_json::Value,
) -> serde_json::Value {
    const CHANNEL: u16 = 72;
    const EPOCH: u32 = 1;
    let routes = std::sync::Arc::new(crate::RouteBindings::new());
    match mode {
        Some(mode) => routes.insert_mode(CHANNEL, EPOCH, principal, scope, mode),
        None => routes.insert_scoped(CHANNEL, EPOCH, principal, scope),
    }
    .expect("bind the calling route");
    let frame = subc_protocol::Frame::build_with_version(
        subc_protocol::PROTOCOL_VERSION,
        subc_protocol::FrameType::Request,
        subc_protocol::Flags::new(false, subc_protocol::Priority::Interactive, false),
        CHANNEL,
        EPOCH,
        701,
        serde_json::to_vec(&serde_json::json!({"name": name, "arguments": arguments}))
            .expect("serialize tool request"),
    )
    .expect("build tool frame");
    let (writer, mut responses) = tokio::sync::mpsc::channel(1);
    crate::handle_tool_request(frame, &writer, state, &routes)
        .await
        .expect("tool request is handled");
    let reply = crate::bounded::recv_within(
        responses.recv(),
        crate::bounded::HANG_GUARD,
        "tool call reply",
    )
    .await;
    serde_json::from_slice(&reply.body).expect("tool reply JSON")
}

pub(crate) use crate::test_fixtures::open_file_store;

/// A migrated store in a fresh private scratch directory.
pub(crate) fn open_memory_store(_label: impl Into<String>) -> plexus_core::PlexusStore {
    plexus_core::test_scratch::open_store(&plexus_core::storage::plexus_store_descriptor(
        plexus_core::test_scratch::store_path(),
    ))
    .expect("open the scratch test store")
}

use cortexkit_role_agent_data::Op;

/// Record that this computer is receiving `agent`'s bot: the import is staged
/// and the move is neither activated nor aborted.
pub(crate) fn stage_arriving_bot(store: &plexus_core::PlexusStore, agent: &str) {
    store
        .github_move_import(
            &arriving_move(Op::Import, agent),
            None,
            serde_json::json!({}),
        )
        .unwrap();
}

/// End the move [`stage_arriving_bot`] recorded.
pub(crate) fn abort_arriving_bot(store: &plexus_core::PlexusStore, agent: &str) {
    store
        .github_move_abort(&arriving_move(Op::Abort, agent))
        .unwrap();
}

fn arriving_move(op: Op, agent: &str) -> cortexkit_role_agent_data::request::Request {
    cortexkit_role_agent_data::request::Request::decode(
        op.method(),
        &serde_json::json!({
            "cutId":"0123456789abcdef0123456789abcdef",
            "refs":[{"ref_kind":"agent","ref":agent}]
        }),
    )
    .unwrap()
}
