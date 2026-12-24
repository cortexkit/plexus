//! Which protocol a server speaks is asked once and remembered. A server that
//! answered that question wrongly, because it was being restarted or a proxy
//! answered for it, must be usable again without restarting this program.

use super::tests::{config, response};
use super::*;
use crate::test_http::FixedRequestServer;

const MODERN: &str = "2026-07-28";

fn list(transport: &McpRemoteTransport, endpoint: &str) -> Result<Vec<String>, McpRemoteError> {
    let connection = McpConnection {
        connection_id: "server".into(),
        config: config(endpoint.into()),
    };
    transport
        .discover(
            &connection,
            &ResolvedCredential::new(b"CANARY".to_vec(), None, 1),
        )
        .map(|tools| tools.into_iter().map(|tool| tool.name).collect())
}

/// A server that speaks only the new protocol once `script` has no answer
/// left. An answer of the script is a status and the versions of a discovery
/// result, or a refusal without a body.
fn server(
    requests: usize,
    script: Vec<(u16, Option<Value>)>,
) -> (String, FixedRequestServer, Arc<Mutex<Vec<String>>>) {
    let methods = Arc::new(Mutex::new(Vec::new()));
    let log = methods.clone();
    let (base, task) = FixedRequestServer::start(requests, "mcp-era", move |index, wire| {
        let rpc: Value = serde_json::from_str(wire.split_once("\r\n\r\n").unwrap().1).unwrap();
        let method = rpc["method"].as_str().unwrap().to_owned();
        log.lock().unwrap().push(method.clone());
        let discovered = |versions: &Value| json!({"resultType":"complete","supportedVersions":versions,"capabilities":{"tools":{}}});
        let (status, result) = match (script.get(index), method.as_str()) {
            (Some((status, versions)), _) => (*status, versions.as_ref().map(discovered)),
            (None, "server/discover") => (200, Some(discovered(&json!([MODERN])))),
            (None, "tools/list") => (
                200,
                Some(json!({"resultType":"complete",
                    "tools":[{"name":"search","inputSchema":{"type":"object"}}]})),
            ),
            // The new protocol has no handshake.
            (None, _) => (404, None),
        };
        let body = result.map_or_else(String::new, |result| {
            json!({"jsonrpc":"2.0","id":rpc["id"],"result":result}).to_string()
        });
        response(status, &body, "")
    });
    (format!("{base}/mcp"), task, methods)
}

#[test]
fn a_passing_refusal_does_not_fix_the_old_protocol() {
    for status in [404, 408] {
        let (endpoint, task, methods) = server(4, vec![(status, None)]);
        let transport = McpRemoteTransport::default();
        assert!(list(&transport, &endpoint).is_err(), "{status}");
        assert_eq!(list(&transport, &endpoint).unwrap(), ["search"], "{status}");
        task.join().unwrap();
        assert_eq!(
            *methods.lock().unwrap(),
            [
                "server/discover",
                "initialize",
                "server/discover",
                "tools/list"
            ]
        );
    }
}

#[test]
fn an_unknown_version_is_asked_again_after_some_minutes() {
    let (endpoint, task, methods) = server(3, vec![(200, Some(json!(["2099-01-01"])))]);
    let clock = TransportClock::manual();
    let transport = McpRemoteTransport::default().with_clock(clock.clone());
    let unsupported = |result| matches!(result, Err(McpRemoteError::UnsupportedProtocol));
    assert!(unsupported(list(&transport, &endpoint)));
    clock.sleep(Duration::from_secs(4 * 60));
    assert!(
        unsupported(list(&transport, &endpoint)),
        "not asked every time"
    );
    assert_eq!(methods.lock().unwrap().len(), 1);
    clock.sleep(Duration::from_secs(60));
    assert_eq!(list(&transport, &endpoint).unwrap(), ["search"]);
    task.join().unwrap();
}

#[test]
fn a_removed_connection_leaves_no_answer_behind() {
    let (endpoint, task, _) = server(3, vec![(200, Some(json!(["2099-01-01"])))]);
    let transport = McpRemoteTransport::default();
    assert!(list(&transport, &endpoint).is_err());
    // Removing a plugin and installing it again uses the same connection id.
    transport.unregister_connection("server");
    assert_eq!(list(&transport, &endpoint).unwrap(), ["search"]);
    task.join().unwrap();
}
