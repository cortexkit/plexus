//! Why a service can't be reached, on its row of the overview and in health.

use super::*;
use crate::proxies::{self, Answer, Kind, TestProxy};
use plexus_core::connect_problem::ConnectProblem;

const PLUGIN: &str = "plugin-ck__mcp";

/// The stored health after a failed probe with this cause.
fn failed_probe(problem: ConnectProblem) -> Value {
    json!({"reason":"catalog_refresh_failed","problem":problem.code()})
}

fn row(overview: &Value, id: &str) -> Value {
    let rows = overview["connections"].as_array().unwrap();
    rows.iter()
        .find(|row| row["connection_id"] == id)
        .unwrap()
        .clone()
}

pub(super) async fn capture() -> Value {
    let mut rig = Rig::new();
    let store = rig.state.store().clone();
    seed(&store);
    seed_server_listed(&store);
    for (id, problem) in [
        ("plugin-ck__linear", ConnectProblem::ProxyUnreachable),
        (PLUGIN, ConnectProblem::CertificateUntrusted),
    ] {
        assert!(store
            .set_connection_health("direct", id, "degraded", &failed_probe(problem))
            .unwrap());
    }
    rig.bind(Some("alfonso-desktop")).await;
    body(&rig.call(OVERVIEW, json!({})).await)
}

/// Every problem has a digest of its own, and the row has none for a cause that isn't
/// in the list, or once it isn't degraded any more.
#[tokio::test]
async fn the_overview_shows_a_problem_while_the_connection_is_degraded_for_it() {
    let mut rig = Rig::new();
    let store = rig.state.store().clone();
    seed(&store);
    rig.bind(Some("alfonso-desktop")).await;
    let id = "plugin-ck__linear";
    let mut digests = std::collections::BTreeSet::new();
    let mut read = async |status: &str, health: Value, problem: Value| {
        store
            .set_connection_health("direct", id, status, &health)
            .unwrap();
        let overview = body(&rig.call(OVERVIEW, json!({})).await);
        let row = row(&overview, id);
        assert_eq!(row["problem"], problem, "{status} {health}");
        if let Some(code) = problem["code"].as_str() {
            assert_eq!(row["causes"], json!([{"code":code,"group":"connection"}]));
        } else {
            assert!(row.get("causes").is_none());
        }
        overview["digest"].as_str().unwrap().to_owned()
    };
    let without = read(
        "degraded",
        json!({"reason":"catalog_refresh_failed"}),
        Value::Null,
    )
    .await;
    for problem in ConnectProblem::ALL {
        let shown = json!({"code":problem.code(),"text":problem.text()});
        digests.insert(read("degraded", failed_probe(problem), shown).await);
    }
    assert_eq!(digests.len(), ConnectProblem::ALL.len());
    assert!(!digests.contains(&without));
    let unknown = json!({"reason":"catalog_refresh_failed","problem":"from_a_newer_version"});
    assert_eq!(read("degraded", unknown, Value::Null).await, without);
    let active = failed_probe(ConnectProblem::ProxyRefused);
    read("active", active, Value::Null).await;
}

/// From the real probe to what the person reads: the problem comes, changes and goes
/// with the next probe that gets through.
#[tokio::test]
async fn probes_bring_change_and_clear_the_problem() {
    const TEST: &str =
        "connections_app_tests::connection_problem::probes_bring_change_and_clear_the_problem";
    const CHILD: &str = "PLEXUS_PROBE_PROXY_TEST_CHILD";
    if std::env::var_os(CHILD).is_none() {
        let pem = plexus_core::test_scratch::Scratch::file("probe-proxy-tls", "ca.pem");
        std::fs::write(pem.path(), proxies::CA_PEM).unwrap();
        crate::bounded::child_test_output(
            TEST,
            &[
                (CHILD, "1"),
                ("SSL_CERT_FILE", &pem.path().to_string_lossy()),
                ("SSL_CERT_DIR", ""),
            ],
            "probe through a proxy",
        );
        return;
    }

    let (port, _) = proxies::start_service(proxies::TRUSTED);
    let mut rig = Rig::new();
    let store = rig.state.store().clone();
    seed_server_listed_at(&store, &format!("https://{}/mcp", proxies::SERVICE));
    rig.bind(Some("alfonso-desktop")).await;
    let first = body(&rig.call(OVERVIEW, json!({})).await)["digest"].clone();
    let watch = rig
        .request(17, 3, json!({"method":WATCH,"params":{"digest":first}}))
        .await;
    for (url, problem) in [
        (
            proxies::missing_proxy_url(),
            Some(ConnectProblem::ProxyUnreachable),
        ),
        (
            TestProxy::start(Kind::Connect, Answer::Refuse(403)).url(),
            Some(ConnectProblem::ProxyRefused),
        ),
        (
            TestProxy::start(Kind::Connect, Answer::LeadTo(port)).url(),
            None,
        ),
    ] {
        proxies::set_for_everything(&url);
        let state = rig.state.clone();
        let probed = tokio::task::spawn_blocking(move || {
            let probed = state.runtime.reconciler.health_probe_connection(
                "direct",
                PLUGIN,
                state.runtime.credential_source().as_ref(),
            );
            crate::background::refresh_store_health(&state, &[]);
            probed.map(|_| ())
        })
        .await
        .unwrap();
        let notice = body(&rig.frame(watch).await);
        let overview = body(&rig.call(OVERVIEW, json!({})).await);
        assert_eq!(notice["digest"], overview["digest"]);
        let row = row(&overview, PLUGIN);
        let detail = match crate::background::health_report(&rig.state) {
            ModuleControlResponse::HealthCheck { detail, .. } => detail.unwrap_or_default(),
            other => panic!("expected health check, got {other:?}"),
        };
        match problem {
            Some(problem) => {
                let error = probed.unwrap_err().to_string();
                assert!(error.ends_with(problem.cause()), "{error}");
                assert_eq!(row["state"], "degraded");
                assert_eq!(
                    row["problem"],
                    json!({"code":problem.code(),"text":problem.text()})
                );
                let note = format!("Demo MCP can't be reached: {}", problem.cause());
                assert!(detail.contains(&note), "{detail}");
            }
            None => {
                probed.unwrap();
                assert_eq!(row["state"], "active");
                assert!(row.get("problem").is_none(), "{row}");
                assert!(!detail.contains("can't be reached"), "{detail}");
            }
        }
    }
    assert_eq!(rig.cancel(watch).await.header.ty, FrameType::StreamEnd);
}
