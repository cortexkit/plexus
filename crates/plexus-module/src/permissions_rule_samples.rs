use super::*;
use std::fs;
use std::sync::atomic::{AtomicUsize, Ordering};

const FIXTURE_TIME_MS: i64 = 1_765_324_800_000; // 10 Dec 2025, UTC.

#[derive(Default)]
struct NamedFleet(AtomicUsize);

impl catalog_consumer::Fleet for NamedFleet {
    async fn identity(&self) -> Result<Value, catalog_consumer::Refusal> {
        self.0.fetch_add(1, Ordering::Relaxed);
        Ok(json!({"agents":[{"agentId":"agent-a","displayName":"ALF"}]}))
    }
}

#[tokio::test]
async fn permissions_list_rule_samples() {
    let scratch = Scratch::database("permissions-rule-samples");
    let store = Arc::new(plexus_core::test_scratch::open_store(&descriptor(&scratch)).unwrap());
    let (state, _) = state_for(store.clone());
    seed_mail(&store, "direct");
    let owner = "direct";
    let connection = store.connection(owner, MAIL).unwrap().unwrap();
    assert!(store
        .rebind_credential_reference(owner, MAIL, connection.generation, "oauth:gmail:work")
        .unwrap());
    let alf = || RuleHolder::Agent("agent-a".into());
    let rows = [
        ("exact", exact_allow(&store, owner)),
        (
            "domain",
            add(
                &store,
                owner,
                alf(),
                email(TargetScope::Domain, "example.com"),
                RuleEffect::Allow,
                RuleOrigin::App,
            ),
        ),
        (
            "action",
            add(
                &store,
                owner,
                alf(),
                RuleTarget::Action,
                RuleEffect::Allow,
                RuleOrigin::App,
            ),
        ),
        (
            "deny",
            add(
                &store,
                owner,
                RuleHolder::AnyLocal,
                email(TargetScope::Exact, "x@example.com"),
                RuleEffect::Deny,
                RuleOrigin::App,
            ),
        ),
        (
            "any_alfonso",
            add(
                &store,
                owner,
                RuleHolder::AnyLocal,
                email(TargetScope::Domain, "example.com"),
                RuleEffect::Allow,
                RuleOrigin::App,
            ),
        ),
    ];
    assert_eq!(
        sql(&scratch)
            .execute(
                "UPDATE target_rules SET created_at_ms = ?1",
                [FIXTURE_TIME_MS]
            )
            .unwrap(),
        rows.len()
    );
    let reader = || {
        let (writer, _) = mpsc::channel(1);
        DaemonScopeReader::new(writer, 1, Arc::new(PendingControlReplies::default()))
    };
    let fleet = NamedFleet::default();
    let utc = plexus_core::permissions::RuleDateZone::Utc;
    let reply = permissions::list_reply(&state, None, FIXTURE_TIME_MS, utc, &fleet, reader()).await;
    assert_eq!(
        fleet.0.load(Ordering::Relaxed),
        1,
        "look up the same Fonso only once"
    );
    let listed = reply["result"]["grants"].as_array().unwrap();
    assert_eq!(listed.len(), rows.len());

    let next_year = FIXTURE_TIME_MS + 365 * 86_400_000;
    let later = permissions::list_reply(
        &state,
        Some("agent-a"),
        next_year,
        plexus_core::permissions::RuleDateZone::Utc,
        &fleet,
        reader(),
    )
    .await;
    let exact = later["result"]["grants"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["card_ref"] == "card-42")
        .unwrap();
    assert_eq!(
        exact["scope_label"],
        "ALF may send mail to abc@example.com, from your answer on 10 Dec 2025"
    );
    let stable = rows
        .into_iter()
        .map(|(name, id)| {
            assert!(id.starts_with("plxr_"));
            let mut row = listed.iter().find(|row| row["id"] == id).unwrap().clone();
            if name == "deny" {
                assert_eq!(row["effect"], "deny");
            } else {
                assert!(row.get("effect").is_none());
            }
            let subject = if name == "action" {
                "Test Mail (work): Draft"
            } else {
                "Test Mail (work): Send mail"
            };
            assert_eq!(row["subject_label"], subject);
            row["id"] = json!(format!("plxr_fixture_{name}"));
            row
        })
        .collect::<Vec<_>>();
    check_sample(json!({"result":{"grants":stable}}));
}

fn check_sample(sample: Value) {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/person-action-rules-v1");
    let file = "permissions-list.json";
    let bytes = format!("{}\n", serde_json::to_string_pretty(&sample).unwrap());
    let checksum = format!("{}  {file}", plexus_core::jcs::sha256_hex(bytes.as_bytes()));
    let sums_path = root.join("SHA256SUMS");
    if std::env::var("PLEXUS_REGENERATE_PERMISSIONS_RULE_FIXTURE").as_deref() == Ok("1") {
        fs::write(root.join(file), &bytes).unwrap();
        let prior = fs::read_to_string(&sums_path).unwrap();
        let mut sums = prior
            .lines()
            .filter(|line| !line.ends_with(&format!("  {file}")))
            .chain(std::iter::once(checksum.as_str()))
            .collect::<Vec<_>>();
        sums.sort_by_key(|line| line.split_once("  ").unwrap().1);
        fs::write(&sums_path, format!("{}\n", sums.join("\n"))).unwrap();
    }
    assert_eq!(fs::read_to_string(root.join(file)).unwrap(), bytes);
    assert!(fs::read_to_string(sums_path)
        .unwrap()
        .lines()
        .any(|line| line == checksum));
}
