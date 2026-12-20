use super::{
    dispatch, picks,
    signed_folder::{Folders, SignedFolder},
    Refusal, CHECK,
};
use crate::catalog_consumer::activation::tests::apply_pins_for_test;
use plexus_core::jcs::sha256_hex;
use serde_json::{json, Value};
use std::{fs, path::Path};

#[path = "../../../tests/support/package_archive.rs"]
mod archive;

const PLUGINS: [&str; 9] = [
    "google-calendar",
    "google-chat",
    "google-docs",
    "google-drive",
    "google-gmail",
    "google-sheets",
    "google-slides",
    "google-tasks",
    "slack",
];
const UPDATES: [(&str, &str); 2] = [
    (
        "google-gmail",
        "https://www.googleapis.com/auth/gmail.compose",
    ),
    ("slack", "bookmarks:read"),
];

fn pin_archive(mut folder: SignedFolder) -> SignedFolder {
    let ck: Value = serde_json::from_slice(&folder.members["ck.json"]).unwrap();
    let guide = ck["body"]["capability"]["guide"].as_str().unwrap();
    assert_eq!(folder.members.len(), 4, "{}", folder.pin["name"]);
    let members = ["ck.json", "mcp.json", "plugin.json", guide]
        .map(|path| (path, folder.members[path].as_slice()));
    let (archive, _) = archive::package_archive(members);
    folder.pin["archive_sha256"] = json!(sha256_hex(&archive));
    folder
}

fn request_pin(folder: &SignedFolder) -> Value {
    let mut pin = folder.pin.clone();
    // The pinned Agents and Projects requests include catalog metadata alongside
    // the digests. Reuse their fixture publisher, not a live signing identity.
    pin["publisher_fingerprint"] =
        json!("137af88167ddd3e764d8e0772c4c6fe5a9f0ce5ecc0eb891e2cc05b13b9d1b1b");
    pin["capabilities"] = json!([]);
    pin["has_scripts"] = json!(false);
    pin["range"] = json!(format!("={}", pin["version"].as_str().unwrap()));
    pin["root"] = json!(true);
    pin["root_certified"] = json!(true);
    pin["trust"] = json!("trusted");
    pin
}

struct ReviewFleet;

impl picks::Fleet for ReviewFleet {
    async fn identity(&self) -> Result<Value, Refusal> {
        Ok(json!({"agents":[{"agentId":"agent_0000000000000001","displayName":"Ada"}]}))
    }
}

fn with_added_scope(old: &SignedFolder, plugin: &str, scope: &str) -> SignedFolder {
    let mut members = old.members.clone();
    let mut ck: Value = serde_json::from_slice(&members.remove("ck.json").unwrap()).unwrap();
    let mut portable: Value = serde_json::from_slice(&members["plugin.json"]).unwrap();
    let mut mcp: Value = serde_json::from_slice(&members["mcp.json"]).unwrap();
    ck["version"] = json!("1.0.1");
    portable["version"] = ck["version"].clone();
    let scopes = mcp["mcpServers"][plugin]["extensions"]["io.cortexkit"]["auth"]["scopes"]
        .as_array_mut()
        .unwrap();
    assert!(
        !scopes.contains(&json!(scope)),
        "{plugin} already uses {scope}"
    );
    scopes.push(json!(scope));
    members.insert("plugin.json".into(), serde_json::to_vec(&portable).unwrap());
    members.insert("mcp.json".into(), serde_json::to_vec(&mcp).unwrap());
    SignedFolder::assemble(ck, members)
}

struct Recordings<'a> {
    root: &'a Path,
    regenerate: bool,
}

impl Recordings<'_> {
    fn package_copy(&self, plugin: &str, version: &str, source: &SignedFolder) -> SignedFolder {
        let dir = self
            .root
            .join("packages")
            .join(format!("{plugin}-{version}"));
        assert_eq!(source.pin["version"], version);
        if self.regenerate {
            for (path, bytes) in &source.members {
                let path = dir.join(path);
                fs::create_dir_all(path.parent().unwrap()).unwrap();
                fs::write(path, bytes).unwrap();
            }
        }
        let copy = SignedFolder::from_dir(&dir);
        assert_eq!(copy.members, source.members, "{}", dir.display());
        pin_archive(copy)
    }

    async fn check(
        &self,
        name: &str,
        packages: &[&SignedFolder],
        replaces: Option<(&SignedFolder, &str)>,
    ) {
        let store = crate::test_support::open_memory_store(name);
        let mut pins: Vec<_> = packages
            .iter()
            .map(|package| request_pin(package))
            .collect();
        let mut folders = packages.to_vec();
        if let Some((old, _)) = replaces {
            assert_eq!(pins.len(), 1);
            apply_pins_for_test(&store, &Folders(&[old]), vec![old.pin.clone()]).await;
            pins[0]["replaces"] = request_pin(old);
            folders.push(old);
        }
        let plan_id = format!("install-review-v2:{}", sha256_hex(name.as_bytes()));
        let request = json!({
            "method": CHECK,
            "params": {
                "accepts": ["picks.note"],
                "connect_ref": "0123456789abcdef0123456789abcdef",
                "packages": pins,
                "plan_id": plan_id,
                "review": "compact/v2",
            },
        });
        let request_bytes = serde_json::to_string(&request).unwrap();
        let path = self.root.join(format!("{name}.json"));
        let expected = (!self.regenerate).then(|| fs::read_to_string(&path).unwrap());
        let request = if let Some(expected) = &expected {
            let [exchange]: [Value; 1] = serde_json::from_str(expected).unwrap();
            let recorded = exchange["request_bytes"].as_str().unwrap();
            assert_eq!(recorded, request_bytes, "{name}: request bytes");
            serde_json::from_str(recorded).unwrap()
        } else {
            request
        };
        let method = request["method"].as_str().unwrap();
        assert_eq!(method, CHECK);
        let reply = dispatch(
            method,
            &request["params"],
            &Folders(&folders),
            &store,
            &ReviewFleet,
        )
        .await;
        let result = &reply["result"];
        assert_eq!(result["ok"], true, "{name}: {reply}");
        let facts = result["facts"].as_array().unwrap();
        assert_eq!(facts.len(), packages.len(), "{name}");
        for (fact, package) in facts.iter().zip(packages) {
            assert_eq!(fact["package"], package.pin["name"], "{name}");
            assert_eq!(fact["version"], package.pin["version"], "{name}");
            let update = &fact["update"];
            if let Some((old, scope)) = replaces {
                assert_eq!(update["from_version"], old.pin["version"], "{name}");
                assert_eq!(update["keeps_access"], false, "{name}");
                assert_eq!(update["removed_scopes"], json!([]), "{name}");
                let [added] = update["added_scopes"].as_array().unwrap().as_slice() else {
                    panic!("{name}: expected one added scope: {update}");
                };
                assert_eq!(added["scope"], scope, "{name}");
            } else {
                assert!(update.is_null(), "{name}: unexpected update fact: {update}");
            }
        }

        let record = json!([{
            "case": name,
            "outcome": "response",
            "request_bytes": request_bytes,
            "reply_bytes": serde_json::to_string(&reply).unwrap(),
        }]);
        let actual = format!("{}\n", serde_json::to_string_pretty(&record).unwrap());
        if let Some(expected) = expected {
            assert_eq!(actual, expected, "{name}: recording bytes");
        } else {
            fs::write(path, actual).unwrap();
        }
    }
}

#[tokio::test]
async fn google_slack_recordings_match_the_real_handler() {
    let crate_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let root = crate_dir.join("tests/fixtures/plugin-check-google-slack-v1");
    let recordings = Recordings {
        root: &root,
        regenerate: std::env::var("PLEXUS_REGENERATE_PLUGIN_CHECK_GOOGLE_SLACK_V1").as_deref()
            == Ok("1"),
    };
    let originals = PLUGINS.map(|plugin| {
        let package =
            SignedFolder::from_dir(&root.join("packages").join(format!("{plugin}-1.0.0")));
        assert_eq!(package.pin["version"], "1.0.0");
        pin_archive(package)
    });
    for (plugin, package) in PLUGINS.iter().zip(&originals) {
        recordings
            .check(&format!("{plugin}-first-install"), &[package], None)
            .await;
    }
    recordings
        .check(
            "all-first-install",
            &originals.iter().collect::<Vec<_>>(),
            None,
        )
        .await;
    for (plugin, scope) in UPDATES {
        let index = PLUGINS.iter().position(|name| *name == plugin).unwrap();
        let old = &originals[index];
        let next = recordings.package_copy(plugin, "1.0.1", &with_added_scope(old, plugin, scope));
        recordings
            .check(
                &format!("{plugin}-scope-update"),
                &[&next],
                Some((old, scope)),
            )
            .await;
    }
}
