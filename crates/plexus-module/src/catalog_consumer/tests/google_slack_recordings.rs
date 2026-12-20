use super::{
    dispatch, picks,
    signed_folder::{Folders, SignedFolder},
    Refusal, CHECK,
};
use crate::catalog_consumer::activation::tests::apply_pins_for_test;
use plexus_core::jcs::sha256_hex;
use serde_json::{json, Value};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::Path,
};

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

fn read_requests(root: &Path) -> BTreeMap<String, String> {
    let sums = fs::read_to_string(root.join("SHA256SUMS")).unwrap();
    assert_eq!(
        sha256_hex(sums.as_bytes()),
        "e06fa1c2caaf5da6eccbd5ff223edaaa86f9275a53dd2e3416e3d9be910fa7d6",
        "Agents and Projects export SHA256SUMS"
    );
    let mut listed = BTreeSet::from(["SHA256SUMS".to_owned()]);
    let mut requests = BTreeMap::new();
    for line in sums.lines() {
        let (digest, file) = line.split_once("  ").unwrap();
        listed.insert(file.to_owned());
        let bytes =
            fs::read_to_string(root.join(file)).unwrap_or_else(|err| panic!("{file}: {err}"));
        assert_eq!(sha256_hex(bytes.as_bytes()), digest, "{file}");
        if let Some(case) = file.strip_suffix(".request.json") {
            requests.insert(case.to_owned(), bytes);
        }
    }
    let present: BTreeSet<_> = fs::read_dir(root)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .collect();
    assert_eq!(present, listed, "Agents and Projects export files");
    requests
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
    requests: BTreeMap<String, String>,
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
        package: &SignedFolder,
        replaces: Option<(&SignedFolder, &str)>,
    ) {
        let store = crate::test_support::open_memory_store(name);
        let mut folders = vec![package];
        if let Some((old, _)) = replaces {
            apply_pins_for_test(&store, &Folders(&[old]), vec![old.pin.clone()]).await;
            folders.push(old);
        }
        let request_bytes = &self.requests[name];
        let request: Value = serde_json::from_str(request_bytes).unwrap();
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
        let [fact] = result["facts"].as_array().unwrap().as_slice() else {
            panic!("{name}: expected one package fact: {result}");
        };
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

        let record = json!([{
            "case": name,
            "outcome": "response",
            "request_bytes": request_bytes,
            "reply_bytes": serde_json::to_string(&reply).unwrap(),
        }]);
        let actual = format!("{}\n", serde_json::to_string_pretty(&record).unwrap());
        let path = self.root.join(format!("{name}.json"));
        if self.regenerate {
            fs::write(path, actual).unwrap();
        } else {
            assert_eq!(
                actual,
                fs::read_to_string(&path).unwrap(),
                "{name}: recording bytes"
            );
        }
    }
}

#[tokio::test]
async fn google_slack_recordings_match_the_real_handler() {
    let fixtures = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
    let root = fixtures.join("plugin-check-google-slack-v1");
    let recordings = Recordings {
        root: &root,
        requests: read_requests(&fixtures.join("entorhinal-consumer-requests-google-slack-v1")),
        regenerate: std::env::var("PLEXUS_REGENERATE_PLUGIN_CHECK_GOOGLE_SLACK_V1").as_deref()
            == Ok("1"),
    };
    let installs = PLUGINS.map(|plugin| format!("{plugin}-first-install"));
    let updates = UPDATES.map(|(plugin, _)| format!("{plugin}-scope-update"));
    assert_eq!(
        recordings.requests.keys().collect::<BTreeSet<_>>(),
        installs.iter().chain(&updates).collect(),
        "Agents and Projects export cases"
    );
    let originals = PLUGINS.map(|plugin| {
        let package =
            SignedFolder::from_dir(&root.join("packages").join(format!("{plugin}-1.0.0")));
        assert_eq!(package.pin["version"], "1.0.0");
        pin_archive(package)
    });
    for (name, package) in installs.iter().zip(&originals) {
        recordings.check(name, package, None).await;
    }
    for (name, (plugin, scope)) in updates.iter().zip(UPDATES) {
        let index = PLUGINS.iter().position(|name| *name == plugin).unwrap();
        let old = &originals[index];
        let next = recordings.package_copy(plugin, "1.0.1", &with_added_scope(old, plugin, scope));
        recordings.check(name, &next, Some((old, scope))).await;
    }
}
