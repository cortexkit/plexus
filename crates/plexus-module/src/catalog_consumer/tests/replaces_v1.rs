use super::{check_without_fleet, Check, CheckPackage, EmptyFleet, PackageStatus, Value, CHECK};
use crate::catalog_consumer::{
    blobs::{self, CatalogPeer},
    dispatch, parse_catalog_manifest, Refusal,
};
use plexus_core::{jcs::sha256_hex, storage::catalog_plugins::ReviewedPlugin, PlexusStore};
use serde_json::json;
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Mutex,
};

const FIRST_INSTALL: &[u8] =
    include_bytes!("../../../tests/fixtures/catalog-consumer-replaces-v1/first-install.json");
const UPDATE: &[u8] =
    include_bytes!("../../../tests/fixtures/catalog-consumer-replaces-v1/update.json");
const UPDATE_WITHOUT_CAPABILITY: &[u8] = include_bytes!(
    "../../../tests/fixtures/catalog-consumer-replaces-v1/update-without-capability.json"
);
const PRESENT_DEPENDENCY: &[u8] =
    include_bytes!("../../../tests/fixtures/catalog-consumer-replaces-v1/present-dependency.json");
const REPLACES_MISMATCH: &[u8] =
    include_bytes!("../../../tests/fixtures/catalog-consumer-replaces-v1/replaces-mismatch.json");
const REPLACED_PACKAGE_UNAVAILABLE: &[u8] = include_bytes!(
    "../../../tests/fixtures/catalog-consumer-replaces-v1/replaced-package-unavailable.json"
);
const ARCHIVES: [&[u8]; 4] = [
    include_bytes!(
        "../../../tests/fixtures/catalog-consumer-replaces-v1/packages/plugin-base-skills-1.0.0.tar"
    ),
    include_bytes!(
        "../../../tests/fixtures/catalog-consumer-replaces-v1/packages/plugin-dependent-1.0.0.tar"
    ),
    include_bytes!(
        "../../../tests/fixtures/catalog-consumer-replaces-v1/packages/plugin-linear-1.0.0.tar"
    ),
    include_bytes!(
        "../../../tests/fixtures/catalog-consumer-replaces-v1/packages/plugin-linear-2.0.0.tar"
    ),
];
const LINEAR: &str = "@cortexkit/plugin-linear";

fn request_params(sample: &[u8]) -> Value {
    let [exchange]: [Value; 1] = serde_json::from_slice(sample).unwrap();
    let bytes = exchange["request_bytes"].as_str().unwrap().as_bytes();
    let mut request: Value = serde_json::from_slice(bytes).unwrap();
    assert_eq!(request["method"], CHECK);
    assert_eq!(request["params"]["review"], "compact/v2");
    request["params"].take()
}

fn single_package(check: &Check) -> &CheckPackage {
    let [entry] = check.packages.as_slice() else {
        panic!("expected one package, got {}", check.packages.len());
    };
    entry
}

#[test]
fn ento_update_decodes_the_replaced_pin_and_ignores_extra_members() {
    fn assert_update(params: Value) {
        let check: Check = serde_json::from_value(params).unwrap();
        let entry = single_package(&check);
        assert!(entry.status == PackageStatus::Added);
        assert_eq!(entry.pin.name, "@cortexkit/plugin-linear");
        assert_eq!(entry.pin.version(), "2.0.0");
        let pin = entry.replaces.as_ref().unwrap();
        assert_eq!(pin.name, "@cortexkit/plugin-linear");
        assert_eq!(pin.kind, "plugin");
        assert_eq!(pin.version(), "1.0.0");
        assert_eq!(
            pin.manifest_sha256,
            "bed96ded27646e5165b956254d2ea9a67c9b0bb68835b72913b6ea38dc55b443"
        );
        assert_eq!(
            pin.archive_sha256,
            "37b3564e07e9fafeccfdd7fc3a2ba6b50eaf2d5a2bbdfab51eee2dc668c46650"
        );
    }

    let mut params = request_params(UPDATE);
    assert_update(params.clone());
    let pin = &mut params["packages"][0]["replaces"];
    // The signed package entry carries metadata that must not affect the
    // identity and digests in the decoded pin.
    for (key, value) in pin.as_object_mut().unwrap() {
        if !matches!(
            key.as_str(),
            "name" | "kind" | "version" | "manifest_sha256" | "archive_sha256"
        ) {
            *value = json!({"ignored": true});
        }
    }
    assert_update(params);
}

#[test]
fn ento_first_install_has_no_replaces() {
    let check: Check = serde_json::from_value(request_params(FIRST_INSTALL)).unwrap();
    let entry = single_package(&check);
    assert!(entry.status == PackageStatus::Added);
    assert_eq!(entry.pin.name, "@cortexkit/plugin-base-skills");
    assert!(entry.replaces.is_none());
}

#[test]
fn ento_update_without_capability_has_no_replaces() {
    let check: Check = serde_json::from_value(request_params(UPDATE_WITHOUT_CAPABILITY)).unwrap();
    let entry = single_package(&check);
    assert!(entry.status == PackageStatus::Added);
    assert_eq!(entry.pin.name, "@cortexkit/plugin-linear");
    assert_eq!(entry.pin.version(), "2.0.0");
    assert!(entry.replaces.is_none());
}

#[test]
fn ento_present_dependency_is_not_an_added_package() {
    let check: Check = serde_json::from_value(request_params(PRESENT_DEPENDENCY)).unwrap();
    let [dependency, added] = check.packages.as_slice() else {
        panic!("expected two packages, got {}", check.packages.len());
    };
    assert_eq!(dependency.pin.name, "@cortexkit/plugin-base-skills");
    assert!(dependency.status == PackageStatus::Present);
    assert!(dependency.replaces.is_none());
    assert_eq!(added.pin.name, "@cortexkit/plugin-dependent");
    assert!(added.status == PackageStatus::Added);
    assert!(added.replaces.is_none());
}

#[tokio::test]
async fn ento_replaces_requires_an_added_entry_of_the_same_name_and_kind() {
    for (field, value) in [
        ("status", "present"),
        ("name", "@cortexkit/plugin-other"),
        ("kind", "flow"),
    ] {
        let mut params = request_params(UPDATE);
        let entry = &mut params["packages"][0];
        let target = if field == "status" {
            entry
        } else {
            &mut entry["replaces"]
        };
        target[field] = json!(value);
        let reply = check_without_fleet(CHECK, &params, &|method: &'static str, _: Value| {
            panic!("invalid replaces ({field}) must not trigger {method}")
        })
        .await;
        assert_eq!(reply["error"]["code"], "invalid_params", "{field}: {reply}");
        assert_eq!(
            reply["error"]["message"],
            "replaces must pin the same package and kind on an added entry",
            "{field}: {reply}"
        );
    }
}

/// One vendored package archive, indexed by the digests a check request pins.
struct Archive {
    archive_sha256: String,
    manifest_sha256: String,
    members: BTreeMap<String, &'static [u8]>,
}

impl Archive {
    /// Lists the members of an uncompressed ustar archive. The vendored
    /// archives hold only regular files at the archive root.
    fn new(tar: &'static [u8]) -> Self {
        let mut members = BTreeMap::new();
        let mut offset = 0;
        loop {
            let header = &tar[offset..offset + 512];
            if header.iter().all(|byte| *byte == 0) {
                break;
            }
            assert_eq!(&header[257..263], b"ustar\0");
            assert_eq!(header[156], b'0', "expected a regular file");
            assert!(header[345..500].iter().all(|byte| *byte == 0));
            let field = |range: std::ops::Range<usize>| {
                std::str::from_utf8(&header[range])
                    .unwrap()
                    .trim_matches(['\0', ' '])
            };
            let size = usize::from_str_radix(field(124..136), 8).unwrap();
            let start = offset + 512;
            members.insert(field(0..100).to_owned(), &tar[start..start + size]);
            offset = start + size.div_ceil(512) * 512;
        }
        Self {
            archive_sha256: sha256_hex(tar),
            manifest_sha256: sha256_hex(members["ck.json"]),
            members,
        }
    }
}

fn linear_1_0_0() -> Archive {
    Archive::new(ARCHIVES[2])
}

/// Serves `catalog.read_blob` and `catalog.read_member` from the vendored
/// archives by digest. Reads of an archive listed as down go to a real
/// Entorhinal peer with no connection file, so they fail exactly as an
/// unavailable Entorhinal route does.
struct ArchivePeer {
    archives: Vec<Archive>,
    down: BTreeSet<String>,
    route_down: blobs::Entorhinal<'static>,
    reads: Mutex<Vec<(String, String)>>,
}

impl ArchivePeer {
    fn new(down: &[&str]) -> Self {
        Self {
            archives: ARCHIVES.into_iter().map(Archive::new).collect(),
            down: down.iter().map(|digest| (*digest).to_owned()).collect(),
            route_down: blobs::Entorhinal::new(None),
            reads: Mutex::default(),
        }
    }

    fn read_archive(&self, archive_sha256: &str, path: &str) -> bool {
        self.reads
            .lock()
            .unwrap()
            .iter()
            .any(|(archive, read)| archive == archive_sha256 && read == path)
    }

    fn read_any(&self, archive_sha256: &str) -> bool {
        self.reads
            .lock()
            .unwrap()
            .iter()
            .any(|(archive, _)| archive == archive_sha256)
    }
}

impl CatalogPeer for ArchivePeer {
    async fn call(&self, method: &'static str, params: Value) -> Result<Value, Refusal> {
        let archive = self
            .archives
            .iter()
            .find(|archive| match method {
                "catalog.read_blob" => params["sha256"] == archive.manifest_sha256.as_str(),
                "catalog.read_member" => {
                    params["archive_sha256"] == archive.archive_sha256.as_str()
                }
                method => panic!("unexpected method: {method}"),
            })
            .unwrap_or_else(|| panic!("no vendored archive serves {method} {params}"));
        if self.down.contains(&archive.archive_sha256) {
            return self.route_down.call(method, params).await;
        }
        let path = match method {
            "catalog.read_blob" => "ck.json",
            _ => params["path"].as_str().unwrap(),
        };
        let bytes = archive
            .members
            .get(path)
            .unwrap_or_else(|| panic!("{} has no member {path}", archive.archive_sha256));
        self.reads
            .lock()
            .unwrap()
            .push((archive.archive_sha256.clone(), path.to_owned()));
        Ok(super::chunk(
            bytes,
            params["offset"].as_u64().unwrap_or(0) as usize,
            params["length"].as_u64().unwrap_or(1024 * 1024) as usize,
        ))
    }
}

fn memory_store() -> PlexusStore {
    crate::test_support::open_memory_store("catalog-consumer-replaces-v1")
}

/// Records `plugin-linear` 1.0.0 as installed with the given digests and the
/// connector manifest from its vendored archive.
fn install_linear_1_0_0(store: &PlexusStore, manifest_sha256: &str, archive_sha256: &str) {
    let archive = linear_1_0_0();
    let connector = std::str::from_utf8(archive.members["connector.json"]).unwrap();
    let reviewed = ReviewedPlugin {
        package: LINEAR.into(),
        version: "1.0.0".into(),
        manifest_sha256: manifest_sha256.into(),
        archive_sha256: archive_sha256.into(),
        key_provider: None,
        scopes: Default::default(),
        manifest: parse_catalog_manifest(connector).unwrap(),
    };
    store
        .apply_catalog_plugins("installed", &[reviewed], &BTreeSet::new())
        .unwrap();
}

fn install_matching_linear_1_0_0(store: &PlexusStore) {
    let archive = linear_1_0_0();
    install_linear_1_0_0(store, &archive.manifest_sha256, &archive.archive_sha256);
}

async fn run(sample: &[u8], store: &PlexusStore, peer: &ArchivePeer) -> Value {
    dispatch(CHECK, &request_params(sample), peer, store, &EmptyFleet).await
}

fn only_fact(reply: &Value) -> &Value {
    assert_eq!(reply["result"]["ok"], true, "{reply}");
    let facts = reply["result"]["facts"].as_array().unwrap();
    assert_eq!(facts.len(), 1, "{reply}");
    &facts[0]
}

const OLD_URL: &str = "https://mcp.linear.app/sse";
const NEW_URL: &str = "https://mcp.linear.app/mcp";

/// Both Linear versions sign in with the general `mcp` OAuth profile, which
/// binds the sign-in to the exact server address. Moving the address from
/// `/sse` to `/mcp` therefore changes the sign-in as well as the URL, so the
/// update has a `sign_in` row next to the `url` row, and the new version needs
/// a sign-in for its new address.
fn assert_linear_update(reply: &Value) {
    let fact = only_fact(reply);
    assert_eq!(
        fact["update"],
        json!({
            "from_version":"1.0.0",
            "keeps_access":false,
            "rows":[
                {"label":"url", "change":"changed", "before":OLD_URL, "after":NEW_URL},
                {
                    "label":"sign_in",
                    "change":"changed",
                    "before":{"provider":"mcp", "resource":OLD_URL},
                    "after":{"provider":"mcp", "resource":NEW_URL},
                },
            ],
        }),
        "{reply}"
    );
    assert_eq!(
        fact["needs"],
        json!([{"provider":"mcp", "resource":NEW_URL}]),
        "{reply}"
    );
}

const MISMATCH_REASON: &str =
    "replaces_mismatch: the installed plugin does not match replaces by version and both digests";
const UNAVAILABLE_REASON: &str = "replaced_package_unavailable: could not review the replaced package (catalog_read_failed: Entorhinal route unavailable)";

fn assert_refused(reply: &Value, reason: &str) {
    assert_eq!(
        reply,
        &json!({"result":{"ok":false,"refusals":[{"package":LINEAR,"reason":reason}]}})
    );
}

#[test]
fn ento_archives_match_the_request_pins() {
    let params = request_params(UPDATE);
    let next = &params["packages"][0];
    let replaced = &next["replaces"];
    let archive = Archive::new(ARCHIVES[3]);
    assert_eq!(next["archive_sha256"], archive.archive_sha256.as_str());
    assert_eq!(next["manifest_sha256"], archive.manifest_sha256.as_str());
    let archive = linear_1_0_0();
    assert_eq!(replaced["archive_sha256"], archive.archive_sha256.as_str());
    assert_eq!(
        replaced["manifest_sha256"],
        archive.manifest_sha256.as_str()
    );
}

#[tokio::test]
async fn ento_update_with_a_matching_record_compares_against_the_record() {
    let store = memory_store();
    install_matching_linear_1_0_0(&store);
    let peer = ArchivePeer::new(&[]);
    let reply = run(UPDATE, &store, &peer).await;
    assert_linear_update(&reply);
    assert!(!peer.read_any(&linear_1_0_0().archive_sha256));
}

#[tokio::test]
async fn ento_update_without_a_record_reads_the_replaced_archive() {
    let store = memory_store();
    let peer = ArchivePeer::new(&[]);
    let reply = run(UPDATE, &store, &peer).await;
    assert_linear_update(&reply);
    let replaced = linear_1_0_0().archive_sha256;
    assert!(peer.read_archive(&replaced, "ck.json"));
    assert!(peer.read_archive(&replaced, "connector.json"));
}

#[tokio::test]
async fn ento_mcp_url_change_also_changes_the_sign_in() {
    // Compared against the installed record and against the replaced archive,
    // the exact sign-in address must change with the server address.
    let with_record = memory_store();
    install_matching_linear_1_0_0(&with_record);
    for store in [with_record, memory_store()] {
        let reply = run(UPDATE, &store, &ArchivePeer::new(&[])).await;
        let rows = only_fact(&reply)["update"]["rows"].as_array().unwrap();
        let sign_in = rows
            .iter()
            .find(|row| row["label"] == "sign_in")
            .unwrap_or_else(|| panic!("no sign_in row: {reply}"));
        assert_eq!(sign_in["change"], "changed");
        assert_eq!(sign_in["before"]["resource"], OLD_URL);
        assert_eq!(sign_in["after"]["resource"], NEW_URL);
    }
}

#[tokio::test]
async fn ento_update_with_a_different_record_is_replaces_mismatch() {
    let store = memory_store();
    install_linear_1_0_0(
        &store,
        &sha256_hex(b"another ck.json"),
        &sha256_hex(b"another archive"),
    );
    let reply = run(UPDATE, &store, &ArchivePeer::new(&[])).await;
    assert_refused(&reply, MISMATCH_REASON);
}

#[tokio::test]
async fn ento_update_with_the_replaced_route_down_is_replaced_package_unavailable() {
    let store = memory_store();
    let peer = ArchivePeer::new(&[&linear_1_0_0().archive_sha256]);
    let reply = run(UPDATE, &store, &peer).await;
    assert_refused(&reply, UNAVAILABLE_REASON);
}

#[tokio::test]
async fn ento_first_install_has_a_null_update() {
    let reply = run(FIRST_INSTALL, &memory_store(), &ArchivePeer::new(&[])).await;
    let fact = only_fact(&reply);
    assert_eq!(fact["package"], "@cortexkit/plugin-base-skills");
    assert_eq!(fact["update"], Value::Null, "{reply}");
}

#[tokio::test]
async fn ento_update_without_capability_compares_against_the_record() {
    let store = memory_store();
    install_matching_linear_1_0_0(&store);
    let peer = ArchivePeer::new(&[]);
    let reply = run(UPDATE_WITHOUT_CAPABILITY, &store, &peer).await;
    assert_linear_update(&reply);
    assert!(!peer.read_any(&linear_1_0_0().archive_sha256));
}

#[tokio::test]
async fn ento_present_connectorless_dependency_needs_no_record() {
    let reply = run(PRESENT_DEPENDENCY, &memory_store(), &ArchivePeer::new(&[])).await;
    let fact = only_fact(&reply);
    assert_eq!(fact["package"], "@cortexkit/plugin-dependent");
    assert_eq!(fact["update"], Value::Null, "{reply}");
}

#[tokio::test]
async fn ento_refusal_reasons_match_the_recorded_consumer_replies() {
    let mismatched = memory_store();
    install_linear_1_0_0(
        &mismatched,
        &sha256_hex(b"another ck.json"),
        &sha256_hex(b"another archive"),
    );
    let replaced = linear_1_0_0().archive_sha256;
    for (sample, store, down) in [
        (REPLACES_MISMATCH, mismatched, None),
        (
            REPLACED_PACKAGE_UNAVAILABLE,
            memory_store(),
            Some(&replaced),
        ),
    ] {
        let peer = ArchivePeer::new(down.map(String::as_str).as_slice());
        let reply = run(sample, &store, &peer).await;
        let [exchange]: [Value; 1] = serde_json::from_slice(sample).unwrap();
        let decode = |field: &str| -> Value {
            serde_json::from_str(exchange[field].as_str().unwrap()).unwrap()
        };
        let consumer = decode("consumer_reply_bytes");
        let review = decode("review_refusal_bytes");
        let actual = reply["result"]["refusals"].as_array().unwrap();
        for recorded in [
            &consumer["result"]["refusals"],
            &review["detail"]["refusals"],
        ] {
            let recorded = recorded.as_array().unwrap();
            assert_eq!(actual.len(), recorded.len(), "{reply}");
            for (actual, recorded) in actual.iter().zip(recorded) {
                assert_eq!(actual["package"], recorded["package"]);
                assert_eq!(
                    actual["reason"].as_str().unwrap().as_bytes(),
                    recorded["reason"].as_str().unwrap().as_bytes(),
                );
            }
        }
    }
}
