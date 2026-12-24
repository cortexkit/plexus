//! The digest of what each shipped plugin can do.

use super::*;
use crate::catalog_consumer::{agent_plugin, body, connector_key};
use std::collections::BTreeMap;
use std::path::Path;

/// A person's signed permission holds this digest, on all of their computers. If one changes
/// while its package stays the same, every permission for that plugin stops counting. So a
/// change here belongs to a package that asks for something else now, and to nothing else.
#[test]
fn the_digest_of_every_shipped_plugin_is_pinned() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut digests = BTreeMap::new();
    for folder in std::fs::read_dir(root.join("../../plugins")).unwrap() {
        let folder = folder.unwrap().path();
        if !folder.is_dir() {
            continue;
        }
        let read = |name: &str| -> Value {
            let bytes = std::fs::read(folder.join(name))
                .unwrap_or_else(|error| panic!("{}/{name}: {error}", folder.display()));
            serde_json::from_slice(&bytes).unwrap()
        };
        let package = read("ck.json");
        let name = package["name"].as_str().unwrap();
        let (_, capability) = body::parse(&package).unwrap().server.unwrap();
        let mcp = read("mcp.json");
        let built = agent_plugin::Server::parse(&mcp)
            .unwrap()
            .build(&connector_key(name).unwrap(), &capability)
            .unwrap();
        let digest = plexus_core::fleet_guard::reach_digest(
            &built.manifest.manifest,
            built.key_provider,
            &built.scopes,
        );
        digests.insert(name.to_owned(), digest.unwrap());
    }
    assert!(!digests.is_empty());
    let written = format!("{}\n", serde_json::to_string_pretty(&digests).unwrap());
    let path = root.join("tests/fixtures/plugin-reach-v1.json");
    if std::env::var("PLEXUS_REGENERATE_PLUGIN_REACH").as_deref() == Ok("1") {
        std::fs::write(&path, &written).unwrap();
    }
    assert_eq!(std::fs::read_to_string(&path).unwrap(), written);
}
