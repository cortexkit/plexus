//! The digest of what each shipped plugin can do.

use super::*;
use crate::catalog_consumer::{agent_plugin, body, connector_key};
use plexus_core::fleet_guard::{new_record_id, offer_sections, PlaceForRecords, PluginDescription};
use std::collections::BTreeMap;
use std::path::Path;

/// A person's signed permission holds this digest, on all of their computers. If one changes
/// while its package stays the same, every permission for that plugin stops counting. So a
/// change here belongs to a package that asks for something else now, and to nothing else.
#[test]
fn the_digest_of_every_shipped_plugin_is_pinned() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let descriptor =
        plexus_core::storage::plexus_store_descriptor(plexus_core::test_scratch::store_path());
    let store = plexus_core::test_scratch::open_store(&descriptor).unwrap();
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
        // The words of a permission have a limit, and a plugin with many tools that act
        // without asking could exceed it. It would then never count on several computers.
        let plugin = PluginDescription::new(
            name,
            name,
            &built.manifest.manifest,
            built.key_provider,
            &built.scopes,
        )
        .unwrap();
        let place = PlaceForRecords {
            fleet_id: "fleet-example".into(),
            computers: ["0".repeat(32)].into(),
        };
        let question = (vec![&plugin], vec!["agent_example"]);
        let offer = offer_sections(&store, &place, &[question], 1, &mut new_record_id).unwrap();
        assert!(offer.is_some(), "{name} can't be shared");
    }
    assert!(!digests.is_empty());
    let written = format!("{}\n", serde_json::to_string_pretty(&digests).unwrap());
    let path = root.join("tests/fixtures/plugin-reach-v1.json");
    if std::env::var("PLEXUS_REGENERATE_PLUGIN_REACH").as_deref() == Ok("1") {
        std::fs::write(&path, &written).unwrap();
    }
    assert_eq!(std::fs::read_to_string(&path).unwrap(), written);
}
