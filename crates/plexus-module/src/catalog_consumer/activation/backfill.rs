use super::{store_failure, CatalogPeer, Claims, Refusal};
use crate::blocking_section;
use crate::catalog_consumer::{key_is_loaded, review_package, Package, ReviewedConnector};
use plexus_core::diag;
use plexus_core::storage::catalog_plugins::{is_local_plugin, Install};
use plexus_core::PlexusStore;
use std::collections::BTreeSet;

#[derive(Default)]
pub(super) struct Backfill {
    logged: BTreeSet<(String, String)>,
}

impl Backfill {
    pub(super) async fn run(
        &mut self,
        store: &PlexusStore,
        peer: &impl CatalogPeer,
    ) -> Result<bool, Refusal> {
        let installed =
            blocking_section(|| store.catalog_plugin_installs()).map_err(store_failure)?;
        let legacy = installed.iter().filter(|row| {
            !is_local_plugin(&row.package)
                && (row.capability_tag.is_none()
                    || row.capability_title.is_none()
                    || row.capability_summary.is_none())
        });
        let pins: BTreeSet<_> = legacy.clone().map(pin).collect();
        self.logged.retain(|entry| pins.contains(entry));
        if pins.is_empty() {
            return Ok(false);
        }
        let mut claims = blocking_section(|| Claims::load(store, &installed, |_| true))?;
        let mut changed = false;
        for install in legacy {
            let result = review(install, store, peer).await.and_then(|connector| {
                // A failed backfill must not claim any names or tags.
                let mut next = claims.clone();
                next.claim(
                    &install.package,
                    Some(&connector.capability.tag),
                    &connector.tool_names,
                )?;
                let saved = blocking_section(|| {
                    store.backfill_catalog_plugin_capability(install, &connector.capability)
                })
                .map_err(store_failure)?;
                if saved {
                    claims = next;
                }
                Ok(saved)
            });
            match result {
                Ok(saved) => changed |= saved,
                Err(error) if self.logged.insert(pin(install)) => {
                    diag!(warn catalog: "plugin {:?} capability backfill deferred ({}): {:?}", install.package, error.code, error.detail);
                }
                Err(_) => {}
            }
        }
        Ok(changed)
    }
}

fn pin(install: &Install) -> (String, String) {
    (install.package.clone(), install.manifest_sha256.clone())
}

async fn review(
    install: &Install,
    store: &PlexusStore,
    peer: &impl CatalogPeer,
) -> Result<ReviewedConnector, Refusal> {
    let package = Package {
        name: install.package.clone(),
        kind: "plugin".into(),
        version: install.version.clone().into(),
        manifest_sha256: install.manifest_sha256.clone(),
        archive_sha256: install.archive_sha256.clone(),
    };
    let mismatch = || {
        Refusal::new(
            "connector_manifest_invalid",
            "signed connector does not match the stored install",
        )
    };
    let reviewed = review_package(
        &package,
        peer,
        |key| blocking_section(|| key_is_loaded(store, &package.name, key)),
        Some(&install.version),
    )
    .await?
    .ok_or_else(mismatch)?;
    let old = blocking_section(|| store.cached_manifest(&install.key)).map_err(store_failure)?;
    if *old != reviewed.manifest.manifest
        || install.key_provider != reviewed.key_provider
        || install
            .capability_tag
            .as_ref()
            .is_some_and(|tag| *tag != reviewed.capability.tag)
    {
        return Err(mismatch());
    }
    Ok(reviewed)
}
