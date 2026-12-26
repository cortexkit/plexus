use super::{
    aft_import_selectors, import_handle, invoke_selectors, resolve_repositories,
    InstallationReader, InventoryHandle, AGENT_NOT_LOCAL,
};
use crate::github::credential::app_reference;
use crate::storage::{
    github_store::{GithubHandle, GithubImportRow},
    PlexusStore,
};

/// How long after a try at a new bot the next one follows.
pub const REPROBE_INTERVAL_MS: i64 = 15 * 60 * 1000;

pub(crate) struct Carrier {
    pub suffix: &'static str,
    pub principal: &'static str,
    pub kind: &'static str,
    pub risk: &'static str,
    pub selectors: &'static [&'static str],
}

/// These supplement the shared import defaults: Prefrontal's existing grant,
/// and AFT's GitHub reads, bot writes, and the reads and additional writes they
/// can dispatch. Together they match the carrier grants of onboarded bots.
/// None grants authority to an agent or binds a repository; the bot still needs
/// a repository binding to read and both a binding and an agent grant to write.
pub(crate) const VAULT_APP_IMPORT_ADDITIONAL_CARRIERS: &[Carrier] = &[Carrier {
    suffix: "poll",
    principal: "direct",
    kind: "poll",
    risk: "read",
    selectors: &["github.issue_timeline.list"],
}];

/// An App identity from the vault's scoped listing, after the watcher validates
/// the metadata and checks that the named agent is live.
pub struct AttestedApp<'a> {
    pub slug: &'a str,
    pub agent: &'a str,
    pub app_id: i64,
}

pub enum AttestedImport {
    Imported { proven: bool },
    AlreadyImported,
}

pub enum ExistingAttestedApp {
    Enabled,
    Disabled { next_probe_at_ms: Option<i64> },
    Conflict,
}

impl AttestedApp<'_> {
    /// Find a previous import by vault record, not by connection or agent.
    pub fn existing(
        &self,
        store: &PlexusStore,
    ) -> Result<Option<ExistingAttestedApp>, cortexkit_store::StoreError> {
        Ok(store
            .github_handle_identity_for_record(&app_reference(self.slug))?
            .map(|existing| {
                if existing.app_id != self.app_id || existing.agent != self.agent {
                    ExistingAttestedApp::Conflict
                } else if existing.enabled {
                    ExistingAttestedApp::Enabled
                } else {
                    ExistingAttestedApp::Disabled {
                        next_probe_at_ms: existing.next_probe_at_ms,
                    }
                }
            }))
    }

    /// Import only the handle and carrier grants. Listing the installation's
    /// repositories through the vault proves the App installation is usable.
    /// There are no bound repositories to check yet. Commit that proof with
    /// the handle so policy apply cannot use a handle whose probe failed.
    ///
    /// `lives_here` asks Agents and Projects whether the Fonso lives on this
    /// computer. It is asked before the vault read and again after it, because
    /// that read can last long enough for the Fonso to move away.
    pub fn import(
        &self,
        store: &PlexusStore,
        reader: &dyn InstallationReader,
        now: i64,
        lives_here: &dyn Fn() -> bool,
    ) -> Result<AttestedImport, String> {
        self.import_over(store, reader, now, lives_here, None)
    }

    /// Import this App in place of the Fonso's present bot `old`. The caller has
    /// proved that the old GitHub App is gone and that this is the Fonso's only
    /// one. Removing the old bot and importing the new one is one transaction.
    /// What the person had restricted on the old bot stays restricted.
    ///
    /// Refuses with `write_in_flight` while a request of the old bot is on its
    /// way, and with `bot_changed` if `old` is not the Fonso's bot any more.
    /// Neither lasts, so the caller tries again after either.
    pub fn replace(
        &self,
        store: &PlexusStore,
        reader: &dyn InstallationReader,
        now: i64,
        lives_here: &dyn Fn() -> bool,
        old: &GithubHandle,
    ) -> Result<AttestedImport, String> {
        self.import_over(store, reader, now, lives_here, Some(old))
    }

    fn import_over(
        &self,
        store: &PlexusStore,
        reader: &dyn InstallationReader,
        now: i64,
        lives_here: &dyn Fn() -> bool,
        replaces: Option<&GithubHandle>,
    ) -> Result<AttestedImport, String> {
        if !lives_here() {
            return Err(AGENT_NOT_LOCAL.into());
        }
        let item = self.inventory_handle();
        let mut handle = import_handle(&item);
        let proven = resolve_repositories(reader, &item).is_ok();
        if !lives_here() {
            return Err(AGENT_NOT_LOCAL.into());
        }
        if proven {
            handle.status = "enabled".into();
            handle.proven_at = Some(now);
        }
        let created = store
            .import_attested_github_handle(
                &GithubImportRow {
                    handle,
                    repositories: Vec::new(),
                    grants: Vec::new(),
                    module_actions: aft_import_selectors(invoke_selectors(
                        crate::github::facade::effects::primary_writes(),
                    ))
                    .into_iter()
                    .collect(),
                    policies: Vec::new(),
                },
                (!proven).then(|| now.saturating_add(REPROBE_INTERVAL_MS)),
                replaces,
            )
            .map_err(|_| "import_store_failed")??;
        if created {
            Ok(AttestedImport::Imported { proven })
        } else {
            Ok(AttestedImport::AlreadyImported)
        }
    }

    /// Retry an incomplete installation proof whose durable cooldown has elapsed.
    /// The caller has just found that the Fonso lives here; `lives_here` asks
    /// again after the vault read, because the Fonso can move away during it.
    pub fn reprobe(
        &self,
        store: &PlexusStore,
        reader: &dyn InstallationReader,
        now: i64,
        lives_here: &dyn Fn() -> bool,
    ) -> Result<bool, cortexkit_store::StoreError> {
        let item = self.inventory_handle();
        let handle = import_handle(&item);
        let next = now.saturating_add(REPROBE_INTERVAL_MS);
        let Some(claim) = store.claim_attested_probe(&handle, now, next)? else {
            return Ok(false);
        };
        if resolve_repositories(reader, &item).is_err() || !lives_here() {
            return Ok(false);
        }
        store.complete_attested_probe(&handle, claim, now)
    }

    fn inventory_handle(&self) -> InventoryHandle {
        InventoryHandle {
            app_handle_id: self.slug.into(),
            agent_id: self.agent.into(),
            app_id: self.app_id,
            installation_id: None,
            credential_id: app_reference(self.slug),
            status: "disabled".into(),
            grants: Vec::new(),
        }
    }
}
