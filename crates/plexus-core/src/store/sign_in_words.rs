//! What a Fonso reads when a service can't be asked because there is no
//! credential for it, and only the person or another computer can change that.

use super::{connection_display_name, PlexusStore, CATALOG_PRINCIPAL};
use crate::credentials::{CredentialError, TransientCredentialError};
use crate::manifest::{AppManifest, AuthMode};
use std::sync::Arc;

impl PlexusStore {
    fn readable_manifest(&self, app_key: &str) -> Option<Arc<AppManifest>> {
        self.parsed_manifest(CATALOG_PRINCIPAL, app_key)
            .ok()
            .flatten()
            .and_then(Result::ok)
    }

    /// The sentence for a plugin, or a server that the person added, without a
    /// working sign-in. It has to hold both when the service ended the sign-in
    /// and when there never was one, because the store can't tell them apart.
    pub fn sign_in_needed_text(&self, app_key: &str) -> String {
        let manifest = self.readable_manifest(app_key);
        let manifest = manifest.as_deref();
        let name = connection_display_name(app_key, manifest.map(|m| m.name.as_str()));
        // Alfonso has no field for a key on the plugin's page, only a sign-in.
        let uses_key = manifest
            .is_some_and(|m| matches!(m.auth.mode, AuthMode::ApiKey | AuthMode::OptionalApiKey));
        let what_to_do = if uses_key {
            "needs a working key. The person can enter it in Alfonso, under 'Sign-ins & keys'."
        } else {
            "needs a sign-in. The person can do it in Alfonso, on its page in the Catalog."
        };
        format!("{name} {what_to_do} Don't repeat the call before that.")
    }

    /// The message of a call that wasn't sent because the vault gave no
    /// credential for its connection.
    pub fn no_credential_text(
        &self,
        owner: &str,
        connection_id: &str,
        app_key: &str,
        error: &CredentialError,
    ) -> String {
        match error {
            CredentialError::AuthRequired
                if self
                    .is_catalog_plugin_connection(owner, connection_id, app_key)
                    .unwrap_or(false) =>
            {
                self.sign_in_needed_text(app_key)
            }
            CredentialError::Transient(TransientCredentialError::HomeUnreachable) => {
                let manifest = self.readable_manifest(app_key);
                let name =
                    connection_display_name(app_key, manifest.as_deref().map(|m| m.name.as_str()));
                format!(
                    "The sign-in for {name} is kept on another of the person's computers, which \
                     can't be reached now. It works again when that computer is on."
                )
            }
            _ => "credential could not be resolved".into(),
        }
    }
}

#[cfg(test)]
#[path = "sign_in_words_tests.rs"]
mod tests;
