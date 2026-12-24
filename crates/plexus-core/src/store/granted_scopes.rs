//! What a service granted to each of the person's sign-ins, beside what the
//! plugins declare that they need.
//!
//! Several plugins can use one sign-in, and the person made it for the first of
//! them. So a plugin can be connected and still lack every permission it needs.
//!
//! The vault owns the grants. This is a copy of its last complete listing, kept
//! in memory only: the listing is read again right after each start, and an old
//! copy on disk could name a permission as missing that the person has added
//! since.

use super::PlexusStore;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::PoisonError;

pub type Scopes = BTreeSet<String>;

/// Google lists these two permissions by their addresses in what it granted,
/// whichever of the two names was asked for.
fn canonical(scope: &str) -> &str {
    match scope {
        "https://www.googleapis.com/auth/userinfo.email" => "email",
        "https://www.googleapis.com/auth/userinfo.profile" => "profile",
        scope => scope,
    }
}

/// `wanted`, parted into what `have` contains and what it lacks. Each name
/// keeps the spelling that it has in `wanted`.
pub fn split_scopes(wanted: &Scopes, have: &Scopes) -> (Scopes, Scopes) {
    let have: BTreeSet<&str> = have.iter().map(|scope| canonical(scope)).collect();
    wanted
        .iter()
        .cloned()
        .partition(|scope| have.contains(canonical(scope)))
}

impl PlexusStore {
    /// Keep what the vault's complete listing says, by credential id. A sign-in
    /// whose grant the vault doesn't know has no entry.
    pub fn note_granted_scopes(&self, granted: BTreeMap<String, Scopes>) {
        let mut noted = self
            .inner
            .granted_scopes
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if *noted == granted {
            return;
        }
        *noted = granted;
        drop(noted);
        self.inner.mark_overview_structure();
    }

    /// What this sign-in was granted, `None` when the vault hasn't said it.
    pub fn granted_scopes(&self, credential_id: &str) -> Option<Scopes> {
        self.all_granted_scopes().remove(credential_id)
    }

    pub(super) fn all_granted_scopes(&self) -> BTreeMap<String, Scopes> {
        self.inner
            .granted_scopes
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn set(scopes: &[&str]) -> Scopes {
        scopes.iter().map(|scope| (*scope).to_owned()).collect()
    }

    #[test]
    fn googles_two_names_for_one_permission_are_the_same() {
        const EMAIL: &str = "https://www.googleapis.com/auth/userinfo.email";
        const PROFILE: &str = "https://www.googleapis.com/auth/userinfo.profile";
        let (has, lacks) = split_scopes(&set(&["email", PROFILE, "x"]), &set(&[EMAIL, "profile"]));
        assert_eq!(has, set(&["email", PROFILE]));
        assert_eq!(lacks, set(&["x"]));
        let other = set(&["https://www.googleapis.com/auth/userinfo"]);
        assert_eq!(split_scopes(&other, &set(&["email"])).1, other);
    }

    #[test]
    fn only_a_changed_grant_moves_the_overview() {
        let scratch = crate::test_scratch::Scratch::database("granted-scopes");
        let store = crate::test_scratch::open_store(&crate::storage::plexus_store_descriptor(
            scratch.to_string_lossy(),
        ))
        .unwrap();
        let structure = || store.subscribe_connections_overview().borrow().structure;
        let start = structure();
        let one = BTreeMap::from([("oauth:one".to_owned(), set(&["a"]))]);
        store.note_granted_scopes(one.clone());
        assert_eq!(store.granted_scopes("oauth:one"), Some(set(&["a"])));
        assert_eq!(store.granted_scopes("oauth:two"), None);
        store.note_granted_scopes(one);
        assert_eq!(structure(), start + 1);
        store.note_granted_scopes(BTreeMap::new());
        assert_eq!(store.granted_scopes("oauth:one"), None);
        assert_eq!(structure(), start + 2);
    }
}
