use std::sync::{Arc, Mutex};

use cortexkit_role_budget::{CatalogAnswer, LastLimits, Limits, Verdict};
use serde::{Deserialize, Serialize};

use crate::storage::PlexusStore;

#[derive(Default, Deserialize, Serialize)]
struct State {
    limits: LastLimits,
    catalog: Option<CatalogAnswer>,
    position: u64,
}

#[derive(Default)]
pub(super) struct SpendMemory {
    store: Option<Arc<PlexusStore>>,
    state: Mutex<State>,
}

impl SpendMemory {
    pub(super) fn load(store: Arc<PlexusStore>) -> Self {
        let state = store.web_search_spend_memory().and_then(|state| {
            state
                .map(|state| serde_json::from_str(&state))
                .transpose()
                .map_err(|error| cortexkit_store::StoreError::Backend(error.to_string()))
        });
        let state = match state {
            Ok(state) => state.unwrap_or_default(),
            Err(error) => {
                tracing::warn!(target: "search", %error, "could not read remembered search spending limits");
                State::default()
            }
        };
        Self {
            store: Some(store),
            state: Mutex::new(state),
        }
    }

    fn state(&self) -> std::sync::MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|error| error.into_inner())
    }

    pub(super) fn last_catalog(&self) -> Option<CatalogAnswer> {
        self.state().catalog
    }

    pub(super) fn word(&self) -> Option<Limits> {
        self.state().limits.word().cloned()
    }

    pub(super) fn catalog_read(&self, catalog: CatalogAnswer) {
        let mut state = self.state();
        if state.catalog != Some(catalog) {
            state.catalog = Some(catalog);
            self.save(&state);
        }
    }

    pub(super) fn asked(&self) -> u64 {
        let mut state = self.state();
        state.position += 1;
        state.position
    }

    pub(super) fn answered(&self, asked_at: u64, verdict: Option<(&Verdict, Option<Limits>)>) {
        let mut state = self.state();
        state.position += 1;
        if let Some((verdict, limits)) = verdict {
            let before = state.limits.word().cloned();
            let answered_at = state.position;
            state.limits.observe(asked_at, answered_at, verdict, limits);
            // Even when a limit answer repeats, it advances ordering in memory.
            // After a restart, every question predating the stored position is gone.
            if before.as_ref() != state.limits.word() {
                self.save(&state);
            }
        }
    }

    fn save(&self, state: &State) {
        if let Some(store) = &self.store {
            let encoded = serde_json::to_string(state).expect("spend memory is JSON");
            if let Err(error) = store.save_web_search_spend_memory(&encoded) {
                tracing::warn!(target: "search", %error, "could not save remembered search spending limits");
            }
        }
    }
}
