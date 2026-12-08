use std::sync::{Arc, RwLock};

/// A snapshot of the managed settings that affect prompts and approvals.
#[derive(Clone, Copy, Debug, Default)]
pub struct SafetyChoices {
    pub skip_repeat_choices: bool,
    pub allow_ask_first_writes: bool,
    pub allow_remote_reads: bool,
    pub require_card_presence: bool,
}

/// Shared by the config watcher and every clone of the governance engine.
#[derive(Clone, Default)]
pub struct SafetySettings(Arc<RwLock<SafetyChoices>>);

impl SafetySettings {
    pub fn choices(&self) -> SafetyChoices {
        *self.0.read().expect("safety settings lock")
    }

    pub fn apply(&self, choices: SafetyChoices) {
        *self.0.write().expect("safety settings lock") = choices;
    }
}
