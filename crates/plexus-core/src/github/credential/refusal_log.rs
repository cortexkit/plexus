use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use crate::credentials::VaultRefusal;

const WINDOW: Duration = Duration::from_secs(60);
const MAX_KEYS: usize = 256;

#[derive(Clone, Copy, Hash, PartialEq, Eq)]
pub(crate) enum VaultKeyPath {
    Narrowed,
    Broad,
}

#[derive(Hash, PartialEq, Eq)]
struct Key {
    handle: String,
    repository: String,
    code: Option<String>,
    path: VaultKeyPath,
    policy_kind: Option<String>,
}

struct Seen {
    last_logged: Instant,
    last_seen: Instant,
    suppressed: u64,
}

#[derive(Default)]
pub(crate) struct VaultRefusalLog(Mutex<HashMap<Key, Seen>>);

impl VaultRefusalLog {
    pub(crate) fn log(
        &self,
        handle: &str,
        action: &str,
        policy_kind: Option<&str>,
        repository: &str,
        path: VaultKeyPath,
        refusal: VaultRefusal,
    ) {
        let code = refusal.code.as_deref().unwrap_or("<absent>");
        let class = refusal.class.as_deref().unwrap_or("<absent>");
        let count = {
            let mut keys = self.0.lock().unwrap_or_else(|p| p.into_inner());
            Self::record(
                &mut keys,
                Key {
                    handle: handle.into(),
                    repository: repository.into(),
                    code: refusal.code.clone(),
                    path,
                    policy_kind: policy_kind.map(str::to_owned),
                },
                Instant::now(),
            )
        };
        if let Some(count) = count {
            let (path, operation) = match path {
                VaultKeyPath::Narrowed => ("narrowed", "credential.policy_token"),
                VaultKeyPath::Broad => ("broad", "credential.get_scoped"),
            };
            // The kind names a fixed catalog policy kind, never a request path.
            let policy_kind = policy_kind.unwrap_or("-");
            crate::diag!(warn governance:
                "GitHub bot credential refused: handle={handle} action={action} policy_kind={policy_kind} repository={repository} key_path={path} operation={operation} vault_code={code:?} vault_class={class:?} count={count}");
        }
    }

    fn record(keys: &mut HashMap<Key, Seen>, key: Key, now: Instant) -> Option<u64> {
        if let Some(seen) = keys.get_mut(&key) {
            seen.last_seen = now;
            if now.duration_since(seen.last_logged) < WINDOW {
                seen.suppressed = seen.suppressed.saturating_add(1);
                return None;
            }
            seen.last_logged = now;
            return Some(std::mem::take(&mut seen.suppressed).saturating_add(1));
        }
        if keys.len() == MAX_KEYS {
            keys.retain(|_, seen| now.duration_since(seen.last_seen) < WINDOW);
        }
        // Keep tracking live bursts rather than evicting their keys. At
        // capacity, an untracked refusal is still visible to the operator.
        if keys.len() < MAX_KEYS {
            keys.insert(
                key,
                Seen {
                    last_logged: now,
                    last_seen: now,
                    suppressed: 0,
                },
            );
        }
        Some(1)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(repository: &str, path: VaultKeyPath) -> Key {
        key_with_kind(repository, path, None)
    }

    fn key_with_kind(repository: &str, path: VaultKeyPath, policy_kind: Option<&str>) -> Key {
        Key {
            handle: "app".into(),
            repository: repository.into(),
            code: Some("not_installed".into()),
            path,
            policy_kind: policy_kind.map(str::to_owned),
        }
    }

    #[test]
    fn counts_repeats_until_the_minute_boundary_and_separates_key_paths() {
        let mut keys = HashMap::new();
        let start = Instant::now();
        let record = |keys: &mut _, second, path| {
            VaultRefusalLog::record(
                keys,
                key("org/repo", path),
                start + Duration::from_secs(second),
            )
        };
        use VaultKeyPath::{Broad, Narrowed};
        assert_eq!(record(&mut keys, 0, Narrowed), Some(1));
        assert_eq!(record(&mut keys, 1, Narrowed), None);
        assert_eq!(record(&mut keys, 59, Narrowed), None);
        assert_eq!(record(&mut keys, 59, Broad), Some(1));
        assert_eq!(record(&mut keys, 60, Narrowed), Some(3));
        assert_eq!(record(&mut keys, 61, Narrowed), None);
        assert_eq!(record(&mut keys, 120, Narrowed), Some(2));
        // Two narrowed refusals with different policy kinds share the
        // repository but log separately within the same minute.
        let start_kinds = Instant::now();
        let mut kind_keys = HashMap::new();
        let record_kind = |keys: &mut _, kind: Option<&str>| {
            VaultRefusalLog::record(keys, key_with_kind("org/repo", Narrowed, kind), start_kinds)
        };
        assert_eq!(
            record_kind(&mut kind_keys, Some("github.issue.get")),
            Some(1)
        );
        assert_eq!(
            record_kind(&mut kind_keys, Some("github.pull_request.get")),
            Some(1)
        );
        assert_eq!(record_kind(&mut kind_keys, Some("github.issue.get")), None);
    }

    #[test]
    fn full_cache_logs_new_keys_without_evicting_live_bursts() {
        let mut keys = HashMap::new();
        let start = Instant::now();
        use VaultKeyPath::Broad;
        for i in 0..MAX_KEYS {
            assert_eq!(
                VaultRefusalLog::record(&mut keys, key(&format!("org/repo-{i}"), Broad), start),
                Some(1)
            );
        }
        assert_eq!(
            VaultRefusalLog::record(&mut keys, key("org/overflow", Broad), start),
            Some(1)
        );
        assert_eq!(keys.len(), MAX_KEYS);
        assert!(!keys.contains_key(&key("org/overflow", Broad)));
        assert_eq!(
            VaultRefusalLog::record(&mut keys, key("org/repo-0", Broad), start),
            None
        );

        let later = start + WINDOW;
        assert_eq!(
            VaultRefusalLog::record(&mut keys, key("org/overflow", Broad), later),
            Some(1)
        );
        assert_eq!(
            VaultRefusalLog::record(&mut keys, key("org/overflow", Broad), later),
            None
        );
        assert_eq!(keys.len(), 1);
    }
}
