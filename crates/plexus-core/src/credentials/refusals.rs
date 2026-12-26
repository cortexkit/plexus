//! When the vault hears that a service refused a credential.
use std::collections::HashMap;
use std::time::{Duration, Instant};

/// How long a service must go on refusing a key that a person stored.
///
/// The vault then asks the person for a new key, and every program that uses
/// this one stops. Services also answer 401 for some minutes when they have
/// trouble themselves, and a good key must not be lost to that.
const STORED_KEY_REFUSED_FOR: Duration = Duration::from_secs(600);

struct Refusal {
    version: u64,
    since: Instant,
    /// The vault took a report for this version. A service that goes on
    /// refusing it is no news.
    reported: bool,
}

/// The refused version of each credential, by its vault id.
#[derive(Default)]
pub(super) struct Refusals(HashMap<String, Refusal>);

impl Refusals {
    /// A service answered this version with 401. Returns whether to report it.
    pub(super) fn refused(&mut self, id: &str, version: u64, now: Instant) -> bool {
        let refusal = self
            .0
            .entry(id.to_owned())
            .and_modify(|known| {
                if known.version != version {
                    *known = Refusal {
                        version,
                        since: now,
                        reported: false,
                    };
                }
            })
            .or_insert(Refusal {
                version,
                since: now,
                reported: false,
            });
        // The vault renews every other kind by itself, so it hears at once.
        let long_enough = !id.starts_with("apikey:")
            || now.saturating_duration_since(refusal.since) >= STORED_KEY_REFUSED_FOR;
        !refusal.reported && long_enough
    }

    /// A service took the credential, so refusals before this were passing.
    pub(super) fn accepted(&mut self, id: &str) {
        if self.0.get(id).is_some_and(|refusal| !refusal.reported) {
            self.0.remove(id);
        }
    }

    pub(super) fn reported(&mut self, id: &str, version: u64) {
        if let Some(refusal) = self.0.get_mut(id) {
            refusal.reported |= refusal.version == version;
        }
    }

    #[cfg(test)]
    pub(super) fn is_reported(&self, id: &str) -> bool {
        self.0.get(id).is_some_and(|refusal| refusal.reported)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MINUTE: Duration = Duration::from_secs(60);

    #[test]
    fn a_renewable_sign_in_is_reported_at_once_and_once_for_each_version() {
        let (mut refusals, now) = (Refusals::default(), Instant::now());
        assert!(refusals.refused("oauth:google", 100, now));
        // The vault didn't take the first report.
        assert!(refusals.refused("oauth:google", 100, now + MINUTE));
        refusals.reported("oauth:google", 100);
        assert!(!refusals.refused("oauth:google", 100, now + 2 * MINUTE));
        // One service takes it, another one goes on refusing it.
        refusals.accepted("oauth:google");
        assert!(!refusals.refused("oauth:google", 100, now + 60 * MINUTE));
        assert!(refusals.refused("oauth:google", 101, now + 61 * MINUTE));
        assert!(refusals.refused("github_app:plex", 1, now));
    }

    #[test]
    fn a_stored_key_is_reported_after_ten_minutes_without_one_success() {
        let (mut refusals, now) = (Refusals::default(), Instant::now());
        assert!(!refusals.refused("apikey:exa", 3, now));
        assert!(!refusals.refused("apikey:exa", 3, now + 9 * MINUTE));
        refusals.accepted("apikey:exa");
        assert!(!refusals.refused("apikey:exa", 3, now + 11 * MINUTE));
        assert!(!refusals.refused("apikey:exa", 3, now + 20 * MINUTE));
        // Another key's trouble says nothing about this one.
        assert!(!refusals.refused("apikey:github", 3, now + 21 * MINUTE));
        assert!(refusals.refused("apikey:exa", 3, now + 21 * MINUTE));
        refusals.reported("apikey:exa", 3);
        assert!(!refusals.refused("apikey:exa", 3, now + 40 * MINUTE));
        // A new key starts from nothing.
        assert!(!refusals.refused("apikey:exa", 4, now + 41 * MINUTE));
        assert!(refusals.refused("apikey:exa", 4, now + 51 * MINUTE));
    }

    #[test]
    fn a_report_for_an_older_version_doesnt_settle_the_newer_one() {
        let (mut refusals, now) = (Refusals::default(), Instant::now());
        assert!(refusals.refused("oauth:google", 100, now));
        assert!(refusals.refused("oauth:google", 101, now));
        refusals.reported("oauth:google", 100);
        assert!(refusals.refused("oauth:google", 101, now));
    }
}
