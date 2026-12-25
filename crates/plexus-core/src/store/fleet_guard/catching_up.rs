//! What the records allow again once this computer has caught up with its group.
//!
//! Only the Permissions page and the notice that it changed read this. No check of a call may:
//! until then a removal can be missing here, so the Fonso has to ask.

use super::*;
use crate::storage::fleet_allows::{allows_in, one_for_each, SharedAllow};

/// Access to a plugin that doesn't count yet.
pub(crate) struct PausedAccess {
    pub agent_id: String,
    pub package: String,
    pub granted_at_ms: i64,
    pub fleet: FleetRow,
}

/// Rows that would count here, exactly as this computer is now, if the records weren't paused.
#[derive(Default)]
pub(crate) struct CatchingUp {
    pub access: Vec<PausedAccess>,
    /// Each "Always allow" with its record and the time when it was signed.
    pub allows: Vec<(SharedAllow, FleetRow, i64)>,
}

pub(crate) fn catching_up_on_conn(conn: &Connection, now: i64) -> rusqlite::Result<CatchingUp> {
    // What can't be read can't come back either.
    let Ok(document) = Document::read(conn) else {
        return Ok(CatchingUp::default());
    };
    let moment = FleetMoment {
        keys: None,
        now_ms: now,
    };
    if !Guard::new(AnyRow).paused(&document.state, &document.env(moment)) {
        return Ok(CatchingUp::default());
    }
    let rules = PluginRules::new(described_plugins_on_conn(conn)?);
    let guard = Guard::new(rules);
    let in_effect = guard
        .recheck(&document.state, &document.env(moment))
        .in_effect
        .unwrap_or_default();
    let rules = guard.rules();
    let retired = retired_on_conn(conn)?;
    let mut allows: Vec<_> = allows_in(&in_effect.rows, |grant, key| rules.counts_here(grant, key))
        .into_iter()
        .filter(|(allow, paused)| *paused && !retired.contains(&allow.unasked.agent_id))
        .map(|(allow, _)| allow)
        .collect();
    allows.sort_by(|a, b| (&a.grant_id, &a.row_key).cmp(&(&b.grant_id, &b.row_key)));
    let allows = one_for_each(allows)
        .into_iter()
        .filter_map(|allow| {
            let seen = rules.seen(&allow.grant_id)?;
            let fleet = FleetRow {
                grant_id: allow.grant_id.clone(),
                record_digest: allow.record_digest.clone(),
                row_key: allow.row_key.clone(),
                computers: seen.computers,
            };
            let signed_at_ms = i64::try_from(seen.issued_at_ms).unwrap_or(i64::MAX);
            Some((allow, fleet, signed_at_ms))
        })
        .collect();
    let access = allowed_pairs(in_effect, rules)
        .into_iter()
        .filter(|pair| pair.paused && !retired.contains(&pair.agent_id))
        .filter_map(|pair| {
            Some(PausedAccess {
                granted_at_ms: pair.granted_at_ms(rules),
                fleet: pair.fleet_row(rules)?,
                agent_id: pair.agent_id,
                package: pair.package,
            })
        })
        .collect();
    Ok(CatchingUp { access, allows })
}
