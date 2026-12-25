//! What the records don't allow yet: what counts again once this computer has caught up with
//! its group, and what a person has to confirm here first.
//!
//! Only the Permissions page and the notice that it changed read this. No check of a call may:
//! until a computer has caught up, a removal can be missing here, and a permission that waits
//! for the person's check gives nothing. So the Fonso has to ask.

use super::*;
use crate::storage::fleet_allows::{allows_in, one_for_each, SharedAllow};

/// Access to a plugin that doesn't count yet.
pub(crate) struct AccessNotYet {
    pub agent_id: String,
    pub package: String,
    pub granted_at_ms: i64,
    pub fleet: FleetRow,
}

/// Rows that would count here, exactly as this computer is now, if nothing held them back.
#[derive(Default)]
pub(crate) struct NotYet {
    pub access: Vec<AccessNotYet>,
    /// Each "Always allow" with its record and the time when it was signed.
    pub allows: Vec<(SharedAllow, FleetRow, i64)>,
}

/// What is paused until this computer has caught up with its group.
pub(crate) fn catching_up_on_conn(conn: &Connection, now: i64) -> rusqlite::Result<NotYet> {
    // What can't be read can't come back either.
    let Ok(document) = Document::read(conn) else {
        return Ok(NotYet::default());
    };
    let moment = FleetMoment::at(now);
    if !Guard::new(AnyRow).paused(&document.state, &document.env(moment)) {
        return Ok(NotYet::default());
    }
    let guard = Guard::new(PluginRules::new(described_plugins_on_conn(conn)?));
    let mut in_effect = guard
        .recheck(&document.state, &document.env(moment))
        .in_effect
        .unwrap_or_default();
    in_effect.rows.retain(|row| row.paused);
    rows_of(conn, in_effect, guard.rules())
}

/// What a person gave with a tap and this computer wants checked, or can't tell. It doesn't
/// depend on the setting of this moment, which only [`FleetMoment`] knows.
///
/// A permission that counts here all the same, because another record or this computer alone
/// gives it, is in it as well.
pub(crate) fn waiting_on_conn(conn: &Connection, now: i64) -> rusqlite::Result<NotYet> {
    let Ok(document) = Document::read(conn) else {
        return Ok(NotYet::default());
    };
    let guard = Guard::new(PluginRules::new(described_plugins_on_conn(conn)?));
    let waiting = document.waiting_rows(&guard, FleetMoment::at(now));
    rows_of(conn, waiting, guard.rules())
}

fn rows_of(
    conn: &Connection,
    in_effect: InEffect,
    rules: &PluginRules,
) -> rusqlite::Result<NotYet> {
    if in_effect.rows.is_empty() {
        return Ok(NotYet::default());
    }
    let retired = retired_on_conn(conn)?;
    let mut allows: Vec<_> = allows_in(&in_effect.rows, |grant, key| rules.counts_here(grant, key))
        .into_iter()
        .map(|(allow, _)| allow)
        .filter(|allow| !retired.contains(&allow.unasked.agent_id))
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
        .filter(|pair| !retired.contains(&pair.agent_id))
        .filter_map(|pair| {
            Some(AccessNotYet {
                granted_at_ms: pair.granted_at_ms(rules),
                fleet: pair.fleet_row(rules)?,
                agent_id: pair.agent_id,
                package: pair.package,
            })
        })
        .collect();
    Ok(NotYet { access, allows })
}
