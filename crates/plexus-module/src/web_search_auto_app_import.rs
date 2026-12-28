use super::{MIN_RETRY_MS, OWNER};
use crate::bot_permissions::{ImportIssue, ImportStatus};
use crate::bot_setup::{Placement, Placements};
use crate::ModuleState;
use plexus_core::agent_registry::AgentLookup;
use plexus_core::clock::is_due;
use plexus_core::credentials::valid_credential_id;
use plexus_core::github::control::{self, AttestedApp, AttestedImport, ExistingAttestedApp};
use plexus_core::storage::github_store::GithubHandle;
use plexus_core::storage::relay::canonical_app_id;
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};

const HEALTH_LIMIT_PER_KIND: usize = 10;
/// How often to look again at an App whose Fonso isn't on this computer. A move
/// that ends here and a change of agents wake the import sooner.
const ELSEWHERE_RETRY_MS: i64 = 15 * 60 * 1000;

/// Whether the time of the next look, at an App or at the vault's list, has come.
fn look_due(next: i64, now: i64) -> bool {
    is_due(
        next,
        ELSEWHERE_RETRY_MS.max(control::REPROBE_INTERVAL_MS),
        now,
    )
}

#[derive(Default)]
pub(super) struct Reconciler {
    logged: BTreeSet<(String, &'static str)>,
    next_retry: Option<i64>,
}

impl Reconciler {
    pub(super) fn due(&self, now: i64) -> bool {
        self.next_retry.is_some_and(|next| look_due(next, now))
    }

    pub(super) fn reconcile(
        &mut self,
        state: &ModuleState,
        reply: &Value,
        clock: &dyn Fn() -> i64,
    ) {
        // For a reply without rows, which ends here: a time that has passed
        // would have the list read again every second.
        let now = clock();
        if self.due(now) {
            self.next_retry = Some(now.saturating_add(MIN_RETRY_MS));
        }
        let Some(rows) = reply
            .pointer("/result/credentials")
            .and_then(Value::as_array)
        else {
            return;
        };
        let mut candidates = BTreeMap::new();
        for row in rows {
            let Some((record, slug)) = row["id"].as_str().and_then(|record| {
                record
                    .strip_prefix("github_app:")
                    .map(|slug| (record, slug))
            }) else {
                continue;
            };
            let metadata = &row["github_app"];
            if metadata["created_by"] == "vault" {
                let candidate = parse(record, slug, metadata);
                candidates
                    .entry(slug)
                    .and_modify(|entry| *entry = Err("duplicate_attestation"))
                    .or_insert(candidate);
            }
        }
        self.logged
            .retain(|(slug, _)| candidates.contains_key(slug.as_str()));
        let mut health = ImportStatus {
            listed: candidates.len(),
            ..ImportStatus::default()
        };
        let mut next_retry = None;
        let placements = Placements::new(state, "App import");
        for (slug, candidate) in candidates {
            let outcome = match candidate {
                Ok(app) => reconcile_app(state, rows, &app, &placements, clock),
                Err(reason) => {
                    self.log_once(slug, reason);
                    continue;
                }
            };
            match outcome {
                Outcome::Imported => push_bounded(&mut health.imported, || slug.to_owned()),
                Outcome::Pending(reason, retry_at) => {
                    next_retry = next_retry.into_iter().chain(retry_at).min();
                    push_bounded(&mut health.pending, || ImportIssue {
                        slug: slug.to_owned(),
                        reason,
                    });
                }
                Outcome::Conflict(reason) => {
                    self.log_once(slug, reason);
                    let agent = candidate_agent(rows, slug).unwrap_or_default();
                    if let Some(note) = second_bot_note(state, rows, slug, agent, reason) {
                        push_bounded(&mut health.notes, || note);
                    }
                    push_bounded(&mut health.conflicts, || ImportIssue {
                        slug: slug.to_owned(),
                        reason,
                    });
                }
                Outcome::NotLocal(retry_at) => {
                    next_retry = next_retry.into_iter().chain([retry_at]).min();
                }
            }
        }
        self.next_retry = next_retry;
        state
            .health
            .bot_permissions
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .imports = health;
    }

    fn log_once(&mut self, slug: &str, reason: &'static str) {
        if self.logged.insert((slug.to_owned(), reason)) {
            let label: String = slug.chars().take(100).collect();
            tracing::warn!(
                target: "governance",
                app = %label,
                reason,
                "vault App refused for automatic import"
            );
        }
    }
}

/// The Fonso, or another part of the bot's identity, belongs to a bot already.
const OCCUPIED: &str = "handle_import_conflict";

fn candidate_agent<'a>(rows: &'a [Value], slug: &str) -> Option<&'a str> {
    rows.iter()
        .find(|row| {
            row["id"]
                .as_str()
                .and_then(|id| id.strip_prefix("github_app:"))
                == Some(slug)
        })
        .and_then(|row| row["github_app"]["agent"].as_str())
}

/// Whether this list row is the record `id`. A damaged record is listed sealed:
/// it has its `credential_id` and nothing else about the App.
fn is_record(row: &Value, id: &str) -> bool {
    row["id"] == id || row["credential_id"] == id
}

fn apps_of<'a>(rows: &'a [Value], agent: &'a str) -> impl Iterator<Item = &'a Value> {
    rows.iter()
        .filter(move |row| row["github_app"]["agent"] == agent)
}

/// The Fonso's present bot, whatever its state.
fn present_bot(
    state: &ModuleState,
    agent: &str,
) -> Result<Option<GithubHandle>, cortexkit_store::StoreError> {
    let store = state.store();
    let Some(bot) = store.github_handles_for_agent(agent)?.into_iter().next() else {
        return Ok(None);
    };
    let stored = store.github_handle_and_bindings(&bot.app_handle_id)?;
    Ok(stored.map(|(handle, _)| handle))
}

/// Whether this one list proves that the GitHub App of the bot `held` is gone
/// and that `app` is the only one its Fonso has now. The person decided that by
/// deleting the one and making the other, so nobody has to be asked.
///
/// A record that is missing proves nothing by itself: a vault that has just
/// started answers before Plexus has its permissions, and then lists nothing.
/// Plexus reads all GitHub App records with one permission, though. So a list
/// that has the new record would also have the old one if it still existed.
/// An App that is being moved to another computer is listed as not active.
fn app_took_over(rows: &[Value], held: &GithubHandle, app: &AttestedApp<'_>) -> bool {
    let record = format!("github_app:{}", app.slug);
    let mut apps = apps_of(rows, app.agent);
    let only = match (apps.next(), apps.next()) {
        (Some(row), None) => row["id"] == *record && row["state"] == "active",
        _ => false,
    };
    // With the same slug the record is there, but holds another App.
    let gone = if held.credential_reference == record {
        held.app_id != app.app_id
    } else {
        !rows
            .iter()
            .any(|row| is_record(row, &held.credential_reference))
    };
    only && gone && held.agent_id == app.agent
}

/// Why the App `slug` isn't the bot of its Fonso, and what the person can do.
fn second_bot_note(
    state: &ModuleState,
    rows: &[Value],
    slug: &str,
    agent: &str,
    reason: &str,
) -> Option<crate::health::Finding> {
    let held = present_bot(state, agent).ok().flatten();
    let previous = held.as_ref().map(|held| {
        let record = &held.credential_reference;
        let name = record.strip_prefix("github_app:").unwrap_or(record);
        (name, rows.iter().any(|row| is_record(row, record)))
    });
    conflict_finding(
        slug,
        agent,
        reason,
        previous,
        apps_of(rows, agent).nth(1).is_some(),
    )
}

pub(crate) fn conflict_finding(
    slug: &str,
    agent: &str,
    reason: &str,
    previous: Option<(&str, bool)>,
    several_apps: bool,
) -> Option<crate::health::Finding> {
    use crate::health::Finding;
    use plexus_core::causes::{Thing, Why};

    let Some((name, still_listed)) = previous else {
        return (reason == OCCUPIED).then(|| {
            Finding::note(
                format!(
                "the GitHub bot \"{slug}\" can't be used: this computer already has a bot with \
                 the same identity"
            ),
                Why::BotIdentityTaken { bot: slug.into() },
            )
        });
    };
    let fonso = || Thing {
        id: agent.into(),
        name: None,
    };
    Some(if name != slug && still_listed {
        Finding::note(
            format!(
                "the GitHub bot \"{slug}\" can't be used: its Fonso ({agent}) already has the bot \
             \"{name}\", and a Fonso can have one. Delete the one that isn't wanted in \
             \"Sign-ins & keys\""
            ),
            Why::BotIsSecond {
                bot: slug.into(),
                other: name.into(),
                fonso: fonso(),
            },
        )
    } else if several_apps {
        Finding::note(
            format!(
                "the GitHub bot \"{slug}\" can't be used yet: its Fonso ({agent}) has several new \
             GitHub Apps, and a Fonso can have one bot. Delete the ones that aren't wanted in \
             \"Sign-ins & keys\""
            ),
            Why::BotHasSeveralApps {
                bot: slug.into(),
                fonso: fonso(),
            },
        )
    } else {
        Finding::note(
            format!(
            "the GitHub bot \"{slug}\" can't be used yet: the vault doesn't list its GitHub App \
             as active"
            ),
            Why::BotAppInactive { bot: slug.into() },
        )
    })
}

fn push_bounded<T>(items: &mut Vec<T>, item: impl FnOnce() -> T) {
    if items.len() < HEALTH_LIMIT_PER_KIND {
        items.push(item());
    }
}

fn parse<'a>(
    record: &str,
    slug: &'a str,
    metadata: &'a Value,
) -> Result<AttestedApp<'a>, &'static str> {
    if !valid_credential_id(record) {
        return Err("invalid_record_id");
    }
    if metadata["slug"].as_str() != Some(slug) {
        return Err("app_slug_mismatch");
    }
    let app_id = metadata["app_id"]
        .as_str()
        .and_then(canonical_app_id)
        .ok_or("invalid_app_id")?;
    let agent = metadata["agent"]
        .as_str()
        .filter(|agent| {
            agent.strip_prefix("agent_").is_some_and(|hex| {
                // The first Fonsos have ids of 8 digits, all later ones 16.
                matches!(hex.len(), 8 | 16)
                    && hex
                        .bytes()
                        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
            })
        })
        .ok_or("invalid_agent_id")?;
    Ok(AttestedApp {
        slug,
        agent,
        app_id,
    })
}

enum Outcome {
    Imported,
    Pending(&'static str, Option<i64>),
    Conflict(&'static str),
    /// The Fonso doesn't live here, or can't be placed; look again later.
    NotLocal(i64),
}

fn existing_outcome(existing: ExistingAttestedApp) -> Outcome {
    match existing {
        ExistingAttestedApp::Enabled => Outcome::Imported,
        ExistingAttestedApp::Disabled { next_probe_at_ms } => {
            Outcome::Pending("handle_disabled", next_probe_at_ms)
        }
        ExistingAttestedApp::Conflict => Outcome::Conflict("handle_identity_conflict"),
    }
}

fn reconcile_app(
    state: &ModuleState,
    rows: &[Value],
    app: &AttestedApp<'_>,
    placements: &Placements<'_>,
    clock: &dyn Fn() -> i64,
) -> Outcome {
    let retry = |reason| Outcome::Pending(reason, Some(clock().saturating_add(MIN_RETRY_MS)));
    let current = || match app.existing(state.store()) {
        Ok(Some(existing)) => existing_outcome(existing),
        _ => retry("import_store_failed"),
    };
    let replaced = match present_bot(state, app.agent) {
        Ok(held) => held.filter(|held| app_took_over(rows, held, app)),
        Err(_) => return retry("import_store_failed"),
    };
    let reprobe = match app.existing(state.store()) {
        Ok(Some(ExistingAttestedApp::Conflict)) if replaced.is_some() => false,
        Ok(Some(ExistingAttestedApp::Disabled {
            next_probe_at_ms: Some(next),
        })) if look_due(next, clock()) => true,
        Ok(Some(existing)) => return existing_outcome(existing),
        Ok(None) => false,
        Err(_) => return retry("import_store_failed"),
    };
    let placed = std::cell::Cell::new(Placement::Later);
    let lives_here = || {
        placed.set(placements.place(app.agent));
        placed.get() == Placement::Here
    };
    let not_local = |placement| {
        Outcome::NotLocal(clock().saturating_add(match placement {
            Placement::Elsewhere => ELSEWHERE_RETRY_MS,
            Placement::Here | Placement::Later => MIN_RETRY_MS,
        }))
    };
    if placements.unanswered() {
        return retry("agent_registry_unavailable");
    }
    match state.runtime.agent_registry.try_lookup(app.agent) {
        Ok(AgentLookup::Known) => {}
        Ok(AgentLookup::Retired) => return retry("agent_retired"),
        Ok(AgentLookup::Unknown) => return retry("agent_unknown"),
        Ok(AgentLookup::Unavailable) => return retry("agent_registry_unavailable"),
        Err(_) => {
            placements.note_unanswered();
            return retry("agent_registry_unavailable");
        }
    }
    if !lives_here() {
        return not_local(placed.get());
    }
    let Some(reader) = crate::github_control_reader(state) else {
        return retry("installation_repositories_unavailable");
    };
    if reprobe {
        return match app.reprobe(state.store(), reader.as_ref(), clock(), &lives_here) {
            Ok(true) => {
                wake_binders(state);
                Outcome::Imported
            }
            Ok(false) => current(),
            Err(_) => retry("import_store_failed"),
        };
    }
    let connection_id = control::handle_connection_id(app.slug);
    let imported = match &replaced {
        Some(old) => app.replace(state.store(), reader.as_ref(), clock(), &lives_here, old),
        None => app.import(state.store(), reader.as_ref(), clock(), &lives_here),
    };
    match imported {
        Ok(AttestedImport::Imported { proven }) => {
            if let Some(old) = &replaced {
                tracing::info!(
                    target: "governance",
                    agent_id = %app.agent,
                    old_app_handle_id = %old.app_handle_id,
                    old_app_id = old.app_id,
                    new_app_handle_id = %app.slug,
                    new_app_id = app.app_id,
                    "a new GitHub App replaced the bot whose App was deleted"
                );
                state.runtime.routes.remove(&old.connection_id);
            }
            crate::register_handle_connection_transports(state, OWNER, &[connection_id]);
            if proven {
                wake_binders(state);
                Outcome::Imported
            } else {
                current()
            }
        }
        Ok(AttestedImport::AlreadyImported) => current(),
        Err(code) => match code.as_str() {
            control::AGENT_NOT_LOCAL => not_local(placed.get()),
            "agent_moving" => not_local(Placement::Later),
            "agent_moved" => not_local(Placement::Elsewhere),
            "handle_identity_conflict" => Outcome::Conflict("handle_identity_conflict"),
            OCCUPIED => Outcome::Conflict(OCCUPIED),
            // A request of the old bot is still on its way to GitHub.
            "write_in_flight" => retry("write_in_flight"),
            _ => retry("import_store_failed"),
        },
    }
}

fn wake_binders(state: &ModuleState) {
    state.health.bot_permissions_wake.notify_one();
    state.runtime.manifest_binding_wake.notify_one();
    // A grants view that listed the bot before this import was refused.
    state.health.bot_permissions_wakes.read.notify_one();
}
