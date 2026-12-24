use super::{MIN_RETRY_MS, OWNER};
use crate::agent_policy::{ImportIssue, ImportStatus};
use crate::bot_setup::{Placement, Placements};
use crate::ModuleState;
use plexus_core::agent_registry::AgentLookup;
use plexus_core::credentials::valid_credential_id;
use plexus_core::github::control::{self, AttestedApp, AttestedImport, ExistingAttestedApp};
use plexus_core::storage::relay::canonical_app_id;
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};

const HEALTH_LIMIT_PER_KIND: usize = 10;
/// How often to look again at an App whose Fonso isn't on this computer. A move
/// that ends here and a change of agents wake the import sooner.
const ELSEWHERE_RETRY_MS: i64 = 15 * 60 * 1000;

#[derive(Default)]
pub(super) struct Reconciler {
    logged: BTreeSet<(String, &'static str)>,
    next_retry: Option<i64>,
}

impl Reconciler {
    pub(super) fn due(&self, now: i64) -> bool {
        self.next_retry.is_some_and(|next| now >= next)
    }

    pub(super) fn defer_retry(&mut self, now: i64) {
        if self.due(now) {
            self.next_retry = Some(now.saturating_add(MIN_RETRY_MS));
        }
    }

    pub(super) fn reconcile(
        &mut self,
        state: &ModuleState,
        reply: &Value,
        clock: &dyn Fn() -> i64,
    ) {
        self.defer_retry(clock());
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
        let mut health = ImportStatus::default();
        let mut next_retry = None;
        let placements = Placements::new(state, "App import");
        for (slug, candidate) in candidates {
            let outcome = match candidate {
                Ok(app) => reconcile_app(state, &app, &placements, clock),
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
                    if reason == OCCUPIED {
                        let agent = candidate_agent(rows, slug);
                        push_bounded(&mut health.notes, || {
                            second_bot_note(state, rows, slug, agent.unwrap_or_default())
                        });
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
            .agent_policy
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

/// A Fonso keeps the bot it has, also when that bot's App is gone.
fn second_bot_note(state: &ModuleState, rows: &[Value], slug: &str, agent: &str) -> String {
    let store = state.store();
    let held = store
        .github_handles_for_agent(agent)
        .ok()
        .and_then(|handles| handles.into_iter().next())
        .and_then(|handle| {
            store
                .github_handle_and_bindings(&handle.app_handle_id)
                .ok()?
        })
        .map(|(handle, _)| handle.credential_reference);
    let Some(held) = held else {
        return format!(
            "the GitHub bot \"{slug}\" can't be used: this computer already has a bot with the \
             same identity"
        );
    };
    let name = held.strip_prefix("github_app:").unwrap_or(&held);
    if rows.iter().any(|row| row["id"] == *held) {
        format!(
            "the GitHub bot \"{slug}\" can't be used: its Fonso ({agent}) already has the bot \
             \"{name}\", and a Fonso can have one"
        )
    } else {
        format!(
            "the GitHub bot \"{slug}\" can't be used: its Fonso ({agent}) already has another \
             bot, \"{name}\", whose GitHub App is gone, and this version can't replace a bot"
        )
    }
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
    app: &AttestedApp<'_>,
    placements: &Placements<'_>,
    clock: &dyn Fn() -> i64,
) -> Outcome {
    let retry = |reason| Outcome::Pending(reason, Some(clock().saturating_add(MIN_RETRY_MS)));
    let current = || match app.existing(state.store()) {
        Ok(Some(existing)) => existing_outcome(existing),
        _ => retry("import_store_failed"),
    };
    let reprobe = match app.existing(state.store()) {
        Ok(Some(ExistingAttestedApp::Disabled {
            next_probe_at_ms: Some(next),
        })) if clock() >= next => true,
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
                let connection_id = control::handle_connection_id(app.slug);
                if !state.runtime.rest_transport.has_connection(&connection_id) {
                    crate::register_handle_connection_transports(state, OWNER, &[connection_id]);
                }
                wake_binders(state);
                Outcome::Imported
            }
            Ok(false) => current(),
            Err(_) => retry("import_store_failed"),
        };
    }
    match app.import(state.store(), reader.as_ref(), clock(), &lives_here) {
        Ok(AttestedImport::Imported { proven }) => {
            crate::register_handle_connection_transports(
                state,
                OWNER,
                &[control::handle_connection_id(app.slug)],
            );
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
            _ => retry("import_store_failed"),
        },
    }
}

fn wake_binders(state: &ModuleState) {
    state.health.agent_policy_wake.notify_one();
    state.runtime.manifest_binding_wake.notify_one();
    // A grants view that listed the bot before this import was refused.
    state.health.agent_policy_wakes.read.notify_one();
}
