//! How far a Fonso's own GitHub bot is, as this computer's store knows it. The
//! Alfonso app asks every few seconds while a person sets the bot up, so
//! nothing here asks another program.

use super::github_store::agent_move::{bot_setup_gate, BotMoveGate, Document};
use super::{PlexusStore, StoreError};
use rusqlite::{Connection, OptionalExtension};
use serde::Serialize;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum BotStage {
    /// No App is known here for this Fonso. A Fonso who lives on another
    /// computer, and never moved there from here, looks the same.
    None,
    /// Not installed at GitHub, not looked at yet, or approved a moment ago.
    SettingUp,
    WaitingForApproval,
    /// It has a permission in at least one repository.
    Ready,
    /// Installed, but with nothing left to ask the person for.
    NoRepository,
    /// Switched off here, for example because its Fonso was deleted.
    Disabled,
    /// It is on its way to this computer or away from it.
    Moving,
    /// It moved to another computer, or into an archive.
    Elsewhere,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Waiting {
    /// Absent from the store until the card is filed.
    pub card_id: Option<String>,
    pub repositories: Vec<String>,
}

/// A repository that the bot can't have as things are.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Refused {
    pub repository: String,
    pub code: String,
}

/// Everything a complete answer can hold. Without repositories, cards and
/// refusals it says why there are none.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BotState {
    pub stage: BotStage,
    pub slug: Option<String>,
    /// The repositories where the bot has at least one permission, only when it is ready.
    pub usable: Vec<String>,
    pub waiting: Option<Waiting>,
    pub refused: Vec<Refused>,
}

impl BotState {
    fn bare(stage: BotStage, slug: Option<String>) -> Self {
        Self {
            stage,
            slug,
            usable: Vec::new(),
            waiting: None,
            refused: Vec::new(),
        }
    }
}

struct Handle {
    id: String,
    slug: String,
    enabled: bool,
    /// Plexus keeps asking whether the App is installed. It stops when somebody
    /// switches the bot off.
    asks_for_installation: bool,
}

impl PlexusStore {
    pub fn github_bot_state(&self, agent: &str) -> Result<BotState, StoreError> {
        self.inner.with_read(|conn| read(conn, agent))
    }
}

fn read(conn: &Connection, agent: &str) -> rusqlite::Result<BotState> {
    let handle = conn
        .query_row(
            "SELECT app_handle_id,credential_reference,status='enabled',
                    EXISTS(SELECT 1 FROM github_attested_probe p
                            WHERE p.app_handle_id=github_app_handle.app_handle_id)
             FROM github_app_handle WHERE agent_id=?1",
            [agent],
            |row| {
                Ok(Handle {
                    id: row.get(0)?,
                    slug: slug(&row.get::<_, String>(1)?),
                    enabled: row.get(2)?,
                    asks_for_installation: row.get(3)?,
                })
            },
        )
        .optional()?;
    let Some(handle) = handle else {
        // A Fonso without a bot can move as well, so the move alone says nothing.
        let arriving = arriving_slug(conn, agent)?;
        let stage = match arriving {
            Some(_) => BotStage::Moving,
            None => BotStage::None,
        };
        return Ok(BotState::bare(stage, arriving));
    };
    let stage = match bot_setup_gate(conn, agent)? {
        Some(BotMoveGate::Moving) => Some(BotStage::Moving),
        Some(BotMoveGate::Moved { .. }) => Some(BotStage::Elsewhere),
        None if handle.enabled => None,
        None if handle.asks_for_installation => Some(BotStage::SettingUp),
        None => Some(BotStage::Disabled),
    };
    match stage {
        Some(stage) => Ok(BotState::bare(stage, Some(handle.slug))),
        None => read_repositories(conn, handle),
    }
}

/// How far an installed bot is with its repositories.
fn read_repositories(conn: &Connection, handle: Handle) -> rusqlite::Result<BotState> {
    let usable: Vec<String> = conn
        .prepare(
            "SELECT repository FROM github_repo_binding WHERE app_handle_id=?1 ORDER BY repository",
        )?
        .query_map([&handle.id], |row| row.get(0))?
        .collect::<rusqlite::Result<_>>()?;
    let nothing_to_ask = conn
        .query_row(
            "SELECT nothing_to_ask FROM github_installation_look WHERE app_handle_id=?1",
            [&handle.id],
            |row| row.get(0),
        )
        .optional()?
        .unwrap_or(false);
    let mut waiting = Waiting {
        card_id: None,
        repositories: Vec::new(),
    };
    let mut refused = Vec::new();
    let mut approved = false;
    let mut records = conn.prepare(
        "SELECT repository,state,card_id,refusal_code FROM github_manifest_binding m
          WHERE app_handle_id=?1 AND present=1 AND NOT EXISTS (SELECT 1 FROM github_repo_binding b
              WHERE b.app_handle_id=m.app_handle_id AND b.repository=m.repository)
          ORDER BY repository",
    )?;
    let mut records = records.query([&handle.id])?;
    while let Some(row) = records.next()? {
        let repository: String = row.get(0)?;
        let state: String = row.get(1)?;
        let code = match state.as_str() {
            // Another program holds the card of a conflict, under an id that
            // isn't known here.
            "pending" | "card_conflict" => {
                waiting.card_id = waiting.card_id.or(row.get(2)?);
                waiting.repositories.push(repository);
                continue;
            }
            // The person said yes; the vault's next list brings the permission.
            "awaiting_active" => {
                approved = true;
                continue;
            }
            "declined" | "expired" | "terminal" => Some(state),
            _ => row.get(3)?,
        };
        refused.extend(code.map(|code| Refused { repository, code }));
    }
    let stage = if !usable.is_empty() {
        BotStage::Ready
    } else if !waiting.repositories.is_empty() {
        BotStage::WaitingForApproval
    } else if nothing_to_ask || (!approved && !refused.is_empty()) {
        BotStage::NoRepository
    } else {
        BotStage::SettingUp
    };
    Ok(BotState {
        stage,
        slug: Some(handle.slug),
        usable,
        waiting: (!waiting.repositories.is_empty()).then_some(waiting),
        refused,
    })
}

fn slug(credential_reference: &str) -> String {
    credential_reference
        .strip_prefix("github_app:")
        .unwrap_or(credential_reference)
        .to_owned()
}

/// The App of a bot that is about to arrive here, whose rows aren't in the store
/// yet.
fn arriving_slug(conn: &Connection, agent: &str) -> rusqlite::Result<Option<String>> {
    let staged: Option<Vec<u8>> = conn
        .query_row(
            "SELECT staged FROM agent_moves
              WHERE agent_id=?1 AND step='imported' AND staged IS NOT NULL",
            [agent],
            |row| row.get(0),
        )
        .optional()?;
    Ok(staged
        .and_then(|staged| Document::decode(&staged, agent).ok())
        .map(|document| slug(document.credential_reference())))
}
