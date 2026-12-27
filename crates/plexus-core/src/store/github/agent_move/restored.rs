//! The bots of a store that comes out of a backup.
//!
//! The backup can be older than a move, or from the middle of one. Its Fonso then
//! lives somewhere else by now, and the bot lies here as it was. Nobody can use it,
//! because each write asks first where the Fonso lives.

use rusqlite::Connection;

/// End every move that the backup caught halfway. Nobody goes on with it: Agents and
/// Projects forgets such moves in its own restore. Left alone, the bot would stay
/// frozen for good. It runs before the journals are replayed, because a frozen bot
/// refuses the restrictions in them, and before the migrations, so an old store can
/// lack the tables.
pub(in crate::storage) fn end_unfinished_moves(conn: &Connection) -> rusqlite::Result<()> {
    let known: bool = conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE type='table' AND name='agent_moves')",
        [],
        |row| row.get(0),
    )?;
    if !known {
        return Ok(());
    }
    conn.execute_batch(
        "DELETE FROM agent_move_repositories;
         UPDATE agent_moves SET step='aborted', staged=NULL, staged_digest=NULL, baseline=NULL
             WHERE step IN ('freezing','prepared','exported','imported');",
    )
}

/// The Fonsos whose bots live here and came from another computer. A bot that came
/// back out of an archive made here isn't one of them.
pub(in crate::storage) fn arrived(conn: &Connection) -> rusqlite::Result<Vec<String>> {
    conn.prepare(
        "SELECT h.agent_id FROM github_app_handle h
         JOIN agent_moves m ON m.app_handle_id=h.app_handle_id AND m.step='activated'
         WHERE NOT EXISTS (SELECT 1 FROM agent_moves gone
                           WHERE gone.app_handle_id=h.app_handle_id AND gone.step='released')
           AND (SELECT p.archive_id FROM agent_moves p
                WHERE p.agent_id=h.agent_id AND p.step='released' AND p.rowid<m.rowid
                ORDER BY p.rowid DESC LIMIT 1) IS NULL
         GROUP BY h.agent_id ORDER BY h.agent_id",
    )?
    .query_map([], |row| row.get(0))?
    .collect()
}

/// Mark every bot. When its Fonso arrives from another computer later, the bot that
/// comes along isn't a second version of this one, because nobody used this one in
/// between. So it takes its place without a question. The mark ends when the bot
/// tries to write something here (triggers on `github_bot_receipt`) and when a bot
/// arrives. What Plexus changes in these rows by itself, from the vault's permissions
/// or a newer catalog, is no use.
pub(in crate::storage) fn mark(conn: &Connection) -> rusqlite::Result<()> {
    conn.execute(
        "INSERT OR IGNORE INTO restored_bots SELECT agent_id FROM github_app_handle",
        [],
    )?;
    Ok(())
}

pub(super) fn unused(conn: &Connection, agent: &str) -> rusqlite::Result<bool> {
    conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM restored_bots WHERE agent_id=?1)",
        [agent],
        |row| row.get(0),
    )
}
