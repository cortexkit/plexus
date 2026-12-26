//! Highest lease generation seen for each fleet role, `watch.github` among
//! them. The table is named after a role that no longer exists.

use super::*;

fn highest(conn: &rusqlite::Connection, role: &str) -> rusqlite::Result<Option<u64>> {
    conn.query_row(
        "SELECT highest_gen FROM connector_home_generation WHERE role = ?1",
        [role],
        |row| {
            row.get::<_, String>(0)?.parse().map_err(|error| {
                rusqlite::Error::FromSqlConversionFailure(
                    0,
                    rusqlite::types::Type::Text,
                    Box::new(error),
                )
            })
        },
    )
    .optional()
}

impl PlexusStore {
    /// Compare and advance one role's generation fence without losing a wire
    /// u64 to SQLite's signed integer range. A failed fence never grants
    /// admission, and each role has its own.
    pub fn observe_role_generation(&self, role: &str, generation: u64) -> Result<bool, StoreError> {
        let accepted = self.inner.with_conn_fenced(|conn| {
            if let Some(previous) = highest(conn, role)? {
                if generation <= previous {
                    return Ok(generation == previous);
                }
            }
            conn.execute(
                "INSERT INTO connector_home_generation(role, highest_gen) VALUES (?1, ?2)
                 ON CONFLICT(role) DO UPDATE SET highest_gen = excluded.highest_gen",
                rusqlite::params![role, generation.to_string()],
            )?;
            Ok(true)
        })?;
        Ok(accepted)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_role_generation_never_goes_back_after_a_reopen() {
        let scratch = crate::test_scratch::Scratch::database("role-generation");
        let descriptor = plexus_store_descriptor(scratch.to_str().unwrap());
        let store = PlexusStore::open(&descriptor).unwrap();
        assert!(store
            .observe_role_generation("watch.github", u64::MAX - 1)
            .unwrap());
        drop(store);
        let store = PlexusStore::open(&descriptor).unwrap();
        assert!(!store.observe_role_generation("watch.github", 0).unwrap());
        for generation in [u64::MAX - 1, u64::MAX] {
            assert!(store
                .observe_role_generation("watch.github", generation)
                .unwrap());
        }
        assert!(!store
            .observe_role_generation("watch.github", u64::MAX - 1)
            .unwrap());
    }
}
