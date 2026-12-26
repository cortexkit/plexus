use super::{PlexusStore, StoreError, EVENT_BODY_FLOOR_MS};

impl PlexusStore {
    /// On Service Connections startup, let recent publish refusals retry with
    /// the bus's current subject registrations.
    /// The original age and notice identity do not change on retry.
    pub fn retry_recent_refused_notices(&self, now: i64) -> Result<(), StoreError> {
        let cutoff = now.saturating_sub(EVENT_BODY_FLOOR_MS);
        let eligible = "failure_reason='publish_refused' AND EXISTS (
            SELECT 1 FROM event_outbox o WHERE o.event_key=event_outbox_failures.event_key
            AND o.created_at_ms>=?1 AND o.created_at_ms<=?2)";
        let any = self.inner.with_read(|conn| {
            conn.query_row(
                &format!("SELECT EXISTS(SELECT 1 FROM event_outbox_failures WHERE {eligible})"),
                (cutoff, now),
                |row| row.get::<_, bool>(0),
            )
        })?;
        if any {
            self.inner.with_conn_fenced(|conn| {
                conn.execute(
                    &format!("DELETE FROM event_outbox_failures WHERE {eligible}"),
                    (cutoff, now),
                )
                .map(|_| ())
            })?;
        }
        Ok(())
    }
}
