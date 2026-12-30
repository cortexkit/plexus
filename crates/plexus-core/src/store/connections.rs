//! Connection lifecycle, filters, and non-secret credential references.

use super::*;

pub(super) fn resource_filter_document<'a>(
    required: &[String],
    write_enabling: impl IntoIterator<Item = &'a str>,
    values: Option<&serde_json::Map<String, Value>>,
) -> Value {
    let mut filters = serde_json::Map::new();
    filters.insert("required".into(), Value::from(required));
    filters.insert(
        "write_enabling".into(),
        Value::Array(write_enabling.into_iter().map(Value::from).collect()),
    );
    if let Some(values) = values {
        filters.insert("values".into(), Value::Object(values.clone()));
    }
    Value::Object(filters)
}

/// The id prefix of a connection created for a GitHub App handle
/// (`github-handle-<app_handle_id>`).
pub(super) const GITHUB_HANDLE_CONNECTION_PREFIX: &str = "github-handle-";

pub(super) fn bot_connection_on_conn(
    conn: &Connection,
    owner: &str,
    id: &str,
) -> rusqlite::Result<bool> {
    if id.starts_with(GITHUB_HANDLE_CONNECTION_PREFIX) {
        return Ok(true);
    }
    conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM github_app_handle WHERE connection_principal=?1 AND connection_id=?2)",
        (owner, id),
        |row| row.get(0),
    )
}

/// Every table whose rows belong to one connection, with the `WHERE` clause
/// that selects that connection's rows given `?1` = principal and
/// `?2` = connection id. `PlexusStore::delete_connection` deletes in this
/// order, so a row that finds its connection through another table
/// (`probe_subscriptions` through `trigger_subscriptions`) goes before that
/// table's row.
///
/// Deliberately absent:
/// - `audit_journal`: append-only at runtime, with bounded age-based retention.
/// - `grant_revocations`: immutable evidence kept indefinitely at runtime;
///   migration 40 was a one-time exception for eligible revoked connections.
/// - `github_app_handle`: a connection it references is refused instead.
/// - `web_search_auto_connections`: the record that a stored vault key
///   created this connection. It must outlive the connection: once the key's
///   connection has completed, the next vault notice treats a missing
///   connection as the person's revoke, so the same key never reconnects.
/// - `built_in_connections`: the record that Plexus started this connection by
///   itself. With the deletion's audit row it says that an unfinished one was
///   removed on purpose, so it isn't made again.
/// - `github_key_connections`: the record that the person's GitHub key made
///   this connection. A deletion is noted there as the person's, so that the
///   key never makes the connection again.
/// - `access_card_closings` and `access_unanswered_filings`: a card about this
///   connection that is still to be closed, or first to be found.
///
/// The schema test `every_connection_keyed_table_is_deleted_or_deliberately_kept`
/// fails when a table gains a `connection_id` column without being listed
/// here or among those exceptions.
pub(crate) const CONNECTION_KEYED_TABLES: &[(&str, &str)] = &[
    ("connection_labels", "principal=?1 AND connection_id=?2"),
    (
        "probe_subscriptions",
        "subscription_id IN (SELECT subscription_id FROM trigger_subscriptions
                             WHERE principal = ?1 AND connection_id = ?2)",
    ),
    (
        "event_outbox_failures",
        "event_key IN (SELECT event_key FROM event_outbox WHERE event_id IN
            (SELECT event_id FROM trigger_events WHERE principal = ?1 AND connection_id = ?2))",
    ),
    (
        "event_outbox",
        "event_id IN (SELECT event_id FROM trigger_events WHERE principal = ?1 AND connection_id = ?2)",
    ),
    ("trigger_events", "principal = ?1 AND connection_id = ?2"),
    (
        "github_outside_watches",
        "subscription_id IN (SELECT subscription_id FROM trigger_subscriptions
                             WHERE principal = ?1 AND connection_id = ?2)",
    ),
    (
        "trigger_subscriptions",
        "principal = ?1 AND connection_id = ?2",
    ),
    ("catalog_actions", "principal = ?1 AND connection_id = ?2"),
    ("grants", "principal = ?1 AND connection_id = ?2"),
    ("policies", "principal = ?1 AND connection_id = ?2"),
    (
        "consent_call_keys",
        "(principal, request_id) IN (SELECT principal, request_id FROM action_requests
                                    WHERE principal = ?1 AND connection_id = ?2)",
    ),
    ("action_requests", "principal = ?1 AND connection_id = ?2"),
    ("reservations", "principal = ?1 AND connection_id = ?2"),
    ("binding_tickets", "principal = ?1 AND connection_id = ?2"),
    ("target_rules", "owner = ?1 AND connection_id = ?2"),
    ("email_rules", "owner = ?1 AND connection_id = ?2"),
    (
        "write_reconciliation_results",
        "principal = ?1 AND connection_id = ?2",
    ),
    // The connection id is inside the serialized `OutcomeUnknownRecord`, not
    // in a column. `json_valid` guards `json_extract`, which raises an error
    // on malformed text and would abort the whole delete.
    (
        "pending_write_reconciliations",
        "principal = ?1 AND CASE WHEN json_valid(record_json)
             THEN json_extract(record_json, '$.connection_id') END = ?2",
    ),
];

/// Whether `grantee` holds a live connection-admin grant on the connection:
/// an unexpired `connection_admin` grant naming them, with at least one
/// action selector. Shared by the read-only check and by the writes that
/// must repeat that check inside their own transaction.
pub(super) fn connection_admin_grant_on_conn(
    conn: &Connection,
    owner: &str,
    connection_id: &str,
    grantee: &str,
    now: i64,
) -> rusqlite::Result<bool> {
    let mut statement = conn.prepare(
        "SELECT action_selectors FROM grants
         WHERE principal = ?1 AND connection_id = ?2
           AND authority_kind = 'connection_admin'
           AND grantee_principal = ?3 AND grantee_principal <> '*'
           AND (expires_at IS NULL OR expires_at > ?4)",
    )?;
    let rows = statement.query_map((owner, connection_id, grantee, now), |row| {
        let selectors: String = row.get(0)?;
        parse_string_list(&selectors)
    })?;
    for selectors in rows {
        if !selectors?.is_empty() {
            return Ok(true);
        }
    }
    Ok(false)
}

pub(super) fn set_connection_filters_on_conn(
    conn: &Connection,
    principal: &str,
    connection_id: &str,
    filters: &str,
    now: i64,
) -> rusqlite::Result<bool> {
    let changed = conn.execute(
        "UPDATE connections SET resource_filters = ?1,
                generation = generation + 1, updated_at_ms = ?2
         WHERE principal = ?3 AND connection_id = ?4",
        rusqlite::params![filters, now, principal, connection_id],
    )?;
    Ok(changed != 0)
}

/// Revoke a connection, invalidating its undispatched reservations and
/// expiring its unconsumed binding tickets, inside the caller's transaction.
/// `false` when there is no such connection or it was already revoked.
pub(super) fn revoke_connection_on_conn(
    conn: &Connection,
    principal: &str,
    connection_id: &str,
    now: i64,
) -> rusqlite::Result<bool> {
    let changed = conn.execute(
        "UPDATE connections SET status = 'revoked', generation = generation + 1,
                updated_at_ms = ?1
         WHERE principal = ?2 AND connection_id = ?3 AND status <> 'revoked'",
        rusqlite::params![now, principal, connection_id],
    )?;
    if changed != 0 {
        super::fleet_guard::moving::forget_connection_on_conn(conn, principal, connection_id)?;
        conn.execute(
            "UPDATE reservations SET status = 'invalidated'
             WHERE principal = ?1 AND connection_id = ?2 AND status = 'reserved'",
            (principal, connection_id),
        )?;
        conn.execute(
            "UPDATE binding_tickets SET status = 'expired'
             WHERE principal = ?1 AND connection_id = ?2 AND status = 'issued'",
            (principal, connection_id),
        )?;
        open_questions::end_unfounded_questions_on_conn(conn)?;
    }
    Ok(changed != 0)
}

/// The id under which the end of this connection is recorded. As for an added
/// server that was removed, it's the revocation of a grant that never existed,
/// because every version of the program replays such a line from the journal
/// beside the database. The creation time tells the connection from one that
/// somebody makes later under the same id.
pub(super) const ENDED_CONNECTION: &str =
    "'lg_ended-connection:' || c.created_at_ms || ':' || c.connection_id";

/// What to record about a connection that a person revokes or deletes, so that
/// a restored older store doesn't bring it back. `None` when that isn't needed:
/// - The connections made for the person's GitHub key have a record of their
///   own, and a new key brings back the very connection that was revoked.
/// - What removes a plugin or an added server also decides whether it comes back.
fn connection_end_on_conn(
    conn: &Connection,
    principal: &str,
    connection_id: &str,
    deleted: bool,
    now: i64,
) -> rusqlite::Result<Option<crate::label_journal::Narrowing>> {
    let grant_id: Option<String> = conn
        .query_row(
            &format!(
                "SELECT {ENDED_CONNECTION} FROM connections c
                 WHERE c.principal=?1 AND c.connection_id=?2
                   AND NOT (c.principal=?3 AND EXISTS(SELECT 1 FROM github_key_connections k
                       WHERE k.connection_id=c.connection_id))
                   AND NOT (?4 AND c.principal=?5 AND EXISTS(SELECT 1 FROM catalog_plugin_installs i
                       WHERE i.connection_id=c.connection_id))"
            ),
            rusqlite::params![
                principal,
                connection_id,
                crate::github_watch::OWNER,
                deleted,
                catalog_plugins::OWNER
            ],
            |row| row.get(0),
        )
        .optional()?;
    Ok(
        grant_id.map(|grant_id| crate::label_journal::Narrowing::RevokeGrant {
            principal: principal.into(),
            grant_id,
            at_ms: now,
        }),
    )
}

/// Revoke again what a person had revoked or deleted and an older store brought
/// back. Its grants stay as they are, as they do for any revoked connection.
pub(super) fn revoke_restored_connections(store: &SqliteStore) -> Result<(), StoreError> {
    let restored = |conn: &Connection| {
        conn.prepare(&format!(
            "SELECT c.principal, c.connection_id FROM connections c
             JOIN label_grant_revocations r
               ON r.principal=c.principal AND r.grant_id={ENDED_CONNECTION}
             WHERE c.status<>'revoked' ORDER BY 1,2"
        ))?
        .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))?
        .collect::<rusqlite::Result<Vec<(String, String)>>>()
    };
    let connections = store.with_read(restored)?;
    // Opening a copied store must not take the writer role for nothing.
    if connections.is_empty() {
        return Ok(());
    }
    let now = now_ms();
    store.with_conn_fenced(|conn| {
        connections.iter().try_for_each(|(principal, id)| {
            revoke_connection_on_conn(conn, principal, id, now).map(|_| ())
        })
    })?;
    tracing::info!(
        target: "governance",
        connection_count = connections.len(),
        "revoked connections again that a restored database had brought back"
    );
    Ok(())
}

/// What would end with this connection, or `None` when it doesn't exist or is
/// revoked already, so that nobody can use it.
fn connection_ending_on_conn(
    conn: &Connection,
    owner: &str,
    connection_id: &str,
    now: i64,
) -> rusqlite::Result<Option<ConnectionEnding>> {
    let created_at_ms: Option<i64> = conn
        .query_row(
            "SELECT created_at_ms FROM connections
                 WHERE principal=?1 AND connection_id=?2 AND status<>'revoked'",
            (owner, connection_id),
            |row| row.get(0),
        )
        .optional()?;
    let Some(created_at_ms) = created_at_ms else {
        return Ok(None);
    };
    let mut permissions: std::collections::BTreeSet<String> = conn
        .prepare(
            "SELECT grant_id FROM grants WHERE principal=?1 AND connection_id=?2
                 AND (expires_at IS NULL OR expires_at>?3)
             UNION ALL
             SELECT policy_id FROM policies WHERE principal=?1 AND connection_id=?2
                 AND effect='allow' AND (expires_at IS NULL OR expires_at>?3)
             UNION ALL
             SELECT rule_id FROM target_rules WHERE owner=?1 AND connection_id=?2
                 AND effect='allow' AND revoked_at_ms IS NULL
             UNION ALL
             SELECT rule_id FROM email_rules WHERE owner=?1 AND connection_id=?2
                 AND effect='allow' AND revoked_at_ms IS NULL",
        )?
        .query_map((owner, connection_id, now), |row| row.get(0))?
        .collect::<rusqlite::Result<_>>()?;
    let through_labels = labels::live_grants_through_labels(conn, owner, connection_id, now)?;
    permissions.extend(through_labels.into_iter().map(|grant| grant.grant_id));
    Ok(Some(ConnectionEnding {
        created_at_ms,
        permissions,
    }))
}

fn frozen_connection(conn: &Connection, owner: &str, connection: &str) -> rusqlite::Result<bool> {
    conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM agent_move_frozen_connection
        WHERE connection_principal=?1 AND connection_id=?2)",
        (owner, connection),
        |row| row.get(0),
    )
}

fn map_connection_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<ConnectionRecord> {
    let filters: String = row.get(4)?;
    let health: String = row.get(5)?;
    Ok(ConnectionRecord {
        connection_id: row.get(0)?,
        principal: row.get(1)?,
        app_key: row.get(2)?,
        status: row.get(3)?,
        resource_filters: parse_json_column(&filters)?,
        health_state: parse_json_column(&health)?,
        generation: row.get(6)?,
        has_credential_binding: row.get(7)?,
        instance_url: row
            .get::<_, Option<String>>(8)?
            .and_then(|url| crate::instance_url::InstanceUrl::parse(&url).ok()),
    })
}

pub(crate) struct RouteRegistration {
    pub(crate) connection: ConnectionRecord,
    pub(crate) manifest_hash: Option<String>,
    pub(crate) other_owner: Option<String>,
}

// Versioned non-secret vault references are the only stored credential binding.
const REFERENCE_BINDING_PREFIX: &[u8] = b"plexus:vault-reference:v1\0";

pub(super) fn encode_reference_binding(id: &str) -> Result<Vec<u8>, String> {
    if !crate::credentials::valid_credential_id(id) {
        return Err("invalid credential id".into());
    }
    let mut encoded = REFERENCE_BINDING_PREFIX.to_vec();
    encoded.extend_from_slice(id.as_bytes());
    Ok(encoded)
}

pub(super) fn decode_connection_binding(
    value: &[u8],
) -> Result<crate::credentials::ConnectionCredentialBinding, String> {
    use crate::credentials::ConnectionCredentialBinding;
    if let Some(id) = value.strip_prefix(REFERENCE_BINDING_PREFIX) {
        let id = std::str::from_utf8(id).map_err(|_| "invalid credential id")?;
        if !crate::credentials::valid_credential_id(id) {
            return Err("invalid credential id".into());
        }
        Ok(ConnectionCredentialBinding::Reference(id.to_owned()))
    } else {
        Err("handle_bindings_removed: use credential_id".into())
    }
}

pub(crate) fn removed_binding_error(connection_id: &str) -> String {
    format!("handle_bindings_removed: non-revoked connection(s) {connection_id}; use ck plexus-admin rebind-credential with credential_id on the previous build before opening this store")
}

pub(crate) fn is_reference_binding(value: &[u8]) -> bool {
    decode_connection_binding(value).is_ok()
}

pub(super) fn clear_connection_degraded_on_conn(
    conn: &rusqlite::Connection,
    principal: &str,
    connection_id: &str,
    now: i64,
) -> rusqlite::Result<bool> {
    let changed = conn.execute(
        "UPDATE connections SET status='active', health_state=?3,
            generation=generation+1, updated_at_ms=?4
         WHERE principal=?1 AND connection_id=?2 AND status='degraded'",
        (
            principal,
            connection_id,
            r#"{"reason":"catalog_refresh_recovered"}"#,
            now,
        ),
    )?;
    Ok(changed != 0)
}

impl PlexusStore {
    pub fn list_connections(&self, principal: &str) -> Result<Vec<ConnectionSummary>, StoreError> {
        self.inner.with_read(|conn| {
            let mut statement = conn.prepare(
                "SELECT connection_id, app_key, status, generation
                 FROM connections WHERE principal = ?1 ORDER BY connection_id",
            )?;
            let rows = statement.query_map([principal], |row| {
                Ok(ConnectionSummary {
                    connection_id: row.get(0)?,
                    app_key: row.get(1)?,
                    status: row.get(2)?,
                    generation: row.get(3)?,
                })
            })?;
            rows.collect()
        })
    }

    /// The owner's connections to a service on the network, not to a program on
    /// this computer.
    pub fn network_connections(&self, principal: &str) -> Result<BTreeSet<String>, StoreError> {
        self.inner.with_read(|conn| {
            conn.prepare(
                "SELECT c.connection_id FROM connections c
                 JOIN app_manifests m ON m.principal=?2 AND m.key=c.app_key
                 WHERE c.principal=?1 AND json_valid(m.manifest_json)
                   AND json_extract(m.manifest_json,'$.transport.kind')IN ('mcp_remote','rest_api')",
            )?
            .query_map([principal, CATALOG_PRINCIPAL], |row| row.get(0))?
            .collect()
        })
    }

    /// Existence only: flow diagnostics may name an invisible requested connection,
    /// but must not load its configuration or grant dispatch authority.
    pub fn connection_id_exists(&self, connection_id: &str) -> Result<bool, StoreError> {
        self.inner.with_read(|conn| {
            conn.query_row(
                "SELECT EXISTS(SELECT 1 FROM connections WHERE connection_id=?1)",
                [connection_id],
                |row| row.get(0),
            )
        })
    }

    pub fn connection(
        &self,
        principal: &str,
        connection_id: &str,
    ) -> Result<Option<ConnectionRecord>, StoreError> {
        self.inner
            .with_read(|conn| Self::connection_on_conn(conn, principal, connection_id))
    }

    pub(crate) fn connection_on_conn(
        conn: &rusqlite::Connection,
        principal: &str,
        connection_id: &str,
    ) -> rusqlite::Result<Option<ConnectionRecord>> {
        conn.query_row(
            "SELECT connection_id, principal, app_key, status, resource_filters,
                        health_state, generation, credential_binding IS NOT NULL, instance_url
                 FROM connections WHERE principal = ?1 AND connection_id = ?2",
            (principal, connection_id),
            map_connection_row,
        )
        .optional()
    }

    /// Registration is keyed by bare id. Pending connections count because
    /// connect-time discovery registers a transport before activation.
    pub(crate) fn other_transport_owner(
        &self,
        principal: &str,
        connection_id: &str,
    ) -> Result<Option<String>, StoreError> {
        self.inner.with_read(|conn| {
            conn.query_row(
                "SELECT principal FROM connections
                 WHERE connection_id = ?2 AND principal <> ?1
                   AND status IN ('pending', 'active', 'degraded') LIMIT 1",
                (principal, connection_id),
                |row| row.get(0),
            )
            .optional()
        })
    }

    /// Find a candidate for lazy registration. The table rechecks its status
    /// and whether another owner also has this id before it publishes a route.
    pub(crate) fn live_transport_owner(
        &self,
        connection_id: &str,
    ) -> Result<Option<String>, StoreError> {
        self.inner.with_read(|conn| {
            conn.query_row(
                "SELECT principal FROM connections WHERE connection_id = ?1
                 AND status IN ('active', 'degraded') LIMIT 1",
                [connection_id],
                |row| row.get(0),
            )
            .optional()
        })
    }

    /// Keep the status, manifest revision and owner check on one store snapshot.
    pub(crate) fn route_registration(
        &self,
        principal: &str,
        connection_id: &str,
    ) -> Result<Option<RouteRegistration>, StoreError> {
        self.inner.with_read(|conn| {
            conn.query_row(
                "SELECT connection_id, principal, app_key, status, resource_filters,
                        health_state, generation, credential_binding IS NOT NULL, instance_url,
                        (SELECT content_hash FROM app_manifests WHERE principal = ?3 AND key = c.app_key),
                        (SELECT principal FROM connections WHERE connection_id = ?2 AND principal <> ?1
                         AND status IN ('pending', 'active', 'degraded') LIMIT 1)
                 FROM connections c WHERE principal = ?1 AND connection_id = ?2",
                (principal, connection_id, CATALOG_PRINCIPAL),
                |row| Ok(RouteRegistration {
                    connection: map_connection_row(row)?,
                    manifest_hash: row.get(9)?,
                    other_owner: row.get(10)?,
                }),
            )
            .optional()
        })
    }

    pub(crate) fn connection_for_dispatch(
        &self,
        principal: &str,
        connection_id: &str,
    ) -> Result<Option<(ConnectionRecord, bool)>, StoreError> {
        self.inner.with_read(|conn| {
            conn.query_row(
                "SELECT connection_id, principal, app_key, status, resource_filters,
                        health_state, generation, credential_binding IS NOT NULL, instance_url,
                        EXISTS(SELECT 1 FROM connections
                               WHERE connection_id = ?2 AND principal <> ?1
                                 AND status IN ('pending', 'active', 'degraded'))
                 FROM connections WHERE principal = ?1 AND connection_id = ?2",
                (principal, connection_id),
                |row| Ok((map_connection_row(row)?, row.get(9)?)),
            )
            .optional()
        })
    }

    /// Resolve an invoke-visible connection without conferring invoke authority.
    ///
    /// Owned rows remain the fast path. A caller that owns no such row may see an
    /// owner's row only when that owner has named the caller in an invoke grant;
    /// expiry and action scope are deliberately left to the grant gate so it can
    /// return the precise refusal.
    ///
    /// When more than one owner shares the id with the caller, nothing says
    /// which owner's connection the caller meant, so none is returned rather
    /// than whichever owner sorts first.
    pub fn connection_for_invoke(
        &self,
        caller: &str,
        connection_id: &str,
    ) -> Result<Option<ConnectionRecord>, StoreError> {
        if let Some(connection) = self.connection(caller, connection_id)? {
            return Ok(Some(connection));
        }
        let candidates: Vec<ConnectionRecord> = self.inner.with_read(|conn| {
            conn.prepare(
                "SELECT connection.connection_id, connection.principal, connection.app_key,
                        connection.status, connection.resource_filters, connection.health_state,
                        connection.generation, connection.credential_binding IS NOT NULL, connection.instance_url
                 FROM connections AS connection
                 WHERE connection.connection_id = ?2
                   AND EXISTS (
                       SELECT 1 FROM call_grants AS grant
                       WHERE grant.principal = connection.principal
                         AND grant.connection_id = connection.connection_id
                         AND grant.authority_kind = 'invoke'
                         AND grant.grantee_principal = ?1 AND grant.grantee_principal <> '*'
                   )
                 ORDER BY connection.principal
                 LIMIT 2",
            )?
            .query_map((caller, connection_id), map_connection_row)?
            .collect()
        })?;
        match <[ConnectionRecord; 1]>::try_from(candidates) {
            Ok([connection]) => Ok(Some(connection)),
            Err(candidates) => {
                if !candidates.is_empty() {
                    tracing::warn!(
                        target: "storage",
                        %connection_id,
                        %caller,
                        "connection is shared with the caller by more than one owner; refusing to pick one"
                    );
                }
                Ok(None)
            }
        }
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn create_connection(
        &self,
        principal: &str,
        connection_id: &str,
        app_key: &str,
    ) -> Result<(), StoreError> {
        self.insert_connection(
            principal,
            connection_id,
            app_key,
            "pending",
            &Value::Object(Default::default()),
        )
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn insert_connection(
        &self,
        principal: &str,
        connection_id: &str,
        app_key: &str,
        status: &str,
        resource_filters: &Value,
    ) -> Result<(), StoreError> {
        let filters = serde_json::to_string(resource_filters)
            .map_err(|error| StoreError::Backend(error.to_string()))?;
        let now = now_ms();
        self.inner.with_overview_write(|conn| {
            conn.execute(
                "INSERT INTO connections
                    (connection_id, principal, app_key, status, resource_filters,
                     created_at_ms, updated_at_ms)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?6)",
                rusqlite::params![connection_id, principal, app_key, status, filters, now],
            )?;
            Ok(())
        })
    }

    /// Replace a connection's resource filters, bounded by the vendor's
    /// reviewed manifest.
    ///
    /// The manifest declares WHICH filter keys exist and which of them enable
    /// writes; an operator may only choose the allowed VALUES for those keys.
    /// Accepting arbitrary keys here would let a caller invent a
    /// `write_enabling` key the vendor never declared and so satisfy the write
    /// gate without narrowing anything, which is the whole point of the gate.
    /// `write_enabling` is therefore intersected with the manifest's list, and
    /// `values` keys must be declared filter keys.
    pub fn configure_connection_filters(
        &self,
        principal: &str,
        connection_id: &str,
        requested: &Value,
    ) -> Result<ConfigureOutcome, StoreError> {
        let filters = match self.checked_connection_filters(principal, connection_id, requested)? {
            Ok(filters) => filters,
            Err(refusal) => return Ok(refusal),
        };
        if self.set_connection_filters(principal, connection_id, &filters)? {
            Ok(ConfigureOutcome::Configured(filters))
        } else {
            Ok(ConfigureOutcome::ConnectionNotFound)
        }
    }

    /// [`Self::configure_connection_filters`] on behalf of `caller`, who must
    /// hold a live connection-admin grant on the connection.
    ///
    /// The grant is checked first, so a caller without authority learns
    /// nothing about the connection or its manifest. It is checked AGAIN inside
    /// the fenced transaction that writes the filters: a grant revoked after
    /// the first check, while the request was being validated, must stop the
    /// write rather than be outrun by it.
    pub fn configure_connection_filters_if_admin(
        &self,
        owner: &str,
        connection_id: &str,
        caller: &str,
        requested: &Value,
    ) -> Result<ConfigureOutcome, StoreError> {
        let gate = |_: &Connection, _: &Value| Ok(None);
        match self.configure_filters_with(owner, connection_id, caller, requested, gate)? {
            LooseningWrite::Written(outcome) => Ok(outcome),
            LooseningWrite::NeedsCheck(()) | LooseningWrite::Changed => {
                unreachable!("this gate never refuses")
            }
        }
    }

    /// [`Self::configure_connection_filters_if_admin`], except that filters
    /// allowing anything the stored ones don't need the stored filters the
    /// person `confirmed`.
    pub fn configure_connection_filters_checked(
        &self,
        owner: &str,
        connection_id: &str,
        caller: &str,
        requested: &Value,
        confirmed: Option<&Value>,
    ) -> Result<LooseningWrite<ConfigureOutcome, Value>, StoreError> {
        let gate = |conn: &Connection, filters: &Value| {
            let stored: Option<(String, String, bool)> = conn
                .query_row(
                    "SELECT c.app_key, c.resource_filters,
                        EXISTS(SELECT 1 FROM catalog_actions a WHERE a.principal=c.principal
                               AND a.connection_id=c.connection_id AND a.tool_label IS NOT NULL)
                     FROM connections c WHERE c.principal=?1 AND c.connection_id=?2",
                    (owner, connection_id),
                    |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
                )
                .optional()?;
            // A connection that is gone is reported by the write itself.
            let Some((app_key, stored, server_tools)) = stored else {
                return Ok(None);
            };
            let stored = parse_json_column(&stored)?;
            let widens =
                crate::governance::resource_filters_widen(&app_key, &stored, filters, server_tools);
            Ok(LooseningWrite::refusal(Some(stored), confirmed, widens))
        };
        self.configure_filters_with(owner, connection_id, caller, requested, gate)
    }

    /// `gate` runs inside the write's transaction with the filters about to be
    /// stored, and stops the write by returning a refusal.
    fn configure_filters_with<S>(
        &self,
        owner: &str,
        connection_id: &str,
        caller: &str,
        requested: &Value,
        gate: impl Fn(
            &Connection,
            &Value,
        ) -> rusqlite::Result<Option<LooseningWrite<ConfigureOutcome, S>>>,
    ) -> Result<LooseningWrite<ConfigureOutcome, S>, StoreError> {
        let done = |outcome| Ok(LooseningWrite::Written(outcome));
        if !self.has_connection_admin_grant(owner, connection_id, caller)? {
            return done(ConfigureOutcome::AdminRequired);
        }
        let filters = match self.checked_connection_filters(owner, connection_id, requested)? {
            Ok(filters) => filters,
            Err(refusal) => return done(refusal),
        };
        let stored = serde_json::to_string(&filters)
            .map_err(|error| StoreError::Backend(error.to_string()))?;
        race_point("connection_admin_configure");
        let now = now_ms();
        self.inner.with_conn_fenced(|conn| {
            if !connection_admin_grant_on_conn(conn, owner, connection_id, caller, now)? {
                return Ok(LooseningWrite::Written(ConfigureOutcome::AdminRequired));
            }
            if frozen_connection(conn, owner, connection_id)? {
                return Ok(LooseningWrite::Written(ConfigureOutcome::AgentMoving));
            }
            if let Some(refusal) = gate(conn, &filters)? {
                return Ok(refusal);
            }
            let written = set_connection_filters_on_conn(conn, owner, connection_id, &stored, now)?;
            if written {
                let (created_at_ms, generation) = conn.query_row(
                    "SELECT created_at_ms,generation FROM connections
                     WHERE principal=?1 AND connection_id=?2",
                    (owner, connection_id),
                    |row| Ok((row.get(0)?, row.get(1)?)),
                )?;
                self.record_limit(super::limits_journal::Entry::ConnectionFilters {
                    principal: owner.into(),
                    connection_id: connection_id.into(),
                    created_at_ms,
                    generation,
                    filters: filters.clone(),
                })?;
            }
            Ok(LooseningWrite::Written(if written {
                ConfigureOutcome::Configured(filters)
            } else {
                ConfigureOutcome::ConnectionNotFound
            }))
        })
    }

    /// The filter document a configure request would store, or the outcome
    /// that refuses it. Reads only; the caller writes.
    fn checked_connection_filters(
        &self,
        principal: &str,
        connection_id: &str,
        requested: &Value,
    ) -> Result<Result<Value, ConfigureOutcome>, StoreError> {
        let Some(connection) = self.connection(principal, connection_id)? else {
            return Ok(Err(ConfigureOutcome::ConnectionNotFound));
        };
        self.resource_filters_for_app(&connection.app_key, requested)
    }

    /// The filter document a configure request would store on a connection of
    /// `app_key`, or the outcome that refuses it, checked against the app's
    /// reviewed manifest. Reads only; lets an operator ceremony refuse bad
    /// filters before the connection they belong to exists.
    pub fn resource_filters_for_app(
        &self,
        app_key: &str,
        requested: &Value,
    ) -> Result<Result<Value, ConfigureOutcome>, StoreError> {
        let Some(document) = self.parsed_manifest(CATALOG_PRINCIPAL, app_key)? else {
            return Ok(Err(ConfigureOutcome::ManifestMissing));
        };
        let manifest = match document {
            Ok(manifest) => manifest,
            Err(error) => return Err(StoreError::Backend(error.to_string())),
        };
        Ok(Self::resource_filters_for_manifest(&manifest, requested))
    }

    pub(super) fn resource_filters_for_manifest(
        manifest: &AppManifest,
        requested: &Value,
    ) -> Result<Value, ConfigureOutcome> {
        let declared: std::collections::BTreeSet<&str> = manifest
            .resource_filters
            .required
            .iter()
            .chain(manifest.resource_filters.optional.iter())
            .chain(manifest.resource_filters.write_enabling.iter())
            .map(String::as_str)
            .collect();
        let manifest_write_enabling: std::collections::BTreeSet<&str> = manifest
            .resource_filters
            .write_enabling
            .iter()
            .map(String::as_str)
            .collect();

        // Only two keys are read here. A third -- most likely a near-miss of
        // one of them, `write_enabled` for `write_enabling` -- is not a
        // security hole, because an unrecognised key leaves `write_enabling`
        // EMPTY and writes stay blocked: the failure is fail-closed, and the
        // stored document is echoed back so the emptiness is visible.
        //
        // It is refused anyway because "configured successfully" plus
        // "nothing you asked for took effect" is a debugging session an
        // operator should never have to run. The caller named the key
        // deliberately, so the useful reply is which keys exist.
        let malformed = |field: &str, expected: &str| {
            Err(ConfigureOutcome::MalformedFilters {
                field: field.to_string(),
                expected: expected.to_string(),
            })
        };
        let Some(requested) = requested.as_object() else {
            return malformed("resource_filters", "an object");
        };
        {
            const READ_KEYS: [&str; 2] = ["write_enabling", "values"];
            if let Some(unread) = requested
                .keys()
                .find(|key| !READ_KEYS.contains(&key.as_str()))
            {
                return Err(ConfigureOutcome::UnreadFilterKey {
                    key: unread.clone(),
                    accepted: READ_KEYS.map(String::from).to_vec(),
                });
            }
        }

        let requested_write_enabling: Vec<&str> = match requested.get("write_enabling") {
            None => Vec::new(),
            Some(Value::Array(values)) => {
                let mut keys = Vec::with_capacity(values.len());
                for value in values {
                    let Some(key) = value.as_str() else {
                        return malformed("write_enabling", "an array of strings");
                    };
                    keys.push(key);
                }
                keys
            }
            Some(_) => return malformed("write_enabling", "an array of strings"),
        };
        if let Some(undeclared) = requested_write_enabling
            .iter()
            .find(|key| !manifest_write_enabling.contains(**key))
        {
            return Err(ConfigureOutcome::UndeclaredFilter(
                (*undeclared).to_string(),
            ));
        }
        let requested_values = match requested.get("values") {
            None => None,
            Some(Value::Object(values)) => Some(values),
            Some(_) => return malformed("values", "an object"),
        };
        if let Some(values) = requested_values {
            if let Some(undeclared) = values.keys().find(|key| !declared.contains(key.as_str())) {
                return Err(ConfigureOutcome::UndeclaredFilter(undeclared.clone()));
            }
        }

        Ok(resource_filter_document(
            &manifest.resource_filters.required,
            requested_write_enabling,
            requested_values,
        ))
    }

    pub fn set_connection_filters(
        &self,
        principal: &str,
        connection_id: &str,
        resource_filters: &Value,
    ) -> Result<bool, StoreError> {
        let filters = serde_json::to_string(resource_filters)
            .map_err(|error| StoreError::Backend(error.to_string()))?;
        let now = now_ms();
        self.inner.with_conn_fenced(|conn| {
            set_connection_filters_on_conn(conn, principal, connection_id, &filters, now)
        })
    }

    /// Restore a connection that had been marked `degraded` after a refresh
    /// failure, once a refresh has succeeded again.
    ///
    /// Deliberately narrow: the UPDATE is guarded on `status = 'degraded'`, so
    /// it can only ever undo the transition `mark_degraded` makes. `revoked`
    /// and `pending` describe AUTHORITY rather than health, and a successful
    /// vendor call is not grounds to clear either. Doing this in SQL rather
    /// than by reading the status and writing back keeps the guard inside the
    /// same statement, so a concurrent revoke cannot land between the read and
    /// the write.
    ///
    /// `revoked` has no inverse because recovery must be a NEW
    /// CEREMONY: a fresh binding ticket and a fresh connection, which is how a
    /// permanent authority ceiling is supposed to arrive. That is perfectly
    /// implementable and refused on purpose, so argue with it rather than
    /// assuming it is impossible. `pending` is completed by `connect`, so its
    /// inverse exists under a different name.
    ///
    /// The plugin install reconciler and the GitHub key setup
    /// (`github_key_auto`) handle `auth_required`, each only for the
    /// connections it owns and only with a verified vault listing. The GitHub
    /// key setup also brings back a connection that it revoked itself when the
    /// key was removed, never one that a person revoked. Ordinary health
    /// recovery never changes `auth_required` or `disabled`.
    pub fn clear_connection_degraded(
        &self,
        principal: &str,
        connection_id: &str,
    ) -> Result<bool, StoreError> {
        self.inner.with_overview_write(|conn| {
            clear_connection_degraded_on_conn(conn, principal, connection_id, now_ms())
        })
    }

    /// Update recoverable health state without granting revocation authority.
    /// A late probe cannot change any field of a permanently revoked row.
    pub fn set_connection_health(
        &self,
        principal: &str,
        connection_id: &str,
        status: &str,
        health_state: &Value,
    ) -> Result<bool, StoreError> {
        if status == "revoked" {
            return Err(StoreError::Backend(
                "health updates cannot revoke a connection; use revoke_connection".into(),
            ));
        }
        let health = serde_json::to_string(health_state)
            .map_err(|error| StoreError::Backend(error.to_string()))?;
        let now = now_ms();
        self.inner.with_overview_write(|conn| {
            let changed = conn.execute(
                "UPDATE connections SET status = ?1, health_state = ?2,
                        generation = generation + 1, updated_at_ms = ?3
                 WHERE principal = ?4 AND connection_id = ?5 AND status <> 'revoked'",
                rusqlite::params![status, health, now, principal, connection_id],
            )?;
            if changed != 0 && status == "disabled" {
                self.note_github_key_removal(conn, principal, connection_id, now)?;
                self.note_built_in_removal(conn, principal, connection_id)?;
            }
            Ok(changed != 0)
        })
    }

    /// Revoke a connection and invalidate every undispatched reservation in the
    /// same fenced transaction. This is deliberately not a best-effort cleanup.
    /// Its unconsumed binding tickets expire with it, so none can be presented
    /// afterwards.
    pub fn revoke_connection(
        &self,
        principal: &str,
        connection_id: &str,
    ) -> Result<bool, StoreError> {
        let now = now_ms();
        self.inner.with_overview_write(|conn| {
            let revoked = revoke_connection_on_conn(conn, principal, connection_id, now)?;
            self.note_search_key_removal(conn, principal, connection_id, now)?;
            self.note_github_key_removal(conn, principal, connection_id, now)?;
            self.note_built_in_removal(conn, principal, connection_id)?;
            if revoked {
                self.note_connection_end(conn, principal, connection_id, false, now)?;
            }
            Ok(revoked)
        })
    }

    /// [`Self::revoke_connection`] on behalf of `caller`, who must hold a live
    /// connection-admin grant on the connection.
    ///
    /// The grant is checked again inside the fenced transaction that revokes,
    /// so a grant revoked after the first check cannot be outrun by the
    /// revocation it no longer authorizes. The caller unregisters the
    /// connection's transports only after `Revoked` comes back, which is after
    /// the transaction committed.
    pub fn revoke_connection_if_admin(
        &self,
        owner: &str,
        connection_id: &str,
        caller: &str,
    ) -> Result<ConnectionAdminRevokeOutcome, StoreError> {
        match self.revoke_connection_with(owner, connection_id, caller, |_, _| Ok(None))? {
            LooseningWrite::Written(outcome) => Ok(outcome),
            LooseningWrite::NeedsCheck(()) | LooseningWrite::Changed => {
                unreachable!("this gate never refuses")
            }
        }
    }

    /// [`Self::revoke_connection_if_admin`], except that a connection that isn't
    /// revoked yet needs what the person `confirmed` would end with it.
    pub fn revoke_connection_checked(
        &self,
        owner: &str,
        connection_id: &str,
        caller: &str,
        confirmed: Option<&ConnectionEnding>,
    ) -> Result<LooseningWrite<ConnectionAdminRevokeOutcome, ConnectionEnding>, StoreError> {
        self.revoke_connection_with(owner, connection_id, caller, |conn, now| {
            let ending = connection_ending_on_conn(conn, owner, connection_id, now)?;
            let ends = ending.is_some();
            Ok(LooseningWrite::refusal(ending, confirmed, ends))
        })
    }

    /// `gate` runs inside the revoking transaction, and stops the revocation by
    /// returning a refusal.
    fn revoke_connection_with<S>(
        &self,
        owner: &str,
        connection_id: &str,
        caller: &str,
        gate: impl FnOnce(
            &Connection,
            i64,
        )
            -> rusqlite::Result<Option<LooseningWrite<ConnectionAdminRevokeOutcome, S>>>,
    ) -> Result<LooseningWrite<ConnectionAdminRevokeOutcome, S>, StoreError> {
        use LooseningWrite::Written;
        if !self.has_connection_admin_grant(owner, connection_id, caller)? {
            return Ok(Written(ConnectionAdminRevokeOutcome::AdminRequired));
        }
        race_point("connection_admin_revoke");
        let now = now_ms();
        self.inner.with_overview_write(|conn| {
            if !connection_admin_grant_on_conn(conn, owner, connection_id, caller, now)? {
                return Ok(Written(ConnectionAdminRevokeOutcome::AdminRequired));
            }
            if frozen_connection(conn, owner, connection_id)? {
                return Ok(Written(ConnectionAdminRevokeOutcome::AgentMoving));
            }
            if let Some(refusal) = gate(conn, now)? {
                return Ok(refusal);
            }
            let revoked = revoke_connection_on_conn(conn, owner, connection_id, now)?;
            self.note_search_key_removal(conn, owner, connection_id, now)?;
            self.note_github_key_removal(conn, owner, connection_id, now)?;
            self.note_built_in_removal(conn, owner, connection_id)?;
            if revoked {
                self.note_connection_end(conn, owner, connection_id, false, now)?;
            }
            Ok(Written(if revoked {
                ConnectionAdminRevokeOutcome::Revoked
            } else {
                ConnectionAdminRevokeOutcome::ConnectionNotFound
            }))
        })
    }

    /// Record beside the database that this connection ended. Call it while the
    /// connection is still in the store.
    fn note_connection_end(
        &self,
        conn: &Connection,
        principal: &str,
        connection_id: &str,
        deleted: bool,
        now: i64,
    ) -> rusqlite::Result<()> {
        if let Some(end) = connection_end_on_conn(conn, principal, connection_id, deleted, now)? {
            self.journal_label_narrowing(conn, &end)?;
        }
        Ok(())
    }

    /// Delete a connection on an operator's instruction, with every row keyed
    /// by it ([`CONNECTION_KEYED_TABLES`]) except its audit rows and grant
    /// revocation snapshots. This runtime operator delete leaves both in place;
    /// audit retention ages out audit rows, not revocation snapshots. Migration 40
    /// was a historical exception that purged both for eligible revoked connections.
    /// An audit row naming the deleted connection is written in the
    /// same transaction, so the delete and its record commit or roll back
    /// together.
    ///
    /// Refuses while any grant on the connection still authorizes someone (not
    /// expired; revoked grants have already left the `grants` table), so a
    /// delete can never silently cut off a consumer: revoking those grants is
    /// the explicit act. Expired grants are deleted with the connection.
    /// Refuses a connection that backs a GitHub App handle (`github-handle-*`,
    /// or any connection a `github_app_handle` row names), because the handle
    /// owns that connection's lifecycle. Any status may be deleted; the usual
    /// path is revoke the connection, revoke its grants, then delete it.
    ///
    /// The checks and the deletes share one fenced transaction, so a grant
    /// minted between the check and the delete cannot slip through. With
    /// `apply` false this is a dry run: the same checks and row counts, and
    /// nothing written.
    pub fn delete_connection(
        &self,
        principal: &str,
        connection_id: &str,
        apply: bool,
    ) -> Result<DeleteConnectionOutcome, StoreError> {
        let now = now_ms();
        self.inner.with_overview_write(|conn| {
            self.delete_connection_on_conn(conn, principal, connection_id, apply, now)
        })
    }

    /// Read what needs confirmation before deletion. The eventual write rechecks it.
    pub fn plan_delete_connection_confirmation(
        &self,
        principal: &str,
        connection_id: &str,
    ) -> Result<LooseningWrite<DeleteConnectionOutcome, ConnectionEnding>, StoreError> {
        let now = now_ms();
        self.inner.with_read(|conn| {
            let planned =
                self.delete_connection_on_conn(conn, principal, connection_id, false, now)?;
            if matches!(planned, DeleteConnectionOutcome::WouldDelete { .. }) {
                if let Some(ending) =
                    connection_ending_on_conn(conn, principal, connection_id, now)?
                {
                    return Ok(LooseningWrite::NeedsCheck(ending));
                }
            }
            Ok(LooseningWrite::Written(planned))
        })
    }

    /// [`Self::delete_connection`] applied, except that a connection that isn't
    /// revoked yet needs what the person `confirmed` would end with it.
    pub fn delete_connection_checked(
        &self,
        principal: &str,
        connection_id: &str,
        confirmed: Option<&ConnectionEnding>,
        names: &super::history_reports::RuleNames,
        by: super::history_reports::PressBy,
    ) -> Result<LooseningWrite<DeleteConnectionOutcome, ConnectionEnding>, StoreError> {
        use super::history_reports::{self, Press};
        let now = now_ms();
        let (outcome, reported) = self.inner.with_overview_write(|conn| {
            let delete =
                |apply| self.delete_connection_on_conn(conn, principal, connection_id, apply, now);
            let planned = delete(false)?;
            if !matches!(planned, DeleteConnectionOutcome::WouldDelete { .. }) {
                return Ok((LooseningWrite::Written(planned), false));
            }
            let ending = connection_ending_on_conn(conn, principal, connection_id, now)?;
            let ends = ending.is_some();
            if let Some(refusal) = LooseningWrite::refusal(ending, confirmed, ends) {
                return Ok((refusal, false));
            }
            let rows = history_reports::snapshot(|| {
                crate::permissions::connection_removal_rows(
                    self,
                    conn,
                    principal,
                    connection_id,
                    now,
                    names,
                    None,
                )
            });
            let reported = history_reports::enqueue(
                conn,
                now,
                Press::CommandTook,
                by,
                false,
                rows.unwrap_or_default(),
            )?;
            Ok((LooseningWrite::Written(delete(true)?), reported))
        })?;
        self.wake_history_reports(reported);
        Ok(outcome)
    }

    pub(super) fn delete_connection_on_conn(
        &self,
        conn: &rusqlite::Connection,
        principal: &str,
        connection_id: &str,
        apply: bool,
        now: i64,
    ) -> rusqlite::Result<DeleteConnectionOutcome> {
        let row: Option<(String, String)> = conn
            .query_row(
                "SELECT app_key, status FROM connections
                     WHERE principal = ?1 AND connection_id = ?2",
                (principal, connection_id),
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()?;
        let Some((app_key, status)) = row else {
            return Ok(DeleteConnectionOutcome::NotFound);
        };
        let backs_handle: bool = conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM github_app_handle
                     WHERE connection_principal = ?1 AND connection_id = ?2)",
            (principal, connection_id),
            |row| row.get(0),
        )?;
        if backs_handle || connection_id.starts_with(GITHUB_HANDLE_CONNECTION_PREFIX) {
            return Ok(DeleteConnectionOutcome::HandleConnection);
        }
        let live_grants: i64 = conn.query_row(
            "SELECT COUNT(*) FROM grants
                 WHERE principal = ?1 AND connection_id = ?2
                   AND (expires_at IS NULL OR expires_at > ?3)",
            (principal, connection_id, now),
            |row| row.get(0),
        )?;
        if live_grants > 0 {
            return Ok(DeleteConnectionOutcome::HasLiveGrants { count: live_grants });
        }
        if apply {
            self.note_github_key_removal(conn, principal, connection_id, now)?;
            self.note_built_in_removal(conn, principal, connection_id)?;
            self.note_search_key_removal(conn, principal, connection_id, now)?;
            self.note_connection_end(conn, principal, connection_id, true, now)?;
            self.delete_federated_connection_on_conn(conn, principal, connection_id, now)?;
            restrictions::record(
                self.restriction_journal().as_deref(),
                &restrictions::policies_set_before_connection(conn, principal, connection_id)?,
            )?;
            event_outbox::count_dropped(
                conn,
                "principal = ?1 AND connection_id = ?2",
                (principal, connection_id),
                "dropped_on_delete",
            )?;
        }
        let mut rows = Vec::with_capacity(CONNECTION_KEYED_TABLES.len());
        for (table, keyed_by) in CONNECTION_KEYED_TABLES {
            let count: i64 = if apply {
                conn.execute(
                    &format!("DELETE FROM {table} WHERE {keyed_by}"),
                    (principal, connection_id),
                )? as i64
            } else {
                conn.query_row(
                    &format!("SELECT COUNT(*) FROM {table} WHERE {keyed_by}"),
                    (principal, connection_id),
                    |row| row.get(0),
                )?
            };
            // Report rules when present without changing the deletion report
            // for connections that have never had any.
            if !matches!(*table, "target_rules" | "email_rules") || count != 0 {
                rows.push((*table, count));
            }
        }
        if !apply {
            return Ok(DeleteConnectionOutcome::WouldDelete {
                app_key,
                status,
                rows,
            });
        }
        super::fleet_guard::moving::forget_connection_on_conn(conn, principal, connection_id)?;
        conn.execute(
            "DELETE FROM connections WHERE principal = ?1 AND connection_id = ?2",
            (principal, connection_id),
        )?;
        // Row counts and the prior status are not secrets, and they are
        // what a later reader of the trail needs to know what went.
        let summary = format!(
            "deleted connection (status {status}); rows: {}",
            rows.iter()
                .map(|(table, count)| format!("{table}={count}"))
                .collect::<Vec<_>>()
                .join(", ")
        );
        conn.execute(
            "INSERT INTO audit_journal (ts, principal, actor, acting_principal, connection_id,
                     app_key, action, risk, decision, reason_code, gate, args_redaction_summary,
                     outcome)
                 VALUES (?1, ?2, 'operator', ?2, ?3, ?4, 'delete_connection', 'read', 'allow',
                     'ceremony_delete_connection', 'operator_ceremony', ?5, 'applied')",
            rusqlite::params![now, principal, connection_id, app_key, summary],
        )?;
        Ok(DeleteConnectionOutcome::Deleted {
            app_key,
            status,
            rows,
        })
    }

    /// Consume a short-lived binding ticket without returning the credential
    /// handle. The connection becomes active only after this operation.
    /// The ticket's ceiling is copied onto the connection in the same
    /// transaction, so an active connection always carries its authority bound.
    pub fn connect_with_ticket(
        &self,
        principal: &str,
        ticket_id: &str,
    ) -> Result<Option<ConnectionSummary>, StoreError> {
        type TicketRow = (
            String,
            i64,
            String,
            String,
            String,
            String,
            Option<String>,
            Option<String>,
        );
        let app_key: Option<String> = self.inner.with_read(|conn| {
            conn.query_row(
                "SELECT c.app_key FROM binding_tickets t JOIN connections c
                   ON c.principal=t.principal AND c.connection_id=t.connection_id
                 WHERE t.principal=?1 AND t.ticket_id=?2",
                (principal, ticket_id),
                |row| row.get(0),
            )
            .optional()
        })?;
        let Some(app_key) = app_key else {
            return Ok(None);
        };
        let takes_instance_url = self.manifest_takes_instance_url(&app_key)?;
        let now = now_ms();
        self.inner.with_overview_write(|conn| {
            let ticket: Option<TicketRow> = conn
                .query_row(
                    "SELECT connection_id, expires_at, status, risk_ceiling, action_selectors,
                            ref_role, instance_url, label_grant_snapshot
                     FROM binding_tickets
                     WHERE principal = ?1 AND ticket_id = ?2",
                    (principal, ticket_id),
                    |row| {
                        Ok((
                            row.get(0)?,
                            row.get(1)?,
                            row.get(2)?,
                            row.get(3)?,
                            row.get(4)?,
                            row.get(5)?,
                            row.get(6)?,
                            row.get(7)?,
                        ))
                    },
                )
                .optional()?;
            let Some((
                connection_id,
                expires_at,
                status,
                ceiling_risk,
                ceiling_selectors,
                ref_role,
                instance_address,
                label_grant_snapshot,
            )) = ticket
            else {
                return Ok(None);
            };
            if status != "issued" || expires_at <= now {
                conn.execute(
                    "UPDATE binding_tickets SET status = 'expired'
                     WHERE principal = ?1 AND ticket_id = ?2 AND status = 'issued'",
                    (principal, ticket_id),
                )?;
                return Ok(None);
            }
            let instance = match instance_address.as_deref().map(crate::instance_url::InstanceUrl::parse).transpose() {
                Ok(instance) => instance,
                Err(_) => return Ok(None),
            };
            if takes_instance_url != instance.is_some() {
                return Ok(None);
            }
            let (approved_labels, approved_grants): (BTreeSet<String>, std::collections::BTreeMap<String, i64>) =
                label_grant_snapshot.as_deref().map(parse_json_column).transpose()?.unwrap_or_default();
            let current_labels = labels::binding_labels_on_conn(conn, principal, &connection_id, &app_key)?;
            // A ticket can survive removals, but never activate under a label
            // or grant that wasn't included in the operator's approval.
            if !current_labels.labels.is_subset(&approved_labels)
                || current_labels.grant_pins().iter().any(|(id, generation)| approved_grants.get(id) != Some(generation)) {
                return Ok(None);
            }
            // A credentialed enrollment must have written its binding before it
            // can activate; the NULL check is what makes a half-finished
            // ceremony fail closed. A credential-free enrollment has no binding
            // to check by construction, so requiring one would make no-auth
            // vendors permanently unconnectable.
            //
            // A revoked connection never becomes active again. A connection
            // that already records a ceiling keeps it: the ticket's ceiling is
            // copied only onto a connection that has none yet, so a later
            // ticket can re-enroll a connection but never widen what it allows.
            let binding_check = if ref_role == NO_CREDENTIAL_REF_ROLE {
                "credential_binding IS NULL"
            } else {
                "credential_binding IS NOT NULL"
            };
            let changed = conn.execute(
                &format!(
                    "UPDATE connections SET status = 'active', generation = generation + 1,
                            updated_at_ms = ?1,
                            ceiling_selectors = CASE WHEN ceiling_risk IS NULL
                                THEN ?5 ELSE ceiling_selectors END,
                            ceiling_risk = COALESCE(ceiling_risk, ?4), instance_url = ?6
                     WHERE principal = ?2 AND connection_id = ?3 AND status = 'pending'
                       AND {binding_check}"
                ),
                rusqlite::params![
                    now,
                    principal,
                    connection_id.as_str(),
                    ceiling_risk,
                    ceiling_selectors,
                    instance.as_ref().map(|url| url.as_str())
                ],
            )?;
            if changed == 0 {
                conn.execute("UPDATE binding_tickets SET status='expired' WHERE principal=?1 AND ticket_id=?2 AND status='issued'", (principal, ticket_id))?;
                return Ok(None);
            }
            conn.execute(
                "UPDATE binding_tickets SET status = 'consumed'
                 WHERE principal = ?1 AND ticket_id = ?2 AND status = 'issued'",
                (principal, ticket_id),
            )?;
            conn.query_row(
                "SELECT connection_id, app_key, status, generation FROM connections
                 WHERE principal = ?1 AND connection_id = ?2",
                (principal, connection_id),
                |row| {
                    Ok(ConnectionSummary {
                        connection_id: row.get(0)?,
                        app_key: row.get(1)?,
                        status: row.get(2)?,
                        generation: row.get(3)?,
                    })
                },
            )
            .optional()
        })
    }

    pub fn connection_has_app_handle(
        &self,
        principal: &str,
        connection_id: &str,
    ) -> Result<bool, StoreError> {
        self.inner.with_read(|conn| {
            conn.query_row(
                "SELECT EXISTS(SELECT 1 FROM github_app_handle
                 WHERE connection_principal = ?1 AND connection_id = ?2)",
                (principal, connection_id),
                |row| row.get(0),
            )
        })
    }

    pub fn connection_credential_binding_kind(
        &self,
        principal: &str,
        connection_id: &str,
    ) -> Result<Option<&'static str>, StoreError> {
        self.connection_credential_binding(principal, connection_id)
            .map(|binding| binding.map(|binding| binding.kind()))
    }

    /// The vault reference name a connection is bound to, or `None` when it
    /// has no credential binding. The name is not a secret; the bytes behind
    /// it are only ever read from the vault.
    pub fn connection_credential_reference(
        &self,
        principal: &str,
        connection_id: &str,
    ) -> Result<Option<String>, StoreError> {
        self.connection_credential_binding(principal, connection_id)
            .map(|binding| {
                binding.map(|binding| match binding {
                    crate::credentials::ConnectionCredentialBinding::Reference(id) => id,
                })
            })
    }

    pub(crate) fn connection_credential_binding(
        &self,
        principal: &str,
        connection_id: &str,
    ) -> Result<Option<crate::credentials::ConnectionCredentialBinding>, StoreError> {
        self.inner.with_read(|conn| {
            // The column is nullable: a connection created without a binding
            // (an imported GitHub handle connection, whose token comes from the
            // App vault) stores NULL. Read it as `Option` so NULL means "no
            // binding" instead of failing as a column type error, which
            // callers could only report as an unexplained store failure.
            let binding: Option<Vec<u8>> = conn
                .query_row(
                    "SELECT credential_binding FROM connections
                     WHERE principal = ?1 AND connection_id = ?2",
                    (principal, connection_id),
                    |row| row.get::<_, Option<Vec<u8>>>(0),
                )
                .optional()?
                .flatten();
            binding
                .map(|value| {
                    decode_connection_binding(&value).map_err(|error| {
                        rusqlite::Error::ToSqlConversionFailure(Box::new(std::io::Error::new(
                            std::io::ErrorKind::InvalidData,
                            error,
                        )))
                    })
                })
                .transpose()
        })
    }

    /// Replace only the active generation that was inspected before the vault
    /// read. The binding, generation and audit commit or roll back together.
    pub fn rebind_credential_reference(
        &self,
        principal: &str,
        connection_id: &str,
        expected_generation: i64,
        credential_id: &str,
    ) -> Result<bool, StoreError> {
        let binding = encode_reference_binding(credential_id).map_err(StoreError::Backend)?;
        self.inner.with_overview_write(|conn| {
            let changed = conn.execute(
                "UPDATE connections SET credential_binding = ?1, generation = generation + 1,
                     updated_at_ms = ?2
                 WHERE principal = ?3 AND connection_id = ?4 AND status = 'active'
                     AND generation = ?5
                     AND NOT EXISTS (SELECT 1 FROM github_app_handle
                         WHERE connection_principal = ?3 AND connection_id = ?4)",
                rusqlite::params![
                    binding,
                    now_ms(),
                    principal,
                    connection_id,
                    expected_generation
                ],
            )?;
            if changed == 0 {
                return Ok(false);
            }
            let fingerprint = crate::fingerprint::fingerprint(credential_id.as_bytes());
            let mut record = AuditRecord::ceremony(
                principal,
                None,
                Some(connection_id),
                "rebind_credential",
                "read",
                Some(&fingerprint),
            );
            record.outcome = Some("applied".into());
            append_audit_on_conn(conn, &record, None, None, None, None)?;
            Ok(true)
        })
    }
}
