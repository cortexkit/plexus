use super::target_rules::Declaration;
use super::*;

impl PlexusStore {
    /// Resolve reviewed destinations. Reviewed catalogs require a named action;
    /// a server-listed tool has no destinations unless an override names them.
    pub fn target_declarations(
        &self,
        app_key: &str,
        action: &str,
    ) -> Result<Option<Vec<crate::manifest::TargetDeclaration>>, StoreError> {
        Ok(self.reviewed_target_declaration(app_key, action)?.targets)
    }

    pub(crate) fn reviewed_target_declaration(
        &self,
        app_key: &str,
        action: &str,
    ) -> Result<Declaration, StoreError> {
        let manifest = self.cached_manifest(app_key)?;
        declaration_in(&manifest, action).ok_or_else(|| {
            StoreError::Backend(format!("manifest action missing: {app_key}/{action}"))
        })
    }
}

pub(super) fn declaration_in(
    manifest: &crate::manifest::AppManifest,
    action: &str,
) -> Option<Declaration> {
    let baseline = manifest
        .actions_baseline
        .iter()
        .find(|baseline| baseline.name == action);
    if let Some(baseline) = baseline {
        Some(Declaration {
            targets: baseline.targets.clone(),
            words: baseline.words.clone(),
            args_allowed: baseline.args_allowed.clone(),
            args_fixed: baseline.args_fixed.clone(),
            email_send: baseline.email_send,
            unavailable: baseline.unavailable.clone(),
        })
    } else if manifest.tools == Some(crate::manifest::Tools::FromServer) {
        // A server-listed tool has no reviewed targets unless an override names them.
        Some(Declaration::default())
    } else {
        None
    }
}

pub(super) fn live_declaration_on_conn(
    conn: &Connection,
    owner: &str,
    connection: &str,
    action: &str,
) -> rusqlite::Result<(String, Declaration)> {
    let (schema, doc): (String, String) = conn.query_row(
        "SELECT a.schema_hash, m.manifest_json FROM catalog_actions a
         JOIN connections c ON c.principal=a.principal AND c.connection_id=a.connection_id
         JOIN app_manifests m ON m.principal=?4 AND m.key=c.app_key
         WHERE a.principal=?1 AND a.connection_id=?2 AND a.name=?3",
        (owner, connection, action, CATALOG_PRINCIPAL),
        |row| Ok((row.get(0)?, row.get(1)?)),
    )?;
    let manifest = parse_json_column::<crate::manifest::AppManifest>(&doc)?;
    let declaration =
        declaration_in(&manifest, action).ok_or(rusqlite::Error::QueryReturnedNoRows)?;
    Ok((schema, declaration))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_scratch::Scratch;

    #[test]
    fn target_declaration_requires_a_reviewed_manifest_and_action() {
        let scratch = Scratch::database("target-declaration");
        let store = crate::test_scratch::open_store(&cortexkit_store_types::StorageDescriptor {
            module_id: "plexus".into(),
            storage_namespace: "target-declaration".into(),
            isolation: cortexkit_store_types::Isolation::Module,
            backend: cortexkit_store_types::StorageBackend::Sqlite {
                path: scratch.to_string_lossy().into_owned(),
            },
        })
        .unwrap();
        assert!(matches!(
            store.target_declarations("gmail", "gmail.send"),
            Err(StoreError::Backend(_))
        ));

        let source = include_str!("../../tests/fixtures/reviewed-gmail.jsonc");
        let clean = subc_jsonc::jsonc_to_json(source).unwrap();
        let mut value: Value = serde_json::from_str(&clean).unwrap();
        let action = value["actions_baseline"][0].as_object_mut().unwrap();
        action.remove("targets");
        action.remove("words");
        store
            .upsert_manifest(
                CATALOG_PRINCIPAL,
                &crate::manifest::ingest_value(value).unwrap(),
            )
            .unwrap();
        assert!(matches!(
            store.target_declarations("gmail", "unknown"),
            Err(StoreError::Backend(_))
        ));
        assert_eq!(
            store.target_declarations("gmail", "gmail.send").unwrap(),
            None
        );
    }

    #[test]
    fn migration_43_is_additive_version_guarded_and_null_keys_are_unique() {
        let scratch = Scratch::database("recipient-migration");
        let descriptor = cortexkit_store_types::StorageDescriptor {
            module_id: "plexus".into(),
            storage_namespace: "recipient-migration".into(),
            isolation: cortexkit_store_types::Isolation::Module,
            backend: cortexkit_store_types::StorageBackend::Sqlite {
                path: scratch.to_string_lossy().into_owned(),
            },
        };
        let inner = cortexkit_store::open_sqlite(&descriptor).unwrap();
        let boundary = MIGRATIONS.iter().position(|m| m.version == 43).unwrap();
        inner.migrate("plexus", &MIGRATIONS[..boundary]).unwrap();
        inner.with_conn_fenced(|conn|conn.execute_batch("INSERT INTO connections(connection_id,principal,app_key,status,resource_filters,created_at_ms,updated_at_ms) VALUES ('mail','direct','fixture','active','{}',1,1)")).unwrap();
        let counts = |conn: &rusqlite::Connection| -> Vec<(String, i64)> {
            conn.prepare("SELECT name FROM sqlite_master WHERE type='table' AND name NOT IN ('cortexkit_schema_version','recipient_allowlist') ORDER BY name").unwrap().query_map([],|r|r.get::<_,String>(0)).unwrap().map(|name| {
                let name = name.unwrap(); let count = conn.query_row(&format!("SELECT COUNT(*) FROM {name}"),[],|r|r.get(0)).unwrap(); (name,count)
            }).collect()
        };
        let before = inner.with_conn(|conn| Ok(counts(conn))).unwrap();
        let first = inner.migrate("plexus", &MIGRATIONS[..=boundary]).unwrap();
        assert_eq!((first.applied, first.recorded), (1, 43));
        let second = inner.migrate("plexus", &MIGRATIONS[..=boundary]).unwrap();
        assert_eq!((second.applied, second.recorded), (0, 43));
        assert_eq!(before, inner.with_conn(|conn| Ok(counts(conn))).unwrap());
        inner.with_conn_fenced(|conn| {
            conn.execute("INSERT INTO recipient_allowlist VALUES ('mail',NULL,'alice@example.com')",[])?;
            assert!(conn.execute("INSERT INTO recipient_allowlist VALUES ('mail',NULL,'alice@example.com')",[]).is_err());
            conn.execute("INSERT INTO recipient_allowlist VALUES ('mail','agent','alice@example.com')",[])?;
            assert!(conn.execute("INSERT INTO recipient_allowlist VALUES ('mail','agent','alice@example.com')",[]).is_err());
            Ok(())
        }).unwrap();
    }

    fn open(label: &str) -> (Scratch, cortexkit_store::SqliteStore) {
        let scratch = Scratch::database(label);
        let descriptor = cortexkit_store_types::StorageDescriptor {
            module_id: "plexus".into(),
            storage_namespace: label.into(),
            isolation: cortexkit_store_types::Isolation::Module,
            backend: cortexkit_store_types::StorageBackend::Sqlite {
                path: scratch.to_string_lossy().into_owned(),
            },
        };
        let inner = cortexkit_store::open_sqlite(&descriptor).unwrap();
        (scratch, inner)
    }

    /// A list written before lists had an owner is copied to every owner of a
    /// connection with that id, so neither owner loses what it could send to,
    /// and from then on each owner's list is its own.
    #[test]
    fn migration_48_gives_each_owner_its_own_copy_of_a_shared_list() {
        let (_scratch, inner) = open("recipient-owner-migration");
        let boundary = MIGRATIONS.iter().position(|m| m.version == 48).unwrap();
        inner.migrate("plexus", &MIGRATIONS[..boundary]).unwrap();
        inner.with_conn_fenced(|conn| conn.execute_batch(
            "INSERT INTO connections(connection_id,principal,app_key,status,resource_filters,created_at_ms,updated_at_ms)
                VALUES ('conn-mail','owner-a','fixture','active','{}',1,1),
                       ('conn-mail','owner-b','fixture','active','{}',1,1),
                       ('conn-solo','owner-a','fixture','active','{}',1,1);
             INSERT INTO recipient_allowlist VALUES
                ('conn-mail',NULL,'alice@example.com'),
                ('conn-mail','agent','bob@example.com'),
                ('conn-solo',NULL,'carol@example.com'),
                ('conn-gone',NULL,'dave@example.com');")).unwrap();
        let first = inner.migrate("plexus", &MIGRATIONS[..=boundary]).unwrap();
        assert_eq!((first.applied, first.recorded), (1, 48));
        let rows = |inner: &cortexkit_store::SqliteStore| -> Vec<(Option<String>, String, Option<String>, String)> {
            inner.with_conn(|conn| {
                conn.prepare("SELECT principal, connection_id, agent_id, recipient FROM recipient_allowlist ORDER BY 1,2,3,4")?
                    .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))?
                    .collect()
            }).unwrap()
        };
        let owned = |principal: &str, connection: &str, agent: Option<&str>, recipient: &str| {
            (
                Some(principal.to_string()),
                connection.to_string(),
                agent.map(str::to_string),
                recipient.to_string(),
            )
        };
        let expected = vec![
            owned("owner-a", "conn-mail", None, "alice@example.com"),
            owned("owner-a", "conn-mail", Some("agent"), "bob@example.com"),
            owned("owner-a", "conn-solo", None, "carol@example.com"),
            owned("owner-b", "conn-mail", None, "alice@example.com"),
            owned("owner-b", "conn-mail", Some("agent"), "bob@example.com"),
        ];
        assert_eq!(
            rows(&inner),
            expected,
            "one copy per owner; the list of a deleted connection is dropped"
        );
        let second = inner.migrate("plexus", &MIGRATIONS[..=boundary]).unwrap();
        assert_eq!((second.applied, second.recorded), (0, 48));
        assert_eq!(rows(&inner), expected);
        inner.with_conn_fenced(|conn| {
            assert!(conn.execute("INSERT INTO recipient_allowlist (principal,connection_id,agent_id,recipient) VALUES ('owner-a','conn-mail',NULL,'alice@example.com')",[]).is_err());
            assert!(conn.execute("INSERT INTO recipient_allowlist (principal,connection_id,agent_id,recipient) VALUES ('owner-a','conn-mail','agent','bob@example.com')",[]).is_err());
            conn.execute("INSERT INTO recipient_allowlist (principal,connection_id,agent_id,recipient) VALUES ('owner-c','conn-mail',NULL,'alice@example.com')",[])?;
            Ok(())
        }).unwrap();
    }
}
