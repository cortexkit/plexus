//! Export and transactionally install the local authority used by fleet watches.

use super::*;
use crate::credentials::{valid_credential_id, ConnectionCredentialBinding};
use crate::github_watch::{BASAL, OWNER};
use std::collections::BTreeMap;

pub const PLAN_VERSION: u32 = 1;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GithubWatchPlan {
    pub version: u32,
    pub connections: Vec<WatchConnection>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WatchConnection {
    pub connection_id: String,
    pub app_key: String,
    pub credential_id: String,
    pub ceiling_risk: String,
    pub ceiling_selectors: Vec<String>,
    pub resource_filters: Value,
    pub grants: Vec<WatchGrant>,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WatchGrant {
    pub grantee: String,
    pub authority_kind: String,
    pub risk_ceiling: String,
    pub action_selectors: Vec<String>,
    pub expires_at_ms: Option<i64>,
}

#[derive(Debug, PartialEq, Eq, Serialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum ProvisionStatus {
    Create,
    AlreadyIdentical,
    Conflicting { difference: &'static str },
}

#[derive(Debug, PartialEq, Eq)]
pub struct ProvisionCheck {
    pub connections: Vec<ProvisionStatus>,
    manifest_hashes: Vec<String>,
}

#[derive(Debug)]
pub struct ProvisionRefusal {
    pub code: &'static str,
    pub message: String,
}

pub(super) type Checked<T> = rusqlite::Result<Result<T, ProvisionRefusal>>;

fn problem(code: &'static str, id: &str, difference: &str) -> ProvisionRefusal {
    let id = crate::text::bounded_label(id, 80).unwrap_or_else(|| "connection".into());
    ProvisionRefusal {
        code,
        message: format!("{id}: {difference}"),
    }
}

struct StoredConnection {
    app_key: String,
    status: String,
    binding: Option<Vec<u8>>,
    ceiling_risk: Option<String>,
    ceiling_selectors: Option<Vec<String>>,
    resource_filters: Value,
    default_transport: bool,
}

fn connection(conn: &Connection, id: &str) -> rusqlite::Result<Option<StoredConnection>> {
    conn.query_row(
        "SELECT app_key,status,credential_binding,ceiling_risk,ceiling_selectors,resource_filters,
                (transport_config='{}' AND instance_url IS NULL)
         FROM connections WHERE principal=?1 AND connection_id=?2",
        (OWNER, id),
        |r| {
            let selectors: Option<String> = r.get(4)?;
            Ok(StoredConnection {
                app_key: r.get(0)?,
                status: r.get(1)?,
                binding: r.get(2)?,
                ceiling_risk: r.get(3)?,
                ceiling_selectors: selectors.as_deref().map(parse_string_list).transpose()?,
                resource_filters: parse_json_column(&r.get::<_, String>(5)?)?,
                default_transport: r.get(6)?,
            })
        },
    )
    .optional()
}

fn grant_set(
    conn: &Connection,
    id: &str,
    outside_actions: &BTreeSet<String>,
    now: i64,
) -> rusqlite::Result<BTreeSet<WatchGrant>> {
    let mut statement = conn.prepare(
        "SELECT grantee_principal,authority_kind,risk_ceiling,action_selectors,expires_at
         FROM call_grants WHERE principal=?1 AND connection_id=?2 AND agent_id IS NULL
           AND risk_ceiling IS NOT NULL AND (expires_at IS NULL OR expires_at>?3)
           AND ((grantee_principal=?1 AND label_priority=0 AND authority_kind IN ('poll','invoke'))
                OR (grantee_principal=?4 AND authority_kind='poll'))",
    )?;
    let rows = statement.query_map((OWNER, id, now, BASAL), |r| {
        let mut selectors = parse_string_list(&r.get::<_, String>(3)?)?;
        selectors.sort_unstable();
        selectors.dedup();
        Ok(WatchGrant {
            grantee: r.get(0)?,
            authority_kind: r.get(1)?,
            risk_ceiling: r.get(2)?,
            action_selectors: selectors,
            expires_at_ms: r.get(4)?,
        })
    })?;
    let mut grants = BTreeSet::new();
    for grant in rows {
        let grant = grant?;
        // The outside-watch check matches an exact selector, not a wildcard.
        if grant.grantee == OWNER
            || grant
                .action_selectors
                .iter()
                .any(|a| outside_actions.contains(a))
        {
            grants.insert(grant);
        }
    }
    Ok(grants)
}

#[derive(Default)]
struct RequiredPolls {
    direct: BTreeSet<String>,
    outside: BTreeSet<String>,
}

fn export(conn: &Connection, now: i64) -> Checked<GithubWatchPlan> {
    let mut requirements = BTreeMap::<String, RequiredPolls>::new();
    for watch in fleet_watches::mirrored_watch_requirements(conn, now)? {
        if watch.owner != OWNER {
            continue;
        }
        for (id, action) in watch.operator_polls {
            requirements.entry(id).or_default().direct.insert(action);
        }
        if let Some((id, action)) = watch.outside_poll {
            requirements.entry(id).or_default().outside.insert(action);
        }
    }
    let mut connections = Vec::new();
    for (id, polls) in requirements {
        let incomplete = |difference| problem("github_watch_source_incomplete", &id, difference);
        let Some(stored) = connection(conn, &id)? else {
            return Ok(Err(incomplete("referenced connection is missing")));
        };
        if stored.status != "active"
            || !stored.default_transport
            || connections_store::bot_connection_on_conn(conn, OWNER, &id)?
        {
            return Ok(Err(incomplete(
                "expected an active connection with the reviewed transport",
            )));
        }
        let Some(ConnectionCredentialBinding::Reference(credential_id)) = stored
            .binding
            .as_deref()
            .and_then(|binding| connections_store::decode_connection_binding(binding).ok())
        else {
            return Ok(Err(incomplete("connection needs a vault credential id")));
        };
        let (Some(ceiling_risk), Some(mut ceiling_selectors)) =
            (stored.ceiling_risk, stored.ceiling_selectors)
        else {
            return Ok(Err(incomplete("connection ceiling is missing")));
        };
        ceiling_selectors.sort_unstable();
        ceiling_selectors.dedup();
        let grants = grant_set(conn, &id, &polls.outside, now)?;
        if [(OWNER, &polls.direct), (BASAL, &polls.outside)]
            .iter()
            .any(|&(grantee, actions)| {
                actions.iter().any(|action| {
                    !grants.iter().any(|grant| {
                        grant.grantee == grantee
                            && grant.authority_kind == "poll"
                            && grant
                                .action_selectors
                                .iter()
                                .any(|a| a == action || (grantee == OWNER && a == "*"))
                    })
                })
            })
        {
            return Ok(Err(incomplete("a required poll grant is not transferable")));
        }
        connections.push(WatchConnection {
            connection_id: id,
            app_key: stored.app_key,
            credential_id,
            ceiling_risk,
            ceiling_selectors,
            resource_filters: stored.resource_filters,
            grants: grants.into_iter().collect(),
        });
    }
    Ok(Ok(GithubWatchPlan {
        version: PLAN_VERSION,
        connections,
    }))
}

fn validate(
    manifest: &AppManifest,
    spec: &WatchConnection,
    now: i64,
) -> Result<BTreeSet<WatchGrant>, ProvisionRefusal> {
    let invalid = |message| problem("github_watch_invalid_plan", &spec.connection_id, message);
    let check_selectors = |selectors: &[String]| {
        !selectors.is_empty()
            && selectors.iter().all(|selector| {
                selector == "*"
                    || manifest
                        .actions_baseline
                        .iter()
                        .any(|action| action.name == *selector)
            })
    };
    let Some(risk) = Risk::parse(&spec.ceiling_risk) else {
        return Err(invalid("invalid ceiling_risk"));
    };
    let ceiling = Ceiling {
        risk,
        action_selectors: spec.ceiling_selectors.clone(),
    };
    if !check_selectors(&ceiling.action_selectors)
        || PlexusStore::ceiling_for_manifest(manifest, risk, &ceiling.action_selectors).is_err()
    {
        return Err(invalid(
            "ceiling selectors or risk are outside the reviewed manifest",
        ));
    }
    let Some(filters) = spec.resource_filters.as_object() else {
        return Err(invalid("resource_filters must be an object"));
    };
    // Older unconfigured connections store an empty document. Configured ones
    // include derived required filters, which must agree with the local manifest.
    let mut input = filters.clone();
    input.remove("required");
    if !(filters.is_empty() && manifest.resource_filters.required.is_empty())
        && PlexusStore::resource_filters_for_manifest(manifest, &Value::Object(input))
            .ok()
            .as_ref()
            != Some(&spec.resource_filters)
    {
        return Err(invalid(
            "resource_filters differ from the reviewed filter shape",
        ));
    }
    let mut grants = BTreeSet::new();
    for grant in &spec.grants {
        let Some(risk) = Risk::parse(&grant.risk_ceiling) else {
            return Err(invalid("invalid grant risk_ceiling"));
        };
        let allowed_kind = matches!(
            (grant.grantee.as_str(), grant.authority_kind.as_str()),
            (OWNER, "poll" | "invoke") | (BASAL, "poll")
        );
        let requested = Ceiling {
            risk,
            action_selectors: grant.action_selectors.clone(),
        };
        if !allowed_kind
            || !check_selectors(&grant.action_selectors)
            || !requested.within(&ceiling)
            || grant.expires_at_ms.is_some_and(|at| at <= now)
            || (grant.grantee == BASAL && !grant.action_selectors.iter().any(|a| a != "*"))
        {
            return Err(invalid(
                "grant is expired, outside the ceiling, or not a supported grantee/kind",
            ));
        }
        let mut grant = grant.clone();
        grant.action_selectors.sort_unstable();
        grant.action_selectors.dedup();
        if !grants.insert(grant) {
            return Err(invalid("duplicate grant"));
        }
    }
    Ok(grants)
}

fn difference(
    conn: &Connection,
    local: StoredConnection,
    spec: &WatchConnection,
    grants: &BTreeSet<WatchGrant>,
    now: i64,
) -> rusqlite::Result<Option<&'static str>> {
    if local.status != "active" {
        return Ok(Some("status is not active"));
    }
    if local.app_key != spec.app_key {
        return Ok(Some("app_key differs"));
    }
    if !local.default_transport {
        return Ok(Some("transport settings differ"));
    }
    let binding = local
        .binding
        .as_deref()
        .and_then(|binding| connections_store::decode_connection_binding(binding).ok());
    if !matches!(binding, Some(ConnectionCredentialBinding::Reference(id)) if id == spec.credential_id)
    {
        return Ok(Some("credential_id differs"));
    }
    if local.ceiling_risk.as_ref() != Some(&spec.ceiling_risk) {
        return Ok(Some("ceiling_risk differs"));
    }
    if local
        .ceiling_selectors
        .as_ref()
        .map(|selectors| selectors.iter().collect::<BTreeSet<_>>())
        != Some(spec.ceiling_selectors.iter().collect())
    {
        return Ok(Some("ceiling_selectors differ"));
    }
    if local.resource_filters != spec.resource_filters {
        return Ok(Some("resource_filters differ"));
    }
    let outside = grants
        .iter()
        .filter(|g| g.grantee == BASAL)
        .flat_map(|g| {
            g.action_selectors
                .iter()
                .filter(|a| a.as_str() != "*")
                .cloned()
        })
        .collect();
    if &grant_set(conn, &spec.connection_id, &outside, now)? != grants {
        return Ok(Some("live poll or invoke grants differ"));
    }
    Ok(None)
}

pub(super) fn check(
    conn: &Connection,
    plan: &GithubWatchPlan,
    now: i64,
) -> Checked<ProvisionCheck> {
    if plan.version != PLAN_VERSION {
        return Ok(Err(ProvisionRefusal {
            code: "github_watch_invalid_plan",
            message: "unsupported GitHub watch plan version".into(),
        }));
    }
    let mut seen = BTreeSet::new();
    let mut connections = Vec::new();
    let mut manifest_hashes = Vec::new();
    for spec in &plan.connections {
        let id = &spec.connection_id;
        if id.is_empty()
            || id.len() > 128
            || !id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-_.:".contains(&b))
            || !seen.insert(id)
            || !valid_credential_id(&spec.credential_id)
            || connections_store::bot_connection_on_conn(conn, OWNER, id)?
        {
            return Ok(Err(problem(
                "github_watch_invalid_plan",
                id,
                "invalid or duplicate connection id, or invalid credential id",
            )));
        }
        let manifest = conn.query_row(
            "SELECT content_hash,manifest_json FROM app_manifests WHERE principal=?1 AND key=?2 AND status='active'",
            (CATALOG_PRINCIPAL, &spec.app_key),
            |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)),
        ).optional()?;
        let Some((hash, document)) = manifest else {
            let app = crate::text::bounded_label(&spec.app_key, 80)
                .unwrap_or_else(|| "unnamed app".into());
            return Ok(Err(problem(
                "github_watch_manifest_missing",
                id,
                &format!("no active reviewed manifest for {app}"),
            )));
        };
        let manifest: AppManifest = parse_json_column(&document)?;
        // The fleet mirror only carries watches for these reviewed GitHub apps.
        if !matches!(
            spec.app_key.as_str(),
            "github" | "github_actions" | "github_rest"
        ) || !matches!(
            manifest.auth.mode,
            crate::manifest::AuthMode::ApiKey | crate::manifest::AuthMode::AppInstall
        ) {
            return Ok(Err(problem(
                "github_watch_invalid_plan",
                id,
                "expected a reviewed GitHub manifest with bearer credentials",
            )));
        }
        let grants = match validate(&manifest, spec, now) {
            Ok(grants) => grants,
            Err(error) => return Ok(Err(error)),
        };
        manifest_hashes.push(hash);
        let other_owner: bool = conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM connections WHERE connection_id=?1 AND principal<>?2
                          AND status IN ('pending','active','degraded'))",
            (id, OWNER),
            |row| row.get(0),
        )?;
        connections.push(if other_owner {
            ProvisionStatus::Conflicting {
                difference: "connection id is in use by another owner",
            }
        } else {
            match connection(conn, id)? {
                None => ProvisionStatus::Create,
                Some(local) => match difference(conn, local, spec, &grants, now)? {
                    None => ProvisionStatus::AlreadyIdentical,
                    Some(difference) => ProvisionStatus::Conflicting { difference },
                },
            }
        });
    }
    Ok(Ok(ProvisionCheck {
        connections,
        manifest_hashes,
    }))
}

impl PlexusStore {
    pub fn export_github_watch_plan(
        &self,
    ) -> Result<Result<GithubWatchPlan, ProvisionRefusal>, StoreError> {
        self.inner.with_read(|conn| export(conn, now_ms()))
    }

    pub fn preview_github_watch_plan(
        &self,
        plan: &GithubWatchPlan,
    ) -> Result<Result<ProvisionCheck, ProvisionRefusal>, StoreError> {
        self.inner.with_read(|conn| check(conn, plan, now_ms()))
    }

    pub fn apply_github_watch_plan(
        &self,
        plan: &GithubWatchPlan,
        confirmed: &ProvisionCheck,
    ) -> Result<Result<(), ProvisionRefusal>, StoreError> {
        self.inner.with_overview_write(|conn| {
            // Recheck the whole plan before inserting anything. Neither a
            // concurrent connection edit nor a manifest change may enlarge the
            // work the operator just approved.
            let now = now_ms();
            let checked = match check(conn, plan, now)? {
                Ok(checked) => checked,
                Err(error) => return Ok(Err(error)),
            };
            if &checked != confirmed
                || checked
                    .connections
                    .iter()
                    .any(|status| matches!(status, ProvisionStatus::Conflicting { .. }))
            {
                return Ok(Err(ProvisionRefusal {
                    code: "github_watch_plan_changed",
                    message: "connections or reviewed manifests changed; preview the plan again"
                        .into(),
                }));
            }
            for (spec, status) in plan.connections.iter().zip(checked.connections) {
                if status == ProvisionStatus::Create {
                    create(conn, spec, now, |_| {})?;
                }
            }
            Ok(Ok(()))
        })
    }
}

/// Install one connection with the authority its plan names. `attribute`
/// adjusts each audit row, which otherwise records an operator's command.
pub(super) fn create(
    conn: &Connection,
    spec: &WatchConnection,
    now: i64,
    attribute: fn(&mut AuditRecord),
) -> rusqlite::Result<()> {
    let id = &spec.connection_id;
    let binding = connections_store::encode_reference_binding(&spec.credential_id)
        .map_err(|_| rusqlite::Error::InvalidQuery)?;
    // Install only the authority named in the plan. In particular, assigning
    // local labels here could make unrelated label grants start applying.
    conn.execute(
        "INSERT INTO connections
         (principal,connection_id,app_key,status,credential_binding,ceiling_risk,ceiling_selectors,
          resource_filters,generation,created_at_ms,updated_at_ms)
         VALUES (?1,?2,?3,'active',?4,?5,?6,?7,1,?8,?8)",
        rusqlite::params![
            OWNER,
            id,
            spec.app_key,
            binding,
            spec.ceiling_risk,
            Value::from(spec.ceiling_selectors.clone()).to_string(),
            spec.resource_filters.to_string(),
            now
        ],
    )?;
    catalog_store::seed_catalog_from_manifest_on_conn(
        conn,
        OWNER,
        id,
        &spec.app_key,
        catalog_store::SeedMode::AddMissing,
    )?;
    let mut audit = AuditRecord::ceremony(
        OWNER,
        Some(&spec.app_key),
        Some(id),
        "github_watch_provision",
        &spec.ceiling_risk,
        None,
    );
    attribute(&mut audit);
    append_audit_on_conn(conn, &audit, None, None, None, None)?;
    for grant in &spec.grants {
        install_grant(conn, spec, grant, attribute)?;
    }
    Ok(())
}

/// Give one permission of the plan to its connection.
pub(super) fn install_grant(
    conn: &Connection,
    spec: &WatchConnection,
    grant: &WatchGrant,
    attribute: fn(&mut AuditRecord),
) -> rusqlite::Result<()> {
    // A literal wildcard in a stored grant is different from the grant
    // ceremony's wildcard shorthand, which expands against the ceiling.
    grants_store::insert_grant_on_conn(
        conn,
        &GrantInput {
            grant_id: new_id("grant"),
            principal: OWNER.into(),
            connection_id: spec.connection_id.clone(),
            grantee_principal: grant.grantee.clone(),
            authority_kind: grant.authority_kind.clone(),
            risk_ceiling: grant.risk_ceiling.clone(),
            action_selectors: grant.action_selectors.clone(),
            expires_at: grant.expires_at_ms,
        },
    )?;
    let mut audit = AuditRecord::ceremony(
        OWNER,
        Some(&spec.app_key),
        Some(&spec.connection_id),
        "grant",
        &grant.risk_ceiling,
        None,
    );
    attribute(&mut audit);
    append_audit_on_conn(conn, &audit, None, None, None, None)
}
