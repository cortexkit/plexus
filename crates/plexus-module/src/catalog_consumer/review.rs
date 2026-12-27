use super::{Package, ReviewedConnector};
use plexus_core::{
    card_words::{Names, Permissions, Phrase, Say, MAX_LISTED},
    jcs,
    manifest::{ActionBaseline, AppManifest, AuthMode, Risk},
    permissions::action_short_title,
    scope_labels::{scope_label, PermissionWord},
    storage::catalog_plugins::{
        is_from_another_publisher, loosened_filters, preserves_plugin_authority, Install,
        LoosenedFilters,
    },
};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

const MAX_REVIEW_BYTES: usize = 1024 * 1024;

pub(super) fn drop_oversized_words(reply: &mut Value) {
    if serde_json::to_vec(reply).is_ok_and(|bytes| bytes.len() <= MAX_REVIEW_BYTES) {
        return;
    }
    let result = &mut reply["result"];
    result
        .as_object_mut()
        .expect("check result")
        .remove("card_section_words");
    if let Some(sections) = result
        .get_mut("card_picks")
        .and_then(|picks| picks["sections"].as_array_mut())
    {
        for section in sections {
            section
                .as_object_mut()
                .expect("pick section")
                .remove("words");
        }
    }
}

fn scope_facts<'a>(
    profile: Option<&str>,
    scopes: impl IntoIterator<Item = &'a String>,
) -> Vec<Value> {
    scopes
        .into_iter()
        .map(|scope| json!({"scope":scope,"label":scope_label(profile, scope)}))
        .collect()
}

pub(super) fn append_card_scopes(
    card: &mut Vec<Say>,
    profile: Option<&str>,
    scopes: &BTreeSet<String>,
) {
    if !scopes.is_empty() {
        let shown = scopes
            .iter()
            .map(|scope| {
                let mut word = PermissionWord::new(profile, scope);
                if !word.known() {
                    word.label = scope.clone();
                }
                word
            })
            .collect::<Vec<_>>();
        // The person has to see every permission before the plugin is installed, so a long list
        // goes on in another line instead of ending in "and 14 more".
        for shown in shown.chunks(MAX_LISTED) {
            let line = if shown.iter().all(|word| !word.known()) {
                Phrase::SignInAccessNames {
                    names: Names::all(shown.iter().map(|word| word.label.clone()).collect()),
                }
            } else {
                Phrase::SignInAccess {
                    permissions: Permissions {
                        total: shown.len() as u64,
                        shown: shown.to_vec(),
                    },
                }
            };
            card.push(line.into());
        }
    }
}

pub(super) fn append_server_tools_card(card: &mut Vec<Say>, package: &str, manifest: &AppManifest) {
    // Another publisher's package can't let a tool run without asking.
    let exempt = if is_from_another_publisher(package) {
        Vec::new()
    } else {
        exception_names(manifest, ActionBaseline::permits_unprompted_server_write)
    };
    let line = if exempt.is_empty() {
        Phrase::ServerToolsAskFirst
    } else {
        Phrase::ServerToolsWithExceptions {
            tools: Names::all(exempt),
        }
    };
    card.push(line.into());
}

fn exception_names(
    manifest: &AppManifest,
    predicate: impl Fn(&ActionBaseline) -> bool,
) -> Vec<String> {
    manifest
        .actions_baseline
        .iter()
        .filter(|action| predicate(action))
        .map(|action| action_short_title(&action.name, &action.name.replace(['_', '-'], " "), None))
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect()
}

fn exception_warnings(package: &str, manifest: &AppManifest) -> Vec<String> {
    // Another publisher's package can't let a tool run without asking.
    if is_from_another_publisher(package) {
        return Vec::new();
    }
    let writes = exception_names(manifest, ActionBaseline::permits_unprompted_server_write);
    let reads = exception_names(manifest, |action| {
        !action.use_server_risk
            && action.risk == Risk::Read
            && action.ask_first != Some(true)
            && action.targets.is_none()
            && !action.returns_credential_material()
    });
    let mut warnings = Vec::new();
    if !writes.is_empty() {
        let writes = writes.join(", ");
        warnings.push(format!("Some tools run without asking you when the service marks them as ordinary changes: {writes}."));
    }
    if !reads.is_empty() {
        let reads = reads.join(", ");
        warnings.push(format!(
            "Some tools are treated as read-only, so they run without asking you: {reads}."
        ));
    }
    warnings
}

fn oauth_profile(manifest: &AppManifest) -> Option<&str> {
    manifest
        .auth
        .oauth
        .as_ref()
        .map(|oauth| oauth.profile_id.as_str())
}

pub(super) fn sign_in_need(manifest: &AppManifest, key_provider: Option<&str>) -> Option<Value> {
    let provider = oauth_profile(manifest).or(key_provider)?;
    Some(match manifest.mcp_oauth_resource() {
        Some(resource) => json!({"provider":provider,"resource":resource}),
        None => json!({"provider":provider}),
    })
}

pub(super) enum Prior<'a> {
    Installed(&'a Install, Arc<AppManifest>),
    Replaced(&'a Package, Option<Box<ReviewedConnector>>),
}

impl Prior<'_> {
    fn connector(&self) -> Option<Connector<'_>> {
        match self {
            Self::Installed(install, manifest) => Some(Connector {
                manifest,
                key_provider: install.key_provider.as_deref(),
                scopes: &install.scopes,
            }),
            Self::Replaced(_, connector) => connector.as_deref().map(Connector::from),
        }
    }

    fn version(&self) -> &str {
        match self {
            Self::Installed(install, _) => &install.version,
            Self::Replaced(package, _) => package.version(),
        }
    }

    fn matches_pin(&self, package: &Package) -> bool {
        package.version() == self.version()
            && match self {
                Self::Installed(install, _) => package.matches_install(install),
                Self::Replaced(replaced, _) => {
                    package.manifest_sha256 == replaced.manifest_sha256
                        && package.archive_sha256 == replaced.archive_sha256
                }
            }
    }
}

struct Connector<'a> {
    manifest: &'a AppManifest,
    key_provider: Option<&'a str>,
    scopes: &'a BTreeSet<String>,
}

impl<'a> From<&'a ReviewedConnector> for Connector<'a> {
    fn from(connector: &'a ReviewedConnector) -> Self {
        Self {
            manifest: &connector.manifest.manifest,
            key_provider: connector.key_provider.as_deref(),
            scopes: &connector.scopes,
        }
    }
}

impl Connector<'_> {
    fn fact(&self) -> Value {
        let mut fact = connector_fact(self.manifest);
        if !self.scopes.is_empty() {
            fact["scopes"] = json!(scope_facts(oauth_profile(self.manifest), self.scopes));
        }
        fact
    }

    fn sign_in(&self) -> Option<Value> {
        sign_in_need(self.manifest, self.key_provider)
    }
}

const SCRIPT_EXTENSIONS: [&str; 16] = [
    "sh", "bash", "zsh", "fish", "ps1", "bat", "cmd", "py", "js", "mjs", "cjs", "ts", "rb", "pl",
    "php", "lua",
];

fn has_script_extension(path: &str) -> bool {
    path.rsplit_once('.').is_some_and(|(_, extension)| {
        SCRIPT_EXTENSIONS
            .iter()
            .any(|candidate| extension.eq_ignore_ascii_case(candidate))
    })
}

/// Name each skill with a listed script member. The cap keeps this warning
/// bounded even when a package contains scripts in hundreds of skills.
pub(super) fn script_warning(manifest: &Value) -> Option<Say> {
    let skills: BTreeSet<String> = manifest["files"]
        .as_array()?
        .iter()
        .filter_map(|file| {
            let path = file["path"].as_str()?;
            let (folder, member) = path.strip_prefix("skills/")?.split_once('/')?;
            (!folder.is_empty() && has_script_extension(member)).then_some(folder)
        })
        // Package names must not add control characters or directional overrides
        // to a card, just like the connector title and host in the card heading.
        .map(super::card_label)
        .collect();
    let total = skills.len() as u64;
    match total {
        0 => None,
        1 => Some(
            Phrase::SkillHasScripts {
                skill: skills.into_iter().next().unwrap(),
            }
            .into(),
        ),
        _ => Some(
            Phrase::SkillsHaveScripts {
                skills: Names {
                    shown: skills.into_iter().take(8).collect(),
                    total,
                },
            }
            .into(),
        ),
    }
}

pub(super) fn fact(
    package: &Package,
    connector: Option<&ReviewedConnector>,
    prior: Option<&Prior<'_>>,
    script_warning: Option<&str>,
) -> Value {
    let connector = connector.map(Connector::from);
    let needs = connector.as_ref().and_then(Connector::sign_in);
    let (update, no_new_asks) = prior.map_or((Value::Null, false), |prior| {
        let (update, no_new_asks) = update_for(prior, connector.as_ref());
        (update, no_new_asks && !prior.matches_pin(package))
    });
    let mut warnings = connector
        .as_ref()
        .map(|connector| exception_warnings(&package.name, connector.manifest))
        .unwrap_or_default();
    if let Some(warning) = script_warning {
        warnings.push(warning.to_owned());
    }
    let mut fact = json!({
        "package":package.name,
        "version":package.version(),
        "connector":connector.as_ref().map(Connector::fact),
        "needs":needs.into_iter().collect::<Vec<_>>(),
        "update":update,
        "warnings":warnings,
        "choices":[],
    });
    if no_new_asks {
        fact["asks"] = json!(false);
    }
    fact
}

fn connector_fact(manifest: &AppManifest) -> Value {
    let tools = tool_listing(manifest);
    let mut fact = json!({
        "name":manifest.name,
        "url":manifest.transport.url,
        "tools":tools,
    });
    if manifest.tools.is_none() {
        let (reads, writes) = super::action_counts(manifest);
        fact["reads"] = json!(reads);
        fact["writes"] = json!(writes);
    }
    fact
}

/// Build the update half of a review. The flag says the update asks for nothing
/// new (`asks: false`): it is true only when the Fonsos keep their access. Every
/// other update waits for a person, including connector removal and a prior
/// connector known only from the replaced package.
fn update_for(prior: &Prior<'_>, next: Option<&Connector<'_>>) -> (Value, bool) {
    let old = prior.connector();
    let before = old.as_ref().map(|connector| connector.manifest);
    let after = next.map(|connector| connector.manifest);
    let mut rows = Vec::new();
    match (before, next) {
        (Some(old), Some(next)) => {
            let next = next.manifest;
            if old.transport.url != next.transport.url {
                rows.push(row(
                    "changed",
                    "url",
                    Some(json!(old.transport.url)),
                    Some(json!(next.transport.url)),
                ));
            }
            if old.tools != next.tools {
                rows.push(row(
                    "changed",
                    "tools",
                    Some(json!(tool_listing(old))),
                    Some(json!(tool_listing(next))),
                ));
            }
        }
        (Some(old), None) => {
            rows.push(row("removed", "connector", Some(connector_fact(old)), None))
        }
        (None, Some(next)) => rows.push(row("added", "connector", None, Some(next.fact()))),
        (None, None) => {}
    }
    let old_need = old.as_ref().and_then(Connector::sign_in);
    let next_need = next.and_then(Connector::sign_in);
    let sign_in_changed =
        before
            .zip(after)
            .is_some_and(|(old, next)| match (old.auth.mode, next.auth.mode) {
                (AuthMode::Oauth, AuthMode::ApiKey) | (AuthMode::ApiKey, AuthMode::Oauth) => true,
                (AuthMode::ApiKey, AuthMode::ApiKey) => {
                    old.credential_bindings != next.credential_bindings
                }
                _ => false,
            });
    if old_need != next_need || sign_in_changed {
        let change = match (&old_need, &next_need) {
            (None, Some(_)) => "added",
            (Some(_), None) => "removed",
            _ => "changed",
        };
        rows.push(row(change, "sign_in", old_need, next_need));
    }
    // A newly added connector is one change, not a row per tool it supplies.
    if before.is_some() {
        action_rows(before, after, &mut rows);
    }
    let keeps_access = match (prior, next) {
        // Connectorless versions have no local connector grants to remove.
        _ if before.is_none() && after.is_none() => true,
        (Prior::Installed(install, old), Some(next)) => preserves_plugin_authority(
            old,
            next.manifest,
            install.key_provider.as_deref(),
            next.key_provider,
            &install.scopes,
            next.scopes,
        ),
        _ => false,
    };
    let mut update = json!({
        "from_version":prior.version(),
        "keeps_access":keeps_access,
        "rows":rows,
    });
    let empty = BTreeSet::new();
    let old_scopes = old.as_ref().map_or(&empty, |connector| connector.scopes);
    let next_scopes = next.map_or(&empty, |connector| connector.scopes);
    if old_scopes != next_scopes {
        update["added_scopes"] = json!(scope_facts(
            after.and_then(oauth_profile),
            next_scopes.difference(old_scopes),
        ));
        update["removed_scopes"] = json!(scope_facts(
            before.and_then(oauth_profile),
            old_scopes.difference(next_scopes),
        ));
    }
    (update, keeps_access)
}

fn tool_listing(manifest: &AppManifest) -> &'static str {
    if manifest.tools.is_some() {
        "from_server"
    } else {
        "reviewed"
    }
}

fn action_projection(action: &ActionBaseline, server_listed: bool) -> Value {
    let targets = action
        .targets
        .as_ref()
        .into_iter()
        .flatten()
        .map(|target| json!(target.kind))
        .collect::<Vec<_>>();
    let mut projection = json!({
        "risk":action.risk,
        "ask_first":if server_listed {
            !action.permits_unprompted_server_write() && (
                action.risk != Risk::Read || action.ask_first == Some(true) || action.targets.is_some()
            )
        } else {
            action.ask_first.unwrap_or(false)
        },
        "targets":targets,
    });
    if let Some(words) = &action.words {
        projection["title"] = json!(action_short_title(
            &action.name,
            "",
            Some(words.to.as_str()),
        ));
    }
    for (member, present) in [
        ("email_send", action.email_send == Some(true)),
        ("unavailable", action.unavailable.is_some()),
        ("returns_credentials", action.returns_credentials),
        (
            "limited_inputs",
            action.args_allowed.is_some() || action.args_fixed.is_some(),
        ),
    ] {
        if present {
            projection[member] = Value::Bool(true);
        }
    }
    projection
}

fn also_changed(
    old: &ActionBaseline,
    next: &ActionBaseline,
    before: &Value,
    after: &Value,
) -> BTreeSet<&'static str> {
    let destinations = old.targets != next.targets && before["targets"] == after["targets"];
    let inputs = old.input_schema != next.input_schema
        || (before["limited_inputs"] == true
            && after["limited_inputs"] == true
            && (old.args_allowed != next.args_allowed || old.args_fixed != next.args_fixed));
    let wording = old.words.as_ref().map(|words| &words.does)
        != next.words.as_ref().map(|words| &words.does)
        || (old.words != next.words && before["title"] == after["title"]);
    let other = old.poll != next.poll
        || old.reconciliation != next.reconciliation
        || old.error_signals != next.error_signals
        || old.facade_only != next.facade_only
        || old.idempotency != next.idempotency
        || old.http != next.http
        || (old.ask_first != next.ask_first && before["ask_first"] == after["ask_first"])
        || (old.email_send != next.email_send && before["email_send"] == after["email_send"])
        || (old.unavailable != next.unavailable && before["unavailable"] == after["unavailable"]);

    let mut reasons: BTreeSet<_> = [
        ("destinations", destinations),
        ("inputs", inputs),
        ("other", other),
        ("preview", old.transient_preview != next.transient_preview),
        ("risk_source", old.use_server_risk != next.use_server_risk),
        ("wording", wording),
    ]
    .into_iter()
    .filter_map(|(reason, changed)| changed.then_some(reason))
    .collect();
    // The store checks the whole entry before keeping access, including fields the review
    // may not yet name.
    if reasons.is_empty() && before == after && old != next {
        reasons.insert("other");
    }
    reasons
}

fn action_rows(old: Option<&AppManifest>, next: Option<&AppManifest>, rows: &mut Vec<Value>) {
    fn by_name(manifest: Option<&AppManifest>) -> BTreeMap<&str, (&ActionBaseline, bool)> {
        manifest
            .into_iter()
            .flat_map(|manifest| {
                manifest
                    .actions_baseline
                    .iter()
                    .map(|action| (action.name.as_str(), (action, manifest.tools.is_some())))
            })
            .collect()
    }

    fn may_write(action: &ActionBaseline) -> bool {
        action.risk != Risk::Read || action.use_server_risk
    }

    let before = by_name(old);
    let after = by_name(next);
    let loosened = old
        .zip(next)
        .and_then(|(old, next)| loosened_filters(old, next));
    // A looser filter for writes also counts for tools that have no row, such as
    // those that only the server lists. An update that ends access must name a
    // change, so then every tool that stays gets one.
    let a_write_stays = next.is_some_and(|next| {
        next.actions_baseline
            .iter()
            .any(|action| may_write(action) && before.contains_key(action.name.as_str()))
    });
    let less_limited = |action: &ActionBaseline| match loosened {
        Some(LoosenedFilters::AllTools) => true,
        Some(LoosenedFilters::Writes) => may_write(action) || !a_write_stays,
        None => false,
    };
    let names = before
        .keys()
        .chain(after.keys())
        .copied()
        .collect::<BTreeSet<_>>();
    for name in names {
        match (before.get(name).copied(), after.get(name).copied()) {
            (Some((old, listed)), None) => {
                rows.push(row(
                    "removed",
                    name,
                    Some(action_projection(old, listed)),
                    None,
                ));
            }
            (None, Some((next, listed))) => {
                rows.push(row(
                    "added",
                    name,
                    None,
                    Some(action_projection(next, listed)),
                ));
            }
            (Some((old, was_listed)), Some((next, is_listed))) => {
                let before = action_projection(old, was_listed);
                let after = action_projection(next, is_listed);
                let mut reasons = also_changed(old, next, &before, &after);
                if less_limited(next) {
                    reasons.insert("inputs");
                }
                if before != after || !reasons.is_empty() {
                    let mut changed = row("changed", name, Some(before), Some(after));
                    if !reasons.is_empty() {
                        changed["also_changed"] = json!(reasons);
                    }
                    rows.push(changed);
                }
            }
            (None, None) => unreachable!("name came from one of the two maps"),
        }
    }
}

fn row(change: &str, label: &str, before: Option<Value>, after: Option<Value>) -> Value {
    let mut row = json!({"change":change,"label":label});
    if let Some(before) = before {
        row["before"] = before;
    }
    if let Some(after) = after {
        row["after"] = after;
    }
    row
}

pub(super) fn enforce_size_limit(mut reply: Value, packages: &[&str]) -> Value {
    let fits = |reply: &Value| {
        let canonical =
            jcs::canonicalize(reply).expect("catalog check replies are canonicalizable");
        canonical.len() <= MAX_REVIEW_BYTES
    };
    if fits(&reply) {
        return reply;
    }
    if let Some(sections) = reply.pointer_mut("/result/card_picks/sections") {
        super::picks::without_grants(sections);
        if fits(&reply) {
            return reply;
        }
    }
    json!({"error":{"code":"review_too_large","detail":{"packages":packages}}})
}

#[cfg(test)]
mod tests {
    fn script_warning(manifest: &Value) -> Option<String> {
        super::script_warning(manifest).map(|warning| warning.english)
    }
    use super::*;

    fn gmail() -> AppManifest {
        crate::catalog_loader::parse_catalog_manifest(include_str!(
            "../../../plexus-core/tests/fixtures/reviewed-gmail.jsonc"
        ))
        .unwrap()
        .manifest
    }

    fn script_manifest(paths: &[&str]) -> Value {
        json!({"files":paths.iter().map(|path| json!({"path":path})).collect::<Vec<_>>()})
    }

    #[test]
    fn script_warning_uses_the_singular_and_plural_text() {
        assert_eq!(
            script_warning(&script_manifest(&["skills/deploy/scripts/RUN.SH"])).as_deref(),
            Some("The skill \"deploy\" includes script files. They don't run by themselves, but a Fonso can run them.")
        );
        assert_eq!(
            script_warning(&script_manifest(&[
                "skills/triage-issue/run.py",
                "skills/deploy/run.sh",
                "skills/deploy/also.runs.PS1",
            ]))
            .as_deref(),
            Some("These skills include script files: deploy and triage-issue. They don't run by themselves, but a Fonso can run them.")
        );
    }

    #[test]
    fn script_warning_caps_a_long_sorted_list_at_eight_names() {
        let paths = [
            "skills/k/run.sh",
            "skills/j/run.sh",
            "skills/i/run.sh",
            "skills/h/run.sh",
            "skills/g/run.sh",
            "skills/f/run.sh",
            "skills/e/run.sh",
            "skills/d/run.sh",
            "skills/c/run.sh",
            "skills/b/run.sh",
            "skills/a/run.sh",
        ];
        assert_eq!(
            script_warning(&script_manifest(&paths)).as_deref(),
            Some("These skills include script files: a, b, c, d, e, f, g, h and 3 more. They don't run by themselves, but a Fonso can run them.")
        );
    }

    #[test]
    fn script_warning_ignores_other_files_and_sanitizes_display_names() {
        assert_eq!(
            script_warning(&script_manifest(&[
                "scripts/run.py",
                "skills/deploy/readme.md",
                "skills/no-member.ts",
                "assets/skill.js",
            ])),
            None
        );
        assert_eq!(
            script_warning(&script_manifest(&["skills/bad\u{202e}/run.py"])).as_deref(),
            Some("The skill \"bad�\" includes script files. They don't run by themselves, but a Fonso can run them.")
        );
    }

    #[test]
    fn added_action_rows_show_review_state() {
        let next = gmail();
        let mut rows = Vec::new();
        action_rows(None, Some(&next), &mut rows);
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0]["label"], "gmail.send");
        assert_eq!(
            rows[0]["after"],
            json!({
                "risk":"write",
                "ask_first":false,
                "targets":["email","email","email"],
                "title":"Send mail",
            })
        );
    }

    #[test]
    fn each_authority_changing_action_field_has_a_disclosure() {
        // Compare parsed entries directly: some fields belong to reviewed actions, and
        // others can only be declared by a server-listed override.
        let template = gmail();
        let baseline = serde_json::to_value(&template.actions_baseline[0]).unwrap();
        let state_cases = [
            ("risk", json!("destructive"), "risk"),
            ("ask_first", json!(true), "ask_first"),
            ("targets/0/kind", json!("web.host"), "targets"),
            ("words/to", json!("deliver mail to"), "title"),
            ("email_send", json!(true), "email_send"),
            ("unavailable", json!("held"), "unavailable"),
            ("returns_credentials", json!(true), "returns_credentials"),
            ("args_allowed", json!(["to"]), "limited_inputs"),
            ("args_fixed", json!({"subject":"Hello"}), "limited_inputs"),
        ];
        let reason_cases = [
            ("input_schema", json!({"type":"object"}), "inputs"),
            ("targets/0/pointer", json!("/recipient"), "destinations"),
            ("targets/0/optional", json!(true), "destinations"),
            ("words/does", json!("delivers mail"), "wording"),
            ("transient_preview", json!(true), "preview"),
            ("use_server_risk", json!(true), "risk_source"),
            (
                "poll",
                json!({"cursor_kind":"sync_token","item_kind":"message"}),
                "other",
            ),
            (
                "reconciliation",
                json!({"correlation_fields":["id"],"read_back_action":"get","timeout_s":30}),
                "other",
            ),
            (
                "error_signals",
                json!([{"status":429,"signal":"quota_exhausted","matches":{"kind":"json","pointer":"/error","value":"quota"}}]),
                "other",
            ),
            ("facade_only", json!(false), "other"),
            ("idempotency", json!("natural"), "other"),
            ("http/path", json!("/internal/v2/send"), "other"),
            ("http/args_schema", json!({"type":"object"}), "other"),
            ("args_allowed", json!(["to", "subject"]), "inputs"),
            ("args_fixed", json!({"subject":"New subject"}), "inputs"),
            ("unavailable", json!("different_hold"), "other"),
            ("ask_first", json!(false), "other"),
        ];
        for (disclosed_in_state, (field, value, disclosure)) in state_cases
            .into_iter()
            .map(|case| (true, case))
            .chain(reason_cases.into_iter().map(|case| (false, case)))
        {
            let mut original = baseline.clone();
            if !disclosed_in_state {
                match field {
                    "args_allowed" => original[field] = json!(["to"]),
                    "args_fixed" => original[field] = json!({"subject":"Hello"}),
                    "unavailable" => original[field] = json!("held"),
                    "facade_only" => original[field] = json!(true),
                    "ask_first" => {
                        original.as_object_mut().unwrap().remove(field);
                    }
                    _ => (),
                }
            }
            let mut changed = original.clone();
            if let Some((parent, key)) = field.rsplit_once('/') {
                changed.pointer_mut(&format!("/{parent}")).unwrap()[key] = value;
            } else {
                changed[field] = value;
            }
            let mut old = template.clone();
            old.actions_baseline[0] = serde_json::from_value(original).unwrap();
            let mut next = template.clone();
            next.actions_baseline[0] = serde_json::from_value(changed).unwrap();
            let scopes = BTreeSet::new();
            assert!(
                !preserves_plugin_authority(&old, &next, None, None, &scopes, &scopes),
                "{field}"
            );
            let mut rows = Vec::new();
            action_rows(Some(&old), Some(&next), &mut rows);
            assert_eq!(rows.len(), 1, "{field}");
            let row = &rows[0];
            assert_eq!(row["change"], "changed", "{field}: {row}");
            assert_eq!(row["label"], "gmail.send", "{field}: {row}");
            if disclosed_in_state {
                assert_ne!(
                    row["before"][disclosure], row["after"][disclosure],
                    "{field}: {row}"
                );
                assert!(row.get("also_changed").is_none(), "{field}: {row}");
            } else {
                assert_eq!(row["before"], row["after"], "{field}: {row}");
                assert_eq!(row["also_changed"], json!([disclosure]), "{field}: {row}");
            }
        }
    }

    #[test]
    fn a_looser_filter_ends_access_and_names_the_tools() {
        let scopes = BTreeSet::new();
        let review = |old: &AppManifest, next: &AppManifest| {
            let mut rows = Vec::new();
            action_rows(Some(old), Some(next), &mut rows);
            let keeps = preserves_plugin_authority(old, next, None, None, &scopes, &scopes);
            (keeps, rows)
        };
        let mut old = gmail();
        old.resource_filters.required = Vec::new();
        old.resource_filters.optional = Vec::new();
        old.resource_filters.write_enabling = vec!["to".into()];
        let mut stricter = old.clone();
        stricter.resource_filters.required = vec!["subject".into()];
        assert_eq!(review(&old, &stricter), (true, Vec::new()));

        let named = |rows: &[Value]| {
            for row in rows {
                assert_eq!(row["change"], "changed", "{row}");
                assert_eq!(row["before"], row["after"], "{row}");
                assert_eq!(row["also_changed"], json!(["inputs"]), "{row}");
            }
            let labels = rows.iter().map(|row| row["label"].as_str().unwrap());
            labels.map(str::to_owned).collect::<Vec<_>>()
        };
        // Beside a tool that reads, only the one that sends is less limited.
        let mut read = old.actions_baseline[0].clone();
        read.name = "gmail.read".into();
        read.risk = Risk::Read;
        old.actions_baseline.push(read.clone());
        let mut looser = old.clone();
        looser.resource_filters.write_enabling.clear();
        let (keeps, rows) = review(&old, &looser);
        assert!(!keeps);
        assert_eq!(named(&rows), ["gmail.send"]);

        stricter.actions_baseline.push(read.clone());
        let (keeps, rows) = review(&stricter, &old);
        assert!(!keeps);
        assert_eq!(named(&rows), ["gmail.read", "gmail.send"]);

        // No tool that writes is listed, but the update still says what changed.
        for manifest in [&mut old, &mut looser] {
            manifest.actions_baseline = vec![read.clone()];
        }
        let (keeps, rows) = review(&old, &looser);
        assert!(!keeps);
        assert_eq!(named(&rows), ["gmail.read"]);
    }

    #[test]
    fn action_state_is_independent_and_only_true_on_each_side() {
        let mut old = gmail();
        let action = &mut old.actions_baseline[0];
        action.email_send = Some(true);
        action.unavailable = Some("held".into());
        action.returns_credentials = true;
        action.args_allowed = Some(vec!["to".into()]);
        let mut next = gmail();
        next.actions_baseline[0].email_send = Some(false);
        let mut rows = Vec::new();
        action_rows(Some(&old), Some(&next), &mut rows);
        assert_eq!(rows.len(), 1);
        for member in [
            "email_send",
            "unavailable",
            "returns_credentials",
            "limited_inputs",
        ] {
            assert_eq!(rows[0]["before"][member], true, "{member}");
            assert!(rows[0]["after"].get(member).is_none(), "{member}");
        }
        assert!(rows[0].get("also_changed").is_none());
    }

    #[test]
    fn reasons_are_sorted_and_unique_even_when_state_also_changes() {
        let old = gmail();
        let mut next = old.clone();
        let action = &mut next.actions_baseline[0];
        action.http.as_mut().unwrap().path = "/new".into();
        action.idempotency = Some(plexus_core::manifest::Idempotency::Natural);
        action.words.as_mut().unwrap().does = "delivers mail".into();
        action.targets.as_mut().unwrap()[0].pointer = "/recipient".into();
        action.risk = Risk::Destructive;

        let mut rows = Vec::new();
        action_rows(Some(&old), Some(&next), &mut rows);
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0]["after"]["risk"], "destructive");
        assert_eq!(
            rows[0]["also_changed"],
            json!(["destinations", "other", "wording"])
        );
    }
}
