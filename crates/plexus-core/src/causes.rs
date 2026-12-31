//! Facts sent to apps so they can explain a problem in the person's language.

use cortexkit_causes::{
    Cause, CauseList, Group, StaticCauseDefinition, StaticCauseList, StaticValueSpec, Value,
    ValueType, MAX_NAMES, MAX_VALUE_TEXT_CHARS,
};

use crate::manifest::TargetKind;

/// The sentence for the shared restore refusal `undelivered` when a removal is still here.
pub const SHARED_REMOVALS_UNDELIVERED: &str = "A permission that you removed on all your computers hasn't reached them yet. Start CortexKit with Connected Devices, wait a minute, and try again.";

/// A proper name from a request, another module, or an external service.
pub fn outside_name(text: &str) -> Option<String> {
    let clean: String = text
        .chars()
        .filter(|ch| !ch.is_control())
        .take(MAX_VALUE_TEXT_CHARS)
        .collect();
    (!clean.is_empty()).then_some(clean)
}

#[derive(Clone, Debug)]
pub struct Names {
    pub names: Vec<String>,
    pub total: u64,
}

impl Names {
    pub fn from_names(names: impl IntoIterator<Item = impl Into<String>>) -> Self {
        let names: Vec<_> = names.into_iter().map(Into::into).collect();
        Self {
            total: names.len() as u64,
            names,
        }
    }

    fn value(&self) -> Option<Value> {
        let names: Vec<_> = self
            .names
            .iter()
            .filter_map(|name| outside_name(name))
            .take(MAX_NAMES)
            .collect();
        (!names.is_empty()).then(|| Value::names(names, self.total))
    }
}

#[derive(Clone, Debug)]
pub struct Thing {
    pub id: String,
    pub name: Option<String>,
}

impl Thing {
    fn value(&self) -> Option<Value> {
        let id = outside_name(&self.id)?;
        Some(match self.name.as_deref().and_then(outside_name) {
            Some(name) => Value::thing_named(id, name),
            None => Value::thing(id),
        })
    }
}

#[derive(Clone, Copy, Debug)]
pub enum ReadingSubject {
    Issues,
    PullRequests,
    Builds,
    Releases,
    Something,
}

impl ReadingSubject {
    const OPTIONS: &'static [&'static str] =
        &["issues", "pull_requests", "builds", "releases", "something"];

    fn value(self) -> Value {
        Value::choice(match self {
            Self::Issues => "issues",
            Self::PullRequests => "pull_requests",
            Self::Builds => "builds",
            Self::Releases => "releases",
            Self::Something => "something",
        })
    }
}

#[derive(Clone, Copy, Debug)]
pub enum ToolLossAffects {
    Notices,
    CodeSearch,
    WebSearch,
}

impl ToolLossAffects {
    const OPTIONS: &'static [&'static str] = &["notices", "code_search", "web_search"];

    fn value(self) -> Value {
        Value::choice(match self {
            Self::Notices => "notices",
            Self::CodeSearch => "code_search",
            Self::WebSearch => "web_search",
        })
    }
}

// Not `TargetKind`'s own spelling: a sentence chooses its words by these, and
// its language has no dot in such a name.
const TARGET_KINDS: &[&str] = &["email", "web_host"];

macro_rules! field_spec {
    ($key:literal, name) => {
        StaticValueSpec::new($key, ValueType::Name)
    };
    ($key:literal, names) => {
        StaticValueSpec::new($key, ValueType::Names)
    };
    ($key:literal, count) => {
        StaticValueSpec::new($key, ValueType::Count)
    };
    ($key:literal, duration) => {
        StaticValueSpec::new($key, ValueType::Duration)
    };
    ($key:literal, fonso) => {
        StaticValueSpec::thing($key, "fonso")
    };
    ($key:literal, computer) => {
        StaticValueSpec::thing($key, "computer")
    };
    ($key:literal, plugin) => {
        StaticValueSpec::thing($key, "plugin")
    };
    ($key:literal, target_kind) => {
        StaticValueSpec::choice($key, TARGET_KINDS)
    };
    ($key:literal, reading_subject) => {
        StaticValueSpec::choice($key, ReadingSubject::OPTIONS)
    };
    ($key:literal, tool_loss_affects) => {
        StaticValueSpec::choice($key, ToolLossAffects::OPTIONS)
    };
}

macro_rules! field_value {
    ($value:expr, name) => {
        outside_name($value).map(Value::name)
    };
    ($value:expr, names) => {
        $value.value()
    };
    ($value:expr, count) => {
        Some(Value::count(*$value))
    };
    ($value:expr, duration) => {
        Some(Value::duration(*$value))
    };
    ($value:expr, fonso) => {
        $value.value()
    };
    ($value:expr, computer) => {
        $value.value()
    };
    ($value:expr, plugin) => {
        $value.value()
    };
    ($value:expr, target_kind) => {
        Some(Value::choice(match $value {
            TargetKind::Email => "email",
            TargetKind::WebHost => "web_host",
        }))
    };
    ($value:expr, reading_subject) => {
        Some($value.value())
    };
    ($value:expr, tool_loss_affects) => {
        Some($value.value())
    };
}

macro_rules! value_field {
    (spec $key:literal, $kind:ident) => {
        field_spec!($key, $kind)
    };
    (spec $key:literal, $kind:ident ?) => {
        field_spec!($key, $kind).optional()
    };
    (add $cause:ident, $value:ident, $key:literal, $kind:ident) => {
        $cause.with_value($key, field_value!($value, $kind)?)
    };
    (add $cause:ident, $value:ident, $key:literal, $kind:ident ?) => {
        match $value.as_ref().and_then(|value| field_value!(value, $kind)) {
            Some(value) => $cause.with_value($key, value),
            None => $cause,
        }
    };
}

// The same declaration constructs Why, its wire entries, the published list,
// and a sample for every variant. A field's wire key and type cannot drift.
macro_rules! causes {
    ($( $section:ident { $(
        $variant:ident $( { $( $field:ident : $ty:ty => $key:literal : $kind:ident $([$optional:tt])? = $sample:expr ),+ $(,)? } )?
        => $code:literal, $group:ident, $about:literal;
    )+ } )+) => {
        #[derive(Clone, Debug)]
        pub enum Why {
            $( $( $variant $( { $( $field: $ty ),+ } )?, )+ )+
        }

        const LIST: StaticCauseList = StaticCauseList::new("plexus", &[
            $( $( StaticCauseDefinition::new($code, Group::$group, $about)
                .with_values(&[ $( $( value_field!(spec $key, $kind $($optional)?) ),+ )? ]), )+ )+
        ]);

        impl Why {
            /// What happened, in one English sentence for a person.
            pub fn about(&self) -> &'static str {
                match self {
                    $( $( Self::$variant { .. } => $about, )+ )+
                }
            }

            /// An unusable required value leaves no entry; an optional one is omitted.
            pub fn cause(&self) -> Option<Cause> {
                let cause = match self {
                    $( $( Self::$variant $( { $( $field ),+ } )? => {
                        let cause = Cause::new($code, Group::$group);
                        $( $( let cause = value_field!(add cause, $field, $key, $kind $($optional)?); )+ )?
                        cause
                    } )+ )+
                };
                cause.check().ok()?;
                Some(cause)
            }
        }

        #[cfg(test)]
        fn samples() -> Vec<Why> {
            vec![ $( $( Why::$variant $( { $( $field: $sample ),+ } )?, )+ )+ ]
        }

        #[cfg(feature = "test-support")]
        const SECTIONS: &[(&str, &[&str])] = &[
            $( (stringify!($section), &[$($code),+]), )+
        ];
    };
}

causes! {
    REACHING_SERVICES {
    ProxyUnreachable { services: Option<Names> => "services": names[?] = sample_names() }
        => "proxy_unreachable", CONNECTION, "The computer's proxy doesn't answer. Check its address.";
    ProxySignIn { services: Option<Names> => "services": names[?] = sample_names() }
        => "proxy_sign_in", CONNECTION, "The proxy wants a sign-in. Ask whoever runs the network.";
    ProxyRefused { services: Option<Names> => "services": names[?] = sample_names() }
        => "proxy_refused", CONNECTION, "The proxy refused this address. Ask whoever runs the network to allow it.";
    CertificateUntrusted { services: Option<Names> => "services": names[?] = sample_names() }
        => "certificate_untrusted", CONNECTION, "The certificate isn't trusted. If the connection is inspected, add the inspecting program's certificate to the computer's trusted list.";
    CertificateExpired { services: Option<Names> => "services": names[?] = sample_names() }
        => "certificate_expired", CONNECTION, "The certificate expired or isn't valid yet. Check the computer's date and time.";
    CertificateWrongHost { services: Option<Names> => "services": names[?] = sample_names() }
        => "certificate_wrong_host", CONNECTION, "The certificate is for another server. Check the address.";
    SignInElsewhere { services: Option<Names> => "services": names[?] = sample_names() }
        => "sign_in_elsewhere", CONNECTION, "The sign-in is kept on another computer that can't be reached. Turn that computer on.";
    }

    REFUSALS {
    LimitedToAssignedMail => "limited_to_assigned_mail", PERMISSION, "The person limited this Fonso to assigned mail, so it can't use the ordinary Gmail tools.";
    MailLimitsUnknown => "mail_limits_unknown", WAIT, "Right after a start, it isn't known yet whether this Fonso is limited to assigned mail.";
    CheckNotCompleted => "check_not_completed", PERMISSION, "Verify it's you didn't complete.";
    ChangedMeanwhile => "changed_meanwhile", OTHER, "What the person read has changed. Open it again.";
    OnlyOnThisComputer => "only_on_this_computer", PERMISSION, "This works only in Alfonso on this computer.";
    Busy => "busy", WAIT, "There was no work slot before the operation expired. Try again.";
    ConnectionGone => "connection_gone", NOT_FOUND, "This connection is no longer available.";
    ToolGone { tool: String => "tool": name = "example_tool".into() }
        => "tool_gone", NOT_FOUND, "The service no longer lists this tool.";
    ToolOff { tool: Option<String> => "tool": name[?] = Some("example_tool".into()) }
        => "tool_off", SETTINGS, "The tool is switched off here. Switch it on before allowing it.";
    ToolChanged { tool: String => "tool": name = "example_tool".into() }
        => "tool_changed", OTHER, "The tool differs from the one shown. Review the current definition.";
    ToolReturnsSecrets { tool: String => "tool": name = "example_tool".into() }
        => "tool_returns_secrets", PERMISSION, "A tool that returns credentials can't be approved.";
    AsksEachTime { tool: Option<String> => "tool": name[?] = Some("example_tool".into()) }
        => "asks_each_time", PERMISSION, "A destructive tool always asks before it runs; it can't be allowed in advance.";
    EmailAllowedOnCard { tool: Option<String> => "tool": name[?] = Some("example_tool".into()) }
        => "email_allowed_on_card", INPUT, "Allow sending on the card of an email, or block the tool here.";
    DestinationUnusable { kind: TargetKind => "kind": target_kind = TargetKind::Email }
        => "destination_unusable", INPUT, "The text can't be used as this kind of destination.";
    PublicMailDomain { domain: String => "domain": name = "example.test".into() }
        => "public_mail_domain", INPUT, "A public mail domain can't be allowed as a whole. Choose a specific address.";
    ForbiddenHere { target: Option<String> => "target": name[?] = Some("example.test".into()) }
        => "forbidden_here", PERMISSION, "A Don't allow on this computer covers it. Remove that rule first.";
    ForbiddenEverywhere { target: Option<String> => "target": name[?] = Some("example.test".into()) }
        => "forbidden_everywhere", PERMISSION, "A Don't allow on all computers covers it. Take it back on the Permissions page first.";
    PluginGone { plugin: Option<Thing> => "plugin": plugin[?] = Some(Thing { id: "@example/plugin-demo".into(), name: Some("Example Plugin".into()) }) }
        => "plugin_gone", NOT_FOUND, "The reviewed plugin is no longer installed.";
    PermissionOutdated => "permission_outdated", OTHER, "The permission that was signed doesn't fit now. Read it again and sign again.";
    DeviceUnknown => "device_unknown", WAIT, "This computer doesn't know the device that signed yet.";
    CatchingUp => "catching_up", WAIT, "This computer is still receiving permissions from the others.";
    SharedPermissionsFull => "shared_permissions_full", LIMIT, "There is no room for another shared permission.";
    TooManyRules => "too_many_rules", LIMIT, "The rules don't fit into one reply.";
    FonsoGone { fonso: Option<Thing> => "fonso": fonso[?] = Some(sample_fonso()) }
        => "fonso_gone", NOT_FOUND, "That Fonso is no longer available.";
    FonsosUnavailable => "fonsos_unavailable", CONNECTION, "Agents and Projects didn't answer.";
    KeysUnavailable => "keys_unavailable", CONNECTION, "Credential Vault didn't answer.";
    KeysNotAllowed => "keys_not_allowed", PERMISSION, "Credential Vault doesn't let Service Connections see the keys. Look at its permissions.";
    KeyGone => "key_gone", NOT_FOUND, "The chosen key is no longer available.";
    ServerAlreadyAdded => "server_already_added", INPUT, "This server has already been added.";
    ServerNameTaken => "server_name_taken", INPUT, "Another added server uses this name. Choose a different name.";
    LocalProgramGone => "local_program_gone", NOT_FOUND, "The local program is no longer in this computer's settings.";
    LocalProgramChanged => "local_program_changed", SETTINGS, "The local program's settings differ from the entry shown. Open it again.";
    LocalProgramsUnavailable => "local_programs_unavailable", CONNECTION, "The part that starts local programs can't be reached.";
    LocalProgramsFailed => "local_programs_failed", DEFECT, "The reply from the part that starts local programs couldn't be read.";

    PluginUnreadable => "plugin_unreadable", CONNECTION, "The plugin's files didn't arrive. Try again.";
    PluginDamaged => "plugin_damaged", OTHER, "The plugin's files aren't what the publisher signed.";
    PluginInvalid => "plugin_invalid", PROVIDER, "The package itself is wrong. Only its publisher can repair it.";
    SignInOnlyCortexkit => "sign_in_only_cortexkit", PERMISSION, "Only plugins from CortexKit can use this kind of stored sign-in.";
    PluginConflicts {
        name: Option<String> => "name": name[?] = Some("example_tool".into()),
        other: Option<Thing> => "other": plugin[?] = Some(Thing { id: "@example/plugin-demo".into(), name: Some("Example Plugin".into()) }),
    }
        => "plugin_conflicts", INPUT, "Another plugin uses the same key, tool name, or tag.";
    PluginReviewSlow => "plugin_review_slow", WAIT, "The package couldn't be reviewed before the deadline. Try again.";
    TooManyPlugins => "too_many_plugins", LIMIT, "Too many plugins were chosen. Choose fewer at once.";
    TooManyFonsos => "too_many_fonsos", LIMIT, "There are more Fonsos than one install card can ask about.";
    DamagedBackup => "damaged_backup", DISK, "A file of the backup is damaged, so nothing was brought back.";
    FonsoNotMadeHere => "fonso_not_made_here", OTHER, "A Fonso that moved to this computer with its GitHub bot would lose newer data to the backup of another computer, so nothing was changed.";
    }

    // What the module's health reports.
    HEALTH {
    WatchingStopped => "watching_stopped", DEFECT, "Watching GitHub has stopped because of a fault. Restart Service Connections.";
    WatchingStalled { elapsed_ms: u64 => "for": duration = 1_000 }
        => "watching_stalled", CONNECTION, "Service Connections hasn't been able to read anything new from GitHub for a while.";
    NoticesStopped => "notices_stopped", DEFECT, "Notices from GitHub have stopped because of a fault. Restart Service Connections.";
    NoticesFailing => "notices_failing", CONNECTION, "Service Connections can't publish notices.";
    BusUnreachable { elapsed_ms: u64 => "for": duration = 1_000 }
        => "bus_unreachable", CONNECTION, "Notices from GitHub wait, because CortexKit's message service can't be reached.";
    NoticesSkipped { count: u64 => "count": count = 2 }
        => "notices_skipped", DEFECT, "Service Connections skipped notices it couldn't publish.";
    SignInBroken { services: Names => "services": names = example_names() }
        => "sign_in_broken", SIGN_IN, "At least one service needs a new sign-in. Look under Sign-ins & keys.";
    FaultRecovered { count: u64 => "count": count = 2 }
        => "fault_recovered", DEFECT, "Service Connections recovered a connection after an internal fault.";
    RelayReplaced => "relay_replaced", OTHER, "Another computer took over the connection that receives GitHub notices.";
    RelaySilent => "relay_silent", CONNECTION, "The GitHub relay isn't delivering notices. Polling still works.";
    RelaySignIn => "relay_sign_in", SIGN_IN, "The GitHub relay refused the sign-in. Use Connect GitHub again.";
    RelayNotForAccount => "relay_not_for_account", SIGN_IN, "The GitHub relay doesn't serve this account.";
    RelayUnreachable => "relay_unreachable", CONNECTION, "GitHub notices can't arrive through the CortexKit relay.";
    HubUnreachable { elapsed_ms: u64 => "for": duration = 1_000 }
        => "hub_unreachable", CONNECTION, "Notices from GitHub come later, because your computers can't share anything right now.";
    NotWatching => "not_watching", OTHER, "No computer is watching GitHub.";
    WatchingNotAllowed => "watching_not_allowed", PERMISSION, "Agents and Projects hasn't allowed this computer to watch GitHub yet.";
    GithubAppSignIn => "github_app_sign_in", SIGN_IN, "Connect CortexKit's GitHub app again to resume watching.";
    GithubKeySignIn { repositories: Option<Names> => "repositories": names[?] = sample_names() }
        => "github_key_sign_in", SIGN_IN, "The GitHub key needs a new sign-in. Anything that relies on the key alone can't arrive.";
    RepositoriesUnreadable { repositories: Names => "repositories": names = example_names() }
        => "repositories_unreadable", PERMISSION, "The GitHub key can't read these repositories.";
    RepositoriesUnknown { repositories: Names => "repositories": names = example_names() }
        => "repositories_unknown", SETTINGS, "The GitHub Actions connection was removed. Remove and add the GitHub key again to watch new repositories.";
    ReadingFails {
        subject: ReadingSubject => "subject": reading_subject = ReadingSubject::Issues,
        repositories: Names => "repositories": names = example_names(),
    } => "reading_fails", PROVIDER, "Reading this part of these repositories keeps failing. Check the GitHub key's permissions if the problem persists.";
    ServiceLostTools {
        service: String => "service": name = "Example Service".into(),
        tools: Names => "tools": names = example_names(),
        affects: ToolLossAffects => "affects": tool_loss_affects = ToolLossAffects::Notices,
    } => "service_lost_tools", PROVIDER, "A service stopped listing tools Service Connections needs.";
    ServiceChangedTools {
        service: String => "service": name = "Example Service".into(),
        tools: Names => "tools": names = example_names(),
        affects: ToolLossAffects => "affects": tool_loss_affects = ToolLossAffects::CodeSearch,
    } => "service_changed_tools", UPDATE, "A service changed tools Service Connections needs. Update Service Connections to use them again.";
    BotPermissionsWaiting => "bot_permissions_waiting", OTHER, "New permissions for GitHub bots don't count on this computer yet.";
    BotHomeUnknown { elapsed_ms: u64 => "for": duration = 180_000 }
        => "bot_home_unknown", CONNECTION, "At least one GitHub bot can't write now, because Agents and Projects doesn't say on which computer its Fonso lives.";
    BotHasSeveralOwners {
        fonso: Thing => "fonso": fonso = sample_fonso(),
        owners: Names => "owners": names = example_names(),
    } => "bot_has_several_owners", SETTINGS, "Several GitHub owners are configured for this Fonso's bot.";
    BotIdentityTaken { bot: String => "bot": name = "example-bot".into() }
        => "bot_identity_taken", SETTINGS, "This GitHub bot identity is already in use.";
    BotIsSecond {
        bot: String => "bot": name = "example-bot".into(),
        other: String => "other": name = "other-bot".into(),
        fonso: Thing => "fonso": fonso = sample_fonso(),
    } => "bot_is_second", SETTINGS, "This Fonso already has a GitHub bot. Each Fonso can have one.";
    BotHasSeveralApps {
        bot: String => "bot": name = "example-bot".into(),
        fonso: Thing => "fonso": fonso = sample_fonso(),
    } => "bot_has_several_apps", SETTINGS, "Several GitHub apps are stored for this Fonso's bot.";
    BotAppInactive { bot: String => "bot": name = "example-bot".into() }
        => "bot_app_inactive", NOT_FOUND, "Credential Vault doesn't list this bot's GitHub app as active.";
    VaultTooOld => "vault_too_old", UPDATE, "Update Credential Vault to use GitHub bots.";
    NewerVersionForDenial => "newer_version_for_denial", UPDATE, "Update Service Connections to read a Don't allow from another computer.";
    NewerVersionForDevice => "newer_version_for_device", UPDATE, "Update Service Connections so it can check a paired device or computer.";
    RemovalNotPassedOn => "removal_not_passed_on", CONNECTION, "Connected Devices hasn't passed on a permission removal for over an hour.";
    DenialNotPassedOn => "denial_not_passed_on", CONNECTION, "Connected Devices hasn't passed on a Don't allow yet.";
    SharedPermissionsWait => "shared_permissions_wait", CONNECTION, "Connected Devices hasn't answered since the last start, so shared permissions don't count here yet.";
    AnswerNotPassedOn => "answer_not_passed_on", CONNECTION, "Connected Devices hasn't passed on which shared permissions count here yet.";
    WatchedElsewhere { watcher: Option<Thing> => "watcher": computer[?] = Some(Thing { id: "computer-example".into(), name: None }) }
        => "watched_elsewhere", OTHER, "Another computer is watching GitHub.";
    WatchingThroughApp {
        watched: Option<u64> => "watched": count[?] = Some(1),
        repositories: Option<u64> => "repositories": count[?] = Some(2),
    } => "watching_through_app", OTHER, "CortexKit's GitHub app is watching repositories without a key.";
    Starting => "starting", WAIT, "Service Connections is starting.";
    }

    // What a restore leaves for the person to do.
    RESTORE {
    AddLocalServers { servers: Names => "servers": names = example_names() }
        => "add_local_servers", SETTINGS, "After a restore onto another computer: these programs of the person are connected, but their commands aren't in this computer's settings. Add each under the same name in Settings, MCP servers.";
    }

    DOCTOR {
    ListDamaged {
        files: Names => "files": names = example_names(),
        folder: String => "folder": name = "plexus".into(),
    } => "list_damaged", DISK, "The listed permission journals are damaged. Move them out of the named folder only if you haven't restored an older database.";
    CatalogUnreadable => "catalog_unreadable", DISK, "Service Connections can't read its catalog. Run ck setup plexus to put the files back.";
    }
}

/// Codes from the list that need to be reachable from health and doctor checks.
#[cfg(feature = "test-support")]
pub fn health_and_doctor_codes() -> impl Iterator<Item = &'static str> {
    SECTIONS
        .iter()
        .filter(|(section, _)| matches!(*section, "REACHING_SERVICES" | "HEALTH" | "DOCTOR"))
        .flat_map(|(_, codes)| codes.iter().copied())
}

pub fn list() -> CauseList {
    LIST.to_list().with_phrases(
        crate::card_words::phrases::DEFINITIONS
            .iter()
            .chain(crate::card_words::questions::DEFINITIONS)
            .map(cortexkit_causes::PhraseDefinition::from),
    )
}

#[cfg(test)]
fn example_names() -> Names {
    Names {
        names: vec!["Example".into()],
        total: 1,
    }
}

#[cfg(test)]
fn sample_names() -> Option<Names> {
    Some(example_names())
}

#[cfg(test)]
fn sample_fonso() -> Thing {
    Thing {
        id: "agent_0123456789abcdef".into(),
        name: Some("Example Fonso".into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;

    #[test]
    fn every_variant_is_allowed_and_every_code_has_a_variant() {
        let list = list();
        list.check().unwrap();
        let samples = samples();
        let actual: BTreeSet<_> = samples
            .iter()
            .map(|why| {
                let cause = why.cause().unwrap();
                list.allows(&cause).unwrap();
                cause.code
            })
            .collect();
        assert_eq!(samples.len(), actual.len());
        assert_eq!(
            actual,
            list.causes.into_iter().map(|def| def.code).collect()
        );
    }

    #[test]
    fn outside_names_are_bounded_and_empty_values_are_not_sent() {
        let cause = |tool: &str| Why::ToolGone { tool: tool.into() }.cause();
        assert_eq!(
            cause("Ex\0am\nple").unwrap().values["tool"],
            Value::name("Example")
        );
        assert_eq!(
            cause(&"é".repeat(1_000)).unwrap().values["tool"],
            Value::name("é".repeat(400))
        );
        assert!(cause("").is_none());
        assert!(cause("\r\n\0").is_none());
        assert!(Why::ToolOff {
            tool: Some("".into())
        }
        .cause()
        .unwrap()
        .values
        .is_empty());
    }
}
