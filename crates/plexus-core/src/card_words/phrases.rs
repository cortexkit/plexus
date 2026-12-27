use super::*;
#[cfg(any(test, feature = "test-support"))]
use translation::{examples::*, translation_english, translation_forms};

phrases! {
    ToolOnPlugin { tool: String => "tool": Name = tool_name(), plugin: Thing => "plugin": plugin = cedar() }
        => "tool_on_plugin", "title", "The tool and the plugin it runs on.";
        format!("{tool} on {plugin}");
    AllowToolOnce { tool: String => "tool": Name = tool_name(), plugin: Thing => "plugin": plugin = cedar() }
        => "allow_tool_once", "sentence", "Ask to run a tool once with the arguments shown.";
        format!("Allow {tool} to run once on {plugin} with the arguments shown?");
    AllowToolOnceCut { tool: String => "tool": Name = tool_name(), plugin: Thing => "plugin": plugin = cedar() }
        => "allow_tool_once_cut", "sentence", "Ask to run a tool once when not all arguments fit.";
        format!("Allow {tool} to run once on {plugin}? Its arguments are too long to show in full.");
    SecretIsHidden => "secret_is_hidden", "sentence", "A secret is hidden from the preview but will be sent.";
        "Something that looks like a password or key is hidden here, but will be sent.".into();
    ReadsOnly { plugin: Thing => "plugin": plugin = cedar() }
        => "reads_only", "sentence", "The effect of a read-only tool.";
        format!("It reads data from {plugin} and changes nothing.");
    ChangesData { plugin: Thing => "plugin": plugin = cedar() }
        => "changes_data", "sentence", "The effect of a tool that changes data.";
        format!("It changes data in {plugin}.");
    CanDeleteData { plugin: Thing => "plugin": plugin = cedar() }
        => "can_delete_data", "sentence", "The effect of a tool that can delete data.";
        format!("It can delete or overwrite data in {plugin} and may not be undoable.");
    ServiceAsksToo { plugin: Thing => "plugin": plugin = cedar() }
        => "service_asks_too", "sentence", "The service itself asked the person for confirmation.";
        format!("{plugin} asks for your confirmation before it answers this.");
    Action => "action", "label", "The heading of the fact about which action will run.";
        "Action".into();
    UsePluginFor { plugin: Thing => "plugin": plugin = cedar(), tool: String => "tool": Name = tool_name() }
        => "use_plugin_for", "value", "Name the action and its connection in the action fact.";
        format!("use “{plugin}” for {tool}");
    Effect => "effect", "label", "The heading of the fact about the effect of this action.";
        "Effect".into();
    EffectReads => "effect_reads", "value", "The action reads but does not change anything.";
        "Reads only".into();
    EffectChanges => "effect_changes", "value", "The action can make changes.";
        "Changes data".into();
    EffectDeletes => "effect_deletes", "value", "The action can delete data.";
        "Can delete data".into();
    AllowOnce => "allow_once", "button", "Allow this call to run once.";
        "Allow once".into();
    DoNotAllow => "do_not_allow", "button", "Decline the request to run a tool.";
        "Don't allow".into();
    AlwaysAllowThis { fonso: Thing => "fonso": fonso = birch(), only_here: bool => "where": where_ = true }
        => "always_allow_this", "button", "Let the named Fonso do this again without asking.";
        format!("Always allow {fonso} to do this{}", here(*only_here));
    AlwaysAllowThisFonso { only_here: bool => "where": where_ = true }
        => "always_allow_this_fonso", "button", "Let the Fonso shown with the question do this again without asking.";
        format!("Always allow this Fonso to do this{}", here(*only_here));
    WillSend => "will_send", "label", "Heading above the tool arguments that will be sent.";
        "Will send".into();
    WhatItSends => "what_it_sends", "label", "Heading on an older call's arguments preview.";
        "What it sends".into();
    ToolInPlugin { tool: String => "tool": Name = tool_name(), plugin: Thing => "plugin": plugin = cedar() }
        => "tool_in_plugin", "label", "Heading above the arguments for a tool listed by its server.";
        format!("{tool} in {plugin}");
    PreviewIsCut { shown: u64 => "shown": Size = 81_920, total: u64 => "total": Size = 85_001 }
        => "preview_is_cut", "sentence", "How much of a longer preview is shown.";
        format!("Showing the first {} KiB of {} KiB", shown.div_ceil(1024), total.div_ceil(1024));
    UnseenCharacters => "unseen_characters", "sentence", "Explain why the preview shows codes rather than invisible characters.";
        "Characters that can't be seen are shown as codes, such as \\u202e.".into();
    SendsNothing => "sends_nothing", "sentence", "The tool sends no arguments.";
        "(no arguments)".into();

    SendEmailWith { plugin: Thing => "plugin": plugin = cedar() }
        => "send_email_with", "title", "The plugin used to send the email.";
        format!("Send email with {plugin}");
    SendThisEmailWith { plugin: Thing => "plugin": plugin = cedar() }
        => "send_this_email_with", "sentence", "Ask the person to approve sending the displayed email.";
        format!("Send this email with {plugin}?");
    Send => "send", "button", "Send the displayed email once.";
        "Send".into();
    DoNotSend => "do_not_send", "button", "Decline to send the displayed email.";
        "Don't send".into();
    AlwaysAllowEmails { address: String => "address": Name = "cedar@example.com".into(), only_here: bool => "where": where_ = true }
        => "always_allow_emails", "button", "Allow later emails to the same address without asking.";
        format!("Always allow emails to {address}{}", here(*only_here));
    Signature => "signature", "label", "The heading of the fact about the email signature.";
        "Signature".into();
    NoneAdded => "none_added", "value", "No signature will be added to the email.";
        "None added".into();
    Email => "email", "label", "Heading above the email that will be sent.";
        "Email".into();

    NeedsMoreAccess { plugin: Thing => "plugin": plugin = cedar() }
        => "needs_more_access", "title", "This plugin needs a sign-in with more access.";
        format!("{plugin} needs more access");
    NeedsPermissionAt { plugin: Thing => "plugin": plugin = cedar(), service: String => "service": Name = provider() }
        => "needs_permission_at", "title", "This plugin needs permission on another service's sign-in page.";
        format!("{plugin} needs permission at {service}");
    NeedsAnotherPermission { plugin: Thing => "plugin": plugin = cedar() }
        => "needs_another_permission", "title", "This plugin needs another permission at the same service.";
        format!("{plugin} needs another permission");
    WantsToUseTool { fonso: Thing => "fonso": fonso = birch(), tool: String => "tool": Name = tool_name(), plugin: Thing => "plugin": plugin = cedar() }
        => "wants_to_use_tool", "sentence", "Name the Fonso, tool and plugin asking for more access.";
        format!("{fonso} wants to use “{tool}” in {plugin}.");
    AFonsoWantsTool { tool: String => "tool": Name = tool_name(), plugin: Thing => "plugin": plugin = cedar() }
        => "a_fonso_wants_tool", "sentence", "Name the tool and plugin when the Fonso's name isn't known.";
        format!("A Fonso wants to use “{tool}” in {plugin}.");
    AFonsoWantsPlugin { plugin: Thing => "plugin": plugin = cedar() }
        => "a_fonso_wants_plugin", "sentence", "Only the plugin is known for this request for more access.";
        format!("A Fonso wants to use {plugin}.");
    SignInLacksIt => "sign_in_lacks_it", "sentence", "The plugin's current sign-in doesn't give the requested access.";
        "The sign-in doesn't allow that yet.".into();
    YourSignInLacksIt { service: String => "service": Name = provider() }
        => "your_sign_in_lacks_it", "sentence", "The current sign-in at the named service lacks the permission.";
        format!("Your {service} sign-in doesn't allow that yet.");
    SignedInWithout { service: String => "service": Name = provider(), missing: Names => "missing": Names = scope_names() }
        => "signed_in_without", "sentence", "List the access a sign-in didn't grant, by name.";
        format!("You signed in at {service}, but this isn't ticked there yet: {}.", missing.listed());
    SignedInWithoutPermissions { service: String => "service": Name = provider(), permissions: Permissions => "permissions": permissions = permissions_sample(), how: PermissionHow => "how": how = PermissionHow::Tick }
        => "signed_in_without_permissions", "sentence", "List the permissions still ungranted at Google or Slack.";
        format!("You signed in at {service}, but this isn't {} there yet: {}.", how.english(), permissions.quoted());
    YouDecideThere { service: String => "service": Name = provider() }
        => "you_decide_there", "sentence", "Explain where the person can grant permission.";
        format!("You decide on {service}'s own page, and only there a permission is added.");
    Missing => "missing", "label", "Heading above the list of missing permissions or tools.";
        "Missing".into();
    AndMore { count: u64 => "count": Count = 3 }
        => "and_more", "value", "Count missing permissions or tools not named in the preceding lines.";
        format!("and {count} more");
    MissingPermissions { permissions: Permissions => "permissions": permissions = permissions_sample() }
        => "missing_permissions", "value", "List the missing permissions in the person's language.";
        permissions.quoted();
    CountsFor => "counts_for", "label", "Heading above who gets the new access.";
        "Counts for".into();
    EveryFonsoWith { plugin: Thing => "plugin": plugin = cedar() }
        => "every_fonso_with", "value", "The access counts for every Fonso that can use this plugin.";
        format!("Every Fonso that may use {plugin}");
    OnThatPage => "on_that_page", "label", "Heading above instructions for the sign-in page.";
        "On that page".into();
    TickEachBox { service: String => "service": Name = "Google".into() }
        => "tick_each_box", "value", "Explain how to grant the permissions on the sign-in page.";
        format!("Tick the box for each permission; {service} may not do it by itself");
    ChooseAllow => "choose_allow", "value", "Ask the reader to press Allow on the sign-in page.";
        "Choose “Allow”".into();
    TickTheMissing { service: String => "service": Name = provider(), count: u64 => "count": Count = 2 }
        => "tick_the_missing", "value", "Explain how to grant the missing permissions on the service's sign-in page.";
        if *count == 1 { format!("Tick the missing permission; {service} may not do it by itself") } else { format!("Tick the {count} missing permissions; {service} may not do it by itself") };
    TickAgain { missing: String => "missing": Name = "workers:write".into() }
        => "tick_again", "value", "Tick one new item and all previously granted items again.";
        format!("Tick “{missing}”, and again what you allowed before. The page may not remember it.");
    TickAllAgain => "tick_all_again", "value", "Tick all missing items and all previously granted items again.";
        "Tick what is missing, and again what you allowed before. The page may not remember it.".into();
    AlsoWaiting => "also_waiting", "label", "Heading above the other Fonsos waiting for the same permission.";
        "Also waiting".into();
    WaitingFonsos { fonsos: Names => "fonsos": Names = Names { shown: vec!["Birch".into()], total: 3 } }
        => "waiting_fonsos", "value", "List other Fonsos and count those that were not named.";
        fonsos.listed();
    WaitingCount { count: u64 => "count": Count = 2 }
        => "waiting_count", "value", "Count the other Fonsos when none of their names are known.";
        format!("{count} {}", if *count == 1 { "Fonso" } else { "Fonsos" });
    AddPermission => "add_permission", "button", "Open the hosted sign-in page to add a permission.";
        "Add permission…".into();
    AddAccess => "add_access", "button", "Open the service's sign-in page to add access.";
        "Add access…".into();
    NotNow => "not_now", "button", "Decline adding access for now.";
        "Not now".into();
    DoNotAskAgain => "do_not_ask_again", "button", "Decline adding access and stop asking for it.";
        "Don't ask again".into();
    AfterDoNotAsk => "after_do_not_ask", "sentence", "Explain what happens if the person turns off requests for this access.";
        "\"Don't ask again\" counts for every Fonso. Tools that need this then leave their lists until you turn asking on again on the plugin's page.".into();

    CallsService { host: String => "host": Name = "example.com".into() }
        => "calls_service", "label", "Name the remote service host used by the plugin.";
        format!("Calls: mcp_remote · {host}");
    SignInWith { how: SignInHow => "how": sign_in = SignInHow::Oauth, profile: Option<String> => "profile": profile = Some("example-oauth".into()) }
        => "sign_in_with", "label", "The plugin's kind of sign-in, and its profile if it uses OAuth.";
        match profile { Some(profile) => format!("Sign-in: {} ({profile})", how.code()), None => format!("Sign-in: {}", how.code()) };
    ServerToolsAskFirst => "server_tools_ask_first", "sentence", "After connecting, the service lists its tools; read-only tools don't ask first.";
        "Its tools are listed after you connect. Each one asks you first unless the service marks it read-only.".into();
    ServerToolsWithExceptions { tools: Names => "tools": Names = Names::all(vec![tool_name()]) }
        => "server_tools_with_exceptions", "sentence", "The listed tools can make ordinary changes without asking first.";
        format!("Its tools are listed after you connect. Writes ask you first, except for these tools when the service marks them as non-destructive writes: {}.", tools.listed());
    SignInAccess { permissions: Permissions => "permissions": permissions = permissions_sample() }
        => "sign_in_access", "label", "Permissions requested at sign-in when we have words for them.";
        format!("Sign-in access: {}", permissions.quoted());
    SignInAccessNames { names: Names => "names": Names = scope_names() }
        => "sign_in_access_names", "label", "Permissions requested at sign-in, using the service's own names.";
        format!("Sign-in access: {}", names.listed());
    AlreadyInstalled { plugin: String => "plugin": Name = "Cedar".into() }
        => "already_installed", "sentence", "This existing plugin won't be changed by this installation.";
        format!("{plugin}: already installed, unchanged.");
    NoServiceConnection => "no_service_connection", "sentence", "The plugin you're installing doesn't connect to a service.";
        "Adds no service connection.".into();
    SkillHasScripts { skill: String => "skill": Name = "Cedar review".into() }
        => "skill_has_scripts", "sentence", "One skill contains script files that aren't run automatically.";
        format!("The skill \"{skill}\" includes script files. Nothing runs them by itself.");
    SkillsHaveScripts { skills: Names => "skills": Names = Names { shown: vec!["Cedar review".into(), "Birch review".into()], total: 4 } }
        => "skills_have_scripts", "sentence", "Several skills contain script files that aren't run automatically.";
        format!("These skills include script files: {}. Nothing runs them by itself.", skills.listed());
    WhichFonsosMayUse { plugins: Names => "plugins": Names = plugin_names() }
        => "which_fonsos_may_use", "label", "Ask which Fonsos may use the new plugins.";
        format!("Which Fonsos may use {}?", plugins.listed());
    WhichFonsosAfterUpdate { plugins: Names => "plugins": Names = plugin_names() }
        => "which_fonsos_after_update", "label", "Ask who may use the updated plugins; anyone not picked loses access.";
        format!("Which Fonsos may use {} after this update? Access ends for anyone not picked.", plugins.listed());
    MoreFonsosMayUse { plugin: String => "plugin": Name = "Cedar".into() }
        => "more_fonsos_may_use", "label", "Ask whether to grant access to more Fonsos without ending current access.";
        format!("Give more Fonsos access to {plugin}?");
    KeepTheirAccess => "keep_their_access", "sentence", "Reassure the person that the update keeps existing grants.";
        "Fonsos that already use it keep their access.".into();
}

#[cfg(any(test, feature = "test-support"))]
mod translation {
    use super::*;

    pub(super) mod examples {
        use super::*;

        pub(in crate::card_words) fn tool_name() -> String {
            "Read events".into()
        }
        pub(in crate::card_words) fn provider() -> String {
            "example.com".into()
        }
        pub(in crate::card_words) fn cedar() -> Thing {
            Thing::new("@cortexkit/plugin-cedar", "Cedar")
        }
        pub(in crate::card_words) fn birch() -> Thing {
            Thing::new("agent_0123456789abcdef", "Birch")
        }
        pub(in crate::card_words) fn scope_names() -> Names {
            Names::all(vec!["events:read".into(), "events:write".into()])
        }
        pub(in crate::card_words) fn plugin_names() -> Names {
            Names {
                shown: vec!["Cedar".into(), "Juniper".into()],
                total: 4,
            }
        }
        pub(in crate::card_words) fn permissions_sample() -> Permissions {
            Permissions {
                shown: vec![crate::scope_labels::PermissionWord::new(
                    Some("slack"),
                    "chat:write",
                )],
                total: 1,
            }
        }
    }

    pub(super) fn translation_forms(phrase: Phrase) -> Vec<(String, Phrase)> {
        use Phrase::*;
        match phrase {
            AlwaysAllowThis { .. } | AlwaysAllowThisFonso { .. } | AlwaysAllowEmails { .. } => {
                [false, true]
                    .into_iter()
                    .map(|here| {
                        let mut variant = phrase.clone();
                        match &mut variant {
                            AlwaysAllowThis { only_here, .. }
                            | AlwaysAllowThisFonso { only_here }
                            | AlwaysAllowEmails { only_here, .. } => *only_here = here,
                            _ => unreachable!(),
                        }
                        (
                            if here {
                                "`where` = `this_computer`"
                            } else {
                                "no `where`"
                            }
                            .into(),
                            variant,
                        )
                    })
                    .collect()
            }
            TickTheMissing { .. } | WaitingCount { .. } => [1, 2]
                .into_iter()
                .map(|n| {
                    let mut variant = phrase.clone();
                    match &mut variant {
                        TickTheMissing { count, .. } | WaitingCount { count } => *count = n,
                        _ => unreachable!(),
                    }
                    (quantity("count", n), variant)
                })
                .collect(),
            SignInWith { profile, .. } => [
                (
                    "`how` = `oauth`, with `profile`".into(),
                    SignInWith {
                        how: SignInHow::Oauth,
                        profile,
                    },
                ),
                (
                    "`how` = `api_key`, no `profile`".into(),
                    SignInWith {
                        how: SignInHow::ApiKey,
                        profile: None,
                    },
                ),
                (
                    "`how` = `none`, no `profile`".into(),
                    SignInWith {
                        how: SignInHow::None,
                        profile: None,
                    },
                ),
            ]
            .into(),
            SignedInWithoutPermissions {
                service,
                permissions,
                ..
            } => [PermissionHow::Tick, PermissionHow::Allow]
                .into_iter()
                .map(|how| {
                    let variant = SignedInWithoutPermissions {
                        service: service.clone(),
                        permissions: permissions.clone(),
                        how,
                    };
                    (format!("`how` = `{}`", how.code()), variant)
                })
                .collect(),
            _ => vec![(String::new(), phrase)],
        }
    }

    fn quantity(field: &str, count: u64) -> String {
        if count == 1 {
            format!("`{field}` = 1")
        } else {
            format!("`{field}` > 1")
        }
    }

    pub(super) fn translation_english(phrase: Phrase) -> String {
        let Some(Text::Phrase(wire)) = phrase.text() else {
            panic!("invalid phrase example: {phrase:?}")
        };
        let mut english = phrase.english();
        for (key, value) in wire.values {
            let shown = match value {
                Value::Thing { name, .. } => name.expect("example thing name"),
                Value::String(name) if key != "where" && key != "how" => name,
                Value::Names { names, total } => listed(&names, total),
                Value::Choices { total, .. } => Permissions {
                    total,
                    ..permissions_sample()
                }
                .quoted(),
                Value::Integer(bytes) if wire.code == "preview_is_cut" => {
                    format!("{} KiB", bytes.div_ceil(1024))
                }
                Value::Integer(1) if wire.code == "tick_the_missing" => continue,
                Value::Integer(count) => count.to_string(),
                _ => continue,
            };
            assert!(
                english.contains(&shown),
                "{} lost {key} ({shown}) in {english}",
                wire.code
            );
            english = english.replace(&shown, &format!("{{{key}}}"));
        }
        english
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;

    #[test]
    fn every_variant_is_allowed_and_every_code_has_a_variant() {
        let list = crate::causes::list();
        list.check().unwrap();
        let samples = samples();
        let actual: BTreeSet<_> = samples
            .iter()
            .map(|phrase| {
                let Text::Phrase(text) = phrase.text().unwrap() else {
                    panic!("expected a phrase")
                };
                list.allows_phrase(&text).unwrap();
                let english = phrase.english();
                for (key, value) in &text.values {
                    let expected = match (key.as_str(), value) {
                        ("where", _) => vec!["on this computer".into()],
                        ("how", Value::String(word)) if word == "tick" => vec!["ticked".into()],
                        ("shown" | "total", Value::Integer(bytes)) => {
                            vec![format!("{} KiB", bytes.div_ceil(1024))]
                        }
                        (_, Value::Thing { name, .. }) => vec![name.clone().unwrap()],
                        (_, Value::Names { names, total }) => {
                            let mut names = names.clone();
                            let more = total - names.len() as u64;
                            if more > 0 {
                                names.push(format!("{more} more"));
                            }
                            names
                        }
                        (_, Value::Choices { .. }) => {
                            vec![permissions_sample().shown[0].label.clone()]
                        }
                        (_, Value::Integer(count)) => vec![count.to_string()],
                        (_, Value::String(name)) => vec![name.clone()],
                        (_, _) => panic!("unexpected value: {value:?}"),
                    };
                    for shown in expected {
                        assert!(
                            english.contains(&shown),
                            "{} lost {key} ({shown}) in {english}",
                            text.code
                        );
                    }
                }
                text.code
            })
            .collect();
        assert_eq!(samples.len(), actual.len());
        assert_eq!(
            actual,
            list.phrases.into_iter().map(|def| def.code).collect()
        );
    }
}
