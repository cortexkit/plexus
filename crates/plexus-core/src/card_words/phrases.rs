use super::*;
#[cfg(any(test, feature = "test-support"))]
use translation::{examples::*, translation_english, translation_forms};

phrases! {
    ToolOnPlugin { tool: String => "tool": Name = tool_name(), plugin: Thing => "plugin": plugin = cedar() }
        => "tool_on_plugin", "title", "The tool and the plugin it runs on.";
        format!("{tool} on {plugin}");
    AllowToolOnce { tool: String => "tool": Name = tool_name(), plugin: Thing => "plugin": plugin = cedar() }
        => "allow_tool_once", "sentence", "Ask to run a tool once and send what the card shows.";
        format!("Allow {tool} to run once on {plugin} with what is shown here?");
    AllowToolOnceCut { tool: String => "tool": Name = tool_name(), plugin: Thing => "plugin": plugin = cedar() }
        => "allow_tool_once_cut", "sentence", "Ask to run a tool once when not all arguments fit.";
        format!("Allow {tool} to run once on {plugin}? Not everything that will be sent is shown here, because it's too long.");
    SecretIsHidden => "secret_is_hidden", "sentence", "A secret is hidden from the preview but will be sent.";
        "Something that looks like a password or key will be sent. It's only hidden here.".into();
    ReadsOnly { plugin: Thing => "plugin": plugin = cedar() }
        => "reads_only", "sentence", "The effect of a read-only tool.";
        format!("This tool reads data from {plugin} and changes nothing.");
    ChangesData { plugin: Thing => "plugin": plugin = cedar() }
        => "changes_data", "sentence", "The effect of a tool that changes data.";
        format!("This tool changes data in {plugin}.");
    MayChangeData { plugin: Thing => "plugin": plugin = cedar() }
        => "may_change_data", "sentence", "The service doesn't mark this tool, so nobody knows whether it changes data.";
        format!("{plugin} doesn't say whether this tool changes data.");
    CanDeleteData { plugin: Thing => "plugin": plugin = cedar() }
        => "can_delete_data", "sentence", "The effect of a tool that can delete data.";
        format!("This tool can delete or overwrite data in {plugin}. That can't always be undone.");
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
    EffectUnknown => "effect_unknown", "value", "The service doesn't say what the action does.";
        "Not known".into();
    EffectDeletes => "effect_deletes", "value", "The action can delete data.";
        "Can delete data".into();
    AllowOnce => "allow_once", "button", "Allow this call to run once.";
        "Allow once".into();
    DoNotAllow => "do_not_allow", "button", "Decline the request to run a tool.";
        "Don't allow".into();
    AlwaysAllowThis { fonso: Thing => "fonso": fonso = birch(), only_here: bool => "where": where_ = true }
        => "always_allow_this", "button", "Let the named Fonso use this tool without asking, whatever it sends.";
        format!("Always allow {fonso} to use this tool{}", here(*only_here));
    AlwaysAllowThisFonso { only_here: bool => "where": where_ = true }
        => "always_allow_this_fonso", "button", "Let the Fonso shown with the question use this tool without asking, whatever it sends.";
        format!("Always allow this Fonso to use this tool{}", here(*only_here));
    WillSend => "will_send", "label", "Heading above the tool arguments that will be sent.";
        "Will send".into();
    WhatItSends => "what_it_sends", "label", "Heading on an older call's arguments preview.";
        "What it sends".into();
    ToolInPlugin { tool: String => "tool": Name = tool_name(), plugin: Thing => "plugin": plugin = cedar() }
        => "tool_in_plugin", "label", "Heading above the arguments for a tool listed by its server.";
        format!("{tool} in {plugin}");
    PreviewIsCut { shown: u64 => "shown": Size = 81_920, total: u64 => "total": Size = 85_001 }
        => "preview_is_cut", "sentence", "Say that the preview is cut, and that the rest is sent, too.";
        format!("Not everything is shown here, only the first {} KB of {} KB. All of it is sent.", kilobytes(*shown), kilobytes(*total));
    UnseenCharacters => "unseen_characters", "sentence", "Explain why the preview shows codes rather than invisible characters.";
        "Characters that can't be seen are shown as codes, such as \\u202e.".into();
    SendsNothing => "sends_nothing", "sentence", "The tool sends no arguments.";
        "(nothing is sent)".into();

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
    AlwaysAllowEmails { fonso: Thing => "fonso": fonso = birch(), address: String => "address": Name = "cedar@example.com".into(), only_here: bool => "where": where_ = true }
        => "always_allow_emails", "button", "Let the named Fonso email this address without asking.";
        format!("Always allow {fonso} to email {address}{}", here(*only_here));
    AlwaysAllowThisFonsosEmails { address: String => "address": Name = "cedar@example.com".into(), only_here: bool => "where": where_ = true }
        => "always_allow_this_fonsos_emails", "button", "Let the Fonso shown with the question email this address without asking.";
        format!("Always allow this Fonso to email {address}{}", here(*only_here));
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
        format!("Tick the box for each permission; {service} might not do it for you");
    ChooseAllow => "choose_allow", "value", "Ask the reader to confirm the permissions on the sign-in page.";
        "Confirm it there".into();
    TickTheMissing { service: String => "service": Name = provider(), count: u64 => "count": Count = 2 }
        => "tick_the_missing", "value", "Explain how to grant the missing permissions on the service's sign-in page.";
        if *count == 1 { format!("Tick the missing permission; {service} might not do it for you") } else { format!("Tick the {count} missing permissions; {service} might not do it for you") };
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
        "\"Don't ask again\" counts for every Fonso. No Fonso sees the tools that need this then, until you turn asking on again on the plugin's page.".into();

    CallsService { host: String => "host": Name = "example.com".into() }
        => "calls_service", "label", "Name the remote service host used by the plugin.";
        format!("Connects to {host}");
    SignInWith { how: SignInHow => "how": sign_in = SignInHow::Oauth }
        => "sign_in_with", "sentence", "How the person connects the plugin to its service: by signing in on the service's page, with an API key, or not at all.";
        how.english().into();
    ServerToolsAskFirst => "server_tools_ask_first", "sentence", "After connecting, the service lists its tools; read-only tools don't ask first.";
        "Its tools are listed after you connect. Each one asks you first, unless the service says that it only reads.".into();
    ServerToolsWithExceptions { tools: Names => "tools": Names = Names::all(vec![tool_name()]) }
        => "server_tools_with_exceptions", "sentence", "The listed tools can make ordinary changes without asking first.";
        format!("Its tools are listed after you connect. Tools that change data ask you first. If the service says that they don't delete or overwrite anything, these don't ask: {}.", tools.listed());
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
        => "skill_has_scripts", "sentence", "One skill contains script files. A Fonso with the skill can run them.";
        format!("The skill \"{skill}\" includes script files. They don't run by themselves, but a Fonso can run them.");
    SkillsHaveScripts { skills: Names => "skills": Names = Names { shown: vec!["Cedar review".into(), "Birch review".into()], total: 4 } }
        => "skills_have_scripts", "sentence", "Several skills contain script files. A Fonso with the skills can run them.";
        format!("These skills include script files: {}. They don't run by themselves, but a Fonso can run them.", skills.listed());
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
    RowCanUsePlugin { plugin: Thing => "plugin": plugin = files() }
        => "row_can_use_plugin", "sentence", "The line below the name of a plugin the Fonso can use.";
        format!("Can use {plugin}.");
    RowTool { plugin: Thing => "plugin": plugin = files(), tool: String => "tool": Name = "Write note".into() }
        => "row_tool", "label", "The heading of a permission row.";
        format!("{plugin}: {tool}");
    RowAllTools { plugin: Thing => "plugin": plugin = files() }
        => "row_all_tools", "label", "The heading of a permission row.";
        format!("{plugin}: All tools");
    RowMayUseTool { who: Thing => "who": fonso = birch(), tool: String => "tool": Name = "Write note".into(), plugin: Thing => "plugin": plugin = files() }
        => "row_may_use_tool", "sentence", "The line below a tool on the Permissions page.";
        format!("{who} may use “{tool}” in {plugin} without asking");
    RowMayUseToolFor { who: Thing => "who": fonso = birch(), tool: String => "tool": Name = "Write note".into(), plugin: Thing => "plugin": plugin = files(), destination: RowDestination => "place": destination = RowDestination::Subdomains("example.com".into()) }
        => "row_may_use_tool_for", "sentence", "The line below a tool on the Permissions page.";
        format!("{who} may use “{tool}” in {plugin} without asking when the destination is {}", destination.one_of());
    RowMayUseAll { who: Thing => "who": fonso = birch(), plugin: Thing => "plugin": plugin = files() }
        => "row_may_use_all", "sentence", "The line below a tool on the Permissions page.";
        format!("{who} may use all tools in {plugin} without asking");
    RowMayUseAllFor { who: Thing => "who": fonso = birch(), plugin: Thing => "plugin": plugin = files(), destination: RowDestination => "place": destination = RowDestination::Subdomains("example.com".into()) }
        => "row_may_use_all_for", "sentence", "The line below a tool on the Permissions page.";
        format!("{who} may use all tools in {plugin} without asking when the destination is {}", destination.one_of());
    RowMayDo { who: Thing => "who": fonso = birch(), what: String => "what": Name = "send mail to".into(), destination: Option<RowDestination> => "place": optional_destination = Some(RowDestination::Exact("anna@example.com".into())) }
        => "row_may_do", "sentence", "The line below an action with wording from its reviewed plugin manifest.";
        format!("{who} may {what}{} without asking", row_action_destination(destination.as_ref()));
    RowMayNotUseTool { who: Thing => "who": fonso = birch(), tool: String => "tool": Name = "Write note".into(), plugin: Thing => "plugin": plugin = files() }
        => "row_may_not_use_tool", "sentence", "The line below a tool on the Permissions page.";
        format!("{who} may not use “{tool}” in {plugin}");
    RowMayNotUseToolFor { who: Thing => "who": fonso = birch(), tool: String => "tool": Name = "Write note".into(), plugin: Thing => "plugin": plugin = files(), destination: RowDestination => "place": destination = RowDestination::Subdomains("example.com".into()) }
        => "row_may_not_use_tool_for", "sentence", "The line below a tool on the Permissions page.";
        format!("{who} may not use “{tool}” in {plugin} when the destination is {}", destination.one_of());
    RowMayNotUseAll { who: Thing => "who": fonso = birch(), plugin: Thing => "plugin": plugin = files() }
        => "row_may_not_use_all", "sentence", "The line below a tool on the Permissions page.";
        format!("{who} may not use any tool in {plugin}");
    RowMayNotUseAllFor { who: Thing => "who": fonso = birch(), plugin: Thing => "plugin": plugin = files(), destination: RowDestination => "place": destination = RowDestination::Subdomains("example.com".into()) }
        => "row_may_not_use_all_for", "sentence", "The line below a tool on the Permissions page.";
        format!("{who} may not use any tool in {plugin} when the destination is {}", destination.one_of());
    RowMayNotDo { who: Thing => "who": fonso = birch(), what: String => "what": Name = "send mail to".into(), destination: Option<RowDestination> => "place": optional_destination = Some(RowDestination::Exact("anna@example.com".into())) }
        => "row_may_not_do", "sentence", "The line below an action with wording from its reviewed plugin manifest.";
        format!("{who} may not {what}{}", row_action_destination(destination.as_ref()));
    RowMayUseToolAny { tool: String => "tool": Name = "Write note".into(), plugin: Thing => "plugin": plugin = files() }
        => "row_may_use_tool_any", "sentence", "The line below a tool on the Permissions page.";
        format!("Any Fonso may use “{tool}” in {plugin} without asking");
    RowMayUseToolForAny { tool: String => "tool": Name = "Write note".into(), plugin: Thing => "plugin": plugin = files(), destination: RowDestination => "place": destination = RowDestination::Subdomains("example.com".into()) }
        => "row_may_use_tool_for_any", "sentence", "The line below a tool on the Permissions page.";
        format!("Any Fonso may use “{tool}” in {plugin} without asking when the destination is {}", destination.one_of());
    RowMayUseAllAny { plugin: Thing => "plugin": plugin = files() }
        => "row_may_use_all_any", "sentence", "The line below a tool on the Permissions page.";
        format!("Any Fonso may use all tools in {plugin} without asking");
    RowMayUseAllForAny { plugin: Thing => "plugin": plugin = files(), destination: RowDestination => "place": destination = RowDestination::Subdomains("example.com".into()) }
        => "row_may_use_all_for_any", "sentence", "The line below a tool on the Permissions page.";
        format!("Any Fonso may use all tools in {plugin} without asking when the destination is {}", destination.one_of());
    RowMayDoAny { what: String => "what": Name = "send mail to".into(), destination: Option<RowDestination> => "place": optional_destination = Some(RowDestination::Exact("anna@example.com".into())) }
        => "row_may_do_any", "sentence", "The line below an action with wording from its reviewed plugin manifest.";
        format!("Any Fonso may {what}{} without asking", row_action_destination(destination.as_ref()));
    RowMayNotUseToolAny { tool: String => "tool": Name = "Write note".into(), plugin: Thing => "plugin": plugin = files() }
        => "row_may_not_use_tool_any", "sentence", "The line below a tool on the Permissions page.";
        format!("No Fonso may use “{tool}” in {plugin}");
    RowMayNotUseToolForAny { tool: String => "tool": Name = "Write note".into(), plugin: Thing => "plugin": plugin = files(), destination: RowDestination => "place": destination = RowDestination::Subdomains("example.com".into()) }
        => "row_may_not_use_tool_for_any", "sentence", "The line below a tool on the Permissions page.";
        format!("No Fonso may use “{tool}” in {plugin} when the destination is {}", destination.one_of());
    RowMayNotUseAllAny { plugin: Thing => "plugin": plugin = files() }
        => "row_may_not_use_all_any", "sentence", "The line below a tool on the Permissions page.";
        format!("No Fonso may use any tool in {plugin}");
    RowMayNotUseAllForAny { plugin: Thing => "plugin": plugin = files(), destination: RowDestination => "place": destination = RowDestination::Subdomains("example.com".into()) }
        => "row_may_not_use_all_for_any", "sentence", "The line below a tool on the Permissions page.";
        format!("No Fonso may use any tool in {plugin} when the destination is {}", destination.one_of());
    RowMayNotDoAny { what: String => "what": Name = "send mail to".into(), destination: Option<RowDestination> => "place": optional_destination = Some(RowDestination::Exact("anna@example.com".into())) }
        => "row_may_not_do_any", "sentence", "The line below an action with wording from its reviewed plugin manifest.";
        format!("No Fonso may {what}{}", row_action_destination(destination.as_ref()));
    RowMayUseToolNoFonso { tool: String => "tool": Name = "Write note".into(), plugin: Thing => "plugin": plugin = files() }
        => "row_may_use_tool_no_fonso", "sentence", "The line below a tool on the Permissions page.";
        format!("Tool calls without a Fonso may use “{tool}” in {plugin} without asking");
    RowMayUseToolForNoFonso { tool: String => "tool": Name = "Write note".into(), plugin: Thing => "plugin": plugin = files(), destination: RowDestination => "place": destination = RowDestination::Subdomains("example.com".into()) }
        => "row_may_use_tool_for_no_fonso", "sentence", "The line below a tool on the Permissions page.";
        format!("Tool calls without a Fonso may use “{tool}” in {plugin} without asking when the destination is {}", destination.one_of());
    RowMayUseAllNoFonso { plugin: Thing => "plugin": plugin = files() }
        => "row_may_use_all_no_fonso", "sentence", "The line below a tool on the Permissions page.";
        format!("Tool calls without a Fonso may use all tools in {plugin} without asking");
    RowMayUseAllForNoFonso { plugin: Thing => "plugin": plugin = files(), destination: RowDestination => "place": destination = RowDestination::Subdomains("example.com".into()) }
        => "row_may_use_all_for_no_fonso", "sentence", "The line below a tool on the Permissions page.";
        format!("Tool calls without a Fonso may use all tools in {plugin} without asking when the destination is {}", destination.one_of());
    RowMayDoNoFonso { what: String => "what": Name = "send mail to".into(), destination: Option<RowDestination> => "place": optional_destination = Some(RowDestination::Exact("anna@example.com".into())) }
        => "row_may_do_no_fonso", "sentence", "The line below an action with wording from its reviewed plugin manifest.";
        format!("Tool calls without a Fonso may {what}{} without asking", row_action_destination(destination.as_ref()));
    RowMayNotUseToolNoFonso { tool: String => "tool": Name = "Write note".into(), plugin: Thing => "plugin": plugin = files() }
        => "row_may_not_use_tool_no_fonso", "sentence", "The line below a tool on the Permissions page.";
        format!("Tool calls without a Fonso may not use “{tool}” in {plugin}");
    RowMayNotUseToolForNoFonso { tool: String => "tool": Name = "Write note".into(), plugin: Thing => "plugin": plugin = files(), destination: RowDestination => "place": destination = RowDestination::Subdomains("example.com".into()) }
        => "row_may_not_use_tool_for_no_fonso", "sentence", "The line below a tool on the Permissions page.";
        format!("Tool calls without a Fonso may not use “{tool}” in {plugin} when the destination is {}", destination.one_of());
    RowMayNotUseAllNoFonso { plugin: Thing => "plugin": plugin = files() }
        => "row_may_not_use_all_no_fonso", "sentence", "The line below a tool on the Permissions page.";
        format!("Tool calls without a Fonso may not use any tool in {plugin}");
    RowMayNotUseAllForNoFonso { plugin: Thing => "plugin": plugin = files(), destination: RowDestination => "place": destination = RowDestination::Subdomains("example.com".into()) }
        => "row_may_not_use_all_for_no_fonso", "sentence", "The line below a tool on the Permissions page.";
        format!("Tool calls without a Fonso may not use any tool in {plugin} when the destination is {}", destination.one_of());
    RowMayNotDoNoFonso { what: String => "what": Name = "send mail to".into(), destination: Option<RowDestination> => "place": optional_destination = Some(RowDestination::Exact("anna@example.com".into())) }
        => "row_may_not_do_no_fonso", "sentence", "The line below an action with wording from its reviewed plugin manifest.";
        format!("Tool calls without a Fonso may not {what}{}", row_action_destination(destination.as_ref()));
    RowMayEmail { who: Thing => "who": fonso = birch(), from: String => "from": Name = "me@example.com".into(), recipients: crate::email::Recipients => "place": recipient = crate::email::Recipients::Domain("example.com".into()) }
        => "row_may_email", "sentence", "The line below a mail permission. The address, domain, or any recipient is the destination.";
        format!("{who} may send email from {from} to {} without asking", recipients.label());
    RowMayNotEmail { who: Thing => "who": fonso = birch(), from: String => "from": Name = "me@example.com".into(), recipients: crate::email::Recipients => "place": recipient = crate::email::Recipients::Domain("example.com".into()) }
        => "row_may_not_email", "sentence", "The line below a mail permission. The address, domain, or any recipient is the destination.";
        format!("{who} may not send email from {from} to {}", recipients.label());
    RowConnections { label: String => "label": Name = "github".into() }
        => "row_connections", "label", "The heading of a grant across connections with the same label.";
        format!("{label} connections");
    RowLabelUse { actions: u64 => "actions": Count = 6, connections: u64 => "connections": Count = 5 }
        => "row_label_use", "sentence", "The line below a label grant that allows calls.";
        format!("Can use {actions} {} on {connections} {}.", plural(*actions, "action", "actions"), plural(*connections, "connection", "connections"));
    RowLabelCheck { connections: u64 => "connections": Count = 2 }
        => "row_label_check", "sentence", "The line below a label grant that allows checking for changes.";
        format!("Can check {connections} {} for changes.", plural(*connections, "connection", "connections"));
    RowLabelEvents { connections: u64 => "connections": Count = 2 }
        => "row_label_events", "sentence", "The line below a label grant that allows reading events.";
        format!("Can read what happened on {connections} {}.", plural(*connections, "connection", "connections"));
    RowWebSearch
        => "row_web_search", "label", "The heading of a search permission.";
        "Web search".into();
    RowCodeSearch
        => "row_code_search", "label", "The heading of a search permission.";
        "GitHub code search".into();
    RowCanSearchWeb
        => "row_can_search_web", "sentence", "The line of a search permission.";
        "Can search the web.".into();
    RowCanSearchCode
        => "row_can_search_code", "sentence", "The line of a search permission.";
        "Can search public code on GitHub.".into();
    RowPairedSearchWeb
        => "row_paired_search_web", "sentence", "The line under the search name, saying what a Fonso on another of the person's computers may do.";
        "search the web".into();
    RowPairedSearchCode
        => "row_paired_search_code", "sentence", "The line under the search name, saying what a Fonso on another of the person's computers may do.";
        "search public code".into();
    RowPairedRead { plugin: Thing => "plugin": plugin = files() }
        => "row_paired_read", "sentence", "The line under the plugin name, saying what a Fonso on another of the person's computers may do.";
        format!("read from {plugin}");
    RowPairedChange { plugin: Thing => "plugin": plugin = files() }
        => "row_paired_change", "sentence", "The line under the plugin name, saying what a Fonso on another of the person's computers may do.";
        format!("make changes in {plugin}");
    RowPairedNeverSearchWeb
        => "row_paired_never_search_web", "sentence", "The line under the search name, saying what a Fonso on another of the person's computers may never do.";
        "May never search the web".into();
    RowPairedNeverSearchCode
        => "row_paired_never_search_code", "sentence", "The line under the search name, saying what a Fonso on another of the person's computers may never do.";
        "May never search public code".into();
    RowPairedNeverRead { plugin: Thing => "plugin": plugin = files() }
        => "row_paired_never_read", "sentence", "The line under the plugin name, saying what a Fonso on another of the person's computers may never do.";
        format!("May never read from {plugin}");
    RowPairedNeverChange { plugin: Thing => "plugin": plugin = files() }
        => "row_paired_never_change", "sentence", "The line under the plugin name, saying what a Fonso on another of the person's computers may never do.";
        format!("May never make changes in {plugin}");
    RowBotSpeakHeading { bot: String => "bot": Name = "speak-bot[bot]".into() }
        => "row_bot_speak_heading", "label", "The heading of a GitHub bot permission.";
        format!("Speak as {bot}");
    RowBotSpeak { bot: String => "bot": Name = "speak-bot[bot]".into() }
        => "row_bot_speak", "sentence", "The line below a GitHub bot permission.";
        format!("{bot} can comment, review, react, edit, close and reopen issues and pull requests. It has no repository at the moment.");
    RowBotSpeakOnHeading { bot: String => "bot": Name = "speak-bot[bot]".into(), repositories: Names => "repositories": Names = Names::all(vec!["cedar/files".into(), "birch/mail".into()]) }
        => "row_bot_speak_on_heading", "label", "The heading of a GitHub bot permission.";
        format!("Speak as {bot} on {}", repositories.listed());
    RowBotSpeakOn { bot: String => "bot": Name = "speak-bot[bot]".into(), repositories: Names => "repositories": Names = Names::all(vec!["cedar/files".into(), "birch/mail".into()]) }
        => "row_bot_speak_on", "sentence", "The line below a GitHub bot permission.";
        format!("{bot} can comment, review, react, edit, close and reopen issues and pull requests on {}.", repositories.listed());
    RowBotIssuesHeading { bot: String => "bot": Name = "speak-bot[bot]".into() }
        => "row_bot_issues_heading", "label", "The heading of a GitHub bot permission.";
        format!("Create issues as {bot}");
    RowBotIssues { bot: String => "bot": Name = "speak-bot[bot]".into() }
        => "row_bot_issues", "sentence", "The line below a GitHub bot permission.";
        format!("{bot} can open new issues. It has no repository at the moment.");
    RowBotIssuesOn { bot: String => "bot": Name = "speak-bot[bot]".into(), repositories: Names => "repositories": Names = Names::all(vec!["cedar/files".into(), "birch/mail".into()]) }
        => "row_bot_issues_on", "sentence", "The line below a GitHub bot permission.";
        format!("{bot} can open new issues on {}.", repositories.listed());
    RowBotPullRequestsHeading { bot: String => "bot": Name = "speak-bot[bot]".into() }
        => "row_bot_pull_requests_heading", "label", "The heading of a GitHub bot permission.";
        format!("Create pull requests as {bot}");
    RowBotPullRequests { bot: String => "bot": Name = "speak-bot[bot]".into() }
        => "row_bot_pull_requests", "sentence", "The line below a GitHub bot permission.";
        format!("{bot} can open new pull requests. It has no repository at the moment.");
    RowBotPullRequestsOn { bot: String => "bot": Name = "speak-bot[bot]".into(), repositories: Names => "repositories": Names = Names::all(vec!["cedar/files".into(), "birch/mail".into()]) }
        => "row_bot_pull_requests_on", "sentence", "The line below a GitHub bot permission.";
        format!("{bot} can open new pull requests on {}.", repositories.listed());
    RowBotDefault { bot: String => "bot": Name = "speak-bot[bot]".into() }
        => "row_bot_default", "sentence", "The line for the bot that reads and reacts for Automations.";
        format!("Can read issues and comments, and add reactions, as {bot}");
    RowCatchingUp
        => "row_catching_up", "sentence", "Why a shared permission does not count yet.";
        "Doesn't count yet: this computer is still catching up with your other computers. Until then, you're asked.".into();
}

fn row_action_destination(destination: Option<&RowDestination>) -> String {
    destination.map_or_else(String::new, |destination| format!(" {destination}"))
}

fn plural(count: u64, one: &'static str, other: &'static str) -> &'static str {
    if count == 1 {
        one
    } else {
        other
    }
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
        pub(in crate::card_words) fn files() -> Thing {
            Thing::new("files", "Files")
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
            AlwaysAllowThis { .. }
            | AlwaysAllowThisFonso { .. }
            | AlwaysAllowEmails { .. }
            | AlwaysAllowThisFonsosEmails { .. } => [false, true]
                .into_iter()
                .map(|here| {
                    let mut variant = phrase.clone();
                    match &mut variant {
                        AlwaysAllowThis { only_here, .. }
                        | AlwaysAllowThisFonso { only_here }
                        | AlwaysAllowEmails { only_here, .. }
                        | AlwaysAllowThisFonsosEmails { only_here, .. } => *only_here = here,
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
                .collect(),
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
            SignInWith { .. } => [SignInHow::Oauth, SignInHow::ApiKey, SignInHow::None]
                .into_iter()
                .map(|how| (format!("`how` = `{}`", how.code()), SignInWith { how }))
                .collect(),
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
                    format!("{} KB", kilobytes(bytes))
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
                        ("place", Value::String(_)) => vec![],
                        ("how", Value::String(word)) if word == "tick" => vec!["ticked".into()],
                        ("how", Value::String(word)) if word == "oauth" => {
                            vec![SignInHow::Oauth.english().into()]
                        }
                        ("shown" | "total", Value::Integer(bytes)) => {
                            vec![format!("{} KB", kilobytes(*bytes))]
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
            DEFINITIONS.iter().map(|def| def.code.to_string()).collect()
        );
    }
}
