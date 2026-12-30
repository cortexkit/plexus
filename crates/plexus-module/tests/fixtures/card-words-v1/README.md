# Approval card words

`cards.json` holds `consent.request` bodies and Catalog install-check replies.

Regenerate with `PLEXUS_REGENERATE_CARD_WORDS=1 cargo test --locked -p plexus-module --features plexus-module/test-support capture_card_words`.

List placeholders stand for the full list, including quotes around each permission name. Sizes are rounded up to KiB.

| Code | `as` | When | English |
|---|---|---|---|
| `tool_on_plugin` | `title` |  | {tool} on {plugin} |
| `allow_tool_once` | `sentence` |  | Allow {tool} to run once on {plugin} with what is shown here? |
| `allow_tool_once_cut` | `sentence` |  | Allow {tool} to run once on {plugin}? Not everything that will be sent is shown here, because it's too long. |
| `secret_is_hidden` | `sentence` |  | Something that looks like a password or key will be sent. It's only hidden here. |
| `reads_only` | `sentence` |  | This tool reads data from {plugin} and changes nothing. |
| `changes_data` | `sentence` |  | This tool changes data in {plugin}. |
| `may_change_data` | `sentence` |  | {plugin} doesn't say whether this tool changes data. |
| `can_delete_data` | `sentence` |  | This tool can delete or overwrite data in {plugin}. That can't always be undone. |
| `service_asks_too` | `sentence` |  | {plugin} asks for your confirmation before it answers this. |
| `action` | `label` |  | Action |
| `use_plugin_for` | `value` |  | use “{plugin}” for {tool} |
| `effect` | `label` |  | Effect |
| `effect_reads` | `value` |  | Reads only |
| `effect_changes` | `value` |  | Changes data |
| `effect_unknown` | `value` |  | Not known |
| `effect_deletes` | `value` |  | Can delete data |
| `allow_once` | `button` |  | Allow once |
| `do_not_allow` | `button` |  | Don't allow |
| `always_allow_this` | `button` | no `where` | Always allow {fonso} to use this tool |
| `always_allow_this` | `button` | `where` = `this_computer` | Always allow {fonso} to use this tool on this computer |
| `always_allow_this_fonso` | `button` | no `where` | Always allow this Fonso to use this tool |
| `always_allow_this_fonso` | `button` | `where` = `this_computer` | Always allow this Fonso to use this tool on this computer |
| `will_send` | `label` |  | Will send |
| `what_it_sends` | `label` |  | What it sends |
| `tool_in_plugin` | `label` |  | {tool} in {plugin} |
| `preview_is_cut` | `sentence` |  | Not everything is shown here, only the first {shown} of {total}. All of it is sent. |
| `unseen_characters` | `sentence` |  | Characters that can't be seen are shown as codes, such as \u202e. |
| `sends_nothing` | `sentence` |  | (nothing is sent) |
| `send_email_with` | `title` |  | Send email with {plugin} |
| `send_this_email_with` | `sentence` |  | Send this email with {plugin}? |
| `send` | `button` |  | Send |
| `do_not_send` | `button` |  | Don't send |
| `always_allow_emails` | `button` | no `where` | Always allow {fonso} to email {address} |
| `always_allow_emails` | `button` | `where` = `this_computer` | Always allow {fonso} to email {address} on this computer |
| `always_allow_this_fonsos_emails` | `button` | no `where` | Always allow this Fonso to email {address} |
| `always_allow_this_fonsos_emails` | `button` | `where` = `this_computer` | Always allow this Fonso to email {address} on this computer |
| `signature` | `label` |  | Signature |
| `none_added` | `value` |  | None added |
| `email` | `label` |  | Email |
| `needs_more_access` | `title` |  | {plugin} needs more access |
| `needs_permission_at` | `title` |  | {plugin} needs permission at {service} |
| `needs_another_permission` | `title` |  | {plugin} needs another permission |
| `wants_to_use_tool` | `sentence` |  | {fonso} wants to use “{tool}” in {plugin}. |
| `a_fonso_wants_tool` | `sentence` |  | A Fonso wants to use “{tool}” in {plugin}. |
| `a_fonso_wants_plugin` | `sentence` |  | A Fonso wants to use {plugin}. |
| `sign_in_lacks_it` | `sentence` |  | The sign-in doesn't allow that yet. |
| `your_sign_in_lacks_it` | `sentence` |  | Your {service} sign-in doesn't allow that yet. |
| `signed_in_without` | `sentence` |  | You signed in at {service}, but this isn't ticked there yet: {missing}. |
| `signed_in_without_permissions` | `sentence` | `how` = `tick` | You signed in at {service}, but this isn't ticked there yet: {permissions}. |
| `signed_in_without_permissions` | `sentence` | `how` = `allow` | You signed in at {service}, but this isn't allowed there yet: {permissions}. |
| `you_decide_there` | `sentence` |  | You decide on {service}'s own page, and only there a permission is added. |
| `missing` | `label` |  | Missing |
| `and_more` | `value` |  | and {count} more |
| `missing_permissions` | `value` |  | {permissions} |
| `counts_for` | `label` |  | Counts for |
| `every_fonso_with` | `value` |  | Every Fonso that may use {plugin} |
| `on_that_page` | `label` |  | On that page |
| `tick_each_box` | `value` |  | Tick the box for each permission; {service} might not do it for you |
| `choose_allow` | `value` |  | Confirm it there |
| `tick_the_missing` | `value` | `count` = 1 | Tick the missing permission; {service} might not do it for you |
| `tick_the_missing` | `value` | `count` > 1 | Tick the {count} missing permissions; {service} might not do it for you |
| `tick_again` | `value` |  | Tick “{missing}”, and again what you allowed before. The page may not remember it. |
| `tick_all_again` | `value` |  | Tick what is missing, and again what you allowed before. The page may not remember it. |
| `also_waiting` | `label` |  | Also waiting |
| `waiting_fonsos` | `value` |  | {fonsos} |
| `waiting_count` | `value` | `count` = 1 | {count} Fonso |
| `waiting_count` | `value` | `count` > 1 | {count} Fonsos |
| `add_permission` | `button` |  | Add permission… |
| `add_access` | `button` |  | Add access… |
| `not_now` | `button` |  | Not now |
| `do_not_ask_again` | `button` |  | Don't ask again |
| `after_do_not_ask` | `sentence` |  | "Don't ask again" counts for every Fonso. No Fonso sees the tools that need this then, until you turn asking on again on the plugin's page. |
| `calls_service` | `label` |  | Connects to {host} |
| `sign_in_with` | `sentence` | `how` = `oauth` | You sign in on the service's own page |
| `sign_in_with` | `sentence` | `how` = `api_key` | Needs an API key of yours |
| `sign_in_with` | `sentence` | `how` = `none` | Needs no sign-in |
| `server_tools_ask_first` | `sentence` |  | Its tools are listed after you connect. Each one asks you first, unless the service says that it only reads. |
| `server_tools_with_exceptions` | `sentence` |  | Its tools are listed after you connect. Tools that change data ask you first. If the service says that they don't delete or overwrite anything, these don't ask: {tools}. |
| `sign_in_access` | `label` |  | Sign-in access: {permissions} |
| `sign_in_access_names` | `label` |  | Sign-in access: {names} |
| `already_installed` | `sentence` |  | {plugin}: already installed, unchanged. |
| `no_service_connection` | `sentence` |  | Adds no service connection. |
| `skill_has_scripts` | `sentence` |  | The skill "{skill}" includes script files. They don't run by themselves, but a Fonso can run them. |
| `skills_have_scripts` | `sentence` |  | These skills include script files: {skills}. They don't run by themselves, but a Fonso can run them. |
| `which_fonsos_may_use` | `label` |  | Which Fonsos may use {plugins}? |
| `which_fonsos_after_update` | `label` |  | Which Fonsos may use {plugins} after this update? Access ends for anyone not picked. |
| `more_fonsos_may_use` | `label` |  | Give more Fonsos access to {plugin}? |
| `keep_their_access` | `sentence` |  | Fonsos that already use it keep their access. |
