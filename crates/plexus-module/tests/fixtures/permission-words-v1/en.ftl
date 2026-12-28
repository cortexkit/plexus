# English for the Service Connections rows on the Permissions page.
# Thing values use their display name or id, quote values use their text,
# and the repository list is joined before it is passed to the message.
# For a reviewed action without a destination, pass an empty place string.

row_can_use_plugin = Can use { $plugin }.

row_tool = { $plugin }: { $tool }

row_all_tools = { $plugin }: All tools

row_may_use_tool = { $who } may use “{ $tool }” in { $plugin } without asking

row_may_use_tool_for = { $who } may use “{ $tool }” in { $plugin } without asking when the destination is { $place ->
    *[exact] { $address }
     [subdomains] { $address } or one of its subdomains
     [everyone_at] anyone at { $address }
    }

row_may_use_all = { $who } may use all tools in { $plugin } without asking

row_may_use_all_for = { $who } may use all tools in { $plugin } without asking when the destination is { $place ->
    *[exact] { $address }
     [subdomains] { $address } or one of its subdomains
     [everyone_at] anyone at { $address }
    }

row_may_do = { $place ->
     [exact] { $who } may { $what } { $address } without asking
     [subdomains] { $who } may { $what } { $address } and its subdomains without asking
     [everyone_at] { $who } may { $what } anyone at { $address } without asking
    *[other] { $who } may { $what } without asking
    }

row_may_not_use_tool = { $who } may not use “{ $tool }” in { $plugin }

row_may_not_use_tool_for = { $who } may not use “{ $tool }” in { $plugin } when the destination is { $place ->
    *[exact] { $address }
     [subdomains] { $address } or one of its subdomains
     [everyone_at] anyone at { $address }
    }

row_may_not_use_all = { $who } may not use any tool in { $plugin }

row_may_not_use_all_for = { $who } may not use any tool in { $plugin } when the destination is { $place ->
    *[exact] { $address }
     [subdomains] { $address } or one of its subdomains
     [everyone_at] anyone at { $address }
    }

row_may_not_do = { $place ->
     [exact] { $who } may not { $what } { $address }
     [subdomains] { $who } may not { $what } { $address } and its subdomains
     [everyone_at] { $who } may not { $what } anyone at { $address }
    *[other] { $who } may not { $what }
    }

row_may_use_tool_any = Any Fonso may use “{ $tool }” in { $plugin } without asking

row_may_use_tool_for_any = Any Fonso may use “{ $tool }” in { $plugin } without asking when the destination is { $place ->
    *[exact] { $address }
     [subdomains] { $address } or one of its subdomains
     [everyone_at] anyone at { $address }
    }

row_may_use_all_any = Any Fonso may use all tools in { $plugin } without asking

row_may_use_all_for_any = Any Fonso may use all tools in { $plugin } without asking when the destination is { $place ->
    *[exact] { $address }
     [subdomains] { $address } or one of its subdomains
     [everyone_at] anyone at { $address }
    }

row_may_do_any = { $place ->
     [exact] Any Fonso may { $what } { $address } without asking
     [subdomains] Any Fonso may { $what } { $address } and its subdomains without asking
     [everyone_at] Any Fonso may { $what } anyone at { $address } without asking
    *[other] Any Fonso may { $what } without asking
    }

row_may_not_use_tool_any = No Fonso may use “{ $tool }” in { $plugin }

row_may_not_use_tool_for_any = No Fonso may use “{ $tool }” in { $plugin } when the destination is { $place ->
    *[exact] { $address }
     [subdomains] { $address } or one of its subdomains
     [everyone_at] anyone at { $address }
    }

row_may_not_use_all_any = No Fonso may use any tool in { $plugin }

row_may_not_use_all_for_any = No Fonso may use any tool in { $plugin } when the destination is { $place ->
    *[exact] { $address }
     [subdomains] { $address } or one of its subdomains
     [everyone_at] anyone at { $address }
    }

row_may_not_do_any = { $place ->
     [exact] No Fonso may { $what } { $address }
     [subdomains] No Fonso may { $what } { $address } and its subdomains
     [everyone_at] No Fonso may { $what } anyone at { $address }
    *[other] No Fonso may { $what }
    }

row_may_use_tool_no_fonso = Tool calls without a Fonso may use “{ $tool }” in { $plugin } without asking

row_may_use_tool_for_no_fonso = Tool calls without a Fonso may use “{ $tool }” in { $plugin } without asking when the destination is { $place ->
    *[exact] { $address }
     [subdomains] { $address } or one of its subdomains
     [everyone_at] anyone at { $address }
    }

row_may_use_all_no_fonso = Tool calls without a Fonso may use all tools in { $plugin } without asking

row_may_use_all_for_no_fonso = Tool calls without a Fonso may use all tools in { $plugin } without asking when the destination is { $place ->
    *[exact] { $address }
     [subdomains] { $address } or one of its subdomains
     [everyone_at] anyone at { $address }
    }

row_may_do_no_fonso = { $place ->
     [exact] Tool calls without a Fonso may { $what } { $address } without asking
     [subdomains] Tool calls without a Fonso may { $what } { $address } and its subdomains without asking
     [everyone_at] Tool calls without a Fonso may { $what } anyone at { $address } without asking
    *[other] Tool calls without a Fonso may { $what } without asking
    }

row_may_not_use_tool_no_fonso = Tool calls without a Fonso may not use “{ $tool }” in { $plugin }

row_may_not_use_tool_for_no_fonso = Tool calls without a Fonso may not use “{ $tool }” in { $plugin } when the destination is { $place ->
    *[exact] { $address }
     [subdomains] { $address } or one of its subdomains
     [everyone_at] anyone at { $address }
    }

row_may_not_use_all_no_fonso = Tool calls without a Fonso may not use any tool in { $plugin }

row_may_not_use_all_for_no_fonso = Tool calls without a Fonso may not use any tool in { $plugin } when the destination is { $place ->
    *[exact] { $address }
     [subdomains] { $address } or one of its subdomains
     [everyone_at] anyone at { $address }
    }

row_may_not_do_no_fonso = { $place ->
     [exact] Tool calls without a Fonso may not { $what } { $address }
     [subdomains] Tool calls without a Fonso may not { $what } { $address } and its subdomains
     [everyone_at] Tool calls without a Fonso may not { $what } anyone at { $address }
    *[other] Tool calls without a Fonso may not { $what }
    }

row_may_email = { $who } may send email from { $from } to { $place ->
     [exact] { $address }
     [everyone_at] anyone at { $address }
    *[anyone] anyone
    } without asking

row_may_not_email = { $who } may not send email from { $from } to { $place ->
     [exact] { $address }
     [everyone_at] anyone at { $address }
    *[anyone] anyone
    }

row_connections = { $label } connections

row_label_use = Can use { $actions } { $actions ->
     [one] action
    *[other] actions
    } on { $connections } { $connections ->
     [one] connection
    *[other] connections
    }.

row_label_check = Can check { $connections } { $connections ->
     [one] connection
    *[other] connections
    } for changes.

row_label_events = Can read what happened on { $connections } { $connections ->
     [one] connection
    *[other] connections
    }.

row_web_search = Web search

row_code_search = GitHub code search

row_can_search_web = Can search the web.

row_can_search_code = Can search public code on GitHub.

row_paired_search_web = search the web

row_paired_search_code = search public code

row_paired_read = read from { $plugin }

row_paired_change = make changes in { $plugin }

row_paired_never_search_web = May never search the web

row_paired_never_search_code = May never search public code

row_paired_never_read = May never read from { $plugin }

row_paired_never_change = May never make changes in { $plugin }

row_bot_speak_heading = Speak as { $bot }

row_bot_speak_on_heading = Speak as { $bot } on { $repositories }

row_bot_speak = { $bot } can comment, review, react, edit, close and reopen issues and pull requests. It has no repository at the moment.

row_bot_speak_on = { $bot } can comment, review, react, edit, close and reopen issues and pull requests on { $repositories }.

row_bot_issues_heading = Create issues as { $bot }

row_bot_issues = { $bot } can open new issues. It has no repository at the moment.

row_bot_issues_on = { $bot } can open new issues on { $repositories }.

row_bot_pull_requests_heading = Create pull requests as { $bot }

row_bot_pull_requests = { $bot } can open new pull requests. It has no repository at the moment.

row_bot_pull_requests_on = { $bot } can open new pull requests on { $repositories }.

row_bot_default = Can read issues and comments, and add reactions, as { $bot }

row_catching_up = Doesn't count yet: this computer is still catching up with your other computers. Until then, you're asked.
