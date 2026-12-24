# Service Connections

Service Connections (module id `plexus`) lets your Fonsos, the AI agents in CortexKit, use outside services, such as GitHub, web search, Linear and Notion, without ever holding a password, key or token. Fonsos ask Service Connections to do something; it checks that the Fonso is allowed to, gets the credential from the Credential Vault for that one request, sends it, and records what happened. Your keys never reach a Fonso.

## What it does

- **Web and GitHub code search for Fonsos.** Fonsos use `web_search` to search the public web through the providers you have connected (for example Exa, Brave, Tavily or Kagi), and `github_code_search` to search public code on GitHub. AI Model Routing picks which connected provider answers each web search.
- **One GitHub bot per Fonso.** Each Fonso can have its own GitHub App bot. Through Service Connections the bot comments, opens and updates pull requests, closes issues, adds reactions and reads CI results, only on the repositories you bound to that Fonso and only within the permissions you approved.
- **Outside services as tools.** Install a plugin from the Catalog, for example for Linear, Notion, Sentry or Google Calendar, or add your own MCP server. You choose which Fonsos can use it.
- **Notices from GitHub.** With a read-only GitHub key of yours, Service Connections watches the GitHub repositories of your projects. Your Fonsos and their automations hear about new issues, comments, pull requests, reviews, releases and failed builds.
- **Approvals for risky actions.** An action you set to "ask first" shows an approval card in the Alfonso apps before it runs.
- **Services for your other computers.** With your permission, Fonsos on another of your computers can use this computer's connected services.

Agent Coordination, Model Runner, Third-Party Harnesses and Automations call it for their Fonsos. It uses the Credential Vault for credentials, Agents and Projects for which repositories belong to which Fonso, Approvals for approval cards, AI Model Routing for choosing search providers, and Automations for which projects an automation may reach.

## How to use it

Most of it works without any steps once it is installed.

- **Install:** `ck setup` installs Service Connections, its operator tool `ck-plexus-admin`, and the reviewed service catalog.
- **Search public GitHub code:** works from the start, without a key.
- **Connect a service with a plugin:** open the Catalog in Alfonso on your computer and choose the plugin. Pick the Fonsos that can use it, sign in to the service, and press Install. You can also sign in after the install. The plugin's tools then work in those Fonsos' code programs. You can turn a plugin on or off for a Fonso at any time.
- **Give a service more access when a Fonso needs it:** you can sign in with few permissions. If a Fonso then needs one that is missing, you get one card for that service. "Add access…" opens the service's own page, where you tick the permission; the card closes by itself when it's there, and the Fonso is told. "Not now" keeps the same request away for a day. "Don't ask again" counts for every Fonso until you turn it on again on the plugin's page. Sentry, Neon and Hugging Face leave out tools that you didn't allow. A Fonso sees these, too, marked as needing more access, and using one brings the same card. It names what to tick in the words of the service's page. Tick again what you allowed before, because that page may not remember it.
- **Add your own MCP server:** press "Install MCP server…" in the Catalog and give its address or, for a server that runs on your computer, its command. You verify it's you before it is added.
- **Add a web search provider:** store the provider's API key in Alfonso under "Sign-ins & keys" with "Add a sign-in or a key…", or use `ck auth login`. Service Connections connects it on its own and adds it to the providers Fonsos can search with.
- **Hear about your GitHub repositories:** add a GitHub key once, see [Notices from GitHub](#notices-from-github). No bot is needed for that.
- **Give a Fonso a GitHub bot,** so that it can write on GitHub under its own name: create the bot's GitHub App with `ck auth github-app create`. Service Connections picks it up on its own. The bot starts without any permission. One card then asks you for all the repositories that its App can see on GitHub, and your approval works at once. If you gave the App access to all repositories, the card names only those of the Fonso's own projects. Archived repositories are left out.
- **Connect a service that has no plugin:** the reviewed service catalog also has services with a plain API. Use `ck plexus-admin add-write-connection` (actions that change things) or `ck plexus-admin add-poll-connection` (watching for events). Each previews what it would do by default and asks you once to verify it's you on this computer before it changes anything.
- **See and remove permissions:** the Permissions page in the Alfonso apps lists what each Fonso and module may do. Built-in search is one `web-search` row per module, covering current and future eligible providers. Automations gets three `github` rows for polling, reading CI details and consuming events on labeled connections, plus one row per bot for issue and comment reads and reactions. The bot permission doesn't bind a repository or grant a Fonso permission to react. Removed defaults stay removed across restarts and store restores. Separate permissions you explicitly grant can still apply.

### Notices from GitHub

1. Open [GitHub's form for a new key](https://github.com/settings/personal-access-tokens/new?name=CortexKit&description=Read-only+access+for+CortexKit&issues=read&pull_requests=read&contents=read&actions=read&expires_in=365). The name and the read-only permissions are already filled in. Under "Repository access", choose the repositories that your Fonsos may hear about. For the repositories of an organization, choose it as "Resource owner" first. Then generate the key and copy it.
2. In Alfonso, open "Sign-ins & keys", press "Add a sign-in or a key…", choose GitHub and paste the key. In a terminal, `ck auth login --provider github` does the same. Service Connections then watches the GitHub repositories of your projects on its own.
3. Tell your Fonso: "Watch our GitHub repository." From then on it hears what happens there.

Good to know:

- **Which repositories:** a project's repository is the one that `origin` in its folder points to. A Fonso hears only about the repositories of its own projects, and only if your key can read them. If two projects have a folder of the same repository, neither hears about it; `ck health plexus` names it.
- **How fast:** Service Connections asks GitHub every few minutes, and for new releases every half hour.
- **Not recognized yet:** a repository whose `origin` contains a name, such as `https://name@github.com/owner/repo.git`, or uses an SSH name from your `~/.ssh/config`. Change it to `https://github.com/owner/repo.git` or `git@github.com:owner/repo.git` with `git remote set-url origin …`.
- **One key** covers one person or one organization.
- **Builds:** you hear about GitHub Actions. Such a key can't see the checks of other build services.
- **After a year the key ends.** "Sign-ins & keys" then says that GitHub needs a new sign-in. Make a new key and replace the old one; everything continues by itself.
- **A repository is missing?** `ck health plexus` names the repositories that your key can't read. Open the key on GitHub, add them under "Repository access" and save; Service Connections notices it within the hour, without a new key. The same goes for a permission that the key lacks, for example "Pull requests".
- **Several computers:** one of them watches GitHub for all of them, also for projects whose folder is only on another one.
- **To stop it,** remove the key. If you removed only one of the GitHub connections and want it back, remove the key and add it again.

## Features

Service Connections works the same way on macOS, Linux and Windows. The differences are how its files are protected (see Security) and which release targets are published for your system.

Each downloadable program ZIP includes `THIRD-PARTY-NOTICES.md`. The separate catalog ZIP contains the reviewed service manifests and Plexus's license.

- Connected service types: REST APIs and remote MCP servers, each described by a reviewed catalog file.
- Plugin tools: turn on a plugin for a Fonso to make its tools available in that Fonso's code programs, without editing a tool plan. That Fonso's automations can also use the plugin's read-only tools; anything that changes data, or asks for approval, stays out of automations. Plugin tools are not direct tools. Turning a plugin on does not approve any call that needs its own approval.
- Search: 14 web search providers, plus public code search.
- GitHub: per-Fonso bots with per-request keys narrowed to one repository and one permission set, merge queue support for bots' own pull requests, and issue, pull request, review and CI events.
- Probes: small author-written scripts that check a service for a condition, run in a sandbox.

## Security

- **Credentials stay in the vault.** Service Connections stores only references to vault entries. It fetches a credential for one outgoing request and never returns it, logs it or shows it to a Fonso. A tool call that contains something that looks like a credential is refused.
- **Who is asking comes from the CortexKit service.** The calling Fonso and module are taken only from its record of the connection, never from the request itself.
- **Everything needs an explicit grant.** Each call needs a grant for the calling module, and actions taken as a Fonso also need a grant for that Fonso. An empty grant allows nothing.
- **Built-in search permissions don't ask you to verify it's you.** Agent Coordination, Model Runner, Third-Party Harnesses, Automations and AI Model Routing can search the web and public code through the providers you connected. No other part of CortexKit and no other action is covered. You can remove each of these permissions on the Permissions page.
- **Changing standing permissions needs you.** Manually adding a connection, a grant, a wider set of actions, an "allow" policy, mail recipients, or a GitHub bot or repository asks you to verify it's you on this computer. Revoking a grant, a standing rule, or plugin access from a terminal also needs you to verify it's you. The trusted desktop can confirm a revoke silently, and the Permissions page asks once, not again when Service Connections receives the request. Automatic cleanup does not ask.
- **Programs on your computer can tighten your rules, not loosen them.** A program that runs as you, including a script that a Fonso starts in a shell, can deny a held call, block an action or lower a limit without asking. It needs you to verify it's you before it can approve a held call, remove an "ask first" or "block" policy, give such a policy an earlier end date, loosen a connection's resource filters, raise or remove a provider's monthly search limit, let another project's Fonsos read the events of a repository you watch, or stop applying the signed rules that also take permissions away from your Fonsos' GitHub bots. If what you confirm changes while you answer, nothing is changed. No other part of CortexKit can approve a held call for you.
- **Reviewed actions only.** Each service's actions come from a reviewed catalog file. If a service changes what one of its tools accepts, that action is held until someone reviews it again. What Service Connections set up on its own (watching GitHub with your key, code search, web search) goes on by itself as long as the changed tool still takes what Service Connections sends; otherwise `ck health plexus` says what is missing. Some plugins from the catalog take their tool list from the service itself. When such a service adds or changes tools, your Fonsos can use them right away under the usual rules: tools that only read run, and tools that change data ask you first. If you had chosen "Always allow" for a tool that has since changed, it asks again. For a server you added yourself, new and changed tools wait for your approval.
- **GitHub bots are fenced.** A bot posts only on its own Fonso's repositories, edits only its own comments, issues and pull requests, never follows redirects, and never sends a write twice when the first outcome is unknown. Its permissions are the ones you approved, and each request uses a key narrowed to that request.
- **The GitHub key only reads.** Service Connections uses it to watch your repositories. It writes on GitHub only as a Fonso's own bot.
- **One computer watches GitHub.** If you have several computers, only the one holding the GitHub watching role polls GitHub and receives its events, so nothing is announced twice. Every computer uses its own connections. A Fonso's GitHub bot works, and is set up, on the computer where that Fonso lives.
- **Audit history.** Every call records what was asked, what was decided and what was sent. Search queries that look like they contain a secret are recorded with that word replaced by `[redacted]`.
- **What it stores:** its database, audit history and logs are in its data folder (`~/.local/share/cortexkit/plexus` on macOS and Linux, `%LOCALAPPDATA%\cortexkit\plexus` on Windows). On macOS and Linux these files are readable only by your user account. On Windows they rely on the protection of your user's data folder.
- **Known limits:** an action set to "allow" runs without asking you. Grants have no expiry unless you set one. The probe sandbox has no network access, but it can read the services its probe declares.

## Settings

### `/audit_retention_days`

How many days of audit history Service Connections keeps. Default: 30.

Each time a Fonso asks Service Connections to act on an outside service, it writes audit records: what was asked, what was decided, and what was sent. A cleanup pass deletes records older than this setting. The store always keeps at least the last 7 days whatever the setting says, so the value must be 8 or more. A change applies at the next cleanup pass, with no restart.

### `/catalog_dir`

The folder that holds the service catalog: one reviewed `.jsonc` file per service, which says what Service Connections may ask that service to do. Default: `catalog`.

A relative path is resolved from Service Connections' data folder, so the default is the `catalog` folder inside it. `ck setup` installs the catalog files there. Change this only when developing Service Connections. Release builds never read catalog files from a source checkout.

### `/confirm/repeat_choices`

Ask you to verify it's you again before enabling signed bot rules or adding a web search provider with a stored key. Default: `true`. Setting this to `false` doesn't skip Verify it's you anywhere else.

### `/approvals/ask_first_writes`

Ask before local writes governed by an ask-first policy. Default: `ask`. Use `allow` to skip that prompt without overriding blocks, action restrictions or approvals for paired computers.

### `/approvals/remote_reads`

Ask before eligible reads from your paired computers. Default: `ask`. Use `allow` to skip the prompt for eligible reads, including web and code search, without restoring revoked permissions or bypassing denials.

### `/approvals/card_check`

Use `tap` (the default) to answer approval cards as usual, or `tap_and_id` to also ask you to verify it's you when your approval app supports it.

## Commands

Service Connections commands run through `ck plexus-admin`. Run `ck plexus-admin --help` for the full list. The most used:

- `ck plexus-admin list-grants`: every grant, with its service and state.
- `ck plexus-admin add-web-search-provider`, `add-write-connection`, `add-poll-connection`, `onboard-github-bot`: add something after you verify it's you once. Each previews by default.
- `ck plexus-admin revoke-grant`: remove a grant after you verify it's you on this computer. No check is needed if the grant is already gone.
- `ck plexus-admin set-policy`: set an action to `allow`, `ask_first` or `block`. `allow` asks you to verify it's you, and so does an `ask_first` or `block` that ends before the one it replaces.
- `ck plexus-admin remove-policy`: remove such a setting. Removing `ask_first` or `block` asks you to verify it's you.
- `ck plexus-admin set-web-search-allowance`: set or clear a provider's monthly search limit. Raising or clearing it asks you to verify it's you. It previews by default.
- `ck plexus-admin agent-policy disable`: stop applying signed bot rules after you verify it's you. Every permission they already gave stays.

## Troubleshooting

`ck doctor` has no checks of its own for Service Connections, but it still checks that its program is installed and that it runs healthy. `ck health plexus` shows its current health.

- **Setting up a GitHub bot is refused:** a bot is set up on the computer where its Fonso lives. If the Fonso lives on another computer, run the command there. If the Fonso is moving, or the message says Agents and Projects can't say where the Fonso lives, nothing was changed and you can try again in a moment.
- **Health says "Not watching GitHub yet":** no computer is confirmed to be watching GitHub. Run `ck roles take watch.github` on the computer that should. "Standing by" is normal: another computer watches GitHub.
- **A GitHub bot request is refused with "credential unresolvable":** the vault refused the bot's key for that request. The Service Connections log names the bot, the repository and the vault's reason. A bot can't act on a repository its GitHub App isn't installed on.
- **A search is refused with "rate limited" or "backend unavailable":** the provider is throttling or down, or AI Model Routing can't be reached. Retry after the time the reply gives.
- **Health shows "degraded" just after a restart:** the first health checks run before this computer holds the GitHub watching role. It clears within a minute.
- **Logs:** the `logs` folder inside the data folder: `~/.local/share/cortexkit/plexus/logs/` on macOS and Linux, `%LOCALAPPDATA%\cortexkit\plexus\logs\` on Windows.
