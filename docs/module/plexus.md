# Service Connections

Service Connections lets your Fonsos, the AI agents in CortexKit, work with the services you use: they search the web, read your calendar, look into Linear or Notion, and hear what happens in your GitHub repositories. You decide which Fonso may use which service. A Fonso never sees a password or a key: Service Connections checks that it may do what it asks for, gets the key for that one request, sends it, and writes down what happened. The Fonso sees the service's answer and, if a plugin's action fails, the service's own message about it, shortened and without your key.

## What it does

- **Search the web and public code.** Fonsos search the web through the search providers you have connected, for example Exa, Brave, Tavily or Kagi. Searching public code on GitHub works from the start, without a key.
- **Use your services.** Install a plugin from the Catalog, for example for Linear, Notion, Sentry or Google Calendar, and choose which Fonsos can use it.
- **Hear about GitHub.** With CortexKit's GitHub app or a read-only GitHub key of yours, your Fonsos and their automations hear about new issues, comments, pull requests, reviews, releases and failed builds in the repositories of your projects.
- **Write on GitHub under their own names.** Each Fonso can have its own GitHub bot. It comments, opens and updates pull requests, closes issues, adds reactions, reads build results and, if you allow it, cancels, repeats and starts workflow runs, only in the repositories you allow and only as far as you allow.
- **Remove harmful comments from strangers.** With a separate permission, a bot can delete up to ten issue, pull request or review comments in 24 hours. It cannot delete comments from other bots or from people with ties to the repository. This needs Credential Vault 0.8.0 and Agent Foundational Toolkit 0.77.0.
- **Set labels on other people's issues.** With a separate permission, a bot can add labels that the repository already has to an issue that somebody else opened, and take labels off. It can't change anything else there, and not on pull requests. This needs a version of Credential Vault that offers "Set labels on other people's issues".
- **Ask you first.** Before an action that changes something, you get an approval card in the Alfonso app, unless you chose otherwise.
- **Work on all your computers.** Sign in to a plugin on one of them, and the Fonsos on the others can use it, too, where you allow it.

## How to use it

Service Connections comes with CortexKit, and search works without any setup once a search provider is connected. Commands such as `ck auth login` are typed in a terminal on the computer where CortexKit runs.

- **Connect a service:** open the Catalog in the Alfonso app on your computer and choose the plugin. Pick the Fonsos that can use it, sign in to the service, and press Install. You can also sign in after the install, and turn a plugin on or off for a Fonso at any time. The workers that a Fonso starts can't use its plugins: the Fonso does that part itself.
- **Add a web search provider:** in the Alfonso app, open "Sign-ins & keys", press "Add a sign-in or a key…" and store the provider's API key. In a terminal, `ck auth login` does the same. Your Fonsos can search with it right away.
  - This works for Exa, Tavily, Brave, DeepSeek, Kimi, Ollama, Kagi, Perplexity, Parallel, TinyFish, Firecrawl, Jina, Synthetic or Z.AI.
  - SearXNG runs on a server of your own and needs its address instead: `ck plexus-admin add-web-search-provider searxng --instance-url <address>`. That shows what it would do; add `--apply` to do it.
  - A paid search keeps to the spending limits that you set. When the key of one search service reaches its own limit, the search uses another connected service that has room, without asking you. Your limits for a Fonso, a project or everything count for all services together. While the Spending Tracker restarts or is still adding up your earlier spending, the search waits for up to a minute. If your limits can't be checked by then, nothing is sent.
- **Hear about your GitHub repositories:** connect CortexKit's GitHub app or add a GitHub key once, see [Notices from GitHub](#notices-from-github). No bot is needed for that.
- **Give a Fonso a GitHub bot:** run `ck auth github-app create --agent <id>` in a terminal on the computer where that Fonso lives, and follow the steps. `ck agents list` shows the ids of your Fonsos. For the repositories of an organization, add `--org <name>`. The bot starts without any permission. One card then asks you for all the repositories that you gave its GitHub App, and your approval works at once. If the App may see all your repositories, the card names only those of the Fonso's own projects. Archived repositories are left out.
  - A bot works for the repositories of one owner: your own account or one organization.
  - If you move a repository to another account or an organization, the bot can't use it there until its GitHub App belongs to that account, too. On GitHub, open the App's settings, choose "Advanced" and then "Transfer ownership". Then install the App there; in an organization, an owner may have to do that. After that, the App can no longer be installed for repositories that stay with the old owner.
- **Use a plugin on several computers:** a plugin's sign-in stays on the computer where you made it. Your other computers use it from there, so that computer has to be on and connected. While it can't be reached, the plugin soon stops working on the others and its page there says why; when it is on again, everything goes on by itself. An API key is copied to your other computers and works there on its own. If you give a computer away, sign in again on one you keep.
- **Remove a plugin:** its Fonsos can't use it any more, but you stay signed in to the service. To end that too, remove the sign-in under "Sign-ins & keys".
- **Give a service more access when a Fonso needs it:** you can sign in with few permissions. If a Fonso then needs one that is missing, you get one card for that service.
  - "Add access…" opens the service's own page, where you tick the permission. Tick again what you allowed before, because that page may not remember it. The card closes by itself, and the Fonso is told.
  - "Not now" keeps the same request away for a day.
  - "Don't ask again" counts for every Fonso until you turn asking on again on the plugin's page. Tools that need more access then leave the Fonsos' lists, and a plugin whose sign-in has none of its permissions shows no tools at all. A tool that already worked with your sign-in stays, because some tools do many things. When you turn asking on again or sign in again, the tools come back.
- **Add your own server:** some services and programs offer their tools to AI agents through a standard called MCP. Press "Install MCP server…" in the Catalog and enter its web address or, for one that runs on your computer, the command that starts it. The service's or program's own documentation names one of the two. You verify it's you before it is added.
  - This works only in the Alfonso app on the computer where the Fonso lives. On a server without a screen you can't add one yet.
  - The app has no button yet to remove a server that you added by its web address. To stop it, turn it off on the page of each Fonso that has it. If it has a key or a sign-in, remove that under "Sign-ins & keys", too.
- **Use a plugin in an automation:** an automation can't ask you, so it can use only tools that just read. Some servers don't say which of their tools do. If one of them only reads, open the plugin or server in the Catalog, choose the tool under "Tools on this computer" and press "Change label…" and "Read only". That counts for every Fonso on this computer: the tool then runs without asking, also in a chat.
- **Answer a card when it suits you:** a card for something a Fonso wants to do at a service waits for up to a day. Answer while the Fonso still waits, and it goes on at once.
  - If you answer later, your Fonso is told and can do exactly what the card said within the next ten minutes, once, without asking again.
  - If you don't answer, nothing is done.
  - "Always allow" also answers the Fonso's other open cards that it covers.
  - A card closes by itself when it has no purpose any more, for example because you removed the plugin or turned it off for that Fonso. If Approvals restarts, it can close a card, too, because it doesn't store the text of every card. The Fonso then asks again if it still needs to.
- **See and remove permissions:** the Permissions page in the Alfonso app lists what each Fonso and each part of CortexKit may do. What you remove there stays removed, also after a restart or a restored backup.

### Notices from GitHub

There are two ways, and you can use both together.

**Without a key.** Run `ck account relay connect github` in a terminal and open the link it shows. On GitHub's page you install the CortexKit app and choose the repositories. Then tell your Fonso: "Watch our GitHub repository."

**Before you choose this way:** the text of issues, comments and pull requests then passes through CortexKit's server. While your computer is off, it waits there for at most 7 days.

| | Without a key | With your own key |
| --- | --- | --- |
| A notice takes | seconds | up to five minutes |
| The text goes | from GitHub through CortexKit's server to your computer | from GitHub to your computer |
| Your computer was off | up to 7 days are delivered later | everything is caught up |
| A Fonso reads the log of a failed build | no | yes |
| Runs out | no | after a year at the latest |

If more than 7 days were missed, the next notice from that repository says that earlier changes may be missing. The app only brings notices: a Fonso can't write on GitHub with it. To stop it, uninstall the app: open [your apps on GitHub](https://github.com/settings/installations), press "Configure" beside CortexKit and choose "Uninstall". `ck account relay disconnect github` ends it only on this computer: GitHub goes on sending the texts to CortexKit's server, where they wait for at most 7 days.

**With your own key:**

1. Open [GitHub's form for a new key](https://github.com/settings/personal-access-tokens/new?name=CortexKit&description=Read-only+access+for+CortexKit&issues=read&pull_requests=read&contents=read&actions=read&expires_in=365). The name and the read-only permissions are already filled in. Under "Repository access", choose the repositories that your Fonsos may hear about. For the repositories of an organization, choose it as "Resource owner" first. Then generate the key and copy it.
2. In the Alfonso app, open "Sign-ins & keys", press "Add a sign-in or a key…", choose GitHub and paste the key. In a terminal, `ck auth login --provider github` does the same.
3. Tell your Fonso: "Watch our GitHub repository." From then on it hears what happens there.

Good to know:

- **Which repositories:** the ones that your projects' folders were cloned from. To see which one that is, run `git remote get-url origin` in the folder. A Fonso hears only about its own projects, and only if your key can read the repository or you chose it for the app. If two projects have a folder of the same repository, the Fonsos of both hear about it.
- **How fast:** with a key, Service Connections asks GitHub every few minutes, and for new releases every half hour. The app brings each of them within seconds.
- **One key** covers one person or one organization.
- **Builds:** you hear about GitHub Actions. Such a key can't see other build services.
- **After a year the key ends.** "Sign-ins & keys" then says that GitHub needs a new sign-in. Make a new key and replace the old one; everything continues by itself. Until then, notices still come through the app if you connected it.
- **Several computers:** one of them watches GitHub for all of them, also for projects whose folder is only on another one. If you remove the computer on which you connected the app, connect it again on another one.
- **You renamed or moved a repository on GitHub:** its notices go on. Only a computer that got the app after that needs the new address in the project's folder: `git remote set-url origin https://github.com/owner/new-name.git`.
- **To stop polling with the key,** remove it. If you removed only one of the GitHub connections and want it back, remove the key and add it again.

If a repository is missing, run `ck health plexus` in a terminal. It names the cause:

- **Your key can't read it:** open the key on GitHub, add the repository under "Repository access" and save. Service Connections notices it within the hour, without a new key. The same goes for a permission that the key lacks, for example "Pull requests".
- **It isn't named there at all:** with the app, it may not be chosen on GitHub yet. Open [your apps on GitHub](https://github.com/settings/installations), press "Configure" beside CortexKit and add it under "Repository access". For a repository of an organization, one of its administrators installs the app there and then runs `ck account relay connect github --add-repositories`; if that person stops being an administrator, the connection ends. Otherwise the folder's address may be in a form that isn't recognized yet, such as `https://name@github.com/owner/repo.git` or a name from your `~/.ssh/config`. Change it with `git remote set-url origin https://github.com/owner/repo.git`.

## Security

- **Your keys stay in the Credential Vault.** Service Connections fetches a key for one outgoing request and never returns it, logs it or shows it to a Fonso. A request that contains something that looks like a key is refused.
- **Nobody can pretend to be another Fonso.** Who is asking comes from the CortexKit service, never from the request itself.
- **Nothing is allowed by accident.** Each request needs a permission for the part of CortexKit that sends it and, if a Fonso acts, one for that Fonso.
- **A matching "Don't allow" stops the call.** It wins even over an "Always allow" for a more specific destination. If you block a domain and have allowed one address there, email to that address still won't be sent. Service Connections shows which rule stops the saved allow.
- **With several computers, you decide once.** If your computers are paired, a permission that you give in Alfonso or on your phone can count on all of them: a plugin for a Fonso, one tool that no longer asks, or emails to one address. You confirm it once with your device. A "Don't allow" for a plugin's tool counts on all of them, too. The Permissions page says where each one counts and takes it back. What you set for a server you added yourself counts only on its computer.
- **Built-in search permissions don't ask you to verify it's you.** Agent Coordination, Model Runner, Third-Party Harnesses, Automations and AI Model Routing can search the web and public code through the providers you connected. No other part of CortexKit and no other action is covered. You can remove each of these permissions on the Permissions page.
- **Changing standing permissions needs you.** Manually adding a connection, a grant, a wider set of actions, an "allow" policy, or a GitHub bot or repository asks you to verify it's you on this computer. In a terminal, taking a permission away also needs you to verify it's you: revoking a grant, a standing rule or plugin access, removing an "allow" policy or a connection's label, taking a repository from a GitHub bot, or deleting or revoking a connection. The question says what ends. The trusted desktop can confirm a revoke silently, and the Permissions page asks once, not again when Service Connections receives the request. Automatic cleanup does not ask.
- **Programs on your computer can tighten your rules, not loosen them.** A program that runs as you, including a script that a Fonso starts in a shell, can deny a held call, block an action or lower a limit without asking. It needs you to verify it's you before it can approve a held call, remove an "ask first" or "block" policy, turn a "block" into "ask first", give such a policy an earlier end date, loosen a connection's resource filters, raise or remove a provider's monthly search limit, or let another project's Fonsos read the events of a repository you watch. In the apps it is the same for what you forbade: you verify it's you before a "block" becomes "ask first" or "allow", a tool is switched on again, or a tool that counts as destructive gets a less strict label. If what you confirm changes while you answer, nothing is changed. No other part of CortexKit can approve a held call for you. This holds while Settings protection is on, as Setup leaves it. If you turn it off, CortexKit uses its settings files as they are, and a program can then switch off the question before a change.
- **Reviewed actions only.** What CortexKit may ask a service to do is reviewed first. Each service's actions come from a reviewed catalog file. If a service changes what one of its tools accepts, that action is held until someone reviews it again. What Service Connections set up on its own (watching GitHub with your key, code search, web search) goes on by itself as long as the changed tool still takes what Service Connections sends; otherwise `ck health plexus` says what is missing. Some plugins from the catalog take their tool list from the service itself. When such a service adds or changes tools, your Fonsos can use them right away under the usual rules: tools that only read run, and tools that change data ask you first. If you had chosen "Always allow" for a tool that has since changed, it asks again. For a server you added yourself, new and changed tools wait for your approval.
- **GitHub bots are fenced.** A bot posts only on its own Fonso's repositories, edits only its own comments, issues and pull requests (workflow runs belong to the repository, so there it isn't limited to its own, but it never repeats a run whose code comes from a fork), never follows redirects, and never sends a write twice when the first outcome is unknown. Its permissions are the ones you approved, and each request uses a key narrowed to that request.
- **What comes through the GitHub app passes CortexKit's server.** Texts are deleted there once your computer has them, and after 7 days at the latest. With a key alone, nothing goes through it.
- **The GitHub key only reads.** Service Connections uses it to watch your repositories. It writes on GitHub only as a Fonso's own bot.
- **One computer watches GitHub.** If you have several computers, only the one holding the GitHub watching role polls GitHub and receives its events, so nothing is announced twice. Every computer uses its own connections. A Fonso's GitHub bot works, and is set up, on the computer where that Fonso lives.
- **Audit history.** Every call records what was asked, what was decided and what was sent. Search queries that look like they contain a secret are recorded with that word replaced by `[redacted]`.
- **What it stores:** its database, audit history and logs are in its data folder (`~/.local/share/cortexkit/plexus` on macOS and Linux, `%LOCALAPPDATA%\cortexkit\plexus` on Windows). On macOS and Linux these files are readable only by your user account. On Windows they rely on the protection of your user's data folder.
- **Known limits:** an action set to "allow" can run without asking you, but a matching "Don't allow" still stops it, and uncovered destinations still need consent. For a plugin's tools that counts only for a tool you name: set for all of them, tools that change data still ask, and a tool that can delete always asks. A permission lasts until you remove it, unless you set an end date.

## Settings

In the Alfonso app, open Settings and choose Service Connections.

Whether you also verify it's you on an approval card is one setting for all of CortexKit: "Verify it's you for approvals" under Approvals. "Always allow … to email …" asks for it in any case.

### `/audit_retention_days`

How many days of audit history Service Connections keeps. Default: 30.

Each time a Fonso asks Service Connections to act on an outside service, it writes audit records: what was asked, what was decided, and what was sent. A cleanup pass deletes records older than this setting. The store always keeps at least the last 7 days whatever the setting says, so the value must be 8 or more. A change applies at the next cleanup pass, with no restart.

### `/catalog_dir`

The folder that holds the service catalog: one reviewed `.jsonc` file per service, which says what Service Connections may ask that service to do. Default: `catalog`.

A relative path is resolved from Service Connections' data folder, so the default is the `catalog` folder inside it. `ck setup` installs the catalog files there. Change this only when developing Service Connections. Release builds never read catalog files from a source checkout.

### `/confirm/repeat_choices`

Whether adding a web search provider whose key is stored asks you to verify it's you, although you already chose it. Default: `true`. Everything else asks as before, also with `false`. A search provider that needs an address, such as SearXNG, always asks and names the address's host. So does an add that lets something search that couldn't before.

### `/approvals/ask_first_writes`

Whether Fonsos on this computer ask you before an action that changes something at a service. Default: `ask`. With `allow`, which is also what the safety level Open sets, such actions run without a card, for a plugin's tools, too: creating an issue in Linear, for example, or a calendar entry.

These still ask with `allow`: deleting, sending an email, every change through a plugin that can send email, pay, trade or order, everything that a Fonso writes in Slack, a plugin's tool for which you chose "ask first", and a tool whose service doesn't say whether it can delete something. Blocked actions stay blocked, and your paired computers keep their own rules.

### `/approvals/remote_reads`

Whether Fonsos on your paired computers ask you before they read or search through this computer's services. That happens only if you turned on "Use tools on paired computers" for Agent Coordination there. Default: `ask`. With `allow` they do so without a card. What you removed or refused stays that way.

## Troubleshooting

`ck doctor` checks that Service Connections is installed and runs healthy, and that its files are intact: the database, the records of removed permissions, the settings and the catalog. If one of them is damaged, it says how to go on. `ck health plexus` shows the current health.

- **Health says the database or a list of removed permissions is damaged:** Service Connections stays running so it can report the problem, but refuses calls. The rest of CortexKit can still be installed. Run `ck doctor` before moving any files. Service Connections checks again only when it starts.
- **Setting up a GitHub bot is refused:** a bot is set up on the computer where its Fonso lives. If the Fonso lives on another computer, run the command there. If the Fonso is moving, or the message says Fonsos and Projects can't say where the Fonso lives, nothing was changed and you can try again in a moment.
- **Health says "Not watching GitHub yet":** no computer is confirmed to be watching GitHub. Run `ck roles take watch.github --reason "this computer should watch"` on the computer that should. "Standing by" is normal: another computer watches GitHub.
- **A GitHub bot request is refused with "doesn't have the permission for this yet":** you haven't given this bot the permission that the message names. When a card asks for it, allow it there. Your Fonso can then try again.
- **A GitHub bot request is refused with "can't use … yet", "lacks a permission at GitHub" or "can't do this at GitHub yet":** the message is about your bot's GitHub App on GitHub, not about an approval card. Follow what the message says: add the App to that repository on the GitHub page in the message (under "Repository access"), or add the named permission in the App's settings on GitHub and accept it on that page if GitHub asks. If that page doesn't offer the repository because it was moved to another account or an organization, transfer the App there first, see [Give a Fonso a GitHub bot](#how-to-use-it). Your Fonso can then try again with the same request.
- **A GitHub bot request is refused with "credential unresolvable":** the vault refused the bot's key for that request. The Service Connections log names the bot, the repository and the vault's reason. A bot can't act on a repository its GitHub App isn't installed on.
- **Health says "Credential Vault is too old for this version":** your Fonsos' GitHub bots wait until Credential Vault is updated. Everything else goes on. Run `ck upgrade`.
- **A search is refused with "No web search provider is connected on this computer":** no provider's key is stored here, or the stored key stopped working. Add one under "Sign-ins & keys". No permission is missing.
- **A search is refused because a provider has no credit left, your monthly limit is reached or a key was refused:** add credit at the provider, change the limit under "Sign-ins & keys" (open the provider's key there), or replace the key. After you added credit, it can take up to an hour until Service Connections asks that provider again.
- **A plugin "needs a sign-in":** you never signed in to its service on this computer, or the service ended the sign-in. Sign in on the plugin's page in the Catalog.
- **A search is refused with "AI Model Routing can't choose the connected provider":** the list of models on this computer doesn't know the provider yet. Run `ck upgrade`, or add another provider.
- **A search is refused with "rate limited" or "backend unavailable":** the provider is throttling or down, or AI Model Routing can't be reached. Retry after the time the reply gives.
- **Your company's network lets programs reach the internet only through a proxy:** Service Connections takes the proxy from this computer's network settings by itself, and a change there counts without a restart. If the proxy doesn't answer, wants a sign-in or refuses a service, your Fonso is told that as the reason, and `ck health plexus` names the plugins it keeps from working. It never goes around the proxy, so ask whoever runs your network to allow the service.
- **Health shows "degraded" just after a restart:** the first health checks run before this computer holds the GitHub watching role. It clears within a minute.
- **Logs:** the `logs` folder inside the data folder: `~/.local/share/cortexkit/plexus/logs/` on macOS and Linux, `%LOCALAPPDATA%\cortexkit\plexus\logs\` on Windows.

## Commands

Service Connections commands run through `ck plexus-admin`. Run `ck plexus-admin --help` for the full list. The most used:

- `ck plexus-admin list-connections`: every connection with its id, which other commands ask for, its service and state.
- `ck plexus-admin list-grants`: every grant, with its service, its connection, who holds it and its state.
- `ck plexus-admin list-policies`: what you set for single actions, with the connection it counts for.
- `ck plexus-admin add-web-search-provider`, `add-write-connection`, `add-poll-connection`, `onboard-github-bot`: add something after you verify it's you once. Each previews by default.
- `ck plexus-admin revoke-grant`: remove a grant after you verify it's you on this computer. No check is needed if the grant is already gone.
- `ck plexus-admin set-policy`: set an action to `allow`, `ask_first` or `block`. `allow` asks you to verify it's you, and so does a setting that holds back less than the one in force: `ask_first` where calls are blocked, or one that ends sooner.
- `ck plexus-admin remove-policy`: remove such a setting after you verify it's you. No check is needed if it is already gone or was an `allow` that has ended.
- `ck plexus-admin set-web-search-allowance`: set or clear a provider's monthly search limit. Raising or clearing it asks you to verify it's you. It previews by default.
- `ck plexus-admin set-web-search-limit`: set how many searches a minute a provider answers. Raising them asks you to verify it's you while the provider has no monthly limit. It previews by default.

## For developers

- **Module id:** `plexus`. Agent Coordination, Model Runner, Third-Party Harnesses and Automations call it for their Fonsos. It gets credentials from the Credential Vault, project folders from Fonsos and Projects, approval cards from Approvals, search routes from AI Model Routing, and the reach of an automation from Automations.
- **Install:** `ck setup` installs `ck-plexus`, its command `ck-plexus-admin` (run it as `ck plexus-admin`) and the reviewed service catalog. Each program ZIP includes `THIRD-PARTY-NOTICES.md`; the catalog ZIP holds the service manifests and Plexus's license.
- **Tools for models:** `web_search`, with 15 web search providers, and `github_code_search`. Plugin tools are not direct tools: they are available in a Fonso's code programs, and the ones that only read also in its automations. A Fonso's workers don't have them.
- **Service types:** REST APIs and remote MCP servers, each described by a reviewed catalog file or a signed plugin, and local MCP servers that you add.
- **Services without a plugin:** the catalog also has services with a plain API. `ck plexus-admin add-write-connection` connects one for actions that change things, `add-poll-connection` for watching events.
- **GitHub bots:** each request uses a key narrowed to one repository and one permission set.
- **On the Permissions page,** built-in search is one `web-search` row per module and covers providers you add later. Automations has three `github` rows (polling, reading build details, receiving events), plus one row per bot for reading issues and comments and for reactions.
