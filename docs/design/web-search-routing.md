# Web search: provider choice through routing

Status: implemented. Routing (the one `routing/v1` provider in the daemon
catalog, today STRIATUM) chooses which provider serves each web search.
Plexus keeps dispatch, credentials, audit, capability checks, rate limits and
allowance metering. `github_code_search` is not routed.

The wire is `cortexkit-role-routing` 0.7.32's CONTRACT.md: §16.4 and §16.4.2
(`select_search`), §16.6 (`report_attempt_outcomes`) and the
`search-provider/v1` declaration slot.

## Search permissions

On startup Plexus gives a `web-search` permission, without prompting, to each
of the modules the daemon identifies at route bind: Prefrontal, Broca,
Third-Party Harnesses (`thalamus-harness`), Basal and Striatum. It
covers `search` on reviewed operator-owned web providers and `searchGitHub` on
operator-owned grep.app. Providers connected later, including from stored
search keys, are covered without a new grant. The permission does not cover
other apps with an action named `search`.

Z.AI's search action has another name (`web_search_prime`), which the
permission's stored form can't hold. When a stored Z.AI key is connected, each
module that still holds the built-in permission gets a grant on that one
connection instead (`default-search:<module>:<connection>`). A database trigger
deletes these grants together with the permission, so every way of removing it
ends them in the same step. They have no row of their own in Permissions.

Operators can remove each module's built-in row in Permissions. Restarting
or restoring the store does not recreate a removed row; the journal beside
the database preserves revocations when only the database is restored.
Additional callers still need an operator grant.

GitHub defaults for Automations use the same one-time seeding and journaled
revocation as search. Polls, CI reads and event consumption each have one
`github` label grant, bounded by the current connection ceiling and catalog.
Each bot handle has its own grant for issue and comment reads, issue search
and reactions. The grant does not bind a repository or replace the Fonso's
authorization to react. Startup never widens the ceiling of an existing bot;
it logs any built-in actions left out. Removing either type of GitHub grant
from Permissions leaves it removed, just as for search.

## Declaration

Plexus's manifest carries two role declarations, built in one place
(`web_search::routing::role_declarations`):

- `routing/v1`: consumer `plexus.web_search`, `kind: "search"`, selectors
  `["plexus"]`.
- `search-provider/v1`: `{routes: [{provider, model}]}`, one route per
  provider, each naming the search row in Fusiform (the fleet's model
  catalog module, where routing reads prices and grades). The provider-to-row table is `SEARCH_ROUTES` in
  `web_search/providers.rs` (exa `exa/search`, tavily `tavily/search`, brave
  `brave/web-search`, deepseek `deepseek/search`, kimi
  `kimi-for-coding/search`, ollama `ollama-cloud/web-search`, zai
  `zai-coding-plan/search`, and `<name>/search` for kagi, perplexity, parallel,
  tinyfish, firecrawl, jina, synthetic and searxng). A provider without a row
  there is never declared or offered; a connected one is named once in the log
  at INFO.

A computer's own model catalog can be older than this table. Routing accepts a
declared route that its catalog doesn't know and leaves it out of the choice, so
the other providers keep working. If no other one is connected, routing answers
`no_route`, and the refusal (`web_search_unavailable`) names the connected
provider. Routing gives the same answer while it leaves out every connected
provider after a failure, and doesn't say which of the two it is. So the
refusal tells the Fonso both: a later search may work, and if it doesn't, the
person can update CortexKit.

HELLO declares every row, because the store (and so which providers are
connected) cannot be read before HELLO_ACK. After readiness, and on every
scheduler pass, plexus narrows the declaration to providers with a live
connection and sends `catalog.update_role_declarations` whenever that set
changes. Routing sees the change within seconds through the daemon's
`catalog.watch` push, but falls back to rereading the catalog about every 30
seconds while that push is down, so for
`DECLARATION_GRACE_MS` (35 s) after a route is added, a `no_route` answer is
treated as "not seen yet" (retryable `backend_unavailable` with backend
`routing`). Narrowing only removes routes and opens no such window.

## A search

1. The cache is tried first. A hit needs no routing: it sends no select and no
   report, and answers while routing is unreachable.
2. Every provider with a row and a backend is checked without contacting
   anyone: capability, the caller's grant and connection, connection and
   action status, policy, this process's cooldowns, and any operator-set
   monthly search limit. Once a provider reaches that limit, it is left out.
   Having searches left under that limit does not affect price. Two things put
   a route in `allowance_left`, which routing uses when comparing prices: free
   credits the Spending Tracker reports, and a search server of the person's
   own (SearXNG), which costs nothing per search and is listed whether or not
   the Tracker answers. Federated searches defer policy,
   status and cooldown to their dispatch gates, as before.
3. `route.select` is sent with `consumer`, `kind: "search"`,
   `privacy: "remote_allowed"`, `requirements: {iq: 75}` (the constant
   `SEARCH_DEMAND_IQ`; the contract defines no default level for a search
   consumer, and 75 is the level used by the `route.select` request/reply
   pairs recorded from routing's own handler, vendored in the directory
   named below),
   `eligible_routes` and `allowance_left`. The request bytes are checked
   against routing's recorded pairs in
   `crates/plexus-module/tests/fixtures/route-select-search-v1/`.
4. Plexus dispatches the provider named by `engine`, after checking the
   deadline, reserving any allowance, applying rate limits and authorizing the
   call. Before sending a paid search, it asks the Spending Tracker with an
   estimated price. If routing leaves the price out, Plexus asks without an
   estimate, but only if the Tracker advertises `budget-unpriced/v1`. The
   Tracker can then stop or ask the person about a search when the spending
   limit is already reached. A zero rate, a key whose subscription covers the
   search, a server the person configured for their own use, and a search with
   no key do not need a spending check. Tracker credits don't skip the check;
   the Tracker decides whether they cover the cost. If the Tracker gives no
   verdict in time, the search is sent and its usage reported afterwards: its
   contract asks this of every spender, and Model Runner and routing do the same.
5. An attempt that reached, or may have reached, the vendor is reported with
   `route.report` and `attempt_outcome`: `served`, `served_empty` (zero
   results, which ends the search), `throttled` (with `retry_after_ms` only
   when the vendor named the wait), `unavailable`, or `rejected` (400/422,
   which also ends the search). A refused key and a used-up plan are facts
   about one key, and the provider's route must stay open for the key that the
   person puts in its place. So they go out without `attempt_outcome`, as
   `outcome: "refused"` with `refusal_class: "credential_refused"` and as
   `outcome: "failed"` with `runner_code: "quota_exhausted"`: routing only
   writes these down (`select_search.key_reports`). A router without
   `report_outcomes` gets `rejected` instead.
   Plexus pauses the connection itself, for a minute after a refused key and
   an hour after a used-up plan, and ends that pause as soon as the vault lists
   another version of the key. Plexus also reports
   usage when the Spending Tracker is installed for every attempted send on a
   hosted provider with a key, whether or not the search has a price or a
   spending hold. A search that didn't send, used no key, or went to the
   person's own server isn't reported to the Tracker.
6. A failed attempt is followed by a new select with the failed route removed,
   at most once per route first offered.

Selects and reports are sent on a route bound to the search's own scope (the
daemon's stamp naming the session or run the search was made in), so routing
attributes the decision and its cost to that work rather than to plexus
(CONTRACT.md §3); a search made on an unscoped route selects unscoped. Each routing
call waits at most `ROUTING_CALL_TIMEOUT` (3 s; reports 2 s), cut to what is
left of the search's existing 120-second admission deadline.

## Refusals

- Routing unreachable, ambiguous in the catalog, not advertising search, or
  refusing a select for any reason but `no_route`: `backend_unavailable` with
  `backend: "routing"` (retryable), with no vendor contact.
- `no_route`, or nothing eligible: `web_search_unavailable` with the
  per-provider skip list. If routing refused the first select, the message names
  the connected providers and says how to go on, because no request was sent.
  For a provider without credit, one at the person's own monthly limit and one
  that refused the key, the message has a line that says so, also while the
  provider is paused for it (`detail` then says `cooldown`).
- A caller granted no provider: `web_search_not_granted`, or a module grant
  refusal naming the module-wide web search target (connection null). The codes
  are the same when the caller may search but no provider is connected on this
  computer; only the message differs, and it says how to add one.

## Health

The health report's `webSearch` section shows:

- `routing`: the last look for a routing provider in the daemon catalog,
  `{discovery, provider, at_ms}`, with `discovery` one of `found`, `none`,
  `several` or `unreachable` (the catalog could not be read, or the module has
  no daemon route to look over), or `null` before any search needed routing.
- `routes`: `{declared, updated_at_ms}`, the routes plexus last declared to
  routing and when it last replaced the declaration (`null` while HELLO's,
  which lists every catalog row, stands).
- `providers`: one row per routed provider in table order, one per connection
  when it has several, then any connected provider without a catalog row.
  Each row carries `route` (`null` without a row), `connection_id`,
  `principal`, `connection_present`, `cooldown_remaining_ms`, `allowance_used`
  and `allowance_limit`. The stored order and `order_position` are no longer
  reported.

## Order and compatibility mode

There is no provider order and no Exa compatibility path: every search takes
the routed walk above. The table `web_search_order` of earlier versions is
still in the database, but nothing reads or writes it. A person can still set
a provider's monthly allowance (`set-web-search-allowance`) and the calls per
minute (`set-web-search-limit`). Raising the calls per minute asks the person
while the provider has no monthly allowance, because then nothing else of Plexus
itself holds back what a program spends.
