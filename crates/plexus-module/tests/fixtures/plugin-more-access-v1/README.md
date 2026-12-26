# More access at a plugin's service (v1)

Recorded from Service Connections' real handlers: a call to a plugin's tool is
refused by a stand-in service over real HTTP, or the stand-in leaves the tool
out of its list, and everything after that is what the other programs get. The stand-in for Approvals applies the rules of its
recorded samples (`../consent-sign-in-v1`, tag `consent-sign-in-v1` at commit
`7b2da66d` of the public `cortexkit/cingulate`), and the vault's rows are its
recorded ones (`../mcp-more-access-v1`).

| File | What it is | For |
|---|---|---|
| `refusal-filed.json` | The reply to a refused call: the person was asked | Fonsos |
| `refusal-declined.json` | The same less than a day after "Not now" | Fonsos |
| `refusal-off.json` | The same after "Don't ask again" | Fonsos |
| `refusal-unavailable.json` | The same for a flow: nobody is asked | Flows |
| `refusal-not-a-permission.json` | The service names only what the sign-in has. The ordinary refusal with a sentence of its own, no `needs_more_access` | Fonsos |
| `overview-nothing-open.json` | `connections.overview` with `ask_for_access` | Apps |
| `overview-open-request.json` | The same with `needs_access` | Apps |
| `overview-switched-off.json` | The same after asking was turned off | Apps |
| `ask-for-access-set.json` | `connections.ask_for_access.set` and its reply | Apps |
| `event-access-added.json`, `event-access-declined.json` | `plugin_access_changed` with its headers | Agent Coordination |
| `card-filed.json` | The first filing | Approvals |
| `card-signed-in-without.json` | The change after a sign-in without the permission | Approvals |
| `card-extended.json` | The change when another Fonso needs one more | Approvals |
| `card-closed-access-added.json`, `card-closed.json` | The closing with and without a reason | Approvals |

**Which Fonso asked:** `asked_by` names the Fonso that ran into it first, and only
where Approvals declares `consent-sign-in-asked-by/v1`. It's for showing alone: the
card stays Service Connections' own. Once that Fonso has what it needed, the next one
stands there. The others are in the fact "Also waiting". The fact "Missing" has one
permission per line.

The same for a tool that the service leaves out of its list, here Sentry's
`update_issue`. The four cards of `a_hidden_tool_brings_the_card_until_the_service_lists_it`
are sent in the order of this table, for one and the same open card:

| File | What it is | For |
|---|---|---|
| `catalog-hidden-tool.json` | Two rows of a code program's `tool.catalog`: a hidden tool and a listed one | Automations, Fonsos |
| `refusal-hidden-tool.json` | The reply to a call to it: the person was asked. `scopes` has the words of the service's sign-in page | Fonsos |
| `refusal-hidden-tool-off.json` | The same from a program with an older list after "Don't ask again" | Fonsos |
| `overview-hidden-tool.json` | `connections.overview` with these words in `needs_access` | Apps |
| `card-hidden-tool-filed.json` | 1. The first filing | Approvals |
| `card-hidden-tool-not-ticked.json` | 2. The change after a sign-in without the choice | Approvals |
| `card-hidden-tool-extended.json` | 3. The change when another Fonso needs a tool behind another choice | Approvals |
| `card-hidden-tool-one-left.json` | 4. The change after a sign-in with only one of the two choices | Approvals |
| `card-hidden-tool-and-permission.json` | A first filing for a hidden tool and a permission that the service refused another call for | Approvals |
| `event-hidden-tool-added.json` | `plugin_access_changed` with these words in `permissions` | Agent Coordination |

Replies to calls are `tool-result/v1` bodies; `structuredContent` is the error a
code program gets. Fixed values replace what each run draws anew: `request_id`,
`dedup_key`, `grant_instance`, `reservation_id`, `asked_at_ms`, `month_starts_again_ms` and
the overview's `digest` (all zeros here, so it isn't the hash of the sample).

A card's `dedup_key` names the connection, so there is at most one open card for each. Its
`scope` also has the `request_id`: a store that was restored from a backup can have
forgotten its request, and then its new card takes the place of the old one.

To write the samples again, run this, then update `SHA256SUMS`:

```sh
PLEXUS_REGENERATE_MORE_ACCESS_FIXTURES=1 cargo test --locked -p plexus-module --features plexus-module/test-support --lib more_access::
```
