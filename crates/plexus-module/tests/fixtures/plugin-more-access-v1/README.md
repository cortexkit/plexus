# More access at a plugin's service (v1)

Recorded from Service Connections' real handlers: a call to a plugin's tool is
refused by a stand-in service over real HTTP, and everything after that is what
the other programs get. The stand-in for Approvals applies the rules of its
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

Replies to calls are `tool-result/v1` bodies; `structuredContent` is the error a
code program gets. Fixed values replace what each run draws anew: `request_id`,
`grant_instance`, `reservation_id`, `asked_at_ms`, `month_starts_again_ms` and
the overview's `digest` (all zeros here, so it isn't the hash of the sample).

To write the samples again, run this, then update `SHA256SUMS`:

```sh
PLEXUS_REGENERATE_MORE_ACCESS_FIXTURES=1 cargo test --locked -p plexus-module --lib more_access::
```
