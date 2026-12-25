# Quick-session search samples

Recorded through the real tool handlers from a quick session: a clean-slate
chat, not an agent run. Prefrontal owns the session scope; the runner
(Model Runner `reserved:broca` or Third-Party Harnesses
`reserved:thalamus-harness`) carries the tool calls. Service Connections
authorizes search on the carrying module's built-in search grant; the scope is
attribution only.

Session scope (one scope, `session-search` epoch 1, synced by `prefrontal`):

- `kind`: `head`
- `owner`: `reserved:prefrontal`
- `attributes`: empty (no `agent_id`, no `delegates`, no `on_behalf_of_agent`)
- `project_id`: `proj_example`
- `workdir`: `/tmp/session-search-workdir` (`C:\session-search-workdir` on Windows, where the daemon requires a drive path; it appears in no recorded file)
- no `root_key`
- `carriers`: `broca`, `thalamus-harness` and `aft` to `plexus`, plus
  `plexus` to `striatum` for provider selection under the same scope

| File | Case | What it proves |
| --- | --- | --- |
| `01-broca-web-search.reply.json` | 1 | `web_search` carried by `reserved:broca` is allowed |
| `01-broca-budget-verdict.request.json` | 1 | spend check carries `project_id`, no `agent_id` |
| `01-broca-usage.request.json` | 1 | usage report owner carries `project_id`, no `agent_id`; `auth_selection` names the vault credential the search was sent with |
| `01-broca-audit.json` | 5 | audit row: `scope_kind` head, no agent, carrier as acting principal |
| `02-thalamus-web-search.reply.json` | 2 | same search carried by `reserved:thalamus-harness` is allowed |
| `02-thalamus-budget-verdict.request.json` | 2 | spend check carries `project_id`, no `agent_id` |
| `02-thalamus-usage.request.json` | 2 | usage report owner carries `project_id`, no `agent_id`; `auth_selection` names the vault credential the search was sent with |
| `03-code-search.reply.json` | 3 | `github_code_search` from the session scope (carried by `reserved:broca`) is allowed |
| `04-control-refused.reply.json` | 4 | same scope carried by `reserved:aft` (no search grant) is refused with the existing `web_search_not_granted` refusal; it never reaches the spend check and reports no usage |

Notes:

- The audit journal stores no project for search calls, so the audit row
  shows `scope_kind` head, `agent_id` null, and the carrier
  (`reserved:broca`) as actor and acting principal. `project_id` is recorded
  only on the pinned `budget.verdict` request and the `spend.event.ingest`
  usage report.
- Web-search replies are recorded on legacy routes (no `tool-result/v1`
  capabilities). The `fetched_at` stamps are normalized to
  `2000-01-01T00:00:00Z`: the vendor stub returns no timestamp and the Exa
  adapter stamps the event clock, which the service clock deliberately does
  not replace.
- Outbound request samples are normalized: random attempt and producer ids
  become `fixed-session-search-id` and the wall-clock timestamp becomes
  `1750000000000`. The test normalizes the live frames the same way before
  comparing, so the files stay byte-for-byte deterministic.
- The code-search reply replays the existing `grep_app` server-sent events (SSE) stand-in through
  the real handler with an explicit invoke grant mirroring the built-in
  search grant the live daemon seeds for the runners.

Verify with:

```sh
cargo test --locked -p plexus-module --features plexus-module/test-support --test conformance session_search::
```

Regenerate (Linux, as CI does) with:

```sh
PLEXUS_REGENERATE_SESSION_SEARCH=/tmp/session-search-captures \
  cargo test --locked -p plexus-module --features plexus-module/test-support --test conformance session_search::
```

Review the differences before replacing the pinned files and updating
`SHA256SUMS`.
