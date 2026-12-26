# `plexus:github.watch/v1` wire samples

Fixture set v1.1 replaces v1's connector-home refusal with a successful `ensure`
on a standby computer: flows can create watches on any computer while only the
`watch.github` holder polls. The tool and event shapes have not changed.

`vectors.json` records tool calls and their legacy `result` or `error` replies from the Plexus flow handler with a mock GitHub transport. The carrier is `reserved:basal`, flow `flow-a`, stamped with `agent-x`; the `agent_identity_required` sample omits the Fonso stamp. The samples are independent examples; the expiry and event observation time are captured from the generating run, not values to reuse at deployment. `event-v2.json` is the body of a `github_issue_changed` event produced and marked published by the outside subscription. Consumers should use the same v2 event decoder as for fleet issues.

`ensure` needs a future expiry in Unix milliseconds. It returns `existing` with a null expiry exactly when `events_get` shows this Fonso the repository's events of this kind anyway, because they are stored under one of its projects or its bot is bound to the repository. Then the flow needs no watch of its own. Everything else becomes an outside watch, also for a repository that belongs to another project of the same person; it returns the stored expiry (at most 30 days out on creation). A flow that asks again for an item it follows gets the same expiry back, even on a computer without a GitHub key. Release watches omit `number` in the request and return it as null. `end` only removes the caller's own outside watch.

The `item_not_found` sample injects an explicit HTTP 404. That code requires a definite not-found signal; the current GitHub MCP actions surface generic tool errors instead. The `read_dispatch_failed` sample shows that case, which can also be an upstream failure. No outside watch is committed on either refusal.

Two refusals say nothing about the item. `grant_missing` means that this Fonso doesn't hear of the item by itself and that this computer has no GitHub key that Automations may use. `agent_projects_unavailable` has no sample here: Agents and Projects couldn't say what belongs to the Fonso, and the flow can't get a watch of its own either. It stands in for `repository_not_public`, `grant_missing` and the refusal of an expiry more than 30 days away, which would be wrong if the repository is the Fonso's own. Its code and message are those of the refusal of `events_get`, with `transmission: not_sent` and `retryable: true`.

`repository_renamed` is refused where the asked name is a former one of a repository that CortexKit's GitHub app sees. The app's events carry the present name, so the flow has to be made again with that one. The refusal is final and has the present name in lower case as `current_name`, but only if the repository belongs to the Fonso. Its sample is in `github-watch-renamed-v1`.

## Deploy authority

On the operator route, use `ck-plexus-admin grant --subc "$SUBC" --connection <connection> --grantee reserved:basal --kind poll --risk read --actions <comma-separated-selectors>` for each row below. The grants name the module, not a Fonso, and carry no write authority:

| Connection | Exact action selectors |
| --- | --- |
| `conn-github` | `list_issues`, `issue_read` |
| `conn-github-prs` | `list_pull_requests`, `pull_request_read` |
| `conn-github-releases` | `get_latest_release` |
| `conn-github-actions` | `get_repository` |

The subscriptions and hourly public recheck use the operator's own poll authority. The module grants above authorize Basal to create subscriptions and perform the pre-reads; they do not replace the operator's scheduled-poll grants.

## Regenerate

Run in a writable checkout:

```sh
PLEXUS_REGENERATE_GITHUB_WATCH_FIXTURES=1 cargo test --locked -p plexus-module --features plexus-module/test-support github_watch_tests::wire_vectors_match_the_flow_handler
```

The test also regenerates `SHA256SUMS`. It compares the recorded bytes on a normal run after substituting the recorded clock values for the live expiry and observation time.
