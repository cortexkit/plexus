# `github_react` reply samples

These captures are from the real Plexus tool request handler with the existing
mock GitHub transport. Each holds the `github_react` arguments, the route scope
(`carrier`, `agent_id`, `flow_id`), and the exact UTF-8 reply frame body in the
JSON string `reply_bytes`. Decode the string without reserializing the JSON
inside it to compare exact bytes. All identities and repositories are synthetic.

`issue-success.json` and `pr-success.json` are successful automation calls
carried by Basal on a route with both an agent and a flow ID.
`receipt-replay.json` repeats the issue request on the same route scope and
returns the same bytes without contacting GitHub again. `agent_repository_conflict.json`
uses another agent's repository. `delegating_scope_required.json` uses a
classic (non-flow) route from the code-tools module, AFT, whose scope names
no acting agent.
The Fonso's own bot no longer needs connector home. The residence and move
refusals are covered separately in the participant tests.

The write path uses `bot_request`'s gates, so callers see
`agent_repository_conflict{…}` and `delegating_scope_required`, not the read-side
codes `repository_not_visible` and `agent_identity_required`.

Regenerate from the repository root on Linux:

```sh
PLEXUS_REGENERATE_GITHUB_REACT_SAMPLES=1 cargo test --locked -p plexus-module --features plexus-module/test-support --lib github_react_samples_match_handler_replies
```

The same test without the environment variable compares all checked-in captures
and `SHA256SUMS`, which covers this README and all five samples.
