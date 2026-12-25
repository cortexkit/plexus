# GitHub issue and PR notice samples

These three v2 captures use the real Plexus outbox drain and a recording bus
publisher. All repositories, agents and GitHub identities are synthetic.

- `bound-issue.json`: `agent` is present and `author_is_agent_bot` is true.
- `bound-pr.json`: `agent` is present and `author_is_agent_bot` is false. The
  source login matches the bot, but GitHub identifies its type as `User`.
- `unbound-issue.json`: `agent` is absent and `author_is_agent_bot` is null.

The capture contains the subject, message ID, digest and filter headers passed
to the bus publisher. The bus notice itself has no payload: `body_bytes` is the
exact stored UTF-8 envelope, represented as a JSON string, which `events_get`
v2 serves to an authorized caller. Hash the decoded string to verify the notice
digest, or parse it as JSON to test a trigger. The agent label is a filter, not
authorization. Both v1 and v2 publish the same stored label, when present.

Regenerate from the repository root on Linux:

```sh
PLEXUS_REGENERATE_GITHUB_AGENT_HEADER_SAMPLES=1 cargo test --locked -p plexus-module --features plexus-module/test-support --lib github_agent_header_samples_match_outbox_notices
```

The same test without the environment variable compares the checked-in captures
and `SHA256SUMS`, which covers this README and all three samples.
