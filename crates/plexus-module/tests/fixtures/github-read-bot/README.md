# GitHub bot read vectors

Wire vectors for the agent bot reads on the `github_read` tool, for AFT's `gh`
shim. Each regular vector is three files:

- `<name>.request.json`: `scope` is the scope stamp the daemon put on the
  route (`{"kind": "head", "agent_id": ...}`, `{"kind": "worker",
  "on_behalf_of_agent": ...}`, or a stamp naming neither), and `call` is the
  exact tool-call body AFT sends (`{"name": "github_read", "arguments": ...}`)
  on a route carried by `reserved:aft`.
- `<name>.github.json`: the GitHub side, which the replay supplies through a
  mock transport. `replies` maps each catalog action to what plexus's REST
  transport would hand back for it (`success`, the transport's reply envelope,
  or `vendor_error`, the code it reports for a non-2xx answer or an oversized
  body). `setup.reads_spent` pre-spends that many units of the bot's hourly
  read budget. `expected_requests` lists every governed GitHub request plexus
  must send, in order, with its connection and exact vendor arguments; an
  empty list means the call is refused before anything is sent.
- `<name>.reply.json`: the reply frame body plexus answers with.

`github_read_frame_tests::bot_read_vector_tests::every_bot_read_vector_replays_byte_for_byte`
in `crates/plexus-module/src/bot_read_vector_tests.rs` replays the vectors with
request files through the real tool-call handler (`handle_tool_request`) and compares the reply body
byte for byte with `<name>.reply.json` after re-serializing that file
compactly (keys sorted, which is how the handler serializes too). The test
also fails if no vector covers one of the actions or refusal codes.

One exception: `read_budget_exhausted` carries `retry_after_ms`, which depends
on the clock at replay time. The replay checks it is between 1 and 3,600,000
and then uses the vector's value for `error.retry_after_ms` before comparing
bytes. Every other reply is compared exactly.

Regenerate the reply files after an intended change with

    PLEXUS_REGENERATE_BOT_READ_VECTORS=1 cargo test --locked -p plexus-module --features plexus-module/test-support github_read_frame_tests::bot_read_vector_tests::every_bot_read_vector_replays_byte_for_byte -- --exact

and review the diff: these replies are a contract AFT reads.

`refused-policy-token-scope-unavailable.reply.json` is a reply-only sample.
It comes from the same frame handler, but uses a fake vault that refuses
`credential.policy_token` with `policy_token_scope_unavailable` / `permanent`
/ `mode: grants` and no `reason`. The reply carries `bot_permission_not_given`
and the fallback App sentence, since the vault named no `reason`.
Regenerate it with:

    PLEXUS_REGENERATE_BOT_READ_VECTORS=1 cargo test --locked -p plexus-module --features plexus-module/test-support bot_permissions::tests::token_tests::policy_token_scope_unavailable_is_a_non_retryable_bot_read -- --exact

## Reply shapes

The tool sends a lean legacy envelope, not `tool-result/v1`: success is
`{"result": R}`. It retains any other facade members, but adds no `content`,
`structuredContent` or `isError` copies. Basal flows and codemode programs,
and the fallback decoder in the `gh` shim of AFT (the CortexKit code-tools
module; used only when Plexus doesn't
advertise `github.read.bulk`), read the top-level facade members. The non-tool `github.read.bulk`
operation intentionally keeps its older wrapped bytes and larger limits.
For tool successes, R is

- `github.repo.get`: `{status, body, next_page}`; `body` is parsed JSON for
  `application/vnd.github+json` and a string for the raw, diff and patch media
  types; `next_page` is the page number of GitHub's `Link` `rel="next"`, else
  null.
- `github.search.code`, `github.search.issues`:
  `{total_count, incomplete_results, items, next_page}`.
- `github.pulls.open`: `{repository, prs, truncated}` from one fixed GraphQL
  snapshot of at most 100 open PRs. Each PR has `number`, `headRefName`,
  `headRefOid`, `updatedAt`, `mergeable`, `isInMergeQueue`, `unresolved_threads`
  and `threads_truncated`. `updatedAt` and the mergeability enum (including
  `UNKNOWN` while GitHub recomputes) are verbatim. Thread counts cover only
  the first 100 threads. `head_prefix`, when present, must be nonempty and
  filters those PRs locally; `truncated` still describes the unfiltered snapshot.
- `github.actions.job_log` (from AFT without `max_bytes`):
  `{body, offset, length, total_bytes}`. `offset`, `length` and `total_bytes`
  count raw log bytes: `length` is the bytes read from storage, so the next
  range starts at `offset + length`, and `total_bytes` is the log's length from
  storage's `Content-Range`. `body` is display text, not the raw slice: escape
  sequences (colour and other terminal codes) are removed, bytes that are not
  valid UTF-8 (a character split by the range edge) become U+FFFD, and the
  signed storage URL and the bot credential are redacted. So `body`'s byte
  length usually differs from `length`; check the range fields against the
  request and `total_bytes`, never against `body`. The
  tool's requested `length` defaults to and is clamped to 10,000 raw bytes;
  bulk retains its 1,048,576-byte limit. The
  `job-log-range-display-text` vector shows a range that begins with a colour
  code and ends inside a three-byte character.

A refusal is `{"error": {"code", "message", "transmission", ...}}`:

| code | extra fields | transmission |
| --- | --- | --- |
| `read_budget_exhausted` | `retry_after_ms` | `not_sent` |
| `repository_not_visible` | | `not_sent` |
| `endpoint_not_allowed` | `field` (`path`, `accept`, `q`, `query`, or the other argument refused) | `not_sent` |
| `response_too_large` | | `sent` |
| `agent_identity_required` | | `not_sent` |
| `vendor_error` | `status` (GitHub's HTTP status) | `sent` |
| `read_dispatch_failed` | `retryable` (boolean), `outcome` (including the same `retryable` value) | `not_sent`, `unknown`, `failed`, or `completed` without a response |
