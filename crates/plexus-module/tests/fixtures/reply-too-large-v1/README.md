# Remaining-tool reply guard: samples the readers approved

These JSON files are the exact compact response-frame bodies emitted by
`handle_tool_request_with_reply_guard`, with its rollout argument set per call.
The production gate, `remaining_tool_guard::ENABLED`, is on: Basal (flows and
codemode), core, Broca and Agent Runner passed these samples before it was
turned on. No result format, schema or semantics version changes here.

Each covered tool has a small reply and an oversized reply on both a `legacy`
route and a `capable` route whose real `route.bind` declares `tool-result/v1`.
The remaining tools do **not** advertise that result format in their catalog,
so both routes still use legacy whole-body accounting and existing envelopes.
Route capability alone cannot opt a tool into negotiated accounting.

The test compares every small reply byte for byte with the unguarded handler.
It also verifies that each oversized unguarded reply exceeds 65,536 bytes, that
the enabled final body fits the 65,536-byte limit as measured over the whole
legacy reply by `cortexkit-role-tool-provider`'s legacy counter, and
that invoking the guard never dispatches a second vendor request.

`events_get-single-copy-legacy.json` pins a successful read of an approximately
25 KB stored v1 body that would overflow if included in `result`, the text
block, and `structuredContent`. The complete body is in `result`, the text
identifies the event and its body size, and `structuredContent` is omitted.
A route that negotiated `tool-result/v1` and a legacy route use the same size
rule.

Oversized witnesses:

| Tool | Actual routed producer | Proposed size disposition |
| --- | --- | --- |
| `connections` | Connection list with one large stored identifier | Top-level `error`, `transmission:"completed"` |
| `catalog` | Connection action list with one large schema | Same completed error |
| `requests` | Request list with a large stored `args_snapshot` | Same completed error |
| `events` | `op:get` of an exact immutable stored body | Completed error, `retryable:false`, as `events_get`. An `op:list` of many watches is returned as one copy, as `events_get` does it; if that is still too large, the completed error names the filters `connection` and `subscription_id` |
| `invoke` | Completed mock vendor output | Keep dispatch envelope; replace only `result.response` with a nested error |
| `events_get` | Exact immutable stored version-1 body that cannot fit in `result` alone | Completed error, `retryable:false`; the message suggests reading version 2 when plexus has stored that event's version 2 envelope (the small normalized summary `events_get` returns for `version: 2`) |
| `tool.withdraw` | Oversized malformed-preset refusal before withdrawal | Preserve `invalid_request` and `field`; bound the preset echo |

The new completed error is
`{error:{code:"response_too_large",message,transmission:"completed",output_discarded:true}}`.
The invoke output error is
`{error:{code:"response_too_large",message,output_discarded:true}}` inside
`result.response`; reservation identity, transmission, retryability and
reconciliation remain execution evidence. Its message explicitly forbids replay.
`output_discarded` is new with this guard.

`events_get-oversized-v1-explicit-legacy.json` pins the same version-2 hint as
the default version-1 request. `events_get-oversized-no-v2-legacy.json` pins
the generic completed error for an older event that has no stored version 2
envelope, so there is nothing smaller to suggest.

Oversized refusals retain their own error code, retry hints and other operational
members. Caller-controlled string echoes are bounded with `refusal_echo`. If
needed, only free-form `detail` is dropped, with `detail_omitted:true` (also
new). If the remaining refusal still cannot fit, a final measured
`response_too_large` refusal is used; a malformed preset containing tens of
thousands of non-string elements exercises this last resort in the tests.
Oversized `access_pending` remains pending and keeps its elicitation identity;
it is not reported as completed. The normal-sized pending reply is unchanged.

The tests use isolated scratch SQLite stores and a mock transport, never a live
vendor or credential. To make the invoke sample reproducible, a test-only
producer seam changes the response's randomly generated reservation identifier
to `reservation-sample` before final rendering. The real engine still reserves
and dispatches normally. No response-frame bytes are normalized after sending.
Small read-only listings may be empty; the small withdrawal sample is an
ordinary missing-call-key refusal, not a fabricated held-call result.

`remaining_tool_guard_tests::handler_reply_fixtures_match_bytes` byte-compares
all 31 files and verifies `SHA256SUMS`. Deliberate regeneration:

```sh
PLEXUS_REGENERATE_REPLY_TOO_LARGE_V1=1 cargo test --locked -p plexus-module --features plexus-module/test-support remaining_tool_guard_tests::handler_reply_fixtures_match_bytes
```

Run on Linux as required by `.cortexkit/WORKER.md`. When regenerating remotely,
return the JSON files and `SHA256SUMS` to this directory, then review the diff.
No older fixture set is regenerated by this command. Additional tests exercise
both event-get aliases and stored versions, preserved unknown/failed/not-sent
dispatch states, oversized early refusals, pending identity and detail omission.
