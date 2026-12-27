# Web search spending-limit replies

These are full `web_search` response bodies from the production Plexus handler
under a real CortexKit module supervisor (the `subc` daemon). The stand-in Spending Tracker answers over its
management route. It returns the published `refuse` and `pending` verdicts;
Plexus refuses the search without reading a provider credential. Each refusal
is shown on a legacy route and on a route that negotiated `tool-result/v1`.

The legacy body carries its fields under `error`. The negotiated body puts the
same fields under `structuredContent` and names the code in `errorCode`.
Only the pending verdict includes a card. A refusal by the
limit also has `refused: {by: "policy"}`, so that no reader takes the tool for a broken one. Every fixture is
the response frame's JSON body followed by one newline.

The two wait timeout replies use the negotiated body and are captured in
process from the same tool handler with simulated time. Both are retryable
and say that nothing was sent.

`verdict.request.json` is the question that Plexus asks before a paid search.
`credential_id` is the vault's name of the key that will pay, the same as
`auth_selection` in the usage report, so that a limit for one key and its free
amount count. Only `request_id` is replaced by an example.

`budget-vectors/` contains the unmodified subset of the `budget/v1` vectors
used by the stand-in and the test, from `cortexkit-role-budget` 0.1.0 at commons
commit `94224008c8aaf2513f81bdbe4a2224c5938ebc3f` (`budget-v1`).

Run the conformance test with the existing bodies:

```sh
cargo test --locked -p plexus-module --features plexus-module/test-support --test conformance search_budget::
```

To capture new bodies, point `PLEXUS_REGENERATE_SEARCH_BUDGET_CAPTURES` at an
existing scratch directory and run the same test. It writes the response
bodies and the outbound budget request bodies there. Review the differences
before replacing the pinned response bodies and updating `SHA256SUMS`.
For the two timeout replies, run the recorder with the same environment:

```sh
cargo test --locked -p plexus-module --features plexus-module/test-support --lib web_search_records_spending_wait_timeout_replies
```
