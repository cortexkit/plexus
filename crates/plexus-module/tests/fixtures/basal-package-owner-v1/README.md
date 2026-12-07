# Package owner vectors (v1)

Each JSON file records an exchange with Basal's real management op dispatch.
`request` is the JSON body (`method` and `params`). Successful replies carry
`reply.result`; refusals carry `reply.error` with `code`, `message`, and `detail`
when present. The files omit transport framing and metadata the daemon uses
to identify the caller.

Calls target `RouteTarget::ManagementSurface { module_id: "basal" }`. The
caller is attested as `reserved:plexus` (`Caller::Module { module_id: "plexus" }`),
except for `register-non-owner.json`, which uses `reserved:magic-context`.
That module is also admitted to package ops but does not own `github-bot`.
The caller is not a request parameter.

| Method | `params` |
| --- | --- |
| `package.register` | `{"manifest": "<manifest JSON text>", "script": "<JavaScript text>"}`. The strings are the exact contents of `packages/github-bot/manifest.json` and `packages/github-bot/flow.js`; the manifest supplies the package ID and version. |
| `flow.instance.ensure` | `{"package": "github-bot", "version": 1, "agent_id": "<agent ID>", "generation": 2}`. The agent and generation vary by case. |
| `flow.instance.remove` | `{"package": "github-bot", "agent_id": "<agent ID>", "generation": 3}`. The generation varies by case; there is no version field. |

| File | Exchange |
| --- | --- |
| `register-first.json` | First registration stores version 1 and files a pending card. |
| `register-same-bytes.json` | Repeating the same bytes while pending returns the same card with `new: false`. |
| `register-non-owner.json` | `magic-context` attempts to register the same bytes and is refused as a non-owner. |
| `ensure-version-pending.json` | Ensuring version 1 while the card is pending returns `version_pending` with `detail.retryable: true`. |
| `ensure-new.json` | After card approval the same ensure creates the agent's copy at generation 2, without another registration. |
| `register-approved.json` | Repeating the registration after approval returns the approved state. |
| `ensure-replay.json` | Repeating the ensure at generation 2 returns the original reply. |
| `ensure-generation-stale.json` | Generation 1 is stale; the detail names the current generation (2). |
| `remove-present.json` | Generation 3 removes the copy. |
| `ensure-generation-conflict.json` | An ensure at generation 3 conflicts with the remove recorded at that generation. |
| `remove-already-absent.json` | Generation 4 finds no copy to remove. |
| `ensure-agent-moved.json` | A moved agent is refused with its destination box in the detail. |
| `ensure-agent-archived.json` | An archived agent is refused with its archive ID in the detail. |

The harness uses synthetic agent, install, move, and archive IDs, declares the
Plexus ops and events in its mock catalog, and approves the card via mock consent.
It sets the install ID in the test store before card filing and uses the runtime's
move and archive transitions to set up those refusals. It does not edit replies
after dispatch.

`SHA256SUMS` covers all thirteen exchange files. Regenerate them with:

```sh
BASAL_WRITE_VECTORS=1 RUST_TEST_THREADS=1 cargo test --locked -p basal-module --test packages owner_vectors::package_owner_vectors_match_real_dispatch_and_sha256sums -- --exact
```

Run the same command without `BASAL_WRITE_VECTORS=1` to check for drift.
