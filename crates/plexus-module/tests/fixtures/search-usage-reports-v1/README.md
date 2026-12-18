# Search usage reports v1

These samples are the literal request bodies Service Connections sends to the
Spending Tracker's `spend.event.ingest` method for credential-backed search
connector calls. The test invokes each shipped provider action through
`GovernanceEngine::invoke_held_with_usage`, then delivers the durable outbox rows
through `UsageDrain` and a real daemon route to the Spending Tracker stand-in.
Exa contents and find-similar use the same governed connector path as Exa search.

The test supplies synthetic credentials only. It fixes the governance clock and
request ids so the captured bytes are deterministic; no dynamic fields are
rewritten after capture. Each JSON file is one compact request body plus a
trailing newline. `SHA256SUMS` covers every request body and this README.

All reports contain one **billed** `request` measurement with
`quantity_units = 1` and `quantity_exponent = 0`, and none contains
`charge_basis`. The Tracker derives the sign-in method from the prefix of
`auth_selection`.

| Provider | Provider id sent | Model sent | `auth_selection` form (synthetic) | Unit and quantities |
| --- | --- | --- | --- | --- |
| Exa search | `exa` | `search` | `apikey:exa` | `request`: 1 billed |
| Exa contents | `exa` | `contents` | `apikey:exa` | `request`: 1 billed |
| Exa find-similar | `exa` | `find-similar` | `apikey:exa` | `request`: 1 billed |
| Tavily | `tavily_rest` | `search` | `apikey:tavily` | `request`: 1 billed |
| Brave | `brave_rest` | `search` | `apikey:brave` | `request`: 1 billed |
| DeepSeek | `deepseek_rest` | `search` | `apikey:deepseek` | `request`: 1 billed |
| Firecrawl | `firecrawl_rest` | `search` | `apikey:firecrawl` | `request`: 1 billed |
| Jina | `jina_rest` | `search` | `apikey:jina` | `request`: 1 billed |
| Kagi | `kagi_rest` | `search` | `apikey:kagi` | `request`: 1 billed |
| Kimi | `kimi_rest` | `search` | `apikey:kimi-for-coding` | `request`: 1 billed |
| Ollama | `ollama_rest` | `search` | `apikey:ollama-cloud` | `request`: 1 billed |
| Parallel | `parallel_rest` | `search` | `apikey:parallel` | `request`: 1 billed |
| Perplexity | `perplexity_rest` | `search` | `apikey:perplexity` | `request`: 1 billed |
| Synthetic | `synthetic_rest` | `search` | `apikey:synthetic` | `request`: 1 billed |
| TinyFish | `tinyfish_rest` | `search` | `apikey:tinyfish` | `request`: 1 billed |
| SearXNG (credentialed) | `searxng_rest` | `search` | `apikey:searxng` | `request`: 1 billed |
| Z.AI | `zai` | `web_search_prime` | `apikey:zai` | `request`: 1 billed |

An action with a reviewed manifest `usage` declaration reports that Model
Catalog provider and model (the three Exa rows). Without one, the generic
connector report retains the connection's app key and action name, as the other
rows show.

## Regenerate

```sh
PLEXUS_REGENERATE_SEARCH_USAGE_REPORTS=1 \
  cargo test --locked -p plexus-module --test conformance \
  search_budget::usage_reports::
```

Without the environment variable, the same test compares every captured body,
the exact folder contents, and `SHA256SUMS` with the pinned files.
