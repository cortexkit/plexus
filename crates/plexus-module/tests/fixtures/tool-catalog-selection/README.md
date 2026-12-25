# Tool catalog selection vectors

Each `*.request.json` is the arguments object for `tool.catalog`.
Each `*.reply.json` is the exact body of the corresponding tool-provider response or
error frame, with no trailing newline. The fixture test sends these arguments
through the Plexus handler as the reserved `prefrontal` principal.

| Pair | Result |
| --- | --- |
| `head` | Legacy catalog, both search tools, no guides |
| `head-tools` | Both search tools and both guides, with tools in provider order |
| `head-direct-web` | Only `web_search` and its guide |
| `head-direct-empty` | No tools or guides; both tools are in `tools`, neither is in `direct` |
| `reader-code` | Only `code_search` and its guide |
| `refuse-direct-outside-tools` | `invalid_request` at `params.direct[0]` |
| `refuse-direct-repeated` | `invalid_request` at `params.direct[1]` |
| `refuse-direct-without-tools` | `invalid_request` at `params.direct` |
| `refuse-tool-outside-preset` | `invalid_request` at `params.tools[0]` |

To regenerate after an intentional wire change, run in a writable Linux
checkout, review the new JSON and `SHA256SUMS`, and rerun without the flag:

```sh
PLEXUS_REGENERATE_CATALOG_SELECTION_FIXTURES=1 cargo test --locked -p plexus-module --features plexus-module/test-support --lib tool_provider::tests::catalog_selection_wire_vectors_match_reply
```
