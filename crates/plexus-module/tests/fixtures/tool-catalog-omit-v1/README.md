# `tool-catalog-tools-omit/v1` samples

Each `*.request.json` is the arguments object for `tool.catalog`. Each
`*.reply.json` contains the exact response or error frame body, without a
trailing newline. The test records the bodies from Plexus's handler as the
reserved `prefrontal` principal, using the `head` preset.

| Pair | Result |
| --- | --- |
| `omit-unknown` | Both search tools in provider order, with the stale name in `omitted` |
| `omit-all` | No tools, with both unserved names in `omitted` in request order |
| `omit-direct` | Only the served direct tool; the unserved direct name remains in `omitted` |
| `refuse-bad-value` | `invalid_request` at `params.tools_missing` |

Concrete plugin names are omitted; callers select head-preset plugin tools by
capability tag, not by concrete name.

`upstream-catalog-tools.json` is an unmodified copy of the
`cortexkit-role-tool-provider` 0.15.39 `test-vectors/tool-provider-v1/catalog-tools.json`.
The test replays those cases against Plexus, mapping `example_read` to `web_search`
and `example_find` to `github_code_search`. The head preset has no counterpart for
`example_write`, which is only in the expected full list.

To regenerate the four pairs in a writable Linux checkout, run the following,
review the JSON and `SHA256SUMS`, and rerun without the flag:

```sh
PLEXUS_REGENERATE_CATALOG_OMIT_FIXTURES=1 cargo test --locked -p plexus-module --features plexus-module/test-support --lib catalog_omit_wire_vectors_match_reply
```
