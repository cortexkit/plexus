# `tool-catalog-removed/v1` samples

Each `*.request.json` is the arguments object for `tool.catalog`, and its
`*.reply.json` is the exact response body, without a trailing newline. The
test calls the real handler as `basal` on a code-program route stamped with a
Fonso who may use the Zeta plugin.

| Pair | Result |
| --- | --- |
| `removed` | The unfiltered program list includes reasons for two tools the service removed, newest first. `zeta_Old_Search` keeps the server's spelling. |
| `omit-removed` | An explicit selection puts `zeta_Old_Search` in `omitted` but does not include `removed`. Explicit tool selection uses the ordinary catalog, not the program's plugin list. |

`catalog-removed.json` is an unmodified copy of `cortexkit-role-tool-provider`
0.15.41 `test-vectors/tool-provider-v1/catalog-removed.json`. The handler tests
cover the request shapes, opt-in and digest-only behavior, and live plugin
access. The upstream cases that select notices by explicit name exercise the
library's selection helper, not Plexus's explicit-selection route. The
unsupported-provider and reader cases do not apply to this handler.

To regenerate the two pairs in a writable Linux checkout, run the following,
review the JSON and `SHA256SUMS`, and rerun without the flag:

```sh
PLEXUS_REGENERATE_CATALOG_REMOVED_FIXTURES=1 cargo test --locked -p plexus-module --features plexus-module/test-support --lib catalog_removed_wire_vectors_match_reply
```
