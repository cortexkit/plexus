# Plugin check replies with `asks`

These are raw `catalog_consumer.check` replies from the real handler in
`check_asks_samples_match_the_real_handler`. The test peer serves pinned package
bytes; it does not contact the connector servers.

| Sample | Checked change | Fact's `asks` |
| --- | --- | --- |
| `keeps-access.json` | Update drops an OAuth scope and keeps existing access. | `false` |
| `widens-scopes.json` | Update adds the Gmail compose scope. | Absent |
| `changes-tool-exception.json` | Update changes `search_issues` to ask first. | Absent |
| `removes-connector.json` | Update removes an installed connector. | Absent |
| `first-install.json` | First install of the Google Mail plugin. | Absent |
| `skills-only-update.json` | Neither version of the Notes plugin has a connector. | `false` |

`asks` is a sibling of `update` only in the raw check fact. Agents and Projects
strips it before review and hashing; the `plugin-review-v2` and
`plugin-review-v3*` fixtures preserve those review bytes.

Regenerate from the repository root:

```sh
PLEXUS_REGENERATE_PLUGIN_CHECK_ASKS_V1_REPLIES=1 cargo test --locked -p plexus-module --features plexus-module/test-support --lib check_asks_samples_match_the_real_handler
(cd crates/plexus-module/tests/fixtures/plugin-check-asks-v1 && shasum -a 256 README.md *.json > SHA256SUMS)
```
