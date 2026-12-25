# Plugin review compact/v2 samples

These compact JSON files are replies captured from the real
`catalog_consumer::dispatch` handler by
`catalog_consumer::tests::review_v2`. Each sample includes the outer `result` or
`error` envelope. The in-process catalog peer serves signed package, connector,
and guide bytes; no connector code is run.

- `reviewed-zero.json`: a new reviewed plugin with explicit `reads` and
  `writes` counts, including zero writes.
- `linear-with-picks.json`: a Linear install check with a Fonso pick section,
  its canonical digest, and an empty compact fact choices array.
- `published-linear-with-picks.json`: the check for the published `plugins/linear/`
  package bytes. The install card distinguishes two Fonsos named Ada by
  their workspaces. The MCP sign-in resource is `https://mcp.linear.app/mcp`.
  Linear lists its tools after sign-in.
- `api-key.json`: the `@cortexkit/plugin-api-key` Exa check: a reviewed API-key
  plugin with explicit `reads` and `writes` counts and a provider-only `needs`
  entry (`exa`, no `resource`). The legacy reply without `review` lives at
  `../catalog-consumer-plexus-check/plugin-check-api-key.json`.
- `from-server-resource.json`: a new `from_server` plugin whose exact,
  unnormalized MCP address is both the connector URL and OAuth resource. Action
  counts are absent because the server has not been contacted.
- `same-provider-resources.json`: two plugins on provider `mcp`, in request
  order, with distinct resources.
- `slack-first-install.json`: a first install check for `plugins/slack/`, with
  a provider-only `needs` entry (`slack`), labels for the requested Slack scopes,
  and a warning that the `deploy-slack-app` skill includes script files.
- `scopes-*.json`: a Google Workspace first install and updates that widen,
  narrow, or drop its scopes, including when the update drops the connector.
- `update-keeps-access.json`: an update where existing Fonsos keep access,
  with a removed-action row. The test also checks an unchanged installed version and
  requires `rows: []`.
- `update-action-rows.json`: a reviewed update with added, changed, and removed action rows, including titles.
- `update-action-rows-keeps-access.json`: a narrower reviewed update removing a titled action while keeping access.
- `update-connector-added.json`: a plugin gaining its first connector has an
  update from the exact replaced version, with added connector and sign-in rows.
- `update-replaces-mismatch.json`: the installed record disagrees with the
  `replaces` pin; the check refuses with `replaces_mismatch` (not retryable).
- `update-replaced-unreadable.json`: the old package cannot be read; the check
  refuses with `replaced_package_unavailable` (retryable).
- `update-sign-in-added.json`: a credential-free connector gains Linear OAuth sign-in.
- `update-sign-in-changed.json`: a connector changes from Linear to resource-bound MCP OAuth sign-in.
- `update-tools-changed.json`: a connector moves from reviewed actions to server-listed tools, removing its reviewed actions.
- `update-url.json`: an update to the exact server address. It has
  `keeps_access: false` and a `changed` row labelled `url` with both addresses.

Action `before` and `after` values contain only `risk`, `ask_first`, target kinds,
and, when the manifest has `words.to`, the short title derived from that phrase.
Changes limited to input schemas, HTTP shapes, or error-signal rules do not
create action rows.
- `connectorless.json`: a plugin containing only bundled skills or flows. Its
  checked fact has `connector: null` and empty needs, warnings, and choices.
  The test also checks that replacing an installed connector with this package
  adds a `removed` connector row.
- `old-mode.json`: a request without `review`, byte-identical to
  `../catalog-consumer-plexus-check/plugin-check-linear.json`. The test also
  checks that unknown and non-string `review` values retain these bytes.
- `review-too-large.json`: the refusal for a compact reply exceeding 1 MiB of
  canonical JSON. The size test separately checks that exactly 1 MiB is
  accepted.

Every accepted compact/v2 check has one fact per added plugin, including a
null connector for a package that adds no service connection. Facts always have
an empty `choices` array; install-card picks appear only under `card_picks`.
A refused check keeps the existing refusal reply and has no `facts` member;
each refusal already names its package.

## The replaced version

Entorhinal sends `replaces` on added entries that update an installed package,
and only when the consumer advertises `ck-catalog-consumer-check-replaces/v1`.
It is a package pin with the same name and kind and the installed version,
manifest digest, and archive digest. If Service Connections has an install
record, the version and both digests must match that record. Otherwise the check
reads and verifies the old package by the pin before comparing its connector.
An accepted update never has `update: null`. First installs omit `replaces` and
have `update: null`; requests without the pin still support the legacy comparison
against an existing install record.

A `present` plugin is a dependency, not an added entry. Its own package manifest
determines whether it has a connector. Without one it needs no install record;
with one, the record must match the package name and both digests.

## Update rows

An update fact's `update` holds `from_version` (string), `keeps_access`
(boolean), `rows`, and, only when the scope set changes, both `added_scopes`
and `removed_scopes` (arrays of `{scope, label}` with `label` a string or
null). Each row is `{change, label, before?, after?}`. `change` is `added`
(only `after`), `removed` (only `before`) or `changed` (both). The labels form
a closed set:

| `label` | changes | `before` / `after` value |
| --- | --- | --- |
| `connector` | added, removed | `{name, url, tools, reads?, writes?}`; `tools` is `from_server` or `reviewed`, and the integer counts appear only for `reviewed`. An added connector uses the full connector fact, including `scopes` when declared. |
| `url` | changed | the server address, a string |
| `tools` | changed | `"from_server"` or `"reviewed"` |
| `sign_in` | added, removed, changed | `{provider, resource?}`; `resource` only for the general MCP sign-in |
| any other value | added, removed, changed | an action name: `{risk, ask_first, targets, title?}`, where `targets` lists target kinds and `title` appears only with reviewed wording |

A server-listed plugin's tools changing on the server is approved as a held tool
revision, not in the install review. Action rows still appear for a server-listed
plugin when its package's reviewed overrides (`actions_baseline`) change.
When a package gains its first connector, the connector is one row rather than
one row per action, and a sign-in row is added if the connector requires it.

Regenerate the replies from the repository root:

```
PLEXUS_REGENERATE_PLUGIN_REVIEW_V2_REPLIES=1 cargo test --locked -p plexus-module --features plexus-module/test-support --lib catalog_consumer::tests::review_v2::
```

Then run `shasum -a 256 README.md *.json > SHA256SUMS` in this directory.
