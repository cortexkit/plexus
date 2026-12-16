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
  a provider-only `needs` entry (`slack`) and labels for the requested Slack scopes.
- `scopes-*.json`: a Google Workspace first install and updates that widen,
  narrow, or drop its scopes, including when the update drops the connector.
- `update-keeps-access.json`: an update where existing Fonsos keep access,
  with a removed-action row. The test also checks an unchanged installed version and
  requires `rows: []`.
- `update-url.json`: an update to the exact server address. It has
  `keeps_access: false` and a `changed` row labelled `url` with both addresses.

Action `before` and `after` values contain only `risk`, `ask_first`, target kinds,
and, when the manifest has `words.to`, the short title derived from that phrase.
Changes limited to input schemas, HTTP shapes, or error-signal rules do not
create action rows.
- `connectorless.json`: a plugin containing only bundled skills or flows. Its
  checked fact has `connector: null` and empty needs, warnings, and choices.
  The test also checks that replacing an installed connector with this package
  adds a `removed` connector row; the reverse transition has an `added` row.
- `old-mode.json`: a request without `review`, byte-identical to
  `../catalog-consumer-plexus-check/plugin-check-linear.json`. The test also
  checks that unknown and non-string `review` values retain these bytes.
- `review-too-large.json`: the refusal for a compact reply exceeding 1 MiB of
  canonical JSON. The size test separately checks that exactly 1 MiB is
  accepted.

Every accepted compact/v2 check has one fact per requested plugin, including a
null connector for a package that adds no service connection. Facts always have
an empty `choices` array; install-card picks appear only under `card_picks`.
A refused check keeps the existing refusal reply and has no `facts` member;
each refusal already names its package.

Regenerate the replies from the repository root:

```
PLEXUS_REGENERATE_PLUGIN_REVIEW_V2_REPLIES=1 cargo test --locked -p plexus-module --lib catalog_consumer::tests::review_v2::
```

Then run `shasum -a 256 README.md *.json > SHA256SUMS` in this directory.
