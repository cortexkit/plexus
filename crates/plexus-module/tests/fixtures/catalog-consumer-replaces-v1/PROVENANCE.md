`README.md`, the four `catalog_consumer.check` request samples, the
`replaces-mismatch.json` and `replaced-package-unavailable.json` refusal
samples, and the four `packages/*.tar` archives were copied byte for byte from
the Agents and Projects (`cortexkit/entorhinal`) export of
`catalog-consumer-replaces-v1`, rebuilt from real plugin packages.

- Upstream commit: `9f003f1d` (main).
- Upstream tag: pending.
- Upstream folder `SHA256SUMS` SHA-256:
  `2d995342d4a7120047cfea137c932ec79dbe5a3151196e07331c27ff81c9ac81`.

Every vendored file has the same SHA-256 here as in the upstream `SHA256SUMS`.
Verify the vendored subset with `shasum -a 256 -c SHA256SUMS` from this directory.
The upstream `null-update.json` and `phone-*.json` samples are not vendored:
they record Agents and Projects' own review and phone flows, not inputs to
this consumer.

The Linear archives derive from this repository's `plugins/linear` at commit
`04573168`. `plugin-linear-2.0.0.tar` differs from it only by
`"version": "2.0.0"` in `ck.json`. In `plugin-linear-1.0.0.tar`, `connector.json`
uses the server address `https://mcp.linear.app/sse`, and `ck.json` lists that
file's `sha256`.

`src/catalog_consumer/tests/replaces_v1.rs` decodes each request and runs it
through the check handler, serving catalog reads from these archives by
digest.
