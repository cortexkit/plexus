`README.md`, the four `catalog_consumer.check` request samples, the
`replaces-mismatch.json` and `replaced-package-unavailable.json` refusal
samples, and the four `packages/*.tar` archives were copied byte for byte from
the Agents and Projects (`cortexkit/entorhinal`) export of
`catalog-consumer-replaces-v1`, rebuilt from real plugin packages.

- Upstream commit: `94b9e331f45e0b8523b467c7e98b505f335474b8` (before its tag).
  The folder is unchanged at the later upstream commit `12911778`.
- Upstream tag: pending.
- Upstream folder `SHA256SUMS` SHA-256:
  `c4b8f4023c3d5e370bdad4036d8f2dc28a14b011b6466a61a5688635fb8c9de1`.

At this commit every compact/v2 request carries `accepts: ["picks.note"]`
as the first member of `params`; the requests are otherwise unchanged from the
earlier vendored copy (upstream `9f003f1d`), and the archives are the same.

Every vendored sample and archive has the same SHA-256 here as in the upstream
`SHA256SUMS`. Upstream no longer lists `README.md` there, so its line in this
folder's `SHA256SUMS` was computed from the vendored copy.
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
