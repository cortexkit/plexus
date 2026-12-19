# Catalog consumer check replacements (v1)

A stand-in plugin consumer declares
`ck-catalog-consumer-check-replaces/v1` in `capabilities.provides` unless a
sample says otherwise. Each `request_bytes` string is the UTF-8 JSON request
body for `catalog_consumer.check`, recorded at the consumer transport from
`catalog.review_prepare`. The generator refreshes a review with a fixed
fixture connection reference, so it does not have to mask request bytes.

| File | Scenario |
| --- | --- |
| `first-install.json` | First install; no `replaces`. |
| `update.json` | Update from the exact `1.0.0` pin in the fleet lock to `2.0.0`. |
| `present-dependency.json` | An added plugin depends on an installed connectorless plugin. The dependency is `status: "present"` and has no `replaces`. |
| `update-without-capability.json` | The same update as `update.json` to a non-advertising consumer; only `replaces` is absent. |
| `null-update.json` | An opted-in consumer answers with `update: null`. The review fails with `consumer_contract_violation`. |
| `replaces-mismatch.json` | An opted-in consumer reports `replaces_mismatch`. The review fails with `consumer_refused`. |
| `replaced-package-unavailable.json` | An opted-in consumer reports `replaced_package_unavailable`. The review fails with retryable `consumer_unavailable`. |
| `phone-update.json` | The paired phone prepares a successful update review, applies it with `catalog.review_apply_checked`, and reads its applied status. |
| `phone-null-update.json` | The paired phone's prepare fails with `consumer_contract_violation`. |
| `phone-replaces-mismatch.json` | The paired phone's prepare fails with `consumer_refused`, preserving `replaces_mismatch`. |
| `phone-replaced-package-unavailable.json` | The paired phone's prepare gets a retryable refusal. A read failure at apply finishes that key as refused. A new review applies with a fresh key, both with and without `replaces` on prepare. The two recovery flows start from separate copies of the same installed version. |

For refusal cases, `consumer_reply_bytes` is the stand-in's reply body,
`review_request_bytes` is the app's review request body, and
`review_refusal_bytes` is the handler's refusal body. No new review is stored.
The refusal items preserve the consumer's full `reason`, including detail
after the leading code and colon.

The paired-phone samples record the app's requests and handler outcomes as
`request_bytes` and `reply_bytes`. These samples mask generated review IDs,
connection references, and review digests consistently across each exchange.
Every apply uses `catalog.review_apply_checked` on the paired phone route:
`phone-apply` in `phone-update.json`, and `phone-replacement-apply-unavailable`,
`phone-replacement-apply-new-key`, `phone-plain-apply-unavailable`, and
`phone-plain-apply-new-key` in `phone-replaced-package-unavailable.json`.
Only apply creates a review status entry. If the consumer is unavailable
before the write, the immediate apply refusal has `detail.retryable: true`.
`catalog.review_status` reports `{state: "refused", code: "consumer_unavailable"}`
without a `retryable` field. The old key cannot write and does not block a
replacement review. Prepare a new review and apply it with a new key.

`replaces` uses the ordinary package entry shape without `status`:

- Signed ability, flow, persona, plugin, role, and skill entries have `name`,
  `version`, `kind`, `manifest_sha256` (raw `ck.json`), `archive_sha256`,
  `publisher_fingerprint`, `root`, `range`, `trust`, `capabilities`,
  `has_scripts`, and `root_certified`.
- Signed memory profile entries use those same fields and include `role`
  when the pin carries a memory role.
- GitHub skill entries instead have `name`, `version` (commit), `kind`,
  `source`, `repository`, `skill`, `content_sha256`, `root`, and `range`.

The installed archive for a signed entry can be read via
`catalog.read_member {archive_sha256, path: "ck.json"}`. An opted-in v2 plugin
consumer must return `update.from_version` equal to `replaces.version`.

`packages/` contains the exact, uncompressed archives used for these samples:
`plugin-base-skills-1.0.0.tar`, `plugin-dependent-1.0.0.tar`,
`plugin-linear-1.0.0.tar`, and `plugin-linear-2.0.0.tar`, all under `@cortexkit/`.
Do not rebuild the tar files from extracted members for digest checks. The
generator verifies the files against each package's `archive_sha256` and
verifies each archive's raw `ck.json` against `manifest_sha256`. It also runs
the publisher's own package check on every archive.

The Linear archives derive from the Linear plugin published from plexus commit
`04573168` (`plugins/linear`), copied into
`crates/entorhinal-module/tests/fixtures/plexus-linear-04573168/`:

- `plugin-linear-2.0.0.tar` holds the published `connector.json` and
  `GUIDE.md` byte for byte. Its `ck.json` differs from the published one only
  by `"version": "2.0.0"`.
- `plugin-linear-1.0.0.tar` holds the published `ck.json` and `GUIDE.md`. Its
  `connector.json` changes only the server address to
  `https://mcp.linear.app/sse`, and its `ck.json` lists that file's new
  `sha256`. The update therefore has two changed rows: `url`, from the old
  to the new server address, and `sign_in`, from the `mcp` sign-in at the old
  address to the `mcp` sign-in at the new one.
- `plugin-dependent-1.0.0.tar` has a full connector manifest in the same shape,
  copied from the Linear one with its own key, name, description, and address
  `https://mcp.example.com/dependent/mcp`.
- `plugin-base-skills-1.0.0.tar` is a plugin with no connector.

The request bytes and package archives are real end-to-end inputs for a
plugin consumer. The consumer replies (`consumer_reply_bytes`, and the review
facts inside the paired-phone `reply_bytes`) come from a stand-in shaped like
Service Connections' replies for these packages. The Linear `1.0.0` to
`2.0.0` update fact, including its `needs`, is copied exactly from the reply
Service Connections' real handler gave for these archives. Every connector
fact, with or without an update, needs the `mcp` sign-in at its server
address, so a successful paired-phone review also lists that sign-in in its
review-level `needs`, with a masked `connect_ref`. The connectorless plugin
needs nothing.

Verify or regenerate from the worktree root (addition of the environment
variable writes the samples):

```sh
cargo test --workspace --all-targets --locked -- catalog_consumer_replaces_v1
ENTO_WRITE_SERVED_VECTORS=1 cargo test --workspace --all-targets --locked -- catalog_consumer_replaces_v1
```
