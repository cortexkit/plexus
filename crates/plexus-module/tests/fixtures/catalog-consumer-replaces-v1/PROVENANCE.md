`README.md` and the four `catalog_consumer.check` request samples were copied
byte for byte from the Agents and Projects (`cortexkit/entorhinal`) pre-tag
export of `catalog-consumer-replaces-v1`.

- Upstream tag: pending.
- Upstream folder `SHA256SUMS` SHA-256:
  `3f8a0ab9c7eb8a905ccb3bde6999bb61efe9e6ca2430ebc7eeb783faf8cb3cce`.

Verify the vendored subset with `shasum -a 256 -c SHA256SUMS` from this directory.
The upstream `null-update.json`, `replaces-mismatch.json`,
`replaced-package-unavailable.json`, and `phone-*.json` samples are omitted
pending re-recording by Agents and Projects.

The request tests exercise check decoding and validation. End-to-end handler
tests await the package bytes from Agents and Projects so catalog reads can
verify the original manifest digests without changing the recorded requests.
