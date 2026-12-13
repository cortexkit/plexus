Vendored byte for byte from SUBC's `vectors/catalog-state-v1/` at
`cbb95ed5050db4e4ac8f8d722e0fa5f6f96343e4` (`catalog-state-v1`).
The upstream `SHA256SUMS` has SHA-256
`24127e12c2f2a1d82d6415bc4b345ec8c08cba0c6027b814667919e8a30d8b3d`.

Run `python3 scripts/check-pinned-fixtures.py` from the Plexus root to verify
the manifest and all listed bytes. The upstream list replies record `running`
and `restarting`; Plexus tests use separate synthetic entries for `starting`,
terminal states and a nonce-verified running module.
