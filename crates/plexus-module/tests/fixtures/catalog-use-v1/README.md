# Catalog use index replies

`served.json` records the replies of the served catalog use RPCs backed by a
signed, interleaved two-computer log. The writer and reader routes are included
with each request. The test substitutes `fixture-incarnation` for the serving
process's nonce; package incarnations are separate and kept as sent.

Changed and unchanged writes both return `{generation, incarnation, noop}`.
A retry of a successful request returns its recorded reply. `used_by` returns
the package and its current users sorted by user kind, user id and owner.

Basal and Prefrontal can report an agent only on the computer that holds it.
An agent move first settles those owners' saved reports and refuses new ones
until the transfer completes. Plexus and Cerebellum can report agents held on
another computer because their permissions stay with the reporting module.
For every owner, a `computer` row must name the reporting computer.
`plexus-remote-sync` records such a report, and `plexus-remote-used-by` shows
it on the peer. The `wrong-residence` case shows Basal refused for that agent.

Regenerate with `ENTO_WRITE_SERVED_VECTORS=1 cargo test --workspace --all-targets --locked -- catalog_use_wire_and_disjoint_reports_replan`,
then update `SHA256SUMS`.
