# Entorhinal role-claim vectors

`role-claims-v1/` is copied byte for byte from Entorhinal's
`test-vectors/role-claims-v1/` at commit `fb1ddc43`. Entorhinal's `records.json`
comes from its real `role.read` and `role.take` handlers and is byte-compared in
its CI. The corpus also includes hub-mode samples.

`role-claims-v1/SHA256SUMS` is the unmodified upstream manifest. Its
`local-read-fence.json` entry corresponds to `role-local-read-1204/local-read-fence.json`
in Plexus, which now holds the `fb1ddc43` copy. To update the corpus, copy the
files and manifest unchanged and record the new Entorhinal commit here.

The tests in `src/role_lease_tests.rs` retarget the `never_read` reply in
`records.json` to `watch.github` and verify that it does not admit effects.
The other case is a refused `role.take` request from Plexus. The test fails
on any case name it doesn't know.

Both `read-hub.json` replies are retargeted from dreamer roles to
`watch.github`, and `read-hub-peer-held.json` from `connector_home`. The tests check that a reply for another role cannot grant
admission, that health records `source: "hub"`, and that stale replies do not
replace a confirmed role state. `read-hub-peer-held.json` confirms standby
health without granting admission. Plexus never calls `role.take`; the
operator runs `ck roles take`.
The `handback-requested.json` reply is tested as an unexpected answer to
`role.read`: the reader rejects it, leaves admission unchanged, and keeps
refusing effects until a fresh read confirms the hold. `fence-hub.json` is
included to preserve the upstream corpus, not replayed by the role
reader.
