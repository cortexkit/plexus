# Role claim v1 served vectors

`records.json` captures two role operations through entorhinal's real
`ProjectsHandler::handle_served_request`. Each entry records the complete request
bytes, the route's caller principal, whether the handler returned a response or
refusal, and the exact successful response bytes. Refusals have no serialized
response body at this layer; `reply_bytes` uses the same vector representation as
the other served-vector sets: the structured error encoded as `{code, detail,
message}` (`detail` is `null` when absent).

Both requests use role `x` and a `reserved:plexus` route. The fixture
reproduces an unknown read using a foreign store with sharing
disabled, then restores the store's original machine before the take.

Cases, in order:

1. `never_read`: on a foreign store the role is still unknown (`known: false`).
2. `take_reserved_plexus`: the admission refusal for a take from `reserved:plexus`
   (`caller_forbidden`).

Role replies include no read time. A successful reply is the exact UTF-8 JSON
body, including its `result` envelope; successful object key order and whitespace
are not normalized before comparison.

`role.read` reports `held_elsewhere: true` only for a fresh hub view of an unexpired lease held by another current computer.

`read-hub.json`, `read-hub-peer-held.json`, `fence-hub.json`, and
`handback-requested.json` capture the selected hub backend. The original hub
read samples cover this computer without a live local watch and a legacy
holder. The peer-held sample reads `connector_home` from a second computer
after the holder renews its lease.

`local-read-fence.json` captures `role.read` and `role.fence` with sharing
disabled, while Plexus holds the `connector_home` lease and after it releases
it. Both states report generation 1 and the local box ID; only the live lease
reports `held_here: true`. The final pair shows a never-granted role, with
epoch and version zero and no holder. The local view is known and fresh even
when no lease is live. Local fences use `role:<name>` as their subject.

Files changed for `held_elsewhere`: `records.json`, `local-read-fence.json`,
`read-hub.json`, the new `read-hub-peer-held.json`, this README, and `SHA256SUMS`.
`SHA256SUMS` covers this README and all six JSON files.

Regenerate the vectors from the repository root with `nats-server` on `PATH`:

```sh
ENTO_WRITE_SERVED_VECTORS=1 cargo test --workspace --all-targets --locked -- role_claims_v1 --nocapture
ENTO_WRITE_SERVED_VECTORS=1 cargo test --workspace --all-targets --locked -- hub_cutover_holder_samples --nocapture
(cd test-vectors/role-claims-v1 && shasum -a 256 README.md records.json fence-hub.json handback-requested.json read-hub.json local-read-fence.json read-hub-peer-held.json > SHA256SUMS)
```

Without `ENTO_WRITE_SERVED_VECTORS=1`, the tests recreate the samples from the
real handler and byte-compare them with the published files.
