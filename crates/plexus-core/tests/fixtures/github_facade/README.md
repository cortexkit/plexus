# GitHub bot request replies

These are facade replies, before any tool-envelope wrapping. The mock tests in
`tests/it/github_facade_vendor_band/read_back.rs` compare the full JSON values
and check the transport order and durable receipt state.

| Fixture | GitHub transport sequence | Receipt |
| --- | --- | --- |
| `close-read-back-completed.json` | Comment posted, close times out, GET shows closed | Completed, with the original comment in the reply |
| `close-read-back-not-observed.json` | Comment posted, close times out, GET shows open | Same nonce can retry only the close; the original close may still land |
| `close-read-back-unknown.json` | Comment posted, close times out, GET also fails | Outcome unknown; replay does not send anything |
| `comment-timeout-unknown.json` | Comment times out; no close or GET | Outcome unknown; replay does not send anything |

`seen-marker-reaction.json` is the existing reaction caller/receipt fixture.
After updating a fixture, regenerate `SHA256SUMS` from this directory with
`shasum -a 256 *.json > SHA256SUMS`.
