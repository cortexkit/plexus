# Plexus provenance: flow audience v1

Source repository: `basal`, recorded from Basal's real `flow.audience` handler.
Source directory: `test-vectors/flow-audience-v1/`.

`records.json`, `SHA256SUMS`, and `README.md` are vendored byte-for-byte.
The SHA-256 of `records.json` is
`a6e5362f1d71a10a8186f333e5458d6adb1ec701b2cb40e571be08b8ee02eeb5`.
Run `shasum -a 256 -c SHA256SUMS` in this directory to verify it.

Basal serves `flow.audience` because it approves automation flows. Its first
eight cases are byte-identical to the earlier Prefrontal reference; it has no
`flow_audience_conflict` case (Basal keeps one approved version per flow) and
adds `no-audience`, an approved flow with no declared audience, refused as
`flow_not_approved`.

Plexus decodes every case over its real subc lookup and parser in
`upstream_flow_audience_vectors_decode_through_plexus`.
The `unknown-field` case intentionally describes a malformed request;
Plexus asserts that its own request omits the extra field, then decodes the
recorded refusal as `flow_audience_unavailable`.
