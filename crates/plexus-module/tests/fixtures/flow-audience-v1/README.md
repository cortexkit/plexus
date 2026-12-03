# Flow audience v1 wire samples

`records.json` contains requests and replies from Basal's `flow.audience`
handler. `caller` identifies the daemon-stamped principal on an unscoped
route; it is not part of the request body.

The first eight samples match the Plexus reference captured from Prefrontal,
including the success revisions and refusal codes. The reference case for
`flow_audience_conflict` is not recorded here: Basal enforces a single
approved head for each flow, so two approved versions cannot disagree.
The additional `no-audience` sample shows that an approved flow without a
declared delivery audience receives `flow_not_approved`, never global reach.

Run the real-handler comparison and checksum test with:

```sh
cargo test -p basal-module --locked --test audience audience_op_vectors_match_plexus_records -- --exact
```

To regenerate, run the same command with `BASAL_READER_VECTOR_OUTPUT` set to
a writable output directory. The test writes `records.json` and `SHA256SUMS`
under its `flow-audience-v1` subdirectory. Verify both together with
`shasum -a 256 -c SHA256SUMS` from this sample directory.
