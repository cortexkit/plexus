# Plugin access v1.7 check replies

`check.json` re-records the catalog consumer check replies that the tagged
[v1 sample](../plugin-access-v1/check.json) pinned, after one change to the
update that keeps existing access (`upgrade_preserving`):

- The Fonso section's label reads "Give more Fonsos access to {title}? Fonsos
  that already use it keep their access."
- Its options list only the Fonsos that do not already have access to the
  plugin. When every Fonso has access, the reply has no `card_picks` or
  `picks_digest`. In this sample no Fonso has access yet, so all three are
  listed.

Every other reply, including the first-install and revoking-update sections
and their digests, is byte-identical to what Plexus wrote just before this
change. Those replies differ from the v1 sample through earlier changes that
were not re-recorded there, to the card text and to the test packages the
sample is built from. The tagged fixture directories are unchanged.

`check-partial-access.json` records a preserving update where one of three Fonsos already has access, leaving two options and `max` = 2.

To regenerate `check.json`, run
`PLEXUS_REGENERATE_PLUGIN_ACCESS_FIXTURES=1 cargo test --locked -p plexus-module --features plexus-module/test-support --lib catalog_consumer::activation::tests::access::check_pins_labels_sorting_and_candidate_counts`,
then refresh `SHA256SUMS` with `shasum -a 256 *.json > SHA256SUMS` in this
directory.
