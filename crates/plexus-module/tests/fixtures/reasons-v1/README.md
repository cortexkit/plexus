# Service Connections causes v1

The recorded replies come from the app and catalog-consumer handlers. The
confirmation peer is a test stand-in. The overview keeps its existing problem
and digest. An install review
sends causes only when the request names `refusals.causes` in `accepts`.

Since the version after 0.1.4, health and `ck doctor` give causes, too:

- `health-degraded.json` and `health-healthy.json`: the reply to `health.check` without its
  `metrics`. What degrades comes first, then notes, and what is only information last, at most
  eight entries. If one finding can't be put into a cause yet, there is no `causes` at all, and
  `summary` and `detail` say everything as before.
- `health-shared-permissions-wait.json`: healthy with a note because Connected Devices has not
  yet sent the first key book saying which group this computer belongs to, if any.
- `doctor-damaged-list.json`: what `ck-plexus doctor check --json` prints for a damaged list of
  removed permissions.
- `rules-add-disk-full.json`: a refusal because the disk is full. The entry belongs to
  `cortexkit-store`, whose own list has its words.

To record again from the repository root, run these in order:

```sh
PLEXUS_REGENERATE_REASONS=1 cargo test --locked -p plexus-module --features plexus-module/test-support --test it causes_flag::
PLEXUS_REGENERATE_REASONS=1 cargo test --locked -p plexus-module --features plexus-module/test-support --lib connections_app_tests::app_ops::reasons::
```

The command-line test captures `--causes` without any settings or store. The
handler test records the replies and writes the checksums for the folder.
