# Service Connections causes v1

The recorded replies come from the app and catalog-consumer handlers. The
confirmation peer is a test stand-in. The overview keeps its existing problem
and digest. An install review
sends causes only when the request names `refusals.causes` in `accepts`.

To record again from the repository root, run these in order:

```sh
PLEXUS_REGENERATE_REASONS=1 cargo test --locked -p plexus-module --features plexus-module/test-support --test it causes_flag::
PLEXUS_REGENERATE_REASONS=1 cargo test --locked -p plexus-module --features plexus-module/test-support --lib connections_app_tests::app_ops::reasons::
```

The command-line test captures `--causes` without any settings or store. The
handler test records the replies and writes the checksums for the folder.
