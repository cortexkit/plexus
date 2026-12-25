# Plexus plugin check replies

Plexus's `plugin_check_reply_fixtures_match_bytes` test captures these compact
replies, including the outer `result` envelope, from its own
`catalog_consumer.check` handler. They pin the provider IDs for the install-time
Connect rows: Linear uses OAuth, Sentry and Exa use an API key (Exa's provider
is `exa` with no `resource`), and grep.app needs no
credentials and keeps its legacy reply bytes. General MCP sign-in also names the
exact transport address as `resource`.

Regenerate from the repository root:

```
PLEXUS_REGENERATE_PLUGIN_CHECK_REPLIES=1 cargo test --locked -p plexus-module --features plexus-module/test-support --lib catalog_consumer::tests::plugin_check_reply_fixtures_match_bytes -- --exact
```

Then run `shasum -a 256 README.md *.json > SHA256SUMS` in this directory.
