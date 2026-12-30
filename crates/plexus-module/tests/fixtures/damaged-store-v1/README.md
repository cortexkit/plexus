# A damaged file at the start

What Service Connections says while a damaged file keeps it from working: `health` is its reply to
`health.check` without `metrics`, `refused_call` is the error that every call and every new route
gets. Both come from the real start with such a file.

- `database.json`: `store.db` can't be read. The cause belongs to `cortexkit-store`, whose own list
  has its words.
- `list-of-removed-permissions.json`: a record in one of the lists beside the database can't be read.

It has called itself ready all the while, because the daemon would otherwise answer
`module_warming` for it, and callers would ask again for ever. The file is never changed.

Record again with `PLEXUS_REGENERATE_PLUGIN_ACCESS_FIXTURES=1 cargo test --locked -p plexus-module
--features plexus-module/test-support --lib startup_tests::`, then write the checksums.
