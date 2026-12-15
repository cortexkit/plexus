# Plugin access v1.3 catalog samples

These two live replies come from the `head` preset, which serves the planner's
tool catalog, in the same installed and retired plugin cases as the tagged v1
fixtures. The installed and retired plugin behavior is
unchanged. The replies now carry the web search resume schema and deadline.
The tagged fixture directories are unchanged.

Regenerate with `PLEXUS_REGENERATE_PLUGIN_ACCESS_FIXTURES=1 cargo test
--locked -p plexus-module facade::plugin_tests::catalog_tracks_installs_guides_and_retired_names_without_restart`.
