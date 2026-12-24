# One card for several plugins

When one card installs or updates several plugins, `card_picks` can have several
sections. The replies come from Plexus's own handler. The plugins, the Fonsos Ada
and Grace and all ids are invented.

`check.json` records `catalog_consumer.check` as Agents and Projects sends it:

- `three_new`: three new plugins share one section.
- `one_new_and_one_update_that_ends_access`: the new plugin's section comes first,
  then the update's, with the Fonsos that have access in `preselected`.
- `two_updates_end_access_same_fonsos`: the same Fonsos may use both plugins, so
  one section names both.
- `two_updates_end_access_different_fonsos`: one section for each plugin.
- `one_update_ends_access_and_one_keeps_it`: only the first one is asked about.
- `over_the_limit`: two sections with 251 Fonsos each are more than 500 options.
  Every plugin on the card is refused with the same reason.

`activation.json` records what each plugin got from an approved answer. Each entry
holds the check, the `catalog.card_status` exchange (Entorhinal's part, written by
the test) and the access after the install set became active:

- `every_section_answered`: each plugin gets the Fonsos of its own section.
- `one_section_missing`: the answer has no `alfonsos-3`, so nobody may use that
  section's plugin. The others get theirs.

Section keys are `alfonsos`, `alfonsos-2`, `alfonsos-3` and so on. A question names
at most three plugins, then "and N more", and fewer when the label would be longer
than 200 bytes. `picks_digest` covers all sections. A card with exactly one new or
changed plugin is as before; see `plugin-access-v1.7` and
`plugin-picks-preselected-v1`.

To regenerate, run
`PLEXUS_REGENERATE_PLUGIN_ACCESS_FIXTURES=1 cargo test --locked -p plexus-module --lib several_plugin`,
then refresh `SHA256SUMS` with `shasum -a 256 README.md *.json > SHA256SUMS` in this
directory.
