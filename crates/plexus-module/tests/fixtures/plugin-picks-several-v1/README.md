# One card for several plugins

When one card installs or updates several plugins, `card_picks` can have several
sections. The replies come from Plexus's own handler. The plugins, the Fonsos Ada
and Grace and all ids are invented.

`check.json` records `catalog_consumer.check` as Agents and Projects sends it. A
request whose `accepts` lists `picks.packages` gets one section for several plugins
where they share a question. Without that word each plugin gets its own section, in
the cases ending in `_split`:

- `three_new` and `three_new_split`: three new plugins, one question or three.
- `one_new_and_one_update_that_ends_access`: the new plugin's section comes first,
  then the update's, with the Fonsos that have access in `preselected`.
- `two_updates_end_access_same_fonsos` and its `_split` form: the same Fonsos may
  use both plugins, so one section names both when it may.
- `two_updates_end_access_different_fonsos`: one section for each plugin in either
  form.
- `one_update_ends_access_and_one_keeps_it`: only the first one is asked about.
- `over_the_limit`: two sections with 251 Fonsos each are more than 500 options.
  Every plugin on the card is refused with the same reason.
- `over_the_limit_split`: 200 Fonsos and three new plugins. One shared question
  would fit, three don't.

When a `compact/v2` check has two or more packages that aren't sent as `present`,
every section says which it is about: with
`package` and `version` for one, or with `packages`, a list of the two members sorted
by name, for several. Other checks never get these members; they get the shared
question. These three members are not part of `picks_digest`, which is
the SHA-256 of the canonical JSON of `{"sections": […]}` without them. Everything
else in a section is part of it.

`activation.json` records what each plugin got from an approved answer. Each entry
holds the check, the `catalog.card_status` exchange (Entorhinal's part, written by
the test) and the access after the install set became active:

- `every_section_answered`: each plugin gets the Fonsos of its own section.
- `one_section_missing`: the answer has no `alfonsos-3`, so nobody may use that
  section's plugin. The others get theirs.
- `split_sections_of_the_same_fonsos`: two updates whose shared question was split,
  answered differently.

Section keys are `alfonsos`, `alfonsos-2`, `alfonsos-3` and so on. A question names
at most three plugins, then "and N more", and fewer when the label would be longer
than 200 bytes. A card with exactly one package is as before; see `plugin-access-v1.7`
and `plugin-picks-preselected-v1`.

To regenerate, run
`PLEXUS_REGENERATE_PLUGIN_ACCESS_FIXTURES=1 cargo test --locked -p plexus-module --features plexus-module/test-support --lib several_plugin`,
then refresh `SHA256SUMS` with `shasum -a 256 README.md *.json > SHA256SUMS` in this
directory.
