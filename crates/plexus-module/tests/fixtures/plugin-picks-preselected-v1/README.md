# Fonsos that start ticked on an update card

`check.json` records `catalog_consumer.check` for a Linear 1.0.0 to 2.0.0 update
that moves the server to another address and so ends every Fonso's access. Each
request holds the members of Agents and Projects' check that Plexus reads. The
replies come from Plexus's own handler.

- `one_of_three`: one of three Fonsos has access. The pick section has
  `preselected` with its id.
- `all_three`: all have access. The ids stand in the order of `options`.
- `not_accepted`: the same as the first case, but `accepts` doesn't list
  `picks.preselected`, so the section doesn't have the member.

`preselected` is a non-empty list of ids from the same section's `options`, each
once, in the order of the options. Plexus sends it only for an update that ends
access, only on a `compact/v2` review and only when `accepts` lists
`picks.preselected`. It is part of the section, so `picks_digest` covers it. An app
ticks these options when the card opens, and the person can change them. Only the
options ticked at approval are picked: `preselected` by itself gives nobody access.
Reading the same open card again ticks nothing a second time. A new review starts
from its own `preselected`, because it can offer other Fonsos or other rights.

To regenerate, run
`PLEXUS_REGENERATE_PLUGIN_ACCESS_FIXTURES=1 cargo test --locked -p plexus-module --features plexus-module/test-support --lib preselected_samples_are_recorded`,
then refresh `SHA256SUMS` with `shasum -a 256 *.json > SHA256SUMS` in this
directory.
