# Service Connections permission words, v1

`list.json` is a `permissions.list` reply with invented rows. Together they
exercise every permission-row phrase in the published `causes.json`. `en.ftl`
gives the English. Among them are permissions for one address or
one website, permissions for several computers that this computer doesn't use
yet because it's still catching up with the others (`problem`), and rows without
words: a name was shortened, the bot's login is unknown, or too many
repositories are bound to it.

A row with words has an entry for its heading, its line, and its problem text
if present. `as_written` means to use the name already on the row. If any entry
can't be read, use the whole row in English. Words do not change what a permission
allows or how it is removed.

`plugin` names the plugin from the Catalog that a row is about, for its logo.
`service` does so for a row that is about GitHub and not about a plugin. A row
never has both, and one about a server that somebody added by hand has neither.

A release can share this folder as `plexus-permission-words-v1-pretag`. To
record it again, run:

```sh
PLEXUS_REGENERATE_PERMISSION_WORDS=1 cargo test --locked -p plexus-module --features plexus-core/test-support,plexus-module/test-support --lib permission_row_words_match_the_recorded_rows
```
