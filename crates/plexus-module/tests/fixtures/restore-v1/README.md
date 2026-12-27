# Service Connections restore replies

`restore.json` is a synthetic handoff for a backup from another computer.
`answers.jsonl` contains a check, then a progress line and placement, followed
by undo, repeated undo, a newer database refusal, and a held-store refusal.
The placement leaves one thing to do: a program that the person had added runs
on the new computer only after it's in the settings there again. `todo` has the
form of a cause (`cortexkit-causes`), and its code stands in `ck-plexus --causes`.
The test substitutes an illustrative undo path and a check size because the
private folder and the SQLite file size differ across runs and systems.

Regenerate with `PLEXUS_REGENERATE_RESTORE_FIXTURES=1 cargo test --locked -p plexus-module --features plexus-module/test-support --lib restore_records_the_cli_examples`, then run `shasum -a 256 README.md answers.jsonl restore.json > SHA256SUMS` from this folder.
