# Service Connections restore replies

`restore.json` is a synthetic handoff for a backup from another computer.
`answers.jsonl` contains a check, then a progress line and placement, followed
by undo, repeated undo, a newer database refusal, and a held-store refusal.
The test substitutes an illustrative undo path and a check size because the
private folder and the SQLite file size differ across runs and systems.

Regenerate with `PLEXUS_REGENERATE_RESTORE_FIXTURES=1 cargo test --locked -p plexus-module --features plexus-module/test-support --lib restore_records_the_cli_examples`, then run `shasum -a 256 README.md answers.jsonl restore.json > SHA256SUMS` from this folder.
