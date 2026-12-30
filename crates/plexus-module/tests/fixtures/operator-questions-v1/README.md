# Service Connections Verify it's you questions

Each JSON file is one `operator.confirm` request captured from a real handler
with `operator-confirm-words/v1` advertised. The names and addresses are test
data. The English rendered from `words` matches `summary` byte for byte. The
phrase definitions (`as: system_reason`) are published by `ck-plexus --causes`.

Regenerate from the repository root:

```sh
PLEXUS_REGENERATE_OPERATOR_QUESTIONS=1 cargo test --locked -p plexus-module --features plexus-module/test-support --lib -- operator_questions_for_ operator_question_for_one_fonso approval_names_the_connection an_allow_setting_for_a_listed_tool allow_check_summaries asking_first_where_calls_are_blocked adopting_with_picks accepting_a_changed_program_needs_this_computer switch_history_distinguishes
(cd crates/plexus-module/tests/fixtures/operator-questions-v1 && shasum -a 256 README.md ask_*.json > SHA256SUMS)
```
