# Provenance

Recorded by Plexus's own tests, not copied from another repository:

- `local-consent-request.json`: `consent_requester::plugin_card_files_a_transient_preview_and_dispatches_its_approval`
  in `crates/plexus-module/tests/it/consent_requester.rs`. The body is what the
  fake Cingulate module received over a real in-process subc daemon route,
  after the daemon's `catalog.list` reported `transient-preview/v1` and
  `transient-preview-once/v1` in the fake module's `capabilities.provides`.
- `paired-consent-request.json`: `a_paired_plugin_card_files_the_call_arguments_as_a_transient_preview`
  in `crates/plexus-core/src/governance_federated_transient_tests.rs`. The body
  is the params the paired-computer card path passed to the elicitation route.

Both were written against Cingulate's unreleased temporary-preview contract,
tag `transient-preview-v1` (cingulate `d2c01ac`), whose samples are vendored
under `../cingulate-consent-requester/vectors/transient-preview-v1/`.
