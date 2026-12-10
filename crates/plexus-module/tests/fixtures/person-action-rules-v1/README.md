# Person action rules wire samples

The tests below record actual handler output and compare it with the JSON and
`SHA256SUMS`. Regenerate on Linux with the commands below; do not edit the
samples by hand.

`local-consent-request.json` captures the scoped `consent.request` body sent
by Plexus for a test-only manifest that declares an `email` target on `/to`
and can reach the ordinary consent gate without an additional approval service.
It does not call `gmail.send`, which production refuses before filing a card
because that additional service isn't configured. The test checks
the generated requester ref and remaining lifetime before replacing them with
fixed values. The digest, preview, wording, option IDs and effects come from
the requester. `approve`, `always_exact` and `always_scope` all grant; `deny`
declines.

To regenerate the sample and its checksum:

```sh
PLEXUS_REGENERATE_LOCAL_CARD_FIXTURE=1 cargo test --locked -p plexus-module --test it local_card_email_sample_matches_the_requester
```

`app-ops.json` captures the operator-app handlers through the Plexus provider
frame loop and a test peer answering `operator.confirm`. Keys use underscores
in place of dots in operation names. The successful cases are `rules_add`,
`rules_add_unchanged`, `policies_list`, `policies_set` (narrowing without a
check), `policies_set_allow` (widening with a check), and `audit_list`.

- `not_admitted` shows the admission refusal.
- `check_declined` and `check_unavailable` show the two results for a rule
  check; `policies_set_check_declined` and `policies_set_check_unavailable`
  show the same results for a policy check. A declined check uses a `Response`
  frame with `outcome: "declined"`; an unavailable check uses an `Error` frame.
- `invalid_kind`, `invalid_scope`, and `invalid_value` show input refusals.
- `unknown_connection`, `unknown_action`, and `foreign_connection` show lookup
  refusals. The foreign connection is reported as unknown, not as somebody
  else's connection.
- `check_summary_too_long` and `store_failure` show two other error paths.

The captures normalize generated rule IDs to `plxr_fixture` and the audit
entry's timestamp to a fixed millisecond value. All other fields come from the
handlers unchanged.

Regenerate on Linux with:

```sh
PLEXUS_REGENERATE_APP_OPS_FIXTURES=1 cargo test --locked -p plexus-module --lib connections_app_tests::app_ops::samples::app_operation_samples
```

`permissions-list.json` captures five rows from the permissions list handler:
an exact address, a domain, an action rule, a deny, and an allow that covers any
local agent (shown as “any Alfonso”). The test fleet names the individual agent
ALF. The test uses fixed UTC dates and replaces the random rule IDs with named
placeholders; labels and other fields come from the handler unchanged.
The flat `permissions/v1` wire row serializes the subject label (`subject.label`)
as `subject_label` and the scope label (`scope.label`) as `scope_label`.
`scope` is the `target_rule` or `action_rule` token, not a nested object. There
is no `origin` field; a rule made by a card includes `card_ref` and wording that
names the answer date.

Regenerate on Linux with:

```sh
PLEXUS_REGENERATE_PERMISSIONS_RULE_FIXTURE=1 cargo test --locked -p plexus-module --lib permissions_list_rule_samples
```

## Changes to earlier samples

No fixture folder outside this corpus changed. The new local card sample above
shows the labels `Allow once` and `Don't allow`. The paired cards' existing
four choices and the `federated_rows` samples are unchanged.
