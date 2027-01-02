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
declines. The Approvals stand-in advertises `card-check-setting/v1`, so the
filing carries `everyday: true`. It also advertises `transient-preview/v1` and
`transient-preview-once/v1`. The arguments are in `transient_preview`, which
Approvals keeps in memory only, and `complete: true` says that they are all
there. No card has a stored `preview`.

To regenerate the sample and its checksum:

```sh
PLEXUS_REGENERATE_LOCAL_CARD_FIXTURE=1 cargo test --locked -p plexus-module --features plexus-module/test-support --test it local_card_email_sample_matches_the_requester
```

`app-ops.json` captures the operator-app handlers through the Plexus provider
frame loop and a test peer answering `operator.confirm`. Keys use underscores
in place of dots in operation names. The successful cases pair a request with
its actual reply. `rules_add` and `rules_add_unchanged` show allow checks;
`rules_add_deny` narrows access without a check. `policies_set` narrows without
a check and `policies_set_allow` widens with a check. A `block` or `ask_first`
that holds back less than what is set now asks, too, with the same replies as
`allow`: `ask_first` where the action, or every action (`*`), is blocked
(`policies_set_ask_first_where_blocked`). Its summary then reads like "stop blocking Send mail in Test Mail (work). It asks you first then, unless you always allowed it". If the settings change while the person
answers, the reply is `operator_confirmation_unavailable` and nothing is saved.
`rules_add_stopped_by_deny` refuses an allow covered by the new domain deny
before asking the person to verify and returns the deny's ID in `detail.rule_id`.
The confirmation summaries use a reviewed action title or wording and the
connection display name, including the account label in `Test Mail (work)`.
They do not show internal connection IDs or action selectors.

- `not_admitted` shows the admission refusal.
- `check_declined` and `check_unavailable` show the two results for a rule
  check; `policies_set_check_declined` and `policies_set_check_unavailable`
  show the same results for a policy check. A declined check uses a `Response`
  frame with `outcome: "declined"`; an unavailable check uses an `Error` frame.
- `invalid_kind` and `invalid_scope` show `invalid_request` for unknown kind
  or scope tokens. `invalid_value`, `public_mail_domain`, and
  `target_kind_not_declared` show the distinct target refusals and field paths.
- `unknown_connection`, `unknown_action`, and `foreign_connection` show lookup
  refusals. The foreign connection is reported as unknown, not as somebody
  else's connection.
- `check_with_shortened_target` shows the English check when a target is too long
  to display in full. `store_failure` shows the store error path.

`policies_list` rows include the action's own `setting` (formerly `effect`,
null when unset), the catalog `default`, and the `in_force` effect (formerly
`baseline`). The effect in force comes from the first non-expired setting for
the action or `*`, falling back to the catalog default. The `*` row itself has
no `default` or `in_force` effect. Each row includes the catalog `action_label`
(falling back to the action name), the short per-action `title` (`Send mail`
from `words`, `Inspect` from the catalog title or name, or
`Actions without their own setting` for the `*` policy row), optional `words`
(`to` and `does`), and the sorted, distinct `targets` kinds declared for the action.

`rules` contains the connection's live rules, sorted by action, target (kind,
scope, value), then ID. Each rule has an `id`, `action`, `action_label`,
`title` (the same short per-action title as the policy row, except a `*`
rule reads `All tools`), `effect`
(`allow` or `deny`), Permissions `scope_label`, and optional
`words` and `card_ref`. A target rule also carries its `target` (`kind`, `scope`,
`value`). The holder is `agent` with `agent_id`, `any_local`, `module`, or
`paired` with a display `label` but no pairing identifiers. `rules_omitted`
counts rules that do not fit in the reply and is absent when all rules fit.
An allow shows `stopped_by` with the ID of the most specific live deny that
covers its entire target, action and holder scope. Partial overlap does not
add the field. A matching deny always wins at run time, regardless of scope.
Revoke a rule with `permissions.revoke` and its `id`.

`audit_list` entries retain their display text and add `verdict_code` (`allowed`,
`held`, `refused`), `reason_code`, and `outcome_code` (null when not recorded).
`verdict_code` only says whether the call was let through. What came of it stands in
`outcome_code`: `completed`, `failed` (the service reported an error), `not_sent`,
`unknown` or null. So a row counts as worked only with `completed`.
The holder is `agent` with `agent_id`, `module`, or `paired` without identifiers.
The existing `action_label` is joined by optional `words` and the same
short per-action `title` as the policy rows. The sample has a call that was
allowed, one whose card ran out without an answer (`consent_expired`) and one
whose card was withdrawn (`consent_withdrawn`). Nobody refused the last two,
although their `verdict_code` is `refused`: show their `reason`.

A call that asked reads `held` only while its request is open. After that it
reads `allowed` with `approved_by_person`, or `refused` with `consent_denied`,
`approval_expired` or `approval_withdrawn`. The call sent after a yes has no
entry of its own. Versions before 0.1.23 kept `held` for good and added that
second entry.

`history-of-calls-that-asked.json` records that with real calls of a code program: two that wait
(`first_page`), one that wasn't allowed and one that was allowed and ran (`second_page_after_an_answer`),
then the first page once more, on which a waiting call has got its yes. Its row keeps its `journal_id`
and its place. `ended_without_an_answer` has a call whose card ran out and one that ended because the
plugin was turned off for the Fonso. Its request IDs and times are replaced by fixed ones.

The captures normalize generated rule IDs and the audit entries' timestamps.
All other fields come from the handlers unchanged.

Regenerate on Linux with:

```sh
PLEXUS_REGENERATE_APP_OPS_FIXTURES=1 cargo test --locked -p plexus-module --features plexus-module/test-support --lib connections_app_tests::app_ops::samples::app_operation_samples
```

`permissions-list.json` captures five rows from the permissions list handler:
an exact address, a domain, an action rule, a deny, and an allow that covers any
local Fonso (shown as “any Fonso”). The test fleet names the individual Fonso
ALF. The test uses fixed UTC dates and replaces the random rule IDs with named
placeholders; labels and other fields come from the handler unchanged.
The flat `permissions/v1` wire row serializes the subject label (`subject.label`)
as `subject_label` and the scope label (`scope.label`) as `scope_label`.
The subject combines the connection display name with a capitalized verb phrase
from the manifest (`Test Mail (work): Send mail`) or, if the manifest has no
phrase for the action, its title (`Test Mail (work): Draft`). For a `*` rule,
it uses `All tools` in place of the title; the `*` policy row keeps
`Actions without their own setting`. The scope still gives
the holder and target details.
`scope` is the `target_rule` or `action_rule` token, not a nested object. There
is no `origin` field; a rule made by a card includes `card_ref` and wording that
names the answer date.
An allow rule omits `effect`, as a grant does; a deny rule carries `effect: "deny"`.
An allow that a deny covers completely has `stopped_by` with that deny's row `id`, as in
`policies.list`. None of these five rows is covered.

Regenerate on Linux with:

```sh
PLEXUS_REGENERATE_PERMISSIONS_RULE_FIXTURE=1 cargo test --locked -p plexus-module --features plexus-module/test-support --lib permissions_list_rule_samples
```

`rule-id-join.json` proves the phone's join: every `policies.list` rule `id`
is the same row's `permissions.list` row `id`, so `permissions.revoke {id}`
with the id taken from `policies.list` removes it from both lists. The capture
adds one deny rule for each holder kind `rules.add` accepts (`agent` with
`agent-a`, `any_local`) on one connection, reads `policies.list
{connection_id}` and the Permissions list (`permissions.list`), revokes the
agent rule through `permissions.revoke`, and reads both lists again. The test
asserts every `policies.list` rule id appears exactly once in the Permissions
list with the same holder kind (`any_local` in Policies is `any` in
Permissions, with the same `agent_id` for `agent` rules), and that the revoked
id is gone from both lists afterwards.

The Permissions rows are sorted by `id` so the sample stays byte-stable: the
handler returns them ordered by stored id, which is random. Generated rule ids
are replaced with `plxr_fixture_join_agent` and `plxr_fixture_join_any_local`
consistently everywhere the same id appears, and `granted_at_ms` is set to
`NOW_MS` (1767484800000), the same fixed timestamp the `app-ops.json`
`audit_list` entry uses. All other fields come from the
handlers unchanged. The revoke's `operator.confirm` summary names the rule
without its id; it renders the agent holder by id (`Agent-a ...`) while both
lists show the display name (`A Fonso (agent-a) ...`).

Regenerate on Linux with:

```sh
PLEXUS_REGENERATE_RULE_ID_JOIN_FIXTURE=1 cargo test --locked -p plexus-module --features plexus-module/test-support --lib connections_app_tests::app_ops::samples::rule_id_join_samples
```

`wildcard-action-rule.json` records one whole-action `*` allow rule through the
real handlers: the `rules.add` check carries the confirmation text
(`Let any Fonso use all tools in Test Mail (work) without asking`), the
`policies.list` rule row reads `All tools` for its `title`, and the
Permissions row reads `Test Mail (work): All tools` for its `subject_label`.
The generated rule id is replaced with `plxr_fixture_wildcard` everywhere it
appears, and `granted_at_ms` is set to `NOW_MS` (1767484800000). All other
fields come from the handlers unchanged.

Regenerate on Linux with:

```sh
PLEXUS_REGENERATE_WILDCARD_RULE_FIXTURE=1 cargo test --locked -p plexus-module --features plexus-module/test-support --lib connections_app_tests::app_ops::samples::wildcard_action_rule_samples
```

## Changes to earlier samples

The local card sample shows the labels `Allow once` and `Don't allow`. The
paired cards' existing four choices and the `federated_rows` samples are unchanged.

The local card's second fact is now `Effect: Changes data`, replacing the
internal `Risk: write` code. Its reviewed action title and choices are unchanged.

## Unavailable actions

`unavailable-actions.json` records replies from the Plexus app handlers. `send`
and `navigate` are quarantined. `policies.list` keeps the per-action row for
`send` because it has an exact saved `allow`; `available: false` tells the app
that the action cannot run. `navigate` has no saved setting and only a deny
rule. Its per-action policy row is absent, but its rule still appears with
`available: false` and can be revoked. The active `inspect` and wildcard `*`
policy rows have no `available` field.

`policies.set` and `rules.add` refuse an `allow` for `send` with
`action_unavailable`, without sending `operator.confirm`. Setting `ask_first`
instead of the saved `allow` succeeds without a check. The next `policies.list`
omits `send`: a narrowed setting does not keep an unavailable policy row
visible. A live allow rule would keep it visible until revoked.

Only the generated deny rule ID is replaced with a fixed value. The remaining
reply fields come from the handlers unchanged. Regenerate on Linux with:

```sh
PLEXUS_REGENERATE_UNAVAILABLE_ACTION_FIXTURE=1 cargo test --locked -p plexus-module --features plexus-module/test-support --lib connections_app_tests::app_ops::unavailable_action::unavailable_action_samples
```
