# Person action rules wire samples

`local-consent-request.json` captures the scoped `consent.request` body actually
sent by Plexus for a test-only connector with an email target. The test
replaces the generated requester ref and remaining lifetime with fixed values
after checking them. The digest, preview, wording, option order and effects
come from the requester.

To regenerate the sample and its checksum:

```sh
PLEXUS_REGENERATE_LOCAL_CARD_FIXTURE=1 cargo test --locked -p plexus-module --test it local_card_email_sample_matches_the_requester
```

`app-ops.json` captures the operator-app handlers through the Plexus provider
frame loop and a test peer answering `operator.confirm`. Successful replies put
the operation's body directly in a `Response` frame; refusals use `Error` frames.
A declined check is a response with `outcome: "declined"`, not a wire error.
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

Regenerate on Linux with:

```sh
PLEXUS_REGENERATE_PERMISSIONS_RULE_FIXTURE=1 cargo test --locked -p plexus-module --lib permissions_list_rule_samples
```
