# Gmail Send once and standing email rules

`calls.json` records Plexus's live request handlers and the card filings they
produce. The vault and Approvals are test doubles; no Google request leaves the
fixture. The vault double serves Claustrum's vendored
[`google-workspace-identity-v1`](../google-workspace-identity-v1/) scoped list
(tag `google-workspace-identity-v1`, Claustrum master `0754d643`). The original
`SHA256SUMS` has SHA-256
`521f9954fecef3caad50eefd05d3d5c4b93315eadfce6784f0e8510629512f29`.
The recorded response came from the real vault handler using fixture sign-ins;
no real account data is included.

Plexus checks its Send-once filings against Cingulate's vendored
[`transient-preview-once-v1`](../transient-preview-once-v1/) samples (tag
`transient-preview-once-v1`, Cingulate main `5f07e1a`). The original
`SHA256SUMS` has SHA-256
`beca936614abbe66010c44e329e5c92a4a97173af29c52bea46b71e04ef1a55b`.
The recorded requester digest covers `label` and `text`, not `complete`.
The Approvals test double also advertises `card-check-setting/v1`, so the
filings carry `everyday: true`. Only the standing email option carries its
own `require_presence: true`.

With a known daemon machine id, a local send card has
`scope: {"operation":"gmail.send","connection_id":"gmail-work","computer":"0123456789abcdef0123456789abcdef"}`.
This tells the apps which Service Connections connection on which computer would
send. Approvals stores and serves the scope
unchanged; it is routing context, not an identity check for the caller or sender,
and contains no email address, subject or body. If the machine id is unknown, the
card omits `scope` rather than carrying a partial value. A paired caller's card
never has `scope`: `consent_request.paired` records that unchanged shape.
`consent_request.local_single_recipient` has one address in `To`, and no `Cc` or `Bcc`
line. The Approvals of that recording can't ask for the check on a single option
(`option-presence/v1`), so the card offers no lasting rule.

A local card with `scope` reads like the Apple Mail send card: `prompt` is
`Send this email with Gmail?`, `title` is `Send email with Gmail`, and `facts` has
no `Action` or `Effect`. A paired caller's card keeps its own prompt, title and
facts, because Approvals reads that prompt as an action phrase.

The apps read addresses from the guaranteed prefix of the Send-once
`transient_preview.text`: `From: <address>`, `To: `, `Cc: `, `Bcc: ` and `Subject: `
lines in that order, then an empty line and the body. `From`, `To` and `Subject` are
always present; `Cc` and `Bcc` are left out when nobody is in them. Multiple
addresses are joined with `, `. The preview's `label` is `Email`. In these
Send-once cards the email itself appears only in `transient_preview`, which
Approvals does not store.

Plexus also compares the schema of its Gmail permission rows with Cingulate's
vendored [`permissions-email-scope-v1`](../permissions-email-scope-v1/)
samples (tag `permissions-email-scope-v1`, Cingulate commit `2fc225b`). The
original `SHA256SUMS` has SHA-256
`65851e7a2f60454fb29e53aaf7f7fa1ca7b19b145c555042d200dd7c6432da4e`.
Cingulate filters `email_scope` by `clientFeatures` for its app readers;
Plexus includes the member in its provider reply. Gmail lists only the
verified sign-in address in `from`, not aliases. Each `email_scope` also names
the bound Service Connections `connection_id`. The `shared_sign_in` recording
adds rules for two connections bound to the same sign-in and recipient, then
revokes one and lists the remaining rule.

The `policies.list` recordings include a mail-send action and ordinary
actions. The mail-send action has `email_send: true` from its reviewed manifest;
ordinary actions omit the member. With no named setting, an inherited wildcard
Allow still reports `ask_first`: sending requires Send once or a matching email
rule. `policies.set` refuses an Allow on the named mail action with
`email_rule_required`, before requesting confirmation.

The policy cases record a generic wildcard Don't-allow rule blocking a send
before a card; a wildcard Block policy doing the same; a named Block overriding
wildcard Allow; and a named Ask overriding wildcard Block and filing a Send-once
card. Generic allows do not authorize mail sends; account-bound email rules
and Send-once approval remain separate from generic rules.

The test substitutes stable request and rule IDs and timestamps. It puts the
permission rows in a fixed order (one address, a domain, anyone, a "Don't allow"),
rather than the sort order of their generated IDs.

Regenerate on Linux with
`PLEXUS_REGENERATE_EMAIL_SEND_FIXTURES=1 cargo test --locked -p plexus-module --features plexus-module/test-support email_send_recordings`.
The test also writes and verifies `SHA256SUMS`.

## The card that offers a lasting rule

`always-allow.json` records the path of the third option, "Always allow this
Fonso to email `<address>`":

- `consent_request` is the filed card. Its options are "Send", the new one and
  "Don't send". Only the new option has `require_presence: true`, so "Send"
  stays one press.
- `answer` holds the two members Plexus requires when it reads the answered
  card back. The Approvals stand-in supplies them. An `always_exact` answer
  without `presence: "verified"` saves nothing and sends nothing.
- `permissions_list` is the saved rule as the Permissions page lists it. It is
  the same row as the first one of `permissions_list` in `calls.json`, apart from its id.

Plexus files this card only for a Fonso (an agent) on the same computer, for a message
with exactly one address in `to` and none in `cc` or `bcc`, and only when
Approvals advertises both `transient-preview-once/v1` and `option-presence/v1`.
Every other card stays as recorded in `calls.json`.
