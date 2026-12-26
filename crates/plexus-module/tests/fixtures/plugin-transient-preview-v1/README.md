# Service Connections' plugin cards with temporary previews

The `consent.request` params Service Connections (Plexus) sends to Approvals
(Cingulate) for an ask-first call to a server-listed plugin tool
(`tools: "from_server"`), whether or not the package names the tool. Each card carries the call's own arguments as
`transient_preview` and never a stored `preview`, like the cards of every other
service; Approvals keeps the text in
memory only and records `preview_digest`. The contract is the "Temporary
previews (next)" sections of Cingulate's `consent-requester-v2.md`, and the
Cingulate samples it is checked against are under
`../cingulate-consent-requester/vectors/transient-preview-v1/`.
The Approvals stand-ins advertise `card-check-setting/v1`, so both filings
carry `everyday: true` and leave the device check to Approvals.

| File | Card |
|---|---|
| `local-consent-request.json` | A local card: an agent session's held call to the fixture's server-listed tool `post_message` with arguments `{"text": "hello\nsecond line"}`. `requester_ref` (the approval request id) is replaced with `req_fixture` and `expires_in_ms` with `60000`, the only members that vary between runs. |
| `paired-consent-request.json` | A paired-computer card for the same kind of tool, called by a paired computer with arguments `{"repo": "o/r"}`. `requester_ref` (the card record id) is replaced with `fedcard_fixture`. |
| `SHA256SUMS` | SHA-256 of both JSON files. |

The preview's label names the tool and the service, for example `Post a message
in Mock Chat`. Its text has one `name: value` line per argument: the reviewed
destination arguments first, then short values (no line break, at most 200 bytes)
by name, then long values by name. Strings are written in full. Other values are
RFC 8785 JSON, except that every integer is written exactly. An argument whose
name marks it as secret is shown as `[withheld]`, and so is each word that looks
like a credential. How long, cut and otherwise special texts look is recorded in
`../approval-card-previews-v1/`.

`complete: true` is there when Approvals also declares
`transient-preview-once/v1` and the text holds everything the call sends. The
digest doesn't cover it.

Regenerate both files and `SHA256SUMS` with:

```sh
PLEXUS_REGENERATE_TRANSIENT_PREVIEW_FIXTURES=1 cargo test --locked -p plexus-module --features plexus-module/test-support --test it consent_requester::plugin_card_files_a_transient_preview_and_dispatches_its_approval
PLEXUS_REGENERATE_TRANSIENT_PREVIEW_FIXTURES=1 cargo test --locked -p plexus-core --features plexus-core/test-support --lib a_paired_plugin_card_files_the_call_arguments_as_a_transient_preview
```
