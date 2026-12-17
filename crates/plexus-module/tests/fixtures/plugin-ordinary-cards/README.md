# Service Connections' ordinary plugin approval cards

These are new recordings of the `consent.request` params for server-listed
plugin writes that do not opt in to temporary previews. They pin the ordinary
card format used before temporary previews: a `preview` labeled `Will send`,
and no `transient_preview`. The tests file both cards against an Approvals
route without `transient-preview/v1` and compare the normalized JSON bytes.

| File | Card |
|---|---|
| `local-consent-request.json` | An agent's `post_message` write with `{"text":"hello\nsecond line"}`. The test replaces the runtime request ID and remaining TTL with `req_fixture` and `60000`. |
| `paired-consent-request.json` | A paired computer's `write_item` write with `{"repo":"o/r"}`. The test replaces the runtime card record ID with `fedcard_fixture`. |

The recorded temporary-preview cards in `../plugin-transient-preview-v1/`
and vendored Approvals samples are unchanged.
