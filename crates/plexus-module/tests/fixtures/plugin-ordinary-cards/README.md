# Service Connections' ordinary plugin approval cards

These are recordings of the `consent.request` params for server-listed plugin
writes when Approvals doesn't declare `transient-preview/v1`. They pin the way
out for that case: a `preview` with everything the call sends, and no
`transient_preview`. The tests file both cards against an Approvals route
without that capability and compare the normalized JSON bytes.

| File | Card |
|---|---|
| `local-consent-request.json` | An agent's `post_message` write with `{"text":"hello\nsecond line"}`. The test replaces the runtime request ID and remaining TTL with `req_fixture` and `60000`. |
| `paired-consent-request.json` | A paired computer's `write_item` write with `{"repo":"o/r"}`. The test replaces the runtime card record ID with `fedcard_fixture`. |

When Approvals declares the capability, the same calls file the cards in
`../plugin-transient-preview-v1/`.
