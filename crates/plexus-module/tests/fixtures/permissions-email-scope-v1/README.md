# Permissions email rule scope (`permissions-email-scope-v1`)

The provider replies are stand-ins for Plexus (Service Connections/Gmail) and
Cerebellum (Browser and Computer Use/Apple Mail), not samples from those
modules. The replies to the operator are captured from Cingulate's real
`permissions.list_all` and `permissions.revoke` handlers on a Callosum phone
route. The revoke uses the same route confirmation as other permission revokes.

| Case | What it shows |
|---|---|
| `served-list-new-reader` | The `email-scope` feature shows four rules: Gmail exact and domain recipients, and two Apple Mail anyone rules on separate accounts. |
| `served-list-old-reader` | The same four rows without `email_scope`. |
| `served-revoke-one-mail-account` | The existing module/id revoke for the personal Apple Mail row. |
| `served-list-after-revoke` | The work account's Apple Mail row and both Gmail rows remain. |
| `served-list-malformed` | The row ids identify the malformed inputs; both providers still return `ok`, and every row is kept without its malformed `email_scope`. |

List cases include the stand-in `provider_replies`, keyed by holder module.
See [permissions/v1](../../docs/contracts/permissions-v1.md) for the wire
rules. Regenerate from the workspace root with
`cargo run -p cingulate-vectors --example generate_vectors --locked`; add
`-- --check` to compare the JSON, canonical JSON, hashes and `SHA256SUMS`
without writing.
