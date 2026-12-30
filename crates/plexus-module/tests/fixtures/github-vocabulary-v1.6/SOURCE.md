# Source

`github-vocabulary.json` and `SHA256SUMS` are copied byte for byte from
Credential Vault (`cortexkit/claustrum`), tag `github-vocabulary-v1.6` (policy
defaults revision 13, `github-2026.12.10.json`).

It preserves every v1.5 definition and digest. It adds a separate
permission to delete strangers' comments. The two new reads are required by the
delete actions, not standalone permissions.
