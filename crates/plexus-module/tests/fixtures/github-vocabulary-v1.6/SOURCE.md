# Source

`github-vocabulary.json` and `SHA256SUMS` are copied byte for byte from the
Credential Vault team's `github-vocabulary-v1.6-pretag` preview of
`github-vocabulary/v1.6` (policy defaults revision 13, `github-2026.12.10.json`).
Replace the preview with the released file and checksum when available.

The preview preserves every v1.5 definition and digest. It adds a separate
permission to delete strangers' comments. The two new reads are required by the
delete actions, not standalone permissions.
