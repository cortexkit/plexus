The `permissions-deny-revoke-v1` samples were copied byte for byte from the
`cortexkit/cingulate` repository at commit `b6f811aa` (tag object `7509fc37`),
`test-vectors/permissions-deny-revoke-v1/`. The sha256 of `SHA256SUMS` is
`ba1c3b67ec1746249355b865ac244db9217396c98b81881d244386a486a1ab4c`. Verify the
files with `shasum -a 256 -c SHA256SUMS` from this directory.

The links in `README.md` point into the Cingulate repository and do not resolve
here. The contract sections they name are permissions/v1, "Removing a denial
needs the device check", and grant-revoke/v1, "Device check for denials".

`permissions_tests::deny_revoke_tests` replays the cases that reach the guard
through Service Connections' real handlers: every `permissions.revoke` that
Approvals sends from `reserved:cingulate` (no second prompt), and every
`grant-revoke/v1` event in `published` and `earlier_revoke` (a denial is removed
only with `check: "device"`, otherwise it stays and is confirmed
`check_required`). Service Connections never lists an `effect` other than
`deny`, so the replay holds `plxr_hold` as a denial. It
declares `grant-revoke-fleet/v1` for access to plugins only, and never lists a
denial with `fleet`. So the replay of the all-computers events, which name a
denial, checks only the `check` member.
