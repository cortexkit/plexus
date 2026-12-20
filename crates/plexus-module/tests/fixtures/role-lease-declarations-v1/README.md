# Role lease declarations v1

Vendored from Agents and Projects (Entorhinal), main commit `826f1628`,
`test-vectors/role-lease-declarations-v1/`. Verify the unchanged JSON vectors
with `shasum -a 256 -c SHA256SUMS` from this directory.

`catalog.json` contains the declarations served by the daemon. `admitted.json`
and `refusals.json` record calls to the management handler for `role.lease`;
only first-party declarations count, and conflicting declarations are refused.
