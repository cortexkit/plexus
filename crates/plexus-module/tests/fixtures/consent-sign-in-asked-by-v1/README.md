# A sign-in card that names the Fonso that asks (0.78.0)

A card with a sign-in button belongs to the module that filed it, because all
Fonsos share the saved sign-in. With `asked_by` the module says which Fonso met the
missing permission, so that an app can show its name and picture: "Cedar asks".
Recorded from the real consent handler. The
[filing](../../docs/contracts/consent-requester-v2.md#who-asks-0780) and
[reading](../../docs/contracts/consent-phone-v2.md#sign-in-button-0740) rules are in
the contracts.

- `filed.json`: the filing names Cedar. Every app reads the Fonso from `subject`, with
  its ids and its name of now; `requesterName` stays "Service Connections".
  `requester_get` is what the filing module reads back.
- `no-name.json`: no name is known for the Fonso, for example because the module that
  knows the names didn't answer in time. The ids are there, and `label` is the
  module's name.
- `passed-on.json`: the module files again with the same `dedup_key`, first for Birch,
  then without `asked_by`. The card keeps its id, the watch sends it as `changed`, and
  no new pointer goes out.
- `refusals.json`: `asked_by` in a wrong shape, and on a card without `sign_in`.

All names, addresses and ids are invented. To regenerate the files and
`SHA256SUMS`, run:

```sh
cargo run -p cingulate-vectors --example generate_consent_sign_in_v2_vectors --locked
```

Append `-- --check` to compare without writing.
