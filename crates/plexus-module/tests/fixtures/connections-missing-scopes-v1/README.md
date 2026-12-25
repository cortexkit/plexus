# A plugin whose sign-in lacks its permissions (v1)

Calendar and Gmail use one sign-in at Google, and the person made it for
Calendar. Recorded from Service Connections' real handlers; the vault's row is
the recorded one of `../google-workspace-identity-v1`, and Google is a stand-in
that answers over real HTTP. All accounts are synthetic.

| File | What it is |
|---|---|
| `overview.json` | `connections.overview`. Gmail's row has `missing_scopes`: what the plugin declares and the sign-in doesn't have, sorted by name. `missing_access` has the same permissions in the same order, each with its `label` where we have words for it. Both come and go together. `state` stays `active` |
| `watch-permission-added.json` | The `connections.watch` notice after the vault reported the permissions, and the overview read then |
| `refusal-before-card.json` | The reply to a call while the sign-in has none of the plugin's permissions: nothing was sent, and no approval was asked for |
| `refusal-after-google.json` | `google` is Google's answer, `reply` ours to the Fonso. Google names every permission that would do; `scopes` has the plugin's own |

Both members are absent when nothing is missing, when the plugin declares no
permissions, and when the vault doesn't say what the sign-in has. The two
refusals say `card: "unavailable"`, because Approvals didn't declare
`consent-sign-in/v2`; with it they are those of `../plugin-more-access-google-v1`.

Fixed values replace what each run draws anew, as in `../plugin-more-access-v1`.
To write the samples again, run this, then update `SHA256SUMS`:

```sh
PLEXUS_REGENERATE_MORE_ACCESS_FIXTURES=1 cargo test --locked -p plexus-module --features plexus-module/test-support --lib more_access::tests::declared
```
