# More permission at Google or Slack (v1)

The card of `../plugin-more-access-v1` for a sign-in at Google or Slack. It needs
an Approvals that declares `consent-sign-in/v2`. `sign_in` has no `resource`, and
its `scopes` are only the missing ones: the vault adds what is granted already.
The person reads our words for the permissions, the same as at installation, one
per line in the fact "Missing". `asked_by` is there as in that set.
Everything else, such as the closing, the answers and the notices to Fonsos, is
as in that set.

Recorded from Service Connections' real handlers. No recorded sample of
`consent-sign-in/v2` existed yet, so the stand-in for Approvals takes a `sign_in`
with exactly these members: `label`, `provider` (`google-workspace` or `slack`),
`id` (`oauth:<provider>` or `oauth:<provider>:<label>`) and `scopes` (at most 64).
For the rest it applies the recorded rules of `consent-sign-in/v1`. The vault's row is that of
`../google-workspace-identity-v1`; the one for Slack is derived from it. All
accounts are synthetic.

| File | What it is | For |
|---|---|---|
| `refusal-filed.json` | The reply to a call while the sign-in has none of the plugin's permissions: the person was asked, nothing was sent | Fonsos |
| `refusal-after-google-filed.json` | The reply after Google refused the call | Fonsos |
| `refusal-declined.json` | The same less than a day after "Not now" | Fonsos |
| `refusal-off.json` | The same after "Don't ask again" | Fonsos |
| `card-filed.json` | The first filing | Approvals |
| `card-extended.json` | The change when another Fonso needs it, too | Approvals |
| `card-signed-in-without.json` | The change after a sign-in with only one of the two permissions | Approvals |
| `card-closed-access-added.json` | The closing once everything is there | Approvals |
| `card-after-google-filed.json` | A first filing after Google refused a call | Approvals |
| `card-filed-slack.json` | A first filing for Slack | Approvals |

To write the samples again, run this, then update `SHA256SUMS`:

```sh
PLEXUS_REGENERATE_MORE_ACCESS_FIXTURES=1 cargo test --locked -p plexus-module --lib more_access::tests::declared
```
