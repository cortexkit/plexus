# A permission the person hasn't given yet: samples v1

What a Fonso's GitHub bot request answers when Credential Vault refuses its key with
`grant_not_in_effect` (the person hasn't given the bot this permission, or took it back)
or with `policy_token_scope_unavailable` (`permanent`, `mode: grants`: the bot's GitHub App
can't use the repository or lacks a GitHub permission at GitHub). Recorded through the real
tool handler, with `grant_not_in_effect` from the vault's recorded refusal
(in `crates/plexus-core/tests/fixtures/vault-policy-token-mode-v1/`). The owner of the `gh` shim
builds against them. All names are synthetic.

| File | Call |
| --- | --- |
| `bot-request.json` | `run rerun` through `bot_request` on `grant_not_in_effect`. The vault refuses the key for the read before the write, and the reply names the action that was asked for. |
| `github-read.json` | `github.repo.get` for an issue on `grant_not_in_effect`. `github.read.bulk` answers the same. |
| `scope-unavailable-bot-request.json` | New: `run rerun` through `bot_request` on `policy_token_scope_unavailable` without `reason`. |
| `scope-unavailable-github-read.json` | New: the same `github.repo.get` read as `github-read.json` on `policy_token_scope_unavailable` without `reason`. |

What is new: the sentence of the two `scope-unavailable-*` files ends with the case that the
repository was moved to another account. The other two files are unchanged.

- Both vault codes use `bot_permission_not_given`: `result.code` and `result.refusal_code` for a
  write, `error.outcome.code` for a read. The sentence for the Fonso is
  `result.detail.message` or `error.outcome.message`. `grant_not_in_effect` points to an
  approval card; `policy_token_scope_unavailable` points to GitHub.
- For `policy_token_scope_unavailable`, the vault's `reason` picks one of three sentences:
  - `repository_not_accessible`: the App can't use the repository yet. The person adds it at
    `https://github.com/apps/<slug>/installations/new` under "Repository access". If the
    repository was moved to another account, the App has to be transferred there first and
    then installed there.
  - `permission_not_granted` with 1 to 8 `missing` entries of `<name>:<read|write|admin>`
    (`<name>` is lowercase letters and underscores): names the permissions, for example
    `actions (write) and issues (read)`, and says to add them in the App's settings on GitHub
    and accept them at that link if the App already asks for them.
  - No `reason`, an unknown `reason`, or a `missing` list outside that shape (the case in the
    new files): the fallback sentence names both possibilities, the same link and the same moved
    repository.
  `<slug>` is the App's name from Plexus's own `github_app:<slug>` reference, never from the
  vault reply. Nothing else from the vault reply enters the sentence.
- `retryable: false`: trying again doesn't help until the person has given the permission or
  fixed the App on GitHub. `retry_same_nonce: true`: the refusal isn't kept, so the same nonce
  then does the work.
- `transmission: "not_sent"`: no write went out. If an earlier write of the same request
  did, the member is missing and `legs_sent` names that write.
- `action_required` and every other refusal of the vault keep their codes. A paused
  permission is `handle_credential_unresolvable{class: transient}`.

Regenerate the samples and `SHA256SUMS`, then review the diff:

```sh
PLEXUS_REGENERATE_NOT_GIVEN_SAMPLES=1 \
  cargo test --locked -p plexus-module --features plexus-module/test-support --lib the_samples_of_a_missing_permission
```
