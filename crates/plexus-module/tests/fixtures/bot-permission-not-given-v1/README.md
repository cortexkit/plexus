# A permission the person hasn't given yet: samples v1

What a Fonso's GitHub bot request answers when Credential Vault refuses its key with
`grant_not_in_effect`: the person hasn't given the bot this permission, or took it back.
Recorded through the real tool handler, with the vault's recorded refusal
(in `crates/plexus-core/tests/fixtures/vault-policy-token-mode-v1/`). The owner of the `gh` shim builds against them. All names
are synthetic.

| File | Call |
| --- | --- |
| `bot-request.json` | `run rerun` through `bot_request`. The vault refuses the key for the read before the write, and the reply names the action that was asked for. |
| `github-read.json` | `github.repo.get` for an issue. `github.read.bulk` answers the same. |

- The code is `bot_permission_not_given`: `result.code` and `result.refusal_code` for a
  write, `error.outcome.code` for a read. The sentence for the Fonso is
  `result.detail.message` or `error.outcome.message`.
- `retryable: false`: trying again doesn't help until the person has given the permission.
  `retry_same_nonce: true`: the refusal isn't kept, so the same nonce then does the work.
- `transmission: "not_sent"`: no write went out. If an earlier write of the same request
  did, the member is missing and `legs_sent` names that write.
- Every other refusal of the vault keeps its code. A paused permission is
  `handle_credential_unresolvable{class: transient}`.

Regenerate the two samples and `SHA256SUMS`, then review the diff:

```sh
PLEXUS_REGENERATE_NOT_GIVEN_SAMPLES=1 \
  cargo test --locked -p plexus-module --lib the_samples_of_a_missing_permission
```
