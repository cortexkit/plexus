# Desktop answers as the requester reads them (v1)

These samples show what a filing module reads from the real consent handler after
someone answers a card on the trusted local desktop app, next to a paired phone
answer, an expired card and Backup and Restore's "Verify it's you" card answered
on the desktop. The [desktop vault answer rule](../../docs/contracts/consent-requester-v2.md#vault-secret-use-requester-0120),
[app flow](../../docs/contracts/consent-phone-v2.md#desktop-vault-approvals-0320),
[manifest binding rule](../../docs/contracts/consent-requester-v2.md#manifest-binding-requester-0180),
[automation install grant rule](../../docs/contracts/consent-requester-v2.md#automation-install-grant-entries-0510)
and [presence rule](../../docs/contracts/consent-requester-v2.md#the-persons-check-on-any-card-0350)
are the contracts; these files pin what the handler actually returns on each route.

## How a requester reads an answer

For `secret_use` and `manifest_binding`, the desktop calls the vault itself
first on Allow (`secret.approve` or `manifest.approve`) and only then tells
Approvals its choice; for Decline it tells Approvals only. Approvals never calls
the vault and never grants a secret by itself. So, in `consent.await`, `consent.get`
and the row in `consent.answers`:

- With `answered_surface: "operator_app"`, no `answered_device` and no
  `secret_use_answer` (and no `manifest_binding_answer` on `manifest_binding`),
  `allow` means **"ask the vault now; it holds the approval and decides"**, never
  "granted" by itself; `decline` means stop. On the `flow_install` card here the
  approving choice is `approve` (`effect: "grant"`): with `answered_surface:
  "operator_app"` and no `secret_use_answer` it likewise never means "granted" by
  Approvals by itself. An `approve` record adds `grant_containers` (the signed
  containers built from the desktop's `grantSignatures`) in all three requester
  reads; a `decline` record has no `grant_containers` and means stop.
- An answer from any other device without `secret_use_answer` on a secret card is
  a fault and never a yes.
- A paired phone answer looks different in the requester record: it has
  `answered_device` (the device's 32-hex fingerprint), no `answered_surface`, and
  a `secret_use_answer` summary. On allow, `secret_use_answer` has
  `decision: "allow"`, `duration`, per-item `decision: "allow"` in card order and
  `envelope_sha256` of the decoded envelope; a phone decline also carries
  `answered_device` and `secret_use_answer` with `decision: "decline"` and every
  item declined (no duration or hash). Compare
  `secret-use-api-key-allow.json` with `secret-use-api-key-phone-allow.json`.
- An expired card has `state: "expired"` and no `answered_choice_id`, no
  `answered_surface`, no `answered_device` and no `secret_use_answer` in all three
  requester reads, and it still appears in `consent.answers`. Expiry is a denial,
  never an allow. In `expired-secret-use-api-key.json` the app's Allow attempt at
  the deadline is refused with `elicitation_expired` and records nothing.

`backup-join-allow.json` and `backup-join-decline.json` are the `require_presence: true` backup-join card from `consent-requester-engram-v1` answered on the trusted local desktop route: after `allow` the observed `operator.confirm` is recorded and the requester reads `presence: "verified"`, while after the decline (`deny`) no `operator.confirm` ran (`operator_confirm` is `null`) and the requester reads no `presence`.
The backup-join requester must accept an approval only with choice `allow`,
`presence: "verified"` and its own unchanged `binding` (see the
[Backup and Restore rule](../../docs/contracts/consent-requester-v2.md#backup-and-restore-requester-0680)).

## What each file holds

Every JSON file is one card in its own fresh scratch store (card id `el_1`), with
these keys:

- `filing`: the requester's `consent.request` on its own route.
- `app_answer`: the app's `consent.answer` (`local_desktop` for every file except
  `secret-use-api-key-phone-allow.json`, which uses `phone`). The app params carry
  `elicitationId`, `choiceId` and, on vault cards, `clientFeatures`; none carries
  `envelope_b64url` on the desktop route. On the `flow_install` card with a grant
  entry, `approve` also carries the `grantSignatures` from `vault-declared.json`
  (Approvals checks and packs them into containers); `decline` has none.
- `requester_await`, `requester_get`, `requester_answers`: the filing module's own
  `consent.await` (`timeout_ms: 0`, after settlement), `consent.get` and
  `consent.answers` (`since: 0`) calls. All three records are identical in every
  file; `requester_answers.row` is `requester_answers.reply.result.records[0]`,
  the single unacknowledged answer/expiry row for this owner (nothing is
  acknowledged). A live poller passes the returned `cursor` as the next `since`
  and acknowledges only cursors it has processed.

`filing`, `app_answer`, `requester_await` and `requester_get` are each
`{route, request: {method, params}, reply}` and `requester_answers` has those three
members plus `row`. `reply` is the handler's response envelope (`{"result": …}`)
or, for a transport refusal, `{"error": {"code", "message"}}`. `route` names the
stamp, never a claim from the body:

- `requester`: the filing module's own daemon-stamped route, repeated for its
  three reads (requester ownership comes from the stamp).
- `local_desktop`: the trusted local desktop route — unscoped, non-federated
  `direct` principal stamped by the daemon with `operator_app: "alfonso-desktop"`.
  The secret and manifest files and the backup-join files use `alfonso-desktop`
  version 5 on channel 17 epoch 1 (so `operator.confirm` names `route_channel: 17`,
  `route_epoch: 1`); the two flow-install files use the `flow-install-grants-v1`
  local-desktop stamp (`alfonso-desktop` version 1 on channel 1 epoch 1).
- `phone`: a paired phone route stamped `reserved:callosum` with federated phone
  scope, `peer_build: "production"` and fake fingerprint
  `11111111111111111111111111111111` (the same fingerprint the sample envelope
  names). The phone's allow envelope is bound to this card's statements and names
  this fingerprint.

## Files and reused filings

Each file is named for its card and outcome: `allow` and `decline` label the two
outcomes, while the `choiceId` comes from the filing's own options (`allow` on
`secret_use` and `manifest_binding`, `approve` on `flow_install`, and `deny` for
the backup-join decline). The two `flow-install-secrets-*.json` filenames are kept
unchanged even though their card is now the real automation install filing. All
filings reuse existing corpus bodies unchanged:

| File | Card and filing source | Filer route | Answered by and choice |
|---|---|---|---|
| `secret-use-api-key-allow.json`, `secret-use-api-key-decline.json` | `secret_use` API key for host `x.test` (`approval` statement of `secret-use-approval-v1`, the key type in `desktop-vault-cards-v1`) | `reserved:aft` (head scope `H`, agent `agent-A`) | `local_desktop` `allow` / `decline` |
| `secret-use-site-login-allow.json`, `secret-use-site-login-decline.json` | `secret_use` website sign-in `use-v1-login` from `vault-statements-v1` (`site_login` for `https://x.test`) | `reserved:cerebellum` (head scope `H`, agent `agent-A`), which files website sign-ins | `local_desktop` `allow` / `decline` |
| `secret-use-local-program-allow.json`, `secret-use-local-program-decline.json` | `secret_use` local program: `local-secret-cards-served-v1.3/sudo-vault-request.json` verbatim (`sudo` `sudo_password`) | `reserved:aft` (head scope `H`, agent `agent-A`) | `local_desktop` `allow` / `decline` |
| `flow-install-secrets-allow.json`, `flow-install-secrets-decline.json` | `flow_install` automation install card: `flow-install-grants-v1/vault-declared.json` `routes.local-desktop.file.params` verbatim (`binding`, `dedup_key`, `flow_id`, `flow_install` with one grant entry, options `approve`/`decline`) | `reserved:basal` (the `vault-declared` filer stamp, unscoped) | `local_desktop` `approve` (with `grantSignatures`) / `decline` |
| `manifest-binding-allow.json`, `manifest-binding-decline.json` | `manifest_binding` (`manifest-binding-v1` statement, as in `desktop-vault-cards-v1`) | `reserved:plexus` | `local_desktop` `allow` / `decline` |
| `secret-use-api-key-phone-allow.json` | Same API key `secret_use` filing as `secret-use-api-key-allow.json` | `reserved:aft` | Paired `phone` `allow` with `envelope_b64url` |
| `expired-secret-use-api-key.json` | Same API key `secret_use` filing, read at its statement expiry | `reserved:aft` | `local_desktop` `allow` at expiry (refused `elicitation_expired`), then expiry reads |
| `backup-join-allow.json`, `backup-join-decline.json` | `consent-requester-engram-v1/filing.json` params verbatim (`kind: "consent"`, `require_presence: true`) | `reserved:engram` | `local_desktop` `allow` / `deny` (only the allow triggers `operator.confirm`) |

For `operator.confirm`, `operator_confirm` in the file is the exact request body
Cingulate sent to the daemon on channel 0 (`op`, `summary`, `route_channel`,
`route_epoch`), observed in the daemon harness while the answer was open; the
harness answered `confirmed`. No sample in `backup-join-decline.json` has a
daemon check because a decline never asks.

## Clocks, stores and synthetic data

Clocks are fixed per step:

- The API key, website sign-in and local program cards are filed at
  `1700000000000`, answered at `1700000005000` and expire at `1700000600000`.
- The `flow_install` card is filed and answered at `1800000000000` (the clock in
  `flow-install-grants-v1`) and expires at `1800086400000`. Its store also uses
  the `flow-install-grants-v1` computer-list reply (home machine id
  `0000000000000000000000000000000b`, paired machine id
  `20000000000000000000000000000000`) and handler machine id
  `10000000000000000000000000000000` so holder names and signature checks match
  that corpus.
- The `manifest_binding` card is filed at `1794355300123`, answered at
  `1794355305123` and expires at `1794441700123` (its statement's expiry).
- The expired card is filed at `1700000000000` and read at `1700000600000`.
- The backup-join cards are filed at `10000` and answered at `11000` (deadline
  `86410000`).

Each store is a temporary SQLite database (never a user data directory) whose
change-log instance name is pinned to `0123456789abcdef0123456789abcdef` so
outputs are byte-stable. All names, hosts, repository names, device fingerprints
and ids are invented test data; the vault statements are published sample values,
not usable authorizations. `README.md` is this description and `SHA256SUMS` holds
the SHA-256 of every other file, in filename order, in `sha256sum` format.

## Regenerate and check

From the repository root:

```sh
cargo run -p cingulate-vectors --example generate_desktop_answers_requester_vectors --locked
cargo run -p cingulate-vectors --example generate_desktop_answers_requester_vectors --locked -- --check
cargo test --locked -p cingulate-vectors --test desktop_answers_requester --test pins
```

The `--check` mode writes nothing and fails on any byte difference or extra or
missing file, including `README.md` and `SHA256SUMS`. `pins.rs` pins the SHA-256 of
`SHA256SUMS` and checks that it covers every file in the directory except itself.
