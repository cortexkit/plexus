# Temporary preview samples, v1

Served by the first `ck-cingulate` release after 0.49.0 (listed under
`## Unreleased` in [the changelog](../../docs/CHANGELOG.md)). These files record what Cingulate's
real handlers serve for a generic `kind: "consent"` card filed with
`transient_preview: {label, text}`: the filing, operator reads that carry only
the `transientPreview` marker, `consent.preview_open`, answers with and
without `previewChallenge`, settlement, restart and the size limits. The
contracts are the "(next)" sections of
[`consent-requester-v2.md`](../../docs/contracts/consent-requester-v2.md)
and [`consent-phone-v2.md`](../../docs/contracts/consent-phone-v2.md).

Every sample runs on a scratch store at `10000` ms, with the filer
`reserved:plexus` carrying agent `agent-alf` (named `ALF`). The filing is the
Mail-draft card: options `create_once` (effect `grant`, "Create draft once")
and `deny` (effect `decline`, "Don't allow"), `default: deny`,
`on_expiry: deny`, `expires_in_ms: 60000`, and `transient_preview.label`
`Draft`. Unless a file says otherwise, `transient_preview.text` is the
text with non-ASCII characters, line breaks, tabs and quotes shown
in `phone.json`'s `file.params`.

The routes are:

| `route` | Stamp |
|---|---|
| `requester` | `reserved:plexus`, session `provider-session`, carried agent `agent-alf` |
| `phone` | `reserved:callosum`, harness `fed-phone:11111111111111111111111111111111` |
| `second_phone` | `reserved:callosum`, harness `fed-phone:33333333333333333333333333333333` |
| `paired_desktop` | `reserved:callosum`, harness `fed-app:22222222222222222222222222222222` |
| `local_desktop` | `direct`, verified `operator_app: alfonso-desktop` |

A challenge is bound to the opening device: the paired route's fingerprint,
or the verified local app. The samples replace the random challenge source
through a test-only seam: the `n`th open on a store (counting from 1) gets the
lowercase hex of SHA-256 of `transient-preview-v1 sample challenge <n>`.
Production challenges are 32 bytes from the operating system's random source.

## Framing

Each file is one pretty-printed JSON object followed by a newline. Each named
step in it is one exchange:

```json
{"route": "<route>", "method": "<method>", "params": {...}, "reply": {"result": {...}}}
```

or, for a refusal, `"reply": {"error": {"code": "...", "message": "..."}}`.
A `watch` step is `{"route", "params", "items"}`, where `items` are the
`consent.watch_pending` stream items in order (`reread`, then `changed`).
The store instance in watch cursors is pinned to
`0123456789abcdef0123456789abcdef`.

## Files

| File | Steps |
|---|---|
| `phone.json` | `file`, `watch`, `list`, `get`, `preview_open`, `approve` (with the challenge), `requester_get`, `decline_file`, `decline` (no challenge), all on `phone`. |
| `paired-desktop.json` | The same steps on `paired_desktop`. |
| `local-desktop.json` | The same steps on `local_desktop`. |
| `approve-refusals.json` | `file_a` and `file_b` (two cards with the same text, no `dedup_key`), `open_a`, `open_b`, `open_a_paired_desktop`; `without_challenge` (`elicitation_preview_required`), `another_cards_challenge` and `another_devices_challenge` (`elicitation_card_changed`), `decline_with_challenge` (`elicitation_invalid_answer`); `file_c`, `open_c`, `refile_same_text` (same `dedup_key`, same card), `approve_after_same_text_refile` (approved); `file_d`, `refile_changed_text` (the card is withdrawn and a new one filed), `replaced_card_requester_get`, `replaced_cards_challenge_on_new_card` (`elicitation_card_changed`); `approve_after_expiry` (`conflict`) and `open_after_expiry` (`elicitation_not_pending`) at `70000` ms. |
| `restart.json` | `file`, `preview_open`, `requester_get_before_restart`; after a restart, `requester_get_after_restart` (`state: withdrawn`, `withdrawn_reason: preview_unavailable`), `get_after_restart` on `phone` (no reason), `approve_after_restart` (`conflict`), `preview_open_after_restart` (`elicitation_not_pending`), and `notices`, the pointers sent to the notifier. |
| `two-devices.json` | `file`, `phone_open`, `paired_desktop_open`, `phone_reopen` (replaces the phone's challenge), `phone_replaced_challenge` and `second_phone_with_phones_challenge` (`elicitation_card_changed`), `paired_desktop_approve`, `phone_repeat_after_settlement` (`alreadyAnswered: true`). |
| `old-reader.json` | A reader without `transient-preview` on `phone`: `file`, `list` (no records), `get` (`elicitation_not_found`), `answer` (`elicitation_transient_preview_required`), `preview_open` (`elicitation_transient_preview_required`), `later_file` (a card without a preview), and `watch` (`reread`, then only the later card). |
| `settled-reads.json` | `file`, `preview_open`, `approve`, then `get` (no `transientPreview`), `list`, `preview_open_after_settlement` (`elicitation_not_pending`), `lost_reply_repeat` (`alreadyAnswered: true`), `different_choice` (`conflict`). |
| `requester-reads.json` | `file`, `get_pending`, `await_pending` (`timeout_ms: 0`), `get_answered`, `answers`: each carries `preview_digest` and no text. |
| `filing-refusals.json` | `empty_text`, `over_size` (81,921 bytes; the recorded `params` replace the text with a description), `long_label` (121 characters), `with_preview` and `with_preview_digest`, each `elicitation_invalid_request`. |
| `cut-notice.json` | An 81,920-byte text that starts `Showing the first 80 KiB of 210 KiB`: `text_bytes`, `text_json_bytes`, `file`, `get` (`bytes: 81920`), `preview_open`, `approve`, `requester_get`. |
| `mail-sized.json` | The same steps for a Mail-sized text: 50 addresses of 254 bytes, a 200-character subject of four-byte characters, and a body that fills the text to 81,920 bytes with tabs, quotes and backslashes. `text_json_bytes` is larger than `text_bytes`: JSON escaping is not counted toward the limit. |
| `README.md` | This file. |
| `SHA256SUMS` | SHA-256 of every other file. |

`preview_digest` is the lowercase hex SHA-256 of the RFC 8785 bytes of
`{"label":…,"text":…}`. Operator reads carry `transientPreview: {label,
bytes}` while the card is pending and never `previewDigest`;
`consent.preview_open` replies are the only place the text and a challenge
appear.

```sh
cargo run -q -p cingulate-vectors --example generate_transient_preview_vectors --locked
```

Append `-- --check` to compare without writing. The same command checks every
file in this folder, including `SHA256SUMS`.
