# What Service Connections' approval cards show

The `consent.request` params Service Connections (Plexus) sends to Approvals
(Cingulate) for calls whose arguments are hard to show. Recorded by Plexus's own
test over a real in-process daemon, with an Approvals stand-in that declares
`card-check-setting/v1`, `transient-preview/v1` and `transient-preview-once/v1`.
Every card shows the arguments as `transient_preview`, which Approvals keeps in
memory only. No card has a stored `preview`. The filings carry
`everyday: true`. `requester_ref` and
`expires_in_ms`, the only members that vary between runs, are replaced with
`req_fixture` and `60000`.

Each file but the last is an agent's call to the server-listed tool
`post_message` with one argument, `text`.

| File | What is special |
|---|---|
| `short.json` | Nothing: two short lines. |
| `many-lines.json` | 1,780 lines, just under the limit of 81,920 bytes. |
| `long-line.json` | One line of about 20,000 characters without a space. |
| `cut.json` | A text over the limit. It starts with `Not everything is shown here, only the first 82 KB of <N> KB. All of it is sent.` and a blank line. |
| `withheld-word.json` | One word that looks like a credential is `[withheld]`; the text around it is shown. |
| `unseen-characters.json` | Characters that nobody can see are written as codes, and a first line says so. |
| `reviewed-connection.json` | The same short text for a connection whose actions were reviewed: only the heading is another one, `Will send`. |

What a reader can rely on:

- Text that nobody could see, such as a character without width or one that turns
  the reading direction, is written as a code like `\u202e` (`\u{e0041}` above
  `\uffff`). The text then starts with `Characters that can't be seen are shown as
  codes, such as \u202e.` and a blank line; in a cut text that comes after the cut
  line. The arguments that are sent stay as they are, and `args_digest` covers
  those.
- These invisible characters stay as they are, because writing needs them: one
  variation selector after a visible character (`❤️`), `U+200D` between two parts
  of one emoji (`👩‍💻`), `U+200C` between two letters of Arabic script (Persian
  `می‌روم`), and both between two letters of an Indic script.
- `complete: true` means that the text holds everything the call sends. It is
  missing from `cut.json` and `withheld-word.json`.
- The prompt says "with what is shown here" unless the text is cut.
- When a part is `[withheld]`, the prompt adds "Something that looks like a
  password or key will be sent. It's only hidden here."
- No option carries `once`.

Regenerate the files and `SHA256SUMS` with:

```sh
PLEXUS_REGENERATE_TRANSIENT_PREVIEW_FIXTURES=1 cargo test --locked -p plexus-module --features plexus-module/test-support --test it consent_requester::approval_card_previews_are_recorded_for_the_apps
```
