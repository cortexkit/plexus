# Send-once choices on complete temporary previews

These samples extend [temporary previews](../transient-preview-v1/README.md)
with a complete email preview and a `Send` choice marked `once: true`. `Don't
send` remains the default. The requester and phone contracts describe the
[filing](../../docs/contracts/consent-requester-v2.md#send-once-choices-on-complete-temporary-previews-next)
and [reading](../../docs/contracts/consent-phone-v2.md#send-once-choices-on-complete-temporary-previews-next)
rules.

- `phone.json`, `paired-desktop.json`, and `local-desktop.json` each record two
  walkthroughs on that route. `new_reader` sends both features; `old_reader`
  sends only `transient-preview`. Both use list, get, watch, preview open and
  approve. The new reader sees `transientPreview.complete` and the option's
  `once` only on the pending card. Both readers send the challenge, not the
  digest. The requester read shows the digest without the preview content.
- `filing-refusals.json` records bad completeness and once values, once on
  another card kind or on a decline, multiple once choices, missing preview
  or completeness, and a forged internal completeness member.
- `decline.json` records declining without opening or sending a challenge.

The paired routes' stamps, store instance, clock and sample challenges are
fixed in the test fixture. Requests go through the real consent handler. To
regenerate the files and `SHA256SUMS`, run:

```sh
cargo run -p cingulate-vectors --example generate_transient_preview_once_vectors --locked
```

Append `-- --check` to compare without writing.
