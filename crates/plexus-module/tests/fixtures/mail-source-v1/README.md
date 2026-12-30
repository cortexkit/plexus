# Assigned Gmail wire recordings

The source replies below come from the Plexus wire handlers, with stand-ins for
Agents and Projects, the vault, and Gmail. The service operations and watch use
the management envelope. The tool examples record the named tool's reply. The
hint recording is taken from the body published after the scan commits.

Opaque generated references are replaced in recording order with `opaque-N`.
Equality across a request and its replies is preserved; these labels are not
production references. The registry inputs in `registry/` are recordings from
Agents and Projects, including a residence change without an assignment edit.
Only artificial addresses and content are used. The sign-in-elsewhere sample
shows the Fonso's residence taking precedence over the local sign-in state.

Regenerate the source replies and checksum list from the repository root:

```sh
PLEXUS_REGENERATE_MAIL_SOURCE_REPLIES=1 cargo test --locked -p plexus-module --features plexus-module/test-support --lib mail::tests::recordings::wire_recordings
```

Verify from this directory with `sha256sum -c SHA256SUMS`.
